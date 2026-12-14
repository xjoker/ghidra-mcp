"""跨二进制与安全分诊工具：imports_resolve（导入对到兄弟程序的导出）与 security_scan（规则驱动的安全发现）。"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import nullcontext
import inspect
import re
from typing import Any

from mcp.types import ToolAnnotations

from .. import crossbinary, macho, security
from ..crossbinary import ImportEntry, Sibling
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace, WorkspaceError
from ..security import ImportSite
from ..security_rules import CATEGORIES, DENY_ATTACH_RULE, SEVERITIES, denoise_finding
from .android import _memory_image, _read_elf
from .binary import _DYLD_COMPONENT_FORMAT, _location_json, _open_macho_header
from .listing import _open_xref_cache
from .navigation import ToolInputError

_VALID_CATEGORIES = frozenset(CATEGORIES)
SECURITY_CATEGORY_ALIASES: dict[str, tuple[str, ...]] = {
    alias: targets
    for targets, words in (
        (("anti_debug",), "antidebug anti_debugging debugger debug"),
        (("environment_detection",), "jailbreak jailbreak_detection root root_detection anti_vm anti_tamper emulator sandbox env env_detection environment"),
        (("dynamic_loading",), "dlopen dynamic dynamic_load code_loading reflection"),
        (("process_injection",), "injection inject proc_injection"),
        (("persistence",), "persist autostart startup launchd registry_persistence"),
        (("crypto_constants", "weak_crypto"), "crypto cryptography encryption cipher ciphers"),
        (("crypto_constants",), "crypto_const crypto_consts constants sbox cipher_constants"),
        (("weak_crypto",), "weak_algorithms weak_algorithm weak_cipher weak_ciphers weak_hash broken_crypto deprecated_crypto"),
        (("tls_trust",), "tls ssl tls_pinning ssl_pinning cert certs certificate certificates cert_pinning trust"),
        (("unsafe_api",), "unsafe unsafe_apis unsafe_functions memory_safety buffer_overflow dangerous_api dangerous_apis"),
        (("network_endpoints",), "urls url network endpoints endpoint domains domain ips ip http c2"),
        (("secrets",), "keys key secret credentials credential creds tokens token passwords password hardcoded_secrets hardcoded_keys api_keys api_key private_keys private_key"),
    )
    for alias in words.split()
}
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_MAX_IMPORTS, _MAX_NAMES, _UNRESOLVED_SAMPLE, _MAX_SITES, _MAX_DENY_ATTACH_SITES = 20_000, 1000, 50, 5, 256
_SITE_DEPTH, _ARGUMENT_WINDOW, _ARRAY_SLOTS_BACK, _LITERAL_SLOTS_BACK = 8, 6, 256, 4
_OBJC_LITERAL_BLOCK = re.compile(r"(^|\.)__objc_(arrayobj|dictobj|setobj|intobj|floatobj|doubleobj)$")
_SYSTEM_LIBRARY_PREFIXES = ("/usr/lib/", "/System/", "/Library/")
_SYSTEM_SO = frozenset("libc.so libm.so libdl.so liblog.so libz.so libandroid.so libstdc++.so libjnigraphics.so libvulkan.so libegl.so libopensles.so libmediandk.so libnativewindow.so libgles.so".split())
_SYSTEM_DLL_PREFIXES = ("api-ms-win-", "ext-ms-win-")
_SYSTEM_DLL = frozenset("kernel32.dll kernelbase.dll ntdll.dll user32.dll gdi32.dll advapi32.dll shell32.dll ole32.dll oleaut32.dll ws2_32.dll winhttp.dll wininet.dll crypt32.dll bcrypt.dll msvcrt.dll ucrtbase.dll vcruntime140.dll vcruntime140_1.dll msvcp140.dll comctl32.dll comdlg32.dll shlwapi.dll rpcrt4.dll secur32.dll psapi.dll dbghelp.dll version.dll iphlpapi.dll netapi32.dll userenv.dll wtsapi32.dll imm32.dll setupapi.dll winmm.dll mpr.dll dnsapi.dll cfgmgr32.dll powrprof.dll uxtheme.dll dwmapi.dll dxgi.dll d3d11.dll opengl32.dll".split())

def normalize_security_categories(categories: list[str] | str | None) -> list[str] | None:
    if categories is None:
        return None
    if isinstance(categories, str):
        items = [part.strip() for part in categories.split(",") if part.strip()]
    else:
        items = [part.strip() for raw in categories for part in str(raw).split(",") if part.strip()]
    if not items:
        available = ", ".join(CATEGORIES)
        raise ToolInputError(f"categories 不能为空；有效分类：{available}")
    normalized, seen, unknown = [], set(), []
    for text in items:
        key = text.lower().replace("-", "_").replace(" ", "_")
        if (targets := (key,) if key in _VALID_CATEGORIES else SECURITY_CATEGORY_ALIASES.get(key)) is None:
            if text not in unknown:
                unknown.append(text)
            continue
        for cat in targets:
            if cat not in seen:
                seen.add(cat)
                normalized.append(cat)
    if unknown:
        value, available = ", ".join(unknown), ", ".join(CATEGORIES)
        raise ToolInputError(f"未知 categories：{value}；有效分类：{available}")
    return normalized

def _format_of(program: Any) -> str:
    fmt = str(program.getExecutableFormat())
    if "Mach-O" in fmt or fmt == _DYLD_COMPONENT_FORMAT:
        return "macho"
    if "ELF" in fmt:
        return "elf"
    if "Portable Executable (PE)" in fmt or fmt == "PE":
        return "pe"
    raise ToolInputError("只支持 Mach-O、ELF 与 PE 程序；当前程序是另一种格式")

def _address_string(address: Any) -> str | None:
    return None if address is None else str(address)

def _imports(program: Any) -> Iterator[Any]:
    mgr = program.getExternalManager()
    for lib in mgr.getExternalLibraryNames():
        yield from mgr.getExternalLocations(str(lib))

def _linked_libraries(program: Any, format_name: str) -> list[str]:
    try:
        if format_name == "elf":
            return [str(x) for x in _read_elf(program, 1).info["needed"]]
        if format_name == "pe":
            return [str(n) for n in program.getExternalManager().getExternalLibraryNames() if crossbinary.library_key(str(n)) is not None]
        with _open_macho_header(program) as header:
            return [str(c.getDynamicLibrary().getName().getString()) for c in header.getLoadCommands() if int(c.getCommandType()) & 0xFFFFFFFF in macho.DYLIB_KINDS]
    except Exception:  # noqa: BLE001
        return []

def _is_system_library(library: str) -> bool:
    key = crossbinary.library_key(library)
    return library.startswith(_SYSTEM_LIBRARY_PREFIXES) or key in _SYSTEM_SO or (key is not None and (key in _SYSTEM_DLL or key.startswith(_SYSTEM_DLL_PREFIXES)))

def _referencing_functions(program: Any, references: list[Any], *, max_sites: int = _MAX_SITES) -> list[dict[str, str]]:
    functions, manager, listing, seen, found, frontier = program.getFunctionManager(), program.getReferenceManager(), program.getListing(), set(), [], [(references, _SITE_DEPTH)]
    while frontier and len(found) < max_sites:
        batch, depth = frontier.pop(0)
        for ref in batch:
            origin = ref.getFromAddress()
            if (key := str(origin)) in seen:
                continue
            seen.add(key)
            if (fn := functions.getFunctionContaining(origin)) is not None and not fn.isThunk():
                found.append({"address": key, "function": str(fn.getName()), "entry": str(fn.getEntryPoint())})
            elif depth > 1:
                frontier.append((list(manager.getReferencesTo(fn.getEntryPoint() if fn is not None else _referenced_head(program, listing, manager, origin))), depth - 1))
            if len(found) >= max_sites:
                break
    return found

def _referenced_head(program: Any, listing: Any, manager: Any, origin: Any) -> Any:
    if (data := listing.getDataContaining(origin)) is None:
        return origin
    head = data.getMinAddress()
    if manager.hasReferencesTo(head) or (block := program.getMemory().getBlock(head)) is None:
        return head
    literal = _OBJC_LITERAL_BLOCK.search(str(block.getName())) is not None
    if not literal and not data.isPointer():
        return head
    width, cand = program.getDefaultPointerSize(), head
    for _ in range(_LITERAL_SLOTS_BACK if literal else _ARRAY_SLOTS_BACK):
        try:
            cand = cand.subtractNoWrap(width)
        except Exception:  # noqa: BLE001
            return head
        if not block.contains(cand) or (not literal and ((slot := listing.getDataAt(cand)) is None or not slot.isPointer())):
            return head
        if manager.hasReferencesTo(cand):
            return cand
    return head

def _import_references(location: Any) -> list[Any]:
    return [] if (sym := location.getSymbol()) is None else list(sym.getReferences())

def _instruction_texts_before(program: Any, address: Any) -> list[str]:
    texts, cur = [], program.getListing().getInstructionAt(address)
    for _ in range(_ARGUMENT_WINDOW):
        if (cur := None if cur is None else cur.getPrevious()) is None:
            break
        texts.append(str(cur))
    return texts

def _is_deny_attach(program: Any, location: Any) -> bool:
    return any(security.loads_pt_deny_attach(_instruction_texts_before(program, program.getAddressFactory().getAddress(s["address"]))) for s in _referencing_functions(program, _import_references(location), max_sites=_MAX_DENY_ATTACH_SITES))

class _StaticReference:
    __slots__ = ("_from_address",)
    def __init__(self, from_address: Any) -> None:
        self._from_address = from_address
    def getFromAddress(self) -> Any:
        return self._from_address

def _site_address(program: Any, offset: int) -> Any:
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)

def _enclosing_symbols_at(program: Any, target: Any) -> tuple[str, ...]:
    if target is None:
        return ()
    names: list[str] = []
    for ma, la in (("getFunctionManager", "getFunctionContaining"), ("getSymbolTable", "getPrimarySymbol")):
        if callable(gm := getattr(program, ma, None)) and callable(lk := getattr(gm(), la, None)):
            try:
                item = lk(target)
            except Exception:  # noqa: BLE001
                item = None
            if item is not None and callable(gn := getattr(item, "getName", None)):
                names.append(str(gn()))
    return tuple(names)

def _enclosing_for_hit(program: Any, hit: security.Hit, target: Any | None = None) -> tuple[str, ...]:
    if hit.kind == "import":
        return (str(gl()),) if hit.handle is not None and callable(gl := getattr(hit.handle, "getLabel", None)) else ()
    if target is None and hit.address is not None:
        try:
            target = _site_address(program, hit.address)
        except Exception:  # noqa: BLE001
            target = None
    return _enclosing_symbols_at(program, target)

def _denoise_hit(program: Any, hit: security.Hit) -> security.Hit:
    ns, _, nd = denoise_finding(hit.rule_id, hit.severity, hit.evidence, hit.detail, enclosing_symbols=_enclosing_for_hit(program, hit))
    return hit if ns == hit.severity and nd == hit.detail else security.Hit(hit.rule_id, hit.category, ns, hit.title, hit.kind, hit.evidence, hit.address, detail=nd, handle=hit.handle)

def _build_exports_map(program: Any) -> dict[str, tuple[str, str | None, str]] | None:
    table = program.getSymbolTable()
    if not callable(entry_iter := getattr(table, "getExternalEntryPointIterator", None)):
        return None
    functions, get_syms, get_prim, exports = program.getFunctionManager(), getattr(table, "getSymbols", None), getattr(table, "getPrimarySymbol", None), {}
    for addr in entry_iter():
        if addr is None or not addr.isMemoryAddress():
            continue
        syms = list(get_syms(addr)) if callable(get_syms) else ([p] if callable(get_prim) and (p := get_prim(addr)) is not None else [])
        if not syms:
            continue
        fn = functions.getFunctionAt(addr)
        fn_name, addr_txt = (None if fn is None else str(fn.getName())), str(addr)
        for sym in syms:
            if not sym.isExternal() and not (callable(ie := getattr(sym, "isExternalEntryPoint", None)) and not ie()):
                sn = str(sym.getName())
                exports.setdefault(sn, (addr_txt, fn_name, sn))
    return exports

def _export_lookup(workspace: ProgramWorkspace, exports_by_sibling: dict[str, dict[str, tuple[str, str | None, str]]] | None = None, *, program_locks: Any | None = None) -> Any:
    hold_read = getattr(program_locks, "hold_read", None)
    def lookup(sibling: Sibling, variants: tuple[str, ...]) -> tuple[str, str | None, str] | None:
        if exports_by_sibling is not None and sibling.program_id in exports_by_sibling:
            exp = exports_by_sibling[sibling.program_id]
            return next((exp[v] for v in variants if v in exp), None)
        with (hold_read(sibling.program_id) if callable(hold_read) else nullcontext()):
            try:
                program = workspace.get(sibling.program_id).getCurrentProgram()
            except (WorkspaceError, KeyError):
                return None
            table = program.getSymbolTable()
            for v in variants:
                for sym in table.getGlobalSymbols(v):
                    addr = sym.getAddress()
                    if not sym.isExternal() and sym.isExternalEntryPoint() and addr is not None and addr.isMemoryAddress():
                        fn = program.getFunctionManager().getFunctionAt(addr)
                        return str(addr), (None if fn is None else str(fn.getName())), str(sym.getName())
        return None
    return lookup

def _siblings(workspace: ProgramWorkspace, analysis_jobs: Any, program_id: str, *, arch: str | None = None) -> tuple[dict[str, Any], list[Sibling], list[dict[str, Any]], dict[str, dict[str, tuple[str, str | None, str]]]]:
    source = workspace.source_of(program_id) or {}
    if source.get("member") is None:
        raise ToolInputError("该程序不是从压缩包成员打开的；用 program_open(file_id=<IPA 或 APK>, member=...) 分别打开主程序与它的框架或 .so，它们才属于同一组")
    hold_read = getattr(getattr(analysis_jobs, "program_locks", None), "hold_read", None)
    ca = getattr(workspace, "cached_artifact", None)
    ready, busy, exports_by_sib = [], [], {}
    for item in workspace.list_open(str(source["file_id"])):
        if (sid := item["program_id"]) == program_id:
            continue
        member = item["source"]["member"]
        if analysis_jobs.active_job_for(sid) is not None:
            busy.append({"program_id": sid, "member": member})
            continue
        with (hold_read(sid) if callable(hold_read) else nullcontext()):
            if analysis_jobs.active_job_for(sid) is not None:
                busy.append({"program_id": sid, "member": member})
                continue
            try:
                program = workspace.get(sid).getCurrentProgram()
            except (WorkspaceError, KeyError):
                continue
            sib = Sibling(sid, member, crossbinary.sibling_identifiers(member, _soname(program)), _arch(program))
            ready.append(sib)
            if crossbinary.same_arch(sib, arch) and callable(getattr(program.getSymbolTable(), "getExternalEntryPointIterator", None)):
                if (exp := ca(sid, "exports_map", lambda p=program: _build_exports_map(p)) if callable(ca) else _build_exports_map(program)) is not None:
                    exports_by_sib[sid] = exp
    return source, ready, busy, exports_by_sib

def _load_memory_image(program: Any, *, workspace: ProgramWorkspace, program_id: str) -> Any:
    params = inspect.signature(_memory_image).parameters
    return _memory_image(program, workspace=workspace, program_id=program_id) if ("workspace" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())) else _memory_image(program)

def _arch(program: Any) -> str:
    return crossbinary.arch_key(str(program.getLanguage().getProcessor()), int(program.getDefaultPointerSize()))

def _soname(program: Any) -> str | None:
    if "ELF" not in str(program.getExecutableFormat()):
        return None
    try:
        return _read_elf(program, 1).info["soname"]
    except Exception:  # noqa: BLE001
        return None

def register_triage_tools(registry: ToolRegistry, workspace: ProgramWorkspace, analysis_jobs: Any, triage_plugin: Any | None = None) -> None:
    def imports_resolve(program_id: str, names: list[str] | None = None, limit: int = 200, offset: int = 0, max_symbols: int = 500) -> dict[str, Any]:
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        if isinstance(max_symbols, bool) or not isinstance(max_symbols, int) or not 1 <= max_symbols <= _MAX_IMPORTS:
            raise ToolInputError("max_symbols 必须在 1 到 20000 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if names is not None and (not names or len(names) > _MAX_NAMES):
            raise ToolInputError("names 必须是 1 到 1000 个符号名")
        if callable(ei := getattr(analysis_jobs, "ensure_idle", None)):
            ei(program_id)
        program_locks = getattr(analysis_jobs, "program_locks", None)
        hold_read = getattr(program_locks, "hold_read", None)
        wanted, entries, truncated = (None if names is None else {x.strip() for x in names}), [], False
        scan_cap = max_symbols if wanted is None else _MAX_IMPORTS
        with (hold_read(program_id) if callable(hold_read) else nullcontext()):
            if callable(ei):
                ei(program_id)
            program = workspace.get(program_id).getCurrentProgram()
            fmt, arch = _format_of(program), _arch(program)
            for loc in _imports(program):
                row = _location_json(loc)
                if wanted is not None and not wanted & set(crossbinary.name_variants(str(row["name"]))):
                    continue
                if len(entries) >= scan_cap:
                    truncated = True
                    break
                entries.append(ImportEntry(str(row["name"]), str(row["library"]), row["address"] or row["external_address"]))
            linked = _linked_libraries(program, fmt)
        source, siblings, busy, exports_by_sib = _siblings(workspace, analysis_jobs, program_id, arch=arch)
        resolutions = crossbinary.resolve_imports(entries, siblings, _export_lookup(workspace, exports_by_sib, program_locks=program_locks), frozenset(filter(None, map(crossbinary.library_key, linked))), arch)
        resolved, unresolved = [r for r in resolutions if r.matches], [r.name for r in resolutions if not r.matches]
        known = {n for e in entries for n in crossbinary.name_variants(e.name)}
        covered = set().union(*(s.identifiers for s in siblings if crossbinary.same_arch(s, arch)))
        end = offset + limit
        hint_p = {"truncated": True, "max_symbols": max_symbols, "hint": "导入表扫描已在 max_symbols 处截断；传入 names 精确查询或调大 max_symbols。"} if truncated and wanted is None else {"truncated": truncated}
        return {
            "program_id": program_id, "format": fmt, "group": {"parent_file_id": source["file_id"], "member": source["member"]},
            "siblings": [{"program_id": s.program_id, "member": s.member, "busy": False, "same_arch": crossbinary.same_arch(s, arch)} for s in siblings] + [{**b, "busy": True} for b in busy],
            "imports_total": len(entries), "imports_truncated": truncated, **hint_p,
            "resolved_total": len(resolved), "unresolved_total": len(unresolved), "offset": offset,
            "next_offset": end if end < len(resolved) else None, "resolved": [r.to_json() for r in resolved[offset:end]],
            "unresolved": unresolved if wanted is not None else unresolved[:_UNRESOLVED_SAMPLE],
            "names_not_imported": sorted(n for n in (wanted or ()) if n not in known),
            "linked_libraries_not_open": [lib for lib in linked if not _is_system_library(lib) and crossbinary.library_key(lib) not in covered],
        }

    def _promote_deny_attach(program: Any, hit: security.Hit) -> security.Hit:
        if hit.rule_id != "anti_debug.ptrace" or hit.handle is None or not _is_deny_attach(program, hit.handle):
            return hit
        r = DENY_ATTACH_RULE
        return security.Hit(r.id, r.category, r.severity, r.title, hit.kind, hit.evidence, hit.address, handle=hit.handle)

    def _finding_json(program: Any, hit: security.Hit, *, xref_cache_handle: Any | None = None) -> dict[str, Any]:
        target: Any = None
        if hit.kind == "import":
            refs, addr = _import_references(hit.handle), _address_string(hit.handle.getAddress()) or _address_string(hit.handle.getExternalSpaceAddress())
        else:
            target = _site_address(program, hit.address or 0)
            refs, addr = list(program.getReferenceManager().getReferencesTo(target)), str(target)
        ref_from = _referencing_functions(program, refs)
        if not ref_from and hit.kind != "import" and hit.address is not None and xref_cache_handle is not None:
            try:
                csr_hits = xref_cache_handle.query_to(int(hit.address), limit=_MAX_SITES)
            except Exception:
                csr_hits = []
            if csr_hits:
                ref_from = _referencing_functions(program, [_StaticReference(_site_address(program, int(e.from_addr if hasattr(e, "from_addr") else e[0]))) for e in csr_hits], max_sites=_MAX_SITES)
        sev, conf, detail = denoise_finding(hit.rule_id, hit.severity, hit.evidence, hit.detail, enclosing_symbols=_enclosing_for_hit(program, hit, target), referenced_functions=[s["function"] for s in ref_from if s.get("function")])
        return {"rule": hit.rule_id, "category": hit.category, "severity": sev, "confidence": conf, "title": hit.title, "kind": hit.kind, "evidence": hit.evidence, "address": addr, "detail": detail, "referenced_from": ref_from}

    def security_scan(program_id: str, categories: list[str] | str | None = None, limit: int = 100, offset: int = 0, triage: bool | None = None) -> dict[str, Any]:
        if not 1 <= limit <= 500:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        wanted = None if categories is None else (frozenset(nc) if (nc := normalize_security_categories(categories)) is not None else None)
        program = workspace.get(program_id).getCurrentProgram()
        fmt, cat_key = _format_of(program), (",".join(sorted(wanted)) if wanted is not None else "*")

        def _compute() -> tuple[security.ScanResult, bool, int, int, int]:
            bits = int(fn()) * 8 if callable(fn := getattr(program, "getDefaultPointerSize", None)) else None
            sites = [ImportSite(str(loc.getLabel()), str(loc.getLibraryName()), handle=loc) for loc in _imports(program)]
            img = _load_memory_image(program, workspace=workspace, program_id=program_id)
            imp_hits = [_promote_deny_attach(program, h) for h in security.match_imports(sites, categories=wanted, format_kind=fmt, bits=bits)]
            str_stats, extra_totals = security.ExtractStats(), Counter()
            str_hits = list(security.scan_strings_in_blocks(img.blocks, categories=wanted, include_utf16le="pe" in fmt.lower() or "portable executable" in fmt.lower(), stats=str_stats))
            const_hits = list(security.scan_constants(img.blocks, categories=wanted, per_pattern_cap=security.DEFAULT_PER_RULE_CAP, extra_totals=extra_totals))
            return security.collect([_denoise_hit(program, h) for h in (*imp_hits, *str_hits, *const_hits)], extra_totals=extra_totals), str_stats.truncated, sum(len(b.data) for b in img.blocks), int(getattr(img, "skipped_blocks", 0)), int(getattr(img, "skipped_bytes", 0))

        ca = getattr(workspace, "cached_artifact", None)
        result, strings_trunc, bytes_scanned, skipped_blocks, skipped_bytes = ca(program_id, f"security_scan:{cat_key}", _compute) if callable(ca) else _compute()
        end, page = offset + limit, result.hits[offset : offset + limit]
        by_sev, by_cat, state, warnings = dict(Counter(h.severity for h in result.hits)), dict(Counter(h.category for h in result.hits)), workspace.analysis_state(program_id), []
        if state.get("analysis_profile") is None:
            warnings.append("程序尚未分析：referenced_from 多为空；先 analysis_start 再重新扫描以得到引用它们的函数")
        elif state.get("objc_messages") == "pending":
            warnings.append("程序以 fast 档位分析，Objective-C 消息引用尚未解析（objc_messages=pending）：部分 ObjC 调用点可能缺失；可改用 full 档位分析或按需反编译目标函数")
        if skipped_blocks > 0:
            warnings.append(f"内存扫描预算已满：跳过了 {skipped_blocks} 个内存块（{skipped_bytes} 字节），部分字符串或加密常量可能未扫描")
        if strings_trunc:
            warnings.append(f"提取的可打印字符串达到上限（{security._MAX_STRINGS} 条），后续字符串未扫描")
        xref_handle = _open_xref_cache(workspace, program_id)
        try:
            findings = [_finding_json(program, h, xref_cache_handle=xref_handle) for h in page]
        finally:
            if callable(cf := getattr(xref_handle, "close", None)):
                cf()
        sev_changed = False
        for hit, finding in zip(page, findings):
            if (ns := finding["severity"]) != hit.severity:
                sev_changed = True
                if (oc := by_sev.get(hit.severity, 0)) <= 1:
                    by_sev.pop(hit.severity, None)
                else:
                    by_sev[hit.severity] = oc - 1
                by_sev[ns] = by_sev.get(ns, 0) + 1
        if sev_changed:
            rank = {n: i for i, n in enumerate(SEVERITIES)}
            findings.sort(key=lambda f: (rank.get(f["severity"], len(SEVERITIES)), f["category"], f["rule"]))
        _ = (triage, triage_plugin)
        return {
            "program_id": program_id, "format": fmt, "categories": sorted(wanted) if wanted is not None else list(CATEGORIES),
            "total": len(result.hits), "offset": offset, "next_offset": end if end < len(result.hits) else None,
            "summary": {"by_severity": by_sev, "by_category": by_cat}, "rule_totals": result.totals,
            "per_rule_cap": security.DEFAULT_PER_RULE_CAP, "bytes_scanned": bytes_scanned,
            "memory_truncated": skipped_blocks > 0, "memory_skipped_blocks": skipped_blocks, "memory_skipped_bytes": skipped_bytes,
            "strings_truncated": strings_trunc, "warning": "；".join(warnings) if warnings else None, "findings": findings,
        }

    for name, summary, io, when, fn, scope in (
        ("imports_resolve", "把程序导入的符号对到同一个压缩包里已打开的兄弟程序的导出，用来从应用的调用跳进框架或 .so 的实现。", "输入程序会话、可选 names、limit（1..1000，默认 200）、offset 与 max_symbols（默认 500，最大 20000）；在同压缩包同架构非忙兄弟中查找导出并返回 resolved/unresolved/linked_libraries_not_open；只读。", "跨应用与框架/.so 跟踪调用实现时使用；仅列导入表改用 imports_exports_list。", imports_resolve, "workspace"),
        ("security_scan", "按规则表扫描 Mach-O、ELF 或 PE 程序的安全相关发现，每条带证据地址和引用它的函数。", "输入程序会话、可选 categories、limit（1..500，默认 100）、offset 与可选 triage；扫描导入、字符串与加密常量，经降噪并返回排序后的 findings、summary 与分页信息；只读。", "拿到二进制后做安全分诊决定优先阅读哪些函数；配合 decompile_function 与 memory_read 跟进。", security_scan, "program"),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, annotations=_READ_ONLY, scope=scope))
