"""本地符号加载（PDB/DWARF 零外网）、统一多语言反重整、RTTI/vtable 检查与批量回写工具。"""
from __future__ import annotations

import logging
import os
from pathlib import Path
import re
from typing import Any

from mcp.types import ToolAnnotations

from .. import demangler, linux_syscalls, rtti
from ..files import FileStore, FileStoreError, parse_file_id
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .navigation import ToolInputError

_LOGGER = logging.getLogger(__name__)
_READ_ONLY = ToolAnnotations(readOnlyHint=True)
MAX_SYMBOL_FILE_BYTES = 512 * 1024 * 1024
_MAX_DEMANGLE_NAMES = demangler.MAX_DEMANGLE_NAMES
_MAX_APPLY_LIMIT = 5000
_SYMBOL_KINDS = frozenset({"auto", "pdb", "dwarf"})
_RECOVERED_SOURCES = frozenset({"go", "rtti", "syscalls", "fid"})
_SPLIT_DWARF_SUFFIXES = (".dwo", ".dwp")
PDB_UNIVERSAL_ANALYZER_NAME = "PDB Universal"
PDB_UNIVERSAL_ANALYZER_CLASS = "ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer"
DWARF_ANALYZER_NAME = "DWARF"
DWARF_ANALYZER_CLASS = "ghidra.app.plugin.core.analysis.DWARFAnalyzer"
_PDB_MAGICS = (b"Microsoft C/C++ MSF 7.00\r\n", b"Microsoft C/C++ program database 2.00\r\n")
_MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
_DEFAULT_FUNC_PREFIXES = ("FUN_", "thunk_FUN_", "sub_", "LAB_", "DAT_")
_SYSCALL_MNEMONICS = frozenset({"svc", "syscall", "ecall", "swi"})
_CONTROL_FLOW_MNEMONICS = frozenset("call callq ret retn retq iret iretq jmp bl blr blx br bx b cbz cbnz tbz tbnz jal jalr".split())
_GO_SYMBOL_RE = re.compile(r"^(?:main|runtime|sync|net|os|crypto|syscall|fmt|reflect|go)\.[A-Za-z0-9_.*()/]+$")
_FID_COMMENT_RE = re.compile(r"(?:FID|Function ID|Library Match)\s*[:=]\s*([A-Za-z_][A-Za-z0-9_:.$@]*)", re.IGNORECASE)
_SYSCALL_IMM_RE = re.compile(r"(?:x8|w8|eax|rax|r7)\s*,\s*(?:#)?(0x[0-9a-fA-F]+|\d+)")

def _user_defined_source() -> Any:
    try:
        from ghidra.program.model.symbol import SourceType
        return SourceType.USER_DEFINED
    except ImportError:
        return "USER_DEFINED"

def _comment_type(kind: str) -> Any:
    try:
        from ghidra.program.model.listing import CommentType
        return getattr(CommentType, kind.upper())
    except ImportError:
        return kind.upper()

def _detect_symbol_kind(name: str, blob_path: Path) -> str | None:
    lower = name.lower()
    if lower.endswith(".pdb"):
        return "pdb"
    if lower.endswith((".debug", ".dsym", ".elf", ".so", ".o", ".dwarf")):
        return "dwarf"
    try:
        with blob_path.open("rb") as s:
            header = s.read(48)
    except OSError as error:
        _LOGGER.warning("无法读取符号文件头（%s）：%s", blob_path, error)
        return None
    if any(header.startswith(m) for m in _PDB_MAGICS):
        return "pdb"
    return "dwarf" if header.startswith(b"\x7fELF") or any(header.startswith(m) for m in _MACHO_MAGICS) else None

def _import_first(*qualified_names: str) -> Any | None:
    for mod_name in qualified_names:
        pkg, _, cls = mod_name.rpartition(".")
        try:
            return getattr(__import__(pkg, fromlist=[cls]), cls)
        except Exception:
            continue
    return None

def _invoke_disable_calls(target: Any | None, label: str, calls: tuple[tuple[str, tuple[Any, ...]], ...], actions: list[str]) -> None:
    if target is None:
        return
    for method_name, args in calls:
        if callable(fn := getattr(target, method_name, None)):
            try:
                fn(*args)
                actions.append(f"{label}.{method_name}")
            except Exception:
                _LOGGER.debug("调用 %s.%s 失败", label, method_name, exc_info=True)

def _disable_analyzer_options(program: Any | None, option_names: tuple[str, ...], actions: list[str]) -> None:
    if program is None or not callable(getattr(program, "getOptions", None)):
        return
    try:
        opts = program.getOptions("Analyzers")
        if opts is None or not callable(getattr(opts, "setBoolean", None)):
            return
        contains = getattr(opts, "contains", None)
        for opt in option_names:
            if not callable(contains) or contains(opt):
                opts.setBoolean(opt, False)
                actions.append(f"program_option:{opt}=False")
    except Exception:
        _LOGGER.debug("禁用程序分析器远程选项失败", exc_info=True)

def _clear_pdb_remote_servers(program: Any | None, *, pdb_plugin: Any | None = None, symbol_server_service: Any | None = None) -> list[str]:
    actions: list[str] = []
    _invoke_disable_calls(
        pdb_plugin if pdb_plugin is not None else _import_first("pdb.PdbPlugin", "ghidra.app.plugin.core.analysis.PdbPlugin"),
        "pdb_plugin", (("saveSymbolServerServiceConfig", (None,)), ("setSymbolServerService", (None,)), ("clearSymbolServers", ())), actions,
    )
    _invoke_disable_calls(
        symbol_server_service if symbol_server_service is not None else _import_first("pdb.symbolserver.SymbolServerService"),
        "symbol_server_service", (("setSymbolServers", ([],)), ("clearRemoteServers", ()), ("disableRemoteSearch", ())), actions,
    )
    for k in ("_NT_SYMBOL_PATH", "GHIDRA_PDB_SYMBOL_SERVERS"):
        if os.environ.get(k):
            os.environ[k] = ""
            actions.append(f"env.clear:{k}")
    _disable_analyzer_options(program, (f"{PDB_UNIVERSAL_ANALYZER_NAME}.Allow Remote Access", f"{PDB_UNIVERSAL_ANALYZER_NAME}.Search All"), actions)
    return actions

def _disable_dwarf_debuginfod(program: Any | None, *, dwarf_debuginfod: Any | None = None, external_debug_service: Any | None = None) -> list[str]:
    actions: list[str] = ["env.clear:DEBUGINFOD_URLS"]
    os.environ["DEBUGINFOD_URLS"] = ""
    try:
        from java.lang import System
        System.setProperty("DEBUGINFOD_URLS", "")
        actions.append("jvm.setProperty:DEBUGINFOD_URLS=")
    except Exception:
        pass
    _invoke_disable_calls(
        dwarf_debuginfod if dwarf_debuginfod is not None else _import_first(
            "ghidra.app.util.bin.format.dwarf.external.DebugInfoDProvider",
            "ghidra.app.util.bin.format.dwarf.external.HttpDebugInfoDProvider",
        ),
        "dwarf_debuginfod", (("setEnabled", (False,)), ("setUrls", ([],)), ("clear", ())), actions,
    )
    _invoke_disable_calls(
        external_debug_service if external_debug_service is not None else _import_first("ghidra.app.util.bin.format.dwarf.external.ExternalDebugFilesService"),
        "external_debug_service", (("setSearchLocations", ([],)), ("disableRemoteProviders", ()), ("clearRemoteSearchLocations", ())), actions,
    )
    _disable_analyzer_options(program, (f"{DWARF_ANALYZER_NAME}.Enable debuginfod", f"{DWARF_ANALYZER_NAME}.Allow Remote Debug Info"), actions)
    return actions

def disable_remote_symbol_servers(
    program: Any | None = None, *, pdb_plugin: Any | None = None, symbol_server_service: Any | None = None,
    dwarf_debuginfod: Any | None = None, external_debug_service: Any | None = None,
) -> dict[str, object]:
    return {
        "pdb_remote_disabled": True, "dwarf_debuginfod_disabled": True,
        "pdb_actions": _clear_pdb_remote_servers(program, pdb_plugin=pdb_plugin, symbol_server_service=symbol_server_service),
        "dwarf_actions": _disable_dwarf_debuginfod(program, dwarf_debuginfod=dwarf_debuginfod, external_debug_service=external_debug_service),
    }

def _create_pdb_universal_analyzer() -> Any:
    from ghidra.app.plugin.core.analysis import PdbUniversalAnalyzer
    analyzer = PdbUniversalAnalyzer()
    if type(analyzer).__name__ == "PdbAnalyzer":
        raise RuntimeError("禁止使用旧版 PdbAnalyzer，必须使用纯 Java PdbUniversalAnalyzer")
    return analyzer

def _create_dwarf_analyzer() -> Any:
    from ghidra.app.plugin.core.analysis import DWARFAnalyzer
    return DWARFAnalyzer()

def _create_message_log() -> Any:
    try:
        from ghidra.app.util.importer import MessageLog
        return MessageLog()
    except ImportError:
        class _FallbackLog:
            def __init__(self) -> None:
                self._lines: list[str] = []
            def appendMsg(self, text: str) -> None:
                self._lines.append(str(text))
            def __str__(self) -> str:
                return "\n".join(self._lines)
        return _FallbackLog()

def _configure_local_symbol(program: Any, analyzer: Any, local_path: Path, kind: str) -> None:
    pstr = str(local_path)
    if callable(getattr(program, "getOptions", None)):
        if kind == "pdb":
            try:
                if (info := program.getOptions("Program Information")) is not None and callable(getattr(info, "setBoolean", None)):
                    info.setBoolean("PDB Loaded", False)
            except Exception:
                pass
        try:
            if (opts := program.getOptions("Analyzers")) is not None:
                if callable(getattr(opts, "setString", None)):
                    key = f"{PDB_UNIVERSAL_ANALYZER_NAME}.PDB File" if kind == "pdb" else f"{DWARF_ANALYZER_NAME}.External Debug File"
                    opts.setString(key, pstr)
                if kind == "pdb" and callable(getattr(opts, "setBoolean", None)):
                    opts.setBoolean(f"{PDB_UNIVERSAL_ANALYZER_NAME}.Allow Remote Access", False)
        except Exception:
            pass
    if callable(setter := getattr(analyzer, "setPdbFile" if kind == "pdb" else "setExternalDebugFile", None)):
        setter(local_path)

def _persist_invalidation(workspace: ProgramWorkspace, program_id: str) -> None:
    try:
        workspace.save(program_id, preserve_search_index=False, preserve_memory_mirror=True)
    except TypeError:
        workspace.save(program_id)

def _run_symbol_analyzer(
    workspace: ProgramWorkspace, program_id: str, program: Any, *, kind: str, local_path: Path, timeout_seconds: int
) -> tuple[str, bool, str]:
    if kind == "pdb":
        analyzer, analyzer_name, tx_desc = _create_pdb_universal_analyzer(), PDB_UNIVERSAL_ANALYZER_NAME, "Load local PDB symbols"
        if type(analyzer).__name__ == "PdbAnalyzer":
            raise RuntimeError("禁止使用旧版 PdbAnalyzer，必须使用纯 Java PdbUniversalAnalyzer")
    else:
        analyzer, analyzer_name, tx_desc = _create_dwarf_analyzer(), DWARF_ANALYZER_NAME, "Load local DWARF symbols"
    _configure_local_symbol(program, analyzer, local_path, kind)
    pyghidra_mod = getattr(getattr(workspace, "runtime", None), "pyghidra", None)
    monitor = pyghidra_mod.task_monitor(timeout_seconds) if pyghidra_mod is not None and callable(getattr(pyghidra_mod, "task_monitor", None)) else None
    msg_log, applied = _create_message_log(), False
    try:
        with program_transaction(program, tx_desc, persist=lambda: _persist_invalidation(workspace, program_id)):
            addr_set = program.getMemory() if callable(getattr(program, "getMemory", None)) else None
            applied = bool(analyzer.added(program, addr_set, monitor, msg_log))
    finally:
        if monitor is not None and callable(getattr(monitor, "cancel", None)):
            monitor.cancel()
    return analyzer_name, applied, str(msg_log).strip()

def _is_default_name(name: str) -> bool:
    return not name or name.startswith(_DEFAULT_FUNC_PREFIXES)

def _iter_functions(program: Any) -> list[Any]:
    fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
    return list(gf(True)) if fm is not None and callable(gf := getattr(fm, "getFunctions", None)) else []

def _collect_rtti_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    extracted = rtti.extract_rtti_classes(program, limit=limit, offset=0, include_vtable_methods=True)
    proposals: list[dict[str, object]] = []
    seen: set[str] = set()
    for cls in extracted.get("classes", []):
        if not isinstance(cls, dict) or not (cls_name := str(cls.get("name") or "").strip()):
            continue
        for method in cls.get("methods", []):
            if len(proposals) >= limit:
                return proposals
            if not isinstance(method, dict) or not (addr := str(method.get("target_address") or "")) or addr in seen:
                continue
            cur_name, demangled, idx = str(method.get("name") or ""), method.get("demangled"), method.get("index", 0)
            if _is_default_name(cur_name):
                seen.add(addr)
                proposals.append({"action": "rename_function", "address": addr, "old_name": cur_name, "new_name": f"{cls_name}::vfunc_{idx}", "reason": f"RTTI vtable slot {idx} of {cls_name}"})
            elif isinstance(demangled, str) and demangled and demangled != cur_name:
                seen.add(addr)
                proposals.append({"action": "set_comment", "address": addr, "comment_kind": "plate", "comment": f"RTTI {cls_name}::vtable[{idx}] -> {demangled}", "reason": f"Demangled RTTI vtable method for {cls_name}"})
    return proposals

def _collect_go_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    sym_table = program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    get_syms = getattr(sym_table, "getSymbols", None) if sym_table is not None else None
    proposals: list[dict[str, object]] = []
    for fn in _iter_functions(program):
        if len(proposals) >= limit:
            break
        old_name = str(fn.getName())
        if not _is_default_name(old_name) or not callable(get_syms):
            continue
        entry = fn.getEntryPoint()
        if (rec := next((c for s in get_syms(entry) if (c := str(s.getName())) != old_name and _GO_SYMBOL_RE.match(c)), None)) is not None:
            proposals.append({"action": "rename_function", "address": str(entry), "old_name": old_name, "new_name": rec, "reason": "Go symbol table recovery"})
    return proposals

def _is_control_flow_boundary(insn: Any, mnemonic: str) -> bool:
    if callable(ff := getattr(insn, "getFlowType", None)):
        try:
            if (flow := ff()) is not None and any(callable(f := getattr(flow, a, None)) and f() for a in ("isCall", "isJump", "isConditional", "isTerminal")):
                return True
        except Exception:
            pass
    if mnemonic in _CONTROL_FLOW_MNEMONICS or (mnemonic.startswith(("j", "b.")) and mnemonic != "jcxz"):
        return True
    return mnemonic in linux_syscalls._BARRIER_MNEMONICS and mnemonic not in _SYSCALL_MNEMONICS

def _collect_syscall_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    listing = lf() if callable(lf := getattr(program, "getListing", None)) else None
    if listing is None or not callable(get_insns := getattr(listing, "getInstructions", None)):
        return []
    arch = linux_syscalls.detect_arch(program)
    eff_arch = "x86_64" if arch == "unknown" else arch
    fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
    get_fn = getattr(fm, "getFunctionContaining", None) if fm is not None else None
    proposals, last_fn_key, last_imm = [], None, None
    for insn in get_insns(True):
        if len(proposals) >= limit:
            break
        if callable(get_fn):
            try:
                fn = get_fn(insn.getAddress())
                fn_key = str(fn.getEntryPoint()) if fn is not None else None
            except Exception:
                fn_key = None
            if fn_key != last_fn_key:
                last_imm, last_fn_key = None, fn_key
        mnemonic, text = str(insn.getMnemonicString()).lower(), str(insn)
        if mnemonic in _SYSCALL_MNEMONICS or (mnemonic == "int" and "0x80" in text.lower()):
            if last_imm is not None:
                meta = linux_syscalls.lookup_syscall(eff_arch, last_imm)
                comment = f"syscall #{last_imm} ({str(meta['name']) if meta and meta.get('name') else f'sys_{last_imm}'})"
            else:
                comment = f"direct syscall ({mnemonic})"
            proposals.append({"action": "set_comment", "address": str(insn.getAddress()), "comment_kind": "eol", "comment": comment, "reason": "Syscall instruction annotation"})
            last_imm = None
        elif _is_control_flow_boundary(insn, mnemonic):
            last_imm = None
        elif mnemonic in {"mov", "movz", "ldi"} and (m := _SYSCALL_IMM_RE.search(text)) is not None:
            last_imm = int(m.group(1), 0)
    return proposals

def _collect_fid_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    listing = program.getListing() if callable(getattr(program, "getListing", None)) else None
    sym_table = program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    plate_type, proposals = _comment_type("plate"), []
    for fn in _iter_functions(program):
        if len(proposals) >= limit:
            break
        old_name = str(fn.getName())
        if not _is_default_name(old_name):
            continue
        entry, cand = fn.getEntryPoint(), None
        if listing is not None and callable(getattr(listing, "getComment", None)):
            if isinstance(plate := listing.getComment(plate_type, entry), str) and (m := _FID_COMMENT_RE.search(plate)) is not None:
                cand = m.group(1)
        if cand is None and sym_table is not None and callable(getattr(sym_table, "getSymbols", None)):
            cand = next((sn for s in sym_table.getSymbols(entry) if (sn := str(s.getName())) != old_name and not _is_default_name(sn)), None)
        if cand is not None:
            proposals.append({"action": "rename_function", "address": str(entry), "old_name": old_name, "new_name": cand, "reason": "FID library function match"})
    return proposals

_PROPOSAL_COLLECTORS = {"rtti": _collect_rtti_proposals, "go": _collect_go_proposals, "syscalls": _collect_syscall_proposals, "fid": _collect_fid_proposals}

def register_symbol_tools(registry: ToolRegistry, workspace: ProgramWorkspace, store: FileStore | None = None) -> None:
    def program_load_symbols(program_id: str, file_id: str, kind: str = "auto", timeout_seconds: int = 300) -> dict[str, object]:
        resolved_store = store if store is not None else getattr(workspace, "file_store", None)
        if resolved_store is None:
            raise ToolInputError("当前服务未配置文件存储，无法按 file_id 加载外部符号")
        norm_kind = kind.strip().lower()
        if norm_kind not in _SYMBOL_KINDS:
            raise ToolInputError("kind 必须是 auto、pdb 或 dwarf")
        if not 1 <= int(timeout_seconds) <= 3600:
            raise ToolInputError("timeout_seconds 必须在 1 到 3600 之间")
        try:
            stored = resolved_store.get(parse_file_id(file_id))
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        if stored.name.lower().endswith(_SPLIT_DWARF_SUFFIXES):
            raise ToolInputError("不支持 split DWARF（.dwo/.dwp）调试文件，请先合并为完整 DWARF/ELF 或提供 PDB")
        blob_path = resolved_store.blob_path(stored.file_id)
        try:
            actual_size = blob_path.stat().st_size
        except OSError as error:
            _LOGGER.warning("符号文件不可访问（%s）：%s", blob_path, error)
            raise ToolInputError("符号文件不存在或不可读取") from error
        if stored.size_bytes > MAX_SYMBOL_FILE_BYTES or actual_size > MAX_SYMBOL_FILE_BYTES:
            raise ToolInputError("符号文件超过 512 MiB 上限")
        eff_kind = _detect_symbol_kind(stored.name, blob_path) if norm_kind == "auto" else norm_kind
        if eff_kind not in {"pdb", "dwarf"}:
            raise ToolInputError("无法识别符号文件类型，请显式指定 kind 为 pdb 或 dwarf")
        program = workspace.get(program_id).getCurrentProgram()
        net_state = disable_remote_symbol_servers(program)
        analyzer_name, applied, log_text = _run_symbol_analyzer(workspace, program_id, program, kind=eff_kind, local_path=blob_path, timeout_seconds=int(timeout_seconds))
        return {
            "program_id": program_id, "file_id": stored.file_id, "file_name": stored.name,
            "symbols_sha256": stored.sha256, "kind": eff_kind, "analyzer": analyzer_name,
            "network_disabled": net_state, "applied": applied, "log": log_text, "caches_invalidated": True,
        }

    def demangle_symbols(names: list[str], scheme: str = "auto") -> dict[str, object]:
        if not isinstance(names, list) or not 1 <= len(names) <= _MAX_DEMANGLE_NAMES:
            raise ToolInputError(f"names 必须包含 1 到 {_MAX_DEMANGLE_NAMES} 个名称")
        if not all(isinstance(x, str) for x in names):
            raise ToolInputError("names 只能包含字符串")
        norm = scheme.strip().lower()
        if norm not in demangler.SCHEMES:
            raise ToolInputError("scheme 必须是 auto、swift、msvc、itanium 或 rust")
        results = demangler.demangle_names(names, scheme=norm)
        return {"scheme": norm, "count": len(results), "results": results}

    def rtti_classes(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0,
        include_vtable_methods: bool = True, max_methods: int = 64,
    ) -> dict[str, object]:
        if not 1 <= int(limit) <= 500:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if int(offset) < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= int(max_methods) <= 512:
            raise ToolInputError("max_methods 必须在 1 到 512 之间")
        return rtti.extract_rtti_classes(
            workspace.get(program_id).getCurrentProgram(), contains=contains, limit=int(limit),
            offset=int(offset), include_vtable_methods=bool(include_vtable_methods), max_methods=int(max_methods),
        )

    def apply_recovered(program_id: str, source: str, dry_run: bool = True, limit: int = 500) -> dict[str, object]:
        norm = source.strip().lower()
        if norm not in _RECOVERED_SOURCES:
            raise ToolInputError("source 必须是 go、rtti、syscalls 或 fid")
        if not 1 <= int(limit) <= _MAX_APPLY_LIMIT:
            raise ToolInputError("limit 必须在 1 到 5000 之间")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        proposals = _PROPOSAL_COLLECTORS[norm](program, int(limit))
        if dry_run:
            return {"program_id": program_id, "source": norm, "dry_run": True, "proposed_count": len(proposals), "applied_count": 0, "skipped_count": 0, "proposals": proposals}
        results, applied, skipped = [], 0, 0
        user_src = _user_defined_source()
        listing = program.getListing() if callable(getattr(program, "getListing", None)) else None
        with program_transaction(program, f"Apply recovered {norm}", persist=lambda: _persist_invalidation(workspace, program_id)):
            for p in proposals:
                action, resolved = str(p["action"]), api.toAddr(str(p["address"]))
                if resolved is None:
                    skipped += 1
                    results.append({**p, "status": "skipped", "detail": "地址无法解析"})
                elif action == "rename_function":
                    if (fn := api.getFunctionAt(resolved)) is None:
                        skipped += 1
                        results.append({**p, "status": "skipped", "detail": "地址无函数"})
                    else:
                        fn.setName(str(p["new_name"]), user_src)
                        applied += 1
                        results.append({**p, "status": "applied"})
                elif action == "set_comment":
                    if listing is None:
                        skipped += 1
                        results.append({**p, "status": "skipped", "detail": "程序无 listing"})
                    else:
                        listing.setComment(resolved, _comment_type(str(p.get("comment_kind", "eol"))), str(p["comment"]))
                        applied += 1
                        results.append({**p, "status": "applied"})
                else:
                    skipped += 1
                    results.append({**p, "status": "skipped", "detail": "未知动作"})
        return {"program_id": program_id, "source": norm, "dry_run": False, "proposed_count": len(proposals), "applied_count": applied, "skipped_count": skipped, "results": results}

    for name, summary, io, when, fn, kw in (
        ("program_load_symbols", "从已上传的本地符号文件（PDB 或 DWARF）为已打开程序加载调试符号，全程零外网访问。", "输入程序会话标识、file_id、可选 kind（auto/pdb/dwarf）与 timeout_seconds；拒绝 .dwo/.dwp 与超 512 MiB 文件，禁用远程符号后单事务加载并失效缓存。", "需要恢复本地 PDB 或分离 DWARF 函数名与类型时调用。", program_load_symbols, {}),
        ("demangle_symbols", "统一批量还原 Swift、MSVC、Itanium C++ 与 Rust 重整符号（最多 500 条）。", "输入 1..500 个重整名与可选 scheme；返回同序还原列表；只读。", "一次性批量还原跨语言重整符号名时调用。", demangle_symbols, {"annotations": _READ_ONLY, "execution_lane": "control"}),
        ("rtti_classes", "从 Ghidra 重定位后的程序内存与符号表提取 MSVC / Itanium C++ RTTI 类与虚表方法。", "输入程序会话标识、可选 contains、分页参数与虚表开关；只读。", "逆向 C++ 二进制恢复类层次与虚表分发目标时调用。", rtti_classes, {"annotations": _READ_ONLY}),
        ("apply_recovered", "将自动恢复的符号与注释（go/rtti/syscalls/fid）预览或批量回写到程序。", "输入程序会话标识、source、dry_run（默认 true）与 limit；dry_run=false 单事务写入并保存。", "先 dry_run=true 审查候选改动，再批量落盘。", apply_recovered, {}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, **kw))
