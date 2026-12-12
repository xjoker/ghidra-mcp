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

# 常见直觉同义词 -> 规范 security_scan 分类（支持一对多，如 "crypto" -> crypto_constants + weak_crypto）。
SECURITY_CATEGORY_ALIASES: dict[str, tuple[str, ...]] = {
    # anti_debug
    "antidebug": ("anti_debug",),
    "anti_debugging": ("anti_debug",),
    "debugger": ("anti_debug",),
    "debug": ("anti_debug",),
    # environment_detection
    "jailbreak": ("environment_detection",),
    "jailbreak_detection": ("environment_detection",),
    "root": ("environment_detection",),
    "root_detection": ("environment_detection",),
    "anti_vm": ("environment_detection",),
    "anti_tamper": ("environment_detection",),
    "emulator": ("environment_detection",),
    "sandbox": ("environment_detection",),
    "env": ("environment_detection",),
    "env_detection": ("environment_detection",),
    "environment": ("environment_detection",),
    # dynamic_loading
    "dlopen": ("dynamic_loading",),
    "dynamic": ("dynamic_loading",),
    "dynamic_load": ("dynamic_loading",),
    "code_loading": ("dynamic_loading",),
    "reflection": ("dynamic_loading",),
    # process_injection
    "injection": ("process_injection",),
    "inject": ("process_injection",),
    "proc_injection": ("process_injection",),
    # persistence
    "persist": ("persistence",),
    "autostart": ("persistence",),
    "startup": ("persistence",),
    "launchd": ("persistence",),
    "registry_persistence": ("persistence",),
    # crypto_constants / weak_crypto
    "crypto": ("crypto_constants", "weak_crypto"),
    "cryptography": ("crypto_constants", "weak_crypto"),
    "encryption": ("crypto_constants", "weak_crypto"),
    "cipher": ("crypto_constants", "weak_crypto"),
    "ciphers": ("crypto_constants", "weak_crypto"),
    "crypto_const": ("crypto_constants",),
    "crypto_consts": ("crypto_constants",),
    "constants": ("crypto_constants",),
    "sbox": ("crypto_constants",),
    "cipher_constants": ("crypto_constants",),
    "weak_algorithms": ("weak_crypto",),
    "weak_algorithm": ("weak_crypto",),
    "weak_cipher": ("weak_crypto",),
    "weak_ciphers": ("weak_crypto",),
    "weak_hash": ("weak_crypto",),
    "broken_crypto": ("weak_crypto",),
    "deprecated_crypto": ("weak_crypto",),
    # tls_trust
    "tls": ("tls_trust",),
    "ssl": ("tls_trust",),
    "tls_pinning": ("tls_trust",),
    "ssl_pinning": ("tls_trust",),
    "cert": ("tls_trust",),
    "certs": ("tls_trust",),
    "certificate": ("tls_trust",),
    "certificates": ("tls_trust",),
    "cert_pinning": ("tls_trust",),
    "trust": ("tls_trust",),
    # unsafe_api
    "unsafe": ("unsafe_api",),
    "unsafe_apis": ("unsafe_api",),
    "unsafe_functions": ("unsafe_api",),
    "memory_safety": ("unsafe_api",),
    "buffer_overflow": ("unsafe_api",),
    "dangerous_api": ("unsafe_api",),
    "dangerous_apis": ("unsafe_api",),
    # network_endpoints
    "urls": ("network_endpoints",),
    "url": ("network_endpoints",),
    "network": ("network_endpoints",),
    "endpoints": ("network_endpoints",),
    "endpoint": ("network_endpoints",),
    "domains": ("network_endpoints",),
    "domain": ("network_endpoints",),
    "ips": ("network_endpoints",),
    "ip": ("network_endpoints",),
    "http": ("network_endpoints",),
    "c2": ("network_endpoints",),
    # secrets
    "keys": ("secrets",),
    "key": ("secrets",),
    "secret": ("secrets",),
    "credentials": ("secrets",),
    "credential": ("secrets",),
    "creds": ("secrets",),
    "tokens": ("secrets",),
    "token": ("secrets",),
    "passwords": ("secrets",),
    "password": ("secrets",),
    "hardcoded_secrets": ("secrets",),
    "hardcoded_keys": ("secrets",),
    "api_keys": ("secrets",),
    "api_key": ("secrets",),
    "private_keys": ("secrets",),
    "private_key": ("secrets",),
}


def normalize_security_categories(categories: list[str] | None) -> list[str] | None:
    """将 security_scan 的分类列表规范化为有效分类（支持常见同义词与去重）。"""

    if categories is None:
        return None
    if not categories:
        available = ", ".join(CATEGORIES)
        raise ToolInputError(f"categories 不能为空；有效分类：{available}")
    normalized: list[str] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for raw in categories:
        text = str(raw).strip()
        key = text.lower().replace("-", "_").replace(" ", "_")
        if key in _VALID_CATEGORIES:
            targets: tuple[str, ...] = (key,)
        elif key in SECURITY_CATEGORY_ALIASES:
            targets = SECURITY_CATEGORY_ALIASES[key]
        else:
            if text not in unknown:
                unknown.append(text)
            continue
        for cat in targets:
            if cat not in seen:
                seen.add(cat)
                normalized.append(cat)
    if unknown:
        value = ", ".join(unknown)
        available = ", ".join(CATEGORIES)
        raise ToolInputError(f"未知 categories：{value}；有效分类：{available}")
    return normalized


_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
_MAX_IMPORTS = 20_000
_MAX_NAMES = 1000
_UNRESOLVED_SAMPLE = 50
_MAX_SITES = 5
_MAX_DENY_ATTACH_SITES = 256
_SITE_DEPTH = (
    8  # 字符串 -> CFString 结构体 -> 常量数组的元素槽 -> 数组 -> 函数；链上每一跳是一层数据
)
_ARGUMENT_WINDOW = 6
# 没人引用的数据项往前退的上限：指针数组的元素退到数组头，ObjC 字面量对象的字段退到对象头。
_ARRAY_SLOTS_BACK = 256
_LITERAL_SLOTS_BACK = 4
_OBJC_LITERAL_BLOCK = re.compile(
    r"(^|\.)__objc_(arrayobj|dictobj|setobj|intobj|floatobj|doubleobj)$"
)
# 这些库是系统自带，不会在应用包里；linked_libraries_not_open 不提示它们。
_SYSTEM_LIBRARY_PREFIXES = ("/usr/lib/", "/System/", "/Library/")
_SYSTEM_SO = frozenset(
    {
        "libc.so",
        "libm.so",
        "libdl.so",
        "liblog.so",
        "libz.so",
        "libandroid.so",
        "libstdc++.so",
        "libjnigraphics.so",
        "libvulkan.so",
        "libegl.so",
        "libopensles.so",
        "libmediandk.so",
        "libnativewindow.so",
        "libgles.so",
    }
)
_SYSTEM_DLL_PREFIXES = ("api-ms-win-", "ext-ms-win-")
_SYSTEM_DLL = frozenset(
    {
        "kernel32.dll",
        "kernelbase.dll",
        "ntdll.dll",
        "user32.dll",
        "gdi32.dll",
        "advapi32.dll",
        "shell32.dll",
        "ole32.dll",
        "oleaut32.dll",
        "ws2_32.dll",
        "winhttp.dll",
        "wininet.dll",
        "crypt32.dll",
        "bcrypt.dll",
        "msvcrt.dll",
        "ucrtbase.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "comctl32.dll",
        "comdlg32.dll",
        "shlwapi.dll",
        "rpcrt4.dll",
        "secur32.dll",
        "psapi.dll",
        "dbghelp.dll",
        "version.dll",
        "iphlpapi.dll",
        "netapi32.dll",
        "userenv.dll",
        "wtsapi32.dll",
        "imm32.dll",
        "setupapi.dll",
        "winmm.dll",
        "mpr.dll",
        "dnsapi.dll",
        "cfgmgr32.dll",
        "powrprof.dll",
        "uxtheme.dll",
        "dwmapi.dll",
        "dxgi.dll",
        "d3d11.dll",
        "opengl32.dll",
    }
)


# ---- 公共：程序格式与会话分组 ------------------------------------------------------------------


def _format_of(program: Any) -> str:
    executable_format = str(program.getExecutableFormat())
    if "Mach-O" in executable_format or executable_format == _DYLD_COMPONENT_FORMAT:
        return "macho"
    if "ELF" in executable_format:
        return "elf"
    if "Portable Executable (PE)" in executable_format or executable_format == "PE":
        return "pe"
    raise ToolInputError("只支持 Mach-O、ELF 与 PE 程序；当前程序是另一种格式")


def _address_string(address: Any) -> str | None:
    return None if address is None else str(address)


def _imports(program: Any) -> Iterator[Any]:
    manager = program.getExternalManager()
    for library in manager.getExternalLibraryNames():
        yield from manager.getExternalLocations(str(library))


def _linked_libraries(program: Any, format_name: str) -> list[str]:
    if format_name == "elf":
        try:
            return [str(item) for item in _read_elf(program, 1).info["needed"]]
        except Exception:  # noqa: BLE001 - 读不到 ELF 头时放弃这条附加信息
            return []
    if format_name == "pe":
        try:
            manager = program.getExternalManager()
            return [
                str(name)
                for name in manager.getExternalLibraryNames()
                if crossbinary.library_key(str(name)) is not None
            ]
        except Exception:  # noqa: BLE001 - 外部库表不可读时放弃这条附加信息
            return []
    try:
        with _open_macho_header(program) as header:
            return [
                str(command.getDynamicLibrary().getName().getString())
                for command in header.getLoadCommands()
                if int(command.getCommandType()) & 0xFFFFFFFF in macho.DYLIB_KINDS
            ]
    except Exception:  # noqa: BLE001 - 没有原始文件字节时放弃这条附加信息
        return []


def _is_system_library(library: str) -> bool:
    key = crossbinary.library_key(library)
    return (
        library.startswith(_SYSTEM_LIBRARY_PREFIXES)
        or key in _SYSTEM_SO
        or (key is not None and (key in _SYSTEM_DLL or key.startswith(_SYSTEM_DLL_PREFIXES)))
    )


# ---- 调用点 -------------------------------------------------------------------------------------


def _referencing_functions(
    program: Any, references: list[Any], *, max_sites: int = _MAX_SITES
) -> list[dict[str, str]]:
    """从一批引用出发找到真正调用它们的函数：穿过 thunk（桩）与数据槽（GOT、CFString）。"""

    functions = program.getFunctionManager()
    manager = program.getReferenceManager()
    listing = program.getListing()
    seen: set[str] = set()
    found: list[dict[str, str]] = []
    frontier = [(references, _SITE_DEPTH)]
    while frontier and len(found) < max_sites:
        batch, depth = frontier.pop(0)
        for reference in batch:
            origin = reference.getFromAddress()
            key = str(origin)
            if key in seen:
                continue
            seen.add(key)
            function = functions.getFunctionContaining(origin)
            if function is not None and not function.isThunk():
                found.append(
                    {
                        "address": key,
                        "function": str(function.getName()),
                        "entry": str(function.getEntryPoint()),
                    }
                )
            elif depth > 1:
                if function is not None:
                    target = function.getEntryPoint()
                else:
                    target = _referenced_head(program, listing, manager, origin)
                frontier.append((list(manager.getReferencesTo(target)), depth - 1))
            if len(found) >= max_sites:
                break
    return found


def _referenced_head(program: Any, listing: Any, manager: Any, origin: Any) -> Any:
    """origin 所在数据项的起点；它没人引用时，往前找被引用的数组头或对象头。

    代码只引用指针数组的起点，不引用第 n 个元素槽；常量 NSArray 的 objects 字段也只被
    对象头的引用间接带到。所以从元素槽沿连续的指针往前退，从 __objc_arrayobj 等字面量
    对象的字段往前退几个指针宽度，停在第一个有引用的地址。其他数据不退，免得一个没人用的
    CFString 借走前一个字符串的调用者。
    """

    data = listing.getDataContaining(origin)
    if data is None:
        return origin
    head = data.getMinAddress()
    if manager.hasReferencesTo(head):
        return head
    block = program.getMemory().getBlock(head)
    if block is None:
        return head
    literal = _OBJC_LITERAL_BLOCK.search(str(block.getName())) is not None
    if not literal and not data.isPointer():
        return head
    width = program.getDefaultPointerSize()
    candidate = head
    for _ in range(_LITERAL_SLOTS_BACK if literal else _ARRAY_SLOTS_BACK):
        try:
            candidate = candidate.subtractNoWrap(width)
        except Exception:  # noqa: BLE001 - 地址空间起点，Ghidra 抛 AddressOverflowException
            return head
        if not block.contains(candidate):
            return head
        if not literal:
            slot = listing.getDataAt(candidate)
            if slot is None or not slot.isPointer():
                return head
        if manager.hasReferencesTo(candidate):
            return candidate
    return head


def _import_references(location: Any) -> list[Any]:
    symbol = location.getSymbol()
    return [] if symbol is None else list(symbol.getReferences())


def _instruction_texts_before(program: Any, address: Any) -> list[str]:
    listing = program.getListing()
    texts: list[str] = []
    cursor = listing.getInstructionAt(address)
    for _ in range(_ARGUMENT_WINDOW):
        cursor = None if cursor is None else cursor.getPrevious()
        if cursor is None:
            break
        texts.append(str(cursor))
    return texts


def _is_deny_attach(program: Any, location: Any) -> bool:
    return any(
        security.loads_pt_deny_attach(
            _instruction_texts_before(
                program, program.getAddressFactory().getAddress(site["address"])
            )
        )
        for site in _referencing_functions(
            program, _import_references(location), max_sites=_MAX_DENY_ATTACH_SITES
        )
    )


class _StaticReference:
    """将 CSR xref 缓存返回的来源地址适配为 _referencing_functions 所需的最小接口。"""

    __slots__ = ("_from_address",)

    def __init__(self, from_address: Any) -> None:
        self._from_address = from_address

    def getFromAddress(self) -> Any:
        return self._from_address


def _site_address(program: Any, offset: int) -> Any:
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def _enclosing_symbols_at(program: Any, target: Any) -> tuple[str, ...]:
    names: list[str] = []
    if target is None:
        return ()
    get_fn_mgr = getattr(program, "getFunctionManager", None)
    if callable(get_fn_mgr):
        fn_mgr = get_fn_mgr()
        get_containing = getattr(fn_mgr, "getFunctionContaining", None)
        if callable(get_containing):
            try:
                fn = get_containing(target)
            except Exception:  # noqa: BLE001
                fn = None
            if fn is not None:
                get_name = getattr(fn, "getName", None)
                if callable(get_name):
                    names.append(str(get_name()))
    get_sym_table = getattr(program, "getSymbolTable", None)
    if callable(get_sym_table):
        sym_table = get_sym_table()
        get_primary = getattr(sym_table, "getPrimarySymbol", None)
        if callable(get_primary):
            try:
                sym = get_primary(target)
            except Exception:  # noqa: BLE001
                sym = None
            if sym is not None:
                get_name = getattr(sym, "getName", None)
                if callable(get_name):
                    names.append(str(get_name()))
    return tuple(names)


def _denoise_hit(program: Any, hit: security.Hit) -> security.Hit:
    enclosing: tuple[str, ...] = ()
    if hit.kind == "import":
        if hit.handle is not None:
            get_label = getattr(hit.handle, "getLabel", None)
            if callable(get_label):
                enclosing = (str(get_label()),)
    elif hit.address is not None:
        try:
            target = _site_address(program, hit.address)
        except Exception:  # noqa: BLE001
            target = None
        enclosing = _enclosing_symbols_at(program, target)
    new_severity, _confidence, new_detail = denoise_finding(
        hit.rule_id,
        hit.severity,
        hit.evidence,
        hit.detail,
        enclosing_symbols=enclosing,
    )
    if new_severity == hit.severity and new_detail == hit.detail:
        return hit
    return security.Hit(
        hit.rule_id,
        hit.category,
        new_severity,
        hit.title,
        hit.kind,
        hit.evidence,
        hit.address,
        detail=new_detail,
        handle=hit.handle,
    )


# ---- 导出查找 -----------------------------------------------------------------------------------


def _build_exports_map(program: Any) -> dict[str, tuple[str, str | None, str]] | None:
    """一次性遍历外部入口点构建纯 Python 导出表（符号名 -> (地址, 函数名, 符号名)）。

    测试里的精简假 SymbolTable 若未实现 getExternalEntryPointIterator，返回 None 以回退到按名查询。
    """

    table = program.getSymbolTable()
    entry_iter = getattr(table, "getExternalEntryPointIterator", None)
    if not callable(entry_iter):
        return None
    functions = program.getFunctionManager()
    get_symbols = getattr(table, "getSymbols", None)
    get_primary = getattr(table, "getPrimarySymbol", None)
    exports: dict[str, tuple[str, str | None, str]] = {}
    for address in entry_iter():
        if address is None or not address.isMemoryAddress():
            continue
        if callable(get_symbols):
            symbols = list(get_symbols(address))
        elif callable(get_primary):
            primary = get_primary(address)
            symbols = [] if primary is None else [primary]
        else:
            symbols = []
        if not symbols:
            continue
        function = functions.getFunctionAt(address)
        function_name = None if function is None else str(function.getName())
        address_text = str(address)
        for symbol in symbols:
            if symbol.isExternal():
                continue
            is_entry = getattr(symbol, "isExternalEntryPoint", None)
            if callable(is_entry) and not is_entry():
                continue
            sym_name = str(symbol.getName())
            exports.setdefault(sym_name, (address_text, function_name, sym_name))
    return exports


def _export_lookup(
    workspace: ProgramWorkspace,
    exports_by_sibling: dict[str, dict[str, tuple[str, str | None, str]]] | None = None,
    *,
    program_locks: Any | None = None,
) -> Any:
    hold_read = getattr(program_locks, "hold_read", None)

    def lookup(sibling: Sibling, variants: tuple[str, ...]) -> tuple[str, str | None, str] | None:
        if exports_by_sibling is not None and sibling.program_id in exports_by_sibling:
            exports = exports_by_sibling[sibling.program_id]
            for variant in variants:
                hit = exports.get(variant)
                if hit is not None:
                    return hit
            return None
        guard = hold_read(sibling.program_id) if callable(hold_read) else nullcontext()
        with guard:
            try:
                program = workspace.get(sibling.program_id).getCurrentProgram()
            except (WorkspaceError, KeyError):
                return None
            table = program.getSymbolTable()
            for variant in variants:
                for symbol in table.getGlobalSymbols(variant):
                    address = symbol.getAddress()
                    if (
                        symbol.isExternal()
                        or not symbol.isExternalEntryPoint()
                        or address is None
                        or not address.isMemoryAddress()
                    ):
                        continue
                    function = program.getFunctionManager().getFunctionAt(address)
                    return (
                        str(address),
                        None if function is None else str(function.getName()),
                        str(symbol.getName()),
                    )
        return None

    return lookup


def _siblings(
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    program_id: str,
    *,
    arch: str | None = None,
) -> tuple[
    dict[str, Any],
    list[Sibling],
    list[dict[str, Any]],
    dict[str, dict[str, tuple[str, str | None, str]]],
]:
    source = workspace.source_of(program_id) or {}
    if source.get("member") is None:
        raise ToolInputError(
            "该程序不是从压缩包成员打开的；用 program_open(file_id=<IPA 或 APK>, member=...) "
            "分别打开主程序与它的框架或 .so，它们才属于同一组"
        )
    group = [
        item
        for item in workspace.list_open(str(source["file_id"]))
        if item["program_id"] != program_id
    ]
    program_locks = getattr(analysis_jobs, "program_locks", None)
    hold_read = getattr(program_locks, "hold_read", None)
    cached_artifact = getattr(workspace, "cached_artifact", None)
    ready: list[Sibling] = []
    busy: list[dict[str, Any]] = []
    exports_by_sibling: dict[str, dict[str, tuple[str, str | None, str]]] = {}
    for item in group:
        sibling_id = item["program_id"]
        member = item["source"]["member"]
        if analysis_jobs.active_job_for(sibling_id) is not None:
            busy.append({"program_id": sibling_id, "member": member})
            continue
        guard = hold_read(sibling_id) if callable(hold_read) else nullcontext()
        with guard:
            if analysis_jobs.active_job_for(sibling_id) is not None:
                busy.append({"program_id": sibling_id, "member": member})
                continue
            try:
                program = workspace.get(sibling_id).getCurrentProgram()
            except (WorkspaceError, KeyError):
                continue
            sibling = Sibling(
                sibling_id,
                member,
                crossbinary.sibling_identifiers(member, _soname(program)),
                _arch(program),
            )
            ready.append(sibling)
            if crossbinary.same_arch(sibling, arch):
                table = program.getSymbolTable()
                if callable(getattr(table, "getExternalEntryPointIterator", None)):
                    exports = (
                        cached_artifact(
                            sibling_id, "exports_map", lambda p=program: _build_exports_map(p)
                        )
                        if callable(cached_artifact)
                        else _build_exports_map(program)
                    )
                    if exports is not None:
                        exports_by_sibling[sibling_id] = exports
    return source, ready, busy, exports_by_sibling


def _load_memory_image(
    program: Any,
    *,
    workspace: ProgramWorkspace,
    program_id: str,
) -> Any:
    """调用 _memory_image 并传递 workspace/program_id；兼容测试中单参数 lambda 替换。"""

    params = inspect.signature(_memory_image).parameters
    if "workspace" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return _memory_image(program, workspace=workspace, program_id=program_id)
    return _memory_image(program)


def _arch(program: Any) -> str:
    return crossbinary.arch_key(
        str(program.getLanguage().getProcessor()), int(program.getDefaultPointerSize())
    )


def _soname(program: Any) -> str | None:
    if "ELF" not in str(program.getExecutableFormat()):
        return None
    try:
        return _read_elf(program, 1).info["soname"]
    except Exception:  # noqa: BLE001 - 没有 soname 或读不到头时只靠成员文件名匹配
        return None


# ---- 工具 ---------------------------------------------------------------------------------------


def register_triage_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    triage_plugin: Any | None = None,
) -> None:
    def imports_resolve(
        program_id: str,
        names: list[str] | None = None,
        limit: int = 200,
        offset: int = 0,
        max_symbols: int = 500,
    ) -> dict[str, Any]:
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        if (
            isinstance(max_symbols, bool)
            or not isinstance(max_symbols, int)
            or not 1 <= max_symbols <= _MAX_IMPORTS
        ):
            raise ToolInputError("max_symbols 必须在 1 到 20000 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if names is not None and (not names or len(names) > _MAX_NAMES):
            raise ToolInputError("names 必须是 1 到 1000 个符号名")
        ensure_idle = getattr(analysis_jobs, "ensure_idle", None)
        if callable(ensure_idle):
            ensure_idle(program_id)
        program_locks = getattr(analysis_jobs, "program_locks", None)
        hold_read = getattr(program_locks, "hold_read", None)
        wanted = None if names is None else {item.strip() for item in names}
        # Unfiltered scans are bounded so a huge import table cannot stall the
        # program read lock; callers narrow with ``names`` to go past the cap.
        scan_cap = max_symbols if wanted is None else _MAX_IMPORTS
        entries: list[ImportEntry] = []
        truncated = False
        guard = hold_read(program_id) if callable(hold_read) else nullcontext()
        with guard:
            if callable(ensure_idle):
                ensure_idle(program_id)
            program = workspace.get(program_id).getCurrentProgram()
            format_name = _format_of(program)
            arch = _arch(program)
            for location in _imports(program):
                row = _location_json(location)
                if wanted is not None and not wanted & set(
                    crossbinary.name_variants(str(row["name"]))
                ):
                    continue
                if len(entries) >= scan_cap:
                    truncated = True
                    break
                entries.append(
                    ImportEntry(
                        str(row["name"]),
                        str(row["library"]),
                        row["address"] or row["external_address"],
                    )
                )
            linked = _linked_libraries(program, format_name)
        source, siblings, busy, exports_by_sibling = _siblings(
            workspace, analysis_jobs, program_id, arch=arch
        )
        resolutions = crossbinary.resolve_imports(
            entries,
            siblings,
            _export_lookup(
                workspace,
                exports_by_sibling,
                program_locks=program_locks,
            ),
            frozenset(filter(None, map(crossbinary.library_key, linked))),
            arch,
        )
        resolved = [item for item in resolutions if item.matches]
        unresolved = [item.name for item in resolutions if not item.matches]
        known = {name for entry in entries for name in crossbinary.name_variants(entry.name)}
        covered = set().union(
            *(item.identifiers for item in siblings if crossbinary.same_arch(item, arch))
        )
        end = offset + limit
        hint_payload = (
            {
                "truncated": True,
                "max_symbols": max_symbols,
                "hint": "导入表扫描已在 max_symbols 处截断；传入 names 精确查询或调大 max_symbols。",
            }
            if truncated and wanted is None
            else {"truncated": truncated}
        )
        return {
            "program_id": program_id,
            "format": format_name,
            "group": {"parent_file_id": source["file_id"], "member": source["member"]},
            "siblings": [
                {
                    "program_id": item.program_id,
                    "member": item.member,
                    "busy": False,
                    "same_arch": crossbinary.same_arch(item, arch),
                }
                for item in siblings
            ]
            + [{**item, "busy": True} for item in busy],
            "imports_total": len(entries),
            "imports_truncated": truncated,
            **hint_payload,
            "resolved_total": len(resolved),
            "unresolved_total": len(unresolved),
            "offset": offset,
            "next_offset": end if end < len(resolved) else None,
            "resolved": [item.to_json() for item in resolved[offset:end]],
            "unresolved": unresolved if wanted is not None else unresolved[:_UNRESOLVED_SAMPLE],
            "names_not_imported": sorted(name for name in (wanted or ()) if name not in known),
            "linked_libraries_not_open": [
                library
                for library in linked
                if not _is_system_library(library)
                and crossbinary.library_key(library) not in covered
            ],
        }

    def security_scan(
        program_id: str,
        categories: list[str] | None = None,
        limit: int = 100,
        offset: int = 0,
        triage: bool | None = None,
    ) -> dict[str, Any]:
        if not 1 <= limit <= 500:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        wanted = None
        if categories is not None:
            normalized_categories = normalize_security_categories(categories)
            wanted = frozenset(normalized_categories) if normalized_categories is not None else None
        program = workspace.get(program_id).getCurrentProgram()
        format_name = _format_of(program)
        cat_key = ",".join(sorted(wanted)) if wanted is not None else "*"

        def _compute_scan() -> tuple[security.ScanResult, bool, int, int, int]:
            ptr_size_fn = getattr(program, "getDefaultPointerSize", None)
            bits = int(ptr_size_fn()) * 8 if callable(ptr_size_fn) else None
            sites = [
                ImportSite(str(location.getLabel()), str(location.getLibraryName()), handle=location)
                for location in _imports(program)
            ]
            image = _load_memory_image(program, workspace=workspace, program_id=program_id)
            import_hits = [
                _promote_deny_attach(program, hit)
                for hit in security.match_imports(
                    sites, categories=wanted, format_kind=format_name, bits=bits
                )
            ]
            string_stats = security.ExtractStats()
            extra_constant_totals: Counter[str] = Counter()
            is_pe = "pe" in format_name.lower() or "portable executable" in format_name.lower()
            string_hits = list(
                security.scan_strings_in_blocks(
                    image.blocks,
                    categories=wanted,
                    include_utf16le=is_pe,
                    stats=string_stats,
                )
            )
            const_hits = list(
                security.scan_constants(
                    image.blocks,
                    categories=wanted,
                    per_pattern_cap=security.DEFAULT_PER_RULE_CAP,
                    extra_totals=extra_constant_totals,
                )
            )

            denoised_hits = [
                _denoise_hit(program, hit) for hit in (*import_hits, *string_hits, *const_hits)
            ]
            scan_result = security.collect(
                denoised_hits,
                extra_totals=extra_constant_totals,
            )
            return (
                scan_result,
                string_stats.truncated,
                sum(len(block.data) for block in image.blocks),
                int(getattr(image, "skipped_blocks", 0)),
                int(getattr(image, "skipped_bytes", 0)),
            )

        cached_artifact = getattr(workspace, "cached_artifact", None)
        if callable(cached_artifact):
            result, strings_truncated, bytes_scanned, skipped_blocks, skipped_bytes = cached_artifact(
                program_id, f"security_scan:{cat_key}", _compute_scan
            )
        else:
            result, strings_truncated, bytes_scanned, skipped_blocks, skipped_bytes = _compute_scan()
        end = offset + limit
        page = result.hits[offset:end]
        by_severity: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for hit in result.hits:
            by_severity[hit.severity] = by_severity.get(hit.severity, 0) + 1
            by_category[hit.category] = by_category.get(hit.category, 0) + 1
        state = workspace.analysis_state(program_id)
        analyzed = state.get("analysis_profile") is not None
        objc_pending = state.get("objc_messages") == "pending"
        warnings: list[str] = []
        if not analyzed:
            warnings.append(
                "程序尚未分析：referenced_from 多为空；先 analysis_start 再重新扫描以得到引用它们的函数"
            )
        elif objc_pending:
            warnings.append(
                "程序以 fast 档位分析，Objective-C 消息引用尚未解析（objc_messages=pending）："
                "部分 ObjC 调用点可能缺失；可改用 full 档位分析或按需反编译目标函数"
            )
        if skipped_blocks > 0:
            warnings.append(
                f"内存扫描预算已满：跳过了 {skipped_blocks} 个内存块（{skipped_bytes} 字节），"
                "部分字符串或加密常量可能未扫描"
            )
        if strings_truncated:
            warnings.append(
                f"提取的可打印字符串达到上限（{security._MAX_STRINGS} 条），后续字符串未扫描"
            )
        xref_cache_handle = _open_xref_cache(workspace, program_id)
        try:
            findings = [
                _finding_json(program, hit, xref_cache_handle=xref_cache_handle) for hit in page
            ]
        finally:
            close_fn = getattr(xref_cache_handle, "close", None)
            if callable(close_fn):
                close_fn()
        severity_changed = False
        for hit, finding in zip(page, findings):
            new_sev = finding["severity"]
            if new_sev != hit.severity:
                severity_changed = True
                old_count = by_severity.get(hit.severity, 0)
                if old_count <= 1:
                    by_severity.pop(hit.severity, None)
                else:
                    by_severity[hit.severity] = old_count - 1
                by_severity[new_sev] = by_severity.get(new_sev, 0) + 1
        if severity_changed:
            rank = {name: idx for idx, name in enumerate(SEVERITIES)}
            findings.sort(
                key=lambda f: (
                    rank.get(f["severity"], len(SEVERITIES)),
                    f["category"],
                    f["rule"],
                )
            )
        report = {
            "program_id": program_id,
            "format": format_name,
            "categories": sorted(wanted) if wanted is not None else list(CATEGORIES),
            "total": len(result.hits),
            "offset": offset,
            "next_offset": end if end < len(result.hits) else None,
            "summary": {"by_severity": by_severity, "by_category": by_category},
            "rule_totals": result.totals,
            "per_rule_cap": security.DEFAULT_PER_RULE_CAP,
            "bytes_scanned": bytes_scanned,
            "memory_truncated": skipped_blocks > 0,
            "memory_skipped_blocks": skipped_blocks,
            "memory_skipped_bytes": skipped_bytes,
            "strings_truncated": strings_truncated,
            "warning": "；".join(warnings) if warnings else None,
            "findings": findings,
        }
        # 外部 AI 分诊增强已迁移至锁外 post_unlock_enricher（facade/server），
        # 避免在持有 ProgramLocks 读锁期间发起外部 HTTP 请求阻塞写锁与按需分析。
        _ = (triage, triage_plugin)
        return report

    def _promote_deny_attach(program: Any, hit: security.Hit) -> security.Hit:
        if hit.rule_id != "anti_debug.ptrace" or hit.handle is None:
            return hit
        if not _is_deny_attach(program, hit.handle):
            return hit
        rule = DENY_ATTACH_RULE
        return security.Hit(
            rule.id,
            rule.category,
            rule.severity,
            rule.title,
            hit.kind,
            hit.evidence,
            hit.address,
            handle=hit.handle,
        )

    def _finding_json(
        program: Any, hit: security.Hit, *, xref_cache_handle: Any | None = None
    ) -> dict[str, Any]:
        target: Any = None
        if hit.kind == "import":
            references = _import_references(hit.handle)
            address = _address_string(hit.handle.getAddress()) or _address_string(
                hit.handle.getExternalSpaceAddress()
            )
        else:
            target = _site_address(program, hit.address or 0)
            references = list(program.getReferenceManager().getReferencesTo(target))
            address = str(target)
        referenced_from = _referencing_functions(program, references)
        if (
            not referenced_from
            and hit.kind != "import"
            and hit.address is not None
            and xref_cache_handle is not None
        ):
            try:
                csr_hits = xref_cache_handle.query_to(int(hit.address), limit=_MAX_SITES)
            except Exception:
                csr_hits = []
            if csr_hits:
                csr_refs = [
                    _StaticReference(
                        _site_address(
                            program,
                            int(edge.from_addr) if hasattr(edge, "from_addr") else int(edge[0]),
                        )
                    )
                    for edge in csr_hits
                ]
                referenced_from = _referencing_functions(program, csr_refs, max_sites=_MAX_SITES)
        enclosing: tuple[str, ...] = ()
        if hit.kind == "import":
            if hit.handle is not None:
                get_label = getattr(hit.handle, "getLabel", None)
                if callable(get_label):
                    enclosing = (str(get_label()),)
        elif target is not None:
            enclosing = _enclosing_symbols_at(program, target)
        severity, confidence, detail = denoise_finding(
            hit.rule_id,
            hit.severity,
            hit.evidence,
            hit.detail,
            enclosing_symbols=enclosing,
            referenced_functions=[
                site["function"] for site in referenced_from if site.get("function")
            ],
        )
        return {
            "rule": hit.rule_id,
            "category": hit.category,
            "severity": severity,
            "confidence": confidence,
            "title": hit.title,
            "kind": hit.kind,
            "evidence": hit.evidence,
            "address": address,
            "detail": detail,
            "referenced_from": referenced_from,
        }

    definitions = (
        ToolDefinition(
            "imports_resolve",
            """把程序导入的符号对到同一个压缩包里已打开的兄弟程序的导出，用来从应用的调用跳进框架或 .so 的实现。

输入输出与副作用：输入程序会话（必须是用 program_open(file_id=<IPA 或 APK>, member=...) 打开的）、可选 names（符号名列表，Mach-O 带或不带前导下划线均可，缺省时有界扫描前 max_symbols 个导入（默认 500，最大 20000，超出返回 truncated=true 与 hint，避免大型二进制长时间占用读锁），传入 names 时最多 20000 个）、limit（1 到 1000，默认 200）与 offset；兄弟程序是以同一个压缩包 file_id 与不同 member 打开的其余会话（IPA 的主程序与 Frameworks 里的框架，APK 的各个 lib/<abi>/*.so），正在分析的兄弟被跳过并标 busy；只在与本程序同架构（处理器与指针宽度相同，APK 不跨 ABI）的兄弟里查找，其余标 same_arch=false；对每个导入在兄弟的全局符号里按名字（含 Mach-O 下划线写法）查找导出，Objective-C 类导入 _OBJC_CLASS_$_X 同样解析（kind=objc_class，给出类对象符号地址）；返回 siblings、导入与已解析数量、resolved（每个导入的名字、所属库、导入地址、kind 与命中列表：program_id、member、地址、符号、函数名，库名与兄弟文件名相符的 library_matched 排在前面）、未解析名字（缺省只给前 50 个）、names 里不是导入的 names_not_imported，以及依赖库（Mach-O 的 LC_LOAD_DYLIB、ELF 的 DT_NEEDED）里还没有打开的 linked_libraries_not_open（系统库不列），提示该先打开哪些成员；只读，不修改任何程序，只在名字查找时读取兄弟的符号表。

何时使用：在应用里看到对 _ProbeAdd、某个 Objective-C 类或某个 JNI 依赖库函数的调用、想跳到框架或 .so 里的实现时调用，拿到 program_id 与地址后用 decompile_function 阅读；先用 program_list 的 parent_file_id 确认同组成员都已打开，还没打开的按 linked_libraries_not_open 提示补开；只想列导入表时改用 imports_exports_list。
""",
            imports_resolve,
            annotations=_READ_ONLY,
            scope="workspace",
        ),
        ToolDefinition(
            "security_scan",
            """按规则表扫描 Mach-O 或 ELF 程序的安全相关发现，每条带证据地址和引用它的函数。

输入输出与副作用：输入程序会话、可选 categories（anti_debug、environment_detection、dynamic_loading、crypto_constants、weak_crypto、tls_trust、unsafe_api、network_endpoints、secrets 的子集，缺省全部）、limit（1 到 500，默认 100）与 offset；规则全部来自数据表：反调试（ptrace 且参数为 PT_DENY_ATTACH 时升为 high、sysctl 的 P_TRACED 检查、getppid、直接 syscall、prctl）、越狱/root/模拟器/Frida 与 hook 框架特征字符串和路径、动态加载（dlopen、dlsym、NSClassFromString、方法 swizzling）、内存里的加密常量（AES S-box 与 T 表、SHA-1、SHA-256、SHA-512、MD5 初始状态与轮常量、CRC-32 表、Base64 字母表、ChaCha、Blowfish）、弱算法与风险 API（CC_MD5、CC_SHA1、DES、RC4、ECB 模式、SecTrustEvaluate 与关闭证书校验、UIWebView、gets/strcpy、Android 的 AES/ECB、MD5 字符串）、写死的 URL（明文 http 单独标出）与 IPv4、密钥特征（私钥、AWS、Google、Stripe、GitHub、Slack、JWT、password= 赋值）与高熵字符串；字符串直接从已初始化内存提取，不依赖分析完成，但 referenced_from（调用或引用它的函数，最多 5 个，穿过桩与数据槽）需要程序已分析，否则 warning 提示；每条规则最多保留 25 个命中，rule_totals 给出真实总数；返回按严重度、类别排序的 findings（rule、category、severity、title、kind、evidence、address、detail、referenced_from）、summary 与分页信息；只读，不修改程序。

何时使用：拿到一个 iOS 应用或 Android .so 后做安全分诊，决定先读哪些函数；服务端启用内置分诊插件时默认自动附加 triage（kept / needs_review 误报过滤摘要，可传 triage=false 跳过）；用 decompile_function 与 function_get 跟进 referenced_from 的函数，用 memory_read 看证据地址的字节；Info.plist 与 entitlements 层面的事实改用 ipa_inspect，Objective-C 类与方法改用 objc_classes。
""",
            security_scan,
            annotations=_READ_ONLY,
        ),
    )
    for definition in definitions:
        registry.register(definition)
