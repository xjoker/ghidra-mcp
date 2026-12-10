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

MAX_SYMBOL_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB
_MAX_DEMANGLE_NAMES = demangler.MAX_DEMANGLE_NAMES
_MAX_APPLY_LIMIT = 5000
_SYMBOL_KINDS = frozenset({"auto", "pdb", "dwarf"})
_RECOVERED_SOURCES = frozenset({"go", "rtti", "syscalls", "fid"})
_SPLIT_DWARF_SUFFIXES = (".dwo", ".dwp")

PDB_UNIVERSAL_ANALYZER_NAME = "PDB Universal"
PDB_UNIVERSAL_ANALYZER_CLASS = "ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer"
DWARF_ANALYZER_NAME = "DWARF"
DWARF_ANALYZER_CLASS = "ghidra.app.plugin.core.analysis.DWARFAnalyzer"

_PDB_MAGICS = (
    b"Microsoft C/C++ MSF 7.00\r\n",
    b"Microsoft C/C++ program database 2.00\r\n",
)
_ELF_MAGIC = b"\x7fELF"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)
_DEFAULT_FUNC_PREFIXES = ("FUN_", "thunk_FUN_", "sub_", "LAB_", "DAT_")
_SYSCALL_MNEMONICS = frozenset({"svc", "syscall", "ecall", "swi"})
_SYSCALL_NAMES_LINUX_ARM64: dict[int, str] = {
    56: "openat",
    57: "close",
    63: "read",
    64: "write",
    93: "exit",
    94: "exit_group",
    117: "ptrace",
    172: "getpid",
    173: "getppid",
    222: "mmap",
    226: "mprotect",
}
_SYSCALL_NAMES_LINUX_X86_64: dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    9: "mmap",
    10: "mprotect",
    39: "getpid",
    60: "exit",
    101: "ptrace",
    110: "getppid",
    231: "exit_group",
}
_GO_SYMBOL_RE = re.compile(r"^(?:main|runtime|sync|net|os|crypto|syscall|fmt|reflect|go)\.[A-Za-z0-9_.*()/]+$")
_FID_COMMENT_RE = re.compile(r"(?:FID|Function ID|Library Match)\s*[:=]\s*([A-Za-z_][A-Za-z0-9_:.$@]*)", re.IGNORECASE)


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
        with blob_path.open("rb") as stream:
            header = stream.read(48)
    except OSError as error:
        _LOGGER.warning("无法读取符号文件头（%s）：%s", blob_path, error)
        return None
    if any(header.startswith(magic) for magic in _PDB_MAGICS):
        return "pdb"
    if header.startswith(_ELF_MAGIC) or any(header.startswith(magic) for magic in _MACHO_MAGICS):
        return "dwarf"
    return None


def _clear_pdb_remote_servers(
    program: Any | None,
    *,
    pdb_plugin: Any | None = None,
    symbol_server_service: Any | None = None,
) -> list[str]:
    actions: list[str] = []

    if pdb_plugin is None:
        for mod_name in ("pdb.PdbPlugin", "ghidra.app.plugin.core.analysis.PdbPlugin"):
            try:
                pkg, _, cls = mod_name.rpartition(".")
                pdb_plugin = getattr(__import__(pkg, fromlist=[cls]), cls)
                break
            except Exception:
                continue

    if pdb_plugin is not None:
        for method_name, arg in (
            ("saveSymbolServerServiceConfig", None),
            ("setSymbolServerService", None),
            ("clearSymbolServers", ()),
        ):
            fn = getattr(pdb_plugin, method_name, None)
            if callable(fn):
                try:
                    if arg == ():
                        fn()
                    else:
                        fn(arg)
                    actions.append(f"pdb_plugin.{method_name}")
                except Exception:
                    _LOGGER.debug("调用 %s 失败，继续执行其他离线策略", method_name, exc_info=True)

    if symbol_server_service is None:
        try:
            from pdb.symbolserver import SymbolServerService

            symbol_server_service = SymbolServerService
        except Exception:
            symbol_server_service = None

    if symbol_server_service is not None:
        for method_name, arg in (
            ("setSymbolServers", []),
            ("clearRemoteServers", ()),
            ("disableRemoteSearch", ()),
        ):
            fn = getattr(symbol_server_service, method_name, None)
            if callable(fn):
                try:
                    if arg == ():
                        fn()
                    else:
                        fn(arg)
                    actions.append(f"symbol_server_service.{method_name}")
                except Exception:
                    _LOGGER.debug("调用 %s 失败", method_name, exc_info=True)

    # 清除进程级符号服务器环境变量，防止任何下游尝试联网拉取 PDB。
    for env_key in ("_NT_SYMBOL_PATH", "GHIDRA_PDB_SYMBOL_SERVERS"):
        if os.environ.get(env_key):
            os.environ[env_key] = ""
            actions.append(f"env.clear:{env_key}")

    if program is not None and callable(getattr(program, "getOptions", None)):
        try:
            options = program.getOptions("Analyzers")
            if options is not None and callable(getattr(options, "setBoolean", None)):
                for opt_name in (
                    f"{PDB_UNIVERSAL_ANALYZER_NAME}.Allow Remote Access",
                    f"{PDB_UNIVERSAL_ANALYZER_NAME}.Search All",
                ):
                    if not callable(getattr(options, "contains", None)) or options.contains(opt_name):
                        options.setBoolean(opt_name, False)
                        actions.append(f"program_option:{opt_name}=False")
        except Exception:
            _LOGGER.debug("禁用程序 PDB 远程选项失败", exc_info=True)

    return actions


def _disable_dwarf_debuginfod(
    program: Any | None,
    *,
    dwarf_debuginfod: Any | None = None,
    external_debug_service: Any | None = None,
) -> list[str]:
    actions: list[str] = []

    # 1. 清空 DEBUGINFOD_URLS 环境变量与 JVM 系统属性，彻底阻断 debuginfod 外联。
    os.environ["DEBUGINFOD_URLS"] = ""
    actions.append("env.clear:DEBUGINFOD_URLS")
    try:
        from java.lang import System

        System.setProperty("DEBUGINFOD_URLS", "")
        actions.append("jvm.setProperty:DEBUGINFOD_URLS=")
    except Exception:
        pass

    # 2. 显式禁用 Ghidra DWARF debuginfod / ExternalDebugFilesService 远程提供者。
    if dwarf_debuginfod is None:
        for mod_name in (
            "ghidra.app.util.bin.format.dwarf.external.DebugInfoDProvider",
            "ghidra.app.util.bin.format.dwarf.external.HttpDebugInfoDProvider",
        ):
            try:
                pkg, _, cls = mod_name.rpartition(".")
                dwarf_debuginfod = getattr(__import__(pkg, fromlist=[cls]), cls)
                break
            except Exception:
                continue

    if dwarf_debuginfod is not None:
        for method_name, arg in (
            ("setEnabled", False),
            ("setUrls", []),
            ("clear", ()),
        ):
            fn = getattr(dwarf_debuginfod, method_name, None)
            if callable(fn):
                try:
                    if arg == ():
                        fn()
                    else:
                        fn(arg)
                    actions.append(f"dwarf_debuginfod.{method_name}")
                except Exception:
                    _LOGGER.debug("调用 %s 失败", method_name, exc_info=True)

    if external_debug_service is None:
        try:
            from ghidra.app.util.bin.format.dwarf.external import ExternalDebugFilesService

            external_debug_service = ExternalDebugFilesService
        except Exception:
            external_debug_service = None

    if external_debug_service is not None:
        for method_name, arg in (
            ("setSearchLocations", []),
            ("disableRemoteProviders", ()),
            ("clearRemoteSearchLocations", ()),
        ):
            fn = getattr(external_debug_service, method_name, None)
            if callable(fn):
                try:
                    if arg == ():
                        fn()
                    else:
                        fn(arg)
                    actions.append(f"external_debug_service.{method_name}")
                except Exception:
                    _LOGGER.debug("调用 %s 失败", method_name, exc_info=True)

    if program is not None and callable(getattr(program, "getOptions", None)):
        try:
            options = program.getOptions("Analyzers")
            if options is not None and callable(getattr(options, "setBoolean", None)):
                for opt_name in (
                    f"{DWARF_ANALYZER_NAME}.Enable debuginfod",
                    f"{DWARF_ANALYZER_NAME}.Allow Remote Debug Info",
                ):
                    if not callable(getattr(options, "contains", None)) or options.contains(opt_name):
                        options.setBoolean(opt_name, False)
                        actions.append(f"program_option:{opt_name}=False")
        except Exception:
            _LOGGER.debug("禁用程序 DWARF debuginfod 选项失败", exc_info=True)

    return actions


def disable_remote_symbol_servers(
    program: Any | None = None,
    *,
    pdb_plugin: Any | None = None,
    symbol_server_service: Any | None = None,
    dwarf_debuginfod: Any | None = None,
    external_debug_service: Any | None = None,
) -> dict[str, object]:
    """强制零外网符号加载：清空 Ghidra PDB SymbolServer 远程地址并禁用 DWARF debuginfod。"""

    pdb_actions = _clear_pdb_remote_servers(
        program,
        pdb_plugin=pdb_plugin,
        symbol_server_service=symbol_server_service,
    )
    dwarf_actions = _disable_dwarf_debuginfod(
        program,
        dwarf_debuginfod=dwarf_debuginfod,
        external_debug_service=external_debug_service,
    )
    return {
        "pdb_remote_disabled": True,
        "dwarf_debuginfod_disabled": True,
        "pdb_actions": pdb_actions,
        "dwarf_actions": dwarf_actions,
    }


def _create_pdb_universal_analyzer() -> Any:
    """实例化纯 Java 的 PdbUniversalAnalyzer（绝不使用依赖 Windows pdb.exe 的旧版 PdbAnalyzer）。"""

    from ghidra.app.plugin.core.analysis import PdbUniversalAnalyzer

    analyzer = PdbUniversalAnalyzer()
    cls_name = type(analyzer).__name__
    if cls_name == "PdbAnalyzer":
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


def _configure_local_pdb(program: Any, analyzer: Any, local_path: Path) -> None:
    """将本地 PDB 路径写入程序/分析器选项，避免回退到远程搜索。"""

    path_str = str(local_path)
    if callable(getattr(program, "getOptions", None)):
        try:
            info = program.getOptions("Program Information")
            if info is not None and callable(getattr(info, "setBoolean", None)):
                info.setBoolean("PDB Loaded", False)
        except Exception:
            pass
        try:
            opts = program.getOptions("Analyzers")
            if opts is not None:
                if callable(getattr(opts, "setString", None)):
                    opts.setString(f"{PDB_UNIVERSAL_ANALYZER_NAME}.PDB File", path_str)
                if callable(getattr(opts, "setBoolean", None)):
                    opts.setBoolean(f"{PDB_UNIVERSAL_ANALYZER_NAME}.Allow Remote Access", False)
        except Exception:
            pass
    set_pdb = getattr(analyzer, "setPdbFile", None)
    if callable(set_pdb):
        set_pdb(local_path)


def _configure_local_dwarf(program: Any, analyzer: Any, local_path: Path) -> None:
    """将本地外部 DWARF 调试文件路径写入程序/分析器选项。"""

    path_str = str(local_path)
    if callable(getattr(program, "getOptions", None)):
        try:
            opts = program.getOptions("Analyzers")
            if opts is not None and callable(getattr(opts, "setString", None)):
                opts.setString(f"{DWARF_ANALYZER_NAME}.External Debug File", path_str)
        except Exception:
            pass
    set_debug_file = getattr(analyzer, "setExternalDebugFile", None)
    if callable(set_debug_file):
        set_debug_file(local_path)


def _run_symbol_analyzer(
    workspace: ProgramWorkspace,
    program_id: str,
    program: Any,
    *,
    kind: str,
    local_path: Path,
    timeout_seconds: int,
) -> tuple[str, bool, str]:
    """在事务中运行 PdbUniversalAnalyzer 或 DWARFAnalyzer，并失效搜索与反编译缓存。"""

    if kind == "pdb":
        analyzer = _create_pdb_universal_analyzer()
        analyzer_name = PDB_UNIVERSAL_ANALYZER_NAME
        if type(analyzer).__name__ == "PdbAnalyzer":
            raise RuntimeError("禁止使用旧版 PdbAnalyzer，必须使用纯 Java PdbUniversalAnalyzer")
        _configure_local_pdb(program, analyzer, local_path)
        tx_desc = "Load local PDB symbols"
    else:
        analyzer = _create_dwarf_analyzer()
        analyzer_name = DWARF_ANALYZER_NAME
        _configure_local_dwarf(program, analyzer, local_path)
        tx_desc = "Load local DWARF symbols"

    runtime = getattr(workspace, "runtime", None)
    pyghidra_mod = getattr(runtime, "pyghidra", None) if runtime is not None else None
    monitor = (
        pyghidra_mod.task_monitor(timeout_seconds)
        if pyghidra_mod is not None and callable(getattr(pyghidra_mod, "task_monitor", None))
        else None
    )
    message_log = _create_message_log()
    applied = False

    def _persist() -> None:
        try:
            workspace.save(
                program_id,
                preserve_search_index=False,
                preserve_memory_mirror=True,
            )
        except TypeError:
            workspace.save(program_id)

    try:
        with program_transaction(program, tx_desc, persist=_persist):
            address_set = (
                program.getMemory()
                if callable(getattr(program, "getMemory", None))
                else None
            )
            applied = bool(analyzer.added(program, address_set, monitor, message_log))
    finally:
        if monitor is not None and callable(getattr(monitor, "cancel", None)):
            monitor.cancel()

    return analyzer_name, applied, str(message_log).strip()


def _is_default_name(name: str) -> bool:
    return not name or name.startswith(_DEFAULT_FUNC_PREFIXES)


def _iter_functions(program: Any) -> list[Any]:
    fm = getattr(program, "getFunctionManager", None)
    if not callable(fm):
        return []
    manager = fm()
    if manager is None:
        return []
    get_fns = getattr(manager, "getFunctions", None)
    if callable(get_fns):
        return list(get_fns(True))
    return []


def _collect_rtti_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    extracted = rtti.extract_rtti_classes(
        program, limit=limit, offset=0, include_vtable_methods=True
    )
    proposals: list[dict[str, object]] = []
    seen_targets: set[str] = set()
    for cls in extracted.get("classes", []):
        if not isinstance(cls, dict):
            continue
        cls_name = str(cls.get("name") or "").strip()
        if not cls_name:
            continue
        for method in cls.get("methods", []):
            if len(proposals) >= limit:
                return proposals
            if not isinstance(method, dict):
                continue
            target_addr = str(method.get("target_address") or "")
            if not target_addr or target_addr in seen_targets:
                continue
            current_name = str(method.get("name") or "")
            demangled = method.get("demangled")
            idx = method.get("index", 0)
            if _is_default_name(current_name):
                proposed_name = f"{cls_name}::vfunc_{idx}"
                seen_targets.add(target_addr)
                proposals.append(
                    {
                        "action": "rename_function",
                        "address": target_addr,
                        "old_name": current_name,
                        "new_name": proposed_name,
                        "reason": f"RTTI vtable slot {idx} of {cls_name}",
                    }
                )
            elif isinstance(demangled, str) and demangled and demangled != current_name:
                seen_targets.add(target_addr)
                proposals.append(
                    {
                        "action": "set_comment",
                        "address": target_addr,
                        "comment_kind": "plate",
                        "comment": f"RTTI {cls_name}::vtable[{idx}] -> {demangled}",
                        "reason": f"Demangled RTTI vtable method for {cls_name}",
                    }
                )
    return proposals


def _collect_go_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    proposals: list[dict[str, object]] = []
    symbol_table = (
        program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    )
    for fn in _iter_functions(program):
        if len(proposals) >= limit:
            break
        old_name = str(fn.getName())
        if not _is_default_name(old_name):
            continue
        entry = fn.getEntryPoint()
        recovered_name: str | None = None
        if symbol_table is not None and callable(getattr(symbol_table, "getSymbols", None)):
            for sym in symbol_table.getSymbols(entry):
                cand = str(sym.getName())
                if cand != old_name and _GO_SYMBOL_RE.match(cand):
                    recovered_name = cand
                    break
        if recovered_name is not None:
            proposals.append(
                {
                    "action": "rename_function",
                    "address": str(entry),
                    "old_name": old_name,
                    "new_name": recovered_name,
                    "reason": "Go symbol table recovery",
                }
            )
    return proposals


_CONTROL_FLOW_MNEMONICS = frozenset(
    {
        "call",
        "callq",
        "ret",
        "retn",
        "retq",
        "iret",
        "iretq",
        "jmp",
        "bl",
        "blr",
        "blx",
        "br",
        "bx",
        "b",
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
        "jal",
        "jalr",
    }
)


def _is_control_flow_boundary(insn: Any, mnemonic: str) -> bool:
    flow_fn = getattr(insn, "getFlowType", None)
    if callable(flow_fn):
        try:
            flow = flow_fn()
            if flow is not None and (
                (callable(getattr(flow, "isCall", None)) and flow.isCall())
                or (callable(getattr(flow, "isJump", None)) and flow.isJump())
                or (callable(getattr(flow, "isConditional", None)) and flow.isConditional())
                or (callable(getattr(flow, "isTerminal", None)) and flow.isTerminal())
            ):
                return True
        except Exception:
            pass
    if mnemonic in _CONTROL_FLOW_MNEMONICS:
        return True
    if mnemonic.startswith(("j", "b.")) and mnemonic not in {"jcxz"}:
        return True
    return mnemonic in linux_syscalls._BARRIER_MNEMONICS and mnemonic not in _SYSCALL_MNEMONICS


def _lookup_syscall_name(arch: str, number: int) -> str:
    effective_arch = "x86_64" if arch == "unknown" else arch
    meta = linux_syscalls.lookup_syscall(effective_arch, number)
    if meta is not None and meta.get("name"):
        return str(meta["name"])
    return f"sys_{number}"


def _collect_syscall_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    proposals: list[dict[str, object]] = []
    listing_fn = getattr(program, "getListing", None)
    if not callable(listing_fn):
        return proposals
    listing = listing_fn()
    get_insns = getattr(listing, "getInstructions", None)
    if not callable(get_insns):
        return proposals
    arch = linux_syscalls.detect_arch(program)
    fm_fn = getattr(program, "getFunctionManager", None)
    fm = fm_fn() if callable(fm_fn) else None
    get_fn_containing = getattr(fm, "getFunctionContaining", None) if fm is not None else None
    last_fn_key: str | None = None
    last_imm: int | None = None
    for insn in get_insns(True):
        if len(proposals) >= limit:
            break
        if callable(get_fn_containing):
            try:
                fn = get_fn_containing(insn.getAddress())
                fn_key = str(fn.getEntryPoint()) if fn is not None else None
            except Exception:
                fn_key = None
            if fn_key != last_fn_key:
                last_imm = None
                last_fn_key = fn_key
        mnemonic = str(insn.getMnemonicString()).lower()
        text = str(insn)
        if mnemonic in _SYSCALL_MNEMONICS or (mnemonic == "int" and "0x80" in text.lower()):
            addr = str(insn.getAddress())
            if last_imm is not None:
                sc_name = _lookup_syscall_name(arch, last_imm)
                comment = f"syscall #{last_imm} ({sc_name})"
            else:
                comment = f"direct syscall ({mnemonic})"
            proposals.append(
                {
                    "action": "set_comment",
                    "address": addr,
                    "comment_kind": "eol",
                    "comment": comment,
                    "reason": "Syscall instruction annotation",
                }
            )
            last_imm = None
            continue
        if _is_control_flow_boundary(insn, mnemonic):
            last_imm = None
            continue
        if mnemonic in {"mov", "movz", "ldi"}:
            match = re.search(r"(?:x8|w8|eax|rax|r7)\s*,\s*(?:#)?(0x[0-9a-fA-F]+|\d+)", text)
            if match is not None:
                last_imm = int(match.group(1), 0)
                continue
    return proposals


def _collect_fid_proposals(program: Any, limit: int) -> list[dict[str, object]]:
    proposals: list[dict[str, object]] = []
    listing = program.getListing() if callable(getattr(program, "getListing", None)) else None
    symbol_table = (
        program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    )
    plate_type = _comment_type("plate")
    for fn in _iter_functions(program):
        if len(proposals) >= limit:
            break
        old_name = str(fn.getName())
        if not _is_default_name(old_name):
            continue
        entry = fn.getEntryPoint()
        candidate: str | None = None
        if listing is not None and callable(getattr(listing, "getComment", None)):
            plate = listing.getComment(plate_type, entry)
            if isinstance(plate, str):
                match = _FID_COMMENT_RE.search(plate)
                if match is not None:
                    candidate = match.group(1)
        if candidate is None and symbol_table is not None and callable(getattr(symbol_table, "getSymbols", None)):
            for sym in symbol_table.getSymbols(entry):
                sym_name = str(sym.getName())
                if sym_name != old_name and not _is_default_name(sym_name):
                    candidate = sym_name
                    break
        if candidate is not None:
            proposals.append(
                {
                    "action": "rename_function",
                    "address": str(entry),
                    "old_name": old_name,
                    "new_name": candidate,
                    "reason": "FID library function match",
                }
            )
    return proposals


def _collect_recovered_proposals(program: Any, source: str, limit: int) -> list[dict[str, object]]:
    if source == "rtti":
        return _collect_rtti_proposals(program, limit)
    if source == "go":
        return _collect_go_proposals(program, limit)
    if source == "syscalls":
        return _collect_syscall_proposals(program, limit)
    if source == "fid":
        return _collect_fid_proposals(program, limit)
    return []


def register_symbol_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    store: FileStore | None = None,
) -> None:
    """注册符号加载、多语言反重整、RTTI 检查与统一恢复回写四个内部工具。"""

    def program_load_symbols(
        program_id: str,
        file_id: str,
        kind: str = "auto",
        timeout_seconds: int = 300,
    ) -> dict[str, object]:
        resolved_store = store if store is not None else getattr(workspace, "file_store", None)
        if resolved_store is None:
            raise ToolInputError("当前服务未配置文件存储，无法按 file_id 加载外部符号")
        normalized_kind = kind.strip().lower()
        if normalized_kind not in _SYMBOL_KINDS:
            raise ToolInputError("kind 必须是 auto、pdb 或 dwarf")
        if not 1 <= int(timeout_seconds) <= 3600:
            raise ToolInputError("timeout_seconds 必须在 1 到 3600 之间")

        try:
            stored = resolved_store.get(parse_file_id(file_id))
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error

        lower_name = stored.name.lower()
        if lower_name.endswith(_SPLIT_DWARF_SUFFIXES):
            raise ToolInputError(
                "不支持 split DWARF（.dwo/.dwp）调试文件，请先合并为完整 DWARF/ELF 或提供 PDB"
            )

        blob_path = resolved_store.blob_path(stored.file_id)
        try:
            actual_size = blob_path.stat().st_size
        except OSError as error:
            _LOGGER.warning("符号文件不可访问（%s）：%s", blob_path, error)
            raise ToolInputError("符号文件不存在或不可读取") from error

        if stored.size_bytes > MAX_SYMBOL_FILE_BYTES or actual_size > MAX_SYMBOL_FILE_BYTES:
            raise ToolInputError("符号文件超过 512 MiB 上限")

        effective_kind = (
            _detect_symbol_kind(stored.name, blob_path)
            if normalized_kind == "auto"
            else normalized_kind
        )
        if effective_kind not in {"pdb", "dwarf"}:
            raise ToolInputError("无法识别符号文件类型，请显式指定 kind 为 pdb 或 dwarf")

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        network_state = disable_remote_symbol_servers(program)
        analyzer_name, applied, log_text = _run_symbol_analyzer(
            workspace,
            program_id,
            program,
            kind=effective_kind,
            local_path=blob_path,
            timeout_seconds=int(timeout_seconds),
        )
        return {
            "program_id": program_id,
            "file_id": stored.file_id,
            "file_name": stored.name,
            "symbols_sha256": stored.sha256,
            "kind": effective_kind,
            "analyzer": analyzer_name,
            "network_disabled": network_state,
            "applied": applied,
            "log": log_text,
            "caches_invalidated": True,
        }

    def demangle_symbols(
        names: list[str],
        scheme: str = "auto",
    ) -> dict[str, object]:
        if not isinstance(names, list) or not 1 <= len(names) <= _MAX_DEMANGLE_NAMES:
            raise ToolInputError(f"names 必须包含 1 到 {_MAX_DEMANGLE_NAMES} 个名称")
        if not all(isinstance(item, str) for item in names):
            raise ToolInputError("names 只能包含字符串")
        normalized_scheme = scheme.strip().lower()
        if normalized_scheme not in demangler.SCHEMES:
            raise ToolInputError("scheme 必须是 auto、swift、msvc、itanium 或 rust")
        results = demangler.demangle_names(names, scheme=normalized_scheme)
        return {
            "scheme": normalized_scheme,
            "count": len(results),
            "results": results,
        }

    def rtti_classes(
        program_id: str,
        contains: str | None = None,
        limit: int = 50,
        offset: int = 0,
        include_vtable_methods: bool = True,
        max_methods: int = 64,
    ) -> dict[str, object]:
        if not 1 <= int(limit) <= 500:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if int(offset) < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= int(max_methods) <= 512:
            raise ToolInputError("max_methods 必须在 1 到 512 之间")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        return rtti.extract_rtti_classes(
            program,
            contains=contains,
            limit=int(limit),
            offset=int(offset),
            include_vtable_methods=bool(include_vtable_methods),
            max_methods=int(max_methods),
        )

    def apply_recovered(
        program_id: str,
        source: str,
        dry_run: bool = True,
        limit: int = 500,
    ) -> dict[str, object]:
        normalized_source = source.strip().lower()
        if normalized_source not in _RECOVERED_SOURCES:
            raise ToolInputError("source 必须是 go、rtti、syscalls 或 fid")
        if not 1 <= int(limit) <= _MAX_APPLY_LIMIT:
            raise ToolInputError("limit 必须在 1 到 5000 之间")

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        proposals = _collect_recovered_proposals(program, normalized_source, int(limit))
        if dry_run:
            return {
                "program_id": program_id,
                "source": normalized_source,
                "dry_run": True,
                "proposed_count": len(proposals),
                "applied_count": 0,
                "skipped_count": 0,
                "proposals": proposals,
            }

        results: list[dict[str, object]] = []
        applied_count = 0
        skipped_count = 0
        user_source = _user_defined_source()
        listing = program.getListing() if callable(getattr(program, "getListing", None)) else None

        def _persist() -> None:
            try:
                workspace.save(
                    program_id,
                    preserve_search_index=False,
                    preserve_memory_mirror=True,
                )
            except TypeError:
                workspace.save(program_id)

        with program_transaction(
            program, f"Apply recovered {normalized_source}", persist=_persist
        ):
            for proposal in proposals:
                action = str(proposal["action"])
                addr_text = str(proposal["address"])
                resolved = api.toAddr(addr_text)
                if resolved is None:
                    skipped_count += 1
                    results.append({**proposal, "status": "skipped", "detail": "地址无法解析"})
                    continue
                if action == "rename_function":
                    fn = api.getFunctionAt(resolved)
                    if fn is None:
                        skipped_count += 1
                        results.append({**proposal, "status": "skipped", "detail": "地址无函数"})
                        continue
                    fn.setName(str(proposal["new_name"]), user_source)
                    applied_count += 1
                    results.append({**proposal, "status": "applied"})
                elif action == "set_comment":
                    if listing is None:
                        skipped_count += 1
                        results.append({**proposal, "status": "skipped", "detail": "程序无 listing"})
                        continue
                    c_type = _comment_type(str(proposal.get("comment_kind", "eol")))
                    listing.setComment(resolved, c_type, str(proposal["comment"]))
                    applied_count += 1
                    results.append({**proposal, "status": "applied"})
                else:
                    skipped_count += 1
                    results.append({**proposal, "status": "skipped", "detail": "未知动作"})

        return {
            "program_id": program_id,
            "source": normalized_source,
            "dry_run": False,
            "proposed_count": len(proposals),
            "applied_count": applied_count,
            "skipped_count": skipped_count,
            "results": results,
        }

    definitions = (
        ToolDefinition(
            "program_load_symbols",
            """从已上传的本地符号文件（PDB 或 DWARF）为已打开程序加载调试符号，全程零外网访问。

输入输出与副作用：输入程序会话标识、符号文件 file_id、可选 kind（auto/pdb/dwarf）与 timeout_seconds；拒绝 .dwo/.dwp 与超过 512 MiB 的文件，清空 PDB 远程符号服务器与 DWARF debuginfod 后在事务中运行 PdbUniversalAnalyzer 或 DWARFAnalyzer，并保存程序且失效搜索与反编译缓存。

何时使用：已上传本地 PDB 或分离 DWARF 调试文件、需要恢复函数名与类型时调用。
""",
            program_load_symbols,
        ),
        ToolDefinition(
            "demangle_symbols",
            """统一批量还原 Swift、MSVC、Itanium C++ 与 Rust 重整符号（最多 500 条）。

输入输出与副作用：输入 1 到 500 个重整名与可选 scheme（auto/swift/msvc/itanium/rust）；返回与输入同序的还原结果列表；只读，不修改程序。

何时使用：需要一次性还原跨语言重整符号名时调用。
""",
            demangle_symbols,
            annotations=_READ_ONLY,
            execution_lane="control",
        ),
        ToolDefinition(
            "rtti_classes",
            """从 Ghidra 重定位后的程序内存与符号表提取 MSVC / Itanium C++ RTTI 类与虚表方法。

输入输出与副作用：输入程序会话标识、可选名称过滤 contains、分页参数与虚表方法开关；读取 program.getMemory() 中已重定位的虚表指针槽并解析函数目标；只读，不修改程序。

何时使用：逆向 C++ 二进制需要恢复类层次与虚表分发目标时调用。
""",
            rtti_classes,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "apply_recovered",
            """将自动恢复的符号与注释（go/rtti/syscalls/fid）预览或批量回写到程序。

输入输出与副作用：输入程序会话标识、source（go/rtti/syscalls/fid）、dry_run（默认 true 仅预览）与 limit；dry_run=false 时在单个事务中写入并保存程序。

何时使用：先以 dry_run=true 审查候选改动，确认后再以 dry_run=false 批量落盘。
""",
            apply_recovered,
        ),
    )
    for definition in definitions:
        registry.register(definition)
