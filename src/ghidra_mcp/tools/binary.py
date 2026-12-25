"""二进制格式专用只读工具：Mach-O 概要、导入导出表与 Objective-C 元数据。"""
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from itertools import islice
import math
import sys
from time import monotonic
from typing import Any, Literal
import uuid

from mcp.types import ToolAnnotations

from .. import macho, objc_chained
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .listing import _page, _validate_page
from .navigation import ToolInputError

_MAX_LISTED_DYLIBS = _MAX_LISTED_RPATHS = 512
_OBJC_DEFAULT_TIMEOUT_SECONDS = 20.0
_ENCRYPTION_COMMANDS = (macho.LC_ENCRYPTION_INFO, macho.LC_ENCRYPTION_INFO_64)
_LEGACY_PLATFORMS = {macho.LC_VERSION_MIN_MACOSX: "macOS", macho.LC_VERSION_MIN_IPHONEOS: "iOS", macho.LC_VERSION_MIN_TVOS: "tvOS", macho.LC_VERSION_MIN_WATCHOS: "watchOS"}
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_DYLD_COMPONENT_FORMAT = "Extracted DYLD Component"
_OBJC_GETTERS = {"classes": "getClasses", "protocols": "getProtocols", "categories": "getCategories"}
_PROTO_METHOD_KEYS = ("instance_methods", "class_methods", "optional_instance_methods", "optional_class_methods")

def _call_opt(obj: Any, attr: str, default: Any = None) -> Any:
    fn = getattr(obj, attr, None)
    return fn() if callable(fn) else default

@contextmanager
def _open_macho_header(program: Any) -> Iterator[Any]:
    from ghidra.app.util.bin import FileBytesProvider
    from ghidra.app.util.bin.format.macho import MachHeader
    all_fb = program.getMemory().getAllFileBytes()
    if not all_fb:
        raise ToolInputError("程序没有保留原始文件字节，无法解析 Mach-O 头")
    provider = FileBytesProvider(all_fb[0])
    try:
        yield MachHeader(provider).parse()
    finally:
        provider.close()

def _read_file_bytes(program: Any, offset: int, size: int) -> bytes:
    from jpype import JArray, JByte
    fb = program.getMemory().getAllFileBytes()[0]
    length = int(fb.getSize())
    if offset < 0 or size < 0 or offset >= length:
        return b""
    buf = JArray(JByte)(min(size, length - offset))
    read = int(fb.getOriginalBytes(offset, buf))
    try:
        return memoryview(buf)[:read].tobytes()
    except TypeError:
        return bytes(v & 0xFF for v in buf[:read])

class _ObjcMetadataCancelled(Exception):
    """内部哨兵：Objc2TypeMetadata 构造达到时间预算或前景等待超时，禁止写入持久缓存。"""

    def __init__(self, *, in_progress: bool = False) -> None:
        super().__init__()
        self.in_progress = in_progress


def _is_cancelled_error(exc: BaseException) -> bool:
    return any("CancelledException" in cls.__name__ for cls in type(exc).__mro__)


def _sandbox_budget_state() -> tuple[float | None, bool]:
    mod = sys.modules.get("ghidra_mcp.code_sandbox")
    if mod is None:
        return None, False
    dl: float | None = None
    if callable(get_dl := getattr(mod, "current_sandbox_deadline", None)):
        try:
            raw = get_dl()
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                dl = float(raw)
        except Exception:
            pass
    cancelled = False
    if callable(is_cancel := getattr(mod, "is_sandbox_cancelled", None)):
        try:
            cancelled = bool(is_cancel())
        except Exception:
            pass
    return dl, cancelled


def _peek_cached_objc_metadata(workspace: Any, program: Any, program_id: str | None) -> Any | None:
    cache = getattr(workspace, "_objc_metadata_cache", None)
    if not isinstance(cache, dict):
        return None
    lock = getattr(workspace, "_lock", None)
    pid = program_id
    if pid is None and callable(find_rec := getattr(workspace, "_find_program_record", None)):
        try:
            found = find_rec(program)
            pid = found[0] if found is not None else None
        except Exception:
            pid = None
    if pid is None:
        return None
    if lock is not None:
        try:
            with lock:
                return cache.get(pid)
        except Exception:
            return None
    return cache.get(pid)


def _load_objc_metadata(
    workspace: ProgramWorkspace,
    program: Any,
    *,
    timeout_seconds: float | None = None,
    program_id: str | None = None,
) -> Any:
    if (warm := _peek_cached_objc_metadata(workspace, program, program_id)) is not None:
        return warm

    sb_dl, sb_cancelled = _sandbox_budget_state()
    if sb_cancelled:
        raise _ObjcMetadataCancelled(in_progress=False)

    eff_timeout: float | None = float(timeout_seconds) if timeout_seconds is not None and timeout_seconds > 0 else None
    if sb_dl is not None:
        rem_sb = sb_dl - monotonic()
        if rem_sb <= 0:
            raise _ObjcMetadataCancelled(in_progress=False)
        eff_timeout = rem_sb if eff_timeout is None else min(eff_timeout, rem_sb)

    def _build(target: Any) -> Any:
        from ghidra.app.util.bin.format.objc.objc2 import Objc2TypeMetadata
        from ghidra.app.util.importer import MessageLog

        if _sandbox_budget_state()[1]:
            raise _ObjcMetadataCancelled(in_progress=False)
        tm_fn = workspace.runtime.pyghidra.task_monitor
        if eff_timeout is not None and eff_timeout > 0:
            build_timeout = max(1, int(math.ceil(eff_timeout)))
            try:
                monitor = tm_fn(build_timeout)
            except TypeError:
                monitor = tm_fn()
        else:
            monitor = tm_fn()
        try:
            meta = Objc2TypeMetadata(target, monitor, MessageLog())
        except Exception as exc:
            if _is_cancelled_error(exc) or (callable(is_c := getattr(monitor, "isCancelled", None)) and is_c()):
                raise _ObjcMetadataCancelled(in_progress=False) from exc
            raise
        finally:
            if callable(cancel_fn := getattr(monitor, "cancel", None)):
                try:
                    cancel_fn()
                except Exception:
                    pass
        if callable(is_c := getattr(monitor, "isCancelled", None)) and is_c():
            try:
                if callable(close_fn := getattr(meta, "close", None)):
                    close_fn()
            except Exception:
                pass
            raise _ObjcMetadataCancelled(in_progress=False)
        return meta

    cached = getattr(workspace, "cached_objc_metadata", None)
    return cached(program, _build) if callable(cached) else _build(program)


def _has_objc_section_blocks(program: Any) -> bool:
    mem = _call_opt(program, "getMemory")
    if mem is None:
        return False
    for blk in _call_opt(mem, "getBlocks") or ():
        if _call_opt(blk, "isInitialized", True) is False or _call_opt(blk, "isOverlay", False) is True:
            continue
        bname = str(_call_opt(blk, "getName", "") or "").rsplit("::", 1)[-1]
        if bname in {"__objc_classlist", "__objc_catlist", "__objc_protolist"}:
            return True
    return False


class _ObjcMmapIndexTimedOut(Exception):
    """内部哨兵：纯 Python mmap ObjC 索引扫描达到时间预算，禁止写入持久 artifact 缓存。"""

    def __init__(self, partial_index: objc_chained.ParsedObjcIndex) -> None:
        super().__init__()
        self.partial_index = partial_index


def _make_symbol_resolver(
    api: Any, program: Any, *, deadline: float | None = None
) -> Callable[[int], str | None]:
    sym_table = _call_opt(program, "getSymbolTable")
    ref_mgr = _call_opt(program, "getReferenceManager")
    addr_space = _call_opt(_call_opt(program, "getAddressFactory"), "getDefaultAddressSpace")

    def _to_addr(va: int) -> Any | None:
        if addr_space is not None and callable(ga := getattr(addr_space, "getAddress", None)):
            try:
                return ga(va)
            except Exception:
                pass
        if api is not None and callable(ta := getattr(api, "toAddr", None)):
            try:
                return ta(va)
            except Exception:
                pass
        return None

    def _resolve(va: int) -> str | None:
        if sym_table is None:
            return None
        if _sandbox_budget_state()[1] or (deadline is not None and monotonic() >= deadline):
            return None
        addr = _to_addr(va)
        if addr is None:
            return None
        if callable(gps := getattr(sym_table, "getPrimarySymbol", None)):
            try:
                if (sym := gps(addr)) is not None and (sname := str(sym.getName())):
                    return sname
            except Exception:
                pass
        if ref_mgr is not None and callable(grf := getattr(ref_mgr, "getReferencesFrom", None)):
            try:
                for ref in grf(addr) or ():
                    if (to_addr := _call_opt(ref, "getToAddress")) is not None and callable(gps := getattr(sym_table, "getPrimarySymbol", None)):
                        if (sym := gps(to_addr)) is not None and (sname := str(sym.getName())):
                            return sname
            except Exception:
                pass
        return None

    return _resolve


def _try_load_mmap_objc_index(
    workspace: ProgramWorkspace,
    program_id: str,
    api: Any,
    program: Any,
    *,
    own_only: bool = False,
    mirror: Any | None = None,
    budget_seconds: float | None = None,
) -> objc_chained.ParsedObjcIndex | None:
    if (ps := _call_opt(program, "getDefaultPointerSize")) is not None and int(ps) != 8:
        return None
    if mirror is None and callable(fn := getattr(workspace, "get_existing_memory_mirror", None)):
        mirror = fn(program_id)
    has_blocks = _has_objc_section_blocks(program)
    if mirror is None and not has_blocks:
        return None
    if mirror is None and has_blocks and callable(get_mm := getattr(workspace, "get_memory_mirror", None)):
        try:
            mirror = get_mm(program_id)
        except Exception:
            mirror = None

    cache_key = f"objc_mmap_index:{int(own_only)}"
    if callable(ca := getattr(workspace, "cached_artifact", None)):
        existing = _peek_cached_artifact(workspace, program_id, cache_key)
        if isinstance(existing, objc_chained.ParsedObjcIndex):
            return existing

    sb_dl, sb_cancelled = _sandbox_budget_state()
    if sb_cancelled:
        return None
    eff_budget = (
        float(budget_seconds)
        if budget_seconds is not None and budget_seconds > 0
        else objc_chained._DEFAULT_OBJC_PARSE_BUDGET_SECONDS
    )
    if sb_dl is not None:
        rem_sb = sb_dl - monotonic()
        if rem_sb <= 0:
            return None
        eff_budget = min(eff_budget, rem_sb)

    ctx = _build_chained_fixup_context(workspace, program_id, api, program, mirror=mirror)
    if ctx is None:
        return None
    sections = objc_chained.discover_objc_section_ranges(ctx, program)
    if not any(sections.values()):
        return None

    def _build_index() -> objc_chained.ParsedObjcIndex:
        build_deadline = monotonic() + eff_budget
        own_ranges = _own_image_ranges(program) if own_only else None
        rem = build_deadline - monotonic()
        if rem <= 0 or _sandbox_budget_state()[1]:
            empty_timed_out = objc_chained.ParsedObjcIndex(
                classes=(), protocols=(), categories=(), timed_out=True
            )
            raise _ObjcMmapIndexTimedOut(empty_timed_out)
        parsed = objc_chained.parse_objc_metadata(
            ctx,
            program=program,
            mirror=mirror,
            section_ranges=sections,
            own_ranges=own_ranges,
            resolve_symbol_at=_make_symbol_resolver(api, program, deadline=build_deadline),
            budget_seconds=rem,
            is_cancelled=lambda: _sandbox_budget_state()[1],
        )
        assert parsed is not None
        if parsed.timed_out:
            raise _ObjcMmapIndexTimedOut(parsed)
        return parsed

    try:
        if callable(ca := getattr(workspace, "cached_artifact", None)):
            res = ca(program_id, cache_key, _build_index)
            return res if isinstance(res, objc_chained.ParsedObjcIndex) else None
        return _build_index()
    except _ObjcMmapIndexTimedOut as exc:
        return exc.partial_index


def _peek_cached_artifact(workspace: Any, program_id: str, key: str) -> Any | None:
    cache = getattr(workspace, "_artifact_cache", None)
    if cache is None or not callable(get_fn := getattr(cache, "get", None)):
        return None
    resolved_pid = program_id
    if callable(res_fn := getattr(workspace, "_resolve_open_id", None)):
        try:
            resolved_pid = res_fn(program_id)
        except Exception:
            resolved_pid = program_id
    try:
        hit, val = get_fn((resolved_pid, key))
        return val if hit else None
    except Exception:
        return None

def _own_image_ranges(program: Any) -> list[tuple[int, int]] | None:
    from ghidra.app.util.bin.format.macho.commands import SegmentCommand
    try:
        with _open_macho_header(program) as header:
            return [(int(c.getVMaddress()), int(c.getVMaddress()) + int(c.getVMsize())) for c in header.getLoadCommands() if isinstance(c, SegmentCommand) and int(c.getVMsize()) > 0] or None
    except Exception:  # noqa: BLE001
        return None

def _require_macho(program: Any, tool: str) -> None:
    fmt = str(program.getExecutableFormat())
    if "Mach-O" not in fmt and fmt != _DYLD_COMPONENT_FORMAT:
        raise ToolInputError(f"{tool} 只支持 Mach-O 程序；当前程序不是 Mach-O")

def _dylib_json(command: Any) -> dict[str, object]:
    lib = command.getDynamicLibrary()
    return {"name": str(lib.getName().getString()), "current_version": macho.format_version(int(lib.getCurrentVersion())), "compatibility_version": macho.format_version(int(lib.getCompatibilityVersion()))}

def _macho_summary(program: Any, header: Any, *, max_load_commands: int, max_entitlement_chars: int) -> dict[str, object]:
    commands = list(header.getLoadCommands())
    types = [int(c.getCommandType()) & 0xFFFFFFFF for c in commands]
    flags, cpu = int(header.getFlags()) & 0xFFFFFFFF, int(header.getCpuType())
    info: dict[str, object] = {
        "header": {
            "magic": f"0x{int(header.getMagic()) & 0xFFFFFFFF:08x}", "cpu_type": macho.cpu_type_name(cpu),
            "cpu_subtype": macho.arch_name(cpu, int(header.getCpuSubType())), "file_type": macho.file_type_name(int(header.getFileType())),
            "flags": macho.flag_names(flags), "flags_raw": f"0x{flags:08x}", "is_64bit": not bool(header.is32bit()),
            "load_command_count": int(header.getNumberOfCommands()), "load_commands_size": int(header.getSizeOfCommands()),
        },
        "uuid": None, "install_name": None, "platforms": [], "dylibs": [], "rpaths": [], "encryption": [],
        "code_signature": macho.read_code_signature(lambda _o, _s: b"", 0, 0, max_entitlement_chars=max_entitlement_chars),
        "load_command_counts": dict(Counter(macho.load_command_name(t) for t in types)),
        "load_commands": [{"index": i, "type": macho.load_command_name(t), "size": int(c.getCommandSize())} for i, (c, t) in enumerate(islice(zip(commands, types), max_load_commands))],
        "load_commands_truncated": len(commands) > max_load_commands,
    }
    dylibs, rpaths, platforms, encryption, dylib_total = [], [], [], [], 0
    for cmd, ct in zip(commands, types):
        if ct in macho.DYLIB_KINDS:
            dylib_total += 1
            if len(dylibs) < _MAX_LISTED_DYLIBS:
                dylibs.append({"kind": macho.DYLIB_KINDS[ct], **_dylib_json(cmd)})
        elif ct == macho.LC_ID_DYLIB:
            info["install_name"] = _dylib_json(cmd)["name"]
        elif ct == macho.LC_RPATH and len(rpaths) < _MAX_LISTED_RPATHS:
            rpaths.append(str(cmd.getPath().getString()))
        elif ct == macho.LC_UUID:
            info["uuid"] = str(uuid.UUID(bytes=bytes(v & 0xFF for v in cmd.getUUID())))
        elif ct == macho.LC_BUILD_VERSION:
            platforms.append({"platform": macho.platform_name(int(cmd.getPlatform())), "minos": macho.format_version(int(cmd.getMinOS())), "sdk": macho.format_version(int(cmd.getSdk())), "source": "LC_BUILD_VERSION"})
        elif ct in _LEGACY_PLATFORMS:
            platforms.append({"platform": _LEGACY_PLATFORMS[ct], "minos": macho.format_version(int(cmd.getVersion())), "sdk": macho.format_version(int(cmd.getSdk())), "source": macho.load_command_name(ct)})
        elif ct in _ENCRYPTION_COMMANDS:
            encryption.append({"command": macho.load_command_name(ct), "cryptid": int(cmd.getCryptID()), "offset": int(cmd.getCryptOffset()), "size": int(cmd.getCryptSize())})
        elif ct == macho.LC_CODE_SIGNATURE:
            info["code_signature"] = macho.read_code_signature(lambda off, sz: _read_file_bytes(program, off, sz), int(cmd.getLinkerDataOffset()), int(cmd.getLinkerDataSize()), max_entitlement_chars=max_entitlement_chars)
    encrypted = any(x["cryptid"] != 0 for x in encryption)
    info.update(dylibs=dylibs, dylibs_truncated=dylib_total > len(dylibs), rpaths=rpaths, platforms=platforms, encryption=encryption, encrypted=encrypted, warnings=["cryptid 非 0：__TEXT 仍被 FairPlay 加密，反汇编与反编译结果无意义；请先在设备上解密后重新上传"] if encrypted else [])
    return info

def _location_json(loc: Any) -> dict[str, object]:
    addr, ext, orig = loc.getAddress(), loc.getExternalSpaceAddress(), loc.getOriginalImportedName()
    return {
        "library": str(loc.getLibraryName()), "name": str(loc.getLabel()),
        "original_name": None if orig is None else str(orig), "address": None if addr is None else str(addr),
        "external_address": None if ext is None else str(ext), "is_function": bool(loc.isFunction()),
    }

def _import_items(manager: Any, library: str | None, contains: str | None) -> Iterator[Any]:
    for name in (str(n) for n in manager.getExternalLibraryNames()):
        if library is None or name == library:
            for loc in manager.getExternalLocations(name):
                if contains is None or contains in str(loc.getLabel()):
                    yield _location_json(loc)

def _objc_timeout_response(
    kind_key: str,
    items: list[dict[str, object]],
    *,
    offset: int,
    limit: int,
    scanned_entries: int,
    timeout_seconds: float,
    elapsed: float,
    resume_cursor: int | None = None,
    metadata_init_timed_out: bool = False,
    background_build_in_progress: bool = False,
    effective_timeout_seconds: float | None = None,
    has_filter: bool = False,
    include_methods: bool = True,
) -> dict[str, object]:
    next_offset: int | None = (offset + len(items)) if items else None
    if metadata_init_timed_out and background_build_in_progress:
        hint = (
            "ObjC 元数据初始化（Objc2TypeMetadata）正在后台单飞构建中且未被中止；"
            "稍后重试相同查询即可命中热缓存，或改用 symbols_list(contains='_OBJC_CLASS_$_') 快速枚举类名。"
        )
    elif metadata_init_timed_out:
        hint = (
            "ObjC 元数据初始化（Objc2TypeMetadata）达到时间预算上限；"
            "可增大 timeout_seconds（最高 300s）重试，或改用 symbols_list(contains='_OBJC_CLASS_$_') 快速枚举类名。"
        )
    elif not items:
        extras: list[str] = []
        if not has_filter:
            extras.append("传入 contains/name/query 缩小过滤范围")
        if include_methods:
            extras.append("设 include_methods=False 快速枚举类名")
        extra_str = ("；也可" + "或".join(extras)) if extras else ""
        if resume_cursor is not None and resume_cursor > 0:
            hint = (
                f"ObjC 元数据冷启动扫描达到时间预算上限，已缓存前 {resume_cursor} 项扫描进度；"
                f"重试相同查询或增大 timeout_seconds 将从游标 {resume_cursor} 续扫而不丢弃已完成进度{extra_str}。"
            )
        else:
            hint = f"ObjC 元数据扫描达到时间预算上限，当前窗口暂无命中；请增大 timeout_seconds 重试{extra_str}。"
    else:
        hint = (
            "ObjC 元数据/Chained-Fixups 扫描达到时间预算上限，已返回当前已解析的部分结果；"
            "可使用 next_offset 继续分页，或增大 timeout_seconds 完成剩余扫描。"
        )
    payload: dict[str, object] = {
        "items": items, kind_key: items, "count": len(items), "offset": offset, "limit": limit, "next_offset": next_offset,
        "truncated": True, "timed_out": True, "partial": True, "scanned_entries": scanned_entries,
        "timeout_seconds": float(timeout_seconds), "elapsed_seconds": round(elapsed, 3),
        "hint": hint,
    }
    if effective_timeout_seconds is not None and abs(float(effective_timeout_seconds) - float(timeout_seconds)) > 1e-3:
        payload["effective_timeout_seconds"] = round(float(effective_timeout_seconds), 3)
    if resume_cursor is not None:
        payload["resume_cursor"] = resume_cursor
    if metadata_init_timed_out:
        payload["metadata_init_timed_out"] = True
    if background_build_in_progress:
        payload["background_build_in_progress"] = True
    return payload

def register_binary_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def macho_info(program_id: str, max_load_commands: int = 100, max_entitlement_chars: int = 20_000) -> dict[str, object]:
        if not 1 <= max_load_commands <= 1000:
            raise ToolInputError("max_load_commands 必须在 1 到 1000 之间")
        if not 1 <= max_entitlement_chars <= 200_000:
            raise ToolInputError("max_entitlement_chars 必须在 1 到 200000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_macho(program, "macho_info")
        with _open_macho_header(program) as header:
            return _macho_summary(program, header, max_load_commands=max_load_commands, max_entitlement_chars=max_entitlement_chars)

    def imports_exports_list(
        program_id: str, kind: Literal["imports", "libraries", "exports"] | None = "imports",
        library: str | None = None, contains: str | None = None, offset: int = 0, limit: int = 100,
    ) -> list[dict[str, object]]:
        if kind is None or (isinstance(kind, str) and not kind.strip()):
            kind = "imports"
        if kind not in {"imports", "libraries", "exports"}:
            raise ToolInputError("kind 必须是 imports、libraries 或 exports")
        program = workspace.get(program_id).getCurrentProgram()
        if kind == "libraries":
            mgr = program.getExternalManager()
            return _page(({"name": str(n), "path": None if (p := mgr.getExternalLibraryPath(n)) is None else str(p), "ordinal": int(mgr.getLibraryOrdinal(n))} for n in mgr.getExternalLibraryNames() if contains is None or contains in str(n)), offset=offset, limit=limit)
        if kind == "imports":
            return _page(_import_items(program.getExternalManager(), library, contains), offset=offset, limit=limit)
        table = program.getSymbolTable()
        return _page(({"address": str(a), "name": name} for a in table.getExternalEntryPointIterator() for s in (table.getPrimarySymbol(a),) for name in (None if s is None else str(s.getName()),) if contains is None or (name is not None and contains in name)), offset=offset, limit=limit)

    def objc_classes(
        program_id: str, kind: Literal["classes", "protocols", "categories"] = "classes",
        contains: str | None = None, include_methods: bool = True, max_methods: int = 200,
        offset: int = 0, limit: int = 50, include_added_components: bool = False,
        name: str | None = None, query: str | None = None, timeout_seconds: float = _OBJC_DEFAULT_TIMEOUT_SECONDS,
    ) -> list[dict[str, object]] | dict[str, object]:
        if kind not in _OBJC_GETTERS:
            raise ToolInputError("kind 必须是 classes、protocols 或 categories")
        if not 1 <= max_methods <= 5000:
            raise ToolInputError("max_methods 必须在 1 到 5000 之间")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not (0.0 < float(timeout_seconds) <= 300.0):
            raise ToolInputError("timeout_seconds 必须是 (0, 300] 之间的数值")
        _validate_page(offset=offset, limit=limit)
        filters = [v for v in (contains, name, query) if v is not None]
        if len(set(filters)) > 1:
            raise ToolInputError("contains、name 与 query 不能同时传入不同值")
        wanted, t0 = (filters[0].lower() if filters else None), monotonic()
        sb_dl, sb_cancelled = _sandbox_budget_state()
        deadline = t0 + float(timeout_seconds)
        effective_timeout = float(timeout_seconds)
        if sb_dl is not None and sb_dl < deadline:
            deadline = sb_dl
            effective_timeout = max(0.001, deadline - t0)
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        _require_macho(program, "objc_classes")
        own_only = not include_added_components and str(program.getExecutableFormat()) == _DYLD_COMPONENT_FORMAT
        superclass_fn, timed_out, scanned = partial(_superclass_name, api), False, 0
        resume_cursor: int | None = None

        if sb_cancelled:
            return _objc_timeout_response(
                kind, [], offset=offset, limit=limit, scanned_entries=0,
                timeout_seconds=timeout_seconds, effective_timeout_seconds=effective_timeout,
                elapsed=monotonic() - t0, has_filter=wanted is not None, include_methods=include_methods,
            )

        if (
            mmap_index := _try_load_mmap_objc_index(
                workspace, program_id, api, program, own_only=own_only, budget_seconds=effective_timeout
            )
        ) is not None:
            matched_recs = _page(
                (rec for rec in mmap_index.records_for(kind) if wanted is None or wanted in str(rec.get("name", "")).lower()),
                offset=offset,
                limit=limit,
            )
            rendered = [_render_objc_record(kind, rec, include_methods, max_methods) for rec in matched_recs]
            if mmap_index.timed_out:
                return _objc_timeout_response(
                    kind,
                    rendered,
                    offset=offset,
                    limit=limit,
                    scanned_entries=len(mmap_index.records_for(kind)),
                    timeout_seconds=timeout_seconds,
                    effective_timeout_seconds=effective_timeout,
                    elapsed=monotonic() - t0,
                    has_filter=wanted is not None,
                    include_methods=include_methods,
                )
            return rendered

        def _load_meta_budgeted() -> Any:
            try:
                return _load_objc_metadata(workspace, program, timeout_seconds=effective_timeout, program_id=program_id)
            except TypeError:
                try:
                    return _load_objc_metadata(workspace, program, timeout_seconds=effective_timeout)
                except TypeError:
                    return _load_objc_metadata(workspace, program)

        def _iter_entries(meta: Any) -> Iterator[Any]:
            raw = getattr(meta, _OBJC_GETTERS[kind])()
            return iter(_own_image_entries(raw, _own_image_ranges(program))) if own_only else iter(raw)

        def _is_expired() -> bool:
            return _sandbox_budget_state()[1] or monotonic() >= deadline

        def _extract_batch(pairs: list[tuple[int | None, Any]], *, check_first: bool) -> list[tuple[int | None, dict[str, object]]]:
            nonlocal timed_out
            if not pairs or timed_out or (check_first and _is_expired() and not (timed_out := True)):
                return []
            ctx = _build_chained_fixup_context(workspace, program_id, api, program) if kind in {"classes", "categories"} and include_methods else None
            out: list[tuple[int | None, dict[str, object]]] = []
            for pos, (idx, entry) in enumerate(pairs):
                if (pos > 0 or check_first) and _is_expired():
                    timed_out = True
                    break
                out.append((idx, _extract_objc_record(kind, entry, superclass_name=superclass_fn, chained_ctx=ctx, include_methods=include_methods)))
            return out

        def _scan_meta(meta: Any, *, start_idx: int = 0, max_idx: int | None = None, count_scanned: bool = True) -> list[tuple[int, Any]]:
            nonlocal timed_out, scanned
            entries: list[tuple[int, Any]] = []
            raw_it = _iter_entries(meta)
            if start_idx > 0:
                raw_it = islice(raw_it, start_idx, None)
            for rel_idx, entry in enumerate(raw_it):
                abs_idx = start_idx + rel_idx
                if rel_idx > 0 and _is_expired():
                    timed_out = True
                    break
                if count_scanned:
                    scanned += 1
                entries.append((abs_idx, entry))
                if max_idx is not None and abs_idx >= max_idx:
                    break
            return entries

        if callable(ca := getattr(workspace, "cached_artifact", None)):
            cache: dict[str, Any] = ca(
                program_id,
                f"objc_index:{kind}:{int(own_only)}",
                lambda: {"names": None, "partial_names": [], "scan_cursor": 0, "records": {}},
            )
            records: dict[str, dict[str, object]] = cache["records"]
            if cache["names"] is None:
                try:
                    meta = _load_meta_budgeted()
                except _ObjcMetadataCancelled as exc:
                    prev_cursor = int(cache.get("scan_cursor") or 0)
                    return _objc_timeout_response(
                        kind, [], offset=offset, limit=limit, scanned_entries=prev_cursor,
                        timeout_seconds=timeout_seconds, effective_timeout_seconds=effective_timeout,
                        elapsed=monotonic() - t0, resume_cursor=prev_cursor,
                        metadata_init_timed_out=True, background_build_in_progress=exc.in_progress,
                        has_filter=wanted is not None, include_methods=include_methods,
                    )
                try:
                    prev_names: list[tuple[int, str]] = list(cache.get("partial_names") or ())
                    start_cursor = int(cache.get("scan_cursor") or len(prev_names))
                    scanned = len(prev_names)
                    scanned_pairs = _scan_meta(meta, start_idx=start_cursor)
                    new_names = [(i, _entry_name(kind, e).lower()) for i, e in scanned_pairs]
                    names_acc = prev_names + new_names
                    entry_map = {i: e for i, e in scanned_pairs}
                    if not timed_out:
                        cache["names"] = tuple(names_acc)
                        cache["partial_names"] = []
                        cache["scan_cursor"] = len(names_acc)
                    else:
                        cache["partial_names"] = names_acc
                        cache["scan_cursor"] = len(names_acc)
                        resume_cursor = len(names_acc)
                    page_idx = _page((i for i, ln in names_acc if wanted is None or wanted in ln), offset=offset, limit=limit)
                    missing_in_map = [(i, entry_map[i]) for i in page_idx if i in entry_map and (str(i) not in records or (include_methods and not records[str(i)].get("_methods_loaded", True)))]
                    for idx, rec in _extract_batch(missing_in_map, check_first=scanned > 0):
                        records[str(idx)] = rec
                    missing_earlier = [i for i in page_idx if i not in entry_map and (str(i) not in records or (include_methods and not records[str(i)].get("_methods_loaded", True)))]
                    if missing_earlier and not timed_out:
                        earlier_pairs = _scan_meta(meta, max_idx=max(missing_earlier), count_scanned=False)
                        earlier_map = {i: e for i, e in earlier_pairs}
                        for idx, rec in _extract_batch([(i, earlier_map[i]) for i in missing_earlier if i in earlier_map], check_first=False):
                            records[str(idx)] = rec
                finally:
                    meta.close()
            else:
                names = cache["names"]
                scanned = len(names)
                page_idx = _page((i for i, ln in names if wanted is None or wanted in ln), offset=offset, limit=limit)
                missing = [i for i in page_idx if str(i) not in records or (include_methods and not records[str(i)].get("_methods_loaded", True))]
                if missing:
                    try:
                        meta = _load_meta_budgeted()
                    except _ObjcMetadataCancelled as exc:
                        rendered = [_render_objc_record(kind, records[str(i)], include_methods, max_methods) for i in page_idx if str(i) in records]
                        return _objc_timeout_response(
                            kind, rendered, offset=offset, limit=limit, scanned_entries=scanned,
                            timeout_seconds=timeout_seconds, effective_timeout_seconds=effective_timeout,
                            elapsed=monotonic() - t0, metadata_init_timed_out=True,
                            background_build_in_progress=exc.in_progress,
                            has_filter=wanted is not None, include_methods=include_methods,
                        )
                    try:
                        entries = _scan_meta(meta, max_idx=max(missing), count_scanned=False)
                        if entries and not timed_out:
                            if _is_expired():
                                timed_out = True
                            else:
                                entry_map = {i: e for i, e in entries}
                                for idx, rec in _extract_batch([(i, entry_map[i]) for i in missing if i in entry_map], check_first=False):
                                    records[str(idx)] = rec
                    finally:
                        meta.close()
            rendered = [_render_objc_record(kind, records[str(i)], include_methods, max_methods) for i in page_idx if str(i) in records]
        else:
            try:
                meta = _load_meta_budgeted()
            except _ObjcMetadataCancelled as exc:
                return _objc_timeout_response(
                    kind, [], offset=offset, limit=limit, scanned_entries=0,
                    timeout_seconds=timeout_seconds, effective_timeout_seconds=effective_timeout,
                    elapsed=monotonic() - t0, metadata_init_timed_out=True,
                    background_build_in_progress=exc.in_progress,
                    has_filter=wanted is not None, include_methods=include_methods,
                )
            try:
                matched_seen, page_entries = 0, []
                for idx, entry in enumerate(_iter_entries(meta)):
                    if idx > 0 and _is_expired():
                        timed_out = True
                        break
                    scanned += 1
                    if wanted is not None and wanted not in _entry_name(kind, entry).lower():
                        continue
                    if matched_seen >= offset:
                        page_entries.append(entry)
                    matched_seen += 1
                    if len(page_entries) >= limit or matched_seen >= offset + limit:
                        break
                rendered = [_render_objc_record(kind, rec, include_methods, max_methods) for _, rec in _extract_batch([(None, e) for e in page_entries], check_first=scanned > 0)]
            finally:
                meta.close()

        return (
            _objc_timeout_response(
                kind, rendered, offset=offset, limit=limit, scanned_entries=scanned,
                timeout_seconds=timeout_seconds, effective_timeout_seconds=effective_timeout,
                elapsed=monotonic() - t0, resume_cursor=resume_cursor,
                has_filter=wanted is not None, include_methods=include_methods,
            )
            if timed_out
            else rendered
        )

    for name, summary, io, when, fn in (
        ("macho_info", "读取 Mach-O 程序的头部、依赖库、平台、加密状态与代码签名摘要。", "输入程序会话标识、max_load_commands（默认 100）与 max_entitlement_chars（默认 20000）；返回头信息、UUID、平台、依赖库、rpath、加密状态与警告、entitlements 及加载命令统计；只读；非 Mach-O 报错。", "分析 iOS/macOS 二进制的第一步；需要符号或导入表改用 symbols_list / imports_exports_list。", macho_info),
        ("imports_exports_list", "分页列出程序的外部库、导入符号与导出入口。", "输入程序会话标识与 kind（libraries/imports/exports，默认 imports），可按 library、contains 过滤并以 offset/limit（1..1000）分页；只读。", "评估依赖 API、定位导入入口或枚举导出时调用；需要全部符号改用 symbols_list。", imports_exports_list),
        ("objc_classes", "分页列出 Mach-O 程序中的 Objective-C 类、协议与分类及其方法。", "输入程序会话标识与 kind（classes/protocols/categories），支持 contains/name/query 过滤、offset/limit 分页、include_methods/max_methods、include_added_components 与 timeout_seconds（默认 20s，超时返回部分结果）；只读；非 Mach-O 报错。", "逆向 iOS 应用定位 ObjC 类与方法实现；需要 Swift 类型改用 swift_types，需要选择子调用点改用 objc_xrefs。", objc_classes),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, annotations=_READ_ONLY))

def _own_image_entries(entries: Any, ranges: list[tuple[int, int]] | None) -> Iterator[Any]:
    for e in entries:
        if ranges is None or any(s <= int(g() if (g := getattr(e, "getIndex", None)) is not None else e.getBase()) < end for s, end in ranges):
            yield e

def _entry_name(kind: str, entry: Any) -> str:
    return ("" if (d := entry.getData()) is None else str(d.getName() or "")) if kind == "classes" else str(entry.getName() or "")

def _protocol_names(protocol_list: Any) -> list[str]:
    return [] if protocol_list is None else [str(p.getName()) for p in protocol_list.getProtocols()]

def _superclass_name(api: Any, superclass: Any) -> str | None:
    if superclass is None:
        return None
    if (data := superclass.getData()) is not None:
        return str(data.getName())
    sym = api.getCurrentProgram().getSymbolTable().getPrimarySymbol(api.toAddr(superclass.getIndex()))
    return None if sym is None else str(sym.getName()).removeprefix("_OBJC_CLASS_$_")

def _method_types_str(method: Any) -> str:
    return "" if (val := _call_opt(method, "getTypes")) is None else str(val)

def _extract_method_tuples(method_list: Any) -> tuple[tuple[str, str, str], ...]:
    return () if method_list is None else tuple((str(m.getName()), hex(int(m.getImplementation())), _method_types_str(m)) for m in method_list.getMethods())

def _program_image_base(program: Any) -> int | None:
    try:
        base_obj = _call_opt(program, "getImageBase")
        off = None if base_obj is None else _call_opt(base_obj, "getOffset")
        val = None if off is None else int(off) & 0xFFFFFFFFFFFFFFFF
        return val if val and val > 0 else None
    except Exception:  # noqa: BLE001
        return None

def _chained_fixup_header_hints(program: Any) -> tuple[int | None, int | None, int | None, tuple[objc_chained.ChainedSegmentFormat, ...], tuple[tuple[int, int], ...]]:
    program_base, text_vmaddr, pointer_format, fixups_raw, raw_segments = _program_image_base(program), None, None, None, []
    try:
        with _open_macho_header(program) as header:
            for cmd in header.getLoadCommands():
                ct = int(cmd.getCommandType()) & 0xFFFFFFFF
                if ct == macho.LC_SEGMENT_64:
                    seg_name, vm_fn = str(_call_opt(cmd, "getSegmentName", "")), getattr(cmd, "getVMaddress", None)
                    vm_addr, vm_size, prot = (int(vm_fn()) if callable(vm_fn) else 0), int(_call_opt(cmd, "getVMsize", 0)), _call_opt(cmd, "getInitProtection")
                    raw_segments.append((seg_name, vm_addr, vm_size, prot is not None and vm_size > 0 and (int(prot) & 0x4) != 0))
                    if text_vmaddr is None and seg_name == "__TEXT" and callable(vm_fn):
                        text_vmaddr = vm_addr
                elif ct == macho.LC_DYLD_CHAINED_FIXUPS and fixups_raw is None:
                    ofn = getattr(cmd, "getLinkerDataOffset", None) or getattr(cmd, "getDataOffset", None)
                    sfn = getattr(cmd, "getLinkerDataSize", None) or getattr(cmd, "getDataSize", None)
                    if callable(ofn) and callable(sfn) and (off := int(ofn())) >= 0 and (sz := int(sfn())) > 0:
                        fixups_raw = _read_file_bytes(program, off, min(sz, objc_chained.MAX_CHAINED_FIXUPS_BYTES))
    except Exception:  # noqa: BLE001
        pass

    if text_vmaddr is not None and program_base is not None:
        slide: int | None = program_base - text_vmaddr
        effective_base: int | None = program_base
    elif text_vmaddr is not None:
        slide, effective_base = 0, text_vmaddr
    else:
        slide, effective_base = None, program_base

    applied, seg_ranges, exec_ranges = slide or 0, [], []
    for seg_name, vm_addr, vm_size, is_exec in raw_segments:
        start = vm_addr if seg_name == "__PAGEZERO" else (vm_addr + applied) & 0xFFFFFFFFFFFFFFFF
        end = (start + vm_size) & 0xFFFFFFFFFFFFFFFF if vm_size > 0 else start
        seg_ranges.append((start, end))
        if is_exec and vm_size > 0:
            exec_ranges.append((start, end))

    seg_fmts: tuple[objc_chained.ChainedSegmentFormat, ...] = ()
    if fixups_raw:
        seg_fmts = objc_chained.parse_chained_fixups_segments(fixups_raw, image_base=effective_base or 0, segment_ranges=seg_ranges)
        pointer_format = seg_fmts[0].pointer_format if seg_fmts else objc_chained.parse_chained_fixups_pointer_format(fixups_raw)
    return effective_base, slide, pointer_format, seg_fmts, tuple(exec_ranges)

def _build_chained_fixup_context(workspace: ProgramWorkspace, program_id: str, api: Any, program: Any, *, mirror: Any | None = None) -> objc_chained.ChainedFixupContext | None:
    if mirror is None and callable(fn := getattr(workspace, "get_existing_memory_mirror", None)):
        mirror = fn(program_id)
    ib, sl, pf, sf, er = _chained_fixup_header_hints(program)
    return objc_chained.build_context_from_program(program, api=api, mirror=mirror, image_base=ib, slide=sl, pointer_format=pf, segment_formats=sf, exec_ranges=er)

def _methods_have_hard_corruption(methods: tuple[tuple[str, str, str], ...]) -> bool:
    for sel, ih, types in methods:
        if not sel or sel == "None" or not objc_chained.is_plausible_selector(sel) or (types and types != "None" and not objc_chained.is_plausible_types(types)):
            return True
        try:
            if int(ih, 16) >= (1 << 48):
                return True
        except ValueError:
            return True
    return False

def _methods_look_unfixed(methods: tuple[tuple[str, str, str], ...], chained_ctx: objc_chained.ChainedFixupContext | None) -> bool:
    if chained_ctx is None or not chained_ctx.mapped_ranges:
        return False
    return _methods_have_hard_corruption(methods) or any((imp := int(ih, 16)) != 0 and not chained_ctx.contains_exec(imp) for _, ih, _ in methods)

def _raw_base_methods_candidates(data: Any, method_list: Any, chained_ctx: objc_chained.ChainedFixupContext) -> list[tuple[int, int | None]]:
    cands, seen = [], set()
    def _add(raw_ptr: int, slot_va: int | None = None) -> None:
        if raw_ptr not in seen:
            seen.add(raw_ptr)
            cands.append((raw_ptr, slot_va))

    for attr in ("getIndex", "getBase"):
        try:
            if (va := _call_opt(data, attr)) is not None and (ro_va := int(va) & 0xFFFFFFFFFFFFFFFF):
                if (raw := objc_chained.read_class_ro_base_methods_pointer(chained_ctx, ro_va)) is not None:
                    _add(raw, ro_va + objc_chained.CLASS_RO_BASE_METHODS_OFFSET_64)
                    break
        except Exception:
            pass
    for target, attrs, nonzero in ((data, ("getBaseMethodsPointer", "getBaseMethodsAddress"), False), (method_list, ("getIndex", "getBase"), True)):
        for attr in (attrs if target is not None else ()):
            try:
                if (val := _call_opt(target, attr)) is not None and ((iv := int(val) & 0xFFFFFFFFFFFFFFFF) != 0 or not nonzero):
                    _add(iv)
            except Exception:
                pass
    return cands

def _extract_class_methods(data: Any, chained_ctx: objc_chained.ChainedFixupContext | None) -> tuple[tuple[tuple[str, str, str], ...], objc_chained.MethodListStatus]:
    if data is None:
        return (), "empty"
    method_list: Any = None
    try:
        method_list = data.getBaseMethods()
        ghidra_methods = _extract_method_tuples(method_list)
    except Exception:  # noqa: BLE001
        ghidra_methods = ()
    suspicious = bool(ghidra_methods) and _methods_look_unfixed(ghidra_methods, chained_ctx)
    if ghidra_methods and not suspicious:
        return ghidra_methods, "ok"
    if chained_ctx is None:
        return (ghidra_methods, "ok") if ghidra_methods else ((), "empty")
    raw_cands = _raw_base_methods_candidates(data, method_list, chained_ctx)
    if not raw_cands:
        return (((), "invalid_or_unfixed") if _methods_have_hard_corruption(ghidra_methods) else (ghidra_methods, "ok")) if suspicious else ((), "empty")
    saw_zero, empty_res = False, None
    for raw_ptr, slot_va in raw_cands:
        if raw_ptr == 0:
            saw_zero = True
            continue
        parsed = objc_chained.parse_method_list(chained_ctx, raw_ptr, slot_va=slot_va)
        if parsed.status == "chained_fallback":
            return parsed.methods, parsed.status
        if parsed.status == "empty" and empty_res is None:
            empty_res = parsed
    if empty_res is not None:
        return empty_res.methods, empty_res.status
    return ((), "empty") if saw_zero and not suspicious and len(raw_cands) == 1 else ((), "invalid_or_unfixed")

def _decode_chained_method_imps(
    methods: tuple[tuple[str, str, str], ...],
    chained_ctx: objc_chained.ChainedFixupContext,
) -> tuple[tuple[str, str, str], ...] | None:
    if not methods:
        return None
    decoded: list[tuple[str, str, str]] = []
    changed = False
    for sel, ih, types in methods:
        if not sel or sel == "None" or not objc_chained.is_plausible_selector(sel):
            return None
        if types and types != "None" and not objc_chained.is_plausible_types(types):
            return None
        try:
            raw_imp = int(ih, 16)
        except ValueError:
            return None
        if raw_imp == 0:
            decoded.append((sel, "0x0", types))
            continue
        if raw_imp < (1 << 48) and chained_ctx.contains_exec(raw_imp):
            decoded.append((sel, hex(raw_imp), types))
            continue
        cands = objc_chained.decode_chained_pointer_candidates(
            raw_imp,
            image_base=chained_ctx.image_base,
            slide=chained_ctx.slide,
            mapped_ranges=chained_ctx.mapped_ranges,
            pointer_format=chained_ctx.pointer_format,
        )
        fixed_imp = next((va for va in cands if chained_ctx.contains_exec(va)), None)
        if fixed_imp is None:
            return None
        decoded.append((sel, hex(fixed_imp), types))
        changed = changed or fixed_imp != raw_imp
    return tuple(decoded) if changed else None


def _raw_category_methods_candidates(
    category: Any,
    method_list: Any,
    *,
    slot_offset: int,
    ptr_attrs: tuple[str, ...],
    chained_ctx: objc_chained.ChainedFixupContext,
) -> list[tuple[int, int | None]]:
    cands: list[tuple[int, int | None]] = []
    seen: set[int] = set()

    def _add(raw_ptr: int, slot_va: int | None = None) -> None:
        if raw_ptr not in seen:
            seen.add(raw_ptr)
            cands.append((raw_ptr, slot_va))

    for attr in ("getIndex", "getBase"):
        try:
            if (va := _call_opt(category, attr)) is not None and (cat_va := int(va) & 0xFFFFFFFFFFFFFFFF):
                slot_va = cat_va + slot_offset
                if chained_ctx.contains(slot_va, 8) and (raw := chained_ctx.read_u64(slot_va)) is not None:
                    _add(raw, slot_va)
                    break
        except Exception:
            pass
    for target, attrs, nonzero in ((category, ptr_attrs, False), (method_list, ("getIndex", "getBase"), True)):
        for attr in (attrs if target is not None else ()):
            try:
                if (val := _call_opt(target, attr)) is not None and ((iv := int(val) & 0xFFFFFFFFFFFFFFFF) != 0 or not nonzero):
                    _add(iv)
            except Exception:
                pass
    return cands


def _extract_category_methods(
    category: Any,
    getter_name: str,
    *,
    slot_offset: int,
    ptr_attrs: tuple[str, ...],
    chained_ctx: objc_chained.ChainedFixupContext | None,
) -> tuple[tuple[tuple[str, str, str], ...], objc_chained.MethodListStatus]:
    if category is None:
        return (), "empty"
    method_list: Any = None
    try:
        method_list = _call_opt(category, getter_name)
        ghidra_methods = _extract_method_tuples(method_list)
    except Exception:  # noqa: BLE001
        ghidra_methods = ()
    suspicious = bool(ghidra_methods) and _methods_look_unfixed(ghidra_methods, chained_ctx)
    if ghidra_methods and not suspicious:
        return ghidra_methods, "ok"
    if chained_ctx is None:
        return (ghidra_methods, "ok") if ghidra_methods else ((), "empty")
    raw_cands = _raw_category_methods_candidates(
        category, method_list, slot_offset=slot_offset, ptr_attrs=ptr_attrs, chained_ctx=chained_ctx,
    )
    saw_zero, empty_res = False, None
    for raw_ptr, slot_va in raw_cands:
        if raw_ptr == 0:
            saw_zero = True
            continue
        parsed = objc_chained.parse_method_list(chained_ctx, raw_ptr, slot_va=slot_va)
        if parsed.status == "chained_fallback":
            return parsed.methods, parsed.status
        if parsed.status == "empty" and empty_res is None:
            empty_res = parsed
    if suspicious and (decoded_imps := _decode_chained_method_imps(ghidra_methods, chained_ctx)) is not None:
        return decoded_imps, "chained_fallback"
    if not raw_cands:
        return (((), "invalid_or_unfixed") if _methods_have_hard_corruption(ghidra_methods) else (ghidra_methods, "ok")) if suspicious else ((), "empty")
    if empty_res is not None and not suspicious:
        return empty_res.methods, empty_res.status
    return ((), "empty") if saw_zero and not suspicious and len(raw_cands) == 1 else ((), "invalid_or_unfixed")


def _combine_method_list_status(*statuses: objc_chained.MethodListStatus) -> objc_chained.MethodListStatus:
    return next((s for s in ("invalid_or_unfixed", "chained_fallback", "ok") if s in statuses), "empty")  # type: ignore[return-value]

def _extract_objc_record(kind: str, entry: Any, *, superclass_name: Callable[[Any], str | None], chained_ctx: objc_chained.ChainedFixupContext | None = None, include_methods: bool = True) -> dict[str, object]:
    if kind == "classes":
        data = entry.getData()
        if include_methods:
            meta = entry.getISA()
            inst_m, inst_s = _extract_class_methods(data, chained_ctx)
            cls_m, cls_s = _extract_class_methods(None if meta is None else meta.getData(), chained_ctx)
            status = _combine_method_list_status(inst_s, cls_s)
        else:
            inst_m, cls_m, status = (), (), "empty"
        return {
            "name": "" if data is None else str(data.getName() or ""), "superclass": superclass_name(entry.getSuperClass()),
            "protocols": () if data is None else tuple(_protocol_names(data.getBaseProtocols())),
            "instance_methods": inst_m, "class_methods": cls_m, "method_list_status": status, "_methods_loaded": include_methods,
        }
    if kind == "protocols":
        return {
            "name": str(entry.getName()), "_methods_loaded": include_methods,
            **{k: (_extract_method_tuples(getattr(entry, g)()) if include_methods else ()) for k, g in zip(_PROTO_METHOD_KEYS, ("getInstanceMethods", "getClassMethods", "getOptionalInstanceMethods", "getOptionalClassMethods"))},
        }
    td = None if (t := entry.getCls()) is None else t.getData()
    if include_methods:
        inst_m, inst_s = _extract_category_methods(
            entry, "getInstanceMethods",
            slot_offset=objc_chained.CATEGORY_INSTANCE_METHODS_OFFSET_64,
            ptr_attrs=("getInstanceMethodsPointer", "getInstanceMethodsAddress"),
            chained_ctx=chained_ctx,
        )
        cls_m, cls_s = _extract_category_methods(
            entry, "getClassMethods",
            slot_offset=objc_chained.CATEGORY_CLASS_METHODS_OFFSET_64,
            ptr_attrs=("getClassMethodsPointer", "getClassMethodsAddress"),
            chained_ctx=chained_ctx,
        )
        status = _combine_method_list_status(inst_s, cls_s)
    else:
        inst_m, cls_m, status = (), (), "empty"
    return {
        "name": str(entry.getName()), "class": None if td is None else str(td.getName()), "protocols": tuple(_protocol_names(entry.getProtocols())),
        "instance_methods": inst_m, "class_methods": cls_m, "method_list_status": status, "_methods_loaded": include_methods,
    }

def _render_objc_record(kind: str, record: dict[str, Any], include_methods: bool, max_methods: int) -> dict[str, object]:
    if kind == "protocols":
        item: dict[str, object] = {"name": record["name"]}
        keys: tuple[str, ...] = _PROTO_METHOD_KEYS
    else:
        extra = {"superclass": record["superclass"]} if kind == "classes" else {"class": record["class"]}
        item, keys = {"name": record["name"], **extra, "protocols": list(record["protocols"])}, ("instance_methods", "class_methods")
    if not include_methods:
        return item
    truncated = False
    for k in keys:
        ms = record[k]
        item[k] = [{"selector": s, "implementation": imp, "types": t} for s, imp, t in ms[:max_methods]]
        truncated = truncated or len(ms) > max_methods
    item["methods_truncated"] = truncated
    if (st := record.get("method_list_status")) in {"chained_fallback", "invalid_or_unfixed"}:
        item["method_list_status"] = st
    return item
