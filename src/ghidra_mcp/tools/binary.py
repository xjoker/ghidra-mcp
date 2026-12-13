"""二进制格式专用只读工具：Mach-O 概要、导入导出表与 Objective-C 元数据。"""

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from itertools import islice
from time import monotonic
from typing import Any, Literal
import uuid

from mcp.types import ToolAnnotations

from .. import macho, objc_chained
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .listing import _page, _validate_page
from .navigation import ToolInputError

_MAX_LISTED_DYLIBS = 512
_MAX_LISTED_RPATHS = 512
_OBJC_DEFAULT_TIMEOUT_SECONDS = 20.0
_ENCRYPTION_COMMANDS = (macho.LC_ENCRYPTION_INFO, macho.LC_ENCRYPTION_INFO_64)
_LEGACY_PLATFORMS = {
    macho.LC_VERSION_MIN_MACOSX: "macOS",
    macho.LC_VERSION_MIN_IPHONEOS: "iOS",
    macho.LC_VERSION_MIN_TVOS: "tvOS",
    macho.LC_VERSION_MIN_WATCHOS: "watchOS",
}
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


@contextmanager
def _open_macho_header(program: Any) -> Iterator[Any]:
    from ghidra.app.util.bin import FileBytesProvider
    from ghidra.app.util.bin.format.macho import MachHeader

    all_file_bytes = program.getMemory().getAllFileBytes()
    if not all_file_bytes:
        raise ToolInputError("程序没有保留原始文件字节，无法解析 Mach-O 头")
    provider = FileBytesProvider(all_file_bytes[0])
    try:
        yield MachHeader(provider).parse()
    finally:
        provider.close()


def _read_file_bytes(program: Any, offset: int, size: int) -> bytes:
    from jpype import JArray, JByte

    all_file_bytes = program.getMemory().getAllFileBytes()
    file_bytes = all_file_bytes[0]
    length = int(file_bytes.getSize())
    if offset < 0 or size < 0 or offset >= length:
        return b""
    wanted = min(size, length - offset)
    buffer = JArray(JByte)(wanted)
    read = int(file_bytes.getOriginalBytes(offset, buffer))
    try:
        # JPype 的基本类型数组支持缓冲区协议；逐字节转换在几 MB 的节上要慢几个数量级。
        return memoryview(buffer)[:read].tobytes()
    except TypeError:
        return bytes(value & 0xFF for value in buffer[:read])


def _load_objc_metadata(workspace: ProgramWorkspace, program: Any) -> Any:
    def _build(target: Any) -> Any:
        from ghidra.app.util.bin.format.objc.objc2 import Objc2TypeMetadata
        from ghidra.app.util.importer import MessageLog

        return Objc2TypeMetadata(target, workspace.runtime.pyghidra.task_monitor(), MessageLog())

    cached_loader = getattr(workspace, "cached_objc_metadata", None)
    if callable(cached_loader):
        return cached_loader(program, _build)
    return _build(program)


def _own_image_ranges(program: Any) -> list[tuple[int, int]] | None:
    """主 Mach-O 自己的段在程序里的地址范围；读不到文件头时返回 None（不做范围过滤）。"""
    from ghidra.app.util.bin.format.macho.commands import SegmentCommand

    try:
        with _open_macho_header(program) as header:
            ranges = [
                (
                    int(command.getVMaddress()),
                    int(command.getVMaddress()) + int(command.getVMsize()),
                )
                for command in header.getLoadCommands()
                if isinstance(command, SegmentCommand) and int(command.getVMsize()) > 0
            ]
    except Exception:  # noqa: BLE001 - 没有原始文件字节或文件头损坏时放弃过滤
        return None
    return ranges or None


# ---- 共用校验 ---------------------------------------------------------------------------------


# dyld_shared_cache 镜像经 DyldCacheExtractLoader 导入，仍是 Mach-O，只是格式名不同。
_DYLD_COMPONENT_FORMAT = "Extracted DYLD Component"


def _require_macho(program: Any, tool: str) -> None:
    executable_format = str(program.getExecutableFormat())
    if "Mach-O" not in executable_format and executable_format != _DYLD_COMPONENT_FORMAT:
        raise ToolInputError(f"{tool} 只支持 Mach-O 程序；当前程序不是 Mach-O")


# ---- macho_info -------------------------------------------------------------------------------


def _dylib_json(command: Any) -> dict[str, object]:
    library = command.getDynamicLibrary()
    return {
        "name": str(library.getName().getString()),
        "current_version": macho.format_version(int(library.getCurrentVersion())),
        "compatibility_version": macho.format_version(int(library.getCompatibilityVersion())),
    }


def _macho_summary(
    program: Any, header: Any, *, max_load_commands: int, max_entitlement_chars: int
) -> dict[str, object]:
    commands = list(header.getLoadCommands())
    types = [int(command.getCommandType()) & 0xFFFFFFFF for command in commands]
    counts = Counter(macho.load_command_name(command_type) for command_type in types)
    flags = int(header.getFlags()) & 0xFFFFFFFF
    info: dict[str, object] = {
        "header": {
            "magic": f"0x{int(header.getMagic()) & 0xFFFFFFFF:08x}",
            "cpu_type": macho.cpu_type_name(int(header.getCpuType())),
            "cpu_subtype": macho.arch_name(int(header.getCpuType()), int(header.getCpuSubType())),
            "file_type": macho.file_type_name(int(header.getFileType())),
            "flags": macho.flag_names(flags),
            "flags_raw": f"0x{flags:08x}",
            "is_64bit": not bool(header.is32bit()),
            "load_command_count": int(header.getNumberOfCommands()),
            "load_commands_size": int(header.getSizeOfCommands()),
        },
        "uuid": None,
        "install_name": None,
        "platforms": [],
        "dylibs": [],
        "rpaths": [],
        "encryption": [],
        "code_signature": macho.read_code_signature(
            lambda _o, _s: b"", 0, 0, max_entitlement_chars=max_entitlement_chars
        ),
        "load_command_counts": dict(counts),
        "load_commands": [
            {
                "index": index,
                "type": macho.load_command_name(command_type),
                "size": int(command.getCommandSize()),
            }
            for index, (command, command_type) in enumerate(
                islice(zip(commands, types), max_load_commands)
            )
        ],
        "load_commands_truncated": len(commands) > max_load_commands,
    }
    dylibs: list[dict[str, object]] = []
    rpaths: list[str] = []
    platforms: list[dict[str, str]] = []
    encryption: list[dict[str, object]] = []
    dylib_total = 0
    for command, command_type in zip(commands, types):
        if command_type in macho.DYLIB_KINDS:
            dylib_total += 1
            if len(dylibs) < _MAX_LISTED_DYLIBS:
                dylibs.append({"kind": macho.DYLIB_KINDS[command_type], **_dylib_json(command)})
        elif command_type == macho.LC_ID_DYLIB:
            info["install_name"] = _dylib_json(command)["name"]
        elif command_type == macho.LC_RPATH and len(rpaths) < _MAX_LISTED_RPATHS:
            rpaths.append(str(command.getPath().getString()))
        elif command_type == macho.LC_UUID:
            info["uuid"] = str(uuid.UUID(bytes=bytes(value & 0xFF for value in command.getUUID())))
        elif command_type == macho.LC_BUILD_VERSION:
            platforms.append(
                {
                    "platform": macho.platform_name(int(command.getPlatform())),
                    "minos": macho.format_version(int(command.getMinOS())),
                    "sdk": macho.format_version(int(command.getSdk())),
                    "source": "LC_BUILD_VERSION",
                }
            )
        elif command_type in _LEGACY_PLATFORMS:
            platforms.append(
                {
                    "platform": _LEGACY_PLATFORMS[command_type],
                    "minos": macho.format_version(int(command.getVersion())),
                    "sdk": macho.format_version(int(command.getSdk())),
                    "source": macho.load_command_name(command_type),
                }
            )
        elif command_type in _ENCRYPTION_COMMANDS:
            encryption.append(
                {
                    "command": macho.load_command_name(command_type),
                    "cryptid": int(command.getCryptID()),
                    "offset": int(command.getCryptOffset()),
                    "size": int(command.getCryptSize()),
                }
            )
        elif command_type == macho.LC_CODE_SIGNATURE:
            info["code_signature"] = macho.read_code_signature(
                lambda offset, size: _read_file_bytes(program, offset, size),
                int(command.getLinkerDataOffset()),
                int(command.getLinkerDataSize()),
                max_entitlement_chars=max_entitlement_chars,
            )
    encrypted = any(item["cryptid"] != 0 for item in encryption)
    info.update(
        dylibs=dylibs,
        dylibs_truncated=dylib_total > len(dylibs),
        rpaths=rpaths,
        platforms=platforms,
        encryption=encryption,
        encrypted=encrypted,
        warnings=(
            [
                "cryptid 非 0：__TEXT 仍被 FairPlay 加密，反汇编与反编译结果无意义；"
                "请先在设备上解密后重新上传"
            ]
            if encrypted
            else []
        ),
    )
    return info


# ---- imports_exports_list ---------------------------------------------------------------------


def _location_json(location: Any) -> dict[str, object]:
    address = location.getAddress()
    external = location.getExternalSpaceAddress()
    original = location.getOriginalImportedName()
    return {
        "library": str(location.getLibraryName()),
        "name": str(location.getLabel()),
        "original_name": None if original is None else str(original),
        "address": None if address is None else str(address),
        "external_address": None if external is None else str(external),
        "is_function": bool(location.isFunction()),
    }


def _import_items(manager: Any, library: str | None, contains: str | None) -> Iterator[Any]:
    names = [str(name) for name in manager.getExternalLibraryNames()]
    for name in names:
        if library is not None and name != library:
            continue
        for location in manager.getExternalLocations(name):
            if contains is None or contains in str(location.getLabel()):
                yield _location_json(location)


def register_binary_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def macho_info(
        program_id: str, max_load_commands: int = 100, max_entitlement_chars: int = 20_000
    ) -> dict[str, object]:
        if not 1 <= max_load_commands <= 1000:
            raise ToolInputError("max_load_commands 必须在 1 到 1000 之间")
        if not 1 <= max_entitlement_chars <= 200_000:
            raise ToolInputError("max_entitlement_chars 必须在 1 到 200000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_macho(program, "macho_info")
        with _open_macho_header(program) as header:
            return _macho_summary(
                program,
                header,
                max_load_commands=max_load_commands,
                max_entitlement_chars=max_entitlement_chars,
            )

    def imports_exports_list(
        program_id: str,
        kind: Literal["imports", "libraries", "exports"] | None = "imports",
        library: str | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, object]]:
        if kind is None or (isinstance(kind, str) and not kind.strip()):
            kind = "imports"
        if kind not in {"imports", "libraries", "exports"}:
            raise ToolInputError("kind 必须是 imports、libraries 或 exports")
        program = workspace.get(program_id).getCurrentProgram()
        if kind == "libraries":
            manager = program.getExternalManager()
            libraries = (
                {
                    "name": str(name),
                    "path": None
                    if manager.getExternalLibraryPath(name) is None
                    else str(manager.getExternalLibraryPath(name)),
                    "ordinal": int(manager.getLibraryOrdinal(name)),
                }
                for name in manager.getExternalLibraryNames()
                if contains is None or contains in str(name)
            )
            return _page(libraries, offset=offset, limit=limit)
        if kind == "imports":
            return _page(
                _import_items(program.getExternalManager(), library, contains),
                offset=offset,
                limit=limit,
            )
        table = program.getSymbolTable()

        def exports() -> Iterator[dict[str, object]]:
            for address in table.getExternalEntryPointIterator():
                symbol = table.getPrimarySymbol(address)
                name = None if symbol is None else str(symbol.getName())
                if contains is None or (name is not None and contains in name):
                    yield {"address": str(address), "name": name}

        return _page(exports(), offset=offset, limit=limit)

    def _objc_timeout_response(
        kind_key: str,
        items: list[dict[str, object]],
        *,
        offset: int,
        limit: int,
        scanned_entries: int,
        timeout_seconds: float,
        elapsed: float,
    ) -> dict[str, object]:
        return {
            "items": items,
            kind_key: items,
            "count": len(items),
            "offset": offset,
            "limit": limit,
            "next_offset": offset + len(items),
            "truncated": True,
            "timed_out": True,
            "partial": True,
            "scanned_entries": scanned_entries,
            "timeout_seconds": float(timeout_seconds),
            "elapsed_seconds": round(elapsed, 3),
            "hint": (
                "ObjC 元数据/Chained-Fixups 冷启动扫描达到时间预算上限，已返回当前已解析的部分结果；"
                "可传入 contains/name/query 缩小过滤范围、设 include_methods=False 快速枚举类名，或使用 next_offset 继续分页。"
            ),
        }

    def objc_classes(
        program_id: str,
        kind: Literal["classes", "protocols", "categories"] = "classes",
        contains: str | None = None,
        include_methods: bool = True,
        max_methods: int = 200,
        offset: int = 0,
        limit: int = 50,
        include_added_components: bool = False,
        name: str | None = None,
        query: str | None = None,
        timeout_seconds: float = _OBJC_DEFAULT_TIMEOUT_SECONDS,
    ) -> list[dict[str, object]] | dict[str, object]:
        if kind not in {"classes", "protocols", "categories"}:
            raise ToolInputError("kind 必须是 classes、protocols 或 categories")
        if not 1 <= max_methods <= 5000:
            raise ToolInputError("max_methods 必须在 1 到 5000 之间")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not (0.0 < float(timeout_seconds) <= 300.0)
        ):
            raise ToolInputError("timeout_seconds 必须是 (0, 300] 之间的数值")
        _validate_page(offset=offset, limit=limit)
        non_none_filters = [val for val in (contains, name, query) if val is not None]
        if len(set(non_none_filters)) > 1:
            raise ToolInputError("contains、name 与 query 不能同时传入不同值")
        effective_contains = non_none_filters[0] if non_none_filters else None

        t0 = monotonic()
        deadline = t0 + float(timeout_seconds)

        program = workspace.get(program_id).getCurrentProgram()
        _require_macho(program, "objc_classes")
        own_only = (
            not include_added_components
            and str(program.getExecutableFormat()) == _DYLD_COMPONENT_FORMAT
        )
        wanted = None if effective_contains is None else effective_contains.lower()
        api = workspace.get(program_id)

        def _iter_entries(metadata: Any) -> Iterator[Any]:
            method_name = {
                "classes": "getClasses",
                "protocols": "getProtocols",
                "categories": "getCategories",
            }[kind]
            raw = getattr(metadata, method_name)()
            if own_only:
                return iter(_own_image_entries(raw, _own_image_ranges(program)))
            return iter(raw)

        cached_artifact = getattr(workspace, "cached_artifact", None)
        if callable(cached_artifact):
            objc_cache: dict[str, Any] = cached_artifact(
                program_id,
                f"objc_index:{kind}:{int(own_only)}",
                lambda: {"names": None, "records": {}},
            )
            records_cache: dict[str, dict[str, object]] = objc_cache["records"]
            superclass_fn = partial(_superclass_name, api)
            timed_out = False
            scanned_entries = 0

            if objc_cache["names"] is None:
                metadata = _load_objc_metadata(workspace, program)
                try:
                    entries: list[Any] = []
                    names_acc: list[tuple[int, str]] = []
                    for idx, entry in enumerate(_iter_entries(metadata)):
                        if idx > 0 and monotonic() >= deadline:
                            timed_out = True
                            break
                        scanned_entries += 1
                        entries.append(entry)
                        names_acc.append((idx, _entry_name(kind, entry).lower()))
                    if not timed_out:
                        objc_cache["names"] = tuple(names_acc)
                    matched_indices = (
                        idx
                        for idx, lower_name in names_acc
                        if wanted is None or wanted in lower_name
                    )
                    page_indices = _page(matched_indices, offset=offset, limit=limit)
                    if page_indices and not timed_out:
                        if scanned_entries > 0 and monotonic() >= deadline:
                            timed_out = True
                        else:
                            chained_ctx = (
                                _build_chained_fixup_context(workspace, program_id, api, program)
                                if kind == "classes" and include_methods
                                else None
                            )
                            for pos, idx in enumerate(page_indices):
                                if (pos > 0 or scanned_entries > 0) and monotonic() >= deadline:
                                    timed_out = True
                                    break
                                records_cache[str(idx)] = _extract_objc_record(
                                    kind,
                                    entries[idx],
                                    superclass_name=superclass_fn,
                                    chained_ctx=chained_ctx,
                                    include_methods=include_methods,
                                )
                finally:
                    metadata.close()
            else:
                names = objc_cache["names"]
                scanned_entries = len(names)
                matched_indices = (
                    idx
                    for idx, lower_name in names
                    if wanted is None or wanted in lower_name
                )
                page_indices = _page(matched_indices, offset=offset, limit=limit)
                missing_indices = [
                    idx
                    for idx in page_indices
                    if str(idx) not in records_cache
                    or (
                        include_methods
                        and not records_cache[str(idx)].get("_methods_loaded", True)
                    )
                ]
                if missing_indices:
                    max_needed = max(missing_indices)
                    metadata = _load_objc_metadata(workspace, program)
                    try:
                        entries = []
                        for idx, entry in enumerate(_iter_entries(metadata)):
                            if idx > 0 and monotonic() >= deadline:
                                timed_out = True
                                break
                            entries.append(entry)
                            if idx >= max_needed:
                                break
                        if entries and not timed_out:
                            if monotonic() >= deadline:
                                timed_out = True
                            else:
                                chained_ctx = (
                                    _build_chained_fixup_context(workspace, program_id, api, program)
                                    if kind == "classes" and include_methods
                                    else None
                                )
                                for pos, idx in enumerate(missing_indices):
                                    if pos > 0 and monotonic() >= deadline:
                                        timed_out = True
                                        break
                                    if 0 <= idx < len(entries):
                                        records_cache[str(idx)] = _extract_objc_record(
                                            kind,
                                            entries[idx],
                                            superclass_name=superclass_fn,
                                            chained_ctx=chained_ctx,
                                            include_methods=include_methods,
                                        )
                    finally:
                        metadata.close()

            rendered_cached = [
                _render_objc_record(kind, records_cache[str(idx)], include_methods, max_methods)
                for idx in page_indices
                if str(idx) in records_cache
            ]
            if timed_out:
                return _objc_timeout_response(
                    kind,
                    rendered_cached,
                    offset=offset,
                    limit=limit,
                    scanned_entries=scanned_entries,
                    timeout_seconds=timeout_seconds,
                    elapsed=monotonic() - t0,
                )
            return rendered_cached

        metadata = _load_objc_metadata(workspace, program)
        try:
            timed_out = False
            scanned_entries = 0
            matched_seen = 0
            page_entries: list[Any] = []
            target_end = offset + limit
            for idx, entry in enumerate(_iter_entries(metadata)):
                if idx > 0 and monotonic() >= deadline:
                    timed_out = True
                    break
                scanned_entries += 1
                if wanted is not None and wanted not in _entry_name(kind, entry).lower():
                    continue
                if matched_seen >= offset:
                    page_entries.append(entry)
                    if len(page_entries) >= limit:
                        matched_seen += 1
                        break
                matched_seen += 1
                if matched_seen >= target_end:
                    break

            if not page_entries:
                if timed_out:
                    return _objc_timeout_response(
                        kind,
                        [],
                        offset=offset,
                        limit=limit,
                        scanned_entries=scanned_entries,
                        timeout_seconds=timeout_seconds,
                        elapsed=monotonic() - t0,
                    )
                return []

            rendered_uncached: list[dict[str, object]] = []
            if not timed_out:
                if scanned_entries > 0 and monotonic() >= deadline:
                    timed_out = True
                else:
                    chained_ctx = (
                        _build_chained_fixup_context(workspace, program_id, api, program)
                        if kind == "classes" and include_methods
                        else None
                    )
                    superclass_fn = partial(_superclass_name, api)
                    for pos, entry in enumerate(page_entries):
                        if (pos > 0 or scanned_entries > 0) and monotonic() >= deadline:
                            timed_out = True
                            break
                        rendered_uncached.append(
                            _render_objc_record(
                                kind,
                                _extract_objc_record(
                                    kind,
                                    entry,
                                    superclass_name=superclass_fn,
                                    chained_ctx=chained_ctx,
                                    include_methods=include_methods,
                                ),
                                include_methods,
                                max_methods,
                            )
                        )
            if timed_out:
                return _objc_timeout_response(
                    kind,
                    rendered_uncached,
                    offset=offset,
                    limit=limit,
                    scanned_entries=scanned_entries,
                    timeout_seconds=timeout_seconds,
                    elapsed=monotonic() - t0,
                )
            return rendered_uncached
        finally:
            metadata.close()

    definitions = (
        ToolDefinition(
            "macho_info",
            """读取 Mach-O 程序的头部、依赖库、平台、加密状态与代码签名摘要。

输入输出与副作用：输入程序会话标识，以及加载命令条数上限（默认 100）与 entitlements 文本字符上限（默认 20000）；返回 CPU 类型与子类型（区分 arm64 与 arm64e）、文件类型、头部标志、UUID、LC_BUILD_VERSION 或旧版 LC_VERSION_MIN 的平台与最低系统/SDK 版本、LC_LOAD_DYLIB/弱/重导出依赖库及版本、rpath、LC_ENCRYPTION_INFO 的 cryptid/偏移/大小（cryptid 非 0 时 encrypted=true 并给出警告）、代码签名里的 entitlements XML 与加载命令统计；只读，输出有界；程序不是 Mach-O 时报错。

何时使用：分析 iOS/macOS 二进制的第一步，先确认是否仍被加密、目标平台、依赖框架与权限；需要符号与函数时改用 symbols_list 或 functions_list，需要导入导出表时改用 imports_exports_list。
""",
            macho_info,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "imports_exports_list",
            """分页列出程序的外部库、导入符号与导出入口。

输入输出与副作用：输入程序会话标识与 kind（libraries、imports 或 exports，默认 imports），可按库名 library（仅 imports）与名称片段 contains 过滤，并用 offset 与 limit（1 到 1000）分页；libraries 返回库名、路径与序号，imports 返回所属库、符号名、原始导入名与地址，exports 返回外部入口地址与主符号名；只读。

何时使用：评估二进制依赖的系统 API、定位敏感函数的调用入口、或枚举 dylib 的导出时调用；需要全部符号时改用 symbols_list，需要加载的依赖库版本时改用 macho_info。
""",
            imports_exports_list,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "objc_classes",
            """分页列出 Mach-O 程序中的 Objective-C 类、协议与分类及其方法。

输入输出与副作用：输入程序会话标识与 kind（classes、protocols 或 categories，默认 classes），可按名称片段 contains（或别名 name / query）过滤（忽略大小写），用 offset 与 limit（1 到 1000）分页，并用 include_methods、max_methods（每个列表的上限，默认 200）与 timeout_seconds（默认 20s 协作式扫描时间预算，超时返回部分结果及 truncated=true、timed_out=true）控制输出；对 dyld_shared_cache 镜像默认只列元数据位于本镜像内的条目，include_added_components=true 时连同一并导入的 libobjc 等组件一起列出；类返回父类名、实例方法与类方法（选择子、实现地址与类型编码）和协议，分类返回所属类，协议返回必选与可选方法；只读，只解析元数据而不修改程序；父类为外部类（如 NSObject）时按其类符号给出名称，无法解析时为 null；程序不是 Mach-O 或没有 Objective-C 元数据时分别报错或返回空列表。

何时使用：逆向 iOS 应用时按类名或选择子定位业务入口、再用 function_get 与 decompile_function 查看实现地址；需要 Swift 类型时改用 swift_types，需要找谁调用某个选择子时改用 objc_xrefs，需要 C 函数时改用 functions_list；被链接器合并进类的分类没有独立条目，其方法直接出现在类的方法列表里。
""",
            objc_classes,
            annotations=_READ_ONLY,
        ),
    )
    for definition in definitions:
        registry.register(definition)


def _own_image_entries(entries: Any, ranges: list[tuple[int, int]] | None) -> Iterator[Any]:
    """dyld 缓存组件的程序里还混着 libobjc 等被一并导入的镜像；只保留元数据落在本镜像段内的条目。"""
    for entry in entries:
        if ranges is None:
            yield entry
            continue
        getter = getattr(entry, "getIndex", None)
        address = int(getter() if getter is not None else entry.getBase())
        if any(start <= address < end for start, end in ranges):
            yield entry


# ---- Objective-C 元数据到 JSON ----------------------------------------------------------------


def _entry_name(kind: str, entry: Any) -> str:
    if kind == "classes":
        data = entry.getData()
        return "" if data is None else str(data.getName() or "")
    return str(entry.getName() or "")


def _protocol_names(protocol_list: Any) -> list[str]:
    if protocol_list is None:
        return []
    return [str(protocol.getName()) for protocol in protocol_list.getProtocols()]


def _superclass_name(api: Any, superclass: Any) -> str | None:
    if superclass is None:
        return None
    data = superclass.getData()
    if data is not None:
        return str(data.getName())
    # 外部父类（NSObject、UIViewController 等）没有类数据，只有绑定到其地址的类符号。
    program = api.getCurrentProgram()
    symbol = program.getSymbolTable().getPrimarySymbol(api.toAddr(superclass.getIndex()))
    return None if symbol is None else str(symbol.getName()).removeprefix("_OBJC_CLASS_$_")


def _method_types_str(method: Any) -> str:
    getter = getattr(method, "getTypes", None)
    if not callable(getter):
        return ""
    value = getter()
    return "" if value is None else str(value)


def _extract_method_tuples(method_list: Any) -> tuple[tuple[str, str, str], ...]:
    if method_list is None:
        return ()
    return tuple(
        (
            str(method.getName()),
            hex(int(method.getImplementation())),
            _method_types_str(method),
        )
        for method in method_list.getMethods()
    )


def _program_image_base(program: Any) -> int | None:
    img_base_fn = getattr(program, "getImageBase", None)
    if not callable(img_base_fn):
        return None
    try:
        img_base_obj = img_base_fn()
        if img_base_obj is None:
            return None
        off_fn = getattr(img_base_obj, "getOffset", None)
        if not callable(off_fn):
            return None
        val = int(off_fn()) & 0xFFFFFFFFFFFFFFFF
        return val if val > 0 else None
    except Exception:  # noqa: BLE001
        return None


def _chained_fixup_header_hints(
    program: Any,
) -> tuple[
    int | None,
    int | None,
    int | None,
    tuple[objc_chained.ChainedSegmentFormat, ...],
    tuple[tuple[int, int], ...],
]:
    """从 Mach-O 头安全提取加载基址、``slide``、可执行段与 ``LC_DYLD_CHAINED_FIXUPS`` 段格式。"""

    program_base = _program_image_base(program)
    text_vmaddr: int | None = None
    pointer_format: int | None = None
    raw_segments: list[tuple[str, int, int, bool]] = []
    fixups_raw: bytes | None = None
    try:
        with _open_macho_header(program) as header:
            for command in header.getLoadCommands():
                command_type = int(command.getCommandType()) & 0xFFFFFFFF
                if command_type == macho.LC_SEGMENT_64:
                    seg_name_fn = getattr(command, "getSegmentName", None)
                    vm_addr_fn = getattr(command, "getVMaddress", None)
                    vm_size_fn = getattr(command, "getVMsize", None)
                    init_prot_fn = getattr(command, "getInitProtection", None)
                    seg_name = str(seg_name_fn()) if callable(seg_name_fn) else ""
                    vm_addr = int(vm_addr_fn()) if callable(vm_addr_fn) else 0
                    vm_size = int(vm_size_fn()) if callable(vm_size_fn) else 0
                    is_exec = (
                        callable(init_prot_fn)
                        and vm_size > 0
                        and (int(init_prot_fn()) & 0x4) != 0
                    )
                    raw_segments.append((seg_name, vm_addr, vm_size, is_exec))
                    if text_vmaddr is None and seg_name == "__TEXT" and callable(vm_addr_fn):
                        text_vmaddr = vm_addr
                elif command_type == macho.LC_DYLD_CHAINED_FIXUPS and fixups_raw is None:
                    off_fn = getattr(command, "getLinkerDataOffset", None) or getattr(
                        command, "getDataOffset", None
                    )
                    size_fn = getattr(command, "getLinkerDataSize", None) or getattr(
                        command, "getDataSize", None
                    )
                    if callable(off_fn) and callable(size_fn):
                        data_off = int(off_fn())
                        data_size = int(size_fn())
                        if data_off >= 0 and data_size > 0:
                            fixups_raw = _read_file_bytes(
                                program,
                                data_off,
                                min(data_size, objc_chained.MAX_CHAINED_FIXUPS_BYTES),
                            )
    except Exception:  # noqa: BLE001 - 无原始文件字节或非标准头时降级为内存头/启发式解码
        pass

    slide: int | None
    if text_vmaddr is not None and program_base is not None:
        slide = program_base - text_vmaddr
        effective_image_base: int | None = program_base
    elif text_vmaddr is not None:
        slide = 0
        effective_image_base = text_vmaddr
    else:
        slide = None
        effective_image_base = program_base

    applied_slide = slide or 0
    segment_ranges: list[tuple[int, int]] = []
    exec_ranges: list[tuple[int, int]] = []
    for seg_name, vm_addr, vm_size, is_exec in raw_segments:
        if seg_name == "__PAGEZERO":
            slid_start = vm_addr
        else:
            slid_start = (vm_addr + applied_slide) & 0xFFFFFFFFFFFFFFFF
        slid_end = (slid_start + vm_size) & 0xFFFFFFFFFFFFFFFF if vm_size > 0 else slid_start
        segment_ranges.append((slid_start, slid_end))
        if is_exec and vm_size > 0:
            exec_ranges.append((slid_start, slid_end))

    segment_formats: tuple[objc_chained.ChainedSegmentFormat, ...] = ()
    if fixups_raw:
        segment_formats = objc_chained.parse_chained_fixups_segments(
            fixups_raw,
            image_base=effective_image_base or 0,
            segment_ranges=segment_ranges,
        )
        if segment_formats:
            pointer_format = segment_formats[0].pointer_format
        else:
            pointer_format = objc_chained.parse_chained_fixups_pointer_format(fixups_raw)
    return effective_image_base, slide, pointer_format, segment_formats, tuple(exec_ranges)


def _build_chained_fixup_context(
    workspace: ProgramWorkspace,
    program_id: str,
    api: Any,
    program: Any,
    *,
    mirror: Any | None = None,
) -> objc_chained.ChainedFixupContext | None:
    if mirror is None:
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        mirror = existing_mirror_fn(program_id) if callable(existing_mirror_fn) else None
    image_base, slide, pointer_format, segment_formats, exec_ranges = _chained_fixup_header_hints(
        program
    )
    return objc_chained.build_context_from_program(
        program,
        api=api,
        mirror=mirror,
        image_base=image_base,
        slide=slide,
        pointer_format=pointer_format,
        segment_formats=segment_formats,
        exec_ranges=exec_ranges,
    )


def _methods_have_hard_corruption(methods: tuple[tuple[str, str, str], ...]) -> bool:
    for selector, impl_hex, types in methods:
        if not selector or selector == "None" or not objc_chained.is_plausible_selector(selector):
            return True
        if types and types != "None" and not objc_chained.is_plausible_types(types):
            return True
        try:
            impl = int(impl_hex, 16)
        except ValueError:
            return True
        if impl >= (1 << 48):
            return True
    return False


def _methods_look_unfixed(
    methods: tuple[tuple[str, str, str], ...],
    chained_ctx: objc_chained.ChainedFixupContext | None,
) -> bool:
    if chained_ctx is None or not chained_ctx.mapped_ranges:
        return False
    if _methods_have_hard_corruption(methods):
        return True
    for _selector, impl_hex, _types in methods:
        impl = int(impl_hex, 16)
        if impl != 0 and not chained_ctx.contains_exec(impl):
            return True
    return False


def _raw_base_methods_candidates(
    data: Any,
    method_list: Any,
    chained_ctx: objc_chained.ChainedFixupContext,
) -> list[tuple[int, int | None]]:
    """按可信度收集 ``baseMethods`` 原始槽位候选：优先读取 ``class_ro_t + 0x20`` 原始内存。"""

    candidates: list[tuple[int, int | None]] = []
    seen_ptrs: set[int] = set()

    def _add(raw_ptr: int, slot_va: int | None) -> None:
        if raw_ptr not in seen_ptrs:
            seen_ptrs.add(raw_ptr)
            candidates.append((raw_ptr, slot_va))

    # 1. 直接从 class_ro_t + 0x20 读取原始 8 字节槽位（避免被 Ghidra 误解码的缓存指针误导）
    for attr in ("getIndex", "getBase"):
        getter = getattr(data, attr, None)
        if callable(getter):
            try:
                class_ro_va = int(getter()) & 0xFFFFFFFFFFFFFFFF
                if class_ro_va != 0:
                    raw = objc_chained.read_class_ro_base_methods_pointer(chained_ctx, class_ro_va)
                    if raw is not None:
                        _add(raw, class_ro_va + objc_chained.CLASS_RO_BASE_METHODS_OFFSET_64)
                        break
            except Exception:
                pass

    # 2. 回退到 data / method_list 暴露的指针属性
    for attr in ("getBaseMethodsPointer", "getBaseMethodsAddress"):
        getter = getattr(data, attr, None)
        if callable(getter):
            try:
                value = getter()
                if value is not None:
                    _add(int(value) & 0xFFFFFFFFFFFFFFFF, None)
            except Exception:
                pass

    if method_list is not None:
        for attr in ("getIndex", "getBase"):
            getter = getattr(method_list, attr, None)
            if callable(getter):
                try:
                    value = int(getter()) & 0xFFFFFFFFFFFFFFFF
                    if value != 0:
                        _add(value, None)
                except Exception:
                    pass

    return candidates


def _extract_class_methods(
    data: Any,
    chained_ctx: objc_chained.ChainedFixupContext | None,
) -> tuple[tuple[tuple[str, str, str], ...], objc_chained.MethodListStatus]:
    if data is None:
        return (), "empty"

    method_list: Any = None
    ghidra_methods: tuple[tuple[str, str, str], ...] = ()
    try:
        method_list = data.getBaseMethods()
        ghidra_methods = _extract_method_tuples(method_list)
    except Exception:  # noqa: BLE001 - Ghidra 解析未修复 chained-fixup 方法表可能抛异常
        ghidra_methods = ()

    suspicious = bool(ghidra_methods) and _methods_look_unfixed(ghidra_methods, chained_ctx)
    if ghidra_methods and not suspicious:
        return ghidra_methods, "ok"

    if chained_ctx is None:
        return (ghidra_methods, "ok") if ghidra_methods else ((), "empty")

    raw_candidates = _raw_base_methods_candidates(data, method_list, chained_ctx)
    if not raw_candidates:
        if suspicious:
            if _methods_have_hard_corruption(ghidra_methods):
                return (), "invalid_or_unfixed"
            return ghidra_methods, "ok"
        return (), "empty"

    saw_zero = False
    empty_result: objc_chained.MethodListParseResult | None = None
    for raw_ptr, slot_va in raw_candidates:
        if raw_ptr == 0:
            saw_zero = True
            continue
        parsed = objc_chained.parse_method_list(chained_ctx, raw_ptr, slot_va=slot_va)
        if parsed.status == "chained_fallback":
            return parsed.methods, parsed.status
        if parsed.status == "empty" and empty_result is None:
            empty_result = parsed

    if empty_result is not None:
        return empty_result.methods, empty_result.status
    if saw_zero and not suspicious and len(raw_candidates) == 1:
        return (), "empty"
    return (), "invalid_or_unfixed"


def _combine_method_list_status(
    *statuses: objc_chained.MethodListStatus,
) -> objc_chained.MethodListStatus:
    if "invalid_or_unfixed" in statuses:
        return "invalid_or_unfixed"
    if "chained_fallback" in statuses:
        return "chained_fallback"
    if "ok" in statuses:
        return "ok"
    return "empty"


def _extract_objc_record(
    kind: str,
    entry: Any,
    *,
    superclass_name: Callable[[Any], str | None],
    chained_ctx: objc_chained.ChainedFixupContext | None = None,
    include_methods: bool = True,
) -> dict[str, object]:
    if kind == "classes":
        data = entry.getData()
        if include_methods:
            metaclass = entry.getISA()
            meta_data = None if metaclass is None else metaclass.getData()
            instance_methods, instance_status = _extract_class_methods(data, chained_ctx)
            class_methods, class_status = _extract_class_methods(meta_data, chained_ctx)
            status: objc_chained.MethodListStatus = _combine_method_list_status(
                instance_status, class_status
            )
        else:
            instance_methods = ()
            class_methods = ()
            status = "empty"
        return {
            "name": "" if data is None else str(data.getName() or ""),
            "superclass": superclass_name(entry.getSuperClass()),
            "protocols": () if data is None else tuple(_protocol_names(data.getBaseProtocols())),
            "instance_methods": instance_methods,
            "class_methods": class_methods,
            "method_list_status": status,
            "_methods_loaded": include_methods,
        }
    if kind == "protocols":
        return {
            "name": str(entry.getName()),
            "instance_methods": (
                _extract_method_tuples(entry.getInstanceMethods()) if include_methods else ()
            ),
            "class_methods": (
                _extract_method_tuples(entry.getClassMethods()) if include_methods else ()
            ),
            "optional_instance_methods": (
                _extract_method_tuples(entry.getOptionalInstanceMethods())
                if include_methods
                else ()
            ),
            "optional_class_methods": (
                _extract_method_tuples(entry.getOptionalClassMethods())
                if include_methods
                else ()
            ),
            "_methods_loaded": include_methods,
        }
    target = entry.getCls()
    target_data = None if target is None else target.getData()
    return {
        "name": str(entry.getName()),
        "class": None if target_data is None else str(target_data.getName()),
        "protocols": tuple(_protocol_names(entry.getProtocols())),
        "instance_methods": (
            _extract_method_tuples(entry.getInstanceMethods()) if include_methods else ()
        ),
        "class_methods": (
            _extract_method_tuples(entry.getClassMethods()) if include_methods else ()
        ),
        "_methods_loaded": include_methods,
    }


def _render_objc_record(
    kind: str, record: dict[str, Any], include_methods: bool, max_methods: int
) -> dict[str, object]:
    if kind == "classes":
        item: dict[str, object] = {
            "name": record["name"],
            "superclass": record["superclass"],
            "protocols": list(record["protocols"]),
        }
        method_keys = ("instance_methods", "class_methods")
    elif kind == "protocols":
        item = {"name": record["name"]}
        method_keys = (
            "instance_methods",
            "class_methods",
            "optional_instance_methods",
            "optional_class_methods",
        )
    else:
        item = {
            "name": record["name"],
            "class": record["class"],
            "protocols": list(record["protocols"]),
        }
        method_keys = ("instance_methods", "class_methods")
    if not include_methods:
        return item
    truncated = False
    for key in method_keys:
        methods = record[key]
        item[key] = [
            {"selector": selector, "implementation": implementation, "types": types}
            for selector, implementation, types in methods[:max_methods]
        ]
        truncated = truncated or len(methods) > max_methods
    item["methods_truncated"] = truncated
    status = record.get("method_list_status")
    if status in {"chained_fallback", "invalid_or_unfixed"}:
        item["method_list_status"] = status
    return item
