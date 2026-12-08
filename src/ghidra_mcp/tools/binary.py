"""二进制格式专用只读工具：Mach-O 概要、导入导出表与 Objective-C 元数据。"""

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from itertools import islice
from typing import Any, Literal
import uuid

from mcp.types import ToolAnnotations

from .. import macho
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .listing import _page
from .navigation import ToolInputError

_MAX_LISTED_DYLIBS = 512
_MAX_LISTED_RPATHS = 512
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
        kind: Literal["imports", "libraries", "exports"] = "imports",
        library: str | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, object]]:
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

    def objc_classes(
        program_id: str,
        kind: Literal["classes", "protocols", "categories"] = "classes",
        contains: str | None = None,
        include_methods: bool = True,
        max_methods: int = 200,
        offset: int = 0,
        limit: int = 50,
        include_added_components: bool = False,
    ) -> list[dict[str, object]]:
        if kind not in {"classes", "protocols", "categories"}:
            raise ToolInputError("kind 必须是 classes、protocols 或 categories")
        if not 1 <= max_methods <= 5000:
            raise ToolInputError("max_methods 必须在 1 到 5000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_macho(program, "objc_classes")
        own_only = (
            not include_added_components
            and str(program.getExecutableFormat()) == _DYLD_COMPONENT_FORMAT
        )
        wanted = None if contains is None else contains.lower()
        api = workspace.get(program_id)
        builders = {
            "classes": partial(_class_json, superclass_name=partial(_superclass_name, api)),
            "protocols": _protocol_json,
            "categories": _category_json,
        }
        build = builders[kind]

        def _build_index() -> tuple[tuple[str, dict[str, object]], ...]:
            metadata = _load_objc_metadata(workspace, program)
            try:
                entries = {
                    "classes": metadata.getClasses,
                    "protocols": metadata.getProtocols,
                    "categories": metadata.getCategories,
                }[kind]()
                if own_only:
                    entries = _own_image_entries(entries, _own_image_ranges(program))
                superclass_fn = partial(_superclass_name, api)
                return tuple(
                    (
                        _entry_name(kind, entry).lower(),
                        _extract_objc_record(kind, entry, superclass_name=superclass_fn),
                    )
                    for entry in entries
                )
            finally:
                metadata.close()

        cached_artifact = getattr(workspace, "cached_artifact", None)
        if callable(cached_artifact):
            indexed = cached_artifact(program_id, f"objc_index:{kind}:{int(own_only)}", _build_index)
            named = (
                record for lower_name, record in indexed if wanted is None or wanted in lower_name
            )
            return [
                _render_objc_record(kind, record, include_methods, max_methods)
                for record in _page(named, offset=offset, limit=limit)
            ]

        metadata = _load_objc_metadata(workspace, program)
        try:
            entries = {
                "classes": metadata.getClasses,
                "protocols": metadata.getProtocols,
                "categories": metadata.getCategories,
            }[kind]()
            if own_only:
                entries = _own_image_entries(entries, _own_image_ranges(program))
            named = (
                entry
                for entry in entries
                if wanted is None or wanted in _entry_name(kind, entry).lower()
            )
            return [
                build(entry, include_methods, max_methods)
                for entry in _page(named, offset=offset, limit=limit)
            ]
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

输入输出与副作用：输入程序会话标识与 kind（classes、protocols 或 categories，默认 classes），可按名称片段 contains 过滤（忽略大小写），用 offset 与 limit（1 到 1000）分页，并用 include_methods 与 max_methods（每个列表的上限，默认 200）控制方法输出；对 dyld_shared_cache 镜像默认只列元数据位于本镜像内的条目，include_added_components=true 时连同一并导入的 libobjc 等组件一起列出；类返回父类名、实例方法与类方法（选择子、实现地址与类型编码）和协议，分类返回所属类，协议返回必选与可选方法；只读，只解析元数据而不修改程序；父类为外部类（如 NSObject）时按其类符号给出名称，无法解析时为 null；程序不是 Mach-O 或没有 Objective-C 元数据时分别报错或返回空列表。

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


def _method_list(method_list: Any, max_methods: int) -> tuple[list[dict[str, object]], bool]:
    if method_list is None:
        return [], False
    methods = list(method_list.getMethods())
    return (
        [
            {
                "selector": str(method.getName()),
                "implementation": hex(int(method.getImplementation())),
                "types": str(method.getTypes()),
            }
            for method in methods[:max_methods]
        ],
        len(methods) > max_methods,
    )


def _protocol_names(protocol_list: Any) -> list[str]:
    if protocol_list is None:
        return []
    return [str(protocol.getName()) for protocol in protocol_list.getProtocols()]


def _with_methods(
    item: dict[str, object], lists: dict[str, Any], include_methods: bool, max_methods: int
) -> dict[str, object]:
    if not include_methods:
        return item
    truncated = False
    for key, method_list in lists.items():
        item[key], cut = _method_list(method_list, max_methods)
        truncated = truncated or cut
    item["methods_truncated"] = truncated
    return item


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


def _class_json(
    entry: Any,
    include_methods: bool,
    max_methods: int,
    *,
    superclass_name: Callable[[Any], str | None],
) -> dict[str, object]:
    data = entry.getData()
    metaclass = entry.getISA()
    meta_data = None if metaclass is None else metaclass.getData()
    item: dict[str, object] = {
        "name": "" if data is None else str(data.getName() or ""),
        "superclass": superclass_name(entry.getSuperClass()),
        "protocols": [] if data is None else _protocol_names(data.getBaseProtocols()),
    }
    return _with_methods(
        item,
        {
            "instance_methods": None if data is None else data.getBaseMethods(),
            "class_methods": None if meta_data is None else meta_data.getBaseMethods(),
        },
        include_methods,
        max_methods,
    )


def _protocol_json(entry: Any, include_methods: bool, max_methods: int) -> dict[str, object]:
    return _with_methods(
        {"name": str(entry.getName())},
        {
            "instance_methods": entry.getInstanceMethods(),
            "class_methods": entry.getClassMethods(),
            "optional_instance_methods": entry.getOptionalInstanceMethods(),
            "optional_class_methods": entry.getOptionalClassMethods(),
        },
        include_methods,
        max_methods,
    )


def _category_json(entry: Any, include_methods: bool, max_methods: int) -> dict[str, object]:
    target = entry.getCls()
    target_data = None if target is None else target.getData()
    return _with_methods(
        {
            "name": str(entry.getName()),
            "class": None if target_data is None else str(target_data.getName()),
            "protocols": _protocol_names(entry.getProtocols()),
        },
        {
            "instance_methods": entry.getInstanceMethods(),
            "class_methods": entry.getClassMethods(),
        },
        include_methods,
        max_methods,
    )


def _extract_method_tuples(method_list: Any) -> tuple[tuple[str, str, str], ...]:
    if method_list is None:
        return ()
    return tuple(
        (
            str(method.getName()),
            hex(int(method.getImplementation())),
            str(method.getTypes()),
        )
        for method in method_list.getMethods()
    )


def _extract_objc_record(
    kind: str, entry: Any, *, superclass_name: Callable[[Any], str | None]
) -> dict[str, object]:
    if kind == "classes":
        data = entry.getData()
        metaclass = entry.getISA()
        meta_data = None if metaclass is None else metaclass.getData()
        return {
            "name": "" if data is None else str(data.getName() or ""),
            "superclass": superclass_name(entry.getSuperClass()),
            "protocols": () if data is None else tuple(_protocol_names(data.getBaseProtocols())),
            "instance_methods": () if data is None else _extract_method_tuples(data.getBaseMethods()),
            "class_methods": (
                () if meta_data is None else _extract_method_tuples(meta_data.getBaseMethods())
            ),
        }
    if kind == "protocols":
        return {
            "name": str(entry.getName()),
            "instance_methods": _extract_method_tuples(entry.getInstanceMethods()),
            "class_methods": _extract_method_tuples(entry.getClassMethods()),
            "optional_instance_methods": _extract_method_tuples(entry.getOptionalInstanceMethods()),
            "optional_class_methods": _extract_method_tuples(entry.getOptionalClassMethods()),
        }
    target = entry.getCls()
    target_data = None if target is None else target.getData()
    return {
        "name": str(entry.getName()),
        "class": None if target_data is None else str(target_data.getName()),
        "protocols": tuple(_protocol_names(entry.getProtocols())),
        "instance_methods": _extract_method_tuples(entry.getInstanceMethods()),
        "class_methods": _extract_method_tuples(entry.getClassMethods()),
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
    return item
