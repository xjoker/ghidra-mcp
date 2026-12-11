"""Android 原生库（.so）工具：ELF 概要、JNI 入口枚举，以及把 JNI 类型与原型写进程序。"""

from __future__ import annotations

from dataclasses import dataclass
import inspect
import os
from typing import Any

from mcp.types import ToolAnnotations

from .. import archives, dex, elf, jni
from ..files import FileStore, FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .binary import _read_file_bytes
from .listing import _try_get_memory_mirror
from .navigation import ToolInputError
from .reverse import _apply_signature, _define_types, _parse_signature

_MAX_INIT_ENTRIES = 256
_MAX_REFERENCES = 8
_CALL_SEARCH_INSTRUCTIONS = 64
_MAX_IMAGE_BYTES = 256 * 1024 * 1024
_MAX_LISTED = 5000
_DEFAULT_NAME_PREFIX = "FUN_"
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
_WRITE_IDEMPOTENT = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


def _require_elf(program: Any, tool: str) -> None:
    if "ELF" not in str(program.getExecutableFormat()):
        raise ToolInputError(f"{tool} 只支持 ELF 程序；当前程序不是 ELF")


def _read_elf(program: Any, max_sections: int) -> elf.ElfReport:
    all_file_bytes = program.getMemory().getAllFileBytes()
    if not all_file_bytes:
        raise ToolInputError("程序没有保留原始文件字节，无法解析 ELF")
    size = int(all_file_bytes[0].getSize())
    return elf.parse_elf(
        lambda offset, length: _read_file_bytes(program, offset, length),
        size,
        max_sections=max_sections,
    )


def _address_at(program: Any, offset: int) -> Any:
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def _loaded_address(program: Any, report: elf.ElfReport, vaddr: int) -> Any:
    """文件里的虚拟地址在程序里的地址：共享库加载在映像基址之上，可执行文件按原地址。"""

    if report.info["header"]["file_type"] == "exec":
        return _address_at(program, vaddr)
    return program.getImageBase().add(vaddr)


def _function_name(program: Any, address: Any) -> str | None:
    function = program.getFunctionManager().getFunctionAt(address)
    if function is not None:
        return str(function.getName())
    symbol = program.getSymbolTable().getPrimarySymbol(address)
    return None if symbol is None else str(symbol.getName())


def _is_arm32(program: Any) -> bool:
    return (
        str(program.getLanguage().getProcessor()) == "ARM" and program.getDefaultPointerSize() == 4
    )


def _init_entries(program: Any, report: elf.ElfReport) -> dict[str, Any]:
    """DT_INIT、DT_FINI 与 init/fini 数组：数组项取自加载（并重定位）之后的内存。"""

    memory = program.getMemory()
    word = report.layout.bits // 8
    arm32 = _is_arm32(program)
    mask = ~1 if arm32 else ~0
    result: dict[str, Any] = {}
    for key, vaddr in (("init", report.init), ("fini", report.fini)):
        if vaddr is not None:
            aligned_vaddr = vaddr & mask
            address = _loaded_address(program, report, aligned_vaddr)
            item: dict[str, Any] = {
                "address": str(address),
                "function": _function_name(program, address),
            }
            if arm32:
                is_thumb = bool(vaddr & 1)
                get_offset = getattr(address, "getOffset", None)
                entry_offset = int(get_offset()) if callable(get_offset) else aligned_vaddr
                item["isa_mode"] = "thumb" if is_thumb else "arm"
                item["interworking_address"] = (
                    hex(entry_offset | 1) if is_thumb else hex(entry_offset)
                )
            result[key] = item
    for name, table in report.init_tables.items():
        entries = []
        for index in range(min(table.count, _MAX_INIT_ENTRIES)):
            slot = _loaded_address(program, report, table.address + index * word)
            try:
                raw = int(memory.getLong(slot) if word == 8 else memory.getInt(slot))
            except Exception:  # noqa: BLE001 - 槽位不在已初始化内存里
                entries.append({"index": index, "address": None, "function": None})
                continue
            unsigned_raw = raw & ((1 << (word * 8)) - 1)
            aligned = unsigned_raw & mask
            target = _address_at(program, aligned)
            entry: dict[str, Any] = {
                "index": index,
                "address": str(target),
                "function": _function_name(program, target),
            }
            if arm32:
                is_thumb = bool(unsigned_raw & 1)
                entry["isa_mode"] = "thumb" if is_thumb else "arm"
                entry["interworking_address"] = hex(aligned | 1) if is_thumb else hex(aligned)
            entries.append(entry)
        result[name] = {
            "count": table.count,
            "entries": entries,
            "truncated": table.count > len(entries),
        }
    return result


@dataclass(frozen=True, slots=True)
class StaticSymbol:
    name: str
    address: int
    exported: bool


@dataclass(frozen=True, slots=True)
class JniScan:
    statics: tuple[StaticSymbol, ...]
    on_load: int | None
    on_unload: int | None
    tables: tuple[jni.NativeTable, ...]
    tables_truncated: bool = False
    memory_skipped_blocks: int = 0
    memory_skipped_bytes: int = 0


def _global_address(program: Any, name: str) -> int | None:
    symbols = list(program.getSymbolTable().getGlobalSymbols(name))
    return int(symbols[0].getAddress().getOffset()) if symbols else None


class _MappedSlice:
    """只读 mmap 镜像的零拷贝块视图：支持缓冲协议（re.finditer）、find/count 与切片。"""

    __slots__ = ("_mirror", "_mm", "_start", "_end")

    def __init__(self, mirror: Any, mm: Any, start: int, size: int) -> None:
        self._mirror = mirror
        self._mm = mm
        self._start = start
        self._end = start + size

    def __len__(self) -> int:
        return self._end - self._start

    def view(self) -> memoryview:
        return memoryview(self._mm)[self._start : self._end]

    def __buffer__(self, flags: int) -> memoryview:
        return self.view()

    def _clamp(self, start: int | None, end: int | None) -> tuple[int, int]:
        size = self._end - self._start
        s = 0 if start is None else (max(0, size + start) if start < 0 else min(size, start))
        e = size if end is None else (max(0, size + end) if end < 0 else min(size, end))
        return s, e

    def find(self, sub: bytes, start: int | None = None, end: int | None = None) -> int:
        s, e = self._clamp(start, end)
        if s > e:
            return -1
        pos = self._mm.find(sub, self._start + s, self._start + e)
        return -1 if pos < 0 else pos - self._start

    def count(self, sub: bytes, start: int | None = None, end: int | None = None) -> int:
        s, e = self._clamp(start, end)
        if s > e:
            return 0
        if not sub:
            return e - s + 1
        step = len(sub)
        total = 0
        cursor = self._start + s
        limit = self._start + e
        while (pos := self._mm.find(sub, cursor, limit)) >= 0:
            total += 1
            cursor = pos + step
        return total

    def __getitem__(self, key: int | slice) -> Any:
        if isinstance(key, slice):
            s, e, step = key.indices(self._end - self._start)
            if step == 1:
                return self._mm[self._start + s : self._start + e]
            return self._mm[self._start : self._end][key]
        size = self._end - self._start
        idx = key + size if key < 0 else key
        if not 0 <= idx < size:
            raise IndexError("index out of range")
        return self._mm[self._start + idx]


def _memory_image(
    program: Any,
    *,
    workspace: ProgramWorkspace | None = None,
    program_id: str | None = None,
) -> jni.MemoryImage:
    all_blocks = list(program.getMemory().getBlocks())
    init_blocks = [
        block for block in all_blocks if block.isInitialized() and int(block.getSize()) > 0
    ]
    mirror = (
        _try_get_memory_mirror(workspace, program_id, workspace.get(program_id), program)
        if workspace is not None and program_id
        else None
    )
    if mirror is not None and getattr(mirror, "mapping", None) is not None:
        mm = mirror.mapping
        meta_by_key = {(meta.start_text, meta.size): meta for meta in mirror.blocks}
        mapped_blocks: list[jni.Block] = []
        all_matched = True
        for block in init_blocks:
            if block.isOverlay():
                continue
            size = int(block.getSize())
            meta = meta_by_key.get((str(block.getStart()), size))
            if meta is None:
                all_matched = False
                break
            mapped_blocks.append(
                jni.Block(
                    str(block.getName()),
                    int(block.getStart().getOffset()),
                    _MappedSlice(mirror, mm, meta.file_offset, meta.size),  # type: ignore[arg-type]
                    bool(block.isExecute()),
                )
            )
        if all_matched:
            return jni.MemoryImage(
                tuple(mapped_blocks),
                int(program.getDefaultPointerSize()),
                bool(program.getLanguage().isBigEndian()),
                _is_arm32(program),
            )

    from jpype import JArray, JByte

    # 无 mmap 镜像的回退路径：优先为非可执行数据段（__cstring/__const/__DATA/.rodata）
    # 分配预算，避免大型 __text 段耗尽 256 MiB 上限导致数据段被跳过。
    candidates = [block for block in init_blocks if not block.isOverlay()]
    prioritized = sorted(candidates, key=lambda block: bool(block.isExecute()))

    blocks = []
    budget = _MAX_IMAGE_BYTES
    skipped_blocks = 0
    skipped_bytes = 0
    for block in prioritized:
        size = int(block.getSize())
        if size > budget:
            skipped_blocks += 1
            skipped_bytes += size
            continue
        budget -= size
        buffer = JArray(JByte)(size)
        block.getBytes(block.getStart(), buffer)
        blocks.append(
            jni.Block(
                str(block.getName()),
                int(block.getStart().getOffset()),
                memoryview(buffer).tobytes(),
                bool(block.isExecute()),
            )
        )
    return jni.MemoryImage(
        tuple(blocks),
        int(program.getDefaultPointerSize()),
        bool(program.getLanguage().isBigEndian()),
        _is_arm32(program),
        skipped_blocks=skipped_blocks,
        skipped_bytes=skipped_bytes,
    )


def _scan_jni(
    program: Any,
    *,
    workspace: ProgramWorkspace | None = None,
    program_id: str | None = None,
) -> JniScan:
    table = program.getSymbolTable()
    statics = sorted(
        (
            StaticSymbol(
                str(symbol.getName()),
                int(symbol.getAddress().getOffset()),
                bool(symbol.isExternalEntryPoint()),
            )
            for symbol in table.getSymbolIterator("Java_*", True)
            if not symbol.isExternal()
        ),
        key=lambda item: (item.address, item.name),
    )
    image = _memory_image(program, workspace=workspace, program_id=program_id)
    table_scan = jni.scan_native_tables(image)
    return JniScan(
        tuple(statics),
        _global_address(program, "JNI_OnLoad"),
        _global_address(program, "JNI_OnUnload"),
        table_scan.tables,
        tables_truncated=table_scan.truncated,
        memory_skipped_blocks=image.skipped_blocks,
        memory_skipped_bytes=image.skipped_bytes,
    )


def _run_scan_jni(
    program: Any,
    *,
    workspace: ProgramWorkspace,
    program_id: str,
) -> JniScan:
    """调用 _scan_jni 并传递 workspace/program_id；兼容测试中单参数 lambda 替换。"""

    params = inspect.signature(_scan_jni).parameters
    if "workspace" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return _scan_jni(program, workspace=workspace, program_id=program_id)
    return _scan_jni(program)


def _label(program: Any, offset: int) -> dict[str, Any]:
    address = _address_at(program, offset)
    return {"address": str(address), "function": _function_name(program, address)}


def _first_call_after(program: Any, origin: Any, function: Any) -> str | None:
    body = function.getBody()
    for index, instruction in enumerate(program.getListing().getInstructions(origin, True)):
        if index >= _CALL_SEARCH_INSTRUCTIONS or not body.contains(instruction.getAddress()):
            return None
        if instruction.getFlowType().isCall():
            return str(instruction.getAddress())
    return None


def _table_callers(program: Any, offset: int) -> list[dict[str, Any]]:
    """引用该表的代码，以及其后第一条调用指令（通常就是 RegisterNatives 调用点）。"""

    functions = program.getFunctionManager()
    callers = []
    for reference in program.getReferenceManager().getReferencesTo(_address_at(program, offset)):
        origin = reference.getFromAddress()
        function = functions.getFunctionContaining(origin)
        if function is None:
            continue
        callers.append(
            {
                "from": str(origin),
                "function": str(function.getName()),
                "function_address": str(function.getEntryPoint()),
                "register_natives_call": _first_call_after(program, origin, function),
            }
        )
        if len(callers) >= _MAX_REFERENCES:
            break
    return callers


@dataclass(frozen=True, slots=True)
class FunctionInfo:
    name: str
    result: str  # 当前返回类型名
    thunk: bool


def _function_info(program: Any, offset: int) -> FunctionInfo | None:
    """该地址上函数的名称、当前返回类型与是否是跳转桩；没有函数时为 None。"""

    function = program.getFunctionManager().getFunctionAt(_address_at(program, offset))
    if function is None:
        return None
    return FunctionInfo(
        str(function.getName()), str(function.getReturnType().getName()), bool(function.isThunk())
    )


def _thunk_target(program: Any, offset: int) -> tuple[int | None, str]:
    """跳转桩的目标入口；目标在别处也被用到时返回 None 与原因，免得改写共用函数的原型。"""

    thunk = program.getFunctionManager().getFunctionAt(_address_at(program, offset))
    target = thunk.getThunkedFunction(True)
    if target is None or target.isExternal() or target.isThunk():
        return None, "是跳转桩（thunk），目标是外部函数或无法解析"
    entry = target.getEntryPoint()
    if len(list(target.getFunctionThunkAddresses(True) or ())) > 1:
        return None, f"是跳转桩（thunk），目标 {entry} 还有别的跳转桩，可能被共用"
    body = thunk.getBody()
    for index, reference in enumerate(program.getReferenceManager().getReferencesTo(entry)):
        origin = reference.getFromAddress()
        if index >= _MAX_REFERENCES or not body.contains(origin):
            return None, f"是跳转桩（thunk），目标 {entry} 还被 {origin} 引用，可能被共用"
    return int(entry.getOffset()), ""


def _define_jni_types(program: Any) -> list[Any]:
    return _define_types(program, jni.JNI_C_SOURCE, jni.JNI_CATEGORY)


def _apply_prototype(program: Any, offset: int, text: str) -> dict[str, str]:
    function = program.getFunctionManager().getFunctionAt(_address_at(program, offset))
    before = str(function.getPrototypeString(False, False))
    definition = _parse_signature(program, function, text)
    _apply_signature(program, function.getEntryPoint(), definition)
    return {
        "name": str(function.getName()),
        "old": before,
        "new": str(function.getPrototypeString(False, False)),
    }


# ---- 输出构造 -----------------------------------------------------------------------------------


def _java_declaration(
    decoded: jni.DecodedExport, java: dex.JavaNatives | None
) -> tuple[dex.NativeDeclaration | None, str | None]:
    """导出名在 DEX 里对应的 native 声明；短名有多个同名重载时说明原因而不猜。"""

    if java is None:
        return None, None
    candidates = java.lookup(decoded.java_class, decoded.method)
    if decoded.overloaded:
        candidates = [item for item in candidates if item.descriptor.arguments == decoded.arguments]
    if len(candidates) == 1:
        return candidates[0], None
    if not candidates:
        return None, "DEX 里没有这个 native 声明" if java.dex_files else None
    return None, f"DEX 里有 {len(candidates)} 个同名 native 重载，短名无法区分"


def _declaration_json(declaration: dex.NativeDeclaration) -> dict[str, Any]:
    return {
        "descriptor": declaration.descriptor.text,
        "java_arguments": [jni.java_type(item) for item in declaration.descriptor.arguments],
        "java_return": jni.java_type(declaration.descriptor.result),
        "static": declaration.static,
    }


def _static_row(
    program: Any, item: StaticSymbol, java: dex.JavaNatives | None = None
) -> dict[str, Any]:
    decoded = jni.decode_export(item.name)
    row: dict[str, Any] = {
        "symbol": item.name,
        **_label(program, item.address),
        "exported": item.exported,
        "decoded": decoded is not None,
        "java_class": None,
        "method": None,
        "overloaded": None,
        "argument_descriptors": None,
        "java_arguments": None,
    }
    if decoded is not None:
        row.update(
            java_class=decoded.java_class,
            method=decoded.method,
            overloaded=decoded.overloaded,
            argument_descriptors=decoded.argument_descriptors,
            java_arguments=decoded.java_arguments,
        )
        if decoded.overloaded and not decoded.valid_arguments:
            row["warning"] = "长名里的参数部分不是合法的 JNI 描述符"
        declaration, note = _java_declaration(decoded, java)
        if java is not None:
            row["java_declaration"] = (
                None if declaration is None else _declaration_json(declaration)
            )
            if note is not None:
                row["java_declaration_note"] = note
    return row


def _method_row(program: Any, method: jni.NativeMethod) -> dict[str, Any]:
    implementation = _label(program, method.implementation)
    row: dict[str, Any] = {
        "name": method.name,
        "signature": method.signature,
        "java_arguments": [jni.java_type(item) for item in method.descriptor.arguments],
        "java_return": jni.java_type(method.descriptor.result),
        "implementation": implementation["address"],
        "function": implementation["function"],
        "entry_address": str(_address_at(program, method.entry_address)),
    }
    if method.isa_mode is not None:
        row["isa_mode"] = method.isa_mode
    if method.interworking_address is not None:
        row["interworking_address"] = hex(method.interworking_address)
    return row


def _natives_report(
    program: Any, scan: JniScan, limit: int, java: dex.JavaNatives | None = None
) -> dict[str, Any]:
    statics = scan.statics[:limit]
    remaining = limit
    tables = []
    registered = 0
    for table in scan.tables:
        registered += len(table.methods)
        if remaining <= 0:
            continue
        shown = table.methods[:remaining]
        remaining -= len(shown)
        tables.append(
            {
                "table_address": str(_address_at(program, table.address)),
                "entry_count": len(table.methods),
                "referenced_from": _table_callers(program, table.address),
                "methods": [_method_row(program, method) for method in shown],
                "truncated": len(shown) < len(table.methods),
            }
        )
    warnings: list[str] = []
    if scan.memory_skipped_blocks > 0:
        warnings.append(
            f"内存扫描预算（{_MAX_IMAGE_BYTES // (1024 * 1024)} MiB）已满："
            f"跳过了 {scan.memory_skipped_blocks} 个内存块（{scan.memory_skipped_bytes} 字节），"
            "部分动态注册的 JNI 表可能未扫描"
        )
    if scan.tables_truncated:
        warnings.append(f"动态注册表数量达到上限（{jni._MAX_TABLES} 张），后续表未扫描")
    return {
        "on_load": None if scan.on_load is None else _label(program, scan.on_load),
        "on_unload": None if scan.on_unload is None else _label(program, scan.on_unload),
        "static_exports": [_static_row(program, item, java) for item in statics],
        "java_side": None if java is None else java.summary(),
        "registered_tables": tables,
        "counts": {
            "static_exports": len(scan.statics),
            "registered_tables": len(scan.tables),
            "registered_methods": registered,
        },
        "tables_truncated": scan.tables_truncated,
        "memory_truncated": scan.memory_skipped_blocks > 0,
        "memory_skipped_blocks": scan.memory_skipped_blocks,
        "memory_skipped_bytes": scan.memory_skipped_bytes,
        "warning": "；".join(warnings) if warnings else None,
        "truncated": (
            len(scan.statics) > len(statics)
            or len(tables) < len(scan.tables)
            or any(t["truncated"] for t in tables)
            or scan.tables_truncated
            or scan.memory_skipped_blocks > 0
        ),
    }


@dataclass(frozen=True, slots=True)
class _Target:
    kind: str  # static | on_load | on_unload | registered
    offset: int
    label: str
    build: Any  # (函数名, 当前返回类型) -> (原型文本, 重命名后的函数名或 None)


def _static_target(item: StaticSymbol, java: dex.JavaNatives | None) -> _Target | None:
    decoded = jni.decode_export(item.name)
    if decoded is None or not decoded.valid_arguments:
        return None
    declaration, _ = _java_declaration(decoded, java)

    def build(name: str, result: str) -> tuple[str, str | None]:
        if declaration is not None:  # DEX 给出参数、返回类型与是否 static
            descriptor = declaration.descriptor
            text = jni.prototype(
                name, descriptor, jni.c_type(descriptor.result), static=declaration.static
            )
            return text, None
        return jni.prototype(name, list(decoded.arguments or ()), result), None

    return _Target("static", item.address, item.name, build)


def _registered_target(method: jni.NativeMethod) -> _Target:
    def build(name: str, _result: str) -> tuple[str, str | None]:
        renamed = (
            f"jni_{method.name}_{method.implementation:x}"
            if name.startswith(_DEFAULT_NAME_PREFIX)
            else None
        )
        return (
            jni.prototype(renamed or name, method.descriptor, jni.c_type(method.descriptor.result)),
            renamed,
        )

    return _Target("registered", method.implementation, method.name, build)


def _targets(scan: JniScan, java: dex.JavaNatives | None = None) -> list[_Target]:
    found: list[_Target] = []
    seen: set[int] = set()

    def add(target: _Target | None) -> None:
        if target is not None and target.offset not in seen:
            seen.add(target.offset)
            found.append(target)

    for item in scan.statics:
        add(_static_target(item, java))
    for table in scan.tables:
        for method in table.methods:
            add(_registered_target(method))
    for kind, offset, prototype_text in (
        ("on_load", scan.on_load, jni.ON_LOAD_PROTOTYPE),
        ("on_unload", scan.on_unload, jni.ON_UNLOAD_PROTOTYPE),
    ):
        if offset is not None and offset not in seen:
            seen.add(offset)
            found.append(
                _Target(
                    kind,
                    offset,
                    "JNI_OnLoad" if kind == "on_load" else "JNI_OnUnload",
                    lambda _name, _result, text=prototype_text: (text, None),
                )
            )
    return found


_JAVA_ARCHIVES = frozenset({"apk", "aar", "jar", "zip"})


def _is_jadx_enabled() -> bool:
    raw = os.environ.get("GHIDRA_MCP_JADX_ENABLED")
    if raw is None or not raw.strip():
        return False
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def register_android_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, store: FileStore | None = None
) -> None:
    def java_side(program_id: str) -> dex.JavaNatives | None:
        """程序是从 APK、AAB 或 APK 合集里打开的时候，读同一个应用的 DEX；否则返回 None。

        ABI 拆分只有原生库，所以从合集里取出的拆分 APK 再往上找到合集，读合集里所有 APK。
        """

        if store is None:
            return None
        source = workspace.source_of(program_id) or {}
        if not source.get("member"):
            return None
        try:
            parent_id = str(source["file_id"])
            parent = store.get(parent_id)
            kind = parent.format.format
            if kind == "aab":
                return dex.natives_in_archive(store.blob_path(parent_id), bundle=True)
            if kind not in _JAVA_ARCHIVES:
                return None
            grand_id = parent.parent_file_id
            if grand_id is not None and store.get(grand_id).format.format == "apk_set":
                return dex.natives_in_apk_set(store.blob_path(grand_id))
            return dex.natives_in_archive(store.blob_path(parent_id))
        except (FileStoreError, archives.ArchiveError, dex.DexError) as error:
            return dex.JavaNatives(errors=[str(error)])

    def elf_info(program_id: str, max_sections: int = 200) -> dict[str, Any]:
        if not 1 <= max_sections <= 2000:
            raise ToolInputError("max_sections 必须在 1 到 2000 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "elf_info")
        try:
            report = _read_elf(program, max_sections)
        except elf.ElfError as error:
            raise ToolInputError(str(error)) from error
        return {**report.info, "init": _init_entries(program, report)}

    def jni_natives(program_id: str, limit: int = 1000) -> dict[str, Any]:
        if not 1 <= limit <= _MAX_LISTED:
            raise ToolInputError(f"limit 必须在 1 到 {_MAX_LISTED} 之间")
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "jni_natives")
        report = _natives_report(
            program,
            _run_scan_jni(program, workspace=workspace, program_id=program_id),
            limit,
            java_side(program_id),
        )
        if _is_jadx_enabled():
            report["jadx_hint"] = (
                "已启用 JADX/Delamain 引擎：可调用 jadx_analyze(action='jni_bridge', program_id=...) "
                "或在 ghidra_exec 中使用 jadx.* 关联 Java 调用链与 System.loadLibrary 映射。"
            )
        return report

    def jni_apply_types(program_id: str) -> dict[str, Any]:
        program = workspace.get(program_id).getCurrentProgram()
        _require_elf(program, "jni_apply_types")
        scan = _run_scan_jni(program, workspace=workspace, program_id=program_id)
        java = java_side(program_id)
        applied: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        with program_transaction(
            program, "Apply JNI types", persist=lambda: workspace.save(program_id)
        ):
            defined = _define_jni_types(program)
            for target in _targets(scan, java):
                address = str(_address_at(program, target.offset))
                info = _function_info(program, target.offset)
                if info is None:
                    skipped.append(
                        {"address": address, "name": target.label, "reason": "该地址没有函数"}
                    )
                    continue
                offset, via_thunk = target.offset, None
                if info.thunk:
                    resolved, reason = _thunk_target(program, target.offset)
                    if resolved is None:
                        skipped.append(
                            {
                                "address": address,
                                "name": info.name,
                                "reason": f"{reason}；请对跳转目标用 function_signature_set 单独设置",
                            }
                        )
                        continue
                    offset, via_thunk = resolved, address
                    info = _function_info(program, offset)
                    address = str(_address_at(program, offset))
                text, renamed = target.build(info.name, info.result)
                try:
                    outcome = _apply_prototype(program, offset, text)
                except (ToolInputError, RuntimeError) as error:
                    skipped.append({"address": address, "name": info.name, "reason": str(error)})
                    continue
                applied.append(
                    {
                        "kind": target.kind,
                        "address": address,
                        "name": outcome["name"],
                        "renamed_from": info.name if renamed else None,
                        "via_thunk": via_thunk,
                        "old_signature": outcome["old"],
                        "signature": outcome["new"],
                        "changed": outcome["old"] != outcome["new"],
                    }
                )
        return {
            "category": jni.JNI_CATEGORY,
            "types_defined": len(defined),
            "applied": applied,
            "skipped": skipped,
            "counts": {
                "applied": len(applied),
                "changed": sum(1 for item in applied if item["changed"]),
                "skipped": len(skipped),
            },
        }

    definitions = (
        ToolDefinition(
            "elf_info",
            """读取 ELF 程序（Android .so 与 Linux 可执行文件）的头部、依赖、保护措施、初始化函数与节熵。

输入输出与副作用：输入程序会话标识与节列表上限 max_sections（默认 200）；返回头部（位数、字节序、机器如 aarch64 与 arm、e_type、OS ABI、入口）、SONAME、DT_NEEDED、RPATH 与 RUNPATH、build-id、Android 标识注记（API 级别、NDK 版本与构建号）、.comment 里的编译器串、保护措施（position_independent、nx、relro 为 none/partial/full、bind_now、stack_canary 取决于是否导入 __stack_chk_fail、fortify 取决于是否导入 *_chk 函数、textrel、rwx_segments、stripped）、init 与 fini（DT_INIT/DT_FINI 地址与函数名）、init_array/fini_array/preinit_array 各项的目标地址与函数名（取自重定位后的内存）、程序头、每个节的类型/大小/标志与熵（最多读前 8 MiB）、导入与导出的动态符号数，以及加壳提示 packer_hints（节头缺失、可执行段熵过高、导入符号极少、RWX 段、UPX 标记、入口点不在可执行段内）；只读，输出有界；程序不是 ELF 时报错。

何时使用：分析 Android 原生库的第一步，先确认架构、NDK 版本、是否被保护或加壳、构造函数在哪；找 JNI 入口改用 jni_natives，列导入符号改用 imports_exports_list。
""",
            elf_info,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "jni_natives",
            """列出原生库里 Java 能调用的全部入口：静态导出、JNI_OnLoad 与动态注册的 native 方法表。

输入输出与副作用：输入程序会话标识与 limit（静态导出与已注册方法各自的返回上限，1 到 5000，默认 1000）；返回三部分：static_exports（Java_ 开头的符号，按 JNI 规则还原 `_1`、`_2`、`_3`、`_0xxxx` 转义后的 Java 类、方法名，带 `__` 的长名还给参数描述符与 Java 参数类型，短名的参数未知；注明是否为导出入口；程序是用 program_open(member=) 从 APK 里打开的时候，再读母 APK 的 classes*.dex（从 AAB 打开时读各模块的 dex/classes*.dex；从 APK 合集取出的拆分 APK 里打开时读整个合集里所有 APK 的 DEX） 找 Java 端的 native 声明，每行多出 java_declaration〔描述符、Java 参数与返回类型、是否 static〕，短名有多个同名重载或 DEX 里没有时为 null 并在 java_declaration_note 说明；报告另有 java_side：读到的 DEX、声明数、读不了的 DEX 与是否截断，不是从 APK 打开时为 null）、on_load 与 on_unload（JNI_OnLoad、JNI_OnUnload 的地址与函数名）、registered_tables（在已初始化的非可执行内存里扫描 `{name, signature, fnPtr}` 指针三元组得到的 JNINativeMethod 表：表地址、每项的方法名、JNI 签名、Java 参数与返回类型、实现地址与函数名，以及引用该表的代码位置和其后第一条调用指令，通常就是 RegisterNatives 调用点）；只读；运行时在栈或堆上拼出的表扫描不到，需要看 JNI_OnLoad 的反编译；程序不是 ELF 时报错。

何时使用：逆向 Android 原生库时用来找到所有 Java 可达的入口，再用 decompile_function 看具体实现；想让反编译结果显示 `(*env)->FindClass(...)` 而不是裸偏移，先调用 jni_apply_types；确认架构与保护措施改用 elf_info。
""",
            jni_natives,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "jni_apply_types",
            """把 JNI 类型与函数原型写进程序，使反编译结果以 `(*env)->FindClass(env, ...)` 的形式显示。

输入输出与副作用：输入程序会话标识；在一个事务里于 /JNI 分类下定义 JNIEnv、JavaVM、JNINativeInterface（按 JNI 规范的函数表顺序，236 个槽，含 JNI 21 与 24 新增的 GetModule、IsVirtualThread、GetStringUTFLengthAsLong）、JNIInvokeInterface、JNINativeMethod、jvalue 与 jint、jstring、jbyteArray 等 j 类型，再设置原型：能解码的 Java_ 导出得到 (JNIEnv *env, jobject thiz, 按长名解出的参数)，返回类型保持函数当前类型（名称里没有返回类型），短名不带参数列表，所以只给出 env 与 thiz，其余参数仍由反编译器按寄存器显示；程序是从 APK 里打开的、母 APK 的 DEX 里能唯一找到 Java 端声明时，改用声明里的参数与返回类型，static 方法的第二个参数为 jclass clazz；JNI_OnLoad 为 jint (JavaVM *vm, void *reserved)，JNI_OnUnload 为 void；动态注册的实现按签名得到完整原型，仍是 FUN_ 默认名的改名为 jni_<方法名>_<地址>；名称不是 FUN_ 的函数保持原名；GetEnv 与 AttachCurrentThread 的输出参数声明为 JNIEnv **，使反编译器把局部变量推断为 JNIEnv *；返回 applied（含旧/新原型与是否改动）、skipped（没有函数、是跳转桩〔写入会落到被跳转的、可能被共用的函数上，所以跳过〕或原型失败的项及原因；跳转桩的目标只被这个桩用到时，原型写到目标上并在 applied 的 via_thunk 记下桩地址，目标还被别处用到才跳过）与计数；会修改程序并保存，可重复调用，结果不变（幂等）。

何时使用：用 jni_natives 确认入口后、反编译原生库的 JNI 代码之前调用一次；所有 JNI 调用点据此变成按名字的调用；静态方法与实例方法在名称里无法区分，没有母 APK 的 DEX 时第二个参数统一为 jobject；只想看入口而不改程序时用 jni_natives。
""",
            jni_apply_types,
            annotations=_WRITE_IDEMPOTENT,
        ),
    )
    for definition in definitions:
        registry.register(definition)
