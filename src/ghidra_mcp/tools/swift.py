"""Swift 静态分析工具：swift_types 读取 Ghidra 解析的类型元数据，swift_demangle 调用原生 demangler。"""

from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
import struct
from typing import Any, Literal

from mcp.types import ToolAnnotations

from .. import swift_demangler
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .binary import _require_macho
from .listing import _page
from .navigation import ToolInputError, unsigned_bytes

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
_MAX_DEMANGLE_NAMES = 500
_MAX_METHODS = 500
_MAX_NAME_BYTES = 512
_KIND_LETTERS = {"class": "C", "struct": "V", "enum": "O", "protocol": "P"}
_KIND_BY_CODE = {16: "class", 17: "struct", 18: "enum", 3: "protocol"}
_POINTER_MASK = 0xFFFFFFFFF  # 链式 fixup 指针的低 36 位是目标地址
_DESCRIPTOR_PREFIXES = ("nominal type descriptor for ", "protocol descriptor for ")


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


def _load_fast_listing_helper() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastListingHelper")
    except Exception:
        return None


def _load_swift_metadata(workspace: ProgramWorkspace, program: Any) -> Any:
    from ghidra.app.util.bin.format.swift import SwiftTypeMetadata
    from ghidra.app.util.importer import MessageLog

    return SwiftTypeMetadata(program, workspace.runtime.pyghidra.task_monitor(), MessageLog())


def _address(api: Any, offset: int) -> Any:
    """FlatProgramAPI.toAddr 对超过 32 位的 Python int 会选错重载，必须显式传 Java long。"""
    import jpype

    return api.toAddr(jpype.JLong(offset) if jpype.isJVMStarted() else offset)


def _parse_hex_address(text: str) -> int | None:
    cleaned = text.strip()
    if not cleaned:
        return None
    if ":" in cleaned:
        _, _, cleaned = cleaned.rpartition(":")
    try:
        value = int(cleaned, 16)
    except ValueError:
        return None
    return value if value >= 0 else None


def _try_get_memory_mirror(workspace: Any, program_id: str, api: Any, program: Any) -> Any | None:
    existing_fn = getattr(workspace, "get_existing_memory_mirror", None)
    if callable(existing_fn):
        mirror = existing_fn(program_id)
        if mirror is not None:
            return mirror
    getter = getattr(workspace, "get_memory_mirror", None)
    if not callable(getter):
        return None
    get_memory = getattr(program, "getMemory", None)
    if callable(get_memory):
        memory = get_memory()
        get_blocks = getattr(memory, "getBlocks", None)
        if callable(get_blocks):
            blocks = [
                block
                for block in get_blocks()
                if block.isInitialized() and int(block.getSize()) > 0
            ]
            try:
                return getter(program_id, api, blocks, unsigned_bytes)
            except TypeError:
                pass
    try:
        return getter(program_id)
    except TypeError:
        return None


class _Image:
    """按地址读取程序内存；优先走零拷贝 MemoryMirror mmap，未命中时无缝回退到 Ghidra Memory。"""

    def __init__(self, api: Any, *, mirror: Any | None = None) -> None:
        self.api = api
        self.program = api.getCurrentProgram()
        self.memory = self.program.getMemory()
        is_big_endian_fn = getattr(self.memory, "isBigEndian", None)
        endian = ">" if callable(is_big_endian_fn) and bool(is_big_endian_fn()) else "<"
        self._fmt_u16 = f"{endian}H"
        self._fmt_u32 = f"{endian}I"
        self._fmt_i32 = f"{endian}i"
        self._fmt_u64 = f"{endian}Q"
        self._mirror_mapping: Any | None = None
        self._block_ranges: list[tuple[int, int, int]] = []
        self._block_starts: list[int] = []
        self._symbol_cache: dict[int, str | None] = {}
        self._function_cache: dict[int, str | None] = {}
        if mirror is not None:
            mapping = getattr(mirror, "mapping", None)
            if mapping is not None:
                ranges: list[tuple[int, int, int]] = []
                for blk in getattr(mirror, "blocks", ()):
                    start = _parse_hex_address(str(blk.start_text))
                    size = int(blk.size)
                    if start is not None and size > 0:
                        ranges.append((start, start + size, int(blk.file_offset)))
                if ranges:
                    ranges.sort(key=lambda entry: entry[0])
                    self._block_ranges = ranges
                    self._block_starts = [entry[0] for entry in ranges]
                    self._mirror_mapping = mapping

    def _mirror_offset(self, offset: int, size: int) -> int | None:
        if self._mirror_mapping is None or not self._block_starts:
            return None
        idx = bisect_right(self._block_starts, offset) - 1
        if idx < 0:
            return None
        start, end, file_offset = self._block_ranges[idx]
        if offset + size <= end:
            return file_offset + (offset - start)
        return None

    def s32(self, offset: int) -> int | None:
        pos = self._mirror_offset(offset, 4)
        if pos is not None:
            return int(struct.unpack_from(self._fmt_i32, self._mirror_mapping, pos)[0])
        try:
            return int(self.memory.getInt(_address(self.api, offset)))
        except Exception:  # noqa: BLE001 - JPype 的 MemoryAccessException 没有稳定的 Python 基类
            return None

    i32 = s32

    def u8(self, offset: int) -> int | None:
        pos = self._mirror_offset(offset, 1)
        if pos is not None:
            return int(self._mirror_mapping[pos])
        try:
            return int(self.memory.getByte(_address(self.api, offset))) & 0xFF
        except Exception:  # noqa: BLE001
            return None

    def u16(self, offset: int) -> int | None:
        pos = self._mirror_offset(offset, 2)
        if pos is not None:
            return int(struct.unpack_from(self._fmt_u16, self._mirror_mapping, pos)[0])
        try:
            return int(self.memory.getShort(_address(self.api, offset))) & 0xFFFF
        except Exception:  # noqa: BLE001
            return None

    def u32(self, offset: int) -> int | None:
        pos = self._mirror_offset(offset, 4)
        if pos is not None:
            return int(struct.unpack_from(self._fmt_u32, self._mirror_mapping, pos)[0])
        try:
            return int(self.memory.getInt(_address(self.api, offset))) & 0xFFFFFFFF
        except Exception:  # noqa: BLE001
            return None

    def u64(self, offset: int) -> int | None:
        pos = self._mirror_offset(offset, 8)
        if pos is not None:
            return int(struct.unpack_from(self._fmt_u64, self._mirror_mapping, pos)[0])
        try:
            return int(self.memory.getLong(_address(self.api, offset))) & 0xFFFFFFFFFFFFFFFF
        except Exception:  # noqa: BLE001
            return None

    def relative(self, field_offset: int) -> int | None:
        """读取位于 field_offset 的相对指针并返回它指向的绝对地址；0 表示空指针。"""
        value = self.s32(field_offset)
        return None if not value else field_offset + value

    def cstring(self, offset: int | None) -> str | None:
        if offset is None:
            return None
        if self._mirror_mapping is not None and self._block_starts:
            idx = bisect_right(self._block_starts, offset) - 1
            if idx >= 0:
                start, end, file_offset = self._block_ranges[idx]
                if offset < end:
                    pos = file_offset + (offset - start)
                    max_len = min(_MAX_NAME_BYTES, end - offset)
                    find_fn = getattr(self._mirror_mapping, "find", None)
                    if callable(find_fn):
                        nul = find_fn(b"\x00", pos, pos + max_len)
                        if nul != -1:
                            raw_bytes = self._mirror_mapping[pos:nul]
                            return raw_bytes.decode("utf-8", errors="replace") if raw_bytes else None
                    else:
                        chunk = bytes(self._mirror_mapping[pos : pos + max_len])
                        rel_nul = chunk.find(b"\x00")
                        if rel_nul != -1:
                            raw_bytes = chunk[:rel_nul]
                            return raw_bytes.decode("utf-8", errors="replace") if raw_bytes else None
                    if max_len == _MAX_NAME_BYTES:
                        raw_bytes = bytes(self._mirror_mapping[pos : pos + _MAX_NAME_BYTES])
                        return raw_bytes.decode("utf-8", errors="replace") if raw_bytes else None
        raw = bytearray()
        for index in range(_MAX_NAME_BYTES):
            byte = self.u8(offset + index)
            if not byte:
                break
            raw.append(byte)
        return raw.decode("utf-8", errors="replace") if raw else None

    def prefetch_names(self, offsets: Iterable[int]) -> bool:
        """通过 FastListingHelper 在单次 JNI 调用中批量解析符号名与函数名。"""
        unique_offsets = list(
            dict.fromkeys(
                int(off)
                for off in offsets
                if off not in self._symbol_cache or off not in self._function_cache
            )
        )
        if not unique_offsets:
            return True
        helper = _load_fast_listing_helper()
        if helper is None:
            return False
        try:
            try:
                import jpype

                j_offsets: Any = (
                    jpype.JArray(jpype.JLong)(unique_offsets)
                    if jpype.isJVMStarted()
                    else unique_offsets
                )
            except Exception:
                j_offsets = unique_offsets

            both_fn = getattr(helper, "resolveSymbolAndFunctionNames", None)
            if callable(both_fn):
                resolved = both_fn(self.program, j_offsets)
                if resolved is not None and len(resolved) == len(unique_offsets) * 2:
                    for idx, off in enumerate(unique_offsets):
                        sym = resolved[idx * 2]
                        fn = resolved[idx * 2 + 1]
                        self._symbol_cache[off] = None if sym is None else str(sym)
                        self._function_cache[off] = None if fn is None else str(fn)
                    return True

            single_fn = getattr(helper, "resolveAddressNames", None)
            if callable(single_fn):
                resolved = single_fn(self.program, j_offsets)
                if resolved is not None and len(resolved) == len(unique_offsets):
                    for off, name in zip(unique_offsets, resolved, strict=True):
                        if off not in self._symbol_cache:
                            self._symbol_cache[off] = None if name is None else str(name)
                    return True
        except Exception:
            return False
        return False

    def symbol_name(self, offset: int) -> str | None:
        if offset in self._symbol_cache:
            return self._symbol_cache[offset]
        address = _address(self.api, offset)
        symbol = self.program.getSymbolTable().getPrimarySymbol(address)
        if symbol is not None:
            name = str(symbol.getName())
            self._symbol_cache[offset] = name
            return name
        # 链式 fixup 的绑定槽没有符号，只有指向外部位置的引用。
        for reference in self.program.getReferenceManager().getReferencesFrom(address):
            if reference.isExternalReference():
                name = str(reference.getExternalLocation().getLabel())
                self._symbol_cache[offset] = name
                return name
        self._symbol_cache[offset] = None
        return None

    def function_name(self, offset: int) -> str | None:
        if offset in self._function_cache:
            return self._function_cache[offset]
        function = self.program.getFunctionManager().getFunctionAt(_address(self.api, offset))
        name = None if function is None else str(function.getName(True))
        self._function_cache[offset] = name
        return name


# ---- 延迟批量还原 -----------------------------------------------------------------------------


class _Demangling:
    """先收集需要还原的重整名，最后一次调用 swift-demangle；不可用时对应字段保持 null。"""

    def __init__(self) -> None:
        self.pending: list[tuple[dict[str, object], str, str, bool]] = []

    def want(self, item: dict[str, object], key: str, mangled: str, *, strip: bool = False) -> None:
        item[key] = None
        self.pending.append((item, key, mangled, strip))

    def resolve(self) -> None:
        """符号名（strip=True）还原失败时保留原符号名，其余字段保持 null。"""
        demangled_by_mangled: dict[str, object] = {}
        if self.pending and swift_demangler.demangler_available():
            unique_mangled = list(dict.fromkeys(m for _, _, m, _ in self.pending))
            try:
                results = swift_demangler.demangle_many(unique_mangled)
            except swift_demangler.SwiftDemanglerError:
                results = []
            if len(results) == len(unique_mangled):
                demangled_by_mangled = {
                    mangled: res["demangled"]
                    for mangled, res in zip(unique_mangled, results, strict=True)
                }
        for item, key, mangled, strip in self.pending:
            text = demangled_by_mangled.get(mangled)
            if text is None and strip:
                item[key] = mangled
                continue
            if isinstance(text, str) and strip:
                text = next(
                    (
                        text.removeprefix(prefix)
                        for prefix in _DESCRIPTOR_PREFIXES
                        if prefix in text[:30]
                    ),
                    text,
                )
            item[key] = text


# ---- 上下文路径与重整名 -----------------------------------------------------------------------


@dataclass
class _Types:
    image: _Image
    by_address: dict[int, tuple[str, str]]  # 描述符地址 -> (名称, 种类)

    def path(self, address: int | None, depth: int = 0) -> list[tuple[str, str]] | None:
        """从模块到该上下文的 [(名称, 重整后缀)]；无法识别的上下文返回 None。"""
        if address is None or depth > 16:
            return None
        flags = self.image.s32(address)
        if flags is None:
            return None
        kind = flags & 0x1F
        parent = self.image.relative(address + 4)
        if kind == 0:
            name = self.image.cstring(self.image.relative(address + 8))
            return None if name is None else [(name, "")]
        known = self.by_address.get(address)
        if known is None and kind in _KIND_BY_CODE:
            # Ghidra 以类型名为键，同名类型会被覆盖；直接读描述符里的名称补上。
            name = self.image.cstring(self.image.relative(address + 8))
            known = None if name is None else (name, _KIND_BY_CODE[kind])
        if known is not None:
            above = self.path(parent, depth + 1)
            return None if above is None else [*above, (known[0], _KIND_LETTERS[known[1]])]
        if kind == 1:  # 扩展：沿父上下文继续
            return self.path(parent, depth + 1)
        return None

    def target(self, address: int | None, *, indirect: bool) -> tuple[str | None, str | None]:
        """解析指向描述符的指针，返回 (限定名, 外部符号名)。"""
        if address is None:
            return None, None
        slot = address
        if indirect:
            value = self.image.u64(slot)
            address = value & _POINTER_MASK if value else None
        resolved = self.reference(address)
        if resolved is not None:
            return str(resolved["qualified_name"]), None
        return None, self.image.symbol_name(slot) if indirect else None

    def reference(self, address: int | None) -> dict[str, object] | None:
        path = self.path(address)
        if path is None:
            return None
        return {
            "qualified_name": ".".join(name for name, _ in path),
            "mangled_name": "$s" + "".join(f"{len(name)}{name}{suffix}" for name, suffix in path),
        }


def _mangled_segments(image: _Image, start: int | None) -> list[tuple[str, int | str]] | None:
    """按 Swift 重整名语法切出文本与符号引用（0x01..0x17 后跟 4 字节，0x18..0x1F 后跟 8 字节）。"""
    if start is None:
        return None
    segments: list[tuple[str, int | str]] = []
    text = bytearray()
    position = start
    while len(text) + (position - start) < _MAX_NAME_BYTES:
        byte = image.u8(position)
        if byte is None:
            return None
        if byte == 0:
            break
        if 1 <= byte <= 0x17:
            if text:
                segments.append(("text", text.decode("latin-1")))
                text = bytearray()
            relative = image.s32(position + 1)
            if relative is None:
                return None
            segments.append(("direct" if byte == 1 else "indirect", position + 1 + relative))
            position += 5
        elif 0x18 <= byte <= 0x1F:
            return None
        else:
            text.append(byte)
            position += 1
    if text:
        segments.append(("text", text.decode("latin-1")))
    return segments


_SUFFIXES = {"Sg": "?", "Sa": "[]"}


def _type_name(
    image: _Image,
    types: _Types,
    demangling: _Demangling,
    item: dict[str, object],
    key: str,
    start: int | None,
) -> None:
    """把字段/父类的重整类型名写入 item[key]，尽量解析成可读名称。"""
    segments = _mangled_segments(image, start)
    if not segments:
        item[key] = None
        return
    first_kind, first_value = segments[0]
    if first_kind == "text":
        text = str(first_value)
        mangled = text if text.startswith(("$s", "_$s")) else f"$s{text}D"
        if len(segments) == 1:
            demangling.want(item, key, mangled)
            item[f"{key}_mangled"] = text
        else:
            item[key] = None
            item[f"{key}_mangled"] = text
        return
    suffix = str(segments[1][1]) if len(segments) == 2 and segments[1][0] == "text" else ""
    if len(segments) > 2 or (len(segments) == 2 and not suffix):
        item[key] = None
        return
    address = int(first_value)
    if first_kind == "direct":
        resolved = types.reference(address)
        name = None if resolved is None else str(resolved["qualified_name"])
        if name is not None and suffix and suffix not in _SUFFIXES:
            item[key] = None
            item[f"{key}_mangled"] = f"<{name}>{suffix}"
        else:
            item[key] = None if name is None else _decorate(name, suffix)
        return
    name, symbol = types.target(address, indirect=True)
    if name is not None:
        item[key] = _decorate(name, suffix)
    elif symbol is None or suffix:
        item[key] = None if symbol is None else f"{symbol}{suffix}"
    else:
        demangling.want(item, key, symbol, strip=True)


def _decorate(name: str, suffix: str) -> str:
    if suffix == "Sa":
        return f"[{name}]"
    return name + _SUFFIXES.get(suffix, suffix)


# ---- 元数据到 JSON ----------------------------------------------------------------------------


def _descriptor_kind(descriptor: Any) -> str:
    name = type(descriptor).__name__.rsplit(".", 1)[-1]
    return {"TargetClassDescriptor": "class", "TargetStructDescriptor": "struct"}.get(name, "enum")


def _generic_count(descriptor: Any) -> int:
    getter = getattr(descriptor, "getGenericHeader", None)
    header = None if getter is None else getter()
    return 0 if header is None else int(header.getBaseHeader().getNumParams())


def _method_json(
    image: _Image,
    descriptor: Any,
    demangling: _Demangling,
    *,
    field_offset: int,
    kind: str,
    instance: bool | None,
) -> dict[str, object]:
    base = int(descriptor.getBase())
    address = image.relative(base + field_offset)
    item: dict[str, object] = {
        "kind": kind,
        "instance": instance,
        "implementation": None if address is None else hex(address),
        "function": None if address is None else image.function_name(address),
    }
    if address is not None and item["function"] is None:
        item["function"] = image.symbol_name(address)
    name = item["function"]
    if isinstance(name, str) and name.startswith(("$s", "_$s")):
        demangling.want(item, "function_demangled", name)
    return item


def _methods(image: _Image, descriptor: Any, demangling: _Demangling) -> list[dict[str, object]]:
    vtable = list(descriptor.getMethodDescriptors() or [])
    overrides = list(descriptor.getMethodOverrideDescriptors() or [])
    items = [
        _method_json(
            image,
            method,
            demangling,
            field_offset=4,
            kind=str(method.getFlags().getKind()),
            instance=bool(method.getFlags().isInstance()),
        )
        for method in vtable[:_MAX_METHODS]
    ]
    items += [
        _method_json(image, override, demangling, field_offset=8, kind="Override", instance=None)
        for override in overrides[: max(0, _MAX_METHODS - len(items))]
    ]
    return items


def _fields(
    image: _Image, types: _Types, demangling: _Demangling, field_descriptor: Any
) -> list[dict[str, object]]:
    items = []
    for record in field_descriptor.getFieldRecords() if field_descriptor is not None else []:
        item: dict[str, object] = {
            "name": str(record.getFieldName() or ""),
            "is_var": bool(int(record.getFlags()) & 2),
        }
        _type_name(
            image, types, demangling, item, "type", image.relative(int(record.getBase()) + 4)
        )
        items.append(item)
    return items


def _type_json(
    image: _Image,
    types: _Types,
    demangling: _Demangling,
    descriptor: Any,
    field_descriptors: Any,
    *,
    include_fields: bool,
    include_methods: bool,
) -> dict[str, object]:
    base = int(descriptor.getBase())
    kind = _descriptor_kind(descriptor)
    parent = types.reference(base)
    item: dict[str, object] = {
        "kind": kind,
        "name": str(descriptor.getName()),
        "qualified_name": None if parent is None else parent["qualified_name"],
        "mangled_name": None if parent is None else parent["mangled_name"],
        "descriptor": hex(base),
        "generic_param_count": _generic_count(descriptor),
    }
    if kind == "class":
        item["superclass"] = None
        if int(descriptor.getSuperclassType()):
            _type_name(image, types, demangling, item, "superclass", image.relative(base + 20))
    if include_fields:
        item["fields"] = _fields(
            image, types, demangling, descriptor.getFieldDescriptor(field_descriptors)
        )
    if include_methods and kind == "class":
        item["methods"] = _methods(image, descriptor, demangling)
    if parent is not None:
        demangling.want(item, "qualified_name_demangled", str(parent["mangled_name"]))
    return item


def _protocol_json(
    image: _Image, types: _Types, protocol: Any, *, include_methods: bool
) -> dict[str, object]:
    base = int(protocol.getBase())
    path = types.path(base)
    item: dict[str, object] = {
        "name": str(protocol.getName()),
        "qualified_name": None if path is None else ".".join(name for name, _ in path),
        "descriptor": hex(base),
        "requirement_count": int(protocol.getNumRequirements()),
    }
    if include_methods:
        item["requirements"] = [
            {
                "kind": str(requirement.getFlags().getKind()),
                "instance": bool(requirement.getFlags().isInstance()),
                "has_default_implementation": bool(int(requirement.getImpl())),
            }
            for requirement in list(protocol.getRequirements())[:_MAX_METHODS]
        ]
    return item


def _name_or_symbol(
    demangling: _Demangling, item: dict[str, object], key: str, name: str | None, symbol: str | None
) -> None:
    if name is not None:
        item[key] = name
    elif symbol is not None:
        demangling.want(item, key, symbol, strip=True)
    else:
        item[key] = None


def _conformance_json(
    image: _Image,
    types: _Types,
    demangling: _Demangling,
    conformance: Any,
) -> dict[str, object]:
    base = int(conformance.getBase())
    raw_protocol = int(conformance.getProtocol())
    item: dict[str, object] = {"conformance": hex(base), "witness_table": None}
    name, symbol = types.target((base + raw_protocol) & ~1, indirect=bool(raw_protocol & 1))
    _name_or_symbol(demangling, item, "protocol", name, symbol)
    kind = str(conformance.getConformanceFlags().getKind())
    type_address = image.relative(base + 4)
    if "ObjC" in kind:
        item["type"] = image.cstring(type_address)
    else:
        name, symbol = types.target(type_address, indirect="Indirect" in kind)
        _name_or_symbol(demangling, item, "type", name, symbol)
    item["type_kind"] = kind
    if int(conformance.getWitnessTablePattern()):
        item["witness_table"] = hex(base + 8 + int(conformance.getWitnessTablePattern()))
    return item


def _build_types(image: _Image, metadata: Any) -> _Types:
    by_address = {
        int(descriptor.getBase()): (str(descriptor.getName()), _descriptor_kind(descriptor))
        for descriptor in metadata.getTargetTypeContextDescriptors().values()
    }
    for protocol in metadata.getTargetProtocolDescriptors():
        by_address[int(protocol.getBase())] = (str(protocol.getName()), "protocol")
    return _Types(image, by_address)


def _sorted_by_address(items: Any) -> Iterator[Any]:
    return iter(sorted(items, key=lambda entry: int(entry.getBase())))


def _extract_type_record(
    image: _Image, types: _Types, descriptor: Any, field_descriptors: Any
) -> dict[str, Any]:
    base = int(descriptor.getBase())
    kind = _descriptor_kind(descriptor)
    parent = types.reference(base)
    base_item: dict[str, object] = {
        "kind": kind,
        "name": str(descriptor.getName()),
        "qualified_name": None if parent is None else parent["qualified_name"],
        "mangled_name": None if parent is None else parent["mangled_name"],
        "descriptor": hex(base),
        "generic_param_count": _generic_count(descriptor),
    }
    superclass_demangle: tuple[str, bool] | None = None
    if kind == "class":
        base_item["superclass"] = None
        if int(descriptor.getSuperclassType()):
            pending = _Demangling()
            _type_name(image, types, pending, base_item, "superclass", image.relative(base + 20))
            if pending.pending:
                _, _, mangled, strip = pending.pending[0]
                superclass_demangle = (mangled, strip)
    fields: list[tuple[dict[str, object], tuple[str, bool] | None]] = []
    field_descriptor = descriptor.getFieldDescriptor(field_descriptors)
    for record in field_descriptor.getFieldRecords() if field_descriptor is not None else []:
        field_item: dict[str, object] = {
            "name": str(record.getFieldName() or ""),
            "is_var": bool(int(record.getFlags()) & 2),
        }
        pending = _Demangling()
        _type_name(
            image, types, pending, field_item, "type", image.relative(int(record.getBase()) + 4)
        )
        field_demangle = (pending.pending[0][2], pending.pending[0][3]) if pending.pending else None
        fields.append((field_item, field_demangle))
    methods: list[tuple[dict[str, object], str | None]] = []
    if kind == "class":
        vtable = list(descriptor.getMethodDescriptors() or [])
        overrides = list(descriptor.getMethodOverrideDescriptors() or [])
        for method in vtable[:_MAX_METHODS]:
            pending = _Demangling()
            method_item = _method_json(
                image,
                method,
                pending,
                field_offset=4,
                kind=str(method.getFlags().getKind()),
                instance=bool(method.getFlags().isInstance()),
            )
            method_demangle = pending.pending[0][2] if pending.pending else None
            methods.append((method_item, method_demangle))
        for override in overrides[: max(0, _MAX_METHODS - len(methods))]:
            pending = _Demangling()
            method_item = _method_json(
                image, override, pending, field_offset=8, kind="Override", instance=None
            )
            method_demangle = pending.pending[0][2] if pending.pending else None
            methods.append((method_item, method_demangle))
    return {
        "base_item": base_item,
        "superclass_demangle": superclass_demangle,
        "qualified_demangle": None if parent is None else str(parent["mangled_name"]),
        "fields": tuple(fields),
        "methods": tuple(methods),
    }


def _render_type_record(
    record: dict[str, Any],
    demangling: _Demangling,
    *,
    include_fields: bool,
    include_methods: bool,
) -> dict[str, object]:
    item: dict[str, object] = dict(record["base_item"])
    superclass_demangle = record["superclass_demangle"]
    if superclass_demangle is not None:
        mangled, strip = superclass_demangle
        demangling.want(item, "superclass", mangled, strip=strip)
    if include_fields:
        fields_out: list[dict[str, object]] = []
        for field_dict, field_demangle in record["fields"]:
            field_item = dict(field_dict)
            if field_demangle is not None:
                mangled, strip = field_demangle
                demangling.want(field_item, "type", mangled, strip=strip)
            fields_out.append(field_item)
        item["fields"] = fields_out
    if include_methods and item["kind"] == "class":
        methods_out: list[dict[str, object]] = []
        for method_dict, method_demangle in record["methods"]:
            method_item = dict(method_dict)
            if method_demangle is not None:
                demangling.want(method_item, "function_demangled", method_demangle)
            methods_out.append(method_item)
        item["methods"] = methods_out
    qualified_demangle = record["qualified_demangle"]
    if qualified_demangle is not None:
        demangling.want(item, "qualified_name_demangled", qualified_demangle)
    return item


def _extract_protocol_record(image: _Image, types: _Types, protocol: Any) -> dict[str, Any]:
    base = int(protocol.getBase())
    path = types.path(base)
    return {
        "item": {
            "name": str(protocol.getName()),
            "qualified_name": None if path is None else ".".join(name for name, _ in path),
            "descriptor": hex(base),
            "requirement_count": int(protocol.getNumRequirements()),
        },
        "requirements": tuple(
            {
                "kind": str(requirement.getFlags().getKind()),
                "instance": bool(requirement.getFlags().isInstance()),
                "has_default_implementation": bool(int(requirement.getImpl())),
            }
            for requirement in list(protocol.getRequirements())[:_MAX_METHODS]
        ),
    }


def _render_protocol_record(record: dict[str, Any], *, include_methods: bool) -> dict[str, object]:
    item: dict[str, object] = dict(record["item"])
    if include_methods:
        item["requirements"] = [dict(req) for req in record["requirements"]]
    return item


def _extract_conformance_record(image: _Image, types: _Types, conformance: Any) -> dict[str, Any]:
    pending = _Demangling()
    item = _conformance_json(image, types, pending, conformance)
    demangles = tuple((key, mangled, strip) for _, key, mangled, strip in pending.pending)
    return {"item": item, "demangles": demangles}


def _collect_swift_name_offsets(
    image: _Image,
    descriptors: list[Any],
    field_descriptors: Any,
    conformances: list[Any],
) -> set[int]:
    """收集 Swift 元数据解析期间需要查询符号/函数名的全部地址，供单次 JNI 预取。"""
    offsets: set[int] = set()
    for descriptor in descriptors:
        base = int(descriptor.getBase())
        kind = _descriptor_kind(descriptor)
        if kind == "class":
            if int(descriptor.getSuperclassType()):
                segments = _mangled_segments(image, image.relative(base + 20))
                if segments and segments[0][0] == "indirect":
                    offsets.add(int(segments[0][1]))
            vtable = list(descriptor.getMethodDescriptors() or [])
            overrides = list(descriptor.getMethodOverrideDescriptors() or [])
            for method in vtable[:_MAX_METHODS]:
                addr = image.relative(int(method.getBase()) + 4)
                if addr is not None:
                    offsets.add(addr)
            for override in overrides[: max(0, _MAX_METHODS - len(vtable[:_MAX_METHODS]))]:
                addr = image.relative(int(override.getBase()) + 8)
                if addr is not None:
                    offsets.add(addr)
        field_descriptor = descriptor.getFieldDescriptor(field_descriptors)
        for record in field_descriptor.getFieldRecords() if field_descriptor is not None else []:
            segments = _mangled_segments(image, image.relative(int(record.getBase()) + 4))
            if segments and segments[0][0] == "indirect":
                offsets.add(int(segments[0][1]))
    for conformance in conformances:
        base = int(conformance.getBase())
        raw_protocol = int(conformance.getProtocol())
        if raw_protocol & 1:
            offsets.add((base + raw_protocol) & ~1)
        conf_kind = str(conformance.getConformanceFlags().getKind())
        if "ObjC" not in conf_kind and "Indirect" in conf_kind:
            type_addr = image.relative(base + 4)
            if type_addr is not None:
                offsets.add(type_addr)
    return offsets


def register_swift_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def swift_types(
        program_id: str,
        kind: Literal["types", "protocols", "conformances"] = "types",
        contains: str | None = None,
        include_fields: bool = True,
        include_methods: bool = True,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, object]]:
        if kind not in {"types", "protocols", "conformances"}:
            raise ToolInputError("kind 必须是 types、protocols 或 conformances")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        _require_macho(program, "swift_types")

        def _build_swift_index() -> dict[str, Any]:
            metadata = _load_swift_metadata(workspace, program)
            descriptors = list(metadata.getTargetTypeContextDescriptors().values())
            protocols = list(metadata.getTargetProtocolDescriptors())
            conformances = list(metadata.getTargetProtocolConformanceDescriptors())
            has_swift = any(
                str(language.getIdAsString()) == "Swift"
                for language in program.getSourceLanguageIDs()
            )
            if not (descriptors or protocols or conformances or has_swift):
                raise ToolInputError("程序没有 Swift 类型元数据（缺少 __swift5_types 等节）")
            mirror = _try_get_memory_mirror(workspace, program_id, api, program)
            image = _Image(api, mirror=mirror)
            types = _build_types(image, metadata)
            field_descriptors = metadata.getFieldDescriptors()
            if _load_fast_listing_helper() is not None:
                image.prefetch_names(
                    _collect_swift_name_offsets(image, descriptors, field_descriptors, conformances)
                )
            return {
                "sorted_types": tuple(
                    (
                        str(descriptor.getName() or "").lower(),
                        _extract_type_record(image, types, descriptor, field_descriptors),
                    )
                    for descriptor in _sorted_by_address(descriptors)
                ),
                "sorted_protocols": tuple(
                    (
                        str(protocol.getName() or "").lower(),
                        _extract_protocol_record(image, types, protocol),
                    )
                    for protocol in _sorted_by_address(protocols)
                ),
                "raw_conformances": tuple(
                    _extract_conformance_record(image, types, conformance)
                    for conformance in _sorted_by_address(conformances)
                ),
            }

        cached_artifact = getattr(workspace, "cached_artifact", None)
        swift_index = (
            cached_artifact(program_id, "swift_types_index", _build_swift_index)
            if callable(cached_artifact)
            else _build_swift_index()
        )
        demangling = _Demangling()
        wanted = None if contains is None else contains.lower()

        def matches(*names: object) -> bool:
            return wanted is None or any(wanted in str(name or "").lower() for name in names)

        if kind == "types":
            selected = (
                record
                for lower_name, record in swift_index["sorted_types"]
                if wanted is None or wanted in lower_name
            )
            result = [
                _render_type_record(
                    record,
                    demangling,
                    include_fields=include_fields,
                    include_methods=include_methods,
                )
                for record in _page(selected, offset=offset, limit=limit)
            ]
        elif kind == "protocols":
            selected = (
                record
                for lower_name, record in swift_index["sorted_protocols"]
                if wanted is None or wanted in lower_name
            )
            result = [
                _render_protocol_record(record, include_methods=include_methods)
                for record in _page(selected, offset=offset, limit=limit)
            ]
        else:

            def _build_conformances() -> tuple[dict[str, object], ...]:
                conf_demangling = _Demangling()
                items: list[dict[str, object]] = []
                for record in swift_index["raw_conformances"]:
                    item: dict[str, object] = dict(record["item"])
                    for key, mangled, strip in record["demangles"]:
                        conf_demangling.want(item, key, mangled, strip=strip)
                    items.append(item)
                conf_demangling.resolve()
                return tuple(items)

            resolved_conformances = (
                cached_artifact(program_id, "swift_conformances_index", _build_conformances)
                if callable(cached_artifact)
                else _build_conformances()
            )
            selected_items = (
                dict(entry)
                for entry in resolved_conformances
                if matches(entry.get("type"), entry.get("protocol"))
            )
            result = _page(selected_items, offset=offset, limit=limit)
        demangling.resolve()
        return result

    def swift_demangle(names: list[str]) -> list[dict[str, object]]:
        if not 1 <= len(names) <= _MAX_DEMANGLE_NAMES:
            raise ToolInputError(f"names 必须包含 1 到 {_MAX_DEMANGLE_NAMES} 个名称")
        if not all(isinstance(name, str) for name in names):
            raise ToolInputError("names 只能包含字符串")
        try:
            return swift_demangler.demangle_many(names)
        except swift_demangler.SwiftDemanglerError as error:
            raise ToolInputError(str(error)) from error

    definitions = (
        ToolDefinition(
            "swift_types",
            """分页列出 Mach-O 程序中的 Swift 类型、协议与协议遵循，读取 Ghidra 解析好的 Swift 类型元数据。

输入输出与副作用：输入程序会话标识与 kind（types、protocols 或 conformances，默认 types），可按名称片段 contains 过滤（忽略大小写），用 offset 与 limit（1 到 1000）分页，并用 include_fields 与 include_methods 控制字段与方法输出；types 返回 class/struct/enum 的名称、所属模块、限定名与重整名（容器内置 demangler 时附带还原后的限定名）、描述符地址、泛型参数个数、字段（名称、是否 var、类型名，类型无法还原时为 null）、类的父类以及 vtable 方法与重写（种类、是否实例方法、实现地址、实现函数名）；protocols 返回协议名与要求（种类、是否有默认实现）；conformances 返回遵循的类型、协议与 witness table 地址；只读，只解析元数据而不标注程序；Ghidra 以类型名为键，不同模块的同名类型只保留一个；程序不是 Mach-O 或没有 Swift 元数据时报错。

何时使用：逆向 Swift iOS 应用时先用它还原业务类型、字段布局与方法入口，再用 function_get、decompile_function 查看实现地址；函数名仍是重整名时先用 swift_demangle；Objective-C 类改用 objc_classes。
""",
            swift_types,
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            "swift_demangle",
            """用服务内置的原生 swift-demangle 还原一批 Swift 重整名。

输入输出与副作用：输入 1 到 500 个重整名（如 $s4main3FooC3baryyF 或 _$s…）；返回与输入同序的列表，每项含 mangled、demangled（无法识别时为 null）与 error；只运行外部 demangler 子进程，不访问程序也不修改任何状态；demangler 缺失时报错并指明环境变量 GHIDRA_SWIFT_DEMANGLER。

何时使用：在字符串、数据或符号里发现未还原的 Swift 重整名时调用；已打开程序的函数名与类型请直接用 functions_list 或 swift_types。
""",
            swift_demangle,
            annotations=_READ_ONLY,
            execution_lane="control",
        ),
    )
    for definition in definitions:
        registry.register(definition)
