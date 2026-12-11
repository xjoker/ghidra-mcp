"""iOS 15+ Mach-O chained-fixup 指针与 Objective-C 相对方法列表纯 Python 只读解码器。

不依赖 JVM，也不修改 Ghidra 程序数据库；支持从 ``MemoryMirror`` 或 Ghidra ``Memory``
安全读取字节，用于：
1. 解码 ``LC_DYLD_CHAINED_FIXUPS`` 各类 64 位指针（``DYLD_CHAINED_PTR_64``、
   ``DYLD_CHAINED_PTR_64_OFFSET``、``DYLD_CHAINED_PTR_ARM64E*`` 以及 PAC 签名指针），
   并校验解码后的虚拟地址落在已映射的段范围内。
2. 解析经典 64 位 ``method_list_t``（``entsize == 24``）与相对方法列表
   （``entsizeAndFlags & 0x80000000``、``entsize == 12``，同时支持间接 ``SEL*`` 与
   ``0x40000000`` 直接选择子字符串标志）。
3. 当 ``baseMethods`` 非零但指向未修复垃圾/非法结构时，返回明确诊断状态
   ``invalid_or_unfixed``，避免输出伪造的方法实现地址。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import struct
from typing import Any, Literal

# Apple <mach-o/fixup-chains.h>
DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_USERLAND = 7
DYLD_CHAINED_PTR_ARM64E_FIRMWARE = 8
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12

_ARM64E_FORMATS = frozenset(
    {
        DYLD_CHAINED_PTR_ARM64E,
        DYLD_CHAINED_PTR_ARM64E_USERLAND,
        DYLD_CHAINED_PTR_ARM64E_FIRMWARE,
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    }
)
_ARM64E_OFFSET_FORMATS = frozenset(
    {
        DYLD_CHAINED_PTR_ARM64E_USERLAND,
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    }
)

# Objective-C 2 method_list_t 常量 (objc-runtime-new.h)
METHOD_LIST_IS_SMALL_FLAG = 0x80000000
METHOD_LIST_DIRECT_SELECTOR_FLAG = 0x40000000
METHOD_LIST_ENTSIZE_MASK = 0x0000FFFC
METHOD_LIST_CLASSIC_ENTSIZE = 24
METHOD_LIST_RELATIVE_ENTSIZE = 12
MAX_METHOD_LIST_COUNT = 65536

# 64 位 class_ro_t 结构体里 baseMethods 字段的偏移：
# flags(4) + instanceStart(4) + instanceSize(4) + reserved(4) + ivarLayout(8) + name(8) = 0x20
CLASS_RO_BASE_METHODS_OFFSET_64 = 0x20

_LOW32_MASK = 0xFFFFFFFF
_LOW36_MASK = 0xFFFFFFFFF
_LOW43_MASK = 0x7FFFFFFFFFF
_LOW48_MASK = 0xFFFFFFFFFFFF
_U64_MASK = 0xFFFFFFFFFFFFFFFF
_MAX_CSTRING_BYTES = 1024

MethodListStatus = Literal["ok", "empty", "chained_fallback", "invalid_or_unfixed"]


@dataclass(frozen=True)
class MethodListParseResult:
    """方法列表解码与校验结果。"""

    methods: tuple[tuple[str, str, str], ...]
    status: MethodListStatus
    decoded_address: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class ChainedFixupContext:
    """只读内存访问与段范围上下文。"""

    read_bytes: Callable[[int, int], bytes | None]
    mapped_ranges: tuple[tuple[int, int], ...] = ()
    image_base: int = 0
    pointer_format: int | None = None
    big_endian: bool = False

    def contains(self, va: int, size: int = 1) -> bool:
        if va <= 0 or size < 0:
            return False
        if not self.mapped_ranges:
            return True
        end = va + size
        return any(start <= va and end <= seg_end for start, seg_end in self.mapped_ranges)

    def read_u32(self, va: int) -> int | None:
        raw = self.read_bytes(va, 4)
        if raw is None or len(raw) < 4:
            return None
        return int(struct.unpack(">I" if self.big_endian else "<I", raw[:4])[0])

    def read_i32(self, va: int) -> int | None:
        raw = self.read_bytes(va, 4)
        if raw is None or len(raw) < 4:
            return None
        return int(struct.unpack(">i" if self.big_endian else "<i", raw[:4])[0])

    def read_u64(self, va: int) -> int | None:
        raw = self.read_bytes(va, 8)
        if raw is None or len(raw) < 8:
            return None
        return int(struct.unpack(">Q" if self.big_endian else "<Q", raw[:8])[0])

    def read_cstring(self, va: int, *, max_len: int = _MAX_CSTRING_BYTES) -> str | None:
        if not self.contains(va, 1):
            return None
        buf = bytearray()
        cursor = va
        remaining = max_len
        while remaining > 0:
            step = min(64, remaining)
            # 防止越过当前段末尾导致底层读取整块失败
            if self.mapped_ranges:
                seg_limit = _segment_remaining(self.mapped_ranges, cursor)
                if seg_limit <= 0:
                    return None
                step = min(step, seg_limit)
            chunk = self.read_bytes(cursor, step)
            if not chunk:
                return None
            nul = chunk.find(0)
            if nul != -1:
                buf.extend(chunk[:nul])
                try:
                    return buf.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            buf.extend(chunk)
            cursor += len(chunk)
            remaining -= len(chunk)
        return None


def _segment_remaining(mapped_ranges: Sequence[tuple[int, int]], va: int) -> int:
    for start, end in mapped_ranges:
        if start <= va < end:
            return end - va
    return 0


def _va_in_ranges(va: int, mapped_ranges: Sequence[tuple[int, int]]) -> bool:
    if va <= 0:
        return False
    if not mapped_ranges:
        return True
    return any(start <= va < end for start, end in mapped_ranges)


def _is_plausible_selector(text: str | None) -> bool:
    if not text:
        return False
    return all(0x20 <= ord(ch) < 0x7F for ch in text)


def _is_plausible_types(text: str | None) -> bool:
    if text is None:
        return False
    return all(0x20 <= ord(ch) < 0x7F for ch in text)


def parse_chained_fixups_pointer_format(data: bytes) -> int | None:
    """从 ``LC_DYLD_CHAINED_FIXUPS`` 数据块提取首个有效段的 ``pointer_format``。"""

    if len(data) < 28:
        return None
    fixups_version, starts_offset = struct.unpack_from("<II", data, 0)
    if fixups_version != 0 or starts_offset + 4 > len(data):
        return None
    (seg_count,) = struct.unpack_from("<I", data, starts_offset)
    if seg_count == 0 or seg_count > 64:
        return None
    offsets_end = starts_offset + 4 + seg_count * 4
    if offsets_end > len(data):
        return None
    for index in range(seg_count):
        (seg_info_off,) = struct.unpack_from("<I", data, starts_offset + 4 + index * 4)
        if seg_info_off == 0:
            continue
        seg_pos = starts_offset + seg_info_off
        if seg_pos + 8 > len(data):
            continue
        _size, _page_size, pointer_format = struct.unpack_from("<IHH", data, seg_pos)
        if pointer_format != 0:
            return int(pointer_format)
    return None


def decode_chained_pointer_candidates(
    raw_value: int,
    *,
    image_base: int = 0,
    mapped_ranges: Sequence[tuple[int, int]] = (),
    pointer_format: int | None = None,
) -> list[int]:
    """将 64 位原始槽位值解码为按优先级排列的合法映射虚拟地址候选列表。"""

    raw = raw_value & _U64_MASK
    if raw == 0:
        return []

    candidates: list[int] = []

    def _add(va: int) -> None:
        if va > 0 and va not in candidates and _va_in_ranges(va, mapped_ranges):
            candidates.append(va)

    # 1. 若已知 LC_DYLD_CHAINED_FIXUPS 的精确 pointer_format，优先按规范解码。
    if pointer_format == DYLD_CHAINED_PTR_64:
        # 已经被 Ghidra 修复过的明文地址（无高位标签）也直接允许
        if (raw >> 48) == 0 and _va_in_ranges(raw, mapped_ranges):
            _add(raw)
        if (raw >> 63) & 1:
            return candidates  # bind 条目，非本地 VA
        target = raw & _LOW36_MASK
        high8 = (raw >> 36) & 0xFF
        _add(target | (high8 << 56))
        return candidates

    if pointer_format == DYLD_CHAINED_PTR_64_OFFSET:
        if (raw >> 48) == 0 and _va_in_ranges(raw, mapped_ranges):
            _add(raw)
        if (raw >> 63) & 1:
            return candidates  # bind 条目，非本地 VA
        target = raw & _LOW36_MASK
        high8 = (raw >> 36) & 0xFF
        if image_base:
            _add((image_base + target) | (high8 << 56))
        return candidates

    if pointer_format in _ARM64E_FORMATS:
        if (raw >> 48) == 0 and _va_in_ranges(raw, mapped_ranges):
            _add(raw)
        auth = (raw >> 63) & 1
        bind = (raw >> 62) & 1
        if bind:
            return candidates  # bind 条目
        if auth:
            target32 = raw & _LOW32_MASK
            if image_base:
                _add(image_base + target32)
        else:
            target43 = raw & _LOW43_MASK
            high8 = (raw >> 43) & 0xFF
            if pointer_format in _ARM64E_OFFSET_FORMATS:
                if image_base:
                    _add((image_base + target43) | (high8 << 56))
                _add(target43 | (high8 << 56))
            else:
                _add(target43 | (high8 << 56))
                if image_base:
                    _add((image_base + target43) | (high8 << 56))
        return candidates

    # 2. 未提供 pointer_format 时的启发式解码（同时兼容普通指针、PAC 与 chained fixup）
    if (raw >> 48) == 0:
        _add(raw)

    bit63 = (raw >> 63) & 1
    bit62 = (raw >> 62) & 1
    low36 = raw & _LOW36_MASK
    low43 = raw & _LOW43_MASK
    low48 = raw & _LOW48_MASK

    if bit63 == 0:
        # DYLD_CHAINED_PTR_64 / DYLD_CHAINED_PTR_64_OFFSET / unauth ARM64E rebase
        _add(low36)
        if image_base:
            _add(image_base + low36)
        _add(low43)
        if image_base:
            _add(image_base + low43)
        _add(low48)
    elif bit62 == 0:
        # ARM64E auth rebase (auth=1, bind=0, low32 offset) 或 PAC 签名指针
        if image_base:
            _add(image_base + (raw & _LOW32_MASK))
        _add(low48)
        _add(low36)

    return candidates


def decode_chained_pointer(
    raw_value: int,
    *,
    image_base: int = 0,
    mapped_ranges: Sequence[tuple[int, int]] = (),
    pointer_format: int | None = None,
) -> int | None:
    """将 64 位指针解码为单个合法映射虚拟地址；无法解码或属于 bind 时返回 None。"""

    candidates = decode_chained_pointer_candidates(
        raw_value,
        image_base=image_base,
        mapped_ranges=mapped_ranges,
        pointer_format=pointer_format,
    )
    return candidates[0] if candidates else None


def read_class_ro_base_methods_pointer(ctx: ChainedFixupContext, class_ro_va: int) -> int | None:
    """从 ``class_ro_t`` 虚拟地址的 ``+0x20`` 偏移读取原始 64 位 ``baseMethods`` 槽位值。"""

    slot_va = class_ro_va + CLASS_RO_BASE_METHODS_OFFSET_64
    if not ctx.contains(slot_va, 8):
        return None
    return ctx.read_u64(slot_va)


def _parse_method_list_at_va(ctx: ChainedFixupContext, list_va: int) -> MethodListParseResult | None:
    if not ctx.contains(list_va, 8):
        return None
    entsize_and_flags = ctx.read_u32(list_va)
    count = ctx.read_u32(list_va + 4)
    if entsize_and_flags is None or count is None:
        return None

    is_small = bool(entsize_and_flags & METHOD_LIST_IS_SMALL_FLAG)
    is_direct_sel = bool(entsize_and_flags & METHOD_LIST_DIRECT_SELECTOR_FLAG)
    entsize = entsize_and_flags & METHOD_LIST_ENTSIZE_MASK
    expected_entsize = METHOD_LIST_RELATIVE_ENTSIZE if is_small else METHOD_LIST_CLASSIC_ENTSIZE

    if entsize != expected_entsize:
        return None
    if count > MAX_METHOD_LIST_COUNT:
        return None

    total_bytes = 8 + count * entsize
    if not ctx.contains(list_va, total_bytes):
        return None
    if count == 0:
        return MethodListParseResult((), "empty", decoded_address=list_va)

    body = ctx.read_bytes(list_va + 8, count * entsize)
    if body is None or len(body) < count * entsize:
        return None

    methods: list[tuple[str, str, str]] = []
    if is_small:
        entry_fmt = ">iii" if ctx.big_endian else "<iii"
        for idx in range(count):
            entry_va = list_va + 8 + idx * METHOD_LIST_RELATIVE_ENTSIZE
            name_off, types_off, imp_off = struct.unpack_from(
                entry_fmt, body, idx * METHOD_LIST_RELATIVE_ENTSIZE
            )
            name_target = (entry_va + name_off) & _U64_MASK
            if is_direct_sel:
                selector = ctx.read_cstring(name_target)
            else:
                raw_sel_ptr = ctx.read_u64(name_target)
                if raw_sel_ptr is None or raw_sel_ptr == 0:
                    return None
                sel_va = decode_chained_pointer(
                    raw_sel_ptr,
                    image_base=ctx.image_base,
                    mapped_ranges=ctx.mapped_ranges,
                    pointer_format=ctx.pointer_format,
                )
                if sel_va is None:
                    return None
                selector = ctx.read_cstring(sel_va)

            if not _is_plausible_selector(selector):
                return None

            if types_off == 0:
                types_str = ""
            else:
                types_target = (entry_va + 4 + types_off) & _U64_MASK
                types_str = ctx.read_cstring(types_target)
                if not _is_plausible_types(types_str):
                    return None

            if imp_off == 0:
                imp_va = 0
            else:
                imp_va = (entry_va + 8 + imp_off) & _U64_MASK
                if not ctx.contains(imp_va, 1):
                    return None

            methods.append((selector, hex(imp_va), types_str or ""))
    else:
        entry_fmt = ">QQQ" if ctx.big_endian else "<QQQ"
        for idx in range(count):
            raw_name, raw_types, raw_imp = struct.unpack_from(
                entry_fmt, body, idx * METHOD_LIST_CLASSIC_ENTSIZE
            )
            if raw_name == 0:
                return None
            name_va = decode_chained_pointer(
                raw_name,
                image_base=ctx.image_base,
                mapped_ranges=ctx.mapped_ranges,
                pointer_format=ctx.pointer_format,
            )
            if name_va is None:
                return None
            selector = ctx.read_cstring(name_va)
            if not _is_plausible_selector(selector):
                return None

            if raw_types == 0:
                types_str = ""
            else:
                types_va = decode_chained_pointer(
                    raw_types,
                    image_base=ctx.image_base,
                    mapped_ranges=ctx.mapped_ranges,
                    pointer_format=ctx.pointer_format,
                )
                if types_va is None:
                    return None
                types_str = ctx.read_cstring(types_va)
                if not _is_plausible_types(types_str):
                    return None

            if raw_imp == 0:
                imp_va = 0
            else:
                decoded_imp = decode_chained_pointer(
                    raw_imp,
                    image_base=ctx.image_base,
                    mapped_ranges=ctx.mapped_ranges,
                    pointer_format=ctx.pointer_format,
                )
                if decoded_imp is None:
                    return None
                imp_va = decoded_imp

            methods.append((selector, hex(imp_va), types_str or ""))

    return MethodListParseResult(tuple(methods), "chained_fallback", decoded_address=list_va)


def parse_method_list(ctx: ChainedFixupContext, raw_ptr: int) -> MethodListParseResult:
    """按原始 ``baseMethods`` 指针解码并解析 Objective-C 方法列表。"""

    if raw_ptr == 0:
        return MethodListParseResult((), "empty", decoded_address=0)

    candidates = decode_chained_pointer_candidates(
        raw_ptr,
        image_base=ctx.image_base,
        mapped_ranges=ctx.mapped_ranges,
        pointer_format=ctx.pointer_format,
    )
    if not candidates:
        return MethodListParseResult(
            (), "invalid_or_unfixed", decoded_address=None, reason="pointer_out_of_mapped_segments"
        )

    for va in candidates:
        parsed = _parse_method_list_at_va(ctx, va)
        if parsed is not None:
            return parsed

    return MethodListParseResult(
        (),
        "invalid_or_unfixed",
        decoded_address=candidates[0],
        reason="invalid_method_list_header_or_entries",
    )


def _call_safe(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _is_overlay_mirror_block(blk: Any) -> bool:
    start_text = str(getattr(blk, "start_text", "") or "")
    space_name = str(getattr(blk, "space_name", "") or "")
    return "::" in start_text or "overlay" in space_name.lower()


def _extract_image_base(program: Any, mapped_ranges: Sequence[tuple[int, int]]) -> int:
    img_base = _call_safe(program, "getImageBase")
    if img_base is not None:
        offset = _call_safe(img_base, "getOffset")
        if offset is not None:
            val = int(offset) & _U64_MASK
            if val > 0:
                return val
    if mapped_ranges:
        return min(start for start, _end in mapped_ranges)
    return 0


def _mirror_block_start_int(blk: Any) -> int | None:
    start_int = getattr(blk, "start_int", None)
    if start_int is not None:
        return int(start_int) & _U64_MASK
    start_text = str(getattr(blk, "start_text", "") or "").strip()
    if not start_text:
        return None
    if "::" in start_text:
        start_text = start_text.rpartition("::")[2]
    elif ":" in start_text:
        start_text = start_text.rpartition(":")[2]
    try:
        return int(start_text, 16) & _U64_MASK
    except ValueError:
        return None


def build_context_from_program(
    program: Any,
    *,
    api: Any = None,
    mirror: Any = None,
    image_base: int | None = None,
    pointer_format: int | None = None,
) -> ChainedFixupContext | None:
    """从 ``MemoryMirror`` 或 Ghidra ``program.getMemory()`` 构建只读解码上下文。"""

    # 1. 优先使用已存在的 MemoryMirror（纯 Python mmap，零 JVM 往返）
    if mirror is not None and callable(getattr(mirror, "read_bytes", None)):
        blocks = getattr(mirror, "blocks", ()) or ()
        parsed_ranges: list[tuple[int, int]] = []
        for blk in blocks:
            size = int(getattr(blk, "size", 0) or 0)
            if size <= 0 or _is_overlay_mirror_block(blk):
                continue
            start_val = _mirror_block_start_int(blk)
            if start_val is not None:
                parsed_ranges.append((start_val, start_val + size))
        ranges = tuple(parsed_ranges)
        if ranges:
            base = image_base if image_base is not None else _extract_image_base(program, ranges)

            def _read_from_mirror(va: int, length: int) -> bytes | None:
                res = mirror.read_bytes(f"{va:x}", length)
                return None if res is None else res[1]

            return ChainedFixupContext(
                read_bytes=_read_from_mirror,
                mapped_ranges=ranges,
                image_base=base,
                pointer_format=pointer_format,
                big_endian=False,
            )

    # 2. 回退到 Ghidra program.getMemory() 只读接口
    memory = _call_safe(program, "getMemory")
    if memory is None:
        return None

    raw_blocks = _call_safe(memory, "getBlocks")
    ranges_list: list[tuple[int, int]] = []
    if raw_blocks is not None:
        for blk in raw_blocks:
            if _call_safe(blk, "isInitialized", default=True) is False:
                continue
            if _call_safe(blk, "isOverlay", default=False) is True:
                continue
            size = int(_call_safe(blk, "getSize", default=0) or 0)
            if size <= 0:
                continue
            start_obj = _call_safe(blk, "getStart")
            start_off = _call_safe(start_obj, "getOffset") if start_obj is not None else None
            if start_off is None:
                continue
            start_int = int(start_off) & _U64_MASK
            ranges_list.append((start_int, start_int + size))

    ranges_tuple = tuple(ranges_list)
    if not ranges_tuple:
        return None

    big_endian = bool(_call_safe(memory, "isBigEndian", default=False))
    base = image_base if image_base is not None else _extract_image_base(program, ranges_tuple)
    addr_space = _call_safe(_call_safe(program, "getAddressFactory"), "getDefaultAddressSpace")

    def _make_addr(va: int) -> Any | None:
        if addr_space is not None:
            addr = _call_safe(addr_space, "getAddress", va)
            if addr is not None:
                return addr
        if api is not None and callable(getattr(api, "toAddr", None)):
            try:
                return api.toAddr(va)
            except Exception:
                return None
        return None

    def _read_from_memory(va: int, length: int) -> bytes | None:
        if length <= 0:
            return b""
        addr = _make_addr(va)
        if addr is None:
            return None
        if api is not None and callable(getattr(api, "getBytes", None)):
            try:
                raw = api.getBytes(addr, length)
                if raw is not None:
                    try:
                        return memoryview(raw).tobytes()
                    except TypeError:
                        return bytes(int(b) & 0xFF for b in raw)
            except Exception:
                pass
        if callable(getattr(memory, "getBytes", None)):
            buf = bytearray(length)
            try:
                read_count = memory.getBytes(addr, buf)
                if read_count is None or int(read_count) == length:
                    return bytes(buf)
                if int(read_count) > 0:
                    return bytes(buf[: int(read_count)])
            except Exception:
                pass
        return None

    return ChainedFixupContext(
        read_bytes=_read_from_memory,
        mapped_ranges=ranges_tuple,
        image_base=base,
        pointer_format=pointer_format,
        big_endian=big_endian,
    )
