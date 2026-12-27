"""iOS 15+ Mach-O chained-fixup 指针与 Objective-C 相对方法列表纯 Python 只读解码器。"""
from __future__ import annotations
from bisect import bisect_right
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field, make_dataclass
import struct
import sys
from time import monotonic
from typing import Any, Literal

DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET = 1, 2, 6
DYLD_CHAINED_PTR_ARM64E_OFFSET, DYLD_CHAINED_PTR_ARM64E_KERNEL = 7, 7
DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_ARM64E_USERLAND = 8, 9
DYLD_CHAINED_PTR_ARM64E_FIRMWARE, DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 10, 12
_ARM64E_FORMATS = frozenset({DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_FIRMWARE, DYLD_CHAINED_PTR_ARM64E_USERLAND24})
_ARM64E_OFFSET_FORMATS = frozenset({DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_USERLAND24})

_MH_MAGIC_64, _MH_CIGAM_64, _LC_SEGMENT_64, _LC_DYLD_CHAINED_FIXUPS, _VM_PROT_EXECUTE = 0xFEEDFACF, 0xCFFAEDFE, 0x19, 0x80000034, 0x4
_MAX_LOAD_COMMAND_BYTES, MAX_CHAINED_FIXUPS_BYTES = 1024 * 1024, 32 * 1024 * 1024
_MAX_CHAINED_FIXUPS_BYTES = MAX_CHAINED_FIXUPS_BYTES
METHOD_LIST_IS_SMALL_FLAG, METHOD_LIST_DIRECT_SELECTOR_FLAG, METHOD_LIST_ENTSIZE_MASK = 0x80000000, 0x40000000, 0x0000FFFC
METHOD_LIST_CLASSIC_ENTSIZE, METHOD_LIST_RELATIVE_ENTSIZE, MAX_METHOD_LIST_COUNT, CLASS_RO_BASE_METHODS_OFFSET_64 = 24, 12, 65536, 0x20
CATEGORY_INSTANCE_METHODS_OFFSET_64, CATEGORY_CLASS_METHODS_OFFSET_64 = 0x10, 0x18
_LOW32_MASK, _LOW36_MASK, _LOW43_MASK, _LOW48_MASK, _U64_MASK, _MAX_CSTRING_BYTES = 0xFFFFFFFF, 0xFFFFFFFFF, 0x7FFFFFFFFFF, 0xFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 1024
_OBJC_CLASS_T_SIZE_64, _OBJC_CLASS_RO_MIN_SIZE_64 = 40, 48
_OBJC_CATEGORY_T_MIN_SIZE_64, _OBJC_PROTOCOL_T_MIN_SIZE_64 = 40, 56
_OBJC_FAST_DATA_ALIGN_MASK = 0x7
_MAX_OBJC_LIST_ENTRIES, _MAX_PROTOCOL_LIST_COUNT = 131072, 4096
MAX_TOTAL_OBJC_RECORDS, MAX_TOTAL_OBJC_METHODS, MAX_TOTAL_OBJC_PROTOCOL_REFS = 32_768, 131_072, 131_072
_DEFAULT_OBJC_PARSE_BUDGET_SECONDS = 15.0
_OBJC_SECTION_KINDS = {
    "__objc_classlist": "classes",
    "__objc_catlist": "categories",
    "__objc_protolist": "protocols",
}

MethodListStatus = Literal["ok", "empty", "chained_fallback", "invalid_or_unfixed"]

MethodListParseResult = make_dataclass("MethodListParseResult", [("methods", tuple[tuple[str, str, str], ...]), ("status", MethodListStatus), ("decoded_address", int | None, None), ("reason", str | None, None)], frozen=True)
ChainedSegmentFormat = make_dataclass("ChainedSegmentFormat", [("segment_index", int), ("segment_offset", int), ("pointer_format", int), ("start_va", int, 0), ("end_va", int, 0)], frozen=True)


@dataclass(frozen=True)
class ParsedObjcIndex:
    """纯 Python mmap 解析出的 Mach-O Objective-C 元数据索引。"""

    classes: tuple[dict[str, Any], ...]
    protocols: tuple[dict[str, Any], ...]
    categories: tuple[dict[str, Any], ...]
    source: str = "mmap_objc2"
    impl_by_selector: dict[str, tuple[dict[str, object], ...]] = field(default_factory=dict)
    selectors_by_imp: dict[int, tuple[dict[str, object], ...]] = field(default_factory=dict)
    timed_out: bool = False

    def records_for(self, kind: str) -> tuple[dict[str, Any], ...]:
        if kind == "classes":
            return self.classes
        if kind == "protocols":
            return self.protocols
        return self.categories

@dataclass(frozen=True)
class ChainedFixupContext:
    read_bytes: Callable[[int, int], bytes | None]
    mapped_ranges: tuple[tuple[int, int], ...] = ()
    image_base: int = 0
    slide: int = 0
    pointer_format: int | None = None
    big_endian: bool = False
    segment_formats: tuple[ChainedSegmentFormat, ...] = ()
    exec_ranges: tuple[tuple[int, int], ...] = ()

    def contains(self, va: int, size: int = 1) -> bool:
        if va <= 0 or size < 0:
            return False
        return True if not self.mapped_ranges else any(s <= va and va + size <= e for s, e in self.mapped_ranges)

    def contains_exec(self, va: int) -> bool:
        if va <= 0:
            return False
        return any(s <= va < e for s, e in self.exec_ranges) if self.exec_ranges else self.contains(va, 1)

    def pointer_format_for(self, slot_va: int | None = None) -> int | None:
        if slot_va is not None and self.segment_formats:
            for seg in self.segment_formats:
                if 0 < seg.start_va <= slot_va < seg.end_va:
                    return seg.pointer_format
        return self.pointer_format

    def _read_int(self, va: int, fmt: str, n: int) -> int | None:
        raw = self.read_bytes(va, n)
        return None if raw is None or len(raw) < n else int(struct.unpack((">" if self.big_endian else "<") + fmt, raw[:n])[0])

    def read_u32(self, va: int) -> int | None:
        return self._read_int(va, "I", 4)

    def read_i32(self, va: int) -> int | None:
        return self._read_int(va, "i", 4)

    def read_u64(self, va: int) -> int | None:
        return self._read_int(va, "Q", 8)

    def read_cstring(self, va: int, *, max_len: int = _MAX_CSTRING_BYTES) -> str | None:
        if not self.contains(va, 1):
            return None
        buf, cursor, rem = bytearray(), va, max_len
        while rem > 0:
            step = min(64, rem)
            if self.mapped_ranges:
                if (seg_lim := _segment_remaining(self.mapped_ranges, cursor)) <= 0:
                    return None
                step = min(step, seg_lim)
            if not (chunk := self.read_bytes(cursor, step)):
                return None
            if (nul := chunk.find(0)) != -1:
                buf.extend(chunk[:nul])
                try:
                    return buf.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            buf.extend(chunk)
            cursor += len(chunk)
            rem -= len(chunk)
        return None

def _segment_remaining(mapped_ranges: Sequence[tuple[int, int]], va: int) -> int:
    return next((e - va for s, e in mapped_ranges if s <= va < e), 0)

def _va_in_ranges(va: int, mapped_ranges: Sequence[tuple[int, int]]) -> bool:
    return va > 0 and (not mapped_ranges or any(s <= va < e for s, e in mapped_ranges))

def is_plausible_selector(text: str | None) -> bool:
    return bool(text) and len(text) <= 512 and all(0x21 <= ord(c) < 0x7F for c in text) and any("A" <= c <= "Z" or "a" <= c <= "z" for c in text)

def is_plausible_types(text: str | None) -> bool:
    return text is not None and len(text) <= 512 and all(0x20 <= ord(c) < 0x7F for c in text)

_is_plausible_selector, _is_plausible_types = is_plausible_selector, is_plausible_types

def parse_chained_fixups_segments(data: bytes, *, image_base: int = 0, segment_ranges: Sequence[tuple[int, int]] = ()) -> tuple[ChainedSegmentFormat, ...]:
    if len(data) < 28:
        return ()
    ver, starts_off = struct.unpack_from("<II", data, 0)
    if ver != 0 or starts_off + 4 > len(data):
        return ()
    (seg_count,) = struct.unpack_from("<I", data, starts_off)
    if not 0 < seg_count <= 64 or starts_off + 4 + seg_count * 4 > len(data):
        return ()
    segs: list[ChainedSegmentFormat] = []
    for i in range(seg_count):
        (seg_off,) = struct.unpack_from("<I", data, starts_off + 4 + i * 4)
        if not seg_off or (pos := starts_off + seg_off) + 8 > len(data):
            continue
        if pos + 22 <= len(data):
            _, page_sz, pfmt, offset, _, page_cnt = struct.unpack_from("<IHHQIH", data, pos)
        else:
            _, page_sz, pfmt = struct.unpack_from("<IHH", data, pos)
            offset = page_cnt = 0
        if pfmt == 0:
            continue
        start_va = image_base + offset if image_base > 0 else 0
        end_va = start_va + page_cnt * page_sz if start_va > 0 and page_cnt > 0 and page_sz > 0 else 0
        if i < len(segment_ranges) and 0 < segment_ranges[i][0] < segment_ranges[i][1]:
            start_va, end_va = segment_ranges[i]
        segs.append(ChainedSegmentFormat(i, int(offset), int(pfmt), start_va, end_va))
    return tuple(segs)

def parse_chained_fixups_pointer_format(data: bytes) -> int | None:
    segs = parse_chained_fixups_segments(data)
    return segs[0].pointer_format if segs else None

def parse_macho_chained_fixups_from_memory(
    read_bytes: Callable[[int, int], bytes | None], mapped_ranges: Sequence[tuple[int, int]], *, image_base: int = 0
) -> tuple[int | None, int | None, tuple[ChainedSegmentFormat, ...], tuple[tuple[int, int], ...], int]:
    probes = ([image_base] if image_base > 0 else []) + [s for s, _ in mapped_ranges[:4] if s > 0 and s != image_base]
    header_va, order, ncmds, sizeofcmds = None, "<", 0, 0
    for va in dict.fromkeys(probes):
        if (hdr := read_bytes(va, 32)) is None or len(hdr) < 32:
            continue
        if (raw_m := struct.unpack_from("<I", hdr, 0)[0]) not in {_MH_MAGIC_64, _MH_CIGAM_64}:
            continue
        order = "<" if raw_m == _MH_MAGIC_64 else ">"
        _, _, _, _, ncmds, sizeofcmds, _ = struct.unpack_from(f"{order}IiiIIII", hdr, 0)
        if 0 < sizeofcmds <= _MAX_LOAD_COMMAND_BYTES:
            header_va = va
            break
    if header_va is None or (cmds := read_bytes(header_va + 32, sizeofcmds)) is None or len(cmds) < sizeofcmds:
        return None, None, (), (), 0
    raw_segs, foff, fsz, text_vm, pos, end = [], None, 0, None, 0, len(cmds)
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, csz = struct.unpack_from(f"{order}II", cmds, pos)
        if csz < 8 or pos + csz > end:
            break
        if cmd == _LC_SEGMENT_64 and csz >= 72:
            rname, vmaddr, vmsize, fileoff, filesize, _, initprot = struct.unpack_from(f"{order}16sQQQQII", cmds, pos + 8)
            sname = rname.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            raw_segs.append((sname, vmaddr, vmsize, fileoff, filesize, initprot))
            if sname == "__TEXT" and text_vm is None:
                text_vm = vmaddr
        elif cmd == _LC_DYLD_CHAINED_FIXUPS and csz >= 16:
            foff, fsz = struct.unpack_from(f"{order}II", cmds, pos + 8)
        pos += csz
    slide, resolved_base = (header_va - text_vm if text_vm is not None else 0), (header_va if text_vm is not None else None)
    seg_ranges, exec_ranges, linkedit = [], [], None
    for sname, vmaddr, vmsize, fileoff, filesize, initprot in raw_segs:
        if sname == "__PAGEZERO":
            seg_ranges.append((vmaddr, (vmaddr + vmsize) & _U64_MASK if vmsize > 0 else vmaddr))
            continue
        s0 = (vmaddr + slide) & _U64_MASK
        s1 = (s0 + vmsize) & _U64_MASK if vmsize > 0 else s0
        seg_ranges.append((s0, s1))
        if (initprot & _VM_PROT_EXECUTE) and vmsize > 0:
            exec_ranges.append((s0, s1))
        if sname == "__LINKEDIT":
            linkedit = (s0, fileoff, filesize)
    seg_fmts: tuple[ChainedSegmentFormat, ...] = ()
    def_fmt = None
    if foff is not None and fsz > 0 and linkedit is not None and foff >= linkedit[1]:
        fva, rlen = linkedit[0] + (foff - linkedit[1]), min(fsz, MAX_CHAINED_FIXUPS_BYTES)
        if mapped_ranges and (srem := _segment_remaining(mapped_ranges, fva)) > 0:
            rlen = min(rlen, srem)
        if (blob := read_bytes(fva, rlen)):
            seg_fmts = parse_chained_fixups_segments(blob, image_base=resolved_base or image_base, segment_ranges=seg_ranges)
            def_fmt = seg_fmts[0].pointer_format if seg_fmts else None
    return resolved_base, def_fmt, seg_fmts, tuple(exec_ranges), slide

def decode_chained_pointer_candidates(
    raw_value: int, *, image_base: int = 0, slide: int = 0, mapped_ranges: Sequence[tuple[int, int]] = (), pointer_format: int | None = None
) -> list[int]:
    if not (raw := raw_value & _U64_MASK):
        return []
    cands: list[int] = []
    def add(va: int) -> None:
        if va > 0 and va not in cands and _va_in_ranges(va, mapped_ranges):
            cands.append(va)
    def add_hi(base: int, h8: int) -> None:
        add(base | (h8 << 56))
        if h8:
            add(base)
    if (raw >> 48) == 0:
        add(raw)
    if pointer_format in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
        if (raw >> 63) & 1:
            return cands
        t, h8 = raw & _LOW36_MASK, (raw >> 36) & 0xFF
        if pointer_format == DYLD_CHAINED_PTR_64:
            add_hi((t + slide) & _U64_MASK, h8)
        elif image_base:
            add_hi(image_base + t, h8)
        return cands
    if pointer_format in _ARM64E_FORMATS:
        auth, bind = (raw >> 63) & 1, (raw >> 62) & 1
        if bind:
            return cands
        if auth:
            if image_base:
                add(image_base + (raw & _LOW32_MASK))
        else:
            t43, h8, slid = raw & _LOW43_MASK, (raw >> 43) & 0xFF, ((raw & _LOW43_MASK) + slide) & _U64_MASK
            if pointer_format in _ARM64E_OFFSET_FORMATS:
                if image_base:
                    add_hi(image_base + t43, h8)
                add_hi(slid, h8)
            else:
                add_hi(slid, h8)
                if image_base:
                    add_hi(image_base + t43, h8)
        return cands
    bit63, bit62 = (raw >> 63) & 1, (raw >> 62) & 1
    low36, low43, low48 = raw & _LOW36_MASK, raw & _LOW43_MASK, raw & _LOW48_MASK
    if bit63 == 0:
        for val, allow_base in ((low36, True), (low43, True), (low48, False)):
            if slide:
                add((val + slide) & _U64_MASK)
            add(val)
            if allow_base and image_base:
                add(image_base + val)
    elif bit62 == 0:
        if image_base:
            add(image_base + (raw & _LOW32_MASK))
        if slide:
            add((low48 + slide) & _U64_MASK)
            add((low36 + slide) & _U64_MASK)
        add(low48)
        add(low36)
    return cands

def decode_chained_pointer(
    raw_value: int, *, image_base: int = 0, slide: int = 0, mapped_ranges: Sequence[tuple[int, int]] = (), pointer_format: int | None = None
) -> int | None:
    cands = decode_chained_pointer_candidates(raw_value, image_base=image_base, slide=slide, mapped_ranges=mapped_ranges, pointer_format=pointer_format)
    return cands[0] if cands else None

def read_class_ro_base_methods_pointer(ctx: ChainedFixupContext, class_ro_va: int) -> int | None:
    slot = class_ro_va + CLASS_RO_BASE_METHODS_OFFSET_64
    return ctx.read_u64(slot) if ctx.contains(slot, 8) else None

def _cands(ctx: ChainedFixupContext, raw_ptr: int, slot_va: int | None) -> list[int]:
    return decode_chained_pointer_candidates(raw_ptr, image_base=ctx.image_base, slide=ctx.slide, mapped_ranges=ctx.mapped_ranges, pointer_format=ctx.pointer_format_for(slot_va))

def _resolve_cstr(ctx: ChainedFixupContext, raw_ptr: int, slot_va: int | None, valid: Callable[[str | None], bool]) -> str | None:
    return next((t for va in _cands(ctx, raw_ptr, slot_va) if valid(t := ctx.read_cstring(va))), None)

def _parse_method_list_at_va(
    ctx: ChainedFixupContext, list_va: int, *, budget_expired: Callable[[], bool] | None = None
) -> MethodListParseResult | None:
    if not ctx.contains(list_va, 8) or (ef := ctx.read_u32(list_va)) is None or (cnt := ctx.read_u32(list_va + 4)) is None:
        return None
    is_small, is_direct = bool(ef & METHOD_LIST_IS_SMALL_FLAG), bool(ef & METHOD_LIST_DIRECT_SELECTOR_FLAG)
    entsize = ef & METHOD_LIST_ENTSIZE_MASK
    if entsize != (METHOD_LIST_RELATIVE_ENTSIZE if is_small else METHOD_LIST_CLASSIC_ENTSIZE) or cnt > MAX_METHOD_LIST_COUNT:
        return None
    if not ctx.contains(list_va, 8 + cnt * entsize):
        return None
    if cnt == 0:
        return MethodListParseResult((), "empty", decoded_address=list_va)
    if (body := ctx.read_bytes(list_va + 8, cnt * entsize)) is None or len(body) < cnt * entsize:
        return None
    methods: list[tuple[str, str, str]] = []
    endian = ">" if ctx.big_endian else "<"
    if is_small:
        for i in range(cnt):
            if budget_expired is not None and (i & 0xFF) == 0 and budget_expired():
                return None
            eva = list_va + 8 + i * 12
            noff, toff, ioff = struct.unpack_from(f"{endian}iii", body, i * 12)
            ntarget = (eva + noff) & _U64_MASK
            if is_direct:
                sel = ctx.read_cstring(ntarget)
                if not is_plausible_selector(sel):
                    return None
            else:
                if not (rptr := ctx.read_u64(ntarget)) or (sel := _resolve_cstr(ctx, rptr, ntarget, is_plausible_selector)) is None:
                    return None
            tstr = "" if toff == 0 else ctx.read_cstring((eva + 4 + toff) & _U64_MASK)
            if toff != 0 and not is_plausible_types(tstr):
                return None
            imp_va = 0 if ioff == 0 else (eva + 8 + ioff) & _U64_MASK
            if ioff != 0 and not ctx.contains_exec(imp_va):
                return None
            methods.append((sel, hex(imp_va), tstr or ""))
    else:
        for i in range(cnt):
            if budget_expired is not None and (i & 0xFF) == 0 and budget_expired():
                return None
            eva = list_va + 8 + i * 24
            rn, rt, ri = struct.unpack_from(f"{endian}QQQ", body, i * 24)
            if rn == 0 or (sel := _resolve_cstr(ctx, rn, eva, is_plausible_selector)) is None:
                return None
            tstr = "" if rt == 0 else _resolve_cstr(ctx, rt, eva + 8, is_plausible_types)
            if rt != 0 and tstr is None:
                return None
            if ri == 0:
                imp_va = 0
            elif (dec := next((va for va in _cands(ctx, ri, eva + 16) if ctx.contains_exec(va)), None)) is None:
                return None
            else:
                imp_va = dec
            methods.append((sel, hex(imp_va), tstr or ""))
    return MethodListParseResult(tuple(methods), "chained_fallback", decoded_address=list_va)

def parse_method_list(ctx: ChainedFixupContext, raw_ptr: int, *, slot_va: int | None = None) -> MethodListParseResult:
    if raw_ptr == 0:
        return MethodListParseResult((), "empty", decoded_address=0)
    if not (cands := _cands(ctx, raw_ptr, slot_va)):
        return MethodListParseResult((), "invalid_or_unfixed", decoded_address=None, reason="pointer_out_of_mapped_segments")
    empty_fb = None
    for va in cands:
        if (parsed := _parse_method_list_at_va(ctx, va)) is None:
            continue
        if parsed.status == "chained_fallback":
            return parsed
        empty_fb = empty_fb or parsed
    return empty_fb or MethodListParseResult((), "invalid_or_unfixed", decoded_address=cands[0], reason="invalid_method_list_header_or_entries")

def _call_safe(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default

def _extract_image_base(program: Any, mapped_ranges: Sequence[tuple[int, int]]) -> int:
    if (off := _call_safe(_call_safe(program, "getImageBase"), "getOffset")) is not None and (val := int(off) & _U64_MASK) > 0:
        return val
    return min((s for s, _ in mapped_ranges), default=0)

def _mirror_block_start(blk: Any) -> int | None:
    if (s_int := getattr(blk, "start_int", None)) is not None:
        return int(s_int) & _U64_MASK
    st = str(getattr(blk, "start_text", "") or "").strip()
    if not st:
        return None
    st = st.rpartition("::")[2] if "::" in st else (st.rpartition(":")[2] if ":" in st else st)
    try:
        return int(st, 16) & _U64_MASK
    except ValueError:
        return None

def build_context_from_program(
    program: Any, *, api: Any = None, mirror: Any = None, image_base: int | None = None,
    slide: int | None = None, pointer_format: int | None = None,
    segment_formats: Sequence[ChainedSegmentFormat] = (), exec_ranges: Sequence[tuple[int, int]] = (),
) -> ChainedFixupContext | None:
    def finalize(read_fn: Callable[[int, int], bytes | None], ranges: tuple[tuple[int, int], ...], base: int, be: bool, ex: tuple[tuple[int, int], ...]) -> ChainedFixupContext:
        eff_base, eff_slide, eff_fmt, eff_segs, eff_exec = base, 0 if slide is None else slide, pointer_format, tuple(segment_formats), ex
        need_fixups = eff_fmt is None and not eff_segs
        if need_fixups or not eff_exec or slide is None:
            mb, mf, ms, me, msl = parse_macho_chained_fixups_from_memory(read_fn, ranges, image_base=eff_base)
            if need_fixups:
                eff_base = mb if image_base is None and mb is not None else eff_base
                eff_fmt = mf if mf is not None else eff_fmt
                eff_segs = ms or eff_segs
            if slide is None:
                eff_slide = msl
            if not eff_exec and me:
                eff_exec = me
        return ChainedFixupContext(read_fn, ranges, eff_base, eff_slide, eff_fmt, be, eff_segs, eff_exec)

    if mirror is not None and callable(getattr(mirror, "read_bytes", None)):
        ranges = tuple(
            (s, s + sz) for blk in (getattr(mirror, "blocks", ()) or ())
            if (sz := int(getattr(blk, "size", 0) or 0)) > 0
            and "::" not in str(getattr(blk, "start_text", "") or "")
            and "overlay" not in str(getattr(blk, "space_name", "") or "").lower()
            and (s := _mirror_block_start(blk)) is not None
        )
        if ranges:
            base = image_base if image_base is not None else _extract_image_base(program, ranges)
            eff_exec = tuple(exec_ranges)
            if not eff_exec and (mem := _call_safe(program, "getMemory")) is not None:
                eff_exec = tuple(
                    (int(soff) & _U64_MASK, (int(soff) & _U64_MASK) + sz)
                    for blk in (_call_safe(mem, "getBlocks") or ())
                    if _call_safe(blk, "isInitialized", default=True) is not False
                    and _call_safe(blk, "isOverlay", default=False) is not True
                    and _call_safe(blk, "isExecute", default=False) is True
                    and (sz := int(_call_safe(blk, "getSize", default=0) or 0)) > 0
                    and (soff := _call_safe(_call_safe(blk, "getStart"), "getOffset")) is not None
                )
            def read_mirror(va: int, n: int) -> bytes | None:
                res = mirror.read_bytes(f"{va:x}", n)
                return None if res is None else res[1]
            return finalize(read_mirror, ranges, base, False, eff_exec)

    if (memory := _call_safe(program, "getMemory")) is None:
        return None
    rlist, exlist = [], []
    for blk in _call_safe(memory, "getBlocks") or ():
        if _call_safe(blk, "isInitialized", default=True) is False or _call_safe(blk, "isOverlay", default=False) is True:
            continue
        if (sz := int(_call_safe(blk, "getSize", default=0) or 0)) <= 0:
            continue
        if (soff := _call_safe(_call_safe(blk, "getStart"), "getOffset")) is None:
            continue
        sint = int(soff) & _U64_MASK
        rlist.append((sint, sint + sz))
        if _call_safe(blk, "isExecute", default=False) is True:
            exlist.append((sint, sint + sz))
    if not (ranges := tuple(rlist)):
        return None
    be = bool(_call_safe(memory, "isBigEndian", default=False))
    base = image_base if image_base is not None else _extract_image_base(program, ranges)
    space = _call_safe(_call_safe(program, "getAddressFactory"), "getDefaultAddressSpace")
    def read_mem(va: int, n: int) -> bytes | None:
        if n <= 0:
            return b""
        addr = _call_safe(space, "getAddress", va) if space is not None else None
        if addr is None and api is not None:
            addr = _call_safe(api, "toAddr", va)
        if addr is None:
            return None
        if api is not None and callable(getattr(api, "getBytes", None)):
            try:
                if (raw := api.getBytes(addr, n)) is not None:
                    try:
                        return memoryview(raw).tobytes()
                    except TypeError:
                        return bytes(int(b) & 0xFF for b in raw)
            except Exception:
                pass
        if callable(getattr(memory, "getBytes", None)):
            jpype_mod = sys.modules.get("jpype")
            try:
                use_jarray = bool(jpype_mod and jpype_mod.isJVMStarted() and isinstance(memory, jpype_mod.JObject))
            except Exception:
                use_jarray = False
            try:
                if use_jarray:
                    jbuf = jpype_mod.JArray(jpype_mod.JByte)(n)  # type: ignore[union-attr]
                    rc = memory.getBytes(addr, jbuf)
                    count = n if rc is None else int(rc)
                    if count > 0:
                        try:
                            return memoryview(jbuf).cast("B")[:count].tobytes()
                        except TypeError:
                            return bytes(int(b) & 0xFF for b in jbuf[:count])
                else:
                    buf = bytearray(n)
                    rc = memory.getBytes(addr, buf)
                    if rc is None or int(rc) == n:
                        return bytes(buf)
                    if int(rc) > 0:
                        return bytes(buf[: int(rc)])
            except Exception:
                pass
        return None
    return finalize(read_mem, ranges, base, be, tuple(exec_ranges) if exec_ranges else tuple(exlist))


def _lease_mirror_mapping(mirror: Any) -> AbstractContextManager[Any]:
    if mirror is None:
        return nullcontext(None)
    if callable(lease := getattr(mirror, "lease", None)):
        return lease()
    return nullcontext(getattr(mirror, "mapping", None))


def _is_plausible_ident(text: str | None) -> bool:
    return bool(text) and len(text) <= 512 and all(0x21 <= ord(c) < 0x7F for c in text)


def _decode_aligned_candidates(
    ctx: ChainedFixupContext, raw_ptr: int, slot_va: int | None, *, align_mask: int = 0
) -> list[int]:
    if raw_ptr == 0:
        return []
    out: list[int] = []
    seen: set[int] = set()
    sources = [raw_ptr]
    if align_mask and (raw_ptr & align_mask):
        sources.append(raw_ptr & ~align_mask)
    for src in sources:
        for va in _cands(ctx, src, slot_va):
            aligned = va & ~align_mask if align_mask else va
            if aligned > 0 and aligned not in seen and ctx.contains(aligned, 1):
                seen.add(aligned)
                out.append(aligned)
    return out


def discover_objc_section_ranges(
    ctx: ChainedFixupContext, program: Any | None = None
) -> dict[str, list[tuple[int, int]]]:
    """从 Ghidra 内存块和 Mach-O 64 位 LC_SEGMENT_64 头中发现 ObjC2 元数据段。"""
    found: dict[str, list[tuple[int, int]]] = {"classes": [], "categories": [], "protocols": []}
    seen: dict[str, set[tuple[int, int]]] = {k: set() for k in found}

    def _add(kind: str, start_va: int, size: int) -> None:
        if start_va <= 0 or size < 8:
            return
        entry = (start_va, size)
        if entry not in seen[kind] and ctx.contains(start_va, 8):
            seen[kind].add(entry)
            found[kind].append(entry)

    if program is not None and (memory := _call_safe(program, "getMemory")) is not None:
        for blk in _call_safe(memory, "getBlocks") or ():
            if _call_safe(blk, "isInitialized", default=True) is False or _call_safe(blk, "isOverlay", default=False) is True:
                continue
            bname = str(_call_safe(blk, "getName", default="") or "").rsplit("::", 1)[-1]
            if (kind := _OBJC_SECTION_KINDS.get(bname)) is None:
                continue
            if (sz := int(_call_safe(blk, "getSize", default=0) or 0)) < 8:
                continue
            if (soff := _call_safe(_call_safe(blk, "getStart"), "getOffset")) is None:
                continue
            _add(kind, int(soff) & _U64_MASK, sz)

    probes = ([ctx.image_base] if ctx.image_base > 0 else []) + [s for s, _ in ctx.mapped_ranges[:4] if s > 0 and s != ctx.image_base]
    for header_va in dict.fromkeys(probes):
        hdr = ctx.read_bytes(header_va, 32)
        if hdr is None or len(hdr) < 32:
            continue
        raw_magic = struct.unpack_from("<I", hdr, 0)[0]
        if raw_magic not in {_MH_MAGIC_64, _MH_CIGAM_64}:
            continue
        order = "<" if raw_magic == _MH_MAGIC_64 else ">"
        _, _, _, _, ncmds, sizeofcmds, _ = struct.unpack_from(f"{order}IiiIIII", hdr, 0)
        if not 0 < sizeofcmds <= _MAX_LOAD_COMMAND_BYTES:
            continue
        cmds = ctx.read_bytes(header_va + 32, sizeofcmds)
        if cmds is None or len(cmds) < sizeofcmds:
            continue
        text_vm: int | None = None
        segs_raw: list[tuple[str, int, int, int]] = []
        pos, end = 0, len(cmds)
        for _ in range(ncmds):
            if pos + 8 > end:
                break
            cmd, csz = struct.unpack_from(f"{order}II", cmds, pos)
            if csz < 8 or pos + csz > end:
                break
            if cmd == _LC_SEGMENT_64 and csz >= 72:
                rname, vmaddr, _, _, _, _, _, nsects, _ = struct.unpack_from(f"{order}16sQQQQIIII", cmds, pos + 8)
                sname = rname.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if sname == "__TEXT" and text_vm is None:
                    text_vm = vmaddr
                segs_raw.append((sname, pos + 72, min(nsects, (csz - 72) // 80), csz))
            pos += csz
        slide = (header_va - text_vm) if text_vm is not None else ctx.slide
        for sname, sec_pos, nsects, _ in segs_raw:
            eff_slide = 0 if sname == "__PAGEZERO" else slide
            for idx in range(nsects):
                off = sec_pos + idx * 80
                rsect, _, saddr, ssize = struct.unpack_from(f"{order}16s16sQQ", cmds, off)
                sect_name = rsect.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if (kind := _OBJC_SECTION_KINDS.get(sect_name)) is not None and ssize >= 8:
                    _add(kind, (saddr + eff_slide) & _U64_MASK, int(ssize))
        break

    return found


def _make_fast_mmap_context(ctx: ChainedFixupContext, mirror: Any, mm: Any) -> ChainedFixupContext:
    entries: list[tuple[int, int, int]] = []
    for blk in getattr(mirror, "blocks", ()) or ():
        sz = int(getattr(blk, "size", 0) or 0)
        if sz <= 0 or "::" in str(getattr(blk, "start_text", "") or "") or "overlay" in str(getattr(blk, "space_name", "") or "").lower():
            continue
        if (s := _mirror_block_start(blk)) is not None:
            entries.append((s, s + sz, int(getattr(blk, "file_offset", 0))))
    if not entries:
        return ctx
    entries.sort(key=lambda item: item[0])
    starts = [item[0] for item in entries]

    def _fast_read(va: int, n: int) -> bytes | None:
        if n <= 0:
            return b""
        idx = bisect_right(starts, va) - 1
        if idx >= 0:
            s, e, fo = entries[idx]
            if s <= va and va + n <= e:
                off = fo + (va - s)
                return mm[off : off + n]
        return None

    return ChainedFixupContext(
        read_bytes=_fast_read,
        mapped_ranges=ctx.mapped_ranges,
        image_base=ctx.image_base,
        slide=ctx.slide,
        pointer_format=ctx.pointer_format,
        big_endian=ctx.big_endian,
        segment_formats=ctx.segment_formats,
        exec_ranges=ctx.exec_ranges,
    )


def parse_objc_metadata(
    ctx: ChainedFixupContext,
    *,
    program: Any | None = None,
    mirror: Any | None = None,
    section_ranges: dict[str, list[tuple[int, int]]] | None = None,
    own_ranges: Sequence[tuple[int, int]] | None = None,
    resolve_symbol_at: Callable[[int], str | None] | None = None,
    max_total_records: int = MAX_TOTAL_OBJC_RECORDS,
    max_total_methods: int = MAX_TOTAL_OBJC_METHODS,
    max_total_protocol_refs: int = MAX_TOTAL_OBJC_PROTOCOL_REFS,
    budget_seconds: float = _DEFAULT_OBJC_PARSE_BUDGET_SECONDS,
    is_cancelled: Callable[[], bool] | None = None,
) -> ParsedObjcIndex | None:
    """纯 Python 解析 64 位 Mach-O ObjC2 类、协议、分类与方法索引。"""
    with _lease_mirror_mapping(mirror) as mm:
        work_ctx = _make_fast_mmap_context(ctx, mirror, mm) if (mirror is not None and mm is not None) else ctx
        sections = section_ranges if section_ranges is not None else discover_objc_section_ranges(work_ctx, program)
        if not any(sections.get(k) for k in ("classes", "categories", "protocols")):
            return None
        return _parse_objc_metadata_core(
            work_ctx,
            sections=sections,
            own_ranges=own_ranges,
            resolve_symbol_at=resolve_symbol_at,
            max_total_records=max_total_records,
            max_total_methods=max_total_methods,
            max_total_protocol_refs=max_total_protocol_refs,
            budget_seconds=budget_seconds,
            is_cancelled=is_cancelled,
        )


def _combine_status(*statuses: MethodListStatus) -> MethodListStatus:
    return next((s for s in ("invalid_or_unfixed", "chained_fallback", "ok") if s in statuses), "empty")  # type: ignore[return-value]


def _parse_objc_metadata_core(
    ctx: ChainedFixupContext,
    *,
    sections: dict[str, list[tuple[int, int]]],
    own_ranges: Sequence[tuple[int, int]] | None = None,
    resolve_symbol_at: Callable[[int], str | None] | None = None,
    max_total_records: int = MAX_TOTAL_OBJC_RECORDS,
    max_total_methods: int = MAX_TOTAL_OBJC_METHODS,
    max_total_protocol_refs: int = MAX_TOTAL_OBJC_PROTOCOL_REFS,
    budget_seconds: float = _DEFAULT_OBJC_PARSE_BUDGET_SECONDS,
    is_cancelled: Callable[[], bool] | None = None,
) -> ParsedObjcIndex:
    endian = ">" if ctx.big_endian else "<"
    cls_name_cache: dict[int, str | None] = {}
    cls_ro_cache: dict[int, tuple[int, str, int, int] | None] = {}
    proto_name_cache: dict[int, str | None] = {}
    method_list_va_cache: dict[int, MethodListParseResult | None] = {}
    proto_list_va_cache: dict[int, tuple[str, ...] | None] = {}
    remaining_records = max(0, int(max_total_records))
    remaining_methods = max(0, int(max_total_methods))
    remaining_proto_refs = max(0, int(max_total_protocol_refs))
    deadline = monotonic() + max(0.001, float(budget_seconds))
    timed_out = False

    def _budget_expired() -> bool:
        nonlocal timed_out
        if (is_cancelled is not None and is_cancelled()) or monotonic() >= deadline:
            timed_out = True
            return True
        return remaining_records <= 0

    def _in_own(va: int) -> bool:
        return own_ranges is None or any(s <= va < e for s, e in own_ranges)

    def _clean_class_symbol(sym: str | None) -> str | None:
        if not sym:
            return None
        for prefix in ("_OBJC_CLASS_$_", "OBJC_CLASS_$_"):
            if sym.startswith(prefix):
                return sym[len(prefix) :] or None
        return None

    def _resolve_ext_class_name(raw_ptr: int, slot_va: int) -> str | None:
        if resolve_symbol_at is None:
            return None
        if (name := _clean_class_symbol(resolve_symbol_at(slot_va))) is not None:
            return name
        for cand in _cands(ctx, raw_ptr, slot_va):
            if (name := _clean_class_symbol(resolve_symbol_at(cand))) is not None:
                return name
        return None

    def _decode_method_list(raw_ptr: int, slot_va: int) -> tuple[tuple[tuple[str, str, str], ...], MethodListStatus]:
        nonlocal remaining_methods
        if raw_ptr == 0:
            return (), "empty"
        if remaining_methods <= 0:
            return (), "empty"
        cands = _cands(ctx, raw_ptr, slot_va)
        if not cands:
            return (), "invalid_or_unfixed"
        empty_fb: MethodListParseResult | None = None
        parsed: MethodListParseResult | None = None
        for va in cands:
            if va in method_list_va_cache:
                cand_parsed = method_list_va_cache[va]
            else:
                cand_parsed = _parse_method_list_at_va(ctx, va, budget_expired=_budget_expired)
                if not timed_out:
                    method_list_va_cache[va] = cand_parsed
            if timed_out:
                return (), "empty"
            if cand_parsed is None:
                continue
            if cand_parsed.status == "chained_fallback":
                parsed = cand_parsed
                break
            empty_fb = empty_fb or cand_parsed
        if parsed is None:
            if empty_fb is not None:
                return empty_fb.methods, empty_fb.status
            return (), "invalid_or_unfixed"
        status: MethodListStatus = "ok" if parsed.decoded_address == raw_ptr else "chained_fallback"
        methods = parsed.methods
        if len(methods) > remaining_methods:
            methods = methods[:remaining_methods]
        remaining_methods -= len(methods)
        return methods, status

    def _read_protocol_name(proto_va: int) -> str | None:
        if proto_va in proto_name_cache:
            return proto_name_cache[proto_va]
        proto_name_cache[proto_va] = None
        if not ctx.contains(proto_va, _OBJC_PROTOCOL_T_MIN_SIZE_64):
            return None
        raw = ctx.read_bytes(proto_va, 16)
        if raw is None or len(raw) < 16:
            return None
        _, name_raw = struct.unpack_from(f"{endian}QQ", raw, 0)
        name = _resolve_cstr(ctx, name_raw, proto_va + 8, _is_plausible_ident)
        proto_name_cache[proto_va] = name
        return name

    def _read_protocol_list(raw_ptr: int, slot_va: int) -> tuple[str, ...]:
        nonlocal remaining_proto_refs
        if raw_ptr == 0 or remaining_proto_refs <= 0:
            return ()
        for list_va in _cands(ctx, raw_ptr, slot_va):
            if list_va in proto_list_va_cache:
                cached_names = proto_list_va_cache[list_va]
                if cached_names is None:
                    continue
                out_names = cached_names[:remaining_proto_refs]
                remaining_proto_refs -= len(out_names)
                return out_names
            if not ctx.contains(list_va, 8):
                proto_list_va_cache[list_va] = None
                continue
            count = ctx.read_u64(list_va)
            if count is None or count > _MAX_PROTOCOL_LIST_COUNT:
                proto_list_va_cache[list_va] = None
                continue
            if count == 0:
                proto_list_va_cache[list_va] = ()
                return ()
            if not ctx.contains(list_va, 8 + count * 8):
                proto_list_va_cache[list_va] = None
                continue
            body = ctx.read_bytes(list_va + 8, count * 8)
            if body is None or len(body) < count * 8:
                proto_list_va_cache[list_va] = None
                continue
            names: list[str] = []
            for i in range(count):
                (p_raw,) = struct.unpack_from(f"{endian}Q", body, i * 8)
                if p_raw == 0:
                    continue
                for p_va in _cands(ctx, p_raw, list_va + 8 + i * 8):
                    if (pname := _read_protocol_name(p_va)) is not None:
                        names.append(pname)
                        break
            full_tuple = tuple(names)
            proto_list_va_cache[list_va] = full_tuple
            out_names = full_tuple[:remaining_proto_refs]
            remaining_proto_refs -= len(out_names)
            return out_names
        return ()

    def _read_class_ro_at(cls_va: int) -> tuple[int, str, int, int] | None:
        """返回 (ro_va, class_name, base_methods_raw, base_protocols_raw)。"""
        if cls_va in cls_ro_cache:
            return cls_ro_cache[cls_va]
        cls_ro_cache[cls_va] = None
        if not ctx.contains(cls_va, _OBJC_CLASS_T_SIZE_64):
            return None
        data_raw = ctx.read_u64(cls_va + 0x20)
        if not data_raw:
            return None
        for ro_va in _decode_aligned_candidates(ctx, data_raw, cls_va + 0x20, align_mask=_OBJC_FAST_DATA_ALIGN_MASK):
            if not ctx.contains(ro_va, _OBJC_CLASS_RO_MIN_SIZE_64):
                continue
            ro_buf = ctx.read_bytes(ro_va, _OBJC_CLASS_RO_MIN_SIZE_64)
            if ro_buf is None or len(ro_buf) < _OBJC_CLASS_RO_MIN_SIZE_64:
                continue
            name_raw, methods_raw, protos_raw = struct.unpack_from(f"{endian}QQQ", ro_buf, 0x18)
            if (name := _resolve_cstr(ctx, name_raw, ro_va + 0x18, _is_plausible_ident)) is not None:
                res = (ro_va, name, methods_raw, protos_raw)
                cls_ro_cache[cls_va] = res
                return res
        return None

    def _read_class_name(cls_va: int) -> str | None:
        if cls_va in cls_name_cache:
            return cls_name_cache[cls_va]
        cls_name_cache[cls_va] = None
        ro = _read_class_ro_at(cls_va)
        if ro is not None:
            cls_name_cache[cls_va] = ro[1]
            return ro[1]
        return None

    def _resolve_class_ref_name(raw_ptr: int, slot_va: int) -> str | None:
        if raw_ptr != 0:
            for cand in _cands(ctx, raw_ptr, slot_va):
                if (cname := _read_class_name(cand)) is not None:
                    return cname
        return _resolve_ext_class_name(raw_ptr, slot_va)

    def _iter_section_ptrs(kind: str) -> list[tuple[int, int]]:
        slots: list[tuple[int, int]] = []
        for start_va, size in sections.get(kind, ()):
            read_sz = min(size, _MAX_OBJC_LIST_ENTRIES * 8)
            raw = ctx.read_bytes(start_va, read_sz)
            if not raw or len(raw) < 8:
                continue
            for off in range(0, len(raw) - 7, 8):
                (ptr,) = struct.unpack_from(f"{endian}Q", raw, off)
                if ptr != 0:
                    slots.append((start_va + off, ptr))
                    if len(slots) >= _MAX_OBJC_LIST_ENTRIES:
                        return slots
        return slots

    impl_grouped: dict[str, list[dict[str, object]]] = {}
    imp_reverse: dict[int, list[dict[str, object]]] = {}

    def _index_methods(owner: str, mkind: str, methods: tuple[tuple[str, str, str], ...], cat: str | None = None) -> None:
        for sel, imp_hex, _ in methods:
            entry: dict[str, object] = {"class": owner, "kind": mkind, "address": imp_hex}
            if cat is not None:
                entry["category"] = cat
            impl_grouped.setdefault(sel, []).append(entry)
            try:
                imp_int = int(imp_hex, 16)
            except ValueError:
                imp_int = 0
            if imp_int > 0:
                rev_entry: dict[str, object] = {"selector": sel, "class": owner, "kind": mkind, "address": imp_hex}
                if cat is not None:
                    rev_entry["category"] = cat
                imp_reverse.setdefault(imp_int, []).append(rev_entry)

    # 1. Classes
    classes: list[dict[str, Any]] = []
    seen_classes: set[int] = set()
    for slot_va, raw_ptr in _iter_section_ptrs("classes"):
        if _budget_expired():
            break
        for cls_va in _cands(ctx, raw_ptr, slot_va):
            if cls_va in seen_classes or not _in_own(cls_va):
                continue
            ro = _read_class_ro_at(cls_va)
            if ro is None:
                continue
            seen_classes.add(cls_va)
            remaining_records -= 1
            ro_va, cls_name, inst_raw, protos_raw = ro
            cls_name_cache[cls_va] = cls_name
            cls_hdr = ctx.read_bytes(cls_va, 16)
            isa_raw, super_raw = struct.unpack_from(f"{endian}QQ", cls_hdr, 0) if cls_hdr and len(cls_hdr) >= 16 else (0, 0)
            super_name = _resolve_class_ref_name(super_raw, cls_va + 8)
            protos = _read_protocol_list(protos_raw, ro_va + 0x28)
            inst_m, inst_s = _decode_method_list(inst_raw, ro_va + 0x20)
            cls_m: tuple[tuple[str, str, str], ...] = ()
            cls_s: MethodListStatus = "empty"
            if isa_raw != 0:
                for meta_va in _cands(ctx, isa_raw, cls_va):
                    meta_ro = _read_class_ro_at(meta_va)
                    if meta_ro is not None:
                        cls_m, cls_s = _decode_method_list(meta_ro[2], meta_ro[0] + 0x20)
                        break
            status = _combine_status(inst_s, cls_s)
            _index_methods(cls_name, "instance", inst_m)
            _index_methods(cls_name, "class", cls_m)
            classes.append({
                "name": cls_name,
                "superclass": super_name,
                "protocols": protos,
                "instance_methods": inst_m,
                "class_methods": cls_m,
                "method_list_status": status,
                "_methods_loaded": True,
            })
            break

    # 2. Protocols
    protocols: list[dict[str, Any]] = []
    seen_protos: set[int] = set()
    for slot_va, raw_ptr in _iter_section_ptrs("protocols"):
        if _budget_expired():
            break
        for proto_va in _cands(ctx, raw_ptr, slot_va):
            if proto_va in seen_protos or not _in_own(proto_va) or not ctx.contains(proto_va, _OBJC_PROTOCOL_T_MIN_SIZE_64):
                continue
            pbuf = ctx.read_bytes(proto_va, _OBJC_PROTOCOL_T_MIN_SIZE_64)
            if pbuf is None or len(pbuf) < _OBJC_PROTOCOL_T_MIN_SIZE_64:
                continue
            _, name_raw, _, im_raw, cm_raw, oim_raw, ocm_raw = struct.unpack_from(f"{endian}QQQQQQQ", pbuf, 0)
            pname = _resolve_cstr(ctx, name_raw, proto_va + 8, _is_plausible_ident)
            if pname is None:
                continue
            seen_protos.add(proto_va)
            remaining_records -= 1
            proto_name_cache[proto_va] = pname
            protocols.append({
                "name": pname,
                "instance_methods": _decode_method_list(im_raw, proto_va + 0x18)[0],
                "class_methods": _decode_method_list(cm_raw, proto_va + 0x20)[0],
                "optional_instance_methods": _decode_method_list(oim_raw, proto_va + 0x28)[0],
                "optional_class_methods": _decode_method_list(ocm_raw, proto_va + 0x30)[0],
                "_methods_loaded": True,
            })
            break

    # 3. Categories
    categories: list[dict[str, Any]] = []
    seen_cats: set[int] = set()
    for slot_va, raw_ptr in _iter_section_ptrs("categories"):
        if _budget_expired():
            break
        for cat_va in _cands(ctx, raw_ptr, slot_va):
            if cat_va in seen_cats or not _in_own(cat_va) or not ctx.contains(cat_va, _OBJC_CATEGORY_T_MIN_SIZE_64):
                continue
            cbuf = ctx.read_bytes(cat_va, _OBJC_CATEGORY_T_MIN_SIZE_64)
            if cbuf is None or len(cbuf) < _OBJC_CATEGORY_T_MIN_SIZE_64:
                continue
            cname_raw, cls_raw, im_raw, cm_raw, protos_raw = struct.unpack_from(f"{endian}QQQQQ", cbuf, 0)
            cname = _resolve_cstr(ctx, cname_raw, cat_va, _is_plausible_ident)
            if cname is None:
                continue
            seen_cats.add(cat_va)
            remaining_records -= 1
            target_cls = _resolve_class_ref_name(cls_raw, cat_va + 8)
            inst_m, inst_s = _decode_method_list(im_raw, cat_va + 0x10)
            cls_m, cls_s = _decode_method_list(cm_raw, cat_va + 0x18)
            protos = _read_protocol_list(protos_raw, cat_va + 0x20)
            _index_methods(target_cls or "", "instance", inst_m, cname)
            _index_methods(target_cls or "", "class", cls_m, cname)
            categories.append({
                "name": cname,
                "class": target_cls,
                "protocols": protos,
                "instance_methods": inst_m,
                "class_methods": cls_m,
                "method_list_status": _combine_status(inst_s, cls_s),
                "_methods_loaded": True,
            })
            break

    return ParsedObjcIndex(
        classes=tuple(classes),
        protocols=tuple(protocols),
        categories=tuple(categories),
        source="mmap_objc2",
        impl_by_selector={sel: tuple(items) for sel, items in impl_grouped.items()},
        selectors_by_imp={imp: tuple(items) for imp, items in imp_reverse.items()},
        timed_out=timed_out,
    )
