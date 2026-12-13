"""iOS 15+ Mach-O chained-fixup 指针与 Objective-C 相对方法列表纯 Python 只读解码器。"""
from __future__ import annotations
from collections.abc import Callable, Sequence
from dataclasses import dataclass, make_dataclass
import struct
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
_LOW32_MASK, _LOW36_MASK, _LOW43_MASK, _LOW48_MASK, _U64_MASK, _MAX_CSTRING_BYTES = 0xFFFFFFFF, 0xFFFFFFFFF, 0x7FFFFFFFFFF, 0xFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 1024

MethodListStatus = Literal["ok", "empty", "chained_fallback", "invalid_or_unfixed"]

MethodListParseResult = make_dataclass("MethodListParseResult", [("methods", tuple[tuple[str, str, str], ...]), ("status", MethodListStatus), ("decoded_address", int | None, None), ("reason", str | None, None)], frozen=True)
ChainedSegmentFormat = make_dataclass("ChainedSegmentFormat", [("segment_index", int), ("segment_offset", int), ("pointer_format", int), ("start_va", int, 0), ("end_va", int, 0)], frozen=True)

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

def _parse_method_list_at_va(ctx: ChainedFixupContext, list_va: int) -> MethodListParseResult | None:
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
            def read_mirror(va: int, n: int) -> bytes | None:
                res = mirror.read_bytes(f"{va:x}", n)
                return None if res is None else res[1]
            return finalize(read_mirror, ranges, base, False, tuple(exec_ranges))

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
            buf = bytearray(n)
            try:
                rc = memory.getBytes(addr, buf)
                if rc is None or int(rc) == n:
                    return bytes(buf)
                if int(rc) > 0:
                    return bytes(buf[: int(rc)])
            except Exception:
                pass
        return None
    return finalize(read_mem, ranges, base, be, tuple(exec_ranges) if exec_ranges else tuple(exlist))
