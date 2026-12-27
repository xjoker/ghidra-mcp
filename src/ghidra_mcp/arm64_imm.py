"""零拷贝 ARM64 拆分立即数（MOVZ/MOVN + MOVK）常量搜索引擎。"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import mmap
import re
import struct
import sys
from time import monotonic

from .memory_cache import (
    MappedBlockMeta, MemoryMirror, _format_hex_address, _is_overlay_block, _lease_mapping, _parse_hex_address,
)

MAX_UINT64, MAX_UINT32 = 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF
MIN_INT32, MIN_INT64 = -0x80000000, -0x8000000000000000
_HEX_RE, _HEX_ALPHA_RE = re.compile(r"^[0-9a-fA-F_]+$"), re.compile(r"[a-fA-F]")
_MOV_WIDE_MASK, _MOVN_BASE, _MOVZ_BASE, _MOVK_BASE = 0x7F800000, 0x12800000, 0x52800000, 0x72800000
_NEEDLE_OPC_BYTE3 = (0x52, 0x12, 0x72)  # 0:MOVZ, 1:MOVN, 2:MOVK
_LDR_LITERAL_MASK, _LDR_LITERAL_BASE = 0x3B000000, 0x18000000
_LS_UIMM_MASK, _LS_UIMM_BASE = 0x3B000000, 0x39000000
_MAX_HITS = 2048
_LITERAL_REACH_BYTES, _EXEC_SCAN_CHUNK_BYTES = 0x100000, 131_072
_ENCODING_KIND_ORDER = {"insn_imm": 0, "literal_pool": 1, "raw_data": 2}
_ADD_SUB_MNEMS = ("add", "adds", "sub", "subs")
# (size, v_bit, opc) -> (mnemonic, reg_prefix, scale)
_LS_UIMM_SPECS: dict[tuple[int, int, int], tuple[str, str, int]] = {
    (0, 0, 0): ("strb", "w", 0), (0, 0, 1): ("ldrb", "w", 0), (0, 0, 2): ("ldrsb", "x", 0), (0, 0, 3): ("ldrsb", "w", 0),
    (1, 0, 0): ("strh", "w", 1), (1, 0, 1): ("ldrh", "w", 1), (1, 0, 2): ("ldrsh", "x", 1), (1, 0, 3): ("ldrsh", "w", 1),
    (2, 0, 0): ("str", "w", 2), (2, 0, 1): ("ldr", "w", 2), (2, 0, 2): ("ldrsw", "x", 2),
    (3, 0, 0): ("str", "x", 3), (3, 0, 1): ("ldr", "x", 3),
    (0, 1, 0): ("str", "b", 0), (0, 1, 1): ("ldr", "b", 0), (0, 1, 2): ("str", "q", 4), (0, 1, 3): ("ldr", "q", 4),
    (1, 1, 0): ("str", "h", 1), (1, 1, 1): ("ldr", "h", 1), (2, 1, 0): ("str", "s", 2), (2, 1, 1): ("ldr", "s", 2),
    (3, 1, 0): ("str", "d", 3), (3, 1, 1): ("ldr", "d", 3),
}


@dataclass(frozen=True, slots=True)
class Arm64ImmMatch:
    address: str
    end_address: str
    start_offset: int
    register: str
    instructions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Arm64ConstantMatch:
    address: str
    end_address: str
    start_offset: int
    encoding_kind: str  # "insn_imm" | "literal_pool" | "raw_data"
    register: str | None = None
    instructions: tuple[str, ...] = ()
    pool_address: str | None = None
    width_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class ConstantScanSlice:
    base_address: int
    address_template: str
    buf: bytes | bytearray | mmap.mmap
    buf_start: int
    size: int
    is_exec: bool = True


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return val - (sign << 1) if val & sign else val


@contextmanager
def _iter_u32_words(
    buf: bytes | bytearray | mmap.mmap, start: int, end: int, *, big_endian: bool = False
) -> Iterator[object]:
    mv = words_mv = None
    try:
        if sys.byteorder == "little" and not big_endian:
            mv = memoryview(buf)[start:end]
            words_mv = mv.cast("I")
            yield words_mv
        else:
            fmt, unpack = (">I" if big_endian else "<I"), struct.unpack_from
            yield (unpack(fmt, buf, pos)[0] for pos in range(start, end, 4))
    finally:
        for v in (words_mv, mv):
            if v is not None:
                v.release()


def _iter_mirror_blocks(
    mirror: MemoryMirror, *, min_size: int = 1, allowed_ranges: set[tuple[int, int]] | None = None
) -> list[tuple[int, MappedBlockMeta]]:
    has_non_overlay = any(not _is_overlay_block(b) and b.size > 0 for b in mirror.blocks)
    return [
        (blk_start, blk)
        for blk in mirror.blocks
        if blk.size >= min_size
        and not (has_non_overlay and _is_overlay_block(blk))
        and (blk_start := _parse_hex_address(blk.start_text)) is not None
        and (allowed_ranges is None or (blk_start, blk.size) in allowed_ranges)
    ]


def parse_immediate_value(value: str | int) -> int:
    """解析 32/64 位无符号或有符号立即数（支持 int、负数、0x 前缀、纯十六进制串及十进制串）。"""
    if isinstance(value, bool):
        raise ValueError("value 不得为布尔值")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("value 不能为空")
        negative = text.startswith("-")
        if negative or text.startswith("+"):
            text = text[1:].strip()
        if not text or text.startswith(("+", "-")):
            raise ValueError(f"无法解析立即数：{value!r}")
        try:
            is_bare_hex = not text.lower().startswith(("0x", "0b", "0o")) and _HEX_RE.fullmatch(text) and (
                _HEX_ALPHA_RE.search(text) is not None or (len(text) > 1 and text.startswith("0"))
            )
            parsed = int(text, 16 if is_bare_hex else 0)
        except ValueError as exc:
            raise ValueError(f"无法解析立即数：{value!r}") from exc
        if negative:
            parsed = -parsed
    else:
        raise ValueError(f"不支持的立即数类型：{type(value).__name__}")
    if not MIN_INT64 <= parsed <= MAX_UINT64:
        raise ValueError(f"立即数超出 64 位范围 (-0x8000000000000000..0x{MAX_UINT64:x})：{value!r}")
    return parsed


def format_move_wide_insn(op: str, sf: int, rd: int, imm16: int, hw: int) -> str:
    reg = f"{'x' if sf else 'w'}{rd}"
    return f"{op} {reg}, #{imm16:#x}, lsl #{hw * 16}" if hw else f"{op} {reg}, #{imm16:#x}"


def _expand_target_variants(target: int) -> tuple[set[int], set[int], set[int]]:
    if target >= 0:
        return ({target}, set(), set())
    direct, cmn32, cmn64 = {target & MAX_UINT64}, set(), {(-target) & MAX_UINT64}
    if target >= MIN_INT32:
        direct.add(target & MAX_UINT32)
        cmn32.add((-target) & MAX_UINT32)
    return (direct, cmn32, cmn64)


def _decode_bitmask_imm(sf: int, n_bit: int, imms: int, immr: int) -> int | None:
    if sf == 0 and n_bit != 0:
        return None
    if n_bit:
        length = 6
    else:
        not_imms = (~imms) & 0x3F
        if not_imms == 0 or (length := not_imms.bit_length() - 1) < 1:
            return None
    levels = (1 << length) - 1
    if (s := imms & levels) == levels:
        return None
    r, esize, welem = immr & levels, 1 << length, (1 << (s + 1)) - 1
    elem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1) if r else welem
    result = 0
    for shift in range(0, 64 if sf else 32, esize):
        result |= elem << shift
    return result


def _decode_alu_imm_fold(word: int, rd: int) -> tuple[str, int, int, str] | None:
    if (word & 0x1F) != rd or ((word >> 5) & 0x1F) != rd:
        return None
    sf = (word >> 31) & 1
    reg = f"{'x' if sf else 'w'}{rd}"
    if (word & 0x1F800000) == 0x11000000:
        is_sub, s_bit, sh, imm12 = (word >> 30) & 1, (word >> 29) & 1, (word >> 22) & 1, (word >> 10) & 0xFFF
        mnem = _ADD_SUB_MNEMS[(is_sub << 1) | s_bit]
        return ("sub" if is_sub else "add", sf, (imm12 << 12) if sh else imm12, f"{mnem} {reg}, {reg}, #{imm12:#x}{', lsl #12' if sh else ''}")
    if (op_masked := word & 0x7F800000) in (0x32000000, 0x52000000):
        imm_val = _decode_bitmask_imm(sf, (word >> 22) & 1, (word >> 10) & 0x3F, (word >> 16) & 0x3F)
        if imm_val is not None:
            op_name = "orr" if op_masked == 0x32000000 else "eor"
            return (op_name, sf, imm_val, f"{op_name} {reg}, {reg}, #{imm_val:#x}")
    return None


def build_start_needles(target: int) -> list[tuple[bytes, int, int, int, int]]:
    """生成可能作为 `target` 构造起点的 (needle3, sf, kind, hw, imm16) 列表。"""
    direct, cmn32, cmn64 = _expand_target_variants(target)
    needles: list[tuple[bytes, int, int, int, int]] = []
    seen: set[tuple[int, int, int, int]] = set()

    def _add(sf: int, kind: int, hw: int, imm16: int) -> None:
        if (key := (sf, kind, hw, imm16)) not in seen:
            seen.add(key)
            n3 = bytes(((imm16 >> 3) & 0xFF, 0x80 | ((hw & 3) << 5) | ((imm16 >> 11) & 0x1F), _NEEDLE_OPC_BYTE3[kind] | (0x80 if sf else 0)))
            needles.append((n3, sf, kind, hw, imm16))

    for cand in sorted(direct | cmn32 | cmn64):
        lanes = tuple((cand >> (16 * i)) & 0xFFFF for i in range(4))
        is32 = cand <= MAX_UINT32
        sfs, hws = ((0, 1), (0, 1)) if is32 else ((1,), (0, 1, 2, 3))
        if cand == 0:
            for sf, cnt in ((0, 2), (1, 4)):
                for hw in range(cnt):
                    _add(sf, 0, hw, 0)
        else:
            for kind in (0, 2):
                for hw in hws:
                    if lanes[hw]:
                        for sf in sfs:
                            _add(sf, kind, hw, lanes[hw])
                if kind == 0 and is32 and lanes[0] >= 0xF001 and (hi_b := (lanes[1] + 1) & 0xFFFF):
                    for sf in (0, 1):
                        _add(sf, 0, 1, hi_b)
        movn_sf, all1 = (0 if is32 else 1), cand == (MAX_UINT32 if is32 else MAX_UINT64)
        for hw in hws:
            if all1 or lanes[hw] != 0xFFFF:
                _add(movn_sf, 1, hw, 0 if all1 else (~lanes[hw]) & 0xFFFF)
    return needles


def _is_control_flow(word: int) -> bool:
    return (
        (word & 0x7C000000) == 0x14000000  # B / BL
        or (word & 0xFF000000) == 0x54000000  # B.cond / BC.cond
        or (word & 0x7E000000) in (0x34000000, 0x36000000)  # CBZ/CBNZ, TBZ/TBNZ
        or (word & 0xFE000000) == 0xD6000000  # BR / BLR / RET / ERET / DRPS
        or (word & 0xFF000000) == 0xD4000000  # SVC / HVC / SMC / BRK / HLT
    )


def extra_gpr_writes(word: int) -> set[int]:
    """GPR writes missed by the compact decoder; may over-approximate."""
    rt, rn, rs, out = word & 0x1F, (word >> 5) & 0x1F, (word >> 16) & 0x1F, set()
    if (word & 0x3F200C00) == 0x38200000:  # LSE atomic
        out.add(rt)
    if (word & 0x3F200C00) == 0x19000000 and (word >> 22) & 3:  # LDAPUR*
        out.add(rt)
    if (word & 0x3F000000) == 0x08000000:  # exclusive / CAS
        out |= {rt, (word >> 10) & 0x1F, rs}
        if (word >> 21) & 1:  # CASP pair
            out |= {(rt + 1) & 0x1F, (rs + 1) & 0x1F}
    if (word & 0x3B200400) == 0x38000400:  # pre/post index
        out.add(rn)
    if (word & 0x3A000000) == 0x28000000 and (word >> 23) & 1:  # pair writeback
        out.add(rn)
    if (word & 0xBE800000) == 0x0C800000:  # LD1/ST1 post index
        out.add(rn)
    if (word & 0x7F20FC00) == 0x1E200000 or (word & 0x7F200000) == 0x1E000000:  # FP to GPR
        out.add(rt)
    if (word & 0xBFE0FC00) in (0x0E003C00, 0x0E002C00) or (word & 0xFFF00000) == 0xD5300000:
        out.add(rt)  # UMOV/SMOV, MRS
    return out


def _overwrites_gpr(word: int, rd: int) -> bool:
    if rd in extra_gpr_writes(word):
        return True
    if (word & 0x1C000000) == 0x10000000 or (word & 0x0E000000) == 0x0A000000:
        return (word & 0x1F) == rd
    if (word & 0x0A000000) != 0x08000000 or ((word >> 26) & 1):
        return False
    return (
        ((word & 0x3A000000) == 0x28000000 and bool((word >> 22) & 1) and ((word & 0x1F) == rd or ((word >> 10) & 0x1F) == rd))
        or ((word & 0x3B000000) == 0x18000000 and (word & 0x1F) == rd)
        or ((word & 0x3B000000) in (0x38000000, 0x39000000) and ((word >> 22) & 3) != 0 and (word & 0x1F) == rd)
        or ((word & 0x3F000000) == 0x08000000 and bool((word >> 22) & 1) and (word & 0x1F) == rd)
    )


def _trace_from_move_wide(
    buf: bytes | bytearray | mmap.mmap, *, insn_off: int, buf_start: int, buf_end: int,
    base_address: int, address_template: str, window: int, direct_targets: set[int],
    cmn_targets_32: set[int], cmn_targets_64: set[int], raw_hits: dict[int, Arm64ImmMatch],
) -> None:
    start_addr = base_address + (insn_off - buf_start)
    if start_addr in raw_hits or (start_addr & 3) != 0 or insn_off + 4 > buf_end:
        return
    unpack_u32 = struct.unpack_from
    word = unpack_u32("<I", buf, insn_off)[0]
    if (op_masked := word & _MOV_WIDE_MASK) not in (_MOVZ_BASE, _MOVN_BASE):
        return
    rd, sf, hw = word & 0x1F, (word >> 31) & 1, (word >> 21) & 3
    if rd == 31 or (sf == 0 and hw >= 2):
        return
    imm16, is_movn = (word >> 5) & 0xFFFF, op_masked == _MOVN_BASE
    val = (~(imm16 << (hw * 16))) & (MAX_UINT64 if sf else MAX_UINT32) if is_movn else (imm16 << (hw * 16))
    cur_sf, written_lanes, end_addr = sf, 1 << hw, start_addr
    seq_insns = [format_move_wide_insn("movn" if is_movn else "movz", sf, rd, imm16, hw)]
    cmn_match: tuple[int, list[str]] | None = None
    used_match: tuple[int, list[str]] | None = None
    has_cmn = bool(cmn_targets_32 or cmn_targets_64)

    for step in range(1, window + 1):
        if (next_off := insn_off + step * 4) + 4 > buf_end:
            break
        nw = unpack_u32("<I", buf, next_off)[0]
        if _is_control_flow(nw):
            break
        if (nw & _MOV_WIDE_MASK) == _MOVK_BASE and (nw & 0x1F) == rd:
            nsf, nhw = (nw >> 31) & 1, (nw >> 21) & 3
            if (nsf == 0 and nhw >= 2) or (written_lanes & (1 << nhw)):
                break
            nimm16, shift = (nw >> 5) & 0xFFFF, nhw * 16
            val = ((val if nsf else (val & MAX_UINT32)) & ~(0xFFFF << shift)) | (nimm16 << shift)
            cur_sf, written_lanes, end_addr = nsf, written_lanes | (1 << nhw), start_addr + step * 4
            seq_insns.append(format_move_wide_insn("movk", nsf, rd, nimm16, nhw))
            continue
        if (folded := _decode_alu_imm_fold(nw, rd)) is not None:
            fop, fsf, fimm, ftext = folded
            bv, mask = (val if fsf else (val & MAX_UINT32)), (MAX_UINT64 if fsf else MAX_UINT32)
            val = ((bv + fimm) if fop == "add" else (bv - fimm) if fop == "sub" else (bv | fimm) if fop == "orr" else (bv ^ fimm)) & mask
            cur_sf, end_addr = fsf, start_addr + step * 4
            seq_insns.append(ftext)
            continue
        if has_cmn and (nw & 0x7FE0FC1F) == 0x2B00001F:  # CMN shifted reg (LSL #0)
            rm, rn, csf = (nw >> 16) & 0x1F, (nw >> 5) & 0x1F, (nw >> 31) & 1
            if (rm == rd or rn == rd) and ((csf == 0 and val <= MAX_UINT32 and val in cmn_targets_32) or (csf == 1 and val in cmn_targets_64)):
                p = "x" if csf else "w"
                cmn_match = (start_addr + step * 4, [*seq_insns, f"cmn {p}{rn}, {p}{rm}"])
                break
        if used_match is None and val in direct_targets and (
            rd in ((nw >> 5) & 0x1F, (nw >> 16) & 0x1F)
            or ((nw & 0x1F) == rd and not _overwrites_gpr(nw, rd))
        ):
            used_match = (end_addr, list(seq_insns))
        if _overwrites_gpr(nw, rd):
            break

    hit_end, hit_insns = (end_addr, seq_insns) if val in direct_targets else (cmn_match or used_match or (None, None))
    if hit_end is not None and hit_insns is not None:
        raw_hits[start_addr] = Arm64ImmMatch(
            _format_hex_address(start_addr, address_template),
            _format_hex_address(hit_end, address_template),
            start_addr, f"{'x' if cur_sf else 'w'}{rd}", tuple(hit_insns),
        )


def _scan_standalone_immediates(
    buf: bytes | bytearray | mmap.mmap, *, buf_start: int, buf_end: int, base_address: int,
    address_template: str, target: int, raw_hits: dict[int, Arm64ImmMatch], max_hits: int = _MAX_HITS,
) -> None:
    if target == 0:
        return
    mag = abs(target)
    forms = ([(0, mag)] if mag <= 0xFFF else []) + ([(1, mag >> 12)] if (mag & 0xFFF) == 0 and (mag >> 12) <= 0xFFF else [])
    b3s, kind0 = ([(bits << 5) | 0x11 for bits in range(8)], 0) if target > 0 else ([0x31, 0xB1], 2)
    needles = list(dict.fromkeys(
        [
            (bytes((((sh << 6) | ((imm12 >> 6) & 0x3F)) & 0xFF, b3)), imm12, kind0)
            for sh, imm12 in forms for b3 in b3s
        ]
        + (
            [
                (bytes((((opc << 6) | ((imm12 >> 6) & 0x3F)) & 0xFF, (size << 6) | 0x39 | (v_bit << 2))), imm12, 1)
                for (size, v_bit, opc), (_, _, scale) in _LS_UIMM_SPECS.items()
                if (target & ((1 << scale) - 1)) == 0 and (imm12 := target >> scale) <= 0xFFF
            ]
            if 0 < target <= 0xFFF0 else []
        )
    ))

    unpack_u32, added = struct.unpack_from, 0
    for needle2, expected_imm12, kind in needles:
        if added >= max_hits:
            break
        pos = buf_start + 2
        while (hit_pos := buf.find(needle2, pos, buf_end)) >= 0:
            pos = hit_pos + 1
            insn_off = hit_pos - 2
            start_addr = base_address + (insn_off - buf_start)
            if (start_addr & 3) != 0 or insn_off + 4 > buf_end or start_addr in raw_hits:
                continue
            word = unpack_u32("<I", buf, insn_off)[0]
            if (imm12 := (word >> 10) & 0xFFF) != expected_imm12:
                continue
            if kind in (0, 2):
                if (word & 0x1F800000) != 0x11000000:
                    continue
                sf, is_sub, s_bit, sh = (word >> 31) & 1, (word >> 30) & 1, (word >> 29) & 1, (word >> 22) & 1
                rn, rd = (word >> 5) & 0x1F, word & 0x1F
                if kind == 2 and not (s_bit == 1 and is_sub == 0 and rd == 31):
                    continue
                rn_name = ("sp" if sf else "wsp") if rn == 31 else f"{'x' if sf else 'w'}{rn}"
                suffix = ", lsl #12" if sh else ""
                if s_bit and rd == 31:
                    reg_name, insn_text = rn_name, f"{'cmp' if is_sub else 'cmn'} {rn_name}, #{imm12:#x}{suffix}"
                else:
                    reg_name = ("sp" if sf else "wsp") if rd == 31 else f"{'x' if sf else 'w'}{rd}"
                    insn_text = f"{_ADD_SUB_MNEMS[(is_sub << 1) | s_bit]} {reg_name}, {rn_name}, #{imm12:#x}{suffix}"
            else:
                v_bit = (word >> 26) & 1
                if (word & _LS_UIMM_MASK) != _LS_UIMM_BASE or (spec := _LS_UIMM_SPECS.get(((word >> 30) & 3, v_bit, (word >> 22) & 3))) is None:
                    continue
                mnem, reg_prefix, scale = spec
                rn, rt = (word >> 5) & 0x1F, word & 0x1F
                reg_name = ("xzr" if reg_prefix == "x" else "wzr") if (v_bit == 0 and rt == 31) else f"{reg_prefix}{rt}"
                insn_text = f"{mnem} {reg_name}, [{'sp' if rn == 31 else f'x{rn}'}, #{imm12 << scale:#x}]"
            addr_text = _format_hex_address(start_addr, address_template)
            raw_hits[start_addr] = Arm64ImmMatch(addr_text, addr_text, start_addr, reg_name, (insn_text,))
            if (added := added + 1) >= max_hits:
                break


def scan_buffer_arm64_immediates(
    buf: bytes | bytearray | mmap.mmap, *, buf_start: int, buf_end: int, base_address: int,
    address_template: str, target: int, window: int = 8,
    needles: list[tuple[bytes, int, int, int, int]] | None = None,
) -> list[Arm64ImmMatch]:
    """零拷贝扫描 ``buf[buf_start:buf_end]`` 中构造 ``target`` 的 ARM64 立即数指令与序列。"""
    if buf_end - buf_start < 4:
        return []
    direct, cmn32, cmn64 = _expand_target_variants(target)
    active_needles = build_start_needles(target) if needles is None else needles
    unpack_u32, raw_hits = struct.unpack_from, {}

    def _trace(off: int) -> None:
        _trace_from_move_wide(
            buf, insn_off=off, buf_start=buf_start, buf_end=buf_end, base_address=base_address,
            address_template=address_template, window=window, direct_targets=direct,
            cmn_targets_32=cmn32, cmn_targets_64=cmn64, raw_hits=raw_hits,
        )

    for needle, _sf, kind, _hw, expected_imm16 in active_needles:
        pos = buf_start + 1
        while (hit_pos := buf.find(needle, pos, buf_end)) >= 0:
            pos = hit_pos + 1
            insn_off = hit_pos - 1
            start_addr = base_address + (insn_off - buf_start)
            if (start_addr & 3) != 0 or insn_off + 4 > buf_end:
                continue
            word = unpack_u32("<I", buf, insn_off)[0]
            if ((word >> 5) & 0xFFFF) != expected_imm16 or (rd := word & 0x1F) == 31:
                continue
            if kind != 2:
                _trace(insn_off)
            else:
                for back in range(1, window + 1):
                    if (prev_off := insn_off - back * 4) < buf_start:
                        break
                    pw = unpack_u32("<I", buf, prev_off)[0]
                    if _is_control_flow(pw):
                        break
                    pop, prd = pw & _MOV_WIDE_MASK, pw & 0x1F
                    if prd == rd and pop in (_MOVZ_BASE, _MOVN_BASE):
                        _trace(prev_off)
                        break
                    if (prd == rd and pop == _MOVK_BASE) or _decode_alu_imm_fold(pw, rd) is not None:
                        continue
                    if _overwrites_gpr(pw, rd):
                        break

    _scan_standalone_immediates(
        buf, buf_start=buf_start, buf_end=buf_end, base_address=base_address,
        address_template=address_template, target=target, raw_hits=raw_hits,
    )
    return list(raw_hits.values()) if len(raw_hits) <= 1 else [raw_hits[a] for a in sorted(raw_hits)]


def scan_mirror_arm64_immediates(
    mirror: MemoryMirror, target: int, *, window: int = 8,
    allowed_ranges: set[tuple[int, int]] | None = None,
) -> list[Arm64ImmMatch] | None:
    """在只读 mmap 镜像中零拷贝扫描 ARM64 拆分立即数；镜像不可用时返回 None。"""
    needles = build_start_needles(target)
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        results = [
            hit
            for blk_start, blk in _iter_mirror_blocks(mirror, min_size=4, allowed_ranges=allowed_ranges)
            for hit in scan_buffer_arm64_immediates(
                mm, buf_start=blk.file_offset, buf_end=blk.file_offset + blk.size,
                base_address=blk_start, address_template=blk.start_text,
                target=target, window=window, needles=needles,
            )
        ]
        results.sort(key=lambda item: item.start_offset)
        return results


def find_mirror_block_for(
    mirror: MemoryMirror, *, start_val: int, size: int, space_name: str = ""
) -> MappedBlockMeta | None:
    fallback: MappedBlockMeta | None = None
    for blk in mirror.blocks:
        if blk.size == size and _parse_hex_address(blk.start_text) == start_val:
            if space_name and blk.space_name == space_name:
                return blk
            fallback = fallback or blk
    return fallback


def _match_ldr_literal_value(
    word: int, raw_pool: bytes, target: int, *, big_endian: bool = False
) -> tuple[str, str] | None:
    opc, v_bit, rt = (word >> 30) & 3, (word >> 26) & 1, word & 0x1F
    e = ">" if big_endian else "<"
    if opc == 0 and len(raw_pool) >= 4 and MIN_INT32 <= target <= MAX_UINT32 and struct.unpack_from(f"{e}I", raw_pool, 0)[0] == (target & MAX_UINT32):
        return ("ldr", f"s{rt}" if v_bit else ("wzr" if rt == 31 else f"w{rt}"))
    if opc == 1 and len(raw_pool) >= 8 and struct.unpack_from(f"{e}Q", raw_pool, 0)[0] == (target & MAX_UINT64):
        return ("ldr", f"d{rt}" if v_bit else ("xzr" if rt == 31 else f"x{rt}"))
    if opc == 2 and v_bit == 0 and len(raw_pool) >= 4:
        s32 = struct.unpack_from(f"{e}i", raw_pool, 0)[0]
        if (MIN_INT32 <= target <= 0x7FFFFFFF and s32 == target) or (target > MAX_UINT32 and (s32 & MAX_UINT64) == target):
            return ("ldrsw", "xzr" if rt == 31 else f"x{rt}")
    if opc == 2 and v_bit == 1 and len(raw_pool) >= 16:
        in64 = (target & MAX_UINT64) in struct.unpack_from(f"{e}2Q", raw_pool, 0)
        in32 = MIN_INT32 <= target <= MAX_UINT32 and (target & MAX_UINT32) in struct.unpack_from(f"{e}4I", raw_pool, 0)
        if in64 or in32:
            return ("ldr", f"q{rt}")
    return None


def scan_slices_arm64_constants(
    slices: list[ConstantScanSlice], target: int, *, window: int = 8,
    include_immediates: bool = True, include_literal_loads: bool = True,
    include_raw_data: bool = True, align: int | None = None, big_endian: bool = False,
) -> list[Arm64ConstantMatch]:
    """在内存切片集合上搜索常量：指令立即数 (insn_imm)、PC 相对文字池加载 (literal_pool) 与对齐原始数据 (raw_data)。"""
    ordered = sorted((s for s in slices if s.size > 0), key=lambda item: item.base_address)
    if not ordered:
        return []
    starts = [s.base_address for s in ordered]
    results: list[Arm64ConstantMatch] = []
    insn_addrs: set[int] = set()
    if include_immediates and not big_endian:
        needles = build_start_needles(target)
        for slc in ordered:
            if slc.is_exec and slc.size >= 4:
                for hit in scan_buffer_arm64_immediates(
                    slc.buf, buf_start=slc.buf_start, buf_end=slc.buf_start + slc.size,
                    base_address=slc.base_address, address_template=slc.address_template,
                    target=target, window=window, needles=needles,
                ):
                    insn_addrs.add(hit.start_offset)
                    results.append(Arm64ConstantMatch(hit.address, hit.end_address, hit.start_offset, "insn_imm", hit.register, hit.instructions))

    if include_literal_loads or include_raw_data:
        endian, is32 = (">" if big_endian else "<"), (MIN_INT32 <= target <= MAX_UINT32)
        p_width = 4 if is32 else 8
        p_needle = struct.pack(f"{endian}{'I' if is32 else 'Q'}", target & (MAX_UINT32 if is32 else MAX_UINT64))
        eff_align = 4 if align is None else max(1, int(align))
        raw_hits: dict[int, Arm64ConstantMatch] = {}
        cand_labels: set[int] = set()
        for slc in ordered:
            s_start, s_end = slc.buf_start, slc.buf_start + slc.size
            pos = slc.buf.find(p_needle, s_start, s_end) if slc.size >= p_width else -1
            while pos >= 0:
                va = slc.base_address + (pos - s_start)
                if include_raw_data and (va % eff_align) == 0 and va not in raw_hits and len(raw_hits) < _MAX_HITS:
                    raw_hits[va] = Arm64ConstantMatch(
                        _format_hex_address(va, slc.address_template),
                        _format_hex_address(va + p_width - 1, slc.address_template),
                        va, "raw_data", width_bytes=p_width,
                    )
                if include_literal_loads and (va & 3) == 0 and len(cand_labels) < _MAX_HITS * 4:
                    cand_labels.update(cq for cq in (va, va - 4, va - 8, va - 12) if cq >= slc.base_address)
                pos = slc.buf.find(p_needle, pos + 1, s_end)
            if big_endian and is32 and include_literal_loads and slc.size >= 8:
                n64 = struct.pack(">Q", target & MAX_UINT64)
                pos = slc.buf.find(n64, s_start, s_end)
                while pos >= 0:
                    if ((va := slc.base_address + (pos - s_start)) & 3) == 0 and len(cand_labels) < _MAX_HITS * 4:
                        cand_labels.add(va)
                    pos = slc.buf.find(n64, pos + 1, s_end)

        if include_literal_loads and cand_labels:
            windows: list[tuple[int, int]] = []
            for lo, hi in sorted((max(0, lbl - _LITERAL_REACH_BYTES), lbl + _LITERAL_REACH_BYTES) for lbl in cand_labels):
                if windows and lo <= windows[-1][1]:
                    windows[-1] = (windows[-1][0], max(windows[-1][1], hi))
                else:
                    windows.append((lo, hi))
            lit_count = 0
            for slc in ordered:
                if not slc.is_exec or slc.size < 4 or lit_count >= _MAX_HITS:
                    continue
                slc_lo, slc_hi = slc.base_address, slc.base_address + slc.size
                for win_lo, win_hi in windows:
                    if win_hi <= slc_lo:
                        continue
                    if win_lo >= slc_hi or lit_count >= _MAX_HITS:
                        break
                    seg_va = max(slc_lo, win_lo) + ((-max(slc_lo, win_lo)) & 3)
                    if (seg_bytes := min(slc_hi, win_hi) - seg_va) < 4:
                        continue
                    f_start = slc.buf_start + (seg_va - slc_lo)
                    with _iter_u32_words(slc.buf, f_start, f_start + (seg_bytes & ~3), big_endian=big_endian) as seq:
                        for i, word in enumerate(seq):
                            if (word & _LDR_LITERAL_MASK) != _LDR_LITERAL_BASE:
                                continue
                            pc = seg_va + i * 4
                            label_va = (pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2)) & MAX_UINT64
                            if label_va not in cand_labels:
                                continue
                            opc, v_bit = (word >> 30) & 3, (word >> 26) & 1
                            need = 16 if (v_bit == 1 and opc == 2) else (8 if opc == 1 else 4)
                            idx = bisect_right(starts, label_va) - 1
                            if idx < 0 or (rel := label_va - ordered[idx].base_address) < 0 or rel + need > ordered[idx].size:
                                continue
                            pslc = ordered[idx]
                            raw_pool = bytes(pslc.buf[pslc.buf_start + rel : pslc.buf_start + rel + need])
                            if (matched := _match_ldr_literal_value(word, raw_pool, target, big_endian=big_endian)) is None:
                                continue
                            mnem, reg = matched
                            addr_text = _format_hex_address(pc, slc.address_template)
                            insn_addrs.add(pc)
                            results.append(Arm64ConstantMatch(
                                addr_text, addr_text, pc, "literal_pool", reg,
                                (f"{mnem} {reg}, 0x{label_va:x}",), _format_hex_address(label_va, pslc.address_template),
                            ))
                            if (lit_count := lit_count + 1) >= _MAX_HITS:
                                break
        if include_raw_data:
            results.extend(hit for va, hit in raw_hits.items() if va not in insn_addrs)

    results.sort(key=lambda item: (item.start_offset, _ENCODING_KIND_ORDER.get(item.encoding_kind, 9)))
    return results


def scan_mirror_arm64_constants(
    mirror: MemoryMirror, target: int, *, window: int = 8, include_immediates: bool = True,
    include_literal_loads: bool = True, include_raw_data: bool = True, align: int | None = None,
    exec_ranges: set[tuple[int, int]] | None = None, big_endian: bool = False,
) -> list[Arm64ConstantMatch] | None:
    """在只读 MemoryMirror 上零拷贝搜索常量（insn_imm + literal_pool + raw_data）。"""
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        slices = [
            ConstantScanSlice(s, b.start_text, mm, b.file_offset, b.size, exec_ranges is None or (s, b.size) in exec_ranges)
            for s, b in _iter_mirror_blocks(mirror, min_size=1)
        ]
        return scan_slices_arm64_constants(
            slices, target, window=window, include_immediates=include_immediates,
            include_literal_loads=include_literal_loads, include_raw_data=include_raw_data,
            align=align, big_endian=big_endian,
        )


def _match_short_pc_ref(word: int, pc: int, target_addr: int, target_aligned4: bool) -> str | None:
    if (word & 0x9F000000) == 0x10000000:  # ADR
        return "DATA" if pc + _sext((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21) == target_addr else None
    if not target_aligned4:
        return None
    if (word & 0x7C000000) == 0x14000000 and pc + (_sext(word & 0x03FFFFFF, 26) << 2) == target_addr:
        return "UNCONDITIONAL_CALL" if (word & 0x80000000) else "UNCONDITIONAL_JUMP"
    if (word & _LDR_LITERAL_MASK) == _LDR_LITERAL_BASE and not (((word >> 26) & 1) == 1 and ((word >> 30) & 3) == 3):
        if pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2) == target_addr:
            return "DATA"
    if ((word & 0xFF000000) == 0x54000000 or (word & 0x7E000000) == 0x34000000) and pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2) == target_addr:
        return "CONDITIONAL_JUMP"
    if (word & 0x7E000000) == 0x36000000 and pc + (_sext((word >> 5) & 0x3FFF, 14) << 2) == target_addr:
        return "CONDITIONAL_JUMP"
    return None


def scan_mirror_arm64_exec_refs_bounded(
    mirror: MemoryMirror, target_addr: int, *, exec_ranges: set[tuple[int, int]] | None = None,
    limit: int = 100, budget_seconds: float = 3.0,
) -> tuple[list[dict[str, object]], dict[str, object]] | None:
    """在只读 MemoryMirror 的可执行段中有界扫描指向 ``target_addr`` 的 ARM64 入向引用。"""
    t0 = monotonic()
    deadline = t0 + max(0.001, float(budget_seconds))
    with _lease_mapping(mirror) as mm:
        if mm is None or target_addr < 0:
            return None
        target_blocks = sorted(_iter_mirror_blocks(mirror, min_size=4, allowed_ranges=exec_ranges), key=lambda x: x[0])
        if not target_blocks:
            return None
        target_text = _format_hex_address(target_addr, target_blocks[0][1].start_text)
        target_page, target_aligned4 = target_addr & ~0xFFF, (target_addr & 3) == 0
        matches_by_pc: dict[int, dict[str, object]] = {}
        scanned_bytes = blocks_scanned = 0
        timed_out = limit_reached = False
        unpack_u32 = struct.unpack_from

        def _record(from_pc: int, tmpl: str, ref_type: str) -> bool:
            nonlocal limit_reached
            matches_by_pc.setdefault(from_pc, {
                "from": _format_hex_address(from_pc, tmpl), "to": target_text, "type": ref_type,
                "operand_index": -1, "primary": False, "direction": "to",
                "provenance": "mmap_arm64_scan", "source": "mmap_arm64_scan", "confidence": "inferred",
            })
            limit_reached = limit_reached or len(matches_by_pc) >= limit
            return limit_reached

        def _iter_anchor(n2: bytes, c_start: int, c_end: int, byte_off: int, blk_fs: int, blk_fe: int, va0: int) -> Iterator[tuple[int, int, int]]:
            pos = mm.find(n2, c_start + byte_off, c_end)
            while pos >= 0 and not limit_reached:
                off = pos - byte_off
                pos = mm.find(n2, pos + 1, c_end)
                if ((off - blk_fs) & 3) == 0 and off + 4 <= blk_fe:
                    yield off, unpack_u32("<I", mm, off)[0], va0 + (off - blk_fs)

        for blk_start, blk in target_blocks:
            if timed_out or limit_reached:
                break
            pad = (-blk_start) & 3
            if (avail := (blk.size - pad) & ~3) < 4:
                continue
            va0, blk_fs, tmpl = blk_start + pad, blk.file_offset + pad, blk.start_text
            blk_fe = blk_fs + avail
            blocks_scanned += 1
            for rel in range(0, avail, _EXEC_SCAN_CHUNK_BYTES):
                if scanned_bytes > 0 and monotonic() >= deadline:
                    timed_out = True
                    break
                c_len = min(_EXEC_SCAN_CHUNK_BYTES, avail - rel)
                c_fs, c_fe, c_va, c_ve = blk_fs + rel, blk_fs + rel + c_len, va0 + rel, va0 + rel + c_len
                scanned_bytes += c_len
                # A. ADRP Rd, target_page (+-4 GiB)
                imm_max, imm_min = (target_page - (c_va & ~0xFFF)) >> 12, (target_page - ((c_ve - 4) & ~0xFFF)) >> 12
                if not (imm_max < -(1 << 20) or imm_min >= (1 << 20)):
                    for hi16 in range(max(imm_min, -(1 << 20)) >> 5, (min(imm_max, (1 << 20) - 1) >> 5) + 1):
                        if limit_reached:
                            break
                        for insn_off, word, adrp_pc in _iter_anchor(bytes((hi16 & 0xFF, (hi16 >> 8) & 0xFF)), c_fs, c_fe, 1, blk_fs, blk_fe, va0):
                            if (word & 0x9F000000) != 0x90000000 or (rd := word & 0x1F) == 31:
                                continue
                            if ((adrp_pc & ~0xFFF) + (_sext((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21) << 12)) != target_page:
                                continue
                            for next_off in range(insn_off + 4, min(blk_fe, insn_off + 68), 4):
                                nw, use_pc = unpack_u32("<I", mm, next_off)[0], va0 + (next_off - blk_fs)
                                if (nw & 0xFF800000) == 0x91000000:
                                    if ((nw >> 5) & 0x1F) == rd and target_page + (((nw >> 10) & 0xFFF) << (12 if (nw & 0x00400000) else 0)) == target_addr and _record(use_pc, tmpl, "DATA"):
                                        break
                                    if (nw & 0x1F) == rd:
                                        break
                                elif (nw & _LS_UIMM_MASK) == _LS_UIMM_BASE:
                                    vb, opc = (nw >> 26) & 1, (nw >> 22) & 3
                                    if ((nw >> 5) & 0x1F) == rd and target_page + (((nw >> 10) & 0xFFF) << (4 if (vb and opc >= 2) else ((nw >> 30) & 3))) == target_addr and _record(use_pc, tmpl, "DATA"):
                                        break
                                    if vb == 0 and opc != 0 and (nw & 0x1F) == rd:
                                        break
                                elif _is_control_flow(nw) or _overwrites_gpr(nw, rd):
                                    break
                if limit_reached:
                    break
                # B. Within +-1 MiB; C. 1..128 MiB: 2-byte anchor for B/BL
                d_min, d_max = target_addr - (c_ve - 4), target_addr - c_va
                if not (d_max < -_LITERAL_REACH_BYTES or d_min > _LITERAL_REACH_BYTES):
                    with _iter_u32_words(mm, c_fs, c_fe) as seq:
                        for i, word in enumerate(seq):
                            if (rtype := _match_short_pc_ref(word, c_va + i * 4, target_addr, target_aligned4)) is not None and _record(c_va + i * 4, tmpl, rtype):
                                break
                elif target_aligned4 and not (d_max < -(1 << 27) or d_min >= (1 << 27)):
                    for hi10 in range(max(d_min, -(1 << 27)) >> 18, (min(d_max, (1 << 27) - 4) >> 18) + 1):
                        if limit_reached:
                            break
                        b2, b3_lo = hi10 & 0xFF, (hi10 >> 8) & 3
                        for opc_b, rtype in ((0x14 | b3_lo, "UNCONDITIONAL_JUMP"), (0x94 | b3_lo, "UNCONDITIONAL_CALL")):
                            if not limit_reached:
                                for _off, word, b_pc in _iter_anchor(bytes((b2, opc_b)), c_fs, c_fe, 2, blk_fs, blk_fe, va0):
                                    if b_pc + (_sext(word & 0x03FFFFFF, 26) << 2) == target_addr:
                                        _record(b_pc, tmpl, rtype)
                if limit_reached:
                    break

        return [matches_by_pc[k] for k in sorted(matches_by_pc)], {
            "source": "mmap_arm64_scan", "blocks_scanned": blocks_scanned, "scanned_bytes": scanned_bytes,
            "elapsed_seconds": round(monotonic() - t0, 4), "timed_out": timed_out,
            "complete": not (timed_out or limit_reached),
        }
