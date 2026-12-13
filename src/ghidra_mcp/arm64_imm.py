"""零拷贝 ARM64 拆分立即数（MOVZ/MOVN + MOVK）常量搜索引擎。"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import mmap
import re
import struct
import sys
from time import monotonic
from typing import Any

from .memory_cache import (
    MappedBlockMeta,
    MemoryMirror,
    _format_hex_address,
    _is_overlay_block,
    _lease_mapping,
    _parse_hex_address,
)

MAX_UINT64 = 0xFFFFFFFFFFFFFFFF
MAX_UINT32 = 0xFFFFFFFF
MIN_INT32 = -0x80000000
MIN_INT64 = -0x8000000000000000
_HEX_RE = re.compile(r"^[0-9a-fA-F_]+$")
_HEX_ALPHA_RE = re.compile(r"[a-fA-F]")

# ARM64 Move Wide (Immediate) opcodes (mask 0x7F800000)
_MOV_WIDE_MASK = 0x7F800000
_MOVN_BASE = 0x12800000
_MOVZ_BASE = 0x52800000
_MOVK_BASE = 0x72800000

# Needle kind tags in build_start_needles() tuples
_NEEDLE_MOVZ = 0
_NEEDLE_MOVN = 1
_NEEDLE_MOVK = 2

# ARM64 ADD/SUB (immediate): bits 28..23 == 100010 (0x11000000)
_ADD_SUB_IMM_MASK = 0x1F800000
_ADD_SUB_IMM_BASE = 0x11000000

# ARM64 Logical (immediate): bits 28..23 == 100100 (0x12000000)
# ORR: opc=01 (0x32000000 / 0xB2000000), EOR: opc=10 (0x52000000 / 0xD2000000)
_LOGICAL_IMM_MASK = 0x7F800000
_ORR_IMM_BASE = 0x32000000
_EOR_IMM_BASE = 0x52000000

# ARM64 CMN (shifted register, shift=LSL, imm6=0): ADDS WZR/XZR, Rn, Rm
# 32-bit: 0x2B00001F, 64-bit: 0xAB00001F
_CMN_SHIFTED_REG_MASK = 0x7FE0FC1F
_CMN_SHIFTED_REG_BASE = 0x2B00001F

# Standalone immediate scan safety cap per buffer (prevents runaway on common offsets like #0x8)
_MAX_STANDALONE_IMM_HITS = 2048
_MAX_RAW_DATA_HITS = 2048
_MAX_LITERAL_POOL_HITS = 2048

# ARM64 Load Register (literal): bits [29:27]=011, [25:24]=00 -> mask 0x3B000000, base 0x18000000
_LDR_LITERAL_MASK = 0x3B000000
_LDR_LITERAL_BASE = 0x18000000
_LITERAL_REACH_BYTES = 0x100000  # +-1 MiB signed imm19 << 2
_EXEC_SCAN_CHUNK_BYTES = 131_072  # 128 KiB cooperative chunk

_ENCODING_KIND_ORDER: dict[str, int] = {
    "insn_imm": 0,
    "literal_pool": 1,
    "raw_data": 2,
}

# ARM64 Load/Store Register (unsigned immediate):
# bits 29..27 == 111, bits 25..24 == 01 -> mask 0x3B000000, base 0x39000000
_LS_UIMM_MASK = 0x3B000000
_LS_UIMM_BASE = 0x39000000

# (size, v_bit, opc) -> (mnemonic, reg_prefix, scale)
_LS_UIMM_SPECS: dict[tuple[int, int, int], tuple[str, str, int]] = {
    # GPR (V=0)
    (0, 0, 0): ("strb", "w", 0),
    (0, 0, 1): ("ldrb", "w", 0),
    (0, 0, 2): ("ldrsb", "x", 0),
    (0, 0, 3): ("ldrsb", "w", 0),
    (1, 0, 0): ("strh", "w", 1),
    (1, 0, 1): ("ldrh", "w", 1),
    (1, 0, 2): ("ldrsh", "x", 1),
    (1, 0, 3): ("ldrsh", "w", 1),
    (2, 0, 0): ("str", "w", 2),
    (2, 0, 1): ("ldr", "w", 2),
    (2, 0, 2): ("ldrsw", "x", 2),
    (3, 0, 0): ("str", "x", 3),
    (3, 0, 1): ("ldr", "x", 3),
    # SIMD/FP (V=1)
    (0, 1, 0): ("str", "b", 0),
    (0, 1, 1): ("ldr", "b", 0),
    (0, 1, 2): ("str", "q", 4),
    (0, 1, 3): ("ldr", "q", 4),
    (1, 1, 0): ("str", "h", 1),
    (1, 1, 1): ("ldr", "h", 1),
    (2, 1, 0): ("str", "s", 2),
    (2, 1, 1): ("ldr", "s", 2),
    (3, 1, 0): ("str", "d", 3),
    (3, 1, 1): ("ldr", "d", 3),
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
        negative = False
        if text.startswith("-"):
            negative = True
            text = text[1:].strip()
        elif text.startswith("+"):
            text = text[1:].strip()
        if not text or text.startswith(("+", "-")):
            raise ValueError(f"无法解析立即数：{value!r}")
        lowered = text.lower()
        try:
            if lowered.startswith(("0x", "0b", "0o")):
                parsed = int(text, 0)
            elif _HEX_RE.fullmatch(text) and (
                _HEX_ALPHA_RE.search(text) is not None
                or (len(text) > 1 and text.startswith("0"))
            ):
                parsed = int(text, 16)
            else:
                parsed = int(text, 0)
        except ValueError as exc:
            raise ValueError(f"无法解析立即数：{value!r}") from exc
        if negative:
            parsed = -parsed
    else:
        raise ValueError(f"不支持的立即数类型：{type(value).__name__}")

    if not MIN_INT64 <= parsed <= MAX_UINT64:
        raise ValueError(
            f"立即数超出 64 位范围 (-0x8000000000000000..0x{MAX_UINT64:x})：{value!r}"
        )
    return parsed


def format_move_wide_insn(op: str, sf: int, rd: int, imm16: int, hw: int) -> str:
    reg = f"x{rd}" if sf else f"w{rd}"
    if hw:
        return f"{op} {reg}, #{imm16:#x}, lsl #{hw * 16}"
    return f"{op} {reg}, #{imm16:#x}"


def _make_needle3(sf: int, opc_byte3_base: int, hw: int, imm16: int) -> bytes:
    """构造小端 ARM64 Move Wide 指令的 [byte1, byte2, byte3] 精确 3 字节锚点。"""

    byte1 = (imm16 >> 3) & 0xFF
    byte2 = 0x80 | ((hw & 0x3) << 5) | ((imm16 >> 11) & 0x1F)
    byte3 = opc_byte3_base | (0x80 if sf else 0x00)
    return bytes((byte1, byte2, byte3))


def _expand_target_variants(
    target: int,
) -> tuple[set[int], set[int], set[int]]:
    """Expand *target* into ``(direct_targets, cmn_targets_32, cmn_targets_64)``.

    For non-negative targets, ``direct_targets = {target}`` with no CMN targets.
    For negative signed targets:
      - 32-bit two's complement ``target & 0xFFFFFFFF`` (if ``target >= MIN_INT32``)
      - 64-bit two's complement ``target & 0xFFFFFFFFFFFFFFFF``
      - Clang negated-constant CMN targets ``(-target) & 0xFFFFFFFF`` (32-bit, if
        ``target >= MIN_INT32``) and ``(-target) & 0xFFFFFFFFFFFFFFFF`` (64-bit).
    """

    if target >= 0:
        return ({target}, set(), set())

    direct_targets: set[int] = {target & MAX_UINT64}
    cmn_targets_32: set[int] = set()
    cmn_targets_64: set[int] = {(-target) & MAX_UINT64}
    if target >= MIN_INT32:
        direct_targets.add(target & MAX_UINT32)
        cmn_targets_32.add((-target) & MAX_UINT32)
    return (direct_targets, cmn_targets_32, cmn_targets_64)


def _decode_bitmask_imm(sf: int, n_bit: int, imms: int, immr: int) -> int | None:
    """Decode ARM64 logical immediate (N, imms, immr) into a 32- or 64-bit bitmask."""

    if sf == 0 and n_bit != 0:
        return None
    if n_bit:
        length = 6
    else:
        not_imms = (~imms) & 0x3F
        if not_imms == 0:
            return None
        length = not_imms.bit_length() - 1
        if length < 1:
            return None

    levels = (1 << length) - 1
    s = imms & levels
    if s == levels:
        return None
    r = immr & levels
    esize = 1 << length
    welem = (1 << (s + 1)) - 1
    if r:
        elem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1)
    else:
        elem = welem

    regsize = 64 if sf else 32
    result = 0
    for shift in range(0, regsize, esize):
        result |= elem << shift
    return result


def _decode_alu_imm_fold(word: int, rd: int) -> tuple[str, int, int, str] | None:
    """If *word* is an in-place ``ADD/SUB/ORR/EOR Rd, Rd, #imm``, return
    ``(op, sf, imm_val, formatted_insn)``; otherwise ``None``."""

    if (word & 0x1F) != rd or ((word >> 5) & 0x1F) != rd:
        return None
    sf = (word >> 31) & 1
    reg = f"x{rd}" if sf else f"w{rd}"

    if (word & _ADD_SUB_IMM_MASK) == _ADD_SUB_IMM_BASE:
        is_sub = (word >> 30) & 1
        s_bit = (word >> 29) & 1
        sh = (word >> 22) & 1
        imm12 = (word >> 10) & 0xFFF
        imm_val = (imm12 << 12) if sh else imm12
        mnem = ("subs" if s_bit else "sub") if is_sub else ("adds" if s_bit else "add")
        text = (
            f"{mnem} {reg}, {reg}, #{imm12:#x}, lsl #12"
            if sh
            else f"{mnem} {reg}, {reg}, #{imm12:#x}"
        )
        return ("sub" if is_sub else "add", sf, imm_val, text)

    op_masked = word & _LOGICAL_IMM_MASK
    if op_masked in (_ORR_IMM_BASE, _EOR_IMM_BASE):
        n_bit = (word >> 22) & 1
        immr = (word >> 16) & 0x3F
        imms = (word >> 10) & 0x3F
        imm_val = _decode_bitmask_imm(sf, n_bit, imms, immr)
        if imm_val is None:
            return None
        op_name = "orr" if op_masked == _ORR_IMM_BASE else "eor"
        return (op_name, sf, imm_val, f"{op_name} {reg}, {reg}, #{imm_val:#x}")

    return None


def _decode_cmn_shifted_reg(word: int, rd: int) -> tuple[int, str] | None:
    """If *word* is ``CMN <W|X>n, <W|X>m`` referencing *rd* (unshifted), return ``(sf, text)``."""

    if (word & _CMN_SHIFTED_REG_MASK) != _CMN_SHIFTED_REG_BASE:
        return None
    rm = (word >> 16) & 0x1F
    rn = (word >> 5) & 0x1F
    if rm != rd and rn != rd:
        return None
    sf = (word >> 31) & 1
    prefix = "x" if sf else "w"
    return (sf, f"cmn {prefix}{rn}, {prefix}{rm}")


def _append_needles_for_unsigned(
    target: int,
    needles: list[tuple[bytes, int, int, int, int]],
    seen: set[tuple[int, int, int, int]],
) -> None:
    lanes = tuple((target >> (16 * i)) & 0xFFFF for i in range(4))
    inv_lanes = tuple((~lane) & 0xFFFF for lane in lanes)

    def _add(sf: int, kind: int, hw: int, imm16: int) -> None:
        key = (sf, kind, hw, imm16)
        if key in seen:
            return
        seen.add(key)
        if kind == _NEEDLE_MOVN:
            base = 0x12
        elif kind == _NEEDLE_MOVK:
            base = 0x72
        else:
            base = 0x52
        needle = _make_needle3(sf, base, hw, imm16)
        needles.append((needle, sf, kind, hw, imm16))

    if target <= MAX_UINT32:
        # 32-bit MOVZ (sf=0) & 64-bit MOVZ (sf=1)
        if target == 0:
            _add(0, _NEEDLE_MOVZ, 0, 0)
            _add(0, _NEEDLE_MOVZ, 1, 0)
            for hw in range(4):
                _add(1, _NEEDLE_MOVZ, hw, 0)
        else:
            for hw in (0, 1):
                if lanes[hw] != 0:
                    _add(0, _NEEDLE_MOVZ, hw, lanes[hw])
                    _add(1, _NEEDLE_MOVZ, hw, lanes[hw])
            # Support 2-insn `MOVZ Rd, #(hi+1), lsl #16; SUB Rd, Rd, #imm12` when low lane borrows
            if lanes[0] >= 0xF001:
                hi_borrow = (lanes[1] + 1) & 0xFFFF
                if hi_borrow != 0:
                    _add(0, _NEEDLE_MOVZ, 1, hi_borrow)
                    _add(1, _NEEDLE_MOVZ, 1, hi_borrow)
            # MOVK anchors for folded `MOVZ Rd, #perturbed; MOVK Rd, #lane; ADD/SUB/EOR/ORR Rd, Rd, #imm`
            for hw in (0, 1):
                if lanes[hw] != 0:
                    _add(0, _NEEDLE_MOVK, hw, lanes[hw])
                    _add(1, _NEEDLE_MOVK, hw, lanes[hw])
        # 32-bit MOVN (sf=0): ~imm16 sets other lane to 0xFFFF (can be fixed by MOVK)
        if target == MAX_UINT32:
            _add(0, _NEEDLE_MOVN, 0, 0)
            _add(0, _NEEDLE_MOVN, 1, 0)
        else:
            for hw in (0, 1):
                if lanes[hw] != 0xFFFF:
                    _add(0, _NEEDLE_MOVN, hw, inv_lanes[hw])
    else:
        # 64-bit target (> 0xFFFFFFFF): 32-bit instructions zero upper 32 bits, so sf must be 1.
        for hw in range(4):
            if lanes[hw] != 0:
                _add(1, _NEEDLE_MOVZ, hw, lanes[hw])
                _add(1, _NEEDLE_MOVK, hw, lanes[hw])
        if target == MAX_UINT64:
            for hw in range(4):
                _add(1, _NEEDLE_MOVN, hw, 0)
        else:
            for hw in range(4):
                if lanes[hw] != 0xFFFF:
                    _add(1, _NEEDLE_MOVN, hw, inv_lanes[hw])


def build_start_needles(target: int) -> list[tuple[bytes, int, int, int, int]]:
    """生成可能作为 `target` 构造起点的 (needle3, sf, kind, hw, imm16) 列表。"""

    direct_targets, cmn_targets_32, cmn_targets_64 = _expand_target_variants(target)
    all_unsigned = sorted(direct_targets | cmn_targets_32 | cmn_targets_64)
    needles: list[tuple[bytes, int, int, int, int]] = []
    seen: set[tuple[int, int, int, int]] = set()
    for candidate in all_unsigned:
        _append_needles_for_unsigned(candidate, needles, seen)
    return needles


def _is_control_flow(word: int) -> bool:
    """判断 ARM64 指令是否为分支、调用、返回或异常指令。"""

    if (word & 0x7C000000) == 0x14000000:  # B / BL
        return True
    if (word & 0xFF000010) == 0x54000000:  # B.cond
        return True
    if (word & 0x7E000000) in (0x34000000, 0x36000000):  # CBZ/CBNZ, TBZ/TBNZ
        return True
    if (word & 0xFE000000) == 0xD6000000:  # BR / BLR / RET / ERET / DRPS
        return True
    if (word & 0xFF000000) == 0xD4000000:  # SVC / HVC / SMC / BRK / HLT
        return True
    return False


def _overwrites_gpr(word: int, rd: int) -> bool:
    """保守判断非 MOVK 指令是否改写了通用寄存器 rd（避免误判 STR/CMP/NOP）。"""

    # Data Processing - Immediate (ADR/ADRP, ADD/SUB imm, logical imm, MOVZ/MOVN, BFM, EXTR)
    if (word & 0x1C000000) == 0x10000000:
        return (word & 0x1F) == rd

    # Data Processing - Register (ADD/SUB reg, logical reg, CSEL, MUL/DIV, shifts)
    if (word & 0x0E000000) == 0x0A000000:
        return (word & 0x1F) == rd

    # Loads & Stores
    if (word & 0x0A000000) == 0x08000000:
        # SIMD/FP loads/stores have V=1 (bit 26) and do not write GPR Rd
        if (word >> 26) & 1:
            return False
        # Load/Store Pair (LDP has bit 22 == 1, writes Rt and Rt2)
        if (word & 0x3A000000) == 0x28000000:
            if (word >> 22) & 1:
                return (word & 0x1F) == rd or ((word >> 10) & 0x1F) == rd
            return False
        # Load Register (literal): LDR Wt/Xt/SW
        if (word & 0x3B000000) == 0x18000000:
            return (word & 0x1F) == rd
        # Load/Store Register (unsigned offset / pre / post / reg offset / unscaled)
        if (word & 0x3B000000) in (0x38000000, 0x39000000):
            # opc != 0 means load (LDR/LDRB/LDRH/LDRSW/LDRSH/LDRSB); opc == 0 is STR/STRB/STRH
            if ((word >> 22) & 0x3) != 0:
                return (word & 0x1F) == rd
            return False
        # Load/Store Exclusive / Atomic (bit 22 == 1 is load)
        if (word & 0x3F000000) == 0x08000000:
            if (word >> 22) & 1:
                return (word & 0x1F) == rd
            return False
    return False


def _trace_from_move_wide(
    buf: bytes | bytearray | mmap.mmap,
    *,
    insn_off: int,
    buf_start: int,
    buf_end: int,
    base_address: int,
    address_template: str,
    window: int,
    direct_targets: set[int],
    cmn_targets_32: set[int],
    cmn_targets_64: set[int],
    raw_hits: dict[int, Arm64ImmMatch],
) -> None:
    rel_off = insn_off - buf_start
    start_addr = base_address + rel_off
    if start_addr in raw_hits or (start_addr & 3) != 0 or insn_off + 4 > buf_end:
        return

    unpack_u32 = struct.unpack_from
    word = unpack_u32("<I", buf, insn_off)[0]
    op_masked = word & _MOV_WIDE_MASK
    if op_masked == _MOVZ_BASE:
        is_movn = False
    elif op_masked == _MOVN_BASE:
        is_movn = True
    else:
        return

    rd = word & 0x1F
    if rd == 31:
        return
    sf = (word >> 31) & 1
    hw = (word >> 21) & 0x3
    if sf == 0 and hw >= 2:
        return
    imm16 = (word >> 5) & 0xFFFF

    if is_movn:
        if sf:
            val = (~(imm16 << (hw * 16))) & MAX_UINT64
        else:
            val = (~(imm16 << (hw * 16))) & MAX_UINT32
        op_name = "movn"
    else:
        val = imm16 << (hw * 16)
        op_name = "movz"

    cur_sf = sf
    written_lanes = 1 << hw
    seq_insns = [format_move_wide_insn(op_name, sf, rd, imm16, hw)]
    end_addr = start_addr
    cmn_match: tuple[int, list[str]] | None = None
    has_cmn = bool(cmn_targets_32 or cmn_targets_64)

    # 向前追踪最多 window 条指令，合并后续对同一 rd 的 MOVK、常量折叠 ALU imm 及 CMN 比较
    for step in range(1, window + 1):
        next_off = insn_off + step * 4
        if next_off + 4 > buf_end:
            break
        next_word = unpack_u32("<I", buf, next_off)[0]
        if _is_control_flow(next_word):
            break

        next_op_masked = next_word & _MOV_WIDE_MASK
        if next_op_masked == _MOVK_BASE:
            next_rd = next_word & 0x1F
            if next_rd == rd:
                next_sf = (next_word >> 31) & 1
                next_hw = (next_word >> 21) & 0x3
                if next_sf == 0 and next_hw >= 2:
                    break
                if written_lanes & (1 << next_hw):
                    break
                next_imm16 = (next_word >> 5) & 0xFFFF
                shift = next_hw * 16
                if next_sf:
                    val = (val & ~(0xFFFF << shift)) | (next_imm16 << shift)
                else:
                    val = ((val & MAX_UINT32) & ~(0xFFFF << shift)) | (next_imm16 << shift)
                cur_sf = next_sf
                written_lanes |= 1 << next_hw
                end_addr = start_addr + step * 4
                seq_insns.append(
                    format_move_wide_insn("movk", next_sf, rd, next_imm16, next_hw)
                )
                continue

        folded = _decode_alu_imm_fold(next_word, rd)
        if folded is not None:
            fold_op, fold_sf, fold_imm, fold_text = folded
            mask = MAX_UINT64 if fold_sf else MAX_UINT32
            base_val = val if fold_sf else (val & MAX_UINT32)
            if fold_op == "add":
                val = (base_val + fold_imm) & mask
            elif fold_op == "sub":
                val = (base_val - fold_imm) & mask
            elif fold_op == "orr":
                val = (base_val | fold_imm) & mask
            else:
                val = (base_val ^ fold_imm) & mask
            cur_sf = fold_sf
            end_addr = start_addr + step * 4
            seq_insns.append(fold_text)
            continue

        if has_cmn:
            cmn_info = _decode_cmn_shifted_reg(next_word, rd)
            if cmn_info is not None:
                cmn_sf, cmn_text = cmn_info
                if (
                    (cmn_sf == 0 and val <= MAX_UINT32 and val in cmn_targets_32)
                    or (cmn_sf == 1 and val in cmn_targets_64)
                ):
                    cmn_match = (start_addr + step * 4, [*seq_insns, cmn_text])
                    break

        if _overwrites_gpr(next_word, rd):
            break

    if val in direct_targets:
        reg_name = f"x{rd}" if cur_sf else f"w{rd}"
        raw_hits[start_addr] = Arm64ImmMatch(
            address=_format_hex_address(start_addr, address_template),
            end_address=_format_hex_address(end_addr, address_template),
            start_offset=start_addr,
            register=reg_name,
            instructions=tuple(seq_insns),
        )
    elif cmn_match is not None:
        cmn_end_addr, cmn_insns = cmn_match
        reg_name = f"x{rd}" if cur_sf else f"w{rd}"
        raw_hits[start_addr] = Arm64ImmMatch(
            address=_format_hex_address(start_addr, address_template),
            end_address=_format_hex_address(cmn_end_addr, address_template),
            start_offset=start_addr,
            register=reg_name,
            instructions=tuple(cmn_insns),
        )


def _format_sp_or_gpr(sf: int, reg: int) -> str:
    if reg == 31:
        return "sp" if sf else "wsp"
    return f"x{reg}" if sf else f"w{reg}"


def _build_standalone_imm_needles(
    target: int,
) -> list[tuple[bytes, int, int]]:
    """Return ``(needle2, expected_imm12, kind_tag)`` for standalone ARM64 immediate encodings.

    ``kind_tag == 0``: ADD/SUB/ADDS/SUBS/CMP/CMN (immediate), matching ``imm12`` or ``imm12 << 12``.
    ``kind_tag == 1``: unsigned-offset LDR/STR, matching ``imm12 << scale``.
    ``kind_tag == 2``: CMN (immediate) for negative target ``-imm``.
    """

    needles: list[tuple[bytes, int, int]] = []
    seen: set[tuple[bytes, int, int]] = set()

    def _add(b2: int, b3: int, imm12: int, kind_tag: int) -> None:
        n2 = bytes((b2 & 0xFF, b3 & 0xFF))
        key = (n2, imm12, kind_tag)
        if key not in seen:
            seen.add(key)
            needles.append(key)

    if target > 0:
        # 1. ADD / ADDS / SUB / SUBS / CMP / CMN (immediate)
        add_sub_forms: list[tuple[int, int]] = []
        if target <= 0xFFF:
            add_sub_forms.append((0, target))
        if (target & 0xFFF) == 0 and (target >> 12) <= 0xFFF:
            add_sub_forms.append((1, target >> 12))
        for sh, imm12 in add_sub_forms:
            b2 = (sh << 6) | ((imm12 >> 6) & 0x3F)
            for sf in (0, 1):
                for is_sub in (0, 1):
                    for s_bit in (0, 1):
                        b3 = (sf << 7) | (is_sub << 6) | (s_bit << 5) | 0x11
                        _add(b2, b3, imm12, 0)

        # 2. Unsigned-offset LDR / STR (imm12 << scale)
        if target <= 0xFFF0:
            for (size, v_bit, opc), (_mnem, _prefix, scale) in _LS_UIMM_SPECS.items():
                if (target & ((1 << scale) - 1)) != 0:
                    continue
                imm12 = target >> scale
                if imm12 > 0xFFF:
                    continue
                b3 = (size << 6) | 0x39 | (v_bit << 2)
                b2 = (opc << 6) | ((imm12 >> 6) & 0x3F)
                _add(b2, b3, imm12, 1)
    elif target < 0:
        mag = -target
        cmn_forms: list[tuple[int, int]] = []
        if mag <= 0xFFF:
            cmn_forms.append((0, mag))
        if (mag & 0xFFF) == 0 and (mag >> 12) <= 0xFFF:
            cmn_forms.append((1, mag >> 12))
        for sh, imm12 in cmn_forms:
            b2 = (sh << 6) | ((imm12 >> 6) & 0x3F)
            for sf in (0, 1):
                # CMN is ADDS WZR/XZR, Rn, #imm: is_sub=0, s_bit=1
                b3 = (sf << 7) | (1 << 5) | 0x11
                _add(b2, b3, imm12, 2)

    return needles


def _scan_standalone_immediates(
    buf: bytes | bytearray | mmap.mmap,
    *,
    buf_start: int,
    buf_end: int,
    base_address: int,
    address_template: str,
    target: int,
    raw_hits: dict[int, Arm64ImmMatch],
    max_hits: int = _MAX_STANDALONE_IMM_HITS,
) -> None:
    """Scan ``buf[buf_start:buf_end]`` for standalone ARM64 ADD/SUB/CMP/CMN and LDR/STR immediates."""

    standalone_needles = _build_standalone_imm_needles(target)
    if not standalone_needles:
        return

    unpack_u32 = struct.unpack_from
    added = 0

    for needle2, expected_imm12, kind_tag in standalone_needles:
        if added >= max_hits:
            break
        search_pos = buf_start + 2
        while (hit_pos := buf.find(needle2, search_pos, buf_end)) >= 0:
            search_pos = hit_pos + 1
            insn_off = hit_pos - 2
            rel_off = insn_off - buf_start
            start_addr = base_address + rel_off
            if (start_addr & 3) != 0 or insn_off + 4 > buf_end:
                continue
            if start_addr in raw_hits:
                continue

            word = unpack_u32("<I", buf, insn_off)[0]
            imm12 = (word >> 10) & 0xFFF
            if imm12 != expected_imm12:
                continue

            if kind_tag in (0, 2):
                if (word & _ADD_SUB_IMM_MASK) != _ADD_SUB_IMM_BASE:
                    continue
                sf = (word >> 31) & 1
                is_sub = (word >> 30) & 1
                s_bit = (word >> 29) & 1
                sh = (word >> 22) & 1
                rn = (word >> 5) & 0x1F
                rd = word & 0x1F
                if kind_tag == 2 and not (s_bit == 1 and is_sub == 0 and rd == 31):
                    continue
                rn_name = _format_sp_or_gpr(sf, rn)
                shift_suffix = ", lsl #12" if sh else ""
                if s_bit and rd == 31:
                    mnem = "cmp" if is_sub else "cmn"
                    insn_text = f"{mnem} {rn_name}, #{imm12:#x}{shift_suffix}"
                    reg_name = rn_name
                else:
                    rd_name = _format_sp_or_gpr(sf, rd)
                    mnem = (
                        ("subs" if s_bit else "sub")
                        if is_sub
                        else ("adds" if s_bit else "add")
                    )
                    insn_text = f"{mnem} {rd_name}, {rn_name}, #{imm12:#x}{shift_suffix}"
                    reg_name = rd_name
            else:
                if (word & _LS_UIMM_MASK) != _LS_UIMM_BASE:
                    continue
                size = (word >> 30) & 0x3
                v_bit = (word >> 26) & 1
                opc = (word >> 22) & 0x3
                spec = _LS_UIMM_SPECS.get((size, v_bit, opc))
                if spec is None:
                    continue
                mnem, reg_prefix, scale = spec
                rn = (word >> 5) & 0x1F
                rt = word & 0x1F
                rn_name = "sp" if rn == 31 else f"x{rn}"
                if v_bit == 0 and rt == 31:
                    rt_name = "xzr" if reg_prefix == "x" else "wzr"
                else:
                    rt_name = f"{reg_prefix}{rt}"
                byte_off = imm12 << scale
                insn_text = f"{mnem} {rt_name}, [{rn_name}, #{byte_off:#x}]"
                reg_name = rt_name

            addr_text = _format_hex_address(start_addr, address_template)
            raw_hits[start_addr] = Arm64ImmMatch(
                address=addr_text,
                end_address=addr_text,
                start_offset=start_addr,
                register=reg_name,
                instructions=(insn_text,),
            )
            added += 1
            if added >= max_hits:
                break


def scan_buffer_arm64_immediates(
    buf: bytes | bytearray | mmap.mmap,
    *,
    buf_start: int,
    buf_end: int,
    base_address: int,
    address_template: str,
    target: int,
    window: int = 8,
    needles: list[tuple[bytes, int, int, int, int]] | None = None,
) -> list[Arm64ImmMatch]:
    """零拷贝扫描 ``buf[buf_start:buf_end]`` 中构造 ``target`` 的 ARM64 立即数指令与序列。"""

    if buf_end - buf_start < 4:
        return []
    direct_targets, cmn_targets_32, cmn_targets_64 = _expand_target_variants(target)
    active_needles = build_start_needles(target) if needles is None else needles

    unpack_u32 = struct.unpack_from
    raw_hits: dict[int, Arm64ImmMatch] = {}

    for needle, _sf, kind, _hw, expected_imm16 in active_needles:
        search_pos = buf_start + 1
        while (hit_pos := buf.find(needle, search_pos, buf_end)) >= 0:
            search_pos = hit_pos + 1
            insn_off = hit_pos - 1
            rel_off = insn_off - buf_start
            start_addr = base_address + rel_off
            if (start_addr & 3) != 0 or insn_off + 4 > buf_end:
                continue

            word = unpack_u32("<I", buf, insn_off)[0]
            if ((word >> 5) & 0xFFFF) != expected_imm16:
                continue
            rd = word & 0x1F
            if rd == 31:
                continue

            if kind != _NEEDLE_MOVK:
                _trace_from_move_wide(
                    buf,
                    insn_off=insn_off,
                    buf_start=buf_start,
                    buf_end=buf_end,
                    base_address=base_address,
                    address_template=address_template,
                    window=window,
                    direct_targets=direct_targets,
                    cmn_targets_32=cmn_targets_32,
                    cmn_targets_64=cmn_targets_64,
                    raw_hits=raw_hits,
                )
            else:
                # MOVK anchor: walk backward within window to locate the initiating MOVZ/MOVN
                for back in range(1, window + 1):
                    prev_off = insn_off - back * 4
                    if prev_off < buf_start:
                        break
                    prev_word = unpack_u32("<I", buf, prev_off)[0]
                    if _is_control_flow(prev_word):
                        break
                    prev_op = prev_word & _MOV_WIDE_MASK
                    prev_rd = prev_word & 0x1F
                    if prev_rd == rd and prev_op in (_MOVZ_BASE, _MOVN_BASE):
                        _trace_from_move_wide(
                            buf,
                            insn_off=prev_off,
                            buf_start=buf_start,
                            buf_end=buf_end,
                            base_address=base_address,
                            address_template=address_template,
                            window=window,
                            direct_targets=direct_targets,
                            cmn_targets_32=cmn_targets_32,
                            cmn_targets_64=cmn_targets_64,
                            raw_hits=raw_hits,
                        )
                        break
                    if prev_rd == rd and prev_op == _MOVK_BASE:
                        continue
                    if _decode_alu_imm_fold(prev_word, rd) is not None:
                        continue
                    if _overwrites_gpr(prev_word, rd):
                        break

    _scan_standalone_immediates(
        buf,
        buf_start=buf_start,
        buf_end=buf_end,
        base_address=base_address,
        address_template=address_template,
        target=target,
        raw_hits=raw_hits,
    )

    if len(raw_hits) <= 1:
        return list(raw_hits.values())
    return [raw_hits[addr] for addr in sorted(raw_hits)]


def scan_mirror_arm64_immediates(
    mirror: MemoryMirror,
    target: int,
    *,
    window: int = 8,
    allowed_ranges: set[tuple[int, int]] | None = None,
) -> list[Arm64ImmMatch] | None:
    """在只读 mmap 镜像中零拷贝扫描 ARM64 拆分立即数；镜像不可用时返回 None。"""

    needles = build_start_needles(target)
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
        results: list[Arm64ImmMatch] = []
        for blk in mirror.blocks:
            if blk.size < 4:
                continue
            if has_non_overlay and _is_overlay_block(blk):
                continue
            blk_start = _parse_hex_address(blk.start_text)
            if blk_start is None:
                continue
            if allowed_ranges is not None and (blk_start, blk.size) not in allowed_ranges:
                continue
            results.extend(
                scan_buffer_arm64_immediates(
                    mm,
                    buf_start=blk.file_offset,
                    buf_end=blk.file_offset + blk.size,
                    base_address=blk_start,
                    address_template=blk.start_text,
                    target=target,
                    window=window,
                    needles=needles,
                )
            )
        results.sort(key=lambda item: item.start_offset)
        return results


def find_mirror_block_for(
    mirror: MemoryMirror,
    *,
    start_val: int,
    size: int,
    space_name: str = "",
) -> MappedBlockMeta | None:
    """在 MemoryMirror 中定位与指定内存块对应的 MappedBlockMeta。"""

    fallback: MappedBlockMeta | None = None
    for blk in mirror.blocks:
        if blk.size != size:
            continue
        blk_start = _parse_hex_address(blk.start_text)
        if blk_start != start_val:
            continue
        if space_name and blk.space_name and blk.space_name == space_name:
            return blk
        if fallback is None:
            fallback = blk
    return fallback


@dataclass(frozen=True, slots=True)
class ConstantScanSlice:
    """单个已初始化内存切片视图，统一抽象 mmap 镜像块与回退内存块字节。"""

    base_address: int
    address_template: str
    buf: bytes | bytearray | mmap.mmap
    buf_start: int
    size: int
    is_exec: bool = True


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def _read_from_sorted_slices(
    slices: list[ConstantScanSlice],
    starts: list[int],
    va: int,
    nbytes: int,
) -> tuple[bytes, str] | None:
    idx = bisect_right(starts, va) - 1
    if idx < 0:
        return None
    slc = slices[idx]
    rel = va - slc.base_address
    if rel < 0 or rel + nbytes > slc.size:
        return None
    off = slc.buf_start + rel
    raw = slc.buf[off : off + nbytes]
    return (bytes(raw), slc.address_template)


def _match_ldr_literal_value(
    word: int,
    raw_pool: bytes,
    target: int,
    *,
    big_endian: bool = False,
) -> tuple[str, str] | None:
    """Verify if ARM64 ``LDR (literal)`` instruction *word* loading *raw_pool* yields *target*.

    Returns ``(mnemonic, reg_name)`` on match, or ``None``.
    """

    opc = (word >> 30) & 0x3
    v_bit = (word >> 26) & 0x1
    rt = word & 0x1F
    endian = ">" if big_endian else "<"

    if v_bit == 0:
        if opc == 0:  # LDR Wt, label
            if len(raw_pool) < 4 or not (MIN_INT32 <= target <= MAX_UINT32):
                return None
            u32 = struct.unpack_from(f"{endian}I", raw_pool, 0)[0]
            if u32 != (target & MAX_UINT32):
                return None
            return ("ldr", "wzr" if rt == 31 else f"w{rt}")
        if opc == 1:  # LDR Xt, label
            if len(raw_pool) < 8:
                return None
            u64 = struct.unpack_from(f"{endian}Q", raw_pool, 0)[0]
            if u64 != (target & MAX_UINT64):
                return None
            return ("ldr", "xzr" if rt == 31 else f"x{rt}")
        if opc == 2:  # LDRSW Xt, label
            if len(raw_pool) < 4:
                return None
            s32 = struct.unpack_from(f"{endian}i", raw_pool, 0)[0]
            sext64 = s32 & MAX_UINT64
            if not (
                (MIN_INT32 <= target <= 0x7FFFFFFF and s32 == target)
                or (target > MAX_UINT32 and sext64 == target)
            ):
                return None
            return ("ldrsw", "xzr" if rt == 31 else f"x{rt}")
        return None  # opc == 3 is PRFM (literal)

    # SIMD & FP (V = 1)
    if opc == 0:  # LDR St, label (32-bit)
        if len(raw_pool) < 4 or not (MIN_INT32 <= target <= MAX_UINT32):
            return None
        u32 = struct.unpack_from(f"{endian}I", raw_pool, 0)[0]
        if u32 != (target & MAX_UINT32):
            return None
        return ("ldr", f"s{rt}")
    if opc == 1:  # LDR Dt, label (64-bit)
        if len(raw_pool) < 8:
            return None
        u64 = struct.unpack_from(f"{endian}Q", raw_pool, 0)[0]
        if u64 != (target & MAX_UINT64):
            return None
        return ("ldr", f"d{rt}")
    if opc == 2:  # LDR Qt, label (128-bit)
        if len(raw_pool) < 16:
            return None
        lanes64 = struct.unpack_from(f"{endian}2Q", raw_pool, 0)
        if MIN_INT32 <= target <= MAX_UINT32:
            lanes32 = struct.unpack_from(f"{endian}4I", raw_pool, 0)
            if (target & MAX_UINT32) not in lanes32 and (target & MAX_UINT64) not in lanes64:
                return None
        else:
            if (target & MAX_UINT64) not in lanes64:
                return None
        return ("ldr", f"q{rt}")
    return None


def scan_slices_arm64_constants(
    slices: list[ConstantScanSlice],
    target: int,
    *,
    window: int = 8,
    include_immediates: bool = True,
    include_literal_loads: bool = True,
    include_raw_data: bool = True,
    align: int | None = None,
    big_endian: bool = False,
) -> list[Arm64ConstantMatch]:
    """在内存切片集合上搜索常量：指令立即数 (insn_imm)、PC 相对文字池加载 (literal_pool) 与对齐原始数据 (raw_data)。"""

    if not slices:
        return []

    ordered_slices = sorted(
        (s for s in slices if s.size > 0),
        key=lambda item: item.base_address,
    )
    if not ordered_slices:
        return []
    slice_starts = [s.base_address for s in ordered_slices]

    results: list[Arm64ConstantMatch] = []
    insn_addrs: set[int] = set()

    # 1. Instruction immediates (MOVZ/MOVN+MOVK, folded ALU imm, standalone ADD/SUB/CMP/CMN/LDR/STR)
    if include_immediates and not big_endian:
        needles = build_start_needles(target)
        for slc in ordered_slices:
            if not slc.is_exec or slc.size < 4:
                continue
            imm_hits = scan_buffer_arm64_immediates(
                slc.buf,
                buf_start=slc.buf_start,
                buf_end=slc.buf_start + slc.size,
                base_address=slc.base_address,
                address_template=slc.address_template,
                target=target,
                window=window,
                needles=needles,
            )
            for hit in imm_hits:
                insn_addrs.add(hit.start_offset)
                results.append(
                    Arm64ConstantMatch(
                        address=hit.address,
                        end_address=hit.end_address,
                        start_offset=hit.start_offset,
                        encoding_kind="insn_imm",
                        register=hit.register,
                        instructions=hit.instructions,
                    )
                )

    # 2. Initialized memory byte search -> raw_data & candidate literal-pool addresses
    if include_literal_loads or include_raw_data:
        endian = ">" if big_endian else "<"
        is_32bit_val = MIN_INT32 <= target <= MAX_UINT32
        primary_width = 4 if is_32bit_val else 8
        primary_needle = (
            struct.pack(f"{endian}I", target & MAX_UINT32)
            if is_32bit_val
            else struct.pack(f"{endian}Q", target & MAX_UINT64)
        )
        eff_align = 4 if align is None else max(1, int(align))

        raw_data_hits: dict[int, Arm64ConstantMatch] = {}
        candidate_labels: set[int] = set()

        for slc in ordered_slices:
            if slc.size < primary_width:
                continue
            s_start = slc.buf_start
            s_end = slc.buf_start + slc.size
            pos = slc.buf.find(primary_needle, s_start, s_end)
            while pos >= 0:
                rel = pos - s_start
                hit_va = slc.base_address + rel
                if include_raw_data and (hit_va % eff_align) == 0:
                    if hit_va not in raw_data_hits and len(raw_data_hits) < _MAX_RAW_DATA_HITS:
                        raw_data_hits[hit_va] = Arm64ConstantMatch(
                            address=_format_hex_address(hit_va, slc.address_template),
                            end_address=_format_hex_address(
                                hit_va + primary_width - 1, slc.address_template
                            ),
                            start_offset=hit_va,
                            encoding_kind="raw_data",
                            width_bytes=primary_width,
                        )
                if include_literal_loads and (hit_va & 3) == 0:
                    if len(candidate_labels) < _MAX_LITERAL_POOL_HITS * 4:
                        candidate_labels.add(hit_va)
                        # Support 128-bit LDR Qt, label where target sits in lane 1/2/3 (+4/+8/+12)
                        for lane_back in (4, 8, 12):
                            cand_q = hit_va - lane_back
                            if cand_q >= slc.base_address and (cand_q & 3) == 0:
                                candidate_labels.add(cand_q)
                pos = slc.buf.find(primary_needle, pos + 1, s_end)

            # Big-endian widened 64-bit literal pool slot for 32-bit target (upper 32 bits 0 or -1)
            if big_endian and is_32bit_val and include_literal_loads and slc.size >= 8:
                needle64_be = struct.pack(">Q", target & MAX_UINT64)
                pos64 = slc.buf.find(needle64_be, s_start, s_end)
                while pos64 >= 0:
                    hit_va64 = slc.base_address + (pos64 - s_start)
                    if (hit_va64 & 3) == 0 and len(candidate_labels) < _MAX_LITERAL_POOL_HITS * 4:
                        candidate_labels.add(hit_va64)
                    pos64 = slc.buf.find(needle64_be, pos64 + 1, s_end)

        # 3. ARM64 PC-relative literal pool loads (LDR Wt/Xt/LDRSW/St/Dt/Qt, label)
        if include_literal_loads and candidate_labels:
            windows = _merge_intervals(
                [
                    (max(0, lbl - _LITERAL_REACH_BYTES), lbl + _LITERAL_REACH_BYTES)
                    for lbl in candidate_labels
                ]
            )
            host_little = sys.byteorder == "little"
            lit_count = 0

            for slc in ordered_slices:
                if not slc.is_exec or slc.size < 4 or lit_count >= _MAX_LITERAL_POOL_HITS:
                    continue
                slc_lo = slc.base_address
                slc_hi = slc.base_address + slc.size
                for win_lo, win_hi in windows:
                    if win_hi <= slc_lo:
                        continue
                    if win_lo >= slc_hi:
                        break
                    seg_va_start = max(slc_lo, win_lo)
                    pad = (-seg_va_start) & 3
                    seg_va_start += pad
                    seg_va_end = min(slc_hi, win_hi)
                    seg_bytes = seg_va_end - seg_va_start
                    if seg_bytes < 4:
                        continue
                    seg_bytes -= seg_bytes % 4
                    file_start = slc.buf_start + (seg_va_start - slc_lo)
                    file_end = file_start + seg_bytes

                    mv = words_mv = None
                    try:
                        if host_little and not big_endian:
                            mv = memoryview(slc.buf)[file_start:file_end]
                            words_mv = mv.cast("I")
                            pc = seg_va_start
                            for word in words_mv:
                                if (word & _LDR_LITERAL_MASK) == _LDR_LITERAL_BASE:
                                    imm19 = (word >> 5) & 0x7FFFF
                                    if imm19 & 0x40000:
                                        imm19 -= 0x80000
                                    label_va = (pc + (imm19 << 2)) & MAX_UINT64
                                    if label_va in candidate_labels:
                                        opc = (word >> 30) & 0x3
                                        v_bit = (word >> 26) & 0x1
                                        need_len = (
                                            16
                                            if (v_bit == 1 and opc == 2)
                                            else (8 if opc == 1 else 4)
                                        )
                                        pool_read = _read_from_sorted_slices(
                                            ordered_slices, slice_starts, label_va, need_len
                                        )
                                        if pool_read is not None:
                                            raw_pool, pool_tmpl = pool_read
                                            matched = _match_ldr_literal_value(
                                                word, raw_pool, target, big_endian=False
                                            )
                                            if matched is not None:
                                                mnem, reg_name = matched
                                                addr_text = _format_hex_address(
                                                    pc, slc.address_template
                                                )
                                                pool_text = _format_hex_address(label_va, pool_tmpl)
                                                insn_addrs.add(pc)
                                                results.append(
                                                    Arm64ConstantMatch(
                                                        address=addr_text,
                                                        end_address=addr_text,
                                                        start_offset=pc,
                                                        encoding_kind="literal_pool",
                                                        register=reg_name,
                                                        instructions=(
                                                            f"{mnem} {reg_name}, 0x{label_va:x}",
                                                        ),
                                                        pool_address=pool_text,
                                                    )
                                                )
                                                lit_count += 1
                                                if lit_count >= _MAX_LITERAL_POOL_HITS:
                                                    break
                                pc += 4
                        else:
                            unpack_fmt = ">I" if big_endian else "<I"
                            for rel_off in range(0, seg_bytes, 4):
                                word = struct.unpack_from(unpack_fmt, slc.buf, file_start + rel_off)[0]
                                if (word & _LDR_LITERAL_MASK) != _LDR_LITERAL_BASE:
                                    continue
                                pc = seg_va_start + rel_off
                                imm19 = (word >> 5) & 0x7FFFF
                                if imm19 & 0x40000:
                                    imm19 -= 0x80000
                                label_va = (pc + (imm19 << 2)) & MAX_UINT64
                                if label_va not in candidate_labels:
                                    continue
                                opc = (word >> 30) & 0x3
                                v_bit = (word >> 26) & 0x1
                                need_len = (
                                    16 if (v_bit == 1 and opc == 2) else (8 if opc == 1 else 4)
                                )
                                pool_read = _read_from_sorted_slices(
                                    ordered_slices, slice_starts, label_va, need_len
                                )
                                if pool_read is None:
                                    continue
                                raw_pool, pool_tmpl = pool_read
                                matched = _match_ldr_literal_value(
                                    word, raw_pool, target, big_endian=big_endian
                                )
                                if matched is None:
                                    continue
                                mnem, reg_name = matched
                                addr_text = _format_hex_address(pc, slc.address_template)
                                pool_text = _format_hex_address(label_va, pool_tmpl)
                                insn_addrs.add(pc)
                                results.append(
                                    Arm64ConstantMatch(
                                        address=addr_text,
                                        end_address=addr_text,
                                        start_offset=pc,
                                        encoding_kind="literal_pool",
                                        register=reg_name,
                                        instructions=(f"{mnem} {reg_name}, 0x{label_va:x}",),
                                        pool_address=pool_text,
                                    )
                                )
                                lit_count += 1
                                if lit_count >= _MAX_LITERAL_POOL_HITS:
                                    break
                    finally:
                        if words_mv is not None:
                            words_mv.release()
                        if mv is not None:
                            mv.release()
                    if lit_count >= _MAX_LITERAL_POOL_HITS:
                        break

        if include_raw_data:
            for va, hit in raw_data_hits.items():
                if va not in insn_addrs:
                    results.append(hit)

    results.sort(key=lambda item: (item.start_offset, _ENCODING_KIND_ORDER.get(item.encoding_kind, 9)))
    return results


def scan_mirror_arm64_constants(
    mirror: MemoryMirror,
    target: int,
    *,
    window: int = 8,
    include_immediates: bool = True,
    include_literal_loads: bool = True,
    include_raw_data: bool = True,
    align: int | None = None,
    exec_ranges: set[tuple[int, int]] | None = None,
    big_endian: bool = False,
) -> list[Arm64ConstantMatch] | None:
    """在只读 MemoryMirror 上零拷贝搜索常量（insn_imm + literal_pool + raw_data）。"""

    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
        slices: list[ConstantScanSlice] = []
        for blk in mirror.blocks:
            if blk.size <= 0:
                continue
            if has_non_overlay and _is_overlay_block(blk):
                continue
            blk_start = _parse_hex_address(blk.start_text)
            if blk_start is None:
                continue
            is_exec = True if exec_ranges is None else ((blk_start, blk.size) in exec_ranges)
            slices.append(
                ConstantScanSlice(
                    base_address=blk_start,
                    address_template=blk.start_text,
                    buf=mm,
                    buf_start=blk.file_offset,
                    size=blk.size,
                    is_exec=is_exec,
                )
            )
        return scan_slices_arm64_constants(
            slices,
            target,
            window=window,
            include_immediates=include_immediates,
            include_literal_loads=include_literal_loads,
            include_raw_data=include_raw_data,
            align=align,
            big_endian=big_endian,
        )


def scan_mirror_arm64_exec_refs_bounded(
    mirror: MemoryMirror,
    target_addr: int,
    *,
    exec_ranges: set[tuple[int, int]] | None = None,
    limit: int = 100,
    budget_seconds: float = 3.0,
) -> tuple[list[dict[str, object]], dict[str, object]] | None:
    """在只读 MemoryMirror 的可执行段中有界扫描指向 ``target_addr`` 的 ARM64 入向引用。

    覆盖 ADRP+ADD/LDR/STR、ADR、B/BL、B.cond、CBZ/CBNZ、TBZ/TBNZ 与 LDR (literal)，
    通过 128 KiB 分块锚点与协作式单调时钟预算避免大二进制全表阻塞。
    """

    t0 = monotonic()
    deadline = t0 + max(0.001, float(budget_seconds))
    with _lease_mapping(mirror) as mm:
        if mm is None or target_addr < 0:
            return None
        has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
        target_blocks: list[tuple[int, MappedBlockMeta]] = []
        for blk in mirror.blocks:
            if blk.size < 4:
                continue
            if has_non_overlay and _is_overlay_block(blk):
                continue
            blk_start = _parse_hex_address(blk.start_text)
            if blk_start is None:
                continue
            if exec_ranges is not None and (blk_start, blk.size) not in exec_ranges:
                continue
            target_blocks.append((blk_start, blk))

        if not target_blocks:
            return None

        target_blocks.sort(key=lambda item: item[0])
        addr_template = target_blocks[0][1].start_text
        target_text = _format_hex_address(target_addr, addr_template)
        target_page = target_addr & ~0xFFF
        target_aligned4 = (target_addr & 3) == 0

        matches_by_pc: dict[int, dict[str, object]] = {}
        scanned_bytes = 0
        blocks_scanned = 0
        timed_out = False
        limit_reached = False
        unpack_u32 = struct.unpack_from
        host_little = sys.byteorder == "little"

        def _record_hit(from_pc: int, tmpl: str, ref_type: str) -> bool:
            if from_pc not in matches_by_pc:
                matches_by_pc[from_pc] = {
                    "from": _format_hex_address(from_pc, tmpl),
                    "to": target_text,
                    "type": ref_type,
                    "operand_index": -1,
                    "primary": False,
                    "direction": "to",
                    "provenance": "mmap_arm64_scan",
                    "source": "mmap_arm64_scan",
                    "confidence": "inferred",
                }
            return len(matches_by_pc) >= limit

        for blk_start, blk in target_blocks:
            if timed_out or limit_reached:
                break
            pad = (-blk_start) & 3
            aligned_va_start = blk_start + pad
            avail = blk.size - pad
            if avail < 4:
                continue
            avail -= avail % 4
            blk_file_start = blk.file_offset + pad
            blk_file_end = blk_file_start + avail
            blocks_scanned += 1
            tmpl = blk.start_text

            for rel_chunk in range(0, avail, _EXEC_SCAN_CHUNK_BYTES):
                if (scanned_bytes > 0) and monotonic() >= deadline:
                    timed_out = True
                    break
                c_file_start = blk_file_start + rel_chunk
                c_len = min(_EXEC_SCAN_CHUNK_BYTES, avail - rel_chunk)
                c_file_end = c_file_start + c_len
                c_va_start = aligned_va_start + rel_chunk
                c_va_end = c_va_start + c_len
                scanned_bytes += c_len

                # A. ADRP Rd, target_page (+-4 GiB): 2-byte (byte1, byte2) anchor per 128 KiB chunk
                p_first = c_va_start & ~0xFFF
                p_last = (c_va_end - 4) & ~0xFFF
                imm_max = (target_page - p_first) >> 12
                imm_min = (target_page - p_last) >> 12
                if not (imm_max < -(1 << 20) or imm_min >= (1 << 20)):
                    hi_min = max(imm_min, -(1 << 20)) >> 5
                    hi_max = min(imm_max, (1 << 20) - 1) >> 5
                    for hi16 in range(hi_min, hi_max + 1):
                        u16 = hi16 & 0xFFFF
                        n2 = bytes((u16 & 0xFF, (u16 >> 8) & 0xFF))
                        pos = mm.find(n2, c_file_start + 1, c_file_end)
                        while pos >= 0:
                            insn_off = pos - 1
                            pos = mm.find(n2, pos + 1, c_file_end)
                            if ((insn_off - blk_file_start) & 3) != 0 or insn_off + 4 > blk_file_end:
                                continue
                            word = unpack_u32("<I", mm, insn_off)[0]
                            if (word & 0x9F000000) != 0x90000000:
                                continue
                            rd = word & 0x1F
                            if rd == 31:
                                continue
                            imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
                            if imm21 & 0x100000:
                                imm21 -= 0x200000
                            adrp_pc = aligned_va_start + (insn_off - blk_file_start)
                            if ((adrp_pc & ~0xFFF) + (imm21 << 12)) != target_page:
                                continue
                            # Look ahead up to 16 instructions (safely crossing chunk boundary inside block)
                            max_step_off = min(blk_file_end, insn_off + 17 * 4)
                            for next_off in range(insn_off + 4, max_step_off, 4):
                                nw = unpack_u32("<I", mm, next_off)[0]
                                use_pc = aligned_va_start + (next_off - blk_file_start)
                                if (nw & 0xFF800000) == 0x91000000:  # ADD Xd, Xn, #imm12{, lsl #12}
                                    if ((nw >> 5) & 0x1F) == rd:
                                        imm = ((nw >> 10) & 0xFFF) << (
                                            12 if (nw & 0x00400000) else 0
                                        )
                                        if target_page + imm == target_addr:
                                            if _record_hit(use_pc, tmpl, "DATA"):
                                                limit_reached = True
                                                break
                                    if (nw & 0x1F) == rd:
                                        break
                                elif (nw & 0x3B000000) == 0x39000000:  # LDR/STR unsigned offset
                                    if ((nw >> 5) & 0x1F) == rd:
                                        sz = (nw >> 30) & 3
                                        vb = (nw >> 26) & 1
                                        opc = (nw >> 22) & 3
                                        scale = 4 if (vb and opc >= 2) else sz
                                        if target_page + (((nw >> 10) & 0xFFF) << scale) == target_addr:
                                            if _record_hit(use_pc, tmpl, "DATA"):
                                                limit_reached = True
                                                break
                                    if ((nw >> 26) & 1) == 0 and ((nw >> 22) & 3) != 0 and (nw & 0x1F) == rd:
                                        break
                                elif _is_control_flow(nw) or _overwrites_gpr(nw, rd):
                                    break
                            if limit_reached:
                                break
                        if limit_reached:
                            break
                if limit_reached:
                    break

                # B. Within +-1 MiB: single zero-copy word pass covers ADR, B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, LDR (literal)
                d_min = target_addr - (c_va_end - 4)
                d_max = target_addr - c_va_start
                if not (d_max < -_LITERAL_REACH_BYTES or d_min > _LITERAL_REACH_BYTES):
                    mv = words_mv = None
                    try:
                        if host_little:
                            mv = memoryview(mm)[c_file_start:c_file_end]
                            words_mv = mv.cast("I")
                            seq: Any = words_mv
                        else:
                            seq = (
                                unpack_u32("<I", mm, pos)[0]
                                for pos in range(c_file_start, c_file_end, 4)
                            )
                        pc = c_va_start
                        for word in seq:
                            top = word & 0x1F000000
                            if top == 0x10000000:  # ADR (op=0 -> bit 31 == 0)
                                if (word & 0x9F000000) == 0x10000000:
                                    imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
                                    if imm21 & 0x100000:
                                        imm21 -= 0x200000
                                    if pc + imm21 == target_addr:
                                        if _record_hit(pc, tmpl, "DATA"):
                                            limit_reached = True
                                            break
                            elif target_aligned4:
                                if (word & 0x7C000000) == 0x14000000:  # B / BL
                                    imm26 = word & 0x03FFFFFF
                                    if imm26 & 0x02000000:
                                        imm26 -= 0x04000000
                                    if pc + (imm26 << 2) == target_addr:
                                        rtype = (
                                            "UNCONDITIONAL_CALL"
                                            if (word & 0x80000000)
                                            else "UNCONDITIONAL_JUMP"
                                        )
                                        if _record_hit(pc, tmpl, rtype):
                                            limit_reached = True
                                            break
                                elif (word & _LDR_LITERAL_MASK) == _LDR_LITERAL_BASE:
                                    # Exclude unallocated V=1, opc=3
                                    if not (((word >> 26) & 1) == 1 and ((word >> 30) & 3) == 3):
                                        imm19 = (word >> 5) & 0x7FFFF
                                        if imm19 & 0x40000:
                                            imm19 -= 0x80000
                                        if pc + (imm19 << 2) == target_addr:
                                            if _record_hit(pc, tmpl, "DATA"):
                                                limit_reached = True
                                                break
                                elif (word & 0xFF000010) == 0x54000000 or (
                                    word & 0x7E000000
                                ) == 0x34000000:  # B.cond or CBZ/CBNZ
                                    imm19 = (word >> 5) & 0x7FFFF
                                    if imm19 & 0x40000:
                                        imm19 -= 0x80000
                                    if pc + (imm19 << 2) == target_addr:
                                        if _record_hit(pc, tmpl, "CONDITIONAL_JUMP"):
                                            limit_reached = True
                                            break
                                elif (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                                    imm14 = (word >> 5) & 0x3FFF
                                    if imm14 & 0x2000:
                                        imm14 -= 0x4000
                                    if pc + (imm14 << 2) == target_addr:
                                        if _record_hit(pc, tmpl, "CONDITIONAL_JUMP"):
                                            limit_reached = True
                                            break
                            pc += 4
                    finally:
                        if words_mv is not None:
                            words_mv.release()
                        if mv is not None:
                            mv.release()
                elif target_aligned4 and not (d_max < -(1 << 27) or d_min >= (1 << 27)):
                    # C. Between 1 MiB and 128 MiB: 2-byte (byte2, byte3) anchor for B / BL
                    hi_lo = max(d_min, -(1 << 27)) >> 18
                    hi_hi = min(d_max, (1 << 27) - 4) >> 18
                    for hi10 in range(hi_lo, hi_hi + 1):
                        u10 = hi10 & 0x3FF
                        b2 = u10 & 0xFF
                        b3_low = (u10 >> 8) & 0x3
                        for opc_byte, rtype in (
                            (0x14 | b3_low, "UNCONDITIONAL_JUMP"),
                            (0x94 | b3_low, "UNCONDITIONAL_CALL"),
                        ):
                            n2 = bytes((b2, opc_byte))
                            pos = mm.find(n2, c_file_start + 2, c_file_end)
                            while pos >= 0:
                                insn_off = pos - 2
                                pos = mm.find(n2, pos + 1, c_file_end)
                                if ((insn_off - blk_file_start) & 3) != 0 or insn_off + 4 > blk_file_end:
                                    continue
                                word = unpack_u32("<I", mm, insn_off)[0]
                                imm26 = word & 0x03FFFFFF
                                if imm26 & 0x02000000:
                                    imm26 -= 0x04000000
                                b_pc = aligned_va_start + (insn_off - blk_file_start)
                                if b_pc + (imm26 << 2) == target_addr:
                                    if _record_hit(b_pc, tmpl, rtype):
                                        limit_reached = True
                                        break
                            if limit_reached:
                                break
                        if limit_reached:
                            break
                if limit_reached:
                    break

        ordered_matches = [matches_by_pc[k] for k in sorted(matches_by_pc)]
        scan_meta: dict[str, object] = {
            "source": "mmap_arm64_scan",
            "blocks_scanned": blocks_scanned,
            "scanned_bytes": scanned_bytes,
            "elapsed_seconds": round(monotonic() - t0, 4),
            "timed_out": timed_out,
            "complete": not (timed_out or limit_reached),
        }
        return ordered_matches, scan_meta
