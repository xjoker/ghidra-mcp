"""Unit tests for intra-basic-block ARM64 constant-propagation engine (const_prop)."""

from __future__ import annotations

from pathlib import Path
import struct

import pytest

from ghidra_mcp.apihash_floss import crc32_hash, fnv1a_32, java_string_hashcode, murmur3_32
from ghidra_mcp.const_prop import (
    ComputedConstHit,
    ComputedConstIndex,
    scan_arm64_computed_constants,
)
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror

# ---------------------------------------------------------------------------
# Minimal ARM64 instruction encoders for test synthesis
# ---------------------------------------------------------------------------

XZR = 31
WZR = 31
SP = 31


def _pack(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def _movz(rd: int, imm16: int, hw: int = 0, sf: int = 0) -> int:
    return (sf << 31) | 0x52800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _movn(rd: int, imm16: int, hw: int = 0, sf: int = 0) -> int:
    return (sf << 31) | 0x12800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _movk(rd: int, imm16: int, hw: int = 0, sf: int = 0) -> int:
    return (sf << 31) | 0x72800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _add_imm(rd: int, rn: int, imm12: int, sh: int = 0, s: int = 0, sf: int = 0) -> int:
    return (
        (sf << 31)
        | (s << 29)
        | 0x11000000
        | ((sh & 1) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _sub_imm(rd: int, rn: int, imm12: int, sh: int = 0, s: int = 0, sf: int = 0) -> int:
    return (
        (sf << 31)
        | (1 << 30)
        | (s << 29)
        | 0x11000000
        | ((sh & 1) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _add_reg(
    rd: int, rn: int, rm: int, shift: int = 0, imm6: int = 0, s: int = 0, sf: int = 0
) -> int:
    return (
        (sf << 31)
        | (s << 29)
        | 0x0B000000
        | ((shift & 3) << 22)
        | ((rm & 0x1F) << 16)
        | ((imm6 & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _sub_reg(
    rd: int, rn: int, rm: int, shift: int = 0, imm6: int = 0, s: int = 0, sf: int = 0
) -> int:
    return (
        (sf << 31)
        | (1 << 30)
        | (s << 29)
        | 0x0B000000
        | ((shift & 3) << 22)
        | ((rm & 0x1F) << 16)
        | ((imm6 & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _cmp_reg(rn: int, rm: int, shift: int = 0, imm6: int = 0, sf: int = 0) -> int:
    return _sub_reg(XZR, rn, rm, shift=shift, imm6=imm6, s=1, sf=sf)


def _cmn_reg(rn: int, rm: int, shift: int = 0, imm6: int = 0, sf: int = 0) -> int:
    return _add_reg(XZR, rn, rm, shift=shift, imm6=imm6, s=1, sf=sf)


def _neg(rd: int, rm: int, sf: int = 0) -> int:
    return _sub_reg(rd, XZR, rm, sf=sf)


def _logic_reg(
    opc: int, rd: int, rn: int, rm: int, invert: int = 0, shift: int = 0, imm6: int = 0, sf: int = 0
) -> int:
    return (
        (sf << 31)
        | ((opc & 3) << 29)
        | 0x0A000000
        | ((shift & 3) << 22)
        | ((invert & 1) << 21)
        | ((rm & 0x1F) << 16)
        | ((imm6 & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _and_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(0, rd, rn, rm, invert=0, sf=sf)


def _bic_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(0, rd, rn, rm, invert=1, sf=sf)


def _orr_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(1, rd, rn, rm, invert=0, sf=sf)


def _orn_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(1, rd, rn, rm, invert=1, sf=sf)


def _eor_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(2, rd, rn, rm, invert=0, sf=sf)


def _eon_reg(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _logic_reg(2, rd, rn, rm, invert=1, sf=sf)


def _mov_reg(rd: int, rm: int, sf: int = 0) -> int:
    return _orr_reg(rd, XZR, rm, sf=sf)


def _mvn_reg(rd: int, rm: int, sf: int = 0) -> int:
    return _orn_reg(rd, XZR, rm, sf=sf)


def _logic_imm(opc: int, rd: int, rn: int, n_bit: int, immr: int, imms: int, sf: int = 0) -> int:
    return (
        (sf << 31)
        | ((opc & 3) << 29)
        | 0x12000000
        | ((n_bit & 1) << 22)
        | ((immr & 0x3F) << 16)
        | ((imms & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _ubfm(rd: int, rn: int, immr: int, imms: int, sf: int = 0) -> int:
    return (
        (sf << 31)
        | (2 << 29)
        | 0x13000000
        | (sf << 22)
        | ((immr & 0x3F) << 16)
        | ((imms & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _sbfm(rd: int, rn: int, immr: int, imms: int, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x13000000
        | (sf << 22)
        | ((immr & 0x3F) << 16)
        | ((imms & 0x3F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _lsl_imm(rd: int, rn: int, shift: int, sf: int = 0) -> int:
    width = 64 if sf else 32
    immr = (-shift) % width
    imms = width - 1 - shift
    return _ubfm(rd, rn, immr, imms, sf=sf)


def _lsr_imm(rd: int, rn: int, shift: int, sf: int = 0) -> int:
    width = 64 if sf else 32
    return _ubfm(rd, rn, shift, width - 1, sf=sf)


def _asr_imm(rd: int, rn: int, shift: int, sf: int = 0) -> int:
    width = 64 if sf else 32
    return _sbfm(rd, rn, shift, width - 1, sf=sf)


def _shift_var(op2: int, rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x1AC02000
        | ((rm & 0x1F) << 16)
        | ((op2 & 3) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _madd(rd: int, rn: int, rm: int, ra: int, o0: int = 0, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x1B000000
        | ((rm & 0x1F) << 16)
        | ((o0 & 1) << 15)
        | ((ra & 0x1F) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _mul(rd: int, rn: int, rm: int, sf: int = 0) -> int:
    return _madd(rd, rn, rm, XZR, o0=0, sf=sf)


def _csel_family(op: int, o2: int, rd: int, rn: int, rm: int, cond: int = 0, sf: int = 0) -> int:
    return (
        (sf << 31)
        | ((op & 1) << 30)
        | 0x1A800000
        | ((rm & 0x1F) << 16)
        | ((cond & 0xF) << 12)
        | ((o2 & 1) << 10)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _bl(rel_insns: int = 4) -> int:
    return 0x94000000 | (rel_insns & 0x03FFFFFF)


def _blr(rn: int) -> int:
    return 0xD63F0000 | ((rn & 0x1F) << 5)


def _b(rel_insns: int) -> int:
    return 0x14000000 | (rel_insns & 0x03FFFFFF)


def _b_cond(rel_insns: int, cond: int = 0) -> int:
    return 0x54000000 | ((rel_insns & 0x7FFFF) << 5) | (cond & 0xF)


def _ldr_uoff(rt: int, rn: int, imm12: int = 0, sf: int = 0) -> int:
    # LDR Wt/Xt, [Xn, #pimm]
    size = 3 if sf else 2
    return (size << 30) | 0x39400000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _str_uoff(rt: int, rn: int, imm12: int = 0, sf: int = 0) -> int:
    # STR Wt/Xt, [Xn, #pimm]
    size = 3 if sf else 2
    return (size << 30) | 0x39000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _load_u32_movz_movk(rd: int, val: int) -> list[int]:
    u32 = val & 0xFFFFFFFF
    return [_movz(rd, u32 & 0xFFFF, hw=0), _movk(rd, (u32 >> 16) & 0xFFFF, hw=1)]


# ---------------------------------------------------------------------------
# Core tests
# ---------------------------------------------------------------------------


def test_multi_instruction_synthesis_of_target_constants() -> None:
    """Synthesize 1982589295 (0x762BE96F) and -776187529 (0xD1BC5177) via MOVZ+EOR+ADD+LSL."""

    # Target 1: 1982589295 == 0x762BE96F
    # Build via:
    #   w8 = 0x3B15 << 17  (= 0x762A0000)
    #   w9 = 0x10000 + 0xE000 (= 0x1E000)
    #   w8 = w8 + w9        (= 0x762BE000)
    #   w10 = 0x0555
    #   w11 = 0x0C3A
    #   w10 = w10 ^ w11     (= 0x096F)
    #   w8 = w8 + w10       (= 0x762BE96F == 1982589295)
    #   cmp w0, w8
    #
    # Target 2: -776187529 == 0xD1BC5177 (u32)
    # Build via:
    #   w12 = (0x68DE << 17) (= 0xD1BC0000)
    #   w13 = 0x5177 ^ 0x1234 (= 0x4343)
    #   w14 = 0x1234
    #   w13 = w13 ^ w14       (= 0x5177)
    #   w12 = w12 + w13       (= 0xD1BC5177 == -776187529)
    #   subs w15, w0, w12
    code = _pack(
        _movz(8, 0x3B15),
        _lsl_imm(8, 8, 17),
        _movz(9, 0x1, hw=1),
        _add_imm(9, 9, 0xE, sh=1),
        _add_reg(8, 8, 9),
        _movz(10, 0x0555),
        _movz(11, 0x0C3A),
        _eor_reg(10, 10, 11),
        _add_reg(8, 8, 10),
        _cmp_reg(0, 8),  # pc = 0x1000 + 9*4 = 0x1024
        _movz(12, 0x68DE),
        _lsl_imm(12, 12, 17),
        _movz(13, 0x5177 ^ 0x1234),
        _movz(14, 0x1234),
        _eor_reg(13, 13, 14),
        _add_reg(12, 12, 13),
        _sub_reg(15, 0, 12, s=1),  # pc = 0x1000 + 16*4 = 0x1040
    )

    hits = scan_arm64_computed_constants(code, base_address=0x1000)
    index = ComputedConstIndex(hits)

    h1 = index.query(1982589295)
    assert len(h1) == 1
    assert h1[0].value == 0x762BE96F
    assert h1[0].signed_value == 1982589295
    assert h1[0].address == 0x1024
    assert h1[0].sink_kind == "cmp"
    assert h1[0].register == "w8"
    assert h1[0].chain_addresses[0] == 0x1000
    assert 0x1020 in h1[0].chain_addresses  # final ADD w8, w8, w10

    # Query -776187529 by signed negative int, unsigned u32, and hex string
    h2_signed = index.query(-776187529)
    h2_u32 = index.query(0xD1BC5177)
    h2_str = index.query("-776187529")
    assert len(h2_signed) == 1
    assert h2_signed == h2_u32 == h2_str
    assert h2_signed[0].address == 0x1040
    assert h2_signed[0].sink_kind == "subs"
    assert h2_signed[0].register == "w12"
    assert h2_signed[0].signed_value == -776187529


def test_cmn_negative_matching() -> None:
    """Clang emits MOVZ/MOVK +776187529 followed by CMN W0, W8 to compare against -776187529."""

    pos = 776187529  # 0x2E43AE89
    code = _pack(
        *_load_u32_movz_movk(8, pos),
        _cmn_reg(0, 8),  # pc = 0x2008: tests w0 + w8 == 0  <=>  w0 == -776187529
    )

    index = ComputedConstIndex.from_scan(code, base_address=0x2000)

    neg_hits = index.query(-776187529)
    assert len(neg_hits) == 1
    assert neg_hits[0].value == 0xD1BC5177
    assert neg_hits[0].signed_value == -776187529
    assert neg_hits[0].sink_kind == "cmn"
    assert neg_hits[0].negated is True
    assert neg_hits[0].address == 0x2008
    assert neg_hits[0].chain_addresses == (0x2000, 0x2004)

    # Unsigned u32 query also finds the negated CMN hit
    assert index.query(0xD1BC5177) == neg_hits

    # Positive query finds the direct CMN operand hit
    pos_hits = index.query(776187529)
    assert len(pos_hits) == 1
    assert pos_hits[0].negated is False
    assert pos_hits[0].value == 0x2E43AE89


def test_bl_and_blr_argument_sampling_and_reset() -> None:
    """BL/BLR sample W0..W7/X0..X7, ignore W8+, and clear all tracked registers afterward."""

    code = _pack(
        *_load_u32_movz_movk(0, 0xCAFEBABE),
        _movz(2, 0x1337),
        _movz(9, 0x9999),  # not an argument register
        _bl(16),  # pc = 0x3010 -> samples w0, w2 only, then clears regs
        _cmp_reg(1, 0),  # w0 was cleared by BL -> must NOT emit a hit
        _cmp_reg(1, 9),  # w9 was cleared by BL -> must NOT emit a hit
        _movz(7, 0x4242, sf=1),
        _blr(16),  # pc = 0x3020 -> samples x7
    )

    hits = scan_arm64_computed_constants(code, base_address=0x3000)
    assert [(h.address, h.sink_kind, h.register, h.value) for h in hits] == [
        (0x3010, "bl", "w0", 0xCAFEBABE),
        (0x3010, "bl", "w2", 0x1337),
        (0x3020, "blr", "x7", 0x4242),
    ]


def test_branch_and_label_boundary_reset() -> None:
    """Control-flow instructions AND branch targets (join labels) clear tracked registers."""

    # Layout (base=0x4000):
    # 0x4000: movz w8, #0x1111
    # 0x4004: b.eq +3 (target = 0x4010)  -> clears regs after branch AND marks 0x4010 as label
    # 0x4008: movz w9, #0x2222
    # 0x400C: cmp  w0, w9                -> HIT (w9 = 0x2222 in block 2)
    # 0x4010: cmp  w0, w9                -> 0x4010 is a branch target label -> w9 MUST be cleared!
    # 0x4014: cmp  w0, w8                -> w8 cleared at 0x4004 -> NO hit
    code = _pack(
        _movz(8, 0x1111),
        _b_cond(3, cond=0),
        _movz(9, 0x2222),
        _cmp_reg(0, 9),
        _cmp_reg(0, 9),
        _cmp_reg(0, 8),
    )

    hits = scan_arm64_computed_constants(code, base_address=0x4000)
    assert len(hits) == 1
    assert hits[0].address == 0x400C
    assert hits[0].value == 0x2222
    assert hits[0].register == "w9"


def test_loads_clear_dest_reg_while_stores_preserve() -> None:
    """LDR clears only its destination reg; STR preserves tracked registers."""

    code = _pack(
        _movz(8, 0x1234),
        _movz(9, 0x5678),
        _str_uoff(8, SP, imm12=0),  # store w8 to [sp] -> preserves w8 & w9
        _ldr_uoff(8, SP, imm12=1),  # load w8 from [sp, #4] -> clears w8 only
        _cmp_reg(0, 8),  # w8 cleared -> NO hit
        _cmp_reg(0, 9),  # w9 still tracked -> HIT
    )

    hits = scan_arm64_computed_constants(code, base_address=0x5000)
    assert len(hits) == 1
    assert hits[0].register == "w9"
    assert hits[0].value == 0x5678


def test_alu_bitops_shifts_mul_neg_mvn_and_csel() -> None:
    """Exercise MOVN, NEG, MVN, BIC/ORN/EON, logical imm, LSLV/LSRV/ASRV, ASR/LSR imm, MUL/MADD/MSUB, CSEL/CSNEG."""

    # Logical immediate encoding for 32-bit 0x0000FFFF: sf=0, N=0, immr=0, imms=15
    code = _pack(
        _movn(1, 0x00FF),  # w1 = ~0xFF = 0xFFFFFF00
        _logic_imm(0, 1, 1, n_bit=0, immr=0, imms=15),  # AND w1, w1, #0xFFFF -> 0xFF00
        _mvn_reg(2, 1),  # w2 = ~0xFF00 = 0xFFFF00FF
        _neg(3, 1),  # w3 = -0xFF00 & 0xFFFFFFFF = 0xFFFF0100
        _bic_reg(4, 2, 3),  # w4 = 0xFFFF00FF & ~0xFFFF0100 = 0x000000FF
        _movz(5, 3),  # w5 = 3
        _mul(6, 4, 5),  # w6 = 0xFF * 3 = 0x2FD (765)
        _madd(6, 6, 5, 4, o0=0),  # w6 = 765 * 3 + 255 = 2550 (0x9F6)
        _madd(7, 5, 5, 6, o0=1),  # MSUB: w7 = 2550 - 9 = 2541 (0x9ED)
        _movz(10, 2),
        _shift_var(0, 11, 7, 10),  # LSLV w11, w7, w10 -> 2541 << 2 = 10164
        _lsr_imm(11, 11, 1),  # LSR w11, w11, #1 -> 5082
        _movn(12, 0xF),  # w12 = -16 (0xFFFFFFF0)
        _asr_imm(12, 12, 2),  # ASR w12, w12, #2 -> -4 (0xFFFFFFFC)
        _csel_family(0, 0, 13, 11, 12, cond=0),  # CSEL w13, w11, w12, eq
        _csel_family(1, 1, 14, 0, 11, cond=1),  # CSNEG w14, w0, w11, ne -> samples 5082 and -5082
        _cmp_reg(0, 13),  # w13 cleared by CSEL -> NO hit
    )

    index = ComputedConstIndex.from_scan(code, base_address=0x6000)

    csel_pos = index.query(5082)
    assert any(h.sink_kind == "csel" and h.register == "w11" for h in csel_pos)
    assert any(h.sink_kind == "csneg" and h.register == "w11" and not h.negated for h in csel_pos)

    csel_neg = index.query(-4)
    assert len(csel_neg) == 1
    assert csel_neg[0].sink_kind == "csel"
    assert csel_neg[0].register == "w12"

    csneg_neg = index.query(-5082)
    assert len(csneg_neg) == 1
    assert csneg_neg[0].sink_kind == "csneg"
    assert csneg_neg[0].negated is True

    # Verify w13 was cleared after CSEL (no cmp hit at the end)
    assert all(h.sink_kind != "cmp" for h in index)


def test_64bit_synthesis_and_32bit_zero_extension() -> None:
    """64-bit MOVZ+MOVK+ADD and 32-bit write zero-extending into 64-bit read."""

    val64 = 0x1122334455667788
    code = _pack(
        _movz(8, 0x7788, hw=0, sf=1),
        _movk(8, 0x5566, hw=1, sf=1),
        _movk(8, 0x3344, hw=2, sf=1),
        _movk(8, 0x1122, hw=3, sf=1),
        _cmp_reg(0, 8, sf=1),
        # 32-bit write clears upper 32 bits of X8
        _movz(8, 0xABCD, hw=0, sf=0),
        _add_imm(8, 8, 1, sf=1),  # X8 = 0x000000000000ABCE
        _cmp_reg(0, 8, sf=1),
    )

    index = ComputedConstIndex.from_scan(code, base_address=0x7000)
    h64 = index.query(val64)
    assert len(h64) == 1
    assert h64[0].width == 64
    assert h64[0].register == "x8"

    hzext = index.query(0xABCE)
    assert len(hzext) == 1
    assert hzext[0].width == 64
    assert hzext[0].value == 0xABCE


def test_java_hashcode_and_multi_algorithm_roundtrip() -> None:
    """Round-trip match computed constants back to Java/native names via apihash_floss."""

    # Pick a negative Java hashCode name and a positive Java hashCode name
    neg_name = "getSystemService"
    neg_hash = java_string_hashcode(neg_name)
    assert neg_hash < 0

    pos_name = "onCreate"
    pos_hash = java_string_hashcode(pos_name)
    assert pos_hash > 0

    fnv_name = "dlopen"
    fnv_val = fnv1a_32(fnv_name.encode())

    crc_name = "VirtualAlloc"
    crc_val = crc32_hash(crc_name)

    mm3_name = "checkSignature"
    mm3_val = murmur3_32(mm3_name.encode())

    # Synthesize:
    # - neg_hash via CMN of (+abs(neg_hash))
    # - pos_hash via MOVZ+MOVK -> CMP
    # - fnv_val via MOVZ+MOVK -> BL arg w0
    # - crc_val via MOVZ+MOVK -> CMP
    # - mm3_val via MOVZ+MOVK -> CMP
    code = _pack(
        *_load_u32_movz_movk(8, -neg_hash),
        _cmn_reg(0, 8),
        *_load_u32_movz_movk(9, pos_hash),
        _cmp_reg(0, 9),
        *_load_u32_movz_movk(10, crc_val),
        _cmp_reg(0, 10),
        *_load_u32_movz_movk(11, mm3_val),
        _cmp_reg(0, 11),
        *_load_u32_movz_movk(0, fnv_val),
        _bl(8),
    )

    index = ComputedConstIndex.from_scan(code, base_address=0x8000)
    candidates = [neg_name, pos_name, fnv_name, crc_name, mm3_name, "unrelatedMethod"]
    matches = index.match_hashes(candidates)

    by_pair = {(m.name, m.algorithm): m for m in matches}
    assert (neg_name, "java_hashcode") in by_pair
    assert by_pair[(neg_name, "java_hashcode")].hash_value == neg_hash
    assert any(h.sink_kind == "cmn" and h.negated for h in by_pair[(neg_name, "java_hashcode")].hits)

    assert (pos_name, "java_hashcode") in by_pair
    assert by_pair[(pos_name, "java_hashcode")].hash_value == pos_hash

    assert (fnv_name, "fnv1a_32") in by_pair
    assert any(h.sink_kind == "bl" for h in by_pair[(fnv_name, "fnv1a_32")].hits)

    assert (crc_name, "crc32") in by_pair
    assert (mm3_name, "murmur3_32") in by_pair
    assert all(m.name != "unrelatedMethod" for m in matches)

    # Also accepts canonical "java_string_hashcode" algorithm name
    canonical_matches = index.match_hashes([neg_name], algorithms=("java_string_hashcode",))
    assert len(canonical_matches) == 1
    assert canonical_matches[0].algorithm == "java_string_hashcode"


def test_memory_mirror_scan_and_clean_close(tmp_path: Path) -> None:
    """scan_arm64_computed_constants works directly on MemoryMirror and releases views cleanly."""

    code = _pack(
        *_load_u32_movz_movk(8, 1982589295),
        _cmp_reg(0, 8),
    )
    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(code)
    meta_path.write_text("{}", encoding="utf-8")

    block = MappedBlockMeta(start_text="00100000", size=len(code), file_offset=0, space_name="ram")
    mirror = MemoryMirror(bin_path, meta_path, (block,), len(code))
    try:
        index = ComputedConstIndex.from_scan(mirror)
        hits = index.query(1982589295)
        assert len(hits) == 1
        assert hits[0].address == 0x100008
        assert hits[0].to_dict()["value_hex"] == "0x762be96f"
    finally:
        mirror.close()


def test_query_rejects_bool() -> None:
    index = ComputedConstIndex()
    with pytest.raises(ValueError, match="bool"):
        index.query(True)
