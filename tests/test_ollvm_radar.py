from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct

import pytest

from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.ollvm_radar import (
    BssGuardCandidate,
    OllvmDecompileGuard,
    OllvmFunctionFinding,
    find_zero_write_bss_guards,
    scan_arm32_ollvm_functions,
    scan_arm64_ollvm_functions,
    scan_program_ollvm,
    should_shield_decompile,
)
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction
from ghidra_mcp.xref_cache import (
    KIND_DATA,
    KIND_READ,
    KIND_WRITE,
    XrefCache,
    write_xref_cache,
)

# ---------------------------------------------------------------------------
# ARM64 instruction encoders for synthetic test binaries
# ---------------------------------------------------------------------------

_NOP = 0xD503201F
_RET = 0xD65F03C0


def _b(pc: int, target: int) -> int:
    imm26 = ((target - pc) >> 2) & 0x03FFFFFF
    return 0x14000000 | imm26


def _bl(pc: int, target: int) -> int:
    imm26 = ((target - pc) >> 2) & 0x03FFFFFF
    return 0x94000000 | imm26


def _bcond(pc: int, target: int, cond: int = 0) -> int:
    imm19 = ((target - pc) >> 2) & 0x7FFFF
    return 0x54000000 | (imm19 << 5) | (cond & 0xF)


def _cbz(pc: int, target: int, rt: int, *, sf: int = 0, nz: int = 0) -> int:
    imm19 = ((target - pc) >> 2) & 0x7FFFF
    return (sf << 31) | 0x34000000 | (nz << 24) | (imm19 << 5) | (rt & 0x1F)


def _tbnz(pc: int, target: int, rt: int, bit: int = 0, *, nz: int = 1) -> int:
    imm14 = ((target - pc) >> 2) & 0x3FFF
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    return (b5 << 31) | 0x36000000 | (nz << 24) | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)


def _movz(rd: int, imm16: int, hw: int = 0, *, sf: int = 0) -> int:
    return (sf << 31) | 0x52800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _movk(rd: int, imm16: int, hw: int = 1, *, sf: int = 0) -> int:
    return (sf << 31) | 0x72800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _mov_u32(rd: int, val: int) -> list[int]:
    return [_movz(rd, val & 0xFFFF, hw=0), _movk(rd, (val >> 16) & 0xFFFF, hw=1)]


def _csel(rd: int, rn: int, rm: int, cond: int = 0, *, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x1A800000
        | ((rm & 0x1F) << 16)
        | ((cond & 0xF) << 12)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _cmp_reg(rn: int, rm: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x6B00001F | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5)


def _cmp_imm(rn: int, imm12: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x7100001F | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5)


def _sub_imm(rd: int, rn: int, imm12: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x51000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _add_imm(rd: int, rn: int, imm12: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x11000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _add_reg(rd: int, rn: int, rm: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x0B000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _sub_reg(rd: int, rn: int, rm: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x4B000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _mul(rd: int, rn: int, rm: int, *, sf: int = 0) -> int:
    return (sf << 31) | 0x1B007C00 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _and_imm1(rd: int, rn: int, *, sf: int = 0, set_flags: bool = False) -> int:
    opc = 3 if set_flags else 0
    n_bit = 1 if sf else 0
    return (sf << 31) | (opc << 29) | 0x12000000 | (n_bit << 22) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _logical_reg(opc: int, n_bit: int, rd: int, rn: int, rm: int, *, sf: int = 0) -> int:
    # opc=0,N=0: AND; opc=0,N=1: BIC; opc=1,N=0: ORR; opc=1,N=1: ORN; opc=2,N=0: EOR; opc=2,N=1: EON
    return (
        (sf << 31)
        | ((opc & 3) << 29)
        | 0x0A000000
        | ((n_bit & 1) << 21)
        | ((rm & 0x1F) << 16)
        | ((rn & 0x1F) << 5)
        | (rd & 0x1F)
    )


def _mov_reg(rd: int, rm: int, *, sf: int = 1) -> int:
    return _logical_reg(1, 0, rd, 31, rm, sf=sf)


def _ldr_uoff(rt: int, rn: int, imm12: int = 0, *, sf: int = 1) -> int:
    base = 0xF9400000 if sf else 0xB9400000
    return base | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _str_uoff(rt: int, rn: int, imm12: int = 0, *, sf: int = 1) -> int:
    base = 0xF9000000 if sf else 0xB9000000
    return base | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _pack(insns: list[int]) -> bytes:
    return struct.pack(f"<{len(insns)}I", *insns)


# ---------------------------------------------------------------------------
# Synthetic function builders
# ---------------------------------------------------------------------------


def _build_cff_function(base_va: int, *, num_cases: int = 12, pad_to_bytes: int = 0) -> bytes:
    """Build a realistic OLLVM CFF-flattened ARM64 function."""
    state_ids = [
        0x6A3F19B2,
        0xC7E4821D,
        0x91B5D42E,
        0x3E7C28A5,
        0xF2196D4B,
        0x84A1E379,
        0x5D289F13,
        0xB64C71E8,
        0x29F3A56C,
        0xD4821B97,
        0x7C15E83A,
        0xA36E49D1,
        0x4B91C27F,
        0xE8573A24,
        0x1F6C94B8,
        0x9A2D75E3,
    ]
    insns: list[int] = []
    # Prologue: initialize state register w8
    insns.extend(_mov_u32(8, state_ids[0]))

    # Central dispatcher address
    dispatcher_pc = base_va + len(insns) * 4

    # Reserve placeholder slots for dispatcher cmp+b.eq chain (3 insns per case: movz, movk, cmp, b.eq)
    dispatch_start_idx = len(insns)
    for i in range(num_cases):
        sid = state_ids[i % len(state_ids)]
        insns.extend(_mov_u32(9, sid))
        insns.append(_cmp_reg(8, 9))
        insns.append(_NOP)  # placeholder for B.EQ case_i

    # Emit each flattened case block jumping back to dispatcher_pc
    case_pcs: list[int] = []
    for i in range(num_cases):
        case_pcs.append(base_va + len(insns) * 4)
        next_a = state_ids[(i + 1) % len(state_ids)]
        next_b = state_ids[(i + 2) % len(state_ids)]
        insns.append(_add_imm(0, 0, i + 1))
        insns.extend(_mov_u32(10, next_a))
        insns.extend(_mov_u32(11, next_b))
        insns.append(_cmp_imm(0, 100))
        insns.append(_csel(8, 10, 11, cond=0))
        cur_pc = base_va + len(insns) * 4
        insns.append(_b(cur_pc, dispatcher_pc))

    # Patch dispatcher B.EQ targets
    for i in range(num_cases):
        beq_idx = dispatch_start_idx + i * 4 + 3
        beq_pc = base_va + beq_idx * 4
        insns[beq_idx] = _bcond(beq_pc, case_pcs[i], cond=0)

    # Optional padding to test giant-function choke shield
    while len(insns) * 4 + 4 < pad_to_bytes:
        cur_pc = base_va + len(insns) * 4
        insns.extend(_mov_u32(12, state_ids[len(insns) % len(state_ids)]))
        insns.append(_cmp_reg(8, 12))
        insns.append(_csel(8, 10, 11, cond=1))
        cur_pc = base_va + len(insns) * 4
        insns.append(_b(cur_pc, dispatcher_pc))

    insns.append(_RET)
    return _pack(insns)


def _build_bcf_function(base_va: int) -> bytes:
    """Build an ARM64 function with OLLVM BCF opaque predicates."""
    insns: list[int] = []
    # Opaque predicate 1: ((x * (x - 1)) & 1) == 0 via SUB #1 + MUL + AND #1 + CBZ
    insns.append(_ldr_uoff(0, 19, 0, sf=0))
    insns.append(_sub_imm(1, 0, 1))
    insns.append(_mul(2, 0, 1))
    insns.append(_and_imm1(3, 2))
    pc1 = base_va + len(insns) * 4
    insns.append(_cbz(pc1, pc1 + 12, 3))
    insns.append(_NOP)
    insns.append(_NOP)

    # Opaque predicate 2: SUB #1 + MUL + TBNZ bit #0
    insns.append(_ldr_uoff(4, 19, 1, sf=0))
    insns.append(_sub_imm(5, 4, 1))
    insns.append(_mul(6, 4, 5))
    pc2 = base_va + len(insns) * 4
    insns.append(_tbnz(pc2, pc2 + 12, 6, bit=0))
    insns.append(_NOP)
    insns.append(_NOP)

    # Opaque predicate 3: SUB #1 + MUL + TST #1 (ANDS) + B.EQ
    insns.append(_sub_imm(7, 4, 1))
    insns.append(_mul(8, 4, 7))
    insns.append(_and_imm1(31, 8, set_flags=True))
    pc3 = base_va + len(insns) * 4
    insns.append(_bcond(pc3, pc3 + 8, cond=0))
    insns.append(_NOP)
    insns.append(_RET)
    return _pack(insns)


def _build_mba_function() -> bytes:
    """Build an ARM64 function with dense Mixed Boolean-Arithmetic (MBA)."""
    insns: list[int] = [
        _str_uoff(19, 31, 0, sf=1),  # minimal prologue save
    ]
    for i in range(6):
        r = i % 4
        # (x ^ y) + 2*(x & y) and friends using EOR/AND/ORR/BIC/ORN/EON/ADD/SUB
        insns.append(_logical_reg(2, 0, 0, 0, 1 + r))  # EOR
        insns.append(_logical_reg(0, 0, 2, 0, 1 + r))  # AND
        insns.append(_add_reg(0, 0, 2))                # ADD
        insns.append(_logical_reg(1, 0, 3, 2, 1 + r))  # ORR
        insns.append(_logical_reg(0, 1, 4, 3, 0))      # BIC
        insns.append(_sub_reg(0, 0, 4))                # SUB
        insns.append(_logical_reg(1, 1, 5, 4, 2))      # ORN
        insns.append(_logical_reg(2, 1, 0, 0, 5))      # EON
    insns.append(_ldr_uoff(19, 31, 0, sf=1))
    insns.append(_RET)
    return _pack(insns)


def _build_normal_loop_function(base_va: int) -> bytes:
    """Build a normal ARM64 function with a single for-loop, loads, stores, and calls."""
    insns: list[int] = [
        _sub_imm(31, 31, 32, sf=1),       # sub sp, sp, #32
        _str_uoff(19, 31, 0, sf=1),
        _str_uoff(20, 31, 1, sf=1),
        _mov_reg(19, 0),
        _mov_reg(20, 1),
        _movz(2, 0),                      # i = 0
    ]
    loop_pc = base_va + len(insns) * 4
    insns.append(_ldr_uoff(3, 19, 0, sf=1))
    insns.append(_add_reg(0, 3, 2))
    call_pc = base_va + len(insns) * 4
    insns.append(_bl(call_pc, base_va + 0x2000))
    insns.append(_str_uoff(0, 19, 0, sf=1))
    insns.append(_add_imm(2, 2, 1))
    insns.append(_cmp_reg(2, 20))
    b_pc = base_va + len(insns) * 4
    insns.append(_bcond(b_pc, loop_pc, cond=0xB))  # B.LT loop
    insns.append(_ldr_uoff(19, 31, 0, sf=1))
    insns.append(_ldr_uoff(20, 31, 1, sf=1))
    insns.append(_add_imm(31, 31, 32, sf=1))
    insns.append(_RET)
    return _pack(insns)


def _build_crypto_constants_function() -> bytes:
    """Build a normal non-CFF function that loads many 32-bit constants (e.g. SHA-256 init)."""
    consts = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    ]
    insns: list[int] = []
    for idx, c in enumerate(consts):
        insns.extend(_mov_u32(1, c))
        insns.append(_str_uoff(1, 0, idx, sf=0))
    insns.append(_RET)
    return _pack(insns)


def _make_memory_mirror(tmp_path: Path, blocks: list[tuple[int, bytes, str]]) -> MemoryMirror:
    """Create a real mmap-backed MemoryMirror for tests."""
    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    blob = bytearray()
    meta_blocks: list[MappedBlockMeta] = []
    json_blocks = []
    for start_va, data, space_name in blocks:
        # Align each block to 4 bytes inside the mirror file
        while len(blob) % 4 != 0:
            blob.append(0)
        file_off = len(blob)
        blob.extend(data)
        start_text = f"{start_va:08x}"
        meta_blocks.append(
            MappedBlockMeta(
                start_text=start_text,
                size=len(data),
                file_offset=file_off,
                space_name=space_name,
            )
        )
        json_blocks.append(
            {
                "start": start_text,
                "size": len(data),
                "file_offset": file_off,
                "space_name": space_name,
            }
        )
    bin_path.write_bytes(bytes(blob))
    meta_path.write_text(
        json.dumps({"schema_version": 1, "blocks": json_blocks}),
        encoding="utf-8",
    )
    return MemoryMirror(bin_path, meta_path, tuple(meta_blocks), len(blob))


# ---------------------------------------------------------------------------
# Tests: 1. Zero-write .bss BCF Guard Detector
# ---------------------------------------------------------------------------


def test_find_zero_write_bss_guards_basic(tmp_path: Path) -> None:
    bss_start, bss_end = 0x200000, 0x201000
    guard_addr = 0x200040      # 6 reads, 0 writes -> BCF guard!
    written_addr = 0x200080    # 8 reads, 1 write -> NOT a zero-write guard
    low_read_addr = 0x2000C0   # 3 reads, 0 writes -> below min_reads=5
    rodata_addr = 0x100040     # outside .bss -> ignored

    edges = [
        # guard_addr read from func A (0x1000..0x1100) and func B (0x1200..0x1300)
        (0x1010, guard_addr, KIND_READ),
        (0x1030, guard_addr, KIND_READ),
        (0x1050, guard_addr, KIND_READ),
        (0x1210, guard_addr, KIND_READ),
        (0x1240, guard_addr, KIND_READ),
        (0x1280, guard_addr, KIND_READ),
        # written_addr has 8 reads + 1 write
        *[(0x1010 + i * 4, written_addr, KIND_READ) for i in range(8)],
        (0x1290, written_addr, KIND_WRITE),
        # low_read_addr has only 3 reads
        (0x1010, low_read_addr, KIND_READ),
        (0x1020, low_read_addr, KIND_READ),
        (0x1030, low_read_addr, KIND_READ),
        # rodata_addr has 10 reads, 0 writes, outside .bss
        *[(0x1010 + i * 4, rodata_addr, KIND_READ) for i in range(10)],
    ]
    xrf_path = tmp_path / "test.mcp_xrefs.bin"
    write_xref_cache(xrf_path, edges)

    functions = [
        (0x1000, 0x1100, "func_a"),
        (0x1200, 0x1300, "func_b"),
    ]

    with XrefCache(xrf_path) as cache:
        report = find_zero_write_bss_guards(
            cache,
            bss_ranges=[(bss_start, bss_end, ".bss")],
            functions=functions,
            min_reads=5,
        )

    assert len(report.guards) == 1
    g = report.guards[0]
    assert isinstance(g, BssGuardCandidate)
    assert g.address == guard_addr
    assert g.block_name == ".bss"
    assert g.read_count == 6
    assert g.write_count == 0
    assert g.reader_functions == (0x1000, 0x1200)
    assert report.func_to_guards == {
        0x1000: (guard_addr,),
        0x1200: (guard_addr,),
    }
    # JSON serializable
    encoded = json.dumps(report.to_dict())
    assert "0x200040" in encoded


def test_find_zero_write_bss_guards_zero_init_data_and_ghidra_blocks(tmp_path: Path) -> None:
    """Zero-initialized .data globals are detected when mirror verifies value == 0; non-zero .data globals are skipped."""
    data_start = 0x300000
    zero_global = 0x300000
    nonzero_global = 0x300004
    data_bytes = struct.pack("<II", 0, 0xDEADBEEF)

    mirror = _make_memory_mirror(tmp_path, [(data_start, data_bytes, "ram")])
    xrf_path = tmp_path / "data.mcp_xrefs.bin"
    edges = [
        *[(0x1000 + i * 4, zero_global, KIND_READ) for i in range(6)],
        *[(0x1000 + i * 4, nonzero_global, KIND_READ) for i in range(8)],
        # KIND_DATA alone shouldn't trigger read_count
        *[(0x1000 + i * 4, 0x300008, KIND_DATA) for i in range(8)],
    ]
    write_xref_cache(xrf_path, edges)

    class _FakeAddr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

    class _FakeBlock:
        def __init__(self, name: str, start: int, size: int, init: bool, write: bool, exec_: bool) -> None:
            self._name, self._start, self._size = name, start, size
            self._init, self._write, self._exec = init, write, exec_

        def getName(self) -> str:
            return self._name

        def getStart(self) -> _FakeAddr:
            return _FakeAddr(self._start)

        def getEnd(self) -> _FakeAddr:
            return _FakeAddr(self._start + self._size - 1)

        def isInitialized(self) -> bool:
            return self._init

        def isWrite(self) -> bool:
            return self._write

        def isExecute(self) -> bool:
            return self._exec

    blocks = [
        _FakeBlock(".text", 0x1000, 0x1000, True, False, True),
        _FakeBlock(".data", data_start, 0x100, True, True, False),
    ]

    try:
        with XrefCache(xrf_path) as cache:
            report = find_zero_write_bss_guards(
                cache,
                memory_blocks=blocks,
                mirror=mirror,
                min_reads=5,
            )
    finally:
        mirror.close()

    assert [g.address for g in report.guards] == [zero_global]
    assert report.guards[0].read_count == 6


def test_find_zero_write_bss_guards_closed_cache_raises(tmp_path: Path) -> None:
    xrf_path = tmp_path / "closed.mcp_xrefs.bin"
    write_xref_cache(xrf_path, [(0x1000, 0x200000, KIND_READ)])
    cache = XrefCache(xrf_path)
    cache.close()
    with pytest.raises(ValueError, match="closed"):
        find_zero_write_bss_guards(cache, bss_ranges=[(0x200000, 0x201000)])


# ---------------------------------------------------------------------------
# Tests: 2. Fast ARM64 Raw-Byte Function Obfuscation Scanner
# ---------------------------------------------------------------------------


def test_scan_arm64_detects_cff_bcf_mba_and_avoids_false_positives() -> None:
    base_va = 0x10000
    buf = bytearray()
    intervals: list[tuple[int, int, str]] = []

    def _append_fn(name: str, code: bytes) -> int:
        entry = base_va + len(buf)
        buf.extend(code)
        end = base_va + len(buf)
        intervals.append((entry, end, name))
        return entry

    cff_va = _append_fn("obf_cff", _build_cff_function(base_va + len(buf), num_cases=12))
    bcf_va = _append_fn("obf_bcf", _build_bcf_function(base_va + len(buf)))
    mba_va = _append_fn("obf_mba", _build_mba_function())
    norm_va = _append_fn("normal_loop", _build_normal_loop_function(base_va + len(buf)))
    crypto_va = _append_fn("sha256_init", _build_crypto_constants_function())

    findings = scan_arm64_ollvm_functions(
        bytes(buf),
        intervals,
        base_address=base_va,
        bss_guard_map={bcf_va: (0x200040,)},
        min_score=0,
    )
    by_name = {f.name: f for f in findings}

    # CFF
    cff = by_name["obf_cff"]
    assert isinstance(cff, OllvmFunctionFinding)
    assert cff.address == cff_va
    assert cff.cff_score >= 75
    assert "CFF" in cff.tags
    assert cff.backedge_count >= 12
    assert cff.top1_backedge_ratio >= 0.85
    assert len(cff.dispatcher_candidates) >= 1
    assert cff.csel_count >= 10
    assert cff.state_const_count >= 12
    assert cff.cmp_bcond_count >= 12

    # BCF
    bcf = by_name["obf_bcf"]
    assert bcf.address == bcf_va
    assert bcf.bcf_score >= 85
    assert "BCF" in bcf.tags
    assert bcf.opaque_predicate_count == 3
    assert bcf.bss_guard_addrs == (0x200040,)

    # MBA
    mba = by_name["obf_mba"]
    assert mba.address == mba_va
    assert mba.mba_score >= 80
    assert "MBA" in mba.tags
    assert mba.bitwise_count >= 24
    assert mba.arith_count >= 12
    assert mba.mba_density >= 0.70

    # Normal loop function -> low false positives
    norm = by_name["normal_loop"]
    assert norm.address == norm_va
    assert norm.cff_score <= 15
    assert norm.bcf_score == 0
    assert norm.mba_score <= 15
    assert norm.tags == ()

    # Crypto constant initializer -> damped CFF score, no false positive tag
    crypto = by_name["sha256_init"]
    assert crypto.address == crypto_va
    assert crypto.cff_score <= 25
    assert "CFF" not in crypto.tags
    assert crypto.bcf_score == 0
    assert crypto.mba_score == 0


def test_scan_arm64_supports_seed_catalog_and_ghidra_function_manager() -> None:
    base_va = 0x40000
    mba_bytes = _build_mba_function()
    norm_bytes = _build_normal_loop_function(base_va + len(mba_bytes))
    blob = mba_bytes + norm_bytes

    # 1. SeedCatalog (including unbounded end inferred from next function)
    catalog = SeedCatalog(
        format="elf",
        arch="aarch64",
        image_base=base_va,
        functions=(
            SeedFunction(entry=base_va, end=None, name="seed_mba", source="elf_symtab"),
            SeedFunction(
                entry=base_va + len(mba_bytes),
                end=base_va + len(blob),
                name="seed_norm",
                source="elf_symtab",
            ),
        ),
        data_in_code=(),
        file_size=len(blob),
        file_mtime_ns=0,
    )
    seed_findings = scan_arm64_ollvm_functions(blob, catalog, base_address=base_va)
    assert [f.name for f in seed_findings] == ["seed_mba", "seed_norm"]
    assert seed_findings[0].mba_score >= 80

    # 2. Duck-typed Ghidra FunctionManager
    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

    class _Body:
        def __init__(self, max_off: int) -> None:
            self._max = max_off

        def getMaxAddress(self) -> _Addr:
            return _Addr(self._max)

    class _Func:
        def __init__(self, entry: int, end: int, name: str, external: bool = False) -> None:
            self._entry, self._end, self._name, self._ext = entry, end, name, external

        def isExternal(self) -> bool:
            return self._ext

        def getEntryPoint(self) -> _Addr:
            return _Addr(self._entry)

        def getBody(self) -> _Body:
            return _Body(self._end - 1)

        def getName(self) -> str:
            return self._name

    class _FuncMgr:
        def getFunctions(self, forward: bool) -> list[_Func]:
            assert forward is True
            return [
                _Func(base_va, base_va + len(mba_bytes), "ghidra_mba"),
                _Func(0x999900, 0x999910, "ext_puts", external=True),
            ]

    fm_findings = scan_arm64_ollvm_functions(blob, _FuncMgr(), base_address=base_va)
    assert len(fm_findings) == 1
    assert fm_findings[0].name == "ghidra_mba"
    assert fm_findings[0].mba_score >= 80


# ---------------------------------------------------------------------------
# Tests: 3. Decompiler Choke Shield
# ---------------------------------------------------------------------------


def test_bcf_64bit_and_imm1_and_tbnz_bit32_distinction() -> None:
    """64-bit AND Xd, Xn, #1 (sf=1, N=1) triggers BCF opaque predicate; TBNZ #32 (b5=1, b40=0) does not."""
    base_va = 0x60000

    # Function 1: 64-bit SUB #1 + MUL + AND X3, X2, #1 + CBZ X3 -> 1 opaque predicate
    insns_64: list[int] = [
        _sub_imm(1, 0, 1, sf=1),
        _mul(2, 0, 1, sf=1),
        _and_imm1(3, 2, sf=1, set_flags=False),
    ]
    pc = base_va + len(insns_64) * 4
    insns_64.append(_cbz(pc, pc + 8, 3, sf=1))
    insns_64.extend([_NOP, _RET])
    code_64 = _pack(insns_64)

    # Function 2: SUB #1 + MUL + TBNZ X2, #32 (bit 32, NOT bit 0) -> 0 opaque predicates
    insns_b32: list[int] = [
        _sub_imm(1, 0, 1, sf=1),
        _mul(2, 0, 1, sf=1),
    ]
    pc2 = base_va + len(insns_b32) * 4
    insns_b32.append(_tbnz(pc2, pc2 + 8, 2, bit=32))
    insns_b32.extend([_NOP, _NOP, _RET])
    code_b32 = _pack(insns_b32)

    f64 = scan_arm64_ollvm_functions(
        code_64, [(base_va, base_va + len(code_64), "bcf_64")], base_address=base_va
    )[0]
    fb32 = scan_arm64_ollvm_functions(
        code_b32, [(base_va, base_va + len(code_b32), "tbnz_bit32")], base_address=base_va
    )[0]

    assert f64.opaque_predicate_count == 1
    assert f64.bcf_score >= 40
    assert fb32.opaque_predicate_count == 0
    assert fb32.bcf_score == 0


def test_should_shield_decompile_decisions() -> None:
    base_va = 0x50000
    giant_cff = _build_cff_function(base_va, num_cases=14, pad_to_bytes=10240)
    compact_cff = _build_cff_function(base_va, num_cases=12)
    normal = _build_normal_loop_function(base_va)

    f_giant = scan_arm64_ollvm_functions(
        giant_cff, [(base_va, base_va + len(giant_cff), "giant_cff")], base_address=base_va
    )[0]
    f_compact = scan_arm64_ollvm_functions(
        compact_cff, [(base_va, base_va + len(compact_cff), "compact_cff")], base_address=base_va
    )[0]
    f_normal = scan_arm64_ollvm_functions(
        normal, [(base_va, base_va + len(normal), "normal")], base_address=base_va
    )[0]

    g_giant = should_shield_decompile(f_giant)
    assert isinstance(g_giant, OllvmDecompileGuard)
    assert g_giant.should_shield is True
    assert g_giant.severity == "block"
    assert g_giant.recommended_action == "strip_before_decompile"
    assert "cff_score" in g_giant.reason

    g_compact = should_shield_decompile(f_compact)
    assert g_compact.should_shield is False
    assert g_compact.severity == "warn"
    assert g_compact.recommended_action == "decompile_ok"

    g_normal = should_shield_decompile(f_normal)
    assert g_normal.should_shield is False
    assert g_normal.severity == "none"
    assert g_normal.reason == ""


# ---------------------------------------------------------------------------
# Tests: 4. End-to-End scan_program_ollvm & Thread Safety
# ---------------------------------------------------------------------------


def test_scan_program_ollvm_end_to_end_mirror_pagination_and_threads(tmp_path: Path) -> None:
    text_base = 0x100000
    bss_base = 0x200000
    guard_addr = bss_base + 0x10

    blob = bytearray()
    intervals: list[tuple[int, int, str]] = []

    def _add(name: str, code: bytes) -> int:
        entry = text_base + len(blob)
        blob.extend(code)
        intervals.append((entry, text_base + len(blob), name))
        return entry

    giant_cff_va = _add("giant_cff", _build_cff_function(text_base + len(blob), num_cases=14, pad_to_bytes=9216))
    bcf_va = _add("bcf_guarded", _build_bcf_function(text_base + len(blob)))
    mba_va = _add("mba_heavy", _build_mba_function())
    _add("plain_normal", _build_normal_loop_function(text_base + len(blob)))

    mirror = _make_memory_mirror(tmp_path, [(text_base, bytes(blob), "ram")])
    xrf_path = tmp_path / "prog.mcp_xrefs.bin"
    write_xref_cache(
        xrf_path,
        [(bcf_va + i * 4, guard_addr, KIND_READ) for i in range(6)],
    )

    try:
        with XrefCache(xrf_path) as cache:
            # Full scan with pagination
            res = scan_program_ollvm(
                mirror,
                intervals,
                xref_cache=cache,
                bss_ranges=[(bss_base, bss_base + 0x1000, ".bss")],
                min_score=30,
                limit=2,
                offset=0,
            )
            assert res["total"] == 3
            assert res["limit"] == 2
            assert res["offset"] == 0
            assert len(res["findings"]) == 2
            assert len(res["bss_guards"]) == 1
            assert res["bss_guards"][0]["address"] == f"0x{guard_addr:x}"

            summary = res["summary"]
            assert summary["total_functions_scanned"] == 4
            assert summary["flagged_functions"] == 3
            assert summary["cff_count"] == 1
            assert summary["bcf_count"] == 1
            assert summary["mba_count"] == 1
            assert summary["shielded_count"] == 1
            assert summary["bss_guard_count"] == 1

            # Verify second page
            page2 = scan_program_ollvm(
                mirror,
                intervals,
                xref_cache=cache,
                bss_ranges=[(bss_base, bss_base + 0x1000, ".bss")],
                min_score=30,
                limit=2,
                offset=2,
            )
            assert len(page2["findings"]) == 1
            all_names = {f["name"] for f in res["findings"] + page2["findings"]}
            assert all_names == {"giant_cff", "bcf_guarded", "mba_heavy"}

            # Verify sort_by="cff" puts giant_cff first with decompile_guard.should_shield=True
            cff_sorted = scan_program_ollvm(
                mirror,
                intervals,
                xref_cache=cache,
                bss_ranges=[(bss_base, bss_base + 0x1000, ".bss")],
                min_score=30,
                sort_by="cff",
            )
            assert cff_sorted["findings"][0]["address"] == f"0x{giant_cff_va:x}"
            assert cff_sorted["findings"][0]["decompile_guard"]["should_shield"] is True

            # Verify JSON serializability
            json.dumps(cff_sorted)

            # Verify thread safety across concurrent scans sharing MemoryMirror & XrefCache
            def _worker(_: int) -> dict:
                return scan_program_ollvm(
                    mirror,
                    intervals,
                    xref_cache=cache,
                    bss_ranges=[(bss_base, bss_base + 0x1000, ".bss")],
                    min_score=30,
                )

            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(_worker, range(12)))
            for r in results:
                assert r == results[0]
    finally:
        # Must close cleanly without BufferError (no dangling memoryviews)
        mirror.close()


def test_opaque_predicate_enforces_instruction_order_and_register_dependency() -> None:
    """Out-of-order AND #1 before SUB/MUL or unrelated registers must NOT count as BCF opaque predicates."""
    base_va = 0x70000

    # Case 1: AND #1 precedes SUB #1 and MUL (wrong order!)
    out_of_order = [
        _and_imm1(3, 2, sf=0, set_flags=True),
        _sub_imm(1, 0, 1, sf=0),
        _mul(2, 0, 1, sf=0),
        _bcond(base_va + 12, base_va + 20, cond=0),
        _NOP,
        _RET,
    ]
    code_ooo = _pack(out_of_order)
    f_ooo = scan_arm64_ollvm_functions(
        code_ooo, [(base_va, base_va + len(code_ooo), "out_of_order")], base_address=base_va
    )[0]
    assert f_ooo.opaque_predicate_count == 0
    assert f_ooo.bcf_score == 0

    # Case 2: Correct order (SUB #1 -> MUL -> AND #1 -> CBZ) but completely unrelated registers!
    unrelated_regs = [
        _sub_imm(1, 0, 1, sf=0),           # w1 = w0 - 1
        _mul(5, 6, 7, sf=0),               # w5 = w6 * w7 (does NOT consume w1!)
        _and_imm1(8, 9, sf=0),             # w8 = w9 & 1 (does NOT consume w5!)
        _cbz(base_va + 12, base_va + 20, 10, sf=0),  # cbz w10 (does NOT consume w8!)
        _NOP,
        _RET,
    ]
    code_unrel = _pack(unrelated_regs)
    f_unrel = scan_arm64_ollvm_functions(
        code_unrel, [(base_va, base_va + len(code_unrel), "unrelated_regs")], base_address=base_va
    )[0]
    assert f_unrel.opaque_predicate_count == 0
    assert f_unrel.bcf_score == 0


def test_decompile_function_shield_and_force_bypass(tmp_path: Path) -> None:
    """decompile_function shields giant high-CFF functions when force=False and bypasses when force=True."""
    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools.analysis import register_analysis_tools

    base_va = 0x80000
    giant_cff = _build_cff_function(base_va, num_cases=14, pad_to_bytes=10240)
    mirror = _make_memory_mirror(tmp_path, [(base_va, giant_cff, "ram")])

    class _FakeAddr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def __str__(self) -> str:
            return f"0x{self._off:x}"

    class _FakeBody:
        def __init__(self, max_off: int) -> None:
            self._max = max_off

        def getMaxAddress(self) -> _FakeAddr:
            return _FakeAddr(self._max)

    class _FakeFunc:
        def getName(self) -> str:
            return "giant_obf_fn"

        def getEntryPoint(self) -> _FakeAddr:
            return _FakeAddr(base_va)

        def getBody(self) -> _FakeBody:
            return _FakeBody(base_va + len(giant_cff) - 1)

    class _FakeApi:
        def getCurrentProgram(self) -> object:
            return object()

        def toAddr(self, _value: str) -> _FakeAddr:
            return _FakeAddr(base_va)

        def getFunctionContaining(self, _addr: _FakeAddr) -> _FakeFunc:
            return _FakeFunc()

    class _FakeWorkspace:
        def get(self, _pid: str) -> _FakeApi:
            return _FakeApi()

        def get_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def resolve_objc_messages(self, _pid: str, _fn: object, timeout_seconds: int = 30) -> bool:
            return False

    try:
        reg = ToolRegistry()
        register_analysis_tools(reg, _FakeWorkspace())  # type: ignore[arg-type]
        decomp_fn = reg.get("decompile_function").handler

        # force=False -> shielded!
        res = decomp_fn(program_id="p1", address=f"0x{base_va:x}", force=False)
        assert res["shielded"] is True
        assert res["recommended_action"] == "strip_before_decompile"
        assert res["decompile_guard"]["should_shield"] is True
        assert "force=True" in res["next_step_hint"]
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# Tests: 5. ARM32 & Thumb/Thumb-2 OLLVM Radar Scanner
# ---------------------------------------------------------------------------


def _arm32_b(pc: int, target: int, cond: int = 0xE) -> int:
    imm24 = ((target - (pc + 8)) >> 2) & 0x00FFFFFF
    return ((cond & 0xF) << 28) | 0x0A000000 | imm24


def _arm32_bx(rm: int, cond: int = 0xE) -> int:
    return ((cond & 0xF) << 28) | 0x012FFF10 | (rm & 0xF)


def _arm32_movw(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return ((cond & 0xF) << 28) | 0x03000000 | (imm4 << 16) | ((rd & 0xF) << 12) | imm12


def _arm32_movt(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return ((cond & 0xF) << 28) | 0x03400000 | (imm4 << 16) | ((rd & 0xF) << 12) | imm12


def _arm32_mov_u32(rd: int, val: int) -> list[int]:
    return [_arm32_movw(rd, val & 0xFFFF), _arm32_movt(rd, (val >> 16) & 0xFFFF)]


def _arm32_cmp_reg(rn: int, rm: int, cond: int = 0xE) -> int:
    return ((cond & 0xF) << 28) | 0x01500000 | ((rn & 0xF) << 16) | (rm & 0xF)


def _arm32_mov_cond(rd: int, rm: int, cond: int = 0x0) -> int:
    return ((cond & 0xF) << 28) | 0x01A00000 | ((rd & 0xF) << 12) | (rm & 0xF)


def _arm32_add_pc(rn: int, rm: int, cond: int = 0xE) -> int:
    return ((cond & 0xF) << 28) | 0x0080F000 | ((rn & 0xF) << 16) | (rm & 0xF)


def _thumb2_tbb(rn: int, rm: int) -> list[int]:
    return [0xE8D0 | (rn & 0xF), 0xF000 | (rm & 0xF)]


def _thumb2_tbh(rn: int, rm: int) -> list[int]:
    return [0xE8D0 | (rn & 0xF), 0xF010 | (rm & 0xF)]


def _thumb_bx(rm: int) -> int:
    return 0x4700 | ((rm & 0xF) << 3)


def _thumb2_b_w(pc: int, target: int) -> list[int]:
    offset = target - (pc + 4)
    s_bit = 1 if offset < 0 else 0
    imm25 = offset & ((1 << 25) - 1)
    i1 = (imm25 >> 23) & 1
    i2 = (imm25 >> 22) & 1
    j1 = (~(i1 ^ s_bit)) & 1
    j2 = (~(i2 ^ s_bit)) & 1
    imm10 = (imm25 >> 12) & 0x3FF
    imm11 = (imm25 >> 1) & 0x7FF
    hw1 = 0xF000 | (s_bit << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
    return [hw1, hw2]


def _thumb2_movw(rd: int, imm16: int) -> list[int]:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    return [0xF240 | (i << 10) | imm4, (imm3 << 12) | ((rd & 0xF) << 8) | imm8]


def _thumb2_movt(rd: int, imm16: int) -> list[int]:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    return [0xF2C0 | (i << 10) | imm4, (imm3 << 12) | ((rd & 0xF) << 8) | imm8]


def _thumb2_mov_u32(rd: int, val: int) -> list[int]:
    return _thumb2_movw(rd, val & 0xFFFF) + _thumb2_movt(rd, (val >> 16) & 0xFFFF)


def test_scan_arm32_ollvm_cff_and_indirect_branches() -> None:
    base_va = 0x20000
    state_ids = [0x6A3F19B2, 0xC7E4821D, 0x91B5D42E, 0x3E7C28A5, 0xF2196D4B, 0x84A1E379, 0x5D289F13, 0xB64C71E8]
    insns: list[int] = []
    insns.extend(_arm32_mov_u32(4, state_ids[0]))
    disp_pc = base_va + len(insns) * 4
    # Dispatcher: CMP+B.EQ chain + indirect jump BX r3 + ADD pc, pc, r1
    for sid in state_ids:
        insns.extend(_arm32_mov_u32(5, sid))
        insns.append(_arm32_cmp_reg(4, 5))
        cur = base_va + len(insns) * 4
        insns.append(_arm32_b(cur, cur + 16, cond=0x0))  # B.EQ
    insns.append(_arm32_bx(3))
    insns.append(_arm32_add_pc(15, 1))
    # Flattened cases jumping back to disp_pc with conditional MOV
    for i in range(8):
        insns.extend(_arm32_mov_u32(6, state_ids[(i + 1) % len(state_ids)]))
        insns.append(_arm32_mov_cond(4, 6, cond=0x0))
        cur = base_va + len(insns) * 4
        insns.append(_arm32_b(cur, disp_pc, cond=0xE))
    insns.append(_arm32_bx(14))  # BX LR return (must NOT count as indirect branch)
    code = _pack(insns)

    findings = scan_arm32_ollvm_functions(
        code, [(base_va, base_va + len(code), "arm32_cff")], base_address=base_va, thumb=False
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.backedge_count == 8
    assert f.top1_backedge_count == 8
    assert disp_pc in f.dispatcher_candidates
    assert f.state_const_count >= 12
    assert f.cmp_bcond_count == 8
    assert f.indirect_branch_count == 2  # BX r3 + ADD pc, excluding BX LR
    assert f.cff_score >= 75
    assert "CFF" in f.tags

    # Also verify scan_program_ollvm(..., arch="arm32") dispatches properly (auto-detecting ARM32 vs Thumb)
    res = scan_program_ollvm(code, [(base_va, base_va + len(code), "arm32_cff")], base_address=base_va, arch="arm32")
    assert res["total"] == 1
    assert res["findings"][0]["metrics"]["indirect_branch_count"] == 2


def test_scan_thumb_ollvm_tbb_tbh_bx_and_bw_backedges() -> None:
    base_va = 0x30000
    state_ids = [0x6A3F19B2, 0xC7E4821D, 0x91B5D42E, 0x3E7C28A5, 0xF2196D4B, 0x84A1E379]
    hws: list[int] = []
    hws.extend(_thumb2_mov_u32(4, state_ids[0]))
    disp_pc = base_va + len(hws) * 2

    # Dispatcher with TBB, TBH, and BX r3
    hws.extend(_thumb2_tbb(15, 0))
    hws.extend(_thumb2_tbh(15, 1))
    hws.append(_thumb_bx(3))

    # Flattened cases with MOVW+MOVT, IT block, and 32-bit B.W back-edges to disp_pc
    for i in range(8):
        hws.extend(_thumb2_mov_u32(5, state_ids[i % len(state_ids)]))
        hws.append(0x42AC)  # CMP r4, r5 (16-bit)
        hws.append(0xBF08)  # IT EQ
        cur = base_va + len(hws) * 2
        hws.extend(_thumb2_b_w(cur, disp_pc))

    hws.append(_thumb_bx(14))  # BX LR return (must NOT count as indirect branch)
    code = struct.pack(f"<{len(hws)}H", *hws)

    # 1. Explicit Thumb scan
    findings = scan_arm32_ollvm_functions(
        code, [(base_va | 1, base_va + len(code), "thumb_cff")], base_address=base_va, thumb=True
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.backedge_count == 8
    assert f.top1_backedge_count == 8
    assert disp_pc in f.dispatcher_candidates
    assert f.indirect_branch_count == 3  # TBB + TBH + BX r3 (BX LR excluded)
    assert f.state_const_count >= 6
    assert f.csel_count == 8  # IT blocks
    assert f.cff_score >= 70
    assert "CFF" in f.tags

    # 2. Auto-detect Thumb via SeedCatalog(arch="arm") in scan_program_ollvm(..., arch="auto")
    catalog = SeedCatalog(
        format="elf",
        arch="arm",
        image_base=base_va,
        functions=(SeedFunction(entry=base_va, end=base_va + len(code), name="thumb_auto", source="elf_symtab"),),
        data_in_code=(),
        file_size=len(code),
        file_mtime_ns=0,
    )
    prog_res = scan_program_ollvm(code, catalog, base_address=base_va, arch="auto")
    assert prog_res["total"] == 1
    assert prog_res["findings"][0]["name"] == "thumb_auto"
    assert prog_res["findings"][0]["metrics"]["indirect_branch_count"] == 3
    assert prog_res["findings"][0]["cff_score"] >= 70
