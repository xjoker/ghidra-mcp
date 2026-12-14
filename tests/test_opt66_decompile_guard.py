from __future__ import annotations

import inspect
import json
from pathlib import Path
import struct
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import memory_cache, ollvm_radar
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction
from ghidra_mcp.tools import analysis, android, inspection, navigation, triage
from ghidra_mcp.tools._address import ToolInputError


# ---------------------------------------------------------------------------
# ARM64 encoding helpers for radar / sparse-function tests
# ---------------------------------------------------------------------------

_NOP = 0xD503201F
_RET = 0xD65F03C0


def _pack(insns: list[int]) -> bytes:
    return struct.pack(f"<{len(insns)}I", *insns)


def _b(pc: int, target: int) -> int:
    imm26 = ((target - pc) >> 2) & 0x03FFFFFF
    return 0x14000000 | imm26


def _bcond(pc: int, target: int, cond: int = 0) -> int:
    imm19 = ((target - pc) >> 2) & 0x7FFFF
    return 0x54000000 | (imm19 << 5) | (cond & 0xF)


def _cmp_reg(rn: int, rm: int) -> int:
    return 0x6B00001F | (rm << 16) | (rn << 5)


def _movz(rd: int, imm16: int, hw: int = 0) -> int:
    return 0x52800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | rd


def _movk(rd: int, imm16: int, hw: int = 1) -> int:
    return 0x72800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | rd


def _csel(rd: int, rn: int, rm: int, cond: int = 0) -> int:
    return 0x1A800000 | (rm << 16) | (cond << 12) | (rn << 5) | rd


def _build_cff_chunk(base_va: int, num_cases: int = 14, pad_to_bytes: int = 0) -> bytes:
    insns: list[int] = [_NOP, _NOP]
    disp_va = base_va + len(insns) * 4
    insns.extend([_cmp_reg(8, 9), _bcond(disp_va + 4, disp_va + 16, cond=0)])
    for i in range(num_cases):
        state_val = (0xA341316C + i * 0x13579BDF) & 0xFFFFFFFF
        insns.append(_movz(9, state_val & 0xFFFF, hw=0))
        insns.append(_movk(9, (state_val >> 16) & 0xFFFF, hw=1))
        insns.append(_cmp_reg(8, 9))
        insns.append(_bcond(base_va + len(insns) * 4, base_va + len(insns) * 4 + 16, cond=1))
        insns.append(_csel(8, 10, 11, cond=0))
        pc = base_va + len(insns) * 4
        insns.append(_b(pc, disp_va))
    while len(insns) * 4 < pad_to_bytes:
        insns.append(_NOP)
    insns.append(_RET)
    return _pack(insns)


def _make_mirror(tmp_path: Path, blocks: list[tuple[int, bytes, str]]) -> memory_cache.MemoryMirror:
    bin_path = tmp_path / "sparse.mcp_mem.bin"
    meta_path = memory_cache._meta_path_for(bin_path)
    blob = bytearray()
    metas: list[memory_cache.MappedBlockMeta] = []
    meta_json_blocks: list[dict[str, Any]] = []
    for start_va, data, space in blocks:
        off = len(blob)
        blob.extend(data)
        start_text = f"{start_va:08x}"
        metas.append(memory_cache.MappedBlockMeta(start_text=start_text, size=len(data), file_offset=off, space_name=space))
        meta_json_blocks.append({"start": start_text, "size": len(data), "file_offset": off, "space_name": space})
    bin_path.write_bytes(bytes(blob))
    meta_path.write_text(
        json.dumps({"schema_version": 1, "total_bytes": len(blob), "blocks": meta_json_blocks}),
        encoding="utf-8",
    )
    return memory_cache.MemoryMirror(bin_path, meta_path, tuple(metas), len(blob))


class _Addr:
    def __init__(self, off: int) -> None:
        self._off = off

    def getOffset(self) -> int:
        return self._off

    def add(self, delta: int) -> _Addr:
        return _Addr(self._off + int(delta))

    def subtract(self, other: Any) -> int:
        return self._off - (other.getOffset() if hasattr(other, "getOffset") else int(other))

    def getNewAddress(self, off: int) -> _Addr:
        return _Addr(int(off))

    def __str__(self) -> str:
        return f"0x{self._off:x}"


class _Range:
    def __init__(self, start: int, end_excl: int) -> None:
        self._start = start
        self._end_incl = end_excl - 1

    def getMinAddress(self) -> _Addr:
        return _Addr(self._start)

    def getMaxAddress(self) -> _Addr:
        return _Addr(self._end_incl)


class _SparseBody:
    def __init__(
        self,
        ranges: list[tuple[int, int]],
        *,
        expose_ranges: bool = True,
        expose_num_addresses: bool = True,
        num_addresses_override: int | None = None,
    ) -> None:
        self._ranges = sorted(ranges)
        self._expose_ranges = expose_ranges
        self._expose_num_addresses = expose_num_addresses
        self._num_override = num_addresses_override

    def getMinAddress(self) -> _Addr:
        return _Addr(self._ranges[0][0])

    def getMaxAddress(self) -> _Addr:
        return _Addr(self._ranges[-1][1] - 1)

    def getNumAddresses(self) -> int:
        if not self._expose_num_addresses:
            raise AttributeError("unavailable")
        if self._num_override is not None:
            return self._num_override
        return sum(e - s for s, e in self._ranges)

    def getNumAddressRanges(self) -> int:
        return len(self._ranges)

    def getAddressRanges(self) -> list[_Range]:
        if not self._expose_ranges:
            raise AttributeError("unavailable")
        return [_Range(s, e) for s, e in self._ranges]


class _FakeFunc:
    def __init__(self, entry: int, body: Any, name: str = "FUN_sparse", program: Any = None) -> None:
        self._entry, self._body, self._name, self._program = entry, body, name, program

    def isExternal(self) -> bool:
        return False

    def getEntryPoint(self) -> _Addr:
        return _Addr(self._entry)

    def getBody(self) -> Any:
        return self._body

    def getName(self) -> str:
        return self._name

    def getProgram(self) -> Any:
        return self._program


# ---------------------------------------------------------------------------
# 1. P0-4: Sparse function 620x decompile_guard size bug
# ---------------------------------------------------------------------------


def test_p0_4_sparse_function_2956b_over_1_8mb_span_never_falsely_shielded(tmp_path: Path) -> None:
    """2,956 B actual body split across a ~1.8 MB span must NEVER be shielded as a giant function."""
    text_base = 0x100000
    chunk1_start, chunk1_len = 0x100000, 1280  # 320 ARM64 insns
    chunk2_start, chunk2_len = 0x2B7000, 1676  # 419 ARM64 insns (1280 + 1676 = 2956 B)
    total_end = chunk2_start + chunk2_len
    span_expected = total_end - chunk1_start  # 1,799,820 B (~609x actual body)

    # Pack the 1.79 MB gap between chunk1 and chunk2 with giant high-CFF code!
    blob = bytearray(total_end - text_base)
    # Chunk 1: plain NOPs + RET
    blob[0:chunk1_len] = _pack([_NOP] * (chunk1_len // 4 - 1) + [_RET])
    # Gap: giant 16 KiB high-CFF function starting right after chunk 1
    giant_gap_cff = _build_cff_chunk(chunk1_start + chunk1_len, num_cases=20, pad_to_bytes=16384)
    blob[chunk1_len : chunk1_len + len(giant_gap_cff)] = giant_gap_cff
    # Chunk 2: plain NOPs + RET
    c2_off = chunk2_start - text_base
    blob[c2_off : c2_off + chunk2_len] = _pack([_NOP] * (chunk2_len // 4 - 1) + [_RET])

    prog = SimpleNamespace(getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"))
    body = _SparseBody([(chunk1_start, chunk1_start + chunk1_len), (chunk2_start, chunk2_start + chunk2_len)])
    fn = _FakeFunc(chunk1_start, body, name="sparse_normal_fn", program=prog)

    spec = ollvm_radar.extract_ghidra_body_spec(fn)
    assert spec is not None
    assert spec.body_bytes == 2956
    assert spec.span_bytes == span_expected
    assert spec.range_count == 2
    assert spec.ranges == ((chunk1_start, chunk1_start + chunk1_len), (chunk2_start, chunk2_start + chunk2_len))

    mirror = _make_mirror(tmp_path, [(text_base, bytes(blob), "ram")])
    try:
        ws = SimpleNamespace(get_existing_memory_mirror=lambda _pid: mirror)
        # 1) _check_decompile_shield uses actual body_bytes (2956 < 8192) -> NEVER shields!
        assert analysis._check_decompile_shield(ws, "p1", fn, {"name": "sparse_normal_fn", "entry_point": "0x100000"}) is None

        # 2) Direct radar scan over sparse Function skips gap completely & reports real geometry
        finding = analysis._radar_finding_for(ws, "p1", fn, "sparse_normal_fn", min_size_bytes=0, program=prog)
        assert finding is not None
        assert finding.size == 2956
        assert finding.span_bytes == span_expected
        assert finding.range_count == 2
        assert finding.insn_count == 2956 // 4
        assert finding.cff_score == 0  # Gap's giant CFF was NOT scanned!
        f_dict = finding.to_dict()
        assert f_dict["size"] == 2956
        assert f_dict["span_bytes"] == span_expected
        assert f_dict["range_count"] == 2

        guard = ollvm_radar.should_shield_decompile(finding)
        assert guard.should_shield is False
        assert guard.function_size == 2956
        assert guard.span_bytes == span_expected
        assert guard.range_count == 2
        assert guard.to_dict()["span_bytes"] == span_expected
        assert guard.to_dict()["range_count"] == 2

        # 3) scan_program_ollvm with Ghidra FunctionManager also preserves disjoint ranges
        fm = SimpleNamespace(getFunctions=lambda forward: [fn], getProgram=lambda: prog)
        scan = ollvm_radar.scan_program_ollvm(mirror, fm, min_score=0)
        assert scan["summary"]["shielded_count"] == 0
        assert len(scan["findings"]) == 1
        assert scan["findings"][0]["size"] == 2956
        assert scan["findings"][0]["span_bytes"] == span_expected
        assert scan["findings"][0]["range_count"] == 2
        assert scan["findings"][0]["decompile_guard"]["should_shield"] is False
    finally:
        mirror.close()


def test_p0_4_sparse_compact_cff_not_shielded_but_sparse_giant_cff_is_shielded(tmp_path: Path) -> None:
    """Compact sparse CFF (2,956 B body / 1.8 MB span) warns without shielding; giant sparse CFF (>8 KB body) shields."""
    text_base = 0x100000
    chunk1_start = 0x100000
    cff_small = _build_cff_chunk(chunk1_start, num_cases=14, pad_to_bytes=1600)
    chunk2_start = 0x2B7000
    chunk2_len = 2956 - len(cff_small)
    assert chunk2_len > 0

    blob_small = bytearray((chunk2_start + chunk2_len) - text_base)
    blob_small[0 : len(cff_small)] = cff_small
    c2_off = chunk2_start - text_base
    blob_small[c2_off : c2_off + chunk2_len] = _pack([_NOP] * (chunk2_len // 4 - 1) + [_RET])

    prog = SimpleNamespace(getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"))
    body_small = _SparseBody([(chunk1_start, chunk1_start + len(cff_small)), (chunk2_start, chunk2_start + chunk2_len)])
    fn_small = _FakeFunc(chunk1_start, body_small, name="sparse_compact_cff", program=prog)

    (tmp_path / "small").mkdir(parents=True, exist_ok=True)
    mirror_small = _make_mirror(tmp_path / "small", [(text_base, bytes(blob_small), "ram")])
    (tmp_path / "giant").mkdir(parents=True, exist_ok=True)
    # Build genuinely giant sparse CFF: 5,120 B + 5,120 B = 10,240 B across a 128 KB span
    g_c1_start = 0x100000
    g_c1 = _build_cff_chunk(g_c1_start, num_cases=16, pad_to_bytes=5120)
    g_c2_start = 0x120000
    g_c2 = _pack([_NOP] * (5120 // 4 - 1) + [_RET])
    blob_giant = bytearray((g_c2_start + len(g_c2)) - text_base)
    blob_giant[0 : len(g_c1)] = g_c1
    blob_giant[g_c2_start - text_base : g_c2_start - text_base + len(g_c2)] = g_c2
    body_giant = _SparseBody([(g_c1_start, g_c1_start + len(g_c1)), (g_c2_start, g_c2_start + len(g_c2))])
    fn_giant = _FakeFunc(g_c1_start, body_giant, name="sparse_giant_cff", program=prog)
    mirror_giant = _make_mirror(tmp_path / "giant", [(text_base, bytes(blob_giant), "ram")])

    try:
        # Compact sparse CFF: high CFF score, but actual size 2956 < 8192 -> warn, NOT shield
        f_small = ollvm_radar.scan_arm64_ollvm_functions(mirror_small, [fn_small], min_score=0)[0]
        assert f_small.size == 2956
        assert f_small.cff_score >= 65
        g_small = ollvm_radar.should_shield_decompile(f_small)
        assert g_small.should_shield is False
        assert g_small.severity == "warn"
        assert g_small.function_size == 2956

        # Giant sparse CFF: actual body_bytes >= 8192 AND high CFF -> legitimately shielded!
        ws_giant = SimpleNamespace(get_existing_memory_mirror=lambda _pid: mirror_giant)
        guard_giant = analysis._check_decompile_shield(ws_giant, "p1", fn_giant, {"name": "sparse_giant_cff", "entry_point": "0x100000"})
        assert guard_giant is not None
        assert guard_giant.should_shield is True
        assert guard_giant.function_size == len(g_c1) + len(g_c2)
        assert guard_giant.span_bytes == (g_c2_start + len(g_c2)) - g_c1_start
        assert guard_giant.range_count == 2
    finally:
        mirror_small.close()
        mirror_giant.close()


def test_p0_4_body_without_get_address_ranges_still_respects_get_num_addresses() -> None:
    """Even if body lacks getAddressRanges(), getNumAddresses() still prevents false giant shielding."""
    base = 0x100000
    body = _SparseBody([(0x100000, 0x100400), (0x2B7000, 0x2B778C)], expose_ranges=False)
    prog = SimpleNamespace(getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"))
    fn = _FakeFunc(base, body, name="sparse_no_range_iter", program=prog)

    spec = ollvm_radar.extract_ghidra_body_spec(fn)
    assert spec is not None
    assert spec.body_bytes == 2956
    assert spec.span_bytes == 0x2B778C - 0x100000
    assert spec.range_count == 2

    ws = SimpleNamespace(get_existing_memory_mirror=lambda _pid: (_ for _ in ()).throw(AssertionError("should short-circuit before mirror")))
    assert analysis._check_decompile_shield(ws, "p1", fn, {"name": "sparse_no_range_iter", "entry_point": "0x100000"}) is None


def test_p0_4_backedge_into_disjoint_gap_ignored_as_tail_call() -> None:
    """Backward branches landing inside an unowned gap between disjoint chunks are NOT counted as CFF backedges."""
    base = 0x100000
    c1_start, c1_len = 0x100000, 0x40
    gap_target = 0x100100  # Inside the gap, NOT in function body!
    c2_start = 0x100200
    # Chunk 2 branches repeatedly to gap_target (e.g. tail-calls to an unrelated function in the gap)
    c2_insns = [_b(c2_start + i * 4, gap_target) for i in range(16)]
    c2_bytes = _pack(c2_insns)

    blob = bytearray((c2_start + len(c2_bytes)) - base)
    blob[0:c1_len] = _pack([_NOP] * (c1_len // 4))
    blob[c2_start - base : c2_start - base + len(c2_bytes)] = c2_bytes

    body = _SparseBody([(c1_start, c1_start + c1_len), (c2_start, c2_start + len(c2_bytes))])
    fn = _FakeFunc(c1_start, body, name="sparse_tail_calls")
    finding = ollvm_radar.scan_arm64_ollvm_functions(bytes(blob), [fn], base_address=base, min_score=0)[0]
    assert finding.backedge_count == 0
    assert finding.size == c1_len + len(c2_bytes)
    assert finding.range_count == 2


# ---------------------------------------------------------------------------
# 2. P1-2: Deep-offset seed readonly synthesis
# ---------------------------------------------------------------------------


class _SynthInsn:
    def __init__(self, va: int, text: str, length: int = 4) -> None:
        self._va, self._text, self._len = va, text, length

    def getAddress(self) -> _Addr:
        return _Addr(self._va)

    def getMinAddress(self) -> _Addr:
        return _Addr(self._va)

    def getLength(self) -> int:
        return self._len

    def getMnemonicString(self) -> str:
        return self._text.split(None, 1)[0]

    def getFlowType(self) -> Any:
        return SimpleNamespace(isCall=lambda: False, isConditional=lambda: False, isComputed=lambda: False)

    def getFlows(self) -> list[Any]:
        return []

    def __str__(self) -> str:
        return self._text


def test_p1_2_deep_offset_seed_synthesizes_readonly_under_read_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deep basic block (>= entry + _SYNTH_MAX_BYTES) inside a large seeded function synthesizes readonly with bounds_source='seed_catalog_window'."""
    seed_entry = 0x100000
    seed_end = 0x110000  # 64 KiB large seeded function
    deep_va = seed_entry + analysis._SYNTH_MAX_BYTES + 0x200  # Well beyond _SYNTH_MAX_BYTES

    catalog = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000,
        functions=(
            SeedFunction(entry=seed_entry, end=seed_end, name="huge_seeded_fn", source="macho_func_starts"),
        ),
        data_in_code=(),
        file_size=0x20000,
        file_mtime_ns=1,
    )

    # Mid-function basic block (NO prologue, NO ret!) — previously rejected by require_function_like!
    pseudo_map = {
        deep_va: _SynthInsn(deep_va, "add w0, w0, #0x42"),
        deep_va + 4: _SynthInsn(deep_va + 4, "eor w1, w0, w2"),
        deep_va + 8: _SynthInsn(deep_va + 8, "add w0, w1, #0x7"),
    }

    class _FakePseudo:
        def disassemble(self, addr: Any) -> Any:
            return pseudo_map.get(addr.getOffset())

    monkeypatch.setattr(analysis, "_try_new_pseudo_disassembler", lambda _prog: _FakePseudo())

    block = SimpleNamespace(
        isExecute=lambda: True,
        isInitialized=lambda: True,
        getEnd=lambda: _Addr(0x11FFFF),
    )
    prog = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: block),
        getListing=lambda: SimpleNamespace(
            getInstructionAt=lambda _a: None,
            getDefinedDataAt=lambda _a: None,
            getDataAt=lambda _a: None,
        ),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionContaining=lambda _a: None,
            getFunctionAt=lambda _a: None,
            getFunctions=lambda _a, _fwd: [],
        ),
        getSymbolTable=lambda: SimpleNamespace(
            getPrimarySymbol=lambda _a: None,
            getPrimarySymbolIterator=lambda _a, _fwd: [],
        ),
        getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda s: _Addr(int(s, 16)),
        getFunctionContaining=lambda _a: None,
        getFunctionAt=lambda _a: None,
    )
    # Read-lock state: needs_seed_materialization -> False, force -> False, auto_synthesize -> None
    ws = SimpleNamespace(
        get=lambda _pid: api,
        load_seed_catalog=lambda _pid: catalog,
        needs_seed_materialization=lambda _pid, _addr=None: False,
        materialize_seed_function=lambda _pid, _va: (_ for _ in ()).throw(AssertionError("must not materialize under read lock")),
    )

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    decompile = {t.name: t.handler for t in reg.all_tools()}["decompile_function"]

    res = decompile("p1", f"0x{deep_va:x}", force=False)
    assert res["decompile_status"] == "synthesized_readonly"
    assert res["bounds_source"] == "seed_catalog_window"
    assert res["name"] == "huge_seeded_fn"
    assert res["synthesized_bounds"] == {"start": f"0x{deep_va:x}", "end": f"0x{deep_va + 11:x}"}
    assert res["instruction_count"] == 3
    assert "0x42" in res["c"]

    # Non-seeded mid-function basic block (outside seed catalog) still fails under strict auto-synth
    outside_va = 0x115000
    pseudo_map[outside_va] = _SynthInsn(outside_va, "add w0, w0, #0x1")
    pseudo_map[outside_va + 4] = _SynthInsn(outside_va + 4, "add w0, w0, #0x2")
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decompile("p1", f"0x{outside_va:x}", force=False)


# ---------------------------------------------------------------------------
# 3. P1-3a: disassemble_range 3rd positional hex end
# ---------------------------------------------------------------------------


def test_p1_3_disassemble_range_accepts_hex_end_as_third_positional_arg() -> None:
    start_va = 0x100000

    class _FakeInsn:
        def __init__(self, va: int, mn: str, text: str) -> None:
            self._va, self._mn, self._text = va, mn, text

        def getAddress(self) -> _Addr:
            return _Addr(self._va)

        def getLength(self) -> int:
            return 4

        def getBytes(self) -> bytes:
            return b"\x1f\x20\x03\xd5"

        def getMnemonicString(self) -> str:
            return self._mn

        def getFlowType(self) -> str:
            return "FALL_THROUGH"

        def __str__(self) -> str:
            return self._text

    insn_map = {start_va + i * 4: _FakeInsn(start_va + i * 4, "nop" if i % 2 == 0 else "bl", "nop" if i % 2 == 0 else "bl 0x200000") for i in range(64)}
    block = SimpleNamespace(contains=lambda a: start_va <= a.getOffset() < start_va + 0x20000)
    prog = SimpleNamespace(
        getListing=lambda: SimpleNamespace(getInstructionAt=lambda a: insn_map.get(a.getOffset())),
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: block),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda s: _Addr(int(s, 16)),
    )
    ws = SimpleNamespace(get=lambda _pid: api)

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, ws)  # type: ignore[arg-type]
    disasm = {t.name: t.handler for t in reg.all_tools()}["disassemble_range"]

    # 3rd positional arg "0x100010" > start 0x100000 -> treated as end (eff_len = 16 -> 4 insns)
    res_lower = disasm("p1", "0x100000", "0x100010")
    assert res_lower["length"] == 16
    assert res_lower["instruction_count"] == 4
    assert res_lower["complete"] is True

    # Uppercase 0X prefix works identically
    res_upper = disasm("p1", "0x100000", "0X100018")
    assert res_upper["length"] == 24
    assert res_upper["instruction_count"] == 6

    # Span exceeding unfiltered 65536 cap is still rejected cleanly
    with pytest.raises(ToolInputError, match="length 必须在 1 到 65536 之间"):
        disasm("p1", "0x100000", "0x120000")

    # Span within 131072 cap WITH filter_pattern is accepted
    res_filtered = disasm("p1", "0x100000", "0x118000", filter_pattern="bl")
    assert res_filtered["length"] == 0x18000

    # Malformed 0x string raises SAF-48 compliant error without echoing bad token
    with pytest.raises(ToolInputError) as exc_bad:
        disasm("p1", "0x100000", "0x/secret/bad")
    assert "/secret/bad" not in str(exc_bad.value)


# ---------------------------------------------------------------------------
# 4. P1-3b: security_scan comma-separated categories
# ---------------------------------------------------------------------------


def test_p1_3_security_scan_accepts_comma_separated_categories(monkeypatch: pytest.MonkeyPatch) -> None:
    assert triage.normalize_security_categories("crypto,anti_debug") == [
        "crypto_constants",
        "weak_crypto",
        "anti_debug",
    ]
    assert triage.normalize_security_categories(" anti_debug , environment_detection , ") == [
        "anti_debug",
        "environment_detection",
    ]
    with pytest.raises(ToolInputError, match="categories 不能为空"):
        triage.normalize_security_categories(" , ")

    prog = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: []),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
        getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=lambda _a: None),
        getListing=lambda: SimpleNamespace(getDataContaining=lambda _a: None),
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=lambda _a: []),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}")
        ),
    )
    ws = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: prog),
        analysis_state=lambda _pid: {"analysis_profile": "full"},
    )
    reg = ToolRegistry()
    triage.register_triage_tools(reg, ws, SimpleNamespace(active_job_for=lambda _: None))  # type: ignore[arg-type]
    sec_scan = {t.name: t.handler for t in reg.all_tools()}["security_scan"]

    # Annotation widened to list[str] | str | None
    sig = inspect.signature(sec_scan)
    assert "str" in str(sig.parameters["categories"].annotation)

    monkeypatch.setattr(triage, "_imports", lambda _p: iter([]))
    monkeypatch.setattr(triage, "_load_memory_image", lambda *_a, **_kw: SimpleNamespace(blocks=[], skipped_blocks=0, skipped_bytes=0))

    report = sec_scan("p1", categories="anti_debug, crypto")
    assert report["categories"] == ["anti_debug", "crypto_constants", "weak_crypto"]


# ---------------------------------------------------------------------------
# 5. Stale old tool names cleaned in runtime hints
# ---------------------------------------------------------------------------


def test_clean_stale_old_tool_names_in_runtime_hints(monkeypatch: pytest.MonkeyPatch) -> None:
    # 5a) analysis.py _skeleton_next_step uses analyze(engine='symexec', ...) instead of sym_analyze(...)
    reg = ToolRegistry(max_default_tools=None)
    desc = "辅助工具。\n\n输入输出与副作用：无。\n\n何时使用：测试。\n"
    reg.register(ToolDefinition("sym_analyze", desc, lambda: {}))
    hint = analysis._skeleton_next_step("0x100000", reg)
    assert "analyze(engine='symexec'" in hint
    assert "sym_analyze(" not in hint

    # 5b) android.py jni_natives jadx_hint uses analyze(engine='jadx', ...) instead of jadx_analyze(...)
    fake_elf = SimpleNamespace(getExecutableFormat=lambda: "Executable and Linking Format (ELF)")
    ws_android = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: fake_elf),
        source_of=lambda _pid: None,
    )
    monkeypatch.setattr(android, "_run_scan_jni", lambda *_a, **_kw: SimpleNamespace(jni_onload=None, exported=[], registered=[], errors=[]))
    monkeypatch.setattr(android, "_natives_report", lambda *_a, **_kw: {"natives": []})
    reg_android = ToolRegistry()
    android.register_android_tools(reg_android, ws_android, jadx_enabled=True)  # type: ignore[arg-type]
    jni_natives = {t.name: t.handler for t in reg_android.all_tools()}["jni_natives"]
    res_jni = jni_natives("p1")
    assert "analyze(engine='jadx'" in res_jni["jadx_hint"]
    assert "jadx_analyze(" not in res_jni["jadx_hint"]

    # 5c) inspection.py _function_for_deobfuscate uses inspect(kind='deobfuscate', ...) instead of ollvm_deobfuscate
    nearest_fn = SimpleNamespace(getEntryPoint=lambda: "0x18b900", getName=lambda: "FUN_0018b900")
    api_no_fn = SimpleNamespace(toAddr=lambda v: v, getFunctionContaining=lambda _a: None)
    prog_with_nearest = SimpleNamespace(getFunctionManager=lambda: SimpleNamespace(getFunctionBefore=lambda _a: nearest_fn))
    prog_no_nearest = SimpleNamespace(getFunctionManager=lambda: SimpleNamespace(getFunctionBefore=lambda _a: None, getFunctions=lambda _a, _b: []))

    with pytest.raises(ToolInputError) as exc1:
        inspection._function_for_deobfuscate(api_no_fn, prog_with_nearest, "0x18ba14")
    assert "inspect(kind='deobfuscate'" in str(exc1.value)
    assert "ollvm_deobfuscate" not in str(exc1.value)

    with pytest.raises(ToolInputError) as exc2:
        inspection._function_for_deobfuscate(api_no_fn, prog_no_nearest, "0x18ba14")
    assert "inspect(kind='deobfuscate'" in str(exc2.value)
    assert "ollvm_deobfuscate" not in str(exc2.value)
