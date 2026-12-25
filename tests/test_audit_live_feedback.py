"""Regression suite for live /api/feedback production bug & perf clusters (C-1, C-4, C-5b, C-7a, C-8, C-9, C-10)."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
import struct
import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Any
import zipfile

import httpx
import pytest

from ghidra_mcp import analyzers, const_prop, ollvm_strip
from ghidra_mcp.analyzers import (
    BASIC_CONSTANT_REFERENCE_ANALYZER,
    CALL_FIXUP_ANALYZER,
    CREATE_ADDRESS_TABLES_ANALYZER,
    DECOMPILER_SWITCH_ANALYZER,
    NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    OBJC_MESSAGE_ANALYZER,
    SHARED_RETURN_CALLS_ANALYZER,
    STACK_ANALYZER,
    ProgramTraits,
)
from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import JadxInstanceSlot, JadxPlugin, JadxPluginConfig
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.micro_decompile import micro_decompile_slice
from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode, strip_ollvm_cfg
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import inspection, listing
from ghidra_mcp.tools.jadx_plugin_tools import _dispatch_jadx_action
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.triage_plugin_tools import register_triage_plugin_tools
from ghidra_mcp.tools.wasm_plugin_tools import build_wasm_sandbox_api, register_wasm_tools
from ghidra_mcp.triage_plugin import DecisionResult, TriagePlugin, TriagePluginConfig


def _ins(addr: int, mnem: str, ops: str = "") -> InstructionNode:
    return InstructionNode(address=addr, mnemonic=mnem, operands=ops, text=f"{mnem} {ops}".strip())


def _load_wasm_sidecar_engine() -> Any:
    engine_path = Path(__file__).resolve().parents[1] / "sidecar" / "wasm" / "engine.py"
    spec = importlib.util.spec_from_file_location("wasm_sidecar_engine_live_test", engine_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_minimal_dex_with_strings(*strings: str) -> bytes:
    """Construct a valid minimal DEX header + string_ids + MUTF-8 string_data_items."""
    sorted_strs = sorted(set(strings))
    header_size = 0x70
    str_ids_off = header_size
    str_data_start = str_ids_off + len(sorted_strs) * 4
    data_blob = bytearray()
    offsets: list[int] = []
    for s in sorted_strs:
        offsets.append(str_data_start + len(data_blob))
        raw = s.encode("utf-8")
        assert len(raw) < 0x80
        data_blob.append(len(raw))
        data_blob.extend(raw)
        data_blob.append(0)
    while len(data_blob) % 4:
        data_blob.append(0)
    file_size = str_data_start + len(data_blob)

    hdr = bytearray(header_size)
    hdr[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", hdr, 32, file_size)
    struct.pack_into("<I", hdr, 36, header_size)
    struct.pack_into("<I", hdr, 40, 0x12345678)
    struct.pack_into("<II", hdr, 56, len(sorted_strs), str_ids_off if sorted_strs else 0)
    str_ids = b"".join(struct.pack("<I", off) for off in offsets)
    return bytes(hdr) + str_ids + bytes(data_blob)


# ---------------------------------------------------------------------------
# 1. C-1: micro_decompile.py:285 UnboundLocalError: tag on slice_addresses
# ---------------------------------------------------------------------------


def test_c1_micro_decompile_slice_branches_exiting_slice_no_unbound_local_error() -> None:
    insns = [
        {"address": "0x401000", "mnemonic": "cmp", "operands": "w0, #0"},
        {"address": "0x401004", "mnemonic": "b.eq", "operands": "0x401010"},  # inside slice
        {"address": "0x401008", "mnemonic": "b", "operands": "0x402000"},     # outside slice!
        {"address": "0x401010", "mnemonic": "cbz", "operands": "w1, 0x403000"},  # outside slice!
        {"address": "0x401014", "mnemonic": "movz", "operands": "x8, #0x4000"},
        {"address": "0x401018", "mnemonic": "br", "operands": "x8"},          # resolved outside slice!
        {"address": "0x402000", "mnemonic": "ret", "operands": ""},
    ]
    res = micro_decompile_slice(
        insns,
        entry_va="0x401000",
        slice_addrs=["0x401000", "0x401008", "0x401010", "0x401014"],
    )
    assert res["ok"] is True
    code = res["pseudocode"]
    assert "goto block_0x401010;" in code
    assert "goto block_0x402000 /* outside slice */;" in code
    assert "goto block_0x403000 /* outside slice */;" in code
    assert "goto block_0x4000 /* outside slice */;" in code


# ---------------------------------------------------------------------------
# 2. C-4: analyzers.py fast profile disables slow Basic Constant Reference & Switch on <50 MiB ELF/PE
# ---------------------------------------------------------------------------


def test_c4_fast_profile_disables_basic_const_ref_and_decompiler_switch_on_small_elf_and_pe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GHIDRA_MCP_LARGE_BINARY_MB", raising=False)
    small_arm64_elf = ProgramTraits("elf", 8 * 1024 * 1024, "AARCH64:LE:64:v8A")
    small_x86_pe = ProgramTraits("pe", 6 * 1024 * 1024, "x86:LE:64:default")

    elf_disabled = analyzers.fast_disabled_analyzers(small_arm64_elf)
    assert BASIC_CONSTANT_REFERENCE_ANALYZER in elf_disabled
    assert DECOMPILER_SWITCH_ANALYZER in elf_disabled
    assert CALL_FIXUP_ANALYZER in elf_disabled
    assert STACK_ANALYZER not in elf_disabled
    assert NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER not in elf_disabled

    pe_disabled = analyzers.fast_disabled_analyzers(small_x86_pe)
    assert BASIC_CONSTANT_REFERENCE_ANALYZER in pe_disabled
    assert DECOMPILER_SWITCH_ANALYZER in pe_disabled
    assert CALL_FIXUP_ANALYZER not in pe_disabled

    elf_plan = analyzers.plan_for_profile("fast", None, (), traits=small_arm64_elf)
    plan_map = dict(elf_plan.analyzers)
    assert plan_map[BASIC_CONSTANT_REFERENCE_ANALYZER] is False
    assert plan_map[DECOMPILER_SWITCH_ANALYZER] is False
    for expected in (
        OBJC_MESSAGE_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
    ):
        assert plan_map[expected] is False


# ---------------------------------------------------------------------------
# 3. C-5b: const_prop_search range scoping & 64 KiB sandbox/deadline checks
# ---------------------------------------------------------------------------


def _encode_arm64_const_cmp(val32: int) -> bytes:
    lo16 = val32 & 0xFFFF
    hi16 = (val32 >> 16) & 0xFFFF
    movz = 0x52800000 | (lo16 << 5) | 8
    movk = 0x72800000 | (1 << 21) | (hi16 << 5) | 8
    cmp_w = (1 << 30) | (1 << 29) | 0x0B000000 | (8 << 16) | (0 << 5) | 31
    ret = 0xD65F03C0
    return struct.pack("<IIII", movz, movk, cmp_w, ret)


def test_c5b_const_prop_search_range_scoping_on_mirror_and_buffer(tmp_path: Path) -> None:
    nop = struct.pack("<I", 0xD503201F)
    fn_a = _encode_arm64_const_cmp(0x11112222)  # @ 0x100000..0x10000c
    fn_b = _encode_arm64_const_cmp(0xCAFEBABE)  # @ 0x101000..0x10100c
    fn_c = _encode_arm64_const_cmp(0xCAFEBABE)  # @ 0x102000..0x10200c
    blob = (
        fn_a
        + nop * ((0x1000 - len(fn_a)) // 4)
        + fn_b
        + nop * ((0x1000 - len(fn_b)) // 4)
        + fn_c
    )

    # Raw buffer range scan
    buf_hits = const_prop.scan_arm64_computed_constants(
        blob, base_address=0x100000, start_address="0x101000", end_address="0x10100c"
    )
    assert [h.address for h in buf_hits if h.value == 0xCAFEBABE] == [0x101008]

    bin_path = tmp_path / "c5b.mcp_mem.bin"
    meta_path = tmp_path / "c5b.mcp_mem.meta.json"
    bin_path.write_bytes(blob)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00100000", size=len(blob), file_offset=0, space_name="ram"),),
        len(blob),
    )

    class _WS:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace())

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

    try:
        reg = ToolRegistry()
        inspection.register_inspection_tools(reg, _WS())  # type: ignore[arg-type]
        search_const = {t.name: t.handler for t in reg.all_tools()}["const_prop_search"]

        scoped = search_const(
            "p1", value="0xcafebabe", start_address="0x101000", end_address="0x101010"
        )
        assert scoped["total"] == 1
        assert scoped["start_address"] == "0x101000"
        assert scoped["end_address"] == "0x101010"
        assert [m["address"] for m in scoped["matches"]] == [0x101008]

        with pytest.raises(ToolInputError, match="end_address"):
            search_const("p1", value="0xcafebabe", start_address="0x102000", end_address="0x101000")
        with pytest.raises(ToolInputError, match="start_address"):
            search_const("p1", value="0xcafebabe", start_address="not_hex")
    finally:
        mirror.close()


def test_c5b_const_prop_respects_sandbox_cancel_and_deadline_without_poisoning_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Build 2 MiB of ARM64 instructions with a known constant at start and end
    head = _encode_arm64_const_cmp(0x13572468)
    tail = _encode_arm64_const_cmp(0x86427531)
    filler_words = (2 * 1024 * 1024 - len(head) - len(tail)) // 4
    big_blob = head + (struct.pack("<I", 0xD503201F) * filler_words) + tail

    bin_path = tmp_path / "big.mcp_mem.bin"
    meta_path = tmp_path / "big.mcp_mem.meta.json"
    bin_path.write_bytes(big_blob)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00100000", size=len(big_blob), file_offset=0, space_name="ram"),),
        len(big_blob),
    )

    sandbox_state = {"deadline": None, "cancelled": False}
    fake_sb = ModuleType("ghidra_mcp.code_sandbox")
    fake_sb.current_sandbox_deadline = lambda: sandbox_state["deadline"]  # type: ignore[attr-defined]
    fake_sb.is_sandbox_cancelled = lambda: sandbox_state["cancelled"]  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.code_sandbox", fake_sb)

    cache_store: dict[tuple[str, str], Any] = {}

    class _WS:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace())

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in cache_store:
                cache_store[(pid, key)] = loader()
            return cache_store[(pid, key)]

    try:
        reg = ToolRegistry()
        inspection.register_inspection_tools(reg, _WS())  # type: ignore[arg-type]
        search_const = {t.name: t.handler for t in reg.all_tools()}["const_prop_search"]

        # 1) Already-expired sandbox deadline aborts immediately (< 100ms) and does NOT cache partial index
        sandbox_state["deadline"] = time.monotonic() - 0.01
        t0 = time.monotonic()
        timed = search_const("p_big", value=0x86427531)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5
        assert timed["partial"] is True
        assert timed["timed_out"] is True
        assert timed["total"] == 0
        assert cache_store == {}

        # 2) Once sandbox deadline is cleared, full scan succeeds and finds tail constant
        sandbox_state["deadline"] = None
        full = search_const("p_big", value=0x86427531)
        assert full.get("timed_out") is None
        assert full["total"] == 1
        assert len(cache_store) == 1
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 4. C-7a: Mach-O LC_DYLD_CHAINED_FIXUPS jump-table decoding & proved_complete guard
# ---------------------------------------------------------------------------


def _build_macho_chained_fixups_mirror(
    tmp_path: Path,
    *,
    table_offset_in_data: int = 0x100,
    slots: list[int],
) -> tuple[MemoryMirror, int]:
    """Synthesize a 64-bit Mach-O MemoryMirror with LC_DYLD_CHAINED_FIXUPS (DYLD_CHAINED_PTR_64_OFFSET)."""
    image_base = 0x100000000
    text_va, text_sz = 0x100000000, 0x10000
    data_va, data_sz = 0x100010000, 0x4000
    link_va, link_sz = 0x100014000, 0x1000
    link_fileoff = 0x14000

    # Build dyld_chained_fixups_header + dyld_chained_starts_in_image (3 segments) + seg[1] (__DATA_CONST)
    # header (28 bytes): fixups_version=0, starts_offset=32, imports_offset=0, symbols_offset=0, imports_count=0, imports_format=1, symbols_format=0
    fixup_hdr = struct.pack("<IIIIIII", 0, 32, 0, 0, 0, 1, 0) + b"\x00" * 4
    # starts_in_image at offset 32: seg_count=3, seg_info_offset=[0, 16, 0] -> seg[1] at 32 + 16 = 48
    starts_img = struct.pack("<IIII", 3, 0, 16, 0)
    # dyld_chained_starts_in_segment: size=24, page_size=0x4000, pointer_format=6 (DYLD_CHAINED_PTR_64_OFFSET),
    # segment_offset=0x10000, max_valid_pointer=0, page_count=1, page_start=0
    starts_seg1 = struct.pack("<IHHQIHH", 24, 0x4000, 6, data_va - image_base, 0, 1, 0)
    fixups_blob = fixup_hdr + starts_img + starts_seg1

    cmds = bytearray()
    for name, vmaddr, vmsize, fileoff, filesize, prot in (
        (b"__TEXT", text_va, text_sz, 0, text_sz, 5),
        (b"__DATA_CONST", data_va, data_sz, 0x10000, data_sz, 3),
        (b"__LINKEDIT", link_va, link_sz, link_fileoff, link_sz, 1),
    ):
        cmds.extend(
            struct.pack(
                "<II16sQQQQIIII",
                0x19,  # LC_SEGMENT_64
                72,
                name.ljust(16, b"\x00"),
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                prot,
                prot,
                0,
                0,
            )
        )
    # LC_DYLD_CHAINED_FIXUPS = 0x80000034 (size 16: cmd, cmdsize, dataoff, datasize)
    cmds.extend(struct.pack("<IIII", 0x80000034, 16, link_fileoff, len(fixups_blob)))
    mach_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(cmds), 0, 0)

    text_buf = bytearray(text_sz)
    text_buf[0 : len(mach_hdr) + len(cmds)] = mach_hdr + cmds

    data_buf = bytearray(data_sz)
    for idx, val in enumerate(slots):
        struct.pack_into("<Q", data_buf, table_offset_in_data + idx * 8, val & 0xFFFFFFFFFFFFFFFF)

    link_buf = bytearray(link_sz)
    link_buf[0 : len(fixups_blob)] = fixups_blob

    full_blob = bytes(text_buf) + bytes(data_buf) + bytes(link_buf)
    bin_path = tmp_path / "macho_cf.mcp_mem.bin"
    meta_path = tmp_path / "macho_cf.mcp_mem.meta.json"
    bin_path.write_bytes(full_blob)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (
            MappedBlockMeta(start_text="100000000", size=text_sz, file_offset=0, space_name="ram"),
            MappedBlockMeta(start_text="100010000", size=data_sz, file_offset=text_sz, space_name="ram"),
            MappedBlockMeta(start_text="100014000", size=link_sz, file_offset=text_sz + data_sz, space_name="ram"),
        ),
        len(full_blob),
    )
    return mirror, data_va + table_offset_in_data


def test_c7a_ollvm_deobfuscate_decodes_macho_chained_fixups_and_blocks_bind_ordinals(
    tmp_path: Path,
) -> None:
    image_base = 0x100000000
    case0 = 0x100004100
    case1 = 0x100004140
    # Slot 0: DYLD_CHAINED_PTR_64_OFFSET with next=1 -> case0
    slot0 = (1 << 51) | (case0 - image_base)
    # Slot 1: DYLD_CHAINED_PTR_64_OFFSET LAST in chain (next=0!) -> case1 (previously failed (u64>>36)==0!)
    slot1 = case1 - image_base
    # Slot 2: DYLD_CHAINED_PTR_64_OFFSET BIND import ordinal with low bits 0x4374 (must NEVER become 0x100004374!)
    slot2_bind = (1 << 63) | 0x4374

    mirror, table_va = _build_macho_chained_fixups_mirror(
        tmp_path, slots=[slot0, slot1, slot2_bind]
    )
    blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004018,
            instructions=(
                _ins(0x100004000, "ADRP", f"x20, 0x{table_va & ~0xFFF:x}"),
                _ins(0x100004004, "ADD", f"x20, x20, #0x{table_va & 0xFFF:x}"),
                _ins(0x100004008, "LDR", "x8, [x20, x0, LSL #3]"),
                _ins(0x10000400C, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=case0, end_address=case0 + 4, instructions=(_ins(case0, "RET"),)),
        BasicBlockNode(address=case1, end_address=case1 + 4, instructions=(_ins(case1, "RET"),)),
    ]

    class _Addr:
        def __init__(self, v: int) -> None:
            self._v = v

        def getOffset(self) -> int:
            return self._v

        def __str__(self) -> str:
            return f"0x{self._v:x}"

    exec_blk = SimpleNamespace(
        isExecute=lambda: True,
        isInitialized=lambda: True,
        isOverlay=lambda: False,
        getStart=lambda: _Addr(0x100004000),
        getEnd=lambda: _Addr(0x10000FFFF),
        getSize=lambda: 0xC000,
    )
    fake_fn = SimpleNamespace(
        getEntryPoint=lambda: _Addr(0x100004000),
        getName=lambda: "FUN_100004000",
        getBody=lambda: None,
        getBasicBlocks=lambda: blocks,
    )
    fake_prog = SimpleNamespace(
        getImageBase=lambda: _Addr(image_base),
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: [exec_blk]),
        getListing=lambda: None,
    )
    fake_api = SimpleNamespace(
        getCurrentProgram=lambda: fake_prog,
        toAddr=lambda s: _Addr(int(str(s), 0)),
        getFunctionContaining=lambda _a: fake_fn,
    )
    fake_ws = SimpleNamespace(
        get=lambda _pid: fake_api,
        get_memory_mirror=lambda _pid: mirror,
        get_existing_memory_mirror=lambda _pid: mirror,
        xref_cache_path=lambda _pid: None,
    )

    try:
        reg = ToolRegistry()
        inspection.register_inspection_tools(reg, fake_ws)  # type: ignore[arg-type]
        deobf = {t.name: t.handler for t in reg.all_tools()}["ollvm_deobfuscate"]
        out = deobf("pid_macho_cf", address="0x100004000", mode="cfg")

        assert len(out["indirect_branches"]) == 1
        site = out["indirect_branches"][0]
        assert site["table_base"] == f"0x{table_va:x}"
        assert site["resolved_targets"] == [f"0x{case0:x}", f"0x{case1:x}"]
        assert "0x100004374" not in site["resolved_targets"]
        assert site["chained_fixup_decoded"] is True
        assert site["status"] == "partial"
        assert "proved_complete" not in out["edge_summary"]["by_evidence"]
        assert out["edge_summary"]["by_evidence"].get("inferred", 0) == 2
    finally:
        mirror.close()


def test_c7a_ollvm_strip_downgrades_unresolved_table_base_and_out_of_bounds_targets() -> None:
    # 1) Direct register jump (table_base=None) must NOT claim proved_complete
    direct_blocks = [
        BasicBlockNode(
            address=0x401000,
            end_address=0x40100C,
            instructions=(
                _ins(0x401000, "ADR", "x8, 0x401020"),
                _ins(0x401004, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=0x401020, end_address=0x401024, instructions=(_ins(0x401020, "RET"),)),
    ]
    res_direct = strip_ollvm_cfg(direct_blocks)
    assert len(res_direct.indirect_branches) == 1
    assert res_direct.indirect_branches[0].table_base is None
    assert res_direct.indirect_branches[0].effective_status == "partial"
    assert all(e.evidence == "inferred" for e in res_direct.recovered_edges)

    # 2) Target outside block_map (even if within +0x374 of entry!) must downgrade to partial/inferred
    table_va = 0x100080000
    bogus_near_target = 0x100004374
    near_blocks = [
        BasicBlockNode(
            address=0x100008000,
            end_address=0x100008014,
            instructions=(
                _ins(0x100008000, "ADRP", "x20, 0x100080000"),
                _ins(0x100008004, "MOV", "x8, #0"),
                _ins(0x100008008, "LDR", "x8, [x20, x8, LSL #3]"),
                _ins(0x10000800C, "BR", "x8"),
            ),
        ),
    ]
    res_near = strip_ollvm_cfg(
        near_blocks,
        memory={table_va: bogus_near_target.to_bytes(8, "little")},
        valid_target_ranges=[(0x100004000, 0x100020000)],
    )
    assert res_near.indirect_branches[0].resolved_targets == (bogus_near_target,)
    assert res_near.indirect_branches[0].effective_status == "partial"
    assert res_near.recovered_edges[0].evidence == "inferred"

    # 3) Format-blind heuristic fallback rejects bit 63 == 1 (bind bit) and plain pointers
    raw_bind = (1 << 63) | (1 << 51) | 0x4200
    assert (
        ollvm_strip._try_decode_chained_fixup_target(
            raw_bind, [(0x100004000, 0x100010000)], image_base=0x100000000
        )
        is None
    )


# ---------------------------------------------------------------------------
# 5. C-8: Wasmtime shared_memory / wasm_threads & wasm query alias
# ---------------------------------------------------------------------------


def test_c8_wasm_engine_enables_wasm_threads_and_shared_memory_safely() -> None:
    import base64

    engine_mod = _load_wasm_sidecar_engine()
    # Minimal valid 8-byte WASM module header (\0asm version 1)
    minimal_wasm_b64 = base64.b64encode(b"\x00asm\x01\x00\x00\x00").decode("ascii")
    seen_configs: list[Any] = []

    class _ModernConfig:
        def __init__(self) -> None:
            self.consume_fuel = False
            self.cranelift_nan_canonicalization = False
            self.wasm_relaxed_simd_deterministic = False
            self.wasm_threads = False
            self.shared_memory = False
            seen_configs.append(self)

    class _LegacyConfig:
        def __init__(self) -> None:
            self.consume_fuel = False
            seen_configs.append(self)

    fake_wt_modern = SimpleNamespace(
        Config=_ModernConfig,
        Engine=lambda cfg: ("engine", cfg),
        Module=lambda eng, data: ("module", eng, len(data)),
    )
    fake_wt_legacy = SimpleNamespace(
        Config=_LegacyConfig,
        Engine=lambda cfg: ("engine", cfg),
        Module=lambda eng, data: ("module", eng, len(data)),
    )

    orig_wt = engine_mod.wasmtime
    try:
        engine_mod.wasmtime = fake_wt_modern
        ctx = engine_mod._prepare_runtime({"wasm_base64": minimal_wasm_b64})
        assert ctx["engine"][0] == "engine"
        cfg_mod = seen_configs[-1]
        assert cfg_mod.consume_fuel is True
        assert cfg_mod.wasm_threads is True
        assert cfg_mod.shared_memory is True

        # Legacy wasmtime without wasm_threads / shared_memory attrs must never fail
        engine_mod.wasmtime = fake_wt_legacy
        ctx_leg = engine_mod._prepare_runtime({"wasm_base64": minimal_wasm_b64})
        assert ctx_leg["engine"][0] == "engine"
        assert seen_configs[-1].consume_fuel is True
    finally:
        engine_mod.wasmtime = orig_wt


def test_c8_wasm_plugin_tools_accepts_query_alias_in_search_and_strings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    from ghidra_mcp.tools import wasm_plugin_tools

    wasm_b64 = base64.b64encode(b"\x00asm\x01\x00\x00\x00").decode("ascii")
    jobs: list[tuple[str, dict[str, Any]]] = []

    class _FakeWasmPlugin:
        enabled = True
        config = SimpleNamespace(max_input_bytes=1024 * 1024, files_mount="/files")

        async def run_job(
            self, action: str, payload: dict[str, Any], *, timeout_seconds: float | None = None
        ) -> dict[str, Any]:
            jobs.append((action, dict(payload)))
            return {"ok": True, "action": action, "payload": payload}

    plugin = _FakeWasmPlugin()
    reg = ToolRegistry()
    register_wasm_tools(reg, wasm_plugin=plugin)  # type: ignore[arg-type]
    wasm_tool = reg.get("wasm_analyze").handler

    # Top-level query= and args={"query": ...} for search -> mapped to payload["ascii"]
    asyncio.run(wasm_tool(action="search", wasm_base64=wasm_b64, query="flag{"))
    assert jobs[-1][0] == "search" and jobs[-1][1]["ascii"] == "flag{"

    asyncio.run(wasm_tool(action="search", wasm_base64=wasm_b64, args={"query": "aes_key"}))
    assert jobs[-1][0] == "search" and jobs[-1][1]["ascii"] == "aes_key"

    # Top-level query= and args={"query": ...} for strings -> mapped to payload["contains"]
    asyncio.run(wasm_tool(action="strings", wasm_base64=wasm_b64, query="http"))
    assert jobs[-1][0] == "strings" and jobs[-1][1]["contains"] == "http"

    # Sandbox API wasm.search(..., query=...) and wasm.strings(..., query=...)
    monkeypatch.setattr(
        wasm_plugin_tools, "run_coro_on_wasm_loop", lambda coro, **_k: asyncio.run(coro)
    )
    sb_api = build_wasm_sandbox_api(plugin)  # type: ignore[arg-type]
    sb_api["search"](wasm_base64=wasm_b64, query="vmp_dispatch")
    assert jobs[-1][0] == "search" and jobs[-1][1]["ascii"] == "vmp_dispatch"
    sb_api["strings"](wasm_base64=wasm_b64, query="bearer")
    assert jobs[-1][0] == "strings" and jobs[-1][1]["contains"] == "bearer"


# ---------------------------------------------------------------------------
# 6. C-9: tools/listing.py .eh_frame / unwind metadata tagging & demotion
# ---------------------------------------------------------------------------


def test_c9_references_list_tags_and_sorts_unwind_metadata_blocks() -> None:
    class _Addr(str):
        def getOffset(self) -> int:
            return int(self, 16)

        def getAddressSpace(self) -> str:
            return "ram"

        def subtract(self, other: object) -> int:
            return int(self, 16) - int(str(other), 16)

    def _blk(name: str, start: int, size: int, *, exec_flag: bool = False) -> Any:
        return SimpleNamespace(
            getName=lambda: name,
            getStart=lambda: _Addr(f"{start:08x}"),
            getSize=lambda: size,
            isInitialized=lambda: True,
            isExecute=lambda: exec_flag,
        )

    blocks = [
        _blk(".text", 0x00401000, 0x2000, exec_flag=True),
        _blk(".rodata", 0x00403000, 0x1000),
        _blk(".eh_frame", 0x00405000, 0x1000),
        _blk(".ARM.exidx", 0x00407000, 0x400),
    ]

    def _ref(src: str, dst: str, rtype: str) -> Any:
        rt = type("RefType", (), {"__str__": lambda _s: rtype, "isFlow": lambda _s: "CALL" in rtype})()
        return SimpleNamespace(
            getFromAddress=lambda: _Addr(src),
            getToAddress=lambda: _Addr(dst),
            getReferenceType=lambda: rt,
            getOperandIndex=lambda: 0,
            isPrimary=lambda: True,
            getSource=lambda: "ANALYSIS",
        )

    # Emit unwind refs FIRST from ReferenceManager to verify code/data refs sort ahead of unwind refs
    to_refs = [
        _ref("00405120", "00401200", "DATA"),
        _ref("00407010", "00401200", "INDIRECTION"),
        _ref("00401080", "00401200", "UNCONDITIONAL_CALL"),
        _ref("00403040", "00401200", "DATA"),
    ]
    fake_prog = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: blocks, getBlock=lambda _a: None),
        getListing=lambda: SimpleNamespace(
            getInstructionContaining=lambda _a: None,
            getDefinedDataContaining=lambda _a: None,
        ),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesFrom=lambda _a: [],
            getReferencesTo=lambda _a: list(to_refs),
        ),
        getLanguage=lambda: SimpleNamespace(getInstructionAlignment=lambda: 4),
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
    )
    fake_api = SimpleNamespace(
        getCurrentProgram=lambda: fake_prog,
        toAddr=lambda s: _Addr(f"{int(str(s), 16):08x}"),
        getFunctionContaining=lambda _a: None,
    )
    fake_ws = SimpleNamespace(get=lambda _pid: fake_api)

    reg = ToolRegistry()
    listing.register_listing_tools(reg, fake_ws)  # type: ignore[arg-type]
    ref_tool = {t.name: t.handler for t in reg.enabled_tools()}["references_list"]

    single = ref_tool("p1", address="00401200", direction="to", fallback_scan="never")
    refs = single["references"]
    assert [r["from"] for r in refs] == ["00401080", "00403040", "00405120", "00407010"]
    assert refs[0]["from_block"] == ".text" and "is_unwind_metadata" not in refs[0]
    assert refs[1]["from_block"] == ".rodata" and "is_unwind_metadata" not in refs[1]
    assert refs[2]["from_block"] == ".eh_frame" and refs[2]["is_unwind_metadata"] is True
    assert refs[3]["from_block"] == ".ARM.exidx" and refs[3]["is_unwind_metadata"] is True

    batch = ref_tool("p1", addresses=["00401200"], direction="to", fallback_scan="never")
    b_refs = batch["results"]["00401200"]["references"]
    assert [r["from_block"] for r in b_refs] == [".text", ".rodata", ".eh_frame", ".ARM.exidx"]
    assert b_refs[2]["is_unwind_metadata"] is True and b_refs[3]["is_unwind_metadata"] is True


# ---------------------------------------------------------------------------
# 7. C-10a/b/d: JADX standalone .so APK hint, content_scan_skipped fallback, triage classify choices
# ---------------------------------------------------------------------------


def test_c10a_jadx_standalone_so_program_id_error_lists_available_apk_file_ids(
    tmp_path: Path,
) -> None:
    store = FileStore(tmp_path / "files")
    apk_bytes_path = tmp_path / "target_app.apk"
    with zipfile.ZipFile(apk_bytes_path, "w") as zf:
        zf.writestr("classes.dex", _build_minimal_dex_with_strings("Lcom/example/Main;"))
    stored_apk = store.add_export("target_app.apk", lambda s: s.write(apk_bytes_path.read_bytes()))
    stored_so = store.add_export("libtiny.so", lambda s: s.write(b"\x7fELF" + b"\x00" * 64))

    plugin = JadxPlugin(JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",)))

    class _StandaloneSoWorkspace:
        def resolve_program_id(self, pid: str) -> str:
            return pid

        def source_of(self, pid: str) -> dict[str, Any] | None:
            if pid == "pid_standalone_so":
                return {"file_id": stored_so.file_id, "filename": "libtiny.so"}
            return None

    # Case 1: program_id points to standalone uploaded .so without parent archive link
    with pytest.raises(ToolInputError) as exc_so:
        asyncio.run(
            _dispatch_jadx_action(
                plugin=plugin,
                file_store=store,
                workspace=_StandaloneSoWorkspace(),
                action="native_surface",
                program_id="pid_standalone_so",
            )
        )
    assert stored_apk.file_id in str(exc_so.value)
    assert "target_app.apk" in str(exc_so.value)

    # Case 2: program_id has no source_of file_id link at all
    with pytest.raises(ToolInputError) as exc_unlinked:
        asyncio.run(
            _dispatch_jadx_action(
                plugin=plugin,
                file_store=store,
                workspace=_StandaloneSoWorkspace(),
                action="load",
                program_id="pid_dumped_so",
            )
        )
    assert stored_apk.file_id in str(exc_unlinked.value)
    asyncio.run(plugin.aclose())


def test_c10b_jadx_code_search_content_scan_skipped_attaches_hint_and_dex_strings_fallback(
    tmp_path: Path,
) -> None:
    store = FileStore(tmp_path / "files")
    apk_disk = tmp_path / "warm.apk"
    with zipfile.ZipFile(apk_disk, "w") as zf:
        zf.writestr(
            "classes.dex",
            _build_minimal_dex_with_strings("AES/GCM/NoPadding", "secret_hmac_salt_v2"),
        )
    stored_apk = store.add_export("warm.apk", lambda s: s.write(apk_disk.read_bytes()))

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/submit-code-search":
                return httpx.Response(200, json={"ticket": "t-skip", "status": "running"})
            if request.url.path == "/code-search-status":
                return httpx.Response(
                    200,
                    json={
                        "ticket": "t-skip",
                        "status": "done",
                        "classes": [],
                        "search_info": {
                            "total_found": 0,
                            "total_classes": 120000,
                            "content_scan_skipped": True,
                            "partial_results": True,
                            "warmup_phase": "PARTIAL",
                        },
                    },
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",)),
        transport_factory=make_transport,
    )

    async def _run() -> dict[str, Any]:
        res = await _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="search",
            kind="code",
            query="secret_hmac_salt",
            file_id=stored_apk.file_id,
        )
        await plugin.aclose()
        return res

    res = asyncio.run(_run())
    assert res["content_scan_skipped"] is True
    assert res["complete"] is False
    assert res["partial"] is True
    assert res["coverage_pct"] == 0.0
    assert "package=" in res["hint"]
    assert "dex_strings_fallback" in res
    assert res["dex_strings_fallback"]["total"] == 1
    assert res["dex_strings_fallback"]["matches"][0]["value"] == "secret_hmac_salt_v2"


def test_c10d_triage_classify_documents_and_validates_choices() -> None:
    class _StubClient:
        def evaluate(self, _inp: str, qs: dict[str, Any]) -> DecisionResult:
            return DecisionResult(
                answers={k: {"type": "choice", "choice": "crypto", "confidence": 0.95} for k in qs},
                input_tokens=32,
                output_tokens=0,
                requests_made=1,
            )

        def close(self) -> None:
            return None

    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="test-key"),
        client=_StubClient(),  # type: ignore[arg-type]
    )
    reg = ToolRegistry(max_default_tools=None)
    register_triage_plugin_tools(reg, SimpleNamespace(), plugin)
    tool_def = reg.get("triage")
    assert tool_def is not None
    assert "choices" in tool_def.description
    assert "classify" in tool_def.description

    # Missing choices gives explicit actionable error showing args={'choices': ...}
    with pytest.raises(ToolInputError, match=r"choices.*args=\{'choices'"):
        asyncio.run(
            tool_def.handler(
                action="classify",
                items=[{"name": "FUN_1000", "code": "AES_encrypt(in, out, key);"}],
            )
        )

    # Top-level choices=... and args={"choices": ...} both succeed
    ok_top = asyncio.run(
        tool_def.handler(
            action="classify",
            choices={"crypto": "Encryption/signing", "net": "Networking"},
            items=[{"name": "FUN_1000", "code": "AES_encrypt(in, out, key);"}],
        )
    )
    assert ok_top["results"][0]["choice"] == "crypto"

    ok_args = asyncio.run(
        tool_def.handler(
            action="classify",
            items=[{"name": "FUN_1000", "code": "AES_encrypt(in, out, key);"}],
            args={"choices": ["crypto", "net"]},
        )
    )
    assert ok_args["results"][0]["choice"] == "crypto"
