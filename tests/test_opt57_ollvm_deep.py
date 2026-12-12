"""Opt-57 deep static OLLVM engine tests: multi-dispatcher, 64-bit state, stack-slot state, structured metadata."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ghidra_mcp.ollvm_strip import (
    BasicBlockNode,
    InstructionNode,
    strip_ollvm_cfg,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import inspection


def _ins(addr: int, mn: str, ops: str = "", *, operand_meta: tuple[dict[str, Any], ...] = ()) -> InstructionNode:
    text = f"{mn} {ops}".strip()
    return InstructionNode(address=addr, mnemonic=mn, operands=ops, text=text, operand_meta=operand_meta)


# ---------------------------------------------------------------------------
# 1. Multi-Dispatcher (2 Separate CFF Dispatchers in One Function)
# ---------------------------------------------------------------------------


def _build_two_dispatcher_blocks() -> list[BasicBlockNode]:
    """Single function containing TWO disjoint CFF state machines:

    Phase 1 (w8, reg32):
      entry (0x1000) -> disp1_a (0x1010) -> disp1_b (0x1030)
        0x11110001 -> phase1_a (0x2000): BL helper1; w8 = 0x11110002; B disp1_a
        0x11110002 -> phase1_b (0x2100): ADD w0, w0, #1; B bridge (0x3000)

    Bridge (0x3000): initializes phase 2 state x19 = 0x22220001 -> disp2_a (0x3010)

    Phase 2 (x19, reg64):
      disp2_a (0x3010) -> disp2_b (0x3040)
        0xCAFE000100001111 -> phase2_a (0x4000): BL helper2; x19 = 0xCAFE000200002222; B disp2_a
        0xCAFE000200002222 -> phase2_b (0x4100): RET
    """
    return [
        # --- Phase 1 ---
        BasicBlockNode(
            address=0x1000,
            end_address=0x1010,
            successors=(0x1010,),
            instructions=(
                _ins(0x1000, "MOVZ", "w8, #0x0001"),
                _ins(0x1004, "MOVK", "w8, #0x1111, LSL #16"),
                _ins(0x1008, "B", "0x1010"),
            ),
        ),
        BasicBlockNode(
            address=0x1010,
            end_address=0x1028,
            successors=(0x2000, 0x1030),
            instructions=(
                _ins(0x1010, "MOVZ", "w9, #0x0001"),
                _ins(0x1014, "MOVK", "w9, #0x1111, LSL #16"),
                _ins(0x1018, "CMP", "w8, w9"),
                _ins(0x101C, "B.EQ", "0x2000"),
                _ins(0x1020, "B", "0x1030"),
            ),
        ),
        BasicBlockNode(
            address=0x1030,
            end_address=0x1048,
            successors=(0x2100, 0x1010),
            instructions=(
                _ins(0x1030, "MOVZ", "w9, #0x0002"),
                _ins(0x1034, "MOVK", "w9, #0x1111, LSL #16"),
                _ins(0x1038, "CMP", "w8, w9"),
                _ins(0x103C, "B.EQ", "0x2100"),
                _ins(0x1040, "B", "0x1010"),
            ),
        ),
        BasicBlockNode(
            address=0x2000,
            end_address=0x2014,
            successors=(0x1010,),
            instructions=(
                _ins(0x2000, "BL", "0x9000"),
                _ins(0x2004, "MOVZ", "w8, #0x0002"),
                _ins(0x2008, "MOVK", "w8, #0x1111, LSL #16"),
                _ins(0x200C, "B", "0x1010"),
            ),
        ),
        BasicBlockNode(
            address=0x2100,
            end_address=0x2108,
            successors=(0x3000,),
            instructions=(
                _ins(0x2100, "ADD", "w0, w0, #1"),
                _ins(0x2104, "B", "0x3000"),
            ),
        ),
        # --- Bridge into Phase 2 ---
        BasicBlockNode(
            address=0x3000,
            end_address=0x3010,
            successors=(0x3010,),
            instructions=(
                _ins(0x3000, "MOVZ", "x19, #0x1111"),
                _ins(0x3004, "MOVK", "x19, #0x0001, LSL #32"),
                _ins(0x3008, "MOVK", "x19, #0xCAFE, LSL #48"),
                _ins(0x300C, "B", "0x3010"),
            ),
        ),
        # --- Phase 2 (64-bit dispatcher) ---
        BasicBlockNode(
            address=0x3010,
            end_address=0x3030,
            successors=(0x4000, 0x3040),
            instructions=(
                _ins(0x3010, "MOVZ", "x10, #0x1111"),
                _ins(0x3014, "MOVK", "x10, #0x0001, LSL #32"),
                _ins(0x3018, "MOVK", "x10, #0xCAFE, LSL #48"),
                _ins(0x301C, "CMP", "x19, x10"),
                _ins(0x3020, "B.EQ", "0x4000"),
                _ins(0x3024, "B", "0x3040"),
            ),
        ),
        BasicBlockNode(
            address=0x3040,
            end_address=0x3060,
            successors=(0x4100, 0x3010),
            instructions=(
                _ins(0x3040, "MOVZ", "x10, #0x2222"),
                _ins(0x3044, "MOVK", "x10, #0x0002, LSL #32"),
                _ins(0x3048, "MOVK", "x10, #0xCAFE, LSL #48"),
                _ins(0x304C, "CMP", "x19, x10"),
                _ins(0x3050, "B.EQ", "0x4100"),
                _ins(0x3054, "B", "0x3010"),
            ),
        ),
        BasicBlockNode(
            address=0x4000,
            end_address=0x4018,
            successors=(0x3010,),
            instructions=(
                _ins(0x4000, "BL", "0x9100"),
                _ins(0x4004, "MOVZ", "x19, #0x2222"),
                _ins(0x4008, "MOVK", "x19, #0x0002, LSL #32"),
                _ins(0x400C, "MOVK", "x19, #0xCAFE, LSL #48"),
                _ins(0x4010, "B", "0x3010"),
            ),
        ),
        BasicBlockNode(
            address=0x4100,
            end_address=0x4104,
            successors=(),
            instructions=(_ins(0x4100, "RET", ""),),
        ),
    ]


def test_multi_dispatcher_recovers_edges_from_both_sccs() -> None:
    res = strip_ollvm_cfg(_build_two_dispatcher_blocks())
    d = res.to_dict()

    assert res.dispatchers_found == 2
    assert d["dispatchers_found"] == 2
    assert len(res.dispatchers) == 2
    assert len(d["dispatchers"]) == 2
    assert set(d["state_storage_kinds"]) == {"reg32", "reg64"}
    assert d["evidence_level"] == "static_cfg_recovery"

    disp_by_addr = {info.address: info for info in res.dispatchers}
    assert 0x1010 in disp_by_addr
    assert 0x3010 in disp_by_addr
    assert disp_by_addr[0x1010].state_storage == "reg32"
    assert disp_by_addr[0x1010].case_count == 2
    assert disp_by_addr[0x1010].recovered_edges >= 2
    assert disp_by_addr[0x3010].state_storage == "reg64"
    assert disp_by_addr[0x3010].case_count == 2
    assert disp_by_addr[0x3010].recovered_edges >= 2

    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    # Phase 1 edges
    assert (0x1000, 0x2000, "resolved") in edges
    assert (0x2000, 0x2100, "resolved") in edges
    # Pure state-init bridge 0x3000 is folded directly into Phase 2's first case (0x4000)
    assert 0x3000 not in {rb.address for rb in res.real_blocks}
    assert (0x2100, 0x4000, "resolved") in edges
    # Phase 2 edges
    assert (0x4000, 0x4100, "resolved") in edges
    assert not any(e.status == "unknown" for e in res.recovered_edges)


def test_nested_dispatcher_inside_outer_scc() -> None:
    """An inner CFF dispatcher nested inside an outer CFF SCC is also discovered."""
    blocks = [
        # Entry -> outer disp (0x1010)
        BasicBlockNode(
            address=0x1000,
            end_address=0x100C,
            successors=(0x1010,),
            instructions=(
                _ins(0x1000, "MOVZ", "w8, #0x1001"),
                _ins(0x1004, "B", "0x1010"),
            ),
        ),
        BasicBlockNode(
            address=0x1010,
            end_address=0x1024,
            successors=(0x2000, 0x1030),
            instructions=(
                _ins(0x1010, "MOVZ", "w9, #0x1001"),
                _ins(0x1014, "CMP", "w8, w9"),
                _ins(0x1018, "B.EQ", "0x2000"),
                _ins(0x101C, "B", "0x1030"),
            ),
        ),
        BasicBlockNode(
            address=0x1030,
            end_address=0x1044,
            successors=(0x2500, 0x1010),
            instructions=(
                _ins(0x1030, "MOVZ", "w9, #0x1002"),
                _ins(0x1034, "CMP", "w8, w9"),
                _ins(0x1038, "B.EQ", "0x2500"),
                _ins(0x103C, "B", "0x1010"),
            ),
        ),
        # Outer case 1 (0x2000) initializes inner state w19 and enters inner dispatcher (0x2100)
        BasicBlockNode(
            address=0x2000,
            end_address=0x200C,
            successors=(0x2100,),
            instructions=(
                _ins(0x2000, "BL", "0x8000"),
                _ins(0x2004, "MOVZ", "w19, #0xA001"),
                _ins(0x2008, "B", "0x2100"),
            ),
        ),
        # Inner dispatcher (0x2100, 0x2120)
        BasicBlockNode(
            address=0x2100,
            end_address=0x2114,
            successors=(0x2200, 0x2120),
            instructions=(
                _ins(0x2100, "MOVZ", "w20, #0xA001"),
                _ins(0x2104, "CMP", "w19, w20"),
                _ins(0x2108, "B.EQ", "0x2200"),
                _ins(0x210C, "B", "0x2120"),
            ),
        ),
        BasicBlockNode(
            address=0x2120,
            end_address=0x2134,
            successors=(0x2300, 0x2100),
            instructions=(
                _ins(0x2120, "MOVZ", "w20, #0xA002"),
                _ins(0x2124, "CMP", "w19, w20"),
                _ins(0x2128, "B.EQ", "0x2300"),
                _ins(0x212C, "B", "0x2100"),
            ),
        ),
        # Inner case 1 -> inner case 2
        BasicBlockNode(
            address=0x2200,
            end_address=0x220C,
            successors=(0x2100,),
            instructions=(
                _ins(0x2200, "ADD", "w0, w0, #7"),
                _ins(0x2204, "MOVZ", "w19, #0xA002"),
                _ins(0x2208, "B", "0x2100"),
            ),
        ),
        # Inner case 2 -> exits inner loop back to OUTER dispatcher with w8 = 0x1002
        BasicBlockNode(
            address=0x2300,
            end_address=0x230C,
            successors=(0x1010,),
            instructions=(
                _ins(0x2300, "SUB", "w0, w0, #1"),
                _ins(0x2304, "MOVZ", "w8, #0x1002"),
                _ins(0x2308, "B", "0x1010"),
            ),
        ),
        # Outer exit block
        BasicBlockNode(
            address=0x2500,
            end_address=0x2504,
            successors=(),
            instructions=(_ins(0x2500, "RET", ""),),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    assert res.dispatchers_found == 2
    disp_addrs = {d.address for d in res.dispatchers}
    assert disp_addrs == {0x1010, 0x2100}

    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved") in edges
    assert (0x2000, 0x2200, "resolved") in edges
    assert (0x2200, 0x2300, "resolved") in edges
    assert (0x2300, 0x2500, "resolved") in edges
    assert not any(e.status == "unknown" for e in res.recovered_edges)


# ---------------------------------------------------------------------------
# 2. 64-Bit Register State Variable (x9 built via MOVZ + MOVK up to LSL #48)
# ---------------------------------------------------------------------------


def test_64bit_x9_movz_movk_state_variable_cff() -> None:
    s1 = 0x1122334455667788
    s2 = 0x99AABBCCDDEEFF00
    s3 = 0xCAFEBABE1337C0DE

    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1018,
            successors=(0x1020,),
            instructions=(
                _ins(0x1000, "MOVZ", "x9, #0x7788"),
                _ins(0x1004, "MOVK", "x9, #0x5566, LSL #16"),
                _ins(0x1008, "MOVK", "x9, #0x3344, LSL #32"),
                _ins(0x100C, "MOVK", "x9, #0x1122, LSL #48"),
                _ins(0x1010, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x103C,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "MOVZ", "x10, #0x7788"),
                _ins(0x1024, "MOVK", "x10, #0x5566, LSL #16"),
                _ins(0x1028, "MOVK", "x10, #0x3344, LSL #32"),
                _ins(0x102C, "MOVK", "x10, #0x1122, LSL #48"),
                _ins(0x1030, "CMP", "x9, x10"),
                _ins(0x1034, "B.EQ", "0x2000"),
                _ins(0x1038, "B", "0x1040"),
            ),
        ),
        BasicBlockNode(
            address=0x1040,
            end_address=0x105C,
            successors=(0x2100, 0x1060),
            instructions=(
                _ins(0x1040, "MOVZ", "x10, #0xFF00"),
                _ins(0x1044, "MOVK", "x10, #0xDDEE, LSL #16"),
                _ins(0x1048, "MOVK", "x10, #0xBBCC, LSL #32"),
                _ins(0x104C, "MOVK", "x10, #0x99AA, LSL #48"),
                _ins(0x1050, "CMP", "x9, x10"),
                _ins(0x1054, "B.EQ", "0x2100"),
                _ins(0x1058, "B", "0x1060"),
            ),
        ),
        BasicBlockNode(
            address=0x1060,
            end_address=0x107C,
            successors=(0x2200, 0x1020),
            instructions=(
                _ins(0x1060, "MOVZ", "x10, #0xC0DE"),
                _ins(0x1064, "MOVK", "x10, #0x1337, LSL #16"),
                _ins(0x1068, "MOVK", "x10, #0xBABE, LSL #32"),
                _ins(0x106C, "MOVK", "x10, #0xCAFE, LSL #48"),
                _ins(0x1070, "CMP", "x9, x10"),
                _ins(0x1074, "B.EQ", "0x2200"),
                _ins(0x1078, "B", "0x1020"),
            ),
        ),
        # Real block 0x2000: conditional 64-bit CSEL x9, x11, x12, eq
        BasicBlockNode(
            address=0x2000,
            end_address=0x2034,
            successors=(0x1020,),
            instructions=(
                _ins(0x2000, "BL", "0x5000"),
                _ins(0x2004, "CMP", "x0, #0"),
                _ins(0x2008, "MOVZ", "x11, #0xFF00"),
                _ins(0x200C, "MOVK", "x11, #0xDDEE, LSL #16"),
                _ins(0x2010, "MOVK", "x11, #0xBBCC, LSL #32"),
                _ins(0x2014, "MOVK", "x11, #0x99AA, LSL #48"),
                _ins(0x2018, "MOVZ", "x12, #0xC0DE"),
                _ins(0x201C, "MOVK", "x12, #0x1337, LSL #16"),
                _ins(0x2020, "MOVK", "x12, #0xBABE, LSL #32"),
                _ins(0x2024, "MOVK", "x12, #0xCAFE, LSL #48"),
                _ins(0x2028, "CSEL", "x9, x11, x12, eq"),
                _ins(0x202C, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2100,
            end_address=0x2118,
            successors=(0x1020,),
            instructions=(
                _ins(0x2100, "ADD", "x0, x0, #1"),
                _ins(0x2104, "MOVZ", "x9, #0xC0DE"),
                _ins(0x2108, "MOVK", "x9, #0x1337, LSL #16"),
                _ins(0x210C, "MOVK", "x9, #0xBABE, LSL #32"),
                _ins(0x2110, "MOVK", "x9, #0xCAFE, LSL #48"),
                _ins(0x2114, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2200,
            end_address=0x2204,
            successors=(),
            instructions=(_ins(0x2200, "RET", ""),),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    d = res.to_dict()

    assert res.dispatchers_found == 1
    assert res.state_var == "x9"
    assert res.dispatchers[0].state_var == "x9"
    assert res.dispatchers[0].state_storage == "reg64"
    assert d["state_storage_kinds"] == ["reg64"]
    assert res.state_map == {s1: 0x2000, s2: 0x2100, s3: 0x2200}
    assert f"0x{s1:x}" in d["state_map"]
    assert f"0x{s2:x}" in d["state_map"]
    assert f"0x{s3:x}" in d["state_map"]

    edges = {(e.src, e.dst, e.status, e.condition, e.state_value) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved", None, s1) in edges
    assert (0x2000, 0x2100, "conditional", "eq", s2) in edges
    assert (0x2000, 0x2200, "conditional", "ne", s3) in edges
    assert (0x2100, 0x2200, "resolved", None, s3) in edges
    assert not any(e.status == "unknown" for e in res.recovered_edges)


# ---------------------------------------------------------------------------
# 3. Stack-Slot State Variable ([sp, #0x18] & [x29, #-0x10])
# ---------------------------------------------------------------------------


def test_stack_slot_sp_0x18_state_variable_cff() -> None:
    """Case blocks store `STR w8, [sp, #0x18]` and dispatcher blocks reload `LDR w9, [sp, #0x18]`."""
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1014,
            successors=(0x1020,),
            instructions=(
                _ins(0x1000, "SUB", "sp, sp, #0x30"),
                _ins(0x1004, "MOVZ", "w8, #0x0001"),
                _ins(0x1008, "MOVK", "w8, #0xABCD, LSL #16"),
                _ins(0x100C, "STR", "w8, [sp, #0x18]"),
                _ins(0x1010, "B", "0x1020"),
            ),
        ),
        # Dispatcher block 1 reloads [sp, #0x18] into w9
        BasicBlockNode(
            address=0x1020,
            end_address=0x1038,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "LDR", "w9, [sp, #0x18]"),
                _ins(0x1024, "MOVZ", "w10, #0x0001"),
                _ins(0x1028, "MOVK", "w10, #0xABCD, LSL #16"),
                _ins(0x102C, "CMP", "w9, w10"),
                _ins(0x1030, "B.EQ", "0x2000"),
                _ins(0x1034, "B", "0x1040"),
            ),
        ),
        # Dispatcher block 2 reloads [sp, #0x18] into a DIFFERENT scratch reg w11!
        BasicBlockNode(
            address=0x1040,
            end_address=0x1058,
            successors=(0x2100, 0x1060),
            instructions=(
                _ins(0x1040, "LDR", "w11, [sp, #0x18]"),
                _ins(0x1044, "MOVZ", "w10, #0x0002"),
                _ins(0x1048, "MOVK", "w10, #0xABCD, LSL #16"),
                _ins(0x104C, "CMP", "w11, w10"),
                _ins(0x1050, "B.EQ", "0x2100"),
                _ins(0x1054, "B", "0x1060"),
            ),
        ),
        BasicBlockNode(
            address=0x1060,
            end_address=0x1078,
            successors=(0x2200, 0x1020),
            instructions=(
                _ins(0x1060, "LDR", "w9, [sp, #0x18]"),
                _ins(0x1064, "MOVZ", "w10, #0x0003"),
                _ins(0x1068, "MOVK", "w10, #0xABCD, LSL #16"),
                _ins(0x106C, "CMP", "w9, w10"),
                _ins(0x1070, "B.EQ", "0x2200"),
                _ins(0x1074, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2000,
            end_address=0x2018,
            successors=(0x1020,),
            instructions=(
                _ins(0x2000, "BL", "0x7000"),
                _ins(0x2004, "MOVZ", "w8, #0x0002"),
                _ins(0x2008, "MOVK", "w8, #0xABCD, LSL #16"),
                _ins(0x200C, "STR", "w8, [sp, #0x18]"),
                _ins(0x2010, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2100,
            end_address=0x2118,
            successors=(0x1020,),
            instructions=(
                _ins(0x2100, "ADD", "w0, w0, #42"),
                _ins(0x2104, "MOVZ", "w8, #0x0003"),
                _ins(0x2108, "MOVK", "w8, #0xABCD, LSL #16"),
                _ins(0x210C, "STR", "w8, [sp, #0x18]"),
                _ins(0x2110, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2200,
            end_address=0x2204,
            successors=(),
            instructions=(_ins(0x2200, "RET", ""),),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    d = res.to_dict()

    assert res.dispatchers_found == 1
    assert res.state_var == "[sp, #0x18]"
    assert res.dispatchers[0].state_var == "stack:sp+0x18"
    assert res.dispatchers[0].state_storage == "stack_slot"
    assert d["state_storage_kinds"] == ["stack_slot"]

    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved") in edges
    assert (0x2000, 0x2100, "resolved") in edges
    assert (0x2100, 0x2200, "resolved") in edges
    assert not any(e.status == "unknown" for e in res.recovered_edges)


def test_stack_slot_fp_negative_offset_canonical_key() -> None:
    """`STUR w8, [x29, #-0x10]` matches `LDUR w9, [fp, #-0x10]` via canonical `stack:fp-0x10`."""
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1010,
            successors=(0x1020,),
            instructions=(
                _ins(0x1000, "MOVZ", "w8, #0x1111"),
                _ins(0x1004, "STUR", "w8, [x29, #-0x10]"),
                _ins(0x1008, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x1034,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "LDUR", "w9, [fp, #-0x10]"),
                _ins(0x1024, "MOVZ", "w10, #0x1111"),
                _ins(0x1028, "CMP", "w9, w10"),
                _ins(0x102C, "B.EQ", "0x2000"),
                _ins(0x1030, "B", "0x1040"),
            ),
        ),
        BasicBlockNode(
            address=0x1040,
            end_address=0x1054,
            successors=(0x2100, 0x1020),
            instructions=(
                _ins(0x1040, "LDUR", "w9, [x29, #-0x10]"),
                _ins(0x1044, "MOVZ", "w10, #0x2222"),
                _ins(0x1048, "CMP", "w9, w10"),
                _ins(0x104C, "B.EQ", "0x2100"),
                _ins(0x1050, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2000,
            end_address=0x2010,
            successors=(0x1020,),
            instructions=(
                _ins(0x2000, "BL", "0x8888"),
                _ins(0x2004, "MOVZ", "w8, #0x2222"),
                _ins(0x2008, "STUR", "w8, [x29, #-0x10]"),
                _ins(0x200C, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2100,
            end_address=0x2104,
            successors=(),
            instructions=(_ins(0x2100, "RET", ""),),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    assert res.dispatchers_found == 1
    assert res.dispatchers[0].state_var == "stack:fp-0x10"
    assert res.dispatchers[0].state_storage == "stack_slot"
    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved") in edges
    assert (0x2000, 0x2100, "resolved") in edges


# ---------------------------------------------------------------------------
# 4. Structured Ghidra Operand Metadata + inspection.py `ollvm_deobfuscate`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FakeAddr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def __str__(self) -> str:
        return f"0x{self.offset:x}"


class _FakeReg:
    def __init__(self, name: str, bits: int) -> None:
        self._name = name
        self._bits = bits

    def getName(self) -> str:
        return self._name

    def getBitLength(self) -> int:
        return self._bits


class _FakeScalar:
    def __init__(self, value: int) -> None:
        self._value = value

    def getUnsignedValue(self) -> int:
        return self._value


class _FakeGhidraInsn:
    def __init__(self, addr: int, mn: str, reprs: list[str], objs: list[list[Any]]) -> None:
        self._addr = _FakeAddr(addr)
        self._mn = mn
        self._reprs = reprs
        self._objs = objs

    def getAddress(self) -> _FakeAddr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mn

    def getNumOperands(self) -> int:
        return len(self._reprs)

    def getDefaultOperandRepresentation(self, i: int) -> str:
        return self._reprs[i]

    def getOpObjects(self, i: int) -> list[Any]:
        return self._objs[i]

    def __str__(self) -> str:
        return f"{self._mn} {', '.join(self._reprs)}"


def test_extract_ghidra_operand_meta_and_inspection_tool_fields() -> None:
    fake_insn = _FakeGhidraInsn(
        0x1000,
        "LDR",
        ["x9", "[sp, #0x18]"],
        [[_FakeReg("x9", 64)], [_FakeReg("sp", 64), _FakeScalar(0x18)]],
    )
    ops, meta = inspection._extract_ghidra_operand_meta(fake_insn)
    assert ops == ("x9", "[sp, #0x18]")
    assert len(meta) == 2
    assert meta[0]["reg_bits"] == {"x9": 64}
    assert meta[1]["regs"] == ("sp",)
    assert meta[1]["scalars"] == (0x18,)

    # Wire into ollvm_deobfuscate(mode="cfg") via lightweight workspace double
    blocks = _build_two_dispatcher_blocks()

    class _Fn:
        def getEntryPoint(self) -> _FakeAddr:
            return _FakeAddr(0x1000)

        def getBody(self) -> object:
            return object()

        def getBasicBlocks(self) -> list[BasicBlockNode]:
            return blocks

    class _Prog:
        def getListing(self) -> None:
            return None

        def getMemory(self) -> None:
            return None

        def getImageBase(self) -> _FakeAddr:
            return _FakeAddr(0x1000)

    class _Api:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, _v: str) -> _FakeAddr:
            return _FakeAddr(0x1000)

        def getFunctionContaining(self, _a: Any) -> _Fn:
            return _Fn()

    class _WS:
        def get(self, _pid: str) -> _Api:
            return _Api()

    reg = ToolRegistry(max_default_tools=None)
    inspection.register_inspection_tools(reg, _WS())  # type: ignore[arg-type]
    deobf = {t.name: t.handler for t in reg.all_tools()}["ollvm_deobfuscate"]

    out = deobf("p1", address="0x1000", mode="cfg", include_details=True)
    assert out["dispatchers_found"] == 2
    assert set(out["state_storage_kinds"]) == {"reg32", "reg64"}
    assert out["evidence_level"] == "static_cfg_recovery"
    assert len(out["dispatchers"]) == 2
