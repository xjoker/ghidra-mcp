"""Tests for read-only OLLVM CFF/BCF skeleton stripping and linear MBA simplification."""

from __future__ import annotations

import pytest

from ghidra_mcp.ollvm_strip import (
    BasicBlockNode,
    InstructionNode,
    simplify_linear_mba,
    strip_ollvm_cfg,
)


def _ins(addr: int, mn: str, ops: str = "") -> InstructionNode:
    text = f"{mn} {ops}".strip()
    return InstructionNode(address=addr, mnemonic=mn, operands=ops, text=text)


# ---------------------------------------------------------------------------
# 1. CFF Skeleton Stripping: Linear + CSEL Conditional + Pre-Dispatcher
# ---------------------------------------------------------------------------


def _build_synthetic_cff_blocks() -> list[BasicBlockNode]:
    """Synthetic ARM64 OLLVM CFF function:

    Entry (0x1000) -> Pre-Dispatcher (0x1010) -> Dispatcher chain (0x1020, 0x1040, 0x1060, 0x1080)
      - STATE_A = 0x11112222 -> Real Block A (0x2000): BL do_work; CMP w0, #0; CSEL w8, B, C, eq
      - STATE_B = 0x33334444 -> Real Block B (0x2100): ADD w0, w0, #1; w8 = STATE_D
      - STATE_C = 0x55556666 -> Real Block C (0x2200): SUB w0, w0, #1; w8 = STATE_D
      - STATE_D = 0x77778888 -> Real Block D (0x2300): RET
    """
    entry = BasicBlockNode(
        address=0x1000,
        end_address=0x1010,
        successors=(0x1010,),
        instructions=(
            _ins(0x1000, "STP", "x29, x30, [sp, #-0x10]!"),
            _ins(0x1004, "MOVZ", "w8, #0x2222"),
            _ins(0x1008, "MOVK", "w8, #0x1111, LSL #16"),
            _ins(0x100C, "B", "0x1010"),
        ),
    )
    pre_disp = BasicBlockNode(
        address=0x1010,
        end_address=0x1014,
        successors=(0x1020,),
        instructions=(_ins(0x1010, "B", "0x1020"),),
    )
    disp_a = BasicBlockNode(
        address=0x1020,
        end_address=0x1034,
        successors=(0x2000, 0x1040),
        instructions=(
            _ins(0x1020, "MOVZ", "w9, #0x2222"),
            _ins(0x1024, "MOVK", "w9, #0x1111, LSL #16"),
            _ins(0x1028, "CMP", "w8, w9"),
            _ins(0x102C, "B.EQ", "0x2000"),
            _ins(0x1030, "B", "0x1040"),
        ),
    )
    disp_b = BasicBlockNode(
        address=0x1040,
        end_address=0x1054,
        successors=(0x2100, 0x1060),
        instructions=(
            _ins(0x1040, "MOVZ", "w9, #0x4444"),
            _ins(0x1044, "MOVK", "w9, #0x3333, LSL #16"),
            _ins(0x1048, "CMP", "w8, w9"),
            _ins(0x104C, "B.EQ", "0x2100"),
            _ins(0x1050, "B", "0x1060"),
        ),
    )
    disp_c = BasicBlockNode(
        address=0x1060,
        end_address=0x1074,
        successors=(0x2200, 0x1080),
        instructions=(
            _ins(0x1060, "MOVZ", "w9, #0x6666"),
            _ins(0x1064, "MOVK", "w9, #0x5555, LSL #16"),
            _ins(0x1068, "CMP", "w8, w9"),
            _ins(0x106C, "B.EQ", "0x2200"),
            _ins(0x1070, "B", "0x1080"),
        ),
    )
    disp_d = BasicBlockNode(
        address=0x1080,
        end_address=0x1094,
        successors=(0x2300, 0x1010),
        instructions=(
            _ins(0x1080, "MOVZ", "w9, #0x8888"),
            _ins(0x1084, "MOVK", "w9, #0x7777, LSL #16"),
            _ins(0x1088, "CMP", "w8, w9"),
            _ins(0x108C, "B.EQ", "0x2300"),
            _ins(0x1090, "B", "0x1010"),
        ),
    )
    real_a = BasicBlockNode(
        address=0x2000,
        end_address=0x2020,
        successors=(0x1010,),
        instructions=(
            _ins(0x2000, "BL", "0x4000"),
            _ins(0x2004, "CMP", "w0, #0"),
            _ins(0x2008, "MOVZ", "w9, #0x4444"),
            _ins(0x200C, "MOVK", "w9, #0x3333, LSL #16"),
            _ins(0x2010, "MOVZ", "w10, #0x6666"),
            _ins(0x2014, "MOVK", "w10, #0x5555, LSL #16"),
            _ins(0x2018, "CSEL", "w8, w9, w10, eq"),
            _ins(0x201C, "B", "0x1010"),
        ),
    )
    real_b = BasicBlockNode(
        address=0x2100,
        end_address=0x2110,
        successors=(0x1010,),
        instructions=(
            _ins(0x2100, "ADD", "w0, w0, #1"),
            _ins(0x2104, "MOVZ", "w8, #0x8888"),
            _ins(0x2108, "MOVK", "w8, #0x7777, LSL #16"),
            _ins(0x210C, "B", "0x1010"),
        ),
    )
    real_c = BasicBlockNode(
        address=0x2200,
        end_address=0x2210,
        successors=(0x1010,),
        instructions=(
            _ins(0x2200, "SUB", "w0, w0, #1"),
            _ins(0x2204, "MOVZ", "w8, #0x8888"),
            _ins(0x2208, "MOVK", "w8, #0x7777, LSL #16"),
            _ins(0x220C, "B", "0x1010"),
        ),
    )
    real_d = BasicBlockNode(
        address=0x2300,
        end_address=0x2308,
        successors=(),
        instructions=(
            _ins(0x2300, "LDP", "x29, x30, [sp], #0x10"),
            _ins(0x2304, "RET", ""),
        ),
    )
    return [entry, pre_disp, disp_a, disp_b, disp_c, disp_d, real_a, real_b, real_c, real_d]


def test_strip_cff_linear_and_csel_conditional() -> None:
    blocks = _build_synthetic_cff_blocks()
    res = strip_ollvm_cfg(blocks)
    d = res.to_dict()

    # Dispatcher, pre-dispatcher, and state_var detection
    assert res.dispatcher == 0x1020
    assert 0x1010 in res.pre_dispatchers
    assert res.state_var == "w8"
    assert d["dispatcher"] == "0x1020"
    assert d["state_var"] == "w8"

    # Real blocks: entry + A + B + C + D (dispatcher/switch-chain/pre-dispatcher stripped)
    real_addrs = [rb.address for rb in res.real_blocks]
    assert real_addrs == [0x1000, 0x2000, 0x2100, 0x2200, 0x2300]

    # State-assignment plumbing stripped from real blocks
    rb_a = next(rb for rb in res.real_blocks if rb.address == 0x2000)
    rb_a_mnemonics = [ins.mnemonic for ins in rb_a.instructions]
    assert rb_a_mnemonics == ["BL", "CMP"]
    assert len(rb_a.stripped_instructions) == 6  # MOVZ/MOVK x2 + CSEL + B

    rb_b = next(rb for rb in res.real_blocks if rb.address == 0x2100)
    assert [ins.mnemonic for ins in rb_b.instructions] == ["ADD"]

    # Recovered edges
    edges = {(e.src, e.dst, e.status, e.condition) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved", None) in edges
    assert (0x2000, 0x2100, "conditional", "eq") in edges
    assert (0x2000, 0x2200, "conditional", "ne") in edges
    assert (0x2100, 0x2300, "resolved", None) in edges
    assert (0x2200, 0x2300, "resolved", None) in edges
    assert not any(e.status == "unknown" for e in res.recovered_edges)

    # Compression ratio & Mermaid output
    assert res.compression_ratio > 3.0
    assert d["compression_ratio"] == res.compression_ratio
    assert d["mermaid"].startswith("flowchart TD")
    assert "B_2000 -->|eq| B_2100" in d["mermaid"]
    assert "B_2000 -->|ne| B_2200" in d["mermaid"]


# ---------------------------------------------------------------------------
# 2. Unresolved / Dynamic State Edges MUST Emit status="unknown" (Never Guess!)
# ---------------------------------------------------------------------------


def test_strip_cff_never_guesses_unknown_state() -> None:
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x100C,
            successors=(0x1020,),
            instructions=(
                _ins(0x1000, "MOVZ", "w8, #0x1111"),
                _ins(0x1004, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x1030,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "MOVZ", "w9, #0x1111"),
                _ins(0x1024, "CMP", "w8, w9"),
                _ins(0x1028, "B.EQ", "0x2000"),
                _ins(0x102C, "B", "0x1040"),
            ),
        ),
        BasicBlockNode(
            address=0x1040,
            end_address=0x1050,
            successors=(0x2100, 0x1020),
            instructions=(
                _ins(0x1040, "MOVZ", "w9, #0x2222"),
                _ins(0x1044, "CMP", "w8, w9"),
                _ins(0x1048, "B.EQ", "0x2100"),
                _ins(0x104C, "B", "0x1020"),
            ),
        ),
        # Real Block 0x2000 computes state dynamically from memory (unresolvable!)
        BasicBlockNode(
            address=0x2000,
            end_address=0x2010,
            successors=(0x1020,),
            instructions=(
                _ins(0x2000, "BL", "0x5000"),
                _ins(0x2004, "LDR", "w8, [x0]"),
                _ins(0x2008, "B", "0x1020"),
            ),
        ),
        # Real Block 0x2100 uses CSEL with one known state and one unknown register
        BasicBlockNode(
            address=0x2100,
            end_address=0x2114,
            successors=(0x1020,),
            instructions=(
                _ins(0x2100, "CMP", "w0, #1"),
                _ins(0x2104, "MOVZ", "w9, #0x1111"),
                _ins(0x2108, "CSEL", "w8, w9, w11, gt"),
                _ins(0x210C, "B", "0x1020"),
            ),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    edges_2000 = [e for e in res.recovered_edges if e.src == 0x2000]
    assert len(edges_2000) == 1
    assert edges_2000[0].dst is None
    assert edges_2000[0].status == "unknown"

    edges_2100 = [e for e in res.recovered_edges if e.src == 0x2100]
    assert len(edges_2100) == 2
    known_e = next(e for e in edges_2100 if e.status == "conditional")
    unk_e = next(e for e in edges_2100 if e.status == "unknown")
    assert known_e.dst == 0x2000 and known_e.condition == "gt"
    assert unk_e.dst is None and unk_e.condition == "le"
    assert "? unknown" in res.mermaid


# ---------------------------------------------------------------------------
# 3. Stack-Slot State Variable & Pure State-Assignment Glue Block Folding
# ---------------------------------------------------------------------------


def test_strip_cff_stack_slot_and_glue_blocks() -> None:
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1010,
            successors=(0x1010,),
            instructions=(
                _ins(0x1000, "SUB", "sp, sp, #0x20"),
                _ins(0x1004, "MOVZ", "w9, #0x1010"),
                _ins(0x1008, "STR", "w9, [sp, #0x10]"),
                _ins(0x100C, "B", "0x1010"),
            ),
        ),
        BasicBlockNode(
            address=0x1010,
            end_address=0x1018,
            successors=(0x1020,),
            instructions=(
                _ins(0x1010, "LDR", "w8, [sp, #0x10]"),
                _ins(0x1014, "B", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x1030,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "MOVZ", "w9, #0x1010"),
                _ins(0x1024, "CMP", "w8, w9"),
                _ins(0x1028, "B.EQ", "0x2000"),
                _ins(0x102C, "B", "0x1040"),
            ),
        ),
        BasicBlockNode(
            address=0x1040,
            end_address=0x1050,
            successors=(0x2100, 0x1010),
            instructions=(
                _ins(0x1040, "MOVZ", "w9, #0x2020"),
                _ins(0x1044, "CMP", "w8, w9"),
                _ins(0x1048, "B.EQ", "0x2100"),
                _ins(0x104C, "B", "0x1010"),
            ),
        ),
        # Real Block 0x2000 branches to a pure state-assignment glue block 0x2050
        BasicBlockNode(
            address=0x2000,
            end_address=0x2008,
            successors=(0x2050,),
            instructions=(
                _ins(0x2000, "BL", "0x9000"),
                _ins(0x2004, "B", "0x2050"),
            ),
        ),
        # Pure state-assignment glue block (should be stripped & folded!)
        BasicBlockNode(
            address=0x2050,
            end_address=0x205C,
            successors=(0x1010,),
            instructions=(
                _ins(0x2050, "MOVZ", "w9, #0x2020"),
                _ins(0x2054, "STR", "w9, [sp, #0x10]"),
                _ins(0x2058, "B", "0x1010"),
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
    assert res.state_var == "[sp, #0x10]"
    assert 0x2050 not in {rb.address for rb in res.real_blocks}
    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x1000, 0x2000, "resolved") in edges
    assert (0x2000, 0x2100, "resolved") in edges


# ---------------------------------------------------------------------------
# 4. BCF Dead-Branch Folding with zero_write_bss_guards
# ---------------------------------------------------------------------------


def test_bcf_bss_guard_opaque_predicate_pruning() -> None:
    guard_addr = 0x404010
    blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x301C,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x404000"),
                _ins(0x3004, "LDR", "w8, [x8, #0x10]"),
                _ins(0x3008, "SUB", "w9, w8, #1"),
                _ins(0x300C, "MUL", "w9, w8, w9"),
                _ins(0x3010, "TST", "w9, #1"),
                _ins(0x3014, "B.EQ", "0x3100"),
                _ins(0x3018, "B", "0x3200"),
            ),
        ),
        BasicBlockNode(
            address=0x3100,
            end_address=0x3108,
            successors=(),
            instructions=(
                _ins(0x3100, "BL", "0x6000"),
                _ins(0x3104, "RET", ""),
            ),
        ),
        BasicBlockNode(
            address=0x3200,
            end_address=0x3208,
            successors=(),
            instructions=(
                _ins(0x3200, "MOVZ", "w0, #0xdead"),
                _ins(0x3204, "RET", ""),
            ),
        ),
    ]

    # With known zero-write .bss guard: dead branch 0x3200 is pruned!
    res = strip_ollvm_cfg(blocks, zero_write_bss_guards={guard_addr})
    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x3000, 0x3100, "resolved") in edges
    assert (0x3000, 0x3200, "bcf_pruned") in edges
    assert "bcf_pruned" in res.mermaid

    # Without zero_write_bss_guards: do NOT falsely prune!
    res_no_guard = strip_ollvm_cfg(blocks)
    edges_no_guard = {(e.src, e.dst, e.status) for e in res_no_guard.recovered_edges}
    assert (0x3000, 0x3100, "conditional") in edges_no_guard
    assert (0x3000, 0x3200, "conditional") in edges_no_guard
    assert not any(e.status == "bcf_pruned" for e in res_no_guard.recovered_edges)


def test_bcf_tbz_and_zero_cmp_pruning() -> None:
    guard_addr = 0x500020
    blocks = [
        BasicBlockNode(
            address=0x4000,
            end_address=0x4010,
            successors=(0x4100, 0x4200),
            instructions=(
                _ins(0x4000, "LDR", "w8, [0x500020]"),
                _ins(0x4004, "SUB", "w9, w8, #1"),
                _ins(0x4008, "MUL", "w9, w8, w9"),
                _ins(0x400C, "TBZ", "w9, #0, 0x4100"),
            ),
        ),
        BasicBlockNode(
            address=0x4100,
            end_address=0x410C,
            successors=(0x4300, 0x4400),
            instructions=(
                _ins(0x4100, "LDR", "w8, [0x500020]"),
                _ins(0x4104, "CMP", "w8, #10"),
                _ins(0x4108, "B.GE", "0x4400"),
            ),
        ),
        BasicBlockNode(address=0x4200, end_address=0x4204, successors=(), instructions=(_ins(0x4200, "RET"),)),
        BasicBlockNode(address=0x4300, end_address=0x4304, successors=(), instructions=(_ins(0x4300, "RET"),)),
        BasicBlockNode(address=0x4400, end_address=0x4404, successors=(), instructions=(_ins(0x4400, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, zero_write_bss_guards={guard_addr})
    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    # TBZ bit0 == 0 is taken -> 0x4100 live, 0x4200 pruned
    assert (0x4000, 0x4100, "resolved") in edges
    assert (0x4000, 0x4200, "bcf_pruned") in edges
    # CMP 0, #10; B.GE 0x4400 is NOT taken -> 0x4300 live, 0x4400 pruned
    assert (0x4100, 0x4300, "resolved") in edges
    assert (0x4100, 0x4400, "bcf_pruned") in edges


# ---------------------------------------------------------------------------
# 5. Fast Linear MBA Truth-Table Simplifier (k <= 3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expr", "expected_simplified", "expected_vars"),
    [
        ("(x ^ y) + 2*(x & y)", "x + y", ["x", "y"]),
        ("(x | y) - (x & y)", "x ^ y", ["x", "y"]),
        ("(x & ~y) | (~x & y)", "x ^ y", ["x", "y"]),
        ("x + (~y) + 1", "x - y", ["x", "y"]),
        ("(x | y) + (x & y)", "x + y", ["x", "y"]),
        ("(x ^ ~y) + 2*(x | y)", "x + y - 1", ["x", "y"]),
        ("a - (a & ~b)", "a & b", ["a", "b"]),
        ("~((x & ~y) | (~x & y))", "~(x ^ y)", ["x", "y"]),
        ("((x ^ y) + 2*(x & y)) + z", "x + y + z", ["x", "y", "z"]),
        ("((a & ~b) | (~a & b)) + 2*(a & b) + (~c) + 1", "a + b - c", ["a", "b", "c"]),
        ("(x ^ y) + 2*(x & y) - y", "x", ["x", "y"]),
        ("(3 ^ 5) + 2*(3 & 5)", "8", []),
    ],
)
def test_simplify_linear_mba_identities(
    expr: str,
    expected_simplified: str,
    expected_vars: list[str],
) -> None:
    res = simplify_linear_mba(expr)
    assert res["original"] == expr
    assert res["simplified"] == expected_simplified
    assert res["verified"] is True
    assert res["variables"] == expected_vars
    assert res["equivalent_vectors"] == 8


@pytest.mark.parametrize(
    "nonlinear_expr",
    [
        "x * y",
        "x * y + z",
        "x * x",
        "(x + 1) * (y + 1)",
    ],
)
def test_simplify_linear_mba_rejects_non_equivalent(nonlinear_expr: str) -> None:
    res = simplify_linear_mba(nonlinear_expr)
    assert res["verified"] is False
    assert res["simplified"] == nonlinear_expr
    assert res["equivalent_vectors"] < 8


def test_simplify_linear_mba_validation_and_safety() -> None:
    with pytest.raises(ValueError, match="at most 3 variables"):
        simplify_linear_mba("a + b + c + d")

    with pytest.raises(ValueError, match="Unsupported AST node"):
        simplify_linear_mba("__import__('os').system('echo pwn')")

    with pytest.raises(ValueError, match="Unsupported binary operator"):
        simplify_linear_mba("x // y")

    with pytest.raises(ValueError, match="non-empty"):
        simplify_linear_mba("   ")


def test_strip_cff_x86_cmov_and_unmapped_state_unknown() -> None:
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x100A,
            successors=(0x1020,),
            instructions=(
                _ins(0x1000, "MOV", "eax, 0x11111111"),
                _ins(0x1005, "JMP", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x1030,
            successors=(0x2000, 0x1040),
            instructions=(
                _ins(0x1020, "CMP", "eax, 0x11111111"),
                _ins(0x1025, "JE", "0x2000"),
                _ins(0x102A, "JMP", "0x1040"),
            ),
        ),
        BasicBlockNode(
            address=0x1040,
            end_address=0x1050,
            successors=(0x2100, 0x1020),
            instructions=(
                _ins(0x1040, "CMP", "eax, 0x22222222"),
                _ins(0x1045, "JE", "0x2100"),
                _ins(0x104A, "JMP", "0x1020"),
            ),
        ),
        # Real Block 0x2000 uses x86 CMOVE with one mapped state (0x22222222) and one unmapped (0xDEADBEEF)
        BasicBlockNode(
            address=0x2000,
            end_address=0x2018,
            successors=(0x1020,),
            instructions=(
                _ins(0x2000, "CALL", "0x8000"),
                _ins(0x2005, "CMP", "ebx, 0"),
                _ins(0x2008, "MOV", "eax, 0xDEADBEEF"),
                _ins(0x200D, "MOV", "ecx, 0x22222222"),
                _ins(0x2012, "CMOVE", "eax, ecx"),
                _ins(0x2015, "JMP", "0x1020"),
            ),
        ),
        BasicBlockNode(
            address=0x2100,
            end_address=0x2104,
            successors=(),
            instructions=(_ins(0x2100, "RET"),),
        ),
    ]

    res = strip_ollvm_cfg(blocks)
    assert res.dispatcher == 0x1020
    assert res.state_var == "eax"
    edges_2000 = [e for e in res.recovered_edges if e.src == 0x2000]
    assert len(edges_2000) == 2
    eq_edge = next(e for e in edges_2000 if e.condition == "eq")
    ne_edge = next(e for e in edges_2000 if e.condition == "ne")
    assert eq_edge.dst == 0x2100 and eq_edge.status == "conditional"
    assert ne_edge.dst is None and ne_edge.status == "unknown"
    assert ne_edge.state_value == 0xDEADBEEF


def test_strip_empty_cfg() -> None:
    res = strip_ollvm_cfg([])
    assert res.dispatcher is None
    assert res.state_var is None
    assert res.real_blocks == ()
    assert res.recovered_edges == ()
    assert res.compression_ratio == 1.0

