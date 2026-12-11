"""Tests for read-only OLLVM CFF/BCF skeleton stripping and linear MBA simplification."""

from __future__ import annotations

import pytest

from ghidra_mcp.ollvm_strip import (
    BasicBlockNode,
    InstructionNode,
    scan_function_mba,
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
    with pytest.raises(ValueError, match="at most 4 variables"):
        simplify_linear_mba("a + b + c + d + e")

    with pytest.raises(ValueError, match="Unsupported AST node"):
        simplify_linear_mba("__import__('os').system('echo pwn')")

    with pytest.raises(ValueError, match="Unsupported binary operator"):
        simplify_linear_mba("x // y")

    with pytest.raises(ValueError, match="non-empty"):
        simplify_linear_mba("   ")


def test_simplify_linear_mba_four_variables() -> None:
    expr = "((a ^ b) + 2*(a & b)) + ((c | d) - (c & d))"
    res = simplify_linear_mba(expr)
    assert res["verified"] is True
    assert res["variables"] == ["a", "b", "c", "d"]
    assert res["equivalent_vectors"] == 8
    # Verify algebraic equivalence on an extra test vector
    a, b, c, d = 0x1122334455667788, 0x8877665544332211, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F00F0F0F0F
    mask = 0xFFFFFFFFFFFFFFFF
    orig_v = eval(expr, {"__builtins__": {}}, {"a": a, "b": b, "c": c, "d": d}) & mask
    simp_v = eval(res["simplified"], {"__builtins__": {}}, {"a": a, "b": b, "c": c, "d": d}) & mask
    assert orig_v == simp_v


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
    assert res.indirect_branches == ()
    assert res.obfuscation_pattern == "none"


# ---------------------------------------------------------------------------
# 6. ARM64 Indirect-Branch Encrypted Jump Table Recovery (FUN_0070571c pattern)
# ---------------------------------------------------------------------------


def test_arm64_indirect_branch_encrypted_jump_table_fun_0070571c() -> None:
    """Exact FUN_0070571c pattern: adrp + add + csel + ldr + mov/movk + add + br."""
    table_base = 0x927360
    magic = 0x12B22E54
    target_eq = 0x705800  # offset 0x80 (x10 when eq)
    target_ne = 0x705900  # offset 0x128 (x9 when ne)
    mask64 = 0xFFFFFFFFFFFFFFFF

    # Encrypted 64-bit table entries: (entry + magic) & 2^64 == target
    enc_eq = ((target_eq - magic) & mask64).to_bytes(8, "little")
    enc_ne = ((target_ne - magic) & mask64).to_bytes(8, "little")

    mock_mem = {
        table_base + 0x80: enc_eq,
        table_base + 0x128: enc_ne,
    }

    blocks = [
        BasicBlockNode(
            address=0x70571C,
            end_address=0x70574C,
            successors=(),
            instructions=(
                _ins(0x70571C, "MOV", "w9, #0x128"),
                _ins(0x705720, "MOV", "w10, #0x80"),
                _ins(0x705724, "ADRP", "x22, 0x927000"),
                _ins(0x705728, "ADD", "x22, x22, #0x360"),
                _ins(0x70572C, "CMP", "w0, #0"),
                _ins(0x705730, "CSEL", "x8, x10, x9, eq"),
                _ins(0x705734, "LDR", "x8, [x22, x8]"),
                _ins(0x705738, "MOV", "w9, #0x2e54"),
                _ins(0x70573C, "MOVK", "w9, #0x12b2, LSL #16"),
                _ins(0x705740, "ADD", "x8, x8, x9"),
                _ins(0x705744, "BR", "x8"),
            ),
        ),
        BasicBlockNode(
            address=target_eq,
            end_address=target_eq + 8,
            successors=(),
            instructions=(
                _ins(target_eq, "ADD", "w0, w0, #1"),
                _ins(target_eq + 4, "RET"),
            ),
        ),
        BasicBlockNode(
            address=target_ne,
            end_address=target_ne + 8,
            successors=(),
            instructions=(
                _ins(target_ne, "SUB", "w0, w0, #1"),
                _ins(target_ne + 4, "RET"),
            ),
        ),
    ]

    res = strip_ollvm_cfg(blocks, memory=mock_mem)
    d = res.to_dict()

    assert res.obfuscation_pattern == "indirect_jump_table"
    assert d["obfuscation_pattern"] == "indirect_jump_table"
    assert len(res.indirect_branches) == 1

    site = res.indirect_branches[0]
    assert site.br_addr == 0x705744
    assert site.table_base == table_base
    assert site.magic == magic
    assert site.op == "add"
    assert site.resolved_targets == (target_eq, target_ne)

    site_d = d["indirect_branches"][0]
    assert site_d["br_addr"] == "0x705744"
    assert site_d["table_base"] == "0x927360"
    assert site_d["magic"] == "0x12b22e54"
    assert site_d["op"] == "add"
    assert site_d["resolved_targets"] == ["0x705800", "0x705900"]

    edges = {(e.src, e.dst, e.status, e.condition, e.reason) for e in res.recovered_edges}
    assert (0x70571C, target_eq, "conditional", "eq", "indirect_jump_table") in edges
    assert (0x70571C, target_ne, "conditional", "ne", "indirect_jump_table") in edges
    assert "B_70571c -->|eq| B_705800" in res.mermaid
    assert "B_70571c -->|ne| B_705900" in res.mermaid


def test_arm64_indirect_branch_hoisted_base_and_bounded_scan() -> None:
    """Table base hoisted to entry block + dynamic index bounded scan with EOR magic."""
    table_base = 0x800400
    magic = 0x5A5A5A5A
    targets = [0x710100, 0x710140, 0x710180]
    # Pack 3 valid entries followed by zeros (invalid targets terminate scan)
    table_blob = b"".join((t ^ magic).to_bytes(8, "little") for t in targets) + b"\x00" * 32

    blocks = [
        BasicBlockNode(
            address=0x710000,
            end_address=0x710010,
            successors=(0x710020,),
            instructions=(
                _ins(0x710000, "ADRP", "x22, 0x800000"),
                _ins(0x710004, "ADD", "x22, x22, #0x400"),
                _ins(0x710008, "B", "0x710020"),
            ),
        ),
        BasicBlockNode(
            address=0x710020,
            end_address=0x710038,
            successors=(),
            instructions=(
                _ins(0x710020, "LDR", "x8, [x22, x0, LSL #3]"),
                _ins(0x710024, "MOVZ", "w9, #0x5a5a"),
                _ins(0x710028, "MOVK", "w9, #0x5a5a, LSL #16"),
                _ins(0x71002C, "EOR", "x8, x8, x9"),
                _ins(0x710030, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=0x710100, end_address=0x710108, successors=(), instructions=(_ins(0x710100, "RET"),)),
        BasicBlockNode(address=0x710140, end_address=0x710148, successors=(), instructions=(_ins(0x710140, "RET"),)),
        BasicBlockNode(address=0x710180, end_address=0x710188, successors=(), instructions=(_ins(0x710180, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, memory={table_base: table_blob})
    assert res.obfuscation_pattern == "indirect_jump_table"
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.table_base == table_base
    assert site.magic == magic
    assert site.op == "eor"
    assert list(site.resolved_targets) == targets
    recovered_dsts = {e.dst for e in res.recovered_edges if e.src == 0x710020}
    assert recovered_dsts == set(targets)


# ---------------------------------------------------------------------------
# 7. Function-Level MBA Scanner & inspect(kind="deobfuscate") Ergonomics
# ---------------------------------------------------------------------------


def test_scan_function_mba_detects_and_simplifies_patterns() -> None:
    blocks = [
        BasicBlockNode(
            address=0x8DD084,
            end_address=0x8DD0C0,
            successors=(),
            instructions=(
                # Pattern 1: (w0 ^ w1) + 2*(w0 & w1) -> w0 + w1
                _ins(0x8DD084, "EOR", "w8, w0, w1"),
                _ins(0x8DD088, "AND", "w9, w0, w1"),
                _ins(0x8DD08C, "ADD", "w8, w8, w9, LSL #1"),
                # Pattern 2: (w2 | w3) + (w2 & w3) -> w2 + w3
                _ins(0x8DD090, "ORR", "w10, w2, w3"),
                _ins(0x8DD094, "AND", "w11, w2, w3"),
                _ins(0x8DD098, "ADD", "w10, w10, w11"),
                # Pattern 3: (w4 | w5) - (w4 ^ w5) -> w4 & w5
                _ins(0x8DD09C, "ORR", "w12, w4, w5"),
                _ins(0x8DD0A0, "EOR", "w13, w4, w5"),
                _ins(0x8DD0A4, "SUB", "w12, w12, w13"),
                _ins(0x8DD0A8, "RET"),
            ),
        )
    ]

    res = scan_function_mba(blocks)
    assert res["mode"] == "mba"
    assert res["mba_count"] == 3
    simplified_by_addr = {s["address"]: s["simplified"] for s in res["sites"]}
    assert simplified_by_addr["0x8dd08c"] == "w0 + w1"
    assert simplified_by_addr["0x8dd098"] == "w2 + w3"
    assert simplified_by_addr["0x8dd0a4"] == "w4 & w5"
    assert all(s["verified"] is True for s in res["sites"])


def test_inspect_deobfuscate_target_fallback_and_mba_function_scan() -> None:
    """Verify inspect(kind='deobfuscate', target=...) works for cfg and function-level mba."""
    import asyncio
    from ghidra_mcp.catalog import build_default_registry
    from ghidra_mcp.tools.navigation import ToolInputError

    table_base = 0x927360
    magic = 0x12B22E54
    target_eq = 0x705800
    target_ne = 0x705900
    mask64 = 0xFFFFFFFFFFFFFFFF
    mem_blobs = {
        table_base + 0x80: ((target_eq - magic) & mask64).to_bytes(8, "little"),
        table_base + 0x128: ((target_ne - magic) & mask64).to_bytes(8, "little"),
    }

    class _FakeAddr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def __str__(self) -> str:
            return f"0x{self._off:x}"

    class _FakeMemBlock:
        def __init__(self, start: int, end: int, execute: bool) -> None:
            self._start = start
            self._end = end
            self._execute = execute

        def isExecute(self) -> bool:
            return self._execute

        def getStart(self) -> _FakeAddr:
            return _FakeAddr(self._start)

        def getEnd(self) -> _FakeAddr:
            return _FakeAddr(self._end)

    class _FakeMemory:
        def getBlocks(self) -> list[_FakeMemBlock]:
            return [_FakeMemBlock(0x700000, 0x900000, True)]

        def getBytes(self, addr_obj: _FakeAddr, buf: bytearray) -> int:
            off = addr_obj.getOffset()
            blob = mem_blobs.get(off)
            if blob is None or len(blob) < len(buf):
                return 0
            buf[:] = blob[: len(buf)]
            return len(buf)

    class _FakeFunc:
        def __init__(self, entry: int, blocks: list[BasicBlockNode]) -> None:
            self._entry = entry
            self._blocks = blocks

        def getEntryPoint(self) -> _FakeAddr:
            return _FakeAddr(self._entry)

        def getBody(self) -> object:
            return object()

        def getBasicBlocks(self) -> list[BasicBlockNode]:
            return self._blocks

    ibr_func = _FakeFunc(
        0x70571C,
        [
            BasicBlockNode(
                address=0x70571C,
                end_address=0x70574C,
                successors=(),
                instructions=(
                    _ins(0x70571C, "MOV", "w9, #0x128"),
                    _ins(0x705720, "MOV", "w10, #0x80"),
                    _ins(0x705724, "ADRP", "x22, 0x927000"),
                    _ins(0x705728, "ADD", "x22, x22, #0x360"),
                    _ins(0x705730, "CSEL", "x8, x10, x9, eq"),
                    _ins(0x705734, "LDR", "x8, [x22, x8]"),
                    _ins(0x705738, "MOV", "w9, #0x2e54"),
                    _ins(0x70573C, "MOVK", "w9, #0x12b2, LSL #16"),
                    _ins(0x705740, "ADD", "x8, x8, x9"),
                    _ins(0x705744, "BR", "x8"),
                ),
            ),
            BasicBlockNode(address=target_eq, end_address=target_eq + 4, successors=(), instructions=(_ins(target_eq, "RET"),)),
            BasicBlockNode(address=target_ne, end_address=target_ne + 4, successors=(), instructions=(_ins(target_ne, "RET"),)),
        ],
    )

    mba_func = _FakeFunc(
        0x8DD084,
        [
            BasicBlockNode(
                address=0x8DD084,
                end_address=0x8DD09C,
                successors=(),
                instructions=(
                    _ins(0x8DD084, "EOR", "w8, w0, w1"),
                    _ins(0x8DD088, "AND", "w9, w0, w1"),
                    _ins(0x8DD08C, "ADD", "w8, w8, w9, LSL #1"),
                    _ins(0x8DD090, "RET"),
                ),
            )
        ],
    )

    class _FakeProgram:
        def getListing(self) -> None:
            return None

        def getMemory(self) -> _FakeMemory:
            return _FakeMemory()

    class _FakeApi:
        def __init__(self) -> None:
            self._prog = _FakeProgram()

        def getCurrentProgram(self) -> _FakeProgram:
            return self._prog

        def toAddr(self, value: str) -> _FakeAddr:
            return _FakeAddr(int(str(value).strip(), 16))

        def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunc | None:
            if addr.getOffset() == 0x70571C:
                return ibr_func
            if addr.getOffset() == 0x8DD084:
                return mba_func
            return None

    class _FakeWorkspace:
        def __init__(self) -> None:
            self._api = _FakeApi()

        def get(self, _program_id: str) -> _FakeApi:
            return self._api

    from types import SimpleNamespace

    fake_transfer = SimpleNamespace(store=None, tickets=None, public_base_url="http://127.0.0.1:8000")
    reg = build_default_registry(_FakeWorkspace(), object(), lambda _jid: None, fake_transfer)  # type: ignore[arg-type]
    inspect_tool = {t.name: t.handler for t in reg.enabled_tools()}["inspect"]

    # 1. inspect(kind="deobfuscate", target="0x70571c") without args -> defaults to mode="cfg"
    cfg_res = asyncio.run(
        inspect_tool(program_id="p1", kind="deobfuscate", target="0x70571c")
    )
    assert cfg_res["obfuscation_pattern"] == "indirect_jump_table"
    assert len(cfg_res["indirect_branches"]) == 1
    assert cfg_res["indirect_branches"][0]["resolved_targets"] == ["0x705800", "0x705900"]

    # 2. inspect(kind="deobfuscate", args={"target": "0x70571c", "mode": "cfg"})
    cfg_res_args_target = asyncio.run(
        inspect_tool(
            program_id="p1",
            kind="deobfuscate",
            args={"target": "0x70571c", "mode": "cfg"},
        )
    )
    assert cfg_res_args_target["obfuscation_pattern"] == "indirect_jump_table"

    # 3. inspect(kind="deobfuscate", target="0x8dd084", args={"mode": "mba"}) -> function-level MBA scan!
    mba_scan_res = asyncio.run(
        inspect_tool(
            program_id="p1",
            kind="deobfuscate",
            target="0x8dd084",
            args={"mode": "mba"},
        )
    )
    assert mba_scan_res["mode"] == "mba"
    assert mba_scan_res["function_address"] == "0x8dd084"
    assert mba_scan_res["mba_count"] == 1
    assert mba_scan_res["sites"][0]["simplified"] == "w0 + w1"

    # 4. mode="mba" with neither expression nor address/target still raises ToolInputError
    with pytest.raises(ToolInputError, match="必须提供非空 expression"):
        asyncio.run(inspect_tool(program_id="p1", kind="deobfuscate", args={"mode": "mba"}))

    # 5. Compact default vs include_details=True & timings_ms
    assert "timings_ms" in cfg_res
    assert set(cfg_res["timings_ms"].keys()) == {"extract_ms", "guard_walk_ms", "strip_ms", "render_ms"}
    assert cfg_res["include_details"] is False
    assert cfg_res["real_blocks_omitted"] is True
    assert "next_step_hint" in cfg_res

    cfg_full = asyncio.run(
        inspect_tool(
            program_id="p1",
            kind="deobfuscate",
            target="0x70571c",
            args={"mode": "cfg", "include_details": True},
        )
    )
    assert cfg_full["include_details"] is True
    assert "real_blocks" in cfg_full and len(cfg_full["real_blocks"]) >= 1
    assert cfg_full["mermaid"].startswith("flowchart TD")


# ---------------------------------------------------------------------------
# 8. Phase A1 Synthetic Tests: Cross-Block Slicing, Kill, Call-Clobber, PAC,
#    ARM32/Thumb, _eval_cond MI/PL & 64-bit, Strict MBA
# ---------------------------------------------------------------------------


def test_cross_block_split_indirect_jump_table_and_evidence() -> None:
    """BR in a separate successor block resolves table_load built across predecessor blocks."""
    table_base = 0x400200
    magic = 0x1000
    dst_a = 0x100200
    dst_b = 0x100240
    mask64 = 0xFFFFFFFFFFFFFFFF
    mem = {
        table_base + 0x0: ((dst_a - magic) & mask64).to_bytes(8, "little"),
        table_base + 0x8: ((dst_b - magic) & mask64).to_bytes(8, "little"),
    }
    blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100010,
            successors=(0x100020,),
            instructions=(
                _ins(0x100000, "ADRP", "x20, 0x400000"),
                _ins(0x100004, "ADD", "x20, x20, #0x200"),
                _ins(0x100008, "B", "0x100020"),
            ),
        ),
        BasicBlockNode(
            address=0x100020,
            end_address=0x10003C,
            successors=(0x100040,),
            instructions=(
                _ins(0x100020, "MOV", "w9, #0"),
                _ins(0x100024, "MOV", "w10, #1"),
                _ins(0x100028, "CSEL", "x8, x9, x10, eq"),
                _ins(0x10002C, "LDR", "x8, [x20, x8, LSL #3]"),
                _ins(0x100030, "ADD", "x8, x8, #0x1000"),
                _ins(0x100034, "B", "0x100040"),
            ),
        ),
        BasicBlockNode(
            address=0x100040,
            end_address=0x100044,
            successors=(),
            instructions=(_ins(0x100040, "BR", "x8"),),
        ),
        BasicBlockNode(address=dst_a, end_address=dst_a + 4, successors=(), instructions=(_ins(dst_a, "RET"),)),
        BasicBlockNode(address=dst_b, end_address=dst_b + 4, successors=(), instructions=(_ins(dst_b, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.br_addr == 0x100040
    assert site.resolved_targets == (dst_a, dst_b)
    assert site.advisory is False
    assert site.unresolved_reason is None
    ibr_edges = [e for e in res.recovered_edges if e.src == 0x100040]
    assert {e.dst for e in ibr_edges} == {dst_a, dst_b}
    assert all(e.origin == "static_indirect_table" and e.evidence == "proved_complete" for e in ibr_edges)


def test_overwritten_table_base_is_strictly_killed() -> None:
    """Unknown overwrite of table base register kills prior ADRP+ADD fact (no stale leak)."""
    table_base = 0x400200
    dst = 0x100200
    mem = {table_base: dst.to_bytes(8, "little")}
    blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x10000C,
            successors=(0x100010,),
            instructions=(
                _ins(0x100000, "ADRP", "x20, 0x400000"),
                _ins(0x100004, "ADD", "x20, x20, #0x200"),
                _ins(0x100008, "B", "0x100010"),
            ),
        ),
        BasicBlockNode(
            address=0x100010,
            end_address=0x100018,
            successors=(0x100020,),
            instructions=(
                _ins(0x100010, "LDR", "x20, [x0]"),  # unknown overwrite kills x20!
                _ins(0x100014, "B", "0x100020"),
            ),
        ),
        BasicBlockNode(
            address=0x100020,
            end_address=0x100028,
            successors=(),
            instructions=(
                _ins(0x100020, "LDR", "x8, [x20, #0]"),
                _ins(0x100024, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=dst, end_address=dst + 4, successors=(), instructions=(_ins(dst, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.resolved_targets == ()
    assert site.unresolved_reason is not None


def test_bl_clobbers_arm64_caller_saved_x1_to_x18() -> None:
    """BL clobbers caller-saved registers x0..x18 (not just x0), preventing stale table loads."""
    table_base = 0x400200
    dst = 0x100200
    mem = {table_base: dst.to_bytes(8, "little")}
    blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100018,
            successors=(),
            instructions=(
                _ins(0x100000, "ADRP", "x10, 0x400000"),
                _ins(0x100004, "ADD", "x10, x10, #0x200"),
                _ins(0x100008, "LDR", "x12, [x10, #0]"),
                _ins(0x10000C, "BL", "0x200000"),  # clobbers x0..x18, x30!
                _ins(0x100010, "BR", "x12"),
            ),
        ),
        BasicBlockNode(address=dst, end_address=dst + 4, successors=(), instructions=(_ins(dst, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.resolved_targets == ()
    assert site.unresolved_reason == "killed_by_call_or_overwrite"


def test_pac_autia_and_braa_transparent() -> None:
    """PAC AUTIA/XPACI preserves reg_table_load and BRAA uses ops[0] as target register."""
    table_base = 0x400400
    dst = 0x100300
    mem = {table_base: dst.to_bytes(8, "little")}
    blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100018,
            successors=(),
            instructions=(
                _ins(0x100000, "ADRP", "x21, 0x400000"),
                _ins(0x100004, "ADD", "x21, x21, #0x400"),
                _ins(0x100008, "LDR", "x8, [x21, #0]"),
                _ins(0x10000C, "AUTIA", "x8, x9"),
                _ins(0x100010, "BRAA", "x8, x9"),
            ),
        ),
        BasicBlockNode(address=dst, end_address=dst + 4, successors=(), instructions=(_ins(dst, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.target_reg == "x8"
    assert site.resolved_targets == (dst,)
    assert site.unresolved_reason is None


def test_arm32_thumb_bx_bit0_and_tbb_tbh() -> None:
    """ARM32 MOVW+MOVT + BX with Thumb bit0==1 and Thumb-2 TBB/TBH recover valid targets."""
    # 1. MOVW+MOVT table base + LDR + BX with Thumb bit0==1 target
    table_base = 0x00104000
    thumb_dst = 0x100101  # Thumb interworking address (bit0 == 1)
    mem_bx = {table_base: thumb_dst.to_bytes(4, "little")}
    bx_blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100010,
            successors=(),
            instructions=(
                _ins(0x100000, "MOVW", "r4, #0x4000"),
                _ins(0x100004, "MOVT", "r4, #0x0010"),
                _ins(0x100008, "LDR", "r3, [r4, #0]"),
                _ins(0x10000C, "BX", "r3"),
            ),
        ),
        BasicBlockNode(address=0x100100, end_address=0x100104, successors=(), instructions=(_ins(0x100100, "BX", "lr"),)),
    ]
    res_bx = strip_ollvm_cfg(bx_blocks, memory=mem_bx)
    assert len(res_bx.indirect_branches) == 1
    assert res_bx.indirect_branches[0].resolved_targets == (thumb_dst,)

    # 2. Thumb-2 TBB [pc, r0] (table immediately after 4-byte TBB at pc = addr + 4)
    tbb_addr = 0x200000
    tbb_pc = tbb_addr + 4
    # Byte offsets 2 and 5 -> targets tbb_pc + 4 (0x200008) and tbb_pc + 10 (0x20000e)
    mem_tbb = {tbb_pc: bytes([2, 5, 0, 0])}
    tbb_blocks = [
        BasicBlockNode(
            address=tbb_addr,
            end_address=tbb_addr + 4,
            successors=(),
            instructions=(_ins(tbb_addr, "TBB", "[pc, r0]"),),
        ),
        BasicBlockNode(address=0x200008, end_address=0x20000C, successors=(), instructions=(_ins(0x200008, "BX", "lr"),)),
        BasicBlockNode(address=0x20000E, end_address=0x200012, successors=(), instructions=(_ins(0x20000E, "BX", "lr"),)),
    ]
    res_tbb = strip_ollvm_cfg(tbb_blocks, memory=mem_tbb)
    assert len(res_tbb.indirect_branches) == 1
    assert res_tbb.indirect_branches[0].op == "tbb"
    assert res_tbb.indirect_branches[0].advisory is True
    assert set(res_tbb.indirect_branches[0].resolved_targets) == {0x200008, 0x20000E}

    # 3. Thumb-2 TBH [pc, r0, LSL #1]
    tbh_addr = 0x300000
    tbh_pc = tbh_addr + 4
    mem_tbh = {tbh_pc: (3).to_bytes(2, "little") + (7).to_bytes(2, "little") + b"\x00\x00\x00\x00"}
    tbh_blocks = [
        BasicBlockNode(
            address=tbh_addr,
            end_address=tbh_addr + 4,
            successors=(),
            instructions=(_ins(tbh_addr, "TBH", "[pc, r0, LSL #1]"),),
        ),
        BasicBlockNode(address=0x30000A, end_address=0x30000E, successors=(), instructions=(_ins(0x30000A, "BX", "lr"),)),
        BasicBlockNode(address=0x300012, end_address=0x300016, successors=(), instructions=(_ins(0x300012, "BX", "lr"),)),
    ]
    res_tbh = strip_ollvm_cfg(tbh_blocks, memory=mem_tbh)
    assert len(res_tbh.indirect_branches) == 1
    assert res_tbh.indirect_branches[0].op == "tbh"
    assert set(res_tbh.indirect_branches[0].resolved_targets) == {0x30000A, 0x300012}


def test_eval_cond_mi_pl_n_flag_and_flag_clearing() -> None:
    """CMP 0, #1 sets N=1 so B.MI is taken; unrelated CMP clears guard flags."""
    guard_addr = 0x600010
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1010,
            successors=(0x1100, 0x1200),
            instructions=(
                _ins(0x1000, "LDR", "w8, [0x600010]"),
                _ins(0x1004, "CMP", "w8, #1"),  # 0 - 1 = -1 -> N=1 -> B.MI MUST be taken!
                _ins(0x1008, "B.MI", "0x1100"),
                _ins(0x100C, "B", "0x1200"),
            ),
        ),
        BasicBlockNode(
            address=0x1100,
            end_address=0x1114,
            successors=(0x1300, 0x1400),
            instructions=(
                _ins(0x1100, "LDR", "w8, [0x600010]"),
                _ins(0x1104, "CMP", "w8, #0"),
                _ins(0x1108, "SUBS", "w0, w1, w2"),  # unknown flag-setter MUST clear guard flags!
                _ins(0x110C, "B.EQ", "0x1300"),
                _ins(0x1110, "B", "0x1400"),
            ),
        ),
        BasicBlockNode(address=0x1200, end_address=0x1204, successors=(), instructions=(_ins(0x1200, "RET"),)),
        BasicBlockNode(address=0x1300, end_address=0x1304, successors=(), instructions=(_ins(0x1300, "RET"),)),
        BasicBlockNode(address=0x1400, end_address=0x1404, successors=(), instructions=(_ins(0x1400, "RET"),)),
    ]

    res = strip_ollvm_cfg(blocks, zero_write_bss_guards={guard_addr})
    edges = {(e.src, e.dst, e.status) for e in res.recovered_edges}
    assert (0x1000, 0x1100, "resolved") in edges
    assert (0x1000, 0x1200, "bcf_pruned") in edges
    # 0x1100 must NOT prune because SUBS on unknown registers cleared guard flags
    assert (0x1100, 0x1300, "conditional") in edges
    assert (0x1100, 0x1400, "conditional") in edges


def test_scan_function_mba_rejects_unhandled_shifts_and_nonlinear() -> None:
    """Shifted operands (LSR, LSL #16 on MOVZ) and nonlinear MUL must NEVER be verified=True."""
    blocks = [
        BasicBlockNode(
            address=0x5000,
            end_address=0x5030,
            successors=(),
            instructions=(
                # Shifted register operand LSR #1: must NOT be dropped and falsely simplified!
                _ins(0x5000, "EOR", "w8, w0, w1"),
                _ins(0x5004, "AND", "w9, w0, w1"),
                _ins(0x5008, "ADD", "w8, w8, w9, LSR #1"),
                # Nonlinear MUL w2, w3
                _ins(0x500C, "MUL", "w10, w2, w3"),
                _ins(0x5010, "EOR", "w10, w10, w2"),
                _ins(0x5014, "ADD", "w10, w10, w3"),
                # MOVZ with LSL #16 must NOT be treated as unshifted immediate
                _ins(0x5018, "MOVZ", "w11, #0x1, LSL #16"),
                _ins(0x501C, "EOR", "w12, w4, w11"),
                _ins(0x5020, "AND", "w13, w4, w11"),
                _ins(0x5024, "ADD", "w12, w12, w13, LSL #1"),
                _ins(0x5028, "RET"),
            ),
        )
    ]

    res = scan_function_mba(blocks)
    # LSR #1 and nonlinear MUL MUST be rejected; MOVZ #1, LSL #16 simplifies accurately to w4 + 65536 (NOT w4 + 1)
    assert res["mba_count"] == 1
    assert res["sites"][0]["address"] == "0x5024"
    assert res["sites"][0]["simplified"] == "w4 + 65536"


# ---------------------------------------------------------------------------
# 8. iOS LC_DYLD_CHAINED_FIXUPS 64-bit Rebase Jump-Table Decoding (RB132)
# ---------------------------------------------------------------------------


def test_try_decode_chained_fixup_target_formats_and_guards() -> None:
    from ghidra_mcp.ollvm_strip import _try_decode_chained_fixup_target

    valid_ranges = [(0x100004000, 0x100004400)]

    # (a) DYLD_CHAINED_PTR_64: low 36 bits hold full unslid target, next=1 in bits [62:51]
    raw_ptr64 = (1 << 51) | 0x100004100
    assert _try_decode_chained_fixup_target(raw_ptr64, valid_ranges, None) == 0x100004100

    # (b) DYLD_CHAINED_PTR_64_OFFSET (fmt6): low 36 bits hold offset from 0x100000000
    raw_offset = (2 << 51) | 0x4200
    assert _try_decode_chained_fixup_target(raw_offset, valid_ranges, None) == 0x100004200
    assert _try_decode_chained_fixup_target(raw_offset, valid_ranges, 0x100000000) == 0x100004200

    # (c) DYLD_CHAINED_PTR_ARM64E_USERLAND: 34-bit offset / auth rebase with diversity / 43-bit non-auth
    raw_arm64e_auth = (1 << 62) | (3 << 51) | (0xBEEF << 32) | 0x4280
    assert _try_decode_chained_fixup_target(raw_arm64e_auth, valid_ranges, 0x100000000) == 0x100004280
    raw_arm64e_userland43 = (1 << 51) | 0x100004300
    assert _try_decode_chained_fixup_target(raw_arm64e_userland43, valid_ranges, None) == 0x100004300

    # Guards: bind bit (bit 63 == 1) MUST NOT decode
    raw_bind = (1 << 63) | (1 << 51) | 0x4200
    assert _try_decode_chained_fixup_target(raw_bind, valid_ranges, 0x100000000) is None

    # Guards: plain pointer without high metadata bits (raw >> 36 == 0) MUST return None
    assert _try_decode_chained_fixup_target(0x100004100, valid_ranges, 0x100000000) is None

    # Guards: out-of-range or misaligned candidate MUST return None
    raw_out_of_range = (1 << 51) | 0x99900
    assert _try_decode_chained_fixup_target(raw_out_of_range, valid_ranges, 0x100000000) is None
    raw_misaligned = (1 << 51) | 0x4102
    assert _try_decode_chained_fixup_target(raw_misaligned, valid_ranges, 0x100000000) is None


def test_arm64_ios_chained_fixups_fmt6_jump_table_decoding() -> None:
    """iOS Mach-O LC_DYLD_CHAINED_FIXUPS fmt6 64-bit jump table slots decode to valid targets."""
    image_base = 0x100000000
    table_base = 0x100080200
    target_eq = 0x100004100
    target_ne = 0x100004200

    # DYLD_CHAINED_PTR_64_OFFSET (fmt6): bit 63 = 0 (rebase), next in bits [62:51], offset in [35:0]
    slot_eq = ((1 << 51) | (target_eq - image_base)).to_bytes(8, "little")
    slot_ne = ((2 << 51) | (target_ne - image_base)).to_bytes(8, "little")

    mock_mem = {
        table_base + 0x0: slot_eq,
        table_base + 0x8: slot_ne,
    }

    blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004030,
            successors=(),
            instructions=(
                _ins(0x100004000, "MOV", "w9, #0x8"),
                _ins(0x100004004, "MOV", "w10, #0x0"),
                _ins(0x100004008, "ADRP", "x22, 0x100080000"),
                _ins(0x10000400C, "ADD", "x22, x22, #0x200"),
                _ins(0x100004010, "CMP", "w0, #0"),
                _ins(0x100004014, "CSEL", "x8, x10, x9, eq"),
                _ins(0x100004018, "LDR", "x8, [x22, x8]"),
                _ins(0x10000401C, "BR", "x8"),
            ),
        ),
        BasicBlockNode(
            address=target_eq,
            end_address=target_eq + 8,
            successors=(),
            instructions=(
                _ins(target_eq, "ADD", "w0, w0, #1"),
                _ins(target_eq + 4, "RET"),
            ),
        ),
        BasicBlockNode(
            address=target_ne,
            end_address=target_ne + 8,
            successors=(),
            instructions=(
                _ins(target_ne, "SUB", "w0, w0, #1"),
                _ins(target_ne + 4, "RET"),
            ),
        ),
    ]

    # Works even when image_base is omitted (auto-inferred 4 GiB base 0x100000000 from valid_ranges)
    res = strip_ollvm_cfg(blocks, memory=mock_mem)
    assert res.obfuscation_pattern == "indirect_jump_table"
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.br_addr == 0x10000401C
    assert site.table_base == table_base
    assert site.resolved_targets == (target_eq, target_ne)
    assert site.chained_fixup_decoded is True
    assert res.to_dict()["indirect_branches"][0]["chained_fixup_decoded"] is True

    edges = {(e.src, e.dst, e.status, e.condition, e.reason) for e in res.recovered_edges}
    assert (0x100004000, target_eq, "conditional", "eq", "indirect_jump_table") in edges
    assert (0x100004000, target_ne, "conditional", "ne", "indirect_jump_table") in edges


