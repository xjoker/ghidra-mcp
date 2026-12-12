"""opt56: flip_branch concolic, bounded MBA simplification, solve_indirect completeness."""

from __future__ import annotations

import pytest

pytest.importorskip("z3")
cs = pytest.importorskip("capstone")

from sidecar.symexec import engine  # noqa: E402


def _trace(code: bytes, base: int, executed: int | None = None) -> list[dict]:
    md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
    out = []
    for i in md.disasm(code, base):
        out.append(
            {
                "address": hex(i.address),
                "bytes_hex": i.bytes.hex(),
                "mnemonic": i.mnemonic,
                "op_str": i.op_str,
            }
        )
    return out[:executed] if executed else out


def _asm_arm64():
    # ldrb w8,[x0]; cbz w8,#+8 ; mov w0,#1 ; ret ; mov w0,#0 ; ret
    words = [0x39400008, 0x34000048, 0x52800020, 0xD65F03C0, 0x52800000, 0xD65F03C0]
    return b"".join(w.to_bytes(4, "little") for w in words)


def test_flip_branch_arm64_early_exit_flag():
    base = 0x1153ECD00
    full = _trace(_asm_arm64(), base)
    # concrete run: flag byte == 0 -> cbz taken, lands on `mov w0,#0` (base+16)
    trace = [full[0], full[1], full[4], full[5]]
    res = engine.flip_branch(
        {
            "trace": trace,
            "arch": "arm64",
            "symbolic_memory": [{"address": "0x1153ecd98", "size": 1}],
            "initial_regs": {"x0": "0x1153ecd98"},
            "initial_memory": [{"address": "0x1153ecd98", "hex": "00"}],
        }
    )
    assert res["ok"] and res["status"] == "sat"
    assert res["original_taken"] is True and res["flipped_taken"] is False
    assert res["branch_address"] == hex(base + 4)
    val = int(res["model_memory"][0]["value_hex"], 16)
    assert val != 0
    assert res["suggested_pre_state"]["memory_writes"][0]["hex"] == res["model_memory"][0]["value_hex"]
    assert res["path_constraints_count"] == 0


def test_flip_branch_symbolic_reg_and_no_branch():
    base = 0x1000
    full = _trace(_asm_arm64(), base)
    trace = [full[0], full[1], full[4], full[5]]
    res = engine.flip_branch(
        {"trace": trace, "arch": "arm64", "symbolic_regs": ["x0"], "initial_memory": [{"address": "0x0", "hex": "00"}]}
    )
    assert res["status"] in ("sat", "unsat")
    none = engine.flip_branch({"trace": [full[2], full[3]], "arch": "arm64"})
    assert none["status"] == "no_branch"


def test_flip_branch_unsat_when_condition_concrete():
    base = 0x1000
    full = _trace(_asm_arm64(), base)
    res = engine.flip_branch(
        {
            "trace": [full[0], full[1], full[4], full[5]],
            "arch": "arm64",
            "initial_regs": {"x0": "0x2000"},
            "initial_memory": [{"address": "0x2000", "hex": "00"}],
        }
    )
    assert res["status"] == "unsat"


def test_simplify_mba_xor_plus_twice_and():
    res = engine.simplify_mba({"expr": "(x ^ y) + 2*(x & y)", "bitwidth": 32})
    assert res["proved_equivalent"] is True
    assert res["simplified"].replace(" ", "") in ("x+y", "y+x")


@pytest.mark.parametrize(
    "expr,expected",
    [
        ("(x | y) + (x & y)", {"x+y", "y+x"}),
        ("(x | y) - (x & y)", {"x^y", "y^x"}),
        ("(x ^ ~0) + 1", {"-x", "0-x"}),
    ],
)
def test_simplify_mba_identities(expr, expected):
    res = engine.simplify_mba({"expr": expr, "bitwidth": 32})
    assert res["proved_equivalent"] is True
    assert len(res["simplified"]) <= len(expr)


def test_solve_indirect_truncated_table_not_complete():
    n = engine.MAX_INDEX_ENTRIES + 8
    table = b"".join((0x1000 + 4 * i).to_bytes(4, "little") for i in range(n))
    # ldr w9,[x10,x8,lsl #2]; add x0,x11,w9,sxtw ; br x0 style fallback: use simple load
    code = (0xB8687949).to_bytes(4, "little")  # ldr w9, [x10, x8, lsl #2]
    res = engine.solve_indirect(
        {
            "code_hex": code.hex(),
            "arch": "arm64",
            "target_reg": "x9",
            "index_reg": "x8",
            "table_hex": table.hex(),
            "table_base": "0x4000",
            "concrete_state": {"x10": "0x4000"},
            "entry_size": 4,
        }
    )
    assert res["truncated"] is True
    assert res["complete"] is False and res["exhaustive"] is False and res["proved_complete"] is False
    assert len(res["cases"]) <= engine.MAX_INDEX_ENTRIES


def test_solve_indirect_small_table_complete():
    table = b"".join((0x1000 + 4 * i).to_bytes(4, "little") for i in range(4))
    code = (0xB8687949).to_bytes(4, "little")
    res = engine.solve_indirect(
        {
            "code_hex": code.hex(),
            "arch": "arm64",
            "target_reg": "x9",
            "index_reg": "x8",
            "table_hex": table.hex(),
            "table_base": "0x4000",
            "concrete_state": {"x10": "0x4000"},
        }
    )
    assert res["truncated"] is False
    assert res["complete"] is True
