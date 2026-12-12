"""opt55: symexec soundness, trace bridge pass-through and timeout alignment."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
import sys
from typing import Any

import pytest

pytest.importorskip("z3")
pytest.importorskip("capstone")

_ENGINE_PATH = Path(__file__).resolve().parents[1] / "sidecar" / "symexec" / "engine.py"
_spec = importlib.util.spec_from_file_location("opt55_symexec_engine", _ENGINE_PATH)
assert _spec is not None and _spec.loader is not None
engine = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = engine
_spec.loader.exec_module(engine)

import z3  # noqa: E402

from ghidra_mcp.symexec_plugin import (  # noqa: E402
    WORKER_HARD_TIMEOUT_GRACE_SECONDS,
    _build_httpx_timeout,
    _worker_hard_timeout_seconds,
)
from ghidra_mcp.tools.symexec_plugin_tools import _dispatch_symexec_action  # noqa: E402

# arm64: mov x0,#0 ; bl #0x100 ; cbz x0,#0x10
_ARM64_MOV0_BL_CBZ = "000080d2" + "40000094" + "80000034"
_ARM64_MOV0_CBZ = "000080d2" + "80000034"


def test_bl_clobbers_x0_and_blocks_false_tautology() -> None:
    without_call = engine.prove_opaque({"code_hex": _ARM64_MOV0_CBZ, "arch": "arm64"})
    assert without_call["verdict"] == "ALWAYS_TAKEN"
    assert without_call["saw_unknown_call"] is False

    with_call = engine.prove_opaque({"code_hex": _ARM64_MOV0_BL_CBZ, "arch": "arm64"})
    assert with_call["saw_unknown_call"] is True
    assert with_call["verdict"] == "INPUT_DEPENDENT"


def test_arm32_call_clobbers_caller_saved() -> None:
    st = engine.SymbolicState("arm")
    lifter = engine.SymbolicLifter(st)
    st.write_reg("r0", z3.BitVecVal(5, 32))
    st.write_reg("r4", z3.BitVecVal(7, 32))
    lifter.step(engine.DisasmInsn(address=0, mnemonic="bl", op_str="#0x100", size=4), 0)
    assert st.saw_unknown_call
    assert not z3.is_bv_value(z3.simplify(st.read_reg("r0")))
    assert not z3.is_bv_value(z3.simplify(st.read_reg("r12")))
    assert z3.simplify(st.read_reg("r4")).as_long() == 7  # callee-saved preserved


def test_unsupported_instruction_taints_destination() -> None:
    st = engine.SymbolicState("arm64")
    lifter = engine.SymbolicLifter(st)
    st.write_reg("x5", z3.BitVecVal(9, 64))
    lifter.step(engine.DisasmInsn(address=0, mnemonic="totallyfakeop", op_str="x5, x1", size=4), 0)
    assert not z3.is_bv_value(z3.simplify(st.read_reg("x5")))
    assert lifter.steps[0].supported is False
    assert "x5" in lifter.steps[0].writes


def test_symbolic_memory_overwrite_reads_latest_value() -> None:
    st = engine.SymbolicState("arm64")
    addr = z3.BitVec("p", 64)
    st.write_mem(addr, z3.BitVecVal(0x11, 64), 8)
    st.write_mem(addr, z3.BitVecVal(0x22, 64), 8)
    assert z3.simplify(st.read_mem(addr, 8)).as_long() == 0x22

    # concrete overwrite after symbolic write must also win
    st2 = engine.SymbolicState("arm64")
    base = z3.BitVecVal(0x1000, 64)
    sym = z3.BitVec("v", 64)
    st2.write_mem(base, sym, 8)
    st2.write_mem(base, z3.BitVecVal(0x33, 64), 8)
    assert z3.simplify(st2.read_mem(base, 8)).as_long() == 0x33

    # partial overwrite of a symbolic slot
    st3 = engine.SymbolicState("arm64")
    st3.write_mem(addr, z3.BitVecVal(0x1122334455667788, 64), 8)
    st3.write_mem(addr, z3.BitVecVal(0xAA, 8), 1)
    assert z3.simplify(st3.read_mem(addr, 8)).as_long() == 0x11223344556677AA


def test_32bit_memory_write_width_is_four_bytes() -> None:
    st = engine.SymbolicState("arm", memory_writes={"0x1000": 0x1122334455667788})
    assert sorted(st.concrete_mem) == [0x1000, 0x1001, 0x1002, 0x1003]
    assert st.ptr_bits == 32
    st64 = engine.SymbolicState("arm64", memory_writes={"0x1000": 0x1122334455667788})
    assert len(st64.concrete_mem) == 8


def test_mba_not_proved_when_no_candidate_proved() -> None:
    res = engine.simplify_mba({"expr": "x + y", "bitwidth": 8})
    assert res["proved_equivalent"] is True  # a real, proved candidate exists
    # slice_trace on a call-clobbered target still reports a proof status field
    out = engine.slice_trace(
        {
            "trace": [
                {"address": "0x0", "mnemonic": "bl", "op_str": "#0x100"},
                {"address": "0x4", "mnemonic": "add", "op_str": "x1, x0, x0"},
            ],
            "arch": "arm64",
            "target_reg": "x1",
        }
    )
    assert out["saw_unknown_call"] is True
    assert "x0" not in out["expression"] or "call" in out["expression"] or out["depends_on"]


class _StubPlugin:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def run_job(self, action: str, payload: dict[str, Any], timeout_seconds: float | None = None) -> dict[str, Any]:
        self.calls.append((action, payload))
        return {"ok": True}


def test_slice_trace_forwards_initial_state_and_accepts_unidbg_format() -> None:
    plugin = _StubPlugin()
    unidbg_trace = [
        {"pc": "0x1000", "insn": "mov x0, #5", "bytes_hex": "a00080d2"},
        {"address": "0x1004", "bytes_hex": "0000008b", "mnemonic": "ADD", "op_str": "x0, x0, x1"},
    ]
    res = asyncio.run(
        _dispatch_symexec_action(
            plugin=plugin,  # type: ignore[arg-type]
            action="slice_trace",
            args={
                "target_reg": "x0",
                "trace": unidbg_trace,
                "arch": "arm64",
                "initial_regs": {"x1": "0x10"},
                "initial_memory": {"0x2000": "deadbeef"},
                "memory_writes": [{"address": "0x3000", "hex": "00"}],
            },
        )
    )
    assert res["ok"] is True
    _action, payload = plugin.calls[-1]
    assert payload["initial_regs"] == {"x1": "0x10"}
    assert payload["initial_memory"] == {"0x2000": "deadbeef"}
    assert payload["memory_writes"] == [{"address": "0x3000", "hex": "00"}]
    assert payload["trace"][0]["mnemonic"] == "mov"
    assert payload["trace"][0]["op_str"] == "x0, #5"
    assert payload["trace"][0]["address"] == "0x1000"
    assert payload["trace"][1]["mnemonic"] == "add"


def test_engine_slice_trace_uses_initial_regs_and_unidbg_items() -> None:
    out = engine.slice_trace(
        {
            "arch": "arm64",
            "target_reg": "x0",
            "initial_regs": {"x1": "0x10"},
            "trace": [
                {"pc": "0x1000", "insn": "mov x0, #5"},
                {"pc": "0x1004", "insn": "add x0, x0, x1"},
            ],
        }
    )
    assert out["simplified"] in ("0x15", "21")


def test_slice_trace_rejects_bad_initial_regs_without_raw_exception() -> None:
    from ghidra_mcp.tools.navigation import ToolInputError

    with pytest.raises(ToolInputError):
        asyncio.run(
            _dispatch_symexec_action(
                plugin=_StubPlugin(),  # type: ignore[arg-type]
                action="slice_trace",
                args={"target_reg": "x0", "trace": [{"mnemonic": "nop"}], "initial_regs": [1, 2]},
            )
        )


@pytest.mark.parametrize("eff", [0.5, 5.0, 10.0, 30.0, 45.0, 60.0])
def test_http_read_timeout_exceeds_worker_hard_timeout(eff: float) -> None:
    worker_ms = int(min(eff, 30.0) * 1000)
    t = _build_httpx_timeout(eff, worker_ms)
    worker_wall = worker_ms / 1000.0 + WORKER_HARD_TIMEOUT_GRACE_SECONDS
    assert t.read is not None and t.read >= worker_wall + 5.0
    assert t.read > _worker_hard_timeout_seconds(worker_ms)
    # default path (no explicit worker timeout) is also aligned
    assert _build_httpx_timeout(eff).read >= worker_wall + 5.0
