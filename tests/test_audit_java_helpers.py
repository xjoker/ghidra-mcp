"""Tests for Python wiring & fallbacks to FastListingHelper Phase 1 hotpath methods."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, listing


class _FakeAddress:
    def __init__(self, offset: int, space: str = "ram") -> None:
        self._offset = offset
        self._space = space

    def getOffset(self) -> int:
        return self._offset

    def getAddressSpace(self) -> str:
        return self._space

    def subtract(self, other: _FakeAddress) -> int:
        return self._offset - other._offset

    def compareTo(self, other: _FakeAddress) -> int:
        return (self._offset > other._offset) - (self._offset < other._offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddress) and self._offset == other._offset and self._space == other._space

    def __str__(self) -> str:
        return f"{self._offset:08x}"


class _FakeInsn:
    def __init__(self, offset: int, mnemonic: str, operands: list[str], *, computed_jump: bool = False, flows: list[str] | None = None) -> None:
        self._addr = _FakeAddress(offset)
        self._mnemonic = mnemonic
        self._operands = operands
        self._computed_jump = computed_jump
        self._flows = flows or []

    def getAddress(self) -> _FakeAddress:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getNumOperands(self) -> int:
        return len(self._operands)

    def getDefaultOperandRepresentation(self, idx: int) -> str:
        return self._operands[idx]

    def getLength(self) -> int:
        return 4

    def getFlowType(self) -> SimpleNamespace:
        return SimpleNamespace(
            isJump=lambda: self._computed_jump,
            isComputed=lambda: self._computed_jump,
        )

    def getFlows(self) -> list[str]:
        return list(self._flows)


def test_ibr_scan_uses_fast_listing_helper_when_available(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []

    class _Helper:
        def findUnresolvedIndirectJumps(self, program, function, max_scan, budget_ms):
            calls.append((program, function, max_scan, budget_ms))
            return ["0", "0040100c", "00401020"]

    monkeypatch.setattr(listing, "_load_fast_listing_helper", lambda: _Helper())
    monkeypatch.setattr(
        analysis,
        "_find_unresolved_indirect_jumps",
        lambda *_a, **_kw: pytest.fail("Python fallback should not run when Java helper succeeds"),
    )
    trunc: list[bool] = []
    found = analysis._ibr_scan(object(), object(), deadline=None, truncated_out=trunc)
    assert found == ["0040100c", "00401020"]
    assert trunc == []
    assert len(calls) == 1
    assert calls[0][3] == -1


def test_ibr_scan_propagates_java_truncation_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Helper:
        def findUnresolvedIndirectJumps(self, _program, _function, _max_scan, budget_ms):
            assert budget_ms >= 0
            return ["1", "0040100c"]

    monkeypatch.setattr(listing, "_load_fast_listing_helper", lambda: _Helper())
    trunc: list[bool] = []
    found = analysis._ibr_scan(object(), object(), deadline=time.monotonic() + 2.0, truncated_out=trunc)
    assert found == ["0040100c"]
    assert trunc == [True]


@pytest.mark.parametrize("helper_factory", [lambda: None, lambda: SimpleNamespace()])
def test_ibr_scan_falls_back_to_python_when_helper_missing_or_old_jar(
    monkeypatch: pytest.MonkeyPatch, helper_factory
) -> None:
    monkeypatch.setattr(listing, "_load_fast_listing_helper", helper_factory)
    insns = [
        _FakeInsn(0x1000, "nop", []),
        _FakeInsn(0x1004, "br", ["x8"], computed_jump=True, flows=[]),
    ]
    fake_listing = SimpleNamespace(getInstructions=lambda _body, _fwd: iter(insns))
    fake_program = SimpleNamespace(getListing=lambda: fake_listing)
    fake_function = SimpleNamespace(getBody=lambda: object())

    trunc: list[bool] = []
    found = analysis._ibr_scan(fake_program, fake_function, deadline=None, truncated_out=trunc)
    assert found == ["00001004"]
    assert trunc == []


def _make_listing_tool(insns: list[_FakeInsn]):
    fake_listing = SimpleNamespace(
        getInstructions=lambda *args: iter(
            [i for i in insns if i.getAddress().getOffset() >= args[0].getOffset()]
            if len(args) == 2 and isinstance(args[0], _FakeAddress)
            else insns
        )
    )
    fake_program = SimpleNamespace(getListing=lambda: fake_listing)
    fake_api = SimpleNamespace(
        getCurrentProgram=lambda: fake_program,
        toAddr=lambda val: _FakeAddress(int(val, 16) if isinstance(val, str) else int(val)),
    )
    workspace = SimpleNamespace(get=lambda _pid: fake_api)
    registry = ToolRegistry()
    listing.register_listing_tools(registry, workspace)  # type: ignore[arg-type]
    return registry._tools["instructions_list"].handler


def test_instructions_list_ranged_uses_5arg_java_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []

    class _Helper:
        def exportInstructionsPageJson(self, *args):
            calls.append(args)
            return json.dumps({
                "effective_address": "00001004",
                "exact_start": True,
                "skipped_bytes": 0,
                "next_address": None,
                "instructions": [
                    {"address": "00001004", "mnemonic": "add", "operands": ["x0", "x0", "#1"], "length": 4},
                    {"address": "00001008", "mnemonic": "sub", "operands": ["x0", "x0", "#1"], "length": 4},
                ],
            })

    monkeypatch.setattr(listing, "_load_fast_listing_helper", lambda: _Helper())
    fn = _make_listing_tool([])
    res = fn("p1", start_address="0x1004", end_address="0x1008", offset=0, limit=10)
    assert len(calls) == 1
    assert len(calls[0]) == 5  # (program, start, end, offset, limit)
    assert res["effective_address"] == "00001004"
    assert res["end_address"] == "00001008"
    assert [i["address"] for i in res["instructions"]] == ["00001004", "00001008"]


def test_instructions_list_ranged_falls_back_when_old_jar_lacks_5arg_overload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _OldJarHelper:
        # Only accepts 4 arguments (program, start, offset, limit)
        def exportInstructionsPageJson(self, program, start, offset, limit):
            raise AssertionError("Should not match 5-arg call")

    monkeypatch.setattr(listing, "_load_fast_listing_helper", lambda: _OldJarHelper())
    insns = [
        _FakeInsn(0x1000, "mov", ["x0", "x1"]),
        _FakeInsn(0x1004, "add", ["x0", "x0", "#1"]),
        _FakeInsn(0x1008, "sub", ["x0", "x0", "#1"]),
        _FakeInsn(0x100C, "ret", []),
    ]
    fn = _make_listing_tool(insns)
    res = fn("p1", start_address="0x1004", end_address="0x1008", offset=0, limit=10)
    assert res["effective_address"] == "00001004"
    assert res["end_address"] == "00001008"
    assert res["exact_start"] is True
    assert res["skipped_bytes"] == 0
    assert [i["address"] for i in res["instructions"]] == ["00001004", "00001008"]
