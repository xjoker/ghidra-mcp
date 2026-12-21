"""Unit tests for best-effort Python wiring to optional JVM helpers."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import runtime
from ghidra_mcp.tools import analysis


class _FakeTransactionProgram:
    def __init__(self) -> None:
        self.started = 0
        self.ended = 0

    def startTransaction(self, _name: str) -> int:
        self.started += 1
        return 1

    def endTransaction(self, _tx: int, _commit: bool) -> None:
        self.ended += 1


class _FakeFunction:
    def __init__(self, entry: str | None = "0x1000", name: str = "FUN_1000") -> None:
        self._entry = entry
        self._name = name

    def getEntryPoint(self) -> str | None:
        return self._entry

    def getName(self) -> str:
        return self._name


class _FakeDecompileResults:
    def __init__(self, completed: bool, timed_out: bool = False) -> None:
        self._completed = completed
        self._timed_out = timed_out

    def decompileCompleted(self) -> bool:
        return self._completed

    def isTimedOut(self) -> bool:
        return self._timed_out


class _FakeDecompiler:
    def __init__(self, result: Any = None, exc: Exception | None = None, msg: str = "") -> None:
        self._result = result
        self._exc = exc
        self._msg = msg
        self.disposed = False

    def decompileFunction(self, _fn: Any, _timeout: int, _monitor: Any) -> Any:
        if self._exc is not None:
            raise self._exc
        return self._result

    def getLastMessage(self) -> str:
        return self._msg

    def dispose(self) -> None:
        self.disposed = True


def _install_fake_jpype(monkeypatch: pytest.MonkeyPatch, *, started: bool, classes: dict[str, Any]) -> None:
    def _jclass(name: str) -> Any:
        if name not in classes:
            raise RuntimeError(f"Class not found: {name}")
        return classes[name]

    fake_jpype = SimpleNamespace(isJVMStarted=lambda: started, JClass=_jclass)
    monkeypatch.setitem(sys.modules, "jpype", fake_jpype)


def test_decompiled_records_perf_registry_on_success(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: list[tuple[str, int, bool]] = []
    perf_cls = SimpleNamespace(recordDecompile=lambda addr, ns, failed: recorded.append((addr, ns, failed)))
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.PerfRegistry": perf_cls})

    decomp = _FakeDecompiler(result=_FakeDecompileResults(completed=True))
    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda _p, max_instructions=None: decomp)

    with analysis.decompiled(object(), _FakeFunction("0x401000"), 10) as res:
        assert res.decompileCompleted() is True

    assert len(recorded) == 1
    addr, elapsed_ns, failed = recorded[0]
    assert addr == "0x401000"
    assert elapsed_ns >= 0
    assert failed is False
    assert decomp.disposed is True


def test_decompiled_records_perf_registry_on_failure_and_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: list[tuple[str, int, bool]] = []
    perf_cls = SimpleNamespace(recordDecompile=lambda addr, ns, failed: recorded.append((addr, ns, failed)))
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.PerfRegistry": perf_cls})

    decomp_incomplete = _FakeDecompiler(result=_FakeDecompileResults(completed=False, timed_out=True), msg="timed out")
    monkeypatch.setattr(
        analysis, "_configure_and_open_decompiler", lambda _p, max_instructions=None: decomp_incomplete
    )
    with pytest.raises(analysis._DecompileFailedError):
        with analysis.decompiled(object(), _FakeFunction("0x402000"), 5):
            pass

    decomp_exc = _FakeDecompiler(exc=RuntimeError("boom"))
    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda _p, max_instructions=None: decomp_exc)
    with pytest.raises(analysis._DecompileFailedError):
        with analysis.decompiled(object(), _FakeFunction(None, "FUN_boom"), 5):
            pass

    assert [(r[0], r[2]) for r in recorded] == [("0x402000", True), ("FUN_boom", True)]
    assert all(r[1] >= 0 for r in recorded)


def test_decompiled_swallows_perf_registry_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_addr: str, _ns: int, _failed: bool) -> None:
        raise RuntimeError("telemetry exploded")

    perf_cls = SimpleNamespace(recordDecompile=_boom)
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.PerfRegistry": perf_cls})

    decomp = _FakeDecompiler(result=_FakeDecompileResults(completed=True))
    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda _p, max_instructions=None: decomp)

    with analysis.decompiled(object(), _FakeFunction("0x403000"), 10) as res:
        assert res.decompileCompleted() is True


def test_decompiled_works_without_jpype(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "jpype", raising=False)
    decomp = _FakeDecompiler(result=_FakeDecompileResults(completed=True))
    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda _p, max_instructions=None: decomp)

    with analysis.decompiled(object(), _FakeFunction("0x404000"), 10) as res:
        assert res.decompileCompleted() is True


def test_outlined_helper_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GHIDRA_MCP_AUTO_INLINE_OUTLINED", raising=False)
    calls: list[int] = []
    helper = SimpleNamespace(markOutlinedLeafFunctions=lambda _p, max_i: (calls.append(max_i) or 3))
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.OutlinedFunctionHelper": helper})

    prog = _FakeTransactionProgram()
    assert runtime._auto_inline_outlined_enabled() is False
    assert runtime._maybe_mark_outlined_leaf_functions(prog) is None
    assert calls == []
    assert prog.started == 0


@pytest.mark.parametrize("flag", ["1", "true", "TRUE", "yes", "on"])
def test_outlined_helper_runs_when_enabled(monkeypatch: pytest.MonkeyPatch, flag: str) -> None:
    monkeypatch.setenv("GHIDRA_MCP_AUTO_INLINE_OUTLINED", flag)
    calls: list[int] = []
    helper = SimpleNamespace(markOutlinedLeafFunctions=lambda _p, max_i: (calls.append(max_i) or 7))
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.OutlinedFunctionHelper": helper})

    prog = _FakeTransactionProgram()
    assert runtime._auto_inline_outlined_enabled() is True
    assert runtime._maybe_mark_outlined_leaf_functions(prog, max_instructions=6) == 7
    assert calls == [6]
    assert prog.started == 1
    assert prog.ended == 1


def test_outlined_helper_missing_class_and_error_swallowing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHIDRA_MCP_AUTO_INLINE_OUTLINED", "1")
    prog = _FakeTransactionProgram()

    _install_fake_jpype(monkeypatch, started=False, classes={})
    assert runtime._maybe_mark_outlined_leaf_functions(prog) is None

    _install_fake_jpype(monkeypatch, started=True, classes={})
    assert runtime._maybe_mark_outlined_leaf_functions(prog) is None

    def _fail(_p: Any, _max_i: int) -> int:
        raise RuntimeError("helper failed")

    helper = SimpleNamespace(markOutlinedLeafFunctions=_fail)
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.OutlinedFunctionHelper": helper})
    assert runtime._maybe_mark_outlined_leaf_functions(prog) is None
    assert prog.started == 1
    assert prog.ended == 1


def test_try_java_call_graph_fallbacks_and_success(monkeypatch: pytest.MonkeyPatch) -> None:
    fn = _FakeFunction("0x1000")

    _install_fake_jpype(monkeypatch, started=False, classes={})
    assert analysis._try_java_call_graph(object(), fn) is None

    _install_fake_jpype(monkeypatch, started=True, classes={})
    assert analysis._try_java_call_graph(object(), fn) is None

    assert analysis._try_java_call_graph(object(), _FakeFunction(None)) is None

    bad_json_helper = SimpleNamespace(collectCallGraphJson=lambda *_args: "{not-json")
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.FastCallGraphHelper": bad_json_helper})
    assert analysis._try_java_call_graph(object(), fn) is None

    list_json_helper = SimpleNamespace(collectCallGraphJson=lambda *_args: "[]")
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.FastCallGraphHelper": list_json_helper})
    assert analysis._try_java_call_graph(object(), fn) is None

    def _raise(*_args: Any) -> str:
        raise RuntimeError("boom")

    boom_helper = SimpleNamespace(collectCallGraphJson=_raise)
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.FastCallGraphHelper": boom_helper})
    assert analysis._try_java_call_graph(object(), fn) is None

    payload = {"root": "0x1000", "nodes": [], "edges": [], "truncated": False}
    seen_args: list[tuple[Any, ...]] = []
    ok_helper = SimpleNamespace(
        collectCallGraphJson=lambda *args: (seen_args.append(args) or json.dumps(payload))
    )
    _install_fake_jpype(monkeypatch, started=True, classes={"ghidra.mcp.FastCallGraphHelper": ok_helper})
    prog = object()
    assert analysis._try_java_call_graph(prog, fn, direction="callees", max_depth=2, limit=50) == payload
    assert seen_args == [(prog, "0x1000", 2, 50, False, True)]
