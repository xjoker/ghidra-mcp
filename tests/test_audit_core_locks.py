"""Regression tests for core-locks audit findings:
- CRIT-02 (parts 2 & 3): InternalToolRunner.run_sync JVM gate & short program_id normalization,
  re-entrant executor safety, unidbg open=True runner gate, reaper join(), program_close short ID.
- w7p-H4, H5, M15: default asyncio.to_thread saturation vs _run_holding_turn, finite sync lock
  timeout & upgrade deadlock detection, imports_resolve executor starvation prevention,
  PostUnlockCircuitBreaker half-open cancellation reset.
- HIGH-05: Bearer auth on GET /metrics and GET /health?verbose=1, 16 KiB streaming cap on
  POST /api/feedback/clear.
- P-OPT-4, w2-C1, w2-H1: .mcp_decomp.sqlite3 in _SIDECAR_SUFFIXES, restart generation regression
  purge & save/analyze invalidation, data_type_apply decompile cache invalidation.
- w7p-H1, H2, H3 & MED-09: delete_program patch journal cleanup, apply_unpack pending-before-save
  durability, fail-closed + quarantine on corrupt/unreadable patch journal, program_export
  timeout monitor cleanup, and scripts/projects_volume.sh exit-137 & atomic restore guards.
"""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.testclient import TestClient

from ghidra_mcp import decompile_cache, search_index
from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager, ProgramBusyError
from ghidra_mcp.cache_policy import DiskCacheBudget
from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.concurrency import LockDeadlockError, ProgramLocks
from ghidra_mcp.feedback import FeedbackConfig, FeedbackStore
from ghidra_mcp.observability import ObservabilityManager
from ghidra_mcp.patch_journal import PatchJournal, PatchJournalError, get_patch_journal
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    PostUnlockCircuitBreaker,
    create_mcp_app,
)
from ghidra_mcp.tools import analysis as analysis_mod
from ghidra_mcp.tools import reverse as reverse_mod
from ghidra_mcp.tools import triage as triage_mod
from ghidra_mcp.tools.analysis import register_analysis_tools
from ghidra_mcp.tools.operations import register_operation_tools
from ghidra_mcp.tools.reverse import register_reverse_tools
from ghidra_mcp.tools.writes import register_write_tools
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_DESC = (
    "审计回归测试工具。\n\n"
    "输入输出与副作用：仅用于测试并发与锁闸口。\n\n"
    "何时使用：审计回归测试。\n"
)
_REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Shared lightweight Ghidra/PyGhidra doubles for workspace & writeback tests
# ---------------------------------------------------------------------------


def _make_fake_install_dir(root: Path) -> Path:
    install_dir = root / "ghidra_install"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")
    return install_dir


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = int(offset)

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self._offset + int(delta))

    def subtract(self, other: _FakeAddr | int) -> int:
        if isinstance(other, _FakeAddr):
            return self._offset - other._offset
        return self._offset - int(other)

    def compareTo(self, other: _FakeAddr) -> int:
        return (self._offset > other._offset) - (self._offset < other._offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddr) and self._offset == other._offset

    def __hash__(self) -> int:
        return hash(self._offset)

    def __str__(self) -> str:
        return f"0x{self._offset:x}"


class _FakeBlock:
    def __init__(self, name: str, start: int, data: bytes, *, execute: bool = False) -> None:
        self.name = name
        self.start = start
        self.buf = bytearray(data)
        self.execute = execute
        self.initialized = True
        self.file_offset = 0

    def getName(self) -> str:
        return self.name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self.start)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self.start + len(self.buf) - 1)

    def getSize(self) -> int:
        return len(self.buf)

    def isInitialized(self) -> bool:
        return self.initialized

    def isExecute(self) -> bool:
        return self.execute

    def isRead(self) -> bool:
        return True

    def isWrite(self) -> bool:
        return not self.execute

    def contains(self, addr: _FakeAddr) -> bool:
        return self.start <= addr.getOffset() < self.start + len(self.buf)

    def getSourceInfos(self) -> list[Any]:
        return []


class _FakeMemory:
    def __init__(self, blocks: list[_FakeBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_FakeBlock]:
        return list(self._blocks)

    def getBlock(self, addr: _FakeAddr) -> _FakeBlock | None:
        return next((b for b in self._blocks if b.contains(addr)), None)

    def setBytes(self, addr: _FakeAddr, data: bytes) -> None:
        blk = self.getBlock(addr)
        assert blk is not None
        off = addr.getOffset() - blk.start
        blk.buf[off : off + len(data)] = data

    def getBytes(self, addr: _FakeAddr, out_buf: bytearray) -> int:
        blk = self.getBlock(addr)
        assert blk is not None
        off = addr.getOffset() - blk.start
        chunk = blk.buf[off : off + len(out_buf)]
        out_buf[: len(chunk)] = chunk
        return len(chunk)


class _FakeListing:
    def __init__(self) -> None:
        self.created_data: list[tuple[str, str]] = []
        self.comments: dict[tuple[int, str], str | None] = {}

    def clearCodeUnits(self, _start: Any, _end: Any, _clear_ctx: bool) -> None:
        return None

    def getCodeUnitContaining(self, _addr: Any) -> None:
        return None

    def createData(self, addr: _FakeAddr, dtype: Any) -> Any:
        self.created_data.append((str(addr), str(dtype.getPathName())))
        return SimpleNamespace(
            getAddress=lambda: addr,
            getLength=lambda: int(dtype.getLength()),
            getDataType=lambda: dtype.getName(),
        )

    def setComment(self, addr: _FakeAddr, ctype: Any, text: str | None) -> None:
        self.comments[(addr.getOffset(), str(ctype))] = text


class _FakeProgram:
    def __init__(self, name: str = "sample.bin") -> None:
        self._name = name
        self._memory = _FakeMemory(
            [
                _FakeBlock(".text", 0x1000, b"\x11\x22\x33\x44" * 16, execute=True),
                _FakeBlock(".data", 0x2000, b"\xaa\xbb\xcc\xdd" * 16, execute=False),
            ]
        )
        self._listing = _FakeListing()
        self._snapshots: dict[int, list[bytes]] = {}
        self._next_tx = 1
        self._last_committed_snapshot: list[bytes] | None = None
        self._last_tx_desc = ""
        self._changed = False

    def getName(self) -> str:
        return self._name

    def getImageBase(self) -> _FakeAddr:
        return _FakeAddr(0x1000)

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getListing(self) -> _FakeListing:
        return self._listing

    def getReferenceManager(self) -> Any:
        return SimpleNamespace(getReferencesFrom=lambda _a: [], delete=lambda _r: None)

    def getSymbolTable(self) -> Any:
        return SimpleNamespace(getPrimarySymbol=lambda _a: None)

    def getDataTypeManager(self) -> Any:
        int_dt = SimpleNamespace(
            getName=lambda: "int",
            getPathName=lambda: "/int",
            getLength=lambda: 4,
            getDescription=lambda: "32-bit int",
        )
        return SimpleNamespace(getDataType=lambda p: int_dt if p in {"/int", "int"} else None)

    def getFunctionManager(self) -> Any:
        fn = SimpleNamespace(
            getName=lambda: "target_fn",
            getEntryPoint=lambda: _FakeAddr(0x1000),
        )
        return SimpleNamespace(
            getFunctionCount=lambda: 1,
            getFunctionContaining=lambda _a: fn,
            getFunctionAt=lambda _a: None,
        )

    def getAddressFactory(self) -> Any:
        space = SimpleNamespace(
            getAddress=lambda off: _FakeAddr(int(off, 16) if isinstance(off, str) else int(off))
        )
        return SimpleNamespace(getDefaultAddressSpace=lambda: space, getAddress=space.getAddress)

    def getOptions(self, _group: str) -> Any:
        return SimpleNamespace(contains=lambda _k: False, getValueAsString=lambda _k: "")

    def getLanguageID(self) -> str:
        return "AARCH64:LE:64:v8A"

    def getLanguage(self) -> Any:
        return SimpleNamespace(getProcessor=lambda: "AARCH64")

    def getDefaultPointerSize(self) -> int:
        return 8

    def getCompilerSpec(self) -> Any:
        return SimpleNamespace(getCompilerSpecID=lambda: "default")

    def getExecutableFormat(self) -> str:
        return "Executable and Linking Format (ELF)"

    def getMinAddress(self) -> _FakeAddr:
        return _FakeAddr(0x1000)

    def getMaxAddress(self) -> _FakeAddr:
        return _FakeAddr(0x203F)

    def getSourceLanguageIDs(self) -> list[Any]:
        return []

    def isChanged(self) -> bool:
        return self._changed

    def save(self, _comment: str, _monitor: Any) -> None:
        self._changed = False

    def startTransaction(self, desc: str) -> int:
        tx_id = self._next_tx
        self._next_tx += 1
        self._last_tx_desc = desc
        self._snapshots[tx_id] = [bytes(b.buf) for b in self._memory.getBlocks()]
        return tx_id

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        snap = self._snapshots.pop(tx_id, None)
        if commit:
            self._last_committed_snapshot = snap
            self._changed = True
        elif snap is not None:
            for blk, raw in zip(self._memory.getBlocks(), snap):
                blk.buf[:] = raw

    def canUndo(self) -> bool:
        return self._last_committed_snapshot is not None

    def getUndoName(self) -> str:
        return self._last_tx_desc

    def undo(self) -> None:
        if self._last_committed_snapshot is not None:
            for blk, raw in zip(self._memory.getBlocks(), self._last_committed_snapshot):
                blk.buf[:] = raw
            self._last_committed_snapshot = None


class _FakeFlatAPI:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program
        self._functions: dict[int, Any] = {}

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, raw: str | int) -> _FakeAddr:
        if isinstance(raw, int):
            return _FakeAddr(raw)
        text = str(raw).strip().lower()
        return _FakeAddr(int(text, 16))

    def getBytes(self, addr: _FakeAddr, length: int) -> bytes:
        buf = bytearray(length)
        self._program.getMemory().getBytes(addr, buf)
        return bytes(buf)

    def getFunctionAt(self, addr: _FakeAddr) -> Any | None:
        return self._functions.get(addr.getOffset())

    def getFunctionContaining(self, addr: _FakeAddr) -> Any | None:
        if addr.getOffset() in self._functions:
            return self._functions[addr.getOffset()]
        return self._program.getFunctionManager().getFunctionContaining(addr)

    def createFunction(self, addr: _FakeAddr, name: str) -> Any:
        fn = SimpleNamespace(
            _name=name,
            getName=lambda: fn._name,
            setName=lambda new_n, _src=None: setattr(fn, "_name", new_n),
            getEntryPoint=lambda: addr,
        )
        self._functions[addr.getOffset()] = fn
        return fn

    def removeFunction(self, fn: Any) -> None:
        self._functions.pop(fn.getEntryPoint().getOffset(), None)


def _make_fake_pyghidra() -> Any:
    programs_by_key: dict[tuple[str, str], _FakeProgram] = {}

    @contextmanager
    def _program_context_factory(
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        import_options: Any = None,
    ):
        del analyze, import_options
        loc = project_location or binary.parent
        pname = project_name or binary.name
        loc.mkdir(parents=True, exist_ok=True)
        (loc / f"{pname}.gpr").write_text("gpr", encoding="utf-8")
        rep = loc / f"{pname}.rep"
        rep.mkdir(exist_ok=True)
        (rep / "idata").write_bytes(b"rep")
        key = (str(loc), pname)
        prog = programs_by_key.get(key)
        if prog is None:
            prog = _FakeProgram(binary.name)
            programs_by_key[key] = prog
        try:
            yield _FakeFlatAPI(prog)
        finally:
            pass

    @contextmanager
    def _existing_project_context_factory(*, project_location: Path, project_name: str):
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        key = (str(project_location), project_name)
        prog = programs_by_key.setdefault(key, _FakeProgram(project_name))
        yield _FakeFlatAPI(prog)

    return SimpleNamespace(
        start=lambda **_kw: object(),
        task_monitor=lambda *_a, **_kw: SimpleNamespace(cancel=lambda: None, isCancelled=lambda: False),
        analyze=lambda *_a, **_kw: "",
        _program_context_factory=_program_context_factory,
        _existing_project_context_factory=_existing_project_context_factory,
    )


# ---------------------------------------------------------------------------
# 1. CRIT-02 (parts 2 & 3) + w7p-H4, H5, M15: JVM Execution Gate & Locks
# ---------------------------------------------------------------------------


def test_run_sync_normalizes_short_program_id_and_routes_through_ghidra_executor() -> None:
    canonical_id = "abcd1234" + ("ef56" * 6)
    seen_guards: list[str] = []
    seen_threads: list[str] = []
    in_handler = threading.Event()
    allow_exit = threading.Event()

    class _FakeWS:
        def resolve_program_id(self, pid: str, *, include_restorable: bool = True) -> str:
            del include_restorable
            return canonical_id if canonical_id.startswith(pid) else pid

    def _guard(pid: str) -> None:
        seen_guards.append(pid)

    def _prog_tool(program_id: str) -> dict[str, Any]:
        seen_threads.append(threading.current_thread().name)
        in_handler.set()
        allow_exit.wait(timeout=3.0)
        return {"program_id": program_id, "thread": threading.current_thread().name}

    reg = ToolRegistry(max_default_tools=None)
    reg.register(
        ToolDefinition(
            "read_fn",
            _DESC,
            _prog_tool,
            scope="program",
            annotations=SimpleNamespace(readOnlyHint=True, model_dump=lambda **_k: {}),  # type: ignore[arg-type]
        )
    )
    executor = GhidraToolExecutor(max_workers=2, name="jvm-gate-worker")
    locks = ProgramLocks()
    runner = InternalToolRunner(
        reg,
        executor=executor,
        program_locks=locks,
        program_guard=_guard,
        workspace=_FakeWS(),
    )

    result_box: dict[str, Any] = {}
    finalizer_ran_after_handler: list[bool] = []

    def _sandbox_caller() -> None:
        result_box["out"] = runner.run_sync("read_fn", {"program_id": "abcd1234"})

    caller = threading.Thread(target=_sandbox_caller, name="sandbox-thread")
    caller.start()
    assert in_handler.wait(timeout=2.0)

    # Canonical 32-hex ID must hold the lock (not the 8-char prefix!).
    assert locks.is_held(canonical_id) is True
    assert locks.is_held("abcd1234") is False

    # Closing executor while run_sync is in-flight MUST wait until run_sync drains!
    closer_done = threading.Event()

    def _close_executor() -> None:
        executor.close(finalizer=lambda: finalizer_ran_after_handler.append(not in_handler_active[0]))
        closer_done.set()

    in_handler_active = [True]
    closer = threading.Thread(target=_close_executor)
    closer.start()
    time.sleep(0.05)
    assert not closer_done.is_set()

    in_handler_active[0] = False
    allow_exit.set()
    caller.join(timeout=3.0)
    closer.join(timeout=3.0)
    assert closer_done.is_set()
    assert finalizer_ran_after_handler == [True]
    assert result_box["out"]["program_id"] == canonical_id
    assert seen_threads and seen_threads[0].startswith("jvm-gate-worker")
    assert seen_guards == [canonical_id, canonical_id]


def test_run_sync_reentrant_on_single_worker_executor_never_self_deadlocks() -> None:
    executor = GhidraToolExecutor(max_workers=1, name="single-jvm-worker")
    locks = ProgramLocks()
    reg = ToolRegistry(max_default_tools=None)
    runner = InternalToolRunner(reg, executor=executor, program_locks=locks)

    def _inner(program_id: str) -> str:
        assert executor.in_worker_thread() is True
        return f"inner:{program_id}"

    def _outer(program_id: str) -> str:
        assert executor.in_worker_thread() is True
        return f"outer->{runner.run_sync('inner_tool', {'program_id': program_id})}"

    reg.register(ToolDefinition("inner_tool", _DESC, _inner, scope="program"))
    reg.register(ToolDefinition("outer_tool", _DESC, _outer, scope="program"))

    try:
        out = runner.run_sync("outer_tool", {"program_id": "p1"})
        assert out == "outer->inner:p1"
        assert not locks.is_held("p1")
    finally:
        executor.shutdown()


def test_w7p_h4_default_thread_pool_saturation_does_not_deadlock_run_holding_turn(transfer: Any) -> None:
    executor = GhidraToolExecutor(max_workers=2, name="h4-jvm")
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    locks = ProgramLocks(default_sync_timeout=3.0)

    internal = ToolRegistry(max_default_tools=None)
    internal.register(
        ToolDefinition(
            "read_prog",
            _DESC,
            lambda program_id: f"read:{program_id}",
            scope="program",
            annotations=SimpleNamespace(readOnlyHint=True, model_dump=lambda **_k: {}),  # type: ignore[arg-type]
        )
    )
    internal.register(
        ToolDefinition(
            "write_prog",
            _DESC,
            lambda program_id: f"wrote:{program_id}",
            scope="program",
        )
    )
    guard_calls: list[str] = []
    runner = InternalToolRunner(
        internal,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        program_guard=guard_calls.append,
    )

    async def _exercise() -> None:
        loop = asyncio.get_running_loop()
        tiny_default_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="tiny-default")
        loop.set_default_executor(tiny_default_pool)
        both_scripts_occupied = threading.Barrier(2, timeout=2.0)
        writer_holds_lock = threading.Event()

        def _fake_sandbox_script(idx: int) -> str:
            both_scripts_occupied.wait()
            assert writer_holds_lock.wait(timeout=2.0)
            return f"s{idx}:{runner.run_sync('read_prog', {'program_id': 'p1'})}"

        orig_acquire = locks.acquire_async

        async def _signaling_acquire(pid: str) -> None:
            await orig_acquire(pid)
            writer_holds_lock.set()

        locks.acquire_async = _signaling_acquire  # type: ignore[method-assign]
        try:
            s0 = asyncio.create_task(asyncio.to_thread(_fake_sandbox_script, 0))
            s1 = asyncio.create_task(asyncio.to_thread(_fake_sandbox_script, 1))
            await asyncio.sleep(0.03)
            # Both threads of tiny_default_pool are now occupied by scripts waiting on p1's lock!
            # write_prog MUST NOT await asyncio.to_thread(program_guard) on tiny_default_pool!
            w_res, r0, r1 = await asyncio.wait_for(
                asyncio.gather(runner.run_async("write_prog", {"program_id": "p1"}), s0, s1),
                timeout=3.0,
            )
            assert w_res == "wrote:p1"
            assert {r0, r1} == {"s0:read:p1", "s1:read:p1"}
            assert "p1" in guard_calls
        finally:
            tiny_default_pool.shutdown(wait=True)

    try:
        asyncio.run(_exercise())
    finally:
        controls.shutdown()
        executor.shutdown()


def test_concurrency_default_sync_timeout_and_same_thread_upgrade_deadlock_detection() -> None:
    locks = ProgramLocks(default_sync_timeout=0.05)

    # 1. Read -> write upgrade on the same thread fails immediately with LockDeadlockError.
    with locks.hold_read("p"):
        with pytest.raises(LockDeadlockError):
            with locks.hold("p"):
                pass
    assert not locks.is_held("p")

    # 2. Nested hold_read on the same thread succeeds even when a writer queues in between.
    outer_entered = threading.Event()
    writer_queued = threading.Event()
    writer_done = threading.Event()

    def _queued_writer() -> None:
        assert outer_entered.wait(1.0)
        with locks.hold("p", timeout=2.0):
            writer_done.set()

    tw = threading.Thread(target=_queued_writer)
    tw.start()
    with locks.hold_read("p"):
        outer_entered.set()
        deadline = time.monotonic() + 1.0
        while not locks.is_write_held("p") and time.monotonic() < deadline:
            time.sleep(0.005)
        writer_queued.set()
        assert locks.is_write_held("p")
        # Re-entrant hold_read on the same thread must NOT deadlock behind _queued_writer!
        with locks.hold_read("p"):
            assert locks.is_held("p")
    tw.join(timeout=2.0)
    assert writer_done.is_set()
    assert not locks.is_held("p")

    # 3. Default finite sync timeout fires without explicit timeout=... argument.
    release_holder = threading.Event()
    holder_in = threading.Event()

    def _holder() -> None:
        with locks.hold("p"):
            holder_in.set()
            release_holder.wait(2.0)

    th = threading.Thread(target=_holder)
    th.start()
    assert holder_in.wait(1.0)
    try:
        with pytest.raises(TimeoutError):
            with locks.hold("p"):
                pass
        with pytest.raises(TimeoutError):
            with locks.hold_read("p"):
                pass
    finally:
        release_holder.set()
        th.join(timeout=2.0)
    assert not locks.is_held("p")


def test_w7p_m15_circuit_breaker_resets_half_open_in_flight_on_cancellation() -> None:
    breaker = PostUnlockCircuitBreaker(
        timeout_seconds=5.0,
        failure_threshold=2,
        recovery_seconds=0.05,
        max_workers=2,
    )
    try:
        def _boom(_res: Any) -> Any:
            raise RuntimeError("enricher failed")

        # Trip breaker into open state (2 failures).
        breaker.run_sync(_boom, {"raw": 1})
        breaker.run_sync(_boom, {"raw": 1})
        assert breaker.state == "open"

        time.sleep(0.07)
        assert breaker.state == "half_open"

        probe_started = threading.Event()
        release_probe = threading.Event()

        def _slow_probe(res: Any) -> Any:
            probe_started.set()
            release_probe.wait(2.0)
            return {**res, "probed": True}

        async def _exercise() -> None:
            task = asyncio.create_task(breaker.run_async(_slow_probe, {"raw": 1}))
            await asyncio.to_thread(probe_started.wait, 1.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            release_probe.set()
            # _half_open_in_flight MUST be reset to False so the next probe runs and recovers!
            assert breaker._half_open_in_flight is False
            recovered = await breaker.run_async(lambda r: {**r, "ok": True}, {"raw": 2})
            assert recovered == {"raw": 2, "ok": True}
            assert breaker.state == "closed"

        asyncio.run(_exercise())
    finally:
        breaker.shutdown()


def test_w7p_h5_imports_resolve_never_starves_single_worker_ghidra_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    def _make_prog() -> Any:
        sym_table = SimpleNamespace(
            getExternalEntryPointIterator=lambda: iter([]),
            getSymbols=lambda _a: [],
            getPrimarySymbol=lambda _a: None,
            getGlobalSymbols=lambda _n: [],
        )
        return SimpleNamespace(
            getExecutableFormat=lambda: "Mach-O",
            getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"),
            getDefaultPointerSize=lambda: 8,
            getSymbolTable=lambda: sym_table,
            getFunctionManager=lambda: SimpleNamespace(getFunctionAt=lambda _a: None),
        )

    programs = {
        "app": (_make_prog(), {"file_id": "F1", "member": "App.app/App"}),
        "kit": (_make_prog(), {"file_id": "F1", "member": "App.app/Frameworks/Kit.framework/Kit"}),
    }

    class _WS:
        def get(self, pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: programs[pid][0])

        def source_of(self, pid: str) -> dict[str, Any]:
            return programs[pid][1]

        def list_open(self, parent: str | None = None) -> list[dict[str, Any]]:
            return [{"program_id": k, "source": v[1]} for k, v in programs.items() if v[1]["file_id"] == parent]

        def cached_artifact(self, _pid: str, _key: str, loader: Any) -> Any:
            return loader()

    monkeypatch.setattr(triage_mod, "_imports", lambda _p: iter([]))
    monkeypatch.setattr(triage_mod, "_linked_libraries", lambda _p, _f: [])
    monkeypatch.setattr(triage_mod, "_soname", lambda _p: None)

    locks = ProgramLocks(default_sync_timeout=3.0)
    jobs = SimpleNamespace(active_job_for=lambda _pid: None, ensure_idle=lambda _pid: None, program_locks=locks)
    reg = ToolRegistry(max_default_tools=None)
    triage_mod.register_triage_tools(reg, _WS(), jobs)  # type: ignore[arg-type]
    reg.register(ToolDefinition("edit_prog", _DESC, lambda program_id: f"edited:{program_id}", scope="program"))

    # Single-worker GhidraToolExecutor: if imports_resolve blocked inside executor waiting on locks,
    # edit_prog holding the write lock could NEVER acquire the single executor slot!
    executor = GhidraToolExecutor(max_workers=1, name="single-h5")
    controls = ControlToolExecutor(max_workers=4, fast_workers=2)
    runner = InternalToolRunner(reg, executor=executor, control_executor=controls, program_locks=locks)

    async def _exercise() -> None:
        # Case A: Sibling 'kit' is write-locked while imports_resolve('app') runs -> marks 'kit' busy immediately.
        await locks.acquire_async("kit")
        try:
            rep_busy = await asyncio.wait_for(runner.run_async("imports_resolve", {"program_id": "app"}), timeout=2.0)
            assert any(s["program_id"] == "kit" and s["busy"] is True for s in rep_busy["siblings"])
        finally:
            locks.release("kit")

        # Case B: Primary 'app' write lock is held by an edit before it gets the 1 executor slot,
        # while 3 concurrent imports_resolve('app') calls arrive.
        gate = asyncio.Event()
        orig_acquire = locks.acquire_async

        async def _gated_acquire(pid: str) -> None:
            await orig_acquire(pid)
            await gate.wait()

        locks.acquire_async = _gated_acquire  # type: ignore[method-assign]
        try:
            edit_task = asyncio.create_task(runner.run_async("edit_prog", {"program_id": "app"}))
            await asyncio.sleep(0.02)
            resolvers = [
                asyncio.create_task(runner.run_async("imports_resolve", {"program_id": "app"}))
                for _ in range(3)
            ]
            await asyncio.sleep(0.03)
            # None of the 3 resolvers may consume the single GhidraToolExecutor slot while waiting on 'app'!
            assert executor._in_flight == 0
            gate.set()
            results = await asyncio.wait_for(asyncio.gather(edit_task, *resolvers), timeout=3.0)
            assert results[0] == "edited:app"
            assert all(r["program_id"] == "app" for r in results[1:])
        finally:
            locks.acquire_async = orig_acquire  # type: ignore[method-assign]

    try:
        asyncio.run(_exercise())
    finally:
        controls.shutdown()
        executor.shutdown()


def test_catalog_unidbg_open_callback_reapers_join_and_program_close_short_id(
    tmp_path: Path, transfer: Any
) -> None:
    # 1. unidbg_emulate's open=True callback routes through GhidraToolExecutor via runner
    sock_dir = tmp_path / "unidbg_socks"
    sock_dir.mkdir()
    unidbg_plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=sock_dir))

    open_threads: list[str] = []
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        input_root=tmp_path / "inputs",
        program_idle_seconds=1.0,
    )
    (tmp_path / "inputs").mkdir()
    sample_bin = tmp_path / "inputs" / "app.elf"
    sample_bin.write_bytes(b"\x7fELF" + b"\x01" * 64)

    locks = ProgramLocks()
    jobs = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs.sqlite3"), workspace, locks)
    registry = build_default_registry(
        workspace,
        jobs,
        lambda _jid: None,
        transfer,
        unidbg_plugin=unidbg_plugin,
        program_locks=locks,
    )

    real_open_program = workspace.open_program

    def _recording_open_program(*a: Any, **kw: Any) -> Any:
        open_threads.append(threading.current_thread().name)
        return real_open_program(*a, **kw)

    workspace.open_program = _recording_open_program  # type: ignore[method-assign]

    executor = GhidraToolExecutor(max_workers=1, name="unidbg-open-gate")
    controls = ControlToolExecutor(max_workers=2, fast_workers=1)
    create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
        program_guard=jobs.ensure_idle,
    )

    unidbg_tool = registry.internal_registry.get("unidbg_emulate")
    assert unidbg_tool is not None
    closure_vars = {
        name: cell.cell_contents
        for name, cell in zip(
            unidbg_tool.handler.__code__.co_freevars,
            unidbg_tool.handler.__closure__ or (),
        )
    }
    gated_open = closure_vars["program_open"]
    assert asyncio.iscoroutinefunction(gated_open)

    try:
        opened = asyncio.run(gated_open(binary_path=str(sample_bin), analyze=False))
        full_pid = str(opened["program_id"])
        assert len(full_pid) == 32
        assert open_threads and open_threads[0].startswith("unidbg-open-gate")

        # 2. program_close resolves 8-char short prefix BEFORE analysis_jobs.reserve_close!
        close_tool = registry.internal_registry.get("program_close")
        assert close_tool is not None
        blocked_holder = threading.Event()
        release_job = threading.Event()

        def _fake_analyze(*_a: Any, **_kw: Any) -> str:
            blocked_holder.set()
            release_job.wait(3.0)
            return ""

        runtime.analyze = _fake_analyze  # type: ignore[method-assign]
        analysis_pool = GhidraToolExecutor(max_workers=1, name="short-close-analysis")
        try:
            job = jobs.create_and_submit(full_pid, lambda jid: analysis_pool.submit(jobs.run, jid))
            assert blocked_holder.wait(2.0)
            # Passing 8-char prefix MUST hit ProgramBusyError on reserve_close!
            with pytest.raises(ProgramBusyError):
                close_tool.handler(full_pid[:8])
            release_job.set()
            deadline = time.monotonic() + 3.0
            while jobs.get(str(job["analysis_job_id"]))["status"] not in {"completed", "failed"} and time.monotonic() < deadline:
                time.sleep(0.01)
        finally:
            release_job.set()
            analysis_pool.shutdown()

        closed_res = close_tool.handler(full_pid[:8])
        assert closed_res == {"closed": full_pid}

        # 3. Reapers join cleanly during workspace.close_all()
        prog_reaper = workspace._program_reaper
        decomp_reaper = workspace._decompiler_pool._reaper
        assert prog_reaper is not None and prog_reaper.is_alive()
        assert decomp_reaper is not None and decomp_reaper.is_alive()
        workspace.close_all()
        assert not prog_reaper.is_alive()
        assert not decomp_reaper.is_alive()
    finally:
        controls.shutdown()
        executor.shutdown()


# ---------------------------------------------------------------------------
# 2. HIGH-05: /metrics & /health?verbose=1 Bearer auth + /api/feedback/clear 16 KiB limit
# ---------------------------------------------------------------------------


def test_high05_http_auth_on_metrics_and_verbose_health_and_16kib_feedback_clear_cap(
    tmp_path: Path, transfer: Any
) -> None:
    token = "secret-bearer-token-0123456789abcdef"
    obs = ObservabilityManager(enabled=True, trace_path=None, resource_sample_interval_seconds=0.0)
    fb_store = FeedbackStore(
        FeedbackConfig.from_env(storage_root=tmp_path),
        git_commit="abc1234",
        git_sha="abc1234",
        version="20261225.1",
    )
    reg = ToolRegistry()
    reg.register(ToolDefinition("ping", _DESC, lambda: {"ok": True}, execution_lane="control"))

    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        auth_token=token,
        public_url="http://127.0.0.1:8765",
        transfer=transfer,
        observability=obs,
        feedback_store=fb_store,
        cache_stats_provider=lambda: {"secret_topology": "internal-node-1"},
    )
    auth_headers = {"Authorization": f"Bearer {token}"}

    try:
        with TestClient(app.streamable_http_app()) as client:
            # 1. Plain GET /health (and ?verbose=0) stays unauthenticated for container probes, without caches
            r_plain = client.get("/health")
            assert r_plain.status_code == 200
            assert r_plain.json()["status"] == "ok"
            assert "caches" not in r_plain.json()

            r_v0 = client.get("/health?verbose=0")
            assert r_v0.status_code == 200
            assert "caches" not in r_v0.json()

            # 2. Truthy verbose (/health?verbose=1, /health?verbose=true) enforces Bearer auth
            assert client.get("/health?verbose=1").status_code == 401
            assert client.get("/health?verbose=true").status_code == 401
            assert client.get("/health?verbose=1", headers={"Authorization": "Bearer wrong"}).status_code == 401

            r_v_ok = client.get("/health?verbose=1", headers=auth_headers)
            assert r_v_ok.status_code == 200
            assert r_v_ok.json()["caches"] == {"secret_topology": "internal-node-1"}

            # 3. GET /metrics enforces Bearer auth
            assert client.get("/metrics").status_code == 401
            assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
            r_metrics_ok = client.get("/metrics", headers=auth_headers)
            assert r_metrics_ok.status_code == 200
            assert "ghidra_mcp_" in r_metrics_ok.text

            # 4. POST /api/feedback/clear enforces Bearer auth AND 16 KiB streaming cap
            assert client.post("/api/feedback/clear", content=b"{}").status_code == 401

            # Oversized with Content-Length (> 16384 bytes) -> HTTP 413
            huge_body = b'{"before":"' + (b"x" * 16385) + b'"}'
            r_413_cl = client.post("/api/feedback/clear", content=huge_body, headers=auth_headers)
            assert r_413_cl.status_code == 413
            assert r_413_cl.json()["error"] == "payload_too_large"

            # Oversized via chunked streaming generator (no Content-Length) -> HTTP 413
            def _chunked_oversized():
                for _ in range(17):
                    yield b"a" * 1024

            r_413_stream = client.post("/api/feedback/clear", content=_chunked_oversized(), headers=auth_headers)
            assert r_413_stream.status_code == 413

            # Exact <= 16 KiB valid JSON body -> HTTP 200
            padded_ok = json.dumps({"archive": False, "pad": "p" * 1024}).encode("utf-8")
            assert len(padded_ok) <= 16384
            r_clear_ok = client.post("/api/feedback/clear", content=padded_ok, headers=auth_headers)
            assert r_clear_ok.status_code == 200
            assert r_clear_ok.json()["ok"] is True
    finally:
        obs.close()


# ---------------------------------------------------------------------------
# 3. P-OPT-4, w2-C1, w2-H1: Decompile Cache Disk Protection & Staleness Fixes
# ---------------------------------------------------------------------------


def test_popt4_active_decompile_cache_is_protected_from_disk_budget_eviction(tmp_path: Path) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects"
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    b1 = inputs / "active.bin"
    b1.write_bytes(b"\x7fELF" + b"A" * 128)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(b1, analyze=False)
        active_decomp = workspace.decompile_cache_path(pid)
        assert active_decomp is not None
        assert active_decomp in workspace.active_disk_cache_paths()

        active_decomp.write_bytes(b"x" * (40 * 1024 * 1024))
        stale_decomp = projects / "0000stale.mcp_decomp.sqlite3"
        stale_decomp.write_bytes(b"y" * (40 * 1024 * 1024))
        # Make active_decomp OLDER in mtime than stale_decomp to prove protection (not mtime) saved it!
        os.utime(active_decomp, (1000, 1000))
        os.utime(stale_decomp, (2000, 2000))

        budget = DiskCacheBudget(projects, max_bytes=64 * 1024 * 1024, min_free_bytes=0)
        evicted = budget.enforce(protected=workspace.active_disk_cache_paths())
        assert evicted == 1
        assert active_decomp.is_file()
        assert not stale_decomp.exists()
    finally:
        workspace.close_all()


def test_w2_c1_and_h1_decompile_cache_invalidation_across_restart_and_data_type_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Part A: Direct generation-regression detection across simulated process restart
    reg_db = tmp_path / "regression.mcp_decomp.sqlite3"
    decompile_cache.put_cached_decompile(
        reg_db,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int old_gen0(void) { return 0; }",
    )
    decompile_cache.put_cached_decompile(
        reg_db,
        entry_point="0x2000",
        max_instructions=None,
        objc_resolved=False,
        generation=2,
        c_text="int mutated_gen2(void) { return 2; }",
    )
    # Invalid generation types (bool / negative) must be rejected cleanly
    assert (
        decompile_cache.get_cached_decompile(
            reg_db, entry_point="0x2000", max_instructions=None, objc_resolved=False, generation=True
        )
        is None
    )
    # Simulated server restart: generation resets to 0 while meta recorded generation=2!
    decompile_cache.close_thread_connections()
    assert (
        decompile_cache.get_cached_decompile(
            reg_db,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )

    # Part B: Full ProgramWorkspace + decompile_function + data_type_apply (w2-H1) + restart (w2-C1)
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "ws_projects"
    inputs = tmp_path / "ws_inputs"
    inputs.mkdir()
    sample = inputs / "target.elf"
    sample.write_bytes(b"\x7fELF" + b"Z" * 128)

    decomp_version = {"v": 1}
    native_runs: list[int] = []

    @contextmanager
    def _fake_decompiled(_program: Any, _fn: Any, _timeout: int, **_kw: Any):
        v = decomp_version["v"]
        native_runs.append(v)
        c_src = f"int target_fn(void) {{ return global_v{v}; }}"
        yield SimpleNamespace(getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: c_src))

    monkeypatch.setattr(analysis_mod, "decompiled", _fake_decompiled)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(sample, analyze=False)
        search_index._PROGRAM_GENERATIONS.pop(pid, None)
        locks = ProgramLocks()
        jobs = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs_c1.sqlite3"), workspace, locks)
        reg = ToolRegistry(max_default_tools=None)
        register_analysis_tools(reg, workspace)
        register_operation_tools(reg, workspace, jobs, lambda _j: None)
        tools = {t.name: t.handler for t in reg.enabled_tools()}

        # 1. Initial decompile at generation=0 caches v1 in memory and on disk (.mcp_decomp.sqlite3).
        r1 = tools["decompile_function"](pid, "0x1000", resolve_objc=False)
        assert "global_v1" in r1["c"]
        assert native_runs == [1]
        decomp_db = workspace.decompile_cache_path(pid)
        assert decomp_db is not None and decomp_db.is_file()

        # 2. w2-H1: data_type_apply MUST invalidate both in-memory and disk decompile cache in same process!
        decomp_version["v"] = 2
        tools["data_type_apply"](pid, "0x2000", "/int")
        r2 = tools["decompile_function"](pid, "0x1000", resolve_objc=False)
        assert "global_v2" in r2["c"]
        assert native_runs == [1, 2]

        # 3. w2-C1: Mutate & save (preserve_decompile_cache=False), then simulate full server restart
        #    (clearing _PROGRAM_GENERATIONS back to 0 + closing connections + clearing artifact cache).
        decomp_version["v"] = 3
        workspace.save(pid, preserve_decompile_cache=False)
        workspace._artifact_cache.clear_program(pid)
        search_index._PROGRAM_GENERATIONS.pop(pid, None)
        decompile_cache.close_thread_connections()

        assert search_index.get_program_generation(pid) == 0
        r3 = tools["decompile_function"](pid, "0x1000", resolve_objc=False)
        assert "global_v3" in r3["c"]
        assert native_runs == [1, 2, 3]
    finally:
        workspace.close_all()


# ---------------------------------------------------------------------------
# 4. w7p-H1, H2, H3 & MED-09: Patch Journal Durability, Export Monitor, Volume Script
# ---------------------------------------------------------------------------


def test_w7p_h1_delete_program_purges_patch_journal_so_reopen_does_not_hit_stale_noop(
    tmp_path: Path,
) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects_h1"
    inputs = tmp_path / "inputs_h1"
    inputs.mkdir()
    binary = inputs / "packed.so"
    binary.write_bytes(b"\x7fELF" + b"P" * 128)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid1 = workspace.open(binary, analyze=False)
        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]

        res1 = apply_unpack(
            program_id=pid1,
            dirty_regions=[{"vaddr": "0x2000", "data_hex": "deadbeef"}],
        )
        assert res1["ok"] is True
        assert res1.get("status") != "noop_already_applied"
        journal_file = projects / "patch_journals" / f"{pid1}.json"
        assert journal_file.is_file()

        del_res = workspace.delete_program(pid1, force=True)
        assert del_res["deleted"] is True
        assert f"patch_journals/{pid1}.json" in del_res["removed_paths"]
        assert not journal_file.exists()

        # Re-open the exact same binary -> gets the exact same content-derived program_id!
        pid2 = workspace.open(binary, analyze=False)
        assert pid2 == pid1
        res2 = apply_unpack(
            program_id=pid2,
            dirty_regions=[{"vaddr": "0x2000", "data_hex": "deadbeef"}],
        )
        assert res2["ok"] is True
        assert res2.get("status") != "noop_already_applied"
        assert res2["patched_bytes"] == 4
    finally:
        workspace.close_all()


def test_w7p_h2_apply_unpack_journals_pending_originals_before_save_and_protects_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects_h2"
    inputs = tmp_path / "inputs_h2"
    inputs.mkdir()
    binary = inputs / "unpack_target.so"
    binary.write_bytes(b"\x7fELF" + b"U" * 128)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(binary, analyze=False)
        api = workspace.get(pid)
        mem = api.getCurrentProgram().getMemory()
        assert api.getBytes(_FakeAddr(0x2000), 4) == b"\xaa\xbb\xcc\xdd"

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]
        journal = get_patch_journal(workspace)

        # 1. If workspace.save fails during apply_unpack, transaction rolls back in-memory bytes
        #    AND pending journal entry is aborted so no phantom record remains.
        real_save = workspace.save

        def _failing_save(*_a: Any, **_kw: Any) -> None:
            raise OSError("simulated disk error during ProgramDB save")

        monkeypatch.setattr(workspace, "save", _failing_save)
        with pytest.raises(OSError, match="simulated disk error"):
            apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "12345678"}])
        monkeypatch.setattr(workspace, "save", real_save)
        assert api.getBytes(_FakeAddr(0x2000), 4) == b"\xaa\xbb\xcc\xdd"
        assert journal.list_operations(pid, include_reverted=False) == []
        assert journal.find_unresolved_pending(pid) == []

        # 2. Simulate crash AFTER workspace.save succeeded but BEFORE journal.mark_applied completes!
        real_mark_applied = journal.mark_applied

        def _crash_after_save(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("simulated crash after ProgramDB save before mark_applied")

        monkeypatch.setattr(journal, "mark_applied", _crash_after_save)
        with pytest.raises(RuntimeError, match="simulated crash after ProgramDB save"):
            apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "cafebabe"}])
        monkeypatch.setattr(journal, "mark_applied", real_mark_applied)

        # ProgramDB now holds patched bytes 0xcafebabe, AND pending journal holds TRUE original 0xaabbccdd!
        assert api.getBytes(_FakeAddr(0x2000), 4) == bytes.fromhex("cafebabe")
        pending_ops = journal.find_unresolved_pending(pid)
        assert len(pending_ops) == 1
        pending_op = pending_ops[0]
        assert base64.b64decode(pending_op["memory_patches"][0]["original_b64"]) == b"\xaa\xbb\xcc\xdd"

        # 3. Retrying apply_unpack MUST be refused while pending record is unresolved
        #    (so original_b64 can NEVER be overwritten with 0xcafebabe!).
        with pytest.raises(PatchJournalError, match="pending"):
            apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "cafebabe"}])
        with pytest.raises(PatchJournalError, match="pending"):
            apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "00000000"}])
        assert base64.b64decode(
            journal.get_operation(pid, pending_op["op_id"])["memory_patches"][0]["original_b64"]  # type: ignore[index]
        ) == b"\xaa\xbb\xcc\xdd"

        # 4. revert_patch on the pending op restores the TRUE original bytes 0xaabbccdd!
        rev = revert_patch(program_id=pid, op_id=pending_op["op_id"])
        assert rev["ok"] is True
        assert rev["restored_bytes"] == 4
        assert api.getBytes(_FakeAddr(0x2000), 4) == b"\xaa\xbb\xcc\xdd"
        assert journal.find_unresolved_pending(pid) == []

        # 5. Subsequent apply_unpack now succeeds cleanly.
        ok_res = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "cafebabe"}])
        assert ok_res["ok"] is True
        assert mem is not None and api.getBytes(_FakeAddr(0x2000), 4) == bytes.fromhex("cafebabe")
    finally:
        workspace.close_all()


def test_w7p_h3_patch_journal_fails_closed_on_corrupt_json_or_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jdir = tmp_path / "patch_journals"
    journal = PatchJournal(jdir)
    pid = "prog_journal_h3"

    op1 = journal.record_operation(
        pid,
        action="apply_unpack",
        plan_hash="hash-1",
        generation_before=0,
        generation_after=1,
        memory_patches=[{"address": "0x2000", "original_b64": "qrvM3Q==", "size": 4}],
    )
    jpath = jdir / f"{pid}.json"
    valid_snapshot = jpath.read_text(encoding="utf-8")

    # 1. Transient OSError (e.g. EMFILE) raises PatchJournalError and NEVER wipes history on disk!
    real_read_text = Path.read_text

    def _emfile_read(self: Path, *a: Any, **kw: Any) -> str:
        if self == jpath:
            raise OSError(24, "Too many open files")
        return real_read_text(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", _emfile_read)
    with pytest.raises(PatchJournalError):
        journal.record_operation(
            pid,
            action="apply_unpack",
            plan_hash="hash-2",
            generation_before=1,
            generation_after=2,
        )
    monkeypatch.setattr(Path, "read_text", real_read_text)
    assert jpath.read_text(encoding="utf-8") == valid_snapshot
    assert journal.get_operation(pid, op1["op_id"]) is not None

    # 2. Truncated / corrupt JSON creates quarantine backup, raises PatchJournalError,
    #    and refuses to overwrite the corrupt file with {}!
    truncated_content = valid_snapshot[:40]
    jpath.write_text(truncated_content, encoding="utf-8")
    with pytest.raises(PatchJournalError):
        journal.find_applied_by_plan_hash(pid, "hash-1")
    with pytest.raises(PatchJournalError):
        journal.record_operation(
            pid,
            action="apply_unpack",
            plan_hash="hash-3",
            generation_before=1,
            generation_after=2,
        )
    assert jpath.read_text(encoding="utf-8") == truncated_content
    quarantine_copies = list(jdir.glob(f"{pid}.json.corrupt.*"))
    assert len(quarantine_copies) == 1
    assert quarantine_copies[0].read_text(encoding="utf-8") == truncated_content


def test_med09_program_export_always_cancels_timeout_monitor(
    tmp_path: Path, transfer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cancelled_monitors: list[int] = []

    def _fake_timeout_monitor(seconds: int) -> Any:
        return SimpleNamespace(
            isCancelled=lambda: False,
            cancel=lambda: cancelled_monitors.append(seconds),
        )

    def _fake_export_c(_program: Any, destination: Path, _monitor: Any, *, header: bool) -> Path:
        out = destination.with_suffix(".h") if header else destination
        out.write_text("int exported(void) { return 0; }\n", encoding="utf-8")
        return out

    monkeypatch.setattr(reverse_mod, "_timeout_monitor", _fake_timeout_monitor)
    monkeypatch.setattr(reverse_mod, "_export_c", _fake_export_c)

    ws = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace(getName=lambda: "demo.elf")),
        save=lambda *_a, **_kw: None,
    )
    reg = ToolRegistry(max_default_tools=None)
    register_reverse_tools(reg, ws, transfer)  # type: ignore[arg-type]
    export_fn = reg.get("program_export").handler  # type: ignore[union-attr]

    # 1. Successful export cancels monitor
    ok_out = export_fn("p1", format="c", timeout_seconds=120)
    assert "file_id" in ok_out
    assert cancelled_monitors == [120]

    # 2. Failing export ALSO cancels monitor
    def _boom_export(*_a: Any, **_kw: Any) -> Path:
        raise RuntimeError("exporter exploded")

    monkeypatch.setattr(reverse_mod, "_export_c", _boom_export)
    with pytest.raises(RuntimeError, match="exporter exploded"):
        export_fn("p1", format="c", timeout_seconds=240)
    assert cancelled_monitors == [120, 240]


def test_med09_projects_volume_script_exit137_and_atomic_restore(tmp_path: Path) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir()
    vol_dir = tmp_path / "volume_data"
    vol_dir.mkdir()
    (vol_dir / "keep.gpr").write_text("original-gpr", encoding="utf-8")
    rep_dir = vol_dir / "keep.rep"
    rep_dir.mkdir()
    (rep_dir / "db.dat").write_text("original-rep-data", encoding="utf-8")

    state_file = tmp_path / "docker_state.json"
    log_file = tmp_path / "docker_calls.log"

    def _write_state(*, running: bool, exit_code: int, stop_sets_code: int = 0) -> None:
        state_file.write_text(
            json.dumps(
                {
                    "running": running,
                    "exit_code": exit_code,
                    "stop_sets_code": stop_sets_code,
                    "vol_dir": str(vol_dir),
                }
            ),
            encoding="utf-8",
        )

    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, subprocess, sys\n"
        f"state_path = {str(state_file)!r}\n"
        f"log_path = {str(log_file)!r}\n"
        "state = json.loads(open(state_path, encoding='utf-8').read())\n"
        "args = sys.argv[1:]\n"
        "open(log_path, 'a', encoding='utf-8').write(json.dumps(args) + '\\n')\n"
        "cmd = args[0]\n"
        "if cmd == 'inspect':\n"
        "    fmt = args[2]\n"
        "    if 'Config.Image' in fmt:\n"
        "        print('ghidra-mcp:test')\n"
        "    elif 'Mounts' in fmt:\n"
        "        print('ghidra_projects_vol')\n"
        "    elif 'State.Running' in fmt:\n"
        "        print('true' if state['running'] else 'false')\n"
        "    elif 'State.ExitCode' in fmt:\n"
        "        print(str(state['exit_code']))\n"
        "    sys.exit(0)\n"
        "if cmd == 'stop':\n"
        "    state['running'] = False\n"
        "    state['exit_code'] = state['stop_sets_code']\n"
        "    open(state_path, 'w', encoding='utf-8').write(json.dumps(state))\n"
        "    sys.exit(0)\n"
        "if cmd == 'start':\n"
        "    state['running'] = True\n"
        "    open(state_path, 'w', encoding='utf-8').write(json.dumps(state))\n"
        "    sys.exit(0)\n"
        "if cmd == 'run':\n"
        "    mounts = {}\n"
        "    i = 1\n"
        "    while i < len(args):\n"
        "        if args[i] == '-v':\n"
        "            parts = args[i + 1].split(':')\n"
        "            src, dst = parts[0], parts[1]\n"
        "            if src == 'ghidra_projects_vol':\n"
        "                src = state['vol_dir']\n"
        "            mounts[dst] = src\n"
        "            i += 2\n"
        "        elif args[i] == '-c':\n"
        "            script = args[i + 1]\n"
        "            sh_args = args[i + 2:]\n"
        "            script = script.replace('/backup/', mounts['/backup'] + '/')\n"
        "            mapped = [mounts.get(a, a) for a in sh_args]\n"
        "            res = subprocess.run(['/bin/sh', '-c', script, *mapped])\n"
        "            sys.exit(res.returncode)\n"
        "        else:\n"
        "            i += 1\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}

    # 1. Backup aborts if container exited with 137 (SIGKILL), leaves no archive, restarts container.
    _write_state(running=True, exit_code=0, stop_sets_code=137)
    bad_bak = tmp_path / "sigkill_backup.tar.gz"
    r1 = subprocess.run(
        ["/bin/sh", str(script_path), "backup", "ghidra-c", str(bad_bak)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r1.returncode != 0
    assert "137" in r1.stderr
    assert not bad_bak.exists()
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is True

    # 2. Backup succeeds when stop exit code is 0.
    _write_state(running=True, exit_code=0, stop_sets_code=0)
    good_bak = tmp_path / "clean_backup.tar.gz"
    r2 = subprocess.run(
        ["/bin/sh", str(script_path), "backup", "ghidra-c", str(good_bak)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, r2.stderr
    assert good_bak.is_file()
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is True

    # 3. Restore with a corrupt archive fails non-zero, preserves existing volume data untouched,
    #    and does NOT restart the container!
    corrupt_arc = tmp_path / "corrupt.tar.gz"
    corrupt_arc.write_bytes(b"not-a-valid-gzip-tarball")
    _write_state(running=True, exit_code=0, stop_sets_code=0)
    r3 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(corrupt_arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r3.returncode != 0
    assert (vol_dir / "keep.gpr").read_text(encoding="utf-8") == "original-gpr"
    assert (vol_dir / "keep.rep" / "db.dat").read_text(encoding="utf-8") == "original-rep-data"
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is False

    # 4. Build a valid replacement archive (including a setuid mode bit to verify --no-same-permissions
    #    and chmod u-s,g-s strip dangerous bits) and restore while container was STOPPED (Running=false).
    src_stage = tmp_path / "new_payload"
    src_stage.mkdir()
    new_file = src_stage / "restored.gpr"
    new_file.write_text("restored-gpr-v2", encoding="utf-8")
    hidden_file = src_stage / ".hidden_meta.json"
    hidden_file.write_text('{"ok":true}', encoding="utf-8")
    new_arc = tmp_path / "new_backup.tar.gz"
    with tarfile.open(new_arc, "w:gz") as tf:
        ti = tf.gettarinfo(str(new_file), arcname="restored.gpr")
        ti.mode = 0o4755  # suid bit in archive!
        with new_file.open("rb") as fh:
            tf.addfile(ti, fh)
        tf.add(str(hidden_file), arcname=".hidden_meta.json")

    _write_state(running=False, exit_code=0, stop_sets_code=0)
    r4 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(new_arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r4.returncode == 0, r4.stderr
    assert not (vol_dir / "keep.gpr").exists()
    assert not (vol_dir / "keep.rep").exists()
    assert (vol_dir / "restored.gpr").read_text(encoding="utf-8") == "restored-gpr-v2"
    assert (vol_dir / ".hidden_meta.json").read_text(encoding="utf-8") == '{"ok":true}'
    assert ((vol_dir / "restored.gpr").stat().st_mode & stat.S_ISUID) == 0
    assert not list(vol_dir.glob(".restore_*"))
    # Container was stopped before restore -> MUST stay stopped!
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is False

    # 5. Restore when container WAS running -> restarts container after successful restore!
    _write_state(running=True, exit_code=0, stop_sets_code=0)
    r5 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(good_bak)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r5.returncode == 0, r5.stderr
    assert (vol_dir / "keep.gpr").read_text(encoding="utf-8") == "original-gpr"
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is True


# ---------------------------------------------------------------------------
# 5. Wave-2 Live Feedback Fixes: C-2b (run_sync async coroutine bridge) &
#    C-10c (memory_search text=/ascii= UTF-8 auto-encoding & conflict checks)
# ---------------------------------------------------------------------------


def test_c2b_run_sync_awaits_async_tool_handlers_on_owner_event_loop_without_blocking_caller_loop(
    transfer: Any, tmp_path: Path
) -> None:
    reg = ToolRegistry(max_default_tools=None)

    async def _fake_async_sidecar(action: str, payload: str = "ok") -> dict[str, Any]:
        await asyncio.sleep(0.01)
        return {
            "ok": True,
            "action": action,
            "payload": payload,
            "loop_thread": threading.current_thread().name,
        }

    def _sync_returning_awaitable(value: int) -> Any:
        async def _inner() -> dict[str, int]:
            await asyncio.sleep(0.005)
            return {"doubled": value * 2}

        return _inner()

    reg.register(
        ToolDefinition(
            "async_sidecar",
            _DESC,
            _fake_async_sidecar,
            scope="workspace",
            execution_lane="control",
        )
    )
    reg.register(
        ToolDefinition(
            "awaitable_wrapper",
            _DESC,
            _sync_returning_awaitable,
            scope="workspace",
            execution_lane="control",
        )
    )

    runner = InternalToolRunner(reg)

    # 1. Direct synchronous call from plain Python thread awaits cleanly (never returns raw coroutine).
    res1 = runner.run_sync("async_sidecar", {"action": "status", "payload": "direct"})
    assert not asyncio.iscoroutine(res1)
    assert res1["ok"] is True
    assert res1["action"] == "status"
    assert res1["payload"] == "direct"
    assert "ghidra-mcp-runner-sync-bridge" in res1["loop_thread"]

    # 2. Sync handler returning an awaitable is also awaited cleanly.
    res_aw = runner.run_sync("awaitable_wrapper", {"value": 21})
    assert res_aw == {"doubled": 42}

    # 3. Calling runner.run_sync from inside asyncio.to_thread while a caller asyncio loop is active
    #    (exact ghidra_exec -> ghidra.unidbg_emulate / ghidra.jadx_analyze path!) never blocks the caller loop!
    sock_dir = tmp_path / "unidbg_c2b_socks"
    sock_dir.mkdir()
    unidbg_plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=sock_dir))
    full_reg = build_default_registry(
        workspace=object(),  # type: ignore[arg-type]
        analysis_jobs=object(),
        submit_analysis=lambda _j: None,
        transfer=transfer,
        unidbg_plugin=unidbg_plugin,
    )
    handlers = {t.name: t.handler for t in full_reg.enabled_tools()}
    exec_out = asyncio.run(
        handlers["ghidra_exec"](
            code="result = ghidra.unidbg_emulate(action='help')"
        )
    )
    assert exec_out["ok"] is True
    assert isinstance(exec_out["result"], dict)
    assert exec_out["result"]["tool"] == "unidbg_emulate"
    assert "unpack" in exec_out["result"]["actions"]


def test_c10c_memory_search_accepts_text_and_ascii_and_rejects_missing_or_conflicting_patterns(
    tmp_path: Path, transfer: Any
) -> None:
    from ghidra_mcp.tools.navigation import ToolInputError

    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects_c10c"
    inputs = tmp_path / "inputs_c10c"
    inputs.mkdir()
    sample = inputs / "strings.elf"
    sample.write_bytes(b"\x7fELF" + b"S" * 128)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(sample, analyze=False)
        api = workspace.get(pid)
        mem = api.getCurrentProgram().getMemory()
        mem.setBytes(_FakeAddr(0x2004), "AES_KEY_256".encode("utf-8"))
        mem.setBytes(_FakeAddr(0x2020), "密钥UTF8".encode("utf-8"))
        workspace.invalidate_memory_mirror(pid)

        locks = ProgramLocks()
        jobs = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs_c10c.sqlite3"), workspace, locks)
        reg = ToolRegistry(max_default_tools=None)
        register_operation_tools(reg, workspace, jobs, lambda _j: None)
        memory_search = reg.get("memory_search").handler  # type: ignore[union-attr]

        # 1. text= searches UTF-8 bytes (ASCII and multi-byte UTF-8)
        hit_text = memory_search(pid, text="AES_KEY_256")
        assert [int(m, 16) for m in hit_text["matches"]] == [0x2004]

        hit_utf8 = memory_search(pid, text="密钥UTF8")
        assert [int(m, 16) for m in hit_utf8["matches"]] == [0x2020]

        # 2. ascii= alias works identically
        hit_ascii = memory_search(pid, ascii="AES_KEY")
        assert [int(m, 16) for m in hit_ascii["matches"]] == [0x2004]

        # 3. Traditional positional/keyword hex_pattern still works unchanged
        hit_hex = memory_search(pid, "41 45 53 5f ?? 45 59")
        assert [int(m, 16) for m in hit_hex["matches"]] == [0x2004]

        # 4. Also callable end-to-end inside ghidra_exec via ghidra.memory_search(pid, text=...)
        full_reg = build_default_registry(workspace, jobs, lambda _j: None, transfer, program_locks=locks)
        ghidra_exec = {t.name: t.handler for t in full_reg.enabled_tools()}["ghidra_exec"]
        exec_res = asyncio.run(
            ghidra_exec(
                code=f"result = ghidra.memory_search({pid!r}, text='AES_KEY_256')['matches']"
            )
        )
        assert exec_res["ok"] is True
        assert [int(m, 16) for m in exec_res["result"]] == [0x2004]

        # 5. Missing all of hex_pattern / text / ascii raises ToolInputError
        with pytest.raises(ToolInputError, match="hex_pattern|text|ascii"):
            memory_search(pid)

        # 6. Empty text/ascii or non-string raises ToolInputError
        with pytest.raises(ToolInputError, match="text"):
            memory_search(pid, text="")
        with pytest.raises(ToolInputError, match="ascii"):
            memory_search(pid, ascii="")
        with pytest.raises(ToolInputError, match="text"):
            memory_search(pid, text=123)  # type: ignore[arg-type]

        # 7. Conflicting combinations (hex_pattern + text, hex_pattern + ascii, text + ascii) raise ToolInputError
        with pytest.raises(ToolInputError, match="互斥"):
            memory_search(pid, hex_pattern="414553", text="AES")
        with pytest.raises(ToolInputError, match="互斥"):
            memory_search(pid, hex_pattern="414553", ascii="AES")
        with pytest.raises(ToolInputError, match="互斥"):
            memory_search(pid, text="AES", ascii="KEY")
    finally:
        workspace.close_all()
