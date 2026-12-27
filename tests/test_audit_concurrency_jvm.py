"""Regression tests for concurrency, JVM locking, prewarm, UDS sidecars, facade, and unidbg audit fixes."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from ghidra_mcp import memory_cache
from ghidra_mcp._uds_pool import OwnerEventLoop
from ghidra_mcp.analysis_jobs import (
    AnalysisJobBusyError,
    AnalysisJobJournal,
    AnalysisJobManager,
    ProgramBusyError,
)
from ghidra_mcp.binary_diff import extract_snapshot
from ghidra_mcp.concurrency import LockDeadlockError, ProgramLocks
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.prewarm import PreWarmCoordinator
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
)
from ghidra_mcp.tools.jadx_plugin_tools import _dispatch_jni_bridge, _ResolvedJadxTarget
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.operations import _search_mirror_bounded, register_operation_tools
from ghidra_mcp.tools.programs import register_program_tools
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig, UnidbgWorkerError
from ghidra_mcp.wasm_plugin import WasmPlugin, WasmPluginConfig


def _wait_until(pred: Any, timeout: float = 3.0) -> None:
    end = time.monotonic() + timeout
    while not pred():
        assert time.monotonic() < end, "condition not reached"
        time.sleep(0.005)


# ---------------------------------------------------------------------------
# M6 & L3: ProgramLocks async writer cancel + delegated_turn upgrade guard
# ---------------------------------------------------------------------------


def test_m6_cancelled_async_writer_does_not_block_new_readers() -> None:
    async def main() -> None:
        locks = ProgramLocks()
        await locks.acquire_read_async("p")
        writer = asyncio.create_task(locks.acquire_async("p"))
        await asyncio.sleep(0)
        assert locks.is_write_held("p")
        writer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await writer
        assert not locks.is_write_held("p")
        await asyncio.wait_for(locks.acquire_read_async("p"), 0.5)
        locks.release_read("p")
        locks.release_read("p")
        assert locks._slots == {}

    asyncio.run(main())


def test_l3_delegated_turn_rejects_read_to_write_upgrade() -> None:
    locks = ProgramLocks()
    with locks.delegated_turn("p", is_read=True):
        with pytest.raises(LockDeadlockError):
            with locks.delegated_turn("p", is_read=False):
                pass


# ---------------------------------------------------------------------------
# M1: PreWarmCoordinator lock timeout cleanup & reschedule after cancel
# ---------------------------------------------------------------------------


def test_m1_prewarm_lock_timeout_releases_dedup_entry() -> None:
    locks = ProgramLocks(default_sync_timeout=0.05)
    pool = PreWarmCoordinator(1, locks)
    ran = threading.Event()
    try:
        with locks.hold("p"):
            assert pool.schedule("p", [("t", ran.set)])
            future = pool._active[("p", "t")][0]
            _wait_until(future.done)
        assert pool.schedule("p", [("t", ran.set)]), "stale entry deduplicated retry"
        assert ran.wait(1.5)
    finally:
        pool.shutdown()


def test_m1_prewarm_reschedule_after_cancel_is_not_deduplicated() -> None:
    locks = ProgramLocks()
    ran = threading.Event()
    pool = PreWarmCoordinator(2, locks)
    try:
        with locks.hold("p"):
            pool.schedule("p", [("t", lambda: None)])
            _wait_until(lambda: bool(locks._slots.get("p") and locks._slots["p"].read_waiters))
            pool.cancel("p")
            assert pool.schedule("p", [("t", ran.set)])
        assert ran.wait(1.5)
    finally:
        pool.shutdown()


# ---------------------------------------------------------------------------
# H1: AnalysisJobManager cancel race + Thread.interrupted() clearing
# ---------------------------------------------------------------------------


def test_h1_cancel_does_not_interrupt_after_job_releases_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    manager = AnalysisJobManager(journal, SimpleNamespace(contains=lambda pid: True), ProgramLocks())
    job_id = str(manager.create("program-1")["analysis_job_id"])
    journal.try_transition(job_id, {"queued"}, "running")
    calls: list[str] = []

    class _Worker:
        def interrupt(self) -> None:
            calls.append("interrupt")

    manager._worker_threads[job_id] = _Worker()
    real_transition = journal.try_transition

    def _racing(jid: str, frm: set[str], to: str, **kw: Any) -> dict[str, Any]:
        result = real_transition(jid, frm, to, **kw)
        if to == "cancelling":
            manager._stop_watchdogs(jid, threading.Event(), None)
        return result

    monkeypatch.setattr(journal, "try_transition", _racing)
    manager.cancel(job_id)
    assert calls == []


def test_h1_clear_jvm_thread_interrupt_invoked(monkeypatch: pytest.MonkeyPatch) -> None:
    flag = {"interrupted": True, "cleared": 0}

    class _FakeThread:
        @staticmethod
        def interrupted() -> bool:
            was = flag["interrupted"]
            flag["interrupted"] = False
            flag["cleared"] += 1
            return was

    fake_jpype = SimpleNamespace(isJVMStarted=lambda: True, JClass=lambda name: _FakeThread)
    monkeypatch.setitem(sys.modules, "jpype", fake_jpype)
    AnalysisJobManager._clear_jvm_thread_interrupt()
    assert flag["interrupted"] is False
    assert flag["cleared"] == 1


# ---------------------------------------------------------------------------
# C1 & H5: program_open busy race & read-lock protection
# ---------------------------------------------------------------------------


def test_c1_program_open_busy_race_does_not_close_active_program(tmp_path: Path) -> None:
    locks = ProgramLocks()
    closed: list[str] = []
    read_lock_seen: list[bool] = []
    blob = tmp_path / "a.elf"
    blob.write_bytes(b"\x7fELF" + b"\x00" * 64)

    class _FakeWorkspace:
        input_root = tmp_path
        _program_locks = locks

        def open_program(self, *a: Any, **k: Any) -> Any:
            return SimpleNamespace(program_id="pid-1", reused=False)

        def list_open(self, *a: Any, **k: Any) -> list[dict[str, Any]]:
            return [{"program_id": "pid-1"}]

        def contains(self, pid: str) -> bool:
            return pid == "pid-1"

        def analysis_state(self, pid: str) -> dict[str, Any]:
            read_lock_seen.append(locks.is_held(pid))
            return {"analysis_profile": None}

        def get(self, pid: str) -> Any:
            read_lock_seen.append(locks.is_held(pid))
            return SimpleNamespace(getCurrentProgram=lambda: None)

        def close(self, pid: str) -> None:
            closed.append(pid)

    class _FakeJobs:
        def __init__(self) -> None:
            self.active_calls = 0

        def active_job_for(self, pid: str) -> dict[str, Any] | None:
            self.active_calls += 1
            # First check sees None; second check (after AnalysisJobBusyError) sees winner job.
            if self.active_calls == 1:
                return None
            return {"analysis_job_id": "job-winner", "status": "running", "profile": "fast"}

        def create_and_submit(self, *a: Any, **k: Any) -> dict[str, Any]:
            raise AnalysisJobBusyError("already analyzing")

    reg = ToolRegistry(max_default_tools=None)
    transfer = SimpleNamespace(store=SimpleNamespace(root=tmp_path))
    register_program_tools(reg, _FakeWorkspace(), _FakeJobs(), transfer, lambda jid: None)  # type: ignore[arg-type]
    res = reg.get("program_open").handler(binary_path=str(blob), analyze=True, analysis_profile="fast")
    assert res["analysis_job_id"] == "job-winner"
    assert closed == []
    assert read_lock_seen and all(read_lock_seen)


# ---------------------------------------------------------------------------
# H4: analysis_start preflight runs on GhidraToolExecutor under read lock
# ---------------------------------------------------------------------------


def test_h4_analysis_start_preflight_uses_executor_and_read_lock() -> None:
    locks = ProgramLocks()
    executor = GhidraToolExecutor(max_workers=1, name="test-ghidra-exec")
    observed: list[tuple[bool, str]] = []

    class _FakeWorkspace:
        _program_locks = locks
        _tool_executor = executor

        def contains(self, pid: str) -> bool:
            return True

        def get(self, pid: str) -> Any:
            observed.append((locks.is_held(pid), threading.current_thread().name))
            return SimpleNamespace(getCurrentProgram=lambda: None)

        def analyzer_names(self, pid: str) -> list[str]:
            observed.append((locks.is_held(pid), threading.current_thread().name))
            return ["Stack"]

    class _FakeJobs:
        def has_active_for(self, pid: str) -> bool:
            return False

        def create_and_submit(self, pid: str, submit: Any, plan: Any) -> dict[str, Any]:
            return {"analysis_job_id": "job-1", "status": "queued"}

    reg = ToolRegistry(max_default_tools=None)
    try:
        register_operation_tools(reg, _FakeWorkspace(), _FakeJobs(), lambda jid: None)  # type: ignore[arg-type]
        out = reg.get("analysis_start").handler(program_id="p1", profile="fast")
        assert out["analysis_job_id"] == "job-1"
        assert observed
        assert all(held for held, _ in observed)
        assert all(name.startswith("test-ghidra-exec") for _, name in observed)
    finally:
        executor.close()


# ---------------------------------------------------------------------------
# H6: binary_diff busy guard before hold_read + analysis_cancel isolated lane
# ---------------------------------------------------------------------------


def test_h6_extract_snapshot_checks_busy_guard_before_blocking_on_read_lock() -> None:
    locks = ProgramLocks()

    def _guard(pid: str) -> None:
        raise ProgramBusyError(f"{pid} busy")

    ws = SimpleNamespace(_program_locks=locks, _program_guard=_guard)
    with locks.hold("p1"):
        t0 = time.monotonic()
        with pytest.raises(ProgramBusyError):
            extract_snapshot(ws, "p1", program_locks=locks)
        assert time.monotonic() - t0 < 0.5


def test_h6_analysis_cancel_not_starved_by_saturated_control_pool() -> None:
    async def main() -> None:
        ctrl = ControlToolExecutor(max_workers=2, fast_workers=1, cancel_workers=1)
        gate = threading.Event()
        entered = threading.Event()
        count = 0
        lock = threading.Lock()

        def _blocker() -> str:
            nonlocal count
            with lock:
                count += 1
                if count >= 2:
                    entered.set()
            gate.wait(timeout=5.0)
            return "done"

        try:
            t1 = asyncio.create_task(ctrl.run(_blocker))
            t2 = asyncio.create_task(ctrl.run(_blocker))
            await asyncio.to_thread(entered.wait, 2.0)
            res = await asyncio.wait_for(ctrl.run_cancel(lambda: "cancelled"), timeout=1.0)
            assert res == "cancelled"
        finally:
            gate.set()
            await asyncio.gather(t1, t2, return_exceptions=True)
            ctrl.shutdown()

    asyncio.run(main())


# ---------------------------------------------------------------------------
# H2, Y1, Y2: facade off-loop binary/yara/enrichment + yara caps & root check
# ---------------------------------------------------------------------------


def test_h2_y1_y2_facade_binary_and_yara_guards(tmp_path: Path) -> None:
    store_root = tmp_path / "store"
    store_root.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"YARA_SECRET_OUTSIDE")
    big_yara = store_root / "big.yar"
    big_yara.write_bytes(b"A" * (1024 * 1024 + 16))
    bad_utf8 = store_root / "bad.yar"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")

    class _Store:
        root = store_root

        def blob_path(self, fid: str) -> Path:
            return {"big": big_yara, "bad": bad_utf8}[fid]

    class _WS:
        input_root = None

        def source_of(self, pid: str) -> dict[str, Any]:
            return {"file_id": "arch", "member": "inner.so"}

        def get(self, pid: str) -> Any:
            return SimpleNamespace(
                getCurrentProgram=lambda: SimpleNamespace(
                    getExecutablePath=lambda: str(outside),
                    getExecutableFormat=lambda: "ELF",
                )
            )

    internal = ToolRegistry(max_default_tools=None)
    internal.register(
        ToolDefinition(
            "program_info",
            "info\n\n输入输出与副作用：只读。\n\n何时使用：test。\n",
            lambda program_id: {"program_id": program_id, "executable_format": "Executable and Linking Format (ELF)"},
        )
    )
    internal.register(
        ToolDefinition(
            "elf_info",
            "elf\n\n输入输出与副作用：只读。\n\n何时使用：test。\n",
            lambda program_id: {"program_id": program_id, "elf": True},
        )
    )
    runner = InternalToolRunner(internal)
    try:
        public = build_facade_registry(internal, runner, workspace=_WS(), file_store=_Store())
        inspect_fn = public.get("inspect").handler

        # H2: inspect(kind='binary') uses program_info rather than direct workspace.get on loop
        res_bin = asyncio.run(inspect_fn(program_id="p1", kind="binary"))
        assert res_bin["format"] == "elf"
        assert res_bin["elf"] is True

        # Y1: oversize yara_file_id -> ToolInputError
        with pytest.raises(ToolInputError, match="过大"):
            asyncio.run(inspect_fn(program_id="p1", kind="security_scan", args={"engine": "yara", "yara_file_id": "big"}))

        # Y1: invalid UTF-8 yara_file_id -> ToolInputError
        with pytest.raises(ToolInputError, match="UTF-8"):
            asyncio.run(inspect_fn(program_id="p1", kind="security_scan", args={"engine": "yara", "yara_file_id": "bad"}))

        # Y2: getExecutablePath outside store.root / input_root is rejected
        with pytest.raises(ToolInputError, match="未保留磁盘源文件"):
            asyncio.run(
                inspect_fn(
                    program_id="p1",
                    kind="security_scan",
                    args={"engine": "yara", "yara_rules": 'rule r { strings: $a = "YARA" condition: $a }'},
                )
            )
    finally:
        runner.circuit_breaker.shutdown()


# ---------------------------------------------------------------------------
# H3: JADX JNI bridge holds read lock and surfaces extraction errors
# ---------------------------------------------------------------------------


def test_h3_jadx_jni_bridge_holds_read_lock_and_surfaces_errors() -> None:
    locks = ProgramLocks()
    executor = GhidraToolExecutor(max_workers=1, name="test-jadx-exec")
    lock_held_during_scan: list[bool] = []

    class _BadIter:
        def __iter__(self) -> Any:
            lock_held_during_scan.append(locks.is_held("p1"))
            raise RuntimeError("closed database")

    class _FakeWS:
        _program_locks = locks
        _tool_executor = executor

        def contains(self, pid: str) -> bool:
            return pid == "p1"

        def get(self, pid: str) -> Any:
            prog = SimpleNamespace(
                getListing=lambda: SimpleNamespace(),
                getFunctionManager=lambda: SimpleNamespace(getFunctions=lambda _fwd: _BadIter()),
            )
            return SimpleNamespace(getCurrentProgram=lambda: prog)

    async def _req(method: str, path: str, params: Any = None, timeout: Any = None) -> dict[str, Any]:
        return {"ok": True, "native_methods": []}

    resolved = SimpleNamespace(file_id="f1", program_id="p1")
    try:
        out = asyncio.run(_dispatch_jni_bridge(_req, {}, resolved, _FakeWS(), 5.0))
        assert lock_held_during_scan == [True]
        assert any("closed database" in e for e in out.get("ghidra_index_errors", []))
    finally:
        executor.close()


# ---------------------------------------------------------------------------
# M3 & M7: _uds_pool WriteTimeout failover + OwnerEventLoop close & guard
# ---------------------------------------------------------------------------


def test_m3_write_timeout_is_mapped_and_fails_over(tmp_path: Path) -> None:
    for n in (1, 2):
        (tmp_path / f"worker-{n}.sock").write_bytes(b"")
    calls: list[str] = []

    def _factory(slot: Any) -> httpx.AsyncBaseTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            calls.append(slot.worker_id)
            if len(calls) == 1:
                raise httpx.WriteTimeout("stalled", request=request)
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(_handler)

    plugin = WasmPlugin(WasmPluginConfig(enabled=True, socket_dir=tmp_path), transport_factory=_factory)
    try:
        res = asyncio.run(plugin.run_job("call", {"wasm_base64": "AGFzbQEAAA==", "export": "f"}))
        assert res["ok"] is True
        assert len(calls) == 2 and calls[0] != calls[1]
    finally:
        plugin.close()


def test_m7_owner_event_loop_close_and_same_thread_guard() -> None:
    owner = OwnerEventLoop(thread_name="test-m7-owner", label="test-m7")
    try:
        assert owner.run_sync(asyncio.sleep(0, result=42)) == 42
        with pytest.raises(RuntimeError, match="own event-loop thread"):
            async def _bad() -> Any:
                return owner.run_sync(asyncio.sleep(0))

            owner.run_sync(_bad())
    finally:
        owner.close()
    assert owner.current_loop is None


# ---------------------------------------------------------------------------
# R2-M3 (operations.py): paged mirror search covers every address space
# ---------------------------------------------------------------------------


def test_r2_m3_operations_paged_search_covers_every_address_space(tmp_path: Path) -> None:
    starts = ["00100000", ".comment::00000000", ".note::00000000"]
    b_path = tmp_path / "x.mcp_mem.bin"
    m_path = tmp_path / "x.mcp_mem.meta.json"
    b_path.write_bytes(b"\xde\xad\x00\x00" * 3)
    m_path.write_text("{}")
    blocks = tuple(
        MappedBlockMeta(
            start_text=s,
            size=4,
            file_offset=4 * i,
            space_name=s.split("::")[0] if "::" in s else "ram",
        )
        for i, s in enumerate(starts)
    )
    mirror = MemoryMirror(b_path, m_path, blocks, 12)
    compiled = memory_cache.compile_hex_pattern("de ad")
    found: list[str] = []
    cur: str | None = None
    try:
        for _ in range(10):
            res = _search_mirror_bounded(
                mirror, compiled, start_address=cur, end_address=None, max_results=1, scan_limit=1 << 20, align=2
            )
            assert res is not None
            found.extend(res["matches"])  # type: ignore[arg-type]
            cur = res["next_address"]  # type: ignore[assignment]
            if cur is None:
                break
    finally:
        mirror.close()
    assert found == starts


# ---------------------------------------------------------------------------
# R2-M4 & R2-M5: Unidbg leader cancel + dynarmic fallback fault marking
# ---------------------------------------------------------------------------


def test_r2_m5_unidbg_leader_cancel_does_not_cancel_follower(tmp_path: Path) -> None:
    for n in (1, 2):
        (tmp_path / f"w{n}.sock").write_bytes(b"")
    entered = asyncio.Event()

    def _factory(_slot: Any) -> httpx.AsyncBaseTransport:
        async def _handler(request: httpx.Request) -> httpx.Response:
            entered.set()
            await asyncio.sleep(0.25)
            return httpx.Response(200, json={"ok": True, "status": "ok"})

        return httpx.MockTransport(_handler)

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=2.0),
            transport_factory=_factory,
        )
        spec = {"action": "unpack", "target": "/files/a.so", "arch": "arm64", "platform": "android"}
        leader = asyncio.create_task(plugin.execute_job(spec, sha256="c" * 64))
        await asyncio.sleep(0.05)
        follower = asyncio.create_task(plugin.execute_job(spec, sha256="c" * 64))
        await asyncio.sleep(0.05)
        leader.cancel()
        with pytest.raises(asyncio.CancelledError):
            await leader
        res = await follower
        assert res["ok"] is True

    asyncio.run(_run())


def test_r2_m4_unidbg_dynarmic_crash_marks_worker_for_probe(tmp_path: Path) -> None:
    for n in (1, 2):
        (tmp_path / f"w{n}.sock").write_bytes(b"")

    def _factory(_slot: Any) -> httpx.AsyncBaseTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            if b'"unicorn2"' in request.content:
                return httpx.Response(200, json={"ok": True, "status": "ok"})
            raise httpx.RemoteProtocolError("crash", request=request)

        return httpx.MockTransport(_handler)

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=1.0),
            transport_factory=_factory,
        )
        res = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256="d" * 64)
        assert res["ok"] is True
        assert sum(1 for s in plugin._workers.values() if s.needs_health_probe) == 1

    asyncio.run(_run())


def test_r2_m4_unidbg_failed_fallback_reports_crash_and_records_job(tmp_path: Path) -> None:
    sock = tmp_path / "w1.sock"
    sock.write_bytes(b"")

    def _factory(_slot: Any) -> httpx.AsyncBaseTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            sock.unlink(missing_ok=True)
            raise httpx.RemoteProtocolError("crash", request=request)

        return httpx.MockTransport(_handler)

    async def _run() -> None:
        plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=tmp_path, timeout_seconds=5.0, queue_wait_seconds=0.1),
            transport_factory=_factory,
        )
        with pytest.raises(UnidbgWorkerError):
            await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256="e" * 64)
        assert plugin.stats()["failed_jobs"] == 1

    asyncio.run(_run())
