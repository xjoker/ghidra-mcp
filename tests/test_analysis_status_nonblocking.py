"""Regression tests ensuring analysis_status and file_list never block on JVM, SQLite, or slow control jobs."""

from __future__ import annotations

import asyncio
from pathlib import Path
from threading import Event, Thread
from time import monotonic

import pytest

from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager, ProgramBusyError
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import ControlToolExecutor, InternalToolRunner


class _FakeWorkspace:
    def contains(self, program_id: str) -> bool:
        return program_id == "p1"


def test_analysis_status_and_ensure_idle_read_in_memory_snapshot_without_jvm_or_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    manager = AnalysisJobManager(journal, _FakeWorkspace())  # type: ignore[arg-type]
    job = manager.create("p1")
    job_id = str(job["analysis_job_id"])
    journal.transition(job_id, "running")

    stall_gate = Event()
    calls = {"message": 0, "progress": 0, "maximum": 0}

    class StallingMonitor:
        def getMessage(self) -> str:
            calls["message"] += 1
            if calls["message"] > 1:
                stall_gate.wait(5.0)
            return "Decompiler Switch Analysis"

        def getProgress(self) -> int:
            calls["progress"] += 1
            if calls["progress"] > 1:
                stall_gate.wait(5.0)
            return 42

        def getMaximum(self) -> int:
            calls["maximum"] += 1
            if calls["maximum"] > 1:
                stall_gate.wait(5.0)
            return 100

        def cancel(self) -> None:
            pass

    manager.publish_monitor(job_id, StallingMonitor())

    # After publish_monitor captured the initial snapshot, status/list_status/ensure_idle
    # must never open SQLite or invoke JVM monitor methods again.
    def _fail_sqlite() -> None:
        raise AssertionError("status/list_status/ensure_idle must not open SQLite")

    monkeypatch.setattr(journal, "_connect", _fail_sqlite)

    try:
        t0 = monotonic()
        st = manager.status(job_id)
        listed = manager.list_status(program_id="p1")
        with pytest.raises(ProgramBusyError, match="Decompiler Switch Analysis"):
            manager.ensure_idle("p1")
        elapsed = monotonic() - t0
    finally:
        stall_gate.set()

    assert elapsed < 0.2
    assert calls == {"message": 1, "progress": 1, "maximum": 1}
    assert st["progress"]["message"] == "Decompiler Switch Analysis"
    assert (st["progress"]["progress"], st["progress"]["maximum"]) == (42, 100)
    assert len(listed) == 1
    assert listed[0]["analysis_job_id"] == job_id
    assert listed[0]["progress"]["message"] == "Decompiler Switch Analysis"


def test_fast_control_tools_do_not_stall_behind_saturated_control_pool_or_touch_jvm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ghidra_mcp.server as server_mod

    jvm_loader_calls: list[str] = []
    monkeypatch.setattr(
        server_mod,
        "ensure_context_class_loader",
        lambda: jvm_loader_calls.append("called"),
    )

    entered_1 = Event()
    entered_2 = Event()
    release = Event()

    def slow_extract(slot: int) -> str:
        if slot == 1:
            entered_1.set()
        else:
            entered_2.set()
        release.wait(5.0)
        return f"extracted-{slot}"

    desc = "测试工具。\n\n输入输出与副作用：无。\n\n何时使用：测试。"
    registry = ToolRegistry(max_default_tools=None)
    registry.register(
        ToolDefinition("archive_extract", desc, slow_extract, execution_lane="control")
    )
    registry.register(
        ToolDefinition(
            "analysis_status", desc, lambda: {"status": "running"}, execution_lane="control"
        )
    )
    registry.register(
        ToolDefinition("file_list", desc, lambda: {"files": []}, execution_lane="control")
    )

    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    runner = InternalToolRunner(registry, control_executor=controls)

    async def exercise() -> tuple[dict[str, object], dict[str, object], float]:
        t1 = asyncio.create_task(runner.run_async("archive_extract", {"slot": 1}))
        t2 = asyncio.create_task(runner.run_async("archive_extract", {"slot": 2}))
        await asyncio.to_thread(entered_1.wait, 2.0)
        await asyncio.to_thread(entered_2.wait, 2.0)

        jvm_calls_before = len(jvm_loader_calls)
        started = monotonic()
        status_res, list_res = await asyncio.wait_for(
            asyncio.gather(
                runner.run_async("analysis_status", {}),
                runner.run_async("file_list", {}),
            ),
            timeout=0.5,
        )
        elapsed = monotonic() - started
        assert len(jvm_loader_calls) == jvm_calls_before

        release.set()
        assert await asyncio.gather(t1, t2) == ["extracted-1", "extracted-2"]
        return status_res, list_res, elapsed

    try:
        status_res, list_res, elapsed = asyncio.run(exercise())
    finally:
        release.set()
        controls.shutdown()

    assert status_res == {"status": "running"}
    assert list_res == {"files": []}
    assert elapsed < 0.2


def test_journal_serializes_write_and_cache_update_without_blocking_readers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    job = journal.create("p1")
    job_id = str(job["analysis_job_id"])
    journal.transition(job_id, "running")

    # Force a deterministic window between SQLite commit and _cache_put for the first writer
    # (running -> cancelling). Without _write_lock, a second writer (cancelling -> cancelled)
    # would commit and update _cache first, then get overwritten by the stale 'cancelling' payload.
    first_in_cache_put = Event()
    release_first_cache_put = Event()
    original_cache_put = journal._cache_put

    def _delayed_cache_put(payload: dict[str, str | None], *, prune: bool = False) -> None:
        if payload.get("status") == "cancelling":
            first_in_cache_put.set()
            release_first_cache_put.wait(2.0)
        original_cache_put(payload, prune=prune)

    monkeypatch.setattr(journal, "_cache_put", _delayed_cache_put)

    results: dict[str, dict[str, str | None]] = {}

    def _writer_cancelling() -> None:
        results["first"] = journal.try_transition(
            job_id, {"running"}, "cancelling", cancel_reason="client_requested"
        )

    def _writer_cancelled() -> None:
        assert first_in_cache_put.wait(2.0)
        results["second"] = journal.try_transition(
            job_id, {"running", "cancelling"}, "cancelled", cancel_reason="client_requested"
        )

    t1 = Thread(target=_writer_cancelling)
    t2 = Thread(target=_writer_cancelled)
    t1.start()
    t2.start()

    try:
        assert first_in_cache_put.wait(2.0)
        # Readers must remain lock-free wrt _write_lock while a writer is in flight.
        t0 = monotonic()
        assert journal.get(job_id)["status"] == "running"
        assert journal.active("p1") is not None
        assert len(journal.list_jobs(program_id="p1")) == 1
        assert monotonic() - t0 < 0.1
    finally:
        release_first_cache_put.set()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

    assert not t1.is_alive()
    assert not t2.is_alive()
    assert results["first"]["status"] == "cancelling"
    assert results["second"]["status"] == "cancelled"
    # In-memory cache and SQLite must both reflect the final terminal state.
    assert journal.get(job_id)["status"] == "cancelled"
    assert journal.active("p1") is None
    with journal._connect() as conn:
        row = conn.execute(
            "SELECT status FROM analysis_jobs WHERE analysis_job_id = ?", (job_id,)
        ).fetchone()
    assert row is not None and row["status"] == "cancelled"


def test_watchdog_does_not_reinsert_snapshots_after_terminal_cleanup(
    tmp_path: Path,
) -> None:
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    manager = AnalysisJobManager(
        journal,
        _FakeWorkspace(),  # type: ignore[arg-type]
        stall_poll_interval_seconds=0.05,
    )
    job = manager.create("p1")
    job_id = str(job["analysis_job_id"])
    journal.transition(job_id, "running")

    entered_poll = Event()
    release_poll = Event()
    calls = 0

    class BlockingAfterPublishMonitor:
        def getMessage(self) -> str:
            nonlocal calls
            calls += 1
            if calls >= 2:
                entered_poll.set()
                release_poll.wait(2.0)
            return "Stage X"

        def getProgress(self) -> int:
            return 5

        def getMaximum(self) -> int:
            return 10

        def cancel(self) -> None:
            pass

    manager.publish_monitor(job_id, BlockingAfterPublishMonitor())
    stop_event = Event()
    thread = manager._start_stall_watchdog(job_id, "p1", stop_event)
    assert thread is not None

    try:
        assert entered_poll.wait(2.0)
        # Job finishes and is forgotten while the watchdog is blocked inside getMessage().
        completed = journal.transition(job_id, "completed")
        manager._forget_if_terminal(job_id, completed)
        stop_event.set()
        release_poll.set()
        thread.join(timeout=2.0)
    finally:
        stop_event.set()
        release_poll.set()

    assert not thread.is_alive()
    assert job_id not in manager._monitors
    assert job_id not in manager._progress_snapshots
    assert job_id not in manager._last_progress_at
    assert job_id not in manager._active_stage_started


def test_status_stays_nonblocking_when_active_watchdog_stalls_on_monitor(
    tmp_path: Path,
) -> None:
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    manager = AnalysisJobManager(
        journal,
        _FakeWorkspace(),  # type: ignore[arg-type]
        stall_poll_interval_seconds=0.5,
    )
    job = manager.create("p1")
    job_id = str(job["analysis_job_id"])
    journal.transition(job_id, "running")

    stall_gate = Event()
    calls = 0

    class HangingMonitor:
        def getMessage(self) -> str:
            nonlocal calls
            calls += 1
            if calls >= 2:
                stall_gate.wait(5.0)
            return "Initial Stage"

        def getProgress(self) -> int:
            return 10

        def getMaximum(self) -> int:
            return 100

        def cancel(self) -> None:
            pass

    manager.publish_monitor(job_id, HangingMonitor())
    stop_event = Event()
    thread = manager._start_stall_watchdog(job_id, "p1", stop_event)
    assert thread is not None

    try:
        t0 = monotonic()
        st1 = manager.status(job_id)
        first_elapsed = monotonic() - t0

        # Once the watchdog is already stalled past the refresh budget, subsequent status()
        # calls return immediately without waiting.
        t1 = monotonic()
        st2 = manager.status(job_id)
        second_elapsed = monotonic() - t1
    finally:
        stop_event.set()
        manager._stop_sampler(job_id)
        stall_gate.set()
        thread.join(timeout=2.0)

    assert first_elapsed < 0.2
    assert second_elapsed < 0.05
    assert st1["progress"]["message"] == "Initial Stage"
    assert st2["progress"]["message"] == "Initial Stage"
