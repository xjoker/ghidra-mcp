from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
from threading import Event
from time import monotonic

import pytest


class FakeMonitor:
    def __init__(self) -> None:
        self.cancelled = Event()
        self.cancel_calls = 0

    def cancel(self) -> None:
        self.cancel_calls += 1
        self.cancelled.set()

    def isCancelled(self) -> bool:
        return self.cancelled.is_set()


class BlockingPyGhidra:
    def __init__(self) -> None:
        self.monitor = FakeMonitor()
        self.monitor_created = Event()
        self.release_analysis = Event()

    def start(self, *, install_dir: Path) -> object:
        return object()

    def task_monitor(self, timeout: int | None = None) -> FakeMonitor:
        self.monitor_created.set()
        return self.monitor

    def analyze(self, program: object, *, monitor: FakeMonitor) -> str:
        self.release_analysis.wait()
        return "Swift demangler not found\n"


class FakeOptions:
    def __init__(self) -> None:
        self.values: dict[str, object] = {}

    def setString(self, name: str, value: str) -> None:
        self.values[name] = value

    def getString(self, name: str, default):
        return self.values.get(name, default)


class FakeProgram:
    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []
        self.undo_name: str | None = None
        self.options: dict[str, FakeOptions] = {}

    def getOptions(self, name: str) -> FakeOptions:
        return self.options.setdefault(name, FakeOptions())

    def startTransaction(self, description: str) -> int:
        self.events.append(("start", description))
        return 1

    def endTransaction(self, transaction_id: int, commit: bool) -> None:
        self.events.append(("end", commit))
        if commit:
            self.undo_name = str(self.events[-2][1])

    def canUndo(self) -> bool:
        return self.undo_name is not None

    def getUndoName(self) -> str:
        return self.undo_name or ""

    def undo(self) -> None:
        self.events.append(("undo", self.undo_name))
        self.undo_name = None


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self.program


class FakeRuntime:
    def __init__(self, outcome: str = "success") -> None:
        self.outcome = outcome
        self.monitor = FakeMonitor()
        self.published = Event()
        self.release = Event()
        self.log: str | None = None

    def analyze(self, program, *, plan=None, publish_monitor, cancel_requested) -> str | None:
        publish_monitor(self.monitor)
        self.published.set()
        if self.outcome == "blocking":
            self.release.wait()
        if cancel_requested():
            from ghidra_mcp.runtime import AnalysisCancelled

            raise AnalysisCancelled("cancelled")
        if self.outcome == "timeout":
            raise TimeoutError("sensitive timeout detail")
        if self.outcome == "error":
            raise RuntimeError("/secret/input/customer.bin")
        return self.log


class FakeWorkspace:
    def __init__(
        self,
        outcome: str = "success",
        *,
        fail_save: bool = False,
        block_save: bool = False,
    ) -> None:
        self.program = FakeProgram()
        self.api = FakeAPI(self.program)
        self.runtime = FakeRuntime(outcome)
        self.fail_save = fail_save
        self.block_save = block_save
        self.save_started = Event()
        self.release_save = Event()
        self.save_calls = 0
        self.save_kwargs: list[dict[str, bool]] = []
        self.program_ids = {"program-1"}

    def contains(self, program_id: str) -> bool:
        return program_id in self.program_ids

    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "program-1"
        return self.api

    def save(
        self,
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
    ) -> None:
        assert program_id == "program-1"
        self.save_calls += 1
        self.save_kwargs.append(
            {
                "preserve_search_index": preserve_search_index,
                "preserve_memory_mirror": preserve_memory_mirror,
            }
        )
        self.save_started.set()
        if self.block_save:
            self.release_save.wait()
        if self.fail_save:
            raise RuntimeError("/secret/storage/project.gpr")


def _manager(tmp_path: Path, workspace: FakeWorkspace | None = None):
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager

    journal = AnalysisJobJournal(tmp_path / "analysis-jobs.sqlite3")
    return AnalysisJobManager(journal, workspace or FakeWorkspace()), journal


@pytest.mark.parametrize("status", ["queued", "running", "cancelling"])
def test_journal_requires_explicit_path_and_recovers_nonterminal_jobs(
    tmp_path: Path, status: str
) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal

    with pytest.raises(TypeError, match="Path"):
        AnalysisJobJournal(str(tmp_path / "wrong.sqlite3"))  # type: ignore[arg-type]

    path = tmp_path / f"{status}.sqlite3"
    journal = AnalysisJobJournal(path)
    job = journal.create("program-1")
    if status in {"running", "cancelling"}:
        journal.transition(job["analysis_job_id"], "running")
    if status == "cancelling":
        journal.transition(job["analysis_job_id"], "cancelling", cancel_reason="client_requested")

    recovered = AnalysisJobJournal(path).get(job["analysis_job_id"])

    assert recovered["status"] == "interrupted"
    assert recovered["finished_at"] is not None
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] >= 5000


def test_journal_enforces_single_active_job_and_terminal_irreversibility(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import (
        AnalysisJobBusyError,
        AnalysisJobJournal,
        InvalidJobTransition,
    )

    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    first = journal.create("program-1")
    with pytest.raises(AnalysisJobBusyError):
        journal.create("program-1")
    # 不同程序的任务可以同时活跃。
    other = journal.create("program-2")
    assert {job["program_id"] for job in (first, other)} == {"program-1", "program-2"}
    assert journal.active("program-2") == other
    journal.transition(other["analysis_job_id"], "cancelled")

    running = journal.transition(first["analysis_job_id"], "running")
    assert running["started_at"] is not None
    completed = journal.transition(first["analysis_job_id"], "completed")
    assert completed["finished_at"] is not None
    with pytest.raises(InvalidJobTransition):
        journal.transition(first["analysis_job_id"], "running")
    assert journal.create("program-1")["status"] == "queued"


def test_cancel_queued_job_is_immediately_terminal(tmp_path: Path) -> None:
    manager, _ = _manager(tmp_path)
    created = manager.create("program-1")

    cancelled = manager.cancel(created["analysis_job_id"])

    assert set(cancelled) == {
        "analysis_job_id",
        "program_id",
        "status",
        "created_at",
        "started_at",
        "finished_at",
        "cancel_reason",
        "error",
        "log_tail",
        "profile",
    }
    assert cancelled["log_tail"] is None
    assert cancelled["status"] == "cancelled"
    assert cancelled["cancel_reason"] == "client_requested"
    assert cancelled["finished_at"] is not None


def test_journal_retains_only_the_latest_one_hundred_terminal_jobs(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobNotFoundError

    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    job_ids = []
    for index in range(101):
        job = journal.create(f"program-{index}")
        job_ids.append(job["analysis_job_id"])
        journal.transition(job["analysis_job_id"], "cancelled")

    with pytest.raises(AnalysisJobNotFoundError):
        journal.get(job_ids[0])
    assert journal.get(job_ids[-1])["status"] == "cancelled"


def test_cancel_running_job_only_calls_published_monitor_cancel(tmp_path: Path) -> None:
    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(manager.run, created["analysis_job_id"])
        assert workspace.runtime.published.wait(1)

        cancelled = manager.cancel(created["analysis_job_id"])
        workspace.runtime.release.set()
        future.result(timeout=1)

    assert cancelled["status"] == "cancelling"
    assert workspace.runtime.monitor.cancel_calls == 1
    assert manager.get(created["analysis_job_id"])["status"] == "cancelled"
    assert workspace.save_calls == 1
    assert workspace.program.events[-1] == ("end", True)


def test_cancel_before_monitor_publication_is_delivered_when_published(tmp_path: Path) -> None:
    workspace = FakeWorkspace()
    manager, journal = _manager(tmp_path, workspace)
    created = manager.create("program-1")
    job_id = created["analysis_job_id"]
    journal.transition(job_id, "running")

    cancelling = manager.cancel(job_id)
    manager.publish_monitor(job_id, workspace.runtime.monitor)

    assert cancelling["status"] == "cancelling"
    assert workspace.runtime.monitor.cancel_calls == 1


def test_get_and_cancel_remain_fast_while_worker_is_blocked(tmp_path: Path) -> None:
    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(manager.run, created["analysis_job_id"])
        assert workspace.runtime.published.wait(1)

        started = monotonic()
        assert manager.get(created["analysis_job_id"])["status"] == "running"
        manager.cancel(created["analysis_job_id"])
        elapsed = monotonic() - started

        workspace.runtime.release.set()
        future.result(timeout=1)

    assert elapsed < 0.2


def test_cancel_racing_with_final_save_never_leaves_job_nonterminal(tmp_path: Path) -> None:
    workspace = FakeWorkspace(block_save=True)
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")
    with ThreadPoolExecutor(max_workers=2) as executor:
        worker = executor.submit(manager.run, created["analysis_job_id"])
        assert workspace.save_started.wait(1)
        cancel_started = Event()

        def cancel():
            cancel_started.set()
            return manager.cancel(created["analysis_job_id"])

        cancellation = executor.submit(cancel)
        assert cancel_started.wait(1)
        try:
            cancellation_result = cancellation.result(timeout=0.2)
            assert cancellation_result["status"] == "running"
            status_started = monotonic()
            assert manager.get(created["analysis_job_id"])["status"] == "running"
            assert monotonic() - status_started < 0.2
        finally:
            workspace.release_save.set()
            worker.result(timeout=1)

    assert manager.get(created["analysis_job_id"])["status"] == "completed"


def test_create_and_submit_compensates_scheduling_failure(tmp_path: Path) -> None:
    manager, journal = _manager(tmp_path)

    def fail_submit(_job_id: str) -> None:
        raise RuntimeError("executor unavailable")

    with pytest.raises(RuntimeError, match="executor unavailable"):
        manager.create_and_submit("program-1", fail_submit)

    assert journal.active() is None
    with sqlite3.connect(journal.path) as connection:
        row = connection.execute(
            "SELECT status, error FROM analysis_jobs ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    assert row == ("failed", "scheduling_failed")


def test_create_and_submit_does_not_schedule_after_busy_or_journal_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobBusyError

    manager, journal = _manager(tmp_path)
    submitted: list[str] = []
    first = manager.create_and_submit("program-1", submitted.append)

    with pytest.raises(AnalysisJobBusyError):
        manager.create_and_submit("program-1", submitted.append)
    assert submitted == [first["analysis_job_id"]]

    manager.cancel(str(first["analysis_job_id"]))

    def fail_create(_program_id: str, _profile: str | None = None):
        raise sqlite3.OperationalError("journal unavailable")

    monkeypatch.setattr(journal, "create", fail_create)
    with pytest.raises(sqlite3.OperationalError, match="journal unavailable"):
        manager.create_and_submit("program-1", submitted.append)
    assert submitted == [first["analysis_job_id"]]
    assert journal.active() is None


def test_create_and_submit_rejects_missing_or_closing_program_without_job(
    tmp_path: Path,
) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobBusyError
    from ghidra_mcp.runtime import WorkspaceError

    workspace = FakeWorkspace()
    manager, journal = _manager(tmp_path, workspace)
    submitted: list[str] = []

    with pytest.raises(WorkspaceError, match="不存在"):
        manager.create_and_submit("missing", submitted.append)
    assert journal.active() is None

    reserved = Event()
    release = Event()

    def reserve_close() -> None:
        with manager.reserve_close("program-1"):
            reserved.set()
            release.wait()
            workspace.program_ids.remove("program-1")

    with ThreadPoolExecutor(max_workers=1) as executor:
        close = executor.submit(reserve_close)
        assert reserved.wait(1)
        try:
            with pytest.raises(AnalysisJobBusyError, match="关闭"):
                manager.create_and_submit("program-1", submitted.append)
        finally:
            release.set()
            close.result(timeout=1)

    assert submitted == []
    assert journal.active() is None


def test_active_job_wins_race_against_close_reservation(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import ProgramBusyError

    manager, journal = _manager(tmp_path)
    submitted: list[str] = []
    created = manager.create_and_submit("program-1", submitted.append)

    with pytest.raises(ProgramBusyError, match="program_busy"):
        with manager.reserve_close("program-1"):
            pytest.fail("活跃任务存在时不得取得关闭保留")

    assert submitted == [created["analysis_job_id"]]
    assert journal.active() == created


def test_runtime_distinguishes_normal_self_cancel_timeout_and_explicit_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ghidra_mcp.runtime as runtime_module

    install_dir = tmp_path / "ghidra"
    (install_dir / "Ghidra").mkdir(parents=True)
    (install_dir / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )
    fake = BlockingPyGhidra()
    runtime = runtime_module.GhidraRuntime(
        install_dir, pyghidra_module=fake, analysis_timeout_seconds=10
    )

    fake.release_analysis.set()
    fake.monitor.cancel()
    assert runtime.analyze(object()) == "Swift demangler not found\n"

    clock = iter([0, 10])
    monkeypatch.setattr(runtime_module, "monotonic", lambda: next(clock))
    with pytest.raises(TimeoutError, match="10"):
        runtime.analyze(object())

    monkeypatch.undo()
    with pytest.raises(runtime_module.AnalysisCancelled):
        runtime.analyze(object(), cancel_requested=lambda: True)


@pytest.mark.parametrize(
    ("outcome", "fail_save", "status", "error", "save_calls", "last_event"),
    [
        ("success", False, "completed", None, 1, ("end", True)),
        ("timeout", False, "failed", "analysis_timeout", 1, ("end", True)),
        ("error", False, "failed", "analysis_failed", 0, ("end", False)),
        ("success", True, "failed", "persistence_failed", 1, ("undo", "Run analysis")),
    ],
)
def test_worker_commits_once_or_rolls_back_without_extra_save(
    tmp_path: Path,
    outcome: str,
    fail_save: bool,
    status: str,
    error: str | None,
    save_calls: int,
    last_event: tuple[str, object],
) -> None:
    workspace = FakeWorkspace(outcome, fail_save=fail_save)
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")

    manager.run(created["analysis_job_id"])
    result = manager.get(created["analysis_job_id"])

    assert result["status"] == status
    assert result["error"] == error
    assert workspace.save_calls == save_calls
    assert workspace.program.events[-1] == last_event
    assert "/secret/" not in str(result)


def test_request_shutdown_marks_active_job_interrupted_and_cancels_monitor(tmp_path: Path) -> None:
    workspace = FakeWorkspace()
    manager, journal = _manager(tmp_path, workspace)
    created = manager.create("program-1")
    journal.transition(created["analysis_job_id"], "running")
    manager.publish_monitor(created["analysis_job_id"], workspace.runtime.monitor)

    manager.request_shutdown()

    assert manager.get(created["analysis_job_id"])["status"] == "interrupted"
    assert workspace.runtime.monitor.cancel_calls == 1


def test_mcp_control_lane_stays_responsive_during_blocking_analysis(
    tmp_path: Path, transfer
) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app

    description = """读取分析状态。

输入输出与副作用：返回持久化任务状态；只读。

何时使用：轮询异步分析任务时调用。
"""
    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    executor = GhidraToolExecutor()
    created = manager.create("program-1")
    future = executor.submit(manager.run, created["analysis_job_id"])
    assert workspace.runtime.published.wait(1)

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            "analysis_status",
            description,
            manager.get,
            execution_lane="control",
        )
    )
    registry.register(
        ToolDefinition(
            "analysis_cancel",
            description,
            manager.cancel,
            execution_lane="control",
        )
    )
    registry.register(ToolDefinition("program_info", description, lambda program_id: program_id))
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        program_locks=manager.program_locks,
        program_guard=manager.ensure_idle,
    )

    async def poll_and_cancel() -> None:
        status_tool = app._tool_manager._tools["analysis_status"]
        cancel_tool = app._tool_manager._tools["analysis_cancel"]
        ghidra_tool = app._tool_manager._tools["program_info"]
        latencies = []
        for _ in range(100):
            started = monotonic()
            payload = await status_tool.run({"job_id": created["analysis_job_id"]})
            latencies.append(monotonic() - started)
            assert payload["status"] == "running"
        started = monotonic()
        assert (await cancel_tool.run({"job_id": created["analysis_job_id"]}))["status"] == (
            "cancelling"
        )
        assert monotonic() - started < 0.2
        with pytest.raises(ToolError, match="program_busy.*analysis_job_id"):
            await ghidra_tool.run({"program_id": "program-1"})
        # 只有被分析的程序受影响；其他程序的工具照常运行。
        assert await ghidra_tool.run({"program_id": "program-2"}) == "program-2"
        assert sorted(latencies)[94] < 0.2

    try:
        asyncio.run(poll_and_cancel())
        workspace.runtime.release.set()
        future.result(timeout=1)
    finally:
        workspace.runtime.release.set()
        executor.shutdown()

    assert manager.get(created["analysis_job_id"])["status"] == "cancelled"


def test_new_mcp_client_session_can_query_existing_job(tmp_path: Path, transfer) -> None:
    import anyio
    from mcp.shared.memory import create_connected_server_and_client_session

    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app

    description = """读取分析状态。

输入输出与副作用：返回持久化任务状态；只读。

何时使用：轮询异步分析任务时调用。
"""
    manager, _ = _manager(tmp_path)
    created = manager.create("program-1")
    registry = ToolRegistry()

    def analysis_status(analysis_job_id: str):
        return manager.get(analysis_job_id)

    registry.register(
        ToolDefinition("analysis_status", description, analysis_status, execution_lane="control")
    )
    executor = GhidraToolExecutor()
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
    )

    async def query_from_new_session():
        async with create_connected_server_and_client_session(app) as session:
            result = await session.call_tool(
                "analysis_status", {"analysis_job_id": created["analysis_job_id"]}
            )
            assert not result.isError
            assert result.content and result.content[0].type == "text"
            return json.loads(result.content[0].text)

    try:
        first = anyio.run(query_from_new_session)
        second = anyio.run(query_from_new_session)
    finally:
        executor.shutdown()

    assert first == second
    assert second["analysis_job_id"] == created["analysis_job_id"]


def test_completed_job_keeps_a_bounded_sanitized_tail_of_the_analysis_log(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import MAX_LOG_TAIL_CHARS

    workspace = FakeWorkspace()
    workspace.runtime.log = (
        "HEAD-DROPPED\n" + "x" * MAX_LOG_TAIL_CHARS + "\x1b[31mswift demangler not found\x00\n"
    )
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")

    manager.run(created["analysis_job_id"])
    tail = manager.get(created["analysis_job_id"])["log_tail"]

    assert tail is not None
    assert len(tail) <= MAX_LOG_TAIL_CHARS
    assert "HEAD-DROPPED" not in tail
    assert tail.endswith("swift demangler not found\n")
    assert "\x1b" not in tail and "\x00" not in tail


@pytest.mark.parametrize(
    ("outcome", "expected_type"),
    [("timeout", "TimeoutError"), ("error", "RuntimeError")],
)
def test_failed_job_records_exception_summary_and_logs_traceback(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, outcome: str, expected_type: str
) -> None:
    workspace = FakeWorkspace(outcome)
    workspace.runtime.log = "never returned"
    manager, _ = _manager(tmp_path, workspace)
    created = manager.create("program-1")

    with caplog.at_level("WARNING", logger="ghidra_mcp.analysis_jobs"):
        manager.run(created["analysis_job_id"])

    tail = manager.get(created["analysis_job_id"])["log_tail"]
    assert tail is not None
    assert "never returned" not in tail
    assert "/secret/" not in tail
    assert tail.startswith(expected_type)
    assert created["analysis_job_id"] in caplog.text


def test_journal_upgrades_a_database_created_before_log_tail_existed(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal

    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE analysis_jobs (
                analysis_job_id TEXT PRIMARY KEY,
                program_id TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                cancel_reason TEXT,
                error TEXT
            )
            """
        )
        connection.execute(
            "INSERT INTO analysis_jobs VALUES ('old', 'p', 'completed', 't', NULL, 't', NULL, NULL)"
        )

    journal = AnalysisJobJournal(path)

    assert journal.get("old")["log_tail"] is None
    job = journal.create("program-1")
    journal.transition(job["analysis_job_id"], "running")
    done = journal.transition(job["analysis_job_id"], "completed", log_tail="ok")
    assert done["log_tail"] == "ok"


def _install_fake_task_times(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    import sys
    import types

    class FakeAutoAnalysisManager:
        @staticmethod
        def getAnalysisManager(_program):
            return types.SimpleNamespace(getTaskTimesString=lambda: text)

    for name in (
        "ghidra",
        "ghidra.app",
        "ghidra.app.plugin",
        "ghidra.app.plugin.core",
    ):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    analysis_mod = types.ModuleType("ghidra.app.plugin.core.analysis")
    analysis_mod.AutoAnalysisManager = FakeAutoAnalysisManager
    monkeypatch.setitem(sys.modules, "ghidra.app.plugin.core.analysis", analysis_mod)


def test_partial_commit_on_cancel_and_timeout_records_partial_profile_and_task_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers

    _install_fake_task_times(monkeypatch, "Decompiler Switch Analysis: 12.3s")
    plan = analyzers.AnalysisPlan(label="fast", profile="fast")

    # Cancel case
    cancel_ws = FakeWorkspace("blocking")
    (tmp_path / "cancel").mkdir()
    cancel_mgr, _ = _manager(tmp_path / "cancel", cancel_ws)
    cancel_job = cancel_mgr.create("program-1", plan=plan)
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(cancel_mgr.run, cancel_job["analysis_job_id"])
        assert cancel_ws.runtime.published.wait(1)
        cancel_mgr.cancel(cancel_job["analysis_job_id"])
        cancel_ws.runtime.release.set()
        future.result(timeout=1)

    cancelled = cancel_mgr.get(cancel_job["analysis_job_id"])
    assert cancelled["status"] == "cancelled"
    assert "Decompiler Switch Analysis: 12.3s" in (cancelled["log_tail"] or "")
    assert cancel_ws.save_calls == 1
    assert cancel_ws.save_kwargs == [
        {"preserve_search_index": False, "preserve_memory_mirror": True}
    ]
    assert analyzers.read_state(cancel_ws.program)["analysis_profile"] == "fast+partial"
    assert not analyzers.covers(analyzers.read_state(cancel_ws.program)["analysis_profile"], "fast")

    # Timeout case
    timeout_ws = FakeWorkspace("timeout")
    (tmp_path / "timeout").mkdir()
    timeout_mgr, _ = _manager(tmp_path / "timeout", timeout_ws)
    timeout_job = timeout_mgr.create("program-1", plan=plan)
    timeout_mgr.run(timeout_job["analysis_job_id"])

    timed_out = timeout_mgr.get(timeout_job["analysis_job_id"])
    assert timed_out["status"] == "failed"
    assert timed_out["error"] == "analysis_timeout"
    assert (timed_out["log_tail"] or "").startswith("TimeoutError:")
    assert "Decompiler Switch Analysis: 12.3s" in (timed_out["log_tail"] or "")
    assert timeout_ws.save_calls == 1
    assert timeout_ws.save_kwargs == [
        {"preserve_search_index": False, "preserve_memory_mirror": True}
    ]
    assert analyzers.read_state(timeout_ws.program)["analysis_profile"] == "fast+partial"


def test_persist_preserves_memory_mirror_and_search_index_for_basic_constant_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers

    _install_fake_task_times(monkeypatch, "Basic Constant Reference Analyzer: 4.5s")

    workspace = FakeWorkspace()
    workspace.runtime.log = "analysis done"
    manager, _ = _manager(tmp_path, workspace)
    plan = analyzers.AnalysisPlan(
        label=f"analyzer:{analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER}",
        profile=None,
        only=analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
    )
    job = manager.create("program-1", plan=plan)
    manager.run(job["analysis_job_id"])

    done = manager.get(job["analysis_job_id"])
    assert done["status"] == "completed"
    assert "analysis done" in (done["log_tail"] or "")
    assert "Basic Constant Reference Analyzer: 4.5s" in (done["log_tail"] or "")
    assert workspace.save_kwargs == [
        {"preserve_search_index": True, "preserve_memory_mirror": True}
    ]


def test_full_profile_sets_decompiler_switch_timeout_to_5s() -> None:
    from ghidra_mcp import analyzers

    opt_key = f"{analyzers.DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)"
    assert analyzers.PROFILE_SUB_OPTIONS["full"][opt_key] == 5

    plan = analyzers.plan_for_profile("full", None, [analyzers.DECOMPILER_SWITCH_ANALYZER])
    assert (opt_key, 5) in plan.sub_options


def test_stall_watchdog_force_cancels_stalled_analysis_and_preserves_partial_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager, STALL_CANCEL_REASON
    from ghidra_mcp.runtime import AnalysisCancelled

    _install_fake_task_times(monkeypatch, "Decompiler Switch Analysis: 120.0s")

    class StalledMonitor:
        def __init__(self) -> None:
            self.cancelled = Event()

        def getMessage(self) -> str:
            return "Decompiling position"

        def getProgress(self) -> int:
            return 32319

        def getMaximum(self) -> int:
            return 987905

        def cancel(self) -> None:
            self.cancelled.set()

    class StallingRuntime:
        def __init__(self) -> None:
            self.monitor = StalledMonitor()

        def analyze(
            self,
            program: object,
            *,
            plan: object = None,
            publish_monitor=None,
            cancel_requested=None,
        ) -> str:
            if publish_monitor is not None:
                publish_monitor(self.monitor)
            assert self.monitor.cancelled.wait(2.0), "stall watchdog did not cancel monitor"
            raise AnalysisCancelled("stalled")

    workspace = FakeWorkspace()
    workspace.runtime = StallingRuntime()  # type: ignore[assignment]
    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    manager = AnalysisJobManager(
        journal,
        workspace,
        stall_timeout_seconds=0.15,
        stall_poll_interval_seconds=0.05,
    )
    plan = analyzers.AnalysisPlan(label="full", profile="full")
    job = manager.create("program-1", plan=plan)
    manager.run(job["analysis_job_id"])

    finished = manager.get(job["analysis_job_id"])
    assert finished["status"] == "cancelled"
    assert finished["cancel_reason"] == STALL_CANCEL_REASON
    status_view = manager.status(job["analysis_job_id"])
    assert status_view["kill_source"] == "stall_watchdog"
    assert status_view["last_stage"] == "Decompiling position"
    assert workspace.save_calls == 1
    assert "Decompiler Switch Analysis: 120.0s" in (finished["log_tail"] or "")


def test_concurrentq_patch_avoids_quadratic_remove_all() -> None:
    patch_path = Path("docker/ghidra-patch/generic/concurrent/ConcurrentQ.java")
    src = patch_path.read_text(encoding="utf-8")
    assert "queue.removeAll(nonStartedItems)" not in src
    assert "queue.clear();" in src
    assert "it.remove();" in src


def test_cancel_only_analyzer_rolls_back_without_saving(tmp_path: Path) -> None:
    from ghidra_mcp import analyzers

    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    plan = analyzers.AnalysisPlan(
        label=f"analyzer:{analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER}",
        profile=None,
        only=analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
    )
    job = manager.create("program-1", plan=plan)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(manager.run, job["analysis_job_id"])
        assert workspace.runtime.published.wait(1)
        manager.cancel(job["analysis_job_id"])
        workspace.runtime.release.set()
        future.result(timeout=1)

    finished = manager.get(job["analysis_job_id"])
    assert finished["status"] == "cancelled"
    assert workspace.save_calls == 0
    assert workspace.program.events[-1] == ("end", False)


def test_force_cancel_full_profile_rolls_back_without_saving(tmp_path: Path) -> None:
    from ghidra_mcp import analyzers

    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    plan = analyzers.AnalysisPlan(label="full", profile="full")
    job = manager.create("program-1", plan=plan)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(manager.run, job["analysis_job_id"])
        assert workspace.runtime.published.wait(1)
        manager.cancel(job["analysis_job_id"], force=True)
        workspace.runtime.release.set()
        future.result(timeout=1)

    finished = manager.get(job["analysis_job_id"])
    assert finished["status"] == "cancelled"
    assert workspace.save_calls == 0
    assert workspace.program.events[-1] == ("end", False)


def test_cancel_always_interrupts_worker_thread_even_without_force(tmp_path: Path) -> None:
    class FakeWorkerThread:
        def __init__(self) -> None:
            self.interrupt_calls = 0

        def interrupt(self) -> None:
            self.interrupt_calls += 1

    workspace = FakeWorkspace("blocking")
    manager, _ = _manager(tmp_path, workspace)
    job = manager.create("program-1")
    worker = FakeWorkerThread()

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(manager.run, job["analysis_job_id"])
        assert workspace.runtime.published.wait(1)
        with manager._lock:
            manager._worker_threads[str(job["analysis_job_id"])] = worker
        cancelled = manager.cancel(job["analysis_job_id"], force=False)
        workspace.runtime.release.set()
        future.result(timeout=1)

    assert cancelled["status"] == "cancelling"
    assert workspace.runtime.monitor.cancel_calls == 1
    assert worker.interrupt_calls == 1
    assert manager.get(job["analysis_job_id"])["status"] == "cancelled"


def test_arm64_basic_const_ref_only_job_routes_to_parallel_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers, memory_cache

    mirror_bin = tmp_path / "prog.mcp_mem.bin"
    mirror_meta = memory_cache._meta_path_for(mirror_bin)
    xref_bin = tmp_path / "prog.mcp_xrefs.bin"
    mirror_bin.write_bytes(b"\x00" * 16)
    mirror_meta.write_text("{}", encoding="utf-8")

    engine_calls: list[tuple[object, ...]] = []

    class FakeArm64Engine:
        @staticmethod
        def buildXrefCache(program, mirror_path, meta_path, output_path, threads, monitor):
            engine_calls.append((program, mirror_path, meta_path, output_path, threads, monitor))
            return [42, 128]

    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: FakeArm64Engine)

    class Arm64Program(FakeProgram):
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

    class Arm64Workspace(FakeWorkspace):
        def __init__(self) -> None:
            super().__init__()
            self.program = Arm64Program()
            self.api = FakeAPI(self.program)

        def memory_mirror_path(self, _program_id: str) -> Path:
            return mirror_bin

        def xref_cache_path(self, _program_id: str) -> Path:
            return xref_bin

    workspace = Arm64Workspace()

    def _fail_analyze(*_args, **_kwargs):
        raise AssertionError("ARM64 Basic Constant Reference Analyzer should bypass slow Ghidra analyze()")

    workspace.runtime.analyze = _fail_analyze  # type: ignore[assignment]
    manager, _ = _manager(tmp_path, workspace)
    plan = analyzers.AnalysisPlan(
        label=f"analyzer:{analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER}",
        profile=None,
        only=analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
    )
    job = manager.create("program-1", plan=plan)
    manager.run(job["analysis_job_id"])

    done = manager.get(job["analysis_job_id"])
    assert done["status"] == "completed"
    assert len(engine_calls) == 1
    assert engine_calls[0][3] == str(xref_bin)
    assert "Arm64ParallelConstRefEngine" in (done["log_tail"] or "")
    assert "unique_targets=42" in (done["log_tail"] or "")
    assert workspace.save_calls == 0


def test_non_arm64_basic_const_ref_only_job_uses_standard_analyzer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers

    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: object())

    class X86Program(FakeProgram):
        def getLanguageID(self) -> str:
            return "x86:LE:64:default"

    workspace = FakeWorkspace()
    workspace.program = X86Program()
    workspace.api = FakeAPI(workspace.program)
    manager, _ = _manager(tmp_path, workspace)
    plan = analyzers.AnalysisPlan(
        label=f"analyzer:{analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER}",
        profile=None,
        only=analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
    )
    job = manager.create("program-1", plan=plan)
    manager.run(job["analysis_job_id"])

    done = manager.get(job["analysis_job_id"])
    assert done["status"] == "completed"
    assert workspace.save_calls == 1

