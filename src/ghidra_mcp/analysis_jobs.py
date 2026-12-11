"""持久化异步分析任务状态，不跨线程持有 Ghidra 对象。"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from contextlib import closing, contextmanager, nullcontext
from datetime import UTC, datetime
import inspect
import logging
import os
from pathlib import Path
import re
import sqlite3
from threading import Condition, Event, RLock, Thread, Timer
from time import monotonic
from typing import Any, Iterator, Protocol
from uuid import uuid4

from . import analyzers, memory_cache
from .analyzers import BASIC_CONSTANT_REFERENCE_ANALYZER, AnalysisPlan
from .concurrency import ProgramLocks, WeightedAnalysisSemaphore
from .runtime import AnalysisCancelled, WorkspaceError
from .transaction import program_transaction

ACTIVE_STATUSES = frozenset({"queued", "running", "cancelling"})
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled", "interrupted"})
ALL_STATUSES = ACTIVE_STATUSES | TERMINAL_STATUSES
CLIENT_CANCEL_REASON = "client_requested"
STALL_CANCEL_REASON = "analysis_stalled"
DEFAULT_STALL_TIMEOUT_SECONDS = 1800.0
INDETERMINATE_STALL_MIN_SECONDS = 5400.0
DEFAULT_STALL_POLL_INTERVAL_SECONDS = 30.0
MAX_LOG_TAIL_CHARS = 8000
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_FS_PATH = re.compile(r"(?:[A-Za-z]:\\|/(?!\s))[^\s'\"`<>|,:;)]+")
_LOGGER = logging.getLogger(__name__)
_JOB_FIELDS = (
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
)
_TRANSITIONS = {
    "queued": frozenset({"running", "failed", "cancelled", "interrupted"}),
    "running": frozenset({"cancelling", "completed", "failed", "cancelled", "interrupted"}),
    "cancelling": frozenset({"cancelled", "failed", "interrupted"}),
    "completed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "interrupted": frozenset(),
}


def _default_stall_timeout_seconds() -> float:
    raw = os.environ.get("GHIDRA_MCP_ANALYSIS_STALL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_STALL_TIMEOUT_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_STALL_TIMEOUT_SECONDS


def _log_tail(log: object) -> str | None:
    if not isinstance(log, str) or not log:
        return None
    return _CONTROL_CHARACTERS.sub("", log)[-MAX_LOG_TAIL_CHARS:]


def _failure_tail(exc: BaseException) -> str | None:
    message = _FS_PATH.sub("<path>", str(exc).strip())
    return _log_tail(f"{type(exc).__name__}: {message}" if message else type(exc).__name__)


def _append_log(base: str | None, extra: str | None) -> str | None:
    if not extra:
        return base
    return extra if not base else f"{base}\n{extra}"


def _elapsed_seconds(started: object) -> float | None:
    if started is None:
        return None
    try:
        return round((datetime.now(UTC) - datetime.fromisoformat(str(started))).total_seconds(), 1)
    except Exception:
        return None


def _capture_task_times(program: Any) -> str | None:
    try:
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager

        manager = AutoAnalysisManager.getAnalysisManager(program)
        text = None if manager is None else manager.getTaskTimesString()
    except Exception:
        return None
    return str(text).strip() or None if text else None


def _record_partial_profile(program: Any, plan: AnalysisPlan | None) -> None:
    if plan is not None and plan.profile is not None and hasattr(program, "getOptions"):
        analyzers.record_plan(program, plan, partial=True)


def _save_workspace(
    workspace: _Workspace,
    program_id: str,
    *,
    preserve_memory_mirror: bool = True,
    preserve_search_index: bool = False,
) -> None:
    kwargs: dict[str, bool] = {"preserve_memory_mirror": preserve_memory_mirror}
    if preserve_search_index:
        kwargs["preserve_search_index"] = True
    params = inspect.signature(workspace.save).parameters
    accepts_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    filtered = kwargs if accepts_kwargs else {k: v for k, v in kwargs.items() if k in params}
    workspace.save(program_id, **filtered)


class AnalysisJobError(RuntimeError):
    """分析任务控制或持久化操作失败。"""


class AnalysisJobBusyError(AnalysisJobError):
    """该程序已有一个非终态分析任务（其他程序的任务不受影响）。"""


class AnalysisJobNotFoundError(AnalysisJobError):
    """分析任务不存在。"""


class InvalidJobTransition(AnalysisJobError):
    """请求的状态转换不在状态机中。"""


class AnalysisJobShutdownError(AnalysisJobError):
    """任务管理器已进入关闭流程。"""


class ProgramBusyError(AnalysisJobError):
    """程序正在分析或关闭，不能执行该操作；只影响这一个程序。"""


class _Workspace(Protocol):
    runtime: Any

    def contains(self, program_id: str) -> bool: ...
    def get(self, program_id: str) -> Any: ...
    def save(
        self,
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
    ) -> None: ...


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class AnalysisJobJournal:
    """用短连接 SQLite 事务保存任务元数据。"""

    def __init__(self, path: Path, *, clock: Callable[[], str] = _now) -> None:
        if not isinstance(path, Path):
            raise TypeError("analysis job journal 必须显式传入 pathlib.Path")
        self.path = path
        self._clock = clock
        self._write_lock = RLock()
        self._cache_lock = RLock()
        self._cache: dict[str, dict[str, str | None]] = {}
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def _mark_active_interrupted_on(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            "UPDATE analysis_jobs SET status = 'interrupted', finished_at = ? "
            "WHERE status IN ('queued', 'running', 'cancelling')",
            (self._clock(),),
        )
        self._prune(connection)

    def _initialize(self) -> None:
        with self._write_lock:
            with closing(self._connect()) as connection:
                connection.execute("PRAGMA journal_mode = WAL")
            with self._transaction() as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_jobs (
                        analysis_job_id TEXT PRIMARY KEY,
                        program_id TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (
                            status IN (
                                'queued', 'running', 'cancelling', 'completed',
                                'failed', 'cancelled', 'interrupted'
                            )
                        ),
                        created_at TEXT NOT NULL,
                        started_at TEXT,
                        finished_at TEXT,
                        cancel_reason TEXT,
                        error TEXT,
                        log_tail TEXT,
                        profile TEXT
                    )
                    """
                )
                columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(analysis_jobs)")
                }
                for column in ("log_tail", "profile"):
                    if column not in columns:
                        connection.execute(f"ALTER TABLE analysis_jobs ADD COLUMN {column} TEXT")
                connection.execute("DROP INDEX IF EXISTS analysis_jobs_one_active")
                connection.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS analysis_jobs_one_active_per_program "
                    "ON analysis_jobs (program_id) WHERE status IN ('queued', 'running', 'cancelling')"
                )
                self._mark_active_interrupted_on(connection)
                snapshot = self._snapshot_from_connection(connection)
            self._replace_cache(snapshot)

    def _snapshot_from_connection(
        self, connection: sqlite3.Connection
    ) -> dict[str, dict[str, str | None]]:
        rows = connection.execute("SELECT * FROM analysis_jobs").fetchall()
        return {str(row["analysis_job_id"]): self._payload(row) for row in rows}

    def _replace_cache(self, snapshot: dict[str, dict[str, str | None]]) -> None:
        with self._cache_lock:
            self._cache = snapshot

    def _cache_put(self, payload: dict[str, str | None], *, prune: bool = False) -> None:
        job_id = str(payload["analysis_job_id"])
        with self._cache_lock:
            self._cache[job_id] = dict(payload)
            if prune:
                terminal = [
                    item
                    for item in self._cache.values()
                    if item["status"] in TERMINAL_STATUSES
                ]
                if len(terminal) > 100:
                    terminal.sort(
                        key=lambda item: (item["finished_at"] or "", item["created_at"] or ""),
                        reverse=True,
                    )
                    for stale in terminal[100:]:
                        self._cache.pop(str(stale["analysis_job_id"]), None)

    @staticmethod
    def _payload(row: sqlite3.Row) -> dict[str, str | None]:
        return {field: row[field] for field in _JOB_FIELDS}

    @staticmethod
    def _fetch(connection: sqlite3.Connection, job_id: str) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM analysis_jobs WHERE analysis_job_id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise AnalysisJobNotFoundError(f"分析任务不存在：{job_id}")
        return row

    def create(self, program_id: str, profile: str | None = None) -> dict[str, str | None]:
        job_id = uuid4().hex
        with self._write_lock:
            try:
                with self._transaction() as connection:
                    connection.execute(
                        "INSERT INTO analysis_jobs (analysis_job_id, program_id, status, created_at, profile) "
                        "VALUES (?, ?, 'queued', ?, ?)",
                        (job_id, program_id, self._clock(), profile),
                    )
                    row = self._fetch(connection, job_id)
            except sqlite3.IntegrityError as error:
                raise AnalysisJobBusyError(
                    "已有分析任务正在排队或运行（每个程序同一时间一个）"
                ) from error
            payload = self._payload(row)
            self._cache_put(payload)
            return dict(payload)

    def get(self, job_id: str) -> dict[str, str | None]:
        with self._cache_lock:
            cached = self._cache.get(job_id)
        if cached is None:
            raise AnalysisJobNotFoundError(f"分析任务不存在：{job_id}")
        return dict(cached)

    def active(self, program_id: str | None = None) -> dict[str, str | None] | None:
        with self._cache_lock:
            for item in self._cache.values():
                if item["status"] in ACTIVE_STATUSES and (
                    program_id is None or item["program_id"] == program_id
                ):
                    return dict(item)
        return None

    def list_jobs(
        self, program_id: str | None = None, limit: int = 20
    ) -> list[dict[str, str | None]]:
        bounded = max(1, min(int(limit), 100))
        with self._cache_lock:
            active_items: list[dict[str, str | None]] = []
            other_items: list[dict[str, str | None]] = []
            for item in self._cache.values():
                if program_id is not None and item["program_id"] != program_id:
                    continue
                if item["status"] in ACTIVE_STATUSES:
                    active_items.append(dict(item))
                else:
                    other_items.append(dict(item))
        active_items.sort(key=lambda item: item["created_at"] or "", reverse=True)
        other_items.sort(key=lambda item: item["created_at"] or "", reverse=True)
        return (active_items + other_items)[:bounded]

    def _apply_transition(
        self,
        job_id: str,
        target: str,
        *,
        expected: frozenset[str] | None,
        cancel_reason: str | None,
        error: str | None,
        log_tail: str | None,
    ) -> dict[str, str | None]:
        if expected is not None:
            for status in expected:
                self._validate_transition(status, target)
        with self._write_lock:
            with self._transaction() as connection:
                row = self._fetch(connection, job_id)
                if expected is None:
                    self._validate_transition(str(row["status"]), target)
                elif row["status"] not in expected:
                    return self._payload(row)
                row = self._update(
                    connection,
                    job_id,
                    target,
                    cancel_reason=cancel_reason,
                    error=error,
                    log_tail=log_tail,
                )
                if target in TERMINAL_STATUSES:
                    self._prune(connection)
            payload = self._payload(row)
            self._cache_put(payload, prune=(target in TERMINAL_STATUSES))
            return dict(payload)

    def transition(
        self,
        job_id: str,
        target: str,
        *,
        cancel_reason: str | None = None,
        error: str | None = None,
        log_tail: str | None = None,
    ) -> dict[str, str | None]:
        return self._apply_transition(
            job_id,
            target,
            expected=None,
            cancel_reason=cancel_reason,
            error=error,
            log_tail=log_tail,
        )

    def try_transition(
        self,
        job_id: str,
        expected: Iterable[str],
        target: str,
        *,
        cancel_reason: str | None = None,
        error: str | None = None,
        log_tail: str | None = None,
    ) -> dict[str, str | None]:
        return self._apply_transition(
            job_id,
            target,
            expected=frozenset(expected),
            cancel_reason=cancel_reason,
            error=error,
            log_tail=log_tail,
        )

    @staticmethod
    def _validate_transition(current: str, target: str) -> None:
        if current not in ALL_STATUSES or target not in ALL_STATUSES:
            raise InvalidJobTransition(f"未知分析任务状态：{current} -> {target}")
        if target not in _TRANSITIONS[current]:
            raise InvalidJobTransition(f"不允许分析任务状态转换：{current} -> {target}")

    def _update(
        self,
        connection: sqlite3.Connection,
        job_id: str,
        target: str,
        *,
        cancel_reason: str | None,
        error: str | None,
        log_tail: str | None,
    ) -> sqlite3.Row:
        now = self._clock()
        connection.execute(
            """
            UPDATE analysis_jobs
            SET status = ?,
                started_at = CASE WHEN ? = 'running' THEN COALESCE(started_at, ?) ELSE started_at END,
                finished_at = CASE WHEN ? IN ('completed', 'failed', 'cancelled', 'interrupted') THEN ? ELSE finished_at END,
                cancel_reason = COALESCE(?, cancel_reason),
                error = ?,
                log_tail = COALESCE(?, log_tail)
            WHERE analysis_job_id = ?
            """,
            (target, target, now, target, now, cancel_reason, error, log_tail, job_id),
        )
        return self._fetch(connection, job_id)

    def mark_interrupted(self) -> None:
        with self._write_lock:
            with self._transaction() as connection:
                self._mark_active_interrupted_on(connection)
                snapshot = self._snapshot_from_connection(connection)
            self._replace_cache(snapshot)

    @staticmethod
    def _prune(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            DELETE FROM analysis_jobs
            WHERE analysis_job_id IN (
                SELECT analysis_job_id FROM analysis_jobs
                WHERE status IN ('completed', 'failed', 'cancelled', 'interrupted')
                ORDER BY finished_at DESC, created_at DESC LIMIT -1 OFFSET 100
            )
            """
        )


class _MonitorSampler:
    """Coordinates bounded on-demand monitor refreshes with the stall watchdog thread."""

    def __init__(self) -> None:
        self._cond = Condition()
        self._requested_gen = 0
        self._completed_gen = 0
        self._sampling = False
        self._sampling_started_at = 0.0
        self._stopped = False

    def request_refresh(self, timeout: float = 0.05) -> None:
        deadline = monotonic() + timeout
        with self._cond:
            if self._stopped:
                return
            if self._sampling and (monotonic() - self._sampling_started_at) >= timeout:
                return
            self._requested_gen += 1
            target = self._requested_gen
            self._cond.notify_all()
            while self._completed_gen < target and not self._stopped:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return
                self._cond.wait(timeout=remaining)

    def wait_for_next_sample(self, poll_interval: float, stop_event: Event) -> int | None:
        deadline = monotonic() + poll_interval
        with self._cond:
            while not self._stopped and not stop_event.is_set():
                if self._requested_gen > self._completed_gen:
                    self._sampling = True
                    self._sampling_started_at = monotonic()
                    return self._requested_gen
                remaining = deadline - monotonic()
                if remaining <= 0:
                    self._sampling = True
                    self._sampling_started_at = monotonic()
                    return self._requested_gen
                self._cond.wait(timeout=remaining)
            return None

    def finish_sample(self, sample_gen: int) -> None:
        with self._cond:
            self._sampling = False
            if sample_gen > self._completed_gen:
                self._completed_gen = sample_gen
            self._cond.notify_all()

    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()


class AnalysisJobManager:
    """控制任务状态；只有 ``run`` 会在分析线程里、持有该程序回合时触碰程序。"""

    def __init__(
        self,
        journal: AnalysisJobJournal,
        workspace: _Workspace,
        program_locks: ProgramLocks | None = None,
        weight_semaphore: WeightedAnalysisSemaphore | None = None,
        *,
        stall_timeout_seconds: float | None = None,
        stall_poll_interval_seconds: float = DEFAULT_STALL_POLL_INTERVAL_SECONDS,
        observability: Any | None = None,
    ) -> None:
        self.journal = journal
        self.workspace = workspace
        self.program_locks = program_locks or ProgramLocks()
        self.weight_semaphore = weight_semaphore
        self._observability = observability
        self._stall_timeout_seconds = (
            _default_stall_timeout_seconds()
            if stall_timeout_seconds is None
            else max(0.0, float(stall_timeout_seconds))
        )
        self._stall_poll_interval_seconds = max(0.05, float(stall_poll_interval_seconds))
        self._lock = RLock()
        self._cancel_requested: dict[str, Event] = {}
        self._cancel_reasons: dict[str, str] = {}
        self._force_cancelled: set[str] = set()
        self._plans: dict[str, AnalysisPlan | None] = {}
        self._monitors: dict[str, Any] = {}
        self._samplers: dict[str, _MonitorSampler] = {}
        self._worker_threads: dict[str, Any] = {}
        self._last_progress_at: dict[str, tuple[str, float]] = {}
        self._progress_snapshots: dict[str, tuple[str | None, int | None, int | None]] = {}
        self._last_stage: dict[str, str] = {}
        self._stage_timings: dict[str, dict[str, float]] = {}
        self._active_stage_started: dict[str, tuple[str, float]] = {}
        self._timeouts: dict[str, int] = {}
        self._finalizing: set[str] = set()
        self._closing_programs: set[str] = set()
        self._shutdown = False

    def _update_active_jobs_gauge_locked(self, count: int | None = None) -> None:
        setter = (
            getattr(self._observability, "set_active_analysis_jobs", None)
            if self._observability is not None
            else None
        )
        if callable(setter):
            try:
                setter(len(self._cancel_requested) if count is None else count)
            except Exception:
                pass

    @staticmethod
    def _normalize_stage_bucket(stage: str) -> str:
        if " : " in stage:
            stage = stage.split(" : ", 1)[0].strip()
        for prefix in ("Decompiling ", "Function "):
            if stage.startswith(prefix):
                return prefix.strip()
        return stage

    def _record_stage_sample_locked(self, job_id: str, stage: str, now: float) -> None:
        raw_stage = stage.strip()
        if not raw_stage or raw_stage in {"None", "null"}:
            return
        self._last_stage[job_id] = raw_stage
        stage_name = self._normalize_stage_bucket(raw_stage)
        timings = self._stage_timings.setdefault(job_id, {})
        prev = self._active_stage_started.get(job_id)
        if prev is None:
            self._active_stage_started[job_id] = (stage_name, now)
            timings.setdefault(stage_name, 0.0)
            return
        prev_stage, prev_at = prev
        if stage_name != prev_stage:
            timings[prev_stage] = timings.get(prev_stage, 0.0) + max(0.0, now - prev_at)
            timings.setdefault(stage_name, 0.0)
            self._active_stage_started[job_id] = (stage_name, now)

    def _top_stage_timings_locked(
        self, job_id: str, now: float, *, limit: int = 10
    ) -> dict[str, float]:
        raw = self._stage_timings.get(job_id)
        prev = self._active_stage_started.get(job_id)
        if not raw and prev is None:
            return {}
        combined = dict(raw) if raw else {}
        if prev is not None:
            prev_stage, prev_at = prev
            combined[prev_stage] = combined.get(prev_stage, 0.0) + max(0.0, now - prev_at)
        ranked = sorted(combined.items(), key=lambda item: item[1], reverse=True)[:limit]
        return {stage: round(duration, 3) for stage, duration in ranked}

    def _finalize_stage_timings_locked(self, job_id: str, now: float) -> dict[str, float]:
        prev = self._active_stage_started.pop(job_id, None)
        if prev is not None:
            prev_stage, prev_at = prev
            timings = self._stage_timings.setdefault(job_id, {})
            timings[prev_stage] = timings.get(prev_stage, 0.0) + max(0.0, now - prev_at)
        return self._top_stage_timings_locked(job_id, now)

    def create(self, program_id: str, plan: AnalysisPlan | None = None) -> dict[str, str | None]:
        with self._lock:
            return self._create_locked(program_id, plan)

    def create_and_submit(
        self,
        program_id: str,
        submit: Callable[[str], object],
        plan: AnalysisPlan | None = None,
        *,
        timeout_seconds: int | None = None,
    ) -> dict[str, str | None]:
        with self._lock:
            job = self._create_locked(program_id, plan)
            job_id = str(job["analysis_job_id"])
            if timeout_seconds is not None and timeout_seconds > 0:
                self._timeouts[job_id] = int(timeout_seconds)
            cancel_prewarm = getattr(self.workspace, "cancel_prewarm", None)
            if not callable(cancel_prewarm):
                cancel_prewarm = getattr(self.workspace, "_invoke_prewarm_cancel", None)
            if callable(cancel_prewarm):
                try:
                    cancel_prewarm(program_id)
                except Exception:
                    _LOGGER.warning("提交分析任务前取消程序 %s 后台预热失败", program_id, exc_info=True)
            try:
                submit(job_id)
            except BaseException:
                self._timeouts.pop(job_id, None)
                failed = self.journal.try_transition(
                    job_id, {"queued"}, "failed", error="scheduling_failed"
                )
                self._forget_if_terminal_locked(job_id, failed)
                raise
            return job

    def _create_locked(
        self, program_id: str, plan: AnalysisPlan | None = None
    ) -> dict[str, str | None]:
        if self._shutdown:
            raise AnalysisJobShutdownError("服务正在关闭，不能创建分析任务")
        if program_id in self._closing_programs:
            raise AnalysisJobBusyError("程序正在关闭，不能创建分析任务")
        if not self.workspace.contains(program_id):
            raise WorkspaceError(f"程序会话不存在：{program_id}")
        job = self.journal.create(program_id, None if plan is None else plan.label)
        job_id = str(job["analysis_job_id"])
        self._cancel_requested[job_id] = Event()
        self._plans[job_id] = plan
        self._stage_timings[job_id] = {}
        self._update_active_jobs_gauge_locked()
        return job

    @contextmanager
    def reserve_close(self, program_id: str) -> Iterator[None]:
        with self._lock:
            if not self.workspace.contains(program_id):
                raise WorkspaceError(f"程序会话不存在：{program_id}")
            if program_id in self._closing_programs:
                raise ProgramBusyError("program_busy：程序正在关闭")
            if self.journal.active(program_id) is not None:
                raise ProgramBusyError("program_busy：程序仍有活跃分析任务；请先取消并等待终态")
            self._closing_programs.add(program_id)
        try:
            yield
        finally:
            with self._lock:
                self._closing_programs.discard(program_id)

    def get(self, job_id: str) -> dict[str, str | None]:
        return self.journal.get(job_id)

    def has_active_for(self, program_id: str) -> bool:
        return self.journal.active(program_id) is not None

    def active_job_for(self, program_id: str) -> dict[str, str | None] | None:
        return self.journal.active(program_id)

    def ensure_idle(self, program_id: str) -> None:
        """程序正在分析时快速失败，并指明任务、阶段与已耗时；其他程序不受影响。"""

        active = self.journal.active(program_id)
        if active is None:
            return
        job_id = str(active["analysis_job_id"])
        details = [f"analysis_job_id={job_id}", f"状态 {active['status']}"]
        with self._lock:
            snapshot = self._progress_snapshots.get(job_id)
            last_stage = self._last_stage.get(job_id)
        msg = str((snapshot[0] if snapshot is not None else last_stage) or "").strip()
        if msg:
            details.append(f"阶段 {msg[:60]}")
        elapsed = _elapsed_seconds(active.get("started_at"))
        if elapsed is not None:
            details.append(f"已耗时 {elapsed}s")
        raise ProgramBusyError(
            f"program_busy：程序 {program_id} 正在分析（{'，'.join(details)}）；"
            "用 analysis_status 查看进度，或 analysis_cancel 取消；其他程序不受影响"
        )

    def _attach_live_progress(self, job: dict[str, Any]) -> dict[str, Any]:
        job["progress"] = None
        cancel_reason = job.get("cancel_reason")
        if cancel_reason == STALL_CANCEL_REASON:
            job["kill_source"] = "stall_watchdog"
        elif cancel_reason == CLIENT_CANCEL_REASON:
            job["kill_source"] = "client"
        elif job.get("error") == "analysis_timeout":
            job["kill_source"] = "timeout"
        else:
            job["kill_source"] = None
        job_id = str(job["analysis_job_id"])
        now = monotonic()
        with self._lock:
            job["last_stage"] = self._last_stage.get(job_id)
            last_prog = self._last_progress_at.get(job_id)
            snapshot = self._progress_snapshots.get(job_id)
            stage_timings = self._top_stage_timings_locked(job_id, now)
        if job["status"] not in {"running", "cancelling"}:
            job["stage_timings"] = stage_timings
            return job

        elapsed = _elapsed_seconds(job["started_at"])
        progress: dict[str, Any] = {
            "message": None,
            "progress": None,
            "maximum": None,
            "elapsed_seconds": elapsed,
            "rate_per_sec": None,
            "eta_seconds": None,
            "last_progress_at": None if last_prog is None else last_prog[0],
            "stalled_seconds": (
                None if last_prog is None else round(max(0.0, now - last_prog[1]), 1)
            ),
        }
        if snapshot is not None:
            msg_text, prog_val, max_val = snapshot
            progress["message"] = msg_text
            progress["progress"] = prog_val
            progress["maximum"] = max_val
            if elapsed is not None and elapsed > 0 and prog_val is not None and prog_val > 0:
                rate = round(prog_val / elapsed, 2)
                progress["rate_per_sec"] = rate
                if max_val is not None and max_val > prog_val and rate > 0:
                    progress["eta_seconds"] = round((max_val - prog_val) / rate, 1)
        job["progress"] = progress
        job["stage_timings"] = stage_timings
        return job

    def _request_progress_refresh(self, job_id: str, *, timeout: float = 0.05) -> None:
        with self._lock:
            sampler = self._samplers.get(job_id)
        if sampler is not None:
            sampler.request_refresh(timeout=timeout)

    def _stop_sampler(self, job_id: str) -> None:
        with self._lock:
            sampler = self._samplers.pop(job_id, None)
        if sampler is not None:
            sampler.stop()

    def status(self, job_id: str) -> dict[str, Any]:
        job = dict(self.journal.get(job_id))
        if job["status"] in {"running", "cancelling"}:
            self._request_progress_refresh(job_id)
            job = dict(self.journal.get(job_id))
        return self._attach_live_progress(job)

    def list_status(
        self, program_id: str | None = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        return [
            self._attach_live_progress(dict(item))
            for item in self.journal.list_jobs(program_id=program_id, limit=limit)
        ]

    @staticmethod
    def _interrupt_worker(worker_thread: Any) -> None:
        interrupt = getattr(worker_thread, "interrupt", None) if worker_thread is not None else None
        if callable(interrupt):
            try:
                interrupt()
            except Exception:
                pass

    def cancel(
        self,
        job_id: str,
        *,
        force: bool = False,
        reason: str = CLIENT_CANCEL_REASON,
    ) -> dict[str, str | None]:
        while True:
            job = self.journal.get(job_id)
            status = job["status"]
            if status in TERMINAL_STATUSES:
                self._forget_if_terminal(job_id, job)
                return job
            with self._lock:
                if job_id in self._finalizing:
                    return job
                self._cancel_requested.setdefault(job_id, Event()).set()
                if force:
                    self._force_cancelled.add(job_id)
                effective_reason = self._cancel_reasons.setdefault(job_id, reason)
                monitor = self._monitors.get(job_id)
                worker_thread = self._worker_threads.get(job_id)
            if status == "queued":
                result = self.journal.try_transition(
                    job_id, {"queued"}, "cancelled", cancel_reason=effective_reason
                )
                if result["status"] == "cancelled":
                    self._forget_if_terminal(job_id, result)
                    return result
                continue
            if status == "cancelling":
                if monitor is not None:
                    try:
                        monitor.cancel()
                    except Exception:
                        pass
                self._interrupt_worker(worker_thread)
                return job
            if status == "running":
                result = self.journal.try_transition(
                    job_id, {"running"}, "cancelling", cancel_reason=effective_reason
                )
                if result["status"] == "cancelling":
                    if monitor is not None:
                        try:
                            monitor.cancel()
                        except Exception:
                            pass
                    self._interrupt_worker(worker_thread)
                    return result
                if result["status"] in TERMINAL_STATUSES:
                    self._forget_if_terminal(job_id, result)
                    return result

    @staticmethod
    def _sample_monitor(monitor: Any) -> tuple[str | None, int | None, int | None]:
        msg_text: str | None = None
        prog_val: int | None = None
        max_val: int | None = None
        try:
            msg_text = str(monitor.getMessage())
        except Exception:
            pass
        try:
            prog_val = int(monitor.getProgress())
            max_val = int(monitor.getMaximum())
        except Exception:
            pass
        return msg_text, prog_val, max_val

    def publish_monitor(self, job_id: str, monitor: Any) -> None:
        msg_text, prog_val, max_val = self._sample_monitor(monitor)
        initial_msg = (msg_text or "").strip()
        with self._lock:
            self._monitors[job_id] = monitor
            self._progress_snapshots[job_id] = (msg_text, prog_val, max_val)
            if initial_msg:
                self._record_stage_sample_locked(job_id, initial_msg, monotonic())
            if self._cancel_requested.setdefault(job_id, Event()).is_set():
                monitor.cancel()

    def _analysis_weight(self, program_id: str) -> int:
        for attr in ("executable_code_bytes", "binary_size_bytes"):
            getter = getattr(self.workspace, attr, None)
            if callable(getter):
                try:
                    raw = getter(program_id)
                    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
                        return WeightedAnalysisSemaphore.weight_for_size(raw)
                except Exception:
                    continue
        return 1

    def run(self, job_id: str) -> None:
        queued = self.journal.get(job_id)
        if queued["status"] != "queued":
            self._forget_if_terminal(job_id, queued)
            return
        program_id = str(queued["program_id"])
        slot_ctx = (
            self.weight_semaphore.acquire(self._analysis_weight(program_id))
            if self.weight_semaphore is not None
            else nullcontext()
        )
        with slot_ctx:
            current = self.journal.get(job_id)
            if current["status"] != "queued":
                self._forget_if_terminal(job_id, current)
                return
            with self.program_locks.hold(program_id):
                self._run_holding_program(job_id, program_id)

    def _start_stall_watchdog(
        self, job_id: str, program_id: str, stop_event: Event
    ) -> Thread | None:
        stall_timeout = self._stall_timeout_seconds
        if stall_timeout > 0:
            poll_interval = min(
                self._stall_poll_interval_seconds, max(0.05, stall_timeout / 4.0), 0.5
            )
        else:
            poll_interval = min(self._stall_poll_interval_seconds, 0.5)

        sampler = _MonitorSampler()
        with self._lock:
            self._samplers[job_id] = sampler

        def _watch() -> None:
            last_signature: tuple[str, int, int] | None = None
            last_change_at = monotonic()
            try:
                while True:
                    sample_gen = sampler.wait_for_next_sample(poll_interval, stop_event)
                    if sample_gen is None:
                        return
                    try:
                        with self._lock:
                            monitor = self._monitors.get(job_id)
                        if monitor is None:
                            last_signature, last_change_at = None, monotonic()
                            continue
                        try:
                            sig = (
                                str(monitor.getMessage() or ""),
                                int(monitor.getProgress()),
                                int(monitor.getMaximum()),
                            )
                        except Exception:
                            continue
                        now = monotonic()
                        with self._lock:
                            if self._monitors.get(job_id) is not monitor:
                                continue
                            self._progress_snapshots[job_id] = sig
                            if last_signature is None or sig != last_signature:
                                self._last_progress_at[job_id] = (_now(), now)
                                if sig[0]:
                                    self._record_stage_sample_locked(job_id, sig[0], now)
                    finally:
                        sampler.finish_sample(sample_gen)
                    if last_signature is None or sig != last_signature:
                        last_signature, last_change_at = sig, now
                        continue
                    if stall_timeout <= 0:
                        continue
                    stalled_for = now - last_change_at
                    effective_limit = (
                        max(stall_timeout, INDETERMINATE_STALL_MIN_SECONDS)
                        if sig[2] <= 1 and stall_timeout >= 60.0
                        else stall_timeout
                    )
                    if stalled_for >= effective_limit:
                        _LOGGER.warning(
                            "Analysis job %s (program=%s) stalled for %.1fs at %r (%d/%d); "
                            "forcing cancel to preserve partial progress",
                            job_id,
                            program_id,
                            stalled_for,
                            sig[0],
                            sig[1],
                            sig[2],
                        )
                        try:
                            self.cancel(job_id, force=True, reason=STALL_CANCEL_REASON)
                        except Exception:
                            _LOGGER.exception(
                                "Failed to force-cancel stalled analysis job %s", job_id
                            )
                        return
            finally:
                sampler.stop()
                with self._lock:
                    if self._samplers.get(job_id) is sampler:
                        self._samplers.pop(job_id, None)

        thread = Thread(target=_watch, name=f"ghidra-stall-watchdog-{job_id[:8]}", daemon=True)
        thread.start()
        return thread

    def _try_arm64_parallel_const_refs(
        self,
        job_id: str,
        program_id: str,
        program: Any,
        requested: Event,
        timeout_seconds: int | None,
    ) -> str | None:
        """ARM64 全量 Basic Constant Reference Analyzer 走并行引擎直写 .mcp_xrefs.bin，避免数十分钟阻塞。"""

        if not analyzers.is_arm64_parallel_const_ref_supported(program):
            return None
        mirror_path_fn = getattr(self.workspace, "memory_mirror_path", None)
        xref_path_fn = getattr(self.workspace, "xref_cache_path", None)
        if not callable(mirror_path_fn) or not callable(xref_path_fn):
            return None
        mirror_bin_path = mirror_path_fn(program_id)
        xref_cache_path = xref_path_fn(program_id)
        if mirror_bin_path is None or xref_cache_path is None:
            return None
        mirror_bin_path = Path(mirror_bin_path)
        xref_cache_path = Path(xref_cache_path)
        meta_path = memory_cache._meta_path_for(mirror_bin_path)
        if not (mirror_bin_path.is_file() and meta_path.is_file()):
            materialize = getattr(self.workspace.runtime, "_materialize_memory_mirror", None)
            if not callable(materialize) or not materialize(program, mirror_bin_path):
                return None

        monitor: Any | None = None
        pyghidra = getattr(self.workspace.runtime, "pyghidra", None)
        task_monitor = getattr(pyghidra, "task_monitor", None) if pyghidra is not None else None
        if callable(task_monitor):
            effective_timeout = (
                timeout_seconds
                if timeout_seconds is not None and timeout_seconds > 0
                else getattr(self.workspace.runtime, "analysis_timeout_seconds", 300)
            )
            monitor = task_monitor(effective_timeout)
        else:
            class _LocalCancelMonitor:
                def __init__(self) -> None:
                    self._cancelled = Event()

                def cancel(self) -> None:
                    self._cancelled.set()

                def isCancelled(self) -> bool:
                    return self._cancelled.is_set()

                def getMessage(self) -> str:
                    return "Arm64ParallelConstRefEngine"

                def getProgress(self) -> int:
                    return 0

                def getMaximum(self) -> int:
                    return 0

            monitor = _LocalCancelMonitor()

        self.publish_monitor(job_id, monitor)
        try:
            if requested.is_set():
                monitor.cancel()
                raise AnalysisCancelled("自动分析已由客户端取消")
            log = analyzers.run_analyzer(
                program,
                BASIC_CONSTANT_REFERENCE_ANALYZER,
                None,
                monitor,
                mirror_bin_path=mirror_bin_path,
                xref_cache_path=xref_cache_path,
            )
        except BaseException:
            if requested.is_set():
                raise AnalysisCancelled("自动分析已由客户端取消") from None
            raise
        finally:
            try:
                monitor.cancel()
            except Exception:
                pass
        if requested.is_set():
            raise AnalysisCancelled("自动分析已由客户端取消")
        return log

    def _run_holding_program(self, job_id: str, program_id: str) -> None:
        job = self.journal.try_transition(job_id, {"queued"}, "running")
        if job["status"] != "running":
            self._forget_if_terminal(job_id, job)
            return
        phase = "persistence"
        result = job
        analysis_log: str | None = None
        partial_outcome: str | None = None
        timeout_exc: TimeoutError | None = None
        watchdog: Timer | None = None
        stall_stop = Event()
        try:
            flush_pending = getattr(self.workspace, "flush_pending_saves", None)
            if callable(flush_pending):
                flush_pending(program_id)
            phase = "analysis"
            with self._lock:
                requested = self._cancel_requested.setdefault(job_id, Event())
                plan = self._plans.get(job_id)
                timeout_seconds = self._timeouts.pop(job_id, None)
            if timeout_seconds is not None and timeout_seconds > 0:
                is_only_plan = plan is not None and plan.only is not None
                watchdog = Timer(
                    timeout_seconds,
                    lambda: self.cancel(job_id, force=is_only_plan),
                )
                watchdog.daemon = True
                watchdog.start()
            self._start_stall_watchdog(job_id, program_id, stall_stop)
            try:
                import jpype  # type: ignore[import-not-found]

                if jpype.isJVMStarted():
                    with self._lock:
                        self._worker_threads[job_id] = jpype.JClass(
                            "java.lang.Thread"
                        ).currentThread()
            except Exception:
                pass
            preserve_search_index = (
                plan is not None and plan.only == BASIC_CONSTANT_REFERENCE_ANALYZER
            )

            program = self.workspace.get(program_id).getCurrentProgram()
            if plan is not None and plan.only == BASIC_CONSTANT_REFERENCE_ANALYZER:
                try:
                    fast_log = self._try_arm64_parallel_const_refs(
                        job_id, program_id, program, requested, timeout_seconds
                    )
                finally:
                    if analyzers.is_arm64_parallel_const_ref_supported(program):
                        with self._lock:
                            self._monitors.pop(job_id, None)
                if fast_log is not None:
                    stall_stop.set()
                    self._stop_sampler(job_id)
                    if watchdog is not None:
                        watchdog.cancel()
                    with self._lock:
                        self._worker_threads.pop(job_id, None)
                        self._finalize_stage_timings_locked(job_id, monotonic())
                    with self._finalize(job_id, requested):
                        result = self.journal.try_transition(
                            job_id,
                            {"running"},
                            "completed",
                            log_tail=_log_tail(fast_log),
                        )
                    self._forget_if_terminal(job_id, result)
                    return

            def persist() -> None:
                nonlocal result
                _save_workspace(
                    self.workspace,
                    program_id,
                    preserve_memory_mirror=True,
                    preserve_search_index=preserve_search_index,
                )
                invalidate = getattr(self.workspace, "_invalidate_objc_caches", None)
                if callable(invalidate):
                    invalidate(program_id)
                if partial_outcome == "cancelled":
                    with self._lock:
                        cancel_reason = self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
                    result = self.journal.try_transition(
                        job_id,
                        {"running", "cancelling"},
                        "cancelled",
                        cancel_reason=cancel_reason,
                        log_tail=_log_tail(analysis_log),
                    )
                elif partial_outcome == "timeout":
                    tail_base = _failure_tail(timeout_exc) if timeout_exc is not None else None
                    result = self.journal.try_transition(
                        job_id,
                        {"running", "cancelling"},
                        "failed",
                        error="analysis_timeout",
                        log_tail=_log_tail(_append_log(tail_base, analysis_log)),
                    )
                else:
                    result = self.journal.try_transition(
                        job_id, {"running"}, "completed", log_tail=_log_tail(analysis_log)
                    )

            with program_transaction(
                program,
                "Run analysis",
                persist=persist,
                finalize=lambda: self._finalize(
                    job_id, requested, allow_cancelled=partial_outcome is not None
                ),
            ):
                try:
                    try:
                        analysis_log = self.workspace.runtime.analyze(
                            program,
                            **({} if plan is None else {"plan": plan}),
                            publish_monitor=lambda monitor: self.publish_monitor(job_id, monitor),
                            cancel_requested=requested.is_set,
                        )
                    finally:
                        stall_stop.set()
                        self._stop_sampler(job_id)
                        if watchdog is not None:
                            watchdog.cancel()
                        with self._lock:
                            monitor = self._monitors.pop(job_id, None)
                            self._worker_threads.pop(job_id, None)
                        if monitor is not None:
                            try:
                                final_msg = str(monitor.getMessage() or "")
                            except Exception:
                                final_msg = ""
                            if final_msg:
                                with self._lock:
                                    self._record_stage_sample_locked(job_id, final_msg, monotonic())
                        with self._lock:
                            final_stages = self._finalize_stage_timings_locked(job_id, monotonic())
                        if final_stages:
                            _LOGGER.info(
                                "Analysis job %s (program=%s) stage_timings: %s",
                                job_id,
                                program_id,
                                final_stages,
                            )
                    if requested.is_set():
                        raise AnalysisCancelled("自动分析已由客户端取消")
                except AnalysisCancelled:
                    with self._lock:
                        force_cancelled = job_id in self._force_cancelled
                        cancel_reason = self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
                    if (plan is not None and plan.only is not None) or (
                        force_cancelled and cancel_reason != STALL_CANCEL_REASON
                    ):
                        # 单分析器取消或客户端强制取消：回滚未提交事务并跳过耗时的全库保存，
                        # 避免 cancelling -> cancelled 持写锁卡死数分钟。
                        raise
                    partial_outcome = "cancelled"
                    analysis_log = _append_log(analysis_log, _capture_task_times(program))
                    _record_partial_profile(program, plan)
                except TimeoutError as exc:
                    partial_outcome = "timeout"
                    timeout_exc = exc
                    analysis_log = _capture_task_times(program)
                    _record_partial_profile(program, plan)
                    _LOGGER.warning(
                        "Analysis job %s (program=%s) timed out during %s: %s",
                        job_id,
                        program_id,
                        phase,
                        exc,
                    )
                else:
                    analysis_log = _append_log(analysis_log, _capture_task_times(program))
                phase = "persistence"
        except AnalysisCancelled:
            with self._lock:
                cancel_reason = self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
            result = self.journal.try_transition(
                job_id,
                {"running", "cancelling"},
                "cancelled",
                cancel_reason=cancel_reason,
                log_tail=_log_tail(analysis_log),
            )
        except TimeoutError as exc:
            error = "analysis_timeout" if phase == "analysis" else "persistence_failed"
            _LOGGER.warning(
                "Analysis job %s (program=%s) timed out during %s: %s",
                job_id,
                program_id,
                phase,
                exc,
            )
            result = self.journal.try_transition(
                job_id, {"running", "cancelling"}, "failed", error=error, log_tail=_failure_tail(exc)
            )
        except Exception as exc:
            error = "analysis_failed" if phase == "analysis" else "persistence_failed"
            _LOGGER.exception(
                "Analysis job %s (program=%s) failed during %s", job_id, program_id, phase
            )
            result = self.journal.try_transition(
                job_id, {"running", "cancelling"}, "failed", error=error, log_tail=_failure_tail(exc)
            )
        finally:
            stall_stop.set()
            self._stop_sampler(job_id)
            if watchdog is not None:
                watchdog.cancel()
            with self._lock:
                self._worker_threads.pop(job_id, None)
        self._forget_if_terminal(job_id, result)

    @contextmanager
    def _finalize(
        self, job_id: str, requested: Event, *, allow_cancelled: bool = False
    ) -> Iterator[None]:
        with self._lock:
            if not allow_cancelled and requested.is_set():
                raise AnalysisCancelled("自动分析已由客户端取消")
            self._finalizing.add(job_id)
        try:
            yield
        finally:
            with self._lock:
                self._finalizing.discard(job_id)

    def mark_interrupted(self) -> None:
        self.journal.mark_interrupted()
        with self._lock:
            self._cancel_requested.clear()
            self._force_cancelled.clear()
            self._active_stage_started.clear()
            self._update_active_jobs_gauge_locked()

    def request_shutdown(self) -> None:
        with self._lock:
            self._shutdown = True
            for requested in self._cancel_requested.values():
                requested.set()
            monitors = tuple(self._monitors.values())
        for monitor in monitors:
            monitor.cancel()
        self.journal.mark_interrupted()
        with self._lock:
            self._update_active_jobs_gauge_locked(0)

    def _forget_if_terminal(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] in TERMINAL_STATUSES:
            with self._lock:
                self._forget_if_terminal_locked(job_id, job)

    def _forget_if_terminal_locked(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] not in TERMINAL_STATUSES:
            return
        self._monitors.pop(job_id, None)
        sampler = self._samplers.pop(job_id, None)
        if sampler is not None:
            sampler.stop()
        self._cancel_requested.pop(job_id, None)
        self._cancel_reasons.pop(job_id, None)
        self._force_cancelled.discard(job_id)
        self._last_progress_at.pop(job_id, None)
        self._progress_snapshots.pop(job_id, None)
        self._active_stage_started.pop(job_id, None)
        self._plans.pop(job_id, None)
        self._finalizing.discard(job_id)
        if len(self._stage_timings) > 200:
            oldest_key = next(iter(self._stage_timings))
            if oldest_key != job_id:
                self._stage_timings.pop(oldest_key, None)
        self._update_active_jobs_gauge_locked()
