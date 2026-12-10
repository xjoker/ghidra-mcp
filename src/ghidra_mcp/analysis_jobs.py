"""持久化异步分析任务状态，不跨线程持有 Ghidra 对象。"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
import inspect
import logging
import os
from pathlib import Path
import re
import sqlite3
from threading import Event, RLock, Thread, Timer
from time import monotonic
from typing import Any, Iterator, Protocol
from uuid import uuid4

from . import analyzers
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


def _default_stall_timeout_seconds() -> float:
    raw = os.environ.get("GHIDRA_MCP_ANALYSIS_STALL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_STALL_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_STALL_TIMEOUT_SECONDS
    return max(0.0, value)


def _log_tail(log: object) -> str | None:
    """分析日志的有界、去控制字符尾部；无日志返回 None。"""

    if not isinstance(log, str) or not log:
        return None
    return _CONTROL_CHARACTERS.sub("", log)[-MAX_LOG_TAIL_CHARS:]


def _failure_tail(exc: BaseException) -> str | None:
    """分析异常的有界脱敏摘要，写入 failed 任务的 log_tail（不泄露服务端路径）。"""

    message = _FS_PATH.sub("<path>", str(exc).strip())
    detail = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
    return _log_tail(detail)


def _append_log(base: str | None, extra: str | None) -> str | None:
    if not extra:
        return base
    if not base:
        return extra
    return f"{base}\n{extra}"


def _capture_task_times(program: Any) -> str | None:
    """读取 AutoAnalysisManager 的各分析器耗时汇总；无 JVM 或替身对象时安全返回 None。"""

    try:
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager

        manager = AutoAnalysisManager.getAnalysisManager(program)
        if manager is None:
            return None
        text = manager.getTaskTimesString()
    except Exception:
        return None
    if not text:
        return None
    rendered = str(text).strip()
    return rendered or None


def _record_partial_profile(program: Any, plan: AnalysisPlan | None) -> None:
    if plan is None or plan.profile is None or not hasattr(program, "getOptions"):
        return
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


_TRANSITIONS = {
    "queued": frozenset({"running", "failed", "cancelled", "interrupted"}),
    "running": frozenset({"cancelling", "completed", "failed", "cancelled", "interrupted"}),
    "cancelling": frozenset({"cancelled", "failed", "interrupted"}),
    "completed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "interrupted": frozenset(),
}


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
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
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
            columns = {row[1] for row in connection.execute("PRAGMA table_info(analysis_jobs)")}
            for column in ("log_tail", "profile"):
                if column not in columns:
                    connection.execute(f"ALTER TABLE analysis_jobs ADD COLUMN {column} TEXT")
            # 旧版本是全局只允许一个活跃任务；现在按程序各一个。
            connection.execute("DROP INDEX IF EXISTS analysis_jobs_one_active")
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS analysis_jobs_one_active_per_program
                ON analysis_jobs (program_id)
                WHERE status IN ('queued', 'running', 'cancelling')
                """
            )
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = 'interrupted', finished_at = ?
                WHERE status IN ('queued', 'running', 'cancelling')
                """,
                (self._clock(),),
            )
            self._prune(connection)

    @staticmethod
    def _payload(row: sqlite3.Row) -> dict[str, str | None]:
        return {
            "analysis_job_id": row["analysis_job_id"],
            "program_id": row["program_id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "cancel_reason": row["cancel_reason"],
            "error": row["error"],
            "log_tail": row["log_tail"],
            "profile": row["profile"],
        }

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
        created_at = self._clock()
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO analysis_jobs (
                        analysis_job_id, program_id, status, created_at, profile
                    ) VALUES (?, ?, 'queued', ?, ?)
                    """,
                    (job_id, program_id, created_at, profile),
                )
                row = self._fetch(connection, job_id)
        except sqlite3.IntegrityError as error:
            raise AnalysisJobBusyError(
                "已有分析任务正在排队或运行（每个程序同一时间一个）"
            ) from error
        return self._payload(row)

    def get(self, job_id: str) -> dict[str, str | None]:
        connection = self._connect()
        try:
            return self._payload(self._fetch(connection, job_id))
        finally:
            connection.close()

    def active(self, program_id: str | None = None) -> dict[str, str | None] | None:
        connection = self._connect()
        try:
            row = connection.execute(
                """
                SELECT * FROM analysis_jobs
                WHERE status IN ('queued', 'running', 'cancelling')
                  AND (? IS NULL OR program_id = ?)
                LIMIT 1
                """,
                (program_id, program_id),
            ).fetchone()
            return None if row is None else self._payload(row)
        finally:
            connection.close()

    def list_jobs(
        self, program_id: str | None = None, limit: int = 20
    ) -> list[dict[str, str | None]]:
        bounded = max(1, min(int(limit), 100))
        connection = self._connect()
        try:
            rows = connection.execute(
                """
                SELECT * FROM analysis_jobs
                WHERE (? IS NULL OR program_id = ?)
                ORDER BY
                    CASE WHEN status IN ('queued', 'running', 'cancelling') THEN 0 ELSE 1 END,
                    created_at DESC
                LIMIT ?
                """,
                (program_id, program_id, bounded),
            ).fetchall()
            return [self._payload(row) for row in rows]
        finally:
            connection.close()

    def transition(
        self,
        job_id: str,
        target: str,
        *,
        cancel_reason: str | None = None,
        error: str | None = None,
        log_tail: str | None = None,
    ) -> dict[str, str | None]:
        with self._transaction() as connection:
            row = self._fetch(connection, job_id)
            current = str(row["status"])
            self._validate_transition(current, target)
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
        return self._payload(row)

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
        expected_statuses = frozenset(expected)
        for status in expected_statuses:
            self._validate_transition(status, target)
        with self._transaction() as connection:
            row = self._fetch(connection, job_id)
            if row["status"] not in expected_statuses:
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
        return self._payload(row)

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
                started_at = CASE
                    WHEN ? = 'running' THEN COALESCE(started_at, ?)
                    ELSE started_at
                END,
                finished_at = CASE
                    WHEN ? IN ('completed', 'failed', 'cancelled', 'interrupted') THEN ?
                    ELSE finished_at
                END,
                cancel_reason = COALESCE(?, cancel_reason),
                error = ?,
                log_tail = COALESCE(?, log_tail)
            WHERE analysis_job_id = ?
            """,
            (target, target, now, target, now, cancel_reason, error, log_tail, job_id),
        )
        return self._fetch(connection, job_id)

    def mark_interrupted(self) -> None:
        with self._transaction() as connection:
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = 'interrupted', finished_at = ?
                WHERE status IN ('queued', 'running', 'cancelling')
                """,
                (self._clock(),),
            )
            self._prune(connection)

    @staticmethod
    def _prune(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            DELETE FROM analysis_jobs
            WHERE analysis_job_id IN (
                SELECT analysis_job_id
                FROM analysis_jobs
                WHERE status IN ('completed', 'failed', 'cancelled', 'interrupted')
                ORDER BY finished_at DESC, created_at DESC
                LIMIT -1 OFFSET 100
            )
            """
        )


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
        self._plans: dict[str, AnalysisPlan | None] = {}
        self._monitors: dict[str, Any] = {}
        self._worker_threads: dict[str, Any] = {}
        self._last_progress_at: dict[str, tuple[str, float]] = {}
        self._last_stage: dict[str, str] = {}
        self._stage_timings: dict[str, dict[str, float]] = {}
        self._active_stage_started: dict[str, tuple[str, float]] = {}
        self._timeouts: dict[str, int] = {}
        self._finalizing: set[str] = set()
        self._closing_programs: set[str] = set()
        self._shutdown = False

    def _update_active_jobs_gauge_locked(self) -> None:
        obs = self._observability
        if obs is None:
            return
        setter = getattr(obs, "set_active_analysis_jobs", None)
        if callable(setter):
            try:
                setter(len(self._cancel_requested))
            except Exception:
                pass

    @staticmethod
    def _normalize_stage_bucket(stage: str) -> str:
        # 聚合带具体地址/函数名的动态阶段，保留 _last_stage 原文用于卡死定位。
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
                    job_id,
                    {"queued"},
                    "failed",
                    error="scheduling_failed",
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
            active = self.journal.active(program_id)
            if active is not None:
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
        if active is not None:
            job_id = str(active["analysis_job_id"])
            details = [f"analysis_job_id={job_id}", f"状态 {active['status']}"]
            with self._lock:
                monitor = self._monitors.get(job_id)
            if monitor is not None:
                try:
                    msg = str(monitor.getMessage() or "").strip()
                    if msg:
                        details.append(f"阶段 {msg[:60]}")
                except Exception:
                    pass
            started = active.get("started_at")
            if started is not None:
                try:
                    elapsed = round(
                        (datetime.now(UTC) - datetime.fromisoformat(str(started))).total_seconds(),
                        1,
                    )
                    details.append(f"已耗时 {elapsed}s")
                except Exception:
                    pass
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
        with self._lock:
            job["last_stage"] = self._last_stage.get(job_id)
            last_prog = self._last_progress_at.get(job_id)
        if job["status"] not in {"running", "cancelling"}:
            with self._lock:
                job["stage_timings"] = self._top_stage_timings_locked(job_id, monotonic())
            return job
        with self._lock:
            monitor = self._monitors.get(job_id)
        started = job["started_at"]
        elapsed = (
            None
            if started is None
            else round(
                (datetime.now(UTC) - datetime.fromisoformat(str(started))).total_seconds(), 1
            )
        )
        progress: dict[str, Any] = {
            "message": None,
            "progress": None,
            "maximum": None,
            "elapsed_seconds": elapsed,
            "rate_per_sec": None,
            "eta_seconds": None,
            "last_progress_at": None if last_prog is None else last_prog[0],
            "stalled_seconds": (
                None if last_prog is None else round(max(0.0, monotonic() - last_prog[1]), 1)
            ),
        }
        if monitor is not None:
            try:
                msg_text = str(monitor.getMessage())
                progress["message"] = msg_text
                if msg_text:
                    with self._lock:
                        self._record_stage_sample_locked(job_id, msg_text, monotonic())
                        job["last_stage"] = self._last_stage.get(job_id)
                prog_val = int(monitor.getProgress())
                max_val = int(monitor.getMaximum())
                progress["progress"] = prog_val
                progress["maximum"] = max_val
                if elapsed is not None and elapsed > 0 and prog_val > 0:
                    rate = round(prog_val / elapsed, 2)
                    progress["rate_per_sec"] = rate
                    if max_val > prog_val and rate > 0:
                        progress["eta_seconds"] = round((max_val - prog_val) / rate, 1)
            except Exception:
                pass
        job["progress"] = progress
        with self._lock:
            job["stage_timings"] = self._top_stage_timings_locked(job_id, monotonic())
        return job

    def status(self, job_id: str) -> dict[str, Any]:
        """任务状态加运行中的实时进度（含速率与预估剩余时间）。"""

        job: dict[str, Any] = dict(self.journal.get(job_id))
        return self._attach_live_progress(job)

    def list_status(
        self, program_id: str | None = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        """列出活跃及近期分析任务（运行中任务自动附带实时进度）。"""

        return [
            self._attach_live_progress(dict(item))
            for item in self.journal.list_jobs(program_id=program_id, limit=limit)
        ]

    @staticmethod
    def _interrupt_worker(worker_thread: Any) -> None:
        if worker_thread is None:
            return
        interrupt = getattr(worker_thread, "interrupt", None)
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
                requested = self._cancel_requested.setdefault(job_id, Event())
                requested.set()
                effective_reason = self._cancel_reasons.setdefault(job_id, reason)
                monitor = self._monitors.get(job_id)
                worker_thread = self._worker_threads.get(job_id)
            if status == "queued":
                result = self.journal.try_transition(
                    job_id,
                    {"queued"},
                    "cancelled",
                    cancel_reason=effective_reason,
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
                # 重复 cancel 或显式 force=True 时尝试中断卡住的 Java 工作线程。
                self._interrupt_worker(worker_thread)
                return job
            if status == "running":
                result = self.journal.try_transition(
                    job_id,
                    {"running"},
                    "cancelling",
                    cancel_reason=effective_reason,
                )
                if monitor is not None and result["status"] == "cancelling":
                    monitor.cancel()
                if force and result["status"] == "cancelling":
                    self._interrupt_worker(worker_thread)
                if result["status"] == "cancelling":
                    return result
                if result["status"] in TERMINAL_STATUSES:
                    self._forget_if_terminal(job_id, result)
                    return result

    def publish_monitor(self, job_id: str, monitor: Any) -> None:
        initial_msg = ""
        try:
            initial_msg = str(monitor.getMessage() or "")
        except Exception:
            initial_msg = ""
        with self._lock:
            self._monitors[job_id] = monitor
            if initial_msg:
                self._record_stage_sample_locked(job_id, initial_msg, monotonic())
            requested = self._cancel_requested.setdefault(job_id, Event())
            if requested.is_set():
                monitor.cancel()

    def _analysis_weight(self, program_id: str) -> int:
        size_bytes: int | None = None
        for attr in ("executable_code_bytes", "binary_size_bytes"):
            getter = getattr(self.workspace, attr, None)
            if not callable(getter):
                continue
            try:
                raw = getter(program_id)
                if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
                    size_bytes = raw
                    break
            except Exception:
                continue
        if size_bytes is None:
            return 1
        return WeightedAnalysisSemaphore.weight_for_size(size_bytes)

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
            # 等待该程序上正在进行的工具调用结束；状态保持 queued，取消仍然即时生效。
            with self.program_locks.hold(program_id):
                self._run_holding_program(job_id, program_id)

    def _start_stall_watchdog(
        self,
        job_id: str,
        program_id: str,
        stop_event: Event,
    ) -> Thread | None:
        stall_timeout = self._stall_timeout_seconds
        if stall_timeout <= 0:
            return None
        poll_interval = min(self._stall_poll_interval_seconds, max(0.05, stall_timeout / 4.0))

        def _watch() -> None:
            last_signature: tuple[str, int, int] | None = None
            last_change_at = monotonic()
            while not stop_event.wait(poll_interval):
                with self._lock:
                    monitor = self._monitors.get(job_id)
                if monitor is None:
                    last_signature = None
                    last_change_at = monotonic()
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
                if last_signature is None or sig != last_signature:
                    last_signature = sig
                    last_change_at = now
                    with self._lock:
                        self._last_progress_at[job_id] = (_now(), now)
                        if sig[0]:
                            self._record_stage_sample_locked(job_id, sig[0], now)
                    continue
                stalled_for = now - last_change_at
                # 无进度条的分析阶段（如 Shared Return Calls 全程 0/1）不会更新 progress，
                # 仅在正常阈值 >= 60s（生产模式，非短超时单元测试）时放大到至少 5400s 避免误杀。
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

        thread = Thread(
            target=_watch,
            name=f"ghidra-stall-watchdog-{job_id[:8]}",
            daemon=True,
        )
        thread.start()
        return thread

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
                watchdog = Timer(timeout_seconds, lambda: self.cancel(job_id, force=True))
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

            api = self.workspace.get(program_id)
            program = api.getCurrentProgram()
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
                                    self._record_stage_sample_locked(
                                        job_id, final_msg, monotonic()
                                    )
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
                job_id,
                {"running", "cancelling"},
                "failed",
                error=error,
                log_tail=_failure_tail(exc),
            )
        except Exception as exc:
            error = "analysis_failed" if phase == "analysis" else "persistence_failed"
            _LOGGER.exception(
                "Analysis job %s (program=%s) failed during %s",
                job_id,
                program_id,
                phase,
            )
            result = self.journal.try_transition(
                job_id,
                {"running", "cancelling"},
                "failed",
                error=error,
                log_tail=_failure_tail(exc),
            )
        finally:
            stall_stop.set()
            if watchdog is not None:
                watchdog.cancel()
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
            obs = self._observability
            if obs is not None:
                setter = getattr(obs, "set_active_analysis_jobs", None)
                if callable(setter):
                    try:
                        setter(0)
                    except Exception:
                        pass

    def _forget_if_terminal(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] not in TERMINAL_STATUSES:
            return
        with self._lock:
            self._forget_if_terminal_locked(job_id, job)

    def _forget_if_terminal_locked(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] not in TERMINAL_STATUSES:
            return
        self._monitors.pop(job_id, None)
        self._cancel_requested.pop(job_id, None)
        self._cancel_reasons.pop(job_id, None)
        self._last_progress_at.pop(job_id, None)
        self._active_stage_started.pop(job_id, None)
        self._plans.pop(job_id, None)
        self._finalizing.discard(job_id)
        if len(self._stage_timings) > 200:
            oldest_key = next(iter(self._stage_timings))
            if oldest_key != job_id:
                self._stage_timings.pop(oldest_key, None)
        self._update_active_jobs_gauge_locked()
