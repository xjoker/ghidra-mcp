"""持久化异步分析任务状态，不跨线程持有 Ghidra 对象。"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from contextlib import closing, contextmanager, nullcontext, suppress
from datetime import UTC, datetime
import inspect
import logging
import os
from pathlib import Path
import re
import sqlite3
from threading import Condition, Event, RLock, Thread, Timer
from time import monotonic
from types import SimpleNamespace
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
CLIENT_CANCEL_REASON, STALL_CANCEL_REASON = "client_requested", "analysis_stalled"
DEFAULT_STALL_TIMEOUT_SECONDS, INDETERMINATE_STALL_MIN_SECONDS, DEFAULT_STALL_POLL_INTERVAL_SECONDS = 1800.0, 5400.0, 30.0
MAX_LOG_TAIL_CHARS = 8000
_CONTROL_CHARACTERS, _FS_PATH = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]"), re.compile(r"(?:[A-Za-z]:\\|/(?!\s))[^\s'\"`<>|,:;)]+")
_LOGGER = logging.getLogger(__name__)
_JOB_FIELDS = ("analysis_job_id", "program_id", "status", "created_at", "started_at", "finished_at", "cancel_reason", "error", "log_tail", "profile")
_TRANSITIONS = {
    "queued": frozenset({"running", "failed", "cancelled", "interrupted"}),
    "running": frozenset({"cancelling", "completed", "failed", "cancelled", "interrupted"}),
    "cancelling": frozenset({"cancelled", "failed", "interrupted"}),
    "completed": frozenset(), "failed": frozenset(), "cancelled": frozenset(), "interrupted": frozenset(),
}

def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
def _log_tail(log: object) -> str | None:
    return _CONTROL_CHARACTERS.sub("", log)[-MAX_LOG_TAIL_CHARS:] if (isinstance(log, str) and log) else None
def _failure_tail(exc: BaseException) -> str | None:
    msg = _FS_PATH.sub("<path>", str(exc).strip())
    return _log_tail(f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__)
def _append_log(base: str | None, extra: str | None) -> str | None:
    return base if not extra else (extra if not base else f"{base}\n{extra}")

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
        mgr = AutoAnalysisManager.getAnalysisManager(program)
        text = None if mgr is None else mgr.getTaskTimesString()
    except Exception:
        return None
    return str(text).strip() or None if text else None

def _save_workspace(workspace: _Workspace, program_id: str, *, preserve_memory_mirror: bool = True, preserve_search_index: bool = False) -> None:
    kwargs = {"preserve_memory_mirror": preserve_memory_mirror, **({"preserve_search_index": True} if preserve_search_index else {})}
    params = inspect.signature(workspace.save).parameters
    accepts_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    workspace.save(program_id, **(kwargs if accepts_kw else {k: v for k, v in kwargs.items() if k in params}))

class AnalysisJobError(RuntimeError): ...
class AnalysisJobBusyError(AnalysisJobError): ...
class AnalysisJobNotFoundError(AnalysisJobError): ...
class InvalidJobTransition(AnalysisJobError): ...
class AnalysisJobShutdownError(AnalysisJobError): ...
class ProgramBusyError(AnalysisJobError): ...

class _Workspace(Protocol):
    runtime: Any
    def contains(self, program_id: str) -> bool: ...
    def get(self, program_id: str) -> Any: ...
    def save(self, program_id: str, *, preserve_search_index: bool = False, preserve_memory_mirror: bool = False) -> None: ...

class AnalysisJobJournal:
    """用短连接 SQLite 事务保存任务元数据。"""
    def __init__(self, path: Path, *, clock: Callable[[], str] = _now) -> None:
        if not isinstance(path, Path):
            raise TypeError("analysis job journal 必须显式传入 pathlib.Path")
        self.path, self._clock, self._write_lock, self._cache_lock = path, clock, RLock(), RLock()
        self._cache: dict[str, dict[str, str | None]] = {}
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn
    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
    def _mark_active_interrupted_on(self, conn: sqlite3.Connection) -> None:
        conn.execute("UPDATE analysis_jobs SET status = 'interrupted', finished_at = ? WHERE status IN ('queued', 'running', 'cancelling')", (self._clock(),))
        self._prune(conn)
    def _initialize(self) -> None:
        with self._write_lock:
            with closing(self._connect()) as conn:
                conn.execute("PRAGMA journal_mode = WAL")
            with self._transaction() as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS analysis_jobs (analysis_job_id TEXT PRIMARY KEY, program_id TEXT NOT NULL, "
                    "status TEXT NOT NULL CHECK (status IN ('queued','running','cancelling','completed','failed','cancelled','interrupted')), "
                    "created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, cancel_reason TEXT, error TEXT, log_tail TEXT, profile TEXT)"
                )
                cols = {row[1] for row in conn.execute("PRAGMA table_info(analysis_jobs)")}
                for col in ("log_tail", "profile"):
                    if col not in cols:
                        conn.execute(f"ALTER TABLE analysis_jobs ADD COLUMN {col} TEXT")
                conn.execute("DROP INDEX IF EXISTS analysis_jobs_one_active")
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS analysis_jobs_one_active_per_program ON analysis_jobs (program_id) WHERE status IN ('queued', 'running', 'cancelling')")
                self._mark_active_interrupted_on(conn)
                snapshot = {str(r["analysis_job_id"]): self._payload(r) for r in conn.execute("SELECT * FROM analysis_jobs").fetchall()}
            with self._cache_lock:
                self._cache = snapshot
    def _cache_put(self, payload: dict[str, str | None], *, prune: bool = False) -> None:
        with self._cache_lock:
            self._cache[str(payload["analysis_job_id"])] = dict(payload)
            if prune and len(term := [it for it in self._cache.values() if it["status"] in TERMINAL_STATUSES]) > 100:
                term.sort(key=lambda it: (it["finished_at"] or "", it["created_at"] or ""), reverse=True)
                for stale in term[100:]:
                    self._cache.pop(str(stale["analysis_job_id"]), None)
    @staticmethod
    def _payload(row: sqlite3.Row) -> dict[str, str | None]:
        return {field: row[field] for field in _JOB_FIELDS}
    @staticmethod
    def _fetch(conn: sqlite3.Connection, job_id: str) -> sqlite3.Row:
        if (row := conn.execute("SELECT * FROM analysis_jobs WHERE analysis_job_id = ?", (job_id,)).fetchone()) is None:
            raise AnalysisJobNotFoundError(f"分析任务不存在：{job_id}")
        return row
    def create(self, program_id: str, profile: str | None = None) -> dict[str, str | None]:
        job_id = uuid4().hex
        with self._write_lock:
            try:
                with self._transaction() as conn:
                    conn.execute("INSERT INTO analysis_jobs (analysis_job_id, program_id, status, created_at, profile) VALUES (?, ?, 'queued', ?, ?)", (job_id, program_id, self._clock(), profile))
                    payload = self._payload(self._fetch(conn, job_id))
            except sqlite3.IntegrityError as error:
                raise AnalysisJobBusyError("已有分析任务正在排队或运行（每个程序同一时间一个）") from error
            self._cache_put(payload)
            return dict(payload)
    def get(self, job_id: str) -> dict[str, str | None]:
        with self._cache_lock:
            if (cached := self._cache.get(job_id)) is None:
                raise AnalysisJobNotFoundError(f"分析任务不存在：{job_id}")
            return dict(cached)
    def active(self, program_id: str | None = None) -> dict[str, str | None] | None:
        with self._cache_lock:
            return next((dict(it) for it in self._cache.values() if it["status"] in ACTIVE_STATUSES and (program_id is None or it["program_id"] == program_id)), None)
    def list_jobs(self, program_id: str | None = None, limit: int = 20) -> list[dict[str, str | None]]:
        bounded = max(1, min(int(limit), 100))
        with self._cache_lock:
            items = [dict(it) for it in self._cache.values() if program_id is None or it["program_id"] == program_id]
        return sorted(items, key=lambda it: (it["status"] in ACTIVE_STATUSES, it["created_at"] or ""), reverse=True)[:bounded]
    def _apply_transition(self, job_id: str, target: str, *, expected: frozenset[str] | None, cancel_reason: str | None, error: str | None, log_tail: str | None) -> dict[str, str | None]:
        if expected is not None:
            for st in expected:
                self._validate_transition(st, target)
        with self._write_lock:
            with self._transaction() as conn:
                row = self._fetch(conn, job_id)
                if expected is None:
                    self._validate_transition(str(row["status"]), target)
                elif row["status"] not in expected:
                    return self._payload(row)
                now = self._clock()
                conn.execute(
                    "UPDATE analysis_jobs SET status = ?, started_at = CASE WHEN ? = 'running' THEN COALESCE(started_at, ?) ELSE started_at END, "
                    "finished_at = CASE WHEN ? IN ('completed', 'failed', 'cancelled', 'interrupted') THEN ? ELSE finished_at END, "
                    "cancel_reason = COALESCE(?, cancel_reason), error = ?, log_tail = COALESCE(?, log_tail) WHERE analysis_job_id = ?",
                    (target, target, now, target, now, cancel_reason, error, log_tail, job_id),
                )
                row = self._fetch(conn, job_id)
                if target in TERMINAL_STATUSES:
                    self._prune(conn)
            payload = self._payload(row)
            self._cache_put(payload, prune=(target in TERMINAL_STATUSES))
            return dict(payload)
    def transition(self, job_id: str, target: str, *, cancel_reason: str | None = None, error: str | None = None, log_tail: str | None = None) -> dict[str, str | None]:
        return self._apply_transition(job_id, target, expected=None, cancel_reason=cancel_reason, error=error, log_tail=log_tail)
    def try_transition(self, job_id: str, expected: Iterable[str], target: str, *, cancel_reason: str | None = None, error: str | None = None, log_tail: str | None = None) -> dict[str, str | None]:
        return self._apply_transition(job_id, target, expected=frozenset(expected), cancel_reason=cancel_reason, error=error, log_tail=log_tail)
    @staticmethod
    def _validate_transition(current: str, target: str) -> None:
        if current not in ALL_STATUSES or target not in ALL_STATUSES:
            raise InvalidJobTransition(f"未知分析任务状态：{current} -> {target}")
        if target not in _TRANSITIONS[current]:
            raise InvalidJobTransition(f"不允许分析任务状态转换：{current} -> {target}")
    def mark_interrupted(self) -> None:
        with self._write_lock:
            with self._transaction() as conn:
                self._mark_active_interrupted_on(conn)
                snapshot = {str(r["analysis_job_id"]): self._payload(r) for r in conn.execute("SELECT * FROM analysis_jobs").fetchall()}
            with self._cache_lock:
                self._cache = snapshot
    @staticmethod
    def _prune(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM analysis_jobs WHERE analysis_job_id IN (SELECT analysis_job_id FROM analysis_jobs WHERE status IN ('completed', 'failed', 'cancelled', 'interrupted') ORDER BY finished_at DESC, created_at DESC LIMIT -1 OFFSET 100)")

class _MonitorSampler:
    def __init__(self) -> None:
        self._cond, self._requested_gen, self._completed_gen, self._sampling, self._stopped, self._sampling_started_at = Condition(), 0, 0, False, False, 0.0
    def request_refresh(self, timeout: float = 0.05) -> None:
        deadline = monotonic() + timeout
        with self._cond:
            if self._stopped or (self._sampling and (monotonic() - self._sampling_started_at) >= timeout):
                return
            self._requested_gen += 1
            target = self._requested_gen
            self._cond.notify_all()
            while self._completed_gen < target and not self._stopped:
                if (rem := deadline - monotonic()) <= 0:
                    return
                self._cond.wait(timeout=rem)
    def wait_for_next_sample(self, poll_interval: float, stop_event: Event) -> int | None:
        deadline = monotonic() + poll_interval
        with self._cond:
            while not self._stopped and not stop_event.is_set():
                if self._requested_gen > self._completed_gen or (rem := deadline - monotonic()) <= 0:
                    self._sampling, self._sampling_started_at = True, monotonic()
                    return self._requested_gen
                self._cond.wait(timeout=rem)
            return None
    def finish_sample(self, sample_gen: int) -> None:
        with self._cond:
            self._sampling, self._completed_gen = False, max(self._completed_gen, sample_gen)
            self._cond.notify_all()
    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()

class AnalysisJobManager:
    """控制任务状态；只有 ``run`` 会在分析线程里、持有该程序回合时触碰程序。"""
    def __init__(
        self, journal: AnalysisJobJournal, workspace: _Workspace, program_locks: ProgramLocks | None = None,
        weight_semaphore: WeightedAnalysisSemaphore | None = None, *, stall_timeout_seconds: float | None = None,
        stall_poll_interval_seconds: float = DEFAULT_STALL_POLL_INTERVAL_SECONDS, observability: Any | None = None,
    ) -> None:
        self.journal, self.workspace, self.program_locks = journal, workspace, program_locks or ProgramLocks()
        self.weight_semaphore, self._observability = weight_semaphore, observability
        if stall_timeout_seconds is None:
            stall_timeout_seconds = DEFAULT_STALL_TIMEOUT_SECONDS
            if raw := os.environ.get("GHIDRA_MCP_ANALYSIS_STALL_SECONDS", "").strip():
                with suppress(ValueError):
                    stall_timeout_seconds = max(0.0, float(raw))
        self._stall_timeout_seconds, self._stall_poll_interval_seconds = max(0.0, float(stall_timeout_seconds)), max(0.05, float(stall_poll_interval_seconds))
        self._lock, self._shutdown = RLock(), False
        self._cancel_requested, self._cancel_reasons, self._plans = {}, {}, {}
        self._monitors, self._samplers, self._worker_threads = {}, {}, {}
        self._last_progress_at, self._progress_snapshots, self._last_stage = {}, {}, {}
        self._stage_timings, self._active_stage_started, self._timeouts = {}, {}, {}
        self._force_cancelled, self._finalizing, self._closing_programs = set(), set(), set()
    def _update_gauge_locked(self, count: int | None = None) -> None:
        if callable(setter := getattr(self._observability, "set_active_analysis_jobs", None)):
            with suppress(Exception):
                setter(len(self._cancel_requested) if count is None else count)
    def _record_stage_sample_locked(self, job_id: str, stage: str, now: float) -> None:
        if not (raw := stage.strip()) or raw in {"None", "null"}:
            return
        self._last_stage[job_id] = raw
        bucket = raw.split(" : ", 1)[0].strip() if " : " in raw else raw
        for pfx in ("Decompiling ", "Function "):
            if bucket.startswith(pfx):
                bucket = pfx.strip()
                break
        timings = self._stage_timings.setdefault(job_id, {})
        if (prev := self._active_stage_started.get(job_id)) is None:
            self._active_stage_started[job_id] = (bucket, now)
            timings.setdefault(bucket, 0.0)
        elif bucket != prev[0]:
            timings[prev[0]] = timings.get(prev[0], 0.0) + max(0.0, now - prev[1])
            timings.setdefault(bucket, 0.0)
            self._active_stage_started[job_id] = (bucket, now)
    def _top_stage_timings_locked(self, job_id: str, now: float, *, finalize: bool = False, limit: int = 10) -> dict[str, float]:
        prev = self._active_stage_started.pop(job_id, None) if finalize else self._active_stage_started.get(job_id)
        if finalize and prev is not None:
            t = self._stage_timings.setdefault(job_id, {})
            t[prev[0]] = t.get(prev[0], 0.0) + max(0.0, now - prev[1])
            prev = None
        if not (raw := self._stage_timings.get(job_id)) and prev is None:
            return {}
        combined = dict(raw) if raw else {}
        if prev is not None:
            combined[prev[0]] = combined.get(prev[0], 0.0) + max(0.0, now - prev[1])
        return {s: round(d, 3) for s, d in sorted(combined.items(), key=lambda it: it[1], reverse=True)[:limit]}
    def create(self, program_id: str, plan: AnalysisPlan | None = None) -> dict[str, str | None]:
        with self._lock:
            return self._create_locked(program_id, plan)
    def create_and_submit(self, program_id: str, submit: Callable[[str], object], plan: AnalysisPlan | None = None, *, timeout_seconds: int | None = None) -> dict[str, str | None]:
        with self._lock:
            job = self._create_locked(program_id, plan)
            job_id = str(job["analysis_job_id"])
            if timeout_seconds and timeout_seconds > 0:
                self._timeouts[job_id] = int(timeout_seconds)
            cp = getattr(self.workspace, "cancel_prewarm", None)
            if not callable(cp):
                cp = getattr(self.workspace, "_invoke_prewarm_cancel", None)
            if callable(cp):
                try:
                    cp(program_id)
                except Exception:
                    _LOGGER.warning("提交分析任务前取消程序 %s 后台预热失败", program_id, exc_info=True)
            try:
                submit(job_id)
            except BaseException:
                self._timeouts.pop(job_id, None)
                self._forget_if_terminal_locked(job_id, self.journal.try_transition(job_id, {"queued"}, "failed", error="scheduling_failed"))
                raise
            return job
    def _create_locked(self, program_id: str, plan: AnalysisPlan | None = None) -> dict[str, str | None]:
        if self._shutdown:
            raise AnalysisJobShutdownError("服务正在关闭，不能创建分析任务")
        if program_id in self._closing_programs:
            raise AnalysisJobBusyError("程序正在关闭，不能创建分析任务")
        if not self.workspace.contains(program_id):
            raise WorkspaceError(f"程序会话不存在：{program_id}")
        job = self.journal.create(program_id, None if plan is None else plan.label)
        job_id = str(job["analysis_job_id"])
        self._cancel_requested[job_id], self._plans[job_id], self._stage_timings[job_id] = Event(), plan, {}
        self._update_gauge_locked()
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
        if (active := self.journal.active(program_id)) is None:
            return
        job_id = str(active["analysis_job_id"])
        details = [f"analysis_job_id={job_id}", f"状态 {active['status']}"]
        with self._lock:
            snap, last_stage = self._progress_snapshots.get(job_id), self._last_stage.get(job_id)
        if msg := str((snap[0] if snap is not None else last_stage) or "").strip():
            details.append(f"阶段 {msg[:60]}")
        if (elapsed := _elapsed_seconds(active.get("started_at"))) is not None:
            details.append(f"已耗时 {elapsed}s")
        raise ProgramBusyError(f"program_busy：程序 {program_id} 正在分析（{'，'.join(details)}）；用 analysis_status 查看进度，或 analysis_cancel 取消；其他程序不受影响")
    def _attach_live_progress(self, job: dict[str, Any]) -> dict[str, Any]:
        cr, job_id, now = job.get("cancel_reason"), str(job["analysis_job_id"]), monotonic()
        job["progress"] = None
        job["kill_source"] = "stall_watchdog" if cr == STALL_CANCEL_REASON else ("client" if cr == CLIENT_CANCEL_REASON else ("timeout" if job.get("error") == "analysis_timeout" else None))
        with self._lock:
            job["last_stage"], last_prog, snap = self._last_stage.get(job_id), self._last_progress_at.get(job_id), self._progress_snapshots.get(job_id)
            job["stage_timings"] = self._top_stage_timings_locked(job_id, now)
        if job["status"] not in {"running", "cancelling"}:
            return job
        elapsed = _elapsed_seconds(job["started_at"])
        progress: dict[str, Any] = {
            "message": None, "progress": None, "maximum": None, "elapsed_seconds": elapsed, "rate_per_sec": None, "eta_seconds": None,
            "last_progress_at": None if last_prog is None else last_prog[0],
            "stalled_seconds": None if last_prog is None else round(max(0.0, now - last_prog[1]), 1),
        }
        if snap is not None:
            progress.update({"message": snap[0], "progress": snap[1], "maximum": snap[2]})
            if elapsed and elapsed > 0 and snap[1] and snap[1] > 0:
                rate = round(snap[1] / elapsed, 2)
                progress["rate_per_sec"] = rate
                if snap[2] is not None and snap[2] > snap[1] and rate > 0:
                    progress["eta_seconds"] = round((snap[2] - snap[1]) / rate, 1)
        job["progress"] = progress
        return job
    def status(self, job_id: str) -> dict[str, Any]:
        job = dict(self.journal.get(job_id))
        if job["status"] in {"running", "cancelling"}:
            with self._lock:
                sampler = self._samplers.get(job_id)
            if sampler is not None:
                sampler.request_refresh(timeout=0.05)
            job = dict(self.journal.get(job_id))
        return self._attach_live_progress(job)
    def list_status(self, program_id: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        return [self._attach_live_progress(dict(it)) for it in self.journal.list_jobs(program_id=program_id, limit=limit)]
    @staticmethod
    def _clear_jvm_thread_interrupt() -> None:
        with suppress(Exception):
            import jpype  # type: ignore[import-not-found]
            if jpype.isJVMStarted():
                jpype.JClass("java.lang.Thread").interrupted()

    def _signal_cancel_for_job(self, job_id: str, monitor: Any, worker_thread: Any) -> None:
        if monitor is not None:
            with suppress(Exception):
                monitor.cancel()
        if worker_thread is not None and callable(interrupt := getattr(worker_thread, "interrupt", None)):
            with self._lock:
                if self._worker_threads.get(job_id) is worker_thread:
                    with suppress(Exception):
                        interrupt()

    def cancel(self, job_id: str, *, force: bool = False, reason: str = CLIENT_CANCEL_REASON) -> dict[str, str | None]:
        while True:
            job = self.journal.get(job_id)
            if (status := job["status"]) in TERMINAL_STATUSES:
                self._forget_if_terminal(job_id, job)
                return job
            with self._lock:
                if job_id in self._finalizing:
                    return job
                self._cancel_requested.setdefault(job_id, Event()).set()
                if force:
                    self._force_cancelled.add(job_id)
                eff_reason = self._cancel_reasons.setdefault(job_id, reason)
                monitor, wt = self._monitors.get(job_id), self._worker_threads.get(job_id)
            if status == "queued":
                if (res := self.journal.try_transition(job_id, {"queued"}, "cancelled", cancel_reason=eff_reason))["status"] == "cancelled":
                    self._forget_if_terminal(job_id, res)
                    return res
            elif status == "cancelling":
                self._signal_cancel_for_job(job_id, monitor, wt)
                return job
            elif status == "running":
                res = self.journal.try_transition(job_id, {"running"}, "cancelling", cancel_reason=eff_reason)
                if res["status"] == "cancelling":
                    self._signal_cancel_for_job(job_id, monitor, wt)
                    return res
                if res["status"] in TERMINAL_STATUSES:
                    self._forget_if_terminal(job_id, res)
                    return res

    def publish_monitor(self, job_id: str, monitor: Any) -> None:
        msg_text = prog_val = max_val = None
        with suppress(Exception):
            msg_text = str(monitor.getMessage())
        with suppress(Exception):
            prog_val, max_val = int(monitor.getProgress()), int(monitor.getMaximum())
        with self._lock:
            self._monitors[job_id], self._progress_snapshots[job_id] = monitor, (msg_text, prog_val, max_val)
            if initial_msg := (msg_text or "").strip():
                self._record_stage_sample_locked(job_id, initial_msg, monotonic())
            if self._cancel_requested.setdefault(job_id, Event()).is_set():
                monitor.cancel()

    def _analysis_weight(self, program_id: str) -> int:
        for attr in ("executable_code_bytes", "binary_size_bytes"):
            if callable(getter := getattr(self.workspace, attr, None)):
                with suppress(Exception):
                    if isinstance(raw := getter(program_id), int) and not isinstance(raw, bool) and raw >= 0:
                        return WeightedAnalysisSemaphore.weight_for_size(raw)
        return 1

    def run(self, job_id: str) -> None:
        if (queued := self.journal.get(job_id))["status"] != "queued":
            self._forget_if_terminal(job_id, queued)
            return
        program_id = str(queued["program_id"])
        with (self.weight_semaphore.acquire(self._analysis_weight(program_id)) if self.weight_semaphore is not None else nullcontext()):
            if (cur := self.journal.get(job_id))["status"] != "queued":
                self._forget_if_terminal(job_id, cur)
                return
            with self.program_locks.hold(program_id):
                self._run_holding_program(job_id, program_id)

    def _start_stall_watchdog(self, job_id: str, program_id: str, stop_event: Event) -> Thread | None:
        stall_timeout = self._stall_timeout_seconds
        poll = min(self._stall_poll_interval_seconds, max(0.05, stall_timeout / 4.0) if stall_timeout > 0 else 0.5, 0.5)
        sampler = _MonitorSampler()
        with self._lock:
            self._samplers[job_id] = sampler
        def _watch() -> None:
            last_sig, last_change = None, monotonic()
            try:
                while (gen := sampler.wait_for_next_sample(poll, stop_event)) is not None:
                    try:
                        with self._lock:
                            monitor = self._monitors.get(job_id)
                        if monitor is None:
                            last_sig, last_change = None, monotonic()
                            continue
                        try:
                            sig = (str(monitor.getMessage() or ""), int(monitor.getProgress()), int(monitor.getMaximum()))
                        except Exception:
                            continue
                        now = monotonic()
                        with self._lock:
                            if self._monitors.get(job_id) is not monitor:
                                continue
                            self._progress_snapshots[job_id] = sig
                            if last_sig is None or sig != last_sig:
                                self._last_progress_at[job_id] = (_now(), now)
                                if sig[0]:
                                    self._record_stage_sample_locked(job_id, sig[0], now)
                    finally:
                        sampler.finish_sample(gen)
                    if last_sig is None or sig != last_sig:
                        last_sig, last_change = sig, now
                        continue
                    if stall_timeout <= 0:
                        continue
                    eff_limit = max(stall_timeout, INDETERMINATE_STALL_MIN_SECONDS) if (sig[2] <= 1 and stall_timeout >= 60.0) else stall_timeout
                    if (stalled_for := now - last_change) >= eff_limit:
                        _LOGGER.warning("Analysis job %s (program=%s) stalled for %.1fs at %r (%d/%d); forcing cancel to preserve partial progress", job_id, program_id, stalled_for, sig[0], sig[1], sig[2])
                        try:
                            self.cancel(job_id, force=True, reason=STALL_CANCEL_REASON)
                        except Exception:
                            _LOGGER.exception("Failed to force-cancel stalled analysis job %s", job_id)
                        return
            finally:
                sampler.stop()
                with self._lock:
                    if self._samplers.get(job_id) is sampler:
                        self._samplers.pop(job_id, None)
                with suppress(Exception):
                    import jpype  # type: ignore[import-not-found]
                    if jpype.isJVMStarted() and jpype.isThreadAttachedToJVM():
                        jpype.detachThreadFromJVM()
        thread = Thread(target=_watch, name=f"ghidra-stall-watchdog-{job_id[:8]}", daemon=True)
        thread.start()
        return thread

    def _try_arm64_parallel_const_refs(self, job_id: str, program_id: str, program: Any, requested: Event, timeout_seconds: int | None) -> str | None:
        if not analyzers.is_arm64_parallel_const_ref_supported(program):
            return None
        mirror_fn, xref_fn = getattr(self.workspace, "memory_mirror_path", None), getattr(self.workspace, "xref_cache_path", None)
        if not callable(mirror_fn) or not callable(xref_fn) or (m_raw := mirror_fn(program_id)) is None or (x_raw := xref_fn(program_id)) is None:
            return None
        mp, xp = Path(m_raw), Path(x_raw)
        if not (mp.is_file() and memory_cache._meta_path_for(mp).is_file()):
            mat = getattr(self.workspace.runtime, "_materialize_memory_mirror", None)
            if not callable(mat) or not mat(program, mp):
                return None
        pg = getattr(self.workspace.runtime, "pyghidra", None)
        if callable(tm := getattr(pg, "task_monitor", None) if pg is not None else None):
            monitor: Any = tm(timeout_seconds if (timeout_seconds and timeout_seconds > 0) else getattr(self.workspace.runtime, "analysis_timeout_seconds", 300))
        else:
            ev = Event()
            monitor = SimpleNamespace(cancel=ev.set, isCancelled=ev.is_set, getMessage=lambda: "Arm64ParallelConstRefEngine", getProgress=lambda: 0, getMaximum=lambda: 0)
        self.publish_monitor(job_id, monitor)
        try:
            if requested.is_set():
                monitor.cancel()
                raise AnalysisCancelled("自动分析已由客户端取消")
            log = analyzers.run_analyzer(program, BASIC_CONSTANT_REFERENCE_ANALYZER, None, monitor, mirror_bin_path=mp, xref_cache_path=xp)
        except BaseException:
            if requested.is_set():
                raise AnalysisCancelled("自动分析已由客户端取消") from None
            raise
        finally:
            with suppress(Exception):
                monitor.cancel()
        if requested.is_set():
            raise AnalysisCancelled("自动分析已由客户端取消")
        return log

    def _stop_sampler(self, job_id: str) -> None:
        with self._lock:
            sampler = self._samplers.pop(job_id, None)
        if sampler is not None:
            sampler.stop()
    def _stop_watchdogs(self, job_id: str, stall_stop: Event, watchdog: Timer | None) -> Any | None:
        stall_stop.set()
        self._stop_sampler(job_id)
        with self._lock:
            self._worker_threads.pop(job_id, None)
            monitor = self._monitors.pop(job_id, None)
        if watchdog is not None:
            watchdog.cancel()
        return monitor

    def _run_holding_program(self, job_id: str, program_id: str) -> None:
        if (job := self.journal.try_transition(job_id, {"queued"}, "running"))["status"] != "running":
            self._forget_if_terminal(job_id, job)
            return
        phase, result, analysis_log, partial_outcome = "persistence", job, None, None
        timeout_exc: TimeoutError | None = None
        watchdog: Timer | None = None
        stall_stop = Event()
        try:
            if callable(fp := getattr(self.workspace, "flush_pending_saves", None)):
                fp(program_id)
            phase = "analysis"
            with self._lock:
                requested, plan, timeout_seconds = self._cancel_requested.setdefault(job_id, Event()), self._plans.get(job_id), self._timeouts.pop(job_id, None)
            if timeout_seconds and timeout_seconds > 0:
                is_only = plan is not None and plan.only is not None
                watchdog = Timer(timeout_seconds, lambda: self.cancel(job_id, force=is_only))
                watchdog.daemon = True
                watchdog.start()
            self._start_stall_watchdog(job_id, program_id, stall_stop)
            with suppress(Exception):
                import jpype  # type: ignore[import-not-found]
                if jpype.isJVMStarted():
                    thread_cls = jpype.JClass("java.lang.Thread")
                    thread_cls.interrupted()
                    with self._lock:
                        self._worker_threads[job_id] = thread_cls.currentThread()
            preserve_idx = plan is not None and plan.only == BASIC_CONSTANT_REFERENCE_ANALYZER
            program = self.workspace.get(program_id).getCurrentProgram()
            if preserve_idx:
                try:
                    fast_log = self._try_arm64_parallel_const_refs(job_id, program_id, program, requested, timeout_seconds)
                finally:
                    if analyzers.is_arm64_parallel_const_ref_supported(program):
                        with self._lock:
                            self._monitors.pop(job_id, None)
                if fast_log is not None:
                    self._stop_watchdogs(job_id, stall_stop, watchdog)
                    self._clear_jvm_thread_interrupt()
                    with self._lock:
                        self._top_stage_timings_locked(job_id, monotonic(), finalize=True)
                    with self._finalize(job_id, requested):
                        result = self.journal.try_transition(job_id, {"running"}, "completed", log_tail=_log_tail(fast_log))
                    self._forget_if_terminal(job_id, result)
                    return

            def persist() -> None:
                nonlocal result
                _save_workspace(self.workspace, program_id, preserve_memory_mirror=True, preserve_search_index=preserve_idx)
                if callable(inv := getattr(self.workspace, "_invalidate_objc_caches", None)):
                    inv(program_id)
                if partial_outcome == "cancelled":
                    with self._lock:
                        cr = self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
                    result = self.journal.try_transition(job_id, {"running", "cancelling"}, "cancelled", cancel_reason=cr, log_tail=_log_tail(analysis_log))
                elif partial_outcome == "timeout":
                    base = _failure_tail(timeout_exc) if timeout_exc is not None else None
                    result = self.journal.try_transition(job_id, {"running", "cancelling"}, "failed", error="analysis_timeout", log_tail=_log_tail(_append_log(base, analysis_log)))
                else:
                    result = self.journal.try_transition(job_id, {"running"}, "completed", log_tail=_log_tail(analysis_log))

            with program_transaction(program, "Run analysis", persist=persist, finalize=lambda: self._finalize(job_id, requested, allow_cancelled=partial_outcome is not None)):
                try:
                    try:
                        analysis_log = self.workspace.runtime.analyze(
                            program, **({} if plan is None else {"plan": plan}),
                            publish_monitor=lambda m: self.publish_monitor(job_id, m), cancel_requested=requested.is_set,
                        )
                    finally:
                        monitor = self._stop_watchdogs(job_id, stall_stop, watchdog)
                        self._clear_jvm_thread_interrupt()
                        final_msg = ""
                        if monitor is not None:
                            with suppress(Exception):
                                final_msg = str(monitor.getMessage() or "")
                        with self._lock:
                            if final_msg:
                                self._record_stage_sample_locked(job_id, final_msg, monotonic())
                            final_stages = self._top_stage_timings_locked(job_id, monotonic(), finalize=True)
                        if final_stages:
                            _LOGGER.info("Analysis job %s (program=%s) stage_timings: %s", job_id, program_id, final_stages)
                    if requested.is_set():
                        raise AnalysisCancelled("自动分析已由客户端取消")
                except (AnalysisCancelled, TimeoutError) as exc:
                    if isinstance(exc, AnalysisCancelled):
                        with self._lock:
                            force_c, cr = job_id in self._force_cancelled, self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
                        if (plan is not None and plan.only is not None) or (force_c and cr != STALL_CANCEL_REASON):
                            raise
                        partial_outcome, analysis_log = "cancelled", _append_log(analysis_log, _capture_task_times(program))
                    else:
                        partial_outcome, timeout_exc, analysis_log = "timeout", exc, _capture_task_times(program)
                        _LOGGER.warning("Analysis job %s (program=%s) timed out during %s: %s", job_id, program_id, phase, exc)
                    if plan is not None and plan.profile is not None and hasattr(program, "getOptions"):
                        analyzers.record_plan(program, plan, partial=True)
                else:
                    analysis_log = _append_log(analysis_log, _capture_task_times(program))
                phase = "persistence"
        except AnalysisCancelled:
            with self._lock:
                cr = self._cancel_reasons.get(job_id, CLIENT_CANCEL_REASON)
            result = self.journal.try_transition(job_id, {"running", "cancelling"}, "cancelled", cancel_reason=cr, log_tail=_log_tail(analysis_log))
        except TimeoutError as exc:
            _LOGGER.warning("Analysis job %s (program=%s) timed out during %s: %s", job_id, program_id, phase, exc)
            result = self.journal.try_transition(job_id, {"running", "cancelling"}, "failed", error="analysis_timeout" if phase == "analysis" else "persistence_failed", log_tail=_failure_tail(exc))
        except Exception as exc:
            _LOGGER.exception("Analysis job %s (program=%s) failed during %s", job_id, program_id, phase)
            result = self.journal.try_transition(job_id, {"running", "cancelling"}, "failed", error="analysis_failed" if phase == "analysis" else "persistence_failed", log_tail=_failure_tail(exc))
        finally:
            self._stop_watchdogs(job_id, stall_stop, watchdog)
        self._forget_if_terminal(job_id, result)

    @contextmanager
    def _finalize(self, job_id: str, requested: Event, *, allow_cancelled: bool = False) -> Iterator[None]:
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
            self._update_gauge_locked()

    def request_shutdown(self) -> None:
        with self._lock:
            self._shutdown = True
            for req in self._cancel_requested.values():
                req.set()
            monitors = tuple(self._monitors.values())
        for monitor in monitors:
            monitor.cancel()
        self.journal.mark_interrupted()
        with self._lock:
            self._update_gauge_locked(0)

    def _forget_if_terminal(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] in TERMINAL_STATUSES:
            with self._lock:
                self._forget_if_terminal_locked(job_id, job)

    def _forget_if_terminal_locked(self, job_id: str, job: dict[str, str | None]) -> None:
        if job["status"] not in TERMINAL_STATUSES:
            return
        if (sampler := self._samplers.pop(job_id, None)) is not None:
            sampler.stop()
        for store in (self._monitors, self._cancel_requested, self._cancel_reasons, self._last_progress_at, self._progress_snapshots, self._active_stage_started, self._plans):
            store.pop(job_id, None)
        self._force_cancelled.discard(job_id)
        self._finalizing.discard(job_id)
        if len(self._stage_timings) > 200 and (oldest := next(iter(self._stage_timings))) != job_id:
            self._stage_timings.pop(oldest, None)
        self._update_gauge_locked()
