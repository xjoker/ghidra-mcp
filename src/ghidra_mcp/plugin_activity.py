"""Zero-disk-I/O, thread-safe in-memory activity tracker for optional plugins.

Provides real-time visibility into currently running and recently completed
plugin/sidecar tasks (Unidbg, SymExec, JADX/Delamain, DotNet, Triage) for the
WebUI ``/api/dashboard`` endpoint without touching the filesystem.
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import threading
import time
from typing import Any
import uuid

_DEFAULT_MAX_RECENT = 60
_DEFAULT_MAX_ACTIVE = 256
_MAX_TEXT_CHARS = 160
_MAX_LABEL_CHARS = 64


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sanitize_activity_text(value: Any, *, max_chars: int = _MAX_TEXT_CHARS) -> str:
    """Coerce *value* to a single-line string truncated safely to ``<= max_chars``."""

    if value is None:
        return ""
    text = " ".join(str(value).split())
    if not text:
        return ""
    limit = max(1, int(max_chars))
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def compact_basename(path: Any, *, max_chars: int = 96) -> str:
    """Extract only the final filename segment from a POSIX/Windows path."""

    if path is None:
        return ""
    raw = str(path).strip()
    if not raw:
        return ""
    cleaned = raw.replace("\\", "/").rstrip("/")
    if not cleaned:
        return ""
    base = cleaned.rsplit("/", 1)[-1]
    return sanitize_activity_text(base, max_chars=max_chars)


def current_activity_client_name() -> str:
    """Best-effort read of ``client_name`` from ``audit_log.current_audit_context()``."""

    try:
        from .audit_log import current_audit_context

        ctx = current_audit_context()
    except Exception:
        return ""
    if not isinstance(ctx, dict):
        return ""
    raw = ctx.get("client_name")
    if isinstance(raw, str) and raw.strip():
        return sanitize_activity_text(raw, max_chars=_MAX_LABEL_CHARS)
    return ""


@dataclass(slots=True)
class _ActiveTask:
    task_id: str
    plugin: str
    worker: str
    action: str
    target: str
    client_name: str
    started_at: str
    started_monotonic: float
    seq: int


class PluginTaskHandle:
    """Mutable handle yielded by :meth:`PluginActivityTracker.track`."""

    __slots__ = ("_tracker", "task_id", "status", "summary", "error", "_finished")

    def __init__(self, tracker: PluginActivityTracker, task_id: str) -> None:
        self._tracker = tracker
        self.task_id = task_id
        self.status: str = "ok"
        self.summary: str = ""
        self.error: str = ""
        self._finished: bool = False

    def update_worker(self, worker: str) -> None:
        if not self._finished:
            self._tracker.update_worker(self.task_id, worker)

    def update_target(self, target: str) -> None:
        if not self._finished:
            self._tracker.update_target(self.task_id, target)

    def set_outcome(
        self,
        *,
        status: str = "ok",
        summary: str = "",
        error: str = "",
    ) -> None:
        self.status = status
        self.summary = summary
        self.error = error

    def finish(
        self,
        *,
        status: str | None = None,
        summary: str | None = None,
        error: str | None = None,
    ) -> None:
        if self._finished:
            return
        self._finished = True
        self._tracker.finish(
            self.task_id,
            status=self.status if status is None else status,
            summary=self.summary if summary is None else summary,
            error=self.error if error is None else error,
        )


class PluginActivityTracker:
    """Thread-safe in-memory tracker for live and recently completed plugin tasks."""

    def __init__(
        self,
        max_recent: int = _DEFAULT_MAX_RECENT,
        *,
        max_active: int = _DEFAULT_MAX_ACTIVE,
    ) -> None:
        self._max_recent = max(1, int(max_recent))
        self._max_active = max(1, int(max_active))
        self._lock = threading.RLock()
        self._active: dict[str, _ActiveTask] = {}
        self._recent: deque[dict[str, Any]] = deque(maxlen=self._max_recent)
        self._seq = 0

    def start(
        self,
        plugin: str,
        action: str,
        *,
        target: str = "",
        worker: str = "",
        client_name: str = "",
    ) -> str:
        """Register an in-flight plugin task and return its short ``task_id``."""

        resolved_client = (
            sanitize_activity_text(client_name, max_chars=_MAX_LABEL_CHARS)
            if isinstance(client_name, str) and client_name.strip()
            else current_activity_client_name()
        )
        clean_plugin = sanitize_activity_text(plugin, max_chars=_MAX_LABEL_CHARS).lower()
        clean_action = sanitize_activity_text(action, max_chars=_MAX_LABEL_CHARS)
        clean_worker = sanitize_activity_text(worker, max_chars=_MAX_LABEL_CHARS)
        clean_target = sanitize_activity_text(target, max_chars=_MAX_TEXT_CHARS)

        task_id = uuid.uuid4().hex[:12]
        started_monotonic = time.monotonic()
        started_at = _now_iso()

        with self._lock:
            self._seq += 1
            while len(self._active) >= self._max_active:
                oldest_key = next(iter(self._active))
                self._active.pop(oldest_key, None)
            self._active[task_id] = _ActiveTask(
                task_id=task_id,
                plugin=clean_plugin,
                worker=clean_worker,
                action=clean_action,
                target=clean_target,
                client_name=resolved_client,
                started_at=started_at,
                started_monotonic=started_monotonic,
                seq=self._seq,
            )
        return task_id

    def update_worker(self, task_id: str, worker: str) -> None:
        """Update the worker/instance ID for an active task once acquired."""

        if not task_id:
            return
        clean_worker = sanitize_activity_text(worker, max_chars=_MAX_LABEL_CHARS)
        with self._lock:
            entry = self._active.get(task_id)
            if entry is not None:
                entry.worker = clean_worker

    def update_target(self, task_id: str, target: str) -> None:
        """Refine the target display label for an active task."""

        if not task_id:
            return
        clean_target = sanitize_activity_text(target, max_chars=_MAX_TEXT_CHARS)
        with self._lock:
            entry = self._active.get(task_id)
            if entry is not None:
                entry.target = clean_target

    def finish(
        self,
        task_id: str,
        *,
        status: str = "ok",
        summary: str = "",
        error: str = "",
    ) -> None:
        """Transition *task_id* from active to recent with elapsed duration."""

        if not task_id:
            return
        now_mono = time.monotonic()
        finished_at = _now_iso()
        clean_status = sanitize_activity_text(status, max_chars=_MAX_LABEL_CHARS) or "ok"
        clean_summary = sanitize_activity_text(summary, max_chars=_MAX_TEXT_CHARS)
        clean_error = sanitize_activity_text(error, max_chars=_MAX_TEXT_CHARS)

        with self._lock:
            entry = self._active.pop(task_id, None)
            if entry is None:
                return
            duration_ms = round(max(0.0, (now_mono - entry.started_monotonic) * 1000.0), 2)
            record: dict[str, Any] = {
                "task_id": entry.task_id,
                "plugin": entry.plugin,
                "worker": entry.worker,
                "action": entry.action,
                "target": sanitize_activity_text(entry.target, max_chars=_MAX_TEXT_CHARS),
                "client_name": entry.client_name,
                "status": clean_status,
                "summary": clean_summary,
                "error": clean_error,
                "duration_ms": duration_ms,
                "finished_at": finished_at,
            }
            self._recent.appendleft(record)

    def snapshot(self, *, limit_recent: int = 50) -> dict[str, Any]:
        """Return a lock-safe point-in-time snapshot of active and recent tasks."""

        capped_recent = max(0, int(limit_recent))
        now_mono = time.monotonic()
        with self._lock:
            active_entries = sorted(
                self._active.values(),
                key=lambda item: (item.started_monotonic, item.seq),
                reverse=True,
            )
            active = [
                {
                    "task_id": item.task_id,
                    "plugin": item.plugin,
                    "worker": item.worker,
                    "action": item.action,
                    "target": item.target,
                    "client_name": item.client_name,
                    "started_at": item.started_at,
                    "elapsed_ms": round(max(0.0, (now_mono - item.started_monotonic) * 1000.0), 2),
                }
                for item in active_entries
            ]
            recent = [dict(item) for item in list(self._recent)[:capped_recent]]
        return {
            "active": active,
            "recent": recent,
            "active_count": len(active),
            "recent_count": len(recent),
        }

    def clear(self) -> None:
        """Clear all active and recent task records."""

        with self._lock:
            self._active.clear()
            self._recent.clear()
            self._seq = 0

    @contextmanager
    def track(
        self,
        plugin: str,
        action: str,
        *,
        target: str = "",
        worker: str = "",
        client_name: str = "",
    ) -> Iterator[PluginTaskHandle]:
        """Context manager ensuring a started task is always finished on exit."""

        task_id = self.start(
            plugin,
            action,
            target=target,
            worker=worker,
            client_name=client_name,
        )
        handle = PluginTaskHandle(self, task_id)
        try:
            yield handle
        except BaseException as exc:
            if not handle._finished:
                is_cancelled = isinstance(exc, asyncio.CancelledError)
                err_status = "cancelled" if is_cancelled else (
                    handle.status if handle.status and handle.status != "ok" else "error"
                )
                err_text = handle.error or (
                    "cancelled" if is_cancelled else f"{type(exc).__name__}: {exc}"
                )
                handle.finish(status=err_status, summary=handle.summary, error=err_text)
            raise
        else:
            if not handle._finished:
                handle.finish()


_TRACKER_LOCK = threading.Lock()
_DEFAULT_TRACKER: PluginActivityTracker | None = None


def get_plugin_activity_tracker() -> PluginActivityTracker:
    """Return the process-wide singleton :class:`PluginActivityTracker`."""

    global _DEFAULT_TRACKER
    tracker = _DEFAULT_TRACKER
    if tracker is not None:
        return tracker
    with _TRACKER_LOCK:
        if _DEFAULT_TRACKER is None:
            _DEFAULT_TRACKER = PluginActivityTracker()
        return _DEFAULT_TRACKER


def reset_plugin_activity_tracker() -> None:
    """Reset the module-level singleton tracker (clears existing state and replaces it)."""

    global _DEFAULT_TRACKER
    with _TRACKER_LOCK:
        if _DEFAULT_TRACKER is not None:
            _DEFAULT_TRACKER.clear()
        _DEFAULT_TRACKER = PluginActivityTracker()


__all__ = [
    "PluginActivityTracker",
    "PluginTaskHandle",
    "compact_basename",
    "current_activity_client_name",
    "get_plugin_activity_tracker",
    "reset_plugin_activity_tracker",
    "sanitize_activity_text",
]
