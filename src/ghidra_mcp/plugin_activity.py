"""Zero-disk-I/O, thread-safe in-memory activity tracker for optional plugins."""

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

_DEFAULT_MAX_RECENT, _DEFAULT_MAX_ACTIVE, _MAX_TEXT_CHARS, _MAX_LABEL_CHARS = 60, 256, 160, 64


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sanitize_activity_text(value: Any, *, max_chars: int = _MAX_TEXT_CHARS) -> str:
    if value is None or not (text := " ".join(str(value).split())):
        return ""
    limit = max(1, int(max_chars))
    return text if len(text) <= limit else (text[:limit] if limit <= 3 else text[: limit - 3] + "...")


def compact_basename(path: Any, *, max_chars: int = 96) -> str:
    if path is None or not (cleaned := str(path).strip().replace("\\", "/").rstrip("/")):
        return ""
    return sanitize_activity_text(cleaned.rsplit("/", 1)[-1], max_chars=max_chars)


def current_activity_client_name() -> str:
    try:
        from .audit_log import current_audit_context
        ctx = current_audit_context()
    except Exception:
        return ""
    raw = ctx.get("client_name") if isinstance(ctx, dict) else None
    return sanitize_activity_text(raw, max_chars=_MAX_LABEL_CHARS) if isinstance(raw, str) and raw.strip() else ""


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
    __slots__ = ("_tracker", "task_id", "status", "summary", "error", "_finished")

    def __init__(self, tracker: PluginActivityTracker, task_id: str) -> None:
        self._tracker, self.task_id, self.status, self.summary, self.error, self._finished = tracker, task_id, "ok", "", "", False

    def update_worker(self, worker: str) -> None:
        if not self._finished:
            self._tracker.update_worker(self.task_id, worker)

    def update_target(self, target: str) -> None:
        if not self._finished:
            self._tracker.update_target(self.task_id, target)

    def set_outcome(self, *, status: str = "ok", summary: str = "", error: str = "") -> None:
        self.status, self.summary, self.error = status, summary, error

    def finish(self, *, status: str | None = None, summary: str | None = None, error: str | None = None) -> None:
        if not self._finished:
            self._finished = True
            self._tracker.finish(self.task_id, status=self.status if status is None else status, summary=self.summary if summary is None else summary, error=self.error if error is None else error)


class PluginActivityTracker:
    def __init__(self, max_recent: int = _DEFAULT_MAX_RECENT, *, max_active: int = _DEFAULT_MAX_ACTIVE) -> None:
        self._max_recent, self._max_active, self._lock, self._seq = max(1, int(max_recent)), max(1, int(max_active)), threading.RLock(), 0
        self._active: dict[str, _ActiveTask] = {}
        self._recent: deque[dict[str, Any]] = deque(maxlen=self._max_recent)

    def start(self, plugin: str, action: str, *, target: str = "", worker: str = "", client_name: str = "") -> str:
        resolved_client = sanitize_activity_text(client_name, max_chars=_MAX_LABEL_CHARS) if isinstance(client_name, str) and client_name.strip() else current_activity_client_name()
        task_id, started_mono, started_at = uuid.uuid4().hex[:12], time.monotonic(), _now_iso()
        with self._lock:
            self._seq += 1
            while len(self._active) >= self._max_active:
                self._active.pop(next(iter(self._active)), None)
            self._active[task_id] = _ActiveTask(
                task_id, sanitize_activity_text(plugin, max_chars=_MAX_LABEL_CHARS).lower(),
                sanitize_activity_text(worker, max_chars=_MAX_LABEL_CHARS), sanitize_activity_text(action, max_chars=_MAX_LABEL_CHARS),
                sanitize_activity_text(target, max_chars=_MAX_TEXT_CHARS), resolved_client, started_at, started_mono, self._seq,
            )
        return task_id

    def _update_field(self, task_id: str, attr: str, value: str, max_chars: int) -> None:
        if task_id:
            cleaned = sanitize_activity_text(value, max_chars=max_chars)
            with self._lock:
                if (entry := self._active.get(task_id)) is not None:
                    setattr(entry, attr, cleaned)

    def update_worker(self, task_id: str, worker: str) -> None:
        self._update_field(task_id, "worker", worker, _MAX_LABEL_CHARS)

    def update_target(self, task_id: str, target: str) -> None:
        self._update_field(task_id, "target", target, _MAX_TEXT_CHARS)

    def finish(self, task_id: str, *, status: str = "ok", summary: str = "", error: str = "") -> None:
        if not task_id:
            return
        now_mono, finished_at = time.monotonic(), _now_iso()
        clean_status = sanitize_activity_text(status, max_chars=_MAX_LABEL_CHARS) or "ok"
        clean_summary, clean_error = sanitize_activity_text(summary, max_chars=_MAX_TEXT_CHARS), sanitize_activity_text(error, max_chars=_MAX_TEXT_CHARS)
        with self._lock:
            if (entry := self._active.pop(task_id, None)) is None:
                return
            self._recent.appendleft({
                "task_id": entry.task_id, "plugin": entry.plugin, "worker": entry.worker, "action": entry.action,
                "target": sanitize_activity_text(entry.target, max_chars=_MAX_TEXT_CHARS), "client_name": entry.client_name,
                "status": clean_status, "summary": clean_summary, "error": clean_error,
                "duration_ms": round(max(0.0, (now_mono - entry.started_monotonic) * 1000.0), 2), "finished_at": finished_at,
            })

    def snapshot(self, *, limit_recent: int = 50) -> dict[str, Any]:
        capped, now_mono = max(0, int(limit_recent)), time.monotonic()
        with self._lock:
            entries = sorted(self._active.values(), key=lambda i: (i.started_monotonic, i.seq), reverse=True)
            active = [
                {"task_id": i.task_id, "plugin": i.plugin, "worker": i.worker, "action": i.action, "target": i.target, "client_name": i.client_name, "started_at": i.started_at, "elapsed_ms": round(max(0.0, (now_mono - i.started_monotonic) * 1000.0), 2)}
                for i in entries
            ]
            recent = [dict(item) for item in list(self._recent)[:capped]]
        return {"active": active, "recent": recent, "active_count": len(active), "recent_count": len(recent)}

    def clear(self) -> None:
        with self._lock:
            self._active.clear()
            self._recent.clear()
            self._seq = 0

    @contextmanager
    def track(self, plugin: str, action: str, *, target: str = "", worker: str = "", client_name: str = "") -> Iterator[PluginTaskHandle]:
        handle = PluginTaskHandle(self, self.start(plugin, action, target=target, worker=worker, client_name=client_name))
        try:
            yield handle
        except BaseException as exc:
            if not handle._finished:
                is_c = isinstance(exc, asyncio.CancelledError)
                handle.finish(status="cancelled" if is_c else (handle.status if handle.status and handle.status != "ok" else "error"), summary=handle.summary, error=handle.error or ("cancelled" if is_c else f"{type(exc).__name__}: {exc}"))
            raise
        else:
            if not handle._finished:
                handle.finish()


_TRACKER_LOCK, _DEFAULT_TRACKER = threading.Lock(), None


def get_plugin_activity_tracker() -> PluginActivityTracker:
    global _DEFAULT_TRACKER
    if (tracker := _DEFAULT_TRACKER) is not None:
        return tracker
    with _TRACKER_LOCK:
        if _DEFAULT_TRACKER is None:
            _DEFAULT_TRACKER = PluginActivityTracker()
        return _DEFAULT_TRACKER


def reset_plugin_activity_tracker() -> None:
    global _DEFAULT_TRACKER
    with _TRACKER_LOCK:
        if _DEFAULT_TRACKER is not None:
            _DEFAULT_TRACKER.clear()
        _DEFAULT_TRACKER = PluginActivityTracker()


__all__ = ["PluginActivityTracker", "PluginTaskHandle", "compact_basename", "current_activity_client_name", "get_plugin_activity_tracker", "reset_plugin_activity_tracker", "sanitize_activity_text"]
