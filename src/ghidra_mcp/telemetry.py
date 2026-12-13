"""工具调用结构化遥测与故障审计日志（JSONL 自动轮转 + 脱敏有界摘要）。"""

from __future__ import annotations

import atexit
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
import json
import logging
from logging.handlers import RotatingFileHandler
import math
from pathlib import Path
import queue
import re
from threading import Event, Lock, Thread
import time
from typing import Any
import weakref

_LOGGER = logging.getLogger("ghidra_mcp.server")

_MAX_STR_CHARS = 256
_MAX_LIST_ITEMS = 10
_MAX_ERROR_CHARS = 512
_MAX_LOG_ERROR_CHARS = 160
_DEFAULT_MAX_BYTES = 50 * 1024 * 1024
_DEFAULT_BACKUP_COUNT = 5
_DEFAULT_QUEUE_MAXSIZE = 4096
_WRITER_BATCH_SIZE = 128
_STOP_SENTINEL = object()
_APPROX_MAX_DEPTH = 6
_APPROX_SAMPLE_LIMIT = 64
_LATENCY_RING_MAXLEN = 256
_RECENT_ERRORS_MAXLEN = 50
_TIMING_KEYS = (
    "lock_wait_ms",
    "core_ms",
    "enrich_ms",
    "sub_tool",
    "cache_hit",
    "sandbox_steps",
    "sandbox_sub_calls",
)
_TIMING_MS_KEYS = frozenset({"lock_wait_ms", "core_ms", "enrich_ms"})

_SENSITIVE_KEY_PARTS = ("token", "secret", "password", "auth", "cookie", "api_key", "apikey")
_BEARER_SECRET_RE = re.compile(r"\b(Bearer)\s+\S+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b([A-Za-z0-9_]*(?:token|secret|password|auth|cookie|api_key|apikey)[A-Za-z0-9_]*)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_SUMMARY_SCALAR_KEYS = (
    "program_id",
    "analysis_job_id",
    "file_id",
    "status",
    "reused",
    "analysis_profile",
    "profile",
    "truncated",
    "bytes_scanned",
    "objc_messages_resolved",
    "closed",
    "selector",
    "selector_known",
    "selrefs_truncated",
    "call_sites_truncated",
    "implementations_truncated",
    "redisassembled",
    "name",
    "size_bytes",
    "total",
)
_SUMMARY_COUNT_KEYS = (
    "matches",
    "selrefs",
    "call_sites",
    "implementations",
    "files",
    "references",
    "nodes",
    "edges",
    "callers",
    "callees",
    "findings",
    "result",
    "blocks",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def _clip_str(value: str, limit: int = _MAX_STR_CHARS) -> str:
    if len(value) <= limit:
        return value
    return f"{value[:limit]}...(len={len(value)})"


def _format_error_code(error: BaseException) -> str:
    raw_code = getattr(error, "error_code", None)
    if raw_code is None or not str(raw_code).strip():
        raw_code = getattr(error, "code", None)
    if raw_code is not None and str(raw_code).strip():
        code_text = str(raw_code).strip()
    else:
        code_text = type(error).__name__
    return "_".join(code_text.split())[:64] or type(error).__name__


def _format_error_text_log_msg(text: str, limit: int = _MAX_LOG_ERROR_CHARS) -> str:
    single_line = " ".join(str(text).split())
    redacted = _BEARER_SECRET_RE.sub(r"\1 <redacted>", single_line)
    redacted = _KV_SECRET_RE.sub(r"\1\2<redacted>", redacted)
    if len(redacted) <= limit:
        return redacted
    return redacted[: max(0, limit - 3)] + "..."


def _format_error_log_msg(error: BaseException, limit: int = _MAX_LOG_ERROR_CHARS) -> str:
    return _format_error_text_log_msg(str(error), limit=limit)


def _sanitize_value(value: Any, *, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _clip_str(value)
    if depth >= 3:
        return _clip_str(str(value))
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for index, (k, v) in enumerate(value.items()):
            if index >= _MAX_LIST_ITEMS:
                out["..."] = f"+{len(value) - index} keys"
                break
            key_str = str(k)
            out[key_str] = (
                "<redacted>"
                if _is_sensitive_key(key_str)
                else _sanitize_value(v, depth=depth + 1)
            )
        return out
    if isinstance(value, (list, tuple)):
        items = [_sanitize_value(item, depth=depth + 1) for item in value[:_MAX_LIST_ITEMS]]
        if len(value) > _MAX_LIST_ITEMS:
            items.append(f"...(+{len(value) - _MAX_LIST_ITEMS})")
        return items
    return _clip_str(str(value))


def sanitize_args(bound_args: dict[str, Any]) -> dict[str, Any]:
    """返回脱敏、有界的工具入参摘要。"""

    return {
        str(k): ("<redacted>" if _is_sensitive_key(str(k)) else _sanitize_value(v))
        for k, v in bound_args.items()
    }


def _approx_bytes(value: Any, *, _depth: int = 0) -> int:
    """无序列化的有界结构大小估算，避免在热路径上对大载荷执行二次 json.dumps。"""

    if value is None:
        return 4
    if isinstance(value, bool):
        return 4 if value else 5
    if isinstance(value, int):
        return 8
    if isinstance(value, float):
        return 10
    if isinstance(value, str):
        return len(value) + 2
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    if _depth >= _APPROX_MAX_DEPTH:
        return 64
    if isinstance(value, dict):
        total_items = len(value)
        if total_items == 0:
            return 2
        sampled_bytes = 0
        sampled = 0
        for k, v in value.items():
            if sampled >= _APPROX_SAMPLE_LIMIT:
                break
            key_size = len(k) + 2 if isinstance(k, str) else 12
            sampled_bytes += key_size + 2 + _approx_bytes(v, _depth=_depth + 1)
            sampled += 1
        if total_items > sampled and sampled > 0:
            sampled_bytes = int(sampled_bytes * (total_items / sampled))
        return 2 + sampled_bytes
    if isinstance(value, (list, tuple, set)):
        total_items = len(value)
        if total_items == 0:
            return 2
        sampled_bytes = 0
        sampled = 0
        for item in value:
            if sampled >= _APPROX_SAMPLE_LIMIT:
                break
            sampled_bytes += 1 + _approx_bytes(item, _depth=_depth + 1)
            sampled += 1
        if total_items > sampled and sampled > 0:
            sampled_bytes = int(sampled_bytes * (total_items / sampled))
        return 2 + sampled_bytes
    return 32


def summarize_result(result: Any) -> dict[str, Any]:
    """返回有界的工具出参摘要（不落盘大段反编译源码或海量列表）。"""

    if result is None:
        return {"type": "null"}
    if isinstance(result, list):
        return {"type": "list", "items": len(result), "result_bytes": _approx_bytes(result)}
    if isinstance(result, dict):
        summary: dict[str, Any] = {"type": "dict", "result_bytes": _approx_bytes(result)}
        for key in _SUMMARY_SCALAR_KEYS:
            if key in result and isinstance(result[key], (str, int, float, bool, type(None))):
                val = result[key]
                summary[key] = _clip_str(val, 128) if isinstance(val, str) else val
        counts: dict[str, int] = {}
        for key in _SUMMARY_COUNT_KEYS:
            val = result.get(key)
            if isinstance(val, (list, tuple, dict)):
                counts[key] = len(val)
        if counts:
            summary["counts"] = counts
        if "c" in result and isinstance(result["c"], str):
            summary["c_chars"] = len(result["c"])
        return summary
    if isinstance(result, str):
        return {"type": "str", "chars": len(result)}
    return {"type": type(result).__name__}


class _FlushRequest:
    __slots__ = ("event",)

    def __init__(self) -> None:
        self.event = Event()


@dataclass(slots=True)
class _ToolMetricBucket:
    calls: int = 0
    errors: int = 0
    latencies_ms: deque[float] = field(default_factory=lambda: deque(maxlen=_LATENCY_RING_MAXLEN))


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


class ToolTelemetry:
    """将全部 MCP 工具的耗时、入参、出参摘要与错误通过有界异步队列落盘到轮转 JSONL，并同步输出精简日志。"""

    def __init__(
        self,
        path: Path | None = None,
        *,
        enabled: bool = True,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        backup_count: int = _DEFAULT_BACKUP_COUNT,
        queue_maxsize: int = _DEFAULT_QUEUE_MAXSIZE,
    ) -> None:
        self.path = path
        self.enabled = bool(enabled)
        self._state_lock = Lock()
        self._stats_lock = Lock()
        self._started_at = time.monotonic()
        self._dropped = 0
        self._total_calls = 0
        self._total_errors = 0
        self._tool_metrics: dict[str, _ToolMetricBucket] = {}
        self._recent_errors: deque[dict[str, Any]] = deque(maxlen=_RECENT_ERRORS_MAXLEN)
        self._closed = False
        self._handler: RotatingFileHandler | None = None
        self._queue: queue.Queue[Any] | None = None
        self._thread: Thread | None = None
        self._atexit_callback: Any = None
        if self.enabled and path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                path,
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._handler = handler
            self._queue = queue.Queue(maxsize=max(1, int(queue_maxsize)))
            thread = Thread(
                target=self._writer_loop,
                name="ghidra-mcp-telemetry-writer",
                daemon=True,
            )
            thread.start()
            self._thread = thread

            self_ref = weakref.ref(self)

            def _atexit_flush() -> None:
                instance = self_ref()
                if instance is not None:
                    instance.flush(timeout=2.0)

            self._atexit_callback = _atexit_flush
            atexit.register(_atexit_flush)

    @property
    def dropped(self) -> int:
        with self._stats_lock:
            return self._dropped

    def _writer_loop(self) -> None:
        q = self._queue
        if q is None:
            return
        while True:
            item = q.get()
            lines: list[str] = []
            flush_events: list[Event] = []
            stop = False

            def _classify(entry: Any) -> bool:
                if entry is _STOP_SENTINEL:
                    return True
                if isinstance(entry, _FlushRequest):
                    flush_events.append(entry.event)
                elif isinstance(entry, str):
                    lines.append(entry)
                return False

            if _classify(item):
                stop = True

            while not stop and len(lines) < _WRITER_BATCH_SIZE:
                try:
                    nxt = q.get_nowait()
                except queue.Empty:
                    break
                if _classify(nxt):
                    stop = True

            handler = self._handler
            if handler is not None and lines:
                for line in lines:
                    try:
                        record = logging.LogRecord(
                            name="ghidra_mcp.telemetry",
                            level=logging.INFO,
                            pathname="",
                            lineno=0,
                            msg=line,
                            args=(),
                            exc_info=None,
                        )
                        handler.emit(record)
                    except Exception:
                        pass
                try:
                    handler.flush()
                except Exception:
                    pass

            for ev in flush_events:
                ev.set()

            if stop:
                break

    def record(
        self,
        *,
        tool: str,
        mode: str,
        wait_ms: float,
        run_ms: float,
        args: dict[str, Any],
        result: Any = None,
        error: BaseException | None = None,
        timings: dict[str, Any] | None = None,
    ) -> None:
        if not self.enabled:
            return
        payload_failed = error is None and isinstance(result, dict) and result.get("ok") is False
        is_failed = error is not None or payload_failed
        status = "error" if is_failed else "ok"
        now_ts = _now_iso()
        run_ms_val = round(max(0.0, float(run_ms)), 2)
        error_code: str | None = None
        redacted_error: str | None = None
        payload_error_type: str | None = None
        payload_error_msg: str | None = None
        if error is not None:
            error_code = _format_error_code(error)
            redacted_error = _format_error_log_msg(error)
        elif payload_failed:
            raw_status = result.get("status")
            cleaned_status = str(raw_status).strip() if raw_status is not None else ""
            if not cleaned_status:
                raw_etype = result.get("error_type")
                cleaned_status = str(raw_etype).strip() if raw_etype is not None else ""
            payload_error_type = "_".join((cleaned_status or "tool_error").split())[:64] or "tool_error"
            raw_err = result.get("error")
            if raw_err is None or (isinstance(raw_err, str) and not raw_err.strip()):
                raw_err = result.get("message")
            payload_error_msg = (
                str(raw_err)
                if raw_err is not None and str(raw_err).strip()
                else payload_error_type
            )
            error_code = payload_error_type
            redacted_error = _format_error_text_log_msg(payload_error_msg)

        with self._stats_lock:
            self._total_calls += 1
            bucket = self._tool_metrics.get(tool)
            if bucket is None:
                bucket = _ToolMetricBucket()
                self._tool_metrics[tool] = bucket
            bucket.calls += 1
            bucket.latencies_ms.append(run_ms_val)
            if is_failed:
                self._total_errors += 1
                bucket.errors += 1
                self._recent_errors.appendleft(
                    {
                        "ts": now_ts,
                        "tool": tool,
                        "error_code": error_code or (type(error).__name__ if error is not None else "tool_error"),
                        "error": redacted_error or "",
                        "run_ms": run_ms_val,
                    }
                )

        safe_args = sanitize_args(args)
        entry: dict[str, Any] = {
            "ts": now_ts,
            "tool": tool,
            "mode": mode,
            "status": status,
            "wait_ms": round(wait_ms, 2),
            "run_ms": run_ms_val,
            "args": safe_args,
        }
        if timings:
            for key in _TIMING_KEYS:
                if key in timings and timings[key] is not None:
                    val = timings[key]
                    if key in _TIMING_MS_KEYS and isinstance(val, (int, float)):
                        entry[key] = round(float(val), 2)
                    else:
                        entry[key] = val
        if error is not None:
            entry["error_type"] = type(error).__name__
            entry["error"] = _clip_str(str(error), _MAX_ERROR_CHARS)
        elif payload_failed:
            entry["error_type"] = payload_error_type or "tool_error"
            entry["error"] = _clip_str(payload_error_msg or "tool_error", _MAX_ERROR_CHARS)
            entry["result"] = summarize_result(result)
        else:
            entry["result"] = summarize_result(result)

        try:
            args_compact = json.dumps(safe_args, ensure_ascii=False, separators=(",", ":"))
            if len(args_compact) > 300:
                args_compact = args_compact[:300] + "..."
            if is_failed:
                _LOGGER.info(
                    "tool=%s mode=%s status=%s wait_ms=%.1f run_ms=%.1f args=%s error_code=%s error=%s",
                    tool,
                    mode,
                    status,
                    wait_ms,
                    run_ms,
                    args_compact,
                    error_code or (type(error).__name__ if error is not None else "tool_error"),
                    redacted_error if redacted_error is not None else "",
                )
            else:
                _LOGGER.info(
                    "tool=%s mode=%s status=%s wait_ms=%.1f run_ms=%.1f args=%s",
                    tool,
                    mode,
                    status,
                    wait_ms,
                    run_ms,
                    args_compact,
                )
        except Exception:
            pass

        q = self._queue
        if q is not None and not self._closed:
            try:
                line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
            except Exception:
                return
            try:
                q.put_nowait(line)
            except queue.Full:
                with self._stats_lock:
                    self._dropped += 1

    def snapshot(self) -> dict[str, Any]:
        """返回供实时监控面板消费的锁安全内存遥测快照（每工具调用/错误/分位耗时与最近错误环形缓冲）。"""

        with self._stats_lock:
            total_calls = self._total_calls
            total_errors = self._total_errors
            dropped = self._dropped
            elapsed = max(0.001, time.monotonic() - self._started_at)
            raw_buckets = [
                (name, bucket.calls, bucket.errors, list(bucket.latencies_ms))
                for name, bucket in self._tool_metrics.items()
            ]
            recent_errors = [dict(item) for item in self._recent_errors]

        tools: dict[str, dict[str, Any]] = {}
        for name, calls, errors, latencies in raw_buckets:
            sorted_lat = sorted(latencies)
            p50_ms = round(_percentile(sorted_lat, 50.0), 2) if sorted_lat else 0.0
            p95_ms = round(_percentile(sorted_lat, 95.0), 2) if sorted_lat else 0.0
            max_ms = round(sorted_lat[-1], 2) if sorted_lat else 0.0
            tools[name] = {
                "calls": calls,
                "errors": errors,
                "p50_ms": p50_ms,
                "p95_ms": p95_ms,
                "max_ms": max_ms,
            }

        return {
            "total_calls": total_calls,
            "total_errors": total_errors,
            "dropped": dropped,
            "qps": round(total_calls / elapsed, 2) if total_calls > 0 else 0.0,
            "tools": tools,
            "recent_errors": recent_errors,
        }

    def flush(self, timeout: float = 2.0) -> bool:
        """等待异步写入线程将当前已入队的全部记录刷新到磁盘。"""

        q = self._queue
        thread = self._thread
        if q is None or thread is None or not thread.is_alive():
            return True
        deadline = time.monotonic() + max(0.0, float(timeout))
        request = _FlushRequest()
        remaining = max(0.0, deadline - time.monotonic())
        try:
            q.put(request, timeout=remaining)
        except queue.Full:
            return False
        remaining = max(0.0, deadline - time.monotonic())
        return request.event.wait(timeout=remaining)

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            q = self._queue
            thread = self._thread
            self._thread = None
            atexit_cb = self._atexit_callback
            self._atexit_callback = None

        if atexit_cb is not None:
            try:
                atexit.unregister(atexit_cb)
            except Exception:
                pass

        if q is not None and thread is not None and thread.is_alive():
            try:
                q.put(_STOP_SENTINEL, timeout=2.0)
            except queue.Full:
                pass
            thread.join(timeout=2.0)

        with self._state_lock:
            handler = self._handler
            self._handler = None
        if handler is not None:
            try:
                handler.close()
            except Exception:
                pass
