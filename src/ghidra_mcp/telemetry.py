"""工具调用结构化遥测与故障审计日志（JSONL 自动轮转 + 脱敏有界摘要）。"""
from __future__ import annotations
import atexit
import json
import logging
import math
import queue
import time
import weakref
from collections import deque
from dataclasses import dataclass, field
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Any
from .audit_log import _is_sensitive_key, _now_iso, _redact_string

_LOGGER = logging.getLogger("ghidra_mcp.server")
_MAX_STR_CHARS, _MAX_LIST_ITEMS, _MAX_ERROR_CHARS, _MAX_LOG_ERROR_CHARS = 256, 10, 512, 160
_DEFAULT_MAX_BYTES, _DEFAULT_BACKUP_COUNT, _DEFAULT_QUEUE_MAXSIZE, _WRITER_BATCH_SIZE = 50 * 1024 * 1024, 5, 4096, 128
_STOP_SENTINEL, _APPROX_MAX_DEPTH, _APPROX_SAMPLE_LIMIT = object(), 6, 64
_LATENCY_RING_MAXLEN, _RECENT_ERRORS_MAXLEN = 256, 50
_TIMING_KEYS = ("lock_wait_ms", "core_ms", "enrich_ms", "sub_tool", "cache_hit", "sandbox_steps", "sandbox_sub_calls")
_TIMING_MS_KEYS = frozenset({"lock_wait_ms", "core_ms", "enrich_ms"})
_SUMMARY_SCALAR_KEYS = (
    "program_id", "analysis_job_id", "file_id", "status", "reused", "analysis_profile", "profile",
    "truncated", "bytes_scanned", "objc_messages_resolved", "closed", "selector", "selector_known",
    "selrefs_truncated", "call_sites_truncated", "implementations_truncated", "redisassembled", "name", "size_bytes", "total",
)
_SUMMARY_COUNT_KEYS = ("matches", "selrefs", "call_sites", "implementations", "files", "references", "nodes", "edges", "callers", "callees", "findings", "result", "blocks")
def _clip_str(value: str, limit: int = _MAX_STR_CHARS) -> str:
    return value if len(value) <= limit else f"{value[:limit]}...(len={len(value)})"
def _format_error_code(error: BaseException) -> str:
    raw = getattr(error, "error_code", None)
    if raw is None or not str(raw).strip():
        raw = getattr(error, "code", None)
    text = str(raw).strip() if raw is not None and str(raw).strip() else type(error).__name__
    return "_".join(text.split())[:64] or type(error).__name__
def _format_error_text_log_msg(text: str, limit: int = _MAX_LOG_ERROR_CHARS) -> str:
    red = _redact_string(" ".join(str(text).split()))
    return red if len(red) <= limit else red[: max(0, limit - 3)] + "..."
def _sanitize_value(value: Any, *, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str) or depth >= 3:
        return _clip_str(value if isinstance(value, str) else str(value))
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= _MAX_LIST_ITEMS:
                out["..."] = f"+{len(value) - idx} keys"
                break
            ks = str(k)
            out[ks] = "<redacted>" if _is_sensitive_key(ks) else _sanitize_value(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = [_sanitize_value(i, depth=depth + 1) for i in value[:_MAX_LIST_ITEMS]]
        if len(value) > _MAX_LIST_ITEMS:
            items.append(f"...(+{len(value) - _MAX_LIST_ITEMS})")
        return items
    return _clip_str(str(value))
def sanitize_args(bound_args: dict[str, Any]) -> dict[str, Any]:
    return {str(k): ("<redacted>" if _is_sensitive_key(str(k)) else _sanitize_value(v)) for k, v in bound_args.items()}
_SCALAR_BYTES = {type(None): 4, int: 8, float: 10}
def _approx_bytes(value: Any, *, _depth: int = 0) -> int:
    if isinstance(value, bool):
        return 4 if value else 5
    if (sb_scalar := _SCALAR_BYTES.get(type(value))) is not None:
        return sb_scalar
    if isinstance(value, str):
        return len(value) + 2
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    if _depth >= _APPROX_MAX_DEPTH:
        return 64
    if isinstance(value, (dict, list, tuple, set)):
        if not (total := len(value)):
            return 2
        items = list(value.items())[:_APPROX_SAMPLE_LIMIT] if isinstance(value, dict) else list(value)[:_APPROX_SAMPLE_LIMIT]
        sb = sum(
            ((len(k) + 2 if isinstance(k, str) else 12) + 2 + _approx_bytes(v, _depth=_depth + 1) for k, v in items)
            if isinstance(value, dict)
            else (1 + _approx_bytes(i, _depth=_depth + 1) for i in items)
        )
        return 2 + (int(sb * (total / len(items))) if total > len(items) > 0 else sb)
    return 32
def summarize_result(result: Any) -> dict[str, Any]:
    if result is None:
        return {"type": "null"}
    if isinstance(result, list):
        return {"type": "list", "items": len(result), "result_bytes": _approx_bytes(result)}
    if isinstance(result, str):
        return {"type": "str", "chars": len(result)}
    if isinstance(result, dict):
        s: dict[str, Any] = {"type": "dict", "result_bytes": _approx_bytes(result)}
        for k in _SUMMARY_SCALAR_KEYS:
            if k in result and isinstance(v := result[k], (str, int, float, bool, type(None))):
                s[k] = _clip_str(v, 128) if isinstance(v, str) else v
        if counts := {k: len(v) for k in _SUMMARY_COUNT_KEYS if isinstance(v := result.get(k), (list, tuple, dict))}:
            s["counts"] = counts
        if isinstance(result.get("c"), str):
            s["c_chars"] = len(result["c"])
        return s
    return {"type": type(result).__name__}

class _FlushRequest:
    __slots__ = ("event",)
    def __init__(self) -> None: self.event = Event()

@dataclass(slots=True)
class _ToolMetricBucket:
    calls: int = 0
    errors: int = 0
    latencies_ms: deque[float] = field(default_factory=lambda: deque(maxlen=_LATENCY_RING_MAXLEN))
def _percentile(vals: list[float], pct: float) -> float:
    if len(vals) <= 1:
        return float(vals[0]) if vals else 0.0
    k = (len(vals) - 1) * (pct / 100.0)
    f, c = math.floor(k), math.ceil(k)
    return float(vals[int(k)]) if f == c else float(vals[f] * (c - k) + vals[c] * (k - f))

class ToolTelemetry:
    """将全部 MCP 工具的耗时、入参、出参摘要与错误通过有界异步队列落盘到轮转 JSONL，并同步输出精简日志。"""
    def __init__(
        self, path: Path | None = None, *, enabled: bool = True, max_bytes: int = _DEFAULT_MAX_BYTES,
        backup_count: int = _DEFAULT_BACKUP_COUNT, queue_maxsize: int = _DEFAULT_QUEUE_MAXSIZE,
    ) -> None:
        self.path, self.enabled, self._closed = path, bool(enabled), False
        self._state_lock, self._stats_lock, self._started_at = Lock(), Lock(), time.monotonic()
        self._dropped = self._total_calls = self._total_errors = 0
        self._tool_metrics: dict[str, _ToolMetricBucket] = {}
        self._recent_errors: deque[dict[str, Any]] = deque(maxlen=_RECENT_ERRORS_MAXLEN)
        self._handler: RotatingFileHandler | None = None
        self._queue: queue.Queue[Any] | None = None
        self._thread: Thread | None = None
        self._atexit_callback: Any = None
        if self.enabled and path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            h = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(message)s"))
            self._handler, self._queue = h, queue.Queue(maxsize=max(1, int(queue_maxsize)))
            self._thread = Thread(target=self._writer_loop, name="ghidra-mcp-telemetry-writer", daemon=True)
            self._thread.start()
            ref = weakref.ref(self)
            self._atexit_callback = lambda: inst.flush(timeout=2.0) if (inst := ref()) is not None else None
            atexit.register(self._atexit_callback)
    @property
    def dropped(self) -> int:
        with self._stats_lock:
            return self._dropped
    def _writer_loop(self) -> None:
        if (q := self._queue) is None:
            return
        while True:
            batch = [q.get()]
            while len(batch) < _WRITER_BATCH_SIZE and batch[-1] is not _STOP_SENTINEL:
                try:
                    batch.append(q.get_nowait())
                except queue.Empty:
                    break
            lines = [x for x in batch if isinstance(x, str)]
            flushes = [x.event for x in batch if isinstance(x, _FlushRequest)]
            if (h := self._handler) is not None and lines:
                for line in lines:
                    try:
                        h.emit(logging.LogRecord("ghidra_mcp.telemetry", logging.INFO, "", 0, line, (), None))
                    except Exception:
                        pass
                try:
                    h.flush()
                except Exception:
                    pass
            for ev in flushes:
                ev.set()
            if _STOP_SENTINEL in batch:
                break
    def record(
        self, *, tool: str, mode: str, wait_ms: float, run_ms: float, args: dict[str, Any],
        result: Any = None, error: BaseException | None = None, timings: dict[str, Any] | None = None,
    ) -> None:
        if not self.enabled:
            return
        payload_failed = error is None and isinstance(result, dict) and result.get("ok") is False
        is_failed = error is not None or payload_failed
        status, now_ts, run_ms_val = ("error" if is_failed else "ok"), _now_iso(), round(max(0.0, float(run_ms)), 2)
        error_code = redacted_error = p_type = p_msg = None
        if error is not None:
            error_code, redacted_error = _format_error_code(error), _format_error_text_log_msg(str(error))
        elif payload_failed:
            raw_st = result.get("status") if result.get("status") is not None and str(result.get("status")).strip() else result.get("error_type")
            p_type = "_".join(((str(raw_st).strip() if raw_st is not None else "") or "tool_error").split())[:64] or "tool_error"
            raw_err = result.get("error")
            if raw_err is None or (isinstance(raw_err, str) and not raw_err.strip()):
                raw_err = result.get("message")
            p_msg = str(raw_err) if raw_err is not None and str(raw_err).strip() else p_type
            error_code, redacted_error = p_type, _format_error_text_log_msg(p_msg)
        eff_code = error_code or (type(error).__name__ if error is not None else "tool_error")
        with self._stats_lock:
            self._total_calls += 1
            b = self._tool_metrics.setdefault(tool, _ToolMetricBucket())
            b.calls += 1
            b.latencies_ms.append(run_ms_val)
            if is_failed:
                self._total_errors, b.errors = self._total_errors + 1, b.errors + 1
                self._recent_errors.appendleft({"ts": now_ts, "tool": tool, "error_code": eff_code, "error": redacted_error or "", "run_ms": run_ms_val})
        safe_args = sanitize_args(args)
        entry: dict[str, Any] = {
            "ts": now_ts, "tool": tool, "mode": mode, "status": status,
            "wait_ms": round(wait_ms, 2), "run_ms": run_ms_val, "args": safe_args,
            **({k: round(float(v), 2) if k in _TIMING_MS_KEYS and isinstance(v, (int, float)) else v for k in _TIMING_KEYS if (v := timings.get(k)) is not None} if timings else {}),
        }
        if error is not None:
            entry["error_type"], entry["error"] = type(error).__name__, _clip_str(str(error), _MAX_ERROR_CHARS)
        else:
            if payload_failed:
                entry["error_type"], entry["error"] = p_type or "tool_error", _clip_str(p_msg or "tool_error", _MAX_ERROR_CHARS)
            entry["result"] = summarize_result(result)
        try:
            ac = json.dumps(safe_args, ensure_ascii=False, separators=(",", ":"))
            if len(ac) > 300:
                ac = ac[:300] + "..."
            if is_failed:
                _LOGGER.info("tool=%s mode=%s status=%s wait_ms=%.1f run_ms=%.1f args=%s error_code=%s error=%s", tool, mode, status, wait_ms, run_ms, ac, eff_code, redacted_error or "")
            else:
                _LOGGER.info("tool=%s mode=%s status=%s wait_ms=%.1f run_ms=%.1f args=%s", tool, mode, status, wait_ms, run_ms, ac)
        except Exception:
            pass
        if (q := self._queue) is not None and not self._closed:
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
        with self._stats_lock:
            tc, te, dropped, elapsed = self._total_calls, self._total_errors, self._dropped, max(0.001, time.monotonic() - self._started_at)
            raw = [(n, b.calls, b.errors, sorted(b.latencies_ms)) for n, b in self._tool_metrics.items()]
            errs = [dict(i) for i in self._recent_errors]
        return {
            "total_calls": tc, "total_errors": te, "dropped": dropped, "qps": round(tc / elapsed, 2) if tc > 0 else 0.0,
            "tools": {n: {"calls": c, "errors": e, "p50_ms": round(_percentile(s, 50.0), 2) if s else 0.0, "p95_ms": round(_percentile(s, 95.0), 2) if s else 0.0, "max_ms": round(s[-1], 2) if s else 0.0} for n, c, e, s in raw},
            "recent_errors": errs,
        }
    def flush(self, timeout: float = 2.0) -> bool:
        q, thread = self._queue, self._thread
        if q is None or thread is None or not thread.is_alive():
            return True
        deadline, req = time.monotonic() + max(0.0, float(timeout)), _FlushRequest()
        try:
            q.put(req, timeout=max(0.0, deadline - time.monotonic()))
        except queue.Full:
            return False
        return req.event.wait(timeout=max(0.0, deadline - time.monotonic()))
    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            q, thread, self._thread, cb, self._atexit_callback = self._queue, self._thread, None, self._atexit_callback, None
        if cb is not None:
            try:
                atexit.unregister(cb)
            except Exception:
                pass
        if q is not None and thread is not None and thread.is_alive():
            try:
                q.put(_STOP_SENTINEL, timeout=2.0)
            except queue.Full:
                pass
            thread.join(timeout=2.0)
        with self._state_lock:
            h, self._handler = self._handler, None
        if h is not None:
            try:
                h.close()
            except Exception:
                pass
