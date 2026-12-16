"""全量平台调用审计日志系统（可一键全开/全关，完整入参出参 + 沙箱每步子调用 + Sidecar 底层交互）。"""
from __future__ import annotations
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
import gzip
import hashlib
import json
import logging
import os
from pathlib import Path
import queue
import re
import shutil
from threading import Event, Lock, Thread
import time
from typing import Any
import uuid

_LOGGER = logging.getLogger("ghidra_mcp.audit")
_DEFAULT_MAX_PAYLOAD_BYTES, _DEFAULT_ROTATE_BYTES = 1024 * 1024, 50 * 1024 * 1024
_DEFAULT_MAX_TOTAL_GB, _DEFAULT_QUEUE_MAXSIZE, _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC = 10.0, 8192, 50
_DEFAULT_MAX_SANDBOX_STEP_PAYLOAD_BYTES = 8192
_DEFAULT_MAX_SANDBOX_EXEC_TOTAL_BYTES = 512 * 1024
_DEFAULT_SANDBOX_ERROR_STEP_RESERVE = 10
_WRITER_BATCH_SIZE, _STOP_SENTINEL = 64, object()
_ERROR_PAYLOAD_STATUSES = frozenset({"invalid_request", "sample_fault", "error", "timeout"})
_TIMEOUT_ERROR_TYPES = frozenset({"TimeoutError", "SandboxTimeoutError", "FutureTimeoutError"})
_APPLICATION_ERROR_TYPES = frozenset({
    "ToolInputError", "WorkspaceError", "JadxError", "JadxInstanceError", "JadxUnavailableError",
    "SandboxError", "SandboxSecurityError", "SandboxTimeoutError", "ProgramBusyError",
    "ValueError", "TypeError", "NameError", "KeyError", "IndexError", "AttributeError", "ZeroDivisionError",
    "UnboundLocalError", "OverflowError", "LookupError", "ArithmeticError",
    "UnicodeError", "UnicodeDecodeError", "UnicodeEncodeError",
    "struct.error", "zlib.error", "binascii.Error", "re.error", "re.PatternError", "PatternError",
    "json.JSONDecodeError", "JSONDecodeError", "CancelledError", "error", "Error",
})
_ROUTINE_INCOMPLETE_REASONS = frozenset({"ghidra_reference_manager_depends_on_defined_listing"})
_SENSITIVE_KEY_PARTS = ("token", "secret", "password", "auth", "cookie", "api_key", "apikey")
_BEARER_SECRET_RE = re.compile(r"\b(Bearer)\s+\S+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(r"\b([A-Za-z0-9_]*(?:token|secret|password|auth|cookie|api_key|apikey)[A-Za-z0-9_]*)(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE)
_AUDIT_HTTP_CTX: ContextVar[dict[str, str] | None] = ContextVar("ghidra_mcp_audit_http_ctx", default=None)
_AUDIT_CALL_CTX: ContextVar[dict[str, Any] | None] = ContextVar("ghidra_mcp_audit_call_ctx", default=None)
_AUDIT_SANDBOX_SCOPE: ContextVar[SandboxStepAuditScope | None] = ContextVar("ghidra_mcp_audit_sandbox_scope", default=None)
_ACTIVE_AUDIT_LOGGER: FullAuditLogger | None = None
def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if not raw or not raw.strip() else raw.strip().lower() in {"1", "true", "yes", "on"}
def _env_num(name: str, default: Any, cast: type, minimum: Any) -> Any:
    raw = os.environ.get(name)
    try:
        return max(minimum, cast(raw.strip())) if raw and raw.strip() else default
    except ValueError:
        return default
def _now_iso(ts: float | None = None) -> str:
    return (datetime.now(UTC) if ts is None else datetime.fromtimestamp(ts, tz=UTC)).isoformat().replace("+00:00", "Z")
def _is_sensitive_key(key: str) -> bool: return any(p in key.lower() for p in _SENSITIVE_KEY_PARTS)
def _redact_string(text: str) -> str:
    return _KV_SECRET_RE.sub(r"\1\2<redacted>", _BEARER_SECRET_RE.sub(r"\1 <redacted>", text)) if text else text
def _redact_structure(value: Any, *, _depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str) or _depth >= 24:
        return _redact_string(value if isinstance(value, str) else str(value))
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {"__bytes__": True, "length": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "hex_preview": raw[:256].hex()}
    if isinstance(value, Mapping):
        return {str(k): ("<redacted>" if _is_sensitive_key(str(k)) else _redact_structure(v, _depth=_depth + 1)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        seq = sorted(value, key=str) if isinstance(value, set) else value
        return [_redact_structure(i, _depth=_depth + 1) for i in seq]
    return _redact_string(str(value))
def _bound_payload(value: Any, max_bytes: int) -> tuple[Any, int, bool]:
    red = _redact_structure(value)
    try:
        ser = json.dumps(red, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:
        red = ser = _redact_string(str(red))
    raw_b = ser.encode("utf-8", errors="replace")
    if (size := len(raw_b)) <= max_bytes:
        return red, size, False
    keep = max(64, max_bytes // 4)
    return {"__truncated__": True, "original_bytes": size, "sha256": hashlib.sha256(raw_b).hexdigest(), "head": ser[:keep], "tail": ser[-keep:] if len(ser) > keep * 2 else ""}, size, True
def _resolve_tool_name(tool: str | None, ctx: Mapping[str, Any] | None = None, fallback: str = "unknown_tool") -> str:
    for cand in (tool, ctx.get("tool") if ctx is not None else None):
        if isinstance(cand, str) and (c := cand.strip()) and c != "?":
            return c
    return fallback
def _batch_counts(p: Mapping[str, Any] | None) -> tuple[int, int] | None:
    if p is None:
        return None
    ok_c, err_c = p.get("ok_count"), p.get("error_count")
    return (ok_c, err_c) if isinstance(ok_c, int) and isinstance(err_c, int) and not isinstance(ok_c, bool) and not isinstance(err_c, bool) else None
def _first_str(m: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    return next((v.strip() for k in keys if isinstance(v := m.get(k), str) and v.strip()), None)
def _first_batch_error_message(payload: Mapping[str, Any]) -> str:
    sub, cands = payload.get("sub_errors"), []
    if isinstance(sub, Mapping):
        for k in ("samples", "errors", "items"):
            if isinstance(seq := sub.get(k), (list, tuple)):
                cands.extend(seq)
        if msg := _first_str(sub, ("error", "error_message", "message", "detail")):
            return msg
    elif isinstance(sub, (list, tuple)):
        cands.extend(sub)
    if isinstance(results := payload.get("results"), (list, tuple)):
        cands.extend(i for i in results if isinstance(i, Mapping) and (i.get("ok") is False or "error" in i or "error_message" in i))
    for item in cands:
        if isinstance(item, str) and item.strip():
            return item.strip()
        if isinstance(item, Mapping) and (msg := _first_str(item, ("error", "error_message", "message", "detail"))):
            return msg
    return _first_str(payload, ("error", "error_message", "message")) or "batch_failed"
def _extract_payload_error(outputs: Any, error_type: str | None, error_message: str | None) -> tuple[str | None, str | None]:
    if not isinstance(outputs, Mapping):
        return error_type, error_message
    if outputs.get("ok") is False:
        raw_st, raw_err = outputs.get("status"), outputs.get("error") or outputs.get("message")
        et = error_type or (str(raw_st).strip() if raw_st is not None else "") or "tool_error"
        return et, error_message or (str(raw_err).strip() if raw_err is not None else "") or str(et)
    if (b := _batch_counts(outputs)) is not None and b[0] == 0 and b[1] > 0:
        return error_type or "batch_failed", error_message or _first_batch_error_message(outputs)
    return error_type, error_message
def _is_application_error_type(error_type: str | None) -> bool:
    if not error_type:
        return False
    return error_type in _APPLICATION_ERROR_TYPES or (error_type.startswith("Jadx") and error_type.endswith("Error"))
def _extract_sub_error_count(p: Mapping[str, Any] | None) -> int:
    if p is None:
        return 0
    raw = p.get("sub_error_count")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw
    sub = p.get("sub_errors")
    if isinstance(sub, Mapping):
        if isinstance(c := sub.get("count"), int) and not isinstance(c, bool) and c > 0:
            return c
        for k in ("samples", "errors", "items"):
            if isinstance(seq := sub.get(k), (list, tuple)) and seq:
                return len(seq)
        return 1 if sub else 0
    if isinstance(sub, (list, tuple)) and sub:
        return len(sub)
    return 0
_PARTIAL_BOOL_KEYS = (
    "partial", "partial_results", "incomplete", "truncated", "scan_truncated",
    "content_scan_skipped", "content_scan_sampled", "scan_limited",
    "broad_term", "timed_out",
)
_NESTED_PARTIAL_CONTAINER_KEYS = ("search_info", "metadata", "coverage", "coverage_channels")


def _is_routine_only_incomplete(payload: Mapping[str, Any]) -> bool:
    reasons = payload.get("incomplete_reasons")
    if not isinstance(reasons, (list, tuple)) or not reasons:
        return False
    norm = [str(r).strip().lower() for r in reasons if isinstance(r, str) and r.strip()]
    if not norm or len(norm) != len(reasons):
        return False
    return all(r in _ROUTINE_INCOMPLETE_REASONS for r in norm)


def _has_partial_marker(payload: Mapping[str, Any], *, _depth: int = 0) -> bool:
    routine_incomplete = _is_routine_only_incomplete(payload)
    for key in _PARTIAL_BOOL_KEYS:
        if key == "incomplete" and routine_incomplete:
            continue
        if payload.get(key) is True:
            return True
    if payload.get("complete") is False:
        return True
    if str(payload.get("analysis_status") or "").strip().lower() == "partial":
        return True
    if str(payload.get("status") or "").strip().lower() == "partial":
        return True
    note = payload.get("coverage_note")
    if isinstance(note, str) and "partial scan" in note.lower():
        return True
    unreadable = payload.get("content_unreadable_classes")
    if isinstance(unreadable, int) and not isinstance(unreadable, bool) and unreadable > 0:
        return True
    cov = payload.get("coverage_pct")
    if isinstance(cov, (int, float)) and not isinstance(cov, bool) and float(cov) < 100.0:
        return True
    if _depth < 3:
        for container_key in _NESTED_PARTIAL_CONTAINER_KEYS:
            nested = payload.get(container_key)
            if isinstance(nested, Mapping) and _has_partial_marker(nested, _depth=_depth + 1):
                return True
    return False


def classify_audit_statuses(*, outputs: Any = None, status: str = "ok", error_type: str | None = None, error_message: str | None = None) -> tuple[str, str, str]:
    del error_message
    if status == "cancelled" or error_type == "CancelledError":
        return "ok", "cancelled", "cancelled"
    is_exc = status != "ok" or bool(error_type)
    transport = "error" if is_exc and not _is_application_error_type(error_type) else "ok"
    p = outputs if isinstance(outputs, Mapping) else None
    p_st, b, sub_err_count = (str(p.get("status") or "").strip().lower() if p is not None else ""), _batch_counts(p), _extract_sub_error_count(p)
    if status == "timeout" or error_type in _TIMEOUT_ERROR_TYPES or p_st == "timeout" or (bool(error_type) and "timeout" in str(error_type).lower()):
        execution = "timeout"
    elif is_exc or (p is not None and p.get("ok") is False) or p_st in _ERROR_PAYLOAD_STATUSES or (b is not None and b[0] == 0 and b[1] > 0):
        execution = "error"
    else:
        execution = "ok"
    if p is not None and (p.get("degraded") is True or p.get("decompile_timed_out") is True):
        analysis = "degraded"
    elif execution == "ok" and p is not None and (
        (b is not None and b[0] > 0 and b[1] > 0)
        or sub_err_count > 0
        or _has_partial_marker(p)
    ):
        analysis = "partial"
    else:
        analysis = "failed" if execution != "ok" else "complete"
    return transport, execution, analysis

class SandboxStepAuditScope:
    def __init__(
        self,
        max_steps: int = _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC,
        *,
        max_total_bytes: int = _DEFAULT_MAX_SANDBOX_EXEC_TOTAL_BYTES,
        error_step_reserve: int = _DEFAULT_SANDBOX_ERROR_STEP_RESERVE,
    ) -> None:
        self.max_steps = max(0, int(max_steps))
        self.max_total_bytes = max(0, int(max_total_bytes))
        self.error_step_reserve = max(0, int(error_step_reserve))
        self._lock, self._tool_counts, self._summary_emitted = Lock(), {}, False
        self.total_steps = self.logged_steps = self.suppressed_steps = self.error_steps = 0
        self.error_reserve_used = self.logged_bytes = self.byte_suppressed_steps = 0
    def _allow_step_internal(self, *, tool: str, status: str) -> tuple[bool, bool]:
        is_error = status != "ok"
        with self._lock:
            self.total_steps += 1
            if is_error:
                self.error_steps += 1
            self._tool_counts[tool] = self._tool_counts.get(tool, 0) + 1
            if self.max_total_bytes > 0 and self.logged_bytes >= self.max_total_bytes:
                self.suppressed_steps += 1
                self.byte_suppressed_steps += 1
                return False, False
            if self.logged_steps < self.max_steps:
                self.logged_steps += 1
                return True, False
            if is_error and self.error_reserve_used < self.error_step_reserve:
                self.logged_steps += 1
                self.error_reserve_used += 1
                return True, True
            self.suppressed_steps += 1
            return False, False
    def allow_step(self, *, tool: str, status: str) -> bool:
        return self._allow_step_internal(tool=tool, status=status)[0]
    def try_consume_bytes(self, nbytes: int, *, used_reserve: bool = False) -> bool:
        if self.max_total_bytes <= 0:
            with self._lock:
                self.logged_bytes += max(0, int(nbytes))
            return True
        size = max(0, int(nbytes))
        with self._lock:
            if self.logged_bytes + size <= self.max_total_bytes:
                self.logged_bytes += size
                return True
            self.logged_steps = max(0, self.logged_steps - 1)
            if used_reserve and self.error_reserve_used > 0:
                self.error_reserve_used -= 1
            self.suppressed_steps += 1
            self.byte_suppressed_steps += 1
            return False
    def release_failed_step(self, *, used_reserve: bool = False) -> None:
        with self._lock:
            self.logged_steps = max(0, self.logged_steps - 1)
            if used_reserve and self.error_reserve_used > 0:
                self.error_reserve_used -= 1
            self.suppressed_steps += 1
    def snapshot_for_summary(self) -> dict[str, Any] | None:
        with self._lock:
            if self._summary_emitted or self.suppressed_steps <= 0:
                return None
            self._summary_emitted = True
            top = [{"tool": k, "count": v} for k, v in sorted(self._tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
            return {
                "total_steps": self.total_steps, "logged_steps": self.logged_steps,
                "suppressed_steps": self.suppressed_steps, "error_steps": self.error_steps,
                "cap": self.max_steps, "logged_bytes": self.logged_bytes, "byte_cap": self.max_total_bytes,
                "top_tools": top,
            }

@dataclass(frozen=True)
class AuditLogConfig:
    enabled: bool = False
    audit_dir: Path = Path("telemetry/audit_io")
    max_payload_bytes: int = _DEFAULT_MAX_PAYLOAD_BYTES
    rotate_bytes: int = _DEFAULT_ROTATE_BYTES
    max_total_gb: float = _DEFAULT_MAX_TOTAL_GB
    queue_maxsize: int = _DEFAULT_QUEUE_MAXSIZE
    max_sandbox_steps_per_exec: int = _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC
    max_sandbox_step_payload_bytes: int = _DEFAULT_MAX_SANDBOX_STEP_PAYLOAD_BYTES
    max_sandbox_exec_total_bytes: int = _DEFAULT_MAX_SANDBOX_EXEC_TOTAL_BYTES
    @classmethod
    def from_env(cls, *, storage_root: Path | None = None) -> AuditLogConfig:
        raw_dir = os.environ.get("GHIDRA_MCP_AUDIT_DIR", "").strip()
        audit_dir = Path(raw_dir) if raw_dir else (Path(storage_root) / "telemetry" / "audit_io" if storage_root is not None else Path("telemetry/audit_io"))
        return cls(
            enabled=_env_bool("GHIDRA_MCP_AUDIT_FULL_IO", False), audit_dir=audit_dir,
            max_payload_bytes=_env_num("GHIDRA_MCP_AUDIT_MAX_PAYLOAD_BYTES", _DEFAULT_MAX_PAYLOAD_BYTES, int, 4096),
            rotate_bytes=_env_num("GHIDRA_MCP_AUDIT_ROTATE_BYTES", _DEFAULT_ROTATE_BYTES, int, 65536),
            max_total_gb=_env_num("GHIDRA_MCP_AUDIT_MAX_TOTAL_GB", _DEFAULT_MAX_TOTAL_GB, float, 0.05),
            max_sandbox_steps_per_exec=_env_num("GHIDRA_MCP_AUDIT_MAX_SANDBOX_STEPS", _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC, int, 1),
            max_sandbox_step_payload_bytes=_env_num("GHIDRA_MCP_AUDIT_MAX_STEP_PAYLOAD_BYTES", _DEFAULT_MAX_SANDBOX_STEP_PAYLOAD_BYTES, int, 256),
            max_sandbox_exec_total_bytes=_env_num("GHIDRA_MCP_AUDIT_MAX_EXEC_TOTAL_BYTES", _DEFAULT_MAX_SANDBOX_EXEC_TOTAL_BYTES, int, 4096),
        )
def _resolve_client_name(client_name: str | None, fallback: str | None) -> str | None:
    return client_name if client_name else (fallback or ("" if client_name == "" else None))
@contextmanager
def audit_http_context(*, mcp_session_id: str | None = None, client_name: str | None = None, tool: str | None = None) -> Iterator[None]:
    ctx = dict(_AUDIT_HTTP_CTX.get() or {})
    if mcp_session_id:
        ctx["mcp_session_id"] = str(mcp_session_id)
    if client_name:
        ctx["client_name"] = str(client_name)
    if tool and (t := str(tool).strip()) and t != "?":
        ctx["tool"] = t
    token = _AUDIT_HTTP_CTX.set(ctx or None)
    try:
        yield
    finally:
        _AUDIT_HTTP_CTX.reset(token)
def _fastmcp_request_session_id() -> str | None:
    try:
        from mcp.server.lowlevel.server import request_ctx  # type: ignore[import-untyped]
        rc = request_ctx.get(None)
    except Exception:
        return None
    if rc is None:
        return None
    headers, sess = getattr(getattr(rc, "request", None), "headers", None), getattr(rc, "session", None)
    return next((c.strip() for c in (headers.get("mcp-session-id") if headers is not None else None, getattr(rc, "session_id", None), getattr(sess, "session_id", None) if sess is not None else None) if isinstance(c, str) and c.strip()), None)
@contextmanager
def audit_call_context(*, call_id: str | None = None, trace_id: str | None = None, tool: str | None = None, mcp_session_id: str | None = None, client_name: str | None = None) -> Iterator[str]:
    cid, http_ctx = call_id or uuid.uuid4().hex, _AUDIT_HTTP_CTX.get() or {}
    payload: dict[str, Any] = {
        "call_id": cid, "mcp_session_id": mcp_session_id or http_ctx.get("mcp_session_id") or _fastmcp_request_session_id(),
        "client_name": _resolve_client_name(client_name, http_ctx.get("client_name")),
        **({"trace_id": trace_id} if trace_id else {}),
        **({"tool": rt} if (rt := _resolve_tool_name(tool, http_ctx, fallback="")) else {}),
    }
    token = _AUDIT_CALL_CTX.set(payload)
    try:
        yield cid
    finally:
        if (logger := _ACTIVE_AUDIT_LOGGER) is not None and logger.enabled:
            logger.flush_call_sandbox_summary(cid)
        _AUDIT_CALL_CTX.reset(token)
@contextmanager
def audit_sandbox_execution(max_steps: int | None = None, max_total_bytes: int | None = None) -> Iterator[SandboxStepAuditScope]:
    logger = _ACTIVE_AUDIT_LOGGER
    cap = max_steps if max_steps is not None else (logger.config.max_sandbox_steps_per_exec if logger is not None else _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC)
    byte_cap = max_total_bytes if max_total_bytes is not None else (logger.config.max_sandbox_exec_total_bytes if logger is not None else _DEFAULT_MAX_SANDBOX_EXEC_TOTAL_BYTES)
    scope, started_at = SandboxStepAuditScope(max_steps=cap, max_total_bytes=byte_cap), time.time()
    token = _AUDIT_SANDBOX_SCOPE.set(scope)
    try:
        yield scope
    finally:
        if (active := _ACTIVE_AUDIT_LOGGER) is not None and active.enabled and (summary := scope.snapshot_for_summary()) is not None:
            active.record_sandbox_step_summary(started_at=started_at, ended_at=time.time(), **summary)
        _AUDIT_SANDBOX_SCOPE.reset(token)
def current_audit_context() -> dict[str, Any]:
    if (call_ctx := _AUDIT_CALL_CTX.get()) is not None:
        out = dict(call_ctx)
        if not out.get("mcp_session_id") and (sid := _fastmcp_request_session_id()):
            out["mcp_session_id"] = sid
        return out
    if (http_ctx := _AUDIT_HTTP_CTX.get()) is not None:
        return {"mcp_session_id": http_ctx.get("mcp_session_id") or _fastmcp_request_session_id(), "client_name": http_ctx.get("client_name"), **({"tool": http_ctx["tool"]} if http_ctx.get("tool") else {})}
    return {"mcp_session_id": sid, "client_name": None} if (sid := _fastmcp_request_session_id()) else {}

class FullAuditLogger:
    """异步全量调用审计日志落盘器（支持开关控制、gzip 轮转与磁盘配额上限）。"""
    def __init__(self, config: AuditLogConfig) -> None:
        self.config, self._enabled, self._lock, self._closed = config, bool(config.enabled), Lock(), False
        self._events_written = self._events_dropped = self._rotations = self._rotation_seq = self._current_bytes = 0
        self._active_path, self._queue, self._stop_event = config.audit_dir / "active.jsonl", None, Event()
        self._writer_thread: Thread | None = None
        self._file_handle: Any = None
        self._call_sandbox_scopes: dict[str, tuple[SandboxStepAuditScope, float]] = {}
        if self._enabled:
            config.audit_dir.mkdir(parents=True, exist_ok=True)
            self._open_active_file()
            self._queue = queue.Queue(maxsize=max(64, int(config.queue_maxsize)))
            self._writer_thread = Thread(target=self._writer_loop, name="ghidra-mcp-audit-io", daemon=True)
            self._writer_thread.start()
    @property
    def enabled(self) -> bool: return self._enabled and not self._closed
    def _open_active_file(self) -> None:
        self._active_path.parent.mkdir(parents=True, exist_ok=True)
        self._file_handle = open(self._active_path, "a", encoding="utf-8")
        try:
            self._current_bytes = self._active_path.stat().st_size
        except OSError:
            self._current_bytes = 0
    def _close_handle(self) -> None:
        if self._file_handle is not None:
            try:
                self._file_handle.flush()
                self._file_handle.close()
            except Exception:
                pass
            self._file_handle = None
    def _rotate_active_file(self) -> None:
        self._close_handle()
        if self._active_path.exists() and self._active_path.stat().st_size > 0:
            self._rotation_seq += 1
            gz_path = self.config.audit_dir / f"calls-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{self._rotation_seq:04d}.jsonl.gz"
            tmp = gz_path.with_suffix(".gz.tmp")
            try:
                with open(self._active_path, "rb") as src, gzip.open(tmp, "wb", compresslevel=6) as dst:
                    shutil.copyfileobj(src, dst, length=256 * 1024)
                os.replace(tmp, gz_path)
                self._active_path.unlink(missing_ok=True)
                with self._lock:
                    self._rotations += 1
            except Exception:
                _LOGGER.debug("审计日志 gzip 轮转失败", exc_info=True)
                tmp.unlink(missing_ok=True)
        self._enforce_disk_quota()
        self._open_active_file()
    def _enforce_disk_quota(self) -> None:
        max_b = int(self.config.max_total_gb * 1024**3)
        try:
            archives = sorted(self.config.audit_dir.glob("calls-*.jsonl.gz"), key=lambda p: p.stat().st_mtime)
            total = sum(p.stat().st_size for p in archives) + (self._active_path.stat().st_size if self._active_path.exists() else 0)
            for old in archives:
                if total <= max_b:
                    break
                total -= old.stat().st_size
                old.unlink(missing_ok=True)
        except Exception:
            _LOGGER.debug("审计日志磁盘配额清理异常", exc_info=True)
    def _writer_loop(self) -> None:
        assert self._queue is not None
        while True:
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                if self._stop_event.is_set():
                    break
                continue
            self._queue.task_done()
            if item is _STOP_SENTINEL:
                break
            batch = [item]
            while len(batch) < _WRITER_BATCH_SIZE:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                self._queue.task_done()
                if nxt is _STOP_SENTINEL:
                    self._write_batch(batch)
                    return
                batch.append(nxt)
            self._write_batch(batch)
    def _write_batch(self, lines: list[str]) -> None:
        if not lines:
            return
        try:
            if self._file_handle is None:
                self._open_active_file()
            payload = "\n".join(lines) + "\n"
            self._file_handle.write(payload)
            self._file_handle.flush()
            self._current_bytes += len(payload.encode("utf-8", errors="replace"))
            with self._lock:
                self._events_written += len(lines)
            if self._current_bytes >= self.config.rotate_bytes:
                self._rotate_active_file()
        except Exception:
            _LOGGER.debug("审计日志写入失败", exc_info=True)
    def _enqueue_line(self, line: str) -> None:
        if not self.enabled or self._queue is None:
            return
        try:
            self._queue.put_nowait(line)
        except queue.Full:
            with self._lock:
                self._events_dropped += 1
    def _enqueue(self, record: Mapping[str, Any]) -> None:
        if not self.enabled or self._queue is None:
            return
        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception:
            return
        self._enqueue_line(line)
    def _io_fields(self, inputs: Any, outputs: Any, *, max_bytes: int | None = None) -> dict[str, Any]:
        limit = self.config.max_payload_bytes if max_bytes is None else max_bytes
        bi, ib, it = _bound_payload(inputs, limit)
        bo, ob, ot = _bound_payload(outputs, limit)
        return {"inputs": bi, "input_bytes": ib, "input_truncated": it, "outputs": bo, "output_bytes": ob, "output_truncated": ot}
    @staticmethod
    def _base_record(event_type: str, ctx: Mapping[str, Any], started_at: float, ended_at: float, *, include_parent: bool = True) -> dict[str, Any]:
        return {
            "event_type": event_type, **({"parent_call_id": ctx.get("call_id")} if include_parent else {}),
            "trace_id": ctx.get("trace_id"), "mcp_session_id": ctx.get("mcp_session_id"), "client_name": ctx.get("client_name"),
            "ts_start": _now_iso(started_at), "ts_end": _now_iso(ended_at), "duration_ms": round(max(0.0, (ended_at - started_at) * 1000.0), 3),
        }
    @staticmethod
    def _error_fields(et: str | None, em: str | None) -> dict[str, Any]:
        return {**({"error_type": et} if et else {}), **({"error_message": _redact_string(em)} if em else {})}
    def record_mcp_tool(
        self, *, call_id: str, tool: str, mode: str, started_at: float, ended_at: float,
        inputs: Mapping[str, Any] | None, outputs: Any = None, status: str = "ok",
        transport_status: str | None = None, execution_status: str | None = None, analysis_status: str | None = None,
        error_type: str | None = None, error_message: str | None = None, timing: Mapping[str, Any] | None = None,
        trace_id: str | None = None, mcp_session_id: str | None = None, client_name: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        ct, ce, ca = classify_audit_statuses(outputs=outputs, status=status, error_type=error_type, error_message=error_message)
        fe = execution_status or ce
        et, em = _extract_payload_error(outputs, error_type, error_message)
        sub_err_count = _extract_sub_error_count(outputs if isinstance(outputs, Mapping) else None)
        self._enqueue({
            **self._base_record("mcp_tool", ctx, started_at, ended_at, include_parent=False),
            "call_id": call_id, "trace_id": trace_id or ctx.get("trace_id"),
            "mcp_session_id": mcp_session_id or ctx.get("mcp_session_id"), "client_name": _resolve_client_name(client_name, ctx.get("client_name")),
            "tool": _resolve_tool_name(tool, ctx), "mode": mode, "status": "error" if (status == "ok" and fe != "ok") else status,
            "transport_status": transport_status or ct, "execution_status": fe, "analysis_status": analysis_status or ca,
            **({"sub_error_count": sub_err_count} if sub_err_count > 0 else {}),
            **self._io_fields(dict(inputs or {}), outputs), **({"timing": dict(timing)} if timing else {}), **self._error_fields(et, em),
        })
    def _fallback_sandbox_scope(self, call_id: str | None) -> SandboxStepAuditScope | None:
        if not call_id:
            return None
        with self._lock:
            if (e := self._call_sandbox_scopes.get(call_id)) is not None:
                return e[0]
            if len(self._call_sandbox_scopes) > 256:
                self._call_sandbox_scopes.pop(next(iter(self._call_sandbox_scopes)), None)
            scope = SandboxStepAuditScope(
                max_steps=self.config.max_sandbox_steps_per_exec,
                max_total_bytes=self.config.max_sandbox_exec_total_bytes,
            )
            self._call_sandbox_scopes[call_id] = (scope, time.time())
            return scope
    def flush_call_sandbox_summary(self, call_id: str | None) -> None:
        if not call_id or not self.enabled:
            return
        with self._lock:
            entry = self._call_sandbox_scopes.pop(call_id, None)
        if entry is not None and (summary := entry[0].snapshot_for_summary()) is not None:
            self.record_sandbox_step_summary(started_at=entry[1], ended_at=time.time(), **summary)
    def record_sandbox_step_summary(
        self, *, total_steps: int, logged_steps: int, suppressed_steps: int, error_steps: int = 0,
        cap: int | None = None, logged_bytes: int | None = None, byte_cap: int | None = None,
        top_tools: list[dict[str, Any]] | None = None, started_at: float | None = None, ended_at: float | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx, now = current_audit_context(), time.time()
        self._enqueue({
            **self._base_record("sandbox_step_summary", ctx, now if started_at is None else started_at, now if ended_at is None else ended_at),
            "tool": _resolve_tool_name(None, ctx, fallback="ghidra_exec"), "status": "error" if error_steps else "ok",
            "total_steps": int(total_steps), "logged_steps": int(logged_steps), "suppressed_steps": int(suppressed_steps),
            "error_steps": int(error_steps), "cap": int(self.config.max_sandbox_steps_per_exec if cap is None else cap),
            **({"logged_bytes": int(logged_bytes)} if logged_bytes is not None else {}),
            **({"byte_cap": int(byte_cap)} if byte_cap is not None else {}),
            **({"top_tools": top_tools} if top_tools else {}),
        })
    def record_sandbox_step(
        self, *, step_index: int, tool: str, started_at: float, ended_at: float, args: Any = None,
        kwargs: Mapping[str, Any] | None = None, output: Any = None, status: str = "ok",
        error_type: str | None = None, error_message: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        rtool = _resolve_tool_name(tool, ctx)
        scope = _AUDIT_SANDBOX_SCOPE.get() or self._fallback_sandbox_scope(ctx.get("call_id"))
        used_reserve = False
        if scope is not None:
            allowed, used_reserve = scope._allow_step_internal(tool=rtool, status=status)
            if not allowed:
                return
        raw_in = {**({"args": list(args)} if args else {}), **({"kwargs": dict(kwargs)} if kwargs else {})}
        record = {
            **self._base_record("sandbox_step", ctx, started_at, ended_at),
            "step_index": int(step_index), "tool": rtool, "status": status,
            **self._io_fields(raw_in, output, max_bytes=self.config.max_sandbox_step_payload_bytes),
            **self._error_fields(error_type, error_message),
        }
        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception:
            if scope is not None:
                scope.release_failed_step(used_reserve=used_reserve)
            return
        if scope is not None and not scope.try_consume_bytes(len(line.encode("utf-8", errors="replace")), used_reserve=used_reserve):
            return
        self._enqueue_line(line)
    def record_sidecar_call(
        self, *, engine: str, target: str, operation: str, started_at: float, ended_at: float,
        request_payload: Any = None, response_payload: Any = None, status: str = "ok", http_status: int | None = None,
        error_type: str | None = None, error_message: str | None = None, meta: Mapping[str, Any] | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        self._enqueue({
            **self._base_record("sidecar_call", ctx, started_at, ended_at),
            "tool": f"sidecar:{engine}.{operation}", "parent_tool": _resolve_tool_name(None, ctx, fallback="") or None,
            "engine": engine, "target": target, "operation": operation, "status": status,
            **self._io_fields(request_payload, response_payload),
            **({"http_status": int(http_status)} if http_status is not None else {}),
            **({"meta": _redact_structure(dict(meta))} if meta else {}),
            **self._error_fields(error_type, error_message),
        })
    def flush(self, timeout_seconds: float = 5.0) -> None:
        if self._enabled and self._queue is not None:
            deadline = time.monotonic() + max(0.1, timeout_seconds)
            while not self._queue.empty() and time.monotonic() < deadline:
                time.sleep(0.01)
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._enabled and self._queue is not None:
            self._stop_event.set()
            try:
                self._queue.put(_STOP_SENTINEL, timeout=2.0)
            except Exception:
                pass
            if self._writer_thread is not None and self._writer_thread.is_alive():
                self._writer_thread.join(timeout=5.0)
        self._close_handle()
    def stats(self) -> dict[str, Any]:
        disk_b = arch = 0
        if self._enabled and self.config.audit_dir.exists():
            try:
                disk_b += self._active_path.stat().st_size if self._active_path.exists() else 0
                for p in self.config.audit_dir.glob("calls-*.jsonl.gz"):
                    arch, disk_b = arch + 1, disk_b + p.stat().st_size
            except OSError:
                pass
        with self._lock:
            w, d, r = self._events_written, self._events_dropped, self._rotations
        return {"enabled": self._enabled, "audit_dir": str(self.config.audit_dir) if self._enabled else None, "events_written": w, "events_dropped": d, "rotations": r, "archive_files": arch, "disk_mb": round(disk_b / (1024.0 * 1024.0), 2), "max_total_gb": self.config.max_total_gb, "max_payload_bytes": self.config.max_payload_bytes, "max_sandbox_step_payload_bytes": self.config.max_sandbox_step_payload_bytes, "max_sandbox_exec_total_bytes": self.config.max_sandbox_exec_total_bytes}
def get_active_audit_logger() -> FullAuditLogger | None: return _ACTIVE_AUDIT_LOGGER
def set_active_audit_logger(logger: FullAuditLogger | None) -> None:
    global _ACTIVE_AUDIT_LOGGER
    _ACTIVE_AUDIT_LOGGER = logger
def record_sandbox_step_audit(**kwargs: Any) -> None:
    if (logger := _ACTIVE_AUDIT_LOGGER) is not None and logger.enabled:
        logger.record_sandbox_step(**kwargs)
def record_sidecar_audit(**kwargs: Any) -> None:
    if (logger := _ACTIVE_AUDIT_LOGGER) is not None and logger.enabled:
        logger.record_sidecar_call(**kwargs)
