"""全量平台调用审计日志系统（可一键全开/全关，完整入参出参 + 沙箱每步子调用 + Sidecar 底层交互）。

设计原则：
- 全局一键开关：`GHIDRA_MCP_AUDIT_FULL_IO=true|false`（默认关闭）。关闭时热路径零序列化、零线程、零磁盘写入。
- 完整保留入参/出参：不做 256 字符或 10 项列表截断；仅对敏感字段（token/secret/password/api_key/auth/cookie 及 Bearer）做脱敏。
- 单条载荷防爆保护：超过 `max_payload_bytes`（默认 1 MiB）时保留头尾片段 + `sha256` + 原始字节数。
- 跨层追踪关联：通过 `ContextVar` 自动将 `mcp_session_id`、`client_name`、`trace_id`、`call_id` 传播到 `ghidra_exec` 每一步 `sandbox_step` 与所有 `sidecar_call`（Triage / Unidbg / Delamain / SymExec）。
- 异步无阻塞落盘：独立后台线程批量写入 `active.jsonl`，按体积轮转并自动 `gzip` 压缩为 `calls-YYYYMMDD-HHMMSS-NNN.jsonl.gz`，按总磁盘配额自动淘汰最旧归档。
"""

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

_DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024  # 1 MiB per inputs/outputs field
_DEFAULT_ROTATE_BYTES = 50 * 1024 * 1024  # 50 MiB uncompressed before gzip rotation
_DEFAULT_MAX_TOTAL_GB = 10.0
_DEFAULT_QUEUE_MAXSIZE = 8192
_DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC = 50
_WRITER_BATCH_SIZE = 64
_STOP_SENTINEL = object()

_ERROR_PAYLOAD_STATUSES = frozenset({"invalid_request", "sample_fault", "error", "timeout"})
_TIMEOUT_ERROR_TYPES = frozenset({"TimeoutError", "SandboxTimeoutError", "FutureTimeoutError"})

# Errors raised by the tool itself: the request reached the tool cleanly over HTTP/MCP.
_APPLICATION_ERROR_TYPES = frozenset(
    {
        "ToolInputError",
        "SandboxError",
        "SandboxSecurityError",
        "SandboxTimeoutError",
        "ProgramBusyError",
        "ValueError",
        "TypeError",
        "NameError",
        "KeyError",
        "IndexError",
        "AttributeError",
        "ZeroDivisionError",
    }
)

_SENSITIVE_KEY_PARTS = ("token", "secret", "password", "auth", "cookie", "api_key", "apikey")
_BEARER_SECRET_RE = re.compile(r"\b(Bearer)\s+\S+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b([A-Za-z0-9_]*(?:token|secret|password|auth|cookie|api_key|apikey)[A-Za-z0-9_]*)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)

_AUDIT_HTTP_CTX: ContextVar[dict[str, str] | None] = ContextVar(
    "ghidra_mcp_audit_http_ctx",
    default=None,
)
_AUDIT_CALL_CTX: ContextVar[dict[str, Any] | None] = ContextVar(
    "ghidra_mcp_audit_call_ctx",
    default=None,
)
_AUDIT_SANDBOX_SCOPE: ContextVar[SandboxStepAuditScope | None] = ContextVar(
    "ghidra_mcp_audit_sandbox_scope",
    default=None,
)

_ACTIVE_AUDIT_LOGGER: FullAuditLogger | None = None


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _env_float(name: str, default: float, *, minimum: float = 0.05) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, float(raw.strip()))
    except ValueError:
        return default


def _now_iso(ts: float | None = None) -> str:
    dt = datetime.now(UTC) if ts is None else datetime.fromtimestamp(ts, tz=UTC)
    return dt.isoformat().replace("+00:00", "Z")


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def _redact_string(text: str) -> str:
    if not text:
        return text
    redacted = _BEARER_SECRET_RE.sub(r"\1 <redacted>", text)
    return _KV_SECRET_RE.sub(r"\1\2<redacted>", redacted)


def _redact_structure(value: Any, *, _depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {
            "__bytes__": True,
            "length": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "hex_preview": raw[:256].hex(),
        }
    if _depth >= 24:
        return _redact_string(str(value))
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            out[ks] = "<redacted>" if _is_sensitive_key(ks) else _redact_structure(v, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_structure(item, _depth=_depth + 1) for item in value]
    if isinstance(value, set):
        return [_redact_structure(item, _depth=_depth + 1) for item in sorted(value, key=str)]
    return _redact_string(str(value))


def _bound_payload(value: Any, max_bytes: int) -> tuple[Any, int, bool]:
    """脱敏并按 `max_bytes` 上限保护单字段体积；未超限时原样保留完整结构。"""

    redacted = _redact_structure(value)
    try:
        serialized = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:
        serialized = _redact_string(str(redacted))
        redacted = serialized
    raw_bytes = serialized.encode("utf-8", errors="replace")
    size = len(raw_bytes)
    if size <= max_bytes:
        return redacted, size, False

    digest = hashlib.sha256(raw_bytes).hexdigest()
    keep = max(1024, max_bytes // 4)
    head = serialized[:keep]
    tail = serialized[-keep:] if len(serialized) > keep * 2 else ""
    wrapped = {
        "__truncated__": True,
        "original_bytes": size,
        "sha256": digest,
        "head": head,
        "tail": tail,
    }
    return wrapped, size, True


def _resolve_tool_name(
    tool: str | None,
    ctx: Mapping[str, Any] | None = None,
    fallback: str = "unknown_tool",
) -> str:
    if isinstance(tool, str):
        cleaned = tool.strip()
        if cleaned and cleaned != "?":
            return cleaned
    if ctx is not None:
        ctx_tool = ctx.get("tool")
        if isinstance(ctx_tool, str):
            cleaned = ctx_tool.strip()
            if cleaned and cleaned != "?":
                return cleaned
    return fallback


def _batch_counts(payload: Mapping[str, Any] | None) -> tuple[int, int] | None:
    if payload is None:
        return None
    raw_ok = payload.get("ok_count")
    raw_err = payload.get("error_count")
    if isinstance(raw_ok, bool) or isinstance(raw_err, bool):
        return None
    if isinstance(raw_ok, int) and isinstance(raw_err, int):
        return raw_ok, raw_err
    return None


def _first_batch_error_message(payload: Mapping[str, Any]) -> str:
    sub_errors = payload.get("sub_errors")
    candidates: list[Any] = []
    if isinstance(sub_errors, Mapping):
        for key in ("samples", "errors", "items"):
            seq = sub_errors.get(key)
            if isinstance(seq, (list, tuple)):
                candidates.extend(seq)
        for key in ("error", "error_message", "message", "detail"):
            val = sub_errors.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    elif isinstance(sub_errors, (list, tuple)):
        candidates.extend(sub_errors)

    results = payload.get("results")
    if isinstance(results, (list, tuple)):
        for item in results:
            if isinstance(item, Mapping):
                if item.get("ok") is False or "error" in item or "error_message" in item:
                    candidates.append(item)

    for item in candidates:
        if isinstance(item, str) and item.strip():
            return item.strip()
        if isinstance(item, Mapping):
            for key in ("error", "error_message", "message", "detail"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()

    for key in ("error", "error_message", "message"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "batch_failed"


def _extract_payload_error(
    outputs: Any,
    error_type: str | None,
    error_message: str | None,
) -> tuple[str | None, str | None]:
    eff_type = error_type
    eff_msg = error_message
    if not isinstance(outputs, Mapping):
        return eff_type, eff_msg

    if outputs.get("ok") is False:
        if not eff_type:
            raw_status = outputs.get("status")
            cleaned = str(raw_status).strip() if raw_status is not None else ""
            eff_type = cleaned or "tool_error"
        if not eff_msg:
            raw_err = outputs.get("error") or outputs.get("message")
            cleaned_err = str(raw_err).strip() if raw_err is not None else ""
            eff_msg = cleaned_err or str(eff_type)
        return eff_type, eff_msg

    batch = _batch_counts(outputs)
    if batch is not None and batch[0] == 0 and batch[1] > 0:
        if not eff_type:
            eff_type = "batch_failed"
        if not eff_msg:
            eff_msg = _first_batch_error_message(outputs)

    return eff_type, eff_msg


def classify_audit_statuses(
    *,
    outputs: Any = None,
    status: str = "ok",
    error_type: str | None = None,
    error_message: str | None = None,
) -> tuple[str, str, str]:
    """Compute layered ``(transport_status, execution_status, analysis_status)``."""
    del error_message
    is_exception = status != "ok" or bool(error_type)
    transport_status = "error" if is_exception and error_type not in _APPLICATION_ERROR_TYPES else "ok"

    payload = outputs if isinstance(outputs, Mapping) else None
    payload_status = str(payload.get("status") or "").strip().lower() if payload is not None else ""
    batch = _batch_counts(payload)
    is_batch_all_failed = batch is not None and batch[0] == 0 and batch[1] > 0
    is_batch_partial = batch is not None and batch[0] > 0 and batch[1] > 0

    is_timeout = (
        status == "timeout"
        or (error_type in _TIMEOUT_ERROR_TYPES)
        or payload_status == "timeout"
        or (bool(error_type) and "timeout" in str(error_type).lower())
    )
    if is_timeout:
        execution_status = "timeout"
    elif (
        is_exception
        or (payload is not None and payload.get("ok") is False)
        or payload_status in _ERROR_PAYLOAD_STATUSES
        or is_batch_all_failed
    ):
        execution_status = "error"
    else:
        execution_status = "ok"

    if payload is not None and (
        payload.get("degraded") is True or payload.get("decompile_timed_out") is True
    ):
        analysis_status = "degraded"
    elif is_batch_partial and execution_status == "ok":
        analysis_status = "partial"
    elif execution_status != "ok":
        analysis_status = "failed"
    else:
        analysis_status = "complete"

    return transport_status, execution_status, analysis_status


class SandboxStepAuditScope:
    """Thread-safe per-execution cap for ``sandbox_step`` audit records."""

    def __init__(self, max_steps: int = _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC) -> None:
        self.max_steps = max(0, int(max_steps))
        self._lock = Lock()
        self.total_steps = 0
        self.logged_steps = 0
        self.suppressed_steps = 0
        self.error_steps = 0
        self._tool_counts: dict[str, int] = {}
        self._summary_emitted = False

    def allow_step(self, *, tool: str, status: str) -> bool:
        with self._lock:
            self.total_steps += 1
            if status != "ok":
                self.error_steps += 1
            self._tool_counts[tool] = self._tool_counts.get(tool, 0) + 1
            if self.logged_steps < self.max_steps:
                self.logged_steps += 1
                return True
            self.suppressed_steps += 1
            return False

    def snapshot_for_summary(self) -> dict[str, Any] | None:
        with self._lock:
            if self._summary_emitted or self.suppressed_steps <= 0:
                return None
            self._summary_emitted = True
            top_tools = sorted(
                self._tool_counts.items(),
                key=lambda kv: (-kv[1], kv[0]),
            )[:10]
            return {
                "total_steps": self.total_steps,
                "logged_steps": self.logged_steps,
                "suppressed_steps": self.suppressed_steps,
                "error_steps": self.error_steps,
                "cap": self.max_steps,
                "top_tools": [{"tool": k, "count": v} for k, v in top_tools],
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

    @classmethod
    def from_env(cls, *, storage_root: Path | None = None) -> AuditLogConfig:
        enabled = _env_bool("GHIDRA_MCP_AUDIT_FULL_IO", False)
        raw_dir = os.environ.get("GHIDRA_MCP_AUDIT_DIR", "").strip()
        if raw_dir:
            audit_dir = Path(raw_dir)
        elif storage_root is not None:
            audit_dir = Path(storage_root) / "telemetry" / "audit_io"
        else:
            audit_dir = Path("telemetry/audit_io")
        return cls(
            enabled=enabled,
            audit_dir=audit_dir,
            max_payload_bytes=_env_int(
                "GHIDRA_MCP_AUDIT_MAX_PAYLOAD_BYTES",
                _DEFAULT_MAX_PAYLOAD_BYTES,
                minimum=4096,
            ),
            rotate_bytes=_env_int(
                "GHIDRA_MCP_AUDIT_ROTATE_BYTES",
                _DEFAULT_ROTATE_BYTES,
                minimum=65536,
            ),
            max_total_gb=_env_float(
                "GHIDRA_MCP_AUDIT_MAX_TOTAL_GB",
                _DEFAULT_MAX_TOTAL_GB,
                minimum=0.05,
            ),
            max_sandbox_steps_per_exec=_env_int(
                "GHIDRA_MCP_AUDIT_MAX_SANDBOX_STEPS",
                _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC,
                minimum=1,
            ),
        )


@contextmanager
def audit_http_context(
    *,
    mcp_session_id: str | None = None,
    client_name: str | None = None,
    tool: str | None = None,
) -> Iterator[None]:
    prev = _AUDIT_HTTP_CTX.get() or {}
    ctx: dict[str, str] = dict(prev)
    if mcp_session_id:
        ctx["mcp_session_id"] = str(mcp_session_id)
    if client_name:
        ctx["client_name"] = str(client_name)
    if tool and str(tool).strip() and str(tool).strip() != "?":
        ctx["tool"] = str(tool).strip()
    token = _AUDIT_HTTP_CTX.set(ctx or None)
    try:
        yield
    finally:
        _AUDIT_HTTP_CTX.reset(token)


def _fastmcp_request_session_id() -> str | None:
    """Best-effort fallback: read ``mcp-session-id`` from FastMCP's request_ctx ContextVar."""
    try:
        from mcp.server.lowlevel.server import request_ctx  # type: ignore[import-untyped]

        rc = request_ctx.get(None)
    except Exception:
        return None
    if rc is None:
        return None
    req = getattr(rc, "request", None)
    if req is not None:
        headers = getattr(req, "headers", None)
        if headers is not None:
            sid = headers.get("mcp-session-id")
            if isinstance(sid, str) and sid.strip():
                return sid.strip()
    for attr in ("session_id",):
        val = getattr(rc, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    sess = getattr(rc, "session", None)
    if sess is not None:
        val = getattr(sess, "session_id", None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


@contextmanager
def audit_call_context(
    *,
    call_id: str | None = None,
    trace_id: str | None = None,
    tool: str | None = None,
    mcp_session_id: str | None = None,
    client_name: str | None = None,
) -> Iterator[str]:
    cid = call_id or uuid.uuid4().hex
    http_ctx = _AUDIT_HTTP_CTX.get() or {}
    resolved_sid = mcp_session_id or http_ctx.get("mcp_session_id") or _fastmcp_request_session_id()
    resolved_client = (
        client_name
        if client_name
        else (http_ctx.get("client_name") or ("" if client_name == "" else None))
    )
    payload: dict[str, Any] = {
        "call_id": cid,
        "mcp_session_id": resolved_sid,
        "client_name": resolved_client,
    }
    if trace_id:
        payload["trace_id"] = trace_id
    resolved_tool = _resolve_tool_name(tool, http_ctx, fallback="")
    if resolved_tool:
        payload["tool"] = resolved_tool
    token = _AUDIT_CALL_CTX.set(payload)
    try:
        yield cid
    finally:
        active_logger = _ACTIVE_AUDIT_LOGGER
        if active_logger is not None and active_logger.enabled:
            active_logger.flush_call_sandbox_summary(cid)
        _AUDIT_CALL_CTX.reset(token)


@contextmanager
def audit_sandbox_execution(
    max_steps: int | None = None,
) -> Iterator[SandboxStepAuditScope]:
    """Bound ``sandbox_step`` records for one ``ghidra_exec`` run and emit a summary if capped."""
    logger = _ACTIVE_AUDIT_LOGGER
    effective_cap = (
        max_steps
        if max_steps is not None
        else (
            logger.config.max_sandbox_steps_per_exec
            if logger is not None
            else _DEFAULT_MAX_SANDBOX_STEPS_PER_EXEC
        )
    )
    scope = SandboxStepAuditScope(max_steps=effective_cap)
    token = _AUDIT_SANDBOX_SCOPE.set(scope)
    started_at = time.time()
    try:
        yield scope
    finally:
        ended_at = time.time()
        active_logger = _ACTIVE_AUDIT_LOGGER
        if active_logger is not None and active_logger.enabled:
            summary = scope.snapshot_for_summary()
            if summary is not None:
                active_logger.record_sandbox_step_summary(
                    started_at=started_at,
                    ended_at=ended_at,
                    **summary,
                )
        _AUDIT_SANDBOX_SCOPE.reset(token)


def current_audit_context() -> dict[str, Any]:
    call_ctx = _AUDIT_CALL_CTX.get()
    if call_ctx is not None:
        out = dict(call_ctx)
        if not out.get("mcp_session_id"):
            fallback_sid = _fastmcp_request_session_id()
            if fallback_sid:
                out["mcp_session_id"] = fallback_sid
        return out
    http_ctx = _AUDIT_HTTP_CTX.get()
    if http_ctx is not None:
        sid = http_ctx.get("mcp_session_id") or _fastmcp_request_session_id()
        return {
            "mcp_session_id": sid,
            "client_name": http_ctx.get("client_name"),
            **({"tool": http_ctx["tool"]} if http_ctx.get("tool") else {}),
        }
    fallback_sid = _fastmcp_request_session_id()
    if fallback_sid:
        return {"mcp_session_id": fallback_sid, "client_name": None}
    return {}


class FullAuditLogger:
    """异步全量调用审计日志落盘器（支持开关控制、gzip 轮转与磁盘配额上限）。"""

    def __init__(self, config: AuditLogConfig) -> None:
        self.config = config
        self._enabled = bool(config.enabled)
        self._lock = Lock()
        self._events_written = 0
        self._events_dropped = 0
        self._rotations = 0
        self._rotation_seq = 0
        self._closed = False
        self._active_path = config.audit_dir / "active.jsonl"
        self._queue: queue.Queue[Any] | None = None
        self._stop_event = Event()
        self._writer_thread: Thread | None = None
        self._file_handle: Any = None
        self._current_bytes = 0
        self._call_sandbox_scopes: dict[str, tuple[SandboxStepAuditScope, float]] = {}

        if self._enabled:
            config.audit_dir.mkdir(parents=True, exist_ok=True)
            self._open_active_file()
            self._queue = queue.Queue(maxsize=max(64, int(config.queue_maxsize)))
            self._writer_thread = Thread(
                target=self._writer_loop,
                name="ghidra-mcp-audit-io",
                daemon=True,
            )
            self._writer_thread.start()

    @property
    def enabled(self) -> bool:
        return self._enabled and not self._closed

    def _open_active_file(self) -> None:
        self._active_path.parent.mkdir(parents=True, exist_ok=True)
        self._file_handle = open(self._active_path, "a", encoding="utf-8")
        try:
            self._current_bytes = self._active_path.stat().st_size
        except OSError:
            self._current_bytes = 0

    def _rotate_active_file(self) -> None:
        if self._file_handle is not None:
            try:
                self._file_handle.flush()
                self._file_handle.close()
            except Exception:
                pass
            self._file_handle = None

        if self._active_path.exists() and self._active_path.stat().st_size > 0:
            self._rotation_seq += 1
            stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
            gz_path = self.config.audit_dir / f"calls-{stamp}-{self._rotation_seq:04d}.jsonl.gz"
            tmp_path = gz_path.with_suffix(".gz.tmp")
            try:
                with open(self._active_path, "rb") as src, gzip.open(tmp_path, "wb", compresslevel=6) as dst:
                    shutil.copyfileobj(src, dst, length=256 * 1024)
                os.replace(tmp_path, gz_path)
                self._active_path.unlink(missing_ok=True)
                with self._lock:
                    self._rotations += 1
            except Exception:
                _LOGGER.debug("审计日志 gzip 轮转失败", exc_info=True)
                tmp_path.unlink(missing_ok=True)

        self._enforce_disk_quota()
        self._open_active_file()

    def _enforce_disk_quota(self) -> None:
        max_bytes = int(self.config.max_total_gb * 1024 * 1024 * 1024)
        try:
            archives = sorted(
                self.config.audit_dir.glob("calls-*.jsonl.gz"),
                key=lambda p: p.stat().st_mtime,
            )
            total = sum(p.stat().st_size for p in archives)
            if self._active_path.exists():
                total += self._active_path.stat().st_size
            for old in archives:
                if total <= max_bytes:
                    break
                sz = old.stat().st_size
                old.unlink(missing_ok=True)
                total -= sz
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

            if item is _STOP_SENTINEL:
                self._queue.task_done()
                break

            batch: list[str] = [item]
            self._queue.task_done()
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
            encoded_len = len(payload.encode("utf-8", errors="replace"))
            self._file_handle.write(payload)
            self._file_handle.flush()
            self._current_bytes += encoded_len
            with self._lock:
                self._events_written += len(lines)
            if self._current_bytes >= self.config.rotate_bytes:
                self._rotate_active_file()
        except Exception:
            _LOGGER.debug("审计日志写入失败", exc_info=True)

    def _enqueue(self, record: Mapping[str, Any]) -> None:
        if not self.enabled or self._queue is None:
            return
        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception:
            return
        try:
            self._queue.put_nowait(line)
        except queue.Full:
            with self._lock:
                self._events_dropped += 1

    def record_mcp_tool(
        self,
        *,
        call_id: str,
        tool: str,
        mode: str,
        started_at: float,
        ended_at: float,
        inputs: Mapping[str, Any] | None,
        outputs: Any = None,
        status: str = "ok",
        transport_status: str | None = None,
        execution_status: str | None = None,
        analysis_status: str | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
        timing: Mapping[str, Any] | None = None,
        trace_id: str | None = None,
        mcp_session_id: str | None = None,
        client_name: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        resolved_tool = _resolve_tool_name(tool, ctx)
        calc_transport, calc_execution, calc_analysis = classify_audit_statuses(
            outputs=outputs,
            status=status,
            error_type=error_type,
            error_message=error_message,
        )
        final_transport = transport_status or calc_transport
        final_execution = execution_status or calc_execution
        final_analysis = analysis_status or calc_analysis
        eff_error_type, eff_error_message = _extract_payload_error(
            outputs,
            error_type,
            error_message,
        )
        effective_status = "error" if (status == "ok" and final_execution != "ok") else status
        resolved_client_name = (
            client_name
            if client_name
            else (ctx.get("client_name") or ("" if client_name == "" else None))
        )
        bounded_in, in_bytes, in_trunc = _bound_payload(dict(inputs or {}), self.config.max_payload_bytes)
        bounded_out, out_bytes, out_trunc = _bound_payload(outputs, self.config.max_payload_bytes)
        record: dict[str, Any] = {
            "event_type": "mcp_tool",
            "call_id": call_id,
            "trace_id": trace_id or ctx.get("trace_id"),
            "mcp_session_id": mcp_session_id or ctx.get("mcp_session_id"),
            "client_name": resolved_client_name,
            "ts_start": _now_iso(started_at),
            "ts_end": _now_iso(ended_at),
            "duration_ms": round(max(0.0, (ended_at - started_at) * 1000.0), 3),
            "tool": resolved_tool,
            "mode": mode,
            "status": effective_status,
            "transport_status": final_transport,
            "execution_status": final_execution,
            "analysis_status": final_analysis,
            "inputs": bounded_in,
            "input_bytes": in_bytes,
            "input_truncated": in_trunc,
            "outputs": bounded_out,
            "output_bytes": out_bytes,
            "output_truncated": out_trunc,
        }
        if timing:
            record["timing"] = dict(timing)
        if eff_error_type:
            record["error_type"] = eff_error_type
        if eff_error_message:
            record["error_message"] = _redact_string(eff_error_message)
        self._enqueue(record)

    def _fallback_sandbox_scope(self, call_id: str | None) -> SandboxStepAuditScope | None:
        if not call_id:
            return None
        with self._lock:
            entry = self._call_sandbox_scopes.get(call_id)
            if entry is not None:
                return entry[0]
            if len(self._call_sandbox_scopes) > 256:
                oldest_key = next(iter(self._call_sandbox_scopes))
                self._call_sandbox_scopes.pop(oldest_key, None)
            scope = SandboxStepAuditScope(max_steps=self.config.max_sandbox_steps_per_exec)
            self._call_sandbox_scopes[call_id] = (scope, time.time())
            return scope

    def flush_call_sandbox_summary(self, call_id: str | None) -> None:
        if not call_id or not self.enabled:
            return
        with self._lock:
            entry = self._call_sandbox_scopes.pop(call_id, None)
        if entry is None:
            return
        scope, started_at = entry
        summary = scope.snapshot_for_summary()
        if summary is not None:
            self.record_sandbox_step_summary(
                started_at=started_at,
                ended_at=time.time(),
                **summary,
            )

    def record_sandbox_step_summary(
        self,
        *,
        total_steps: int,
        logged_steps: int,
        suppressed_steps: int,
        error_steps: int = 0,
        cap: int | None = None,
        top_tools: list[dict[str, Any]] | None = None,
        started_at: float | None = None,
        ended_at: float | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        now = time.time()
        ts_s = started_at if started_at is not None else now
        ts_e = ended_at if ended_at is not None else now
        resolved_tool = _resolve_tool_name(None, ctx, fallback="ghidra_exec")
        record: dict[str, Any] = {
            "event_type": "sandbox_step_summary",
            "tool": resolved_tool,
            "status": "error" if error_steps else "ok",
            "parent_call_id": ctx.get("call_id"),
            "trace_id": ctx.get("trace_id"),
            "mcp_session_id": ctx.get("mcp_session_id"),
            "client_name": ctx.get("client_name"),
            "ts_start": _now_iso(ts_s),
            "ts_end": _now_iso(ts_e),
            "duration_ms": round(max(0.0, (ts_e - ts_s) * 1000.0), 3),
            "total_steps": int(total_steps),
            "logged_steps": int(logged_steps),
            "suppressed_steps": int(suppressed_steps),
            "error_steps": int(error_steps),
            "cap": int(cap if cap is not None else self.config.max_sandbox_steps_per_exec),
        }
        if top_tools:
            record["top_tools"] = top_tools
        self._enqueue(record)

    def record_sandbox_step(
        self,
        *,
        step_index: int,
        tool: str,
        started_at: float,
        ended_at: float,
        args: Any = None,
        kwargs: Mapping[str, Any] | None = None,
        output: Any = None,
        status: str = "ok",
        error_type: str | None = None,
        error_message: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        resolved_tool = _resolve_tool_name(tool, ctx)
        scope = _AUDIT_SANDBOX_SCOPE.get()
        if scope is None:
            scope = self._fallback_sandbox_scope(ctx.get("call_id"))
        if scope is not None and not scope.allow_step(tool=resolved_tool, status=status):
            return
        raw_inputs: dict[str, Any] = {}
        if args:
            raw_inputs["args"] = list(args)
        if kwargs:
            raw_inputs["kwargs"] = dict(kwargs)
        bounded_in, in_bytes, in_trunc = _bound_payload(raw_inputs, self.config.max_payload_bytes)
        bounded_out, out_bytes, out_trunc = _bound_payload(output, self.config.max_payload_bytes)
        record: dict[str, Any] = {
            "event_type": "sandbox_step",
            "parent_call_id": ctx.get("call_id"),
            "trace_id": ctx.get("trace_id"),
            "mcp_session_id": ctx.get("mcp_session_id"),
            "client_name": ctx.get("client_name"),
            "step_index": int(step_index),
            "ts_start": _now_iso(started_at),
            "ts_end": _now_iso(ended_at),
            "duration_ms": round(max(0.0, (ended_at - started_at) * 1000.0), 3),
            "tool": resolved_tool,
            "status": status,
            "inputs": bounded_in,
            "input_bytes": in_bytes,
            "input_truncated": in_trunc,
            "outputs": bounded_out,
            "output_bytes": out_bytes,
            "output_truncated": out_trunc,
        }
        if error_type:
            record["error_type"] = error_type
        if error_message:
            record["error_message"] = _redact_string(error_message)
        self._enqueue(record)

    def record_sidecar_call(
        self,
        *,
        engine: str,
        target: str,
        operation: str,
        started_at: float,
        ended_at: float,
        request_payload: Any = None,
        response_payload: Any = None,
        status: str = "ok",
        http_status: int | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
        meta: Mapping[str, Any] | None = None,
    ) -> None:
        if not self.enabled:
            return
        ctx = current_audit_context()
        parent_tool = _resolve_tool_name(None, ctx, fallback="") or None
        bounded_in, in_bytes, in_trunc = _bound_payload(request_payload, self.config.max_payload_bytes)
        bounded_out, out_bytes, out_trunc = _bound_payload(response_payload, self.config.max_payload_bytes)
        record: dict[str, Any] = {
            "event_type": "sidecar_call",
            "tool": f"sidecar:{engine}.{operation}",
            "parent_tool": parent_tool,
            "parent_call_id": ctx.get("call_id"),
            "trace_id": ctx.get("trace_id"),
            "mcp_session_id": ctx.get("mcp_session_id"),
            "client_name": ctx.get("client_name"),
            "engine": engine,
            "target": target,
            "operation": operation,
            "ts_start": _now_iso(started_at),
            "ts_end": _now_iso(ended_at),
            "duration_ms": round(max(0.0, (ended_at - started_at) * 1000.0), 3),
            "status": status,
            "inputs": bounded_in,
            "input_bytes": in_bytes,
            "input_truncated": in_trunc,
            "outputs": bounded_out,
            "output_bytes": out_bytes,
            "output_truncated": out_trunc,
        }
        if http_status is not None:
            record["http_status"] = int(http_status)
        if meta:
            record["meta"] = _redact_structure(dict(meta))
        if error_type:
            record["error_type"] = error_type
        if error_message:
            record["error_message"] = _redact_string(error_message)
        self._enqueue(record)

    def flush(self, timeout_seconds: float = 5.0) -> None:
        if not self._enabled or self._queue is None:
            return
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
        if self._file_handle is not None:
            try:
                self._file_handle.flush()
                self._file_handle.close()
            except Exception:
                pass
            self._file_handle = None

    def stats(self) -> dict[str, Any]:
        disk_bytes = 0
        archive_count = 0
        if self._enabled and self.config.audit_dir.exists():
            try:
                if self._active_path.exists():
                    disk_bytes += self._active_path.stat().st_size
                for p in self.config.audit_dir.glob("calls-*.jsonl.gz"):
                    archive_count += 1
                    disk_bytes += p.stat().st_size
            except OSError:
                pass
        with self._lock:
            written = self._events_written
            dropped = self._events_dropped
            rotations = self._rotations
        return {
            "enabled": self._enabled,
            "audit_dir": str(self.config.audit_dir) if self._enabled else None,
            "events_written": written,
            "events_dropped": dropped,
            "rotations": rotations,
            "archive_files": archive_count,
            "disk_mb": round(disk_bytes / (1024.0 * 1024.0), 2),
            "max_total_gb": self.config.max_total_gb,
            "max_payload_bytes": self.config.max_payload_bytes,
        }


def get_active_audit_logger() -> FullAuditLogger | None:
    return _ACTIVE_AUDIT_LOGGER


def set_active_audit_logger(logger: FullAuditLogger | None) -> None:
    global _ACTIVE_AUDIT_LOGGER
    _ACTIVE_AUDIT_LOGGER = logger


def record_sandbox_step_audit(**kwargs: Any) -> None:
    logger = _ACTIVE_AUDIT_LOGGER
    if logger is not None and logger.enabled:
        logger.record_sandbox_step(**kwargs)


def record_sidecar_audit(**kwargs: Any) -> None:
    logger = _ACTIVE_AUDIT_LOGGER
    if logger is not None and logger.enabled:
        logger.record_sidecar_call(**kwargs)
