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
_WRITER_BATCH_SIZE = 64
_STOP_SENTINEL = object()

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


@dataclass(frozen=True)
class AuditLogConfig:
    enabled: bool = False
    audit_dir: Path = Path("telemetry/audit_io")
    max_payload_bytes: int = _DEFAULT_MAX_PAYLOAD_BYTES
    rotate_bytes: int = _DEFAULT_ROTATE_BYTES
    max_total_gb: float = _DEFAULT_MAX_TOTAL_GB
    queue_maxsize: int = _DEFAULT_QUEUE_MAXSIZE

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
        )


@contextmanager
def audit_http_context(
    *,
    mcp_session_id: str | None = None,
    client_name: str | None = None,
) -> Iterator[None]:
    ctx: dict[str, str] = {}
    if mcp_session_id:
        ctx["mcp_session_id"] = str(mcp_session_id)
    if client_name:
        ctx["client_name"] = str(client_name)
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
) -> Iterator[str]:
    cid = call_id or uuid.uuid4().hex
    http_ctx = _AUDIT_HTTP_CTX.get() or {}
    resolved_sid = mcp_session_id or http_ctx.get("mcp_session_id") or _fastmcp_request_session_id()
    payload: dict[str, Any] = {
        "call_id": cid,
        "mcp_session_id": resolved_sid,
        "client_name": http_ctx.get("client_name"),
    }
    if trace_id:
        payload["trace_id"] = trace_id
    if tool:
        payload["tool"] = tool
    token = _AUDIT_CALL_CTX.set(payload)
    try:
        yield cid
    finally:
        _AUDIT_CALL_CTX.reset(token)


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
        bounded_in, in_bytes, in_trunc = _bound_payload(dict(inputs or {}), self.config.max_payload_bytes)
        bounded_out, out_bytes, out_trunc = _bound_payload(outputs, self.config.max_payload_bytes)
        record: dict[str, Any] = {
            "event_type": "mcp_tool",
            "call_id": call_id,
            "trace_id": trace_id or ctx.get("trace_id"),
            "mcp_session_id": mcp_session_id or ctx.get("mcp_session_id"),
            "client_name": client_name or ctx.get("client_name"),
            "ts_start": _now_iso(started_at),
            "ts_end": _now_iso(ended_at),
            "duration_ms": round(max(0.0, (ended_at - started_at) * 1000.0), 3),
            "tool": tool,
            "mode": mode,
            "status": status,
            "inputs": bounded_in,
            "input_bytes": in_bytes,
            "input_truncated": in_trunc,
            "outputs": bounded_out,
            "output_bytes": out_bytes,
            "output_truncated": out_trunc,
        }
        if timing:
            record["timing"] = dict(timing)
        if error_type:
            record["error_type"] = error_type
        if error_message:
            record["error_message"] = _redact_string(error_message)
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
            "tool": tool,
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
        bounded_in, in_bytes, in_trunc = _bound_payload(request_payload, self.config.max_payload_bytes)
        bounded_out, out_bytes, out_trunc = _bound_payload(response_payload, self.config.max_payload_bytes)
        record: dict[str, Any] = {
            "event_type": "sidecar_call",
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
