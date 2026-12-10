"""工具调用结构化遥测与故障审计日志（JSONL 自动轮转 + 脱敏有界摘要）。"""

from __future__ import annotations

from datetime import UTC, datetime
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import Lock
from typing import Any

_LOGGER = logging.getLogger("ghidra_mcp.server")

_MAX_STR_CHARS = 256
_MAX_LIST_ITEMS = 10
_MAX_ERROR_CHARS = 512
_DEFAULT_MAX_BYTES = 50 * 1024 * 1024
_DEFAULT_BACKUP_COUNT = 5
_APPROX_MAX_DEPTH = 6
_APPROX_SAMPLE_LIMIT = 64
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


class ToolTelemetry:
    """将全部 MCP 工具的耗时、入参、出参摘要与错误落盘到轮转 JSONL，并同步输出精简日志。"""

    def __init__(
        self,
        path: Path | None = None,
        *,
        enabled: bool = True,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        backup_count: int = _DEFAULT_BACKUP_COUNT,
    ) -> None:
        self.path = path
        self.enabled = bool(enabled)
        self._lock = Lock()
        self._handler: RotatingFileHandler | None = None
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
        status = "error" if error is not None else "ok"
        safe_args = sanitize_args(args)
        entry: dict[str, Any] = {
            "ts": _now_iso(),
            "tool": tool,
            "mode": mode,
            "status": status,
            "wait_ms": round(wait_ms, 2),
            "run_ms": round(run_ms, 2),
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
        else:
            entry["result"] = summarize_result(result)

        try:
            args_compact = json.dumps(safe_args, ensure_ascii=False, separators=(",", ":"))
            if len(args_compact) > 300:
                args_compact = args_compact[:300] + "..."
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

        if self._handler is not None:
            try:
                line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
                record = logging.LogRecord(
                    name="ghidra_mcp.telemetry",
                    level=logging.INFO,
                    pathname="",
                    lineno=0,
                    msg=line,
                    args=(),
                    exc_info=None,
                )
                with self._lock:
                    if self._handler is not None:
                        self._handler.emit(record)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            handler = self._handler
            self._handler = None
        if handler is not None:
            try:
                handler.close()
            except Exception:
                pass
