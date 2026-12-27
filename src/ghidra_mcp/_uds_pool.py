"""Shared UDS HTTP/1.1 isolated worker-pool client infrastructure for sidecar plugins."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Coroutine, Iterable, Mapping
import concurrent.futures
import contextvars
from dataclasses import dataclass, field
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import stat
import threading
import time
from typing import Any, ClassVar, NoReturn, TypeVar

import httpx

from .audit_log import record_sidecar_audit
from .plugin_activity import current_activity_client_name, get_plugin_activity_tracker
from .tools.navigation import ToolInputError

_LOGGER = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 60.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 2.5
DEFAULT_QUEUE_WAIT_SECONDS = 10.0
DEFAULT_BREAKER_THRESHOLD = 2
DEFAULT_BREAKER_COOLDOWN_SECONDS = 60.0
DEFAULT_QUARANTINE_WINDOW_SECONDS = 600.0
DEFAULT_QUARANTINE_EXACT_THRESHOLD = 2
DEFAULT_QUARANTINE_TOOL_THRESHOLD = 3
DEFAULT_QUARANTINE_INPUT_THRESHOLD = 5
WORKER_HARD_TIMEOUT_GRACE_SECONDS = 1.5
CLIENT_READ_TIMEOUT_MARGIN_SECONDS = 5.0
WORKER_MAX_TIMEOUT_MS = 60_000
_LATENCY_RING_SIZE = 256
_T = TypeVar("_T")
_UNSET: Any = object()
_CONN_ERRORS = (
    httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.WriteTimeout,
)
_CRASH_TRANSPORT_ERRORS = (
    httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError,
)
_TRANSPORT_ERRORS = (*_CONN_ERRORS, *_CRASH_TRANSPORT_ERRORS, OSError)
_WORKER_CRASH_STATUSES = frozenset({"crash", "segfault", "sigsegv", "worker_crash", "oom"})
_WORKER_TIMEOUT_STATUSES = frozenset({"timeout", "timed_out"})
_CONTENT_FINGERPRINT_FIELDS = (
    "code_hex",
    "wasm_base64",
    "js_base64",
    "code",
    "expr",
    "trace",
    "constraints",
    "table_hex",
)


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if not raw or not raw.strip():
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def env_float(name: str, default: float, *, minimum: float = 0.1, maximum: float | None = None) -> float:
    raw = os.environ.get(name)
    try:
        val = float(raw.strip()) if raw and raw.strip() else default
    except ValueError:
        val = default
    val = default if val < minimum else val
    return min(val, maximum) if maximum is not None else val


def env_int(name: str, default: int, *, minimum: int = 1, maximum: int | None = None) -> int:
    raw = os.environ.get(name)
    if not raw or not raw.strip():
        return default
    try:
        val = max(int(raw.strip()), minimum)
    except ValueError:
        return default
    return min(val, maximum) if maximum is not None else val


def parse_workers_env(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    return tuple(dict.fromkeys(p.strip() for p in raw.split(",") if p.strip()))


def load_uds_env_common(prefix: str, *, default_socket_dir: str) -> dict[str, Any]:
    sock_raw = (os.environ.get(f"{prefix}_SOCKET_DIR") or default_socket_dir).strip() or default_socket_dir
    return {
        "enabled": env_bool(f"{prefix}_ENABLED", False),
        "socket_dir": Path(sock_raw).expanduser(),
        "workers": parse_workers_env(os.environ.get(f"{prefix}_WORKERS")),
        "timeout_seconds": env_float(f"{prefix}_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, minimum=0.5, maximum=MAX_TIMEOUT_SECONDS),
        "queue_wait_seconds": env_float(f"{prefix}_QUEUE_WAIT_SECONDS", DEFAULT_QUEUE_WAIT_SECONDS, minimum=0.1, maximum=MAX_TIMEOUT_SECONDS),
    }


def load_uds_env_media(
    prefix: str, *, default_socket_dir: str, default_files_mount: str,
    default_max_input_bytes: int, hard_max_input_bytes: int,
) -> dict[str, Any]:
    data = load_uds_env_common(prefix, default_socket_dir=default_socket_dir)
    data["files_mount"] = (os.environ.get(f"{prefix}_FILES_MOUNT") or default_files_mount).strip() or default_files_mount
    data["max_input_bytes"] = env_int(f"{prefix}_MAX_INPUT_BYTES", default_max_input_bytes, minimum=1024, maximum=hard_max_input_bytes)
    return data


def worker_hard_timeout_seconds(
    timeout_ms: Any, *, max_timeout_ms: int = WORKER_MAX_TIMEOUT_MS, default_ms: int = 15_000
) -> float:
    try:
        ms = max(50, min(int(timeout_ms), max_timeout_ms))
    except (TypeError, ValueError):
        ms = default_ms
    return ms / 1000.0 + WORKER_HARD_TIMEOUT_GRACE_SECONDS


def build_httpx_timeout(
    eff_timeout: float, worker_timeout_ms: Any = None, *,
    max_timeout_seconds: float = MAX_TIMEOUT_SECONDS,
    max_worker_timeout_ms: int = WORKER_MAX_TIMEOUT_MS,
    default_worker_ms: int = 15_000, timeout_ms_cap_seconds: float | None = None,
) -> httpx.Timeout:
    capped = max(0.5, min(float(eff_timeout), max_timeout_seconds))
    cap_s = max_timeout_seconds if timeout_ms_cap_seconds is None else timeout_ms_cap_seconds
    if worker_timeout_ms is None:
        worker_timeout_ms = int(min(capped, cap_s) * 1000)
    hard_s = worker_hard_timeout_seconds(worker_timeout_ms, max_timeout_ms=max_worker_timeout_ms, default_ms=default_worker_ms)
    return httpx.Timeout(
        connect=min(5.0, capped), read=max(capped, hard_s + CLIENT_READ_TIMEOUT_MARGIN_SECONDS),
        write=min(10.0, capped), pool=min(5.0, capped),
    )


def format_error_prefix(res: Mapping[str, Any]) -> str | None:
    if res.get("ok") is not False:
        return None
    status = str(res.get("status") or "").strip()
    if status and status.lower() not in {"ok", "error"}:
        return status
    if res.get("reason"):
        return str(res["reason"]).strip()
    return status or None


def first_list_count(res: Mapping[str, Any], pairs: tuple[tuple[str, str], ...]) -> str | None:
    for key, label in pairs:
        val = res.get(key)
        if isinstance(val, list):
            return f"{len(val)} {label}"
    return None


def _compute_p95(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    return round(ordered[int(0.95 * (len(ordered) - 1))], 2)


def _derive_worker_id(sock_path: Path, used: set[str]) -> str:
    base = sock_path.stem or sock_path.name or "worker"
    candidate, suffix = base, 2
    while candidate in used:
        candidate, suffix = f"{base}-{suffix}", suffix + 1
    used.add(candidate)
    return candidate


def _safe_json_dict(response: httpx.Response) -> dict[str, Any]:
    try:
        parsed = response.json()
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _pool_status(enabled: bool, total: int, healthy: int) -> str:
    if not enabled:
        return "DISABLED"
    if total <= 0 or healthy <= 0:
        return "DISCONNECTED"
    return "DEGRADED" if healthy < total else "CONNECTED"


class WorkerCircuitBreaker:
    """Per-worker breaker: opens after consecutive transport/5xx failures, half-open after cooldown."""

    def __init__(
        self, *, failure_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.05, float(cooldown_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._state = "closed"
        self._consecutive_failures = 0
        self._opened_at = 0.0

    def _refresh_locked(self) -> float:
        if self._state != "open":
            return 0.0
        elapsed = self._clock() - self._opened_at
        if elapsed >= self.cooldown_seconds:
            self._state = "half_open"
            return 0.0
        return round(max(0.0, self.cooldown_seconds - elapsed), 2)

    @property
    def state(self) -> str:
        with self._lock:
            self._refresh_locked()
            return self._state

    def allow_request(self) -> bool:
        with self._lock:
            self._refresh_locked()
            return self._state != "open"

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures, self._state, self._opened_at = 0, "closed", 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "half_open" or self._consecutive_failures >= self.failure_threshold:
                self._state, self._opened_at = "open", self._clock()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "cooldown_remaining_seconds": self._refresh_locked(),
            }


class TieredCrashQuarantine:
    """3-tier sliding-window crash quarantine (exact, tool, input) inspired by zword's pool.rs.

    Tracks crash timestamps across three scopes inside ``window_seconds`` (default 600s):
    - ``exact``: same ``(tool, input_key)`` reaching ``exact_threshold`` (default 2)
    - ``tool``: same ``tool`` across any input reaching ``tool_threshold`` (default 3)
    - ``input``: same ``input_key`` across any tool reaching ``input_threshold`` (default 5)
    """

    def __init__(
        self,
        *,
        window_seconds: float = DEFAULT_QUARANTINE_WINDOW_SECONDS,
        exact_threshold: int = DEFAULT_QUARANTINE_EXACT_THRESHOLD,
        tool_threshold: int = DEFAULT_QUARANTINE_TOOL_THRESHOLD,
        input_threshold: int = DEFAULT_QUARANTINE_INPUT_THRESHOLD,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.window_seconds = max(0.05, float(window_seconds))
        self.exact_threshold = max(1, int(exact_threshold))
        self.tool_threshold = max(1, int(tool_threshold))
        self.input_threshold = max(1, int(input_threshold))
        self._clock = clock
        self._lock = threading.Lock()
        self._exact: dict[tuple[str, str], deque[float]] = {}
        self._tool: dict[str, deque[float]] = {}
        self._input: dict[str, deque[float]] = {}

    def _prune_deque(self, dq: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def _prune_map(self, table: dict[Any, deque[float]], now: float) -> None:
        empty_keys: list[Any] = []
        for key, dq in table.items():
            self._prune_deque(dq, now)
            if not dq:
                empty_keys.append(key)
        for key in empty_keys:
            table.pop(key, None)

    def _build_refusal(
        self,
        *,
        scope: str,
        dq: deque[float],
        threshold: int,
        now: float,
        tool: str,
        input_key: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        oldest = dq[0]
        retry_after_s = max(0.0, self.window_seconds - (now - oldest))
        retry_after_ms = max(1, int(math.ceil(retry_after_s * 1000.0)))
        return {
            "retryable": False,
            "retry_after_ms": retry_after_ms,
            "scope": scope,
            "reason": reason or f"quarantined_{scope}_crash_threshold",
            "tool": tool,
            "input_key": input_key or None,
            "crash_count": len(dq),
            "threshold": threshold,
            "window_seconds": self.window_seconds,
        }

    def _check_locked(
        self, tool: str, input_key: str, now: float, *, reason: str | None = None
    ) -> dict[str, Any] | None:
        if input_key:
            exact_key = (tool, input_key)
            dq = self._exact.get(exact_key)
            if dq is not None:
                self._prune_deque(dq, now)
                if not dq:
                    self._exact.pop(exact_key, None)
                elif len(dq) >= self.exact_threshold:
                    return self._build_refusal(
                        scope="exact",
                        dq=dq,
                        threshold=self.exact_threshold,
                        now=now,
                        tool=tool,
                        input_key=input_key,
                        reason=reason,
                    )

        dq = self._tool.get(tool)
        if dq is not None:
            self._prune_deque(dq, now)
            if not dq:
                self._tool.pop(tool, None)
            elif len(dq) >= self.tool_threshold:
                return self._build_refusal(
                    scope="tool",
                    dq=dq,
                    threshold=self.tool_threshold,
                    now=now,
                    tool=tool,
                    input_key=input_key,
                    reason=reason,
                )

        if input_key:
            dq = self._input.get(input_key)
            if dq is not None:
                self._prune_deque(dq, now)
                if not dq:
                    self._input.pop(input_key, None)
                elif len(dq) >= self.input_threshold:
                    return self._build_refusal(
                        scope="input",
                        dq=dq,
                        threshold=self.input_threshold,
                        now=now,
                        tool=tool,
                        input_key=input_key,
                        reason=reason,
                    )

        return None

    def check(self, tool: str, input_key: str | None = None) -> dict[str, Any] | None:
        """Return a structured non-retryable refusal dict if quarantined, else None."""
        clean_tool = str(tool or "").strip()
        clean_input = str(input_key or "").strip()
        if not clean_tool and not clean_input:
            return None
        with self._lock:
            return self._check_locked(clean_tool, clean_input, self._clock())

    def record_crash(
        self, tool: str, input_key: str | None = None, *, reason: str | None = None
    ) -> dict[str, Any] | None:
        """Record a crash timestamp across applicable tiers and return refusal if triggered."""
        clean_tool = str(tool or "").strip()
        clean_input = str(input_key or "").strip()
        if not clean_tool and not clean_input:
            return None
        with self._lock:
            now = self._clock()
            if clean_tool:
                dq = self._tool.setdefault(clean_tool, deque())
                self._prune_deque(dq, now)
                dq.append(now)
            if clean_input:
                dq = self._input.setdefault(clean_input, deque())
                self._prune_deque(dq, now)
                dq.append(now)
            if clean_tool and clean_input:
                dq = self._exact.setdefault((clean_tool, clean_input), deque())
                self._prune_deque(dq, now)
                dq.append(now)
            return self._check_locked(clean_tool, clean_input, now, reason=reason)

    def clear(self, tool: str | None = None, input_key: str | None = None) -> None:
        """Clear quarantine state for all entries, a tool, an input, or an exact pair."""
        clean_tool = str(tool).strip() if tool is not None else None
        clean_input = str(input_key).strip() if input_key is not None else None
        with self._lock:
            if clean_tool is None and clean_input is None:
                self._exact.clear()
                self._tool.clear()
                self._input.clear()
                return
            if clean_tool is not None and clean_input is not None:
                self._exact.pop((clean_tool, clean_input), None)
                return
            if clean_tool is not None:
                self._tool.pop(clean_tool, None)
                for key in [k for k in self._exact if k[0] == clean_tool]:
                    self._exact.pop(key, None)
            if clean_input is not None:
                self._input.pop(clean_input, None)
                for key in [k for k in self._exact if k[1] == clean_input]:
                    self._exact.pop(key, None)

    def status(self) -> dict[str, Any]:
        """Return active counts across all three quarantine tiers after pruning."""
        with self._lock:
            now = self._clock()
            self._prune_map(self._exact, now)
            self._prune_map(self._tool, now)
            self._prune_map(self._input, now)
            return {
                "window_seconds": self.window_seconds,
                "thresholds": {
                    "exact": self.exact_threshold,
                    "tool": self.tool_threshold,
                    "input": self.input_threshold,
                },
                "quarantined_exact": sum(1 for dq in self._exact.values() if len(dq) >= self.exact_threshold),
                "quarantined_tool": sum(1 for dq in self._tool.values() if len(dq) >= self.tool_threshold),
                "quarantined_input": sum(1 for dq in self._input.values() if len(dq) >= self.input_threshold),
            }


def _quarantine_input_key(payload: Mapping[str, Any]) -> str:
    for field_name in ("sha256", "file_id"):
        val = payload.get(field_name)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    for field_name in ("path", "wasm_path", "js_path", "target", "binary_path", "so_path"):
        val = payload.get(field_name)
        if isinstance(val, str) and val.strip():
            return os.path.normpath(val.strip())
    fp_parts: dict[str, Any] = {}
    for field_name in _CONTENT_FINGERPRINT_FIELDS:
        val = payload.get(field_name)
        if isinstance(val, str):
            norm = "".join(val.split()).lower() if field_name in ("code_hex", "table_hex") else val.strip()
            if norm:
                fp_parts[field_name] = norm
        elif isinstance(val, (list, tuple, dict)) and val:
            fp_parts[field_name] = val
    if fp_parts:
        for ctx_field in ("arch", "bitwidth"):
            ctx_val = payload.get(ctx_field)
            if ctx_val not in (None, ""):
                fp_parts[ctx_field] = ctx_val.strip().lower() if isinstance(ctx_val, str) else ctx_val
        raw = json.dumps(fp_parts, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return f"content_sha256:{hashlib.sha256(raw).hexdigest()}"
    return ""


def _is_worker_crash_payload(payload: Mapping[str, Any]) -> bool:
    if payload.get("worker_crashed") is True or payload.get("sample_crash") is True:
        return True
    for key in ("status", "error_type", "error_code", "fault_kind"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip().lower() in _WORKER_CRASH_STATUSES:
            return True
    err = payload.get("error")
    if isinstance(err, str):
        low_err = err.strip().lower()
        if (
            "worker child exited unexpectedly" in low_err
            or "worker child crashed" in low_err
        ):
            return True
    return False


def _is_worker_timeout_payload(payload: Mapping[str, Any]) -> bool:
    if payload.get("ok") is not False:
        return False
    for key in ("status", "verdict", "error_type", "error_code", "reason"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip().lower() in _WORKER_TIMEOUT_STATUSES:
            return True
    return False


def _default_allowed_socket_uids() -> set[int] | None:
    if os.name != "posix" or not hasattr(os, "geteuid"):
        return None
    raw = (os.environ.get("GHIDRA_MCP_UDS_ALLOWED_UIDS") or "").strip()
    if raw == "*":
        return None
    allowed = {int(os.geteuid()), 0}
    if raw:
        for token in raw.split(","):
            tok = token.strip()
            if tok:
                try:
                    allowed.add(int(tok))
                except ValueError:
                    continue
    return allowed


def is_trusted_uds_socket_path(
    sock_path: Path,
    *,
    explicit: bool = False,
    allow_regular_file: bool = True,
    allowed_uids: set[int] | None = None,
    check_uid: bool = True,
) -> bool:
    """Validate a UDS worker socket path against symlink, world-writable, type, and UID hijacking."""
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return bool(explicit and allow_regular_file)
    except OSError:
        return False

    if stat.S_ISLNK(st.st_mode):
        _LOGGER.warning("拒绝符号链接 UDS worker 套接字: %s", sock_path)
        return False

    try:
        parent_st = os.lstat(sock_path.parent)
    except OSError:
        return False

    if stat.S_ISLNK(parent_st.st_mode):
        _LOGGER.warning("拒绝位于符号链接目录下的 UDS worker 套接字: %s", sock_path)
        return False

    if os.name == "posix":
        if st.st_mode & stat.S_IWOTH:
            _LOGGER.warning(
                "拒绝全局可写 (world-writable) UDS worker 套接字: %s (mode=%04o)",
                sock_path,
                stat.S_IMODE(st.st_mode),
            )
            return False
        if (parent_st.st_mode & stat.S_IWOTH) and not (parent_st.st_mode & stat.S_ISVTX):
            _LOGGER.warning(
                "拒绝位于非粘滞全局可写目录下的 UDS worker 套接字: %s (dir_mode=%04o)",
                sock_path,
                stat.S_IMODE(parent_st.st_mode),
            )
            return False
        if check_uid:
            eff_uids = allowed_uids if allowed_uids is not None else _default_allowed_socket_uids()
            if eff_uids is not None and st.st_uid not in eff_uids:
                _LOGGER.warning(
                    "拒绝非受信属主 UID (%d) 的 UDS worker 套接字: %s",
                    st.st_uid,
                    sock_path,
                )
                return False

    if stat.S_ISSOCK(st.st_mode):
        return True
    if allow_regular_file and stat.S_ISREG(st.st_mode):
        return True
    _LOGGER.warning("拒绝非套接字类型的 UDS worker 路径: %s", sock_path)
    return False


async def _safe_aclose_client(client: httpx.AsyncClient) -> None:
    try:
        if not client.is_closed:
            await client.aclose()
    except Exception:
        _LOGGER.debug("异步关闭旧 HTTP 客户端失败", exc_info=True)


_PENDING_CLOSE_TASKS: set[asyncio.Task[Any]] = set()


def _track_close_task(loop: asyncio.AbstractEventLoop, client: httpx.AsyncClient) -> None:
    task = loop.create_task(_safe_aclose_client(client))
    _PENDING_CLOSE_TASKS.add(task)
    task.add_done_callback(_PENDING_CLOSE_TASKS.discard)


def schedule_close_async_client(
    client: httpx.AsyncClient | None,
    client_loop: asyncio.AbstractEventLoop | None,
    *,
    current_loop: asyncio.AbstractEventLoop | None = None,
    fallback_owner: OwnerEventLoop | None = None,
) -> None:
    """Safely close a replaced or evicted httpx.AsyncClient without leaking connection pools."""
    if client is None or client.is_closed:
        return
    running = current_loop if current_loop is not None else _running_loop()
    if client_loop is not None and not client_loop.is_closed() and client_loop.is_running():
        if running is client_loop:
            _track_close_task(client_loop, client)
            return
        try:
            asyncio.run_coroutine_threadsafe(_safe_aclose_client(client), client_loop)
            return
        except Exception:
            pass
    if running is not None and not running.is_closed() and running.is_running():
        _track_close_task(running, client)
        return
    if fallback_owner is not None:
        owner = fallback_owner.current_loop
        if owner is not None and not owner.is_closed() and owner.is_running():
            try:
                asyncio.run_coroutine_threadsafe(_safe_aclose_client(client), owner)
                return
            except Exception:
                pass
    try:
        asyncio.run(_safe_aclose_client(client))
    except Exception:
        _LOGGER.debug("同步兜底关闭旧 HTTP 客户端失败", exc_info=True)


class OwnerEventLoop:
    """Lazily-started dedicated background event-loop thread for a UDS sidecar plugin."""

    def __init__(self, *, thread_name: str, label: str) -> None:
        self._thread_name, self._label = thread_name, label
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None

    @property
    def current_loop(self) -> asyncio.AbstractEventLoop | None:
        return self._loop

    def get_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is not None and not self._loop.is_closed() and self._loop.is_running():
            return self._loop
        with self._lock:
            if self._loop is not None and not self._loop.is_closed() and self._loop.is_running():
                return self._loop
            ready = threading.Event()
            holder: list[asyncio.AbstractEventLoop] = []

            def _runner() -> None:
                new_loop = asyncio.new_event_loop()
                asyncio.set_event_loop(new_loop)
                holder.append(new_loop)
                new_loop.call_soon(ready.set)
                new_loop.run_forever()

            thread = threading.Thread(target=_runner, name=self._thread_name, daemon=True)
            thread.start()
            ready.wait(timeout=5.0)
            if not holder:
                raise RuntimeError(f"启动 {self._label} 插件专属事件循环失败")
            self._loop, self._thread = holder[0], thread
            return self._loop

    def _submit_with_context(
        self, coro: Coroutine[Any, Any, _T], owner: asyncio.AbstractEventLoop
    ) -> concurrent.futures.Future[_T]:
        ctx = contextvars.copy_context()
        future: concurrent.futures.Future[_T] = concurrent.futures.Future()

        def _schedule() -> None:
            if future.cancelled():
                coro.close()
                return
            try:
                task: asyncio.Task[_T] = owner.create_task(coro, context=ctx)
            except BaseException as exc:
                coro.close()
                if not future.done():
                    try:
                        future.set_exception(exc)
                    except concurrent.futures.InvalidStateError:
                        pass
                return

            def _on_task_done(done_task: asyncio.Task[_T]) -> None:
                if future.done():
                    return
                if done_task.cancelled():
                    future.cancel()
                    return
                exc = done_task.exception()
                try:
                    if exc is not None:
                        future.set_exception(exc)
                    else:
                        future.set_result(done_task.result())
                except concurrent.futures.InvalidStateError:
                    pass

            def _on_future_done(done_fut: concurrent.futures.Future[_T]) -> None:
                if done_fut.cancelled() and not task.done():
                    owner.call_soon_threadsafe(task.cancel)

            task.add_done_callback(_on_task_done)
            future.add_done_callback(_on_future_done)

        try:
            owner.call_soon_threadsafe(_schedule)
        except BaseException:
            coro.close()
            raise
        return future

    async def hop(self, coro: Coroutine[Any, Any, _T]) -> _T:
        owner = self.get_loop()
        if _running_loop() is owner:
            return await coro
        return await asyncio.wrap_future(self._submit_with_context(coro, owner))

    def run_sync(self, coro: Coroutine[Any, Any, _T], *, timeout: float | None = None) -> _T:
        owner = self.get_loop()
        if _running_loop() is owner:
            coro.close()
            raise RuntimeError(f"{self._label}: run_sync cannot be called from its own event-loop thread")
        return self._submit_with_context(coro, owner).result(timeout=timeout)

    def close(self, timeout: float = 2.0) -> None:
        with self._lock:
            loop = self._loop
            thread = self._thread
            self._loop = None
            self._thread = None
        if loop is not None and not loop.is_closed():
            if loop.is_running():
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except RuntimeError:
                    pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        if loop is not None and not loop.is_closed() and not loop.is_running():
            try:
                loop.close()
            except Exception:
                pass


@dataclass(slots=True)
class UdsWorkerSlot:
    """Single UDS sidecar worker runtime slot."""

    socket_path: Path
    worker_id: str
    breaker: WorkerCircuitBreaker
    busy: bool = False
    last_probe_healthy: bool | None = None
    quarantine_until: float = 0.0
    jobs_completed: int = 0
    jobs_failed: int = 0
    _client: httpx.AsyncClient | None = field(default=None, repr=False)
    _client_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)


class BaseUdsWorkerPool:
    """Base UDS HTTP/1.1 sidecar worker pool router with failover, circuit breaking, and telemetry."""

    plugin_name: ClassVar[str]
    display_name: ClassVar[str]
    config_cls: ClassVar[type[Any]]
    unavailable_error_cls: ClassVar[type[RuntimeError]]
    worker_error_cls: ClassVar[type[RuntimeError]]
    owner_loop: ClassVar[OwnerEventLoop]
    max_worker_timeout_ms: ClassVar[int] = WORKER_MAX_TIMEOUT_MS
    default_worker_timeout_ms: ClassVar[int] = 15_000
    timeout_ms_cap_seconds: ClassVar[float] = MAX_TIMEOUT_SECONDS

    def __init__(
        self, config: Any, *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        transport_factory: Callable[[UdsWorkerSlot], httpx.AsyncBaseTransport] | None = None,
        crash_quarantine: TieredCrashQuarantine | bool | None = _UNSET,
        allowed_socket_uids: Iterable[int] | None = None,
    ) -> None:
        self.config = config
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._clock = clock
        self._transport_factory = transport_factory
        self._allowed_socket_uids: set[int] | None = (
            {int(u) for u in allowed_socket_uids} if allowed_socket_uids is not None else None
        )
        if crash_quarantine is _UNSET or crash_quarantine is True:
            plugin_env_key = f"GHIDRA_MCP_{getattr(self, 'plugin_name', 'SIDE').upper()}_QUARANTINE_ENABLED"
            quarantine_enabled = (
                env_bool("GHIDRA_MCP_CRASH_QUARANTINE_ENABLED", True)
                and env_bool(plugin_env_key, True)
            )
            self.crash_quarantine: TieredCrashQuarantine | None = (
                TieredCrashQuarantine(clock=self._clock) if quarantine_enabled else None
            )
        elif crash_quarantine is False or crash_quarantine is None:
            self.crash_quarantine = None
        else:
            self.crash_quarantine = crash_quarantine
        self._lock = threading.Lock()
        self._workers: dict[str, UdsWorkerSlot] = {}
        self._rr_index = self._total_jobs = self._failed_jobs = self._completed_latency_samples = 0
        self._total_latency_ms = 0.0
        self._recent_latencies_ms: deque[float] = deque(maxlen=_LATENCY_RING_SIZE)
        if self.config.enabled:
            self.discover_workers()

    @classmethod
    def from_env(cls) -> Any:
        return cls(cls.config_cls.from_env())

    @property
    def enabled(self) -> bool:
        return bool(self.config.enabled)

    def _raise_disabled_error(self) -> NoReturn:
        raise ToolInputError("UDS sidecar 插件未启用")

    def _raise_empty_action_error(self) -> NoReturn:
        raise ToolInputError("action 不能为空")

    def _format_target(self, action: str, payload: Mapping[str, Any]) -> str:
        return ""

    def _summarize_result(self, action: str, res: Mapping[str, Any]) -> str:
        return ""

    def _build_timeout(self, eff_timeout: float, worker_timeout_ms: Any = None) -> httpx.Timeout:
        return build_httpx_timeout(
            eff_timeout, worker_timeout_ms, max_worker_timeout_ms=self.max_worker_timeout_ms,
            default_worker_ms=self.default_worker_timeout_ms, timeout_ms_cap_seconds=self.timeout_ms_cap_seconds,
        )

    def discover_workers(self) -> list[UdsWorkerSlot]:
        if not self.config.enabled:
            return []
        explicit = bool(self.config.workers)
        if explicit:
            raw_paths = [Path(p).expanduser() for p in self.config.workers]
        elif self.config.socket_dir.is_dir() and not os.path.islink(self.config.socket_dir):
            raw_paths = sorted(self.config.socket_dir.glob("worker-*.sock"))
        else:
            raw_paths = []

        paths = [
            sock
            for sock in raw_paths
            if is_trusted_uds_socket_path(
                sock,
                explicit=explicit,
                allow_regular_file=True,
                allowed_uids=self._allowed_socket_uids,
            )
        ]
        used: set[str] = set()
        found = {_derive_worker_id(sock, used): sock for sock in paths}

        stale_clients: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
        with self._lock:
            for wid, sock_path in found.items():
                existing = self._workers.get(wid)
                if existing is None:
                    breaker = WorkerCircuitBreaker(
                        failure_threshold=self._breaker_threshold,
                        cooldown_seconds=self._breaker_cooldown_seconds,
                        clock=self._clock,
                    )
                    self._workers[wid] = UdsWorkerSlot(sock_path, wid, breaker)
                elif existing.socket_path != sock_path and not existing.busy:
                    if existing._client is not None and not existing._client.is_closed:
                        stale_clients.append((existing._client, existing._client_loop))
                    existing.socket_path, existing._client, existing._client_loop = sock_path, None, None
            for wid in [w for w, s in self._workers.items() if w not in found and not s.busy]:
                removed = self._workers.pop(wid, None)
                if removed is not None and removed._client is not None and not removed._client.is_closed:
                    stale_clients.append((removed._client, removed._client_loop))
            slots = list(self._workers.values())

        for old_client, old_loop in stale_clients:
            schedule_close_async_client(old_client, old_loop, fallback_owner=getattr(self, "owner_loop", None))
        return slots

    def _evict_slot_client(self, slot: UdsWorkerSlot) -> None:
        old_client: httpx.AsyncClient | None = None
        old_loop: asyncio.AbstractEventLoop | None = None
        with self._lock:
            if slot._client is not None:
                old_client, old_loop = slot._client, slot._client_loop
                slot._client = slot._client_loop = None
        if old_client is not None:
            schedule_close_async_client(old_client, old_loop, fallback_owner=getattr(self, "owner_loop", None))

    def _get_client(self, slot: UdsWorkerSlot) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        with self._lock:
            if slot._client is not None and not slot._client.is_closed and slot._client_loop is loop:
                return slot._client
        transport: httpx.AsyncBaseTransport = (
            self._transport_factory(slot)
            if self._transport_factory is not None
            else httpx.AsyncHTTPTransport(uds=str(slot.socket_path))
        )
        client = httpx.AsyncClient(
            transport=transport, base_url=f"http://{self.plugin_name}-worker",
            timeout=self._build_timeout(self.config.timeout_seconds),
        )
        stale_clients: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
        with self._lock:
            if slot._client is not None and not slot._client.is_closed and slot._client_loop is loop:
                winner = slot._client
                stale_clients.append((client, loop))
                client = winner
            else:
                if slot._client is not None and not slot._client.is_closed:
                    stale_clients.append((slot._client, slot._client_loop))
                slot._client, slot._client_loop = client, loop
        for old_client, old_loop in stale_clients:
            schedule_close_async_client(
                old_client, old_loop, current_loop=loop, fallback_owner=getattr(self, "owner_loop", None)
            )
        return client

    async def _acquire_worker(self, *, exclude: set[str], wait_seconds: float) -> UdsWorkerSlot:
        deadline = time.monotonic() + max(0.05, float(wait_seconds))
        while True:
            self.discover_workers()
            now = self._clock()
            with self._lock:
                slots = list(self._workers.values())
                if slots:
                    start = self._rr_index % len(slots)
                    for idx, slot in enumerate(slots[start:] + slots[:start]):
                        if (
                            slot.worker_id not in exclude and not slot.busy
                            and slot.quarantine_until <= now and slot.breaker.allow_request()
                        ):
                            slot.busy = True
                            self._rr_index = (start + idx + 1) % len(slots)
                            return slot
            if time.monotonic() >= deadline:
                raise self.unavailable_error_cls(
                    f"当前无可用 {self.display_name} worker（全部忙碌、断路器熔断、隔离或未发现 worker-*.sock）"
                )
            await asyncio.sleep(0.02)

    def _mark_slot_failure(self, slot: UdsWorkerSlot, exclude: set[str]) -> None:
        slot.breaker.record_failure()
        slot.last_probe_healthy = False
        exclude.add(slot.worker_id)
        with self._lock:
            slot.jobs_failed += 1

    def _record_job_metrics(self, slot: UdsWorkerSlot | None, *, elapsed_ms: float, failed: bool) -> None:
        clamped = max(0.0, elapsed_ms)
        with self._lock:
            self._total_jobs += 1
            if failed:
                self._failed_jobs += 1
                if slot is not None:
                    slot.jobs_failed += 1
            elif slot is not None:
                slot.jobs_completed += 1
            self._total_latency_ms += clamped
            self._completed_latency_samples += 1
            self._recent_latencies_ms.append(clamped)

    async def run_job(
        self, action: str, payload: Mapping[str, Any] | None = None, *, timeout_seconds: float | None = None
    ) -> dict[str, Any]:
        if not self.config.enabled:
            self._raise_disabled_error()
        clean_action = str(action or "").strip()
        if not clean_action:
            self._raise_empty_action_error()

        eff_timeout = (
            self.config.timeout_seconds
            if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        request_body: dict[str, Any] = dict(payload) if payload else {}
        request_body["action"] = clean_action
        request_body.setdefault("timeout_ms", int(min(eff_timeout, self.timeout_ms_cap_seconds) * 1000))

        input_key = _quarantine_input_key(request_body) if self.crash_quarantine is not None else ""
        if self.crash_quarantine is not None:
            quarantined = self.crash_quarantine.check(clean_action, input_key)
            if quarantined is not None:
                return {
                    "ok": False,
                    "status": "quarantined",
                    "error": quarantined["reason"],
                    "action": clean_action,
                    **quarantined,
                }

        client_name, wall_start, audit_meta = current_activity_client_name(), time.time(), {}
        result: dict[str, Any] | None = None
        exc_caught: BaseException | None = None
        crash_recorded_ref: list[bool] = [False]
        try:
            result = await self.owner_loop.hop(
                self._run_job_on_owner(
                    clean_action, request_body, eff_timeout, client_name, audit_meta,
                    input_key=input_key, crash_recorded_ref=crash_recorded_ref,
                )
            )
            return result
        except BaseException as exc:
            exc_caught = exc
            if (
                self.crash_quarantine is not None
                and isinstance(exc, self.worker_error_cls)
                and not crash_recorded_ref[0]
            ):
                self.crash_quarantine.record_crash(clean_action, input_key)
                crash_recorded_ref[0] = True
            raise
        finally:
            fallback = f"{self.plugin_name}_error"
            if exc_caught is not None:
                audit_kwargs: dict[str, Any] = {
                    "target": str(audit_meta.get("worker_id") or "pool"),
                    "status": "error", "http_status": audit_meta.get("http_status"),
                    "error_type": type(exc_caught).__name__,
                    "error_message": str(exc_caught) or type(exc_caught).__name__,
                }
            else:
                assert result is not None
                res_ok = bool(result.get("ok"))
                http_st = audit_meta.get("http_status")
                if not isinstance(http_st, int):
                    http_st = result.get("http_status") if isinstance(result.get("http_status"), int) else None
                audit_kwargs = {
                    "target": str(result.get("worker_id") or audit_meta.get("worker_id") or "pool"),
                    "response_payload": result, "status": "ok" if res_ok else "error",
                    "http_status": http_st,
                    "error_type": None if res_ok else str(result.get("status") or result.get("reason") or fallback),
                    "error_message": None if res_ok else str(result.get("error") or result.get("reason") or result.get("status") or fallback),
                }
            record_sidecar_audit(
                engine=self.plugin_name, operation=clean_action, started_at=wall_start,
                ended_at=time.time(), request_payload=request_body, **audit_kwargs,
            )

    async def _run_job_on_owner(
        self, clean_action: str, request_body: dict[str, Any], eff_timeout: float,
        client_name: str, audit_meta: dict[str, Any], *,
        input_key: str = "", crash_recorded_ref: list[bool] | None = None,
    ) -> dict[str, Any]:
        req_timeout = self._build_timeout(eff_timeout, request_body["timeout_ms"])
        tracker = get_plugin_activity_tracker()
        task_id = tracker.start(
            self.plugin_name, clean_action,
            target=self._format_target(clean_action, request_body), client_name=client_name,
        )
        status, summary, error = "error", "", ""
        try:
            res = await self._dispatch_once_or_failover(
                clean_action, request_body, eff_timeout, req_timeout, tracker, task_id, audit_meta,
                input_key=input_key, crash_recorded_ref=crash_recorded_ref,
            )
            if isinstance(wid := res.get("worker_id"), str) and wid:
                tracker.update_worker(task_id, wid)
            if res.get("ok"):
                status = "ok"
            else:
                status = str(res.get("status") or "error")
                error = str(res.get("error") or res.get("reason") or status)
            summary = self._summarize_result(clean_action, res)
            return res
        except asyncio.CancelledError:
            status, error = "cancelled", "cancelled"
            raise
        except BaseException as exc:
            status, error = "error", f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)

    async def _dispatch_once_or_failover(
        self, clean_action: str, request_body: dict[str, Any], eff_timeout: float,
        req_timeout: httpx.Timeout, tracker: Any, task_id: str, audit_meta: dict[str, Any], *,
        input_key: str = "", crash_recorded_ref: list[bool] | None = None,
    ) -> dict[str, Any]:
        started, exclude, last_error, retries_left, attempt = self._clock(), set(), None, 1, 0

        def _record_quarantine_crash_once(reason: str | None = None) -> dict[str, Any] | None:
            if self.crash_quarantine is None:
                return None
            if crash_recorded_ref is not None and crash_recorded_ref[0]:
                return None
            refusal = self.crash_quarantine.record_crash(clean_action, input_key, reason=reason)
            if crash_recorded_ref is not None:
                crash_recorded_ref[0] = True
            return refusal

        while True:
            try:
                slot = await self._acquire_worker(
                    exclude=exclude, wait_seconds=self.config.queue_wait_seconds if attempt == 0 else 0.05
                )
            except self.unavailable_error_cls:
                if last_error is not None:
                    break
                raise
            attempt += 1
            req_started = self._clock()
            worker_hard_secs = max(0.0, float(request_body.get("timeout_ms") or 0) / 1000.0) + WORKER_HARD_TIMEOUT_GRACE_SECONDS
            total_deadline = (
                float(req_timeout.read)
                if req_timeout.read is not None
                else max(eff_timeout + CLIENT_READ_TIMEOUT_MARGIN_SECONDS, worker_hard_secs + 1.0)
            )
            try:
                tracker.update_worker(task_id, slot.worker_id)
                audit_meta["worker_id"] = slot.worker_id
                async with asyncio.timeout(total_deadline):
                    response = await self._get_client(slot).post("/run", json=request_body, timeout=req_timeout)
            except asyncio.CancelledError:
                self._evict_slot_client(slot)
                remaining_drain = max(0.0, worker_hard_secs - (self._clock() - req_started)) + 0.5
                with self._lock:
                    slot.quarantine_until = max(slot.quarantine_until, self._clock() + remaining_drain)
                raise
            except (httpx.ReadTimeout, TimeoutError):
                self._evict_slot_client(slot)
                remaining_drain = max(0.5, worker_hard_secs - (self._clock() - req_started) + 0.5)
                with self._lock:
                    slot.quarantine_until = max(slot.quarantine_until, self._clock() + remaining_drain)
                elapsed_ms = (self._clock() - started) * 1000.0
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                reason = f"{self.plugin_name}_timeout"
                _record_quarantine_crash_once(reason=reason)
                return {
                    "ok": False, "status": "timeout", "error": reason, "action": clean_action,
                    "worker_id": slot.worker_id, "reason": reason,
                    "timeout_seconds": eff_timeout, "latency_ms": round(elapsed_ms, 2),
                }
            except _CRASH_TRANSPORT_ERRORS as exc:
                self._evict_slot_client(slot)
                self._mark_slot_failure(slot, exclude)
                _LOGGER.warning("%s worker %s 执行中途崩溃/断连: %s", self.display_name, slot.worker_id, exc)
                _record_quarantine_crash_once(reason=type(exc).__name__)
                last_error = self.worker_error_cls(f"{self.display_name} worker 传输失败：{type(exc).__name__}")
                # Do NOT retry a confirmed mid-execution worker crash on a second worker!
                break
            except (*_TRANSPORT_ERRORS, httpx.TransportError) as exc:
                self._evict_slot_client(slot)
                self._mark_slot_failure(slot, exclude)
                _LOGGER.warning("%s worker %s 连接/传输失败: %s", self.display_name, slot.worker_id, exc)
                last_error = self.worker_error_cls(f"{self.display_name} worker 传输失败：{type(exc).__name__}")
                if retries_left > 0:
                    retries_left -= 1
                    continue
                _record_quarantine_crash_once(reason=type(exc).__name__)
                break
            finally:
                with self._lock:
                    slot.busy = False

            audit_meta["http_status"] = response.status_code
            if response.status_code == 429 or response.status_code >= 500:
                if response.status_code == 429:
                    exclude.add(slot.worker_id)
                    last_error = self.unavailable_error_cls(f"{self.display_name} worker 当前繁忙（HTTP 429）")
                    if retries_left > 0:
                        retries_left -= 1
                        continue
                    break
                err_body = _safe_json_dict(response)
                if response.status_code == 500 and _is_worker_crash_payload(err_body):
                    _LOGGER.warning(
                        "%s worker %s 子进程因样本异常退出（HTTP 500）: %s",
                        self.display_name, slot.worker_id, err_body.get("error") or err_body.get("status"),
                    )
                    crash_reason = str(
                        err_body.get("status") or err_body.get("error_type") or "worker_crash"
                    )
                    _record_quarantine_crash_once(reason=crash_reason)
                    with self._lock:
                        slot.jobs_failed += 1
                    last_error = self.worker_error_cls(
                        f"{self.display_name} worker 执行样本时子进程崩溃（HTTP 500）"
                    )
                    # Confirmed subprocess/sample crash: record once, do NOT replay onto a second worker,
                    # and do NOT trip healthy workers' circuit breakers.
                    break
                self._mark_slot_failure(slot, exclude)
                _LOGGER.warning("%s worker %s 返回 HTTP %d", self.display_name, slot.worker_id, response.status_code)
                last_error = self.worker_error_cls(f"{self.display_name} worker 返回服务端错误 HTTP {response.status_code}")
                if retries_left > 0:
                    retries_left -= 1
                    continue
                _record_quarantine_crash_once(reason=f"http_{response.status_code}")
                break

            slot.breaker.record_success()
            slot.last_probe_healthy = True
            elapsed_ms = (self._clock() - started) * 1000.0
            if response.status_code >= 400:
                body = _safe_json_dict(response)
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                return {
                    "ok": False, "status": "client_error",
                    "error": body.get("error") or response.text[:300] or f"HTTP {response.status_code}",
                    "action": clean_action, "http_status": response.status_code,
                    "worker_id": slot.worker_id, "latency_ms": round(elapsed_ms, 2),
                }

            try:
                data = response.json()
            except ValueError as exc:
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                raise self.worker_error_cls(f"{self.display_name} worker 返回非 JSON 响应") from exc
            if not isinstance(data, dict):
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                raise self.worker_error_cls(f"{self.display_name} worker 响应顶层必须是 JSON 对象")

            result = {"action": clean_action, "worker_id": slot.worker_id, "latency_ms": round(elapsed_ms, 2), **data}
            is_failed = result.get("ok") is False
            result.setdefault("ok", not is_failed)
            if _is_worker_crash_payload(result):
                _record_quarantine_crash_once(
                    reason=str(result.get("status") or result.get("error_type") or "worker_crash")
                )
            elif _is_worker_timeout_payload(result):
                _record_quarantine_crash_once(reason=f"{self.plugin_name}_timeout")
            self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=is_failed)
            return result

        self._record_job_metrics(None, elapsed_ms=(self._clock() - started) * 1000.0, failed=True)
        if last_error is not None:
            raise last_error
        raise self.unavailable_error_cls(f"当前无可用 {self.display_name} worker")

    async def health_check(self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS) -> dict[str, Any]:
        return await self.owner_loop.hop(self._health_check_impl(timeout_seconds=timeout_seconds))

    async def _health_check_impl(self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS) -> dict[str, Any]:
        slots = self.discover_workers()
        probe_timeout = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))

        def _base(slot: UdsWorkerSlot, busy: bool) -> dict[str, Any]:
            return {
                "worker_id": slot.worker_id, "busy": busy, "breaker": slot.breaker.status(),
                "jobs_completed": slot.jobs_completed, "jobs_failed": slot.jobs_failed,
            }

        async def _probe(slot: UdsWorkerSlot) -> dict[str, Any]:
            now, is_busy = self._clock(), slot.busy
            info = _base(slot, is_busy)
            if not slot.breaker.allow_request():
                slot.last_probe_healthy = False
                return {**info, "healthy": False, "status": "unhealthy", "reason": "circuit_breaker_open"}
            if slot.quarantine_until > now:
                slot.last_probe_healthy = False
                return {**info, "healthy": False, "status": "unhealthy", "reason": "worker_quarantined"}
            if is_busy:
                slot.last_probe_healthy = True
                return {**info, "healthy": True, "status": "busy", "reason": "worker_busy_executing_job"}
            try:
                resp = await asyncio.wait_for(
                    self._get_client(slot).get("/health", timeout=self._build_timeout(probe_timeout)),
                    timeout=probe_timeout,
                )
                is_ok = resp.status_code == 200
                slot.last_probe_healthy = is_ok
                info.update({"http_status": resp.status_code, "healthy": is_ok, "status": "healthy" if is_ok else "unhealthy"})
                if is_ok and (body := _safe_json_dict(resp)):
                    info["detail"] = body
            except Exception as exc:
                slot.last_probe_healthy = False
                info.update({"healthy": False, "status": "unhealthy", "reason": type(exc).__name__})
            return info

        results: list[dict[str, Any]] = []
        if slots:
            for slot, item in zip(slots, await asyncio.gather(*(_probe(s) for s in slots), return_exceptions=True)):
                if isinstance(item, dict):
                    results.append(item)
                else:
                    slot.last_probe_healthy = False
                    results.append({**_base(slot, slot.busy), "healthy": False, "status": "unhealthy", "reason": type(item).__name__})

        snapshot = self.stats()
        probed_healthy = sum(1 for item in results if item.get("healthy") is True)
        snapshot.update({
            "workers_total": len(results), "workers_healthy": probed_healthy,
            "workers_unhealthy": max(0, len(results) - probed_healthy),
            "workers_busy": sum(1 for item in results if item.get("busy") is True),
            "status": _pool_status(self.config.enabled, len(results), probed_healthy),
        })
        return {"stats": snapshot, "workers": results}

    def stats(self) -> dict[str, Any]:
        if self.config.enabled:
            self.discover_workers()
        now = self._clock()
        with self._lock:
            slots = list(self._workers.values())
            total_jobs, failed_jobs, samples = self._total_jobs, self._failed_jobs, self._completed_latency_samples
            avg_ms = round(self._total_latency_ms / samples, 2) if samples > 0 else 0.0
            p95_ms = _compute_p95(list(self._recent_latencies_ms))
            worker_slots = []
            for slot in slots:
                if slot.breaker.state == "open":
                    state, healthy = "open", False
                elif slot.quarantine_until > now:
                    state, healthy = "quarantined", False
                elif slot.busy:
                    state, healthy = "busy", True
                elif slot.last_probe_healthy is False:
                    state, healthy = "unhealthy", False
                else:
                    state, healthy = "idle", True
                worker_slots.append({
                    "id": slot.worker_id, "worker_id": slot.worker_id, "state": state,
                    "busy": slot.busy, "healthy": healthy, "jobs_completed": slot.jobs_completed,
                    "jobs_failed": slot.jobs_failed, "breaker": slot.breaker.status(),
                })
        total = len(worker_slots)
        healthy_cnt = sum(1 for s in worker_slots if s["healthy"])
        return {
            "enabled": self.config.enabled, "mode": self.config.mode,
            "status": _pool_status(self.config.enabled, total, healthy_cnt),
            "workers_total": total, "workers_healthy": healthy_cnt,
            "workers_busy": sum(1 for s in worker_slots if s["busy"]),
            "workers_unhealthy": max(0, total - healthy_cnt),
            "workers_open_breaker": sum(1 for s in worker_slots if s["state"] == "open"),
            "worker_slots": worker_slots, "calls": total_jobs, "errors": failed_jobs,
            "total_jobs": total_jobs, "failed_jobs": failed_jobs,
            "success_rate": round((max(0, total_jobs - failed_jobs) / total_jobs) * 100.0, 1) if total_jobs > 0 else None,
            "avg_latency_ms": avg_ms, "p95_latency_ms": p95_ms,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()

    async def aclose(self) -> None:
        await self.owner_loop.hop(self._aclose_impl())

    async def _aclose_impl(self) -> None:
        cur, to_close, cross_loop = _running_loop(), [], []
        with self._lock:
            for slot in self._workers.values():
                client, cloop = slot._client, slot._client_loop
                slot._client = slot._client_loop = None
                if client is not None and not client.is_closed:
                    if cur is None or cloop is None or cloop is cur or cloop.is_closed():
                        to_close.append(client)
                    else:
                        cross_loop.append((client, cloop))
        for client, cloop in cross_loop:
            schedule_close_async_client(client, cloop, current_loop=cur, fallback_owner=getattr(self, "owner_loop", None))
        for client in to_close:
            try:
                await client.aclose()
            except Exception:
                _LOGGER.debug("关闭 %s HTTP 客户端失败", self.display_name, exc_info=True)

    def close(self) -> None:
        owner = self.owner_loop.current_loop
        if owner is not None and not owner.is_closed() and owner.is_running():
            if _running_loop() is owner:
                owner.create_task(self._aclose_impl())
                return
            try:
                asyncio.run_coroutine_threadsafe(self._aclose_impl(), owner).result(timeout=5.0)
                return
            except Exception:
                _LOGGER.debug("通过专属事件循环关闭 %s HTTP 客户端失败", self.display_name, exc_info=True)
        if (loop := _running_loop()) is not None and loop.is_running():
            loop.create_task(self._aclose_impl())
            return
        with self._lock:
            clients = [(s._client, s._client_loop) for s in self._workers.values() if s._client and not s._client.is_closed]
            for s in self._workers.values():
                s._client = s._client_loop = None
        for client, cloop in clients:
            if cloop is not None and not cloop.is_closed():
                try:
                    asyncio.run_coroutine_threadsafe(client.aclose(), cloop)
                    continue
                except Exception:
                    pass
            try:
                asyncio.run(client.aclose())
            except Exception:
                _LOGGER.debug("同步关闭 %s HTTP 客户端失败", self.display_name, exc_info=True)


__all__ = [
    "BaseUdsWorkerPool", "CLIENT_READ_TIMEOUT_MARGIN_SECONDS", "DEFAULT_BREAKER_COOLDOWN_SECONDS",
    "DEFAULT_BREAKER_THRESHOLD", "DEFAULT_HEALTH_TIMEOUT_SECONDS", "DEFAULT_QUARANTINE_EXACT_THRESHOLD",
    "DEFAULT_QUARANTINE_INPUT_THRESHOLD", "DEFAULT_QUARANTINE_TOOL_THRESHOLD",
    "DEFAULT_QUARANTINE_WINDOW_SECONDS", "DEFAULT_QUEUE_WAIT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS", "MAX_TIMEOUT_SECONDS", "OwnerEventLoop", "TieredCrashQuarantine",
    "UdsWorkerSlot", "WORKER_HARD_TIMEOUT_GRACE_SECONDS", "WORKER_MAX_TIMEOUT_MS", "WorkerCircuitBreaker",
    "build_httpx_timeout", "env_bool", "env_float", "env_int", "first_list_count",
    "format_error_prefix", "is_trusted_uds_socket_path", "load_uds_env_common", "load_uds_env_media",
    "parse_workers_env", "schedule_close_async_client", "worker_hard_timeout_seconds",
]
