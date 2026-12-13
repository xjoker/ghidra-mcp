"""可选 JS/JSVMP (Node.js + Babel + webcrack + node:vm) UDS Sidecar 隔离池客户端插件。

设计要点：
- 默认关闭：必须显式设置 `GHIDRA_MCP_JS_ENABLED=true` 才会启用。
- UDS 自动发现：扫描 `GHIDRA_MCP_JS_SOCKET_DIR/worker-*.sock`（或使用
  `GHIDRA_MCP_JS_WORKERS` 显式指定的逗号分隔套接字路径列表）。
- 单专属后台事件循环（`_hop_to_owner_loop` / `run_coro_on_js_loop`）：
  彻底消除 MCP 协程与 `ghidra_exec` 沙箱 `js.*` 同步调用之间的跨事件循环锁/客户端冲突。
- 忙碌感知健康探测（Busy-Aware `health_check`）：
  跳过 `slot.busy == True` 的单线程 worker 的 `/health` 探测，上报 `healthy=True, status="busy"`，
  并严格对齐 `workers_healthy` 与逐 worker `healthy` 标志。
- 断路器语义：仅传输层错误与 5xx 触发 `WorkerCircuitBreaker`；作业级超时（`ReadTimeout`）
  与 4xx 参数错误绝不触发断路器。
- 全链路可观测性：自动接入 `PluginActivityTracker`（实时运行态与最近任务摘要）以及
  `audit_log.record_sidecar_audit`（失败时恒定携带 `error_type` 与 `error_message`）。
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass, field
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, TypeVar

import httpx

from .audit_log import record_sidecar_audit
from .plugin_activity import (
    compact_basename,
    current_activity_client_name,
    get_plugin_activity_tracker,
)
from .tools.navigation import ToolInputError
from .unidbg_plugin import (
    DEFAULT_BREAKER_COOLDOWN_SECONDS,
    DEFAULT_BREAKER_THRESHOLD,
    WorkerCircuitBreaker,
    _env_bool,
    _env_float,
)

_LOGGER = logging.getLogger(__name__)

DEFAULT_SOCKET_DIR = "/run/js"
DEFAULT_FILES_MOUNT = "/files"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 60.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 2.5
DEFAULT_QUEUE_WAIT_SECONDS = 10.0
DEFAULT_MAX_INPUT_BYTES = 16_777_216  # 16 MiB
HARD_MAX_INPUT_BYTES = 33_554_432  # 32 MiB
_LATENCY_RING_SIZE = 256
_T = TypeVar("_T")

_OWNER_LOOP_LOCK = threading.Lock()
_OWNER_LOOP: asyncio.AbstractEventLoop | None = None
_OWNER_THREAD: threading.Thread | None = None


def _get_owner_loop() -> asyncio.AbstractEventLoop:
    """获取或惰性启动 JS 插件专属后台事件循环，消除跨事件循环锁/客户端冲突。"""

    global _OWNER_LOOP, _OWNER_THREAD
    loop = _OWNER_LOOP
    if loop is not None and not loop.is_closed() and loop.is_running():
        return loop

    with _OWNER_LOOP_LOCK:
        loop = _OWNER_LOOP
        if loop is not None and not loop.is_closed() and loop.is_running():
            return loop

        ready = threading.Event()
        holder: list[asyncio.AbstractEventLoop] = []

        def _runner() -> None:
            new_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(new_loop)
            holder.append(new_loop)
            new_loop.call_soon(ready.set)
            new_loop.run_forever()

        thread = threading.Thread(
            target=_runner,
            name="js-plugin-owner-loop",
            daemon=True,
        )
        thread.start()
        ready.wait(timeout=5.0)
        if not holder:
            raise RuntimeError("启动 JS 插件专属事件循环失败")
        _OWNER_LOOP = holder[0]
        _OWNER_THREAD = thread
        return _OWNER_LOOP


async def _hop_to_owner_loop(coro: Coroutine[Any, Any, _T]) -> _T:
    owner_loop = _get_owner_loop()
    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None
    if current_loop is owner_loop:
        return await coro
    cf_future = asyncio.run_coroutine_threadsafe(coro, owner_loop)
    return await asyncio.wrap_future(cf_future)


def run_coro_on_js_loop(
    coro: Coroutine[Any, Any, _T],
    *,
    timeout: float | None = None,
) -> _T:
    """从同步上下文（如 `ghidra_exec` 沙箱 `js.*`）在 JS 专属事件循环上执行协程并等待结果。"""

    owner_loop = _get_owner_loop()
    return asyncio.run_coroutine_threadsafe(coro, owner_loop).result(timeout=timeout)


class JsError(RuntimeError):
    """JS sidecar 调用错误基类。"""


class JsUnavailableError(JsError):
    """所有 JS worker 均忙碌、熔断、隔离或未发现可用套接字。"""


class JsWorkerError(JsError):
    """JS worker 传输层故障、协议错误或返回 5xx 错误。"""


WORKER_HARD_TIMEOUT_GRACE_SECONDS = 1.5
CLIENT_READ_TIMEOUT_MARGIN_SECONDS = 5.0
WORKER_MAX_TIMEOUT_MS = 60_000


def _env_int(
    name: str,
    default: int,
    *,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    if val < minimum:
        return minimum
    if maximum is not None and val > maximum:
        return maximum
    return val


def _worker_hard_timeout_seconds(timeout_ms: Any) -> float:
    """Worst-case wall time (seconds) the sidecar worker may spend before it kills the job."""

    try:
        ms = max(50, min(int(timeout_ms), WORKER_MAX_TIMEOUT_MS))
    except (TypeError, ValueError):
        ms = 15_000
    return ms / 1000.0 + WORKER_HARD_TIMEOUT_GRACE_SECONDS


def _build_httpx_timeout(eff_timeout: float, worker_timeout_ms: Any = None) -> httpx.Timeout:
    """Client timeouts; read timeout is strictly greater than the worker hard timeout (>= +5s)."""

    capped = max(0.5, min(float(eff_timeout), MAX_TIMEOUT_SECONDS))
    if worker_timeout_ms is None:
        worker_timeout_ms = int(min(capped, MAX_TIMEOUT_SECONDS) * 1000)
    read = max(
        capped,
        _worker_hard_timeout_seconds(worker_timeout_ms) + CLIENT_READ_TIMEOUT_MARGIN_SECONDS,
    )
    return httpx.Timeout(
        connect=min(5.0, capped),
        read=read,
        write=min(10.0, capped),
        pool=min(5.0, capped),
    )


def _compute_p95(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = int(0.95 * (len(ordered) - 1))
    return round(ordered[idx], 2)


def _parse_workers_env(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    seen: set[str] = set()
    out: list[str] = []
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return tuple(out)


def _derive_worker_id(sock_path: Path, used: set[str]) -> str:
    base = sock_path.stem or sock_path.name or "worker"
    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}-{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


@dataclass(frozen=True, slots=True)
class JsPluginConfig:
    """JS/JSVMP sidecar 插件配置；默认关闭，需显式设置 `GHIDRA_MCP_JS_ENABLED=true`。"""

    enabled: bool = False
    socket_dir: Path = Path(DEFAULT_SOCKET_DIR)
    workers: tuple[str, ...] = ()
    files_mount: str = DEFAULT_FILES_MOUNT
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    queue_wait_seconds: float = DEFAULT_QUEUE_WAIT_SECONDS
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES

    @property
    def mode(self) -> str:
        if not self.enabled:
            return "disabled"
        return "uds"

    @classmethod
    def from_env(cls) -> JsPluginConfig:
        enabled = _env_bool("GHIDRA_MCP_JS_ENABLED", False)
        socket_raw = (
            os.environ.get("GHIDRA_MCP_JS_SOCKET_DIR") or DEFAULT_SOCKET_DIR
        ).strip() or DEFAULT_SOCKET_DIR
        socket_dir = Path(socket_raw).expanduser()
        workers = _parse_workers_env(os.environ.get("GHIDRA_MCP_JS_WORKERS"))
        files_mount = (
            os.environ.get("GHIDRA_MCP_JS_FILES_MOUNT") or DEFAULT_FILES_MOUNT
        ).strip() or DEFAULT_FILES_MOUNT
        timeout_seconds = _env_float(
            "GHIDRA_MCP_JS_TIMEOUT_SECONDS",
            DEFAULT_TIMEOUT_SECONDS,
            minimum=0.5,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        queue_wait_seconds = _env_float(
            "GHIDRA_MCP_JS_QUEUE_WAIT_SECONDS",
            DEFAULT_QUEUE_WAIT_SECONDS,
            minimum=0.1,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        max_input_bytes = _env_int(
            "GHIDRA_MCP_JS_MAX_INPUT_BYTES",
            DEFAULT_MAX_INPUT_BYTES,
            minimum=1024,
            maximum=HARD_MAX_INPUT_BYTES,
        )
        return cls(
            enabled=enabled,
            socket_dir=socket_dir,
            workers=workers,
            files_mount=files_mount,
            timeout_seconds=timeout_seconds,
            queue_wait_seconds=queue_wait_seconds,
            max_input_bytes=max_input_bytes,
        )


@dataclass(slots=True)
class _JsWorkerSlot:
    """单个 JS UDS worker 运行态槽位。"""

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


def _safe_json_dict(response: httpx.Response) -> dict[str, Any]:
    try:
        parsed = response.json()
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def _format_js_target(action: str, payload: Mapping[str, Any]) -> str:
    del action
    base = compact_basename(payload.get("js_path"))
    raw_call = str(payload.get("call_expr") or "").strip()
    if len(raw_call) > 32:
        raw_call = raw_call[:29] + "..."
    if base and raw_call:
        return f"{base}@{raw_call}"
    if base:
        return base
    if raw_call:
        return raw_call
    return "inline"


def _summarize_js_result(action: str, res: Mapping[str, Any]) -> str:
    parts: list[str] = []
    ok = res.get("ok") is not False
    status = str(res.get("status") or "").strip()

    if not ok:
        if status and status.lower() not in {"ok", "error"}:
            parts.append(status)
        elif res.get("reason"):
            parts.append(str(res["reason"]).strip())
        elif status:
            parts.append(status)

    candidates = res.get("candidates")
    if isinstance(candidates, list):
        parts.append(f"{len(candidates)} candidates")

    missing_env = res.get("missing_env")
    if isinstance(missing_env, list):
        parts.append(f"{len(missing_env)} missing_env")
    if res.get("fap_recommended") is True:
        parts.append("fap_recommended")

    if action == "trace":
        for count_key in ("events_count", "total_events"):
            val = res.get(count_key)
            if isinstance(val, int) and not isinstance(val, bool):
                parts.append(f"{val} events")
                break
        else:
            events = res.get("events")
            if isinstance(events, list):
                parts.append(f"{len(events)} events")
            else:
                folded = res.get("folded_lines")
                if isinstance(folded, list):
                    parts.append(f"{len(folded)} folded")

    rows = res.get("rows")
    if not isinstance(rows, list):
        rows = res.get("results")
    if isinstance(rows, list) and action == "batch_oracle":
        parts.append(f"{len(rows)} rows")

    if action == "deobfuscate" and ok:
        parts.append("deobfuscated")
        bundle_count = res.get("bundle_modules_count")
        if isinstance(bundle_count, int) and not isinstance(bundle_count, bool) and bundle_count > 0:
            parts.append(f"{bundle_count} modules")

    if action == "simplify":
        transforms = res.get("transforms_count")
        if isinstance(transforms, int) and not isinstance(transforms, bool):
            parts.append(f"{transforms} transforms")

    if not parts:
        funcs = res.get("functions")
        if isinstance(funcs, list):
            parts.append(f"{len(funcs)} funcs")
        elif isinstance(res.get("function_count"), int) and not isinstance(
            res.get("function_count"), bool
        ):
            parts.append(f"{res['function_count']} funcs")

    if not parts:
        for key, label in (
            ("sinks", "sinks"),
            ("strings", "strings"),
            ("classes", "classes"),
        ):
            val = res.get(key)
            if isinstance(val, list):
                parts.append(f"{len(val)} {label}")
                break

    if not parts:
        if "ret" in res and res.get("ret") is not None:
            ret_text = str(res["ret"]).strip()
            if len(ret_text) > 40:
                ret_text = ret_text[:37] + "..."
            if ret_text:
                parts.append(f"ret={ret_text}")
        else:
            code_val = res.get("code")
            if isinstance(code_val, str) and code_val:
                parts.append(f"{len(code_val)} chars")

    return " · ".join(parts)


class JsPlugin:
    """JS/JSVMP (Node.js + Babel + webcrack + node:vm) UDS 隔离 worker 池路由器。"""

    def __init__(
        self,
        config: JsPluginConfig,
        *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        transport_factory: Callable[[_JsWorkerSlot], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.config = config
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._clock = clock
        self._transport_factory = transport_factory
        self._lock = threading.Lock()
        self._workers: dict[str, _JsWorkerSlot] = {}
        self._rr_index = 0
        self._total_jobs = 0
        self._failed_jobs = 0
        self._total_latency_ms = 0.0
        self._completed_latency_samples = 0
        self._recent_latencies_ms: deque[float] = deque(maxlen=_LATENCY_RING_SIZE)
        if self.config.enabled:
            self.discover_workers()

    @classmethod
    def from_env(cls) -> JsPlugin:
        """从环境变量构造 `JsPlugin` 实例（默认关闭）。"""

        return cls(JsPluginConfig.from_env())

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def _make_breaker(self) -> WorkerCircuitBreaker:
        return WorkerCircuitBreaker(
            failure_threshold=self._breaker_threshold,
            cooldown_seconds=self._breaker_cooldown_seconds,
            clock=self._clock,
        )

    def discover_workers(self) -> list[_JsWorkerSlot]:
        """自动发现 `worker-*.sock` 或登记显式配置的 UDS worker 列表。"""

        if not self.config.enabled:
            return []

        found: dict[str, Path] = {}
        used_ids: set[str] = set()
        if self.config.workers:
            for raw_path in self.config.workers:
                sock = Path(raw_path).expanduser()
                wid = _derive_worker_id(sock, used_ids)
                found[wid] = sock
        elif self.config.socket_dir.is_dir():
            for sock in sorted(self.config.socket_dir.glob("worker-*.sock")):
                wid = _derive_worker_id(sock, used_ids)
                found[wid] = sock

        with self._lock:
            for wid, sock_path in found.items():
                existing = self._workers.get(wid)
                if existing is None:
                    self._workers[wid] = _JsWorkerSlot(
                        socket_path=sock_path,
                        worker_id=wid,
                        breaker=self._make_breaker(),
                    )
                elif existing.socket_path != sock_path and not existing.busy:
                    existing.socket_path = sock_path
                    existing._client = None
                    existing._client_loop = None

            stale = [
                wid
                for wid, slot in self._workers.items()
                if wid not in found and not slot.busy
            ]
            for wid in stale:
                self._workers.pop(wid, None)

            return list(self._workers.values())

    def _get_client(self, slot: _JsWorkerSlot) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        with self._lock:
            existing = slot._client
            if existing is not None and not existing.is_closed and slot._client_loop is loop:
                return existing

        transport: httpx.AsyncBaseTransport
        if self._transport_factory is not None:
            transport = self._transport_factory(slot)
        else:
            transport = httpx.AsyncHTTPTransport(uds=str(slot.socket_path))

        client = httpx.AsyncClient(
            transport=transport,
            base_url="http://js-worker",
            timeout=_build_httpx_timeout(self.config.timeout_seconds),
        )
        with self._lock:
            slot._client = client
            slot._client_loop = loop
        return client

    def _is_slot_available_locked(
        self,
        slot: _JsWorkerSlot,
        *,
        exclude: set[str],
        now: float,
    ) -> bool:
        if slot.worker_id in exclude or slot.busy:
            return False
        if slot.quarantine_until > now:
            return False
        return slot.breaker.allow_request()

    async def _acquire_worker(
        self,
        *,
        exclude: set[str],
        wait_seconds: float,
    ) -> _JsWorkerSlot:
        deadline = time.monotonic() + max(0.05, float(wait_seconds))
        while True:
            self.discover_workers()
            now = self._clock()
            with self._lock:
                slots = list(self._workers.values())
                count = len(slots)
                if count > 0:
                    start = self._rr_index % count
                    ordered = slots[start:] + slots[:start]
                    for idx, slot in enumerate(ordered):
                        if not self._is_slot_available_locked(slot, exclude=exclude, now=now):
                            continue
                        slot.busy = True
                        self._rr_index = (start + idx + 1) % count
                        return slot
            if time.monotonic() >= deadline:
                raise JsUnavailableError(
                    "当前无可用 JS worker（全部忙碌、断路器熔断、隔离或未发现 worker-*.sock）"
                )
            await asyncio.sleep(0.02)

    def _release_worker(self, slot: _JsWorkerSlot) -> None:
        with self._lock:
            slot.busy = False

    def _record_job_metrics(
        self,
        slot: _JsWorkerSlot | None,
        *,
        elapsed_ms: float,
        failed: bool,
    ) -> None:
        clamped = max(0.0, elapsed_ms)
        with self._lock:
            self._total_jobs += 1
            if failed:
                self._failed_jobs += 1
                if slot is not None:
                    slot.jobs_failed += 1
            else:
                if slot is not None:
                    slot.jobs_completed += 1
            self._total_latency_ms += clamped
            self._completed_latency_samples += 1
            self._recent_latencies_ms.append(clamped)

    async def run_job(
        self,
        action: str,
        payload: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """向空闲且健康的 JS UDS worker 派发单次有界分析/去混淆/仿真作业（统一在专属事件循环执行）。"""

        if not self.config.enabled:
            raise ToolInputError(
                "JS 插件未启用（需设置 GHIDRA_MCP_JS_ENABLED=true）"
            )

        clean_action = str(action or "").strip()
        if not clean_action:
            raise ToolInputError("JS action 不能为空")

        eff_timeout = (
            self.config.timeout_seconds
            if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        request_body: dict[str, Any] = dict(payload) if payload else {}
        request_body["action"] = clean_action
        request_body.setdefault("timeout_ms", int(min(eff_timeout, MAX_TIMEOUT_SECONDS) * 1000))

        client_name = current_activity_client_name()
        wall_start = time.time()
        audit_meta: dict[str, Any] = {}
        try:
            result = await _hop_to_owner_loop(
                self._run_job_impl(
                    clean_action=clean_action,
                    request_body=request_body,
                    eff_timeout=eff_timeout,
                    _client_name=client_name,
                    _audit_meta=audit_meta,
                )
            )
        except BaseException as exc:
            record_sidecar_audit(
                engine="js",
                target=str(audit_meta.get("worker_id") or "pool"),
                operation=clean_action,
                started_at=wall_start,
                ended_at=time.time(),
                request_payload=request_body,
                status="error",
                http_status=audit_meta.get("http_status"),
                error_type=type(exc).__name__,
                error_message=str(exc) or type(exc).__name__,
            )
            raise

        res_ok = bool(result.get("ok"))
        res_err_type = (
            str(result.get("status") or result.get("reason") or "js_error")
            if not res_ok
            else None
        )
        res_err_msg = (
            str(result.get("error") or result.get("reason") or result.get("status") or "js_error")
            if not res_ok
            else None
        )
        raw_http_status = audit_meta.get("http_status")
        if not isinstance(raw_http_status, int):
            raw_http_status = (
                result.get("http_status")
                if isinstance(result.get("http_status"), int)
                else None
            )
        record_sidecar_audit(
            engine="js",
            target=str(result.get("worker_id") or audit_meta.get("worker_id") or "pool"),
            operation=clean_action,
            started_at=wall_start,
            ended_at=time.time(),
            request_payload=request_body,
            response_payload=result,
            status="ok" if res_ok else "error",
            http_status=raw_http_status,
            error_type=res_err_type,
            error_message=res_err_msg,
        )
        return result

    async def _run_job_impl(
        self,
        *,
        clean_action: str,
        request_body: dict[str, Any],
        eff_timeout: float,
        _client_name: str = "",
        _audit_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req_timeout = _build_httpx_timeout(eff_timeout, request_body["timeout_ms"])
        tracker = get_plugin_activity_tracker()
        task_id = tracker.start(
            "js",
            clean_action,
            target=_format_js_target(clean_action, request_body),
            client_name=_client_name,
        )
        status = "error"
        summary = ""
        error = ""
        try:
            res = await self._run_job_body(
                clean_action=clean_action,
                request_body=request_body,
                eff_timeout=eff_timeout,
                req_timeout=req_timeout,
                tracker=tracker,
                task_id=task_id,
                audit_meta=_audit_meta,
            )
            worker_id = res.get("worker_id")
            if isinstance(worker_id, str) and worker_id:
                tracker.update_worker(task_id, worker_id)
            if res.get("ok"):
                status = "ok"
            else:
                status = str(res.get("status") or "error")
                error = str(res.get("error") or res.get("reason") or status)
            summary = _summarize_js_result(clean_action, res)
            return res
        except asyncio.CancelledError:
            status = "cancelled"
            error = "cancelled"
            raise
        except BaseException as exc:
            status = "error"
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)

    async def _run_job_body(
        self,
        *,
        clean_action: str,
        request_body: dict[str, Any],
        eff_timeout: float,
        req_timeout: httpx.Timeout,
        tracker: Any,
        task_id: str,
        audit_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        started = self._clock()
        exclude: set[str] = set()
        last_error: Exception | None = None
        retries_left = 1
        attempt_idx = 0

        while True:
            try:
                slot = await self._acquire_worker(
                    exclude=exclude,
                    wait_seconds=self.config.queue_wait_seconds if attempt_idx == 0 else 0.05,
                )
            except JsUnavailableError:
                if last_error is not None:
                    break
                raise
            attempt_idx += 1
            tracker.update_worker(task_id, slot.worker_id)
            if audit_meta is not None:
                audit_meta["worker_id"] = slot.worker_id

            try:
                client = self._get_client(slot)
                response = await client.post("/run", json=request_body, timeout=req_timeout)
            except httpx.ReadTimeout:
                # 作业级超时：绝不触发断路器
                elapsed_ms = (self._clock() - started) * 1000.0
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                return {
                    "ok": False,
                    "status": "timeout",
                    "error": "js_timeout",
                    "action": clean_action,
                    "worker_id": slot.worker_id,
                    "reason": "js_timeout",
                    "timeout_seconds": eff_timeout,
                    "latency_ms": round(elapsed_ms, 2),
                }
            except (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.PoolTimeout,
                httpx.RemoteProtocolError,
                httpx.ReadError,
                httpx.WriteError,
                OSError,
            ) as exc:
                slot.breaker.record_failure()
                slot.last_probe_healthy = False
                exclude.add(slot.worker_id)
                with self._lock:
                    slot.jobs_failed += 1
                _LOGGER.warning("JS worker %s 传输/执行失败: %s", slot.worker_id, exc)
                last_error = JsWorkerError(f"JS worker 传输失败：{type(exc).__name__}")
                if retries_left > 0:
                    retries_left -= 1
                    continue
                break
            finally:
                self._release_worker(slot)

            if audit_meta is not None:
                audit_meta["http_status"] = response.status_code

            if response.status_code == 429:
                exclude.add(slot.worker_id)
                last_error = JsUnavailableError("JS worker 当前繁忙（HTTP 429）")
                if retries_left > 0:
                    retries_left -= 1
                    continue
                break

            if response.status_code >= 500:
                slot.breaker.record_failure()
                slot.last_probe_healthy = False
                exclude.add(slot.worker_id)
                with self._lock:
                    slot.jobs_failed += 1
                _LOGGER.warning("JS worker %s 返回 HTTP %d", slot.worker_id, response.status_code)
                last_error = JsWorkerError(
                    f"JS worker 返回服务端错误 HTTP {response.status_code}"
                )
                if retries_left > 0:
                    retries_left -= 1
                    continue
                break

            # 非 5xx、非传输层错误：worker 本身健康
            slot.breaker.record_success()
            slot.last_probe_healthy = True
            elapsed_ms = (self._clock() - started) * 1000.0

            if response.status_code >= 400:
                body = _safe_json_dict(response)
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                return {
                    "ok": False,
                    "status": "client_error",
                    "error": body.get("error") or response.text[:300] or f"HTTP {response.status_code}",
                    "action": clean_action,
                    "http_status": response.status_code,
                    "worker_id": slot.worker_id,
                    "latency_ms": round(elapsed_ms, 2),
                }

            try:
                data = response.json()
            except ValueError as exc:
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                raise JsWorkerError("JS worker 返回非 JSON 响应") from exc

            if not isinstance(data, dict):
                self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=True)
                raise JsWorkerError("JS worker 响应顶层必须是 JSON 对象")

            result = dict(data)
            result.setdefault("action", clean_action)
            result.setdefault("worker_id", slot.worker_id)
            result.setdefault("latency_ms", round(elapsed_ms, 2))
            is_failed = result.get("ok") is False
            result.setdefault("ok", not is_failed)
            self._record_job_metrics(slot, elapsed_ms=elapsed_ms, failed=is_failed)
            return result

        elapsed_ms = (self._clock() - started) * 1000.0
        self._record_job_metrics(None, elapsed_ms=elapsed_ms, failed=True)
        if last_error is not None:
            raise last_error
        raise JsUnavailableError("当前无可用 JS worker")

    async def health_check(
        self,
        *,
        timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """并发探测已发现 worker 的 `/health` 端点（跳过 `busy` worker 避免误报 unhealthy）。"""

        return await _hop_to_owner_loop(
            self._health_check_impl(timeout_seconds=timeout_seconds)
        )

    async def _health_check_impl(
        self,
        *,
        timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        slots = self.discover_workers()
        results: list[dict[str, Any]] = []
        probe_timeout = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))

        async def _probe(slot: _JsWorkerSlot) -> dict[str, Any]:
            now = self._clock()
            is_busy = slot.busy
            info: dict[str, Any] = {
                "worker_id": slot.worker_id,
                "busy": is_busy,
                "breaker": slot.breaker.status(),
                "jobs_completed": slot.jobs_completed,
                "jobs_failed": slot.jobs_failed,
            }
            if not slot.breaker.allow_request():
                slot.last_probe_healthy = False
                info["healthy"] = False
                info["status"] = "unhealthy"
                info["reason"] = "circuit_breaker_open"
                return info

            if slot.quarantine_until > now:
                slot.last_probe_healthy = False
                info["healthy"] = False
                info["status"] = "unhealthy"
                info["reason"] = "worker_quarantined"
                return info

            if is_busy:
                slot.last_probe_healthy = True
                info["healthy"] = True
                info["status"] = "busy"
                info["reason"] = "worker_busy_executing_job"
                return info

            async def _do_get() -> httpx.Response:
                client = self._get_client(slot)
                return await client.get("/health", timeout=_build_httpx_timeout(probe_timeout))

            try:
                resp = await asyncio.wait_for(_do_get(), timeout=probe_timeout)
                info["http_status"] = resp.status_code
                is_ok = resp.status_code == 200
                slot.last_probe_healthy = is_ok
                info["healthy"] = is_ok
                info["status"] = "healthy" if is_ok else "unhealthy"
                if is_ok:
                    body = _safe_json_dict(resp)
                    if body:
                        info["detail"] = body
            except Exception as exc:
                slot.last_probe_healthy = False
                info["healthy"] = False
                info["status"] = "unhealthy"
                info["reason"] = type(exc).__name__
            return info

        if slots:
            raw_results = await asyncio.gather(
                *(_probe(slot) for slot in slots),
                return_exceptions=True,
            )
            for slot, item in zip(slots, raw_results):
                if isinstance(item, dict):
                    results.append(item)
                else:
                    slot.last_probe_healthy = False
                    results.append(
                        {
                            "worker_id": slot.worker_id,
                            "busy": slot.busy,
                            "breaker": slot.breaker.status(),
                            "jobs_completed": slot.jobs_completed,
                            "jobs_failed": slot.jobs_failed,
                            "healthy": False,
                            "status": "unhealthy",
                            "reason": type(item).__name__,
                        }
                    )

        snapshot = self.stats()
        probed_healthy = sum(1 for item in results if item.get("healthy") is True)
        probed_busy = sum(1 for item in results if item.get("busy") is True)
        snapshot["workers_total"] = len(results)
        snapshot["workers_healthy"] = probed_healthy
        snapshot["workers_unhealthy"] = max(0, len(results) - probed_healthy)
        snapshot["workers_busy"] = probed_busy
        if not self.config.enabled:
            snapshot["status"] = "DISABLED"
        elif len(results) <= 0 or probed_healthy <= 0:
            snapshot["status"] = "DISCONNECTED"
        elif probed_healthy < len(results):
            snapshot["status"] = "DEGRADED"
        else:
            snapshot["status"] = "CONNECTED"
        return {
            "stats": snapshot,
            "workers": results,
        }

    def stats(self) -> dict[str, Any]:
        """返回供实时 WebUI 仪表盘与状态查询消费的池统计快照。"""

        if self.config.enabled:
            self.discover_workers()
        now = self._clock()
        with self._lock:
            slots = list(self._workers.values())
            total_jobs = self._total_jobs
            failed_jobs = self._failed_jobs
            samples = self._completed_latency_samples
            avg_latency_ms = round(self._total_latency_ms / samples, 2) if samples > 0 else 0.0
            p95_latency_ms = _compute_p95(list(self._recent_latencies_ms))

            worker_slots: list[dict[str, Any]] = []
            for slot in slots:
                breaker_state = slot.breaker.state
                quarantined = slot.quarantine_until > now
                if breaker_state == "open":
                    state = "open"
                    healthy = False
                elif quarantined:
                    state = "quarantined"
                    healthy = False
                elif slot.busy:
                    state = "busy"
                    healthy = True
                elif slot.last_probe_healthy is False:
                    state = "unhealthy"
                    healthy = False
                else:
                    state = "idle"
                    healthy = True
                worker_slots.append(
                    {
                        "id": slot.worker_id,
                        "worker_id": slot.worker_id,
                        "state": state,
                        "busy": slot.busy,
                        "healthy": healthy,
                        "jobs_completed": slot.jobs_completed,
                        "jobs_failed": slot.jobs_failed,
                        "breaker": slot.breaker.status(),
                    }
                )

        workers_total = len(worker_slots)
        workers_busy = sum(1 for item in worker_slots if item["busy"])
        workers_open_breaker = sum(1 for item in worker_slots if item["state"] == "open")
        workers_healthy = sum(1 for item in worker_slots if item["healthy"])
        workers_unhealthy = max(0, workers_total - workers_healthy)
        if not self.config.enabled:
            status = "DISABLED"
        elif workers_total <= 0 or workers_healthy <= 0:
            status = "DISCONNECTED"
        elif workers_healthy < workers_total:
            status = "DEGRADED"
        else:
            status = "CONNECTED"
        success_rate = (
            round((max(0, total_jobs - failed_jobs) / total_jobs) * 100.0, 1)
            if total_jobs > 0
            else None
        )
        return {
            "enabled": self.config.enabled,
            "mode": self.config.mode,
            "status": status,
            "workers_total": workers_total,
            "workers_healthy": workers_healthy,
            "workers_busy": workers_busy,
            "workers_unhealthy": workers_unhealthy,
            "workers_open_breaker": workers_open_breaker,
            "worker_slots": worker_slots,
            "calls": total_jobs,
            "errors": failed_jobs,
            "total_jobs": total_jobs,
            "failed_jobs": failed_jobs,
            "success_rate": success_rate,
            "avg_latency_ms": avg_latency_ms,
            "p95_latency_ms": p95_latency_ms,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()

    async def aclose(self) -> None:
        """异步关闭全部 worker 槽位的持久化 UDS HTTP 客户端。"""

        await _hop_to_owner_loop(self._aclose_impl())

    async def _aclose_impl(self) -> None:
        clients_to_close: list[httpx.AsyncClient] = []
        current_loop: asyncio.AbstractEventLoop | None = None
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        with self._lock:
            for slot in self._workers.values():
                client = slot._client
                client_loop = slot._client_loop
                slot._client = None
                slot._client_loop = None
                if client is not None and not client.is_closed:
                    if current_loop is None or client_loop is None or client_loop is current_loop:
                        clients_to_close.append(client)

        for client in clients_to_close:
            try:
                await client.aclose()
            except Exception:
                _LOGGER.debug("关闭 JS HTTP 客户端失败", exc_info=True)

    def close(self) -> None:
        """同步关闭持久化 UDS HTTP 客户端（供服务端退出钩子调用）。"""

        owner_loop = _OWNER_LOOP
        if owner_loop is not None and not owner_loop.is_closed() and owner_loop.is_running():
            try:
                current_loop = asyncio.get_running_loop()
            except RuntimeError:
                current_loop = None
            if current_loop is owner_loop:
                owner_loop.create_task(self._aclose_impl())
                return
            try:
                asyncio.run_coroutine_threadsafe(self._aclose_impl(), owner_loop).result(timeout=5.0)
                return
            except Exception:
                _LOGGER.debug("通过专属事件循环关闭 JS HTTP 客户端失败", exc_info=True)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            loop.create_task(self._aclose_impl())
            return

        with self._lock:
            clients = []
            for slot in self._workers.values():
                if slot._client is not None and not slot._client.is_closed:
                    clients.append((slot._client, slot._client_loop))
                slot._client = None
                slot._client_loop = None

        for client, client_loop in clients:
            if client_loop is not None and not client_loop.is_closed():
                try:
                    asyncio.run_coroutine_threadsafe(client.aclose(), client_loop)
                    continue
                except Exception:
                    pass
            try:
                asyncio.run(client.aclose())
            except Exception:
                _LOGGER.debug("同步关闭 JS HTTP 客户端失败", exc_info=True)


__all__ = [
    "DEFAULT_FILES_MOUNT",
    "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_QUEUE_WAIT_SECONDS",
    "DEFAULT_SOCKET_DIR",
    "DEFAULT_TIMEOUT_SECONDS",
    "HARD_MAX_INPUT_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "JsError",
    "JsPlugin",
    "JsPluginConfig",
    "JsUnavailableError",
    "JsWorkerError",
    "_JsWorkerSlot",
    "_hop_to_owner_loop",
    "run_coro_on_js_loop",
]
