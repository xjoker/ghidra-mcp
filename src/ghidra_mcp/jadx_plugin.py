"""可选 Delamain (JADX) 多实例 sidecar 客户端插件（sha256 粘性路由、Rendezvous-LRU 驱逐、Singleflight 去重与熔断）。

设计要点：
- 默认关闭：必须同时显式开启 `GHIDRA_MCP_JADX_ENABLED=true` 且配置
  `GHIDRA_MCP_JADX_URLS` 或 `GHIDRA_MCP_JADX_URL` 才会启用。
- `loaded_sha256` 与 `delamain_input_hash` 严格隔离：
  `loaded_sha256` 仅由 `load_file` / `input_paths` 恢复写入（FileStore 全文件 SHA-256），
  绝不被 Delamain 响应中的 `input_hash` / `apk_hash` 覆写。
- 读写路由分离（零跨 APK 污染）：
  - 读请求显式传入 `sha256` 时，仅路由到持有同一 `loaded_sha256` 的健康槽位；未命中时若提供 `auto_load_path` 则自动 `ensure_loaded`，否则抛出 `JadxInstanceError`。
  - 读请求省略 `sha256` 且未指定 `instance_id` 时，仅当恰好 1 个健康槽位已加载 APK 时放行，否则报错列出已加载 APK。
- 原子 `inflight` 计数 + 异步 `202` 轮询就绪：
  - 绝不驱逐 `inflight > 0` 或 `reloading` 中的槽位；全部繁忙时返回 `pool_saturated`。
  - `POST /load-file` 返回 `202` (`ready: false`) 时，在 singleflight leader 内轮询 `/health` 直至 `load_state == "loaded"` 才提交 `loaded_sha256` 与 `generation`。
- 断路器与异常语义：
  - `503` 且 `oom_detected` / `restart_required` 立即熔断并清空槽位。
  - `401` / `403` 标记 `misconfigured`，不调用 `breaker.record_success()`。
  - 瞬态 `503`（非 OOM）自动抖动退避重试最多 2 次。
  - 非 2xx（含 `300` 重载歧义）统一返回 `ok=False`（`300` 保留 `available_descriptors`）。
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Coroutine, Mapping
import copy
from dataclasses import dataclass, field
import hashlib
import logging
import os
import random
import re
import threading
import time
from typing import Any, TypeVar
from urllib.parse import urlparse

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
    _normalize_sha256,
)

_LOGGER = logging.getLogger(__name__)

DEFAULT_FILES_MOUNT = "/files"
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 1.5
DEFAULT_LOAD_WAIT_SECONDS = 8.0
DEFAULT_WARMING_RETRY_AFTER_SECONDS = 3.0
DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS = 600.0
DEFAULT_POLL_INITIAL_SECONDS = 0.2
DEFAULT_POLL_MAX_SECONDS = 0.5
DEFAULT_TRANSIENT_503_DELAYS: tuple[float, ...] = (0.4, 0.8)
_LATENCY_RING_SIZE = 256
_INPUT_PATH_FILE_ID_RE = re.compile(r"/([^/]+)/data/[^/]+$")
_T = TypeVar("_T")

_OWNER_LOOP_LOCK = threading.Lock()
_OWNER_LOOP: asyncio.AbstractEventLoop | None = None
_OWNER_THREAD: threading.Thread | None = None


def _get_owner_loop() -> asyncio.AbstractEventLoop:
    """获取或延迟启动 JADX 插件专属后台事件循环，消除跨事件循环锁/客户端冲突。"""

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
            name="jadx-plugin-owner-loop",
            daemon=True,
        )
        thread.start()
        ready.wait(timeout=5.0)
        if not holder:
            raise RuntimeError("启动 JADX 插件专属事件循环失败")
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


def run_coro_on_jadx_loop(
    coro: Coroutine[Any, Any, _T],
    *,
    timeout: float | None = None,
) -> _T:
    """从同步上下文在 JADX 插件专属事件循环上执行协程并等待结果。"""

    owner_loop = _get_owner_loop()
    return asyncio.run_coroutine_threadsafe(coro, owner_loop).result(timeout=timeout)


def _extract_file_id_from_path(path: str | None) -> str | None:
    if not path:
        return None
    match = _INPUT_PATH_FILE_ID_RE.search(path.strip())
    return match.group(1) if match else None


def _input_paths_match_expected(
    raw_paths: Any,
    *,
    expected_path: str | None = None,
    expected_file_id: str | None = None,
    expected_sha256: str | None = None,
    file_store: Any | None = None,
) -> bool:
    """校验 Delamain `/health` 上报的 `input_paths` 是否匹配目标加载文件。

    仅当 `raw_paths` 非空且提供了期望目标时才执行校验；若 `/health` 未返回 `input_paths` 则放行。
    """

    if not expected_path and not expected_file_id and not expected_sha256:
        return True
    if not isinstance(raw_paths, list):
        return True
    paths = [p.strip() for p in raw_paths if isinstance(p, str) and p.strip()]
    if not paths:
        return True

    exp_clean = expected_path.strip() if expected_path else None
    exp_fid = (expected_file_id or "").strip() or _extract_file_id_from_path(exp_clean)
    exp_base = os.path.basename(exp_clean) if exp_clean else None
    exp_sha = _normalize_sha256(expected_sha256)

    for candidate in paths:
        if exp_clean and candidate == exp_clean:
            return True
        cand_fid = _extract_file_id_from_path(candidate)
        if exp_sha and cand_fid is not None and file_store is not None:
            try:
                stored = file_store.get(cand_fid)
                stored_sha = _normalize_sha256(getattr(stored, "sha256", None))
                if stored_sha and stored_sha == exp_sha:
                    return True
            except Exception:
                pass
        if exp_fid:
            if cand_fid is not None:
                if cand_fid == exp_fid:
                    return True
                continue
        if exp_base and os.path.basename(candidate) == exp_base:
            return True
    return False


class JadxError(RuntimeError):
    """Delamain (JADX) sidecar 调用错误基类。"""


class JadxUnavailableError(JadxError):
    """所有 Delamain 实例均熔断、OOM 或未配置。"""


class JadxInstanceError(JadxError):
    """Delamain 实例传输层故障、路由未命中或返回 5xx 错误。"""


def _build_httpx_timeout(eff_timeout: float) -> httpx.Timeout:
    capped = max(0.5, min(float(eff_timeout), MAX_TIMEOUT_SECONDS))
    return httpx.Timeout(
        connect=min(5.0, capped),
        read=capped,
        write=min(10.0, capped),
        pool=min(5.0, capped),
    )


def _parse_urls(raw_urls: str | None, raw_single_url: str | None) -> tuple[str, ...]:
    candidates: list[str] = []
    if raw_urls and raw_urls.strip():
        for part in raw_urls.split(","):
            cleaned = part.strip().rstrip("/")
            if cleaned:
                candidates.append(cleaned)
    elif raw_single_url and raw_single_url.strip():
        cleaned = raw_single_url.strip().rstrip("/")
        if cleaned:
            candidates.append(cleaned)

    seen: set[str] = set()
    unique: list[str] = []
    for url in candidates:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return tuple(unique)


def _derive_instance_id(url: str, index: int, used: set[str]) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip()
    port = parsed.port
    if host and host not in {"127.0.0.1", "localhost", "::1"}:
        base = host
    elif port is not None:
        base = f"delamain-{port}"
    else:
        base = f"delamain-{index + 1}"

    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}-{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _rendezvous_key(sha256: str, slot: JadxInstanceSlot) -> bytes:
    return hashlib.sha256(f"{sha256}:{slot.instance_id}".encode("utf-8")).digest()


def _is_oom_payload(body: Mapping[str, Any]) -> bool:
    return (
        body.get("error") == "oom_detected"
        or body.get("restart_required") is True
        or body.get("oom_detected") is True
    )


def _compute_p95(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = int(0.95 * (len(ordered) - 1))
    return round(ordered[idx], 2)


@dataclass(frozen=True, slots=True)
class JadxPluginConfig:
    """Delamain (JADX) 多实例插件配置；默认关闭，需显式开启并配置至少一个实例 URL。"""

    enabled: bool = False
    urls: tuple[str, ...] = ()
    token: str | None = None
    files_mount: str = DEFAULT_FILES_MOUNT
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> JadxPluginConfig:
        urls = _parse_urls(
            os.environ.get("GHIDRA_MCP_JADX_URLS"),
            os.environ.get("GHIDRA_MCP_JADX_URL"),
        )
        explicitly_enabled = _env_bool("GHIDRA_MCP_JADX_ENABLED", False)
        enabled = explicitly_enabled and len(urls) > 0

        token_raw = (os.environ.get("GHIDRA_MCP_JADX_TOKEN") or "").strip()
        token = token_raw or None

        files_mount = (
            os.environ.get("GHIDRA_MCP_JADX_FILES_MOUNT") or DEFAULT_FILES_MOUNT
        ).strip().rstrip("/") or DEFAULT_FILES_MOUNT

        timeout_seconds = _env_float(
            "GHIDRA_MCP_JADX_TIMEOUT_SECONDS",
            DEFAULT_TIMEOUT_SECONDS,
            minimum=0.5,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        return cls(
            enabled=enabled,
            urls=urls,
            token=token,
            files_mount=files_mount,
            timeout_seconds=timeout_seconds,
        )


@dataclass(slots=True)
class JadxInstanceSlot:
    """单个 Delamain 后端实例运行态槽位。"""

    instance_id: str
    url: str
    breaker: WorkerCircuitBreaker
    loaded_sha256: str | None = None
    delamain_input_hash: str | None = None
    loaded_path: str | None = None
    package_name: str | None = None
    warmup_status: str = "idle"
    last_used_ts: float = 0.0
    inflight: int = 0
    reloading: bool = False
    pending_sha256: str | None = None
    pending_load_token: str | None = None
    generation: int = 0
    cached_sha256s: set[str] = field(default_factory=set)
    oom_detected: bool = False
    misconfigured: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    _client: httpx.AsyncClient | None = field(default=None, repr=False)
    _client_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)

    @property
    def busy(self) -> bool:
        return self.inflight > 0 or self.reloading or self.pending_sha256 is not None


def _extract_identity_fields(
    payload: Mapping[str, Any],
) -> tuple[str | None, str | None, str | None]:
    """从 Delamain 响应提取 (delamain_input_hash, package_name, warmup_status)。

    注意：返回的哈希仅代表 Delamain 内部的 `input_hash` / `apk_hash`，绝不可写入 `slot.loaded_sha256`。
    """

    identity = payload.get("apk_identity")
    ident_map = identity if isinstance(identity, Mapping) else {}

    hash_raw = (
        ident_map.get("input_hash")
        or ident_map.get("apk_hash")
        or payload.get("input_hash")
        or payload.get("apk_hash")
        or ident_map.get("sha256")
        or payload.get("sha256")
    )
    delamain_hash: str | None = None
    if hash_raw is not None:
        raw_str = str(hash_raw).strip()
        if raw_str:
            delamain_hash = _normalize_sha256(raw_str) or raw_str

    pkg_raw = (
        ident_map.get("apk_package")
        or ident_map.get("package_name")
        or payload.get("apk_package")
        or payload.get("package_name")
    )
    pkg = str(pkg_raw).strip() if isinstance(pkg_raw, str) and pkg_raw.strip() else None
    if pkg == "unknown":
        pkg = None

    warmup_raw: Any = None
    warmup_obj = payload.get("warmup")
    if isinstance(warmup_obj, Mapping):
        warmup_raw = warmup_obj.get("phase") or warmup_obj.get("status")
    if not warmup_raw:
        warmup_raw = payload.get("warmup_status")
    if not warmup_raw:
        xref = payload.get("xref_readiness")
        if isinstance(xref, Mapping) and xref.get("class_level") == "ready":
            warmup_raw = "ready"
    if not warmup_raw:
        load_state = payload.get("load_state")
        if isinstance(load_state, str) and load_state.strip():
            warmup_raw = load_state.strip().lower()
    warmup_status = (
        str(warmup_raw).strip().lower()
        if isinstance(warmup_raw, str) and warmup_raw.strip()
        else None
    )
    return delamain_hash, pkg, warmup_status


@dataclass(slots=True)
class _InflightLoad:
    """后台独立运行的 APK 加载任务记录（与单个客户端请求取消解耦）。"""

    sf_key: str
    norm_sha: str | None
    path: str
    mode: str
    task: asyncio.Task[dict[str, Any]]
    slot: JadxInstanceSlot | None = None
    load_token: str | None = None
    initial_wait_elapsed: bool = False
    last_health: dict[str, Any] = field(default_factory=dict)


class JadxPlugin:
    """多实例 `sha256` 粘性 Delamain (JADX) Sidecar 池。"""

    def __init__(
        self,
        config: JadxPluginConfig,
        *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        transport_factory: Callable[[JadxInstanceSlot], httpx.AsyncBaseTransport] | None = None,
        poll_initial_seconds: float = DEFAULT_POLL_INITIAL_SECONDS,
        poll_max_seconds: float = DEFAULT_POLL_MAX_SECONDS,
        transient_503_delays: tuple[float, ...] = DEFAULT_TRANSIENT_503_DELAYS,
        background_load_max_wait_seconds: float = DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS,
        file_store: Any | None = None,
    ) -> None:
        self.config = config
        self._file_store = file_store
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._clock = clock
        self._transport_factory = transport_factory
        self._poll_initial_seconds = max(0.005, float(poll_initial_seconds))
        self._poll_max_seconds = max(self._poll_initial_seconds, float(poll_max_seconds))
        self._transient_503_delays = tuple(max(0.0, float(d)) for d in transient_503_delays)
        self._background_load_max_wait_seconds = max(0.5, float(background_load_max_wait_seconds))
        self._lock = threading.Lock()

        used_ids: set[str] = set()
        self._instances: list[JadxInstanceSlot] = [
            JadxInstanceSlot(
                instance_id=_derive_instance_id(url, idx, used_ids),
                url=url,
                breaker=WorkerCircuitBreaker(
                    failure_threshold=self._breaker_threshold,
                    cooldown_seconds=self._breaker_cooldown_seconds,
                    clock=self._clock,
                ),
            )
            for idx, url in enumerate(config.urls)
        ]
        self._instances_by_id: dict[str, JadxInstanceSlot] = {
            slot.instance_id: slot for slot in self._instances
        }
        self._inflight_loads: dict[str, _InflightLoad] = {}

        self._total_calls = 0
        self._failed_calls = 0
        self._total_latency_ms = 0.0
        self._completed_latency_samples = 0
        self._recent_latencies_ms: deque[float] = deque(maxlen=_LATENCY_RING_SIZE)

    @property
    def instances(self) -> tuple[JadxInstanceSlot, ...]:
        return tuple(self._instances)

    def _build_headers(self) -> dict[str, str]:
        if self.config.token:
            return {"Authorization": f"Bearer {self.config.token}"}
        return {}

    def _get_client(self, slot: JadxInstanceSlot) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        with self._lock:
            existing = slot._client
            if existing is not None and not existing.is_closed and slot._client_loop is loop:
                return existing

        kwargs: dict[str, Any] = {
            "base_url": slot.url,
            "headers": self._build_headers(),
            "timeout": _build_httpx_timeout(self.config.timeout_seconds),
        }
        if self._transport_factory is not None:
            kwargs["transport"] = self._transport_factory(slot)
        client = httpx.AsyncClient(**kwargs)
        with self._lock:
            slot._client = client
            slot._client_loop = loop
        return client

    async def aclose(self) -> None:
        """异步关闭全部槽位的持久化 HTTP 客户端。"""

        await _hop_to_owner_loop(self._aclose_impl())

    async def _aclose_impl(self) -> None:
        tasks_to_cancel: list[asyncio.Task[Any]] = []
        clients_to_close: list[httpx.AsyncClient] = []
        current_loop: asyncio.AbstractEventLoop | None = None
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        with self._lock:
            for record in list(self._inflight_loads.values()):
                if not record.task.done():
                    tasks_to_cancel.append(record.task)
            self._inflight_loads.clear()
            for slot in self._instances:
                client = slot._client
                client_loop = slot._client_loop
                slot._client = None
                slot._client_loop = None
                if client is not None and not client.is_closed:
                    if current_loop is None or client_loop is None or client_loop is current_loop:
                        clients_to_close.append(client)

        for task in tasks_to_cancel:
            task.cancel()
        if tasks_to_cancel:
            await asyncio.gather(*tasks_to_cancel, return_exceptions=True)

        for client in clients_to_close:
            try:
                await client.aclose()
            except Exception:
                _LOGGER.debug("关闭 Delamain HTTP 客户端失败", exc_info=True)

    def close(self) -> None:
        """同步关闭持久化 HTTP 客户端（供服务端退出钩子调用）。"""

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
                _LOGGER.debug("通过专属事件循环关闭 Delamain HTTP 客户端失败", exc_info=True)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            loop.create_task(self._aclose_impl())
            return

        with self._lock:
            clients = []
            for slot in self._instances:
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
                _LOGGER.debug("同步关闭 Delamain HTTP 客户端失败", exc_info=True)

    def _record_metrics(self, *, elapsed_ms: float, failed: bool) -> None:
        clamped = max(0.0, elapsed_ms)
        with self._lock:
            self._total_calls += 1
            if failed:
                self._failed_calls += 1
            self._total_latency_ms += clamped
            self._completed_latency_samples += 1
            self._recent_latencies_ms.append(clamped)

    def _is_slot_healthy_locked(self, slot: JadxInstanceSlot) -> bool:
        return (
            not slot.oom_detected
            and not slot.misconfigured
            and slot.breaker.allow_request()
        )

    def _mark_slot_oom(self, slot: JadxInstanceSlot) -> None:
        for _ in range(slot.breaker.failure_threshold):
            slot.breaker.record_failure()
        with self._lock:
            slot.oom_detected = True
            slot.loaded_sha256 = None
            slot.pending_sha256 = None
            slot.pending_load_token = None
            slot.loaded_path = None
            slot.delamain_input_hash = None
            slot.package_name = None
            slot.warmup_status = "oom"

    def _resident_summary_locked(self) -> list[dict[str, Any]]:
        return [
            {
                "instance_id": slot.instance_id,
                "loaded_sha256": slot.loaded_sha256,
                "pending_sha256": slot.pending_sha256,
                "package_name": slot.package_name,
                "inflight": slot.inflight,
                "reloading": slot.reloading,
            }
            for slot in self._instances
        ]

    def _find_sticky_slot(self, sha256: str | None) -> JadxInstanceSlot | None:
        norm_sha = _normalize_sha256(sha256)
        if not norm_sha:
            return None
        with self._lock:
            matches = [
                slot
                for slot in self._instances
                if slot.loaded_sha256 == norm_sha
                and not slot.reloading
                and self._is_slot_healthy_locked(slot)
            ]
            if not matches:
                return None
            return min(matches, key=lambda s: s.inflight)

    def _select_instance_for_load(
        self,
        sha256: str | None = None,
        *,
        exclude: set[str] | None = None,
    ) -> JadxInstanceSlot | None:
        """为 `load_file` 分配目标槽位：粘性命中 -> 空闲空槽(rendezvous) -> 空闲可驱逐槽(cached/rendezvous/LRU)。

        绝不驱逐 `inflight > 0` 或 `reloading == True` 的槽位；全部健康槽位均繁忙时返回 `None`。
        """

        norm_sha = _normalize_sha256(sha256)
        excluded = exclude or set()
        with self._lock:
            healthy = [
                slot
                for slot in self._instances
                if slot.instance_id not in excluded and self._is_slot_healthy_locked(slot)
            ]
            if not healthy:
                raise JadxUnavailableError("当前无可用 Delamain/JADX 实例（全部断路器熔断、OOM 或未配置）")

            # 1. Sticky hit: healthy instance already holding this sha256
            if norm_sha:
                sticky = [slot for slot in healthy if slot.loaded_sha256 == norm_sha]
                if sticky:
                    idle_sticky = [slot for slot in sticky if not slot.busy]
                    return idle_sticky[0] if idle_sticky else min(sticky, key=lambda s: s.inflight)

            # 2. Empty idle healthy instance (never evict a busy slot)
            empty_idle = [
                slot
                for slot in healthy
                if slot.loaded_sha256 is None and slot.pending_sha256 is None and not slot.busy
            ]
            if empty_idle:
                if norm_sha and len(empty_idle) > 1:
                    return max(empty_idle, key=lambda s: _rendezvous_key(norm_sha, s))
                return empty_idle[0]

            # 3. Idle evictable healthy instance (inflight == 0 and not reloading)
            idle_all = [slot for slot in healthy if not slot.busy]
            if not idle_all:
                return None

            if norm_sha:
                # 3a. Prefer an idle slot that already has this APK in its persistent cache
                cached_idle = [slot for slot in idle_all if norm_sha in slot.cached_sha256s]
                if cached_idle:
                    if len(cached_idle) > 1:
                        return max(cached_idle, key=lambda s: _rendezvous_key(norm_sha, s))
                    return cached_idle[0]

                # 3b. Prefer the deterministic rendezvous home slot if it is idle
                home_slot = max(healthy, key=lambda s: _rendezvous_key(norm_sha, s))
                if home_slot in idle_all:
                    return home_slot

            # 3c. Fallback to LRU among idle healthy slots
            return min(idle_all, key=lambda s: s.last_used_ts)

    def _select_instance(
        self,
        sha256: str | None = None,
        *,
        exclude: set[str] | None = None,
    ) -> JadxInstanceSlot:
        """向后兼容别名：委托 `_select_instance_for_load`，池饱和时抛出 `JadxUnavailableError`。"""

        slot = self._select_instance_for_load(sha256, exclude=exclude)
        if slot is None:
            raise JadxUnavailableError("所有健康 Delamain/JADX 实例均处于繁忙状态")
        return slot

    def _select_instance_for_read(
        self,
        sha256: str | None = None,
        *,
        instance_id: str | None = None,
    ) -> JadxInstanceSlot | None:
        """为只读查询选择严格匹配目标 APK 的健康槽位，杜绝跨 APK 污染。

        - 指定 `instance_id` 时直接校验并返回该槽位。
        - 提供 `sha256` 时，仅返回 `loaded_sha256 == norm_sha` 的健康槽位；未命中返回 `None`。
        - 省略 `sha256` 且未指定 `instance_id` 时，仅当恰好 1 个健康槽位已加载 APK 时返回该槽位，否则抛出 `JadxInstanceError`。
        """

        norm_sha = _normalize_sha256(sha256)
        if instance_id is not None:
            slot = self._instances_by_id.get(instance_id)
            if slot is None:
                raise ToolInputError("指定的 JADX 实例不存在")
            with self._lock:
                if slot.oom_detected or not slot.breaker.allow_request():
                    raise JadxUnavailableError("指定的 Delamain/JADX 实例当前处于断路器熔断或 OOM 状态")
                if norm_sha is not None and slot.loaded_sha256 != norm_sha:
                    raise JadxInstanceError(
                        f"指定的 Delamain 实例 {instance_id} 当前加载的 APK "
                        f"({slot.loaded_sha256[:12] if slot.loaded_sha256 else 'none'}) "
                        f"与目标 sha256 ({norm_sha[:12]}) 不匹配"
                    )
            return slot

        with self._lock:
            healthy = [slot for slot in self._instances if self._is_slot_healthy_locked(slot)]
            if not healthy:
                raise JadxUnavailableError("当前无可用 Delamain/JADX 实例（全部断路器熔断、OOM 或未配置）")

            if norm_sha is not None:
                matches = [slot for slot in healthy if slot.loaded_sha256 == norm_sha]
                if not matches:
                    return None
                return min(matches, key=lambda s: (1 if s.reloading else 0, s.inflight))

            # Un-scoped read (sha256 is None and instance_id is None):
            # ONLY allowed when exactly 1 healthy slot has a loaded APK.
            loaded_healthy = [
                slot
                for slot in healthy
                if slot.loaded_sha256 is not None or slot.loaded_path is not None
            ]
            if len(loaded_healthy) == 1:
                return loaded_healthy[0]

            if len(loaded_healthy) == 0:
                raise JadxInstanceError(
                    "当前无已加载 APK 的健康 Delamain 实例，请先调用 load 或传入 file_id/sha256"
                )

            loaded_desc = ", ".join(
                f"{s.instance_id}(sha256={s.loaded_sha256[:12] if s.loaded_sha256 else 'unknown'}, pkg={s.package_name or 'unknown'})"
                for s in loaded_healthy
            )
            raise JadxInstanceError(
                f"当前有 {len(loaded_healthy)} 个已加载 APK [{loaded_desc}]，请显式传入 file_id/sha256 以避免跨 APK 误读"
            )

    def _update_slot_from_payload(self, slot: JadxInstanceSlot, payload: Mapping[str, Any]) -> None:
        """仅更新 `delamain_input_hash`、`package_name`、`warmup_status`，绝不覆写 `loaded_sha256`。"""

        delamain_hash, pkg, warmup_status = _extract_identity_fields(payload)
        with self._lock:
            if delamain_hash:
                slot.delamain_input_hash = delamain_hash
            if pkg:
                slot.package_name = pkg
            if warmup_status:
                slot.warmup_status = warmup_status

    def _reconcile_input_paths(
        self,
        slot: JadxInstanceSlot,
        payload: Mapping[str, Any],
        file_store: Any | None = None,
    ) -> None:
        """从 Delamain `/health` 或 `apk_identity` 的 `input_paths` 恢复 `loaded_path` 及（可选）FileStore SHA-256。"""

        identity = payload.get("apk_identity")
        ident_map = identity if isinstance(identity, Mapping) else {}
        raw_paths = ident_map.get("input_paths") or payload.get("input_paths")
        if not isinstance(raw_paths, list) or not raw_paths:
            return
        first_path = raw_paths[0]
        if not isinstance(first_path, str) or not first_path.strip():
            return
        cleaned_path = first_path.strip()

        resolved_sha: str | None = None
        by_sha_match = re.search(r"/by-sha/([0-9a-fA-F]{64})(?:\.[^/]+)?$", cleaned_path)
        if by_sha_match:
            resolved_sha = _normalize_sha256(by_sha_match.group(1))
        eff_store = file_store if file_store is not None else self._file_store
        if resolved_sha is None and eff_store is not None:
            match = _INPUT_PATH_FILE_ID_RE.search(cleaned_path)
            if match:
                fid = match.group(1)
                try:
                    stored = eff_store.get(fid)
                    sha_attr = getattr(stored, "sha256", None)
                    if isinstance(sha_attr, str):
                        resolved_sha = _normalize_sha256(sha_attr)
                except Exception:
                    resolved_sha = None

        load_state = str(payload.get("load_state") or "").strip().lower()
        analysis_lock = payload.get("analysis_lock")
        reload_pending = (
            payload.get("reload_pending") is True
            or (isinstance(analysis_lock, Mapping) and analysis_lock.get("reload_pending") is True)
        )
        is_busy = payload.get("busy") is True
        is_loaded_now = (
            not is_busy
            and not reload_pending
            and (
                load_state == "loaded"
                or (payload.get("apk_loaded") is True and load_state not in {"loading", "warming"})
            )
        )

        with self._lock:
            if is_loaded_now and not slot.reloading:
                slot.loaded_path = cleaned_path
                if slot.pending_sha256:
                    promoted = resolved_sha or slot.pending_sha256
                    slot.loaded_sha256 = promoted
                    slot.cached_sha256s.add(promoted)
                    slot.pending_sha256 = None
                    slot.pending_load_token = None
                    slot.generation += 1
                elif resolved_sha:
                    if slot.loaded_sha256 != resolved_sha:
                        slot.loaded_sha256 = resolved_sha
                        slot.generation += 1
                    slot.cached_sha256s.add(resolved_sha)
            elif slot.loaded_path is None:
                slot.loaded_path = cleaned_path

    async def ensure_loaded(
        self,
        path: str,
        *,
        sha256: str | None = None,
        mode: str = "replace",
        timeout_seconds: float | None = None,
        wait_seconds: float | None = None,
    ) -> dict[str, Any]:
        """确保目标 APK 已在某个健康槽位加载就绪（已加载则快路径返回，否则等待加载完成）。"""

        client_name = current_activity_client_name()
        return await _hop_to_owner_loop(
            self._ensure_loaded_impl(
                path,
                sha256=sha256,
                mode=mode,
                timeout_seconds=timeout_seconds,
                wait_seconds=wait_seconds,
                _client_name=client_name,
            )
        )

    async def _ensure_loaded_impl(
        self,
        path: str,
        *,
        sha256: str | None = None,
        mode: str = "replace",
        timeout_seconds: float | None = None,
        wait_seconds: float | None = None,
        _client_name: str = "",
    ) -> dict[str, Any]:
        if not self.config.enabled:
            raise ToolInputError(
                "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
            )

        norm_sha = _normalize_sha256(sha256)
        if (mode or "replace").strip().lower() == "replace" and norm_sha:
            sticky = self._find_sticky_slot(norm_sha)
            if sticky is not None:
                with self._lock:
                    sticky.last_used_ts = self._clock()
                    return {
                        "ok": True,
                        "already_loaded": True,
                        "instance_id": sticky.instance_id,
                        "url": sticky.url,
                        "sha256": sticky.loaded_sha256,
                        "loaded_path": sticky.loaded_path or path,
                        "package_name": sticky.package_name,
                        "warmup_status": sticky.warmup_status,
                        "generation": sticky.generation,
                    }

        return await self._load_file_impl(
            path,
            sha256=norm_sha,
            mode=mode,
            timeout_seconds=timeout_seconds,
            wait_ready=True,
            wait_seconds=wait_seconds,
            _client_name=_client_name,
        )

    async def load_file(
        self,
        path: str,
        *,
        sha256: str | None = None,
        mode: str = "replace",
        timeout_seconds: float | None = None,
        wait_ready: bool = True,
        wait_seconds: float | None = None,
    ) -> dict[str, Any]:
        """加载 APK/DEX/JAR 到粘性实例；同 `sha256` 并发请求自动 singleflight 去重。"""

        client_name = current_activity_client_name()
        return await _hop_to_owner_loop(
            self._load_file_impl(
                path,
                sha256=sha256,
                mode=mode,
                timeout_seconds=timeout_seconds,
                wait_ready=wait_ready,
                wait_seconds=wait_seconds,
                _client_name=client_name,
            )
        )

    def _make_load_token(
        self,
        slot: JadxInstanceSlot,
        *,
        norm_sha: str | None,
        path: str,
    ) -> str:
        digest = norm_sha[:16] if norm_sha else hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
        return f"{slot.instance_id}:{slot.generation + 1}:{digest}"

    def _build_warming_response(
        self,
        *,
        slot: JadxInstanceSlot | None,
        norm_sha: str | None,
        path: str,
        load_token: str | None,
        detail: Mapping[str, Any] | None = None,
        ok: bool = False,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        instance_id = slot.instance_id if slot is not None else None
        token = load_token or (slot.pending_load_token if slot is not None else None)
        out: dict[str, Any] = dict(extra) if extra else {}
        out["ok"] = ok
        out["status"] = "warming"
        out["load_token"] = token
        out["apk_sha256"] = norm_sha
        out["sha256"] = norm_sha
        out["instance"] = instance_id
        out["instance_id"] = instance_id
        out["retry_after_seconds"] = DEFAULT_WARMING_RETRY_AFTER_SECONDS
        out["retry_after"] = DEFAULT_WARMING_RETRY_AFTER_SECONDS
        out["loaded_path"] = path
        if detail:
            out["detail"] = dict(detail)
        return out

    def get_load_status(
        self,
        *,
        load_token: str | None = None,
        sha256: str | None = None,
    ) -> dict[str, Any]:
        """按 `load_token` 或 `apk_sha256` 查询当前加载/预热状态（零阻塞）。"""

        norm_sha = _normalize_sha256(sha256)
        tok = load_token.strip() if isinstance(load_token, str) and load_token.strip() else None
        with self._lock:
            for slot in self._instances:
                if tok and slot.pending_load_token == tok:
                    return {
                        "state": "warming",
                        "load_token": slot.pending_load_token,
                        "apk_sha256": slot.pending_sha256,
                        "instance": slot.instance_id,
                        "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                        "warmup_status": slot.warmup_status,
                        "generation": slot.generation,
                    }
            if norm_sha:
                for slot in self._instances:
                    if slot.loaded_sha256 == norm_sha and not slot.reloading and self._is_slot_healthy_locked(slot):
                        return {
                            "state": "loaded",
                            "load_token": tok,
                            "apk_sha256": slot.loaded_sha256,
                            "instance": slot.instance_id,
                            "warmup_status": slot.warmup_status,
                            "generation": slot.generation,
                        }
                for slot in self._instances:
                    if slot.pending_sha256 == norm_sha and self._is_slot_healthy_locked(slot):
                        return {
                            "state": "warming",
                            "load_token": slot.pending_load_token or tok,
                            "apk_sha256": slot.pending_sha256,
                            "instance": slot.instance_id,
                            "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                            "warmup_status": slot.warmup_status,
                            "generation": slot.generation,
                        }
        return {
            "state": "not_found",
            "load_token": tok,
            "apk_sha256": norm_sha,
            "instance": None,
        }

    async def _load_file_impl(
        self,
        path: str,
        *,
        sha256: str | None = None,
        mode: str = "replace",
        timeout_seconds: float | None = None,
        wait_ready: bool = True,
        wait_seconds: float | None = None,
        _client_name: str = "",
    ) -> dict[str, Any]:

        if not self.config.enabled:
            raise ToolInputError(
                "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
            )

        norm_sha = _normalize_sha256(sha256)
        norm_mode = (mode or "replace").strip().lower()
        if norm_mode not in {"replace", "append"}:
            raise ToolInputError("mode 必须为 replace 或 append")

        # 粘性命中快路径（replace 模式下已加载同 sha256 无需重载）
        if norm_mode == "replace" and norm_sha:
            sticky = self._find_sticky_slot(norm_sha)
            if sticky is not None:
                with self._lock:
                    sticky.last_used_ts = self._clock()
                    return {
                        "ok": True,
                        "already_loaded": True,
                        "instance_id": sticky.instance_id,
                        "url": sticky.url,
                        "sha256": sticky.loaded_sha256,
                        "loaded_path": sticky.loaded_path or path,
                        "package_name": sticky.package_name,
                        "warmup_status": sticky.warmup_status,
                        "generation": sticky.generation,
                    }

        eff_wait = (
            DEFAULT_LOAD_WAIT_SECONDS
            if wait_seconds is None
            else max(0.05, float(wait_seconds))
        )
        sf_key = f"{norm_mode}:{norm_sha or path}"
        loop = asyncio.get_running_loop()

        # 1. 已有后台加载任务在运行：
        #    - 首次等待窗口已过（重试请求）或 wait_ready=False 时立即返回 warming，不再重复阻塞
        #    - 首次并发同批调用仍复用 singleflight 并等待至多 eff_wait
        with self._lock:
            existing = self._inflight_loads.get(sf_key)
        if existing is not None and not existing.task.done() and existing.task.get_loop() is loop:
            if not wait_ready or existing.initial_wait_elapsed:
                return self._build_warming_response(
                    slot=existing.slot,
                    norm_sha=norm_sha,
                    path=path,
                    load_token=existing.load_token,
                    detail=existing.last_health,
                    ok=not wait_ready,
                )
            try:
                shared = await asyncio.wait_for(asyncio.shield(existing.task), timeout=eff_wait)
                return copy.deepcopy(shared)
            except asyncio.TimeoutError:
                existing.initial_wait_elapsed = True
                return self._build_warming_response(
                    slot=existing.slot,
                    norm_sha=norm_sha,
                    path=path,
                    load_token=existing.load_token,
                    detail=existing.last_health,
                    ok=False,
                )

        # 2. 无后台任务但某健康槽位已有同 sha256 的 pending_sha256（例如此前 wait_ready=False）：
        #    做单次快速探测（非阻塞轮询）；仍未就绪则立即返回 warming
        if norm_mode == "replace" and norm_sha:
            pending_slot: JadxInstanceSlot | None = None
            with self._lock:
                for candidate in self._instances:
                    if candidate.pending_sha256 == norm_sha and self._is_slot_healthy_locked(candidate):
                        pending_slot = candidate
                        break
            if pending_slot is not None:
                if not wait_ready:
                    return self._build_warming_response(
                        slot=pending_slot,
                        norm_sha=norm_sha,
                        path=path,
                        load_token=pending_slot.pending_load_token,
                        ok=True,
                    )
                return await self._probe_pending_slot_once(
                    pending_slot,
                    path=path,
                    norm_sha=norm_sha,
                )

        # 3. wait_ready=False：仅派发 /load-file 并立即返回 warming，不启动后台轮询
        if not wait_ready:
            return await self._execute_load_dispatch_only(
                path=path,
                norm_sha=norm_sha,
                mode=norm_mode,
                timeout_seconds=timeout_seconds,
                _client_name=_client_name,
            )

        # 4. 启动与当前客户端请求取消解耦的后台加载任务
        record: _InflightLoad | None = None

        async def _runner() -> dict[str, Any]:
            assert record is not None
            try:
                return await self._execute_load_file(
                    path=path,
                    norm_sha=norm_sha,
                    mode=norm_mode,
                    timeout_seconds=timeout_seconds,
                    record=record,
                    _client_name=_client_name,
                )
            finally:
                with self._lock:
                    if self._inflight_loads.get(sf_key) is record:
                        self._inflight_loads.pop(sf_key, None)

        task = loop.create_task(_runner(), name=f"jadx-load-{sf_key[:24]}")
        record = _InflightLoad(
            sf_key=sf_key,
            norm_sha=norm_sha,
            path=path,
            mode=norm_mode,
            task=task,
        )

        def _consume_task_exc(done_task: asyncio.Task[dict[str, Any]]) -> None:
            if done_task.cancelled():
                return
            exc = done_task.exception()
            if exc is not None:
                _LOGGER.debug("后台 Delamain 加载任务结束并出现异常 (%s): %s", sf_key, type(exc).__name__)

        task.add_done_callback(_consume_task_exc)
        with self._lock:
            self._inflight_loads[sf_key] = record

        try:
            result = await asyncio.wait_for(asyncio.shield(task), timeout=eff_wait)
            return copy.deepcopy(result)
        except asyncio.TimeoutError:
            record.initial_wait_elapsed = True
            return self._build_warming_response(
                slot=record.slot,
                norm_sha=norm_sha,
                path=path,
                load_token=record.load_token,
                detail=record.last_health,
                ok=False,
            )

    async def _poll_load_ready(
        self,
        slot: JadxInstanceSlot,
        *,
        wait_seconds: float,
        expected_path: str | None = None,
        expected_file_id: str | None = None,
        expected_sha256: str | None = None,
        last_health_sink: dict[str, Any] | None = None,
        max_polls: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """轮询 `/health` 直至 `load_state == "loaded"`（且非 busy/reload_pending 且匹配目标路径）或 `"failed"` / OOM / 超时。"""

        eff_wait = max(0.05, wait_seconds)
        start_wall = time.monotonic()
        start_clock = self._clock()
        delay = self._poll_initial_seconds
        last_body: dict[str, Any] = {}
        polls = 0

        while True:
            polls += 1
            elapsed = max(time.monotonic() - start_wall, self._clock() - start_clock)
            remaining = max(0.5, min(DEFAULT_HEALTH_TIMEOUT_SECONDS, eff_wait - elapsed))
            client = self._get_client(slot)
            try:
                resp = await client.get("/health", timeout=_build_httpx_timeout(remaining))
            except Exception as exc:
                _LOGGER.debug("轮询 Delamain %s /health 失败: %s", slot.instance_id, exc)
                elapsed = max(time.monotonic() - start_wall, self._clock() - start_clock)
                if (max_polls is not None and polls >= max_polls) or elapsed >= eff_wait:
                    return "timeout", last_body
                await asyncio.sleep(min(delay, max(0.005, eff_wait - elapsed)))
                delay = min(self._poll_max_seconds, delay * 1.5)
                continue

            body = _safe_json_dict(resp)
            last_body = body
            if last_health_sink is not None and body:
                last_health_sink.clear()
                last_health_sink.update(body)

            if _is_oom_payload(body):
                self._mark_slot_oom(slot)
                return "oom", body

            if resp.status_code == 200:
                load_state = str(body.get("load_state") or "").strip().lower()
                load_err = body.get("last_reload_error") or body.get("load_error")
                if load_state == "failed" or load_err:
                    return "failed", body

                analysis_lock = body.get("analysis_lock")
                reload_pending = (
                    body.get("reload_pending") is True
                    or (isinstance(analysis_lock, Mapping) and analysis_lock.get("reload_pending") is True)
                )
                is_busy = body.get("busy") is True

                if not is_busy and not reload_pending and (
                    load_state == "loaded"
                    or (body.get("apk_loaded") is True and load_state not in {"loading", "warming"})
                ):
                    identity = body.get("apk_identity")
                    ident_map = identity if isinstance(identity, Mapping) else {}
                    raw_paths = ident_map.get("input_paths") or body.get("input_paths")
                    if _input_paths_match_expected(
                        raw_paths,
                        expected_path=expected_path,
                        expected_file_id=expected_file_id,
                        expected_sha256=expected_sha256,
                        file_store=self._file_store,
                    ):
                        return "loaded", body

            elapsed = max(time.monotonic() - start_wall, self._clock() - start_clock)
            if (max_polls is not None and polls >= max_polls) or elapsed >= eff_wait:
                return "timeout", last_body

            sleep_for = min(delay, max(0.005, eff_wait - elapsed))
            await asyncio.sleep(sleep_for)
            delay = min(self._poll_max_seconds, delay * 1.5)

    async def _probe_pending_slot_once(
        self,
        pending_slot: JadxInstanceSlot,
        *,
        path: str,
        norm_sha: str,
    ) -> dict[str, Any]:
        with self._lock:
            if pending_slot.loaded_sha256 == norm_sha and not pending_slot.reloading:
                pending_slot.last_used_ts = self._clock()
                return {
                    "ok": True,
                    "already_loaded": True,
                    "instance_id": pending_slot.instance_id,
                    "url": pending_slot.url,
                    "sha256": pending_slot.loaded_sha256,
                    "loaded_path": pending_slot.loaded_path or path,
                    "package_name": pending_slot.package_name,
                    "warmup_status": pending_slot.warmup_status,
                    "generation": pending_slot.generation,
                }
            token = pending_slot.pending_load_token

        outcome, health_payload = await self._poll_load_ready(
            pending_slot,
            wait_seconds=DEFAULT_HEALTH_TIMEOUT_SECONDS,
            expected_path=path,
            expected_sha256=norm_sha,
            max_polls=1,
        )
        if outcome == "loaded":
            with self._lock:
                pending_slot.loaded_sha256 = norm_sha
                pending_slot.cached_sha256s.add(norm_sha)
                pending_slot.pending_sha256 = None
                pending_slot.pending_load_token = None
                pending_slot.loaded_path = path
                pending_slot.generation += 1
                pending_slot.last_used_ts = self._clock()
                pending_slot.warmup_status = "loaded"
            if health_payload:
                self._update_slot_from_payload(pending_slot, health_payload)
            return {
                "ok": True,
                "already_loaded": True,
                "instance_id": pending_slot.instance_id,
                "url": pending_slot.url,
                "sha256": pending_slot.loaded_sha256,
                "loaded_path": pending_slot.loaded_path or path,
                "package_name": pending_slot.package_name,
                "warmup_status": pending_slot.warmup_status,
                "generation": pending_slot.generation,
            }
        if outcome == "oom":
            return {
                "ok": False,
                "status": "oom",
                "instance_id": pending_slot.instance_id,
                "error": "oom_detected",
                "restart_required": True,
            }
        if outcome == "failed":
            with self._lock:
                pending_slot.pending_sha256 = None
                pending_slot.pending_load_token = None
                pending_slot.warmup_status = "failed"
            return {
                "ok": False,
                "status": "load_failed",
                "instance_id": pending_slot.instance_id,
                "error": str(
                    health_payload.get("last_reload_error")
                    or health_payload.get("load_error")
                    or "load_failed"
                ),
            }
        return self._build_warming_response(
            slot=pending_slot,
            norm_sha=norm_sha,
            path=path,
            load_token=token,
            detail=health_payload,
            ok=False,
        )

    async def _execute_load_dispatch_only(
        self,
        *,
        path: str,
        norm_sha: str | None,
        mode: str,
        timeout_seconds: float | None,
        _client_name: str = "",
    ) -> dict[str, Any]:
        slot = self._select_instance_for_load(norm_sha)
        if slot is None:
            with self._lock:
                resident = self._resident_summary_locked()
            return {
                "ok": False,
                "status": "pool_saturated",
                "retry_after": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                "resident": resident,
            }

        async with slot.lock:
            with self._lock:
                if mode == "replace" and norm_sha and slot.loaded_sha256 == norm_sha and not slot.reloading:
                    slot.last_used_ts = self._clock()
                    return {
                        "ok": True,
                        "already_loaded": True,
                        "instance_id": slot.instance_id,
                        "url": slot.url,
                        "sha256": slot.loaded_sha256,
                        "loaded_path": slot.loaded_path or path,
                        "package_name": slot.package_name,
                        "warmup_status": slot.warmup_status,
                        "generation": slot.generation,
                    }
                if (
                    (slot.inflight > 0 and slot.loaded_sha256 != norm_sha)
                    or (slot.pending_sha256 is not None and slot.pending_sha256 != norm_sha)
                ):
                    return {
                        "ok": False,
                        "status": "pool_saturated",
                        "retry_after": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                        "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                        "resident": self._resident_summary_locked(),
                    }
                prev_pending_sha256 = slot.pending_sha256
                prev_pending_token = slot.pending_load_token
                load_token = self._make_load_token(slot, norm_sha=norm_sha, path=path)
                slot.reloading = True
                slot.pending_sha256 = norm_sha
                slot.pending_load_token = load_token
                slot.warmup_status = "loading"

            try:
                res = await self._send_to_slot(
                    slot,
                    "POST",
                    "/load-file",
                    json_body={"path": path, "mode": mode},
                    timeout_seconds=timeout_seconds,
                    _client_name=_client_name,
                )
                if not res.get("ok"):
                    with self._lock:
                        slot.pending_sha256 = prev_pending_sha256
                        slot.pending_load_token = prev_pending_token
                    return res

                http_status = res.get("http_status")
                is_async_202 = (
                    http_status == 202
                    or res.get("ready") is False
                    or (res.get("dispatched") is True and res.get("ready") is not True)
                )
                if mode == "replace" and is_async_202:
                    with self._lock:
                        slot.loaded_sha256 = None
                        slot.package_name = None

                if is_async_202:
                    with self._lock:
                        slot.warmup_status = "warming"
                        slot.last_used_ts = self._clock()
                    out = self._build_warming_response(
                        slot=slot,
                        norm_sha=norm_sha,
                        path=path,
                        load_token=load_token,
                        ok=True,
                        extra=res,
                    )
                    out.setdefault("already_loaded", False)
                    return out

                with self._lock:
                    if norm_sha:
                        slot.loaded_sha256 = norm_sha
                        slot.cached_sha256s.add(norm_sha)
                    elif mode == "replace":
                        slot.loaded_sha256 = None
                    slot.pending_sha256 = None
                    slot.pending_load_token = None
                    slot.loaded_path = path
                    slot.generation += 1
                    if mode == "replace":
                        slot.package_name = None
                    slot.last_used_ts = self._clock()
                    slot.warmup_status = "loaded"
                self._update_slot_from_payload(slot, res)
                res.setdefault("sha256", slot.loaded_sha256)
                res.setdefault("loaded_path", path)
                res.setdefault("already_loaded", False)
                res["generation"] = slot.generation
                return res
            except BaseException:
                with self._lock:
                    if slot.pending_sha256 == norm_sha:
                        slot.pending_sha256 = prev_pending_sha256
                        slot.pending_load_token = prev_pending_token
                raise
            finally:
                with self._lock:
                    slot.reloading = False

    async def _execute_load_file(
        self,
        *,
        path: str,
        norm_sha: str | None,
        mode: str,
        timeout_seconds: float | None,
        record: _InflightLoad,
        _client_name: str = "",
    ) -> dict[str, Any]:
        slot = self._select_instance_for_load(norm_sha)
        if slot is None:
            with self._lock:
                resident = self._resident_summary_locked()
            return {
                "ok": False,
                "status": "pool_saturated",
                "retry_after": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                "resident": resident,
            }

        prev_loaded_sha256: str | None = None
        prev_package_name: str | None = None
        is_async_202 = False
        res: dict[str, Any] = {}
        load_token: str | None = None

        async with slot.lock:
            with self._lock:
                if mode == "replace" and norm_sha and slot.loaded_sha256 == norm_sha and not slot.reloading:
                    slot.last_used_ts = self._clock()
                    return {
                        "ok": True,
                        "already_loaded": True,
                        "instance_id": slot.instance_id,
                        "url": slot.url,
                        "sha256": slot.loaded_sha256,
                        "loaded_path": slot.loaded_path or path,
                        "package_name": slot.package_name,
                        "warmup_status": slot.warmup_status,
                        "generation": slot.generation,
                    }
                if (
                    (slot.inflight > 0 and slot.loaded_sha256 != norm_sha)
                    or (slot.pending_sha256 is not None and slot.pending_sha256 != norm_sha)
                ):
                    return {
                        "ok": False,
                        "status": "pool_saturated",
                        "retry_after": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                        "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
                        "resident": self._resident_summary_locked(),
                    }
                prev_pending_sha256 = slot.pending_sha256
                prev_pending_token = slot.pending_load_token
                prev_loaded_sha256 = slot.loaded_sha256
                prev_package_name = slot.package_name
                load_token = self._make_load_token(slot, norm_sha=norm_sha, path=path)
                slot.reloading = True
                slot.pending_sha256 = norm_sha
                slot.pending_load_token = load_token
                slot.warmup_status = "loading"
                record.slot = slot
                record.load_token = load_token

            try:
                res = await self._send_to_slot(
                    slot,
                    "POST",
                    "/load-file",
                    json_body={"path": path, "mode": mode},
                    timeout_seconds=timeout_seconds,
                    _client_name=_client_name,
                )
                if not res.get("ok"):
                    with self._lock:
                        slot.pending_sha256 = prev_pending_sha256
                        slot.pending_load_token = prev_pending_token
                    return res

                http_status = res.get("http_status")
                is_async_202 = (
                    http_status == 202
                    or res.get("ready") is False
                    or (res.get("dispatched") is True and res.get("ready") is not True)
                )

                # Once replace load is accepted (202 / async reload started), immediately
                # clear old loaded_sha256 & package_name so reads for the old APK NEVER
                # route to a slot that is now loading/loaded with a new APK.
                if mode == "replace" and is_async_202:
                    with self._lock:
                        slot.loaded_sha256 = None
                        slot.package_name = None
                        slot.warmup_status = "warming"
                        slot.last_used_ts = self._clock()
            except BaseException:
                with self._lock:
                    if slot.pending_sha256 == norm_sha:
                        slot.pending_sha256 = prev_pending_sha256
                        slot.pending_load_token = prev_pending_token
                raise
            finally:
                with self._lock:
                    slot.reloading = False

        health_payload: dict[str, Any] = {}
        if is_async_202:
            outcome, health_payload = await self._poll_load_ready(
                slot,
                wait_seconds=self._background_load_max_wait_seconds,
                expected_path=path,
                expected_sha256=norm_sha,
                last_health_sink=record.last_health,
            )
            if outcome == "oom":
                return {
                    "ok": False,
                    "status": "oom",
                    "instance_id": slot.instance_id,
                    "error": "oom_detected",
                    "restart_required": True,
                }
            if outcome == "failed":
                with self._lock:
                    if slot.pending_sha256 == norm_sha:
                        slot.pending_sha256 = None
                        slot.pending_load_token = None
                        slot.warmup_status = "failed"
                        if (
                            mode == "replace"
                            and health_payload.get("apk_loaded") is True
                            and prev_loaded_sha256 is not None
                        ):
                            slot.loaded_sha256 = prev_loaded_sha256
                            slot.package_name = prev_package_name
                return {
                    "ok": False,
                    "status": "load_failed",
                    "instance_id": slot.instance_id,
                    "error": str(
                        health_payload.get("last_reload_error")
                        or health_payload.get("load_error")
                        or "load_failed"
                    ),
                }
            if outcome == "timeout":
                with self._lock:
                    slot.warmup_status = "warming"
                    slot.last_used_ts = self._clock()
                return self._build_warming_response(
                    slot=slot,
                    norm_sha=norm_sha,
                    path=path,
                    load_token=load_token,
                    detail=health_payload,
                    ok=False,
                )

        # Confirmed loaded (either sync 200 or 202 polled to load_state == "loaded")
        with self._lock:
            # Guard against stomping if health_check reconciled or cleared pending_sha256 externally
            if not is_async_202 or slot.pending_sha256 == norm_sha or slot.loaded_sha256 == norm_sha:
                if norm_sha:
                    slot.loaded_sha256 = norm_sha
                    slot.cached_sha256s.add(norm_sha)
                elif mode == "replace":
                    slot.loaded_sha256 = None
                if slot.pending_sha256 == norm_sha:
                    slot.pending_sha256 = None
                    slot.pending_load_token = None
                slot.loaded_path = path
                slot.generation += 1
                if mode == "replace":
                    slot.package_name = None
                slot.last_used_ts = self._clock()
                slot.warmup_status = "loaded"
        if health_payload:
            self._update_slot_from_payload(slot, health_payload)
        else:
            self._update_slot_from_payload(slot, res)
        res.setdefault("sha256", slot.loaded_sha256)
        res.setdefault("loaded_path", path)
        res.setdefault("already_loaded", False)
        res["generation"] = slot.generation
        return res

    async def request(
        self,
        method: str,
        endpoint: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        sha256: str | None = None,
        instance_id: str | None = None,
        auto_load_path: str | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """向严格匹配目标 APK 的 Delamain 实例发起一次 REST 请求。"""

        client_name = current_activity_client_name()
        return await _hop_to_owner_loop(
            self._request_impl(
                method,
                endpoint,
                params=params,
                json_body=json_body,
                sha256=sha256,
                instance_id=instance_id,
                auto_load_path=auto_load_path,
                timeout_seconds=timeout_seconds,
                _client_name=client_name,
            )
        )

    async def _request_impl(
        self,
        method: str,
        endpoint: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        sha256: str | None = None,
        instance_id: str | None = None,
        auto_load_path: str | None = None,
        timeout_seconds: float | None = None,
        _client_name: str = "",
    ) -> dict[str, Any]:
        if not self.config.enabled:
            raise ToolInputError(
                "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
            )

        norm_sha = _normalize_sha256(sha256)
        slot = self._select_instance_for_read(norm_sha, instance_id=instance_id)

        if slot is None:
            assert norm_sha is not None
            if auto_load_path:
                auto_wait = (
                    DEFAULT_LOAD_WAIT_SECONDS
                    if timeout_seconds is None
                    else min(max(0.05, float(timeout_seconds)), DEFAULT_LOAD_WAIT_SECONDS)
                )
                load_res = await self._ensure_loaded_impl(
                    auto_load_path,
                    sha256=norm_sha,
                    wait_seconds=auto_wait,
                    _client_name=_client_name,
                )
                if not load_res.get("ok"):
                    return load_res
                slot = self._select_instance_for_read(norm_sha)
                if slot is None:
                    raise JadxInstanceError(
                        f"自动加载 APK ({norm_sha[:12]}) 后未命中健康 Delamain 实例"
                    )
            else:
                raise JadxInstanceError(
                    f"APK ({norm_sha[:12]}) 未在任何健康 Delamain 实例加载，请先调用 load 或提供 auto_load_path"
                )

        return await self._send_to_slot(
            slot,
            method,
            endpoint,
            params=params,
            json_body=json_body,
            timeout_seconds=timeout_seconds,
            _client_name=_client_name,
        )

    async def _probe_and_clear_if_unloaded(self, slot: JadxInstanceSlot) -> None:
        """收到 503 apk_not_ready 后探测 /health，若 sidecar 已重启为空闲则清除过期的 loaded_sha256。"""

        try:
            client = self._get_client(slot)
            resp = await client.get(
                "/health",
                timeout=_build_httpx_timeout(DEFAULT_HEALTH_TIMEOUT_SECONDS),
            )
        except Exception:
            return
        health_body = _safe_json_dict(resp)
        if _is_oom_payload(health_body):
            self._mark_slot_oom(slot)
            return
        if resp.status_code != 200:
            return
        load_state = str(health_body.get("load_state") or "").strip().lower()
        apk_loaded = health_body.get("apk_loaded")
        is_busy = health_body.get("busy") is True
        if load_state == "idle" or (apk_loaded is False and not is_busy):
            with self._lock:
                if not slot.reloading:
                    slot.loaded_sha256 = None
                    slot.delamain_input_hash = None
                    slot.loaded_path = None
                    slot.package_name = None
                    slot.warmup_status = load_state or "idle"

    async def _send_to_slot(
        self,
        slot: JadxInstanceSlot,
        method: str,
        endpoint: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        _client_name: str = "",
    ) -> dict[str, Any]:
        tracker = get_plugin_activity_tracker()
        action = _normalize_jadx_action(endpoint)
        target = _format_jadx_target(slot, endpoint, params, json_body)
        task_id = tracker.start(
            "jadx",
            action,
            target=target,
            worker=slot.instance_id,
            client_name=_client_name,
        )
        status = "error"
        summary = ""
        error = ""
        try:
            res = await self._send_to_slot_body(
                slot,
                method,
                endpoint,
                params=params,
                json_body=json_body,
                timeout_seconds=timeout_seconds,
            )
            if res.get("ok"):
                status = "ok"
            else:
                status = str(res.get("status") or "error")
                error = str(res.get("error") or res.get("message") or res.get("reason") or "")
            summary = _summarize_jadx_result(action, res)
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

    async def _send_to_slot_body(
        self,
        slot: JadxInstanceSlot,
        method: str,
        endpoint: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        eff_timeout = (
            self.config.timeout_seconds
            if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        req_timeout = _build_httpx_timeout(eff_timeout)
        started = self._clock()
        with self._lock:
            slot.inflight += 1
            slot.last_used_ts = started

        try:
            max_attempts = 1 + len(self._transient_503_delays)
            response: httpx.Response | None = None

            for attempt in range(max_attempts):
                client = self._get_client(slot)
                try:
                    response = await client.request(
                        method.upper(),
                        endpoint,
                        params=dict(params) if params else None,
                        json=dict(json_body) if json_body is not None else None,
                        timeout=req_timeout,
                    )
                except httpx.ReadTimeout:
                    elapsed_ms = (self._clock() - started) * 1000.0
                    self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                    return {
                        "ok": False,
                        "status": "timeout",
                        "instance_id": slot.instance_id,
                        "reason": "jadx_request_timeout",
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
                    elapsed_ms = (self._clock() - started) * 1000.0
                    self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                    _LOGGER.warning("Delamain 实例 %s (%s) 请求传输失败: %s", slot.instance_id, slot.url, exc)
                    raise JadxInstanceError(
                        f"Delamain 实例请求失败：{type(exc).__name__}"
                    ) from exc

                if response.status_code == 503:
                    body = _safe_json_dict(response)
                    if _is_oom_payload(body):
                        self._mark_slot_oom(slot)
                        elapsed_ms = (self._clock() - started) * 1000.0
                        self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                        _LOGGER.error("Delamain 实例 %s 检测到 OOM，立即熔断并清空槽位", slot.instance_id)
                        return {
                            "ok": False,
                            "status": "oom",
                            "http_status": 503,
                            "instance_id": slot.instance_id,
                            "error": body.get("error") or "oom_detected",
                            "restart_required": True,
                            "latency_ms": round(elapsed_ms, 2),
                        }
                    if attempt < len(self._transient_503_delays):
                        base_delay = self._transient_503_delays[attempt]
                        jitter = random.uniform(0.0, base_delay * 0.25) if base_delay > 0 else 0.0
                        await asyncio.sleep(base_delay + jitter)
                        continue
                break

            assert response is not None
            elapsed_ms = (self._clock() - started) * 1000.0
            status_code = response.status_code

            # 409 (load_in_progress) 绝不触发断路器
            if status_code == 409:
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                body = _safe_json_dict(response)
                return {
                    "ok": False,
                    "status": "load_in_progress",
                    "http_status": 409,
                    "instance_id": slot.instance_id,
                    "error": body.get("error") or "load_in_progress",
                    "message": body.get("message") or "Delamain 实例正在加载其他文件，请稍后重试",
                    "latency_ms": round(elapsed_ms, 2),
                }

            # 瞬态 503（重试耗尽后仍繁忙），不触发断路器
            if status_code == 503:
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                body = _safe_json_dict(response)
                err_code = body.get("error") or "service_busy_or_warming"
                if err_code == "apk_not_ready":
                    await self._probe_and_clear_if_unloaded(slot)
                out: dict[str, Any] = {
                    "ok": False,
                    "status": "busy",
                    "http_status": 503,
                    "instance_id": slot.instance_id,
                    "error": err_code,
                    "latency_ms": round(elapsed_ms, 2),
                }
                if "retry_after" in body:
                    out["retry_after"] = body["retry_after"]
                if "hint" in body:
                    out["hint"] = body["hint"]
                return out

            if status_code >= 500:
                slot.breaker.record_failure()
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                _LOGGER.warning("Delamain 实例 %s 返回 HTTP %d", slot.instance_id, status_code)
                raise JadxInstanceError(f"Delamain 实例返回服务端错误 HTTP {status_code}")

            # 401/403 鉴权失败：绝不调用 record_success，标记 misconfigured
            if status_code in {401, 403}:
                with self._lock:
                    slot.misconfigured = True
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                body = _safe_json_dict(response)
                return {
                    "ok": False,
                    "status": "misconfigured",
                    "http_status": status_code,
                    "instance_id": slot.instance_id,
                    "error": body.get("error") or f"auth_failed_http_{status_code}",
                    "latency_ms": round(elapsed_ms, 2),
                }

            # 非 5xx、非 401/403、非传输层错误：实例本身健康
            slot.breaker.record_success()
            with self._lock:
                slot.misconfigured = False

            if status_code == 300:
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                body = _safe_json_dict(response)
                out_300: dict[str, Any] = {
                    "ok": False,
                    "status": "ambiguous_overload",
                    "http_status": 300,
                    "instance_id": slot.instance_id,
                    "error": body.get("error") or "ambiguous_overload",
                    "latency_ms": round(elapsed_ms, 2),
                }
                if "available_descriptors" in body:
                    out_300["available_descriptors"] = body["available_descriptors"]
                for k, v in body.items():
                    if k not in out_300:
                        out_300[k] = v
                return out_300

            if status_code < 200 or status_code >= 300:
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                body = _safe_json_dict(response)
                return {
                    "ok": False,
                    "status": "client_error" if status_code >= 400 else "unexpected_status",
                    "http_status": status_code,
                    "instance_id": slot.instance_id,
                    "error": body.get("error") or response.text[:300],
                    "latency_ms": round(elapsed_ms, 2),
                }

            try:
                data = response.json()
            except ValueError as exc:
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                raise JadxInstanceError("Delamain 实例返回非 JSON 响应") from exc

            if not isinstance(data, dict):
                self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
                raise JadxInstanceError("Delamain 实例响应顶层必须是 JSON 对象")

            if status_code != 202 and data.get("ready") is not False:
                self._update_slot_from_payload(slot, data)
            self._record_metrics(elapsed_ms=elapsed_ms, failed=False)
            result = dict(data)
            result.setdefault("ok", True)
            result.setdefault("http_status", status_code)
            result.setdefault("instance_id", slot.instance_id)
            result.setdefault("latency_ms", round(elapsed_ms, 2))
            wall_end = time.time()
            record_sidecar_audit(
                engine="jadx",
                target=slot.instance_id,
                operation=f"{method.upper()} {endpoint}",
                started_at=wall_end - (elapsed_ms / 1000.0),
                ended_at=wall_end,
                request_payload={"params": dict(params or {}), "body": dict(json_body or {})},
                response_payload=result,
                status="ok" if result.get("ok") else "error",
                http_status=status_code,
            )
            return result
        finally:
            with self._lock:
                slot.inflight = max(0, slot.inflight - 1)
                slot.last_used_ts = self._clock()

    async def health_check(
        self,
        *,
        timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
        file_store: Any | None = None,
    ) -> dict[str, Any]:
        """并发探测全部实例的 `/health`（已加载时同步探测 `/index-stats`）并刷新槽位状态。"""

        return await _hop_to_owner_loop(
            self._health_check_impl(
                timeout_seconds=timeout_seconds,
                file_store=file_store,
            )
        )

    async def _health_check_impl(
        self,
        *,
        timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
        file_store: Any | None = None,
    ) -> dict[str, Any]:

        probe_timeout = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))

        async def _probe(slot: JadxInstanceSlot) -> dict[str, Any]:
            info: dict[str, Any] = {
                "id": slot.instance_id,
                "url": slot.url,
                "busy": slot.busy,
                "inflight": slot.inflight,
                "oom_detected": slot.oom_detected,
                "misconfigured": slot.misconfigured,
                "breaker": slot.breaker.status(),
            }
            if not slot.breaker.allow_request():
                info["healthy"] = False
                info["reason"] = "oom_detected" if slot.oom_detected else "circuit_breaker_open"
                info["loaded_sha256"] = slot.loaded_sha256
                info["delamain_input_hash"] = slot.delamain_input_hash
                info["package_name"] = slot.package_name
                info["warmup_status"] = slot.warmup_status
                return info

            async def _do_probe() -> tuple[httpx.Response, httpx.Response | None]:
                client = self._get_client(slot)
                req_to = _build_httpx_timeout(probe_timeout)
                health_resp = await client.get("/health", timeout=req_to)
                stats_resp: httpx.Response | None = None
                if health_resp.status_code == 200:
                    health_body = _safe_json_dict(health_resp)
                    if not _is_oom_payload(health_body) and health_body.get("apk_loaded") is True:
                        try:
                            stats_resp = await client.get("/index-stats", timeout=req_to)
                        except Exception:
                            stats_resp = None
                return health_resp, stats_resp

            try:
                health_resp, stats_resp = await asyncio.wait_for(_do_probe(), timeout=probe_timeout)
                info["http_status"] = health_resp.status_code
                health_body = _safe_json_dict(health_resp)

                if _is_oom_payload(health_body):
                    self._mark_slot_oom(slot)
                    info["healthy"] = False
                    info["oom_detected"] = True
                    info["reason"] = "oom_detected"
                    if health_body:
                        info["detail"] = health_body
                elif health_resp.status_code == 503:
                    info["healthy"] = False
                    info["reason"] = str(health_body.get("error") or "service_unavailable")
                    if health_body:
                        info["detail"] = health_body
                elif health_resp.status_code in {401, 403}:
                    with self._lock:
                        slot.misconfigured = True
                    info["healthy"] = False
                    info["misconfigured"] = True
                    info["reason"] = "misconfigured"
                elif health_resp.status_code == 200:
                    with self._lock:
                        slot.oom_detected = False
                    info["healthy"] = True
                    info["oom_detected"] = False
                    if health_body:
                        info["detail"] = health_body
                        self._update_slot_from_payload(slot, health_body)
                        self._reconcile_input_paths(slot, health_body, file_store=file_store)
                        if health_body.get("apk_loaded") is False and not slot.reloading:
                            with self._lock:
                                slot.loaded_sha256 = None
                                slot.delamain_input_hash = None
                                slot.loaded_path = None
                                slot.package_name = None
                                slot.warmup_status = str(
                                    health_body.get("load_state") or "idle"
                                ).strip().lower()
                else:
                    info["healthy"] = False

                if stats_resp is not None:
                    stats_body = _safe_json_dict(stats_resp)
                    if stats_resp.status_code in {401, 403}:
                        with self._lock:
                            slot.misconfigured = True
                        info["healthy"] = False
                        info["misconfigured"] = True
                        info["reason"] = "misconfigured"
                    elif stats_resp.status_code == 503 and _is_oom_payload(stats_body):
                        self._mark_slot_oom(slot)
                        info["healthy"] = False
                        info["oom_detected"] = True
                        info["reason"] = "oom_detected"
                    elif stats_resp.status_code == 200 and stats_body:
                        with self._lock:
                            slot.misconfigured = False
                        self._update_slot_from_payload(slot, stats_body)
                        self._reconcile_input_paths(slot, stats_body, file_store=file_store)
                        info["index_stats"] = stats_body
            except Exception as exc:
                info["healthy"] = False
                info["reason"] = type(exc).__name__

            with self._lock:
                info["loaded_sha256"] = slot.loaded_sha256
                info["pending_sha256"] = slot.pending_sha256
                info["load_token"] = slot.pending_load_token
                info["delamain_input_hash"] = slot.delamain_input_hash
                info["package_name"] = slot.package_name
                info["warmup_status"] = slot.warmup_status
                info["oom_detected"] = slot.oom_detected
                info["misconfigured"] = slot.misconfigured
                info["breaker"] = slot.breaker.status()
            return info

        results: list[dict[str, Any]] = []
        if self._instances:
            raw_results = await asyncio.gather(
                *(_probe(slot) for slot in self._instances),
                return_exceptions=True,
            )
            for slot, item in zip(self._instances, raw_results):
                if isinstance(item, dict):
                    results.append(item)
                else:
                    results.append(
                        {
                            "id": slot.instance_id,
                            "url": slot.url,
                            "busy": slot.busy,
                            "inflight": slot.inflight,
                            "oom_detected": slot.oom_detected,
                            "misconfigured": slot.misconfigured,
                            "breaker": slot.breaker.status(),
                            "healthy": False,
                            "reason": type(item).__name__,
                            "loaded_sha256": slot.loaded_sha256,
                            "delamain_input_hash": slot.delamain_input_hash,
                            "package_name": slot.package_name,
                            "warmup_status": slot.warmup_status,
                        }
                    )

        return {
            "stats": self.stats(),
            "instances": results,
        }

    def stats(self) -> dict[str, Any]:
        """返回供实时 WebUI 仪表盘与状态查询消费的池统计快照。"""

        with self._lock:
            slots = list(self._instances)
            total_calls = self._total_calls
            failed_calls = self._failed_calls
            samples = self._completed_latency_samples
            avg_latency_ms = round(self._total_latency_ms / samples, 2) if samples > 0 else 0.0
            p95_latency_ms = _compute_p95(list(self._recent_latencies_ms))
            instance_slots: list[dict[str, Any]] = []
            for slot in slots:
                if slot.oom_detected:
                    slot_state = "oom"
                elif slot.misconfigured:
                    slot_state = "misconfigured"
                elif slot.breaker.state == "open":
                    slot_state = "open"
                elif slot.busy:
                    slot_state = "busy"
                else:
                    slot_state = "idle"
                instance_slots.append(
                    {
                        "id": slot.instance_id,
                        "url": slot.url,
                        "state": slot_state,
                        "inflight": slot.inflight,
                        "oom_detected": slot.oom_detected,
                        "misconfigured": slot.misconfigured,
                        "loaded_sha256": slot.loaded_sha256,
                        "pending_sha256": slot.pending_sha256,
                        "load_token": slot.pending_load_token,
                        "delamain_input_hash": slot.delamain_input_hash,
                        "package_name": slot.package_name,
                        "warmup_status": slot.warmup_status,
                        "generation": slot.generation,
                    }
                )
            instances_busy = sum(1 for slot in slots if slot.busy)
            loaded_keys = {
                slot.loaded_sha256 or slot.loaded_path
                for slot in slots
                if slot.loaded_sha256 or slot.loaded_path
            }
            loaded_apks = len(loaded_keys)

        instances_total = len(instance_slots)
        instances_healthy = sum(
            1 for item in instance_slots if item["state"] not in {"open", "oom", "misconfigured"}
        )
        return {
            "enabled": self.config.enabled,
            "instances_total": instances_total,
            "instances_healthy": instances_healthy,
            "instances_busy": instances_busy,
            "loaded_apks": loaded_apks,
            "total_calls": total_calls,
            "failed_calls": failed_calls,
            "avg_latency_ms": avg_latency_ms,
            "p95_latency_ms": p95_latency_ms,
            "instance_slots": instance_slots,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()


def _normalize_jadx_action(endpoint: str) -> str:
    cleaned = str(endpoint or "").strip().split("?", 1)[0].lstrip("/")
    return cleaned or "request"


def _format_jadx_target(
    slot: JadxInstanceSlot,
    endpoint: str,
    params: Mapping[str, Any] | None,
    json_body: Mapping[str, Any] | None,
) -> str:
    del endpoint
    combined: dict[str, Any] = {}
    if isinstance(params, Mapping):
        combined.update(params)
    if isinstance(json_body, Mapping):
        combined.update(json_body)

    cls = (
        combined.get("class_name")
        or combined.get("class")
        or combined.get("full_class_name")
    )
    mth = combined.get("method_name") or combined.get("method")
    cls_str = str(cls).strip() if cls is not None else ""
    mth_str = str(mth).strip() if mth is not None else ""
    if cls_str and mth_str:
        return f"{cls_str}.{mth_str}"
    if cls_str:
        return cls_str
    if mth_str:
        return mth_str

    for key in (
        "query",
        "pattern",
        "keyword",
        "search",
        "package",
        "package_name",
        "resource_name",
        "resource_id",
        "res_id",
        "file_name",
    ):
        val = combined.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()

    if combined.get("path"):
        base = compact_basename(combined["path"])
        if base:
            return base

    for key in ("classes", "class_names", "methods", "targets"):
        val = combined.get(key)
        if isinstance(val, list) and val:
            first = str(val[0]).strip()
            if len(val) > 1 and first:
                return f"{first} (+{len(val) - 1})"
            return first or f"{len(val)} {key}"

    return slot.package_name or compact_basename(slot.loaded_path) or ""


def _summarize_jadx_result(action: str, res: Mapping[str, Any]) -> str:
    if not res.get("ok"):
        return ""
    parts: list[str] = []
    if action == "load-file":
        if res.get("http_status") == 202 or res.get("ready") is False:
            return "warming"
        identity = res.get("apk_identity")
        pkg = res.get("package_name") or (
            identity.get("apk_package") if isinstance(identity, Mapping) else None
        )
        return str(pkg).strip() if isinstance(pkg, str) and pkg.strip() else "loaded"

    for key in (
        "matches",
        "results",
        "items",
        "classes",
        "methods",
        "native_methods",
        "xrefs",
        "callers",
        "callees",
        "strings",
        "findings",
        "entries",
        "nodes",
    ):
        val = res.get(key)
        if isinstance(val, list):
            parts.append(f"{len(val)} {key}")
            break
    if not parts:
        for key in ("total", "count"):
            val = res.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                parts.append(f"{val} items")
                break
    for key in ("code", "source", "smali", "content", "xml"):
        val = res.get(key)
        if isinstance(val, str) and val:
            parts.append(f"{len(val)} chars")
            break
    if not parts:
        wu = res.get("warmup_status") or res.get("phase")
        if isinstance(wu, str) and wu.strip():
            parts.append(wu.strip())
    if not parts and isinstance(res.get("http_status"), int):
        parts.append(f"HTTP {res['http_status']}")
    return " · ".join(parts[:2])


def _safe_json_dict(response: httpx.Response) -> dict[str, Any]:
    try:
        parsed = response.json()
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


__all__ = [
    "DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS",
    "DEFAULT_FILES_MOUNT",
    "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_LOAD_WAIT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WARMING_RETRY_AFTER_SECONDS",
    "JadxError",
    "JadxInstanceError",
    "JadxInstanceSlot",
    "JadxPlugin",
    "JadxPluginConfig",
    "JadxUnavailableError",
    "MAX_TIMEOUT_SECONDS",
    "run_coro_on_jadx_loop",
]
