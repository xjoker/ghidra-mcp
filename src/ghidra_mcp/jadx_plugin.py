"""可选 Delamain (JADX) 多实例 sidecar 客户端插件（sha256 粘性路由、LRU 驱逐、Singleflight 去重与熔断）。

设计要点：
- 默认关闭：必须同时显式开启 `GHIDRA_MCP_JADX_ENABLED=true` 且配置
  `GHIDRA_MCP_JADX_URLS` 或 `GHIDRA_MCP_JADX_URL` 才会启用。
- 多实例 `sha256` 粘性路由：
  1. 命中已加载同一 `sha256` 的健康实例（免重复反编译/重载）；
  2. 否则优先分配空闲且未加载 APK 的健康实例；
  3. 否则按 LRU 驱逐最久未使用的空闲健康实例。
- Singleflight 加载去重：同一 `sha256` 的并发 `POST /load-file` 自动合并为单次加载请求，
  避免触发 Delamain 后端 `409 load_in_progress`。
- 断路器隔离：仅传输层错误与非 `503` 的 `5xx` 连续失败 2 次熔断 60s；
  `409`（`load_in_progress`）与 `503`（`warmup`/`busy`）绝不触发断路器。
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
import copy
from dataclasses import dataclass, field
import hashlib
import logging
import os
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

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


class JadxError(RuntimeError):
    """Delamain (JADX) sidecar 调用错误基类。"""


class JadxUnavailableError(JadxError):
    """所有 Delamain 实例均熔断或未配置。"""


class JadxInstanceError(JadxError):
    """Delamain 实例传输层故障或返回 5xx 错误。"""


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
    loaded_path: str | None = None
    package_name: str | None = None
    warmup_status: str = "idle"
    last_used_ts: float = 0.0
    busy: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)


def _extract_identity_fields(
    payload: Mapping[str, Any],
) -> tuple[str | None, str | None, str | None]:
    """从 Delamain `/health`、`/index-stats`、`/apk-info` 或 `/decompile-status` 响应提取 (sha256, package_name, warmup_status)。"""

    identity = payload.get("apk_identity")
    ident_map = identity if isinstance(identity, Mapping) else {}

    sha_raw = (
        ident_map.get("input_hash")
        or ident_map.get("sha256")
        or payload.get("input_hash")
        or payload.get("loaded_sha256")
        or payload.get("sha256")
    )
    sha256 = _normalize_sha256(str(sha_raw)) if sha_raw else None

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
    warmup_status = str(warmup_raw).strip().lower() if isinstance(warmup_raw, str) and warmup_raw.strip() else None
    return sha256, pkg, warmup_status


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
    ) -> None:
        self.config = config
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._clock = clock
        self._transport_factory = transport_factory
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
        self._inflight_loads: dict[str, asyncio.Future[dict[str, Any]]] = {}

        self._total_calls = 0
        self._failed_calls = 0
        self._total_latency_ms = 0.0
        self._completed_latency_samples = 0

    @property
    def instances(self) -> tuple[JadxInstanceSlot, ...]:
        return tuple(self._instances)

    def _build_headers(self) -> dict[str, str]:
        if self.config.token:
            return {"Authorization": f"Bearer {self.config.token}"}
        return {}

    def _build_client(self, slot: JadxInstanceSlot, timeout_seconds: float) -> httpx.AsyncClient:
        timeout = _build_httpx_timeout(timeout_seconds)
        kwargs: dict[str, Any] = {
            "base_url": slot.url,
            "headers": self._build_headers(),
            "timeout": timeout,
        }
        if self._transport_factory is not None:
            kwargs["transport"] = self._transport_factory(slot)
        return httpx.AsyncClient(**kwargs)

    def _record_metrics(self, *, elapsed_ms: float, failed: bool) -> None:
        with self._lock:
            self._total_calls += 1
            if failed:
                self._failed_calls += 1
            self._total_latency_ms += max(0.0, elapsed_ms)
            self._completed_latency_samples += 1

    def _find_sticky_slot(self, sha256: str | None) -> JadxInstanceSlot | None:
        norm_sha = _normalize_sha256(sha256)
        if not norm_sha:
            return None
        with self._lock:
            matches = [
                slot
                for slot in self._instances
                if slot.loaded_sha256 == norm_sha and slot.breaker.allow_request()
            ]
        if not matches:
            return None
        idle = [slot for slot in matches if not slot.busy]
        return idle[0] if idle else matches[0]

    def _select_instance(
        self,
        sha256: str | None = None,
        *,
        exclude: set[str] | None = None,
    ) -> JadxInstanceSlot:
        """按 `sha256` 粘性 -> 空闲空槽 -> LRU 空闲槽 顺序选择健康实例。"""

        norm_sha = _normalize_sha256(sha256)
        excluded = exclude or set()
        with self._lock:
            healthy = [
                slot
                for slot in self._instances
                if slot.instance_id not in excluded and slot.breaker.allow_request()
            ]
            if not healthy:
                raise JadxUnavailableError("当前无可用 Delamain/JADX 实例（全部断路器熔断或未配置）")

            # 1. Sticky hit: healthy instance already holding this sha256
            if norm_sha:
                sticky = [slot for slot in healthy if slot.loaded_sha256 == norm_sha]
                if sticky:
                    idle_sticky = [slot for slot in sticky if not slot.busy]
                    return idle_sticky[0] if idle_sticky else sticky[0]

            # 2. Empty idle healthy instance (loaded_sha256 is None).
            # When sha256 is known, use deterministic rendezvous hashing so the
            # same APK returns to the exact instance holding its persistent
            # /data/indices + /data/output fast_restore cache across restarts.
            empty_idle = [slot for slot in healthy if slot.loaded_sha256 is None and not slot.busy]
            if empty_idle:
                if norm_sha and len(empty_idle) > 1:
                    return max(
                        empty_idle,
                        key=lambda s: hashlib.sha256(f"{norm_sha}:{s.instance_id}".encode("utf-8")).digest(),
                    )
                return empty_idle[0]

            # 3. LRU idle healthy instance (evict oldest loaded APK)
            idle_all = [slot for slot in healthy if not slot.busy]
            if idle_all:
                return min(idle_all, key=lambda s: s.last_used_ts)

            # 4. All healthy instances currently busy: prefer empty, else LRU
            empty_any = [slot for slot in healthy if slot.loaded_sha256 is None]
            if empty_any:
                return empty_any[0]
            return min(healthy, key=lambda s: s.last_used_ts)

    def _update_slot_from_payload(self, slot: JadxInstanceSlot, payload: Mapping[str, Any]) -> None:
        sha256, pkg, warmup_status = _extract_identity_fields(payload)
        with self._lock:
            if sha256:
                slot.loaded_sha256 = sha256
            if pkg:
                slot.package_name = pkg
            if warmup_status:
                slot.warmup_status = warmup_status

    async def load_file(
        self,
        path: str,
        *,
        sha256: str | None = None,
        mode: str = "replace",
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """加载 APK/DEX/JAR 到粘性实例；同 `sha256` 并发请求自动 singleflight 去重。"""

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
                    }

        sf_key = f"{norm_mode}:{norm_sha or path}"
        loop = asyncio.get_running_loop()
        leader = False
        wait_future: asyncio.Future[dict[str, Any]] | None = None
        with self._lock:
            existing = self._inflight_loads.get(sf_key)
            if existing is not None and not existing.done() and existing.get_loop() is loop:
                wait_future = existing
            else:
                wait_future = loop.create_future()
                self._inflight_loads[sf_key] = wait_future
                leader = True

        if not leader:
            assert wait_future is not None
            shared = await asyncio.shield(wait_future)
            return copy.deepcopy(shared)

        assert wait_future is not None
        try:
            result = await self._execute_load_file(
                path=path,
                norm_sha=norm_sha,
                mode=norm_mode,
                timeout_seconds=timeout_seconds,
            )
        except BaseException as exc:
            with self._lock:
                if self._inflight_loads.get(sf_key) is wait_future:
                    self._inflight_loads.pop(sf_key, None)
            if not wait_future.done():
                wait_future.set_exception(exc)
                wait_future.exception()
            raise

        with self._lock:
            if self._inflight_loads.get(sf_key) is wait_future:
                self._inflight_loads.pop(sf_key, None)
        if not wait_future.done():
            wait_future.set_result(result)
        return copy.deepcopy(result)

    async def _execute_load_file(
        self,
        *,
        path: str,
        norm_sha: str | None,
        mode: str,
        timeout_seconds: float | None,
    ) -> dict[str, Any]:
        slot = self._select_instance(norm_sha)
        async with slot.lock:
            if mode == "replace" and norm_sha and slot.loaded_sha256 == norm_sha:
                with self._lock:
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
                    }

            res = await self._send_to_slot(
                slot,
                "POST",
                "/load-file",
                json_body={"path": path, "mode": mode},
                timeout_seconds=timeout_seconds,
            )
            if res.get("ok"):
                with self._lock:
                    if norm_sha:
                        slot.loaded_sha256 = norm_sha
                    elif mode == "replace":
                        slot.loaded_sha256 = None
                    slot.loaded_path = path
                    if mode == "replace":
                        slot.package_name = None
                    slot.last_used_ts = self._clock()
                    warmup = res.get("warmup")
                    if isinstance(warmup, Mapping) and warmup.get("phase"):
                        slot.warmup_status = str(warmup["phase"]).strip().lower()
                    else:
                        slot.warmup_status = "loading"
                res.setdefault("sha256", slot.loaded_sha256)
                res.setdefault("loaded_path", path)
                res.setdefault("already_loaded", False)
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
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """向粘性路由选中的 Delamain 实例发起一次 REST 请求。"""

        if not self.config.enabled:
            raise ToolInputError(
                "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
            )

        if instance_id is not None:
            slot = self._instances_by_id.get(instance_id)
            if slot is None:
                raise ToolInputError("指定的 JADX 实例不存在")
            if not slot.breaker.allow_request():
                raise JadxUnavailableError("指定的 Delamain/JADX 实例当前处于断路器熔断状态")
        else:
            slot = self._select_instance(sha256)

        return await self._send_to_slot(
            slot,
            method,
            endpoint,
            params=params,
            json_body=json_body,
            timeout_seconds=timeout_seconds,
        )

    async def _send_to_slot(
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
        started = self._clock()
        with self._lock:
            slot.busy = True
            slot.last_used_ts = started

        try:
            async with self._build_client(slot, eff_timeout) as client:
                response = await client.request(
                    method.upper(),
                    endpoint,
                    params=dict(params) if params else None,
                    json=dict(json_body) if json_body is not None else None,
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
        finally:
            with self._lock:
                slot.busy = False
                slot.last_used_ts = self._clock()

        elapsed_ms = (self._clock() - started) * 1000.0
        status_code = response.status_code

        # 409 (load_in_progress) 与 503 (warmup/busy) 绝不触发断路器！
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

        if status_code == 503:
            self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
            body = _safe_json_dict(response)
            out: dict[str, Any] = {
                "ok": False,
                "status": "busy",
                "http_status": 503,
                "instance_id": slot.instance_id,
                "error": body.get("error") or "service_busy_or_warming",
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

        # 非 5xx、非传输层错误：实例本身健康
        slot.breaker.record_success()

        if status_code >= 400:
            self._record_metrics(elapsed_ms=elapsed_ms, failed=True)
            body = _safe_json_dict(response)
            return {
                "ok": False,
                "status": "client_error",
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

        self._update_slot_from_payload(slot, data)
        self._record_metrics(elapsed_ms=elapsed_ms, failed=False)
        result = dict(data)
        result.setdefault("ok", True)
        result.setdefault("instance_id", slot.instance_id)
        result.setdefault("latency_ms", round(elapsed_ms, 2))
        return result

    async def health_check(self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS) -> dict[str, Any]:
        """并发探测全部实例的 `/health`（已加载时同步探测 `/index-stats`）并刷新槽位状态。"""

        probe_timeout = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))

        async def _probe(slot: JadxInstanceSlot) -> dict[str, Any]:
            info: dict[str, Any] = {
                "id": slot.instance_id,
                "url": slot.url,
                "busy": slot.busy,
                "breaker": slot.breaker.status(),
            }
            if not slot.breaker.allow_request():
                info["healthy"] = False
                info["reason"] = "circuit_breaker_open"
                info["loaded_sha256"] = slot.loaded_sha256
                info["package_name"] = slot.package_name
                info["warmup_status"] = slot.warmup_status
                return info

            async def _do_probe() -> tuple[httpx.Response, httpx.Response | None]:
                async with self._build_client(slot, probe_timeout) as client:
                    health_resp = await client.get("/health")
                    stats_resp: httpx.Response | None = None
                    if health_resp.status_code == 200:
                        health_body = _safe_json_dict(health_resp)
                        if health_body.get("apk_loaded") is True:
                            try:
                                stats_resp = await client.get("/index-stats")
                            except Exception:
                                stats_resp = None
                    return health_resp, stats_resp

            try:
                health_resp, stats_resp = await asyncio.wait_for(_do_probe(), timeout=probe_timeout)
                info["http_status"] = health_resp.status_code
                info["healthy"] = health_resp.status_code == 200
                if health_resp.status_code == 200:
                    health_body = _safe_json_dict(health_resp)
                    if health_body:
                        info["detail"] = health_body
                        self._update_slot_from_payload(slot, health_body)
                        if health_body.get("apk_loaded") is False:
                            with self._lock:
                                slot.loaded_sha256 = None
                                slot.package_name = None
                                slot.warmup_status = str(
                                    health_body.get("load_state") or "idle"
                                ).strip().lower()
                if stats_resp is not None and stats_resp.status_code == 200:
                    stats_body = _safe_json_dict(stats_resp)
                    if stats_body:
                        self._update_slot_from_payload(slot, stats_body)
                        info["index_stats"] = stats_body
            except Exception as exc:
                info["healthy"] = False
                info["reason"] = type(exc).__name__

            with self._lock:
                info["loaded_sha256"] = slot.loaded_sha256
                info["package_name"] = slot.package_name
                info["warmup_status"] = slot.warmup_status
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
                            "breaker": slot.breaker.status(),
                            "healthy": False,
                            "reason": type(item).__name__,
                            "loaded_sha256": slot.loaded_sha256,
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
            instance_slots = [
                {
                    "id": slot.instance_id,
                    "url": slot.url,
                    "state": slot.breaker.state,
                    "loaded_sha256": slot.loaded_sha256,
                    "package_name": slot.package_name,
                    "warmup_status": slot.warmup_status,
                }
                for slot in slots
            ]
            instances_busy = sum(1 for slot in slots if slot.busy)
            loaded_apks = len({slot.loaded_sha256 for slot in slots if slot.loaded_sha256})

        instances_total = len(instance_slots)
        instances_healthy = sum(1 for item in instance_slots if item["state"] != "open")
        return {
            "enabled": self.config.enabled,
            "instances_total": instances_total,
            "instances_healthy": instances_healthy,
            "instances_busy": instances_busy,
            "loaded_apks": loaded_apks,
            "total_calls": total_calls,
            "failed_calls": failed_calls,
            "avg_latency_ms": avg_latency_ms,
            "instance_slots": instance_slots,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()


def _safe_json_dict(response: httpx.Response) -> dict[str, Any]:
    try:
        parsed = response.json()
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


__all__ = [
    "DEFAULT_FILES_MOUNT",
    "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_TIMEOUT_SECONDS",
    "JadxError",
    "JadxInstanceError",
    "JadxInstanceSlot",
    "JadxPlugin",
    "JadxPluginConfig",
    "JadxUnavailableError",
]
