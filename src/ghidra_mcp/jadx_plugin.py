"""可选 Delamain (JADX) 多实例 sidecar 客户端插件（sha256 粘性路由、Rendezvous-LRU 驱逐、Singleflight 去重与熔断）。"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Mapping
import copy
from dataclasses import dataclass, field
from datetime import UTC, datetime
import hashlib
import logging
import os
import random
import re
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from ._uds_pool import (
    _TRANSPORT_ERRORS, OwnerEventLoop, _compute_p95, _running_loop, _safe_json_dict,
    schedule_close_async_client,
)
from .audit_log import record_sidecar_audit
from .plugin_activity import (
    compact_basename, current_activity_client_name, get_plugin_activity_tracker,
)
from .tools.navigation import ToolInputError
from .unidbg_plugin import (
    DEFAULT_BREAKER_COOLDOWN_SECONDS, DEFAULT_BREAKER_THRESHOLD,
    WorkerCircuitBreaker, _env_bool, _env_float, _normalize_sha256,
)

_LOGGER = logging.getLogger(__name__)

DEFAULT_FILES_MOUNT = "/files"
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 1.5
DEFAULT_LOAD_WAIT_SECONDS = 8.0
DEFAULT_WARMING_RETRY_AFTER_SECONDS = 3.0
DEFAULT_WARMING_RETRY_MAX_SECONDS = 15.0
DEFAULT_WARMING_RETRY_INITIAL_SECONDS = 0.25
DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS = 600.0
DEFAULT_POLL_INITIAL_SECONDS = 0.2
DEFAULT_POLL_MAX_SECONDS = 0.5
DEFAULT_TRANSIENT_503_DELAYS: tuple[float, ...] = (0.4, 0.8)
_LATENCY_RING_SIZE = 256
_EXTERNAL_PATH_KEYS = frozenset({"loaded_path", "path", "input_paths"})
_PROGRESS_SCALAR_KEYS = (
    "load_state", "phase", "percent", "overall_progress_pct", "percentage",
    "classes_loaded", "classes_total", "processed", "total",
    "decompiled", "total_classes", "elapsed_ms", "elapsed_seconds",
    "eta_seconds", "eta_basis", "warming_up", "warmup_status",
)
_INPUT_PATH_FILE_ID_RE = re.compile(r"/([^/]+)/data/[^/]+$")
_BY_SHA_PATH_RE = re.compile(r"/by-sha/([0-9a-fA-F]{64})(?:\.[^/]+)?$")
_HEAVY_ENDPOINT_PREFIXES: tuple[str, ...] = (
    "/native-surface",
    "/search-string-literals",
    "/xrefs",
    "/batch-xrefs",
    "/call-graph",
    "/callers-chain",
    "/callees-chain",
    "/export-callgraph",
)

_OWNER = OwnerEventLoop(thread_name="jadx-plugin-owner-loop", label="JADX")
_hop_to_owner_loop = _OWNER.hop
run_coro_on_jadx_loop = _OWNER.run_sync


class JadxError(RuntimeError):
    """Delamain (JADX) sidecar 调用错误基类。"""

class JadxUnavailableError(JadxError):
    """所有 Delamain 实例均熔断、OOM 或未配置。"""

class JadxInstanceError(JadxError):
    """Delamain 实例传输层故障、路由未命中或返回 5xx 错误。"""

    def __init__(self, message: str, *, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


def _is_heavy_endpoint(endpoint: str) -> bool:
    path = str(endpoint or "").strip().split("?", 1)[0]
    if not path.startswith("/"):
        path = f"/{path}"
    return path.startswith(_HEAVY_ENDPOINT_PREFIXES)


def _is_connection_reset_error(exc: BaseException) -> bool:
    if isinstance(exc, (httpx.ReadError, httpx.RemoteProtocolError, ConnectionResetError, BrokenPipeError)):
        return True
    msg = str(exc).lower()
    return any(tok in msg for tok in ("reset by peer", "connection reset", "broken pipe", "unexpected eof"))


def _extract_sha_from_path(path: str | None) -> str | None:
    if not path:
        return None
    m = _BY_SHA_PATH_RE.search(path.strip())
    return _normalize_sha256(m.group(1)) if m else None


def _extract_file_id_from_path(path: str | None) -> str | None:
    m = _INPUT_PATH_FILE_ID_RE.search(path.strip()) if path else None
    return m.group(1) if m else None


def _extract_input_paths(payload: Mapping[str, Any]) -> Any:
    ident = payload.get("apk_identity")
    return (ident.get("input_paths") if isinstance(ident, Mapping) else None) or payload.get("input_paths")


def _is_loaded_ready_payload(payload: Mapping[str, Any]) -> bool:
    ls = str(payload.get("load_state") or "").strip().lower()
    lock = payload.get("analysis_lock")
    if payload.get("busy") is True or payload.get("reload_pending") is True or (
        isinstance(lock, Mapping) and lock.get("reload_pending") is True
    ):
        return False
    return ls == "loaded" or (payload.get("apk_loaded") is True and ls not in {"loading", "warming"})


def _input_paths_match_expected(
    raw_paths: Any, *, expected_path: str | None = None, expected_file_id: str | None = None,
    expected_sha256: str | None = None, file_store: Any | None = None,
) -> bool:
    if not (expected_path or expected_file_id or expected_sha256) or not isinstance(raw_paths, list):
        return True
    paths = [p.strip() for p in raw_paths if isinstance(p, str) and p.strip()]
    if not paths:
        return True
    exp_clean = expected_path.strip() if expected_path else None
    exp_fid = (expected_file_id or "").strip() or _extract_file_id_from_path(exp_clean)
    exp_base = os.path.basename(exp_clean) if exp_clean else None
    exp_sha = _normalize_sha256(expected_sha256)
    for cand in paths:
        if exp_clean and cand == exp_clean:
            return True
        cand_fid = _extract_file_id_from_path(cand)
        if exp_sha and cand_fid is not None and file_store is not None:
            try:
                if _normalize_sha256(getattr(file_store.get(cand_fid), "sha256", None)) == exp_sha:
                    return True
            except Exception:
                pass
        if exp_fid and cand_fid is not None:
            if cand_fid == exp_fid:
                return True
            continue
        if exp_base and os.path.basename(cand) == exp_base:
            return True
    return False


def _build_httpx_timeout(eff_timeout: float) -> httpx.Timeout:
    c = max(0.5, min(float(eff_timeout), MAX_TIMEOUT_SECONDS))
    return httpx.Timeout(connect=min(5.0, c), read=c, write=min(10.0, c), pool=min(5.0, c))


def _parse_urls(raw_urls: str | None, raw_single_url: str | None) -> tuple[str, ...]:
    parts = (
        raw_urls.split(",") if raw_urls and raw_urls.strip()
        else ([raw_single_url] if raw_single_url and raw_single_url.strip() else ())
    )
    return tuple(dict.fromkeys(c for p in parts if (c := p.strip().rstrip("/"))))


def _derive_instance_id(url: str, index: int, used: set[str]) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip()
    base = (
        host if host and host not in {"127.0.0.1", "localhost", "::1"}
        else (f"delamain-{parsed.port}" if parsed.port is not None else f"delamain-{index + 1}")
    )
    cand, suffix = base, 2
    while cand in used:
        cand, suffix = f"{base}-{suffix}", suffix + 1
    used.add(cand)
    return cand


def _rendezvous_key(sha256: str, slot: JadxInstanceSlot) -> bytes:
    return hashlib.sha256(f"{sha256}:{slot.instance_id}".encode()).digest()


def _pick_rendezvous(cands: list[JadxInstanceSlot], norm_sha: str | None) -> JadxInstanceSlot:
    return max(cands, key=lambda s: _rendezvous_key(norm_sha, s)) if norm_sha and len(cands) > 1 else cands[0]


def _is_oom_payload(body: Mapping[str, Any]) -> bool:
    return body.get("error") == "oom_detected" or body.get("restart_required") is True or body.get("oom_detected") is True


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
        urls = _parse_urls(os.environ.get("GHIDRA_MCP_JADX_URLS"), os.environ.get("GHIDRA_MCP_JADX_URL"))
        mount = (os.environ.get("GHIDRA_MCP_JADX_FILES_MOUNT") or DEFAULT_FILES_MOUNT).strip().rstrip("/")
        return cls(
            enabled=_env_bool("GHIDRA_MCP_JADX_ENABLED", False) and len(urls) > 0,
            urls=urls,
            token=(os.environ.get("GHIDRA_MCP_JADX_TOKEN") or "").strip() or None,
            files_mount=mount or DEFAULT_FILES_MOUNT,
            timeout_seconds=_env_float(
                "GHIDRA_MCP_JADX_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS,
                minimum=0.5, maximum=MAX_TIMEOUT_SECONDS,
            ),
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
    warmup_progress: dict[str, Any] = field(default_factory=dict)
    last_used_ts: float = 0.0
    inflight: int = 0
    reloading: bool = False
    pending_sha256: str | None = None
    pending_load_token: str | None = None
    load_started_at: float | None = None
    load_started_mono: float | None = None
    generation: int = 0
    cached_sha256s: set[str] = field(default_factory=set)
    oom_detected: bool = False
    misconfigured: bool = False
    stale: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    _client: httpx.AsyncClient | None = field(default=None, repr=False)
    _client_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)
    _heavy_sem: asyncio.Semaphore | None = field(default=None, repr=False)
    _heavy_sem_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)

    @property
    def busy(self) -> bool:
        return self.inflight > 0 or self.reloading or self.pending_sha256 is not None


def _extract_identity_fields(payload: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
    """提取 (delamain_input_hash, package_name, warmup_status)；绝不覆写 loaded_sha256。"""
    ident = payload.get("apk_identity")
    im = ident if isinstance(ident, Mapping) else {}
    hash_raw = next((
        v for src, k in (
            (im, "input_hash"), (im, "apk_hash"), (payload, "input_hash"),
            (payload, "apk_hash"), (im, "sha256"), (payload, "sha256"),
        ) if (v := src.get(k))
    ), None)
    d_hash = (_normalize_sha256(r) or r) if hash_raw is not None and (r := str(hash_raw).strip()) else None
    pkg_raw = next((
        v for src, k in (
            (im, "apk_package"), (im, "package_name"), (payload, "apk_package"), (payload, "package_name"),
        ) if (v := src.get(k))
    ), None)
    pkg = None if (p := pkg_raw.strip() if isinstance(pkg_raw, str) and pkg_raw.strip() else None) == "unknown" else p
    wu_obj, xref = payload.get("warmup"), payload.get("xref_readiness")
    wu_raw: Any = (
        (wu_obj.get("phase") or wu_obj.get("status")) if isinstance(wu_obj, Mapping) else None
    ) or payload.get("warmup_status")
    if not wu_raw and isinstance(xref, Mapping) and xref.get("class_level") == "ready":
        wu_raw = "ready"
    if not wu_raw and isinstance(ls := payload.get("load_state"), str) and ls.strip():
        wu_raw = ls
    return d_hash, pkg, (wu_raw.strip().lower() if isinstance(wu_raw, str) and wu_raw.strip() else None)


def _sanitize_external_detail(detail: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(detail, Mapping) or not detail:
        return None
    out: dict[str, Any] = {}
    for k, v in detail.items():
        if k in _EXTERNAL_PATH_KEYS:
            continue
        if k == "apk_identity" and isinstance(v, Mapping):
            out[k] = {ik: iv for ik, iv in v.items() if ik not in _EXTERNAL_PATH_KEYS}
        else:
            out[k] = v
    return out or None


def _format_utc_iso(ts: float | None) -> str | None:
    if ts is None or ts <= 0:
        return None
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def _extract_warmup_progress(
    payload: Mapping[str, Any] | None, slot: JadxInstanceSlot | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = dict(slot.warmup_progress) if (slot is not None and slot.warmup_progress) else {}
    if isinstance(payload, Mapping):
        if isinstance(raw_prog := payload.get("progress"), Mapping):
            for k, v in raw_prog.items():
                if k not in _EXTERNAL_PATH_KEYS and v is not None:
                    out[k] = v
        elif raw_prog is not None:
            out["progress"] = raw_prog
        for k in _PROGRESS_SCALAR_KEYS:
            if (val := payload.get(k)) is not None:
                out[k] = val
        if isinstance(wu := payload.get("warmup"), Mapping):
            clean_wu = {k: v for k, v in wu.items() if k not in _EXTERNAL_PATH_KEYS}
            if clean_wu:
                out["warmup"] = clean_wu
                for wk in ("phase", "eta_seconds", "eta_basis", "overall_progress_pct", "percentage", "processed", "total", "elapsed_seconds"):
                    if wk not in out and clean_wu.get(wk) is not None:
                        out[wk] = clean_wu[wk]
    if slot is not None and slot.warmup_status and "warmup_status" not in out:
        out["warmup_status"] = slot.warmup_status
    return out


def _compute_warming_metadata(
    progress: dict[str, Any],
    *,
    started_mono: float | None,
    started_wall: float | None,
    now_mono: float,
    explicit_retry_after: float | None = None,
) -> tuple[float, float | None, str, float | None, str | None]:
    elapsed_sec: float | None = None
    if started_mono is not None and now_mono >= started_mono:
        elapsed_sec = round(now_mono - started_mono, 2)
    elif isinstance(raw_el := progress.get("elapsed_seconds"), (int, float)) and not isinstance(raw_el, bool):
        elapsed_sec = round(max(0.0, float(raw_el)), 2)
    elif isinstance(raw_ms := progress.get("elapsed_ms"), (int, float)) and not isinstance(raw_ms, bool):
        elapsed_sec = round(max(0.0, float(raw_ms)) / 1000.0, 2)

    started_iso = _format_utc_iso(started_wall)
    if elapsed_sec is not None:
        progress["elapsed_seconds"] = elapsed_sec
    if started_iso is not None:
        progress["load_started_at"] = started_iso

    eta_sec: float | None = None
    eta_basis = str(progress.get("eta_basis") or "").strip() or "loading"
    raw_eta = progress.get("eta_seconds")
    if isinstance(raw_eta, (int, float)) and not isinstance(raw_eta, bool) and float(raw_eta) >= 0.0:
        eta_sec = round(float(raw_eta), 1)
        eta_basis = str(progress.get("eta_basis") or "delamain-reported")
    else:
        pct_val: float | None = None
        for pk in ("overall_progress_pct", "percent", "percentage"):
            pv = progress.get(pk)
            if isinstance(pv, (int, float)) and not isinstance(pv, bool) and 0.0 < float(pv) < 100.0:
                pct_val = float(pv)
                break
        if pct_val is not None and elapsed_sec is not None and elapsed_sec >= 1.0:
            eta_sec = round(max(0.0, elapsed_sec * (100.0 - pct_val) / pct_val), 1)
            eta_basis = "progress-rate"
        else:
            proc, tot = progress.get("processed"), progress.get("total")
            if (
                isinstance(proc, int) and not isinstance(proc, bool)
                and isinstance(tot, int) and not isinstance(tot, bool)
                and 0 < proc < tot and elapsed_sec is not None and elapsed_sec >= 1.0
            ):
                eta_sec = round(max(0.0, elapsed_sec * (tot - proc) / proc), 1)
                eta_basis = "progress-rate"

    if eta_sec is not None:
        progress["eta_seconds"] = eta_sec
    progress["eta_basis"] = eta_basis

    if explicit_retry_after is not None and explicit_retry_after > 0:
        retry_after = float(explicit_retry_after)
    elif eta_sec is not None and eta_sec > 0:
        retry_after = round(
            min(DEFAULT_WARMING_RETRY_MAX_SECONDS, max(DEFAULT_WARMING_RETRY_AFTER_SECONDS, eta_sec / 4.0)),
            1,
        )
    elif elapsed_sec is not None and elapsed_sec >= 10.0:
        retry_after = round(
            min(DEFAULT_WARMING_RETRY_MAX_SECONDS, max(DEFAULT_WARMING_RETRY_AFTER_SECONDS, elapsed_sec / 3.0)),
            1,
        )
    else:
        retry_after = DEFAULT_WARMING_RETRY_AFTER_SECONDS
    return retry_after, eta_sec, eta_basis, elapsed_sec, started_iso


@dataclass(slots=True)
class _InflightLoad:
    sf_key: str
    norm_sha: str | None
    path: str
    mode: str
    task: asyncio.Task[dict[str, Any]]
    slot: JadxInstanceSlot | None = None
    load_token: str | None = None
    initial_wait_elapsed: bool = False
    started_at: float = field(default_factory=time.time)
    started_mono: float = field(default_factory=time.monotonic)
    last_health: dict[str, Any] = field(default_factory=dict)
    dispatched: asyncio.Event = field(default_factory=asyncio.Event)


class JadxPlugin:
    """多实例 `sha256` 粘性 Delamain (JADX) Sidecar 池。"""

    def __init__(
        self, config: JadxPluginConfig, *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        transport_factory: Callable[[JadxInstanceSlot], httpx.AsyncBaseTransport] | None = None,
        poll_initial_seconds: float = DEFAULT_POLL_INITIAL_SECONDS,
        poll_max_seconds: float = DEFAULT_POLL_MAX_SECONDS,
        transient_503_delays: tuple[float, ...] = DEFAULT_TRANSIENT_503_DELAYS,
        background_load_max_wait_seconds: float = DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS,
        warming_retry_max_seconds: float = DEFAULT_WARMING_RETRY_MAX_SECONDS,
        warming_retry_initial_seconds: float = DEFAULT_WARMING_RETRY_INITIAL_SECONDS,
        file_store: Any | None = None,
    ) -> None:
        self.config, self._file_store, self._clock = config, file_store, clock
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._transport_factory = transport_factory
        self._poll_initial_seconds = max(0.005, float(poll_initial_seconds))
        self._poll_max_seconds = max(self._poll_initial_seconds, float(poll_max_seconds))
        self._transient_503_delays = tuple(max(0.0, float(d)) for d in transient_503_delays)
        self._background_load_max_wait_seconds = max(0.5, float(background_load_max_wait_seconds))
        self._warming_retry_max_seconds = max(0.0, float(warming_retry_max_seconds))
        self._warming_retry_initial_seconds = max(0.005, float(warming_retry_initial_seconds))
        self._lock = threading.Lock()
        used: set[str] = set()
        self._instances = [
            JadxInstanceSlot(
                instance_id=_derive_instance_id(url, i, used), url=url,
                breaker=WorkerCircuitBreaker(
                    failure_threshold=self._breaker_threshold,
                    cooldown_seconds=self._breaker_cooldown_seconds, clock=self._clock,
                ),
            )
            for i, url in enumerate(config.urls)
        ]
        self._instances_by_id = {s.instance_id: s for s in self._instances}
        self._inflight_loads: dict[str, _InflightLoad] = {}
        self._total_calls = self._failed_calls = self._completed_latency_samples = 0
        self._total_latency_ms = 0.0
        self._recent_latencies_ms: deque[float] = deque(maxlen=_LATENCY_RING_SIZE)

    @property
    def instances(self) -> tuple[JadxInstanceSlot, ...]:
        return tuple(self._instances)

    def _require_enabled(self) -> None:
        if not self.config.enabled:
            raise ToolInputError(
                "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
            )

    def _get_client(self, slot: JadxInstanceSlot) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        with self._lock:
            if slot._client is not None and not slot._client.is_closed and slot._client_loop is loop:
                return slot._client
        kwargs: dict[str, Any] = {
            "base_url": slot.url,
            "headers": {"Authorization": f"Bearer {self.config.token}"} if self.config.token else {},
            "timeout": _build_httpx_timeout(self.config.timeout_seconds),
        }
        if self._transport_factory is not None:
            kwargs["transport"] = self._transport_factory(slot)
        client = httpx.AsyncClient(**kwargs)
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
            schedule_close_async_client(old_client, old_loop, current_loop=loop, fallback_owner=_OWNER)
        return client

    def _get_heavy_sem(self, slot: JadxInstanceSlot) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        with self._lock:
            if slot._heavy_sem is not None and slot._heavy_sem_loop is loop:
                return slot._heavy_sem
            sem = asyncio.Semaphore(1)
            slot._heavy_sem, slot._heavy_sem_loop = sem, loop
            return sem

    async def aclose(self) -> None:
        """异步关闭全部槽位的持久化 HTTP 客户端。"""
        await _hop_to_owner_loop(self._aclose_impl())

    async def _aclose_impl(self) -> None:
        cur = _running_loop()
        clients: list[httpx.AsyncClient] = []
        cross_loop: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
        with self._lock:
            tasks = [r.task for r in self._inflight_loads.values() if not r.task.done()]
            self._inflight_loads.clear()
            for s in self._instances:
                c, cl = s._client, s._client_loop
                s._client = s._client_loop = None
                if c is not None and not c.is_closed:
                    if cur is None or cl is None or cl is cur or cl.is_closed():
                        clients.append(c)
                    else:
                        cross_loop.append((c, cl))
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for c, cl in cross_loop:
            schedule_close_async_client(c, cl, current_loop=cur, fallback_owner=_OWNER)
        for c in clients:
            try:
                await c.aclose()
            except Exception:
                _LOGGER.debug("关闭 Delamain HTTP 客户端失败", exc_info=True)

    def close(self) -> None:
        """同步关闭持久化 HTTP 客户端（供服务端退出钩子调用）。"""
        owner, running = _OWNER.current_loop, _running_loop()
        if owner is not None and not owner.is_closed() and owner.is_running():
            if running is owner:
                owner.create_task(self._aclose_impl())
                return
            try:
                asyncio.run_coroutine_threadsafe(self._aclose_impl(), owner).result(timeout=5.0)
                return
            except Exception:
                _LOGGER.debug("通过专属事件循环关闭 Delamain HTTP 客户端失败", exc_info=True)
        if running is not None and running.is_running():
            running.create_task(self._aclose_impl())
            return
        with self._lock:
            clients = [(s._client, s._client_loop) for s in self._instances if s._client and not s._client.is_closed]
            for s in self._instances:
                s._client = s._client_loop = None
        for c, cl in clients:
            if cl is not None and not cl.is_closed():
                try:
                    asyncio.run_coroutine_threadsafe(c.aclose(), cl)
                    continue
                except Exception:
                    pass
            try:
                asyncio.run(c.aclose())
            except Exception:
                _LOGGER.debug("同步关闭 Delamain HTTP 客户端失败", exc_info=True)

    def _record_metrics(self, *, elapsed_ms: float, failed: bool) -> None:
        clamped = max(0.0, elapsed_ms)
        with self._lock:
            self._total_calls += 1
            self._failed_calls += int(failed)
            self._total_latency_ms += clamped
            self._completed_latency_samples += 1
            self._recent_latencies_ms.append(clamped)

    def _is_slot_healthy_locked(self, slot: JadxInstanceSlot) -> bool:
        return not slot.oom_detected and not slot.misconfigured and slot.breaker.allow_request()

    def _clear_slot_loaded_locked(
        self, slot: JadxInstanceSlot, *, warmup_status: str = "idle", clear_pending: bool = False
    ) -> None:
        slot.loaded_sha256 = slot.delamain_input_hash = slot.loaded_path = slot.package_name = None
        slot.warmup_status = warmup_status
        slot.warmup_progress = {}
        if clear_pending:
            slot.pending_sha256 = slot.pending_load_token = None

    def _mark_slot_oom(self, slot: JadxInstanceSlot) -> None:
        for _ in range(slot.breaker.failure_threshold):
            slot.breaker.record_failure()
        with self._lock:
            slot.oom_detected = True
            self._clear_slot_loaded_locked(slot, warmup_status="oom", clear_pending=True)

    def _resident_summary_locked(self) -> list[dict[str, Any]]:
        return [{
            "instance_id": s.instance_id, "loaded_sha256": s.loaded_sha256,
            "pending_sha256": s.pending_sha256, "package_name": s.package_name,
            "inflight": s.inflight, "reloading": s.reloading,
        } for s in self._instances]

    @staticmethod
    def _already_loaded_resp(slot: JadxInstanceSlot, path: str) -> dict[str, Any]:
        return {
            "ok": True, "already_loaded": True, "instance_id": slot.instance_id, "url": slot.url,
            "sha256": slot.loaded_sha256, "loaded_name": compact_basename(slot.loaded_path or path) or None,
            "package_name": slot.package_name, "warmup_status": slot.warmup_status, "generation": slot.generation,
        }

    def _pool_saturated_resp(self, resident: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if resident is None:
            with self._lock:
                resident = self._resident_summary_locked()
        return {
            "ok": False, "status": "pool_saturated", "resident": resident,
            "retry_after": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
            "retry_after_seconds": DEFAULT_WARMING_RETRY_AFTER_SECONDS,
        }

    @staticmethod
    def _finalize_load_res(slot: JadxInstanceSlot, res: dict[str, Any], path: str) -> dict[str, Any]:
        cleaned = {k: v for k, v in res.items() if k not in _EXTERNAL_PATH_KEYS}
        return {
            "sha256": slot.loaded_sha256, "loaded_name": compact_basename(path) or None, "already_loaded": False,
            **cleaned, "generation": slot.generation,
        }

    def _find_sticky_slot(self, sha256: str | None) -> JadxInstanceSlot | None:
        if not (norm_sha := _normalize_sha256(sha256)):
            return None
        with self._lock:
            ms = [s for s in self._instances if s.loaded_sha256 == norm_sha and not s.reloading and self._is_slot_healthy_locked(s)]
            return min(ms, key=lambda s: s.inflight) if ms else None

    def _select_instance_for_load(
        self, sha256: str | None = None, *, exclude: set[str] | None = None
    ) -> JadxInstanceSlot | None:
        norm_sha, excluded = _normalize_sha256(sha256), exclude or set()
        with self._lock:
            healthy = [s for s in self._instances if s.instance_id not in excluded and self._is_slot_healthy_locked(s)]
            if not healthy:
                raise JadxUnavailableError("当前无可用 Delamain/JADX 实例（全部断路器熔断、OOM 或未配置）")
            if norm_sha and (sticky := [s for s in healthy if s.loaded_sha256 == norm_sha]):
                return next((s for s in sticky if not s.busy), min(sticky, key=lambda s: s.inflight))
            if norm_sha and (pending := [s for s in healthy if s.pending_sha256 == norm_sha]):
                return min(pending, key=lambda s: s.inflight)
            if empty := [s for s in healthy if s.loaded_sha256 is None and s.pending_sha256 is None and not s.busy]:
                return _pick_rendezvous(empty, norm_sha)
            idle_all = [s for s in healthy if not s.busy]
            if not idle_all:
                return None
            if norm_sha:
                if cached := [s for s in idle_all if norm_sha in s.cached_sha256s]:
                    return _pick_rendezvous(cached, norm_sha)
                if (home := max(healthy, key=lambda s: _rendezvous_key(norm_sha, s))) in idle_all:
                    return home
            return min(idle_all, key=lambda s: s.last_used_ts)

    def _select_instance(self, sha256: str | None = None, *, exclude: set[str] | None = None) -> JadxInstanceSlot:
        if (slot := self._select_instance_for_load(sha256, exclude=exclude)) is None:
            raise JadxUnavailableError("所有健康 Delamain/JADX 实例均处于繁忙状态")
        return slot

    def _select_instance_for_read(
        self, sha256: str | None = None, *, instance_id: str | None = None
    ) -> JadxInstanceSlot | None:
        norm_sha = _normalize_sha256(sha256)
        if instance_id is not None:
            if (slot := self._instances_by_id.get(instance_id)) is None:
                raise ToolInputError("指定的 JADX 实例不存在")
            with self._lock:
                if slot.oom_detected or not slot.breaker.allow_request():
                    raise JadxUnavailableError("指定的 Delamain/JADX 实例当前处于断路器熔断或 OOM 状态")
                if norm_sha is not None and slot.loaded_sha256 != norm_sha:
                    cur = slot.loaded_sha256[:12] if slot.loaded_sha256 else "none"
                    raise JadxInstanceError(
                        f"指定的 Delamain 实例 {instance_id} 当前加载的 APK ({cur}) 与目标 sha256 ({norm_sha[:12]}) 不匹配"
                    )
            return slot
        with self._lock:
            healthy = [s for s in self._instances if self._is_slot_healthy_locked(s)]
            if not healthy:
                raise JadxUnavailableError("当前无可用 Delamain/JADX 实例（全部断路器熔断、OOM 或未配置）")
            if norm_sha is not None:
                ms = [s for s in healthy if s.loaded_sha256 == norm_sha]
                return min(ms, key=lambda s: (1 if s.reloading else 0, 1 if s.stale else 0, s.inflight)) if ms else None
            loaded = [s for s in healthy if s.loaded_sha256 is not None or s.loaded_path is not None]
            if not loaded:
                raise JadxInstanceError("当前无已加载 APK 的健康 Delamain 实例，请先调用 load 或传入 file_id/sha256")
            if len(loaded) == 1:
                return loaded[0]
            if len({s.loaded_sha256 or s.loaded_path for s in loaded}) == 1:
                return min(loaded, key=lambda s: (1 if s.reloading else 0, 1 if s.stale else 0, s.inflight))
            desc = ", ".join(
                f"{s.instance_id}(sha256={s.loaded_sha256[:12] if s.loaded_sha256 else 'unknown'}, pkg={s.package_name or 'unknown'})"
                for s in loaded
            )
            raise JadxInstanceError(f"当前有 {len(loaded)} 个已加载 APK [{desc}]，请显式传入 file_id/sha256 以避免跨 APK 误读")

    def _update_slot_from_payload(self, slot: JadxInstanceSlot, payload: Mapping[str, Any]) -> None:
        d_hash, pkg, warmup = _extract_identity_fields(payload)
        progress = _extract_warmup_progress(payload)
        with self._lock:
            if d_hash:
                slot.delamain_input_hash = d_hash
            if pkg:
                slot.package_name = pkg
            if warmup:
                slot.warmup_status = warmup
            if progress:
                slot.warmup_progress.update(progress)

    def _reconcile_input_paths(
        self, slot: JadxInstanceSlot, payload: Mapping[str, Any], file_store: Any | None = None
    ) -> None:
        raw_paths = _extract_input_paths(payload)
        if not isinstance(raw_paths, list) or not raw_paths or not isinstance(raw_paths[0], str):
            return
        if not (cleaned := raw_paths[0].strip()):
            return
        sha = _normalize_sha256(m.group(1)) if (m := _BY_SHA_PATH_RE.search(cleaned)) else None
        store = file_store if file_store is not None else self._file_store
        if sha is None and store is not None and (fid := _extract_file_id_from_path(cleaned)):
            try:
                if isinstance(sa := getattr(store.get(fid), "sha256", None), str):
                    sha = _normalize_sha256(sa)
            except Exception:
                sha = None
        is_loaded = _is_loaded_ready_payload(payload)
        with self._lock:
            if is_loaded and not slot.reloading:
                slot.loaded_path = cleaned
                if slot.pending_sha256:
                    promoted = sha or slot.pending_sha256
                    slot.loaded_sha256 = promoted
                    slot.cached_sha256s.add(promoted)
                    slot.pending_sha256 = slot.pending_load_token = None
                    slot.generation += 1
                elif sha:
                    if slot.loaded_sha256 != sha:
                        slot.loaded_sha256 = sha
                        slot.generation += 1
                    slot.cached_sha256s.add(sha)
            elif slot.loaded_path is None:
                slot.loaded_path = cleaned

    async def ensure_loaded(
        self, path: str, *, sha256: str | None = None, mode: str = "replace",
        timeout_seconds: float | None = None, wait_seconds: float | None = None,
    ) -> dict[str, Any]:
        """确保目标 APK 已在某个健康槽位加载就绪（已加载则快路径返回，否则等待加载完成）。"""
        return await self.load_file(
            path, sha256=sha256, mode=mode, timeout_seconds=timeout_seconds,
            wait_ready=True, wait_seconds=wait_seconds,
        )

    async def load_file(
        self, path: str, *, sha256: str | None = None, mode: str = "replace",
        timeout_seconds: float | None = None, wait_ready: bool = True,
        wait_seconds: float | None = None,
    ) -> dict[str, Any]:
        """加载 APK/DEX/JAR 到粘性实例；同 `sha256` 并发请求自动 singleflight 去重。"""
        cn = current_activity_client_name()
        return await _hop_to_owner_loop(self._load_file_impl(
            path, sha256=sha256, mode=mode, timeout_seconds=timeout_seconds,
            wait_ready=wait_ready, wait_seconds=wait_seconds, _client_name=cn,
        ))

    def _make_load_token(self, slot: JadxInstanceSlot, *, norm_sha: str | None, path: str) -> str:
        digest = norm_sha[:16] if norm_sha else hashlib.sha256(path.encode()).hexdigest()[:16]
        return f"{slot.instance_id}:{slot.generation + 1}:{digest}"

    def _build_warming_response(
        self, *, slot: JadxInstanceSlot | None, norm_sha: str | None, path: str,
        load_token: str | None, detail: Mapping[str, Any] | None = None,
        ok: bool = False, extra: Mapping[str, Any] | None = None,
        started_mono: float | None = None, started_wall: float | None = None,
    ) -> dict[str, Any]:
        iid = slot.instance_id if slot is not None else None
        cleaned_extra = {k: v for k, v in extra.items() if k not in _EXTERNAL_PATH_KEYS} if extra else {}
        progress = _extract_warmup_progress(detail, slot)
        eff_started_mono = started_mono if started_mono is not None else (slot.load_started_mono if slot is not None else None)
        eff_started_wall = started_wall if started_wall is not None else (slot.load_started_at if slot is not None else None)
        retry_after, eta_sec, eta_basis, elapsed_sec, started_iso = _compute_warming_metadata(
            progress,
            started_mono=eff_started_mono,
            started_wall=eff_started_wall,
            now_mono=self._clock(),
        )
        out: dict[str, Any] = {
            **cleaned_extra,
            "ok": ok, "status": "warming",
            "load_token": load_token or (slot.pending_load_token if slot is not None else None),
            "apk_sha256": norm_sha, "sha256": norm_sha, "instance": iid, "instance_id": iid,
            "retry_after_seconds": retry_after,
            "retry_after": retry_after,
            "eta_seconds": eta_sec,
            "eta_basis": eta_basis,
            **({"elapsed_seconds": elapsed_sec} if elapsed_sec is not None else {}),
            **({"load_started_at": started_iso} if started_iso is not None else {}),
            "loaded_name": compact_basename(path or (slot.loaded_path if slot is not None else None)) or None,
            "progress": progress,
            "warmup_progress": progress,
        }
        if clean_detail := _sanitize_external_detail(detail):
            out["detail"] = clean_detail
        return out

    def get_load_status(self, *, load_token: str | None = None, sha256: str | None = None) -> dict[str, Any]:
        """按 `load_token` 或 `apk_sha256` 查询当前加载/预热状态（零阻塞）。"""
        norm_sha = _normalize_sha256(sha256)
        tok = load_token.strip() if isinstance(load_token, str) and load_token.strip() else None

        def _warm(s: JadxInstanceSlot, rec: _InflightLoad | None = None) -> dict[str, Any]:
            detail = rec.last_health if (rec is not None and rec.last_health) else None
            progress = _extract_warmup_progress(detail, s)
            retry_after, eta_sec, eta_basis, elapsed_sec, started_iso = _compute_warming_metadata(
                progress,
                started_mono=rec.started_mono if rec is not None else s.load_started_mono,
                started_wall=rec.started_at if rec is not None else s.load_started_at,
                now_mono=self._clock(),
            )
            return {
                "state": "warming", "load_token": s.pending_load_token or (rec.load_token if rec else None) or tok,
                "apk_sha256": s.pending_sha256 or norm_sha,
                "instance": s.instance_id, "retry_after_seconds": retry_after, "retry_after": retry_after,
                "eta_seconds": eta_sec, "eta_basis": eta_basis,
                **({"elapsed_seconds": elapsed_sec} if elapsed_sec is not None else {}),
                **({"load_started_at": started_iso} if started_iso is not None else {}),
                "warmup_status": s.warmup_status, "generation": s.generation,
                "progress": progress, "warmup_progress": progress,
            }

        with self._lock:
            if tok and (s := next((s for s in self._instances if s.pending_load_token == tok), None)):
                rec = next((r for r in self._inflight_loads.values() if not r.task.done() and r.load_token == tok), None)
                return _warm(s, rec)
            if norm_sha:
                if s := next((s for s in self._instances if s.loaded_sha256 == norm_sha and not s.reloading and self._is_slot_healthy_locked(s)), None):
                    return {
                        "state": "loaded", "load_token": tok, "apk_sha256": s.loaded_sha256,
                        "instance": s.instance_id, "warmup_status": s.warmup_status, "generation": s.generation,
                    }
                rec = next((r for r in self._inflight_loads.values() if not r.task.done() and r.norm_sha == norm_sha), None)
                if s := next((s for s in self._instances if s.pending_sha256 == norm_sha and self._is_slot_healthy_locked(s)), None):
                    return _warm(s, rec)
                if rec is not None:
                    progress = _extract_warmup_progress(rec.last_health, rec.slot)
                    retry_after, eta_sec, eta_basis, elapsed_sec, started_iso = _compute_warming_metadata(
                        progress,
                        started_mono=rec.started_mono,
                        started_wall=rec.started_at,
                        now_mono=self._clock(),
                    )
                    return {
                        "state": "warming", "load_token": rec.load_token or tok, "apk_sha256": norm_sha,
                        "instance": rec.slot.instance_id if rec.slot is not None else None,
                        "retry_after_seconds": retry_after, "retry_after": retry_after,
                        "eta_seconds": eta_sec, "eta_basis": eta_basis,
                        **({"elapsed_seconds": elapsed_sec} if elapsed_sec is not None else {}),
                        **({"load_started_at": started_iso} if started_iso is not None else {}),
                        "warmup_status": rec.slot.warmup_status if rec.slot is not None else "loading",
                        "generation": rec.slot.generation if rec.slot is not None else 0,
                        "progress": progress, "warmup_progress": progress,
                    }
        return {"state": "not_found", "load_token": tok, "apk_sha256": norm_sha, "instance": None}

    async def start_background_load(
        self, path: str, *, sha256: str | None = None, mode: str = "replace",
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """非阻塞触发后台加载（若已加载或已在预热中则零阻塞立即返回）。"""
        cn = current_activity_client_name()
        return await _hop_to_owner_loop(self._start_background_load_impl(
            path, sha256=sha256, mode=mode, timeout_seconds=timeout_seconds, _client_name=cn,
        ))

    async def _start_background_load_impl(
        self, path: str, *, sha256: str | None = None, mode: str = "replace",
        timeout_seconds: float | None = None, _client_name: str = "",
    ) -> dict[str, Any]:
        self._require_enabled()
        norm_sha = _normalize_sha256(sha256) or _extract_sha_from_path(path)
        norm_mode = (mode or "replace").strip().lower()
        if norm_mode not in {"replace", "append"}:
            raise ToolInputError("mode 必须为 replace 或 append")
        if norm_mode == "replace" and norm_sha and (sticky := self._find_sticky_slot(norm_sha)):
            with self._lock:
                sticky.last_used_ts = self._clock()
                return self._already_loaded_resp(sticky, path)

        sf_key, loop = f"{norm_mode}:{norm_sha or path}", asyncio.get_running_loop()
        with self._lock:
            existing = self._inflight_loads.get(sf_key)
        if existing is not None and not existing.task.done() and existing.task.get_loop() is loop:
            return self._build_warming_response(
                slot=existing.slot, norm_sha=norm_sha, path=path,
                load_token=existing.load_token, detail=existing.last_health, ok=True,
                started_mono=existing.started_mono, started_wall=existing.started_at,
            )
        if norm_mode == "replace" and norm_sha:
            with self._lock:
                pending = next((
                    s for s in self._instances
                    if s.pending_sha256 == norm_sha and self._is_slot_healthy_locked(s)
                ), None)
            if pending is not None:
                return self._build_warming_response(
                    slot=pending, norm_sha=norm_sha, path=path,
                    load_token=pending.pending_load_token, ok=True,
                )

        record: _InflightLoad | None = None

        async def _runner() -> dict[str, Any]:
            assert record is not None
            try:
                return await self._execute_load_file(
                    path=path, norm_sha=norm_sha, mode=norm_mode, timeout_seconds=timeout_seconds,
                    wait_ready=True, record=record, _client_name=_client_name,
                )
            finally:
                record.dispatched.set()
                with self._lock:
                    if self._inflight_loads.get(sf_key) is record:
                        self._inflight_loads.pop(sf_key, None)

        task = loop.create_task(_runner(), name=f"jadx-bgload-{sf_key[:24]}")
        record = _InflightLoad(
            sf_key=sf_key, norm_sha=norm_sha, path=path, mode=norm_mode,
            task=task, initial_wait_elapsed=True,
            started_at=time.time(), started_mono=self._clock(),
        )
        task.add_done_callback(
            lambda d: None if d.cancelled() or d.exception() is None else _LOGGER.debug(
                "后台 Delamain 加载任务结束并出现异常 (%s): %s", sf_key, type(d.exception()).__name__
            )
        )
        with self._lock:
            self._inflight_loads[sf_key] = record
        return self._build_warming_response(
            slot=None, norm_sha=norm_sha, path=path, load_token=None, ok=True,
            started_mono=record.started_mono, started_wall=record.started_at,
        )

    async def _load_file_impl(
        self, path: str, *, sha256: str | None = None, mode: str = "replace",
        timeout_seconds: float | None = None, wait_ready: bool = True,
        wait_seconds: float | None = None, _client_name: str = "",
    ) -> dict[str, Any]:
        self._require_enabled()
        norm_sha = _normalize_sha256(sha256) or _extract_sha_from_path(path)
        norm_mode = (mode or "replace").strip().lower()
        if norm_mode not in {"replace", "append"}:
            raise ToolInputError("mode 必须为 replace 或 append")
        if norm_mode == "replace" and norm_sha and (sticky := self._find_sticky_slot(norm_sha)):
            with self._lock:
                sticky.last_used_ts = self._clock()
                return self._already_loaded_resp(sticky, path)

        explicit_wait = wait_seconds is not None or timeout_seconds is not None
        if wait_seconds is not None:
            eff_wait = max(0.05, min(float(wait_seconds), MAX_TIMEOUT_SECONDS))
        elif timeout_seconds is not None:
            eff_wait = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        else:
            eff_wait = DEFAULT_LOAD_WAIT_SECONDS
        sf_key, loop = f"{norm_mode}:{norm_sha or path}", asyncio.get_running_loop()

        def _warm_resp(
            slot: JadxInstanceSlot | None, token: str | None,
            *, detail: Mapping[str, Any] | None = None, ok: bool = False,
            started_mono: float | None = None, started_wall: float | None = None,
        ) -> dict[str, Any]:
            return self._build_warming_response(
                slot=slot, norm_sha=norm_sha, path=path, load_token=token, detail=detail, ok=ok,
                started_mono=started_mono, started_wall=started_wall,
            )

        async def _await_or_warm(rec: _InflightLoad) -> dict[str, Any]:
            try:
                return copy.deepcopy(await asyncio.wait_for(asyncio.shield(rec.task), timeout=eff_wait))
            except asyncio.TimeoutError:
                rec.initial_wait_elapsed = True
                return _warm_resp(
                    rec.slot, rec.load_token, detail=rec.last_health, ok=False,
                    started_mono=rec.started_mono, started_wall=rec.started_at,
                )

        with self._lock:
            existing = self._inflight_loads.get(sf_key)
        if existing is not None and not existing.task.done() and existing.task.get_loop() is loop:
            if not wait_ready or (existing.initial_wait_elapsed and not explicit_wait):
                return _warm_resp(
                    existing.slot, existing.load_token, detail=existing.last_health, ok=not wait_ready,
                    started_mono=existing.started_mono, started_wall=existing.started_at,
                )
            return await _await_or_warm(existing)

        if norm_mode == "replace" and norm_sha:
            with self._lock:
                pending = next((
                    s for s in self._instances
                    if s.pending_sha256 == norm_sha and self._is_slot_healthy_locked(s)
                ), None)
            if pending is not None:
                if not wait_ready:
                    return _warm_resp(pending, pending.pending_load_token, ok=True)
                if explicit_wait:
                    outcome, health = await self._poll_load_ready(
                        pending, wait_seconds=eff_wait,
                        expected_path=path, expected_sha256=norm_sha,
                    )
                    return self._handle_poll_outcome(
                        pending, outcome, health, norm_sha=norm_sha, path=path,
                        mode="replace", load_token=pending.pending_load_token,
                    )
                return await self._probe_pending_slot_once(pending, path=path, norm_sha=norm_sha)

        if not wait_ready:
            return await self._execute_load_file(
                path=path, norm_sha=norm_sha, mode=norm_mode,
                timeout_seconds=timeout_seconds, wait_ready=False, _client_name=_client_name,
            )

        record: _InflightLoad | None = None

        async def _runner() -> dict[str, Any]:
            assert record is not None
            try:
                return await self._execute_load_file(
                    path=path, norm_sha=norm_sha, mode=norm_mode, timeout_seconds=timeout_seconds,
                    wait_ready=True, record=record, _client_name=_client_name,
                )
            finally:
                with self._lock:
                    if self._inflight_loads.get(sf_key) is record:
                        self._inflight_loads.pop(sf_key, None)

        task = loop.create_task(_runner(), name=f"jadx-load-{sf_key[:24]}")
        record = _InflightLoad(
            sf_key=sf_key, norm_sha=norm_sha, path=path, mode=norm_mode, task=task,
            started_at=time.time(), started_mono=self._clock(),
        )
        task.add_done_callback(
            lambda d: None if d.cancelled() or d.exception() is None else _LOGGER.debug(
                "后台 Delamain 加载任务结束并出现异常 (%s): %s", sf_key, type(d.exception()).__name__
            )
        )
        with self._lock:
            self._inflight_loads[sf_key] = record
        return await _await_or_warm(record)

    async def _poll_load_ready(
        self, slot: JadxInstanceSlot, *, wait_seconds: float,
        expected_path: str | None = None, expected_file_id: str | None = None,
        expected_sha256: str | None = None, last_health_sink: dict[str, Any] | None = None,
        max_polls: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        eff_wait = max(0.05, wait_seconds)
        start_wall, start_clock = time.monotonic(), self._clock()
        delay, polls, last_body = self._poll_initial_seconds, 0, {}
        while True:
            polls += 1
            elapsed = max(time.monotonic() - start_wall, self._clock() - start_clock)
            rem = max(0.5, min(DEFAULT_HEALTH_TIMEOUT_SECONDS, eff_wait - elapsed))
            try:
                resp = await self._get_client(slot).get("/health", timeout=_build_httpx_timeout(rem))
            except Exception as exc:
                _LOGGER.debug("轮询 Delamain %s /health 失败: %s", slot.instance_id, exc)
                resp = None
            if resp is not None:
                body = _safe_json_dict(resp)
                last_body = body
                if body:
                    if last_health_sink is not None:
                        last_health_sink.clear()
                        last_health_sink.update(body)
                    if prog := _extract_warmup_progress(body):
                        with self._lock:
                            slot.warmup_progress.update(prog)
                if _is_oom_payload(body):
                    self._mark_slot_oom(slot)
                    return "oom", body
                if resp.status_code == 200:
                    ls = str(body.get("load_state") or "").strip().lower()
                    if ls == "failed" or body.get("last_reload_error") or body.get("load_error"):
                        return "failed", body
                    if _is_loaded_ready_payload(body) and _input_paths_match_expected(
                        _extract_input_paths(body), expected_path=expected_path,
                        expected_file_id=expected_file_id, expected_sha256=expected_sha256,
                        file_store=self._file_store,
                    ):
                        return "loaded", body
            elapsed = max(time.monotonic() - start_wall, self._clock() - start_clock)
            if (max_polls is not None and polls >= max_polls) or elapsed >= eff_wait:
                return "timeout", last_body
            await asyncio.sleep(min(delay, max(0.005, eff_wait - elapsed)))
            delay = min(self._poll_max_seconds, delay * 1.5)

    def _commit_loaded_slot(
        self, slot: JadxInstanceSlot, *, norm_sha: str | None, path: str, mode: str,
        payload: Mapping[str, Any] | None, is_async_202: bool, reset_package: bool = True,
    ) -> None:
        with self._lock:
            if not is_async_202 or slot.pending_sha256 == norm_sha or slot.loaded_sha256 == norm_sha:
                if norm_sha:
                    slot.loaded_sha256 = norm_sha
                    slot.cached_sha256s.add(norm_sha)
                elif mode == "replace":
                    slot.loaded_sha256 = None
                if slot.pending_sha256 == norm_sha:
                    slot.pending_sha256 = slot.pending_load_token = None
                slot.load_started_at = slot.load_started_mono = None
                slot.loaded_path, slot.generation = path, slot.generation + 1
                if reset_package and mode == "replace":
                    slot.package_name = None
                slot.last_used_ts, slot.warmup_status = self._clock(), "loaded"
                slot.warmup_progress = {}
        if payload:
            self._update_slot_from_payload(slot, payload)

    def _handle_poll_outcome(
        self, slot: JadxInstanceSlot, outcome: str, health: dict[str, Any], *,
        norm_sha: str | None, path: str, mode: str, load_token: str | None,
        prev_loaded: str | None = None, prev_pkg: str | None = None, res: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if outcome == "oom":
            return {"ok": False, "status": "oom", "instance_id": slot.instance_id, "error": "oom_detected", "restart_required": True}
        if outcome == "failed":
            with self._lock:
                if res is None or slot.pending_sha256 == norm_sha:
                    slot.pending_sha256 = slot.pending_load_token = None
                    slot.warmup_status = "failed"
                    if mode == "replace" and health.get("apk_loaded") is True and prev_loaded is not None:
                        slot.loaded_sha256, slot.package_name = prev_loaded, prev_pkg
            err = str(health.get("last_reload_error") or health.get("load_error") or "load_failed")
            return {"ok": False, "status": "load_failed", "instance_id": slot.instance_id, "error": err}
        if outcome == "timeout":
            if res is not None:
                with self._lock:
                    slot.warmup_status, slot.last_used_ts = "warming", self._clock()
            return self._build_warming_response(
                slot=slot, norm_sha=norm_sha, path=path, load_token=load_token, detail=health, ok=False
            )
        self._commit_loaded_slot(
            slot, norm_sha=norm_sha, path=path, mode=mode,
            payload=health or res, is_async_202=res is not None, reset_package=res is not None,
        )
        return self._finalize_load_res(slot, res, path) if res is not None else self._already_loaded_resp(slot, path)

    async def _probe_pending_slot_once(
        self, pending_slot: JadxInstanceSlot, *, path: str, norm_sha: str
    ) -> dict[str, Any]:
        with self._lock:
            if pending_slot.loaded_sha256 == norm_sha and not pending_slot.reloading:
                pending_slot.last_used_ts = self._clock()
                return self._already_loaded_resp(pending_slot, path)
            token = pending_slot.pending_load_token
        outcome, health = await self._poll_load_ready(
            pending_slot, wait_seconds=DEFAULT_HEALTH_TIMEOUT_SECONDS,
            expected_path=path, expected_sha256=norm_sha, max_polls=1,
        )
        return self._handle_poll_outcome(
            pending_slot, outcome, health, norm_sha=norm_sha, path=path, mode="replace", load_token=token,
        )

    async def _execute_load_file(
        self, *, path: str, norm_sha: str | None, mode: str,
        timeout_seconds: float | None, wait_ready: bool = True,
        record: _InflightLoad | None = None, _client_name: str = "",
    ) -> dict[str, Any]:
        wall_started = time.time()
        audit_target = "pool"
        send_dispatched = False
        poll_started = False
        cache_hit = False
        audit_resp: Any = None
        audit_status = "error"
        audit_error_type: str | None = None
        audit_error_message: str | None = None
        try:
            if (slot := self._select_instance_for_load(norm_sha)) is None:
                out_sat = self._pool_saturated_resp()
                audit_resp, audit_status = out_sat, "error"
                audit_error_type = audit_error_message = "pool_saturated"
                return out_sat
            audit_target = slot.instance_id
            prev_loaded = prev_pkg = load_token = None
            res: dict[str, Any] = {}
            async with slot.lock:
                with self._lock:
                    if mode == "replace" and norm_sha:
                        if (other_sticky := next(
                            (s for s in self._instances if s.loaded_sha256 == norm_sha and not s.reloading and self._is_slot_healthy_locked(s)),
                            None,
                        )) is not None:
                            other_sticky.last_used_ts = self._clock()
                            cache_hit = True
                            return self._already_loaded_resp(other_sticky, path)
                        if (other_pending := next(
                            (s for s in self._instances if s is not slot and s.pending_sha256 == norm_sha and self._is_slot_healthy_locked(s)),
                            None,
                        )) is not None:
                            cache_hit = True
                            return self._build_warming_response(
                                slot=other_pending, norm_sha=norm_sha, path=path,
                                load_token=other_pending.pending_load_token, ok=not wait_ready,
                            )
                    if (slot.inflight > 0 and slot.loaded_sha256 != norm_sha) or (
                        slot.pending_sha256 is not None and slot.pending_sha256 != norm_sha
                    ):
                        out_sat = self._pool_saturated_resp(self._resident_summary_locked())
                        audit_resp, audit_status = out_sat, "error"
                        audit_error_type = audit_error_message = "pool_saturated"
                        return out_sat
                    prev_psha, prev_ptok = slot.pending_sha256, slot.pending_load_token
                    prev_loaded, prev_pkg = slot.loaded_sha256, slot.package_name
                    load_token = self._make_load_token(slot, norm_sha=norm_sha, path=path)
                    slot.reloading, slot.pending_sha256 = True, norm_sha
                    slot.pending_load_token, slot.warmup_status = load_token, "loading"
                    slot.load_started_at = record.started_at if record is not None else time.time()
                    slot.load_started_mono = record.started_mono if record is not None else self._clock()
                    slot.warmup_progress = {"load_state": "loading", "warmup_status": "loading"}
                    if record is not None:
                        record.slot, record.load_token = slot, load_token
                try:
                    send_dispatched = True
                    res = await self._send_to_slot(
                        slot, "POST", "/load-file", json_body={"path": path, "mode": mode},
                        timeout_seconds=timeout_seconds, _client_name=_client_name,
                    )
                    if not res.get("ok"):
                        with self._lock:
                            slot.pending_sha256, slot.pending_load_token = prev_psha, prev_ptok
                        return res
                    is_async_202 = (
                        res.get("http_status") == 202 or res.get("ready") is False
                        or (res.get("dispatched") is True and res.get("ready") is not True)
                    )
                    if not is_async_202:
                        self._commit_loaded_slot(
                            slot, norm_sha=norm_sha, path=path, mode=mode, payload=res, is_async_202=False
                        )
                        return self._finalize_load_res(slot, res, path)
                    with self._lock:
                        if mode == "replace":
                            slot.loaded_sha256 = slot.package_name = None
                        slot.warmup_status, slot.last_used_ts = "warming", self._clock()
                        slot.warmup_progress["warmup_status"] = "warming"
                    if not wait_ready:
                        out = self._build_warming_response(
                            slot=slot, norm_sha=norm_sha, path=path, load_token=load_token, ok=True, extra=res
                        )
                        out.setdefault("already_loaded", False)
                        return out
                except BaseException:
                    with self._lock:
                        if slot.pending_sha256 == norm_sha:
                            slot.pending_sha256, slot.pending_load_token = prev_psha, prev_ptok
                    raise
                finally:
                    with self._lock:
                        slot.reloading = False
                    if record is not None:
                        record.dispatched.set()

            poll_started = True
            outcome, health = await self._poll_load_ready(
                slot, wait_seconds=self._background_load_max_wait_seconds, expected_path=path,
                expected_sha256=norm_sha, last_health_sink=record.last_health if record is not None else None,
            )
            final_res = self._handle_poll_outcome(
                slot, outcome, health, norm_sha=norm_sha, path=path, mode=mode,
                load_token=load_token, prev_loaded=prev_loaded, prev_pkg=prev_pkg, res=res,
            )
            audit_resp = final_res
            if final_res.get("ok"):
                audit_status = "ok"
            else:
                st = str(final_res.get("status") or "error")
                audit_status = "timeout" if st in {"timeout", "warming"} else "error"
                audit_error_type = st
                audit_error_message = str(final_res.get("error") or st)
            return final_res
        except asyncio.CancelledError:
            audit_status = "cancelled"
            audit_error_type = "CancelledError"
            audit_error_message = "cancelled"
            raise
        except BaseException as exc:
            audit_status = "error"
            audit_error_type = type(exc).__name__
            audit_error_message = str(exc)
            raise
        finally:
            if record is not None:
                record.dispatched.set()
            if not cache_hit and (not send_dispatched or poll_started):
                wall_ended = time.time()
                record_sidecar_audit(
                    engine="jadx",
                    target=audit_target,
                    operation="WAIT /load-file" if poll_started else "POST /load-file",
                    started_at=wall_started,
                    ended_at=max(wall_started, wall_ended),
                    request_payload={"body": {"loaded_name": compact_basename(path) or None, "mode": mode, "sha256": norm_sha}},
                    response_payload=audit_resp,
                    status=audit_status,
                    error_type=audit_error_type,
                    error_message=audit_error_message,
                )

    def _find_inflight_for_sha(self, norm_sha: str) -> tuple[JadxInstanceSlot | None, _InflightLoad | None]:
        with self._lock:
            rec = next((r for r in self._inflight_loads.values() if not r.task.done() and r.norm_sha == norm_sha), None)
            pending = next(
                (s for s in self._instances if s.pending_sha256 == norm_sha and self._is_slot_healthy_locked(s)),
                None,
            )
            return (rec.slot if (rec is not None and rec.slot is not None) else pending), rec

    async def request(
        self, method: str, endpoint: str, *, params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None, sha256: str | None = None,
        instance_id: str | None = None, auto_load_path: str | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """向严格匹配目标 APK 的 Delamain 实例发起一次 REST 请求。"""
        cn = current_activity_client_name()
        return await _hop_to_owner_loop(self._request_impl(
            method, endpoint, params=params, json_body=json_body, sha256=sha256,
            instance_id=instance_id, auto_load_path=auto_load_path,
            timeout_seconds=timeout_seconds, _client_name=cn,
        ))

    async def _request_impl(
        self, method: str, endpoint: str, *, params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None, sha256: str | None = None,
        instance_id: str | None = None, auto_load_path: str | None = None,
        timeout_seconds: float | None = None, _client_name: str = "",
    ) -> dict[str, Any]:
        self._require_enabled()
        norm_sha = _normalize_sha256(sha256) or _extract_sha_from_path(auto_load_path)
        eff_to = (
            self.config.timeout_seconds if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        req_started = time.monotonic()
        req_deadline = req_started + eff_to
        warming_deadline = req_started + min(self._warming_retry_max_seconds, eff_to)
        backoff = self._warming_retry_initial_seconds
        auto_reload_attempted = False

        def _structured_warming(base: Mapping[str, Any], cur_slot: JadxInstanceSlot | None = None) -> dict[str, Any]:
            raw_ra = base.get("retry_after") or base.get("retry_after_seconds")
            explicit_ra = float(raw_ra) if isinstance(raw_ra, (int, float)) and not isinstance(raw_ra, bool) and float(raw_ra) > 0 else None
            cleaned = {k: v for k, v in base.items() if k not in _EXTERNAL_PATH_KEYS}
            progress = _extract_warmup_progress(base, cur_slot)
            retry_after, eta_sec, eta_basis, elapsed_sec, started_iso = _compute_warming_metadata(
                progress,
                started_mono=cur_slot.load_started_mono if cur_slot is not None else None,
                started_wall=cur_slot.load_started_at if cur_slot is not None else None,
                now_mono=self._clock(),
                explicit_retry_after=explicit_ra,
            )
            out = {
                **cleaned,
                "ok": False,
                "status": "warming",
                "retry_after": retry_after,
                "retry_after_seconds": retry_after,
                "eta_seconds": eta_sec,
                "eta_basis": eta_basis,
                **({"elapsed_seconds": elapsed_sec} if elapsed_sec is not None else {}),
                **({"load_started_at": started_iso} if started_iso is not None else {}),
                "progress": progress,
                "warmup_progress": progress,
            }
            return out

        while True:
            slot = self._select_instance_for_read(norm_sha, instance_id=instance_id)
            if slot is None:
                assert norm_sha is not None
                if (sticky := self._find_sticky_slot(norm_sha)) is not None:
                    slot = sticky
                else:
                    pending_slot, inflight_rec = self._find_inflight_for_sha(norm_sha)
                    if inflight_rec is not None or pending_slot is not None:
                        if inflight_rec is not None and not inflight_rec.dispatched.is_set():
                            try:
                                await asyncio.wait_for(inflight_rec.dispatched.wait(), timeout=0.05)
                            except asyncio.TimeoutError:
                                pass
                            if (sticky := self._find_sticky_slot(norm_sha)) is not None:
                                slot = sticky
                            else:
                                pending_slot, inflight_rec = self._find_inflight_for_sha(norm_sha)
                        if slot is None:
                            detail = dict(inflight_rec.last_health) if (inflight_rec is not None and inflight_rec.last_health) else None
                            tok = (
                                (inflight_rec.load_token if inflight_rec is not None else None)
                                or (pending_slot.pending_load_token if pending_slot is not None else None)
                            )
                            p_hint = (
                                (inflight_rec.path if inflight_rec is not None else "")
                                or (pending_slot.loaded_path if pending_slot is not None and pending_slot.loaded_path else "")
                                or (auto_load_path or "")
                            )
                            return self._build_warming_response(
                                slot=pending_slot, norm_sha=norm_sha, path=p_hint,
                                load_token=tok, detail=detail, ok=False,
                                started_mono=inflight_rec.started_mono if inflight_rec is not None else None,
                                started_wall=inflight_rec.started_at if inflight_rec is not None else None,
                            )
                    if slot is None:
                        if not auto_load_path:
                            raise JadxInstanceError(
                                f"APK ({norm_sha[:12]}) 未在任何健康 Delamain 实例加载，请先调用 load 或提供 auto_load_path"
                            )
                        load_cap = eff_to if timeout_seconds is not None else DEFAULT_LOAD_WAIT_SECONDS
                        rem_load = max(0.05, min(load_cap, req_deadline - time.monotonic()))
                        load_res = await self._load_file_impl(
                            auto_load_path, sha256=norm_sha, wait_ready=True,
                            wait_seconds=rem_load, _client_name=_client_name,
                        )
                        if not load_res.get("ok"):
                            if load_res.get("status") == "warming":
                                return _structured_warming(load_res)
                            return load_res
                        if (slot := self._select_instance_for_read(norm_sha)) is None:
                            raise JadxInstanceError(f"自动加载 APK ({norm_sha[:12]}) 后未命中健康 Delamain 实例")

            rem_to = max(0.5, req_deadline - time.monotonic()) if timeout_seconds is not None else None
            res = await self._send_to_slot(
                slot, method, endpoint, params=params, json_body=json_body,
                timeout_seconds=rem_to, _client_name=_client_name,
            )
            if res.get("ok"):
                return res

            err_lower = str(res.get("error") or "").strip().lower()
            is_apk_not_ready = res.get("http_status") == 503 and err_lower == "apk_not_ready"
            if is_apk_not_ready and slot.loaded_sha256 is None and slot.warmup_status == "idle":
                if auto_load_path and norm_sha and not auto_reload_attempted and time.monotonic() < warming_deadline:
                    auto_reload_attempted = True
                    continue
                return res
            is_warming = (
                res.get("status") == "warming"
                or is_apk_not_ready
                or (
                    res.get("http_status") == 503
                    and err_lower in {"warming", "warming_up", "index_warming"}
                    and bool(self._transient_503_delays)
                )
            )
            if not is_warming:
                return res
            rem_warm = warming_deadline - time.monotonic()
            if rem_warm <= 0.01:
                return _structured_warming(res, slot)
            await asyncio.sleep(min(backoff, rem_warm))
            backoff = min(2.0, backoff * 1.8)

    async def _probe_and_clear_if_unloaded(self, slot: JadxInstanceSlot) -> str:
        try:
            resp = await self._get_client(slot).get(
                "/health", timeout=_build_httpx_timeout(DEFAULT_HEALTH_TIMEOUT_SECONDS)
            )
        except Exception:
            return "unknown"
        body = _safe_json_dict(resp)
        if _is_oom_payload(body):
            self._mark_slot_oom(slot)
            with self._lock:
                slot.stale = False
            return "oom"
        if resp.status_code == 200:
            ls = str(body.get("load_state") or "").strip().lower()
            if ls == "idle" or (body.get("apk_loaded") is False and body.get("busy") is not True):
                with self._lock:
                    slot.stale = False
                    if not slot.reloading:
                        self._clear_slot_loaded_locked(slot, warmup_status=ls or "idle")
                return "idle"
            if _is_loaded_ready_payload(body):
                self._update_slot_from_payload(slot, body)
                self._reconcile_input_paths(slot, body)
                with self._lock:
                    slot.stale = False
                return "loaded"
            with self._lock:
                slot.stale = False
                slot.warmup_status = ls or "warming"
                if prog := _extract_warmup_progress(body):
                    slot.warmup_progress.update(prog)
            return "warming"
        return "unknown"

    async def _send_to_slot(
        self, slot: JadxInstanceSlot, method: str, endpoint: str, *,
        params: Mapping[str, Any] | None = None, json_body: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None, _client_name: str = "",
    ) -> dict[str, Any]:
        tracker, action = get_plugin_activity_tracker(), _normalize_jadx_action(endpoint)
        task_id = tracker.start(
            "jadx", action, target=_format_jadx_target(slot, endpoint, params, json_body),
            worker=slot.instance_id, client_name=_client_name,
        )
        wall_started = time.time()
        status, summary, error = "error", "", ""
        audit_status = "error"
        audit_http_status: int | None = None
        audit_resp: Any = None
        audit_error_type: str | None = None
        audit_error_message: str | None = None
        try:
            res = await self._send_to_slot_body(
                slot, method, endpoint, params=params, json_body=json_body, timeout_seconds=timeout_seconds
            )
            audit_resp = res
            raw_hs = res.get("http_status")
            audit_http_status = raw_hs if isinstance(raw_hs, int) else None
            if res.get("ok"):
                status = audit_status = "ok"
            else:
                status = str(res.get("status") or "error")
                error = str(res.get("error") or res.get("message") or res.get("reason") or "")
                audit_status = "timeout" if status == "timeout" else "error"
                audit_error_type = "ReadTimeout" if status == "timeout" else status
                audit_error_message = error or status
            summary = _summarize_jadx_result(action, res)
            return res
        except asyncio.CancelledError:
            status = error = audit_status = "cancelled"
            audit_error_type = "CancelledError"
            audit_error_message = "cancelled"
            raise
        except BaseException as exc:
            status, error = "error", f"{type(exc).__name__}: {exc}"
            cause = exc.__cause__ if exc.__cause__ is not None else exc
            audit_status = "timeout" if isinstance(cause, (TimeoutError, httpx.TimeoutException)) else "error"
            audit_error_type = type(cause).__name__
            audit_error_message = str(exc)
            if isinstance(hs := getattr(exc, "http_status", None), int):
                audit_http_status = hs
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)
            wall_ended = time.time()
            record_sidecar_audit(
                engine="jadx", target=slot.instance_id, operation=f"{method.upper()} {endpoint}",
                started_at=wall_started, ended_at=max(wall_started, wall_ended),
                request_payload={"params": dict(params or {}), "body": dict(json_body or {})},
                response_payload=audit_resp, status=audit_status, http_status=audit_http_status,
                error_type=audit_error_type, error_message=audit_error_message,
            )

    async def _send_to_slot_body(
        self, slot: JadxInstanceSlot, method: str, endpoint: str, *,
        params: Mapping[str, Any] | None = None, json_body: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        eff_to = (
            self.config.timeout_seconds if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        req_to, started, wall_mono = _build_httpx_timeout(eff_to), self._clock(), time.monotonic()
        heavy_sem = self._get_heavy_sem(slot) if _is_heavy_endpoint(endpoint) else None
        heavy_acquired = False
        with self._lock:
            slot.inflight += 1
            slot.last_used_ts = started

        def _fail(status: str, ms: float, *, http_status: int | None = None, **extra: Any) -> dict[str, Any]:
            self._record_metrics(elapsed_ms=ms, failed=True)
            out: dict[str, Any] = {
                "ok": False, "status": status, "instance_id": slot.instance_id, "latency_ms": round(ms, 2),
            }
            if http_status is not None:
                out["http_status"] = http_status
            out.update(extra)
            return out

        try:
            if heavy_sem is not None:
                try:
                    await asyncio.wait_for(heavy_sem.acquire(), timeout=eff_to)
                except asyncio.TimeoutError:
                    return _fail(
                        "timeout", (self._clock() - started) * 1000.0,
                        reason="jadx_heavy_route_queue_timeout", timeout_seconds=eff_to,
                    )
                heavy_acquired = True
                req_to = _build_httpx_timeout(max(0.5, eff_to - (time.monotonic() - wall_mono)))

            response: httpx.Response | None = None
            for attempt in range(1 + len(self._transient_503_delays)):
                try:
                    response = await self._get_client(slot).request(
                        method.upper(), endpoint,
                        params=dict(params) if params else None,
                        json=dict(json_body) if json_body is not None else None,
                        timeout=req_to,
                    )
                except httpx.ReadTimeout:
                    return _fail(
                        "timeout", (self._clock() - started) * 1000.0,
                        reason="jadx_request_timeout", timeout_seconds=eff_to,
                    )
                except _TRANSPORT_ERRORS as exc:
                    slot.breaker.record_failure()
                    self._record_metrics(elapsed_ms=(self._clock() - started) * 1000.0, failed=True)
                    if _is_connection_reset_error(exc):
                        with self._lock:
                            slot.stale = True
                        await self._probe_and_clear_if_unloaded(slot)
                    _LOGGER.warning("Delamain 实例 %s (%s) 请求传输失败: %s", slot.instance_id, slot.url, exc)
                    raise JadxInstanceError(f"Delamain 实例请求失败：{type(exc).__name__}") from exc

                if response.status_code == 503:
                    body = _safe_json_dict(response)
                    if _is_oom_payload(body):
                        self._mark_slot_oom(slot)
                        _LOGGER.error("Delamain 实例 %s 检测到 OOM，立即熔断并清空槽位", slot.instance_id)
                        return _fail(
                            "oom", (self._clock() - started) * 1000.0, http_status=503,
                            error=body.get("error") or "oom_detected", restart_required=True,
                        )
                    if attempt < len(self._transient_503_delays):
                        base = self._transient_503_delays[attempt]
                        await asyncio.sleep(base + (random.uniform(0.0, base * 0.25) if base > 0 else 0.0))
                        continue
                break

            assert response is not None
            ms, code = (self._clock() - started) * 1000.0, response.status_code
            if code < 200 or code >= 300:
                if code >= 500 and code != 503:
                    slot.breaker.record_failure()
                    self._record_metrics(elapsed_ms=ms, failed=True)
                    _LOGGER.warning("Delamain 实例 %s 返回 HTTP %d", slot.instance_id, code)
                    raise JadxInstanceError(f"Delamain 实例返回服务端错误 HTTP {code}", http_status=code)
                body = _safe_json_dict(response)
                if code == 409:
                    return _fail(
                        "load_in_progress", ms, http_status=409,
                        error=body.get("error") or "load_in_progress",
                        message=body.get("message") or "Delamain 实例正在加载其他文件，请稍后重试",
                    )
                if code == 503:
                    err = body.get("error") or "service_busy_or_warming"
                    if err == "apk_not_ready":
                        await self._probe_and_clear_if_unloaded(slot)
                    return _fail(
                        "busy", ms, http_status=503, error=err,
                        **{k: body[k] for k in ("retry_after", "hint") if k in body},
                    )
                if code in {401, 403}:
                    with self._lock:
                        slot.misconfigured = True
                    return _fail("misconfigured", ms, http_status=code, error=body.get("error") or f"auth_failed_http_{code}")
                slot.breaker.record_success()
                with self._lock:
                    slot.misconfigured = False
                if code == 300:
                    out_300 = _fail("ambiguous_overload", ms, http_status=300, error=body.get("error") or "ambiguous_overload")
                    for k, v in body.items():
                        out_300.setdefault(k, v)
                    return out_300
                return _fail(
                    "client_error" if code >= 400 else "unexpected_status", ms,
                    http_status=code, error=body.get("error") or response.text[:300],
                )

            slot.breaker.record_success()
            with self._lock:
                slot.misconfigured = False
                slot.stale = False
            try:
                data = response.json()
            except ValueError as exc:
                self._record_metrics(elapsed_ms=ms, failed=True)
                raise JadxInstanceError("Delamain 实例返回非 JSON 响应", http_status=code) from exc
            if not isinstance(data, dict):
                self._record_metrics(elapsed_ms=ms, failed=True)
                raise JadxInstanceError("Delamain 实例响应顶层必须是 JSON 对象", http_status=code)

            if code != 202 and data.get("ready") is not False:
                self._update_slot_from_payload(slot, data)
            self._record_metrics(elapsed_ms=ms, failed=False)
            return {"ok": True, "http_status": code, "instance_id": slot.instance_id, "latency_ms": round(ms, 2), **data}
        finally:
            if heavy_acquired and heavy_sem is not None:
                heavy_sem.release()
            with self._lock:
                slot.inflight = max(0, slot.inflight - 1)
                slot.last_used_ts = self._clock()

    async def health_check(
        self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
        file_store: Any | None = None,
    ) -> dict[str, Any]:
        """并发探测全部实例的 `/health`（已加载时同步探测 `/index-stats`）并刷新槽位状态。"""
        return await _hop_to_owner_loop(
            self._health_check_impl(timeout_seconds=timeout_seconds, file_store=file_store)
        )

    @staticmethod
    def _slot_health_dict(
        slot: JadxInstanceSlot, *, include_pending: bool = False, extra: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": slot.instance_id, "url": slot.url, "busy": slot.busy, "inflight": slot.inflight,
            "oom_detected": slot.oom_detected, "misconfigured": slot.misconfigured,
            "breaker": slot.breaker.status(), "loaded_sha256": slot.loaded_sha256,
            "delamain_input_hash": slot.delamain_input_hash, "package_name": slot.package_name,
            "warmup_status": slot.warmup_status,
        }
        if include_pending:
            out["pending_sha256"], out["load_token"] = slot.pending_sha256, slot.pending_load_token
        if extra:
            out.update(extra)
        return out

    async def _health_check_impl(
        self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
        file_store: Any | None = None,
    ) -> dict[str, Any]:
        probe_timeout = max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))

        def _mark_auth_or_oom(
            slot: JadxInstanceSlot, info: dict[str, Any], code: int, body: dict[str, Any], *, oom_only_503: bool
        ) -> bool:
            if (not oom_only_503 or code == 503) and _is_oom_payload(body):
                self._mark_slot_oom(slot)
                info.update({"healthy": False, "oom_detected": True, "reason": "oom_detected"})
                if not oom_only_503 and body:
                    info["detail"] = body
                return True
            if code in {401, 403}:
                with self._lock:
                    slot.misconfigured = True
                info.update({"healthy": False, "misconfigured": True, "reason": "misconfigured"})
                return True
            return False

        async def _probe(slot: JadxInstanceSlot) -> dict[str, Any]:
            if not slot.breaker.allow_request():
                return self._slot_health_dict(slot, extra={
                    "healthy": False, "reason": "oom_detected" if slot.oom_detected else "circuit_breaker_open",
                })
            info = self._slot_health_dict(slot)

            async def _do_probe() -> tuple[httpx.Response, httpx.Response | None]:
                client, req_to = self._get_client(slot), _build_httpx_timeout(probe_timeout)
                h_resp = await client.get("/health", timeout=req_to)
                s_resp: httpx.Response | None = None
                if h_resp.status_code == 200:
                    hb = _safe_json_dict(h_resp)
                    if not _is_oom_payload(hb) and hb.get("apk_loaded") is True:
                        try:
                            s_resp = await client.get("/index-stats", timeout=req_to)
                        except Exception:
                            s_resp = None
                return h_resp, s_resp

            try:
                h_resp, s_resp = await asyncio.wait_for(_do_probe(), timeout=probe_timeout)
                info["http_status"] = h_resp.status_code
                h_body = _safe_json_dict(h_resp)
                if not _mark_auth_or_oom(slot, info, h_resp.status_code, h_body, oom_only_503=False):
                    if h_resp.status_code == 503:
                        info.update({"healthy": False, "reason": str(h_body.get("error") or "service_unavailable")})
                        if h_body:
                            info["detail"] = h_body
                    elif h_resp.status_code == 200:
                        with self._lock:
                            slot.oom_detected = False
                            slot.stale = False
                        info.update({"healthy": True, "oom_detected": False})
                        if h_body:
                            info["detail"] = h_body
                            self._update_slot_from_payload(slot, h_body)
                            self._reconcile_input_paths(slot, h_body, file_store=file_store)
                            if h_body.get("apk_loaded") is False and not slot.reloading:
                                with self._lock:
                                    self._clear_slot_loaded_locked(
                                        slot, warmup_status=str(h_body.get("load_state") or "idle").strip().lower()
                                    )
                    else:
                        info["healthy"] = False

                if s_resp is not None:
                    s_body = _safe_json_dict(s_resp)
                    if not _mark_auth_or_oom(slot, info, s_resp.status_code, s_body, oom_only_503=True) and s_resp.status_code == 200 and s_body:
                        with self._lock:
                            slot.misconfigured = False
                        self._update_slot_from_payload(slot, s_body)
                        self._reconcile_input_paths(slot, s_body, file_store=file_store)
                        info["index_stats"] = s_body
            except Exception as exc:
                info.update({"healthy": False, "reason": type(exc).__name__})

            with self._lock:
                info.update(self._slot_health_dict(slot, include_pending=True))
            return info

        results: list[dict[str, Any]] = []
        if self._instances:
            raw = await asyncio.gather(*(_probe(s) for s in self._instances), return_exceptions=True)
            results = [
                it if isinstance(it, dict)
                else self._slot_health_dict(slot, extra={"healthy": False, "reason": type(it).__name__})
                for slot, it in zip(self._instances, raw)
            ]
        return {"stats": self.stats(), "instances": results}

    def stats(self) -> dict[str, Any]:
        """返回供实时 WebUI 仪表盘与状态查询消费的池统计快照。"""
        with self._lock:
            slots = list(self._instances)
            total_calls, failed_calls = self._total_calls, self._failed_calls
            samples = self._completed_latency_samples
            avg_ms = round(self._total_latency_ms / samples, 2) if samples > 0 else 0.0
            p95_ms = _compute_p95(list(self._recent_latencies_ms))
            instance_slots = [
                {
                    "id": s.instance_id, "url": s.url,
                    "state": (
                        "oom" if s.oom_detected else "misconfigured" if s.misconfigured
                        else "open" if s.breaker.state == "open" else "busy" if s.busy else "idle"
                    ),
                    "inflight": s.inflight, "oom_detected": s.oom_detected,
                    "misconfigured": s.misconfigured, "loaded_sha256": s.loaded_sha256,
                    "pending_sha256": s.pending_sha256, "load_token": s.pending_load_token,
                    "delamain_input_hash": s.delamain_input_hash, "package_name": s.package_name,
                    "warmup_status": s.warmup_status, "generation": s.generation,
                }
                for s in slots
            ]
            instances_busy = sum(1 for s in slots if s.busy)
            loaded_apks = len({s.loaded_sha256 or s.loaded_path for s in slots if s.loaded_sha256 or s.loaded_path})
        return {
            "enabled": self.config.enabled, "instances_total": len(instance_slots),
            "instances_healthy": sum(1 for it in instance_slots if it["state"] not in {"open", "oom", "misconfigured"}),
            "instances_busy": instances_busy, "loaded_apks": loaded_apks,
            "total_calls": total_calls, "failed_calls": failed_calls,
            "avg_latency_ms": avg_ms, "p95_latency_ms": p95_ms, "instance_slots": instance_slots,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()


def _normalize_jadx_action(endpoint: str) -> str:
    return str(endpoint or "").strip().split("?", 1)[0].lstrip("/") or "request"


_TARGET_SCALAR_KEYS = (
    "query", "pattern", "keyword", "search", "package",
    "package_name", "resource_name", "resource_id", "res_id", "file_name",
)
_SUMMARY_LIST_KEYS = (
    "matches", "results", "items", "classes", "methods", "native_methods",
    "xrefs", "callers", "callees", "strings", "findings", "entries", "nodes",
)


def _format_jadx_target(
    slot: JadxInstanceSlot, endpoint: str,
    params: Mapping[str, Any] | None, json_body: Mapping[str, Any] | None,
) -> str:
    del endpoint
    combined = {**(params if isinstance(params, Mapping) else {}), **(json_body if isinstance(json_body, Mapping) else {})}
    cls = combined.get("class_name") or combined.get("class") or combined.get("full_class_name")
    mth = combined.get("method_name") or combined.get("method")
    cls_str, mth_str = (str(cls).strip() if cls is not None else ""), (str(mth).strip() if mth is not None else "")
    if cls_str and mth_str:
        return f"{cls_str}.{mth_str}"
    if cls_str or mth_str:
        return cls_str or mth_str
    for key in _TARGET_SCALAR_KEYS:
        if (val := combined.get(key)) is not None and (text := str(val).strip()):
            return text
    if combined.get("path") and (base := compact_basename(combined["path"])):
        return base
    for key in ("classes", "class_names", "methods", "targets"):
        if isinstance(val := combined.get(key), list) and val:
            first = str(val[0]).strip()
            return f"{first} (+{len(val) - 1})" if len(val) > 1 and first else (first or f"{len(val)} {key}")
    return slot.package_name or compact_basename(slot.loaded_path) or ""


def _summarize_jadx_result(action: str, res: Mapping[str, Any]) -> str:
    if not res.get("ok"):
        return ""
    if action == "load-file":
        if res.get("http_status") == 202 or res.get("ready") is False:
            return "warming"
        ident = res.get("apk_identity")
        pkg = res.get("package_name") or (ident.get("apk_package") if isinstance(ident, Mapping) else None)
        return pkg.strip() if isinstance(pkg, str) and pkg.strip() else "loaded"
    parts: list[str] = []
    if hit := next((f"{len(v)} {k}" for k in _SUMMARY_LIST_KEYS if isinstance(v := res.get(k), list)), None):
        parts.append(hit)
    elif cnt := next((f"{v} items" for k in ("total", "count") if isinstance(v := res.get(k), int) and not isinstance(v, bool)), None):
        parts.append(cnt)
    if txt := next((f"{len(v)} chars" for k in ("code", "source", "smali", "content", "xml") if isinstance(v := res.get(k), str) and v), None):
        parts.append(txt)
    if not parts and isinstance(wu := res.get("warmup_status") or res.get("phase"), str) and wu.strip():
        parts.append(wu.strip())
    if not parts and isinstance(res.get("http_status"), int):
        parts.append(f"HTTP {res['http_status']}")
    return " · ".join(parts[:2])


__all__ = [
    "DEFAULT_BACKGROUND_LOAD_MAX_WAIT_SECONDS", "DEFAULT_FILES_MOUNT",
    "DEFAULT_HEALTH_TIMEOUT_SECONDS", "DEFAULT_LOAD_WAIT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS", "DEFAULT_WARMING_RETRY_AFTER_SECONDS",
    "DEFAULT_WARMING_RETRY_MAX_SECONDS",
    "JadxError", "JadxInstanceError", "JadxInstanceSlot",
    "JadxPlugin", "JadxPluginConfig", "JadxUnavailableError",
    "MAX_TIMEOUT_SECONDS", "run_coro_on_jadx_loop",
]
