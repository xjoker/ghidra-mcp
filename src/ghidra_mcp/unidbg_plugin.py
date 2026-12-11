"""可选 `unidbg-sidecar` 隔离仿真池客户端插件（UDS / HTTP 双模、熔断、毒样本隔离、声明式规则库）。

设计要点：
- 默认关闭：必须同时显式开启 `GHIDRA_MCP_UNIDBG_ENABLED=true` 且配置
  `GHIDRA_MCP_UNIDBG_SOCKET_DIR` 或 `GHIDRA_MCP_UNIDBG_URL` 才会启用。
- UDS 自动发现：扫描 `GHIDRA_MCP_UNIDBG_SOCKET_DIR/*.sock`，按 worker 独立维护
  busy 标志与断路器（仅传输层 / 5xx 连续失败 2 次熔断 60s -> half-open 试探；
  样本级 fault / missing_jni / timeout 绝不触发断路器）。
- 毒样本隔离：同一 `sha256` 连续触发 2 次 worker 崩溃/段错误，隔离 1 小时并返回结构化裁决。
- 声明式 JSON 规则库：按 `sha256` 或 `package_name` 持久化 JNI/syscall/文件 stub 规则，
  零 Java 代码生成。
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import json
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

import httpx

from .tools.navigation import ToolInputError

_LOGGER = logging.getLogger(__name__)

DEFAULT_FILES_MOUNT = "/files"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 120.0
DEFAULT_QUEUE_WAIT_SECONDS = 10.0
DEFAULT_BREAKER_THRESHOLD = 2
DEFAULT_BREAKER_COOLDOWN_SECONDS = 60.0
DEFAULT_QUARANTINE_CRASH_THRESHOLD = 2
DEFAULT_QUARANTINE_SECONDS = 3600.0

_SAFE_RULE_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CRASH_STATUSES = frozenset({"crash", "segfault", "sigsegv", "worker_crash", "oom"})
_SAMPLE_FAULT_STATUSES = frozenset(
    {"fault", "sample_fault", "missing_jni", "timeout", "unimplemented_jni", "jni_error", "error"}
)


class UnidbgError(RuntimeError):
    """unidbg sidecar 调用错误基类。"""


class UnidbgUnavailableError(UnidbgError):
    """所有 worker 均忙碌、熔断或未发现可用 worker。"""


class UnidbgWorkerError(UnidbgError):
    """worker 传输层故障、崩溃或返回 5xx 错误。"""


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _env_float(
    name: str,
    default: float,
    *,
    minimum: float = 0.1,
    maximum: float | None = None,
) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        value = default
    else:
        try:
            value = float(raw.strip())
        except ValueError:
            value = default
    if value < minimum:
        value = default
    if maximum is not None and value > maximum:
        value = maximum
    return value


def _build_httpx_timeout(eff_timeout: float) -> httpx.Timeout:
    capped = max(0.5, min(float(eff_timeout), MAX_TIMEOUT_SECONDS))
    return httpx.Timeout(
        connect=min(5.0, capped),
        read=capped,
        write=min(10.0, capped),
        pool=min(5.0, capped),
    )


def _normalize_rule_key(key: str) -> str:
    value = str(key or "").strip()
    if not value or ".." in value or "/" in value or "\\" in value or not _SAFE_RULE_KEY_RE.match(value):
        raise ToolInputError(
            f"规则 key '{value}' 非法，仅允许 1..128 位字母、数字、点、下划线与连字符且不能包含 '..'"
        )
    return value


def _normalize_sha256(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    return cleaned or None


def _deep_merge_dict(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base)
    for k, v in override.items():
        existing = merged.get(k)
        if isinstance(existing, Mapping) and isinstance(v, Mapping):
            merged[k] = _deep_merge_dict(existing, v)
        else:
            merged[k] = v
    return merged


@dataclass(frozen=True, slots=True)
class UnidbgPluginConfig:
    """unidbg sidecar 插件配置；默认关闭，需显式开启并指定 UDS 目录或 HTTP URL。"""

    enabled: bool = False
    socket_dir: Path | None = None
    url: str | None = None
    files_mount: str = DEFAULT_FILES_MOUNT
    outbox_dir: Path | None = None
    rules_dir: Path | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    queue_wait_seconds: float = DEFAULT_QUEUE_WAIT_SECONDS

    @property
    def mode(self) -> str:
        if self.socket_dir is not None:
            return "uds"
        if self.url:
            return "http"
        return "disabled"

    @classmethod
    def from_env(cls) -> UnidbgPluginConfig:
        socket_raw = (os.environ.get("GHIDRA_MCP_UNIDBG_SOCKET_DIR") or "").strip()
        socket_dir = Path(socket_raw).expanduser() if socket_raw else None
        url_raw = (os.environ.get("GHIDRA_MCP_UNIDBG_URL") or "").strip().rstrip("/")
        url = url_raw or None
        explicitly_enabled = _env_bool("GHIDRA_MCP_UNIDBG_ENABLED", False)
        enabled = explicitly_enabled and (socket_dir is not None or bool(url))

        files_mount = (
            os.environ.get("GHIDRA_MCP_UNIDBG_FILES_MOUNT") or DEFAULT_FILES_MOUNT
        ).strip() or DEFAULT_FILES_MOUNT
        outbox_raw = (os.environ.get("GHIDRA_MCP_UNIDBG_OUTBOX") or "").strip()
        outbox_dir = Path(outbox_raw).expanduser() if outbox_raw else None
        rules_raw = (os.environ.get("GHIDRA_MCP_UNIDBG_RULES_DIR") or "").strip()
        rules_dir = Path(rules_raw).expanduser() if rules_raw else None

        timeout_seconds = _env_float(
            "GHIDRA_MCP_UNIDBG_TIMEOUT_SECONDS",
            DEFAULT_TIMEOUT_SECONDS,
            minimum=0.5,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        queue_wait_seconds = _env_float(
            "GHIDRA_MCP_UNIDBG_QUEUE_WAIT_SECONDS",
            DEFAULT_QUEUE_WAIT_SECONDS,
            minimum=0.1,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        return cls(
            enabled=enabled,
            socket_dir=socket_dir,
            url=url,
            files_mount=files_mount,
            outbox_dir=outbox_dir,
            rules_dir=rules_dir,
            timeout_seconds=timeout_seconds,
            queue_wait_seconds=queue_wait_seconds,
        )


class WorkerCircuitBreaker:
    """单 worker 断路器：连续 2 次传输/5xx 失败熔断 60s，到期进入 half-open 试探。"""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_BREAKER_THRESHOLD,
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
        if self._state == "open":
            elapsed = self._clock() - self._opened_at
            if elapsed >= self.cooldown_seconds:
                self._state = "half_open"
                return 0.0
            return round(max(0.0, self.cooldown_seconds - elapsed), 2)
        return 0.0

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
            self._consecutive_failures = 0
            self._state = "closed"
            self._opened_at = 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "half_open" or self._consecutive_failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = self._clock()

    def status(self) -> dict[str, Any]:
        with self._lock:
            remaining = self._refresh_locked()
            return {
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "cooldown_remaining_seconds": remaining,
            }


@dataclass(slots=True)
class _QuarantineEntry:
    crash_count: int = 0
    quarantined_until: float = 0.0
    last_reason: str = ""


class PoisonSampleQuarantine:
    """毒样本隔离器：同一 sha256 连续触发 2 次 worker 崩溃/段错误，隔离 1 小时。"""

    def __init__(
        self,
        *,
        crash_threshold: int = DEFAULT_QUARANTINE_CRASH_THRESHOLD,
        quarantine_seconds: float = DEFAULT_QUARANTINE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.crash_threshold = max(1, int(crash_threshold))
        self.quarantine_seconds = max(1.0, float(quarantine_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _QuarantineEntry] = {}

    def _prune_expired_locked(self, now: float) -> None:
        expired = [
            key
            for key, entry in self._entries.items()
            if entry.quarantined_until > 0.0 and now >= entry.quarantined_until
        ]
        for key in expired:
            del self._entries[key]

    def check(self, sha256: str | None) -> dict[str, Any] | None:
        norm = _normalize_sha256(sha256)
        if not norm:
            return None
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            entry = self._entries.get(norm)
            if entry is None or entry.quarantined_until <= now:
                return None
            remaining = round(entry.quarantined_until - now, 2)
            return {
                "ok": False,
                "status": "quarantined",
                "quarantined": True,
                "sha256": norm,
                "reason": "poison_sample_quarantined",
                "crash_count": entry.crash_count,
                "last_crash_reason": entry.last_reason,
                "quarantine_remaining_seconds": remaining,
                "message": "该样本已连续触发多次 worker 崩溃/段错误，已自动隔离 1 小时以保护仿真池",
            }

    def record_crash(self, sha256: str | None, *, reason: str = "worker_crash") -> dict[str, Any] | None:
        norm = _normalize_sha256(sha256)
        if not norm:
            return None
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            entry = self._entries.get(norm)
            if entry is None:
                entry = _QuarantineEntry()
                self._entries[norm] = entry
            entry.crash_count += 1
            entry.last_reason = reason
            if entry.crash_count >= self.crash_threshold:
                entry.quarantined_until = now + self.quarantine_seconds
                return {
                    "quarantined": True,
                    "sha256": norm,
                    "crash_count": entry.crash_count,
                    "quarantine_remaining_seconds": round(self.quarantine_seconds, 2),
                }
            return {
                "quarantined": False,
                "sha256": norm,
                "crash_count": entry.crash_count,
                "crash_threshold": self.crash_threshold,
            }

    def active_count(self) -> int:
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            return sum(1 for entry in self._entries.values() if entry.quarantined_until > now)

    def list_quarantined(self) -> list[dict[str, Any]]:
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            out: list[dict[str, Any]] = []
            for key, entry in self._entries.items():
                if entry.quarantined_until > now:
                    out.append(
                        {
                            "sha256": key,
                            "crash_count": entry.crash_count,
                            "last_crash_reason": entry.last_reason,
                            "quarantine_remaining_seconds": round(entry.quarantined_until - now, 2),
                        }
                    )
            return out

    def clear(self, sha256: str | None = None) -> None:
        with self._lock:
            if sha256 is None:
                self._entries.clear()
            else:
                norm = _normalize_sha256(sha256)
                if norm:
                    self._entries.pop(norm, None)


class DeclarativeRuleStore:
    """声明式 JSON 规则持久化存储（按 sha256 或 package_name 索引，零 Java 代码生成）。"""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir
        self._lock = threading.RLock()
        self._memory: dict[str, dict[str, Any]] = {}

    def _rule_path(self, key: str) -> Path | None:
        if self.rules_dir is None:
            return None
        safe_key = _normalize_rule_key(key)
        return self.rules_dir / f"{safe_key}.json"

    def load_rules(self, key: str) -> dict[str, Any]:
        safe_key = _normalize_rule_key(key)
        with self._lock:
            path = self._rule_path(safe_key)
            if path is not None:
                if not path.is_file():
                    return {}
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    _LOGGER.warning("读取 unidbg 规则文件失败 (%s): %s", path, exc)
                    return {}
                return dict(raw) if isinstance(raw, Mapping) else {}
            cached = self._memory.get(safe_key)
            return dict(cached) if cached is not None else {}

    def save_rule(
        self,
        key: str,
        rule: Mapping[str, Any],
        *,
        merge: bool = True,
    ) -> dict[str, Any]:
        safe_key = _normalize_rule_key(key)
        if not isinstance(rule, Mapping):
            raise ToolInputError("rule 必须是 JSON 对象")
        with self._lock:
            current = self.load_rules(safe_key) if merge else {}
            updated = _deep_merge_dict(current, rule)
            path = self._rule_path(safe_key)
            if path is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f"{path.name}.tmp")
                payload = json.dumps(updated, ensure_ascii=False, indent=2)
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, path)
            else:
                self._memory[safe_key] = dict(updated)
            return updated

    def delete_rule(self, key: str) -> bool:
        safe_key = _normalize_rule_key(key)
        with self._lock:
            path = self._rule_path(safe_key)
            if path is not None:
                if path.is_file():
                    path.unlink(missing_ok=True)
                    return True
                return False
            return self._memory.pop(safe_key, None) is not None

    def list_keys(self) -> list[str]:
        with self._lock:
            if self.rules_dir is not None:
                if not self.rules_dir.is_dir():
                    return []
                return sorted(p.stem for p in self.rules_dir.glob("*.json") if p.is_file())
            return sorted(self._memory.keys())


@dataclass(slots=True)
class _WorkerSlot:
    worker_id: str
    base_url: str
    sock_path: Path | None
    breaker: WorkerCircuitBreaker
    busy: bool = False
    client: httpx.AsyncClient | None = field(default=None, repr=False)


def _is_crash_response(payload: Mapping[str, Any]) -> bool:
    for field_name in ("status", "error_type", "error_code", "fault_kind"):
        raw = payload.get(field_name)
        if isinstance(raw, str) and raw.strip().lower() in _CRASH_STATUSES:
            return True
    return bool(payload.get("worker_crashed"))


def _is_sample_fault_response(payload: Mapping[str, Any]) -> bool:
    if payload.get("ok") is False:
        return True
    status = str(payload.get("status") or "").strip().lower()
    return status in _SAMPLE_FAULT_STATUSES


class UnidbgPlugin:
    """unidbg 隔离 worker 池路由器：UDS 自动发现 + HTTP 回退 + 单节点熔断 + 毒样本隔离。"""

    def __init__(
        self,
        config: UnidbgPluginConfig,
        *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD,
        breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        quarantine_crash_threshold: int = DEFAULT_QUARANTINE_CRASH_THRESHOLD,
        quarantine_seconds: float = DEFAULT_QUARANTINE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._breaker_threshold = max(1, int(breaker_threshold))
        self._breaker_cooldown_seconds = max(0.05, float(breaker_cooldown_seconds))
        self._clock = clock
        self.quarantine = PoisonSampleQuarantine(
            crash_threshold=quarantine_crash_threshold,
            quarantine_seconds=quarantine_seconds,
            clock=clock,
        )
        self.rule_store = DeclarativeRuleStore(config.rules_dir)
        self._lock = threading.Lock()
        self._workers: dict[str, _WorkerSlot] = {}
        self._rr_index = 0
        self._total_jobs = 0
        self._failed_jobs = 0
        self._total_latency_ms = 0.0
        self._completed_latency_samples = 0
        if self.config.enabled:
            self.discover_workers()

    def _make_breaker(self) -> WorkerCircuitBreaker:
        return WorkerCircuitBreaker(
            failure_threshold=self._breaker_threshold,
            cooldown_seconds=self._breaker_cooldown_seconds,
            clock=self._clock,
        )

    def discover_workers(self) -> list[_WorkerSlot]:
        """自动发现 UDS worker 套接字或登记 HTTP 路由节点。"""

        if not self.config.enabled:
            return []
        with self._lock:
            if self.config.socket_dir is not None:
                found: dict[str, Path] = {}
                if self.config.socket_dir.is_dir():
                    for sock in sorted(self.config.socket_dir.glob("*.sock")):
                        found[sock.stem] = sock
                for worker_id, sock_path in found.items():
                    if worker_id not in self._workers:
                        self._workers[worker_id] = _WorkerSlot(
                            worker_id=worker_id,
                            base_url="http://unidbg-worker",
                            sock_path=sock_path,
                            breaker=self._make_breaker(),
                        )
                stale = [
                    wid
                    for wid, slot in self._workers.items()
                    if wid not in found and not slot.busy
                ]
                for wid in stale:
                    self._workers.pop(wid, None)
            elif self.config.url:
                wid = "http-router"
                if wid not in self._workers:
                    self._workers[wid] = _WorkerSlot(
                        worker_id=wid,
                        base_url=self.config.url,
                        sock_path=None,
                        breaker=self._make_breaker(),
                    )
            return list(self._workers.values())

    def _build_client(self, slot: _WorkerSlot, timeout_seconds: float) -> httpx.AsyncClient:
        timeout = _build_httpx_timeout(timeout_seconds)
        if slot.sock_path is not None:
            transport = httpx.AsyncHTTPTransport(uds=str(slot.sock_path))
            return httpx.AsyncClient(
                transport=transport,
                base_url=slot.base_url,
                timeout=timeout,
            )
        return httpx.AsyncClient(base_url=slot.base_url, timeout=timeout)

    async def _acquire_worker(
        self,
        *,
        exclude: set[str],
        wait_seconds: float,
    ) -> _WorkerSlot:
        deadline = time.monotonic() + max(0.05, float(wait_seconds))
        while True:
            self.discover_workers()
            with self._lock:
                slots = list(self._workers.values())
                count = len(slots)
                if count > 0:
                    start = self._rr_index % count
                    ordered = slots[start:] + slots[:start]
                    for idx, slot in enumerate(ordered):
                        if slot.worker_id in exclude or slot.busy:
                            continue
                        if not slot.breaker.allow_request():
                            continue
                        slot.busy = True
                        self._rr_index = (start + idx + 1) % count
                        return slot
            if time.monotonic() >= deadline:
                raise UnidbgUnavailableError(
                    "当前无可用 unidbg worker（全部忙碌、断路器熔断或未发现 *.sock）"
                )
            await asyncio.sleep(0.02)

    def _release_worker(self, slot: _WorkerSlot) -> None:
        with self._lock:
            slot.busy = False

    def _record_job_metrics(self, *, elapsed_ms: float, failed: bool) -> None:
        with self._lock:
            self._total_jobs += 1
            if failed:
                self._failed_jobs += 1
            self._total_latency_ms += max(0.0, elapsed_ms)
            self._completed_latency_samples += 1

    def load_rules(self, key: str) -> dict[str, Any]:
        return self.rule_store.load_rules(key)

    def save_rule(
        self,
        key: str,
        rule: Mapping[str, Any],
        *,
        merge: bool = True,
    ) -> dict[str, Any]:
        return self.rule_store.save_rule(key, rule, merge=merge)

    def delete_rule(self, key: str) -> bool:
        return self.rule_store.delete_rule(key)

    def list_rules(self) -> list[str]:
        return self.rule_store.list_keys()

    def _merge_rules_into_spec(
        self,
        spec: Mapping[str, Any],
        *,
        sha256: str | None,
        package_name: str | None,
    ) -> dict[str, Any]:
        merged_rules: dict[str, Any] = {}
        if package_name:
            try:
                pkg_rules = self.rule_store.load_rules(package_name)
                if pkg_rules:
                    merged_rules = _deep_merge_dict(merged_rules, pkg_rules)
            except ToolInputError:
                pass
        if sha256:
            try:
                sha_rules = self.rule_store.load_rules(sha256)
                if sha_rules:
                    merged_rules = _deep_merge_dict(merged_rules, sha_rules)
            except ToolInputError:
                pass
        inline_rules = spec.get("rules")
        if isinstance(inline_rules, Mapping) and inline_rules:
            merged_rules = _deep_merge_dict(merged_rules, inline_rules)

        payload = dict(spec)
        if merged_rules:
            payload["rules"] = merged_rules
        return payload

    async def execute_job(
        self,
        spec: Mapping[str, Any],
        *,
        sha256: str | None = None,
        package_name: str | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """向空闲且健康的 unidbg worker 派发单次仿真作业（锁外异步执行）。"""

        if not self.config.enabled:
            raise ToolInputError(
                "unidbg 插件未启用（需设置 GHIDRA_MCP_UNIDBG_ENABLED=true 并配置 SOCKET_DIR 或 URL）"
            )

        norm_sha = _normalize_sha256(sha256)
        quarantined = self.quarantine.check(norm_sha)
        if quarantined is not None:
            return quarantined

        eff_timeout = (
            self.config.timeout_seconds
            if timeout_seconds is None
            else max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        )
        payload = self._merge_rules_into_spec(spec, sha256=norm_sha, package_name=package_name)
        limits = dict(payload.get("limits")) if isinstance(payload.get("limits"), Mapping) else {}
        limits.setdefault("timeout_ms", int(eff_timeout * 1000))
        payload["limits"] = limits

        started = self._clock()
        exclude: set[str] = set()
        last_error: Exception | None = None
        max_attempts = 2

        for _attempt in range(max_attempts):
            try:
                slot = await self._acquire_worker(
                    exclude=exclude,
                    wait_seconds=self.config.queue_wait_seconds if _attempt == 0 else 0.05,
                )
            except UnidbgUnavailableError:
                if last_error is not None:
                    break
                raise
            try:
                async with self._build_client(slot, eff_timeout) as client:
                    response = await client.post("/v1/jobs", json=payload)
            except httpx.ReadTimeout:
                # 样本级执行超时：不触发断路器！
                elapsed_ms = (self._clock() - started) * 1000.0
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                return {
                    "ok": False,
                    "status": "timeout",
                    "worker_id": slot.worker_id,
                    "reason": "emulation_timeout",
                    "timeout_seconds": eff_timeout,
                    "latency_ms": round(elapsed_ms, 2),
                }
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError) as exc:
                # worker 在执行中途崩溃/断连：触发断路器并计入毒样本崩溃计数
                slot.breaker.record_failure()
                exclude.add(slot.worker_id)
                _LOGGER.warning("unidbg worker %s 执行中途断连/崩溃: %s", slot.worker_id, exc)
                crash_info = self.quarantine.record_crash(norm_sha, reason=type(exc).__name__)
                elapsed_ms = (self._clock() - started) * 1000.0
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                if crash_info and crash_info.get("quarantined"):
                    verdict = self.quarantine.check(norm_sha)
                    if verdict is not None:
                        return verdict
                last_error = UnidbgWorkerError(f"unidbg worker 执行中途崩溃或断连：{type(exc).__name__}")
                continue
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, OSError) as exc:
                # 传输层连接失败：触发断路器，但不归咎样本
                slot.breaker.record_failure()
                exclude.add(slot.worker_id)
                _LOGGER.warning("unidbg worker %s 连接失败: %s", slot.worker_id, exc)
                last_error = UnidbgWorkerError(f"unidbg worker 连接失败：{type(exc).__name__}")
                continue
            finally:
                self._release_worker(slot)

            if response.status_code == 429:
                exclude.add(slot.worker_id)
                last_error = UnidbgUnavailableError("unidbg worker 当前繁忙（HTTP 429）")
                continue

            if response.status_code >= 500:
                slot.breaker.record_failure()
                exclude.add(slot.worker_id)
                _LOGGER.warning("unidbg worker %s 返回 HTTP %d", slot.worker_id, response.status_code)
                last_error = UnidbgWorkerError(f"unidbg worker 返回服务端错误 HTTP {response.status_code}")
                continue

            # 非 5xx、非传输层错误：worker 本身健康
            slot.breaker.record_success()
            elapsed_ms = (self._clock() - started) * 1000.0

            if response.status_code >= 400:
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                return {
                    "ok": False,
                    "status": "client_error",
                    "http_status": response.status_code,
                    "worker_id": slot.worker_id,
                    "error": response.text[:300],
                    "latency_ms": round(elapsed_ms, 2),
                }

            try:
                data = response.json()
            except ValueError as exc:
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                raise UnidbgWorkerError("unidbg worker 返回非 JSON 响应") from exc

            if not isinstance(data, dict):
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                raise UnidbgWorkerError("unidbg worker 响应顶层必须是 JSON 对象")

            result = dict(data)
            result.setdefault("worker_id", slot.worker_id)
            result.setdefault("latency_ms", round(elapsed_ms, 2))

            if _is_crash_response(result):
                crash_info = self.quarantine.record_crash(
                    norm_sha,
                    reason=str(result.get("status") or result.get("error_type") or "worker_crash"),
                )
                self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
                if crash_info is not None:
                    result["quarantine_status"] = crash_info
                result.setdefault("ok", False)
                return result

            is_fault = _is_sample_fault_response(result)
            self._record_job_metrics(elapsed_ms=elapsed_ms, failed=is_fault)
            result.setdefault("ok", not is_fault)
            return result

        elapsed_ms = (self._clock() - started) * 1000.0
        self._record_job_metrics(elapsed_ms=elapsed_ms, failed=True)
        if last_error is not None:
            raise last_error
        raise UnidbgUnavailableError("当前无可用 unidbg worker")

    async def health_check(self, *, timeout_seconds: float = 3.0) -> dict[str, Any]:
        """并发探测已发现 worker 的 /health 端点并汇总池状态。"""

        slots = self.discover_workers()
        results: list[dict[str, Any]] = []

        async def _probe(slot: _WorkerSlot) -> dict[str, Any]:
            info: dict[str, Any] = {
                "worker_id": slot.worker_id,
                "busy": slot.busy,
                "breaker": slot.breaker.status(),
            }
            if not slot.breaker.allow_request():
                info["healthy"] = False
                info["reason"] = "circuit_breaker_open"
                return info
            try:
                async with self._build_client(slot, timeout_seconds) as client:
                    resp = await client.get("/health")
                info["http_status"] = resp.status_code
                info["healthy"] = resp.status_code == 200
                if resp.status_code == 200:
                    try:
                        body = resp.json()
                        if isinstance(body, dict):
                            info["detail"] = body
                    except ValueError:
                        pass
            except Exception as exc:
                info["healthy"] = False
                info["reason"] = type(exc).__name__
            return info

        if slots:
            results = list(await asyncio.gather(*(_probe(slot) for slot in slots)))
        return {
            "stats": self.stats(),
            "workers": results,
            "quarantined": self.quarantine.list_quarantined(),
        }

    def stats(self) -> dict[str, Any]:
        """返回供实时 WebUI 仪表盘与状态查询消费的无锁/低开销快照。"""

        if self.config.enabled:
            self.discover_workers()
        with self._lock:
            slots = list(self._workers.values())
            total_jobs = self._total_jobs
            failed_jobs = self._failed_jobs
            samples = self._completed_latency_samples
            avg_latency_ms = round(self._total_latency_ms / samples, 2) if samples > 0 else 0.0

        workers_total = len(slots)
        workers_busy = sum(1 for s in slots if s.busy)
        workers_open_breaker = sum(1 for s in slots if s.breaker.state == "open")
        workers_healthy = max(0, workers_total - workers_open_breaker)
        return {
            "enabled": self.config.enabled,
            "mode": self.config.mode if self.config.enabled else "disabled",
            "workers_total": workers_total,
            "workers_healthy": workers_healthy,
            "workers_busy": workers_busy,
            "workers_open_breaker": workers_open_breaker,
            "quarantined_samples": self.quarantine.active_count(),
            "total_jobs": total_jobs,
            "failed_jobs": failed_jobs,
            "avg_latency_ms": avg_latency_ms,
        }

    def status_summary(self) -> dict[str, Any]:
        return self.stats()
