"""可选 `unidbg-sidecar` 隔离仿真池客户端插件（UDS/HTTP 双模、熔断、毒样本隔离、声明式规则库）。"""
from __future__ import annotations
import asyncio
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
import copy
from dataclasses import dataclass, field
import hashlib
import inspect
import json
import logging
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, ClassVar
import httpx
from ._uds_pool import (
    DEFAULT_BREAKER_COOLDOWN_SECONDS, DEFAULT_BREAKER_THRESHOLD, DEFAULT_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_QUEUE_WAIT_SECONDS, DEFAULT_TIMEOUT_SECONDS, OwnerEventLoop, WorkerCircuitBreaker,
    _running_loop, env_bool as _env_bool, env_float as _env_float, first_list_count,
    is_trusted_uds_socket_path, schedule_close_async_client,
)
from .audit_log import record_sidecar_audit
from .plugin_activity import compact_basename, get_plugin_activity_tracker
from .tools.navigation import ToolInputError

_LOGGER = logging.getLogger(__name__)
DEFAULT_FILES_MOUNT, MAX_TIMEOUT_SECONDS = "/files", 120.0
DEFAULT_QUARANTINE_CRASH_THRESHOLD, DEFAULT_QUARANTINE_SECONDS = 2, 3600.0
DEFAULT_CACHE_TTL_SECONDS, DEFAULT_CACHE_MAX_ENTRIES, CLIENT_TIMEOUT_MARGIN_SECONDS = 60.0, 128, 5.0
DEFAULT_TIMEOUT_COOLDOWN_SECONDS, DEFAULT_ZOMBIE_PROBE_TIMEOUT_SECONDS = 5.0, 1.0
DEGRADED_REASON_BACKEND_FALLBACK = "backend_fallback_dynarmic_to_unicorn2"
_SAFE_RULE_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CRASH_STATUSES = frozenset({"crash", "segfault", "sigsegv", "worker_crash", "oom"})
_INFRA_FAULT_STATUSES = frozenset({"infra_fault", "files_mount_mismatch"})
_SAMPLE_FAULT_STATUSES = frozenset({"fault", "sample_fault", "jni_fault", "init_insn_limit", "insn_limit", "missing_jni", "timeout", "unimplemented_jni", "jni_error", "error"})
_IDEMPOTENT_CACHE_ACTIONS = frozenset({"unpack", "resolve_indirect"})
_CACHE_KEY_EXCLUDED = frozenset({"action", "target", "arch", "platform", "profile", "entry", "rules", "limits"})
_CRASH_ERRORS = (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)
_CONN_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, OSError)
_OWNER = OwnerEventLoop(thread_name="unidbg-plugin-owner-loop", label="Unidbg")
_hop_to_owner_loop = _OWNER.hop
run_coro_on_unidbg_loop = _OWNER.run_sync

class UnidbgError(RuntimeError):
    """unidbg sidecar 调用错误基类。"""
    def __init__(self, message: str = "", *, worker_id: str | None = None) -> None:
        super().__init__(message)
        self.worker_id = worker_id
class UnidbgUnavailableError(UnidbgError):
    """所有 worker 均忙碌、熔断或未发现可用 worker。"""
class UnidbgWorkerError(UnidbgError):
    """worker 传输层故障、崩溃或返回 5xx 错误。"""
def requested_or_auto_dynarmic(payload: Mapping[str, Any]) -> bool:
    backend = str(payload.get("backend") or "").strip().lower()
    if backend == "dynarmic":
        return True
    if backend not in {"", "auto"} or str(payload.get("action") or "").strip().lower() in {"trace", "resolve_indirect", "coverage_probe"}:
        return False
    if isinstance(limits := payload.get("limits"), Mapping):
        for k in ("max_insns", "max_instructions", "init_max_insns", "init_max_instructions"):
            try:
                if limits.get(k) is not None and int(limits[k]) > 0:
                    return False
            except (TypeError, ValueError):
                pass
    return True
def annotate_backend_fallback_degraded(payload: Mapping[str, Any], result: dict[str, Any], *, used_unicorn2_fallback: bool = False) -> dict[str, Any]:
    raw_fb = result.get("backend_fallback")
    fb_hit = isinstance(raw_fb, Mapping) and str(raw_fb.get("from") or "").strip().lower() == "dynarmic" and str(raw_fb.get("to") or "").strip().lower() == "unicorn2"
    implicit_fb = requested_or_auto_dynarmic(payload) and str(result.get("actual_backend") or result.get("backend") or "").strip().lower() == "unicorn2"
    if used_unicorn2_fallback or fb_hit or implicit_fb:
        result["degraded"], result["degraded_reason"] = True, DEGRADED_REASON_BACKEND_FALLBACK
        if not isinstance(raw_fb, Mapping) and (used_unicorn2_fallback or implicit_fb):
            result["backend_fallback"] = {"from": "dynarmic", "to": "unicorn2", "reason": "worker_crash" if used_unicorn2_fallback else "sidecar_fallback"}
    return result
def _build_httpx_timeout(eff_timeout: float, *, read_margin: float = 0.0) -> httpx.Timeout:
    c = max(0.5, min(float(eff_timeout), MAX_TIMEOUT_SECONDS))
    return httpx.Timeout(connect=min(5.0, c), read=c + max(0.0, float(read_margin)), write=min(10.0, c), pool=min(5.0, c))
def _normalize_rule_key(key: str) -> str:
    value = str(key or "").strip()
    if not value or ".." in value or "/" in value or "\\" in value or not _SAFE_RULE_KEY_RE.match(value):
        raise ToolInputError(f"规则 key '{value}' 非法，仅允许 1..128 位字母、数字、点、下划线与连字符且不能包含 '..'")
    return value
def _normalize_sha256(raw: str | None) -> str | None: return (raw.strip().lower() or None) if isinstance(raw, str) else None
def _deep_merge_dict(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for k, v in override.items():
        merged[k] = _deep_merge_dict(ex, v) if isinstance(ex := merged.get(k), Mapping) and isinstance(v, Mapping) else v
    return merged
def _opt_path(env_key: str) -> Path | None:
    return Path(raw).expanduser() if (raw := (os.environ.get(env_key) or "").strip()) else None

@dataclass(frozen=True, slots=True)
class UnidbgPluginConfig:
    enabled: bool = False
    socket_dir: Path | None = None
    url: str | None = None
    files_mount: str = DEFAULT_FILES_MOUNT
    outbox_dir: Path | None = None
    rules_dir: Path | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    queue_wait_seconds: float = DEFAULT_QUEUE_WAIT_SECONDS
    @property
    def mode(self) -> str: return "uds" if self.socket_dir is not None else ("http" if self.url else "disabled")
    @classmethod
    def from_env(cls) -> UnidbgPluginConfig:
        sock, url = _opt_path("GHIDRA_MCP_UNIDBG_SOCKET_DIR"), (os.environ.get("GHIDRA_MCP_UNIDBG_URL") or "").strip().rstrip("/") or None
        return cls(
            enabled=_env_bool("GHIDRA_MCP_UNIDBG_ENABLED", False) and (sock is not None or bool(url)),
            socket_dir=sock, url=url,
            files_mount=(os.environ.get("GHIDRA_MCP_UNIDBG_FILES_MOUNT") or DEFAULT_FILES_MOUNT).strip() or DEFAULT_FILES_MOUNT,
            outbox_dir=_opt_path("GHIDRA_MCP_UNIDBG_OUTBOX"), rules_dir=_opt_path("GHIDRA_MCP_UNIDBG_RULES_DIR"),
            timeout_seconds=_env_float("GHIDRA_MCP_UNIDBG_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, minimum=0.5, maximum=MAX_TIMEOUT_SECONDS),
            queue_wait_seconds=_env_float("GHIDRA_MCP_UNIDBG_QUEUE_WAIT_SECONDS", DEFAULT_QUEUE_WAIT_SECONDS, minimum=0.1, maximum=MAX_TIMEOUT_SECONDS),
        )

@dataclass(slots=True)
class _QuarantineEntry:
    crash_count: int = 0
    quarantined_until: float = 0.0
    last_crash_at: float = 0.0
    last_reason: str = ""

class PoisonSampleQuarantine:
    """毒样本隔离器：同一 sha256 连续触发 2 次确认崩溃/段错误，隔离 1 小时。"""
    def __init__(self, *, crash_threshold: int = DEFAULT_QUARANTINE_CRASH_THRESHOLD, quarantine_seconds: float = DEFAULT_QUARANTINE_SECONDS, crash_window_seconds: float | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.crash_threshold, self.quarantine_seconds = max(1, int(crash_threshold)), max(1.0, float(quarantine_seconds))
        self.crash_window_seconds = max(1.0, float(crash_window_seconds)) if crash_window_seconds is not None else self.quarantine_seconds
        self._clock, self._lock, self._entries = clock, threading.Lock(), {}
    def _prune_locked(self) -> float:
        now = self._clock()
        for key in [k for k, e in self._entries.items() if (e.quarantined_until > 0.0 and now >= e.quarantined_until) or (e.quarantined_until <= 0.0 and e.last_crash_at > 0.0 and (now - e.last_crash_at) >= self.crash_window_seconds)]:
            del self._entries[key]
        return now
    def check(self, sha256: str | None) -> dict[str, Any] | None:
        if not (norm := _normalize_sha256(sha256)):
            return None
        with self._lock:
            now = self._prune_locked()
            if (e := self._entries.get(norm)) is None or e.quarantined_until <= now:
                return None
            msg = "该样本已连续触发多次 worker 崩溃/段错误，已自动隔离 1 小时以保护仿真池"
            return {
                "ok": False, "status": "quarantined", "quarantined": True, "sha256": norm,
                "reason": "poison_sample_quarantined", "error": f"poison_sample_quarantined: {msg}",
                "crash_count": e.crash_count, "last_crash_reason": e.last_reason,
                "quarantine_remaining_seconds": round(e.quarantined_until - now, 2),
                "message": msg,
            }
    def record_success(self, sha256: str | None) -> None:
        if norm := _normalize_sha256(sha256):
            with self._lock:
                now = self._prune_locked()
                if (e := self._entries.get(norm)) is not None and e.quarantined_until <= now:
                    self._entries.pop(norm, None)
    def record_crash(self, sha256: str | None, *, reason: str = "worker_crash") -> dict[str, Any] | None:
        if not (norm := _normalize_sha256(sha256)):
            return None
        with self._lock:
            now = self._prune_locked()
            e = self._entries.setdefault(norm, _QuarantineEntry())
            e.crash_count, e.last_crash_at, e.last_reason = e.crash_count + 1, now, reason
            if e.crash_count >= self.crash_threshold:
                e.quarantined_until = now + self.quarantine_seconds
                return {"quarantined": True, "sha256": norm, "crash_count": e.crash_count, "quarantine_remaining_seconds": round(self.quarantine_seconds, 2)}
            return {"quarantined": False, "sha256": norm, "crash_count": e.crash_count, "crash_threshold": self.crash_threshold}
    def active_count(self) -> int:
        with self._lock:
            now = self._prune_locked()
            return sum(1 for e in self._entries.values() if e.quarantined_until > now)
    def list_quarantined(self) -> list[dict[str, Any]]:
        with self._lock:
            now = self._prune_locked()
            return [{"sha256": k, "crash_count": e.crash_count, "last_crash_reason": e.last_reason, "quarantine_remaining_seconds": round(e.quarantined_until - now, 2)} for k, e in self._entries.items() if e.quarantined_until > now]
    def unquarantine(self, sha256: str | None = None) -> int:
        with self._lock:
            if sha256 is None:
                n = len(self._entries)
                self._entries.clear()
                return n
            norm = _normalize_sha256(sha256)
            return 1 if norm and self._entries.pop(norm, None) is not None else 0
    def clear(self, sha256: str | None = None) -> None: self.unquarantine(sha256)

class DeclarativeRuleStore:
    def __init__(self, rules_dir: Path | None = None) -> None: self.rules_dir, self._lock, self._memory = rules_dir, threading.RLock(), {}
    def _rule_path(self, key: str) -> Path | None: return None if self.rules_dir is None else self.rules_dir / f"{_normalize_rule_key(key)}.json"
    def load_rules(self, key: str) -> dict[str, Any]:
        safe = _normalize_rule_key(key)
        with self._lock:
            if (path := self._rule_path(safe)) is None:
                return dict(self._memory.get(safe) or {})
            if not path.is_file():
                return {}
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                _LOGGER.warning("读取 unidbg 规则文件失败 (%s): %s", path, exc)
                return {}
            return dict(raw) if isinstance(raw, Mapping) else {}
    def save_rule(self, key: str, rule: Mapping[str, Any], *, merge: bool = True) -> dict[str, Any]:
        safe = _normalize_rule_key(key)
        if not isinstance(rule, Mapping):
            raise ToolInputError("rule 必须是 JSON 对象")
        with self._lock:
            updated = _deep_merge_dict(self.load_rules(safe) if merge else {}, rule)
            if (path := self._rule_path(safe)) is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f"{path.name}.tmp")
                tmp.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(tmp, path)
            else:
                self._memory[safe] = dict(updated)
            return updated
    def delete_rule(self, key: str) -> bool:
        safe = _normalize_rule_key(key)
        with self._lock:
            if (path := self._rule_path(safe)) is not None:
                if not path.is_file():
                    return False
                path.unlink(missing_ok=True)
                return True
            return self._memory.pop(safe, None) is not None
    def list_keys(self) -> list[str]:
        with self._lock:
            if self.rules_dir is not None:
                return sorted(p.stem for p in self.rules_dir.glob("*.json") if p.is_file()) if self.rules_dir.is_dir() else []
            return sorted(self._memory)

@dataclass(slots=True)
class _WorkerSlot:
    worker_id: str
    base_url: str
    sock_path: Path | None
    breaker: WorkerCircuitBreaker
    busy: bool = False
    last_probe_healthy: bool | None = None
    needs_health_probe: bool = False
    cooldown_until: float = 0.0
    _client: httpx.AsyncClient | None = field(default=None, repr=False)
    _client_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)

@dataclass(slots=True)
class _CacheEntry:
    value: dict[str, Any]
    expires_at: float


_CLEAN_GUEST_FAULT_STATUSES = frozenset({
    "fault", "sample_fault", "jni_fault", "missing_jni",
    "unimplemented_jni", "jni_error", "invalid_request", "init_insn_limit", "insn_limit",
})


def _ensure_nonempty_error_when_failed(res: dict[str, Any]) -> dict[str, Any]:
    if res.get("ok") is False:
        err = res.get("error")
        if not (isinstance(err, str) and err.strip()):
            fallback = (
                res.get("message")
                or res.get("reason")
                or res.get("status")
                or "unidbg_job_failed"
            )
            res["error"] = str(fallback).strip() or "unidbg_job_failed"
    return res


def _is_crash_response(p: Mapping[str, Any]) -> bool:
    return bool(p.get("worker_crashed")) or any(isinstance(v := p.get(k), str) and v.strip().lower() in _CRASH_STATUSES for k in ("status", "error_type", "error_code", "fault_kind"))
def _is_infra_fault_response(p: Mapping[str, Any]) -> bool:
    return bool(p.get("infra_fault")) or str(p.get("status") or "").strip().lower() in _INFRA_FAULT_STATUSES
def _is_sample_fault_response(p: Mapping[str, Any]) -> bool:
    if _is_infra_fault_response(p):
        return False
    return p.get("ok") is False or str(p.get("status") or "").strip().lower() in _SAMPLE_FAULT_STATUSES
def _stable_json_hash(obj: Any) -> str:
    try:
        raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    except TypeError:
        raw = repr(obj)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
def _build_idempotent_cache_key(payload: Mapping[str, Any], *, sha256: str | None) -> tuple[Any, ...] | None:
    action, identity = str(payload.get("action") or "").strip().lower(), sha256 or str(payload.get("target") or "").strip()
    if action not in _IDEMPOTENT_CACHE_ACTIONS or not identity:
        return None
    args_parts = {k: v for k, v in payload.items() if k not in _CACHE_KEY_EXCLUDED}
    return (
        identity, str(payload.get("arch") or "").strip().lower(), str(payload.get("platform") or "").strip().lower(),
        str(payload.get("profile") or "").strip(), action, str(payload.get("entry") or "").strip(),
        _stable_json_hash(args_parts) if args_parts else "", _stable_json_hash(payload["rules"]) if payload.get("rules") else "",
        _stable_json_hash(payload["limits"]) if payload.get("limits") else "", str(payload.get("backend") or "").strip().lower(),
    )
def _format_unidbg_target(payload: Mapping[str, Any]) -> str:
    base = compact_basename(payload.get("so_path") or payload.get("binary_path") or payload.get("target") or payload.get("path"))
    raw_entry = payload.get("entry") or payload.get("symbol") or payload.get("address")
    entry, head = (str(raw_entry).strip() if raw_entry is not None else ""), (base or str(payload.get("arch") or "").strip())
    return f"{head}@{entry}" if head and entry else (head or entry)
def _summarize_unidbg_result(action: str, res: Mapping[str, Any]) -> str:
    del action
    parts: list[str] = []
    if isinstance(ret := res.get("result"), Mapping):
        if ret.get("hex") is not None:
            parts.append(f"ret={ret['hex']}")
        elif isinstance(iv := ret.get("int_value"), int) and not isinstance(iv, bool):
            parts.append(f"ret=0x{iv:x}")
        elif isinstance(sv := ret.get("str_value"), str) and sv:
            parts.append(f"ret={sv[:32]}")
    else:
        raw = res.get("ret") if "ret" in res else res.get("return_value")
        if isinstance(raw, int) and not isinstance(raw, bool):
            parts.append(f"ret=0x{raw:x}")
        elif raw is not None and str(raw).strip():
            parts.append(f"ret={str(raw).strip()[:32]}")
    insns = next((v for k in ("insns", "insn_count", "instructions_executed", "trace_count") if isinstance(v := res.get(k), int) and not isinstance(v, bool)), len(res["trace"]) if isinstance(res.get("trace"), list) else None)
    if insns is not None:
        parts.append(f"{insns} insns")
    for pairs in ((("rows", "rows"), ("results", "rows")), (("registered_natives", "natives"), ("natives", "natives")), (("resolved_targets", "targets"), ("targets", "targets"))):
        if item := first_list_count(res, pairs):
            parts.append(item)
    if item := first_list_count(res, (("dumped_files", "dumps"), ("dumps", "dumps"))):
        parts.append(item)
    elif isinstance(ds := res.get("dump_size"), int) and not isinstance(ds, bool):
        parts.append(f"{ds}B dump")
    hit_blocks = res.get("hit_block_count") if isinstance(res.get("hit_block_count"), int) and not isinstance(res.get("hit_block_count"), bool) else (len(res["hit_block_offsets"]) if isinstance(res.get("hit_block_offsets"), list) else None)
    if hit_blocks is not None:
        parts.append(f"{hit_blocks} blocks")
    if isinstance(rnds := res.get("rounds_executed"), int) and not isinstance(rnds, bool):
        parts.append(f"{rnds} rounds")
    if res.get("degraded"):
        parts.append("unicorn2 fallback")
    return " · ".join(parts)
async def _apply_result_transform(result: dict[str, Any], transform: Callable[[dict[str, Any]], Any] | None) -> dict[str, Any]:
    if transform is None:
        return result
    out = await raw if inspect.isawaitable(raw := transform(result)) else raw
    return out if isinstance(out, dict) else result
def _parse_optional_timeout_ms(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) and val > 0.0 else None
    if isinstance(raw, str) and (text := raw.strip()):
        try:
            val = float(int(text, 0)) if text.lower().startswith("0x") else float(text)
            return val if math.isfinite(val) and val > 0.0 else None
        except ValueError:
            return None
    return None
def _audit_unidbg_job(
    payload: Mapping[str, Any], wall_start: float, *,
    result: Mapping[str, Any] | None = None, exc: BaseException | None = None,
    worker_id: str | None = None,
) -> None:
    op = str(payload.get("action") or "execute_job")
    if exc is not None:
        exc_wid = getattr(exc, "worker_id", None)
        target_wid = (
            (worker_id.strip() if isinstance(worker_id, str) and worker_id.strip() else None)
            or (exc_wid.strip() if isinstance(exc_wid, str) and exc_wid.strip() else None)
            or "pool"
        )
        record_sidecar_audit(engine="unidbg", target=target_wid, operation=op, started_at=wall_start, ended_at=time.time(), request_payload=payload, status="error", error_type=type(exc).__name__, error_message=str(exc))
        return
    assert result is not None
    ok = bool(result.get("ok"))
    target_wid = (
        (worker_id.strip() if isinstance(worker_id, str) and worker_id.strip() else None)
        or (str(result["worker_id"]).strip() if result.get("worker_id") else None)
        or "pool"
    )
    err_msg = result.get("error") if result.get("error") is not None else result.get("message")
    record_sidecar_audit(
        engine="unidbg", target=target_wid, operation=op, started_at=wall_start, ended_at=time.time(),
        request_payload=payload, response_payload=result, status="ok" if ok else "error",
        http_status=result.get("http_status") if isinstance(result.get("http_status"), int) else None,
        error_type=None if ok or result.get("status") is None else str(result["status"]),
        error_message=None if ok or err_msg is None else str(err_msg),
    )

class UnidbgPlugin:
    """unidbg 隔离 worker 池路由器：UDS 自动发现 + HTTP 回退 + 单节点熔断 + 毒样本隔离 + singleflight/TTL 缓存。"""
    owner_loop: ClassVar[OwnerEventLoop] = _OWNER

    def __init__(
        self, config: UnidbgPluginConfig, *,
        breaker_threshold: int = DEFAULT_BREAKER_THRESHOLD, breaker_cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS,
        quarantine_crash_threshold: int = DEFAULT_QUARANTINE_CRASH_THRESHOLD, quarantine_seconds: float = DEFAULT_QUARANTINE_SECONDS,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS, cache_max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
        timeout_cooldown_seconds: float = DEFAULT_TIMEOUT_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        transport_factory: Callable[[_WorkerSlot], httpx.AsyncBaseTransport] | None = None,
        allowed_socket_uids: Iterable[int] | None = None,
    ) -> None:
        self.config, self._clock = config, clock
        self._transport_factory = transport_factory
        self._allowed_socket_uids: set[int] | None = (
            {int(u) for u in allowed_socket_uids} if allowed_socket_uids is not None else None
        )
        self._breaker_threshold, self._breaker_cooldown_seconds = max(1, int(breaker_threshold)), max(0.05, float(breaker_cooldown_seconds))
        self._cache_ttl_seconds, self._cache_max_entries = max(0.0, float(cache_ttl_seconds)), max(0, int(cache_max_entries))
        self._timeout_cooldown_seconds = max(0.0, float(timeout_cooldown_seconds))
        self.quarantine = PoisonSampleQuarantine(crash_threshold=quarantine_crash_threshold, quarantine_seconds=quarantine_seconds, clock=clock)
        self.rule_store, self._lock, self._workers = DeclarativeRuleStore(config.rules_dir), threading.Lock(), {}
        self._rr_index = self._total_jobs = self._failed_jobs = self._completed_latency_samples = 0
        self._total_latency_ms = 0.0
        self._result_cache: OrderedDict[tuple[Any, ...], _CacheEntry] = OrderedDict()
        self._inflight: dict[tuple[Any, ...], asyncio.Future[dict[str, Any]]] = {}
        if self.config.enabled:
            self.discover_workers()
    def _make_breaker(self) -> WorkerCircuitBreaker:
        return WorkerCircuitBreaker(failure_threshold=self._breaker_threshold, cooldown_seconds=self._breaker_cooldown_seconds, clock=self._clock)
    def discover_workers(self) -> list[_WorkerSlot]:
        if not self.config.enabled:
            return []
        stale_clients: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
        with self._lock:
            if self.config.socket_dir is not None:
                if self.config.socket_dir.is_dir() and not os.path.islink(self.config.socket_dir):
                    found = {
                        s.stem: s
                        for s in sorted(self.config.socket_dir.glob("*.sock"))
                        if is_trusted_uds_socket_path(
                            s,
                            explicit=False,
                            allow_regular_file=True,
                            allowed_uids=self._allowed_socket_uids,
                        )
                    }
                else:
                    found = {}
                for wid, sock in found.items():
                    existing = self._workers.get(wid)
                    if existing is None:
                        self._workers[wid] = _WorkerSlot(wid, "http://unidbg-worker", sock, self._make_breaker())
                    elif existing.sock_path != sock and not existing.busy:
                        if existing._client is not None and not existing._client.is_closed:
                            stale_clients.append((existing._client, existing._client_loop))
                        existing.sock_path, existing._client, existing._client_loop = sock, None, None
                for wid in [w for w, s in self._workers.items() if w not in found and not s.busy]:
                    removed = self._workers.pop(wid, None)
                    if removed is not None and removed._client is not None and not removed._client.is_closed:
                        stale_clients.append((removed._client, removed._client_loop))
            elif self.config.url:
                existing = self._workers.get("http-router")
                if existing is None:
                    self._workers["http-router"] = _WorkerSlot("http-router", self.config.url, None, self._make_breaker())
                elif existing.base_url != self.config.url and not existing.busy:
                    if existing._client is not None and not existing._client.is_closed:
                        stale_clients.append((existing._client, existing._client_loop))
                    existing.base_url, existing._client, existing._client_loop = self.config.url, None, None
            slots = list(self._workers.values())
        for old_client, old_loop in stale_clients:
            schedule_close_async_client(old_client, old_loop, fallback_owner=self.owner_loop)
        return slots
    def _build_client(self, slot: _WorkerSlot, timeout_seconds: float, *, read_margin: float = 0.0) -> httpx.AsyncClient:
        transport: httpx.AsyncBaseTransport | None = (
            self._transport_factory(slot)
            if self._transport_factory is not None
            else (httpx.AsyncHTTPTransport(uds=str(slot.sock_path)) if slot.sock_path is not None else None)
        )
        return httpx.AsyncClient(
            transport=transport,
            base_url=slot.base_url,
            timeout=_build_httpx_timeout(timeout_seconds, read_margin=read_margin),
        )
    def _has_custom_build_client(self) -> bool:
        return "_build_client" in self.__dict__ or type(self)._build_client is not UnidbgPlugin._build_client
    def _get_client(self, slot: _WorkerSlot) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        with self._lock:
            if slot._client is not None and not slot._client.is_closed and slot._client_loop is loop:
                return slot._client
        client = self._build_client(slot, self.config.timeout_seconds, read_margin=CLIENT_TIMEOUT_MARGIN_SECONDS)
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
            schedule_close_async_client(old_client, old_loop, current_loop=loop, fallback_owner=self.owner_loop)
        return client
    def _evict_slot_client(self, slot: _WorkerSlot) -> None:
        old_client: httpx.AsyncClient | None = None
        old_loop: asyncio.AbstractEventLoop | None = None
        with self._lock:
            if slot._client is not None:
                old_client, old_loop = slot._client, slot._client_loop
                slot._client = slot._client_loop = None
        if old_client is not None:
            schedule_close_async_client(old_client, old_loop, fallback_owner=self.owner_loop)
    async def _request_slot(
        self,
        slot: _WorkerSlot,
        method: str,
        path: str,
        *,
        timeout_seconds: float,
        read_margin: float = 0.0,
        json_body: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        if self._has_custom_build_client():
            async with self._build_client(slot, timeout_seconds, read_margin=read_margin) as client:
                if method == "GET":
                    return await client.get(path)
                return await client.post(path, json=json_body)
        client = self._get_client(slot)
        req_timeout = _build_httpx_timeout(timeout_seconds, read_margin=read_margin)
        if method == "GET":
            return await client.get(path, timeout=req_timeout)
        return await client.post(path, json=json_body, timeout=req_timeout)
    async def _probe_slot_idle(self, slot: _WorkerSlot, timeout_seconds: float) -> bool:
        probe_timeout = min(DEFAULT_ZOMBIE_PROBE_TIMEOUT_SECONDS, max(0.1, float(timeout_seconds)))
        try:
            resp = await asyncio.wait_for(
                self._request_slot(slot, "GET", "/health", timeout_seconds=probe_timeout),
                timeout=probe_timeout,
            )
            if resp.status_code != 200:
                return False
            try:
                body = resp.json()
            except ValueError:
                return True
            if isinstance(body, dict) and body.get("busy") is True:
                return False
            return True
        except asyncio.CancelledError:
            self._evict_slot_client(slot)
            raise
        except Exception:
            self._evict_slot_client(slot)
            return False
    def _mark_slot_faulted(self, slot: _WorkerSlot, *, cooldown_seconds: float = 0.0, record_breaker: bool = True) -> None:
        if record_breaker:
            slot.breaker.record_failure()
        with self._lock:
            slot.last_probe_healthy = False
            slot.needs_health_probe = True
            if cooldown_seconds > 0.0:
                slot.cooldown_until = max(slot.cooldown_until, self._clock() + cooldown_seconds)
    async def _acquire_worker(self, *, exclude: set[str], wait_seconds: float) -> _WorkerSlot:
        deadline = time.monotonic() + max(0.05, float(wait_seconds))
        while True:
            self.discover_workers()
            suspect: _WorkerSlot | None = None
            now = self._clock()
            with self._lock:
                if slots := list(self._workers.values()):
                    start = self._rr_index % len(slots)
                    ordered = slots[start:] + slots[:start]
                    for idx, slot in enumerate(ordered):
                        if slot.worker_id not in exclude and not slot.busy and slot.breaker.allow_request() and not slot.needs_health_probe and now >= slot.cooldown_until:
                            slot.busy, self._rr_index = True, (start + idx + 1) % len(slots)
                            return slot
                    for idx, slot in enumerate(ordered):
                        if slot.worker_id not in exclude and not slot.busy and slot.breaker.allow_request() and slot.needs_health_probe and now >= slot.cooldown_until:
                            slot.busy, self._rr_index = True, (start + idx + 1) % len(slots)
                            suspect = slot
                            break
            if suspect is not None:
                rem = max(0.1, deadline - time.monotonic())
                probe_ok = False
                try:
                    probe_ok = await self._probe_slot_idle(suspect, rem)
                finally:
                    if not probe_ok:
                        with self._lock:
                            suspect.busy = False
                            suspect.last_probe_healthy = False
                            suspect.needs_health_probe = True
                            suspect.cooldown_until = self._clock() + min(0.5, max(0.05, self._timeout_cooldown_seconds))
                if probe_ok:
                    with self._lock:
                        suspect.needs_health_probe = False
                        suspect.last_probe_healthy = True
                        suspect.cooldown_until = 0.0
                    return suspect
            if time.monotonic() >= deadline:
                raise UnidbgUnavailableError("当前无可用 unidbg worker（全部忙碌、断路器熔断或未发现 *.sock）")
            await asyncio.sleep(0.02)
    def _release_worker(self, slot: _WorkerSlot) -> None:
        with self._lock:
            slot.busy = False
    def _record_job_metrics(self, *, elapsed_ms: float, failed: bool) -> None:
        with self._lock:
            self._total_jobs, self._failed_jobs = self._total_jobs + 1, self._failed_jobs + int(failed)
            self._total_latency_ms, self._completed_latency_samples = self._total_latency_ms + max(0.0, elapsed_ms), self._completed_latency_samples + 1
    def load_rules(self, key: str) -> dict[str, Any]: return self.rule_store.load_rules(key)
    def save_rule(self, key: str, rule: Mapping[str, Any], *, merge: bool = True) -> dict[str, Any]: return self.rule_store.save_rule(key, rule, merge=merge)
    def delete_rule(self, key: str) -> bool: return self.rule_store.delete_rule(key)
    def list_rules(self) -> list[str]: return self.rule_store.list_keys()
    def unquarantine(self, sha256: str | None = None) -> dict[str, Any]:
        norm = _normalize_sha256(sha256)
        return {"ok": True, "action": "unquarantine", "sha256": norm, "cleared": self.quarantine.unquarantine(norm), "remaining_quarantined": self.quarantine.active_count()}
    def _cache_get(self, key: tuple[Any, ...]) -> dict[str, Any] | None:
        if self._cache_ttl_seconds <= 0.0 or self._cache_max_entries <= 0:
            return None
        with self._lock:
            if (e := self._result_cache.get(key)) is None:
                return None
            if self._clock() >= e.expires_at:
                self._result_cache.pop(key, None)
                return None
            self._result_cache.move_to_end(key)
            return copy.deepcopy(e.value)
    def _cache_put(self, key: tuple[Any, ...], value: Mapping[str, Any]) -> None:
        if self._cache_ttl_seconds <= 0.0 or self._cache_max_entries <= 0:
            return
        with self._lock:
            now = self._clock()
            for k in [k for k, v in self._result_cache.items() if now >= v.expires_at]:
                self._result_cache.pop(k, None)
            self._result_cache[key] = _CacheEntry(copy.deepcopy(dict(value)), now + self._cache_ttl_seconds)
            self._result_cache.move_to_end(key)
            while len(self._result_cache) > self._cache_max_entries:
                self._result_cache.popitem(last=False)
    def _merge_rules_into_spec(self, spec: Mapping[str, Any], *, sha256: str | None, package_name: str | None) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for key in (package_name, sha256):
            if key:
                try:
                    if loaded := self.rule_store.load_rules(key):
                        merged = _deep_merge_dict(merged, loaded)
                except ToolInputError:
                    pass
        if isinstance(inline := spec.get("rules"), Mapping) and inline:
            merged = _deep_merge_dict(merged, inline)
        return {**spec, **({"rules": merged} if merged else {})}
    async def _run_audited(self, payload: dict[str, Any], norm_sha: str | None, eff_timeout: float, result_transform: Callable[[dict[str, Any]], Any] | None) -> dict[str, Any]:
        wall_start = time.time()
        last_worker_ref: list[str] = []
        try:
            res = await _apply_result_transform(await self._execute_job_uncached(payload, norm_sha=norm_sha, eff_timeout=eff_timeout, last_worker_ref=last_worker_ref), result_transform)
        except BaseException as exc:
            _audit_unidbg_job(payload, wall_start, exc=exc, worker_id=last_worker_ref[-1] if last_worker_ref else None)
            raise
        _audit_unidbg_job(payload, wall_start, result=res)
        return res
    async def execute_job(
        self, spec: Mapping[str, Any], *, sha256: str | None = None, package_name: str | None = None,
        timeout_seconds: float | None = None, result_transform: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        if not self.config.enabled:
            raise ToolInputError("unidbg 插件未启用（需设置 GHIDRA_MCP_UNIDBG_ENABLED=true 并配置 SOCKET_DIR 或 URL）")
        return await self.owner_loop.hop(
            self._execute_job_on_owner(
                spec,
                sha256=sha256,
                package_name=package_name,
                timeout_seconds=timeout_seconds,
                result_transform=result_transform,
            )
        )

    async def _execute_job_on_owner(
        self, spec: Mapping[str, Any], *, sha256: str | None = None, package_name: str | None = None,
        timeout_seconds: float | None = None, result_transform: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        norm_sha = _normalize_sha256(sha256)
        if (quarantined := self.quarantine.check(norm_sha)) is not None:
            return quarantined
        payload = self._merge_rules_into_spec(spec, sha256=norm_sha, package_name=package_name)
        limits = dict(payload["limits"]) if isinstance(payload.get("limits"), Mapping) else {}
        for alias_k, canon_k in (("max_instructions", "max_insns"), ("init_max_instructions", "init_max_insns")):
            if limits.get(alias_k) is not None:
                alias_val = limits.pop(alias_k)
                if limits.get(canon_k) is None:
                    limits[canon_k] = alias_val
        raw_tms = _parse_optional_timeout_ms(limits.get("timeout_ms"))
        if timeout_seconds is None:
            eff_timeout = max(0.5, min(raw_tms / 1000.0, MAX_TIMEOUT_SECONDS)) if raw_tms is not None else self.config.timeout_seconds
        else:
            eff_timeout = max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        max_worker_ms = max(500, int(round(eff_timeout * 1000)))
        limits["timeout_ms"] = max(500, min(int(round(raw_tms)), max_worker_ms)) if raw_tms is not None else max_worker_ms
        payload["limits"] = limits
        if (cache_key := _build_idempotent_cache_key(payload, sha256=norm_sha)) is None:
            return await self._run_audited(payload, norm_sha, eff_timeout, result_transform)
        if (cached := self._cache_get(cache_key)) is not None:
            return cached
        loop = asyncio.get_running_loop()

        async def _run_shared() -> dict[str, Any]:
            try:
                result = await self._run_audited(payload, norm_sha, eff_timeout, result_transform)
            except BaseException:
                raise
            else:
                if result.get("ok") is True and not result.get("quarantined"):
                    self._cache_put(cache_key, result)
                return result
            finally:
                with self._lock:
                    cur = self._inflight.get(cache_key)
                    if cur is not None and cur[0] is task:
                        self._inflight.pop(cache_key, None)

        with self._lock:
            if (e := self._result_cache.get(cache_key)) is not None and self._clock() < e.expires_at:
                self._result_cache.move_to_end(cache_key)
                return copy.deepcopy(e.value)
            ex = self._inflight.get(cache_key)
            if ex is not None and not ex[0].done() and ex[0].get_loop() is loop:
                task = ex[0]
                ex[1] += 1
                entry = ex
            else:
                task = loop.create_task(_run_shared())
                entry = [task, 1]
                self._inflight[cache_key] = entry
        try:
            return copy.deepcopy(await asyncio.shield(task))
        finally:
            should_cancel = False
            with self._lock:
                entry[1] -= 1
                if entry[1] <= 0 and not task.done():
                    should_cancel = True
            if should_cancel:
                task.cancel()
    async def _execute_job_uncached(self, payload: dict[str, Any], *, norm_sha: str | None, eff_timeout: float, last_worker_ref: list[str] | None = None) -> dict[str, Any]:
        tracker = get_plugin_activity_tracker()
        action = str(payload.get("action") or "job").strip() or "job"
        task_id, status, summary, error = tracker.start("unidbg", action, target=_format_unidbg_target(payload)), "error", "", ""
        try:
            res = await self._execute_job_uncached_body(payload, norm_sha=norm_sha, eff_timeout=eff_timeout, tracker=tracker, task_id=task_id, last_worker_ref=last_worker_ref)
            if isinstance(wid := res.get("worker_id"), str) and wid:
                tracker.update_worker(task_id, wid)
            status = "ok" if res.get("ok") else str(res.get("status") or "error")
            error = "" if res.get("ok") else str(res.get("error") or res.get("message") or res.get("reason") or "")
            summary = _summarize_unidbg_result(action, res)
            return res
        except asyncio.CancelledError:
            status, error = "cancelled", "cancelled"
            raise
        except BaseException as exc:
            status, error = "error", f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)
    async def _execute_job_uncached_body(self, payload: dict[str, Any], *, norm_sha: str | None, eff_timeout: float, tracker: Any, task_id: str, last_worker_ref: list[str] | None = None) -> dict[str, Any]:
        started, exclude, last_error, retries_left = self._clock(), set(), None, 1
        can_fb, used_fb, cur_payload, attempt = requested_or_auto_dynarmic(payload), False, dict(payload), 0
        recorded_job_crash: dict[str, Any] | None = None
        has_recorded_job_crash = False
        def _ms() -> float: return (self._clock() - started) * 1000.0
        def _record_crash_once(reason: str) -> dict[str, Any] | None:
            nonlocal recorded_job_crash, has_recorded_job_crash
            if not has_recorded_job_crash:
                recorded_job_crash = self.quarantine.record_crash(norm_sha, reason=reason)
                has_recorded_job_crash = True
            return recorded_job_crash
        def _fallback(wid: str, why: Any) -> None:
            nonlocal used_fb, cur_payload
            _LOGGER.warning("unidbg worker %s 在 dynarmic 后端崩溃 (%s)，自动降级至 unicorn2 重试", wid, why)
            used_fb, cur_payload = True, {**payload, "backend": "unicorn2"}
            exclude.add(wid)
        while True:
            try:
                if used_fb and exclude:
                    try:
                        slot = await self._acquire_worker(exclude=exclude, wait_seconds=0.05)
                    except UnidbgUnavailableError:
                        slot = await self._acquire_worker(exclude=set(), wait_seconds=self.config.queue_wait_seconds)
                else:
                    slot = await self._acquire_worker(exclude=exclude, wait_seconds=self.config.queue_wait_seconds if attempt == 0 else 0.05)
            except UnidbgUnavailableError:
                if last_error is not None:
                    break
                raise
            attempt += 1
            attempt_wall_start = time.time()
            if last_worker_ref is not None:
                last_worker_ref[:] = [slot.worker_id]
            tracker.update_worker(task_id, slot.worker_id)
            try:
                response = await self._request_slot(
                    slot,
                    "POST",
                    "/v1/jobs",
                    timeout_seconds=eff_timeout,
                    read_margin=CLIENT_TIMEOUT_MARGIN_SECONDS,
                    json_body=cur_payload,
                )
            except asyncio.CancelledError:
                self._evict_slot_client(slot)
                self._mark_slot_faulted(slot, cooldown_seconds=self._timeout_cooldown_seconds, record_breaker=False)
                raise
            except httpx.ReadTimeout:
                self._evict_slot_client(slot)
                self._mark_slot_faulted(slot, cooldown_seconds=self._timeout_cooldown_seconds, record_breaker=True)
                _LOGGER.warning("unidbg worker %s 发生 HTTP ReadTimeout（后台作业可能仍在执行），已进入冷却并要求 /health 探活后复用", slot.worker_id)
                _record_crash_once("emulation_timeout")
                self._record_job_metrics(elapsed_ms=(ms := _ms()), failed=True)
                return _ensure_nonempty_error_when_failed({
                    "ok": False, "status": "timeout", "worker_id": slot.worker_id,
                    "reason": "emulation_timeout",
                    "error": f"unidbg worker ({slot.worker_id}) emulation timed out after {eff_timeout:.1f}s",
                    "timeout_seconds": eff_timeout, "latency_ms": round(ms, 2),
                })
            except _CRASH_ERRORS as exc:
                self._evict_slot_client(slot)
                if can_fb and not used_fb:
                    self._mark_slot_faulted(slot, cooldown_seconds=0.0, record_breaker=False)
                    _audit_unidbg_job(cur_payload, attempt_wall_start, exc=exc, worker_id=slot.worker_id)
                    _record_crash_once(type(exc).__name__)
                    last_error = UnidbgWorkerError(f"unidbg worker 执行中途崩溃或断连：{type(exc).__name__}", worker_id=slot.worker_id)
                    _fallback(slot.worker_id, exc)
                    continue
                self._mark_slot_faulted(slot, cooldown_seconds=0.0, record_breaker=True)
                exclude.add(slot.worker_id)
                _LOGGER.warning("unidbg worker %s 执行中途断连/崩溃: %s", slot.worker_id, exc)
                crash = _record_crash_once(type(exc).__name__)
                self._record_job_metrics(elapsed_ms=_ms(), failed=True)
                if crash and crash.get("quarantined") and (verdict := self.quarantine.check(norm_sha)) is not None:
                    return _ensure_nonempty_error_when_failed(verdict)
                raise UnidbgWorkerError(f"unidbg worker 执行中途崩溃或断连：{type(exc).__name__}", worker_id=slot.worker_id) from exc
            except _CONN_ERRORS as exc:
                self._evict_slot_client(slot)
                self._mark_slot_faulted(slot, cooldown_seconds=0.0, record_breaker=True)
                exclude.add(slot.worker_id)
                _LOGGER.warning("unidbg worker %s 连接失败: %s", slot.worker_id, exc)
                last_error = UnidbgWorkerError(f"unidbg worker 连接失败：{type(exc).__name__}", worker_id=slot.worker_id)
                if retries_left > 0:
                    retries_left -= 1
                    continue
                break
            finally:
                self._release_worker(slot)
            if response.status_code == 429 or response.status_code >= 500:
                exclude.add(slot.worker_id)
                if response.status_code == 429:
                    last_error = UnidbgUnavailableError("unidbg worker 当前繁忙（HTTP 429）", worker_id=slot.worker_id)
                else:
                    slot.breaker.record_failure()
                    slot.last_probe_healthy = False
                    _LOGGER.warning("unidbg worker %s 返回 HTTP %d", slot.worker_id, response.status_code)
                    last_error = UnidbgWorkerError(f"unidbg worker 返回服务端错误 HTTP {response.status_code}", worker_id=slot.worker_id)
                if retries_left > 0:
                    retries_left -= 1
                    continue
                break
            slot.breaker.record_success()
            with self._lock:
                slot.last_probe_healthy, slot.needs_health_probe, slot.cooldown_until = True, False, 0.0
            ms = _ms()
            if response.status_code >= 400:
                self._record_job_metrics(elapsed_ms=ms, failed=True)
                err_text = response.text[:300].strip() or f"HTTP {response.status_code}"
                return _ensure_nonempty_error_when_failed({"ok": False, "status": "client_error", "http_status": response.status_code, "worker_id": slot.worker_id, "error": err_text, "latency_ms": round(ms, 2)})
            try:
                data = response.json()
            except ValueError as exc:
                self._record_job_metrics(elapsed_ms=ms, failed=True)
                raise UnidbgWorkerError("unidbg worker 返回非 JSON 响应", worker_id=slot.worker_id) from exc
            if not isinstance(data, dict):
                self._record_job_metrics(elapsed_ms=ms, failed=True)
                raise UnidbgWorkerError("unidbg worker 响应顶层必须是 JSON 对象", worker_id=slot.worker_id)
            result = {"worker_id": slot.worker_id, "latency_ms": round(ms, 2), **data}
            if _is_crash_response(result):
                crash_reason = str(result.get("status") or result.get("error_type") or "worker_crash")
                if can_fb and not used_fb:
                    _audit_unidbg_job(cur_payload, attempt_wall_start, result={**result, "ok": False}, worker_id=slot.worker_id)
                    _record_crash_once(crash_reason)
                    _fallback(slot.worker_id, result.get("status") or result.get("error_type"))
                    continue
                crash = _record_crash_once(crash_reason)
                self._record_job_metrics(elapsed_ms=ms, failed=True)
                if crash is not None:
                    result["quarantine_status"] = crash
                result.setdefault("ok", False)
                return _ensure_nonempty_error_when_failed(result)
            annotate_backend_fallback_degraded(payload, result, used_unicorn2_fallback=used_fb)
            is_infra = _is_infra_fault_response(result)
            res_status = str(result.get("status") or "").strip().lower()
            is_clean_guest_fault = (result.get("ok") is False) and (res_status in _CLEAN_GUEST_FAULT_STATUSES) and not is_infra
            if not is_infra and not used_fb and not is_clean_guest_fault and result.get("ok") is not False:
                self.quarantine.record_success(norm_sha)
            is_fault = _is_sample_fault_response(result)
            self._record_job_metrics(elapsed_ms=ms, failed=(is_fault or is_infra))
            result.setdefault("ok", not (is_fault or is_infra))
            return _ensure_nonempty_error_when_failed(result)
        self._record_job_metrics(elapsed_ms=_ms(), failed=True)
        raise last_error if last_error is not None else UnidbgUnavailableError("当前无可用 unidbg worker")
    async def health_check(self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS, file_store: Any = None) -> dict[str, Any]:
        return await self.owner_loop.hop(self._health_check_impl(timeout_seconds=timeout_seconds, file_store=file_store))

    async def _health_check_impl(self, *, timeout_seconds: float = DEFAULT_HEALTH_TIMEOUT_SECONDS, file_store: Any = None) -> dict[str, Any]:
        slots, probe_timeout = self.discover_workers(), max(0.05, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
        raw_sid = getattr(file_store, "store_id", None) if file_store is not None else None
        expected_store_id = raw_sid.strip() if isinstance(raw_sid, str) and raw_sid.strip() else None
        def _fail(s: _WorkerSlot, r: str) -> dict[str, Any]:
            s.last_probe_healthy = False
            return {"worker_id": s.worker_id, "busy": s.busy, "breaker": s.breaker.status(), "healthy": False, "status": "unhealthy", "reason": r}
        async def _probe(s: _WorkerSlot) -> dict[str, Any]:
            if not s.breaker.allow_request():
                return _fail(s, "circuit_breaker_open")
            if s.busy:
                s.last_probe_healthy = True
                return {"worker_id": s.worker_id, "busy": True, "breaker": s.breaker.status(), "healthy": True, "status": "busy", "reason": "worker_busy_executing_job"}
            try:
                resp = await asyncio.wait_for(
                    self._request_slot(s, "GET", "/health", timeout_seconds=probe_timeout),
                    timeout=probe_timeout,
                )
                ok = resp.status_code == 200
                info: dict[str, Any] = {"worker_id": s.worker_id, "busy": False, "breaker": s.breaker.status(), "http_status": resp.status_code, "healthy": ok, "status": "healthy" if ok else "unhealthy"}
                remote_busy = False
                if ok:
                    try:
                        if isinstance(body := resp.json(), dict):
                            info["detail"] = body
                            if body.get("busy") is True:
                                remote_busy = True
                                info["busy"] = True
                                info["healthy"] = False
                                info["status"] = "busy"
                                info["reason"] = "worker_busy_remote_job"
                            elif expected_store_id is not None:
                                root_missing = body.get("files_root_exists") is False
                                has_sid = "files_store_id" in body
                                w_sid_raw = body.get("files_store_id")
                                w_sid = w_sid_raw.strip() if isinstance(w_sid_raw, str) else w_sid_raw
                                if root_missing or (has_sid and w_sid != expected_store_id):
                                    ok = False
                                    info["healthy"] = False
                                    info["status"] = "files_mount_mismatch"
                                    info["error"] = "files_mount_mismatch"
                                    info["reason"] = "files_mount_mismatch"
                                    info["expected_store_id"] = expected_store_id
                                    info["worker_store_id"] = w_sid
                    except ValueError:
                        pass
                with self._lock:
                    if ok and not remote_busy:
                        s.last_probe_healthy = True
                        s.needs_health_probe = False
                        s.cooldown_until = 0.0
                    else:
                        s.last_probe_healthy = False
                        if remote_busy:
                            s.needs_health_probe = True
                return info
            except Exception as exc:
                self._evict_slot_client(s)
                return _fail(s, type(exc).__name__)
        results = [it if isinstance(it, dict) else _fail(s, type(it).__name__) for s, it in zip(slots, await asyncio.gather(*(_probe(s) for s in slots), return_exceptions=True))] if slots else []
        snap, healthy = self.stats(), sum(1 for i in results if i.get("healthy") is True)
        snap.update({"workers_total": len(results), "workers_healthy": healthy, "workers_unhealthy": max(0, len(results) - healthy), "workers_busy": sum(1 for i in results if i.get("busy") is True)})
        return {"stats": snap, "workers": results, "quarantined": self.quarantine.list_quarantined()}
    def stats(self) -> dict[str, Any]:
        if self.config.enabled:
            self.discover_workers()
        with self._lock:
            slots, tj, fj, smp = list(self._workers.values()), self._total_jobs, self._failed_jobs, self._completed_latency_samples
            avg_ms = round(self._total_latency_ms / smp, 2) if smp > 0 else 0.0
        tot, ok = len(slots), sum(1 for s in slots if s.breaker.state != "open" and not s.needs_health_probe and (s.busy or s.last_probe_healthy is not False))
        return {
            "enabled": self.config.enabled, "mode": self.config.mode if self.config.enabled else "disabled",
            "workers_total": tot, "workers_healthy": ok, "workers_unhealthy": max(0, tot - ok),
            "workers_busy": sum(1 for s in slots if s.busy), "workers_open_breaker": sum(1 for s in slots if s.breaker.state == "open"),
            "quarantined_samples": self.quarantine.active_count(), "total_jobs": tj, "failed_jobs": fj, "avg_latency_ms": avg_ms,
        }
    def status_summary(self) -> dict[str, Any]: return self.stats()
    def reset(self) -> None:
        stale: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
        with self._lock:
            self._result_cache.clear()
            for slot in self._workers.values():
                if slot._client is not None and not slot._client.is_closed:
                    stale.append((slot._client, slot._client_loop))
                slot._client = slot._client_loop = None
            self._workers.clear()
        for c, cl in stale:
            schedule_close_async_client(c, cl, fallback_owner=self.owner_loop)
        if self.config.enabled:
            self.discover_workers()
    async def aclose(self) -> None:
        await self.owner_loop.hop(self._aclose_impl())
    async def _aclose_impl(self) -> None:
        cur = _running_loop()
        to_close: list[httpx.AsyncClient] = []
        cross_loop: list[tuple[httpx.AsyncClient, asyncio.AbstractEventLoop | None]] = []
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
            schedule_close_async_client(client, cloop, current_loop=cur, fallback_owner=self.owner_loop)
        for client in to_close:
            try:
                await client.aclose()
            except Exception:
                _LOGGER.debug("关闭 unidbg HTTP 客户端失败", exc_info=True)
    def close(self) -> None:
        owner, running = self.owner_loop.current_loop, _running_loop()
        if owner is not None and not owner.is_closed() and owner.is_running():
            if running is owner:
                owner.create_task(self._aclose_impl())
                return
            try:
                asyncio.run_coroutine_threadsafe(self._aclose_impl(), owner).result(timeout=5.0)
                return
            except Exception:
                _LOGGER.debug("通过专属事件循环关闭 unidbg HTTP 客户端失败", exc_info=True)
        if running is not None and running.is_running():
            running.create_task(self._aclose_impl())
            return
        with self._lock:
            clients = [(s._client, s._client_loop) for s in self._workers.values() if s._client and not s._client.is_closed]
            for s in self._workers.values():
                s._client = s._client_loop = None
        for client, cloop in clients:
            schedule_close_async_client(client, cloop, fallback_owner=self.owner_loop)
