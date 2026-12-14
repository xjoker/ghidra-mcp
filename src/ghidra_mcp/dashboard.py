"""Real-time read-only operational monitoring dashboard & metrics aggregator for ghidra-mcp.

Zero external runtime or frontend CDN dependencies: renders a self-contained HTML5/CSS/JS
engineering telemetry workbench and collects lock-safe runtime snapshots.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
import math
import os
from pathlib import Path
import re
import resource
import sys
import time
from typing import Any

# ---------------------------------------------------------------------------
# Secret & host-path redaction helpers
# ---------------------------------------------------------------------------

_SECRET_SUBS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(Bearer|Basic)\s+\S+", re.IGNORECASE), r"\1 <redacted>"),
    (
        re.compile(
            r"\b(GHIDRA_MCP_[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)[A-Z0-9_]*)\s*=\s*\S+",
            re.IGNORECASE,
        ),
        r"\1=<redacted>",
    ),
    (
        re.compile(
            r"\b([A-Za-z0-9_.-]*(?:token|secret|password|passwd|auth|cookie|api_key|apikey)[A-Za-z0-9_.-]*)"
            r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
            re.IGNORECASE,
        ),
        r"\1\2<redacted>",
    ),
)

_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"file://[^\s'\",;)\]}]+", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\",;)\]}]*"),
    re.compile(r"\\\\[^\s'\",;)\]}]+"),
    re.compile(r"(?<![A-Za-z0-9_.])~[A-Za-z0-9_.-]*/[^\s'\",;)\]}]*"),
    re.compile(
        r"(?<![A-Za-z0-9_.:\-])/(?:Users|home|tmp|var|opt|srv|data|workspace|root|mnt|private|etc|usr|Volumes|media|proc|sys|run|app|files|outbox)(?:/[^\s'\",;)\]}]*)?"
    ),
    re.compile(r"(?<![A-Za-z0-9_.:\-/])/[A-Za-z0-9._-]+/[A-Za-z0-9._/\-]+"),
)

_ENV_SECRET_MARKERS = ("TOKEN", "SECRET", "API_KEY", "APIKEY", "PASSWORD", "PASSWD")
_ACTIVE_JOB_STATES = frozenset({"running", "queued", "cancelling"})
_MAX_MESSAGE_CHARS = 240
_MAX_RECENT_ERRORS = 40
_MAX_PROGRAMS = 200
_MAX_JOBS = 100
_MAX_TOOLS = 64
_MAX_PLUGIN_TASKS_ACTIVE = 64
_MAX_PLUGIN_TASKS_RECENT = 50

_CLIENT_ERROR_TYPES = frozenset(
    {
        "toolinputerror",
        "sandboxsecurityerror",
        "sandboxerror",
        "programbusyerror",
        "nameerror",
        "typeerror",
        "valueerror",
        "keyerror",
        "syntaxerror",
        "attributeerror",
        "tool_input_error",
        "sandbox_security_error",
        "sandbox_error",
        "program_busy_error",
        "program_busy",
    }
)


def _is_seq(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes))


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _classify_error_severity(error_code: str) -> str:
    """Classify an error code/type as 'client' (caller/sandbox input error) or 'server'."""

    normalized = (error_code or "").strip().lower()
    if not normalized:
        return "server"
    if normalized in _CLIENT_ERROR_TYPES or normalized.rsplit(".", 1)[-1] in _CLIENT_ERROR_TYPES:
        return "client"
    return "server"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _collect_secret_literals(service: Any) -> tuple[str, ...]:
    """Gather configured secret literals (tokens/API keys) to scrub from any output string."""

    secrets: set[str] = set()
    sources: list[tuple[Any, tuple[str, ...]]] = [
        (getattr(service, "settings", None), ("auth_token", "triage_api_key", "api_key")),
        *(
            (
                getattr(getattr(service, name, None), "config", None),
                ("api_key", "auth_token", "token"),
            )
            for name in ("triage_plugin", "jadx_plugin", "dotnet_plugin", "wasm_plugin", "js_plugin")
        ),
    ]
    for obj, attrs in sources:
        if obj is None:
            continue
        for attr in attrs:
            val = getattr(obj, attr, None)
            if isinstance(val, str) and len(val.strip()) >= 4:
                secrets.add(val.strip())

    for env_key, env_val in os.environ.items():
        upper = env_key.upper()
        if any(marker in upper for marker in _ENV_SECRET_MARKERS):
            cleaned = env_val.strip()
            if len(cleaned) >= 4:
                secrets.add(cleaned)

    return tuple(sorted(secrets, key=len, reverse=True))


def _collect_host_roots(service: Any, hardware_profile: Any) -> tuple[str, ...]:
    """Gather configured host filesystem roots so they are never leaked in snapshots."""

    candidates: list[Any] = [
        *(
            getattr(getattr(service, "settings", None), attr, None)
            for attr in ("install_dir", "storage_root", "input_root", "rules_dir")
        ),
        *(
            getattr(getattr(service, "workspace", None), attr, None)
            for attr in ("project_location", "input_root")
        ),
        getattr(hardware_profile, "tmpfs_dir", None),
    ]
    forms: set[str] = set()
    for item in candidates:
        if item is None:
            continue
        try:
            p = Path(item)
        except TypeError:
            continue
        raw_forms = [str(p), os.path.abspath(p)]
        try:
            raw_forms.append(str(p.resolve()))
        except (OSError, RuntimeError):
            pass
        for raw in raw_forms:
            cleaned = raw.rstrip("/\\")
            if len(cleaned) > 1:
                forms.add(cleaned)

    return tuple(sorted(forms, key=len, reverse=True))


def _redact_text(
    value: Any,
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
    max_chars: int = _MAX_MESSAGE_CHARS,
) -> str:
    """Scrub secrets and host filesystem paths from free-form text."""

    if value is None:
        return ""
    text = " ".join(str(value).split())
    if not text:
        return ""

    for secret in secret_literals:
        if secret in text:
            text = text.replace(secret, "<redacted>")
    for pattern, repl in _SECRET_SUBS:
        text = pattern.sub(repl, text)
    for root in host_roots:
        if root in text:
            text = text.replace(root, "<path>")
    for pattern in _PATH_PATTERNS:
        text = pattern.sub("<path>", text)

    if len(text) > max_chars:
        return text[: max(0, max_chars - 3)] + "..."
    return text


def _make_redactor(
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> Callable[[Any, int], str]:
    def _redact(value: Any, max_chars: int = _MAX_MESSAGE_CHARS) -> str:
        return _redact_text(
            value,
            secret_literals=secret_literals,
            host_roots=host_roots,
            max_chars=max_chars,
        )

    return _redact


def _safe_program_name(
    raw_name: Any,
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return "unnamed"
    cleaned = raw_name.strip()
    if "/" in cleaned or "\\" in cleaned:
        cleaned = cleaned.replace("\\", "/").rsplit("/", 1)[-1] or "unnamed"
    return _redact_text(
        cleaned, secret_literals=secret_literals, host_roots=host_roots, max_chars=96
    )


# ---------------------------------------------------------------------------
# Host / process resource readers (pure stdlib, lock-free)
# ---------------------------------------------------------------------------


def _read_process_rss_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and int(parts[1]) > 0:
                    return int(parts[1]) * 1024
                break
    except (OSError, ValueError):
        pass

    try:
        rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if rss > 0:
            return rss if sys.platform == "darwin" else rss * 1024
    except (OSError, ValueError, AttributeError):
        pass
    return 0


def _read_system_memory_bytes(hardware_profile: Any = None) -> tuple[int, int | None]:
    raw_mem = getattr(hardware_profile, "memory_bytes", None)
    total_bytes = int(raw_mem) if isinstance(raw_mem, (int, float)) and raw_mem > 0 else 0
    avail_bytes: int | None = None

    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            if line.startswith("MemTotal:") and total_bytes <= 0:
                total_bytes = int(parts[1]) * 1024
            elif line.startswith("MemAvailable:"):
                avail_bytes = int(parts[1]) * 1024
    except (OSError, ValueError):
        pass

    if total_bytes <= 0 and hasattr(os, "sysconf"):
        try:
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
            phys_pages = int(os.sysconf("SC_PHYS_PAGES"))
            if page_size > 0 and phys_pages > 0:
                total_bytes = page_size * phys_pages
        except (OSError, ValueError):
            pass

    return max(0, total_bytes), avail_bytes


def _read_loadavg() -> tuple[float, float, float] | None:
    try:
        la = os.getloadavg()
        return (round(float(la[0]), 2), round(float(la[1]), 2), round(float(la[2]), 2))
    except (OSError, AttributeError):
        return None


def _compute_uptime_seconds(started_at: float | None) -> float:
    if started_at is None:
        return 0.0
    try:
        val = float(started_at)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(val) or val < 0:
        return 0.0
    now = time.time() if val > 1_000_000_000 else time.monotonic()
    return round(max(0.0, now - val), 1)


# ---------------------------------------------------------------------------
# Lock-safe subsystem collectors
# ---------------------------------------------------------------------------


def _inspect_program_locks(service: Any) -> dict[str, dict[str, Any]]:
    locks = (
        getattr(service, "program_locks", None)
        or getattr(getattr(service, "workspace", None), "_program_locks", None)
        or getattr(getattr(service, "analysis_jobs", None), "_locks", None)
    )
    mutex = getattr(locks, "_mutex", None)
    slots = getattr(locks, "_slots", None)
    if mutex is None or not isinstance(slots, dict):
        return {}

    result: dict[str, dict[str, Any]] = {}
    try:
        with mutex:
            for pid, slot in slots.items():
                writer = bool(getattr(slot, "writer", False))
                readers = int(getattr(slot, "readers", 0) or 0)
                r_wait = len(getattr(slot, "read_waiters", ()) or ())
                w_wait = len(getattr(slot, "write_waiters", ()) or ())
                state = (
                    "write"
                    if writer
                    else "read"
                    if readers > 0
                    else "queued"
                    if (w_wait or r_wait)
                    else "idle"
                )
                result[str(pid)] = {
                    "state": state,
                    "readers": readers,
                    "writer": writer,
                    "read_waiters": r_wait,
                    "write_waiters": w_wait,
                }
    except Exception:
        return {}
    return result


def _collect_jobs(
    service: Any,
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> list[dict[str, Any]]:
    list_status = getattr(getattr(service, "analysis_jobs", None), "list_status", None)
    if not callable(list_status):
        return []
    try:
        raw_jobs = list_status(limit=_MAX_JOBS)
    except Exception:
        return []
    if not isinstance(raw_jobs, Sequence):
        return []

    redact = _make_redactor(secret_literals, host_roots)
    jobs: list[dict[str, Any]] = []
    for item in raw_jobs[:_MAX_JOBS]:
        if not isinstance(item, Mapping):
            continue
        job_id = str(item.get("analysis_job_id") or item.get("job_id") or "")
        program_id = str(item.get("program_id") or "")
        status = str(item.get("status") or "unknown").lower()
        prog_obj = item.get("progress")
        progress_val = maximum_val = None
        pct = elapsed_s = eta_s = None
        message = ""

        if isinstance(prog_obj, Mapping):
            raw_p, raw_m = prog_obj.get("progress"), prog_obj.get("maximum")
            if isinstance(raw_p, (int, float)):
                progress_val = int(raw_p)
            if isinstance(raw_m, (int, float)) and raw_m > 0:
                maximum_val = int(raw_m)
            if progress_val is not None and maximum_val:
                pct = round(max(0.0, min(100.0, (progress_val / maximum_val) * 100.0)), 1)
            raw_elapsed = prog_obj.get("elapsed_seconds")
            if isinstance(raw_elapsed, (int, float)):
                elapsed_s = round(max(0.0, float(raw_elapsed)), 1)
            raw_eta = prog_obj.get("eta_seconds")
            if isinstance(raw_eta, (int, float)):
                eta_s = round(max(0.0, float(raw_eta)), 1)
            message = redact(prog_obj.get("message") or "", 140)

        if pct is None and status in {"completed", "queued"}:
            pct = 100.0 if status == "completed" else 0.0

        jobs.append(
            {
                "job_id": job_id,
                "short_job_id": job_id[:8],
                "program_id": program_id,
                "short_program_id": program_id[:8],
                "status": status,
                "stage": redact(item.get("last_stage") or item.get("stage") or "", 96) or None,
                "message": message or None,
                "progress": progress_val,
                "maximum": maximum_val,
                "percent": pct,
                "elapsed_seconds": elapsed_s,
                "eta_seconds": eta_s,
                "error": redact(item.get("error") or "", 160) or None,
            }
        )
    return jobs


def _collect_programs(
    service: Any,
    lock_map: Mapping[str, Mapping[str, Any]],
    jobs: Sequence[Mapping[str, Any]],
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> tuple[list[dict[str, Any]], int, int]:
    list_open = getattr(getattr(service, "workspace", None), "list_open", None)
    if not callable(list_open):
        return [], 0, 0

    raw_programs: list[Mapping[str, Any]] = []
    try:
        res = list_open(include_restorable=True)
    except TypeError:
        try:
            res = list_open()
        except Exception:
            res = None
    except Exception:
        res = None
    if isinstance(res, Sequence):
        raw_programs = [p for p in res if isinstance(p, Mapping)]

    job_by_pid: dict[str, Mapping[str, Any]] = {}
    for job in jobs:
        pid = str(job.get("program_id") or "")
        if not pid:
            continue
        existing = job_by_pid.get(pid)
        if existing is None or (
            job.get("status") in _ACTIVE_JOB_STATES
            and existing.get("status") not in _ACTIVE_JOB_STATES
        ):
            job_by_pid[pid] = job

    active_count = restorable_count = 0
    out: list[dict[str, Any]] = []
    locks_obj = getattr(service, "program_locks", None)
    for entry in raw_programs[:_MAX_PROGRAMS]:
        pid = str(entry.get("program_id") or "")
        state = str(entry.get("state") or "active").lower()
        if state == "restorable":
            restorable_count += 1
        else:
            active_count += 1

        lock_info = lock_map.get(pid)
        lock_state, lock_readers = "idle", 0
        if lock_info is not None:
            lock_state = str(lock_info.get("state", "idle"))
            lock_readers = int(lock_info.get("readers", 0))
        elif locks_obj is not None and pid:
            try:
                if callable(getattr(locks_obj, "is_write_held", None)) and locks_obj.is_write_held(pid):
                    lock_state = "write"
                elif callable(getattr(locks_obj, "is_held", None)) and locks_obj.is_held(pid):
                    lock_state, lock_readers = "read", 1
            except Exception:
                pass

        job = job_by_pid.get(pid)
        display_state = "analyzing" if (job and job.get("status") in _ACTIVE_JOB_STATES) else state
        out.append(
            {
                "program_id": pid,
                "short_id": pid[:8],
                "name": _safe_program_name(
                    entry.get("name"), secret_literals=secret_literals, host_roots=host_roots
                ),
                "state": display_state,
                "fat_arch": str(entry["fat_arch"]) if entry.get("fat_arch") else None,
                "lock_status": lock_state,
                "lock_readers": lock_readers,
                "job": (
                    {
                        "job_id": job.get("short_job_id"),
                        "status": job.get("status"),
                        "stage": job.get("stage"),
                        "message": job.get("message"),
                        "percent": job.get("percent"),
                        "elapsed_seconds": job.get("elapsed_seconds"),
                        "eta_seconds": job.get("eta_seconds"),
                    }
                    if job is not None
                    else None
                ),
            }
        )

    order = {"analyzing": 0, "active": 1, "restorable": 2}
    out.sort(key=lambda p: (order.get(p["state"], 3), p["name"].lower()))
    return out, active_count, restorable_count


def _collect_decompiler_pool(service: Any, hardware_profile: Any = None) -> dict[str, Any]:
    default_limit = int(getattr(hardware_profile, "decompiler_live_limit", 0) or 0)
    pool_stats: Mapping[str, Any] = {}
    workspace = getattr(service, "workspace", None)
    if workspace is not None:
        for obj, attr, subkey in (
            (workspace, "cache_stats", "decompiler_pool"),
            (getattr(workspace, "_decompiler_pool", None), "stats", None),
        ):
            fn = getattr(obj, attr, None)
            if not callable(fn):
                continue
            try:
                raw = fn()
            except Exception:
                continue
            cand = raw.get(subkey) if (subkey and isinstance(raw, Mapping)) else raw
            if isinstance(cand, Mapping):
                pool_stats = cand
                break

    active = int(pool_stats.get("in_use", pool_stats.get("active", 0)) or 0)
    idle = int(pool_stats.get("idle", 0) or 0)
    hits = int(pool_stats.get("hits", 0) or 0)
    misses = int(pool_stats.get("misses", 0) or 0)
    total = hits + misses
    return {
        "active": active,
        "idle": idle,
        "live": int(pool_stats.get("live", active + idle) or 0),
        "limit": int(pool_stats.get("max_total", pool_stats.get("limit", default_limit)) or 0),
        "hits": hits,
        "misses": misses,
        "hit_rate": round((hits / total) * 100.0, 1) if total > 0 else 0.0,
        "evictions": int(pool_stats.get("evictions", 0) or 0),
        "recycled": int(pool_stats.get("recycled", 0) or 0),
    }


# ---------------------------------------------------------------------------
# Unified plugin & pool collectors
# ---------------------------------------------------------------------------


def _extract_telemetry_tools(
    telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
) -> Sequence[Mapping[str, Any]]:
    if isinstance(telemetry_snapshot, Mapping):
        raw_tools = telemetry_snapshot.get("tools")
        if isinstance(raw_tools, Mapping):
            return [
                {"tool": str(k), **v} for k, v in raw_tools.items() if isinstance(v, Mapping)
            ]
        if _is_seq(raw_tools):
            return [t for t in raw_tools if isinstance(t, Mapping)]
        return ()
    return telemetry_snapshot if _is_seq(telemetry_snapshot) else ()


def _aggregate_plugin_tool_metrics(
    tools: Sequence[Mapping[str, Any]],
    prefix: str,
) -> dict[str, Any]:
    calls = errors = weighted_calls = 0
    weighted_avg_sum = max_p95 = 0.0
    prefix_under = f"{prefix}_"

    for item in tools:
        tool_name = str(item.get("tool") or "").lower()
        if tool_name != prefix and not tool_name.startswith(prefix_under):
            continue
        t_calls = int(item.get("calls", 0) or 0)
        calls += t_calls
        errors += int(item.get("errors", 0) or 0)
        avg_ms = item.get("avg_ms")
        if not isinstance(avg_ms, (int, float)):
            avg_ms = item.get("p50_ms", 0.0)
        if t_calls > 0 and isinstance(avg_ms, (int, float)):
            weighted_avg_sum += float(avg_ms) * t_calls
            weighted_calls += t_calls
        p95_ms = item.get("p95_ms", 0.0)
        if isinstance(p95_ms, (int, float)) and float(p95_ms) > max_p95:
            max_p95 = float(p95_ms)

    return {
        "calls": calls,
        "errors": errors,
        "success_rate": round(((calls - errors) / calls) * 100.0, 1) if calls > 0 else None,
        "avg_latency_ms": round(weighted_avg_sum / weighted_calls, 1) if weighted_calls > 0 else 0.0,
        "p95_latency_ms": round(max_p95, 1) if max_p95 > 0 else 0.0,
    }


def _read_plugin_summary(
    plugin: Any,
    methods: tuple[str, ...] = ("stats", "status_summary", "status"),
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for fn_name in methods:
        fn = getattr(plugin, fn_name, None)
        if not callable(fn):
            continue
        try:
            raw = fn()
        except Exception:
            continue
        if isinstance(raw, Mapping):
            for k, v in raw.items():
                summary.setdefault(k, v)
    return summary


def _read_circuit_breaker(plugin: Any, summary: Mapping[str, Any]) -> tuple[str, int, float]:
    cb = summary.get("circuit_breaker")
    if not isinstance(cb, Mapping):
        cb_fn = getattr(getattr(plugin, "circuit_breaker", None), "status", None)
        if callable(cb_fn):
            try:
                raw_cb = cb_fn()
                if isinstance(raw_cb, Mapping):
                    cb = raw_cb
            except Exception:
                cb = {}
    cb_map = cb if isinstance(cb, Mapping) else {}
    return (
        str(cb_map.get("state", "closed")).lower(),
        int(cb_map.get("consecutive_failures", 0) or 0),
        round(float(cb_map.get("cooldown_remaining_seconds", 0.0) or 0.0), 1),
    )


def _first_numeric(summary: Mapping[str, Any], keys: tuple[str, ...]) -> int | float | None:
    for key in keys:
        val = summary.get(key)
        if isinstance(val, (int, float)):
            return val
    return None


def _latency_or(summary: Mapping[str, Any], key: str, fallback: float) -> float:
    raw = summary.get(key)
    return round(float(raw), 1) if isinstance(raw, (int, float)) and float(raw) > 0 else fallback


def _pool_status(enabled: bool, total: int, healthy: int) -> str:
    if not enabled:
        return "DISABLED"
    if total <= 0 or healthy <= 0:
        return "DISCONNECTED"
    return "DEGRADED" if healthy < total else "CONNECTED"


def _normalize_pool_slots(
    summary: Mapping[str, Any],
    *,
    slot_keys: tuple[str, ...],
    count_prefix: str,
    slot_prefix: str,
    id_keys: tuple[str, ...],
    redact: Callable[[Any, int], str],
    busy_states: frozenset[str] = frozenset({"busy", "running", "active"}),
    down_states: frozenset[str] = frozenset({"down", "unhealthy", "error", "dead", "offline", "open"}),
    preserve_states: frozenset[str] = frozenset(),
    extra_fn: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None,
    default_extra: Mapping[str, Any] | None = None,
) -> tuple[int, int, int, list[dict[str, Any]]]:
    raw_slots: Any = None
    for key in slot_keys:
        cand = summary.get(key)
        if _is_seq(cand):
            raw_slots = cand
            break

    unhealthy_states = frozenset({"down"}) | preserve_states
    slots: list[dict[str, Any]] = []
    if _is_seq(raw_slots):
        for idx, slot in enumerate(raw_slots[:32]):
            if isinstance(slot, Mapping):
                raw_state = str(slot.get("state") or slot.get("status") or "").lower()
                if not raw_state:
                    raw_state = (
                        "busy"
                        if slot.get("busy")
                        else "down"
                        if slot.get("healthy") is False
                        else "idle"
                    )
                if raw_state in busy_states:
                    slot_state = "busy"
                elif raw_state in preserve_states:
                    slot_state = raw_state
                elif raw_state in down_states:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                raw_id = next((slot.get(k) for k in id_keys if slot.get(k)), f"{slot_prefix}{idx + 1}")
                entry: dict[str, Any] = {"id": redact(raw_id, 24), "state": slot_state}
                if extra_fn is not None:
                    entry.update(extra_fn(slot))
                slots.append(entry)
            elif isinstance(slot, str):
                entry = {"id": f"{slot_prefix}{idx + 1}", "state": "idle"}
                if default_extra:
                    entry.update(default_extra)
                slots.append(entry)

    total = int(summary.get(f"{count_prefix}_total", summary.get("pool_size", len(slots))) or 0)
    busy = int(summary.get(f"{count_prefix}_busy", sum(1 for s in slots if s["state"] == "busy")) or 0)
    healthy_default = (
        sum(1 for s in slots if s["state"] not in unhealthy_states) if slots else total
    )
    healthy = int(summary.get(f"{count_prefix}_healthy", healthy_default) or 0)

    if not slots and total > 0:
        capped = min(total, 32)
        busy_n = min(busy, capped)
        healthy_n = min(healthy, capped)
        states = (
            ["busy"] * busy_n
            + ["idle"] * max(0, healthy_n - busy_n)
            + ["down"] * max(0, capped - healthy_n)
        )
        for i, st in enumerate(states):
            entry = {"id": f"{slot_prefix}{i + 1}", "state": st}
            if default_extra:
                entry.update(default_extra)
            slots.append(entry)

    return total, healthy, busy, slots


def _collect_worker_pool_plugin(
    service: Any,
    telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
    *,
    name: str,
    label: str,
    attr_names: tuple[str, ...],
    tool_prefix: str,
    slot_prefix: str,
    include_active_tasks: bool = False,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    metrics = _aggregate_plugin_tool_metrics(_extract_telemetry_tools(telemetry_snapshot), tool_prefix)
    plugin = next((p for a in attr_names if (p := getattr(service, a, None)) is not None), None)
    summary = _read_plugin_summary(plugin) if plugin is not None else {}
    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False))) if plugin is not None else False
    if plugin is not None:
        redact = _make_redactor(secret_literals, host_roots)
        total, healthy, busy, slots = _normalize_pool_slots(
            summary,
            slot_keys=("worker_slots", "workers"),
            count_prefix="workers",
            slot_prefix=slot_prefix,
            id_keys=("id", "worker_id", "name"),
            redact=redact,
        )
    else:
        total, healthy, busy, slots = 0, 0, 0, []

    raw_calls = _first_numeric(summary, ("total_jobs", "total_calls", "calls"))
    raw_errors = _first_numeric(summary, ("failed_jobs", "failed_calls", "errors", "total_errors"))
    calls = int(raw_calls if raw_calls is not None else metrics["calls"] or 0)
    errors = int(raw_errors if raw_errors is not None else metrics["errors"] or 0)
    out: dict[str, Any] = {
        "name": name,
        "label": label,
        "enabled": enabled,
        "status": _pool_status(enabled, total, healthy),
        "workers_total": total,
        "workers_healthy": healthy,
        "workers_busy": busy,
        "worker_slots": slots,
        "calls": calls,
        "errors": errors,
        "success_rate": round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None,
        "avg_latency_ms": _latency_or(summary, "avg_latency_ms", metrics["avg_latency_ms"]),
        "p95_latency_ms": _latency_or(summary, "p95_latency_ms", metrics["p95_latency_ms"]),
    }
    if include_active_tasks:
        out["active_tasks"] = []
    return out


def _collect_triage_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "triage")
    plugin = getattr(service, "triage_plugin", None)
    summary = _read_plugin_summary(plugin, methods=("status_summary",)) if plugin is not None else {}
    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False))) if plugin is not None else False
    breaker_state, consecutive_failures, cooldown = (
        _read_circuit_breaker(plugin, summary) if plugin is not None else ("closed", 0, 0.0)
    )
    hits, misses = summary.get("cache_hits"), summary.get("cache_misses")
    hit_rate = (
        round((float(hits) / float(hits + misses)) * 100.0, 1)
        if isinstance(hits, (int, float)) and isinstance(misses, (int, float)) and (hits + misses) > 0
        else None
    )
    calls, errors = metrics["calls"], metrics["errors"]
    if calls == 0 and isinstance(summary.get("calls"), (int, float)):
        calls, errors = int(summary["calls"]), int(summary.get("errors", 0) or 0)
    model_raw = summary.get("model")
    rulesets, presets = summary.get("rulesets"), summary.get("presets")
    return {
        "name": "triage",
        "label": "Triage Decision Engine",
        "enabled": enabled,
        "status": "DISABLED" if not enabled else ("BREAKER OPEN" if breaker_state == "open" else "CONNECTED"),
        "model": _make_redactor(secret_literals, host_roots)(model_raw, 64) if model_raw else None,
        "breaker_state": breaker_state,
        "consecutive_failures": consecutive_failures,
        "cooldown_remaining_seconds": cooldown,
        "rulesets_count": len(rulesets) if isinstance(rulesets, Sequence) else 0,
        "presets_count": len(presets) if isinstance(presets, Sequence) else 0,
        "hit_rate": hit_rate,
        "calls": calls,
        "errors": errors,
        "success_rate": round(((calls - errors) / calls) * 100.0, 1) if calls > 0 else None,
        "avg_latency_ms": metrics["avg_latency_ms"],
        "p95_latency_ms": metrics["p95_latency_ms"],
    }


def _collect_unidbg_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "unidbg")
    plugin = getattr(service, "unidbg_plugin", None) or getattr(service, "unidbg", None)
    summary = _read_plugin_summary(plugin) if plugin is not None else {}
    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False))) if plugin is not None else False
    breaker_state, consecutive_failures, _ = (
        _read_circuit_breaker(plugin, summary) if plugin is not None else ("closed", 0, 0.0)
    )
    if plugin is not None:
        total, healthy, busy, slots = _normalize_pool_slots(
            summary,
            slot_keys=("workers",),
            count_prefix="workers",
            slot_prefix="w",
            id_keys=("id", "name"),
            redact=_make_redactor(secret_literals, host_roots),
            down_states=frozenset({"down", "unhealthy", "error", "dead", "offline"}),
        )
    else:
        total, healthy, busy, slots = 0, 0, 0, []

    hits = int(summary.get("cache_hits", summary.get("hits", 0)) or 0)
    misses = int(summary.get("cache_misses", summary.get("misses", 0)) or 0)
    raw_hr = summary.get("hit_rate")
    hit_rate = (
        round(float(raw_hr), 1)
        if isinstance(raw_hr, (int, float))
        else (round((hits / (hits + misses)) * 100.0, 1) if hits + misses > 0 else None)
    )
    raw_tj, raw_fj = _first_numeric(summary, ("total_jobs",)), _first_numeric(summary, ("failed_jobs",))
    raw_c, raw_e = _first_numeric(summary, ("calls", "total_calls")), _first_numeric(summary, ("errors", "total_errors"))
    total_jobs = int(raw_tj if raw_tj is not None else (raw_c if raw_c is not None else metrics["calls"]) or 0)
    failed_jobs = int(raw_fj if raw_fj is not None else (raw_e if raw_e is not None else metrics["errors"]) or 0)
    calls = int(raw_c if raw_c is not None else (total_jobs if total_jobs > 0 else metrics["calls"]) or 0)
    errors = int(raw_e if raw_e is not None else (failed_jobs if total_jobs > 0 else metrics["errors"]) or 0)
    denom, fail_n = (total_jobs, failed_jobs) if total_jobs > 0 else (calls, errors)
    return {
        "name": "unidbg",
        "label": "Unidbg Sidecar Pool",
        "enabled": enabled,
        "status": "DISABLED" if not enabled else ("BREAKER OPEN" if breaker_state == "open" else "CONNECTED"),
        "breaker_state": breaker_state,
        "consecutive_failures": consecutive_failures,
        "workers_total": total,
        "workers_healthy": healthy,
        "workers_busy": busy,
        "worker_slots": slots,
        "quarantined_samples": int(summary.get("quarantined_samples", 0) or 0),
        "total_jobs": total_jobs,
        "failed_jobs": failed_jobs,
        "avg_latency_ms": _latency_or(summary, "avg_latency_ms", metrics["avg_latency_ms"]),
        "p95_latency_ms": metrics["p95_latency_ms"],
        "success_rate": round((max(0, denom - fail_n) / denom) * 100.0, 1) if denom > 0 else None,
        "hit_rate": hit_rate,
        "calls": calls,
        "errors": errors,
    }


def _collect_jadx_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "jadx")
    plugin = getattr(service, "jadx_plugin", None) or getattr(service, "jadx", None)
    summary = _read_plugin_summary(plugin) if plugin is not None else {}
    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False))) if plugin is not None else False
    redact = _make_redactor(secret_literals, host_roots)

    if plugin is not None:
        total, healthy, busy, slots = _normalize_pool_slots(
            summary,
            slot_keys=("instance_slots", "instances"),
            count_prefix="instances",
            slot_prefix="j",
            id_keys=("id", "instance_id", "name"),
            redact=redact,
            busy_states=frozenset({"busy", "loading", "running", "active"}),
            preserve_states=frozenset({"oom", "misconfigured"}),
            extra_fn=lambda s: {
                "loaded_sha256": redact(str(sha)[:16], 16) if (sha := s.get("loaded_sha256") or s.get("apk_hash")) else None,
                "package_name": redact(pkg, 64) if (pkg := s.get("package_name")) else None,
                "warmup_status": redact(w, 32) if (w := s.get("warmup_status")) else None,
            },
            default_extra={"loaded_sha256": None, "package_name": None, "warmup_status": None},
        )
    else:
        total, healthy, busy, slots = 0, 0, 0, []

    raw_loaded = summary.get("loaded_apks")
    loaded_apks: list[Any] = []
    if _is_seq(raw_loaded):
        for item in raw_loaded[:32]:
            if isinstance(item, Mapping):
                entry = {
                    f: redact(item[f], 64)
                    for f in ("instance_id", "id", "package_name", "warmup_status")
                    if item.get(f) is not None
                }
                if (sha := item.get("sha256") or item.get("loaded_sha256") or item.get("apk_hash")) is not None:
                    entry["sha256"] = redact(str(sha)[:16], 16)
                if entry:
                    loaded_apks.append(entry)
            elif item is not None and (safe_item := redact(item, 64)):
                loaded_apks.append(safe_item)
    elif isinstance(raw_loaded, int) and raw_loaded > 0:
        loaded_apks = [
            s["package_name"] or s["loaded_sha256"] or s["id"]
            for s in slots
            if s.get("loaded_sha256") or s.get("package_name")
        ]

    raw_calls = _first_numeric(summary, ("total_calls", "calls"))
    raw_errors = _first_numeric(summary, ("failed_calls", "errors", "total_errors"))
    calls = int(raw_calls if raw_calls is not None else metrics["calls"] or 0)
    errors = int(raw_errors if raw_errors is not None else metrics["errors"] or 0)
    return {
        "name": "jadx",
        "label": "Delamain (JADX) Pool",
        "enabled": enabled,
        "status": _pool_status(enabled, total, healthy),
        "instances_total": total,
        "instances_healthy": healthy,
        "instances_busy": busy,
        "instance_slots": slots,
        "loaded_apks": loaded_apks,
        "calls": calls,
        "errors": errors,
        "success_rate": round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None,
        "avg_latency_ms": _latency_or(summary, "avg_latency_ms", metrics["avg_latency_ms"]),
        "p95_latency_ms": _latency_or(summary, "p95_latency_ms", metrics["p95_latency_ms"]),
    }


def _collect_symexec_plugin(
    service: Any, telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *, secret_literals: tuple[str, ...] = (), host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    return _collect_worker_pool_plugin(
        service, telemetry_snapshot, name="symexec", label="SymExec (Z3+Capstone) Pool",
        attr_names=("symexec_plugin", "symexec"), tool_prefix="sym", slot_prefix="s",
        secret_literals=secret_literals, host_roots=host_roots,
    )


def _collect_wasm_plugin(
    service: Any, telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *, secret_literals: tuple[str, ...] = (), host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    return _collect_worker_pool_plugin(
        service, telemetry_snapshot, name="wasm", label="WASM Sidecar Pool",
        attr_names=("wasm_plugin", "wasm"), tool_prefix="wasm", slot_prefix="wasm-",
        include_active_tasks=True, secret_literals=secret_literals, host_roots=host_roots,
    )


def _collect_js_plugin(
    service: Any, telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *, secret_literals: tuple[str, ...] = (), host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    return _collect_worker_pool_plugin(
        service, telemetry_snapshot, name="js", label="JS/JSVMP Sidecar Pool",
        attr_names=("js_plugin", "js"), tool_prefix="js", slot_prefix="js-",
        include_active_tasks=True, secret_literals=secret_literals, host_roots=host_roots,
    )


def _round_mb(val: Any) -> float | None:
    return round(float(val), 1) if _is_num(val) and math.isfinite(float(val)) else None


def _collect_dotnet_plugin(
    service: Any,
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    redact = _make_redactor(secret_literals, host_roots)
    plugin = getattr(service, "dotnet_plugin", None)
    summary = _read_plugin_summary(plugin, methods=("status_summary",)) if plugin is not None else {}

    raw_slots = summary.get("instance_slots", [])
    slots = [
        {
            "instance_id": redact(slot.get("instance_id") or slot.get("id") or f"dotnet-{idx + 1}", 32),
            "status": slot.get("status", "UNKNOWN"),
            "heap_mb": _round_mb(slot.get("heap_mb")),
            "max_heap_mb": _round_mb(slot.get("max_heap_mb")),
        }
        for idx, slot in enumerate(raw_slots[:32] if _is_seq(raw_slots) else ())
        if isinstance(slot, Mapping)
    ]

    raw_names = summary.get("loaded_assembly_names")
    if not _is_seq(raw_names):
        raw_names = summary.get("loaded_assemblies_detail")
    loaded_assembly_names: list[str] = []
    if _is_seq(raw_names):
        for item in raw_names[:32]:
            raw_label = (
                item.get("name") or item.get("assembly_name") or item.get("assembly") or ""
                if isinstance(item, Mapping)
                else item
            )
            cleaned = redact(raw_label, 96)
            if cleaned:
                loaded_assembly_names.append(cleaned)

    result: dict[str, Any] = {
        "name": "dotnet",
        "label": "DotNetMCP Sidecar Pool",
        "enabled": bool(summary.get("enabled", False)),
        "status": summary.get("status", "DISABLED"),
        "instance_slots": slots,
        **{
            key: summary.get(key, 0)
            for key in (
                "instances_total",
                "instances_healthy",
                "instances_busy",
                "loaded_assemblies",
                "calls",
                "errors",
                "busy_retries",
                "failovers",
                "avg_latency_ms",
            )
        },
    }
    if loaded_assembly_names or "loaded_assembly_names" in summary:
        result["loaded_assembly_names"] = loaded_assembly_names
    return result


# ---------------------------------------------------------------------------
# Plugin activity tracker & telemetry normalizers
# ---------------------------------------------------------------------------


def _resolve_plugin_activity_tracker(service: Any, plugin_activity: Any | None) -> Any | None:
    if plugin_activity is not None:
        return plugin_activity
    svc_tracker = getattr(service, "plugin_activity", None) if service is not None else None
    if svc_tracker is not None:
        return svc_tracker
    try:
        from ghidra_mcp.plugin_activity import get_plugin_activity_tracker

        return get_plugin_activity_tracker()
    except Exception:
        return None


def _safe_float_ms(val: Any) -> float:
    return round(max(0.0, float(val)), 2) if _is_num(val) and math.isfinite(float(val)) else 0.0


def _collect_plugin_tasks(
    service: Any,
    plugin_activity: Any | None,
    enabled_plugins: set[str] | None,
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    empty: dict[str, Any] = {"active": [], "recent": [], "active_count": 0, "recent_count": 0}
    tracker = _resolve_plugin_activity_tracker(service, plugin_activity)
    if tracker is None:
        return empty

    raw: Mapping[str, Any] | None = tracker if isinstance(tracker, Mapping) else None
    if raw is None:
        snap_fn = getattr(tracker, "snapshot", None)
        if callable(snap_fn):
            try:
                res = snap_fn(limit_recent=_MAX_PLUGIN_TASKS_RECENT)
            except TypeError:
                try:
                    res = snap_fn()
                except Exception:
                    return empty
            except Exception:
                return empty
            if isinstance(res, Mapping):
                raw = res
    if raw is None:
        return empty

    redact = _make_redactor(secret_literals, host_roots)

    def _collect_entries(items: Any, limit: int, recent: bool) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not _is_seq(items):
            return out
        for item in items[:limit]:
            if not isinstance(item, Mapping):
                continue
            pname = redact(item.get("plugin") or "", 24).lower()
            if not pname or (enabled_plugins is not None and pname not in enabled_plugins):
                continue
            entry: dict[str, Any] = {
                "task_id": redact(item.get("task_id") or "", 32),
                "plugin": pname,
                "worker": redact(item.get("worker") or "", 48),
                "action": redact(item.get("action") or "", 48),
                "target": redact(item.get("target") or "", 160),
                "client_name": redact(item.get("client_name") or "", 48),
            }
            if recent:
                entry.update(
                    status=redact(item.get("status") or "ok", 32),
                    summary=redact(item.get("summary") or "", 160),
                    error=redact(item.get("error") or "", 180),
                    duration_ms=_safe_float_ms(item.get("duration_ms")),
                    finished_at=str(item.get("finished_at") or ""),
                )
            else:
                entry.update(
                    started_at=str(item.get("started_at") or ""),
                    elapsed_ms=_safe_float_ms(item.get("elapsed_ms")),
                )
            out.append(entry)
        return out

    active_out = _collect_entries(raw.get("active"), _MAX_PLUGIN_TASKS_ACTIVE, recent=False)
    recent_out = _collect_entries(raw.get("recent"), _MAX_PLUGIN_TASKS_RECENT, recent=True)
    return {
        "active": active_out,
        "recent": recent_out,
        "active_count": len(active_out),
        "recent_count": len(recent_out),
    }


def _enrich_plugins_with_active_tasks(
    plugins_map: Mapping[str, dict[str, Any]],
    active_tasks: Sequence[Mapping[str, Any]],
) -> None:
    by_plugin: dict[str, list[dict[str, Any]]] = {}
    for task in active_tasks:
        pname = str(task.get("plugin") or "").lower()
        if pname:
            by_plugin.setdefault(pname, []).append(
                {
                    "task_id": task.get("task_id", ""),
                    "worker": task.get("worker", ""),
                    "action": task.get("action", ""),
                    "target": task.get("target", ""),
                    "client_name": task.get("client_name", ""),
                    "elapsed_ms": task.get("elapsed_ms", 0.0),
                }
            )

    for pname, pdata in plugins_map.items():
        p_tasks = by_plugin.get(pname, [])
        pdata["active_tasks"] = list(p_tasks)

        by_worker_exact: dict[str, dict[str, Any]] = {}
        by_worker_lower: dict[str, dict[str, Any]] = {}
        for t in p_tasks:
            w = str(t.get("worker") or "").strip()
            if w:
                by_worker_exact.setdefault(w, t)
                by_worker_lower.setdefault(w.lower(), t)

        for slots_key, id_key in (("worker_slots", "id"), ("instance_slots", "id"), ("instance_slots", "instance_id")):
            slots = pdata.get(slots_key)
            if not isinstance(slots, list):
                continue
            for slot in slots:
                if isinstance(slot, dict) and id_key in slot:
                    sid = str(slot.get(id_key) or "").strip()
                    slot["current_task"] = by_worker_exact.get(sid) or by_worker_lower.get(sid.lower())


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f, c = math.floor(k), math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def _normalize_telemetry(
    service: Any,
    telemetry_snapshot: dict[str, Any] | None,
    uptime_seconds: float,
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    raw: Mapping[str, Any] = {}
    if isinstance(telemetry_snapshot, Mapping):
        raw = telemetry_snapshot
    else:
        telemetry_obj = getattr(service, "telemetry", None)
        for attr in ("snapshot", "dashboard_snapshot", "stats"):
            fn = getattr(telemetry_obj, attr, None)
            if callable(fn):
                try:
                    res = fn()
                    if isinstance(res, Mapping):
                        raw = res
                        break
                except Exception:
                    continue

    redact = _make_redactor(secret_literals, host_roots)
    raw_tools = raw.get("tools")
    if isinstance(raw_tools, Mapping):
        tool_items = [(str(k), v) for k, v in raw_tools.items() if isinstance(v, Mapping)]
    elif _is_seq(raw_tools):
        tool_items = [
            (str(item.get("tool") or item.get("name") or "unknown"), item)
            for item in raw_tools
            if isinstance(item, Mapping)
        ]
    else:
        tool_items = []

    tools_out: list[dict[str, Any]] = []
    sum_calls = sum_errors = 0
    for tool_name, data in tool_items[:_MAX_TOOLS]:
        calls = int(data.get("calls", data.get("count", 0)) or 0)
        errors = int(data.get("errors", data.get("error_count", 0)) or 0)
        sum_calls += calls
        sum_errors += errors

        latencies = data.get("latencies_ms")
        sorted_lat = (
            sorted(float(v) for v in latencies if isinstance(v, (int, float)))
            if _is_seq(latencies)
            else []
        )
        p50 = data.get("p50_ms")
        p95 = data.get("p95_ms")
        max_ms = data.get("max_ms")
        avg_ms = data.get("avg_ms", data.get("avg_latency_ms"))
        if sorted_lat:
            p50 = _percentile(sorted_lat, 50.0) if p50 is None else p50
            p95 = _percentile(sorted_lat, 95.0) if p95 is None else p95
            max_ms = sorted_lat[-1] if max_ms is None else max_ms
        if avg_ms is None:
            avg_ms = (sum(sorted_lat) / len(sorted_lat)) if sorted_lat else p50

        tools_out.append(
            {
                "tool": redact(tool_name, 64),
                "calls": calls,
                "errors": errors,
                "error_rate": round((errors / calls) * 100.0, 2) if calls > 0 else 0.0,
                "avg_ms": round(float(avg_ms or 0.0), 1),
                "p50_ms": round(float(p50 or 0.0), 1),
                "p95_ms": round(float(p95 or 0.0), 1),
                "max_ms": round(float(max_ms or 0.0), 1),
            }
        )
    tools_out.sort(key=lambda t: (-t["calls"], -t["p95_ms"], t["tool"]))

    total_calls = int(raw.get("total_calls", sum_calls) or 0)
    total_errors = int(raw.get("total_errors", sum_errors) or 0)
    raw_qps = raw.get("qps")
    if isinstance(raw_qps, (int, float)) and math.isfinite(float(raw_qps)):
        qps = round(max(0.0, float(raw_qps)), 2)
    elif uptime_seconds > 0 and total_calls > 0:
        qps = round(total_calls / uptime_seconds, 2)
    else:
        qps = 0.0

    raw_errors = raw.get("recent_errors")
    if not _is_seq(raw_errors):
        raw_errors = raw.get("errors")
    recent_errors: list[dict[str, Any]] = []
    if _is_seq(raw_errors):
        for err in raw_errors[:_MAX_RECENT_ERRORS]:
            if not isinstance(err, Mapping):
                continue
            code = redact(
                err.get("error_code") or err.get("error_type") or err.get("code") or "ERROR", 48
            )
            recent_errors.append(
                {
                    "ts": str(err.get("ts") or err.get("timestamp") or ""),
                    "tool": redact(err.get("tool") or "unknown", 64),
                    "error_code": code,
                    "severity": _classify_error_severity(code),
                    "message": redact(err.get("message") or err.get("error") or "", 180),
                }
            )

    return {
        "total_calls": total_calls,
        "total_errors": total_errors,
        "error_rate": round((total_errors / total_calls) * 100.0, 2) if total_calls > 0 else 0.0,
        "qps": qps,
        "dropped": int(raw.get("dropped", 0) or 0),
        "tools": tools_out,
        "recent_errors": recent_errors,
    }


def _collect_program_limits(service: Any) -> dict[str, int]:
    workspace = getattr(service, "workspace", None)
    if workspace is None:
        return {"max_open": 0, "evictions": 0}
    cache_stats_fn = getattr(workspace, "cache_stats", None)
    if callable(cache_stats_fn):
        try:
            cs = cache_stats_fn()
            if isinstance(cs, Mapping) and isinstance(cs.get("programs"), Mapping):
                p = cs["programs"]
                return {
                    "max_open": int(p.get("max_open", 0) or 0),
                    "evictions": int(p.get("evictions", 0) or 0),
                }
        except Exception:
            pass
    return {
        "max_open": int(getattr(workspace, "_max_open_programs", 0) or 0),
        "evictions": int(getattr(workspace, "_program_evictions", 0) or 0),
    }


# ---------------------------------------------------------------------------
# Public API: collect_dashboard_snapshot
# ---------------------------------------------------------------------------


def collect_dashboard_snapshot(
    service: Any = None,
    telemetry_snapshot: dict[str, Any] | None = None,
    hardware_profile: Any = None,
    started_at: float | None = None,
    git_commit: str = "unknown",
    version: str = "0.0.0",
    plugin_activity: Any | None = None,
) -> dict[str, Any]:
    """Collect a lock-safe, redacted, JSON-serializable operational dashboard snapshot."""

    secret_literals = _collect_secret_literals(service)
    host_roots = _collect_host_roots(service, hardware_profile)
    redact = _make_redactor(secret_literals, host_roots)
    redaction_kw = {"secret_literals": secret_literals, "host_roots": host_roots}

    uptime_seconds = _compute_uptime_seconds(started_at)
    rss_bytes = _read_process_rss_bytes()
    sys_total_bytes, sys_avail_bytes = _read_system_memory_bytes(hardware_profile)
    rss_pct = (
        round(min(100.0, (rss_bytes / sys_total_bytes) * 100.0), 1)
        if sys_total_bytes > 0 and rss_bytes > 0
        else 0.0
    )
    loadavg = _read_loadavg()
    effective_cpus = int(getattr(hardware_profile, "effective_cpus", 0) or os.cpu_count() or 1)

    lock_map = _inspect_program_locks(service)
    jobs = _collect_jobs(service, **redaction_kw)
    programs, active_programs, restorable_programs = _collect_programs(
        service, lock_map, jobs, **redaction_kw
    )
    program_limits = _collect_program_limits(service)
    decompiler_pool = _collect_decompiler_pool(service, hardware_profile)
    telemetry = _normalize_telemetry(service, telemetry_snapshot, uptime_seconds, **redaction_kw)
    tools = telemetry["tools"]

    plugins_map: dict[str, dict[str, Any]] = {
        "triage": _collect_triage_plugin(service, tools, **redaction_kw),
        "unidbg": _collect_unidbg_plugin(service, tools, **redaction_kw),
        "jadx": _collect_jadx_plugin(service, tools, **redaction_kw),
        "symexec": _collect_symexec_plugin(service, tools, **redaction_kw),
        "dotnet": _collect_dotnet_plugin(service, **redaction_kw),
        "wasm": _collect_wasm_plugin(service, tools, **redaction_kw),
        "js": _collect_js_plugin(service, tools, **redaction_kw),
    }
    enabled_plugins = (
        {name for name, pdata in plugins_map.items() if bool(pdata.get("enabled"))}
        if service is not None
        else None
    )
    plugin_tasks = _collect_plugin_tasks(service, plugin_activity, enabled_plugins, **redaction_kw)
    _enrich_plugins_with_active_tasks(plugins_map, plugin_tasks["active"])

    active_jobs = sum(1 for j in jobs if j["status"] in _ACTIVE_JOB_STATES)
    degraded = any(
        plugins_map[k]["status"] == "BREAKER OPEN" for k in ("triage", "unidbg")
    ) or any(
        plugins_map[k]["status"] in {"DEGRADED", "DISCONNECTED"}
        for k in ("jadx", "symexec", "dotnet", "wasm", "js")
    )
    if degraded:
        engine_status = "degraded"
    elif (
        active_jobs > 0
        or decompiler_pool["active"] > 0
        or plugins_map["dotnet"]["status"] == "BUSY"
        or plugin_tasks["active_count"] > 0
    ):
        engine_status = "busy"
    else:
        engine_status = "healthy"

    audit_logger = getattr(service, "audit_logger", None) if service is not None else None
    fb_store = getattr(service, "feedback_store", None) if service is not None else None
    if fb_store is None:
        from .feedback import get_active_feedback_store
        fb_store = get_active_feedback_store()
    fb_snap = (
        fb_store.dashboard_snapshot(max_items=50)
        if fb_store is not None and callable(getattr(fb_store, "dashboard_snapshot", None))
        else {"enabled": False, "total": 0, "by_category": {}, "by_severity": {}, "items": []}
    )
    return {
        "generated_at": _now_iso(),
        "engine": {
            "status": engine_status,
            "version": redact(version or "0.0.0", 32),
            "git_commit": redact(git_commit or "unknown", 32),
            "uptime_seconds": uptime_seconds,
        },
        "system": {
            "rss_bytes": rss_bytes,
            "memory_total_bytes": sys_total_bytes,
            "memory_available_bytes": sys_avail_bytes,
            "rss_percent": rss_pct,
            "effective_cpus": effective_cpus,
            "loadavg": list(loadavg) if loadavg is not None else None,
            "jvm_xmx_gib": int(getattr(hardware_profile, "jvm_xmx_gib", 0) or 0),
        },
        "kpi": {
            "active_programs": active_programs,
            "restorable_programs": restorable_programs,
            "max_open_programs": program_limits["max_open"],
            "active_jobs": active_jobs,
            "completed_jobs": sum(1 for j in jobs if j["status"] == "completed"),
            "failed_jobs": sum(1 for j in jobs if j["status"] == "failed"),
            "total_jobs": len(jobs),
            "qps": telemetry["qps"],
            "total_calls": telemetry["total_calls"],
            "total_errors": telemetry["total_errors"],
            "error_rate": telemetry["error_rate"],
        },
        "decompiler_pool": decompiler_pool,
        "programs": programs,
        "analysis_jobs": jobs,
        "tools": tools,
        "plugins": plugins_map,
        "plugin_tasks": plugin_tasks,
        "audit_io": audit_logger.stats() if audit_logger is not None else {"enabled": False},
        "recent_errors": telemetry["recent_errors"],
        "feedback": fb_snap,
    }


# ---------------------------------------------------------------------------
# Public API: render_dashboard_html
# ---------------------------------------------------------------------------

_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GHIDRA-MCP // ENGINE MONITOR</title>
<style>
:root, [data-theme="dark"] {
  --bg-canvas: #111622;
  --bg-surface: #182030;
  --bg-surface-alt: #141b29;
  --bg-row-hover: rgba(226, 232, 240, 0.06);
  --border-hairline: rgba(226, 232, 240, 0.14);
  --border-strong: rgba(226, 232, 240, 0.26);
  --text-primary: #f1f5f9;
  --text-secondary: #cbd5e1;
  --text-muted: #94a3b8;
  --track-bg: rgba(226, 232, 240, 0.12);
  --badge-muted-bg: rgba(226, 232, 240, 0.11);
  --status-ok: #34d399;
  --status-ok-bg: rgba(52, 211, 153, 0.16);
  --status-busy: #fbbf24;
  --status-busy-bg: rgba(251, 191, 36, 0.16);
  --status-err: #fb7185;
  --status-err-bg: rgba(251, 113, 133, 0.16);
  --status-client: #fbbf24;
  --status-client-bg: rgba(245, 158, 11, 0.14);
  --status-client-border: rgba(245, 158, 11, 0.35);
  --accent: #22d3ee;
  --accent-bg: rgba(34, 211, 238, 0.15);
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
}
[data-theme="light"] {
  --bg-canvas: #f8fafc;
  --bg-surface: #ffffff;
  --bg-surface-alt: #f1f5f9;
  --bg-row-hover: rgba(15, 23, 42, 0.04);
  --border-hairline: rgba(15, 23, 42, 0.12);
  --border-strong: rgba(15, 23, 42, 0.24);
  --text-primary: #0f172a;
  --text-secondary: #334155;
  --text-muted: #64748b;
  --track-bg: rgba(15, 23, 42, 0.10);
  --badge-muted-bg: rgba(15, 23, 42, 0.07);
  --status-ok: #059669;
  --status-ok-bg: rgba(5, 150, 105, 0.12);
  --status-busy: #b45309;
  --status-busy-bg: rgba(217, 119, 6, 0.13);
  --status-err: #e11d48;
  --status-err-bg: rgba(225, 29, 72, 0.11);
  --status-client: #92400e;
  --status-client-bg: rgba(217, 119, 6, 0.11);
  --status-client-border: rgba(217, 119, 6, 0.32);
  --accent: #0284c7;
  --accent-bg: rgba(2, 132, 199, 0.12);
}

*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; background: var(--bg-canvas); color: var(--text-primary);
  font-family: var(--font-sans); font-size: 13px; line-height: 1.45;
  -webkit-font-smoothing: antialiased; min-height: 100vh;
}
.mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
.num { font-variant-numeric: tabular-nums; }
.text-muted { color: var(--text-muted); }
.shell { display: flex; flex-direction: column; height: 100vh; overflow: hidden; }

/* Shared ellipsis truncation */
.cell-trunc, .prog-stage, .plugin-name, .plugin-kv-val, .plugin-live-text, .task-target, .task-summary {
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}

/* Topbar & Controls */
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 10px 20px; background: var(--bg-surface); border-bottom: 1px solid var(--border-hairline);
  position: sticky; top: 0; z-index: 20; flex-wrap: wrap;
}
.brand-group { display: flex; align-items: center; gap: 12px; min-width: 0; }
.topbar-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.pulse-dot {
  width: 9px; height: 9px; border-radius: 50%; background: var(--status-ok); flex-shrink: 0;
  box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.45); animation: pulse-ok 2.2s infinite;
}
.pulse-dot.busy { background: var(--status-busy); box-shadow: 0 0 0 0 rgba(251, 191, 36, 0.45); animation: pulse-busy 1.6s infinite; }
.pulse-dot.error { background: var(--status-err); animation: none; }
@keyframes pulse-ok {
  0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.45); }
  70% { box-shadow: 0 0 0 7px rgba(52, 211, 153, 0); }
  100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
}
@keyframes pulse-busy {
  0% { box-shadow: 0 0 0 0 rgba(251, 191, 36, 0.45); }
  70% { box-shadow: 0 0 0 7px rgba(251, 191, 36, 0); }
  100% { box-shadow: 0 0 0 0 rgba(251, 191, 36, 0); }
}
.brand-title { font-family: var(--font-mono); font-size: 13px; font-weight: 600; letter-spacing: 0.08em; color: var(--text-primary); white-space: nowrap; }
.meta-pill {
  font-family: var(--font-mono); font-size: 11px; color: var(--text-secondary); padding: 2px 7px;
  border: 1px solid var(--border-hairline); border-radius: 3px; background: var(--bg-canvas); white-space: nowrap;
}
.seg-group { display: inline-flex; border: 1px solid var(--border-hairline); border-radius: 3px; overflow: hidden; background: var(--bg-canvas); }
.seg-btn {
  appearance: none; border: none; background: transparent; color: var(--text-secondary);
  font-family: var(--font-mono); font-size: 11px; padding: 4px 8px; cursor: pointer;
  border-right: 1px solid var(--border-hairline); transition: background 0.12s, color 0.12s; white-space: nowrap;
}
.seg-btn:last-child { border-right: none; }
.seg-btn:hover { color: var(--text-primary); background: var(--bg-row-hover); }
.seg-btn.active { color: var(--accent); background: var(--accent-bg); font-weight: 600; }
.ctrl-btn {
  appearance: none; background: var(--bg-canvas); color: var(--text-primary);
  border: 1px solid var(--border-hairline); border-radius: 3px; padding: 4px 10px;
  font-family: var(--font-mono); font-size: 11px; cursor: pointer;
  display: inline-flex; align-items: center; gap: 5px;
  transition: border-color 0.12s, background 0.12s; white-space: nowrap;
}
.ctrl-btn:hover { border-color: var(--border-strong); background: var(--bg-row-hover); }
.ctrl-btn.authed { border-color: var(--status-ok); color: var(--status-ok); }
.kbd { font-size: 10px; color: var(--text-muted); border: 1px solid var(--border-hairline); border-radius: 2px; padding: 0 3px; }

/* Inline Auth Banner */
.banner {
  display: none; align-items: center; justify-content: space-between; gap: 12px;
  padding: 8px 20px; background: var(--bg-surface-alt); border-bottom: 1px solid var(--border-hairline); flex-wrap: wrap;
}
.banner.visible { display: flex; }
.banner.error-banner { border-bottom-color: var(--status-err); background: var(--status-err-bg); }
.banner-msg { font-size: 12px; color: var(--text-secondary); }
.banner.error-banner .banner-msg { color: var(--status-err); }
.auth-form { display: flex; align-items: center; gap: 6px; }
.auth-input, .filter-input {
  background: var(--bg-canvas); border: 1px solid var(--border-strong); color: var(--text-primary);
  font-family: var(--font-mono); font-size: 12px; padding: 4px 8px; border-radius: 3px; outline: none;
}
.auth-input { width: 240px; }
.filter-input { width: 190px; font-size: 11px; padding: 3px 8px; }
.auth-input::placeholder, .filter-input::placeholder { color: var(--text-muted); }
.auth-input:focus, .filter-input:focus { border-color: var(--accent); }

/* KPI Strip */
.kpi-strip { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); border-bottom: 1px solid var(--border-hairline); background: var(--bg-surface); }
.kpi-tile { padding: 12px 18px; border-right: 1px solid var(--border-hairline); display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.kpi-tile:last-child { border-right: none; }
.kpi-label {
  font-size: 10px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-secondary);
  display: flex; align-items: center; justify-content: space-between; gap: 6px;
}
.kpi-value {
  font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 20px; font-weight: 600;
  color: var(--text-primary); line-height: 1.2; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.kpi-sub {
  font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 11px; color: var(--text-secondary);
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
}
.kpi-bar-wrap { margin-top: 2px; height: 6px; width: 100%; }

/* Workspace Split & Sections */
.workspace { flex: 1; display: grid; grid-template-columns: minmax(0, 1.45fr) minmax(420px, 1fr); min-height: 0; overflow: hidden; }
.primary-pane { border-right: 1px solid var(--border-hairline); display: flex; flex-direction: column; min-width: 0; min-height: 0; overflow: hidden; }
.rail-pane { display: flex; flex-direction: column; min-width: 0; min-height: 0; overflow: hidden; background: var(--bg-surface-alt); }
.section { display: flex; flex-direction: column; border-bottom: 1px solid var(--border-hairline); min-width: 0; }
.section:last-child { border-bottom: none; flex: 1; min-height: 0; }
.section-head {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 9px 18px; background: var(--bg-surface); border-bottom: 1px solid var(--border-hairline); flex-wrap: wrap;
}
.section-title { font-size: 11px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-secondary); }
.section-meta { font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); }
.section-toolbar {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 7px 18px; background: var(--bg-surface-alt); border-bottom: 1px solid var(--border-hairline); flex-wrap: wrap;
}

/* Tables */
.table-wrap { width: 100%; overflow-x: auto; }
.table-scroll-programs { max-height: 42vh; overflow-y: auto; }
.table-scroll-tools { flex: 1 1 0; min-height: 0; overflow-y: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; }
thead th { position: sticky; top: 0; z-index: 2; background: var(--bg-surface); }
th {
  font-size: 10px; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase;
  color: var(--text-muted); padding: 7px 14px; border-bottom: 1px solid var(--border-hairline); white-space: nowrap;
}
td { padding: 7px 14px; border-bottom: 1px solid var(--border-hairline); vertical-align: middle; color: var(--text-primary); }
tbody tr:hover { background: var(--bg-row-hover); }
tbody tr:last-child td { border-bottom: none; }
.cell-trunc { max-width: 220px; }
.empty-row { text-align: center; color: var(--text-muted); padding: 22px 14px; font-family: var(--font-mono); font-size: 12px; }

/* Badges, Progress & Latency */
.badge {
  display: inline-flex; align-items: center; gap: 5px; font-family: var(--font-mono); font-size: 10px;
  font-weight: 600; letter-spacing: 0.04em; padding: 2px 6px; border-radius: 3px; text-transform: uppercase; white-space: nowrap;
}
.badge-ok { color: var(--status-ok); background: var(--status-ok-bg); }
.badge-busy { color: var(--status-busy); background: var(--status-busy-bg); }
.badge-err { color: var(--status-err); background: var(--status-err-bg); }
.badge-client { color: var(--status-client); background: var(--status-client-bg); }
.badge-accent { color: var(--accent); background: var(--accent-bg); }
.badge-muted { color: var(--text-secondary); background: var(--badge-muted-bg); }
.prog-cell { min-width: 170px; }
.prog-track { height: 5px; background: var(--track-bg); border-radius: 2px; overflow: hidden; margin-bottom: 3px; }
.prog-fill { height: 100%; background: var(--accent); transition: width 0.25s ease; }
.prog-fill.busy { background: var(--status-busy); }
.prog-fill.ok { background: var(--status-ok); }
.prog-fill.err { background: var(--status-err); }
.prog-stage { font-size: 11px; color: var(--text-secondary); max-width: 240px; }
.lat-bar-cell { min-width: 140px; }
.lat-svg { display: block; width: 100%; height: 14px; }

/* Plugins Expandable Rows */
.plugins-grid { display: flex; flex-direction: column; gap: 1px; background: var(--border-hairline); max-height: 45vh; overflow-y: auto; }
.plugin-card { padding: 6px 12px; background: var(--bg-surface-alt); display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.plugin-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; cursor: pointer; user-select: none; min-height: 22px; }
.plugin-top:hover .plugin-name { color: var(--accent); }
.plugin-left { display: inline-flex; align-items: center; gap: 6px; min-width: 0; flex: 1 1 auto; }
.plugin-chevron { font-size: 9px; color: var(--text-muted); width: 10px; flex-shrink: 0; transition: transform 0.12s; }
.plugin-card.expanded .plugin-chevron { transform: rotate(90deg); }
.plugin-name { font-weight: 600; font-size: 12px; color: var(--text-primary); }
.plugin-right { display: inline-flex; align-items: center; gap: 8px; flex-shrink: 0; }
.plugin-inline-stat { font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 11px; color: var(--text-secondary); white-space: nowrap; }
.plugin-kv-grid { display: none; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 5px 10px; padding-top: 6px; margin-top: 2px; border-top: 1px dashed var(--border-hairline); }
.plugin-card.expanded .plugin-kv-grid { display: grid; }
.plugin-kv { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.plugin-kv-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.plugin-kv-val { font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 12px; font-weight: 600; color: var(--text-primary); }
.slot-dots { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; margin-top: 2px; }
.slot-dot { width: 8px; height: 8px; border-radius: 2px; background: var(--status-ok); }
.slot-dot.busy { background: var(--status-busy); }
.slot-dot.down { background: var(--status-err); }
.plugin-live-bar {
  display: flex; align-items: center; gap: 6px; margin-top: 2px; padding: 4px 7px; border-radius: 3px;
  border: 1px solid var(--status-client-border); background: var(--status-busy-bg);
  font-family: var(--font-mono); font-size: 11px; line-height: 1.25; color: var(--text-primary); min-width: 0;
}
.task-pulse-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--status-busy); flex-shrink: 0; animation: pulse-busy 1.5s infinite; }
.plugin-live-text { flex: 1; min-width: 0; }
.plugin-live-more { flex-shrink: 0; font-size: 10px; font-weight: 600; color: var(--status-busy); }

/* Tabbed Right-Bottom Live Feed (Plugin Tasks + Error Feed) */
.feed-head { padding: 0 14px; min-height: 36px; gap: 8px; }
.feed-tabs { display: flex; align-items: stretch; gap: 2px; min-width: 0; }
.feed-tab {
  appearance: none; border: none; border-bottom: 2px solid transparent; background: transparent;
  color: var(--text-muted); font-family: var(--font-sans); font-size: 11px; font-weight: 600;
  letter-spacing: 0.07em; text-transform: uppercase; padding: 9px 10px 7px; cursor: pointer;
  display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; transition: color 0.12s, border-color 0.12s;
}
.feed-tab:hover { color: var(--text-primary); }
.feed-tab.active { color: var(--text-primary); border-bottom-color: var(--accent); }
.tab-badge {
  font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 10px; font-weight: 600;
  padding: 1px 5px; border-radius: 3px; background: var(--badge-muted-bg); color: var(--text-secondary);
  letter-spacing: 0; text-transform: none;
}
.tab-badge.busy { background: var(--status-busy-bg); color: var(--status-busy); }
.tab-badge.err { background: var(--status-err-bg); color: var(--status-err); }
.feed-toolbar { padding: 6px 14px; gap: 6px; }
.feed-pane-hidden { display: none !important; }
.task-list, .error-list { display: flex; flex-direction: column; flex: 1 1 0; min-height: 0; overflow-y: auto; }
.task-item { padding: 7px 14px; border-bottom: 1px solid var(--border-hairline); border-left: 3px solid var(--status-ok); display: flex; flex-direction: column; gap: 3px; }
.task-item:last-child, .error-item:last-child { border-bottom: none; }
.task-item.task-running { border-left-color: var(--status-busy); background: var(--status-busy-bg); }
.task-item.task-warn { border-left-color: var(--status-client-border); }
.task-item.task-err { border-left-color: var(--status-err); }
.task-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-width: 0; }
.task-main { display: inline-flex; align-items: center; gap: 5px; min-width: 0; flex: 1; overflow: hidden; font-family: var(--font-mono); font-size: 11px; }
.task-action { font-weight: 600; color: var(--text-primary); flex-shrink: 0; }
.task-target { color: var(--text-secondary); min-width: 0; }
.task-meta { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; font-family: var(--font-mono); font-variant-numeric: tabular-nums; font-size: 10px; color: var(--text-muted); }
.task-sub { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-family: var(--font-mono); font-size: 11px; color: var(--text-secondary); min-width: 0; }
.task-summary { min-width: 0; flex: 1; }
.task-summary.is-error { color: var(--status-err); }
.task-worker { font-family: var(--font-mono); font-size: 10px; color: var(--text-muted); padding: 0 4px; border: 1px solid var(--border-hairline); border-radius: 2px; background: var(--bg-canvas); flex-shrink: 0; }

.error-item { padding: 8px 16px; border-bottom: 1px solid var(--border-hairline); border-left: 3px solid var(--status-err); display: flex; flex-direction: column; gap: 4px; }
.error-item.severity-client { border-left-color: var(--status-client-border); opacity: 0.9; }
.error-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.error-tool { font-family: var(--font-mono); font-size: 12px; color: var(--text-primary); display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.error-ts { font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); }
.error-msg { font-family: var(--font-mono); font-size: 11px; color: var(--text-secondary); word-break: break-word; }

/* Footer & Responsive */
.footer {
  padding: 6px 20px; border-top: 1px solid var(--border-hairline); background: var(--bg-surface);
  display: flex; align-items: center; justify-content: space-between; font-family: var(--font-mono);
  font-size: 11px; color: var(--text-muted); flex-wrap: wrap; gap: 10px;
}
@media (max-width: 1180px) {
  .shell { height: auto; min-height: 100vh; overflow: visible; }
  .kpi-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .kpi-tile { border-bottom: 1px solid var(--border-hairline); }
  .workspace { grid-template-columns: 1fr; overflow: visible; }
  .primary-pane, .rail-pane { overflow: visible; }
  .primary-pane { border-right: none; border-bottom: 1px solid var(--border-hairline); }
  .table-scroll-tools { max-height: 420px; }
  .task-list, .error-list { min-height: 280px; max-height: 420px; }
}
@media (max-width: 640px) {
  .kpi-strip, .plugins-grid { grid-template-columns: 1fr; }
  .plugin-card { border-right: none; border-bottom: 1px solid var(--border-hairline); }
  .plugin-card:last-child { border-bottom: none; }
  .auth-input, .filter-input { width: 150px; }
}
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand-group">
      <span id="pulse-dot" class="pulse-dot" title="Engine status"></span>
      <span class="brand-title">GHIDRA-MCP // ENGINE MONITOR</span>
      <span id="meta-version" class="meta-pill">v--</span>
      <span id="meta-uptime" class="meta-pill">up --</span>
    </div>
    <div class="topbar-controls">
      <div class="seg-group" role="group" aria-label="Auto refresh interval">
        <button class="seg-btn active" data-interval="2000">2s</button>
        <button class="seg-btn" data-interval="5000">5s</button>
        <button class="seg-btn" data-interval="0">Paused</button>
      </div>
      <button id="btn-theme" class="ctrl-btn" type="button" title="Toggle light/dark theme" aria-label="Toggle light/dark theme">Light</button>
      <button id="btn-refresh" class="ctrl-btn" type="button" title="Refresh now (shortcut: R)">Refresh <span class="kbd">R</span></button>
      <button id="btn-auth" class="ctrl-btn" type="button" title="Configure Bearer token">Auth</button>
    </div>
  </header>

  <div id="auth-banner" class="banner">
    <span id="auth-banner-msg" class="banner-msg">Bearer token for /api/dashboard (stored locally in browser).</span>
    <form id="auth-form" class="auth-form">
      <input id="auth-input" class="auth-input" type="password" placeholder="Paste Bearer token..." autocomplete="off">
      <button type="submit" class="ctrl-btn">Save</button>
      <button type="button" id="btn-auth-clear" class="ctrl-btn">Clear</button>
      <button type="button" id="btn-auth-close" class="ctrl-btn">Close</button>
    </form>
  </div>

  <section class="kpi-strip" aria-label="Key Performance Indicators">
    <div class="kpi-tile">
      <div class="kpi-label"><span>Active Programs (In Use)</span><span id="kpi-prog-cap" class="mono">cap --</span></div>
      <div id="kpi-prog-val" class="kpi-value">0</div>
      <div class="kpi-sub"><span id="kpi-prog-restorable">0 On Disk (Restorable)</span></div>
    </div>
    <div class="kpi-tile">
      <div class="kpi-label"><span>Running Jobs</span><span id="kpi-jobs-total" class="mono">0 total</span></div>
      <div id="kpi-jobs-val" class="kpi-value">0</div>
      <div class="kpi-sub"><span id="kpi-jobs-completed">0 Completed</span></div>
    </div>
    <div class="kpi-tile">
      <div class="kpi-label"><span>Memory (RSS / Limit)</span><span id="kpi-mem-pct" class="mono">0%</span></div>
      <div id="kpi-mem-val" class="kpi-value">-- / --</div>
      <div id="kpi-mem-bar" class="kpi-bar-wrap"></div>
    </div>
    <div class="kpi-tile">
      <div class="kpi-label"><span>Throughput &amp; Errors</span><span id="kpi-err-rate" class="mono">0.0% err</span></div>
      <div id="kpi-qps-val" class="kpi-value">0.00 qps</div>
      <div class="kpi-sub"><span id="kpi-calls-val">0 calls</span><span id="kpi-sparkline"></span></div>
    </div>
    <div class="kpi-tile">
      <div class="kpi-label"><span>Decompiler Pool</span><span id="kpi-dec-hit" class="mono">hit --%</span></div>
      <div id="kpi-dec-val" class="kpi-value">0 / 0 / 0</div>
      <div class="kpi-sub"><span>active / idle / limit</span></div>
    </div>
  </section>

  <main class="workspace">
    <div class="primary-pane">
      <section class="section">
        <div class="section-head">
          <span class="section-title">Programs &amp; Analysis Jobs</span>
          <span id="programs-meta" class="section-meta">0 active, 0 on disk</span>
        </div>
        <div class="section-toolbar">
          <div class="seg-group" id="program-tabs" role="tablist" aria-label="Program filter tabs">
            <button type="button" class="seg-btn active" role="tab" aria-selected="true" data-prog-tab="active" id="tab-prog-active">Active (0)</button>
            <button type="button" class="seg-btn" role="tab" aria-selected="false" data-prog-tab="restorable" id="tab-prog-restorable">Restorable (0)</button>
            <button type="button" class="seg-btn" role="tab" aria-selected="false" data-prog-tab="all" id="tab-prog-all">All (0)</button>
          </div>
          <input id="programs-search" class="filter-input" type="search" placeholder="Search name or ID..." aria-label="Search programs">
        </div>
        <div class="table-wrap table-scroll-programs">
          <table>
            <thead><tr><th>Program</th><th>ID</th><th>State</th><th>Lock</th><th>Analysis Progress</th><th>Elapsed</th></tr></thead>
            <tbody id="programs-tbody"><tr><td colspan="6" class="empty-row">Waiting for telemetry...</td></tr></tbody>
          </table>
        </div>
      </section>

      <section class="section">
        <div class="section-head">
          <span class="section-title">Tool Latency &amp; Throughput</span>
          <span id="tools-meta" class="section-meta">0 tools</span>
        </div>
        <div class="table-wrap table-scroll-tools">
          <table>
            <thead><tr><th>Tool</th><th>Calls</th><th>p50</th><th>p95</th><th>Max</th><th>Latency Distribution</th><th>Err %</th></tr></thead>
            <tbody id="tools-tbody"><tr><td colspan="7" class="empty-row">No tool invocations recorded yet.</td></tr></tbody>
          </table>
        </div>
      </section>
    </div>

    <aside class="rail-pane">
      <section class="section">
        <div class="section-head">
          <span class="section-title">Plugins &amp; Sidecars</span>
          <span id="plugins-meta" class="section-meta"></span>
        </div>
        <div id="plugins-container" class="plugins-grid"><div class="empty-row">Loading plugin status...</div></div>
      </section>

      <section class="section">
        <div class="section-head feed-head">
          <div class="feed-tabs" id="feed-tabs" role="tablist" aria-label="Live feed tabs">
            <button type="button" class="feed-tab active" role="tab" aria-selected="true" data-feed-tab="tasks" id="tab-feed-tasks">Plugin Tasks <span id="feed-tasks-badge" class="tab-badge">0</span></button>
            <button type="button" class="feed-tab" role="tab" aria-selected="false" data-feed-tab="errors" id="tab-feed-errors">Error Feed <span id="feed-errors-badge" class="tab-badge">0</span></button>
            <button type="button" class="feed-tab" role="tab" aria-selected="false" data-feed-tab="feedback" id="tab-feed-feedback">AI Feedback <span id="feed-feedback-badge" class="tab-badge">0</span></button>
          </div>
          <span id="feed-meta" class="section-meta"></span>
        </div>
        <div class="section-toolbar feed-toolbar">
          <div class="seg-group" id="task-filters" role="group" aria-label="Filter plugin tasks">
            <button type="button" class="seg-btn active" data-task-plugin="all" id="task-pill-all">All</button>
            <button type="button" class="seg-btn" data-task-plugin="unidbg" id="task-pill-unidbg">Unidbg</button>
            <button type="button" class="seg-btn" data-task-plugin="symexec" id="task-pill-symexec">SymExec</button>
            <button type="button" class="seg-btn" data-task-plugin="jadx" id="task-pill-jadx">JADX</button>
            <button type="button" class="seg-btn" data-task-plugin="dotnet" id="task-pill-dotnet">DotNet</button>
            <button type="button" class="seg-btn" data-task-plugin="wasm" id="task-pill-wasm">WASM</button>
            <button type="button" class="seg-btn" data-task-plugin="js" id="task-pill-js">JS</button>
            <button type="button" class="seg-btn" data-task-plugin="triage" id="task-pill-triage">Triage</button>
          </div>
          <div class="seg-group feed-pane-hidden" id="error-filters" role="group" aria-label="Filter errors by severity">
            <button type="button" class="seg-btn active" data-err-filter="all" id="err-pill-all">All (0)</button>
            <button type="button" class="seg-btn" data-err-filter="server" id="err-pill-server">Server (0)</button>
            <button type="button" class="seg-btn" data-err-filter="client" id="err-pill-client">Client (0)</button>
          </div>
          <div class="seg-group feed-pane-hidden" id="feedback-filters" role="group" aria-label="Filter AI feedback by category">
            <button type="button" class="seg-btn active" data-fb-filter="all" id="fb-pill-all">All</button>
            <button type="button" class="seg-btn" data-fb-filter="bug" id="fb-pill-bug">Bug</button>
            <button type="button" class="seg-btn" data-fb-filter="missing_capability" id="fb-pill-missing">Missing</button>
            <button type="button" class="seg-btn" data-fb-filter="bad_result" id="fb-pill-bad">Bad Result</button>
            <button type="button" class="seg-btn" data-fb-filter="ux_friction" id="fb-pill-ux">UX</button>
            <button type="button" class="seg-btn" data-fb-filter="doc_misleading" id="fb-pill-doc">Doc</button>
          </div>
        </div>
        <div id="tasks-container" class="task-list"><div class="empty-row">No plugin tasks recorded yet.</div></div>
        <div id="errors-container" class="error-list feed-pane-hidden"><div class="empty-row">No recent errors.</div></div>
        <div id="feedback-container" class="error-list feed-pane-hidden"><div class="empty-row">No AI feedback recorded yet.</div></div>
      </section>
    </aside>
  </main>

  <footer class="footer">
    <span id="footer-sys">CPU: -- | Load: --</span>
    <span id="footer-sync">Last sync: --</span>
  </footer>
</div>

<script>
(function () {
  "use strict";

  const TOKEN_KEY = "ghidra_mcp_dashboard_token";
  const THEME_KEY = "ghidra_mcp_dashboard_theme";
  const PLUGIN_LABELS = {
    unidbg: "Unidbg", symexec: "SymExec", jadx: "JADX", dotnet: "DotNet",
    wasm: "WASM", js: "JS", triage: "Triage"
  };
  const WARN_STATUSES = new Set([
    "insn_limit", "timeout", "timed_out", "partial", "cancelled", "canceled", "busy", "unsat"
  ]);
  const OK_STATUSES = new Set(["ok", "done", "completed", "sat"]);

  function readStore(key, fallback) {
    try { return window.localStorage.getItem(key) || fallback; } catch (_) { return fallback; }
  }
  function writeStore(key, val) {
    try {
      if (val) window.localStorage.setItem(key, val);
      else window.localStorage.removeItem(key);
    } catch (_) {}
  }

  const state = {
    intervalMs: 2000,
    timerId: null,
    inFlight: false,
    failCount: 0,
    qpsHistory: [],
    programTab: "active",
    programSearch: "",
    feedbackFilter: "all",
    feedTab: "tasks",
    taskPluginFilter: "all",
    errorFilter: "all",
    expandedPlugins: {},
    lastSnapshot: null,
    theme: readStore(THEME_KEY, "dark") === "light" ? "light" : "dark",
    token: readStore(TOKEN_KEY, "")
  };

  const $ = (id) => document.getElementById(id);
  const pad2 = (n) => String(n).padStart(2, "0");

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    const btn = $("btn-theme");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "Light" : "Dark";
      btn.setAttribute("aria-pressed", state.theme === "light" ? "true" : "false");
    }
    writeStore(THEME_KEY, state.theme);
  }

  function fmtBytes(bytes) {
    let val = Number(bytes || 0);
    if (!isFinite(val) || val <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) { val /= 1024; idx += 1; }
    return val.toFixed(val >= 100 ? 0 : 1) + " " + units[idx];
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d > 0 ? d + "d " + pad2(h) + "h " + pad2(m) + "m" : pad2(h) + ":" + pad2(m) + ":" + pad2(s % 60);
  }

  function fmtElapsed(sec) {
    if (sec == null || !isFinite(Number(sec))) return "--";
    const n = Number(sec);
    return n < 60 ? n.toFixed(1) + "s" : Math.floor(n / 60) + "m " + pad2(Math.floor(n % 60)) + "s";
  }

  function fmtMs(ms) {
    const n = Number(ms || 0);
    if (!isFinite(n)) return "--";
    return n >= 1000 ? (n / 1000).toFixed(2) + "s" : n.toFixed(1) + "ms";
  }

  function fmtMb(val) {
    if (val == null || val === "") return "--";
    const n = Number(val);
    return isFinite(n) ? n.toFixed(1) : "--";
  }

  function fmtTimeShort(iso) {
    if (!iso) return "--:--:--";
    const m = String(iso).match(/T(\d{2}:\d{2}:\d{2})/);
    return m ? m[1] : String(iso).slice(0, 19);
  }

  function isJobActive(job) {
    const st = job ? String(job.status || "").toLowerCase() : "";
    return st === "running" || st === "queued" || st === "cancelling";
  }

  function fmtSlotTask(ct) {
    if (!ct || typeof ct !== "object") return "";
    const main = [ct.action, ct.target].filter(Boolean).join(" ");
    const dur = ct.elapsed_ms != null ? " (" + fmtMs(ct.elapsed_ms) + ")" : "";
    return main ? " — " + main + dur : "";
  }

  function fmtTaskLine(t, includeClient) {
    const w = t.worker ? (t.worker + ": ") : "";
    const b = [t.action || "running", t.target || ""].filter(Boolean).join(" ");
    const d = t.elapsed_ms != null ? (" · " + fmtMs(t.elapsed_ms)) : "";
    const c = includeClient && t.client_name ? (" [" + t.client_name + "]") : "";
    return w + b + d + c;
  }

  function renderPluginLiveBar(plugin) {
    const tasks = plugin && Array.isArray(plugin.active_tasks) ? plugin.active_tasks : [];
    if (!tasks.length) return "";
    const fullTitle = tasks.map((item) => fmtTaskLine(item, true)).join("\n");
    const moreHtml = tasks.length > 1 ? '<span class="plugin-live-more">+' + esc(tasks.length - 1) + " more</span>" : "";
    return '<div class="plugin-live-bar" title="' + esc(fullTitle) + '">' +
      '<span class="task-pulse-dot" aria-hidden="true"></span>' +
      '<span class="plugin-live-text">' + esc(fmtTaskLine(tasks[0], false)) + "</span>" + moreHtml + "</div>";
  }

  function taskStatusMeta(status) {
    const raw = String(status || "ok").trim();
    const norm = raw.toLowerCase();
    const label = raw.toUpperCase() || "OK";
    if (OK_STATUSES.has(norm)) return { badgeCls: "badge-ok", itemCls: "task-item", label: label };
    if (WARN_STATUSES.has(norm)) return { badgeCls: "badge-busy", itemCls: "task-item task-warn", label: label };
    return { badgeCls: "badge-err", itemCls: "task-item task-err", label: label };
  }

  function applyFeedTab(tab) {
    state.feedTab = (tab === "errors" || tab === "feedback") ? tab : "tasks";
    document.querySelectorAll("[data-feed-tab]").forEach((b) => {
      const active = b.getAttribute("data-feed-tab") === state.feedTab;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    const showTasks = state.feedTab === "tasks";
    const showErrors = state.feedTab === "errors";
    const showFeedback = state.feedTab === "feedback";
    [
      ["task-filters", !showTasks], ["error-filters", !showErrors], ["feedback-filters", !showFeedback],
      ["tasks-container", !showTasks], ["errors-container", !showErrors], ["feedback-container", !showFeedback]
    ].forEach(([id, hidden]) => { const el = $(id); if (el) el.classList.toggle("feed-pane-hidden", hidden); });
    if (state.lastSnapshot) {
      renderPluginTasksSection(state.lastSnapshot);
      renderErrorsSection(state.lastSnapshot);
      renderFeedbackSection(state.lastSnapshot);
    }
  }

  function renderMemBarSvg(pct) {
    const c = Math.max(0, Math.min(100, Number(pct || 0)));
    const color = c >= 85 ? "var(--status-err)" : (c >= 68 ? "var(--status-busy)" : "var(--status-ok)");
    return '<svg width="100%" height="6" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">' +
      '<rect x="0" y="0" width="100" height="6" rx="2" fill="var(--track-bg)"></rect>' +
      '<rect x="0" y="0" width="' + c.toFixed(1) + '" height="6" rx="2" fill="' + color + '"></rect></svg>';
  }

  function renderSparklineSvg(values) {
    if (!values || values.length < 2) return "";
    const maxVal = Math.max(...values, 0.1), w = 68, h = 16, step = w / Math.max(1, values.length - 1);
    const pts = values.map((v, i) => (i * step).toFixed(1) + "," + (h - 2 - (Math.max(0, v) / maxVal) * (h - 4)).toFixed(1)).join(" ");
    return '<svg width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + " " + h + '" aria-hidden="true">' +
      '<polyline fill="none" stroke="var(--accent)" stroke-width="1.5" points="' + pts + '"></polyline></svg>';
  }

  function renderLatencyBarSvg(p50, p95, maxMs, scaleMax) {
    const denom = Math.max(1, scaleMax || 1);
    const pct = (v) => Math.min(100, (Math.max(0, v) / denom) * 100);
    return '<svg class="lat-svg" viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true">' +
      '<rect x="0" y="4" width="100" height="4" rx="1" fill="var(--track-bg)"></rect>' +
      '<rect x="0" y="4" width="' + pct(maxMs).toFixed(1) + '" height="4" rx="1" fill="var(--status-busy-bg)"></rect>' +
      '<rect x="0" y="3" width="' + pct(p95).toFixed(1) + '" height="6" rx="1" fill="var(--accent)"></rect>' +
      '<rect x="0" y="2" width="' + Math.max(1.2, pct(p50)).toFixed(1) + '" height="8" rx="1" fill="var(--status-ok)"></rect></svg>';
  }

  function updateAuthButton() {
    const btn = $("btn-auth");
    btn.classList.toggle("authed", Boolean(state.token));
    btn.textContent = state.token ? "Auth: Set" : "Auth";
  }

  function showBanner(msg, isError) {
    const banner = $("auth-banner");
    $("auth-banner-msg").textContent = msg;
    banner.classList.add("visible");
    banner.classList.toggle("error-banner", Boolean(isError));
  }

  function hideBanner() { $("auth-banner").classList.remove("visible", "error-banner"); }

  function setPulse(status) {
    const dot = $("pulse-dot");
    dot.classList.remove("busy", "error");
    if (status === "error" || status === "degraded") dot.classList.add("error");
    else if (status === "busy") dot.classList.add("busy");
  }

  function badge(cls, text) { return '<span class="badge ' + cls + '">' + text + "</span>"; }

  const PROG_BADGES = {
    active: ["badge-ok", "IN USE"], restorable: ["badge-muted", "ON DISK"],
    completed: ["badge-ok", "COMPLETED"], failed: ["badge-err", "FAILED"], error: ["badge-err", "FAILED"]
  };
  function programStateBadge(st, job) {
    const s = String(st || "active").toLowerCase();
    if (s === "analyzing" || isJobActive(job) || s === "running" || s === "queued" || s === "cancelling") return badge("badge-busy", "LOADING");
    const entry = PROG_BADGES[s];
    return entry ? badge(entry[0], entry[1]) : badge("badge-muted", esc(s));
  }

  function lockBadge(lockStatus, readers) {
    const ls = String(lockStatus || "idle").toLowerCase();
    if (ls === "write" || ls === "queued") return badge("badge-busy", ls.toUpperCase());
    if (ls === "read") return badge("badge-accent", "READ(" + esc(readers || 1) + ")");
    return badge("badge-muted", "IDLE");
  }

  function pluginBadge(status) {
    const s = String(status || "DISABLED").toUpperCase();
    if (s === "CONNECTED" || s === "ONLINE") return badge("badge-ok", s);
    if (s === "DEGRADED" || s === "BUSY") return badge("badge-busy", s);
    if (s === "DISCONNECTED" || s === "BREAKER OPEN") return badge("badge-err", s);
    return badge("badge-muted", s === "IDLE" ? "IDLE" : "DISABLED");
  }

  function renderProgressCell(j, fallbackStage) {
    const pct = j.percent != null ? Math.max(0, Math.min(100, Number(j.percent))) : (j.status === "running" ? 15 : 0);
    const stageTxt = j.stage || j.message || j.status || fallbackStage;
    return '<div class="prog-cell"><div class="prog-track"><div class="prog-fill busy" style="width:' + pct.toFixed(1) + '%"></div></div>' +
      '<div class="prog-stage" title="' + esc(stageTxt) + '">' + esc(stageTxt) + " (" + pct.toFixed(0) + "%)</div></div>";
  }

  function renderProgramsSection(data) {
    const kpi = data.kpi || {};
    const programs = Array.isArray(data.programs) ? data.programs : [];
    const jobs = Array.isArray(data.analysis_jobs) ? data.analysis_jobs : [];
    const activeList = programs.filter((p) => String(p.state || "").toLowerCase() !== "restorable");
    const restorableList = programs.filter((p) => String(p.state || "").toLowerCase() === "restorable");

    $("tab-prog-active").textContent = "Active (" + activeList.length + ")";
    $("tab-prog-restorable").textContent = "Restorable (" + restorableList.length + ")";
    $("tab-prog-all").textContent = "All (" + programs.length + ")";
    $("programs-meta").textContent = activeList.length + " in use, " + restorableList.length + " on disk, " + (kpi.active_jobs || 0) + " running";

    let filtered = state.programTab === "active" ? activeList : (state.programTab === "restorable" ? restorableList : programs);
    const q = (state.programSearch || "").trim().toLowerCase();
    if (q) {
      filtered = filtered.filter((p) =>
        [p.name, p.program_id || p.short_id, p.fat_arch].some((v) => String(v || "").toLowerCase().includes(q))
      );
    }

    const seenPids = new Set(programs.map((p) => p.program_id).filter(Boolean));
    const orphanJobs = jobs.filter((j) => {
      if (j.program_id && seenPids.has(j.program_id)) return false;
      if (state.programTab === "restorable") return false;
      if (state.programTab === "active" && !isJobActive(j)) return false;
      if (!q) return true;
      return [j.job_id || j.short_job_id, j.program_id || j.short_program_id].some((v) => String(v || "").toLowerCase().includes(q));
    });

    const pTbody = $("programs-tbody");
    if (!filtered.length && !orphanJobs.length) {
      const emptyMsg = q ? "No programs match search filter."
        : (state.programTab === "active" ? "No active programs in memory. Switch to Restorable or All to browse on-disk programs." : "No programs in this view.");
      pTbody.innerHTML = '<tr><td colspan="6" class="empty-row">' + esc(emptyMsg) + "</td></tr>";
      return;
    }

    const rows = filtered.map((p) => {
      const pState = String(p.state || "active").toLowerCase();
      const j = p.job;
      let progHtml = '<span class="mono text-muted">--</span>';
      let elapsedHtml = "--";
      if (pState !== "restorable" && j) {
        if (isJobActive(j)) { progHtml = renderProgressCell(j, "analyzing"); elapsedHtml = fmtElapsed(j.elapsed_seconds); }
        else if (j.status === "failed") {
          const failTxt = j.stage || j.message || "analysis failed";
          progHtml = '<span class="badge badge-err">FAILED</span> <span class="mono text-muted" title="' + esc(failTxt) + '">' + esc(failTxt) + "</span>";
          elapsedHtml = fmtElapsed(j.elapsed_seconds);
        } else if (j.status === "completed") {
          progHtml = '<span class="mono text-muted">analyzed</span>';
          elapsedHtml = fmtElapsed(j.elapsed_seconds);
        }
      }
      return "<tr>" +
        '<td class="cell-trunc" title="' + esc(p.name) + '">' + esc(p.name) + (p.fat_arch ? ' <span class="badge badge-muted">' + esc(p.fat_arch) + "</span>" : "") + "</td>" +
        '<td class="mono">' + esc(p.short_id || (p.program_id || "").slice(0, 8)) + "</td>" +
        "<td>" + programStateBadge(pState, pState === "restorable" ? null : j) + "</td>" +
        "<td>" + lockBadge(p.lock_status, p.lock_readers) + "</td>" +
        "<td>" + progHtml + "</td>" +
        '<td class="mono">' + esc(elapsedHtml) + "</td></tr>";
    });

    orphanJobs.forEach((j) => {
      const progHtml = isJobActive(j) ? renderProgressCell(j, "") : '<span class="mono text-muted">' + esc(j.status || "--") + "</span>";
      rows.push(
        "<tr>" +
        '<td class="cell-trunc">job:' + esc(j.short_job_id || j.job_id || "--") + "</td>" +
        '<td class="mono">' + esc(j.short_program_id || (j.program_id || "").slice(0, 8) || "--") + "</td>" +
        "<td>" + programStateBadge(j.status, j) + "</td>" +
        "<td>" + lockBadge("idle", 0) + "</td>" +
        "<td>" + progHtml + "</td>" +
        '<td class="mono">' + esc(fmtElapsed(j.elapsed_seconds)) + "</td></tr>"
      );
    });
    pTbody.innerHTML = rows.join("");
  }

  function renderTaskRow(t, isRunning) {
    const pKey = String(t.plugin || "").toLowerCase();
    const pLabel = PLUGIN_LABELS[pKey] || pKey || "plugin";
    const workerHtml = t.worker ? '<span class="task-worker">' + esc(t.worker) + "</span>" : "";
    const clientHtml = t.client_name ? '<span class="text-muted">' + esc(t.client_name) + "</span>" : "";
    const targetTxt = t.target || "";
    let itemCls, statusBadge, pluginBadgeCls, metaTail, subHtml;
    if (isRunning) {
      itemCls = "task-item task-running";
      statusBadge = '<span class="badge badge-busy"><span class="task-pulse-dot" aria-hidden="true"></span>RUNNING</span>';
      pluginBadgeCls = "badge-accent";
      metaTail = "<span>" + esc(fmtMs(t.elapsed_ms)) + "</span>";
      subHtml = clientHtml ? '<div class="task-sub"><span class="task-summary"></span>' + clientHtml + "</div>" : "";
    } else {
      const sm = taskStatusMeta(t.status);
      itemCls = sm.itemCls;
      statusBadge = '<span class="badge ' + sm.badgeCls + '">' + esc(sm.label) + "</span>";
      pluginBadgeCls = "badge-muted";
      metaTail = "<span>" + esc(fmtMs(t.duration_ms)) + "</span><span>" + esc(fmtTimeShort(t.finished_at)) + "</span>";
      const detailTxt = t.error ? t.error : (t.summary || "");
      const detailCls = t.error ? "task-summary is-error" : "task-summary";
      subHtml = (detailTxt || clientHtml)
        ? '<div class="task-sub"><span class="' + detailCls + '" title="' + esc(detailTxt) + '">' + esc(detailTxt) + "</span>" + clientHtml + "</div>"
        : "";
    }
    return '<div class="' + itemCls + '"><div class="task-head"><span class="task-main">' +
      statusBadge + '<span class="badge ' + pluginBadgeCls + '">' + esc(pLabel) + "</span>" +
      '<span class="task-action">' + esc(t.action || "task") + "</span>" +
      (targetTxt ? '<span class="task-target" title="' + esc(targetTxt) + '">' + esc(targetTxt) + "</span>" : "") +
      '</span><span class="task-meta">' + workerHtml + metaTail + "</span></div>" + subHtml + "</div>";
  }

  function renderPluginTasksSection(data) {
    const pt = data && data.plugin_tasks && typeof data.plugin_tasks === "object" ? data.plugin_tasks : {};
    const allActive = Array.isArray(pt.active) ? pt.active : [];
    const allRecent = Array.isArray(pt.recent) ? pt.recent : [];

    const tasksBadge = $("feed-tasks-badge");
    if (tasksBadge) {
      tasksBadge.textContent = allActive.length > 0 ? allActive.length + " running" : String(allRecent.length);
      tasksBadge.classList.toggle("busy", allActive.length > 0);
    }
    const feedMeta = $("feed-meta");
    if (feedMeta && state.feedTab === "tasks") {
      feedMeta.textContent = allActive.length + " running · " + allRecent.length + " recent";
    }

    const filter = state.taskPluginFilter || "all";
    const byPlugin = (list) => filter === "all" ? list : list.filter((t) => String(t.plugin || "").toLowerCase() === filter);
    const active = byPlugin(allActive), recent = byPlugin(allRecent);
    const container = $("tasks-container");
    if (!container) return;

    if (!active.length && !recent.length) {
      const msg = (!allActive.length && !allRecent.length)
        ? "No plugin tasks recorded yet."
        : "No " + (PLUGIN_LABELS[filter] || filter) + " tasks recorded.";
      container.innerHTML = '<div class="empty-row">' + esc(msg) + "</div>";
      return;
    }
    container.innerHTML = active.map((t) => renderTaskRow(t, true)).concat(recent.map((t) => renderTaskRow(t, false))).join("");
  }

  function renderErrorsSection(data) {
    const errors = Array.isArray(data.recent_errors) ? data.recent_errors : [];
    const serverErrs = errors.filter((e) => (e.severity || "server") !== "client");
    const clientErrs = errors.filter((e) => e.severity === "client");

    const errBadge = $("feed-errors-badge");
    if (errBadge) {
      errBadge.textContent = String(errors.length);
      errBadge.classList.toggle("err", serverErrs.length > 0);
    }
    const feedMeta = $("feed-meta");
    if (feedMeta && state.feedTab === "errors") {
      feedMeta.textContent = errors.length + " total (" + serverErrs.length + " server)";
    }

    $("err-pill-all").textContent = "All (" + errors.length + ")";
    $("err-pill-server").textContent = "Server (" + serverErrs.length + ")";
    $("err-pill-client").textContent = "Client (" + clientErrs.length + ")";

    const filtered = state.errorFilter === "server" ? serverErrs : (state.errorFilter === "client" ? clientErrs : errors);
    const errEl = $("errors-container");
    if (!filtered.length) {
      errEl.innerHTML = '<div class="empty-row">' + esc(!errors.length ? "No recent errors." : "No " + state.errorFilter + " errors.") + "</div>";
      return;
    }
    errEl.innerHTML = filtered.map((e) => {
      const sev = e.severity === "client" ? "client" : "server";
      return '<div class="error-item severity-' + sev + '"><div class="error-head"><span class="error-tool">' +
        esc(e.tool) + ' <span class="badge ' + (sev === "client" ? "badge-client" : "badge-err") + '">' + esc(e.error_code || "ERROR") + "</span>" +
        ' <span class="badge badge-muted">' + esc(sev) + "</span></span>" +
        '<span class="error-ts">' + esc(fmtTimeShort(e.ts)) + "</span></div>" +
        '<div class="error-msg">' + esc(e.message || "") + "</div></div>";
    }).join("");
  }

  function renderFeedbackSection(data) {
    const fb = data.feedback && typeof data.feedback === "object" ? data.feedback : { enabled: false, total: 0, items: [] };
    const items = Array.isArray(fb.items) ? fb.items : [];
    const total = Number(fb.total || items.length || 0);
    const highCount = items.filter((f) => f.severity === "blocker" || f.severity === "high").length;

    const fbBadge = $("feed-feedback-badge");
    if (fbBadge) {
      fbBadge.textContent = String(total);
      fbBadge.classList.toggle("err", highCount > 0);
    }
    const feedMeta = $("feed-meta");
    if (feedMeta && state.feedTab === "feedback") {
      feedMeta.textContent = fb.enabled === false ? "disabled" : (total + " total (" + highCount + " high/blocker)");
    }

    const filtered = state.feedbackFilter === "all" ? items : items.filter((f) => f.category === state.feedbackFilter);
    const fbEl = $("feedback-container");
    if (!fbEl) return;
    if (!filtered.length) {
      fbEl.innerHTML = '<div class="empty-row">' + esc(!items.length ? "No AI feedback recorded yet." : "No " + state.feedbackFilter + " feedback.") + "</div>";
      return;
    }
    fbEl.innerHTML = filtered.map((f) => {
      const sev = String(f.severity || "medium").toLowerCase();
      const sevBadge = (sev === "blocker" || sev === "high") ? "badge-err" : (sev === "medium" ? "badge-busy" : "badge-muted");
      const itemSev = (sev === "blocker" || sev === "high") ? "server" : "client";
      const occ = Number(f.occurrences || 1);
      const reqIds = Array.isArray(f.related_request_ids) ? f.related_request_ids.slice(0, 3) : [];
      const metaParts = [];
      if (f.client_name && f.client_name !== "unknown") metaParts.push(f.client_name);
      if (f.program_id) metaParts.push("prog:" + f.program_id);
      if (reqIds.length) metaParts.push("req:" + reqIds.join(", "));
      const detailHtml = f.detail ? '<div class="error-msg" style="opacity:0.85;margin-top:3px">' + esc(f.detail) + "</div>" : "";
      const metaHtml = metaParts.length ? '<div class="error-msg mono" style="opacity:0.65;font-size:10px;margin-top:3px">' + esc(metaParts.join(" · ")) + "</div>" : "";
      return '<div class="error-item severity-' + itemSev + '"><div class="error-head"><span class="error-tool">' +
        esc(f.related_tool || "platform") +
        ' <span class="badge ' + sevBadge + '">' + esc(sev.toUpperCase()) + "</span>" +
        ' <span class="badge badge-muted">' + esc(f.category || "bug") + "</span>" +
        (occ > 1 ? ' <span class="badge badge-busy">×' + esc(occ) + "</span>" : "") +
        '</span><span class="error-ts">' + esc(fmtTimeShort(f.ts)) + "</span></div>" +
        '<div class="error-msg">' + esc(f.summary || "") + "</div>" + detailHtml + metaHtml + "</div>";
    }).join("");
  }

  function renderKvs(items) {
    return items.map(([label, value, title]) =>
      '<div class="plugin-kv"><span class="plugin-kv-label">' + esc(label) + "</span>" +
      '<span class="plugin-kv-val" title="' + esc(title != null ? title : value) + '">' + esc(value) + "</span></div>"
    ).join("");
  }

  function renderSlots(slots, ariaLabel, fmtSlot) {
    if (!Array.isArray(slots) || !slots.length) return "";
    return '<div class="slot-dots" aria-label="' + esc(ariaLabel) + '">' + slots.map((s) => {
      const info = fmtSlot ? fmtSlot(s) : {
        down: s.state === "down",
        busy: s.state === "busy" || Boolean(s.current_task),
        title: s.id + ": " + s.state + fmtSlotTask(s.current_task)
      };
      return '<span class="slot-dot ' + (info.down ? "down" : (info.busy ? "busy" : "")) + '" title="' + esc(info.title) + '"></span>';
    }).join("") + "</div>";
  }

  function renderPluginRow(key, shortTitle, spec) {
    const isExpanded = Boolean(state.expandedPlugins[key]);
    return '<div class="plugin-card' + (isExpanded ? " expanded" : "") + '" data-plugin-key="' + esc(key) + '">' +
      '<div class="plugin-top" data-plugin-toggle="' + esc(key) + '" title="' + esc(spec.label + " — click to expand details") + '">' +
        '<span class="plugin-left"><span class="plugin-chevron" aria-hidden="true">&#9654;</span>' +
        '<span class="plugin-name">' + esc(shortTitle) + "</span>" + (spec.slots || "") + "</span>" +
        '<span class="plugin-right"><span class="plugin-inline-stat">' + esc(spec.inline) + "</span>" + pluginBadge(spec.status) + "</span>" +
      '</div><div class="plugin-kv-grid">' + spec.kvs + "</div>" + renderPluginLiveBar(spec.plugin) + "</div>";
  }

  function poolSpec(p, fallbackLabel, ariaLabel, opts) {
    opts = opts || {};
    const inst = Boolean(opts.instances);
    const total = Number((inst ? p.instances_total : p.workers_total) || 0);
    const healthy = Number((inst ? p.instances_healthy : p.workers_healthy) || 0);
    const busy = Number((inst ? p.instances_busy : p.workers_busy) || 0);
    const calls = Number(opts.calls != null ? opts.calls : (p.calls || 0));
    const errors = Number(opts.errors != null ? opts.errors : (p.errors || 0));
    const lat = Number(p.avg_latency_ms || 0) > 0 ? fmtMs(p.avg_latency_ms) : "--";
    const p95 = Number(p.p95_latency_ms || 0) > 0 ? fmtMs(p.p95_latency_ms) : "--";
    const success = p.success_rate != null ? Number(p.success_rate).toFixed(1) + "%" : "--";
    const countItem = [inst ? "Instances" : "Workers", healthy + "/" + total + (busy > 0 ? " (" + busy + " busy)" : "")];
    const items = opts.kvItems ? opts.kvItems(countItem, calls, errors, success, lat, p95)
      : [countItem, ["Calls / Err", calls + " / " + errors], ["Success", success], ["Avg Latency", lat], ["P95 Latency", p95]];
    return {
      label: p.label || fallbackLabel,
      status: p.status,
      inline: healthy + "/" + total + " · " + calls + "/" + errors + (lat !== "--" ? " · " + lat : ""),
      slots: renderSlots(inst ? p.instance_slots : p.worker_slots, ariaLabel, opts.fmtSlot),
      kvs: renderKvs(items),
      plugin: p
    };
  }

  function renderPluginsSection(data) {
    const plugins = data.plugins || {};
    const getP = (k) => plugins[k] || { status: "DISABLED" };
    const triage = getP("triage"), unidbg = getP("unidbg"), jadx = getP("jadx");
    const symexec = getP("symexec"), dotnet = getP("dotnet"), wasm = getP("wasm"), js = getP("js");

    const pluginStatuses = Object.values(plugins);
    const metaEl = $("plugins-meta");
    if (metaEl) metaEl.textContent = pluginStatuses.filter((p) => Boolean(p && p.enabled)).length + "/" + pluginStatuses.length + " enabled";

    const tCalls = Number(triage.calls || 0), tErrors = Number(triage.errors || 0);
    const triageSpec = {
      label: triage.label || "Triage Decision Engine",
      status: triage.status,
      inline: (triage.model ? String(triage.model).slice(0, 16) + " · " : "") + tCalls + "/" + tErrors,
      slots: "",
      kvs: renderKvs([
        ["Model", triage.model || "--"],
        ["Breaker", String(triage.breaker_state || "closed").toUpperCase() + (triage.consecutive_failures > 0 ? " (" + triage.consecutive_failures + "f)" : "")],
        ["Calls / Err", tCalls + " / " + tErrors],
        ["Success", triage.success_rate != null ? Number(triage.success_rate).toFixed(1) + "%" : "--"],
        ["Avg / P95", tCalls > 0 ? fmtMs(triage.avg_latency_ms) + " / " + fmtMs(triage.p95_latency_ms) : "-- / --"],
        ["Rules / Presets", String(triage.rulesets_count || 0) + " / " + String(triage.presets_count || 0)]
      ]),
      plugin: triage
    };

    const jLoaded = Array.isArray(jadx.loaded_apks) ? jadx.loaded_apks : [];
    const jLoadedTitle = jLoaded.map((a) => (a && typeof a === "object") ? (a.package_name || a.sha256 || a.id || "") : String(a || "")).filter(Boolean).join(", ") || "None";
    const dAsmNames = Array.isArray(dotnet.loaded_assembly_names) ? dotnet.loaded_assembly_names : [];
    const dAsmTitle = dAsmNames.length > 0 ? dAsmNames.join(", ") : String(dotnet.loaded_assemblies || 0);

    $("plugins-container").innerHTML =
      renderPluginRow("triage", "Triage", triageSpec) +
      renderPluginRow("unidbg", "Unidbg", poolSpec(unidbg, "Unidbg Sidecar Pool", "Worker slots", {
        calls: unidbg.total_jobs != null ? unidbg.total_jobs : (unidbg.calls || 0),
        errors: unidbg.failed_jobs != null ? unidbg.failed_jobs : (unidbg.errors || 0),
        kvItems: (cnt, c, e, suc, lat) => [
          cnt, ["Breaker", String(unidbg.breaker_state || "closed").toUpperCase()],
          ["Jobs / Fail", c + " / " + e], ["Success", suc],
          ["Avg Latency", lat], ["Quarantine", String(Number(unidbg.quarantined_samples || 0))]
        ]
      })) +
      renderPluginRow("jadx", "Delamain", poolSpec(jadx, "Delamain (JADX) Pool", "Delamain instance slots", {
        instances: true,
        fmtSlot: (s) => ({
          down: s.state === "down" || s.state === "oom" || s.state === "misconfigured",
          busy: s.state === "busy" || Boolean(s.current_task),
          title: s.id + ": " + s.state + (s.package_name ? " (" + s.package_name + ")" : "") + (s.warmup_status ? " [" + s.warmup_status + "]" : "") + fmtSlotTask(s.current_task)
        }),
        kvItems: (cnt, c, e, suc, lat, p95) => [
          cnt, ["Loaded APKs", jLoaded.length > 0 ? jLoaded.length + " loaded" : "0", jLoadedTitle],
          ["Calls / Err", c + " / " + e], ["Success", suc], ["Avg Latency", lat], ["P95 Latency", p95]
        ]
      })) +
      renderPluginRow("symexec", "SymExec", poolSpec(symexec, "SymExec (Z3+Capstone) Pool", "SymExec worker slots")) +
      renderPluginRow("dotnet", "DotNetMCP", poolSpec(dotnet, "DotNetMCP Sidecar Pool", "DotNetMCP instance slots", {
        instances: true,
        fmtSlot: (s) => {
          const st = String(s.status).toUpperCase();
          const heap = s.heap_mb != null ? " (" + fmtMb(s.heap_mb) + " / " + fmtMb(s.max_heap_mb) + " MB)" : "";
          return {
            down: ["DOWN", "DISCONNECTED", "OPEN", "BREAKER OPEN"].includes(st),
            busy: st === "BUSY" || Boolean(s.current_task),
            title: s.instance_id + ": " + s.status + heap + fmtSlotTask(s.current_task)
          };
        },
        kvItems: (cnt, c, e, _suc, lat) => [
          cnt, ["Assemblies", dotnet.loaded_assemblies || 0, dAsmTitle], ["Calls / Err", c + " / " + e],
          ["Busy Retries", dotnet.busy_retries || 0], ["Failovers", dotnet.failovers || 0], ["Avg Latency", lat]
        ]
      })) +
      renderPluginRow(
        "wasm",
        "WASM",
        poolSpec(wasm, "WASM Sidecar Pool", "WASM worker slots")
      ) +
      renderPluginRow(
        "js",
        "JS/JSVMP",
        poolSpec(js, "JS/JSVMP Sidecar Pool", "JS/JSVMP worker slots")
      );
  }

  function renderSnapshot(data) {
    state.lastSnapshot = data;
    const engine = data.engine || {}, sys = data.system || {}, kpi = data.kpi || {}, dec = data.decompiler_pool || {};

    setPulse(engine.status || "healthy");
    $("meta-version").textContent = "v" + (engine.version || "0.0.0") + " @ " + String(engine.git_commit || "unknown").slice(0, 8);
    $("meta-uptime").textContent = "up " + fmtUptime(engine.uptime_seconds);

    $("kpi-prog-val").textContent = String(kpi.active_programs || 0);
    $("kpi-prog-cap").textContent = kpi.max_open_programs ? ("cap " + kpi.max_open_programs) : "cap --";
    $("kpi-prog-restorable").textContent = String(kpi.restorable_programs || 0) + " On Disk (Restorable)";

    $("kpi-jobs-val").textContent = String(kpi.active_jobs || 0);
    $("kpi-jobs-total").textContent = String(kpi.total_jobs || 0) + " total";
    const completedN = Number(kpi.completed_jobs || 0), failedN = Number(kpi.failed_jobs || 0);
    $("kpi-jobs-completed").textContent = completedN + " Completed" + (failedN > 0 ? (" / " + failedN + " Failed") : "");

    $("kpi-mem-val").textContent = fmtBytes(sys.rss_bytes) + " / " + fmtBytes(sys.memory_total_bytes);
    $("kpi-mem-pct").textContent = Number(sys.rss_percent || 0).toFixed(1) + "%";
    $("kpi-mem-bar").innerHTML = renderMemBarSvg(sys.rss_percent);

    const qps = Number(kpi.qps || 0);
    state.qpsHistory.push(qps);
    if (state.qpsHistory.length > 24) state.qpsHistory.shift();
    $("kpi-qps-val").textContent = qps.toFixed(2) + " qps";
    $("kpi-calls-val").textContent = String(kpi.total_calls || 0) + " calls";
    $("kpi-err-rate").textContent = Number(kpi.error_rate || 0).toFixed(1) + "% err";
    $("kpi-sparkline").innerHTML = renderSparklineSvg(state.qpsHistory);

    $("kpi-dec-val").textContent = [dec.active || 0, dec.idle || 0, dec.limit || 0].join(" / ");
    $("kpi-dec-hit").textContent = "hit " + Number(dec.hit_rate || 0).toFixed(0) + "%";

    renderProgramsSection(data);
    renderPluginsSection(data);
    renderPluginTasksSection(data);
    renderErrorsSection(data);
    renderFeedbackSection(data);

    const tools = Array.isArray(data.tools) ? data.tools : [];
    $("tools-meta").textContent = tools.length + " tools";
    const tTbody = $("tools-tbody");
    if (!tools.length) {
      tTbody.innerHTML = '<tr><td colspan="7" class="empty-row">No tool invocations recorded yet.</td></tr>';
    } else {
      const scaleMax = Math.max(...tools.map((t) => Number(t.max_ms || t.p95_ms || 1)), 10);
      tTbody.innerHTML = tools.map((t) => {
        const errPct = Number(t.error_rate || 0);
        const errBadge = errPct > 0 ? '<span class="badge badge-err">' + errPct.toFixed(1) + "%</span>" : '<span class="mono text-muted">0.0%</span>';
        return "<tr>" +
          '<td class="mono cell-trunc" title="' + esc(t.tool) + '">' + esc(t.tool) + "</td>" +
          '<td class="mono">' + esc(t.calls) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.p50_ms)) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.p95_ms)) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.max_ms)) + "</td>" +
          '<td class="lat-bar-cell">' + renderLatencyBarSvg(t.p50_ms, t.p95_ms, t.max_ms, scaleMax) + "</td>" +
          "<td>" + errBadge + "</td></tr>";
      }).join("");
    }

    const la = Array.isArray(sys.loadavg) ? sys.loadavg.map((v) => Number(v).toFixed(2)).join(" ") : "--";
    $("footer-sys").textContent = "CPU: " + (sys.effective_cpus || "--") + " cores | Load: " + la + (sys.jvm_xmx_gib ? " | JVM Xmx: " + sys.jvm_xmx_gib + " GiB" : "");
    $("footer-sync").textContent = "Last sync: " + fmtTimeShort(data.generated_at);
  }

  function scheduleNext() {
    if (state.timerId !== null) { clearTimeout(state.timerId); state.timerId = null; }
    if (state.intervalMs <= 0) return;
    const backoff = state.failCount > 0 ? Math.min(30000, state.intervalMs * Math.pow(2, Math.min(state.failCount, 4))) : state.intervalMs;
    state.timerId = setTimeout(fetchSnapshot, backoff);
  }

  async function fetchSnapshot() {
    if (state.inFlight) return;
    state.inFlight = true;
    try {
      const headers = { "Accept": "application/json" };
      if (state.token) headers["Authorization"] = "Bearer " + state.token;
      const res = await fetch("/api/dashboard", { headers: headers, cache: "no-store" });
      if (res.status === 401 || res.status === 403) {
        state.failCount += 1;
        setPulse("error");
        showBanner("Authentication required (" + res.status + "). Enter Bearer token to access /api/dashboard.", true);
        return;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      const payload = await res.json();
      state.failCount = 0;
      if ($("auth-banner").classList.contains("error-banner")) hideBanner();
      renderSnapshot(payload);
    } catch (err) {
      state.failCount += 1;
      setPulse("error");
      $("footer-sync").textContent = "Sync error (" + (err && err.message ? err.message : "network") + "), retrying...";
    } finally {
      state.inFlight = false;
      scheduleNext();
    }
  }

  function wireGroup(selector, attr, onSelect, isTab) {
    const btns = document.querySelectorAll(selector);
    btns.forEach((btn) => {
      btn.addEventListener("click", () => {
        btns.forEach((b) => {
          b.classList.remove("active");
          if (isTab) b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        if (isTab) btn.setAttribute("aria-selected", "true");
        onSelect(btn.getAttribute(attr));
      });
    });
  }

  const on = (id, ev, fn) => $(id).addEventListener(ev, fn);
  wireGroup("[data-interval]", "data-interval", (v) => { state.intervalMs = Number(v || 0); state.failCount = 0; scheduleNext(); if (state.intervalMs > 0) fetchSnapshot(); });
  wireGroup("[data-prog-tab]", "data-prog-tab", (v) => { state.programTab = v || "active"; if (state.lastSnapshot) renderProgramsSection(state.lastSnapshot); }, true);
  wireGroup("[data-task-plugin]", "data-task-plugin", (v) => { state.taskPluginFilter = v || "all"; if (state.lastSnapshot) renderPluginTasksSection(state.lastSnapshot); });
  wireGroup("[data-err-filter]", "data-err-filter", (v) => { state.errorFilter = v || "all"; if (state.lastSnapshot) renderErrorsSection(state.lastSnapshot); });
  wireGroup("[data-fb-filter]", "data-fb-filter", (v) => { state.feedbackFilter = v || "all"; if (state.lastSnapshot) renderFeedbackSection(state.lastSnapshot); });
  on("btn-theme", "click", () => applyTheme(state.theme === "dark" ? "light" : "dark"));
  on("programs-search", "input", (ev) => { state.programSearch = ev.target.value || ""; if (state.lastSnapshot) renderProgramsSection(state.lastSnapshot); });
  on("plugins-container", "click", (ev) => {
    const key = ev.target && ev.target.closest && ev.target.closest("[data-plugin-toggle]")?.getAttribute("data-plugin-toggle");
    if (!key) return;
    state.expandedPlugins[key] = !state.expandedPlugins[key];
    if (state.lastSnapshot) renderPluginsSection(state.lastSnapshot);
  });
  document.querySelectorAll("[data-feed-tab]").forEach((btn) => btn.addEventListener("click", () => applyFeedTab(btn.getAttribute("data-feed-tab") || "tasks")));
  on("btn-refresh", "click", () => { state.failCount = 0; fetchSnapshot(); });
  on("btn-auth", "click", () => {
    if ($("auth-banner").classList.contains("visible")) return hideBanner();
    $("auth-input").value = state.token;
    showBanner("Bearer token for /api/dashboard (stored locally in browser).", false);
    $("auth-input").focus();
  });
  on("auth-form", "submit", (ev) => {
    ev.preventDefault();
    state.token = ($("auth-input").value || "").trim();
    writeStore(TOKEN_KEY, state.token);
    updateAuthButton(); hideBanner(); state.failCount = 0; fetchSnapshot();
  });
  on("btn-auth-clear", "click", () => { state.token = ""; $("auth-input").value = ""; writeStore(TOKEN_KEY, ""); updateAuthButton(); });
  on("btn-auth-close", "click", hideBanner);
  document.addEventListener("keydown", (ev) => {
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (ev.key === "r" || ev.key === "R") { ev.preventDefault(); state.failCount = 0; fetchSnapshot(); }
  });

  applyTheme(state.theme);
  applyFeedTab(state.feedTab);
  updateAuthButton();
  fetchSnapshot();
})();
</script>
</body>
</html>
"""


def render_dashboard_html() -> str:
    """Return self-contained HTML5 + CSS + vanilla JS operational dashboard (zero external CDNs)."""

    return _DASHBOARD_HTML
