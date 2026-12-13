"""Real-time read-only operational monitoring dashboard & metrics aggregator for ghidra-mcp.

Zero external runtime or frontend CDN dependencies: renders a self-contained HTML5/CSS/JS
engineering telemetry workbench and collects lock-safe runtime snapshots.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "private_key",
)

_BEARER_SECRET_RE = re.compile(r"\b(Bearer|Basic)\s+\S+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"\b([A-Za-z0-9_.-]*(?:token|secret|password|passwd|auth|cookie|api_key|apikey)[A-Za-z0-9_.-]*)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_ENV_TOKEN_RE = re.compile(
    r"\b(GHIDRA_MCP_[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)[A-Z0-9_]*)\s*=\s*\S+",
    re.IGNORECASE,
)

# Host filesystem path patterns (POSIX absolute paths, Windows drive/UNC paths, home paths, file://).
_FILE_URI_RE = re.compile(r"file://[^\s'\",;)\]}]+", re.IGNORECASE)
_WINDOWS_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\",;)\]}]*")
_UNC_PATH_RE = re.compile(r"\\\\[^\s'\",;)\]}]+")
_HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.])~[A-Za-z0-9_.-]*/[^\s'\",;)\]}]*")
_POSIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.:\-])/(?:Users|home|tmp|var|opt|srv|data|workspace|root|mnt|private|etc|usr|Volumes|media|proc|sys|run|app|files|outbox)(?:/[^\s'\",;)\]}]*)?"
)
_GENERIC_ABS_POSIX_RE = re.compile(
    r"(?<![A-Za-z0-9_.:\-/])/[A-Za-z0-9._-]+/[A-Za-z0-9._/\-]+"
)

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


def _classify_error_severity(error_code: str) -> str:
    """Classify an error code/type as 'client' (caller/sandbox input error) or 'server'."""

    normalized = (error_code or "").strip().lower()
    if not normalized:
        return "server"
    if normalized in _CLIENT_ERROR_TYPES:
        return "client"
    # Handle qualified names like "ghidra_mcp.errors.ToolInputError"
    leaf = normalized.rsplit(".", 1)[-1]
    if leaf in _CLIENT_ERROR_TYPES:
        return "client"
    return "server"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def _collect_secret_literals(service: Any) -> tuple[str, ...]:
    """Gather configured secret literals (tokens/API keys) to scrub from any output string."""

    secrets: set[str] = set()
    settings = getattr(service, "settings", None)
    if settings is not None:
        for attr in ("auth_token", "triage_api_key", "api_key"):
            val = getattr(settings, attr, None)
            if isinstance(val, str) and len(val.strip()) >= 4:
                secrets.add(val.strip())

    triage = getattr(service, "triage_plugin", None)
    triage_cfg = getattr(triage, "config", None) if triage is not None else None
    if triage_cfg is not None:
        for attr in ("api_key", "auth_token", "token"):
            val = getattr(triage_cfg, attr, None)
            if isinstance(val, str) and len(val.strip()) >= 4:
                secrets.add(val.strip())

    for plugin_name in ("jadx_plugin", "dotnet_plugin", "wasm_plugin", "js_plugin"):
        config = getattr(getattr(service, plugin_name, None), "config", None)
        for attr in ("token", "api_key", "auth_token"):
            val = getattr(config, attr, None)
            if isinstance(val, str) and len(val.strip()) >= 4:
                secrets.add(val.strip())

    for env_key, env_val in os.environ.items():
        upper = env_key.upper()
        if any(
            marker in upper
            for marker in ("TOKEN", "SECRET", "API_KEY", "APIKEY", "PASSWORD", "PASSWD")
        ):
            cleaned = env_val.strip()
            if len(cleaned) >= 4:
                secrets.add(cleaned)

    return tuple(sorted(secrets, key=len, reverse=True))


def _collect_host_roots(service: Any, hardware_profile: Any) -> tuple[str, ...]:
    """Gather configured host filesystem roots so they are never leaked in snapshots."""

    candidates: list[Any] = []
    settings = getattr(service, "settings", None)
    if settings is not None:
        for attr in ("install_dir", "storage_root", "input_root", "rules_dir"):
            candidates.append(getattr(settings, attr, None))
    workspace = getattr(service, "workspace", None)
    if workspace is not None:
        for attr in ("project_location", "input_root"):
            candidates.append(getattr(workspace, attr, None))
    if hardware_profile is not None:
        candidates.append(getattr(hardware_profile, "tmpfs_dir", None))

    forms: set[str] = set()
    for item in candidates:
        if item is None:
            continue
        try:
            p = Path(item)
        except TypeError:
            continue
        for raw in (str(p), os.path.abspath(p)):
            cleaned = raw.rstrip("/\\")
            if cleaned and len(cleaned) > 1:
                forms.add(cleaned)
        try:
            resolved = str(p.resolve()).rstrip("/\\")
            if resolved and len(resolved) > 1:
                forms.add(resolved)
        except (OSError, RuntimeError):
            pass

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

    text = _BEARER_SECRET_RE.sub(r"\1 <redacted>", text)
    text = _ENV_TOKEN_RE.sub(r"\1=<redacted>", text)
    text = _KV_SECRET_RE.sub(r"\1\2<redacted>", text)

    for root in host_roots:
        if root in text:
            text = text.replace(root, "<path>")

    text = _FILE_URI_RE.sub("<path>", text)
    text = _WINDOWS_PATH_RE.sub("<path>", text)
    text = _UNC_PATH_RE.sub("<path>", text)
    text = _HOME_PATH_RE.sub("<path>", text)
    text = _POSIX_PATH_RE.sub("<path>", text)
    text = _GENERIC_ABS_POSIX_RE.sub("<path>", text)

    if len(text) > max_chars:
        return text[: max(0, max_chars - 3)] + "..."
    return text


def _safe_program_name(
    raw_name: Any,
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return "unnamed"
    cleaned = raw_name.strip()
    # If a path was somehow placed into a program name, keep only the basename.
    if "/" in cleaned or "\\" in cleaned:
        cleaned = cleaned.replace("\\", "/").rsplit("/", 1)[-1] or "unnamed"
    return _redact_text(
        cleaned,
        secret_literals=secret_literals,
        host_roots=host_roots,
        max_chars=96,
    )


# ---------------------------------------------------------------------------
# Host / process resource readers (pure stdlib, lock-free)
# ---------------------------------------------------------------------------


def _read_process_rss_bytes() -> int:
    """Read current process RSS in bytes via /proc/self/status or resource.getrusage."""

    try:
        status_text = Path("/proc/self/status").read_text(encoding="utf-8", errors="replace")
        for line in status_text.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    kb = int(parts[1])
                    if kb > 0:
                        return kb * 1024
                break
    except (OSError, ValueError):
        pass

    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss = int(usage.ru_maxrss)
        if rss > 0:
            # macOS reports ru_maxrss in bytes; Linux reports KiB.
            return rss if sys.platform == "darwin" else rss * 1024
    except (OSError, ValueError, AttributeError):
        pass

    return 0


def _read_system_memory_bytes(hardware_profile: Any = None) -> tuple[int, int | None]:
    """Return (total_bytes, available_bytes_or_None) without touching external deps."""

    total_bytes = 0
    if hardware_profile is not None:
        raw_mem = getattr(hardware_profile, "memory_bytes", None)
        if isinstance(raw_mem, (int, float)) and raw_mem > 0:
            total_bytes = int(raw_mem)

    avail_bytes: int | None = None
    try:
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace")
        for line in meminfo.splitlines():
            if line.startswith("MemTotal:") and total_bytes <= 0:
                parts = line.split()
                if len(parts) >= 2:
                    total_bytes = int(parts[1]) * 1024
            elif line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2:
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
    # Epoch seconds (> 1e9) vs monotonic seconds.
    now = time.time() if val > 1_000_000_000 else time.monotonic()
    return round(max(0.0, now - val), 1)


# ---------------------------------------------------------------------------
# Lock-safe subsystem collectors
# ---------------------------------------------------------------------------


def _inspect_program_locks(service: Any) -> dict[str, dict[str, Any]]:
    """Non-blocking snapshot of ProgramLocks state per program_id."""

    locks = getattr(service, "program_locks", None)
    if locks is None:
        workspace = getattr(service, "workspace", None)
        locks = getattr(workspace, "_program_locks", None) if workspace is not None else None
    if locks is None:
        jobs = getattr(service, "analysis_jobs", None)
        locks = getattr(jobs, "_locks", None) if jobs is not None else None
    if locks is None:
        return {}

    result: dict[str, dict[str, Any]] = {}
    mutex = getattr(locks, "_mutex", None)
    slots = getattr(locks, "_slots", None)
    if mutex is not None and isinstance(slots, dict):
        try:
            with mutex:
                for pid, slot in slots.items():
                    writer = bool(getattr(slot, "writer", False))
                    readers = int(getattr(slot, "readers", 0) or 0)
                    r_wait = len(getattr(slot, "read_waiters", ()) or ())
                    w_wait = len(getattr(slot, "write_waiters", ()) or ())
                    if writer:
                        state = "write"
                    elif readers > 0:
                        state = "read"
                    elif w_wait > 0 or r_wait > 0:
                        state = "queued"
                    else:
                        state = "idle"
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
    manager = getattr(service, "analysis_jobs", None)
    if manager is None:
        return []
    list_status = getattr(manager, "list_status", None)
    if not callable(list_status):
        return []
    try:
        raw_jobs = list_status(limit=_MAX_JOBS)
    except Exception:
        return []
    if not isinstance(raw_jobs, Sequence):
        return []

    jobs: list[dict[str, Any]] = []
    for item in raw_jobs[:_MAX_JOBS]:
        if not isinstance(item, Mapping):
            continue
        job_id = str(item.get("analysis_job_id") or item.get("job_id") or "")
        program_id = str(item.get("program_id") or "")
        status = str(item.get("status") or "unknown").lower()
        prog_obj = item.get("progress")
        progress_val: int | None = None
        maximum_val: int | None = None
        pct: float | None = None
        elapsed_s: float | None = None
        eta_s: float | None = None
        message = ""

        if isinstance(prog_obj, Mapping):
            raw_p = prog_obj.get("progress")
            raw_m = prog_obj.get("maximum")
            if isinstance(raw_p, (int, float)):
                progress_val = int(raw_p)
            if isinstance(raw_m, (int, float)) and raw_m > 0:
                maximum_val = int(raw_m)
            if progress_val is not None and maximum_val is not None and maximum_val > 0:
                pct = round(max(0.0, min(100.0, (progress_val / maximum_val) * 100.0)), 1)
            raw_elapsed = prog_obj.get("elapsed_seconds")
            if isinstance(raw_elapsed, (int, float)):
                elapsed_s = round(max(0.0, float(raw_elapsed)), 1)
            raw_eta = prog_obj.get("eta_seconds")
            if isinstance(raw_eta, (int, float)):
                eta_s = round(max(0.0, float(raw_eta)), 1)
            message = _redact_text(
                prog_obj.get("message") or "",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=140,
            )

        if pct is None:
            if status == "completed":
                pct = 100.0
            elif status == "queued":
                pct = 0.0

        stage = _redact_text(
            item.get("last_stage") or item.get("stage") or "",
            secret_literals=secret_literals,
            host_roots=host_roots,
            max_chars=96,
        )
        error_text = _redact_text(
            item.get("error") or "",
            secret_literals=secret_literals,
            host_roots=host_roots,
            max_chars=160,
        )

        jobs.append(
            {
                "job_id": job_id,
                "short_job_id": job_id[:8] if job_id else "",
                "program_id": program_id,
                "short_program_id": program_id[:8] if program_id else "",
                "status": status,
                "stage": stage or None,
                "message": message or None,
                "progress": progress_val,
                "maximum": maximum_val,
                "percent": pct,
                "elapsed_seconds": elapsed_s,
                "eta_seconds": eta_s,
                "error": error_text or None,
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
    """Return (programs_list, active_count, restorable_count) without blocking on JVM."""

    workspace = getattr(service, "workspace", None)
    if workspace is None:
        return [], 0, 0

    raw_programs: list[Mapping[str, Any]] = []
    list_open = getattr(workspace, "list_open", None)
    if callable(list_open):
        try:
            res = list_open(include_restorable=True)
            if isinstance(res, Sequence):
                raw_programs = [p for p in res if isinstance(p, Mapping)]
        except TypeError:
            try:
                res = list_open()
                if isinstance(res, Sequence):
                    raw_programs = [p for p in res if isinstance(p, Mapping)]
            except Exception:
                raw_programs = []
        except Exception:
            raw_programs = []

    # Map latest job per program_id (preferring active jobs over terminal ones).
    job_by_pid: dict[str, Mapping[str, Any]] = {}
    for job in jobs:
        pid = str(job.get("program_id") or "")
        if not pid:
            continue
        existing = job_by_pid.get(pid)
        if existing is None:
            job_by_pid[pid] = job
        else:
            cur_active = job.get("status") in {"running", "queued", "cancelling"}
            prev_active = existing.get("status") in {"running", "queued", "cancelling"}
            if cur_active and not prev_active:
                job_by_pid[pid] = job

    active_count = 0
    restorable_count = 0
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
        if lock_info is not None:
            lock_state = str(lock_info.get("state", "idle"))
            lock_readers = int(lock_info.get("readers", 0))
        elif locks_obj is not None and pid:
            lock_readers = 0
            try:
                if callable(getattr(locks_obj, "is_write_held", None)) and locks_obj.is_write_held(
                    pid
                ):
                    lock_state = "write"
                elif callable(getattr(locks_obj, "is_held", None)) and locks_obj.is_held(pid):
                    lock_state = "read"
                    lock_readers = 1
                else:
                    lock_state = "idle"
            except Exception:
                lock_state = "idle"
        else:
            lock_state = "idle"
            lock_readers = 0

        job = job_by_pid.get(pid)
        display_state = state
        if job is not None and job.get("status") in {"running", "queued", "cancelling"}:
            display_state = "analyzing"

        out.append(
            {
                "program_id": pid,
                "short_id": pid[:8] if pid else "",
                "name": _safe_program_name(
                    entry.get("name"),
                    secret_literals=secret_literals,
                    host_roots=host_roots,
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

    # Sort: analyzing first, then active, then restorable.
    order = {"analyzing": 0, "active": 1, "restorable": 2}
    out.sort(key=lambda p: (order.get(p["state"], 3), p["name"].lower()))
    return out, active_count, restorable_count


def _collect_decompiler_pool(service: Any, hardware_profile: Any = None) -> dict[str, Any]:
    default_limit = int(getattr(hardware_profile, "decompiler_live_limit", 0) or 0)
    pool_stats: Mapping[str, Any] | None = None

    workspace = getattr(service, "workspace", None)
    if workspace is not None:
        cache_stats_fn = getattr(workspace, "cache_stats", None)
        if callable(cache_stats_fn):
            try:
                cs = cache_stats_fn()
                if isinstance(cs, Mapping) and isinstance(cs.get("decompiler_pool"), Mapping):
                    pool_stats = cs["decompiler_pool"]
            except Exception:
                pool_stats = None

        if pool_stats is None:
            pool = getattr(workspace, "_decompiler_pool", None)
            stats_fn = getattr(pool, "stats", None) if pool is not None else None
            if callable(stats_fn):
                try:
                    raw = stats_fn()
                    if isinstance(raw, Mapping):
                        pool_stats = raw
                except Exception:
                    pool_stats = None

    if pool_stats is None:
        return {
            "active": 0,
            "idle": 0,
            "live": 0,
            "limit": default_limit,
            "hits": 0,
            "misses": 0,
            "hit_rate": 0.0,
            "evictions": 0,
            "recycled": 0,
        }

    active = int(pool_stats.get("in_use", pool_stats.get("active", 0)) or 0)
    idle = int(pool_stats.get("idle", 0) or 0)
    live = int(pool_stats.get("live", active + idle) or 0)
    limit = int(pool_stats.get("max_total", pool_stats.get("limit", default_limit)) or 0)
    hits = int(pool_stats.get("hits", 0) or 0)
    misses = int(pool_stats.get("misses", 0) or 0)
    total_lookups = hits + misses
    hit_rate = round((hits / total_lookups) * 100.0, 1) if total_lookups > 0 else 0.0

    return {
        "active": active,
        "idle": idle,
        "live": live,
        "limit": limit,
        "hits": hits,
        "misses": misses,
        "hit_rate": hit_rate,
        "evictions": int(pool_stats.get("evictions", 0) or 0),
        "recycled": int(pool_stats.get("recycled", 0) or 0),
    }


def _aggregate_plugin_tool_metrics(
    tools: Sequence[Mapping[str, Any]],
    prefix: str,
) -> dict[str, Any]:
    """Aggregate calls, errors, success rate, avg and p95 latency for tools matching prefix."""

    calls = 0
    errors = 0
    weighted_avg_sum = 0.0
    weighted_calls = 0
    max_p95 = 0.0
    prefix_under = f"{prefix}_"

    for item in tools:
        tool_name = str(item.get("tool") or "").lower()
        if tool_name != prefix and not tool_name.startswith(prefix_under):
            continue
        t_calls = int(item.get("calls", 0) or 0)
        t_errors = int(item.get("errors", 0) or 0)
        calls += t_calls
        errors += t_errors
        avg_ms = item.get("avg_ms")
        if not isinstance(avg_ms, (int, float)):
            avg_ms = item.get("p50_ms", 0.0)
        if t_calls > 0 and isinstance(avg_ms, (int, float)):
            weighted_avg_sum += float(avg_ms) * t_calls
            weighted_calls += t_calls
        p95_ms = item.get("p95_ms", 0.0)
        if isinstance(p95_ms, (int, float)) and float(p95_ms) > max_p95:
            max_p95 = float(p95_ms)

    avg_latency_ms = round(weighted_avg_sum / weighted_calls, 1) if weighted_calls > 0 else 0.0
    p95_latency_ms = round(max_p95, 1) if max_p95 > 0 else 0.0
    success_rate = round(((calls - errors) / calls) * 100.0, 1) if calls > 0 else None
    return {
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
    }


def _collect_triage_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    t_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "triage")
    plugin = getattr(service, "triage_plugin", None)
    if plugin is None:
        return {
            "name": "triage",
            "label": "Triage Decision Engine",
            "enabled": False,
            "status": "DISABLED",
            "model": None,
            "breaker_state": "closed",
            "consecutive_failures": 0,
            "cooldown_remaining_seconds": 0.0,
            "rulesets_count": 0,
            "presets_count": 0,
            "hit_rate": None,
            "calls": t_metrics["calls"],
            "errors": t_metrics["errors"],
            "success_rate": t_metrics["success_rate"],
            "avg_latency_ms": t_metrics["avg_latency_ms"],
            "p95_latency_ms": t_metrics["p95_latency_ms"],
        }

    summary: Mapping[str, Any] = {}
    summary_fn = getattr(plugin, "status_summary", None)
    if callable(summary_fn):
        try:
            raw = summary_fn()
            if isinstance(raw, Mapping):
                summary = raw
        except Exception:
            summary = {}

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))
    cb = summary.get("circuit_breaker")
    if not isinstance(cb, Mapping):
        cb_obj = getattr(plugin, "circuit_breaker", None)
        cb_fn = getattr(cb_obj, "status", None) if cb_obj is not None else None
        if callable(cb_fn):
            try:
                raw_cb = cb_fn()
                if isinstance(raw_cb, Mapping):
                    cb = raw_cb
            except Exception:
                cb = {}
    cb_map: Mapping[str, Any] = cb if isinstance(cb, Mapping) else {}
    breaker_state = str(cb_map.get("state", "closed")).lower()
    consecutive_failures = int(cb_map.get("consecutive_failures", 0) or 0)
    cooldown = round(float(cb_map.get("cooldown_remaining_seconds", 0.0) or 0.0), 1)

    if not enabled:
        status = "DISABLED"
    elif breaker_state == "open":
        status = "BREAKER OPEN"
    else:
        status = "CONNECTED"

    model_raw = summary.get("model")
    model = (
        _redact_text(model_raw, secret_literals=secret_literals, host_roots=host_roots, max_chars=64)
        if model_raw
        else None
    )
    rulesets = summary.get("rulesets")
    presets = summary.get("presets")

    hit_rate: float | None = None
    hits = summary.get("cache_hits")
    misses = summary.get("cache_misses")
    if isinstance(hits, (int, float)) and isinstance(misses, (int, float)) and (hits + misses) > 0:
        hit_rate = round((float(hits) / float(hits + misses)) * 100.0, 1)

    calls = t_metrics["calls"]
    errors = t_metrics["errors"]
    if calls == 0 and isinstance(summary.get("calls"), (int, float)):
        calls = int(summary["calls"])
        errors = int(summary.get("errors", 0) or 0)
    success_rate = round(((calls - errors) / calls) * 100.0, 1) if calls > 0 else None

    return {
        "name": "triage",
        "label": "Triage Decision Engine",
        "enabled": enabled,
        "status": status,
        "model": model,
        "breaker_state": breaker_state,
        "consecutive_failures": consecutive_failures,
        "cooldown_remaining_seconds": cooldown,
        "rulesets_count": len(rulesets) if isinstance(rulesets, Sequence) else 0,
        "presets_count": len(presets) if isinstance(presets, Sequence) else 0,
        "hit_rate": hit_rate,
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": t_metrics["avg_latency_ms"],
        "p95_latency_ms": t_metrics["p95_latency_ms"],
    }


def _collect_unidbg_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    u_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "unidbg")
    plugin = getattr(service, "unidbg_plugin", None) or getattr(service, "unidbg", None)
    if plugin is None:
        return {
            "name": "unidbg",
            "label": "Unidbg Sidecar Pool",
            "enabled": False,
            "status": "DISABLED",
            "breaker_state": "closed",
            "consecutive_failures": 0,
            "workers_total": 0,
            "workers_healthy": 0,
            "workers_busy": 0,
            "worker_slots": [],
            "quarantined_samples": 0,
            "total_jobs": u_metrics["calls"],
            "failed_jobs": u_metrics["errors"],
            "avg_latency_ms": u_metrics["avg_latency_ms"],
            "p95_latency_ms": u_metrics["p95_latency_ms"],
            "success_rate": u_metrics["success_rate"],
            "hit_rate": None,
            "calls": u_metrics["calls"],
            "errors": u_metrics["errors"],
        }

    summary: dict[str, Any] = {}
    for fn_name in ("stats", "status_summary", "status"):
        fn = getattr(plugin, fn_name, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, Mapping):
                    for k, v in raw.items():
                        if k not in summary:
                            summary[k] = v
            except Exception:
                continue

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))
    cb = summary.get("circuit_breaker")
    if not isinstance(cb, Mapping):
        cb_obj = getattr(plugin, "circuit_breaker", None)
        cb_fn = getattr(cb_obj, "status", None) if cb_obj is not None else None
        if callable(cb_fn):
            try:
                raw_cb = cb_fn()
                if isinstance(raw_cb, Mapping):
                    cb = raw_cb
            except Exception:
                cb = {}
    cb_map: Mapping[str, Any] = cb if isinstance(cb, Mapping) else {}
    breaker_state = str(cb_map.get("state", "closed")).lower()
    consecutive_failures = int(cb_map.get("consecutive_failures", 0) or 0)

    raw_workers = summary.get("workers")
    worker_slots: list[dict[str, Any]] = []
    if isinstance(raw_workers, Sequence) and not isinstance(raw_workers, (str, bytes)):
        for idx, w in enumerate(raw_workers[:32]):
            if isinstance(w, Mapping):
                w_state = str(w.get("state") or w.get("status") or "idle").lower()
                if w_state in {"busy", "running", "active"}:
                    slot_state = "busy"
                elif w_state in {"down", "unhealthy", "error", "dead", "offline"}:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                w_name = _redact_text(
                    w.get("id") or w.get("name") or f"w{idx + 1}",
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=24,
                )
                worker_slots.append({"id": w_name, "state": slot_state})
            elif isinstance(w, str):
                worker_slots.append({"id": f"w{idx + 1}", "state": "idle"})

    workers_total = int(
        summary.get("workers_total", summary.get("pool_size", len(worker_slots))) or 0
    )
    workers_busy = int(
        summary.get(
            "workers_busy",
            sum(1 for s in worker_slots if s["state"] == "busy"),
        )
        or 0
    )
    workers_healthy = int(
        summary.get(
            "workers_healthy",
            sum(1 for s in worker_slots if s["state"] != "down")
            if worker_slots
            else workers_total,
        )
        or 0
    )

    # Synthesize slot dots if counts were provided without an explicit worker list.
    if not worker_slots and workers_total > 0:
        capped_total = min(workers_total, 32)
        busy_n = min(workers_busy, capped_total)
        healthy_n = min(workers_healthy, capped_total)
        idle_n = max(0, healthy_n - busy_n)
        down_n = max(0, capped_total - healthy_n)
        for i in range(busy_n):
            worker_slots.append({"id": f"w{i + 1}", "state": "busy"})
        for i in range(idle_n):
            worker_slots.append({"id": f"w{busy_n + i + 1}", "state": "idle"})
        for i in range(down_n):
            worker_slots.append({"id": f"w{busy_n + idle_n + i + 1}", "state": "down"})

    if not enabled:
        status = "DISABLED"
    elif breaker_state == "open":
        status = "BREAKER OPEN"
    else:
        status = "CONNECTED"

    hits = int(summary.get("cache_hits", summary.get("hits", 0)) or 0)
    misses = int(summary.get("cache_misses", summary.get("misses", 0)) or 0)
    hit_rate: float | None = None
    if isinstance(summary.get("hit_rate"), (int, float)):
        hit_rate = round(float(summary["hit_rate"]), 1)
    elif hits + misses > 0:
        hit_rate = round((hits / (hits + misses)) * 100.0, 1)

    quarantined_samples = int(summary.get("quarantined_samples", 0) or 0)
    raw_total_jobs = summary.get("total_jobs")
    raw_failed_jobs = summary.get("failed_jobs")
    raw_calls = summary.get("calls", summary.get("total_calls"))
    raw_errors = summary.get("errors", summary.get("total_errors"))

    total_jobs = int(
        raw_total_jobs
        if isinstance(raw_total_jobs, (int, float))
        else (raw_calls if isinstance(raw_calls, (int, float)) else u_metrics["calls"])
        or 0
    )
    failed_jobs = int(
        raw_failed_jobs
        if isinstance(raw_failed_jobs, (int, float))
        else (raw_errors if isinstance(raw_errors, (int, float)) else u_metrics["errors"])
        or 0
    )
    calls = int(
        raw_calls
        if isinstance(raw_calls, (int, float))
        else (total_jobs if total_jobs > 0 else u_metrics["calls"])
        or 0
    )
    errors = int(
        raw_errors
        if isinstance(raw_errors, (int, float))
        else (failed_jobs if total_jobs > 0 else u_metrics["errors"])
        or 0
    )

    raw_avg_lat = summary.get("avg_latency_ms")
    if isinstance(raw_avg_lat, (int, float)) and float(raw_avg_lat) > 0:
        avg_latency_ms = round(float(raw_avg_lat), 1)
    else:
        avg_latency_ms = u_metrics["avg_latency_ms"]

    p95_latency_ms = u_metrics["p95_latency_ms"]
    if total_jobs > 0:
        success_rate: float | None = round(
            (max(0, total_jobs - failed_jobs) / total_jobs) * 100.0, 1
        )
    elif calls > 0:
        success_rate = round((max(0, calls - errors) / calls) * 100.0, 1)
    else:
        success_rate = None

    return {
        "name": "unidbg",
        "label": "Unidbg Sidecar Pool",
        "enabled": enabled,
        "status": status,
        "breaker_state": breaker_state,
        "consecutive_failures": consecutive_failures,
        "workers_total": workers_total,
        "workers_healthy": workers_healthy,
        "workers_busy": workers_busy,
        "worker_slots": worker_slots,
        "quarantined_samples": quarantined_samples,
        "total_jobs": total_jobs,
        "failed_jobs": failed_jobs,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
        "success_rate": success_rate,
        "hit_rate": hit_rate,
        "calls": calls,
        "errors": errors,
    }


def _collect_jadx_plugin(
    service: Any,
    telemetry_tools: Sequence[Mapping[str, Any]] = (),
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    j_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "jadx")
    plugin = getattr(service, "jadx_plugin", None) or getattr(service, "jadx", None)
    if plugin is None:
        return {
            "name": "jadx",
            "label": "Delamain (JADX) Pool",
            "enabled": False,
            "status": "DISABLED",
            "instances_total": 0,
            "instances_healthy": 0,
            "instances_busy": 0,
            "instance_slots": [],
            "loaded_apks": [],
            "calls": j_metrics["calls"],
            "errors": j_metrics["errors"],
            "success_rate": j_metrics["success_rate"],
            "avg_latency_ms": j_metrics["avg_latency_ms"],
            "p95_latency_ms": j_metrics["p95_latency_ms"],
        }

    summary: dict[str, Any] = {}
    for fn_name in ("stats", "status_summary", "status"):
        fn = getattr(plugin, fn_name, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, Mapping):
                    for k, v in raw.items():
                        if k not in summary:
                            summary[k] = v
            except Exception:
                continue

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))

    raw_slots = summary.get("instance_slots")
    if not isinstance(raw_slots, Sequence) or isinstance(raw_slots, (str, bytes)):
        raw_slots = summary.get("instances")
    instance_slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, Sequence) and not isinstance(raw_slots, (str, bytes)):
        for idx, slot in enumerate(raw_slots[:32]):
            if isinstance(slot, Mapping):
                raw_state = str(slot.get("state") or slot.get("status") or "idle").lower()
                if raw_state in {"busy", "loading", "running", "active"}:
                    slot_state = "busy"
                elif raw_state == "oom":
                    slot_state = "oom"
                elif raw_state == "misconfigured":
                    slot_state = "misconfigured"
                elif raw_state in {"down", "unhealthy", "error", "dead", "offline", "open"}:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                slot_id = _redact_text(
                    slot.get("id") or slot.get("instance_id") or slot.get("name") or f"j{idx + 1}",
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=24,
                )
                pkg = slot.get("package_name")
                safe_pkg = (
                    _redact_text(
                        pkg,
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=64,
                    )
                    if pkg
                    else None
                )
                sha_raw = slot.get("loaded_sha256") or slot.get("apk_hash")
                safe_sha = (
                    _redact_text(
                        str(sha_raw)[:16],
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=16,
                    )
                    if sha_raw
                    else None
                )
                warmup_raw = slot.get("warmup_status")
                safe_warmup = (
                    _redact_text(
                        warmup_raw,
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=32,
                    )
                    if warmup_raw
                    else None
                )
                instance_slots.append(
                    {
                        "id": slot_id,
                        "state": slot_state,
                        "loaded_sha256": safe_sha,
                        "package_name": safe_pkg,
                        "warmup_status": safe_warmup,
                    }
                )
            elif isinstance(slot, str):
                instance_slots.append(
                    {
                        "id": f"j{idx + 1}",
                        "state": "idle",
                        "loaded_sha256": None,
                        "package_name": None,
                        "warmup_status": None,
                    }
                )

    instances_total = int(
        summary.get("instances_total", summary.get("pool_size", len(instance_slots))) or 0
    )
    instances_busy = int(
        summary.get(
            "instances_busy",
            sum(1 for s in instance_slots if s["state"] == "busy"),
        )
        or 0
    )
    instances_healthy = int(
        summary.get(
            "instances_healthy",
            sum(1 for s in instance_slots if s["state"] not in {"down", "oom", "misconfigured"})
            if instance_slots
            else instances_total,
        )
        or 0
    )

    if not instance_slots and instances_total > 0:
        capped_total = min(instances_total, 32)
        busy_n = min(instances_busy, capped_total)
        healthy_n = min(instances_healthy, capped_total)
        idle_n = max(0, healthy_n - busy_n)
        down_n = max(0, capped_total - healthy_n)
        for i in range(busy_n):
            instance_slots.append(
                {
                    "id": f"j{i + 1}",
                    "state": "busy",
                    "loaded_sha256": None,
                    "package_name": None,
                    "warmup_status": None,
                }
            )
        for i in range(idle_n):
            instance_slots.append(
                {
                    "id": f"j{busy_n + i + 1}",
                    "state": "idle",
                    "loaded_sha256": None,
                    "package_name": None,
                    "warmup_status": None,
                }
            )
        for i in range(down_n):
            instance_slots.append(
                {
                    "id": f"j{busy_n + idle_n + i + 1}",
                    "state": "down",
                    "loaded_sha256": None,
                    "package_name": None,
                    "warmup_status": None,
                }
            )

    raw_loaded = summary.get("loaded_apks")
    loaded_apks: list[Any] = []
    if isinstance(raw_loaded, Sequence) and not isinstance(raw_loaded, (str, bytes)):
        for item in raw_loaded[:32]:
            if isinstance(item, Mapping):
                entry: dict[str, Any] = {}
                for field in ("instance_id", "id", "package_name", "warmup_status"):
                    val = item.get(field)
                    if val is not None:
                        entry[field] = _redact_text(
                            val,
                            secret_literals=secret_literals,
                            host_roots=host_roots,
                            max_chars=64,
                        )
                sha = item.get("sha256") or item.get("loaded_sha256") or item.get("apk_hash")
                if sha is not None:
                    entry["sha256"] = _redact_text(
                        str(sha)[:16],
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=16,
                    )
                if entry:
                    loaded_apks.append(entry)
            elif item is not None:
                safe_item = _redact_text(
                    item,
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=64,
                )
                if safe_item:
                    loaded_apks.append(safe_item)
    elif isinstance(raw_loaded, int) and raw_loaded > 0:
        loaded_apks = [
            s["package_name"] or s["loaded_sha256"] or s["id"]
            for s in instance_slots
            if s.get("loaded_sha256") or s.get("package_name")
        ]

    if not enabled:
        status = "DISABLED"
    elif instances_total <= 0 or instances_healthy <= 0:
        status = "DISCONNECTED"
    elif instances_healthy < instances_total:
        status = "DEGRADED"
    else:
        status = "CONNECTED"

    raw_calls = summary.get("total_calls", summary.get("calls"))
    raw_errors = summary.get("failed_calls", summary.get("errors", summary.get("total_errors")))
    calls = int(
        raw_calls
        if isinstance(raw_calls, (int, float))
        else j_metrics["calls"]
        or 0
    )
    errors = int(
        raw_errors
        if isinstance(raw_errors, (int, float))
        else j_metrics["errors"]
        or 0
    )
    raw_avg_lat = summary.get("avg_latency_ms")
    if isinstance(raw_avg_lat, (int, float)) and float(raw_avg_lat) > 0:
        avg_latency_ms = round(float(raw_avg_lat), 1)
    else:
        avg_latency_ms = j_metrics["avg_latency_ms"]
    raw_p95_lat = summary.get("p95_latency_ms")
    if isinstance(raw_p95_lat, (int, float)) and float(raw_p95_lat) > 0:
        p95_latency_ms = round(float(raw_p95_lat), 1)
    else:
        p95_latency_ms = j_metrics["p95_latency_ms"]
    success_rate = round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None

    return {
        "name": "jadx",
        "label": "Delamain (JADX) Pool",
        "enabled": enabled,
        "status": status,
        "instances_total": instances_total,
        "instances_healthy": instances_healthy,
        "instances_busy": instances_busy,
        "instance_slots": instance_slots,
        "loaded_apks": loaded_apks,
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
    }


def _collect_symexec_plugin(
    service: Any,
    telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    if isinstance(telemetry_snapshot, Mapping):
        raw_tools = telemetry_snapshot.get("tools")
        if isinstance(raw_tools, Mapping):
            telemetry_tools: Sequence[Mapping[str, Any]] = [
                {"tool": str(k), **v}
                for k, v in raw_tools.items()
                if isinstance(v, Mapping)
            ]
        elif isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes)):
            telemetry_tools = [t for t in raw_tools if isinstance(t, Mapping)]
        else:
            telemetry_tools = ()
    elif isinstance(telemetry_snapshot, Sequence) and not isinstance(telemetry_snapshot, (str, bytes)):
        telemetry_tools = telemetry_snapshot
    else:
        telemetry_tools = ()

    s_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "sym")
    plugin = getattr(service, "symexec_plugin", None) or getattr(service, "symexec", None)
    if plugin is None:
        return {
            "name": "symexec",
            "label": "SymExec (Z3+Capstone) Pool",
            "enabled": False,
            "status": "DISABLED",
            "workers_total": 0,
            "workers_healthy": 0,
            "workers_busy": 0,
            "worker_slots": [],
            "calls": s_metrics["calls"],
            "errors": s_metrics["errors"],
            "success_rate": s_metrics["success_rate"],
            "avg_latency_ms": s_metrics["avg_latency_ms"],
            "p95_latency_ms": s_metrics["p95_latency_ms"],
        }

    summary: dict[str, Any] = {}
    for fn_name in ("stats", "status_summary", "status"):
        fn = getattr(plugin, fn_name, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, Mapping):
                    for k, v in raw.items():
                        if k not in summary:
                            summary[k] = v
            except Exception:
                continue

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))

    raw_slots = summary.get("worker_slots")
    if not isinstance(raw_slots, Sequence) or isinstance(raw_slots, (str, bytes)):
        raw_slots = summary.get("workers")
    worker_slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, Sequence) and not isinstance(raw_slots, (str, bytes)):
        for idx, slot in enumerate(raw_slots[:32]):
            if isinstance(slot, Mapping):
                raw_state = str(slot.get("state") or slot.get("status") or "").lower()
                if not raw_state:
                    if slot.get("busy"):
                        raw_state = "busy"
                    elif slot.get("healthy") is False:
                        raw_state = "down"
                    else:
                        raw_state = "idle"
                if raw_state in {"busy", "running", "active"}:
                    slot_state = "busy"
                elif raw_state in {"down", "unhealthy", "error", "dead", "offline", "open"}:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                slot_id = _redact_text(
                    slot.get("id") or slot.get("worker_id") or slot.get("name") or f"s{idx + 1}",
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=24,
                )
                worker_slots.append({"id": slot_id, "state": slot_state})
            elif isinstance(slot, str):
                worker_slots.append({"id": f"s{idx + 1}", "state": "idle"})

    workers_total = int(
        summary.get("workers_total", summary.get("pool_size", len(worker_slots))) or 0
    )
    workers_busy = int(
        summary.get(
            "workers_busy",
            sum(1 for s in worker_slots if s["state"] == "busy"),
        )
        or 0
    )
    workers_healthy = int(
        summary.get(
            "workers_healthy",
            sum(1 for s in worker_slots if s["state"] != "down")
            if worker_slots
            else workers_total,
        )
        or 0
    )

    if not worker_slots and workers_total > 0:
        capped_total = min(workers_total, 32)
        busy_n = min(workers_busy, capped_total)
        healthy_n = min(workers_healthy, capped_total)
        idle_n = max(0, healthy_n - busy_n)
        down_n = max(0, capped_total - healthy_n)
        for i in range(busy_n):
            worker_slots.append({"id": f"s{i + 1}", "state": "busy"})
        for i in range(idle_n):
            worker_slots.append({"id": f"s{busy_n + i + 1}", "state": "idle"})
        for i in range(down_n):
            worker_slots.append({"id": f"s{busy_n + idle_n + i + 1}", "state": "down"})

    if not enabled:
        status = "DISABLED"
    elif workers_total <= 0 or workers_healthy <= 0:
        status = "DISCONNECTED"
    elif workers_healthy < workers_total:
        status = "DEGRADED"
    else:
        status = "CONNECTED"

    raw_calls = summary.get("total_jobs", summary.get("total_calls", summary.get("calls")))
    raw_errors = summary.get(
        "failed_jobs",
        summary.get("failed_calls", summary.get("errors", summary.get("total_errors"))),
    )
    calls = int(
        raw_calls
        if isinstance(raw_calls, (int, float))
        else s_metrics["calls"]
        or 0
    )
    errors = int(
        raw_errors
        if isinstance(raw_errors, (int, float))
        else s_metrics["errors"]
        or 0
    )
    raw_avg_lat = summary.get("avg_latency_ms")
    if isinstance(raw_avg_lat, (int, float)) and float(raw_avg_lat) > 0:
        avg_latency_ms = round(float(raw_avg_lat), 1)
    else:
        avg_latency_ms = s_metrics["avg_latency_ms"]
    raw_p95_lat = summary.get("p95_latency_ms")
    if isinstance(raw_p95_lat, (int, float)) and float(raw_p95_lat) > 0:
        p95_latency_ms = round(float(raw_p95_lat), 1)
    else:
        p95_latency_ms = s_metrics["p95_latency_ms"]
    success_rate = round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None

    return {
        "name": "symexec",
        "label": "SymExec (Z3+Capstone) Pool",
        "enabled": enabled,
        "status": status,
        "workers_total": workers_total,
        "workers_healthy": workers_healthy,
        "workers_busy": workers_busy,
        "worker_slots": worker_slots,
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
    }


def _collect_wasm_plugin(
    service: Any,
    telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    if isinstance(telemetry_snapshot, Mapping):
        raw_tools = telemetry_snapshot.get("tools")
        if isinstance(raw_tools, Mapping):
            telemetry_tools: Sequence[Mapping[str, Any]] = [
                {"tool": str(k), **v}
                for k, v in raw_tools.items()
                if isinstance(v, Mapping)
            ]
        elif isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes)):
            telemetry_tools = [t for t in raw_tools if isinstance(t, Mapping)]
        else:
            telemetry_tools = ()
    elif isinstance(telemetry_snapshot, Sequence) and not isinstance(telemetry_snapshot, (str, bytes)):
        telemetry_tools = telemetry_snapshot
    else:
        telemetry_tools = ()

    w_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "wasm")
    plugin = getattr(service, "wasm_plugin", None) or getattr(service, "wasm", None)
    if plugin is None:
        return {
            "name": "wasm",
            "label": "WASM Sidecar Pool",
            "enabled": False,
            "status": "DISABLED",
            "workers_total": 0,
            "workers_healthy": 0,
            "workers_busy": 0,
            "worker_slots": [],
            "calls": w_metrics["calls"],
            "errors": w_metrics["errors"],
            "success_rate": w_metrics["success_rate"],
            "avg_latency_ms": w_metrics["avg_latency_ms"],
            "p95_latency_ms": w_metrics["p95_latency_ms"],
            "active_tasks": [],
        }

    summary: dict[str, Any] = {}
    for fn_name in ("stats", "status_summary", "status"):
        fn = getattr(plugin, fn_name, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, Mapping):
                    for k, v in raw.items():
                        if k not in summary:
                            summary[k] = v
            except Exception:
                continue

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))

    raw_slots = summary.get("worker_slots")
    if not isinstance(raw_slots, Sequence) or isinstance(raw_slots, (str, bytes)):
        raw_slots = summary.get("workers")
    worker_slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, Sequence) and not isinstance(raw_slots, (str, bytes)):
        for idx, slot in enumerate(raw_slots[:32]):
            if isinstance(slot, Mapping):
                raw_state = str(slot.get("state") or slot.get("status") or "").lower()
                if not raw_state:
                    if slot.get("busy"):
                        raw_state = "busy"
                    elif slot.get("healthy") is False:
                        raw_state = "down"
                    else:
                        raw_state = "idle"
                if raw_state in {"busy", "running", "active"}:
                    slot_state = "busy"
                elif raw_state in {"down", "unhealthy", "error", "dead", "offline", "open"}:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                slot_id = _redact_text(
                    slot.get("id") or slot.get("worker_id") or slot.get("name") or f"wasm-{idx + 1}",
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=24,
                )
                worker_slots.append({"id": slot_id, "state": slot_state})
            elif isinstance(slot, str):
                worker_slots.append({"id": f"wasm-{idx + 1}", "state": "idle"})

    workers_total = int(
        summary.get("workers_total", summary.get("pool_size", len(worker_slots))) or 0
    )
    workers_busy = int(
        summary.get(
            "workers_busy",
            sum(1 for s in worker_slots if s["state"] == "busy"),
        )
        or 0
    )
    workers_healthy = int(
        summary.get(
            "workers_healthy",
            sum(1 for s in worker_slots if s["state"] != "down")
            if worker_slots
            else workers_total,
        )
        or 0
    )

    if not worker_slots and workers_total > 0:
        capped_total = min(workers_total, 32)
        busy_n = min(workers_busy, capped_total)
        healthy_n = min(workers_healthy, capped_total)
        idle_n = max(0, healthy_n - busy_n)
        down_n = max(0, capped_total - healthy_n)
        for i in range(busy_n):
            worker_slots.append({"id": f"wasm-{i + 1}", "state": "busy"})
        for i in range(idle_n):
            worker_slots.append({"id": f"wasm-{busy_n + i + 1}", "state": "idle"})
        for i in range(down_n):
            worker_slots.append({"id": f"wasm-{busy_n + idle_n + i + 1}", "state": "down"})

    if not enabled:
        status = "DISABLED"
    elif workers_total <= 0 or workers_healthy <= 0:
        status = "DISCONNECTED"
    elif workers_healthy < workers_total:
        status = "DEGRADED"
    else:
        status = "CONNECTED"

    raw_calls = summary.get("total_jobs", summary.get("total_calls", summary.get("calls")))
    raw_errors = summary.get(
        "failed_jobs",
        summary.get("failed_calls", summary.get("errors", summary.get("total_errors"))),
    )
    calls = int(
        raw_calls
        if isinstance(raw_calls, (int, float))
        else w_metrics["calls"]
        or 0
    )
    errors = int(
        raw_errors
        if isinstance(raw_errors, (int, float))
        else w_metrics["errors"]
        or 0
    )
    raw_avg_lat = summary.get("avg_latency_ms")
    if isinstance(raw_avg_lat, (int, float)) and float(raw_avg_lat) > 0:
        avg_latency_ms = round(float(raw_avg_lat), 1)
    else:
        avg_latency_ms = w_metrics["avg_latency_ms"]
    raw_p95_lat = summary.get("p95_latency_ms")
    if isinstance(raw_p95_lat, (int, float)) and float(raw_p95_lat) > 0:
        p95_latency_ms = round(float(raw_p95_lat), 1)
    else:
        p95_latency_ms = w_metrics["p95_latency_ms"]
    success_rate = round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None

    return {
        "name": "wasm",
        "label": "WASM Sidecar Pool",
        "enabled": enabled,
        "status": status,
        "workers_total": workers_total,
        "workers_healthy": workers_healthy,
        "workers_busy": workers_busy,
        "worker_slots": worker_slots,
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
        "active_tasks": [],
    }


def _collect_js_plugin(
    service: Any,
    telemetry_snapshot: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = (),
    *,
    secret_literals: tuple[str, ...] = (),
    host_roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    if isinstance(telemetry_snapshot, Mapping):
        raw_tools = telemetry_snapshot.get("tools")
        if isinstance(raw_tools, Mapping):
            telemetry_tools: Sequence[Mapping[str, Any]] = [
                {"tool": str(k), **v}
                for k, v in raw_tools.items()
                if isinstance(v, Mapping)
            ]
        elif isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes)):
            telemetry_tools = [t for t in raw_tools if isinstance(t, Mapping)]
        else:
            telemetry_tools = ()
    elif isinstance(telemetry_snapshot, Sequence) and not isinstance(telemetry_snapshot, (str, bytes)):
        telemetry_tools = telemetry_snapshot
    else:
        telemetry_tools = ()

    js_metrics = _aggregate_plugin_tool_metrics(telemetry_tools, "js")
    plugin = getattr(service, "js_plugin", None) or getattr(service, "js", None)
    if plugin is None:
        return {
            "name": "js",
            "label": "JS/JSVMP Sidecar Pool",
            "enabled": False,
            "status": "DISABLED",
            "workers_total": 0,
            "workers_healthy": 0,
            "workers_busy": 0,
            "worker_slots": [],
            "calls": js_metrics["calls"],
            "errors": js_metrics["errors"],
            "success_rate": js_metrics["success_rate"],
            "avg_latency_ms": js_metrics["avg_latency_ms"],
            "p95_latency_ms": js_metrics["p95_latency_ms"],
            "active_tasks": [],
        }

    summary: dict[str, Any] = {}
    for fn_name in ("stats", "status_summary", "status"):
        fn = getattr(plugin, fn_name, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, Mapping):
                    for k, v in raw.items():
                        if k not in summary:
                            summary[k] = v
            except Exception:
                continue

    enabled = bool(summary.get("enabled", getattr(plugin, "enabled", False)))

    raw_slots = summary.get("worker_slots")
    if not isinstance(raw_slots, Sequence) or isinstance(raw_slots, (str, bytes)):
        raw_slots = summary.get("workers")
    worker_slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, Sequence) and not isinstance(raw_slots, (str, bytes)):
        for idx, slot in enumerate(raw_slots[:32]):
            if isinstance(slot, Mapping):
                raw_state = str(slot.get("state") or slot.get("status") or "").lower()
                if not raw_state:
                    if slot.get("busy"):
                        raw_state = "busy"
                    elif slot.get("healthy") is False:
                        raw_state = "down"
                    else:
                        raw_state = "idle"
                if raw_state in {"busy", "running", "active"}:
                    slot_state = "busy"
                elif raw_state in {"down", "unhealthy", "error", "dead", "offline", "open"}:
                    slot_state = "down"
                else:
                    slot_state = "idle"
                slot_id = _redact_text(
                    slot.get("id") or slot.get("worker_id") or slot.get("name") or f"js-{idx + 1}",
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=24,
                )
                worker_slots.append({"id": slot_id, "state": slot_state})
            elif isinstance(slot, str):
                worker_slots.append({"id": f"js-{idx + 1}", "state": "idle"})

    workers_total = int(
        summary.get("workers_total", summary.get("pool_size", len(worker_slots))) or 0
    )
    workers_busy = int(
        summary.get(
            "workers_busy",
            sum(1 for s in worker_slots if s["state"] == "busy"),
        )
        or 0
    )
    workers_healthy = int(
        summary.get(
            "workers_healthy",
            sum(1 for s in worker_slots if s["state"] != "down")
            if worker_slots
            else workers_total,
        )
        or 0
    )

    if not worker_slots and workers_total > 0:
        capped_total = min(workers_total, 32)
        busy_n = min(workers_busy, capped_total)
        healthy_n = min(workers_healthy, capped_total)
        idle_n = max(0, healthy_n - busy_n)
        down_n = max(0, capped_total - healthy_n)
        for i in range(busy_n):
            worker_slots.append({"id": f"js-{i + 1}", "state": "busy"})
        for i in range(idle_n):
            worker_slots.append({"id": f"js-{busy_n + i + 1}", "state": "idle"})
        for i in range(down_n):
            worker_slots.append({"id": f"js-{busy_n + idle_n + i + 1}", "state": "down"})

    if not enabled:
        status = "DISABLED"
    elif workers_total <= 0 or workers_healthy <= 0:
        status = "DISCONNECTED"
    elif workers_healthy < workers_total:
        status = "DEGRADED"
    else:
        status = "CONNECTED"

    raw_calls = summary.get("total_jobs", summary.get("total_calls", summary.get("calls")))
    raw_errors = summary.get(
        "failed_jobs",
        summary.get("failed_calls", summary.get("errors", summary.get("total_errors"))),
    )
    calls = int(
        raw_calls
        if isinstance(raw_calls, (int, float))
        else js_metrics["calls"]
        or 0
    )
    errors = int(
        raw_errors
        if isinstance(raw_errors, (int, float))
        else js_metrics["errors"]
        or 0
    )
    raw_avg_lat = summary.get("avg_latency_ms")
    if isinstance(raw_avg_lat, (int, float)) and float(raw_avg_lat) > 0:
        avg_latency_ms = round(float(raw_avg_lat), 1)
    else:
        avg_latency_ms = js_metrics["avg_latency_ms"]
    raw_p95_lat = summary.get("p95_latency_ms")
    if isinstance(raw_p95_lat, (int, float)) and float(raw_p95_lat) > 0:
        p95_latency_ms = round(float(raw_p95_lat), 1)
    else:
        p95_latency_ms = js_metrics["p95_latency_ms"]
    success_rate = round((max(0, calls - errors) / calls) * 100.0, 1) if calls > 0 else None

    return {
        "name": "js",
        "label": "JS/JSVMP Sidecar Pool",
        "enabled": enabled,
        "status": status,
        "workers_total": workers_total,
        "workers_healthy": workers_healthy,
        "workers_busy": workers_busy,
        "worker_slots": worker_slots,
        "calls": calls,
        "errors": errors,
        "success_rate": success_rate,
        "avg_latency_ms": avg_latency_ms,
        "p95_latency_ms": p95_latency_ms,
        "active_tasks": [],
    }


def _round_mb(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
        return round(float(val), 1)
    return None


def _collect_dotnet_plugin(
    service: Any,
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    plugin = getattr(service, "dotnet_plugin", None)
    summary: Mapping[str, Any] = {}
    if plugin is not None:
        summary_fn = getattr(plugin, "status_summary", None)
        if callable(summary_fn):
            try:
                raw = summary_fn()
                if isinstance(raw, Mapping):
                    summary = raw
            except Exception:
                summary = {}

    raw_slots = summary.get("instance_slots", [])
    slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, Sequence) and not isinstance(raw_slots, (str, bytes)):
        for idx, slot in enumerate(raw_slots[:32]):
            if not isinstance(slot, Mapping):
                continue
            slots.append(
                {
                    "instance_id": _redact_text(
                        slot.get("instance_id") or slot.get("id") or f"dotnet-{idx + 1}",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=32,
                    ),
                    "status": slot.get("status", "UNKNOWN"),
                    "heap_mb": _round_mb(slot.get("heap_mb")),
                    "max_heap_mb": _round_mb(slot.get("max_heap_mb")),
                }
            )

    loaded_assembly_names: list[str] = []
    raw_names = summary.get("loaded_assembly_names")
    if not isinstance(raw_names, Sequence) or isinstance(raw_names, (str, bytes)):
        raw_names = summary.get("loaded_assemblies_detail")
    if isinstance(raw_names, Sequence) and not isinstance(raw_names, (str, bytes)):
        for item in raw_names[:32]:
            if isinstance(item, Mapping):
                raw_label = (
                    item.get("name")
                    or item.get("assembly_name")
                    or item.get("assembly")
                    or ""
                )
            else:
                raw_label = item
            cleaned = _redact_text(
                raw_label,
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=96,
            )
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


def _resolve_plugin_activity_tracker(
    service: Any,
    plugin_activity: Any | None,
) -> Any | None:
    if plugin_activity is not None:
        return plugin_activity
    if service is not None:
        svc_tracker = getattr(service, "plugin_activity", None)
        if svc_tracker is not None:
            return svc_tracker
    try:
        from ghidra_mcp.plugin_activity import get_plugin_activity_tracker

        return get_plugin_activity_tracker()
    except ImportError:
        return None
    except Exception:
        return None


def _safe_float_ms(val: Any) -> float:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
        return round(max(0.0, float(val)), 2)
    return 0.0


def _collect_plugin_tasks(
    service: Any,
    plugin_activity: Any | None,
    enabled_plugins: set[str] | None,
    *,
    secret_literals: tuple[str, ...],
    host_roots: tuple[str, ...],
) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "active": [],
        "recent": [],
        "active_count": 0,
        "recent_count": 0,
    }
    tracker = _resolve_plugin_activity_tracker(service, plugin_activity)
    if tracker is None:
        return empty

    raw: Mapping[str, Any] | None = None
    if isinstance(tracker, Mapping):
        raw = tracker
    else:
        snap_fn = getattr(tracker, "snapshot", None)
        if callable(snap_fn):
            try:
                res = snap_fn(limit_recent=_MAX_PLUGIN_TASKS_RECENT)
                if isinstance(res, Mapping):
                    raw = res
            except TypeError:
                try:
                    res = snap_fn()
                    if isinstance(res, Mapping):
                        raw = res
                except Exception:
                    return empty
            except Exception:
                return empty

    if raw is None:
        return empty

    def _allowed(plugin_name: str) -> bool:
        if enabled_plugins is None:
            return True
        return plugin_name in enabled_plugins

    active_out: list[dict[str, Any]] = []
    raw_active = raw.get("active")
    if isinstance(raw_active, Sequence) and not isinstance(raw_active, (str, bytes)):
        for item in raw_active[:_MAX_PLUGIN_TASKS_ACTIVE]:
            if not isinstance(item, Mapping):
                continue
            plugin_name = _redact_text(
                item.get("plugin") or "",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=24,
            ).lower()
            if not plugin_name or not _allowed(plugin_name):
                continue
            active_out.append(
                {
                    "task_id": _redact_text(
                        item.get("task_id") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=32,
                    ),
                    "plugin": plugin_name,
                    "worker": _redact_text(
                        item.get("worker") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "action": _redact_text(
                        item.get("action") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "target": _redact_text(
                        item.get("target") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=160,
                    ),
                    "client_name": _redact_text(
                        item.get("client_name") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "started_at": str(item.get("started_at") or ""),
                    "elapsed_ms": _safe_float_ms(item.get("elapsed_ms")),
                }
            )

    recent_out: list[dict[str, Any]] = []
    raw_recent = raw.get("recent")
    if isinstance(raw_recent, Sequence) and not isinstance(raw_recent, (str, bytes)):
        for item in raw_recent[:_MAX_PLUGIN_TASKS_RECENT]:
            if not isinstance(item, Mapping):
                continue
            plugin_name = _redact_text(
                item.get("plugin") or "",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=24,
            ).lower()
            if not plugin_name or not _allowed(plugin_name):
                continue
            recent_out.append(
                {
                    "task_id": _redact_text(
                        item.get("task_id") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=32,
                    ),
                    "plugin": plugin_name,
                    "worker": _redact_text(
                        item.get("worker") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "action": _redact_text(
                        item.get("action") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "target": _redact_text(
                        item.get("target") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=160,
                    ),
                    "client_name": _redact_text(
                        item.get("client_name") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=48,
                    ),
                    "status": _redact_text(
                        item.get("status") or "ok",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=32,
                    ),
                    "summary": _redact_text(
                        item.get("summary") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=160,
                    ),
                    "error": _redact_text(
                        item.get("error") or "",
                        secret_literals=secret_literals,
                        host_roots=host_roots,
                        max_chars=180,
                    ),
                    "duration_ms": _safe_float_ms(item.get("duration_ms")),
                    "finished_at": str(item.get("finished_at") or ""),
                }
            )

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
        if not pname:
            continue
        compact = {
            "task_id": task.get("task_id", ""),
            "worker": task.get("worker", ""),
            "action": task.get("action", ""),
            "target": task.get("target", ""),
            "client_name": task.get("client_name", ""),
            "elapsed_ms": task.get("elapsed_ms", 0.0),
        }
        by_plugin.setdefault(pname, []).append(compact)

    for pname, pdata in plugins_map.items():
        p_tasks = by_plugin.get(pname, [])
        pdata["active_tasks"] = list(p_tasks)

        by_worker_exact: dict[str, dict[str, Any]] = {}
        by_worker_lower: dict[str, dict[str, Any]] = {}
        for t in p_tasks:
            w = str(t.get("worker") or "").strip()
            if not w:
                continue
            by_worker_exact.setdefault(w, t)
            by_worker_lower.setdefault(w.lower(), t)

        for slots_key, id_key in (
            ("worker_slots", "id"),
            ("instance_slots", "id"),
            ("instance_slots", "instance_id"),
        ):
            slots = pdata.get(slots_key)
            if not isinstance(slots, list):
                continue
            for slot in slots:
                if not isinstance(slot, dict) or id_key not in slot:
                    continue
                sid = str(slot.get(id_key) or "").strip()
                matched = by_worker_exact.get(sid) or by_worker_lower.get(sid.lower())
                slot["current_task"] = matched


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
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
        if telemetry_obj is not None:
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

    tools_out: list[dict[str, Any]] = []
    raw_tools = raw.get("tools")
    if isinstance(raw_tools, Mapping):
        tool_items = [
            (str(name), data)
            for name, data in raw_tools.items()
            if isinstance(data, Mapping)
        ]
    elif isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes)):
        tool_items = [
            (str(item.get("tool") or item.get("name") or "unknown"), item)
            for item in raw_tools
            if isinstance(item, Mapping)
        ]
    else:
        tool_items = []

    sum_calls = 0
    sum_errors = 0
    for tool_name, data in tool_items[:_MAX_TOOLS]:
        calls = int(data.get("calls", data.get("count", 0)) or 0)
        errors = int(data.get("errors", data.get("error_count", 0)) or 0)
        sum_calls += calls
        sum_errors += errors

        latencies = data.get("latencies_ms")
        sorted_lat: list[float] = []
        if isinstance(latencies, Sequence) and not isinstance(latencies, (str, bytes)):
            sorted_lat = sorted(float(v) for v in latencies if isinstance(v, (int, float)))

        p50 = data.get("p50_ms")
        p95 = data.get("p95_ms")
        max_ms = data.get("max_ms")
        avg_ms = data.get("avg_ms", data.get("avg_latency_ms"))
        if p50 is None and sorted_lat:
            p50 = _percentile(sorted_lat, 50.0)
        if p95 is None and sorted_lat:
            p95 = _percentile(sorted_lat, 95.0)
        if max_ms is None and sorted_lat:
            max_ms = sorted_lat[-1]
        if avg_ms is None:
            if sorted_lat:
                avg_ms = sum(sorted_lat) / len(sorted_lat)
            elif p50 is not None:
                avg_ms = p50

        err_rate = round((errors / calls) * 100.0, 2) if calls > 0 else 0.0
        tools_out.append(
            {
                "tool": _redact_text(
                    tool_name,
                    secret_literals=secret_literals,
                    host_roots=host_roots,
                    max_chars=64,
                ),
                "calls": calls,
                "errors": errors,
                "error_rate": err_rate,
                "avg_ms": round(float(avg_ms or 0.0), 1),
                "p50_ms": round(float(p50 or 0.0), 1),
                "p95_ms": round(float(p95 or 0.0), 1),
                "max_ms": round(float(max_ms or 0.0), 1),
            }
        )

    tools_out.sort(key=lambda t: (-t["calls"], -t["p95_ms"], t["tool"]))

    total_calls = int(raw.get("total_calls", sum_calls) or 0)
    total_errors = int(raw.get("total_errors", sum_errors) or 0)
    error_rate = round((total_errors / total_calls) * 100.0, 2) if total_calls > 0 else 0.0

    raw_qps = raw.get("qps")
    if isinstance(raw_qps, (int, float)) and math.isfinite(float(raw_qps)):
        qps = round(max(0.0, float(raw_qps)), 2)
    elif uptime_seconds > 0 and total_calls > 0:
        qps = round(total_calls / uptime_seconds, 2)
    else:
        qps = 0.0

    raw_errors = raw.get("recent_errors")
    if not isinstance(raw_errors, Sequence) or isinstance(raw_errors, (str, bytes)):
        raw_errors = raw.get("errors")
    recent_errors: list[dict[str, Any]] = []
    if isinstance(raw_errors, Sequence) and not isinstance(raw_errors, (str, bytes)):
        for err in raw_errors[:_MAX_RECENT_ERRORS]:
            if not isinstance(err, Mapping):
                continue
            ts = str(err.get("ts") or err.get("timestamp") or "")
            tool = _redact_text(
                err.get("tool") or "unknown",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=64,
            )
            code = _redact_text(
                err.get("error_code") or err.get("error_type") or err.get("code") or "ERROR",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=48,
            )
            msg = _redact_text(
                err.get("message") or err.get("error") or "",
                secret_literals=secret_literals,
                host_roots=host_roots,
                max_chars=180,
            )
            recent_errors.append(
                {
                    "ts": ts,
                    "tool": tool,
                    "error_code": code,
                    "severity": _classify_error_severity(code),
                    "message": msg,
                }
            )

    return {
        "total_calls": total_calls,
        "total_errors": total_errors,
        "error_rate": error_rate,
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
    """Collect a lock-safe, redacted, JSON-serializable operational dashboard snapshot.

    Never acquires JVM locks or ProgramLocks write locks; degrades gracefully when
    optional components (plugins, telemetry, hardware_profile) are absent.
    """

    secret_literals = _collect_secret_literals(service)
    host_roots = _collect_host_roots(service, hardware_profile)

    uptime_seconds = _compute_uptime_seconds(started_at)
    rss_bytes = _read_process_rss_bytes()
    sys_total_bytes, sys_avail_bytes = _read_system_memory_bytes(hardware_profile)
    rss_pct = (
        round(min(100.0, (rss_bytes / sys_total_bytes) * 100.0), 1)
        if sys_total_bytes > 0 and rss_bytes > 0
        else 0.0
    )
    loadavg = _read_loadavg()
    effective_cpus = int(
        getattr(hardware_profile, "effective_cpus", 0) or os.cpu_count() or 1
    )

    lock_map = _inspect_program_locks(service)
    jobs = _collect_jobs(
        service,
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    programs, active_programs, restorable_programs = _collect_programs(
        service,
        lock_map,
        jobs,
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    program_limits = _collect_program_limits(service)
    decompiler_pool = _collect_decompiler_pool(service, hardware_profile)
    telemetry = _normalize_telemetry(
        service,
        telemetry_snapshot,
        uptime_seconds,
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    triage_status = _collect_triage_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    unidbg_status = _collect_unidbg_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    jadx_status = _collect_jadx_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    symexec_status = _collect_symexec_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )

    dotnet_status = _collect_dotnet_plugin(
        service,
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    wasm_status = _collect_wasm_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    js_status = _collect_js_plugin(
        service,
        telemetry["tools"],
        secret_literals=secret_literals,
        host_roots=host_roots,
    )

    plugins_map: dict[str, dict[str, Any]] = {
        "triage": triage_status,
        "unidbg": unidbg_status,
        "jadx": jadx_status,
        "symexec": symexec_status,
        "dotnet": dotnet_status,
        "wasm": wasm_status,
        "js": js_status,
    }
    enabled_plugins: set[str] | None = (
        {name for name, pdata in plugins_map.items() if bool(pdata.get("enabled"))}
        if service is not None
        else None
    )
    plugin_tasks = _collect_plugin_tasks(
        service,
        plugin_activity,
        enabled_plugins,
        secret_literals=secret_literals,
        host_roots=host_roots,
    )
    _enrich_plugins_with_active_tasks(plugins_map, plugin_tasks["active"])

    active_jobs = sum(1 for j in jobs if j["status"] in {"running", "queued", "cancelling"})
    completed_jobs = sum(1 for j in jobs if j["status"] == "completed")
    failed_jobs = sum(1 for j in jobs if j["status"] == "failed")
    # Overall engine health indicator
    if (
        triage_status["status"] == "BREAKER OPEN"
        or unidbg_status["status"] == "BREAKER OPEN"
        or jadx_status["status"] in {"DEGRADED", "DISCONNECTED"}
        or symexec_status["status"] in {"DEGRADED", "DISCONNECTED"}
        or dotnet_status["status"] in {"DEGRADED", "DISCONNECTED"}
        or wasm_status["status"] in {"DEGRADED", "DISCONNECTED"}
        or js_status["status"] in {"DEGRADED", "DISCONNECTED"}
    ):
        engine_status = "degraded"
    elif (
        active_jobs > 0
        or decompiler_pool["active"] > 0
        or dotnet_status["status"] == "BUSY"
        or plugin_tasks["active_count"] > 0
    ):
        engine_status = "busy"
    else:
        engine_status = "healthy"

    safe_version = _redact_text(
        version or "0.0.0",
        secret_literals=secret_literals,
        host_roots=host_roots,
        max_chars=32,
    )
    safe_commit = _redact_text(
        git_commit or "unknown",
        secret_literals=secret_literals,
        host_roots=host_roots,
        max_chars=32,
    )

    return {
        "generated_at": _now_iso(),
        "engine": {
            "status": engine_status,
            "version": safe_version,
            "git_commit": safe_commit,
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
            "completed_jobs": completed_jobs,
            "failed_jobs": failed_jobs,
            "total_jobs": len(jobs),
            "qps": telemetry["qps"],
            "total_calls": telemetry["total_calls"],
            "total_errors": telemetry["total_errors"],
            "error_rate": telemetry["error_rate"],
        },
        "decompiler_pool": decompiler_pool,
        "programs": programs,
        "analysis_jobs": jobs,
        "tools": telemetry["tools"],
        "plugins": plugins_map,
        "plugin_tasks": plugin_tasks,
        "audit_io": (
            service.audit_logger.stats()
            if service is not None and getattr(service, "audit_logger", None) is not None
            else {"enabled": False}
        ),
        "recent_errors": telemetry["recent_errors"],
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
:root,
[data-theme="dark"] {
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

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 13px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
  min-height: 100vh;
}

.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

.num {
  font-variant-numeric: tabular-nums;
}

.text-muted {
  color: var(--text-muted);
}

/* Workbench Shell */
.shell {
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}

/* Top Telemetry Bar */
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 10px 20px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-hairline);
  position: sticky;
  top: 0;
  z-index: 20;
  flex-wrap: wrap;
}

.brand-group {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.pulse-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--status-ok);
  flex-shrink: 0;
  box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.45);
  animation: pulse-ok 2.2s infinite;
}

.pulse-dot.busy {
  background: var(--status-busy);
  box-shadow: 0 0 0 0 rgba(251, 191, 36, 0.45);
  animation: pulse-busy 1.6s infinite;
}

.pulse-dot.error {
  background: var(--status-err);
  animation: none;
}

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

.brand-title {
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0.08em;
  color: var(--text-primary);
  white-space: nowrap;
}

.meta-pill {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  padding: 2px 7px;
  border: 1px solid var(--border-hairline);
  border-radius: 3px;
  background: var(--bg-canvas);
  white-space: nowrap;
}

.topbar-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.seg-group {
  display: inline-flex;
  border: 1px solid var(--border-hairline);
  border-radius: 3px;
  overflow: hidden;
  background: var(--bg-canvas);
}

.seg-btn {
  appearance: none;
  border: none;
  background: transparent;
  color: var(--text-secondary);
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 4px 8px;
  cursor: pointer;
  border-right: 1px solid var(--border-hairline);
  transition: background 0.12s, color 0.12s;
  white-space: nowrap;
}

.seg-btn:last-child {
  border-right: none;
}

.seg-btn:hover {
  color: var(--text-primary);
  background: var(--bg-row-hover);
}

.seg-btn.active {
  color: var(--accent);
  background: var(--accent-bg);
  font-weight: 600;
}

.ctrl-btn {
  appearance: none;
  background: var(--bg-canvas);
  color: var(--text-primary);
  border: 1px solid var(--border-hairline);
  border-radius: 3px;
  padding: 4px 10px;
  font-family: var(--font-mono);
  font-size: 11px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  transition: border-color 0.12s, background 0.12s;
  white-space: nowrap;
}

.ctrl-btn:hover {
  border-color: var(--border-strong);
  background: var(--bg-row-hover);
}

.ctrl-btn.authed {
  border-color: var(--status-ok);
  color: var(--status-ok);
}

.kbd {
  font-size: 10px;
  color: var(--text-muted);
  border: 1px solid var(--border-hairline);
  border-radius: 2px;
  padding: 0 3px;
}

/* Inline Auth / Status Banner (zero blocking modals) */
.banner {
  display: none;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 20px;
  background: var(--bg-surface-alt);
  border-bottom: 1px solid var(--border-hairline);
  flex-wrap: wrap;
}

.banner.visible {
  display: flex;
}

.banner.error-banner {
  border-bottom-color: var(--status-err);
  background: var(--status-err-bg);
}

.banner-msg {
  font-size: 12px;
  color: var(--text-secondary);
}

.banner.error-banner .banner-msg {
  color: var(--status-err);
}

.auth-form {
  display: flex;
  align-items: center;
  gap: 6px;
}

.auth-input,
.filter-input {
  background: var(--bg-canvas);
  border: 1px solid var(--border-strong);
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 12px;
  padding: 4px 8px;
  border-radius: 3px;
  outline: none;
}

.auth-input {
  width: 240px;
}

.filter-input {
  width: 190px;
  font-size: 11px;
  padding: 3px 8px;
}

.auth-input::placeholder,
.filter-input::placeholder {
  color: var(--text-muted);
}

.auth-input:focus,
.filter-input:focus {
  border-color: var(--accent);
}

/* KPI Strip (single hairline grid, no nested cards) */
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-surface);
}

.kpi-tile {
  padding: 12px 18px;
  border-right: 1px solid var(--border-hairline);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.kpi-tile:last-child {
  border-right: none;
}

.kpi-label {
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.kpi-value {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 20px;
  font-weight: 600;
  color: var(--text-primary);
  line-height: 1.2;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.kpi-sub {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 11px;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.kpi-bar-wrap {
  margin-top: 2px;
  height: 6px;
  width: 100%;
}

/* Main Split Grid */
.workspace {
  flex: 1;
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(420px, 1fr);
  min-height: 0;
}

.primary-pane {
  border-right: 1px solid var(--border-hairline);
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.rail-pane {
  display: flex;
  flex-direction: column;
  min-width: 0;
  background: var(--bg-surface-alt);
}

.section {
  display: flex;
  flex-direction: column;
  border-bottom: 1px solid var(--border-hairline);
  min-width: 0;
}

.section:last-child {
  border-bottom: none;
  flex: 1;
  min-height: 0;
}

.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 18px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-hairline);
  flex-wrap: wrap;
}

.section-title {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-secondary);
}

.section-meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
}

.section-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 18px;
  background: var(--bg-surface-alt);
  border-bottom: 1px solid var(--border-hairline);
  flex-wrap: wrap;
}

/* Tables */
.table-wrap {
  width: 100%;
  overflow-x: auto;
}

.table-scroll-programs {
  max-height: 420px;
  overflow-y: auto;
}

.table-scroll-tools {
  max-height: 360px;
  overflow-y: auto;
}

table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
}

thead th {
  position: sticky;
  top: 0;
  z-index: 2;
  background: var(--bg-surface);
}

th {
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--text-muted);
  padding: 7px 14px;
  border-bottom: 1px solid var(--border-hairline);
  white-space: nowrap;
}

td {
  padding: 7px 14px;
  border-bottom: 1px solid var(--border-hairline);
  vertical-align: middle;
  color: var(--text-primary);
}

tbody tr:hover {
  background: var(--bg-row-hover);
}

tbody tr:last-child td {
  border-bottom: none;
}

.cell-trunc {
  max-width: 220px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.empty-row {
  text-align: center;
  color: var(--text-muted);
  padding: 22px 14px;
  font-family: var(--font-mono);
  font-size: 12px;
}

/* Badges & Pills */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.04em;
  padding: 2px 6px;
  border-radius: 3px;
  text-transform: uppercase;
  white-space: nowrap;
}

.badge-ok {
  color: var(--status-ok);
  background: var(--status-ok-bg);
}

.badge-busy {
  color: var(--status-busy);
  background: var(--status-busy-bg);
}

.badge-err {
  color: var(--status-err);
  background: var(--status-err-bg);
}

.badge-client {
  color: var(--status-client);
  background: var(--status-client-bg);
}

.badge-accent {
  color: var(--accent);
  background: var(--accent-bg);
}

.badge-muted {
  color: var(--text-secondary);
  background: var(--badge-muted-bg);
}

/* Inline Analysis Progress */
.prog-cell {
  min-width: 170px;
}

.prog-track {
  height: 5px;
  background: var(--track-bg);
  border-radius: 2px;
  overflow: hidden;
  margin-bottom: 3px;
}

.prog-fill {
  height: 100%;
  background: var(--accent);
  transition: width 0.25s ease;
}

.prog-fill.busy {
  background: var(--status-busy);
}

.prog-fill.ok {
  background: var(--status-ok);
}

.prog-fill.err {
  background: var(--status-err);
}

.prog-stage {
  font-size: 11px;
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 240px;
}

/* Latency Bars */
.lat-bar-cell {
  min-width: 140px;
}

.lat-svg {
  display: block;
  width: 100%;
  height: 14px;
}

/* Plugins Compact Expandable Rows */
.plugins-grid {
  display: flex;
  flex-direction: column;
  gap: 1px;
  background: var(--border-hairline);
}

.plugin-card {
  padding: 6px 12px;
  background: var(--bg-surface-alt);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.plugin-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  cursor: pointer;
  user-select: none;
  min-height: 22px;
}

.plugin-top:hover .plugin-name {
  color: var(--accent);
}

.plugin-left {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex: 1 1 auto;
}

.plugin-chevron {
  font-size: 9px;
  color: var(--text-muted);
  width: 10px;
  flex-shrink: 0;
  transition: transform 0.12s;
}

.plugin-card.expanded .plugin-chevron {
  transform: rotate(90deg);
}

.plugin-name {
  font-weight: 600;
  font-size: 12px;
  color: var(--text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.plugin-right {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.plugin-inline-stat {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 11px;
  color: var(--text-secondary);
  white-space: nowrap;
}

.plugin-kv-grid {
  display: none;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 5px 10px;
  padding-top: 6px;
  margin-top: 2px;
  border-top: 1px dashed var(--border-hairline);
}

.plugin-card.expanded .plugin-kv-grid {
  display: grid;
}

.plugin-kv {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.plugin-kv-label {
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.plugin-kv-val {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.slot-dots {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  margin-top: 2px;
}

.slot-dot {
  width: 8px;
  height: 8px;
  border-radius: 2px;
  background: var(--status-ok);
}

.slot-dot.busy {
  background: var(--status-busy);
}

.slot-dot.down {
  background: var(--status-err);
}

/* Inline Plugin Card Live Task Strip (only shown while active) */
.plugin-live-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
  padding: 4px 7px;
  border-radius: 3px;
  border: 1px solid var(--status-client-border);
  background: var(--status-busy-bg);
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.25;
  color: var(--text-primary);
  min-width: 0;
}

.task-pulse-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--status-busy);
  flex-shrink: 0;
  animation: pulse-busy 1.5s infinite;
}

.plugin-live-text {
  flex: 1;
  min-width: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.plugin-live-more {
  flex-shrink: 0;
  font-size: 10px;
  font-weight: 600;
  color: var(--status-busy);
}

/* Tabbed Right-Bottom Live Feed */
.feed-head {
  padding: 0 14px;
  min-height: 36px;
  gap: 8px;
}

.feed-tabs {
  display: flex;
  align-items: stretch;
  gap: 2px;
  min-width: 0;
}

.feed-tab {
  appearance: none;
  border: none;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--text-muted);
  font-family: var(--font-sans);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  padding: 9px 10px 7px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  transition: color 0.12s, border-color 0.12s;
}

.feed-tab:hover {
  color: var(--text-primary);
}

.feed-tab.active {
  color: var(--text-primary);
  border-bottom-color: var(--accent);
}

.tab-badge {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 10px;
  font-weight: 600;
  padding: 1px 5px;
  border-radius: 3px;
  background: var(--badge-muted-bg);
  color: var(--text-secondary);
  letter-spacing: 0;
  text-transform: none;
}

.tab-badge.busy {
  background: var(--status-busy-bg);
  color: var(--status-busy);
}

.tab-badge.err {
  background: var(--status-err-bg);
  color: var(--status-err);
}

.feed-toolbar {
  padding: 6px 14px;
  gap: 6px;
}

.feed-pane-hidden {
  display: none !important;
}

/* Plugin Tasks Live Feed */
.task-list {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 280px;
  max-height: 420px;
  overflow-y: auto;
}

.task-item {
  padding: 7px 14px;
  border-bottom: 1px solid var(--border-hairline);
  border-left: 3px solid var(--status-ok);
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.task-item:last-child {
  border-bottom: none;
}

.task-item.task-running {
  border-left-color: var(--status-busy);
  background: var(--status-busy-bg);
}

.task-item.task-warn {
  border-left-color: var(--status-client-border);
}

.task-item.task-err {
  border-left-color: var(--status-err);
}

.task-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-width: 0;
}

.task-main {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  flex: 1;
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: 11px;
}

.task-action {
  font-weight: 600;
  color: var(--text-primary);
  flex-shrink: 0;
}

.task-target {
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
}

.task-meta {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 10px;
  color: var(--text-muted);
}

.task-sub {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  min-width: 0;
}

.task-summary {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
  flex: 1;
}

.task-summary.is-error {
  color: var(--status-err);
}

.task-worker {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--text-muted);
  padding: 0 4px;
  border: 1px solid var(--border-hairline);
  border-radius: 2px;
  background: var(--bg-canvas);
  flex-shrink: 0;
}

/* Live Error Feed */
.error-list {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 280px;
  max-height: 420px;
  overflow-y: auto;
}

.error-item {
  padding: 8px 16px;
  border-bottom: 1px solid var(--border-hairline);
  border-left: 3px solid var(--status-err);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.error-item.severity-client {
  border-left-color: var(--status-client-border);
  opacity: 0.9;
}

.error-item:last-child {
  border-bottom: none;
}

.error-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.error-tool {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-primary);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.error-ts {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
}

.error-msg {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  word-break: break-word;
}

/* Status Footer */
.footer {
  padding: 6px 20px;
  border-top: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  flex-wrap: wrap;
  gap: 10px;
}

@media (max-width: 1180px) {
  .kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .kpi-tile {
    border-bottom: 1px solid var(--border-hairline);
  }
  .workspace {
    grid-template-columns: 1fr;
  }
  .primary-pane {
    border-right: none;
    border-bottom: 1px solid var(--border-hairline);
  }
}

@media (max-width: 640px) {
  .kpi-strip {
    grid-template-columns: 1fr;
  }
  .plugins-grid {
    grid-template-columns: 1fr;
  }
  .plugin-card {
    border-right: none;
    border-bottom: 1px solid var(--border-hairline);
  }
  .plugin-card:last-child {
    border-bottom: none;
  }
  .auth-input,
  .filter-input {
    width: 150px;
  }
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
      <button id="btn-theme" class="ctrl-btn" type="button" title="Toggle light/dark theme" aria-label="Toggle light/dark theme">
        Light
      </button>
      <button id="btn-refresh" class="ctrl-btn" type="button" title="Refresh now (shortcut: R)">
        Refresh <span class="kbd">R</span>
      </button>
      <button id="btn-auth" class="ctrl-btn" type="button" title="Configure Bearer token">
        Auth
      </button>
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
      <div class="kpi-sub">
        <span id="kpi-calls-val">0 calls</span>
        <span id="kpi-sparkline"></span>
      </div>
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
            <thead>
              <tr>
                <th>Program</th>
                <th>ID</th>
                <th>State</th>
                <th>Lock</th>
                <th>Analysis Progress</th>
                <th>Elapsed</th>
              </tr>
            </thead>
            <tbody id="programs-tbody">
              <tr><td colspan="6" class="empty-row">Waiting for telemetry...</td></tr>
            </tbody>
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
            <thead>
              <tr>
                <th>Tool</th>
                <th>Calls</th>
                <th>p50</th>
                <th>p95</th>
                <th>Max</th>
                <th>Latency Distribution</th>
                <th>Err %</th>
              </tr>
            </thead>
            <tbody id="tools-tbody">
              <tr><td colspan="7" class="empty-row">No tool invocations recorded yet.</td></tr>
            </tbody>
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
        <div id="plugins-container" class="plugins-grid">
          <div class="empty-row">Loading plugin status...</div>
        </div>
      </section>

      <section class="section">
        <div class="section-head feed-head">
          <div class="feed-tabs" id="feed-tabs" role="tablist" aria-label="Live feed tabs">
            <button type="button" class="feed-tab active" role="tab" aria-selected="true" data-feed-tab="tasks" id="tab-feed-tasks">
              Plugin Tasks <span id="feed-tasks-badge" class="tab-badge">0</span>
            </button>
            <button type="button" class="feed-tab" role="tab" aria-selected="false" data-feed-tab="errors" id="tab-feed-errors">
              Error Feed <span id="feed-errors-badge" class="tab-badge">0</span>
            </button>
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
        </div>
        <div id="tasks-container" class="task-list">
          <div class="empty-row">No plugin tasks recorded yet.</div>
        </div>
        <div id="errors-container" class="error-list feed-pane-hidden">
          <div class="empty-row">No recent errors.</div>
        </div>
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
  const state = {
    intervalMs: 2000,
    timerId: null,
    inFlight: false,
    failCount: 0,
    qpsHistory: [],
    programTab: "active",
    programSearch: "",
    feedTab: "tasks",
    taskPluginFilter: "all",
    errorFilter: "all",
    expandedPlugins: {},
    lastSnapshot: null,
    theme: (function () {
      try {
        const saved = window.localStorage.getItem(THEME_KEY);
        return saved === "light" ? "light" : "dark";
      } catch (_) {
        return "dark";
      }
    })(),
    token: (function () {
      try { return window.localStorage.getItem(TOKEN_KEY) || ""; } catch (_) { return ""; }
    })()
  };

  const $ = function (id) { return document.getElementById(id); };

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    const btn = $("btn-theme");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "Light" : "Dark";
      btn.setAttribute("aria-pressed", state.theme === "light" ? "true" : "false");
    }
    try { window.localStorage.setItem(THEME_KEY, state.theme); } catch (_) {}
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (!isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let idx = 0;
    let val = n;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return val.toFixed(val >= 100 ? 0 : 1) + " " + units[idx];
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (d > 0) return d + "d " + String(h).padStart(2, "0") + "h " + String(m).padStart(2, "0") + "m";
    return String(h).padStart(2, "0") + ":" + String(m).padStart(2, "0") + ":" + String(r).padStart(2, "0");
  }

  function fmtElapsed(sec) {
    if (sec == null || !isFinite(Number(sec))) return "--";
    const n = Number(sec);
    if (n < 60) return n.toFixed(1) + "s";
    const m = Math.floor(n / 60);
    const r = Math.floor(n % 60);
    return m + "m " + String(r).padStart(2, "0") + "s";
  }

  function fmtMs(ms) {
    const n = Number(ms || 0);
    if (!isFinite(n)) return "--";
    if (n >= 1000) return (n / 1000).toFixed(2) + "s";
    return n.toFixed(1) + "ms";
  }

  function fmtMb(val) {
    if (val == null || val === "") return "--";
    const n = Number(val);
    if (!isFinite(n)) return "--";
    return n.toFixed(1);
  }

  const PLUGIN_LABELS = {
    unidbg: "Unidbg",
    symexec: "SymExec",
    jadx: "JADX",
    dotnet: "DotNet",
    wasm: "WASM",
    js: "JS",
    triage: "Triage"
  };

  function fmtSlotTask(ct) {
    if (!ct || typeof ct !== "object") return "";
    const parts = [];
    if (ct.action) parts.push(ct.action);
    if (ct.target) parts.push(ct.target);
    const main = parts.join(" ");
    const dur = ct.elapsed_ms != null ? " (" + fmtMs(ct.elapsed_ms) + ")" : "";
    return main ? " — " + main + dur : "";
  }

  function renderPluginLiveBar(plugin) {
    const tasks = plugin && Array.isArray(plugin.active_tasks) ? plugin.active_tasks : [];
    if (tasks.length === 0) return "";
    const t = tasks[0];
    const prefix = t.worker ? (t.worker + ": ") : "";
    const body = [t.action || "running", t.target || ""].filter(Boolean).join(" ");
    const dur = t.elapsed_ms != null ? (" · " + fmtMs(t.elapsed_ms)) : "";
    const line = prefix + body + dur;
    const fullTitle = tasks.map(function (item) {
      const w = item.worker ? (item.worker + ": ") : "";
      const b = [item.action || "running", item.target || ""].filter(Boolean).join(" ");
      const d = item.elapsed_ms != null ? (" · " + fmtMs(item.elapsed_ms)) : "";
      const c = item.client_name ? (" [" + item.client_name + "]") : "";
      return w + b + d + c;
    }).join("\n");
    const moreHtml = tasks.length > 1
      ? '<span class="plugin-live-more">+' + esc(tasks.length - 1) + " more</span>"
      : "";
    return (
      '<div class="plugin-live-bar" title="' + esc(fullTitle) + '">' +
        '<span class="task-pulse-dot" aria-hidden="true"></span>' +
        '<span class="plugin-live-text">' + esc(line) + "</span>" +
        moreHtml +
      "</div>"
    );
  }

  function taskStatusMeta(status) {
    const raw = String(status || "ok").trim();
    const norm = raw.toLowerCase();
    const label = raw.toUpperCase() || "OK";
    if (norm === "ok" || norm === "done" || norm === "completed" || norm === "sat") {
      return { badgeCls: "badge-ok", itemCls: "task-item", label: label };
    }
    if (
      norm === "insn_limit" ||
      norm === "timeout" ||
      norm === "timed_out" ||
      norm === "partial" ||
      norm === "cancelled" ||
      norm === "canceled" ||
      norm === "busy" ||
      norm === "unsat"
    ) {
      return { badgeCls: "badge-busy", itemCls: "task-item task-warn", label: label };
    }
    return { badgeCls: "badge-err", itemCls: "task-item task-err", label: label };
  }

  function applyFeedTab(tab) {
    state.feedTab = tab === "errors" ? "errors" : "tasks";
    document.querySelectorAll("[data-feed-tab]").forEach(function (b) {
      const active = b.getAttribute("data-feed-tab") === state.feedTab;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    const showTasks = state.feedTab === "tasks";
    const taskFilters = $("task-filters");
    const errFilters = $("error-filters");
    const taskBox = $("tasks-container");
    const errBox = $("errors-container");
    if (taskFilters) taskFilters.classList.toggle("feed-pane-hidden", !showTasks);
    if (errFilters) errFilters.classList.toggle("feed-pane-hidden", showTasks);
    if (taskBox) taskBox.classList.toggle("feed-pane-hidden", !showTasks);
    if (errBox) errBox.classList.toggle("feed-pane-hidden", showTasks);
    if (state.lastSnapshot) {
      renderPluginTasksSection(state.lastSnapshot);
      renderErrorsSection(state.lastSnapshot);
    }
  }

  function fmtTimeShort(iso) {
    if (!iso) return "--:--:--";
    const m = String(iso).match(/T(\d{2}:\d{2}:\d{2})/);
    return m ? m[1] : String(iso).slice(0, 19);
  }

  function isJobActive(job) {
    if (!job) return false;
    const st = String(job.status || "").toLowerCase();
    return st === "running" || st === "queued" || st === "cancelling";
  }

  function renderMemBarSvg(pct) {
    const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
    const color = clamped >= 85 ? "var(--status-err)" : (clamped >= 68 ? "var(--status-busy)" : "var(--status-ok)");
    return (
      '<svg width="100%" height="6" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">' +
      '<rect x="0" y="0" width="100" height="6" rx="2" fill="var(--track-bg)"></rect>' +
      '<rect x="0" y="0" width="' + clamped.toFixed(1) + '" height="6" rx="2" fill="' + color + '"></rect>' +
      "</svg>"
    );
  }

  function renderSparklineSvg(values) {
    if (!values || values.length < 2) return "";
    const maxVal = Math.max.apply(null, values.concat([0.1]));
    const w = 68;
    const h = 16;
    const step = w / Math.max(1, values.length - 1);
    const pts = values.map(function (v, i) {
      const x = (i * step).toFixed(1);
      const y = (h - 2 - (Math.max(0, v) / maxVal) * (h - 4)).toFixed(1);
      return x + "," + y;
    }).join(" ");
    return (
      '<svg width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + " " + h + '" aria-hidden="true">' +
      '<polyline fill="none" stroke="var(--accent)" stroke-width="1.5" points="' + pts + '"></polyline>' +
      "</svg>"
    );
  }

  function renderLatencyBarSvg(p50, p95, maxMs, scaleMax) {
    const denom = Math.max(1, scaleMax || 1);
    const wMax = Math.min(100, (Math.max(0, maxMs) / denom) * 100);
    const w95 = Math.min(100, (Math.max(0, p95) / denom) * 100);
    const w50 = Math.min(100, (Math.max(0, p50) / denom) * 100);
    return (
      '<svg class="lat-svg" viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true">' +
      '<rect x="0" y="4" width="100" height="4" rx="1" fill="var(--track-bg)"></rect>' +
      '<rect x="0" y="4" width="' + wMax.toFixed(1) + '" height="4" rx="1" fill="var(--status-busy-bg)"></rect>' +
      '<rect x="0" y="3" width="' + w95.toFixed(1) + '" height="6" rx="1" fill="var(--accent)"></rect>' +
      '<rect x="0" y="2" width="' + Math.max(1.2, w50).toFixed(1) + '" height="8" rx="1" fill="var(--status-ok)"></rect>' +
      "</svg>"
    );
  }

  function updateAuthButton() {
    const btn = $("btn-auth");
    if (state.token) {
      btn.classList.add("authed");
      btn.textContent = "Auth: Set";
    } else {
      btn.classList.remove("authed");
      btn.textContent = "Auth";
    }
  }

  function showBanner(msg, isError) {
    const banner = $("auth-banner");
    const msgEl = $("auth-banner-msg");
    msgEl.textContent = msg;
    banner.classList.add("visible");
    if (isError) {
      banner.classList.add("error-banner");
    } else {
      banner.classList.remove("error-banner");
    }
  }

  function hideBanner() {
    $("auth-banner").classList.remove("visible", "error-banner");
  }

  function setPulse(status) {
    const dot = $("pulse-dot");
    dot.classList.remove("busy", "error");
    if (status === "error" || status === "degraded") {
      dot.classList.add("error");
    } else if (status === "busy") {
      dot.classList.add("busy");
    }
  }

  function programStateBadge(st, job) {
    const s = String(st || "active").toLowerCase();
    if (s === "analyzing" || isJobActive(job) || s === "running" || s === "queued" || s === "cancelling") {
      return '<span class="badge badge-busy">LOADING</span>';
    }
    if (s === "active") {
      return '<span class="badge badge-ok">IN USE</span>';
    }
    if (s === "restorable") {
      return '<span class="badge badge-muted">ON DISK</span>';
    }
    if (s === "completed") {
      return '<span class="badge badge-ok">COMPLETED</span>';
    }
    if (s === "failed" || s === "error") {
      return '<span class="badge badge-err">FAILED</span>';
    }
    return '<span class="badge badge-muted">' + esc(s) + "</span>";
  }

  function lockBadge(lockStatus, readers) {
    const ls = String(lockStatus || "idle").toLowerCase();
    if (ls === "write") return '<span class="badge badge-busy">WRITE</span>';
    if (ls === "read") return '<span class="badge badge-accent">READ(' + esc(readers || 1) + ")</span>";
    if (ls === "queued") return '<span class="badge badge-busy">QUEUED</span>';
    return '<span class="badge badge-muted">IDLE</span>';
  }

  function pluginBadge(status) {
    const s = String(status || "DISABLED").toUpperCase();
    if (s === "CONNECTED" || s === "ONLINE") return '<span class="badge badge-ok">' + s + "</span>";
    if (s === "DEGRADED" || s === "BUSY") return '<span class="badge badge-busy">' + s + "</span>";
    if (s === "IDLE") return '<span class="badge badge-muted">IDLE</span>';
    if (s === "DISCONNECTED") return '<span class="badge badge-err">DISCONNECTED</span>';
    if (s === "BREAKER OPEN") return '<span class="badge badge-err">BREAKER OPEN</span>';
    return '<span class="badge badge-muted">DISABLED</span>';
  }

  function renderProgramsSection(data) {
    const kpi = data.kpi || {};
    const programs = Array.isArray(data.programs) ? data.programs : [];
    const jobs = Array.isArray(data.analysis_jobs) ? data.analysis_jobs : [];

    const activeList = programs.filter(function (p) {
      return String(p.state || "").toLowerCase() !== "restorable";
    });
    const restorableList = programs.filter(function (p) {
      return String(p.state || "").toLowerCase() === "restorable";
    });

    $("tab-prog-active").textContent = "Active (" + activeList.length + ")";
    $("tab-prog-restorable").textContent = "Restorable (" + restorableList.length + ")";
    $("tab-prog-all").textContent = "All (" + programs.length + ")";
    $("programs-meta").textContent =
      activeList.length + " in use, " + restorableList.length + " on disk, " + (kpi.active_jobs || 0) + " running";

    let filtered = programs;
    if (state.programTab === "active") {
      filtered = activeList;
    } else if (state.programTab === "restorable") {
      filtered = restorableList;
    }

    const q = (state.programSearch || "").trim().toLowerCase();
    if (q) {
      filtered = filtered.filter(function (p) {
        const name = String(p.name || "").toLowerCase();
        const pid = String(p.program_id || p.short_id || "").toLowerCase();
        const arch = String(p.fat_arch || "").toLowerCase();
        return name.indexOf(q) !== -1 || pid.indexOf(q) !== -1 || arch.indexOf(q) !== -1;
      });
    }

    const seenPids = {};
    programs.forEach(function (p) {
      if (p.program_id) seenPids[p.program_id] = true;
    });

    const orphanJobs = jobs.filter(function (j) {
      if (j.program_id && seenPids[j.program_id]) return false;
      if (state.programTab === "restorable") return false;
      if (state.programTab === "active" && !isJobActive(j)) return false;
      if (q) {
        const jid = String(j.job_id || j.short_job_id || "").toLowerCase();
        const pid = String(j.program_id || j.short_program_id || "").toLowerCase();
        return jid.indexOf(q) !== -1 || pid.indexOf(q) !== -1;
      }
      return true;
    });

    const pTbody = $("programs-tbody");
    if (filtered.length === 0 && orphanJobs.length === 0) {
      const emptyMsg = q
        ? "No programs match search filter."
        : (state.programTab === "active"
            ? "No active programs in memory. Switch to Restorable or All to browse on-disk programs."
            : "No programs in this view.");
      pTbody.innerHTML = '<tr><td colspan="6" class="empty-row">' + esc(emptyMsg) + "</td></tr>";
      return;
    }

    const rows = filtered.map(function (p) {
      const pState = String(p.state || "active").toLowerCase();
      const j = p.job;
      let progHtml = '<span class="mono text-muted">--</span>';
      let elapsedHtml = "--";

      if (pState !== "restorable" && j) {
        if (isJobActive(j)) {
          const pct = j.percent != null ? Math.max(0, Math.min(100, Number(j.percent))) : (j.status === "running" ? 15 : 0);
          const stageTxt = j.stage || j.message || j.status || "analyzing";
          progHtml =
            '<div class="prog-cell">' +
            '<div class="prog-track"><div class="prog-fill busy" style="width:' + pct.toFixed(1) + '%"></div></div>' +
            '<div class="prog-stage" title="' + esc(stageTxt) + '">' + esc(stageTxt) + " (" + pct.toFixed(0) + "%)</div>" +
            "</div>";
          elapsedHtml = fmtElapsed(j.elapsed_seconds);
        } else if (j.status === "failed") {
          const failTxt = j.stage || j.message || "analysis failed";
          progHtml = '<span class="badge badge-err">FAILED</span> <span class="mono text-muted" title="' + esc(failTxt) + '">' + esc(failTxt) + "</span>";
          elapsedHtml = fmtElapsed(j.elapsed_seconds);
        } else if (j.status === "completed") {
          progHtml = '<span class="mono text-muted">analyzed</span>';
          elapsedHtml = fmtElapsed(j.elapsed_seconds);
        }
      }

      return (
        "<tr>" +
        '<td class="cell-trunc" title="' + esc(p.name) + '">' + esc(p.name) +
        (p.fat_arch ? ' <span class="badge badge-muted">' + esc(p.fat_arch) + "</span>" : "") + "</td>" +
        '<td class="mono">' + esc(p.short_id || (p.program_id || "").slice(0, 8)) + "</td>" +
        "<td>" + programStateBadge(pState, pState === "restorable" ? null : j) + "</td>" +
        "<td>" + lockBadge(p.lock_status, p.lock_readers) + "</td>" +
        "<td>" + progHtml + "</td>" +
        '<td class="mono">' + esc(elapsedHtml) + "</td>" +
        "</tr>"
      );
    });

    orphanJobs.forEach(function (j) {
      let progHtml = '<span class="mono text-muted">' + esc(j.status || "--") + "</span>";
      if (isJobActive(j)) {
        const pct = j.percent != null ? Math.max(0, Math.min(100, Number(j.percent))) : (j.status === "running" ? 15 : 0);
        const stageTxt = j.stage || j.message || j.status || "";
        progHtml =
          '<div class="prog-cell">' +
          '<div class="prog-track"><div class="prog-fill busy" style="width:' + pct.toFixed(1) + '%"></div></div>' +
          '<div class="prog-stage" title="' + esc(stageTxt) + '">' + esc(stageTxt) + " (" + pct.toFixed(0) + "%)</div>" +
          "</div>";
      }
      rows.push(
        "<tr>" +
        '<td class="cell-trunc">job:' + esc(j.short_job_id || j.job_id || "--") + "</td>" +
        '<td class="mono">' + esc(j.short_program_id || (j.program_id || "").slice(0, 8) || "--") + "</td>" +
        "<td>" + programStateBadge(j.status, j) + "</td>" +
        "<td>" + lockBadge("idle", 0) + "</td>" +
        "<td>" + progHtml + "</td>" +
        '<td class="mono">' + esc(fmtElapsed(j.elapsed_seconds)) + "</td>" +
        "</tr>"
      );
    });

    pTbody.innerHTML = rows.join("");
  }

  function renderPluginTasksSection(data) {
    const pt = data && data.plugin_tasks && typeof data.plugin_tasks === "object" ? data.plugin_tasks : {};
    const allActive = Array.isArray(pt.active) ? pt.active : [];
    const allRecent = Array.isArray(pt.recent) ? pt.recent : [];

    const tasksBadge = $("feed-tasks-badge");
    if (tasksBadge) {
      if (allActive.length > 0) {
        tasksBadge.textContent = allActive.length + " running";
        tasksBadge.classList.add("busy");
      } else {
        tasksBadge.textContent = String(allRecent.length);
        tasksBadge.classList.remove("busy");
      }
    }

    const feedMeta = $("feed-meta");
    if (feedMeta && state.feedTab === "tasks") {
      feedMeta.textContent = allActive.length + " running · " + allRecent.length + " recent";
    }

    const filter = state.taskPluginFilter || "all";
    const active = filter === "all"
      ? allActive
      : allActive.filter(function (t) { return String(t.plugin || "").toLowerCase() === filter; });
    const recent = filter === "all"
      ? allRecent
      : allRecent.filter(function (t) { return String(t.plugin || "").toLowerCase() === filter; });

    const container = $("tasks-container");
    if (!container) return;

    if (active.length === 0 && recent.length === 0) {
      const msg = (allActive.length === 0 && allRecent.length === 0)
        ? "No plugin tasks recorded yet."
        : "No " + (PLUGIN_LABELS[filter] || filter) + " tasks recorded.";
      container.innerHTML = '<div class="empty-row">' + esc(msg) + "</div>";
      return;
    }

    const rows = [];
    active.forEach(function (t) {
      const pKey = String(t.plugin || "").toLowerCase();
      const pLabel = PLUGIN_LABELS[pKey] || pKey || "plugin";
      const workerHtml = t.worker ? '<span class="task-worker">' + esc(t.worker) + "</span>" : "";
      const clientHtml = t.client_name ? '<span class="text-muted">' + esc(t.client_name) + "</span>" : "";
      const targetTxt = t.target || "";
      rows.push(
        '<div class="task-item task-running">' +
          '<div class="task-head">' +
            '<span class="task-main">' +
              '<span class="badge badge-busy"><span class="task-pulse-dot" aria-hidden="true"></span>RUNNING</span>' +
              '<span class="badge badge-accent">' + esc(pLabel) + "</span>" +
              '<span class="task-action">' + esc(t.action || "task") + "</span>" +
              (targetTxt ? '<span class="task-target" title="' + esc(targetTxt) + '">' + esc(targetTxt) + "</span>" : "") +
            "</span>" +
            '<span class="task-meta">' +
              workerHtml +
              "<span>" + esc(fmtMs(t.elapsed_ms)) + "</span>" +
            "</span>" +
          "</div>" +
          (clientHtml
            ? '<div class="task-sub"><span class="task-summary"></span>' + clientHtml + "</div>"
            : "") +
        "</div>"
      );
    });

    recent.forEach(function (t) {
      const pKey = String(t.plugin || "").toLowerCase();
      const pLabel = PLUGIN_LABELS[pKey] || pKey || "plugin";
      const sm = taskStatusMeta(t.status);
      const workerHtml = t.worker ? '<span class="task-worker">' + esc(t.worker) + "</span>" : "";
      const targetTxt = t.target || "";
      const detailTxt = t.error ? t.error : (t.summary || "");
      const detailCls = t.error ? "task-summary is-error" : "task-summary";
      const clientHtml = t.client_name ? '<span class="text-muted">' + esc(t.client_name) + "</span>" : "";
      rows.push(
        '<div class="' + sm.itemCls + '">' +
          '<div class="task-head">' +
            '<span class="task-main">' +
              '<span class="badge ' + sm.badgeCls + '">' + esc(sm.label) + "</span>" +
              '<span class="badge badge-muted">' + esc(pLabel) + "</span>" +
              '<span class="task-action">' + esc(t.action || "task") + "</span>" +
              (targetTxt ? '<span class="task-target" title="' + esc(targetTxt) + '">' + esc(targetTxt) + "</span>" : "") +
            "</span>" +
            '<span class="task-meta">' +
              workerHtml +
              "<span>" + esc(fmtMs(t.duration_ms)) + "</span>" +
              "<span>" + esc(fmtTimeShort(t.finished_at)) + "</span>" +
            "</span>" +
          "</div>" +
          ((detailTxt || clientHtml)
            ? '<div class="task-sub">' +
                '<span class="' + detailCls + '" title="' + esc(detailTxt) + '">' + esc(detailTxt) + "</span>" +
                clientHtml +
              "</div>"
            : "") +
        "</div>"
      );
    });

    container.innerHTML = rows.join("");
  }

  function renderErrorsSection(data) {
    const errors = Array.isArray(data.recent_errors) ? data.recent_errors : [];
    const serverErrs = errors.filter(function (e) { return (e.severity || "server") !== "client"; });
    const clientErrs = errors.filter(function (e) { return e.severity === "client"; });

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

    let filtered = errors;
    if (state.errorFilter === "server") {
      filtered = serverErrs;
    } else if (state.errorFilter === "client") {
      filtered = clientErrs;
    }

    const errEl = $("errors-container");
    if (filtered.length === 0) {
      const msg = errors.length === 0 ? "No recent errors." : "No " + state.errorFilter + " errors.";
      errEl.innerHTML = '<div class="empty-row">' + esc(msg) + "</div>";
      return;
    }

    errEl.innerHTML = filtered.map(function (e) {
      const sev = e.severity === "client" ? "client" : "server";
      const badgeCls = sev === "client" ? "badge-client" : "badge-err";
      const itemCls = sev === "client" ? "error-item severity-client" : "error-item severity-server";
      return (
        '<div class="' + itemCls + '">' +
          '<div class="error-head">' +
            '<span class="error-tool">' +
              esc(e.tool) +
              ' <span class="badge ' + badgeCls + '">' + esc(e.error_code || "ERROR") + "</span>" +
              ' <span class="badge badge-muted">' + esc(sev) + "</span>" +
            "</span>" +
            '<span class="error-ts">' + esc(fmtTimeShort(e.ts)) + "</span>" +
          "</div>" +
          '<div class="error-msg">' + esc(e.message || "") + "</div>" +
        "</div>"
      );
    }).join("");
  }

  function renderKv(label, value, title) {
    return (
      '<div class="plugin-kv">' +
        '<span class="plugin-kv-label">' + esc(label) + "</span>" +
        '<span class="plugin-kv-val" title="' + esc(title != null ? title : value) + '">' + esc(value) + "</span>" +
      "</div>"
    );
  }

  function renderPluginsSection(data) {
    const plugins = data.plugins || {};
    const triage = plugins.triage || { label: "Triage Decision Engine", status: "DISABLED" };
    const unidbg = plugins.unidbg || { label: "Unidbg Sidecar Pool", status: "DISABLED" };
    const jadx = plugins.jadx || { label: "Delamain (JADX) Pool", status: "DISABLED" };
    const symexec = plugins.symexec || { label: "SymExec (Z3+Capstone) Pool", status: "DISABLED" };

    const dotnet = plugins.dotnet || { label: "DotNetMCP Sidecar Pool", status: "DISABLED" };
    const wasm = plugins.wasm || { label: "WASM Sidecar Pool", status: "DISABLED" };
    const js = plugins.js || { label: "JS/JSVMP Sidecar Pool", status: "DISABLED" };
    const pluginStatuses = Object.values(plugins);
    const enabledCount = pluginStatuses.filter(function (p) { return Boolean(p && p.enabled); }).length;
    const metaEl = $("plugins-meta");
    if (metaEl) {
      metaEl.textContent = enabledCount + "/" + pluginStatuses.length + " enabled";
    }

    const tCalls = Number(triage.calls || 0);
    const tErrors = Number(triage.errors || 0);
    const tSuccess = triage.success_rate != null ? Number(triage.success_rate).toFixed(1) + "%" : "--";
    const tLat = tCalls > 0
      ? fmtMs(triage.avg_latency_ms) + " / " + fmtMs(triage.p95_latency_ms)
      : "-- / --";
    const tBreaker = String(triage.breaker_state || "closed").toUpperCase() +
      (triage.consecutive_failures > 0 ? " (" + triage.consecutive_failures + "f)" : "");
    const tRules = String(triage.rulesets_count || 0) + " / " + String(triage.presets_count || 0);

    const uWorkersTotal = Number(unidbg.workers_total || 0);
    const uWorkersHealthy = Number(unidbg.workers_healthy || 0);
    const uWorkersBusy = Number(unidbg.workers_busy || 0);
    const uJobs = Number(unidbg.total_jobs != null ? unidbg.total_jobs : (unidbg.calls || 0));
    const uFailed = Number(unidbg.failed_jobs != null ? unidbg.failed_jobs : (unidbg.errors || 0));
    const uSuccess = unidbg.success_rate != null ? Number(unidbg.success_rate).toFixed(1) + "%" : "--";
    const uLat = Number(unidbg.avg_latency_ms || 0) > 0 ? fmtMs(unidbg.avg_latency_ms) : "--";
    const uQuarantine = Number(unidbg.quarantined_samples || 0);
    const uBreaker = String(unidbg.breaker_state || "closed").toUpperCase();

    const slots = Array.isArray(unidbg.worker_slots) ? unidbg.worker_slots : [];
    const slotsHtml = slots.length > 0
      ? '<div class="slot-dots" aria-label="Worker slots">' + slots.map(function (s) {
          const isBusy = s.state === "busy" || Boolean(s.current_task);
          const cls = s.state === "down" ? "down" : (isBusy ? "busy" : "");
          return '<span class="slot-dot ' + cls + '" title="' + esc(s.id + ": " + s.state + fmtSlotTask(s.current_task)) + '"></span>';
        }).join("") + "</div>"
      : "";

    const jTotal = Number(jadx.instances_total || 0);
    const jHealthy = Number(jadx.instances_healthy || 0);
    const jBusy = Number(jadx.instances_busy || 0);
    const jCalls = Number(jadx.calls || 0);
    const jErrors = Number(jadx.errors || 0);
    const jSuccess = jadx.success_rate != null ? Number(jadx.success_rate).toFixed(1) + "%" : "--";
    const jLat = Number(jadx.avg_latency_ms || 0) > 0 ? fmtMs(jadx.avg_latency_ms) : "--";
    const jP95 = Number(jadx.p95_latency_ms || 0) > 0 ? fmtMs(jadx.p95_latency_ms) : "--";
    const jLoaded = Array.isArray(jadx.loaded_apks) ? jadx.loaded_apks : [];
    const jLoadedText = jLoaded.length > 0 ? String(jLoaded.length) + " loaded" : "0";
    const jLoadedTitle = jLoaded.map(function (a) {
      if (a && typeof a === "object") return a.package_name || a.sha256 || a.id || "";
      return String(a || "");
    }).filter(Boolean).join(", ") || "None";

    const jSlots = Array.isArray(jadx.instance_slots) ? jadx.instance_slots : [];
    const jSlotsHtml = jSlots.length > 0
      ? '<div class="slot-dots" aria-label="Delamain instance slots">' + jSlots.map(function (s) {
          const isDown = s.state === "down" || s.state === "oom" || s.state === "misconfigured";
          const isBusy = s.state === "busy" || Boolean(s.current_task);
          const cls = isDown ? "down" : (isBusy ? "busy" : "");
          const detail = s.id + ": " + s.state +
            (s.package_name ? " (" + s.package_name + ")" : "") +
            (s.warmup_status ? " [" + s.warmup_status + "]" : "") +
            fmtSlotTask(s.current_task);
          return '<span class="slot-dot ' + cls + '" title="' + esc(detail) + '"></span>';
        }).join("") + "</div>"
      : "";

    const sTotal = Number(symexec.workers_total || 0);
    const sHealthy = Number(symexec.workers_healthy || 0);
    const sBusy = Number(symexec.workers_busy || 0);
    const sCalls = Number(symexec.calls || 0);
    const sErrors = Number(symexec.errors || 0);
    const sSuccess = symexec.success_rate != null ? Number(symexec.success_rate).toFixed(1) + "%" : "--";
    const sLat = Number(symexec.avg_latency_ms || 0) > 0 ? fmtMs(symexec.avg_latency_ms) : "--";
    const sP95 = Number(symexec.p95_latency_ms || 0) > 0 ? fmtMs(symexec.p95_latency_ms) : "--";

    const sSlots = Array.isArray(symexec.worker_slots) ? symexec.worker_slots : [];
    const sSlotsHtml = sSlots.length > 0
      ? '<div class="slot-dots" aria-label="SymExec worker slots">' + sSlots.map(function (s) {
          const isBusy = s.state === "busy" || Boolean(s.current_task);
          const cls = s.state === "down" ? "down" : (isBusy ? "busy" : "");
          return '<span class="slot-dot ' + cls + '" title="' + esc(s.id + ": " + s.state + fmtSlotTask(s.current_task)) + '"></span>';
        }).join("") + "</div>"
      : "";

    const dBusy = Number(dotnet.instances_busy || 0);
    const dAsmNames = Array.isArray(dotnet.loaded_assembly_names) ? dotnet.loaded_assembly_names : [];
    const dAsmTitle = dAsmNames.length > 0 ? dAsmNames.join(", ") : String(dotnet.loaded_assemblies || 0);
    const dSlots = Array.isArray(dotnet.instance_slots) ? dotnet.instance_slots : [];
    const dSlotsHtml = dSlots.length > 0
      ? '<div class="slot-dots" aria-label="DotNetMCP instance slots">' + dSlots.map(function (s) {
          const status = String(s.status).toUpperCase();
          const isDown = ["DOWN", "DISCONNECTED", "OPEN", "BREAKER OPEN"].includes(status);
          const isBusy = status === "BUSY" || Boolean(s.current_task);
          const cls = isDown ? "down" : (isBusy ? "busy" : "");
          const heap = s.heap_mb != null ? " (" + fmtMb(s.heap_mb) + " / " + fmtMb(s.max_heap_mb) + " MB)" : "";
          return '<span class="slot-dot ' + cls + '" title="' + esc(s.instance_id + ": " + s.status + heap + fmtSlotTask(s.current_task)) + '"></span>';
        }).join("") + "</div>"
      : "";

    function renderPluginRow(key, shortTitle, fullTitle, statusText, inlineStat, slotsMarkup, kvMarkup, pluginObj) {
      const isExpanded = Boolean(state.expandedPlugins[key]);
      return (
        '<div class="plugin-card' + (isExpanded ? " expanded" : "") + '" data-plugin-key="' + esc(key) + '">' +
          '<div class="plugin-top" data-plugin-toggle="' + esc(key) + '" title="' + esc(fullTitle + " — click to expand details") + '">' +
            '<span class="plugin-left">' +
              '<span class="plugin-chevron" aria-hidden="true">&#9654;</span>' +
              '<span class="plugin-name">' + esc(shortTitle) + "</span>" +
              slotsMarkup +
            "</span>" +
            '<span class="plugin-right">' +
              '<span class="plugin-inline-stat">' + esc(inlineStat) + "</span>" +
              pluginBadge(statusText) +
            "</span>" +
          "</div>" +
          '<div class="plugin-kv-grid">' + kvMarkup + "</div>" +
          renderPluginLiveBar(pluginObj) +
        "</div>"
      );
    }

    const tInline = (triage.model ? String(triage.model).slice(0, 16) + " · " : "") + tCalls + "/" + tErrors;
    const uInline = uWorkersHealthy + "/" + uWorkersTotal + " · " + uJobs + "/" + uFailed + (uLat !== "--" ? " · " + uLat : "");
    const jInline = jHealthy + "/" + jTotal + " · " + jCalls + "/" + jErrors + (jLat !== "--" ? " · " + jLat : "");
    const sInline = sHealthy + "/" + sTotal + " · " + sCalls + "/" + sErrors + (sLat !== "--" ? " · " + sLat : "");
    const dLat = dotnet.avg_latency_ms > 0 ? fmtMs(dotnet.avg_latency_ms) : "--";
    const dInline = (dotnet.instances_healthy || 0) + "/" + (dotnet.instances_total || 0) + " · " + (dotnet.calls || 0) + "/" + (dotnet.errors || 0) + (dLat !== "--" ? " · " + dLat : "");

    const wTotal = Number(wasm.workers_total || 0);
    const wHealthy = Number(wasm.workers_healthy || 0);
    const wBusy = Number(wasm.workers_busy || 0);
    const wCalls = Number(wasm.calls || 0);
    const wErrors = Number(wasm.errors || 0);
    const wSuccess = wasm.success_rate != null ? Number(wasm.success_rate).toFixed(1) + "%" : "--";
    const wLat = Number(wasm.avg_latency_ms || 0) > 0 ? fmtMs(wasm.avg_latency_ms) : "--";
    const wP95 = Number(wasm.p95_latency_ms || 0) > 0 ? fmtMs(wasm.p95_latency_ms) : "--";
    const wSlots = Array.isArray(wasm.worker_slots) ? wasm.worker_slots : [];
    const wSlotsHtml = wSlots.length > 0
      ? '<div class="slot-dots" aria-label="WASM worker slots">' + wSlots.map(function (s) {
          const isBusy = s.state === "busy" || Boolean(s.current_task);
          const cls = s.state === "down" ? "down" : (isBusy ? "busy" : "");
          return '<span class="slot-dot ' + cls + '" title="' + esc(s.id + ": " + s.state + fmtSlotTask(s.current_task)) + '"></span>';
        }).join("") + "</div>"
      : "";
    const wInline = wHealthy + "/" + wTotal + " · " + wCalls + "/" + wErrors + (wLat !== "--" ? " · " + wLat : "");

    const jsTotal = Number(js.workers_total || 0);
    const jsHealthy = Number(js.workers_healthy || 0);
    const jsBusy = Number(js.workers_busy || 0);
    const jsCalls = Number(js.calls || 0);
    const jsErrors = Number(js.errors || 0);
    const jsSuccess = js.success_rate != null ? Number(js.success_rate).toFixed(1) + "%" : "--";
    const jsLat = Number(js.avg_latency_ms || 0) > 0 ? fmtMs(js.avg_latency_ms) : "--";
    const jsP95 = Number(js.p95_latency_ms || 0) > 0 ? fmtMs(js.p95_latency_ms) : "--";
    const jsSlots = Array.isArray(js.worker_slots) ? js.worker_slots : [];
    const jsSlotsHtml = jsSlots.length > 0
      ? '<div class="slot-dots" aria-label="JS/JSVMP worker slots">' + jsSlots.map(function (s) {
          const isBusy = s.state === "busy" || Boolean(s.current_task);
          const cls = s.state === "down" ? "down" : (isBusy ? "busy" : "");
          return '<span class="slot-dot ' + cls + '" title="' + esc(s.id + ": " + s.state + fmtSlotTask(s.current_task)) + '"></span>';
        }).join("") + "</div>"
      : "";
    const jsInline = jsHealthy + "/" + jsTotal + " · " + jsCalls + "/" + jsErrors + (jsLat !== "--" ? " · " + jsLat : "");

    $("plugins-container").innerHTML =
      renderPluginRow(
        "triage",
        "Triage",
        triage.label || "Triage Decision Engine",
        triage.status,
        tInline,
        "",
        renderKv("Model", triage.model || "--") +
        renderKv("Breaker", tBreaker) +
        renderKv("Calls / Err", tCalls + " / " + tErrors) +
        renderKv("Success", tSuccess) +
        renderKv("Avg / P95", tLat) +
        renderKv("Rules / Presets", tRules),
        triage
      ) +
      renderPluginRow(
        "unidbg",
        "Unidbg",
        unidbg.label || "Unidbg Sidecar Pool",
        unidbg.status,
        uInline,
        slotsHtml,
        renderKv("Workers", uWorkersHealthy + "/" + uWorkersTotal + (uWorkersBusy > 0 ? " (" + uWorkersBusy + " busy)" : "")) +
        renderKv("Breaker", uBreaker) +
        renderKv("Jobs / Fail", uJobs + " / " + uFailed) +
        renderKv("Success", uSuccess) +
        renderKv("Avg Latency", uLat) +
        renderKv("Quarantine", String(uQuarantine)),
        unidbg
      ) +
      renderPluginRow(
        "jadx",
        "Delamain",
        jadx.label || "Delamain (JADX) Pool",
        jadx.status,
        jInline,
        jSlotsHtml,
        renderKv("Instances", jHealthy + "/" + jTotal + (jBusy > 0 ? " (" + jBusy + " busy)" : "")) +
        renderKv("Loaded APKs", jLoadedText, jLoadedTitle) +
        renderKv("Calls / Err", jCalls + " / " + jErrors) +
        renderKv("Success", jSuccess) +
        renderKv("Avg Latency", jLat) +
        renderKv("P95 Latency", jP95),
        jadx
      ) +
      renderPluginRow(
        "symexec",
        "SymExec",
        symexec.label || "SymExec (Z3+Capstone) Pool",
        symexec.status,
        sInline,
        sSlotsHtml,
        renderKv("Workers", sHealthy + "/" + sTotal + (sBusy > 0 ? " (" + sBusy + " busy)" : "")) +
        renderKv("Calls / Err", sCalls + " / " + sErrors) +
        renderKv("Success", sSuccess) +
        renderKv("Avg Latency", sLat) +
        renderKv("P95 Latency", sP95),
        symexec
      ) +
      renderPluginRow(
        "dotnet",
        "DotNetMCP",
        dotnet.label || "DotNetMCP Sidecar Pool",
        dotnet.status,
        dInline,
        dSlotsHtml,
        renderKv("Instances", (dotnet.instances_healthy || 0) + "/" + (dotnet.instances_total || 0) + (dBusy > 0 ? " (" + dBusy + " busy)" : "")) +
        renderKv("Assemblies", dotnet.loaded_assemblies || 0, dAsmTitle) +
        renderKv("Calls / Err", (dotnet.calls || 0) + " / " + (dotnet.errors || 0)) +
        renderKv("Busy Retries", dotnet.busy_retries || 0) +
        renderKv("Failovers", dotnet.failovers || 0) +
        renderKv("Avg Latency", dLat),
        dotnet
      ) +
      renderPluginRow(
        "wasm",
        "WASM",
        wasm.label || "WASM Sidecar Pool",
        wasm.status,
        wInline,
        wSlotsHtml,
        renderKv("Workers", wHealthy + "/" + wTotal + (wBusy > 0 ? " (" + wBusy + " busy)" : "")) +
        renderKv("Calls / Err", wCalls + " / " + wErrors) +
        renderKv("Success", wSuccess) +
        renderKv("Avg Latency", wLat) +
        renderKv("P95 Latency", wP95),
        wasm
      ) +
      renderPluginRow(
        "js",
        "JS/JSVMP",
        js.label || "JS/JSVMP Sidecar Pool",
        js.status,
        jsInline,
        jsSlotsHtml,
        renderKv("Workers", jsHealthy + "/" + jsTotal + (jsBusy > 0 ? " (" + jsBusy + " busy)" : "")) +
        renderKv("Calls / Err", jsCalls + " / " + jsErrors) +
        renderKv("Success", jsSuccess) +
        renderKv("Avg Latency", jsLat) +
        renderKv("P95 Latency", jsP95),
        js
      );
  }

  function renderSnapshot(data) {
    state.lastSnapshot = data;
    const engine = data.engine || {};
    const sys = data.system || {};
    const kpi = data.kpi || {};
    const dec = data.decompiler_pool || {};

    setPulse(engine.status || "healthy");
    $("meta-version").textContent = "v" + (engine.version || "0.0.0") + " @ " + String(engine.git_commit || "unknown").slice(0, 8);
    $("meta-uptime").textContent = "up " + fmtUptime(engine.uptime_seconds);

    // KPIs
    $("kpi-prog-val").textContent = String(kpi.active_programs || 0);
    $("kpi-prog-cap").textContent = kpi.max_open_programs ? ("cap " + kpi.max_open_programs) : "cap --";
    $("kpi-prog-restorable").textContent = String(kpi.restorable_programs || 0) + " On Disk (Restorable)";

    $("kpi-jobs-val").textContent = String(kpi.active_jobs || 0);
    $("kpi-jobs-total").textContent = String(kpi.total_jobs || 0) + " total";
    const completedN = Number(kpi.completed_jobs || 0);
    const failedN = Number(kpi.failed_jobs || 0);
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

    $("kpi-dec-val").textContent = String(dec.active || 0) + " / " + String(dec.idle || 0) + " / " + String(dec.limit || 0);
    $("kpi-dec-hit").textContent = "hit " + Number(dec.hit_rate || 0).toFixed(0) + "%";

    // Sections
    renderProgramsSection(data);
    renderPluginsSection(data);
    renderPluginTasksSection(data);
    renderErrorsSection(data);

    // Tools table
    const tools = Array.isArray(data.tools) ? data.tools : [];
    $("tools-meta").textContent = tools.length + " tools";
    const tTbody = $("tools-tbody");
    if (tools.length === 0) {
      tTbody.innerHTML = '<tr><td colspan="7" class="empty-row">No tool invocations recorded yet.</td></tr>';
    } else {
      const scaleMax = Math.max.apply(null, tools.map(function (t) { return Number(t.max_ms || t.p95_ms || 1); }).concat([10]));
      tTbody.innerHTML = tools.map(function (t) {
        const errPct = Number(t.error_rate || 0);
        const errBadge = errPct > 0
          ? '<span class="badge badge-err">' + errPct.toFixed(1) + "%</span>"
          : '<span class="mono text-muted">0.0%</span>';
        return (
          "<tr>" +
          '<td class="mono cell-trunc" title="' + esc(t.tool) + '">' + esc(t.tool) + "</td>" +
          '<td class="mono">' + esc(t.calls) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.p50_ms)) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.p95_ms)) + "</td>" +
          '<td class="mono">' + esc(fmtMs(t.max_ms)) + "</td>" +
          '<td class="lat-bar-cell">' + renderLatencyBarSvg(t.p50_ms, t.p95_ms, t.max_ms, scaleMax) + "</td>" +
          "<td>" + errBadge + "</td>" +
          "</tr>"
        );
      }).join("");
    }

    // Footer
    const la = Array.isArray(sys.loadavg) ? sys.loadavg.map(function (v) { return Number(v).toFixed(2); }).join(" ") : "--";
    $("footer-sys").textContent =
      "CPU: " + (sys.effective_cpus || "--") + " cores | Load: " + la +
      (sys.jvm_xmx_gib ? " | JVM Xmx: " + sys.jvm_xmx_gib + " GiB" : "");
    $("footer-sync").textContent = "Last sync: " + fmtTimeShort(data.generated_at);
  }

  function scheduleNext() {
    if (state.timerId !== null) {
      clearTimeout(state.timerId);
      state.timerId = null;
    }
    if (state.intervalMs <= 0) return;
    const backoff = state.failCount > 0 ? Math.min(30000, state.intervalMs * Math.pow(2, Math.min(state.failCount, 4))) : state.intervalMs;
    state.timerId = setTimeout(fetchSnapshot, backoff);
  }

  async function fetchSnapshot() {
    if (state.inFlight) return;
    state.inFlight = true;
    try {
      const headers = { "Accept": "application/json" };
      if (state.token) {
        headers["Authorization"] = "Bearer " + state.token;
      }
      const res = await fetch("/api/dashboard", { headers: headers, cache: "no-store" });
      if (res.status === 401 || res.status === 403) {
        state.failCount += 1;
        setPulse("error");
        showBanner("Authentication required (" + res.status + "). Enter Bearer token to access /api/dashboard.", true);
        return;
      }
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      const payload = await res.json();
      state.failCount = 0;
      if ($("auth-banner").classList.contains("error-banner")) {
        hideBanner();
      }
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

  // Controls wiring
  document.querySelectorAll("[data-interval]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll("[data-interval]").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state.intervalMs = Number(btn.getAttribute("data-interval") || 0);
      state.failCount = 0;
      scheduleNext();
      if (state.intervalMs > 0) fetchSnapshot();
    });
  });

  $("btn-theme").addEventListener("click", function () {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  });

  document.querySelectorAll("[data-prog-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll("[data-prog-tab]").forEach(function (b) {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      state.programTab = btn.getAttribute("data-prog-tab") || "active";
      if (state.lastSnapshot) renderProgramsSection(state.lastSnapshot);
    });
  });

  $("programs-search").addEventListener("input", function (ev) {
    state.programSearch = ev.target.value || "";
    if (state.lastSnapshot) renderProgramsSection(state.lastSnapshot);
  });

  $("plugins-container").addEventListener("click", function (ev) {
    const toggle = ev.target && ev.target.closest ? ev.target.closest("[data-plugin-toggle]") : null;
    if (!toggle) return;
    const key = toggle.getAttribute("data-plugin-toggle");
    if (!key) return;
    state.expandedPlugins[key] = !state.expandedPlugins[key];
    if (state.lastSnapshot) renderPluginsSection(state.lastSnapshot);
  });

  document.querySelectorAll("[data-feed-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      applyFeedTab(btn.getAttribute("data-feed-tab") || "tasks");
    });
  });

  document.querySelectorAll("[data-task-plugin]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll("[data-task-plugin]").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state.taskPluginFilter = btn.getAttribute("data-task-plugin") || "all";
      if (state.lastSnapshot) renderPluginTasksSection(state.lastSnapshot);
    });
  });

  document.querySelectorAll("[data-err-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll("[data-err-filter]").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state.errorFilter = btn.getAttribute("data-err-filter") || "all";
      if (state.lastSnapshot) renderErrorsSection(state.lastSnapshot);
    });
  });

  $("btn-refresh").addEventListener("click", function () {
    state.failCount = 0;
    fetchSnapshot();
  });

  $("btn-auth").addEventListener("click", function () {
    const banner = $("auth-banner");
    if (banner.classList.contains("visible")) {
      hideBanner();
    } else {
      $("auth-input").value = state.token;
      showBanner("Bearer token for /api/dashboard (stored locally in browser).", false);
      $("auth-input").focus();
    }
  });

  $("auth-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    state.token = ($("auth-input").value || "").trim();
    try {
      if (state.token) {
        window.localStorage.setItem(TOKEN_KEY, state.token);
      } else {
        window.localStorage.removeItem(TOKEN_KEY);
      }
    } catch (_) {}
    updateAuthButton();
    hideBanner();
    state.failCount = 0;
    fetchSnapshot();
  });

  $("btn-auth-clear").addEventListener("click", function () {
    state.token = "";
    $("auth-input").value = "";
    try { window.localStorage.removeItem(TOKEN_KEY); } catch (_) {}
    updateAuthButton();
  });

  $("btn-auth-close").addEventListener("click", hideBanner);

  document.addEventListener("keydown", function (ev) {
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (ev.key === "r" || ev.key === "R") {
      ev.preventDefault();
      state.failCount = 0;
      fetchSnapshot();
    }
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
