"""AI-reported platform feedback loop (structured JSONL store + session call ring buffer + friction hints)."""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import logging
import os
from pathlib import Path
import re
from threading import Lock
import time
from typing import Any
import uuid

from .audit_log import _redact_string, current_audit_context

_LOGGER = logging.getLogger("ghidra_mcp.feedback")

_HOST_PATH_RE = re.compile(
    r"(?:file://[^\s'\",;)\]}]+|"
    r"(?<![A-Za-z0-9_.:\-])/(?:Users|home|tmp|var|opt|srv|data|workspace|root|mnt|private|etc|usr|Volumes|media|proc|sys|run|app|files|outbox)(?:/[^\s'\",;)\]}]*)?|"
    r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\",;)\]}]*)",
    re.IGNORECASE,
)

FEEDBACK_CATEGORIES: tuple[str, ...] = (
    "bug",
    "missing_capability",
    "bad_result",
    "ux_friction",
    "doc_misleading",
    "timeout_perf",
    "other",
)
FEEDBACK_SEVERITIES: tuple[str, ...] = ("blocker", "high", "medium", "low")

_FEEDBACK_CATEGORY_SET = frozenset(FEEDBACK_CATEGORIES)
_FEEDBACK_SEVERITY_SET = frozenset(FEEDBACK_SEVERITIES)
_ROUTINE_INCOMPLETE_REASONS = frozenset({"ghidra_reference_manager_depends_on_defined_listing"})

_DEFAULT_MAX_SUMMARY_CHARS = 500
_DEFAULT_MAX_DETAIL_CHARS = 4000
_DEFAULT_RATE_LIMIT_PER_MIN = 5
_DEFAULT_DEDUP_WINDOW_SECONDS = 300.0
_DEFAULT_RECENT_CALLS_CAP = 10
_DEFAULT_ATTACH_CALLS_COUNT = 5
_DEFAULT_MAX_SESSIONS = 512
_DEFAULT_IN_MEMORY_ITEMS = 200
_DEFAULT_HINT_COOLDOWN_SECONDS = 60.0
_DEFAULT_MAX_TOTAL_MB = 512.0

_INFRA_ERROR_MARKERS = (
    "infra",
    "timeout",
    "unavailable",
    "connection",
    "brokenpipe",
    "runtimeerror",
    "internal",
    "files_mount_mismatch",
    "unidbgworker",
    "remoteprotocol",
    "harness_error",
)
_SAFE_HINT_CALL_ID_RE = re.compile(r"[^A-Za-z0-9_.:-]")
_DECOMPILE_CODE_KEYS = ("c", "c_code", "decompiled", "code", "pseudocode", "decompiled_c")


def _has_non_empty_code(mapping: Mapping[str, Any]) -> bool:
    for key in _DECOMPILE_CODE_KEYS:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return True
    return False


_PARTIAL_FRICTION_STOP_REASONS = frozenset({"decode_failed", "timeout", "timed_out", "error", "cancelled"})


def _is_routine_caveat_sub_error(entry: Any) -> bool:
    """Return True when a sub_errors entry reflects only routine static caveat metadata."""
    if isinstance(entry, str):
        return entry.strip().lower() in _ROUTINE_INCOMPLETE_REASONS
    if not isinstance(entry, Mapping):
        return False
    for flag in ("timed_out", "decompile_timed_out", "cancelled", "truncated", "scan_truncated"):
        if entry.get(flag) is True:
            return False
    reasons = entry.get("incomplete_reasons")
    if isinstance(reasons, (list, tuple)) and reasons:
        norm = [str(r).strip().lower() for r in reasons if isinstance(r, str) and r.strip()]
        if norm and len(norm) == len(reasons) and all(r in _ROUTINE_INCOMPLETE_REASONS for r in norm):
            return True
    for key in ("error", "error_message", "message", "reason"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip().lower() in _ROUTINE_INCOMPLETE_REASONS:
            return True
    return False


def _has_actionable_sub_errors(result: Mapping[str, Any]) -> bool:
    sub = result.get("sub_errors")
    entries: list[Any] = []
    declared_count: int | None = None
    if isinstance(sub, Mapping):
        raw_c = sub.get("count")
        if isinstance(raw_c, int) and not isinstance(raw_c, bool):
            declared_count = raw_c
        for k in ("samples", "errors", "items"):
            seq = sub.get(k)
            if isinstance(seq, (list, tuple)) and seq:
                entries.extend(seq)
                break
    elif isinstance(sub, (list, tuple)) and sub:
        entries = list(sub)
        declared_count = len(entries)

    if entries:
        if any(not _is_routine_caveat_sub_error(item) for item in entries):
            return True
        if declared_count is not None and declared_count > len(entries):
            return True
        return False

    if result.get("has_sub_errors") is True:
        return True
    raw_sub_count = result.get("sub_error_count")
    if isinstance(raw_sub_count, int) and not isinstance(raw_sub_count, bool) and raw_sub_count > 0:
        return True
    if declared_count is not None and declared_count > 0:
        return True
    return False


def has_partial_friction(result: Any) -> bool:
    """Return True when an ok/partial result carries actual friction (timeout, sub_errors, degraded, skipped scan)."""
    if not isinstance(result, Mapping):
        return False
    if (
        result.get("degraded") is True
        or result.get("timed_out") is True
        or result.get("decompile_timed_out") is True
        or result.get("content_scan_skipped") is True
        or result.get("scan_truncated") is True
    ):
        return True
    raw_err_count = result.get("error_count")
    if isinstance(raw_err_count, int) and not isinstance(raw_err_count, bool) and raw_err_count > 0:
        return True
    if _has_actionable_sub_errors(result):
        return True
    stopped = str(result.get("stopped_reason") or "").strip().lower()
    if stopped in _PARTIAL_FRICTION_STOP_REASONS:
        return True
    search_info = result.get("search_info")
    if isinstance(search_info, Mapping) and (
        search_info.get("content_scan_skipped") is True or search_info.get("timed_out") is True
    ):
        return True
    return False


def is_empty_decompile_result(result: Any) -> bool:
    """Return True when a decompile tool output represents empty or failed pseudocode."""
    if not isinstance(result, Mapping):
        return False
    if result.get("ok") is False:
        return False
    if result.get("tool") == "decompile" and any(k in result for k in ("supported", "parameters", "usage")):
        return False
    if result.get("decompile_failed") is True or result.get("empty_c_fallback") is True:
        return True
    status = str(result.get("decompile_status") or "").strip().lower()
    if status in {"decompile_failed", "decompile_timed_out"}:
        return True
    if _has_non_empty_code(result):
        return False
    for list_key in ("results", "items"):
        items = result.get(list_key)
        if isinstance(items, list):
            if not items:
                return True
            dict_items = [item for item in items if isinstance(item, Mapping)]
            if not dict_items:
                return False
            for item in dict_items:
                inner = item.get("result") if isinstance(item.get("result"), Mapping) else item
                if _has_non_empty_code(inner):
                    return False
            return True
    return True

_ACTIVE_FEEDBACK_STORE: FeedbackStore | None = None


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if not raw or not raw.strip() else raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int) -> int:
    raw = os.environ.get(name)
    if not raw or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _env_float(name: str, default: float, minimum: float) -> float:
    raw = os.environ.get(name)
    if not raw or not raw.strip():
        return default
    try:
        return max(minimum, float(raw.strip()))
    except ValueError:
        return default


def _now_iso(ts: float | None = None) -> str:
    return (datetime.now(UTC) if ts is None else datetime.fromtimestamp(ts, tz=UTC)).isoformat().replace("+00:00", "Z")


def _clean_text(text: str | None, max_chars: int) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = _HOST_PATH_RE.sub("<path>", _redact_string(text.strip()))
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 1].rstrip() + "…"
    return cleaned


def _parse_since_ts(since: str | float | int | None) -> float | None:
    if since is None:
        return None
    if isinstance(since, (int, float)) and not isinstance(since, bool):
        return float(since)
    raw = str(since).strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


@dataclass(frozen=True)
class FeedbackConfig:
    enabled: bool
    feedback_dir: Path
    max_summary_chars: int = _DEFAULT_MAX_SUMMARY_CHARS
    max_detail_chars: int = _DEFAULT_MAX_DETAIL_CHARS
    rate_limit_per_min: int = _DEFAULT_RATE_LIMIT_PER_MIN
    dedup_window_seconds: float = _DEFAULT_DEDUP_WINDOW_SECONDS
    max_recent_calls_per_session: int = _DEFAULT_RECENT_CALLS_CAP
    attach_calls_count: int = _DEFAULT_ATTACH_CALLS_COUNT
    max_in_memory_items: int = _DEFAULT_IN_MEMORY_ITEMS
    hint_cooldown_seconds: float = _DEFAULT_HINT_COOLDOWN_SECONDS
    max_total_mb: float = _DEFAULT_MAX_TOTAL_MB

    @classmethod
    def from_env(cls, *, storage_root: Path) -> FeedbackConfig:
        enabled = _env_bool("GHIDRA_MCP_FEEDBACK_ENABLED", True)
        dir_env = os.environ.get("GHIDRA_MCP_FEEDBACK_DIR", "").strip()
        feedback_dir = Path(dir_env).expanduser().resolve() if dir_env else (Path(storage_root).resolve() / "telemetry" / "feedback")
        return cls(
            enabled=enabled,
            feedback_dir=feedback_dir,
            rate_limit_per_min=_env_int("GHIDRA_MCP_FEEDBACK_RATE_LIMIT_PER_MIN", _DEFAULT_RATE_LIMIT_PER_MIN, 1),
            dedup_window_seconds=_env_float("GHIDRA_MCP_FEEDBACK_DEDUP_WINDOW_SECONDS", _DEFAULT_DEDUP_WINDOW_SECONDS, 0.0),
            hint_cooldown_seconds=_env_float("GHIDRA_MCP_FEEDBACK_HINT_COOLDOWN_SECONDS", _DEFAULT_HINT_COOLDOWN_SECONDS, 0.0),
            max_total_mb=_env_float("GHIDRA_MCP_FEEDBACK_MAX_TOTAL_MB", _DEFAULT_MAX_TOTAL_MB, 10.0),
        )


def _extract_program_meta(workspace: Any | None, program_id: str | None) -> dict[str, str] | None:
    if workspace is None or not program_id:
        return None
    try:
        if callable(contains := getattr(workspace, "contains", None)) and not contains(program_id):
            return None
        if not callable(get_api := getattr(workspace, "get", None)):
            return None
        api = get_api(program_id)
        prog = api.getCurrentProgram() if callable(getattr(api, "getCurrentProgram", None)) else None
        if prog is None:
            return None
        meta: dict[str, str] = {}
        if callable(get_fmt := getattr(prog, "getExecutableFormat", None)):
            if fmt := str(get_fmt() or "").strip():
                meta["format"] = fmt[:64]
        if callable(get_lang := getattr(prog, "getLanguageID", None)):
            if lang := str(get_lang() or "").strip():
                meta["language_id"] = lang[:64]
        return meta or None
    except Exception:
        return None


class FeedbackStore:
    """Thread-safe persistent JSONL feedback store with session call context and friction hinting."""

    def __init__(
        self,
        config: FeedbackConfig,
        *,
        git_commit: str = "unknown",
        git_sha: str = "unknown",
        version: str = "unknown",
    ) -> None:
        self.config = config
        self._enabled = bool(config.enabled)
        self._git_commit = git_commit
        self._git_sha = git_sha
        self._version = version
        self._lock = Lock()
        self._items: deque[dict[str, Any]] = deque(maxlen=max(10, config.max_in_memory_items))
        self._total_stored = 0
        self._category_counts: Counter[str] = Counter()
        self._severity_counts: Counter[str] = Counter()

        # Per-session bounded state (LRU-capped by _DEFAULT_MAX_SESSIONS)
        self._session_calls: OrderedDict[str, deque[dict[str, Any]]] = OrderedDict()
        self._rate_windows: OrderedDict[str, deque[float]] = OrderedDict()
        self._dedup_index: OrderedDict[tuple[str, str, str], tuple[float, dict[str, Any]]] = OrderedDict()
        self._error_streaks: dict[tuple[str, str], int] = {}
        self._session_error_streaks: dict[str, int] = {}
        self._last_hint_at: dict[tuple[str, str], float] = {}

        if self._enabled:
            self._ensure_dir()
            self._hydrate_from_disk()

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _ensure_dir(self) -> None:
        try:
            self.config.feedback_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            _LOGGER.warning("feedback store failed to create directory %s: %s", self.config.feedback_dir, exc)

    def _hydrate_from_disk(self) -> None:
        if not self.config.feedback_dir.exists():
            return
        files = sorted(self.config.feedback_dir.glob("feedback-*.jsonl"))
        loaded: list[dict[str, Any]] = []
        by_id: dict[str, dict[str, Any]] = {}
        for path in files[-7:]:
            try:
                with path.open("r", encoding="utf-8") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            obj = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(obj, dict) or not obj.get("feedback_id"):
                            continue
                        fid = str(obj["feedback_id"])
                        if fid in by_id:
                            by_id[fid].update(obj)
                        else:
                            by_id[fid] = obj
                            loaded.append(obj)
            except OSError:
                continue
        for item in loaded:
            self._total_stored += 1
            if cat := item.get("category"):
                self._category_counts[str(cat)] += 1
            if sev := item.get("severity"):
                self._severity_counts[str(sev)] += 1
        for item in loaded[-self._items.maxlen :]:
            self._items.append(item)

    def _session_key(self, session_id: str | None, client_name: str | None) -> str:
        if isinstance(session_id, str) and session_id.strip():
            return f"sid:{session_id.strip()}"
        if isinstance(client_name, str) and client_name.strip():
            return f"cli:{client_name.strip()}"
        return "anonymous"

    def _touch_session_ring(self, skey: str) -> deque[dict[str, Any]]:
        ring = self._session_calls.get(skey)
        if ring is None:
            ring = deque(maxlen=self.config.max_recent_calls_per_session)
            self._session_calls[skey] = ring
            while len(self._session_calls) > _DEFAULT_MAX_SESSIONS:
                evicted, _ = self._session_calls.popitem(last=False)
                self._rate_windows.pop(evicted, None)
        else:
            self._session_calls.move_to_end(skey)
        return ring

    def observe_tool_call(
        self,
        *,
        tool: str,
        status: str = "ok",
        is_error: bool | None = None,
        call_id: str | None = None,
        trace_id: str | None = None,
        session_id: str | None = None,
        client_name: str | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
        analysis_status: str | None = None,
        latency_ms: float | None = None,
        program_id: str | None = None,
        empty_decompile: bool = False,
        partial_friction: bool = False,
        can_deliver_hint: bool = True,
    ) -> str | None:
        """Record a tool call into the session ring buffer and return a friction hint if warranted."""
        if not self._enabled or not tool or tool == "feedback":
            return None

        eff_is_error = bool(is_error) if is_error is not None else (status != "ok")
        eff_status = "error" if (eff_is_error and status == "ok") else status

        now = time.time()
        skey = self._session_key(session_id, client_name)
        entry: dict[str, Any] = {
            "ts": _now_iso(now),
            "tool": tool,
            "status": eff_status,
        }
        if call_id:
            entry["call_id"] = str(call_id)
        if trace_id:
            entry["trace_id"] = str(trace_id)
        if analysis_status and analysis_status != "ok":
            entry["analysis_status"] = str(analysis_status)
        if error_type:
            entry["error_type"] = str(error_type)
        if error_message:
            entry["error_message"] = _clean_text(error_message, 160)
        if latency_ms is not None:
            entry["latency_ms"] = round(float(latency_ms), 2)
        if program_id:
            entry["program_id"] = str(program_id)[:64]

        is_degraded = analysis_status == "degraded"
        err_low = (error_type or "").strip().lower()
        is_infra = eff_is_error and any(m in err_low for m in _INFRA_ERROR_MARKERS)

        with self._lock:
            self._touch_session_ring(skey).append(entry)
            streak_key = (skey, tool)
            if eff_is_error:
                streak = self._error_streaks.get(streak_key, 0) + 1
                self._error_streaks[streak_key] = streak
                session_streak = self._session_error_streaks.get(skey, 0) + 1
                self._session_error_streaks[skey] = session_streak
            else:
                self._error_streaks.pop(streak_key, None)
                self._session_error_streaks.pop(skey, None)
                streak = 0
                session_streak = 0

            # Trim streak/hint maps if they grow large
            if len(self._error_streaks) > _DEFAULT_MAX_SESSIONS * 2:
                self._error_streaks.clear()
            if len(self._session_error_streaks) > _DEFAULT_MAX_SESSIONS * 2:
                self._session_error_streaks.clear()
            if len(self._last_hint_at) > _DEFAULT_MAX_SESSIONS * 2:
                cutoff = now - max(60.0, self.config.hint_cooldown_seconds * 2.0)
                self._last_hint_at = {k: v for k, v in self._last_hint_at.items() if v >= cutoff}

            should_hint = (
                (streak >= 2)
                or (session_streak >= 3)
                or is_infra
                or empty_decompile
                or bool(partial_friction)
                or is_degraded
            )
            if not should_hint or not can_deliver_hint:
                return None

            last_at = self._last_hint_at.get(streak_key, 0.0)
            if self.config.hint_cooldown_seconds > 0 and (now - last_at) < self.config.hint_cooldown_seconds:
                return None
            self._last_hint_at[streak_key] = now

        safe_call_id = _SAFE_HINT_CALL_ID_RE.sub("", str(call_id))[:64] if call_id else ""
        cats = "|".join(FEEDBACK_CATEGORIES)
        sevs = "|".join(FEEDBACK_SEVERITIES)
        if safe_call_id:
            return (
                f"Platform issue or gap? Report via feedback(category, summary, related_request_ids=['{safe_call_id}']) "
                f"[category: {cats}; severity: {sevs}]."
            )
        return f"Platform issue or gap? Report via feedback(category, summary) [category: {cats}; severity: {sevs}]."

    def _append_jsonl(self, record: Mapping[str, Any], ts: float) -> bool:
        day = datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")
        path = self.config.feedback_dir / f"feedback-{day}.jsonl"
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
        try:
            self.config.feedback_dir.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            self._enforce_retention()
            return True
        except OSError as exc:
            _LOGGER.warning("feedback store failed to write %s: %s", path, exc)
            return False

    def _enforce_retention(self) -> None:
        max_bytes = int(self.config.max_total_mb * 1024 * 1024)
        try:
            files = sorted(self.config.feedback_dir.glob("feedback-*.jsonl"))
            if len(files) <= 1:
                return
            sizes = [(p, p.stat().st_size) for p in files]
            total = sum(s for _, s in sizes)
            for p, s in sizes[:-1]:
                if total <= max_bytes:
                    break
                p.unlink(missing_ok=True)
                total -= s
        except OSError:
            pass

    def submit(
        self,
        *,
        category: str,
        summary: str,
        detail: str | None = None,
        severity: str = "medium",
        related_tool: str | None = None,
        program_id: str | None = None,
        related_request_ids: Sequence[str] | None = None,
        workspace: Any | None = None,
    ) -> dict[str, Any]:
        """Validate, enrich with session call context, deduplicate, and persist a feedback item."""
        if not self._enabled:
            return {"ok": False, "status": "disabled", "error": "Feedback collection is disabled on this server."}

        raw_cat_text = str(category or "").strip()
        if not raw_cat_text:
            raise ValueError("invalid_category:")
        cat_low = raw_cat_text.lower()
        if cat_low in _FEEDBACK_CATEGORY_SET:
            cat = cat_low
            raw_category: str | None = None
        else:
            cat = "other"
            raw_category = _clean_text(raw_cat_text, 64) or None

        sev = str(severity or "medium").strip().lower()
        if sev not in _FEEDBACK_SEVERITY_SET:
            raise ValueError(f"invalid_severity:{sev}")

        clean_summary = _clean_text(summary, self.config.max_summary_chars)
        if not clean_summary:
            raise ValueError("empty_summary")

        clean_detail = _clean_text(detail, self.config.max_detail_chars) if detail else None
        clean_tool = _clean_text(related_tool, 64) if related_tool else None
        clean_pid = _clean_text(program_id, 64) if program_id else None

        ctx = current_audit_context()
        sid = ctx.get("mcp_session_id") if isinstance(ctx.get("mcp_session_id"), str) else None
        cname = ctx.get("client_name") if isinstance(ctx.get("client_name"), str) else None
        trace_id = ctx.get("trace_id") if isinstance(ctx.get("trace_id"), str) else None
        skey = self._session_key(sid, cname)

        explicit_ids = list(
            dict.fromkeys(
                str(x).strip()[:96]
                for x in (related_request_ids or ())
                if isinstance(x, str) and x.strip()
            )
        )[:10]

        now = time.time()
        dedup_key = (skey, cat, clean_summary.lower())

        inferred_pid_preview = clean_pid
        if inferred_pid_preview is None:
            with self._lock:
                ring_preview = list(self._session_calls.get(skey) or ())
            if explicit_ids:
                explicit_set = set(explicit_ids)
                for call in reversed(ring_preview):
                    if call.get("call_id") in explicit_set and call.get("program_id"):
                        inferred_pid_preview = str(call["program_id"])[:64]
                        break
            if inferred_pid_preview is None:
                for call in reversed(ring_preview):
                    if call.get("program_id"):
                        inferred_pid_preview = str(call["program_id"])[:64]
                        break
        prog_meta = _extract_program_meta(workspace, inferred_pid_preview)

        with self._lock:
            # 1. Check deduplication window first (does not consume rate limit)
            if self.config.dedup_window_seconds > 0 and (prev := self._dedup_index.get(dedup_key)) is not None:
                prev_ts, prev_rec = prev
                if (now - prev_ts) <= self.config.dedup_window_seconds:
                    prev_rec["occurrences"] = int(prev_rec.get("occurrences", 1)) + 1
                    prev_rec["last_seen_at"] = _now_iso(now)
                    self._dedup_index.move_to_end(dedup_key)
                    self._dedup_index[dedup_key] = (now, prev_rec)
                    persisted = self._append_jsonl(
                        {
                            "feedback_id": prev_rec["feedback_id"],
                            "occurrences": prev_rec["occurrences"],
                            "last_seen_at": prev_rec["last_seen_at"],
                            "dedup_update": True,
                        },
                        now,
                    )
                    return {
                        "ok": True,
                        "feedback_id": prev_rec["feedback_id"],
                        "category": cat,
                        **({"raw_category": raw_category} if raw_category else {}),
                        "severity": prev_rec["severity"],
                        "deduplicated": True,
                        "occurrences": prev_rec["occurrences"],
                        "persisted": persisted,
                        "attached_calls": len(prev_rec.get("auto_recent_calls") or prev_rec.get("recent_calls") or ()),
                    }
                self._dedup_index.pop(dedup_key, None)

            # 2. Enforce per-session sliding-window rate limit
            window = self._rate_windows.get(skey)
            if window is None:
                window = deque()
                self._rate_windows[skey] = window
            else:
                self._rate_windows.move_to_end(skey)
            while window and (now - window[0]) >= 60.0:
                window.popleft()
            if len(window) >= self.config.rate_limit_per_min:
                return {
                    "ok": False,
                    "status": "rate_limited",
                    "error": "Feedback rate limit exceeded for this session; please consolidate issues and retry later.",
                    "retry_after_seconds": max(1, int(60.0 - (now - window[0]))),
                }
            window.append(now)

            # 3. Snapshot recent calls for this session with clear explicit vs session_recent provenance
            ring = self._session_calls.get(skey)
            ring_list = list(ring) if ring else []
            auto_recent_calls = ring_list[-self.config.attach_calls_count :]
            auto_ids = list(dict.fromkeys(str(c["call_id"]) for c in auto_recent_calls if c.get("call_id")))

            matched_calls: list[dict[str, Any]] = []
            if explicit_ids:
                explicit_set = set(explicit_ids)
                matched_calls = [c for c in ring_list if c.get("call_id") in explicit_set]
                effective_ids = list(explicit_ids)
                request_ids_source = "explicit"
            else:
                effective_ids = auto_ids
                request_ids_source = "session_recent"

            eff_pid = clean_pid
            if eff_pid is None:
                for call in reversed(matched_calls):
                    if call.get("program_id"):
                        eff_pid = str(call["program_id"])[:64]
                        break
            if eff_pid is None:
                for call in reversed(ring_list):
                    if call.get("program_id"):
                        eff_pid = str(call["program_id"])[:64]
                        break
            pid_source = ("explicit" if clean_pid else "inferred") if eff_pid else None

            inferred_tool = clean_tool
            if inferred_tool is None and matched_calls:
                inferred_tool = str(matched_calls[-1]["tool"])
            if inferred_tool is None and auto_recent_calls:
                inferred_tool = str(auto_recent_calls[-1]["tool"])
            tool_source = ("explicit" if clean_tool else "inferred") if inferred_tool else None

            day_tag = datetime.fromtimestamp(now, tz=UTC).strftime("%Y%m%d")
            feedback_id = f"fb_{day_tag}_{uuid.uuid4().hex[:8]}"

            record: dict[str, Any] = {
                "feedback_id": feedback_id,
                "ts": _now_iso(now),
                "ts_epoch": round(now, 3),
                "category": cat,
                **({"raw_category": raw_category} if raw_category else {}),
                "severity": sev,
                "summary": clean_summary,
                **({"detail": clean_detail} if clean_detail else {}),
                **({"related_tool": inferred_tool} if inferred_tool else {}),
                **({"related_tool_source": tool_source} if tool_source else {}),
                **({"program_id": eff_pid} if eff_pid else {}),
                **({"program_id_source": pid_source} if pid_source else {}),
                **({"program_meta": prog_meta} if prog_meta else {}),
                "related_request_ids": effective_ids,
                "request_ids_source": request_ids_source,
                "auto_recent_calls": auto_recent_calls,
                "recent_calls": auto_recent_calls,
                "occurrences": 1,
                "client_name": cname or "unknown",
                **({"mcp_session_id": sid} if sid else {}),
                **({"trace_id": trace_id} if trace_id else {}),
                "server": {
                    "version": self._version,
                    "git_commit": self._git_commit,
                    "git_sha": self._git_sha,
                },
            }

            self._items.append(record)
            self._total_stored += 1
            self._category_counts[cat] += 1
            self._severity_counts[sev] += 1
            self._dedup_index[dedup_key] = (now, record)
            while len(self._dedup_index) > _DEFAULT_MAX_SESSIONS * 2:
                self._dedup_index.popitem(last=False)

            persisted = self._append_jsonl(record, now)

        return {
            "ok": True,
            "feedback_id": feedback_id,
            "category": cat,
            **({"raw_category": raw_category} if raw_category else {}),
            "severity": sev,
            "deduplicated": False,
            "occurrences": 1,
            "persisted": persisted,
            "attached_calls": len(auto_recent_calls),
            "related_request_ids": effective_ids,
            "request_ids_source": request_ids_source,
            **({"program_id": eff_pid} if eff_pid else {}),
        }

    def clear(self, *, archive: bool = True, before: str | float | int | None = None) -> dict[str, Any]:
        """Atomically archive/remove feedback JSONL files and reset in-memory store state without restart."""
        if not self._enabled:
            return {"ok": False, "enabled": False, "cleared": 0, "archived_files": 0, "removed_files": 0, "remaining": 0}

        before_ts: float | None = None
        if before is not None and str(before).strip():
            before_ts = _parse_since_ts(before)
            if before_ts is None:
                raise ValueError("invalid_before")

        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        archived_files = 0
        removed_files = 0

        with self._lock:
            files = sorted(self.config.feedback_dir.glob("feedback-*.jsonl")) if self.config.feedback_dir.exists() else []
            if before_ts is None:
                cleared_count = max(self._total_stored, len(self._items))
                if archive and files:
                    archive_dir = self.config.feedback_dir / "archived"
                    archive_dir.mkdir(parents=True, exist_ok=True)
                    for idx, path in enumerate(files):
                        dest = archive_dir / f"{path.stem}-{stamp}-{idx:03d}.jsonl"
                        os.replace(path, dest)
                        archived_files += 1
                else:
                    for path in files:
                        path.unlink(missing_ok=True)
                        removed_files += 1
                self._items.clear()
                self._total_stored = 0
                self._category_counts.clear()
                self._severity_counts.clear()
                self._dedup_index.clear()
                return {
                    "ok": True,
                    "enabled": True,
                    "cleared": cleared_count,
                    "archived_files": archived_files,
                    "removed_files": removed_files,
                    "remaining": 0,
                }

            all_items = self._read_all_from_disk()
            seen_ids = {str(x.get("feedback_id")) for x in all_items if x.get("feedback_id")}
            for item in self._items:
                fid = str(item.get("feedback_id") or "")
                if fid and fid not in seen_ids:
                    all_items.append(dict(item))
                    seen_ids.add(fid)

            kept: list[dict[str, Any]] = []
            cleared_items: list[dict[str, Any]] = []
            for item in all_items:
                ep = item.get("ts_epoch")
                if not isinstance(ep, (int, float)):
                    ep = _parse_since_ts(item.get("ts"))
                if ep is not None and float(ep) < before_ts:
                    cleared_items.append(item)
                else:
                    kept.append(item)

            if archive and files:
                archive_dir = self.config.feedback_dir / "archived"
                archive_dir.mkdir(parents=True, exist_ok=True)
                for idx, path in enumerate(files):
                    dest = archive_dir / f"{path.stem}-{stamp}-{idx:03d}.jsonl"
                    os.replace(path, dest)
                    archived_files += 1
            else:
                for path in files:
                    path.unlink(missing_ok=True)
                    removed_files += 1

            if kept:
                self.config.feedback_dir.mkdir(parents=True, exist_ok=True)
                by_day: dict[str, list[dict[str, Any]]] = {}
                for item in kept:
                    ep = item.get("ts_epoch")
                    ts_val = float(ep) if isinstance(ep, (int, float)) else (_parse_since_ts(item.get("ts")) or time.time())
                    day = datetime.fromtimestamp(ts_val, tz=UTC).strftime("%Y-%m-%d")
                    by_day.setdefault(day, []).append(item)
                for day, rows in by_day.items():
                    target_path = self.config.feedback_dir / f"feedback-{day}.jsonl"
                    tmp_path = target_path.with_suffix(".jsonl.tmp")
                    with tmp_path.open("w", encoding="utf-8") as fh:
                        for row in rows:
                            fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
                        fh.flush()
                    os.replace(tmp_path, target_path)

            self._items.clear()
            self._total_stored = 0
            self._category_counts.clear()
            self._severity_counts.clear()
            self._dedup_index.clear()
            for item in kept:
                self._total_stored += 1
                if cat_v := item.get("category"):
                    self._category_counts[str(cat_v)] += 1
                if sev_v := item.get("severity"):
                    self._severity_counts[str(sev_v)] += 1
            for item in kept[-self._items.maxlen :]:
                self._items.append(item)
            return {
                "ok": True,
                "enabled": True,
                "cleared": len(cleared_items),
                "archived_files": archived_files,
                "removed_files": removed_files,
                "remaining": self._total_stored,
            }

    def list_feedback(
        self,
        *,
        since: str | float | int | None = None,
        category: str | None = None,
        severity: str | None = None,
        tool: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Return newest-first feedback items with optional filters (reads disk if since is given)."""
        if not self._enabled:
            return {"enabled": False, "total": 0, "count": 0, "by_category": {}, "by_severity": {}, "items": []}

        eff_limit = max(1, min(500, int(limit)))
        since_ts = _parse_since_ts(since)
        cat_f = category.strip().lower() if isinstance(category, str) and category.strip() else None
        sev_f = severity.strip().lower() if isinstance(severity, str) and severity.strip() else None
        tool_f = tool.strip().lower() if isinstance(tool, str) and tool.strip() else None

        if since_ts is not None:
            items = self._read_all_from_disk()
        else:
            with self._lock:
                items = list(self._items)

        filtered: list[dict[str, Any]] = []
        for item in reversed(items):
            if since_ts is not None:
                ep = item.get("ts_epoch")
                if not isinstance(ep, (int, float)):
                    ep = _parse_since_ts(item.get("ts"))
                if ep is not None and float(ep) < since_ts:
                    continue
            if cat_f and str(item.get("category") or "").lower() != cat_f:
                continue
            if sev_f and str(item.get("severity") or "").lower() != sev_f:
                continue
            if tool_f and str(item.get("related_tool") or "").lower() != tool_f:
                continue
            filtered.append(dict(item))
            if len(filtered) >= eff_limit:
                break

        with self._lock:
            total = self._total_stored
            by_cat = dict(self._category_counts)
            by_sev = dict(self._severity_counts)

        return {
            "enabled": True,
            "total": total,
            "count": len(filtered),
            "by_category": by_cat,
            "by_severity": by_sev,
            "items": filtered,
        }

    def _read_all_from_disk(self) -> list[dict[str, Any]]:
        if not self.config.feedback_dir.exists():
            return []
        by_id: dict[str, dict[str, Any]] = {}
        ordered: list[dict[str, Any]] = []
        for path in sorted(self.config.feedback_dir.glob("feedback-*.jsonl")):
            try:
                with path.open("r", encoding="utf-8") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            obj = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(obj, dict) or not obj.get("feedback_id"):
                            continue
                        fid = str(obj["feedback_id"])
                        if fid in by_id:
                            by_id[fid].update(obj)
                        else:
                            by_id[fid] = obj
                            ordered.append(obj)
            except OSError:
                continue
        return ordered

    def dashboard_snapshot(self, *, max_items: int = 50) -> dict[str, Any]:
        if not self._enabled:
            return {"enabled": False, "total": 0, "by_category": {}, "by_severity": {}, "items": []}
        with self._lock:
            items = [dict(x) for x in list(self._items)[-max_items:]][::-1]
            return {
                "enabled": True,
                "total": self._total_stored,
                "by_category": dict(self._category_counts),
                "by_severity": dict(self._severity_counts),
                "items": items,
            }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "total": self._total_stored,
                "in_memory": len(self._items),
                "by_category": dict(self._category_counts),
                "by_severity": dict(self._severity_counts),
            }


def get_active_feedback_store() -> FeedbackStore | None:
    return _ACTIVE_FEEDBACK_STORE


def set_active_feedback_store(store: FeedbackStore | None) -> None:
    global _ACTIVE_FEEDBACK_STORE
    _ACTIVE_FEEDBACK_STORE = store
