"""OpenTelemetry 追踪、Prometheus 指标与跨层计时上下文（支持零开销全局开关）。"""
from __future__ import annotations
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import resource
import sys
from threading import Event, Lock, Thread
from typing import Any
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import NoOpTracerProvider
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram
from prometheus_client.exposition import generate_latest
from .hardware import _parse_proc_cgroup, _read_text_quiet

_DEFAULT_TRACE_MAX_BYTES, _DEFAULT_TRACE_BACKUP_COUNT = 50 * 1024 * 1024, 3
_DEFAULT_RESOURCE_SAMPLE_INTERVAL_SECONDS, _SUB_TOOL_INLINE_CAP = 15.0, 20
_TOOL_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 180.0, 600.0)
_LOCK_BUCKETS = (0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 15.0, 60.0)
_METRIC_SPECS = (
    ("tool_duration_seconds", Histogram, "ghidra_mcp_tool_duration_seconds", "End-to-end duration of MCP tool calls in seconds.", ("tool", "mode", "status"), _TOOL_BUCKETS),
    ("lock_wait_seconds", Histogram, "ghidra_mcp_lock_wait_seconds", "Time spent waiting for program or executor locks in seconds.", ("tool", "mode"), _LOCK_BUCKETS),
    ("core_duration_seconds", Histogram, "ghidra_mcp_core_duration_seconds", "Core Ghidra/engine execution duration in seconds.", ("tool",), _TOOL_BUCKETS),
    ("enrich_duration_seconds", Histogram, "ghidra_mcp_enrich_duration_seconds", "Post-processing and enrichment duration in seconds.", ("tool",), _TOOL_BUCKETS),
    ("tool_calls_total", Counter, "ghidra_mcp_tool_calls_total", "Total number of MCP tool calls.", ("tool", "mode", "status"), None),
    ("cache_events_total", Counter, "ghidra_mcp_cache_events_total", "Total number of internal cache hit/miss events.", ("cache", "outcome"), None),
    ("process_rss_bytes", Gauge, "ghidra_mcp_process_rss_bytes", "Current process resident set size in bytes.", (), None),
    ("cgroup_memory_bytes", Gauge, "ghidra_mcp_cgroup_memory_bytes", "Current cgroup memory usage in bytes (v2 memory.current / v1 memory.usage_in_bytes), including native decompiler child processes.", (), None),
    ("active_analysis_jobs", Gauge, "ghidra_mcp_active_analysis_jobs", "Number of currently active background analysis jobs.", (), None),
    ("jvm_decompile_calls_total", Gauge, "ghidra_mcp_jvm_decompile_calls_total", "Total number of JVM-side DecompilerConcurrentQ decompile calls.", (), None),
    ("jvm_decompile_failures_total", Gauge, "ghidra_mcp_jvm_decompile_failures_total", "Total number of JVM-side DecompilerConcurrentQ decompile failures.", (), None),
    ("jvm_decompile_seconds_total", Gauge, "ghidra_mcp_jvm_decompile_seconds_total", "Total JVM-side DecompilerConcurrentQ decompile time in seconds.", (), None),
)
_TIMING_SCOPE: ContextVar[RequestTimingScope | None] = ContextVar("ghidra_mcp_request_timing_scope", default=None)
_ACTIVE_OBSERVABILITY: ObservabilityManager | None = None
def _now_iso(timestamp_ns: int | None = None) -> str:
    return (datetime.now(UTC) if timestamp_ns is None else datetime.fromtimestamp(timestamp_ns / 1e9, tz=UTC)).isoformat().replace("+00:00", "Z")
def _parse_non_negative_int(text: str | None) -> int | None:
    try:
        return v if text and text.strip() and (v := int(text.strip())) >= 0 else None
    except ValueError:
        return None
def _current_cgroup_memory_bytes(*, proc_cgroup_path: Path = Path("/proc/self/cgroup"), cgroup_root: Path = Path("/sys/fs/cgroup")) -> int:
    cands: list[Path] = []
    if text := _read_text_quiet(proc_cgroup_path):
        v2, v1 = _parse_proc_cgroup(text)
        if v2 is not None:
            cands.extend([cgroup_root / rel / "memory.current"] if (rel := v2.strip().lstrip("/")) else [])
            cands.append(cgroup_root / "memory.current")
        if "memory" in v1:
            cands.extend([cgroup_root / "memory" / rel / "memory.usage_in_bytes"] if (rel := v1["memory"].strip().lstrip("/")) else [])
            cands.append(cgroup_root / "memory" / "memory.usage_in_bytes")
    for fb in (cgroup_root / "memory.current", cgroup_root / "memory" / "memory.usage_in_bytes"):
        if fb not in cands:
            cands.append(fb)
    return next((v for p in cands if (v := _parse_non_negative_int(_read_text_quiet(p))) is not None), 0)
def _current_process_rss_bytes() -> int:
    if sys.platform.startswith("linux"):
        try:
            if len(parts := Path("/proc/self/statm").read_text(encoding="utf-8").split()) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    try:
        rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return rss if sys.platform == "darwin" else rss * 1024
    except Exception:
        return 0
def _sanitize_span_attributes(attributes: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not attributes:
        return None
    out: dict[str, Any] = {}
    for k, v in attributes.items():
        if v is None:
            continue
        if isinstance(v, (bool, str, int, float)):
            out[str(k)] = v
        elif isinstance(v, (list, tuple)):
            if items := [i for i in v if isinstance(i, (bool, str, int, float))]:
                out[str(k)] = items
        else:
            out[str(k)] = str(v)
    return out or None

class RotatingJsonlSpanExporter(SpanExporter):
    def __init__(self, path: Path, *, max_bytes: int = _DEFAULT_TRACE_MAX_BYTES, backup_count: int = _DEFAULT_TRACE_BACKUP_COUNT) -> None:
        self.path, self._lock = path, Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        h = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        self._handler: RotatingFileHandler | None = h
    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if not spans:
            return SpanExportResult.SUCCESS
        try:
            lines = [
                json.dumps({
                    "ts": _now_iso(s.start_time), "trace_id": f"{s.get_span_context().trace_id:032x}",
                    "span_id": f"{s.get_span_context().span_id:016x}", "name": s.name,
                    "duration_ms": round((s.end_time - s.start_time) / 1e6, 3) if s.start_time is not None and s.end_time is not None else 0.0,
                    "status": s.status.status_code.name,
                    **({"parent_span_id": f"{s.parent.span_id:016x}"} if s.parent is not None else {}),
                    **({"status_description": s.status.description} if s.status.description else {}),
                    **({"attributes": dict(s.attributes)} if s.attributes else {}),
                    **({"events": [{"name": e.name, "attributes": dict(e.attributes) if e.attributes else {}} for e in s.events]} if s.events else {}),
                }, ensure_ascii=False, separators=(",", ":"), default=str)
                for s in spans
            ]
            with self._lock:
                if (h := self._handler) is not None:
                    for line in lines:
                        h.emit(logging.LogRecord("ghidra_mcp.traces", logging.INFO, "", 0, line, (), None))
            return SpanExportResult.SUCCESS
        except Exception:
            return SpanExportResult.FAILURE
    def force_flush(self, timeout_millis: int = 30000) -> bool:
        del timeout_millis
        with self._lock:
            if self._handler is not None:
                try:
                    self._handler.flush()
                except Exception:
                    return False
        return True
    def shutdown(self) -> None:
        with self._lock:
            h, self._handler = self._handler, None
        if h is not None:
            try:
                h.close()
            except Exception:
                pass

@dataclass(slots=True)
class RequestTimingScope:
    lock_wait_ms: float | None = None
    core_ms: float | None = None
    enrich_ms: float | None = None
    sub_tools: list[str] = field(default_factory=list)
    cache_hit: bool | None = None
    cache_hits: int = 0
    cache_misses: int = 0
    sandbox_steps: int | None = None
    sandbox_sub_calls: int | None = None
    _sub_tool_stats: dict[str, tuple[int, float, float]] = field(default_factory=dict, init=False, repr=False, compare=False)
    _lock: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)
    def to_timings_dict(self) -> dict[str, Any]:
        with self._lock:
            out: dict[str, Any] = {k: round(v, 2) for k in ("lock_wait_ms", "core_ms", "enrich_ms") if (v := getattr(self, k)) is not None}
            if self.sub_tools:
                if len(self.sub_tools) == 1:
                    out["sub_tool"] = self.sub_tools[0]
                elif len(self.sub_tools) <= _SUB_TOOL_INLINE_CAP:
                    out["sub_tool"] = list(self.sub_tools)
                else:
                    counts: dict[str, int] = {}
                    for n in self.sub_tools:
                        counts[n] = counts.get(n, 0) + 1
                    out["sub_tool"] = {
                        n: {"count": cnt, "total_ms": round(self._sub_tool_stats.get(n, (0, 0.0, 0.0))[1], 2), "max_ms": round(self._sub_tool_stats.get(n, (0, 0.0, 0.0))[2], 2)}
                        for n, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
                    }
            for k in ("cache_hit", "sandbox_steps", "sandbox_sub_calls"):
                if (v := getattr(self, k)) is not None:
                    out[k] = v
            return out
def current_timing_scope() -> RequestTimingScope | None: return _TIMING_SCOPE.get()
@contextmanager
def start_timing_scope() -> Iterator[RequestTimingScope]:
    scope = RequestTimingScope()
    token = _TIMING_SCOPE.set(scope)
    try:
        yield scope
    finally:
        try:
            _TIMING_SCOPE.reset(token)
        except ValueError:
            pass
def _add_scope_ms(attr: str, ms: float) -> None:
    if (s := _TIMING_SCOPE.get()) is not None:
        with s._lock:
            setattr(s, attr, (getattr(s, attr) or 0.0) + float(ms))
record_lock_wait_ms = partial(_add_scope_ms, "lock_wait_ms")
record_core_ms = partial(_add_scope_ms, "core_ms")
record_enrich_ms = partial(_add_scope_ms, "enrich_ms")
def record_sub_tool(name: str, duration_ms: float | None = None) -> None:
    if (s := _TIMING_SCOPE.get()) is not None and name:
        with s._lock:
            s.sub_tools.append(name)
            cnt, tot, mx = s._sub_tool_stats.get(name, (0, 0.0, 0.0))
            if duration_ms is not None:
                ms = max(0.0, float(duration_ms))
                tot, mx = tot + ms, max(mx, ms)
            s._sub_tool_stats[name] = (cnt + 1, tot, mx)
def record_sub_tool_ms(name: str, duration_ms: float) -> None:
    if (s := _TIMING_SCOPE.get()) is not None and name:
        ms = max(0.0, float(duration_ms))
        with s._lock:
            cnt, tot, mx = s._sub_tool_stats.get(name, (0, 0.0, 0.0))
            s._sub_tool_stats[name] = (cnt, tot + ms, max(mx, ms))
def record_cache_hit(hit: bool = True, *, cache: str = "default") -> None:
    if (s := _TIMING_SCOPE.get()) is not None:
        with s._lock:
            if hit:
                s.cache_hits += 1
            else:
                s.cache_misses += 1
            s.cache_hit = s.cache_hits > 0
    if (m := _ACTIVE_OBSERVABILITY) is not None and m.enabled:
        m.record_cache_event(cache, "hit" if hit else "miss")
def record_sandbox_stats(steps: int, sub_calls: int) -> None:
    if (s := _TIMING_SCOPE.get()) is not None:
        with s._lock:
            s.sandbox_steps, s.sandbox_sub_calls = int(steps), int(sub_calls)
def get_active_observability() -> ObservabilityManager | None: return _ACTIVE_OBSERVABILITY
def set_active_observability(manager: ObservabilityManager | None) -> None:
    global _ACTIVE_OBSERVABILITY
    _ACTIVE_OBSERVABILITY = manager
def span(name: str, attributes: Mapping[str, Any] | None = None) -> AbstractContextManager[Any]:
    return nullcontext(None) if (m := _ACTIVE_OBSERVABILITY) is None or not m.enabled else m.span(name, attributes=attributes)
def _load_jvm_perf_registry() -> Any | None:
    if (jpype := sys.modules.get("jpype")) is None:
        return None
    try:
        return jpype.JClass("ghidra.mcp.PerfRegistry") if jpype.isJVMStarted() else None
    except Exception:
        return None

class ObservabilityManager:
    """统一管理 OpenTelemetry 追踪、Prometheus 指标与进程资源采样。"""
    def __init__(
        self, enabled: bool = True, trace_path: Path | None = None, service_name: str = "ghidra-mcp", *,
        max_trace_bytes: int = _DEFAULT_TRACE_MAX_BYTES, trace_backup_count: int = _DEFAULT_TRACE_BACKUP_COUNT,
        resource_sample_interval_seconds: float = _DEFAULT_RESOURCE_SAMPLE_INTERVAL_SECONDS,
    ) -> None:
        self.enabled, self.trace_path, self.service_name = bool(enabled), trace_path, service_name
        self._closed = self._jvm_perf_synced = False
        self._stop_event, self._sampler_thread, self._span_exporter, self.registry = Event(), None, None, None
        for attr, *_ in _METRIC_SPECS:
            setattr(self, attr, None)
        if not self.enabled:
            self.tracer_provider: trace.TracerProvider = NoOpTracerProvider()
            self.tracer = self.tracer_provider.get_tracer(service_name)
            self.sync_jvm_perf_registry()
            return
        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        if trace_path is not None:
            self._span_exporter = RotatingJsonlSpanExporter(trace_path, max_bytes=max_trace_bytes, backup_count=trace_backup_count)
            provider.add_span_processor(BatchSpanProcessor(self._span_exporter))
        self.tracer_provider, self.tracer, self.registry = provider, provider.get_tracer(service_name), CollectorRegistry()
        for attr, cls, name, doc, labels, buckets in _METRIC_SPECS:
            setattr(self, attr, cls(name, doc, registry=self.registry, **({"labelnames": labels} if labels else {}), **({"buckets": buckets} if buckets else {})))
        self.sync_jvm_perf_registry()
        self.sample_process_rss()
        self.sample_cgroup_memory()
        if resource_sample_interval_seconds > 0:
            self._sampler_thread = Thread(target=self._resource_sampler_loop, args=(resource_sample_interval_seconds,), name="ghidra-mcp-obs-sampler", daemon=True)
            self._sampler_thread.start()
    def _resource_sampler_loop(self, interval_seconds: float) -> None:
        while not self._stop_event.wait(interval_seconds):
            self.sample_process_rss()
            self.sample_cgroup_memory()
    def span(self, name: str, attributes: Mapping[str, Any] | None = None) -> AbstractContextManager[Any]:
        return nullcontext(None) if not self.enabled else self.tracer.start_as_current_span(name, attributes=_sanitize_span_attributes(attributes))
    def record_tool_call(
        self, *, tool: str, mode: str, status: str, duration_seconds: float,
        lock_wait_seconds: float | None = None, core_seconds: float | None = None, enrich_seconds: float | None = None,
    ) -> None:
        if not self.enabled:
            return
        if self.tool_calls_total is not None:
            self.tool_calls_total.labels(tool=tool, mode=mode, status=status).inc()
        for metric, val, lbls in (
            (self.tool_duration_seconds, duration_seconds, {"tool": tool, "mode": mode, "status": status}),
            (self.lock_wait_seconds, lock_wait_seconds, {"tool": tool, "mode": mode}),
            (self.core_duration_seconds, core_seconds, {"tool": tool}),
            (self.enrich_duration_seconds, enrich_seconds, {"tool": tool}),
        ):
            if val is not None and metric is not None:
                metric.labels(**lbls).observe(max(0.0, float(val)))
    def record_cache_event(self, cache: str, outcome: str) -> None:
        if self.enabled and self.cache_events_total is not None:
            self.cache_events_total.labels(cache=cache, outcome=outcome).inc()
    def set_active_analysis_jobs(self, count: int) -> None:
        if self.enabled and self.active_analysis_jobs is not None:
            self.active_analysis_jobs.set(max(0, int(count)))
    def sample_process_rss(self) -> int:
        if not self.enabled or self.process_rss_bytes is None:
            return 0
        rss = _current_process_rss_bytes()
        self.process_rss_bytes.set(rss)
        return rss
    def sample_cgroup_memory(self) -> int:
        if not self.enabled or self.cgroup_memory_bytes is None:
            return 0
        usage = _current_cgroup_memory_bytes()
        self.cgroup_memory_bytes.set(usage)
        return usage
    def sync_jvm_perf_registry(self) -> Any | None:
        if (perf := _load_jvm_perf_registry()) is None:
            return None
        if not self._jvm_perf_synced:
            try:
                perf.setEnabled(bool(self.enabled))
                self._jvm_perf_synced = True
            except Exception:
                return None
        return perf
    def _collect_jvm_perf_metrics(self) -> None:
        if not self.enabled or (perf := self.sync_jvm_perf_registry()) is None:
            return
        try:
            if (counts := perf.snapshotCounts()) is None or len(counts) < 3:
                return
            vals = (int(counts[0]), int(counts[1]), int(counts[2]) / 1e9)
        except Exception:
            return
        for g, v in zip((self.jvm_decompile_calls_total, self.jvm_decompile_failures_total, self.jvm_decompile_seconds_total), vals):
            if g is not None:
                g.set(v)
    def render_metrics(self) -> tuple[bytes, str]:
        if not self.enabled or self.registry is None:
            return b"", CONTENT_TYPE_LATEST
        self.sample_process_rss()
        self.sample_cgroup_memory()
        self._collect_jvm_perf_metrics()
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
    def force_flush(self, timeout_millis: int = 5000) -> bool:
        return True if not self.enabled or not isinstance(self.tracer_provider, TracerProvider) else bool(self.tracer_provider.force_flush(timeout_millis=timeout_millis))
    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()
        if self._sampler_thread is not None and self._sampler_thread.is_alive():
            self._sampler_thread.join(timeout=2.0)
        self._sampler_thread = None
        if self.enabled and isinstance(self.tracer_provider, TracerProvider):
            try:
                self.tracer_provider.shutdown()
            except Exception:
                pass
    def shutdown(self) -> None: self.close()

__all__ = [
    "ObservabilityManager", "RequestTimingScope", "RotatingJsonlSpanExporter", "current_timing_scope",
    "get_active_observability", "record_cache_hit", "record_core_ms", "record_enrich_ms",
    "record_lock_wait_ms", "record_sandbox_stats", "record_sub_tool", "record_sub_tool_ms",
    "set_active_observability", "span", "start_timing_scope",
]
