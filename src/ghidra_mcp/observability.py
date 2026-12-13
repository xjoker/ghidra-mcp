"""OpenTelemetry 追踪、Prometheus 指标与跨层计时上下文（支持零开销全局开关）。"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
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

_DEFAULT_TRACE_MAX_BYTES = 50 * 1024 * 1024
_DEFAULT_TRACE_BACKUP_COUNT = 3
_DEFAULT_RESOURCE_SAMPLE_INTERVAL_SECONDS = 15.0

_TOOL_DURATION_BUCKETS = (
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
    60.0,
    180.0,
    600.0,
)
_LOCK_WAIT_BUCKETS = (
    0.0005,
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    5.0,
    15.0,
    60.0,
)

_TIMING_SCOPE: ContextVar[RequestTimingScope | None] = ContextVar(
    "ghidra_mcp_request_timing_scope",
    default=None,
)
_ACTIVE_OBSERVABILITY: ObservabilityManager | None = None


def _now_iso(timestamp_ns: int | None = None) -> str:
    if timestamp_ns is None:
        dt = datetime.now(UTC)
    else:
        dt = datetime.fromtimestamp(timestamp_ns / 1_000_000_000, tz=UTC)
    return dt.isoformat().replace("+00:00", "Z")


def _parse_non_negative_int(text: str | None) -> int | None:
    if not text:
        return None
    stripped = text.strip()
    if not stripped:
        return None
    try:
        value = int(stripped)
    except ValueError:
        return None
    return value if value >= 0 else None


def _current_cgroup_memory_bytes(
    *,
    proc_cgroup_path: Path = Path("/proc/self/cgroup"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> int:
    """获取当前 cgroup 内存占用（优先 v2 memory.current，回退 v1 memory.usage_in_bytes），
    用于覆盖原生 C++ decompiler 子进程 RSS。"""

    candidates: list[Path] = []
    cgroup_text = _read_text_quiet(proc_cgroup_path)
    if cgroup_text:
        v2_path, v1_paths = _parse_proc_cgroup(cgroup_text)
        if v2_path is not None:
            rel = v2_path.strip().lstrip("/")
            if rel:
                candidates.append(cgroup_root / rel / "memory.current")
            candidates.append(cgroup_root / "memory.current")
        if "memory" in v1_paths:
            rel = v1_paths["memory"].strip().lstrip("/")
            if rel:
                candidates.append(cgroup_root / "memory" / rel / "memory.usage_in_bytes")
            candidates.append(cgroup_root / "memory" / "memory.usage_in_bytes")

    # 兜底直接探测容器根目录挂点（兼容 cgroupns=private 或 /proc/self/cgroup 不可读场景）
    for fallback in (
        cgroup_root / "memory.current",
        cgroup_root / "memory" / "memory.usage_in_bytes",
    ):
        if fallback not in candidates:
            candidates.append(fallback)

    for path in candidates:
        value = _parse_non_negative_int(_read_text_quiet(path))
        if value is not None:
            return value
    return 0


def _current_process_rss_bytes() -> int:
    """获取当前进程常驻内存（字节），不引入 psutil 依赖。"""

    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/statm", encoding="utf-8") as handle:
                parts = handle.read().split()
            if len(parts) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    try:
        rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":
            return rss
        return rss * 1024
    except Exception:
        return 0


def _sanitize_span_attributes(
    attributes: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not attributes:
        return None
    sanitized: dict[str, Any] = {}
    for key, value in attributes.items():
        if value is None:
            continue
        if isinstance(value, (bool, str, int, float)):
            sanitized[str(key)] = value
        elif isinstance(value, (list, tuple)):
            items = [item for item in value if isinstance(item, (bool, str, int, float))]
            if items:
                sanitized[str(key)] = items
        else:
            sanitized[str(key)] = str(value)
    return sanitized or None


class RotatingJsonlSpanExporter(SpanExporter):
    """将 OpenTelemetry ReadableSpan 导出为紧凑、按大小轮转的 JSONL 文件。"""

    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = _DEFAULT_TRACE_MAX_BYTES,
        backup_count: int = _DEFAULT_TRACE_BACKUP_COUNT,
    ) -> None:
        self.path = path
        self._lock = Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        self._handler: RotatingFileHandler | None = handler

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if not spans:
            return SpanExportResult.SUCCESS
        try:
            lines: list[str] = []
            for item in spans:
                context = item.get_span_context()
                start_ns = item.start_time
                end_ns = item.end_time
                duration_ms = (
                    round((end_ns - start_ns) / 1_000_000.0, 3)
                    if start_ns is not None and end_ns is not None
                    else 0.0
                )
                entry: dict[str, Any] = {
                    "ts": _now_iso(start_ns),
                    "trace_id": f"{context.trace_id:032x}",
                    "span_id": f"{context.span_id:016x}",
                    "name": item.name,
                    "duration_ms": duration_ms,
                    "status": item.status.status_code.name,
                }
                if item.parent is not None:
                    entry["parent_span_id"] = f"{item.parent.span_id:016x}"
                if item.status.description:
                    entry["status_description"] = item.status.description
                if item.attributes:
                    entry["attributes"] = dict(item.attributes)
                if item.events:
                    entry["events"] = [
                        {
                            "name": event.name,
                            "attributes": dict(event.attributes) if event.attributes else {},
                        }
                        for event in item.events
                    ]
                lines.append(json.dumps(entry, ensure_ascii=False, separators=(",", ":"), default=str))

            with self._lock:
                handler = self._handler
                if handler is None:
                    return SpanExportResult.SUCCESS
                for line in lines:
                    record = logging.LogRecord(
                        name="ghidra_mcp.traces",
                        level=logging.INFO,
                        pathname="",
                        lineno=0,
                        msg=line,
                        args=(),
                        exc_info=None,
                    )
                    handler.emit(record)
            return SpanExportResult.SUCCESS
        except Exception:
            return SpanExportResult.FAILURE

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        del timeout_millis
        with self._lock:
            handler = self._handler
            if handler is not None:
                try:
                    handler.flush()
                except Exception:
                    return False
        return True

    def shutdown(self) -> None:
        with self._lock:
            handler = self._handler
            self._handler = None
        if handler is not None:
            try:
                handler.close()
            except Exception:
                pass


_SUB_TOOL_INLINE_CAP = 20


@dataclass(slots=True)
class RequestTimingScope:
    """单次 MCP 工具请求内部的细粒度耗时与状态汇总容器。"""

    lock_wait_ms: float | None = None
    core_ms: float | None = None
    enrich_ms: float | None = None
    sub_tools: list[str] = field(default_factory=list)
    cache_hit: bool | None = None
    cache_hits: int = 0
    cache_misses: int = 0
    sandbox_steps: int | None = None
    sandbox_sub_calls: int | None = None
    _sub_tool_stats: dict[str, tuple[int, float, float]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _lock: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)

    def to_timings_dict(self) -> dict[str, Any]:
        with self._lock:
            timings: dict[str, Any] = {}
            if self.lock_wait_ms is not None:
                timings["lock_wait_ms"] = round(self.lock_wait_ms, 2)
            if self.core_ms is not None:
                timings["core_ms"] = round(self.core_ms, 2)
            if self.enrich_ms is not None:
                timings["enrich_ms"] = round(self.enrich_ms, 2)
            if self.sub_tools:
                if len(self.sub_tools) == 1:
                    timings["sub_tool"] = self.sub_tools[0]
                elif len(self.sub_tools) <= _SUB_TOOL_INLINE_CAP:
                    timings["sub_tool"] = list(self.sub_tools)
                else:
                    counts: dict[str, int] = {}
                    for name in self.sub_tools:
                        counts[name] = counts.get(name, 0) + 1
                    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
                    summary: dict[str, dict[str, int | float]] = {}
                    for name, cnt in ordered:
                        _, total_ms, max_ms = self._sub_tool_stats.get(name, (0, 0.0, 0.0))
                        summary[name] = {
                            "count": cnt,
                            "total_ms": round(total_ms, 2),
                            "max_ms": round(max_ms, 2),
                        }
                    timings["sub_tool"] = summary
            if self.cache_hit is not None:
                timings["cache_hit"] = self.cache_hit
            if self.sandbox_steps is not None:
                timings["sandbox_steps"] = self.sandbox_steps
            if self.sandbox_sub_calls is not None:
                timings["sandbox_sub_calls"] = self.sandbox_sub_calls
            return timings


def current_timing_scope() -> RequestTimingScope | None:
    """返回当前上下文中的 RequestTimingScope，若不在请求内则返回 None。"""

    return _TIMING_SCOPE.get()


@contextmanager
def start_timing_scope() -> Iterator[RequestTimingScope]:
    """开启一个新的 RequestTimingScope 上下文并在退出时自动恢复。"""

    scope = RequestTimingScope()
    token = _TIMING_SCOPE.set(scope)
    try:
        yield scope
    finally:
        try:
            _TIMING_SCOPE.reset(token)
        except ValueError:
            pass


def record_lock_wait_ms(ms: float) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None:
        with scope._lock:
            scope.lock_wait_ms = (scope.lock_wait_ms or 0.0) + float(ms)


def record_core_ms(ms: float) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None:
        with scope._lock:
            scope.core_ms = (scope.core_ms or 0.0) + float(ms)


def record_enrich_ms(ms: float) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None:
        with scope._lock:
            scope.enrich_ms = (scope.enrich_ms or 0.0) + float(ms)


def record_sub_tool(name: str, duration_ms: float | None = None) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None and name:
        with scope._lock:
            scope.sub_tools.append(name)
            cnt, total_ms, max_ms = scope._sub_tool_stats.get(name, (0, 0.0, 0.0))
            if duration_ms is not None:
                ms = max(0.0, float(duration_ms))
                total_ms += ms
                if ms > max_ms:
                    max_ms = ms
            scope._sub_tool_stats[name] = (cnt + 1, total_ms, max_ms)


def record_sub_tool_ms(name: str, duration_ms: float) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None and name:
        ms = max(0.0, float(duration_ms))
        with scope._lock:
            cnt, total_ms, max_ms = scope._sub_tool_stats.get(name, (0, 0.0, 0.0))
            scope._sub_tool_stats[name] = (
                cnt,
                total_ms + ms,
                ms if ms > max_ms else max_ms,
            )


def record_cache_hit(hit: bool = True, *, cache: str = "default") -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None:
        with scope._lock:
            if hit:
                scope.cache_hits += 1
            else:
                scope.cache_misses += 1
            scope.cache_hit = scope.cache_hits > 0
    manager = _ACTIVE_OBSERVABILITY
    if manager is not None and manager.enabled:
        manager.record_cache_event(cache, "hit" if hit else "miss")


def record_sandbox_stats(steps: int, sub_calls: int) -> None:
    scope = _TIMING_SCOPE.get()
    if scope is not None:
        with scope._lock:
            scope.sandbox_steps = int(steps)
            scope.sandbox_sub_calls = int(sub_calls)


def get_active_observability() -> ObservabilityManager | None:
    return _ACTIVE_OBSERVABILITY


def set_active_observability(manager: ObservabilityManager | None) -> None:
    global _ACTIVE_OBSERVABILITY
    _ACTIVE_OBSERVABILITY = manager


def span(
    name: str,
    attributes: Mapping[str, Any] | None = None,
) -> AbstractContextManager[Any]:
    """模块级 span 辅助器：未启用或未注册全局管理器时退化为零开销 nullcontext。"""

    manager = _ACTIVE_OBSERVABILITY
    if manager is None or not manager.enabled:
        return nullcontext(None)
    return manager.span(name, attributes=attributes)


def _load_jvm_perf_registry() -> Any | None:
    """安全加载 JVM 侧 ghidra.mcp.PerfRegistry；JVM 未启动或类不可用时返回 None。"""

    jpype = sys.modules.get("jpype")
    if jpype is None:
        return None
    try:
        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.PerfRegistry")
    except Exception:
        return None


class ObservabilityManager:
    """统一管理 OpenTelemetry 追踪、Prometheus 指标与进程资源采样。"""

    def __init__(
        self,
        enabled: bool = True,
        trace_path: Path | None = None,
        service_name: str = "ghidra-mcp",
        *,
        max_trace_bytes: int = _DEFAULT_TRACE_MAX_BYTES,
        trace_backup_count: int = _DEFAULT_TRACE_BACKUP_COUNT,
        resource_sample_interval_seconds: float = _DEFAULT_RESOURCE_SAMPLE_INTERVAL_SECONDS,
    ) -> None:
        self.enabled = bool(enabled)
        self.trace_path = trace_path
        self.service_name = service_name
        self._closed = False
        self._stop_event = Event()
        self._sampler_thread: Thread | None = None
        self._span_exporter: RotatingJsonlSpanExporter | None = None
        self._jvm_perf_synced = False

        self.registry: CollectorRegistry | None = None
        self.tool_duration_seconds: Histogram | None = None
        self.lock_wait_seconds: Histogram | None = None
        self.core_duration_seconds: Histogram | None = None
        self.enrich_duration_seconds: Histogram | None = None
        self.tool_calls_total: Counter | None = None
        self.cache_events_total: Counter | None = None
        self.process_rss_bytes: Gauge | None = None
        self.cgroup_memory_bytes: Gauge | None = None
        self.active_analysis_jobs: Gauge | None = None
        self.jvm_decompile_calls_total: Gauge | None = None
        self.jvm_decompile_failures_total: Gauge | None = None
        self.jvm_decompile_seconds_total: Gauge | None = None

        if not self.enabled:
            self.tracer_provider: trace.TracerProvider = NoOpTracerProvider()
            self.tracer: trace.Tracer = self.tracer_provider.get_tracer(service_name)
            self.sync_jvm_perf_registry()
            return

        resource_obj = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource_obj)
        if trace_path is not None:
            exporter = RotatingJsonlSpanExporter(
                trace_path,
                max_bytes=max_trace_bytes,
                backup_count=trace_backup_count,
            )
            self._span_exporter = exporter
            provider.add_span_processor(BatchSpanProcessor(exporter))
        self.tracer_provider = provider
        self.tracer = provider.get_tracer(service_name)

        registry = CollectorRegistry()
        self.registry = registry
        self.tool_duration_seconds = Histogram(
            "ghidra_mcp_tool_duration_seconds",
            "End-to-end duration of MCP tool calls in seconds.",
            labelnames=("tool", "mode", "status"),
            buckets=_TOOL_DURATION_BUCKETS,
            registry=registry,
        )
        self.lock_wait_seconds = Histogram(
            "ghidra_mcp_lock_wait_seconds",
            "Time spent waiting for program or executor locks in seconds.",
            labelnames=("tool", "mode"),
            buckets=_LOCK_WAIT_BUCKETS,
            registry=registry,
        )
        self.core_duration_seconds = Histogram(
            "ghidra_mcp_core_duration_seconds",
            "Core Ghidra/engine execution duration in seconds.",
            labelnames=("tool",),
            buckets=_TOOL_DURATION_BUCKETS,
            registry=registry,
        )
        self.enrich_duration_seconds = Histogram(
            "ghidra_mcp_enrich_duration_seconds",
            "Post-processing and enrichment duration in seconds.",
            labelnames=("tool",),
            buckets=_TOOL_DURATION_BUCKETS,
            registry=registry,
        )
        self.tool_calls_total = Counter(
            "ghidra_mcp_tool_calls_total",
            "Total number of MCP tool calls.",
            labelnames=("tool", "mode", "status"),
            registry=registry,
        )
        self.cache_events_total = Counter(
            "ghidra_mcp_cache_events_total",
            "Total number of internal cache hit/miss events.",
            labelnames=("cache", "outcome"),
            registry=registry,
        )
        self.process_rss_bytes = Gauge(
            "ghidra_mcp_process_rss_bytes",
            "Current process resident set size in bytes.",
            registry=registry,
        )
        self.cgroup_memory_bytes = Gauge(
            "ghidra_mcp_cgroup_memory_bytes",
            "Current cgroup memory usage in bytes (v2 memory.current / v1 memory.usage_in_bytes), "
            "including native decompiler child processes.",
            registry=registry,
        )
        self.active_analysis_jobs = Gauge(
            "ghidra_mcp_active_analysis_jobs",
            "Number of currently active background analysis jobs.",
            registry=registry,
        )
        self.jvm_decompile_calls_total = Gauge(
            "ghidra_mcp_jvm_decompile_calls_total",
            "Total number of JVM-side DecompilerConcurrentQ decompile calls.",
            registry=registry,
        )
        self.jvm_decompile_failures_total = Gauge(
            "ghidra_mcp_jvm_decompile_failures_total",
            "Total number of JVM-side DecompilerConcurrentQ decompile failures.",
            registry=registry,
        )
        self.jvm_decompile_seconds_total = Gauge(
            "ghidra_mcp_jvm_decompile_seconds_total",
            "Total JVM-side DecompilerConcurrentQ decompile time in seconds.",
            registry=registry,
        )

        self.sync_jvm_perf_registry()
        self.sample_process_rss()
        self.sample_cgroup_memory()
        if resource_sample_interval_seconds > 0:
            sampler = Thread(
                target=self._resource_sampler_loop,
                args=(resource_sample_interval_seconds,),
                name="ghidra-mcp-obs-sampler",
                daemon=True,
            )
            sampler.start()
            self._sampler_thread = sampler

    def _resource_sampler_loop(self, interval_seconds: float) -> None:
        while not self._stop_event.wait(interval_seconds):
            self.sample_process_rss()
            self.sample_cgroup_memory()

    def span(
        self,
        name: str,
        attributes: Mapping[str, Any] | None = None,
    ) -> AbstractContextManager[Any]:
        """创建 OpenTelemetry Span；当 enabled=False 时返回零开销 nullcontext。"""

        if not self.enabled:
            return nullcontext(None)
        return self.tracer.start_as_current_span(
            name,
            attributes=_sanitize_span_attributes(attributes),
        )

    def record_tool_call(
        self,
        *,
        tool: str,
        mode: str,
        status: str,
        duration_seconds: float,
        lock_wait_seconds: float | None = None,
        core_seconds: float | None = None,
        enrich_seconds: float | None = None,
    ) -> None:
        if not self.enabled:
            return
        if self.tool_calls_total is not None:
            self.tool_calls_total.labels(tool=tool, mode=mode, status=status).inc()
        if self.tool_duration_seconds is not None:
            self.tool_duration_seconds.labels(tool=tool, mode=mode, status=status).observe(
                max(0.0, float(duration_seconds))
            )
        if lock_wait_seconds is not None and self.lock_wait_seconds is not None:
            self.lock_wait_seconds.labels(tool=tool, mode=mode).observe(
                max(0.0, float(lock_wait_seconds))
            )
        if core_seconds is not None and self.core_duration_seconds is not None:
            self.core_duration_seconds.labels(tool=tool).observe(max(0.0, float(core_seconds)))
        if enrich_seconds is not None and self.enrich_duration_seconds is not None:
            self.enrich_duration_seconds.labels(tool=tool).observe(max(0.0, float(enrich_seconds)))

    def record_cache_event(self, cache: str, outcome: str) -> None:
        if not self.enabled or self.cache_events_total is None:
            return
        self.cache_events_total.labels(cache=cache, outcome=outcome).inc()

    def set_active_analysis_jobs(self, count: int) -> None:
        if not self.enabled or self.active_analysis_jobs is None:
            return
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
        """向 JVM 侧 PerfRegistry 传播 enabled 开关；JVM 未启动或类不可用时静默返回 None。"""

        perf = _load_jvm_perf_registry()
        if perf is None:
            return None
        if not self._jvm_perf_synced:
            try:
                perf.setEnabled(bool(self.enabled))
                self._jvm_perf_synced = True
            except Exception:
                return None
        return perf

    def _collect_jvm_perf_metrics(self) -> None:
        """在 /metrics 抓取时通过 1 次 JNI 调用拉取 JVM PerfRegistry 计数快照。"""

        if not self.enabled:
            return
        perf = self.sync_jvm_perf_registry()
        if perf is None:
            return
        try:
            counts = perf.snapshotCounts()
            if counts is None or len(counts) < 3:
                return
            calls = int(counts[0])
            failures = int(counts[1])
            total_nanos = int(counts[2])
        except Exception:
            return
        if self.jvm_decompile_calls_total is not None:
            self.jvm_decompile_calls_total.set(calls)
        if self.jvm_decompile_failures_total is not None:
            self.jvm_decompile_failures_total.set(failures)
        if self.jvm_decompile_seconds_total is not None:
            self.jvm_decompile_seconds_total.set(total_nanos / 1_000_000_000.0)

    def render_metrics(self) -> tuple[bytes, str]:
        """生成 Prometheus /metrics HTTP 响应体与 Content-Type。"""

        if not self.enabled or self.registry is None:
            return b"", CONTENT_TYPE_LATEST
        self.sample_process_rss()
        self.sample_cgroup_memory()
        self._collect_jvm_perf_metrics()
        return generate_latest(self.registry), CONTENT_TYPE_LATEST

    def force_flush(self, timeout_millis: int = 5000) -> bool:
        if not self.enabled or not isinstance(self.tracer_provider, TracerProvider):
            return True
        return bool(self.tracer_provider.force_flush(timeout_millis=timeout_millis))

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

    def shutdown(self) -> None:
        self.close()


__all__ = [
    "ObservabilityManager",
    "RequestTimingScope",
    "RotatingJsonlSpanExporter",
    "current_timing_scope",
    "get_active_observability",
    "record_cache_hit",
    "record_core_ms",
    "record_enrich_ms",
    "record_lock_wait_ms",
    "record_sandbox_stats",
    "record_sub_tool",
    "record_sub_tool_ms",
    "set_active_observability",
    "span",
    "start_timing_scope",
]
