"""Contract tests for OpenTelemetry tracing, Prometheus /metrics, RequestTimingScope,
ToolTelemetry timings, ghidra_exec sandbox stats, analysis_jobs stage_timings,
and fast _approx_bytes."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Event, Thread
import time
from typing import Any

from opentelemetry.trace import NoOpTracerProvider
import pytest
from starlette.testclient import TestClient

from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.code_sandbox import execute_sandbox_script
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.config import load_settings
from ghidra_mcp.observability import (
    ObservabilityManager,
    get_active_observability,
    set_active_observability,
)
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner, create_mcp_app
from ghidra_mcp import telemetry as telemetry_mod
from ghidra_mcp.telemetry import ToolTelemetry, _approx_bytes


@pytest.fixture(autouse=True)
def _reset_active_observability():
    prev = get_active_observability()
    set_active_observability(None)
    try:
        yield
    finally:
        set_active_observability(prev)


# ---------------------------------------------------------------------------
# 1. Global switch OFF (GHIDRA_MCP_OBSERVABILITY_ENABLED=0 / enabled=False)
# ---------------------------------------------------------------------------


_TOOL_DESC = "测试工具。\n输入输出与副作用：只读返回 dict。\n何时使用：用于契约测试。"


_TEST_AUTH_TOKEN = "x" * 40


def test_config_observability_enabled_env_switch() -> None:
    base_env = {
        "GHIDRA_MCP_AUTH_TOKEN": _TEST_AUTH_TOKEN,
        "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
    }

    default_cfg = load_settings(config_path=None, dotenv_path=None, environ=base_env)
    assert default_cfg.observability_enabled is True

    off_cfg = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**base_env, "GHIDRA_MCP_OBSERVABILITY_ENABLED": "0"},
    )
    assert off_cfg.observability_enabled is False

    off_false_cfg = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**base_env, "GHIDRA_MCP_OBSERVABILITY_ENABLED": "false"},
    )
    assert off_false_cfg.observability_enabled is False

    on_cfg = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**base_env, "GHIDRA_MCP_OBSERVABILITY_ENABLED": "1"},
    )
    assert on_cfg.observability_enabled is True


def test_observability_disabled_writes_nothing_returns_404_and_has_negligible_overhead(
    tmp_path: Path,
    transfer,
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    trace_path = tmp_path / "telemetry" / "traces.jsonl"

    telemetry = ToolTelemetry(telemetry_path, enabled=False)
    obs = ObservabilityManager(
        enabled=False,
        trace_path=trace_path,
        resource_sample_interval_seconds=0.0,
    )
    try:
        assert isinstance(obs.tracer_provider, NoOpTracerProvider)
        assert obs.registry is None
        assert obs.render_metrics()[0] == b""

        # Overhead benchmark: 1,000 disabled calls should be negligible.
        t0 = time.monotonic()
        for i in range(1000):
            with obs.span("mcp.tool.noop", {"iter": i}):
                obs.record_tool_call(
                    tool="inspect",
                    mode="facade",
                    status="ok",
                    duration_seconds=0.001,
                    lock_wait_seconds=0.0,
                    core_seconds=0.001,
                )
                telemetry.record(
                    tool="inspect",
                    mode="facade",
                    wait_ms=0.0,
                    run_ms=1.0,
                    args={"program_id": "p1", "i": i},
                    result={"ok": True},
                    timings={"lock_wait_ms": 0.0, "core_ms": 1.0, "sub_tool": "function_get"},
                )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"disabled observability overhead too high: {elapsed:.3f}s"

        assert not telemetry_path.exists()
        assert not trace_path.exists()

        # Mounted app with disabled observability must return 404 on /metrics.
        registry = ToolRegistry()
        registry.register(
            ToolDefinition(
                name="ping",
                description=_TOOL_DESC,
                handler=lambda: {"pong": True},
                scope="workspace",
                execution_lane="control",
            )
        )
        app = create_mcp_app(
            registry,
            host="127.0.0.1",
            port=8765,
            transfer=transfer,
            telemetry=telemetry,
            observability=obs,
        )
        with TestClient(app.streamable_http_app()) as client:
            resp = client.get("/metrics")
            assert resp.status_code == 404
    finally:
        obs.close()
        telemetry.close()


# ---------------------------------------------------------------------------
# 2. Global switch ON: facade timings, OTel JSONL spans, and /metrics
# ---------------------------------------------------------------------------


def test_observability_enabled_records_facade_timings_otel_spans_and_prometheus_metrics(
    tmp_path: Path,
    transfer,
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    trace_path = tmp_path / "telemetry" / "traces.jsonl"

    telemetry = ToolTelemetry(telemetry_path, enabled=True)
    obs = ObservabilityManager(
        enabled=True,
        trace_path=trace_path,
        resource_sample_interval_seconds=0.0,
    )
    set_active_observability(obs)

    internal_reg = ToolRegistry()

    def _slow_decompile(program_id: str, address: str) -> dict[str, Any]:
        time.sleep(0.025)
        return {"program_id": program_id, "address": address, "c": "int main() { return 0; }"}

    def _enrich_outline(payload: dict[str, Any]) -> dict[str, Any]:
        time.sleep(0.020)
        return {**payload, "enriched": True}

    internal_reg.register(
        ToolDefinition(
            name="decompile_function",
            description=_TOOL_DESC,
            handler=_slow_decompile,
            scope="program",
            post_unlock_enricher=_enrich_outline,
        )
    )

    runner = InternalToolRunner(internal_reg)
    facade_reg = ToolRegistry()
    facade_reg.internal_runner = runner  # type: ignore[attr-defined]

    def _decompile_facade(program_id: str, address: str) -> dict[str, Any]:
        return runner.run_sync(
            "decompile_function",
            {"program_id": program_id, "address": address},
        )

    facade_reg.register(
        ToolDefinition(
            name="decompile",
            description=_TOOL_DESC,
            handler=_decompile_facade,
            scope="workspace",
            execution_lane="control",
        )
    )

    locks = ProgramLocks()
    app = create_mcp_app(
        facade_reg,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        program_locks=locks,
        telemetry=telemetry,
        observability=obs,
    )

    # Hold a write lock briefly on "prog-1" so the facade's inner read lock incurs real wait_ms.
    lock_acquired = Event()

    def _hold_write_lock() -> None:
        with locks.hold("prog-1"):
            lock_acquired.set()
            time.sleep(0.05)

    holder = Thread(target=_hold_write_lock, daemon=True)
    holder.start()
    assert lock_acquired.wait(timeout=2.0)

    try:
        content, structured = asyncio.run(
            app.call_tool("decompile", {"program_id": "prog-1", "address": "0x1000"})
        )
        _ = content
        assert structured["enriched"] is True
        holder.join(timeout=2.0)

        # Flush OTel BatchSpanProcessor and async telemetry writer queue.
        assert obs.force_flush(timeout_millis=5000) is True
        assert telemetry.flush(timeout=2.0) is True

        # 1) Verify tool_calls.jsonl has real lock_wait_ms, core_ms, enrich_ms, sub_tool.
        assert telemetry_path.exists()
        rows = [
            json.loads(line)
            for line in telemetry_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(rows) == 1
        row = rows[0]
        assert row["tool"] == "decompile"
        assert row["status"] == "ok"
        assert row["sub_tool"] == "decompile_function"
        assert row["lock_wait_ms"] >= 15.0
        assert row["wait_ms"] >= 15.0
        assert row["core_ms"] >= 15.0
        assert row["enrich_ms"] >= 10.0

        # 2) Verify traces.jsonl has valid JSONL OTel spans (root + child spans).
        assert trace_path.exists()
        spans = [
            json.loads(line)
            for line in trace_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        span_names = {s["name"] for s in spans}
        assert "mcp.tool.decompile" in span_names
        assert "lock.wait" in span_names
        assert "core.exec" in span_names
        assert "enrich.post_unlock" in span_names

        root_spans = [s for s in spans if s["name"] == "mcp.tool.decompile"]
        assert len(root_spans) == 1
        root_trace_id = root_spans[0]["trace_id"]
        root_span_id = root_spans[0]["span_id"]
        assert len(root_trace_id) == 32
        assert len(root_span_id) == 16
        for child_name in ("lock.wait", "core.exec", "enrich.post_unlock"):
            child = next(s for s in spans if s["name"] == child_name)
            assert child["trace_id"] == root_trace_id
            assert child["parent_span_id"] == root_span_id
            assert child["duration_ms"] >= 0.0

        # 3) Verify GET /metrics returns 200 with expected Prometheus metrics.
        with TestClient(app.streamable_http_app()) as client:
            resp = client.get("/metrics")
            assert resp.status_code == 200
            body = resp.text
            assert "ghidra_mcp_tool_duration_seconds" in body
            assert "ghidra_mcp_lock_wait_seconds" in body
            assert "ghidra_mcp_core_duration_seconds" in body
            assert "ghidra_mcp_enrich_duration_seconds" in body
            assert "ghidra_mcp_tool_calls_total" in body
            assert 'tool="decompile"' in body
    finally:
        holder.join(timeout=2.0)
        obs.close()
        telemetry.close()


# ---------------------------------------------------------------------------
# 3. ghidra_exec records sandbox_steps and sandbox_sub_calls without altering payload
# ---------------------------------------------------------------------------


def test_ghidra_exec_records_sandbox_telemetry_without_altering_payload(
    tmp_path: Path,
    transfer,
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    trace_path = tmp_path / "telemetry" / "traces.jsonl"

    telemetry = ToolTelemetry(telemetry_path, enabled=True)
    obs = ObservabilityManager(
        enabled=True,
        trace_path=trace_path,
        resource_sample_interval_seconds=0.0,
    )
    set_active_observability(obs)

    ghidra_api = {
        "lookup": lambda name: {"name": name, "addr": f"0x{len(name):x}"},
        "add": lambda a, b: a + b,
    }

    def _ghidra_exec(script: str) -> dict[str, Any]:
        return execute_sandbox_script(script, ghidra_api=ghidra_api)

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="ghidra_exec",
            description=_TOOL_DESC,
            handler=_ghidra_exec,
            scope="workspace",
            execution_lane="control",
        )
    )

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        telemetry=telemetry,
        observability=obs,
    )

    script = (
        "items = parallel(lambda x: ghidra.lookup(x), ['alpha', 'beta'])\n"
        "total = ghidra.add(len(items), 10)\n"
        "result = {'items': items, 'total': total}\n"
    )

    try:
        _content, payload = asyncio.run(app.call_tool("ghidra_exec", {"script": script}))

        # Return payload schema must remain untouched.
        assert set(payload.keys()) == {
            "ok",
            "result",
            "logs",
            "elapsed_ms",
            "steps",
            "truncated",
            "analysis_status",
        }
        assert payload["ok"] is True
        assert payload["analysis_status"] == "complete"
        assert payload["result"]["total"] == 12
        assert len(payload["result"]["items"]) == 2
        assert payload["steps"] > 0

        assert obs.force_flush(timeout_millis=5000) is True
        assert telemetry.flush(timeout=2.0) is True

        # Telemetry JSONL records sandbox_steps and sandbox_sub_calls.
        rows = [
            json.loads(line)
            for line in telemetry_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(rows) == 1
        row = rows[0]
        assert row["tool"] == "ghidra_exec"
        assert row["sandbox_steps"] == payload["steps"]
        assert row["sandbox_sub_calls"] == 3  # 2 lookup + 1 add

        # OTel trace includes sandbox.exec span with sandbox attributes.
        spans = [
            json.loads(line)
            for line in trace_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        sandbox_spans = [s for s in spans if s["name"] == "sandbox.exec"]
        assert len(sandbox_spans) == 1
        attrs = sandbox_spans[0]["attributes"]
        assert attrs["sandbox.steps"] == payload["steps"]
        assert attrs["sandbox.sub_calls"] == 3
        top_tools = json.loads(attrs["sandbox.top_sub_tools"])
        assert {entry["tool"] for entry in top_tools} == {"ghidra.lookup", "ghidra.add"}
    finally:
        obs.close()
        telemetry.close()


# ---------------------------------------------------------------------------
# 4. analysis_jobs records stage_timings across transitions & updates gauge
# ---------------------------------------------------------------------------


class _StageMonitor:
    def __init__(self) -> None:
        self._cancelled = Event()
        self.message = "Initializing"

    def cancel(self) -> None:
        self._cancelled.set()

    def isCancelled(self) -> bool:
        return self._cancelled.is_set()

    def getMessage(self) -> str:
        return self.message

    def getProgress(self) -> int:
        return 1

    def getMaximum(self) -> int:
        return 3


class _StageProgram:
    def startTransaction(self, _description: str) -> int:
        return 1

    def endTransaction(self, _tx_id: int, _commit: bool) -> None:
        return None

    def canUndo(self) -> bool:
        return False

    def getUndoName(self) -> str:
        return ""


class _StageAPI:
    def __init__(self) -> None:
        self.program = _StageProgram()

    def getCurrentProgram(self) -> _StageProgram:
        return self.program


class _StageRuntime:
    def __init__(self) -> None:
        self.monitor = _StageMonitor()
        self.stage1_ready = Event()
        self.go_stage2 = Event()
        self.stage2_ready = Event()
        self.finish = Event()

    def analyze(self, _program, *, plan=None, publish_monitor, cancel_requested) -> str | None:
        _ = (plan, cancel_requested)
        self.monitor.message = "Stage A: Demangler"
        publish_monitor(self.monitor)
        self.stage1_ready.set()
        assert self.go_stage2.wait(timeout=5.0)
        self.monitor.message = "Stage B: Decompiler Parameter ID"
        self.stage2_ready.set()
        assert self.finish.wait(timeout=5.0)
        return "ok"


class _StageWorkspace:
    def __init__(self) -> None:
        self.api = _StageAPI()
        self.runtime = _StageRuntime()

    def contains(self, program_id: str) -> bool:
        return program_id == "prog-stage"

    def get(self, program_id: str) -> _StageAPI:
        assert program_id == "prog-stage"
        return self.api

    def save(
        self,
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
    ) -> None:
        _ = (program_id, preserve_search_index, preserve_memory_mirror)


def test_analysis_jobs_records_stage_timings_and_updates_active_gauge(tmp_path: Path) -> None:
    journal = AnalysisJobJournal(tmp_path / "journal.sqlite3")
    workspace = _StageWorkspace()
    obs = ObservabilityManager(
        enabled=True,
        trace_path=None,
        resource_sample_interval_seconds=0.0,
    )
    manager = AnalysisJobManager(
        journal,
        workspace,  # type: ignore[arg-type]
        observability=obs,
    )
    executor = ThreadPoolExecutor(max_workers=1)
    try:
        job = manager.create("prog-stage")
        job_id = str(job["analysis_job_id"])

        # Gauge should reflect 1 active job once created.
        assert obs.active_analysis_jobs is not None
        assert obs.active_analysis_jobs._value.get() == 1.0

        future = executor.submit(manager.run, job_id)
        assert workspace.runtime.stage1_ready.wait(timeout=5.0)

        # Sample Stage A, let time accrue, then transition to Stage B and sample again.
        status_a = manager.status(job_id)
        assert status_a["status"] == "running"
        assert "Stage A: Demangler" in status_a["stage_timings"]
        time.sleep(0.03)

        workspace.runtime.go_stage2.set()
        assert workspace.runtime.stage2_ready.wait(timeout=5.0)
        status_b = manager.status(job_id)
        assert "Stage A: Demangler" in status_b["stage_timings"]
        assert "Stage B: Decompiler Parameter ID" in status_b["stage_timings"]
        assert status_b["stage_timings"]["Stage A: Demangler"] >= 0.02
        time.sleep(0.02)

        workspace.runtime.finish.set()
        future.result(timeout=5.0)

        final_status = manager.status(job_id)
        assert final_status["status"] == "completed"
        stage_timings = final_status["stage_timings"]
        assert isinstance(stage_timings, dict)
        assert "Stage A: Demangler" in stage_timings
        assert "Stage B: Decompiler Parameter ID" in stage_timings
        assert stage_timings["Stage A: Demangler"] >= 0.02
        assert stage_timings["Stage B: Decompiler Parameter ID"] >= 0.01

        # Gauge should return to 0 after completion.
        assert obs.active_analysis_jobs._value.get() == 0.0
    finally:
        executor.shutdown(wait=True)
        obs.close()


# ---------------------------------------------------------------------------
# 5. _approx_bytes handles large dicts/strings fast without full json.dumps
# ---------------------------------------------------------------------------


def test_approx_bytes_handles_large_payloads_fast_without_json_dumps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_json_dumps(*_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("_approx_bytes must not call json.dumps")

    monkeypatch.setattr(telemetry_mod.json, "dumps", _forbid_json_dumps)

    large_str = "A" * (2 * 1024 * 1024)  # 2 MiB string
    large_dict = {f"key_{i}": {"val": "x" * 100, "idx": i} for i in range(10_000)}
    large_list = [{"addr": f"0x{i:08x}", "name": f"fn_{i}"} for i in range(10_000)]

    t0 = time.monotonic()
    str_est = _approx_bytes(large_str)
    dict_est = _approx_bytes(large_dict)
    list_est = _approx_bytes(large_list)
    elapsed = time.monotonic() - t0

    assert str_est == len(large_str) + 2
    assert dict_est > 1_000_000
    assert list_est > 200_000
    assert elapsed < 0.05, f"_approx_bytes too slow on large payloads: {elapsed:.4f}s"


# ---------------------------------------------------------------------------
# 6. cgroup v2 memory.current (and v1 fallback) gauge alongside process RSS
# ---------------------------------------------------------------------------


def test_cgroup_memory_gauge_reads_v2_memory_current_and_falls_back_to_v1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import observability as obs_mod

    # 1) cgroup v2 memory.current
    v2_root = tmp_path / "cg_v2"
    v2_leaf = v2_root / "kubepods.slice" / "pod1"
    v2_leaf.mkdir(parents=True)
    (v2_leaf / "memory.current").write_text("5368709120\n", encoding="utf-8")
    v2_proc = tmp_path / "proc_cgroup_v2"
    v2_proc.write_text("0::/kubepods.slice/pod1\n", encoding="utf-8")
    assert (
        obs_mod._current_cgroup_memory_bytes(proc_cgroup_path=v2_proc, cgroup_root=v2_root)
        == 5368709120
    )

    # 2) cgroup v1 memory.usage_in_bytes fallback
    v1_root = tmp_path / "cg_v1"
    v1_leaf = v1_root / "memory" / "docker" / "cid1"
    v1_leaf.mkdir(parents=True)
    (v1_leaf / "memory.usage_in_bytes").write_text("2147483648\n", encoding="utf-8")
    v1_proc = tmp_path / "proc_cgroup_v1"
    v1_proc.write_text("6:memory:/docker/cid1\n", encoding="utf-8")
    assert (
        obs_mod._current_cgroup_memory_bytes(proc_cgroup_path=v1_proc, cgroup_root=v1_root)
        == 2147483648
    )

    # 3) Missing cgroup files returns 0 cleanly
    assert (
        obs_mod._current_cgroup_memory_bytes(
            proc_cgroup_path=tmp_path / "missing_proc",
            cgroup_root=tmp_path / "missing_root",
        )
        == 0
    )

    # 4) ObservabilityManager exposes ghidra_mcp_cgroup_memory_bytes in /metrics alongside RSS
    monkeypatch.setattr(obs_mod, "_current_cgroup_memory_bytes", lambda: 9876543210)
    obs = ObservabilityManager(
        enabled=True,
        trace_path=None,
        resource_sample_interval_seconds=0.0,
    )
    try:
        payload, _ctype = obs.render_metrics()
        text = payload.decode("utf-8")
        assert "ghidra_mcp_process_rss_bytes" in text
        assert "ghidra_mcp_cgroup_memory_bytes 9.87654321e+09" in text
    finally:
        obs.close()


# ---------------------------------------------------------------------------
# 7. ToolTelemetry bounded async writer queue, flush(), and full-queue drop
# ---------------------------------------------------------------------------


def test_tool_telemetry_async_queue_is_non_blocking_and_flush_drains(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    telemetry = ToolTelemetry(telemetry_path, enabled=True)
    assert telemetry._handler is not None

    entered_emit = Event()
    release_emit = Event()
    orig_emit = telemetry._handler.emit

    def _blocking_emit(record: Any) -> None:
        entered_emit.set()
        release_emit.wait(timeout=5.0)
        orig_emit(record)

    monkeypatch.setattr(telemetry._handler, "emit", _blocking_emit)

    try:
        # First record wakes the writer thread and blocks inside _blocking_emit.
        telemetry.record(
            tool="inspect",
            mode="read",
            wait_ms=0.1,
            run_ms=1.0,
            args={"seq": 0},
            result={"ok": True},
        )
        assert entered_emit.wait(timeout=2.0)

        # Subsequent record() calls must return immediately without blocking on disk I/O.
        t0 = time.monotonic()
        for seq in range(1, 25):
            telemetry.record(
                tool="inspect",
                mode="read",
                wait_ms=0.1,
                run_ms=1.0,
                args={"seq": seq},
                result={"ok": True},
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.2, f"record() blocked on slow disk I/O: {elapsed:.3f}s"
        assert telemetry.dropped == 0

        # While blocked, flush with a tiny timeout returns False without hanging.
        assert telemetry.flush(timeout=0.02) is False

        # Unblock disk writes and deterministically flush all queued records.
        release_emit.set()
        assert telemetry.flush(timeout=2.0) is True

        rows = [
            json.loads(line)
            for line in telemetry_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(rows) == 25
        assert [row["args"]["seq"] for row in rows] == list(range(25))
    finally:
        release_emit.set()
        telemetry.close()


def test_tool_telemetry_drops_newest_when_queue_full_without_blocking_or_raising(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    queue_maxsize = 4
    telemetry = ToolTelemetry(telemetry_path, enabled=True, queue_maxsize=queue_maxsize)
    assert telemetry._handler is not None

    entered_emit = Event()
    release_emit = Event()
    orig_emit = telemetry._handler.emit

    def _blocking_emit(record: Any) -> None:
        entered_emit.set()
        release_emit.wait(timeout=5.0)
        orig_emit(record)

    monkeypatch.setattr(telemetry._handler, "emit", _blocking_emit)

    try:
        # 1st record is popped by the writer thread and blocks inside emit().
        telemetry.record(
            tool="inspect",
            mode="read",
            wait_ms=0.0,
            run_ms=0.5,
            args={"seq": 0},
            result={"ok": True},
        )
        assert entered_emit.wait(timeout=2.0)

        # Enqueue more items than queue_maxsize; overflow must drop newest without blocking/raising.
        total_extra = 20
        t0 = time.monotonic()
        for seq in range(1, total_extra + 1):
            telemetry.record(
                tool="inspect",
                mode="read",
                wait_ms=0.0,
                run_ms=0.5,
                args={"seq": seq},
                result={"ok": True},
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.2, f"full-queue record() stalled: {elapsed:.3f}s"
        assert telemetry.dropped == total_extra - queue_maxsize

        release_emit.set()
        assert telemetry.flush(timeout=2.0) is True

        rows = [
            json.loads(line)
            for line in telemetry_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        # 1 in-flight + queue_maxsize queued = 5 written; the newest 16 were dropped.
        assert len(rows) == 1 + queue_maxsize
        assert [row["args"]["seq"] for row in rows] == list(range(1 + queue_maxsize))
        assert telemetry.dropped == total_extra - queue_maxsize
    finally:
        release_emit.set()
        telemetry.close()


def test_request_timing_scope_is_thread_safe_under_parallel_updates() -> None:
    import contextvars
    from ghidra_mcp.observability import (
        record_cache_hit,
        record_core_ms,
        record_enrich_ms,
        record_lock_wait_ms,
        record_sub_tool,
        start_timing_scope,
    )

    workers = 8
    iterations = 500
    with start_timing_scope() as scope:
        def _worker(worker_idx: int) -> None:
            for _ in range(iterations):
                record_lock_wait_ms(1.0)
                record_core_ms(2.0)
                record_enrich_ms(0.5)
                record_sub_tool(f"tool_{worker_idx}")
                record_cache_hit(True)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(contextvars.copy_context().run, _worker, idx)
                for idx in range(workers)
            ]
            for fut in futures:
                fut.result(timeout=10.0)

        total = workers * iterations
        assert scope.lock_wait_ms == pytest.approx(total * 1.0)
        assert scope.core_ms == pytest.approx(total * 2.0)
        assert scope.enrich_ms == pytest.approx(total * 0.5)
        assert len(scope.sub_tools) == total
        assert scope.cache_hits == total
        assert scope.cache_hit is True
        timings = scope.to_timings_dict()
        assert timings["lock_wait_ms"] == pytest.approx(total * 1.0)
        assert timings["core_ms"] == pytest.approx(total * 2.0)
        assert timings["enrich_ms"] == pytest.approx(total * 0.5)


