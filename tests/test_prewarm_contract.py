"""PreWarmCoordinator、并行分析器包装与 service/runtime 装配契约测试。"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import analyzers
from ghidra_mcp.analyzers import AnalysisPlan
from ghidra_mcp.concurrency import ProgramLocks, WeightedAnalysisSemaphore
from ghidra_mcp.config import Settings
from ghidra_mcp.hardware import current_hardware_profile
from ghidra_mcp.prewarm import PreWarmCoordinator
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.service import create_service


def _wait_until(predicate: Any, *, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


def test_prewarm_deduplicates_active_tasks_and_allows_reschedule_after_done() -> None:
    gate = threading.Event()
    started = threading.Event()
    calls: list[str] = []

    coord = PreWarmCoordinator(max_workers=2)
    try:
        def task_a() -> str:
            started.set()
            gate.wait(timeout=2.0)
            calls.append("a")
            return "ok"

        assert coord.schedule("prog-1", [("index:functions", task_a)]) is True
        assert started.wait(timeout=2.0)

        # 同一 (program_id, task_name) 在途时应去重返回 False
        assert coord.schedule("prog-1", [("index:functions", task_a)]) is False
        stats_mid = coord.stats()
        assert stats_mid["in_flight"] == 1
        assert stats_mid["deduplicated"] == 1

        gate.set()
        _wait_until(lambda: coord.stats()["in_flight"] == 0)
        assert calls == ["a"]

        # 完成后允许再次调度
        assert coord.schedule("prog-1", [("index:functions", task_a)]) is True
        _wait_until(lambda: coord.stats()["completed"] == 2)
        assert calls == ["a", "a"]
    finally:
        coord.shutdown()


def test_prewarm_runs_tasks_in_parallel_with_named_threads() -> None:
    barrier = threading.Barrier(2, timeout=2.0)
    thread_names: list[str] = []
    lock = threading.Lock()

    coord = PreWarmCoordinator(max_workers=2)
    try:
        def worker_task() -> None:
            with lock:
                thread_names.append(threading.current_thread().name)
            barrier.wait()

        assert coord.schedule("prog-1", [("t1", worker_task), ("t2", worker_task)]) is True
        _wait_until(lambda: coord.stats()["completed"] == 2)
        assert len(thread_names) == 2
        assert all(name.startswith("ghidra-prewarm") for name in thread_names)
    finally:
        coord.shutdown()


def test_prewarm_isolates_failures_and_records_stats() -> None:
    coord = PreWarmCoordinator(max_workers=2)
    try:
        def bad_task() -> None:
            raise RuntimeError("boom")

        def good_task() -> str:
            return "ok"

        assert coord.schedule("prog-1", [("bad", bad_task), ("good", good_task)]) is True
        _wait_until(lambda: coord.stats()["in_flight"] == 0)

        stats = coord.stats()
        assert stats["scheduled"] == 2
        assert stats["completed"] == 1
        assert stats["failed"] == 1
        durations = stats["last_durations_ms"]
        assert isinstance(durations, dict)
        assert "bad" in durations and "good" in durations
        assert durations["bad"] >= 0.0 and durations["good"] >= 0.0
    finally:
        coord.shutdown()


def test_prewarm_respects_program_locks_read_phase() -> None:
    locks = ProgramLocks()
    ran = threading.Event()
    coord = PreWarmCoordinator(max_workers=1, program_locks=locks)
    try:
        with locks.hold("prog-1"):
            assert coord.schedule("prog-1", [("mirror", ran.set)]) is True
            time.sleep(0.05)
            assert not ran.is_set()
        assert ran.wait(timeout=2.0)
        _wait_until(lambda: coord.stats()["completed"] == 1)
    finally:
        coord.shutdown()


def test_prewarm_cancel_and_shutdown_cancel_pending_futures() -> None:
    blocker = threading.Event()
    started = threading.Event()
    ran_second = threading.Event()

    coord = PreWarmCoordinator(max_workers=1)
    try:
        def first_task() -> None:
            started.set()
            blocker.wait(timeout=2.0)

        def second_task() -> None:
            ran_second.set()

        assert coord.schedule("prog-1", [("first", first_task), ("second", second_task)]) is True
        assert started.wait(timeout=2.0)

        coord.cancel("prog-1")
        blocker.set()
        _wait_until(lambda: coord.stats()["in_flight"] == 0)

        assert not ran_second.is_set()
        assert coord.stats()["cancelled"] >= 1
    finally:
        coord.shutdown()

    assert coord.stats()["shutdown"] is True
    assert coord.schedule("prog-1", [("after", lambda: None)]) is False
    # 幂等关闭
    coord.shutdown()


def test_parallel_analyzer_wrappers_and_tail_call_overload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 不可用时安全返回 None
    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: None)
    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: None)
    assert analyzers.run_parallel_const_refs(object(), "a", "b", "c", 4, object()) is None
    assert analyzers.run_parallel_objc_resolver(object(), 4, object()) is None

    # 可用时正确转发并解析计数
    recorded: dict[str, Any] = {}

    class _FakeConstRefEngine:
        @staticmethod
        def buildXrefCache(
            program: Any,
            mirror_bin: str,
            mirror_meta: str,
            output_xrefs: str,
            threads: int,
            monitor: Any,
        ) -> list[int]:
            recorded["const_refs"] = (mirror_bin, mirror_meta, output_xrefs, threads)
            return [42, 128]

    class _FakeObjcResolver:
        @staticmethod
        def resolve(program: Any, threads: int, monitor: Any) -> list[int]:
            recorded["objc"] = threads
            return [15, 200]

    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: _FakeConstRefEngine)
    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: _FakeObjcResolver)

    assert analyzers.run_parallel_const_refs(
        object(), Path("/m.bin"), Path("/m.json"), Path("/x.bin"), 6, object()
    ) == {"unique_targets": 42, "total_edges": 128}
    assert recorded["const_refs"] == ("/m.bin", "/m.json", "/x.bin", 6)

    assert analyzers.run_parallel_objc_resolver(object(), 6, object()) == {
        "resolved_calls": 15,
        "scanned_functions": 200,
    }
    assert recorded["objc"] == 6

    # run_fast_tail_calls 优先 3 参数重载，回退 2 参数重载
    class _ThreeArgHelper:
        @staticmethod
        def applyFastTailCalls(program: Any, threads: int, monitor: Any) -> list[int]:
            recorded["tail_3"] = threads
            return [3, 99]

    class _TwoArgHelper:
        @staticmethod
        def applyFastTailCalls(program: Any, monitor: Any) -> list[int]:
            recorded["tail_2"] = True
            return [2, 50]

    monkeypatch.setattr(analyzers, "_fast_flow_helper", lambda: _ThreeArgHelper)
    assert analyzers.run_fast_tail_calls(object(), object(), threads=8) == {
        "marked": 3,
        "scanned": 99,
    }
    assert recorded["tail_3"] == 8

    monkeypatch.setattr(analyzers, "_fast_flow_helper", lambda: _TwoArgHelper)
    assert analyzers.run_fast_tail_calls(object(), object(), threads=8) == {
        "marked": 2,
        "scanned": 50,
    }
    assert recorded["tail_2"] is True


def _make_fake_install_dir(tmp_path: Path) -> Path:
    install_dir = tmp_path / "ghidra_12.2"
    (install_dir / "Ghidra").mkdir(parents=True)
    (install_dir / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )
    return install_dir


class _FakeOptions:
    def __init__(self, values: dict[str, Any] | None = None) -> None:
        self._values = dict(values or {})

    def getOptionNames(self) -> list[str]:
        return list(self._values)

    def getString(self, key: str, default: str | None) -> str | None:
        val = self._values.get(key)
        return default if val is None else str(val)

    def setString(self, key: str, value: str) -> None:
        self._values[key] = value

    def setBoolean(self, key: str, value: bool) -> None:
        self._values[key] = value


class _FakeProgram:
    def __init__(self, *, language_id: str = "AARCH64:LE:64:AppleSilicon", analyzed: bool = False) -> None:
        self._language_id = language_id
        self._options: dict[str, _FakeOptions] = {
            "ghidra-mcp": _FakeOptions({"analysis_profile": "fast"} if analyzed else {}),
            "Analyzers": _FakeOptions(),
        }

    def getLanguageID(self) -> str:
        return self._language_id

    def getOptions(self, name: str) -> _FakeOptions:
        return self._options.setdefault(name, _FakeOptions())

    def startTransaction(self, _desc: str) -> int:
        return 1

    def endTransaction(self, _tx: int, _commit: bool) -> None:
        return None

    def isChanged(self) -> bool:
        return False

    def save(self, _desc: str, _monitor: Any) -> None:
        return None


class _FakeMonitor:
    def isCancelled(self) -> bool:
        return False

    def cancel(self) -> None:
        return None


def _make_fake_pyghidra(program: _FakeProgram) -> Any:
    api = SimpleNamespace(getCurrentProgram=lambda: program)

    @contextmanager
    def _ctx(*_args: Any, **_kwargs: Any) -> Any:
        yield api

    return SimpleNamespace(
        start=lambda **_kwargs: object(),
        task_monitor=lambda *_args: _FakeMonitor(),
        analyze=lambda _prog, monitor=None: "ok",
        _program_context_factory=_ctx,
    )


def test_runtime_fast_analyze_invokes_tail_calls_const_refs_and_prewarm_hooks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x00\x01\x02\x03")
    program = _FakeProgram(language_id="AARCH64:LE:64:AppleSilicon", analyzed=False)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra(program))

    prewarmed: list[str] = []
    cancelled: list[str] = []
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        prewarm_hook=prewarmed.append,
        prewarm_cancel_hook=cancelled.append,
    )

    program_id = workspace.open(binary, analyze=False)
    # 未分析程序打开时不触发预热
    assert prewarmed == []

    xref_path = workspace.xref_cache_path(program_id)
    mirror_path = workspace.memory_mirror_path(program_id)
    assert xref_path is not None and xref_path.name.endswith(".mcp_xrefs.bin")
    assert mirror_path is not None
    assert xref_path in workspace.active_disk_cache_paths()

    # 准备内存镜像与元数据文件，验证 AARCH64 + fast 档位触发并行常量引用构建
    mirror_path.write_bytes(b"\x00" * 16)
    meta_path = Path(str(mirror_path).removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")
    meta_path.write_text("{}", encoding="utf-8")

    observed: dict[str, Any] = {}

    def _fake_tail_calls(_prog: Any, _mon: Any, *, threads: int = 1) -> dict[str, int]:
        observed["tail_threads"] = threads
        return {"marked": 1, "scanned": 10}

    def _fake_const_refs(
        _prog: Any,
        m_bin: Any,
        m_meta: Any,
        out_xrefs: Any,
        threads: int,
        _mon: Any,
    ) -> dict[str, int]:
        observed["const_refs"] = (Path(m_bin), Path(m_meta), Path(out_xrefs), threads)
        return {"unique_targets": 5, "total_edges": 9}

    monkeypatch.setattr(analyzers, "apply_plan", lambda _prog, _plan: None)
    monkeypatch.setattr(analyzers, "record_plan", lambda _prog, _plan: None)
    monkeypatch.setattr(analyzers, "run_fast_tail_calls", _fake_tail_calls)
    monkeypatch.setattr(analyzers, "run_parallel_const_refs", _fake_const_refs)

    workspace.analyze(program_id, plan=AnalysisPlan("fast", "fast"))

    expected_threads = current_hardware_profile().engine_threads
    assert observed["tail_threads"] == expected_threads
    assert observed["const_refs"] == (mirror_path, meta_path, xref_path, expected_threads)
    assert prewarmed == [program_id]

    workspace.close(program_id)
    assert cancelled == [program_id]


def test_runtime_open_already_analyzed_triggers_prewarm_hook(tmp_path: Path) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    binary = tmp_path / "analyzed.bin"
    binary.write_bytes(b"\xde\xad\xbe\xef")
    program = _FakeProgram(analyzed=True)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra(program))

    prewarmed: list[str] = []
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        prewarm_hook=prewarmed.append,
    )
    program_id = workspace.open(binary, analyze=False)
    assert prewarmed == [program_id]
    workspace.close(program_id)


def test_create_service_wires_weight_semaphore_prewarm_and_health_stats(tmp_path: Path) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    settings = Settings(
        install_dir=install_dir,
        storage_root=tmp_path / "storage",
        auth_token="a" * 32,
        public_url="http://127.0.0.1:8000",
    )
    service = create_service(settings, pyghidra_module=_make_fake_pyghidra(_FakeProgram()))
    try:
        assert isinstance(service.analysis_jobs.weight_semaphore, WeightedAnalysisSemaphore)
        assert service.prewarm is not None
        assert service.prewarm.stats()["shutdown"] is False

        # 验证 /health?verbose=1 的 stats 提供器包含 prewarm 字段
        health_route = next(
            route
            for route in service.app._custom_starlette_routes
            if getattr(route, "path", None) == "/health"
        )
        closure = health_route.endpoint.__closure__ or ()
        stats_provider = next(
            cell.cell_contents
            for cell in closure
            if callable(cell.cell_contents)
            and getattr(cell.cell_contents, "__name__", "") == "_cache_and_plugin_stats"
        )
        payload = stats_provider()
        assert "prewarm" in payload
        assert payload["prewarm"]["max_workers"] >= 1
    finally:
        service.shutdown()

    assert service.prewarm is not None
    assert service.prewarm.stats()["shutdown"] is True
