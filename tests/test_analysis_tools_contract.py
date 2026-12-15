from dataclasses import dataclass
from pathlib import Path

import pytest

from ghidra_mcp.registry import ToolRegistry


@dataclass(frozen=True)
class FakeFunction:
    name: str
    entry: str

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> str:
        return self.entry

    def getCallingFunctions(self, monitor: object) -> set["FakeFunction"]:
        assert monitor is None
        return {FakeFunction("caller", "00400000")}

    def getCalledFunctions(self, monitor: object) -> set["FakeFunction"]:
        assert monitor is None
        return {FakeFunction("callee", "00400030")}

    def getBody(self) -> set[str]:
        return {"00400010", "00400012"}


@dataclass
class FakeInstruction:
    address: str
    flows: tuple[str, ...]
    fallthrough: str | None
    computed: bool = False
    call: bool = False

    def getAddress(self) -> str:
        return self.address

    def getFlows(self) -> tuple[str, ...]:
        return self.flows

    def getFallThrough(self) -> str | None:
        return self.fallthrough

    def getDefaultFlows(self) -> tuple[str, ...]:
        return () if self.computed else self.flows

    def getFlowType(self) -> object:
        return type(
            "FlowType",
            (),
            {
                "isCall": lambda _self: self.call,
                "isComputed": lambda _self: self.computed,
            },
        )()


class FakeListing:
    def getInstructions(self, body: set[str], forward: bool) -> list[FakeInstruction]:
        assert forward is True
        assert body == {"00400010", "00400012"}
        return [
            FakeInstruction("00400010", (), "00400012"),
            FakeInstruction("00400012", (), None),
        ]


class FakeProgram:
    def getListing(self) -> FakeListing:
        return FakeListing()


class FakeAPI:
    function = FakeFunction("worker", "00400010")

    def getCurrentProgram(self) -> FakeProgram:
        return FakeProgram()

    def toAddr(self, address: str) -> str | None:
        return address if address.startswith("0040") else None

    def getFunctionContaining(self, address: str) -> FakeFunction | None:
        return self.function if address in self.function.getBody() else None


class FakeWorkspace:
    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "program-1"
        return FakeAPI()

    def resolve_objc_messages(self, program_id: str, function: object, *, timeout_seconds: int):
        return False


class FakeDecompiledFunction:
    def getC(self) -> str:
        return "int worker(void) { return 7; }"


class FakeResults:
    def decompileCompleted(self) -> bool:
        return True

    def getDecompiledFunction(self) -> FakeDecompiledFunction:
        return FakeDecompiledFunction()


class FakeDecompiler:
    def __init__(self) -> None:
        self.disposed = False

    def openProgram(self, program: FakeProgram) -> bool:
        return True

    def decompileFunction(
        self, function: FakeFunction, timeout_seconds: int, monitor: object
    ) -> FakeResults:
        assert function.name == "worker"
        assert timeout_seconds == 30
        assert monitor is None
        return FakeResults()

    def getLastMessage(self) -> str:
        return ""

    def dispose(self) -> None:
        self.disposed = True


def test_analysis_tools_decompile_and_build_graphs(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.tools import analysis

    decompiler = FakeDecompiler()
    monkeypatch.setattr(analysis, "_new_decompiler", lambda: decompiler)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    assert list(tools) == ["decompile_function", "call_graph", "control_flow_graph"]
    assert tools["decompile_function"]("program-1", "00400010", 30) == {
        "name": "worker",
        "entry_point": "00400010",
        "c": "int worker(void) { return 7; }",
        "truncated": False,
        "objc_messages_resolved": False,
    }
    assert decompiler.disposed is True
    assert tools["call_graph"]("program-1", "00400010") == {
        "function": {"name": "worker", "entry_point": "00400010"},
        "callers": [{"name": "caller", "entry_point": "00400000"}],
        "callees": [{"name": "callee", "entry_point": "00400030"}],
        "callers_truncated": False,
        "callees_truncated": False,
    }


def test_analysis_outputs_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.tools import analysis

    registry = ToolRegistry()
    decompiler = FakeDecompiler()
    monkeypatch.setattr(analysis, "_new_decompiler", lambda: decompiler)
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    decompiled = tools["decompile_function"]("program-1", "00400010", 30, max_chars=10)
    assert decompiled == {
        "name": "worker",
        "entry_point": "00400010",
        "c": "int worker",
        "truncated": True,
        "objc_messages_resolved": False,
    }
    graph = tools["call_graph"]("program-1", "00400010", limit=1)
    assert len(graph["callers"]) <= 1
    assert len(graph["callees"]) <= 1
    assert tools["control_flow_graph"]("program-1", "00400010") == {
        "function": {"name": "worker", "entry_point": "00400010"},
        "nodes": ["00400010", "00400012"],
        "edges": [
            {
                "from": "00400010",
                "to": "00400012",
                "kind": "fallthrough",
                "provenance": "instruction_fallthrough",
                "confidence": "high",
            },
        ],
        "coverage": {"scope": "ghidra_function_body", "defined_instructions": 2},
        "incomplete": True,
        "incomplete_reasons": ["ghidra_function_body_only"],
    }


def test_decompile_default_truncates_conversation_sized_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    monkeypatch.setattr(FakeDecompiledFunction, "getC", lambda _self: "x" * 50_001)
    monkeypatch.setattr(analysis, "_new_decompiler", FakeDecompiler)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]

    result = tool("program-1", "00400010")

    assert len(result["c"]) == 50_000
    assert result["truncated"] is True


def test_control_flow_graph_rejects_at_bound_without_consuming_more(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    def guarded(_self, _body, _forward):
        for index in range(10_001):
            yield FakeInstruction(f"{0x400000 + index:x}", (), None)
        raise AssertionError("控制流读取越过拒绝阈值")

    monkeypatch.setattr(FakeListing, "getInstructions", guarded)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    with pytest.raises(RuntimeError, match="10000"):
        tools["control_flow_graph"]("program-1", "00400010")


def test_control_flow_graph_marks_non_default_flow_as_inferred(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    instruction = FakeInstruction("00400010", ("00400012", "00400014"), None)
    monkeypatch.setattr(
        instruction,
        "getDefaultFlows",
        lambda: ("00400012",),
    )
    monkeypatch.setattr(
        FakeListing,
        "getInstructions",
        lambda _self, _body, _forward: [
            instruction,
            FakeInstruction("00400012", (), None),
            FakeInstruction("00400014", (), None),
        ],
    )
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["control_flow_graph"]

    graph = tool("program-1", "00400010")

    assert graph["edges"] == [
        {
            "from": "00400010",
            "to": "00400012",
            "kind": "direct_flow",
            "provenance": "instruction_default_flow",
            "confidence": "high",
        },
        {
            "from": "00400010",
            "to": "00400014",
            "kind": "inferred_flow",
            "provenance": "ghidra_non_default_flow",
            "confidence": "inferred",
        },
    ]


def test_control_flow_graph_excludes_calls_and_closes_edges_within_function_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    instructions = [
        FakeInstruction("00400010", ("00400030", "00400012"), None, call=True),
        FakeInstruction("00400012", ("00400014",), None),
        FakeInstruction("00400014", (), None),
    ]
    monkeypatch.setattr(
        FakeListing,
        "getInstructions",
        lambda _self, _body, _forward: instructions,
    )
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["control_flow_graph"]

    graph = tool("program-1", "00400010")

    assert graph["edges"] == [
        {
            "from": "00400012",
            "to": "00400014",
            "kind": "direct_flow",
            "provenance": "instruction_default_flow",
            "confidence": "high",
        }
    ]
    assert all(edge["to"] in graph["nodes"] for edge in graph["edges"])


def test_decompile_function_respects_caller_timeout_for_objc_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    seen_timeouts: list[int] = []

    class RecordingWorkspace(FakeWorkspace):
        def resolve_objc_messages(self, program_id: str, function: object, *, timeout_seconds: int):
            seen_timeouts.append(timeout_seconds)
            return False

    class RecordingDecompiler(FakeDecompiler):
        def decompileFunction(
            self, function: FakeFunction, timeout_seconds: int, monitor: object
        ) -> FakeResults:
            seen_timeouts.append(timeout_seconds)
            return FakeResults()

    monkeypatch.setattr(analysis, "_new_decompiler", RecordingDecompiler)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, RecordingWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]

    tool("program-1", "00400010", timeout_seconds=5)

    assert seen_timeouts == [1, 5]


def test_decompile_function_skips_objc_resolution_when_resolve_objc_is_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    called = 0

    class RecordingWorkspace(FakeWorkspace):
        def resolve_objc_messages(self, program_id: str, function: object, *, timeout_seconds: int):
            nonlocal called
            called += 1
            return True

    monkeypatch.setattr(analysis, "_new_decompiler", FakeDecompiler)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, RecordingWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]

    result = tool("program-1", "00400010", timeout_seconds=30, resolve_objc=False)

    assert called == 0
    assert result["objc_messages_resolved"] is False


def test_workspace_objc_circuit_breaker_and_metadata_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    from contextlib import nullcontext
    from pathlib import Path

    from ghidra_mcp import analyzers
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    class DummyProgram:
        pass

    class DummyApi:
        def __init__(self, program: DummyProgram) -> None:
            self._program = program

        def getCurrentProgram(self) -> DummyProgram:
            return self._program

    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            self.resolve_calls = 0
            self.saved = 0

        def _resolve_objc_messages_status(
            self, program: object, function: object, *, timeout_seconds: int, persist=None
        ) -> tuple[bool, bool]:
            self.resolve_calls += 1
            return False, True

        def save(self, api: object) -> None:
            self.saved += 1

    runtime = DummyRuntime()
    workspace = ProgramWorkspace(runtime)
    program = DummyProgram()
    api = DummyApi(program)
    workspace._programs["p1"] = _ProgramRecord(
        path=Path("/tmp/a"),
        context=nullcontext(api),
        api=api,
        project_key=("k", ""),
        source={},
    )
    monkeypatch.setattr(analyzers, "objc_messages_resolved_for", lambda _p, _f: False)

    # First call fails/times out -> circuit breaker trips; second call skips runtime completely.
    assert workspace.resolve_objc_messages("p1", object(), timeout_seconds=5) is False
    assert workspace.resolve_objc_messages("p1", object(), timeout_seconds=5) is False
    assert runtime.resolve_calls == 1

    # Metadata cache loads once, ignores caller close(), and closes underlying on workspace.close().
    closed = 0
    loaded = 0

    class DummyMeta:
        def getClasses(self) -> list[str]:
            return ["A"]

        def close(self) -> None:
            nonlocal closed
            closed += 1

    def loader(_prog: object) -> DummyMeta:
        nonlocal loaded
        loaded += 1
        return DummyMeta()

    m1 = workspace.cached_objc_metadata(program, loader)
    m1.close()
    m2 = workspace.cached_objc_metadata(program, loader)
    assert loaded == 1
    assert closed == 0
    assert m2.getClasses() == ["A"]

    workspace.close("p1")
    assert closed == 1


def test_workspace_needs_objc_resolve_tracks_state_and_circuit_breaker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import nullcontext
    from pathlib import Path

    from ghidra_mcp import analyzers
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    class DummyProgram:
        pass

    class DummyApi:
        def __init__(self, program: DummyProgram) -> None:
            self._program = program

        def getCurrentProgram(self) -> DummyProgram:
            return self._program

    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            pass

    workspace = ProgramWorkspace(DummyRuntime())
    program = DummyProgram()
    api = DummyApi(program)
    workspace._programs["p1"] = _ProgramRecord(
        path=Path("/tmp/a"),
        context=nullcontext(api),
        api=api,
        project_key=("k", ""),
        source={},
    )
    workspace._objc_pending_programs.add("p1")

    # needs_objc_resolve must NEVER touch Ghidra DB / analyzers.read_state before ProgramLocks.
    def _forbid_db(_p: object) -> dict[str, str]:
        raise AssertionError("needs_objc_resolve must not access Ghidra DB")

    monkeypatch.setattr(analyzers, "read_state", _forbid_db)

    assert workspace.needs_objc_resolve("unknown") is False
    assert workspace.needs_objc_resolve("p1") is True
    assert workspace.needs_objc_resolve("p1", "00400010") is True

    # Marking a normalized entry resolved skips write lock for that function only.
    workspace._objc_resolved_entries["p1"] = {"400010"}
    assert workspace.needs_objc_resolve("p1", "00400010") is False
    assert workspace.needs_objc_resolve("p1", "0x400010") is False
    assert workspace.needs_objc_resolve("p1", "0x00400020") is True

    # Circuit breaker disables write lock for all addresses in the program.
    workspace._objc_resolve_skipped.add("p1")
    assert workspace.needs_objc_resolve("p1", "0x00400020") is False

    workspace._objc_resolve_skipped.clear()
    workspace._objc_pending_programs.discard("p1")
    assert workspace.needs_objc_resolve("p1", "0x00400020") is False


def test_resolve_objc_messages_preserves_caches_and_pops_only_target_decompile(
    tmp_path: Path,
) -> None:
    from contextlib import nullcontext

    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    class DummyProgram:
        pass

    class DummyApi:
        def __init__(self, program: DummyProgram) -> None:
            self._program = program

        def getCurrentProgram(self) -> DummyProgram:
            return self._program

    class DummyDecompiler:
        def __init__(self) -> None:
            self.disposed = False

        def dispose(self) -> None:
            self.disposed = True

    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            self.saved = 0

        def _resolve_objc_messages_status(
            self, program: object, function: object, *, timeout_seconds: int, persist=None
        ) -> tuple[bool, bool]:
            if callable(persist):
                persist()
            return True, False

        def save(self, api: object) -> None:
            self.saved += 1

    runtime = DummyRuntime()
    workspace = ProgramWorkspace(runtime, project_location=tmp_path)
    program = DummyProgram()
    api = DummyApi(program)
    workspace._programs["p1"] = _ProgramRecord(
        path=tmp_path / "a.bin",
        context=nullcontext(api),
        api=api,
        project_key=(str(tmp_path), "proj1"),
        source={},
    )
    workspace._objc_pending_programs.add("p1")

    # Seed all caches: GlobalDecompilerPool, decompile cache for 2 functions, sqlite index, mmap bin.
    decomp = DummyDecompiler()
    assert workspace.checkin_decompiler("p1", None, decomp) is True
    workspace._artifact_cache.put(("p1", "decompile:00400010:None:0"), "old_target_c")
    workspace._artifact_cache.put(("p1", "decompile:00400020:None:1"), "other_func_c")
    idx_path = tmp_path / "proj1.mcp_index.sqlite3"
    mem_path = tmp_path / "proj1.mcp_mem.bin"
    idx_path.write_bytes(b"sqlite")
    mem_path.write_bytes(b"mmap")

    target_fn = FakeFunction("target", "00400010")
    assert workspace.resolve_objc_messages("p1", target_fn, timeout_seconds=10) is True

    assert runtime.saved == 1
    assert decomp.disposed is False
    assert idx_path.is_file()
    assert mem_path.is_file()
    assert ("p1", "decompile:00400010:None:0") not in workspace._artifact_cache
    assert ("p1", "decompile:00400020:None:1") in workspace._artifact_cache
    assert workspace.needs_objc_resolve("p1", "0x400010") is False
    assert workspace.needs_objc_resolve("p1", "0x400020") is True


def test_runtime_analyze_hooks_fast_flow_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers
    from ghidra_mcp.analyzers import AnalysisPlan
    from ghidra_mcp.runtime import GhidraRuntime

    events: list[str] = []

    class DummyMonitor:
        def isCancelled(self) -> bool:
            return False

        def cancel(self) -> None:
            pass

    class DummyPyGhidra:
        def task_monitor(self, _timeout: int = 0) -> DummyMonitor:
            return DummyMonitor()

        def analyze(self, _program: object, *, monitor: object) -> str:
            events.append("pyghidra.analyze")
            return "ok"

    runtime = GhidraRuntime(tmp_path, pyghidra_module=DummyPyGhidra())
    runtime._launcher = object()

    monkeypatch.setattr(analyzers, "apply_plan", lambda _p, _plan: events.append("apply_plan"))
    monkeypatch.setattr(analyzers, "record_plan", lambda _p, _plan: events.append("record_plan"))
    monkeypatch.setattr(
        analyzers,
        "run_fast_premark_noreturn",
        lambda _p, _m: events.append("premark_noreturn"),
        raising=False,
    )
    monkeypatch.setattr(
        analyzers,
        "run_fast_tail_calls",
        lambda _p, _m: events.append("tail_calls"),
        raising=False,
    )

    fast_plan = AnalysisPlan("fast", "fast", ())
    runtime.analyze(object(), plan=fast_plan)
    assert events == [
        "apply_plan",
        "premark_noreturn",
        "pyghidra.analyze",
        "tail_calls",
        "record_plan",
    ]

    events.clear()
    full_plan = AnalysisPlan("full", "full", ())
    runtime.analyze(object(), plan=full_plan)
    assert events == [
        "apply_plan",
        "premark_noreturn",
        "pyghidra.analyze",
        "record_plan",
    ]


def test_decompile_function_max_instructions_options_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis
    from ghidra_mcp.tools.navigation import ToolInputError

    events: list[tuple[str, object]] = []

    class FakeOptions:
        def setMaxInstructions(self, value: int) -> None:
            events.append(("setMaxInstructions", value))

    class OptionsDecompiler(FakeDecompiler):
        def setOptions(self, opts: object) -> None:
            events.append(("setOptions", type(opts).__name__))

        def openProgram(self, program: FakeProgram) -> bool:
            events.append(("openProgram", True))
            return True

    monkeypatch.setattr(analysis, "_new_decompiler", OptionsDecompiler)
    monkeypatch.setattr(analysis, "_new_decompile_options", FakeOptions)
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]

    result = tool("program-1", "00400010", max_instructions=250_000)
    assert result["name"] == "worker"
    assert events == [
        ("setMaxInstructions", 250_000),
        ("setOptions", "FakeOptions"),
        ("openProgram", True),
    ]

    with pytest.raises(ToolInputError, match="max_instructions"):
        tool("program-1", "00400010", max_instructions=999)
    with pytest.raises(ToolInputError, match="max_instructions"):
        tool("program-1", "00400010", max_instructions=10_000_001)

    # Gracefully skips when fake decompiler lacks setOptions or ghidra module is unavailable.
    monkeypatch.setattr(analysis, "_new_decompiler", FakeDecompiler)
    assert tool("program-1", "00400010", max_instructions=50_000)["name"] == "worker"

    monkeypatch.setattr(analysis, "_new_decompiler", OptionsDecompiler)
    monkeypatch.setattr(
        analysis,
        "_new_decompile_options",
        lambda: (_ for _ in ()).throw(ImportError("no ghidra")),
    )
    assert tool("program-1", "00400010", max_instructions=50_000)["name"] == "worker"


def test_p0_post_analysis_runs_when_pyghidra_cancels_monitor_and_uses_scan_threads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from ghidra_mcp import analyzers, runtime as runtime_mod
    from ghidra_mcp.analyzers import AnalysisPlan
    from ghidra_mcp.runtime import GhidraRuntime

    monitors_created: list[object] = []
    published_monitors: list[object] = []
    seen_tail: list[tuple[bool, int]] = []
    seen_xrefs: list[tuple[bool, int]] = []
    seen_objc: list[tuple[bool, int]] = []

    class DummyMonitor:
        def __init__(self, timeout: int) -> None:
            self.timeout = timeout
            self.cancelled = False

        def isCancelled(self) -> bool:
            return self.cancelled

        def cancel(self) -> None:
            self.cancelled = True

    class DummyPyGhidra:
        def task_monitor(self, timeout: int = 0) -> DummyMonitor:
            m = DummyMonitor(timeout)
            monitors_created.append(m)
            return m

        def analyze(self, _program: object, *, monitor: DummyMonitor) -> str:
            # PyGhidra 3.2.0 cancels the analyze monitor on normal completion.
            monitor.cancel()
            return "ok"

    class Arm64MachoProgram:
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:AppleSilicon"

        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tid: int, _commit: bool) -> None:
            pass

    rt = GhidraRuntime(tmp_path, pyghidra_module=DummyPyGhidra())
    rt._launcher = object()

    monkeypatch.setattr(
        runtime_mod,
        "current_hardware_profile",
        lambda: SimpleNamespace(engine_threads=32, scan_threads=6),
    )
    monkeypatch.setattr(analyzers, "apply_plan", lambda _p, _plan: None)
    monkeypatch.setattr(analyzers, "record_plan", lambda _p, _plan: None)
    monkeypatch.setattr(analyzers, "read_state", lambda _p: {"objc_messages": analyzers.OBJC_PENDING})
    monkeypatch.setattr(analyzers, "mark_objc_messages_resolved", lambda _p: None)
    monkeypatch.setattr(analyzers, "run_fast_premark_noreturn", lambda _p, _m: 0)
    monkeypatch.setattr(
        analyzers,
        "run_fast_tail_calls",
        lambda _p, m, *, threads=1: seen_tail.append((m.isCancelled(), threads)) or {"marked": 1, "scanned": 2},
    )
    monkeypatch.setattr(
        rt,
        "_maybe_build_parallel_const_refs",
        lambda _p, m, *, threads, mirror_bin_path, xref_cache_path: seen_xrefs.append(
            (m.isCancelled(), threads)
        ),
    )
    monkeypatch.setattr(
        analyzers,
        "run_parallel_objc_resolver",
        lambda _p, threads, m: (
            seen_objc.append((m.isCancelled(), threads))
            or {"resolved_calls": 3, "scanned_functions": 10, "applicable": True}
        ),
    )

    for profile in ("fast", "turbo"):
        monitors_created.clear()
        published_monitors.clear()
        seen_tail.clear()
        seen_xrefs.clear()
        seen_objc.clear()
        plan = AnalysisPlan(profile, profile, ())
        rt.analyze(
            Arm64MachoProgram(),
            plan=plan,
            publish_monitor=published_monitors.append,
            cancel_requested=lambda: False,
        )
        assert seen_tail == [(False, 6)]
        assert seen_xrefs == [(False, 6)]
        assert seen_objc == [(False, 6)]
        assert len(monitors_created) == 4  # analyze + tail + xrefs + objc
        assert len(published_monitors) == 4
        # Every phase monitor is cleaned up in finally.
        assert all(m.isCancelled() for m in monitors_created)

    # When cancel_requested() is True, post-analysis hooks must NOT run.
    seen_tail.clear()
    seen_xrefs.clear()
    seen_objc.clear()
    cancelled = {"flag": False}

    class CancellingPyGhidra(DummyPyGhidra):
        def analyze(self, _program: object, *, monitor: DummyMonitor) -> str:
            cancelled["flag"] = True
            monitor.cancel()
            return "cancelled"

    rt_cancel = GhidraRuntime(tmp_path, pyghidra_module=CancellingPyGhidra())
    rt_cancel._launcher = object()
    with pytest.raises(runtime_mod.AnalysisCancelled):
        rt_cancel.analyze(
            Arm64MachoProgram(),
            plan=AnalysisPlan("fast", "fast", ()),
            cancel_requested=lambda: cancelled["flag"],
        )
    assert seen_tail == []
    assert seen_xrefs == []
    assert seen_objc == []


def test_p1_turbo_profile_fallback_covers_and_giant_code_disables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from ghidra_mcp import analyzers
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
    from ghidra_mcp.analyzers import (
        APPLY_DATA_ARCHIVES_ANALYZER,
        CONDENSE_FILLER_BYTES_ANALYZER,
        EMBEDDED_MEDIA_ANALYZER,
        REFERENCE_ANALYZER,
        ProgramTraits,
    )
    from ghidra_mcp.tools.operations import register_operation_tools

    arm64_macho = ProgramTraits("macho", 10 * 1024 * 1024, "AARCH64:LE:64:AppleSilicon")
    giant_arm64_macho = ProgramTraits("macho", 60 * 1024 * 1024, "AARCH64:LE:64:AppleSilicon")
    be_arm64_macho = ProgramTraits("macho", 10 * 1024 * 1024, "AARCH64:BE:64:v8A")
    x86_pe = ProgramTraits("pe", 10 * 1024 * 1024, "x86:LE:64:default")

    # Helpers available -> turbo stays turbo and disables Reference.
    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: object())
    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: object())
    monkeypatch.setattr(analyzers, "_fast_flow_helper", lambda: object())

    turbo_plan = analyzers.plan_for_profile("turbo", None, None, traits=arm64_macho)
    assert turbo_plan.profile == "turbo"
    assert turbo_plan.label == "turbo"
    assert dict(turbo_plan.analyzers)[REFERENCE_ANALYZER] is False

    giant_turbo = analyzers.plan_for_profile("turbo", None, None, traits=giant_arm64_macho)
    assert giant_turbo.profile == "turbo"
    for extra in (EMBEDDED_MEDIA_ANALYZER, APPLY_DATA_ARCHIVES_ANALYZER, CONDENSE_FILLER_BYTES_ANALYZER):
        assert dict(giant_turbo.analyzers)[extra] is False

    # Unsupported architecture / format -> transparent fallback to fast.
    be_plan = analyzers.plan_for_profile("turbo", None, None, traits=be_arm64_macho)
    assert be_plan.profile == "fast"
    assert be_plan.label == "fast"
    assert REFERENCE_ANALYZER not in dict(be_plan.analyzers)

    pe_plan = analyzers.plan_for_profile("turbo", None, None, traits=x86_pe)
    assert pe_plan.profile == "fast"
    assert pe_plan.label == "fast"

    # Missing helper -> transparent fallback to fast.
    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: None)
    fallback_plan = analyzers.plan_for_profile("turbo", None, None, traits=arm64_macho)
    assert fallback_plan.profile == "fast"
    assert fallback_plan.label == "fast"
    assert REFERENCE_ANALYZER not in dict(fallback_plan.analyzers)

    # covers() respects full > fast > turbo, partial, and overrides.
    assert analyzers.covers("full", "full")
    assert analyzers.covers("full", "fast")
    assert analyzers.covers("full", "turbo")
    assert analyzers.covers("fast", "fast")
    assert analyzers.covers("fast", "turbo")
    assert not analyzers.covers("fast", "full")
    assert analyzers.covers("turbo", "turbo")
    assert not analyzers.covers("turbo", "fast")
    assert not analyzers.covers("turbo", "full")
    assert analyzers.covers("fast+overrides", "fast")
    assert analyzers.covers("turbo+overrides", "turbo")
    assert not analyzers.covers("full+overrides", "fast")
    assert not analyzers.covers("fast+overrides", "turbo")
    assert not analyzers.covers("turbo+partial", "turbo")

    # analysis_start passes available analyzers (or None) so giant-code disables apply.
    class GiantBlock:
        def isInitialized(self) -> bool:
            return True

        def isExecute(self) -> bool:
            return True

        def getSize(self) -> int:
            return 60 * 1024 * 1024

    class GiantProgram:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:AppleSilicon"

        def getMemory(self) -> object:
            return SimpleNamespace(getBlocks=lambda: [GiantBlock()])

    class GiantWorkspace:
        def contains(self, pid: str) -> bool:
            return pid == "p-giant"

        def get(self, _pid: str) -> object:
            return SimpleNamespace(getCurrentProgram=lambda: GiantProgram())

        def analyzer_names(self, _pid: str) -> list[str]:
            return [EMBEDDED_MEDIA_ANALYZER, APPLY_DATA_ARCHIVES_ANALYZER, CONDENSE_FILLER_BYTES_ANALYZER]

    manager = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs.sqlite3"), GiantWorkspace())
    registry = ToolRegistry(max_default_tools=None)
    register_operation_tools(registry, GiantWorkspace(), manager, lambda _jid: None)
    start_tool = {t.name: t.handler for t in registry.enabled_tools()}["analysis_start"]
    job = start_tool("p-giant", "fast")
    submitted_plan = manager._plans[str(job["analysis_job_id"])]
    plan_map = dict(submitted_plan.analyzers)
    assert plan_map[EMBEDDED_MEDIA_ANALYZER] is False
    assert plan_map[APPLY_DATA_ARCHIVES_ANALYZER] is False
    assert plan_map[CONDENSE_FILLER_BYTES_ANALYZER] is False


def test_p0_decompile_never_escalates_write_lock_for_pending_objc_and_skips_on_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    resolve_calls = 0

    class PendingObjcWorkspace(FakeWorkspace):
        def __init__(self) -> None:
            self.need_seed = False
            self.pending_objc = True

        def needs_seed_materialization(
            self, _program_id: str, _address: str | None = None
        ) -> bool:
            return self.need_seed

        def needs_objc_resolve(self, _program_id: str, _address: str | None = None) -> bool:
            return self.pending_objc

        def resolve_objc_messages(self, program_id: str, function: object, *, timeout_seconds: int):
            nonlocal resolve_calls
            resolve_calls += 1
            return True

    monkeypatch.setattr(analysis, "_new_decompiler", FakeDecompiler)
    ws = PendingObjcWorkspace()
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, ws)
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]
    requires_write_lock = getattr(tool, "_requires_write_lock")

    # Pending ObjC MUST NOT escalate to write lock.
    assert requires_write_lock({"program_id": "program-1", "address": "00400010", "resolve_objc": True}) is False
    # Seed materialization STILL escalates to write lock.
    ws.need_seed = True
    assert requires_write_lock({"program_id": "program-1", "address": "00400010", "resolve_objc": True}) is True
    ws.need_seed = False

    # While pending, decompile_function skips resolve_objc_messages so it stays read-only.
    res = tool("program-1", "00400010", timeout_seconds=30, resolve_objc=True)
    assert resolve_calls == 0
    assert res["objc_messages_resolved"] is False

    # Once already resolved (needs_objc_resolve=False), resolve_objc_messages runs read-only.
    ws.pending_objc = False
    res2 = tool("program-1", "00400010", timeout_seconds=30, resolve_objc=True)
    assert resolve_calls == 1
    assert res2["objc_messages_resolved"] is True


def test_p1_flush_decompilers_uses_return_idle_without_stealing_in_use_slot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import nullcontext
    from types import SimpleNamespace

    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    monkeypatch.setenv("GHIDRA_MCP_DECOMPILER_POOL_MAX", "4")

    class DummyDecompiler:
        def __init__(self) -> None:
            self.flushed = 0
            self.disposed = 0

        def flushCache(self) -> None:
            self.flushed += 1

        def dispose(self) -> None:
            self.disposed += 1

    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            pass

    ws = ProgramWorkspace(DummyRuntime(), project_location=tmp_path)
    ws._programs["p1"] = _ProgramRecord(
        path=tmp_path / "p1.bin",
        context=nullcontext(None),
        api=SimpleNamespace(getCurrentProgram=lambda: None),
        project_key=(str(tmp_path), "p1"),
        source={},
    )
    ws._programs["p2"] = _ProgramRecord(
        path=tmp_path / "p2.bin",
        context=nullcontext(None),
        api=SimpleNamespace(getCurrentProgram=lambda: None),
        project_key=(str(tmp_path), "p2"),
        source={},
    )
    try:
        # Checkout + checkin an idle decompiler for p1.
        assert ws.checkout_decompiler("p1", None) is None
        d1 = DummyDecompiler()
        assert ws.checkin_decompiler("p1", None, d1) is True

        # Checkout an active decompiler slot for p2 (in_use becomes 1).
        assert ws.checkout_decompiler("p2", None) is None
        assert ws._decompiler_pool.stats()["in_use"] == 1
        assert ws._decompiler_pool.stats()["idle"] == 1

        # Flushing p1's idle decompiler MUST NOT decrement p2's in_use slot.
        ws._flush_decompilers("p1")
        assert d1.flushed == 1
        assert d1.disposed == 0
        assert ws._decompiler_pool.stats()["in_use"] == 1
        assert ws._decompiler_pool.stats()["idle"] == 1
    finally:
        ws._decompiler_pool.dispose_all()


def test_p1_centralized_generation_bump_xref_invalidation_and_close_hook(
    tmp_path: Path,
) -> None:
    from contextlib import nullcontext
    from types import SimpleNamespace

    from ghidra_mcp import search_index
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    closed_ids: list[str] = []

    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            self.analyzed = 0

        def analyze(self, _program: object, **_kwargs: object) -> None:
            self.analyzed += 1

        def save(self, _api: object) -> None:
            pass

    ws = ProgramWorkspace(DummyRuntime(), project_location=tmp_path)
    ws.set_close_hook(closed_ids.append)
    api = SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace(isChanged=lambda: False))
    ws._programs["p-gen"] = _ProgramRecord(
        path=tmp_path / "p.bin",
        context=nullcontext(api),
        api=api,
        project_key=(str(tmp_path), "proj_gen"),
        source={},
    )
    xref_path = ws.xref_cache_path("p-gen")
    assert xref_path is not None
    xref_path.write_bytes(b"stale-xrefs")

    gen0 = search_index.get_program_generation("p-gen")
    ws.invalidate_search_index("p-gen")
    gen1 = search_index.get_program_generation("p-gen")
    assert gen1 == gen0 + 1

    ws.analyze("p-gen")
    gen2 = search_index.get_program_generation("p-gen")
    assert gen2 == gen1 + 1
    assert not xref_path.exists()

    ws.close("p-gen")
    assert closed_ids == ["p-gen"]


def test_p1_triage_enricher_preserves_cached_semantics_on_all_paths() -> None:
    from types import SimpleNamespace

    from ghidra_mcp.triage_enrichers import enrich_decompile_outline
    from ghidra_mcp.triage_plugin import TriagePlugin, TriagePluginConfig

    plugin = TriagePlugin(TriagePluginConfig(enabled=True, api_key="test-key"))
    plugin.semantic_cache.put("p1", "0x401000", {"confidence": 0.9, "is_noise": False})
    expected_tag = {"confidence": 0.9, "is_noise": False}

    # Path 1: < 2 blocks -> returns base_result with cached_semantics preserved.
    raw_short = {"entry_point": "0x401000", "c": "int f() { return 1; }", "truncated": False}
    out_short = enrich_decompile_outline(plugin, "p1", raw_short, triage=True)
    assert out_short["cached_semantics"] == expected_tag

    # Path 2: evaluate_fast succeeds -> out preserves cached_semantics alongside triage_outline.
    long_code = "\n".join(f"if (x == {i}) {{ do_work({i}); }}" for i in range(10))
    raw_long = {"entry_point": "0x401000", "c": long_code, "truncated": True}
    plugin.evaluate_fast = lambda _ctx, qs: SimpleNamespace(  # type: ignore[method-assign]
        answers={k: {"score": 0.8, "confidence": 0.9} for k in qs},
        input_tokens=10,
        output_tokens=5,
        requests_made=1,
    )
    out_ok = enrich_decompile_outline(plugin, "p1", raw_long, triage=True)
    assert out_ok["cached_semantics"] == expected_tag
    assert "triage_outline" in out_ok

    # Path 3: evaluate_fast raises -> fail-open still preserves cached_semantics.
    def _boom(_ctx: object, _qs: object) -> object:
        raise RuntimeError("boom")

    plugin.evaluate_fast = _boom  # type: ignore[method-assign]
    out_err = enrich_decompile_outline(plugin, "p1", raw_long, triage=True)
    assert out_err["cached_semantics"] == expected_tag


def test_p1_analysis_job_flush_failure_transitions_to_failed_not_zombie(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager

    class FailingFlushWorkspace:
        runtime = None

        def contains(self, pid: str) -> bool:
            return pid == "p1"

        def flush_pending_saves(self, _pid: str) -> int:
            raise OSError("save failed before analysis")

    journal = AnalysisJobJournal(tmp_path / "zombie.sqlite3")
    manager = AnalysisJobManager(journal, FailingFlushWorkspace())
    job = manager.create("p1")
    job_id = str(job["analysis_job_id"])

    manager._run_holding_program(job_id, "p1")

    final = journal.get(job_id)
    assert final is not None
    assert final["status"] == "failed"
    assert final["error"] == "persistence_failed"
    assert "save failed before analysis" in str(final["log_tail"] or "")
    assert manager.active_job_for("p1") is None


def test_p1_objc_parallel_resolver_never_overclaims_empty_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import analyzers
    from ghidra_mcp.runtime import GhidraRuntime

    marked: list[bool] = []

    class DummyMonitor:
        def isCancelled(self) -> bool:
            return False

        def cancel(self) -> None:
            pass

    class DummyPyGhidra:
        def task_monitor(self, _timeout: int = 0) -> DummyMonitor:
            return DummyMonitor()

    class DummyProgram:
        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tid: int, _commit: bool) -> None:
            pass

    rt = GhidraRuntime(tmp_path, pyghidra_module=DummyPyGhidra())
    rt._launcher = object()
    monkeypatch.setattr(analyzers, "mark_objc_messages_resolved", lambda _p: marked.append(True))

    # Empty {0, 0} -> must NOT mark resolved.
    monkeypatch.setattr(
        analyzers,
        "run_parallel_objc_resolver",
        lambda _p, _t, _m: {"resolved_calls": 0, "scanned_functions": 0},
    )
    assert rt._maybe_run_parallel_objc_resolver(DummyProgram(), threads=4) is False
    assert marked == []

    # applicable=True with scanned_functions=0 -> must NOT mark resolved.
    monkeypatch.setattr(
        analyzers,
        "run_parallel_objc_resolver",
        lambda _p, _t, _m: {"resolved_calls": 0, "scanned_functions": 0, "applicable": True},
    )
    assert rt._maybe_run_parallel_objc_resolver(DummyProgram(), threads=4) is False
    assert marked == []

    # applicable=False with scanned_functions=0 -> confirmed non-ObjC, mark resolved.
    monkeypatch.setattr(
        analyzers,
        "run_parallel_objc_resolver",
        lambda _p, _t, _m: {"resolved_calls": 0, "scanned_functions": 0, "applicable": False},
    )
    assert rt._maybe_run_parallel_objc_resolver(DummyProgram(), threads=4) is True
    assert len(marked) == 1

    # scanned_functions > 0 -> real coverage, mark resolved.
    monkeypatch.setattr(
        analyzers,
        "run_parallel_objc_resolver",
        lambda _p, _t, _m: {"resolved_calls": 0, "scanned_functions": 12, "applicable": True},
    )
    assert rt._maybe_run_parallel_objc_resolver(DummyProgram(), threads=4) is True
    assert len(marked) == 2

    # run_parallel_objc_resolver prefers resolveWithStats over legacy resolve.
    monkeypatch.undo()

    class FakeResolver:
        @staticmethod
        def resolveWithStats(_p: object, _t: int, _m: object) -> dict[str, object]:
            return {
                "resolved_calls": 5,
                "scanned_functions": 20,
                "applicable": True,
                "skipped_large_functions": 1,
            }

        @staticmethod
        def resolve(_p: object, _t: int, _m: object) -> list[int]:
            raise AssertionError("should prefer resolveWithStats")

    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: FakeResolver)
    assert analyzers.run_parallel_objc_resolver(DummyProgram(), 4, DummyMonitor()) == {
        "resolved_calls": 5,
        "scanned_functions": 20,
        "applicable": True,
        "skipped_large_functions": 1,
    }


def test_p2_unsigned_bytes_buffer_protocol_and_short_read_validation() -> None:
    from array import array

    from ghidra_mcp.runtime import _ValidatingBytesAdapter, _unsigned_bytes

    signed = array("b", [-1, 0, 127, -128])
    assert _unsigned_bytes(signed) == b"\xff\x00\x7f\x80"
    assert _unsigned_bytes(memoryview(signed)) == b"\xff\x00\x7f\x80"
    assert _unsigned_bytes([-1, 1, 255]) == b"\xff\x01\xff"

    class ShortReader:
        def getBytes(self, _addr: object, _length: int) -> bytes:
            return b"\x01\x02"

    adapter = _ValidatingBytesAdapter(ShortReader())
    assert adapter.getBytes("0x1000", 2) == b"\x01\x02"
    with pytest.raises(RuntimeError, match="Short memory read"):
        adapter.getBytes("0x1000", 4)


def test_decompiled_passes_bounded_timeout_to_checkout_decompiler(tmp_path: Path) -> None:
    from contextlib import nullcontext
    from types import SimpleNamespace

    from ghidra_mcp.cache_policy import GlobalDecompilerPool
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord
    from ghidra_mcp.tools.analysis import decompiled

    seen_timeouts: list[float] = []

    class DummyResult:
        def decompileCompleted(self) -> bool:
            return True

    class DummyDecompiler:
        def decompileFunction(self, _fn: object, _timeout: int, _mon: object) -> DummyResult:
            return DummyResult()

        def dispose(self) -> None:
            pass

    class TimeoutAwareWorkspace:
        def checkout_decompiler(
            self,
            program_id: str,
            max_instructions: int | None = None,
            *,
            timeout: float | None = None,
        ) -> DummyDecompiler:
            assert timeout is not None
            seen_timeouts.append(timeout)
            return DummyDecompiler()

        def checkin_decompiler(
            self, _program_id: str, _max_instructions: int | None, _decompiler: object
        ) -> bool:
            return True

        def release_decompiler_slot(self, _decompiler: object = None) -> None:
            pass

    ws_aware = TimeoutAwareWorkspace()
    with decompiled(object(), object(), 120, workspace=ws_aware, program_id="p1") as res:
        assert res.decompileCompleted()
    with decompiled(object(), object(), 5, workspace=ws_aware, program_id="p1") as res:
        assert res.decompileCompleted()
    assert seen_timeouts == [30.0, 5.0]

    # Real ProgramWorkspace with an exhausted GlobalDecompilerPool must fail fast with TimeoutError
    # instead of blocking indefinitely while holding ProgramLocks.
    class DummyRuntime(GhidraRuntime):
        def __init__(self) -> None:
            pass

    ws = ProgramWorkspace(DummyRuntime(), project_location=tmp_path)
    ws._decompiler_pool = GlobalDecompilerPool(max_total=1)
    ws._programs["p1"] = _ProgramRecord(
        path=tmp_path / "p1.bin",
        context=nullcontext(None),
        api=SimpleNamespace(getCurrentProgram=lambda: None),
        project_key=(str(tmp_path), "p1"),
        source={},
    )
    try:
        # Exhaust the single pool slot.
        assert ws.checkout_decompiler("p1", None) is None
        assert ws._decompiler_pool.stats()["in_use"] == 1

        with pytest.raises(TimeoutError, match="Decompiler pool exhausted"):
            with decompiled(object(), object(), 0, workspace=ws, program_id="p1"):
                raise AssertionError("must not enter decompiled body when pool is exhausted")

        # Must NOT have double-released the active slot owned by the first holder.
        assert ws._decompiler_pool.stats()["in_use"] == 1
    finally:
        ws.release_decompiler_slot(None)
        ws._decompiler_pool.dispose_all()


def test_b8_decompile_fail_soft_fallback_on_ollvm_error_and_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import analysis

    class FailingResults:
        def decompileCompleted(self) -> bool:
            return False

    class FailingDecompiler(FakeDecompiler):
        def decompileFunction(
            self, function: FakeFunction, timeout_seconds: int, monitor: object
        ) -> FailingResults:
            return FailingResults()

        def getLastMessage(self) -> str:
            return "Low-level Error: Bad instruction count exceeded: No pcode could be generated"

    # Yield > 120 instructions to verify strict 120-instruction bound.
    class ManyInsnListing:
        def getInstructions(self, _body: set[str], forward: bool):
            assert forward is True
            for i in range(150):
                addr = f"{0x400010 + i * 4:08x}"
                yield type(
                    "Insn",
                    (),
                    {
                        "getAddress": (lambda _self, a=addr: a),
                        "__str__": (lambda _self, idx=i: f"MOV X0, #{idx}"),
                    },
                )()

    decompiler = FailingDecompiler()
    monkeypatch.setattr(analysis, "_new_decompiler", lambda: decompiler)
    monkeypatch.setattr(FakeProgram, "getListing", lambda _self: ManyInsnListing())

    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]

    out = tool("program-1", "00400010", 30)
    assert decompiler.disposed is True
    assert out["function_name"] == "worker"
    assert out["address"] == "00400010"
    assert out["decompile_status"] == "degraded_fallback"
    assert out["degraded"] is True
    assert out["code"] == ""
    assert out["c"] == ""
    assert "Bad instruction count exceeded" in out["decompile_error"]
    assert out["instruction_count"] == 120
    assert len(out["disassembly"]) == 120
    assert out["disassembly"][0] == {"address": "00400010", "text": "MOV X0, #0"}
    assert "deobfuscate" in out["next_step_hint"]

    # Also handles direct exception raised by decompileFunction().
    class RaisingDecompiler(FakeDecompiler):
        def decompileFunction(
            self, function: FakeFunction, timeout_seconds: int, monitor: object
        ) -> FakeResults:
            raise RuntimeError("Decompiler process crashed on OLLVM CFG")

    raising_decompiler = RaisingDecompiler()
    monkeypatch.setattr(analysis, "_new_decompiler", lambda: raising_decompiler)
    out2 = tool("program-1", "00400010", 30)
    assert raising_decompiler.disposed is True
    assert out2["decompile_status"] == "degraded_fallback"
    assert out2["degraded"] is True
    assert "Decompiler process crashed" in out2["decompile_error"]
    assert out2["instruction_count"] == 120

    # When no disassembly can be extracted, still raises RuntimeError.
    monkeypatch.setattr(FakeProgram, "getListing", lambda _self: None)
    with pytest.raises(RuntimeError, match="Decompiler process crashed"):
        tool("program-1", "00400010", 30)



