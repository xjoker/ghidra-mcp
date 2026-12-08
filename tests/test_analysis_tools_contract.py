from dataclasses import dataclass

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

    assert seen_timeouts == [5, 5]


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

    state = {"objc_messages": analyzers.OBJC_PENDING}
    monkeypatch.setattr(analyzers, "read_state", lambda _p: state)

    assert workspace.needs_objc_resolve("unknown") is False
    assert workspace.needs_objc_resolve("p1") is True

    workspace._objc_resolve_skipped.add("p1")
    assert workspace.needs_objc_resolve("p1") is False

    workspace._objc_resolve_skipped.clear()
    state["objc_messages"] = analyzers.OBJC_RESOLVED
    assert workspace.needs_objc_resolve("p1") is False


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
