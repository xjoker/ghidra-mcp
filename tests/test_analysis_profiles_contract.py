"""分析档位表、分析器选择、按需 Objective-C 解析、内容寻址项目与 JVM/并发配置。"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
import sys
import types

import pytest

from ghidra_mcp import analyzers
from ghidra_mcp.analyzers import (
    BASIC_CONSTANT_REFERENCE_ANALYZER,
    CALL_FIXUP_ANALYZER,
    CREATE_ADDRESS_TABLES_ANALYZER,
    DECOMPILER_SWITCH_ANALYZER,
    NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER,
    OBJC_MESSAGE_ANALYZER,
    SHARED_RETURN_CALLS_ANALYZER,
    STACK_ANALYZER,
    AnalyzerSelectionError,
)

KNOWN = (
    STACK_ANALYZER,
    "ASCII Strings",
    OBJC_MESSAGE_ANALYZER,
    DECOMPILER_SWITCH_ANALYZER,
    CALL_FIXUP_ANALYZER,
    BASIC_CONSTANT_REFERENCE_ANALYZER,
    CREATE_ADDRESS_TABLES_ANALYZER,
    SHARED_RETURN_CALLS_ANALYZER,
    NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER,
    "Objective-C Type Metadata Analyzer",
)
EXPECTED_FAST_DISABLED = frozenset(
    {
        OBJC_MESSAGE_ANALYZER,
        DECOMPILER_SWITCH_ANALYZER,
        CALL_FIXUP_ANALYZER,
        BASIC_CONSTANT_REFERENCE_ANALYZER,
        CREATE_ADDRESS_TABLES_ANALYZER,
        STACK_ANALYZER,
        SHARED_RETURN_CALLS_ANALYZER,
        NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    }
)


def test_profile_table_is_data_fast_disables_heavy_analyzers() -> None:
    assert analyzers.PROFILES == {
        "fast": EXPECTED_FAST_DISABLED,
        "turbo": EXPECTED_FAST_DISABLED | {analyzers.REFERENCE_ANALYZER},
        "full": frozenset(),
    }
    assert NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER not in EXPECTED_FAST_DISABLED
    fast = analyzers.plan_for_profile("fast", None, KNOWN)
    full = analyzers.plan_for_profile("full", None, KNOWN)
    assert dict(fast.analyzers) == {name: False for name in EXPECTED_FAST_DISABLED}
    assert dict(fast.sub_options) == {
        f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Repair Flow Damage": False,
        f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Create Analysis Bookmarks": False,
    }
    assert fast.defers_objc_messages
    assert full.analyzers == ()
    assert dict(full.sub_options) == {
        f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)": 5,
    }
    assert not full.defers_objc_messages
    assert analyzers.DEFAULT_PROFILE == "fast"


def test_swift_symbols_are_preloaded_only_when_the_swift_demangler_runs() -> None:
    known = (*KNOWN, analyzers.SWIFT_DEMANGLER)
    assert analyzers.plan_for_profile("fast", None, known).runs_swift_demangler
    assert analyzers.plan_for_profile("full", None, known).runs_swift_demangler
    off = analyzers.plan_for_profile("fast", {analyzers.SWIFT_DEMANGLER: False}, known)
    assert not off.runs_swift_demangler
    assert analyzers.plan_for_analyzer(analyzers.SWIFT_DEMANGLER, known).runs_swift_demangler
    assert not analyzers.plan_for_analyzer("Stack", known).runs_swift_demangler


def test_overrides_adjust_the_profile_by_exact_name() -> None:
    plan = analyzers.plan_for_profile("fast", {"Stack": False, OBJC_MESSAGE_ANALYZER: True}, KNOWN)
    assert dict(plan.analyzers) == {
        STACK_ANALYZER: False,
        OBJC_MESSAGE_ANALYZER: True,
        DECOMPILER_SWITCH_ANALYZER: False,
        CALL_FIXUP_ANALYZER: False,
        BASIC_CONSTANT_REFERENCE_ANALYZER: False,
        CREATE_ADDRESS_TABLES_ANALYZER: False,
        SHARED_RETURN_CALLS_ANALYZER: False,
        NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER: False,
    }
    assert plan.label == "fast+overrides"
    assert not plan.defers_objc_messages


def test_unknown_analyzer_is_an_error_listing_close_matches() -> None:
    with pytest.raises(AnalyzerSelectionError) as caught:
        analyzers.plan_for_profile("fast", {"Objective-C Message Analyser": True}, KNOWN)
    assert "Objective-C Message Analyzer" in str(caught.value)
    with pytest.raises(AnalyzerSelectionError, match="profile"):
        analyzers.plan_for_profile("warp", None, KNOWN)
    with pytest.raises(AnalyzerSelectionError, match="未知分析器"):
        analyzers.plan_for_analyzer("nope", KNOWN)


def test_a_recorded_profile_covers_equal_or_weaker_requests_only() -> None:
    assert analyzers.covers("fast", "fast")
    assert analyzers.covers("fast+overrides", "fast")
    assert analyzers.covers("full", "fast") and analyzers.covers("full", "full")
    assert not analyzers.covers("fast", "full")
    assert not analyzers.covers("fast+partial", "fast")
    assert not analyzers.covers("fast+overrides+partial", "fast")
    assert not analyzers.covers("full+partial", "fast")
    assert not analyzers.covers("full+partial", "full")
    assert not analyzers.covers(None, "fast")


class Options:
    def __init__(self, option_names: Iterable[str] = ()) -> None:
        self.values: dict[str, object] = {}
        self.option_names: set[str] = set(option_names)
        self.restored: list[str] = []

    def getOptionNames(self) -> list[str]:
        return sorted(self.option_names | set(self.values))

    def setBoolean(self, name: str, value: bool) -> None:
        self.values[name] = value

    def setInt(self, name: str, value: int) -> None:
        self.values[name] = value

    def setString(self, name: str, value: str) -> None:
        self.values[name] = value

    def getString(self, name: str, default):
        return self.values.get(name, default)

    def restoreDefaultValue(self, name: str) -> None:
        self.restored.append(name)
        self.values.pop(name, None)


class PropertyMap:
    def __init__(self) -> None:
        self.entries: set[str] = set()

    def add(self, address: str) -> None:
        self.entries.add(address)

    def hasProperty(self, address: str) -> bool:
        return address in self.entries


class Function:
    def __init__(self, entry: str) -> None:
        self.entry = entry

    def getEntryPoint(self) -> str:
        return self.entry

    def getBody(self) -> str:
        return f"body@{self.entry}"


class Analyzer:
    def __init__(self, applicable: bool = True, default_enabled: bool = True) -> None:
        self.applicable = applicable
        self.default_enabled = default_enabled
        self.bodies: list[str] = []
        self.ended = 0

    def canAnalyze(self, _program) -> bool:
        return self.applicable

    def getDefaultEnablement(self, _program) -> bool:
        return self.default_enabled

    def added(self, _program, body, _monitor, _log) -> bool:
        self.bodies.append(body)
        return True

    def analysisEnded(self, _program) -> None:
        self.ended += 1


class Manager:
    def __init__(
        self, analyzer: Analyzer, extra: dict[str, Analyzer] | None = None
    ) -> None:
        self.analyzer = analyzer
        self.by_name: dict[str, Analyzer] = {OBJC_MESSAGE_ANALYZER: analyzer, **(extra or {})}
        self.initialized = 0

    def getAnalyzer(self, name: str):
        return self.by_name.get(name)

    def initializeOptions(self) -> None:
        self.initialized += 1


class Program:
    def __init__(self) -> None:
        self.options: dict[str, Options] = {}
        self.map = PropertyMap()
        self.events: list[str] = []

    def getOptions(self, name: str) -> Options:
        return self.options.setdefault(name, Options())

    def getUsrPropertyManager(self):
        return types.SimpleNamespace(
            getVoidPropertyMap=lambda _name: self.map,
            createVoidPropertyMap=lambda _name: self.map,
        )

    def startTransaction(self, description: str) -> int:
        self.events.append(f"start:{description}")
        return 1

    def endTransaction(self, _id: int, commit: bool) -> None:
        self.events.append(f"end:{commit}")

    def canUndo(self) -> bool:
        return False


@pytest.fixture
def fake_ghidra(monkeypatch: pytest.MonkeyPatch):
    log_module = types.ModuleType("ghidra.app.util.importer")
    log_module.MessageLog = lambda: "log"
    for name in ("ghidra", "ghidra.app", "ghidra.app.util"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "ghidra.app.util.importer", log_module)
    analyzer = Analyzer()
    manager = Manager(analyzer)
    monkeypatch.setattr(analyzers, "_manager", lambda _program: manager)
    return analyzer


class Monitor:
    def cancel(self) -> None:
        pass


def test_plan_is_recorded_on_the_program_and_defers_objc_only_for_fast(fake_ghidra) -> None:
    program = Program()
    analyzers.apply_plan(program, analyzers.plan_for_profile("fast", None, KNOWN))
    assert program.getOptions("Analyzers").values == {name: False for name in EXPECTED_FAST_DISABLED}
    analyzers.record_plan(program, analyzers.plan_for_profile("fast", None, KNOWN))
    assert analyzers.read_state(program) == {"analysis_profile": "fast", "objc_messages": "pending"}
    analyzers.record_plan(program, analyzers.plan_for_profile("full", None, KNOWN))
    assert analyzers.read_state(program) == {
        "analysis_profile": "full",
        "objc_messages": "resolved",
    }


def test_apply_plan_writes_existing_sub_options_and_restores_defaults_on_fast_to_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extra = {
        name: Analyzer(default_enabled=(name != CALL_FIXUP_ANALYZER))
        for name in EXPECTED_FAST_DISABLED
        if name != OBJC_MESSAGE_ANALYZER
    }
    manager = Manager(Analyzer(default_enabled=True), extra=extra)
    monkeypatch.setattr(analyzers, "_manager", lambda _program: manager)

    program = Program()
    repair_key = f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Repair Flow Damage"
    bookmark_key = f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Create Analysis Bookmarks"
    int_key = f"{NON_RETURNING_FUNCTIONS_KNOWN_ANALYZER}.Max Depth"
    program.options["Analyzers"] = Options(option_names={repair_key, int_key})

    fast = analyzers.plan_for_profile("fast", None, KNOWN)
    custom = analyzers.AnalysisPlan(
        label="fast",
        profile="fast",
        analyzers=fast.analyzers,
        sub_options=(*fast.sub_options, (int_key, 42), ("Missing.Option", True)),
    )
    analyzers.apply_plan(program, custom)

    opts = program.getOptions("Analyzers")
    for name in EXPECTED_FAST_DISABLED:
        assert opts.values[name] is False
    assert opts.values[repair_key] is False
    assert opts.values[int_key] == 42
    assert bookmark_key not in opts.values
    assert "Missing.Option" not in opts.values

    # Upgrading fast -> full restores each profile analyzer's default enablement.
    analyzers.apply_plan(program, analyzers.plan_for_profile("full", None, KNOWN))
    for name in EXPECTED_FAST_DISABLED:
        assert opts.values[name] is (name != CALL_FIXUP_ANALYZER)
    assert repair_key in opts.restored


def test_record_plan_marks_objc_resolved_for_non_objc_programs_and_supports_partial(
    fake_ghidra,
) -> None:
    program = Program()
    fake_ghidra.applicable = False
    fast = analyzers.plan_for_profile("fast", None, KNOWN)
    analyzers.record_plan(program, fast)
    assert analyzers.read_state(program) == {
        "analysis_profile": "fast",
        "objc_messages": "resolved",
    }

    fake_ghidra.applicable = True
    analyzers.record_plan(program, fast, partial=True)
    assert analyzers.read_state(program) == {
        "analysis_profile": "fast+partial",
        "objc_messages": "pending",
    }


def test_fast_flow_helpers_gracefully_fallback_and_delegate_to_java_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delitem(sys.modules, "ghidra.mcp", raising=False)
    assert analyzers.run_fast_premark_noreturn(Program(), Monitor()) is None
    assert analyzers.run_fast_tail_calls(Program(), Monitor()) == {}

    class FakeFastFlowHelper:
        @staticmethod
        def premarkNoReturn(_program, _monitor) -> int:
            return 17

        @staticmethod
        def applyFastTailCalls(_program, _monitor) -> list[int]:
            return [23, 4096]

    mcp_mod = types.ModuleType("ghidra.mcp")
    mcp_mod.FastFlowHelper = FakeFastFlowHelper
    monkeypatch.setitem(sys.modules, "ghidra", types.ModuleType("ghidra"))
    monkeypatch.setitem(sys.modules, "ghidra.mcp", mcp_mod)

    assert analyzers.run_fast_premark_noreturn(Program(), Monitor()) == 17
    assert analyzers.run_fast_tail_calls(Program(), Monitor()) == {"marked": 23, "scanned": 4096}


def test_objc_messages_resolve_once_per_function_and_only_when_deferred(fake_ghidra) -> None:
    program = Program()
    function = Function("100")
    persisted: list[int] = []

    # 从未按 fast 分析的程序：不触发。
    assert analyzers.resolve_objc_messages(program, function, Monitor()) is False
    assert fake_ghidra.bodies == []

    analyzers.record_plan(program, analyzers.plan_for_profile("fast", None, KNOWN))
    assert analyzers.resolve_objc_messages(
        program, function, Monitor(), persist=lambda: persisted.append(1)
    )
    assert fake_ghidra.bodies == ["body@100"]
    assert fake_ghidra.ended == 1 and persisted == [1]
    # 第二次直接命中记录，不再运行分析器。
    assert analyzers.resolve_objc_messages(program, function, Monitor())
    assert fake_ghidra.bodies == ["body@100"]
    assert analyzers.resolve_objc_messages(program, Function("200"), Monitor())
    assert fake_ghidra.bodies == ["body@100", "body@200"]


def test_programs_without_objective_c_are_not_resolved(fake_ghidra) -> None:
    program = Program()
    fake_ghidra.applicable = False
    analyzers.record_plan(program, analyzers.plan_for_profile("fast", None, KNOWN))
    assert analyzers.read_state(program)["objc_messages"] == analyzers.OBJC_RESOLVED
    assert analyzers.resolve_objc_messages(program, Function("100"), Monitor()) is True
    assert fake_ghidra.bodies == []

    # 遗留数据库若曾写入 pending，也会在 canAnalyze=False 时跳过。
    program.getOptions("ghidra-mcp").setString("objc_messages", analyzers.OBJC_PENDING)
    assert analyzers.resolve_objc_messages(program, Function("100"), Monitor()) is False
    assert fake_ghidra.bodies == []


def test_full_profile_programs_report_resolved_without_running_anything(fake_ghidra) -> None:
    program = Program()
    analyzers.record_plan(program, analyzers.plan_for_profile("full", None, KNOWN))
    assert analyzers.resolve_objc_messages(program, Function("100"), Monitor()) is True
    assert fake_ghidra.bodies == []


# --- 配置 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "argument"),
    [
        ("70%", "-XX:MaxRAMPercentage=70"),
        (" 62.5% ", "-XX:MaxRAMPercentage=62.5"),
        ("24g", "-Xmx24g"),
        ("512M", "-Xmx512M"),
    ],
)
def test_jvm_heap_setting_maps_to_a_jvm_argument(value: str, argument: str) -> None:
    from ghidra_mcp.config import jvm_heap_argument

    assert jvm_heap_argument(value) == argument


@pytest.mark.parametrize("value", ["", "0%", "99%", "24", "g24", "-Xmx2g", "0g", "12 gb"])
def test_invalid_jvm_heap_settings_are_rejected(value: str) -> None:
    from ghidra_mcp.config import ConfigurationError, jvm_heap_argument

    with pytest.raises(ConfigurationError):
        jvm_heap_argument(value)


def test_parallelism_and_heap_settings_parse_with_defaults_and_bounds(tmp_path: Path) -> None:
    from ghidra_mcp.config import (
        ConfigurationError,
        default_analysis_workers,
        default_tool_workers,
        load_settings,
    )

    env = {
        "GHIDRA_MCP_AUTH_TOKEN": "test-token-0123456789012345678901",
        "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
    }
    defaults = load_settings(config_path=None, dotenv_path=None, environ=env)
    assert (defaults.jvm_max_heap, defaults.tool_workers, defaults.analysis_workers) == (
        "auto",
        default_tool_workers(),
        default_analysis_workers(),
    )

    config = tmp_path / "c.toml"
    config.write_text('[ghidra]\njvm_max_heap = "24g"\ntool_workers = 6\n', encoding="utf-8")
    settings = load_settings(
        config_path=config,
        dotenv_path=None,
        environ={**env, "GHIDRA_MCP_ANALYSIS_WORKERS": "3"},
    )
    assert (settings.jvm_max_heap, settings.tool_workers, settings.analysis_workers) == (
        "24g",
        6,
        3,
    )

    for key, bad in (
        ("GHIDRA_MCP_TOOL_WORKERS", "0"),
        ("GHIDRA_MCP_TOOL_WORKERS", "129"),
        ("GHIDRA_MCP_ANALYSIS_WORKERS", "65"),
        ("GHIDRA_MCP_JVM_MAX_HEAP", "lots"),
    ):
        with pytest.raises(ConfigurationError):
            load_settings(config_path=None, dotenv_path=None, environ={**env, key: bad})


def test_runtime_starts_the_jvm_through_the_launcher_with_the_heap_argument(tmp_path: Path) -> None:
    from ghidra_mcp.runtime import GhidraRuntime

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
    calls: list[tuple[str, object]] = []

    class Launcher:
        def __init__(self, *, install_dir: Path) -> None:
            calls.append(("init", install_dir))

        def add_vmargs(self, *args: str) -> None:
            calls.append(("vmargs", args))

        def start(self) -> None:
            calls.append(("start", None))

    module = types.SimpleNamespace(HeadlessPyGhidraLauncher=Launcher)
    runtime = GhidraRuntime(install, pyghidra_module=module, jvm_max_heap="24g")
    runtime.ensure_started()
    runtime.ensure_started()

    assert calls == [("init", install.resolve()), ("vmargs", ("-Xmx24g",)), ("start", None)]


# --- 内容寻址项目 ------------------------------------------------------------


def _workspace(tmp_path: Path):
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
    opened: list[dict[str, object]] = []
    program = types.SimpleNamespace(save=lambda *_: None)

    class Fake:
        def task_monitor(self, *_args: object) -> None:
            return None

        def start(self, *, install_dir: Path) -> object:
            return object()

        def _program_context_factory(self, binary: Path, **options: object):
            from contextlib import contextmanager

            @contextmanager
            def context():
                opened.append({"binary": binary, **options})
                yield types.SimpleNamespace(binary=binary, getCurrentProgram=lambda: program)

            return context()

    return ProgramWorkspace(GhidraRuntime(install, pyghidra_module=Fake())), opened


def test_same_bytes_at_different_paths_share_one_project_and_one_session(tmp_path: Path) -> None:
    workspace, opened = _workspace(tmp_path)
    first = tmp_path / "upload-1" / "app"
    second = tmp_path / "upload-2" / "renamed"
    for path in (first, second):
        path.parent.mkdir()
        path.write_bytes(b"identical bytes")

    one = workspace.open_program(first, analyze=False)
    two = workspace.open_program(second, analyze=False)

    assert (one.reused, two.reused) == (False, True)
    assert one.program_id == two.program_id
    assert len(opened) == 1  # 第二次没有再打开项目


def test_reopening_after_close_uses_the_same_project_name(tmp_path: Path) -> None:
    workspace, opened = _workspace(tmp_path)
    binary = tmp_path / "app"
    binary.write_bytes(b"bytes")
    other = tmp_path / "elsewhere"
    other.write_bytes(b"bytes")

    workspace.close(workspace.open(binary, analyze=False))
    again = workspace.open_program(other, analyze=False)

    assert again.reused is False
    assert opened[0]["project_name"] == opened[1]["project_name"]


def test_known_sha256_is_used_instead_of_hashing_the_file(tmp_path: Path) -> None:
    workspace, opened = _workspace(tmp_path)
    binary = tmp_path / "app"
    binary.write_bytes(b"whatever")

    workspace.open(binary, analyze=False, content_sha256="ab" * 32)

    assert opened[0]["project_name"] == "ab" * 12


def test_import_options_still_separate_projects_of_the_same_bytes(tmp_path: Path) -> None:
    from ghidra_mcp.runtime import ImportOptions

    workspace, opened = _workspace(tmp_path)
    binary = tmp_path / "app"
    binary.write_bytes(b"bytes")

    workspace.open(binary, analyze=False)
    workspace.open(
        binary, analyze=False, import_options=ImportOptions(language_id="x86:LE:64:default")
    )

    assert len({str(o["project_name"]) for o in opened}) == 2


def test_concurrent_opens_of_the_same_content_open_the_project_once(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    workspace, opened = _workspace(tmp_path)
    binary = tmp_path / "app"
    binary.write_bytes(b"bytes")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: workspace.open_program(binary, analyze=False), range(8)))

    assert len(opened) == 1
    assert len({r.program_id for r in results}) == 1
    assert sum(not r.reused for r in results) == 1


def test_runtime_resolve_objc_messages_logs_warning_and_returns_false_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from ghidra_mcp.runtime import GhidraRuntime

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
    cancelled: list[int] = []

    class FakeMonitor:
        def cancel(self) -> None:
            cancelled.append(1)

    class FakePyGhidra:
        def start(self, *, install_dir: Path) -> object:
            return object()

        def task_monitor(self, timeout: int) -> FakeMonitor:
            assert timeout == 7
            return FakeMonitor()

    def boom(*_args: object, **_kwargs: object) -> bool:
        raise RuntimeError("objc resolver failed")

    monkeypatch.setattr(analyzers, "resolve_objc_messages", boom)
    runtime = GhidraRuntime(install, pyghidra_module=FakePyGhidra())

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.runtime"):
        result = runtime.resolve_objc_messages(Program(), Function("0x1000"), timeout_seconds=7)

    assert result is False
    assert cancelled == [1]
    assert any(
        "0x1000" in record.getMessage() and "objc resolver failed" in (record.exc_text or "")
        for record in caplog.records
    )


def test_turbo_eligibility_supports_arm64_elf_and_pe_without_objc_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arm64_elf = analyzers.ProgramTraits("elf", 10 * 1024 * 1024, "AARCH64:LE:64:v8A")
    arm64_pe = analyzers.ProgramTraits("pe", 10 * 1024 * 1024, "AARCH64:LE:64:v8A")
    arm64_macho = analyzers.ProgramTraits("macho", 10 * 1024 * 1024, "AARCH64:LE:64:AppleSilicon")

    # Arm64ParallelConstRefEngine + FastFlowHelper present, ObjC resolver ABSENT:
    # ELF and PE ARM64-LE are turbo-eligible; Mach-O still requires ObjC resolver.
    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: object())
    monkeypatch.setattr(analyzers, "_fast_flow_helper", lambda: object())
    monkeypatch.setattr(analyzers, "_parallel_objc_resolver", lambda: None)

    assert analyzers.turbo_supported(arm64_elf) is True
    assert analyzers.turbo_supported(arm64_pe) is True
    assert analyzers.turbo_supported(arm64_macho) is False

    elf_plan = analyzers.plan_for_profile("turbo", None, None, traits=arm64_elf)
    pe_plan = analyzers.plan_for_profile("turbo", None, None, traits=arm64_pe)
    macho_fallback = analyzers.plan_for_profile("turbo", None, None, traits=arm64_macho)
    assert elf_plan.profile == "turbo"
    assert dict(elf_plan.analyzers)[analyzers.REFERENCE_ANALYZER] is False
    assert pe_plan.profile == "turbo"
    assert dict(pe_plan.analyzers)[analyzers.REFERENCE_ANALYZER] is False
    assert macho_fallback.profile == "fast"

    # Unsupported architectures & formats transparently fall back to fast.
    for unsupported in (
        analyzers.ProgramTraits("elf", 10 * 1024 * 1024, "x86:LE:64:default"),
        analyzers.ProgramTraits("pe", 10 * 1024 * 1024, "x86:LE:64:default"),
        analyzers.ProgramTraits("elf", 10 * 1024 * 1024, "MIPS:BE:32:default"),
        analyzers.ProgramTraits("other", 10 * 1024 * 1024, "Dalvik:LE:32:default"),
        analyzers.ProgramTraits("elf", 10 * 1024 * 1024, "AARCH64:BE:64:v8A"),
        analyzers.ProgramTraits("other", 10 * 1024 * 1024, "AARCH64:LE:64:v8A"),
    ):
        assert analyzers.turbo_supported(unsupported) is False
        plan = analyzers.plan_for_profile("turbo", None, None, traits=unsupported)
        assert plan.profile == "fast"

    # Missing Arm64ParallelConstRefEngine or FastFlowHelper falls back to fast even for ARM64 ELF/PE.
    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: None)
    assert analyzers.turbo_supported(arm64_elf) is False
    assert analyzers.turbo_supported(arm64_pe) is False

    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: object())
    monkeypatch.setattr(analyzers, "_fast_flow_helper", lambda: None)
    assert analyzers.turbo_supported(arm64_elf) is False
    assert analyzers.turbo_supported(arm64_pe) is False


def test_run_analyzer_arm64_basic_const_ref_fast_path_and_targeted_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    import sys
    from ghidra_mcp import analyzers, memory_cache

    mirror_bin = tmp_path / "prog.mcp_mem.bin"
    mirror_meta = memory_cache._meta_path_for(mirror_bin)
    xref_bin = tmp_path / "prog.mcp_xrefs.bin"
    mirror_bin.write_bytes(b"\x00" * 16)
    mirror_meta.write_text("{}", encoding="utf-8")

    engine_calls: list[tuple[object, ...]] = []
    added_calls: list[object] = []

    class FakeArm64Engine:
        @staticmethod
        def buildXrefCache(program, mirror_path, meta_path, output_path, threads, monitor):
            engine_calls.append((program, mirror_path, meta_path, output_path, threads, monitor))
            return [7, 19]

    class FakeAnalyzer:
        def canAnalyze(self, _program) -> bool:
            return True

        def added(self, _program, targets, _monitor, _log) -> bool:
            added_calls.append(targets)
            return True

        def analysisEnded(self, _program) -> None:
            pass

    class FakeManager:
        def getAnalyzer(self, _name: str):
            return FakeAnalyzer()

        def initializeOptions(self) -> None:
            pass

    class FakeMemory:
        def getLoadedAndInitializedAddressSet(self):
            return "FULL_MEM"

    class FakeProg:
        def __init__(self, lang: str) -> None:
            self._lang = lang

        def getLanguageID(self) -> str:
            return self._lang

        def getMemory(self):
            return FakeMemory()

        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            pass

    importer_mod = types.ModuleType("ghidra.app.util.importer")
    importer_mod.MessageLog = lambda: "ghidra-log"
    monkeypatch.setitem(sys.modules, "ghidra.app.util.importer", importer_mod)
    monkeypatch.setattr(analyzers, "_manager", lambda _prog: FakeManager())
    monkeypatch.setattr(analyzers, "_parallel_const_ref_engine", lambda: FakeArm64Engine)

    # 1. ARM64 + body=None + mirror/xref paths -> fast parallel engine path
    arm64_prog = FakeProg("AARCH64:LE:64:v8A")
    log = analyzers.run_analyzer(
        arm64_prog,
        analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
        None,
        object(),
        mirror_bin_path=mirror_bin,
        xref_cache_path=xref_bin,
        threads=4,
    )
    assert "Arm64ParallelConstRefEngine" in log
    assert "unique_targets=7" in log
    assert len(engine_calls) == 1
    assert added_calls == []

    # 2. ARM64 + targeted body (addresses=[...]) -> still runs Ghidra analyzer.added
    log_targeted = analyzers.run_analyzer(
        arm64_prog,
        analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
        "TARGET_BODY",
        object(),
        mirror_bin_path=mirror_bin,
        xref_cache_path=xref_bin,
    )
    assert log_targeted == "ghidra-log"
    assert added_calls == ["TARGET_BODY"]
    assert len(engine_calls) == 1

    # 3. Non-ARM64 + body=None -> still runs Ghidra analyzer.added
    x86_prog = FakeProg("x86:LE:64:default")
    log_x86 = analyzers.run_analyzer(
        x86_prog,
        analyzers.BASIC_CONSTANT_REFERENCE_ANALYZER,
        None,
        object(),
        mirror_bin_path=mirror_bin,
        xref_cache_path=xref_bin,
    )
    assert log_x86 == "ghidra-log"
    assert added_calls == ["TARGET_BODY", "FULL_MEM"]
    assert len(engine_calls) == 1
