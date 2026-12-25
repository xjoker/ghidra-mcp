"""Phase 1 (P0) 契约测试：可执行段自适应 fast 档位、原生分析器保护、prewarm 取消与无原文件恢复。"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import types
from typing import Any

import pytest

from ghidra_mcp import analyzers
from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.analyzers import (
    BASIC_CONSTANT_REFERENCE_ANALYZER,
    CALL_FIXUP_ANALYZER,
    CREATE_ADDRESS_TABLES_ANALYZER,
    DECOMPILER_SWITCH_ANALYZER,
    NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
    OBJC_MESSAGE_ANALYZER,
    SHARED_RETURN_CALLS_ANALYZER,
    STACK_ANALYZER,
    ProgramTraits,
)
from ghidra_mcp.concurrency import WeightedAnalysisSemaphore
from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.programs import register_program_tools


class _FakeBlock:
    def __init__(self, size: int, *, initialized: bool = True, execute: bool = True) -> None:
        self._size = size
        self._initialized = initialized
        self._execute = execute

    def isInitialized(self) -> bool:
        return self._initialized

    def isExecute(self) -> bool:
        return self._execute

    def getSize(self) -> int:
        return self._size


class _FakeMemory:
    def __init__(self, blocks: list[_FakeBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_FakeBlock]:
        return list(self._blocks)


class _FakeOptions:
    def __init__(self) -> None:
        self.values: dict[str, object] = {}

    def getString(self, key: str, default: object) -> object:
        return self.values.get(key, default)

    def setString(self, key: str, value: str) -> None:
        self.values[key] = value


class _FakeProgram:
    def __init__(
        self,
        *,
        fmt: str = "Portable Executable (PE)",
        language_id: str = "x86:LE:64:default",
        blocks: list[_FakeBlock] | None = None,
    ) -> None:
        self._fmt = fmt
        self._language_id = language_id
        self._memory = _FakeMemory(blocks or [])
        self._options = _FakeOptions()

    def getExecutableFormat(self) -> str:
        return self._fmt

    def getLanguageID(self) -> str:
        return self._language_id

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getOptions(self, _name: str) -> _FakeOptions:
        return self._options

    def save(self, *_args: object) -> None:
        return None


def test_executable_code_bytes_sums_initialized_executable_blocks_only() -> None:
    program = _FakeProgram(
        blocks=[
            _FakeBlock(0x4000, initialized=True, execute=True),  # .text
            _FakeBlock(0x2000, initialized=True, execute=True),  # .init
            _FakeBlock(0x900000, initialized=True, execute=False),  # .rdata / resources
            _FakeBlock(0x500000, initialized=False, execute=True),  # uninitialized
            _FakeBlock(0x100000, initialized=False, execute=False),  # .bss
        ]
    )
    assert analyzers.executable_code_bytes(program) == 0x6000
    assert analyzers.executable_code_bytes(None) is None
    assert analyzers.executable_code_bytes(object()) is None


def test_detect_program_traits_identifies_formats_and_code_bytes() -> None:
    pe = _FakeProgram(
        fmt="Portable Executable (PE)",
        language_id="x86:LE:64:default",
        blocks=[_FakeBlock(12 * 1024 * 1024)],
    )
    elf = _FakeProgram(
        fmt="Executable and Linking Format (ELF)",
        language_id="AARCH64:LE:64:v8A",
        blocks=[_FakeBlock(4 * 1024 * 1024)],
    )
    macho = _FakeProgram(
        fmt="Mac OS X Mach-O",
        language_id="AARCH64:LE:64:AppleSilicon",
        blocks=[_FakeBlock(8 * 1024 * 1024)],
    )
    raw = _FakeProgram(fmt="Raw Binary", language_id="ARM:LE:32:v7", blocks=[])

    assert analyzers.detect_program_traits(pe) == ProgramTraits(
        format_kind="pe", code_bytes=12 * 1024 * 1024, language_id="x86:LE:64:default"
    )
    assert analyzers.detect_program_traits(elf) == ProgramTraits(
        format_kind="elf", code_bytes=4 * 1024 * 1024, language_id="AARCH64:LE:64:v8A"
    )
    assert analyzers.detect_program_traits(macho) == ProgramTraits(
        format_kind="macho", code_bytes=8 * 1024 * 1024, language_id="AARCH64:LE:64:AppleSilicon"
    )
    assert analyzers.detect_program_traits(raw) == ProgramTraits(
        format_kind="other", code_bytes=0, language_id="ARM:LE:32:v7"
    )


def test_fast_disabled_analyzers_and_plan_adapt_for_small_pe_elf_large_and_macho(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GHIDRA_MCP_LARGE_BINARY_MB", raising=False)
    timeout_key = f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)"

    # traits=None preserves legacy fast profile exactly.
    assert analyzers.fast_disabled_analyzers(None) == analyzers.PROFILES["fast"]
    legacy_plan = analyzers.plan_for_profile("fast", None, ())
    assert dict(legacy_plan.analyzers) == {name: False for name in analyzers.PROFILES["fast"]}
    assert timeout_key not in dict(legacy_plan.sub_options)

    # Small PE (< 50 MB): disables slow symbolic constant-ref & decompiler-switch passes,
    # while keeping noreturn-discovered, stack, and call-fixup.
    small_pe = ProgramTraits("pe", 5 * 1024 * 1024, "x86:LE:64:default")
    pe_disabled = analyzers.fast_disabled_analyzers(small_pe)
    assert pe_disabled == frozenset(
        {
            OBJC_MESSAGE_ANALYZER,
            CREATE_ADDRESS_TABLES_ANALYZER,
            SHARED_RETURN_CALLS_ANALYZER,
            BASIC_CONSTANT_REFERENCE_ANALYZER,
            DECOMPILER_SWITCH_ANALYZER,
        }
    )
    for kept in (
        NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
        STACK_ANALYZER,
        CALL_FIXUP_ANALYZER,
    ):
        assert kept not in pe_disabled
    pe_plan = analyzers.plan_for_profile("fast", None, (), traits=small_pe)
    assert dict(pe_plan.analyzers) == {name: False for name in pe_disabled}
    assert timeout_key not in dict(pe_plan.sub_options)

    # Small ELF (< 50 MB): disables slow Basic Constant Reference Analyzer & Decompiler Switch Analysis
    # so OLLVM flattened <50 MiB ELFs never stall for hours in fast profile; keeps noreturn-discovered & stack.
    small_elf = ProgramTraits("elf", 8 * 1024 * 1024, "x86:LE:64:default")
    elf_disabled = analyzers.fast_disabled_analyzers(small_elf)
    assert elf_disabled == frozenset(
        {
            OBJC_MESSAGE_ANALYZER,
            CALL_FIXUP_ANALYZER,
            CREATE_ADDRESS_TABLES_ANALYZER,
            SHARED_RETURN_CALLS_ANALYZER,
            BASIC_CONSTANT_REFERENCE_ANALYZER,
            DECOMPILER_SWITCH_ANALYZER,
        }
    )
    for kept in (
        NON_RETURNING_FUNCTIONS_DISCOVERED_ANALYZER,
        STACK_ANALYZER,
    ):
        assert kept not in elf_disabled
    elf_plan = analyzers.plan_for_profile("fast", None, (), traits=small_elf)
    assert dict(elf_plan.analyzers) == {name: False for name in elf_disabled}
    assert timeout_key not in dict(elf_plan.sub_options)
    elf_switch_override = analyzers.plan_for_profile(
        "fast",
        {DECOMPILER_SWITCH_ANALYZER: True},
        (DECOMPILER_SWITCH_ANALYZER,),
        traits=small_elf,
    )
    assert dict(elf_switch_override.sub_options)[timeout_key] == 5

    # Large PE (>= 50 MB) falls back to full 8-analyzer fast profile.
    large_pe = ProgramTraits("pe", analyzers.LARGE_BINARY_THRESHOLD_BYTES, "x86:LE:64:default")
    assert analyzers.fast_disabled_analyzers(large_pe) == analyzers.PROFILES["fast"]
    large_plan = analyzers.plan_for_profile("fast", None, (), traits=large_pe)
    assert dict(large_plan.analyzers) == {name: False for name in analyzers.PROFILES["fast"]}
    assert timeout_key not in dict(large_plan.sub_options)

    # Env override GHIDRA_MCP_LARGE_BINARY_MB lowers threshold.
    monkeypatch.setenv("GHIDRA_MCP_LARGE_BINARY_MB", "4")
    assert analyzers.fast_disabled_analyzers(small_pe) == analyzers.PROFILES["fast"]

    # Mach-O (even small) keeps full 8-analyzer fast profile.
    monkeypatch.delenv("GHIDRA_MCP_LARGE_BINARY_MB", raising=False)
    small_macho = ProgramTraits("macho", 2 * 1024 * 1024, "AARCH64:LE:64:AppleSilicon")
    assert analyzers.fast_disabled_analyzers(small_macho) == analyzers.PROFILES["fast"]


def test_native_analyzers_are_never_disabled_in_fast_or_full() -> None:
    native_analyzers = (
        "Golang Symbol Analyzer",
        "Windows x86 PE RTTI Analyzer",
        "Function ID",
        "Demangler GNU",
        "Demangler Microsoft",
        "Demangler Rust",
    )
    for name in native_analyzers:
        assert name not in analyzers.PROFILES["fast"]
        assert name not in analyzers.PROFILES["full"]
        for traits in (
            None,
            ProgramTraits("pe", 1024),
            ProgramTraits("elf", 1024),
            ProgramTraits("macho", 1024),
            ProgramTraits("pe", 100 * 1024 * 1024),
        ):
            assert name not in analyzers.fast_disabled_analyzers(traits)


def test_analysis_weight_prefers_executable_code_bytes_and_create_and_submit_cancels_prewarm(
    tmp_path: Path,
) -> None:
    events: list[str] = []

    class FakeWorkspace:
        runtime = None

        def __init__(self, code_bytes: int | None, file_bytes: int | None) -> None:
            self._code_bytes = code_bytes
            self._file_bytes = file_bytes

        def contains(self, program_id: str) -> bool:
            return program_id == "p1"

        def get(self, _program_id: str) -> Any:
            return None

        def save(self, _program_id: str, **_kwargs: object) -> None:
            return None

        def executable_code_bytes(self, _program_id: str) -> int | None:
            return self._code_bytes

        def binary_size_bytes(self, _program_id: str) -> int | None:
            return self._file_bytes

        def cancel_prewarm(self, program_id: str) -> None:
            events.append(f"cancel_prewarm:{program_id}")

    journal = AnalysisJobJournal(tmp_path / "jobs.sqlite3")
    # Huge file on disk (200 MB resources), tiny executable code (1 MB) -> weight follows code_bytes.
    ws = FakeWorkspace(code_bytes=1 * 1024 * 1024, file_bytes=200 * 1024 * 1024)
    manager = AnalysisJobManager(journal, ws)
    assert manager._analysis_weight("p1") == WeightedAnalysisSemaphore.weight_for_size(
        1 * 1024 * 1024
    )

    # Fallback to binary_size_bytes when executable_code_bytes is None.
    ws_fallback = FakeWorkspace(code_bytes=None, file_bytes=200 * 1024 * 1024)
    manager_fallback = AnalysisJobManager(journal, ws_fallback)
    assert manager_fallback._analysis_weight("p1") == WeightedAnalysisSemaphore.weight_for_size(
        200 * 1024 * 1024
    )

    # create_and_submit cancels prewarm BEFORE invoking submit(job_id).
    job = manager.create_and_submit("p1", lambda jid: events.append(f"submit:{jid}"))
    assert events == ["cancel_prewarm:p1", f"submit:{job['analysis_job_id']}"]


def _make_restorable_workspace(tmp_path: Path, program: _FakeProgram) -> tuple[ProgramWorkspace, list[str]]:
    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
    project_dir = tmp_path / "projects"
    opened_existing: list[str] = []

    class FakePyGhidra:
        def start(self, *, install_dir: Path) -> object:
            return object()

        def task_monitor(self, *_args: object) -> None:
            return None

        @contextmanager
        def _program_context_factory(self, binary: Path, **options: object):
            loc = options["project_location"]
            pname = options["project_name"]
            if isinstance(loc, Path) and isinstance(pname, str):
                (loc / f"{pname}.gpr").write_text("<PROJECT/>", encoding="utf-8")
            yield types.SimpleNamespace(binary=binary, getCurrentProgram=lambda: program)

        @contextmanager
        def _existing_project_context_factory(
            self, *, project_location: Path, project_name: str
        ):
            opened_existing.append(f"{project_location.name}/{project_name}")
            yield types.SimpleNamespace(getCurrentProgram=lambda: program)

    runtime = GhidraRuntime(install, pyghidra_module=FakePyGhidra())
    workspace = ProgramWorkspace(runtime, project_location=project_dir)
    return workspace, opened_existing


def test_restore_program_reopens_from_manifest_without_binary_on_disk(tmp_path: Path) -> None:
    program = _FakeProgram(
        fmt="Portable Executable (PE)",
        language_id="x86:LE:64:default",
        blocks=[_FakeBlock(2 * 1024 * 1024)],
    )
    workspace, opened_existing = _make_restorable_workspace(tmp_path, program)

    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ" + b"\x00" * 64)
    opened = workspace.open_program(
        binary,
        analyze=False,
        source={"file_id": "a" * 32, "filename": "sample.exe"},
    )
    pid = opened.program_id
    workspace.close(pid)
    # Remove the original binary from disk; restore_program must not require it.
    binary.unlink()
    assert not binary.exists()

    restorable = workspace.list_open(include_restorable=True)
    assert any(item["program_id"] == pid and item["state"] == "restorable" for item in restorable)

    restored = workspace.restore_program(pid)
    assert restored.program_id == pid
    assert restored.reused is False
    assert len(opened_existing) == 1

    # Record path is None; path-dependent helpers handle it safely.
    assert workspace._programs[pid].path is None
    assert workspace.binary_size_bytes(pid) is None
    assert workspace.open_paths() == set()
    assert workspace.executable_code_bytes(pid) == 2 * 1024 * 1024
    assert workspace.source_of(pid) == {"file_id": "a" * 32, "filename": "sample.exe"}

    # Second restore returns reused=True without reopening.
    again = workspace.restore_program(pid)
    assert again.program_id == pid
    assert again.reused is True
    assert len(opened_existing) == 1

    with pytest.raises(WorkspaceError):
        workspace.restore_program("nonexistent_program_id")

    workspace.close_all()


def test_program_open_tool_restores_by_program_id_and_uses_adaptive_traits(tmp_path: Path) -> None:
    program = _FakeProgram(
        fmt="Portable Executable (PE)",
        language_id="x86:LE:64:default",
        blocks=[_FakeBlock(4 * 1024 * 1024)],
    )
    workspace, _ = _make_restorable_workspace(tmp_path, program)
    binary = tmp_path / "app.exe"
    binary.write_bytes(b"MZ" + b"\x00" * 64)
    opened = workspace.open_program(
        binary,
        analyze=False,
        source={"file_id": "b" * 32, "filename": "app.exe"},
    )
    pid = opened.program_id
    workspace.close(pid)
    binary.unlink()

    submitted_plans: list[analyzers.AnalysisPlan] = []

    class FakeJobs:
        def active_job_for(self, _pid: str) -> None:
            return None

        def create_and_submit(
            self, _pid: str, _submit: Any, plan: analyzers.AnalysisPlan
        ) -> dict[str, str]:
            submitted_plans.append(plan)
            return {"analysis_job_id": "job1", "status": "queued"}

    registry = ToolRegistry()
    store = FileStore(tmp_path / "files")
    transfer: Any = types.SimpleNamespace(store=store, max_upload_bytes=10 * 1024 * 1024)
    register_program_tools(
        registry,
        workspace,
        FakeJobs(),
        lambda _jid: None,
        transfer,
    )
    program_open = registry.get("program_open").handler

    # Mutual exclusivity & import option guards.
    with pytest.raises(ToolInputError):
        program_open()
    with pytest.raises(ToolInputError):
        program_open(program_id=pid, file_id="b" * 32)
    with pytest.raises(ToolInputError):
        program_open(program_id=pid, language_id="x86:LE:64:default")

    result = program_open(program_id=pid, analyze=True, analysis_profile="fast")
    assert result["program_id"] == pid
    assert result["reused"] is False
    assert result["status"] == "queued"
    assert len(submitted_plans) == 1
    plan = submitted_plans[0]
    assert dict(plan.analyzers) == {
        OBJC_MESSAGE_ANALYZER: False,
        CREATE_ADDRESS_TABLES_ANALYZER: False,
        SHARED_RETURN_CALLS_ANALYZER: False,
        BASIC_CONSTANT_REFERENCE_ANALYZER: False,
        DECOMPILER_SWITCH_ANALYZER: False,
    }
    assert f"{DECOMPILER_SWITCH_ANALYZER}.Analysis Decompiler Timeout (sec)" not in dict(
        plan.sub_options
    )

    workspace.close_all()


def test_analysis_start_full_disables_decompiler_switch_on_giant_binary() -> None:
    from types import SimpleNamespace

    from ghidra_mcp.analyzers import DECOMPILER_SWITCH_ONE_TIME_ANALYZER
    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools.operations import register_operation_tools

    giant_prog = _FakeProgram(
        fmt="Mac OS X Mach-O",
        blocks=[_FakeBlock(80 * 1024 * 1024, initialized=True, execute=True)],
    )

    class _GiantWs:
        def contains(self, pid: str) -> bool:
            return pid == "giant-1"

        def get(self, pid: str) -> object:
            return SimpleNamespace(getCurrentProgram=lambda: giant_prog)

        def analyzer_names(self, pid: str) -> list[str]:
            return [DECOMPILER_SWITCH_ANALYZER, DECOMPILER_SWITCH_ONE_TIME_ANALYZER]

    submitted: list[object] = []

    class _FakeJobs:
        def create_and_submit(self, pid: str, submit: object, plan: object) -> dict[str, str]:
            submitted.append(plan)
            return {"analysis_job_id": "job-giant", "program_id": pid, "status": "queued"}

    reg = ToolRegistry(max_default_tools=None)
    register_operation_tools(reg, _GiantWs(), _FakeJobs(), lambda _jid: None)  # type: ignore[arg-type]
    analysis_start = reg.get("analysis_start").handler
    analysis_start(program_id="giant-1", profile="full")

    assert len(submitted) == 1
    plan_analyzers = dict(submitted[0].analyzers)  # type: ignore[attr-defined]
    assert plan_analyzers[DECOMPILER_SWITCH_ANALYZER] is False
    assert plan_analyzers[DECOMPILER_SWITCH_ONE_TIME_ANALYZER] is False

