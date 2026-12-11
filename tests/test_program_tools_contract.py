from contextlib import contextmanager
from pathlib import Path
import threading
import time

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError


class FakeCompilerSpec:
    def getCompilerSpecID(self) -> str:
        return "default"


class FakeSourceLanguage:
    def __init__(self, value: str) -> None:
        self.value = value

    def getIdAsString(self) -> str:
        return self.value


class FakeOptions:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values

    def contains(self, name: str) -> bool:
        return name in self.values

    def getValueAsString(self, name: str) -> str:
        return self.values[name]


class FakeStateOptions:
    def getString(self, _name: str, default: str | None) -> str | None:
        return default


class FakeProgram:
    created_with = "12.2"

    def getSourceLanguageIDs(self) -> set[FakeSourceLanguage]:
        return {FakeSourceLanguage("Swift"), FakeSourceLanguage("Objective-C")}

    def getOptions(self, name: str) -> FakeOptions:
        if name == "ghidra-mcp":
            return FakeStateOptions()
        assert name == "Program Information"
        values = {
            "Executable Format": "Mach-O",
            "Executable MD5": "m" * 32,
            "Executable SHA256": "s" * 64,
            "Date Created": "Mon Dec 01 00:00:00 UTC 2026",
            "Unrelated Option": "ignored",
        }
        if self.created_with is not None:
            values["Created With Ghidra Version"] = self.created_with
        return FakeOptions(values)

    def save(self, _: str, __: object) -> None:
        pass

    def getName(self) -> str:
        return "sample.bin"

    def getLanguageID(self) -> str:
        return "x86:LE:64:default"

    def getCompilerSpec(self) -> FakeCompilerSpec:
        return FakeCompilerSpec()

    def getImageBase(self) -> str:
        return "00400000"

    def getExecutableFormat(self) -> str:
        return "Executable and Linking Format (ELF)"

    def getMinAddress(self) -> str:
        return "00400000"

    def getMaxAddress(self) -> str:
        return "00401fff"


class FakeAPI:
    def __init__(self, binary: Path) -> None:
        self.binary = binary

    def getCurrentProgram(self) -> FakeProgram:
        return FakeProgram()


class FakePyGhidra:
    def __init__(self) -> None:
        self.open_options: list[dict[str, object]] = []

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self) -> object:
        return object()

    @contextmanager
    def _program_context_factory(self, binary_path: Path, **options: object):
        self.open_options.append(options)
        yield FakeAPI(binary_path)


class FakeJobs:
    def __init__(self) -> None:
        self.created: list[str] = []
        self.active_programs: set[str] = set()

    def active_job_for(self, program_id: str) -> None:
        return None

    def create_and_submit(self, program_id: str, submit, plan=None) -> dict[str, str | None]:
        self.created.append(program_id)
        job = {
            "analysis_job_id": "job-1",
            "program_id": program_id,
            "status": "queued",
            "created_at": "now",
            "started_at": None,
            "finished_at": None,
            "cancel_reason": None,
            "error": None,
        }
        submit("job-1")
        return job

    def has_active_for(self, program_id: str) -> bool:
        return program_id in self.active_programs

    @contextmanager
    def reserve_close(self, program_id: str):
        if program_id in self.active_programs:
            raise RuntimeError("program_busy：程序仍有活跃分析任务")
        yield


def write_ghidra_version(install_dir: Path) -> None:
    properties = install_dir / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True)
    properties.write_text("application.version=12.2\n", encoding="utf-8")


def test_program_tools_cover_open_list_info_and_close(
    tmp_path: Path, transfer, monkeypatch
) -> None:
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing-demangler"))
    from ghidra_mcp.tools.programs import register_program_tools

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    fake = FakePyGhidra()
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=fake), input_root=tmp_path
    )
    registry = ToolRegistry()
    jobs = FakeJobs()
    submitted: list[str] = []

    register_program_tools(registry, workspace, jobs, submitted.append, transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}

    assert list(tools) == [
        "program_open",
        "program_loaders",
        "program_list",
        "program_info",
        "program_close",
        "program_delete",
    ]
    close_annotations = tools["program_close"].annotations
    assert close_annotations is not None
    assert close_annotations.readOnlyHint is False
    assert close_annotations.destructiveHint is True
    assert close_annotations.idempotentHint is False
    assert close_annotations.openWorldHint is False

    opened = tools["program_open"].handler(str(binary), analyze=False)
    program_id = opened["program_id"]
    assert opened == {
        "program_id": program_id,
        "source": {"binary_path": str(binary)},
        "reused": False,
    }
    assert tools["program_list"].handler() == [
        {
            "program_id": program_id,
            "name": "sample.bin",
            "source": {"binary_path": str(binary)},
        }
    ]
    assert tools["program_info"].handler(program_id) == {
        "program_id": program_id,
        "source": {"binary_path": str(binary)},
        "name": "sample.bin",
        "language": "x86:LE:64:default",
        "compiler": "default",
        "image_base": "00400000",
        "format": "Executable and Linking Format (ELF)",
        "min_address": "00400000",
        "max_address": "00401fff",
        "function_count": None,
        "source_languages": ["Objective-C", "Swift"],
        "swift_demangler_available": False,
        "created_with_ghidra_version": "12.2",
        "reanalysis_recommended": False,
        "program_options": {
            "Executable Format": "Mach-O",
            "Executable MD5": "m" * 32,
            "Executable SHA256": "s" * 64,
            "Created With Ghidra Version": "12.2",
            "Date Created": "Mon Dec 01 00:00:00 UTC 2026",
        },
        "analysis_profile": None,
        "objc_messages": None,
        "jvm_max_heap_mb": None,
    }
    assert tools["program_close"].handler(program_id) == {"closed": program_id}
    assert tools["program_list"].handler() == []

    analyzing = tools["program_open"].handler(str(binary), analyze=True)
    analyzing_id = analyzing["program_id"]
    assert analyzing == {
        "program_id": analyzing_id,
        "source": {"binary_path": str(binary)},
        "reused": False,
        "analysis_job_id": "job-1",
        "status": "queued",
        "analysis_profile": "fast",
    }
    assert len(fake.open_options) == 2
    assert all(options["analyze"] is False for options in fake.open_options)
    assert jobs.created == [analyzing_id]
    assert submitted == ["job-1"]

    jobs.active_programs.add(analyzing_id)
    with pytest.raises(RuntimeError, match="program_busy"):
        tools["program_close"].handler(analyzing_id)
    jobs.active_programs.clear()
    assert tools["program_close"].handler(analyzing_id) == {"closed": analyzing_id}


def test_program_open_closes_new_context_when_job_scheduling_fails(
    tmp_path: Path, transfer
) -> None:
    from ghidra_mcp.tools.programs import register_program_tools

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
        input_root=tmp_path,
    )

    class FailingJobs(FakeJobs):
        def active_job_for(self, program_id: str):
            return None

        def create_and_submit(self, program_id: str, submit, plan=None):
            raise RuntimeError("executor unavailable")

    registry = ToolRegistry()
    register_program_tools(registry, workspace, FailingJobs(), lambda _job_id: None, transfer)
    program_open = registry.enabled_tools()[0].handler

    with pytest.raises(RuntimeError, match="executor unavailable"):
        program_open(str(binary), analyze=True)

    assert workspace.list_open() == []


@pytest.mark.parametrize(
    ("created_with", "expected"),
    [("12.1", True), ("11.3.2", True), ("12.2", False), ("12.2.1", False), ("13.0", False)],
)
def test_program_info_recommends_reanalysis_for_projects_from_older_ghidra(
    tmp_path: Path, created_with: str | None, expected: bool
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
        input_root=tmp_path,
    )
    program_id = workspace.open(binary, analyze=False)
    FakeProgram.created_with = created_with
    try:
        info = workspace.describe(program_id)
    finally:
        FakeProgram.created_with = "12.2"

    assert info["reanalysis_recommended"] is expected
    assert info["created_with_ghidra_version"] == created_with


def test_program_info_reports_unknown_creation_version_without_recommending_reanalysis(
    tmp_path: Path,
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra())
    )
    program_id = workspace.open(binary, analyze=False)
    FakeProgram.created_with = None
    try:
        info = workspace.describe(program_id)
    finally:
        FakeProgram.created_with = "12.2"

    assert info["created_with_ghidra_version"] is None
    assert info["reanalysis_recommended"] is False
    assert "Created With Ghidra Version" not in info["program_options"]


def _zip_with_members(members: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_member_programs_report_source_not_store_paths_and_group_by_parent(
    tmp_path: Path, transfer, monkeypatch
) -> None:
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing-demangler"))
    from ghidra_mcp.tools.programs import register_program_tools

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
        input_root=tmp_path,
        project_location=tmp_path / "projects",
    )
    registry = ToolRegistry()
    register_program_tools(registry, workspace, FakeJobs(), lambda _job: None, transfer)
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}
    thin = b"\xcf\xfa\xed\xfe" + bytes(60)
    archive = transfer.store.add_export(
        "App.ipa",
        lambda stream: stream.write(
            _zip_with_members(
                {
                    "Payload/App.app/Info.plist": b"x",
                    "Payload/App.app/App": thin + b"1",
                    "Payload/App.app/Frameworks/Kit.framework/Kit": thin + b"2",
                }
            )
        ),
        kind="upload",
    )
    other = transfer.store.add_export("o.bin", lambda stream: stream.write(thin + b"3"))

    app = tools["program_open"](
        file_id=archive.file_id, member="Payload/App.app/App", analyze=False
    )
    kit = tools["program_open"](
        file_id=archive.file_id,
        member="Payload/App.app/Frameworks/Kit.framework/Kit",
        analyze=False,
    )
    solo = tools["program_open"](file_id=other.file_id, analyze=False)

    store_root = str(transfer.store.root)
    for result in (
        app,
        kit,
        solo,
        *tools["program_list"](),
        tools["program_info"](app["program_id"]),
    ):
        assert store_root not in str(result) and "path" not in result
    assert app["source"] == {"file_id": archive.file_id, "member": "Payload/App.app/App"}
    group = tools["program_list"](parent_file_id=archive.file_id)
    assert {item["program_id"] for item in group} == {app["program_id"], kit["program_id"]}
    assert tools["program_list"](parent_file_id=other.file_id) == []
    with pytest.raises(ValueError):
        tools["program_list"](parent_file_id="../x")


def test_deterministic_program_id_across_restarts_and_save_cache_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary_a = tmp_path / "a.bin"
    binary_b = tmp_path / "b.bin"
    binary_a.write_bytes(b"binary-a")
    binary_b.write_bytes(b"binary-b")
    projects = tmp_path / "projects"

    ws1 = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
        project_location=projects,
    )
    ws2 = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
        project_location=projects,
    )

    id_a1 = ws1.open(binary_a, analyze=False)
    id_a2 = ws2.open(binary_a, analyze=False)
    id_b1 = ws1.open(binary_b, analyze=False)

    assert id_a1 == id_a2
    assert id_a1 != id_b1
    assert len(id_a1) == 32

    # project_location=None retains non-deterministic random IDs across close/reopen.
    ws_ephemeral = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra()),
    )
    ephemeral_1 = ws_ephemeral.open(binary_a, analyze=False)
    ws_ephemeral.close(ephemeral_1)
    ephemeral_2 = ws_ephemeral.open(binary_a, analyze=False)
    assert ephemeral_1 != ephemeral_2

    # describe() reports function_count when getFunctionManager() is available.
    class FakeFunctionManager:
        def getFunctionCount(self) -> int:
            return 42

    monkeypatch.setattr(
        FakeProgram, "getFunctionManager", lambda _self: FakeFunctionManager(), raising=False
    )
    assert ws1.describe(id_a1)["function_count"] == 42

    # save() invalidates symbols_index and functions_index in _artifact_cache.
    ws1.cached_artifact(id_a1, "symbols_index", lambda: ["s1"])
    ws1.cached_artifact(id_a1, "functions_index", lambda: ["f1"])
    ws1.cached_artifact(id_a1, "other_index", lambda: ["o1"])
    ws1.save(id_a1)
    assert (id_a1, "symbols_index") not in ws1._artifact_cache
    assert (id_a1, "functions_index") not in ws1._artifact_cache
    assert (id_a1, "other_index") in ws1._artifact_cache


def test_transparent_auto_reopen_after_restart_and_explicit_close_guard(
    tmp_path: Path,
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample-binary-for-reopen")
    projects = tmp_path / "projects"

    reopen_calls: list[tuple[Path, str]] = []

    class RestorableFakePyGhidra(FakePyGhidra):
        def __init__(self, delay_reopen: float = 0.0) -> None:
            super().__init__()
            self.delay_reopen = delay_reopen

        @contextmanager
        def _program_context_factory(self, binary_path: Path, **options: object):
            self.open_options.append(options)
            loc = options.get("project_location")
            pname = options.get("project_name")
            if isinstance(loc, Path) and isinstance(pname, str):
                (loc / f"{pname}.gpr").write_text("<PROJECT/>", encoding="utf-8")
            yield FakeAPI(binary_path)

        @contextmanager
        def _existing_project_context_factory(
            self, *, project_location: Path, project_name: str
        ):
            if self.delay_reopen > 0:
                time.sleep(self.delay_reopen)
            reopen_calls.append((project_location, project_name))
            yield FakeAPI(project_location / project_name)

    # 1. Open a program in ws1 so .gpr and .mcp_session.json are persisted on disk.
    ws1 = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=RestorableFakePyGhidra()),
        project_location=projects,
    )
    program_id = ws1.open(binary, analyze=False)
    ws1.close_all()

    # 2. Simulate container restart: brand-new workspace pointing at the same project_location.
    ws2 = ProgramWorkspace(
        GhidraRuntime(
            install_dir=install_dir, pyghidra_module=RestorableFakePyGhidra(delay_reopen=0.05)
        ),
        project_location=projects,
    )
    assert not ws2.contains(program_id)

    # 3. Concurrent get() calls transparently auto-reopen ONCE without duplicate opens.
    results: list[object] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def _worker() -> None:
        try:
            barrier.wait(timeout=5)
            results.append(ws2.get(program_id))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert not errors
    assert len(results) == 4
    assert len({id(api) for api in results}) == 1
    assert len(reopen_calls) == 1
    assert ws2.contains(program_id)
    assert ws2.describe(program_id)["program_id"] == program_id

    # 4. Explicitly closed programs MUST NOT be auto-reopened by get().
    ws2.close(program_id)
    assert not ws2.contains(program_id)
    with pytest.raises(WorkspaceError, match="程序会话不存在"):
        ws2.get(program_id)
    assert len(reopen_calls) == 1

    # 5. Explicitly re-opening clears the closed guard and makes get() work again.
    reopened = ws2.restore_program(program_id)
    assert reopened.program_id == program_id
    assert reopened.reused is False
    assert len(reopen_calls) == 2
    assert ws2.get(program_id) is not None

    # 6. Unknown program_id still raises WorkspaceError.
    with pytest.raises(WorkspaceError, match="程序会话不存在"):
        ws2.get("deadbeef" * 4)

    ws2.close_all()
