from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.programs import register_program_tools


class _FakeProgram:
    def __init__(self, name: str) -> None:
        self._name = name
        self.changed = False
        self.saved = 0

    def getName(self) -> str:
        return self._name

    def isChanged(self) -> bool:
        return self.changed

    def save(self, _comment: str, _monitor: Any) -> None:
        self.saved += 1
        self.changed = False

    def getOptions(self, _name: str) -> Any:
        class _Opts:
            def getString(self, _k: str, default: str | None) -> str | None:
                return default

        return _Opts()


class _FakeApi:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program


class _FakePyGhidra:
    def __init__(self) -> None:
        self.open_projects: set[str] = set()
        self.closed_projects: list[str] = []

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self, _timeout: int = 0) -> object:
        return object()

    @contextmanager
    def _program_context_factory(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        **_extra: Any,
    ) -> Iterator[_FakeApi]:
        assert project_location is not None and project_name is not None
        (project_location / f"{project_name}.gpr").write_bytes(b"gpr-header")
        rep_dir = project_location / f"{project_name}.rep"
        rep_dir.mkdir(exist_ok=True)
        (rep_dir / "project.prp").write_bytes(b"prop-data")
        sub_dir = rep_dir / "idata" / "00"
        sub_dir.mkdir(parents=True, exist_ok=True)
        (sub_dir / "00000000.db").write_bytes(b"x" * 128)
        lock_file = project_location / f"{project_name}.lock"
        lock_file.write_bytes(b"lock")
        self.open_projects.add(project_name)
        try:
            yield _FakeApi(_FakeProgram(binary.name))
        finally:
            self.open_projects.discard(project_name)
            self.closed_projects.append(project_name)
            lock_file.unlink(missing_ok=True)


class _FakeJobs:
    def __init__(self) -> None:
        self.active_programs: set[str] = set()
        self.reserved_closes: list[str] = []

    def active_job_for(self, program_id: str) -> dict[str, str] | None:
        if program_id in self.active_programs:
            return {"analysis_job_id": "job-active", "status": "running", "profile": "fast"}
        return None

    def has_active_for(self, program_id: str) -> bool:
        return program_id in self.active_programs

    @contextmanager
    def reserve_close(self, program_id: str) -> Iterator[None]:
        if program_id in self.active_programs:
            raise RuntimeError("program_busy：程序仍有活跃分析任务")
        self.reserved_closes.append(program_id)
        yield


def _make_install_dir(tmp_path: Path) -> Path:
    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2.0\n", encoding="utf-8")
    return install_dir


def _populate_sidecars(projects: Path, project_name: str) -> dict[str, int]:
    files = {
        f"{project_name}.lock": b"stale-lock",
        f"{project_name}.lock~": b"stale-tilde",
        f"{project_name}.mcp_index.sqlite3": b"idx" * 10,
        f"{project_name}.mcp_index.sqlite3-wal": b"wal" * 5,
        f"{project_name}.mcp_index.sqlite3-shm": b"shm" * 4,
        f"{project_name}.mcp_decomp.sqlite3": b"dec" * 12,
        f"{project_name}.mcp_decomp.sqlite3-wal": b"dw" * 6,
        f"{project_name}.mcp_decomp.sqlite3-shm": b"ds" * 3,
        f"{project_name}.mcp_xrefs.bin": b"xref" * 16,
        f"{project_name}.mcp_mem.bin": b"mem" * 32,
        f"{project_name}.mcp_mem.meta.json": b'{"blocks":[]}',
        f"{project_name}.mcp_seeds.json": b'{"functions":[]}',
        f"{project_name}.mcp_objc.json": b'{"classes":[]}',
    }
    sizes: dict[str, int] = {}
    for name, payload in files.items():
        (projects / name).write_bytes(payload)
        sizes[name] = len(payload)
    return sizes


def test_delete_closed_program_purges_project_and_sidecars_without_touching_others(
    tmp_path: Path,
) -> None:
    fake = _FakePyGhidra()
    projects = tmp_path / "projects"
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=projects,
        input_root=tmp_path,
        max_open_programs=0,
        program_idle_seconds=0,
    )
    bin_a = tmp_path / "alpha.bin"
    bin_b = tmp_path / "beta.bin"
    bin_a.write_bytes(b"alpha-binary")
    bin_b.write_bytes(b"beta-binary")

    pid_a = workspace.open(bin_a, analyze=False)
    pid_b = workspace.open(bin_b, analyze=False)
    proj_a = workspace._programs[pid_a].project_key[1]
    proj_b = workspace._programs[pid_b].project_key[1]

    # Service lock and sibling project must survive deletion of A.
    service_lock = projects / ".ghidra-mcp.lock"
    service_lock.write_text("service", encoding="utf-8")

    workspace.close(pid_a)
    assert pid_a in workspace._explicitly_closed
    assert any(item["program_id"] == pid_a for item in workspace.list_open(include_restorable=True))

    _populate_sidecars(projects, proj_a)
    _populate_sidecars(projects, proj_b)

    # Calculate expected bytes for project A before deletion.
    expected_entries = {
        f"{proj_a}.gpr",
        f"{proj_a}.rep",
        f"{proj_a}.lock",
        f"{proj_a}.lock~",
        f"{proj_a}.mcp_session.json",
        f"{proj_a}.mcp_index.sqlite3",
        f"{proj_a}.mcp_index.sqlite3-wal",
        f"{proj_a}.mcp_index.sqlite3-shm",
        f"{proj_a}.mcp_decomp.sqlite3",
        f"{proj_a}.mcp_decomp.sqlite3-wal",
        f"{proj_a}.mcp_decomp.sqlite3-shm",
        f"{proj_a}.mcp_xrefs.bin",
        f"{proj_a}.mcp_mem.bin",
        f"{proj_a}.mcp_mem.meta.json",
        f"{proj_a}.mcp_seeds.json",
        f"{proj_a}.mcp_objc.json",
    }
    expected_bytes = sum(
        ProgramWorkspace._measure_path_bytes(projects / name) for name in expected_entries
    )

    # Use 8-char prefix of closed/restorable program A.
    result = workspace.delete_program(pid_a[:8], force=False)

    assert result["program_id"] == pid_a
    assert result["deleted"] is True
    assert set(result["removed_paths"]) == expected_entries
    assert result["freed_bytes"] == expected_bytes
    assert str(projects) not in str(result)

    # All files for A are gone; A is no longer restorable or in _explicitly_closed.
    for name in expected_entries:
        assert not (projects / name).exists(), f"{name} should be deleted"
    assert pid_a not in workspace._explicitly_closed
    assert not any(
        item["program_id"] == pid_a for item in workspace.list_open(include_restorable=True)
    )

    # Service lock and project B are completely untouched.
    assert service_lock.is_file()
    assert (projects / f"{proj_b}.gpr").is_file()
    assert (projects / f"{proj_b}.rep").is_dir()
    assert (projects / f"{proj_b}.mcp_index.sqlite3").is_file()
    assert workspace.contains(pid_b)

    # Deleting A a second time fails cleanly.
    with pytest.raises(ToolInputError, match="不存在"):
        workspace.delete_program(pid_a)

    workspace.close_all()


def test_delete_open_program_requires_force_and_force_closes_cleanly(tmp_path: Path) -> None:
    fake = _FakePyGhidra()
    projects = tmp_path / "projects"
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=projects,
        input_root=tmp_path,
        max_open_programs=0,
        program_idle_seconds=0,
    )
    binary = tmp_path / "open.bin"
    binary.write_bytes(b"open-binary")

    pid = workspace.open(binary, analyze=False)
    proj = workspace._programs[pid].project_key[1]
    _populate_sidecars(projects, proj)

    with pytest.raises(
        ToolInputError,
        match="程序会话仍处于打开状态，请先 program\\(action='close'\\) 或传 force=True 强制删除",
    ):
        workspace.delete_program(pid, force=False)

    assert workspace.contains(pid)
    assert (projects / f"{proj}.gpr").is_file()

    # Force-delete via prefix closes cleanly first, then purges all artifacts.
    result = workspace.delete_program(pid[:10], force=True)
    assert result["program_id"] == pid
    assert result["deleted"] is True
    assert f"{proj}.gpr" in result["removed_paths"]
    assert f"{proj}.rep" in result["removed_paths"]
    assert f"{proj}.mcp_session.json" in result["removed_paths"]
    assert result["freed_bytes"] > 0
    assert proj in fake.closed_projects
    assert not workspace.contains(pid)
    assert pid not in workspace._explicitly_closed
    assert not (projects / f"{proj}.gpr").exists()
    assert not (projects / f"{proj}.rep").exists()


def test_delete_refuses_when_analysis_active(tmp_path: Path) -> None:
    fake = _FakePyGhidra()
    projects = tmp_path / "projects"
    analyzing: set[str] = set()
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=projects,
        input_root=tmp_path,
        max_open_programs=0,
        program_idle_seconds=0,
        is_analysis_active=lambda pid: pid in analyzing,
    )
    binary = tmp_path / "analyzing.bin"
    binary.write_bytes(b"analyzing-binary")

    pid = workspace.open(binary, analyze=False)
    proj = workspace._programs[pid].project_key[1]
    analyzing.add(pid)

    for force in (False, True):
        with pytest.raises(ToolInputError, match="analysis_cancel"):
            workspace.delete_program(pid, force=force)
        assert workspace.contains(pid)
        assert (projects / f"{proj}.gpr").is_file()

    analyzing.clear()
    workspace.close_all()


def test_delete_invalid_or_unknown_program_id_raises_tool_input_error(tmp_path: Path) -> None:
    fake = _FakePyGhidra()
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=tmp_path / "projects",
    )
    with pytest.raises(ToolInputError, match="不能为空"):
        workspace.delete_program("   ")
    with pytest.raises(ToolInputError, match="不存在"):
        workspace.delete_program("deadbeef00000000")


def test_program_delete_tool_preserves_filestore_binary_and_allows_reopen(
    tmp_path: Path, transfer
) -> None:
    fake = _FakePyGhidra()
    projects = tmp_path / "projects"
    jobs = _FakeJobs()
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=projects,
        input_root=tmp_path,
        max_open_programs=0,
        program_idle_seconds=0,
        is_analysis_active=jobs.has_active_for,
    )
    registry = ToolRegistry()
    register_program_tools(registry, workspace, jobs, lambda _jid: None, transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}

    assert "program_delete" in tools
    ann = tools["program_delete"].annotations
    assert ann is not None
    assert ann.readOnlyHint is False
    assert ann.destructiveHint is True
    assert ann.idempotentHint is False
    assert ann.openWorldHint is False

    stored = transfer.store.add_export(
        "target.bin",
        lambda stream: stream.write(b"\xcf\xfa\xed\xfe" + b"A" * 64),
        kind="upload",
    )
    blob_path = transfer.store.blob_path(stored.file_id)
    assert blob_path.is_file()

    opened = tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    pid = opened["program_id"]
    proj = workspace._programs[pid].project_key[1]
    _populate_sidecars(projects, proj)

    # Guard via analysis_jobs.
    jobs.active_programs.add(pid)
    with pytest.raises(ToolInputError, match="analysis_cancel"):
        tools["program_delete"].handler(pid, force=True)
    jobs.active_programs.clear()

    # Refuses open session when force=False.
    with pytest.raises(ToolInputError, match="force=True"):
        tools["program_delete"].handler(pid, force=False)

    # Force delete reserves close, closes, and purges Ghidra project + caches.
    deleted = tools["program_delete"].handler(pid, force=True)
    assert deleted["program_id"] == pid
    assert deleted["deleted"] is True
    assert deleted["freed_bytes"] > 0
    assert pid in jobs.reserved_closes
    assert not (projects / f"{proj}.gpr").exists()
    assert not (projects / f"{proj}.rep").exists()

    # Source binary in FileStore MUST still be intact!
    assert blob_path.is_file()
    assert transfer.store.get(stored.file_id).file_id == stored.file_id

    # Re-opening the same file_id succeeds cleanly.
    reopened = tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    assert reopened["program_id"] == pid
    assert reopened["reused"] is False
    assert (projects / f"{proj}.gpr").is_file()

    workspace.close_all()
