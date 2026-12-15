import asyncio
from pathlib import Path

import pytest

HTTP = {"public_url": "https://mcp.example", "auth_token": "test-token-0123456789012345678901"}


class FakePyGhidra:
    def __init__(self) -> None:
        self.started = False

    def start(self, *, install_dir: Path) -> object:
        self.started = True
        return install_dir


def test_service_builds_default_catalog_without_starting_jvm(tmp_path: Path) -> None:
    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    fake = FakePyGhidra()
    storage_root = tmp_path / "projects"
    settings = Settings(install_dir=install_dir, storage_root=storage_root, **HTTP)

    service = create_service(settings, pyghidra_module=fake)
    tools = asyncio.run(service.app.list_tools())

    assert len(tools) == 7
    assert {tool.name for tool in tools} == {
        "workspace",
        "decompile",
        "inspect",
        "search",
        "edit",
        "ghidra_exec",
        "feedback",
    }
    assert fake.started is False
    assert service.settings is settings
    assert service.workspace.project_location == storage_root.resolve()
    assert service.analysis_jobs.journal.path == storage_root.resolve() / "analysis_jobs.sqlite3"


def test_service_recovers_persisted_nonterminal_job_as_interrupted(tmp_path: Path) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal
    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    storage_root = tmp_path / "projects"
    storage_root.mkdir()
    journal = AnalysisJobJournal(storage_root / "analysis_jobs.sqlite3")
    created = journal.create("program-1")

    service = create_service(
        Settings(install_dir=install_dir, storage_root=storage_root, **HTTP),
        pyghidra_module=FakePyGhidra(),
    )

    assert service.analysis_jobs.get(created["analysis_job_id"])["status"] == "interrupted"


def test_service_shutdown_cancels_jobs_before_closing_workspace_and_executor() -> None:
    from types import SimpleNamespace

    from ghidra_mcp.service import MCPService

    events = []

    class App:
        def run(self, *, transport):
            events.append(("app", transport))

    class Jobs:
        def request_shutdown(self):
            events.append("request_shutdown")

    class Workspace:
        def close_all(self):
            events.append("close_all")

    class Executor:
        def close(self, finalizer=None):
            # Drains running calls, then runs the finalizer on a worker.
            events.append("tool_close")
            finalizer()

    class AnalysisExecutor:
        def close(self, finalizer=None):
            events.append("analysis_close")

    class ControlExecutor:
        def shutdown(self):
            events.append("control_shutdown")

    class StorageLock:
        def release(self):
            events.append("lock_release")

    service = MCPService(
        settings=SimpleNamespace(),
        app=App(),
        workspace=Workspace(),
        analysis_jobs=Jobs(),
        tool_executor=Executor(),
        analysis_executor=AnalysisExecutor(),
        control_executor=ControlExecutor(),
        storage_lock=StorageLock(),
    )

    service.run()

    assert events == [
        ("app", "streamable-http"),
        "request_shutdown",
        "analysis_close",
        "tool_close",
        "close_all",
        "control_shutdown",
        "lock_release",
    ]


def test_service_storage_root_lock_is_exclusive_and_precedes_journal_recovery(
    tmp_path: Path,
) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    storage_root = tmp_path / "projects"
    settings = Settings(install_dir=install_dir, storage_root=storage_root, **HTTP)
    first = create_service(settings, pyghidra_module=FakePyGhidra())
    journal = AnalysisJobJournal(storage_root / "analysis_jobs.sqlite3")
    queued = journal.create("program-1")

    with pytest.raises(ConfigurationError, match="已被另一个进程"):
        create_service(settings, pyghidra_module=FakePyGhidra())

    assert journal.get(queued["analysis_job_id"])["status"] == "queued"
    assert (storage_root / ".ghidra-mcp.lock").stat().st_mode & 0o777 == 0o600

    first.shutdown()
    replacement = create_service(settings, pyghidra_module=FakePyGhidra())
    try:
        assert replacement.analysis_jobs.get(queued["analysis_job_id"])["status"] == ("interrupted")
    finally:
        replacement.shutdown()


def test_http_service_requires_token_even_for_direct_settings(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = Settings(
        install_dir=install_dir,
        input_root=tmp_path,
        auth_token="   ",
    )

    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_AUTH_TOKEN"):
        create_service(settings, pyghidra_module=FakePyGhidra())


def test_http_service_rejects_weak_token_even_for_direct_settings(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = Settings(
        install_dir=install_dir,
        input_root=tmp_path,
        public_url="https://mcp.example",
        auth_token="short-token",
    )

    with pytest.raises(ConfigurationError, match="32"):
        create_service(settings, pyghidra_module=FakePyGhidra())


@pytest.mark.parametrize(
    "auth_token",
    [" " + "x" * 32, "x" * 32 + " ", "x" + " " * 31],
)
def test_http_service_rejects_token_with_edge_whitespace_even_for_direct_settings(
    tmp_path: Path, auth_token: str
) -> None:
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = Settings(
        install_dir=install_dir,
        input_root=tmp_path,
        public_url="https://mcp.example",
        auth_token=auth_token,
    )

    with pytest.raises(ConfigurationError, match="首尾空白"):
        create_service(settings, pyghidra_module=FakePyGhidra())


def test_http_service_requires_public_url_even_for_direct_settings(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = Settings(
        install_dir=install_dir,
        input_root=tmp_path,
        auth_token="test-token-0123456789012345678901",
    )

    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_PUBLIC_URL"):
        create_service(settings, pyghidra_module=FakePyGhidra())


def test_too_old_ghidra_error_reaches_mcp_client_without_install_path(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from mcp.shared.memory import create_connected_server_and_client_session

    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "private-host-location" / "ghidra_12.1.4_PUBLIC"
    properties = install_dir / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True)
    properties.write_text("application.version=12.1.4\n", encoding="utf-8")
    binary = tmp_path / "inputs" / "sample.so"
    binary.parent.mkdir()
    binary.write_bytes(b"\x7fELF")
    fake = FakePyGhidra()
    service = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "projects",
            input_root=binary.parent,
            **HTTP,
        ),
        pyghidra_module=fake,
    )

    async def call_program_open() -> object:
        async with create_connected_server_and_client_session(service.app._mcp_server) as client:
            return await client.call_tool(
                "workspace",
                {"action": "open", "args": {"binary_path": str(binary), "analyze": False}},
            )

    try:
        with caplog.at_level(logging.ERROR, logger="ghidra_mcp.runtime"):
            result = asyncio.run(call_program_open())
    finally:
        service.shutdown()

    assert result.isError is True
    client_text = "\n".join(getattr(item, "text", "") for item in result.content)
    assert "Ghidra 12.1.4 低于最低支持版本 12.2.0" in client_text
    assert "GHIDRA_INSTALL_DIR" in client_text
    assert "private-host-location" not in client_text
    assert str(install_dir.resolve()) not in client_text
    assert fake.started is False
    assert any(
        str(install_dir.resolve()) in record.getMessage()
        for record in caplog.records
        if record.name == "ghidra_mcp.runtime"
    )


def test_service_prewarm_schedules_single_pass_index_and_wires_close_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import service
    from ghidra_mcp.config import Settings

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    scheduled: list[tuple[str, list[str], bool]] = []

    orig_schedule = service.PreWarmCoordinator.schedule

    def recording_schedule(self, program_id, tasks, *, hold_read_lock=True):
        scheduled.append((program_id, [name for name, _fn in tasks], hold_read_lock))
        return orig_schedule(self, program_id, tasks, hold_read_lock=hold_read_lock)

    monkeypatch.setattr(service.PreWarmCoordinator, "schedule", recording_schedule)
    svc = service.create_service(
        Settings(install_dir=install_dir, storage_root=tmp_path / "projects", **HTTP),
        pyghidra_module=FakePyGhidra(),
    )
    try:
        assert svc.workspace._prewarm_hook is not None
        assert svc.workspace._close_hook == svc.triage_plugin.clear_program
        svc.workspace._prewarm_hook("prog-1")
        # Memory mirror + single-pass index task (no 3-way concurrent ProgramDB contention).
        assert scheduled == [
            ("prog-1", ["memory_mirror"], True),
            ("prog-1", ["index:all"], False),
        ]
    finally:
        svc.shutdown()
