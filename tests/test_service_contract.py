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

    assert len(tools) == 58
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
        def run_sync(self, function):
            events.append("run_sync")
            function()

        def shutdown(self):
            events.append("shutdown")

    class AnalysisExecutor:
        def shutdown(self):
            events.append("analysis_shutdown")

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
        "analysis_shutdown",
        "run_sync",
        "close_all",
        "shutdown",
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
