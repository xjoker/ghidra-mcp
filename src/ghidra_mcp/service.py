"""完整 MCP 服务对象的装配与退出清理。"""

from dataclasses import dataclass, field
import errno
import os
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from .catalog import build_default_registry
from .concurrency import ProgramLocks
from .config import (
    ConfigurationError,
    Settings,
    normalize_http_public_url,
    validate_http_auth_token,
)
from .files import FileStore, FileTransfer, TransferTickets
from .runtime import GhidraRuntime, ProgramWorkspace
from .server import ControlToolExecutor, GhidraToolExecutor, create_mcp_app


class StorageRootLock:
    """持有 storage root 的进程级排他锁，防止共享卷双实例写入。"""

    def __init__(self, storage_root: Path) -> None:
        storage_root.mkdir(parents=True, exist_ok=True)
        self.path = storage_root / ".ghidra-mcp.lock"
        self._fd: int | None = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(self._fd, 0o600)
            try:
                import fcntl
            except ImportError as error:
                raise ConfigurationError(
                    "当前平台不支持 storage root 进程锁；仅支持 POSIX flock"
                ) from error
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                raise ConfigurationError(
                    f"storage root 已被另一个进程占用：{storage_root}"
                ) from error
        except BaseException:
            os.close(self._fd)
            self._fd = None
            raise

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@dataclass(slots=True)
class MCPService:
    settings: Settings
    app: FastMCP
    workspace: ProgramWorkspace
    analysis_jobs: AnalysisJobManager
    tool_executor: GhidraToolExecutor
    analysis_executor: GhidraToolExecutor
    control_executor: ControlToolExecutor
    storage_lock: StorageRootLock
    _shutdown: bool = field(default=False, init=False, repr=False)

    def run(self) -> None:
        try:
            self.app.run(transport="streamable-http")
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        if self._shutdown:
            return
        self._shutdown = True
        try:
            self.analysis_jobs.request_shutdown()
        finally:
            try:
                # 先让分析线程退出（监视器已取消），再关闭程序，避免关闭正被分析的程序。
                self.analysis_executor.shutdown()
            finally:
                try:
                    self.tool_executor.run_sync(self.workspace.close_all)
                finally:
                    try:
                        self.tool_executor.shutdown()
                    finally:
                        try:
                            self.control_executor.shutdown()
                        finally:
                            self.storage_lock.release()


def create_service(settings: Settings, *, pyghidra_module: Any | None = None) -> MCPService:
    if settings.install_dir is None:
        raise ConfigurationError("必须通过 GHIDRA_INSTALL_DIR 或 TOML 配置 Ghidra 安装目录")
    validate_http_auth_token(settings.auth_token)
    public_url = normalize_http_public_url(settings.public_url)
    runtime = GhidraRuntime(
        settings.install_dir,
        pyghidra_module=pyghidra_module,
        analysis_timeout_seconds=settings.analysis_timeout_seconds,
        jvm_max_heap=settings.jvm_max_heap,
    )
    workspace = ProgramWorkspace(
        runtime,
        project_location=settings.storage_root,
        input_root=settings.input_root,
    )
    assert workspace.project_location is not None
    storage_lock = StorageRootLock(workspace.project_location)
    tool_executor = GhidraToolExecutor(max_workers=settings.tool_workers, name="ghidra-mcp-tool")
    analysis_executor = GhidraToolExecutor(
        max_workers=settings.analysis_workers, name="ghidra-mcp-analysis"
    )
    control_executor = ControlToolExecutor()
    program_locks = ProgramLocks()
    try:
        analysis_jobs = AnalysisJobManager(
            AnalysisJobJournal(workspace.project_location / "analysis_jobs.sqlite3"),
            workspace,
            program_locks,
        )
        transfer = FileTransfer(
            store=FileStore(
                workspace.project_location / "files",
                pending_ttl_seconds=settings.transfer_ttl_seconds,
            ),
            tickets=TransferTickets(ttl_seconds=settings.transfer_ttl_seconds),
            public_url=public_url,
            max_upload_bytes=settings.max_upload_bytes,
        )
        registry = build_default_registry(
            workspace,
            analysis_jobs,
            lambda job_id: analysis_executor.submit(analysis_jobs.run, job_id),
            transfer,
        )
        app = create_mcp_app(
            registry,
            host=settings.host,
            port=settings.port,
            auth_token=settings.auth_token,
            public_url=public_url,
            tool_executor=tool_executor,
            control_executor=control_executor,
            program_locks=program_locks,
            program_guard=analysis_jobs.ensure_idle,
            transfer=transfer,
        )
        return MCPService(
            settings=settings,
            app=app,
            workspace=workspace,
            analysis_jobs=analysis_jobs,
            tool_executor=tool_executor,
            analysis_executor=analysis_executor,
            control_executor=control_executor,
            storage_lock=storage_lock,
        )
    except BaseException:
        try:
            analysis_executor.shutdown()
            tool_executor.shutdown()
        finally:
            try:
                control_executor.shutdown()
            finally:
                storage_lock.release()
        raise
