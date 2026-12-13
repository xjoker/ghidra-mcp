"""完整 MCP 服务对象的装配与退出清理。"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import errno
import inspect
import logging
import os
from pathlib import Path
import signal
import threading
import time
from typing import Any, Iterator

from mcp.server.fastmcp import FastMCP

from . import search_index
from .analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from .audit_log import AuditLogConfig, FullAuditLogger, set_active_audit_logger
from .catalog import build_default_registry
from .concurrency import ProgramLocks, WeightedAnalysisSemaphore
from .config import (
    ConfigurationError,
    Settings,
    normalize_http_public_url,
    resolve_jvm_max_heap,
    validate_http_auth_token,
)
from .dashboard import collect_dashboard_snapshot
from .dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from .files import FileStore, FileTransfer, TransferTickets
from .hardware import detect_hardware_profile
from .observability import ObservabilityManager, set_active_observability
from .prewarm import PreWarmCoordinator
from .runtime import SIGTERM_NOT_HANDLED, GhidraRuntime, ProgramWorkspace
from .server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    _git_commit,
    _runtime_version,
    create_mcp_app,
)
from .telemetry import ToolTelemetry
from .tools.navigation import unsigned_bytes
from .jadx_plugin import JadxPlugin, JadxPluginConfig
from .symexec_plugin import SymExecPlugin, SymExecPluginConfig
from .triage_plugin import TriagePlugin, TriagePluginConfig
from .unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig


_LOGGER = logging.getLogger(__name__)

# Exit status after a SIGTERM-triggered shutdown: the conventional 128 + signal number,
# the same status `docker stop` reports for a process the signal killed.
_SIGTERM_EXIT_STATUS = 128 + signal.SIGTERM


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


DEFAULT_KEEP_ALIVE_SECONDS = 65


def _git_sha() -> str:
    """Resolve deployment git SHA from ``GHIDRA_MCP_GIT_SHA`` (fallback ``"unknown"``)."""

    configured = os.environ.get("GHIDRA_MCP_GIT_SHA", "").strip()
    return configured or "unknown"


def keep_alive_seconds() -> int:
    """HTTP keep-alive idle timeout; ``GHIDRA_MCP_KEEP_ALIVE_SECONDS`` overrides the default."""

    raw = os.environ.get("GHIDRA_MCP_KEEP_ALIVE_SECONDS", "").strip()
    try:
        value = int(raw) if raw else DEFAULT_KEEP_ALIVE_SECONDS
    except ValueError:
        return DEFAULT_KEEP_ALIVE_SECONDS
    return value if value > 0 else DEFAULT_KEEP_ALIVE_SECONDS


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
    telemetry: ToolTelemetry | None = None
    observability: ObservabilityManager | None = None
    audit_logger: FullAuditLogger | None = None
    triage_plugin: TriagePlugin | None = None
    unidbg_plugin: UnidbgPlugin | None = None
    jadx_plugin: JadxPlugin | None = None
    symexec_plugin: SymExecPlugin | None = None
    prewarm: PreWarmCoordinator | None = None
    dotnet_plugin: DotNetPlugin | None = None
    wasm_plugin: Any | None = None
    js_plugin: Any | None = None
    _shutdown: bool = field(default=False, init=False, repr=False)
    _terminate_requested: threading.Event = field(
        default_factory=threading.Event, init=False, repr=False
    )
    _draining: threading.Event = field(default_factory=threading.Event, init=False, repr=False)

    def run(self) -> None:
        """Serve until the HTTP transport ends, then drain running calls and close all programs.

        The transport ends on a normal return or on SIGTERM. On SIGTERM uvicorn shuts down
        gracefully first (it stops accepting connections and lets open requests finish), then
        analysis jobs are cancelled, running tool calls finish, and ``close_all`` saves and
        releases every program. After a SIGTERM-triggered shutdown this raises
        ``SystemExit(143)``. SIGTERM handling is installed only when called on the main thread,
        because Python accepts signal handlers only there.
        """

        with self._sigterm_handling():
            try:
                self._serve_http()
            finally:
                self._draining.set()
                _LOGGER.info("shutdown: transport stopped; draining running tool calls")
                self.shutdown()
        if self._terminate_requested.is_set():
            raise SystemExit(_SIGTERM_EXIT_STATUS)

    def _serve_http(self) -> None:
        """Serve streamable HTTP with a long uvicorn keep-alive (avoids ECONNRESET on idle reuse)."""

        app = self.app
        build = getattr(app, "streamable_http_app", None)
        settings = getattr(app, "settings", None)
        if not callable(build) or settings is None:
            app.run(transport="streamable-http")
            return
        import anyio
        import uvicorn

        async def _serve() -> None:
            config = uvicorn.Config(
                build(),
                host=settings.host,
                port=settings.port,
                log_level=str(settings.log_level).lower(),
                timeout_keep_alive=keep_alive_seconds(),
            )
            await uvicorn.Server(config).serve()

        anyio.run(_serve)

    def shutdown(self) -> None:
        """Cancel analysis, drain running calls, close all programs, release the storage lock.

        Best effort and idempotent: each step runs even when an earlier one failed.
        """

        if self._shutdown:
            return
        self._shutdown = True
        try:
            self.analysis_jobs.request_shutdown()
        finally:
            try:
                # 先让分析线程退出（监视器已取消），再关闭程序，避免关闭正被分析的程序。
                self.analysis_executor.close()
            finally:
                try:
                    if self.prewarm is not None:
                        self.prewarm.shutdown()
                finally:
                    try:
                        # 先排空仍在工作线程上运行的调用，再关闭程序，避免程序在读写途中被保存或释放。
                        self.tool_executor.close(self.workspace.close_all)
                    finally:
                        try:
                            self.control_executor.shutdown()
                        finally:
                            if self.telemetry is not None:
                                self.telemetry.close()
                            if self.audit_logger is not None:
                                self.audit_logger.close()
                                set_active_audit_logger(None)
                            if self.observability is not None:
                                self.observability.close()
                                set_active_observability(None)
                            if self.triage_plugin is not None:
                                self.triage_plugin.close()
                            if self.unidbg_plugin is not None:
                                close_unidbg = getattr(self.unidbg_plugin, "close", None)
                                if callable(close_unidbg):
                                    close_unidbg()
                            if self.jadx_plugin is not None:
                                close_jadx = getattr(self.jadx_plugin, "close", None)
                                if callable(close_jadx):
                                    close_jadx()
                            if self.symexec_plugin is not None:
                                close_symexec = getattr(self.symexec_plugin, "close", None)
                                if callable(close_symexec):
                                    close_symexec()
                            if self.dotnet_plugin is not None:
                                self.dotnet_plugin.close()
                            if self.wasm_plugin is not None:
                                close_wasm = getattr(self.wasm_plugin, "close", None)
                                if callable(close_wasm):
                                    close_wasm()
                            if self.js_plugin is not None:
                                close_js = getattr(self.js_plugin, "close", None)
                                if callable(close_js):
                                    close_js()
                            self.storage_lock.release()
                            _LOGGER.info("shutdown: finished")

    def _on_sigterm(self, signum: int, _frame: Any) -> Any:
        """SIGTERM handler; also called on a JVM signal thread once the JVM owns SIGTERM.

        Returns ``SIGTERM_NOT_HANDLED`` when called off the main thread, so the JVM forwarder
        falls back to the JVM's own SIGTERM handler.
        """

        if self._draining.is_set() or self._terminate_requested.is_set():
            _LOGGER.warning("SIGTERM received again; shutdown is already in progress")
            return None
        if threading.current_thread() is not threading.main_thread():
            # A JVM signal thread outside uvicorn's serve window (while serving, uvicorn's own
            # handler is the current one and only sets a flag). Only the main thread can unwind
            # the event loop, and _thread.interrupt_main() does not wake a loop idle in
            # select(), so recording the request here would swallow the signal. The JVM's
            # handler takes it instead: Java shutdown hooks run and the process exits 143,
            # without drain or close_all.
            _LOGGER.warning(
                "SIGTERM received on a JVM thread with no transport to stop; "
                "leaving it to the JVM (no drain, no close_all)"
            )
            return SIGTERM_NOT_HANDLED
        self._terminate_requested.set()
        _LOGGER.warning("SIGTERM received; stopping the transport, then draining running calls")
        # Main thread. uvicorn handles SIGTERM itself while serving and re-raises it afterwards;
        # this handler sees it then, or before uvicorn has started serving. SystemExit unwinds
        # the event loop; the finally block in run() still drains and runs close_all.
        raise SystemExit(_SIGTERM_EXIT_STATUS)

    @contextmanager
    def _sigterm_handling(self) -> Iterator[None]:
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        previous_handler = signal.signal(signal.SIGTERM, self._on_sigterm)
        try:
            yield
        finally:
            # None means the previous handler was installed outside Python and cannot be
            # restored. Leaving ours would ignore every later SIGTERM (_draining stays set),
            # so fall back to the default disposition.
            signal.signal(
                signal.SIGTERM,
                signal.SIG_DFL if previous_handler is None else previous_handler,
            )


def _load_wasm_plugin_from_env() -> Any | None:
    try:
        from .wasm_plugin import WasmPlugin
    except ImportError:
        return None
    from_env = getattr(WasmPlugin, "from_env", None)
    if callable(from_env):
        return from_env()
    try:
        from .wasm_plugin import WasmPluginConfig
    except ImportError:
        return None
    return WasmPlugin(WasmPluginConfig.from_env())


def _load_js_plugin_from_env() -> Any | None:
    try:
        from .js_plugin import JsPlugin
    except ImportError:
        return None
    from_env = getattr(JsPlugin, "from_env", None)
    if callable(from_env):
        return from_env()
    try:
        from .js_plugin import JsPluginConfig
    except ImportError:
        return None
    return JsPlugin(JsPluginConfig.from_env())


def create_service(
    settings: Settings,
    *,
    pyghidra_module: Any | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
) -> MCPService:
    if settings.install_dir is None:
        raise ConfigurationError("必须通过 GHIDRA_INSTALL_DIR 或 TOML 配置 Ghidra 安装目录")
    validate_http_auth_token(settings.auth_token)
    public_url = normalize_http_public_url(settings.public_url)
    hardware_profile = detect_hardware_profile(storage_root=settings.storage_root)
    effective_jvm_max_heap = resolve_jvm_max_heap(settings.jvm_max_heap, profile=hardware_profile)
    _LOGGER.info(
        "hardware profile: %s (effective_jvm_max_heap=%s)",
        hardware_profile.summary(),
        effective_jvm_max_heap,
    )
    runtime_kwargs: dict[str, Any] = {
        "pyghidra_module": pyghidra_module,
        "analysis_timeout_seconds": settings.analysis_timeout_seconds,
        "jvm_max_heap": effective_jvm_max_heap,
    }
    if "jvm_extra_args" in inspect.signature(GhidraRuntime.__init__).parameters:
        runtime_kwargs["jvm_extra_args"] = hardware_profile.jvm_extra_args()
    runtime = GhidraRuntime(
        settings.install_dir,
        **runtime_kwargs,
    )
    workspace = ProgramWorkspace(
        runtime,
        project_location=settings.storage_root,
        input_root=settings.input_root,
    )
    assert workspace.project_location is not None
    storage_lock = StorageRootLock(workspace.project_location)
    sweep_locks = getattr(workspace, "sweep_stale_project_locks", None)
    if callable(sweep_locks):
        sweep_locks()
    tool_executor = GhidraToolExecutor(max_workers=settings.tool_workers, name="ghidra-mcp-tool")
    analysis_executor = GhidraToolExecutor(
        max_workers=settings.analysis_workers, name="ghidra-mcp-analysis"
    )
    control_executor = ControlToolExecutor()
    program_locks = ProgramLocks()
    prewarm = PreWarmCoordinator(
        max_workers=hardware_profile.prewarm_workers,
        program_locks=program_locks,
    )

    def _schedule_prewarm(program_id: str) -> None:
        def _warm_memory_mirror(cancel_event: threading.Event) -> object:
            if cancel_event.is_set() or not workspace.contains(program_id):
                return None
            existing = workspace.get_existing_memory_mirror(program_id)
            if existing is not None:
                return existing
            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            get_memory = getattr(program, "getMemory", None)
            if not callable(get_memory):
                return None
            blocks = [
                block
                for block in get_memory().getBlocks()
                if block.isInitialized() and int(block.getSize()) > 0
            ]
            return workspace.get_memory_mirror(program_id, api, blocks, unsigned_bytes)

        def _warm_index_domains(cancel_event: threading.Event) -> object:
            results: dict[str, object] = {}
            for domain in ("functions", "symbols", "strings"):
                if cancel_event.is_set() or not workspace.contains(program_id):
                    break
                results[domain] = search_index.ensure_search_index(
                    workspace,
                    program_id,
                    domain=domain,
                    cancel_event=cancel_event,
                    read_lock_factory=lambda: program_locks.hold_read(program_id),
                )
            return results

        prewarm.schedule(
            program_id,
            [("memory_mirror", _warm_memory_mirror)],
            hold_read_lock=True,
        )
        prewarm.schedule(
            program_id,
            [("index:all", _warm_index_domains)],
            hold_read_lock=False,
        )

    workspace.set_prewarm_hooks(prewarm_hook=_schedule_prewarm, cancel_hook=prewarm.cancel)
    observability: ObservabilityManager | None = None
    audit_logger: FullAuditLogger | None = None
    telemetry: ToolTelemetry | None = None
    triage_plugin: TriagePlugin | None = None
    unidbg_plugin: UnidbgPlugin | None = None
    jadx_plugin: JadxPlugin | None = None
    symexec_plugin: SymExecPlugin | None = None
    dotnet_plugin: DotNetPlugin | None = None
    resolved_wasm_plugin: Any | None = wasm_plugin
    resolved_js_plugin: Any | None = js_plugin
    started_at = time.time()
    try:
        observability = ObservabilityManager(
            enabled=settings.observability_enabled,
            trace_path=workspace.project_location / "telemetry" / "traces.jsonl",
        )
        set_active_observability(observability)
        audit_logger = FullAuditLogger(
            AuditLogConfig.from_env(storage_root=workspace.project_location)
        )
        set_active_audit_logger(audit_logger)
        analysis_jobs = AnalysisJobManager(
            AnalysisJobJournal(workspace.project_location / "analysis_jobs.sqlite3"),
            workspace,
            program_locks,
            weight_semaphore=WeightedAnalysisSemaphore(hardware_profile.analysis_weight_budget),
            observability=observability,
        )
        set_eviction_guards = getattr(workspace, "set_eviction_guards", None)
        if callable(set_eviction_guards):
            set_eviction_guards(
                program_locks=program_locks,
                is_analysis_active=analysis_jobs.has_active_for,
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
        triage_plugin = TriagePlugin(TriagePluginConfig.from_env())
        unidbg_plugin = UnidbgPlugin(UnidbgPluginConfig.from_env())
        unidbg_enabled = bool(
            getattr(unidbg_plugin, "enabled", getattr(unidbg_plugin.config, "enabled", False))
        )
        jadx_plugin = JadxPlugin(JadxPluginConfig.from_env(), file_store=transfer.store)
        jadx_enabled = bool(
            getattr(jadx_plugin, "enabled", getattr(jadx_plugin.config, "enabled", False))
        )
        dotnet_plugin = DotNetPlugin(DotNetPluginConfig.from_env())
        symexec_plugin = SymExecPlugin(SymExecPluginConfig.from_env())
        symexec_enabled = bool(
            getattr(symexec_plugin, "enabled", getattr(symexec_plugin.config, "enabled", False))
        )
        if resolved_wasm_plugin is None:
            resolved_wasm_plugin = _load_wasm_plugin_from_env()
        wasm_enabled = bool(
            resolved_wasm_plugin is not None
            and getattr(
                resolved_wasm_plugin,
                "enabled",
                getattr(getattr(resolved_wasm_plugin, "config", None), "enabled", False),
            )
        )
        if resolved_js_plugin is None:
            resolved_js_plugin = _load_js_plugin_from_env()
        js_enabled = bool(
            resolved_js_plugin is not None
            and getattr(
                resolved_js_plugin,
                "enabled",
                getattr(getattr(resolved_js_plugin, "config", None), "enabled", False),
            )
        )
        set_close_hook = getattr(workspace, "set_close_hook", None)
        if callable(set_close_hook):
            set_close_hook(triage_plugin.clear_program)
        registry = build_default_registry(
            workspace,
            analysis_jobs,
            lambda job_id: analysis_executor.submit(analysis_jobs.run, job_id),
            transfer,
            triage_plugin=triage_plugin,
            unidbg_plugin=unidbg_plugin,
            jadx_plugin=jadx_plugin,
            symexec_plugin=symexec_plugin,
            dotnet_plugin=dotnet_plugin,
            wasm_plugin=resolved_wasm_plugin,
            js_plugin=resolved_js_plugin,
            program_locks=program_locks,
        )
        telemetry = ToolTelemetry(
            workspace.project_location / "telemetry" / "tool_calls.jsonl",
            enabled=settings.observability_enabled,
        )

        def _cache_and_plugin_stats() -> dict[str, object]:
            stats = dict(workspace.cache_stats())
            stats["triage_plugin"] = triage_plugin.status_summary()
            stats["unidbg_plugin"] = unidbg_plugin.status_summary()
            stats["jadx_plugin"] = jadx_plugin.status_summary()
            stats["symexec_plugin"] = symexec_plugin.status_summary()
            stats["dotnet_plugin"] = dotnet_plugin.status_summary()
            if resolved_wasm_plugin is not None:
                wasm_summary = getattr(resolved_wasm_plugin, "status_summary", None) or getattr(
                    resolved_wasm_plugin, "stats", None
                )
                if callable(wasm_summary):
                    stats["wasm_plugin"] = wasm_summary()
            if resolved_js_plugin is not None:
                js_summary = getattr(resolved_js_plugin, "status_summary", None) or getattr(
                    resolved_js_plugin, "stats", None
                )
                if callable(js_summary):
                    stats["js_plugin"] = js_summary()
            stats["hardware"] = hardware_profile.summary()
            stats["prewarm"] = prewarm.stats()
            return stats

        service_ref: list[MCPService | None] = [None]
        resolved_version = _runtime_version()
        resolved_git_commit = _git_commit()
        resolved_git_sha = _git_sha()

        def _dashboard_snapshot() -> dict[str, Any]:
            return collect_dashboard_snapshot(
                service=service_ref[0],
                telemetry_snapshot=telemetry.snapshot() if telemetry is not None else None,
                hardware_profile=hardware_profile,
                started_at=started_at,
                git_commit=resolved_git_commit,
                version=resolved_version,
            )

        app = create_mcp_app(
            registry,
            host=settings.host,
            port=settings.port,
            auth_token=settings.auth_token,
            public_url=public_url,
            version=resolved_version,
            git_commit=resolved_git_commit,
            git_sha=resolved_git_sha,
            tool_executor=tool_executor,
            control_executor=control_executor,
            program_locks=program_locks,
            program_guard=analysis_jobs.ensure_idle,
            transfer=transfer,
            telemetry=telemetry,
            observability=observability,
            cache_stats_provider=_cache_and_plugin_stats,
            dashboard_snapshot_provider=_dashboard_snapshot,
            instructions=triage_plugin.server_instructions(),
            triage_enabled=triage_plugin.enabled,
            unidbg_enabled=unidbg_enabled,
            jadx_enabled=jadx_enabled,
            symexec_enabled=symexec_enabled,
            dotnet_enabled=dotnet_plugin.enabled,
            wasm_enabled=wasm_enabled,
            wasm_plugin=resolved_wasm_plugin,
            js_enabled=js_enabled,
            js_plugin=resolved_js_plugin,
            # Configured roots as given and as resolved: foreign errors naming any of them are
            # hidden from clients even when the text does not look like an absolute path.
            host_paths=(
                settings.install_dir,
                runtime.install_dir,
                settings.storage_root,
                workspace.project_location,
                settings.input_root,
                workspace.input_root,
            ),
        )
        service = MCPService(
            settings=settings,
            app=app,
            workspace=workspace,
            analysis_jobs=analysis_jobs,
            tool_executor=tool_executor,
            analysis_executor=analysis_executor,
            control_executor=control_executor,
            storage_lock=storage_lock,
            telemetry=telemetry,
            observability=observability,
            audit_logger=audit_logger,
            triage_plugin=triage_plugin,
            unidbg_plugin=unidbg_plugin,
            jadx_plugin=jadx_plugin,
            symexec_plugin=symexec_plugin,
            dotnet_plugin=dotnet_plugin,
            wasm_plugin=resolved_wasm_plugin,
            js_plugin=resolved_js_plugin,
            prewarm=prewarm,
        )
        service_ref[0] = service
        return service
    except BaseException:
        try:
            analysis_executor.shutdown()
            prewarm.shutdown()
            tool_executor.shutdown()
        finally:
            try:
                control_executor.shutdown()
            finally:
                if telemetry is not None:
                    telemetry.close()
                if audit_logger is not None:
                    audit_logger.close()
                    set_active_audit_logger(None)
                if observability is not None:
                    observability.close()
                    set_active_observability(None)
                if triage_plugin is not None:
                    triage_plugin.close()
                if unidbg_plugin is not None:
                    close_unidbg = getattr(unidbg_plugin, "close", None)
                    if callable(close_unidbg):
                        close_unidbg()
                if jadx_plugin is not None:
                    close_jadx = getattr(jadx_plugin, "close", None)
                    if callable(close_jadx):
                        close_jadx()
                if dotnet_plugin is not None:
                    dotnet_plugin.close()
                if symexec_plugin is not None:
                    close_symexec = getattr(symexec_plugin, "close", None)
                    if callable(close_symexec):
                        close_symexec()
                if resolved_wasm_plugin is not None:
                    close_wasm = getattr(resolved_wasm_plugin, "close", None)
                    if callable(close_wasm):
                        close_wasm()
                if resolved_js_plugin is not None:
                    close_js = getattr(resolved_js_plugin, "close", None)
                    if callable(close_js):
                        close_js()
                storage_lock.release()
        raise
