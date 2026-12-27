"""完整 MCP 服务对象的装配与退出清理。"""
from __future__ import annotations
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import errno
import importlib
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
from .feedback import FeedbackConfig, FeedbackStore, set_active_feedback_store
from .catalog import build_default_registry
from .concurrency import ProgramLocks, WeightedAnalysisSemaphore
from .config import ConfigurationError, Settings, normalize_http_public_url, resolve_jvm_max_heap, validate_http_auth_token
from .dashboard import collect_dashboard_snapshot
from .dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from .files import FileStore, FileTransfer, TransferTickets
from .hardware import detect_hardware_profile
from .jadx_plugin import JadxPlugin, JadxPluginConfig
from .observability import ObservabilityManager, set_active_observability
from .prewarm import PreWarmCoordinator
from .runtime import SIGTERM_NOT_HANDLED, GhidraRuntime, ProgramWorkspace
from .server import ControlToolExecutor, GhidraToolExecutor, _git_commit, _runtime_version, create_mcp_app
from .symexec_plugin import SymExecPlugin, SymExecPluginConfig
from .telemetry import ToolTelemetry
from .tools.navigation import unsigned_bytes
from .triage_plugin import TriagePlugin, TriagePluginConfig
from .unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_LOGGER = logging.getLogger(__name__)
_SIGTERM_EXIT_STATUS = 128 + signal.SIGTERM
DEFAULT_KEEP_ALIVE_SECONDS = 65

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
            except ImportError as err:
                raise ConfigurationError("当前平台不支持 storage root 进程锁；仅支持 POSIX flock") from err
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as err:
                if err.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                raise ConfigurationError(f"storage root 已被另一个进程占用：{storage_root}") from err
        except BaseException:
            os.close(self._fd)
            self._fd = None
            raise
    def release(self) -> None:
        if (fd := self._fd) is None:
            return
        self._fd = None
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
def _git_sha() -> str | None: return os.environ.get("GHIDRA_MCP_GIT_SHA", "").strip() or None
def keep_alive_seconds() -> int:
    raw = os.environ.get("GHIDRA_MCP_KEEP_ALIVE_SECONDS", "").strip()
    try:
        val = int(raw) if raw else DEFAULT_KEEP_ALIVE_SECONDS
    except ValueError:
        return DEFAULT_KEEP_ALIVE_SECONDS
    return val if val > 0 else DEFAULT_KEEP_ALIVE_SECONDS
def _plugin_enabled(plugin: Any | None) -> bool:
    return False if plugin is None else bool(getattr(plugin, "enabled", getattr(getattr(plugin, "config", None), "enabled", False)))
def _load_optional_plugin(mod_name: str, cls_name: str, cfg_name: str) -> Any | None:
    try:
        mod = importlib.import_module(f".{mod_name}", __package__)
        cls = getattr(mod, cls_name)
    except (ImportError, AttributeError):
        return None
    if callable(from_env := getattr(cls, "from_env", None)):
        return from_env()
    cfg_cls = getattr(mod, cfg_name, None)
    return cls(cfg_cls.from_env()) if cfg_cls is not None else None
def _close_aux_resources(
    telemetry: ToolTelemetry | None, audit_logger: FullAuditLogger | None,
    observability: ObservabilityManager | None, plugins: tuple[Any, ...], storage_lock: StorageRootLock,
) -> None:
    if telemetry is not None:
        telemetry.close()
    if audit_logger is not None:
        audit_logger.close()
        set_active_audit_logger(None)
    set_active_feedback_store(None)
    if observability is not None:
        observability.close()
        set_active_observability(None)
    for plugin in plugins:
        if plugin is not None and callable(close_fn := getattr(plugin, "close", None)):
            close_fn()
    storage_lock.release()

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
    feedback_store: FeedbackStore | None = None
    triage_plugin: TriagePlugin | None = None
    unidbg_plugin: UnidbgPlugin | None = None
    jadx_plugin: JadxPlugin | None = None
    symexec_plugin: SymExecPlugin | None = None
    prewarm: PreWarmCoordinator | None = None
    dotnet_plugin: DotNetPlugin | None = None
    wasm_plugin: Any | None = None
    js_plugin: Any | None = None
    _shutdown: bool = field(default=False, init=False, repr=False)
    _terminate_requested: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _draining: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    def run(self) -> None:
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
        build, settings = getattr(self.app, "streamable_http_app", None), getattr(self.app, "settings", None)
        if not callable(build) or settings is None:
            self.app.run(transport="streamable-http")
            return
        import anyio
        import uvicorn
        async def _serve() -> None:
            await uvicorn.Server(uvicorn.Config(
                build(), host=settings.host, port=settings.port,
                log_level=str(settings.log_level).lower(), timeout_keep_alive=keep_alive_seconds(),
            )).serve()
        anyio.run(_serve)
    def shutdown(self) -> None:
        if self._shutdown:
            return
        self._shutdown = True
        with ExitStack() as stack:
            stack.callback(_LOGGER.info, "shutdown: finished")
            stack.callback(
                _close_aux_resources, self.telemetry, self.audit_logger, self.observability,
                (self.triage_plugin, self.unidbg_plugin, self.jadx_plugin, self.symexec_plugin,
                 self.dotnet_plugin, self.wasm_plugin, self.js_plugin),
                self.storage_lock,
            )
            stack.callback(self.tool_executor.close, self.workspace.close_all)
            stack.callback(self.control_executor.shutdown)
            if self.prewarm is not None:
                stack.callback(self.prewarm.shutdown)
            stack.callback(self.analysis_executor.close)
            self.analysis_jobs.request_shutdown()
    def _on_sigterm(self, signum: int, _frame: Any) -> Any:
        del signum
        if self._draining.is_set() or self._terminate_requested.is_set():
            _LOGGER.warning("SIGTERM received again; shutdown is already in progress")
            return None
        if threading.current_thread() is not threading.main_thread():
            _LOGGER.warning("SIGTERM received on a JVM thread with no transport to stop; leaving it to the JVM (no drain, no close_all)")
            return SIGTERM_NOT_HANDLED
        self._terminate_requested.set()
        _LOGGER.warning("SIGTERM received; stopping the transport, then draining running calls")
        raise SystemExit(_SIGTERM_EXIT_STATUS)
    @contextmanager
    def _sigterm_handling(self) -> Iterator[None]:
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        prev = signal.signal(signal.SIGTERM, self._on_sigterm)
        try:
            yield
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_DFL if prev is None else prev)
def create_service(
    settings: Settings, *, pyghidra_module: Any | None = None,
    wasm_plugin: Any | None = None, js_plugin: Any | None = None,
) -> MCPService:
    if settings.install_dir is None:
        raise ConfigurationError("必须通过 GHIDRA_INSTALL_DIR 或 TOML 配置 Ghidra 安装目录")
    validate_http_auth_token(settings.auth_token)
    public_url = normalize_http_public_url(settings.public_url)
    hw = detect_hardware_profile(storage_root=settings.storage_root)
    eff_heap = resolve_jvm_max_heap(settings.jvm_max_heap, profile=hw)
    _LOGGER.info("hardware profile: %s (effective_jvm_max_heap=%s)", hw.summary(), eff_heap)
    rt_kwargs: dict[str, Any] = {
        "pyghidra_module": pyghidra_module, "analysis_timeout_seconds": settings.analysis_timeout_seconds, "jvm_max_heap": eff_heap,
        **({"jvm_extra_args": hw.jvm_extra_args()} if "jvm_extra_args" in inspect.signature(GhidraRuntime.__init__).parameters else {}),
    }
    runtime = GhidraRuntime(settings.install_dir, **rt_kwargs)
    workspace = ProgramWorkspace(runtime, project_location=settings.storage_root, input_root=settings.input_root)
    assert workspace.project_location is not None
    storage_lock = StorageRootLock(workspace.project_location)
    if callable(sweep := getattr(workspace, "sweep_stale_project_locks", None)):
        sweep()
    tool_exec = GhidraToolExecutor(max_workers=settings.tool_workers, name="ghidra-mcp-tool")
    analysis_exec = GhidraToolExecutor(max_workers=settings.analysis_workers, name="ghidra-mcp-analysis")
    control_exec, program_locks = ControlToolExecutor(), ProgramLocks()
    prewarm = PreWarmCoordinator(max_workers=max(2, hw.prewarm_workers), program_locks=program_locks)
    def _schedule_prewarm(program_id: str) -> None:
        def _warm_mem(ev: threading.Event) -> object:
            if ev.is_set() or not workspace.contains(program_id):
                return None
            if (ex := workspace.get_existing_memory_mirror(program_id)) is not None:
                return ex
            api = workspace.get(program_id)
            if not callable(get_mem := getattr(api.getCurrentProgram(), "getMemory", None)):
                return None
            blocks = [b for b in get_mem().getBlocks() if b.isInitialized() and int(b.getSize()) > 0]
            return workspace.get_memory_mirror(program_id, api, blocks, unsigned_bytes)
        def _warm_idx(ev: threading.Event) -> object:
            out: dict[str, object] = {}
            for dom in ("functions", "symbols", "strings"):
                if ev.is_set() or not workspace.contains(program_id):
                    break
                for attempt in range(2):
                    try:
                        out[dom] = search_index.ensure_search_index(workspace, program_id, domain=dom, cancel_event=ev, read_lock_factory=lambda: program_locks.hold_read(program_id))
                        break
                    except search_index.IndexBuildCancelled:
                        if attempt >= 1 or ev.is_set() or not workspace.contains(program_id):
                            raise
            return out
        prewarm.schedule(program_id, [("memory_mirror", _warm_mem)], hold_read_lock=True)
        prewarm.schedule(program_id, [("index:all", _warm_idx)], hold_read_lock=False)
    workspace.set_prewarm_hooks(prewarm_hook=_schedule_prewarm, cancel_hook=prewarm.cancel)
    observability = audit_logger = telemetry = triage_p = unidbg_p = jadx_p = symexec_p = dotnet_p = None
    resolved_wasm, resolved_js, started_at = wasm_plugin, js_plugin, time.time()
    try:
        observability = ObservabilityManager(enabled=settings.observability_enabled, trace_path=workspace.project_location / "telemetry" / "traces.jsonl")
        set_active_observability(observability)
        audit_logger = FullAuditLogger(AuditLogConfig.from_env(storage_root=workspace.project_location))
        set_active_audit_logger(audit_logger)
        ver, commit, sha = _runtime_version(), _git_commit(), _git_sha()
        feedback_store = FeedbackStore(
            FeedbackConfig.from_env(storage_root=workspace.project_location),
            git_commit=commit, git_sha=sha or commit, version=ver,
        )
        set_active_feedback_store(feedback_store)
        analysis_jobs = AnalysisJobManager(
            AnalysisJobJournal(workspace.project_location / "analysis_jobs.sqlite3"),
            workspace, program_locks, weight_semaphore=WeightedAnalysisSemaphore(hw.analysis_weight_budget), observability=observability,
        )
        if callable(set_guards := getattr(workspace, "set_eviction_guards", None)):
            set_guards(program_locks=program_locks, is_analysis_active=analysis_jobs.has_active_for)
        transfer = FileTransfer(
            FileStore(workspace.project_location / "files", pending_ttl_seconds=settings.transfer_ttl_seconds),
            TransferTickets(ttl_seconds=settings.transfer_ttl_seconds), public_url, settings.max_upload_bytes,
        )
        triage_p, unidbg_p = TriagePlugin(TriagePluginConfig.from_env()), UnidbgPlugin(UnidbgPluginConfig.from_env())
        jadx_p, dotnet_p, symexec_p = JadxPlugin(JadxPluginConfig.from_env(), file_store=transfer.store), DotNetPlugin(DotNetPluginConfig.from_env()), SymExecPlugin(SymExecPluginConfig.from_env())
        if resolved_wasm is None:
            resolved_wasm = _load_optional_plugin("wasm_plugin", "WasmPlugin", "WasmPluginConfig")
        if resolved_js is None:
            resolved_js = _load_optional_plugin("js_plugin", "JsPlugin", "JsPluginConfig")
        if callable(set_close := getattr(workspace, "set_close_hook", None)):
            set_close(triage_p.clear_program)
        registry = build_default_registry(
            workspace, analysis_jobs, lambda job_id: analysis_exec.submit(analysis_jobs.run, job_id), transfer,
            triage_plugin=triage_p, unidbg_plugin=unidbg_p, jadx_plugin=jadx_p, symexec_plugin=symexec_p,
            dotnet_plugin=dotnet_p, wasm_plugin=resolved_wasm, js_plugin=resolved_js, program_locks=program_locks,
            feedback_store=feedback_store,
        )
        telemetry = ToolTelemetry(workspace.project_location / "telemetry" / "tool_calls.jsonl", enabled=settings.observability_enabled)
        def _cache_and_plugin_stats() -> dict[str, object]:
            stats = dict(workspace.cache_stats())
            for k, p in (("triage_plugin", triage_p), ("unidbg_plugin", unidbg_p), ("jadx_plugin", jadx_p), ("symexec_plugin", symexec_p), ("dotnet_plugin", dotnet_p), ("wasm_plugin", resolved_wasm), ("js_plugin", resolved_js)):
                if p is not None and callable(fn := getattr(p, "status_summary", None) or getattr(p, "stats", None)):
                    stats[k] = fn()
            stats["hardware"], stats["prewarm"] = hw.summary(), prewarm.stats()
            return stats
        service_ref: list[MCPService | None] = [None]
        app = create_mcp_app(
            registry, host=settings.host, port=settings.port, auth_token=settings.auth_token, public_url=public_url,
            version=ver, git_commit=commit, git_sha=sha, tool_executor=tool_exec, control_executor=control_exec,
            program_locks=program_locks, program_guard=analysis_jobs.ensure_idle, transfer=transfer, telemetry=telemetry,
            observability=observability, feedback_store=feedback_store, cache_stats_provider=_cache_and_plugin_stats,
            dashboard_snapshot_provider=lambda: collect_dashboard_snapshot(service=service_ref[0], telemetry_snapshot=telemetry.snapshot() if telemetry is not None else None, hardware_profile=hw, started_at=started_at, git_commit=commit, version=ver),
            instructions=triage_p.server_instructions(), triage_enabled=triage_p.enabled, unidbg_enabled=_plugin_enabled(unidbg_p),
            jadx_enabled=_plugin_enabled(jadx_p), symexec_enabled=_plugin_enabled(symexec_p), dotnet_enabled=dotnet_p.enabled,
            wasm_enabled=_plugin_enabled(resolved_wasm), wasm_plugin=resolved_wasm, js_enabled=_plugin_enabled(resolved_js), js_plugin=resolved_js,
            host_paths=(settings.install_dir, runtime.install_dir, settings.storage_root, workspace.project_location, settings.input_root, workspace.input_root),
        )
        service = MCPService(
            settings, app, workspace, analysis_jobs, tool_exec, analysis_exec, control_exec, storage_lock,
            telemetry=telemetry, observability=observability, audit_logger=audit_logger, feedback_store=feedback_store,
            triage_plugin=triage_p, unidbg_plugin=unidbg_p, jadx_plugin=jadx_p, symexec_plugin=symexec_p, dotnet_plugin=dotnet_p,
            wasm_plugin=resolved_wasm, js_plugin=resolved_js, prewarm=prewarm,
        )
        service_ref[0] = service
        return service
    except BaseException:
        with ExitStack() as stack:
            stack.callback(_close_aux_resources, telemetry, audit_logger, observability, (triage_p, unidbg_p, jadx_p, dotnet_p, symexec_p, resolved_wasm, resolved_js), storage_lock)
            stack.callback(control_exec.shutdown)
            analysis_exec.shutdown()
            prewarm.shutdown()
            tool_exec.shutdown()
        raise
