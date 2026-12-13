"""把本地工具注册表绑定到 FastMCP。"""

from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import ExitStack, nullcontext
import contextvars
from functools import partial, wraps
from hashlib import sha256
import hmac
from importlib.metadata import PackageNotFoundError, version as package_version
import inspect
import json
import logging
import os
from pathlib import Path
import re
import subprocess
from threading import Condition, Lock
from collections.abc import Mapping
from time import monotonic, time as wall_time
from typing import Any, Callable, Iterable

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.utilities.types import Audio, Image
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.types import CallToolResult, ContentBlock, TextContent
import pydantic_core
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from .analysis_jobs import ProgramBusyError
from .audit_log import (
    audit_call_context,
    audit_http_context,
    classify_audit_statuses,
    current_audit_context,
    get_active_audit_logger,
)
from .concurrency import ProgramLocks
from .dashboard import collect_dashboard_snapshot, render_dashboard_html
from .files import FileTransfer
from .hardware import current_hardware_profile
from .observability import (
    ObservabilityManager,
    get_active_observability,
    record_core_ms,
    record_enrich_ms,
    record_lock_wait_ms,
    record_sub_tool,
    record_sub_tool_ms,
    span as obs_span,
    start_timing_scope,
)
from .prompts import register_prompts
from .registry import ToolDefinition, ToolRegistry
from .runtime import WorkspaceError, ensure_context_class_loader
from .telemetry import ToolTelemetry
from .tools.navigation import ToolInputError
from .transfer_routes import register_transfer_routes


_LOGGER = logging.getLogger(__name__)

# Error types whose text ghidra-mcp writes itself. Each of their messages is audited to be
# free of host paths and may deliberately echo a value the client supplied (for example a
# binary path or a Ghidra data type path), so their text reaches the client unchanged.
# tests/test_client_error_paths_contract.py checks every place that builds one of them.
_CLIENT_SAFE_ERRORS = (WorkspaceError, ToolInputError)

# Something that looks like an absolute host path:
# - a POSIX "/x" that does not continue an ASCII word or a relative "./" / "../" segment
#   (this also covers "file:///x" URLs);
# - a well-known root directory followed by a separator ("/home/", "/srv/", "\Users\", ...)
#   wherever it appears, including right after an ASCII letter, digit, "_" or "."
#   ("projectdir/srv/x"); a root name that only ends a word ("x86/data") is not a path;
# - a Windows drive "C:\" or "C:/", a UNC "\\server" prefix, or a root-relative
#   "\Users\x" with no drive letter, but not a lone escape sequence such as "\n", "\d",
#   "\x41" or "\u00e9" (one that is followed by a further path character still matches);
# - a home directory "~/x" or "~user/x".
# It is deliberately conservative: http(s) URLs and Ghidra category paths such as
# "/Demangler/foo" match too, so foreign errors that contain them are hidden as well.
_WELL_KNOWN_ROOTS = (
    "home|Users|tmp|var|opt|srv|data|workspace|root|mnt|private|etc|usr|Volumes|media"
)
# A backslash escape (a letter, up to three octal digits, \xHH, \uHHHH, \UHHHHHHHH or one
# ASCII punctuation character) that no further path character follows. Non-ASCII characters
# count as path characters, so "\数据\项目" or "\Документы" is still a path.
_LONE_ESCAPE = (
    r"(?:[A-Za-z]|[0-7]{1,3}|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}"
    r"|(?=[!-~])[^A-Za-z0-9_.~$\\/-])(?![A-Za-z0-9_.~$\\/-]|[^\x00-\x7f])"
)
_ABSOLUTE_PATH = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])"
    rf"|[/\\](?:{_WELL_KNOWN_ROOTS})(?=[/\\])"
    r"|(?<![A-Za-z0-9])[A-Za-z]:[\\/]"
    r"|\\\\"
    rf"|(?<![A-Za-z0-9_\\])\\(?=[^\s\\])(?!{_LONE_ESCAPE})"
    r"|(?<![A-Za-z0-9_.])~[A-Za-z0-9_.-]*[/\\]"
)


def _host_path_forms(paths: Iterable[Path | str | None]) -> tuple[str, ...]:
    """Return the absolute spellings of the server's configured roots to look for in error text.

    Each root is taken as configured (when absolute), made absolute without resolving
    symlinks, and fully resolved, since Ghidra and the OS may report any of them. Relative
    spellings and the filesystem root itself are skipped: they would match ordinary text.
    """

    forms: set[str] = set()
    for path in paths:
        if path is None:
            continue
        configured = Path(path)
        candidates = [os.path.abspath(configured)]
        if configured.is_absolute():
            candidates.append(str(configured))
        try:
            candidates.append(str(configured.resolve()))
        except (OSError, RuntimeError):
            pass
        for candidate in candidates:
            candidate = candidate.rstrip("/\\")
            if candidate and Path(candidate) != Path(Path(candidate).anchor):
                forms.add(candidate)
    # Longest first, so the log names the most specific match.
    return tuple(sorted(forms, key=len, reverse=True))


def _shows_host_path(text: str, host_paths: tuple[str, ...]) -> bool:
    return _ABSOLUTE_PATH.search(text) is not None or any(path in text for path in host_paths)


class _ClientSafeToolError(RuntimeError):
    """Replaces an error whose text would show host paths to the MCP client."""


def _client_safe_error(
    tool_name: str, error: Exception, host_paths: tuple[str, ...] = ()
) -> Exception | None:
    """Return a path-free stand-in for ``error``, or None when its text may reach the client.

    FastMCP returns ``str(error)`` of any exception a tool raises to the client over
    Streamable HTTP. Errors that ghidra-mcp does not word itself (Java exceptions
    from Ghidra, ``OSError``, PyGhidra start-up failures, ``Path.resolve`` symlink loops, ...)
    can carry install, project or input paths. Such text is logged server-side in full and
    the client only gets the error type plus, for ``OSError``, its path-free reason.
    ``host_paths`` are the server's configured roots (see ``_host_path_forms``); text that
    contains one is hidden even when the pattern above does not match it.
    """

    if isinstance(error, _CLIENT_SAFE_ERRORS):
        return None
    text = str(error)
    if not _shows_host_path(text, host_paths):
        return None
    _LOGGER.error(
        "工具 %s 失败，错误信息含服务端路径，已对客户端隐去：%s",
        tool_name,
        text,
        exc_info=error,
    )
    reason = ""
    if isinstance(error, OSError) and error.strerror:
        strerror = str(error.strerror)
        if not _shows_host_path(strerror, host_paths):
            reason = f"{strerror}；"
    return _ClientSafeToolError(
        f"{type(error).__name__}：{reason}错误详情包含服务端路径，已对客户端隐去，完整信息见服务端日志"
    )


def _on_worker(call: Callable[[], Any]) -> Callable[[], Any]:
    """Wrap a call so it runs with the system class loader as the worker's context class loader.

    Worker threads are attached to the JVM by JPype with a null context class loader (the
    JVM is created on a detached helper thread). Checking before every call is cheap and
    also covers workers that start after the JVM. A failure here is logged and does not
    fail the tool call.
    """

    def run() -> Any:
        try:
            ensure_context_class_loader()
        except Exception:
            _LOGGER.warning("Could not set the worker's context class loader", exc_info=True)
        return call()

    return run


class ExecutorClosedError(RuntimeError):
    """执行器正在关闭或已经关闭，不再接受新的工具调用。"""


class GhidraToolExecutor:
    """有界的 JVM 工作线程池；同一程序的串行由 ``ProgramLocks`` 保证，而不是靠单线程。

    每个调用都先把工作线程的 Java 上下文类加载器设好（见 ``_on_worker``）。``close`` 停止接收
    新调用并等待已提交的调用结束，用于退出时排空。
    """

    def __init__(self, *, max_workers: int = 4, name: str = "ghidra-mcp") -> None:
        if max_workers < 1:
            raise ValueError("max_workers 必须大于或等于 1")
        self.max_workers = max_workers
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=name)
        self._state = Condition()
        self._in_flight = 0
        self._closing = False

    def submit(self, function: Any, *args: Any, **kwargs: Any) -> Future[Any]:
        return self._submit(partial(function, *args, **kwargs))

    async def run(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        return await asyncio.wrap_future(self.submit(function, *args, **kwargs))

    def run_sync(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        return self._submit(partial(function, *args, **kwargs)).result()

    def close(self, finalizer: Callable[[], Any] | None = None) -> Any:
        """停止接收新调用，等待已提交的调用全部结束，再在 worker 上执行 finalizer。

        用于退出清理：finalizer（例如关闭全部程序）不会与仍在运行的工具调用并发。
        """

        with self._state:
            self._closing = True
            self._state.wait_for(lambda: self._in_flight == 0)
        try:
            if finalizer is not None:
                return self._executor.submit(_on_worker(finalizer)).result()
            return None
        finally:
            self._executor.shutdown(wait=True)

    def shutdown(self) -> None:
        self.close()

    def _submit(self, call: Callable[[], Any]) -> Future[Any]:
        with self._state:
            if self._closing:
                raise ExecutorClosedError("服务正在关闭，不再接受新的工具调用")
            self._in_flight += 1
        ctx = contextvars.copy_context()
        try:
            future = self._executor.submit(ctx.run, _on_worker(call))
        except BaseException:
            self._finish(None)
            raise
        future.add_done_callback(self._finish)
        return future

    def _finish(self, _future: Future[Any] | None) -> None:
        with self._state:
            self._in_flight -= 1
            if self._in_flight == 0:
                self._state.notify_all()


_FAST_CONTROL_TOOLS = frozenset(
    {
        "analysis_status",
        "file_list",
        "file_upload_create",
        "file_download_create",
    }
)


def _effective_cpus() -> int:
    try:
        return max(1, int(current_hardware_profile().effective_cpus))
    except Exception:
        return max(1, int(os.cpu_count() or 8))


def _default_control_workers(cpus: int | None = None) -> tuple[int, int]:
    effective = _effective_cpus() if cpus is None else max(1, int(cpus))
    return max(8, min(24, effective // 2)), max(4, min(12, effective // 4))


def _default_enricher_workers(cpus: int | None = None) -> int:
    effective = _effective_cpus() if cpus is None else max(1, int(cpus))
    return max(4, min(16, effective // 2))


class ControlToolExecutor:
    """隔离短控制操作，避免同步处理阻塞 MCP 事件循环。

    控制操作也会调用 Java（例如取消分析监视器），所以常规通道同样设置上下文类加载器；
    纯 Python 轻量状态/列表通道（``run_fast``）使用独立线程池且不触碰 JVM，
    不会被慢归档提取或并发免锁扫描挤占。
    """

    def __init__(
        self,
        *,
        max_workers: int | None = None,
        fast_workers: int | None = None,
    ) -> None:
        default_max, default_fast = _default_control_workers()
        resolved_max = default_max if max_workers is None else max(1, int(max_workers))
        resolved_fast = default_fast if fast_workers is None else max(1, int(fast_workers))
        self.max_workers = resolved_max
        self.fast_workers = resolved_fast
        self._executor = ThreadPoolExecutor(
            max_workers=resolved_max,
            thread_name_prefix="ghidra-mcp-control",
        )
        self._fast_executor = ThreadPoolExecutor(
            max_workers=resolved_fast,
            thread_name_prefix="ghidra-mcp-control-fast",
        )

    async def run(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        ctx = contextvars.copy_context()
        future = self._executor.submit(
            ctx.run, _on_worker(partial(function, *args, **kwargs))
        )
        return await asyncio.wrap_future(future)

    async def run_fast(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        ctx = contextvars.copy_context()
        future = self._fast_executor.submit(
            ctx.run, partial(function, *args, **kwargs)
        )
        return await asyncio.wrap_future(future)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)
        self._fast_executor.shutdown(wait=True)


def _program_id_argument(
    tool: ToolDefinition, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> str:
    bound = inspect.signature(tool.handler).bind(*args, **kwargs)
    return str(bound.arguments["program_id"])


# 经过验证可安全共享读锁并发执行的程序级只读工具集合。
_PARALLEL_READ_TOOLS = frozenset(
    {
        "analyzers_list",
        "artifact_falsify",
        "bookmarks_list",
        "call_graph",
        "comments_list",
        "const_prop_search",
        "control_flow_graph",
        "data_get",
        "data_list",
        "data_type_get",
        "data_types_list",
        "decompile_function",
        "disassemble_range",
        "elf_info",
        "function_get",
        "function_tags",
        "functions_list",
        "imports_exports_list",
        "instructions_list",
        "jni_natives",
        "macho_info",
        "magic_tables_scan",
        "memory_blocks_list",
        "memory_read",
        "memory_search",
        "memory_search_immediate",
        "objc_classes",
        "objc_xrefs",
        "ollvm_deobfuscate",
        "ollvm_scan",
        "pcode_list",
        "program_export",
        "program_info",
        "references_list",
        "security_scan",
        "strings_list",
        "swift_types",
        "symbols_list",
        "variables_list",
    }
)


# 必须独占程序写锁的生命周期操作集合（即使工具未显式声明 annotations 也不允许走共享读锁）。
_EXCLUSIVE_PROGRAM_TOOLS = frozenset(
    {
        "program_close",
        "program_delete",
    }
)


def _uses_read_lock(tool: ToolDefinition) -> bool:
    if tool.name in _EXCLUSIVE_PROGRAM_TOOLS:
        return False
    if tool.name in _PARALLEL_READ_TOOLS:
        return True
    return bool(tool.annotations is not None and tool.annotations.readOnlyHint is True)


def _bind_arguments(
    tool: ToolDefinition, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    try:
        bound = inspect.signature(tool.handler).bind_partial(*args, **kwargs)
        return dict(bound.arguments)
    except Exception:
        return dict(kwargs)


def _bind_arguments_with_defaults(
    tool: ToolDefinition, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> dict[str, Any]:
    try:
        bound = inspect.signature(tool.handler).bind_partial(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)
    except Exception:
        return dict(kwargs)


_IN_BUSY_BYPASS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "ghidra_mcp_in_busy_bypass", default=False
)


def in_busy_bypass() -> bool:
    """返回当前调用是否正处于后台分析期的免锁直读通道。"""

    return bool(_IN_BUSY_BYPASS.get())


def _can_bypass_program_busy(
    tool: ToolDefinition, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> bool:
    """判断只读工具是否具备已就绪的 MVCC 持久化快照（mmap 镜像或 SQLite 域），可免锁直读。"""

    bypass = getattr(tool.handler, "_can_bypass_program_busy", None)
    if not callable(bypass):
        return False
    return bool(bypass(_bind_arguments_with_defaults(tool, args, kwargs)))


async def _run_holding_turn(
    executor: GhidraToolExecutor,
    locks: ProgramLocks,
    program_id: str,
    program_guard: Callable[[str], None] | None,
    tool: ToolDefinition,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Any, str, float, float]:
    """取得程序回合后在工作线程上运行；只读工具共享读锁并发，写/分析/关闭独占写锁。"""

    t_enter = monotonic()
    is_read = _uses_read_lock(tool)
    if is_read:
        write_checker = getattr(tool.handler, "_requires_write_lock", None)
        if callable(write_checker):
            bound = _bind_arguments_with_defaults(tool, args, kwargs)
            if write_checker(bound):
                is_read = False
    if is_read:
        await locks.acquire_read_async(program_id)
        release = locks.release_read
        mode = "read"
    else:
        await locks.acquire_async(program_id)
        release = locks.release
        mode = "write"
    wait_ms = (monotonic() - t_enter) * 1000.0
    t_run = monotonic()
    try:
        if program_guard is not None:
            # 排队期间可能有人为该程序创建了分析任务。
            program_guard(program_id)
        future = executor.submit(tool.handler, *args, **kwargs)
    except BaseException:
        release(program_id)
        raise
    future.add_done_callback(lambda _: release(program_id))
    result = await asyncio.wrap_future(future)
    run_ms = (monotonic() - t_run) * 1000.0
    return result, mode, wait_ms, run_ms


_ENRICHER_TIMEOUT_SECONDS = 4.5
_ENRICHER_FAILURE_THRESHOLD = 2
_ENRICHER_RECOVERY_SECONDS = 60.0


class PostUnlockCircuitBreaker:
    """线程安全的锁外增强快熔断器：4.5s 超时，连续 2 次失败/超时后熔断 60s，到期进入半开探测。

    任何超时或异常均 fail-open 返回原始结果，绝不阻塞 ProgramLocks 或破坏核心工具。
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = _ENRICHER_TIMEOUT_SECONDS,
        failure_threshold: int = _ENRICHER_FAILURE_THRESHOLD,
        recovery_seconds: float = _ENRICHER_RECOVERY_SECONDS,
        max_workers: int | None = None,
    ) -> None:
        self.timeout_seconds = float(timeout_seconds)
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_seconds = float(recovery_seconds)
        resolved_workers = (
            _default_enricher_workers() if max_workers is None else max(1, int(max_workers))
        )
        self.max_workers = resolved_workers
        self._lock = Lock()
        self._consecutive_failures = 0
        self._open_until = 0.0
        self._half_open_in_flight = False
        self._executor = ThreadPoolExecutor(
            max_workers=resolved_workers,
            thread_name_prefix="ghidra-mcp-enricher",
        )

    @property
    def state(self) -> str:
        now = monotonic()
        with self._lock:
            if self._open_until <= 0.0:
                return "closed"
            if now < self._open_until:
                return "open"
            return "half_open"

    def _allow_attempt(self) -> tuple[bool, bool]:
        """返回 (allowed, is_half_open_probe)。"""

        now = monotonic()
        with self._lock:
            if self._open_until <= 0.0:
                return True, False
            if now < self._open_until:
                return False, False
            if self._half_open_in_flight:
                return False, False
            self._half_open_in_flight = True
            return True, True

    def _record_success(self, is_probe: bool) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._open_until = 0.0
            if is_probe:
                self._half_open_in_flight = False

    def _record_failure(self, is_probe: bool) -> None:
        now = monotonic()
        with self._lock:
            if is_probe:
                self._half_open_in_flight = False
                self._consecutive_failures = self.failure_threshold
                self._open_until = now + self.recovery_seconds
                return
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._open_until = now + self.recovery_seconds

    def run_sync(self, enricher: Callable[[Any], Any], raw_result: Any) -> Any:
        allowed, is_probe = self._allow_attempt()
        if not allowed:
            return raw_result
        ctx = contextvars.copy_context()
        try:
            future = self._executor.submit(ctx.run, enricher, raw_result)
            enriched = future.result(timeout=self.timeout_seconds)
        except (FutureTimeoutError, TimeoutError):
            self._record_failure(is_probe)
            _LOGGER.warning(
                "post_unlock_enricher 超时（>%.1fs），已 fail-open 返回原始结果",
                self.timeout_seconds,
            )
            return raw_result
        except Exception:  # noqa: BLE001 - 锁外增强失败绝不影响核心工具结果
            self._record_failure(is_probe)
            _LOGGER.warning("post_unlock_enricher 执行异常，已 fail-open 返回原始结果", exc_info=True)
            return raw_result
        self._record_success(is_probe)
        return raw_result if enriched is None else enriched

    async def run_async(self, enricher: Callable[[Any], Any], raw_result: Any) -> Any:
        allowed, is_probe = self._allow_attempt()
        if not allowed:
            return raw_result
        ctx = contextvars.copy_context()
        try:
            future = self._executor.submit(ctx.run, enricher, raw_result)
            enriched = await asyncio.wait_for(
                asyncio.wrap_future(future), timeout=self.timeout_seconds
            )
        except (asyncio.TimeoutError, FutureTimeoutError, TimeoutError):
            self._record_failure(is_probe)
            _LOGGER.warning(
                "post_unlock_enricher 异步超时（>%.1fs），已 fail-open 返回原始结果",
                self.timeout_seconds,
            )
            return raw_result
        except Exception:  # noqa: BLE001 - 锁外增强失败绝不影响核心工具结果
            self._record_failure(is_probe)
            _LOGGER.warning("post_unlock_enricher 异步异常，已 fail-open 返回原始结果", exc_info=True)
            return raw_result
        self._record_success(is_probe)
        return raw_result if enriched is None else enriched

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)


class InternalToolRunner:
    """锁安全的内部能力执行器，供门面工具与 ghidra_exec 沙箱复用。

    与 ``_async_handler`` 保持一致的调度与锁契约：
    - ``execution_lane == "control"`` -> ``control_executor``
    - ``scope == "workspace"`` -> ``executor``
    - ``scope == "program"`` -> ``program_guard`` + ``_can_bypass_program_busy`` MVCC 免锁直读 +
      ``_uses_read_lock`` / ``_requires_write_lock`` + ``ProgramLocks`` 读写锁；
    - 所有 ``post_unlock_enricher`` 严格在释放 ``ProgramLocks`` 之后运行，并受 2.5s 快熔断保护。
    """

    def __init__(
        self,
        internal_registry: ToolRegistry,
        *,
        executor: GhidraToolExecutor | None = None,
        control_executor: ControlToolExecutor | None = None,
        program_locks: ProgramLocks | None = None,
        program_guard: Callable[[str], None] | None = None,
        circuit_breaker: PostUnlockCircuitBreaker | None = None,
        observability: ObservabilityManager | None = None,
    ) -> None:
        self.internal_registry = internal_registry
        self._executor = executor
        self._control_executor = control_executor
        self._locks = program_locks
        self._program_guard = program_guard
        self.circuit_breaker = circuit_breaker or PostUnlockCircuitBreaker()
        self._observability = observability

    def bind_runtime(
        self,
        *,
        executor: GhidraToolExecutor | None = None,
        control_executor: ControlToolExecutor | None = None,
        program_locks: ProgramLocks | None = None,
        program_guard: Callable[[str], None] | None = None,
        observability: ObservabilityManager | None = None,
    ) -> None:
        if executor is not None:
            self._executor = executor
        if control_executor is not None:
            self._control_executor = control_executor
        if program_locks is not None:
            self._locks = program_locks
        if program_guard is not None:
            self._program_guard = program_guard
        if observability is not None:
            self._observability = observability

    def _span(self, name: str, attributes: dict[str, Any] | None = None) -> Any:
        obs = self._observability
        if obs is not None:
            return obs.span(name, attributes=attributes)
        return obs_span(name, attributes=attributes)

    def _resolve_tool(self, name: str) -> ToolDefinition:
        tool = self.internal_registry.get(name)
        if tool is None:
            raise ToolInputError(f"未知内部能力：{name}")
        return tool

    def run_sync(
        self,
        name: str,
        kwargs: dict[str, Any] | None = None,
        *,
        post_unlock_enricher: Callable[[Any], Any] | None = None,
    ) -> Any:
        tool = self._resolve_tool(name)
        call_kwargs = dict(kwargs or {})
        enricher = post_unlock_enricher or tool.post_unlock_enricher
        record_sub_tool(name)
        t_sub_core: float | None = None
        try:
            ensure_context_class_loader()
        except Exception:  # noqa: BLE001
            pass

        if tool.execution_lane == "control" or tool.scope == "workspace":
            record_lock_wait_ms(0.0)
            t_core = monotonic()
            with self._span(
                "core.exec",
                {"tool": name, "scope": tool.scope, "lane": tool.execution_lane},
            ):
                try:
                    result = tool.handler(**call_kwargs)
                finally:
                    t_sub_core = (monotonic() - t_core) * 1000.0
                    record_core_ms(t_sub_core)
                    record_sub_tool_ms(name, t_sub_core)
        else:
            program_id = _program_id_argument(tool, (), call_kwargs)
            guard = self._program_guard
            bypassed = False
            if guard is not None:
                try:
                    guard(program_id)
                except ProgramBusyError:
                    if _can_bypass_program_busy(tool, (), call_kwargs):
                        record_lock_wait_ms(0.0)
                        t_core = monotonic()
                        with self._span(
                            "core.exec",
                            {"tool": name, "program_id": program_id, "bypassed": True},
                        ):
                            token = _IN_BUSY_BYPASS.set(True)
                            try:
                                result = tool.handler(**call_kwargs)
                            finally:
                                _IN_BUSY_BYPASS.reset(token)
                                t_sub_core = (monotonic() - t_core) * 1000.0
                                record_core_ms(t_sub_core)
                                record_sub_tool_ms(name, t_sub_core)
                        bypassed = True
                    else:
                        raise
            if not bypassed:
                if _can_bypass_program_busy(tool, (), call_kwargs):
                    record_lock_wait_ms(0.0)
                    t_core = monotonic()
                    with self._span(
                        "core.exec",
                        {"tool": name, "program_id": program_id, "bypassed": True},
                    ):
                        token = _IN_BUSY_BYPASS.set(True)
                        try:
                            result = tool.handler(**call_kwargs)
                        finally:
                            try:
                                _IN_BUSY_BYPASS.reset(token)
                            except ValueError:
                                pass
                            t_sub_core = (monotonic() - t_core) * 1000.0
                            record_core_ms(t_sub_core)
                            record_sub_tool_ms(name, t_sub_core)
                else:
                    is_read = _uses_read_lock(tool)
                    if is_read:
                        write_checker = getattr(tool.handler, "_requires_write_lock", None)
                        if callable(write_checker):
                            bound = _bind_arguments_with_defaults(tool, (), call_kwargs)
                            if write_checker(bound):
                                is_read = False
                    lock_mode = "read" if is_read else "write"
                    locks = self._locks
                    if locks is None:
                        lock_ctx: Any = nullcontext()
                    elif is_read:
                        lock_ctx = locks.hold_read(program_id)
                    else:
                        lock_ctx = locks.hold(program_id)
                    with ExitStack() as stack:
                        t_lock = monotonic()
                        with self._span(
                            "lock.wait",
                            {"tool": name, "program_id": program_id, "mode": lock_mode},
                        ):
                            stack.enter_context(lock_ctx)
                        record_lock_wait_ms((monotonic() - t_lock) * 1000.0)
                        t_core = monotonic()
                        with self._span(
                            "core.exec",
                            {"tool": name, "program_id": program_id, "mode": lock_mode},
                        ):
                            try:
                                if guard is not None:
                                    guard(program_id)
                                result = tool.handler(**call_kwargs)
                            finally:
                                t_sub_core = (monotonic() - t_core) * 1000.0
                                record_core_ms(t_sub_core)
                                record_sub_tool_ms(name, t_sub_core)

        if enricher is not None:
            t_enrich = monotonic()
            with self._span("enrich.post_unlock", {"tool": name}):
                try:
                    result = self.circuit_breaker.run_sync(enricher, result)
                finally:
                    record_enrich_ms((monotonic() - t_enrich) * 1000.0)
            return result
        record_enrich_ms(0.0)
        return result

    async def run_async(
        self,
        name: str,
        kwargs: dict[str, Any] | None = None,
        *,
        post_unlock_enricher: Callable[[Any], Any] | None = None,
    ) -> Any:
        tool = self._resolve_tool(name)
        call_kwargs = dict(kwargs or {})
        enricher = post_unlock_enricher or tool.post_unlock_enricher
        delegated_to_sync = False

        if inspect.iscoroutinefunction(tool.handler):
            record_sub_tool(name)
            record_lock_wait_ms(0.0)
            t_core = monotonic()
            with self._span(
                "core.exec",
                {"tool": name, "scope": tool.scope, "lane": tool.execution_lane},
            ):
                try:
                    result = await tool.handler(**call_kwargs)
                finally:
                    t_sub_core = (monotonic() - t_core) * 1000.0
                    record_core_ms(t_sub_core)
                    record_sub_tool_ms(name, t_sub_core)
        elif tool.execution_lane == "control":
            record_sub_tool(name)
            record_lock_wait_ms(0.0)
            t_core = monotonic()
            is_fast = name in _FAST_CONTROL_TOOLS
            with self._span(
                "core.exec",
                {"tool": name, "scope": tool.scope, "lane": tool.execution_lane},
            ):
                try:
                    if self._control_executor is not None:
                        if is_fast and hasattr(self._control_executor, "run_fast"):
                            result = await self._control_executor.run_fast(
                                tool.handler, **call_kwargs
                            )
                        else:
                            result = await self._control_executor.run(tool.handler, **call_kwargs)
                    elif is_fast:
                        result = await asyncio.to_thread(partial(tool.handler, **call_kwargs))
                    else:
                        result = await asyncio.to_thread(
                            _on_worker(partial(tool.handler, **call_kwargs))
                        )
                finally:
                    t_sub_core = (monotonic() - t_core) * 1000.0
                    record_core_ms(t_sub_core)
                    record_sub_tool_ms(name, t_sub_core)
        elif tool.scope == "workspace":
            record_sub_tool(name)
            record_lock_wait_ms(0.0)
            t_core = monotonic()
            with self._span(
                "core.exec",
                {"tool": name, "scope": tool.scope, "lane": tool.execution_lane},
            ):
                try:
                    if self._executor is not None:
                        result = await self._executor.run(tool.handler, **call_kwargs)
                    else:
                        result = await asyncio.to_thread(
                            _on_worker(partial(tool.handler, **call_kwargs))
                        )
                finally:
                    t_sub_core = (monotonic() - t_core) * 1000.0
                    record_core_ms(t_sub_core)
                    record_sub_tool_ms(name, t_sub_core)
        else:
            program_id = _program_id_argument(tool, (), call_kwargs)
            guard = self._program_guard
            bypassed = False
            if guard is not None:
                try:
                    guard(program_id)
                except ProgramBusyError:
                    if _can_bypass_program_busy(tool, (), call_kwargs):
                        record_sub_tool(name)
                        record_lock_wait_ms(0.0)
                        t_core = monotonic()
                        with self._span(
                            "core.exec",
                            {"tool": name, "program_id": program_id, "bypassed": True},
                        ):
                            token = _IN_BUSY_BYPASS.set(True)
                            try:
                                if self._control_executor is not None:
                                    result = await self._control_executor.run(
                                        tool.handler, **call_kwargs
                                    )
                                else:
                                    result = await asyncio.to_thread(
                                        _on_worker(partial(tool.handler, **call_kwargs))
                                    )
                            finally:
                                try:
                                    _IN_BUSY_BYPASS.reset(token)
                                except ValueError:
                                    pass
                                t_sub_core = (monotonic() - t_core) * 1000.0
                                record_core_ms(t_sub_core)
                                record_sub_tool_ms(name, t_sub_core)
                        bypassed = True
                    else:
                        raise
            if not bypassed:
                if _can_bypass_program_busy(tool, (), call_kwargs):
                    if self._locks is not None and self._locks.is_write_held(program_id):
                        runner_exec: Any = self._control_executor or self._executor
                    else:
                        runner_exec = self._executor or self._control_executor
                    record_sub_tool(name)
                    record_lock_wait_ms(0.0)
                    t_core = monotonic()
                    with self._span(
                        "core.exec",
                        {"tool": name, "program_id": program_id, "bypassed": True},
                    ):
                        token = _IN_BUSY_BYPASS.set(True)
                        try:
                            if runner_exec is not None:
                                result = await runner_exec.run(tool.handler, **call_kwargs)
                            else:
                                result = await asyncio.to_thread(
                                    _on_worker(partial(tool.handler, **call_kwargs))
                                )
                        finally:
                            try:
                                _IN_BUSY_BYPASS.reset(token)
                            except ValueError:
                                pass
                            t_sub_core = (monotonic() - t_core) * 1000.0
                            record_core_ms(t_sub_core)
                            record_sub_tool_ms(name, t_sub_core)
                elif self._executor is not None and self._locks is not None:
                    record_sub_tool(name)
                    result, _, wait_ms, run_ms = await _run_holding_turn(
                        self._executor,
                        self._locks,
                        program_id,
                        guard,
                        tool,
                        (),
                        call_kwargs,
                    )
                    record_lock_wait_ms(wait_ms)
                    record_core_ms(run_ms)
                    record_sub_tool_ms(name, run_ms)
                else:
                    delegated_to_sync = True
                    result = await asyncio.to_thread(
                        self.run_sync, name, call_kwargs, post_unlock_enricher=None
                    )

        if enricher is not None:
            t_enrich = monotonic()
            with self._span("enrich.post_unlock", {"tool": name}):
                try:
                    result = await self.circuit_breaker.run_async(enricher, result)
                finally:
                    record_enrich_ms((monotonic() - t_enrich) * 1000.0)
            return result
        if not delegated_to_sync:
            record_enrich_ms(0.0)
        return result


def _wasm_enabled_flag(wasm_enabled: bool = False, wasm_plugin: Any | None = None) -> bool:
    if wasm_enabled:
        return True
    if wasm_plugin is None:
        return False
    direct = getattr(wasm_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(wasm_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def _js_enabled_flag(js_enabled: bool = False, js_plugin: Any | None = None) -> bool:
    if js_enabled:
        return True
    if js_plugin is None:
        return False
    direct = getattr(js_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(js_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def build_server_instructions(
    *,
    triage_enabled: bool = False,
    unidbg_enabled: bool = False,
    jadx_enabled: bool = False,
    symexec_enabled: bool = False,
    dotnet_enabled: bool = False,
    wasm_enabled: bool = False,
    wasm_plugin: Any | None = None,
    js_enabled: bool = False,
    js_plugin: Any | None = None,
) -> str:
    """面向所有 MCP 客户端的 AI-Native 逆向工作流指南。"""

    triage_block = (
        "- **10 候选法则（Rule of 10）与批量决策最划算用法**：候选函数/类/配置键 > 10 个时，严禁串行逐个 `decompile` 或逐个小请求；"
        "优先在 `ghidra_exec` 内一次收集候选并直接调 `triage.filter(goal, program_id=pid, addresses=addrs[:50])` "
        "或 `triage.classify(choices, program_id=pid, addresses=addrs[:50])`（0 output tokens，最多 50 函数并发反编译筛选），只把 Top 5 返回主上下文。\n"
        "- **超大函数大纲（focus）**：在 `decompile` 中传入 `focus='你的分析目标'`，"
        "仅当伪代码 >= 16KB 或被截断时服务端自动分块导航，中小函数 0ms 直返。\n"
        if triage_enabled
        else (
            "- **10 候选法则（Rule of 10）**：候选函数/类/发现 > 10 个时，严禁串行逐个 `decompile`；"
            "改用 `ghidra_exec` 在服务端一次脚本过滤、关联并并发反编译，把结果收敛到 Top 5。\n"
        )
    )
    unidbg_block = (
        "- **隔离动态仿真（emulate / emu.*）**：遇到加壳 `.init_array`/`JNI_OnLoad`、加密字符串或复杂原生签名算法时，"
        "可调用 `emulate(action='unpack'|'call'|'batch_oracle'|'dump'|'trace'|'rules'|'status'|'help')` "
        "或在 `ghidra_exec` 中使用 `emu.*` 进行锁外动态仿真与脱壳。\n"
        if unidbg_enabled
        else ""
    )
    jadx_block = (
        "- **Android Java/APK 静态分析（jadx_analyze / jadx.*）**：当 `jadx_analyze` 已启用时，**严禁在本地终端运行 `jadx` CLI**；"
        "分析 APK/DEX 或追踪已打开 `.so` 的 Java 调用方时，直接传入 `program_id`（自动回溯父 APK 并惰性加载）调用 "
        "`jadx_analyze(action='jni_bridge'|'info'|'search'|'source'|'call_graph'|'batch'|'resources'|'native_surface'|'attack_surface'|'route'|'help')`，"
        "或在 `ghidra_exec` 中用 `jadx.*`（`jadx.ensure` / `jadx.jni_bridge` / `jadx.batch_source` / `jadx.call_graph` / `jadx.resources`）与 `ghidra.*` 跨引擎联动。\n"
        if jadx_enabled
        else ""
    )
    symexec_block = (
        "- **有界符号执行与反混淆（sym_analyze / sym.*）**：遇到 MBA 算术混淆、不透明谓词、算术间接跳转（`br`）或指令追踪切片时，"
        "可调用 `sym_analyze(action='simplify_mba'|'prove_opaque'|'solve_path'|'slice_trace'|'solve_indirect'|'solve_constraints'|'status'|'help')` "
        "或在 `ghidra_exec` 中使用 `sym.*`（`sym.simplify_mba` / `sym.prove_opaque` / `sym.solve_path` / `sym.slice_trace` / `sym.solve_indirect` / `sym.solve_constraints` / `sym.status`）进行锁外 Z3+Capstone 符号求解与等价性证明。\n"
        if symexec_enabled
        else ""
    )
    dotnet_block = (
        "- **CLR 程序集分析（dotnet_analyze / dotnet.*）**：用 file_id 或 program_id 指定程序集，"
        "以 `dotnet_analyze(action='triage')` 查看格式，以 `action='pinvoke_bridge'` 关联原生库导出。\n"
        if dotnet_enabled
        else ""
    )
    wasm_on = _wasm_enabled_flag(wasm_enabled, wasm_plugin)
    wasm_block = (
        "- **WebAssembly 分析与动态执行（wasm_analyze / wasm.*）**：分析 `.wasm` 模块时，用 `file_id`、`program_id` 或 `wasm_base64` 指定模块，"
        "可调用 `wasm_analyze(action='inspect'|'decompile'|'disasm'|'strings'|'search'|'call'|'batch_oracle'|'memory_dump'|'status'|'help')` "
        "或在 `ghidra_exec` 中使用 `wasm.*`（`wasm.inspect` / `wasm.decompile` / `wasm.call` / `wasm.batch_oracle` / `wasm.memory_dump`）进行锁外反编译与 Wasmtime 有界执行。\n"
        if wasm_on
        else ""
    )
    js_on = _js_enabled_flag(js_enabled, js_plugin)
    js_block = (
        "- **JS/JSVMP 反混淆与动态分析（js_analyze / js.*）**：分析混淆 JS 或 JSVMP 脚本时，用 `file_id`、`code` 或 `js_base64` 指定脚本，"
        "可调用 `js_analyze(action='inspect'|'simplify'|'deobfuscate'|'detect_vmp'|'env_probe'|'trace'|'batch_oracle'|'status'|'help')` "
        "或在 `ghidra_exec` 中使用 `js.*`（`js.inspect` / `js.simplify` / `js.deobfuscate` / `js.detect_vmp` / `js.env_probe` / `js.trace` / `js.batch_oracle`）进行锁外 AST 化简、环境探测与有界轨迹分析。\n"
        if js_on
        else ""
    )
    return (
        "ghidra-mcp AI-Native 逆向工作流：\n"
        "- **标准链路**：`files`（上传/查看包结构）→ `program(action='open')`（打开并分析，重启后可 "
        "`program(action='list', args={'include_restorable': True})` 恢复）→ 找加密/反调试/硬编码先用 "
        "`security_scan`（零拷贝毫秒级扫描），查导入 API 调用方先用 `xrefs(kind='call_graph')`，再按需 "
        "`search` / `xrefs` / `decompile` / `inspect`。\n"
        f"{triage_block}"
        f"{unidbg_block}"
        f"{jadx_block}"
        f"{symexec_block}"
        f"{dotnet_block}"
        f"{wasm_block}"
        f"{js_block}"
        "- **代码模式并发（ghidra_exec + parallel）**：多地址反编译/内存读/扫描优先在 `ghidra_exec` 内用 "
        "`parallel(fn, items, max_workers=8)` 释放服务端 32 路并发能力，避免串行 for 循环。\n"
        "- **团队复利写回（edit）**：一旦确认关键 `FUN_` 函数职责或结构体偏移，及时用 `edit`（`function_rename` / "
        "`data_type_define` / `function_signature`）写回 Ghidra，后续全员 `decompile` 自动获得清晰符号与字段名。\n"
        "- **自描述帮助**：不确定子动作参数时，对任意门面工具传 `action='help'` / `kind='help'`，"
        "或调用 `ghidra_exec(code='help()')` 查看精确签名。"
    )


def _select_server_instructions(
    instructions: str | None,
    *,
    triage_enabled: bool,
    unidbg_enabled: bool = False,
    jadx_enabled: bool = False,
    symexec_enabled: bool = False,
    dotnet_enabled: bool = False,
    wasm_enabled: bool = False,
    wasm_plugin: Any | None = None,
    js_enabled: bool = False,
    js_plugin: Any | None = None,
) -> str:
    effective_wasm = _wasm_enabled_flag(wasm_enabled, wasm_plugin)
    effective_js = _js_enabled_flag(js_enabled, js_plugin)
    if not instructions:
        return build_server_instructions(
            triage_enabled=triage_enabled,
            unidbg_enabled=unidbg_enabled,
            jadx_enabled=jadx_enabled,
            symexec_enabled=symexec_enabled,
            dotnet_enabled=dotnet_enabled,
            wasm_enabled=effective_wasm,
            js_enabled=effective_js,
        )
    # 兼容旧调用方（如 service.py）仍传入提及已下线 66 工具名的指令时，自动升级为新版指南。
    legacy_markers = ("triage_behavior_matrix", "strings_list", "triage_rank_functions")
    if any(marker in instructions for marker in legacy_markers):
        return build_server_instructions(
            triage_enabled=triage_enabled,
            unidbg_enabled=unidbg_enabled,
            jadx_enabled=jadx_enabled,
            symexec_enabled=symexec_enabled,
            dotnet_enabled=dotnet_enabled,
            wasm_enabled=effective_wasm,
            js_enabled=effective_js,
        )
    return instructions


_STREAK_NUDGE_THRESHOLD = 4
_STREAK_FALLBACK_WINDOW_SECONDS = 60.0
_STREAK_NUDGE_TOOLS = frozenset({"decompile", "inspect"})


class _SessionStreakTracker:
    """Track consecutive single-shot decompile/inspect calls per session (or (program_id, tool) 60s fallback)."""

    def __init__(self, *, triage_enabled: bool = False) -> None:
        self._lock = Lock()
        self._triage_enabled = bool(triage_enabled)
        # session_id -> (count, nudged)
        self._session_streaks: dict[str, tuple[int, bool]] = {}
        # (program_id, tool_name) -> (count, nudged, last_ts)
        self._fallback_streaks: dict[tuple[str, str], tuple[int, bool, float]] = {}

    def _build_hint(self, tool_name: str) -> str:
        triage_part = " 或 `triage.filter` 筛选" if self._triage_enabled else ""
        if tool_name == "decompile":
            return (
                "Tip: You called single-shot `decompile` 4 times in a row; pass a list "
                "`address=[...]` (up to 16) or use `ghidra_exec` with `parallel()`"
                f"{triage_part} to batch in one round-trip."
            )
        return (
            "Tip: You called single-shot `inspect` 4 times in a row; pass a list "
            "`target=[...]` (up to 32 for function/memory/instructions/disassemble/data) "
            f"or use `ghidra_exec` with `parallel()`{triage_part} to batch in one round-trip."
        )

    @staticmethod
    def _is_single_shot(tool_name: str, bound_args: dict[str, Any]) -> bool:
        if tool_name == "decompile":
            addr = (
                bound_args.get("address")
                if bound_args.get("address") is not None
                else (
                    bound_args.get("target")
                    if bound_args.get("target") is not None
                    else bound_args.get("entry_point")
                )
            )
            return isinstance(addr, str) and bool(addr.strip())
        if tool_name == "inspect":
            kind = bound_args.get("kind")
            if kind == "help":
                return False
            tgt = bound_args.get("target")
            return not isinstance(tgt, list)
        return False

    def observe(
        self,
        *,
        tool_name: str,
        bound_args: dict[str, Any],
        session_id: str | None,
    ) -> str | None:
        now = monotonic()
        single_shot = tool_name in _STREAK_NUDGE_TOOLS and self._is_single_shot(
            tool_name, bound_args
        )
        pid = str(bound_args.get("program_id") or "")
        with self._lock:
            if session_id:
                if not single_shot:
                    self._session_streaks.pop(session_id, None)
                    return None
                count, nudged = self._session_streaks.get(session_id, (0, False))
                count += 1
                if count >= _STREAK_NUDGE_THRESHOLD and not nudged:
                    self._session_streaks[session_id] = (count, True)
                    return self._build_hint(tool_name)
                self._session_streaks[session_id] = (count, nudged)
                return None

            # Fallback key: (program_id, tool_name) with 60s sliding window
            if not single_shot:
                if pid:
                    for key in [k for k in self._fallback_streaks if k[0] == pid]:
                        self._fallback_streaks.pop(key, None)
                else:
                    self._fallback_streaks.clear()
                return None

            # Prune stale fallback entries opportunistically
            if len(self._fallback_streaks) > 256:
                stale = [
                    k
                    for k, (_, _, ts) in self._fallback_streaks.items()
                    if (now - ts) > _STREAK_FALLBACK_WINDOW_SECONDS
                ]
                for k in stale:
                    self._fallback_streaks.pop(k, None)

            key = (pid, tool_name)
            prev = self._fallback_streaks.get(key)
            if prev is None or (now - prev[2]) > _STREAK_FALLBACK_WINDOW_SECONDS:
                count, nudged = 1, False
            else:
                count, nudged = prev[0] + 1, prev[1]
            if count >= _STREAK_NUDGE_THRESHOLD and not nudged:
                self._fallback_streaks[key] = (count, True, now)
                return self._build_hint(tool_name)
            self._fallback_streaks[key] = (count, nudged, now)
            return None


def _resolve_handler_tool_name(tool: ToolDefinition) -> str:
    ctx_tool = current_audit_context().get("tool")
    for candidate in (
        getattr(tool, "name", None),
        ctx_tool,
        getattr(tool.handler, "__name__", None),
        getattr(tool.handler, "__qualname__", None),
    ):
        if isinstance(candidate, str):
            cleaned = candidate.strip()
            if cleaned and cleaned != "?":
                return cleaned
    return "unknown_tool"


def _async_handler(
    tool: ToolDefinition,
    executor: GhidraToolExecutor,
    control_executor: ControlToolExecutor,
    locks: ProgramLocks,
    program_guard: Callable[[str], None] | None,
    host_paths: tuple[str, ...] = (),
    telemetry: ToolTelemetry | None = None,
    circuit_breaker: PostUnlockCircuitBreaker | None = None,
    observability: ObservabilityManager | None = None,
    streak_tracker: _SessionStreakTracker | None = None,
) -> Any:
    """控制类直通；程序级工具先排队取得该程序的回合，再占用一个工作线程。

    错误文本若含服务端路径，会被换成不含路径的替身（见 ``_client_safe_error``）。
    所有通道的调用耗时与脱敏出入参摘要统一写入 ``telemetry``。
    若工具声明了 ``post_unlock_enricher``，严格在释放程序锁之后执行并受快熔断保护。
    """

    recorder = telemetry or ToolTelemetry(None)
    breaker = circuit_breaker or PostUnlockCircuitBreaker()

    async def dispatch(
        args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[Any, str, float, float]:
        if inspect.iscoroutinefunction(tool.handler):
            t0 = monotonic()
            res = await tool.handler(*args, **kwargs)
            lane_mode = "control" if tool.execution_lane == "control" else "workspace"
            return res, lane_mode, 0.0, (monotonic() - t0) * 1000.0
        if tool.execution_lane == "control":
            t0 = monotonic()
            if tool.name in _FAST_CONTROL_TOOLS and hasattr(control_executor, "run_fast"):
                res = await control_executor.run_fast(tool.handler, *args, **kwargs)
            else:
                res = await control_executor.run(tool.handler, *args, **kwargs)
            return res, "control", 0.0, (monotonic() - t0) * 1000.0
        if tool.scope == "workspace":
            t0 = monotonic()
            res = await executor.run(tool.handler, *args, **kwargs)
            return res, "workspace", 0.0, (monotonic() - t0) * 1000.0
        program_id = _program_id_argument(tool, args, kwargs)
        if program_guard is not None:
            try:
                program_guard(program_id)
            except ProgramBusyError:
                if _can_bypass_program_busy(tool, args, kwargs):
                    t0 = monotonic()
                    token = _IN_BUSY_BYPASS.set(True)
                    try:
                        res = await control_executor.run(tool.handler, *args, **kwargs)
                    finally:
                        try:
                            _IN_BUSY_BYPASS.reset(token)
                        except ValueError:
                            pass
                    return res, "read", 0.0, (monotonic() - t0) * 1000.0
                raise
        if _can_bypass_program_busy(tool, args, kwargs):
            t0 = monotonic()
            runner = control_executor if locks.is_write_held(program_id) else executor
            token = _IN_BUSY_BYPASS.set(True)
            try:
                res = await runner.run(tool.handler, *args, **kwargs)
            finally:
                _IN_BUSY_BYPASS.reset(token)
            return res, "read", 0.0, (monotonic() - t0) * 1000.0
        return await _run_holding_turn(
            executor, locks, program_id, program_guard, tool, args, kwargs
        )

    @wraps(tool.handler)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        effective_tool_name = _resolve_handler_tool_name(tool)
        bound_args = _bind_arguments(tool, args, kwargs)
        t_start = monotonic()
        wall_start = wall_time()
        mode = (
            "control"
            if tool.execution_lane == "control"
            else (
                "workspace"
                if tool.scope == "workspace"
                else ("read" if _uses_read_lock(tool) else "write")
            )
        )
        obs = observability if observability is not None else get_active_observability()
        audit = get_active_audit_logger()
        with start_timing_scope() as scope:
            span_ctx = (
                obs.span(f"mcp.tool.{effective_tool_name}", {"tool": effective_tool_name, "mode": mode})
                if obs is not None
                else nullcontext(None)
            )
            with span_ctx as root_span:
                trace_id_hex: str | None = None
                if root_span is not None:
                    try:
                        sc = root_span.get_span_context()
                        if sc is not None and getattr(sc, "trace_id", 0):
                            trace_id_hex = f"{sc.trace_id:032x}"
                    except Exception:
                        trace_id_hex = None
                resolved_client_name = _resolve_request_client_name()
                call_ctx = (
                    audit_call_context(
                        trace_id=trace_id_hex,
                        tool=effective_tool_name,
                        client_name=resolved_client_name,
                    )
                    if audit is not None and audit.enabled
                    else nullcontext("")
                )
                with call_ctx as audit_call_id:
                    try:
                        result, mode, wait_ms, run_ms = await dispatch(args, kwargs)
                    except Exception as error:
                        elapsed_ms = (monotonic() - t_start) * 1000.0
                        wall_end = wall_time()
                        replacement = _client_safe_error(effective_tool_name, error, host_paths)
                        reported = replacement if replacement is not None else error
                        effective_wait_ms = (
                            scope.lock_wait_ms if scope.lock_wait_ms is not None else 0.0
                        )
                        timings = scope.to_timings_dict()
                        if root_span is not None:
                            try:
                                root_span.set_attribute("error.type", type(reported).__name__)
                            except Exception:
                                pass
                        recorder.record(
                            tool=effective_tool_name,
                            mode=mode,
                            wait_ms=effective_wait_ms,
                            run_ms=elapsed_ms,
                            args=bound_args,
                            error=reported,
                            timings=timings or None,
                        )
                        if audit is not None and audit.enabled:
                            t_status, e_status, a_status = classify_audit_statuses(
                                outputs=None,
                                status="error",
                                error_type=type(reported).__name__,
                                error_message=str(reported),
                            )
                            audit.record_mcp_tool(
                                call_id=audit_call_id,
                                tool=effective_tool_name,
                                mode=mode,
                                started_at=wall_start,
                                ended_at=wall_end,
                                inputs=bound_args,
                                status="error",
                                transport_status=t_status,
                                execution_status=e_status,
                                analysis_status=a_status,
                                error_type=type(reported).__name__,
                                error_message=str(reported),
                                timing=timings or None,
                                trace_id=trace_id_hex,
                                client_name=resolved_client_name,
                            )
                        if obs is not None:
                            obs.record_tool_call(
                                tool=effective_tool_name,
                                mode=mode,
                                status="error",
                                duration_seconds=elapsed_ms / 1000.0,
                                lock_wait_seconds=effective_wait_ms / 1000.0,
                                core_seconds=(
                                    scope.core_ms / 1000.0 if scope.core_ms is not None else None
                                ),
                                enrich_seconds=(
                                    scope.enrich_ms / 1000.0 if scope.enrich_ms is not None else None
                                ),
                            )
                        if replacement is None:
                            raise
                        raise replacement from error
                    if tool.post_unlock_enricher is not None:
                        t_enrich = monotonic()
                        enrich_span = (
                            obs.span("enrich.post_unlock", {"tool": effective_tool_name})
                            if obs is not None
                            else nullcontext(None)
                        )
                        with enrich_span:
                            try:
                                result = await breaker.run_async(tool.post_unlock_enricher, result)
                            finally:
                                record_enrich_ms((monotonic() - t_enrich) * 1000.0)
                    total_ms = (monotonic() - t_start) * 1000.0
                    wall_end = wall_time()
                    effective_wait_ms = (
                        scope.lock_wait_ms if scope.lock_wait_ms is not None else wait_ms
                    )
                    effective_core_ms = scope.core_ms if scope.core_ms is not None else run_ms
                    timings = scope.to_timings_dict()
                    timings.setdefault("lock_wait_ms", round(effective_wait_ms, 2))
                    timings.setdefault("core_ms", round(effective_core_ms, 2))
                    recorder.record(
                        tool=effective_tool_name,
                        mode=mode,
                        wait_ms=effective_wait_ms,
                        run_ms=run_ms,
                        args=bound_args,
                        result=result,
                        timings=timings,
                    )
                    if audit is not None and audit.enabled:
                        t_status, e_status, a_status = classify_audit_statuses(
                            outputs=result,
                            status="ok",
                        )
                        audit.record_mcp_tool(
                            call_id=audit_call_id,
                            tool=effective_tool_name,
                            mode=mode,
                            started_at=wall_start,
                            ended_at=wall_end,
                            inputs=bound_args,
                            outputs=result,
                            status="ok",
                            transport_status=t_status,
                            execution_status=e_status,
                            analysis_status=a_status,
                            timing=timings,
                            trace_id=trace_id_hex,
                            client_name=resolved_client_name,
                        )
                    if obs is not None:
                        obs.record_tool_call(
                            tool=effective_tool_name,
                            mode=mode,
                            status="ok",
                            duration_seconds=total_ms / 1000.0,
                            lock_wait_seconds=effective_wait_ms / 1000.0,
                            core_seconds=effective_core_ms / 1000.0,
                            enrich_seconds=(
                                scope.enrich_ms / 1000.0 if scope.enrich_ms is not None else None
                            ),
                        )
                    if streak_tracker is not None and isinstance(result, dict):
                        sid = current_audit_context().get("mcp_session_id")
                        nudge_hint = streak_tracker.observe(
                            tool_name=effective_tool_name,
                            bound_args=bound_args,
                            session_id=sid if isinstance(sid, str) and sid else None,
                        )
                        if nudge_hint and "_hint" not in result:
                            result = {**result, "_hint": nudge_hint}
                    elif streak_tracker is not None:
                        sid = current_audit_context().get("mcp_session_id")
                        streak_tracker.observe(
                            tool_name=effective_tool_name,
                            bound_args=bound_args,
                            session_id=sid if isinstance(sid, str) and sid else None,
                        )
                    return result

    return wrapped


class StaticTokenVerifier(TokenVerifier):
    """验证部署者通过环境变量提供的单一 Bearer token。"""

    def __init__(self, expected_token: str) -> None:
        self._expected_token = expected_token.encode("utf-8")

    async def verify_token(self, token: str) -> AccessToken | None:
        if not hmac.compare_digest(token.encode("utf-8"), self._expected_token):
            return None
        return AccessToken(
            token=token,
            client_id="ghidra-mcp",
            scopes=["mcp"],
            subject="configured-client",
        )


def _schema_version(registry: ToolRegistry) -> str:
    contracts = [
        {
            "name": tool.name,
            "description": tool.description,
            "signature": str(inspect.signature(tool.handler)),
            "contract_version": tool.contract_version,
            "execution_lane": tool.execution_lane,
            "scope": tool.scope,
            "annotations": (
                tool.annotations.model_dump(exclude_none=True)
                if tool.annotations is not None
                else None
            ),
        }
        for tool in registry.enabled_tools()
    ]
    encoded = json.dumps(contracts, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return sha256(encoded).hexdigest()[:16]


def _runtime_version() -> str:
    try:
        return package_version("ghidra-mcp")
    except PackageNotFoundError:
        return "unknown"


def _git_commit() -> str:
    configured = os.environ.get("GHIDRA_MCP_GIT_COMMIT", "").strip()
    if configured:
        return configured
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return result.stdout.strip() or "unknown"


def _convert_mcp_tool_result(tool: Any, raw_result: Any) -> Any:
    """Normalize MCP wire results for list and dict tool return values.

    FastMCP's default ``_convert_to_content`` unpacks Python lists into individual content items,
    turning an empty list ``[]`` into ``content=[]`` (parsed as ``null`` by MCP clients) and
    splitting non-empty lists into multiple text blocks. Facade tools annotated ``-> Any`` also omit
    ``structuredContent`` for ``dict`` results. Handling both here fixes the MCP wire payload while
    keeping raw Python return values untouched for direct ``tool.run(...)`` callers.
    """

    if isinstance(raw_result, CallToolResult):
        return tool.fn_metadata.convert_result(raw_result)

    if isinstance(raw_result, list) and not any(
        isinstance(item, (ContentBlock, Image, Audio)) for item in raw_result
    ):
        json_text = pydantic_core.to_json(raw_result, fallback=str, indent=2).decode("utf-8")
        content = [TextContent(type="text", text=json_text)]
        if tool.fn_metadata.output_schema is not None:
            converted = tool.fn_metadata.convert_result(raw_result)
            if isinstance(converted, tuple) and len(converted) == 2:
                return (content, converted[1])
            return converted
        return content

    if isinstance(raw_result, dict) and tool.fn_metadata.output_schema is None:
        json_text = pydantic_core.to_json(raw_result, fallback=str, indent=2).decode("utf-8")
        structured = json.loads(json_text)
        return ([TextContent(type="text", text=json_text)], structured)

    return tool.fn_metadata.convert_result(raw_result)


_EXPLICIT_CLIENT_NAME_HEADERS = (
    "x-mcp-client-name",
    "x-client-name",
    "mcp-client-name",
)


def _extract_session_client_name(sess: Any) -> str | None:
    if sess is None:
        return None
    cp = getattr(sess, "client_params", None)
    if cp is None:
        cp = getattr(sess, "_client_params", None)
    if cp is not None:
        if isinstance(cp, Mapping):
            ci = cp.get("clientInfo") or cp.get("client_info")
        else:
            ci = getattr(cp, "clientInfo", None) or getattr(cp, "client_info", None)
        if ci is not None:
            name = ci.get("name") if isinstance(ci, Mapping) else getattr(ci, "name", None)
            if isinstance(name, str) and name.strip():
                return name.strip()
    return None


def _extract_headers_client_name(headers: Any, *, allow_user_agent: bool = False) -> str | None:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if not callable(getter):
        return None
    for hname in _EXPLICIT_CLIENT_NAME_HEADERS:
        val = getter(hname)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    if allow_user_agent:
        ua = getter("user-agent")
        if isinstance(ua, str) and ua.strip():
            return ua.strip()[:128]
    return None


def _extract_context_client_name(context: Any) -> str | None:
    if context is None:
        return None
    try:
        rc = getattr(context, "request_context", None)
    except Exception:
        rc = None
    req = getattr(rc, "request", None) if rc is not None else None
    headers = getattr(req, "headers", None) if req is not None else None

    explicit = _extract_headers_client_name(headers, allow_user_agent=False)
    if explicit:
        return explicit

    sess = getattr(rc, "session", None) if rc is not None else None
    if sess is None:
        try:
            sess = getattr(context, "session", None)
        except Exception:
            sess = None
    from_session = _extract_session_client_name(sess)
    if from_session:
        return from_session

    try:
        cid = getattr(context, "client_id", None)
    except Exception:
        cid = None
    if isinstance(cid, str) and cid.strip():
        return cid.strip()

    return _extract_headers_client_name(headers, allow_user_agent=True)


def _resolve_request_client_name() -> str:
    ctx_val = current_audit_context().get("client_name")
    if isinstance(ctx_val, str) and ctx_val.strip():
        return ctx_val.strip()
    try:
        from mcp.server.lowlevel.server import request_ctx  # type: ignore[import-untyped]

        rc = request_ctx.get(None)
    except Exception:
        rc = None
    if rc is not None:
        req = getattr(rc, "request", None)
        headers = getattr(req, "headers", None) if req is not None else None
        explicit = _extract_headers_client_name(headers, allow_user_agent=False)
        if explicit:
            return explicit
        from_session = _extract_session_client_name(getattr(rc, "session", None))
        if from_session:
            return from_session
        from_ua = _extract_headers_client_name(headers, allow_user_agent=True)
        if from_ua:
            return from_ua
    return ""


def _extract_context_session_id(context: Any) -> str | None:
    if context is None:
        return None
    try:
        rc = getattr(context, "request_context", None)
    except Exception:
        rc = None
    if rc is not None:
        req = getattr(rc, "request", None)
        if req is not None:
            headers = getattr(req, "headers", None)
            if headers is not None:
                sid = headers.get("mcp-session-id")
                if isinstance(sid, str) and sid.strip():
                    return sid.strip()
        val = getattr(rc, "session_id", None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    try:
        sess = getattr(context, "session", None)
    except Exception:
        sess = None
    if sess is not None:
        val = getattr(sess, "session_id", None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


class _GhidraFastMCP(FastMCP):
    """FastMCP subclass preserving JSON arrays for lists and structuredContent for dicts."""

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        context = self.get_context()
        tool = self._tool_manager.get_tool(name)
        ctx_sid = None
        if not current_audit_context().get("mcp_session_id"):
            ctx_sid = _extract_context_session_id(context)
        ctx_client_name = None
        if not current_audit_context().get("client_name"):
            ctx_client_name = _extract_context_client_name(context)
        resolved_req_tool = (
            name.strip() if isinstance(name, str) and name.strip() and name.strip() != "?" else None
        )
        http_ctx = (
            audit_http_context(
                mcp_session_id=ctx_sid,
                client_name=ctx_client_name,
                tool=resolved_req_tool,
            )
            if (ctx_sid or ctx_client_name or resolved_req_tool)
            else nullcontext()
        )
        with http_ctx:
            if tool is None:
                return await self._tool_manager.call_tool(
                    name, arguments, context=context, convert_result=True
                )
            raw_result = await tool.run(arguments, context=context, convert_result=False)
            return _convert_mcp_tool_result(tool, raw_result)


def create_mcp_app(
    registry: ToolRegistry,
    *,
    host: str,
    port: int,
    auth_token: str | None = None,
    public_url: str | None = None,
    version: str | None = None,
    git_commit: str | None = None,
    git_sha: str | None = None,
    tool_executor: GhidraToolExecutor | None = None,
    control_executor: ControlToolExecutor | None = None,
    program_locks: ProgramLocks | None = None,
    program_guard: Callable[[str], None] | None = None,
    transfer: FileTransfer,
    host_paths: Iterable[Path | str | None] = (),
    telemetry: ToolTelemetry | None = None,
    observability: ObservabilityManager | None = None,
    cache_stats_provider: Callable[[], dict[str, Any]] | None = None,
    dashboard_snapshot_provider: Callable[[], dict[str, Any]] | None = None,
    instructions: str | None = None,
    triage_enabled: bool = False,
    unidbg_enabled: bool = False,
    jadx_enabled: bool = False,
    symexec_enabled: bool = False,
    dotnet_enabled: bool = False,
    wasm_enabled: bool = False,
    wasm_plugin: Any | None = None,
    js_enabled: bool = False,
    js_plugin: Any | None = None,
) -> FastMCP:
    """绑定工具注册表到 FastMCP。

    program_guard（分析任务的 ``ensure_idle``）必须与 program_locks 一起传入，且两者来自同一个
    ``AnalysisJobManager``：分析任务与程序级工具只有共用同一个 ``ProgramLocks`` 才互斥。
    默认路径走 ``create_service``，已这样装配。

    host_paths are the server's configured roots (install, storage and input root). A
    foreign error whose text contains one of them is hidden from the client even when it
    does not look like an absolute path; ``create_service`` passes them.
    """

    auth = None
    verifier = None
    if auth_token is not None:
        if public_url is None:
            raise ValueError("启用 HTTP 鉴权时必须提供 public_url")
        base_url = public_url.rstrip("/")
        auth = AuthSettings(
            issuer_url=base_url,
            resource_server_url=f"{base_url}/mcp",
            required_scopes=["mcp"],
            # 单一静态 Bearer token 不携带 RFC 8707 resource；StaticTokenVerifier 即受众校验点。
            validate_token_resource=False,
        )
        verifier = StaticTokenVerifier(auth_token)
    app = _GhidraFastMCP(
        "ghidra-mcp",
        instructions=_select_server_instructions(
            instructions,
            triage_enabled=triage_enabled,
            unidbg_enabled=unidbg_enabled,
            jadx_enabled=jadx_enabled,
            symexec_enabled=symexec_enabled,
            dotnet_enabled=dotnet_enabled,
            wasm_enabled=_wasm_enabled_flag(wasm_enabled, wasm_plugin),
            js_enabled=_js_enabled_flag(js_enabled, js_plugin),
        ),
        host=host,
        port=port,
        auth=auth,
        token_verifier=verifier,
    )
    register_prompts(
        app,
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
        jadx_enabled=jadx_enabled,
        symexec_enabled=symexec_enabled,
    )
    if program_guard is not None and program_locks is None:
        raise ValueError(
            "传入 program_guard 时必须同时传入 program_locks，使分析任务与程序级工具共用同一组回合"
        )
    executor = tool_executor or GhidraToolExecutor()
    controls = control_executor or ControlToolExecutor()
    locks = program_locks or ProgramLocks()
    known_paths = _host_path_forms(host_paths)
    internal_runner = getattr(registry, "internal_runner", None)
    if isinstance(internal_runner, InternalToolRunner):
        internal_runner.bind_runtime(
            executor=executor,
            control_executor=controls,
            program_locks=locks,
            program_guard=program_guard,
            observability=observability,
        )
        breaker = internal_runner.circuit_breaker
    else:
        breaker = PostUnlockCircuitBreaker()
    streak_tracker = _SessionStreakTracker(triage_enabled=triage_enabled)
    for tool in registry.enabled_tools():
        app.tool(
            name=tool.name,
            description=tool.description,
            annotations=tool.annotations,
        )(
            _async_handler(
                tool,
                executor,
                controls,
                locks,
                program_guard,
                known_paths,
                telemetry=telemetry,
                circuit_breaker=breaker,
                observability=observability,
                streak_tracker=streak_tracker,
            )
        )

    resolved_version = version or _runtime_version()
    resolved_git_commit = git_commit or _git_commit()
    env_git_sha = os.environ.get("GHIDRA_MCP_GIT_SHA", "").strip()
    resolved_git_sha = git_sha if git_sha is not None else (env_git_sha or None)
    app_started_at = wall_time()

    health_payload: dict[str, Any] = {
        "status": "ok",
        "version": resolved_version,
        "git_commit": resolved_git_commit,
        "schema_version": _schema_version(registry),
    }
    if resolved_git_sha is not None:
        health_payload["git_sha"] = resolved_git_sha

    @app.custom_route("/health", methods=["GET"], include_in_schema=False)
    async def health(request: Request) -> Response:
        if request.query_params.get("verbose") == "1" and cache_stats_provider is not None:
            return JSONResponse({**health_payload, "caches": cache_stats_provider()})
        return JSONResponse(health_payload)

    @app.custom_route("/metrics", methods=["GET"], include_in_schema=False)
    async def metrics(_request: Request) -> Response:
        obs = observability if observability is not None else get_active_observability()
        if obs is None or not obs.enabled:
            return Response(status_code=404)
        payload, content_type = obs.render_metrics()
        return Response(content=payload, media_type=content_type)

    def _render_ui_response() -> HTMLResponse:
        return HTMLResponse(
            render_dashboard_html(),
            headers={"Cache-Control": "no-store"},
        )

    @app.custom_route("/ui", methods=["GET"], include_in_schema=False)
    async def dashboard_ui(_request: Request) -> Response:
        return _render_ui_response()

    @app.custom_route("/ui/", methods=["GET"], include_in_schema=False)
    async def dashboard_ui_slash(_request: Request) -> Response:
        return _render_ui_response()

    async def _is_dashboard_authorized(request: Request) -> bool:
        if verifier is None:
            return True
        raw_auth = request.headers.get("authorization")
        if not raw_auth:
            return False
        scheme, _, token = raw_auth.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return False
        access = await verifier.verify_token(token.strip())
        return access is not None

    def _default_dashboard_snapshot() -> dict[str, Any]:
        return collect_dashboard_snapshot(
            service=None,
            telemetry_snapshot=telemetry.snapshot() if telemetry is not None else None,
            hardware_profile=current_hardware_profile(),
            started_at=app_started_at,
            git_commit=resolved_git_commit,
            version=resolved_version,
        )

    _dash_cache_snapshot: list[dict[str, Any] | None] = [None]
    _dash_cache_ts: list[float] = [0.0]
    _dash_refresh_task: list[asyncio.Task[Any] | None] = [None]
    _DASH_CACHE_TTL_S = 1.5

    @app.custom_route("/api/dashboard", methods=["GET"], include_in_schema=False)
    async def api_dashboard(request: Request) -> Response:
        if not await _is_dashboard_authorized(request):
            return JSONResponse(
                {"error": "unauthorized", "detail": "Bearer token required"},
                status_code=401,
                headers={
                    "WWW-Authenticate": 'Bearer realm="ghidra-mcp"',
                    "Cache-Control": "no-store",
                },
            )
        provider = dashboard_snapshot_provider or _default_dashboard_snapshot
        now = monotonic()
        cached = _dash_cache_snapshot[0]
        if cached is not None and (now - _dash_cache_ts[0]) < _DASH_CACHE_TTL_S:
            return JSONResponse(cached, headers={"Cache-Control": "no-store"})

        async def _refresh() -> dict[str, Any]:
            snap = await asyncio.to_thread(provider)
            _dash_cache_snapshot[0] = snap
            _dash_cache_ts[0] = monotonic()
            return snap

        # If we already have a cached snapshot, refresh asynchronously in background
        # so polling clients NEVER stall behind a heavy workspace operation!
        if cached is not None:
            task = _dash_refresh_task[0]
            if task is None or task.done():
                _dash_refresh_task[0] = asyncio.create_task(_refresh())
            return JSONResponse(cached, headers={"Cache-Control": "no-store"})

        snapshot = await _refresh()
        return JSONResponse(snapshot, headers={"Cache-Control": "no-store"})

    register_transfer_routes(app, transfer)

    # Capture incoming `mcp-session-id` header into audit_http_context for full I/O correlation.
    _orig_streamable_http_app = app.streamable_http_app

    def _wrapped_streamable_http_app(*args: Any, **kwargs: Any) -> Any:
        starlette_app = _orig_streamable_http_app(*args, **kwargs)

        async def _audit_session_middleware(scope: Any, receive: Any, send: Any) -> Any:
            if scope.get("type") == "http":
                sid: str | None = None
                cname: str | None = None
                explicit_set = {h.encode("latin-1") for h in _EXPLICIT_CLIENT_NAME_HEADERS}
                for hk, hv in scope.get("headers") or ():
                    lower_k = hk.lower()
                    if lower_k == b"mcp-session-id" and sid is None:
                        sid = hv.decode("latin-1", errors="ignore").strip() or None
                    elif lower_k in explicit_set and cname is None:
                        cname = (hv.decode("latin-1", errors="ignore").strip() or "")[:128] or None
                if sid or cname:
                    with audit_http_context(mcp_session_id=sid, client_name=cname):
                        return await starlette_app(scope, receive, send)
            return await starlette_app(scope, receive, send)

        return _audit_session_middleware

    app.streamable_http_app = _wrapped_streamable_http_app  # type: ignore[method-assign]

    return app
