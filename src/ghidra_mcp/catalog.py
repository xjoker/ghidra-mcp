"""内部 66 项能力目录与公开 <=10 工具 AI-Native 门面的唯一装配入口。"""

from __future__ import annotations

from collections.abc import Callable
import inspect
from typing import Any

from .dotnet_plugin import DotNetPlugin
from .facade import build_facade_registry
from .files import FileTransfer
from .registry import ToolRegistry
from .runtime import ProgramWorkspace
from .server import InternalToolRunner
from .tools.analysis import register_analysis_tools
from .tools.android import register_android_tools
from .tools.binary import register_binary_tools
from .tools.diff import register_diff_tools
from .tools.files import register_file_tools
from .tools.inspection import register_inspection_tools
from .tools.listing import register_listing_tools
from .tools.navigation import register_navigation_tools
from .tools.objc import register_objc_tools
from .tools.operations import register_operation_tools
from .tools.os_helpers import register_os_helper_tools
from .tools.programs import register_program_tools
from .tools.reverse import register_reverse_tools
from .tools.swift import register_swift_tools
from .tools.symbols import register_symbol_tools
from .tools.triage import register_triage_tools
from .tools.jadx_plugin_tools import register_jadx_plugin_tools
from .tools.symexec_plugin_tools import register_symexec_plugin_tools
from .tools.triage_plugin_tools import register_triage_plugin_tools
from .tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from .tools.windows import register_windows_tools
from .tools.writes import register_write_tools


def _unidbg_active(unidbg_plugin: Any | None) -> bool:
    if unidbg_plugin is None:
        return False
    direct = getattr(unidbg_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(unidbg_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def _jadx_active(jadx_plugin: Any | None) -> bool:
    if jadx_plugin is None:
        return False
    direct = getattr(jadx_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(jadx_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def _symexec_active(symexec_plugin: Any | None) -> bool:
    if symexec_plugin is None:
        return False
    direct = getattr(symexec_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(symexec_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def _wasm_active(wasm_plugin: Any | None) -> bool:
    if wasm_plugin is None:
        return False
    direct = getattr(wasm_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(wasm_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


def _js_active(js_plugin: Any | None) -> bool:
    if js_plugin is None:
        return False
    direct = getattr(js_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(js_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


_JS_FALLBACK_ACTIONS = (
    "inspect",
    "simplify",
    "deobfuscate",
    "detect_vmp",
    "env_probe",
    "trace",
    "batch_oracle",
    "status",
    "help",
)


def _register_js_tools_with_fallback(
    registry: ToolRegistry,
    *,
    js_plugin: Any,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> None:
    try:
        from .tools.js_plugin_tools import register_js_tools
    except ImportError:
        from mcp.types import ToolAnnotations
        from .registry import ToolDefinition
        from .tools.navigation import ToolInputError

        async def _fallback_js_analyze(
            action: str,
            file_id: str | None = None,
            code: str | None = None,
            js_base64: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            if action == "help":
                return {
                    "ok": True,
                    "tool": "js_analyze",
                    "action": "help",
                    "actions": list(_JS_FALLBACK_ACTIONS),
                }
            if action == "status":
                for attr in ("stats", "status_summary", "status"):
                    fn = getattr(js_plugin, attr, None)
                    if callable(fn):
                        res = fn()
                        if inspect.isawaitable(res):
                            res = await res
                        if isinstance(res, dict):
                            return {"ok": True, "action": "status", **res}
                        return {"ok": True, "action": "status", "status": res}
                return {"ok": True, "action": "status", "enabled": True}
            if action not in _JS_FALLBACK_ACTIONS:
                value = action
                available = ", ".join(_JS_FALLBACK_ACTIONS)
                raise ToolInputError(f"未知 js_analyze action={value!r}；支持：{available}")
            payload: dict[str, Any] = dict(args or {})
            if file_id is not None:
                payload.setdefault("file_id", file_id)
            if code is not None:
                payload.setdefault("code", code)
            if js_base64 is not None:
                payload.setdefault("js_base64", js_base64)
            run_job = getattr(js_plugin, "run_job", None)
            if callable(run_job):
                res = run_job(action, payload)
                if inspect.isawaitable(res):
                    res = await res
                return res if isinstance(res, dict) else {"ok": True, "result": res}
            raise ToolInputError("js_plugin 不可用：缺少 run_job 接口")

        registry.register(
            ToolDefinition(
                name="js_analyze",
                group="js",
                scope="workspace",
                execution_lane="control",
                description=(
                    "输入输出与副作用：可选 JS/JSVMP 侧车反混淆与动态分析工具（只读）。\n"
                    "何时使用：分析混淆 JS 或 JSVMP 脚本时调用。"
                ),
                handler=_fallback_js_analyze,
                annotations=ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            )
        )
        return

    sig = inspect.signature(register_js_tools)
    kwargs: dict[str, Any] = {}
    if "js_plugin" in sig.parameters:
        kwargs["js_plugin"] = js_plugin
    elif "plugin" in sig.parameters:
        kwargs["plugin"] = js_plugin
    if "file_store" in sig.parameters:
        kwargs["file_store"] = file_store
    if "workspace" in sig.parameters:
        kwargs["workspace"] = workspace
    register_js_tools(registry, **kwargs)


_WASM_FALLBACK_ACTIONS = (
    "inspect",
    "decompile",
    "disasm",
    "strings",
    "search",
    "call",
    "batch_oracle",
    "memory_dump",
    "status",
    "help",
)


def _register_wasm_tools_with_fallback(
    registry: ToolRegistry,
    *,
    wasm_plugin: Any,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> None:
    try:
        from .tools.wasm_plugin_tools import register_wasm_tools
    except ImportError:
        from mcp.types import ToolAnnotations
        from .registry import ToolDefinition
        from .tools.navigation import ToolInputError

        async def _fallback_wasm_analyze(
            action: str,
            file_id: str | None = None,
            program_id: str | None = None,
            wasm_base64: str | None = None,
            export: str | None = None,
            function: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            if action == "help":
                return {
                    "ok": True,
                    "tool": "wasm_analyze",
                    "action": "help",
                    "actions": list(_WASM_FALLBACK_ACTIONS),
                }
            if action == "status":
                for attr in ("stats", "status_summary", "status"):
                    fn = getattr(wasm_plugin, attr, None)
                    if callable(fn):
                        res = fn()
                        if inspect.isawaitable(res):
                            res = await res
                        if isinstance(res, dict):
                            return {"ok": True, "action": "status", **res}
                        return {"ok": True, "action": "status", "status": res}
                return {"ok": True, "action": "status", "enabled": True}
            if action not in _WASM_FALLBACK_ACTIONS:
                value = action
                available = ", ".join(_WASM_FALLBACK_ACTIONS)
                raise ToolInputError(f"未知 wasm_analyze action={value!r}；支持：{available}")
            payload: dict[str, Any] = dict(args or {})
            if file_id is not None:
                payload.setdefault("file_id", file_id)
            if program_id is not None:
                payload.setdefault("program_id", program_id)
            if wasm_base64 is not None:
                payload.setdefault("wasm_base64", wasm_base64)
            if export is not None:
                payload.setdefault("export", export)
            if function is not None:
                payload.setdefault("function", function)
            run_job = getattr(wasm_plugin, "run_job", None)
            if callable(run_job):
                res = run_job(action, payload)
                if inspect.isawaitable(res):
                    res = await res
                return res if isinstance(res, dict) else {"ok": True, "result": res}
            raise ToolInputError("wasm_plugin 不可用：缺少 run_job 接口")

        registry.register(
            ToolDefinition(
                name="wasm_analyze",
                group="wasm",
                scope="workspace",
                execution_lane="control",
                description=(
                    "输入输出与副作用：可选 WebAssembly (WASM) 侧车分析与执行工具（只读）。\n"
                    "何时使用：分析 .wasm 模块时调用。"
                ),
                handler=_fallback_wasm_analyze,
                annotations=ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            )
        )
        return

    sig = inspect.signature(register_wasm_tools)
    kwargs: dict[str, Any] = {}
    if "wasm_plugin" in sig.parameters:
        kwargs["wasm_plugin"] = wasm_plugin
    elif "plugin" in sig.parameters:
        kwargs["plugin"] = wasm_plugin
    if "file_store" in sig.parameters:
        kwargs["file_store"] = file_store
    if "workspace" in sig.parameters:
        kwargs["workspace"] = workspace
    register_wasm_tools(registry, **kwargs)


def build_internal_registry(
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
    transfer: FileTransfer,
    *,
    triage_plugin: Any | None = None,
    unidbg_plugin: Any | None = None,
    jadx_plugin: Any | None = None,
    symexec_plugin: Any | None = None,
    dotnet_plugin: DotNetPlugin | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
    program_locks: Any | None = None,
) -> ToolRegistry:
    """注册全部底层 Python 能力供门面与 ghidra_exec 内部调用（不直接暴露给 MCP）。"""

    _ = program_locks
    registry = ToolRegistry(enabled_groups=(), max_default_tools=None)
    register_program_tools(
        registry,
        workspace,
        analysis_jobs,
        submit_analysis,
        transfer,
        triage_plugin=triage_plugin,
    )
    register_navigation_tools(registry, workspace)
    register_listing_tools(registry, workspace)
    register_write_tools(registry, workspace)
    register_analysis_tools(registry, workspace)
    register_inspection_tools(registry, workspace)
    register_operation_tools(registry, workspace, analysis_jobs, submit_analysis)
    register_binary_tools(registry, workspace)
    register_objc_tools(registry, workspace)
    register_swift_tools(registry, workspace)
    register_reverse_tools(registry, workspace, transfer)
    register_file_tools(registry, workspace, transfer)
    register_android_tools(
        registry, workspace, transfer.store, jadx_enabled=_jadx_active(jadx_plugin)
    )
    register_windows_tools(
        registry,
        workspace,
        transfer.store,
        dotnet_enabled=dotnet_plugin is not None and dotnet_plugin.enabled,
    )
    register_symbol_tools(registry, workspace, transfer.store)
    register_diff_tools(registry, workspace, program_locks=program_locks)
    register_os_helper_tools(registry, workspace)
    register_triage_tools(registry, workspace, analysis_jobs, triage_plugin=triage_plugin)
    if _unidbg_active(unidbg_plugin):
        program_open_tool = registry.get("program_open")
        register_unidbg_plugin_tools(
            registry,
            workspace,
            unidbg_plugin,
            file_store=transfer.store,
            program_open=program_open_tool.handler if program_open_tool is not None else None,
            program_locks=program_locks,
        )
    if _jadx_active(jadx_plugin):
        register_jadx_plugin_tools(
            registry,
            plugin=jadx_plugin,
            file_store=transfer.store,
            workspace=workspace,
        )
    if _symexec_active(symexec_plugin):
        register_symexec_plugin_tools(
            registry,
            plugin=symexec_plugin,
            workspace=workspace,
        )
    if _wasm_active(wasm_plugin):
        _register_wasm_tools_with_fallback(
            registry,
            wasm_plugin=wasm_plugin,
            file_store=transfer.store,
            workspace=workspace,
        )
    if _js_active(js_plugin):
        _register_js_tools_with_fallback(
            registry,
            js_plugin=js_plugin,
            file_store=transfer.store,
            workspace=workspace,
        )
    return registry


def build_default_registry(
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
    transfer: FileTransfer,
    *,
    triage_plugin: Any | None = None,
    unidbg_plugin: Any | None = None,
    jadx_plugin: Any | None = None,
    symexec_plugin: Any | None = None,
    dotnet_plugin: DotNetPlugin | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
    program_locks: Any | None = None,
) -> ToolRegistry:
    """装配公开 MCP 门面和已启用的可选插件。"""

    internal_registry = build_internal_registry(
        workspace,
        analysis_jobs,
        submit_analysis,
        transfer,
        triage_plugin=triage_plugin,
        unidbg_plugin=unidbg_plugin,
        jadx_plugin=jadx_plugin,
        symexec_plugin=symexec_plugin,
        dotnet_plugin=dotnet_plugin,
        wasm_plugin=wasm_plugin,
        js_plugin=js_plugin,
        program_locks=program_locks,
    )
    runner = InternalToolRunner(
        internal_registry,
        program_locks=program_locks,
        program_guard=getattr(analysis_jobs, "ensure_idle", None),
    )
    triage_enabled = bool(triage_plugin is not None and getattr(triage_plugin, "enabled", False))
    unidbg_enabled = _unidbg_active(unidbg_plugin)
    jadx_enabled = _jadx_active(jadx_plugin)
    symexec_enabled = _symexec_active(symexec_plugin)
    wasm_enabled = _wasm_active(wasm_plugin)
    js_enabled = _js_active(js_plugin)
    groups: list[str] = []
    if triage_enabled:
        groups.append("triage")
    if unidbg_enabled:
        groups.append("unidbg")
    if jadx_enabled:
        groups.append("jadx")
    if symexec_enabled:
        groups.append("symexec")
    if dotnet_plugin is not None and dotnet_plugin.enabled:
        groups.append("dotnet")
    if wasm_enabled:
        groups.append("wasm")
    if js_enabled:
        groups.append("js")
    enabled_groups = tuple(groups)
    facade_kwargs: dict[str, Any] = {
        "workspace": workspace,
        "triage_plugin": triage_plugin,
        "enabled_groups": enabled_groups,
    }
    facade_sig = inspect.signature(build_facade_registry)
    if "unidbg_plugin" in facade_sig.parameters:
        facade_kwargs["unidbg_plugin"] = unidbg_plugin
    if "jadx_plugin" in facade_sig.parameters:
        facade_kwargs["jadx_plugin"] = jadx_plugin
    if "symexec_plugin" in facade_sig.parameters:
        facade_kwargs["symexec_plugin"] = symexec_plugin
    if "dotnet_plugin" in facade_sig.parameters:
        facade_kwargs["dotnet_plugin"] = dotnet_plugin
    if "wasm_plugin" in facade_sig.parameters:
        facade_kwargs["wasm_plugin"] = wasm_plugin
    if "js_plugin" in facade_sig.parameters:
        facade_kwargs["js_plugin"] = js_plugin
    if "file_store" in facade_sig.parameters:
        facade_kwargs["file_store"] = transfer.store
    public_registry = build_facade_registry(
        internal_registry,
        runner,
        **facade_kwargs,
    )
    public_registry.internal_registry = internal_registry  # type: ignore[attr-defined]
    public_registry.internal_runner = runner  # type: ignore[attr-defined]

    if triage_enabled:
        sig = inspect.signature(register_triage_plugin_tools)
        extra_kwargs: dict[str, Any] = {"program_locks": program_locks}
        if "internal_registry" in sig.parameters:
            extra_kwargs["internal_registry"] = internal_registry
        if "runner" in sig.parameters:
            extra_kwargs["runner"] = runner
        register_triage_plugin_tools(
            public_registry,
            workspace,
            triage_plugin,
            **extra_kwargs,
        )
    return public_registry
