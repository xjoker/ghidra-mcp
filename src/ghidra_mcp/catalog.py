"""内部能力目录与公开 <=8 工具 AI-Native 门面的唯一装配入口。"""
from __future__ import annotations
from functools import partial
from collections.abc import Callable
import importlib
import inspect
from typing import Any
from .dotnet_plugin import DotNetPlugin
from .facade import build_facade_registry
from .files import FileTransfer
from .registry import ToolRegistry
from .runtime import ProgramWorkspace
from .server import InternalToolRunner, _on_worker, current_ghidra_executor
from .tools.analysis import register_analysis_tools
from .tools.android import register_android_tools
from .tools.binary import register_binary_tools
from .tools.diff import register_diff_tools
from .tools.files import register_file_tools
from .tools.inspection import register_inspection_tools
from .tools.jadx_plugin_tools import register_jadx_plugin_tools
from .tools.listing import register_listing_tools
from .tools.navigation import register_navigation_tools
from .tools.objc import register_objc_tools
from .tools.operations import register_operation_tools
from .tools.os_helpers import register_os_helper_tools
from .tools.programs import register_program_tools
from .tools.reverse import register_reverse_tools
from .tools.swift import register_swift_tools
from .tools.symbols import register_symbol_tools
from .tools.symexec_plugin_tools import register_symexec_plugin_tools
from .tools.triage import register_triage_tools
from .tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from .tools.windows import register_windows_tools
from .tools.writes import register_write_tools

_JS_FALLBACK_ACTIONS = ("inspect", "simplify", "deobfuscate", "detect_vmp", "env_probe", "trace", "batch_oracle", "status", "help")
_WASM_FALLBACK_ACTIONS = ("inspect", "decompile", "disasm", "strings", "search", "call", "batch_oracle", "memory_dump", "status", "help")
_WORKSPACE_TOOL_REGS = (
    register_navigation_tools, register_listing_tools, register_write_tools, register_analysis_tools,
    register_inspection_tools, register_binary_tools, register_objc_tools, register_swift_tools, register_os_helper_tools,
)
def _plugin_active(plugin: Any | None) -> bool:
    if plugin is None:
        return False
    direct = getattr(plugin, "enabled", None)
    return direct if isinstance(direct, bool) else bool(getattr(getattr(plugin, "config", None), "enabled", False))
async def _fallback_sidecar_call(
    plugin: Any, tool: str, actions: tuple[str, ...], action: str,
    fields: dict[str, Any], args: dict[str, Any] | None, label: str,
) -> dict[str, Any]:
    from .tools.navigation import ToolInputError
    if action == "help":
        return {"ok": True, "tool": tool, "action": "help", "actions": list(actions)}
    if action == "status":
        for attr in ("stats", "status_summary", "status"):
            if callable(fn := getattr(plugin, attr, None)):
                res = await r if inspect.isawaitable(r := fn()) else r
                return {"ok": True, "action": "status", **res} if isinstance(res, dict) else {"ok": True, "action": "status", "status": res}
        return {"ok": True, "action": "status", "enabled": True}
    if action not in actions:
        value, available = action, ", ".join(actions)
        raise ToolInputError(f"未知 {tool} action={value!r}；支持：{available}")
    payload = {**{k: v for k, v in fields.items() if v is not None}, **(args or {})}
    if callable(run_job := getattr(plugin, "run_job", None)):
        res = await r if inspect.isawaitable(r := run_job(action, payload)) else r
        return res if isinstance(res, dict) else {"ok": True, "result": res}
    raise ToolInputError(f"{label} 不可用：缺少 run_job 接口")
def _register_optional_sidecar(
    registry: ToolRegistry, *, name: str, plugin: Any, file_store: Any | None, workspace: Any | None,
    description: str, fallback_factory: Callable[[Any], Callable[..., Any]],
) -> None:
    try:
        reg_fn = getattr(importlib.import_module(f".tools.{name}_plugin_tools", __package__), f"register_{name}_tools")
    except (ImportError, AttributeError):
        from mcp.types import ToolAnnotations
        from .registry import ToolDefinition
        registry.register(ToolDefinition(
            name=f"{name}_analyze", group=name, scope="workspace", execution_lane="control",
            description=description, handler=fallback_factory(plugin),
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
        ))
        return
    params = inspect.signature(reg_fn).parameters
    kwargs = {
        **({f"{name}_plugin": plugin} if f"{name}_plugin" in params else ({"plugin": plugin} if "plugin" in params else {})),
        **({"file_store": file_store} if "file_store" in params else {}),
        **({"workspace": workspace} if "workspace" in params else {}),
    }
    reg_fn(registry, **kwargs)
def _make_js_fallback(plugin: Any) -> Callable[..., Any]:
    async def _fallback_js_analyze(action: str, file_id: str | None = None, code: str | None = None, js_base64: str | None = None, args: dict[str, Any] | None = None) -> dict[str, Any]:
        return await _fallback_sidecar_call(plugin, "js_analyze", _JS_FALLBACK_ACTIONS, action, {"file_id": file_id, "code": code, "js_base64": js_base64}, args, "js_plugin")
    return _fallback_js_analyze
def _make_wasm_fallback(plugin: Any) -> Callable[..., Any]:
    async def _fallback_wasm_analyze(action: str, file_id: str | None = None, program_id: str | None = None, wasm_base64: str | None = None, export: str | None = None, function: str | None = None, args: dict[str, Any] | None = None) -> dict[str, Any]:
        return await _fallback_sidecar_call(plugin, "wasm_analyze", _WASM_FALLBACK_ACTIONS, action, {"file_id": file_id, "program_id": program_id, "wasm_base64": wasm_base64, "export": export, "function": function}, args, "wasm_plugin")
    return _fallback_wasm_analyze
_OPTIONAL_SIDECARS = (
    ("wasm", "输入输出与副作用：可选 WebAssembly (WASM) 侧车分析与执行工具（只读）。\n何时使用：分析 .wasm 模块时调用。", _make_wasm_fallback),
    ("js", "输入输出与副作用：可选 JS/JSVMP 侧车反混淆与动态分析工具（只读）。\n何时使用：分析混淆 JS 或 JSVMP 脚本时调用。", _make_js_fallback),
)
def build_internal_registry(
    workspace: ProgramWorkspace, analysis_jobs: Any, submit_analysis: Callable[[str], object], transfer: FileTransfer, *,
    triage_plugin: Any | None = None, unidbg_plugin: Any | None = None, jadx_plugin: Any | None = None,
    symexec_plugin: Any | None = None, dotnet_plugin: DotNetPlugin | None = None,
    wasm_plugin: Any | None = None, js_plugin: Any | None = None, program_locks: Any | None = None,
    feedback_store: Any | None = None, runner_ref: list[InternalToolRunner | None] | None = None,
) -> ToolRegistry:
    registry = ToolRegistry(enabled_groups=(), max_default_tools=None)
    register_program_tools(registry, workspace, analysis_jobs, submit_analysis, transfer, triage_plugin=triage_plugin)
    for reg in _WORKSPACE_TOOL_REGS:
        reg(registry, workspace)
    register_operation_tools(registry, workspace, analysis_jobs, submit_analysis)
    register_reverse_tools(registry, workspace, transfer)
    register_file_tools(registry, workspace, transfer)
    register_android_tools(registry, workspace, transfer.store, jadx_enabled=_plugin_active(jadx_plugin))
    register_windows_tools(registry, workspace, transfer.store, dotnet_enabled=dotnet_plugin is not None and dotnet_plugin.enabled)
    register_symbol_tools(registry, workspace, transfer.store)
    register_diff_tools(registry, workspace, program_locks=program_locks)
    register_triage_tools(registry, workspace, analysis_jobs, triage_plugin=triage_plugin)
    if _plugin_active(unidbg_plugin):
        po = registry.get("program_open")

        async def _open_program_gated(**open_kwargs: Any) -> Any:
            if po is None:
                return None
            bound_runner = runner_ref[0] if runner_ref else None
            if bound_runner is not None:
                return await bound_runner.run_async("program_open", open_kwargs)
            if (active_exec := current_ghidra_executor()) is not None:
                return await active_exec.run(po.handler, **open_kwargs)
            import asyncio

            return await asyncio.to_thread(_on_worker(partial(po.handler, **open_kwargs)))

        register_unidbg_plugin_tools(
            registry, workspace, unidbg_plugin,
            file_store=transfer.store,
            program_open=_open_program_gated if po is not None else None,
            program_locks=program_locks,
            symexec_plugin=symexec_plugin if _plugin_active(symexec_plugin) else None,
        )
    if _plugin_active(jadx_plugin):
        register_jadx_plugin_tools(registry, plugin=jadx_plugin, file_store=transfer.store, workspace=workspace)
    if _plugin_active(symexec_plugin):
        register_symexec_plugin_tools(registry, plugin=symexec_plugin, workspace=workspace)
    for name, desc, factory in _OPTIONAL_SIDECARS:
        if _plugin_active(plugin := (wasm_plugin if name == "wasm" else js_plugin)):
            _register_optional_sidecar(registry, name=name, plugin=plugin, file_store=transfer.store, workspace=workspace, description=desc, fallback_factory=factory)
    return registry
def build_default_registry(
    workspace: ProgramWorkspace, analysis_jobs: Any, submit_analysis: Callable[[str], object], transfer: FileTransfer, *,
    triage_plugin: Any | None = None, unidbg_plugin: Any | None = None, jadx_plugin: Any | None = None,
    symexec_plugin: Any | None = None, dotnet_plugin: DotNetPlugin | None = None,
    wasm_plugin: Any | None = None, js_plugin: Any | None = None, program_locks: Any | None = None,
    feedback_store: Any | None = None,
) -> ToolRegistry:
    runner_ref: list[InternalToolRunner | None] = [None]
    internal_registry = build_internal_registry(
        workspace, analysis_jobs, submit_analysis, transfer,
        triage_plugin=triage_plugin, unidbg_plugin=unidbg_plugin, jadx_plugin=jadx_plugin, symexec_plugin=symexec_plugin,
        dotnet_plugin=dotnet_plugin, wasm_plugin=wasm_plugin, js_plugin=js_plugin, program_locks=program_locks,
        runner_ref=runner_ref,
    )
    runner = InternalToolRunner(
        internal_registry,
        program_locks=program_locks,
        program_guard=getattr(analysis_jobs, "ensure_idle", None),
        workspace=workspace,
    )
    runner_ref[0] = runner
    triage_enabled = bool(triage_plugin is not None and getattr(triage_plugin, "enabled", False))
    analyze_active = any((
        _plugin_active(jadx_plugin), _plugin_active(symexec_plugin),
        bool(dotnet_plugin is not None and dotnet_plugin.enabled),
        _plugin_active(wasm_plugin), _plugin_active(js_plugin),
    ))
    enabled_groups = tuple(
        g for g, active in (
            ("triage", triage_enabled), ("unidbg", _plugin_active(unidbg_plugin)), ("jadx", _plugin_active(jadx_plugin)),
            ("symexec", _plugin_active(symexec_plugin)), ("dotnet", bool(dotnet_plugin is not None and dotnet_plugin.enabled)),
            ("wasm", _plugin_active(wasm_plugin)), ("js", _plugin_active(js_plugin)), ("analyze", analyze_active),
            ("feedback", bool(feedback_store is not None and getattr(feedback_store, "enabled", False))),
        ) if active
    )
    facade_params = inspect.signature(build_facade_registry).parameters
    cand = {"unidbg_plugin": unidbg_plugin, "jadx_plugin": jadx_plugin, "symexec_plugin": symexec_plugin, "dotnet_plugin": dotnet_plugin, "wasm_plugin": wasm_plugin, "js_plugin": js_plugin, "feedback_store": feedback_store, "file_store": transfer.store}
    public_registry = build_facade_registry(
        internal_registry, runner, workspace=workspace, triage_plugin=triage_plugin, enabled_groups=enabled_groups,
        **{k: v for k, v in cand.items() if k in facade_params},
    )
    public_registry.internal_registry, public_registry.internal_runner = internal_registry, runner  # type: ignore[attr-defined]
    return public_registry
