"""AI-Native 9 默认工具门面 + ghidra_exec Code Mode（底层全部委托给 66 项内部能力与锁安全执行器）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import importlib
import inspect
import json
from pathlib import Path
import re
from typing import Any

from mcp.types import ToolAnnotations

from .dotnet_plugin import DotNetPlugin
from .files import FileStoreError
from .registry import MAX_DEFAULT_TOOLS, ToolDefinition, ToolRegistry
from .server import InternalToolRunner
from .tools.dotnet_plugin_tools import DotNetActions, register_dotnet_plugin_tools
from .tools.navigation import ToolInputError
from .tools.operations import enrich_immediate_search_result
from .tools.triage import normalize_security_categories

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_MUTABLE_LIFECYCLE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
_WRITE_TOOL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)

# ---- 门面动作 -> 内部能力映射 -------------------------------------------------------------------

_FILES_ACTIONS: dict[str, str] = {
    "upload_create": "file_upload_create",
    "download_create": "file_download_create",
    "list": "file_list",
    "inspect": "file_inspect",
    "delete": "file_delete",
    "extract": "archive_extract",
    "ipa_inspect": "ipa_inspect",
    "apk_inspect": "apk_inspect",
    "bundle_inspect": "bundle_inspect",
    "dyld_cache_images": "dyld_cache_images",
}

_FILES_ACTION_ALIASES: dict[str, str] = {
    "upload": "upload_create",
    "upload_ticket": "upload_create",
    "download": "download_create",
    "download_ticket": "download_create",
}

_PROGRAM_ACTIONS: dict[str, str] = {
    "open": "program_open",
    "list": "program_list",
    "info": "program_info",
    "close": "program_close",
    "delete": "program_delete",
    "loaders": "program_loaders",
    "export": "program_export",
    "analysis_start": "analysis_start",
    "analysis_status": "analysis_status",
    "analysis_cancel": "analysis_cancel",
    "analyzers_list": "analyzers_list",
    "analyzer_run": "analyzer_run",
    "load_symbols": "program_load_symbols",
    "diff": "program_diff",
}

# kind -> (internal_tool_name, query_param, limit_param, offset_param)
_SEARCH_KINDS: dict[str, tuple[str, str | None, str | None, str | None]] = {
    "functions": ("functions_list", "contains", "limit", "offset"),
    "strings": ("strings_list", "contains", "limit", "offset"),
    "symbols": ("symbols_list", "contains", "limit", "offset"),
    "memory": ("memory_search", "hex_pattern", "max_results", None),
    "immediate": ("memory_search_immediate", "value", "limit", "offset"),
    "imports_exports": ("imports_exports_list", "contains", "limit", "offset"),
    "objc_classes": ("objc_classes", "contains", "limit", "offset"),
    "swift_types": ("swift_types", "contains", "limit", "offset"),
    "rtti": ("rtti_classes", "contains", "limit", "offset"),
    "syscalls": ("linux_syscalls_list", "contains", "limit", "offset"),
    "jni_natives": ("jni_natives", None, "limit", None),
    "data": ("data_list", "contains_type", "limit", "offset"),
    "blocks": ("memory_blocks_list", None, None, None),
    "data_types": ("data_types_list", "contains", "limit", "offset"),
    "comments": ("comments_list", None, "limit", "offset"),
    "bookmarks": ("bookmarks_list", None, "limit", "offset"),
    "tags": ("function_tags", "address", None, None),
    "ollvm": ("ollvm_scan", "obf_type", "limit", "offset"),
    "magic_tables": ("magic_tables_scan", None, None, None),
    "computed_const": ("const_prop_search", "value", "limit", "offset"),
    "constant": ("memory_search_constant", "value", "limit", "offset"),
}

_SEARCH_ALIASES: dict[str, tuple[str, str | None]] = {
    "funcs": ("functions", None),
    "string": ("strings", None),
    "symbol": ("symbols", None),
    "constants": ("constant", None),
    "bytes": ("memory", None),
    "objc": ("objc_classes", None),
    "objc_protocols": ("objc_classes", "protocols"),
    "objc_categories": ("objc_classes", "categories"),
}

# kind -> (internal_tool_name, target_param, supports_limit)
_XREFS_KINDS: dict[str, tuple[str, str | None, bool]] = {
    "references": ("references_list", "address", True),
    "objc_xrefs": ("objc_xrefs", "selector", True),
    "call_graph": ("call_graph", "address", True),
    "cfg": ("control_flow_graph", "address", False),
    "imports_resolve": ("imports_resolve", "names", True),
}

# kind -> (internal_tool_name, target_param, needs_program_id)
_INSPECT_KINDS: dict[str, tuple[str, str | None, bool]] = {
    "function": ("function_get", "address", True),
    "function_at": ("function_get", "address", True),
    "function_containing": ("function_get", "address", True),
    "instructions": ("instructions_list", "address", True),
    "disassemble": ("disassemble_range", "address", True),
    "pcode": ("pcode_list", "address", True),
    "memory": ("memory_read", "address", True),
    "data": ("data_get", "address", True),
    "variables": ("variables_list", "address", True),
    "macho": ("macho_info", None, True),
    "elf": ("elf_info", None, True),
    "pe": ("pe_info", None, True),
    "demangle": ("demangle_symbols", "names", False),
    "swift_demangle": ("swift_demangle", "names", False),
    "data_type": ("data_type_get", "path", True),
    "falsify": ("artifact_falsify", "target", True),
    "deobfuscate": ("ollvm_deobfuscate", "address", True),
    "call_sites": ("inspect_call_sites", "address", True),
}

_EDIT_ACTIONS: dict[str, str] = {
    "function_rename": "function_rename",
    "symbol_rename": "symbol_rename",
    "function_signature": "function_signature_set",
    "variable_update": "variable_update",
    "comment_set": "comment_set",
    "function_create": "function_create",
    "create_function": "function_create",
    "function_delete": "function_delete",
    "function_body_add": "function_body_add",
    "data_type_define": "data_type_define",
    "data_type_apply": "data_type_apply",
    "jni_apply_types": "jni_apply_types",
    "equate_set": "equate_set",
    "tag_update": "function_tag_update",
    "bookmark_set": "bookmark_set",
    "memory_patch": "memory_patch",
    "apply_recovered": "apply_recovered",
    "apply_deobfuscation": "apply_deobfuscation",
    "apply_unpack": "apply_unpack",
    "revert_patch": "revert_patch",
}


# ---- 通用辅助 -----------------------------------------------------------------------------------


def _copy_args(args: dict[str, Any] | None) -> dict[str, Any]:
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise ToolInputError("args 必须是对象（dict）或 null")
    return dict(args)


def _tool_params(registry: ToolRegistry, name: str) -> set[str]:
    tool = registry.get(name)
    if tool is None:
        return set()
    return set(inspect.signature(tool.handler).parameters)


def _explicit_tool_params(registry: ToolRegistry, name: str) -> set[str]:
    tool = registry.get(name)
    if tool is None:
        return set()
    return {
        p.name
        for p in inspect.signature(tool.handler).parameters.values()
        if p.kind
        not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    }


def _extract_upload_basename(raw_path: Any) -> str | None:
    if not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip().rstrip("/\\")
    if not cleaned:
        return None
    basename = re.split(r"[/\\]", cleaned)[-1]
    if not basename or basename in {".", ".."}:
        return None
    return basename


def _resolve_target_from_args(
    call_kwargs: dict[str, Any],
    *,
    target: Any,
    target_param: str,
    internal_params: set[str],
    fallback_keys: tuple[str, ...] = ("address", "target", "symbol"),
) -> Any:
    """Resolve target from target_param in args, top-level target, or fallback keys in args.

    Always pops fallback alias keys that are not real parameters of the target internal tool.
    """
    existing = call_kwargs.get(target_param)
    alias_values: dict[str, Any] = {}
    for key in fallback_keys:
        if key == target_param:
            continue
        if key in call_kwargs and key not in internal_params:
            alias_values[key] = call_kwargs.pop(key)
        elif key in call_kwargs:
            alias_values[key] = call_kwargs[key]

    if existing is not None:
        return existing
    if target is not None:
        return target
    for key in fallback_keys:
        val = alias_values.get(key)
        if val is not None:
            return val
    return None


def _first_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


def _build_help(
    registry: ToolRegistry,
    tool_name: str,
    mapping: dict[str, str],
    *,
    param_name: str = "action",
) -> dict[str, Any]:
    entries: dict[str, dict[str, str]] = {}
    for key, internal_name in mapping.items():
        tool = registry.get(internal_name)
        if tool is None:
            continue
        entries[key] = {
            "internal": internal_name,
            "signature": str(inspect.signature(tool.handler)),
            "summary": _first_line(tool.description),
        }
    return {
        "tool": tool_name,
        "param": param_name,
        "supported": sorted(entries.keys()),
        "details": entries,
    }


def _load_enricher(name: str) -> Callable[..., Any] | None:
    try:
        module = importlib.import_module("ghidra_mcp.triage_enrichers")
    except ImportError:
        return None
    fn = getattr(module, name, None)
    return fn if callable(fn) else None


def _triage_active(triage_plugin: Any | None) -> bool:
    return bool(triage_plugin is not None and getattr(triage_plugin, "enabled", False))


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


_WASM_FALLBACK_ACTIONS: tuple[str, ...] = (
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

_WASM_FALLBACK_DOCS: dict[str, str] = {
    "wasm.inspect": "wasm.inspect(file_id=None, program_id=None, wasm_base64=None, **kwargs) — 检查 WASM 模块段、导入、导出、函数与线性内存布局",
    "wasm.decompile": "wasm.decompile(file_id=None, program_id=None, wasm_base64=None, function=None, optimize=True, **kwargs) — 反编译 WASM 函数为 C 风格伪代码（默认 optimize=True）",
    "wasm.disasm": "wasm.disasm(file_id=None, program_id=None, wasm_base64=None, function=None, **kwargs) — 反汇编 WASM 函数为 WAT 指令",
    "wasm.strings": "wasm.strings(file_id=None, program_id=None, wasm_base64=None, **kwargs) — 提取 WASM 数据段中的可读字符串",
    "wasm.search": "wasm.search(file_id=None, program_id=None, wasm_base64=None, **kwargs) — 在 WASM 函数、字符串与常量中检索目标",
    "wasm.call": "wasm.call(export, args=None, *, file_id=None, program_id=None, wasm_base64=None, auto_stub=True, max_fuel=None, **kwargs) — 在 Wasmtime 沙箱中有界调用 WASM 导出函数",
    "wasm.batch_oracle": "wasm.batch_oracle(export, inputs, *, file_id=None, program_id=None, wasm_base64=None, **kwargs) — 批量输入动态执行 WASM 导出函数预言机",
    "wasm.memory_dump": "wasm.memory_dump(offset=0, length=256, *, file_id=None, program_id=None, wasm_base64=None, **kwargs) — 读取并转储 WASM 线性内存片段",
    "wasm.status": "wasm.status() — 查询 WASM 侧车 worker 池状态与统计",
    "wasm.help": "wasm.help() — 返回 wasm_analyze 支持的全部动作与参数说明",
}


def _js_active(js_plugin: Any | None) -> bool:
    if js_plugin is None:
        return False
    direct = getattr(js_plugin, "enabled", None)
    if isinstance(direct, bool):
        return direct
    cfg = getattr(js_plugin, "config", None)
    return bool(getattr(cfg, "enabled", False))


_JS_FALLBACK_ACTIONS: tuple[str, ...] = (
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

_JS_FALLBACK_DOCS: dict[str, str] = {
    "js.inspect": "js.inspect(file_id=None, code=None, js_base64=None, **kwargs) — 解析 JS/JSVMP 源码结构、AST 复杂度、混淆特征与导出入口",
    "js.simplify": "js.simplify(file_id=None, code=None, js_base64=None, **kwargs) — 对混淆 JS 执行安全常量折叠与 AST 化简",
    "js.deobfuscate": "js.deobfuscate(file_id=None, code=None, js_base64=None, **kwargs) — 执行多阶段 JS 反混淆（字符串解密/控制流还原/死代码清理）",
    "js.detect_vmp": "js.detect_vmp(file_id=None, code=None, js_base64=None, **kwargs) — 识别 JSVMP 虚拟机调度循环、字节码表与候选解释器入口",
    "js.env_probe": "js.env_probe(file_id=None, code=None, js_base64=None, **kwargs) — 在隔离环境中探测宿主依赖，输出 missing_env 与 fap_recommended 补环境建议",
    "js.trace": "js.trace(file_id=None, code=None, js_base64=None, fold_trace=True, **kwargs) — 采集有界动态执行轨迹并支持 fold_trace 折叠压缩",
    "js.batch_oracle": "js.batch_oracle(inputs, *, file_id=None, code=None, js_base64=None, **kwargs) — 批量输入动态调用 JS 目标函数预言机",
    "js.status": "js.status() — 查询 JS/JSVMP 侧车 worker 池状态与统计",
    "js.help": "js.help() — 返回 js_analyze 支持的全部动作与参数说明",
}


def _looks_high_cardinality(raw_result: Any, limit: int) -> bool:
    if isinstance(raw_result, list):
        return len(raw_result) >= max(1, limit)
    if isinstance(raw_result, dict):
        if raw_result.get("next_offset") is not None or raw_result.get("truncated"):
            return True
        for key in ("items", "results", "matches", "findings", "functions", "strings"):
            val = raw_result.get(key)
            if isinstance(val, list) and len(val) >= max(1, limit):
                return True
    return False


def _build_api_docs(
    internal_registry: ToolRegistry,
    triage_api: dict[str, Callable[..., Any]] | None,
    extra_namespaces: dict[str, dict[str, Callable[..., Any]]],
) -> dict[str, str]:
    docs: dict[str, str] = {}
    for tool in internal_registry.all_tools():
        sig = str(inspect.signature(tool.handler))
        docs[tool.name] = f"ghidra.{tool.name}{sig} — {_first_line(tool.description)}"
    namespaces = {"triage": triage_api or {}, **extra_namespaces}
    for namespace, api in namespaces.items():
        for name, fn in api.items():
            try:
                sig = str(inspect.signature(fn))
            except (TypeError, ValueError):
                sig = "(...)"
            qualified = f"{namespace}.{name}"
            docs[qualified] = f"{qualified}{sig}"
    return docs


def _build_emu_api(
    unidbg_plugin: Any | None,
    workspace: Any,
    file_store: Any | None,
    runner: InternalToolRunner,
) -> dict[str, Callable[..., Any]] | None:
    if not _unidbg_active(unidbg_plugin):
        return None
    try:
        module = importlib.import_module("ghidra_mcp.tools.unidbg_plugin_tools")
        builder = getattr(module, "build_emu_sandbox_api", None)
        if callable(builder):
            def _open_program(**kw: Any) -> Any:
                return runner.run_sync("program_open", kw)

            return dict(
                builder(
                    unidbg_plugin,
                    workspace,
                    file_store=file_store,
                    program_open=_open_program,
                )
            )
    except ImportError:
        pass
    return None


def _build_jadx_api(
    jadx_plugin: Any | None,
    file_store: Any | None,
    workspace: Any | None = None,
) -> dict[str, Callable[..., Any]] | None:
    if not _jadx_active(jadx_plugin):
        return None
    try:
        module = importlib.import_module("ghidra_mcp.tools.jadx_plugin_tools")
        builder = getattr(module, "build_jadx_sandbox_api", None)
        if callable(builder):
            sig = inspect.signature(builder)
            if "workspace" in sig.parameters:
                return dict(builder(jadx_plugin, file_store=file_store, workspace=workspace))
            return dict(builder(jadx_plugin, file_store=file_store))
    except ImportError:
        pass
    return None


def _build_sym_api(
    symexec_plugin: Any | None,
    workspace: Any | None = None,
) -> dict[str, Callable[..., Any]] | None:
    if not _symexec_active(symexec_plugin):
        return None
    try:
        module = importlib.import_module("ghidra_mcp.tools.symexec_plugin_tools")
        builder = getattr(module, "build_sym_sandbox_api", None)
        if callable(builder):
            sig = inspect.signature(builder)
            if "workspace" in sig.parameters:
                return dict(builder(symexec_plugin, workspace=workspace))
            return dict(builder(symexec_plugin))
    except ImportError:
        pass
    return None


def _run_wasm_sync_or_awaitable(res: Any) -> Any:
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def _build_wasm_api_and_docs(
    wasm_plugin: Any | None,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> tuple[dict[str, Callable[..., Any]] | None, dict[str, str]]:
    if not _wasm_active(wasm_plugin):
        return None, {}
    try:
        module = importlib.import_module("ghidra_mcp.tools.wasm_plugin_tools")
        builder = getattr(module, "build_wasm_sandbox_api", None)
        raw_docs = getattr(module, "WASM_SANDBOX_DOCS", None)
        if callable(builder):
            sig = inspect.signature(builder)
            kwargs: dict[str, Any] = {}
            if "file_store" in sig.parameters:
                kwargs["file_store"] = file_store
            if "workspace" in sig.parameters:
                kwargs["workspace"] = workspace
            api = dict(builder(wasm_plugin, **kwargs))
            docs: dict[str, str] = {}
            if isinstance(raw_docs, dict):
                for key, val in raw_docs.items():
                    if isinstance(key, str) and isinstance(val, str):
                        qualified = key if key.startswith("wasm.") else f"wasm.{key}"
                        docs[qualified] = val
            return api, docs
    except ImportError:
        pass

    def _make_fallback_action(action_name: str) -> Callable[..., Any]:
        def _fn(**kwargs: Any) -> Any:
            if action_name == "help":
                return {
                    "ok": True,
                    "tool": "wasm_analyze",
                    "action": "help",
                    "actions": list(_WASM_FALLBACK_ACTIONS),
                }
            if action_name == "status":
                for attr in ("stats", "status_summary", "status"):
                    fn = getattr(wasm_plugin, attr, None)
                    if callable(fn):
                        out = _run_wasm_sync_or_awaitable(fn())
                        return (
                            {"ok": True, "action": "status", **out}
                            if isinstance(out, dict)
                            else {"ok": True, "action": "status", "status": out}
                        )
                return {"ok": True, "action": "status", "enabled": True}
            run_job = getattr(wasm_plugin, "run_job", None)
            if callable(run_job):
                return _run_wasm_sync_or_awaitable(run_job(action_name, dict(kwargs)))
            raise ToolInputError("wasm_plugin 不可用：缺少 run_job 接口")

        _fn.__name__ = action_name
        return _fn

    fallback_api = {name: _make_fallback_action(name) for name in _WASM_FALLBACK_ACTIONS}
    return fallback_api, dict(_WASM_FALLBACK_DOCS)


def _run_js_sync_or_awaitable(res: Any) -> Any:
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def _build_js_api_and_docs(
    js_plugin: Any | None,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> tuple[dict[str, Callable[..., Any]] | None, dict[str, str]]:
    if not _js_active(js_plugin):
        return None, {}
    try:
        module = importlib.import_module("ghidra_mcp.tools.js_plugin_tools")
        builder = getattr(module, "build_js_sandbox_api", None)
        raw_docs = getattr(module, "JS_SANDBOX_DOCS", None)
        if callable(builder):
            sig = inspect.signature(builder)
            kwargs: dict[str, Any] = {}
            if "file_store" in sig.parameters:
                kwargs["file_store"] = file_store
            if "workspace" in sig.parameters:
                kwargs["workspace"] = workspace
            api = dict(builder(js_plugin, **kwargs))
            docs: dict[str, str] = {}
            if isinstance(raw_docs, dict):
                for key, val in raw_docs.items():
                    if isinstance(key, str) and isinstance(val, str):
                        qualified = key if key.startswith("js.") else f"js.{key}"
                        docs[qualified] = val
            return api, docs
    except ImportError:
        pass

    def _make_fallback_action(action_name: str) -> Callable[..., Any]:
        def _fn(**kwargs: Any) -> Any:
            if action_name == "help":
                return {
                    "ok": True,
                    "tool": "js_analyze",
                    "action": "help",
                    "actions": list(_JS_FALLBACK_ACTIONS),
                }
            if action_name == "status":
                for attr in ("stats", "status_summary", "status"):
                    fn = getattr(js_plugin, attr, None)
                    if callable(fn):
                        out = _run_js_sync_or_awaitable(fn())
                        return (
                            {"ok": True, "action": "status", **out}
                            if isinstance(out, dict)
                            else {"ok": True, "action": "status", "status": out}
                        )
                return {"ok": True, "action": "status", "enabled": True}
            run_job = getattr(js_plugin, "run_job", None)
            if callable(run_job):
                return _run_js_sync_or_awaitable(run_job(action_name, dict(kwargs)))
            raise ToolInputError("js_plugin 不可用：缺少 run_job 接口")

        _fn.__name__ = action_name
        return _fn

    fallback_api = {name: _make_fallback_action(name) for name in _JS_FALLBACK_ACTIONS}
    return fallback_api, dict(_JS_FALLBACK_DOCS)


def _build_triage_api(
    triage_plugin: Any | None,
    workspace: Any,
    runner: InternalToolRunner,
) -> dict[str, Callable[..., Any]] | None:
    if not _triage_active(triage_plugin):
        return None
    try:
        module = importlib.import_module("ghidra_mcp.tools.triage_plugin_tools")
        builder = getattr(module, "build_triage_sandbox_api", None)
        if callable(builder):
            return dict(
                builder(
                    triage_plugin,
                    workspace,
                    runner,
                    program_locks=getattr(runner, "_locks", None),
                )
            )
    except ImportError:
        pass

    api: dict[str, Callable[..., Any]] = {}
    method = getattr(triage_plugin, "evaluate_batch", None)
    if callable(method):
        api["evaluate"] = method
    return api or None


# ---- 门面注册入口 -------------------------------------------------------------------------------


def build_facade_registry(
    internal_registry: ToolRegistry,
    runner: InternalToolRunner,
    *,
    workspace: Any | None = None,
    triage_plugin: Any | None = None,
    unidbg_plugin: Any | None = None,
    jadx_plugin: Any | None = None,
    symexec_plugin: Any | None = None,
    dotnet_plugin: DotNetPlugin | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
    enabled_groups: tuple[str, ...] = (),
    file_store: Any | None = None,
) -> ToolRegistry:
    """构建公开的 AI-Native MCP 门面注册表。"""

    public = ToolRegistry(enabled_groups=enabled_groups, max_default_tools=MAX_DEFAULT_TOOLS)

    def _resolve_file_store() -> Any | None:
        if file_store is not None:
            return file_store
        if workspace is None:
            return None
        return getattr(workspace, "file_store", None) or getattr(workspace, "_file_store", None)

    dotnet_actions = (
        DotNetActions(dotnet_plugin, _resolve_file_store(), workspace, runner)
        if dotnet_plugin is not None and dotnet_plugin.enabled
        else None
    )

    def _maybe_resolve_program_id(pid: str | None) -> str | None:
        if pid is None or workspace is None:
            return pid
        resolver = getattr(workspace, "resolve_program_id", None)
        if callable(resolver):
            return str(resolver(pid))
        return pid

    def _maybe_resolve_file_id(fid: str | None) -> str | None:
        if fid is None:
            return None
        store = _resolve_file_store()
        if store is None:
            return fid
        resolver = getattr(store, "resolve_file_id", None)
        if callable(resolver):
            try:
                return str(resolver(fid))
            except FileStoreError as exc:
                raise ToolInputError(str(exc)) from exc
        return fid

    def _resolve_id_kwargs(call_kwargs: dict[str, Any]) -> None:
        for key in ("program_id", "compare_program_id"):
            val = call_kwargs.get(key)
            if isinstance(val, str) and val:
                call_kwargs[key] = _maybe_resolve_program_id(val)
        for key in ("file_id", "parent_file_id"):
            val = call_kwargs.get(key)
            if isinstance(val, str) and val:
                call_kwargs[key] = _maybe_resolve_file_id(val)

    def _normalize_inspect_count(call_kwargs: dict[str, Any], internal_name: str) -> None:
        if "count" not in call_kwargs:
            return
        params = _tool_params(internal_registry, internal_name)
        if "count" not in params and "limit" in params:
            count_val = call_kwargs.pop("count")
            if "limit" not in call_kwargs:
                call_kwargs["limit"] = count_val

    def _resolve_yara_target_path(program_id: str, store: Any | None) -> Path | None:
        if workspace is None:
            return None
        source_of = getattr(workspace, "source_of", None)
        if callable(source_of) and store is not None:
            try:
                source = source_of(program_id)
            except Exception:
                source = None
            if isinstance(source, dict) and source.get("file_id") and not source.get("member"):
                blob_path_fn = getattr(store, "blob_path", None)
                if callable(blob_path_fn):
                    try:
                        candidate = Path(blob_path_fn(str(source["file_id"])))
                        if candidate.is_file():
                            return candidate
                    except Exception:
                        pass
        get_fn = getattr(workspace, "get", None)
        if callable(get_fn):
            try:
                api = get_fn(program_id)
                prog = api.getCurrentProgram()
                exec_path = prog.getExecutablePath()
                if exec_path:
                    candidate = Path(str(exec_path))
                    if candidate.is_file():
                        return candidate
            except Exception:
                pass
        return None

    def _enrich_immediate_payload(result: Any, pid: str | None) -> Any:
        if not isinstance(result, dict) or not pid or workspace is None:
            return result
        matches = result.get("matches")
        if not isinstance(matches, list) or not matches:
            return result
        enriched = enrich_immediate_search_result(result, workspace, pid)
        needs_api = any(
            isinstance(item, dict)
            and (item.get("function") is None or item.get("entry_point") is None)
            for item in enriched.get("matches", [])
        )
        if needs_api:
            busy = any(
                callable(getattr(workspace, attr, None)) and getattr(workspace, attr)(pid)
                for attr in ("is_analyzing", "is_program_busy")
            )
            if not busy:
                get_fn = getattr(workspace, "get", None)
                if callable(get_fn):
                    try:
                        api = get_fn(pid)
                    except Exception:
                        api = None
                    if api is not None:
                        enriched = enrich_immediate_search_result(
                            enriched, workspace, pid, api=api
                        )
        return enriched

    # 1. files
    async def files(
        action: str,
        file_id: str | None = None,
        paths: list[str] | None = None,
        goal: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "files", _FILES_ACTIONS, param_name="action")
        canonical_action = _FILES_ACTION_ALIASES.get(action, action)
        internal_name = _FILES_ACTIONS.get(canonical_action)
        if internal_name is None:
            value = action
            available = ", ".join(sorted(_FILES_ACTIONS))
            raise ToolInputError(f"未知 files action={value!r}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        if action == "analysis_cancel":
            if "analysis_job_id" not in call_kwargs and "job_id" in call_kwargs:
                call_kwargs["analysis_job_id"] = call_kwargs.pop("job_id")
            raw_job_id = call_kwargs.get("analysis_job_id")
            if not isinstance(raw_job_id, str) or not raw_job_id.strip():
                raise ToolInputError(
                    "program(action='analysis_cancel') 缺少必填参数 analysis_job_id；"
                    "请传入 args={'analysis_job_id': '<任务ID>'}（可先调用 program(action='analysis_status') 获取活跃任务 ID）"
                )
            call_kwargs["analysis_job_id"] = raw_job_id.strip()
        params = _tool_params(internal_registry, internal_name)
        upload_path_warning: str | None = None
        if canonical_action == "upload_create":
            raw_path = call_kwargs.pop("path", None)
            if raw_path is None:
                raw_path = call_kwargs.pop("file_path", None)
            else:
                call_kwargs.pop("file_path", None)
            raw_name = call_kwargs.pop("name", None) if "name" not in params else None
            if not call_kwargs.get("filename"):
                if raw_path is not None:
                    basename = _extract_upload_basename(raw_path)
                    if basename is None:
                        raise ToolInputError(
                            "upload_create 无法读取客户端本地路径；请传入 args={'filename': '<文件名>'} "
                            "获取上传票据后再通过 HTTP PUT 上传文件"
                        )
                    call_kwargs["filename"] = basename
                    upload_path_warning = (
                        f"已从 args.path 提取文件名 {basename!r} 生成上传票据；服务端无法直接读取"
                        "客户端本地路径，请使用返回的 url/headers 通过 HTTP PUT（参见 example）上传本地文件。"
                    )
                elif isinstance(raw_name, str) and raw_name.strip():
                    call_kwargs["filename"] = raw_name.strip()
        if file_id is not None and "file_id" in params and "file_id" not in call_kwargs:
            call_kwargs["file_id"] = file_id
        if paths is not None and "paths" in params and "paths" not in call_kwargs:
            call_kwargs["paths"] = paths
        _resolve_id_kwargs(call_kwargs)

        del goal
        result = await runner.run_async(internal_name, call_kwargs)
        if upload_path_warning and isinstance(result, dict):
            return {**result, "warning": upload_path_warning}
        return result

    # 2. program
    async def program(
        action: str,
        program_id: str | None = None,
        file_id: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "program", _PROGRAM_ACTIONS, param_name="action")
        internal_name = _PROGRAM_ACTIONS.get(action)
        if internal_name is None:
            value = action
            available = ", ".join(sorted(_PROGRAM_ACTIONS))
            raise ToolInputError(f"未知 program action={value!r}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        if action == "analysis_cancel":
            if "analysis_job_id" not in call_kwargs and "job_id" in call_kwargs:
                call_kwargs["analysis_job_id"] = call_kwargs.pop("job_id")
            raw_job_id = call_kwargs.get("analysis_job_id")
            if not isinstance(raw_job_id, str) or not raw_job_id.strip():
                raise ToolInputError(
                    "program(action='analysis_cancel') 缺少必填参数 analysis_job_id；"
                    "请传入 args={'analysis_job_id': '<任务ID>'}（可先调用 program(action='analysis_status') 获取活跃任务 ID）"
                )
            call_kwargs["analysis_job_id"] = raw_job_id.strip()
        params = _tool_params(internal_registry, internal_name)
        if program_id is not None and "program_id" in params and "program_id" not in call_kwargs:
            call_kwargs["program_id"] = program_id
        if file_id is not None and "file_id" in params and "file_id" not in call_kwargs:
            call_kwargs["file_id"] = file_id
        _resolve_id_kwargs(call_kwargs)
        return await runner.run_async(internal_name, call_kwargs)

    # 3. search
    async def search(
        program_id: str,
        kind: str,
        query: str | None = None,
        hex_pattern: str | None = None,
        focus: str | None = None,
        limit: int = 50,
        offset: int = 0,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            search_help_map = {
                k: (
                    "memory_search_immediate"
                    if k == "constant" and internal_registry.get("memory_search_constant") is None
                    else v[0]
                )
                for k, v in _SEARCH_KINDS.items()
            }
            help_payload = _build_help(
                internal_registry,
                "search",
                search_help_map,
                param_name="kind",
            )
            for search_kind, detail in help_payload["details"].items():
                internal_name = search_help_map[search_kind]
                _, query_param, _, _ = _SEARCH_KINDS[search_kind]
                tool = internal_registry.get(internal_name)
                if tool is not None:
                    accepted_args = [
                        p
                        for p in inspect.signature(tool.handler).parameters
                        if p != "program_id"
                    ]
                    if search_kind == "memory" and "split_immediate" not in accepted_args:
                        accepted_args.append("split_immediate")
                    detail["args"] = accepted_args
                if query_param is not None:
                    detail["query_param"] = query_param
            return help_payload
        alias = _SEARCH_ALIASES.get(kind)
        default_objc_kind: str | None = None
        if alias is not None:
            kind, default_objc_kind = alias
        spec = _SEARCH_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_SEARCH_KINDS))
            raise ToolInputError(f"未知 search kind={kind!r}；支持：{available}、help")
        internal_name, query_param, limit_param, offset_param = spec
        call_kwargs = _copy_args(args)
        if kind == "constant" and internal_registry.get("memory_search_constant") is None:
            internal_name = "memory_search_immediate"
            imm_params = _explicit_tool_params(internal_registry, "memory_search_immediate")
            if "include_literal_loads" in imm_params and "include_literal_loads" not in call_kwargs:
                call_kwargs["include_literal_loads"] = True
        triage_flag = call_kwargs.pop("triage", None)
        split_immediate = bool(call_kwargs.pop("split_immediate", False))
        # Normalize ergonomic args aliases: args.pattern -> hex_pattern, args.limit -> max_results, args.query -> query_param
        if kind == "memory" and "hex_pattern" not in call_kwargs and "pattern" in call_kwargs:
            call_kwargs["hex_pattern"] = call_kwargs.pop("pattern")
        if hex_pattern is not None:
            if kind == "memory":
                if (
                    "hex_pattern" in call_kwargs
                    and call_kwargs["hex_pattern"] is not None
                    and call_kwargs["hex_pattern"] != hex_pattern
                ):
                    label = "hex_pattern"
                    raise ToolInputError(
                        f"search 参数冲突：顶层 {label} 与 args['{label}'] 同时传入且值不同，请只在一处提供"
                    )
                call_kwargs["hex_pattern"] = hex_pattern
            if query is None:
                query = hex_pattern
        if limit_param == "max_results" and "max_results" not in call_kwargs and "limit" in call_kwargs:
            call_kwargs["max_results"] = call_kwargs.pop("limit")
        if query_param is not None and query_param not in call_kwargs and "query" in call_kwargs:
            call_kwargs[query_param] = call_kwargs.pop("query")
        if kind == "memory" and split_immediate:
            if query is not None or call_kwargs.get("value") is not None:
                internal_name, query_param, limit_param, offset_param = _SEARCH_KINDS["immediate"]
                if "value" not in call_kwargs and "hex_pattern" in call_kwargs:
                    call_kwargs["value"] = call_kwargs.pop("hex_pattern")
                else:
                    call_kwargs.pop("hex_pattern", None)
                if "limit" not in call_kwargs and "max_results" in call_kwargs:
                    call_kwargs["limit"] = call_kwargs.pop("max_results")
                else:
                    call_kwargs.pop("max_results", None)
                call_kwargs.pop("align", None)
        call_kwargs["program_id"] = program_id
        if internal_name == "objc_classes":
            if default_objc_kind is not None and "kind" not in call_kwargs:
                call_kwargs["kind"] = default_objc_kind
            elif call_kwargs.get("kind") in {"objc_classes", "objc"}:
                call_kwargs["kind"] = "classes"
        if query is not None and query_param is not None and query_param not in call_kwargs:
            call_kwargs[query_param] = query
        if limit_param is not None and limit_param not in call_kwargs:
            call_kwargs[limit_param] = limit
        mem_offset = 0
        if internal_name == "memory_search":
            raw_arg_offset = call_kwargs.pop("offset", None)
            mem_offset = int(raw_arg_offset) if raw_arg_offset is not None else int(offset)
            if mem_offset < 0:
                raise ToolInputError("search(kind='memory') 的 offset 不能为负数")
            if mem_offset > 0:
                eff_limit = int(call_kwargs.get("max_results", limit))
                if mem_offset + eff_limit > 1000:
                    raise ToolInputError(
                        "search(kind='memory') 的 offset + limit 不能超过 1000；"
                        "请改用 args={'start_address': '<next_start_address>'} 游标分页"
                    )
                call_kwargs["max_results"] = mem_offset + eff_limit
        elif offset_param is not None and offset_param not in call_kwargs:
            call_kwargs[offset_param] = offset
        _resolve_id_kwargs(call_kwargs)

        del focus, triage_flag
        result = await runner.run_async(internal_name, call_kwargs)
        if internal_name in {"memory_search_immediate", "memory_search_constant"}:
            return _enrich_immediate_payload(result, call_kwargs.get("program_id"))
        if internal_name == "memory_search" and mem_offset > 0 and isinstance(result, dict):
            all_matches = result.get("matches")
            if isinstance(all_matches, list):
                eff_limit = int(call_kwargs["max_results"]) - mem_offset
                sliced = all_matches[mem_offset : mem_offset + eff_limit]
                next_start = result.get("next_address")
                if len(all_matches) > mem_offset + eff_limit:
                    next_start = all_matches[mem_offset + eff_limit]
                out = {
                    **result,
                    "matches": sliced,
                    "offset": mem_offset,
                    "limit": eff_limit,
                    "next_start_address": next_start,
                }
                all_hits = result.get("hits")
                if isinstance(all_hits, list):
                    out["hits"] = all_hits[mem_offset : mem_offset + eff_limit]
                return out
        return result

    # 4. xrefs
    async def xrefs(
        program_id: str | None = None,
        kind: str = "help",
        target: str | None = None,
        address: str | None = None,
        focus: str | None = None,
        depth: int = 1,
        limit: int = 50,
        triage: bool | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            return _build_help(
                internal_registry,
                "xrefs",
                {k: v[0] for k, v in _XREFS_KINDS.items()},
                param_name="kind",
            )
        if program_id is None or not str(program_id).strip():
            raise ToolInputError("xrefs 必须提供 program_id（仅 kind='help' 可省略）")
        _XREFS_ALIASES: dict[str, tuple[str, str | None]] = {
            "refs": ("references", None),
            "to": ("references", "to"),
            "refs_to": ("references", "to"),
            "from": ("references", "from"),
            "refs_from": ("references", "from"),
            "callgraph": ("call_graph", None),
            "callers": ("call_graph", None),
            "callees": ("call_graph", None),
        }
        alias = _XREFS_ALIASES.get(kind)
        default_direction: str | None = None
        if alias is not None:
            kind, default_direction = alias
        spec = _XREFS_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_XREFS_KINDS))
            raise ToolInputError(f"未知 xrefs kind={kind!r}；支持：{available}、help")
        internal_name, target_param, supports_limit = spec
        call_kwargs = _copy_args(args)
        if default_direction is not None and "direction" not in call_kwargs:
            call_kwargs["direction"] = default_direction
        call_kwargs["program_id"] = program_id
        params = _tool_params(internal_registry, internal_name)
        if target_param is not None:
            effective_target = target if target is not None else address
            resolved_target = _resolve_target_from_args(
                call_kwargs,
                target=effective_target,
                target_param=target_param,
                internal_params=params,
            )
            if call_kwargs.get(target_param) is None and resolved_target is not None:
                if kind == "imports_resolve":
                    if isinstance(resolved_target, str):
                        stripped = resolved_target.strip()
                        if stripped and stripped not in {"*", "all"}:
                            call_kwargs["names"] = [stripped]
                    else:
                        call_kwargs["names"] = resolved_target
                else:
                    call_kwargs[target_param] = resolved_target
        if supports_limit and "limit" not in call_kwargs:
            call_kwargs["limit"] = limit
        if "depth" in params and "depth" not in call_kwargs:
            call_kwargs["depth"] = depth
        _resolve_id_kwargs(call_kwargs)

        del focus, triage
        return await runner.run_async(internal_name, call_kwargs)

    # 5. decompile
    def _batch_error_text(exc: Exception) -> str:
        if isinstance(exc, (ToolInputError, TimeoutError)):
            return str(exc)
        return type(exc).__name__

    async def decompile(
        program_id: str,
        address: str | list[str] | None = None,
        max_chars: int = 24000,
        focus: str | None = None,
        triage: bool | None = None,
        force: bool = False,
        entry_point: str | None = None,
        target: str | list[str] | None = None,
        targets: list[str] | None = None,
        max_instructions: int | None = None,
        timeout_seconds: int | None = None,
        slice_addresses: list[Any] | None = None,
        hot_path_pcs: list[Any] | None = None,
    ) -> Any:
        eff_address = (
            address
            if address is not None
            else (
                target
                if target is not None
                else (targets if targets is not None else entry_point)
            )
        )
        resolved_program_id = _maybe_resolve_program_id(program_id) or program_id
        has_force_param = force or "force" in _tool_params(internal_registry, "decompile_function")

        def _make_enricher() -> Callable[[Any], Any] | None:
            if _triage_active(triage_plugin) and triage is not False:
                enrich_fn = _load_enricher("enrich_decompile_outline")
                if enrich_fn is not None:

                    def _enrich_decompile(raw: Any) -> Any:
                        code_text = ""
                        truncated = False
                        if isinstance(raw, dict):
                            code_text = str(
                                raw.get("code") or raw.get("c") or raw.get("decompiled_c") or ""
                            )
                            truncated = bool(raw.get("truncated"))
                        if (
                            focus is not None
                            or triage is True
                            or truncated
                            or len(code_text) >= 16_000
                        ):
                            return enrich_fn(
                                triage_plugin,
                                resolved_program_id,
                                raw,
                                focus=focus,
                                triage=triage,
                            )
                        return raw

                    return _enrich_decompile
            return None

        async def _decompile_one(addr: str) -> Any:
            call_kwargs: dict[str, Any] = {
                "program_id": resolved_program_id,
                "address": addr,
                "max_chars": max_chars,
            }
            if has_force_param:
                call_kwargs["force"] = bool(force)
            if (
                max_instructions is not None
                or timeout_seconds is not None
                or slice_addresses is not None
                or hot_path_pcs is not None
            ):
                tool_params = _tool_params(internal_registry, "decompile_function")
                if max_instructions is not None and "max_instructions" in tool_params:
                    call_kwargs["max_instructions"] = max_instructions
                if timeout_seconds is not None and "timeout_seconds" in tool_params:
                    call_kwargs["timeout_seconds"] = timeout_seconds
                if slice_addresses is not None and "slice_addresses" in tool_params:
                    call_kwargs["slice_addresses"] = slice_addresses
                if hot_path_pcs is not None and "hot_path_pcs" in tool_params:
                    call_kwargs["hot_path_pcs"] = hot_path_pcs
            enricher = _make_enricher()
            try:
                return await runner.run_async(
                    "decompile_function", call_kwargs, post_unlock_enricher=enricher
                )
            except ToolInputError as exc:
                if force and "地址未包含在函数中" in str(exc):
                    raise ToolInputError(
                        "地址未包含在任何 Ghidra 函数中（force=True 仅绕过混淆门禁，无法反编译未建函数的地址）；"
                        "请先调用 edit(action='function_create', args={'address': ...}) 创建函数，"
                        "或在 ghidra_exec 中使用 ghidra.disassemble(program_id, address) 查看指令。"
                    ) from exc
                raise

        if isinstance(eff_address, list):
            if not eff_address:
                raise ToolInputError("decompile 批量 address 列表不能为空")
            if len(eff_address) > 16:
                raise ToolInputError("decompile 批量 address 最多支持 16 个")
            sem = asyncio.Semaphore(8)

            async def _run_isolated(addr_item: Any) -> dict[str, Any]:
                addr_str = str(addr_item).strip() if addr_item is not None else ""
                if not addr_str:
                    return {
                        "address": addr_item,
                        "ok": False,
                        "error_type": "ToolInputError",
                        "error": "空地址",
                    }
                async with sem:
                    try:
                        res = await _decompile_one(addr_str)
                        if isinstance(res, dict):
                            return {"address": addr_str, "ok": True, **res}
                        return {"address": addr_str, "ok": True, "result": res}
                    except Exception as exc:
                        return {
                            "address": addr_str,
                            "ok": False,
                            "error_type": type(exc).__name__,
                            "error": _batch_error_text(exc),
                        }

            items = list(await asyncio.gather(*(_run_isolated(a) for a in eff_address)))
            ok_count = sum(1 for item in items if item.get("ok"))
            return {
                "program_id": resolved_program_id,
                "count": len(items),
                "ok_count": ok_count,
                "error_count": len(items) - ok_count,
                "results": items,
            }

        if eff_address is None or not str(eff_address).strip():
            raise ToolInputError("decompile 必须提供 address（或别名 target / targets / entry_point）")
        return await _decompile_one(str(eff_address))

    # 6. inspect
    _INSPECT_BATCH_KINDS = frozenset(
        {
            "function",
            "function_at",
            "function_containing",
            "memory",
            "instructions",
            "disassemble",
            "data",
        }
    )

    async def inspect_tool(
        program_id: str,
        kind: str,
        target: str | list[str] | None = None,
        filter_pattern: str | None = None,
        context_lines: int | None = None,
        length_bytes: int | None = None,
        max_sites: int | None = None,
        limit: int | None = None,
        extract: dict[str, Any] | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            help_payload = _build_help(
                internal_registry,
                "inspect",
                {k: v[0] for k, v in _INSPECT_KINDS.items()},
                param_name="kind",
            )
            help_payload["supported"] = sorted({*help_payload["supported"], "binary"})
            return help_payload
        if isinstance(target, list) and kind in _INSPECT_BATCH_KINDS:
            if not target:
                raise ToolInputError("inspect 批量 target 列表不能为空")
            if len(target) > 32:
                raise ToolInputError("inspect 批量 target 最多支持 32 个")
            resolved_program_id = _maybe_resolve_program_id(program_id) or program_id
            sem = asyncio.Semaphore(8)

            async def _inspect_isolated(t_item: Any) -> dict[str, Any]:
                t_str = str(t_item).strip() if t_item is not None else ""
                if not t_str:
                    return {
                        "target": t_item,
                        "ok": False,
                        "error_type": "ToolInputError",
                        "error": "空目标",
                    }
                async with sem:
                    try:
                        res = await inspect_tool(
                            program_id=resolved_program_id,
                            kind=kind,
                            target=t_str,
                            filter_pattern=filter_pattern,
                            context_lines=context_lines,
                            length_bytes=length_bytes,
                            max_sites=max_sites,
                            limit=limit,
                            extract=extract,
                            args=args,
                        )
                        if isinstance(res, dict):
                            return {"target": t_str, "ok": True, **res}
                        return {"target": t_str, "ok": True, "result": res}
                    except Exception as exc:
                        return {
                            "target": t_str,
                            "ok": False,
                            "error_type": type(exc).__name__,
                            "error": _batch_error_text(exc),
                        }

            items = list(await asyncio.gather(*(_inspect_isolated(t) for t in target)))
            ok_count = sum(1 for item in items if item.get("ok"))
            return {
                "program_id": resolved_program_id,
                "kind": kind,
                "count": len(items),
                "ok_count": ok_count,
                "error_count": len(items) - ok_count,
                "results": items,
            }
        if kind == "binary":
            resolved_program_id = _maybe_resolve_program_id(program_id) or program_id
            call_kwargs = _copy_args(args)
            call_kwargs["program_id"] = resolved_program_id
            fmt_label = ""
            if workspace is not None:
                try:
                    api = workspace.get(resolved_program_id)
                    fmt_label = str(api.getCurrentProgram().getExecutableFormat() or "").lower()
                except Exception:
                    fmt_label = ""
            if "portable executable" in fmt_label or fmt_label == "pe":
                target_internal, fmt_key = "pe_info", "pe"
            elif "elf" in fmt_label:
                target_internal, fmt_key = "elf_info", "elf"
            elif "mach-o" in fmt_label or "macho" in fmt_label:
                target_internal, fmt_key = "macho_info", "macho"
            else:
                raise ToolInputError(
                    "无法自动识别程序格式以执行 inspect(kind='binary')；请显式指定 pe、elf 或 macho"
                )
            result = await runner.run_async(target_internal, call_kwargs)
            if isinstance(result, dict) and "format" not in result:
                return {"format": fmt_key, **result}
            return result
        if kind == "symbols":
            call_kwargs = _copy_args(args)
            call_kwargs["program_id"] = program_id
            sym_params = _tool_params(internal_registry, "symbols_list")
            resolved_sym_target = _resolve_target_from_args(
                call_kwargs,
                target=target,
                target_param="contains",
                internal_params=sym_params,
            )
            if call_kwargs.get("contains") is None and resolved_sym_target is not None:
                call_kwargs["contains"] = resolved_sym_target
            _normalize_inspect_count(call_kwargs, "symbols_list")
            _resolve_id_kwargs(call_kwargs)
            return await runner.run_async("symbols_list", call_kwargs)
        spec = _INSPECT_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_INSPECT_KINDS))
            raise ToolInputError(f"未知 inspect kind={kind!r}；支持：{available}、help")
        internal_name, target_param, needs_program_id = spec
        call_kwargs = _copy_args(args)
        if needs_program_id:
            call_kwargs["program_id"] = program_id
        params = _tool_params(internal_registry, internal_name)
        if kind == "call_sites" and target_param is not None and target_param not in params and "target" in params:
            target_param = "target"
        if target_param is not None:
            resolved_target = _resolve_target_from_args(
                call_kwargs,
                target=target,
                target_param=target_param,
                internal_params=params,
            )
            if call_kwargs.get(target_param) is None and resolved_target is not None:
                if kind in {"swift_demangle", "demangle"} and isinstance(resolved_target, str):
                    call_kwargs["names"] = [resolved_target]
                else:
                    call_kwargs[target_param] = resolved_target
        if kind == "disassemble":
            for label, val in (
                ("filter_pattern", filter_pattern),
                ("context_lines", context_lines),
                ("length_bytes", length_bytes),
                ("extract", extract),
            ):
                if val is None:
                    continue
                if label in call_kwargs and call_kwargs[label] is not None and call_kwargs[label] != val:
                    raise ToolInputError(
                        f"inspect 参数冲突：顶层 {label} 与 args['{label}'] 同时传入且值不同，请只在一处提供"
                    )
                call_kwargs[label] = val
            if "length_bytes" in call_kwargs and "length_bytes" not in params and "length" in params:
                lb_val = call_kwargs.pop("length_bytes")
                if "length" not in call_kwargs:
                    call_kwargs["length"] = lb_val
        if kind == "call_sites":
            eff_sites = max_sites if max_sites is not None else limit
            if eff_sites is not None:
                existing = call_kwargs.get("max_sites")
                if existing is not None and existing != eff_sites:
                    raise ToolInputError(
                        "inspect 参数冲突：顶层 max_sites/limit 与 args['max_sites'] 同时传入且值不同，请只在一处提供"
                    )
                call_kwargs["max_sites"] = eff_sites
        if kind == "memory":
            if length_bytes is not None:
                existing_len = call_kwargs.get("length")
                if existing_len is not None and existing_len != length_bytes:
                    raise ToolInputError(
                        "inspect 参数冲突：顶层 length_bytes 与 args['length'] 同时传入且值不同，请只在一处提供"
                    )
                call_kwargs["length"] = length_bytes
            if "size" in call_kwargs and "size" not in params:
                size_val = call_kwargs.pop("size")
                if "length" not in call_kwargs:
                    call_kwargs["length"] = size_val
            if "length" not in call_kwargs:
                call_kwargs["length"] = 64
        _normalize_inspect_count(call_kwargs, internal_name)
        _resolve_id_kwargs(call_kwargs)
        return await runner.run_async(internal_name, call_kwargs)

    # 7. edit
    async def edit(
        program_id: str,
        action: str,
        target: str | None = None,
        address: str | None = None,
        name: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        """Per-program serialized write entry point backed by Phase-Fair ProgramLocks RWLock.

        Concurrent edit calls targeting the same program_id are strictly serialized in FIFO/phase-fair
        queue order (safe for 15+ parallel agents writing back without corruption or interleaving);
        edits on different program_ids run in parallel while reads use MVCC bypass or fair queuing.
        """
        if action == "help":
            help_payload = _build_help(internal_registry, "edit", _EDIT_ACTIONS, param_name="action")
            cs_detail = help_payload.get("details", {}).get("comment_set")
            if isinstance(cs_detail, dict):
                cs_detail["args_hint"] = (
                    "args={'address': '0x...', 'text': '...'（或别名 'comment'）, "
                    "'kind': 'plate'|'eol'|'pre'|'post'|'repeatable'（默认 'plate'）}"
                )
            return help_payload
        internal_name = _EDIT_ACTIONS.get(action)
        if internal_name is None:
            value = action
            available = ", ".join(sorted(_EDIT_ACTIONS))
            raise ToolInputError(f"未知 edit action={value!r}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        params = _explicit_tool_params(internal_registry, internal_name)
        if "target" in call_kwargs and "target" not in params and ("address" in params or not params):
            arg_target = call_kwargs.pop("target")
            if "address" not in call_kwargs and arg_target is not None:
                call_kwargs["address"] = arg_target
        if address is not None:
            if "address" not in params and "function_address" in params:
                if "function_address" not in call_kwargs:
                    call_kwargs["function_address"] = address
            elif "address" not in call_kwargs:
                call_kwargs["address"] = address
        if target is not None:
            if "target" in params and "address" not in params:
                if "target" not in call_kwargs:
                    call_kwargs["target"] = target
            elif "address" not in params and "function_address" in params:
                if "function_address" not in call_kwargs:
                    call_kwargs["function_address"] = target
            elif "address" not in call_kwargs:
                call_kwargs["address"] = target
        if name is not None and "name" not in call_kwargs:
            call_kwargs["name"] = name
        if action == "comment_set":
            if "text" not in call_kwargs and "comment" in call_kwargs:
                call_kwargs["text"] = call_kwargs.pop("comment")
            if "kind" not in call_kwargs or call_kwargs["kind"] is None:
                call_kwargs["kind"] = "plate"
        call_kwargs["program_id"] = program_id
        _resolve_id_kwargs(call_kwargs)
        return await runner.run_async(internal_name, call_kwargs)

    # 8. security_scan
    async def security_scan(
        program_id: str,
        categories: list[str] | None = None,
        limit: int = 200,
        triage: bool | None = None,
        engine: str = "builtin",
        yara_rules: str | None = None,
        yara_file_id: str | None = None,
    ) -> Any:
        resolved_program_id = _maybe_resolve_program_id(program_id) or program_id
        if engine == "yara":
            from . import yara_engine

            store = _resolve_file_store()
            rules_text = yara_rules
            if rules_text is None and yara_file_id is not None:
                if store is None:
                    raise ToolInputError("当前会话不支持通过 yara_file_id 读取规则，请直接传入 yara_rules")
                resolved_yara_id = _maybe_resolve_file_id(yara_file_id) or yara_file_id
                rules_text = store.blob_path(resolved_yara_id).read_text(encoding="utf-8")
            if not rules_text:
                raise ToolInputError("engine='yara' 必须提供 yara_rules 或 yara_file_id")
            src_path = _resolve_yara_target_path(resolved_program_id, store)
            if src_path is None:
                raise ToolInputError("当前程序未保留磁盘源文件，无法运行 yara 扫描")
            try:
                return await asyncio.to_thread(
                    yara_engine.scan_path_with_yara,
                    src_path,
                    rules_text,
                    max_matches=max(1, min(int(limit), 500)),
                )
            except yara_engine.YaraError as exc:
                raise ToolInputError("YARA 规则编译或扫描失败") from exc
        if engine != "builtin":
            raise ToolInputError("engine 必须是 builtin 或 yara")
        normalized_categories = normalize_security_categories(categories)
        call_kwargs: dict[str, Any] = {
            "program_id": resolved_program_id,
            "categories": normalized_categories,
            "limit": limit,
            "triage": False,
        }
        del triage
        return await runner.run_async("security_scan", call_kwargs)

    # 9. ghidra_exec
    async def ghidra_exec(
        code: str,
        timeout_seconds: float = 30.0,
        max_steps: int = 250_000,
    ) -> Any:
        if not isinstance(code, str) or not code.strip():
            raise ToolInputError("code 必须是非空 Python 脚本字符串")
        if not 1.0 <= float(timeout_seconds) <= 120.0:
            raise ToolInputError("timeout_seconds 必须在 1 到 120 秒之间")
        if (
            isinstance(max_steps, bool)
            or not isinstance(max_steps, int)
            or not 1_000 <= max_steps <= 500_000
        ):
            raise ToolInputError("max_steps 必须在 1000 到 500000 之间")
        try:
            sandbox_mod = importlib.import_module("ghidra_mcp.code_sandbox")
            execute_fn = getattr(sandbox_mod, "execute_sandbox_script")
            limits_cls = getattr(sandbox_mod, "SandboxLimits")
        except (ImportError, AttributeError) as exc:
            raise ToolInputError("ghidra_exec 沙箱模块（code_sandbox）尚未安装或不可用") from exc

        def _make_proxy(tool_name: str, handler: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(handler)

            def _proxy(*args: Any, **kw: Any) -> Any:
                if args:
                    bound = sig.bind(*args, **kw)
                    call_kw = dict(bound.arguments)
                else:
                    call_kw = dict(kw)
                _resolve_id_kwargs(call_kw)
                res = runner.run_sync(tool_name, call_kw)
                if tool_name == "memory_search_immediate":
                    return _enrich_immediate_payload(res, call_kw.get("program_id"))
                return res

            _proxy.__name__ = tool_name
            return _proxy

        ghidra_api = {
            tool.name: _make_proxy(tool.name, tool.handler) for tool in internal_registry.all_tools()
        }
        if "disassemble" not in ghidra_api:
            def _disassemble_proxy(
                program_id: str,
                address: str,
                length: int | None = None,
                max_instructions: int | None = None,
                length_bytes: int | None = None,
                filter_pattern: str | None = None,
                context_lines: int = 2,
                extract: dict[str, Any] | None = None,
            ) -> Any:
                if length is not None and length_bytes is not None and length != length_bytes:
                    raise ToolInputError("length 与 length_bytes 不能同时提供且值不同")
                eff_length = (
                    length
                    if length is not None
                    else (length_bytes if length_bytes is not None else 64)
                )
                has_filter = filter_pattern is not None and bool(str(filter_pattern).strip())
                selective = has_filter or extract is not None
                max_length = 131072 if selective else 65536
                if (
                    isinstance(eff_length, bool)
                    or not isinstance(eff_length, int)
                    or not 1 <= eff_length <= max_length
                ):
                    if selective:
                        raise ToolInputError(
                            "length 必须在 1 到 131072 之间（已提供 filter_pattern/extract）"
                        )
                    raise ToolInputError(
                        "length 必须在 1 到 65536 之间（未过滤）；提供 filter_pattern 或 extract 时最大 131072"
                    )
                if max_instructions is not None:
                    if (
                        isinstance(max_instructions, bool)
                        or not isinstance(max_instructions, int)
                        or not 1 <= max_instructions <= 4096
                    ):
                        raise ToolInputError("max_instructions 必须在 1 到 4096 之间")
                eff_max = (
                    min(4096, max(64, eff_length // 2))
                    if max_instructions is None
                    else max_instructions
                )
                resolved_pid = _maybe_resolve_program_id(program_id) or program_id
                if internal_registry.get("disassemble_range") is not None:
                    dr_params = _tool_params(internal_registry, "disassemble_range")
                    if "extract" in dr_params or "filter_pattern" in dr_params:
                        dr_kw: dict[str, Any] = {
                            "program_id": resolved_pid,
                            "address": address,
                        }
                        if "length" in dr_params:
                            dr_kw["length"] = eff_length
                        elif "length_bytes" in dr_params:
                            dr_kw["length_bytes"] = eff_length
                        if max_instructions is not None and "max_instructions" in dr_params:
                            dr_kw["max_instructions"] = max_instructions
                        if filter_pattern is not None and "filter_pattern" in dr_params:
                            dr_kw["filter_pattern"] = filter_pattern
                            if "context_lines" in dr_params:
                                dr_kw["context_lines"] = context_lines
                        if extract is not None and "extract" in dr_params:
                            dr_kw["extract"] = extract
                        return runner.run_sync("disassemble_range", dr_kw)
                    if eff_length <= 512 and eff_max <= 256:
                        dr_kw = {
                            "program_id": resolved_pid,
                            "address": address,
                        }
                        if "length" in dr_params:
                            dr_kw["length"] = eff_length
                        if "max_instructions" in dr_params:
                            dr_kw["max_instructions"] = eff_max
                        return runner.run_sync("disassemble_range", dr_kw)
                    # Chunk larger ranges across legacy disassemble_range 512B/256-ins window.
                    cursor_addr = address
                    bytes_done = 0
                    all_ins: list[Any] = []
                    stopped_reason: str | None = None
                    first_req: str | None = None
                    while bytes_done < eff_length and len(all_ins) < eff_max:
                        chunk_len = min(512, eff_length - bytes_done)
                        chunk_max = min(256, eff_max - len(all_ins))
                        dr_kw = {"program_id": resolved_pid, "address": cursor_addr}
                        if "length" in dr_params:
                            dr_kw["length"] = chunk_len
                        if "max_instructions" in dr_params:
                            dr_kw["max_instructions"] = chunk_max
                        chunk = runner.run_sync("disassemble_range", dr_kw)
                        if not isinstance(chunk, dict) or not isinstance(chunk.get("instructions"), list):
                            return chunk
                        if first_req is None:
                            first_req = str(chunk.get("requested_address") or address)
                        chunk_ins = chunk["instructions"]
                        all_ins.extend(chunk_ins)
                        chunk_bytes = int(
                            chunk.get("bytes_disassembled")
                            or sum(int(i.get("length") or 0) for i in chunk_ins if isinstance(i, dict))
                        )
                        bytes_done += chunk_bytes
                        if chunk.get("stopped_reason"):
                            stopped_reason = str(chunk["stopped_reason"])
                            break
                        if not chunk_ins or chunk_bytes <= 0:
                            break
                        last = chunk_ins[-1]
                        if not isinstance(last, dict) or "address" not in last:
                            break
                        raw_last_addr = str(last["address"]).split(":")[-1]
                        try:
                            next_int = int(raw_last_addr, 16) + max(1, int(last.get("length") or 1))
                        except ValueError:
                            break
                        cursor_addr = hex(next_int)
                    return {
                        "requested_address": first_req or str(address),
                        "length": eff_length,
                        "bytes_disassembled": bytes_done,
                        "count": len(all_ins),
                        "truncated": bytes_done < eff_length and len(all_ins) >= eff_max,
                        "stopped_reason": stopped_reason,
                        "instructions": all_ins,
                    }
                return runner.run_sync(
                    "instructions_list",
                    {
                        "program_id": resolved_pid,
                        "address": address,
                        "limit": eff_max,
                    },
                )

            ghidra_api["disassemble"] = _disassemble_proxy

        triage_api = _build_triage_api(triage_plugin, workspace, runner)
        resolved_store = _resolve_file_store()
        emu_api = _build_emu_api(unidbg_plugin, workspace, resolved_store, runner)
        jadx_api = _build_jadx_api(jadx_plugin, resolved_store, workspace)
        sym_api = _build_sym_api(symexec_plugin, workspace)
        wasm_api, wasm_docs = _build_wasm_api_and_docs(wasm_plugin, resolved_store, workspace)
        js_api, js_docs = _build_js_api_and_docs(js_plugin, resolved_store, workspace)
        extra_namespaces = {
            name: api
            for name, api in (
                ("emu", emu_api),
                ("jadx", jadx_api),
                ("sym", sym_api),
                ("dotnet", dotnet_actions.sandbox_api() if dotnet_actions is not None else None),
                ("wasm", wasm_api),
                ("js", js_api),
            )
            if api
        }
        api_docs = _build_api_docs(internal_registry, triage_api, extra_namespaces)
        if wasm_api and wasm_docs:
            api_docs.update(wasm_docs)
        if js_api and js_docs:
            api_docs.update(js_docs)
        api_docs.setdefault(
            "disassemble",
            "ghidra.disassemble(program_id: str, address: str, length: int | None = None, max_instructions: int | None = None, "
            "length_bytes: int | None = None, filter_pattern: str | None = None, context_lines: int = 2, extract: dict[str, Any] | None = None) "
            "— 反汇编指定地址起最多 65536 字节区间（提供 filter_pattern 或 extract 时最多 131072 字节；支持未归属函数的平坦块）",
        )
        limits_obj = limits_cls(max_steps=max_steps, timeout_seconds=float(timeout_seconds))

        def _maybe_rephrase_ghidra_global_error(err: Exception) -> None:
            msg = str(err)
            if any(
                marker in msg
                for marker in ("currentProgram", "getCurrentProgram", "toAddr", "currentAddress")
            ):
                raise ToolInputError(
                    "ghidra_exec 沙箱不注入原始 Ghidra 脚本全局变量（如 currentProgram / toAddr）；"
                    "请改用 ghidra.* API（例如 ghidra.disassemble(program_id, address, length=64)、"
                    "ghidra.memory_read(...)、ghidra.decompile_function(...)），调用 help() 查看完整列表。"
                ) from err

        try:
            return await asyncio.to_thread(
                execute_fn,
                code,
                ghidra_api=ghidra_api,
                triage_api=triage_api,
                api_docs=api_docs,
                limits=limits_obj,
                **({"extra_namespaces": extra_namespaces} if extra_namespaces else {}),
            )
        except Exception as exc:
            _maybe_rephrase_ghidra_global_error(exc)
            raise

    triage_on = _triage_active(triage_plugin)
    definitions = (
        ToolDefinition(
            name="files",
            description=(
                "文件与安装包（IPA/APK/dyld）管理入口。\n\n"
                "输入输出与副作用：action 支持 upload_create/download_create/list/inspect/delete/extract/"
                "ipa_inspect/apk_inspect/dyld_cache_images/help；可选顶层 file_id（>=8 位前缀）、"
                "paths（extract 成员列表）与 args；upload_create/delete/extract 写文件区，其余只读。\n\n"
                "示例：files(action='list')；files(action='extract', file_id='<id>', paths=['Payload/App.app/App'])。\n"
                "何时使用：上传二进制、查看文件、探索或解压 IPA/APK/压缩包时调用；不确定参数传 action='help'。"
            ),
            handler=files,
            execution_lane="control",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
        ToolDefinition(
            name="program",
            description=(
                "程序会话生命周期、分析与导出入口。\n\n"
                "输入输出与副作用：action 支持 open/list/info/close/delete/loaders/export/analysis_start/"
                "analysis_status/analysis_cancel/analyzers_list/analyzer_run/load_symbols/diff/help；"
                "可选 program_id、file_id（>=8 位前缀）与 args；list 默认仅返回当前已打开会话（传 "
                "args={'include_restorable': True} 包含可恢复程序）；delete 传 args={'force': True} 一步关闭并删除；"
                "open/close/delete/analysis_start/analyzer_run 有写/分析副作用，其余只读。\n\n"
                "示例：program(action='open', file_id='<id>')；program(action='analysis_start', program_id='<id>', args={'profile': 'fast'})。\n"
                "何时使用：打开/恢复程序、查进度、导出或删除项目时调用；不确定参数传 action='help'。"
            ),
            handler=program,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_MUTABLE_LIFECYCLE,
        ),
        ToolDefinition(
            name="search",
            description=(
                "程序内全域只读检索（SQLite 索引 + ARM64 mmap）。\n\n"
                "输入输出与副作用：输入 program_id、kind（functions/strings/symbols/memory/bytes/immediate/constant/"
                "imports_exports/objc_classes/swift_types/rtti/syscalls/jni_natives/data/blocks/"
                "data_types/comments/bookmarks/tags/ollvm/magic_tables/computed_const/help，"
                "别名 funcs/string/symbol）、可选 query、focus、limit、offset 与 args；"
                "immediate/constant 支持 window(1-64) 与 value；"
                "memory/bytes 支持 hex_pattern（或 args.pattern）、max_results、start_address、split_immediate"
                "（True 路由到 ARM64 MOVZ/MOVN+MOVK 拆分立即数检索）；只读。\n\n"
                "何时使用：查找函数/字符串/符号/字节模式/ObjC/Swift/JNI/立即数与字面量池常量时调用；不确定参数传 kind='help'。"
            ),
            handler=search,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="xrefs",
            description=(
                "交叉引用、调用图、CFG 与跨库导入解析入口。\n\n"
                "输入输出与副作用：输入 program_id、kind（references/objc_xrefs/call_graph/cfg/imports_resolve/help，"
                "别名 to/from/callers/callees/callgraph）、target、depth、limit 与 args；只读直返。\n\n"
                "何时使用：追踪字符串/地址/ObjC 选择子引用、上下游调用图、基本块 CFG 或跨库符号解析时调用；不确定参数传 kind='help'。"
            ),
            handler=xrefs,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="decompile",
            description=(
                "函数反编译入口（支持单地址或最多 16 地址批量并发）。\n\n"
                "输入输出与副作用：输入 program_id、address（单地址或地址列表 <=16，别名 target/targets/entry_point）、"
                "max_chars（默认 24000）、"
                + ("可选 focus/triage/force、" if triage_on else "可选 focus/force、")
                + "timeout_seconds（1-300）、max_instructions（1000-10000000，超大/混淆函数提高预算重试）"
                "与 slice_addresses/hot_path_pcs（按目标地址或热路径 PC 切片反编译）；"
                "反编译失败/超时/被混淆门禁拦截时返回 degraded_skeleton（调用目标、字符串、全局引用、魔数常量与 OLLVM 信号）及 next_step；"
                "批量列表逐项隔离返回 {address, ok, ...}；只读。\n\n"
                "何时使用：精读已锁定函数 C 伪代码或一次并发反编译少量候选（<=16）；更多候选请用 ghidra_exec"
                + (" 或 triage 筛选。" if triage_on else " 筛选。")
            ),
            handler=decompile,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="inspect",
            description=(
                "底层细节检查入口（支持批量 target <=32）。\n\n"
                "输入输出与副作用：输入 program_id、kind（function/function_at/function_containing/instructions/"
                "disassemble/pcode/memory/data/variables/binary/macho/elf/pe/demangle/swift_demangle/data_type/"
                "falsify/deobfuscate/call_sites/help）、可选 target（function/memory/instructions/disassemble/data "
                "支持列表 <=32 并发隔离返回）、顶层 length_bytes（memory 最大 1MB；disassemble 未过滤最大 64KB/65536B，"
                "配合 filter_pattern 或 extract 如 {'mnemonics':['bl','blr']} 最大 128KB/131072B）、"
                "call_sites（函数内调用点汇总，支持 max_sites/limit）与 args；只读。\n\n"
                "何时使用：核对指令、大范围平坦反汇编与助记符提取、调用点、P-code、原始内存、数据结构或二进制头时调用；不确定参数传 kind='help'。"
            ),
            handler=inspect_tool,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="edit",
            description=(
                "程序写操作入口（重命名、签名、类型、注释、补丁等）。\n\n"
                "输入输出与副作用：输入 program_id、action（function_rename/symbol_rename/function_signature/"
                "variable_update/comment_set/function_create/create_function/function_delete/function_body_add/"
                "data_type_define/data_type_apply/jni_apply_types/equate_set/tag_update/bookmark_set/"
                "memory_patch/apply_recovered/apply_deobfuscation/apply_unpack/revert_patch/help）、"
                "可选顶层 target/address/name 与 args；修改并持久化程序。\n\n"
                "并发语义：按 program_id 隔离的 Phase-Fair RWLock（ProgramLocks）保证同一程序并发写严格 FIFO 串行"
                "（支持 15+ 并行 Agent 安全写回），只读走 MVCC 免锁直读。\n\n"
                "何时使用：将逆向结论写回数据库时调用；批量写入优先用 ghidra_exec；不确定参数传 action='help'。"
            ),
            handler=edit,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
        ToolDefinition(
            name="security_scan",
            description=(
                "规则驱动安全扫描（反调试、越狱/Root、加密常量、弱算法、TLS、密钥与 URL）。\n\n"
                "输入输出与副作用：输入 program_id、可选 categories、limit（默认 200）与 engine（builtin/yara）；短读锁只读扫描。\n\n"
                "何时使用：对 Mach-O/ELF/PE 做安全分诊并定位高危线索及其调用函数时调用。"
            ),
            handler=security_scan,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="ghidra_exec",
            description=(
                "服务端零逃逸 Python 沙箱代码模式（Code Mode）：1 次调用编排多步流水线。\n\n"
                "输入输出与副作用：输入 Python 脚本 code、timeout_seconds（1-120s，默认 30s）、max_steps（默认 250000）；"
                "注入 ghidra（全部底层 API 及 disassemble/search/xrefs/inspect/edit/memory_read_bytes/memory_read_batch；"
                "不注入 currentProgram/toAddr）、"
                + ("triage（filter/classify/evaluate）、" if triage_on else "")
                + (
                    "emu（unidbg：unpack/call/snippet/batch_oracle/dump/trace[fold_trace]/resolve_indirect/rules/status）、"
                    if _unidbg_active(unidbg_plugin)
                    else ""
                )
                + (
                    "jadx（Delamain：ensure/info/search/source/call_graph/batch_source/batch_methods/resources/jni_bridge/route）、"
                    if _jadx_active(jadx_plugin)
                    else ""
                )
                + (
                    "sym（Z3+Capstone：simplify_mba/prove_opaque/solve_path/flip_branch/slice_trace/solve_indirect/solve_constraints/status）、"
                    if _symexec_active(symexec_plugin)
                    else ""
                )
                + (
                    "dotnet（DotNetMCP：triage/decompile/pinvoke_bridge/help 等）、"
                    if dotnet_actions is not None
                    else ""
                )
                + (
                    "wasm（WebAssembly：inspect/decompile/disasm/strings/search/call/batch_oracle/memory_dump/status/help）、"
                    if _wasm_active(wasm_plugin)
                    else ""
                )
                + (
                    "js（JS/JSVMP：inspect/simplify/deobfuscate/detect_vmp/env_probe/trace/batch_oracle/status/help）、"
                    if _js_active(js_plugin)
                    else ""
                )
                + "parallel(fn, items, max_workers=8, ignore_errors=False)、help() 与安全内置函数；"
                "地址参数均支持 '0x...' 字符串或 Python int，返回值固定为 JSON 对象 {result, logs, steps, ...}；调用写 API 会修改程序。\n\n"
                "何时使用：多步过滤、跨表关联、并发反编译或批量写回时优先使用；"
                "例：`parallel(lambda a: ghidra.decompile(pid, a), addrs[:16], ignore_errors=True)`；"
                + (
                    "批量筛选优先用 `triage.filter` / `triage.classify`；"
                    if triage_on
                    else ""
                )
                + "调 `help()` 或 `dir(ghidra)` 查全部 API。"
            ),
            handler=ghidra_exec,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
    )
    for definition in definitions:
        public.register(definition)

    if _unidbg_active(unidbg_plugin):
        async def emulate(
            action: str,
            target: str | None = None,
            file_id: str | None = None,
            program_id: str | None = None,
            entry: str | None = None,
            arch: str = "auto",
            platform: str = "auto",
            profile: str | None = None,
            apk_path: str | None = None,
            call_args: list[Any] | None = None,
            batch_args: list[Any] | None = None,
            rules: dict[str, Any] | None = None,
            auto_stub: bool = True,
            limits: dict[str, Any] | None = None,
            open: bool = False,
            sha256: str | None = None,
            package_name: str | None = None,
            timeout_seconds: float | None = None,
            dump_address: str | int | None = None,
            dump_size: int | None = None,
            read_memory: list[dict[str, Any]] | None = None,
            capture_dirty: bool | None = None,
            br_offsets: list[Any] | None = None,
            br_regs: list[str] | None = None,
            max_hits_per_site: int | None = None,
            setup_calls: list[dict[str, Any]] | None = None,
            pre_state: dict[str, Any] | None = None,
            memory_writes: list[dict[str, Any]] | None = None,
            native_hooks: dict[str, Any] | list[Any] | None = None,
            address: str | int | None = None,
            size: int | None = None,
            backend: str | None = None,
            thumb: bool | None = None,
            deterministic_env: bool | dict[str, Any] | None = None,
            fold_trace: bool | None = None,
            dump_relocated_data: bool | None = None,
            inline_overlay: dict[str, Any] | list[Any] | None = None,
            code_hex: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            merged_args = _copy_args(args)
            for label, val in (
                ("dump_address", dump_address),
                ("dump_size", dump_size),
                ("read_memory", read_memory),
                ("capture_dirty", capture_dirty),
                ("br_offsets", br_offsets),
                ("br_regs", br_regs),
                ("max_hits_per_site", max_hits_per_site),
                ("setup_calls", setup_calls),
                ("pre_state", pre_state),
                ("memory_writes", memory_writes),
                ("native_hooks", native_hooks),
                ("address", address),
                ("size", size),
                ("batch_args", batch_args),
                ("backend", backend),
                ("thumb", thumb),
                ("deterministic_env", deterministic_env),
                ("fold_trace", fold_trace),
                ("dump_relocated_data", dump_relocated_data),
                ("inline_overlay", inline_overlay),
                ("code_hex", code_hex),
            ):
                if val is None:
                    continue
                if label in merged_args and merged_args[label] is not None and merged_args[label] != val:
                    raise ToolInputError(
                        f"emulate 参数冲突：顶层 {label} 与 args['{label}'] 同时传入且值不同，请只在一处提供"
                    )
                merged_args[label] = val
            call_kwargs: dict[str, Any] = {
                "action": action,
                "target": target,
                "file_id": file_id,
                "program_id": program_id,
                "entry": entry,
                "arch": arch,
                "platform": platform,
                "profile": profile,
                "apk_path": apk_path,
                "call_args": call_args,
                "batch_args": batch_args,
                "rules": rules,
                "auto_stub": auto_stub,
                "limits": limits,
                "open": open,
                "sha256": sha256,
                "package_name": package_name,
                "timeout_seconds": timeout_seconds,
                "args": merged_args or None,
            }
            _resolve_id_kwargs(call_kwargs)
            if internal_registry.get("unidbg_emulate") is not None:
                return await runner.run_async("unidbg_emulate", call_kwargs)
            from .tools.unidbg_plugin_tools import _dispatch_unidbg_action

            return await _dispatch_unidbg_action(
                plugin=unidbg_plugin,
                workspace=workspace,
                file_store=_resolve_file_store(),
                program_open=lambda **kw: runner.run_async("program_open", kw),
                **call_kwargs,
            )

        public.register(
            ToolDefinition(
                name="emulate",
                group="unidbg",
                scope="workspace",
                execution_lane="control",
                description=(
                    "隔离 unidbg 动态仿真侧车统一入口（仅显式启用 unidbg 插件后暴露，严格锁外执行）。\n\n"
                    "输入输出与副作用：按 action 分发到 unpack（.init_array/JNI_OnLoad 脱壳）、call（调用导出/JNI/偏移）、"
                    "snippet（免完整装载直接仿真指令片段 code_hex 或 address+size）、"
                    "batch_oracle（批量明文预言机）、dump（内存转储到共享 outbox 并入库）、"
                    "trace（Unicorn2 指令追踪，支持 fold_trace=True 折叠循环与平坦化分发器）、"
                    "resolve_indirect（定向单指令间接跳转边采集，自动换算 Ghidra VA/模块偏移）、rules（按 sha256/package_name 读写声明式 JSON JNI stub 规则）、"
                    "unquarantine（解除毒样本隔离）、status（探测 worker 池状态）与 help；"
                    "dump/unpack 在 open=True 时可自动入库并打开新程序，rules save/delete 会更新规则库。\n\n"
                    "何时使用：遇到加壳二进制、加密字符串、孤立算术片段或复杂原生签名算法需动态仿真验证时调用；"
                    "亦可在 ghidra_exec 沙箱中直接调用 emu.* 方法；不确定参数时传 action='help'。"
                ),
                handler=emulate,
                annotations=_MUTABLE_LIFECYCLE,
            )
        )

    if _jadx_active(jadx_plugin):
        async def jadx_analyze(
            action: str,
            program_id: str | None = None,
            file_id: str | None = None,
            path: str | None = None,
            sha256: str | None = None,
            query: str | None = None,
            kind: str | None = None,
            class_name: str | None = None,
            method_name: str | None = None,
            method_signature: str | None = None,
            field_name: str | None = None,
            package: str | None = None,
            exclude: str | None = None,
            match_mode: str | None = None,
            smali: bool = False,
            include_snippet: bool = False,
            context_lines: int | None = None,
            chunk: int | None = None,
            offset: int | None = None,
            count: int | None = None,
            limit: int | None = None,
            min_length: int | None = None,
            mode: str | None = None,
            instance_id: str | None = None,
            timeout_seconds: float | None = None,
            target_reg: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            merged_args = _copy_args(args)
            if target_reg is not None:
                existing_reg = merged_args.get("target_reg")
                if existing_reg is not None and existing_reg != target_reg:
                    raise ToolInputError(
                        "sym_analyze 参数冲突：顶层 target_reg 与 args['target_reg'] 同时传入且值不同，请只在一处提供"
                    )
                merged_args["target_reg"] = target_reg
            args = merged_args
            call_kwargs: dict[str, Any] = {
                "action": action,
                "program_id": program_id,
                "file_id": file_id,
                "path": path,
                "sha256": sha256,
                "query": query,
                "kind": kind,
                "class_name": class_name,
                "method_name": method_name,
                "method_signature": method_signature,
                "field_name": field_name,
                "package": package,
                "exclude": exclude,
                "match_mode": match_mode,
                "smali": smali,
                "include_snippet": include_snippet,
                "context_lines": context_lines,
                "chunk": chunk,
                "offset": offset,
                "count": count,
                "limit": limit,
                "min_length": min_length,
                "mode": mode,
                "instance_id": instance_id,
                "timeout_seconds": timeout_seconds,
                "args": args,
            }
            _resolve_id_kwargs(call_kwargs)
            if internal_registry.get("jadx_analyze") is not None:
                return await runner.run_async("jadx_analyze", call_kwargs)
            from .tools.jadx_plugin_tools import _dispatch_jadx_action

            return await _dispatch_jadx_action(
                plugin=jadx_plugin,
                file_store=_resolve_file_store(),
                workspace=workspace,
                **call_kwargs,
            )

        public.register(
            ToolDefinition(
                name="jadx_analyze",
                group="jadx",
                scope="workspace",
                execution_lane="control",
                description=(
                    "多实例 Delamain (JADX) Java/APK 静态反编译侧车统一入口（仅显式启用 JADX 插件后暴露，sha256 粘性路由，支持直接传已打开 .so 的 program_id 自动回溯父 APK 与惰性加载，严格锁外执行）。\n\n"
                    "输入输出与副作用：按 action 分发到 load、status、info（file|apk|package_tree|class|methods|fields|symbol|diag|warmup）、"
                    "native_surface、jni_bridge（融合 Java native_surface 与 Ghidra jni_natives/Unidbg 注释）、"
                    "search（code 异步轮询|classes|methods|fields|symbols|strings 合并源码与 strings.xml）、"
                    "source（支持 SIMPLE/FALLBACK 模式与失败自动降级 Smali）、xrefs、"
                    "call_graph（callers_chain|callees_chain|method_callees|export）、"
                    "batch（classes|methods|xrefs）、resources（manifest|strings|resolve_id|list|xml|config_strings）、"
                    "manifest、attack_surface、route（只读白名单 GET 逃生舱）与 help；"
                    "load 会在目标 Delamain 实例切换已加载 APK，其余动作只读。\n\n"
                    "何时使用：分析 Android APK/DEX Java 层逻辑、映射 Java native 声明到 Ghidra .so 或定位导出攻击面时直接调用（切勿调用本地 jadx CLI）；"
                    "亦可在 ghidra_exec 沙箱中直接调用 jadx.* 方法；不确定参数时传 action='help'。"
                ),
                handler=jadx_analyze,
                annotations=_MUTABLE_LIFECYCLE,
            )
        )

    if dotnet_actions is not None:
        register_dotnet_plugin_tools(public, dotnet_actions)

    if _symexec_active(symexec_plugin):
        async def sym_analyze(
            action: str,
            program_id: str | None = None,
            address: str | None = None,
            length: int | None = None,
            arch: str | None = None,
            timeout_seconds: float | None = None,
            target_reg: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            merged_args = _copy_args(args)
            if target_reg is not None:
                existing_reg = merged_args.get("target_reg")
                if existing_reg is not None and existing_reg != target_reg:
                    raise ToolInputError(
                        "sym_analyze 参数冲突：顶层 target_reg 与 args['target_reg'] 同时传入且值不同，请只在一处提供"
                    )
                merged_args["target_reg"] = target_reg
            args = merged_args
            call_kwargs: dict[str, Any] = {
                "action": action,
                "program_id": program_id,
                "address": address,
                "length": length,
                "arch": arch,
                "timeout_seconds": timeout_seconds,
                "args": _copy_args(args) or None,
            }
            _resolve_id_kwargs(call_kwargs)
            if internal_registry.get("sym_analyze") is not None:
                params = _tool_params(internal_registry, "sym_analyze")
                forwarded: dict[str, Any] = {}
                extra_args = dict(call_kwargs.get("args") or {})
                for key, val in call_kwargs.items():
                    if key == "args":
                        continue
                    if key in params:
                        forwarded[key] = val
                    elif val is not None and key not in extra_args:
                        extra_args[key] = val
                if "args" in params:
                    forwarded["args"] = extra_args or None
                return await runner.run_async("sym_analyze", forwarded)
            from .tools.symexec_plugin_tools import _dispatch_symexec_action

            dispatch_params = set(inspect.signature(_dispatch_symexec_action).parameters)
            dispatch_kwargs: dict[str, Any] = {}
            dispatch_extra = dict(call_kwargs.get("args") or {})
            for key, val in call_kwargs.items():
                if key == "args":
                    continue
                if key in dispatch_params:
                    dispatch_kwargs[key] = val
                elif val is not None and key not in dispatch_extra:
                    # e.g. ``arch`` is not a dispatcher keyword; carry it inside args instead of TypeError.
                    dispatch_extra[key] = val
            dispatch_kwargs["args"] = dispatch_extra or None
            return await _dispatch_symexec_action(
                plugin=symexec_plugin,
                workspace=workspace,
                **dispatch_kwargs,
            )

        public.register(
            ToolDefinition(
                name="sym_analyze",
                group="symexec",
                scope="workspace",
                execution_lane="control",
                description=(
                    "隔离 Z3+Capstone+SymPy 有界符号执行与 MBA/不透明谓词去混淆侧车统一入口（仅显式启用 symexec 插件后暴露，严格锁外执行，只读）。\n\n"
                    "输入输出与副作用：按 action 分发到 simplify_mba（MBA 表达式化简与 Z3 等价性证明）、"
                    "prove_opaque（不透明谓词恒真/恒假判定与反例见证）、solve_path（有界路径约束求解）、"
                    "flip_branch（基于动态执行轨迹逆推翻转指定条件分支所需输入）、"
                    "slice_trace（指令追踪后向切片与化简）、solve_indirect（算术间接跳转目标解析）、"
                    "solve_constraints（通用位向量约束求解）、status（worker 池状态）与 help；"
                    "传入 program_id 与 address 时自动从 Ghidra 读取字节与架构；只读，不修改程序。\n\n"
                    "何时使用：遇到 MBA 算术混淆、不透明谓词、分支条件翻转求解、算术间接跳转或需 Z3 约束求解时调用；"
                    "亦可在 ghidra_exec 沙箱中直接调用 sym.* 方法；不确定参数时传 action='help'。"
                ),
                handler=sym_analyze,
                annotations=_READ_ONLY,
            )
        )

    if _wasm_active(wasm_plugin):
        async def wasm_analyze(
            action: str,
            file_id: str | None = None,
            program_id: str | None = None,
            wasm_base64: str | None = None,
            export: str | None = None,
            function: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            call_kwargs: dict[str, Any] = {
                "action": action,
                "file_id": file_id,
                "program_id": program_id,
                "wasm_base64": wasm_base64,
                "export": export,
                "function": function,
                "args": _copy_args(args) or None,
            }
            _resolve_id_kwargs(call_kwargs)
            if internal_registry.get("wasm_analyze") is not None:
                params = _tool_params(internal_registry, "wasm_analyze")
                forwarded: dict[str, Any] = {}
                extra_args = dict(call_kwargs.get("args") or {})
                for key, val in call_kwargs.items():
                    if key == "args":
                        continue
                    if key in params:
                        forwarded[key] = val
                    elif val is not None and key not in extra_args:
                        extra_args[key] = val
                if "args" in params:
                    forwarded["args"] = extra_args or None
                return await runner.run_async("wasm_analyze", forwarded)
            try:
                module = importlib.import_module("ghidra_mcp.tools.wasm_plugin_tools")
                dispatcher = getattr(module, "_dispatch_wasm_action", None)
            except ImportError:
                dispatcher = None
            if callable(dispatcher):
                dispatch_params = set(inspect.signature(dispatcher).parameters)
                dispatch_kwargs: dict[str, Any] = {}
                dispatch_extra = dict(call_kwargs.get("args") or {})
                for key, val in call_kwargs.items():
                    if key == "args":
                        continue
                    if key in dispatch_params:
                        dispatch_kwargs[key] = val
                    elif val is not None and key not in dispatch_extra:
                        dispatch_extra[key] = val
                if "args" in dispatch_params:
                    dispatch_kwargs["args"] = dispatch_extra or None
                if "wasm_plugin" in dispatch_params:
                    dispatch_kwargs["wasm_plugin"] = wasm_plugin
                elif "plugin" in dispatch_params:
                    dispatch_kwargs["plugin"] = wasm_plugin
                if "file_store" in dispatch_params:
                    dispatch_kwargs["file_store"] = _resolve_file_store()
                if "workspace" in dispatch_params:
                    dispatch_kwargs["workspace"] = workspace
                res = dispatcher(**dispatch_kwargs)
                return await res if inspect.isawaitable(res) else res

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
                        return (
                            {"ok": True, "action": "status", **res}
                            if isinstance(res, dict)
                            else {"ok": True, "action": "status", "status": res}
                        )
                return {"ok": True, "action": "status", "enabled": True}
            if action not in _WASM_FALLBACK_ACTIONS:
                value = action
                available = ", ".join(_WASM_FALLBACK_ACTIONS)
                raise ToolInputError(f"未知 wasm_analyze action={value!r}；支持：{available}")
            payload = dict(call_kwargs.get("args") or {})
            for key in ("file_id", "program_id", "wasm_base64", "export", "function"):
                if call_kwargs.get(key) is not None:
                    payload.setdefault(key, call_kwargs[key])
            run_job = getattr(wasm_plugin, "run_job", None)
            if callable(run_job):
                res = run_job(action, payload)
                if inspect.isawaitable(res):
                    res = await res
                return res if isinstance(res, dict) else {"ok": True, "result": res}
            raise ToolInputError("wasm_plugin 不可用：缺少 run_job 接口")

        public.register(
            ToolDefinition(
                name="wasm_analyze",
                group="wasm",
                scope="workspace",
                execution_lane="control",
                description=(
                    "隔离 WebAssembly (WASM) 静态反编译与有界动态执行侧车统一入口（仅显式启用 wasm 插件后暴露，严格锁外执行，只读）。\n\n"
                    "输入输出与副作用：支持通过 file_id、program_id 或 wasm_base64 指定模块，按 action 分发到 "
                    "inspect（模块段/导入/导出/函数与内存概览）、decompile（反编译为 C 风格伪代码，支持 optimize=True）、"
                    "disasm（WAT 指令反汇编）、strings（数据段字符串提取）、search（函数/字符串/常量检索）、"
                    "call（Wasmtime 有界调用导出函数，支持 auto_stub/max_fuel）、batch_oracle（批量输入动态预言机）、"
                    "memory_dump（线性内存读取转储）、status（worker 池状态）与 help；只读，不修改程序。\n\n"
                    "何时使用：分析 .wasm 模块需反编译、反汇编、字符串检索或有界动态调用导出函数时调用；"
                    "亦可在 ghidra_exec 沙箱中直接调用 wasm.* 方法；不确定参数时传 action='help'。"
                ),
                handler=wasm_analyze,
                annotations=_READ_ONLY,
            )
        )

    if _js_active(js_plugin):
        async def js_analyze(
            action: str,
            file_id: str | None = None,
            code: str | None = None,
            js_base64: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            call_kwargs: dict[str, Any] = {
                "action": action,
                "file_id": file_id,
                "code": code,
                "js_base64": js_base64,
                "args": _copy_args(args) or None,
            }
            _resolve_id_kwargs(call_kwargs)
            if internal_registry.get("js_analyze") is not None:
                params = _tool_params(internal_registry, "js_analyze")
                forwarded: dict[str, Any] = {}
                extra_args = dict(call_kwargs.get("args") or {})
                for key, val in call_kwargs.items():
                    if key == "args":
                        continue
                    if key in params:
                        forwarded[key] = val
                    elif val is not None and key not in extra_args:
                        extra_args[key] = val
                if "args" in params:
                    forwarded["args"] = extra_args or None
                return await runner.run_async("js_analyze", forwarded)
            try:
                module = importlib.import_module("ghidra_mcp.tools.js_plugin_tools")
                dispatcher = getattr(module, "_dispatch_js_action", None)
            except ImportError:
                dispatcher = None
            if callable(dispatcher):
                dispatch_params = set(inspect.signature(dispatcher).parameters)
                dispatch_kwargs: dict[str, Any] = {}
                dispatch_extra = dict(call_kwargs.get("args") or {})
                for key, val in call_kwargs.items():
                    if key == "args":
                        continue
                    if key in dispatch_params:
                        dispatch_kwargs[key] = val
                    elif val is not None and key not in dispatch_extra:
                        dispatch_extra[key] = val
                if "args" in dispatch_params:
                    dispatch_kwargs["args"] = dispatch_extra or None
                if "js_plugin" in dispatch_params:
                    dispatch_kwargs["js_plugin"] = js_plugin
                elif "plugin" in dispatch_params:
                    dispatch_kwargs["plugin"] = js_plugin
                if "file_store" in dispatch_params:
                    dispatch_kwargs["file_store"] = _resolve_file_store()
                if "workspace" in dispatch_params:
                    dispatch_kwargs["workspace"] = workspace
                res = dispatcher(**dispatch_kwargs)
                return await res if inspect.isawaitable(res) else res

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
                        return (
                            {"ok": True, "action": "status", **res}
                            if isinstance(res, dict)
                            else {"ok": True, "action": "status", "status": res}
                        )
                return {"ok": True, "action": "status", "enabled": True}
            if action not in _JS_FALLBACK_ACTIONS:
                value = action
                available = ", ".join(_JS_FALLBACK_ACTIONS)
                raise ToolInputError(f"未知 js_analyze action={value!r}；支持：{available}")
            payload = dict(call_kwargs.get("args") or {})
            for key in ("file_id", "code", "js_base64"):
                if call_kwargs.get(key) is not None:
                    payload.setdefault(key, call_kwargs[key])
            run_job = getattr(js_plugin, "run_job", None)
            if callable(run_job):
                res = run_job(action, payload)
                if inspect.isawaitable(res):
                    res = await res
                return res if isinstance(res, dict) else {"ok": True, "result": res}
            raise ToolInputError("js_plugin 不可用：缺少 run_job 接口")

        public.register(
            ToolDefinition(
                name="js_analyze",
                group="js",
                scope="workspace",
                execution_lane="control",
                description=(
                    "隔离 JS/JSVMP 静态反混淆与有界动态分析侧车统一入口（仅显式启用 js 插件后暴露，严格锁外执行，只读）。\n\n"
                    "输入输出与副作用：支持通过 file_id、code 或 js_base64 指定脚本，按 action 分发到 "
                    "inspect（结构/AST 复杂度与混淆特征概览）、simplify（安全常量折叠与 AST 化简）、"
                    "deobfuscate（多阶段反混淆与控制流还原）、detect_vmp（识别 JSVMP 调度循环与字节码表）、"
                    "env_probe（探测浏览器/宿主依赖，输出 missing_env 与 fap_recommended 补环境建议）、"
                    "trace（有界动态轨迹采集，支持 fold_trace 折叠压缩）、batch_oracle（批量输入动态预言机）、"
                    "status（worker 池状态）与 help；只读，不修改程序。\n\n"
                    "何时使用：分析混淆 JS、JSVMP 虚拟机脚本或需探测缺失宿主环境与有界动态追踪时调用；"
                    "亦可在 ghidra_exec 沙箱中直接调用 js.* 方法；不确定参数时传 action='help'。"
                ),
                handler=js_analyze,
                annotations=_READ_ONLY,
            )
        )

    return public
