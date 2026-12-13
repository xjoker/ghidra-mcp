"""AI-Native 9 默认工具门面 + ghidra_exec Code Mode（底层全部委托给 66 项内部能力与锁安全执行器）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
import difflib
import importlib
import inspect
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

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_MUTABLE_LIFECYCLE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
_WRITE_TOOL = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

_FILES_ACTIONS: dict[str, str] = {
    "upload_create": "file_upload_create", "download_create": "file_download_create",
    "list": "file_list", "inspect": "file_inspect", "delete": "file_delete",
    "extract": "archive_extract", "ipa_inspect": "ipa_inspect", "apk_inspect": "apk_inspect",
    "bundle_inspect": "bundle_inspect", "dyld_cache_images": "dyld_cache_images",
}
_FILES_ACTION_ALIASES: dict[str, str] = {
    "upload": "upload_create", "upload_ticket": "upload_create",
    "download": "download_create", "download_ticket": "download_create",
}
_PROGRAM_ACTIONS: dict[str, str] = {
    "open": "program_open", "list": "program_list", "info": "program_info",
    "close": "program_close", "delete": "program_delete", "loaders": "program_loaders",
    "export": "program_export", "analysis_start": "analysis_start",
    "analysis_status": "analysis_status", "analysis_cancel": "analysis_cancel",
    "analyzers_list": "analyzers_list", "analyzer_run": "analyzer_run",
    "load_symbols": "program_load_symbols", "diff": "program_diff",
}
_SEARCH_KINDS: dict[str, tuple[str, str | None, str | None, str | None]] = {
    **{k: (t, "contains", "limit", "offset") for k, t in (
        ("functions", "functions_list"), ("strings", "strings_list"), ("symbols", "symbols_list"),
        ("imports_exports", "imports_exports_list"), ("objc_classes", "objc_classes"),
        ("swift_types", "swift_types"), ("rtti", "rtti_classes"),
        ("syscalls", "linux_syscalls_list"), ("data_types", "data_types_list"),
    )},
    "memory": ("memory_search", "hex_pattern", "max_results", None),
    "immediate": ("memory_search_immediate", "value", "limit", "offset"),
    "jni_natives": ("jni_natives", None, "limit", None),
    "data": ("data_list", "contains_type", "limit", "offset"),
    "blocks": ("memory_blocks_list", None, None, None),
    "comments": ("comments_list", None, "limit", "offset"),
    "bookmarks": ("bookmarks_list", None, "limit", "offset"),
    "tags": ("function_tags", "address", None, None),
    "ollvm": ("ollvm_scan", "obf_type", "limit", "offset"),
    "magic_tables": ("magic_tables_scan", None, None, None),
    "computed_const": ("const_prop_search", "value", "limit", "offset"),
    "constant": ("memory_search_constant", "value", "limit", "offset"),
}
_SEARCH_ALIASES: dict[str, tuple[str, str | None]] = {
    "funcs": ("functions", None), "string": ("strings", None), "symbol": ("symbols", None),
    "constants": ("constant", None), "bytes": ("memory", None), "objc": ("objc_classes", None),
    "objc_protocols": ("objc_classes", "protocols"), "objc_categories": ("objc_classes", "categories"),
}
_XREFS_KINDS: dict[str, tuple[str, str | None, bool]] = {
    "references": ("references_list", "address", True), "objc_xrefs": ("objc_xrefs", "selector", True),
    "call_graph": ("call_graph", "address", True), "cfg": ("control_flow_graph", "address", False),
    "imports_resolve": ("imports_resolve", "names", True),
}
_XREFS_ALIASES: dict[str, tuple[str, str | None]] = {
    "refs": ("references", None), "data_refs": ("references", None), "to": ("references", "to"), "refs_to": ("references", "to"),
    "from": ("references", "from"), "refs_from": ("references", "from"),
    "callgraph": ("call_graph", None), "callers": ("call_graph", None), "callees": ("call_graph", None),
}
_INSPECT_ALIASES: dict[str, str] = {
    "disassembly": "disassemble", "disassemble_range": "disassemble", "disasm": "disassemble",
}
_INSPECT_EXTRA_KINDS: tuple[str, ...] = ("binary", "symbols", "help")
_INSPECT_KINDS: dict[str, tuple[str, str | None, bool]] = {
    **{k: (t, "address", True) for k, t in (
        ("function", "function_get"), ("function_at", "function_get"),
        ("function_containing", "function_get"), ("instructions", "instructions_list"),
        ("disassemble", "disassemble_range"), ("pcode", "pcode_list"),
        ("memory", "memory_read"), ("data", "data_get"), ("variables", "variables_list"),
        ("deobfuscate", "ollvm_deobfuscate"), ("call_sites", "inspect_call_sites"),
    )},
    "macho": ("macho_info", None, True), "elf": ("elf_info", None, True), "pe": ("pe_info", None, True),
    "demangle": ("demangle_symbols", "names", False), "swift_demangle": ("swift_demangle", "names", False),
    "data_type": ("data_type_get", "path", True), "falsify": ("artifact_falsify", "target", True),
}
_INSPECT_BATCH_KINDS = frozenset({
    "function", "function_at", "function_containing", "memory", "instructions", "disassemble", "data",
})
_EDIT_ACTIONS: dict[str, str] = {
    "function_rename": "function_rename", "symbol_rename": "symbol_rename",
    "function_signature": "function_signature_set", "variable_update": "variable_update",
    "comment_set": "comment_set", "function_create": "function_create",
    "create_function": "function_create", "function_delete": "function_delete",
    "function_body_add": "function_body_add", "data_type_define": "data_type_define",
    "data_type_apply": "data_type_apply", "jni_apply_types": "jni_apply_types",
    "equate_set": "equate_set", "tag_update": "function_tag_update",
    "bookmark_set": "bookmark_set", "memory_patch": "memory_patch",
    "apply_recovered": "apply_recovered", "apply_deobfuscation": "apply_deobfuscation",
    "apply_unpack": "apply_unpack", "revert_patch": "revert_patch",
}

_EMULATE_TOP_KEYS = (
    "action", "target", "file_id", "program_id", "entry", "arch", "platform", "profile", "apk_path",
    "call_args", "batch_args", "rules", "auto_stub", "limits", "open", "sha256", "package_name", "timeout_seconds",
)
_EMULATE_ARG_KEYS = (
    "dump_address", "dump_size", "read_memory", "capture_dirty", "br_offsets", "br_regs", "max_hits_per_site",
    "setup_calls", "stop_on_setup_error", "pre_state", "memory_writes", "native_hooks", "address", "size",
    "batch_args", "backend", "thumb", "deterministic_env", "fold_trace", "dump_relocated_data", "inline_overlay",
    "code_hex", "trace_mode", "trace_include_init", "max_trace_entries", "address_space",
)
_JADX_TOP_KEYS = (
    "action", "program_id", "file_id", "path", "sha256", "query", "kind", "class_name", "method_name",
    "method_signature", "field_name", "package", "exclude", "match_mode", "smali", "include_snippet",
    "context_lines", "chunk", "offset", "count", "limit", "min_length", "mode", "instance_id", "timeout_seconds",
)
_SYM_TOP_KEYS = ("action", "program_id", "address", "length", "arch", "timeout_seconds")
_WASM_TOP_KEYS = ("action", "file_id", "program_id", "wasm_base64", "export", "function", "timeout_seconds")
_JS_TOP_KEYS = ("action", "file_id", "code", "js_base64", "timeout_seconds")

_WASM_FALLBACK_ACTIONS: tuple[str, ...] = (
    "inspect", "decompile", "disasm", "strings", "search", "call", "batch_oracle", "memory_dump", "status", "help",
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
_JS_FALLBACK_ACTIONS: tuple[str, ...] = (
    "inspect", "simplify", "deobfuscate", "detect_vmp", "env_probe", "trace", "batch_oracle", "status", "help",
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


def _did_you_mean(value: str, candidates: Iterable[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    matches = difflib.get_close_matches(value.strip().lower(), sorted(set(candidates)), n=3, cutoff=0.5)
    return f"；did you mean: {', '.join(matches)}?" if matches else ""


def _copy_args(args: dict[str, Any] | None) -> dict[str, Any]:
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise ToolInputError("args 必须是对象（dict）或 null")
    return dict(args)


def _tool_params(registry: ToolRegistry, name: str) -> set[str]:
    tool = registry.get(name)
    return set(inspect.signature(tool.handler).parameters) if tool is not None else set()


def _explicit_tool_params(registry: ToolRegistry, name: str) -> set[str]:
    tool = registry.get(name)
    if tool is None:
        return set()
    return {
        p.name for p in inspect.signature(tool.handler).parameters.values()
        if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    }


def _extract_upload_basename(raw_path: Any) -> str | None:
    if not isinstance(raw_path, str) or not (cleaned := raw_path.strip().rstrip("/\\")):
        return None
    basename = re.split(r"[/\\]", cleaned)[-1]
    return basename if basename and basename not in {".", ".."} else None


def _resolve_target_from_args(
    call_kwargs: dict[str, Any], *, target: Any, target_param: str, internal_params: set[str],
    fallback_keys: tuple[str, ...] = ("address", "target", "symbol"),
) -> Any:
    existing = call_kwargs.get(target_param)
    aliases = {
        k: (call_kwargs.pop(k) if k not in internal_params else call_kwargs[k])
        for k in fallback_keys if k != target_param and k in call_kwargs
    }
    if existing is not None:
        return existing
    if target is not None:
        return target
    return next((aliases[k] for k in fallback_keys if aliases.get(k) is not None), None)


def _first_line(text: str) -> str:
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def _build_help(registry: ToolRegistry, tool_name: str, mapping: dict[str, str], *, param_name: str = "action") -> dict[str, Any]:
    entries = {
        k: {"internal": internal, "signature": str(inspect.signature(t.handler)), "summary": _first_line(t.description)}
        for k, internal in mapping.items() if (t := registry.get(internal)) is not None
    }
    return {"tool": tool_name, "param": param_name, "supported": sorted(entries), "details": entries}


def _load_enricher(name: str) -> Callable[..., Any] | None:
    try:
        fn = getattr(importlib.import_module("ghidra_mcp.triage_enrichers"), name, None)
    except ImportError:
        return None
    return fn if callable(fn) else None


def _plugin_active(plugin: Any | None, *, check_config: bool = True) -> bool:
    if plugin is None:
        return False
    direct = getattr(plugin, "enabled", None)
    if not check_config:
        return bool(direct)
    return direct if isinstance(direct, bool) else bool(getattr(getattr(plugin, "config", None), "enabled", False))


def _run_sync_or_awaitable(res: Any) -> Any:
    return asyncio.run(res) if inspect.isawaitable(res) else res


def _sidecar_status_payload(out: Any) -> dict[str, Any]:
    return {"ok": True, "action": "status", **out} if isinstance(out, dict) else {"ok": True, "action": "status", "status": out}


def _sidecar_status_callable(plugin: Any) -> Callable[[], Any] | None:
    return next((fn for attr in ("stats", "status_summary", "status") if callable(fn := getattr(plugin, attr, None))), None)


def _build_api_docs(
    internal_registry: ToolRegistry, triage_api: dict[str, Callable[..., Any]] | None,
    extra_namespaces: dict[str, dict[str, Callable[..., Any]]],
) -> dict[str, str]:
    docs = {
        t.name: f"ghidra.{t.name}{inspect.signature(t.handler)} — {_first_line(t.description)}"
        for t in internal_registry.all_tools()
    }
    for ns, api in {"triage": triage_api or {}, **extra_namespaces}.items():
        for name, fn in api.items():
            try:
                sig = str(inspect.signature(fn))
            except (TypeError, ValueError):
                sig = "(...)"
            docs[f"{ns}.{name}"] = f"{ns}.{name}{sig}"
    return docs


def _load_sandbox_api(
    plugin: Any | None, module_name: str, builder_name: str, *pos_args: Any,
    optional_kw: dict[str, Any] | None = None, check_config: bool = True,
) -> dict[str, Callable[..., Any]] | None:
    if not _plugin_active(plugin, check_config=check_config):
        return None
    try:
        builder = getattr(importlib.import_module(module_name), builder_name, None)
        if callable(builder):
            params = inspect.signature(builder).parameters
            return dict(builder(plugin, *pos_args, **{k: v for k, v in (optional_kw or {}).items() if k in params}))
    except ImportError:
        pass
    return None


def _build_sidecar_api_and_docs(
    plugin: Any | None, *, module_name: str, builder_name: str, docs_attr: str,
    namespace: str, tool_name: str, fallback_actions: tuple[str, ...], fallback_docs: dict[str, str],
    file_store: Any | None = None, workspace: Any | None = None,
) -> tuple[dict[str, Callable[..., Any]] | None, dict[str, str]]:
    if not _plugin_active(plugin):
        return None, {}
    try:
        mod = importlib.import_module(module_name)
        builder, raw_docs = getattr(mod, builder_name, None), getattr(mod, docs_attr, None)
        if callable(builder):
            params = inspect.signature(builder).parameters
            api = dict(builder(plugin, **{k: v for k, v in (("file_store", file_store), ("workspace", workspace)) if k in params}))
            docs = {
                (k if k.startswith(f"{namespace}.") else f"{namespace}.{k}"): v
                for k, v in (raw_docs.items() if isinstance(raw_docs, dict) else ())
                if isinstance(k, str) and isinstance(v, str)
            }
            return api, docs
    except ImportError:
        pass

    def _make_fallback(action_name: str) -> Callable[..., Any]:
        def _fn(**kwargs: Any) -> Any:
            if action_name == "help":
                return {"ok": True, "tool": tool_name, "action": "help", "actions": list(fallback_actions)}
            if action_name == "status":
                fn = _sidecar_status_callable(plugin)
                return _sidecar_status_payload(_run_sync_or_awaitable(fn())) if fn is not None else {"ok": True, "action": "status", "enabled": True}
            if callable(run_job := getattr(plugin, "run_job", None)):
                return _run_sync_or_awaitable(run_job(action_name, dict(kwargs)))
            name = f"{namespace}_plugin"
            raise ToolInputError(f"{name} 不可用：缺少 run_job 接口")

        _fn.__name__ = action_name
        return _fn

    return {name: _make_fallback(name) for name in fallback_actions}, dict(fallback_docs)


def _merge_no_conflict(dst: dict[str, Any], label: str, val: Any, tool: str) -> None:
    if val is None:
        return
    if label in dst and dst[label] is not None and dst[label] != val:
        raise ToolInputError(f"{tool} 参数冲突：顶层 {label} 与 args['{label}'] 同时传入且值不同，请只在一处提供")
    dst[label] = val


def _split_for_params(call_kwargs: dict[str, Any], params: set[str]) -> dict[str, Any]:
    forwarded: dict[str, Any] = {}
    extra = dict(call_kwargs.get("args") or {})
    for key, val in call_kwargs.items():
        if key == "args":
            continue
        if key in params:
            forwarded[key] = val
        elif val is not None and key not in extra:
            extra[key] = val
    if "args" in params:
        forwarded["args"] = extra or None
    return forwarded


async def _run_batch(
    items: list[Any], *, tool: str, label: str, maximum: int, empty_item_error: str,
    worker: Callable[[str], Any], base_result: dict[str, Any],
) -> dict[str, Any]:
    if not items:
        raise ToolInputError(f"{tool} 批量 {label} 列表不能为空")
    if len(items) > maximum:
        raise ToolInputError(f"{tool} 批量 {label} 最多支持 {maximum} 个")
    sem = asyncio.Semaphore(8)

    async def _one(raw: Any) -> dict[str, Any]:
        text = str(raw).strip() if raw is not None else ""
        if not text:
            return {label: raw, "ok": False, "error_type": "ToolInputError", "error": empty_item_error}
        async with sem:
            try:
                res = await worker(text)
                return {label: text, "ok": True, **res} if isinstance(res, dict) else {label: text, "ok": True, "result": res}
            except Exception as exc:
                err = str(exc) if isinstance(exc, (ToolInputError, TimeoutError)) else type(exc).__name__
                return {label: text, "ok": False, "error_type": type(exc).__name__, "error": err}

    results = list(await asyncio.gather(*(_one(item) for item in items)))
    ok_count = sum(1 for item in results if item.get("ok"))
    return {**base_result, "count": len(results), "ok_count": ok_count, "error_count": len(results) - ok_count, "results": results}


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
        return (getattr(workspace, "file_store", None) or getattr(workspace, "_file_store", None)) if workspace is not None else None

    dotnet_actions = DotNetActions(dotnet_plugin, _resolve_file_store(), workspace, runner) if dotnet_plugin is not None and dotnet_plugin.enabled else None

    def _maybe_resolve_program_id(pid: str | None) -> str | None:
        resolver = getattr(workspace, "resolve_program_id", None) if pid is not None and workspace is not None else None
        return str(resolver(pid)) if callable(resolver) else pid

    def _maybe_resolve_file_id(fid: str | None) -> str | None:
        store = _resolve_file_store() if fid is not None else None
        if callable(resolver := getattr(store, "resolve_file_id", None)):
            try:
                return str(resolver(fid))
            except FileStoreError as exc:
                raise ToolInputError(str(exc)) from exc
        return fid

    def _resolve_id_kwargs(call_kwargs: dict[str, Any]) -> None:
        for key, fn in (
            ("program_id", _maybe_resolve_program_id), ("compare_program_id", _maybe_resolve_program_id),
            ("file_id", _maybe_resolve_file_id), ("parent_file_id", _maybe_resolve_file_id),
        ):
            if isinstance(val := call_kwargs.get(key), str) and val:
                call_kwargs[key] = fn(val)

    def _normalize_inspect_count(call_kwargs: dict[str, Any], internal_name: str) -> None:
        if "count" in call_kwargs:
            params = _tool_params(internal_registry, internal_name)
            if "count" not in params and "limit" in params:
                call_kwargs.setdefault("limit", call_kwargs.pop("count"))

    def _resolve_yara_target_path(program_id: str, store: Any | None) -> Path | None:
        if workspace is None:
            return None
        if callable(source_of := getattr(workspace, "source_of", None)) and store is not None:
            try:
                source = source_of(program_id)
                if isinstance(source, dict) and source.get("file_id") and not source.get("member"):
                    if callable(blob_fn := getattr(store, "blob_path", None)) and (p := Path(blob_fn(str(source["file_id"])))).is_file():
                        return p
            except Exception:
                pass
        if callable(get_fn := getattr(workspace, "get", None)):
            try:
                if (exec_path := get_fn(program_id).getCurrentProgram().getExecutablePath()) and (p := Path(str(exec_path))).is_file():
                    return p
            except Exception:
                pass
        return None

    def _enrich_immediate_payload(result: Any, pid: str | None) -> Any:
        if not isinstance(result, dict) or not pid or workspace is None or not isinstance(result.get("matches"), list) or not result["matches"]:
            return result
        enriched = enrich_immediate_search_result(result, workspace, pid)
        needs_api = any(isinstance(i, dict) and (i.get("function") is None or i.get("entry_point") is None) for i in enriched.get("matches", []))
        if needs_api and not any(callable(getattr(workspace, a, None)) and getattr(workspace, a)(pid) for a in ("is_analyzing", "is_program_busy")):
            if callable(get_fn := getattr(workspace, "get", None)):
                try:
                    api = get_fn(pid)
                except Exception:
                    api = None
                if api is not None:
                    enriched = enrich_immediate_search_result(enriched, workspace, pid, api=api)
        return enriched

    async def _dispatch_plugin_tool(
        *, internal_name: str, plugin: Any, plugin_param_names: tuple[str, ...],
        module_name: str, dispatcher_name: str, call_kwargs: dict[str, Any],
        pack_args: bool = False, extra_ctx: dict[str, Any] | None = None,
        fallback_actions: tuple[str, ...] | None = None, fallback_keys: tuple[str, ...] = (),
        fallback_tool: str = "", fallback_plugin_label: str = "",
    ) -> Any:
        _resolve_id_kwargs(call_kwargs)
        if internal_registry.get(internal_name) is not None:
            forwarded = _split_for_params(call_kwargs, _tool_params(internal_registry, internal_name)) if pack_args else call_kwargs
            return await runner.run_async(internal_name, forwarded)
        try:
            dispatcher = getattr(importlib.import_module(module_name), dispatcher_name, None)
        except ImportError:
            dispatcher = None
        if callable(dispatcher):
            if pack_args:
                d_params = set(inspect.signature(dispatcher).parameters)
                d_kwargs = _split_for_params(call_kwargs, d_params)
                for pname in plugin_param_names:
                    if pname in d_params:
                        d_kwargs[pname] = plugin
                        break
                d_kwargs.update({k: v for k, v in (extra_ctx or {}).items() if k in d_params})
            else:
                d_kwargs = {plugin_param_names[0]: plugin, **(extra_ctx or {}), **call_kwargs}
            res = dispatcher(**d_kwargs)
            return await res if inspect.isawaitable(res) else res
        if fallback_actions is None:
            name = fallback_plugin_label or internal_name
            raise ToolInputError(f"{name} 不可用")
        action = call_kwargs["action"]
        if action == "help":
            return {"ok": True, "tool": fallback_tool, "action": "help", "actions": list(fallback_actions)}
        if action == "status":
            fn = _sidecar_status_callable(plugin)
            if fn is not None:
                res = fn()
                return _sidecar_status_payload(await res if inspect.isawaitable(res) else res)
            return {"ok": True, "action": "status", "enabled": True}
        if action not in fallback_actions:
            value, available, tool = action, ", ".join(fallback_actions), fallback_tool
            text = _did_you_mean(action, fallback_actions)
            raise ToolInputError(f"未知 {tool} action={value!r}{text}；支持：{available}")
        payload = {**{k: call_kwargs[k] for k in fallback_keys if call_kwargs.get(k) is not None}, **dict(call_kwargs.get("args") or {})}
        if callable(run_job := getattr(plugin, "run_job", None)):
            res = run_job(action, payload)
            res = await res if inspect.isawaitable(res) else res
            return res if isinstance(res, dict) else {"ok": True, "result": res}
        name = fallback_plugin_label
        raise ToolInputError(f"{name} 不可用：缺少 run_job 接口")

    # 1. files
    async def files(
        action: str, file_id: str | None = None, paths: list[str] | None = None,
        filename: str | None = None, path: str | None = None,
        goal: str | None = None, args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "files", _FILES_ACTIONS, param_name="action")
        canonical = _FILES_ACTION_ALIASES.get(action, action)
        internal_name = _FILES_ACTIONS.get(canonical)
        if internal_name is None:
            value, available = action, ", ".join(sorted(_FILES_ACTIONS))
            text = _did_you_mean(action, (*_FILES_ACTIONS, *_FILES_ACTION_ALIASES, "help"))
            raise ToolInputError(f"未知 files action={value!r}{text}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        params = _tool_params(internal_registry, internal_name)
        upload_warning: str | None = None
        if filename is not None:
            _merge_no_conflict(call_kwargs, "filename", filename, "files")
        if canonical == "upload_create":
            arg_path = call_kwargs.pop("path", None)
            alt_path = call_kwargs.pop("file_path", None)
            raw_path = path if path is not None else (arg_path if arg_path is not None else alt_path)
            raw_name = call_kwargs.pop("name", None) if "name" not in params else None
            if not call_kwargs.get("filename"):
                if raw_path is not None:
                    basename = _extract_upload_basename(raw_path)
                    if basename is None:
                        raise ToolInputError("upload_create 无法读取客户端本地路径；请传入 filename='<文件名>' 或 args={'filename': '<文件名>'} 获取上传票据后再通过 HTTP PUT 上传文件")
                    call_kwargs["filename"] = basename
                    upload_warning = f"已从 path 提取文件名 {basename!r} 生成上传票据；服务端无法直接读取客户端本地路径，请使用返回的 url/headers 通过 HTTP PUT（参见 example）上传本地文件。"
                elif isinstance(raw_name, str) and raw_name.strip():
                    call_kwargs["filename"] = raw_name.strip()
        elif path is not None:
            if "path" in params:
                call_kwargs.setdefault("path", path)
            elif "paths" in params and paths is None and not call_kwargs.get("paths"):
                call_kwargs["paths"] = [path]
        for k, v in (("file_id", file_id), ("paths", paths)):
            if v is not None and k in params:
                call_kwargs.setdefault(k, v)
        _resolve_id_kwargs(call_kwargs)
        del goal
        result = await runner.run_async(internal_name, call_kwargs)
        return {**result, "warning": upload_warning} if upload_warning and isinstance(result, dict) else result

    # 2. program
    async def program(
        action: str, program_id: str | None = None, file_id: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "program", _PROGRAM_ACTIONS, param_name="action")
        internal_name = _PROGRAM_ACTIONS.get(action)
        if internal_name is None:
            value, available = action, ", ".join(sorted(_PROGRAM_ACTIONS))
            text = _did_you_mean(action, (*_PROGRAM_ACTIONS, "help"))
            raise ToolInputError(f"未知 program action={value!r}{text}；支持：{available}、help")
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
        for k, v in (("program_id", program_id), ("file_id", file_id)):
            if v is not None and k in params:
                call_kwargs.setdefault(k, v)
        _resolve_id_kwargs(call_kwargs)
        return await runner.run_async(internal_name, call_kwargs)

    # 3. search
    async def search(
        program_id: str, kind: str, query: str | None = None, hex_pattern: str | None = None,
        focus: str | None = None, limit: int = 50, offset: int = 0, args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            smap = {k: ("memory_search_immediate" if k == "constant" and internal_registry.get("memory_search_constant") is None else v[0]) for k, v in _SEARCH_KINDS.items()}
            hp = _build_help(internal_registry, "search", smap, param_name="kind")
            for sk, detail in hp["details"].items():
                if (t := internal_registry.get(smap[sk])) is not None:
                    accepted = [p for p in inspect.signature(t.handler).parameters if p != "program_id"]
                    if sk == "memory" and "split_immediate" not in accepted:
                        accepted.append("split_immediate")
                    detail["args"] = accepted
                if (qp := _SEARCH_KINDS[sk][1]) is not None:
                    detail["query_param"] = qp
            return hp
        kind, default_objc_kind = _SEARCH_ALIASES.get(kind, (kind, None))
        spec = _SEARCH_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_SEARCH_KINDS))
            text = _did_you_mean(kind, (*_SEARCH_KINDS, *_SEARCH_ALIASES, "help"))
            raise ToolInputError(f"未知 search kind={kind!r}{text}；支持：{available}、help")
        internal_name, query_param, limit_param, offset_param = spec
        call_kwargs = _copy_args(args)
        if kind == "constant" and internal_registry.get("memory_search_constant") is None:
            internal_name = "memory_search_immediate"
            if "include_literal_loads" in _explicit_tool_params(internal_registry, "memory_search_immediate"):
                call_kwargs.setdefault("include_literal_loads", True)
        call_kwargs.pop("triage", None)
        split_immediate = bool(call_kwargs.pop("split_immediate", False))
        if kind == "memory" and "hex_pattern" not in call_kwargs and "pattern" in call_kwargs:
            call_kwargs["hex_pattern"] = call_kwargs.pop("pattern")
        if hex_pattern is not None:
            if kind == "memory":
                _merge_no_conflict(call_kwargs, "hex_pattern", hex_pattern, "search")
            query = hex_pattern if query is None else query
        if limit_param == "max_results" and "max_results" not in call_kwargs and "limit" in call_kwargs:
            call_kwargs["max_results"] = call_kwargs.pop("limit")
        if query_param is not None and query_param not in call_kwargs and "query" in call_kwargs:
            call_kwargs[query_param] = call_kwargs.pop("query")
        if kind == "memory" and split_immediate and (query is not None or call_kwargs.get("value") is not None):
            internal_name, query_param, limit_param, offset_param = _SEARCH_KINDS["immediate"]
            for dst_k, src_k in (("value", "hex_pattern"), ("limit", "max_results")):
                src_v = call_kwargs.pop(src_k, None)
                if dst_k not in call_kwargs and src_v is not None:
                    call_kwargs[dst_k] = src_v
            call_kwargs.pop("align", None)
        call_kwargs["program_id"] = program_id
        if internal_name == "objc_classes":
            if default_objc_kind is not None:
                call_kwargs.setdefault("kind", default_objc_kind)
            elif call_kwargs.get("kind") in {"objc_classes", "objc"}:
                call_kwargs["kind"] = "classes"
        if query is not None and query_param is not None:
            call_kwargs.setdefault(query_param, query)
        if limit_param is not None:
            call_kwargs.setdefault(limit_param, limit)
        mem_offset = 0
        if internal_name == "memory_search":
            raw_off = call_kwargs.pop("offset", None)
            mem_offset = int(offset if raw_off is None else raw_off)
            if mem_offset < 0:
                raise ToolInputError("search(kind='memory') 的 offset 不能为负数")
            if mem_offset > 0:
                eff_limit = int(call_kwargs.get("max_results", limit))
                if mem_offset + eff_limit > 1000:
                    raise ToolInputError("search(kind='memory') 的 offset + limit 不能超过 1000；请改用 args={'start_address': '<next_start_address>'} 游标分页")
                call_kwargs["max_results"] = mem_offset + eff_limit
        elif offset_param is not None:
            call_kwargs.setdefault(offset_param, offset)
        _resolve_id_kwargs(call_kwargs)
        del focus
        result = await runner.run_async(internal_name, call_kwargs)
        if internal_name in {"memory_search_immediate", "memory_search_constant"}:
            return _enrich_immediate_payload(result, call_kwargs.get("program_id"))
        if internal_name == "memory_search" and mem_offset > 0 and isinstance(result, dict) and isinstance(all_m := result.get("matches"), list):
            eff_limit = int(call_kwargs["max_results"]) - mem_offset
            next_start = all_m[mem_offset + eff_limit] if len(all_m) > mem_offset + eff_limit else result.get("next_address")
            out = {**result, "matches": all_m[mem_offset : mem_offset + eff_limit], "offset": mem_offset, "limit": eff_limit, "next_start_address": next_start}
            if isinstance(all_h := result.get("hits"), list):
                out["hits"] = all_h[mem_offset : mem_offset + eff_limit]
            return out
        return result

    # 4. xrefs
    async def xrefs(
        program_id: str | None = None, kind: str = "help", target: str | None = None,
        address: str | None = None, focus: str | None = None, depth: int = 1,
        limit: int = 50, triage: bool | None = None, args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            return _build_help(internal_registry, "xrefs", {k: v[0] for k, v in _XREFS_KINDS.items()}, param_name="kind")
        if program_id is None or not str(program_id).strip():
            raise ToolInputError("xrefs 必须提供 program_id（仅 kind='help' 可省略）")
        kind, default_dir = _XREFS_ALIASES.get(kind, (kind, None))
        spec = _XREFS_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_XREFS_KINDS))
            text = _did_you_mean(kind, (*_XREFS_KINDS, *_XREFS_ALIASES, "help"))
            raise ToolInputError(f"未知 xrefs kind={kind!r}{text}；支持：{available}、help")
        internal_name, target_param, supports_limit = spec
        call_kwargs = {**_copy_args(args), "program_id": program_id}
        if default_dir is not None:
            call_kwargs.setdefault("direction", default_dir)
        params = _tool_params(internal_registry, internal_name)
        if target_param is not None:
            resolved_t = _resolve_target_from_args(call_kwargs, target=target if target is not None else address, target_param=target_param, internal_params=params)
            if call_kwargs.get(target_param) is None and resolved_t is not None:
                if kind == "imports_resolve" and isinstance(resolved_t, str):
                    if (s := resolved_t.strip()) and s not in {"*", "all"}:
                        call_kwargs["names"] = [s]
                else:
                    call_kwargs[target_param] = resolved_t
        if supports_limit:
            call_kwargs.setdefault("limit", limit)
        if "depth" in params:
            call_kwargs.setdefault("depth", depth)
        _resolve_id_kwargs(call_kwargs)
        del focus, triage
        return await runner.run_async(internal_name, call_kwargs)

    # 5. decompile
    async def decompile(
        program_id: str, address: str | list[str] | None = None, max_chars: int = 24000,
        focus: str | None = None, triage: bool | None = None, force: bool = False,
        entry_point: str | None = None, target: str | list[str] | None = None,
        targets: list[str] | None = None, max_instructions: int | None = None,
        timeout_seconds: int | None = None, slice_addresses: list[Any] | None = None,
        hot_path_pcs: list[Any] | None = None, auto_synthesize: bool | None = None,
    ) -> Any:
        eff_address = next((x for x in (address, target, targets, entry_point) if x is not None), None)
        resolved_pid = _maybe_resolve_program_id(program_id) or program_id
        tparams = _tool_params(internal_registry, "decompile_function")
        has_force = force or "force" in tparams
        enrich_fn = _load_enricher("enrich_decompile_outline") if (_plugin_active(triage_plugin, check_config=False) and triage is not False) else None

        def _enrich(raw: Any) -> Any:
            code_text = str(raw.get("code") or raw.get("c") or raw.get("decompiled_c") or "") if isinstance(raw, dict) else ""
            if focus is not None or triage is True or (isinstance(raw, dict) and raw.get("truncated")) or len(code_text) >= 16_000:
                return enrich_fn(triage_plugin, resolved_pid, raw, focus=focus, triage=triage)  # type: ignore[misc]
            return raw

        async def _decompile_one(address: str) -> Any:
            kw: dict[str, Any] = {"program_id": resolved_pid, "address": address, "max_chars": max_chars}
            if has_force:
                kw["force"] = bool(force)
            for k, v in (
                ("max_instructions", max_instructions), ("timeout_seconds", timeout_seconds),
                ("slice_addresses", slice_addresses), ("hot_path_pcs", hot_path_pcs),
                ("auto_synthesize", auto_synthesize),
            ):
                if v is not None and k in tparams:
                    kw[k] = v
            try:
                return await runner.run_async("decompile_function", kw, post_unlock_enricher=_enrich if enrich_fn is not None else None)
            except ToolInputError as err:
                if "地址未包含在函数中" in str(err) and "function_create" not in str(err):
                    raise ToolInputError(
                        f"地址未包含在函数中：{address}（如确认为函数入口，请先调用 edit(action='function_create') 创建函数，或用 ghidra.disassemble 查看汇编）"
                    ) from err
                raise

        if isinstance(eff_address, list):
            return await _run_batch(eff_address, tool="decompile", label="address", maximum=16, empty_item_error="空地址", worker=_decompile_one, base_result={"program_id": resolved_pid})
        if eff_address is None or not str(eff_address).strip():
            raise ToolInputError("decompile 必须提供 address（或别名 target / targets / entry_point）")
        return await _decompile_one(str(eff_address))

    # 6. inspect
    async def inspect_tool(
        program_id: str, kind: str, target: str | list[str] | None = None,
        address: str | list[str] | None = None, start: str | list[str] | None = None,
        length: int | None = None,
        filter_pattern: str | None = None, context_lines: int | None = None,
        length_bytes: int | None = None, max_sites: int | None = None,
        limit: int | None = None, extract: dict[str, Any] | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            hp = _build_help(internal_registry, "inspect", {k: v[0] for k, v in _INSPECT_KINDS.items()}, param_name="kind")
            hp["supported"] = sorted({*hp["supported"], "binary"})
            return hp
        kind = _INSPECT_ALIASES.get(kind, kind)
        eff_target = next((v for v in (target, address, start) if v is not None), None)
        if length is not None and length_bytes is not None and length != length_bytes:
            raise ToolInputError("inspect 参数冲突：顶层 length 与 length_bytes 同时传入且值不同，请只在一处提供")
        eff_length = length if length is not None else length_bytes
        if isinstance(eff_target, list) and kind in _INSPECT_BATCH_KINDS:
            resolved_pid = _maybe_resolve_program_id(program_id) or program_id
            return await _run_batch(
                eff_target, tool="inspect", label="target", maximum=32, empty_item_error="空目标",
                worker=lambda t_str: inspect_tool(
                    program_id=resolved_pid, kind=kind, target=t_str, length=length,
                    filter_pattern=filter_pattern, context_lines=context_lines,
                    length_bytes=length_bytes, max_sites=max_sites,
                    limit=limit, extract=extract, args=args,
                ),
                base_result={"program_id": resolved_pid, "kind": kind},
            )
        if kind == "binary":
            resolved_pid = _maybe_resolve_program_id(program_id) or program_id
            fmt = ""
            if workspace is not None:
                try:
                    fmt = str(workspace.get(resolved_pid).getCurrentProgram().getExecutableFormat() or "").lower()
                except Exception:
                    fmt = ""
            if "portable executable" in fmt or fmt == "pe":
                target_internal, fmt_key = "pe_info", "pe"
            elif "elf" in fmt:
                target_internal, fmt_key = "elf_info", "elf"
            elif "mach-o" in fmt or "macho" in fmt:
                target_internal, fmt_key = "macho_info", "macho"
            else:
                raise ToolInputError("无法自动识别程序格式以执行 inspect(kind='binary')；请显式指定 pe、elf 或 macho")
            res = await runner.run_async(target_internal, {**_copy_args(args), "program_id": resolved_pid})
            return {"format": fmt_key, **res} if isinstance(res, dict) and "format" not in res else res
        if kind == "symbols":
            kw = {**_copy_args(args), "program_id": program_id}
            rsym = _resolve_target_from_args(kw, target=eff_target, target_param="contains", internal_params=_tool_params(internal_registry, "symbols_list"))
            if kw.get("contains") is None and rsym is not None:
                kw["contains"] = rsym
            _normalize_inspect_count(kw, "symbols_list")
            _resolve_id_kwargs(kw)
            return await runner.run_async("symbols_list", kw)
        spec = _INSPECT_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_INSPECT_KINDS))
            text = _did_you_mean(kind, (*_INSPECT_KINDS, *_INSPECT_ALIASES, *_INSPECT_EXTRA_KINDS))
            raise ToolInputError(f"未知 inspect kind={kind!r}{text}；支持：{available}、help")
        internal_name, target_param, needs_pid = spec
        kw = _copy_args(args)
        if needs_pid:
            kw["program_id"] = program_id
        params = _tool_params(internal_registry, internal_name)
        if kind == "call_sites" and target_param is not None and target_param not in params and "target" in params:
            target_param = "target"
        if target_param is not None:
            rt = _resolve_target_from_args(kw, target=eff_target, target_param=target_param, internal_params=params, fallback_keys=("address", "start", "target", "symbol"))
            if kw.get(target_param) is None and rt is not None:
                kw["names" if (kind in {"swift_demangle", "demangle"} and isinstance(rt, str)) else target_param] = (
                    [rt] if (kind in {"swift_demangle", "demangle"} and isinstance(rt, str)) else rt
                )
        if kind == "disassemble":
            for lbl, val in (("filter_pattern", filter_pattern), ("context_lines", context_lines), ("extract", extract)):
                _merge_no_conflict(kw, lbl, val, "inspect")
            if eff_length is not None:
                for ex_k in ("length", "length_bytes"):
                    if (ex := kw.get(ex_k)) is not None and ex != eff_length:
                        raise ToolInputError("inspect 参数冲突：顶层 length/length_bytes 与 args 中长度参数同时传入且值不同，请只在一处提供")
                kw["length_bytes" if "length_bytes" in params else "length"] = eff_length
            if "length_bytes" in kw and "length_bytes" not in params and "length" in params:
                kw.setdefault("length", kw.pop("length_bytes"))
        elif kind == "call_sites" and (eff_sites := max_sites if max_sites is not None else limit) is not None:
            if (ex := kw.get("max_sites")) is not None and ex != eff_sites:
                raise ToolInputError("inspect 参数冲突：顶层 max_sites/limit 与 args['max_sites'] 同时传入且值不同，请只在一处提供")
            kw["max_sites"] = eff_sites
        elif kind == "memory":
            if eff_length is not None:
                if (ex := kw.get("length")) is not None and ex != eff_length:
                    raise ToolInputError("inspect 参数冲突：顶层 length/length_bytes 与 args['length'] 同时传入且值不同，请只在一处提供")
                kw["length"] = eff_length
            if "size" in kw and "size" not in params:
                kw.setdefault("length", kw.pop("size"))
            kw.setdefault("length", 64)
        elif eff_length is not None and "length" in params:
            _merge_no_conflict(kw, "length", eff_length, "inspect")
        _normalize_inspect_count(kw, internal_name)
        _resolve_id_kwargs(kw)
        return await runner.run_async(internal_name, kw)

    # 7. edit
    async def edit(
        program_id: str, action: str, target: str | None = None, address: str | None = None,
        name: str | None = None, args: dict[str, Any] | None = None,
    ) -> Any:
        """Per-program serialized write entry point backed by Phase-Fair ProgramLocks RWLock (FIFO/phase-fair)."""
        if action == "help":
            hp = _build_help(internal_registry, "edit", _EDIT_ACTIONS, param_name="action")
            if isinstance(cs := hp.get("details", {}).get("comment_set"), dict):
                cs["args_hint"] = "args={'address': '0x...', 'text': '...'（或别名 'comment'）, 'kind': 'plate'|'eol'|'pre'|'post'|'repeatable'（默认 'plate'）}"
            return hp
        internal_name = _EDIT_ACTIONS.get(action)
        if internal_name is None:
            value, available = action, ", ".join(sorted(_EDIT_ACTIONS))
            text = _did_you_mean(action, (*_EDIT_ACTIONS, "help"))
            raise ToolInputError(f"未知 edit action={value!r}{text}；支持：{available}、help")
        kw = _copy_args(args)
        params = _explicit_tool_params(internal_registry, internal_name)
        if "target" in kw and "target" not in params and ("address" in params or not params):
            if (arg_t := kw.pop("target")) is not None:
                kw.setdefault("address", arg_t)
        addr_key = "function_address" if "address" not in params and "function_address" in params else "address"
        if address is not None:
            kw.setdefault(addr_key, address)
        if target is not None:
            kw.setdefault("target" if "target" in params and "address" not in params else addr_key, target)
        if name is not None:
            kw.setdefault("name", name)
        if action == "comment_set":
            if "text" not in kw and "comment" in kw:
                kw["text"] = kw.pop("comment")
            if kw.get("kind") is None:
                kw["kind"] = "plate"
        kw["program_id"] = program_id
        _resolve_id_kwargs(kw)
        return await runner.run_async(internal_name, kw)

    # 8. security_scan
    async def security_scan(
        program_id: str, categories: list[str] | None = None, limit: int = 200,
        triage: bool | None = None, engine: str = "builtin",
        yara_rules: str | None = None, yara_file_id: str | None = None,
    ) -> Any:
        resolved_pid = _maybe_resolve_program_id(program_id) or program_id
        if engine == "yara":
            from . import yara_engine

            store, rules_text = _resolve_file_store(), yara_rules
            if rules_text is None and yara_file_id is not None:
                if store is None:
                    raise ToolInputError("当前会话不支持通过 yara_file_id 读取规则，请直接传入 yara_rules")
                rules_text = store.blob_path(_maybe_resolve_file_id(yara_file_id) or yara_file_id).read_text(encoding="utf-8")
            if not rules_text:
                raise ToolInputError("engine='yara' 必须提供 yara_rules 或 yara_file_id")
            if (src_path := _resolve_yara_target_path(resolved_pid, store)) is None:
                raise ToolInputError("当前程序未保留磁盘源文件，无法运行 yara 扫描")
            try:
                return await asyncio.to_thread(yara_engine.scan_path_with_yara, src_path, rules_text, max_matches=max(1, min(int(limit), 500)))
            except yara_engine.YaraError as exc:
                raise ToolInputError("YARA 规则编译或扫描失败") from exc
        if engine != "builtin":
            raise ToolInputError("engine 必须是 builtin 或 yara")
        del triage
        return await runner.run_async("security_scan", {
            "program_id": resolved_pid, "categories": normalize_security_categories(categories), "limit": limit, "triage": False,
        })

    # 9. ghidra_exec
    async def ghidra_exec(
        code: str, timeout_seconds: float = 30.0, max_steps: int = 250_000,
        program_id: str | None = None,
    ) -> Any:
        if not isinstance(code, str) or not code.strip():
            raise ToolInputError("code 必须是非空 Python 脚本字符串")
        if not 1.0 <= float(timeout_seconds) <= 120.0:
            raise ToolInputError("timeout_seconds 必须在 1 到 120 秒之间")
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1_000 <= max_steps <= 500_000:
            raise ToolInputError("max_steps 必须在 1000 到 500000 之间")
        try:
            sandbox_mod = importlib.import_module("ghidra_mcp.code_sandbox")
            execute_fn, limits_cls = sandbox_mod.execute_sandbox_script, sandbox_mod.SandboxLimits
        except (ImportError, AttributeError) as exc:
            raise ToolInputError("ghidra_exec 沙箱模块（code_sandbox）尚未安装或不可用") from exc

        def _make_proxy(tool_name: str, handler: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(handler)

            def _proxy(*args: Any, **kw: Any) -> Any:
                call_kw = dict(sig.bind(*args, **kw).arguments) if args else dict(kw)
                _resolve_id_kwargs(call_kw)
                res = runner.run_sync(tool_name, call_kw)
                return _enrich_immediate_payload(res, call_kw.get("program_id")) if tool_name == "memory_search_immediate" else res

            _proxy.__name__ = tool_name
            return _proxy

        ghidra_api = {t.name: _make_proxy(t.name, t.handler) for t in internal_registry.all_tools()}
        if "disassemble" not in ghidra_api:
            def _disassemble_proxy(
                program_id: str, address: str, length: int | None = None, max_instructions: int | None = None,
                length_bytes: int | None = None, filter_pattern: str | None = None,
                context_lines: int = 2, extract: dict[str, Any] | None = None,
            ) -> Any:
                if length is not None and length_bytes is not None and length != length_bytes:
                    raise ToolInputError("length 与 length_bytes 不能同时提供且值不同")
                eff_len = length if length is not None else (length_bytes if length_bytes is not None else 64)
                selective = (filter_pattern is not None and bool(str(filter_pattern).strip())) or extract is not None
                if isinstance(eff_len, bool) or not isinstance(eff_len, int) or not 1 <= eff_len <= (131072 if selective else 65536):
                    if selective:
                        raise ToolInputError("length 必须在 1 到 131072 之间（已提供 filter_pattern/extract）")
                    raise ToolInputError("length 必须在 1 到 65536 之间（未过滤）；提供 filter_pattern 或 extract 时最大 131072")
                if max_instructions is not None and (isinstance(max_instructions, bool) or not isinstance(max_instructions, int) or not 1 <= max_instructions <= 4096):
                    raise ToolInputError("max_instructions 必须在 1 到 4096 之间")
                eff_max = min(4096, max(64, eff_len // 2)) if max_instructions is None else max_instructions
                resolved_pid = _maybe_resolve_program_id(program_id) or program_id
                if internal_registry.get("disassemble_range") is None:
                    return runner.run_sync("instructions_list", {"program_id": resolved_pid, "address": address, "limit": eff_max})
                dr_params = _tool_params(internal_registry, "disassemble_range")
                if "extract" in dr_params or "filter_pattern" in dr_params:
                    dr_kw: dict[str, Any] = {"program_id": resolved_pid, "address": address}
                    if "length" in dr_params:
                        dr_kw["length"] = eff_len
                    elif "length_bytes" in dr_params:
                        dr_kw["length_bytes"] = eff_len
                    for k, v in (("max_instructions", max_instructions), ("filter_pattern", filter_pattern), ("extract", extract)):
                        if v is not None and k in dr_params:
                            dr_kw[k] = v
                    if filter_pattern is not None and "filter_pattern" in dr_params and "context_lines" in dr_params:
                        dr_kw["context_lines"] = context_lines
                    return runner.run_sync("disassemble_range", dr_kw)
                def _call_dr(addr: str, clen: int, cmax: int) -> Any:
                    kw: dict[str, Any] = {"program_id": resolved_pid, "address": addr}
                    if "length" in dr_params:
                        kw["length"] = clen
                    if "max_instructions" in dr_params:
                        kw["max_instructions"] = cmax
                    return runner.run_sync("disassemble_range", kw)
                if eff_len <= 512 and eff_max <= 256:
                    return _call_dr(address, eff_len, eff_max)
                cursor, bytes_done, all_ins, stopped, first_req = address, 0, [], None, None
                while bytes_done < eff_len and len(all_ins) < eff_max:
                    chunk = _call_dr(cursor, min(512, eff_len - bytes_done), min(256, eff_max - len(all_ins)))
                    if not isinstance(chunk, dict) or not isinstance(chunk.get("instructions"), list):
                        return chunk
                    first_req = first_req or str(chunk.get("requested_address") or address)
                    ins = chunk["instructions"]
                    all_ins.extend(ins)
                    cbytes = int(chunk.get("bytes_disassembled") or sum(int(i.get("length") or 0) for i in ins if isinstance(i, dict)))
                    bytes_done += cbytes
                    if chunk.get("stopped_reason"):
                        stopped = str(chunk["stopped_reason"])
                        break
                    if not ins or cbytes <= 0 or not isinstance(last := ins[-1], dict) or "address" not in last:
                        break
                    try:
                        cursor = hex(int(str(last["address"]).split(":")[-1], 16) + max(1, int(last.get("length") or 1)))
                    except ValueError:
                        break
                return {
                    "requested_address": first_req or str(address), "length": eff_len,
                    "bytes_disassembled": bytes_done, "count": len(all_ins),
                    "truncated": bytes_done < eff_len and len(all_ins) >= eff_max,
                    "stopped_reason": stopped, "instructions": all_ins,
                }

            ghidra_api["disassemble"] = _disassemble_proxy

        resolved_store = _resolve_file_store()
        triage_api = _load_sandbox_api(
            triage_plugin, "ghidra_mcp.tools.triage_plugin_tools", "build_triage_sandbox_api",
            workspace, runner, optional_kw={"program_locks": getattr(runner, "_locks", None)}, check_config=False,
        )
        if triage_api is None and _plugin_active(triage_plugin, check_config=False) and callable(m := getattr(triage_plugin, "evaluate_batch", None)):
            triage_api = {"evaluate": m}
        emu_api = _load_sandbox_api(
            unidbg_plugin, "ghidra_mcp.tools.unidbg_plugin_tools", "build_emu_sandbox_api", workspace,
            optional_kw={"file_store": resolved_store, "program_open": lambda **kw: runner.run_sync("program_open", kw)},
        )
        jadx_api = _load_sandbox_api(jadx_plugin, "ghidra_mcp.tools.jadx_plugin_tools", "build_jadx_sandbox_api", optional_kw={"file_store": resolved_store, "workspace": workspace})
        sym_api = _load_sandbox_api(symexec_plugin, "ghidra_mcp.tools.symexec_plugin_tools", "build_sym_sandbox_api", optional_kw={"workspace": workspace})
        wasm_api, wasm_docs = _build_sidecar_api_and_docs(
            wasm_plugin, module_name="ghidra_mcp.tools.wasm_plugin_tools", builder_name="build_wasm_sandbox_api",
            docs_attr="WASM_SANDBOX_DOCS", namespace="wasm", tool_name="wasm_analyze",
            fallback_actions=_WASM_FALLBACK_ACTIONS, fallback_docs=_WASM_FALLBACK_DOCS, file_store=resolved_store, workspace=workspace,
        )
        js_api, js_docs = _build_sidecar_api_and_docs(
            js_plugin, module_name="ghidra_mcp.tools.js_plugin_tools", builder_name="build_js_sandbox_api",
            docs_attr="JS_SANDBOX_DOCS", namespace="js", tool_name="js_analyze",
            fallback_actions=_JS_FALLBACK_ACTIONS, fallback_docs=_JS_FALLBACK_DOCS, file_store=resolved_store, workspace=workspace,
        )
        extra_ns = {
            k: v for k, v in (
                ("emu", emu_api), ("jadx", jadx_api), ("sym", sym_api),
                ("dotnet", dotnet_actions.sandbox_api() if dotnet_actions is not None else None),
                ("wasm", wasm_api), ("js", js_api),
            ) if v
        }
        api_docs = _build_api_docs(internal_registry, triage_api, extra_ns)
        for api, docs in ((wasm_api, wasm_docs), (js_api, js_docs)):
            if api and docs:
                api_docs.update(docs)
        api_docs.setdefault(
            "disassemble",
            "ghidra.disassemble(program_id: str, address: str, length: int | None = None, max_instructions: int | None = None, "
            "length_bytes: int | None = None, filter_pattern: str | None = None, context_lines: int = 2, extract: dict[str, Any] | None = None) "
            "— 反汇编指定地址起最多 65536 字节区间（提供 filter_pattern 或 extract 时最多 131072 字节；支持未归属函数的平坦块）",
        )
        exec_kw: dict[str, Any] = {
            "ghidra_api": ghidra_api,
            "triage_api": triage_api,
            "api_docs": api_docs,
            "limits": limits_cls(max_steps=max_steps, timeout_seconds=float(timeout_seconds)),
            **({"extra_namespaces": extra_ns} if extra_ns else {}),
        }
        if isinstance(program_id, str) and program_id.strip():
            resolved_exec_pid = _maybe_resolve_program_id(program_id.strip()) or program_id.strip()
            exec_params = inspect.signature(execute_fn).parameters
            if "program_id" in exec_params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in exec_params.values()):
                exec_kw["program_id"] = resolved_exec_pid
        try:
            return await asyncio.to_thread(execute_fn, code, **exec_kw)
        except Exception as exc:
            if any(m in str(exc) for m in ("currentProgram", "getCurrentProgram", "toAddr", "currentAddress")):
                raise ToolInputError(
                    "ghidra_exec 沙箱不注入原始 Ghidra 脚本全局变量（如 currentProgram / toAddr）；"
                    "请改用 ghidra.* API（例如 ghidra.disassemble(program_id, address, length=64)、"
                    "ghidra.memory_read(...)、ghidra.decompile_function(...)），调用 help() 查看完整列表。"
                ) from exc
            raise

    triage_on = _plugin_active(triage_plugin, check_config=False)
    ghidra_exec_plugins = "".join(
        text for active, text in (
            (triage_on, "triage（filter/classify/evaluate）、"),
            (_plugin_active(unidbg_plugin), "emu（unidbg：unpack/call/snippet/batch_oracle/dump/trace[fold_trace]/resolve_indirect/rules/status）、"),
            (_plugin_active(jadx_plugin), "jadx（Delamain：ensure/info/search/source/call_graph/batch_source/batch_methods/resources/jni_bridge/route）、"),
            (_plugin_active(symexec_plugin), "sym（Z3+Capstone：simplify_mba/prove_opaque/solve_path/flip_branch/slice_trace/solve_indirect/solve_constraints/status）、"),
            (dotnet_actions is not None, "dotnet（DotNetMCP：triage/decompile/pinvoke_bridge/help 等）、"),
            (_plugin_active(wasm_plugin), "wasm（WebAssembly：inspect/decompile/disasm/strings/search/call/batch_oracle/memory_dump/status/help）、"),
            (_plugin_active(js_plugin), "js（JS/JSVMP：inspect/simplify/deobfuscate/detect_vmp/env_probe/trace/batch_oracle/status/help）、"),
        ) if active
    )
    for name, fn, lane, ann, desc in (
        ("files", files, "control", _WRITE_TOOL,
         "文件与安装包（IPA/APK/dyld）管理入口。\n\n"
         "输入输出与副作用：action 支持 upload_create/download_create/list/inspect/delete/extract/ipa_inspect/apk_inspect/dyld_cache_images/help；可选顶层 file_id（>=8 位前缀）、paths（extract 成员列表）与 args；upload_create/delete/extract 写文件区，其余只读。\n\n"
         "示例：files(action='list')；files(action='extract', file_id='<id>', paths=['Payload/App.app/App'])。\n"
         "何时使用：上传二进制、查看文件、探索或解压 IPA/APK/压缩包时调用；不确定参数传 action='help'。"),
        ("program", program, "ghidra", _MUTABLE_LIFECYCLE,
         "程序会话生命周期、分析与导出入口。\n\n"
         "输入输出与副作用：action 支持 open/list/info/close/delete/loaders/export/analysis_start/analysis_status/analysis_cancel/analyzers_list/analyzer_run/load_symbols/diff/help；可选 program_id、file_id（>=8 位前缀）与 args；list 默认仅返回当前已打开会话（传 args={'include_restorable': True} 包含可恢复程序）；delete 传 args={'force': True} 一步关闭并删除；open/close/delete/analysis_start/analyzer_run 有写/分析副作用，其余只读。\n\n"
         "示例：program(action='open', file_id='<id>')；program(action='analysis_start', program_id='<id>', args={'profile': 'fast'})。\n"
         "何时使用：打开/恢复程序、查进度、导出或删除项目时调用；不确定参数传 action='help'。"),
        ("search", search, "ghidra", _READ_ONLY,
         "程序内全域只读检索（SQLite 索引 + ARM64 mmap）。\n\n"
         "输入输出与副作用：输入 program_id、kind（functions/strings/symbols/memory/bytes/immediate/constant/imports_exports/objc_classes/swift_types/rtti/syscalls/jni_natives/data/blocks/data_types/comments/bookmarks/tags/ollvm/magic_tables/computed_const/help，别名 funcs/string/symbol）、可选 query、focus、limit、offset 与 args；immediate/constant 支持 window(1-64) 与 value；memory/bytes 支持 hex_pattern（或 args.pattern）、max_results、start_address、split_immediate（True 路由到 ARM64 MOVZ/MOVN+MOVK 拆分立即数检索）；只读。\n\n"
         "何时使用：查找函数/字符串/符号/字节模式/ObjC/Swift/JNI/立即数与字面量池常量时调用；不确定参数传 kind='help'。"),
        ("xrefs", xrefs, "ghidra", _READ_ONLY,
         "交叉引用、调用图、CFG 与跨库导入解析入口。\n\n"
         "输入输出与副作用：输入 program_id、kind（references/objc_xrefs/call_graph/cfg/imports_resolve/help，别名 to/from/callers/callees/callgraph）、target、depth、limit 与 args；只读直返。\n\n"
         "何时使用：追踪字符串/地址/ObjC 选择子引用、上下游调用图、基本块 CFG 或跨库符号解析时调用；不确定参数传 kind='help'。"),
        ("decompile", decompile, "ghidra", _READ_ONLY,
         "函数反编译入口（支持单地址或最多 16 地址批量并发）。\n\n"
         f"输入输出与副作用：输入 program_id、address（单地址或地址列表 <=16，别名 target/targets/entry_point）、max_chars（默认 24000）、{'可选 focus/triage/force、' if triage_on else '可选 focus/force、'}timeout_seconds（1-300）、max_instructions（1000-10000000，超大/混淆函数提高预算重试）与 slice_addresses/hot_path_pcs（按目标地址或热路径 PC 切片反编译）；反编译失败/超时/被混淆门禁拦截时返回 degraded_skeleton（调用目标、字符串、全局引用、魔数常量与 OLLVM 信号）及 next_step；批量列表逐项隔离返回 {{address, ok, ...}}；只读。\n\n"
         f"何时使用：精读已锁定函数 C 伪代码或一次并发反编译少量候选（<=16）；更多候选请用 ghidra_exec{' 或 triage 筛选。' if triage_on else ' 筛选。'}"),
        ("inspect", inspect_tool, "ghidra", _READ_ONLY,
         "底层细节检查入口（支持批量 target <=32）。\n\n"
         "输入输出与副作用：输入 program_id、kind（function/function_at/function_containing/instructions/disassemble/pcode/memory/data/variables/binary/macho/elf/pe/demangle/swift_demangle/data_type/falsify/deobfuscate/call_sites/help）、可选 target（function/memory/instructions/disassemble/data 支持列表 <=32 并发隔离返回）、顶层 length_bytes（memory 最大 1MB；disassemble 未过滤最大 64KB/65536B，配合 filter_pattern 或 extract 如 {'mnemonics':['bl','blr']} 最大 128KB/131072B）、call_sites（函数内调用点汇总，支持 max_sites/limit）与 args；只读。\n\n"
         "何时使用：核对指令、大范围平坦反汇编与助记符提取、调用点、P-code、原始内存、数据结构或二进制头时调用；不确定参数传 kind='help'。"),
        ("edit", edit, "ghidra", _WRITE_TOOL,
         "程序写操作入口（重命名、签名、类型、注释、补丁等）。\n\n"
         "输入输出与副作用：输入 program_id、action（function_rename/symbol_rename/function_signature/variable_update/comment_set/function_create/create_function/function_delete/function_body_add/data_type_define/data_type_apply/jni_apply_types/equate_set/tag_update/bookmark_set/memory_patch/apply_recovered/apply_deobfuscation/apply_unpack/revert_patch/help）、可选顶层 target/address/name 与 args；修改并持久化程序。\n\n"
         "并发语义：按 program_id 隔离的 Phase-Fair RWLock（ProgramLocks）保证同一程序并发写严格 FIFO 串行（支持 15+ 并行 Agent 安全写回），只读走 MVCC 免锁直读。\n\n"
         "何时使用：将逆向结论写回数据库时调用；批量写入优先用 ghidra_exec；不确定参数传 action='help'。"),
        ("security_scan", security_scan, "ghidra", _READ_ONLY,
         "规则驱动安全扫描（反调试、越狱/Root、加密常量、弱算法、TLS、密钥与 URL）。\n\n"
         "输入输出与副作用：输入 program_id、可选 categories、limit（默认 200）与 engine（builtin/yara）；短读锁只读扫描。\n\n"
         "何时使用：对 Mach-O/ELF/PE 做安全分诊并定位高危线索及其调用函数时调用。"),
        ("ghidra_exec", ghidra_exec, "ghidra", _WRITE_TOOL,
         "服务端零逃逸 Python 沙箱代码模式（Code Mode）：1 次调用编排多步流水线。\n\n"
         f"输入输出与副作用：输入 Python 脚本 code、timeout_seconds（1-120s，默认 30s）、max_steps（默认 250000）；注入 ghidra（全部底层 API 及 disassemble/search/xrefs/inspect/edit/memory_read_bytes/memory_read_batch；不注入 currentProgram/toAddr）、{ghidra_exec_plugins}parallel(fn, items, max_workers=8, ignore_errors=False)、help() 与安全内置函数；地址参数均支持 '0x...' 字符串或 Python int，返回值固定为 JSON 对象 {{result, logs, steps, ...}}；调用写 API 会修改程序。\n\n"
         f"何时使用：多步过滤、跨表关联、并发反编译或批量写回时优先使用；例：`parallel(lambda a: ghidra.decompile(pid, a), addrs[:16], ignore_errors=True)`；{'批量筛选优先用 `triage.filter` / `triage.classify`；' if triage_on else ''}调 `help()` 或 `dir(ghidra)` 查全部 API。"),
    ):
        public.register(ToolDefinition(name=name, description=desc, handler=fn, execution_lane=lane, scope="workspace", annotations=ann))

    if _plugin_active(unidbg_plugin):
        async def emulate(
            action: str, target: str | None = None, file_id: str | None = None, program_id: str | None = None,
            entry: str | None = None, arch: str = "auto", platform: str = "auto", profile: str | None = None,
            apk_path: str | None = None, call_args: list[Any] | None = None, batch_args: list[Any] | None = None,
            rules: dict[str, Any] | None = None, auto_stub: bool = True, limits: dict[str, Any] | None = None,
            open: bool = False, sha256: str | None = None, package_name: str | None = None,
            timeout_seconds: float | None = None, dump_address: str | int | None = None, dump_size: int | None = None,
            read_memory: list[dict[str, Any]] | None = None, capture_dirty: bool | None = None,
            br_offsets: list[Any] | None = None, br_regs: list[str] | None = None, max_hits_per_site: int | None = None,
            setup_calls: list[dict[str, Any]] | None = None, stop_on_setup_error: bool | None = None,
            pre_state: dict[str, Any] | None = None,
            memory_writes: list[dict[str, Any]] | None = None, native_hooks: dict[str, Any] | list[Any] | None = None,
            address: str | int | None = None, size: int | None = None, backend: str | None = None,
            thumb: bool | None = None, deterministic_env: bool | dict[str, Any] | None = None,
            fold_trace: bool | None = None, dump_relocated_data: bool | None = None,
            inline_overlay: dict[str, Any] | list[Any] | None = None, code_hex: str | None = None,
            trace_mode: str | None = None, trace_include_init: bool | None = None,
            max_trace_entries: int | None = None, address_space: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            loc = dict(locals())
            merged = _copy_args(args)
            for lbl in _EMULATE_ARG_KEYS:
                _merge_no_conflict(merged, lbl, loc[lbl], "emulate")
            return await _dispatch_plugin_tool(
                internal_name="unidbg_emulate", plugin=unidbg_plugin, plugin_param_names=("plugin",),
                module_name="ghidra_mcp.tools.unidbg_plugin_tools", dispatcher_name="_dispatch_unidbg_action",
                call_kwargs={**{k: loc[k] for k in _EMULATE_TOP_KEYS}, "args": merged or None},
                extra_ctx={"workspace": workspace, "file_store": _resolve_file_store(), "program_open": lambda **kw: runner.run_async("program_open", kw)},
            )

        public.register(ToolDefinition(
            name="emulate", group="unidbg", scope="workspace", execution_lane="control", handler=emulate, annotations=_MUTABLE_LIFECYCLE,
            description=(
                "隔离 unidbg 动态仿真侧车统一入口（仅显式启用 unidbg 插件后暴露，严格锁外执行）。\n\n"
                "输入输出与副作用：按 action 分发到 unpack（.init_array/JNI_OnLoad 脱壳）、call（调用导出/JNI/偏移）、snippet（免完整装载直接仿真指令片段 code_hex 或 address+size）、batch_oracle（批量明文预言机）、dump（内存转储到共享 outbox 并入库）、trace（Unicorn2 指令追踪，支持 fold_trace=True 折叠循环与平坦化分发器）、resolve_indirect（定向单指令间接跳转边采集，自动换算 Ghidra VA/模块偏移）、rules（按 sha256/package_name 读写声明式 JSON JNI stub 规则）、unquarantine（解除毒样本隔离）、status（探测 worker 池状态）与 help；dump/unpack 在 open=True 时可自动入库并打开新程序，rules save/delete 会更新规则库。\n\n"
                "何时使用：遇到加壳二进制、加密字符串、孤立算术片段或复杂原生签名算法需动态仿真验证时调用；亦可在 ghidra_exec 沙箱中直接调用 emu.* 方法；不确定参数时传 action='help'。"
            ),
        ))

    if _plugin_active(jadx_plugin):
        async def jadx_analyze(
            action: str, program_id: str | None = None, file_id: str | None = None, path: str | None = None,
            sha256: str | None = None, query: str | None = None, kind: str | None = None,
            class_name: str | None = None, method_name: str | None = None, method_signature: str | None = None,
            field_name: str | None = None, package: str | None = None, exclude: str | None = None,
            match_mode: str | None = None, smali: bool = False, include_snippet: bool = False,
            context_lines: int | None = None, chunk: int | None = None, offset: int | None = None,
            count: int | None = None, limit: int | None = None, min_length: int | None = None,
            mode: str | None = None, instance_id: str | None = None, timeout_seconds: float | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            loc = dict(locals())
            return await _dispatch_plugin_tool(
                internal_name="jadx_analyze", plugin=jadx_plugin, plugin_param_names=("plugin",),
                module_name="ghidra_mcp.tools.jadx_plugin_tools", dispatcher_name="_dispatch_jadx_action",
                call_kwargs={**{k: loc[k] for k in _JADX_TOP_KEYS}, "args": _copy_args(args)},
                extra_ctx={"file_store": _resolve_file_store(), "workspace": workspace},
            )

        public.register(ToolDefinition(
            name="jadx_analyze", group="jadx", scope="workspace", execution_lane="control", handler=jadx_analyze, annotations=_MUTABLE_LIFECYCLE,
            description=(
                "多实例 Delamain (JADX) Java/APK 静态反编译侧车统一入口（仅显式启用 JADX 插件后暴露，sha256 粘性路由，支持直接传已打开 .so 的 program_id 自动回溯父 APK 与惰性加载，严格锁外执行）。\n\n"
                "输入输出与副作用：按 action 分发到 load、status、info（file|apk|package_tree|class|methods|fields|symbol|diag|warmup）、native_surface、jni_bridge（融合 Java native_surface 与 Ghidra jni_natives/Unidbg 注释）、search（code 异步轮询|classes|methods|fields|symbols|strings 合并源码与 strings.xml）、source（支持 SIMPLE/FALLBACK 模式与失败自动降级 Smali）、xrefs、call_graph（callers_chain|callees_chain|method_callees|export）、batch（classes|methods|xrefs）、resources（manifest|strings|resolve_id|list|xml|config_strings）、manifest、attack_surface、route（只读白名单 GET 逃生舱）与 help；load 会在目标 Delamain 实例切换已加载 APK，其余动作只读。\n\n"
                "何时使用：分析 Android APK/DEX Java 层逻辑、映射 Java native 声明到 Ghidra .so 或定位导出攻击面时直接调用（切勿调用本地 jadx CLI）；亦可在 ghidra_exec 沙箱中直接调用 jadx.* 方法；不确定参数时传 action='help'。"
            ),
        ))

    if dotnet_actions is not None:
        register_dotnet_plugin_tools(public, dotnet_actions)

    if _plugin_active(symexec_plugin):
        async def sym_analyze(
            action: str, program_id: str | None = None, address: str | None = None, length: int | None = None,
            arch: str | None = None, timeout_seconds: float | None = None, target_reg: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            loc = dict(locals())
            merged = _copy_args(args)
            _merge_no_conflict(merged, "target_reg", target_reg, "sym_analyze")
            return await _dispatch_plugin_tool(
                internal_name="sym_analyze", plugin=symexec_plugin, plugin_param_names=("plugin",),
                module_name="ghidra_mcp.tools.symexec_plugin_tools", dispatcher_name="_dispatch_symexec_action",
                call_kwargs={**{k: loc[k] for k in _SYM_TOP_KEYS}, "args": merged or None},
                pack_args=True, extra_ctx={"workspace": workspace},
            )

        public.register(ToolDefinition(
            name="sym_analyze", group="symexec", scope="workspace", execution_lane="control", handler=sym_analyze, annotations=_READ_ONLY,
            description=(
                "隔离 Z3+Capstone+SymPy 有界符号执行与 MBA/不透明谓词去混淆侧车统一入口（仅显式启用 symexec 插件后暴露，严格锁外执行，只读）。\n\n"
                "输入输出与副作用：按 action 分发到 simplify_mba（MBA 表达式化简与 Z3 等价性证明）、prove_opaque（不透明谓词恒真/恒假判定与反例见证）、solve_path（有界路径约束求解）、flip_branch（基于动态执行轨迹逆推翻转指定条件分支所需输入）、slice_trace（指令追踪后向切片与化简）、solve_indirect（算术间接跳转目标解析）、solve_constraints（通用位向量约束求解）、status（worker 池状态）与 help；传入 program_id 与 address 时自动从 Ghidra 读取字节与架构；只读，不修改程序。\n\n"
                "何时使用：遇到 MBA 算术混淆、不透明谓词、分支条件翻转求解、算术间接跳转或需 Z3 约束求解时调用；亦可在 ghidra_exec 沙箱中直接调用 sym.* 方法；不确定参数时传 action='help'。"
            ),
        ))

    if _plugin_active(wasm_plugin):
        async def wasm_analyze(
            action: str, file_id: str | None = None, program_id: str | None = None, wasm_base64: str | None = None,
            export: str | None = None, function: str | None = None, timeout_seconds: float | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            loc = dict(locals())
            return await _dispatch_plugin_tool(
                internal_name="wasm_analyze", plugin=wasm_plugin, plugin_param_names=("wasm_plugin", "plugin"),
                module_name="ghidra_mcp.tools.wasm_plugin_tools", dispatcher_name="_dispatch_wasm_action",
                call_kwargs={**{k: loc[k] for k in _WASM_TOP_KEYS}, "args": _copy_args(args) or None},
                pack_args=True, extra_ctx={"file_store": _resolve_file_store(), "workspace": workspace},
                fallback_actions=_WASM_FALLBACK_ACTIONS, fallback_keys=("file_id", "program_id", "wasm_base64", "export", "function"),
                fallback_tool="wasm_analyze", fallback_plugin_label="wasm_plugin",
            )

        public.register(ToolDefinition(
            name="wasm_analyze", group="wasm", scope="workspace", execution_lane="control", handler=wasm_analyze, annotations=_READ_ONLY,
            description=(
                "隔离 WebAssembly (WASM) 静态反编译与有界动态执行侧车统一入口（仅显式启用 wasm 插件后暴露，严格锁外执行，只读）。\n\n"
                "输入输出与副作用：支持通过 file_id、program_id 或 wasm_base64 指定模块，按 action 分发到 inspect（模块段/导入/导出/函数与内存概览）、decompile（反编译为 C 风格伪代码，支持 optimize=True）、disasm（WAT 指令反汇编）、strings（数据段字符串提取）、search（函数/字符串/常量检索）、call（Wasmtime 有界调用导出函数，支持 auto_stub/max_fuel）、batch_oracle（批量输入动态预言机）、memory_dump（线性内存读取转储）、status（worker 池状态）与 help；只读，不修改程序。\n\n"
                "何时使用：分析 .wasm 模块需反编译、反汇编、字符串检索或有界动态调用导出函数时调用；亦可在 ghidra_exec 沙箱中直接调用 wasm.* 方法；不确定参数时传 action='help'。"
            ),
        ))

    if _plugin_active(js_plugin):
        async def js_analyze(
            action: str, file_id: str | None = None, code: str | None = None,
            js_base64: str | None = None, timeout_seconds: float | None = None,
            args: dict[str, Any] | None = None,
        ) -> Any:
            loc = dict(locals())
            return await _dispatch_plugin_tool(
                internal_name="js_analyze", plugin=js_plugin, plugin_param_names=("js_plugin", "plugin"),
                module_name="ghidra_mcp.tools.js_plugin_tools", dispatcher_name="_dispatch_js_action",
                call_kwargs={**{k: loc[k] for k in _JS_TOP_KEYS}, "args": _copy_args(args) or None},
                pack_args=True, extra_ctx={"file_store": _resolve_file_store(), "workspace": workspace},
                fallback_actions=_JS_FALLBACK_ACTIONS, fallback_keys=("file_id", "code", "js_base64"),
                fallback_tool="js_analyze", fallback_plugin_label="js_plugin",
            )

        public.register(ToolDefinition(
            name="js_analyze", group="js", scope="workspace", execution_lane="control", handler=js_analyze, annotations=_READ_ONLY,
            description=(
                "隔离 JS/JSVMP 静态反混淆与有界动态分析侧车统一入口（仅显式启用 js 插件后暴露，严格锁外执行，只读）。\n\n"
                "输入输出与副作用：支持通过 file_id、code 或 js_base64 指定脚本，按 action 分发到 inspect（结构/AST 复杂度与混淆特征概览）、simplify（安全常量折叠与 AST 化简）、deobfuscate（多阶段反混淆与控制流还原）、detect_vmp（识别 JSVMP 调度循环与字节码表）、env_probe（探测浏览器/宿主依赖，输出 missing_env 与 fap_recommended 补环境建议）、trace（有界动态轨迹采集，支持 fold_trace 折叠压缩）、batch_oracle（批量输入动态预言机）、status（worker 池状态）与 help；只读，不修改程序。\n\n"
                "何时使用：分析混淆 JS、JSVMP 虚拟机脚本或需探测缺失宿主环境与有界动态追踪时调用；亦可在 ghidra_exec 沙箱中直接调用 js.* 方法；不确定参数时传 action='help'。"
            ),
        ))

    return public
