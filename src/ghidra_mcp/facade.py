"""AI-Native 9 默认工具门面 + ghidra_exec Code Mode（底层全部委托给 66 项内部能力与锁安全执行器）。"""

from __future__ import annotations

from collections.abc import Callable
import importlib
import inspect
from typing import Any

from mcp.types import ToolAnnotations

from .registry import MAX_DEFAULT_TOOLS, ToolDefinition, ToolRegistry
from .server import InternalToolRunner
from .tools.navigation import ToolInputError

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

_PROGRAM_ACTIONS: dict[str, str] = {
    "open": "program_open",
    "list": "program_list",
    "info": "program_info",
    "close": "program_close",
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
    "instructions": ("instructions_list", "address", True),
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
}

_EDIT_ACTIONS: dict[str, str] = {
    "function_rename": "function_rename",
    "symbol_rename": "symbol_rename",
    "function_signature": "function_signature_set",
    "variable_update": "variable_update",
    "comment_set": "comment_set",
    "function_create": "function_create",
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


def _build_api_docs(internal_registry: ToolRegistry, triage_api: dict[str, Callable[..., Any]] | None) -> dict[str, str]:
    docs: dict[str, str] = {}
    for tool in internal_registry.all_tools():
        sig = str(inspect.signature(tool.handler))
        docs[tool.name] = f"ghidra.{tool.name}{sig} — {_first_line(tool.description)}"
    if triage_api:
        for name, fn in triage_api.items():
            try:
                sig = str(inspect.signature(fn))
            except (TypeError, ValueError):
                sig = "(...)"
            docs[f"triage.{name}"] = f"triage.{name}{sig}"
    return docs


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

    # Wave 1 合并前的轻量回退，确保沙箱在独立 worktree 中也能暴露核心 triage.* 能力。
    api: dict[str, Callable[..., Any]] = {}
    for attr, method_name in (
        ("evaluate", "evaluate_batch"),
        ("rank_functions", "rank_functions"),
        ("filter_findings", "filter_findings"),
        ("behavior_matrix", "behavior_matrix"),
        ("patch_diff", "patch_diff_triage"),
    ):
        method = getattr(triage_plugin, method_name, None)
        if callable(method):
            api[attr] = method
    return api or None


# ---- 门面注册入口 -------------------------------------------------------------------------------


def build_facade_registry(
    internal_registry: ToolRegistry,
    runner: InternalToolRunner,
    *,
    workspace: Any | None = None,
    triage_plugin: Any | None = None,
    enabled_groups: tuple[str, ...] = (),
) -> ToolRegistry:
    """构建公开的 <=10 工具 AI-Native MCP 门面注册表（9 默认工具 + 1 可选 triage 工具）。"""

    public = ToolRegistry(enabled_groups=enabled_groups, max_default_tools=MAX_DEFAULT_TOOLS)

    # 1. files
    def files(
        action: str,
        file_id: str | None = None,
        goal: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "files", _FILES_ACTIONS, param_name="action")
        internal_name = _FILES_ACTIONS.get(action)
        if internal_name is None:
            value = action
            available = ", ".join(sorted(_FILES_ACTIONS))
            raise ToolInputError(f"未知 files action={value!r}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        params = _tool_params(internal_registry, internal_name)
        if file_id is not None and "file_id" in params and "file_id" not in call_kwargs:
            call_kwargs["file_id"] = file_id

        enricher: Callable[[Any], Any] | None = None
        if goal and action in {"ipa_inspect", "apk_inspect"} and _triage_active(triage_plugin):
            enrich_fn = _load_enricher("enrich_package_members")
            if enrich_fn is not None:

                def _enrich_pkg(raw: Any) -> Any:
                    return enrich_fn(triage_plugin, action, raw, goal=goal)

                enricher = _enrich_pkg

        return runner.run_sync(internal_name, call_kwargs, post_unlock_enricher=enricher)

    # 2. program
    def program(
        action: str,
        program_id: str | None = None,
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
        params = _tool_params(internal_registry, internal_name)
        if program_id is not None and "program_id" in params and "program_id" not in call_kwargs:
            call_kwargs["program_id"] = program_id
        return runner.run_sync(internal_name, call_kwargs)

    # 3. search
    def search(
        program_id: str,
        kind: str,
        query: str | None = None,
        focus: str | None = None,
        limit: int = 50,
        offset: int = 0,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if kind == "help":
            return _build_help(
                internal_registry,
                "search",
                {k: v[0] for k, v in _SEARCH_KINDS.items()},
                param_name="kind",
            )
        spec = _SEARCH_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_SEARCH_KINDS))
            raise ToolInputError(f"未知 search kind={kind!r}；支持：{available}、help")
        internal_name, query_param, limit_param, offset_param = spec
        call_kwargs = _copy_args(args)
        triage_flag = call_kwargs.pop("triage", None)
        call_kwargs["program_id"] = program_id
        if query is not None and query_param is not None and query_param not in call_kwargs:
            call_kwargs[query_param] = query
        if limit_param is not None and limit_param not in call_kwargs:
            call_kwargs[limit_param] = limit
        if offset_param is not None and offset_param not in call_kwargs:
            call_kwargs[offset_param] = offset

        enricher: Callable[[Any], Any] | None = None
        if _triage_active(triage_plugin) and triage_flag is not False:
            enrich_fn = _load_enricher("enrich_search_result")
            hint_fn = _load_enricher("maybe_attach_triage_hint")
            if enrich_fn is not None or hint_fn is not None:

                def _enrich_search(raw: Any) -> Any:
                    current = raw
                    ran_enrich = False
                    if enrich_fn is not None and (focus is not None or triage_flag is True):
                        current = enrich_fn(
                            triage_plugin,
                            kind,
                            program_id,
                            current,
                            focus=focus,
                            triage=triage_flag,
                            runner=runner,
                        )
                        ran_enrich = True
                    if (
                        not ran_enrich
                        and hint_fn is not None
                        and _looks_high_cardinality(current, limit)
                    ):
                        current = hint_fn(
                            triage_plugin,
                            f"search:{kind}",
                            current,
                            extra={"kind": kind, "limit": limit, "offset": offset},
                        )
                    return current

                enricher = _enrich_search

        return runner.run_sync(internal_name, call_kwargs, post_unlock_enricher=enricher)

    # 4. xrefs
    def xrefs(
        program_id: str,
        kind: str,
        target: str | None = None,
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
        _XREFS_ALIASES: dict[str, tuple[str, str | None]] = {
            "to": ("references", "to"),
            "refs_to": ("references", "to"),
            "from": ("references", "from"),
            "refs_from": ("references", "from"),
            "callgraph": ("call_graph", None),
        }
        alias = _XREFS_ALIASES.get(kind)
        default_direction: str | None = None
        if alias is not None:
            kind, default_direction = alias
        spec = _XREFS_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_XREFS_KINDS))
            raise ToolInputError(f"未知 xrefs kind={kind!r}；支持：{available}、help")
        _ = depth  # 预留多跳深度参数；底层单跳查询保持稳定，多跳遍历推荐使用 ghidra_exec
        internal_name, target_param, supports_limit = spec
        call_kwargs = _copy_args(args)
        if default_direction is not None and "direction" not in call_kwargs:
            call_kwargs["direction"] = default_direction
        call_kwargs["program_id"] = program_id
        if target_param is not None and call_kwargs.get(target_param) is None:
            resolved_target = target if target is not None else call_kwargs.pop("target", None)
            if resolved_target is not None:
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

        enricher: Callable[[Any], Any] | None = None
        if _triage_active(triage_plugin) and triage is not False:
            enricher_name = {
                "call_graph": "enrich_call_graph",
                "references": "enrich_references",
                "objc_xrefs": "enrich_objc_xrefs",
            }.get(kind)
            enrich_fn = _load_enricher(enricher_name) if enricher_name else None
            if enrich_fn is not None:

                def _enrich_xrefs(raw: Any) -> Any:
                    return enrich_fn(
                        triage_plugin,
                        program_id,
                        raw,
                        focus=focus,
                        triage=triage,
                        runner=runner,
                    )

                enricher = _enrich_xrefs

        return runner.run_sync(internal_name, call_kwargs, post_unlock_enricher=enricher)

    # 5. decompile
    def decompile(
        program_id: str,
        address: str,
        max_chars: int = 24000,
        focus: str | None = None,
        triage: bool | None = None,
    ) -> Any:
        call_kwargs = {
            "program_id": program_id,
            "address": address,
            "max_chars": max_chars,
        }
        enricher: Callable[[Any], Any] | None = None
        if _triage_active(triage_plugin) and triage is not False:
            enrich_fn = _load_enricher("enrich_decompile_outline")
            if enrich_fn is not None:

                def _enrich_decompile(raw: Any) -> Any:
                    code_text = ""
                    truncated = False
                    if isinstance(raw, dict):
                        code_text = str(raw.get("code") or raw.get("c") or raw.get("decompiled_c") or "")
                        truncated = bool(raw.get("truncated"))
                    if focus is not None or triage is True or truncated or len(code_text) >= 16_000:
                        return enrich_fn(
                            triage_plugin,
                            program_id,
                            raw,
                            focus=focus,
                            triage=triage,
                        )
                    return raw

                enricher = _enrich_decompile

        return runner.run_sync("decompile_function", call_kwargs, post_unlock_enricher=enricher)

    # 6. inspect
    def inspect_tool(
        program_id: str,
        kind: str,
        target: str | None = None,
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
        if kind == "binary":
            call_kwargs = _copy_args(args)
            call_kwargs["program_id"] = program_id
            fmt_label = ""
            if workspace is not None:
                try:
                    api = workspace.get(program_id)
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
            result = runner.run_sync(target_internal, call_kwargs)
            if isinstance(result, dict) and "format" not in result:
                return {"format": fmt_key, **result}
            return result
        if kind == "symbols":
            call_kwargs = _copy_args(args)
            call_kwargs["program_id"] = program_id
            if target is not None and "contains" not in call_kwargs:
                call_kwargs["contains"] = target
            return runner.run_sync("symbols_list", call_kwargs)
        spec = _INSPECT_KINDS.get(kind)
        if spec is None:
            available = ", ".join(sorted(_INSPECT_KINDS))
            raise ToolInputError(f"未知 inspect kind={kind!r}；支持：{available}、help")
        internal_name, target_param, needs_program_id = spec
        call_kwargs = _copy_args(args)
        if needs_program_id:
            call_kwargs["program_id"] = program_id
        if target_param is not None and call_kwargs.get(target_param) is None:
            resolved_target = target if target is not None else call_kwargs.pop("target", None)
            if resolved_target is not None:
                if kind in {"swift_demangle", "demangle"} and isinstance(resolved_target, str):
                    call_kwargs["names"] = [resolved_target]
                else:
                    call_kwargs[target_param] = resolved_target
        if kind == "memory" and "length" not in call_kwargs:
            call_kwargs["length"] = 64
        return runner.run_sync(internal_name, call_kwargs)

    # 7. edit
    def edit(
        program_id: str,
        action: str,
        args: dict[str, Any] | None = None,
    ) -> Any:
        if action == "help":
            return _build_help(internal_registry, "edit", _EDIT_ACTIONS, param_name="action")
        internal_name = _EDIT_ACTIONS.get(action)
        if internal_name is None:
            value = action
            available = ", ".join(sorted(_EDIT_ACTIONS))
            raise ToolInputError(f"未知 edit action={value!r}；支持：{available}、help")
        call_kwargs = _copy_args(args)
        call_kwargs["program_id"] = program_id
        return runner.run_sync(internal_name, call_kwargs)

    # 8. security_scan
    def security_scan(
        program_id: str,
        categories: list[str] | None = None,
        limit: int = 200,
        triage: bool | None = None,
        engine: str = "builtin",
        yara_rules: str | None = None,
        yara_file_id: str | None = None,
    ) -> Any:
        if engine == "yara":
            from . import yara_engine

            rules_text = yara_rules
            if rules_text is None and yara_file_id is not None:
                store = getattr(workspace, "_file_store", None)
                if store is None:
                    raise ToolInputError("当前会话不支持通过 yara_file_id 读取规则，请直接传入 yara_rules")
                rules_text = store.blob_path(yara_file_id).read_text(encoding="utf-8")
            if not rules_text:
                raise ToolInputError("engine='yara' 必须提供 yara_rules 或 yara_file_id")
            path_getter = getattr(workspace, "open_paths", None)
            src_path = path_getter().get(program_id) if callable(path_getter) else None
            if src_path is None:
                raise ToolInputError("当前程序未保留磁盘源文件，无法运行 yara 扫描")
            try:
                return yara_engine.scan_path_with_yara(
                    src_path, rules_text, max_matches=max(1, min(int(limit), 500))
                )
            except yara_engine.YaraError as exc:
                raise ToolInputError("YARA 规则编译或扫描失败") from exc
        if engine != "builtin":
            raise ToolInputError("engine 必须是 builtin 或 yara")
        call_kwargs: dict[str, Any] = {
            "program_id": program_id,
            "categories": categories,
            "limit": limit,
            "triage": False,
        }
        enricher: Callable[[Any], Any] | None = None
        if _triage_active(triage_plugin):
            should_triage = (
                triage
                if triage is not None
                else bool(getattr(getattr(triage_plugin, "config", None), "auto_security_scan", False))
            )
            if should_triage:
                enrich_fn = _load_enricher("enrich_security_scan")
                if enrich_fn is not None:

                    def _enrich_scan(raw: Any) -> Any:
                        return enrich_fn(
                            triage_plugin,
                            program_id,
                            raw,
                            triage=triage,
                            runner=runner,
                        )

                    enricher = _enrich_scan
                elif callable(getattr(triage_plugin, "enhance_security_scan", None)):

                    def _fallback_scan(raw: Any) -> Any:
                        return triage_plugin.enhance_security_scan(program_id, raw)

                    enricher = _fallback_scan

        return runner.run_sync("security_scan", call_kwargs, post_unlock_enricher=enricher)

    # 9. ghidra_exec
    def ghidra_exec(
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
                    call_kw = kw
                return runner.run_sync(tool_name, call_kw)

            _proxy.__name__ = tool_name
            return _proxy

        ghidra_api = {
            tool.name: _make_proxy(tool.name, tool.handler) for tool in internal_registry.all_tools()
        }
        triage_api = _build_triage_api(triage_plugin, workspace, runner)
        api_docs = _build_api_docs(internal_registry, triage_api)
        return execute_fn(
            code,
            ghidra_api=ghidra_api,
            triage_api=triage_api,
            api_docs=api_docs,
            limits=limits_cls(max_steps=max_steps, timeout_seconds=float(timeout_seconds)),
        )

    definitions = (
        ToolDefinition(
            name="files",
            description=(
                "文件与安装包（IPA/APK/dyld shared cache）管理统一入口。\n\n"
                "输入输出与副作用：按 action 路由到上传/下载票据、文件列表、归档检查、解压、IPA/APK 结构解析"
                "与 dyld 镜像查询（action 支持 upload_create、download_create、list、inspect、delete、"
                "extract、ipa_inspect、apk_inspect、dyld_cache_images、help）；可选 file_id 与 args 透传子参数；"
                "对 ipa_inspect/apk_inspect 传 goal 时在锁外自动推荐最相关成员；upload_create/delete/extract 会修改文件区，其余只读。\n\n"
                "何时使用：上传二进制、查看已上传文件、探索 IPA/APK/压缩包结构以决定打开哪个成员时调用；"
                "不确定参数时传 action='help'。"
            ),
            handler=files,
            execution_lane="control",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
        ToolDefinition(
            name="program",
            description=(
                "程序会话生命周期、分析任务与导出统一入口。\n\n"
                "输入输出与副作用：按 action 路由到打开/列出/查看信息/关闭程序、查询加载器、导出 C/头文件/GZF、"
                "启停与查询后台分析任务及分析器（action 支持 open、list、info、close、loaders、export、"
                "analysis_start、analysis_status、analysis_cancel、analyzers_list、analyzer_run、help）；"
                "可选 program_id 与 args 透传子参数；open/close/analysis_start/analyzer_run 会变更会话或触发分析，其余只读。\n\n"
                "何时使用：打开二进制、恢复重启前会话（action='list', args={'include_restorable': True}）、"
                "查看分析进度或导出产物时调用；不确定参数时传 action='help'。"
            ),
            handler=program,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_MUTABLE_LIFECYCLE,
        ),
        ToolDefinition(
            name="search",
            description=(
                "程序内全域检索统一入口（自动复用 SQLite 亚毫秒索引与 ARM64 零拷贝 mmap）。\n\n"
                "输入输出与副作用：输入 program_id、kind（functions、strings、symbols、memory、imports_exports、"
                "objc_classes、swift_types、jni_natives、data、blocks、data_types、comments、bookmarks、tags、help）、"
                "可选 query（自动映射到各子工具的 contains/hex_pattern/contains_type/address）、focus（触发锁外语义降噪/聚类）、"
                "limit、offset 与 args；只读，绝不修改程序；高基数截断时自动提示分诊建议。\n\n"
                "何时使用：查找函数、字符串、符号、ObjC 类、Swift 类型、JNI 方法、导入导出、内存字节模式或类型定义时调用；"
                "候选 > 10 时优先传 focus 或改用 triage / ghidra_exec；不确定参数时传 kind='help'。"
            ),
            handler=search,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="xrefs",
            description=(
                "交叉引用、调用图、控制流图与跨库导入解析统一入口。\n\n"
                "输入输出与副作用：输入 program_id、kind（references、objc_xrefs、call_graph、cfg、imports_resolve、help）、"
                "target（地址/ObjC 选择子/符号名）、可选 focus（触发锁外调用链/引用降噪）、depth、limit、triage 与 args；"
                "只读，锁外增强绝不阻塞程序锁。\n\n"
                "何时使用：追踪谁引用了某字符串/地址/ObjC 选择子、查看函数上下游调用图、获取基本块 CFG 或把导入符号解析到兄弟框架/.so 时调用；"
                "不确定参数时传 kind='help'。"
            ),
            handler=xrefs,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="decompile",
            description=(
                "一线函数反编译入口，支持超大函数锁外自动切片大纲导航。\n\n"
                "输入输出与副作用：输入 program_id、函数内 address、max_chars（默认 24000）、可选 focus 与 triage；"
                "返回函数身份与受限 C 伪代码；当代码 >= 16000 字符、被截断或传入 focus 时，在释放程序锁后自动附带语义大纲（triage_outline）；"
                "以 fast 档位分析的 ObjC 程序首次反编译某函数时可能按需解析该函数体消息引用，除此之外只读。\n\n"
                "何时使用：已锁定具体候选地址需要精读高层 C 逻辑时调用；候选 > 10 时严禁串行调用，先用 triage 或 ghidra_exec 筛选。"
            ),
            handler=decompile,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="inspect",
            description=(
                "底层细节检查统一入口（函数元信息、指令、P-code、原始内存、Mach-O/ELF 头、Swift demangle 等）。\n\n"
                "输入输出与副作用：输入 program_id、kind（function、instructions、pcode、memory、data、variables、"
                "macho、elf、swift_demangle、data_type、help）、可选 target（地址/符号名/类型路径）与 args；只读，不修改程序。\n\n"
                "何时使用：需要核对精确机器指令、P-code、原始内存字节、数据结构、Mach-O/ELF 加载命令与签名权限或还原 Swift 修饰名时调用；"
                "不确定参数时传 kind='help'。"
            ),
            handler=inspect_tool,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="edit",
            description=(
                "唯一的程序写操作入口（重命名、签名、类型定义/应用、注释、书签、标签、内存补丁等）。\n\n"
                "输入输出与副作用：输入 program_id、action（function_rename、symbol_rename、function_signature、"
                "variable_update、comment_set、function_create、function_delete、function_body_add、"
                "data_type_define、data_type_apply、jni_apply_types、equate_set、tag_update、bookmark_set、"
                "memory_patch、help）与 args；仅在执行写入时获取独占写锁并持久化变更，具有修改程序的副作用。\n\n"
                "何时使用：需要把逆向结论写回 Ghidra 数据库（重命名函数/符号、修正原型/变量类型、定义结构体、添加注释或修补指令）时调用；"
                "批量写入优先用 ghidra_exec 一次完成；不确定参数时传 action='help'。"
            ),
            handler=edit,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
        ToolDefinition(
            name="security_scan",
            description=(
                "规则驱动的一线安全扫描入口（反调试、越狱/Root、加密常量、弱算法、TLS、密钥与 URL）。\n\n"
                "输入输出与副作用：输入 program_id、可选 categories、limit（默认 200）与 triage（true/false/null）；"
                "在短读锁内完成规则扫描并立即释放锁，若启用服务端 AI 分诊则在锁外自动附加误报过滤与优先级摘要；只读，不修改程序。\n\n"
                "何时使用：拿到未知 Mach-O/ELF 后做安全分诊、快速定位高危线索及其调用函数（referenced_from）时调用。"
            ),
            handler=security_scan,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_READ_ONLY,
        ),
        ToolDefinition(
            name="ghidra_exec",
            description=(
                "服务端零逃逸 Python 沙箱代码模式（Code Mode）：1 次调用编排多步逆向流水线。\n\n"
                "输入输出与副作用：输入 Python 脚本 code、timeout_seconds（1-120s，默认 30s）与 max_steps（1000-500000，默认 250000）；"
                "沙箱内注入只读命名空间 ghidra（全部 66 项底层能力，经锁安全执行器调用）、triage（启用插件时可用）、"
                "parallel(fn, items, max_workers=8) 并发执行器、help(name=None) 签名查询及安全纯内置函数；"
                "返回 result 变量（或末表达式值）与日志；若脚本调用写入类 ghidra.* 方法则会产生相应程序写副作用。\n\n"
                "何时使用：凡需多步过滤、跨表关联、并发反编译多个候选、多跳调用图探索或批量重命名/打标时，"
                "优先用 ghidra_exec 在单轮内完成；多地址读取/反编译优先用内置 parallel() 并发而非串行 for 循环，"
                "例：`res = parallel(lambda a: ghidra.decompile_function(program_id=pid, address=a), addrs[:12])`；"
                "开启决策插件时可直接串联 triage.* 批量筛选（最高 5000 项自动并发分片、0 output tokens），"
                "例：`addrs = [f['entry_point'] for f in ghidra.functions_list(program_id=pid, limit=30)]; "
                "return triage.evaluate(program_id=pid, preset='algo_protocol_id', decompile_addresses=addrs)['results'][:5]`。"
                "执行 ghidra_exec(code='help()') 或 dir(ghidra) 查看全部可用 API。"
            ),
            handler=ghidra_exec,
            execution_lane="ghidra",
            scope="workspace",
            annotations=_WRITE_TOOL,
        ),
    )
    for definition in definitions:
        public.register(definition)
    return public
