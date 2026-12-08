"""服务端内置 AI 逆向协处理器统一工具注册（group="triage"，配置密钥后自动挂载）。"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import nullcontext
import json
from typing import Any

from mcp.types import ToolAnnotations

from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..triage_plugin import (
    TriagePlugin,
    _flatten_security_scan,
    list_rulesets,
    run_parallel_snippets,
)
from ..triage_presets import list_presets

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

_TRIAGE_ACTIONS = frozenset(
    {"rank_functions", "evaluate", "filter_findings", "behavior_matrix", "patch_diff", "help"}
)


def _adapt_runner(runner: Any | None) -> tuple[Callable[..., Any] | None, bool]:
    """适配各类内部工具执行器，返回 ``(call_tool, self_locking)``。

    当 ``runner`` 为 ``InternalToolRunner``（提供 ``run_sync(name, kwargs)``）时，
    其内部已按工具类型自动获取读/写锁与 MVCC 免锁直读，调用方不得再外层重复持读锁以防读写锁死锁。
    """

    if runner is None:
        return None, False
    if callable(runner):
        return runner, False
    run_sync = getattr(runner, "run_sync", None)
    if callable(run_sync):

        def _call_via_run_sync(tool_name: str, **kwargs: Any) -> Any:
            return run_sync(tool_name, kwargs)

        return _call_via_run_sync, True
    for attr in ("call", "invoke", "run"):
        fn = getattr(runner, attr, None)
        if callable(fn):
            return fn, False
    return None, False


def _collect_behavior_evidence(
    call_tool: Callable[..., Any] | None,
    program_id: str,
    *,
    file_id: str | None = None,
    lock_ctx_fn: Callable[[str], Any] | None = None,
) -> tuple[str, list[str], list[str]]:
    if call_tool is None:
        raise ToolInputError("内部证据采集通道不可用，无法执行 behavior_matrix")

    calls: list[tuple[str, str, dict[str, Any]]] = [
        ("program_info", "program_info", {"program_id": program_id}),
        ("security_scan", "security_scan", {"program_id": program_id, "limit": 200, "triage": False}),
        (
            "imports",
            "imports_exports_list",
            {"program_id": program_id, "kind": "imports", "limit": 200},
        ),
        (
            "libraries",
            "imports_exports_list",
            {"program_id": program_id, "kind": "libraries", "limit": 100},
        ),
        ("objc_classes", "objc_classes", {"program_id": program_id, "limit": 100}),
        ("strings", "strings_list", {"program_id": program_id, "limit": 200}),
        (
            "url_strings",
            "strings_list",
            {"program_id": program_id, "contains": "https://", "limit": 100},
        ),
    ]
    if file_id:
        calls.append(("ipa_inspect", "ipa_inspect", {"file_id": file_id}))

    sections: list[str] = []
    sources: list[str] = []
    skipped: list[str] = []
    ctx = lock_ctx_fn(program_id) if lock_ctx_fn is not None else nullcontext()
    with ctx:
        for label, tool_name, kwargs in calls:
            try:
                data = call_tool(tool_name, **kwargs)
            except Exception as exc:
                skipped.append(f"{label}: {type(exc).__name__}")
                continue
            if data is None or data == [] or data == {}:
                continue
            sources.append(label)
            serialized = json.dumps(data, ensure_ascii=False)
            sections.append(f"=== {label} ===\n{serialized[:40_000]}")

    if not sections:
        raise ToolInputError("无法收集任何程序证据用于行为矩阵评估")
    return "\n\n".join(sections), sources, skipped


def _build_help_payload(plugin: TriagePlugin) -> dict[str, Any]:
    return {
        "tool": "triage",
        "model": plugin.config.model if plugin.enabled else None,
        "actions": {
            "rank_functions": {
                "required": ["program_id", "goal"],
                "optional": ["focus", "limit", "args(name_filter,max_candidates,offset,candidates,min_score,use_fingerprints)"],
                "summary": "CSR 微指纹 + 两阶段低置信并行反编译漏斗排序（支持 stripped FUN_ 与 Android .so）。",
            },
            "evaluate": {
                "required": ["(preset + items/decompile_addresses) OR questions OR (items + args.question)"],
                "optional": ["program_id", "preset", "items", "questions", "shared_context", "decompile_addresses", "focus", "limit", "args(question,mode,choices,rubric)"],
                "summary": "通用单次前向研判引擎，支持 noul/choice/score、自定义多头 questions 与 6 大内置多头预设。",
            },
            "filter_findings": {
                "required": ["program_id"],
                "optional": ["limit", "args(findings,categories,min_true_positive_prob,min_confidence,include_decompile,max_findings)"],
                "summary": "批量过滤 security_scan 误报，返回 kept / needs_review / filtered_out。",
            },
            "behavior_matrix": {
                "required": ["program_id"],
                "optional": ["args(ruleset,custom_rules,min_probability,file_id)"],
                "summary": "带缓存的单次前向全景安全与行为能力矩阵。",
            },
            "patch_diff": {
                "required": ["program_id", "compare_program_id"],
                "optional": ["focus", "limit"],
                "summary": "跨版本二进制函数差异初筛 + patch_diff_triage 预设高信号分诊。",
            },
            "help": {
                "required": [],
                "optional": [],
                "summary": "返回所有 action 参数与内置多头预设清单。",
            },
        },
        "presets": list_presets(),
        "rulesets": sorted(list_rulesets(plugin.config.rules_dir)),
    }


def build_triage_sandbox_api(
    plugin: TriagePlugin,
    workspace: Any,
    runner: Any | None = None,
    *,
    program_locks: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的 `triage.*` 方法字典。"""

    call_tool, runner_self_locking = _adapt_runner(runner)

    def _hold_read(program_id: str) -> Any:
        if program_locks is None or runner_self_locking:
            return nullcontext()
        return program_locks.hold_read(program_id)

    def _make_decompile_fn(program_id: str) -> Callable[..., Any] | None:
        if call_tool is None:
            return None

        def _decompile(**kw: Any) -> Any:
            with _hold_read(program_id):
                return call_tool("decompile_function", **kw)

        return _decompile

    def evaluate(
        *,
        shared_context: str | None = None,
        items: list[dict[str, Any]] | None = None,
        program_id: str | None = None,
        decompile_addresses: list[str] | None = None,
        question: str | None = None,
        mode: str = "noul",
        choices: Mapping[str, str] | None = None,
        rubric: list[str] | None = None,
        questions: Mapping[str, dict[str, Any]] | None = None,
        preset: str | None = None,
        focus: str | None = None,
        top_k: int = 50,
    ) -> dict[str, Any]:
        merged_items: list[dict[str, Any]] = [
            dict(it) for it in (items or []) if isinstance(it, Mapping)
        ]
        if decompile_addresses:
            if not program_id:
                raise ToolInputError("传入 decompile_addresses 时必须同时提供 program_id")
            dec_fn = _make_decompile_fn(program_id)
            if dec_fn is None:
                raise ToolInputError("内部反编译工具不可用")
            seed_items = [{"address": str(addr)} for addr in decompile_addresses[:20]]
            snippets = run_parallel_snippets(dec_fn, program_id, seed_items, max_targets=20)
            for idx, seed in enumerate(seed_items):
                merged_items.append(
                    {
                        "address": seed["address"],
                        "decompiled_c": snippets.get(idx, "<decompile_failed>"),
                    }
                )
        return plugin.evaluate_batch(
            shared_context=shared_context,
            items=merged_items or None,
            question=question,
            mode=mode,
            choices=choices,
            rubric=rubric,
            questions=questions,
            preset=preset,
            focus=focus,
            program_id=program_id,
            top_k=top_k,
        )

    def rank_functions(
        program_id: str,
        goal: str,
        *,
        name_filter: str | None = None,
        max_candidates: int = 200,
        offset: int = 0,
        candidates: list[dict[str, Any]] | None = None,
        top_k: int = 30,
        min_score: float = 0.0,
        focus: str | None = None,
        use_fingerprints: bool | None = None,
    ) -> dict[str, Any]:
        return plugin.rank_functions(
            workspace=workspace,
            program_locks=program_locks,
            program_id=program_id,
            goal=goal,
            name_filter=name_filter,
            max_candidates=max_candidates,
            offset=offset,
            candidates=candidates,
            top_k=top_k,
            min_score=min_score,
            decompile_fn=_make_decompile_fn(program_id),
            focus=focus,
            use_fingerprints=use_fingerprints,
        )

    def filter_findings(
        program_id: str,
        *,
        findings: list[dict[str, Any]] | None = None,
        categories: list[str] | None = None,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
        include_decompile: bool = False,
        max_findings: int = 100,
    ) -> dict[str, Any]:
        if findings is None:
            if call_tool is None:
                raise ToolInputError("未传入 findings 且内部 security_scan 工具不可用")
            with _hold_read(program_id):
                scan_raw = call_tool(
                    "security_scan",
                    program_id=program_id,
                    categories=categories,
                    limit=max_findings,
                    triage=False,
                )
            items = _flatten_security_scan(scan_raw, max_items=max_findings)
        else:
            items = [dict(f) for f in findings[:max_findings] if isinstance(f, Mapping)]

        snippets: dict[int, str] = {}
        if include_decompile and items:
            dec_fn = _make_decompile_fn(program_id)
            if dec_fn is not None:
                snippets = run_parallel_snippets(dec_fn, program_id, items)

        return plugin.filter_findings(
            program_id=program_id,
            findings=items,
            snippets=snippets,
            min_true_positive_prob=min_true_positive_prob,
            min_confidence=min_confidence,
            max_findings=max_findings,
        )

    def behavior_matrix(
        program_id: str,
        *,
        ruleset: str = "mobile_security",
        custom_rules: list[dict[str, Any]] | None = None,
        min_probability: float = 0.5,
        file_id: str | None = None,
    ) -> dict[str, Any]:
        evidence, sources, skipped = _collect_behavior_evidence(
            call_tool,
            program_id,
            file_id=file_id,
            lock_ctx_fn=_hold_read,
        )
        return plugin.behavior_matrix(
            program_id=program_id,
            evidence=evidence,
            sources=sources,
            skipped=skipped,
            ruleset=ruleset,
            custom_rules=custom_rules,
            min_probability=min_probability,
        )

    def patch_diff(
        program_id: str,
        compare_program_id: str,
        *,
        focus: str | None = None,
        limit: int = 150,
    ) -> dict[str, Any]:
        return plugin.patch_diff_triage(
            old_program_id=program_id,
            new_program_id=compare_program_id,
            workspace=workspace,
            program_locks=program_locks,
            focus=focus,
            limit=limit,
        )

    def presets() -> dict[str, dict[str, Any]]:
        return list_presets()

    return {
        "evaluate": evaluate,
        "rank_functions": rank_functions,
        "filter_findings": filter_findings,
        "behavior_matrix": behavior_matrix,
        "patch_diff": patch_diff,
        "presets": presets,
    }


def register_triage_plugin_tools(
    registry: ToolRegistry,
    workspace: Any,
    triage_plugin: TriagePlugin,
    *,
    program_locks: Any | None = None,
    internal_registry: ToolRegistry | None = None,
    runner: Any | None = None,
) -> None:
    """将统一 `triage` 协处理器工具注册到 group='triage'。"""

    lookup_registry = internal_registry or registry

    def _registry_runner(tool_name: str, **kwargs: Any) -> Any:
        entry = lookup_registry._tools.get(tool_name)
        if entry is None:
            tool = tool_name
            raise ToolInputError(f"内部依赖工具未注册：{tool}")
        return entry.handler(**kwargs)

    api = build_triage_sandbox_api(
        triage_plugin,
        workspace,
        runner if runner is not None else _registry_runner,
        program_locks=program_locks,
    )

    def triage(
        action: str,
        program_id: str | None = None,
        goal: str | None = None,
        preset: str | None = None,
        items: list[dict[str, Any]] | None = None,
        questions: dict[str, dict[str, Any]] | None = None,
        shared_context: str | None = None,
        decompile_addresses: list[str] | None = None,
        compare_program_id: str | None = None,
        focus: str | None = None,
        limit: int = 20,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        if act not in _TRIAGE_ACTIONS:
            value = action
            available = ", ".join(sorted(_TRIAGE_ACTIONS))
            raise ToolInputError(f"未知 triage action '{value}'，可选：{available}")

        extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}

        if act == "help":
            return _build_help_payload(triage_plugin)

        if act == "rank_functions":
            if not program_id:
                raise ToolInputError("action='rank_functions' 必须提供 program_id")
            eff_goal = (goal or focus or "").strip()
            if not eff_goal:
                raise ToolInputError("action='rank_functions' 必须提供 goal")
            return api["rank_functions"](
                program_id=program_id,
                goal=eff_goal,
                name_filter=extra.get("name_filter"),
                max_candidates=int(extra.get("max_candidates", 200)),
                offset=int(extra.get("offset", 0)),
                candidates=extra.get("candidates") if "candidates" in extra else items,
                top_k=int(extra.get("top_k", limit)),
                min_score=float(extra.get("min_score", 0.0)),
                focus=focus,
                use_fingerprints=extra.get("use_fingerprints"),
            )

        if act == "evaluate":
            return api["evaluate"](
                shared_context=shared_context,
                items=items,
                program_id=program_id,
                decompile_addresses=decompile_addresses,
                question=extra.get("question") or goal,
                mode=str(extra.get("mode", "noul")),
                choices=extra.get("choices"),
                rubric=extra.get("rubric"),
                questions=questions,
                preset=preset,
                focus=focus,
                top_k=int(extra.get("top_k", max(1, limit))),
            )

        if act == "filter_findings":
            if not program_id:
                raise ToolInputError("action='filter_findings' 必须提供 program_id")
            return api["filter_findings"](
                program_id=program_id,
                findings=extra.get("findings") if "findings" in extra else items,
                categories=extra.get("categories"),
                min_true_positive_prob=float(extra.get("min_true_positive_prob", 0.5)),
                min_confidence=float(extra.get("min_confidence", 0.6)),
                include_decompile=bool(extra.get("include_decompile", False)),
                max_findings=int(extra.get("max_findings", max(1, limit))),
            )

        if act == "behavior_matrix":
            if not program_id:
                raise ToolInputError("action='behavior_matrix' 必须提供 program_id")
            return api["behavior_matrix"](
                program_id=program_id,
                ruleset=str(extra.get("ruleset", "mobile_security")),
                custom_rules=extra.get("custom_rules"),
                min_probability=float(extra.get("min_probability", 0.5)),
                file_id=extra.get("file_id"),
            )

        # act == "patch_diff"
        if not program_id or not compare_program_id:
            raise ToolInputError("action='patch_diff' 必须同时提供 program_id 与 compare_program_id")
        return api["patch_diff"](
            program_id=program_id,
            compare_program_id=compare_program_id,
            focus=focus or goal,
            limit=int(extra.get("limit", max(1, limit))),
        )

    registry.register(
        ToolDefinition(
            name="triage",
            group="triage",
            scope="workspace",
            description=(
                "输入输出与副作用：统一内置 AI 逆向协处理器（基于 gemini-decision-1 单次前向 0 output tokens）；"
                "按 action 分发：rank_functions（CSR 微指纹 + 两阶段低置信并行反编译漏斗排序，支持 stripped FUN_ 与 Android .so）、"
                "evaluate（支持 6 大多头预设 module_clustering/algo_protocol_id/fun_semantic_naming/struct_field_roles/"
                "callchain_denoise/patch_diff_triage、自定义 questions 及 decompile_addresses 并发反编译评估）、"
                "filter_findings（安全扫描批量误报过滤）、behavior_matrix（带缓存的二进制全景行为画像）、"
                "patch_diff（跨版本函数差异安全/协议/反调试高信号分诊）、help（参数与预设速查）；只读无写副作用。\n"
                "何时使用：面对未知二进制需要快速建立全景画像、从大量函数/类/字符串/调用链/补丁差异中压缩噪声并锁定高价值目标时调用，"
                "先由协处理器完成并行筛选与多维打标，再将高置信候选交由主模型精读。"
            ),
            handler=triage,
            annotations=_READ_ONLY,
        )
    )
