"""服务端内置 AI 逆向协处理器统一工具注册（group="triage"，配置密钥后自动挂载）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from typing import Any

from ..registry import ToolDefinition, ToolRegistry
from ..triage_plugin import TriagePlugin, run_parallel_snippets
from ..triage_presets import list_presets
from ._plugin_common import READ_ONLY_ANNOTATIONS
from .navigation import ToolInputError

_TRIAGE_ACTIONS = frozenset({"evaluate", "filter", "classify", "help", "status", "presets"})
_MAX_DECOMPILE_BATCH = 50


def _normalize_choices(choices: Any) -> dict[str, str]:
    if choices is None:
        raise ToolInputError(
            "action='classify' 缺少必填参数 choices：请通过 args={'choices': {'标签': '说明', ...}}（或 choices=['标签1', '标签2']）"
            "提供 2..255 个分类标签，例如 args={'action': 'classify', 'choices': {'crypto': '加解密逻辑', 'net': '网络通信'}}"
        )
    if isinstance(choices, Mapping):
        normalized = {str(k).strip(): (str(v).strip() if v is not None else "") or str(k).strip() for k, v in choices.items() if str(k).strip()}
        if not 2 <= len(normalized) <= 255:
            raise ToolInputError("classify 必须提供包含 2..255 个分类的 choices 字典，例如 args={'choices': {'crypto': '加解密逻辑', 'net': '网络通信'}}")
        return normalized
    if isinstance(choices, (list, tuple)):
        labels: list[str] = []
        seen: set[str] = set()
        for item in choices:
            if not isinstance(item, str) or not item.strip():
                raise ToolInputError("classify 的 choices 列表元素必须为非空字符串，或直接传入 {标签: 说明} 字典")
            if (label := item.strip()) not in seen:
                seen.add(label)
                labels.append(label)
        if not 2 <= len(labels) <= 255:
            raise ToolInputError("classify 必须提供 2..255 个不重复的分类标签，例如 args={'choices': {'crypto': '加解密逻辑', 'net': '网络通信'}}")
        return {label: label for label in labels}
    raise ToolInputError(
        "classify 必须提供包含 2..255 个分类的 choices 字典（如 args={'choices': {'crypto': '加解密逻辑', 'net': '网络通信'}}）或字符串列表"
    )


def _adapt_runner(runner: Any | None) -> tuple[Callable[..., Any] | None, bool]:
    if runner is None:
        return None, False
    if callable(runner):
        return runner, False
    if callable(run_sync := getattr(runner, "run_sync", None)):
        return (lambda tool_name, **kwargs: run_sync(tool_name, kwargs)), True
    for attr in ("call", "invoke", "run"):
        if callable(fn := getattr(runner, attr, None)):
            return fn, False
    return None, False


def _build_help_payload(plugin: TriagePlugin) -> dict[str, Any]:
    return {
        "tool": "triage",
        "status": plugin.status_summary(),
        "actions": {
            "filter": {"required": ["goal", "(items OR program_id + decompile_addresses)"], "optional": ["shared_context", "limit", "args(min_prob,top_k)"], "summary": "批量语义筛选：最多并发反编译 50 个函数并仅返回命中 goal 的高置信候选。"},
            "classify": {"required": ["args.choices", "(items OR program_id + decompile_addresses)"], "optional": ["focus", "goal", "shared_context", "limit", "args(top_k)"], "choices_format": "dict[str, str] 例如 {'crypto': '加解密/签名', 'net': '网络通信'}（也兼容 ['crypto', 'net'] 字符串列表）", "summary": "批量语义多分类：按 args={'choices': {'标签': '说明', ...}} 一次归类最多 50 个函数或条目。"},
            "evaluate": {"required": ["(preset + items/decompile_addresses) OR questions OR (items/decompile_addresses + goal/focus/args.question)"], "optional": ["program_id", "preset", "items", "questions", "shared_context", "decompile_addresses", "goal", "focus", "limit", "args(question,mode,choices,rubric,top_k)"], "summary": "通用单次前向研判，支持 noul/choice/score、自定义多头 questions 与内置预设。"},
            "help": {"required": [], "optional": [], "summary": "返回插件状态、可用 action 与内置预设清单（status / presets 均映射到此）。"},
        },
        "presets": list_presets(),
    }


def build_triage_sandbox_api(
    plugin: TriagePlugin, workspace: Any, runner: Any | None = None, *, program_locks: Any | None = None
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的精简 `triage.*` 方法字典。"""
    call_tool, runner_self_locking = _adapt_runner(runner)

    def _resolve_pid(program_id: str | None) -> str | None:
        if program_id is not None and workspace is not None and callable(resolver := getattr(workspace, "resolve_program_id", None)):
            return str(resolver(program_id))
        return program_id

    def _merge_items(items: list[dict[str, Any]] | None, program_id: str | None, addresses: list[str] | None) -> list[dict[str, Any]]:
        merged = [dict(it) for it in (items or []) if isinstance(it, Mapping)]
        if not addresses:
            return merged
        if not program_id:
            raise ToolInputError("传入 decompile_addresses/addresses 时必须同时提供 program_id")
        if call_tool is None:
            raise ToolInputError("内部反编译工具不可用")

        def _decompile(**kw: Any) -> Any:
            ctx = nullcontext() if (program_locks is None or runner_self_locking) else program_locks.hold_read(program_id)
            with ctx:
                return call_tool("decompile_function", **kw)

        seed_items = [{"address": str(addr)} for addr in addresses[:_MAX_DECOMPILE_BATCH]]
        snippets = run_parallel_snippets(_decompile, program_id, seed_items, max_targets=_MAX_DECOMPILE_BATCH)
        merged.extend({"address": seed["address"], "decompiled_c": snippets.get(idx, "<decompile_failed>")} for idx, seed in enumerate(seed_items))
        return merged

    def evaluate(
        *, shared_context: str | None = None, items: list[dict[str, Any]] | None = None,
        program_id: str | None = None, decompile_addresses: list[str] | None = None,
        question: str | None = None, mode: str = "noul",
        choices: Mapping[str, str] | list[str] | tuple[str, ...] | None = None,
        rubric: list[str] | None = None, questions: Mapping[str, dict[str, Any]] | None = None,
        preset: str | None = None, focus: str | None = None, top_k: int = 50,
    ) -> dict[str, Any]:
        resolved_pid = _resolve_pid(program_id)
        norm_choices = _normalize_choices(choices) if isinstance(choices, (list, tuple)) else choices
        merged_items = _merge_items(items, resolved_pid, decompile_addresses)
        return plugin.evaluate_batch(
            shared_context=shared_context, items=merged_items or None,
            question=question or (focus if not preset and not questions else None),
            mode=mode, choices=norm_choices, rubric=rubric, questions=questions,
            preset=preset, focus=focus, program_id=resolved_pid, top_k=top_k,
        )

    def filter_items(
        goal: str, *, items: list[dict[str, Any]] | None = None, program_id: str | None = None,
        addresses: list[str] | None = None, min_prob: float = 0.5, top_k: int = 20, shared_context: str | None = None,
    ) -> dict[str, Any]:
        if not (goal_text := str(goal or "").strip()):
            raise ToolInputError("filter 必须提供非空 goal")
        resolved_pid = _resolve_pid(program_id)
        merged_items = _merge_items(items, resolved_pid, addresses)
        if not merged_items:
            raise ToolInputError("filter 必须提供非空 items 或 (program_id + addresses)")
        raw = plugin.evaluate_batch(shared_context=shared_context, items=merged_items, question=goal_text, mode="noul", program_id=resolved_pid, top_k=len(merged_items))
        rows = raw.get("results") if isinstance(raw.get("results"), list) else []
        threshold = max(0.0, min(1.0, float(min_prob)))
        matched = sorted(
            (r for r in rows if isinstance(r, Mapping) and float(r.get("probability", 0.0)) >= threshold),
            key=lambda r: (float(r.get("probability", 0.0)), float(r.get("confidence", 0.0))),
            reverse=True,
        )
        return {"goal": goal_text, "model": raw.get("model"), "min_prob": threshold, "total_evaluated": len(merged_items), "matched_count": len(matched), "matched": matched[: max(1, int(top_k))], "usage": raw.get("usage")}

    def classify_items(
        choices: Mapping[str, str] | list[str] | tuple[str, ...], *, items: list[dict[str, Any]] | None = None,
        program_id: str | None = None, addresses: list[str] | None = None, focus: str | None = None,
        top_k: int = 50, shared_context: str | None = None,
    ) -> dict[str, Any]:
        normalized_choices = _normalize_choices(choices)
        resolved_pid = _resolve_pid(program_id)
        merged_items = _merge_items(items, resolved_pid, addresses)
        if not merged_items:
            raise ToolInputError("classify 必须提供非空 items 或 (program_id + addresses)")
        prompt = str(focus or "").strip() or "Classify each item into the best matching category."
        return plugin.evaluate_batch(shared_context=shared_context, items=merged_items, question=prompt, mode="choice", choices=normalized_choices, program_id=resolved_pid, top_k=max(1, int(top_k)))

    return {"evaluate": evaluate, "filter": filter_items, "classify": classify_items, "presets": list_presets}


def _pick_str(val: str | None, extra: Mapping[str, Any], key: str, *, strip: bool = True) -> str | None:
    if isinstance(val, str) and val.strip():
        return val
    ev = extra.get(key)
    if isinstance(ev, str) and ev.strip():
        return ev.strip() if strip else ev
    return val


def register_triage_plugin_tools(
    registry: ToolRegistry, workspace: Any, triage_plugin: TriagePlugin,
    *, program_locks: Any | None = None, internal_registry: ToolRegistry | None = None, runner: Any | None = None,
) -> None:
    """将精简后的高价值 `triage` 协处理器工具注册到 group='triage'。"""
    lookup_registry = internal_registry or registry

    def _registry_runner(tool_name: str, **kwargs: Any) -> Any:
        entry = lookup_registry._tools.get(tool_name)
        if entry is None:
            tool = tool_name
            raise ToolInputError(f"内部依赖工具未注册：{tool}")
        return entry.handler(**kwargs)

    api = build_triage_sandbox_api(triage_plugin, workspace, runner if runner is not None else _registry_runner, program_locks=program_locks)

    async def triage(
        action: str, program_id: str | None = None, goal: str | None = None, preset: str | None = None,
        items: list[dict[str, Any]] | None = None, questions: dict[str, dict[str, Any]] | None = None,
        shared_context: str | None = None, decompile_addresses: list[str] | None = None,
        focus: str | None = None, choices: dict[str, str] | list[str] | None = None,
        limit: int = 20, args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        if act not in _TRIAGE_ACTIONS:
            value, available = action, ", ".join(sorted({"evaluate", "filter", "classify", "help"}))
            raise ToolInputError(f"未知 triage action '{value}'，可选：{available}")
        if act in {"help", "status", "presets"}:
            return _build_help_payload(triage_plugin)
        extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}
        eff_pid = _pick_str(program_id, extra, "program_id")
        eff_goal = _pick_str(goal, extra, "goal")
        eff_preset = _pick_str(preset, extra, "preset")
        eff_focus = _pick_str(focus, extra, "focus")
        eff_ctx = _pick_str(shared_context, extra, "shared_context", strip=False)
        eff_items = items or (extra.get("items") if isinstance(extra.get("items"), list) else items)
        eff_questions = questions or (extra.get("questions") if isinstance(extra.get("questions"), Mapping) else questions)
        eff_addrs = decompile_addresses or (extra.get("decompile_addresses") if isinstance(extra.get("decompile_addresses"), list) else None) or extra.get("addresses")
        eff_choices = choices if choices is not None else extra.get("choices")
        raw_lim = extra.get("limit")
        eff_limit = int(raw_lim) if isinstance(raw_lim, int) and not isinstance(raw_lim, bool) else limit
        top_k = int(extra.get("top_k", max(1, eff_limit)))

        if act == "filter":
            return await asyncio.to_thread(api["filter"], (eff_goal or eff_focus or extra.get("question") or "").strip(), items=eff_items, program_id=eff_pid, addresses=eff_addrs, min_prob=float(extra.get("min_prob", 0.5)), top_k=top_k, shared_context=eff_ctx)
        if act == "classify":
            return await asyncio.to_thread(api["classify"], eff_choices, items=eff_items, program_id=eff_pid, addresses=eff_addrs, focus=eff_focus or eff_goal or extra.get("question"), top_k=top_k, shared_context=eff_ctx)
        return await asyncio.to_thread(api["evaluate"], shared_context=eff_ctx, items=eff_items, program_id=eff_pid, decompile_addresses=eff_addrs, question=extra.get("question") or eff_goal, mode=str(extra.get("mode", "noul")), choices=eff_choices, rubric=extra.get("rubric"), questions=eff_questions, preset=eff_preset, focus=eff_focus, top_k=top_k)

    registry.register(
        ToolDefinition(
            name="triage", group="triage", scope="workspace", handler=triage, annotations=READ_ONLY_ANNOTATIONS,
            description=(
                "输入输出与副作用：内置 AI 批量逆向筛选/分类协处理器（gemini-decision-1 单次前向 0 output tokens）；"
                "按 action 分发：filter（必填 goal + items 或 program_id/decompile_addresses 最多 50 函数，并发反编译并只返回命中项）、"
                "classify（必填 choices：传入包含 2..255 个分类的 choices={'标签': '说明', ...} 字典或 args={'choices': ...}，亦兼容 ['标签1', '标签2'] 字符串列表，配合 items 或 program_id+decompile_addresses 对最多 50 个函数/条目一次多分类）、"
                "evaluate（支持 preset 如 algo_protocol_id/fun_semantic_naming/struct_field_roles 或自定义 questions 批量研判）、"
                "help（查看状态、参数与预设）；只读无写副作用。\n"
                "何时使用：手头有 10~50 个候选函数/条目需要快速语义过滤或归类时调用（或在 ghidra_exec 中直接调 triage.filter / triage.classify(choices, ...)），"
                "避免把大量无关伪代码直接灌入主上下文。"
            ),
        )
    )
