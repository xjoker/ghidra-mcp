"""服务端内置 AI 分诊插件工具注册（group="triage"，配置密钥后自动挂载）。"""

from __future__ import annotations

from contextlib import nullcontext
import json
from typing import Any

from mcp.types import ToolAnnotations

from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..triage_plugin import (
    TriagePlugin,
    _flatten_security_scan,
    run_parallel_snippets,
)

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)


def register_triage_plugin_tools(
    registry: ToolRegistry,
    workspace: Any,
    triage_plugin: TriagePlugin,
    *,
    program_locks: Any | None = None,
) -> None:
    """将 3 个分诊插件工具注册到 group='triage'，不占用默认 66 工具额度。"""

    def _hold_read(program_id: str) -> Any:
        if program_locks is None:
            return nullcontext()
        return program_locks.hold_read(program_id)

    def _call_registered(name: str, **kwargs: Any) -> Any:
        tool = registry._tools.get(name)
        if tool is None:
            raise ToolInputError("内部依赖工具未注册")
        return tool.handler(**kwargs)

    def triage_rank_functions(
        program_id: str,
        goal: str,
        name_filter: str | None = None,
        max_candidates: int = 200,
        offset: int = 0,
        candidates: list[dict[str, Any]] | None = None,
        top_k: int = 30,
        min_score: float = 0.0,
    ) -> dict[str, Any]:
        return triage_plugin.rank_functions(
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
        )

    def triage_filter_findings(
        program_id: str,
        findings: list[dict[str, Any]] | None = None,
        categories: list[str] | None = None,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
        include_decompile: bool = False,
        max_findings: int = 100,
    ) -> dict[str, Any]:
        if findings is None:
            with _hold_read(program_id):
                scan_raw = _call_registered(
                    "security_scan",
                    program_id=program_id,
                    categories=categories,
                    limit=max_findings,
                    triage=False,
                )
            items = _flatten_security_scan(scan_raw, max_items=max_findings)
        else:
            items = [dict(f) for f in findings[:max_findings] if isinstance(f, dict)]

        snippets: dict[int, str] = {}
        if include_decompile and items:
            decompile_tool = registry._tools.get("decompile_function")
            if decompile_tool is not None:

                def _locked_decompile(**kw: Any) -> Any:
                    with _hold_read(program_id):
                        return decompile_tool.handler(**kw)

                snippets = run_parallel_snippets(_locked_decompile, program_id, items)

        return triage_plugin.filter_findings(
            program_id=program_id,
            findings=items,
            snippets=snippets,
            min_true_positive_prob=min_true_positive_prob,
            min_confidence=min_confidence,
            max_findings=max_findings,
        )

    def triage_behavior_matrix(
        program_id: str,
        ruleset: str = "mobile_security",
        custom_rules: list[dict[str, Any]] | None = None,
        min_probability: float = 0.5,
        file_id: str | None = None,
    ) -> dict[str, Any]:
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
        # 短读锁内一次性采集全部进程内证据，然后立即释放锁再发外部 Decisions API 请求。
        with _hold_read(program_id):
            for label, tool_name, kwargs in calls:
                try:
                    data = _call_registered(tool_name, **kwargs)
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

        return triage_plugin.behavior_matrix(
            program_id=program_id,
            evidence="\n\n".join(sections),
            sources=sources,
            skipped=skipped,
            ruleset=ruleset,
            custom_rules=custom_rules,
            min_probability=min_probability,
        )

    def triage_evaluate(
        shared_context: str | None = None,
        items: list[dict[str, Any]] | None = None,
        program_id: str | None = None,
        decompile_addresses: list[str] | None = None,
        question: str | None = None,
        mode: str = "noul",
        choices: dict[str, str] | None = None,
        rubric: list[str] | None = None,
        questions: dict[str, dict[str, Any]] | None = None,
        top_k: int = 50,
    ) -> dict[str, Any]:
        merged_items: list[dict[str, Any]] = [
            dict(it) for it in (items or []) if isinstance(it, dict)
        ]
        if decompile_addresses:
            if not program_id:
                raise ToolInputError("传入 decompile_addresses 时必须同时提供 program_id")
            decompile_tool = registry._tools.get("decompile_function")
            if decompile_tool is None:
                raise ToolInputError("内部反编译工具未注册")
            seed_items = [{"address": str(addr)} for addr in decompile_addresses[:20]]

            def _locked_decompile(**kw: Any) -> Any:
                with _hold_read(program_id):
                    return decompile_tool.handler(**kw)

            snippets = run_parallel_snippets(
                _locked_decompile, program_id, seed_items, max_targets=20
            )
            for idx, seed in enumerate(seed_items):
                merged_items.append(
                    {
                        "address": seed["address"],
                        "decompiled_c": snippets.get(idx, "<decompile_failed>"),
                    }
                )
        return triage_plugin.evaluate_batch(
            shared_context=shared_context,
            items=merged_items or None,
            question=question,
            mode=mode,
            choices=choices,
            rubric=rubric,
            questions=questions,
            top_k=top_k,
        )

    registry.register(
        ToolDefinition(
            name="triage_evaluate",
            group="triage",
            scope="workspace",
            description=(
                "输入输出与副作用：通用单次前向研判引擎（0 output tokens）；支持传入任意 items（方法、ObjC 类、"
                "Swift 类型、字符串、结构或代码片段）与/或 program_id + decompile_addresses（服务端 8 路并发反编译后"
                "自动拼入上下文），按 mode=noul（是非概率）、choice（多分类，需传 choices）或 score（打分，可选 rubric）"
                "对所有条目并行研判排序；也支持直接传 questions（最多 1000 个独立假设）并行评估 shared_context；只读。\n"
                "何时使用：任何需要从几十到上千个方法、类、字符串或反编译函数中快速筛选/分类/验证假设的场景"
                "（如定位加解密、协议封包、请求签名、状态机、业务逻辑分类、批量识别可疑代码），先用它把范围压到 Top K 再精读。"
            ),
            handler=triage_evaluate,
            annotations=_READ_ONLY,
        )
    )
    registry.register(
        ToolDefinition(
            name="triage_rank_functions",
            group="triage",
            scope="workspace",
            description=(
                "输入输出与副作用：输入程序标识、逆向目标 goal，以及可选 name_filter、offset、max_candidates、"
                "candidates（直接传入候选函数列表）与 top_k；调用服务端内置分诊引擎对候选函数做 1-5 级单次前向打分，"
                "返回按分数与置信度排序的 Top K 入口地址；只读。\n"
                "何时使用：面对数万至百万级函数需要快速锁定精读入口时调用；"
                "若二进制已剥离符号，建议先用 objc_classes、swift_types 或 strings_list 缩小范围后直接传入 candidates。"
            ),
            handler=triage_rank_functions,
            annotations=_READ_ONLY,
        )
    )
    registry.register(
        ToolDefinition(
            name="triage_filter_findings",
            group="triage",
            scope="workspace",
            description=(
                "输入输出与副作用：输入程序标识与可选 findings（省略时自动调用 security_scan）、categories、"
                "min_true_positive_prob、min_confidence 与 include_decompile；并发判别每条安全发现的真阳性概率与置信度，"
                "返回 kept、needs_review、filtered_out 三类结果；只读。\n"
                "何时使用：需要过滤 security_scan 中的日志/测试代码误报，或在开启 include_decompile 时结合伪代码精筛高危线索。"
            ),
            handler=triage_filter_findings,
            annotations=_READ_ONLY,
        )
    )
    registry.register(
        ToolDefinition(
            name="triage_behavior_matrix",
            group="triage",
            scope="workspace",
            description=(
                "输入输出与副作用：输入程序标识、ruleset（默认 mobile_security）、可选 custom_rules、min_probability "
                "与 file_id；聚合程序元数据、安全扫描、导入库、ObjC 类与 URL 字符串后并行评估行为规则矩阵，"
                "返回带校准概率的触发清单与分类统计；只读。\n"
                "何时使用：刚打开未知二进制需要 5 秒内获得反调试、越狱检测、自定义加密、TLS Pinning、隐私采集等全景行为画像时调用。"
            ),
            handler=triage_behavior_matrix,
            annotations=_READ_ONLY,
        )
    )
