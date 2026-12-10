"""锁外后置 AI 增强器（供 facade.py 在释放 ProgramLocks 之后无锁调用）。

所有增强函数均遵循三条硬约束：
1. **严格增量（Strictly Additive）**：绝不删除或覆盖原始字段，只在返回字典副本上追加
   `triage` / `triage_outline` / `triage_recommended_members` / `triage_hint` 等扩展字段。
2. **故障开放（Fail-Open）**：插件关闭、断路器熔断、超时或任何异常时，原封不动返回 `raw_result`。
3. **严格无锁**：所有外部 `gemini-decision-1` 请求均在释放 JVM/ProgramDB 锁之后执行，并受
   `FastEnricherCircuitBreaker`（2.5s 超时、连续 2 次失败熔断 60s）保护。
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .triage_plugin import (
    TriagePlugin,
    _RANK_RUBRIC,
    make_score_question,
)
from .triage_presets import strip_decompile_boilerplate

_LOGGER = logging.getLogger(__name__)

_CASE_LABEL_RE = re.compile(r"^\s*(?:case\s+[^:]+:|default\s*:)")
_TOP_BLOCK_RE = re.compile(r"^\s*(?:if|else\s+if|for|while|switch|do)\s*\(")


def _plugin_ready(plugin: Any) -> bool:
    return isinstance(plugin, TriagePlugin) and plugin.enabled


def _usage_dict(res: Any) -> dict[str, int]:
    return {
        "input_tokens": int(getattr(res, "input_tokens", 0)),
        "output_tokens": int(getattr(res, "output_tokens", 0)),
        "requests_made": int(getattr(res, "requests_made", 0)),
    }


# ---------------------------------------------------------------------------
# 1. enrich_decompile_outline (仅用于 >=16KB 或截断的超大函数)
# ---------------------------------------------------------------------------


def _split_decompile_blocks(code: str, *, max_blocks: int = 80) -> list[dict[str, Any]]:
    """按 `case ` 标签或顶层控制流块切分大型反编译函数，保留精确起止行号。"""

    lines = code.splitlines()
    if not lines:
        return []

    # 优先检测 switch/case 调度器结构
    case_starts = [i for i, ln in enumerate(lines) if _CASE_LABEL_RE.match(ln)]
    boundaries: list[tuple[int, str]] = []
    if len(case_starts) >= 3:
        for pos in case_starts[:max_blocks]:
            boundaries.append((pos, lines[pos].strip()[:80]))
    else:
        for i, ln in enumerate(lines):
            if _TOP_BLOCK_RE.match(ln):
                boundaries.append((i, ln.strip()[:80]))
        # 若控制流边界太少，按固定窗口切块保证覆盖长函数尾部
        if len(boundaries) < 3:
            step = max(25, len(lines) // min(max_blocks, max(4, len(lines) // 30)))
            boundaries = [
                (pos, f"lines {pos + 1}-{min(len(lines), pos + step)}")
                for pos in range(0, len(lines), step)
            ][:max_blocks]
        else:
            boundaries = boundaries[:max_blocks]

    blocks: list[dict[str, Any]] = []
    for idx, (start_idx, label) in enumerate(boundaries):
        end_idx = boundaries[idx + 1][0] if idx + 1 < len(boundaries) else len(lines)
        snippet_raw = "\n".join(lines[start_idx:end_idx])
        cleaned = strip_decompile_boilerplate(snippet_raw, max_chars=900)
        if not cleaned:
            cleaned = snippet_raw[:900].strip()
        if not cleaned:
            continue
        blocks.append(
            {
                "block_index": idx,
                "label": label,
                "start_line": start_idx + 1,
                "end_line": end_idx,
                "snippet": cleaned,
            }
        )
    return blocks


def enrich_decompile_outline(
    plugin: Any,
    program_id: str,
    raw_result: Any,
    *,
    focus: str | None = None,
    triage: bool | None = None,
) -> Any:
    """长函数反编译大纲与窗口外高价值代码块提炼，并 0ms 回填语义缓存。"""

    if triage is False or not isinstance(raw_result, dict):
        return raw_result
    # 0ms 语义缓存回填（无需任何外部 API 调用）
    semantic_cache = getattr(plugin, "semantic_cache", None) if plugin is not None else None
    entry_key = str(raw_result.get("entry_point") or raw_result.get("address") or "").strip()
    cached_tag = (
        semantic_cache.get(program_id, entry_key)
        if semantic_cache is not None and program_id and entry_key
        else None
    )
    base_result = raw_result
    if cached_tag is not None:
        base_result = dict(raw_result)
        base_result["cached_semantics"] = cached_tag

    if not _plugin_ready(plugin):
        return base_result
    code = base_result.get("c") or base_result.get("code") or base_result.get("decompiled_c")
    if not isinstance(code, str) or not code.strip():
        return base_result
    truncated = bool(base_result.get("truncated"))
    has_focus = bool(focus and str(focus).strip())
    if triage is not True and not truncated and len(code) < 16_000:
        return base_result
    try:
        blocks = _split_decompile_blocks(code, max_blocks=80)
        if len(blocks) < 2:
            return base_result
        goal_text = (
            str(focus).strip()
            if has_focus
            else "core business logic, cryptographic operations, key handling, or security checks"
        )
        lines = [
            f"Decompiled function outline triage focus: {goal_text}",
            f"Function: {raw_result.get('name') or raw_result.get('address') or ''}",
            "",
            "Code blocks:",
        ]
        questions: dict[str, dict[str, Any]] = {}
        for blk in blocks:
            bidx = blk["block_index"]
            lines.append(
                f"[B{bidx}] L{blk['start_line']}-L{blk['end_line']} ({blk['label']})\n"
                f"{blk['snippet'][:450]}"
            )
            questions[f"blk_{bidx}"] = make_score_question(
                f"Rate how important code block [B{bidx}] ({blk['label']}) is for: {goal_text}",
                _RANK_RUBRIC,
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return base_result

        outline: list[dict[str, Any]] = []
        for blk in blocks:
            bidx = blk["block_index"]
            ans = res.answers.get(f"blk_{bidx}", {})
            raw_score = ans.get("score")
            score = round(float(raw_score) + 1.0, 4) if isinstance(raw_score, (int, float)) else 0.0
            conf = round(float(ans.get("confidence", 0.0)), 4)
            outline.append(
                {
                    "block_index": bidx,
                    "label": blk["label"],
                    "start_line": blk["start_line"],
                    "end_line": blk["end_line"],
                    "score": score,
                    "confidence": conf,
                    "preview": blk["snippet"][:180],
                    "_snippet": blk["snippet"],
                }
            )
        outline.sort(key=lambda b: (b["score"], b["confidence"]), reverse=True)
        # 挑选窗口外（行号靠后或高分）的 Top 5 代码块，便于主模型直接看到关键分支
        top_blocks = [
            {
                "block_index": b["block_index"],
                "label": b["label"],
                "start_line": b["start_line"],
                "end_line": b["end_line"],
                "score": b["score"],
                "confidence": b["confidence"],
                "code": b["_snippet"],
            }
            for b in outline[:5]
        ]
        clean_outline = [
            {k: v for k, v in b.items() if k != "_snippet"} for b in outline[:20]
        ]
        out = dict(base_result)
        out["triage_outline"] = {
            "focus": goal_text,
            "total_blocks": len(blocks),
            "outline": clean_outline,
            "top_blocks": top_blocks,
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_decompile_outline 降级跳过：%s", exc)
        return base_result
