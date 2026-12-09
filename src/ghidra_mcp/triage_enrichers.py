"""锁外后置 AI 增强器（供 facade.py 在释放 ProgramLocks 之后无锁调用）。

所有增强函数均遵循三条硬约束：
1. **严格增量（Strictly Additive）**：绝不删除或覆盖原始字段，只在返回字典副本上追加
   `triage` / `triage_outline` / `triage_recommended_members` / `triage_hint` 等扩展字段。
2. **故障开放（Fail-Open）**：插件关闭、断路器熔断、超时或任何异常时，原封不动返回 `raw_result`。
3. **严格无锁**：所有外部 `gemini-decision-1` 请求均在释放 JVM/ProgramDB 锁之后执行，并受
   `FastEnricherCircuitBreaker`（2.5s 超时、连续 2 次失败熔断 60s）保护。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import logging
import re
from typing import Any

from .triage_plugin import (
    TriagePlugin,
    _RANK_RUBRIC,
    _flatten_security_scan,
    make_noul_question,
    make_score_question,
)
from .triage_presets import build_preset, strip_decompile_boilerplate

_LOGGER = logging.getLogger(__name__)

_SEARCH_KINDS = frozenset({"jni_natives", "objc_classes", "swift_types", "strings", "functions"})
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


def _extract_list_field(raw_result: Mapping[str, Any], keys: Sequence[str]) -> list[Any]:
    for key in keys:
        val = raw_result.get(key)
        if isinstance(val, list):
            return val
    return []


def _to_item_dicts(entries: Sequence[Any], *, limit: int = 200) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in entries[:limit]:
        if isinstance(entry, Mapping):
            out.append(dict(entry))
        else:
            out.append({"value": str(entry)})
    return out


# ---------------------------------------------------------------------------
# 1. enrich_security_scan
# ---------------------------------------------------------------------------


def enrich_security_scan(
    plugin: Any,
    program_id: str,
    raw_result: Any,
    *,
    triage: bool | None = None,
    runner: Any | None = None,
) -> Any:
    """锁外为 security_scan 结果附加 AI 真/误报分诊摘要，受断路器保护。"""

    del runner
    if triage is False or not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    if triage is not True and not plugin.config.auto_security_scan:
        return raw_result
    if "triage" in raw_result:
        return raw_result
    raw_findings = _flatten_security_scan(raw_result, max_items=150)
    if not raw_findings:
        return raw_result
    try:
        lines = ["Security scan findings to triage for true positive vs false positive:"]
        questions: dict[str, dict[str, Any]] = {}
        for idx, finding in enumerate(raw_findings):
            lines.append(f"[{idx}] {json.dumps(finding, ensure_ascii=False)[:1000]}")
            questions[f"tp_{idx}"] = make_noul_question(
                f"Is finding [{idx}] a genuine security risk or meaningful RE lead "
                "(not benign logging, test code, boilerplate, or a false positive)?"
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result

        kept: list[dict[str, Any]] = []
        needs_review: list[dict[str, Any]] = []
        filtered_out_count = 0
        for idx, finding in enumerate(raw_findings):
            ans = res.answers.get(f"tp_{idx}", {})
            prob = round(float(ans.get("noul", 0.0)), 4)
            conf = round(float(ans.get("confidence", 0.0)), 4)
            annotated = {
                "finding": finding,
                "true_positive_prob": prob,
                "confidence": conf,
            }
            if conf < 0.6:
                needs_review.append(annotated)
            elif prob >= 0.5:
                kept.append(annotated)
            else:
                filtered_out_count += 1
        kept.sort(key=lambda item: (item["true_positive_prob"], item["confidence"]), reverse=True)
        needs_review.sort(key=lambda item: item["true_positive_prob"], reverse=True)
        out = dict(raw_result)
        out["triage"] = {
            "model": plugin.config.model,
            "evaluated": len(raw_findings),
            "kept_count": len(kept),
            "needs_review_count": len(needs_review),
            "filtered_out_count": filtered_out_count,
            "kept": kept,
            "needs_review": needs_review,
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_security_scan 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 2. enrich_call_graph
# ---------------------------------------------------------------------------


def _extract_call_graph_neighbors(raw_result: Mapping[str, Any]) -> list[dict[str, Any]]:
    neighbors: list[dict[str, Any]] = []
    for direction in ("callers", "callees"):
        entries = raw_result.get(direction)
        if isinstance(entries, list):
            for entry in entries:
                item = dict(entry) if isinstance(entry, Mapping) else {"name": str(entry)}
                item.setdefault("direction", direction[:-1])
                neighbors.append(item)
    if not neighbors:
        nodes = raw_result.get("nodes")
        if isinstance(nodes, list):
            for node in nodes:
                item = dict(node) if isinstance(node, Mapping) else {"name": str(node)}
                neighbors.append(item)
    return neighbors


def enrich_call_graph(
    plugin: Any,
    program_id: str,
    raw_result: Any,
    *,
    focus: str | None = None,
    triage: bool | None = None,
    runner: Any | None = None,
) -> Any:
    """调用图邻接节点自动降噪（邻接数 >= 12 或传入 focus 自动触发；triage=False 跳过）。"""

    del runner
    if triage is False or not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    neighbors = _extract_call_graph_neighbors(raw_result)
    has_focus = bool(focus and str(focus).strip())
    if not neighbors:
        return raw_result
    if not has_focus and triage is not True and len(neighbors) < 12:
        return raw_result
    try:
        capped = neighbors[:200]
        lines: list[str] = []
        if has_focus:
            lines.append(f"Investigation focus: {str(focus).strip()}")
        root_name = raw_result.get("function") or raw_result.get("root") or raw_result.get("address")
        if root_name:
            lines.append(f"Root function: {root_name}")
        lines.append("Call graph neighbors:")
        for idx, nb in enumerate(capped):
            lines.append(f"[{idx}] {json.dumps(nb, ensure_ascii=False)[:600]}")

        questions, postprocessor = build_preset("callchain_denoise", capped, focus=focus)
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result

        rows = postprocessor(res.answers)
        noise_count = 0
        by_role: dict[str, int] = {}
        for row in rows:
            role = str(row.get("role") or "unknown")
            by_role[role] = by_role.get(role, 0) + 1
            if row.get("is_noise"):
                noise_count += 1
            if float(row.get("confidence", 0.0)) >= 0.70:
                item = row.get("item")
                if isinstance(item, Mapping):
                    for k in ("entry_point", "address", "name"):
                        val = item.get(k)
                        if val and str(val).strip():
                            plugin.semantic_cache.put(
                                program_id,
                                str(val).strip(),
                                {
                                    "role": role,
                                    "is_noise": bool(row.get("is_noise")),
                                    "confidence": row.get("confidence", 0.0),
                                },
                            )

        out = dict(raw_result)
        out["triage"] = {
            "preset": "callchain_denoise",
            "evaluated": len(capped),
            "noise_count": noise_count,
            "by_role": by_role,
            "top_next_hops": [r for r in rows if not r.get("is_noise")][:15],
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_call_graph 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 3. enrich_references
# ---------------------------------------------------------------------------


def enrich_references(
    plugin: Any,
    program_id: str,
    raw_result: Any,
    *,
    focus: str | None = None,
    triage: bool | None = None,
    runner: Any | None = None,
) -> Any:
    """交叉引用列表增强（传入 focus，或 triage=True 且引用数 >= 20 时触发）。"""

    del program_id, runner
    if triage is False or not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    refs = _extract_list_field(raw_result, ("references", "items", "xrefs", "results"))
    has_focus = bool(focus and str(focus).strip())
    if not refs:
        return raw_result
    # 小样本（<6 条）直接全量进入上下文，避免无谓的 1.5s 决策 API 往返。
    if triage is not True and len(refs) < 6:
        return raw_result
    if not has_focus and not (triage is True and len(refs) >= 20):
        return raw_result
    try:
        capped = _to_item_dicts(refs, limit=150)
        goal_text = (
            str(focus).strip()
            if has_focus
            else "high-signal core logic, security, or crypto references (excluding boilerplate/logging)"
        )
        lines = [f"Reference triage focus: {goal_text}", "", "References:"]
        questions: dict[str, dict[str, Any]] = {}
        for idx, ref in enumerate(capped):
            lines.append(f"[{idx}] {json.dumps(ref, ensure_ascii=False)[:600]}")
            questions[f"ref_{idx}"] = make_score_question(
                f"Rate how relevant reference [{idx}] is to: {goal_text}",
                _RANK_RUBRIC,
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result
        ranked: list[dict[str, Any]] = []
        for idx, ref in enumerate(capped):
            ans = res.answers.get(f"ref_{idx}", {})
            raw_score = ans.get("score")
            score = round(float(raw_score) + 1.0, 4) if isinstance(raw_score, (int, float)) else 0.0
            conf = round(float(ans.get("confidence", 0.0)), 4)
            ranked.append({"index": idx, "reference": ref, "score": score, "confidence": conf})
        ranked.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        out = dict(raw_result)
        out["triage"] = {
            "focus": goal_text,
            "evaluated": len(capped),
            "top_references": ranked[:20],
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_references 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 4. enrich_objc_xrefs
# ---------------------------------------------------------------------------


def enrich_objc_xrefs(
    plugin: Any,
    program_id: str,
    raw_result: Any,
    *,
    focus: str | None = None,
    triage: bool | None = None,
    runner: Any | None = None,
) -> Any:
    """ObjC selector 交叉引用增强（传入 focus，或 triage=True 且 call_sites >= 20 时触发）。"""

    del program_id, runner
    if triage is False or not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    call_sites = _extract_list_field(raw_result, ("call_sites", "callers", "sites", "references"))
    has_focus = bool(focus and str(focus).strip())
    if not call_sites:
        return raw_result
    # 小样本（<6 个调用点）直接全量可读，不浪费外网 RTT。
    if triage is not True and len(call_sites) < 6:
        return raw_result
    if not has_focus and not (triage is True and len(call_sites) >= 20):
        return raw_result
    try:
        capped = _to_item_dicts(call_sites, limit=150)
        selector = str(raw_result.get("selector") or "")
        goal_text = (
            str(focus).strip()
            if has_focus
            else f"core first-party call sites of ObjC selector {selector or '(unknown)'} (excluding UI/analytics glue)"
        )
        lines = [f"ObjC xref triage focus: {goal_text}", "", "Call sites:"]
        questions: dict[str, dict[str, Any]] = {}
        for idx, site in enumerate(capped):
            lines.append(f"[{idx}] {json.dumps(site, ensure_ascii=False)[:600]}")
            questions[f"objc_{idx}"] = make_score_question(
                f"Rate how relevant ObjC call site [{idx}] is to: {goal_text}",
                _RANK_RUBRIC,
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result
        ranked: list[dict[str, Any]] = []
        for idx, site in enumerate(capped):
            ans = res.answers.get(f"objc_{idx}", {})
            raw_score = ans.get("score")
            score = round(float(raw_score) + 1.0, 4) if isinstance(raw_score, (int, float)) else 0.0
            conf = round(float(ans.get("confidence", 0.0)), 4)
            ranked.append({"index": idx, "call_site": site, "score": score, "confidence": conf})
        ranked.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        out = dict(raw_result)
        out["triage"] = {
            "focus": goal_text,
            "evaluated": len(capped),
            "top_call_sites": ranked[:20],
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_objc_xrefs 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 5. enrich_decompile_outline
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
    if not (len(code) >= 16_000 or truncated or has_focus or triage is True):
        return base_result
    # 短函数（<6K 字符、未截断、非 switch 状态机）无需花 1.5s 切大纲，直接 0ms 返回。
    if triage is not True and not truncated and len(code) < 6_000 and "switch" not in code:
        return base_result
    try:
        blocks = _split_decompile_blocks(code, max_blocks=80)
        if len(blocks) < 2:
            return raw_result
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
        out = dict(raw_result)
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
        return raw_result


# ---------------------------------------------------------------------------
# 6. enrich_search_result
# ---------------------------------------------------------------------------


def enrich_search_result(
    plugin: Any,
    kind: str,
    program_id: str,
    raw_result: Any,
    *,
    focus: str | None = None,
    triage: bool | None = None,
    runner: Any | None = None,
) -> Any:
    """搜索结果增强（jni_natives / objc_classes / swift_types / strings / functions），并写入语义缓存。"""

    del runner
    if triage is False or not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    norm_kind = str(kind or "").strip().lower()
    if norm_kind not in _SEARCH_KINDS:
        return raw_result
    items_raw = _extract_list_field(
        raw_result,
        (norm_kind, "items", "results", "classes", "types", "strings", "functions", "natives", "matches"),
    )
    has_focus = bool(focus and str(focus).strip())
    if not items_raw:
        return raw_result
    if not has_focus and not (triage is True and len(items_raw) >= 15):
        return raw_result
    try:
        capped = _to_item_dicts(items_raw, limit=150)
        use_clustering = norm_kind in {"objc_classes", "swift_types"} and not has_focus

        if use_clustering:
            lines = [f"Items to cluster (kind={norm_kind}):"]
            for idx, item in enumerate(capped):
                lines.append(f"[{idx}] {json.dumps(item, ensure_ascii=False)[:600]}")
            questions, postprocessor = build_preset("module_clustering", capped, focus=focus)
            res = plugin.evaluate_fast("\n".join(lines), questions)
            if res is None:
                return raw_result
            rows = postprocessor(res.answers)
            for row in rows:
                if float(row.get("confidence", 0.0)) >= 0.70:
                    item = row.get("item")
                    if isinstance(item, Mapping):
                        for k in ("name", "class_name", "address", "entry_point"):
                            val = item.get(k)
                            if val and str(val).strip():
                                plugin.semantic_cache.put(
                                    program_id,
                                    str(val).strip(),
                                    {
                                        "owner": row.get("owner"),
                                        "domain": row.get("domain"),
                                        "is_noise": bool(row.get("is_noise")),
                                        "confidence": row.get("confidence", 0.0),
                                    },
                                )
            out = dict(raw_result)
            out["triage"] = {
                "kind": norm_kind,
                "preset": "module_clustering",
                "evaluated": len(capped),
                "top_items": rows[:25],
                "usage": _usage_dict(res),
            }
            return out

        goal_text = (
            str(focus).strip()
            if has_focus
            else f"high-signal {norm_kind} relevant to security, crypto, auth, or core business logic"
        )
        lines = [f"Search triage kind={norm_kind} focus={goal_text}", "", "Items:"]
        questions = {}
        for idx, item in enumerate(capped):
            lines.append(f"[{idx}] {json.dumps(item, ensure_ascii=False)[:600]}")
            questions[f"sr_{idx}"] = make_score_question(
                f"Rate how relevant {norm_kind} item [{idx}] is to: {goal_text}",
                _RANK_RUBRIC,
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result

        ranked: list[dict[str, Any]] = []
        for idx, item in enumerate(capped):
            ans = res.answers.get(f"sr_{idx}", {})
            raw_score = ans.get("score")
            score = round(float(raw_score) + 1.0, 4) if isinstance(raw_score, (int, float)) else 0.0
            conf = round(float(ans.get("confidence", 0.0)), 4)
            ranked.append({"index": idx, "item": item, "score": score, "confidence": conf})
            if conf >= 0.70 and (score >= 4.0 or score <= 1.5):
                is_noise = score <= 1.5
                for k in ("entry_point", "address", "name", "class_name", "symbol"):
                    val = item.get(k)
                    if val and str(val).strip():
                        plugin.semantic_cache.put(
                            program_id,
                            str(val).strip(),
                            {
                                "domain": goal_text[:64] if not is_noise else "noise",
                                "is_noise": is_noise,
                                "confidence": conf,
                            },
                        )
        ranked.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        out = dict(raw_result)
        out["triage"] = {
            "kind": norm_kind,
            "focus": goal_text,
            "evaluated": len(capped),
            "top_items": ranked[:25],
            "usage": _usage_dict(res),
        }
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_search_result 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 7. enrich_package_members
# ---------------------------------------------------------------------------


def _extract_package_members(raw_result: Mapping[str, Any]) -> list[dict[str, Any]]:
    members: list[dict[str, Any]] = []
    seen: set[str] = set()
    for key in (
        "native_libs",
        "libraries",
        "frameworks",
        "binaries",
        "macho_binaries",
        "so_files",
        "members",
        "plugins",
        "extensions",
    ):
        entries = raw_result.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            item = dict(entry) if isinstance(entry, Mapping) else {"path": str(entry)}
            item.setdefault("source_group", key)
            ident = str(
                item.get("path")
                or item.get("name")
                or item.get("member_path")
                or item.get("executable")
                or json.dumps(item, sort_keys=True, ensure_ascii=False)
            )
            if ident not in seen:
                seen.add(ident)
                members.append(item)
    return members


def enrich_package_members(
    plugin: Any,
    action: str,
    raw_result: Any,
    *,
    goal: str | None = None,
) -> Any:
    """为 apk_inspect / ipa_inspect 在传入 goal 时推荐最值得加载分析的 Top 5 `.so` / Framework。"""

    if not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    goal_text = str(goal or "").strip()
    if not goal_text:
        return raw_result
    members = _extract_package_members(raw_result)
    if not members:
        return raw_result
    try:
        capped = members[:150]
        lines = [
            f"Package inspection ({action}) reverse-engineering goal: {goal_text}",
            "",
            "Candidate binaries / frameworks / native libraries:",
        ]
        questions: dict[str, dict[str, Any]] = {}
        for idx, member in enumerate(capped):
            lines.append(f"[{idx}] {json.dumps(member, ensure_ascii=False)[:600]}")
            questions[f"pkg_{idx}"] = make_score_question(
                f"Rate how likely package member [{idx}] contains the code for goal: {goal_text}",
                _RANK_RUBRIC,
            )
        res = plugin.evaluate_fast("\n".join(lines), questions)
        if res is None:
            return raw_result
        ranked: list[dict[str, Any]] = []
        for idx, member in enumerate(capped):
            ans = res.answers.get(f"pkg_{idx}", {})
            raw_score = ans.get("score")
            score = round(float(raw_score) + 1.0, 4) if isinstance(raw_score, (int, float)) else 0.0
            conf = round(float(ans.get("confidence", 0.0)), 4)
            ranked.append({"member": member, "score": score, "confidence": conf})
        ranked.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        out = dict(raw_result)
        out["triage_recommended_members"] = ranked[:5]
        return out
    except Exception as exc:
        _LOGGER.debug("enrich_package_members 降级跳过：%s", exc)
        return raw_result


# ---------------------------------------------------------------------------
# 8. maybe_attach_triage_hint
# ---------------------------------------------------------------------------


def maybe_attach_triage_hint(
    plugin: Any,
    tool_name: str,
    raw_result: Any,
    *,
    extra: Mapping[str, Any] | None = None,
) -> Any:
    """仅在高基数截断且尚未运行 AI 分诊时，附加一条简短可执行的 triage_hint。"""

    if not _plugin_ready(plugin) or not isinstance(raw_result, dict):
        return raw_result
    if (
        "triage" in raw_result
        or "triage_outline" in raw_result
        or "triage_recommended_members" in raw_result
        or "triage_hint" in raw_result
    ):
        return raw_result

    truncated = bool(
        raw_result.get("truncated")
        or raw_result.get("has_more")
        or raw_result.get("next_offset") is not None
    )
    total_val = raw_result.get("total") or raw_result.get("total_count")
    shown_val = raw_result.get("count") or raw_result.get("returned")
    high_cardinality = False
    if isinstance(total_val, int) and total_val >= 50:
        if not isinstance(shown_val, int) or total_val > shown_val:
            high_cardinality = True
    if not high_cardinality and isinstance(raw_result.get("c"), str) and len(raw_result["c"]) >= 16_000:
        high_cardinality = True
    if extra and extra.get("truncated"):
        truncated = True

    if not (truncated or high_cardinality):
        return raw_result

    hint_by_tool = {
        "decompile_function": "函数伪代码较长已截断；可传 focus='<目标>' 触发服务端分块大纲与关键块提取。",
        "call_graph": "调用图邻接较多；可传 focus='<目标>' 或 triage=true 启用 callchain_denoise 降噪排序。",
        "references_list": "交叉引用结果已截断；可传 focus='<目标>' 或 triage=true 让服务端按相关性精排。",
        "objc_xrefs": "ObjC 调用点较多；可传 focus='<目标>' 或 triage=true 过滤 UI/胶水噪声。",
        "apk_inspect": "安装包包含多个原生库；可传 goal='<逆向目标>' 自动推荐 Top 5 目标 .so。",
        "ipa_inspect": "安装包包含多个二进制/Framework；可传 goal='<逆向目标>' 自动推荐 Top 5 目标模块。",
    }
    hint = hint_by_tool.get(
        tool_name,
        f"{tool_name} 返回结果较多或已截断；可传 focus='<目标>' 或使用 triage(action='evaluate'/'rank_functions') 批量精排。",
    )
    out = dict(raw_result)
    out["triage_hint"] = hint
    return out
