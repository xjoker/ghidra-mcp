"""High-leverage reverse-engineering triage workflows powered by gemini-decision-1."""

from __future__ import annotations

import asyncio
import json
import math
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .decision_client import (
    DecisionResult,
    GeminiDecisionClient,
    make_noul_question,
    make_score_question,
)
from .ghidra_client import DEFAULT_FACADE_TOOLS, GhidraMCPClient, GhidraMCPClientError
from .rules import MatrixRule, load_ruleset, parse_inline_rules

_RANK_RUBRIC: tuple[str, ...] = (
    "Irrelevant boilerplate, runtime stub, UI glue, or unrelated third-party code.",
    "Weak or indirect relation to the reverse-engineering goal.",
    "Moderately relevant helper, wrapper, or data model related to the goal.",
    "Strong candidate directly participating in the target or security mechanism.",
    "Primary entry point or core implementation of the exact reverse-engineering goal.",
)

_MAX_RANK_CANDIDATES = 1000
_RANK_BATCH_SIZE = 200
_MAX_FILTER_FINDINGS = 500
_FILTER_BATCH_SIZE = 200
_FACADE_DECOMPILE_BATCH_LIMIT = 16
_MAX_DECOMPILE_TARGETS = 16
_SECTION_CHAR_BUDGET = 40_000

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_PAGINATION_NOISE_KEYS = frozenset({
    "offset",
    "limit",
    "next_offset",
    "has_more",
    "cursor",
    "resume_cursor",
    "page",
    "page_size",
    "total_scanned",
    "scanned_entries",
    "bytes_scanned",
    "skipped_blocks",
    "skipped_bytes",
    "elapsed_ms",
    "schema_version",
    "index_status",
    "retry_after_seconds",
    "triage",
    "semantic_cache",
    "presets",
    "hint",
    "next_step_hint",
})
_SECURITY_SCAN_META_KEYS = frozenset({
    "categories",
    "summary",
    "totals",
    "rules",
    "triage",
    "triage_error",
    "skipped_categories",
    "truncated",
    "bytes_scanned",
    "skipped_blocks",
    "skipped_bytes",
})
_WHITESPACE_RE = re.compile(r"\s+")


class TriageInputError(ValueError):
    """Raised when a triage tool receives invalid caller arguments."""


def _safe_prob(ans: Any, key: str, default: float = 0.0) -> float:
    """Safely extract probability/confidence, guarding None, bool, non-numeric, NaN/Inf."""

    if not isinstance(ans, Mapping):
        return default
    raw = ans.get(key)
    if raw is None or isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    return val if math.isfinite(val) else default


def _safe_score(ans: Any) -> float:
    """Convert 0-indexed Decisions API score to 1..5 scale, guarding None/bool/NaN/Inf."""

    if not isinstance(ans, Mapping):
        return 0.0
    raw = ans.get("score")
    if raw is None or isinstance(raw, bool):
        return 0.0
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 0.0
    return val + 1.0 if math.isfinite(val) else 0.0


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in (
            "result",
            "results",
            "items",
            "functions",
            "strings",
            "classes",
            "imports",
            "libraries",
            "exports",
            "files",
        ):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def _flatten_security_scan(scan: Any, *, max_items: int) -> list[dict[str, Any]]:
    if isinstance(scan, list):
        return [
            dict(item) if isinstance(item, dict) else {"detail": str(item)}
            for item in scan[:max_items]
        ]
    if not isinstance(scan, dict):
        return []
    raw_findings = scan.get("findings")
    if isinstance(raw_findings, list):
        return [
            dict(item) if isinstance(item, dict) else {"detail": str(item)}
            for item in raw_findings[:max_items]
        ]
    findings: list[dict[str, Any]] = []
    buckets: Mapping[str, Any] | None = None
    if isinstance(raw_findings, dict):
        buckets = raw_findings
    elif "findings" not in scan:
        buckets = {k: v for k, v in scan.items() if k not in _SECURITY_SCAN_META_KEYS}
    if buckets is not None:
        for category, items in buckets.items():
            if not isinstance(items, list):
                continue
            for item in items:
                if len(findings) >= max_items:
                    return findings
                if isinstance(item, dict):
                    entry = dict(item)
                    entry.setdefault("category", str(category))
                    findings.append(entry)
                else:
                    findings.append({"category": str(category), "detail": str(item)})
    return findings


def _strip_boilerplate(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return None
    if value is None or value == "":
        return None
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if k in _PAGINATION_NOISE_KEYS:
                continue
            sub = _strip_boilerplate(v, depth=depth + 1)
            if sub is not None and sub != [] and sub != {}:
                cleaned[str(k)] = sub
        if not cleaned and depth == 0:
            # Preserve minimal non-empty scalar keys if everything was metadata
            return {
                str(k): v
                for k, v in value.items()
                if v is not None and v != "" and v != [] and v != {}
            }
        return cleaned
    if isinstance(value, list):
        items = [
            sub
            for item in value
            if (sub := _strip_boilerplate(item, depth=depth + 1)) is not None
            and sub != []
            and sub != {}
        ]
        return items
    if isinstance(value, str):
        text = value.strip()
        return text[:300] if text else None
    return value


def _compact_security_scan(data: Any) -> Any:
    findings = _flatten_security_scan(data, max_items=500)
    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.get("severity") or "").lower(), 99),
            str(f.get("category") or ""),
            str(f.get("rule") or ""),
        )
    )
    compact_hits: list[dict[str, Any]] = []
    for item in findings:
        hit: dict[str, Any] = {}
        for key in ("rule", "category", "severity", "title", "evidence", "detail"):
            val = item.get(key)
            if val is not None and str(val).strip():
                hit[key] = str(val).strip()[:200]
        refs = item.get("referenced_from")
        if isinstance(refs, list) and refs:
            fn_names: list[str] = []
            for ref in refs:
                if isinstance(ref, dict):
                    fn = str(ref.get("function") or ref.get("from_address") or "").strip()
                    if fn and fn not in fn_names:
                        fn_names.append(fn[:80])
                if len(fn_names) >= 2:
                    break
            if fn_names:
                hit["funcs"] = fn_names
        if hit:
            compact_hits.append(hit)

    out: dict[str, Any] = {}
    if isinstance(data, dict) and isinstance(summary := data.get("summary"), dict):
        by_cat = summary.get("by_category")
        if isinstance(by_cat, dict):
            non_zero = {str(k): int(v) for k, v in by_cat.items() if isinstance(v, int) and v > 0}
            if non_zero:
                out["summary"] = {"by_category": non_zero}
    if compact_hits:
        out["findings"] = compact_hits
    return out or _strip_boilerplate(data)


def _compact_evidence_data(label: str, data: Any) -> Any:
    if label == "security_scan":
        return _compact_security_scan(data)

    if label in {"strings", "url_strings"}:
        rows = _as_list(data)
        if rows:
            seen: set[str] = set()
            values: list[str] = []
            for row in rows:
                raw_val = row.get("value") if isinstance(row, dict) else row
                if raw_val is None:
                    continue
                text = _WHITESPACE_RE.sub(" ", str(raw_val)).strip()
                if text and text not in seen:
                    seen.add(text)
                    values.append(text[:240])
            if values:
                return values

    if label == "imports":
        rows = _as_list(data)
        if rows:
            seen_imp: set[str] = set()
            imports: list[str] = []
            for row in rows:
                if isinstance(row, dict):
                    sym = str(row.get("name") or row.get("label") or "").strip()
                    lib = str(row.get("library") or "").strip()
                    if not sym:
                        continue
                    token = (
                        f"{lib}:{sym}"
                        if lib and lib.upper() not in {"<EXTERNAL>", "UNKNOWN"}
                        else sym
                    )
                else:
                    token = str(row).strip()
                if token and token not in seen_imp:
                    seen_imp.add(token)
                    imports.append(token[:120])
            if imports:
                return imports

    if label == "libraries":
        rows = _as_list(data)
        if rows:
            libs: list[str] = []
            seen_lib: set[str] = set()
            for row in rows:
                name = (
                    str(row.get("name") or row.get("path") or "").strip()
                    if isinstance(row, dict)
                    else str(row).strip()
                )
                if name and name not in seen_lib:
                    seen_lib.add(name)
                    libs.append(name[:120])
            if libs:
                return libs

    if label == "objc_classes":
        rows = _as_list(data)
        if rows:
            classes: list[Any] = []
            for row in rows:
                if not isinstance(row, dict):
                    if text := str(row).strip():
                        classes.append(text[:120])
                    continue
                cls_name = str(row.get("name") or row.get("class_name") or "").strip()
                if not cls_name:
                    continue
                entry: dict[str, Any] = {"name": cls_name[:120]}
                sup = str(row.get("superclass") or "").strip()
                if sup and sup != "NSObject":
                    entry["super"] = sup[:80]
                methods: list[str] = []
                for mkey in ("methods", "instance_methods", "class_methods"):
                    raw_m = row.get(mkey)
                    if not isinstance(raw_m, list):
                        continue
                    for m in raw_m:
                        mname = (
                            str(m.get("name") or m.get("selector") or "").strip()
                            if isinstance(m, dict)
                            else str(m).strip()
                        )
                        if mname and mname not in methods:
                            methods.append(mname[:80])
                        if len(methods) >= 15:
                            break
                    if len(methods) >= 15:
                        break
                if methods:
                    entry["methods"] = methods
                classes.append(entry if len(entry) > 1 else cls_name[:120])
            if classes:
                return classes

    return _strip_boilerplate(data)


def compact_evidence_section(
    label: str, data: Any, *, max_chars: int = _SECTION_CHAR_BUDGET
) -> str | None:
    """Compact an upstream evidence payload to high-signal JSON within max_chars."""

    compacted = _compact_evidence_data(label, data)
    if compacted is None or compacted == [] or compacted == {}:
        return None
    serialized = json.dumps(compacted, ensure_ascii=False, separators=(",", ":"))
    return f"=== {label} ===\n{serialized[:max_chars]}"


class TriageEngine:
    """Orchestrates static extraction from ghidra-mcp (6+3 facade) and scoring via Decisions API."""

    def __init__(
        self,
        *,
        ghidra: GhidraMCPClient,
        decisions: GeminiDecisionClient,
        rules_dir: Path | None = None,
    ) -> None:
        self.ghidra = ghidra
        self.decisions = decisions
        self.rules_dir = rules_dir

    async def _upstream_tools(self) -> frozenset[str]:
        list_fn = getattr(self.ghidra, "list_tools", None)
        if callable(list_fn):
            return await list_fn()
        return DEFAULT_FACADE_TOOLS

    async def _fetch_functions(
        self, *, program_id: str, limit: int, offset: int, name_filter: str | None
    ) -> Any:
        tools = await self._upstream_tools()
        if "search" in tools or "functions_list" not in tools:
            args: dict[str, Any] = {
                "program_id": program_id,
                "kind": "functions",
                "limit": limit,
                "offset": offset,
            }
            if name_filter:
                args["query"] = name_filter
            return await self.ghidra.call_tool("search", args)
        legacy_args: dict[str, Any] = {
            "program_id": program_id,
            "limit": limit,
            "offset": offset,
        }
        if name_filter:
            legacy_args["contains"] = name_filter
        return await self.ghidra.call_tool("functions_list", legacy_args)

    async def _fetch_security_scan(
        self, *, program_id: str, limit: int, categories: list[str] | None = None
    ) -> Any:
        tools = await self._upstream_tools()
        if "inspect" in tools or "security_scan" not in tools:
            args: dict[str, Any] = {
                "program_id": program_id,
                "kind": "security_scan",
                "limit": limit,
            }
            if categories:
                args["categories"] = categories
            return await self.ghidra.call_tool("inspect", args)
        legacy_args: dict[str, Any] = {"program_id": program_id, "limit": limit}
        if categories:
            legacy_args["categories"] = categories
        return await self.ghidra.call_tool("security_scan", legacy_args)

    async def rank_functions(
        self,
        *,
        program_id: str,
        goal: str,
        name_filter: str | None = None,
        max_candidates: int = 200,
        offset: int = 0,
        candidates: list[dict[str, Any]] | None = None,
        top_k: int = 30,
        min_score: float = 0.0,
    ) -> dict[str, Any]:
        goal = goal.strip()
        if not goal:
            raise TriageInputError("goal 不能为空")
        if not 1 <= max_candidates <= _MAX_RANK_CANDIDATES:
            raise TriageInputError(f"max_candidates 必须在 1..{_MAX_RANK_CANDIDATES} 之间")
        if offset < 0:
            raise TriageInputError("offset 不得小于 0")
        if not 1 <= top_k <= 200:
            raise TriageInputError("top_k 必须在 1..200 之间")

        if candidates is not None:
            resolved_candidates = [
                dict(item) for item in candidates[:max_candidates] if isinstance(item, dict)
            ]
        else:
            raw_functions = await self._fetch_functions(
                program_id=program_id,
                limit=max_candidates,
                offset=offset,
                name_filter=name_filter,
            )
            resolved_candidates = [
                item for item in _as_list(raw_functions) if isinstance(item, dict)
            ]
        if not resolved_candidates:
            return {
                "program_id": program_id,
                "goal": goal,
                "candidates_evaluated": 0,
                "ranked": [],
                "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
            }

        scored: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0

        for start in range(0, len(resolved_candidates), _RANK_BATCH_SIZE):
            batch = resolved_candidates[start : start + _RANK_BATCH_SIZE]
            lines = [f"Reverse-engineering goal: {goal}", "", "Candidate functions:"]
            questions: dict[str, dict[str, Any]] = {}
            for idx_offset, fn in enumerate(batch):
                idx = start + idx_offset
                addr = str(fn.get("entry_point") or fn.get("address") or "")
                name = str(fn.get("name") or "")
                sig = str(fn.get("signature") or "")
                lines.append(f"[{idx}] {addr} | {name} | {sig}")
                questions[f"fn_{idx}"] = make_score_question(
                    f"Rate how relevant candidate [{idx}] ({name}) is to the goal: {goal}",
                    _RANK_RUBRIC,
                )
            result = await self.decisions.evaluate("\n".join(lines), questions)
            total_in += result.input_tokens
            total_out += result.output_tokens
            total_reqs += result.requests_made
            for idx_offset, fn in enumerate(batch):
                idx = start + idx_offset
                ans = result.answers.get(f"fn_{idx}")
                score = _safe_score(ans)
                confidence = _safe_prob(ans, "confidence")
                if score >= min_score:
                    scored.append(
                        {
                            "entry_point": str(fn.get("entry_point") or fn.get("address") or ""),
                            "name": str(fn.get("name") or ""),
                            "signature": str(fn.get("signature") or ""),
                            "score": round(score, 4),
                            "confidence": round(confidence, 4),
                        }
                    )

        scored.sort(key=lambda item: (item["score"], item["confidence"]), reverse=True)
        response: dict[str, Any] = {
            "program_id": program_id,
            "goal": goal,
            "candidates_evaluated": len(resolved_candidates),
            "ranked": scored[:top_k],
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }
        if candidates is None and not name_filter:
            unnamed = sum(
                1 for fn in resolved_candidates if str(fn.get("name") or "").startswith("FUN_")
            )
            if unnamed >= max(5, int(len(resolved_candidates) * 0.7)):
                response["hint"] = (
                    "当前候选集大部分为无符号 FUN_ 函数（常见于 stripped 或 fast 档位大二进制）；"
                    "建议传 name_filter，或先用 ghidra-mcp 的 search(kind='objc_classes'|"
                    "'swift_types'|'strings') + inspect(kind='references') 缩小范围后"
                    "直接传入 candidates 参数打分。"
                )
        return response

    async def filter_findings(
        self,
        *,
        program_id: str,
        findings: list[dict[str, Any]] | None = None,
        categories: list[str] | None = None,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
        include_decompile: bool = False,
        max_findings: int = 100,
    ) -> dict[str, Any]:
        if not 0.0 <= min_true_positive_prob <= 1.0:
            raise TriageInputError("min_true_positive_prob 必须在 0.0..1.0 之间")
        if not 0.0 <= min_confidence <= 1.0:
            raise TriageInputError("min_confidence 必须在 0.0..1.0 之间")
        if not 1 <= max_findings <= _MAX_FILTER_FINDINGS:
            raise TriageInputError(f"max_findings 必须在 1..{_MAX_FILTER_FINDINGS} 之间")

        if findings is None:
            scan_raw = await self._fetch_security_scan(
                program_id=program_id, limit=max_findings, categories=categories
            )
            items = _flatten_security_scan(scan_raw, max_items=max_findings)
        else:
            items = [dict(f) for f in findings[:max_findings] if isinstance(f, dict)]

        if not items:
            return {
                "program_id": program_id,
                "evaluated": 0,
                "kept": [],
                "needs_review": [],
                "filtered_out": [],
                "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
            }

        snippets: dict[int, str] = {}
        if include_decompile:
            await self._attach_decompile_snippets(program_id, items, snippets)

        kept: list[dict[str, Any]] = []
        needs_review: list[dict[str, Any]] = []
        filtered_out: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0

        for start in range(0, len(items), _FILTER_BATCH_SIZE):
            batch = items[start : start + _FILTER_BATCH_SIZE]
            lines = ["Security scan findings to triage for true positive vs false positive:"]
            questions: dict[str, dict[str, Any]] = {}
            for offset, finding in enumerate(batch):
                idx = start + offset
                compact = json.dumps(finding, ensure_ascii=False)[:1200]
                lines.append(f"[{idx}] {compact}")
                if idx in snippets:
                    lines.append(f"    decompiled_context: {snippets[idx]}")
                questions[f"tp_{idx}"] = make_noul_question(
                    f"Is finding [{idx}] a genuine security risk or meaningful RE lead "
                    "(not benign logging, test code, boilerplate, or a false positive)?"
                )
            result = await self.decisions.evaluate("\n".join(lines), questions)
            total_in += result.input_tokens
            total_out += result.output_tokens
            total_reqs += result.requests_made

            for offset, finding in enumerate(batch):
                idx = start + offset
                ans = result.answers.get(f"tp_{idx}")
                prob = _safe_prob(ans, "noul")
                conf = _safe_prob(ans, "confidence")
                annotated = {
                    "finding": finding,
                    "true_positive_prob": round(prob, 4),
                    "confidence": round(conf, 4),
                }
                if conf < min_confidence:
                    needs_review.append(annotated)
                elif prob >= min_true_positive_prob:
                    kept.append(annotated)
                else:
                    filtered_out.append(annotated)

        kept.sort(key=lambda item: (item["true_positive_prob"], item["confidence"]), reverse=True)
        needs_review.sort(key=lambda item: item["true_positive_prob"], reverse=True)
        return {
            "program_id": program_id,
            "evaluated": len(items),
            "kept": kept,
            "needs_review": needs_review,
            "filtered_out": filtered_out,
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }

    async def _attach_decompile_snippets(
        self,
        program_id: str,
        items: list[dict[str, Any]],
        snippets: dict[int, str],
    ) -> None:
        addr_to_indices: dict[str, list[int]] = {}
        for idx, item in enumerate(items):
            addr: str | None = None
            raw_addr = item.get("function_address") or item.get("address")
            if isinstance(raw_addr, str) and raw_addr.strip():
                addr = raw_addr.strip()
            elif isinstance(refs := item.get("referenced_from"), list):
                for ref in refs:
                    if isinstance(ref, dict):
                        cand = ref.get("entry_point") or ref.get("from_address")
                        if isinstance(cand, str) and cand.strip():
                            addr = cand.strip()
                            break
            if addr is None:
                continue
            if addr not in addr_to_indices and len(addr_to_indices) >= _MAX_DECOMPILE_TARGETS:
                continue
            addr_to_indices.setdefault(addr, []).append(idx)

        if not addr_to_indices:
            return

        unique_addrs = list(addr_to_indices)[:_FACADE_DECOMPILE_BATCH_LIMIT]
        tools = await self._upstream_tools()
        if "decompile" in tools or "decompile_function" not in tools:
            try:
                dec = await self.ghidra.call_tool(
                    "decompile",
                    {
                        "program_id": program_id,
                        "address": unique_addrs,
                        "max_chars": 2000,
                        "timeout_seconds": 15,
                        "triage": False,
                    },
                )
            except GhidraMCPClientError:
                return
            batch_rows = dec.get("results") if isinstance(dec, dict) else None
            if isinstance(batch_rows, list):
                for pos, row in enumerate(batch_rows):
                    if not isinstance(row, dict) or row.get("ok") is False:
                        continue
                    code = row.get("c") or row.get("code") or row.get("decompiled_c")
                    if not isinstance(code, str) or not code.strip():
                        continue
                    fallback_addr = unique_addrs[pos] if pos < len(unique_addrs) else ""
                    row_addr = str(row.get("address") or fallback_addr).strip()
                    cleaned_snippet = _WHITESPACE_RE.sub(" ", code).strip()[:1500]
                    for target_idx in addr_to_indices.get(row_addr, ()):
                        snippets[target_idx] = cleaned_snippet
            elif isinstance(dec, dict):
                code = dec.get("c") or dec.get("code") or dec.get("decompiled_c")
                if isinstance(code, str) and code.strip() and len(unique_addrs) == 1:
                    cleaned_snippet = _WHITESPACE_RE.sub(" ", code).strip()[:1500]
                    for target_idx in addr_to_indices[unique_addrs[0]]:
                        snippets[target_idx] = cleaned_snippet
            return

        sem = asyncio.Semaphore(8)

        async def _decompile_legacy(addr: str) -> None:
            async with sem:
                try:
                    dec = await self.ghidra.call_tool(
                        "decompile_function",
                        {
                            "program_id": program_id,
                            "address": addr,
                            "timeout_seconds": 15,
                            "max_chars": 2000,
                            "resolve_objc": False,
                        },
                    )
                    code = (
                        (dec.get("c") or dec.get("code") or dec.get("decompiled_c"))
                        if isinstance(dec, dict)
                        else None
                    )
                    if isinstance(code, str) and code.strip():
                        cleaned_snippet = _WHITESPACE_RE.sub(" ", code).strip()[:1500]
                        for target_idx in addr_to_indices.get(addr, ()):
                            snippets[target_idx] = cleaned_snippet
                except GhidraMCPClientError:
                    return

        await asyncio.gather(*(_decompile_legacy(addr) for addr in unique_addrs))

    async def behavior_matrix(
        self,
        *,
        program_id: str,
        ruleset: str = "mobile_security",
        custom_rules: list[dict[str, Any]] | None = None,
        min_probability: float = 0.5,
        file_id: str | None = None,
    ) -> dict[str, Any]:
        if not 0.0 <= min_probability <= 1.0:
            raise TriageInputError("min_probability 必须在 0.0..1.0 之间")

        loaded = load_ruleset(ruleset, extra_dir=self.rules_dir)
        rules: list[MatrixRule] = list(loaded.rules)
        if custom_rules:
            existing_ids = {r.id for r in rules}
            for custom in parse_inline_rules(custom_rules):
                if custom.id in existing_ids:
                    raise TriageInputError(
                        f"custom_rules 与规则集 {ruleset!r} 存在重复 id：{custom.id!r}"
                    )
                rules.append(custom)
                existing_ids.add(custom.id)

        evidence, sources, skipped = await self._collect_evidence_bundle(
            program_id=program_id, file_id=file_id
        )
        questions = {rule.id: make_noul_question(rule.instructions) for rule in rules}
        result: DecisionResult = await self.decisions.evaluate(evidence, questions)

        all_rows: list[dict[str, Any]] = []
        triggered: list[dict[str, Any]] = []
        by_category: dict[str, dict[str, int]] = {}
        for rule in rules:
            ans = result.answers.get(rule.id)
            prob = _safe_prob(ans, "noul")
            conf = _safe_prob(ans, "confidence")
            is_hit = prob >= min_probability
            row = {
                "id": rule.id,
                "category": rule.category,
                "probability": round(prob, 4),
                "confidence": round(conf, 4),
                "triggered": is_hit,
            }
            all_rows.append(row)
            cat_bucket = by_category.setdefault(rule.category, {"total": 0, "triggered": 0})
            cat_bucket["total"] += 1
            if is_hit:
                cat_bucket["triggered"] += 1
                triggered.append(row)

        triggered.sort(key=lambda item: (item["probability"], item["confidence"]), reverse=True)
        return {
            "program_id": program_id,
            "ruleset": loaded.name,
            "rules_evaluated": len(rules),
            "triggered_count": len(triggered),
            "triggered": triggered,
            "by_category": by_category,
            "all_rules": all_rows,
            "evidence_sources": sources,
            "skipped_sources": skipped,
            "usage": {
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "requests_made": result.requests_made,
            },
        }

    async def _collect_evidence_bundle(
        self,
        *,
        program_id: str,
        file_id: str | None,
    ) -> tuple[str, list[str], list[str]]:
        tools = await self._upstream_tools()
        use_facade = any(t in tools for t in ("workspace", "inspect", "search")) or not any(
            t in tools
            for t in ("program_info", "security_scan", "imports_exports_list", "strings_list")
        )
        if use_facade:
            calls: list[tuple[str, str, dict[str, Any]]] = [
                ("program_info", "workspace", {"action": "info", "program_id": program_id}),
                (
                    "security_scan",
                    "inspect",
                    {"program_id": program_id, "kind": "security_scan", "limit": 200},
                ),
                (
                    "imports",
                    "search",
                    {
                        "program_id": program_id,
                        "kind": "imports_exports",
                        "limit": 200,
                        "args": {"kind": "imports"},
                    },
                ),
                (
                    "libraries",
                    "search",
                    {
                        "program_id": program_id,
                        "kind": "imports_exports",
                        "limit": 100,
                        "args": {"kind": "libraries"},
                    },
                ),
                (
                    "objc_classes",
                    "search",
                    {"program_id": program_id, "kind": "objc_classes", "limit": 100},
                ),
                (
                    "strings",
                    "search",
                    {"program_id": program_id, "kind": "strings", "limit": 200},
                ),
                (
                    "url_strings",
                    "search",
                    {
                        "program_id": program_id,
                        "kind": "strings",
                        "query": "https://",
                        "limit": 100,
                    },
                ),
            ]
            if file_id:
                calls.append(
                    ("ipa_inspect", "workspace", {"action": "ipa_inspect", "file_id": file_id})
                )
        else:
            calls = [
                ("program_info", "program_info", {"program_id": program_id}),
                ("security_scan", "security_scan", {"program_id": program_id, "limit": 200}),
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

        async def _safe_call(
            label: str, tool: str, args: dict[str, Any]
        ) -> tuple[str, Any, str | None]:
            try:
                data = await self.ghidra.call_tool(tool, args)
                return label, data, None
            except GhidraMCPClientError as exc:
                return label, None, str(exc)

        gathered = await asyncio.gather(*(_safe_call(lbl, tool, args) for lbl, tool, args in calls))
        sections: list[str] = []
        sources: list[str] = []
        skipped: list[str] = []
        for label, data, err in gathered:
            if err is not None:
                skipped.append(f"{label}: {err[:120]}")
                continue
            if data is None or data == [] or data == {}:
                continue
            rendered = compact_evidence_section(label, data)
            if rendered is None:
                continue
            sources.append(label)
            sections.append(rendered)
        if not sections:
            raise GhidraMCPClientError("无法从 ghidra-mcp 收集任何程序证据：" + "; ".join(skipped))
        return "\n\n".join(sections), sources, skipped
