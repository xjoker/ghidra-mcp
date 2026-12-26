"""Ruleset loading and validation for behavior matrix triage."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import yaml


class RulesetError(ValueError):
    """Raised when a ruleset cannot be found or has invalid structure."""


@dataclass(frozen=True, slots=True)
class MatrixRule:
    id: str
    category: str
    instructions: str


@dataclass(frozen=True, slots=True)
class Ruleset:
    name: str
    description: str
    rules: tuple[MatrixRule, ...]


def _builtin_rules_dir() -> Traversable:
    return resources.files("ghidra_triage_mcp").joinpath("rules")


def _parse_ruleset_file(path: Traversable) -> Ruleset:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise RulesetError(f"规则文件必须是 YAML 映射：{path.name}")
    name = str(raw.get("name") or Path(path.name).stem).strip()
    description = str(raw.get("description") or "").strip()
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise RulesetError(f"规则集 {name!r} 必须包含非空 rules 列表")
    rules: list[MatrixRule] = []
    seen: set[str] = set()
    for entry in raw_rules:
        if not isinstance(entry, dict):
            raise RulesetError(f"规则集 {name!r} 中存在非映射规则项")
        rule_id = str(entry.get("id", "")).strip()
        category = str(entry.get("category", "general")).strip() or "general"
        instructions = str(entry.get("instructions", "")).strip()
        if not rule_id or not instructions:
            raise RulesetError(f"规则集 {name!r} 中每条规则都必须包含 id 和 instructions")
        if rule_id in seen:
            raise RulesetError(f"规则集 {name!r} 存在重复规则 id：{rule_id!r}")
        seen.add(rule_id)
        rules.append(MatrixRule(id=rule_id, category=category, instructions=instructions))
    return Ruleset(name=name, description=description, rules=tuple(rules))


def list_rulesets(extra_dir: Path | None = None) -> dict[str, Traversable]:
    found: dict[str, Traversable] = {}
    search_dirs: list[Traversable] = [_builtin_rules_dir()]
    if extra_dir is not None:
        resolved_extra = Path(extra_dir)
        if resolved_extra.is_dir():
            search_dirs.append(resolved_extra)
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        entries = sorted(directory.iterdir(), key=lambda entry: entry.name)
        for entry in entries:
            if entry.is_file() and entry.name.endswith(".yaml"):
                found[Path(entry.name).stem] = entry
    return found


def load_ruleset(name: str, *, extra_dir: Path | None = None) -> Ruleset:
    available = list_rulesets(extra_dir)
    if name not in available:
        choices = ", ".join(sorted(available)) or "(none)"
        raise RulesetError(f"未知规则集 {name!r}；可用规则集：{choices}")
    return _parse_ruleset_file(available[name])


def parse_inline_rules(items: list[dict[str, Any]]) -> tuple[MatrixRule, ...]:
    rules: list[MatrixRule] = []
    seen: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise RulesetError(f"custom_rules[{idx}] 必须是对象")
        rule_id = str(item.get("id", f"custom_{idx + 1}")).strip()
        category = str(item.get("category", "custom")).strip() or "custom"
        instructions = str(item.get("instructions", "")).strip()
        if not rule_id or not instructions:
            raise RulesetError(f"custom_rules[{idx}] 必须包含非空 id 和 instructions")
        if rule_id in seen:
            raise RulesetError(f"custom_rules 存在重复 id：{rule_id!r}")
        seen.add(rule_id)
        rules.append(MatrixRule(id=rule_id, category=category, instructions=instructions))
    return tuple(rules)
