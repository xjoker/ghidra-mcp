"""security_scan 的扫描逻辑：对导入名、内存字符串与内存字节匹配 security_rules 里的规则表。

纯函数：输入是普通 Python 数据（导入列表、内存块字节），不触碰 Ghidra；
把命中映射到调用它们的函数是 tools/triage.py 的事。
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from math import log2
import re
from typing import Any

from .jni import Block
from .security_rules import (
    BENIGN_URL_HOSTS,
    CONSTANT_RULES,
    HIGH_ENTROPY,
    IMPORT_RULES,
    SEVERITIES,
    STRING_RULES,
    ConstantRule,
    ImportRule,
    StringRule,
)

DEFAULT_PER_RULE_CAP = 25
_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,4096}")
_MAX_STRINGS = 2_000_000
_MAX_EVIDENCE_CHARS = 200
_CODE_ONLY_BLOCK = re.compile(
    r"(^|\.)(__text|text|__stubs|__stub_helper|__auth_stubs|__auth_got|plt|plt\.got|plt\.sec|init|fini)$"
)
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

# PT_DENY_ATTACH(31) 作为 ptrace 第一个参数装入：arm64 的 mov w0,#0x1f，x86 的 mov edi,0x1f 等。
_DENY_ATTACH = re.compile(r"\bmov\w*\s+(?:w0|x0|r0|edi|rdi|eax),\s*#?(?:0x1f|31)\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ImportSite:
    """一个导入符号；handle 留给 Java 层回查调用点，纯函数不看它。"""

    name: str
    library: str | None = None
    address: int | None = None
    handle: Any = None


@dataclass(frozen=True, slots=True)
class Hit:
    rule_id: str
    category: str
    severity: str
    title: str
    kind: str  # import | string | constant
    evidence: str
    address: int | None = None
    detail: str | None = None
    handle: Any = None


def normalize_import(name: str) -> str:
    """去掉一个前导下划线（Mach-O 把 C 名字加了前缀）。"""

    return name[1:] if name.startswith("_") else name


def loads_pt_deny_attach(instruction_texts: Iterable[str]) -> bool:
    """调用 ptrace 之前的几条指令里是否把 PT_DENY_ATTACH(31) 装进第一个参数寄存器。"""

    return any(_DENY_ATTACH.search(text) for text in instruction_texts)


def _clip(text: str) -> str:
    return text if len(text) <= _MAX_EVIDENCE_CHARS else text[:_MAX_EVIDENCE_CHARS] + "…"


def _selected(category: str, categories: frozenset[str] | None) -> bool:
    return categories is None or category in categories


# ---- 导入 ---------------------------------------------------------------------------------------

_COMPILED_IMPORTS = tuple((rule, re.compile(rule.names)) for rule in IMPORT_RULES)


def match_imports(
    imports: Iterable[ImportSite],
    *,
    categories: frozenset[str] | None = None,
    rules: tuple[tuple[ImportRule, re.Pattern[str]], ...] = _COMPILED_IMPORTS,
) -> Iterator[Hit]:
    for site in imports:
        name = normalize_import(site.name)
        for rule, pattern in rules:
            if _selected(rule.category, categories) and pattern.fullmatch(name):
                where = f" ({site.library})" if site.library else ""
                yield Hit(
                    rule.id,
                    rule.category,
                    rule.severity,
                    rule.title,
                    "import",
                    f"{site.name}{where}",
                    site.address,
                    handle=site.handle,
                )


# ---- 字符串 -------------------------------------------------------------------------------------

_COMPILED_STRINGS = tuple(
    (rule, re.compile(rule.pattern, re.IGNORECASE if rule.ignore_case else 0))
    for rule in STRING_RULES
)


def scannable_for_strings(block: Block) -> bool:
    """只含机器码或桩的块不提取字符串；常量段与数据段才提取。"""

    return _CODE_ONLY_BLOCK.search(block.name.lower()) is None


def extract_strings(
    blocks: Iterable[Block], limit: int = _MAX_STRINGS
) -> Iterator[tuple[int, str]]:
    """从块字节里提取可打印 ASCII 串（长度 4 到 4096）：(地址, 文本)。不依赖分析是否完成。"""

    produced = 0
    for block in blocks:
        if not scannable_for_strings(block):
            continue
        for match in _PRINTABLE.finditer(block.data):
            yield block.start + match.start(), match.group().decode("ascii")
            produced += 1
            if produced >= limit:
                return


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum(count / total * log2(count / total) for count in counts.values())


def _entropy_hit(address: int, text: str) -> Hit | None:
    spec = HIGH_ENTROPY
    if not spec["min_length"] <= len(text) <= spec["max_length"] or not spec["charset"].match(text):
        return None
    if not (any(c.isdigit() for c in text) and any(c.isalpha() for c in text)):
        return None
    if shannon_entropy(text) < spec["min_entropy"]:
        return None
    return Hit(
        spec["id"],
        spec["category"],
        spec["severity"],
        spec["title"],
        "string",
        _clip(text),
        address,
    )


def match_strings(
    strings: Iterable[tuple[int, str]],
    *,
    categories: frozenset[str] | None = None,
    rules: tuple[tuple[StringRule, re.Pattern[str]], ...] = _COMPILED_STRINGS,
) -> Iterator[Hit]:
    active = tuple(
        (rule, pattern) for rule, pattern in rules if _selected(rule.category, categories)
    )
    entropy_on = _selected(HIGH_ENTROPY["category"], categories)
    for address, text in strings:
        matched = False
        for rule, pattern in active:
            found = pattern.search(text)
            if found is None:
                continue
            if rule.category == "network_endpoints" and BENIGN_URL_HOSTS.match(found.group()):
                continue
            if rule.id == "network.ip_address" and not _valid_ip(text):
                continue
            matched = True
            yield Hit(
                rule.id, rule.category, rule.severity, rule.title, "string", _clip(text), address
            )
        if entropy_on and not matched:
            hit = _entropy_hit(address, text)
            if hit is not None:
                yield hit


def _valid_ip(text: str) -> bool:
    octets = text.partition(":")[0].split(".")
    values = [int(item) for item in octets]
    return (
        all(0 <= value <= 255 for value in values) and values[0] not in (0, 127) and any(values[1:])
    )


# ---- 内存常量 -----------------------------------------------------------------------------------

_MAX_CONSTANT_HITS_PER_PATTERN = 8


def scan_constants(
    blocks: Iterable[Block],
    *,
    categories: frozenset[str] | None = None,
    rules: tuple[ConstantRule, ...] = CONSTANT_RULES,
) -> Iterator[Hit]:
    active = [rule for rule in rules if _selected(rule.category, categories)]
    if not active:
        return
    for block in blocks:
        for rule in active:
            for label, pattern in rule.patterns:
                position, found = block.data.find(pattern), 0
                while position != -1 and found < _MAX_CONSTANT_HITS_PER_PATTERN:
                    yield Hit(
                        rule.id,
                        rule.category,
                        rule.severity,
                        rule.title,
                        "constant",
                        f"{label}: {pattern[:16].hex()}",
                        block.start + position,
                        detail=f"块 {block.name}",
                    )
                    found += 1
                    position = block.data.find(pattern, position + len(pattern))


# ---- 汇总 ---------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScanResult:
    hits: tuple[Hit, ...]
    totals: dict[str, int]  # 规则 id -> 命中总数（含超出每条规则保留上限的部分）


def collect(hits: Iterable[Hit], per_rule_cap: int = DEFAULT_PER_RULE_CAP) -> ScanResult:
    """每条规则只保留前 per_rule_cap 个命中，总数照实计；结果按严重度、类别、规则、地址排序。"""

    kept: list[Hit] = []
    totals: Counter[str] = Counter()
    for hit in hits:
        totals[hit.rule_id] += 1
        if totals[hit.rule_id] <= per_rule_cap:
            kept.append(hit)
    kept.sort(
        key=lambda hit: (
            _SEVERITY_RANK[hit.severity],
            hit.category,
            hit.rule_id,
            -1 if hit.address is None else hit.address,
        )
    )
    return ScanResult(tuple(kept), dict(totals))
