"""security_scan 的扫描逻辑：对导入名、内存字符串与内存字节匹配 security_rules 里的规则表。

纯函数：输入是普通 Python 数据（导入列表、内存块字节），不触碰 Ghidra；
把命中映射到调用它们的函数是 tools/triage.py 的事。
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import islice
from math import log2
import re
from typing import Any

from .apihash_floss import extract_stack_strings, scan_api_hashes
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
_UTF16LE_PRINTABLE = re.compile(rb"(?:[\x20-\x7e]\x00){4,2048}")
_STDCALL_SUFFIX = re.compile(r"@\d+$")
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


def normalize_import(
    name: str, *, format_kind: str | None = None, bits: int | None = None
) -> str:
    """规范化导入符号名：去 DLL:: 前缀、__imp_、@N stdcall 后缀；除 64 位 PE 外去掉一个前导下划线。"""

    if "::" in name:
        name = name.rsplit("::", 1)[-1]
    if name.startswith("__imp_"):
        name = name[6:]
    name = _STDCALL_SUFFIX.sub("", name)
    if not (format_kind == "pe" and bits == 64) and name.startswith("_"):
        name = name[1:]
    return name


def _import_match_candidates(name: str) -> tuple[str, ...]:
    """Zw* 内核/ntdll 导出在匹配规则时也按 Nt* 尝试。"""

    if len(name) > 2 and name.startswith("Zw") and name[2].isupper():
        return (name, "Nt" + name[2:])
    return (name,)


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
    format_kind: str | None = None,
    bits: int | None = None,
) -> Iterator[Hit]:
    for site in imports:
        normalized = normalize_import(site.name, format_kind=format_kind, bits=bits)
        candidates = _import_match_candidates(normalized)
        for rule, pattern in rules:
            if _selected(rule.category, categories) and any(
                pattern.fullmatch(cand) for cand in candidates
            ):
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


_STRING_BATCH_SIZE = 32_768

# 每条默认 StringRule 对应的必要字面量锚点（零漏报）：
# 批量拼接后用 C 层 str.find 预筛，99.9% 不命中的字符串跳过全部正则。
# 值是 (ignore_case, anchors)；网络 IP 规则用多行正则直接批扫，不走字面量锚点。
_RULE_ANCHORS: dict[str, tuple[bool, tuple[str, ...]]] = {
    "environment.jailbreak_path": (
        False,
        (
            "/Applications/",
            "/usr/sbin/sshd",
            "/usr/libexec/sftp-server",
            "/etc/apt",
            "/var/lib/",
            "/var/jb",
            "/private/jailbreak.txt",
            "/.installed_unc0ver",
            "/.bootstrapped_electra",
            "/.cydia_no_stash",
            "/bin/bash",
            "/usr/bin/ssh",
            "cydia://",
            "sileo://",
            "zbra://",
            "MobileSubstrate",
            "libsubstrate",
            "/private/var/",
        ),
    ),
    "environment.root_path": (
        True,
        (
            "/su",
            "superuser.apk",
            "magisk",
            "supersu",
            "noshufou",
            "koushikdutta",
            "which su",
            "test-keys",
            "busybox",
        ),
    ),
    "environment.hooking_framework": (
        True,
        (
            "frida",
            "gum-js-loop",
            "gmain",
            "linjector",
            "cycript",
            "substrateloader",
            "libhooker",
            "sslkillswitch",
            "objection",
            "xposed",
            "lsposed",
            "substitute",
        ),
    ),
    "environment.emulator": (
        False,
        (
            "goldfish",
            "ranchu",
            "sdk_gphone",
            "generic_x86",
            "Genymotion",
            "qemu_pipe",
            "ro.kernel.qemu",
            "vbox86",
            "Andy",
            "nox",
        ),
    ),
    "anti_debug.debug_markers": (
        False,
        (
            "TracerPid",
            "/proc/self/",
            "ro.debuggable",
            "isDebuggerConnected",
            "android.os.Debug",
            "/proc/net/tcp",
        ),
    ),
    "dynamic.dlopen_path": (False, ("DYLD_INSERT_LIBRARIES", "LD_PRELOAD")),
    "weak_crypto.ecb": (True, ("/ecb", "kccoptionecbmode")),
    "weak_crypto.weak_cipher": (False, ("DES", "RC4", "RC2", "Blowfish")),
    "weak_crypto.weak_digest": (True, ("md5", "md4", "sha1", "sha-1")),
    "tls_trust.ats_key": (
        False,
        ("NSAllowsArbitraryLoads", "NSExceptionAllowsInsecureHTTPLoads"),
    ),
    "tls_trust.trust_all": (
        True,
        (
            "allow_all_hostname_verifier",
            "trustallcerts",
            "trustallhosts",
            "allowallhostnameverifier",
        ),
    ),
    "unsafe_api.uiwebview": (False, ("UIWebView",)),
    "network.cleartext_url": (False, ("http://", "ws://")),
    "network.https_url": (False, ("https://", "wss://")),
    "secrets.private_key": (False, ("PRIVATE KEY-----",)),
    "secrets.certificate": (False, ("-----BEGIN CERTIFICATE-----",)),
    "secrets.aws_access_key": (False, ("AKIA",)),
    "secrets.google_api_key": (False, ("AIza",)),
    "secrets.stripe_live": (False, ("k_live_",)),
    "secrets.github_token": (False, ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    "secrets.slack_token": (False, ("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-")),
    "secrets.jwt": (False, ("eyJ",)),
    "secrets.assignment": (
        True,
        (
            "api_key",
            "api-key",
            "apikey",
            "secret",
            "passwd",
            "password",
            "access_token",
            "access-token",
            "accesstoken",
            "client_secret",
            "client-secret",
        ),
    ),
    "persistence.win_run_key": (True, ("currentversion\\run",)),
    "persistence.linux_ld_preload": (False, ("/etc/ld.so.preload", "LD_AUDIT")),
    "network.linux_raw_socket": (False, ("AF_PACKET", "SOCK_RAW")),
}
_BATCH_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$", re.MULTILINE)
_BATCH_ENTROPY_RE = re.compile(
    rf"^(?=[A-Za-z0-9+/=_\-]*\d)(?=[A-Za-z0-9+/=_\-]*[A-Za-z])"
    rf"[A-Za-z0-9+/=_\-]{{{HIGH_ENTROPY['min_length']},{HIGH_ENTROPY['max_length']}}}$",
    re.MULTILINE,
)


@dataclass(slots=True)
class ExtractStats:
    """记录 extract_strings 提取的字符串数量以及是否因达到上限而截断。"""

    produced: int = 0
    truncated: bool = False


def scannable_for_strings(block: Block) -> bool:
    """只含机器码或桩的块不提取字符串；常量段与数据段才提取。"""

    return _CODE_ONLY_BLOCK.search(block.name.lower()) is None


def extract_strings(
    blocks: Iterable[Block],
    limit: int = _MAX_STRINGS,
    *,
    stats: ExtractStats | None = None,
    include_utf16le: bool = True,
) -> Iterator[tuple[int, str]]:
    """从块字节里提取可打印 ASCII 串（长度 4-4096）与可选 UTF-16LE 宽串（4-2048 字符）：(地址, 文本)。"""

    produced = 0
    for block in blocks:
        if not scannable_for_strings(block):
            continue
        view = block.data.view() if hasattr(block.data, "view") else block.data
        for match in _PRINTABLE.finditer(view):
            if produced >= limit:
                if stats is not None:
                    stats.truncated = True
                return
            produced += 1
            if stats is not None:
                stats.produced = produced
            yield block.start + match.start(), match.group().decode("ascii")
        if not include_utf16le:
            continue
        for match in _UTF16LE_PRINTABLE.finditer(view):
            if produced >= limit:
                if stats is not None:
                    stats.truncated = True
                return
            produced += 1
            if stats is not None:
                stats.produced = produced
            yield block.start + match.start(), match.group().decode("utf-16-le")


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


def _match_rule(rule: StringRule, pattern: re.Pattern[str], text: str) -> bool:
    if rule.category == "network_endpoints":
        if rule.id == "network.ip_address":
            return pattern.search(text) is not None and _valid_ip(text)
        return any(not BENIGN_URL_HOSTS.match(m.group()) for m in pattern.finditer(text))
    return pattern.search(text) is not None


def _match_single_string(
    address: int,
    text: str,
    active: tuple[tuple[StringRule, re.Pattern[str]], ...],
    entropy_on: bool,
) -> Iterator[Hit]:
    matched = False
    for rule, pattern in active:
        if not _match_rule(rule, pattern, text):
            continue
        matched = True
        yield Hit(
            rule.id,
            rule.category,
            rule.severity,
            rule.title,
            "string",
            _clip(text),
            address,
        )
    if entropy_on and not matched:
        hit = _entropy_hit(address, text)
        if hit is not None:
            yield hit


def _match_batch(
    batch: list[tuple[int, str]],
    active: tuple[tuple[StringRule, re.Pattern[str]], ...],
    entropy_on: bool,
) -> Iterator[Hit]:
    """把一批不含换行符的字符串用 \\n 拼成大缓冲区，用 C 层 str.find 定位候选行再精确验证。"""

    texts = [text for _, text in batch]
    joined = "\n".join(texts)
    # 每行在 joined 里的起始偏移，用于把字节偏移二分映射回行号
    starts: list[int] = []
    offset = 0
    for text in texts:
        starts.append(offset)
        offset += len(text) + 1

    # 候选行号 -> 需要验证的规则下标集合（按规则顺序去重）
    candidates: dict[int, set[int]] = {}
    joined_lower: str | None = None

    for rule_idx, (rule, _pattern) in enumerate(active):
        if rule.id == "network.ip_address":
            for match in _BATCH_IP_RE.finditer(joined):
                line_idx = bisect_right(starts, match.start()) - 1
                candidates.setdefault(line_idx, set()).add(rule_idx)
            continue
        ignore_case, anchors = _RULE_ANCHORS[rule.id]
        if ignore_case:
            if joined_lower is None:
                joined_lower = joined.lower()
            haystack = joined_lower
        else:
            haystack = joined
        for anchor in anchors:
            pos = haystack.find(anchor)
            while pos != -1:
                line_idx = bisect_right(starts, pos) - 1
                candidates.setdefault(line_idx, set()).add(rule_idx)
                # 跳到下一行起点，避免同一行里多次命中同一个锚点重复二分
                next_line = starts[line_idx + 1] if line_idx + 1 < len(starts) else len(haystack)
                pos = haystack.find(anchor, next_line)

    entropy_lines: set[int] = set()
    if entropy_on:
        for match in _BATCH_ENTROPY_RE.finditer(joined):
            line_idx = bisect_right(starts, match.start()) - 1
            entropy_lines.add(line_idx)

    for line_idx in sorted(candidates.keys() | entropy_lines):
        address, text = batch[line_idx]
        matched = False
        rule_indices = candidates.get(line_idx)
        if rule_indices is not None:
            for rule_idx in sorted(rule_indices):
                rule, pattern = active[rule_idx]
                if not _match_rule(rule, pattern, text):
                    continue
                matched = True
                yield Hit(
                    rule.id,
                    rule.category,
                    rule.severity,
                    rule.title,
                    "string",
                    _clip(text),
                    address,
                )
        if not matched and line_idx in entropy_lines:
            hit = _entropy_hit(address, text)
            if hit is not None:
                yield hit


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
    if not active and not entropy_on:
        return
    use_batch = all(
        rule.id == "network.ip_address" or rule.id in _RULE_ANCHORS for rule, _ in active
    )
    if not use_batch:
        for address, text in strings:
            yield from _match_single_string(address, text, active, entropy_on)
        return

    iterator = iter(strings)
    while True:
        chunk = list(islice(iterator, _STRING_BATCH_SIZE))
        if not chunk:
            break
        clean: list[tuple[int, str]] = []
        for address, text in chunk:
            if "\n" in text:
                if clean:
                    yield from _match_batch(clean, active, entropy_on)
                    clean.clear()
                yield from _match_single_string(address, text, active, entropy_on)
            else:
                clean.append((address, text))
        if clean:
            yield from _match_batch(clean, active, entropy_on)


def scan_strings_in_blocks(
    blocks: Iterable[Block],
    *,
    categories: frozenset[str] | None = None,
    include_utf16le: bool = True,
    stats: ExtractStats | None = None,
) -> Iterator[Hit]:
    """在内存块上扫描字符串规则；非 PE 且无高熵/IP 规则时走零提取字节锚点快路径。"""

    active = tuple(
        (rule, pattern)
        for rule, pattern in _COMPILED_STRINGS
        if _selected(rule.category, categories)
    )
    entropy_on = _selected(HIGH_ENTROPY["category"], categories)
    if not active and not entropy_on:
        return
    can_fast_anchor = (
        not include_utf16le
        and not entropy_on
        and all(rule.id != "network.ip_address" and rule.id in _RULE_ANCHORS for rule, _ in active)
    )
    if not can_fast_anchor:
        try:
            extracted = extract_strings(blocks, stats=stats, include_utf16le=include_utf16le)
        except TypeError:
            extracted = extract_strings(blocks, stats=stats)
        yield from match_strings(extracted, categories=categories)
        return

    for block in blocks:
        if not scannable_for_strings(block):
            continue
        data = block.data
        view = data.view() if hasattr(data, "view") else data
        raw_bytes = bytes(view) if not isinstance(view, (bytes, bytearray)) else view
        n = len(raw_bytes)
        spans: dict[tuple[int, int], set[int]] = {}
        raw_lower: bytes | None = None
        for rule_idx, (rule, _pattern) in enumerate(active):
            ignore_case, anchors = _RULE_ANCHORS[rule.id]
            if ignore_case:
                if raw_lower is None:
                    raw_lower = raw_bytes.lower()
                haystack = raw_lower
            else:
                haystack = raw_bytes
            for anchor in anchors:
                ab = anchor.encode("ascii")
                pos = haystack.find(ab)
                while pos != -1:
                    s = pos
                    lim_l = max(0, pos - 4096)
                    while s > lim_l and 0x20 <= raw_bytes[s - 1] <= 0x7E:
                        s -= 1
                    e = pos + len(ab)
                    lim_r = min(n, s + 4096)
                    while e < lim_r and 0x20 <= raw_bytes[e] <= 0x7E:
                        e += 1
                    if e - s >= 4:
                        spans.setdefault((s, e), set()).add(rule_idx)
                    pos = haystack.find(ab, e)
        for (s, e), rule_indices in sorted(spans.items()):
            text = raw_bytes[s:e].decode("ascii")
            for rule_idx in sorted(rule_indices):
                rule, pattern = active[rule_idx]
                if _match_rule(rule, pattern, text):
                    yield Hit(
                        rule.id,
                        rule.category,
                        rule.severity,
                        rule.title,
                        "string",
                        _clip(text),
                        block.start + s,
                    )


def _valid_ip(text: str) -> bool:
    octets = text.partition(":")[0].split(".")
    values = [int(item) for item in octets]
    return (
        all(0 <= value <= 255 for value in values) and values[0] not in (0, 127) and any(values[1:])
    )


# ---- 内存常量 -----------------------------------------------------------------------------------

def scan_constants(
    blocks: Iterable[Block],
    *,
    categories: frozenset[str] | None = None,
    rules: tuple[ConstantRule, ...] = CONSTANT_RULES,
    per_pattern_cap: int | None = None,
    extra_totals: Counter[str] | None = None,
) -> Iterator[Hit]:
    active = [rule for rule in rules if _selected(rule.category, categories)]
    if not active:
        return
    for block in blocks:
        data = block.data
        for rule in active:
            for label, pattern in rule.patterns:
                position, found = data.find(pattern), 0
                plen = len(pattern)
                while position != -1:
                    if per_pattern_cap is not None and found >= per_pattern_cap:
                        if extra_totals is not None:
                            extra_totals[rule.id] += data.count(pattern, position)
                        break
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
                    position = data.find(pattern, position + plen)


# ---- 汇总 ---------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScanResult:
    hits: tuple[Hit, ...]
    totals: dict[str, int]  # 规则 id -> 命中总数（含超出每条规则保留上限的部分）


def collect(
    hits: Iterable[Hit],
    per_rule_cap: int = DEFAULT_PER_RULE_CAP,
    *,
    extra_totals: Counter[str] | None = None,
) -> ScanResult:
    """每条规则只保留前 per_rule_cap 个命中，总数照实计；结果按严重度、类别、规则、地址排序。"""

    kept: list[Hit] = []
    totals: Counter[str] = Counter()
    for hit in hits:
        totals[hit.rule_id] += 1
        if totals[hit.rule_id] <= per_rule_cap:
            kept.append(hit)
    if extra_totals:
        totals.update(extra_totals)
    kept.sort(
        key=lambda hit: (
            _SEVERITY_RANK[hit.severity],
            hit.category,
            hit.rule_id,
            -1 if hit.address is None else hit.address,
        )
    )
    return ScanResult(tuple(kept), dict(totals))


# ---- 可选深度扫描：API 哈希常量与栈字符串（不计入默认 security_scan 路径） --------------------------


def _blocks_to_tuples(blocks: Iterable[Block]) -> list[tuple[int, bytes, bool]]:
    result: list[tuple[int, bytes, bool]] = []
    for block in blocks:
        raw = block.data.view() if hasattr(block.data, "view") else block.data
        result.append((block.start, raw, block.executable))
    return result


def scan_api_hashes_in_image(
    blocks: Iterable[Block],
    *,
    limit: int = 100,
) -> list[dict[str, object]]:
    """按需扫描镜像可执行块中的 WinAPI 哈希立即数（ROR13 / DJB2 / CRC32）。"""

    return scan_api_hashes(_blocks_to_tuples(blocks), limit=limit)


def scan_stack_strings_in_image(
    blocks: Iterable[Block],
    *,
    min_len: int = 5,
    limit: int = 100,
) -> list[dict[str, object]]:
    """按需提取镜像可执行块中的 x86/x64 FLOSS 风格栈字符串。"""

    return extract_stack_strings(_blocks_to_tuples(blocks), min_len=min_len, limit=limit)
