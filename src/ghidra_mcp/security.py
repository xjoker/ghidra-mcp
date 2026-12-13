"""security_scan 的扫描逻辑：对导入名、内存字符串与内存字节匹配 security_rules 里的规则表。"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import islice
from math import log2
import re
from typing import Any, TypeVar

from .apihash_floss import extract_stack_strings, scan_api_hashes
from .jni import Block
from .security_rules import BENIGN_URL_HOSTS, CONSTANT_RULES, HIGH_ENTROPY, IMPORT_RULES, SEVERITIES, STRING_RULES, ConstantRule, ImportRule, StringRule

DEFAULT_PER_RULE_CAP = 25
_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,4096}")
_UTF16LE_PRINTABLE = re.compile(rb"(?:[\x20-\x7e]\x00){4,2048}")
_STDCALL_SUFFIX = re.compile(r"@\d+$")
_MAX_STRINGS, _MAX_EVIDENCE_CHARS, _STRING_BATCH_SIZE = 2_000_000, 200, 32_768
_CODE_ONLY_BLOCK = re.compile(r"(^|\.)(__text|text|__stubs|__stub_helper|__auth_stubs|__auth_got|plt|plt\.got|plt\.sec|init|fini)$")
_SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
_DENY_ATTACH = re.compile(r"\bmov\w*\s+(?:w0|x0|r0|edi|rdi|eax),\s*#?(?:0x1f|31)\b", re.IGNORECASE)
_T = TypeVar("_T", str, bytes)


@dataclass(frozen=True, slots=True)
class ImportSite:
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
    kind: str
    evidence: str
    address: int | None = None
    detail: str | None = None
    handle: Any = None


@dataclass(slots=True)
class ExtractStats:
    produced: int = 0
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class ScanResult:
    hits: tuple[Hit, ...]
    totals: dict[str, int]


def normalize_import(name: str, *, format_kind: str | None = None, bits: int | None = None) -> str:
    name = _STDCALL_SUFFIX.sub("", name.rsplit("::", 1)[-1].removeprefix("__imp_"))
    return name[1:] if not (format_kind == "pe" and bits == 64) and name.startswith("_") else name


def loads_pt_deny_attach(instruction_texts: Iterable[str]) -> bool:
    return any(_DENY_ATTACH.search(text) for text in instruction_texts)


def _clip(text: str) -> str:
    return text if len(text) <= _MAX_EVIDENCE_CHARS else text[:_MAX_EVIDENCE_CHARS] + "…"


def _selected(category: str, categories: frozenset[str] | None) -> bool:
    return categories is None or category in categories


def _block_view(block: Block) -> Any:
    return block.data.view() if hasattr(block.data, "view") else block.data


_COMPILED_IMPORTS = tuple((r, re.compile(r.names)) for r in IMPORT_RULES)
_COMPILED_STRINGS = tuple((r, re.compile(r.pattern, re.IGNORECASE if r.ignore_case else 0)) for r in STRING_RULES)
_RULE_ANCHORS: dict[str, tuple[bool, tuple[str, ...]]] = {
    "environment.jailbreak_path": (False, ("/Applications/", "/usr/sbin/sshd", "/usr/libexec/sftp-server", "/etc/apt", "/var/lib/", "/var/jb", "/private/jailbreak.txt", "/.installed_unc0ver", "/.bootstrapped_electra", "/.cydia_no_stash", "/bin/bash", "/usr/bin/ssh", "cydia://", "sileo://", "zbra://", "MobileSubstrate", "libsubstrate", "/private/var/")),
    "environment.root_path": (True, ("/su", "superuser.apk", "magisk", "supersu", "noshufou", "koushikdutta", "which su", "test-keys", "busybox")),
    "environment.hooking_framework": (True, ("frida", "gum-js-loop", "gmain", "linjector", "cycript", "substrateloader", "libhooker", "sslkillswitch", "objection", "xposed", "lsposed", "substitute")),
    "environment.emulator": (False, ("goldfish", "ranchu", "sdk_gphone", "generic_x86", "Genymotion", "qemu_pipe", "ro.kernel.qemu", "vbox86", "Andy", "nox")),
    "anti_debug.debug_markers": (False, ("TracerPid", "/proc/self/", "ro.debuggable", "isDebuggerConnected", "android.os.Debug", "/proc/net/tcp")),
    "dynamic.dlopen_path": (False, ("DYLD_INSERT_LIBRARIES", "LD_PRELOAD")),
    "weak_crypto.ecb": (True, ("/ecb", "kccoptionecbmode")),
    "weak_crypto.weak_cipher": (False, ("DES", "RC4", "RC2", "Blowfish")),
    "weak_crypto.weak_digest": (True, ("md5", "md4", "sha1", "sha-1")),
    "tls_trust.ats_key": (False, ("NSAllowsArbitraryLoads", "NSExceptionAllowsInsecureHTTPLoads")),
    "tls_trust.trust_all": (True, ("allow_all_hostname_verifier", "trustallcerts", "trustallhosts", "allowallhostnameverifier")),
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
    "secrets.assignment": (True, ("api_key", "api-key", "apikey", "secret", "passwd", "password", "access_token", "access-token", "accesstoken", "client_secret", "client-secret")),
    "persistence.win_run_key": (True, ("currentversion\\run",)),
    "persistence.linux_ld_preload": (False, ("/etc/ld.so.preload", "LD_AUDIT")),
    "network.linux_raw_socket": (False, ("AF_PACKET", "SOCK_RAW")),
}
_BATCH_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$", re.MULTILINE)
_BATCH_ENTROPY_RE = re.compile(rf"^(?=[A-Za-z0-9+/=_\-]*\d)(?=[A-Za-z0-9+/=_\-]*[A-Za-z])[A-Za-z0-9+/=_\-]{{{HIGH_ENTROPY['min_length']},{HIGH_ENTROPY['max_length']}}}$", re.MULTILINE)


def match_imports(
    imports: Iterable[ImportSite], *, categories: frozenset[str] | None = None,
    rules: tuple[tuple[ImportRule, re.Pattern[str]], ...] = _COMPILED_IMPORTS, format_kind: str | None = None, bits: int | None = None,
) -> Iterator[Hit]:
    for site in imports:
        norm = normalize_import(site.name, format_kind=format_kind, bits=bits)
        cands = (norm, "Nt" + norm[2:]) if len(norm) > 2 and norm.startswith("Zw") and norm[2].isupper() else (norm,)
        where = f" ({site.library})" if site.library else ""
        for rule, pat in rules:
            if _selected(rule.category, categories) and any(pat.fullmatch(c) for c in cands):
                yield Hit(rule.id, rule.category, rule.severity, rule.title, "import", f"{site.name}{where}", site.address, handle=site.handle)


def scannable_for_strings(block: Block) -> bool:
    return _CODE_ONLY_BLOCK.search(block.name.lower()) is None


def extract_strings(blocks: Iterable[Block], limit: int = _MAX_STRINGS, *, stats: ExtractStats | None = None, include_utf16le: bool = True) -> Iterator[tuple[int, str]]:
    scanners = ((_PRINTABLE, "ascii"), (_UTF16LE_PRINTABLE, "utf-16-le")) if include_utf16le else ((_PRINTABLE, "ascii"),)
    produced = 0
    for block in blocks:
        if not scannable_for_strings(block):
            continue
        view = _block_view(block)
        for pat, enc in scanners:
            for m in pat.finditer(view):
                if produced >= limit:
                    if stats is not None:
                        stats.truncated = True
                    return
                produced += 1
                if stats is not None:
                    stats.produced = produced
                yield block.start + m.start(), m.group().decode(enc)


def shannon_entropy(text: str) -> float:
    total = len(text)
    return -sum((c / total) * log2(c / total) for c in Counter(text).values())


def _valid_ip(text: str) -> bool:
    vals = [int(x) for x in text.partition(":")[0].split(".")]
    return all(0 <= v <= 255 for v in vals) and vals[0] not in (0, 127) and any(vals[1:])


def _match_rule(rule: StringRule, pat: re.Pattern[str], text: str) -> bool:
    if rule.category != "network_endpoints":
        return pat.search(text) is not None
    if rule.id == "network.ip_address":
        return pat.search(text) is not None and _valid_ip(text)
    return any(not BENIGN_URL_HOSTS.match(m.group()) for m in pat.finditer(text))


def _emit_string_hits(address: int, text: str, active: tuple[tuple[StringRule, re.Pattern[str]], ...], rule_indices: Iterable[int], entropy_on: bool) -> Iterator[Hit]:
    matched = False
    for idx in rule_indices:
        rule, pat = active[idx]
        if _match_rule(rule, pat, text):
            matched = True
            yield Hit(rule.id, rule.category, rule.severity, rule.title, "string", _clip(text), address)
    if entropy_on and not matched:
        s = HIGH_ENTROPY
        if s["min_length"] <= len(text) <= s["max_length"] and s["charset"].match(text) and any(c.isdigit() for c in text) and any(c.isalpha() for c in text) and shannon_entropy(text) >= s["min_entropy"]:
            yield Hit(s["id"], s["category"], s["severity"], s["title"], "string", _clip(text), address)


def _scan_anchors(haystack: _T, active: tuple[tuple[StringRule, re.Pattern[str]], ...], encode: Callable[[str], _T], on_hit: Callable[[int, int, int], int], on_ip: Callable[[int], None] | None = None) -> None:
    lowered: _T | None = None
    for idx, (rule, _) in enumerate(active):
        if rule.id == "network.ip_address":
            if on_ip is not None:
                on_ip(idx)
            continue
        ic, anchors = _RULE_ANCHORS[rule.id]
        if ic and lowered is None:
            lowered = haystack.lower()
        target = lowered if ic else haystack
        assert target is not None
        for anchor in anchors:
            needle = encode(anchor)
            nlen, pos = len(needle), target.find(needle)
            while pos != -1:
                pos = target.find(needle, on_hit(idx, pos, nlen))


def _match_batch(batch: list[tuple[int, str]], active: tuple[tuple[StringRule, re.Pattern[str]], ...], entropy_on: bool) -> Iterator[Hit]:
    texts = [t for _, t in batch]
    joined, starts, off, cands = "\n".join(texts), [], 0, {}
    for text in texts:
        starts.append(off)
        off += len(text) + 1
    total_len = len(joined)

    def _on_hit(idx: int, pos: int, _nlen: int) -> int:
        li = bisect_right(starts, pos) - 1
        cands.setdefault(li, set()).add(idx)
        return starts[li + 1] if li + 1 < len(starts) else total_len

    def _on_ip(idx: int) -> None:
        for m in _BATCH_IP_RE.finditer(joined):
            cands.setdefault(bisect_right(starts, m.start()) - 1, set()).add(idx)

    _scan_anchors(joined, active, lambda a: a, _on_hit, _on_ip)
    ent = {bisect_right(starts, m.start()) - 1 for m in _BATCH_ENTROPY_RE.finditer(joined)} if entropy_on else set()
    for li in sorted(cands.keys() | ent):
        yield from _emit_string_hits(*batch[li], active, sorted(cands.get(li, ())), li in ent)


def _match_single_string(
    address: int, text: str, active: tuple[tuple[StringRule, re.Pattern[str]], ...], entropy_on: bool
) -> Iterator[Hit]:
    yield from _emit_string_hits(address, text, active, range(len(active)), entropy_on)


def match_strings(strings: Iterable[tuple[int, str]], *, categories: frozenset[str] | None = None, rules: tuple[tuple[StringRule, re.Pattern[str]], ...] = _COMPILED_STRINGS) -> Iterator[Hit]:
    active = tuple((r, p) for r, p in rules if _selected(r.category, categories))
    entropy_on = _selected(HIGH_ENTROPY["category"], categories)
    if not active and not entropy_on:
        return
    if not all(r.id == "network.ip_address" or r.id in _RULE_ANCHORS for r, _ in active):
        for addr, text in strings:
            yield from _emit_string_hits(addr, text, active, range(len(active)), entropy_on)
        return
    it = iter(strings)
    while chunk := list(islice(it, _STRING_BATCH_SIZE)):
        clean: list[tuple[int, str]] = []
        for addr, text in chunk:
            if "\n" in text:
                if clean:
                    yield from _match_batch(clean, active, entropy_on)
                    clean.clear()
                yield from _emit_string_hits(addr, text, active, range(len(active)), entropy_on)
            else:
                clean.append((addr, text))
        if clean:
            yield from _match_batch(clean, active, entropy_on)


def scan_strings_in_blocks(blocks: Iterable[Block], *, categories: frozenset[str] | None = None, include_utf16le: bool = True, stats: ExtractStats | None = None) -> Iterator[Hit]:
    active = tuple((r, p) for r, p in _COMPILED_STRINGS if _selected(r.category, categories))
    entropy_on = _selected(HIGH_ENTROPY["category"], categories)
    if not active and not entropy_on:
        return
    if include_utf16le or entropy_on or not all(r.id != "network.ip_address" and r.id in _RULE_ANCHORS for r, _ in active):
        try:
            extracted = extract_strings(blocks, stats=stats, include_utf16le=include_utf16le)
        except TypeError:
            extracted = extract_strings(blocks, stats=stats)
        yield from match_strings(extracted, categories=categories)
        return
    for block in blocks:
        if not scannable_for_strings(block):
            continue
        view = _block_view(block)
        raw = view if isinstance(view, (bytes, bytearray)) else bytes(view)
        n, spans = len(raw), {}

        def _on_hit(idx: int, pos: int, nlen: int) -> int:
            s, lim_l = pos, max(0, pos - 4096)
            while s > lim_l and 0x20 <= raw[s - 1] <= 0x7E:
                s -= 1
            e, lim_r = pos + nlen, min(n, s + 4096)
            while e < lim_r and 0x20 <= raw[e] <= 0x7E:
                e += 1
            if e - s >= 4:
                spans.setdefault((s, e), set()).add(idx)
            return e

        _scan_anchors(raw, active, lambda a: a.encode("ascii"), _on_hit)
        for (s, e), ridxs in sorted(spans.items()):
            yield from _emit_string_hits(block.start + s, raw[s:e].decode("ascii"), active, sorted(ridxs), False)


def scan_constants(
    blocks: Iterable[Block], *, categories: frozenset[str] | None = None,
    rules: tuple[ConstantRule, ...] = CONSTANT_RULES, per_pattern_cap: int | None = None, extra_totals: Counter[str] | None = None,
) -> Iterator[Hit]:
    if not (active := [r for r in rules if _selected(r.category, categories)]):
        return
    for block in blocks:
        data = block.data
        for rule in active:
            for label, pat in rule.patterns:
                pos, found, plen = data.find(pat), 0, len(pat)
                while pos != -1:
                    if per_pattern_cap is not None and found >= per_pattern_cap:
                        if extra_totals is not None:
                            extra_totals[rule.id] += data.count(pat, pos)
                        break
                    yield Hit(rule.id, rule.category, rule.severity, rule.title, "constant", f"{label}: {pat[:16].hex()}", block.start + pos, detail=f"块 {block.name}")
                    found += 1
                    pos = data.find(pat, pos + plen)


def collect(hits: Iterable[Hit], per_rule_cap: int = DEFAULT_PER_RULE_CAP, *, extra_totals: Counter[str] | None = None) -> ScanResult:
    kept, totals = [], Counter()
    for hit in hits:
        totals[hit.rule_id] += 1
        if totals[hit.rule_id] <= per_rule_cap:
            kept.append(hit)
    if extra_totals:
        totals.update(extra_totals)
    kept.sort(key=lambda h: (_SEVERITY_RANK[h.severity], h.category, h.rule_id, -1 if h.address is None else h.address))
    return ScanResult(tuple(kept), dict(totals))


def scan_api_hashes_in_image(blocks: Iterable[Block], *, limit: int = 100) -> list[dict[str, object]]:
    return scan_api_hashes([(b.start, _block_view(b), b.executable) for b in blocks], limit=limit)


def scan_stack_strings_in_image(blocks: Iterable[Block], *, min_len: int = 5, limit: int = 100) -> list[dict[str, object]]:
    return extract_stack_strings([(b.start, _block_view(b), b.executable) for b in blocks], min_len=min_len, limit=limit)
