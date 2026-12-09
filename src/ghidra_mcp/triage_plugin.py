"""内置服务端 AI 分诊插件（基于 Gemini Decisions API，可选启用，支持代理）。

设计要点：
- 默认关闭（未配置 GHIDRA_MCP_TRIAGE_API_KEY / GEMINI_API_KEY 时零外网请求、不增加默认 66 工具数）。
- 一等代理支持：优先使用 GHIDRA_MCP_TRIAGE_PROXY（支持 http/https/socks5），未显式设置时
  自动遵循标准 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY。
- 严格锁纪律：所有 Ghidra 证据提取均在短读锁内完成并立刻释放锁，绝不持锁发外部 HTTP 请求。
"""

from __future__ import annotations

from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any

import httpx

from . import search_index
from .tools.navigation import ToolInputError
from .triage_presets import (
    build_preset,
    get_preset_spec,
    list_presets,
    strip_decompile_boilerplate,
)

_LOGGER = logging.getLogger(__name__)

DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
DEFAULT_DECISION_MODEL = "gemini-decision-1"
MAX_QUESTIONS_PER_REQUEST = 1000
_TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 2
_CONNECT_TIMEOUT_SECONDS = 5.0
_WRITE_TIMEOUT_SECONDS = 10.0
_POOL_TIMEOUT_SECONDS = 5.0


def _build_httpx_timeout(eff_timeout: float) -> httpx.Timeout:
    capped = max(0.1, float(eff_timeout))
    return httpx.Timeout(
        connect=min(_CONNECT_TIMEOUT_SECONDS, capped),
        read=capped,
        write=min(_WRITE_TIMEOUT_SECONDS, capped),
        pool=min(_POOL_TIMEOUT_SECONDS, capped),
    )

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


class DecisionAPIError(RuntimeError):
    """Gemini Decisions API 返回错误或网络失败。"""


@dataclass(frozen=True, slots=True)
class DecisionResult:
    answers: dict[str, dict[str, Any]]
    input_tokens: int
    output_tokens: int
    requests_made: int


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


_BUILTIN_MOBILE_SECURITY = Ruleset(
    name="mobile_security",
    description=(
        "Default high-signal binary triage checklist for iOS/Android reverse engineering "
        "and security review."
    ),
    rules=(
        MatrixRule(
            "anti_debug_active",
            "anti_tamper",
            "Does the binary evidence indicate active anti-debugging (such as ptrace "
            "PT_DENY_ATTACH, sysctl P_TRACED, getppid, or exception-port debugger checks)?",
        ),
        MatrixRule(
            "jailbreak_or_root_detection",
            "anti_tamper",
            "Does the binary evidence indicate jailbreak or root detection (checking Cydia, "
            "Frida, Substrate, Magisk, su paths, or fork/sandbox escape probes)?",
        ),
        MatrixRule(
            "frida_or_hook_detection",
            "anti_tamper",
            "Does the binary evidence indicate runtime instrumentation or hooking detection "
            "(Frida, gum-js-loop, cycript, inline hook checks, or dyld image scanning)?",
        ),
        MatrixRule(
            "dynamic_code_loading",
            "execution",
            "Does the binary evidence indicate dynamic code loading or runtime reflection "
            "(dlopen, dlsym, DexClassLoader, NSClassFromString, or method swizzling)?",
        ),
        MatrixRule(
            "custom_crypto_or_obfuscation",
            "crypto",
            "Does the binary evidence indicate custom cryptography, white-box crypto, "
            "request signing, or heavy string/control-flow obfuscation?",
        ),
        MatrixRule(
            "weak_crypto_primitives",
            "crypto",
            "Does the binary evidence indicate weak or legacy cryptographic primitives "
            "(MD5, SHA1, RC4, DES, 3DES, or ECB mode) used outside benign checksums?",
        ),
        MatrixRule(
            "hardcoded_secrets_or_keys",
            "credentials",
            "Does the binary evidence suggest hardcoded API keys, private keys, tokens, "
            "or embedded signing secrets?",
        ),
        MatrixRule(
            "tls_pinning_or_custom_trust",
            "network",
            "Does the binary evidence indicate custom TLS certificate pinning or custom "
            "server trust evaluation logic?",
        ),
        MatrixRule(
            "tls_verification_bypass",
            "network",
            "Does the binary evidence indicate potential TLS/SSL certificate verification "
            "bypass or insecure cleartext HTTP endpoints?",
        ),
        MatrixRule(
            "custom_network_protocol",
            "network",
            "Does the binary evidence indicate a custom binary/RPC network protocol, "
            "WebSocket/QUIC framing, or non-standard C2-like transport?",
        ),
        MatrixRule(
            "device_fingerprinting",
            "privacy",
            "Does the binary evidence indicate aggressive device fingerprinting (collecting "
            "IDFA/IDFV, keychain persistence across reinstalls, sysctl hardware IDs, or "
            "sensor/font enumeration)?",
        ),
        MatrixRule(
            "sensitive_data_collection",
            "privacy",
            "Does the binary evidence indicate collection of sensitive user data such as "
            "contacts, location, clipboard, photos, microphone, or installed app lists?",
        ),
        MatrixRule(
            "third_party_tracking_sdks",
            "privacy",
            "Does the binary evidence show embedded third-party analytics, ad attribution, "
            "or telemetry SDKs?",
        ),
        MatrixRule(
            "payment_or_iap_logic",
            "business_logic",
            "Does the binary evidence contain in-app purchase, StoreKit, receipt validation, "
            "wallet, or payment processing logic?",
        ),
        MatrixRule(
            "auth_or_session_management",
            "business_logic",
            "Does the binary evidence contain authentication, OAuth/JWT token handling, "
            "biometric auth (LocalAuthentication/Keychain), or session refresh logic?",
        ),
        MatrixRule(
            "native_bridge_or_js_interface",
            "attack_surface",
            "Does the binary evidence expose WebView JavaScript bridges, custom URL scheme "
            "handlers, or universal link deep-link routers?",
        ),
        MatrixRule(
            "sql_or_local_storage",
            "storage",
            "Does the binary evidence use SQLite/CoreData/Realm/MMKV or custom encrypted "
            "local storage for sensitive state?",
        ),
        MatrixRule(
            "memory_corruption_primitives",
            "attack_surface",
            "Does the binary evidence import or use unsafe C memory/string primitives "
            "(strcpy, sprintf, gets, memcpy patterns) or custom native parsers?",
        ),
        MatrixRule(
            "binary_packing_or_encryption",
            "anti_tamper",
            "Does the binary header or metadata indicate FairPlay encryption, packed "
            "sections, or anti-dump protections?",
        ),
        MatrixRule(
            "debug_or_internal_backdoors",
            "attack_surface",
            "Does the binary evidence suggest leftover debug menus, test endpoints, "
            "staging servers, or feature-flag override backdoors?",
        ),
    ),
)

_BUILTIN_RULESETS: dict[str, Ruleset] = {_BUILTIN_MOBILE_SECURITY.name: _BUILTIN_MOBILE_SECURITY}

_EVIDENCE_SECTION_RE = re.compile(r"^===\s*([^=\n]+?)\s*===\s*$", re.MULTILINE)
_UNGATED_PROBABILITY_CAP = 0.25

# 内置 behavior_matrix 维度的原始静态证据门控：
# 仅当 security_scan 对应分类有真实命中，或非 scan 证据（导入/库/字符串/ObjC 类/包信息）中存在匹配特征时，
# 才视为 evidence_backed=True；否则封顶概率并禁止仅凭模型先验触发 triggered=True。
_RULE_EVIDENCE_GATES: dict[str, tuple[tuple[str, ...], re.Pattern[str]]] = {
    "anti_debug_active": (
        ("anti_debug",),
        re.compile(
            r"ptrace|pt_deny_attach|p_traced|sysctl|getppid|task_get_exception_ports|"
            r"tracerpid|prctl|amibeingdebugged|debugserver",
            re.IGNORECASE,
        ),
    ),
    "jailbreak_or_root_detection": (
        ("environment_detection",),
        re.compile(
            r"cydia|substrate|substitute|libhooker|magisk|supersu|jailbreak|/bin/bash|"
            r"/usr/sbin/sshd|/etc/apt|/sbin/su|/system/xbin/su|sileo|zebra|checkra1n|"
            r"unc0ver|dopamine|palera1n|rootbeer|ro\.debuggable|test-keys",
            re.IGNORECASE,
        ),
    ),
    "frida_or_hook_detection": (
        ("environment_detection",),
        re.compile(
            r"frida|gum-js-loop|gmain|linjector|cycript|mshook|substrate|dobby|fishhook|"
            r"dyld_image|_dyld_get_image_name|xposed|lsposed|edxposed|inline.?hook|27042",
            re.IGNORECASE,
        ),
    ),
    "dynamic_code_loading": (
        ("dynamic_loading",),
        re.compile(
            r"\bdlopen\b|\bdlsym\b|dexclassloader|pathclassloader|inmemorydexclassloader|"
            r"nsclassfromstring|nsselectorfromstring|method_exchangeimplementations|"
            r"class_replacemethod|objc_getclass|loadlibrary",
            re.IGNORECASE,
        ),
    ),
    "custom_crypto_or_obfuscation": (
        ("crypto_constants", "weak_crypto"),
        re.compile(
            r"\baes\b|chacha|salsa|\brsa\b|ecdsa|ecdh|hmac|sha256|sha512|pbkdf|hkdf|"
            r"cipher|encrypt|decrypt|cccrypt|evp_|seckey|whitebox|obfuscat|sign_request|x-sign",
            re.IGNORECASE,
        ),
    ),
    "weak_crypto_primitives": (
        ("weak_crypto", "crypto_constants"),
        re.compile(
            r"\bmd5\b|cc_md5|\bsha1\b|cc_sha1|\brc4\b|\bdes\b|3des|des3|\becb\b|"
            r"aes/ecb|kccoptionalecbmode",
            re.IGNORECASE,
        ),
    ),
    "hardcoded_secrets_or_keys": (
        ("secrets",),
        re.compile(
            r"begin (?:rsa |ec |openssh )?private key|akia[0-9a-z]{16}|aiza[0-9a-z_-]{20}|"
            r"sk_live_|ghp_|xox[baprs]-|api[_-]?key|secret[_-]?key|client[_-]?secret|"
            r"access[_-]?token|password\s*=|passwd|eyj[a-z0-9_-]{10,}\.",
            re.IGNORECASE,
        ),
    ),
    "tls_pinning_or_custom_trust": (
        ("tls_trust",),
        re.compile(
            r"sectrust|ssl_ctx|x509|certificat|pinning|pinned|nsurlsession|urlsession|"
            r"afsecuritypolicy|trustkit|okhttp|certificatepinner|trustmanager|servertrust|"
            r"didreceivechallenge|sslcontext|boringssl|cfnetwork|\btls\b",
            re.IGNORECASE,
        ),
    ),
    "tls_verification_bypass": (
        ("tls_trust", "network_endpoints"),
        re.compile(
            r"sectrust|ssl_ctx|ssl_verify|x509|trustmanager|hostnameverifier|"
            r"nsallowsarbitraryloads|allowinvalidcertificates|validatesdomainname|"
            r"didreceivechallenge|http://|cleartext|nsurlsession|cfnetwork|boringssl|"
            r"openssl|\btls\b|\bssl\b",
            re.IGNORECASE,
        ),
    ),
    "custom_network_protocol": (
        ("network_endpoints",),
        re.compile(
            r"\bsocket\b|sendto|recvfrom|cfstream|nw_connection|websocket|ws://|wss://|"
            r"quic|grpc|protobuf|http://|https://|nsurlsession|cfnetwork|curl_|okhttp|retrofit",
            re.IGNORECASE,
        ),
    ),
    "payment_or_iap_logic": (
        (),
        re.compile(
            r"storekit|skpayment|skproduct|appstorereceipt|inappbilling|billingclient|"
            r"\biap\b|purchase|receipt|alipay|wechatpay|wxpay|stripe|applepay|pkpayment|"
            r"wallet|checkout",
            re.IGNORECASE,
        ),
    ),
    "auth_or_session_management": (
        ("secrets",),
        re.compile(
            r"oauth|\bjwt\b|lacontext|localauthentication|secitem|keychain|biometric|"
            r"touchid|faceid|refresh_token|access_token|session_token|bearer|login|signin|"
            r"authenticate|credential|keystore",
            re.IGNORECASE,
        ),
    ),
    "native_bridge_or_js_interface": (
        ("unsafe_api",),
        re.compile(
            r"wkwebview|uiwebview|wkscriptmessage|javascriptinterface|addjavascriptinterface|"
            r"evaluatejavascript|jsbridge|openurl|universal.?link|applink|url.?scheme|"
            r"deeplink|webkit",
            re.IGNORECASE,
        ),
    ),
    "sql_or_local_storage": (
        (),
        re.compile(
            r"sqlite|sqlcipher|coredata|nsmanagedobject|realm|mmkv|leveldb|rocksdb|"
            r"sharedpreferences|nsuserdefaults|roomdatabase|fmdb|keychain",
            re.IGNORECASE,
        ),
    ),
    "memory_corruption_primitives": (
        ("unsafe_api",),
        re.compile(
            r"\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bvsprintf\b|\bgets\b|\bscanf\b|"
            r"\bsscanf\b|\bmemcpy\b|\bmemmove\b|\balloca\b|\bstrncpy\b",
            re.IGNORECASE,
        ),
    ),
}


def _parse_evidence_sections(evidence: str) -> tuple[dict[str, int], str]:
    """拆分 behavior_matrix 证据分段，提取 security_scan 各分类真实命中数与非 scan 文本。"""

    matches = list(_EVIDENCE_SECTION_RE.finditer(evidence))
    if not matches:
        return {}, evidence

    scan_counts: dict[str, int] = {}
    non_scan_parts: list[str] = []
    for idx, match in enumerate(matches):
        label = match.group(1).strip().lower()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(evidence)
        body = evidence[start:end].strip()
        if label == "security_scan":
            try:
                parsed = json.loads(body)
            except (ValueError, TypeError):
                continue
            if isinstance(parsed, Mapping):
                summary = parsed.get("summary")
                if isinstance(summary, Mapping):
                    by_cat = summary.get("by_category")
                    if isinstance(by_cat, Mapping):
                        for cat, cnt in by_cat.items():
                            if isinstance(cnt, int) and cnt > 0:
                                scan_counts[str(cat)] = max(scan_counts.get(str(cat), 0), cnt)
                findings = parsed.get("findings")
                if isinstance(findings, list):
                    for item in findings:
                        if isinstance(item, Mapping) and item.get("category"):
                            cat = str(item["category"])
                            scan_counts[cat] = scan_counts.get(cat, 0) + 1
        else:
            non_scan_parts.append(body)
    return scan_counts, "\n".join(non_scan_parts)


def _rule_has_raw_evidence(
    rule_id: str,
    scan_counts: Mapping[str, int],
    non_scan_text: str,
) -> bool:
    gate = _RULE_EVIDENCE_GATES.get(rule_id)
    if gate is None:
        return True
    scan_categories, pattern = gate
    if any(scan_counts.get(cat, 0) > 0 for cat in scan_categories):
        return True
    return bool(pattern.search(non_scan_text))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True, slots=True)
class TriagePluginConfig:
    enabled: bool = False
    api_key: str = ""
    decisions_url: str = DEFAULT_DECISIONS_URL
    model: str = DEFAULT_DECISION_MODEL
    proxy: str | None = None
    timeout_seconds: float = 45.0
    auto_security_scan: bool = True
    rules_dir: Path | None = None

    @classmethod
    def from_env(cls) -> TriagePluginConfig:
        api_key = (
            os.environ.get("GHIDRA_MCP_TRIAGE_API_KEY") or os.environ.get("GEMINI_API_KEY") or ""
        ).strip()
        enabled_default = bool(api_key)
        enabled = _env_bool("GHIDRA_MCP_TRIAGE_ENABLED", enabled_default) and bool(api_key)
        proxy = (os.environ.get("GHIDRA_MCP_TRIAGE_PROXY") or "").strip() or None
        decisions_url = (
            os.environ.get("GHIDRA_MCP_TRIAGE_DECISIONS_URL") or DEFAULT_DECISIONS_URL
        ).strip()
        model = (os.environ.get("GHIDRA_MCP_TRIAGE_MODEL") or DEFAULT_DECISION_MODEL).strip()
        timeout_seconds = _env_float("GHIDRA_MCP_TRIAGE_TIMEOUT_SECONDS", 45.0)
        auto_security_scan = _env_bool("GHIDRA_MCP_TRIAGE_AUTO_SECURITY_SCAN", True)
        rules_raw = (os.environ.get("GHIDRA_MCP_TRIAGE_RULES_DIR") or "").strip()
        rules_dir = Path(rules_raw).expanduser() if rules_raw else None
        return cls(
            enabled=enabled,
            api_key=api_key,
            decisions_url=decisions_url,
            model=model,
            proxy=proxy,
            timeout_seconds=timeout_seconds,
            auto_security_scan=auto_security_scan,
            rules_dir=rules_dir,
        )


_SAFE_QUESTION_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_INSTRUCTION_ALIASES = ("instructions", "question", "claim", "text", "hypothesis", "content", "prompt")


def _normalize_questions(
    raw_questions: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """容错规范化客户端传入的 questions：支持常见字段别名、缺省 type、字符串简写与非 ASCII key。"""

    normalized: dict[str, dict[str, Any]] = {}
    key_map: dict[str, str] = {}
    used_keys: set[str] = set()
    for idx, (orig_key, spec) in enumerate(raw_questions.items()):
        orig_str = str(orig_key)
        if _SAFE_QUESTION_KEY_RE.match(orig_str) and orig_str not in used_keys:
            api_key = orig_str
        else:
            api_key = f"q_{idx}"
            while api_key in used_keys:
                api_key = f"{api_key}_x"
        used_keys.add(api_key)
        key_map[api_key] = orig_str

        if isinstance(spec, str):
            text = spec.strip()
            if not text:
                raise ToolInputError("questions 中的问题文本不能为空")
            normalized[api_key] = make_noul_question(text)
            continue

        if not isinstance(spec, Mapping):
            raise ToolInputError("questions 中每项必须是对象或字符串")

        instructions = ""
        for alias in _INSTRUCTION_ALIASES:
            val = spec.get(alias)
            if isinstance(val, str) and val.strip():
                instructions = val.strip()
                break
        if not instructions:
            instructions = orig_str.strip()
        if not instructions:
            raise ToolInputError("questions 中每项必须包含非空 instructions")

        raw_type = str(spec.get("type") or "").strip().lower()
        choices_val = spec.get("choices")
        rubric_val = spec.get("rubric")
        criteria_val = spec.get("criteria")

        if not raw_type:
            if isinstance(choices_val, Mapping) or isinstance(criteria_val, Mapping):
                raw_type = "choice"
            elif (isinstance(rubric_val, Sequence) and not isinstance(rubric_val, (str, bytes))) or (
                isinstance(criteria_val, Sequence) and not isinstance(criteria_val, (str, bytes))
            ):
                raw_type = "score"
            else:
                raw_type = "noul"

        if raw_type == "noul":
            normalized[api_key] = make_noul_question(instructions)
        elif raw_type == "choice":
            crit = criteria_val if isinstance(criteria_val, Mapping) else choices_val
            if not isinstance(crit, Mapping):
                raise ToolInputError("choice 类型问题必须提供 criteria 或 choices 映射")
            normalized[api_key] = make_choice_question(instructions, crit)
        elif raw_type == "score":
            crit = criteria_val if isinstance(criteria_val, Sequence) else rubric_val
            if crit is None or isinstance(crit, (str, bytes)):
                crit = _RANK_RUBRIC
            normalized[api_key] = make_score_question(instructions, crit)
        else:
            raise ToolInputError("questions 中 type 必须是 noul、choice 或 score")

    return normalized, key_map


def make_noul_question(instructions: str) -> dict[str, Any]:
    return {"type": "noul", "instructions": instructions}


def make_choice_question(instructions: str, criteria: Mapping[str, str]) -> dict[str, Any]:
    if not 2 <= len(criteria) <= 255:
        raise ToolInputError("choices 必须包含 2 到 255 个分类选项")
    return {"type": "choice", "instructions": instructions, "criteria": dict(criteria)}


def make_score_question(instructions: str, criteria: Sequence[str]) -> dict[str, Any]:
    if isinstance(criteria, (str, bytes)) or not 2 <= len(criteria) <= 255:
        raise ToolInputError("rubric 必须包含 2 到 255 个评分等级描述")
    return {"type": "score", "instructions": instructions, "criteria": [str(c) for c in criteria]}


def _sum_input_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    for key in ("total_input_tokens", "input_tokens"):
        val = usage.get(key)
        if isinstance(val, (int, float)):
            return int(val)
    by_modality = usage.get("input_tokens_by_modality")
    if isinstance(by_modality, Mapping):
        return sum(int(v) for v in by_modality.values() if isinstance(v, (int, float)))
    if isinstance(by_modality, list):
        return sum(
            int(item["tokens"])
            for item in by_modality
            if isinstance(item, Mapping) and isinstance(item.get("tokens"), (int, float))
        )
    return 0


def _sum_output_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    for key in ("total_output_tokens", "output_tokens"):
        val = usage.get(key)
        if isinstance(val, (int, float)):
            return int(val)
    return 0


class DecisionClient:
    """同步 HTTP 客户端，支持显式 proxy 与环境代理，供服务端线程池安全调用。"""

    def __init__(
        self,
        *,
        api_key: str,
        decisions_url: str = DEFAULT_DECISIONS_URL,
        model: str = DEFAULT_DECISION_MODEL,
        proxy: str | None = None,
        timeout_seconds: float = 45.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_key = api_key
        self.decisions_url = decisions_url
        self.model = model
        self.proxy = proxy
        self.timeout_seconds = timeout_seconds
        self._owns_client = http_client is None
        if http_client is not None:
            self._client = http_client
        else:
            kwargs: dict[str, Any] = {
                "timeout": _build_httpx_timeout(timeout_seconds),
                "trust_env": True,
            }
            if proxy:
                kwargs["proxy"] = proxy
            self._client = httpx.Client(**kwargs)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def evaluate(
        self,
        shared_input: str | list[dict[str, Any]],
        questions: Mapping[str, dict[str, Any]],
        *,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
    ) -> DecisionResult:
        if not questions:
            return DecisionResult(answers={}, input_tokens=0, output_tokens=0, requests_made=0)
        items = list(questions.items())
        chunks = [
            dict(items[i : i + MAX_QUESTIONS_PER_REQUEST])
            for i in range(0, len(items), MAX_QUESTIONS_PER_REQUEST)
        ]
        merged_answers: dict[str, dict[str, Any]] = {}
        total_in = 0
        total_out = 0
        for chunk in chunks:
            payload = self._post_chunk(
                shared_input,
                chunk,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
            )
            answers = payload.get("answers")
            if not isinstance(answers, dict):
                raise DecisionAPIError("Decisions API 响应缺少 answers 对象")
            merged_answers.update(answers)
            usage = payload.get("usage")
            total_in += _sum_input_tokens(usage)
            total_out += _sum_output_tokens(usage)
        return DecisionResult(
            answers=merged_answers,
            input_tokens=total_in,
            output_tokens=total_out,
            requests_made=len(chunks),
        )

    def _post_chunk(
        self,
        shared_input: str | list[dict[str, Any]],
        questions: dict[str, dict[str, Any]],
        *,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
    ) -> dict[str, Any]:
        body = {"model": self.model, "input": shared_input, "questions": questions}
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        eff_timeout = self.timeout_seconds if timeout_seconds is None else max(0.1, float(timeout_seconds))
        req_timeout = _build_httpx_timeout(eff_timeout)
        eff_retries = _MAX_RETRIES if max_retries is None else max(1, int(max_retries))
        deadline = time.monotonic() + eff_timeout
        last_error: Exception | None = None
        for attempt in range(eff_retries):
            try:
                response = self._client.post(
                    self.decisions_url,
                    headers=headers,
                    json=body,
                    timeout=req_timeout,
                )
            except (httpx.ConnectTimeout, httpx.ConnectError, httpx.ProxyError) as exc:
                raise DecisionAPIError(
                    f"Decisions API proxy/connect 失败或超时（{type(exc).__name__}，请检查代理或网络连通性）"
                ) from exc
            except httpx.HTTPError as exc:
                last_error = exc
                remaining = deadline - time.monotonic()
                if attempt + 1 < eff_retries and remaining > 0.5:
                    time.sleep(min(0.25 * (2**attempt), remaining * 0.25))
                    continue
                raise DecisionAPIError(f"Decisions API 网络错误：{type(exc).__name__}") from exc

            if response.status_code in _TRANSIENT_STATUS_CODES:
                last_error = DecisionAPIError(f"Decisions API 返回瞬态 HTTP {response.status_code}")
                remaining = deadline - time.monotonic()
                if attempt + 1 < eff_retries and remaining > 0.5:
                    time.sleep(min(0.25 * (2**attempt), remaining * 0.25))
                    continue
                raise last_error
            if response.status_code >= 400:
                raise DecisionAPIError(
                    f"Decisions API 返回 HTTP {response.status_code}: {response.text[:300]}"
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise DecisionAPIError("Decisions API 返回非 JSON 响应") from exc
            if not isinstance(data, dict):
                raise DecisionAPIError("Decisions API 响应顶层必须是 JSON 对象")
            return data
        raise DecisionAPIError(f"Decisions API 调用失败：{last_error}")


def _parse_ruleset_dict(raw: Any, fallback_name: str) -> Ruleset:
    if not isinstance(raw, dict):
        raise ToolInputError("规则文件顶层必须是对象")
    name = str(raw.get("name") or fallback_name).strip()
    description = str(raw.get("description") or "").strip()
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ToolInputError("规则集必须包含非空 rules 列表")
    rules: list[MatrixRule] = []
    seen: set[str] = set()
    for entry in raw_rules:
        if not isinstance(entry, dict):
            raise ToolInputError("规则集中存在非对象规则项")
        rule_id = str(entry.get("id", "")).strip()
        category = str(entry.get("category", "general")).strip() or "general"
        instructions = str(entry.get("instructions", "")).strip()
        if not rule_id or not instructions:
            raise ToolInputError("每条规则都必须包含非空 id 和 instructions")
        if rule_id in seen:
            raise ToolInputError("规则集存在重复规则 id")
        seen.add(rule_id)
        rules.append(MatrixRule(id=rule_id, category=category, instructions=instructions))
    return Ruleset(name=name, description=description, rules=tuple(rules))


def list_rulesets(extra_dir: Path | None = None) -> dict[str, Ruleset | Path]:
    found: dict[str, Ruleset | Path] = dict(_BUILTIN_RULESETS)
    if extra_dir is not None and extra_dir.is_dir():
        for ext in ("*.json", "*.yaml", "*.yml"):
            for file in sorted(extra_dir.glob(ext)):
                found[file.stem] = file
    return found


def load_ruleset(name: str, *, extra_dir: Path | None = None) -> Ruleset:
    available = list_rulesets(extra_dir)
    entry = available.get(name)
    if entry is None:
        raise ToolInputError("未知规则集名称，默认可用 mobile_security")
    if isinstance(entry, Ruleset):
        return entry
    text = entry.read_text(encoding="utf-8")
    if entry.suffix == ".json":
        raw = json.loads(text)
    else:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ToolInputError("当前环境未安装 PyYAML，外部规则集请使用 JSON 格式") from exc
        raw = yaml.safe_load(text)
    return _parse_ruleset_dict(raw, entry.stem)


def parse_inline_rules(items: list[dict[str, Any]]) -> tuple[MatrixRule, ...]:
    rules: list[MatrixRule] = []
    seen: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ToolInputError("custom_rules 中每项必须是对象")
        rule_id = str(item.get("id", f"custom_{idx + 1}")).strip()
        category = str(item.get("category", "custom")).strip() or "custom"
        instructions = str(item.get("instructions", "")).strip()
        if not rule_id or not instructions:
            raise ToolInputError("custom_rules 中每条规则必须包含非空 id 和 instructions")
        if rule_id in seen:
            raise ToolInputError("custom_rules 中存在重复规则 id")
        seen.add(rule_id)
        rules.append(MatrixRule(id=rule_id, category=category, instructions=instructions))
    return tuple(rules)


def _flatten_security_scan(scan: Any, *, max_items: int) -> list[dict[str, Any]]:
    if not isinstance(scan, dict):
        return []
    findings: list[dict[str, Any]] = []
    buckets = scan.get("findings")
    if isinstance(buckets, list):
        for item in buckets[:max_items]:
            findings.append(dict(item) if isinstance(item, dict) else {"detail": str(item)})
        return findings
    if isinstance(buckets, dict):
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


class ProgramSemanticCache:
    """线程安全的进程内按 program_id LRU 语义标签缓存（0ms 零外部 API 复用）。"""

    _FIELDS = ("domain", "role", "owner", "is_noise", "suggested_name", "confidence")

    def __init__(self, *, max_programs: int = 32, max_entries_per_program: int = 4096) -> None:
        self._lock = threading.RLock()
        self._max_programs = max(1, int(max_programs))
        self._max_entries = max(16, int(max_entries_per_program))
        self._store: OrderedDict[str, OrderedDict[str, dict[str, Any]]] = OrderedDict()

    @classmethod
    def _normalize_label(cls, raw: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for field in cls._FIELDS:
            if field in raw and raw[field] is not None:
                if field == "confidence":
                    try:
                        out[field] = round(float(raw[field]), 4)
                    except (TypeError, ValueError):
                        continue
                elif field == "is_noise":
                    out[field] = bool(raw[field])
                else:
                    out[field] = str(raw[field])
        return out

    def put(self, program_id: str, key: str, label: Mapping[str, Any]) -> None:
        norm_key = str(key or "").strip()
        if not program_id or not norm_key:
            return
        cleaned = self._normalize_label(label)
        if not cleaned:
            return
        with self._lock:
            bucket = self._store.get(program_id)
            if bucket is None:
                while len(self._store) >= self._max_programs:
                    self._store.popitem(last=False)
                bucket = OrderedDict()
                self._store[program_id] = bucket
            else:
                self._store.move_to_end(program_id)

            existing = bucket.get(norm_key)
            if existing is not None:
                old_conf = float(existing.get("confidence", 0.0))
                new_conf = float(cleaned.get("confidence", 0.0))
                merged = dict(existing)
                for k, v in cleaned.items():
                    if k not in merged or new_conf >= old_conf:
                        merged[k] = v
                bucket[norm_key] = merged
                bucket.move_to_end(norm_key)
            else:
                while len(bucket) >= self._max_entries:
                    bucket.popitem(last=False)
                bucket[norm_key] = cleaned

    def put_many(self, program_id: str, entries: Mapping[str, Mapping[str, Any]]) -> None:
        if not program_id or not entries:
            return
        with self._lock:
            for key, label in entries.items():
                self.put(program_id, key, label)

    def get(self, program_id: str, key: str) -> dict[str, Any] | None:
        norm_key = str(key or "").strip()
        if not program_id or not norm_key:
            return None
        with self._lock:
            bucket = self._store.get(program_id)
            if bucket is None:
                return None
            val = bucket.get(norm_key)
            if val is None:
                return None
            bucket.move_to_end(norm_key)
            self._store.move_to_end(program_id)
            return dict(val)

    def get_many(self, program_id: str, keys: Iterable[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            bucket = self._store.get(program_id)
            if bucket is None:
                return out
            for raw_key in keys:
                k = str(raw_key or "").strip()
                if not k:
                    continue
                val = bucket.get(k)
                if val is not None:
                    bucket.move_to_end(k)
                    out[k] = dict(val)
            if out:
                self._store.move_to_end(program_id)
        return out

    def stats(self, program_id: str) -> dict[str, int]:
        with self._lock:
            bucket = self._store.get(program_id)
            if bucket is None:
                return {"cached_labels": 0}
            return {"cached_labels": len(bucket)}

    def clear_program(self, program_id: str) -> None:
        with self._lock:
            self._store.pop(program_id, None)

    def clear_all(self) -> None:
        with self._lock:
            self._store.clear()


class FastEnricherCircuitBreaker:
    """自动增强钩子专用断路器：默认 4.5s 超时，连续 2 次失败熔断 60s，到期进入 half-open 试探。"""

    def __init__(
        self,
        *,
        timeout_seconds: float = 4.5,
        failure_threshold: int = 2,
        cooldown_seconds: float = 60.0,
    ) -> None:
        self.timeout_seconds = max(0.2, float(timeout_seconds))
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(1.0, float(cooldown_seconds))
        self._lock = threading.Lock()
        self._state = "closed"
        self._consecutive_failures = 0
        self._opened_at = 0.0

    @property
    def state(self) -> str:
        with self._lock:
            if (
                self._state == "open"
                and (time.monotonic() - self._opened_at) >= self.cooldown_seconds
            ):
                self._state = "half_open"
            return self._state

    def allow_request(self) -> bool:
        with self._lock:
            if self._state == "closed":
                return True
            if self._state == "open":
                if (time.monotonic() - self._opened_at) >= self.cooldown_seconds:
                    self._state = "half_open"
                    return True
                return False
            # half_open 允许单次试探
            return True

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._state = "closed"
            self._opened_at = 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "half_open" or self._consecutive_failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = time.monotonic()

    def status(self) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            state = self._state
            remaining = 0.0
            if state == "open":
                elapsed = now - self._opened_at
                if elapsed >= self.cooldown_seconds:
                    state = "half_open"
                else:
                    remaining = round(self.cooldown_seconds - elapsed, 2)
            return {
                "state": state,
                "consecutive_failures": self._consecutive_failures,
                "timeout_seconds": self.timeout_seconds,
                "cooldown_remaining_seconds": remaining,
            }


def _parse_hex_addr(raw: Any) -> int | None:
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        return int(text, 16)
    except ValueError:
        return None


def _resolve_xref_cache_path(workspace: Any, program_id: str) -> Path | None:
    xref_path_fn = getattr(workspace, "xref_cache_path", None)
    if callable(xref_path_fn):
        try:
            path = xref_path_fn(program_id)
            if path is not None:
                return Path(path)
        except Exception:
            pass
    search_path_fn = getattr(workspace, "search_index_path", None)
    if callable(search_path_fn):
        try:
            search_path = search_path_fn(program_id)
            if search_path is not None:
                text = str(search_path)
                if text.endswith(".mcp_index.sqlite3"):
                    return Path(text.removesuffix(".mcp_index.sqlite3") + ".mcp_xrefs.bin")
                return Path(search_path).with_suffix(".mcp_xrefs.bin")
        except Exception:
            pass
    mirror_path_fn = getattr(workspace, "memory_mirror_path", None)
    if callable(mirror_path_fn):
        try:
            mirror_path = mirror_path_fn(program_id)
            if mirror_path is not None:
                text = str(mirror_path)
                if text.endswith(".mcp_mem.bin"):
                    return Path(text.removesuffix(".mcp_mem.bin") + ".mcp_xrefs.bin")
                return Path(mirror_path).with_suffix(".mcp_xrefs.bin")
        except Exception:
            pass
    return None


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection | None:
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        conn.execute("PRAGMA query_only=ON")
        return conn
    except Exception:
        return None


def _load_sqlite_addr_tables(
    db_path: Path,
    target_addrs: set[int],
    *,
    has_functions: bool,
    has_symbols: bool,
    has_strings: bool,
) -> tuple[dict[int, str], dict[int, str]]:
    """批量从 SQLite 只读索引中解析目标地址集合对应的字符串值与符号/函数名。"""

    str_by_addr: dict[int, str] = {}
    sym_by_addr: dict[int, str] = {}
    if not target_addrs:
        return str_by_addr, sym_by_addr
    conn = _open_ro_sqlite(db_path)
    if conn is None:
        return str_by_addr, sym_by_addr
    try:
        # 构造多种常见十六进制地址写法（不带 0x、带前导零 8/16 位）以兼容不同导出格式
        addr_variants: dict[str, int] = {}
        for addr in target_addrs:
            hex_plain = f"{addr:x}"
            for variant in (hex_plain, f"0x{hex_plain}", f"{addr:08x}", f"{addr:016x}"):
                addr_variants[variant] = addr
        variant_list = list(addr_variants)

        def _query_in(table: str, addr_col: str, val_col: str, dest: dict[int, str]) -> None:
            for start in range(0, len(variant_list), 400):
                chunk = variant_list[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                try:
                    rows = conn.execute(
                        f"SELECT {addr_col}, {val_col} FROM {table} WHERE {addr_col} IN ({placeholders})",
                        chunk,
                    ).fetchall()
                except Exception:
                    return
                for raw_a, val in rows:
                    parsed = addr_variants.get(str(raw_a))
                    if parsed is None:
                        parsed = _parse_hex_addr(raw_a)
                    if parsed is not None and parsed not in dest and val:
                        dest[parsed] = str(val)

        if has_strings:
            _query_in("strings", "address", "value", str_by_addr)
        if has_functions:
            _query_in("functions", "entry_point", "name", sym_by_addr)
        if has_symbols:
            _query_in("symbols", "address", "name", sym_by_addr)
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return str_by_addr, sym_by_addr


def _collect_outgoing_edges_for_function(
    cache: Any, entry_int: int, size: int, *, max_edges: int = 64
) -> list[Any]:
    """从 GMCPXRF1 CSR 缓存中 O(log N) 收集函数体区间内的全部出边。"""

    from_keys = getattr(cache, "_from_keys", None)
    from_rowptr = getattr(cache, "_from_rowptr", None)
    from_edges = getattr(cache, "_from_edges", None)
    if (
        size > 0
        and from_keys is not None
        and from_rowptr is not None
        and from_edges is not None
        and len(from_keys) > 0
    ):
        from . import xref_cache as _xc

        end_int = entry_int + min(size, 65_536)
        pos = bisect_left(from_keys, entry_int)
        n_from = len(from_keys)
        collected: list[Any] = []
        while pos < n_from and int(from_keys[pos]) < end_int and len(collected) < max_edges:
            src = int(from_keys[pos])
            row_start = int(from_rowptr[pos])
            row_end = int(from_rowptr[pos + 1])
            for edge_pos in range(row_start, row_end):
                packed = int(from_edges[edge_pos])
                kind = (packed >> 56) & 0xFF
                dst = packed & _xc.ADDR_MASK
                collected.append(_xc.XrefEdge(from_addr=src, to_addr=dst, kind=kind))
                if len(collected) >= max_edges:
                    break
            pos += 1
        return collected
    try:
        return list(cache.query_from(entry_int, limit=max_edges))
    except Exception:
        return []


def build_csr_micro_fingerprints(
    workspace: Any,
    program_id: str,
    functions: Sequence[Mapping[str, Any]],
    *,
    limit: int = 250,
) -> list[dict[str, Any]]:
    """无反编译零锁构建 CSR 微指纹，为 stripped `FUN_*` / Android `.so` 函数补全结构语义。

    读取已就绪的 `GMCPXRF1`（`xref_cache.open_existing_xref_cache`）与 SQLite 搜索索引
    （`search_index.existing_ready_index`），为每个候选函数补齐：
    `size`, `callers`, `callees`, `strings` (<=4), `imports` (<=4)。
    """

    capped = [dict(fn) for fn in list(functions)[: max(0, int(limit))] if isinstance(fn, Mapping)]
    if not capped:
        return []

    from . import xref_cache

    xref_path = _resolve_xref_cache_path(workspace, program_id)
    cache = xref_cache.open_existing_xref_cache(xref_path) if xref_path is not None else None

    fn_db = search_index.existing_ready_index(workspace, program_id, domain="functions")
    sym_db = search_index.existing_ready_index(workspace, program_id, domain="symbols")
    str_db = search_index.existing_ready_index(workspace, program_id, domain="strings")
    db_path = fn_db or sym_db or str_db

    # 预先估算相邻函数间距作为缺失 size 的下界近似
    parsed_entries: list[int | None] = [
        _parse_hex_addr(fn.get("entry_point") or fn.get("address")) for fn in capped
    ]
    sorted_valid = sorted({addr for addr in parsed_entries if addr is not None})
    next_addr_map: dict[int, int] = {}
    for i in range(len(sorted_valid) - 1):
        delta = sorted_valid[i + 1] - sorted_valid[i]
        if 4 <= delta <= 65_536:
            next_addr_map[sorted_valid[i]] = delta

    try:
        raw_per_fn: list[tuple[int, list[Any], list[Any]]] = []
        lookup_addrs: set[int] = set()
        for fn, entry_int in zip(capped, parsed_entries, strict=False):
            explicit_size = fn.get("size") or fn.get("body_size")
            try:
                size = int(explicit_size) if explicit_size is not None else 0
            except (TypeError, ValueError):
                size = 0
            if size <= 0 and entry_int is not None:
                size = next_addr_map.get(entry_int, 0)

            in_edges: list[Any] = []
            out_edges: list[Any] = []
            if cache is not None and entry_int is not None:
                try:
                    in_edges = list(cache.query_to(entry_int, limit=32))
                except Exception:
                    in_edges = []
                out_edges = _collect_outgoing_edges_for_function(cache, entry_int, size, max_edges=64)
                for edge in out_edges:
                    lookup_addrs.add(int(edge.to_addr))
                for edge in in_edges[:8]:
                    lookup_addrs.add(int(edge.from_addr))
            raw_per_fn.append((size, in_edges, out_edges))

        str_by_addr: dict[int, str] = {}
        sym_by_addr: dict[int, str] = {}
        if db_path is not None and lookup_addrs:
            str_by_addr, sym_by_addr = _load_sqlite_addr_tables(
                db_path,
                lookup_addrs,
                has_functions=fn_db is not None,
                has_symbols=sym_db is not None,
                has_strings=str_db is not None,
            )

        enriched: list[dict[str, Any]] = []
        for fn, (size, in_edges, out_edges) in zip(capped, raw_per_fn, strict=False):
            caller_addrs = {int(e.from_addr) for e in in_edges}
            callee_addrs: set[int] = set()
            ref_strings: list[str] = []
            seen_strings: set[str] = set()
            ref_imports: list[str] = []
            seen_imports: set[str] = set()

            for edge in out_edges:
                dst = int(edge.to_addr)
                if int(edge.kind) == xref_cache.KIND_CALL:
                    callee_addrs.add(dst)
                s_val = str_by_addr.get(dst)
                if s_val and s_val not in seen_strings and len(ref_strings) < 4:
                    seen_strings.add(s_val)
                    ref_strings.append(s_val[:80])
                sym_name = sym_by_addr.get(dst)
                if (
                    sym_name
                    and not search_index.is_auto_hex_name(sym_name)
                    and sym_name not in seen_imports
                    and len(ref_imports) < 4
                ):
                    seen_imports.add(sym_name)
                    ref_imports.append(sym_name[:80])

            item = dict(fn)
            if size > 0:
                item["size"] = size
            item["callers"] = len(caller_addrs)
            item["callees"] = len(callee_addrs)
            if ref_strings:
                item["strings"] = ref_strings
            if ref_imports:
                item["imports"] = ref_imports
            enriched.append(item)
        return enriched
    finally:
        if cache is not None:
            try:
                cache.close()
            except Exception:
                pass


_MAX_BATCH_EVAL_ITEMS = 5_000
_BATCH_CONCURRENT_CHUNKS = 4
_BATCH_CHUNK_MAX_CHARS = 120_000


def _pack_item_chunks(
    items: Sequence[dict[str, Any]],
    *,
    max_items_per_chunk: int,
    max_chars_per_chunk: int = _BATCH_CHUNK_MAX_CHARS,
) -> list[tuple[int, list[dict[str, Any]]]]:
    """按 N*K<=1000 与上下文字符上限自动切分批次，供并发前向批量研判。"""

    chunks: list[tuple[int, list[dict[str, Any]]]] = []
    start = 0
    total = len(items)
    limit = max(1, max_items_per_chunk)
    while start < total:
        batch: list[dict[str, Any]] = []
        chars = 0
        idx = start
        while idx < total and len(batch) < limit:
            rendered_len = min(2000, len(json.dumps(items[idx], ensure_ascii=False))) + 16
            if batch and chars + rendered_len > max_chars_per_chunk:
                break
            batch.append(items[idx])
            chars += rendered_len
            idx += 1
        chunks.append((start, batch))
        start = idx
    return chunks


class TriagePlugin:
    """进程内服务端 AI 分诊插件，直接复用 ProgramWorkspace 且严格在锁外调用外部 API。"""

    def __init__(
        self,
        config: TriagePluginConfig,
        *,
        client: DecisionClient | None = None,
    ) -> None:
        self.config = config
        self._matrix_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.semantic_cache = ProgramSemanticCache()
        self.circuit_breaker = FastEnricherCircuitBreaker()
        self._client = client or (
            DecisionClient(
                api_key=config.api_key,
                decisions_url=config.decisions_url,
                model=config.model,
                proxy=config.proxy,
                timeout_seconds=config.timeout_seconds,
            )
            if config.enabled
            else None
        )

    @property
    def enabled(self) -> bool:
        return self.config.enabled and self._client is not None

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    def clear_program(self, program_id: str) -> None:
        """程序关闭或重载时清理该程序的语义标签缓存与行为矩阵缓存。"""

        self.semantic_cache.clear_program(program_id)
        stale_keys = [key for key in self._matrix_cache if key[0] == program_id]
        for key in stale_keys:
            self._matrix_cache.pop(key, None)

    def evaluate_fast(
        self,
        shared_input: str | list[dict[str, Any]],
        questions: Mapping[str, dict[str, Any]],
        *,
        timeout_seconds: float | None = None,
    ) -> DecisionResult | None:
        """面向自动增强钩子的快速熔断调用：受 4.5s 超时与断路器保护，失败静默返回 None。"""

        if not self.enabled or self._client is None or not questions:
            return None
        if not self.circuit_breaker.allow_request():
            return None
        eff_timeout = (
            self.circuit_breaker.timeout_seconds
            if timeout_seconds is None
            else max(0.2, float(timeout_seconds))
        )
        try:
            res = self._client.evaluate(
                shared_input,
                questions,
                timeout_seconds=eff_timeout,
                max_retries=1,
            )
        except Exception as exc:
            self.circuit_breaker.record_failure()
            _LOGGER.debug("fast triage enricher 调用失败已计入断路器：%s", exc)
            return None
        self.circuit_breaker.record_success()
        return res

    def status_summary(self) -> dict[str, object]:
        env_proxy = bool(
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
            or os.environ.get("ALL_PROXY")
            or os.environ.get("all_proxy")
        )
        return {
            "enabled": self.enabled,
            "auto_security_scan": self.config.auto_security_scan if self.enabled else False,
            "model": self.config.model if self.enabled else None,
            "proxy_configured": bool(self.config.proxy) or env_proxy,
            "rulesets": sorted(list_rulesets(self.config.rules_dir)),
            "presets": sorted(list_presets()),
            "circuit_breaker": self.circuit_breaker.status(),
        }

    def server_instructions(self) -> str:
        base = (
            "ghidra-mcp 高效逆向工作流：优先用 strings_list / symbols_list / functions_list（SQLite 亚毫秒索引）"
            "与 memory_search / references_list（ARM64 零拷贝 mmap）定位线索；"
            "服务端重启后可先调 program_list(include_restorable=True) 恢复既有项目。"
        )
        if not self.enabled:
            return base
        auto_note = (
            "security_scan 已默认开启服务端自动 AI 分诊（返回 triage.kept / needs_review，传 triage=false 可跳过）。"
            if self.config.auto_security_scan
            else "security_scan 支持传 triage=true 开启服务端 AI 误报过滤。"
        )
        return (
            f"{base}\n"
            f"本服务已启用内置 AI 逆向协处理器（model={self.config.model}，单次前向 0 output tokens 并行评估）：{auto_note}\n"
            "统一入口工具 `triage(action=...)` 支持：\n"
            "1) `action='behavior_matrix'`：未知二进制全景行为画像（带缓存）；\n"
            "2) `action='rank_functions'`：CSR 微指纹 + 两阶段低置信反编译漏斗排序（无符号 FUN_/Android .so 同样有效）；\n"
            "3) `action='evaluate'`：通用批量研判与 6 大多头预设（module_clustering / algo_protocol_id / "
            "fun_semantic_naming / struct_field_roles / callchain_denoise / patch_diff_triage）；\n"
            "4) `action='filter_findings'`：批量安全扫描误报过滤；\n"
            "5) `action='patch_diff'`：跨版本函数差异安全/协议/反调试高信号分诊。"
        )

    def cached_matrix_summary(self, program_id: str, ruleset: str = "mobile_security") -> list[str] | None:
        cached = self._matrix_cache.get((program_id, ruleset))
        if cached is None:
            return None
        return [
            str(row["id"])
            for row in cached.get("all_rules", [])
            if isinstance(row, dict) and float(row.get("probability", 0.0)) >= 0.5
        ]

    def program_info_extension(self, program_id: str) -> dict[str, object] | None:
        if not self.enabled:
            return None
        triggered = self.cached_matrix_summary(program_id)
        ext: dict[str, object] = {
            "enabled": True,
            "auto_security_scan": self.config.auto_security_scan,
            "tools": ["triage"],
            "presets": sorted(list_presets()),
            "semantic_cache": self.semantic_cache.stats(program_id),
        }
        if triggered is not None:
            ext["cached_behavior_triggered"] = triggered
        else:
            ext["hint"] = (
                "可先调 triage(action='behavior_matrix', program_id=...) 获取全景行为画像，"
                "或直接调 security_scan 获取自动分诊结果。"
            )
        return ext
    def _require_client(self) -> DecisionClient:
        if not self.enabled or self._client is None:
            raise ToolInputError("服务端未启用 triage 插件（请配置 GHIDRA_MCP_TRIAGE_API_KEY）")
        return self._client

    def _read_lock(self, program_locks: Any | None, program_id: str) -> Any:
        if program_locks is None:
            return nullcontext()
        return program_locks.hold_read(program_id)

    def _collect_functions(
        self,
        workspace: Any,
        program_locks: Any | None,
        program_id: str,
        *,
        contains: str | None,
        offset: int,
        limit: int,
    ) -> list[dict[str, Any]]:
        with self._read_lock(program_locks, program_id):
            db_path = search_index.ensure_search_index(workspace, program_id, domain="functions")
            if db_path is not None:
                rows = search_index.query_functions(
                    db_path, contains=contains, offset=offset, limit=limit
                )
                return [
                    {
                        "entry_point": row["entry_point"],
                        "name": row["name"],
                        "signature": "",
                    }
                    for row in rows
                ]
            api = workspace.get(program_id)
            fm = api.getCurrentProgram().getFunctionManager()
            out: list[dict[str, Any]] = []
            skipped = 0
            for fn in fm.getFunctions(True):
                name = str(fn.getName())
                if contains and contains not in name:
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                out.append(
                    {
                        "entry_point": str(fn.getEntryPoint()),
                        "name": name,
                        "signature": str(fn.getSignature()),
                    }
                )
                if len(out) >= limit:
                    break
            return out

    def rank_functions(
        self,
        *,
        workspace: Any,
        program_locks: Any | None,
        program_id: str,
        goal: str,
        name_filter: str | None = None,
        max_candidates: int = 200,
        offset: int = 0,
        candidates: list[dict[str, Any]] | None = None,
        top_k: int = 30,
        min_score: float = 0.0,
        decompile_fn: Any | None = None,
        focus: str | None = None,
        use_fingerprints: bool | None = None,
    ) -> dict[str, Any]:
        client = self._require_client()
        goal = goal.strip()
        if not goal:
            raise ToolInputError("goal 不能为空")
        if not 1 <= max_candidates <= _MAX_RANK_CANDIDATES:
            raise ToolInputError("max_candidates 必须在 1 到 1000 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= top_k <= 200:
            raise ToolInputError("top_k 必须在 1 到 200 之间")

        if candidates is not None:
            resolved = [dict(item) for item in candidates[:max_candidates] if isinstance(item, dict)]
        else:
            resolved = self._collect_functions(
                workspace,
                program_locks,
                program_id,
                contains=name_filter,
                offset=offset,
                limit=max_candidates,
            )

        if not resolved:
            return {
                "program_id": program_id,
                "goal": goal,
                "candidates_evaluated": 0,
                "fingerprints_used": False,
                "stage2_refined_count": 0,
                "ranked": [],
                "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
            }

        unnamed_count = sum(
            1
            for fn in resolved
            if search_index.is_auto_hex_name(str(fn.get("name") or ""))
            or str(fn.get("name") or "").startswith("FUN_")
        )
        should_fp = (
            bool(use_fingerprints)
            if use_fingerprints is not None
            else (unnamed_count >= max(1, int(len(resolved) * 0.3)))
        )
        fingerprints_used = False
        if should_fp and workspace is not None:
            try:
                resolved = build_csr_micro_fingerprints(
                    workspace,
                    program_id,
                    resolved,
                    limit=min(len(resolved), 250),
                ) + resolved[250:]
                fingerprints_used = True
            except Exception as exc:
                _LOGGER.debug("CSR 微指纹构建降级跳过：%s", exc)

        effective_goal = f"{goal} (focus: {focus.strip()})" if focus and focus.strip() else goal
        scored: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0
        for start in range(0, len(resolved), _RANK_BATCH_SIZE):
            batch = resolved[start : start + _RANK_BATCH_SIZE]
            lines = [f"Reverse-engineering goal: {effective_goal}", "", "Candidate functions:"]
            questions: dict[str, dict[str, Any]] = {}
            for idx_offset, fn in enumerate(batch):
                idx = start + idx_offset
                addr = str(fn.get("entry_point") or fn.get("address") or "")
                name = str(fn.get("name") or "")
                sig = str(fn.get("signature") or "")
                fp_parts: list[str] = []
                if fn.get("size"):
                    fp_parts.append(f"size={fn['size']}B")
                if "callers" in fn or "callees" in fn:
                    fp_parts.append(f"callers={fn.get('callers', 0)},callees={fn.get('callees', 0)}")
                if fn.get("imports"):
                    fp_parts.append(f"imports={fn['imports'][:4]}")
                if fn.get("strings"):
                    fp_parts.append(f"strings={fn['strings'][:4]}")
                fp_suffix = f" | {' ; '.join(fp_parts)}" if fp_parts else ""
                lines.append(f"[{idx}] {addr} | {name} | {sig}{fp_suffix}")
                questions[f"fn_{idx}"] = make_score_question(
                    f"Rate how relevant candidate [{idx}] ({name}) is to the goal: {effective_goal}",
                    _RANK_RUBRIC,
                )
            result = client.evaluate("\n".join(lines), questions)
            total_in += result.input_tokens
            total_out += result.output_tokens
            total_reqs += result.requests_made
            for idx_offset, fn in enumerate(batch):
                idx = start + idx_offset
                ans = result.answers.get(f"fn_{idx}", {})
                raw_score = ans.get("score")
                score = float(raw_score) + 1.0 if isinstance(raw_score, (int, float)) else 0.0
                confidence = float(ans.get("confidence", 0.0))
                entry_row: dict[str, Any] = {
                    "entry_point": str(fn.get("entry_point") or fn.get("address") or ""),
                    "name": str(fn.get("name") or ""),
                    "signature": str(fn.get("signature") or ""),
                    "score": round(score, 4),
                    "confidence": round(confidence, 4),
                }
                if fn.get("size"):
                    entry_row["size"] = int(fn["size"])
                if fn.get("strings"):
                    entry_row["strings"] = list(fn["strings"][:4])
                if fn.get("imports"):
                    entry_row["imports"] = list(fn["imports"][:4])
                scored.append(entry_row)

        # 2-stage 低置信并行反编译漏斗：最多挑 12 个低置信(<0.55)或中高分模糊候选做精排
        stage2_refined_count = 0
        if callable(decompile_fn) and scored:
            ambiguous: list[tuple[int, dict[str, Any]]] = []
            for pos, row in enumerate(scored):
                addr = row.get("entry_point", "")
                if not addr:
                    continue
                size_val = int(row.get("size", 0) or 0)
                if size_val and size_val < 64:
                    continue
                conf_val = float(row.get("confidence", 0.0))
                score_val = float(row.get("score", 0.0))
                if conf_val < 0.55 or (score_val >= 2.5 and conf_val < 0.78):
                    ambiguous.append((pos, row))
            ambiguous.sort(
                key=lambda pair: (float(pair[1]["score"]), -float(pair[1]["confidence"])),
                reverse=True,
            )
            stage2_picks = ambiguous[:12]
            if stage2_picks:
                seed_items = [
                    {"address": pair[1]["entry_point"], "name": pair[1]["name"]}
                    for pair in stage2_picks
                ]
                snippets = run_parallel_snippets(
                    decompile_fn,
                    program_id,
                    seed_items,
                    max_targets=12,
                )
                s2_lines = [
                    f"Reverse-engineering goal: {effective_goal}",
                    "",
                    "Stage-2 decompiled candidates (boilerplate stripped):",
                ]
                s2_questions: dict[str, dict[str, Any]] = {}
                s2_map: list[tuple[int, int]] = []
                for local_idx, (orig_pos, row) in enumerate(stage2_picks):
                    snippet = snippets.get(local_idx)
                    if not snippet:
                        continue
                    s2_lines.append(
                        f"[{local_idx}] {row['entry_point']} | {row['name']}\n{snippet}"
                    )
                    s2_questions[f"s2_{local_idx}"] = make_score_question(
                        f"Using the decompiled C code, rate how relevant candidate [{local_idx}] "
                        f"({row['name']}) is to the goal: {effective_goal}",
                        _RANK_RUBRIC,
                    )
                    s2_map.append((local_idx, orig_pos))
                if s2_questions:
                    s2_res = client.evaluate("\n".join(s2_lines), s2_questions)
                    total_in += s2_res.input_tokens
                    total_out += s2_res.output_tokens
                    total_reqs += s2_res.requests_made
                    for local_idx, orig_pos in s2_map:
                        ans = s2_res.answers.get(f"s2_{local_idx}", {})
                        raw_score = ans.get("score")
                        if isinstance(raw_score, (int, float)):
                            scored[orig_pos]["stage1_score"] = scored[orig_pos]["score"]
                            scored[orig_pos]["score"] = round(float(raw_score) + 1.0, 4)
                            scored[orig_pos]["confidence"] = round(
                                float(ans.get("confidence", scored[orig_pos]["confidence"])), 4
                            )
                            scored[orig_pos]["stage2_refined"] = True
                            stage2_refined_count += 1

        filtered_scored = [row for row in scored if float(row["score"]) >= min_score]
        filtered_scored.sort(key=lambda item: (item["score"], item["confidence"]), reverse=True)
        response: dict[str, Any] = {
            "program_id": program_id,
            "goal": goal,
            "candidates_evaluated": len(resolved),
            "fingerprints_used": fingerprints_used,
            "stage2_refined_count": stage2_refined_count,
            "ranked": filtered_scored[:top_k],
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }
        if (
            candidates is None
            and not name_filter
            and not fingerprints_used
            and stage2_refined_count == 0
            and unnamed_count >= max(5, int(len(resolved) * 0.7))
        ):
            response["hint"] = (
                "当前候选集大部分为无符号 FUN_ 函数；建议先用 strings_list / references_list 缩小范围后"
                "传入 candidates，或确保已生成 GMCPXRF1 索引以启用 CSR 微指纹。"
            )
        return response

    def filter_findings(
        self,
        *,
        program_id: str,
        findings: list[dict[str, Any]],
        snippets: Mapping[int, str] | None = None,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
        max_findings: int = 100,
    ) -> dict[str, Any]:
        client = self._require_client()
        if not 0.0 <= min_true_positive_prob <= 1.0:
            raise ToolInputError("min_true_positive_prob 必须在 0.0 到 1.0 之间")
        if not 0.0 <= min_confidence <= 1.0:
            raise ToolInputError("min_confidence 必须在 0.0 到 1.0 之间")
        if not 1 <= max_findings <= _MAX_FILTER_FINDINGS:
            raise ToolInputError("max_findings 必须在 1 到 500 之间")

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

        snippets_map = snippets or {}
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
            for idx_offset, finding in enumerate(batch):
                idx = start + idx_offset
                compact = json.dumps(finding, ensure_ascii=False)[:1200]
                lines.append(f"[{idx}] {compact}")
                if idx in snippets_map:
                    lines.append(f"    decompiled_context: {snippets_map[idx]}")
                questions[f"tp_{idx}"] = make_noul_question(
                    f"Is finding [{idx}] a genuine security risk or meaningful RE lead "
                    "(not benign logging, test code, boilerplate, or a false positive)?"
                )
            result = client.evaluate("\n".join(lines), questions)
            total_in += result.input_tokens
            total_out += result.output_tokens
            total_reqs += result.requests_made
            for idx_offset, finding in enumerate(batch):
                idx = start + idx_offset
                ans = result.answers.get(f"tp_{idx}", {})
                prob = float(ans.get("noul", 0.0))
                conf = float(ans.get("confidence", 0.0))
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

    def enhance_security_scan(
        self,
        program_id: str,
        report: dict[str, Any],
        *,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
    ) -> dict[str, Any]:
        """无感自动增强 security_scan 结果；外部 API 失败时静默降级不破坏主返回。"""

        if not self.enabled:
            return report
        raw_findings = _flatten_security_scan(report, max_items=200)
        if not raw_findings:
            return report
        try:
            triaged = self.filter_findings(
                program_id=program_id,
                findings=raw_findings,
                min_true_positive_prob=min_true_positive_prob,
                min_confidence=min_confidence,
                max_findings=len(raw_findings),
            )
            report["triage"] = {
                "model": self.config.model,
                "evaluated": triaged["evaluated"],
                "kept_count": len(triaged["kept"]),
                "needs_review_count": len(triaged["needs_review"]),
                "filtered_out_count": len(triaged["filtered_out"]),
                "kept": triaged["kept"],
                "needs_review": triaged["needs_review"],
                "usage": triaged["usage"],
            }
        except Exception as exc:
            _LOGGER.warning("security_scan 自动分诊降级跳过：%s", exc)
            report["triage_error"] = "AI 自动分诊暂时不可用，已返回原始静态扫描结果"
        return report

    def behavior_matrix(
        self,
        *,
        program_id: str,
        evidence: str,
        sources: list[str],
        skipped: list[str],
        ruleset: str = "mobile_security",
        custom_rules: list[dict[str, Any]] | None = None,
        min_probability: float = 0.5,
    ) -> dict[str, Any]:
        client = self._require_client()
        if not 0.0 <= min_probability <= 1.0:
            raise ToolInputError("min_probability 必须在 0.0 到 1.0 之间")
        if not custom_rules:
            cached = self._matrix_cache.get((program_id, ruleset))
            if cached is not None:
                return self._rethreshold_matrix(cached, min_probability=min_probability)
        loaded = load_ruleset(ruleset, extra_dir=self.config.rules_dir)
        rules: list[MatrixRule] = list(loaded.rules)
        if custom_rules:
            existing_ids = {r.id for r in rules}
            for custom in parse_inline_rules(custom_rules):
                if custom.id in existing_ids:
                    raise ToolInputError("custom_rules 与内置规则集存在重复 id")
                rules.append(custom)
                existing_ids.add(custom.id)
        questions = {rule.id: make_noul_question(rule.instructions) for rule in rules}
        result = client.evaluate(evidence, questions)
        scan_counts, non_scan_text = _parse_evidence_sections(evidence)

        all_rows: list[dict[str, Any]] = []
        triggered: list[dict[str, Any]] = []
        by_category: dict[str, dict[str, int]] = {}
        for rule in rules:
            ans = result.answers.get(rule.id, {})
            raw_prob = float(ans.get("noul", 0.0))
            conf = float(ans.get("confidence", 0.0))
            backed = _rule_has_raw_evidence(rule.id, scan_counts, non_scan_text)
            effective_prob = raw_prob if backed else min(raw_prob, _UNGATED_PROBABILITY_CAP)
            is_hit = backed and effective_prob >= min_probability
            row: dict[str, Any] = {
                "id": rule.id,
                "category": rule.category,
                "probability": round(effective_prob, 4),
                "confidence": round(conf, 4),
                "evidence_backed": backed,
                "triggered": is_hit,
            }
            if not backed and raw_prob > effective_prob:
                row["raw_probability"] = round(raw_prob, 4)
            all_rows.append(row)
            cat_bucket = by_category.setdefault(rule.category, {"total": 0, "triggered": 0})
            cat_bucket["total"] += 1
            if is_hit:
                cat_bucket["triggered"] += 1
                triggered.append(row)

        triggered.sort(key=lambda item: (item["probability"], item["confidence"]), reverse=True)
        payload = {
            "program_id": program_id,
            "ruleset": loaded.name,
            "rules_evaluated": len(rules),
            "triggered_count": len(triggered),
            "triggered": triggered,
            "by_category": by_category,
            "all_rules": all_rows,
            "evidence_sources": sources,
            "skipped_sources": skipped,
            "cached": False,
            "usage": {
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "requests_made": result.requests_made,
            },
        }
        if not custom_rules:
            if len(self._matrix_cache) >= 64:
                self._matrix_cache.pop(next(iter(self._matrix_cache)))
            self._matrix_cache[(program_id, loaded.name)] = payload
        return payload

    def _rethreshold_matrix(
        self, cached: dict[str, Any], *, min_probability: float
    ) -> dict[str, Any]:
        all_rows: list[dict[str, Any]] = []
        triggered: list[dict[str, Any]] = []
        by_category: dict[str, dict[str, int]] = {}
        for item in cached["all_rules"]:
            prob = float(item["probability"])
            backed = bool(item.get("evidence_backed", True))
            is_hit = backed and prob >= min_probability
            row = {**item, "triggered": is_hit}
            all_rows.append(row)
            cat_bucket = by_category.setdefault(str(row["category"]), {"total": 0, "triggered": 0})
            cat_bucket["total"] += 1
            if is_hit:
                cat_bucket["triggered"] += 1
                triggered.append(row)
        triggered.sort(key=lambda item: (item["probability"], item["confidence"]), reverse=True)
        return {
            **cached,
            "triggered_count": len(triggered),
            "triggered": triggered,
            "by_category": by_category,
            "all_rules": all_rows,
            "cached": True,
            "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
        }

    def _cache_preset_results(
        self, program_id: str | None, preset_name: str, rows: Sequence[Mapping[str, Any]]
    ) -> None:
        if not program_id:
            return
        for row in rows:
            conf = float(row.get("confidence", 0.0))
            if conf < 0.70:
                continue
            item = row.get("item")
            if not isinstance(item, Mapping):
                continue
            keys = [
                str(item[k]).strip()
                for k in ("entry_point", "address", "name", "class_name", "symbol")
                if item.get(k) and str(item[k]).strip()
            ]
            if not keys:
                continue
            label: dict[str, Any] = {"confidence": conf}
            if preset_name == "module_clustering":
                label["owner"] = row.get("owner")
                label["domain"] = row.get("domain")
                label["is_noise"] = row.get("is_noise")
            elif preset_name == "fun_semantic_naming":
                if row.get("suggested_name"):
                    label["suggested_name"] = row["suggested_name"]
                else:
                    continue
            elif preset_name == "callchain_denoise":
                label["role"] = row.get("role")
                label["is_noise"] = row.get("is_noise")
            else:
                continue
            for key in keys:
                self.semantic_cache.put(program_id, key, label)

    def evaluate_batch(
        self,
        *,
        shared_context: str | None = None,
        items: list[dict[str, Any]] | None = None,
        question: str | None = None,
        mode: str = "noul",
        choices: Mapping[str, str] | None = None,
        rubric: Sequence[str] | None = None,
        questions: Mapping[str, dict[str, Any]] | None = None,
        preset: str | None = None,
        focus: str | None = None,
        program_id: str | None = None,
        top_k: int = 50,
    ) -> dict[str, Any]:
        """通用单次前向研判引擎：支持多头预设、自定义 questions 或 noul/choice/score 批量评估。"""

        client = self._require_client()
        if mode not in {"noul", "choice", "score"}:
            raise ToolInputError("mode 必须是 noul、choice 或 score")
        if not 1 <= top_k <= _MAX_BATCH_EVAL_ITEMS:
            raise ToolInputError("top_k 必须在 1 到 5000 之间")

        if preset is not None and preset.strip():
            preset_name = preset.strip().lower()
            spec = get_preset_spec(preset_name)
            if spec is None:
                value = preset_name
                available = ", ".join(sorted(list_presets()))
                raise ToolInputError(f"未知预设 '{value}'，可用预设：{available}")
            if not items:
                raise ToolInputError("使用 preset 时必须提供非空 items 或 decompile_addresses")
            heads_per_item = int(spec["heads_per_item"])
            batch_size = max(1, MAX_QUESTIONS_PER_REQUEST // heads_per_item)
            capped_items = items[:_MAX_BATCH_EVAL_ITEMS]
            chunks = _pack_item_chunks(capped_items, max_items_per_chunk=batch_size)

            def _run_preset_chunk(
                chunk_entry: tuple[int, list[dict[str, Any]]]
            ) -> tuple[list[dict[str, Any]], int, int, int]:
                start_i, batch = chunk_entry
                lines: list[str] = []
                if shared_context and shared_context.strip():
                    lines.append(shared_context.strip()[:12_000])
                    lines.append("")
                if focus and focus.strip():
                    lines.append(f"Focus: {focus.strip()}")
                    lines.append("")
                lines.append(f"Items to evaluate (preset={preset_name}):")
                for offset_i, item in enumerate(batch):
                    idx = start_i + offset_i
                    lines.append(f"[{idx}] {json.dumps(item, ensure_ascii=False)[:2000]}")
                preset_qs, postprocessor = build_preset(
                    preset_name, batch, focus=focus, index_offset=start_i
                )
                res = client.evaluate("\n".join(lines), preset_qs)
                return postprocessor(res.answers), res.input_tokens, res.output_tokens, res.requests_made

            all_rows: list[dict[str, Any]] = []
            total_in = 0
            total_out = 0
            total_reqs = 0
            if len(chunks) == 1:
                rows_c, tin, tout, treq = _run_preset_chunk(chunks[0])
                all_rows.extend(rows_c)
                total_in += tin
                total_out += tout
                total_reqs += treq
            else:
                with ThreadPoolExecutor(
                    max_workers=min(_BATCH_CONCURRENT_CHUNKS, len(chunks)),
                    thread_name_prefix="triage-batch",
                ) as pool:
                    for rows_c, tin, tout, treq in pool.map(_run_preset_chunk, chunks):
                        all_rows.extend(rows_c)
                        total_in += tin
                        total_out += tout
                        total_reqs += treq

            self._cache_preset_results(program_id, preset_name, all_rows)
            return {
                "mode": "preset",
                "preset": preset_name,
                "heads_per_item": heads_per_item,
                "evaluated": len(capped_items),
                "chunks_executed": len(chunks),
                "results": all_rows[:top_k],
                "usage": {
                    "input_tokens": total_in,
                    "output_tokens": total_out,
                    "requests_made": total_reqs,
                },
            }

        if questions is not None:
            if not questions or len(questions) > MAX_QUESTIONS_PER_REQUEST:
                raise ToolInputError("questions 数量必须在 1 到 1000 之间")
            ctx = (shared_context or "").strip()
            if items:
                item_lines = [
                    f"[{i}] {json.dumps(it, ensure_ascii=False)[:2000]}"
                    for i, it in enumerate(items[:200])
                ]
                ctx = (ctx + "\n\n" if ctx else "") + "\n".join(item_lines)
            if not ctx:
                raise ToolInputError("必须提供 shared_context、items 或 decompile_addresses")
            normalized_qs, key_map = _normalize_questions(questions)
            res = client.evaluate(ctx, normalized_qs)
            remapped_answers = {
                key_map.get(api_key, api_key): ans for api_key, ans in res.answers.items()
            }
            return {
                "mode": "questions",
                "evaluated": len(normalized_qs),
                "answers": remapped_answers,
                "usage": {
                    "input_tokens": res.input_tokens,
                    "output_tokens": res.output_tokens,
                    "requests_made": res.requests_made,
                },
            }

        if not items:
            raise ToolInputError("未提供 questions/preset 时，必须提供非空 items 或 decompile_addresses")
        q_text = (question or "").strip()
        if not q_text:
            raise ToolInputError("批量条目研判必须提供 question")
        if mode == "choice" and not choices:
            raise ToolInputError("mode=choice 时必须提供 choices 字典（2..255 个分类）")
        effective_rubric = rubric if rubric is not None else _RANK_RUBRIC

        capped_items = items[:_MAX_BATCH_EVAL_ITEMS]
        chunks = _pack_item_chunks(
            capped_items,
            max_items_per_chunk=min(MAX_QUESTIONS_PER_REQUEST, 500),
        )

        def _run_items_chunk(
            chunk_entry: tuple[int, list[dict[str, Any]]]
        ) -> tuple[list[dict[str, Any]], int, int, int]:
            start_i, batch = chunk_entry
            lines: list[str] = []
            if shared_context and shared_context.strip():
                lines.append(shared_context.strip()[:12_000])
                lines.append("")
            lines.append("Items to evaluate:")
            batch_questions: dict[str, dict[str, Any]] = {}
            for idx_offset, item in enumerate(batch):
                idx = start_i + idx_offset
                lines.append(f"[{idx}] {json.dumps(item, ensure_ascii=False)[:2000]}")
                prompt = f"For item [{idx}]: {q_text}"
                if mode == "noul":
                    batch_questions[f"item_{idx}"] = make_noul_question(prompt)
                elif mode == "choice":
                    assert choices is not None
                    batch_questions[f"item_{idx}"] = make_choice_question(prompt, choices)
                else:
                    batch_questions[f"item_{idx}"] = make_score_question(prompt, effective_rubric)
            res = client.evaluate("\n".join(lines), batch_questions)
            chunk_rows: list[dict[str, Any]] = []
            for idx_offset, item in enumerate(batch):
                idx = start_i + idx_offset
                ans = res.answers.get(f"item_{idx}", {})
                conf = round(float(ans.get("confidence", 0.0)), 4)
                row: dict[str, Any] = {"index": idx, "item": item, "confidence": conf}
                if mode == "noul":
                    row["probability"] = round(float(ans.get("noul", 0.0)), 4)
                elif mode == "choice":
                    row["choice"] = ans.get("choice")
                    if isinstance(ans.get("probabilities"), dict):
                        row["probabilities"] = ans["probabilities"]
                else:
                    raw = ans.get("score")
                    row["score"] = round(float(raw) + 1.0, 4) if isinstance(raw, (int, float)) else 0.0
                chunk_rows.append(row)
            return chunk_rows, res.input_tokens, res.output_tokens, res.requests_made

        results: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0
        if len(chunks) == 1:
            rows_c, tin, tout, treq = _run_items_chunk(chunks[0])
            results.extend(rows_c)
            total_in += tin
            total_out += tout
            total_reqs += treq
        else:
            with ThreadPoolExecutor(
                max_workers=min(_BATCH_CONCURRENT_CHUNKS, len(chunks)),
                thread_name_prefix="triage-batch",
            ) as pool:
                for rows_c, tin, tout, treq in pool.map(_run_items_chunk, chunks):
                    results.extend(rows_c)
                    total_in += tin
                    total_out += tout
                    total_reqs += treq

        if program_id:
            for row in results:
                if row.get("confidence", 0.0) < 0.70:
                    continue
                it = row.get("item")
                if not isinstance(it, dict):
                    continue
                addr = str(it.get("entry_point") or it.get("address") or "").strip()
                if not addr:
                    continue
                tag: dict[str, Any] = {"confidence": row["confidence"]}
                if "choice" in row and row["choice"] is not None:
                    tag["role"] = str(row["choice"])
                if "score" in row:
                    tag["score"] = row["score"]
                self.semantic_cache.put(program_id, addr, tag)

        if mode == "noul":
            results.sort(key=lambda r: (r["probability"], r["confidence"]), reverse=True)
        elif mode == "score":
            results.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        else:
            results.sort(key=lambda r: r["confidence"], reverse=True)

        return {
            "mode": mode,
            "evaluated": len(capped_items),
            "chunks_executed": len(chunks),
            "results": results[:top_k],
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }

    def patch_diff_triage(
        self,
        old_program_id: str,
        new_program_id: str,
        workspace: Any,
        *,
        program_locks: Any | None = None,
        focus: str | None = None,
        limit: int = 150,
    ) -> dict[str, Any]:
        """跨版本二进制补丁差异分诊：先快速确定性初筛，再单次前向 patch_diff_triage 预设精筛。"""

        self._require_client()
        if not old_program_id or not new_program_id:
            raise ToolInputError("patch_diff 必须同时提供 program_id 与 compare_program_id")
        if old_program_id == new_program_id:
            raise ToolInputError("program_id 与 compare_program_id 不能相同")
        eff_limit = max(1, min(int(limit), 333))

        scan_cap = 20_000
        old_fns = self._collect_functions(
            workspace, program_locks, old_program_id, contains=None, offset=0, limit=scan_cap
        )
        new_fns = self._collect_functions(
            workspace, program_locks, new_program_id, contains=None, offset=0, limit=scan_cap
        )

        # 用 CSR 微指纹为前 500 个函数补充 size / strings / imports 特征
        old_fp = build_csr_micro_fingerprints(workspace, old_program_id, old_fns, limit=500)
        if len(old_fns) > 500:
            old_fp.extend(old_fns[500:])
        new_fp = build_csr_micro_fingerprints(workspace, new_program_id, new_fns, limit=500)
        if len(new_fns) > 500:
            new_fp.extend(new_fns[500:])

        def _fn_key(fn: Mapping[str, Any]) -> str:
            name = str(fn.get("name") or "").strip()
            if name and not search_index.is_auto_hex_name(name):
                return f"sym:{name}"
            return f"addr:{fn.get('entry_point') or fn.get('address') or ''}"

        def _norm_hash(fn: Mapping[str, Any]) -> str:
            payload = {
                "signature": str(fn.get("signature") or ""),
                "size": int(fn.get("size", 0) or 0),
                "callers": int(fn.get("callers", 0) or 0),
                "callees": int(fn.get("callees", 0) or 0),
                "strings": list(fn.get("strings") or []),
                "imports": list(fn.get("imports") or []),
            }
            return hashlib.sha256(
                json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()[:16]

        old_map = {_fn_key(fn): fn for fn in old_fp}
        new_map = {_fn_key(fn): fn for fn in new_fp}

        diff_items: list[dict[str, Any]] = []
        added_count = 0
        removed_count = 0
        modified_count = 0

        for key, nfn in new_map.items():
            ofn = old_map.get(key)
            if ofn is None:
                added_count += 1
                diff_items.append(
                    {
                        "diff_kind": "added",
                        "name": nfn.get("name", ""),
                        "new_address": nfn.get("entry_point", ""),
                        "new_size": int(nfn.get("size", 0) or 0),
                        "new_strings": list(nfn.get("strings") or [])[:4],
                        "new_imports": list(nfn.get("imports") or [])[:4],
                        "_magnitude": 3
                        + len(nfn.get("strings") or [])
                        + len(nfn.get("imports") or []),
                    }
                )
            else:
                ohash = _norm_hash(ofn)
                nhash = _norm_hash(nfn)
                if ohash != nhash:
                    modified_count += 1
                    old_sz = int(ofn.get("size", 0) or 0)
                    new_sz = int(nfn.get("size", 0) or 0)
                    old_str = set(ofn.get("strings") or [])
                    new_str = set(nfn.get("strings") or [])
                    old_imp = set(ofn.get("imports") or [])
                    new_imp = set(nfn.get("imports") or [])
                    delta_sz = new_sz - old_sz
                    mag = (
                        abs(delta_sz) // 16
                        + len(new_str ^ old_str) * 3
                        + len(new_imp ^ old_imp) * 2
                        + (2 if ofn.get("signature") != nfn.get("signature") else 0)
                    )
                    diff_items.append(
                        {
                            "diff_kind": "modified",
                            "name": nfn.get("name", ""),
                            "old_address": ofn.get("entry_point", ""),
                            "new_address": nfn.get("entry_point", ""),
                            "size_delta": delta_sz,
                            "old_size": old_sz,
                            "new_size": new_sz,
                            "added_strings": sorted(new_str - old_str)[:4],
                            "added_imports": sorted(new_imp - old_imp)[:4],
                            "old_hash": ohash,
                            "new_hash": nhash,
                            "_magnitude": max(1, mag),
                        }
                    )

        for key, ofn in old_map.items():
            if key not in new_map:
                removed_count += 1
                diff_items.append(
                    {
                        "diff_kind": "removed",
                        "name": ofn.get("name", ""),
                        "old_address": ofn.get("entry_point", ""),
                        "old_size": int(ofn.get("size", 0) or 0),
                        "old_strings": list(ofn.get("strings") or [])[:4],
                        "_magnitude": 1 + len(ofn.get("strings") or []),
                    }
                )

        if not diff_items:
            return {
                "old_program_id": old_program_id,
                "new_program_id": new_program_id,
                "summary": {
                    "added_count": 0,
                    "removed_count": 0,
                    "modified_count": 0,
                    "evaluated": 0,
                },
                "high_signal": [],
                "all_changes": [],
                "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
            }

        diff_items.sort(key=lambda d: int(d.get("_magnitude", 0)), reverse=True)
        selected = [
            {k: v for k, v in item.items() if k != "_magnitude"}
            for item in diff_items[:eff_limit]
        ]

        evaluated = self.evaluate_batch(
            shared_context=(
                f"Cross-version binary patch diff between old={old_program_id} and new={new_program_id}."
            ),
            items=selected,
            preset="patch_diff_triage",
            focus=focus,
            top_k=len(selected),
        )
        rows = evaluated.get("results", [])
        high_signal = [
            r
            for r in rows
            if float(r.get("is_high_signal", 0.0)) >= 0.5
            or float(r.get("audit_priority", 0.0)) >= 3.5
            or r.get("change_nature")
            in {
                "security_vuln_fix",
                "crypto_protocol_change",
                "anti_tamper_hardening",
                "new_attack_surface",
            }
        ]
        return {
            "old_program_id": old_program_id,
            "new_program_id": new_program_id,
            "summary": {
                "added_count": added_count,
                "removed_count": removed_count,
                "modified_count": modified_count,
                "evaluated": len(selected),
                "high_signal_count": len(high_signal),
            },
            "high_signal": high_signal,
            "all_changes": rows,
            "usage": evaluated.get("usage", {"input_tokens": 0, "output_tokens": 0, "requests_made": 0}),
        }


def run_parallel_snippets(
    decompile_fn: Any,
    program_id: str,
    items: list[dict[str, Any]],
    *,
    max_targets: int = 20,
    max_workers: int | None = None,
    max_chars: int = 1500,
) -> dict[int, str]:
    targets: list[tuple[int, str]] = []
    for idx, item in enumerate(items):
        addr = item.get("function_address") or item.get("address") or item.get("entry_point")
        if isinstance(addr, str) and addr.strip():
            targets.append((idx, addr.strip()))
        if len(targets) >= max_targets:
            break
    if not targets:
        return {}

    if max_workers is None:
        from .hardware import current_hardware_profile

        resolved_workers = max(1, current_hardware_profile().triage_decompile_workers)
    else:
        resolved_workers = max(1, int(max_workers))

    def _one(pair: tuple[int, str]) -> tuple[int, str | None]:
        idx, addr = pair
        try:
            dec = decompile_fn(
                program_id=program_id,
                address=addr,
                timeout_seconds=15,
                max_chars=max(4000, max_chars * 2),
                resolve_objc=False,
            )
            if isinstance(dec, dict) and isinstance(dec.get("c"), str):
                cleaned = strip_decompile_boilerplate(dec["c"], max_chars=max_chars)
                if cleaned:
                    return idx, cleaned
                return idx, dec["c"].replace("\n", " ")[:max_chars]
        except Exception:
            return idx, None
        return idx, None

    snippets: dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=min(resolved_workers, len(targets))) as pool:
        for idx, text in pool.map(_one, targets):
            if text:
                snippets[idx] = text
    return snippets
