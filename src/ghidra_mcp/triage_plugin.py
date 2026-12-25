"""内置服务端 AI 分诊插件（基于 Gemini Decisions API，可选启用，支持代理与锁外执行）。"""

from __future__ import annotations

from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, suppress
from contextvars import ContextVar, copy_context
from dataclasses import dataclass
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any

import httpx

from . import search_index
from .audit_log import record_sidecar_audit
from .plugin_activity import PluginTaskHandle, get_plugin_activity_tracker
from .tools.navigation import ToolInputError
from .triage_presets import build_preset, get_preset_spec, list_presets, strip_decompile_boilerplate

_LOGGER = logging.getLogger(__name__)
_TRIAGE_ACTIVITY_SCOPED: ContextVar[bool] = ContextVar("ghidra_mcp_triage_activity_scoped", default=False)
DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
DEFAULT_DECISION_MODEL = "gemini-decision-1"
MAX_QUESTIONS_PER_REQUEST = 1000
_TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES, _CONNECT_TIMEOUT_SECONDS, _WRITE_TIMEOUT_SECONDS, _POOL_TIMEOUT_SECONDS = 2, 5.0, 10.0, 5.0
_MAX_RANK_CANDIDATES, _RANK_BATCH_SIZE, _MAX_FILTER_FINDINGS, _FILTER_BATCH_SIZE = 1000, 200, 500, 200
_MAX_BATCH_EVAL_ITEMS, _BATCH_CONCURRENT_CHUNKS, _BATCH_CHUNK_MAX_CHARS = 5_000, 4, 120_000
_RANK_RUBRIC: tuple[str, ...] = (
    "Irrelevant boilerplate, runtime stub, UI glue, or unrelated third-party code.",
    "Weak or indirect relation to the reverse-engineering goal.",
    "Moderately relevant helper, wrapper, or data model related to the goal.",
    "Strong candidate directly participating in the target or security mechanism.",
    "Primary entry point or core implementation of the exact reverse-engineering goal.",
)
_SAFE_QUESTION_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_INSTRUCTION_ALIASES = ("instructions", "question", "claim", "text", "hypothesis", "content", "prompt")
_EVIDENCE_SECTION_RE = re.compile(r"^===\s*([^=\n]+?)\s*===\s*$", re.MULTILINE)
_UNGATED_PROBABILITY_CAP = 0.25

def _build_httpx_timeout(eff_timeout: float) -> httpx.Timeout:
    c = max(0.1, float(eff_timeout))
    return httpx.Timeout(
        connect=min(_CONNECT_TIMEOUT_SECONDS, c), read=c,
        write=min(_WRITE_TIMEOUT_SECONDS, c), pool=min(_POOL_TIMEOUT_SECONDS, c),
    )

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

def _usage(input_tokens: int = 0, output_tokens: int = 0, requests_made: int = 0) -> dict[str, int]:
    return {"input_tokens": input_tokens, "output_tokens": output_tokens, "requests_made": requests_made}

def _safe_prob(ans: Any, key: str, default: float = 0.0) -> float:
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

def _score_val(ans: Any) -> float | None:
    if not isinstance(ans, Mapping):
        return None
    raw = ans.get("score")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return round(val + 1.0, 4) if math.isfinite(val) else None

_BUILTIN_MOBILE_SECURITY = Ruleset(
    name="mobile_security",
    description="Default high-signal binary triage checklist for iOS/Android reverse engineering and security review.",
    rules=tuple(MatrixRule(*row) for row in (
        ("anti_debug_active", "anti_tamper", "Does the binary evidence indicate active anti-debugging (such as ptrace PT_DENY_ATTACH, sysctl P_TRACED, getppid, or exception-port debugger checks)?"),
        ("jailbreak_or_root_detection", "anti_tamper", "Does the binary evidence indicate jailbreak or root detection (checking Cydia, Frida, Substrate, Magisk, su paths, or fork/sandbox escape probes)?"),
        ("frida_or_hook_detection", "anti_tamper", "Does the binary evidence indicate runtime instrumentation or hooking detection (Frida, gum-js-loop, cycript, inline hook checks, or dyld image scanning)?"),
        ("dynamic_code_loading", "execution", "Does the binary evidence indicate dynamic code loading or runtime reflection (dlopen, dlsym, DexClassLoader, NSClassFromString, or method swizzling)?"),
        ("custom_crypto_or_obfuscation", "crypto", "Does the binary evidence indicate custom cryptography, white-box crypto, request signing, or heavy string/control-flow obfuscation?"),
        ("weak_crypto_primitives", "crypto", "Does the binary evidence indicate weak or legacy cryptographic primitives (MD5, SHA1, RC4, DES, 3DES, or ECB mode) used outside benign checksums?"),
        ("hardcoded_secrets_or_keys", "credentials", "Does the binary evidence suggest hardcoded API keys, private keys, tokens, or embedded signing secrets?"),
        ("tls_pinning_or_custom_trust", "network", "Does the binary evidence indicate custom TLS certificate pinning or custom server trust evaluation logic?"),
        ("tls_verification_bypass", "network", "Does the binary evidence indicate potential TLS/SSL certificate verification bypass or insecure cleartext HTTP endpoints?"),
        ("custom_network_protocol", "network", "Does the binary evidence indicate a custom binary/RPC network protocol, WebSocket/QUIC framing, or non-standard C2-like transport?"),
        ("device_fingerprinting", "privacy", "Does the binary evidence indicate aggressive device fingerprinting (collecting IDFA/IDFV, keychain persistence across reinstalls, sysctl hardware IDs, or sensor/font enumeration)?"),
        ("sensitive_data_collection", "privacy", "Does the binary evidence indicate collection of sensitive user data such as contacts, location, clipboard, photos, microphone, or installed app lists?"),
        ("third_party_tracking_sdks", "privacy", "Does the binary evidence show embedded third-party analytics, ad attribution, or telemetry SDKs?"),
        ("payment_or_iap_logic", "business_logic", "Does the binary evidence contain in-app purchase, StoreKit, receipt validation, wallet, or payment processing logic?"),
        ("auth_or_session_management", "business_logic", "Does the binary evidence contain authentication, OAuth/JWT token handling, biometric auth (LocalAuthentication/Keychain), or session refresh logic?"),
        ("native_bridge_or_js_interface", "attack_surface", "Does the binary evidence expose WebView JavaScript bridges, custom URL scheme handlers, or universal link deep-link routers?"),
        ("sql_or_local_storage", "storage", "Does the binary evidence use SQLite/CoreData/Realm/MMKV or custom encrypted local storage for sensitive state?"),
        ("memory_corruption_primitives", "attack_surface", "Does the binary evidence import or use unsafe C memory/string primitives (strcpy, sprintf, gets, memcpy patterns) or custom native parsers?"),
        ("binary_packing_or_encryption", "anti_tamper", "Does the binary header or metadata indicate FairPlay encryption, packed sections, or anti-dump protections?"),
        ("debug_or_internal_backdoors", "attack_surface", "Does the binary evidence suggest leftover debug menus, test endpoints, staging servers, or feature-flag override backdoors?"),
    )),
)
_BUILTIN_RULESETS: dict[str, Ruleset] = {_BUILTIN_MOBILE_SECURITY.name: _BUILTIN_MOBILE_SECURITY}
_RULE_EVIDENCE_GATES: dict[str, tuple[tuple[str, ...], re.Pattern[str]]] = {
    rule_id: (cats, re.compile(pat, re.IGNORECASE))
    for rule_id, (cats, pat) in {
        "anti_debug_active": (("anti_debug",), r"ptrace|pt_deny_attach|p_traced|sysctl|getppid|task_get_exception_ports|tracerpid|prctl|amibeingdebugged|debugserver"),
        "jailbreak_or_root_detection": (("environment_detection",), r"cydia|substrate|substitute|libhooker|magisk|supersu|jailbreak|/bin/bash|/usr/sbin/sshd|/etc/apt|/sbin/su|/system/xbin/su|sileo|zebra|checkra1n|unc0ver|dopamine|palera1n|rootbeer|ro\.debuggable|test-keys"),
        "frida_or_hook_detection": (("environment_detection",), r"frida|gum-js-loop|gmain|linjector|cycript|mshook|substrate|dobby|fishhook|dyld_image|_dyld_get_image_name|xposed|lsposed|edxposed|inline.?hook|27042"),
        "dynamic_code_loading": (("dynamic_loading",), r"\bdlopen\b|\bdlsym\b|dexclassloader|pathclassloader|inmemorydexclassloader|nsclassfromstring|nsselectorfromstring|method_exchangeimplementations|class_replacemethod|objc_getclass|loadlibrary"),
        "custom_crypto_or_obfuscation": (("crypto_constants", "weak_crypto"), r"\baes\b|chacha|salsa|\brsa\b|ecdsa|ecdh|hmac|sha256|sha512|pbkdf|hkdf|cipher|encrypt|decrypt|cccrypt|evp_|seckey|whitebox|obfuscat|sign_request|x-sign"),
        "weak_crypto_primitives": (("weak_crypto", "crypto_constants"), r"\bmd5\b|cc_md5|\bsha1\b|cc_sha1|\brc4\b|\bdes\b|3des|des3|\becb\b|aes/ecb|kccoptionalecbmode"),
        "hardcoded_secrets_or_keys": (("secrets",), r"begin (?:rsa |ec |openssh )?private key|akia[0-9a-z]{16}|aiza[0-9a-z_-]{20}|sk_live_|ghp_|xox[baprs]-|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|password\s*=|passwd|eyj[a-z0-9_-]{10,}\."),
        "tls_pinning_or_custom_trust": (("tls_trust",), r"sectrust|ssl_ctx|x509|certificat|pinning|pinned|nsurlsession|urlsession|afsecuritypolicy|trustkit|okhttp|certificatepinner|trustmanager|servertrust|didreceivechallenge|sslcontext|boringssl|cfnetwork|\btls\b"),
        "tls_verification_bypass": (("tls_trust", "network_endpoints"), r"sectrust|ssl_ctx|ssl_verify|x509|trustmanager|hostnameverifier|nsallowsarbitraryloads|allowinvalidcertificates|validatesdomainname|didreceivechallenge|http://|cleartext|nsurlsession|cfnetwork|boringssl|openssl|\btls\b|\bssl\b"),
        "custom_network_protocol": (("network_endpoints",), r"\bsocket\b|sendto|recvfrom|cfstream|nw_connection|websocket|ws://|wss://|quic|grpc|protobuf|http://|https://|nsurlsession|cfnetwork|curl_|okhttp|retrofit"),
        "payment_or_iap_logic": ((), r"storekit|skpayment|skproduct|appstorereceipt|inappbilling|billingclient|\biap\b|purchase|receipt|alipay|wechatpay|wxpay|stripe|applepay|pkpayment|wallet|checkout"),
        "auth_or_session_management": (("secrets",), r"oauth|\bjwt\b|lacontext|localauthentication|secitem|keychain|biometric|touchid|faceid|refresh_token|access_token|session_token|bearer|login|signin|authenticate|credential|keystore"),
        "native_bridge_or_js_interface": (("unsafe_api",), r"wkwebview|uiwebview|wkscriptmessage|javascriptinterface|addjavascriptinterface|evaluatejavascript|jsbridge|openurl|universal.?link|applink|url.?scheme|deeplink|webkit"),
        "sql_or_local_storage": ((), r"sqlite|sqlcipher|coredata|nsmanagedobject|realm|mmkv|leveldb|rocksdb|sharedpreferences|nsuserdefaults|roomdatabase|fmdb|keychain"),
        "memory_corruption_primitives": (("unsafe_api",), r"\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bvsprintf\b|\bgets\b|\bscanf\b|\bsscanf\b|\bmemcpy\b|\bmemmove\b|\balloca\b|\bstrncpy\b"),
    }.items()
}

def _parse_evidence_sections(evidence: str) -> tuple[dict[str, int], str]:
    matches = list(_EVIDENCE_SECTION_RE.finditer(evidence))
    if not matches:
        return {}, evidence
    scan_counts: dict[str, int] = {}
    non_scan: list[str] = []
    for idx, match in enumerate(matches):
        body = evidence[match.end() : matches[idx + 1].start() if idx + 1 < len(matches) else len(evidence)].strip()
        if match.group(1).strip().lower() != "security_scan":
            non_scan.append(body)
            continue
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            continue
        if not isinstance(parsed, Mapping):
            continue
        if isinstance(summary := parsed.get("summary"), Mapping) and isinstance(by_cat := summary.get("by_category"), Mapping):
            for cat, cnt in by_cat.items():
                if isinstance(cnt, int) and cnt > 0:
                    scan_counts[str(cat)] = max(scan_counts.get(str(cat), 0), cnt)
        if isinstance(findings := parsed.get("findings"), list):
            for item in findings:
                if isinstance(item, Mapping) and (cat := item.get("category")):
                    scan_counts[str(cat)] = scan_counts.get(str(cat), 0) + 1
    return scan_counts, "\n".join(non_scan)

def _rule_has_raw_evidence(rule_id: str, scan_counts: Mapping[str, int], non_scan_text: str) -> bool:
    if (gate := _RULE_EVIDENCE_GATES.get(rule_id)) is None:
        return True
    return any(scan_counts.get(c, 0) > 0 for c in gate[0]) or bool(gate[1].search(non_scan_text))

def _env_str(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()

def _env_bool(name: str, default: bool) -> bool:
    raw = _env_str(name)
    return default if not raw else raw.lower() not in {"0", "false", "no", "off"}

def _env_float(name: str, default: float) -> float:
    try:
        return val if (val := float(_env_str(name))) > 0 else default
    except ValueError:
        return default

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
        api_key = _env_str("GHIDRA_MCP_TRIAGE_API_KEY") or _env_str("GEMINI_API_KEY")
        rules_raw = _env_str("GHIDRA_MCP_TRIAGE_RULES_DIR")
        return cls(
            enabled=_env_bool("GHIDRA_MCP_TRIAGE_ENABLED", bool(api_key)) and bool(api_key),
            api_key=api_key,
            decisions_url=_env_str("GHIDRA_MCP_TRIAGE_DECISIONS_URL", DEFAULT_DECISIONS_URL),
            model=_env_str("GHIDRA_MCP_TRIAGE_MODEL", DEFAULT_DECISION_MODEL),
            proxy=_env_str("GHIDRA_MCP_TRIAGE_PROXY") or None,
            timeout_seconds=_env_float("GHIDRA_MCP_TRIAGE_TIMEOUT_SECONDS", 45.0),
            auto_security_scan=_env_bool("GHIDRA_MCP_TRIAGE_AUTO_SECURITY_SCAN", True),
            rules_dir=Path(rules_raw).expanduser() if rules_raw else None,
        )

def _is_non_str_seq(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes))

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

def _normalize_questions(raw_questions: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    normalized: dict[str, dict[str, Any]] = {}
    key_map: dict[str, str] = {}
    used: set[str] = set()
    for idx, (orig_key, spec) in enumerate(raw_questions.items()):
        orig = str(orig_key)
        api_key = orig if _SAFE_QUESTION_KEY_RE.match(orig) and orig not in used else f"q_{idx}"
        while api_key in used:
            api_key += "_x"
        used.add(api_key)
        key_map[api_key] = orig
        if isinstance(spec, str):
            if not (text := spec.strip()):
                raise ToolInputError("questions 中的问题文本不能为空")
            normalized[api_key] = make_noul_question(text)
            continue
        if not isinstance(spec, Mapping):
            raise ToolInputError("questions 中每项必须是对象或字符串")
        instructions = next((v.strip() for a in _INSTRUCTION_ALIASES if isinstance(v := spec.get(a), str) and v.strip()), orig.strip())
        if not instructions:
            raise ToolInputError("questions 中每项必须包含非空 instructions")
        choices_v, rubric_v, criteria_v = spec.get("choices"), spec.get("rubric"), spec.get("criteria")
        raw_type = str(spec.get("type") or "").strip().lower() or (
            "choice" if isinstance(choices_v, Mapping) or isinstance(criteria_v, Mapping)
            else ("score" if _is_non_str_seq(rubric_v) or _is_non_str_seq(criteria_v) else "noul")
        )
        if raw_type == "noul":
            normalized[api_key] = make_noul_question(instructions)
        elif raw_type == "choice":
            crit = criteria_v if isinstance(criteria_v, Mapping) else choices_v
            if not isinstance(crit, Mapping):
                raise ToolInputError("choice 类型问题必须提供 criteria 或 choices 映射")
            normalized[api_key] = make_choice_question(instructions, crit)
        elif raw_type == "score":
            crit = criteria_v if isinstance(criteria_v, Sequence) else rubric_v
            normalized[api_key] = make_score_question(instructions, _RANK_RUBRIC if crit is None or isinstance(crit, (str, bytes)) else crit)
        else:
            raise ToolInputError("questions 中 type 必须是 noul、choice 或 score")
    return normalized, key_map

def _sum_input_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    for key in ("total_input_tokens", "input_tokens"):
        if isinstance(val := usage.get(key), (int, float)):
            return int(val)
    by_mod = usage.get("input_tokens_by_modality")
    if isinstance(by_mod, Mapping):
        return sum(int(v) for v in by_mod.values() if isinstance(v, (int, float)))
    if isinstance(by_mod, list):
        return sum(int(i["tokens"]) for i in by_mod if isinstance(i, Mapping) and isinstance(i.get("tokens"), (int, float)))
    return 0

def _sum_output_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    return next((int(v) for k in ("total_output_tokens", "output_tokens") if isinstance(v := usage.get(k), (int, float))), 0)

@contextmanager
def _triage_activity(action: str, *, target: str = "", worker: str = "") -> Iterator[PluginTaskHandle | None]:
    if _TRIAGE_ACTIVITY_SCOPED.get():
        yield None
        return
    token = _TRIAGE_ACTIVITY_SCOPED.set(True)
    try:
        with get_plugin_activity_tracker().track("triage", action, target=target, worker=worker) as handle:
            yield handle
    finally:
        _TRIAGE_ACTIVITY_SCOPED.reset(token)

class DecisionClient:
    """同步 HTTP 客户端，支持显式 proxy 与环境代理，供服务端线程池安全调用。"""

    def __init__(
        self, *, api_key: str, decisions_url: str = DEFAULT_DECISIONS_URL, model: str = DEFAULT_DECISION_MODEL,
        proxy: str | None = None, timeout_seconds: float = 45.0, http_client: httpx.Client | None = None,
    ) -> None:
        self.api_key, self.decisions_url, self.model = api_key, decisions_url, model
        self.proxy, self.timeout_seconds, self._owns_client = proxy, timeout_seconds, http_client is None
        self._client = http_client if http_client is not None else httpx.Client(
            timeout=_build_httpx_timeout(timeout_seconds), trust_env=True, **({"proxy": proxy} if proxy else {}),
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def evaluate(
        self, shared_input: str | list[dict[str, Any]], questions: Mapping[str, dict[str, Any]],
        *, timeout_seconds: float | None = None, max_retries: int | None = None,
    ) -> DecisionResult:
        if not questions:
            return DecisionResult(answers={}, input_tokens=0, output_tokens=0, requests_made=0)
        with _triage_activity("decisions_evaluate", target=f"{len(questions)} questions", worker=self.model) as handle:
            items = list(questions.items())
            chunks = [dict(items[i : i + MAX_QUESTIONS_PER_REQUEST]) for i in range(0, len(items), MAX_QUESTIONS_PER_REQUEST)]
            merged: dict[str, dict[str, Any]] = {}
            total_in = total_out = 0
            for chunk in chunks:
                payload = self._post_chunk(shared_input, chunk, timeout_seconds=timeout_seconds, max_retries=max_retries)
                if not isinstance(answers := payload.get("answers"), dict):
                    raise DecisionAPIError("Decisions API 响应缺少 answers 对象")
                merged.update(answers)
                usage = payload.get("usage")
                total_in, total_out = total_in + _sum_input_tokens(usage), total_out + _sum_output_tokens(usage)
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(merged)} answers" + (f" · {total_in} in_tok" if total_in > 0 else ""))
            return DecisionResult(answers=merged, input_tokens=total_in, output_tokens=total_out, requests_made=len(chunks))

    def _post_chunk(
        self, shared_input: str | list[dict[str, Any]], questions: dict[str, dict[str, Any]],
        *, timeout_seconds: float | None = None, max_retries: int | None = None,
    ) -> dict[str, Any]:
        body = {"model": self.model, "input": shared_input, "questions": questions}
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        eff_timeout = self.timeout_seconds if timeout_seconds is None else max(0.1, float(timeout_seconds))
        req_timeout, eff_retries = _build_httpx_timeout(eff_timeout), (_MAX_RETRIES if max_retries is None else max(1, int(max_retries)))
        deadline, wall_start, last_error = time.monotonic() + eff_timeout, time.time(), None
        for attempt in range(eff_retries):
            try:
                response = self._client.post(self.decisions_url, headers=headers, json=body, timeout=req_timeout)
            except (httpx.ConnectTimeout, httpx.ConnectError, httpx.ProxyError) as exc:
                raise DecisionAPIError(f"Decisions API proxy/connect 失败或超时（{type(exc).__name__}，请检查代理或网络连通性）") from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt + 1 < eff_retries and (rem := deadline - time.monotonic()) > 0.5:
                    time.sleep(min(0.25 * (2**attempt), rem * 0.25))
                    continue
                raise DecisionAPIError(f"Decisions API 网络错误：{type(exc).__name__}") from exc
            if response.status_code in _TRANSIENT_STATUS_CODES:
                last_error = DecisionAPIError(f"Decisions API 返回瞬态 HTTP {response.status_code}")
                if attempt + 1 < eff_retries and (rem := deadline - time.monotonic()) > 0.5:
                    time.sleep(min(0.25 * (2**attempt), rem * 0.25))
                    continue
                raise last_error
            if response.status_code >= 400:
                raise DecisionAPIError(f"Decisions API 返回 HTTP {response.status_code}: {response.text[:300]}")
            try:
                data = response.json()
            except ValueError as exc:
                raise DecisionAPIError("Decisions API 返回非 JSON 响应") from exc
            record_sidecar_audit(
                engine="triage", target=self.model, operation="decisions_evaluate", started_at=wall_start,
                ended_at=time.time(), request_payload=body, response_payload=data, status="ok", http_status=response.status_code,
            )
            if not isinstance(data, dict):
                raise DecisionAPIError("Decisions API 响应顶层必须是 JSON 对象")
            return data
        raise DecisionAPIError(f"Decisions API 调用失败：{last_error}")

def _parse_rules_list(
    raw_rules: Sequence[Any], *, default_category: str, auto_id_prefix: str | None = None, label: str = "规则集"
) -> tuple[MatrixRule, ...]:
    rules: list[MatrixRule] = []
    seen: set[str] = set()
    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise ToolInputError(f"{label}中存在非对象规则项")
        rule_id = str(entry.get("id", f"{auto_id_prefix}_{idx + 1}" if auto_id_prefix else "")).strip()
        category = str(entry.get("category", default_category)).strip() or default_category
        instructions = str(entry.get("instructions", "")).strip()
        if not rule_id or not instructions:
            raise ToolInputError(f"{label}中每条规则必须包含非空 id 和 instructions")
        if rule_id in seen:
            raise ToolInputError(f"{label}中存在重复规则 id")
        seen.add(rule_id)
        rules.append(MatrixRule(id=rule_id, category=category, instructions=instructions))
    return tuple(rules)

def _parse_ruleset_dict(raw: Any, fallback_name: str) -> Ruleset:
    if not isinstance(raw, dict):
        raise ToolInputError("规则文件顶层必须是对象")
    if not isinstance(raw_rules := raw.get("rules"), list) or not raw_rules:
        raise ToolInputError("规则集必须包含非空 rules 列表")
    return Ruleset(
        name=str(raw.get("name") or fallback_name).strip(),
        description=str(raw.get("description") or "").strip(),
        rules=_parse_rules_list(raw_rules, default_category="general"),
    )

def list_rulesets(extra_dir: Path | None = None) -> dict[str, Ruleset | Path]:
    found: dict[str, Ruleset | Path] = dict(_BUILTIN_RULESETS)
    if extra_dir is not None and extra_dir.is_dir():
        for ext in ("*.json", "*.yaml", "*.yml"):
            for file in sorted(extra_dir.glob(ext)):
                found[file.stem] = file
    return found

def load_ruleset(name: str, *, extra_dir: Path | None = None) -> Ruleset:
    if (entry := list_rulesets(extra_dir).get(name)) is None:
        raise ToolInputError("未知规则集名称，默认可用 mobile_security")
    if isinstance(entry, Ruleset):
        return entry
    text = entry.read_text(encoding="utf-8")
    if entry.suffix == ".json":
        return _parse_ruleset_dict(json.loads(text), entry.stem)
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ToolInputError("当前环境未安装 PyYAML，外部规则集请使用 JSON 格式") from exc
    return _parse_ruleset_dict(yaml.safe_load(text), entry.stem)

def parse_inline_rules(items: list[dict[str, Any]]) -> tuple[MatrixRule, ...]:
    return _parse_rules_list(items, default_category="custom", auto_id_prefix="custom", label="custom_rules")

def _flatten_security_scan(scan: Any, *, max_items: int) -> list[dict[str, Any]]:
    if not isinstance(scan, dict):
        return []
    buckets = scan.get("findings")
    if isinstance(buckets, list):
        return [dict(item) if isinstance(item, dict) else {"detail": str(item)} for item in buckets[:max_items]]
    findings: list[dict[str, Any]] = []
    if isinstance(buckets, dict):
        for category, items in buckets.items():
            for item in (items if isinstance(items, list) else ()):
                if len(findings) >= max_items:
                    return findings
                entry = dict(item) if isinstance(item, dict) else {"detail": str(item)}
                entry.setdefault("category", str(category))
                findings.append(entry)
    return findings

class ProgramSemanticCache:
    """线程安全的进程内按 program_id LRU 语义标签缓存。"""

    _FIELDS = ("domain", "role", "owner", "is_noise", "suggested_name", "confidence")

    def __init__(self, *, max_programs: int = 32, max_entries_per_program: int = 4096) -> None:
        self._lock, self._max_programs, self._max_entries = threading.RLock(), max(1, int(max_programs)), max(16, int(max_entries_per_program))
        self._store: OrderedDict[str, OrderedDict[str, dict[str, Any]]] = OrderedDict()

    @classmethod
    def _normalize_label(cls, raw: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for field in cls._FIELDS:
            if (val := raw.get(field)) is None:
                continue
            if field == "confidence":
                if not isinstance(val, bool):
                    with suppress(TypeError, ValueError):
                        if math.isfinite(fval := float(val)):
                            out[field] = round(fval, 4)
            else:
                out[field] = bool(val) if field == "is_noise" else str(val)
        return out

    def put(self, program_id: str, key: str, label: Mapping[str, Any]) -> None:
        norm_key = str(key or "").strip()
        if not program_id or not norm_key or not (cleaned := self._normalize_label(label)):
            return
        with self._lock:
            if (bucket := self._store.get(program_id)) is None:
                while len(self._store) >= self._max_programs:
                    self._store.popitem(last=False)
                bucket = self._store[program_id] = OrderedDict()
            else:
                self._store.move_to_end(program_id)
            if (existing := bucket.get(norm_key)) is not None:
                overwrite = float(cleaned.get("confidence", 0.0)) >= float(existing.get("confidence", 0.0))
                bucket[norm_key] = {**existing, **{k: v for k, v in cleaned.items() if k not in existing or overwrite}}
                bucket.move_to_end(norm_key)
            else:
                while len(bucket) >= self._max_entries:
                    bucket.popitem(last=False)
                bucket[norm_key] = cleaned

    def get(self, program_id: str, key: str) -> dict[str, Any] | None:
        norm_key = str(key or "").strip()
        if not program_id or not norm_key:
            return None
        with self._lock:
            if (bucket := self._store.get(program_id)) is None or (val := bucket.get(norm_key)) is None:
                return None
            bucket.move_to_end(norm_key)
            self._store.move_to_end(program_id)
            return dict(val)

    def stats(self, program_id: str) -> dict[str, int]:
        with self._lock:
            return {"cached_labels": len(self._store[program_id]) if program_id in self._store else 0}

    def clear_program(self, program_id: str) -> None:
        with self._lock:
            self._store.pop(program_id, None)

class FastEnricherCircuitBreaker:
    """自动增强钩子专用断路器：默认 4.5s 超时，连续 2 次失败熔断 60s，到期进入 half-open 试探。"""

    def __init__(self, *, timeout_seconds: float = 4.5, failure_threshold: int = 2, cooldown_seconds: float = 60.0) -> None:
        self.timeout_seconds = max(0.2, float(timeout_seconds))
        self.failure_threshold, self.cooldown_seconds = max(1, int(failure_threshold)), max(1.0, float(cooldown_seconds))
        self._lock, self._state, self._consecutive_failures, self._opened_at = threading.Lock(), "closed", 0, 0.0

    def _refresh_locked(self, now: float | None = None) -> float:
        if self._state != "open":
            return 0.0
        elapsed = (time.monotonic() if now is None else now) - self._opened_at
        if elapsed >= self.cooldown_seconds:
            self._state = "half_open"
            return 0.0
        return round(self.cooldown_seconds - elapsed, 2)

    @property
    def state(self) -> str:
        with self._lock:
            self._refresh_locked()
            return self._state

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures, self._state, self._opened_at = 0, "closed", 0.0

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "half_open" or self._consecutive_failures >= self.failure_threshold:
                self._state, self._opened_at = "open", time.monotonic()

    def status(self) -> dict[str, Any]:
        with self._lock:
            remaining = self._refresh_locked()
            return {
                "state": self._state, "consecutive_failures": self._consecutive_failures,
                "timeout_seconds": self.timeout_seconds, "cooldown_remaining_seconds": remaining,
            }

def _parse_hex_addr(raw: Any) -> int | None:
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if not isinstance(raw, str) or not (text := raw.strip()):
        return None
    text = text.rsplit(":", 1)[-1].strip() if ":" in text else text
    try:
        return int(text[2:] if text.lower().startswith("0x") else text, 16)
    except ValueError:
        return None

def _resolve_xref_cache_path(workspace: Any, program_id: str) -> Path | None:
    for attr, suffix in (("xref_cache_path", None), ("search_index_path", ".mcp_index.sqlite3"), ("memory_mirror_path", ".mcp_mem.bin")):
        if not callable(fn := getattr(workspace, attr, None)):
            continue
        with suppress(Exception):
            if (path := fn(program_id)) is None:
                continue
            if suffix is None:
                return Path(path)
            text = str(path)
            return Path(text.removesuffix(suffix) + ".mcp_xrefs.bin") if text.endswith(suffix) else Path(path).with_suffix(".mcp_xrefs.bin")
    return None

def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection | None:
    with suppress(Exception):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        conn.execute("PRAGMA query_only=ON")
        return conn
    return None

def _load_sqlite_addr_tables(
    db_path: Path, target_addrs: set[int], *, has_functions: bool, has_symbols: bool, has_strings: bool
) -> tuple[dict[int, str], dict[int, str]]:
    str_by_addr, sym_by_addr = {}, {}
    if not target_addrs or (conn := _open_ro_sqlite(db_path)) is None:
        return str_by_addr, sym_by_addr
    try:
        variants = {v: a for a in target_addrs for h in (f"{a:x}",) for v in (h, f"0x{h}", f"{a:08x}", f"{a:016x}")}
        vlist = list(variants)
        for enabled, table, addr_col, val_col, dest in (
            (has_strings, "strings", "address", "value", str_by_addr),
            (has_functions, "functions", "entry_point", "name", sym_by_addr),
            (has_symbols, "symbols", "address", "name", sym_by_addr),
        ):
            for start in range(0, len(vlist) if enabled else 0, 400):
                chunk = vlist[start : start + 400]
                try:
                    rows = conn.execute(
                        f"SELECT {addr_col}, {val_col} FROM {table} WHERE {addr_col} IN ({','.join('?' for _ in chunk)})", chunk
                    ).fetchall()
                except Exception:
                    break
                for raw_a, val in rows:
                    parsed = variants.get(str(raw_a))
                    if (parsed := _parse_hex_addr(raw_a) if parsed is None else parsed) is not None and parsed not in dest and val:
                        dest[parsed] = str(val)
    finally:
        with suppress(Exception):
            conn.close()
    return str_by_addr, sym_by_addr

def _collect_outgoing_edges_for_function(cache: Any, entry_int: int, size: int, *, max_edges: int = 64) -> list[Any]:
    fk, fr, fe = getattr(cache, "_from_keys", None), getattr(cache, "_from_rowptr", None), getattr(cache, "_from_edges", None)
    if size > 0 and fk is not None and fr is not None and fe is not None and len(fk) > 0:
        from . import xref_cache as _xc
        end_int, pos, n_from, collected = entry_int + min(size, 65_536), bisect_left(fk, entry_int), len(fk), []
        while pos < n_from and int(fk[pos]) < end_int and len(collected) < max_edges:
            src = int(fk[pos])
            for edge_pos in range(int(fr[pos]), int(fr[pos + 1])):
                packed = int(fe[edge_pos])
                collected.append(_xc.XrefEdge(from_addr=src, to_addr=packed & _xc.ADDR_MASK, kind=(packed >> 56) & 0xFF))
                if len(collected) >= max_edges:
                    break
            pos += 1
        return collected
    with suppress(Exception):
        return list(cache.query_from(entry_int, limit=max_edges))
    return []

def build_csr_micro_fingerprints(
    workspace: Any, program_id: str, functions: Sequence[Mapping[str, Any]], *, limit: int = 250
) -> list[dict[str, Any]]:
    """无反编译零锁构建 CSR 微指纹，为函数补齐 size/callers/callees/strings/imports。"""
    capped = [dict(fn) for fn in list(functions)[: max(0, int(limit))] if isinstance(fn, Mapping)]
    if not capped:
        return []
    from . import xref_cache
    xref_path = _resolve_xref_cache_path(workspace, program_id)
    cache = xref_cache.open_existing_xref_cache(xref_path) if xref_path is not None else None
    fn_db, sym_db, str_db = (search_index.existing_ready_index(workspace, program_id, domain=d) for d in ("functions", "symbols", "strings"))
    db_path = fn_db or sym_db or str_db
    parsed_entries = [_parse_hex_addr(fn.get("entry_point") or fn.get("address")) for fn in capped]
    sv = sorted({a for a in parsed_entries if a is not None})
    next_addr = {sv[i]: d for i in range(len(sv) - 1) if 4 <= (d := sv[i + 1] - sv[i]) <= 65_536}
    try:
        raw_per_fn, lookup_addrs = [], set()
        for fn, entry_int in zip(capped, parsed_entries, strict=False):
            size = 0
            if (explicit := fn.get("size") or fn.get("body_size")) is not None:
                with suppress(TypeError, ValueError):
                    size = int(explicit)
            if size <= 0 and entry_int is not None:
                size = next_addr.get(entry_int, 0)
            in_edges, out_edges = [], []
            if cache is not None and entry_int is not None:
                with suppress(Exception):
                    in_edges = list(cache.query_to(entry_int, limit=32))
                out_edges = _collect_outgoing_edges_for_function(cache, entry_int, size, max_edges=64)
                lookup_addrs.update(int(e.to_addr) for e in out_edges)
                lookup_addrs.update(int(e.from_addr) for e in in_edges[:8])
            raw_per_fn.append((size, in_edges, out_edges))
        str_by_addr, sym_by_addr = (
            _load_sqlite_addr_tables(db_path, lookup_addrs, has_functions=fn_db is not None, has_symbols=sym_db is not None, has_strings=str_db is not None)
            if db_path is not None and lookup_addrs else ({}, {})
        )
        enriched: list[dict[str, Any]] = []
        for fn, (size, in_edges, out_edges) in zip(capped, raw_per_fn, strict=False):
            callees, ref_s, ref_i, seen_s, seen_i = set(), [], [], set(), set()
            for e in out_edges:
                dst = int(e.to_addr)
                if int(e.kind) == xref_cache.KIND_CALL:
                    callees.add(dst)
                if (sv_s := str_by_addr.get(dst)) and sv_s not in seen_s and len(ref_s) < 4:
                    seen_s.add(sv_s)
                    ref_s.append(sv_s[:80])
                if (sym := sym_by_addr.get(dst)) and not search_index.is_auto_hex_name(sym) and sym not in seen_i and len(ref_i) < 4:
                    seen_i.add(sym)
                    ref_i.append(sym[:80])
            item = {**fn, "callers": len({int(e.from_addr) for e in in_edges}), "callees": len(callees)}
            if size > 0:
                item["size"] = size
            if ref_s:
                item["strings"] = ref_s
            if ref_i:
                item["imports"] = ref_i
            enriched.append(item)
        return enriched
    finally:
        if cache is not None:
            with suppress(Exception):
                cache.close()

def _pack_item_chunks(
    items: Sequence[dict[str, Any]], *, max_items_per_chunk: int, max_chars_per_chunk: int = _BATCH_CHUNK_MAX_CHARS
) -> list[tuple[int, list[tuple[dict[str, Any], str]]]]:
    chunks: list[tuple[int, list[tuple[dict[str, Any], str]]]] = []
    start, total, limit = 0, len(items), max(1, max_items_per_chunk)
    while start < total:
        batch: list[tuple[dict[str, Any], str]] = []
        chars, idx = 0, start
        while idx < total and len(batch) < limit:
            rendered = json.dumps(items[idx], ensure_ascii=False)[:2000]
            rendered_len = len(rendered) + 16
            if batch and chars + rendered_len > max_chars_per_chunk:
                break
            batch.append((items[idx], rendered))
            chars, idx = chars + rendered_len, idx + 1
        chunks.append((start, batch))
        start = idx
    return chunks

def _format_chunk_lines(
    batch: Sequence[tuple[dict[str, Any], str] | dict[str, Any]], start_i: int, header: str, *, shared_context: str | None = None, focus: str | None = None
) -> list[str]:
    lines: list[str] = []
    if shared_context and shared_context.strip():
        lines.extend((shared_context.strip()[:12_000], ""))
    if focus and focus.strip():
        lines.extend((f"Focus: {focus.strip()}", ""))
    lines.append(header)
    for i, entry in enumerate(batch):
        rendered = entry[1] if isinstance(entry, tuple) else json.dumps(entry, ensure_ascii=False)[:2000]
        lines.append(f"[{start_i + i}] {rendered}")
    return lines

class TriagePlugin:
    """进程内服务端 AI 分诊插件，直接复用 ProgramWorkspace 且严格在锁外调用外部 API。"""

    def __init__(self, config: TriagePluginConfig, *, client: DecisionClient | None = None) -> None:
        self.config = config
        self._matrix_lock = threading.RLock()
        self._matrix_cache: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.semantic_cache, self.circuit_breaker = ProgramSemanticCache(), FastEnricherCircuitBreaker()
        self._client = client or (
            DecisionClient(
                api_key=config.api_key, decisions_url=config.decisions_url, model=config.model,
                proxy=config.proxy, timeout_seconds=config.timeout_seconds,
            ) if config.enabled else None
        )

    @property
    def enabled(self) -> bool:
        return self.config.enabled and self._client is not None

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    def clear_program(self, program_id: str) -> None:
        self.semantic_cache.clear_program(program_id)
        with self._matrix_lock:
            for key in [k for k in self._matrix_cache if k[0] == program_id]:
                self._matrix_cache.pop(key, None)

    @contextmanager
    def _track_activity(self, action: str, *, target: str = "") -> Iterator[PluginTaskHandle | None]:
        with _triage_activity(action, target=target, worker=self.config.model) as handle:
            yield handle

    def evaluate_fast(
        self, shared_input: str | list[dict[str, Any]], questions: Mapping[str, dict[str, Any]], *, timeout_seconds: float | None = None
    ) -> DecisionResult | None:
        if not self.enabled or self._client is None or not questions or not self.circuit_breaker.allow_request():
            return None
        eff_timeout = self.circuit_breaker.timeout_seconds if timeout_seconds is None else max(0.2, float(timeout_seconds))
        with self._track_activity("evaluate_fast", target=f"{len(questions)} questions") as handle:
            try:
                res = self._client.evaluate(shared_input, questions, timeout_seconds=eff_timeout, max_retries=1)
            except Exception as exc:
                self.circuit_breaker.record_failure()
                _LOGGER.debug("fast triage enricher 调用失败已计入断路器：%s", exc)
                if handle is not None:
                    handle.set_outcome(status="error", error=f"{type(exc).__name__}: {exc}")
                return None
            self.circuit_breaker.record_success()
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(res.answers)} answers" + (f" · {res.input_tokens} in_tok" if res.input_tokens > 0 else ""))
            return res

    def status_summary(self) -> dict[str, object]:
        env_proxy = any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"))
        return {
            "enabled": self.enabled, "auto_security_scan": self.config.auto_security_scan if self.enabled else False,
            "model": self.config.model if self.enabled else None, "proxy_configured": bool(self.config.proxy) or env_proxy,
            "rulesets": sorted(list_rulesets(self.config.rules_dir)), "presets": sorted(list_presets()),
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
        return (
            f"{base}\n本服务已启用内置 AI 逆向协处理器（model={self.config.model}，单次前向 0 output tokens 并行评估），仅在两个高价值场景触发：\n"
            "1) 超大/截断函数反编译大纲：`decompile(..., focus=...)` 仅当伪代码 >= 16KB 或被截断时自动分块导航，中小函数 0ms 直返；\n"
            "2) 批量语义筛选/分类：`triage(action='filter'|'classify'|'evaluate')` 或在 `ghidra_exec` 沙箱直接调 "
            "`triage.filter(goal, program_id=pid, addresses=addrs[:50])` / `triage.classify(choices, ...)`。"
        )

    def cached_matrix_summary(self, program_id: str, ruleset: str = "mobile_security") -> list[str] | None:
        gen = search_index.get_program_generation(program_id)
        with self._matrix_lock:
            cached = self._matrix_cache.get((program_id, ruleset, gen))
        if cached is None:
            return None
        return [str(r["id"]) for r in cached.get("all_rules", []) if isinstance(r, dict) and _safe_prob(r, "probability") >= 0.5]

    def program_info_extension(self, program_id: str) -> dict[str, object] | None:
        if not self.enabled:
            return None
        ext: dict[str, object] = {
            "enabled": True, "auto_security_scan": self.config.auto_security_scan,
            "tools": ["triage"], "presets": sorted(list_presets()), "semantic_cache": self.semantic_cache.stats(program_id),
        }
        with self._matrix_lock:
            triggered = self.cached_matrix_summary(program_id)
        if triggered is not None:
            ext["cached_behavior_triggered"] = triggered
        else:
            ext["hint"] = (
                "长函数反编译可传 focus 触发大纲导航；批量筛选候选函数可在 ghidra_exec 中直接调 "
                "triage.filter(goal, program_id=pid, addresses=addrs[:50])。"
            )
        return ext

    def _require_client(self) -> DecisionClient:
        if not self.enabled or self._client is None:
            raise ToolInputError("服务端未启用 triage 插件（请配置 GHIDRA_MCP_TRIAGE_API_KEY）")
        return self._client

    def _read_lock(self, program_locks: Any | None, program_id: str) -> Any:
        return nullcontext() if program_locks is None else program_locks.hold_read(program_id)

    def _collect_functions(
        self, workspace: Any, program_locks: Any | None, program_id: str, *, contains: str | None, offset: int, limit: int
    ) -> list[dict[str, Any]]:
        with self._read_lock(program_locks, program_id):
            if (db_path := search_index.ensure_search_index(workspace, program_id, domain="functions")) is not None:
                return [{"entry_point": r["entry_point"], "name": r["name"], "signature": ""} for r in search_index.query_functions(db_path, contains=contains, offset=offset, limit=limit)]
            out, skipped = [], 0
            for fn in workspace.get(program_id).getCurrentProgram().getFunctionManager().getFunctions(True):
                name = str(fn.getName())
                if contains and contains not in name:
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                out.append({"entry_point": str(fn.getEntryPoint()), "name": name, "signature": str(fn.getSignature())})
                if len(out) >= limit:
                    break
            return out

    def rank_functions(
        self, *, workspace: Any, program_locks: Any | None, program_id: str, goal: str, name_filter: str | None = None,
        max_candidates: int = 200, offset: int = 0, candidates: list[dict[str, Any]] | None = None, top_k: int = 30,
        min_score: float = 0.0, decompile_fn: Any | None = None, focus: str | None = None, use_fingerprints: bool | None = None,
    ) -> dict[str, Any]:
        client = self._require_client()
        if not (goal := goal.strip()):
            raise ToolInputError("goal 不能为空")
        if not 1 <= max_candidates <= _MAX_RANK_CANDIDATES:
            raise ToolInputError("max_candidates 必须在 1 到 1000 之间")
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= top_k <= 200:
            raise ToolInputError("top_k 必须在 1 到 200 之间")
        resolved = (
            [dict(item) for item in candidates[:max_candidates] if isinstance(item, dict)] if candidates is not None
            else self._collect_functions(workspace, program_locks, program_id, contains=name_filter, offset=offset, limit=max_candidates)
        )
        if not resolved:
            return {"program_id": program_id, "goal": goal, "candidates_evaluated": 0, "fingerprints_used": False, "stage2_refined_count": 0, "ranked": [], "usage": _usage()}
        unnamed = sum(1 for fn in resolved if search_index.is_auto_hex_name(str(fn.get("name") or "")) or str(fn.get("name") or "").startswith("FUN_"))
        should_fp = bool(use_fingerprints) if use_fingerprints is not None else (unnamed >= max(1, int(len(resolved) * 0.3)))
        fingerprints_used = False
        if should_fp and workspace is not None:
            try:
                resolved = build_csr_micro_fingerprints(workspace, program_id, resolved, limit=min(len(resolved), 250)) + resolved[250:]
                fingerprints_used = True
            except Exception as exc:
                _LOGGER.debug("CSR 微指纹构建降级跳过：%s", exc)
        eff_goal = f"{goal} (focus: {focus.strip()})" if focus and focus.strip() else goal
        scored: list[dict[str, Any]] = []
        tin = tout = treq = s2_count = 0
        with self._track_activity("rank_functions", target=f"{program_id} · {goal[:48]}" if program_id else goal[:64]) as handle:
            for start in range(0, len(resolved), _RANK_BATCH_SIZE):
                batch = resolved[start : start + _RANK_BATCH_SIZE]
                lines, qs = [f"Reverse-engineering goal: {eff_goal}", "", "Candidate functions:"], {}
                for i, fn in enumerate(batch):
                    idx, addr, name, sig = start + i, str(fn.get("entry_point") or fn.get("address") or ""), str(fn.get("name") or ""), str(fn.get("signature") or "")
                    fp = [p for cond, p in (
                        (fn.get("size"), f"size={fn.get('size')}B"),
                        ("callers" in fn or "callees" in fn, f"callers={fn.get('callers', 0)},callees={fn.get('callees', 0)}"),
                        (fn.get("imports"), f"imports={(fn.get('imports') or [])[:4]}"),
                        (fn.get("strings"), f"strings={(fn.get('strings') or [])[:4]}"),
                    ) if cond]
                    lines.append(f"[{idx}] {addr} | {name} | {sig}" + (f" | {' ; '.join(fp)}" if fp else ""))
                    qs[f"fn_{idx}"] = make_score_question(f"Rate how relevant candidate [{idx}] ({name}) is to the goal: {eff_goal}", _RANK_RUBRIC)
                res = client.evaluate("\n".join(lines), qs)
                tin, tout, treq = tin + res.input_tokens, tout + res.output_tokens, treq + res.requests_made
                for i, fn in enumerate(batch):
                    ans = res.answers.get(f"fn_{start + i}", {})
                    row: dict[str, Any] = {
                        "entry_point": str(fn.get("entry_point") or fn.get("address") or ""), "name": str(fn.get("name") or ""),
                        "signature": str(fn.get("signature") or ""), "score": _score_val(ans) or 0.0,
                        "confidence": round(_safe_prob(ans, "confidence"), 4),
                    }
                    if fn.get("size"):
                        row["size"] = int(fn["size"])
                    if fn.get("strings"):
                        row["strings"] = list(fn["strings"][:4])
                    if fn.get("imports"):
                        row["imports"] = list(fn["imports"][:4])
                    scored.append(row)
            if callable(decompile_fn) and scored:
                ambiguous = sorted(
                    ((pos, r) for pos, r in enumerate(scored) if r.get("entry_point") and not (0 < int(r.get("size", 0) or 0) < 64)
                     and (float(r.get("confidence", 0.0)) < 0.55 or (float(r.get("score", 0.0)) >= 2.5 and float(r.get("confidence", 0.0)) < 0.78))),
                    key=lambda p: (float(p[1]["score"]), -float(p[1]["confidence"])), reverse=True,
                )[:12]
                if ambiguous:
                    snippets = run_parallel_snippets(decompile_fn, program_id, [{"address": p[1]["entry_point"], "name": p[1]["name"]} for p in ambiguous], max_targets=12)
                    s2_lines, s2_qs, s2_map = [f"Reverse-engineering goal: {eff_goal}", "", "Stage-2 decompiled candidates (boilerplate stripped):"], {}, []
                    for li, (orig_pos, r) in enumerate(ambiguous):
                        if snippet := snippets.get(li):
                            s2_lines.append(f"[{li}] {r['entry_point']} | {r['name']}\n{snippet}")
                            s2_qs[f"s2_{li}"] = make_score_question(f"Using the decompiled C code, rate how relevant candidate [{li}] ({r['name']}) is to the goal: {eff_goal}", _RANK_RUBRIC)
                            s2_map.append((li, orig_pos))
                    if s2_qs:
                        s2_res = client.evaluate("\n".join(s2_lines), s2_qs)
                        tin, tout, treq = tin + s2_res.input_tokens, tout + s2_res.output_tokens, treq + s2_res.requests_made
                        for li, orig_pos in s2_map:
                            ans = s2_res.answers.get(f"s2_{li}", {})
                            if (new_s := _score_val(ans)) is not None:
                                scored[orig_pos].update({"stage1_score": scored[orig_pos]["score"], "score": new_s, "confidence": round(_safe_prob(ans, "confidence", scored[orig_pos]["confidence"]), 4), "stage2_refined": True})
                                s2_count += 1
            top_ranked = sorted((r for r in scored if float(r["score"]) >= min_score), key=lambda x: (x["score"], x["confidence"]), reverse=True)[:top_k]
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(top_ranked)}/{len(resolved)} ranked")
        response: dict[str, Any] = {
            "program_id": program_id, "goal": goal, "candidates_evaluated": len(resolved), "fingerprints_used": fingerprints_used,
            "stage2_refined_count": s2_count, "ranked": top_ranked, "usage": _usage(tin, tout, treq),
        }
        if candidates is None and not name_filter and not fingerprints_used and s2_count == 0 and unnamed >= max(5, int(len(resolved) * 0.7)):
            response["hint"] = "当前候选集大部分为无符号 FUN_ 函数；建议先用 strings_list / references_list 缩小范围后传入 candidates，或确保已生成 GMCPXRF1 索引以启用 CSR 微指纹。"
        return response

    def filter_findings(
        self, *, program_id: str, findings: list[dict[str, Any]], snippets: Mapping[int, str] | None = None,
        min_true_positive_prob: float = 0.5, min_confidence: float = 0.6, max_findings: int = 100,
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
            return {"program_id": program_id, "evaluated": 0, "kept": [], "needs_review": [], "filtered_out": [], "usage": _usage()}
        snippets_map, kept, needs_review, filtered_out = snippets or {}, [], [], []
        tin = tout = treq = 0
        with self._track_activity("filter_findings", target=program_id or f"{len(items)} findings") as handle:
            for start in range(0, len(items), _FILTER_BATCH_SIZE):
                batch = items[start : start + _FILTER_BATCH_SIZE]
                lines, qs = ["Security scan findings to triage for true positive vs false positive:"], {}
                for i, finding in enumerate(batch):
                    idx = start + i
                    lines.append(f"[{idx}] {json.dumps(finding, ensure_ascii=False)[:1200]}")
                    if idx in snippets_map:
                        lines.append(f"    decompiled_context: {snippets_map[idx]}")
                    qs[f"tp_{idx}"] = make_noul_question(f"Is finding [{idx}] a genuine security risk or meaningful RE lead (not benign logging, test code, boilerplate, or a false positive)?")
                res = client.evaluate("\n".join(lines), qs)
                tin, tout, treq = tin + res.input_tokens, tout + res.output_tokens, treq + res.requests_made
                for i, finding in enumerate(batch):
                    ans = res.answers.get(f"tp_{start + i}", {})
                    prob, conf = _safe_prob(ans, "noul"), _safe_prob(ans, "confidence")
                    ann = {"finding": finding, "true_positive_prob": round(prob, 4), "confidence": round(conf, 4)}
                    (needs_review if conf < min_confidence else (kept if prob >= min_true_positive_prob else filtered_out)).append(ann)
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(kept)} kept · {len(needs_review)} review · {len(filtered_out)} filtered")
        kept.sort(key=lambda x: (x["true_positive_prob"], x["confidence"]), reverse=True)
        needs_review.sort(key=lambda x: x["true_positive_prob"], reverse=True)
        return {"program_id": program_id, "evaluated": len(items), "kept": kept, "needs_review": needs_review, "filtered_out": filtered_out, "usage": _usage(tin, tout, treq)}

    def enhance_security_scan(
        self, program_id: str, report: dict[str, Any], *, min_true_positive_prob: float = 0.5, min_confidence: float = 0.6
    ) -> dict[str, Any]:
        if not self.enabled or not (raw_findings := _flatten_security_scan(report, max_items=200)):
            return report
        try:
            t = self.filter_findings(
                program_id=program_id, findings=raw_findings, min_true_positive_prob=min_true_positive_prob,
                min_confidence=min_confidence, max_findings=len(raw_findings),
            )
            report["triage"] = {
                "model": self.config.model, "evaluated": t["evaluated"], "kept_count": len(t["kept"]),
                "needs_review_count": len(t["needs_review"]), "filtered_out_count": len(t["filtered_out"]),
                "kept": t["kept"], "needs_review": t["needs_review"], "usage": t["usage"],
            }
        except Exception as exc:
            _LOGGER.warning("security_scan 自动分诊降级跳过：%s", exc)
            report["triage_error"] = "AI 自动分诊暂时不可用，已返回原始静态扫描结果"
        return report

    def behavior_matrix(
        self, *, program_id: str, evidence: str, sources: list[str], skipped: list[str],
        ruleset: str = "mobile_security", custom_rules: list[dict[str, Any]] | None = None, min_probability: float = 0.5,
    ) -> dict[str, Any]:
        client = self._require_client()
        if not 0.0 <= min_probability <= 1.0:
            raise ToolInputError("min_probability 必须在 0.0 到 1.0 之间")
        gen = search_index.get_program_generation(program_id)
        if not custom_rules:
            with self._matrix_lock:
                cached = self._matrix_cache.get((program_id, ruleset, gen))
            if cached is not None:
                return self._rethreshold_matrix(cached, min_probability=min_probability)
        loaded = load_ruleset(ruleset, extra_dir=self.config.rules_dir)
        rules = list(loaded.rules)
        if custom_rules:
            existing_ids = {r.id for r in rules}
            for custom in parse_inline_rules(custom_rules):
                if custom.id in existing_ids:
                    raise ToolInputError("custom_rules 与内置规则集存在重复 id")
                rules.append(custom)
                existing_ids.add(custom.id)
        with self._track_activity("behavior_matrix", target=f"{program_id} ({loaded.name})" if program_id else loaded.name) as handle:
            res = client.evaluate(evidence, {r.id: make_noul_question(r.instructions) for r in rules})
            scan_counts, non_scan_text = _parse_evidence_sections(evidence)
            raw_rows: list[dict[str, Any]] = []
            for rule in rules:
                ans = res.answers.get(rule.id, {})
                raw_prob, conf = _safe_prob(ans, "noul"), _safe_prob(ans, "confidence")
                backed = _rule_has_raw_evidence(rule.id, scan_counts, non_scan_text)
                eff_prob = raw_prob if backed else min(raw_prob, _UNGATED_PROBABILITY_CAP)
                row: dict[str, Any] = {"id": rule.id, "category": rule.category, "probability": round(eff_prob, 4), "confidence": round(conf, 4), "evidence_backed": backed}
                if not backed and raw_prob > eff_prob:
                    row["raw_probability"] = round(raw_prob, 4)
                raw_rows.append(row)
            all_rows, triggered, by_category = self._tally_matrix_rows(raw_rows, min_probability)
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(triggered)}/{len(rules)} triggered")
        payload = {
            "program_id": program_id, "ruleset": loaded.name, "rules_evaluated": len(rules), "triggered_count": len(triggered),
            "triggered": triggered, "by_category": by_category, "all_rules": all_rows,
            "evidence_sources": sources, "skipped_sources": skipped, "cached": False,
            "usage": _usage(res.input_tokens, res.output_tokens, res.requests_made),
        }
        if not custom_rules:
            with self._matrix_lock:
                if search_index.get_program_generation(program_id) == gen:
                    for stale_k in [
                        k for k in self._matrix_cache
                        if k[0] == program_id and k[1] in {loaded.name, ruleset} and k[2] != gen
                    ]:
                        self._matrix_cache.pop(stale_k, None)
                    while len(self._matrix_cache) >= 64:
                        self._matrix_cache.pop(next(iter(self._matrix_cache)))
                    self._matrix_cache[(program_id, loaded.name, gen)] = payload
                    if ruleset != loaded.name:
                        while len(self._matrix_cache) >= 64:
                            self._matrix_cache.pop(next(iter(self._matrix_cache)))
                        self._matrix_cache[(program_id, ruleset, gen)] = payload
        return payload

    @staticmethod
    def _tally_matrix_rows(
        rows: Sequence[Mapping[str, Any]], min_probability: float
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, int]]]:
        all_rows, triggered, by_category = [], [], {}
        for item in rows:
            is_hit = bool(item.get("evidence_backed", True)) and _safe_prob(item, "probability") >= min_probability
            row = {**item, "triggered": is_hit}
            all_rows.append(row)
            bucket = by_category.setdefault(str(row["category"]), {"total": 0, "triggered": 0})
            bucket["total"] += 1
            if is_hit:
                bucket["triggered"] += 1
                triggered.append(row)
        triggered.sort(key=lambda r: (r["probability"], r["confidence"]), reverse=True)
        return all_rows, triggered, by_category

    def _rethreshold_matrix(self, cached: dict[str, Any], *, min_probability: float) -> dict[str, Any]:
        all_rows, triggered, by_category = self._tally_matrix_rows(cached["all_rules"], min_probability)
        return {**cached, "triggered_count": len(triggered), "triggered": triggered, "by_category": by_category, "all_rules": all_rows, "cached": True, "usage": _usage()}

    def _cache_preset_results(self, program_id: str | None, preset_name: str, rows: Sequence[Mapping[str, Any]]) -> None:
        fields = {"module_clustering": ("owner", "domain", "is_noise"), "fun_semantic_naming": ("suggested_name",), "callchain_denoise": ("role", "is_noise")}.get(preset_name)
        if not program_id or fields is None:
            return
        for row in rows:
            conf, item = _safe_prob(row, "confidence"), row.get("item")
            if conf < 0.70 or not isinstance(item, Mapping) or (preset_name == "fun_semantic_naming" and not row.get("suggested_name")):
                continue
            label: dict[str, Any] = {"confidence": conf, **{f: row.get(f) for f in fields}}
            for k in ("entry_point", "address", "name", "class_name", "symbol"):
                if item.get(k) and (s := str(item[k]).strip()):
                    self.semantic_cache.put(program_id, s, label)

    @staticmethod
    def _run_chunks(
        chunks: Sequence[tuple[int, list[tuple[dict[str, Any], str]]]],
        worker: Callable[[tuple[int, list[tuple[dict[str, Any], str]]]], tuple[list[dict[str, Any]], int, int, int]],
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        if len(chunks) == 1:
            results_iter: Sequence[tuple[list[dict[str, Any]], int, int, int]] = (worker(chunks[0]),)
        else:
            with ThreadPoolExecutor(max_workers=min(_BATCH_CONCURRENT_CHUNKS, len(chunks)), thread_name_prefix="triage-batch") as pool:
                results_iter = [f.result() for f in [pool.submit(copy_context().run, worker, c) for c in chunks]]
        rows: list[dict[str, Any]] = []
        tin = tout = treq = 0
        for rows_c, i_tok, o_tok, reqs in results_iter:
            rows.extend(rows_c)
            tin, tout, treq = tin + i_tok, tout + o_tok, treq + reqs
        return rows, _usage(tin, tout, treq)

    def evaluate_batch(
        self, *, shared_context: str | None = None, items: list[dict[str, Any]] | None = None, question: str | None = None,
        mode: str = "noul", choices: Mapping[str, str] | None = None, rubric: Sequence[str] | None = None,
        questions: Mapping[str, dict[str, Any]] | None = None, preset: str | None = None, focus: str | None = None,
        program_id: str | None = None, top_k: int = 50,
    ) -> dict[str, Any]:
        client = self._require_client()
        if mode not in {"noul", "choice", "score"}:
            raise ToolInputError("mode 必须是 noul、choice 或 score")
        if not 1 <= top_k <= _MAX_BATCH_EVAL_ITEMS:
            raise ToolInputError("top_k 必须在 1 到 5000 之间")
        if preset is not None and preset.strip():
            preset_name = preset.strip().lower()
            if (spec := get_preset_spec(preset_name)) is None:
                value, available = preset_name, ", ".join(sorted(list_presets()))
                raise ToolInputError(f"未知预设 '{value}'，可用预设：{available}")
            if not items:
                raise ToolInputError("使用 preset 时必须提供非空 items 或 decompile_addresses")
            heads_per_item, capped = int(spec["heads_per_item"]), items[:_MAX_BATCH_EVAL_ITEMS]
            chunks = _pack_item_chunks(capped, max_items_per_chunk=max(1, MAX_QUESTIONS_PER_REQUEST // heads_per_item))

            def _run_preset_chunk(entry: tuple[int, list[tuple[dict[str, Any], str]]]) -> tuple[list[dict[str, Any]], int, int, int]:
                start_i, packed_batch = entry
                lines = _format_chunk_lines(packed_batch, start_i, f"Items to evaluate (preset={preset_name}):", shared_context=shared_context, focus=focus)
                raw_batch = [item for item, _ in packed_batch]
                preset_qs, post = build_preset(preset_name, raw_batch, focus=focus, index_offset=start_i)
                res = client.evaluate("\n".join(lines), preset_qs)
                return post(res.answers), res.input_tokens, res.output_tokens, res.requests_made

            with self._track_activity(preset_name, target=program_id or (focus.strip() if focus and focus.strip() else f"{len(capped)} items")) as handle:
                all_rows, usage = self._run_chunks(chunks, _run_preset_chunk)
                self._cache_preset_results(program_id, preset_name, all_rows)
                if handle is not None:
                    handle.set_outcome(status="ok", summary=f"{len(capped)} items · {len(chunks)} chunks")
            return {"mode": "preset", "preset": preset_name, "heads_per_item": heads_per_item, "evaluated": len(capped), "chunks_executed": len(chunks), "results": all_rows[:top_k], "usage": usage}

        if questions is not None:
            if not questions or len(questions) > MAX_QUESTIONS_PER_REQUEST:
                raise ToolInputError("questions 数量必须在 1 到 1000 之间")
            ctx = (shared_context or "").strip()
            if items:
                ctx = (ctx + "\n\n" if ctx else "") + "\n".join(f"[{i}] {json.dumps(it, ensure_ascii=False)[:2000]}" for i, it in enumerate(items[:200]))
            if not ctx:
                raise ToolInputError("必须提供 shared_context、items 或 decompile_addresses")
            normalized_qs, key_map = _normalize_questions(questions)
            with self._track_activity("decisions_evaluate", target=program_id or f"{len(normalized_qs)} questions") as handle:
                res = client.evaluate(ctx, normalized_qs)
                remapped = {key_map.get(k, k): ans for k, ans in res.answers.items()}
                if handle is not None:
                    handle.set_outcome(status="ok", summary=f"{len(remapped)} answers")
            return {"mode": "questions", "evaluated": len(normalized_qs), "answers": remapped, "usage": _usage(res.input_tokens, res.output_tokens, res.requests_made)}

        if not items:
            raise ToolInputError("未提供 questions/preset 时，必须提供非空 items 或 decompile_addresses")
        if not (q_text := (question or "").strip()):
            raise ToolInputError("批量条目研判必须提供 question")
        if mode == "choice" and not choices:
            raise ToolInputError("mode=choice 时必须提供 choices 字典（2..255 个分类）")
        eff_rubric, capped = (rubric if rubric is not None else _RANK_RUBRIC), items[:_MAX_BATCH_EVAL_ITEMS]
        chunks = _pack_item_chunks(capped, max_items_per_chunk=min(MAX_QUESTIONS_PER_REQUEST, 500))

        def _make_q(prompt: str) -> dict[str, Any]:
            if mode == "noul":
                return make_noul_question(prompt)
            if mode == "choice":
                assert choices is not None
                return make_choice_question(prompt, choices)
            return make_score_question(prompt, eff_rubric)

        def _run_items_chunk(entry: tuple[int, list[tuple[dict[str, Any], str]]]) -> tuple[list[dict[str, Any]], int, int, int]:
            start_i, packed_batch = entry
            lines = _format_chunk_lines(packed_batch, start_i, "Items to evaluate:", shared_context=shared_context)
            batch_qs = {f"item_{start_i + i}": _make_q(f"For item [{start_i + i}]: {q_text}") for i in range(len(packed_batch))}
            res = client.evaluate("\n".join(lines), batch_qs)
            chunk_rows: list[dict[str, Any]] = []
            for i, (item, _) in enumerate(packed_batch):
                idx = start_i + i
                raw_ans = res.answers.get(f"item_{idx}")
                ans = raw_ans if isinstance(raw_ans, Mapping) else {}
                row: dict[str, Any] = {"index": idx, "item": item, "confidence": round(_safe_prob(ans, "confidence"), 4)}
                if mode == "noul":
                    row["probability"] = round(_safe_prob(ans, "noul"), 4)
                elif mode == "choice":
                    row["choice"] = ans.get("choice")
                    if isinstance(ans.get("probabilities"), dict):
                        row["probabilities"] = ans["probabilities"]
                else:
                    row["score"] = _score_val(ans) or 0.0
                chunk_rows.append(row)
            return chunk_rows, res.input_tokens, res.output_tokens, res.requests_made

        with self._track_activity(f"evaluate_{mode}", target=program_id or f"{len(capped)} items") as handle:
            results, usage = self._run_chunks(chunks, _run_items_chunk)
            if handle is not None:
                handle.set_outcome(status="ok", summary=f"{len(capped)} items")
        if program_id:
            for row in results:
                if row.get("confidence", 0.0) < 0.70 or not isinstance(it := row.get("item"), dict):
                    continue
                if addr := str(it.get("entry_point") or it.get("address") or "").strip():
                    tag: dict[str, Any] = {"confidence": row["confidence"]}
                    if row.get("choice") is not None:
                        tag["role"] = str(row["choice"])
                    if "score" in row:
                        tag["score"] = row["score"]
                    self.semantic_cache.put(program_id, addr, tag)
        results.sort(key=lambda r: (r["probability" if mode == "noul" else "score"], r["confidence"]) if mode != "choice" else r["confidence"], reverse=True)
        return {"mode": mode, "evaluated": len(capped), "chunks_executed": len(chunks), "results": results[:top_k], "usage": usage}

    def patch_diff_triage(
        self, old_program_id: str, new_program_id: str, workspace: Any, *,
        program_locks: Any | None = None, focus: str | None = None, limit: int = 150,
    ) -> dict[str, Any]:
        self._require_client()
        if not old_program_id or not new_program_id:
            raise ToolInputError("patch_diff 必须同时提供 program_id 与 compare_program_id")
        if old_program_id == new_program_id:
            raise ToolInputError("program_id 与 compare_program_id 不能相同")
        from . import binary_diff
        diff_res = binary_diff.diff_programs(
            workspace, old_program_id, new_program_id,
            program_locks=program_locks, include_unchanged=False, limit=max(1, min(int(limit), 333)), offset=0,
        )
        ds, selected = diff_res.get("summary", {}), list(diff_res.get("changes", []))
        base_summary: dict[str, Any] = {
            **{k: int(ds.get(k, 0)) for k in ("added_count", "removed_count", "modified_count", "matched_count")},
            "by_match_method": dict(ds.get("by_match_method", {})), "evaluated": len(selected),
        }
        if not selected:
            return {"old_program_id": old_program_id, "new_program_id": new_program_id, "summary": base_summary, "high_signal": [], "all_changes": [], "usage": _usage()}
        evaluated = self.evaluate_batch(
            shared_context=f"Cross-version binary patch diff between old={old_program_id} and new={new_program_id}.",
            items=selected, preset="patch_diff_triage", focus=focus, top_k=len(selected),
        )
        rows = evaluated.get("results", [])
        high_signal = [
            r for r in rows
            if _safe_prob(r, "is_high_signal") >= 0.5 or _safe_prob(r, "audit_priority") >= 3.5
            or r.get("change_nature") in {"security_vuln_fix", "crypto_protocol_change", "anti_tamper_hardening", "new_attack_surface"}
        ]
        return {
            "old_program_id": old_program_id, "new_program_id": new_program_id,
            "summary": {**base_summary, "high_signal_count": len(high_signal)},
            "high_signal": high_signal, "all_changes": rows, "usage": evaluated.get("usage", _usage()),
        }

def run_parallel_snippets(
    decompile_fn: Any, program_id: str, items: list[dict[str, Any]], *,
    max_targets: int = 20, max_workers: int | None = None, max_chars: int = 1500,
) -> dict[int, str]:
    targets = [
        (idx, addr.strip()) for idx, item in enumerate(items)
        if isinstance(addr := item.get("function_address") or item.get("address") or item.get("entry_point"), str) and addr.strip()
    ][:max_targets]
    if not targets:
        return {}
    if max_workers is None:
        from .hardware import current_hardware_profile
        resolved_workers = max(1, current_hardware_profile().triage_decompile_workers)
    else:
        resolved_workers = max(1, int(max_workers))

    def _one(pair: tuple[int, str]) -> tuple[int, str | None]:
        idx, addr = pair
        with suppress(Exception):
            dec = decompile_fn(program_id=program_id, address=addr, timeout_seconds=15, max_chars=max(4000, max_chars * 2), resolve_objc=False)
            if isinstance(dec, dict) and isinstance(dec.get("c"), str):
                return idx, strip_decompile_boilerplate(dec["c"], max_chars=max_chars) or dec["c"].replace("\n", " ")[:max_chars]
        return idx, None

    with ThreadPoolExecutor(max_workers=min(resolved_workers, len(targets))) as pool:
        return {idx: text for idx, text in pool.map(_one, targets) if text}
