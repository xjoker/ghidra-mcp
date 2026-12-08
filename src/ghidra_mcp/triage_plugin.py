"""内置服务端 AI 分诊插件（基于 Gemini Decisions API，可选启用，支持代理）。

设计要点：
- 默认关闭（未配置 GHIDRA_MCP_TRIAGE_API_KEY / GEMINI_API_KEY 时零外网请求、不增加默认 66 工具数）。
- 一等代理支持：优先使用 GHIDRA_MCP_TRIAGE_PROXY（支持 http/https/socks5），未显式设置时
  自动遵循标准 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY。
- 严格锁纪律：所有 Ghidra 证据提取均在短读锁内完成并立刻释放锁，绝不持锁发外部 HTTP 请求。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Any

import httpx

from . import search_index
from .tools.navigation import ToolInputError

_LOGGER = logging.getLogger(__name__)

DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
DEFAULT_DECISION_MODEL = "gemini-decision-1"
MAX_QUESTIONS_PER_REQUEST = 1000
_TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 3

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
            kwargs: dict[str, Any] = {"timeout": timeout_seconds, "trust_env": True}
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
            payload = self._post_chunk(shared_input, chunk)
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
    ) -> dict[str, Any]:
        body = {"model": self.model, "input": shared_input, "questions": questions}
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        last_error: Exception | None = None
        for attempt in range(_MAX_RETRIES):
            try:
                response = self._client.post(
                    self.decisions_url,
                    headers=headers,
                    json=body,
                    timeout=self.timeout_seconds,
                )
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt + 1 < _MAX_RETRIES:
                    time.sleep(0.25 * (2**attempt))
                    continue
                raise DecisionAPIError(f"Decisions API 网络错误：{type(exc).__name__}") from exc

            if response.status_code in _TRANSIENT_STATUS_CODES:
                last_error = DecisionAPIError(f"Decisions API 返回瞬态 HTTP {response.status_code}")
                if attempt + 1 < _MAX_RETRIES:
                    time.sleep(0.25 * (2**attempt))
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
            f"本服务已启用内置 AI 研判引擎（model={self.config.model}，单次前向 0 output tokens 并行评估）：{auto_note}\n"
            "能力不限于安全分诊，凡是批量筛选方法/ObjC类/Swift类型/字符串、批量反编译函数语义分类、多假设并行验证，"
            "均可直接调用插件工具大幅节省主模型上下文与轮次：\n"
            "1) 未知二进制先调 triage_behavior_matrix 获取全景行为画像；\n"
            "2) 候选方法筛选用 triage_rank_functions(candidates=...) 快速锁定 Top K；\n"
            "3) 通用批量研判/代码语义分类用 triage_evaluate（支持 noul 是非概率、choice 多分类、score 打分，"
            "并支持传 decompile_addresses 让服务端并发反编译后一次前向分类/定位，只把高置信命中留给主模型精读）。"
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
            "tools": [
                "triage_behavior_matrix",
                "triage_rank_functions",
                "triage_filter_findings",
                "triage_evaluate",
            ],
        }
        if triggered is not None:
            ext["cached_behavior_triggered"] = triggered
        else:
            ext["hint"] = (
                "可先调 triage_behavior_matrix 获取全景行为画像，或直接调 security_scan 获取自动分诊结果。"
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
                "ranked": [],
                "usage": {"input_tokens": 0, "output_tokens": 0, "requests_made": 0},
            }

        scored: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0
        for start in range(0, len(resolved), _RANK_BATCH_SIZE):
            batch = resolved[start : start + _RANK_BATCH_SIZE]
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
            "candidates_evaluated": len(resolved),
            "ranked": scored[:top_k],
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }
        if candidates is None and not name_filter:
            unnamed = sum(1 for fn in resolved if str(fn.get("name") or "").startswith("FUN_"))
            if unnamed >= max(5, int(len(resolved) * 0.7)):
                response["hint"] = (
                    "当前候选集大部分为无符号 FUN_ 函数（常见于 stripped 或 fast 档位大二进制）；"
                    "建议传 name_filter，或先用 objc_classes / swift_types / strings_list + "
                    "references_list 缩小范围后直接传入 candidates 参数打分。"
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

        all_rows: list[dict[str, Any]] = []
        triggered: list[dict[str, Any]] = []
        by_category: dict[str, dict[str, int]] = {}
        for rule in rules:
            ans = result.answers.get(rule.id, {})
            prob = float(ans.get("noul", 0.0))
            conf = float(ans.get("confidence", 0.0))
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
            is_hit = prob >= min_probability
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
        top_k: int = 50,
    ) -> dict[str, Any]:
        """通用单次前向研判引擎：支持任意代码/方法/类/字符串/假设的 noul/choice/score 批量评估。"""

        client = self._require_client()
        if mode not in {"noul", "choice", "score"}:
            raise ToolInputError("mode 必须是 noul、choice 或 score")
        if not 1 <= top_k <= 500:
            raise ToolInputError("top_k 必须在 1 到 500 之间")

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
            raise ToolInputError("未提供 questions 时，必须提供非空 items 或 decompile_addresses")
        q_text = (question or "").strip()
        if not q_text:
            raise ToolInputError("批量条目研判必须提供 question")
        if mode == "choice" and not choices:
            raise ToolInputError("mode=choice 时必须提供 choices 字典（2..255 个分类）")
        effective_rubric = rubric if rubric is not None else _RANK_RUBRIC

        results: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_reqs = 0
        capped_items = items[:_MAX_RANK_CANDIDATES]
        for start in range(0, len(capped_items), _RANK_BATCH_SIZE):
            batch = capped_items[start : start + _RANK_BATCH_SIZE]
            lines: list[str] = []
            if shared_context and shared_context.strip():
                lines.append(shared_context.strip()[:12_000])
                lines.append("")
            lines.append("Items to evaluate:")
            batch_questions: dict[str, dict[str, Any]] = {}
            for idx_offset, item in enumerate(batch):
                idx = start + idx_offset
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
            total_in += res.input_tokens
            total_out += res.output_tokens
            total_reqs += res.requests_made
            for idx_offset, item in enumerate(batch):
                idx = start + idx_offset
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
                results.append(row)

        if mode == "noul":
            results.sort(key=lambda r: (r["probability"], r["confidence"]), reverse=True)
        elif mode == "score":
            results.sort(key=lambda r: (r["score"], r["confidence"]), reverse=True)
        else:
            results.sort(key=lambda r: r["confidence"], reverse=True)

        return {
            "mode": mode,
            "evaluated": len(capped_items),
            "results": results[:top_k],
            "usage": {
                "input_tokens": total_in,
                "output_tokens": total_out,
                "requests_made": total_reqs,
            },
        }


def run_parallel_snippets(
    decompile_fn: Any,
    program_id: str,
    items: list[dict[str, Any]],
    *,
    max_targets: int = 20,
    max_workers: int | None = None,
) -> dict[int, str]:
    targets: list[tuple[int, str]] = []
    for idx, item in enumerate(items):
        addr = item.get("function_address") or item.get("address")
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
                max_chars=2000,
                resolve_objc=False,
            )
            if isinstance(dec, dict) and isinstance(dec.get("c"), str):
                return idx, dec["c"].replace("\n", " ")[:1500]
        except Exception:
            return idx, None
        return idx, None

    snippets: dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=min(resolved_workers, len(targets))) as pool:
        for idx, text in pool.map(_one, targets):
            if text:
                snippets[idx] = text
    return snippets
