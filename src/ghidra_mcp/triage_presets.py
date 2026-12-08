"""多头并行分诊预设与反编译样板代码清理器（面向 gemini-decision-1）。

设计要点：
- 单次请求最多 1000 个问题（N * K <= 1000），每个预设明确定义每个条目的评估头数量 K，
  并返回 `(questions_dict, postprocessor)`，便于在单次前向中同时产出多维结构化标签。
- `strip_decompile_boilerplate` 在截断到 `max_chars` 之前剥离 Swift/ObjC ARC retain/release、
  stack canary 守卫和连续未初始化局部变量声明墙，确保模型看到真正的业务/加解密逻辑。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import re
from typing import Any

MAX_QUESTIONS_PER_REQUEST = 1000

Postprocessor = Callable[[Mapping[str, Any]], list[dict[str, Any]]]
PresetBuilder = Callable[..., tuple[dict[str, dict[str, Any]], Postprocessor]]

# ---------------------------------------------------------------------------
# 反编译样板清理（ARC / stack guard / 空局部声明墙）
# ---------------------------------------------------------------------------

_ARC_CALL_RE = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z0-9_*\s]*=\s*)?"
    r"(?:_?objc_(?:retain|release|autorelease|autoreleaseReturnValue|"
    r"retainAutoreleasedReturnValue|claimAutoreleasedReturnValue|"
    r"retainAutorelease|retainAutoreleaseReturnValue|"
    r"storeStrong|destroyWeak|loadWeakRetained|moveWeak|copyWeak|initWeak|"
    r"unsafeClaimAutoreleasedReturnValue)|"
    r"_?swift_(?:retain|release|bridgeObjectRetain|bridgeObjectRelease|"
    r"unknownObjectRetain|unknownObjectRelease|weakLoadStrong|weakDestroy))\s*\([^;]*\)\s*;\s*$"
)

_STACK_GUARD_LINE_RE = re.compile(
    r"(?:___?stack_chk_fail|___?stack_chk_guard|\bPTR____stack_chk_guard\b|"
    r"\bin_FS_OFFSET\b|\bTPIDR_EL0\b.*stack_chk)"
)

_EMPTY_DECL_LINE_RE = re.compile(
    r"^\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|enum\s+|union\s+)*"
    r"(?:undefined\d*|void|bool|char|byte|short|ushort|int|uint|long|ulong|longlong|ulonglong|"
    r"float|double|size_t|ssize_t|int\d+_t|uint\d+_t|code|id|SEL|Class|NSObject|pointer|"
    r"[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?:\*+\s*)?"
    r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\d+\s*\])?"
    r"(?:\s*,\s*\*?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\d+\s*\])?)*\s*;\s*$"
)

_COMMENT_ONLY_RE = re.compile(r"^\s*(?://.*|/\*.*\*/)\s*$")
_CANARY_IF_START_RE = re.compile(r"^\s*if\s*\([^)]*(?:stack_chk|canary|local_10|local_8)[^)]*\)\s*\{?\s*$")


def strip_decompile_boilerplate(code: str, max_chars: int = 1500) -> str:
    """在截断前清理 ARC 内存管理调用、栈金丝雀守卫与连续空局部变量声明墙。"""

    if not code:
        return ""
    raw_lines = code.splitlines()
    cleaned: list[str] = []
    decl_run: list[str] = []
    skip_canary_block = False
    canary_brace_depth = 0

    def _flush_decl_run() -> None:
        # 连续 3 行及以上的纯声明墙直接折叠，保留短声明避免误删结构上下文
        if len(decl_run) < 3:
            cleaned.extend(decl_run)
        decl_run.clear()

    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if not stripped:
            if decl_run:
                continue
            if cleaned and cleaned[-1] != "":
                cleaned.append("")
            continue

        if skip_canary_block:
            canary_brace_depth += stripped.count("{") - stripped.count("}")
            if canary_brace_depth <= 0 or "__stack_chk_fail" in stripped:
                skip_canary_block = False
                canary_brace_depth = 0
            continue

        if _STACK_GUARD_LINE_RE.search(stripped):
            _flush_decl_run()
            continue

        if _CANARY_IF_START_RE.match(stripped):
            # 仅当接下来 2 行内出现 stack_chk_fail 时才跳过整个 canary 分支
            lookahead = "\n".join(raw_lines[idx : idx + 4])
            if "stack_chk_fail" in lookahead:
                _flush_decl_run()
                if "{" in stripped:
                    skip_canary_block = True
                    canary_brace_depth = stripped.count("{") - stripped.count("}")
                    if canary_brace_depth <= 0:
                        skip_canary_block = False
                else:
                    skip_canary_block = True
                    canary_brace_depth = 0
                continue

        if _ARC_CALL_RE.match(stripped):
            continue

        if _COMMENT_ONLY_RE.match(stripped) and ("WARNING:" in stripped or "/* WARNING" in stripped):
            continue

        # 保留函数首行签名，只折叠函数体内部的空变量声明墙
        if idx > 0 and "=" not in stripped and "(" not in stripped and _EMPTY_DECL_LINE_RE.match(stripped):
            decl_run.append(line)
            continue

        _flush_decl_run()
        cleaned.append(line)

    _flush_decl_run()
    # 压缩多余空白与空行
    compact_lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned]
    result = "\n".join(ln for ln in compact_lines if ln)
    if max_chars > 0 and len(result) > max_chars:
        return result[:max_chars]
    return result


# ---------------------------------------------------------------------------
# 问题构造辅助（与 triage_plugin 协议保持一致）
# ---------------------------------------------------------------------------


def _noul(instructions: str) -> dict[str, Any]:
    return {"type": "noul", "instructions": instructions}


def _choice(instructions: str, criteria: Mapping[str, str]) -> dict[str, Any]:
    return {"type": "choice", "instructions": instructions, "criteria": dict(criteria)}


def _score(instructions: str, criteria: Sequence[str]) -> dict[str, Any]:
    return {"type": "score", "instructions": instructions, "criteria": list(criteria)}


def _extract_choice(ans: Mapping[str, Any] | None) -> tuple[str | None, float]:
    if not isinstance(ans, Mapping):
        return None, 0.0
    choice = ans.get("choice")
    conf = float(ans.get("confidence", 0.0))
    return (str(choice) if choice is not None else None), round(conf, 4)


def _extract_noul(ans: Mapping[str, Any] | None) -> tuple[float, float]:
    if not isinstance(ans, Mapping):
        return 0.0, 0.0
    prob = float(ans.get("noul", 0.0))
    conf = float(ans.get("confidence", 0.0))
    return round(prob, 4), round(conf, 4)


def _extract_score(ans: Mapping[str, Any] | None) -> tuple[float, float]:
    if not isinstance(ans, Mapping):
        return 0.0, 0.0
    raw = ans.get("score")
    score = round(float(raw) + 1.0, 4) if isinstance(raw, (int, float)) else 0.0
    conf = round(float(ans.get("confidence", 0.0)), 4)
    return score, conf


def _item_label(item: Mapping[str, Any], idx: int) -> str:
    for key in ("name", "class_name", "symbol", "selector", "address", "entry_point", "offset"):
        val = item.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()[:120]
    return f"item_{idx}"


# ---------------------------------------------------------------------------
# 1. module_clustering (K = 3: owner, domain, layer)
# ---------------------------------------------------------------------------

_MODULE_OWNER_CHOICES: dict[str, str] = {
    "first_party_core": "First-party core business logic, proprietary protocol, or domain engine.",
    "first_party_ui_glue": "First-party UI view, view controller, layout, animation, or glue delegate.",
    "third_party_commercial_sdk": "Commercial third-party SDK (ads, analytics, payment, push, crash, maps).",
    "open_source_infra_lib": "Open-source infrastructure library (HTTP, JSON/protobuf, crypto, SQLite, image, zip).",
    "runtime_bridge": "Language/OS runtime bridge, FFI/JNI/ObjC/Swift stdlib wrapper, or compiler glue.",
}

_MODULE_DOMAIN_CHOICES: dict[str, str] = {
    "auth_identity": "Authentication, login, OAuth/JWT, session, biometric, or account identity.",
    "crypto_security": "Cryptography, cipher, key management, signing, hashing, or obfuscation.",
    "network_protocol": "Networking, RPC, HTTP/WebSocket/QUIC transport, or custom framing.",
    "anti_tamper_risk": "Anti-debug, jailbreak/root/Frida detection, integrity check, or risk control.",
    "payment_commerce": "In-app purchase, StoreKit, wallet, billing, or checkout commerce.",
    "storage_database": "Local database, SQLite/CoreData/Realm/MMKV, keychain, or file persistence.",
    "media_codec": "Audio, video, image processing, camera, WebRTC, or media codecs.",
    "webview_bridge": "WebView, JS bridge, deep-link, URL scheme, or hybrid container.",
    "device_privacy": "Device fingerprinting, telemetry IDs, location, contacts, or hardware info.",
    "analytics_telemetry": "Logging, metrics, crash reporting, A/B testing, or event tracking.",
    "ui_navigation": "UI widgets, navigation, themes, animations, or presentation views.",
    "general_utility": "Generic utilities, collections, string/date helpers, or uncategorized infra.",
}

_MODULE_LAYER_CHOICES: dict[str, str] = {
    "entry_surface": "External entry point, exported API, JNI/JS bridge, URL handler, or UI trigger.",
    "domain_service": "Core business service, manager, coordinator, or state machine.",
    "protocol_transport": "Network client, serializer, framing, encryption, or wire protocol layer.",
    "data_storage": "Persistence, cache, database DAO, model repository, or keychain layer.",
    "infra_runtime": "Low-level utility, runtime glue, logging, or foundational infrastructure.",
}


def build_module_clustering_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """3-head 类/类型归属、业务域与架构分层聚类（K=3，单次最多 333 项）。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 3])
    focus_clause = f" Focus context: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"mc_{idx}_owner"] = _choice(
            f"Classify ownership of [{idx}] ({label}).{focus_clause}",
            _MODULE_OWNER_CHOICES,
        )
        questions[f"mc_{idx}_domain"] = _choice(
            f"Classify primary business domain of [{idx}] ({label}).{focus_clause}",
            _MODULE_DOMAIN_CHOICES,
        )
        questions[f"mc_{idx}_layer"] = _choice(
            f"Classify architectural layer of [{idx}] ({label}).{focus_clause}",
            _MODULE_LAYER_CHOICES,
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            owner, owner_conf = _extract_choice(answers.get(f"mc_{idx}_owner"))
            domain, domain_conf = _extract_choice(answers.get(f"mc_{idx}_domain"))
            layer, layer_conf = _extract_choice(answers.get(f"mc_{idx}_layer"))
            avg_conf = round((owner_conf + domain_conf + layer_conf) / 3.0, 4)
            is_noise = owner in {"third_party_commercial_sdk", "runtime_bridge"} or domain in {
                "analytics_telemetry",
                "ui_navigation",
            }
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "owner": owner,
                    "owner_confidence": owner_conf,
                    "domain": domain,
                    "domain_confidence": domain_conf,
                    "layer": layer,
                    "layer_confidence": layer_conf,
                    "is_noise": is_noise,
                    "confidence": avg_conf,
                }
            )
        rows.sort(
            key=lambda r: (
                0 if r["owner"] == "first_party_core" else 1,
                -r["confidence"],
            )
        )
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 2. algo_protocol_id (K = 4: algo_class, op_direction, is_non_standard_or_salted, protocol_core_score)
# ---------------------------------------------------------------------------

_ALGO_CLASS_CHOICES: dict[str, str] = {
    "symmetric_cipher": "AES, ChaCha20, RC4, DES/3DES, SM4, Blowfish, or block/stream cipher.",
    "asymmetric_crypto": "RSA, ECC/ECDSA/ECDH, Ed25519, X25519, or Diffie-Hellman.",
    "hash_mac_kdf": "SHA-256/512, SHA-1, MD5, HMAC, PBKDF2, HKDF, Scrypt, or Argon2.",
    "encoding_serialization": "Base64, Hex, Protobuf, ASN.1/DER, TLV, MsgPack, or JSON codec.",
    "compression": "zlib/gzip/deflate, LZ4, Zstd, Brotli, or Snappy compression.",
    "custom_obfuscated_cipher": "Custom XOR/ARX/Feistel, white-box crypto, or obfuscated transform.",
    "request_signing_protocol": "API request signing, anti-replay token generation, or custom wire protocol.",
    "checksum_crc": "CRC32/CRC16, Adler32, MurmurHash, xxHash, or non-crypto checksum.",
    "not_crypto_or_protocol": "Ordinary non-cryptographic business logic, UI, or runtime glue.",
}

_OP_DIRECTION_CHOICES: dict[str, str] = {
    "encrypt_or_encode": "Encrypts, compresses, serializes, or encodes outbound data.",
    "decrypt_or_decode": "Decrypts, decompresses, parses, or decodes inbound data.",
    "sign_or_mac": "Generates digital signature, HMAC, or request authentication digest.",
    "verify_or_validate": "Verifies signature, certificate, MAC, or integrity check.",
    "key_derive_or_exchange": "Derives, expands, unwraps, or exchanges cryptographic keys.",
    "bidirectional_or_framing": "Handles both directions, key schedule, or general protocol framing.",
    "unknown_or_na": "Direction cannot be determined or not applicable.",
}

_PROTOCOL_CORE_RUBRIC: tuple[str, ...] = (
    "Not cryptographic or protocol logic (unrelated glue, UI, or boilerplate).",
    "Thin wrapper or minor helper calling standard library crypto/encoding.",
    "Supporting protocol helper (header formatting, buffer prep, or constant setup).",
    "Important cryptographic/protocol routine directly transforming sensitive payloads.",
    "Core cryptographic engine, custom cipher, or primary request-signing/framing implementation.",
)


def build_algo_protocol_id_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """4-head 算法与协议识别（K=4，单次最多 250 项）。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 4])
    focus_clause = f" Focus: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"ap_{idx}_class"] = _choice(
            f"Identify the algorithm or protocol class of function [{idx}] ({label}).{focus_clause}",
            _ALGO_CLASS_CHOICES,
        )
        questions[f"ap_{idx}_dir"] = _choice(
            f"Identify the operation direction of function [{idx}] ({label}).",
            _OP_DIRECTION_CHOICES,
        )
        questions[f"ap_{idx}_custom"] = _noul(
            f"Does function [{idx}] ({label}) use non-standard/custom crypto constants, "
            "custom salting/IV mixing, white-box tables, or modified algorithm steps?"
        )
        questions[f"ap_{idx}_core"] = _score(
            f"Rate how central function [{idx}] ({label}) is to the binary's crypto/protocol core.{focus_clause}",
            _PROTOCOL_CORE_RUBRIC,
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            algo_class, algo_conf = _extract_choice(answers.get(f"ap_{idx}_class"))
            op_dir, dir_conf = _extract_choice(answers.get(f"ap_{idx}_dir"))
            non_std_prob, non_std_conf = _extract_noul(answers.get(f"ap_{idx}_custom"))
            core_score, core_conf = _extract_score(answers.get(f"ap_{idx}_core"))
            avg_conf = round((algo_conf + dir_conf + non_std_conf + core_conf) / 4.0, 4)
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "algo_class": algo_class,
                    "algo_class_confidence": algo_conf,
                    "op_direction": op_dir,
                    "op_direction_confidence": dir_conf,
                    "is_non_standard_or_salted": non_std_prob,
                    "is_non_standard_or_salted_confidence": non_std_conf,
                    "protocol_core_score": core_score,
                    "protocol_core_confidence": core_conf,
                    "confidence": avg_conf,
                }
            )
        rows.sort(
            key=lambda r: (r["protocol_core_score"], r["is_non_standard_or_salted"], r["confidence"]),
            reverse=True,
        )
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 3. fun_semantic_naming (K = 3: verb[20], noun[24], high_certainty[noul])
# ---------------------------------------------------------------------------

_NAMING_VERB_CHOICES: dict[str, str] = {
    "init": "Initialize, construct, or set up state.",
    "get": "Retrieve, fetch, or compute a getter value.",
    "set": "Assign, update, or configure a value.",
    "create": "Allocate, build, or instantiate a new object/resource.",
    "parse": "Parse, deserialize, or extract structured fields from input.",
    "serialize": "Serialize, format, or marshal data into wire/storage format.",
    "encrypt": "Encrypt or seal plaintext data.",
    "decrypt": "Decrypt or unseal ciphertext data.",
    "sign": "Compute cryptographic signature or MAC digest.",
    "verify": "Verify signature, trust, integrity, or validity.",
    "hash": "Compute cryptographic or non-cryptographic hash digest.",
    "encode": "Encode or transform representation (Base64/Hex/URL/etc.).",
    "decode": "Decode or reverse representation transform.",
    "send": "Transmit, upload, or dispatch outbound request/packet.",
    "recv": "Receive, read, or ingest inbound response/packet.",
    "load": "Load from disk, database, keychain, or cache.",
    "save": "Persist, write, or store to disk, database, or cache.",
    "check": "Check condition, environment, security policy, or feature flag.",
    "handle": "Handle callback, event, error, or protocol message.",
    "dispatch": "Route, invoke, or dispatch work to sub-handlers.",
}

_NAMING_NOUN_CHOICES: dict[str, str] = {
    "token": "Auth/session/anti-replay token.",
    "session": "User or transport session state.",
    "key": "Cryptographic key, secret, or keychain item.",
    "cipher": "Cipher context, block/stream state, or S-box.",
    "signature": "Cryptographic signature, HMAC, or request sign.",
    "packet": "Network packet, frame, or binary message.",
    "request": "HTTP/RPC outbound request.",
    "response": "HTTP/RPC inbound response.",
    "header": "Protocol/HTTP/binary header.",
    "payload": "Message body or encrypted payload.",
    "config": "Configuration, settings, or feature flags.",
    "cache": "In-memory or disk cache.",
    "database": "SQLite/CoreData/Realm/KV database.",
    "file": "File I/O, path, or bundle resource.",
    "device": "Device fingerprint, hardware ID, or system info.",
    "jailbreak": "Jailbreak, root, or sandbox integrity state.",
    "debugger": "Debugger, ptrace, Frida, or hook detection.",
    "certificate": "TLS certificate, pin, or trust anchor.",
    "webview": "WebView, JS bridge, or URL router.",
    "payment": "IAP, receipt, order, or wallet transaction.",
    "user": "User profile, credentials, or account.",
    "string": "String decoding, obfuscated string, or formatter.",
    "buffer": "Byte buffer, memory block, or stream.",
    "error": "Error reporting, crash log, or guard.",
}


def build_fun_semantic_naming_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """3-head 无符号函数语义命名（verb[20] + noun[24] + high_certainty），高置信才合成名称。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 3])
    focus_clause = f" Context: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"fn_{idx}_verb"] = _choice(
            f"Choose the most accurate action verb for function [{idx}] ({label}).{focus_clause}",
            _NAMING_VERB_CHOICES,
        )
        questions[f"fn_{idx}_noun"] = _choice(
            f"Choose the primary domain noun operated on by function [{idx}] ({label}).{focus_clause}",
            _NAMING_NOUN_CHOICES,
        )
        questions[f"fn_{idx}_certain"] = _noul(
            f"Is the evidence for function [{idx}] ({label}) specific and unambiguous enough "
            "to assign a reliable semantic name (not generic stub or opaque boilerplate)?"
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            verb, verb_conf = _extract_choice(answers.get(f"fn_{idx}_verb"))
            noun, noun_conf = _extract_choice(answers.get(f"fn_{idx}_noun"))
            certainty, cert_conf = _extract_noul(answers.get(f"fn_{idx}_certain"))
            suggested_name: str | None = None
            if (
                verb
                and noun
                and verb_conf >= 0.75
                and noun_conf >= 0.75
                and certainty >= 0.70
            ):
                suggested_name = f"{verb}_{noun}"
            avg_conf = round((verb_conf + noun_conf + cert_conf) / 3.0, 4)
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "verb": verb,
                    "verb_confidence": verb_conf,
                    "noun": noun,
                    "noun_confidence": noun_conf,
                    "high_certainty": certainty,
                    "high_certainty_confidence": cert_conf,
                    "suggested_name": suggested_name,
                    "confidence": avg_conf,
                }
            )
        rows.sort(
            key=lambda r: (
                1 if r["suggested_name"] else 0,
                r["high_certainty"],
                r["confidence"],
            ),
            reverse=True,
        )
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 4. struct_field_roles (K = 2: field_kind[12], lifecycle_access[4])
# ---------------------------------------------------------------------------

_FIELD_KIND_CHOICES: dict[str, str] = {
    "pointer_object": "Pointer to heap object, sub-struct, or class instance.",
    "pointer_vtable_or_fn": "Vtable pointer, function pointer, callback, or ISA pointer.",
    "buffer_or_bytes": "Raw byte buffer, data pointer, or inline byte array.",
    "string_ref": "C-string, NSString, Swift String, or std::string field.",
    "integer_length_or_count": "Length, capacity, size, or element count integer.",
    "flags_or_bitmask": "Bitflags, options mask, or boolean status field.",
    "enum_or_state": "State machine enum, type tag, or mode discriminator.",
    "timestamp_or_id": "Timestamp, nonce, sequence number, or unique identifier.",
    "crypto_key_or_iv": "Cryptographic key material, IV/nonce, S-box, or digest state.",
    "lock_or_sync": "Mutex, spinlock, dispatch queue, or atomic sync primitive.",
    "refcount_or_header": "Reference count, object header, or allocator metadata.",
    "unknown_padding": "Alignment padding, reserved bytes, or insufficient evidence.",
}

_LIFECYCLE_ACCESS_CHOICES: dict[str, str] = {
    "init_once_immutable": "Written once during initialization/construction and read-only afterward.",
    "read_heavy_config": "Mostly read configuration, pointer, or metadata; rarely mutated.",
    "read_write_mutable": "Frequently mutated runtime state, counter, or buffer cursor.",
    "transient_scratch": "Temporary scratch field or short-lived per-operation value.",
}


def build_struct_field_roles_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """2-head 结构体偏移字段语义与生命周期访问模式推断（K=2，单次最多 500 项）。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 2])
    focus_clause = f" Struct context: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"sf_{idx}_kind"] = _choice(
            f"Classify the semantic field kind of struct offset [{idx}] ({label}).{focus_clause}",
            _FIELD_KIND_CHOICES,
        )
        questions[f"sf_{idx}_life"] = _choice(
            f"Classify the lifecycle access pattern of struct offset [{idx}] ({label}).",
            _LIFECYCLE_ACCESS_CHOICES,
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            field_kind, kind_conf = _extract_choice(answers.get(f"sf_{idx}_kind"))
            lifecycle, life_conf = _extract_choice(answers.get(f"sf_{idx}_life"))
            avg_conf = round((kind_conf + life_conf) / 2.0, 4)
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "field_kind": field_kind,
                    "field_kind_confidence": kind_conf,
                    "lifecycle_access": lifecycle,
                    "lifecycle_access_confidence": life_conf,
                    "confidence": avg_conf,
                }
            )
        rows.sort(key=lambda r: r["confidence"], reverse=True)
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 5. callchain_denoise (K = 2: role[7], next_hop_score[1..5])
# ---------------------------------------------------------------------------

_CALLCHAIN_ROLE_CHOICES: dict[str, str] = {
    "core_domain": "Core business logic, protocol state machine, or primary feature implementation.",
    "crypto_codec": "Cryptography, encoding, signing, hashing, or binary serialization.",
    "storage_io": "File, network, database, keychain, or IPC I/O operation.",
    "arc_memory_glue": "ARC retain/release, allocator, C++ STL/Swift runtime stub, or thunk glue.",
    "logging_analytics": "Logging, crash metrics, telemetry, or analytics reporting.",
    "error_guard": "Error formatting, assertion, exception/panic handler, or stack check.",
    "ui_helper": "UI layout, view rendering, animation, or presentation helper.",
}

_NEXT_HOP_RUBRIC: tuple[str, ...] = (
    "Pure noise (ARC/memory glue, logging, error guard, or unrelated UI); do not follow.",
    "Low-priority utility or generic wrapper unlikely to reveal core mechanism.",
    "Moderately informative helper or data accessor worth inspecting if needed.",
    "High-value neighbor directly involved in target logic, crypto, or data flow.",
    "Critical next hop on the exact reverse-engineering path; inspect immediately.",
)

_CALLCHAIN_NOISE_ROLES = frozenset({"arc_memory_glue", "logging_analytics", "error_guard", "ui_helper"})


def build_callchain_denoise_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """2-head 调用图邻接节点降噪与下一跳优先级打分（K=2，单次最多 500 项）。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 2])
    focus_clause = f" Investigation focus: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"cc_{idx}_role"] = _choice(
            f"Classify the call-graph role of neighbor [{idx}] ({label}).",
            _CALLCHAIN_ROLE_CHOICES,
        )
        questions[f"cc_{idx}_hop"] = _score(
            f"Rate how valuable it is to follow neighbor [{idx}] ({label}) next.{focus_clause}",
            _NEXT_HOP_RUBRIC,
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            role, role_conf = _extract_choice(answers.get(f"cc_{idx}_role"))
            hop_score, hop_conf = _extract_score(answers.get(f"cc_{idx}_hop"))
            avg_conf = round((role_conf + hop_conf) / 2.0, 4)
            is_noise = role in _CALLCHAIN_NOISE_ROLES and hop_score <= 2.5
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "role": role,
                    "role_confidence": role_conf,
                    "next_hop_score": hop_score,
                    "next_hop_confidence": hop_conf,
                    "is_noise": is_noise,
                    "confidence": avg_conf,
                }
            )
        rows.sort(key=lambda r: (r["next_hop_score"], r["confidence"]), reverse=True)
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 6. patch_diff_triage (K = 3: change_nature[7], is_high_signal[noul], audit_priority[1..5])
# ---------------------------------------------------------------------------

_CHANGE_NATURE_CHOICES: dict[str, str] = {
    "security_vuln_fix": "Bounds check, input validation, auth fix, memory safety, or vulnerability patch.",
    "crypto_protocol_change": "Key/cipher update, signing algorithm change, TLS pinning, or wire protocol change.",
    "anti_tamper_hardening": "New anti-debug, jailbreak/root/Frida check, obfuscation, or integrity hardening.",
    "new_attack_surface": "New parser, network endpoint, WebView/JNI bridge, IPC handler, or privileged entry.",
    "ordinary_feature": "Normal product feature, UI change, or non-security business logic update.",
    "sdk_upgrade_noise": "Third-party SDK version bump, analytics, or ad library update.",
    "compiler_codegen_shift": "Compiler optimization, inlining shift, register allocation, or address-only churn.",
}

_AUDIT_PRIORITY_RUBRIC: tuple[str, ...] = (
    "Noise: compiler codegen shift or third-party SDK churn; skip manual diffing.",
    "Low priority: ordinary UI or minor feature tweak with minimal security impact.",
    "Medium priority: business logic or helper change worth a quick glance.",
    "High priority: new attack surface, anti-tamper update, or protocol modification.",
    "Critical priority: likely security vulnerability fix, auth bypass patch, or core crypto change.",
)


def build_patch_diff_triage_preset(
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """3-head 跨版本补丁差异分诊（K=3，单次最多 333 项）。"""

    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // 3])
    focus_clause = f" Audit focus: {focus.strip()}." if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        questions[f"pd_{idx}_nature"] = _choice(
            f"Classify the nature of the version change in [{idx}] ({label}).{focus_clause}",
            _CHANGE_NATURE_CHOICES,
        )
        questions[f"pd_{idx}_sig"] = _noul(
            f"Is the change in [{idx}] ({label}) a high-signal security, crypto, anti-tamper, "
            f"or attack-surface modification worth manual reverse engineering?{focus_clause}"
        )
        questions[f"pd_{idx}_prio"] = _score(
            f"Rate the manual security/RE audit priority for changed function [{idx}] ({label}).{focus_clause}",
            _AUDIT_PRIORITY_RUBRIC,
        )

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            nature, nature_conf = _extract_choice(answers.get(f"pd_{idx}_nature"))
            high_sig, sig_conf = _extract_noul(answers.get(f"pd_{idx}_sig"))
            priority, prio_conf = _extract_score(answers.get(f"pd_{idx}_prio"))
            avg_conf = round((nature_conf + sig_conf + prio_conf) / 3.0, 4)
            rows.append(
                {
                    "index": idx,
                    "item": dict(item),
                    "change_nature": nature,
                    "change_nature_confidence": nature_conf,
                    "is_high_signal": high_sig,
                    "is_high_signal_confidence": sig_conf,
                    "audit_priority": priority,
                    "audit_priority_confidence": prio_conf,
                    "confidence": avg_conf,
                }
            )
        rows.sort(
            key=lambda r: (r["audit_priority"], r["is_high_signal"], r["confidence"]),
            reverse=True,
        )
        return rows

    return questions, _postprocess


# ---------------------------------------------------------------------------
# 预设注册表
# ---------------------------------------------------------------------------

PRESET_REGISTRY: dict[str, dict[str, Any]] = {
    "module_clustering": {
        "builder": build_module_clustering_preset,
        "heads_per_item": 3,
        "heads": ("owner", "domain", "layer"),
        "description": "3-head class/type clustering (owner, 12 business domains, 5 arch layers).",
    },
    "algo_protocol_id": {
        "builder": build_algo_protocol_id_preset,
        "heads_per_item": 4,
        "heads": ("algo_class", "op_direction", "is_non_standard_or_salted", "protocol_core_score"),
        "description": "4-head crypto/protocol identification and core scoring.",
    },
    "fun_semantic_naming": {
        "builder": build_fun_semantic_naming_preset,
        "heads_per_item": 3,
        "heads": ("verb", "noun", "high_certainty"),
        "description": "3-head stripped function naming (verb[20] + noun[24] + high_certainty gate).",
    },
    "struct_field_roles": {
        "builder": build_struct_field_roles_preset,
        "heads_per_item": 2,
        "heads": ("field_kind", "lifecycle_access"),
        "description": "2-head struct offset semantic role and lifecycle inference.",
    },
    "callchain_denoise": {
        "builder": build_callchain_denoise_preset,
        "heads_per_item": 2,
        "heads": ("role", "next_hop_score"),
        "description": "2-head call graph neighbor denoising and next-hop priority scoring.",
    },
    "patch_diff_triage": {
        "builder": build_patch_diff_triage_preset,
        "heads_per_item": 3,
        "heads": ("change_nature", "is_high_signal", "audit_priority"),
        "description": "3-head cross-version patch diff classification and audit priority.",
    },
}


def list_presets() -> dict[str, dict[str, Any]]:
    """返回所有内置多头预设的元数据摘要。"""

    return {
        name: {
            "heads_per_item": spec["heads_per_item"],
            "max_items_per_request": MAX_QUESTIONS_PER_REQUEST // int(spec["heads_per_item"]),
            "heads": list(spec["heads"]),
            "description": spec["description"],
        }
        for name, spec in PRESET_REGISTRY.items()
    }


def get_preset_spec(preset_name: str) -> dict[str, Any] | None:
    return PRESET_REGISTRY.get(preset_name.strip().lower())


def build_preset(
    preset_name: str,
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    """根据预设名构建 `(questions_dict, postprocessor)`。"""

    spec = get_preset_spec(preset_name)
    if spec is None:
        valid = ", ".join(sorted(PRESET_REGISTRY))
        raise ValueError(f"Unknown triage preset '{preset_name}'. Available presets: {valid}")
    builder: PresetBuilder = spec["builder"]
    return builder(items, focus=focus, index_offset=index_offset)
