"""多头并行分诊预设与反编译样板代码清理器（面向 gemini-decision-1）。"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from functools import partial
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
    r"[A-Za-z_][A-Za-z0-9_]*)\s*(?:\*+\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\d+\s*\])?"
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
    skip_canary = False
    canary_depth = 0

    def _flush_decl() -> None:
        if len(decl_run) < 3:
            cleaned.extend(decl_run)
        decl_run.clear()

    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if not stripped:
            if not decl_run and cleaned and cleaned[-1] != "":
                cleaned.append("")
            continue
        if skip_canary:
            canary_depth += stripped.count("{") - stripped.count("}")
            if canary_depth <= 0 or "__stack_chk_fail" in stripped:
                skip_canary, canary_depth = False, 0
            continue
        if _STACK_GUARD_LINE_RE.search(stripped):
            _flush_decl()
            continue
        if _CANARY_IF_START_RE.match(stripped) and "stack_chk_fail" in "\n".join(raw_lines[idx : idx + 4]):
            _flush_decl()
            canary_depth = (stripped.count("{") - stripped.count("}")) if "{" in stripped else 0
            skip_canary = not ("{" in stripped and canary_depth <= 0)
            continue
        if _ARC_CALL_RE.match(stripped) or (_COMMENT_ONLY_RE.match(stripped) and ("WARNING:" in stripped or "/* WARNING" in stripped)):
            continue
        if idx > 0 and "=" not in stripped and "(" not in stripped and _EMPTY_DECL_LINE_RE.match(stripped):
            decl_run.append(line)
            continue
        _flush_decl()
        cleaned.append(line)

    _flush_decl()
    result = "\n".join(ln for ln in (re.sub(r"[ \t]+", " ", x).strip() for x in cleaned) if ln)
    return result[:max_chars] if max_chars > 0 and len(result) > max_chars else result


# ---------------------------------------------------------------------------
# 通用多头预设构建器
# ---------------------------------------------------------------------------


def _extract_head(kind: str, ans: Mapping[str, Any] | None) -> tuple[Any, float]:
    if not isinstance(ans, Mapping):
        return (None, 0.0) if kind == "choice" else (0.0, 0.0)
    conf = round(float(ans.get("confidence", 0.0)), 4)
    if kind == "choice":
        val = ans.get("choice")
        return (str(val) if val is not None else None), conf
    if kind == "noul":
        return round(float(ans.get("noul", 0.0)), 4), conf
    raw = ans.get("score")
    return (round(float(raw) + 1.0, 4) if isinstance(raw, (int, float)) else 0.0), conf


def _make_question(kind: str, instructions: str, criteria: Any) -> dict[str, Any]:
    if kind == "noul":
        return {"type": "noul", "instructions": instructions}
    return {"type": kind, "instructions": instructions, "criteria": dict(criteria) if kind == "choice" else list(criteria)}


def _item_label(item: Mapping[str, Any], idx: int) -> str:
    for key in ("name", "class_name", "symbol", "selector", "address", "entry_point", "offset"):
        val = item.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()[:120]
    return f"item_{idx}"


# ---------------------------------------------------------------------------
# 声明式预设表
# ---------------------------------------------------------------------------

_CALLCHAIN_NOISE_ROLES = frozenset({"arc_memory_glue", "logging_analytics", "error_guard", "ui_helper"})
_OBFUSCATED_KINDS = frozenset({"ollvm_cff", "custom_vm", "packed_or_encrypted"})

_PRESET_SPECS: dict[str, dict[str, Any]] = {
    "module_clustering": {
        "prefix": "mc",
        "focus_fmt": " Focus context: {focus}.",
        "description": "3-head class/type clustering (owner, 12 business domains, 5 arch layers).",
        "heads": (
            ("owner", "owner", "choice", "Classify ownership of [{idx}] ({label}).{focus}", {
                "first_party_core": "First-party core business logic, proprietary protocol, or domain engine.",
                "first_party_ui_glue": "First-party UI view, view controller, layout, animation, or glue delegate.",
                "third_party_commercial_sdk": "Commercial third-party SDK (ads, analytics, payment, push, crash, maps).",
                "open_source_infra_lib": "Open-source infrastructure library (HTTP, JSON/protobuf, crypto, SQLite, image, zip).",
                "runtime_bridge": "Language/OS runtime bridge, FFI/JNI/ObjC/Swift stdlib wrapper, or compiler glue.",
            }),
            ("domain", "domain", "choice", "Classify primary business domain of [{idx}] ({label}).{focus}", {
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
            }),
            ("layer", "layer", "choice", "Classify architectural layer of [{idx}] ({label}).{focus}", {
                "entry_surface": "External entry point, exported API, JNI/JS bridge, URL handler, or UI trigger.",
                "domain_service": "Core business service, manager, coordinator, or state machine.",
                "protocol_transport": "Network client, serializer, framing, encryption, or wire protocol layer.",
                "data_storage": "Persistence, cache, database DAO, model repository, or keychain layer.",
                "infra_runtime": "Low-level utility, runtime glue, logging, or foundational infrastructure.",
            }),
        ),
        "derive": lambda r: {"is_noise": r["owner"] in {"third_party_commercial_sdk", "runtime_bridge"} or r["domain"] in {"analytics_telemetry", "ui_navigation"}},
        "sort_key": lambda r: (0 if r["owner"] == "first_party_core" else 1, -r["confidence"]),
        "reverse": False,
    },
    "algo_protocol_id": {
        "prefix": "ap",
        "focus_fmt": " Focus: {focus}.",
        "description": "4-head crypto/protocol identification and core scoring.",
        "heads": (
            ("class", "algo_class", "choice", "Identify the algorithm or protocol class of function [{idx}] ({label}).{focus}", {
                "symmetric_cipher": "AES, ChaCha20, RC4, DES/3DES, SM4, Blowfish, or block/stream cipher.",
                "asymmetric_crypto": "RSA, ECC/ECDSA/ECDH, Ed25519, X25519, or Diffie-Hellman.",
                "hash_mac_kdf": "SHA-256/512, SHA-1, MD5, HMAC, PBKDF2, HKDF, Scrypt, or Argon2.",
                "encoding_serialization": "Base64, Hex, Protobuf, ASN.1/DER, TLV, MsgPack, or JSON codec.",
                "compression": "zlib/gzip/deflate, LZ4, Zstd, Brotli, or Snappy compression.",
                "custom_obfuscated_cipher": "Custom XOR/ARX/Feistel, white-box crypto, or obfuscated transform.",
                "request_signing_protocol": "API request signing, anti-replay token generation, or custom wire protocol.",
                "checksum_crc": "CRC32/CRC16, Adler32, MurmurHash, xxHash, or non-crypto checksum.",
                "not_crypto_or_protocol": "Ordinary non-cryptographic business logic, UI, or runtime glue.",
            }),
            ("dir", "op_direction", "choice", "Identify the operation direction of function [{idx}] ({label}).", {
                "encrypt_or_encode": "Encrypts, compresses, serializes, or encodes outbound data.",
                "decrypt_or_decode": "Decrypts, decompresses, parses, or decodes inbound data.",
                "sign_or_mac": "Generates digital signature, HMAC, or request authentication digest.",
                "verify_or_validate": "Verifies signature, certificate, MAC, or integrity check.",
                "key_derive_or_exchange": "Derives, expands, unwraps, or exchanges cryptographic keys.",
                "bidirectional_or_framing": "Handles both directions, key schedule, or general protocol framing.",
                "unknown_or_na": "Direction cannot be determined or not applicable.",
            }),
            ("custom", "is_non_standard_or_salted", "noul", "Does function [{idx}] ({label}) use non-standard/custom crypto constants, custom salting/IV mixing, white-box tables, or modified algorithm steps?", None),
            ("core", "protocol_core_score", "score", "Rate how central function [{idx}] ({label}) is to the binary's crypto/protocol core.{focus}", (
                "Not cryptographic or protocol logic (unrelated glue, UI, or boilerplate).",
                "Thin wrapper or minor helper calling standard library crypto/encoding.",
                "Supporting protocol helper (header formatting, buffer prep, or constant setup).",
                "Important cryptographic/protocol routine directly transforming sensitive payloads.",
                "Core cryptographic engine, custom cipher, or primary request-signing/framing implementation.",
            )),
        ),
        "sort_key": lambda r: (r["protocol_core_score"], r["is_non_standard_or_salted"], r["confidence"]),
        "reverse": True,
    },
    "fun_semantic_naming": {
        "prefix": "fn",
        "focus_fmt": " Context: {focus}.",
        "description": "3-head stripped function naming (verb[20] + noun[24] + high_certainty gate).",
        "heads": (
            ("verb", "verb", "choice", "Choose the most accurate action verb for function [{idx}] ({label}).{focus}", {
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
            }),
            ("noun", "noun", "choice", "Choose the primary domain noun operated on by function [{idx}] ({label}).{focus}", {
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
            }),
            ("certain", "high_certainty", "noul", "Is the evidence for function [{idx}] ({label}) specific and unambiguous enough to assign a reliable semantic name (not generic stub or opaque boilerplate)?", None),
        ),
        "derive": lambda r: {"suggested_name": f"{r['verb']}_{r['noun']}" if (r["verb"] and r["noun"] and r["verb_confidence"] >= 0.75 and r["noun_confidence"] >= 0.75 and r["high_certainty"] >= 0.70) else None},
        "sort_key": lambda r: (1 if r["suggested_name"] else 0, r["high_certainty"], r["confidence"]),
        "reverse": True,
    },
    "struct_field_roles": {
        "prefix": "sf",
        "focus_fmt": " Struct context: {focus}.",
        "description": "2-head struct offset semantic role and lifecycle inference.",
        "heads": (
            ("kind", "field_kind", "choice", "Classify the semantic field kind of struct offset [{idx}] ({label}).{focus}", {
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
            }),
            ("life", "lifecycle_access", "choice", "Classify the lifecycle access pattern of struct offset [{idx}] ({label}).", {
                "init_once_immutable": "Written once during initialization/construction and read-only afterward.",
                "read_heavy_config": "Mostly read configuration, pointer, or metadata; rarely mutated.",
                "read_write_mutable": "Frequently mutated runtime state, counter, or buffer cursor.",
                "transient_scratch": "Temporary scratch field or short-lived per-operation value.",
            }),
        ),
        "sort_key": lambda r: r["confidence"],
        "reverse": True,
    },
    "callchain_denoise": {
        "prefix": "cc",
        "focus_fmt": " Investigation focus: {focus}.",
        "description": "2-head call graph neighbor denoising and next-hop priority scoring.",
        "heads": (
            ("role", "role", "choice", "Classify the call-graph role of neighbor [{idx}] ({label}).", {
                "core_domain": "Core business logic, protocol state machine, or primary feature implementation.",
                "crypto_codec": "Cryptography, encoding, signing, hashing, or binary serialization.",
                "storage_io": "File, network, database, keychain, or IPC I/O operation.",
                "arc_memory_glue": "ARC retain/release, allocator, C++ STL/Swift runtime stub, or thunk glue.",
                "logging_analytics": "Logging, crash metrics, telemetry, or analytics reporting.",
                "error_guard": "Error formatting, assertion, exception/panic handler, or stack check.",
                "ui_helper": "UI layout, view rendering, animation, or presentation helper.",
            }),
            ("hop", "next_hop_score", "score", "Rate how valuable it is to follow neighbor [{idx}] ({label}) next.{focus}", (
                "Pure noise (ARC/memory glue, logging, error guard, or unrelated UI); do not follow.",
                "Low-priority utility or generic wrapper unlikely to reveal core mechanism.",
                "Moderately informative helper or data accessor worth inspecting if needed.",
                "High-value neighbor directly involved in target logic, crypto, or data flow.",
                "Critical next hop on the exact reverse-engineering path; inspect immediately.",
            )),
        ),
        "derive": lambda r: {"is_noise": r["role"] in _CALLCHAIN_NOISE_ROLES and r["next_hop_score"] <= 2.5},
        "sort_key": lambda r: (r["next_hop_score"], r["confidence"]),
        "reverse": True,
    },
    "patch_diff_triage": {
        "prefix": "pd",
        "focus_fmt": " Audit focus: {focus}.",
        "description": "3-head cross-version patch diff classification and audit priority.",
        "heads": (
            ("nature", "change_nature", "choice", "Classify the nature of the version change in [{idx}] ({label}).{focus}", {
                "security_vuln_fix": "Bounds check, input validation, auth fix, memory safety, or vulnerability patch.",
                "crypto_protocol_change": "Key/cipher update, signing algorithm change, TLS pinning, or wire protocol change.",
                "anti_tamper_hardening": "New anti-debug, jailbreak/root/Frida check, obfuscation, or integrity hardening.",
                "new_attack_surface": "New parser, network endpoint, WebView/JNI bridge, IPC handler, or privileged entry.",
                "ordinary_feature": "Normal product feature, UI change, or non-security business logic update.",
                "sdk_upgrade_noise": "Third-party SDK version bump, analytics, or ad library update.",
                "compiler_codegen_shift": "Compiler optimization, inlining shift, register allocation, or address-only churn.",
            }),
            ("sig", "is_high_signal", "noul", "Is the change in [{idx}] ({label}) a high-signal security, crypto, anti-tamper, or attack-surface modification worth manual reverse engineering?{focus}", None),
            ("prio", "audit_priority", "score", "Rate the manual security/RE audit priority for changed function [{idx}] ({label}).{focus}", (
                "Noise: compiler codegen shift or third-party SDK churn; skip manual diffing.",
                "Low priority: ordinary UI or minor feature tweak with minimal security impact.",
                "Medium priority: business logic or helper change worth a quick glance.",
                "High priority: new attack surface, anti-tamper update, or protocol modification.",
                "Critical priority: likely security vulnerability fix, auth bypass patch, or core crypto change.",
            )),
        ),
        "sort_key": lambda r: (r["audit_priority"], r["is_high_signal"], r["confidence"]),
        "reverse": True,
    },
    "obfuscation_kind": {
        "prefix": "ob",
        "focus_fmt": " Deobfuscation focus: {focus}.",
        "description": "2-head obfuscation classification (normal switch, OLLVM CFF, custom VM, packed) and deobfuscation budget priority.",
        "heads": (
            ("kind", "obfuscation_kind", "choice", "Classify the obfuscation or control-flow kind of function [{idx}] ({label}).{focus}", {
                "normal_switch": "Legitimate protocol state machine, parser, command dispatcher, or compiler-generated switch table without obfuscation.",
                "ollvm_cff": "OLLVM control-flow flattening (CFF) with a dispatcher loop and randomized/hashed state variable updates.",
                "custom_vm": "Custom bytecode VM interpreter loop fetching virtual opcodes and dispatching to handler routines.",
                "packed_or_encrypted": "Self-modifying code, runtime decryption/unpacking stub, or encrypted payload loader.",
            }),
            ("prio", "deobf_priority_score", "score", "Rate how worthy function [{idx}] ({label}) is of manual/automated deobfuscation budget.{focus}", (
                "Not obfuscated or pure noise (normal switch/parser or boilerplate); skip deobfuscation.",
                "Low priority: mild obfuscation or peripheral helper unlikely to hold core secrets.",
                "Medium priority: moderately obfuscated logic worth simplifying if on the target call path.",
                "High priority: strongly flattened CFF or packed stub likely protecting security/protocol logic.",
                "Critical priority: core custom VM interpreter or heavily protected crypto/anti-tamper engine; prioritize immediately.",
            )),
        ),
        "derive": lambda r: {"is_obfuscated": r["obfuscation_kind"] in _OBFUSCATED_KINDS},
        "sort_key": lambda r: (r["deobf_priority_score"], 1 if r["is_obfuscated"] else 0, r["confidence"]),
        "reverse": True,
    },
    "vm_handler_semantics": {
        "prefix": "vh",
        "focus_fmt": " VM focus: {focus}.",
        "description": "2-head VM handler semantic classification (6 categories) and non-trivial semantic work gate.",
        "heads": (
            ("sem", "handler_kind", "choice", "Classify the primary semantic category of VM handler slice [{idx}] ({label}).{focus}", {
                "arith_logic": "Arithmetic, bitwise logic, shift, rotate, multiply/divide, or flag-computing VM instruction.",
                "mem_access": "Virtual register/stack load, store, pointer dereference, array indexing, or buffer copy.",
                "control_flow": "Virtual jump, conditional branch, call/return, comparison-driven PC update, or loop control.",
                "jni_or_ext_call": "JNI bridge, ObjC/Swift runtime call, libc/syscall, or external native function invocation.",
                "crypto_or_hash": "Cryptographic primitive, S-box/table lookup, hash round, XOR-keyed transform, or checksum.",
                "dispatcher_glue": "Pure bytecode fetch, PC increment, NOP, handler-table jump, or dispatcher bookkeeping glue.",
            }),
            ("work", "is_non_trivial", "noul", "Does VM handler slice [{idx}] ({label}) perform non-trivial semantic work (not empty dispatcher glue, NOP, or pure PC bookkeeping)?{focus}", None),
        ),
        "derive": lambda r: {"is_noise": r["handler_kind"] == "dispatcher_glue" and r["is_non_trivial"] < 0.5},
        "sort_key": lambda r: (r["is_non_trivial"], 0 if r["handler_kind"] == "dispatcher_glue" else 1, r["confidence"]),
        "reverse": True,
    },
}


def _build_from_spec(
    spec: Mapping[str, Any],
    items: Sequence[Mapping[str, Any]],
    *,
    focus: str | None = None,
    index_offset: int = 0,
) -> tuple[dict[str, dict[str, Any]], Postprocessor]:
    heads: tuple[tuple[str, str, str, str, Any], ...] = spec["heads"]
    prefix: str = spec["prefix"]
    capped = list(items[: MAX_QUESTIONS_PER_REQUEST // len(heads)])
    focus_clause = spec["focus_fmt"].format(focus=focus.strip()) if focus and focus.strip() else ""
    questions: dict[str, dict[str, Any]] = {}
    for offset, item in enumerate(capped):
        idx = index_offset + offset
        label = _item_label(item, idx)
        for suffix, _field, kind, tmpl, criteria in heads:
            questions[f"{prefix}_{idx}_{suffix}"] = _make_question(
                kind, tmpl.format(idx=idx, label=label, focus=focus_clause), criteria
            )

    derive = spec.get("derive")
    sort_key = spec["sort_key"]
    reverse = bool(spec["reverse"])

    def _postprocess(answers: Mapping[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset, item in enumerate(capped):
            idx = index_offset + offset
            row: dict[str, Any] = {"index": idx, "item": dict(item)}
            conf_sum = 0.0
            for suffix, field, kind, _tmpl, _criteria in heads:
                val, conf = _extract_head(kind, answers.get(f"{prefix}_{idx}_{suffix}"))
                row[field] = val
                row[f"{field.removesuffix('_score')}_confidence"] = conf
                conf_sum += conf
            if derive is not None:
                row.update(derive(row))
            row["confidence"] = round(conf_sum / float(len(heads)), 4)
            rows.append(row)
        rows.sort(key=sort_key, reverse=reverse)
        return rows

    return questions, _postprocess


PRESET_REGISTRY: dict[str, dict[str, Any]] = {
    name: {
        "builder": partial(_build_from_spec, spec),
        "heads_per_item": len(spec["heads"]),
        "heads": tuple(h[1] for h in spec["heads"]),
        "description": spec["description"],
    }
    for name, spec in _PRESET_SPECS.items()
}

build_module_clustering_preset = PRESET_REGISTRY["module_clustering"]["builder"]
build_algo_protocol_id_preset = PRESET_REGISTRY["algo_protocol_id"]["builder"]
build_fun_semantic_naming_preset = PRESET_REGISTRY["fun_semantic_naming"]["builder"]
build_struct_field_roles_preset = PRESET_REGISTRY["struct_field_roles"]["builder"]
build_callchain_denoise_preset = PRESET_REGISTRY["callchain_denoise"]["builder"]
build_patch_diff_triage_preset = PRESET_REGISTRY["patch_diff_triage"]["builder"]
build_obfuscation_kind_preset = PRESET_REGISTRY["obfuscation_kind"]["builder"]
build_vm_handler_semantics_preset = PRESET_REGISTRY["vm_handler_semantics"]["builder"]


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
