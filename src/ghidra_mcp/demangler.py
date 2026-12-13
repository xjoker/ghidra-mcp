"""统一多语言符号反重整器：支持 Swift、MSVC、Itanium C++ 与 Rust。"""

from __future__ import annotations

from collections.abc import Sequence
import re
import sys
from typing import Any

from . import swift_demangler

MAX_DEMANGLE_NAMES = 500
SCHEMES: frozenset[str] = frozenset({"auto", "swift", "msvc", "itanium", "rust"})

_SWIFT_PREFIXES = ("$s", "$S", "_$s", "_$S", "_T")
_RUST_LEGACY_HASH = re.compile(r"17h[0-9a-f]{16}E$")
_RUST_ESCAPES: tuple[tuple[str, str], ...] = (
    ("$SP$", "@"), ("$BP$", "*"), ("$RF$", "&"), ("$LT$", "<"), ("$GT$", ">"), ("$LP$", "("),
    ("$RP$", ")"), ("$C$", ","), ("$u20$", " "), ("$u27$", "'"), ("$u3b$", ";"), ("$u5b$", "["),
    ("$u5d$", "]"), ("$u7b$", "{"), ("$u7d$", "}"), ("$u7e$", "~"), ("..", "::"),
)
_ITANIUM_BUILTIN_TYPES: dict[str, str] = {
    "v": "void", "b": "bool", "c": "char", "a": "signed char", "h": "unsigned char", "s": "short",
    "t": "unsigned short", "i": "int", "j": "unsigned int", "l": "long", "m": "unsigned long",
    "x": "long long", "y": "unsigned long long", "f": "float", "d": "double", "e": "long double", "w": "wchar_t",
}
_ITANIUM_SPECIALS = (("TV", "vtable for "), ("TI", "typeinfo for "), ("TS", "typeinfo name for "), ("TT", "VTT for "), ("Th", "non-virtual thunk to "))
_MSVC_SPECIALS = (
    ("??_7", lambda p: f"{'::'.join(p)}::`vftable'"),
    ("??_R4", lambda p: f"{'::'.join(p)}::`RTTI Complete Object Locator'"),
    ("??_R0", lambda p: f"{'::'.join(p)} `RTTI Type Descriptor'"),
    ("??0", lambda p: f"{'::'.join(p)}::{p[-1]}()"),
    ("??1", lambda p: f"{'::'.join(p)}::~{p[-1]}()"),
)


def _jvm_started() -> bool:
    jpype = sys.modules.get("jpype")
    return bool(jpype is not None and jpype.isJVMStarted())


def detect_scheme(name: str) -> str:
    stripped = name.strip()
    if not stripped:
        return "unknown"
    if stripped.startswith(_SWIFT_PREFIXES):
        return "swift"
    if stripped.startswith("?"):
        return "msvc"
    if stripped.startswith(("_R", "__R")) or (stripped.startswith(("_ZN", "__ZN")) and _RUST_LEGACY_HASH.search(stripped)):
        return "rust"
    return "itanium" if stripped.startswith(("_Z", "__Z")) else "unknown"


def _parse_swift_expanded(mangled: str, expanded: str) -> str | None:
    lines = [line.strip() for line in expanded.splitlines() if line.strip()]
    if not lines:
        return None
    if lines[0] == f"Demangling for {mangled}":
        for line in reversed(lines[1:]):
            if not line.startswith("kind="):
                return None if line == mangled else line
        return None
    return None if lines[-1] == mangled else lines[-1]


def _read_len_prefixed(text: str, pos: int) -> tuple[str | None, int]:
    if pos >= len(text) or not text[pos].isdigit():
        return None, pos
    end = pos
    while end < len(text) and text[end].isdigit():
        end += 1
    length = int(text[pos:end])
    stop = end + length
    return (text[end:stop], stop) if length > 0 and stop <= len(text) else (None, pos)


def _parse_itanium_name(body: str, pos: int) -> tuple[list[str], int]:
    parts: list[str] = []
    if pos < len(body) and body[pos] == "N":
        pos += 1
        while pos < len(body) and body[pos] in "KVrRO":
            pos += 1
        while pos < len(body) and body[pos] != "E":
            two = body[pos : pos + 2]
            if two in {"C1", "C2", "C3"} and parts:
                parts.append(parts[-1])
                pos += 2
            elif two in {"D0", "D1", "D2"} and parts:
                parts.append(f"~{parts[-1]}")
                pos += 2
            else:
                seg, next_pos = _read_len_prefixed(body, pos)
                if seg is None:
                    break
                parts.append(seg)
                pos = next_pos
        return parts, pos + (1 if pos < len(body) and body[pos] == "E" else 0)
    seg, next_pos = _read_len_prefixed(body, pos)
    return ([seg], next_pos) if seg is not None else (parts, pos)


def _parse_itanium_params(body: str, pos: int) -> str:
    params: list[str] = []
    while pos < len(body):
        prefix = ""
        while pos < len(body) and body[pos] in "PKR":
            ch, pos = body[pos], pos + 1
            prefix = ("const " + prefix) if ch == "K" else (prefix + ("*" if ch == "P" else "&"))
        if pos >= len(body):
            break
        code = body[pos]
        if code in _ITANIUM_BUILTIN_TYPES:
            base, pos = _ITANIUM_BUILTIN_TYPES[code], pos + 1
        elif code.isdigit():
            base, pos = _read_len_prefixed(body, pos)
            if base is None:
                break
        else:
            break
        params.append(f"const {base}{prefix[6:]}" if prefix.startswith("const ") else f"{base}{prefix}")
    return "()" if params == ["void"] else (f"({', '.join(params)})" if params else "")


def _python_demangle_itanium(name: str) -> str | None:
    body = name[2:] if name.startswith("_Z") else name[3:] if name.startswith("__Z") else ""
    if not body:
        return None
    for prefix, label in _ITANIUM_SPECIALS:
        if body.startswith(prefix):
            parts, _ = _parse_itanium_name(body, len(prefix))
            return f"{label}{'::'.join(parts)}" if parts else None
    parts, pos = _parse_itanium_name(body, 0)
    return f"{'::'.join(parts)}{_parse_itanium_params(body, pos)}" if parts else None


def _python_demangle_rust(name: str) -> str | None:
    if name.startswith(("_ZN", "__ZN")):
        pos, parts = (3 if name.startswith("_ZN") else 4), []
        while pos < len(name) and name[pos] != "E":
            seg, pos = _read_len_prefixed(name, pos)
            if seg is None:
                return None
            parts.append(seg)
        if not parts:
            return None
        if len(parts) > 1 and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
            parts.pop()
        out = []
        for seg in parts:
            for tok, rep in _RUST_ESCAPES:
                seg = seg.replace(tok, rep)
            out.append(seg)
        return "::".join(out)
    if name.startswith(("_R", "__R")):
        body, parts, pos = (name[2:] if name.startswith("_R") else name[3:]), [], 0
        while pos < len(body):
            if body[pos] == "s" and (end := body.find("_", pos + 1)) != -1 and all(c.isalnum() for c in body[pos + 1 : end]):
                pos = end + 1
                continue
            if body[pos].isdigit():
                seg, next_pos = _read_len_prefixed(body, pos)
                if seg is not None:
                    parts.append(seg)
                    pos = next_pos
                    continue
            pos += 1
        return "::".join(parts) if parts else None
    return None


def _msvc_split_qualified(raw: str) -> list[str]:
    return [seg for seg in reversed(raw.split("@")) if seg]


def _python_demangle_msvc(name: str) -> str | None:
    if not name.startswith("?"):
        return None
    for prefix, fmt in _MSVC_SPECIALS:
        if name.startswith(prefix):
            inner = name[len(prefix) :]
            if prefix == "??_R0" and inner.startswith(("?AV", "?AU")):
                inner = inner[3:]
            parts = _msvc_split_qualified(inner.partition("@@")[0])
            return fmt(parts) if parts else None
    head, sep, _ = name[1:].partition("@@")
    parts = _msvc_split_qualified(head) if sep and head else []
    return "::".join(parts) if parts else None


def _ghidra_demangle(name: str, backends: tuple[tuple[str, str, str], ...], fallback: Any) -> tuple[str | None, str]:
    if _jvm_started():
        for module_name, class_name, backend in backends:
            try:
                obj = getattr(__import__(module_name, fromlist=[class_name]), class_name)().demangle(name)
                if obj is not None:
                    get_sig = getattr(obj, "getSignature", None)
                    text = (str(get_sig(False)) if callable(get_sig) else str(obj)).strip()
                    if text and text != name:
                        return text, backend
            except Exception:
                continue
    return fallback(name), "python-fallback"


_NON_SWIFT_SCHEMES: dict[str, tuple[tuple[tuple[str, str, str], ...], Any, str]] = {
    "msvc": ((("ghidra.app.util.demangler.microsoft", "MicrosoftDemangler", "ghidra-microsoft"),), _python_demangle_msvc, "无法还原 MSVC 重整名"),
    "itanium": ((("ghidra.app.util.demangler.gnu", "GnuDemangler", "ghidra-gnu"),), _python_demangle_itanium, "无法还原 Itanium C++ 重整名"),
    "rust": (
        (("ghidra.app.util.demangler.rust", "RustDemangler", "ghidra-rust"), ("ghidra.app.util.demangler.gnu", "GnuDemangler", "ghidra-gnu")),
        _python_demangle_rust, "无法还原 Rust 重整名",
    ),
}


def demangle_names(names: Sequence[str], *, scheme: str = "auto") -> list[dict[str, object]]:
    """批量还原多语言重整符号（最多 500 条），支持 auto/swift/msvc/itanium/rust。"""
    norm = scheme.strip().lower()
    if norm not in SCHEMES:
        raise ValueError(f"scheme 必须是 {', '.join(sorted(SCHEMES))} 之一")
    if not 1 <= len(names) <= MAX_DEMANGLE_NAMES:
        raise ValueError(f"names 必须包含 1 到 {MAX_DEMANGLE_NAMES} 个名称")

    results: list[dict[str, object]] = []
    swift_indices, swift_inputs = [], []
    for index, raw in enumerate(names):
        if not isinstance(raw, str):
            raise ValueError("names 只能包含字符串")
        stripped = raw.strip()
        if not stripped or any(ch in raw for ch in "\n\r\x00"):
            results.append({"mangled": raw, "scheme": norm if norm != "auto" else "unknown", "demangled": None, "backend": "none", "error": "名称为空或含换行/NUL"})
            continue
        resolved = detect_scheme(stripped) if norm == "auto" else norm
        if resolved == "swift":
            swift_indices.append(index)
            swift_inputs.append(stripped)
            results.append({"mangled": raw, "scheme": "swift", "demangled": None, "backend": "swift-demangle", "error": None})
        elif resolved in _NON_SWIFT_SCHEMES:
            backends, fallback, err_msg = _NON_SWIFT_SCHEMES[resolved]
            demangled, backend = _ghidra_demangle(stripped, backends, fallback)
            results.append({"mangled": raw, "scheme": resolved, "demangled": demangled, "backend": backend if demangled is not None else "none", "error": None if demangled is not None else err_msg})
        else:
            results.append({"mangled": raw, "scheme": "unknown", "demangled": None, "backend": "none", "error": "未识别的重整命名规则"})

    if swift_inputs:
        try:
            expanded = swift_demangler.expand_many(swift_inputs)
        except swift_demangler.SwiftDemanglerError as error:
            for idx in swift_indices:
                results[idx]["backend"], results[idx]["error"] = "none", str(error)
        else:
            for idx, stripped in zip(swift_indices, swift_inputs):
                raw_exp = expanded.get(stripped)
                demangled = _parse_swift_expanded(stripped, raw_exp) if isinstance(raw_exp, str) else None
                if demangled is not None:
                    results[idx]["demangled"] = demangled
                else:
                    results[idx]["backend"], results[idx]["error"] = "none", "不是可识别的 Swift 重整名"
    return results
