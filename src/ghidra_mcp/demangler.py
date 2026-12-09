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
    ("$SP$", "@"),
    ("$BP$", "*"),
    ("$RF$", "&"),
    ("$LT$", "<"),
    ("$GT$", ">"),
    ("$LP$", "("),
    ("$RP$", ")"),
    ("$C$", ","),
    ("$u20$", " "),
    ("$u27$", "'"),
    ("$u3b$", ";"),
    ("$u5b$", "["),
    ("$u5d$", "]"),
    ("$u7b$", "{"),
    ("$u7d$", "}"),
    ("$u7e$", "~"),
    ("..", "::"),
)
_ITANIUM_BUILTIN_TYPES: dict[str, str] = {
    "v": "void",
    "b": "bool",
    "c": "char",
    "a": "signed char",
    "h": "unsigned char",
    "s": "short",
    "t": "unsigned short",
    "i": "int",
    "j": "unsigned int",
    "l": "long",
    "m": "unsigned long",
    "x": "long long",
    "y": "unsigned long long",
    "f": "float",
    "d": "double",
    "e": "long double",
    "w": "wchar_t",
}


def _jvm_started() -> bool:
    jpype = sys.modules.get("jpype")
    return bool(jpype is not None and jpype.isJVMStarted())


def detect_scheme(name: str) -> str:
    """按符号前缀与形态推断重整方案。"""

    stripped = name.strip()
    if not stripped:
        return "unknown"
    if stripped.startswith(_SWIFT_PREFIXES):
        return "swift"
    if stripped.startswith("?"):
        return "msvc"
    if stripped.startswith(("_R", "__R")):
        return "rust"
    if stripped.startswith(("_ZN", "__ZN")) and _RUST_LEGACY_HASH.search(stripped):
        return "rust"
    if stripped.startswith(("_Z", "__Z")):
        return "itanium"
    return "unknown"


def _parse_swift_expanded(mangled: str, expanded: str) -> str | None:
    """从 swift-demangle --compact --expand 输出中提取还原后的紧凑签名。"""

    lines = [line.strip() for line in expanded.splitlines() if line.strip()]
    if not lines:
        return None
    header = f"Demangling for {mangled}"
    if lines[0] == header:
        # --compact --expand 的最后一行通常是紧凑还原名（非 AST kind= 行）。
        for line in reversed(lines[1:]):
            if not line.startswith("kind="):
                return None if line == mangled else line
        return None
    candidate = lines[-1]
    return None if candidate == mangled else candidate


def _read_len_prefixed(text: str, pos: int) -> tuple[str | None, int]:
    """读取 Itanium / Rust 风格的长度前缀标识符。"""

    if pos >= len(text) or not text[pos].isdigit():
        return None, pos
    end_digits = pos
    while end_digits < len(text) and text[end_digits].isdigit():
        end_digits += 1
    length = int(text[pos:end_digits])
    start = end_digits
    stop = start + length
    if length <= 0 or stop > len(text):
        return None, pos
    return text[start:stop], stop


def _parse_itanium_name(body: str, pos: int) -> tuple[list[str], int]:
    """解析 Itanium C++ 嵌套名或单段名，返回作用域片段列表与下一位置。"""

    parts: list[str] = []
    if pos < len(body) and body[pos] == "N":
        pos += 1
        # 跳过限定符（K=const, V=volatile, r=restrict, R/O=ref）
        while pos < len(body) and body[pos] in "KVrRO":
            pos += 1
        while pos < len(body) and body[pos] != "E":
            if body[pos : pos + 2] in {"C1", "C2", "C3"} and parts:
                parts.append(parts[-1])
                pos += 2
                continue
            if body[pos : pos + 2] in {"D0", "D1", "D2"} and parts:
                parts.append(f"~{parts[-1]}")
                pos += 2
                continue
            seg, next_pos = _read_len_prefixed(body, pos)
            if seg is None:
                break
            parts.append(seg)
            pos = next_pos
        if pos < len(body) and body[pos] == "E":
            pos += 1
        return parts, pos
    seg, next_pos = _read_len_prefixed(body, pos)
    if seg is not None:
        parts.append(seg)
        return parts, next_pos
    return parts, pos


def _parse_itanium_params(body: str, pos: int) -> str:
    """解析简单 Itanium 参数列表，供无 JVM 回退使用。"""

    if pos >= len(body):
        return ""
    params: list[str] = []
    while pos < len(body):
        prefix = ""
        while pos < len(body) and body[pos] in "PKR":
            ch = body[pos]
            if ch == "P":
                prefix += "*"
            elif ch == "K":
                prefix = "const " + prefix
            elif ch == "R":
                prefix += "&"
            pos += 1
        if pos >= len(body):
            break
        code = body[pos]
        if code in _ITANIUM_BUILTIN_TYPES:
            base = _ITANIUM_BUILTIN_TYPES[code]
            pos += 1
        elif code.isdigit():
            seg, next_pos = _read_len_prefixed(body, pos)
            if seg is None:
                break
            base = seg
            pos = next_pos
        else:
            break
        if prefix.startswith("const "):
            suffix = prefix[len("const ") :]
            params.append(f"const {base}{suffix}")
        else:
            params.append(f"{base}{prefix}")
    if params == ["void"]:
        return "()"
    return f"({', '.join(params)})" if params else ""


def _python_demangle_itanium(name: str) -> str | None:
    """纯 Python Itanium C++ 回退反重整器。"""

    body = name[2:] if name.startswith("_Z") else name[3:] if name.startswith("__Z") else ""
    if not body:
        return None
    special_prefixes = (
        ("TV", "vtable for "),
        ("TI", "typeinfo for "),
        ("TS", "typeinfo name for "),
        ("TT", "VTT for "),
        ("Th", "non-virtual thunk to "),
    )
    for prefix, label in special_prefixes:
        if body.startswith(prefix):
            parts, _ = _parse_itanium_name(body, len(prefix))
            if parts:
                return f"{label}{'::'.join(parts)}"
            return None
    parts, pos = _parse_itanium_name(body, 0)
    if not parts:
        return None
    params = _parse_itanium_params(body, pos)
    return f"{'::'.join(parts)}{params}"


def _unescape_rust_segment(segment: str) -> str:
    out = segment
    for token, replacement in _RUST_ESCAPES:
        out = out.replace(token, replacement)
    return out


def _python_demangle_rust(name: str) -> str | None:
    """纯 Python Rust（legacy _ZN 与 v0 _R）回退反重整器。"""

    if name.startswith(("_ZN", "__ZN")):
        pos = 3 if name.startswith("_ZN") else 4
        parts: list[str] = []
        while pos < len(name) and name[pos] != "E":
            seg, next_pos = _read_len_prefixed(name, pos)
            if seg is None:
                return None
            parts.append(seg)
            pos = next_pos
        if not parts:
            return None
        if len(parts) > 1 and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
            parts = parts[:-1]
        return "::".join(_unescape_rust_segment(seg) for seg in parts)

    if name.startswith(("_R", "__R")):
        # Rust v0 简化提取：跳过 s<base62>_ disambiguator，按长度前缀段提取路径。
        body = name[2:] if name.startswith("_R") else name[3:]
        parts: list[str] = []
        pos = 0
        while pos < len(body):
            if body[pos] == "s":
                end_disambig = body.find("_", pos + 1)
                if end_disambig != -1 and all(
                    ch.isalnum() for ch in body[pos + 1 : end_disambig]
                ):
                    pos = end_disambig + 1
                    continue
            if body[pos].isdigit():
                seg, next_pos = _read_len_prefixed(body, pos)
                if seg is not None:
                    parts.append(seg)
                    pos = next_pos
                    continue
            pos += 1
        if parts:
            return "::".join(parts)
    return None


def _msvc_split_qualified(raw: str) -> list[str]:
    """拆分 MSVC 反向作用域列表（如 func@Class@Ns -> ['Ns', 'Class', 'func']）。"""

    segments = [seg for seg in raw.split("@") if seg]
    segments.reverse()
    return segments


def _python_demangle_msvc(name: str) -> str | None:
    """纯 Python MSVC 回退反重整器。"""

    if not name.startswith("?"):
        return None
    if name.startswith("??_7"):
        owner, _, _ = name[4:].partition("@@")
        parts = _msvc_split_qualified(owner)
        if parts:
            return f"{'::'.join(parts)}::`vftable'"
        return None
    if name.startswith("??_R4"):
        owner, _, _ = name[5:].partition("@@")
        parts = _msvc_split_qualified(owner)
        if parts:
            return f"{'::'.join(parts)}::`RTTI Complete Object Locator'"
        return None
    if name.startswith("??_R0"):
        inner = name[5:]
        if inner.startswith(("?AV", "?AU")):
            inner = inner[3:]
        owner, _, _ = inner.partition("@@")
        parts = _msvc_split_qualified(owner)
        if parts:
            return f"{'::'.join(parts)} `RTTI Type Descriptor'"
        return None
    if name.startswith("??0"):
        owner, _, _ = name[3:].partition("@@")
        parts = _msvc_split_qualified(owner)
        if parts:
            return f"{'::'.join(parts)}::{parts[-1]}()"
        return None
    if name.startswith("??1"):
        owner, _, _ = name[3:].partition("@@")
        parts = _msvc_split_qualified(owner)
        if parts:
            return f"{'::'.join(parts)}::~{parts[-1]}()"
        return None
    head, sep, _ = name[1:].partition("@@")
    if not sep or not head:
        return None
    parts = _msvc_split_qualified(head)
    if not parts:
        return None
    return "::".join(parts)


def _ghidra_demangle_result(demangled_obj: Any, original: str) -> str | None:
    if demangled_obj is None:
        return None
    get_sig = getattr(demangled_obj, "getSignature", None)
    text = str(get_sig(False)) if callable(get_sig) else str(demangled_obj)
    text = text.strip()
    if not text or text == original:
        return None
    return text


def _ghidra_demangle_msvc(name: str) -> tuple[str | None, str]:
    if _jvm_started():
        try:
            from ghidra.app.util.demangler.microsoft import MicrosoftDemangler

            result = _ghidra_demangle_result(MicrosoftDemangler().demangle(name), name)
            if result is not None:
                return result, "ghidra-microsoft"
        except Exception:
            pass
    return _python_demangle_msvc(name), "python-fallback"


def _ghidra_demangle_itanium(name: str) -> tuple[str | None, str]:
    if _jvm_started():
        try:
            from ghidra.app.util.demangler.gnu import GnuDemangler

            result = _ghidra_demangle_result(GnuDemangler().demangle(name), name)
            if result is not None:
                return result, "ghidra-gnu"
        except Exception:
            pass
    return _python_demangle_itanium(name), "python-fallback"


def _ghidra_demangle_rust(name: str) -> tuple[str | None, str]:
    if _jvm_started():
        for module_name, class_name, backend in (
            ("ghidra.app.util.demangler.rust", "RustDemangler", "ghidra-rust"),
            ("ghidra.app.util.demangler.gnu", "GnuDemangler", "ghidra-gnu"),
        ):
            try:
                mod = __import__(module_name, fromlist=[class_name])
                cls = getattr(mod, class_name)
                result = _ghidra_demangle_result(cls().demangle(name), name)
                if result is not None:
                    return result, backend
            except Exception:
                continue
    return _python_demangle_rust(name), "python-fallback"


def demangle_names(
    names: Sequence[str],
    *,
    scheme: str = "auto",
) -> list[dict[str, object]]:
    """批量还原多语言重整符号（最多 500 条），支持 auto/swift/msvc/itanium/rust。"""

    normalized_scheme = scheme.strip().lower()
    if normalized_scheme not in SCHEMES:
        raise ValueError(f"scheme 必须是 {', '.join(sorted(SCHEMES))} 之一")
    if not 1 <= len(names) <= MAX_DEMANGLE_NAMES:
        raise ValueError(f"names 必须包含 1 到 {MAX_DEMANGLE_NAMES} 个名称")

    results: list[dict[str, object]] = []
    swift_indices: list[int] = []
    swift_inputs: list[str] = []

    for index, raw in enumerate(names):
        if not isinstance(raw, str):
            raise ValueError("names 只能包含字符串")
        stripped = raw.strip()
        if not stripped or any(ch in raw for ch in "\n\r\x00"):
            results.append(
                {
                    "mangled": raw,
                    "scheme": normalized_scheme if normalized_scheme != "auto" else "unknown",
                    "demangled": None,
                    "backend": "none",
                    "error": "名称为空或含换行/NUL",
                }
            )
            continue

        resolved_scheme = (
            detect_scheme(stripped) if normalized_scheme == "auto" else normalized_scheme
        )
        if resolved_scheme == "swift":
            swift_indices.append(index)
            swift_inputs.append(stripped)
            results.append(
                {
                    "mangled": raw,
                    "scheme": "swift",
                    "demangled": None,
                    "backend": "swift-demangle",
                    "error": None,
                }
            )
        elif resolved_scheme == "msvc":
            demangled, backend = _ghidra_demangle_msvc(stripped)
            results.append(
                {
                    "mangled": raw,
                    "scheme": "msvc",
                    "demangled": demangled,
                    "backend": backend if demangled is not None else "none",
                    "error": None if demangled is not None else "无法还原 MSVC 重整名",
                }
            )
        elif resolved_scheme == "itanium":
            demangled, backend = _ghidra_demangle_itanium(stripped)
            results.append(
                {
                    "mangled": raw,
                    "scheme": "itanium",
                    "demangled": demangled,
                    "backend": backend if demangled is not None else "none",
                    "error": None if demangled is not None else "无法还原 Itanium C++ 重整名",
                }
            )
        elif resolved_scheme == "rust":
            demangled, backend = _ghidra_demangle_rust(stripped)
            results.append(
                {
                    "mangled": raw,
                    "scheme": "rust",
                    "demangled": demangled,
                    "backend": backend if demangled is not None else "none",
                    "error": None if demangled is not None else "无法还原 Rust 重整名",
                }
            )
        else:
            results.append(
                {
                    "mangled": raw,
                    "scheme": "unknown",
                    "demangled": None,
                    "backend": "none",
                    "error": "未识别的重整命名规则",
                }
            )

    if swift_inputs:
        try:
            expanded = swift_demangler.expand_many(swift_inputs)
        except swift_demangler.SwiftDemanglerError as error:
            for idx in swift_indices:
                results[idx]["backend"] = "none"
                results[idx]["error"] = str(error)
        else:
            for idx, stripped in zip(swift_indices, swift_inputs):
                raw_expanded = expanded.get(stripped)
                demangled = (
                    _parse_swift_expanded(stripped, raw_expanded)
                    if isinstance(raw_expanded, str)
                    else None
                )
                if demangled is not None:
                    results[idx]["demangled"] = demangled
                else:
                    results[idx]["backend"] = "none"
                    results[idx]["error"] = "不是可识别的 Swift 重整名"

    return results
