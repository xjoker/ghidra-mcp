"""Pure-Python stdlib DEX `string_ids`, `class_defs`, `method_ids`, and `const-string` fast scanner."""

from __future__ import annotations

from pathlib import Path
import re
import struct
from typing import Any
import zipfile

# Dalvik opcode widths (16-bit code units) for opcodes 0x00..0xFF.
_OP_WIDTHS: bytes = bytes.fromhex(
    "01010203010203010203010101010101" "01010102030202030502020302010102"
    "02010202030303010102030303020202" "02020202020202020202020202020101"
    "01010101020202020202020202020202" "02020202020202020202020202020202"
    "02020202020202020202020202020303" "03030301030303030301010101010101"
    "01010101010101010101010101010101" "02020202020202020202020202020202"
    "02020202020202020202020202020202" "01010101010101010101010101010101"
    "01010101010101010101010101010101" "02020202020202020202020202020202"
    "02020201010101010101010101010101" "01010101010101010101040403030202"
)
_DEX_ENTRY_RE = re.compile(r"^classes\d*\.dex$", re.IGNORECASE)


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    end = len(data)
    while pos < end:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80) or (shift := shift + 7) >= 35:
            break
    return result, pos


def _decode_mutf8(raw: bytes) -> str:
    if b"\xc0\x80" not in raw and b"\xed" not in raw:
        return raw.decode("utf-8", errors="replace")
    out, i, n = bytearray(), 0, len(raw)
    while i < n:
        b0 = raw[i]
        if b0 < 0x80:
            code, i = b0, i + 1
        elif (b0 & 0xE0) == 0xC0 and i + 1 < n:
            code, i = ((b0 & 0x1F) << 6) | (raw[i + 1] & 0x3F), i + 2
        elif (b0 & 0xF0) == 0xE0 and i + 2 < n:
            code, i = ((b0 & 0x0F) << 12) | ((raw[i + 1] & 0x3F) << 6) | (raw[i + 2] & 0x3F), i + 3
        else:
            code, i = 0xFFFD, i + 1
        out.extend((code & 0xFF, (code >> 8) & 0xFF))
    return out.decode("utf-16-le", errors="replace")


def _descriptor_to_class(desc: str) -> str:
    return (desc[1:-1] if len(desc) >= 2 and desc[0] == "L" and desc[-1] == ";" else desc).replace("/", ".")


def _read_string_at(data: bytes, str_off: int, str_sz: int, idx: int) -> str:
    if idx < 0 or idx >= str_sz:
        return ""
    (s_off,) = struct.unpack_from("<I", data, str_off + idx * 4)
    if s_off <= 0 or s_off >= len(data):
        return ""
    _, pos = _read_uleb128(data, s_off)
    nul = data.find(b"\x00", pos)
    return _decode_mutf8(data[pos:] if nul == -1 else data[pos:nul])


def _scan_code_item(data: bytes, code_off: int, target_sids: dict[int, str]) -> list[tuple[int, str]]:
    if code_off <= 0 or code_off + 16 > len(data):
        return []
    (insns_sz,) = struct.unpack_from("<I", data, code_off + 12)
    start = code_off + 16
    if insns_sz == 0 or start + insns_sz * 2 > len(data):
        return []
    hits: list[tuple[int, str]] = []
    pc = 0
    while pc < insns_sz:
        off = start + pc * 2
        (word,) = struct.unpack_from("<H", data, off)
        op = word & 0xFF
        if op == 0x1A and pc + 1 < insns_sz:
            if (sid := struct.unpack_from("<H", data, off + 2)[0]) in target_sids:
                hits.append((sid, "const-string"))
            pc += 2
        elif op == 0x1B and pc + 2 < insns_sz:
            if (sid := struct.unpack_from("<I", data, off + 2)[0]) in target_sids:
                hits.append((sid, "const-string-jumbo"))
            pc += 3
        elif op == 0x00 and word in {0x0100, 0x0200, 0x0300}:
            if word == 0x0100 and pc + 1 < insns_sz:
                pc += struct.unpack_from("<H", data, off + 2)[0] * 2 + 4
            elif word == 0x0200 and pc + 1 < insns_sz:
                pc += struct.unpack_from("<H", data, off + 2)[0] * 4 + 2
            elif word == 0x0300 and pc + 3 < insns_sz:
                ew, sz = struct.unpack_from("<HI", data, off + 2)
                pc += (sz * ew + 1) // 2 + 4
            else:
                pc += 1
        else:
            pc += _OP_WIDTHS[op]
    return hits


def scan_dex_bytes(
    data: bytes, dex_name: str, *, matcher: Any, min_length: int = 0,
    class_filter: str | None = None, package_filter: str | None = None, limit: int = 200,
) -> tuple[list[dict[str, Any]], int]:
    """Scan a single DEX buffer for matching strings and referencing `class.method`s."""
    n = len(data)
    if n < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        return [], 0
    str_sz, str_off, type_sz, type_off, proto_sz, proto_off, _, _, meth_sz, meth_off, cls_sz, cls_off = struct.unpack_from("<12I", data, 56)
    if str_off + str_sz * 4 > n or type_off + type_sz * 4 > n or meth_off + meth_sz * 8 > n or cls_off + cls_sz * 32 > n:
        return [], 0

    matched_sids = {
        sid: val for sid in range(str_sz)
        if len(val := _read_string_at(data, str_off, str_sz, sid)) >= min_length and matcher(val)
    }
    if not matched_sids:
        return [], 0

    type_cache, proto_cache = {}, {}

    def _type_desc(tidx: int) -> str:
        if (c := type_cache.get(tidx)) is not None:
            return c
        desc = "" if (tidx < 0 or tidx >= type_sz) else _read_string_at(data, str_off, str_sz, struct.unpack_from("<I", data, type_off + tidx * 4)[0])
        type_cache[tidx] = desc
        return desc

    def _proto_desc(pidx: int) -> str:
        if (c := proto_cache.get(pidx)) is not None:
            return c
        if pidx < 0 or pidx >= proto_sz or proto_off + (pidx + 1) * 12 > n:
            return ""
        _, ret_tidx, p_off = struct.unpack_from("<III", data, proto_off + pidx * 12)
        params = ""
        if p_off and p_off + 4 <= n and p_off + 4 + (psz := struct.unpack_from("<I", data, p_off)[0]) * 2 <= n:
            params = "".join(_type_desc(t) for t in struct.unpack_from(f"<{psz}H", data, p_off + 4))
        desc = f"({params}){_type_desc(ret_tidx)}"
        proto_cache[pidx] = desc
        return desc

    pkg_prefix = package_filter.strip().rstrip(".") if package_filter and package_filter.strip() else None
    cls_needle = class_filter.strip() if class_filter and class_filter.strip() else None
    matches: list[dict[str, Any]] = []
    seen_refs, referenced_sids, total = set(), set(), 0

    for ci in range(cls_sz):
        c_idx, _, _, _, _, _, cdata_off, _ = struct.unpack_from("<8I", data, cls_off + ci * 32)
        if cdata_off == 0 or cdata_off >= n:
            continue
        cls_name = _descriptor_to_class(_type_desc(c_idx))
        if (cls_needle and cls_needle not in cls_name) or (pkg_prefix and cls_name != pkg_prefix and not cls_name.startswith(pkg_prefix + ".")):
            continue
        sf_cnt, pos = _read_uleb128(data, cdata_off)
        if_cnt, pos = _read_uleb128(data, pos)
        dm_cnt, pos = _read_uleb128(data, pos)
        vm_cnt, pos = _read_uleb128(data, pos)
        for _ in range((sf_cnt + if_cnt) * 2):
            _, pos = _read_uleb128(data, pos)
        for m_cnt in (dm_cnt, vm_cnt):
            midx = 0
            for _ in range(m_cnt):
                diff, pos = _read_uleb128(data, pos)
                _, pos = _read_uleb128(data, pos)
                code_off, pos = _read_uleb128(data, pos)
                midx += diff
                if code_off == 0 or midx >= meth_sz or not (hits := _scan_code_item(data, code_off, matched_sids)):
                    continue
                m_cidx, m_pidx, m_nidx = struct.unpack_from("<HHI", data, meth_off + midx * 8)
                m_cls = _descriptor_to_class(_type_desc(m_cidx)) or cls_name
                m_name, m_sig = _read_string_at(data, str_off, str_sz, m_nidx), _proto_desc(m_pidx)
                for sid, op_name in hits:
                    referenced_sids.add(sid)
                    val = matched_sids[sid]
                    if (rk := (m_cls, m_name, val)) in seen_refs:
                        continue
                    seen_refs.add(rk)
                    total += 1
                    if len(matches) < limit:
                        matches.append({"value": val, "class_name": m_cls, "method_name": m_name, "method": f"{m_cls}.{m_name}", "method_signature": m_sig, "dex": dex_name, "opcode": op_name})

    if not cls_needle and not pkg_prefix:
        for sid, val in matched_sids.items():
            if sid not in referenced_sids:
                total += 1
                if len(matches) < limit:
                    matches.append({"value": val, "class_name": None, "method_name": None, "method": None, "dex": dex_name, "opcode": "string_pool"})
    return matches, total


def _build_string_matcher(pattern: str, *, match_mode: str = "substring", regex: bool = False, case_sensitive: bool = False) -> tuple[str, Any]:
    eff_mode = "regex" if regex else (match_mode or "substring").strip().lower()
    if eff_mode not in {"substring", "exact", "prefix", "regex"}:
        raise ValueError(f"unsupported match_mode: {eff_mode}")
    if eff_mode == "regex":
        compiled = re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
        return eff_mode, lambda s: compiled.search(s) is not None
    needle = pattern if case_sensitive else pattern.lower()
    if eff_mode == "exact":
        return eff_mode, (lambda s: s == needle) if case_sensitive else (lambda s: s.lower() == needle)
    if eff_mode == "prefix":
        return eff_mode, (lambda s: s.startswith(needle)) if case_sensitive else (lambda s: s.lower().startswith(needle))
    return eff_mode, (lambda s: needle in s) if case_sensitive else (lambda s: needle in s.lower())


def search_apk_dex_strings(
    apk_path: str | Path, pattern: str, *, regex: bool = False, match_mode: str = "substring",
    case_sensitive: bool = False, min_length: int = 0, limit: int = 200,
    class_filter: str | None = None, package_filter: str | None = None,
) -> dict[str, Any]:
    """Scan all `classes*.dex` in an APK (or raw `.dex`) for matching strings and referencing methods."""
    p = Path(apk_path)
    if not p.is_file():
        return {
            "ok": False, "error": f"file_not_found: {p.name}", "matches": [],
            "complete": False, "coverage_pct": 0.0, "analysis_status": "failed",
        }
    eff_limit = max(1, int(limit))
    eff_mode, matcher = _build_string_matcher(
        pattern, match_mode=match_mode, regex=regex, case_sensitive=case_sensitive,
    )

    all_matches: list[dict[str, Any]] = []
    total = dex_scanned = 0

    def _consume(dex_bytes: bytes, name: str) -> None:
        nonlocal total, dex_scanned
        dex_scanned += 1
        hits, cnt = scan_dex_bytes(
            dex_bytes, name, matcher=matcher, min_length=max(0, int(min_length)),
            class_filter=class_filter, package_filter=package_filter, limit=max(0, eff_limit - len(all_matches)),
        )
        all_matches.extend(hits)
        total += cnt

    with p.open("rb") as fh:
        head = fh.read(8)
    if head[:4] == b"dex\n":
        _consume(p.read_bytes(), p.name)
    else:
        try:
            with zipfile.ZipFile(p, "r") as zf:
                for name in sorted(n for n in zf.namelist() if _DEX_ENTRY_RE.match(n)):
                    _consume(zf.read(name), name)
        except (zipfile.BadZipFile, OSError) as exc:
            return {
                "ok": False, "error": f"invalid_apk_archive: {type(exc).__name__}", "matches": [],
                "complete": False, "coverage_pct": 0.0, "analysis_status": "failed",
            }

    truncated = total > len(all_matches)
    is_complete = dex_scanned > 0 and not truncated
    if dex_scanned <= 0:
        coverage_pct = 0.0
    elif truncated:
        coverage_pct = round(min(99.9, 100.0 * len(all_matches) / max(1, total)), 2)
    else:
        coverage_pct = 100.0
    return {
        "ok": True, "matches": all_matches, "total": total, "dex_files_scanned": dex_scanned,
        "match_mode": eff_mode, "coverage_pct": coverage_pct, "complete": is_complete,
        "truncated": truncated, "analysis_status": "complete" if is_complete else "partial",
        "source_channel": "dex_fast_path",
    }


def _build_symbol_matcher(query: str, *, match_mode: str = "substring", case_sensitive: bool = False) -> Any:
    mode = (match_mode or "substring").strip().lower()
    if mode == "regex":
        compiled = re.compile(query, 0 if case_sensitive else re.IGNORECASE)
        return lambda text, simple=None: compiled.search(text) is not None
    needle = query if case_sensitive else query.lower()
    if mode == "exact":
        if case_sensitive:
            return lambda text, simple=None: text == needle or (simple is not None and simple == needle)
        return lambda text, simple=None: text.lower() == needle or (simple is not None and simple.lower() == needle)
    if mode == "prefix":
        if case_sensitive:
            return lambda text, simple=None: text.startswith(needle) or (simple is not None and simple.startswith(needle))
        return lambda text, simple=None: text.lower().startswith(needle) or (simple is not None and simple.lower().startswith(needle))
    if case_sensitive:
        return lambda text, simple=None: needle in text
    return lambda text, simple=None: needle in text.lower()


def _parse_excludes(exclude: str | None) -> tuple[str, ...]:
    if not exclude or not exclude.strip():
        return ()
    return tuple(tok.strip().rstrip(".") for tok in exclude.split(",") if tok.strip())


def scan_dex_symbols(
    data: bytes, dex_name: str, *, query: str, kind: str = "classes",
    match_mode: str = "substring", case_sensitive: bool = False,
    package_filter: str | None = None, exclude: str | None = None,
    max_collect: int = 100, seen_classes: set[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Scan a single DEX buffer's `class_defs` / `method_ids` for matching classes, methods, or symbols."""
    n = len(data)
    if n < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        return [], 0
    str_sz, str_off, type_sz, type_off, proto_sz, proto_off, _, _, meth_sz, meth_off, cls_sz, cls_off = struct.unpack_from("<12I", data, 56)
    if str_off + str_sz * 4 > n or type_off + type_sz * 4 > n or meth_off + meth_sz * 8 > n or cls_off + cls_sz * 32 > n:
        return [], 0

    eff_kind = (kind or "classes").strip().lower()
    want_classes = eff_kind in {"classes", "symbols"}
    want_methods = eff_kind in {"methods", "symbols"}
    if not (want_classes or want_methods):
        return [], 0

    str_ids = struct.unpack_from(f"<{str_sz}I", data, str_off)
    type_ids = struct.unpack_from(f"<{type_sz}I", data, type_off)
    matcher = _build_symbol_matcher(query, match_mode=match_mode, case_sensitive=case_sensitive)
    pkg_prefix = package_filter.strip().rstrip(".") if package_filter and package_filter.strip() else None
    excludes = _parse_excludes(exclude)
    dot_in_query = "." in query

    def _read_str(sid: int) -> str:
        if sid < 0 or sid >= str_sz:
            return ""
        s_off = str_ids[sid]
        if s_off <= 0 or s_off >= n:
            return ""
        _, pos = _read_uleb128(data, s_off)
        nul = data.find(b"\x00", pos)
        return _decode_mutf8(data[pos:] if nul == -1 else data[pos:nul])

    type_cache: dict[int, str] = {}
    proto_cache: dict[int, str] = {}

    def _type_desc(tidx: int) -> str:
        if (c := type_cache.get(tidx)) is not None:
            return c
        desc = "" if (tidx < 0 or tidx >= type_sz) else _read_str(type_ids[tidx])
        type_cache[tidx] = desc
        return desc

    def _proto_desc(pidx: int) -> str:
        if (c := proto_cache.get(pidx)) is not None:
            return c
        if pidx < 0 or pidx >= proto_sz or proto_off + (pidx + 1) * 12 > n:
            return ""
        _, ret_tidx, p_off = struct.unpack_from("<III", data, proto_off + pidx * 12)
        params = ""
        if p_off and p_off + 4 <= n and p_off + 4 + (psz := struct.unpack_from("<I", data, p_off)[0]) * 2 <= n:
            params = "".join(_type_desc(t) for t in struct.unpack_from(f"<{psz}H", data, p_off + 4))
        desc = f"({params}){_type_desc(ret_tidx)}"
        proto_cache[pidx] = desc
        return desc

    hits: list[dict[str, Any]] = []
    total = 0
    defined_classes: dict[int, str] = {}
    seen_cls = seen_classes if seen_classes is not None else set()

    for ci in range(cls_sz):
        (c_idx,) = struct.unpack_from("<I", data, cls_off + ci * 32)
        if c_idx >= type_sz:
            continue
        cls_name = _descriptor_to_class(_type_desc(c_idx))
        if not cls_name or cls_name in seen_cls:
            continue
        if pkg_prefix and cls_name != pkg_prefix and not cls_name.startswith(pkg_prefix + "."):
            continue
        if excludes and any(ex in cls_name for ex in excludes):
            continue
        seen_cls.add(cls_name)
        defined_classes[c_idx] = cls_name
        if want_classes:
            simple = cls_name.rsplit(".", 1)[-1]
            if matcher(cls_name, simple):
                total += 1
                if len(hits) < max_collect:
                    hits.append({"kind": "class", "class_name": cls_name, "name": cls_name, "dex": dex_name})

    if want_methods and defined_classes:
        mname_matched: dict[int, str | None] = {}
        mname_cache: dict[int, str] = {}
        for midx in range(meth_sz):
            m_cidx, m_pidx, m_nidx = struct.unpack_from("<HHI", data, meth_off + midx * 8)
            cls_name = defined_classes.get(m_cidx)
            if cls_name is None:
                continue
            if dot_in_query:
                if (m_name := mname_cache.get(m_nidx)) is None:
                    m_name = _read_str(m_nidx)
                    mname_cache[m_nidx] = m_name
                if not m_name or not matcher(f"{cls_name}.{m_name}", m_name):
                    continue
            else:
                if m_nidx in mname_matched:
                    m_name = mname_matched[m_nidx]
                else:
                    raw_name = _read_str(m_nidx)
                    m_name = raw_name if (raw_name and matcher(raw_name, raw_name)) else None
                    mname_matched[m_nidx] = m_name
                if m_name is None:
                    continue
            total += 1
            if len(hits) < max_collect:
                m_sig = _proto_desc(m_pidx)
                hits.append({
                    "kind": "method", "class_name": cls_name, "method_name": m_name,
                    "method": f"{cls_name}.{m_name}", "method_signature": m_sig, "dex": dex_name,
                })

    return hits, total


def search_apk_dex_symbols(
    apk_path: str | Path, query: str, *, kind: str = "classes", limit: int = 100,
    offset: int = 0, match_mode: str = "substring", case_sensitive: bool = False,
    package_filter: str | None = None, exclude: str | None = None,
) -> dict[str, Any]:
    """Scan all `classes*.dex` in an APK (or raw `.dex`) for matching classes, methods, or symbols."""
    p = Path(apk_path)
    if not p.is_file():
        return {"ok": False, "error": f"file_not_found: {p.name}", "classes": [], "methods": [], "matches": [], "complete": False, "coverage_pct": 0.0}
    eff_kind = (kind or "classes").strip().lower()
    if eff_kind not in {"classes", "methods", "symbols"}:
        return {"ok": False, "error": f"unsupported_kind: {eff_kind}", "classes": [], "methods": [], "matches": [], "complete": False, "coverage_pct": 0.0}
    eff_limit = max(1, int(limit))
    eff_offset = max(0, int(offset))
    max_collect = eff_offset + eff_limit

    collected: list[dict[str, Any]] = []
    seen_classes: set[str] = set()
    total = dex_scanned = 0

    def _consume(dex_bytes: bytes, name: str) -> None:
        nonlocal total, dex_scanned
        dex_scanned += 1
        hits, cnt = scan_dex_symbols(
            dex_bytes, name, query=query, kind=eff_kind, match_mode=match_mode,
            case_sensitive=case_sensitive, package_filter=package_filter, exclude=exclude,
            max_collect=max(0, max_collect - len(collected)), seen_classes=seen_classes,
        )
        collected.extend(hits)
        total += cnt

    with p.open("rb") as fh:
        head = fh.read(8)
    if head[:4] == b"dex\n":
        _consume(p.read_bytes(), p.name)
    else:
        try:
            with zipfile.ZipFile(p, "r") as zf:
                for name in sorted(n for n in zf.namelist() if _DEX_ENTRY_RE.match(n)):
                    _consume(zf.read(name), name)
        except (zipfile.BadZipFile, OSError) as exc:
            return {"ok": False, "error": f"invalid_apk_archive: {type(exc).__name__}", "classes": [], "methods": [], "matches": [], "complete": False, "coverage_pct": 0.0}

    page = collected[eff_offset : eff_offset + eff_limit]
    classes = [h["class_name"] for h in page if h.get("kind") == "class"]
    methods = [
        {k: v for k, v in h.items() if k != "kind"}
        for h in page if h.get("kind") == "method"
    ]
    truncated = total > eff_offset + len(page)
    is_complete = dex_scanned > 0 and not truncated
    if dex_scanned <= 0:
        coverage_pct = 0.0
    elif truncated:
        coverage_pct = round(min(99.9, 100.0 * (eff_offset + len(page)) / max(1, total)), 2)
    else:
        coverage_pct = 100.0
    return {
        "ok": True, "kind": eff_kind, "classes": classes, "methods": methods, "matches": page,
        "total": total, "dex_files_scanned": dex_scanned,
        "coverage_pct": coverage_pct, "complete": is_complete,
        "truncated": truncated, "analysis_status": "complete" if is_complete else "partial",
        "source_channel": "dex_fast_path",
    }


__all__ = ["scan_dex_bytes", "scan_dex_symbols", "search_apk_dex_strings", "search_apk_dex_symbols"]
