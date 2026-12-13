"""Pure-Python stdlib DEX `string_ids` + `const-string`/`const-string-jumbo` fast scanner."""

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


def search_apk_dex_strings(
    apk_path: str | Path, pattern: str, *, regex: bool = False, case_sensitive: bool = False,
    min_length: int = 0, limit: int = 200, class_filter: str | None = None, package_filter: str | None = None,
) -> dict[str, Any]:
    """Scan all `classes*.dex` in an APK (or raw `.dex`) for matching strings and referencing methods."""
    p = Path(apk_path)
    if not p.is_file():
        return {"ok": False, "error": f"file_not_found: {p}", "matches": [], "complete": False, "coverage_pct": 0.0}
    eff_limit = max(1, int(limit))
    if regex:
        compiled = re.compile(pattern, 0 if case_sensitive else re.IGNORECASE)
        matcher = lambda s: compiled.search(s) is not None  # noqa: E731
    elif case_sensitive:
        matcher = lambda s: pattern in s  # noqa: E731
    else:
        needle = pattern.lower()
        matcher = lambda s: needle in s.lower()  # noqa: E731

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
            return {"ok": False, "error": f"invalid_apk_archive: {type(exc).__name__}", "matches": [], "complete": False, "coverage_pct": 0.0}

    return {
        "ok": True, "matches": all_matches, "total": total, "dex_files_scanned": dex_scanned,
        "coverage_pct": 100.0 if dex_scanned > 0 else 0.0, "complete": dex_scanned > 0,
        "truncated": total > len(all_matches), "source_channel": "dex_fast_path",
    }


__all__ = ["scan_dex_bytes", "search_apk_dex_strings"]
