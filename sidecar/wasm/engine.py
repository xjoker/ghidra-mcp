"""Hardened, deterministic, network-isolated WebAssembly (WASM) analysis engine."""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import importlib
import importlib.metadata
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

try:
    import wasmtime  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional in host venvs
    wasmtime = None  # type: ignore[assignment]

WASM_MAGIC, DEFAULT_FILES_ROOT, WASM_PAGE_SIZE = b"\x00asm", "/files", 65_536
DEFAULT_MAX_INPUT_BYTES, HARD_MAX_INPUT_BYTES = 32 * 1024 * 1024, 64 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES, HARD_MAX_OUTPUT_BYTES = 1 * 1024 * 1024, 4 * 1024 * 1024
DEFAULT_MAX_FUEL, HARD_MAX_FUEL = 5_000_000, 200_000_000
DEFAULT_INIT_MAX_FUEL, HARD_INIT_MAX_FUEL = 15_000_000, 500_000_000
DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS = 15_000, 50, 60_000
DEFAULT_MAX_CHARS, HARD_MAX_CHARS = 60_000, 500_000
DEFAULT_DISASM_MAX_LINES, HARD_DISASM_MAX_LINES = 1_000, 10_000
DEFAULT_STRINGS_MIN_LENGTH, DEFAULT_STRINGS_LIMIT, HARD_STRINGS_LIMIT = 4, 200, 2_000
DEFAULT_SEARCH_LIMIT, HARD_SEARCH_LIMIT, MAX_BATCH_ROWS = 200, 2_000, 64
MAX_MEMORY_READ_BYTES, DEFAULT_MEMORY_DUMP_BYTES = 1 * 1024 * 1024, 64 * 1024
DEFAULT_STORE_MAX_MEMORY_BYTES = 64 * 1024 * 1024

SUPPORTED_ACTIONS = ("inspect", "decompile", "disasm", "strings", "search", "call", "batch_oracle", "memory_dump")
SECTION_NAMES = {
    0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory",
    6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount",
}
SECTION_ORDER_RANK = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 12: 10, 10: 11, 11: 12}
VALTYPE_NAMES = {0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64", 0x7B: "v128", 0x70: "funcref", 0x6F: "externref"}
KIND_NAMES = {0x00: "func", 0x01: "table", 0x02: "memory", 0x03: "global", 0x04: "tag"}
_ZERO_VALS: dict[str, Any] = {"i32": 0, "i64": 0, "f32": 0.0, "f64": 0.0}
_CONST_ARITH = {
    0x6A: ("i32.add", 0xFFFFFFFF, lambda a, b: a + b),
    0x6B: ("i32.sub", 0xFFFFFFFF, lambda a, b: a - b),
    0x6C: ("i32.mul", 0xFFFFFFFF, lambda a, b: a * b),
    0x7C: ("i64.add", 0xFFFFFFFFFFFFFFFF, lambda a, b: a + b),
    0x7D: ("i64.sub", 0xFFFFFFFFFFFFFFFF, lambda a, b: a - b),
    0x7E: ("i64.mul", 0xFFFFFFFFFFFFFFFF, lambda a, b: a * b),
}


class WasmInputError(ValueError):
    """Raised when caller input fails validation, path security, or budget checks."""

class WasmParseError(ValueError):
    """Raised when a WASM binary is structurally malformed."""

class _RespAbort(Exception):
    def __init__(self, resp: dict[str, Any]) -> None:
        self.resp = resp

def _make_response(ok: bool, status: str, error: str | None = None, **extra: Any) -> dict[str, Any]:
    return {"ok": ok, "status": status, "error": error, **extra}

def _clamp_int(value: Any, default: int, lo: int, hi: int, name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise WasmInputError(f"{name} must be an integer, not bool")
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError) as exc:
        raise WasmInputError(f"{name} must be an integer") from exc

def _timeout_s(payload: dict[str, Any]) -> float:
    return _clamp_int(payload.get("timeout_ms"), DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms") / 1000.0

def _parse_int(value: Any, name: str = "value") -> int:
    if isinstance(value, bool):
        raise WasmInputError(f"{name} must be an integer or hex string, not bool")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        if not (s := value.strip()):
            raise WasmInputError(f"{name} cannot be empty")
        try:
            return int(s, 0)
        except ValueError as exc:
            raise WasmInputError(f"invalid integer for {name}: {value!r}") from exc
    raise WasmInputError(f"{name} must be an integer or hex string")

def _parse_hex(value: Any, name: str = "hex", max_bytes: int = MAX_MEMORY_READ_BYTES) -> bytes:
    if not isinstance(value, str):
        raise WasmInputError(f"{name} must be a hex string")
    cleaned = re.sub(r"[\s_]+", "", value.strip())
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 != 0:
        raise WasmInputError(f"{name} must have an even number of hex digits")
    if len(cleaned) // 2 > max_bytes:
        raise WasmInputError(f"{name} exceeds maximum length of {max_bytes} bytes")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise WasmInputError(f"invalid hex in {name}: {exc}") from exc

def _ascii_preview(data: bytes, max_len: int = 96) -> str:
    out = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data[:max_len])
    return out + "..." if len(data) > max_len else out

def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _bytes_summary(raw: bytes) -> dict[str, Any]:
    return {"hex": raw.hex(), "sha256": _sha256_hex(raw), "ascii_preview": _ascii_preview(raw)}

def _get_files_root() -> Path:
    return Path(os.environ.get("WASM_FILES_ROOT", DEFAULT_FILES_ROOT).strip() or DEFAULT_FILES_ROOT).resolve(strict=False)

def _load_wasm_bytes(payload: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    max_in = _clamp_int(payload.get("max_input_bytes"), DEFAULT_MAX_INPUT_BYTES, 8, HARD_MAX_INPUT_BYTES, "max_input_bytes")
    wasm_path, wasm_b64 = payload.get("wasm_path"), payload.get("wasm_base64")
    if (wasm_path is None) == (wasm_b64 is None):
        raise WasmInputError("provide either 'wasm_path' or 'wasm_base64', not both" if wasm_path is not None else "missing required 'wasm_path' or 'wasm_base64'")
    if wasm_path is not None:
        if not isinstance(wasm_path, str) or not wasm_path.strip() or "\x00" in wasm_path:
            raise WasmInputError("'wasm_path' must be a valid non-empty string without NUL bytes")
        root = _get_files_root()
        raw_p = Path(wasm_path)
        resolved = (raw_p if raw_p.is_absolute() else root / raw_p).resolve(strict=False)
        if not resolved.is_relative_to(root):
            raise WasmInputError(f"path traversal/symlink rejected: 'wasm_path' resolves outside WASM_FILES_ROOT ({root})")
        if not resolved.exists() or not resolved.is_file():
            raise WasmInputError(f"wasm_path is missing or not a regular file: {wasm_path}")
        strict_resolved = resolved.resolve(strict=True)
        if not strict_resolved.is_relative_to(root):
            raise WasmInputError(f"path traversal/symlink rejected: 'wasm_path' resolves outside WASM_FILES_ROOT ({root})")
        if (fsz := strict_resolved.stat().st_size) > max_in:
            raise WasmInputError(f"wasm file size ({fsz} bytes) exceeds max_input_bytes ({max_in})")
        data = strict_resolved.read_bytes()
        source_info: dict[str, Any] = {"source": "file", "path": str(strict_resolved.relative_to(root))}
    else:
        if not isinstance(wasm_b64, str) or not wasm_b64.strip():
            raise WasmInputError("'wasm_base64' must be a non-empty base64 string")
        cleaned = re.sub(r"\s+", "", wasm_b64)
        if len(cleaned) > ((max_in + 2) // 3) * 4 + 16:
            raise WasmInputError(f"wasm_base64 exceeds max_input_bytes ({max_in} bytes)")
        try:
            data = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise WasmInputError(f"invalid base64 in 'wasm_base64': {exc}") from exc
        if len(data) > max_in:
            raise WasmInputError(f"decoded wasm size ({len(data)} bytes) exceeds max_input_bytes ({max_in})")
        source_info = {"source": "base64", "size_bytes": len(data)}
    if len(data) < 8 or data[:4] != WASM_MAGIC:
        raise WasmInputError("invalid WASM binary: missing \\x00asm magic header")
    return data, source_info

def _enforce_output_budget(resp: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    def _sz(obj: Any) -> int:
        return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    max_out = _clamp_int(payload.get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES, 256, HARD_MAX_OUTPUT_BYTES, "max_output_bytes")
    if _sz(resp) <= max_out:
        return resp
    trunc = dict(resp)
    for key in ("text", "disasm", "hex"):
        if isinstance(trunc.get(key), str) and len(trunc[key]) > 1024:
            trunc[key] = trunc[key][: max(256, max_out // 2)]
            trunc["truncated"] = trunc["output_budget_truncated"] = True
            if _sz(trunc) <= max_out:
                return trunc
    for key in ("strings", "hits", "rows", "segments", "call_graph", "functions", "data_segments"):
        val = trunc.get(key)
        if isinstance(val, list) and len(val) > 1:
            lo, hi, best = 0, len(val), 0
            trunc["truncated"] = trunc["output_budget_truncated"] = True
            while lo <= hi:
                mid = (lo + hi) // 2
                trunc[key] = val[:mid]
                if _sz(trunc) <= max_out:
                    best, lo = mid, mid + 1
                else:
                    hi = mid - 1
            trunc[key] = val[:best]
            if _sz(trunc) <= max_out:
                return trunc
    return _make_response(False, "output_budget_exceeded", f"response exceeds max_output_bytes ({max_out})", max_output_bytes=max_out)


class _BinaryReader:
    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data, self.pos, self.end = data, pos, len(data) if end is None else end

    def u8(self) -> int:
        if self.pos >= self.end:
            raise WasmParseError(f"unexpected EOF at offset {self.pos}")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise WasmParseError(f"unexpected EOF reading {n} bytes at offset {self.pos}")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u(self, bits: int = 32) -> int:
        max_b, limit = (5, 0xFFFFFFFF) if bits == 32 else (10, None)
        res = shift = 0
        for _ in range(max_b):
            b = self.u8()
            res |= (b & 0x7F) << shift
            if not (b & 0x80):
                if limit is not None and res > limit:
                    raise WasmParseError(f"u{bits} LEB128 overflow")
                return res
            shift += 7
        raise WasmParseError(f"u{bits} LEB128 exceeds {max_b} bytes")

    def s(self, bits: int = 32) -> int:
        max_b, wrap = (10, True) if bits == 64 else (5, bits == 32)
        res = shift = 0
        for _ in range(max_b):
            b = self.u8()
            res |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < bits and (b & 0x40):
                    res |= -(1 << shift)
                elif wrap and shift >= bits and (res & (1 << (bits - 1))):
                    res -= 1 << bits
                return res
        raise WasmParseError(f"s{bits} LEB128 exceeds {max_b} bytes")

    def name(self) -> str:
        return self.read_bytes(self.u()).decode("utf-8", errors="replace")

    def valtype(self) -> str:
        b = self.u8()
        if b in VALTYPE_NAMES:
            return VALTYPE_NAMES[b]
        if b in (0x63, 0x64):
            return f"{'ref_null' if b == 0x63 else 'ref'}({self.s(33)})"
        return f"0x{b:02x}"

    def limits(self) -> dict[str, Any]:
        flags = self.u8()
        bits = 64 if (flags & 0x04) else 32
        out: dict[str, Any] = {"min": self.u(bits), "max": self.u(bits) if (flags & 0x01) else None}
        if flags & 0x02:
            out["shared"] = True
        if flags & 0x04:
            out["memory64"] = True
        return out

    def memarg(self) -> tuple[int, int, int]:
        align_raw = self.u()
        align, mem_idx = (align_raw & 0x3F, self.u()) if (align_raw & 0x40) else (align_raw, 0)
        return align, mem_idx, self.u(64)


def _read_const_expr(r: _BinaryReader) -> tuple[Any, str]:
    stack: list[Any] = []
    ops: list[str] = []
    while r.pos < r.end:
        op = r.u8()
        if op == 0x0B:
            break
        if op in (0x41, 0x42, 0x43, 0x44, 0xD2):
            lbl, v = (
                ("i32.const", r.s(32)) if op == 0x41 else
                ("i64.const", r.s(64)) if op == 0x42 else
                ("f32.const", struct.unpack("<f", r.read_bytes(4))[0]) if op == 0x43 else
                ("f64.const", struct.unpack("<d", r.read_bytes(8))[0]) if op == 0x44 else
                ("ref.func", r.u())
            )
            stack.append(v)
            ops.append(f"{lbl} {v}")
        elif op in (0x23, 0xD0):
            stack.append(None)
            ops.append(f"global.get {r.u()}" if op == 0x23 else f"ref.null {r.s(33)}")
        elif op in _CONST_ARITH:
            name, mask, fn = _CONST_ARITH[op]
            ops.append(name)
            if len(stack) >= 2 and isinstance(stack[-1], int) and isinstance(stack[-2], int):
                b, a = stack.pop(), stack.pop()
                stack.append(fn(a, b) & mask)
            else:
                stack.append(None)
        elif op == 0xFD:
            sub = r.u()
            if sub == 12:
                hx = r.read_bytes(16).hex()
                stack.append(hx)
                ops.append(f"v128.const 0x{hx}")
            else:
                ops.append(f"simd.0x{sub:x}")
        else:
            raise WasmParseError(f"unsupported opcode 0x{op:02x} in constant expression")
    return (stack[-1] if stack else None), "; ".join(ops)


def _scan_code_body(data: bytes, start: int, end: int) -> dict[str, Any]:
    r = _BinaryReader(data, start, end)
    local_count = 0
    for _ in range(r.u()):
        local_count += r.u()
        r.valtype()
    direct_calls: list[int] = []
    seen_direct: set[int] = set()
    indirect = insns = 0
    while r.pos < r.end:
        op = r.u8()
        insns += 1
        if op in (0x02, 0x03, 0x04):
            if r.pos >= r.end:
                raise WasmParseError("unexpected EOF in blocktype")
            peek = r.data[r.pos]
            if peek == 0x40 or peek in VALTYPE_NAMES:
                r.pos += 1
            else:
                r.pos += int(peek in (0x63, 0x64))
                r.s(33)
        elif op in (0x0C, 0x0D, 0x3F, 0x40, 0xD2, 0xD5, 0xD6) or 0x20 <= op <= 0x26:
            r.u()
        elif op == 0x0E:
            [r.u() for _ in range(r.u() + 1)]
        elif op in (0x10, 0x12):
            if (target := r.u()) not in seen_direct:
                seen_direct.add(target)
                direct_calls.append(target)
        elif op in (0x11, 0x13, 0x14, 0x15):
            r.u()
            if op in (0x11, 0x13):
                r.u()
            indirect += 1
        elif op == 0x1C:
            [r.valtype() for _ in range(r.u())]
        elif 0x28 <= op <= 0x3E:
            r.memarg()
        elif op in (0x41, 0x42, 0xD0):
            r.s(32 if op == 0x41 else (64 if op == 0x42 else 33))
        elif op in (0x43, 0x44):
            r.read_bytes(4 if op == 0x43 else 8)
        elif op == 0xFC:
            sub = r.u()
            for _ in range(2 if sub in (8, 10, 12, 14) else (1 if sub in (9, 11, 13, 15, 16, 17) else 0)):
                r.u()
        elif op == 0xFD:
            sub = r.u()
            if sub in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 92, 93):
                r.memarg()
            elif 84 <= sub <= 91:
                r.memarg()
                r.u8()
            elif sub in (12, 13):
                r.read_bytes(16)
            elif 21 <= sub <= 34:
                r.u8()
        elif op == 0xFE:
            r.u8() if r.u() == 0x03 else r.memarg()
    return {"local_count": local_count, "instruction_count": insns, "direct_calls": direct_calls, "indirect_call_count": indirect, "body_size": end - start}


def _parse_name_section(sec_bytes: bytes) -> tuple[str | None, dict[int, str]]:
    module_name: str | None = None
    func_names: dict[int, str] = {}
    r = _BinaryReader(sec_bytes)
    try:
        while r.pos < r.end:
            sub_id, sub_len = r.u8(), r.u()
            sub_end = r.pos + sub_len
            if sub_end > r.end:
                break
            sr = _BinaryReader(sec_bytes, r.pos, sub_end)
            if sub_id == 0:
                module_name = sr.name()
            elif sub_id == 1:
                for _ in range(sr.u()):
                    func_names[sr.u()] = sr.name()
            r.pos = sub_end
    except WasmParseError:
        pass
    return module_name, func_names


def parse_wasm_module(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or data[:4] != WASM_MAGIC:
        raise WasmParseError("invalid WASM magic header")
    version = struct.unpack_from("<I", data, 4)[0]
    r = _BinaryReader(data, 8, len(data))

    sections, types, imports, func_type_indices = [], [], [], []
    tables, memories, globals_list, exports, code_bodies = [], [], [], [], []
    data_segments, raw_data_segments, custom_sections, structural_errors = [], [], [], []
    debug_func_names: dict[int, str] = {}
    start_func = datacount = module_name = None
    elements_count, last_order_rank = 0, -1
    imported_counts = {k: 0 for k in ("func", "table", "memory", "global", "tag")}

    while r.pos < r.end:
        sec_offset = r.pos
        sec_id, sec_size = r.u8(), r.u()
        sec_start, sec_end = r.pos, r.pos + sec_size
        if sec_end > r.end:
            raise WasmParseError(f"section id={sec_id} at offset {sec_offset} exceeds module bounds (need {sec_end}, have {r.end})")

        sec_name = SECTION_NAMES.get(sec_id, f"unknown_{sec_id}")
        if sec_id != 0:
            rank = SECTION_ORDER_RANK.get(sec_id)
            if rank is None:
                structural_errors.append(f"unknown section id {sec_id} at offset {sec_offset}")
            elif rank <= last_order_rank:
                structural_errors.append(f"out-of-order or duplicate section '{sec_name}' (id={sec_id}) at offset {sec_offset}")
            else:
                last_order_rank = rank

        sr = _BinaryReader(data, sec_start, sec_end)
        sec_entry: dict[str, Any] = {"id": sec_id, "name": sec_name, "offset": sec_offset, "size": sec_size}

        if sec_id == 0:
            cname = sr.name()
            payload_bytes = data[sr.pos : sec_end]
            sec_entry["custom_name"] = cname
            custom_sections.append({"name": cname, "offset": sec_offset, "size": len(payload_bytes), "sha256": _sha256_hex(payload_bytes)})
            if cname == "name":
                m_name, f_names = _parse_name_section(payload_bytes)
                if m_name is not None:
                    module_name = m_name
                debug_func_names.update(f_names)
        elif sec_id == 1:
            for idx in range(sr.u()):
                form = sr.u8()
                if form == 0x60:
                    params = [sr.valtype() for _ in range(sr.u())]
                    results = [sr.valtype() for _ in range(sr.u())]
                    types.append({"index": idx, "form": "func", "params": params, "results": results, "signature": f"({', '.join(params)}) -> ({', '.join(results)})"})
                else:
                    types.append({"index": idx, "form": f"0x{form:02x}", "params": [], "results": []})
                    break
        elif sec_id == 2:
            for _ in range(sr.u()):
                mod, nm, kb = sr.name(), sr.name(), sr.u8()
                kind = KIND_NAMES.get(kb, f"unknown_{kb}")
                imp: dict[str, Any] = {"module": mod, "name": nm, "kind": kind}
                if kind in imported_counts:
                    imp["index"] = imported_counts[kind]
                    imported_counts[kind] += 1
                if kind == "func":
                    ti = sr.u()
                    imp["type_index"] = ti
                    if 0 <= ti < len(types):
                        imp["params"], imp["results"] = types[ti]["params"], types[ti]["results"]
                elif kind == "table":
                    et, lim = sr.valtype(), sr.limits()
                    imp.update(elem_type=et, limits=lim)
                    tables.append({"index": imp["index"], "elem_type": et, "limits": lim, "imported": True})
                elif kind == "memory":
                    lim = sr.limits()
                    imp["limits"] = lim
                    memories.append({"index": imp["index"], "limits": lim, "imported": True})
                elif kind == "global":
                    vt, mut = sr.valtype(), bool(sr.u8())
                    imp.update(valtype=vt, mutable=mut)
                    globals_list.append({"index": imp["index"], "valtype": vt, "mutable": mut, "imported": True, "init": None})
                elif kind == "tag":
                    sr.u8()
                    imp["type_index"] = sr.u()
                imports.append(imp)
        elif sec_id == 3:
            func_type_indices.extend(sr.u() for _ in range(sr.u()))
        elif sec_id == 4:
            tables.extend({"index": len(tables) + i, "elem_type": sr.valtype(), "limits": sr.limits(), "imported": False} for i in range(sr.u()))
        elif sec_id == 5:
            memories.extend({"index": len(memories) + i, "limits": sr.limits(), "imported": False} for i in range(sr.u()))
        elif sec_id == 6:
            for _ in range(sr.u()):
                vt, mut = sr.valtype(), bool(sr.u8())
                iv, ie = _read_const_expr(sr)
                globals_list.append({"index": len(globals_list), "valtype": vt, "mutable": mut, "imported": False, "init": iv, "init_expr": ie})
        elif sec_id == 7:
            exports.extend({"name": sr.name(), "kind": KIND_NAMES.get(kb := sr.u8(), f"unknown_{kb}"), "index": sr.u()} for _ in range(sr.u()))
        elif sec_id == 8:
            start_func = sr.u()
        elif sec_id == 9:
            elements_count = sr.u()
        elif sec_id == 10:
            for _ in range(sr.u()):
                bsz = sr.u()
                bstart, bend = sr.pos, sr.pos + bsz
                if bend > sec_end:
                    raise WasmParseError(f"code body exceeds code section bounds at offset {bstart}")
                code_bodies.append(_scan_code_body(data, bstart, bend))
                sr.pos = bend
        elif sec_id == 11:
            for seg_idx in range(sr.u()):
                mf = sr.u()
                if mf in (0, 2):
                    mode, mem_idx = "active", (0 if mf == 0 else sr.u())
                    off_val, off_expr = _read_const_expr(sr)
                elif mf == 1:
                    mode, mem_idx, off_val, off_expr = "passive", None, None, ""
                else:
                    raise WasmParseError(f"unknown data segment flag {mf}")
                seg_bytes = sr.read_bytes(sr.u())
                seg_off = off_val if isinstance(off_val, int) else None
                data_segments.append({
                    "segment_index": seg_idx, "mode": mode, "memory_index": mem_idx, "offset": seg_off,
                    "offset_hex": hex(seg_off) if seg_off is not None else None, "offset_expr": off_expr or None,
                    "size": len(seg_bytes), "sha256": _sha256_hex(seg_bytes), "ascii_preview": _ascii_preview(seg_bytes),
                })
                raw_data_segments.append({"segment_index": seg_idx, "mode": mode, "memory_index": mem_idx, "offset": seg_off, "bytes": seg_bytes})
        elif sec_id == 12:
            datacount = sr.u()

        sections.append(sec_entry)
        r.pos = sec_end

    func_exports: dict[int, list[str]] = {}
    for exp in exports:
        if exp["kind"] == "func":
            func_exports.setdefault(exp["index"], []).append(exp["name"])

    functions: list[dict[str, Any]] = []
    func_names: dict[int, str] = {}
    for imp in imports:
        if imp["kind"] == "func":
            idx, ti = imp["index"], imp["type_index"]
            ti_d = types[ti] if 0 <= ti < len(types) else {"params": [], "results": []}
            disp = f"{imp['module']}.{imp['name']}"
            func_names[idx] = disp
            functions.append({
                "index": idx, "name": debug_func_names.get(idx, disp), "is_import": True, "import": disp,
                "exports": func_exports.get(idx, []), "type_index": ti,
                "params": ti_d["params"], "results": ti_d["results"], "body_size": 0,
            })

    if len(func_type_indices) != len(code_bodies):
        structural_errors.append(f"function section count ({len(func_type_indices)}) != code section count ({len(code_bodies)})")

    num_imp = imported_counts["func"]
    for def_i, ti in enumerate(func_type_indices):
        idx = num_imp + def_i
        if not (0 <= ti < len(types)):
            structural_errors.append(f"function {idx} references invalid type index {ti}")
            ti_d: dict[str, Any] = {"params": [], "results": []}
        else:
            ti_d = types[ti]
        body = code_bodies[def_i] if def_i < len(code_bodies) else {}
        exps = func_exports.get(idx, [])
        nm = debug_func_names.get(idx) or (exps[0] if exps else f"func_{idx}")
        func_names[idx] = nm
        functions.append({
            "index": idx, "name": nm, "is_import": False, "import": None, "exports": exps, "type_index": ti,
            "params": ti_d["params"], "results": ti_d["results"], "body_size": body.get("body_size", 0),
            "local_count": body.get("local_count", 0), "instruction_count": body.get("instruction_count", 0),
        })

    total_funcs = len(functions)
    if start_func is not None and not (0 <= start_func < total_funcs):
        structural_errors.append(f"start function index {start_func} out of range (0..{total_funcs - 1})")
    if datacount is not None and datacount != len(data_segments):
        structural_errors.append(f"datacount ({datacount}) != data segments ({len(data_segments)})")
    kind_limits = {"func": total_funcs, "memory": len(memories), "table": len(tables), "global": len(globals_list)}
    for exp in exports:
        if (lim := kind_limits.get(exp["kind"])) is not None and not (0 <= exp["index"] < lim):
            structural_errors.append(f"export '{exp['name']}' {exp['kind']} index {exp['index']} out of range")

    call_graph = []
    for def_i, body in enumerate(code_bodies):
        idx, ic = num_imp + def_i, body["indirect_call_count"]
        targets: list[dict[str, Any]] = [{"kind": "direct", "index": t, "name": func_names.get(t, f"func_{t}")} for t in body["direct_calls"]]
        if ic > 0:
            targets.append({"kind": "call_indirect", "target": "runtime-unknown", "count": ic})
        call_graph.append({
            "func_index": idx, "name": func_names.get(idx, f"func_{idx}"), "exports": func_exports.get(idx, []),
            "direct_calls": body["direct_calls"], "indirect_calls": "runtime-unknown" if ic > 0 else None,
            "indirect_call_count": ic, "targets": targets,
        })

    return {
        "sha256": _sha256_hex(data), "size_bytes": len(data), "version": version, "module_name": module_name,
        "sections": sections, "types": types, "imports": imports, "exports": exports, "functions": functions,
        "memories": memories, "tables": tables, "globals": globals_list, "start": start_func,
        "elements_count": elements_count, "data_segments": data_segments, "custom_sections": custom_sections,
        "call_graph": call_graph, "_raw_data_segments": raw_data_segments,
        "_structural_errors": structural_errors, "_num_imported_funcs": num_imp,
    }


def _find_tool(name: str) -> str | None:
    return shutil.which(name)


def _run_tool(cmd: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def _run_wabt_tool(cmd_prefix: list[str], target_path: Path | str, timeout_s: float = 15.0, *, enable_all: bool = True) -> tuple[int, str, str]:
    target = str(target_path)
    if enable_all:
        rc, out, err = _run_tool([*cmd_prefix, "--enable-all", target], timeout_s=timeout_s)
        if rc != 0:
            rc2, out2, err2 = _run_tool([*cmd_prefix, target], timeout_s=timeout_s)
            low = (err or "").lower()
            if rc2 == 0 or ("--enable-all" in low and any(k in low for k in ("unknown option", "unrecognized option", "invalid option"))):
                return rc2, out2, err2
        return rc, out, err
    return _run_tool([*cmd_prefix, target], timeout_s=timeout_s)


def _run_disasm_tool(data: bytes, timeout_s: float, prefix: str, missing_msg: str) -> tuple[str, str]:
    objdump, wasm2wat = _find_tool("wasm-objdump"), _find_tool("wasm2wat")
    if not objdump and not wasm2wat:
        raise _RespAbort(_make_response(False, "tool_unavailable", missing_msg))
    tool_name, cmd = ("wasm-objdump", [objdump, "-d"]) if objdump else ("wasm2wat", [wasm2wat])
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        p = Path(tmp) / "input.wasm"
        p.write_bytes(data)
        try:
            rc, out, err = _run_wabt_tool(cmd, p, timeout_s=timeout_s, enable_all=(tool_name != "wasm-objdump"))
        except subprocess.TimeoutExpired:
            raise _RespAbort(_make_response(False, "timeout", f"{tool_name} timed out")) from None
        if rc != 0:
            raise _RespAbort(_make_response(False, "tool_error", f"{tool_name} failed (rc={rc}): {(err or '').strip()[:500]}"))
        return tool_name, out

def _format_optimize_warning(detail: str) -> str:
    single = re.sub(r"\s+", " ", detail).strip()
    msg = f"wasm-opt skipped: {single}" if single else "wasm-opt skipped"
    return msg[:197] + "..." if len(msg) > 200 else msg

def _resolve_function_target(meta: dict[str, Any], func_spec: Any) -> tuple[int | None, set[str]]:
    if func_spec is None or not (spec := str(func_spec).strip()):
        return None, set()
    m = re.match(r"^(?:func\[(\d+)\]|func_(\d+)|(\d+))$", spec)
    tidx = int(next(g for g in m.groups() if g is not None)) if m else None
    aliases: set[str] = {spec}
    for fn in meta["functions"]:
        if (tidx is not None and fn["index"] == tidx) or spec == fn["name"] or spec in fn["exports"]:
            tidx = fn["index"]
            aliases.update({fn["name"], *fn["exports"]})
            break
    if tidx is not None:
        aliases.update({f"func[{tidx}]", f"func_{tidx}", f"f_{tidx}"})
    return tidx, aliases

def _scan_balanced(text: str, start: int, open_ch: str, close_ch: str, line_c: str, blk_o: str, blk_c: str) -> int:
    depth, i, n, in_str = 0, start, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif text.startswith(line_c, i):
            i = n if (nl := text.find("\n", i)) == -1 else nl + 1
            continue
        elif text.startswith(blk_o, i):
            i = n if (ec := text.find(blk_c, i + len(blk_o))) == -1 else ec + len(blk_c)
            continue
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1

def _extract_wat_function(wat_text: str, tidx: int | None, aliases: set[str]) -> str | None:
    idx_marker = f"(;{tidx};)" if tidx is not None else None
    name_markers = {f"${a}" for a in aliases if a and not a.isdigit()}
    pos, n = 0, len(wat_text)
    while (start := wat_text.find("(func", pos)) != -1:
        if (after := start + 5) < n and wat_text[after] not in " \t\n\r(":
            pos = after
            continue
        if (end_i := _scan_balanced(wat_text, start, "(", ")", ";;", "(;", ";)")) == -1:
            return None
        block = wat_text[start : end_i + 1]
        header = block.split("\n", 1)[0]
        if (idx_marker and idx_marker in header) or any(
            tok in name_markers or (tok.startswith('"') and tok.strip('"') in aliases)
            for tok in re.findall(r"\$[^\s()]+|\"[^\"]+\"", header)
        ):
            return block
        pos = end_i + 1
    return None

def _extract_decompiled_function(text: str, tidx: int | None, aliases: set[str]) -> str | None:
    for m in re.finditer(r"^(?:export\s+)?function\s+([A-Za-z0-9_$.]+)\s*\(", text, re.MULTILINE):
        fn = m.group(1)
        if fn in aliases or (tidx is not None and fn in (f"f_{tidx}", f"func_{tidx}")):
            if (brace := text.find("{", m.end())) != -1 and (end_i := _scan_balanced(text, brace, "{", "}", "//", "/*", "*/")) != -1:
                return text[m.start() : end_i + 1]
    return None

def _extract_objdump_function(text: str, tidx: int | None, aliases: set[str]) -> str | None:
    hdr_re = re.compile(r"^\s*[0-9a-fA-F]+\s+func\[(\d+)\](?:\s+<([^>]+)>)?\s*:")
    collecting, collected = False, []
    for line in text.splitlines():
        if m := hdr_re.match(line):
            if collecting:
                break
            if (tidx is not None and int(m.group(1)) == tidx) or (m.group(2) and m.group(2) in aliases):
                collecting = True
                collected.append(line)
        elif collecting:
            collected.append(line)
    return "\n".join(collected).rstrip() if collected else None

def _filter_func_text(meta: dict[str, Any], text: str, func_filter: Any, extractor: Any, tool_name: str, **extra: Any) -> tuple[str, str | None]:
    if func_filter is None or not str(func_filter).strip():
        return text, None
    tidx, aliases = _resolve_function_target(meta, func_filter)
    extracted = extractor(text, tidx, aliases)
    if extracted is None:
        raise _RespAbort(_make_response(False, "not_found", f"function {func_filter!r} not found in {tool_name} output", tool=tool_name, **extra))
    return extracted, str(func_filter)

def action_inspect(payload: dict[str, Any]) -> dict[str, Any]:
    data, source_info = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}", validated=False, algorithm_certified=False)
    structural_errors = meta.pop("_structural_errors")
    meta.pop("_raw_data_segments", None)
    meta.pop("_num_imported_funcs", None)
    validator = _find_tool("wasm-validate")
    validation_error: str | None = None
    if validator:
        validation_method = "wasm-validate"
        with tempfile.TemporaryDirectory(prefix="wasm_val_") as tmp:
            p = Path(tmp) / "input.wasm"
            p.write_bytes(data)
            try:
                rc, _out, err = _run_wabt_tool([validator], p, timeout_s=min(_timeout_s(payload), 15.0), enable_all=True)
                validated = rc == 0
                if not validated:
                    validation_error = (err or "wasm-validate failed").strip()[:1000]
            except subprocess.TimeoutExpired:
                validated, validation_error = False, "wasm-validate timed out"
    else:
        validation_method, validated = "structural", not structural_errors
        if structural_errors:
            validation_error = "; ".join(structural_errors[:5])
    return _make_response(
        True, "ok", None, validated=validated, validation_method=validation_method,
        validation_error=validation_error, algorithm_certified=False, source=source_info, **meta,
    )

def action_decompile(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    meta = parse_wasm_module(data)
    fmt = str(payload.get("format", "decompile")).strip().lower()
    if fmt not in ("decompile", "wat"):
        raise WasmInputError("'format' must be 'decompile' or 'wat'")
    optimize, func_filter = bool(payload.get("optimize", False)), payload.get("function")
    max_chars = _clamp_int(payload.get("max_chars"), DEFAULT_MAX_CHARS, 128, HARD_MAX_CHARS, "max_chars")
    timeout_s = _timeout_s(payload)
    wasm_dec, wasm2wat, wasm_opt = _find_tool("wasm-decompile"), _find_tool("wasm2wat"), _find_tool("wasm-opt")
    if optimize and not wasm_opt:
        return _make_response(False, "tool_unavailable", "optimize=True requested but 'wasm-opt' (binaryen) is not installed")
    actual_format, fallback_used = fmt, False
    if fmt == "decompile" and wasm_dec:
        tool_path, tool_name = wasm_dec, "wasm-decompile"
    elif wasm2wat:
        tool_path, tool_name = wasm2wat, "wasm2wat"
        if fmt == "decompile":
            actual_format, fallback_used = "wat", True
    else:
        return _make_response(False, "tool_unavailable", "neither 'wasm-decompile' nor 'wasm2wat' (wabt) is installed" if fmt == "decompile" else "'wasm2wat' (wabt) is not installed")

    with tempfile.TemporaryDirectory(prefix="wasm_dec_") as tmp:
        in_path = Path(tmp) / "input.wasm"
        in_path.write_bytes(data)
        target_path, optimized, optimize_warning = in_path, False, None
        if optimize and wasm_opt:
            opt_path = Path(tmp) / "optimized.wasm"
            try:
                rc, _out, err = _run_tool([wasm_opt, "-O3", "--all-features", str(in_path), "-o", str(opt_path)], timeout_s=timeout_s)
            except subprocess.TimeoutExpired:
                optimize_warning = _format_optimize_warning("wasm-opt -O3 timed out")
            else:
                if rc != 0 or not opt_path.exists():
                    optimize_warning = _format_optimize_warning(f"rc={rc}: {(err or f'exit code {rc}').strip()}")
                else:
                    target_path, optimized = opt_path, True
                    try:
                        meta = parse_wasm_module(opt_path.read_bytes())
                    except WasmParseError:
                        pass

        def _run_dec(p: Path) -> tuple[int, str, str]:
            try:
                return _run_wabt_tool([tool_path], p, timeout_s=timeout_s, enable_all=True)
            except subprocess.TimeoutExpired:
                raise _RespAbort(_make_response(False, "timeout", f"{tool_name} timed out")) from None

        rc, out, err = _run_dec(target_path)
        if rc != 0 and optimized and target_path != in_path:
            optimize_warning = _format_optimize_warning(f"{tool_name} rejected optimized output (rc={rc}): {(err or f'exit code {rc}').strip()}")
            optimized, target_path, meta = False, in_path, parse_wasm_module(data)
            rc, out, err = _run_dec(target_path)
        if rc != 0:
            return _make_response(False, "tool_error", f"{tool_name} failed (rc={rc}): {(err or '').strip()[:500]}")

    extractor = _extract_wat_function if actual_format == "wat" else _extract_decompiled_function
    text, matched_fn = _filter_func_text(meta, out, func_filter, extractor, tool_name, format=actual_format, optimized=optimized, optimize_warning=optimize_warning)
    total_chars, truncated = len(text), len(text) > max_chars
    return _make_response(
        True, "ok", None, tool=tool_name, format=actual_format, fallback_used=fallback_used,
        optimized=optimized, optimize_warning=optimize_warning, function=matched_fn,
        total_chars=total_chars, truncated=truncated, text=text[:max_chars] if truncated else text,
    )

def action_disasm(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    meta = parse_wasm_module(data)
    max_lines = _clamp_int(payload.get("max_lines", payload.get("max_instructions")), DEFAULT_DISASM_MAX_LINES, 1, HARD_DISASM_MAX_LINES, "max_lines")
    max_chars = _clamp_int(payload.get("max_chars"), DEFAULT_MAX_CHARS, 128, HARD_MAX_CHARS, "max_chars")
    tool_name, out = _run_disasm_tool(data, _timeout_s(payload), "wasm_dis_", "neither 'wasm-objdump' nor 'wasm2wat' (wabt) is installed")
    extractor = _extract_objdump_function if tool_name == "wasm-objdump" else _extract_wat_function
    text, matched_fn = _filter_func_text(meta, out, payload.get("function"), extractor, tool_name)
    lines = text.splitlines()
    truncated = len(lines) > max_lines
    joined = "\n".join(lines[:max_lines])
    if len(joined) > max_chars:
        joined, truncated = joined[:max_chars], True
    return _make_response(True, "ok", None, tool=tool_name, function=matched_fn, total_lines=len(lines), returned_lines=len(joined.splitlines()), truncated=truncated, text=joined)

def _extract_printable_strings(raw: bytes, min_length: int) -> list[tuple[int, str]]:
    results, i, n = [], 0, len(raw)
    while i < n:
        start, chars = i, []
        while i < n:
            b = raw[i]
            if 0x20 <= b <= 0x7E or b == 0x09:
                chars.append(chr(b))
                i += 1
            elif b >= 0xC2:
                seq_len = 2 if b < 0xE0 else (3 if b < 0xF0 else (4 if b < 0xF5 else 0))
                if seq_len and i + seq_len <= n:
                    try:
                        ch = raw[i : i + seq_len].decode("utf-8")
                        if ch.isprintable():
                            chars.append(ch)
                            i += seq_len
                            continue
                    except UnicodeDecodeError:
                        pass
                break
            else:
                break
        if len(chars) >= min_length:
            results.append((start, "".join(chars)))
        if i == start:
            i += 1
    return results

def action_strings(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    meta = parse_wasm_module(data)
    min_length = _clamp_int(payload.get("min_length"), DEFAULT_STRINGS_MIN_LENGTH, 1, 1024, "min_length")
    limit = _clamp_int(payload.get("limit"), DEFAULT_STRINGS_LIMIT, 1, HARD_STRINGS_LIMIT, "limit")
    contains = payload.get("contains")
    if contains is not None and not isinstance(contains, str):
        raise WasmInputError("'contains' must be a string")
    case_sensitive = bool(payload.get("case_sensitive", True))
    needle = contains if (contains is None or case_sensitive) else contains.lower()
    found, truncated = [], False
    for seg in meta["_raw_data_segments"]:
        base_off = seg["offset"]
        for rel_off, val in _extract_printable_strings(seg["bytes"], min_length):
            if needle is not None and needle not in (val if case_sensitive else val.lower()):
                continue
            if len(found) >= limit:
                truncated = True
                break
            abs_off = (base_off + rel_off) if base_off is not None else rel_off
            found.append({"offset": abs_off, "offset_hex": hex(abs_off), "segment_index": seg["segment_index"], "value": val, "length": len(val)})
        if truncated:
            break
    return _make_response(True, "ok", None, count=len(found), truncated=truncated, min_length=min_length, strings=found)

def action_search(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    meta = parse_wasm_module(data)
    hex_pat, int_val, ascii_pat = payload.get("hex_pattern"), payload.get("int_value"), payload.get("ascii")
    mnemonic, pattern = payload.get("mnemonic"), payload.get("pattern")
    limit = _clamp_int(payload.get("limit"), DEFAULT_SEARCH_LIMIT, 1, HARD_SEARCH_LIMIT, "limit")
    has_data = any(x is not None for x in (hex_pat, int_val, ascii_pat))
    has_disasm = any(x is not None for x in (mnemonic, pattern))
    if not has_data and not has_disasm:
        raise WasmInputError("search requires at least one of 'hex_pattern', 'int_value', 'ascii', 'mnemonic', or 'pattern'")
    hits, truncated = [], False
    if has_data:
        needles: list[tuple[str, bytes]] = []
        if hex_pat is not None:
            if not (raw_pat := _parse_hex(hex_pat, "hex_pattern", max_bytes=4096)):
                raise WasmInputError("hex_pattern cannot be empty")
            needles.append(("hex", raw_pat))
        if ascii_pat is not None:
            if not isinstance(ascii_pat, str) or not ascii_pat:
                raise WasmInputError("'ascii' must be a non-empty string")
            needles.append(("ascii", ascii_pat.encode("utf-8")))
        if int_val is not None:
            iv = _parse_int(int_val, "int_value")
            bw = _parse_int(payload["bitwidth"], "bitwidth") if payload.get("bitwidth") is not None else None
            if bw not in (None, 32, 64):
                raise WasmInputError("bitwidth must be 32 or 64")
            for bits, sfmt, ufmt in ((32, "<i", "<I"), (64, "<q", "<Q")):
                if bw in (None, bits):
                    if -(1 << (bits - 1)) <= iv <= (1 << bits) - 1:
                        needles.append((f"i{bits}_le", struct.pack(sfmt if iv < 0 else ufmt, iv)))
                    elif bw == bits:
                        raise WasmInputError(f"int_value {iv} out of {bits}-bit range")
            if not needles:
                raise WasmInputError(f"int_value {iv} out of 64-bit range")
        for seg in meta["_raw_data_segments"]:
            sb, base_off = seg["bytes"], seg["offset"]
            for mtype, ndl in needles:
                start = 0
                while (pos := sb.find(ndl, start)) != -1:
                    if len(hits) >= limit:
                        truncated = True
                        break
                    abs_off = (base_off + pos) if base_off is not None else pos
                    hits.append({
                        "scope": "data", "match_type": mtype, "segment_index": seg["segment_index"],
                        "offset": abs_off, "offset_hex": hex(abs_off), "length": len(ndl),
                        "matched_hex": ndl.hex(), "context_hex": sb[max(0, pos - 8) : min(len(sb), pos + len(ndl) + 8)].hex(),
                    })
                    start = pos + 1
                if truncated:
                    break
            if truncated:
                break
    if has_disasm and not truncated:
        tool_name, out = _run_disasm_tool(data, _timeout_s(payload), "wasm_srch_", "disassembly search requires 'wasm-objdump' or 'wasm2wat' (wabt)")
        compiled_re: re.Pattern[str] | None = None
        if pattern is not None:
            if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
                raise WasmInputError("'pattern' must be a non-empty string (<= 256 chars)")
            if bool(payload.get("regex", False)):
                try:
                    compiled_re = re.compile(pattern)
                except re.error as exc:
                    raise WasmInputError(f"invalid regex in 'pattern': {exc}") from exc
        if mnemonic is not None and (not isinstance(mnemonic, str) or not mnemonic.strip()):
            raise WasmInputError("'mnemonic' must be a non-empty string")
        mnem_low = mnemonic.strip().lower() if mnemonic else None
        hdr_re, wat_re, cur_fn = re.compile(r"^\s*[0-9a-fA-F]+\s+(func\[\d+\](?:\s+<[^>]+>)?)\s*:"), re.compile(r"^\s*\(func\s+([^\n()]+)"), None
        for line_no, line in enumerate(out.splitlines(), start=1):
            if hm := hdr_re.match(line):
                cur_fn = hm.group(1)
            elif wm := wat_re.match(line):
                cur_fn = wm.group(1).strip()
            if (mnem_low is not None and mnem_low in line.lower()) or (
                pattern is not None and (bool(compiled_re.search(line)) if compiled_re else pattern in line)
            ):
                if len(hits) >= limit:
                    truncated = True
                    break
                hits.append({"scope": "disasm", "tool": tool_name, "line_number": line_no, "function": cur_fn, "line": line.strip()})
    return _make_response(True, "ok", None, count=len(hits), truncated=truncated, hits=hits)


def _to_signed_int(val: Any, bits: int, name: str = "arg") -> int:
    iv = _parse_int(val, name)
    if iv < -(1 << (bits - 1)) or iv >= (1 << bits):
        raise WasmInputError(f"{name} ({iv}) out of i{bits} range")
    iv &= (1 << bits) - 1
    return iv - (1 << bits) if iv & (1 << (bits - 1)) else iv


def _coerce_for_valtype(val: Any, vt: Any, name: str = "value") -> Any:
    nm = str(vt).strip().lower()
    if nm in ("i32", "i64"):
        return _to_signed_int(val, 32 if nm == "i32" else 64, name)
    if nm in ("f32", "f64"):
        if isinstance(val, bool):
            raise WasmInputError(f"{name} must be numeric, not bool")
        try:
            return float(val)
        except (TypeError, ValueError) as exc:
            raise WasmInputError(f"invalid float for {name}: {val!r}") from exc
    return val


def _is_out_of_fuel_trap(exc: BaseException) -> bool:
    tc, tc_cls = getattr(exc, "trap_code", None), getattr(wasmtime, "TrapCode", None)
    if tc_cls is not None and tc == getattr(tc_cls, "OUT_OF_FUEL", object()):
        return True
    msg = str(getattr(exc, "message", "") or exc).lower()
    return "all fuel consumed" in msg or "out of fuel" in msg


def _format_missing_imports(counts: dict[tuple[str, str], int]) -> list[dict[str, Any]]:
    return [{"module": m, "name": n, "count": c} for (m, n), c in sorted(counts.items()) if c > 0]


def _instantiate_module(
    engine: Any, module: Any, *, init_max_fuel: int, auto_stub: bool,
    import_stubs: dict[str, Any], call_initialize: bool = True, target_export: str | None = None,
) -> dict[str, Any]:
    wt = wasmtime
    assert wt is not None
    store, linker = wt.Store(engine), wt.Linker(engine)
    if hasattr(store, "set_limits"):
        try:
            store.set_limits(memory_size=DEFAULT_STORE_MAX_MEMORY_BYTES, table_elements=100_000, instances=16, tables=16, memories=16)
        except Exception:
            pass

    missing_counts: dict[tuple[str, str], int] = {}
    unresolved: list[dict[str, Any]] = []
    imported_memory: Any = None

    for imp in module.imports:
        mod_name, field_name, imp_ty = imp.module, imp.name, imp.type
        k_dot, k_col = f"{mod_name}.{field_name}", f"{mod_name}:{field_name}"
        has_exp = k_dot in import_stubs or k_col in import_stubs
        exp_val = import_stubs[k_dot] if k_dot in import_stubs else import_stubs.get(k_col)

        if isinstance(imp_ty, wt.FuncType) and (has_exp or auto_stub):
            results = list(imp_ty.results)
            if has_exp:
                if not results:
                    rv: Any = None
                elif len(results) == 1:
                    rv = _coerce_for_valtype(exp_val, results[0], k_dot)
                else:
                    if not isinstance(exp_val, (list, tuple)) or len(exp_val) != len(results):
                        raise WasmInputError(f"import_stubs[{k_dot!r}] must have {len(results)} return values")
                    rv = tuple(_coerce_for_valtype(v, rt, k_dot) for v, rt in zip(exp_val, results))
                linker.define(store, mod_name, field_name, wt.Func(store, imp_ty, lambda *_a, _rv=rv: _rv))
            else:
                z = [_ZERO_VALS.get(str(rt).strip().lower()) for rt in results]
                zr: Any = None if not z else (z[0] if len(z) == 1 else tuple(z))
                key = (mod_name, field_name)
                missing_counts.setdefault(key, 0)

                def _auto(*_a: Any, _k: tuple[str, str] = key, _zr: Any = zr) -> Any:
                    missing_counts[_k] = missing_counts.get(_k, 0) + 1
                    return _zr

                linker.define(store, mod_name, field_name, wt.Func(store, imp_ty, _auto))
        elif isinstance(imp_ty, wt.MemoryType) and auto_stub:
            shared_cls = getattr(wt, "SharedMemory", None)
            if shared_cls is not None and getattr(imp_ty, "is_shared", False):
                mem_obj = shared_cls(engine, imp_ty)
            else:
                mem_obj = wt.Memory(store, imp_ty)
            imported_memory = imported_memory or mem_obj
            _define_memory_import(linker, store, mod_name, field_name, mem_obj)
        elif isinstance(imp_ty, wt.GlobalType) and (has_exp or auto_stub):
            gv = _coerce_for_valtype(exp_val, imp_ty.content, k_dot) if has_exp else _ZERO_VALS.get(str(imp_ty.content).strip().lower())
            linker.define(store, mod_name, field_name, wt.Global(store, imp_ty, gv))
        elif isinstance(imp_ty, wt.TableType) and auto_stub:
            linker.define(store, mod_name, field_name, wt.Table(store, imp_ty, None))
        else:
            kind = (
                "func" if isinstance(imp_ty, wt.FuncType) else
                "memory" if isinstance(imp_ty, wt.MemoryType) else
                "global" if isinstance(imp_ty, wt.GlobalType) else
                "table" if isinstance(imp_ty, wt.TableType) else "unknown"
            )
            unresolved.append({"module": mod_name, "name": field_name, "kind": kind, "count": 0})

    if unresolved:
        names = ", ".join(f"{u['module']}.{u['name']}" for u in unresolved[:8])
        return {"ok": False, "status": "missing_import", "error": f"unresolved imports (auto_stub=False): {names}", "missing_imports": unresolved, "init_fuel_consumed": 0}

    store.set_fuel(init_max_fuel)
    try:
        instance = linker.instantiate(store, module)
        exports = instance.exports(store)
        if call_initialize and target_export != "_initialize" and "_initialize" in exports:
            init_fn = exports["_initialize"]
            if isinstance(init_fn, wt.Func) and not init_fn.type(store).params and not init_fn.type(store).results:
                init_fn(store)
    except wt.Trap as trap:
        consumed, mi = max(0, init_max_fuel - store.get_fuel()), _format_missing_imports(missing_counts)
        if _is_out_of_fuel_trap(trap):
            return {"ok": False, "status": "init_fuel_exhausted", "error": f"initialization exceeded init_max_fuel ({init_max_fuel})", "init_fuel_consumed": consumed, "missing_imports": mi}
        tc = getattr(trap, "trap_code", None)
        return {"ok": False, "status": "trap", "error": str(getattr(trap, "message", None) or trap).strip(), "trap_code": tc.name if tc is not None else None, "init_fuel_consumed": consumed, "missing_imports": mi}
    except Exception as exc:
        return {"ok": False, "status": "trap", "error": f"instantiation failed: {exc}", "init_fuel_consumed": max(0, init_max_fuel - store.get_fuel()), "missing_imports": _format_missing_imports(missing_counts)}

    exports = instance.exports(store)
    mem_types = (wt.Memory, *((sc,) if (sc := getattr(wt, "SharedMemory", None)) is not None else ()))
    memory = exports["memory"] if ("memory" in exports and isinstance(exports["memory"], mem_types)) else next((v for v in exports.values() if isinstance(v, mem_types)), imported_memory)
    return {"ok": True, "store": store, "instance": instance, "exports": exports, "memory": memory, "init_fuel_consumed": max(0, init_max_fuel - store.get_fuel()), "missing_counts": missing_counts}


def _is_shared_memory(memory: Any) -> bool:
    wt = wasmtime
    shared_cls = getattr(wt, "SharedMemory", None) if wt is not None else None
    return shared_cls is not None and isinstance(memory, shared_cls)


def _shared_memory_ffi_modules() -> list[Any]:
    wt = wasmtime
    if wt is None:
        return []
    mods: list[Any] = []
    seen_ids: set[int] = set()

    def _add(obj: Any) -> None:
        if obj is not None and id(obj) not in seen_ids:
            seen_ids.add(id(obj))
            mods.append(obj)

    for attr in ("_ffi", "ffi", "_bindings"):
        _add(getattr(wt, attr, None))
    if getattr(wt, "__name__", None) == "wasmtime":
        for mod_name in ("wasmtime._ffi", "wasmtime._bindings"):
            try:
                _add(importlib.import_module(mod_name))
            except Exception:
                continue
    return mods


def _build_shared_memory_extern(memory: Any) -> Any:
    ptr_fn = getattr(memory, "ptr", None)
    if not callable(ptr_fn):
        return None
    for ffi in _shared_memory_ffi_modules():
        union_cls = getattr(ffi, "wasmtime_extern_union", None)
        extern_cls = getattr(ffi, "wasmtime_extern_t", None)
        kind = getattr(ffi, "WASMTIME_EXTERN_SHAREDMEMORY", None)
        if union_cls is not None and extern_cls is not None and kind is not None:
            union = union_cls(sharedmemory=ptr_fn())
            return extern_cls(kind, union)
    return None


def _define_memory_import(linker: Any, store: Any, mod_name: str, field_name: str, mem_obj: Any) -> None:
    try:
        linker.define(store, mod_name, field_name, mem_obj)
    except (TypeError, ctypes.ArgumentError):
        if not _is_shared_memory(mem_obj):
            raise
        # Work around upstream wasmtime-py SharedMemory._as_extern() double-pointer FFI bug
        # (ctypes.pointer(self.ptr()) instead of self.ptr(); bytecodealliance/wasmtime-py#318).
        if _build_shared_memory_extern(mem_obj) is None:
            raise
        try:
            mem_obj._as_extern = lambda _m=mem_obj: _build_shared_memory_extern(_m)
        except AttributeError:
            orig_as_extern = getattr(type(mem_obj), "_as_extern", None)

            def _patched_as_extern(self: Any) -> Any:
                orig_exc: Exception | None = None
                if callable(orig_as_extern):
                    try:
                        return orig_as_extern(self)
                    except (TypeError, ctypes.ArgumentError) as exc:
                        orig_exc = exc
                ext = _build_shared_memory_extern(self)
                if ext is not None:
                    return ext
                if orig_exc is not None:
                    raise orig_exc
                raise TypeError("SharedMemory._as_extern() single-pointer FFI fallback unavailable")

            type(mem_obj)._as_extern = _patched_as_extern
        linker.define(store, mod_name, field_name, mem_obj)


def _memory_size_pages(memory: Any, store: Any) -> int:
    if _is_shared_memory(memory):
        try:
            return int(memory.size())
        except (ctypes.ArgumentError, TypeError):
            # Work around upstream wasmtime-py SharedMemory.size() double-pointer FFI bug
            # (ctypes.byref(self.ptr()) instead of self.ptr(); bytecodealliance/wasmtime-py#318).
            ptr_fn = getattr(memory, "ptr", None)
            if callable(ptr_fn):
                for ffi in _shared_memory_ffi_modules():
                    size_fn = getattr(ffi, "wasmtime_sharedmemory_size", None)
                    if callable(size_fn):
                        try:
                            return int(size_fn(ptr_fn()))
                        except (ctypes.ArgumentError, TypeError):
                            pass
            return int(memory.data_len()) // WASM_PAGE_SIZE
    return int(memory.size(store))


def _memory_data_len(memory: Any, store: Any) -> int:
    if _is_shared_memory(memory):
        return int(memory.data_len())
    return int(memory.data_len(store))


def _memory_grow(memory: Any, store: Any, delta: int) -> int:
    if _is_shared_memory(memory):
        return int(memory.grow(delta))
    return int(memory.grow(store, delta))


def _memory_read(memory: Any, store: Any, start: int, stop: int) -> bytes:
    if stop <= start:
        return b""
    if _is_shared_memory(memory):
        mem_len = int(memory.data_len())
        if start < 0 or stop > mem_len:
            raise WasmInputError(f"shared memory read range [{start}, {stop}) out of bounds (size={mem_len})")
        if hasattr(memory, "read"):
            return bytes(memory.read(start, stop))
        ptr = memory.data_ptr()
        base_addr = ctypes.cast(ptr, ctypes.c_void_p).value if ptr is not None else None
        if not base_addr:
            raise WasmInputError("shared memory data_ptr() returned null pointer")
        return ctypes.string_at(base_addr + start, stop - start)
    return bytes(memory.read(store, start, stop))


def _memory_write(memory: Any, store: Any, data: bytes | bytearray, start: int) -> None:
    if not data:
        return
    if _is_shared_memory(memory):
        mem_len = int(memory.data_len())
        if start < 0 or start + len(data) > mem_len:
            raise WasmInputError(
                f"shared memory write range [{start}, {start + len(data)}) out of bounds (size={mem_len})"
            )
        if hasattr(memory, "write"):
            memory.write(data, start)
            return
        ptr = memory.data_ptr()
        base_addr = ctypes.cast(ptr, ctypes.c_void_p).value if ptr is not None else None
        if not base_addr:
            raise WasmInputError("shared memory data_ptr() returned null pointer")
        ctypes.memmove(base_addr + start, bytes(data), len(data))
        return
    memory.write(store, data, start)


def _ensure_memory_capacity(memory: Any, store: Any, required_end: int) -> None:
    cur_len = _memory_data_len(memory, store)
    if required_end <= cur_len:
        return
    if required_end > DEFAULT_STORE_MAX_MEMORY_BYTES:
        raise WasmInputError(f"memory access end ({required_end}) exceeds memory limit ({DEFAULT_STORE_MAX_MEMORY_BYTES})")
    pages = (required_end - cur_len + WASM_PAGE_SIZE - 1) // WASM_PAGE_SIZE
    try:
        _memory_grow(memory, store, pages)
    except Exception as exc:
        raise WasmInputError(f"memory access out of bounds (end={required_end}, size={cur_len}) and memory.grow({pages}) failed: {exc}") from exc


def _allocate_bump_region(memory: Any, store: Any, total_size: int, meta: dict[str, Any]) -> int:
    if total_size <= 0:
        return 0
    try:
        return _memory_grow(memory, store, (total_size + WASM_PAGE_SIZE - 1) // WASM_PAGE_SIZE) * WASM_PAGE_SIZE
    except Exception:
        cur_len = _memory_data_len(memory, store)
        highest = max(16, max((int(s["offset"]) + int(s["size"]) for s in meta.get("data_segments", []) if s.get("offset") is not None), default=16))
        base = (highest + 15) & ~15
        if base + total_size <= cur_len:
            return base
        raise WasmInputError(f"cannot allocate {total_size} bytes in fixed-size linear memory (size={cur_len}, data_end={highest})")


def _decode_bytes_field(spec: dict[str, Any], label: str, *, allow_utf8: bool = False, allow_list: bool = False) -> bytes:
    if spec.get("hex") is not None:
        return _parse_hex(spec["hex"], f"{label}.hex", max_bytes=MAX_MEMORY_READ_BYTES)
    if allow_utf8 and spec.get("utf8") is not None:
        if not isinstance(spec["utf8"], str):
            raise WasmInputError(f"{label}.utf8 must be a string")
        return spec["utf8"].encode("utf-8")
    if spec.get("base64") is not None:
        try:
            return base64.b64decode(str(spec["base64"]), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise WasmInputError(f"invalid base64 in {label}: {exc}") from exc
    if allow_list and isinstance(spec.get("value"), list):
        return bytes(int(b) & 0xFF for b in spec["value"])
    raise WasmInputError(f"{label} requires {'hex, utf8, or base64' if allow_utf8 else 'hex, base64, or byte list value'}")


def _apply_memory_writes(memory: Any, store: Any, writes: Any) -> None:
    if not writes:
        return
    if not isinstance(writes, list):
        raise WasmInputError("'memory_writes' must be a list")
    if memory is None:
        raise WasmInputError("'memory_writes' specified, but module has no accessible linear memory")
    for idx, entry in enumerate(writes):
        if not isinstance(entry, dict):
            raise WasmInputError(f"memory_writes[{idx}] must be an object")
        offset = _parse_int(entry.get("offset"), f"memory_writes[{idx}].offset")
        if offset < 0:
            raise WasmInputError(f"memory_writes[{idx}].offset must be >= 0")
        raw = _decode_bytes_field(entry, f"memory_writes[{idx}]", allow_utf8=True)
        if len(raw) > MAX_MEMORY_READ_BYTES:
            raise WasmInputError(f"memory_writes[{idx}] exceeds {MAX_MEMORY_READ_BYTES} bytes")
        _ensure_memory_capacity(memory, store, offset + len(raw))
        if raw:
            _memory_write(memory, store, raw, offset)


def _prepare_call_args(raw_args: Any, param_types: list[Any], memory: Any, store: Any, meta: dict[str, Any]) -> tuple[list[Any], list[dict[str, Any]]]:
    raw_args = [] if raw_args is None else raw_args
    if not isinstance(raw_args, list):
        raise WasmInputError("'args' must be a list")
    if len(raw_args) != len(param_types):
        raise WasmInputError(f"argument count mismatch: expected {len(param_types)} ({[str(p).strip().lower() for p in param_types]}), got {len(raw_args)}")

    pending: list[tuple[int, dict[str, Any], bytes, bool]] = []
    total_bump = 0
    for i, arg in enumerate(raw_args):
        if isinstance(arg, dict) and (atype := str(arg.get("type", "")).strip().lower()) in ("bytes", "utf8", "out_buf"):
            if memory is None:
                raise WasmInputError(f"arg[{i}] has type {atype!r}, but module has no accessible linear memory")
            if atype == "bytes":
                buf, is_out = _decode_bytes_field(arg, f"args[{i}] (bytes)", allow_list=True), bool(arg.get("read_back", False))
            elif atype == "utf8":
                tv = arg.get("value", arg.get("text"))
                if not isinstance(tv, str):
                    raise WasmInputError(f"args[{i}] (utf8) requires string 'value'")
                buf, is_out = tv.encode("utf-8") + (b"\x00" if arg.get("null_terminated", False) else b""), bool(arg.get("read_back", False))
            else:
                sz = _parse_int(arg.get("size", arg.get("length")), f"args[{i}].size")
                if sz < 0 or sz > MAX_MEMORY_READ_BYTES:
                    raise WasmInputError(f"args[{i}].size must be in 0..{MAX_MEMORY_READ_BYTES}")
                buf, is_out = b"\x00" * sz, True
            pending.append((i, arg, buf, is_out))
            if arg.get("offset") is None:
                total_bump += (max(1, len(buf)) + 15) & ~15

    bump_cursor = _allocate_bump_region(memory, store, total_bump, meta) if total_bump > 0 else 0
    buf_map: dict[int, tuple[int, dict[str, Any], bytes, bool]] = {}
    for i, arg, buf, is_out in pending:
        if arg.get("offset") is not None:
            ptr = _parse_int(arg["offset"], f"args[{i}].offset")
            if ptr < 0:
                raise WasmInputError(f"args[{i}].offset must be >= 0")
            _ensure_memory_capacity(memory, store, ptr + len(buf))
        else:
            ptr = bump_cursor
            bump_cursor += (max(1, len(buf)) + 15) & ~15
        if buf:
            _memory_write(memory, store, buf, ptr)
        buf_map[i] = (ptr, arg, buf, is_out)

    wasm_args, alloc_records = [], []
    for i, (arg, ptype) in enumerate(zip(raw_args, param_types)):
        if i in buf_map:
            ptr, spec, buf, is_out = buf_map[i]
            wasm_args.append(_coerce_for_valtype(ptr, ptype, f"args[{i}]"))
            alloc_records.append({"arg_index": i, "type": str(spec.get("type")).lower(), "name": spec.get("name"), "ptr": ptr, "ptr_hex": hex(ptr), "size": len(buf), "is_out_buf": is_out})
        elif isinstance(arg, dict):
            atype = str(arg.get("type", "")).strip().lower()
            if atype not in ("i32", "i64", "f32", "f64") or "value" not in arg:
                raise WasmInputError(f"args[{i}] invalid typed scalar (need type in i32/i64/f32/f64 and 'value')")
            wasm_args.append(_coerce_for_valtype(arg["value"], atype, f"args[{i}]"))
        else:
            wasm_args.append(_coerce_for_valtype(arg, ptype, f"args[{i}]"))
    return wasm_args, alloc_records


def _read_memory_specs(memory: Any, store: Any, specs: Any) -> list[dict[str, Any]]:
    if not specs:
        return []
    if not isinstance(specs, list):
        raise WasmInputError("'read_memory' must be a list")
    if memory is None:
        raise WasmInputError("'read_memory' specified, but module has no accessible linear memory")
    mem_len, results = _memory_data_len(memory, store), []
    for idx, spec in enumerate(specs):
        if not isinstance(spec, dict):
            raise WasmInputError(f"read_memory[{idx}] must be an object")
        offset = _parse_int(spec.get("offset"), f"read_memory[{idx}].offset")
        size = _parse_int(spec.get("size", spec.get("length")), f"read_memory[{idx}].size")
        if offset < 0 or size < 0 or size > MAX_MEMORY_READ_BYTES or offset + size > mem_len:
            raise WasmInputError(f"read_memory[{idx}] range [{offset}, {offset + size}) invalid for memory size ({mem_len})")
        raw = _memory_read(memory, store, offset, offset + size)
        results.append({"offset": offset, "offset_hex": hex(offset), "size": size, **_bytes_summary(raw)})
    return results


def _format_return_value(raw_ret: Any, result_types: list[Any]) -> tuple[Any, Any]:
    def _norm(val: Any, rt: Any) -> tuple[Any, str | None]:
        nm = str(rt).strip().lower()
        if nm in ("i32", "i64") and isinstance(val, int):
            return val, hex(val & (0xFFFFFFFF if nm == "i32" else 0xFFFFFFFFFFFFFFFF))
        if nm in ("f32", "f64") and isinstance(val, float) and not math.isfinite(val):
            return str(val), None
        return val, None

    if not result_types:
        return None, None
    if len(result_types) == 1:
        return _norm(raw_ret, result_types[0])
    vals = list(raw_ret) if isinstance(raw_ret, (list, tuple)) else [raw_ret]
    pairs = [_norm(v, rt) for v, rt in zip(vals, result_types)]
    hex_vals = [h for _, h in pairs]
    return [v for v, _ in pairs], (hex_vals if any(h is not None for h in hex_vals) else None)


def _call_result(
    ok: bool, status: str, error: str | None, export_name: str, *,
    ret: Any = None, ret_hex: Any = None, fuel_consumed: int = 0, init_fuel_consumed: int = 0,
    missing_imports: list[dict[str, Any]] | None = None, read_memory: list[dict[str, Any]] | None = None,
    out_buffers: list[dict[str, Any]] | None = None, **extra: Any,
) -> dict[str, Any]:
    return _make_response(
        ok, status, error, export=export_name, **extra, ret=ret, ret_hex=ret_hex,
        fuel_consumed=fuel_consumed, init_fuel_consumed=init_fuel_consumed,
        missing_imports=missing_imports if missing_imports is not None else [],
        read_memory=read_memory if read_memory is not None else [],
        out_buffers=out_buffers if out_buffers is not None else [],
    )


def _execute_single_call(
    ctx: dict[str, Any], *, export_name: str, raw_args: Any, memory_writes: Any,
    read_memory_specs: Any, import_stubs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    wt = wasmtime
    assert wt is not None
    max_fuel = ctx["max_fuel"]
    inst = _instantiate_module(
        ctx["engine"], ctx["module"], init_max_fuel=ctx["init_max_fuel"], auto_stub=ctx["auto_stub"],
        import_stubs=ctx["import_stubs"] if import_stubs is None else import_stubs,
        call_initialize=ctx["call_initialize"], target_export=export_name,
    )
    if not inst["ok"]:
        extra = {"trap_code": inst["trap_code"]} if inst.get("trap_code") else {}
        return _call_result(False, inst["status"], inst["error"], export_name, init_fuel_consumed=inst.get("init_fuel_consumed", 0), missing_imports=inst.get("missing_imports", []), **extra)

    store, exports, memory, init_fuel, missing_counts = inst["store"], inst["exports"], inst["memory"], inst["init_fuel_consumed"], inst["missing_counts"]
    fn = exports.get(export_name) if export_name in exports else None
    if fn is None or not isinstance(fn, wt.Func):
        avail = sorted(k for k, v in exports.items() if isinstance(v, wt.Func))
        msg = f"export {export_name!r} not found (available func exports: {avail[:20]})" if fn is None else f"export {export_name!r} is not a function"
        return _call_result(False, "invalid_request", msg, export_name, init_fuel_consumed=init_fuel, missing_imports=_format_missing_imports(missing_counts))

    fn_type = fn.type(store)
    _apply_memory_writes(memory, store, memory_writes)
    wasm_args, alloc_records = _prepare_call_args(raw_args, list(fn_type.params), memory, store, ctx["meta"])
    store.set_fuel(max_fuel)
    try:
        raw_ret = fn(store, *wasm_args)
    except wt.Trap as trap:
        consumed, mi = max(0, max_fuel - store.get_fuel()), _format_missing_imports(missing_counts)
        if _is_out_of_fuel_trap(trap):
            return _call_result(False, "fuel_exhausted", f"export {export_name!r} exceeded max_fuel ({max_fuel})", export_name, fuel_consumed=consumed, init_fuel_consumed=init_fuel, missing_imports=mi)
        tc = getattr(trap, "trap_code", None)
        return _call_result(False, "trap", str(getattr(trap, "message", None) or trap).strip(), export_name, trap_code=tc.name if tc is not None else None, fuel_consumed=consumed, init_fuel_consumed=init_fuel, missing_imports=mi)

    ret_val, ret_hex = _format_return_value(raw_ret, list(fn_type.results))
    out_buffers: list[dict[str, Any]] = []
    if memory is not None:
        mem_len = _memory_data_len(memory, store)
        for rec in alloc_records:
            entry: dict[str, Any] = {k: rec[k] for k in ("arg_index", "type", "name", "ptr", "ptr_hex", "size")}
            if rec["ptr"] + rec["size"] <= mem_len:
                entry.update(_bytes_summary(_memory_read(memory, store, rec["ptr"], rec["ptr"] + rec["size"])))
            out_buffers.append(entry)

    return _call_result(
        True, "ok", None, export_name, ret=ret_val, ret_hex=ret_hex,
        fuel_consumed=max(0, max_fuel - store.get_fuel()), init_fuel_consumed=init_fuel,
        missing_imports=_format_missing_imports(missing_counts),
        read_memory=_read_memory_specs(memory, store, read_memory_specs), out_buffers=out_buffers,
    )


def _prepare_runtime(payload: dict[str, Any], *, require_export: bool = False) -> dict[str, Any]:
    if wasmtime is None:
        raise _RespAbort(_make_response(False, "tool_unavailable", "wasmtime is not installed in this Python environment"))
    data, _ = _load_wasm_bytes(payload)
    meta = parse_wasm_module(data)
    export_name: str | None = None
    if require_export:
        raw_exp = payload.get("export")
        if not isinstance(raw_exp, str) or not raw_exp.strip():
            raise WasmInputError("missing required 'export' function name")
        export_name = raw_exp.strip()
    import_stubs = payload.get("import_stubs") or {}
    if not isinstance(import_stubs, dict):
        raise WasmInputError("'import_stubs' must be an object mapping 'module.name' -> value")
    cfg = wasmtime.Config()
    cfg.consume_fuel = True
    cfg_type = type(cfg)
    for attr in (
        "cranelift_nan_canonicalization",
        "wasm_relaxed_simd_deterministic",
        "wasm_threads",
        "shared_memory",
    ):
        # wasmtime.Config exposes write-only properties (fget=None) where hasattr(cfg, attr) is False.
        if getattr(cfg_type, attr, None) is not None or attr in getattr(cfg, "__dict__", ()):
            try:
                setattr(cfg, attr, True)
            except (AttributeError, TypeError):
                pass
    engine = wasmtime.Engine(cfg)
    try:
        module = wasmtime.Module(engine, data)
    except Exception as exc:
        raise _RespAbort(_make_response(False, "invalid_wasm", f"wasmtime failed to compile module: {exc}")) from exc
    return {
        "engine": engine, "module": module, "meta": meta, "export_name": export_name,
        "max_fuel": _clamp_int(payload.get("max_fuel"), DEFAULT_MAX_FUEL, 1, HARD_MAX_FUEL, "max_fuel"),
        "init_max_fuel": _clamp_int(payload.get("init_max_fuel"), DEFAULT_INIT_MAX_FUEL, 1, HARD_INIT_MAX_FUEL, "init_max_fuel"),
        "auto_stub": bool(payload.get("auto_stub", True)), "import_stubs": import_stubs,
        "call_initialize": bool(payload.get("call_initialize", True)),
    }

def action_call(payload: dict[str, Any]) -> dict[str, Any]:
    ctx = _prepare_runtime(payload, require_export=True)
    return _execute_single_call(ctx, export_name=ctx["export_name"], raw_args=payload.get("args"), memory_writes=payload.get("memory_writes"), read_memory_specs=payload.get("read_memory"))

def _compute_row_diff(row0: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    def _diff_list(a: list[dict[str, Any]], b: list[dict[str, Any]], meta_fn: Any) -> list[dict[str, Any]]:
        out = []
        for idx, (e0, e1) in enumerate(zip(a, b)):
            if e0.get("hex") != e1.get("hex"):
                b0, b1 = bytes.fromhex(e0.get("hex", "")), bytes.fromhex(e1.get("hex", ""))
                ch = [i for i in range(min(len(b0), len(b1))) if b0[i] != b1[i]]
                out.append({**meta_fn(idx, e1), "changed_byte_count": len(ch) + abs(len(b0) - len(b1)), "first_changed_offsets": ch[:32]})
        return out
    diff: dict[str, Any] = {"status_changed": row.get("status") != row0.get("status"), "ret_changed": row.get("ret") != row0.get("ret")}
    r0, r1 = row0.get("ret"), row.get("ret")
    if isinstance(r0, int) and isinstance(r1, int):
        diff["ret_delta"], diff["ret_xor"] = r1 - r0, hex((r0 ^ r1) & 0xFFFFFFFFFFFFFFFF)
    if md := _diff_list(row0.get("read_memory") or [], row.get("read_memory") or [], lambda i, m: {"read_index": i, "offset": m.get("offset")}):
        diff["memory_diffs"] = md
    if od := _diff_list(row0.get("out_buffers") or [], row.get("out_buffers") or [], lambda _i, o: {"arg_index": o.get("arg_index")}):
        diff["out_buffer_diffs"] = od
    return diff

def action_batch_oracle(payload: dict[str, Any]) -> dict[str, Any]:
    ctx = _prepare_runtime(payload, require_export=True)
    rows_in = payload.get("rows")
    if not isinstance(rows_in, list) or not rows_in or len(rows_in) > MAX_BATCH_ROWS:
        raise WasmInputError(f"'rows' must be a non-empty list of at most {MAX_BATCH_ROWS} objects")
    diff_from_row0 = bool(payload.get("diff_from_row0", False))
    results, all_ok = [], True
    for idx, row_spec in enumerate(rows_in):
        if not isinstance(row_spec, dict):
            raise WasmInputError(f"rows[{idx}] must be an object")
        row_stubs = {**ctx["import_stubs"], **(row_spec["import_stubs"] if isinstance(row_spec.get("import_stubs"), dict) else {})}
        res = _execute_single_call(
            ctx, export_name=str(row_spec.get("export", ctx["export_name"])).strip(), raw_args=row_spec.get("args"),
            memory_writes=row_spec.get("memory_writes", payload.get("memory_writes")),
            read_memory_specs=row_spec.get("read_memory", payload.get("read_memory")), import_stubs=row_stubs,
        )
        all_ok = all_ok and bool(res["ok"])
        row_out: dict[str, Any] = {"index": idx, "tag": row_spec.get("tag"), **res}
        if diff_from_row0 and idx > 0 and results:
            row_out["diff_from_row0"] = _compute_row_diff(results[0], row_out)
        results.append(row_out)
    return _make_response(all_ok, "ok" if all_ok else "partial_failure", None if all_ok else "one or more batch rows failed", export=ctx["export_name"], row_count=len(results), diff_from_row0=diff_from_row0, rows=results)

def action_memory_dump(payload: dict[str, Any]) -> dict[str, Any]:
    ctx = _prepare_runtime(payload)
    inst = _instantiate_module(ctx["engine"], ctx["module"], init_max_fuel=ctx["init_max_fuel"], auto_stub=ctx["auto_stub"], import_stubs=ctx["import_stubs"], call_initialize=ctx["call_initialize"])
    if not inst["ok"]:
        return _make_response(False, inst["status"], inst["error"], init_fuel_consumed=inst.get("init_fuel_consumed", 0), missing_imports=inst.get("missing_imports", []))
    store, memory = inst["store"], inst["memory"]
    common = {"init_fuel_consumed": inst["init_fuel_consumed"], "missing_imports": _format_missing_imports(inst["missing_counts"])}
    if memory is None:
        return _make_response(True, "ok", None, memory_pages=0, memory_bytes=0, **common, offset=0, offset_hex="0x0", size=0, hex="", sha256=_sha256_hex(b""), segments=[])
    mem_pages, mem_bytes = _memory_size_pages(memory, store), _memory_data_len(memory, store)
    if any(payload.get(k) is not None for k in ("offset", "size", "length")):
        offset = _parse_int(payload.get("offset", 0), "offset")
        size = _parse_int(payload.get("size", payload.get("length", min(DEFAULT_MEMORY_DUMP_BYTES, max(0, mem_bytes - offset)))), "size")
        if offset < 0 or size < 0 or size > MAX_MEMORY_READ_BYTES or offset + size > mem_bytes:
            raise WasmInputError(f"requested dump range [{offset}, {offset + size}) invalid for memory size ({mem_bytes})")
        raw = _memory_read(memory, store, offset, offset + size)
        return _make_response(True, "ok", None, memory_pages=mem_pages, memory_bytes=mem_bytes, **common, offset=offset, offset_hex=hex(offset), size=len(raw), **_bytes_summary(raw))
    seg_dumps = []
    for seg in ctx["meta"].get("data_segments", []):
        seg_off, seg_sz = seg.get("offset"), int(seg.get("size", 0))
        if seg.get("mode") == "active" and seg_off is not None and 0 <= seg_off and seg_off + seg_sz <= mem_bytes:
            seg_raw = _memory_read(memory, store, seg_off, seg_off + min(seg_sz, MAX_MEMORY_READ_BYTES))
            seg_dumps.append({"segment_index": seg["segment_index"], "offset": seg_off, "offset_hex": hex(seg_off), "size": len(seg_raw), **_bytes_summary(seg_raw)})
    head_raw = _memory_read(memory, store, 0, min(DEFAULT_MEMORY_DUMP_BYTES, mem_bytes))
    return _make_response(True, "ok", None, memory_pages=mem_pages, memory_bytes=mem_bytes, **common, offset=0, offset_hex="0x0", size=len(head_raw), **_bytes_summary(head_raw), segments=seg_dumps)

_ACTION_HANDLERS = {
    "inspect": action_inspect, "decompile": action_decompile, "disasm": action_disasm,
    "strings": action_strings, "search": action_search, "call": action_call,
    "batch_oracle": action_batch_oracle, "memory_dump": action_memory_dump,
}

def dispatch_action(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(action, str) or not action.strip():
        raise WasmInputError("missing required 'action'")
    if not isinstance(payload, dict):
        raise WasmInputError("payload must be a JSON object")
    handler = _ACTION_HANDLERS.get(act := action.strip())
    if handler is None:
        raise WasmInputError(f"unsupported action {act!r}; expected one of {list(SUPPORTED_ACTIONS)}")
    try:
        resp = handler(payload)
    except _RespAbort as exc:
        resp = exc.resp
    except WasmParseError as exc:
        resp = _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")
    return _enforce_output_budget(resp, payload)

def _detect_git_sha() -> str | None:
    if env_sha := os.environ.get("GIT_SHA", "").strip():
        return env_sha
    try:
        proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=1.5, check=False, cwd=str(Path(__file__).resolve().parent))
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return None

def engine_health() -> dict[str, Any]:
    wt_ver: str | None = None
    if wasmtime is not None:
        try:
            wt_ver = importlib.metadata.version("wasmtime")
        except Exception:
            wt_ver = getattr(wasmtime, "__version__", "installed")
    wabt_tools = {name: bool(_find_tool(name)) for name in ("wasm-decompile", "wasm2wat", "wasm-objdump", "wasm-validate")}
    return _make_response(
        True, "ok", None, engine="wasm-sidecar", wasmtime_available=wasmtime is not None,
        wasmtime_version=wt_ver, wabt_available=any(wabt_tools.values()), wabt_tools=wabt_tools,
        binaryen_available=bool(_find_tool("wasm-opt")), pid=os.getpid(), git_sha=_detect_git_sha(),
        files_root=str(_get_files_root()), actions=list(SUPPORTED_ACTIONS),
    )
