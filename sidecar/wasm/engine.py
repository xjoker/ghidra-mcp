"""Hardened, deterministic, network-isolated WebAssembly (WASM) analysis engine.

Provides:
- Pure-Python WASM binary section/metadata parser, call graph builder, string
  extractor, and data/disassembly searcher (zero external binary requirements).
- External tool integration for `wabt` (`wasm-decompile`, `wasm2wat`,
  `wasm-objdump`, `wasm-validate`) and `binaryen` (`wasm-opt -O3`).
- Deterministic fuel-metered execution via `wasmtime` with strict memory limits,
  two-phase init/call fuel accounting, automatic missing-import stubbing,
  declarative import stubs, typed buffer bump-allocation, batch oracle runs,
  and post-init linear memory dumps.

SECURITY INVARIANTS:
- `wasm_path` is strictly resolved against `WASM_FILES_ROOT` (default `/files`)
  using `Path.resolve()` + `is_relative_to()`; traversal and escaping symlinks
  are rejected before reading.
- All input sizes, output sizes, fuel budgets, batch rows, and subprocess run
  times are strictly bounded.
- Every response dict places `ok`, `status`, `error` as its first three keys.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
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

# ---------------------------------------------------------------------------
# Constants & Hard Resource Bounds
# ---------------------------------------------------------------------------

WASM_MAGIC = b"\x00asm"
DEFAULT_FILES_ROOT = "/files"

DEFAULT_MAX_INPUT_BYTES = 32 * 1024 * 1024  # 32 MiB
HARD_MAX_INPUT_BYTES = 64 * 1024 * 1024  # 64 MiB

DEFAULT_MAX_OUTPUT_BYTES = 1 * 1024 * 1024  # 1 MiB
HARD_MAX_OUTPUT_BYTES = 4 * 1024 * 1024  # 4 MiB

DEFAULT_MAX_FUEL = 5_000_000
HARD_MAX_FUEL = 200_000_000

DEFAULT_INIT_MAX_FUEL = 15_000_000
HARD_INIT_MAX_FUEL = 500_000_000

DEFAULT_TIMEOUT_MS = 15_000
MIN_TIMEOUT_MS = 50
MAX_TIMEOUT_MS = 60_000

DEFAULT_MAX_CHARS = 60_000
HARD_MAX_CHARS = 500_000

DEFAULT_DISASM_MAX_LINES = 1_000
HARD_DISASM_MAX_LINES = 10_000

DEFAULT_STRINGS_MIN_LENGTH = 4
DEFAULT_STRINGS_LIMIT = 200
HARD_STRINGS_LIMIT = 2_000

DEFAULT_SEARCH_LIMIT = 200
HARD_SEARCH_LIMIT = 2_000

MAX_BATCH_ROWS = 64
MAX_MEMORY_READ_BYTES = 1 * 1024 * 1024  # 1 MiB raw read cap per request
DEFAULT_MEMORY_DUMP_BYTES = 64 * 1024  # 64 KiB default dump window
DEFAULT_STORE_MAX_MEMORY_BYTES = 64 * 1024 * 1024  # 64 MiB per-store linear memory cap
WASM_PAGE_SIZE = 65_536

SUPPORTED_ACTIONS = (
    "inspect",
    "decompile",
    "disasm",
    "strings",
    "search",
    "call",
    "batch_oracle",
    "memory_dump",
)

SECTION_NAMES = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "datacount",
}

VALTYPE_NAMES = {
    0x7F: "i32",
    0x7E: "i64",
    0x7D: "f32",
    0x7C: "f64",
    0x7B: "v128",
    0x70: "funcref",
    0x6F: "externref",
}

KIND_NAMES = {
    0x00: "func",
    0x01: "table",
    0x02: "memory",
    0x03: "global",
    0x04: "tag",
}


class WasmInputError(ValueError):
    """Raised when caller input fails validation, path security, or budget checks."""


class WasmParseError(ValueError):
    """Raised when a WASM binary is structurally malformed."""


# ---------------------------------------------------------------------------
# Response Construction & Budget Helpers
# ---------------------------------------------------------------------------


def _make_response(
    ok: bool,
    status: str,
    error: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build a response dict with `ok`, `status`, `error` guaranteed first."""
    resp: dict[str, Any] = {
        "ok": ok,
        "status": status,
        "error": error,
    }
    resp.update(extra)
    return resp


def _clamp_int(
    value: Any,
    default: int,
    lo: int,
    hi: int,
    name: str,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise WasmInputError(f"{name} must be an integer, not bool")
    try:
        iv = int(value)
    except (TypeError, ValueError) as exc:
        raise WasmInputError(f"{name} must be an integer") from exc
    if iv < lo:
        return lo
    if iv > hi:
        return hi
    return iv


def _parse_int(value: Any, name: str = "value") -> int:
    if isinstance(value, bool):
        raise WasmInputError(f"{name} must be an integer or hex string, not bool")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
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
    chunk = data[:max_len]
    out = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
    if len(data) > max_len:
        out += "..."
    return out


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _get_files_root() -> Path:
    raw = os.environ.get("WASM_FILES_ROOT", DEFAULT_FILES_ROOT).strip() or DEFAULT_FILES_ROOT
    return Path(raw).resolve(strict=False)


def _load_wasm_bytes(payload: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """Resolve and validate WASM input from `wasm_path` or `wasm_base64`."""
    max_input_bytes = _clamp_int(
        payload.get("max_input_bytes"),
        DEFAULT_MAX_INPUT_BYTES,
        8,
        HARD_MAX_INPUT_BYTES,
        "max_input_bytes",
    )

    wasm_path = payload.get("wasm_path")
    wasm_b64 = payload.get("wasm_base64")

    if wasm_path is not None and wasm_b64 is not None:
        raise WasmInputError("provide either 'wasm_path' or 'wasm_base64', not both")
    if wasm_path is None and wasm_b64 is None:
        raise WasmInputError("missing required 'wasm_path' or 'wasm_base64'")

    if wasm_path is not None:
        if not isinstance(wasm_path, str) or not wasm_path.strip():
            raise WasmInputError("'wasm_path' must be a non-empty string")
        if "\x00" in wasm_path:
            raise WasmInputError("'wasm_path' contains NUL byte")

        root = _get_files_root()
        raw_p = Path(wasm_path)
        candidate = raw_p if raw_p.is_absolute() else (root / raw_p)
        resolved = candidate.resolve(strict=False)

        if not resolved.is_relative_to(root):
            raise WasmInputError(
                f"path traversal/symlink rejected: 'wasm_path' resolves outside WASM_FILES_ROOT ({root})"
            )
        if not resolved.exists():
            raise WasmInputError(f"wasm_path does not exist: {wasm_path}")
        if not resolved.is_file():
            raise WasmInputError(f"wasm_path is not a regular file: {wasm_path}")

        # Re-verify strict resolution on existing path to catch symlink races
        strict_resolved = resolved.resolve(strict=True)
        if not strict_resolved.is_relative_to(root):
            raise WasmInputError(
                f"path traversal/symlink rejected: 'wasm_path' resolves outside WASM_FILES_ROOT ({root})"
            )

        file_size = strict_resolved.stat().st_size
        if file_size > max_input_bytes:
            raise WasmInputError(
                f"wasm file size ({file_size} bytes) exceeds max_input_bytes ({max_input_bytes})"
            )
        data = strict_resolved.read_bytes()
        source_info = {"source": "file", "path": str(strict_resolved.relative_to(root))}
    else:
        if not isinstance(wasm_b64, str) or not wasm_b64.strip():
            raise WasmInputError("'wasm_base64' must be a non-empty base64 string")
        cleaned = re.sub(r"\s+", "", wasm_b64)
        max_b64_len = ((max_input_bytes + 2) // 3) * 4 + 16
        if len(cleaned) > max_b64_len:
            raise WasmInputError(
                f"wasm_base64 exceeds max_input_bytes ({max_input_bytes} bytes)"
            )
        try:
            data = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise WasmInputError(f"invalid base64 in 'wasm_base64': {exc}") from exc
        if len(data) > max_input_bytes:
            raise WasmInputError(
                f"decoded wasm size ({len(data)} bytes) exceeds max_input_bytes ({max_input_bytes})"
            )
        source_info = {"source": "base64", "size_bytes": len(data)}

    if len(data) < 8 or data[:4] != WASM_MAGIC:
        raise WasmInputError("invalid WASM binary: missing \\x00asm magic header")

    return data, source_info


def _json_size_bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _enforce_output_budget(resp: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Ensure serialized response does not exceed `max_output_bytes`."""
    max_output_bytes = _clamp_int(
        payload.get("max_output_bytes"),
        DEFAULT_MAX_OUTPUT_BYTES,
        256,
        HARD_MAX_OUTPUT_BYTES,
        "max_output_bytes",
    )
    if _json_size_bytes(resp) <= max_output_bytes:
        return resp

    # Attempt clean truncation of large text or list fields
    truncated = dict(resp)
    for text_key in ("text", "disasm", "hex"):
        if isinstance(truncated.get(text_key), str) and len(truncated[text_key]) > 1024:
            budget_chars = max(256, max_output_bytes // 2)
            truncated[text_key] = truncated[text_key][:budget_chars]
            truncated["truncated"] = True
            truncated["output_budget_truncated"] = True
            if _json_size_bytes(truncated) <= max_output_bytes:
                return truncated

    for list_key in ("strings", "hits", "rows", "segments", "call_graph", "functions", "data_segments"):
        val = truncated.get(list_key)
        if isinstance(val, list) and len(val) > 1:
            lo, hi = 0, len(val)
            best = 0
            while lo <= hi:
                mid = (lo + hi) // 2
                truncated[list_key] = val[:mid]
                truncated["truncated"] = True
                truncated["output_budget_truncated"] = True
                if _json_size_bytes(truncated) <= max_output_bytes:
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
            truncated[list_key] = val[:best]
            if _json_size_bytes(truncated) <= max_output_bytes:
                return truncated

    return _make_response(
        False,
        "output_budget_exceeded",
        f"response exceeds max_output_bytes ({max_output_bytes})",
        max_output_bytes=max_output_bytes,
    )


# ---------------------------------------------------------------------------
# Pure-Python WASM Binary Section & Metadata Parser
# ---------------------------------------------------------------------------


class _BinaryReader:
    """Bounds-checked binary reader for WebAssembly binary format."""

    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def remaining(self) -> int:
        return self.end - self.pos

    def read_u8(self) -> int:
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

    def read_u32(self) -> int:
        result = 0
        shift = 0
        for _ in range(5):
            b = self.read_u8()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                if result > 0xFFFFFFFF:
                    raise WasmParseError("u32 LEB128 overflow")
                return result
            shift += 7
        raise WasmParseError("u32 LEB128 exceeds 5 bytes")

    def read_u64(self) -> int:
        result = 0
        shift = 0
        for _ in range(10):
            b = self.read_u8()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                return result
            shift += 7
        raise WasmParseError("u64 LEB128 exceeds 10 bytes")

    def read_s32(self) -> int:
        result = 0
        shift = 0
        b = 0
        for _ in range(5):
            b = self.read_u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < 32 and (b & 0x40):
                    result |= -(1 << shift)
                elif shift >= 32 and (result & (1 << 31)):
                    result -= 1 << 32
                return result
        raise WasmParseError("s32 LEB128 exceeds 5 bytes")

    def read_s33(self) -> int:
        result = 0
        shift = 0
        b = 0
        for _ in range(5):
            b = self.read_u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < 33 and (b & 0x40):
                    result |= -(1 << shift)
                return result
        raise WasmParseError("s33 LEB128 exceeds 5 bytes")

    def read_s64(self) -> int:
        result = 0
        shift = 0
        b = 0
        for _ in range(10):
            b = self.read_u8()
            result |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < 64 and (b & 0x40):
                    result |= -(1 << shift)
                elif shift >= 64 and (result & (1 << 63)):
                    result -= 1 << 64
                return result
        raise WasmParseError("s64 LEB128 exceeds 10 bytes")

    def read_name(self) -> str:
        length = self.read_u32()
        raw = self.read_bytes(length)
        return raw.decode("utf-8", errors="replace")

    def read_valtype(self) -> str:
        b = self.read_u8()
        if b in VALTYPE_NAMES:
            return VALTYPE_NAMES[b]
        if b in (0x63, 0x64):
            ht = self.read_s33()
            prefix = "ref_null" if b == 0x63 else "ref"
            return f"{prefix}({ht})"
        return f"0x{b:02x}"

    def read_limits(self) -> dict[str, Any]:
        flags = self.read_u8()
        is_mem64 = bool(flags & 0x04)
        has_max = bool(flags & 0x01)
        is_shared = bool(flags & 0x02)
        min_val = self.read_u64() if is_mem64 else self.read_u32()
        max_val = (self.read_u64() if is_mem64 else self.read_u32()) if has_max else None
        out: dict[str, Any] = {"min": min_val, "max": max_val}
        if is_shared:
            out["shared"] = True
        if is_mem64:
            out["memory64"] = True
        return out


def _read_memarg(r: _BinaryReader) -> tuple[int, int, int]:
    align_raw = r.read_u32()
    if align_raw & 0x40:
        align = align_raw & 0x3F
        mem_idx = r.read_u32()
    else:
        align = align_raw
        mem_idx = 0
    offset = r.read_u64()
    return align, mem_idx, offset


def _read_const_expr(r: _BinaryReader) -> tuple[Any, str]:
    """Read and evaluate a WASM constant expression terminated by 0x0B (`end`)."""
    stack: list[Any] = []
    ops: list[str] = []
    while r.remaining() > 0:
        op = r.read_u8()
        if op == 0x0B:  # end
            break
        if op == 0x41:  # i32.const
            v = r.read_s32()
            stack.append(v)
            ops.append(f"i32.const {v}")
        elif op == 0x42:  # i64.const
            v = r.read_s64()
            stack.append(v)
            ops.append(f"i64.const {v}")
        elif op == 0x43:  # f32.const
            v = struct.unpack("<f", r.read_bytes(4))[0]
            stack.append(v)
            ops.append(f"f32.const {v}")
        elif op == 0x44:  # f64.const
            v = struct.unpack("<d", r.read_bytes(8))[0]
            stack.append(v)
            ops.append(f"f64.const {v}")
        elif op == 0x23:  # global.get
            idx = r.read_u32()
            stack.append(None)
            ops.append(f"global.get {idx}")
        elif op == 0xD0:  # ref.null
            ht = r.read_s33()
            stack.append(None)
            ops.append(f"ref.null {ht}")
        elif op == 0xD2:  # ref.func
            idx = r.read_u32()
            stack.append(idx)
            ops.append(f"ref.func {idx}")
        elif op in (0x6A, 0x6B, 0x6C):  # extended const i32.add/sub/mul
            ops.append({0x6A: "i32.add", 0x6B: "i32.sub", 0x6C: "i32.mul"}[op])
            if len(stack) >= 2 and isinstance(stack[-1], int) and isinstance(stack[-2], int):
                b, a = stack.pop(), stack.pop()
                if op == 0x6A:
                    stack.append((a + b) & 0xFFFFFFFF)
                elif op == 0x6B:
                    stack.append((a - b) & 0xFFFFFFFF)
                else:
                    stack.append((a * b) & 0xFFFFFFFF)
            else:
                stack.append(None)
        elif op in (0x7C, 0x7D, 0x7E):  # extended const i64.add/sub/mul
            ops.append({0x7C: "i64.add", 0x7D: "i64.sub", 0x7E: "i64.mul"}[op])
            if len(stack) >= 2 and isinstance(stack[-1], int) and isinstance(stack[-2], int):
                b, a = stack.pop(), stack.pop()
                if op == 0x7C:
                    stack.append((a + b) & 0xFFFFFFFFFFFFFFFF)
                elif op == 0x7D:
                    stack.append((a - b) & 0xFFFFFFFFFFFFFFFF)
                else:
                    stack.append((a * b) & 0xFFFFFFFFFFFFFFFF)
            else:
                stack.append(None)
        elif op == 0xFD:  # v128.const
            sub = r.read_u32()
            if sub == 12:
                raw = r.read_bytes(16)
                stack.append(raw.hex())
                ops.append(f"v128.const 0x{raw.hex()}")
            else:
                ops.append(f"simd.0x{sub:x}")
        else:
            raise WasmParseError(f"unsupported opcode 0x{op:02x} in constant expression")
    val = stack[-1] if stack else None
    return val, "; ".join(ops)


def _skip_blocktype(r: _BinaryReader) -> None:
    if r.remaining() <= 0:
        raise WasmParseError("unexpected EOF in blocktype")
    peek = r.data[r.pos]
    if peek == 0x40 or peek in VALTYPE_NAMES:
        r.pos += 1
    elif peek in (0x63, 0x64):
        r.pos += 1
        r.read_s33()
    else:
        r.read_s33()


def _scan_code_body(data: bytes, start: int, end: int) -> dict[str, Any]:
    """Parse a function body's locals and scan instructions for call graph edges."""
    r = _BinaryReader(data, start, end)
    local_decl_count = r.read_u32()
    local_count = 0
    for _ in range(local_decl_count):
        n = r.read_u32()
        _vt = r.read_valtype()
        local_count += n

    direct_calls: list[int] = []
    seen_direct: set[int] = set()
    indirect_call_count = 0
    insn_count = 0

    while r.remaining() > 0:
        op = r.read_u8()
        insn_count += 1

        if op in (0x02, 0x03, 0x04):  # block, loop, if
            _skip_blocktype(r)
        elif op in (0x0C, 0x0D):  # br, br_if
            r.read_u32()
        elif op == 0x0E:  # br_table
            cnt = r.read_u32()
            for _ in range(cnt):
                r.read_u32()
            r.read_u32()  # default
        elif op in (0x10, 0x12):  # call, return_call
            target = r.read_u32()
            if target not in seen_direct:
                seen_direct.add(target)
                direct_calls.append(target)
        elif op in (0x11, 0x13):  # call_indirect, return_call_indirect
            _type_idx = r.read_u32()
            _table_idx = r.read_u32()
            indirect_call_count += 1
        elif op in (0x14, 0x15):  # call_ref, return_call_ref
            _type_idx = r.read_u32()
            indirect_call_count += 1
        elif op == 0x1C:  # select t
            cnt = r.read_u32()
            for _ in range(cnt):
                r.read_valtype()
        elif 0x20 <= op <= 0x26:  # local.*, global.*, table.get/set
            r.read_u32()
        elif 0x28 <= op <= 0x3E:  # memory load/store
            _read_memarg(r)
        elif op in (0x3F, 0x40):  # memory.size, memory.grow
            r.read_u32()
        elif op == 0x41:  # i32.const
            r.read_s32()
        elif op == 0x42:  # i64.const
            r.read_s64()
        elif op == 0x43:  # f32.const
            r.read_bytes(4)
        elif op == 0x44:  # f64.const
            r.read_bytes(8)
        elif op == 0xD0:  # ref.null
            r.read_s33()
        elif op == 0xD2:  # ref.func
            r.read_u32()
        elif op in (0xD5, 0xD6):  # br_on_null, br_on_non_null
            r.read_u32()
        elif op == 0xFC:  # misc / bulk-memory / table ops
            sub = r.read_u32()
            if sub in (8, 10, 12, 14):  # memory.init, memory.copy, table.init, table.copy
                r.read_u32()
                r.read_u32()
            elif sub in (9, 11, 13, 15, 16, 17):  # data.drop, memory.fill, elem.drop, table.grow/size/fill
                r.read_u32()
            # 0..7 saturating truncations take no extra immediates
        elif op == 0xFD:  # SIMD
            sub = r.read_u32()
            if sub in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 92, 93):
                _read_memarg(r)
            elif 84 <= sub <= 91:  # v128.load/store*_lane
                _read_memarg(r)
                r.read_u8()
            elif sub in (12, 13):  # v128.const, i8x16.shuffle
                r.read_bytes(16)
            elif 21 <= sub <= 34:  # extract_lane / replace_lane
                r.read_u8()
        elif op == 0xFE:  # threads / atomics
            sub = r.read_u32()
            if sub == 0x03:  # atomic.fence
                r.read_u8()
            else:
                _read_memarg(r)
        # All other opcodes (0x00, 0x01, 0x05, 0x0B, 0x0F, 0x1A, 0x1B, 0x45..0xC4, 0xD1) have no immediates

    return {
        "local_count": local_count,
        "instruction_count": insn_count,
        "direct_calls": direct_calls,
        "indirect_call_count": indirect_call_count,
        "body_size": end - start,
    }


def _parse_name_section(sec_bytes: bytes) -> tuple[str | None, dict[int, str]]:
    """Parse standard WASM `name` custom section (module name + function names)."""
    module_name: str | None = None
    func_names: dict[int, str] = {}
    r = _BinaryReader(sec_bytes)
    try:
        while r.remaining() > 0:
            sub_id = r.read_u8()
            sub_len = r.read_u32()
            sub_end = r.pos + sub_len
            if sub_end > r.end:
                break
            sub_r = _BinaryReader(sec_bytes, r.pos, sub_end)
            if sub_id == 0:  # module name
                module_name = sub_r.read_name()
            elif sub_id == 1:  # function names
                cnt = sub_r.read_u32()
                for _ in range(cnt):
                    idx = sub_r.read_u32()
                    nm = sub_r.read_name()
                    func_names[idx] = nm
            r.pos = sub_end
    except WasmParseError:
        pass
    return module_name, func_names


def parse_wasm_module(data: bytes) -> dict[str, Any]:
    """Pure-Python parser extracting complete structural metadata and call graph."""
    if len(data) < 8 or data[:4] != WASM_MAGIC:
        raise WasmParseError("invalid WASM magic header")

    version = struct.unpack_from("<I", data, 4)[0]
    r = _BinaryReader(data, 8, len(data))

    sections: list[dict[str, Any]] = []
    types: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    func_type_indices: list[int] = []
    tables: list[dict[str, Any]] = []
    memories: list[dict[str, Any]] = []
    globals_list: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    start_func: int | None = None
    elements_count = 0
    code_bodies: list[dict[str, Any]] = []
    data_segments: list[dict[str, Any]] = []
    raw_data_segments: list[dict[str, Any]] = []
    custom_sections: list[dict[str, Any]] = []
    datacount: int | None = None
    module_name: str | None = None
    debug_func_names: dict[int, str] = {}

    structural_errors: list[str] = []
    last_order_rank = -1
    # Standard WASM section ordering (DataCount=12 appears before Code=10)
    section_order_rank = {
        1: 1,
        2: 2,
        3: 3,
        4: 4,
        5: 5,
        6: 6,
        7: 7,
        8: 8,
        9: 9,
        12: 10,
        10: 11,
        11: 12,
    }

    imported_counts = {"func": 0, "table": 0, "memory": 0, "global": 0, "tag": 0}

    while r.remaining() > 0:
        sec_offset = r.pos
        sec_id = r.read_u8()
        sec_size = r.read_u32()
        sec_data_start = r.pos
        sec_data_end = sec_data_start + sec_size
        if sec_data_end > r.end:
            raise WasmParseError(
                f"section id={sec_id} at offset {sec_offset} exceeds module bounds "
                f"(need {sec_data_end}, have {r.end})"
            )

        sec_name = SECTION_NAMES.get(sec_id, f"unknown_{sec_id}")
        if sec_id != 0:
            rank = section_order_rank.get(sec_id)
            if rank is None:
                structural_errors.append(f"unknown section id {sec_id} at offset {sec_offset}")
            elif rank <= last_order_rank:
                structural_errors.append(
                    f"out-of-order or duplicate section '{sec_name}' (id={sec_id}) at offset {sec_offset}"
                )
            else:
                last_order_rank = rank

        sr = _BinaryReader(data, sec_data_start, sec_data_end)
        sec_entry: dict[str, Any] = {
            "id": sec_id,
            "name": sec_name,
            "offset": sec_offset,
            "size": sec_size,
        }

        if sec_id == 0:  # Custom
            cname = sr.read_name()
            payload_bytes = data[sr.pos : sec_data_end]
            sec_entry["custom_name"] = cname
            custom_sections.append(
                {
                    "name": cname,
                    "offset": sec_offset,
                    "size": len(payload_bytes),
                    "sha256": _sha256_hex(payload_bytes),
                }
            )
            if cname == "name":
                m_name, f_names = _parse_name_section(payload_bytes)
                if m_name is not None:
                    module_name = m_name
                debug_func_names.update(f_names)

        elif sec_id == 1:  # Type
            count = sr.read_u32()
            for idx in range(count):
                form = sr.read_u8()
                if form == 0x60:
                    p_cnt = sr.read_u32()
                    params = [sr.read_valtype() for _ in range(p_cnt)]
                    r_cnt = sr.read_u32()
                    results = [sr.read_valtype() for _ in range(r_cnt)]
                    sig = f"({', '.join(params)}) -> ({', '.join(results)})"
                    types.append(
                        {
                            "index": idx,
                            "form": "func",
                            "params": params,
                            "results": results,
                            "signature": sig,
                        }
                    )
                else:
                    # Gracefully stop parsing exotic GC/rec types without crashing
                    types.append({"index": idx, "form": f"0x{form:02x}", "params": [], "results": []})
                    break

        elif sec_id == 2:  # Import
            count = sr.read_u32()
            for _ in range(count):
                mod = sr.read_name()
                nm = sr.read_name()
                kind_byte = sr.read_u8()
                kind = KIND_NAMES.get(kind_byte, f"unknown_{kind_byte}")
                imp: dict[str, Any] = {"module": mod, "name": nm, "kind": kind}
                if kind == "func":
                    type_idx = sr.read_u32()
                    imp["type_index"] = type_idx
                    imp["index"] = imported_counts["func"]
                    if 0 <= type_idx < len(types):
                        imp["params"] = types[type_idx]["params"]
                        imp["results"] = types[type_idx]["results"]
                    imported_counts["func"] += 1
                elif kind == "table":
                    elem_type = sr.read_valtype()
                    limits = sr.read_limits()
                    imp["elem_type"] = elem_type
                    imp["limits"] = limits
                    imp["index"] = imported_counts["table"]
                    tables.append({"index": imp["index"], "elem_type": elem_type, "limits": limits, "imported": True})
                    imported_counts["table"] += 1
                elif kind == "memory":
                    limits = sr.read_limits()
                    imp["limits"] = limits
                    imp["index"] = imported_counts["memory"]
                    memories.append({"index": imp["index"], "limits": limits, "imported": True})
                    imported_counts["memory"] += 1
                elif kind == "global":
                    vt = sr.read_valtype()
                    mut = bool(sr.read_u8())
                    imp["valtype"] = vt
                    imp["mutable"] = mut
                    imp["index"] = imported_counts["global"]
                    globals_list.append(
                        {"index": imp["index"], "valtype": vt, "mutable": mut, "imported": True, "init": None}
                    )
                    imported_counts["global"] += 1
                elif kind == "tag":
                    _attr = sr.read_u8()
                    imp["type_index"] = sr.read_u32()
                    imp["index"] = imported_counts["tag"]
                    imported_counts["tag"] += 1
                imports.append(imp)

        elif sec_id == 3:  # Function
            count = sr.read_u32()
            for _ in range(count):
                func_type_indices.append(sr.read_u32())

        elif sec_id == 4:  # Table
            count = sr.read_u32()
            for _ in range(count):
                idx = len(tables)
                elem_type = sr.read_valtype()
                limits = sr.read_limits()
                tables.append({"index": idx, "elem_type": elem_type, "limits": limits, "imported": False})

        elif sec_id == 5:  # Memory
            count = sr.read_u32()
            for _ in range(count):
                idx = len(memories)
                limits = sr.read_limits()
                memories.append({"index": idx, "limits": limits, "imported": False})

        elif sec_id == 6:  # Global
            count = sr.read_u32()
            for _ in range(count):
                idx = len(globals_list)
                vt = sr.read_valtype()
                mut = bool(sr.read_u8())
                init_val, init_expr = _read_const_expr(sr)
                globals_list.append(
                    {
                        "index": idx,
                        "valtype": vt,
                        "mutable": mut,
                        "imported": False,
                        "init": init_val,
                        "init_expr": init_expr,
                    }
                )

        elif sec_id == 7:  # Export
            count = sr.read_u32()
            for _ in range(count):
                nm = sr.read_name()
                kind_byte = sr.read_u8()
                kind = KIND_NAMES.get(kind_byte, f"unknown_{kind_byte}")
                idx = sr.read_u32()
                exports.append({"name": nm, "kind": kind, "index": idx})

        elif sec_id == 8:  # Start
            start_func = sr.read_u32()

        elif sec_id == 9:  # Element
            elements_count = sr.read_u32()
            # Keep element section skip clean via sec_data_end

        elif sec_id == 10:  # Code
            count = sr.read_u32()
            for _ in range(count):
                body_size = sr.read_u32()
                body_start = sr.pos
                body_end = body_start + body_size
                if body_end > sec_data_end:
                    raise WasmParseError(f"code body exceeds code section bounds at offset {body_start}")
                code_bodies.append(_scan_code_body(data, body_start, body_end))
                sr.pos = body_end

        elif sec_id == 11:  # Data
            count = sr.read_u32()
            for seg_idx in range(count):
                mode_flag = sr.read_u32()
                if mode_flag == 0:
                    mode = "active"
                    mem_idx = 0
                    offset_val, offset_expr = _read_const_expr(sr)
                elif mode_flag == 1:
                    mode = "passive"
                    mem_idx = None
                    offset_val, offset_expr = None, ""
                elif mode_flag == 2:
                    mode = "active"
                    mem_idx = sr.read_u32()
                    offset_val, offset_expr = _read_const_expr(sr)
                else:
                    raise WasmParseError(f"unknown data segment flag {mode_flag}")
                seg_len = sr.read_u32()
                seg_bytes = sr.read_bytes(seg_len)
                seg_offset = offset_val if isinstance(offset_val, int) else None
                seg_meta = {
                    "segment_index": seg_idx,
                    "mode": mode,
                    "memory_index": mem_idx,
                    "offset": seg_offset,
                    "offset_hex": hex(seg_offset) if seg_offset is not None else None,
                    "offset_expr": offset_expr or None,
                    "size": len(seg_bytes),
                    "sha256": _sha256_hex(seg_bytes),
                    "ascii_preview": _ascii_preview(seg_bytes),
                }
                data_segments.append(seg_meta)
                raw_data_segments.append(
                    {
                        "segment_index": seg_idx,
                        "mode": mode,
                        "memory_index": mem_idx,
                        "offset": seg_offset,
                        "bytes": seg_bytes,
                    }
                )

        elif sec_id == 12:  # DataCount
            datacount = sr.read_u32()

        sections.append(sec_entry)
        r.pos = sec_data_end

    # Build export lookup maps
    func_exports_map: dict[int, list[str]] = {}
    for exp in exports:
        if exp["kind"] == "func":
            func_exports_map.setdefault(exp["index"], []).append(exp["name"])

    # Build unified function table (imports first, then defined)
    functions: list[dict[str, Any]] = []
    func_display_names: dict[int, str] = {}

    for imp in imports:
        if imp["kind"] == "func":
            idx = imp["index"]
            type_idx = imp["type_index"]
            t_info = types[type_idx] if 0 <= type_idx < len(types) else {"params": [], "results": []}
            disp = f"{imp['module']}.{imp['name']}"
            func_display_names[idx] = disp
            functions.append(
                {
                    "index": idx,
                    "name": debug_func_names.get(idx, disp),
                    "is_import": True,
                    "import": f"{imp['module']}.{imp['name']}",
                    "exports": func_exports_map.get(idx, []),
                    "type_index": type_idx,
                    "params": t_info["params"],
                    "results": t_info["results"],
                    "body_size": 0,
                }
            )

    if len(func_type_indices) != len(code_bodies):
        structural_errors.append(
            f"function section count ({len(func_type_indices)}) != code section count ({len(code_bodies)})"
        )

    num_imported_funcs = imported_counts["func"]
    for def_i, type_idx in enumerate(func_type_indices):
        idx = num_imported_funcs + def_i
        t_info = types[type_idx] if 0 <= type_idx < len(types) else {"params": [], "results": []}
        if not (0 <= type_idx < len(types)):
            structural_errors.append(f"function {idx} references invalid type index {type_idx}")
        body_info = code_bodies[def_i] if def_i < len(code_bodies) else {}
        exp_names = func_exports_map.get(idx, [])
        nm = debug_func_names.get(idx) or (exp_names[0] if exp_names else f"func_{idx}")
        func_display_names[idx] = nm
        functions.append(
            {
                "index": idx,
                "name": nm,
                "is_import": False,
                "import": None,
                "exports": exp_names,
                "type_index": type_idx,
                "params": t_info["params"],
                "results": t_info["results"],
                "body_size": body_info.get("body_size", 0),
                "local_count": body_info.get("local_count", 0),
                "instruction_count": body_info.get("instruction_count", 0),
            }
        )

    # Validate exports & start indices
    total_funcs = len(functions)
    if start_func is not None and not (0 <= start_func < total_funcs):
        structural_errors.append(f"start function index {start_func} out of range (0..{total_funcs - 1})")
    if datacount is not None and datacount != len(data_segments):
        structural_errors.append(f"datacount ({datacount}) != data segments ({len(data_segments)})")
    for exp in exports:
        k = exp["kind"]
        idx = exp["index"]
        if k == "func" and not (0 <= idx < total_funcs):
            structural_errors.append(f"export '{exp['name']}' func index {idx} out of range")
        elif k == "memory" and not (0 <= idx < len(memories)):
            structural_errors.append(f"export '{exp['name']}' memory index {idx} out of range")
        elif k == "table" and not (0 <= idx < len(tables)):
            structural_errors.append(f"export '{exp['name']}' table index {idx} out of range")
        elif k == "global" and not (0 <= idx < len(globals_list)):
            structural_errors.append(f"export '{exp['name']}' global index {idx} out of range")

    # Build call graph for defined functions
    call_graph: list[dict[str, Any]] = []
    for def_i, body_info in enumerate(code_bodies):
        idx = num_imported_funcs + def_i
        targets: list[dict[str, Any]] = []
        for target_idx in body_info["direct_calls"]:
            targets.append(
                {
                    "kind": "direct",
                    "index": target_idx,
                    "name": func_display_names.get(target_idx, f"func_{target_idx}"),
                }
            )
        if body_info["indirect_call_count"] > 0:
            targets.append(
                {
                    "kind": "call_indirect",
                    "target": "runtime-unknown",
                    "count": body_info["indirect_call_count"],
                }
            )
        call_graph.append(
            {
                "func_index": idx,
                "name": func_display_names.get(idx, f"func_{idx}"),
                "exports": func_exports_map.get(idx, []),
                "direct_calls": body_info["direct_calls"],
                "indirect_calls": "runtime-unknown" if body_info["indirect_call_count"] > 0 else None,
                "indirect_call_count": body_info["indirect_call_count"],
                "targets": targets,
            }
        )

    return {
        "sha256": _sha256_hex(data),
        "size_bytes": len(data),
        "version": version,
        "module_name": module_name,
        "sections": sections,
        "types": types,
        "imports": imports,
        "exports": exports,
        "functions": functions,
        "memories": memories,
        "tables": tables,
        "globals": globals_list,
        "start": start_func,
        "elements_count": elements_count,
        "data_segments": data_segments,
        "custom_sections": custom_sections,
        "call_graph": call_graph,
        "_raw_data_segments": raw_data_segments,
        "_structural_errors": structural_errors,
        "_num_imported_funcs": num_imported_funcs,
    }


# ---------------------------------------------------------------------------
# External Tool Wrappers (wabt + binaryen)
# ---------------------------------------------------------------------------


def _find_tool(name: str) -> str | None:
    return shutil.which(name)


def _run_tool(
    cmd: list[str],
    timeout_s: float = 15.0,
) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _is_unknown_option_error(stderr: str, option: str) -> bool:
    low = (stderr or "").lower()
    return option.lower() in low and (
        "unknown option" in low
        or "unrecognized option" in low
        or "invalid option" in low
    )


def _run_wabt_tool(
    cmd_prefix: list[str],
    target_path: Path | str,
    timeout_s: float = 15.0,
    *,
    enable_all: bool = True,
) -> tuple[int, str, str]:
    """Run a wabt CLI tool, passing `--enable-all` when supported with graceful retry."""
    target = str(target_path)
    if enable_all:
        rc, out, err = _run_tool([*cmd_prefix, "--enable-all", target], timeout_s=timeout_s)
        if rc != 0:
            rc2, out2, err2 = _run_tool([*cmd_prefix, target], timeout_s=timeout_s)
            if rc2 == 0 or _is_unknown_option_error(err, "--enable-all"):
                return rc2, out2, err2
        return rc, out, err
    return _run_tool([*cmd_prefix, target], timeout_s=timeout_s)


def _format_optimize_warning(detail: str) -> str:
    single_line = re.sub(r"\s+", " ", detail).strip()
    msg = f"wasm-opt skipped: {single_line}" if single_line else "wasm-opt skipped"
    if len(msg) > 200:
        return msg[:197] + "..."
    return msg


def _resolve_function_target(
    meta: dict[str, Any],
    func_spec: Any,
) -> tuple[int | None, set[str]]:
    """Resolve a user function filter (export name, debug name, or index)."""
    if func_spec is None:
        return None, set()
    spec_str = str(func_spec).strip()
    if not spec_str:
        return None, set()

    target_idx: int | None = None
    # Numeric or func[N] or func_N
    m = re.match(r"^(?:func\[(\d+)\]|func_(\d+)|(\d+))$", spec_str)
    if m:
        target_idx = int(next(g for g in m.groups() if g is not None))

    aliases: set[str] = {spec_str}
    for fn in meta["functions"]:
        if target_idx is not None and fn["index"] == target_idx:
            aliases.add(fn["name"])
            aliases.update(fn["exports"])
            break
        if spec_str == fn["name"] or spec_str in fn["exports"]:
            target_idx = fn["index"]
            aliases.add(fn["name"])
            aliases.update(fn["exports"])
            break

    if target_idx is not None:
        aliases.add(f"func[{target_idx}]")
        aliases.add(f"func_{target_idx}")
        aliases.add(f"f_{target_idx}")
    return target_idx, aliases


def _extract_wat_function(wat_text: str, target_idx: int | None, aliases: set[str]) -> str | None:
    """Extract a single `(func ...)` s-expression from `wasm2wat` output."""
    idx_marker = f"(;{target_idx};)" if target_idx is not None else None
    name_markers = {f"${a}" for a in aliases if a and not a.isdigit()}

    pos = 0
    n = len(wat_text)
    while True:
        start = wat_text.find("(func", pos)
        if start == -1:
            return None
        # Ensure `(func` is followed by whitespace or `(`
        after = start + 5
        if after < n and wat_text[after] not in (" ", "\t", "\n", "\r", "("):
            pos = after
            continue

        # Walk balanced parentheses handling strings & comments
        depth = 0
        i = start
        in_str = False
        while i < n:
            ch = wat_text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                i += 1
                continue
            if ch == ";" and i + 1 < n and wat_text[i + 1] == ";":
                nl = wat_text.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if ch == "(" and i + 1 < n and wat_text[i + 1] == ";":
                close_c = wat_text.find(";)", i + 2)
                i = n if close_c == -1 else close_c + 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    block = wat_text[start : i + 1]
                    header = block.split("\n", 1)[0]
                    matched = False
                    if idx_marker and idx_marker in header:
                        matched = True
                    else:
                        tokens = re.findall(r"\$[^\s()]+|\"[^\"]+\"", header)
                        for tok in tokens:
                            if tok in name_markers:
                                matched = True
                                break
                            if tok.startswith('"') and tok.strip('"') in aliases:
                                matched = True
                                break
                    if matched:
                        return block
                    pos = i + 1
                    break
            i += 1
        else:
            return None


def _extract_decompiled_function(
    text: str,
    target_idx: int | None,
    aliases: set[str],
) -> str | None:
    """Extract a matching function block from `wasm-decompile` output."""
    header_re = re.compile(r"^(?:export\s+)?function\s+([A-Za-z0-9_$.]+)\s*\(", re.MULTILINE)
    matches = list(header_re.finditer(text))
    n = len(text)

    for order_idx, m in enumerate(matches):
        fn_name = m.group(1)
        matched = fn_name in aliases
        if not matched and target_idx is not None:
            # wasm-decompile names non-exported functions f_a, f_b... or func index matches
            if fn_name in (f"f_{target_idx}", f"func_{target_idx}"):
                matched = True
        if not matched:
            continue

        # Find opening brace and match balanced braces
        brace_start = text.find("{", m.end())
        if brace_start == -1:
            continue
        depth = 0
        i = brace_start
        in_str = False
        while i < n:
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                end_c = text.find("*/", i + 2)
                i = n if end_c == -1 else end_c + 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[m.start() : i + 1]
            i += 1
    return None


def _extract_objdump_function(
    text: str,
    target_idx: int | None,
    aliases: set[str],
) -> str | None:
    """Extract a single function disassembly block from `wasm-objdump -d` output."""
    lines = text.splitlines()
    hdr_re = re.compile(r"^\s*[0-9a-fA-F]+\s+func\[(\d+)\](?:\s+<([^>]+)>)?\s*:")
    collecting = False
    collected: list[str] = []

    for line in lines:
        m = hdr_re.match(line)
        if m:
            if collecting:
                break
            idx = int(m.group(1))
            nm = m.group(2) or ""
            if (target_idx is not None and idx == target_idx) or (nm and nm in aliases):
                collecting = True
                collected.append(line)
        elif collecting:
            collected.append(line)

    return "\n".join(collected).rstrip() if collected else None


# ---------------------------------------------------------------------------
# Action Implementations: Static Analysis
# ---------------------------------------------------------------------------


def action_inspect(payload: dict[str, Any]) -> dict[str, Any]:
    data, source_info = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(
            False,
            "invalid_wasm",
            f"failed to parse WASM binary: {exc}",
            validated=False,
            algorithm_certified=False,
        )

    timeout_s = _clamp_int(payload.get("timeout_ms"), DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms") / 1000.0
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
                rc, _out, err = _run_wabt_tool(
                    [validator], p, timeout_s=min(timeout_s, 15.0), enable_all=True
                )
                validated = rc == 0
                if not validated:
                    validation_error = (err or "wasm-validate failed").strip()[:1000]
            except subprocess.TimeoutExpired:
                validated = False
                validation_error = "wasm-validate timed out"
    else:
        validation_method = "structural"
        validated = len(structural_errors) == 0
        if structural_errors:
            validation_error = "; ".join(structural_errors[:5])

    return _make_response(
        True,
        "ok",
        None,
        validated=validated,
        validation_method=validation_method,
        validation_error=validation_error,
        algorithm_certified=False,
        source=source_info,
        **meta,
    )


def action_decompile(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    fmt = str(payload.get("format", "decompile")).strip().lower()
    if fmt not in ("decompile", "wat"):
        raise WasmInputError("'format' must be 'decompile' or 'wat'")

    optimize = bool(payload.get("optimize", False))
    func_filter = payload.get("function")
    max_chars = _clamp_int(payload.get("max_chars"), DEFAULT_MAX_CHARS, 128, HARD_MAX_CHARS, "max_chars")
    timeout_s = _clamp_int(payload.get("timeout_ms"), DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms") / 1000.0

    wasm_decompile = _find_tool("wasm-decompile")
    wasm2wat = _find_tool("wasm2wat")
    wasm_opt = _find_tool("wasm-opt")

    if optimize and not wasm_opt:
        return _make_response(
            False,
            "tool_unavailable",
            "optimize=True requested but 'wasm-opt' (binaryen) is not installed",
        )

    actual_format = fmt
    fallback_used = False
    if fmt == "decompile":
        if wasm_decompile:
            tool_path = wasm_decompile
            tool_name = "wasm-decompile"
        elif wasm2wat:
            tool_path = wasm2wat
            tool_name = "wasm2wat"
            actual_format = "wat"
            fallback_used = True
        else:
            return _make_response(
                False,
                "tool_unavailable",
                "neither 'wasm-decompile' nor 'wasm2wat' (wabt) is installed",
            )
    else:
        if not wasm2wat:
            return _make_response(
                False,
                "tool_unavailable",
                "'wasm2wat' (wabt) is not installed",
            )
        tool_path = wasm2wat
        tool_name = "wasm2wat"

    with tempfile.TemporaryDirectory(prefix="wasm_dec_") as tmp:
        in_path = Path(tmp) / "input.wasm"
        in_path.write_bytes(data)
        target_path = in_path
        optimized = False
        optimize_warning: str | None = None

        if optimize and wasm_opt:
            opt_path = Path(tmp) / "optimized.wasm"
            try:
                rc, _out, err = _run_tool(
                    [wasm_opt, "-O3", "--all-features", str(in_path), "-o", str(opt_path)],
                    timeout_s=timeout_s,
                )
            except subprocess.TimeoutExpired:
                optimize_warning = _format_optimize_warning("wasm-opt -O3 timed out")
            else:
                if rc != 0 or not opt_path.exists():
                    detail = (err or f"exit code {rc}").strip()
                    optimize_warning = _format_optimize_warning(f"rc={rc}: {detail}")
                else:
                    target_path = opt_path
                    optimized = True
                    # Re-parse optimized module so function indices match optimized output
                    try:
                        meta = parse_wasm_module(opt_path.read_bytes())
                    except WasmParseError:
                        pass

        try:
            rc, out, err = _run_wabt_tool(
                [tool_path], target_path, timeout_s=timeout_s, enable_all=True
            )
        except subprocess.TimeoutExpired:
            return _make_response(False, "timeout", f"{tool_name} timed out")
        if rc != 0 and optimized and target_path != in_path:
            # wasm-opt --all-features may emit newer proposals (e.g. typed function-references)
            # that wabt's wasm-decompile cannot decode yet; fail soft back to original module.
            opt_detail = (err or f"exit code {rc}").strip()
            optimize_warning = _format_optimize_warning(
                f"{tool_name} rejected optimized output (rc={rc}): {opt_detail}"
            )
            optimized = False
            target_path = in_path
            meta = parse_wasm_module(data)
            try:
                rc, out, err = _run_wabt_tool(
                    [tool_path], target_path, timeout_s=timeout_s, enable_all=True
                )
            except subprocess.TimeoutExpired:
                return _make_response(False, "timeout", f"{tool_name} timed out")
        if rc != 0:
            return _make_response(
                False,
                "tool_error",
                f"{tool_name} failed (rc={rc}): {(err or '').strip()[:500]}",
            )

    text = out
    matched_function: str | None = None
    if func_filter is not None and str(func_filter).strip():
        target_idx, aliases = _resolve_function_target(meta, func_filter)
        extracted: str | None
        if actual_format == "wat":
            extracted = _extract_wat_function(text, target_idx, aliases)
        else:
            extracted = _extract_decompiled_function(text, target_idx, aliases)
        if extracted is None:
            return _make_response(
                False,
                "not_found",
                f"function {func_filter!r} not found in {tool_name} output",
                tool=tool_name,
                format=actual_format,
                optimized=optimized,
                optimize_warning=optimize_warning,
            )
        text = extracted
        matched_function = str(func_filter)

    total_chars = len(text)
    truncated = total_chars > max_chars
    if truncated:
        text = text[:max_chars]

    return _make_response(
        True,
        "ok",
        None,
        tool=tool_name,
        format=actual_format,
        fallback_used=fallback_used,
        optimized=optimized,
        optimize_warning=optimize_warning,
        function=matched_function,
        total_chars=total_chars,
        truncated=truncated,
        text=text,
    )


def action_disasm(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    func_filter = payload.get("function")
    max_lines = _clamp_int(
        payload.get("max_lines", payload.get("max_instructions")),
        DEFAULT_DISASM_MAX_LINES,
        1,
        HARD_DISASM_MAX_LINES,
        "max_lines",
    )
    max_chars = _clamp_int(payload.get("max_chars"), DEFAULT_MAX_CHARS, 128, HARD_MAX_CHARS, "max_chars")
    timeout_s = _clamp_int(payload.get("timeout_ms"), DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms") / 1000.0

    objdump = _find_tool("wasm-objdump")
    wasm2wat = _find_tool("wasm2wat")

    if objdump:
        tool_name = "wasm-objdump"
        cmd_prefix = [objdump, "-d"]
    elif wasm2wat:
        tool_name = "wasm2wat"
        cmd_prefix = [wasm2wat]
    else:
        return _make_response(
            False,
            "tool_unavailable",
            "neither 'wasm-objdump' nor 'wasm2wat' (wabt) is installed",
        )

    with tempfile.TemporaryDirectory(prefix="wasm_dis_") as tmp:
        in_path = Path(tmp) / "input.wasm"
        in_path.write_bytes(data)
        try:
            rc, out, err = _run_wabt_tool(
                cmd_prefix,
                in_path,
                timeout_s=timeout_s,
                enable_all=(tool_name != "wasm-objdump"),
            )
        except subprocess.TimeoutExpired:
            return _make_response(False, "timeout", f"{tool_name} timed out")
        if rc != 0:
            return _make_response(
                False,
                "tool_error",
                f"{tool_name} failed (rc={rc}): {(err or '').strip()[:500]}",
            )

    text = out
    matched_function: str | None = None
    if func_filter is not None and str(func_filter).strip():
        target_idx, aliases = _resolve_function_target(meta, func_filter)
        if tool_name == "wasm-objdump":
            extracted = _extract_objdump_function(text, target_idx, aliases)
        else:
            extracted = _extract_wat_function(text, target_idx, aliases)
        if extracted is None:
            return _make_response(
                False,
                "not_found",
                f"function {func_filter!r} not found in {tool_name} output",
                tool=tool_name,
            )
        text = extracted
        matched_function = str(func_filter)

    lines = text.splitlines()
    total_lines = len(lines)
    truncated = False
    if total_lines > max_lines:
        lines = lines[:max_lines]
        truncated = True
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        joined = joined[:max_chars]
        truncated = True

    return _make_response(
        True,
        "ok",
        None,
        tool=tool_name,
        function=matched_function,
        total_lines=total_lines,
        returned_lines=len(joined.splitlines()),
        truncated=truncated,
        text=joined,
    )


def _extract_printable_strings(raw: bytes, min_length: int) -> list[tuple[int, str]]:
    """Scan bytes for printable ASCII and valid multi-byte UTF-8 printable strings."""
    results: list[tuple[int, str]] = []
    n = len(raw)
    i = 0
    while i < n:
        start = i
        chars: list[str] = []
        while i < n:
            b = raw[i]
            if 0x20 <= b <= 0x7E or b == 0x09:
                chars.append(chr(b))
                i += 1
            elif b >= 0xC2:
                # Attempt to decode a single valid UTF-8 sequence (2..4 bytes)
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
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    min_length = _clamp_int(
        payload.get("min_length"),
        DEFAULT_STRINGS_MIN_LENGTH,
        1,
        1024,
        "min_length",
    )
    limit = _clamp_int(payload.get("limit"), DEFAULT_STRINGS_LIMIT, 1, HARD_STRINGS_LIMIT, "limit")
    contains = payload.get("contains")
    if contains is not None and not isinstance(contains, str):
        raise WasmInputError("'contains' must be a string")
    case_sensitive = bool(payload.get("case_sensitive", True))
    needle = contains if (contains is None or case_sensitive) else contains.lower()

    found: list[dict[str, Any]] = []
    truncated = False

    for seg in meta["_raw_data_segments"]:
        seg_idx = seg["segment_index"]
        base_off = seg["offset"]
        for rel_off, val in _extract_printable_strings(seg["bytes"], min_length):
            if needle is not None:
                hay = val if case_sensitive else val.lower()
                if needle not in hay:
                    continue
            if len(found) >= limit:
                truncated = True
                break
            abs_off = (base_off + rel_off) if base_off is not None else rel_off
            found.append(
                {
                    "offset": abs_off,
                    "offset_hex": hex(abs_off),
                    "segment_index": seg_idx,
                    "value": val,
                    "length": len(val),
                }
            )
        if truncated:
            break

    return _make_response(
        True,
        "ok",
        None,
        count=len(found),
        truncated=truncated,
        min_length=min_length,
        strings=found,
    )


def action_search(payload: dict[str, Any]) -> dict[str, Any]:
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    hex_pattern = payload.get("hex_pattern")
    int_value = payload.get("int_value")
    ascii_pattern = payload.get("ascii")
    mnemonic = payload.get("mnemonic")
    pattern = payload.get("pattern")
    limit = _clamp_int(payload.get("limit"), DEFAULT_SEARCH_LIMIT, 1, HARD_SEARCH_LIMIT, "limit")

    has_data_query = any(x is not None for x in (hex_pattern, int_value, ascii_pattern))
    has_disasm_query = any(x is not None for x in (mnemonic, pattern))

    if not has_data_query and not has_disasm_query:
        raise WasmInputError(
            "search requires at least one of 'hex_pattern', 'int_value', 'ascii', 'mnemonic', or 'pattern'"
        )

    hits: list[dict[str, Any]] = []
    truncated = False

    if has_data_query:
        needles: list[tuple[str, bytes]] = []
        if hex_pattern is not None:
            raw_pat = _parse_hex(hex_pattern, "hex_pattern", max_bytes=4096)
            if not raw_pat:
                raise WasmInputError("hex_pattern cannot be empty")
            needles.append(("hex", raw_pat))
        if ascii_pattern is not None:
            if not isinstance(ascii_pattern, str) or not ascii_pattern:
                raise WasmInputError("'ascii' must be a non-empty string")
            needles.append(("ascii", ascii_pattern.encode("utf-8")))
        if int_value is not None:
            iv = _parse_int(int_value, "int_value")
            bw = payload.get("bitwidth")
            if bw is not None:
                bw = _parse_int(bw, "bitwidth")
                if bw not in (32, 64):
                    raise WasmInputError("bitwidth must be 32 or 64")
            if bw in (None, 32) and -(1 << 31) <= iv <= (1 << 32) - 1:
                fmt = "<i" if iv < 0 else "<I"
                needles.append(("i32_le", struct.pack(fmt, iv)))
            elif bw == 32:
                raise WasmInputError(f"int_value {iv} out of 32-bit range")
            if bw in (None, 64) and -(1 << 63) <= iv <= (1 << 64) - 1:
                fmt = "<q" if iv < 0 else "<Q"
                needles.append(("i64_le", struct.pack(fmt, iv)))
            elif bw == 64:
                raise WasmInputError(f"int_value {iv} out of 64-bit range")
            if not needles:
                raise WasmInputError(f"int_value {iv} out of 64-bit range")

        for seg in meta["_raw_data_segments"]:
            seg_bytes: bytes = seg["bytes"]
            seg_idx = seg["segment_index"]
            base_off = seg["offset"]
            for match_type, needle in needles:
                start = 0
                while True:
                    pos = seg_bytes.find(needle, start)
                    if pos == -1:
                        break
                    if len(hits) >= limit:
                        truncated = True
                        break
                    abs_off = (base_off + pos) if base_off is not None else pos
                    ctx_start = max(0, pos - 8)
                    ctx_end = min(len(seg_bytes), pos + len(needle) + 8)
                    hits.append(
                        {
                            "scope": "data",
                            "match_type": match_type,
                            "segment_index": seg_idx,
                            "offset": abs_off,
                            "offset_hex": hex(abs_off),
                            "length": len(needle),
                            "matched_hex": needle.hex(),
                            "context_hex": seg_bytes[ctx_start:ctx_end].hex(),
                        }
                    )
                    start = pos + 1
                if truncated:
                    break
            if truncated:
                break

    if has_disasm_query and not truncated:
        timeout_s = _clamp_int(payload.get("timeout_ms"), DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms") / 1000.0
        objdump = _find_tool("wasm-objdump")
        wasm2wat = _find_tool("wasm2wat")
        if not objdump and not wasm2wat:
            return _make_response(
                False,
                "tool_unavailable",
                "disassembly search requires 'wasm-objdump' or 'wasm2wat' (wabt)",
            )
        tool_name = "wasm-objdump" if objdump else "wasm2wat"
        cmd = [objdump, "-d"] if objdump else [wasm2wat]
        with tempfile.TemporaryDirectory(prefix="wasm_srch_") as tmp:
            p = Path(tmp) / "input.wasm"
            p.write_bytes(data)
            try:
                rc, out, err = _run_wabt_tool(
                    cmd,
                    p,
                    timeout_s=timeout_s,
                    enable_all=(tool_name != "wasm-objdump"),
                )
            except subprocess.TimeoutExpired:
                return _make_response(False, "timeout", f"{tool_name} timed out")
            if rc != 0:
                return _make_response(
                    False,
                    "tool_error",
                    f"{tool_name} failed (rc={rc}): {(err or '').strip()[:500]}",
                )

        use_regex = bool(payload.get("regex", False))
        compiled_re: re.Pattern[str] | None = None
        if pattern is not None:
            if not isinstance(pattern, str) or not pattern:
                raise WasmInputError("'pattern' must be a non-empty string")
            if len(pattern) > 256:
                raise WasmInputError("'pattern' exceeds maximum length of 256 characters")
            if use_regex:
                try:
                    compiled_re = re.compile(pattern)
                except re.error as exc:
                    raise WasmInputError(f"invalid regex in 'pattern': {exc}") from exc
        if mnemonic is not None and (not isinstance(mnemonic, str) or not mnemonic.strip()):
            raise WasmInputError("'mnemonic' must be a non-empty string")

        mnem_lower = mnemonic.strip().lower() if mnemonic else None
        hdr_re = re.compile(r"^\s*[0-9a-fA-F]+\s+(func\[\d+\](?:\s+<[^>]+>)?)\s*:")
        wat_hdr_re = re.compile(r"^\s*\(func\s+([^\n()]+)")
        current_fn: str | None = None

        for line_no, line in enumerate(out.splitlines(), start=1):
            hm = hdr_re.match(line)
            if hm:
                current_fn = hm.group(1)
            else:
                wm = wat_hdr_re.match(line)
                if wm:
                    current_fn = wm.group(1).strip()

            matched = False
            if mnem_lower is not None and mnem_lower in line.lower():
                matched = True
            if pattern is not None:
                if compiled_re is not None:
                    if compiled_re.search(line):
                        matched = True
                elif pattern in line:
                    matched = True

            if matched:
                if len(hits) >= limit:
                    truncated = True
                    break
                hits.append(
                    {
                        "scope": "disasm",
                        "tool": tool_name,
                        "line_number": line_no,
                        "function": current_fn,
                        "line": line.strip(),
                    }
                )

    return _make_response(
        True,
        "ok",
        None,
        count=len(hits),
        truncated=truncated,
        hits=hits,
    )


# ---------------------------------------------------------------------------
# Wasmtime Dynamic Execution Engine (`call`, `batch_oracle`, `memory_dump`)
# ---------------------------------------------------------------------------


def _require_wasmtime() -> Any:
    if wasmtime is None:
        raise RuntimeError("wasmtime is not installed in this Python environment")
    return wasmtime


def _make_wasmtime_engine() -> Any:
    wt = _require_wasmtime()
    cfg = wt.Config()
    cfg.consume_fuel = True
    for attr, val in (
        ("cranelift_nan_canonicalization", True),
        ("wasm_relaxed_simd_deterministic", True),
    ):
        if hasattr(cfg, attr):
            try:
                setattr(cfg, attr, val)
            except Exception:
                pass
    return wt.Engine(cfg)


def _new_store(engine: Any, max_memory_bytes: int = DEFAULT_STORE_MAX_MEMORY_BYTES) -> Any:
    wt = _require_wasmtime()
    store = wt.Store(engine)
    if hasattr(store, "set_limits"):
        try:
            store.set_limits(
                memory_size=max_memory_bytes,
                table_elements=100_000,
                instances=16,
                tables=16,
                memories=16,
            )
        except Exception:
            pass
    return store


def _to_i32(val: Any, name: str = "arg") -> int:
    iv = _parse_int(val, name)
    if iv < -(1 << 31) or iv >= (1 << 32):
        raise WasmInputError(f"{name} ({iv}) out of i32 range")
    iv &= 0xFFFFFFFF
    return iv - 0x100000000 if iv & 0x80000000 else iv


def _to_i64(val: Any, name: str = "arg") -> int:
    iv = _parse_int(val, name)
    if iv < -(1 << 63) or iv >= (1 << 64):
        raise WasmInputError(f"{name} ({iv}) out of i64 range")
    iv &= 0xFFFFFFFFFFFFFFFF
    return iv - 0x10000000000000000 if iv & 0x8000000000000000 else iv


def _valtype_name(vt: Any) -> str:
    return str(vt).strip().lower()


def _zero_for_valtype(vt: Any) -> Any:
    nm = _valtype_name(vt)
    if nm in ("i32", "i64"):
        return 0
    if nm in ("f32", "f64"):
        return 0.0
    return None


def _coerce_for_valtype(val: Any, vt: Any, name: str = "value") -> Any:
    nm = _valtype_name(vt)
    if nm == "i32":
        return _to_i32(val, name)
    if nm == "i64":
        return _to_i64(val, name)
    if nm in ("f32", "f64"):
        if isinstance(val, bool):
            raise WasmInputError(f"{name} must be numeric, not bool")
        try:
            return float(val)
        except (TypeError, ValueError) as exc:
            raise WasmInputError(f"invalid float for {name}: {val!r}") from exc
    return val


def _is_out_of_fuel_trap(exc: BaseException) -> bool:
    wt = wasmtime
    if wt is None:
        return False
    tc = getattr(exc, "trap_code", None)
    trap_code_cls = getattr(wt, "TrapCode", None)
    if trap_code_cls is not None and tc == getattr(trap_code_cls, "OUT_OF_FUEL", object()):
        return True
    msg = str(getattr(exc, "message", "") or exc).lower()
    return "all fuel consumed" in msg or "out of fuel" in msg


def _format_missing_imports(counts: dict[tuple[str, str], int]) -> list[dict[str, Any]]:
    return [
        {"module": mod, "name": name, "count": cnt}
        for (mod, name), cnt in sorted(counts.items())
        if cnt > 0
    ]


def _instantiate_module(
    engine: Any,
    module: Any,
    *,
    init_max_fuel: int,
    auto_stub: bool,
    import_stubs: dict[str, Any],
    call_initialize: bool = True,
    target_export: str | None = None,
) -> dict[str, Any]:
    """Instantiate a compiled `wasmtime.Module` with fuel budgeting & stubs."""
    wt = _require_wasmtime()
    store = _new_store(engine)
    linker = wt.Linker(engine)

    missing_counts: dict[tuple[str, str], int] = {}
    unresolved: list[dict[str, Any]] = []
    imported_memory: Any = None

    for imp in module.imports:
        mod_name = imp.module
        field_name = imp.name
        imp_ty = imp.type
        stub_key_dot = f"{mod_name}.{field_name}"
        stub_key_colon = f"{mod_name}:{field_name}"

        has_explicit = stub_key_dot in import_stubs or stub_key_colon in import_stubs
        explicit_val = (
            import_stubs[stub_key_dot]
            if stub_key_dot in import_stubs
            else import_stubs.get(stub_key_colon)
        )

        if isinstance(imp_ty, wt.FuncType):
            results = list(imp_ty.results)
            if has_explicit:
                if len(results) == 0:
                    ret_val: Any = None
                elif len(results) == 1:
                    ret_val = _coerce_for_valtype(explicit_val, results[0], stub_key_dot)
                else:
                    if not isinstance(explicit_val, (list, tuple)) or len(explicit_val) != len(results):
                        raise WasmInputError(
                            f"import_stubs[{stub_key_dot!r}] must have {len(results)} return values"
                        )
                    ret_val = tuple(
                        _coerce_for_valtype(v, rt, stub_key_dot) for v, rt in zip(explicit_val, results)
                    )

                def _make_explicit_fn(rv: Any) -> Any:
                    def _fn(*_args: Any) -> Any:
                        return rv

                    return _fn

                linker.define(store, mod_name, field_name, wt.Func(store, imp_ty, _make_explicit_fn(ret_val)))
            elif auto_stub:
                if len(results) == 0:
                    zero_ret: Any = None
                elif len(results) == 1:
                    zero_ret = _zero_for_valtype(results[0])
                else:
                    zero_ret = tuple(_zero_for_valtype(rt) for rt in results)

                key = (mod_name, field_name)
                missing_counts.setdefault(key, 0)

                def _make_auto_fn(k: tuple[str, str], zr: Any) -> Any:
                    def _fn(*_args: Any) -> Any:
                        missing_counts[k] = missing_counts.get(k, 0) + 1
                        return zr

                    return _fn

                linker.define(store, mod_name, field_name, wt.Func(store, imp_ty, _make_auto_fn(key, zero_ret)))
            else:
                unresolved.append({"module": mod_name, "name": field_name, "kind": "func", "count": 0})

        elif isinstance(imp_ty, wt.MemoryType):
            if auto_stub:
                mem_obj = wt.Memory(store, imp_ty)
                if imported_memory is None:
                    imported_memory = mem_obj
                linker.define(store, mod_name, field_name, mem_obj)
            else:
                unresolved.append({"module": mod_name, "name": field_name, "kind": "memory", "count": 0})

        elif isinstance(imp_ty, wt.GlobalType):
            if has_explicit:
                gval = _coerce_for_valtype(explicit_val, imp_ty.content, stub_key_dot)
                linker.define(store, mod_name, field_name, wt.Global(store, imp_ty, gval))
            elif auto_stub:
                gval = _zero_for_valtype(imp_ty.content)
                linker.define(store, mod_name, field_name, wt.Global(store, imp_ty, gval))
            else:
                unresolved.append({"module": mod_name, "name": field_name, "kind": "global", "count": 0})

        elif isinstance(imp_ty, wt.TableType):
            if auto_stub:
                linker.define(store, mod_name, field_name, wt.Table(store, imp_ty, None))
            else:
                unresolved.append({"module": mod_name, "name": field_name, "kind": "table", "count": 0})
        else:
            unresolved.append({"module": mod_name, "name": field_name, "kind": "unknown", "count": 0})

    if unresolved:
        names = ", ".join(f"{u['module']}.{u['name']}" for u in unresolved[:8])
        return {
            "ok": False,
            "status": "missing_import",
            "error": f"unresolved imports (auto_stub=False): {names}",
            "missing_imports": unresolved,
            "init_fuel_consumed": 0,
        }

    store.set_fuel(init_max_fuel)
    try:
        instance = linker.instantiate(store, module)
        exports = instance.exports(store)
        if call_initialize and target_export != "_initialize" and "_initialize" in exports:
            init_fn = exports["_initialize"]
            if isinstance(init_fn, wt.Func):
                ft = init_fn.type(store)
                if len(ft.params) == 0 and len(ft.results) == 0:
                    init_fn(store)
    except wt.Trap as trap:
        remaining = store.get_fuel()
        consumed = max(0, init_max_fuel - remaining)
        if _is_out_of_fuel_trap(trap):
            return {
                "ok": False,
                "status": "init_fuel_exhausted",
                "error": f"initialization exceeded init_max_fuel ({init_max_fuel})",
                "init_fuel_consumed": consumed,
                "missing_imports": _format_missing_imports(missing_counts),
            }
        tc = getattr(trap, "trap_code", None)
        return {
            "ok": False,
            "status": "trap",
            "error": str(getattr(trap, "message", None) or trap).strip(),
            "trap_code": tc.name if tc is not None else None,
            "init_fuel_consumed": consumed,
            "missing_imports": _format_missing_imports(missing_counts),
        }
    except Exception as exc:
        remaining = store.get_fuel()
        consumed = max(0, init_max_fuel - remaining)
        return {
            "ok": False,
            "status": "trap",
            "error": f"instantiation failed: {exc}",
            "init_fuel_consumed": consumed,
            "missing_imports": _format_missing_imports(missing_counts),
        }

    init_fuel_consumed = max(0, init_max_fuel - store.get_fuel())

    # Locate primary linear memory
    exports = instance.exports(store)
    memory: Any = None
    if "memory" in exports and isinstance(exports["memory"], wt.Memory):
        memory = exports["memory"]
    else:
        for exp_val in exports.values():
            if isinstance(exp_val, wt.Memory):
                memory = exp_val
                break
    if memory is None:
        memory = imported_memory

    return {
        "ok": True,
        "store": store,
        "instance": instance,
        "exports": exports,
        "memory": memory,
        "init_fuel_consumed": init_fuel_consumed,
        "missing_counts": missing_counts,
    }


def _ensure_memory_capacity(memory: Any, store: Any, required_end: int) -> None:
    cur_len = memory.data_len(store)
    if required_end <= cur_len:
        return
    if required_end > DEFAULT_STORE_MAX_MEMORY_BYTES:
        raise WasmInputError(
            f"memory access end ({required_end}) exceeds memory limit ({DEFAULT_STORE_MAX_MEMORY_BYTES})"
        )
    needed_bytes = required_end - cur_len
    pages = (needed_bytes + WASM_PAGE_SIZE - 1) // WASM_PAGE_SIZE
    try:
        memory.grow(store, pages)
    except Exception as exc:
        raise WasmInputError(
            f"memory access out of bounds (end={required_end}, size={cur_len}) and memory.grow({pages}) failed: {exc}"
        ) from exc


def _allocate_bump_region(
    memory: Any,
    store: Any,
    total_size: int,
    meta: dict[str, Any],
) -> int:
    """Reserve `total_size` bytes in linear memory without clobbering active data."""
    if total_size <= 0:
        return 0
    pages = (total_size + WASM_PAGE_SIZE - 1) // WASM_PAGE_SIZE
    try:
        old_pages = memory.grow(store, pages)
        return old_pages * WASM_PAGE_SIZE
    except Exception:
        # Fallback for fixed-max memories: place above highest active data segment
        cur_len = memory.data_len(store)
        highest_data = 16
        for seg in meta.get("data_segments", []):
            if seg.get("offset") is not None:
                end = int(seg["offset"]) + int(seg["size"])
                if end > highest_data:
                    highest_data = end
        # Align to 16 bytes
        base = (highest_data + 15) & ~15
        if base + total_size <= cur_len:
            return base
        raise WasmInputError(
            f"cannot allocate {total_size} bytes in fixed-size linear memory (size={cur_len}, data_end={highest_data})"
        )


def _apply_memory_writes(
    memory: Any,
    store: Any,
    writes: Any,
) -> None:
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

        if "hex" in entry and entry["hex"] is not None:
            raw = _parse_hex(entry["hex"], f"memory_writes[{idx}].hex", max_bytes=MAX_MEMORY_READ_BYTES)
        elif "utf8" in entry and entry["utf8"] is not None:
            if not isinstance(entry["utf8"], str):
                raise WasmInputError(f"memory_writes[{idx}].utf8 must be a string")
            raw = entry["utf8"].encode("utf-8")
        elif "base64" in entry and entry["base64"] is not None:
            try:
                raw = base64.b64decode(str(entry["base64"]), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise WasmInputError(f"invalid base64 in memory_writes[{idx}]: {exc}") from exc
        else:
            raise WasmInputError(f"memory_writes[{idx}] requires 'hex', 'utf8', or 'base64'")

        if len(raw) > MAX_MEMORY_READ_BYTES:
            raise WasmInputError(f"memory_writes[{idx}] exceeds {MAX_MEMORY_READ_BYTES} bytes")
        _ensure_memory_capacity(memory, store, offset + len(raw))
        if raw:
            memory.write(store, raw, offset)


def _prepare_call_args(
    raw_args: Any,
    param_types: list[Any],
    memory: Any,
    store: Any,
    meta: dict[str, Any],
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Prepare scalar and typed args, bump-allocating `bytes`/`utf8`/`out_buf`."""
    if raw_args is None:
        raw_args = []
    if not isinstance(raw_args, list):
        raise WasmInputError("'args' must be a list")
    if len(raw_args) != len(param_types):
        raise WasmInputError(
            f"argument count mismatch: expected {len(param_types)} ({[_valtype_name(p) for p in param_types]}), got {len(raw_args)}"
        )

    # First pass: inspect buffer allocations needed
    pending_bufs: list[tuple[int, dict[str, Any], bytes, bool]] = []
    total_bump = 0

    for i, (arg, ptype) in enumerate(zip(raw_args, param_types)):
        if isinstance(arg, dict):
            atype = str(arg.get("type", "")).strip().lower()
            if atype in ("bytes", "utf8", "out_buf"):
                if memory is None:
                    raise WasmInputError(
                        f"arg[{i}] has type {atype!r}, but module has no accessible linear memory"
                    )
                if atype == "bytes":
                    if "hex" in arg and arg["hex"] is not None:
                        buf = _parse_hex(arg["hex"], f"args[{i}].hex", max_bytes=MAX_MEMORY_READ_BYTES)
                    elif "base64" in arg and arg["base64"] is not None:
                        try:
                            buf = base64.b64decode(str(arg["base64"]), validate=True)
                        except (binascii.Error, ValueError) as exc:
                            raise WasmInputError(f"invalid base64 in args[{i}]: {exc}") from exc
                    elif "value" in arg and isinstance(arg["value"], list):
                        buf = bytes(int(b) & 0xFF for b in arg["value"])
                    else:
                        raise WasmInputError(f"args[{i}] (bytes) requires 'hex', 'base64', or byte list 'value'")
                    is_out = bool(arg.get("read_back", False))
                elif atype == "utf8":
                    text_val = arg.get("value", arg.get("text"))
                    if not isinstance(text_val, str):
                        raise WasmInputError(f"args[{i}] (utf8) requires string 'value'")
                    buf = text_val.encode("utf-8")
                    if arg.get("null_terminated", False):
                        buf += b"\x00"
                    is_out = bool(arg.get("read_back", False))
                else:  # out_buf
                    sz = _parse_int(arg.get("size", arg.get("length")), f"args[{i}].size")
                    if sz < 0 or sz > MAX_MEMORY_READ_BYTES:
                        raise WasmInputError(f"args[{i}].size must be in 0..{MAX_MEMORY_READ_BYTES}")
                    buf = b"\x00" * sz
                    is_out = True

                pending_bufs.append((i, arg, buf, is_out))
                if arg.get("offset") is None:
                    aligned = (max(1, len(buf)) + 15) & ~15
                    total_bump += aligned

    bump_cursor = _allocate_bump_region(memory, store, total_bump, meta) if total_bump > 0 else 0
    buf_map: dict[int, tuple[int, dict[str, Any], bytes, bool]] = {}

    for i, arg, buf, is_out in pending_bufs:
        if arg.get("offset") is not None:
            ptr = _parse_int(arg["offset"], f"args[{i}].offset")
            if ptr < 0:
                raise WasmInputError(f"args[{i}].offset must be >= 0")
            _ensure_memory_capacity(memory, store, ptr + len(buf))
        else:
            ptr = bump_cursor
            bump_cursor += (max(1, len(buf)) + 15) & ~15
        if buf:
            memory.write(store, buf, ptr)
        buf_map[i] = (ptr, arg, buf, is_out)

    # Second pass: build final WASM call argument list + metadata
    wasm_args: list[Any] = []
    allocated_records: list[dict[str, Any]] = []

    for i, (arg, ptype) in enumerate(zip(raw_args, param_types)):
        if i in buf_map:
            ptr, spec, buf, is_out = buf_map[i]
            wasm_args.append(_coerce_for_valtype(ptr, ptype, f"args[{i}]"))
            allocated_records.append(
                {
                    "arg_index": i,
                    "type": str(spec.get("type")).lower(),
                    "name": spec.get("name"),
                    "ptr": ptr,
                    "ptr_hex": hex(ptr),
                    "size": len(buf),
                    "is_out_buf": is_out,
                }
            )
        elif isinstance(arg, dict):
            atype = str(arg.get("type", "")).strip().lower()
            if atype not in ("i32", "i64", "f32", "f64"):
                raise WasmInputError(
                    f"args[{i}].type {atype!r} unsupported (expected i32, i64, f32, f64, bytes, utf8, out_buf)"
                )
            if "value" not in arg:
                raise WasmInputError(f"args[{i}] ({atype}) missing 'value'")
            wasm_args.append(_coerce_for_valtype(arg["value"], atype, f"args[{i}]"))
        else:
            wasm_args.append(_coerce_for_valtype(arg, ptype, f"args[{i}]"))

    return wasm_args, allocated_records


def _read_memory_specs(
    memory: Any,
    store: Any,
    specs: Any,
) -> list[dict[str, Any]]:
    if not specs:
        return []
    if not isinstance(specs, list):
        raise WasmInputError("'read_memory' must be a list")
    if memory is None:
        raise WasmInputError("'read_memory' specified, but module has no accessible linear memory")

    mem_len = memory.data_len(store)
    results: list[dict[str, Any]] = []
    for idx, spec in enumerate(specs):
        if not isinstance(spec, dict):
            raise WasmInputError(f"read_memory[{idx}] must be an object")
        offset = _parse_int(spec.get("offset"), f"read_memory[{idx}].offset")
        size = _parse_int(spec.get("size", spec.get("length")), f"read_memory[{idx}].size")
        if offset < 0 or size < 0:
            raise WasmInputError(f"read_memory[{idx}] offset and size must be >= 0")
        if size > MAX_MEMORY_READ_BYTES:
            raise WasmInputError(f"read_memory[{idx}].size exceeds {MAX_MEMORY_READ_BYTES} bytes")
        if offset + size > mem_len:
            raise WasmInputError(
                f"read_memory[{idx}] range [{offset}, {offset + size}) exceeds linear memory size ({mem_len})"
            )
        raw = bytes(memory.read(store, offset, offset + size))
        results.append(
            {
                "offset": offset,
                "offset_hex": hex(offset),
                "size": size,
                "hex": raw.hex(),
                "sha256": _sha256_hex(raw),
                "ascii_preview": _ascii_preview(raw),
            }
        )
    return results


def _format_return_value(
    raw_ret: Any,
    result_types: list[Any],
) -> tuple[Any, Any]:
    """Normalize WASM return value(s) for JSON and generate `ret_hex` for ints."""
    def _norm_single(val: Any, rtype: Any) -> tuple[Any, str | None]:
        nm = _valtype_name(rtype)
        if nm == "i32" and isinstance(val, int):
            return val, hex(val & 0xFFFFFFFF)
        if nm == "i64" and isinstance(val, int):
            return val, hex(val & 0xFFFFFFFFFFFFFFFF)
        if nm in ("f32", "f64") and isinstance(val, float):
            if not math.isfinite(val):
                return str(val), None
            return val, None
        return val, None

    if len(result_types) == 0:
        return None, None
    if len(result_types) == 1:
        return _norm_single(raw_ret, result_types[0])
    # Multi-value return
    vals = list(raw_ret) if isinstance(raw_ret, (list, tuple)) else [raw_ret]
    norm_vals: list[Any] = []
    hex_vals: list[str | None] = []
    for v, rt in zip(vals, result_types):
        nv, hv = _norm_single(v, rt)
        norm_vals.append(nv)
        hex_vals.append(hv)
    return norm_vals, (hex_vals if any(h is not None for h in hex_vals) else None)


def _execute_single_call(
    engine: Any,
    module: Any,
    meta: dict[str, Any],
    *,
    export_name: str,
    raw_args: Any,
    memory_writes: Any,
    read_memory_specs: Any,
    max_fuel: int,
    init_max_fuel: int,
    auto_stub: bool,
    import_stubs: dict[str, Any],
    call_initialize: bool,
) -> dict[str, Any]:
    wt = _require_wasmtime()
    inst_res = _instantiate_module(
        engine,
        module,
        init_max_fuel=init_max_fuel,
        auto_stub=auto_stub,
        import_stubs=import_stubs,
        call_initialize=call_initialize,
        target_export=export_name,
    )
    if not inst_res["ok"]:
        return _make_response(
            False,
            inst_res["status"],
            inst_res["error"],
            export=export_name,
            ret=None,
            ret_hex=None,
            fuel_consumed=0,
            init_fuel_consumed=inst_res.get("init_fuel_consumed", 0),
            missing_imports=inst_res.get("missing_imports", []),
            read_memory=[],
            out_buffers=[],
            **({"trap_code": inst_res["trap_code"]} if inst_res.get("trap_code") else {}),
        )

    store = inst_res["store"]
    exports = inst_res["exports"]
    memory = inst_res["memory"]
    init_fuel_consumed = inst_res["init_fuel_consumed"]
    missing_counts = inst_res["missing_counts"]

    if export_name not in exports:
        avail = sorted(k for k, v in exports.items() if isinstance(v, wt.Func))
        return _make_response(
            False,
            "invalid_request",
            f"export {export_name!r} not found (available func exports: {avail[:20]})",
            export=export_name,
            ret=None,
            ret_hex=None,
            fuel_consumed=0,
            init_fuel_consumed=init_fuel_consumed,
            missing_imports=_format_missing_imports(missing_counts),
            read_memory=[],
            out_buffers=[],
        )

    fn = exports[export_name]
    if not isinstance(fn, wt.Func):
        return _make_response(
            False,
            "invalid_request",
            f"export {export_name!r} is not a function",
            export=export_name,
            ret=None,
            ret_hex=None,
            fuel_consumed=0,
            init_fuel_consumed=init_fuel_consumed,
            missing_imports=_format_missing_imports(missing_counts),
            read_memory=[],
            out_buffers=[],
        )

    fn_type = fn.type(store)
    param_types = list(fn_type.params)
    result_types = list(fn_type.results)

    # Pre-call memory writes and argument preparation
    _apply_memory_writes(memory, store, memory_writes)
    wasm_args, alloc_records = _prepare_call_args(raw_args, param_types, memory, store, meta)

    # Reset fuel budget for the target function call
    store.set_fuel(max_fuel)
    try:
        raw_ret = fn(store, *wasm_args)
    except wt.Trap as trap:
        remaining = store.get_fuel()
        consumed = max(0, max_fuel - remaining)
        if _is_out_of_fuel_trap(trap):
            return _make_response(
                False,
                "fuel_exhausted",
                f"export {export_name!r} exceeded max_fuel ({max_fuel})",
                export=export_name,
                ret=None,
                ret_hex=None,
                fuel_consumed=consumed,
                init_fuel_consumed=init_fuel_consumed,
                missing_imports=_format_missing_imports(missing_counts),
                read_memory=[],
                out_buffers=[],
            )
        tc = getattr(trap, "trap_code", None)
        return _make_response(
            False,
            "trap",
            str(getattr(trap, "message", None) or trap).strip(),
            export=export_name,
            trap_code=tc.name if tc is not None else None,
            ret=None,
            ret_hex=None,
            fuel_consumed=consumed,
            init_fuel_consumed=init_fuel_consumed,
            missing_imports=_format_missing_imports(missing_counts),
            read_memory=[],
            out_buffers=[],
        )

    fuel_consumed = max(0, max_fuel - store.get_fuel())
    ret_val, ret_hex = _format_return_value(raw_ret, result_types)
    read_mem_out = _read_memory_specs(memory, store, read_memory_specs)

    out_buffers: list[dict[str, Any]] = []
    if memory is not None:
        mem_len = memory.data_len(store)
        for rec in alloc_records:
            ptr = rec["ptr"]
            sz = rec["size"]
            entry: dict[str, Any] = {
                "arg_index": rec["arg_index"],
                "type": rec["type"],
                "name": rec["name"],
                "ptr": ptr,
                "ptr_hex": rec["ptr_hex"],
                "size": sz,
            }
            if ptr + sz <= mem_len:
                buf_bytes = bytes(memory.read(store, ptr, ptr + sz))
                entry["hex"] = buf_bytes.hex()
                entry["sha256"] = _sha256_hex(buf_bytes)
                entry["ascii_preview"] = _ascii_preview(buf_bytes)
            out_buffers.append(entry)

    return _make_response(
        True,
        "ok",
        None,
        export=export_name,
        ret=ret_val,
        ret_hex=ret_hex,
        fuel_consumed=fuel_consumed,
        init_fuel_consumed=init_fuel_consumed,
        missing_imports=_format_missing_imports(missing_counts),
        read_memory=read_mem_out,
        out_buffers=out_buffers,
    )


def action_call(payload: dict[str, Any]) -> dict[str, Any]:
    if wasmtime is None:
        return _make_response(
            False,
            "tool_unavailable",
            "wasmtime is not installed in this Python environment",
        )
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    export_name = payload.get("export")
    if not isinstance(export_name, str) or not export_name.strip():
        raise WasmInputError("missing required 'export' function name")
    export_name = export_name.strip()

    max_fuel = _clamp_int(payload.get("max_fuel"), DEFAULT_MAX_FUEL, 1, HARD_MAX_FUEL, "max_fuel")
    init_max_fuel = _clamp_int(
        payload.get("init_max_fuel"), DEFAULT_INIT_MAX_FUEL, 1, HARD_INIT_MAX_FUEL, "init_max_fuel"
    )
    auto_stub = bool(payload.get("auto_stub", True))
    import_stubs = payload.get("import_stubs") or {}
    if not isinstance(import_stubs, dict):
        raise WasmInputError("'import_stubs' must be an object mapping 'module.name' -> value")
    call_initialize = bool(payload.get("call_initialize", True))

    engine = _make_wasmtime_engine()
    try:
        module = wasmtime.Module(engine, data)
    except Exception as exc:
        return _make_response(False, "invalid_wasm", f"wasmtime failed to compile module: {exc}")

    return _execute_single_call(
        engine,
        module,
        meta,
        export_name=export_name,
        raw_args=payload.get("args"),
        memory_writes=payload.get("memory_writes"),
        read_memory_specs=payload.get("read_memory"),
        max_fuel=max_fuel,
        init_max_fuel=init_max_fuel,
        auto_stub=auto_stub,
        import_stubs=import_stubs,
        call_initialize=call_initialize,
    )


def _compute_row_diff(row0: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    """Compute structured diff between a batch_oracle row and row 0."""
    diff: dict[str, Any] = {
        "status_changed": row.get("status") != row0.get("status"),
        "ret_changed": row.get("ret") != row0.get("ret"),
    }
    r0, r1 = row0.get("ret"), row.get("ret")
    if isinstance(r0, int) and isinstance(r1, int):
        diff["ret_delta"] = r1 - r0
        diff["ret_xor"] = hex((r0 ^ r1) & 0xFFFFFFFFFFFFFFFF)

    mem_diffs: list[dict[str, Any]] = []
    rm0 = row0.get("read_memory") or []
    rm1 = row.get("read_memory") or []
    for idx, (m0, m1) in enumerate(zip(rm0, rm1)):
        if m0.get("hex") != m1.get("hex"):
            b0 = bytes.fromhex(m0.get("hex", ""))
            b1 = bytes.fromhex(m1.get("hex", ""))
            changed_offsets = [i for i in range(min(len(b0), len(b1))) if b0[i] != b1[i]]
            mem_diffs.append(
                {
                    "read_index": idx,
                    "offset": m1.get("offset"),
                    "changed_byte_count": len(changed_offsets) + abs(len(b0) - len(b1)),
                    "first_changed_offsets": changed_offsets[:32],
                }
            )
    if mem_diffs:
        diff["memory_diffs"] = mem_diffs

    out_diffs: list[dict[str, Any]] = []
    ob0 = row0.get("out_buffers") or []
    ob1 = row.get("out_buffers") or []
    for idx, (o0, o1) in enumerate(zip(ob0, ob1)):
        if o0.get("hex") != o1.get("hex"):
            b0 = bytes.fromhex(o0.get("hex", ""))
            b1 = bytes.fromhex(o1.get("hex", ""))
            changed_offsets = [i for i in range(min(len(b0), len(b1))) if b0[i] != b1[i]]
            out_diffs.append(
                {
                    "arg_index": o1.get("arg_index"),
                    "changed_byte_count": len(changed_offsets) + abs(len(b0) - len(b1)),
                    "first_changed_offsets": changed_offsets[:32],
                }
            )
    if out_diffs:
        diff["out_buffer_diffs"] = out_diffs

    return diff


def action_batch_oracle(payload: dict[str, Any]) -> dict[str, Any]:
    if wasmtime is None:
        return _make_response(
            False,
            "tool_unavailable",
            "wasmtime is not installed in this Python environment",
        )
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    export_name = payload.get("export")
    if not isinstance(export_name, str) or not export_name.strip():
        raise WasmInputError("missing required 'export' function name")
    export_name = export_name.strip()

    rows_in = payload.get("rows")
    if not isinstance(rows_in, list) or not rows_in:
        raise WasmInputError("'rows' must be a non-empty list")
    if len(rows_in) > MAX_BATCH_ROWS:
        raise WasmInputError(f"'rows' length ({len(rows_in)}) exceeds maximum of {MAX_BATCH_ROWS}")

    max_fuel = _clamp_int(payload.get("max_fuel"), DEFAULT_MAX_FUEL, 1, HARD_MAX_FUEL, "max_fuel")
    init_max_fuel = _clamp_int(
        payload.get("init_max_fuel"), DEFAULT_INIT_MAX_FUEL, 1, HARD_INIT_MAX_FUEL, "init_max_fuel"
    )
    auto_stub = bool(payload.get("auto_stub", True))
    default_import_stubs = payload.get("import_stubs") or {}
    if not isinstance(default_import_stubs, dict):
        raise WasmInputError("'import_stubs' must be an object")
    call_initialize = bool(payload.get("call_initialize", True))
    diff_from_row0 = bool(payload.get("diff_from_row0", False))

    engine = _make_wasmtime_engine()
    try:
        module = wasmtime.Module(engine, data)
    except Exception as exc:
        return _make_response(False, "invalid_wasm", f"wasmtime failed to compile module: {exc}")

    results: list[dict[str, Any]] = []
    all_ok = True
    for idx, row_spec in enumerate(rows_in):
        if not isinstance(row_spec, dict):
            raise WasmInputError(f"rows[{idx}] must be an object")
        row_stubs = dict(default_import_stubs)
        if isinstance(row_spec.get("import_stubs"), dict):
            row_stubs.update(row_spec["import_stubs"])
        res = _execute_single_call(
            engine,
            module,
            meta,
            export_name=str(row_spec.get("export", export_name)).strip(),
            raw_args=row_spec.get("args"),
            memory_writes=row_spec.get("memory_writes", payload.get("memory_writes")),
            read_memory_specs=row_spec.get("read_memory", payload.get("read_memory")),
            max_fuel=max_fuel,
            init_max_fuel=init_max_fuel,
            auto_stub=auto_stub,
            import_stubs=row_stubs,
            call_initialize=call_initialize,
        )
        if not res["ok"]:
            all_ok = False
        row_out: dict[str, Any] = {
            "index": idx,
            "tag": row_spec.get("tag"),
            **res,
        }
        if diff_from_row0 and idx > 0 and results:
            row_out["diff_from_row0"] = _compute_row_diff(results[0], row_out)
        results.append(row_out)

    return _make_response(
        all_ok,
        "ok" if all_ok else "partial_failure",
        None if all_ok else "one or more batch rows failed",
        export=export_name,
        row_count=len(results),
        diff_from_row0=diff_from_row0,
        rows=results,
    )


def action_memory_dump(payload: dict[str, Any]) -> dict[str, Any]:
    if wasmtime is None:
        return _make_response(
            False,
            "tool_unavailable",
            "wasmtime is not installed in this Python environment",
        )
    data, _ = _load_wasm_bytes(payload)
    try:
        meta = parse_wasm_module(data)
    except WasmParseError as exc:
        return _make_response(False, "invalid_wasm", f"failed to parse WASM binary: {exc}")

    init_max_fuel = _clamp_int(
        payload.get("init_max_fuel"), DEFAULT_INIT_MAX_FUEL, 1, HARD_INIT_MAX_FUEL, "init_max_fuel"
    )
    auto_stub = bool(payload.get("auto_stub", True))
    import_stubs = payload.get("import_stubs") or {}
    if not isinstance(import_stubs, dict):
        raise WasmInputError("'import_stubs' must be an object")
    call_initialize = bool(payload.get("call_initialize", True))

    engine = _make_wasmtime_engine()
    try:
        module = wasmtime.Module(engine, data)
    except Exception as exc:
        return _make_response(False, "invalid_wasm", f"wasmtime failed to compile module: {exc}")

    inst_res = _instantiate_module(
        engine,
        module,
        init_max_fuel=init_max_fuel,
        auto_stub=auto_stub,
        import_stubs=import_stubs,
        call_initialize=call_initialize,
    )
    if not inst_res["ok"]:
        return _make_response(
            False,
            inst_res["status"],
            inst_res["error"],
            init_fuel_consumed=inst_res.get("init_fuel_consumed", 0),
            missing_imports=inst_res.get("missing_imports", []),
        )

    store = inst_res["store"]
    memory = inst_res["memory"]
    init_fuel_consumed = inst_res["init_fuel_consumed"]
    missing_imports = _format_missing_imports(inst_res["missing_counts"])

    if memory is None:
        return _make_response(
            True,
            "ok",
            None,
            memory_pages=0,
            memory_bytes=0,
            init_fuel_consumed=init_fuel_consumed,
            missing_imports=missing_imports,
            offset=0,
            offset_hex="0x0",
            size=0,
            hex="",
            sha256=_sha256_hex(b""),
            segments=[],
        )

    mem_pages = int(memory.size(store))
    mem_bytes = int(memory.data_len(store))

    has_explicit_range = payload.get("offset") is not None or payload.get("size") is not None or payload.get("length") is not None
    if has_explicit_range:
        offset = _parse_int(payload.get("offset", 0), "offset")
        size = _parse_int(
            payload.get("size", payload.get("length", min(DEFAULT_MEMORY_DUMP_BYTES, max(0, mem_bytes - offset)))),
            "size",
        )
        if offset < 0 or size < 0:
            raise WasmInputError("offset and size must be >= 0")
        if size > MAX_MEMORY_READ_BYTES:
            raise WasmInputError(f"size exceeds maximum of {MAX_MEMORY_READ_BYTES} bytes")
        if offset + size > mem_bytes:
            raise WasmInputError(
                f"requested dump range [{offset}, {offset + size}) exceeds linear memory size ({mem_bytes})"
            )
        raw = bytes(memory.read(store, offset, offset + size))
        return _make_response(
            True,
            "ok",
            None,
            memory_pages=mem_pages,
            memory_bytes=mem_bytes,
            init_fuel_consumed=init_fuel_consumed,
            missing_imports=missing_imports,
            offset=offset,
            offset_hex=hex(offset),
            size=len(raw),
            hex=raw.hex(),
            sha256=_sha256_hex(raw),
            ascii_preview=_ascii_preview(raw),
        )

    # Default mode: dump active data segments from live instantiated memory + first 64 KiB
    seg_dumps: list[dict[str, Any]] = []
    for seg in meta.get("data_segments", []):
        seg_off = seg.get("offset")
        seg_sz = int(seg.get("size", 0))
        if seg.get("mode") == "active" and seg_off is not None and seg_off >= 0 and seg_off + seg_sz <= mem_bytes:
            capped_sz = min(seg_sz, MAX_MEMORY_READ_BYTES)
            seg_raw = bytes(memory.read(store, seg_off, seg_off + capped_sz))
            seg_dumps.append(
                {
                    "segment_index": seg["segment_index"],
                    "offset": seg_off,
                    "offset_hex": hex(seg_off),
                    "size": len(seg_raw),
                    "hex": seg_raw.hex(),
                    "sha256": _sha256_hex(seg_raw),
                    "ascii_preview": _ascii_preview(seg_raw),
                }
            )

    head_size = min(DEFAULT_MEMORY_DUMP_BYTES, mem_bytes)
    head_raw = bytes(memory.read(store, 0, head_size))
    return _make_response(
        True,
        "ok",
        None,
        memory_pages=mem_pages,
        memory_bytes=mem_bytes,
        init_fuel_consumed=init_fuel_consumed,
        missing_imports=missing_imports,
        offset=0,
        offset_hex="0x0",
        size=len(head_raw),
        hex=head_raw.hex(),
        sha256=_sha256_hex(head_raw),
        ascii_preview=_ascii_preview(head_raw),
        segments=seg_dumps,
    )


# ---------------------------------------------------------------------------
# Dispatcher & Health
# ---------------------------------------------------------------------------


_ACTION_HANDLERS = {
    "inspect": action_inspect,
    "decompile": action_decompile,
    "disasm": action_disasm,
    "strings": action_strings,
    "search": action_search,
    "call": action_call,
    "batch_oracle": action_batch_oracle,
    "memory_dump": action_memory_dump,
}


def dispatch_action(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a WASM analysis action with strict output budget enforcement."""
    if not isinstance(action, str) or not action.strip():
        raise WasmInputError("missing required 'action'")
    if not isinstance(payload, dict):
        raise WasmInputError("payload must be a JSON object")

    act = action.strip()
    handler = _ACTION_HANDLERS.get(act)
    if handler is None:
        raise WasmInputError(
            f"unsupported action {act!r}; expected one of {list(SUPPORTED_ACTIONS)}"
        )
    resp = handler(payload)
    return _enforce_output_budget(resp, payload)


def _detect_git_sha() -> str | None:
    env_sha = os.environ.get("GIT_SHA", "").strip()
    if env_sha:
        return env_sha
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
            cwd=str(Path(__file__).resolve().parent),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return None


def engine_health() -> dict[str, Any]:
    """Report sidecar readiness, available toolchains, PID, and git SHA."""
    wt_ver: str | None = None
    if wasmtime is not None:
        try:
            wt_ver = importlib.metadata.version("wasmtime")
        except Exception:
            wt_ver = getattr(wasmtime, "__version__", "installed")

    wabt_tools = {
        name: bool(_find_tool(name))
        for name in ("wasm-decompile", "wasm2wat", "wasm-objdump", "wasm-validate")
    }
    wabt_available = any(wabt_tools.values())
    binaryen_available = bool(_find_tool("wasm-opt"))

    return _make_response(
        True,
        "ok",
        None,
        engine="wasm-sidecar",
        wasmtime_available=wasmtime is not None,
        wasmtime_version=wt_ver,
        wabt_available=wabt_available,
        wabt_tools=wabt_tools,
        binaryen_available=binaryen_available,
        pid=os.getpid(),
        git_sha=_detect_git_sha(),
        files_root=str(_get_files_root()),
        actions=list(SUPPORTED_ACTIONS),
    )
