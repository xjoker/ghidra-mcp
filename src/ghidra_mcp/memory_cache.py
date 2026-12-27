"""零堆内存 mmap 内存块镜像缓存引擎。"""
from __future__ import annotations

from array import array
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from dataclasses import dataclass
import json
import logging
import mmap
import os
from pathlib import Path
import re
import struct
import sys
import threading
from time import monotonic
from typing import Any

_LOGGER = logging.getLogger(__name__)
_SCHEMA_VERSION, _READ_CHUNK_BYTES, _X86_CHUNK_SIZE = 1, 4 * 1024 * 1024, 65_536
_NIBBLE_SCAN_CHUNK_BYTES, _NIBBLE_DENSE_HIT_FALLBACK = 1024 * 1024, 64
_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,4096}")
_X86_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})
_X86_1BYTE_IMM0_OPS = frozenset({
    0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
    0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B, 0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
    0x63, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0xD0, 0xD1, 0xD2, 0xD3,
})
_X86_2BYTE_IMM1_OPS = frozenset({0x70, 0xA4, 0xAC, 0xC2, 0xC4, 0xC5, 0xC6})
_X86_VEX_0F_IMM0_OPS = frozenset({*range(0x10, 0x18), *range(0x28, 0x30), *range(0x51, 0x70), 0x74, 0x75, 0x76, 0x7E, 0x7F, *range(0xD0, 0x100)})
_X86_2BYTE_IMM0_OPS = _X86_VEX_0F_IMM0_OPS | frozenset({*range(0x40, 0x50), *range(0x90, 0xA0), 0xA3, 0xA5, 0xAB, 0xAD, 0xAF, 0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1, 0xC7})

@dataclass(frozen=True, slots=True)
class MappedBlockMeta:
    start_text: str
    size: int
    file_offset: int
    space_name: str = ""

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
# Higher score = rarer / better mmap.find anchor byte.
_COMMON_BYTE_SCORES: dict[int, int] = {
    0x00: 1,
    0xFF: 2,
    0x90: 3, 0xCC: 3,
    0x20: 4,
    0x48: 5, 0x8B: 5, 0x89: 5, 0x0F: 5, 0xE8: 5,
    0x03: 8, 0x1F: 8, 0x24: 8, 0x41: 8, 0x49: 8, 0x53: 8, 0x54: 8, 0x55: 8, 0x56: 8, 0x57: 8,
    0x74: 8, 0x75: 8, 0x7B: 8, 0x83: 8, 0x91: 8, 0x94: 8, 0xA8: 8, 0xA9: 8, 0xB0: 8, 0xB4: 8,
    0xC3: 8, 0xD5: 8, 0xD6: 8, 0xE9: 8, 0xEB: 8, 0xEC: 8, 0xF8: 8, 0xF9: 8, 0xFD: 8,
}

def _byte_rarity_score(value: int) -> int:
    return _COMMON_BYTE_SCORES.get(value, 20)

def _parse_hex_pair(pair: str) -> tuple[int, int]:
    hi, lo = pair[0], pair[1]
    if hi == "?" and lo == "?":
        return 0, 0x00
    if hi == "?":
        if lo not in _HEX_DIGITS:
            raise ValueError("invalid_hex")
        return int(lo, 16), 0x0F
    if lo == "?":
        if hi not in _HEX_DIGITS:
            raise ValueError("invalid_hex")
        return int(hi, 16) << 4, 0xF0
    if hi not in _HEX_DIGITS or lo not in _HEX_DIGITS:
        raise ValueError("invalid_hex")
    return int(pair, 16), 0xFF

@dataclass(frozen=True, slots=True)
class BytePattern:
    length: int
    exact: bytes | None
    anchor: bytes
    anchor_offset: int
    checks: tuple[tuple[int, int], ...]
    mask_checks: tuple[tuple[int, int, int], ...] = ()
    nibble_pivot_offset: int = 0
    nibble_pivot_lut: bytes = b""
    nibble_regex: re.Pattern[bytes] | None = None


def _select_nibble_pivot(mask_checks: tuple[tuple[int, int, int], ...]) -> tuple[int, bytes]:
    best_off, best_msk, best_val, best_score = 0, 0xFF, 0, (-1, 0)
    for off, msk, val in mask_checks:
        avoids_zero = int((0x00 & msk) != val)
        avoids_ff = int((0xFF & msk) != val)
        score = (avoids_zero * 4 + avoids_ff * 2 + int(msk == 0xF0), -off)
        if score > best_score:
            best_score, best_off, best_msk, best_val = score, off, msk, val
    lut = bytes(1 if (b & best_msk) == best_val else 0 for b in range(256))
    return best_off, lut


def _regex_escape_byte(b: int) -> bytes:
    return f"\\x{b:02x}".encode("ascii")


def _compile_nibble_regex(mask_checks: tuple[tuple[int, int, int], ...]) -> re.Pattern[bytes]:
    first_off = mask_checks[0][0]
    last_off = mask_checks[-1][0]
    by_off = {off: (msk, val) for off, msk, val in mask_checks}
    parts: list[bytes] = []
    wild_run = 0
    for off in range(first_off, last_off + 1):
        entry = by_off.get(off)
        if entry is None:
            wild_run += 1
            continue
        if wild_run:
            parts.append(b"." if wild_run == 1 else f".{{{wild_run}}}".encode("ascii"))
            wild_run = 0
        msk, val = entry
        if msk == 0xF0:
            parts.append(b"[" + _regex_escape_byte(val) + b"-" + _regex_escape_byte(val | 0x0F) + b"]")
        else:
            matching = b"".join(_regex_escape_byte(b) for b in range(256) if (b & msk) == val)
            parts.append(b"[" + matching + b"]")
    return re.compile(b"".join(parts), re.DOTALL)


def compile_hex_pattern(hex_pattern: str) -> BytePattern:
    if "?" not in hex_pattern:
        if not (exact := bytes.fromhex(hex_pattern)) or len(exact) > 4096:
            raise ValueError("pattern_length")
        return BytePattern(len(exact), exact, exact, 0, ())
    tokens: list[tuple[int, int]] = []
    for chunk in hex_pattern.split():
        if len(chunk) % 2:
            raise ValueError("odd_hex")
        for i in range(0, len(chunk), 2):
            tokens.append(_parse_hex_pair(chunk[i : i + 2]))
    if not tokens or len(tokens) > 4096:
        raise ValueError("pattern_length")
    if all(mask == 0x00 for _, mask in tokens):
        raise ValueError("all_wildcards")
    best_key: tuple[int, int, int] = (-1, 0, 0)
    best_start, best_len = 0, 0
    run_start, run_score = -1, 0
    for idx, (val, mask) in enumerate(tokens):
        if mask == 0xFF:
            if run_start < 0:
                run_start, run_score = idx, 0
            run_score += _byte_rarity_score(val)
            run_len = idx - run_start + 1
            cand_key = (run_score, run_len, -run_start)
            if cand_key > best_key:
                best_key, best_start, best_len = cand_key, run_start, run_len
        else:
            run_start, run_score = -1, 0
    anchor = bytes(tokens[i][0] for i in range(best_start, best_start + best_len)) if best_len else b""
    checks = tuple(
        (i, val)
        for i, (val, mask) in enumerate(tokens)
        if mask == 0xFF and not (best_start <= i < best_start + best_len)
    )
    mask_checks = tuple((i, mask, val) for i, (val, mask) in enumerate(tokens) if 0x00 < mask < 0xFF)
    if not anchor and mask_checks:
        piv_off, piv_lut = _select_nibble_pivot(mask_checks)
        nib_rx = _compile_nibble_regex(mask_checks)
        return BytePattern(len(tokens), None, anchor, best_start, checks, mask_checks, piv_off, piv_lut, nib_rx)
    return BytePattern(len(tokens), None, anchor, best_start, checks, mask_checks)


_EXACT_FIND_CHUNK_BYTES = 2 * 1024 * 1024


def read_memory_bytes_java_safe(memory: Any, address: Any, length: int) -> bytes | None:
    """Read ``length`` bytes from Ghidra ``Memory.getBytes(addr, buf)``, using ``JArray(JByte)`` for JPype objects."""
    if memory is None or address is None or length < 0:
        return None
    if length == 0:
        return b""
    get_bytes = getattr(memory, "getBytes", None)
    if not callable(get_bytes):
        return None
    jpype_mod = sys.modules.get("jpype")
    use_jarray = False
    if jpype_mod is not None:
        try:
            use_jarray = bool(jpype_mod.isJVMStarted() and isinstance(memory, jpype_mod.JObject))
        except Exception:
            use_jarray = False
    if use_jarray:
        jbuf = jpype_mod.JArray(jpype_mod.JByte)(length)  # type: ignore[union-attr]
        rc = get_bytes(address, jbuf)
        if rc is not None and int(rc) != length:
            return None
        try:
            return memoryview(jbuf).tobytes()
        except TypeError:
            return bytes(int(b) & 0xFF for b in jbuf)
    buf = bytearray(length)
    rc = get_bytes(address, buf)
    if isinstance(rc, (bytes, bytearray, memoryview)):
        raw = bytes(rc)
        return raw if len(raw) == length else None
    if rc is not None and int(rc) != length:
        return None
    return bytes(buf)


def _iter_exact_matches(
    buf: bytes | mmap.mmap,
    needle: bytes,
    start: int,
    end: int,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> Iterator[int]:
    nlen = len(needle)
    if nlen == 0 or end - start < nlen:
        return
    cur = start
    chunk_step = max(_EXACT_FIND_CHUNK_BYTES, nlen)
    overlap = nlen - 1
    while cur < end:
        if (cancel_event is not None and cancel_event.is_set()) or (
            deadline is not None and monotonic() >= deadline
        ):
            return
        win_end = min(end, cur + chunk_step)
        pos = buf.find(needle, cur, win_end)
        while pos >= 0:
            yield pos
            cur = pos + 1
            if cur >= end:
                return
            if (cancel_event is not None and cancel_event.is_set()) or (
                deadline is not None and monotonic() >= deadline
            ):
                return
            if cur > win_end - nlen:
                break
            pos = buf.find(needle, cur, win_end)
        if win_end >= end:
            return
        cur = max(cur, win_end - overlap)


def iter_byte_pattern_matches(
    buf: bytes | mmap.mmap,
    compiled: BytePattern,
    start: int,
    end: int,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> Iterator[int]:
    if compiled.exact is not None:
        yield from _iter_exact_matches(
            buf, compiled.exact, start, end, cancel_event=cancel_event, deadline=deadline
        )
        return
    if end - start < compiled.length:
        return
    anchor, aoff, checks, mask_checks = (
        compiled.anchor,
        compiled.anchor_offset,
        compiled.checks,
        compiled.mask_checks,
    )
    if not anchor:
        if not mask_checks:
            return
        limit = end - compiled.length + 1
        piv_off, piv_lut = (
            (compiled.nibble_pivot_offset, compiled.nibble_pivot_lut)
            if compiled.nibble_pivot_lut
            else _select_nibble_pivot(mask_checks)
        )
        other_checks = tuple((off, msk, val) for off, msk, val in mask_checks if off != piv_off)
        rx = compiled.nibble_regex
        first_off = mask_checks[0][0]
        span_len = mask_checks[-1][0] - first_off + 1
        for cur in range(start, limit, _NIBBLE_SCAN_CHUNK_BYTES):
            if (cancel_event is not None and cancel_event.is_set()) or (
                deadline is not None and monotonic() >= deadline
            ):
                return
            chunk_limit = min(limit, cur + _NIBBLE_SCAN_CHUNK_BYTES)
            tr = buf[cur + piv_off : chunk_limit + piv_off].translate(piv_lut)
            idx = tr.find(1)
            false_hits = 0
            hit_checks = 0
            while idx >= 0:
                hit_checks += 1
                if (hit_checks & 0x3FF) == 0 and (
                    (cancel_event is not None and cancel_event.is_set())
                    or (deadline is not None and monotonic() >= deadline)
                ):
                    return
                base = cur + idx
                matched = True
                for off, msk, val in other_checks:
                    if (buf[base + off] & msk) != val:
                        matched = False
                        break
                if matched:
                    yield base
                    idx = tr.find(1, idx + 1)
                    continue
                false_hits += 1
                if false_hits > _NIBBLE_DENSE_HIT_FALLBACK and base + 1 < chunk_limit:
                    if rx is None:
                        rx = _compile_nibble_regex(mask_checks)
                    rx_pos = (base + 1) + first_off
                    rx_end = chunk_limit - 1 + first_off + span_len
                    while rx_pos + span_len <= rx_end:
                        m = rx.search(buf, rx_pos, rx_end)
                        if m is None:
                            break
                        hit_base = m.start() - first_off
                        yield hit_base
                        if (cancel_event is not None and cancel_event.is_set()) or (
                            deadline is not None and monotonic() >= deadline
                        ):
                            return
                        rx_pos = (hit_base + 1) + first_off
                    break
                idx = tr.find(1, idx + 1)
        return
    s, e = start + aoff, end - compiled.length + aoff + len(anchor)
    anchor_checks = 0
    if not mask_checks:
        while (apos := buf.find(anchor, s, e)) >= 0:
            anchor_checks += 1
            if (anchor_checks & 0x3FF) == 0 and (
                (cancel_event is not None and cancel_event.is_set())
                or (deadline is not None and monotonic() >= deadline)
            ):
                return
            base = apos - aoff
            if all(buf[base + off] == exp for off, exp in checks):
                yield base
            s = apos + 1
        return
    while (apos := buf.find(anchor, s, e)) >= 0:
        anchor_checks += 1
        if (anchor_checks & 0x3FF) == 0 and (
            (cancel_event is not None and cancel_event.is_set())
            or (deadline is not None and monotonic() >= deadline)
        ):
            return
        base = apos - aoff
        if all(buf[base + off] == exp for off, exp in checks) and all(
            (buf[base + off] & msk) == val for off, msk, val in mask_checks
        ):
            yield base
        s = apos + 1


def find_byte_pattern(
    buf: bytes | mmap.mmap,
    compiled: BytePattern,
    start: int,
    end: int,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> int:
    return next(
        iter_byte_pattern_matches(
            buf, compiled, start, end, cancel_event=cancel_event, deadline=deadline
        ),
        -1,
    )

class MemoryMirror:
    """单个程序的只读 mmap 内存镜像句柄（带读者租约引用计数）。"""
    def __init__(self, bin_path: Path, meta_path: Path, blocks: tuple[MappedBlockMeta, ...], total_bytes: int) -> None:
        self.bin_path, self.meta_path, self.blocks, self.total_bytes = bin_path, meta_path, blocks, total_bytes
        self._lock, self._file = threading.Lock(), bin_path.open("rb")
        try:
            self._mmap: mmap.mmap | None = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ) if total_bytes > 0 else None
        except BaseException:
            with suppress(Exception):
                self._file.close()
            raise
        self._closed, self._closing, self._active_readers = False, False, 0
    @property
    def mapping(self) -> mmap.mmap | None:
        with self._lock:
            return None if (self._closing or self._closed) else self._mmap
    def _finalize_close_locked(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._mmap is not None:
            with suppress(Exception):
                self._mmap.close()
            self._mmap = None
        with suppress(Exception):
            self._file.close()
    @contextmanager
    def lease(self) -> Iterator[mmap.mmap | None]:
        with self._lock:
            if self._closing or self._closed or self._mmap is None:
                mm, acquired = None, False
            else:
                self._active_readers += 1
                mm, acquired = self._mmap, True
        try:
            yield mm
        finally:
            if acquired:
                with self._lock:
                    self._active_readers -= 1
                    if self._closing and self._active_readers == 0:
                        self._finalize_close_locked()
    def read_bytes(self, address_text: str, length: int) -> tuple[str, bytes] | None:
        return read_bytes_from_mirror(self, address_text, length)
    def close(self) -> None:
        with self._lock:
            if not (self._closed or self._closing):
                self._closing = True
                if self._active_readers == 0:
                    self._finalize_close_locked()

def _meta_path_for(bin_path: Path) -> Path:
    return Path(str(bin_path).removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")


def _dirty_marker_path_for(bin_path: Path) -> Path:
    return Path(f"{bin_path}.dirty")


def mark_memory_mirror_dirty(bin_path: Path) -> None:
    marker = _dirty_marker_path_for(bin_path)
    marker.parent.mkdir(parents=True, exist_ok=True)
    with marker.open("wb") as fh:
        fh.write(b"1")
        fh.flush()
        with suppress(OSError):
            os.fsync(fh.fileno())


def clear_memory_mirror_dirty(bin_path: Path) -> None:
    with suppress(OSError):
        _dirty_marker_path_for(bin_path).unlink(missing_ok=True)

def _parse_address_with_space(text: str) -> tuple[str, int] | None:
    if not (cleaned := text.strip()):
        return None
    space = ""
    for sep in ("::", ":"):
        if sep in cleaned:
            space, _, cleaned = cleaned.rpartition(sep)
            break
    try:
        value = int(cleaned.strip(), 16)
    except ValueError:
        return None
    return (space.strip(), value) if value >= 0 else None

def _extract_space_name(blk_start: Any, start_text: str) -> str:
    if callable(get_space := getattr(blk_start, "getAddressSpace", None)):
        with suppress(Exception):
            if (space := get_space()) is not None and callable(gn := getattr(space, "getName", None)) and (name := str(gn()).strip()):
                return name
    return p[0] if (p := _parse_address_with_space(start_text)) is not None else ""

def _effective_space(blk: MappedBlockMeta) -> str:
    return blk.space_name or (p[0] if (p := _parse_address_with_space(blk.start_text)) is not None else "")
def _is_overlay_block(blk: MappedBlockMeta) -> bool:
    return "::" in blk.start_text or ("overlay" in _effective_space(blk).lower())
def _parse_hex_address(text: str) -> int | None:
    return None if (p := _parse_address_with_space(text)) is None else p[1]

def _format_hex_address(value: int, template: str) -> str:
    prefix, off_t = "", template
    for sep in ("::", ":"):
        if sep in template:
            space, _, off_t = template.rpartition(sep)
            prefix = f"{space}{sep}"
            break
    return f"{prefix}{value:0{max(len(off_t.removeprefix('0x').removeprefix('0X')), 1)}x}"

def _load_meta_blocks(bin_path: Path, expected_blocks: list[tuple[str, int]] | None = None, expected_spaces: list[str] | None = None) -> tuple[tuple[MappedBlockMeta, ...], int] | None:
    meta_path = _meta_path_for(bin_path)
    if _dirty_marker_path_for(bin_path).exists() or not bin_path.is_file() or not meta_path.is_file():
        return None
    try:
        payload = json.loads(meta_path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != _SCHEMA_VERSION:
            return None
        raw_blocks = payload.get("blocks", [])
        if expected_blocks is not None and len(raw_blocks) != len(expected_blocks):
            return None
        spaces = expected_spaces if (expected_blocks is not None and expected_spaces is not None and len(expected_spaces) == len(expected_blocks)) else [""] * len(raw_blocks)
        parsed: list[MappedBlockMeta] = []
        for idx, item in enumerate(raw_blocks):
            raw_start, raw_size, raw_space, exp_space = str(item["start"]), int(item["size"]), str(item.get("space_name", "") or ""), spaces[idx]
            if expected_blocks is not None and ((raw_start, raw_size) != expected_blocks[idx] or (raw_space and exp_space and raw_space != exp_space)):
                return None
            p = _parse_address_with_space(raw_start)
            parsed.append(MappedBlockMeta(raw_start, raw_size, int(item["file_offset"]), raw_space or exp_space or (p[0] if p else "")))
        total_bytes = int(payload["total_bytes"])
        return (tuple(parsed), total_bytes) if bin_path.stat().st_size == total_bytes else None
    except Exception:
        return None

def build_or_open_memory_mirror(
    bin_path: Path,
    api: Any,
    blocks: list[Any],
    unsigned_bytes_fn: Any,
    *,
    disk_budget: Any | None = None,
    protected_paths: Any | None = None,
) -> MemoryMirror:
    expected = [(str(b.getStart()), int(b.getSize())) for b in blocks]
    expected_spaces = [_extract_space_name(b.getStart(), st) for b, (st, _) in zip(blocks, expected, strict=True)]
    meta_path = _meta_path_for(bin_path)
    if (existing := _load_meta_blocks(bin_path, expected, expected_spaces)) is not None:
        if disk_budget is not None:
            disk_budget.touch(bin_path)
        return MemoryMirror(bin_path, meta_path, existing[0], existing[1])
    t0, suffix = monotonic(), f".tmp.{os.getpid()}.{threading.get_ident()}"
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_bin, tmp_meta = bin_path.with_name(bin_path.name + suffix), meta_path.with_name(meta_path.name + suffix)
    meta_records, parsed_blocks, file_offset = [], [], 0
    try:
        with tmp_bin.open("wb") as handle:
            for blk, (start_text, blk_size), space_name in zip(blocks, expected, expected_spaces, strict=True):
                blk_start = blk.getStart()
                meta_records.append({"start": start_text, "size": blk_size, "file_offset": file_offset, **({"space_name": space_name} if space_name else {})})
                parsed_blocks.append(MappedBlockMeta(start_text, blk_size, file_offset, space_name))
                for pos in range(0, blk_size, _READ_CHUNK_BYTES):
                    step = min(_READ_CHUNK_BYTES, blk_size - pos)
                    if len(chunk := unsigned_bytes_fn(api.getBytes(blk_start.add(pos), step))) != step:
                        raise OSError(f"Short read while materializing memory mirror block {start_text} at +{pos}: expected {step} bytes, got {len(chunk)}")
                    handle.write(chunk)
                file_offset += blk_size
            handle.flush()
        if tmp_bin.stat().st_size != file_offset:
            raise OSError(f"Materialized memory mirror size mismatch: expected {file_offset}, got {tmp_bin.stat().st_size}")
        with tmp_meta.open("w", encoding="utf-8") as mf:
            mf.write(json.dumps({"schema_version": _SCHEMA_VERSION, "total_bytes": file_offset, "blocks": meta_records}, separators=(",", ":")))
            mf.flush()
        os.replace(tmp_bin, bin_path)
        try:
            os.replace(tmp_meta, meta_path)
        except BaseException:
            with suppress(OSError):
                meta_path.unlink(missing_ok=True)
            raise
        clear_memory_mirror_dirty(bin_path)
        if disk_budget is not None:
            disk_budget.touch(bin_path)
            extra = protected_paths() if callable(protected_paths) else (protected_paths or ())
            disk_budget.enforce(protected=(bin_path, *extra))
        _LOGGER.info("构建持久化 mmap 内存镜像完成：%s (%.1f MB, %.2fs)", bin_path.name, file_offset / (1024 * 1024), monotonic() - t0)
        return MemoryMirror(bin_path, meta_path, tuple(parsed_blocks), file_offset)
    finally:
        for leftover in (tmp_bin, tmp_meta):
            if leftover.exists():
                with suppress(OSError):
                    leftover.unlink()

def patch_memory_mirror(bin_path: Path, block_start_text: str, offset_in_block: int, data: bytes) -> bool:
    meta_path = _meta_path_for(bin_path)
    if not bin_path.is_file() or not meta_path.is_file():
        return False
    try:
        for item in json.loads(meta_path.read_text(encoding="utf-8")).get("blocks", []):
            if item.get("start") == block_start_text:
                if offset_in_block < 0 or offset_in_block + len(data) > int(item["size"]):
                    return False
                fd = os.open(bin_path, os.O_RDWR)
                try:
                    return os.pwrite(fd, data, int(item["file_offset"]) + offset_in_block) == len(data)
                finally:
                    os.close(fd)
    except Exception:
        _LOGGER.warning("原地更新 mmap 内存镜像失败，将退回重建", exc_info=True)
    return False

def remove_memory_mirror_files(bin_path: Path) -> None:
    for candidate in (bin_path, _meta_path_for(bin_path), _dirty_marker_path_for(bin_path)):
        with suppress(OSError):
            candidate.unlink(missing_ok=True)

def open_existing_memory_mirror(bin_path: Path, *, disk_budget: Any | None = None) -> MemoryMirror | None:
    if (loaded := _load_meta_blocks(bin_path)) is None:
        return None
    if disk_budget is not None:
        disk_budget.touch(bin_path)
    return MemoryMirror(bin_path, _meta_path_for(bin_path), loaded[0], loaded[1])

def _lease_mapping(mirror: Any) -> AbstractContextManager[mmap.mmap | None]:
    return lease_fn() if callable(lease_fn := getattr(mirror, "lease", None)) else nullcontext(getattr(mirror, "mapping", None))

def read_bytes_from_mirror(mirror: MemoryMirror, address_text: str, length: int) -> tuple[str, bytes] | None:
    if length < 0:
        return None
    with _lease_mapping(mirror) as mm:
        if mm is None or (parsed := _parse_address_with_space(address_text)) is None:
            return None
        query_space, target = parsed
        candidates = []
        for blk in mirror.blocks:
            if (s_val := _parse_hex_address(blk.start_text)) is None or not (s_val <= target < s_val + blk.size):
                continue
            eff = _effective_space(blk)
            if query_space:
                if eff == query_space:
                    candidates.append((0, blk, s_val))
            else:
                prio = 2 if _is_overlay_block(blk) else (0 if (not eff or eff.lower() in {"ram", "default", "mem", "flat"} or ":" not in blk.start_text) else 1)
                candidates.append((prio, blk, s_val))
        if not candidates:
            return None
        _, blk, start_val = min(candidates, key=lambda it: it[0])
        if (offset := target - start_val) + length > blk.size:
            return None
        fp = blk.file_offset + offset
        return _format_hex_address(target, blk.start_text), mm[fp : fp + length]

def search_bytes_in_mirror(
    mirror: MemoryMirror,
    pattern: bytes | BytePattern,
    *,
    start_address: str | None,
    max_results: int,
    scan_limit: int,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> dict[str, object] | None:
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        exact_pat, compiled_pat, pat_len = (pattern, None, len(pattern)) if isinstance(pattern, bytes) else (pattern.exact, pattern, pattern.length)
        start_space, start_val = "", None
        if start_address is not None:
            if (parsed_start := _parse_address_with_space(start_address)) is None:
                return None
            start_space, start_val = parsed_start
        parsed_blocks: list[tuple[int, int, MappedBlockMeta]] = []
        for blk in mirror.blocks:
            if (s_val := _parse_hex_address(blk.start_text)) is None:
                return None
            parsed_blocks.append((s_val, s_val + blk.size - 1, blk))
        results, scanned, total_bytes = [], 0, mirror.total_bytes
        def _res(sc: int, trunc: bool, reason: str | None, nxt: str | None) -> dict[str, object]:
            return {"matches": results, "bytes_scanned": sc, "truncated": trunc, "truncated_reason": reason, "scan_limit_bytes": scan_limit, "total_bytes": total_bytes, "next_address": nxt}
        start_idx, first_offset = 0, 0
        if start_address is not None:
            assert start_val is not None
            matched_idx: int | None = None
            for idx, (blk_start, blk_end, meta) in enumerate(parsed_blocks):
                if start_space and _effective_space(meta) != start_space:
                    continue
                if start_val <= blk_end:
                    matched_idx = idx
                    first_offset = max(0, start_val - blk_start)
                    break
            if matched_idx is None:
                return _res(0, False, None, None)
            start_idx = matched_idx
        for idx in range(start_idx, len(parsed_blocks)):
            blk_start, blk_end, meta = parsed_blocks[idx]
            size = meta.size
            offset = first_offset if idx == start_idx else 0
            if (cancel_event is not None and cancel_event.is_set()) or (
                deadline is not None and monotonic() >= deadline
            ):
                return _res(scanned, True, "scan_limit", _format_hex_address(blk_start + offset, meta.start_text))
            if (rem := scan_limit - scanned) <= 0:
                return _res(scanned, True, "scan_limit", _format_hex_address(blk_start + offset, meta.start_text))
            win_len, base_off, cursor = min(size - offset, rem), meta.file_offset, offset
            win_end = offset + win_len
            match_iter = (
                _iter_exact_matches(
                    mm,
                    exact_pat,
                    base_off + cursor,
                    base_off + win_end,
                    cancel_event=cancel_event,
                    deadline=deadline,
                )
                if exact_pat is not None
                else iter_byte_pattern_matches(
                    mm,
                    compiled_pat,  # type: ignore[arg-type]
                    base_off + cursor,
                    base_off + win_end,
                    cancel_event=cancel_event,
                    deadline=deadline,
                )
            )
            for found_file in match_iter:
                found = found_file - base_off
                results.append(_format_hex_address(blk_start + found, meta.start_text))
                if len(results) >= max_results:
                    nxt = _format_hex_address(blk_start + found + 1, meta.start_text) if found + 1 < size else (parsed_blocks[idx + 1][2].start_text if idx + 1 < len(parsed_blocks) else None)
                    return _res(scanned + min(win_len, max(0, found + 1 - offset)), nxt is not None, "max_results" if nxt is not None else None, nxt)
                cursor = found + 1
            if (cancel_event is not None and cancel_event.is_set()) or (
                deadline is not None and monotonic() >= deadline
            ):
                return _res(scanned + (cursor - offset), True, "scan_limit", _format_hex_address(blk_start + cursor, meta.start_text))
            scanned += win_len
            if win_end < size:
                # When win_len < pat_len (e.g. leftover scan_limit budget entering a new block),
                # offset itself could not hold a pat_len match and must NOT be skipped via offset + 1.
                resume_off = max(offset, win_end - max(0, pat_len - 1)) if win_end > offset else win_end
                return _res(scanned, True, "scan_limit", _format_hex_address(blk_start + resume_off, meta.start_text))
            if scanned >= scan_limit and idx + 1 < len(parsed_blocks):
                return _res(scanned, True, "scan_limit", parsed_blocks[idx + 1][2].start_text)
        return _res(scanned, False, None, None)

def search_strings_in_mirror(
    mirror: MemoryMirror, *, contains: str | None = None, match_mode: str = "contains",
    case_sensitive: bool = True, matcher: Any | None = None, offset: int = 0, limit: int = 100,
) -> list[dict[str, object]]:
    if limit <= 0:
        return []
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return []
        blocks, results, seen, target = [b for b in mirror.blocks if b.size > 0], [], 0, offset + limit
        def _record(addr_val: int, tmpl: str, length: int, text: str) -> bool:
            nonlocal seen
            if seen >= offset:
                results.append({"address": _format_hex_address(addr_val, tmpl), "length": length, "data_type": "string", "value": text, "source": "mmap_during_analysis"})
                if len(results) >= limit:
                    return True
            seen += 1
            return False
        if isinstance(contains, str) and contains and case_sensitive and match_mode in {"contains", "exact", "prefix", "suffix"} and contains.isascii():
            needle, nlen = contains.encode("ascii"), len(contains)
            for meta in blocks:
                if (blk_start := _parse_hex_address(meta.start_text)) is None:
                    continue
                base, end = meta.file_offset, meta.file_offset + meta.size
                pos = mm.find(needle, base, end)
                while pos != -1:
                    s, lim_l = pos, max(base, pos - 4096)
                    while s > lim_l and 0x20 <= mm[s - 1] <= 0x7E:
                        s -= 1
                    e, lim_r = pos + nlen, min(end, s + 4096)
                    while e < lim_r and 0x20 <= mm[e] <= 0x7E:
                        e += 1
                    if e - s >= 4:
                        text = mm[s:e].decode("ascii")
                        if (matcher is None or matcher(text)) and _record(blk_start + (s - base), meta.start_text, e - s, text):
                            return results
                    pos = mm.find(needle, e, end)
            return results
        chunk = 16 * 1024 * 1024
        for meta in blocks:
            if (blk_start := _parse_hex_address(meta.start_text)) is None:
                continue
            base, end = meta.file_offset, meta.file_offset + meta.size
            for cur in range(base, end, chunk):
                for m in _PRINTABLE_ASCII_RE.finditer(mm[cur : min(end, cur + chunk)]):
                    text = m.group().decode("ascii")
                    if (matcher is None or matcher(text)) and (_record(blk_start + (cur - base) + m.start(), meta.start_text, m.end() - m.start(), text) or seen >= target):
                        return results
        return results

def _resolve_contiguous_segments(mirror: MemoryMirror, scan_start: int, end_exclusive: int, *, extra_tail: int = 0) -> list[tuple[int, int, int, int, str]] | None:
    has_non_ov = any(not _is_overlay_block(b) and b.size > 0 for b in mirror.blocks)
    parsed = sorted(((s, s + b.size, b) for b in mirror.blocks if b.size > 0 and not (has_non_ov and _is_overlay_block(b)) and (s := _parse_hex_address(b.start_text)) is not None), key=lambda it: it[0])
    if not parsed:
        return None
    cur, segments = scan_start, []
    for b_start, b_end, blk in parsed:
        if b_end <= cur:
            continue
        if b_start > cur:
            return None
        seg_end = min(b_end, end_exclusive)
        fs, fe = blk.file_offset + (cur - b_start), blk.file_offset + (seg_end - b_start)
        segments.append((cur, fs, fe, min(blk.file_offset + blk.size, fe + extra_tail), blk.start_text))
        if (cur := seg_end) >= end_exclusive:
            break
    return segments if (cur >= end_exclusive and segments) else None

def _inferred_ref(from_addr: str, to_addr: str, ref_type: str, source: str) -> dict[str, object]:
    return {"from": from_addr, "to": to_addr, "type": ref_type, "operand_index": -1, "primary": False, "direction": "to", "provenance": source, "source": source, "confidence": "inferred"}

def scan_arm64_adrp_refs(mirror: MemoryMirror, target_addr: int, scan_start: int, scan_end: int, *, limit: int = 100) -> list[dict[str, object]] | None:
    with _lease_mapping(mirror) as mm:
        if mm is None or scan_start < 0 or scan_end < scan_start or (scan_start & 3) or (scan_end & 3):
            return None
        if (segments := _resolve_contiguous_segments(mirror, scan_start, scan_end + 4)) is None:
            return None
        if limit <= 0:
            return []
        addr_tmpl, matches, adrp_regs, idx, is_le = segments[0][4], [], {}, 0, sys.byteorder == "little"
        target_text = _format_hex_address(target_addr, addr_tmpl)
        for seg_pc_start, file_start, file_end, _, _ in segments:
            if pad := (-seg_pc_start) & 3:
                seg_pc_start, file_start = seg_pc_start + pad, file_start + pad
            if (seg_len := file_end - file_start) < 4:
                continue
            aligned_end, mv, words_mv = file_start + (seg_len - (seg_len % 4)), None, None
            try:
                if is_le:
                    mv = memoryview(mm)[file_start:aligned_end]
                    words_mv = mv.cast("I")
                    words_seq: Any = words_mv
                else:
                    buf = array("I")
                    buf.frombytes(mm[file_start:aligned_end])
                    buf.byteswap()
                    words_seq = buf
                pc = seg_pc_start
                for word in words_seq:
                    hit, op_adr = False, word & 0x9F000000
                    if op_adr in (0x90000000, 0x10000000):
                        rd, imm21 = word & 0x1F, (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
                        imm21 -= 0x200000 if (imm21 & 0x100000) else 0
                        if op_adr == 0x90000000:
                            if rd != 31:
                                adrp_regs[rd] = ((pc & ~0xFFF) + (imm21 << 12), idx)
                        else:
                            adrp_regs.pop(rd, None)
                            hit = pc + imm21 == target_addr
                    elif adrp_regs:
                        is_add = (word & 0xFF800000) == 0x91000000
                        if is_add or (word & 0x3B000000) == 0x39000000:
                            rn = (word >> 5) & 0x1F
                            if (entry := adrp_regs.get(rn)) is not None:
                                if idx - entry[1] <= 16:
                                    scale = (12 if (word & 0x00400000) else 0) if is_add else (4 if (((word >> 26) & 1) and ((word >> 22) & 3) >= 2) else ((word >> 30) & 3))
                                    hit = entry[0] + (((word >> 10) & 0xFFF) << scale) == target_addr
                                else:
                                    del adrp_regs[rn]
                            if is_add or (((word >> 26) & 1) == 0 and ((word >> 22) & 3) != 0):
                                adrp_regs.pop(word & 0x1F, None)
                        elif (word & 0xFC000000) == 0x14000000 or (word & 0xFFFFFC1F) in (0xD61F0000, 0xD65F0000) or (word & 0xFFFFFBFF) == 0xD65F0BFF:
                            adrp_regs.clear()
                    if hit:
                        matches.append(_inferred_ref(_format_hex_address(pc, addr_tmpl), target_text, "DATA", "mmap_arm64_scan"))
                        if len(matches) >= limit:
                            return matches
                    pc, idx = pc + 4, idx + 1
            finally:
                if words_mv is not None:
                    words_mv.release()
                if mv is not None:
                    mv.release()
        return matches

def _walk_x86_prefixes(buf: bytes | memoryview, op_start: int) -> tuple[int, bool, bool]:
    pos, rex_w, has_66, legacy = op_start, False, False, 0
    if pos > 0 and 0x40 <= buf[pos - 1] <= 0x4F:
        rex_w, pos = bool(buf[pos - 1] & 0x08), pos - 1
    while pos > 0 and legacy < 4 and buf[pos - 1] in _X86_LEGACY_PREFIXES:
        has_66, pos, legacy = has_66 | (buf[pos - 1] == 0x66), pos - 1, legacy + 1
    return pos, has_66, rex_w

def _decode_x86_64_ref_start(buf: bytes | memoryview, disp_pos: int, needed_imm: int) -> tuple[int, str] | None:
    if disp_pos < 1:
        return None
    prev, m_pos = buf[disp_pos - 1], disp_pos - 1
    if needed_imm == 0:
        if prev in (0xE8, 0xE9):
            return m_pos, "UNCONDITIONAL_CALL" if prev == 0xE8 else "UNCONDITIONAL_JUMP"
        if disp_pos >= 2 and buf[disp_pos - 2] == 0x0F and 0x80 <= prev <= 0x8F:
            return disp_pos - 2, "CONDITIONAL_JUMP"
    if (prev & 0xC7) != 0x05:
        return None
    reg = (prev >> 3) & 0x07
    if m_pos >= 3 and buf[m_pos - 3] == 0x0F and ((buf[m_pos - 2] == 0x3A and needed_imm == 1) or (buf[m_pos - 2] == 0x38 and needed_imm == 0)):
        return _walk_x86_prefixes(buf, m_pos - 3)[0], "DATA"
    if m_pos >= 4 and buf[m_pos - 4] == 0xC4:
        mmmmm, op = buf[m_pos - 3] & 0x1F, buf[m_pos - 1]
        if (mmmmm == 3 and needed_imm == 1) or (mmmmm == 2 and needed_imm == 0) or (mmmmm == 1 and ((op in _X86_2BYTE_IMM1_OPS and needed_imm == 1) or (op in _X86_VEX_0F_IMM0_OPS and needed_imm == 0))):
            return m_pos - 4, "DATA"
    if m_pos >= 3 and buf[m_pos - 3] == 0xC5 and ((buf[m_pos - 1] in _X86_2BYTE_IMM1_OPS and needed_imm == 1) or (buf[m_pos - 1] in _X86_VEX_0F_IMM0_OPS and needed_imm == 0)):
        return m_pos - 3, "DATA"
    if m_pos >= 2 and buf[m_pos - 2] == 0x0F:
        op2 = buf[m_pos - 1]
        if (op2 == 0xBA and reg >= 4 and needed_imm == 1) or (op2 in _X86_2BYTE_IMM1_OPS and needed_imm == 1) or (op2 in _X86_2BYTE_IMM0_OPS and needed_imm == 0):
            return _walk_x86_prefixes(buf, m_pos - 2)[0], "DATA"
    if m_pos >= 1:
        op = buf[m_pos - 1]
        ins_start, has_66, rex_w = _walk_x86_prefixes(buf, m_pos - 1)
        if needed_imm == 0:
            if op == 0xFF:
                return (ins_start, "COMPUTED_CALL") if reg in (2, 3) else ((ins_start, "COMPUTED_JUMP") if reg in (4, 5) else ((ins_start, "DATA") if reg in (0, 1, 6) else None))
            if op in _X86_1BYTE_IMM0_OPS or (op in (0xF6, 0xF7) and reg >= 2) or (op == 0xFE and reg in (0, 1)) or (op == 0x8F and reg == 0):
                return ins_start, "DATA"
        elif needed_imm == 1 and (op in (0x80, 0x83, 0xC0, 0xC1, 0x6B) or (op == 0xC6 and reg == 0) or (op == 0xF6 and reg in (0, 1))):
            return ins_start, "DATA"
        elif needed_imm in (2, 4) and needed_imm == (2 if (has_66 and not rex_w) else 4) and (op in (0x81, 0x69) or (op == 0xC7 and reg == 0) or (op == 0xF7 and reg in (0, 1))):
            return ins_start, "DATA"
    return None

def scan_x86_64_rip_refs(mirror: MemoryMirror, target_addr: int, scan_start: int, scan_end: int, *, limit: int = 100) -> list[dict[str, object]] | None:
    with _lease_mapping(mirror) as mm:
        if mm is None or scan_start < 0 or scan_end < scan_start:
            return None
        if limit <= 0 or target_addr < scan_start - 0x80000000 or target_addr > scan_end + 0x80000000 + 16:
            return []
        if (segments := _resolve_contiguous_segments(mirror, scan_start, scan_end + 1, extra_tail=15)) is None:
            return None
        addr_tmpl, matches, seen = segments[0][4], [], set()
        target_text = _format_hex_address(target_addr, addr_tmpl)
        for seg_pc_start, file_start, file_end, read_end, _ in segments:
            if (buf_len := len(buf := mm[file_start:read_end])) < 5:
                continue
            max_disp = min(buf_len - 4, (file_end - file_start) + 11)
            for chunk_lo in range(1, max_disp + 1, _X86_CHUNK_SIZE):
                chunk_hi = min(chunk_lo + _X86_CHUNK_SIZE, max_disp + 1)
                d_min, d_max = max(target_addr - (seg_pc_start + chunk_hi + 7), -0x80000000), min(target_addr - (seg_pc_start + chunk_lo + 4), 0x7FFFFFFF)
                if d_min > d_max:
                    continue
                cands: list[int] = []
                for hi16 in range(d_min >> 16, (d_max >> 16) + 1):
                    needle, pos = struct.pack("<H", hi16 & 0xFFFF), chunk_lo + 2
                    while (found := buf.find(needle, pos, chunk_hi + 3)) >= 0:
                        cands.append(found - 2)
                        pos = found + 1
                for d in sorted(cands):
                    needed = target_addr - struct.unpack_from("<i", buf, d)[0] - (seg_pc_start + d + 4)
                    if needed in (0, 1, 2, 4) and d + 4 + needed <= buf_len and (dec := _decode_x86_64_ref_start(buf, d, needed)) is not None and scan_start <= (ins_pc := seg_pc_start + dec[0]) <= scan_end and ins_pc not in seen:
                        seen.add(ins_pc)
                        matches.append(_inferred_ref(_format_hex_address(ins_pc, addr_tmpl), target_text, dec[1], "mmap_x86_64_scan"))
                        if len(matches) >= limit:
                            return matches
        return matches

def scan_x86_32_abs_refs(mirror: MemoryMirror, target_addr: int, scan_start: int, scan_end: int, *, limit: int = 100) -> list[dict[str, object]] | None:
    with _lease_mapping(mirror) as mm:
        if mm is None or scan_start < 0 or scan_end < scan_start:
            return None
        if limit <= 0 or target_addr < 0 or target_addr > 0xFFFFFFFF:
            return []
        if (segments := _resolve_contiguous_segments(mirror, scan_start, scan_end + 1, extra_tail=3)) is None:
            return None
        addr_tmpl, needle, matches = segments[0][4], struct.pack("<I", target_addr), []
        target_text = _format_hex_address(target_addr, addr_tmpl)
        for seg_pc_start, file_start, file_end, read_end, _ in segments:
            cursor = file_start
            while (found := mm.find(needle, cursor, read_end)) >= 0 and found < file_end:
                matches.append(_inferred_ref(_format_hex_address(seg_pc_start + (found - file_start), addr_tmpl), target_text, "DATA", "mmap_x86_32_scan"))
                if len(matches) >= limit:
                    return matches
                cursor = found + 1
        return matches
