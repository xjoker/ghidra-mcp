"""Zero-decompilation global OLLVM obfuscation radar for ARM64 and ARM32/Thumb binaries."""

from __future__ import annotations

import bisect
from collections.abc import Iterable, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import inspect
import logging
import mmap
import struct
import sys
from typing import Any

from .memory_cache import MappedBlockMeta, MemoryMirror, _is_overlay_block, _parse_hex_address
from .seed_catalog import SeedCatalog
from .xref_cache import ADDR_MASK, KIND_DATA, KIND_READ, KIND_WRITE, XrefCache

_LOGGER = logging.getLogger(__name__)

# ARM64 instruction bitmasks & bases
_B_IMM_MASK, _B_IMM_BASE, _BL_IMM_BASE = 0xFC000000, 0x14000000, 0x94000000
_BLR_MASK, _BLR_BASE, _BR_MASK, _BR_BASE = 0xFFFFFC1F, 0xD63F0000, 0xFFFFFC1F, 0xD61F0000
_BRAA_MASK, _BRAA_BASE, _BCOND_MASK, _BCOND_BASE = 0xFEFFF800, 0xD61F0800, 0xFF000010, 0x54000000
_CBZ_MASK, _CBZ_BASE = 0x7E000000, 0x34000000
_TBZ_MASK, _TBZ_BASE, _TBZ_BIT0_MASK = 0x7E000000, 0x36000000, 0xFEF80000
_CSEL_MASK, _CSEL_BASE = 0x3FE00800, 0x1A800000
_MOV_WIDE_MASK, _MOVN_BASE, _MOVZ_BASE, _MOVK_BASE = 0x7F800000, 0x12800000, 0x52800000, 0x72800000
_CMP_IMM_MASK, _CMP_IMM_BASE, _CMN_IMM_BASE = 0x7F80001F, 0x7100001F, 0x3100001F
_CMP_REG_MASK, _CMP_REG_BASE, _CMN_REG_BASE = 0x7F20001F, 0x6B00001F, 0x2B00001F
_CMP_EXT_MASK, _CMP_EXT_BASE, _CMN_EXT_BASE = 0x7FE0001F, 0x6B20001F, 0x2B20001F
_SUB_IMM_UNSHIFTED_MASK, _SUB_IMM_UNSHIFTED_BASE = 0x5FC00000, 0x51000000
_MUL_MASK, _MUL_BASE, _AND_IMM1_MASK, _AND_IMM1_BASE = 0x7FE0FC00, 0x1B007C00, 0x1FBFFC00, 0x12000000
_LOGICAL_REG_MASK, _LOGICAL_REG_BASE = 0x1F000000, 0x0A000000
_MOV_REG_MASK, _MOV_REG_BASE = 0x7FE0FFE0, 0x2A0003E0
_LOGICAL_IMM_MASK, _LOGICAL_IMM_BASE = 0x1F800000, 0x12000000
_MOV_IMM_MASK, _MOV_IMM_BASE = 0x7F8003E0, 0x320003E0
_ADDSUB_REG_MASK, _ADDSUB_REG_BASE = 0x1F200000, 0x0B000000
_ADDSUB_EXT_MASK, _ADDSUB_EXT_BASE = 0x1FE00000, 0x0B200000
_ADDSUB_IMM_MASK, _ADDSUB_IMM_BASE = 0x1F800000, 0x11000000

_HEAVY_HITTER_K, _MOV_PAIR_WINDOW, _OPAQUE_WINDOW, _TAG_THRESHOLD = 16, 8, 8, 50
_DEFAULT_MAX_UNBOUNDED_SPAN, _DEFAULT_MAX_FUNC_BYTES = 1024 * 1024, 2 * 1024 * 1024
_BSS_NAME_TOKENS = (".bss", "__bss", ".sbss", ".tbss", "__common", "bss")
_ZERO_DATA_NAME_TOKENS = (".data", "__data")
_BCF_BSS_PTS, _BCF_OPAQUE_PTS = (0, 55, 70, 80), (0, 40, 60, 75, 85)
_FINDING_TOP_FIELDS = ("size", "name", "insn_count", "cff_score", "bcf_score", "mba_score", "overall_score")
_FINDING_METRIC_FIELDS = (
    "backedge_count", "top1_backedge_count", "csel_count", "state_const_count", "cmp_bcond_count",
    "opaque_predicate_count", "bitwise_count", "arith_count", "mem_op_count", "call_count",
    "indirect_branch_count",
)
_GUARD_FIELDS = (
    "should_shield", "severity", "recommended_action", "reason",
    "function_name", "function_size", "cff_score", "bcf_score", "mba_score",
)


class _UnverifiedGuardInt(int):
    """Address int whose reader widths could not all be proved from a code-mapped MemoryMirror."""

    proved_zero_write: bool = False


class _ProvedGuardInt(int):
    """Address int whose zero-write invariant was proved across all readers with bounded width."""

    proved_zero_write: bool = True
    proved_max_width: int

    def __new__(cls, value: int, proved_max_width: int) -> _ProvedGuardInt:
        obj = super().__new__(cls, value)
        obj.proved_max_width = int(proved_max_width)
        return obj


@dataclass(frozen=True, slots=True)
class BssGuardCandidate:
    """Zero-write ``.bss`` / zero-initialized global guard referenced as a BCF predicate."""

    address: int
    block_name: str
    read_count: int
    write_count: int = 0
    reader_functions: tuple[int, ...] = ()
    sample_readers: tuple[int, ...] = ()
    proved_zero_write: bool = True

    def _typed_address(self) -> int:
        if not self.proved_zero_write:
            return self.address if isinstance(self.address, _UnverifiedGuardInt) else _UnverifiedGuardInt(int(self.address))
        if isinstance(self.address, _ProvedGuardInt):
            return self.address
        return _ProvedGuardInt(int(self.address), 4)

    def to_dict(self) -> dict[str, Any]:
        typed_addr = self._typed_address()
        max_w = getattr(typed_addr, "proved_max_width", None)
        return {
            "address": f"0x{int(self.address):x}", "address_int": typed_addr,
            "block_name": self.block_name, "read_count": self.read_count, "write_count": self.write_count,
            "proved_zero_write": bool(self.proved_zero_write),
            "proved_max_width": (
                int(max_w)
                if (self.proved_zero_write and isinstance(max_w, int) and not isinstance(max_w, bool) and max_w > 0)
                else None
            ),
            "reader_function_count": len(self.reader_functions),
            "reader_functions": [f"0x{a:x}" for a in self.reader_functions],
            "sample_readers": [f"0x{a:x}" for a in self.sample_readers],
        }


@dataclass(frozen=True, slots=True)
class BssGuardReport:
    """Global zero-write ``.bss`` BCF guard scan result."""

    guards: tuple[BssGuardCandidate, ...]
    func_to_guards: dict[int, tuple[int, ...]]
    bss_ranges: tuple[tuple[int, int, str], ...]
    scanned_targets: int

    @property
    def proved_guards(self) -> tuple[BssGuardCandidate, ...]:
        return tuple(g for g in self.guards if g.proved_zero_write)

    def to_dict(self) -> dict[str, Any]:
        return {
            "guards": [g.to_dict() for g in self.guards],
            "func_to_guards": {f"0x{fn:x}": [f"0x{g:x}" for g in addrs] for fn, addrs in sorted(self.func_to_guards.items())},
            "bss_ranges": [{"start": f"0x{s:x}", "end": f"0x{e:x}", "name": n} for s, e, n in self.bss_ranges],
            "scanned_targets": self.scanned_targets,
        }


@dataclass(frozen=True, slots=True)
class OllvmFunctionFinding:
    """Per-function ARM64/ARM32/Thumb OLLVM obfuscation finding (zero decompilation)."""

    address: int
    end_address: int
    size: int
    name: str
    insn_count: int
    cff_score: int
    bcf_score: int
    mba_score: int
    overall_score: int
    tags: tuple[str, ...]
    backedge_count: int
    top1_backedge_count: int
    top1_backedge_ratio: float
    dispatcher_candidates: tuple[int, ...]
    csel_count: int
    state_const_count: int
    cmp_bcond_count: int
    bss_guard_addrs: tuple[int, ...]
    opaque_predicate_count: int
    bitwise_count: int
    arith_count: int
    mem_op_count: int
    call_count: int
    mba_density: float
    indirect_branch_count: int = 0
    span_bytes: int | None = None
    range_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        metrics = {k: getattr(self, k) for k in _FINDING_METRIC_FIELDS}
        metrics["top1_backedge_ratio"] = round(self.top1_backedge_ratio, 4)
        metrics["dispatcher_candidates"] = [f"0x{a:x}" for a in self.dispatcher_candidates]
        metrics["bss_guard_addrs"] = [f"0x{a:x}" for a in self.bss_guard_addrs]
        metrics["mba_density"] = round(self.mba_density, 4)
        span = self.span_bytes if self.span_bytes is not None else self.size
        return {
            "address": f"0x{self.address:x}", "end_address": f"0x{self.end_address:x}",
            "address_int": self.address, **{k: getattr(self, k) for k in _FINDING_TOP_FIELDS},
            "span_bytes": span, "range_count": self.range_count,
            "tags": list(self.tags), "metrics": metrics,
        }


@dataclass(frozen=True, slots=True)
class OllvmDecompileGuard:
    """Decompiler choke-shield decision for an obfuscated function."""

    should_shield: bool
    severity: str
    recommended_action: str
    reason: str
    function_address: int
    function_name: str
    function_size: int
    cff_score: int
    bcf_score: int
    mba_score: int
    span_bytes: int | None = None
    range_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "function_address": f"0x{self.function_address:x}",
            **{k: getattr(self, k) for k in _GUARD_FIELDS},
            "span_bytes": self.span_bytes if self.span_bytes is not None else self.function_size,
            "range_count": self.range_count,
        }


@dataclass(frozen=True, slots=True)
class FunctionScanSpec:
    """Normalized function geometry supporting contiguous and sparse/disjoint Ghidra bodies."""

    entry: int
    end: int
    name: str
    ranges: tuple[tuple[int, int], ...]
    body_bytes: int
    span_bytes: int
    range_count: int
    from_body: bool = False


@dataclass(slots=True)
class _ScanCounters:
    insn_count: int = 0
    backedge_count: int = 0
    heavy_hitters: dict[int, int] = field(default_factory=dict)
    csel_count: int = 0
    csel_mux_count: int = 0
    state_const_count: int = 0
    cmp_bcond_count: int = 0
    opaque_predicate_count: int = 0
    bitwise_count: int = 0
    arith_count: int = 0
    mem_op_count: int = 0
    call_count: int = 0
    indirect_branch_count: int = 0


def _call_opt(obj: Any, attr: str) -> Any:
    fn = getattr(obj, attr, None)
    return fn() if callable(fn) else None


def _coerce_addr(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        return _parse_hex_address(value)
    if callable(get_offset := getattr(value, "getOffset", None)):
        try:
            off = int(get_offset())
            return off if off >= 0 else None
        except Exception:
            return None
    return None


def _required_positional_arity(fn: Any) -> int | None:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return None
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params):
        return None
    return sum(
        p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and p.default is inspect.Parameter.empty
        for p in params
    )


def resolve_workspace_mirror(
    workspace: Any,
    program_id: str,
    *,
    api: Any = None,
    program: Any = None,
    unsigned_bytes_fn: Any = None,
    allow_build: bool = False,
) -> Any | None:
    """Resolve the read-only :class:`MemoryMirror` through ``ProgramWorkspace`` (never raises)."""
    if workspace is None:
        return None
    if callable(existing_fn := getattr(workspace, "get_existing_memory_mirror", None)):
        try:
            if (mirror := existing_fn(program_id)) is not None:
                return mirror
        except Exception:
            _LOGGER.debug("get_existing_memory_mirror failed for %s", program_id, exc_info=True)
    if not callable(getter := getattr(workspace, "get_memory_mirror", None)):
        return None
    arity = _required_positional_arity(getter)
    try:
        if arity is not None and arity <= 1:
            return getter(program_id)
        if not allow_build or program is None or unsigned_bytes_fn is None:
            return None
        raw_blocks = _call_opt(_call_opt(program, "getMemory"), "getBlocks")
        if raw_blocks is None:
            return None
        return getter(program_id, api, [b for b in raw_blocks if b.isInitialized() and int(b.getSize()) > 0], unsigned_bytes_fn)
    except Exception:
        _LOGGER.debug("get_memory_mirror failed for %s", program_id, exc_info=True)
        return None


def _arch_from_proc(proc: str, *, default: str = "auto") -> str:
    low = proc.strip().lower()
    if "aarch64" in low or "arm64" in low:
        return "arm64"
    if "thumb" in low:
        return "thumb"
    return "arm32" if "arm" in low else default


def radar_arch_for_program(program: Any) -> str:
    """Radar architecture (``"arm64"``/``"arm32"``/``"thumb"``/``"auto"``) from a Ghidra program."""
    try:
        lang = _call_opt(program, "getLanguage")
        return _arch_from_proc(str(_call_opt(lang, "getProcessor") or ""), default="auto") if lang is not None else "auto"
    except Exception:
        return "auto"


def _is_bss_block_name(name: str) -> bool:
    low = name.strip().lower()
    return bool(low) and any(tok in low for tok in _BSS_NAME_TOKENS)


def _is_data_block_name(name: str) -> bool:
    low = name.strip().lower()
    return bool(low) and "rodata" not in low and "const" not in low and any(t in low for t in _ZERO_DATA_NAME_TOKENS)


def extract_bss_ranges(
    memory_blocks: Iterable[Any] | None = None,
    *,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    include_zero_data: bool = True,
) -> tuple[tuple[int, int, str, bool], ...]:
    """Normalize ``.bss`` / uninitialized / zero-initialized data ranges."""
    collected: list[tuple[int, int, str, bool]] = [
        (int(it[0]), int(it[1]), str(it[2]) if len(it) >= 3 else ".bss", False)
        for it in (bss_ranges or ())
        if int(it[1]) > int(it[0])
    ]
    for blk in memory_blocks or ():
        name, start, end = "", None, None
        initialized = writable = executable = None
        zero_init_hint = False
        if isinstance(blk, dict):
            name, start, end = str(blk.get("name", "") or ""), _coerce_addr(blk.get("start")), _coerce_addr(blk.get("end"))
            if end is None and start is not None and blk.get("size") is not None:
                end = start + int(blk["size"])
            initialized = bool(blk["initialized"]) if "initialized" in blk else None
            writable = bool(blk["writable"]) if "writable" in blk else None
            executable = bool(blk["executable"]) if "executable" in blk else None
            zero_init_hint = bool(blk.get("zero_initialized", False))
        elif isinstance(blk, MappedBlockMeta):
            if _is_overlay_block(blk):
                continue
            start = _parse_hex_address(blk.start_text)
            end, name = ((start + blk.size) if start is not None else None), (blk.space_name or "")
        elif isinstance(blk, tuple) and len(blk) >= 2:
            start, end, name, initialized = _coerce_addr(blk[0]), _coerce_addr(blk[1]), (str(blk[2]) if len(blk) >= 3 else ".bss"), False
        else:
            name, start = str(_call_opt(blk, "getName") or ""), _coerce_addr(_call_opt(blk, "getStart"))
            if (raw_end := _coerce_addr(_call_opt(blk, "getEnd"))) is not None:
                end = raw_end + 1
            elif start is not None and (sz := _call_opt(blk, "getSize")) is not None:
                end = start + int(sz)
            initialized = bool(v) if (v := _call_opt(blk, "isInitialized")) is not None else None
            writable = bool(v) if (v := _call_opt(blk, "isWrite")) is not None else None
            executable = bool(v) if (v := _call_opt(blk, "isExecute")) is not None else None
        if start is None or end is None or end <= start or executable is True:
            continue
        if _is_bss_block_name(name) or (initialized is False and writable is not False) or zero_init_hint:
            collected.append((start, end, name or ".bss", False))
        elif include_zero_data and _is_data_block_name(name) and writable is not False:
            collected.append((start, end, name or ".data", True))

    collected.sort(key=lambda item: (item[0], item[1]))
    deduped: list[tuple[int, int, str, bool]] = []
    for item in collected:
        if deduped and deduped[-1][:2] == item[:2]:
            if deduped[-1][3] and not item[3]:
                deduped[-1] = item
        else:
            deduped.append(item)
    return tuple(deduped)


def _merge_ranges(ranges: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    valid = sorted((int(s), int(e)) for s, e in ranges if int(e) > int(s))
    if not valid:
        return ()
    merged: list[tuple[int, int]] = [valid[0]]
    for s, e in valid[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return tuple(merged)


def _safe_positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = int(value)
        return num if num > 0 else None
    except Exception:
        return None


def _extract_body_ranges(body: Any) -> tuple[tuple[int, int], ...]:
    if body is None:
        return ()
    getter = getattr(body, "getAddressRanges", None)
    if not callable(getter):
        return ()
    try:
        raw_iter = getter()
    except TypeError:
        try:
            raw_iter = getter(True)
        except Exception:
            return ()
    except Exception:
        return ()
    if raw_iter is None:
        return ()
    ranges: list[tuple[int, int]] = []
    try:
        for rng in raw_iter:
            r_min = _coerce_addr(_call_opt(rng, "getMinAddress"))
            r_max = _coerce_addr(_call_opt(rng, "getMaxAddress"))
            if r_min is not None and r_max is not None and r_max >= r_min:
                ranges.append((r_min, r_max + 1))
    except Exception:
        return ()
    return _merge_ranges(ranges)


def extract_ghidra_body_spec(
    fn: Any, *, name: str | None = None, horizon_end: int | None = None
) -> FunctionScanSpec | None:
    """Extract actual body_bytes, span_bytes, range_count, and disjoint ranges from a Ghidra Function."""
    if _call_opt(fn, "isExternal") or (entry := _coerce_addr(_call_opt(fn, "getEntryPoint"))) is None:
        return None
    body = _call_opt(fn, "getBody")
    raw_name = name if name is not None else _call_opt(fn, "getName")
    fn_name = str(raw_name) if raw_name is not None else f"FUN_{entry:x}"
    merged = _extract_body_ranges(body)
    min_addr = _coerce_addr(_call_opt(body, "getMinAddress")) if body is not None else None
    max_addr = _coerce_addr(_call_opt(body, "getMaxAddress")) if body is not None else None
    num_addrs = _safe_positive_int(_call_opt(body, "getNumAddresses")) if body is not None else None
    num_ranges = _safe_positive_int(_call_opt(body, "getNumAddressRanges")) if body is not None else None

    min_int = min_addr if min_addr is not None else (merged[0][0] if merged else entry)
    max_int = max_addr if max_addr is not None else (merged[-1][1] - 1 if merged else None)
    if horizon_end is not None:
        if max_int is None or horizon_end > max_int:
            max_int = horizon_end
        if horizon_end >= entry:
            merged = _merge_ranges((*merged, (entry, horizon_end + 1))) if merged else ((min(min_int, entry), max_int + 1),)
    if max_int is None or max_int < min_int or (body is None and max_int < entry):
        return None

    span_bytes = max_int - min_int + 1
    if merged:
        ranges_sum = sum(e - s for s, e in merged)
        body_bytes = max(num_addrs or 0, ranges_sum) if horizon_end is not None else (num_addrs if num_addrs is not None else ranges_sum)
        range_count = max(len(merged), num_ranges or 0)
        final_ranges = merged
    else:
        body_bytes = num_addrs if num_addrs is not None else span_bytes
        range_count = num_ranges if num_ranges is not None else 1
        final_ranges = (
            ((entry, min(max_int + 1, entry + body_bytes)),)
            if num_addrs is not None and num_addrs < span_bytes
            else ((min_int, max_int + 1),)
        )

    return FunctionScanSpec(
        entry=entry,
        end=max_int + 1,
        name=fn_name,
        ranges=final_ranges,
        body_bytes=body_bytes,
        span_bytes=span_bytes,
        range_count=range_count,
        from_body=body is not None,
    )


def _extract_ghidra_func(fn: Any) -> tuple[int, int | None, str] | None:
    if _call_opt(fn, "isExternal") or (entry := _coerce_addr(_call_opt(fn, "getEntryPoint"))) is None:
        return None
    max_addr = _coerce_addr(_call_opt(_call_opt(fn, "getBody"), "getMaxAddress"))
    end = (max_addr + 1) if (max_addr is not None and max_addr >= entry) else None
    raw_name = _call_opt(fn, "getName")
    return entry, end, str(raw_name) if raw_name is not None else f"FUN_{entry:x}"


def _extract_function_specs(
    functions: Any, *, max_unbounded_span: int = _DEFAULT_MAX_UNBOUNDED_SPAN
) -> list[FunctionScanSpec]:
    """Extract sorted FunctionScanSpec records preserving disjoint Ghidra body ranges."""
    if functions is None:
        return []
    raw: list[tuple[int, int | None, str, FunctionScanSpec | None]] = []
    if isinstance(functions, SeedCatalog):
        raw = [(int(f.entry), int(f.end) if f.end is not None else None, f.name, None) for f in functions.functions]
    elif callable(getattr(functions, "getFunctions", None)):
        for fn in functions.getFunctions(True):
            if (spec := extract_ghidra_body_spec(fn)) is not None:
                raw.append((spec.entry, spec.end, spec.name, spec))
            elif (p := _extract_ghidra_func(fn)) is not None:
                raw.append((p[0], p[1], p[2], None))
    else:
        for item in functions:
            if isinstance(item, FunctionScanSpec):
                raw.append((item.entry, item.end, item.name, item))
            elif isinstance(item, (tuple, list)):
                e = int(item[0])
                end_v = int(item[1]) if len(item) >= 2 and item[1] is not None else None
                nm = str(item[2]) if len(item) >= 3 and item[2] else f"FUN_{e:x}"
                raw.append((e, end_v, nm, None))
            elif callable(getattr(item, "getEntryPoint", None)):
                if (spec := extract_ghidra_body_spec(item)) is not None:
                    raw.append((spec.entry, spec.end, spec.name, spec))
                elif (p := _extract_ghidra_func(item)) is not None:
                    raw.append((p[0], p[1], p[2], None))
            elif hasattr(item, "entry"):
                e, re_ = int(item.entry), getattr(item, "end", None)
                raw.append((e, int(re_) if re_ is not None else None, str(getattr(item, "name", "") or f"FUN_{e:x}"), None))

    raw.sort(key=lambda t: t[0])
    resolved: list[FunctionScanSpec] = []
    for i, (entry, end, name, spec) in enumerate(raw):
        if spec is not None:
            resolved.append(spec)
            continue
        if end is None or end <= entry:
            if i + 1 < len(raw) and raw[i + 1][0] > entry:
                end = min(raw[i + 1][0], entry + max_unbounded_span)
            else:
                continue
        if end > entry:
            size = end - entry
            resolved.append(FunctionScanSpec(entry, end, name or f"FUN_{entry:x}", ((entry, end),), size, size, 1))
    return resolved


def extract_function_intervals(
    functions: Any, *, max_unbounded_span: int = _DEFAULT_MAX_UNBOUNDED_SPAN
) -> list[tuple[int, int, str]]:
    """Extract sorted ``(entry, end, name)`` intervals from SeedCatalog, FunctionManager, or tuples."""
    return [(s.entry, s.end, s.name) for s in _extract_function_specs(functions, max_unbounded_span=max_unbounded_span)]


def _resolve_enclosing_function(addr: int, func_starts: list[int], intervals: list[tuple[int, int, str]]) -> int | None:
    idx = bisect.bisect_right(func_starts, addr) - 1
    if idx < 0:
        return None
    entry, end, _ = intervals[idx]
    return entry if entry <= addr < end else None


def _read_u32_in_mirror(
    addr: int, block_index: list[tuple[int, int, int]], block_starts: list[int], mm: mmap.mmap | memoryview
) -> int | None:
    idx = bisect.bisect_right(block_starts, addr) - 1
    if idx < 0:
        return None
    b_start, b_end, file_off = block_index[idx]
    if not (b_start <= addr and addr + 4 <= b_end):
        return None
    return int(struct.unpack_from("<I", mm, file_off + (addr - b_start))[0])


def _is_zero_span_in_mirror(
    addr: int, width: int, block_index: list[tuple[int, int, int]], block_starts: list[int], mm: mmap.mmap | memoryview
) -> bool:
    eff_w = max(1, int(width))
    idx = bisect.bisect_right(block_starts, addr) - 1
    if idx < 0:
        return False
    b_start, b_end, file_off = block_index[idx]
    if not (b_start <= addr and addr + eff_w <= b_end):
        return False
    pos = file_off + (addr - b_start)
    return all(b == 0 for b in mm[pos : pos + eff_w])


def _is_zero_u32_in_mirror(
    addr: int, block_index: list[tuple[int, int, int]], block_starts: list[int], mm: mmap.mmap | memoryview
) -> bool:
    return _is_zero_span_in_mirror(addr, 4, block_index, block_starts, mm)


def _decode_arm64_mem_access_width(word: int) -> int | None:
    w = word & 0xFFFFFFFF
    if (w & 0x3B000000) == 0x39000000 or (w & 0x3B200000) == 0x38000000 or (w & 0x3B200C00) == 0x38200800:
        size, v, opc = (w >> 30) & 3, (w >> 26) & 1, (w >> 22) & 3
        if v == 0 and size == 3 and opc == 2:
            return None
        return 16 if (v == 1 and size == 0 and (opc & 2) != 0) else (1 << size)
    if (w & 0x3A000000) == 0x28000000:
        opc, v, is_load = (w >> 30) & 3, (w >> 26) & 1, ((w >> 22) & 1) != 0
        if opc == 3:
            return None
        if v == 0 and opc == 1 and not is_load:
            return 8
        shift = (2 + opc) if v == 1 else (2 if opc == 0 else (2 if is_load else 4) if opc == 1 else 3)
        return 1 << shift
    if (w & 0x3F200C00) in (0x19000000, 0x38200000):
        return 1 << ((w >> 30) & 3)
    if (w & 0x3F000000) == 0x08000000:
        size, o2, o1 = (w >> 30) & 3, (w >> 23) & 1, (w >> 21) & 1
        is_casp = ((w >> 31) & 1) == 0 and o2 == 0 and o1 == 1
        return (4 << (size & 1)) if is_casp else (1 << size)
    if (w & 0x3B000000) == 0x18000000:
        size, v = (w >> 30) & 3, (w >> 26) & 1
        if v == 0 and size == 3:
            return None
        return (4 << size) if v == 1 else (8 if size == 1 else 4)
    if (w & 0xFF200400) == 0xF8200400:
        return 8
    return None


def _coalesce_half_open_spans(spans: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not spans:
        return [], []
    spans.sort()
    starts: list[int] = [spans[0][0]]
    ends: list[int] = [spans[0][1]]
    for lo, hi in spans[1:]:
        if lo <= ends[-1]:
            if hi > ends[-1]:
                ends[-1] = hi
        else:
            starts.append(lo)
            ends.append(hi)
    return starts, ends


def _build_mirror_block_index(mirror: MemoryMirror) -> tuple[list[tuple[int, int, int]], list[int]]:
    has_non_overlay = any(not _is_overlay_block(b) and b.size > 0 for b in mirror.blocks)
    blocks = sorted(
        (start, start + b.size, b.file_offset)
        for b in mirror.blocks
        if b.size > 0 and not (has_non_overlay and _is_overlay_block(b)) and (start := _parse_hex_address(b.start_text)) is not None
    )
    return blocks, [b[0] for b in blocks]


@contextmanager
def _raw_code_lease(buf: bytes | bytearray | memoryview | mmap.mmap):
    mv = memoryview(buf)
    try:
        yield mv if len(mv) > 0 else None
    finally:
        mv.release()


def find_zero_write_bss_guards(
    xref_cache: XrefCache | None,
    *,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    memory_blocks: Iterable[Any] | None = None,
    functions: Any = None,
    mirror: MemoryMirror | None = None,
    raw_code: tuple[bytes | bytearray | memoryview | mmap.mmap, int] | None = None,
    min_reads: int = 5,
    include_zero_data: bool = True,
    max_sample_readers: int = 16,
    arch: str = "arm64",
) -> BssGuardReport:
    """Detect zero-write ``.bss`` / zero-initialized globals used as BCF guards."""
    norm_ranges = extract_bss_ranges(memory_blocks, bss_ranges=bss_ranges, include_zero_data=include_zero_data)
    plain_ranges = tuple((s, e, n) for s, e, n, _ in norm_ranges)
    if xref_cache is None or not norm_ranges or min_reads <= 0:
        return BssGuardReport((), {}, plain_ranges, 0)
    if getattr(xref_cache, "_closed", False):
        raise ValueError("XrefCache is closed")
    if xref_cache.unique_target_count == 0:
        return BssGuardReport((), {}, plain_ranges, 0)

    intervals = extract_function_intervals(functions) if functions is not None else []
    func_starts = [iv[0] for iv in intervals]
    to_keys, to_rowptr, to_edges = xref_cache._to_keys, xref_cache._to_rowptr, xref_cache._to_edges
    if mirror is not None:
        block_index, block_starts = _build_mirror_block_index(mirror)
        lease_ctx: Any = mirror.lease()
    elif raw_code is not None and len(raw_code[0]) > 0:
        raw_base = int(raw_code[1])
        block_index, block_starts = [(raw_base, raw_base + len(raw_code[0]), 0)], [raw_base]
        lease_ctx = _raw_code_lease(raw_code[0])
    else:
        block_index, block_starts = [], []
        lease_ctx = nullcontext(None)
    guards: list[BssGuardCandidate] = []
    func_map_sets: dict[int, set[int]] = {}
    scanned_targets, seen_targets = 0, set()

    with lease_ctx as mm:
        has_code_in_mirror = bool(
            mm is not None
            and any(
                not any(ns <= b_start and b_end <= ne for ns, ne, _, _ in norm_ranges)
                for b_start, b_end, _ in block_index
            )
        )
        is_arm64 = str(arch or "arm64").strip().lower() in {"arm64", "aarch64"}
        raw_mut_spans: list[tuple[int, int]] = []
        escapes: list[int] = []
        seen_mut_keys: set[int] = set()
        for start, end, _, _ in norm_ranges:
            lo_probe = max(0, start - 64) & ADDR_MASK
            hi_probe = end & ADDR_MASK
            for idx in range(bisect.bisect_left(to_keys, lo_probe), bisect.bisect_left(to_keys, hi_probe)):
                w_addr = int(to_keys[idx])
                if w_addr in seen_mut_keys:
                    continue
                seen_mut_keys.add(w_addr)
                e_start, e_end = int(to_rowptr[idx]), int(to_rowptr[idx + 1])
                max_write_w = 0
                has_data_escape = False
                for pos in range(e_start, e_end):
                    packed = int(to_edges[pos])
                    kind = (packed >> 56) & 0xFF
                    if kind == KIND_WRITE:
                        decoded_w = None
                        unaligned_w = (packed & 3) != 0
                        ins_w = None
                        if mm is not None and not unaligned_w:
                            ins_w = _read_u32_in_mirror(packed & ADDR_MASK, block_index, block_starts, mm)
                            if ins_w is not None:
                                decoded_w = _decode_arm64_mem_access_width(ins_w)
                        if decoded_w is not None:
                            eff_w = decoded_w
                        elif mm is not None and (unaligned_w or ins_w is not None or has_code_in_mirror):
                            eff_w = 64
                        else:
                            eff_w = min(4, w_addr & -w_addr) if w_addr else 4
                        if eff_w > max_write_w:
                            max_write_w = eff_w
                    elif kind == KIND_DATA:
                        has_data_escape = True
                if has_data_escape:
                    escapes.append(w_addr)
                if max_write_w > 0:
                    raw_mut_spans.append((w_addr, w_addr + max_write_w))
                elif has_data_escape:
                    raw_mut_spans.append((w_addr, w_addr + 1))

        escapes.sort()
        mut_starts, mut_ends = _coalesce_half_open_spans(raw_mut_spans)

        for start, end, block_name, verify_zero in norm_ranges:
            for idx in range(bisect.bisect_left(to_keys, start & ADDR_MASK), bisect.bisect_left(to_keys, end & ADDR_MASK)):
                target_addr = int(to_keys[idx])
                if target_addr in seen_targets:
                    continue
                seen_targets.add(target_addr)
                scanned_targets += 1
                e_start, e_end = int(to_rowptr[idx]), int(to_rowptr[idx + 1])
                if e_end - e_start < min_reads:
                    continue
                read_count, has_write, unknown_read_width, sample_readers, reader_funcs = 0, False, False, [], set()
                all_readers_proved = mm is not None and is_arm64
                max_decoded_rw = 0
                heuristic_rw = 4
                for pos in range(e_start, e_end):
                    packed = int(to_edges[pos])
                    kind = (packed >> 56) & 0xFF
                    if kind in (KIND_WRITE, KIND_DATA):
                        has_write = True
                        break
                    if kind == KIND_READ:
                        read_count += 1
                        from_addr = packed & ADDR_MASK
                        if (from_addr & 3) != 0:
                            unknown_read_width = True
                            break
                        if mm is None:
                            all_readers_proved = False
                        else:
                            ins_r = _read_u32_in_mirror(from_addr, block_index, block_starts, mm)
                            if ins_r is not None:
                                rw = _decode_arm64_mem_access_width(ins_r)
                                if rw is not None:
                                    if target_addr + rw > end:
                                        unknown_read_width = True
                                        break
                                    if rw > max_decoded_rw:
                                        max_decoded_rw = rw
                                else:
                                    all_readers_proved = False
                                    if (
                                        (ins_r & 0x0A000000) == 0x08000000
                                        or (ins_r & 0x9E000000) == 0x84000000
                                        or ins_r == 0
                                        or verify_zero
                                    ):
                                        unknown_read_width = True
                                        break
                                    heuristic_rw = max(heuristic_rw, end - target_addr)
                            else:
                                all_readers_proved = False
                                if has_code_in_mirror or not verify_zero:
                                    unknown_read_width = True
                                    break
                        if len(sample_readers) < max_sample_readers:
                            sample_readers.append(from_addr)
                        if intervals and (fn := _resolve_enclosing_function(from_addr, func_starts, intervals)) is not None:
                            reader_funcs.add(fn)
                if all_readers_proved and max_decoded_rw > 0:
                    read_width = max_decoded_rw
                else:
                    all_readers_proved = False
                    if target_addr + 4 > end:
                        unknown_read_width = True
                    read_width = max(max_decoded_rw, heuristic_rw)
                if not has_write and not unknown_read_width and mut_starts:
                    ov_idx = bisect.bisect_right(mut_starts, target_addr + read_width - 1)
                    if ov_idx > 0 and mut_ends[ov_idx - 1] > target_addr:
                        has_write = True
                if has_write or unknown_read_width or read_count < min_reads:
                    continue
                if verify_zero and (mm is None or not _is_zero_span_in_mirror(target_addr, read_width, block_index, block_starts, mm)):
                    continue
                esc_idx = bisect.bisect_right(escapes, target_addr) - 1
                base_escaped = esc_idx >= 0 and escapes[esc_idx] >= start
                proved = all_readers_proved and not base_escaped
                cand_addr: int = (
                    _ProvedGuardInt(target_addr, read_width)
                    if proved
                    else (target_addr if all_readers_proved else _UnverifiedGuardInt(target_addr))
                )
                sorted_funcs = tuple(sorted(reader_funcs))
                for fn in sorted_funcs:
                    func_map_sets.setdefault(fn, set()).add(cand_addr)
                guards.append(
                    BssGuardCandidate(
                        cand_addr,
                        block_name,
                        read_count,
                        0,
                        sorted_funcs,
                        tuple(sample_readers),
                        proved_zero_write=proved,
                    )
                )

    guards.sort(key=lambda g: (-g.read_count, g.address))
    return BssGuardReport(tuple(guards), {fn: tuple(sorted(gs)) for fn, gs in func_map_sets.items()}, plain_ranges, scanned_targets)


def _is_high_entropy_u32(val: int) -> bool:
    lo, hi = val & 0xFFFF, (val >> 16) & 0xFFFF
    if lo in (0, 0xFFFF) or hi in (0, 0xFFFF) or not (8 <= val.bit_count() <= 24):
        return False
    bs = (val & 0xFF, (val >> 8) & 0xFF, (val >> 16) & 0xFF, (val >> 24) & 0xFF)
    return not all(0x20 <= b <= 0x7E for b in bs) and len(set(bs)) >= 3


def _ramp(val: float, lo: float, span: float) -> float:
    return min(1.0, max(0.0, (val - lo) / span))


def _score_cff(
    *, insn_count: int, top1_backedge_count: int, top1_backedge_ratio: float, state_const_count: int,
    csel_count: int, csel_mux_count: int, cmp_bcond_count: int, indirect_branch_count: int = 0,
) -> int:
    inv_n = 1.0 / max(insn_count, 1)
    be_pts = round(40.0 * _ramp(top1_backedge_count, 2, 10.0) * (0.35 + 0.65 * _ramp(top1_backedge_ratio, 0.15, 0.55))) if top1_backedge_count >= 3 else 0
    sc_pts = round(30.0 * (0.65 * _ramp(state_const_count, 1, 11.0) + 0.35 * min(1.0, (state_const_count * inv_n) / 0.04))) if state_const_count >= 2 else 0
    eff_csel = csel_mux_count + 0.25 * (csel_count - csel_mux_count)
    cs_pts = round(18.0 * _ramp(eff_csel, 1.0, 7.0) * min(1.0, 0.4 + 0.6 * ((eff_csel * inv_n) / 0.025))) if eff_csel >= 2.0 else 0
    dp_pts = round(18.0 * _ramp(cmp_bcond_count, 3, 12.0) * min(1.0, (cmp_bcond_count * inv_n) / 0.08)) if cmp_bcond_count >= 4 else 0
    ib_pts = min(22, 10 + indirect_branch_count * 4) if (indirect_branch_count >= 1 and top1_backedge_count >= 3) else (min(18, indirect_branch_count * 4) if indirect_branch_count >= 3 else 0)
    parts = (be_pts, sc_pts, cs_pts, dp_pts, ib_pts)
    raw = sum(parts)
    if sum(p > 0 for p in parts) == 1:
        raw = min(raw, 35 if be_pts > 0 else 25)
    return min(100, max(0, raw))


def _score_bcf(*, bss_guard_count: int, opaque_predicate_count: int) -> int:
    if bss_guard_count == 0 and opaque_predicate_count == 0:
        return 0
    return min(100, _BCF_BSS_PTS[min(bss_guard_count, 3)] + _BCF_OPAQUE_PTS[min(opaque_predicate_count, 4)])


def _score_mba(*, insn_count: int, bitwise_count: int, arith_count: int, mem_op_count: int, call_count: int) -> int:
    alu = bitwise_count + arith_count
    if insn_count < 12 or bitwise_count < 4 or alu < 8:
        return 0
    mix = 1.0 if (bitwise_count >= 4 and arith_count >= 2) else 0.7
    pts = 0.40 * _ramp(alu / insn_count, 0.30, 0.45) + 0.30 * _ramp(bitwise_count / insn_count, 0.12, 0.28) + 0.30 * _ramp(alu / max(mem_op_count + call_count * 2, 1), 2.0, 8.0)
    return min(100, max(0, int(round(100.0 * mix * pts))))


def _record_heavy_hitter(heavy_hitters: dict[int, int], target: int) -> None:
    if target in heavy_hitters:
        heavy_hitters[target] += 1
    elif len(heavy_hitters) < _HEAVY_HITTER_K:
        heavy_hitters[target] = 1
    else:
        for k in [k for k, v in heavy_hitters.items() if v <= 1]:
            del heavy_hitters[k]
        for k in heavy_hitters:
            heavy_hitters[k] -= 1


def _is_in_ranges(addr: int, ranges: tuple[tuple[int, int], ...], range_starts: tuple[int, ...]) -> bool:
    if len(ranges) == 1:
        return ranges[0][0] <= addr < ranges[0][1]
    idx = bisect.bisect_right(range_starts, addr) - 1
    return idx >= 0 and ranges[idx][0] <= addr < ranges[idx][1]


def _record_backedge(
    st: _ScanCounters, entry: int, pc: int, target: int,
    *, ranges: tuple[tuple[int, int], ...] | None = None, range_starts: tuple[int, ...] | None = None,
) -> None:
    if ranges is not None and range_starts is not None:
        if target < pc and _is_in_ranges(target, ranges, range_starts):
            st.backedge_count += 1
            _record_heavy_hitter(st.heavy_hitters, target)
    elif entry <= target < pc:
        st.backedge_count += 1
        _record_heavy_hitter(st.heavy_hitters, target)


def _sign_ext(val: int, bits: int) -> int:
    return val - (1 << bits) if (val & (1 << (bits - 1))) else val


def _track_mov_pair(
    mov_idx: list[int], mov_hw: list[int], mov_val: list[int],
    rd: int, hw: int, imm16: int, idx: int, *, is_hi: bool, is_movn: bool = False,
) -> bool:
    if not is_hi:
        val = imm16 << (hw * 16)
        mov_idx[rd], mov_hw[rd], mov_val[rd] = idx, hw, (~val) & 0xFFFFFFFF if is_movn else val
        return False
    if idx - mov_idx[rd] <= _MOV_PAIR_WINDOW and mov_hw[rd] >= 0 and mov_hw[rd] != hw:
        shift = hw * 16
        combined = (mov_val[rd] & ~(0xFFFF << shift)) | (imm16 << shift)
        mov_hw[rd] = -1
        return _is_high_entropy_u32(combined)
    return False


def _finalize_finding(
    st: _ScanCounters, *, entry: int, end: int, name: str, bss_guard_addrs: tuple[int, ...],
    size: int | None = None, span_bytes: int | None = None, range_count: int = 1,
) -> OllvmFunctionFinding:
    top1_count, disp_cands = 0, ()
    if st.heavy_hitters and st.backedge_count > 0:
        ranked = sorted(st.heavy_hitters.items(), key=lambda kv: (-kv[1], kv[0]))
        top1_count = ranked[0][1]
        min_disp = max(3, int(st.backedge_count * 0.15))
        disp_cands = tuple(a for a, c in ranked[:5] if c >= min_disp)
    top1_ratio = (top1_count / st.backedge_count) if st.backedge_count > 0 else 0.0
    cff = _score_cff(
        insn_count=st.insn_count, top1_backedge_count=top1_count, top1_backedge_ratio=top1_ratio,
        state_const_count=st.state_const_count, csel_count=st.csel_count, csel_mux_count=st.csel_mux_count,
        cmp_bcond_count=st.cmp_bcond_count, indirect_branch_count=st.indirect_branch_count,
    )
    bcf = _score_bcf(bss_guard_count=len(bss_guard_addrs), opaque_predicate_count=st.opaque_predicate_count)
    mba = _score_mba(insn_count=st.insn_count, bitwise_count=st.bitwise_count, arith_count=st.arith_count, mem_op_count=st.mem_op_count, call_count=st.call_count)
    scores = sorted((cff, bcf, mba), reverse=True)
    overall = min(100, scores[0] + round(scores[1] * 0.15)) if scores[1] >= 40 else scores[0]
    tags = tuple(t for t, sc in (("CFF", cff), ("BCF", bcf), ("MBA", mba)) if sc >= _TAG_THRESHOLD)
    eff_size = size if size is not None else max(0, end - entry)
    eff_span = span_bytes if span_bytes is not None else max(eff_size, end - entry)
    return OllvmFunctionFinding(
        entry, end, eff_size, name, st.insn_count, cff, bcf, mba, overall, tags,
        st.backedge_count, top1_count, top1_ratio, disp_cands, st.csel_count, st.state_const_count,
        st.cmp_bcond_count, bss_guard_addrs, st.opaque_predicate_count, st.bitwise_count,
        st.arith_count, st.mem_op_count, st.call_count, (st.bitwise_count + st.arith_count) / max(st.insn_count, 1),
        st.indirect_branch_count, eff_span, range_count,
    )


def _accumulate_arm64_words(
    st: _ScanCounters, words: Sequence[int] | memoryview, *,
    chunk_start: int, entry: int,
    ranges: tuple[tuple[int, int], ...] | None = None,
    range_starts: tuple[int, ...] | None = None,
) -> None:
    st.insn_count += len(words)
    mov_idx, mov_hw, mov_val = [-100] * 31, [-1] * 31, [0] * 31
    cmp_i = cmp_rn = sub1_i = sub1_rd = mul_i = mul_rd = and1_i = and1_rd = -100
    and1_flags = False

    def _and1_ok(i: int) -> bool:
        return and1_i > mul_i > sub1_i >= 0 and 0 < i - and1_i <= 4 and and1_i - mul_i <= _OPAQUE_WINDOW and mul_i - sub1_i <= _OPAQUE_WINDOW

    pc = chunk_start
    for idx, word in enumerate(words):
        op0 = (word >> 25) & 0xF
        if (op0 & 0x5) == 0x4:
            st.mem_op_count += 1
        elif op0 in (10, 11):
            b_op = word & _B_IMM_MASK
            if b_op == _B_IMM_BASE:
                _record_backedge(st, entry, pc, pc + (_sign_ext(word & 0x03FFFFFF, 26) << 2), ranges=ranges, range_starts=range_starts)
            elif b_op == _BL_IMM_BASE:
                st.call_count += 1
            elif op0 == 10 and (word & _BCOND_MASK) == _BCOND_BASE:
                _record_backedge(st, entry, pc, pc + (_sign_ext((word >> 5) & 0x7FFFF, 19) << 2), ranges=ranges, range_starts=range_starts)
                st.cmp_bcond_count += idx - cmp_i <= 2
                if _and1_ok(idx) and (and1_flags or (cmp_i > and1_i and idx - cmp_i <= 2 and cmp_rn == and1_rd)):
                    st.opaque_predicate_count += 1
                    and1_i = mul_i = sub1_i = -100
                    and1_rd = mul_rd = sub1_rd = -1
                    and1_flags = False
            elif op0 == 10 and (word & _CBZ_MASK) == _CBZ_BASE:
                _record_backedge(st, entry, pc, pc + (_sign_ext((word >> 5) & 0x7FFFF, 19) << 2), ranges=ranges, range_starts=range_starts)
                if _and1_ok(idx) and (word & 0x1F) == and1_rd:
                    st.opaque_predicate_count += 1
                    and1_i = mul_i = sub1_i = -100
                    and1_rd = mul_rd = sub1_rd = -1
                    and1_flags = False
            elif op0 == 11 and (word & _TBZ_MASK) == _TBZ_BASE:
                _record_backedge(st, entry, pc, pc + (_sign_ext((word >> 5) & 0x3FFF, 14) << 2), ranges=ranges, range_starts=range_starts)
                if (word & _TBZ_BIT0_MASK) == _TBZ_BASE and mul_i > sub1_i >= 0 and 0 < idx - mul_i <= _OPAQUE_WINDOW and mul_i - sub1_i <= _OPAQUE_WINDOW and (word & 0x1F) == mul_rd:
                    st.opaque_predicate_count += 1
                    mul_i = sub1_i = -100
                    mul_rd = sub1_rd = -1
            elif op0 == 11 and (
                (word & _BLR_MASK) == _BLR_BASE
                or (word & 0xFFFFF81F) == 0xD63F081F
                or (word & 0xFFFFF800) == 0xD73F0800
            ):
                st.call_count += 1
            elif op0 == 11 and ((word & _BR_MASK) == _BR_BASE or (word & _BRAA_MASK) == _BRAA_BASE):
                st.indirect_branch_count += 1
        elif op0 == 8:
            if (word & _CMP_IMM_MASK) in (_CMP_IMM_BASE, _CMN_IMM_BASE):
                cmp_i, cmp_rn = idx, (word >> 5) & 0x1F
            elif (word & _ADDSUB_IMM_MASK) == _ADDSUB_IMM_BASE:
                sub_rd, sub_rn = word & 0x1F, (word >> 5) & 0x1F
                if sub_rd != 31 and sub_rn != 31:
                    st.arith_count += 1
                    if (word & _SUB_IMM_UNSHIFTED_MASK) == _SUB_IMM_UNSHIFTED_BASE and ((word >> 10) & 0xFFF) == 1:
                        sub1_i, sub1_rd = idx, sub_rd
        elif op0 == 9:
            mw_op = word & _MOV_WIDE_MASK
            if mw_op in (_MOVZ_BASE, _MOVN_BASE, _MOVK_BASE):
                rd, hw = word & 0x1F, (word >> 21) & 0x3
                if rd < 31 and hw < 2 and _track_mov_pair(mov_idx, mov_hw, mov_val, rd, hw, (word >> 5) & 0xFFFF, idx, is_hi=(mw_op == _MOVK_BASE), is_movn=(mw_op == _MOVN_BASE)):
                    st.state_const_count += 1
            elif (word & _LOGICAL_IMM_MASK) == _LOGICAL_IMM_BASE:
                if (word & _AND_IMM1_MASK) == _AND_IMM1_BASE and ((word >> 31) & 1) == ((word >> 22) & 1):
                    opc = (word >> 29) & 0x3
                    if opc in (0, 3) and mul_i > sub1_i >= 0 and 0 < idx - mul_i <= _OPAQUE_WINDOW and ((word >> 5) & 0x1F) == mul_rd:
                        and1_i, and1_rd, and1_flags = idx, word & 0x1F, opc == 3
                st.bitwise_count += (word & _MOV_IMM_MASK) != _MOV_IMM_BASE
        elif op0 == 5:
            if (word & 0x01000000) == 0:
                st.bitwise_count += (word & _LOGICAL_REG_MASK) == _LOGICAL_REG_BASE and (word & _MOV_REG_MASK) != _MOV_REG_BASE
            elif (word & _CMP_REG_MASK) in (_CMP_REG_BASE, _CMN_REG_BASE) or (word & _CMP_EXT_MASK) in (_CMP_EXT_BASE, _CMN_EXT_BASE):
                cmp_i, cmp_rn = idx, (word >> 5) & 0x1F
            elif (word & _ADDSUB_REG_MASK) == _ADDSUB_REG_BASE or (word & _ADDSUB_EXT_MASK) == _ADDSUB_EXT_BASE:
                st.arith_count += 1
        elif op0 == 13:
            if (word & _CSEL_MASK) == _CSEL_BASE:
                st.csel_count += 1
                st.csel_mux_count += ((word >> 5) & 0x1F) != 31 and ((word >> 16) & 0x1F) != 31
            elif (word & _MUL_MASK) == _MUL_BASE and sub1_i >= 0 and 0 < idx - sub1_i <= _OPAQUE_WINDOW and sub1_rd in ((word >> 5) & 0x1F, (word >> 16) & 0x1F):
                mul_i, mul_rd = idx, word & 0x1F
        pc += 4


def _scan_arm64_function_words(
    words: Sequence[int] | memoryview, *, entry: int, end: int, name: str, bss_guard_addrs: tuple[int, ...]
) -> OllvmFunctionFinding:
    """Single-pass O(1)-memory ARM64 obfuscation scanner."""
    st = _ScanCounters()
    _accumulate_arm64_words(st, words, chunk_start=entry, entry=entry)
    return _finalize_finding(st, entry=entry, end=end, name=name, bss_guard_addrs=bss_guard_addrs)


def _accumulate_arm32_words(
    st: _ScanCounters, words: Sequence[int] | memoryview, *,
    chunk_start: int, entry: int,
    ranges: tuple[tuple[int, int], ...] | None = None,
    range_starts: tuple[int, ...] | None = None,
) -> None:
    st.insn_count += len(words)
    mov_idx, mov_hw, mov_val = [-100] * 16, [-1] * 16, [0] * 16
    cmp_i = sub1_i = sub1_rd = mul_i = mul_rd = tst1_i = -100
    pc = chunk_start & ~3
    for idx, word in enumerate(words):
        cond, op_group = (word >> 28) & 0xF, (word >> 25) & 0x7
        if cond == 0xF:
            st.call_count += (op_group & 0x6) == 0x4
        elif op_group in (2, 3, 4):
            st.mem_op_count += 1
            st.indirect_branch_count += op_group in (2, 3) and ((word >> 20) & 1) == 1 and ((word >> 12) & 0xF) == 15 and ((word >> 16) & 0xF) != 13
        elif op_group == 5:
            if (word >> 24) & 1:
                st.call_count += 1
            else:
                _record_backedge(st, entry, pc, pc + 8 + (_sign_ext(word & 0x00FFFFFF, 24) << 2), ranges=ranges, range_starts=range_starts)
                if cond != 0xE:
                    st.cmp_bcond_count += idx - cmp_i <= 2
                    if tst1_i > mul_i > sub1_i >= 0 and 0 < idx - tst1_i <= 4 and tst1_i - mul_i <= _OPAQUE_WINDOW and mul_i - sub1_i <= _OPAQUE_WINDOW:
                        st.opaque_predicate_count += 1
                        tst1_i = mul_i = sub1_i = -100
        elif op_group <= 1:
            bx_op, mov_op = word & 0x0FFFFFF0, word & 0x0FF00000
            if bx_op == 0x012FFF10:
                st.indirect_branch_count += (word & 0xF) != 14
            elif bx_op == 0x012FFF30:
                st.call_count += 1
            elif mov_op in (0x03000000, 0x03400000):
                rd, imm16 = (word >> 12) & 0xF, ((word >> 4) & 0xF000) | (word & 0xFFF)
                is_hi = mov_op == 0x03400000
                st.state_const_count += _track_mov_pair(mov_idx, mov_hw, mov_val, rd, int(is_hi), imm16, idx, is_hi=is_hi)
            elif op_group == 0 and (word & 0x0FE000F0) == 0x00000090:
                if sub1_i >= 0 and 0 < idx - sub1_i <= _OPAQUE_WINDOW and sub1_rd in (word & 0xF, (word >> 8) & 0xF):
                    mul_i, mul_rd = idx, (word >> 16) & 0xF
            else:
                opcode, s_bit, rn, rd = (word >> 21) & 0xF, (word >> 20) & 1, (word >> 16) & 0xF, (word >> 12) & 0xF
                if rd == 15 and s_bit == 0:
                    st.indirect_branch_count += opcode == 4 or (opcode == 13 and (op_group == 1 or (word & 0xF) != 14))
                elif cond != 0xE and opcode == 13 and rd != 15:
                    st.csel_count += 1
                    st.csel_mux_count += 1
                elif (s_bit == 1 and opcode in (8, 9, 10, 11)) or opcode in (0, 1, 12, 14, 15):
                    if s_bit == 1 and opcode in (8, 9, 10, 11):
                        cmp_i = idx
                    else:
                        st.bitwise_count += 1
                    if opcode in (0, 8) and op_group == 1 and (word & 0xFFF) == 1 and mul_i > sub1_i >= 0 and 0 < idx - mul_i <= _OPAQUE_WINDOW and rn == mul_rd:
                        tst1_i = idx
                elif opcode in (2, 3, 4, 5, 6, 7) and rd != 13 and rn != 13:
                    st.arith_count += 1
                    if opcode == 2 and op_group == 1 and (word & 0xFFF) == 1:
                        sub1_i, sub1_rd = idx, rd
        pc += 4


def _scan_arm32_function_words(
    words: Sequence[int] | memoryview, *, entry: int, end: int, name: str, bss_guard_addrs: tuple[int, ...]
) -> OllvmFunctionFinding:
    """Single-pass O(1)-memory ARM32 obfuscation scanner."""
    st = _ScanCounters()
    _accumulate_arm32_words(st, words, chunk_start=entry, entry=entry)
    return _finalize_finding(st, entry=entry, end=end, name=name, bss_guard_addrs=bss_guard_addrs)


def _accumulate_thumb_halfwords(
    st: _ScanCounters, halfwords: Sequence[int] | memoryview, *,
    chunk_start: int, entry: int,
    ranges: tuple[tuple[int, int], ...] | None = None,
    range_starts: tuple[int, ...] | None = None,
) -> None:
    n_hw = len(halfwords)
    mov_idx, mov_hw, mov_val = [-100] * 16, [-1] * 16, [0] * 16
    cmp_i, entry_aligned, pos = -100, entry & ~1, 0
    pc = chunk_start & ~1
    while pos < n_hw:
        hw1, idx = halfwords[pos], st.insn_count
        st.insn_count += 1
        if hw1 >= 0xE800 and pos + 1 < n_hw:
            hw2 = halfwords[pos + 1]
            pos += 2
            if (hw1 & 0xFFF0) == 0xE8D0 and (hw2 & 0xFFE0) == 0xF000:
                st.indirect_branch_count += 1
            elif (hw1 & 0xF800) == 0xF000 and (hw2 & 0xC000) == 0xC000:
                st.call_count += 1
            elif (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0x9000:
                s = (hw1 >> 10) & 1
                i1, i2 = (~(((hw2 >> 13) & 1) ^ s)) & 1, (~(((hw2 >> 11) & 1) ^ s)) & 1
                imm25 = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
                _record_backedge(st, entry_aligned, pc, pc + 4 + (imm25 - (1 << 25) if s else imm25), ranges=ranges, range_starts=range_starts)
            elif (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0x8000 and ((hw1 >> 6) & 0xF) < 0xE:
                s = (hw1 >> 10) & 1
                imm21 = (s << 20) | (((hw2 >> 11) & 1) << 19) | (((hw2 >> 13) & 1) << 18) | ((hw1 & 0x3F) << 12) | ((hw2 & 0x7FF) << 1)
                _record_backedge(st, entry_aligned, pc, pc + 4 + (imm21 - (1 << 21) if s else imm21), ranges=ranges, range_starts=range_starts)
                st.cmp_bcond_count += idx - cmp_i <= 2
            elif (hw1 & 0xFB70) == 0xF240 and (hw2 & 0x8000) == 0:
                rd = (hw2 >> 8) & 0xF
                imm16 = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 0x7) << 8) | (hw2 & 0xFF)
                is_hi = (hw1 & 0x0080) != 0
                st.state_const_count += _track_mov_pair(mov_idx, mov_hw, mov_val, rd, int(is_hi), imm16, idx, is_hi=is_hi)
            elif ((hw1 & 0xFA00) == 0xF000 and (hw2 & 0x8000) == 0) or (hw1 & 0xFE00) == 0xEA00:
                op, rd, s_bit = (hw1 >> 5) & 0xF, (hw2 >> 8) & 0xF, (hw1 >> 4) & 1
                if op in (8, 13) and rd == 15 and s_bit == 1:
                    cmp_i = idx
                elif op in (0, 1, 2, 3, 4):
                    st.bitwise_count += 1
                elif op in (8, 10, 11, 13, 14) and rd != 15:
                    st.arith_count += 1
            elif (hw1 & 0xFE00) in (0xE800, 0xF800):
                st.mem_op_count += 1
            pc += 4
            continue

        pos += 1
        top4 = (hw1 >> 12) & 0xF
        if top4 == 0xE and (hw1 & 0xF800) == 0xE000:
            _record_backedge(st, entry_aligned, pc, pc + 4 + (_sign_ext(hw1 & 0x7FF, 11) << 1), ranges=ranges, range_starts=range_starts)
        elif top4 == 0xD and ((hw1 >> 8) & 0xF) < 0xE:
            _record_backedge(st, entry_aligned, pc, pc + 4 + (_sign_ext(hw1 & 0xFF, 8) << 1), ranges=ranges, range_starts=range_starts)
            st.cmp_bcond_count += idx - cmp_i <= 2
        elif top4 == 0x4:
            if (hw1 & 0xFF00) == 0x4700:
                st.call_count += bool(hw1 & 0x0080)
                st.indirect_branch_count += not (hw1 & 0x0080) and ((hw1 >> 3) & 0xF) != 14
            elif (hw1 & 0xFF87) in (0x4487, 0x4687):
                st.indirect_branch_count += ((hw1 >> 3) & 0xF) != 14
            elif (hw1 & 0xF800) == 0x4800:
                st.mem_op_count += 1
            elif (hw1 & 0xFFC0) == 0x4280 or (hw1 & 0xFF00) == 0x4500:
                cmp_i = idx
            elif (hw1 & 0xFC00) == 0x4000 and ((hw1 >> 6) & 0xF) in (0, 1, 2, 3, 4, 7, 8, 12, 14, 15):
                st.bitwise_count += 1
        elif top4 == 0x2 and (hw1 & 0xF800) == 0x2800:
            cmp_i = idx
        elif top4 in (0x1, 0x3):
            st.arith_count += 1
        elif top4 in (0x5, 0x6, 0x7, 0x8, 0x9, 0xC) or (top4 == 0xB and (hw1 & 0xF600) == 0xB400):
            st.mem_op_count += 1
        elif top4 == 0xB and (hw1 & 0xFF00) == 0xBF00 and (hw1 & 0x000F) != 0:
            st.csel_count += 1
            st.csel_mux_count += 1
        pc += 2


def _scan_thumb_function_halfwords(
    halfwords: Sequence[int] | memoryview, *, entry: int, end: int, name: str, bss_guard_addrs: tuple[int, ...]
) -> OllvmFunctionFinding:
    """Single-pass O(1)-memory Thumb / Thumb-2 obfuscation scanner."""
    st = _ScanCounters()
    _accumulate_thumb_halfwords(st, halfwords, chunk_start=entry, entry=entry)
    return _finalize_finding(st, entry=entry, end=end, name=name, bss_guard_addrs=bss_guard_addrs)


def _normalize_radar_arch(arch: str | None) -> str:
    raw = str(arch or "").strip().lower()
    if not raw or raw == "auto":
        return "auto"
    if raw in {"thumb", "thumb2", "thumb-2"}:
        return "thumb"
    return "arm32" if raw in {"arm", "arm32", "armv7", "armv7a", "armeabi", "armeabi-v7a"} else "arm64"


def _detect_arch_from_functions(functions: Any) -> str:
    if isinstance(functions, SeedCatalog) and (d := _arch_from_proc(str(getattr(functions, "arch", "") or ""), default="")):
        return d
    if (prog := _call_opt(functions, "getProgram")) is not None and (d := radar_arch_for_program(prog)) != "auto":
        return d
    return "arm64"


def _is_thumb_slice(root_mv: memoryview, buf_off: int, byte_len: int, entry: int) -> bool:
    if entry & 1:
        return True
    sample = min(32, byte_len >> 2)
    return sample >= 2 and sum((struct.unpack_from("<I", root_mv, buf_off + i * 4)[0] >> 28) == 0xE for i in range(sample)) * 10 < sample * 4


def _scan_spec_from_mv(
    root_mv: memoryview,
    block_index: list[tuple[int, int, int]],
    block_starts: list[int],
    spec: FunctionScanSpec,
    *,
    bss_guard_addrs: tuple[int, ...],
    arch: str = "arm64",
    max_func_bytes: int = _DEFAULT_MAX_FUNC_BYTES,
    min_bytes: int = 4,
) -> OllvmFunctionFinding | None:
    eff = _normalize_radar_arch(arch)
    chunks: list[tuple[int, int, int, int]] = []
    total_scanned, remaining = 0, max_func_bytes
    for r_start, r_end in spec.ranges:
        if remaining <= 0:
            break
        cur = r_start
        while cur < r_end and remaining > 0:
            lookup = cur & ~1 if eff in {"arm32", "thumb"} else cur
            idx = bisect.bisect_right(block_starts, lookup) - 1
            if idx < 0:
                break
            b_start, b_end, file_off = block_index[idx]
            if not (b_start <= lookup < b_end):
                break
            clamped_end = min(r_end, b_end, lookup + remaining)
            byte_len = clamped_end - lookup
            if byte_len <= 0:
                break
            chunks.append((file_off + (lookup - b_start), byte_len, lookup, clamped_end))
            total_scanned += byte_len
            remaining -= byte_len
            cur = clamped_end
    if not chunks or total_scanned < min_bytes:
        return None

    is_thumb = eff == "thumb" or (eff == "arm32" and _is_thumb_slice(root_mv, chunks[0][0], chunks[0][1], spec.entry))
    fmt, shift, amask, accumulator = (
        ("H", 1, 1, _accumulate_thumb_halfwords)
        if is_thumb
        else ("I", 2, 3, _accumulate_arm32_words if eff == "arm32" else _accumulate_arm64_words)
    )
    st = _ScanCounters()
    norm_ranges = tuple((s & ~1 if is_thumb else s, e) for s, e in spec.ranges)
    range_starts = tuple(s for s, _ in norm_ranges)
    for buf_off, byte_len, chunk_start, _ in chunks:
        aligned = byte_len & ~amask
        if aligned <= 0:
            continue
        if sys.byteorder == "little" and (buf_off & amask) == 0:
            sub_mv = root_mv[buf_off : buf_off + aligned]
            cast_mv = sub_mv.cast(fmt)
            try:
                accumulator(st, cast_mv, chunk_start=chunk_start, entry=spec.entry, ranges=norm_ranges, range_starts=range_starts)
            finally:
                cast_mv.release()
                sub_mv.release()
        else:
            accumulator(
                st,
                struct.unpack_from(f"<{aligned >> shift}{fmt}", root_mv, buf_off),
                chunk_start=chunk_start,
                entry=spec.entry,
                ranges=norm_ranges,
                range_starts=range_starts,
            )

    if spec.range_count > 1 or spec.body_bytes != spec.span_bytes:
        final_end, final_size, final_span = spec.end, spec.body_bytes, spec.span_bytes
    else:
        final_end = chunks[-1][3]
        final_size = max(0, final_end - spec.entry)
        final_span = max(final_size, spec.span_bytes if spec.from_body and final_end == spec.end else final_size)
    return _finalize_finding(
        st, entry=spec.entry, end=final_end, name=spec.name, bss_guard_addrs=bss_guard_addrs,
        size=final_size, span_bytes=final_span, range_count=spec.range_count,
    )


def scan_arm64_ollvm_functions(
    source: MemoryMirror | bytes | bytearray | memoryview | mmap.mmap,
    functions: Any,
    *,
    base_address: int = 0,
    bss_guard_map: dict[int, tuple[int, ...]] | None = None,
    min_score: int = 0,
    min_insns: int = 4,
    max_func_bytes: int = _DEFAULT_MAX_FUNC_BYTES,
    arch: str = "arm64",
) -> list[OllvmFunctionFinding]:
    """Scan ARM64 or ARM32/Thumb functions from a MemoryMirror or raw buffer without decompilation."""
    eff_arch = _normalize_radar_arch(arch)
    if eff_arch == "auto":
        eff_arch = _detect_arch_from_functions(functions)
    specs = _extract_function_specs(functions)
    if not specs:
        return []

    guard_map, findings = bss_guard_map or {}, []
    min_unit = 2 if eff_arch == "thumb" else 4
    min_bytes = max(min_unit, min_insns * min_unit)
    is_mirror = isinstance(source, MemoryMirror)
    block_index, block_starts = _build_mirror_block_index(source) if is_mirror else ([], [])
    if is_mirror and not block_index:
        return []

    with (source.lease() if is_mirror else nullcontext(source)) as buf:
        if buf is None:
            return []
        root_mv = memoryview(buf)
        try:
            if not is_mirror:
                block_index, block_starts = [(base_address, base_address + len(root_mv), 0)], [base_address]
            for spec in specs:
                finding = _scan_spec_from_mv(
                    root_mv, block_index, block_starts, spec,
                    bss_guard_addrs=guard_map.get(spec.entry, ()),
                    arch=eff_arch, max_func_bytes=max_func_bytes, min_bytes=min_bytes,
                )
                if finding is not None and finding.overall_score >= min_score:
                    findings.append(finding)
        finally:
            root_mv.release()

    findings.sort(key=lambda f: (-f.overall_score, -f.size, f.address))
    return findings


def scan_arm32_ollvm_functions(
    source: MemoryMirror | bytes | bytearray | memoryview | mmap.mmap, functions: Any, *,
    base_address: int = 0, bss_guard_map: dict[int, tuple[int, ...]] | None = None,
    min_score: int = 0, min_insns: int = 4, max_func_bytes: int = _DEFAULT_MAX_FUNC_BYTES, thumb: bool | None = None,
) -> list[OllvmFunctionFinding]:
    """Scan ARM32/Thumb functions without decompilation."""
    return scan_arm64_ollvm_functions(
        source, functions, base_address=base_address, bss_guard_map=bss_guard_map,
        min_score=min_score, min_insns=min_insns, max_func_bytes=max_func_bytes, arch="thumb" if thumb is True else "arm32",
    )


def should_shield_decompile(
    finding: OllvmFunctionFinding, *,
    min_size_bytes: int = 8192, min_cff_score: int = 65, extreme_size_bytes: int = 32768, extreme_cff_score: int = 50,
) -> OllvmDecompileGuard:
    """Decide whether a function should be shielded from direct decompilation."""
    if finding.size >= min_size_bytes and finding.cff_score >= min_cff_score:
        shield, sev, act = True, "block", "strip_before_decompile"
        reason = f"Giant high-CFF function ({finding.size} bytes, cff_score={finding.cff_score}); direct decompilation is likely to choke or time out. Use read-only stripping or targeted disassembly first."
    elif finding.size >= extreme_size_bytes and (finding.cff_score >= extreme_cff_score or finding.overall_score >= 70):
        shield, sev, act = True, "block", "strip_before_decompile"
        reason = f"Extreme-size obfuscated function ({finding.size} bytes, cff_score={finding.cff_score}, overall_score={finding.overall_score}); use read-only stripping before invoking the decompiler."
    elif finding.cff_score >= min_cff_score:
        shield, sev, act = False, "warn", "decompile_ok"
        reason = f"High-CFF function (cff_score={finding.cff_score}) but compact ({finding.size} bytes); decompilation should finish though output will be flattened."
    else:
        shield, sev, act, reason = False, "none", "decompile_ok", ""
    return OllvmDecompileGuard(
        shield, sev, act, reason, finding.address, finding.name, finding.size,
        finding.cff_score, finding.bcf_score, finding.mba_score,
        span_bytes=finding.span_bytes if finding.span_bytes is not None else finding.size,
        range_count=finding.range_count,
    )


_SORT_KEYS: dict[str, Any] = {
    "cff": lambda f: (-f.cff_score, -f.overall_score, -f.size, f.address),
    "bcf": lambda f: (-f.bcf_score, -f.overall_score, -f.size, f.address),
    "mba": lambda f: (-f.mba_score, -f.overall_score, -f.size, f.address),
    "size": lambda f: (-f.size, -f.overall_score, f.address),
}


def scan_program_ollvm(
    source: MemoryMirror | bytes | bytearray | memoryview | mmap.mmap, functions: Any, *,
    base_address: int = 0, xref_cache: XrefCache | None = None,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    memory_blocks: Iterable[Any] | None = None, min_bss_reads: int = 5, min_score: int = 30,
    min_insns: int = 4, max_func_bytes: int = _DEFAULT_MAX_FUNC_BYTES, sort_by: str = "overall",
    limit: int = 50, offset: int = 0, shield_min_size: int = 8192, shield_min_cff: int = 65, arch: str = "auto",
) -> dict[str, Any]:
    """Run full zero-decompilation OLLVM radar and return ranked, paginated results."""
    eff_arch = _normalize_radar_arch(arch)
    if eff_arch == "auto":
        eff_arch = _detect_arch_from_functions(functions)
    specs = _extract_function_specs(functions)
    intervals = [(s.entry, s.end, s.name) for s in specs]
    is_mirror = isinstance(source, MemoryMirror)
    bss_report = find_zero_write_bss_guards(
        xref_cache, bss_ranges=bss_ranges, memory_blocks=memory_blocks,
        functions=intervals, mirror=source if is_mirror else None,
        raw_code=None if is_mirror else (source, base_address),
        min_reads=min_bss_reads,
    )
    all_findings = scan_arm64_ollvm_functions(
        source, specs, base_address=base_address, bss_guard_map=bss_report.func_to_guards,
        min_score=0, min_insns=min_insns, max_func_bytes=max_func_bytes, arch=eff_arch,
    )
    all_findings.sort(key=_SORT_KEYS.get(sort_by.strip().lower(), lambda f: (-f.overall_score, -f.size, f.address)))

    guarded = [(f, should_shield_decompile(f, min_size_bytes=shield_min_size, min_cff_score=shield_min_cff)) for f in all_findings]
    filtered = [(f, g) for f, g in guarded if f.overall_score >= min_score]
    safe_offset, safe_limit = max(0, int(offset)), max(0, int(limit))
    return {
        "findings": [{**f.to_dict(), "decompile_guard": g.to_dict()} for f, g in filtered[safe_offset : safe_offset + safe_limit]],
        "bss_guards": [g.to_dict() for g in bss_report.guards],
        "summary": {
            "total_functions_scanned": len(all_findings),
            "flagged_functions": len(filtered),
            "cff_count": sum(f.cff_score >= _TAG_THRESHOLD for f in all_findings),
            "bcf_count": sum(f.bcf_score >= _TAG_THRESHOLD for f in all_findings),
            "mba_count": sum(f.mba_score >= _TAG_THRESHOLD for f in all_findings),
            "shielded_count": sum(g.should_shield for _, g in guarded),
            "bss_guard_count": len(bss_report.guards),
            "max_overall_score": max((f.overall_score for f in all_findings), default=0),
            "max_cff_score": max((f.cff_score for f in all_findings), default=0),
            "max_bcf_score": max((f.bcf_score for f in all_findings), default=0),
            "max_mba_score": max((f.mba_score for f in all_findings), default=0),
        },
        "total": len(filtered), "limit": safe_limit, "offset": safe_offset,
    }
