"""Zero-decompilation global OLLVM obfuscation radar for ARM64 binaries.

Provides three composable layers that operate without invoking the Ghidra
decompiler:

1. **Zero-write ``.bss`` BCF guard detector** (:func:`find_zero_write_bss_guards`):
   Scans the ``GMCPXRF1`` :class:`~ghidra_mcp.xref_cache.XrefCache` CSR index
   over ``.bss`` / uninitialized / zero-initialized data ranges to locate global
   addresses with ``read_count >= min_reads`` and ``write_count == 0``, mapping
   each reading function to the guard addresses it references.
2. **Fast ARM64 raw-byte function scanner** (:func:`scan_arm64_ollvm_functions`):
   Streams 32-bit little-endian instructions directly from a
   :class:`~ghidra_mcp.memory_cache.MemoryMirror` or raw ``bytes``/``memoryview``
   over sorted function intervals (from :class:`~ghidra_mcp.seed_catalog.SeedCatalog`,
   Ghidra ``FunctionManager``, or explicit ``(entry, end, name)`` tuples) using
   O(1) per-function memory to score **CFF**, **BCF**, and **MBA**.
3. **Decompiler choke shield** (:func:`should_shield_decompile`):
   Flags giant high-CFF functions via :class:`OllvmDecompileGuard` so callers
   can apply read-only stripping or targeted disassembly before choking the
   decompiler.
"""

from __future__ import annotations

import bisect
from collections.abc import Iterable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
import mmap
import struct
import sys
from typing import Any

from .memory_cache import (
    MappedBlockMeta,
    MemoryMirror,
    _is_overlay_block,
    _parse_hex_address,
)
from .seed_catalog import SeedCatalog
from .xref_cache import ADDR_MASK, KIND_READ, KIND_WRITE, XrefCache

# ---------------------------------------------------------------------------
# ARM64 instruction bitmasks & constants
# ---------------------------------------------------------------------------

# Unconditional branch / call (imm26)
_B_IMM_MASK = 0xFC000000
_B_IMM_BASE = 0x14000000
_BL_IMM_BASE = 0x94000000

# Indirect call (BLR Xn)
_BLR_MASK = 0xFFFFFC1F
_BLR_BASE = 0xD63F0000

# Conditional branch (B.cond imm19)
_BCOND_MASK = 0xFF000010
_BCOND_BASE = 0x54000000

# Compare and branch (CBZ / CBNZ imm19)
_CBZ_MASK = 0x7E000000
_CBZ_BASE = 0x34000000

# Test bit and branch (TBZ / TBNZ imm14)
_TBZ_MASK = 0x7E000000
_TBZ_BASE = 0x36000000
# TBZ/TBNZ testing bit #0 specifically (b5=0, b40=0)
_TBZ_BIT0_MASK = 0xFEF80000

# Conditional select (CSEL / CSINC / CSINV / CSNEG)
_CSEL_MASK = 0x3FE00800
_CSEL_BASE = 0x1A800000

# Move wide (MOVN / MOVZ / MOVK)
_MOV_WIDE_MASK = 0x7F800000
_MOVN_BASE = 0x12800000
_MOVZ_BASE = 0x52800000
_MOVK_BASE = 0x72800000

# Compare (CMP / CMN)
_CMP_IMM_MASK = 0x7F80001F
_CMP_IMM_BASE = 0x7100001F
_CMN_IMM_BASE = 0x3100001F

_CMP_REG_MASK = 0x7F20001F
_CMP_REG_BASE = 0x6B00001F
_CMN_REG_BASE = 0x2B00001F

_CMP_EXT_MASK = 0x7FE0001F
_CMP_EXT_BASE = 0x6B20001F
_CMN_EXT_BASE = 0x2B20001F

# BCF opaque-predicate primitives
# SUB/SUBS (imm): sf 1 S 100010 sh(0) imm12(1) Rn Rd
_SUB_IMM_UNSHIFTED_MASK = 0x5FC00000
_SUB_IMM_UNSHIFTED_BASE = 0x51000000
# MUL (MADD Rd, Rn, Rm, XZR/WZR)
_MUL_MASK = 0x7FE0FC00
_MUL_BASE = 0x1B007C00
# AND / ANDS (TST) Rd, Rn, #1 (immr=0, imms=0; N==sf: 0 for 32-bit, 1 for 64-bit)
_AND_IMM1_MASK = 0x1FBFFC00
_AND_IMM1_BASE = 0x12000000

# MBA bitwise / arithmetic primitives
# Logical (shifted register): AND, BIC, ORR, ORN, EOR, EON, ANDS, BICS
_LOGICAL_REG_MASK = 0x1F000000
_LOGICAL_REG_BASE = 0x0A000000
# Plain register MOV: ORR Rd, XZR/WZR, Rm (shift=0, imm6=0, Rn=31)
_MOV_REG_MASK = 0x7FE0FFE0
_MOV_REG_BASE = 0x2A0003E0

# Logical (immediate): AND, ORR, EOR, ANDS
_LOGICAL_IMM_MASK = 0x1F800000
_LOGICAL_IMM_BASE = 0x12000000
# Plain immediate MOV: ORR Rd, XZR/WZR, #imm
_MOV_IMM_MASK = 0x7F8003E0
_MOV_IMM_BASE = 0x320003E0

# ADD / SUB (shifted register)
_ADDSUB_REG_MASK = 0x1F200000
_ADDSUB_REG_BASE = 0x0B000000
# ADD / SUB (extended register)
_ADDSUB_EXT_MASK = 0x1FE00000
_ADDSUB_EXT_BASE = 0x0B200000
# ADD / SUB (immediate)
_ADDSUB_IMM_MASK = 0x1F800000
_ADDSUB_IMM_BASE = 0x11000000

# Top-level AArch64 Loads & Stores group: bits [27, 25] == (1, 0)
_LDST_MASK = 0x0A000000
_LDST_BASE = 0x08000000

# Heavy-hitter table capacity (Misra-Gries O(1) memory per function)
_HEAVY_HITTER_K = 16
_MOV_PAIR_WINDOW = 8
_OPAQUE_WINDOW = 8
_DEFAULT_MAX_UNBOUNDED_SPAN = 1024 * 1024  # 1 MiB
_DEFAULT_MAX_FUNC_BYTES = 2 * 1024 * 1024  # 2 MiB
_TAG_THRESHOLD = 50

_BSS_NAME_TOKENS = (".bss", "__bss", ".sbss", ".tbss", "__common", "bss")
_ZERO_DATA_NAME_TOKENS = (".data", "__data")


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BssGuardCandidate:
    """Zero-write ``.bss`` / zero-initialized global guard referenced as a BCF predicate."""

    address: int
    block_name: str
    read_count: int
    write_count: int = 0
    reader_functions: tuple[int, ...] = ()
    sample_readers: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "address_int": self.address,
            "block_name": self.block_name,
            "read_count": self.read_count,
            "write_count": self.write_count,
            "reader_function_count": len(self.reader_functions),
            "reader_functions": [f"0x{addr:x}" for addr in self.reader_functions],
            "sample_readers": [f"0x{addr:x}" for addr in self.sample_readers],
        }


@dataclass(frozen=True, slots=True)
class BssGuardReport:
    """Global zero-write ``.bss`` BCF guard scan result."""

    guards: tuple[BssGuardCandidate, ...]
    func_to_guards: dict[int, tuple[int, ...]]
    bss_ranges: tuple[tuple[int, int, str], ...]
    scanned_targets: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "guards": [g.to_dict() for g in self.guards],
            "func_to_guards": {
                f"0x{fn_addr:x}": [f"0x{g:x}" for g in g_addrs]
                for fn_addr, g_addrs in sorted(self.func_to_guards.items())
            },
            "bss_ranges": [
                {"start": f"0x{s:x}", "end": f"0x{e:x}", "name": name}
                for s, e, name in self.bss_ranges
            ],
            "scanned_targets": self.scanned_targets,
        }


@dataclass(frozen=True, slots=True)
class OllvmFunctionFinding:
    """Per-function ARM64 OLLVM obfuscation finding (zero decompilation)."""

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

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "end_address": f"0x{self.end_address:x}",
            "address_int": self.address,
            "size": self.size,
            "name": self.name,
            "insn_count": self.insn_count,
            "cff_score": self.cff_score,
            "bcf_score": self.bcf_score,
            "mba_score": self.mba_score,
            "overall_score": self.overall_score,
            "tags": list(self.tags),
            "metrics": {
                "backedge_count": self.backedge_count,
                "top1_backedge_count": self.top1_backedge_count,
                "top1_backedge_ratio": round(self.top1_backedge_ratio, 4),
                "dispatcher_candidates": [f"0x{a:x}" for a in self.dispatcher_candidates],
                "csel_count": self.csel_count,
                "state_const_count": self.state_const_count,
                "cmp_bcond_count": self.cmp_bcond_count,
                "bss_guard_addrs": [f"0x{a:x}" for a in self.bss_guard_addrs],
                "opaque_predicate_count": self.opaque_predicate_count,
                "bitwise_count": self.bitwise_count,
                "arith_count": self.arith_count,
                "mem_op_count": self.mem_op_count,
                "call_count": self.call_count,
                "mba_density": round(self.mba_density, 4),
            },
        }


@dataclass(frozen=True, slots=True)
class OllvmDecompileGuard:
    """Decompiler choke-shield decision for an obfuscated function."""

    should_shield: bool
    severity: str  # "none" | "warn" | "block"
    recommended_action: str  # "decompile_ok" | "strip_before_decompile"
    reason: str
    function_address: int
    function_name: str
    function_size: int
    cff_score: int
    bcf_score: int
    mba_score: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "should_shield": self.should_shield,
            "severity": self.severity,
            "recommended_action": self.recommended_action,
            "reason": self.reason,
            "function_address": f"0x{self.function_address:x}",
            "function_name": self.function_name,
            "function_size": self.function_size,
            "cff_score": self.cff_score,
            "bcf_score": self.bcf_score,
            "mba_score": self.mba_score,
        }


# ---------------------------------------------------------------------------
# Address / block / function-interval extraction helpers
# ---------------------------------------------------------------------------


def _coerce_addr(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        return _parse_hex_address(value)
    get_offset = getattr(value, "getOffset", None)
    if callable(get_offset):
        try:
            off = int(get_offset())
            return off if off >= 0 else None
        except Exception:
            return None
    return None


def _is_bss_block_name(name: str) -> bool:
    low = name.strip().lower()
    if not low:
        return False
    return any(tok in low for tok in _BSS_NAME_TOKENS)


def _is_data_block_name(name: str) -> bool:
    low = name.strip().lower()
    if not low:
        return False
    if "rodata" in low or "const" in low:
        return False
    return any(tok in low for tok in _ZERO_DATA_NAME_TOKENS)


def extract_bss_ranges(
    memory_blocks: Iterable[Any] | None = None,
    *,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    include_zero_data: bool = True,
) -> tuple[tuple[int, int, str, bool], ...]:
    """Normalize ``.bss`` / uninitialized / zero-initialized data ranges.

    Returns a sorted tuple of ``(start, end, name, verify_zero_in_mirror)``
    where ``verify_zero_in_mirror`` is ``True`` for initialized ``.data``
    blocks whose individual global slots should be verified as zero when a
    :class:`MemoryMirror` is available.
    """

    collected: list[tuple[int, int, str, bool]] = []

    if bss_ranges:
        for item in bss_ranges:
            if len(item) == 2:
                s, e = int(item[0]), int(item[1])
                name = ".bss"
            else:
                s, e, name = int(item[0]), int(item[1]), str(item[2])
            if e > s:
                collected.append((s, e, name, False))

    if memory_blocks is not None:
        for blk in memory_blocks:
            name = ""
            start: int | None = None
            end: int | None = None
            initialized: bool | None = None
            writable: bool | None = None
            executable: bool | None = None
            zero_init_hint = False

            if isinstance(blk, dict):
                name = str(blk.get("name", "") or "")
                start = _coerce_addr(blk.get("start"))
                end = _coerce_addr(blk.get("end"))
                if end is None and start is not None and blk.get("size") is not None:
                    end = start + int(blk["size"])
                if "initialized" in blk:
                    initialized = bool(blk["initialized"])
                if "writable" in blk:
                    writable = bool(blk["writable"])
                if "executable" in blk:
                    executable = bool(blk["executable"])
                zero_init_hint = bool(blk.get("zero_initialized", False))
            elif isinstance(blk, MappedBlockMeta):
                if _is_overlay_block(blk):
                    continue
                start = _parse_hex_address(blk.start_text)
                end = (start + blk.size) if start is not None else None
                name = blk.space_name or ""
            elif isinstance(blk, tuple) and len(blk) >= 2:
                start = _coerce_addr(blk[0])
                end = _coerce_addr(blk[1])
                name = str(blk[2]) if len(blk) >= 3 else ".bss"
                initialized = False
            else:
                # Ghidra MemoryBlock duck typing
                get_name = getattr(blk, "getName", None)
                get_start = getattr(blk, "getStart", None)
                get_end = getattr(blk, "getEnd", None)
                get_size = getattr(blk, "getSize", None)
                is_init = getattr(blk, "isInitialized", None)
                is_write = getattr(blk, "isWrite", None)
                is_exec = getattr(blk, "isExecute", None)
                if callable(get_name):
                    name = str(get_name() or "")
                if callable(get_start):
                    start = _coerce_addr(get_start())
                if callable(get_end):
                    raw_end = _coerce_addr(get_end())
                    # Ghidra MemoryBlock.getEnd() is inclusive
                    if raw_end is not None:
                        end = raw_end + 1
                if end is None and start is not None and callable(get_size):
                    end = start + int(get_size())
                if callable(is_init):
                    initialized = bool(is_init())
                if callable(is_write):
                    writable = bool(is_write())
                if callable(is_exec):
                    executable = bool(is_exec())

            if start is None or end is None or end <= start:
                continue
            if executable is True:
                continue

            if _is_bss_block_name(name) or (initialized is False and writable is not False) or zero_init_hint:
                collected.append((start, end, name or ".bss", False))
            elif include_zero_data and _is_data_block_name(name) and writable is not False:
                collected.append((start, end, name or ".data", True))

    if not collected:
        return ()
    collected.sort(key=lambda item: (item[0], item[1]))
    # Deduplicate identical ranges (preferring non-verify-zero)
    deduped: list[tuple[int, int, str, bool]] = []
    for item in collected:
        if deduped and deduped[-1][0] == item[0] and deduped[-1][1] == item[1]:
            if deduped[-1][3] and not item[3]:
                deduped[-1] = item
            continue
        deduped.append(item)
    return tuple(deduped)


def extract_function_intervals(
    functions: Any,
    *,
    max_unbounded_span: int = _DEFAULT_MAX_UNBOUNDED_SPAN,
) -> list[tuple[int, int, str]]:
    """Extract sorted ``(entry, end, name)`` intervals from multiple sources.

    Supports:
    - :class:`~ghidra_mcp.seed_catalog.SeedCatalog` (``.mcp_seeds.json``)
    - Ghidra ``FunctionManager`` (duck-typed via ``getFunctions(True)``)
    - Sequences of ``(entry, end, name)`` or ``(entry, end)`` tuples
    """

    if functions is None:
        return []

    raw: list[tuple[int, int | None, str]] = []

    if isinstance(functions, SeedCatalog):
        for fn in functions.functions:
            raw.append((int(fn.entry), int(fn.end) if fn.end is not None else None, fn.name))
    elif hasattr(functions, "getFunctions") and callable(functions.getFunctions):
        # Ghidra FunctionManager
        it = functions.getFunctions(True)
        for fn in it:
            is_ext = getattr(fn, "isExternal", None)
            if callable(is_ext) and is_ext():
                continue
            entry = _coerce_addr(fn.getEntryPoint()) if hasattr(fn, "getEntryPoint") else None
            if entry is None:
                continue
            end: int | None = None
            get_body = getattr(fn, "getBody", None)
            if callable(get_body):
                body = get_body()
                if body is not None and hasattr(body, "getMaxAddress"):
                    max_addr = _coerce_addr(body.getMaxAddress())
                    if max_addr is not None and max_addr >= entry:
                        end = max_addr + 1
            get_name = getattr(fn, "getName", None)
            name = str(get_name()) if callable(get_name) else f"FUN_{entry:x}"
            raw.append((entry, end, name))
    else:
        for item in functions:
            if isinstance(item, tuple) or isinstance(item, list):
                entry = int(item[0])
                end = int(item[1]) if len(item) >= 2 and item[1] is not None else None
                name = str(item[2]) if len(item) >= 3 and item[2] else f"FUN_{entry:x}"
                raw.append((entry, end, name))
            elif hasattr(item, "getEntryPoint") and callable(item.getEntryPoint):
                is_ext = getattr(item, "isExternal", None)
                if callable(is_ext) and is_ext():
                    continue
                entry = _coerce_addr(item.getEntryPoint())
                if entry is None:
                    continue
                end = None
                get_body = getattr(item, "getBody", None)
                if callable(get_body):
                    body = get_body()
                    if body is not None and hasattr(body, "getMaxAddress"):
                        max_addr = _coerce_addr(body.getMaxAddress())
                        if max_addr is not None and max_addr >= entry:
                            end = max_addr + 1
                get_name = getattr(item, "getName", None)
                name = str(get_name()) if callable(get_name) else f"FUN_{entry:x}"
                raw.append((entry, end, name))
            elif hasattr(item, "entry"):
                entry = int(item.entry)
                raw_end = getattr(item, "end", None)
                end = int(raw_end) if raw_end is not None else None
                name = str(getattr(item, "name", "") or f"FUN_{entry:x}")
                raw.append((entry, end, name))

    if not raw:
        return []

    raw.sort(key=lambda t: t[0])
    resolved: list[tuple[int, int, str]] = []
    n = len(raw)
    for i, (entry, end, name) in enumerate(raw):
        if end is None or end <= entry:
            if i + 1 < n and raw[i + 1][0] > entry:
                end = min(raw[i + 1][0], entry + max_unbounded_span)
            else:
                continue
        if end > entry:
            resolved.append((entry, end, name or f"FUN_{entry:x}"))
    return resolved


def _resolve_enclosing_function(
    addr: int,
    func_starts: list[int],
    intervals: list[tuple[int, int, str]],
) -> int | None:
    if not func_starts:
        return None
    idx = bisect.bisect_right(func_starts, addr) - 1
    if idx < 0:
        return None
    entry, end, _ = intervals[idx]
    return entry if entry <= addr < end else None


def _is_zero_u32_in_mirror(
    addr: int,
    block_index: list[tuple[int, int, int]],
    block_starts: list[int],
    mm: mmap.mmap | memoryview,
) -> bool:
    """Return True if the 4-byte word at ``addr`` in ``mm`` is 0 (or unmapped)."""

    idx = bisect.bisect_right(block_starts, addr) - 1
    if idx < 0:
        return False
    b_start, b_end, file_off = block_index[idx]
    if addr < b_start or addr + 4 > b_end:
        return False
    val = struct.unpack_from("<I", mm, file_off + (addr - b_start))[0]
    return val == 0


def _build_mirror_block_index(mirror: MemoryMirror) -> tuple[list[tuple[int, int, int]], list[int]]:
    has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
    blocks: list[tuple[int, int, int]] = []
    for blk in mirror.blocks:
        if blk.size <= 0:
            continue
        if has_non_overlay and _is_overlay_block(blk):
            continue
        start = _parse_hex_address(blk.start_text)
        if start is None:
            continue
        blocks.append((start, start + blk.size, blk.file_offset))
    blocks.sort(key=lambda b: b[0])
    starts = [b[0] for b in blocks]
    return blocks, starts


# ---------------------------------------------------------------------------
# 1. Zero-write .bss BCF Guard Detector
# ---------------------------------------------------------------------------


def find_zero_write_bss_guards(
    xref_cache: XrefCache | None,
    *,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    memory_blocks: Iterable[Any] | None = None,
    functions: Any = None,
    mirror: MemoryMirror | None = None,
    min_reads: int = 5,
    include_zero_data: bool = True,
    max_sample_readers: int = 16,
) -> BssGuardReport:
    """Detect zero-write ``.bss`` / zero-initialized globals used as BCF guards.

    Inspects the sorted CSR ``_to_keys`` / ``_to_rowptr`` / ``_to_edges`` arrays
    in :class:`~ghidra_mcp.xref_cache.XrefCache` directly over the resolved
    ``.bss`` / zero-init ranges so runtime is ``O(log N + K)`` in the number of
    referenced ``.bss`` targets.
    """

    norm_ranges = extract_bss_ranges(
        memory_blocks,
        bss_ranges=bss_ranges,
        include_zero_data=include_zero_data,
    )
    plain_ranges = tuple((s, e, name) for s, e, name, _ in norm_ranges)

    if xref_cache is None or not norm_ranges or min_reads <= 0:
        return BssGuardReport(
            guards=(),
            func_to_guards={},
            bss_ranges=plain_ranges,
            scanned_targets=0,
        )

    if getattr(xref_cache, "_closed", False):
        raise ValueError("XrefCache is closed")

    intervals = extract_function_intervals(functions) if functions is not None else []
    func_starts = [iv[0] for iv in intervals]

    to_keys = xref_cache._to_keys
    to_rowptr = xref_cache._to_rowptr
    to_edges = xref_cache._to_edges
    n_to = xref_cache.unique_target_count

    if n_to == 0:
        return BssGuardReport(
            guards=(),
            func_to_guards={},
            bss_ranges=plain_ranges,
            scanned_targets=0,
        )

    block_index: list[tuple[int, int, int]] = []
    block_starts: list[int] = []
    needs_mirror = mirror is not None and any(verify for _, _, _, verify in norm_ranges)
    if needs_mirror and mirror is not None:
        block_index, block_starts = _build_mirror_block_index(mirror)

    guards: list[BssGuardCandidate] = []
    func_map_sets: dict[int, set[int]] = {}
    scanned_targets = 0
    seen_targets: set[int] = set()

    lease_ctx = mirror.lease() if (needs_mirror and mirror is not None) else nullcontext(None)
    with lease_ctx as mm:
        for start, end, block_name, verify_zero in norm_ranges:
            lo = bisect.bisect_left(to_keys, start & ADDR_MASK)
            hi = bisect.bisect_left(to_keys, end & ADDR_MASK)
            for idx in range(lo, hi):
                target_addr = int(to_keys[idx])
                if target_addr in seen_targets:
                    continue
                seen_targets.add(target_addr)
                scanned_targets += 1

                edge_start = int(to_rowptr[idx])
                edge_end = int(to_rowptr[idx + 1])
                if edge_end - edge_start < min_reads:
                    continue

                read_count = 0
                has_write = False
                sample_readers: list[int] = []
                reader_funcs_set: set[int] = set()

                for pos in range(edge_start, edge_end):
                    packed = int(to_edges[pos])
                    kind = (packed >> 56) & 0xFF
                    if kind == KIND_WRITE:
                        has_write = True
                        break
                    if kind == KIND_READ:
                        read_count += 1
                        from_addr = packed & ADDR_MASK
                        if len(sample_readers) < max_sample_readers:
                            sample_readers.append(from_addr)
                        if intervals:
                            fn_entry = _resolve_enclosing_function(
                                from_addr, func_starts, intervals
                            )
                            if fn_entry is not None:
                                reader_funcs_set.add(fn_entry)

                if has_write or read_count < min_reads:
                    continue

                if verify_zero:
                    if mm is None or not _is_zero_u32_in_mirror(
                        target_addr, block_index, block_starts, mm
                    ):
                        continue

                sorted_funcs = tuple(sorted(reader_funcs_set))
                for fn_entry in sorted_funcs:
                    func_map_sets.setdefault(fn_entry, set()).add(target_addr)

                guards.append(
                    BssGuardCandidate(
                        address=target_addr,
                        block_name=block_name,
                        read_count=read_count,
                        write_count=0,
                        reader_functions=sorted_funcs,
                        sample_readers=tuple(sample_readers),
                    )
                )

    guards.sort(key=lambda g: (-g.read_count, g.address))
    func_to_guards = {
        fn_entry: tuple(sorted(g_set))
        for fn_entry, g_set in func_map_sets.items()
    }
    return BssGuardReport(
        guards=tuple(guards),
        func_to_guards=func_to_guards,
        bss_ranges=plain_ranges,
        scanned_targets=scanned_targets,
    )


# ---------------------------------------------------------------------------
# 2. Fast ARM64 Raw-Byte Function Obfuscation Scanner
# ---------------------------------------------------------------------------


def _is_high_entropy_u32(val: int) -> bool:
    """Fast O(1) heuristic distinguishing random OLLVM 32-bit state IDs from simple constants."""

    lo = val & 0xFFFF
    hi = (val >> 16) & 0xFFFF
    if lo == 0 or hi == 0 or lo == 0xFFFF or hi == 0xFFFF:
        return False
    pop = val.bit_count()
    if pop < 8 or pop > 24:
        return False
    b0 = val & 0xFF
    b1 = (val >> 8) & 0xFF
    b2 = (val >> 16) & 0xFF
    b3 = (val >> 24) & 0xFF
    # Reject 4-char printable ASCII tags (e.g. "ABCD", "ELF\0")
    if (
        0x20 <= b0 <= 0x7E
        and 0x20 <= b1 <= 0x7E
        and 0x20 <= b2 <= 0x7E
        and 0x20 <= b3 <= 0x7E
    ):
        return False
    # Require at least 3 distinct bytes to exclude repeating masks like 0x55555555
    distinct = 1
    if b1 != b0:
        distinct += 1
    if b2 != b0 and b2 != b1:
        distinct += 1
    if b3 != b0 and b3 != b1 and b3 != b2:
        distinct += 1
    return distinct >= 3


def _score_cff(
    *,
    insn_count: int,
    top1_backedge_count: int,
    top1_backedge_ratio: float,
    state_const_count: int,
    csel_count: int,
    csel_mux_count: int,
    cmp_bcond_count: int,
) -> int:
    inv_n = 1.0 / max(insn_count, 1)

    # 1. Backedge convergence onto a central dispatcher (0..40)
    if top1_backedge_count >= 3:
        vol_factor = min(1.0, (top1_backedge_count - 2) / 10.0)
        ratio_factor = min(1.0, max(0.0, (top1_backedge_ratio - 0.15) / 0.55))
        backedge_pts = round(40.0 * vol_factor * (0.35 + 0.65 * ratio_factor))
    else:
        backedge_pts = 0

    # 2. High-entropy 32-bit MOVZ/MOVN + MOVK state constants (0..30)
    if state_const_count >= 2:
        count_score = min(1.0, (state_const_count - 1) / 11.0)
        density_score = min(1.0, (state_const_count * inv_n) / 0.04)
        state_const_pts = round(30.0 * (0.65 * count_score + 0.35 * density_score))
    else:
        state_const_pts = 0

    # 3. CSEL/CSINC/CSINV/CSNEG state-mux idioms (0..18)
    effective_csel = csel_mux_count + 0.25 * (csel_count - csel_mux_count)
    if effective_csel >= 2.0:
        csel_density = effective_csel * inv_n
        csel_pts = round(
            18.0
            * min(1.0, (effective_csel - 1.0) / 7.0)
            * min(1.0, 0.4 + 0.6 * (csel_density / 0.025))
        )
    else:
        csel_pts = 0

    # 4. CMP/CMN + B.cond dispatcher chain density (0..18)
    if cmp_bcond_count >= 4:
        cmp_density = cmp_bcond_count * inv_n
        dispatch_pts = round(
            18.0
            * min(1.0, (cmp_bcond_count - 3) / 12.0)
            * min(1.0, cmp_density / 0.08)
        )
    else:
        dispatch_pts = 0

    raw = backedge_pts + state_const_pts + csel_pts + dispatch_pts
    active_signals = (
        (1 if backedge_pts > 0 else 0)
        + (1 if state_const_pts > 0 else 0)
        + (1 if csel_pts > 0 else 0)
        + (1 if dispatch_pts > 0 else 0)
    )
    # Dampen single-signal functions (e.g., crypto constant tables or plain if-else chains)
    if active_signals == 1:
        if backedge_pts > 0:
            raw = min(raw, 35)
        else:
            raw = min(raw, 25)

    return min(100, max(0, raw))


def _score_bcf(*, bss_guard_count: int, opaque_predicate_count: int) -> int:
    if bss_guard_count == 0 and opaque_predicate_count == 0:
        return 0
    bss_pts = 0
    if bss_guard_count == 1:
        bss_pts = 55
    elif bss_guard_count == 2:
        bss_pts = 70
    elif bss_guard_count >= 3:
        bss_pts = 80

    opaque_pts = 0
    if opaque_predicate_count == 1:
        opaque_pts = 40
    elif opaque_predicate_count == 2:
        opaque_pts = 60
    elif opaque_predicate_count == 3:
        opaque_pts = 75
    elif opaque_predicate_count >= 4:
        opaque_pts = 85

    return min(100, bss_pts + opaque_pts)


def _score_mba(
    *,
    insn_count: int,
    bitwise_count: int,
    arith_count: int,
    mem_op_count: int,
    call_count: int,
) -> int:
    alu_count = bitwise_count + arith_count
    if insn_count < 12 or bitwise_count < 4 or alu_count < 8:
        return 0
    mba_density = alu_count / insn_count
    bitwise_ratio = bitwise_count / insn_count
    alu_to_io = alu_count / max(mem_op_count + call_count * 2, 1)

    density_pts = min(1.0, max(0.0, (mba_density - 0.30) / 0.45))
    bitwise_pts = min(1.0, max(0.0, (bitwise_ratio - 0.12) / 0.28))
    io_pts = min(1.0, max(0.0, (alu_to_io - 2.0) / 8.0))
    mix_bonus = 1.0 if (bitwise_count >= 4 and arith_count >= 2) else 0.7

    score = int(round(100.0 * mix_bonus * (0.40 * density_pts + 0.30 * bitwise_pts + 0.30 * io_pts)))
    return min(100, max(0, score))


def _scan_arm64_function_words(
    words: Sequence[int] | memoryview,
    *,
    entry: int,
    end: int,
    name: str,
    bss_guard_addrs: tuple[int, ...],
) -> OllvmFunctionFinding:
    """Single-pass O(1)-memory ARM64 obfuscation scanner over a function's u32 words."""

    insn_count = len(words)
    backedge_count = 0
    heavy_hitters: dict[int, int] = {}
    csel_count = 0
    csel_mux_count = 0
    state_const_count = 0
    cmp_bcond_count = 0
    opaque_predicate_count = 0
    bitwise_count = 0
    arith_count = 0
    mem_op_count = 0
    call_count = 0

    # Fixed O(1) register tracking for 32-bit MOVZ/MOVN + MOVK state constants
    mov_idx = [-100] * 31
    mov_hw = [-1] * 31
    mov_val = [0] * 31

    # Sliding window indices & register dependencies for CMP+B.cond and BCF opaque predicates
    last_cmp_idx = -100
    last_cmp_rn = -1
    last_sub1_idx = -100
    last_sub1_rd = -1
    last_sub1_rn = -1
    last_mul_idx = -100
    last_mul_rd = -1
    last_and1_idx = -100
    last_and1_rd = -1
    last_and1_sets_flags = False

    pc = entry
    for idx, word in enumerate(words):
        # --- 1. Loads & Stores (single-mask fast path for MBA denominator) ---
        if (word & _LDST_MASK) == _LDST_BASE:
            mem_op_count += 1
            pc += 4
            continue

        # --- 2. Unconditional B / BL ---
        b_op = word & _B_IMM_MASK
        if b_op == _B_IMM_BASE:
            imm26 = word & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            target = pc + (imm26 << 2)
            if entry <= target < pc:
                backedge_count += 1
                prev = heavy_hitters.get(target)
                if prev is not None:
                    heavy_hitters[target] = prev + 1
                elif len(heavy_hitters) < _HEAVY_HITTER_K:
                    heavy_hitters[target] = 1
                else:
                    to_del = []
                    for k, v in heavy_hitters.items():
                        if v <= 1:
                            to_del.append(k)
                        else:
                            heavy_hitters[k] = v - 1
                    for k in to_del:
                        del heavy_hitters[k]
            pc += 4
            continue
        if b_op == _BL_IMM_BASE:
            call_count += 1
            pc += 4
            continue

        # --- 3. Conditional branch B.cond ---
        if (word & _BCOND_MASK) == _BCOND_BASE:
            imm19 = (word >> 5) & 0x7FFFF
            if imm19 & 0x40000:
                imm19 -= 0x80000
            target = pc + (imm19 << 2)
            if entry <= target < pc:
                backedge_count += 1
                prev = heavy_hitters.get(target)
                if prev is not None:
                    heavy_hitters[target] = prev + 1
                elif len(heavy_hitters) < _HEAVY_HITTER_K:
                    heavy_hitters[target] = 1
                else:
                    to_del = []
                    for k, v in heavy_hitters.items():
                        if v <= 1:
                            to_del.append(k)
                        else:
                            heavy_hitters[k] = v - 1
                    for k in to_del:
                        del heavy_hitters[k]
            if idx - last_cmp_idx <= 2:
                cmp_bcond_count += 1
            # Require strict instruction order (SUB #1 -> MUL -> ANDS #1 -> B.cond) & register dependency
            if (
                last_and1_idx > last_mul_idx > last_sub1_idx >= 0
                and 0 < idx - last_and1_idx <= 4
                and last_and1_idx - last_mul_idx <= _OPAQUE_WINDOW
                and last_mul_idx - last_sub1_idx <= _OPAQUE_WINDOW
                and (
                    last_and1_sets_flags
                    or (last_cmp_idx > last_and1_idx and idx - last_cmp_idx <= 2 and last_cmp_rn == last_and1_rd)
                )
            ):
                opaque_predicate_count += 1
                last_and1_idx = -100
                last_and1_rd = -1
                last_and1_sets_flags = False
                last_mul_idx = -100
                last_mul_rd = -1
                last_sub1_idx = -100
                last_sub1_rd = -1
                last_sub1_rn = -1
            pc += 4
            continue

        # --- 4. CBZ / CBNZ ---
        if (word & _CBZ_MASK) == _CBZ_BASE:
            imm19 = (word >> 5) & 0x7FFFF
            if imm19 & 0x40000:
                imm19 -= 0x80000
            target = pc + (imm19 << 2)
            if entry <= target < pc:
                backedge_count += 1
                prev = heavy_hitters.get(target)
                if prev is not None:
                    heavy_hitters[target] = prev + 1
                elif len(heavy_hitters) < _HEAVY_HITTER_K:
                    heavy_hitters[target] = 1
                else:
                    to_del = []
                    for k, v in heavy_hitters.items():
                        if v <= 1:
                            to_del.append(k)
                        else:
                            heavy_hitters[k] = v - 1
                    for k in to_del:
                        del heavy_hitters[k]
            cbz_rt = word & 0x1F
            if (
                last_and1_idx > last_mul_idx > last_sub1_idx >= 0
                and 0 < idx - last_and1_idx <= 4
                and last_and1_idx - last_mul_idx <= _OPAQUE_WINDOW
                and last_mul_idx - last_sub1_idx <= _OPAQUE_WINDOW
                and cbz_rt == last_and1_rd
            ):
                opaque_predicate_count += 1
                last_and1_idx = -100
                last_and1_rd = -1
                last_and1_sets_flags = False
                last_mul_idx = -100
                last_mul_rd = -1
                last_sub1_idx = -100
                last_sub1_rd = -1
                last_sub1_rn = -1
            pc += 4
            continue

        # --- 5. TBZ / TBNZ ---
        if (word & _TBZ_MASK) == _TBZ_BASE:
            imm14 = (word >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            target = pc + (imm14 << 2)
            if entry <= target < pc:
                backedge_count += 1
                prev = heavy_hitters.get(target)
                if prev is not None:
                    heavy_hitters[target] = prev + 1
                elif len(heavy_hitters) < _HEAVY_HITTER_K:
                    heavy_hitters[target] = 1
                else:
                    to_del = []
                    for k, v in heavy_hitters.items():
                        if v <= 1:
                            to_del.append(k)
                        else:
                            heavy_hitters[k] = v - 1
                    for k in to_del:
                        del heavy_hitters[k]
            # TBZ/TBNZ bit #0 immediately after SUB #1 + MUL on the same register is an OLLVM BCF opaque predicate
            if (word & _TBZ_BIT0_MASK) == _TBZ_BASE:
                tbz_rt = word & 0x1F
                if (
                    last_mul_idx > last_sub1_idx >= 0
                    and 0 < idx - last_mul_idx <= _OPAQUE_WINDOW
                    and last_mul_idx - last_sub1_idx <= _OPAQUE_WINDOW
                    and tbz_rt == last_mul_rd
                ):
                    opaque_predicate_count += 1
                    last_mul_idx = -100
                    last_mul_rd = -1
                    last_sub1_idx = -100
                    last_sub1_rd = -1
                    last_sub1_rn = -1
            pc += 4
            continue

        # --- 6. Indirect call BLR ---
        if (word & _BLR_MASK) == _BLR_BASE:
            call_count += 1
            pc += 4
            continue

        # --- 7. CSEL / CSINC / CSINV / CSNEG ---
        if (word & _CSEL_MASK) == _CSEL_BASE:
            csel_count += 1
            rn = (word >> 5) & 0x1F
            rm = (word >> 16) & 0x1F
            if rn != 31 and rm != 31:
                csel_mux_count += 1
            pc += 4
            continue

        # --- 8. MOVZ / MOVN / MOVK (32-bit state constants) ---
        mw_op = word & _MOV_WIDE_MASK
        if mw_op == _MOVZ_BASE or mw_op == _MOVN_BASE:
            rd = word & 0x1F
            if rd < 31:
                hw = (word >> 21) & 0x3
                imm16 = (word >> 5) & 0xFFFF
                if hw < 2:
                    val = (imm16 << (hw * 16))
                    if mw_op == _MOVN_BASE:
                        val = (~val) & 0xFFFFFFFF
                    mov_idx[rd] = idx
                    mov_hw[rd] = hw
                    mov_val[rd] = val
            pc += 4
            continue
        if mw_op == _MOVK_BASE:
            rd = word & 0x1F
            if rd < 31:
                hw = (word >> 21) & 0x3
                if hw < 2 and idx - mov_idx[rd] <= _MOV_PAIR_WINDOW and mov_hw[rd] != hw and mov_hw[rd] >= 0:
                    imm16 = (word >> 5) & 0xFFFF
                    shift = hw * 16
                    combined = (mov_val[rd] & ~(0xFFFF << shift)) | (imm16 << shift)
                    if _is_high_entropy_u32(combined):
                        state_const_count += 1
                    mov_hw[rd] = -1
            pc += 4
            continue

        # --- 9. MUL (MADD Rd, Rn, Rm, XZR/WZR) for BCF opaque predicate ---
        if (word & _MUL_MASK) == _MUL_BASE:
            mul_rd = word & 0x1F
            mul_rn = (word >> 5) & 0x1F
            mul_rm = (word >> 16) & 0x1F
            if (
                last_sub1_idx >= 0
                and 0 < idx - last_sub1_idx <= _OPAQUE_WINDOW
                and last_sub1_rd in (mul_rn, mul_rm)
            ):
                last_mul_idx = idx
                last_mul_rd = mul_rd
            pc += 4
            continue

        # --- 10. CMP / CMN (before ADD/SUB so CMP isn't counted as MBA) ---
        cmp_imm = word & _CMP_IMM_MASK
        if cmp_imm == _CMP_IMM_BASE or cmp_imm == _CMN_IMM_BASE:
            last_cmp_idx = idx
            last_cmp_rn = (word >> 5) & 0x1F
            pc += 4
            continue
        cmp_reg = word & _CMP_REG_MASK
        if cmp_reg == _CMP_REG_BASE or cmp_reg == _CMN_REG_BASE:
            last_cmp_idx = idx
            last_cmp_rn = (word >> 5) & 0x1F
            pc += 4
            continue
        cmp_ext = word & _CMP_EXT_MASK
        if cmp_ext == _CMP_EXT_BASE or cmp_ext == _CMN_EXT_BASE:
            last_cmp_idx = idx
            last_cmp_rn = (word >> 5) & 0x1F
            pc += 4
            continue

        # --- 11. Logical (shifted register): AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS ---
        if (word & _LOGICAL_REG_MASK) == _LOGICAL_REG_BASE:
            if (word & _MOV_REG_MASK) != _MOV_REG_BASE:
                bitwise_count += 1
            pc += 4
            continue

        # --- 12. Logical (immediate): AND/ORR/EOR/ANDS ---
        if (word & _LOGICAL_IMM_MASK) == _LOGICAL_IMM_BASE:
            # Check for AND/TST #1 (BCF opaque predicate): N must equal sf, must consume MUL result
            if (word & _AND_IMM1_MASK) == _AND_IMM1_BASE and ((word >> 31) & 1) == ((word >> 22) & 1):
                opc = (word >> 29) & 0x3
                if opc == 0 or opc == 3:
                    and_rd = word & 0x1F
                    and_rn = (word >> 5) & 0x1F
                    if (
                        last_mul_idx > last_sub1_idx >= 0
                        and 0 < idx - last_mul_idx <= _OPAQUE_WINDOW
                        and and_rn == last_mul_rd
                    ):
                        last_and1_idx = idx
                        last_and1_rd = and_rd
                        last_and1_sets_flags = opc == 3
            if (word & _MOV_IMM_MASK) != _MOV_IMM_BASE:
                bitwise_count += 1
            pc += 4
            continue

        # --- 13. ADD / SUB (immediate) ---
        if (word & _ADDSUB_IMM_MASK) == _ADDSUB_IMM_BASE:
            # Track SUB/SUBS #1 for BCF opaque predicate
            if (word & _SUB_IMM_UNSHIFTED_MASK) == _SUB_IMM_UNSHIFTED_BASE and ((word >> 10) & 0xFFF) == 1:
                sub_rd = word & 0x1F
                sub_rn = (word >> 5) & 0x1F
                if sub_rd != 31 and sub_rn != 31:
                    last_sub1_idx = idx
                    last_sub1_rd = sub_rd
                    last_sub1_rn = sub_rn
            # Exclude SP adjustments (Rn==31 or Rd==31) from MBA arithmetic count
            if (word & 0x1F) != 31 and ((word >> 5) & 0x1F) != 31:
                arith_count += 1
            pc += 4
            continue

        # --- 14. ADD / SUB (shifted or extended register) ---
        if (word & _ADDSUB_REG_MASK) == _ADDSUB_REG_BASE or (word & _ADDSUB_EXT_MASK) == _ADDSUB_EXT_BASE:
            arith_count += 1
            pc += 4
            continue

        pc += 4

    # Heavy-hitter summary
    top1_backedge_count = 0
    dispatcher_candidates: tuple[int, ...] = ()
    if heavy_hitters and backedge_count > 0:
        ranked_targets = sorted(heavy_hitters.items(), key=lambda kv: (-kv[1], kv[0]))
        top1_backedge_count = ranked_targets[0][1]
        min_disp = max(3, int(backedge_count * 0.15))
        dispatcher_candidates = tuple(
            addr for addr, cnt in ranked_targets[:5] if cnt >= min_disp
        )
    top1_backedge_ratio = (top1_backedge_count / backedge_count) if backedge_count > 0 else 0.0

    cff_score = _score_cff(
        insn_count=insn_count,
        top1_backedge_count=top1_backedge_count,
        top1_backedge_ratio=top1_backedge_ratio,
        state_const_count=state_const_count,
        csel_count=csel_count,
        csel_mux_count=csel_mux_count,
        cmp_bcond_count=cmp_bcond_count,
    )
    bcf_score = _score_bcf(
        bss_guard_count=len(bss_guard_addrs),
        opaque_predicate_count=opaque_predicate_count,
    )
    mba_score = _score_mba(
        insn_count=insn_count,
        bitwise_count=bitwise_count,
        arith_count=arith_count,
        mem_op_count=mem_op_count,
        call_count=call_count,
    )

    scores = sorted((cff_score, bcf_score, mba_score), reverse=True)
    overall_score = scores[0]
    if scores[1] >= 40:
        overall_score = min(100, overall_score + round(scores[1] * 0.15))

    tags_list: list[str] = []
    if cff_score >= _TAG_THRESHOLD:
        tags_list.append("CFF")
    if bcf_score >= _TAG_THRESHOLD:
        tags_list.append("BCF")
    if mba_score >= _TAG_THRESHOLD:
        tags_list.append("MBA")

    mba_density = (bitwise_count + arith_count) / max(insn_count, 1)

    return OllvmFunctionFinding(
        address=entry,
        end_address=end,
        size=end - entry,
        name=name,
        insn_count=insn_count,
        cff_score=cff_score,
        bcf_score=bcf_score,
        mba_score=mba_score,
        overall_score=overall_score,
        tags=tuple(tags_list),
        backedge_count=backedge_count,
        top1_backedge_count=top1_backedge_count,
        top1_backedge_ratio=top1_backedge_ratio,
        dispatcher_candidates=dispatcher_candidates,
        csel_count=csel_count,
        state_const_count=state_const_count,
        cmp_bcond_count=cmp_bcond_count,
        bss_guard_addrs=bss_guard_addrs,
        opaque_predicate_count=opaque_predicate_count,
        bitwise_count=bitwise_count,
        arith_count=arith_count,
        mem_op_count=mem_op_count,
        call_count=call_count,
        mba_density=mba_density,
    )


def _scan_slice_from_mv(
    root_mv: memoryview,
    buf_off: int,
    byte_len: int,
    *,
    entry: int,
    end: int,
    name: str,
    bss_guard_addrs: tuple[int, ...],
) -> OllvmFunctionFinding:
    aligned_len = byte_len & ~3
    if sys.byteorder == "little" and (buf_off & 3) == 0:
        sub_mv = root_mv[buf_off : buf_off + aligned_len]
        u32_mv = sub_mv.cast("I")
        try:
            return _scan_arm64_function_words(
                u32_mv,
                entry=entry,
                end=end,
                name=name,
                bss_guard_addrs=bss_guard_addrs,
            )
        finally:
            u32_mv.release()
            sub_mv.release()

    # Fallback for unaligned offset or big-endian host
    n_insns = aligned_len >> 2
    words = struct.unpack_from(f"<{n_insns}I", root_mv, buf_off)
    return _scan_arm64_function_words(
        words,
        entry=entry,
        end=end,
        name=name,
        bss_guard_addrs=bss_guard_addrs,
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
) -> list[OllvmFunctionFinding]:
    """Scan ARM64 functions from a :class:`MemoryMirror` or raw buffer without decompilation.

    Args:
        source: A :class:`~ghidra_mcp.memory_cache.MemoryMirror` or raw byte buffer.
        functions: :class:`~ghidra_mcp.seed_catalog.SeedCatalog`, Ghidra
            ``FunctionManager``, or sequence of ``(entry, end, name)`` intervals.
        base_address: Virtual base address of ``source`` when ``source`` is raw bytes.
        bss_guard_map: Optional mapping ``func_entry -> tuple[guard_addr, ...]``
            from :func:`find_zero_write_bss_guards`.
        min_score: Minimum ``overall_score`` to include in the returned list.
        min_insns: Minimum instruction count required to scan a function.
        max_func_bytes: Safety cap on bytes scanned per function.

    Returns:
        List of :class:`OllvmFunctionFinding` sorted by ``(-overall_score, -size, address)``.
    """

    intervals = extract_function_intervals(functions)
    if not intervals:
        return []

    guard_map = bss_guard_map or {}
    findings: list[OllvmFunctionFinding] = []
    min_bytes = max(4, min_insns * 4)

    if isinstance(source, MemoryMirror):
        block_index, block_starts = _build_mirror_block_index(source)
        if not block_index:
            return []
        with source.lease() as mm:
            if mm is None:
                return []
            root_mv = memoryview(mm)
            try:
                for entry, end, name in intervals:
                    idx = bisect.bisect_right(block_starts, entry) - 1
                    if idx < 0:
                        continue
                    b_start, b_end, file_off = block_index[idx]
                    if entry < b_start or entry >= b_end:
                        continue
                    clamped_end = min(end, b_end, entry + max_func_bytes)
                    byte_len = clamped_end - entry
                    if byte_len < min_bytes:
                        continue
                    buf_off = file_off + (entry - b_start)
                    finding = _scan_slice_from_mv(
                        root_mv,
                        buf_off,
                        byte_len,
                        entry=entry,
                        end=clamped_end,
                        name=name,
                        bss_guard_addrs=guard_map.get(entry, ()),
                    )
                    if finding.overall_score >= min_score:
                        findings.append(finding)
            finally:
                root_mv.release()
    else:
        root_mv = memoryview(source)
        buf_len = len(root_mv)
        buf_end_va = base_address + buf_len
        try:
            for entry, end, name in intervals:
                if entry < base_address or entry >= buf_end_va:
                    continue
                clamped_end = min(end, buf_end_va, entry + max_func_bytes)
                byte_len = clamped_end - entry
                if byte_len < min_bytes:
                    continue
                buf_off = entry - base_address
                finding = _scan_slice_from_mv(
                    root_mv,
                    buf_off,
                    byte_len,
                    entry=entry,
                    end=clamped_end,
                    name=name,
                    bss_guard_addrs=guard_map.get(entry, ()),
                )
                if finding.overall_score >= min_score:
                    findings.append(finding)
        finally:
            root_mv.release()

    findings.sort(key=lambda f: (-f.overall_score, -f.size, f.address))
    return findings


# ---------------------------------------------------------------------------
# 3. Decompiler Choke Shield
# ---------------------------------------------------------------------------


def should_shield_decompile(
    finding: OllvmFunctionFinding,
    *,
    min_size_bytes: int = 8192,
    min_cff_score: int = 65,
    extreme_size_bytes: int = 32768,
    extreme_cff_score: int = 50,
) -> OllvmDecompileGuard:
    """Decide whether a function should be shielded from direct decompilation.

    Giant CFF-flattened functions frequently cause Ghidra's decompiler to
    explode in memory or time out. Returning ``should_shield=True`` signals
    agents to run read-only stripping or targeted disassembly first.
    """

    if finding.size >= min_size_bytes and finding.cff_score >= min_cff_score:
        return OllvmDecompileGuard(
            should_shield=True,
            severity="block",
            recommended_action="strip_before_decompile",
            reason=(
                f"Giant high-CFF function ({finding.size} bytes, cff_score={finding.cff_score}); "
                "direct decompilation is likely to choke or time out. "
                "Use read-only stripping or targeted disassembly first."
            ),
            function_address=finding.address,
            function_name=finding.name,
            function_size=finding.size,
            cff_score=finding.cff_score,
            bcf_score=finding.bcf_score,
            mba_score=finding.mba_score,
        )

    if finding.size >= extreme_size_bytes and (
        finding.cff_score >= extreme_cff_score or finding.overall_score >= 70
    ):
        return OllvmDecompileGuard(
            should_shield=True,
            severity="block",
            recommended_action="strip_before_decompile",
            reason=(
                f"Extreme-size obfuscated function ({finding.size} bytes, "
                f"cff_score={finding.cff_score}, overall_score={finding.overall_score}); "
                "use read-only stripping before invoking the decompiler."
            ),
            function_address=finding.address,
            function_name=finding.name,
            function_size=finding.size,
            cff_score=finding.cff_score,
            bcf_score=finding.bcf_score,
            mba_score=finding.mba_score,
        )

    if finding.cff_score >= min_cff_score:
        return OllvmDecompileGuard(
            should_shield=False,
            severity="warn",
            recommended_action="decompile_ok",
            reason=(
                f"High-CFF function (cff_score={finding.cff_score}) but compact "
                f"({finding.size} bytes); decompilation should finish though output will be flattened."
            ),
            function_address=finding.address,
            function_name=finding.name,
            function_size=finding.size,
            cff_score=finding.cff_score,
            bcf_score=finding.bcf_score,
            mba_score=finding.mba_score,
        )

    return OllvmDecompileGuard(
        should_shield=False,
        severity="none",
        recommended_action="decompile_ok",
        reason="",
        function_address=finding.address,
        function_name=finding.name,
        function_size=finding.size,
        cff_score=finding.cff_score,
        bcf_score=finding.bcf_score,
        mba_score=finding.mba_score,
    )


# ---------------------------------------------------------------------------
# 4. End-to-End Program Radar Entry Point
# ---------------------------------------------------------------------------


def scan_program_ollvm(
    source: MemoryMirror | bytes | bytearray | memoryview | mmap.mmap,
    functions: Any,
    *,
    base_address: int = 0,
    xref_cache: XrefCache | None = None,
    bss_ranges: Sequence[tuple[int, int] | tuple[int, int, str]] | None = None,
    memory_blocks: Iterable[Any] | None = None,
    min_bss_reads: int = 5,
    min_score: int = 30,
    min_insns: int = 4,
    max_func_bytes: int = _DEFAULT_MAX_FUNC_BYTES,
    sort_by: str = "overall",
    limit: int = 50,
    offset: int = 0,
    shield_min_size: int = 8192,
    shield_min_cff: int = 65,
) -> dict[str, Any]:
    """Run full zero-decompilation OLLVM radar and return ranked, paginated results."""

    intervals = extract_function_intervals(functions)
    bss_report = find_zero_write_bss_guards(
        xref_cache,
        bss_ranges=bss_ranges,
        memory_blocks=memory_blocks,
        functions=intervals,
        mirror=source if isinstance(source, MemoryMirror) else None,
        min_reads=min_bss_reads,
    )

    all_findings = scan_arm64_ollvm_functions(
        source,
        intervals,
        base_address=base_address,
        bss_guard_map=bss_report.func_to_guards,
        min_score=0,
        min_insns=min_insns,
        max_func_bytes=max_func_bytes,
    )

    sort_key_name = sort_by.strip().lower()
    if sort_key_name == "cff":
        all_findings.sort(key=lambda f: (-f.cff_score, -f.overall_score, -f.size, f.address))
    elif sort_key_name == "bcf":
        all_findings.sort(key=lambda f: (-f.bcf_score, -f.overall_score, -f.size, f.address))
    elif sort_key_name == "mba":
        all_findings.sort(key=lambda f: (-f.mba_score, -f.overall_score, -f.size, f.address))
    elif sort_key_name == "size":
        all_findings.sort(key=lambda f: (-f.size, -f.overall_score, f.address))
    else:
        all_findings.sort(key=lambda f: (-f.overall_score, -f.size, f.address))

    cff_count = 0
    bcf_count = 0
    mba_count = 0
    shielded_count = 0
    max_overall = 0
    max_cff = 0
    max_bcf = 0
    max_mba = 0

    filtered: list[tuple[OllvmFunctionFinding, OllvmDecompileGuard]] = []
    for f in all_findings:
        if f.overall_score > max_overall:
            max_overall = f.overall_score
        if f.cff_score > max_cff:
            max_cff = f.cff_score
        if f.bcf_score > max_bcf:
            max_bcf = f.bcf_score
        if f.mba_score > max_mba:
            max_mba = f.mba_score
        if f.cff_score >= _TAG_THRESHOLD:
            cff_count += 1
        if f.bcf_score >= _TAG_THRESHOLD:
            bcf_count += 1
        if f.mba_score >= _TAG_THRESHOLD:
            mba_count += 1

        guard = should_shield_decompile(
            f,
            min_size_bytes=shield_min_size,
            min_cff_score=shield_min_cff,
        )
        if guard.should_shield:
            shielded_count += 1
        if f.overall_score >= min_score:
            filtered.append((f, guard))

    safe_offset = max(0, int(offset))
    safe_limit = max(0, int(limit))
    page = filtered[safe_offset : safe_offset + safe_limit]

    page_dicts: list[dict[str, Any]] = []
    for f, guard in page:
        item = f.to_dict()
        item["decompile_guard"] = guard.to_dict()
        page_dicts.append(item)

    return {
        "findings": page_dicts,
        "bss_guards": [g.to_dict() for g in bss_report.guards],
        "summary": {
            "total_functions_scanned": len(all_findings),
            "flagged_functions": len(filtered),
            "cff_count": cff_count,
            "bcf_count": bcf_count,
            "mba_count": mba_count,
            "shielded_count": shielded_count,
            "bss_guard_count": len(bss_report.guards),
            "max_overall_score": max_overall,
            "max_cff_score": max_cff,
            "max_bcf_score": max_bcf,
            "max_mba_score": max_mba,
        },
        "total": len(filtered),
        "limit": safe_limit,
        "offset": safe_offset,
    }
