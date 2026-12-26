"""Coverage-frontier hybrid exploration orchestrator (unidbg + bounded symexec).

Provides:
- Exhaustive 6-state function coverage classification:
  ``covered``, ``triggered_by_flip``, ``env_blocked``,
  ``unreachable_static``, ``unsat_opaque``, ``budget_exhausted``.
- Pure, deterministic static CFG/call-graph frontier extraction and
  environment-block attribution/propagation.
- Bounded 4-stage concolic exploration loop (``run_coverage_frontier_probe``)
  with strict per-solve and total time/iteration budgets and mandatory
  unidbg replay verification before any ``triggered_by_flip`` upgrade.
"""

from __future__ import annotations

import asyncio
from bisect import bisect_right
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
from enum import StrEnum
import heapq
import inspect
import time
from typing import Any, TypeVar

from .tools.navigation import ToolInputError

DEFAULT_MAX_ROUNDS = 16
MAX_ROUNDS_CAP = 128
DEFAULT_STALL_ROUNDS = 4
MAX_STALL_ROUNDS_CAP = 128
DEFAULT_MAX_BLOCKS = 65_536
MAX_BLOCKS_CAP = 262_144
DEFAULT_MAX_EDGES = 131_072
MAX_EDGES_CAP = 524_288
DEFAULT_MAX_ENV_BLOCKS = 256
MAX_ENV_BLOCKS_CAP = 1_024
DEFAULT_SNAPSHOT_MB = 64
MAX_SNAPSHOT_MB_CAP = 256

DEFAULT_MAX_FRONTIER_SOLVES = 8
MAX_FRONTIER_SOLVES_CAP = 32
DEFAULT_SOLVE_TIMEOUT_MS = 1_500
MIN_SOLVE_TIMEOUT_MS = 50
MAX_SOLVE_TIMEOUT_MS = 15_000
DEFAULT_TOTAL_BUDGET_MS = 20_000
MIN_TOTAL_BUDGET_MS = 500
MAX_TOTAL_BUDGET_MS = 120_000

DEFAULT_MAX_REACHABILITY_BITSET_FUNCS = 4_096
DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER = 1_024
_MAX_LAZY_REACHABILITY_CACHE = 2_048

SUPPORTED_SNAPSHOT_MODES = frozenset({"auto", "full_mem_snapshot", "register_stack_reset", "none"})
SUPPORTED_SYMEXEC_MODES = frozenset({"auto", "flip_branch", "solve_path", "off"})

_DEFAULT_ARM64_SYM_REGS: tuple[str, ...] = ("x0", "x1", "x2", "x3")
_DEFAULT_ARM32_SYM_REGS: tuple[str, ...] = ("r0", "r1", "r2", "r3")
_SAT_VERDICTS = frozenset({"sat", "satisfiable"})
_UNSAT_VERDICTS = frozenset({"unsat", "unsatisfiable", "never_taken", "always_taken"})
_TIMEOUT_VERDICTS = frozenset({"timeout", "timed_out"})
_BYTE_BITS: tuple[tuple[int, ...], ...] = tuple(
    tuple(bit for bit in range(8) if byte_val & (1 << bit)) for byte_val in range(256)
)
_IntervalItemT = TypeVar("_IntervalItemT")


def _build_disjoint_interval_index(
    raw_intervals: list[tuple[int, int, int, _IntervalItemT]],
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[_IntervalItemT, ...]]:
    """Build sorted disjoint half-open intervals [start, end) -> item for O(log N) lookup.

    Fast O(N log N) sort + O(N) scan when intervals are already disjoint; falls back to an
    O(N log N) min-heap sweep-line decomposition when intervals overlap or nest, preferring
    tighter enclosing spans ``(span_len, -start, order_idx)`` while preserving outer spans
    outside inner sub-ranges.
    """
    if not raw_intervals:
        return (), (), ()
    raw_intervals.sort(key=lambda it: (it[0], it[1] - it[0], it[2]))

    has_overlap = False
    prev_end = -1
    for start, end, _, _ in raw_intervals:
        if start < prev_end:
            has_overlap = True
            break
        prev_end = end

    if not has_overlap:
        return (
            tuple(it[0] for it in raw_intervals),
            tuple(it[1] for it in raw_intervals),
            tuple(it[3] for it in raw_intervals),
        )

    coords_set: set[int] = set()
    for start, end, _, _ in raw_intervals:
        coords_set.add(start)
        coords_set.add(end)
    coords = sorted(coords_set)

    n = len(raw_intervals)
    idx = 0
    # Heap entries: (span_len, -start, order_idx, end, item)
    active: list[tuple[int, int, int, int, _IntervalItemT]] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    out_items: list[_IntervalItemT] = []

    for pos in range(len(coords) - 1):
        x0 = coords[pos]
        x1 = coords[pos + 1]
        if x0 >= x1:
            continue
        while idx < n and raw_intervals[idx][0] <= x0:
            s, e, order, item = raw_intervals[idx]
            if e > x0:
                heapq.heappush(active, (e - s, -s, order, e, item))
            idx += 1
        while active and active[0][3] <= x0:
            heapq.heappop(active)
        if not active:
            continue
        winner = active[0][4]
        if out_items and out_ends[-1] == x0 and out_items[-1] is winner:
            out_ends[-1] = x1
        else:
            out_starts.append(x0)
            out_ends.append(x1)
            out_items.append(winner)

    return tuple(out_starts), tuple(out_ends), tuple(out_items)


class FunctionCoverageState(StrEnum):
    """Exhaustive 6-way classification for static functions."""

    COVERED = "covered"
    TRIGGERED_BY_FLIP = "triggered_by_flip"
    ENV_BLOCKED = "env_blocked"
    UNREACHABLE_STATIC = "unreachable_static"
    UNSAT_OPAQUE = "unsat_opaque"
    BUDGET_EXHAUSTED = "budget_exhausted"


ALL_CLASSIFICATION_STATES: frozenset[FunctionCoverageState] = frozenset(FunctionCoverageState)


def _is_seq(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes, bytearray))


def format_offset(offset: int) -> str:
    return f"0x{int(offset):x}"


def parse_offset(raw: Any) -> int:
    """Parse a non-negative integer or hex/address offset into an int."""
    if isinstance(raw, bool) or raw is None:
        raise ToolInputError("偏移地址必须为非负整数或十六进制字符串")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ToolInputError("偏移地址不得为空字符串")
        has_space = ":" in text and "::" not in text
        if has_space:
            text = text.rpartition(":")[2].strip()
        if not text:
            raise ToolInputError("偏移地址不得为空字符串")
        try:
            if text.lower().startswith("0x"):
                val = int(text, 16)
            elif has_space or any(c in "abcdefABCDEF" for c in text) or (len(text) > 1 and text[0] == "0"):
                val = int(text, 16)
            else:
                val = int(text, 10)
        except ValueError:
            raise ToolInputError("偏移地址必须为非负整数或十六进制字符串") from None
    else:
        raise ToolInputError("偏移地址必须为非负整数或十六进制字符串")
    if val < 0:
        raise ToolInputError("偏移地址不得为负数")
    return val


def _parse_optional_offset(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, str) and not raw.strip():
        return None
    return parse_offset(raw)


def _to_module_offset(raw: Any, *, image_base: int = 0) -> int:
    val = parse_offset(raw)
    if image_base > 0 and val >= image_base:
        return val - image_base
    return val


def normalize_hit_offsets(raw_offsets: Iterable[Any]) -> tuple[int, ...]:
    """Normalize raw hit block offsets (int or hex strings) into sorted unique ints."""
    out: set[int] = set()
    for item in raw_offsets:
        if item is None or isinstance(item, bool):
            continue
        try:
            out.add(parse_offset(item))
        except ToolInputError:
            continue
    return tuple(sorted(out))


@dataclass(frozen=True, slots=True)
class EnvBlockEvent:
    """Single environment-blocking event captured during unidbg execution."""

    kind: str
    signature_or_path: str
    caller_offset: int | None = None
    round_index: int | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "kind": self.kind,
            "signature_or_path": self.signature_or_path,
            "caller_offset": format_offset(self.caller_offset) if self.caller_offset is not None else None,
            "round_index": self.round_index,
        }
        if self.detail is not None:
            payload["detail"] = self.detail
        return payload

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EnvBlockEvent:
        kind = str(raw.get("kind") or raw.get("type") or "unknown").strip() or "unknown"
        sig = str(
            raw.get("signature_or_path")
            or raw.get("signature")
            or raw.get("path")
            or raw.get("name")
            or ""
        ).strip()
        caller_raw = raw.get("caller_offset")
        if caller_raw is None:
            caller_raw = raw.get("caller")
        caller_off: int | None = None
        if caller_raw is not None:
            try:
                caller_off = _parse_optional_offset(caller_raw)
            except ToolInputError:
                caller_off = None
        round_raw = raw.get("round_index")
        round_idx = round_raw if isinstance(round_raw, int) and not isinstance(round_raw, bool) else None
        detail_raw = raw.get("detail") or raw.get("error")
        detail = str(detail_raw).strip() if isinstance(detail_raw, str) and detail_raw.strip() else None
        return cls(
            kind=kind,
            signature_or_path=sig,
            caller_offset=caller_off,
            round_index=round_idx,
            detail=detail,
        )


def _dedup_env_blocks(events: Iterable[EnvBlockEvent]) -> tuple[EnvBlockEvent, ...]:
    seen: set[tuple[str, str, int | None]] = set()
    ordered: list[EnvBlockEvent] = []
    for ev in events:
        key = (ev.kind, ev.signature_or_path, ev.caller_offset)
        if key in seen:
            continue
        seen.add(key)
        ordered.append(ev)
    ordered.sort(key=lambda e: (e.kind, e.signature_or_path, -1 if e.caller_offset is None else e.caller_offset))
    return tuple(ordered)


@dataclass(frozen=True, slots=True)
class StaticBlock:
    """Static basic block descriptor with module-relative offsets."""

    offset: int
    function_offset: int
    end_offset: int | None = None
    successors: tuple[int, ...] = ()
    callees: tuple[int, ...] = ()
    branch_offset: int | None = None
    code_hex: str | None = None

    def contains(self, offset: int) -> bool:
        if offset == self.offset:
            return True
        if self.end_offset is not None and self.end_offset > self.offset:
            return self.offset <= offset < self.end_offset
        return False


@dataclass(frozen=True, slots=True)
class StaticFunction:
    """Static function entry in the binary map."""

    offset: int
    name: str
    end_offset: int | None = None
    blocks: tuple[StaticBlock, ...] = ()
    callees: tuple[int, ...] = ()
    is_entry: bool = False

    def contains(self, offset: int) -> bool:
        if offset == self.offset:
            return True
        if self.end_offset is not None and self.end_offset > self.offset:
            return self.offset <= offset < self.end_offset
        return any(blk.contains(offset) for blk in self.blocks)


@dataclass(frozen=True, slots=True)
class StaticProgramMap:
    """Immutable static function table, basic-block CFG, and call-graph view."""

    functions: dict[int, StaticFunction]
    blocks: dict[int, StaticBlock]
    entry_offsets: tuple[int, ...] = ()
    arch: str = "arm64"
    image_base: int = 0
    _block_starts: tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)
    _block_ends: tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)
    _block_items: tuple[StaticBlock, ...] = field(default=(), init=False, repr=False, compare=False)
    _func_starts: tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)
    _func_ends: tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)
    _func_items: tuple[StaticFunction, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        blk_intervals: list[tuple[int, int, int, StaticBlock]] = []
        for order, blk in enumerate(self.blocks.values()):
            if blk.end_offset is not None and blk.end_offset > blk.offset:
                blk_intervals.append((blk.offset, blk.end_offset, order, blk))
        b_starts, b_ends, b_items = _build_disjoint_interval_index(blk_intervals)
        object.__setattr__(self, "_block_starts", b_starts)
        object.__setattr__(self, "_block_ends", b_ends)
        object.__setattr__(self, "_block_items", b_items)

        fn_intervals: list[tuple[int, int, int, StaticFunction]] = []
        fn_order = 0
        for fn in self.functions.values():
            if fn.end_offset is not None and fn.end_offset > fn.offset:
                fn_intervals.append((fn.offset, fn.end_offset, fn_order, fn))
                fn_order += 1
            else:
                for blk in fn.blocks:
                    end = blk.end_offset if (blk.end_offset is not None and blk.end_offset > blk.offset) else (blk.offset + 1)
                    fn_intervals.append((blk.offset, end, fn_order, fn))
                    fn_order += 1
        f_starts, f_ends, f_items = _build_disjoint_interval_index(fn_intervals)
        object.__setattr__(self, "_func_starts", f_starts)
        object.__setattr__(self, "_func_ends", f_ends)
        object.__setattr__(self, "_func_items", f_items)

    def find_block_containing(self, offset: int) -> StaticBlock | None:
        direct = self.blocks.get(offset)
        if direct is not None:
            return direct
        idx = bisect_right(self._block_starts, offset) - 1
        if idx >= 0 and offset < self._block_ends[idx]:
            return self._block_items[idx]
        return None

    def find_function_containing(self, offset: int) -> StaticFunction | None:
        direct = self.functions.get(offset)
        if direct is not None:
            return direct
        blk = self.find_block_containing(offset)
        if blk is not None:
            owner = self.functions.get(blk.function_offset)
            if owner is not None:
                return owner
        idx = bisect_right(self._func_starts, offset) - 1
        if idx >= 0 and offset < self._func_ends[idx]:
            return self._func_items[idx]
        return None

    def all_call_adjacency(
        self, dynamic_call_edges: Iterable[tuple[int, int]] = ()
    ) -> dict[int, set[int]]:
        adj: dict[int, set[int]] = {fn_off: set() for fn_off in self.functions}
        for fn_off, fn in self.functions.items():
            adj[fn_off].update(fn.callees)
            for blk in fn.blocks:
                adj[fn_off].update(blk.callees)
        for src, dst in dynamic_call_edges:
            adj.setdefault(src, set()).add(dst)
        return adj

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StaticProgramMap:
        if not isinstance(data, Mapping):
            raise ToolInputError("static_map 必须为 JSON 对象")
        raw_base = data.get("image_base", 0)
        image_base = _parse_optional_offset(raw_base) or 0
        arch = str(data.get("arch") or "arm64").strip().lower() or "arm64"

        raw_funcs = data.get("functions")
        if raw_funcs is None:
            raw_funcs = []
        if not _is_seq(raw_funcs):
            raise ToolInputError("static_map.functions 必须为函数对象列表")

        func_blocks: dict[int, dict[int, StaticBlock]] = {}
        func_callees: dict[int, set[int]] = {}
        func_meta: dict[int, tuple[str, int | None, bool]] = {}

        for item in raw_funcs:
            if not isinstance(item, Mapping):
                raise ToolInputError("static_map.functions 元素必须为 JSON 对象")
            raw_off = item.get("offset")
            if raw_off is None:
                raw_off = item.get("address") if item.get("address") is not None else item.get("entry_point")
            if raw_off is None:
                raise ToolInputError("static_map.functions 元素必须提供 offset 或 address")
            fn_off = _to_module_offset(raw_off, image_base=image_base)
            name = str(item.get("name") or f"sub_{fn_off:x}").strip() or f"sub_{fn_off:x}"
            raw_end = item.get("end_offset") if item.get("end_offset") is not None else item.get("end_address")
            fn_end = _to_module_offset(raw_end, image_base=image_base) if raw_end is not None else None
            is_entry = bool(item.get("is_entry", False))
            func_meta[fn_off] = (name, fn_end, is_entry)
            func_blocks.setdefault(fn_off, {})
            callees = func_callees.setdefault(fn_off, set())

            raw_callees = item.get("callees")
            if raw_callees is not None:
                if not _is_seq(raw_callees):
                    raise ToolInputError("static_map.functions[].callees 必须为偏移列表")
                for c in raw_callees:
                    callees.add(_to_module_offset(c, image_base=image_base))

            raw_blocks = item.get("blocks")
            if raw_blocks is not None:
                if not _is_seq(raw_blocks):
                    raise ToolInputError("static_map.functions[].blocks 必须为基本块对象列表")
                for b in raw_blocks:
                    blk = _parse_block_dict(b, default_fn=fn_off, image_base=image_base)
                    func_blocks[fn_off][blk.offset] = blk
                    callees.update(blk.callees)

        raw_top_blocks = data.get("blocks")
        if raw_top_blocks is not None:
            if not _is_seq(raw_top_blocks):
                raise ToolInputError("static_map.blocks 必须为基本块对象列表")
            for b in raw_top_blocks:
                blk = _parse_block_dict(b, default_fn=None, image_base=image_base)
                func_blocks.setdefault(blk.function_offset, {})[blk.offset] = blk
                func_callees.setdefault(blk.function_offset, set()).update(blk.callees)
                if blk.function_offset not in func_meta:
                    func_meta[blk.function_offset] = (f"sub_{blk.function_offset:x}", None, False)

        raw_call_edges = data.get("call_edges")
        if raw_call_edges is not None:
            if not _is_seq(raw_call_edges):
                raise ToolInputError("static_map.call_edges 必须为调用边列表")
            for edge in raw_call_edges:
                if isinstance(edge, Mapping):
                    src_raw = edge.get("from", edge.get("caller"))
                    dst_raw = edge.get("to", edge.get("callee"))
                elif _is_seq(edge) and len(edge) == 2:
                    src_raw, dst_raw = edge[0], edge[1]
                else:
                    raise ToolInputError("static_map.call_edges 元素必须为二元组或包含 from/to 的对象")
                src = _to_module_offset(src_raw, image_base=image_base)
                dst = _to_module_offset(dst_raw, image_base=image_base)
                func_callees.setdefault(src, set()).add(dst)

        functions: dict[int, StaticFunction] = {}
        all_blocks: dict[int, StaticBlock] = {}
        for fn_off in sorted(func_meta):
            name, fn_end, is_entry = func_meta[fn_off]
            bmap = func_blocks.get(fn_off) or {}
            if not bmap:
                synth = StaticBlock(offset=fn_off, function_offset=fn_off, end_offset=fn_end)
                bmap = {fn_off: synth}
            ordered_blocks = tuple(bmap[k] for k in sorted(bmap))
            for blk in ordered_blocks:
                all_blocks[blk.offset] = blk
            functions[fn_off] = StaticFunction(
                offset=fn_off,
                name=name,
                end_offset=fn_end,
                blocks=ordered_blocks,
                callees=tuple(sorted(func_callees.get(fn_off, ()))),
                is_entry=is_entry,
            )

        raw_entries = data.get("entry_offsets")
        if raw_entries is None:
            raw_entries = data.get("entries")
        entries: list[int] = []
        if raw_entries is not None:
            if not _is_seq(raw_entries):
                raise ToolInputError("static_map.entry_offsets 必须为偏移列表")
            for e in raw_entries:
                entries.append(_to_module_offset(e, image_base=image_base))
        for fn in functions.values():
            if fn.is_entry and fn.offset not in entries:
                entries.append(fn.offset)

        return cls(
            functions=functions,
            blocks=all_blocks,
            entry_offsets=tuple(dict.fromkeys(entries)),
            arch=arch,
            image_base=image_base,
        )


def _parse_block_dict(
    raw: Any, *, default_fn: int | None, image_base: int
) -> StaticBlock:
    if not isinstance(raw, Mapping):
        raise ToolInputError("static_map 基本块元素必须为 JSON 对象")
    off_raw = raw.get("offset") if raw.get("offset") is not None else raw.get("address")
    if off_raw is None:
        raise ToolInputError("static_map 基本块元素必须提供 offset 或 address")
    blk_off = _to_module_offset(off_raw, image_base=image_base)
    fn_raw = raw.get("function_offset") if raw.get("function_offset") is not None else raw.get("function")
    if fn_raw is not None:
        fn_off = _to_module_offset(fn_raw, image_base=image_base)
    elif default_fn is not None:
        fn_off = default_fn
    else:
        raise ToolInputError("顶层 static_map.blocks 元素必须提供 function_offset")
    end_raw = raw.get("end_offset") if raw.get("end_offset") is not None else raw.get("end_address")
    end_off = _to_module_offset(end_raw, image_base=image_base) if end_raw is not None else None
    br_raw = raw.get("branch_offset") if raw.get("branch_offset") is not None else raw.get("branch_address")
    br_off = _to_module_offset(br_raw, image_base=image_base) if br_raw is not None else None

    succs: list[int] = []
    if (raw_succs := raw.get("successors")) is not None:
        if not _is_seq(raw_succs):
            raise ToolInputError("static_map 基本块 successors 必须为偏移列表")
        succs = [_to_module_offset(s, image_base=image_base) for s in raw_succs]

    callees: list[int] = []
    if (raw_callees := raw.get("callees")) is not None:
        if not _is_seq(raw_callees):
            raise ToolInputError("static_map 基本块 callees 必须为偏移列表")
        callees = [_to_module_offset(c, image_base=image_base) for c in raw_callees]

    code_hex_raw = raw.get("code_hex")
    code_hex = str(code_hex_raw).strip() if isinstance(code_hex_raw, str) and code_hex_raw.strip() else None
    return StaticBlock(
        offset=blk_off,
        function_offset=fn_off,
        end_offset=end_off,
        successors=tuple(dict.fromkeys(succs)),
        callees=tuple(dict.fromkeys(callees)),
        branch_offset=br_off,
        code_hex=code_hex,
    )


@dataclass(frozen=True, slots=True)
class FrontierEdge:
    """Boundary between an executed block/function and an unexecuted target."""

    frontier_id: str
    kind: str  # "branch" | "callsite"
    source_function: int
    source_block: int
    branch_offset: int
    target_offset: int
    target_function: int
    downstream_functions: tuple[int, ...] = ()
    env_blocks: tuple[EnvBlockEvent, ...] = ()
    code_hex: str | None = None
    reachability_truncated: bool = False

    @property
    def is_env_blocked(self) -> bool:
        return bool(self.env_blocks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontier_id": self.frontier_id,
            "kind": self.kind,
            "source_function": format_offset(self.source_function),
            "source_block": format_offset(self.source_block),
            "branch_offset": format_offset(self.branch_offset),
            "target_offset": format_offset(self.target_offset),
            "target_function": format_offset(self.target_function),
            "downstream_functions": [format_offset(f) for f in self.downstream_functions],
            "env_blocked": self.is_env_blocked,
            "env_blocks": [e.to_dict() for e in self.env_blocks],
            "reachability_truncated": self.reachability_truncated,
        }


@dataclass(slots=True)
class SymExecSolveAttempt:
    """Record of one bounded symexec solve + mandatory unidbg replay attempt."""

    frontier_id: str
    source_block: int
    branch_offset: int
    target_offset: int
    target_function: int
    method: str
    solver_status: str
    elapsed_ms: float
    witness_input: dict[str, Any] | None = None
    replay_attempted: bool = False
    replay_confirmed: bool = False
    replay_new_blocks: tuple[int, ...] = ()
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "frontier_id": self.frontier_id,
            "source_block": format_offset(self.source_block),
            "branch_offset": format_offset(self.branch_offset),
            "target_offset": format_offset(self.target_offset),
            "target_function": format_offset(self.target_function),
            "method": self.method,
            "solver_status": self.solver_status,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "replay_attempted": self.replay_attempted,
            "replay_confirmed": self.replay_confirmed,
            "replay_new_blocks": [format_offset(b) for b in self.replay_new_blocks],
        }
        if self.witness_input is not None:
            out["witness_input"] = copy.deepcopy(self.witness_input)
        if self.reason is not None:
            out["reason"] = self.reason
        return out


@dataclass(frozen=True, slots=True)
class FunctionClassification:
    """Final classification verdict for a single static function."""

    offset: int
    name: str
    state: FunctionCoverageState
    hit_blocks: tuple[int, ...] = ()
    total_blocks: int = 0
    env_blocks: tuple[EnvBlockEvent, ...] = ()
    frontier_ids: tuple[str, ...] = ()
    trigger_witness: dict[str, Any] | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "offset": format_offset(self.offset),
            "name": self.name,
            "state": self.state.value,
            "hit_blocks": [format_offset(b) for b in self.hit_blocks],
            "hit_block_count": len(self.hit_blocks),
            "total_blocks": self.total_blocks,
            "env_blocks": [e.to_dict() for e in self.env_blocks],
            "frontier_ids": list(self.frontier_ids),
            "reason": self.reason,
        }
        if self.trigger_witness is not None:
            out["trigger_witness"] = copy.deepcopy(self.trigger_witness)
        return out


@dataclass(frozen=True, slots=True)
class CoverageProbeConfig:
    """Validated bounded configuration for a coverage-frontier probe."""

    max_rounds: int = DEFAULT_MAX_ROUNDS
    stall_rounds: int = DEFAULT_STALL_ROUNDS
    max_blocks: int = DEFAULT_MAX_BLOCKS
    max_edges: int = DEFAULT_MAX_EDGES
    max_env_blocks: int = DEFAULT_MAX_ENV_BLOCKS
    snapshot_mode: str = "auto"
    snapshot_mb: int = DEFAULT_SNAPSHOT_MB
    coverage_include_init: bool = True
    max_frontier_solves: int = DEFAULT_MAX_FRONTIER_SOLVES
    solve_timeout_ms: int = DEFAULT_SOLVE_TIMEOUT_MS
    total_budget_ms: int = DEFAULT_TOTAL_BUDGET_MS
    enable_seed_mutations: bool = True
    symexec_mode: str = "auto"

    def __post_init__(self) -> None:
        if _bad_int_range(self.max_rounds, 1, MAX_ROUNDS_CAP):
            raise ToolInputError("max_rounds 必须为 1 到 128 之间的整数")
        if _bad_int_range(self.stall_rounds, 0, MAX_STALL_ROUNDS_CAP):
            raise ToolInputError("stall_rounds 必须为 0 到 128 之间的整数")
        if _bad_int_range(self.max_blocks, 1, MAX_BLOCKS_CAP):
            raise ToolInputError("max_blocks 必须为 1 到 262144 之间的整数")
        if _bad_int_range(self.max_edges, 1, MAX_EDGES_CAP):
            raise ToolInputError("max_edges 必须为 1 到 524288 之间的整数")
        if _bad_int_range(self.max_env_blocks, 1, MAX_ENV_BLOCKS_CAP):
            raise ToolInputError("max_env_blocks 必须为 1 到 1024 之间的整数")
        if _bad_int_range(self.snapshot_mb, 1, MAX_SNAPSHOT_MB_CAP):
            raise ToolInputError("snapshot_mb 必须为 1 到 256 之间的整数")
        if _bad_int_range(self.max_frontier_solves, 0, MAX_FRONTIER_SOLVES_CAP):
            raise ToolInputError("max_frontier_solves 必须为 0 到 32 之间的整数")
        if _bad_int_range(self.solve_timeout_ms, MIN_SOLVE_TIMEOUT_MS, MAX_SOLVE_TIMEOUT_MS):
            raise ToolInputError("solve_timeout_ms 必须为 50 到 15000 之间的整数")
        if _bad_int_range(self.total_budget_ms, MIN_TOTAL_BUDGET_MS, MAX_TOTAL_BUDGET_MS):
            raise ToolInputError("total_budget_ms 必须为 500 到 120000 之间的整数")
        if not isinstance(self.snapshot_mode, str) or self.snapshot_mode not in SUPPORTED_SNAPSHOT_MODES:
            raise ToolInputError("snapshot_mode 必须为 auto、full_mem_snapshot、register_stack_reset 或 none")
        if not isinstance(self.symexec_mode, str) or self.symexec_mode not in SUPPORTED_SYMEXEC_MODES:
            raise ToolInputError("symexec_mode 必须为 auto、flip_branch、solve_path 或 off")
        if not isinstance(self.coverage_include_init, bool):
            raise ToolInputError("coverage_include_init 必须为布尔值")
        if not isinstance(self.enable_seed_mutations, bool):
            raise ToolInputError("enable_seed_mutations 必须为布尔值")


def _bad_int_range(val: Any, minimum: int, maximum: int) -> bool:
    return isinstance(val, bool) or not isinstance(val, int) or not (minimum <= val <= maximum)


@dataclass(frozen=True, slots=True)
class CoverageFrontierReport:
    """Complete structured output of a hybrid coverage-frontier probe."""

    ok: bool
    status: str
    classifications: dict[int, FunctionClassification] = field(default_factory=dict)
    summary_counts: dict[str, int] = field(default_factory=dict)
    frontiers: tuple[FrontierEdge, ...] = ()
    solve_attempts: tuple[SymExecSolveAttempt, ...] = ()
    hit_block_offsets: tuple[int, ...] = ()
    initial_hit_block_offsets: tuple[int, ...] = ()
    replay_hit_block_offsets: tuple[int, ...] = ()
    env_blocks: tuple[EnvBlockEvent, ...] = ()
    unidbg_telemetry: dict[str, Any] = field(default_factory=dict)
    budget_exhausted: bool = False
    reachability_truncated: bool = False
    elapsed_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        counts = {state.value: int(self.summary_counts.get(state.value, 0)) for state in FunctionCoverageState}
        out: dict[str, Any] = {
            "ok": self.ok,
            "status": self.status,
            "action": "coverage_probe",
            "summary": {
                "total_functions": len(self.classifications),
                "counts": counts,
                "hit_block_count": len(self.hit_block_offsets),
                "initial_hit_block_count": len(self.initial_hit_block_offsets),
                "replay_hit_block_count": len(self.replay_hit_block_offsets),
                "frontier_count": len(self.frontiers),
                "solve_attempts": len(self.solve_attempts),
                "confirmed_flips": sum(1 for a in self.solve_attempts if a.replay_confirmed),
                "env_block_count": len(self.env_blocks),
                "budget_exhausted": self.budget_exhausted,
                "reachability_truncated": self.reachability_truncated,
                "elapsed_ms": round(self.elapsed_ms, 2),
            },
            "function_classifications": [
                self.classifications[off].to_dict() for off in sorted(self.classifications)
            ],
            "frontiers": [f.to_dict() for f in self.frontiers],
            "solve_attempts": [a.to_dict() for a in self.solve_attempts],
            "hit_block_offsets": [format_offset(o) for o in self.hit_block_offsets],
            "initial_hit_block_offsets": [format_offset(o) for o in self.initial_hit_block_offsets],
            "replay_hit_block_offsets": [format_offset(o) for o in self.replay_hit_block_offsets],
            "env_blocks": [e.to_dict() for e in self.env_blocks],
            **copy.deepcopy(self.unidbg_telemetry),
        }
        if self.error is not None:
            out["error"] = self.error
        return out


# ---------------------------------------------------------------------------
# Pure graph analysis: reachability, frontier extraction, env propagation,
# and exhaustive 6-state classification
# ---------------------------------------------------------------------------


def map_hit_blocks_and_functions(
    static_map: StaticProgramMap,
    hit_block_offsets: Iterable[int],
) -> tuple[set[int], set[int], dict[int, set[int]]]:
    """Map raw hit offsets to canonical static block offsets and owning functions."""
    hit_blocks: set[int] = set()
    hit_functions: set[int] = set()
    func_hit_blocks: dict[int, set[int]] = {}
    for off in hit_block_offsets:
        blk = static_map.find_block_containing(off)
        if blk is not None:
            hit_blocks.add(blk.offset)
            hit_functions.add(blk.function_offset)
            func_hit_blocks.setdefault(blk.function_offset, set()).add(blk.offset)
            continue
        fn = static_map.find_function_containing(off)
        if fn is not None:
            hit_functions.add(fn.offset)
            func_hit_blocks.setdefault(fn.offset, set()).add(off)
            if fn.offset in static_map.blocks:
                hit_blocks.add(fn.offset)
    return hit_blocks, hit_functions, func_hit_blocks


def compute_static_reachable_functions(
    static_map: StaticProgramMap,
    *,
    extra_entries: Iterable[int] = (),
    dynamic_call_edges: Iterable[tuple[int, int]] = (),
) -> set[int]:
    """Compute all functions statically/dynamically reachable from known entries."""
    adj = static_map.all_call_adjacency(dynamic_call_edges)
    seeds: set[int] = set(static_map.entry_offsets)
    for fn in static_map.functions.values():
        if fn.is_entry:
            seeds.add(fn.offset)
    for off in extra_entries:
        if off in static_map.functions:
            seeds.add(off)
        elif (fn := static_map.find_function_containing(off)) is not None:
            seeds.add(fn.offset)

    visited: set[int] = set()
    queue: deque[int] = deque(sorted(seeds))
    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in sorted(adj.get(cur, ())):
            if nxt not in visited:
                queue.append(nxt)
    return visited & set(static_map.functions)


def _tarjan_scc_reverse_topo(
    seed_nodes: Iterable[int],
    adj_get: Callable[[int], Sequence[int]],
) -> tuple[dict[int, int], list[tuple[int, ...]]]:
    """Iterative Tarjan SCC returning ``(node_to_scc_id, sccs_in_reverse_topological_order)``."""
    index_counter = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    tarjan_stack: list[int] = []
    call_stack: list[tuple[int, Sequence[int], int]] = []
    node_to_scc: dict[int, int] = {}
    sccs: list[tuple[int, ...]] = []

    for root in seed_nodes:
        if root in indices:
            continue
        indices[root] = lowlink[root] = index_counter
        index_counter += 1
        tarjan_stack.append(root)
        on_stack.add(root)
        call_stack.append((root, adj_get(root), 0))

        while call_stack:
            v, nbrs, idx = call_stack[-1]
            if idx < len(nbrs):
                call_stack[-1] = (v, nbrs, idx + 1)
                w = nbrs[idx]
                w_idx = indices.get(w)
                if w_idx is None:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, adj_get(w), 0))
                elif w in on_stack and w_idx < lowlink[v]:
                    lowlink[v] = w_idx
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    scc_id = len(sccs)
                    comp: list[int] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        node_to_scc[w] = scc_id
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(tuple(comp))

    return node_to_scc, sccs


class _UnhitReachabilityIndex:
    """Bounded unhit-function reachability index with dual small-bitset / large-lazy-BFS modes.

    Complexity & memory bounds:
    - When the reachable unhit subgraph contains at most ``max_bitset_funcs`` (default 4,096)
      real unhit functions and SCCs, runs single-pass Tarjan SCC condensation with
      reverse-topological bitmask propagation in O((V_reach + E_reach) * U_reach / w) time and
      O(S * U_reach / 8) bitset memory (capped at ~2 MiB for default bounds).
    - When the reachable unhit subgraph exceeds ``max_bitset_funcs``, avoids Θ(U²) bitset
      allocation completely by switching to bounded lazy BFS per queried frontier capped at
      ``max_downstream_per_frontier`` (default 1,024) with bounded memoization.
    """

    __slots__ = (
        "_block_nbrs",
        "_block_node_to_scc",
        "_block_scc_masks",
        "_bounded_mode",
        "_call_adj",
        "_decoded_cache",
        "_func_node_to_scc",
        "_func_scc_masks",
        "_hit_blocks",
        "_hit_functions",
        "_lazy_block_cache",
        "_lazy_func_cache",
        "_max_bitset_funcs",
        "_max_downstream_per_frontier",
        "_real_func_idx",
        "_real_unhit_funcs",
        "_static_map",
        "_truncated",
    )

    def __init__(
        self,
        static_map: StaticProgramMap,
        hit_blocks: set[int],
        hit_functions: set[int],
        call_adj: Mapping[int, set[int]],
        *,
        branch_seed_blocks: Iterable[int] = (),
        func_seed_nodes: Iterable[int] | None = None,
        max_bitset_funcs: int = DEFAULT_MAX_REACHABILITY_BITSET_FUNCS,
        max_downstream_per_frontier: int = DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER,
    ) -> None:
        self._static_map = static_map
        self._hit_blocks = hit_blocks
        self._hit_functions = hit_functions
        self._call_adj = call_adj
        self._max_bitset_funcs = max(1, int(max_bitset_funcs))
        self._max_downstream_per_frontier = max(1, int(max_downstream_per_frontier))
        self._bounded_mode = False
        self._truncated = False
        self._decoded_cache: dict[int, tuple[int, ...]] = {0: ()}
        self._lazy_func_cache: dict[int, tuple[tuple[int, ...], bool]] = {}
        self._lazy_block_cache: dict[int, tuple[tuple[int, ...], bool]] = {}
        self._real_unhit_funcs: list[int] = []
        self._real_func_idx: dict[int, int] = {}
        self._func_node_to_scc: dict[int, int] = {}
        self._func_scc_masks: list[int] = []
        self._block_nbrs: dict[int, tuple[int, ...]] = {}
        self._block_node_to_scc: dict[int, int] = {}
        self._block_scc_masks: list[int] = []

        block_nbrs: dict[int, tuple[int, ...]] = {}

        def _get_block_nbrs(boff: int) -> Sequence[int]:
            cached = block_nbrs.get(boff)
            if cached is not None:
                return cached
            blk = static_map.blocks.get(boff)
            if blk is None:
                block_nbrs[boff] = ()
                return ()
            nbrs = tuple(s for s in blk.successors if s not in hit_blocks)
            block_nbrs[boff] = nbrs
            return nbrs

        seeds = [b for b in branch_seed_blocks if b not in hit_blocks]
        self._block_nbrs = block_nbrs
        self._block_node_to_scc, block_sccs = _tarjan_scc_reverse_topo(seeds, _get_block_nbrs)

        # Collect only unhit function seeds actually relevant to frontier queries.
        seed_funcs: list[int] = []
        seen_seed_funcs: set[int] = set()

        def _add_func_seed(fn_off: int) -> None:
            if fn_off not in hit_functions and fn_off not in seen_seed_funcs:
                seen_seed_funcs.add(fn_off)
                seed_funcs.append(fn_off)

        if func_seed_nodes is None:
            for fn_off in static_map.functions:
                _add_func_seed(fn_off)
                if len(seed_funcs) > self._max_bitset_funcs:
                    self._bounded_mode = True
                    return
        else:
            for fn_off in func_seed_nodes:
                _add_func_seed(fn_off)

        for comp in block_sccs:
            for boff in comp:
                blk = static_map.blocks.get(boff)
                if blk is None:
                    fn = static_map.find_function_containing(boff)
                    if fn is not None:
                        _add_func_seed(fn.offset)
                else:
                    _add_func_seed(blk.function_offset)
                    for callee in blk.callees:
                        _add_func_seed(callee)

        # Bounded discovery over call_adj from seed_funcs before committing to bitset condensation.
        discovered_nodes: set[int] = set()
        reachable_real_funcs: set[int] = set()
        func_nbrs: dict[int, tuple[int, ...]] = {}
        queue: deque[int] = deque(seed_funcs)
        while queue:
            u = queue.popleft()
            if u in discovered_nodes or u in hit_functions:
                continue
            discovered_nodes.add(u)
            if u in static_map.functions:
                reachable_real_funcs.add(u)
                if len(reachable_real_funcs) > self._max_bitset_funcs:
                    self._bounded_mode = True
                    return
            raw_dsts = call_adj.get(u)
            if raw_dsts:
                unhit_dsts = tuple(d for d in raw_dsts if d not in hit_functions)
                if unhit_dsts:
                    func_nbrs[u] = unhit_dsts
                    for d in unhit_dsts:
                        if d not in discovered_nodes:
                            queue.append(d)

        self._real_unhit_funcs = sorted(reachable_real_funcs)
        self._real_func_idx = {fn_off: idx for idx, fn_off in enumerate(self._real_unhit_funcs)}

        func_node_to_scc, func_sccs = _tarjan_scc_reverse_topo(
            seed_funcs,
            lambda u: func_nbrs.get(u, ()),
        )
        if len(func_sccs) > self._max_bitset_funcs or len(block_sccs) > self._max_bitset_funcs:
            self._bounded_mode = True
            return

        self._func_node_to_scc = func_node_to_scc
        func_scc_masks = [0] * len(func_sccs)
        for scc_id, comp in enumerate(func_sccs):
            mask = 0
            for u in comp:
                idx = self._real_func_idx.get(u)
                if idx is not None:
                    mask |= 1 << idx
                for w in func_nbrs.get(u, ()):
                    child_scc = func_node_to_scc[w]
                    if child_scc != scc_id:
                        mask |= func_scc_masks[child_scc]
            func_scc_masks[scc_id] = mask
        self._func_scc_masks = func_scc_masks

        block_scc_masks = [0] * len(block_sccs)
        for scc_id, comp in enumerate(block_sccs):
            mask = 0
            for boff in comp:
                blk = static_map.blocks.get(boff)
                if blk is None:
                    fn = static_map.find_function_containing(boff)
                    if fn is not None and fn.offset not in hit_functions:
                        mask |= self.func_mask(fn.offset)
                else:
                    if blk.function_offset not in hit_functions:
                        mask |= self.func_mask(blk.function_offset)
                    for callee in blk.callees:
                        if callee not in hit_functions:
                            mask |= self.func_mask(callee)
                    for w in block_nbrs.get(boff, ()):
                        child_scc = self._block_node_to_scc[w]
                        if child_scc != scc_id:
                            mask |= block_scc_masks[child_scc]
            block_scc_masks[scc_id] = mask
        self._block_scc_masks = block_scc_masks

    @property
    def bounded_mode(self) -> bool:
        return self._bounded_mode

    @property
    def truncated(self) -> bool:
        return self._truncated

    def func_mask(self, fn_off: int) -> int:
        if self._bounded_mode or fn_off in self._hit_functions:
            return 0
        scc_id = self._func_node_to_scc.get(fn_off)
        if scc_id is not None:
            return self._func_scc_masks[scc_id]
        idx = self._real_func_idx.get(fn_off)
        return (1 << idx) if idx is not None else 0

    def decode_mask(self, mask: int) -> tuple[int, ...]:
        cached = self._decoded_cache.get(mask)
        if cached is not None:
            return cached
        real_funcs = self._real_unhit_funcs
        if mask.bit_count() <= 64:
            out_small: list[int] = []
            m = mask
            while m:
                lsb = m & -m
                out_small.append(real_funcs[lsb.bit_length() - 1])
                m ^= lsb
            decoded = tuple(out_small)
        else:
            raw = mask.to_bytes((mask.bit_length() + 7) >> 3, "little")
            decoded = tuple(
                real_funcs[(byte_idx << 3) + bit]
                for byte_idx, byte_val in enumerate(raw)
                if byte_val
                for bit in _BYTE_BITS[byte_val]
            )
        if len(self._decoded_cache) < _MAX_LAZY_REACHABILITY_CACHE:
            self._decoded_cache[mask] = decoded
        return decoded

    def _bounded_downstream_from_funcs(self, seed_funcs: Iterable[int]) -> tuple[tuple[int, ...], bool]:
        limit = self._max_downstream_per_frontier
        real_found: list[int] = []
        visited: set[int] = set()
        truncated = False
        queue: deque[int] = deque(sorted(f for f in seed_funcs if f not in self._hit_functions))
        while queue:
            cur = queue.popleft()
            if cur in visited or cur in self._hit_functions:
                continue
            visited.add(cur)
            if cur in self._static_map.functions:
                if len(real_found) >= limit:
                    truncated = True
                    self._truncated = True
                    break
                real_found.append(cur)
            for nxt in sorted(self._call_adj.get(cur, ())):
                if nxt not in visited and nxt not in self._hit_functions:
                    queue.append(nxt)
        real_found.sort()
        return tuple(real_found), truncated

    def downstream_from_func_with_truncation(self, fn_off: int) -> tuple[tuple[int, ...], bool]:
        if fn_off in self._hit_functions:
            return (), False
        if not self._bounded_mode:
            scc_id = self._func_node_to_scc.get(fn_off)
            if scc_id is not None:
                return self.decode_mask(self._func_scc_masks[scc_id]), False
            return (
                _downstream_unhit_functions_from_funcs(
                    self._static_map, (fn_off,), self._hit_functions, self._call_adj
                ),
                False,
            )
        cached = self._lazy_func_cache.get(fn_off)
        if cached is not None:
            return cached
        res, truncated = self._bounded_downstream_from_funcs((fn_off,))
        if len(self._lazy_func_cache) < _MAX_LAZY_REACHABILITY_CACHE:
            self._lazy_func_cache[fn_off] = (res, truncated)
        return res, truncated

    def downstream_from_func(self, fn_off: int) -> tuple[int, ...]:
        return self.downstream_from_func_with_truncation(fn_off)[0]

    def downstream_from_block_with_truncation(self, start_block: int) -> tuple[tuple[int, ...], bool]:
        if start_block in self._hit_blocks:
            return (), False
        if not self._bounded_mode:
            scc_id = self._block_node_to_scc.get(start_block)
            if scc_id is not None:
                return self.decode_mask(self._block_scc_masks[scc_id]), False
            return (
                _downstream_unhit_functions_from_block(
                    self._static_map, start_block, self._hit_blocks, self._hit_functions, self._call_adj
                ),
                False,
            )
        cached = self._lazy_block_cache.get(start_block)
        if cached is not None:
            return cached
        seed_funcs: set[int] = set()
        seen_blocks: set[int] = set()
        bqueue: deque[int] = deque([start_block])
        block_visit_cap = self._max_downstream_per_frontier * 8
        block_truncated = False
        while bqueue:
            boff = bqueue.popleft()
            if boff in seen_blocks or boff in self._hit_blocks:
                continue
            if len(seen_blocks) >= block_visit_cap:
                block_truncated = True
                self._truncated = True
                break
            seen_blocks.add(boff)
            blk = self._static_map.blocks.get(boff)
            if blk is None:
                if (fn := self._static_map.find_function_containing(boff)) is not None and fn.offset not in self._hit_functions:
                    seed_funcs.add(fn.offset)
                continue
            if blk.function_offset not in self._hit_functions:
                seed_funcs.add(blk.function_offset)
            for callee in blk.callees:
                if callee not in self._hit_functions:
                    seed_funcs.add(callee)
            for succ in blk.successors:
                if succ not in seen_blocks and succ not in self._hit_blocks:
                    bqueue.append(succ)
        res, func_truncated = self._bounded_downstream_from_funcs(seed_funcs)
        truncated = block_truncated or func_truncated
        if len(self._lazy_block_cache) < _MAX_LAZY_REACHABILITY_CACHE:
            self._lazy_block_cache[start_block] = (res, truncated)
        return res, truncated

    def downstream_from_block(self, start_block: int) -> tuple[int, ...]:
        return self.downstream_from_block_with_truncation(start_block)[0]


def _downstream_unhit_functions_from_block(
    static_map: StaticProgramMap,
    start_block: int,
    hit_blocks: set[int],
    hit_functions: set[int],
    call_adj: Mapping[int, set[int]],
) -> tuple[int, ...]:
    """Collect all unhit functions reachable from an unhit CFG block."""
    seed_funcs: set[int] = set()
    seen_blocks: set[int] = set()
    bqueue: deque[int] = deque([start_block])
    while bqueue:
        boff = bqueue.popleft()
        if boff in seen_blocks or boff in hit_blocks:
            continue
        seen_blocks.add(boff)
        blk = static_map.blocks.get(boff)
        if blk is None:
            if (fn := static_map.find_function_containing(boff)) is not None and fn.offset not in hit_functions:
                seed_funcs.add(fn.offset)
            continue
        if blk.function_offset not in hit_functions:
            seed_funcs.add(blk.function_offset)
        for callee in blk.callees:
            if callee not in hit_functions:
                seed_funcs.add(callee)
        for succ in blk.successors:
            if succ not in seen_blocks and succ not in hit_blocks:
                bqueue.append(succ)
    return _downstream_unhit_functions_from_funcs(static_map, seed_funcs, hit_functions, call_adj)


def _downstream_unhit_functions_from_funcs(
    static_map: StaticProgramMap,
    seed_funcs: Iterable[int],
    hit_functions: set[int],
    call_adj: Mapping[int, set[int]],
) -> tuple[int, ...]:
    visited: set[int] = set()
    queue: deque[int] = deque(sorted(f for f in seed_funcs if f not in hit_functions))
    while queue:
        cur = queue.popleft()
        if cur in visited or cur in hit_functions:
            continue
        visited.add(cur)
        for nxt in sorted(call_adj.get(cur, ())):
            if nxt not in visited and nxt not in hit_functions:
                queue.append(nxt)
    return tuple(sorted(visited & set(static_map.functions)))


def _index_env_blocks_by_site(
    static_map: StaticProgramMap,
    env_blocks: Sequence[EnvBlockEvent],
) -> tuple[dict[int, list[EnvBlockEvent]], dict[int, list[EnvBlockEvent]]]:
    by_block: dict[int, list[EnvBlockEvent]] = {}
    by_func: dict[int, list[EnvBlockEvent]] = {}
    for ev in env_blocks:
        if ev.caller_offset is None:
            continue
        blk = static_map.find_block_containing(ev.caller_offset)
        if blk is not None:
            by_block.setdefault(blk.offset, []).append(ev)
            by_func.setdefault(blk.function_offset, []).append(ev)
            continue
        fn = static_map.find_function_containing(ev.caller_offset)
        if fn is not None:
            by_func.setdefault(fn.offset, []).append(ev)
    return by_block, by_func


def extract_frontiers(
    static_map: StaticProgramMap,
    hit_block_offsets: Iterable[int],
    *,
    env_blocks: Sequence[EnvBlockEvent] = (),
    dynamic_call_edges: Iterable[tuple[int, int]] = (),
) -> list[FrontierEdge]:
    """Extract exact branch and callsite frontiers between hit and unhit code.

    A frontier is either:
    - ``branch``: a hit basic block with an unhit intra-procedural successor block.
    - ``callsite``: a hit basic block (or hit function) calling an unhit callee function.
    """
    hit_blocks, hit_functions, _ = map_hit_blocks_and_functions(static_map, hit_block_offsets)
    call_adj = static_map.all_call_adjacency(dynamic_call_edges)
    block_env, func_env = _index_env_blocks_by_site(static_map, env_blocks)

    sorted_hit_blocks = sorted(hit_blocks)
    branch_seeds: list[int] = []
    func_seeds: list[int] = []
    for blk_off in sorted_hit_blocks:
        blk = static_map.blocks.get(blk_off)
        if blk is not None:
            for succ_off in blk.successors:
                if succ_off not in hit_blocks:
                    branch_seeds.append(succ_off)
            for callee_off in blk.callees:
                if callee_off not in hit_functions:
                    func_seeds.append(callee_off)
    for fn_off in sorted(hit_functions):
        fn = static_map.functions.get(fn_off)
        if fn is not None:
            for callee_off in fn.callees:
                if callee_off not in hit_functions:
                    func_seeds.append(callee_off)

    reach_index = _UnhitReachabilityIndex(
        static_map,
        hit_blocks,
        hit_functions,
        call_adj,
        branch_seed_blocks=branch_seeds,
        func_seed_nodes=func_seeds,
    )

    frontiers_by_id: dict[str, FrontierEdge] = {}

    # 1. Block-level branch & callsite frontiers
    for blk_off in sorted_hit_blocks:
        blk = static_map.blocks.get(blk_off)
        if blk is None:
            continue
        blk_events = _dedup_env_blocks(block_env.get(blk_off, ()))
        branch_off = blk.branch_offset if blk.branch_offset is not None else blk.offset

        for succ_off in blk.successors:
            if succ_off in hit_blocks:
                continue
            succ_blk = static_map.blocks.get(succ_off)
            target_fn = succ_blk.function_offset if succ_blk is not None else blk.function_offset
            downstream, is_truncated = reach_index.downstream_from_block_with_truncation(succ_off)
            fid = f"branch:{format_offset(blk_off)}->{format_offset(succ_off)}"
            frontiers_by_id[fid] = FrontierEdge(
                frontier_id=fid,
                kind="branch",
                source_function=blk.function_offset,
                source_block=blk_off,
                branch_offset=branch_off,
                target_offset=succ_off,
                target_function=target_fn,
                downstream_functions=downstream,
                env_blocks=blk_events,
                code_hex=blk.code_hex,
                reachability_truncated=is_truncated,
            )

        for callee_off in blk.callees:
            if callee_off in hit_functions:
                continue
            downstream, is_truncated = reach_index.downstream_from_func_with_truncation(callee_off)
            fid = f"callsite:{format_offset(blk_off)}->{format_offset(callee_off)}"
            frontiers_by_id[fid] = FrontierEdge(
                frontier_id=fid,
                kind="callsite",
                source_function=blk.function_offset,
                source_block=blk_off,
                branch_offset=branch_off,
                target_offset=callee_off,
                target_function=callee_off,
                downstream_functions=downstream,
                env_blocks=blk_events,
                code_hex=blk.code_hex,
                reachability_truncated=is_truncated,
            )

    # 2. Coarse function-level callsite frontiers (when fn.callees are not attributed to a block)
    for fn_off in sorted(hit_functions):
        fn = static_map.functions.get(fn_off)
        if fn is None:
            continue
        block_callees = {c for b in fn.blocks for c in b.callees}
        hit_fn_blocks = [b for b in fn.blocks if b.offset in hit_blocks]
        env_hit_blocks = [b for b in hit_fn_blocks if b.offset in block_env]
        rep_block = env_hit_blocks[-1] if env_hit_blocks else (hit_fn_blocks[-1] if hit_fn_blocks else None)
        src_blk_off = rep_block.offset if rep_block is not None else fn.offset
        branch_off = (
            rep_block.branch_offset
            if rep_block is not None and rep_block.branch_offset is not None
            else src_blk_off
        )
        fn_events = _dedup_env_blocks(func_env.get(fn_off, ()))

        for callee_off in fn.callees:
            if callee_off in block_callees or callee_off in hit_functions:
                continue
            downstream, is_truncated = reach_index.downstream_from_func_with_truncation(callee_off)
            fid = f"callsite:{format_offset(src_blk_off)}->{format_offset(callee_off)}"
            if fid in frontiers_by_id:
                continue
            frontiers_by_id[fid] = FrontierEdge(
                frontier_id=fid,
                kind="callsite",
                source_function=fn_off,
                source_block=src_blk_off,
                branch_offset=branch_off,
                target_offset=callee_off,
                target_function=callee_off,
                downstream_functions=downstream,
                env_blocks=fn_events,
                code_hex=rep_block.code_hex if rep_block is not None else None,
                reachability_truncated=is_truncated,
            )

    # Sort deterministically: non-env-blocked first, then more downstream impact, then address order.
    return sorted(
        frontiers_by_id.values(),
        key=lambda f: (
            1 if f.is_env_blocked else 0,
            0 if f.kind == "branch" else 1,
            -len(f.downstream_functions),
            f.source_block,
            f.target_offset,
        ),
    )


def propagate_env_blocks(
    static_map: StaticProgramMap,
    hit_block_offsets: Iterable[int],
    frontiers: Sequence[FrontierEdge],
    env_blocks: Sequence[EnvBlockEvent],
    *,
    dynamic_call_edges: Iterable[tuple[int, int]] = (),
) -> dict[int, tuple[EnvBlockEvent, ...]]:
    """Propagate captured env_blocks downstream across CFG frontiers and call graph."""
    _, hit_functions, _ = map_hit_blocks_and_functions(static_map, hit_block_offsets)
    call_adj = static_map.all_call_adjacency(dynamic_call_edges)
    blocked: dict[int, list[EnvBlockEvent]] = {}

    for frontier in frontiers:
        if not frontier.env_blocks:
            continue
        targets = set(frontier.downstream_functions)
        if frontier.target_function in static_map.functions and frontier.target_function not in hit_functions:
            targets.add(frontier.target_function)
        for fn_off in targets:
            blocked.setdefault(fn_off, []).extend(frontier.env_blocks)

    # Also handle env_blocks whose caller_offset maps directly into an unhit function
    unhit_env_sites: list[tuple[int, EnvBlockEvent]] = []
    for ev in env_blocks:
        if ev.caller_offset is None:
            continue
        fn = static_map.find_function_containing(ev.caller_offset)
        if fn is None or fn.offset in hit_functions:
            continue
        unhit_env_sites.append((fn.offset, ev))
    if unhit_env_sites:
        reach_idx = _UnhitReachabilityIndex(
            static_map,
            set(),
            hit_functions,
            call_adj,
            func_seed_nodes=[fn_seed for fn_seed, _ in unhit_env_sites],
        )
        for fn_seed, ev in unhit_env_sites:
            for fn_off in reach_idx.downstream_from_func(fn_seed):
                blocked.setdefault(fn_off, []).append(ev)

    return {fn_off: _dedup_env_blocks(evs) for fn_off, evs in blocked.items() if evs}


def classify_functions(
    static_map: StaticProgramMap,
    *,
    initial_hit_blocks: Iterable[int],
    replay_hit_blocks: Iterable[int] = (),
    frontiers: Sequence[FrontierEdge] = (),
    solve_attempts: Sequence[SymExecSolveAttempt] = (),
    env_blocks: Sequence[EnvBlockEvent] = (),
    dynamic_call_edges: Iterable[tuple[int, int]] = (),
    trigger_witnesses: Mapping[int, dict[str, Any]] | None = None,
    budget_was_exhausted: bool = False,
    reachability_truncated: bool = False,
) -> tuple[dict[int, FunctionClassification], dict[str, int]]:
    """Exhaustively partition every function in ``static_map`` into the 6 states."""
    _, initial_hit_funcs, initial_func_blocks = map_hit_blocks_and_functions(static_map, initial_hit_blocks)
    _, replay_all_funcs, replay_func_blocks = map_hit_blocks_and_functions(static_map, replay_hit_blocks)
    replay_confirmed_funcs = replay_all_funcs - initial_hit_funcs

    all_hit_blocks = set(initial_hit_blocks) | set(replay_hit_blocks)
    reachable_funcs = compute_static_reachable_functions(
        static_map,
        extra_entries=initial_hit_funcs | replay_confirmed_funcs,
        dynamic_call_edges=dynamic_call_edges,
    )
    direct_env_map = propagate_env_blocks(
        static_map,
        all_hit_blocks,
        frontiers,
        env_blocks,
        dynamic_call_edges=dynamic_call_edges,
    )

    attempts_by_frontier: dict[str, list[SymExecSolveAttempt]] = {}
    for attempt in solve_attempts:
        attempts_by_frontier.setdefault(attempt.frontier_id, []).append(attempt)

    def _frontier_proved_unsat(f: FrontierEdge) -> bool:
        return (not f.is_env_blocked) and any(
            a.solver_status == "unsat" for a in attempts_by_frontier.get(f.frontier_id, ())
        )

    # If any frontier's bounded downstream reachability BFS was truncated and that frontier
    # was NOT proved unsat, downstream attribution is incomplete: an unhit function could still
    # be reachable through the truncated frontier, so we MUST NOT emit proved unsat_opaque
    # (or proved env_blocked when a truncated non-env-blocked frontier remains unproved).
    has_unproved_truncated_frontier = reachability_truncated or any(
        f.reachability_truncated and not _frontier_proved_unsat(f)
        for f in frontiers
    )
    has_unproved_truncated_normal_frontier = reachability_truncated or any(
        f.reachability_truncated and not f.is_env_blocked and not _frontier_proved_unsat(f)
        for f in frontiers
    )

    # Index frontiers affecting each unhit function
    func_frontiers: dict[int, list[FrontierEdge]] = {}
    for frontier in frontiers:
        affected = set(frontier.downstream_functions)
        if frontier.target_function in static_map.functions:
            affected.add(frontier.target_function)
        for fn_off in affected:
            func_frontiers.setdefault(fn_off, []).append(frontier)

    _, func_site_env = _index_env_blocks_by_site(static_map, env_blocks)
    witness_map = trigger_witnesses or {}
    classifications: dict[int, FunctionClassification] = {}
    counts: dict[str, int] = {state.value: 0 for state in FunctionCoverageState}

    for fn_off in sorted(static_map.functions):
        fn = static_map.functions[fn_off]
        total_blocks = len(fn.blocks)
        rel_frontiers = func_frontiers.get(fn_off, [])
        rel_frontier_ids = tuple(dict.fromkeys(f.frontier_id for f in rel_frontiers))

        if fn_off in initial_hit_funcs:
            hits = tuple(sorted(initial_func_blocks.get(fn_off, set()) | replay_func_blocks.get(fn_off, set())))
            fn_ev = _dedup_env_blocks(func_site_env.get(fn_off, ()))
            cls_item = FunctionClassification(
                offset=fn_off,
                name=fn.name,
                state=FunctionCoverageState.COVERED,
                hit_blocks=hits,
                total_blocks=total_blocks,
                env_blocks=fn_ev,
                frontier_ids=rel_frontier_ids,
                reason="directly_hit_in_unidbg",
            )
        elif fn_off in replay_confirmed_funcs:
            hits = tuple(sorted(replay_func_blocks.get(fn_off, ())))
            cls_item = FunctionClassification(
                offset=fn_off,
                name=fn.name,
                state=FunctionCoverageState.TRIGGERED_BY_FLIP,
                hit_blocks=hits,
                total_blocks=total_blocks,
                frontier_ids=rel_frontier_ids,
                trigger_witness=copy.deepcopy(witness_map.get(fn_off)),
                reason="symexec_sat_confirmed_by_unidbg_replay",
            )
        elif fn_off not in reachable_funcs:
            cls_item = FunctionClassification(
                offset=fn_off,
                name=fn.name,
                state=FunctionCoverageState.UNREACHABLE_STATIC,
                hit_blocks=(),
                total_blocks=total_blocks,
                frontier_ids=(),
                reason="no_static_or_dynamic_path_from_entries",
            )
        else:
            env_frontiers = [f for f in rel_frontiers if f.is_env_blocked]
            normal_frontiers = [f for f in rel_frontiers if not f.is_env_blocked]
            normal_unsat = bool(normal_frontiers) and all(
                any(a.solver_status == "unsat" for a in attempts_by_frontier.get(f.frontier_id, ()))
                for f in normal_frontiers
            )
            attributed_env = _dedup_env_blocks(
                [*(ev for f in env_frontiers for ev in f.env_blocks), *direct_env_map.get(fn_off, ())]
            )

            if (
                attributed_env
                and not has_unproved_truncated_normal_frontier
                and (not normal_frontiers or normal_unsat)
            ):
                cls_item = FunctionClassification(
                    offset=fn_off,
                    name=fn.name,
                    state=FunctionCoverageState.ENV_BLOCKED,
                    hit_blocks=(),
                    total_blocks=total_blocks,
                    env_blocks=attributed_env,
                    frontier_ids=rel_frontier_ids,
                    reason="downstream_of_env_block",
                )
            elif normal_unsat and not has_unproved_truncated_frontier:
                cls_item = FunctionClassification(
                    offset=fn_off,
                    name=fn.name,
                    state=FunctionCoverageState.UNSAT_OPAQUE,
                    hit_blocks=(),
                    total_blocks=total_blocks,
                    frontier_ids=rel_frontier_ids,
                    reason="frontier_branch_proved_unsat",
                )
            else:
                reason = "budget_or_solver_limit_reached"
                if (normal_unsat and has_unproved_truncated_frontier) or (
                    attributed_env
                    and (not normal_frontiers or normal_unsat)
                    and has_unproved_truncated_normal_frontier
                ):
                    reason = "reachability_truncated"
                elif any(
                    a.replay_attempted and not a.replay_confirmed
                    for f in normal_frontiers
                    for a in attempts_by_frontier.get(f.frontier_id, ())
                ):
                    reason = "sat_replay_unconfirmed"
                elif budget_was_exhausted:
                    reason = "budget_exhausted"
                cls_item = FunctionClassification(
                    offset=fn_off,
                    name=fn.name,
                    state=FunctionCoverageState.BUDGET_EXHAUSTED,
                    hit_blocks=(),
                    total_blocks=total_blocks,
                    env_blocks=attributed_env,
                    frontier_ids=rel_frontier_ids,
                    reason=reason,
                )

        classifications[fn_off] = cls_item
        counts[cls_item.state.value] += 1

    return classifications, counts


# ---------------------------------------------------------------------------
# Seed input generation & witness translation (strictly general-purpose)
# ---------------------------------------------------------------------------


def _mutate_single_arg(arg: Any) -> list[Any]:
    """Generate small generic boundary mutations for one call argument."""
    if isinstance(arg, bool):
        return [not arg]
    if isinstance(arg, int):
        return [v for v in (0, 1, -1, 2, 0x100) if v != arg][:3]
    if isinstance(arg, str):
        return [v for v in ("", "A", "0" * 16) if v != arg][:2]
    if isinstance(arg, Mapping) and isinstance(arg.get("type"), str):
        t = arg["type"].strip().lower()
        if t in {"int", "int32", "int64", "long"}:
            cur = arg.get("value")
            return [{**arg, "value": v} for v in (0, 1, -1, 0x100) if v != cur][:3]
        if t in {"str", "cstr", "cstring", "jstring"}:
            cur = arg.get("value")
            return [{**arg, "value": v} for v in ("", "A", "0" * 16) if v != cur][:2]
        if t in {"bytes", "buffer", "hex", "jbytearray"}:
            return [
                {"type": t, "value_hex": "00"},
                {"type": t, "value_hex": "ff" * 4},
                {"type": t, "value_hex": "41" * 16},
            ][:2]
    return []


def normalize_probe_input_item(item: Any, index: int) -> dict[str, Any]:
    """Normalize a caller-provided round input into the Java sidecar schema."""
    if _is_seq(item):
        return {"id": f"input_{index}", "args": list(item)}
    if not isinstance(item, Mapping):
        raise ToolInputError("inputs 元素必须为参数列表或输入配置对象")
    out: dict[str, Any] = {}
    raw_id = item.get("id") if item.get("id") is not None else item.get("tag")
    if raw_id is not None:
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ToolInputError("inputs 元素的 id 必须为非空字符串")
        out["id"] = raw_id.strip()
    else:
        out["id"] = f"input_{index}"

    if item.get("entry") is not None:
        if not isinstance(item["entry"], str) or not item["entry"].strip():
            raise ToolInputError("inputs 元素的 entry 必须为非空字符串")
        out["entry"] = item["entry"].strip()

    raw_args = item["args"] if "args" in item else item.get("call_args")
    if raw_args is not None:
        if not _is_seq(raw_args):
            raise ToolInputError("inputs 元素的 args/call_args 必须为参数列表")
        out["args"] = list(raw_args)

    for bkey in ("is_static", "thumb"):
        if item.get(bkey) is not None:
            if not isinstance(item[bkey], bool):
                raise ToolInputError("inputs 元素的布尔标志必须为布尔值")
            out[bkey] = item[bkey]

    if item.get("pre_state") is not None:
        if not isinstance(item["pre_state"], Mapping):
            raise ToolInputError("inputs 元素的 pre_state 必须为 JSON 对象")
        out["pre_state"] = copy.deepcopy(dict(item["pre_state"]))

    if item.get("env_overrides") is not None:
        if not isinstance(item["env_overrides"], Mapping):
            raise ToolInputError("inputs 元素的 env_overrides 必须为 JSON 对象")
        out["env_overrides"] = copy.deepcopy(dict(item["env_overrides"]))

    if item.get("rules") is not None:
        if not isinstance(item["rules"], Mapping):
            raise ToolInputError("inputs 元素的 rules 必须为 JSON 对象")
        out["rules"] = copy.deepcopy(dict(item["rules"]))

    return out


def build_seed_inputs(
    *,
    explicit_inputs: Sequence[Any] | None = None,
    base_call_args: Sequence[Any] | None = None,
    max_rounds: int = DEFAULT_MAX_ROUNDS,
    enable_seed_mutations: bool = True,
) -> list[dict[str, Any]]:
    """Build deterministic Stage-1 round inputs from explicit inputs and/or lightweight mutations."""
    rounds: list[dict[str, Any]] = []
    if explicit_inputs is not None:
        if not _is_seq(explicit_inputs):
            raise ToolInputError("inputs 必须为列表")
        for idx, item in enumerate(explicit_inputs):
            if len(rounds) >= max_rounds:
                break
            rounds.append(normalize_probe_input_item(item, idx))

    if base_call_args is not None:
        seed_args = list(base_call_args)
        if not rounds and len(rounds) < max_rounds:
            rounds.append({"id": "seed_0", "args": copy.deepcopy(seed_args)})
        if enable_seed_mutations and len(rounds) < max_rounds:
            mut_budget = min(max_rounds - len(rounds), 8)
            mut_idx = 0
            for pos, arg in enumerate(seed_args):
                for mutated in _mutate_single_arg(arg):
                    if mut_idx >= mut_budget:
                        break
                    variant = copy.deepcopy(seed_args)
                    variant[pos] = mutated
                    rounds.append({"id": f"mut_{pos}_{mut_idx}", "args": variant})
                    mut_idx += 1
                if mut_idx >= mut_budget:
                    break
    return rounds[:max_rounds]


def _extract_solver_status(res: Mapping[str, Any]) -> str:
    for key in ("status", "verdict", "sat_status", "solver_status"):
        raw = res.get(key)
        if isinstance(raw, str) and raw.strip():
            norm = raw.strip().lower()
            if norm in _SAT_VERDICTS:
                return "sat"
            if norm in _UNSAT_VERDICTS:
                return "unsat"
            if norm in _TIMEOUT_VERDICTS:
                return "timeout"
            if norm in {"unknown", "no_branch", "error"}:
                return norm
    for bkey in ("sat", "satisfiable"):
        if isinstance(res.get(bkey), bool):
            return "sat" if res[bkey] else "unsat"
    if res.get("ok") is False:
        return "error"
    return "unknown"


def _witness_to_replay_input(
    sym_res: Mapping[str, Any],
    *,
    frontier: FrontierEdge,
    base_call_args: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Convert a symexec SAT witness into a unidbg coverage_probe round input."""
    replay: dict[str, Any] = {"id": f"flip_{frontier.frontier_id}"}

    if isinstance(explicit := sym_res.get("replay_input"), Mapping):
        merged = normalize_probe_input_item(explicit, 0)
        merged["id"] = replay["id"]
        return merged

    if _is_seq(sym_res.get("args")):
        replay["args"] = list(sym_res["args"])
    elif _is_seq(sym_res.get("call_args")):
        replay["args"] = list(sym_res["call_args"])
    elif base_call_args is not None:
        replay["args"] = copy.deepcopy(list(base_call_args))

    pre_state: dict[str, Any] = {}
    if isinstance(sps := sym_res.get("suggested_pre_state"), Mapping):
        if isinstance(sps.get("registers"), Mapping) and sps["registers"]:
            pre_state["registers"] = dict(sps["registers"])
        if _is_seq(sps.get("memory_writes")) and sps["memory_writes"]:
            pre_state["memory_writes"] = list(sps["memory_writes"])

    if "registers" not in pre_state:
        for rkey in ("model_regs", "witness_regs", "model", "witness"):
            raw_regs = sym_res.get(rkey)
            if isinstance(raw_regs, Mapping) and raw_regs:
                reg_map: dict[str, str] = {}
                for k, v in raw_regs.items():
                    if isinstance(k, str) and not isinstance(v, bool) and isinstance(v, (int, str)):
                        try:
                            reg_map[k.strip().lower()] = format_offset(parse_offset(v))
                        except ToolInputError:
                            pass
                if reg_map:
                    pre_state["registers"] = reg_map
                    break

    if "memory_writes" not in pre_state:
        raw_mem = sym_res.get("model_memory")
        if _is_seq(raw_mem) and raw_mem:
            pre_state["memory_writes"] = [dict(m) for m in raw_mem if isinstance(m, Mapping)]
        elif isinstance(raw_mem, Mapping) and raw_mem:
            pre_state["memory_writes"] = [
                {"address": str(k), "value_hex": str(v)} for k, v in raw_mem.items()
            ]

    if pre_state:
        replay["pre_state"] = pre_state
    if isinstance(sym_res.get("env_overrides"), Mapping) and sym_res["env_overrides"]:
        replay["env_overrides"] = copy.deepcopy(dict(sym_res["env_overrides"]))
    if isinstance(sym_res.get("rules"), Mapping) and sym_res["rules"]:
        replay["rules"] = copy.deepcopy(dict(sym_res["rules"]))
    return replay


def _parse_env_blocks(raw: Any) -> list[EnvBlockEvent]:
    if not _is_seq(raw):
        return []
    return [EnvBlockEvent.from_dict(item) for item in raw if isinstance(item, Mapping)]


def _extract_unidbg_telemetry(resp: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "actual_backend",
        "backend",
        "snapshot_mode",
        "snapshot_details",
        "module_base",
        "module_size",
        "init_ms",
        "exec_ms",
        "duration_ms",
        "rounds_executed",
        "execs_per_sec",
        "hit_block_count",
        "init_block_count",
        "hit_edge_count",
        "new_coverage_inputs",
        "round_results",
        "stop_reason",
        "truncated",
        "truncated_details",
        "registered_natives",
        "missing_jni",
        "auto_stubbed_calls",
        "rule_hits",
        "insns_executed",
        "degraded",
        "degraded_reason",
        "backend_fallback",
        "worker_id",
        "latency_ms",
    )
    return {k: copy.deepcopy(resp[k]) for k in keys if k in resp}


async def _invoke_maybe_async(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    return await res if inspect.isawaitable(res) else res


def _symexec_arch(unidbg_arch: str) -> str:
    low = (unidbg_arch or "arm64").strip().lower()
    if low in {"arm32", "armv7", "armeabi", "armeabi-v7a"}:
        return "arm"
    if low in {"thumb", "thumb2"}:
        return "thumb"
    return "arm64"


def _default_symbolic_regs(sym_arch: str) -> list[str]:
    if sym_arch in {"arm", "thumb"}:
        return list(_DEFAULT_ARM32_SYM_REGS)
    return list(_DEFAULT_ARM64_SYM_REGS)


# ---------------------------------------------------------------------------
# Bounded 4-stage concolic exploration orchestrator
# ---------------------------------------------------------------------------


async def run_coverage_frontier_probe(
    *,
    unidbg_runner: Callable[[dict[str, Any]], Any],
    base_spec: Mapping[str, Any],
    static_map: StaticProgramMap | None = None,
    symexec_runner: Callable[[str, dict[str, Any], float], Any] | None = None,
    config: CoverageProbeConfig | None = None,
    explicit_inputs: Sequence[Any] | None = None,
    base_call_args: Sequence[Any] | None = None,
    frontier_traces: Mapping[int, Sequence[Mapping[str, Any]]] | None = None,
    dynamic_call_edges: Iterable[tuple[int, int]] = (),
    clock: Callable[[], float] = time.monotonic,
) -> CoverageFrontierReport:
    """Execute bounded 4-stage coverage-frontier exploration.

    Stage 1: Initial unidbg ``coverage_probe`` batch run (seeds + lightweight mutations).
    Stage 2: Extract branch/callsite frontiers & propagate ``env_blocks`` over CFG/CG.
    Stage 3: For reachable, non-env-blocked frontiers (up to ``max_frontier_solves`` and
             within ``total_budget_ms``), invoke bounded symexec (``flip_branch`` / ``solve_path``)
             with strict per-solve timeout ``solve_timeout_ms``.
    Stage 4: Replay every SAT witness through unidbg ``coverage_probe`` to confirm actual
             target block hit before upgrading any function to ``triggered_by_flip``.
    """
    cfg = config or CoverageProbeConfig()
    start_ts = clock()
    deadline = start_ts + (cfg.total_budget_ms / 1000.0)

    def _remaining_ms() -> float:
        return max(0.0, (deadline - clock()) * 1000.0)

    # Stage 1: Initial unidbg coverage_probe run
    seed_inputs = build_seed_inputs(
        explicit_inputs=explicit_inputs,
        base_call_args=base_call_args,
        max_rounds=cfg.max_rounds,
        enable_seed_mutations=cfg.enable_seed_mutations,
    )
    stage1_spec: dict[str, Any] = copy.deepcopy(dict(base_spec))
    stage1_spec["action"] = "coverage_probe"
    stage1_spec["max_rounds"] = cfg.max_rounds
    stage1_spec["stall_rounds"] = cfg.stall_rounds
    stage1_spec["max_blocks"] = cfg.max_blocks
    stage1_spec["max_edges"] = cfg.max_edges
    stage1_spec["max_env_blocks"] = cfg.max_env_blocks
    stage1_spec["snapshot_mode"] = cfg.snapshot_mode
    stage1_spec["snapshot_mb"] = cfg.snapshot_mb
    stage1_spec["coverage_include_init"] = cfg.coverage_include_init
    if seed_inputs:
        stage1_spec["inputs"] = seed_inputs
    rem_stage1_ms = max(50.0, _remaining_ms())
    limits = dict(stage1_spec["limits"]) if isinstance(stage1_spec.get("limits"), Mapping) else {}
    stage1_timeout_ms = max(
        500,
        int(min(limits.get("timeout_ms", cfg.total_budget_ms), cfg.total_budget_ms, rem_stage1_ms)),
    )
    limits["timeout_ms"] = stage1_timeout_ms
    stage1_spec["limits"] = limits

    stage1_timed_out = False
    try:
        stage1_resp = await asyncio.wait_for(
            _invoke_maybe_async(unidbg_runner, stage1_spec),
            timeout=max(0.05, rem_stage1_ms / 1000.0),
        )
    except TimeoutError:
        stage1_timed_out = True
        stage1_resp = {
            "ok": False,
            "status": "timeout",
            "error": "stage1_coverage_probe_timeout",
            "hit_block_offsets": [],
            "env_blocks": [],
        }

    if not isinstance(stage1_resp, Mapping):
        return CoverageFrontierReport(
            ok=False,
            status="error",
            error="unidbg coverage_probe returned non-object response",
            elapsed_ms=(clock() - start_ts) * 1000.0,
        )

    telemetry = _extract_unidbg_telemetry(stage1_resp)
    initial_hits = set(normalize_hit_offsets(stage1_resp.get("hit_block_offsets") or ()))
    all_env_blocks: list[EnvBlockEvent] = _parse_env_blocks(stage1_resp.get("env_blocks"))
    stage1_ok = bool(stage1_resp.get("ok", True))
    stage1_status = str(stage1_resp.get("status") or ("ok" if stage1_ok else "error"))
    stage1_err = str(stage1_resp["error"]) if stage1_resp.get("error") is not None else None

    if static_map is None:
        return CoverageFrontierReport(
            ok=stage1_ok,
            status=stage1_status,
            hit_block_offsets=tuple(sorted(initial_hits)),
            initial_hit_block_offsets=tuple(sorted(initial_hits)),
            replay_hit_block_offsets=(),
            env_blocks=_dedup_env_blocks(all_env_blocks),
            unidbg_telemetry=telemetry,
            budget_exhausted=stage1_timed_out,
            elapsed_ms=(clock() - start_ts) * 1000.0,
            error=stage1_err,
        )

    # Stage 2, 3, 4: Iterative bounded frontier extraction -> symexec -> replay verification
    confirmed_replay_hits: set[int] = set()
    trigger_witnesses: dict[int, dict[str, Any]] = {}
    solve_attempts: list[SymExecSolveAttempt] = []
    attempted_frontier_ids: set[str] = set()
    budget_exhausted = stage1_timed_out

    sym_arch = _symexec_arch(str(base_spec.get("arch") or static_map.arch or "arm64"))
    sym_regs = _default_symbolic_regs(sym_arch)
    traces_by_block = frontier_traces or {}
    dyn_edges = tuple(dynamic_call_edges)

    can_solve = (
        symexec_runner is not None
        and cfg.symexec_mode != "off"
        and cfg.max_frontier_solves > 0
        and stage1_ok
    )

    while True:
        current_hits = initial_hits | confirmed_replay_hits
        dedup_round_env = _dedup_env_blocks(all_env_blocks)
        frontiers = await asyncio.to_thread(
            extract_frontiers,
            static_map,
            current_hits,
            env_blocks=dedup_round_env,
            dynamic_call_edges=dyn_edges,
        )
        candidate_frontiers = [
            f for f in frontiers if not f.is_env_blocked and f.frontier_id not in attempted_frontier_ids
        ]
        if not candidate_frontiers or not can_solve:
            break

        made_confirmed_progress = False
        for frontier in candidate_frontiers:
            if len(solve_attempts) >= cfg.max_frontier_solves:
                budget_exhausted = True
                break
            rem_ms = _remaining_ms()
            if rem_ms < MIN_SOLVE_TIMEOUT_MS:
                budget_exhausted = True
                break

            attempted_frontier_ids.add(frontier.frontier_id)
            eff_solve_ms = int(min(cfg.solve_timeout_ms, rem_ms))
            trace = traces_by_block.get(frontier.source_block) or traces_by_block.get(frontier.branch_offset)

            if cfg.symexec_mode == "flip_branch" or (cfg.symexec_mode == "auto" and trace):
                method = "flip_branch"
                sym_payload: dict[str, Any] = {
                    "arch": sym_arch,
                    "trace": list(trace) if trace else [],
                    "branch_address": format_offset(frontier.branch_offset),
                    "target_address": format_offset(frontier.target_offset),
                    "symbolic_regs": list(sym_regs),
                    "timeout_ms": eff_solve_ms,
                }
            else:
                method = "solve_path"
                sym_payload = {
                    "arch": sym_arch,
                    "code_hex": frontier.code_hex or "",
                    "base_addr": format_offset(frontier.source_block),
                    "branch_address": format_offset(frontier.branch_offset),
                    "target_address": format_offset(frontier.target_offset),
                    "symbolic_vars": list(sym_regs),
                    "target_constraints": [f"pc == {format_offset(frontier.target_offset)}"],
                    "timeout_ms": eff_solve_ms,
                }

            solve_start = clock()
            try:
                assert symexec_runner is not None
                sym_raw = await asyncio.wait_for(
                    _invoke_maybe_async(symexec_runner, method, sym_payload, eff_solve_ms / 1000.0),
                    timeout=eff_solve_ms / 1000.0,
                )
            except TimeoutError:
                solve_attempts.append(
                    SymExecSolveAttempt(
                        frontier_id=frontier.frontier_id,
                        source_block=frontier.source_block,
                        branch_offset=frontier.branch_offset,
                        target_offset=frontier.target_offset,
                        target_function=frontier.target_function,
                        method=method,
                        solver_status="timeout",
                        elapsed_ms=(clock() - solve_start) * 1000.0,
                        reason="solve_timeout_exceeded",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001
                solve_attempts.append(
                    SymExecSolveAttempt(
                        frontier_id=frontier.frontier_id,
                        source_block=frontier.source_block,
                        branch_offset=frontier.branch_offset,
                        target_offset=frontier.target_offset,
                        target_function=frontier.target_function,
                        method=method,
                        solver_status="error",
                        elapsed_ms=(clock() - solve_start) * 1000.0,
                        reason=type(exc).__name__,
                    )
                )
                continue

            solve_elapsed = (clock() - solve_start) * 1000.0
            if not isinstance(sym_raw, Mapping):
                solve_attempts.append(
                    SymExecSolveAttempt(
                        frontier_id=frontier.frontier_id,
                        source_block=frontier.source_block,
                        branch_offset=frontier.branch_offset,
                        target_offset=frontier.target_offset,
                        target_function=frontier.target_function,
                        method=method,
                        solver_status="error",
                        elapsed_ms=solve_elapsed,
                        reason="invalid_symexec_response",
                    )
                )
                continue

            verdict = _extract_solver_status(sym_raw)
            attempt = SymExecSolveAttempt(
                frontier_id=frontier.frontier_id,
                source_block=frontier.source_block,
                branch_offset=frontier.branch_offset,
                target_offset=frontier.target_offset,
                target_function=frontier.target_function,
                method=method,
                solver_status=verdict,
                elapsed_ms=solve_elapsed,
            )

            # Stage 4: Mandatory unidbg replay confirmation for every SAT witness
            if verdict == "sat":
                rem_after_solve = _remaining_ms()
                if rem_after_solve < 50.0:
                    attempt.reason = "total_budget_exhausted_before_replay"
                    budget_exhausted = True
                    solve_attempts.append(attempt)
                    break

                witness_input = _witness_to_replay_input(
                    sym_raw, frontier=frontier, base_call_args=base_call_args
                )
                attempt.witness_input = witness_input
                attempt.replay_attempted = True

                replay_spec: dict[str, Any] = copy.deepcopy(dict(base_spec))
                replay_spec["action"] = "coverage_probe"
                replay_spec["inputs"] = [witness_input]
                replay_spec["max_rounds"] = 1
                replay_spec["stall_rounds"] = 0
                replay_spec["max_blocks"] = cfg.max_blocks
                replay_spec["max_edges"] = cfg.max_edges
                replay_spec["max_env_blocks"] = cfg.max_env_blocks
                replay_spec["snapshot_mode"] = cfg.snapshot_mode
                replay_spec["snapshot_mb"] = cfg.snapshot_mb
                replay_spec["coverage_include_init"] = cfg.coverage_include_init
                rlim = dict(replay_spec["limits"]) if isinstance(replay_spec.get("limits"), Mapping) else {}
                rlim["timeout_ms"] = max(500, int(min(rlim.get("timeout_ms", rem_after_solve), rem_after_solve)))
                replay_spec["limits"] = rlim

                try:
                    replay_resp = await asyncio.wait_for(
                        _invoke_maybe_async(unidbg_runner, replay_spec),
                        timeout=max(0.05, rem_after_solve / 1000.0),
                    )
                except TimeoutError:
                    attempt.replay_confirmed = False
                    attempt.reason = "replay_timeout_exceeded"
                    budget_exhausted = True
                    solve_attempts.append(attempt)
                    break
                except Exception as exc:  # noqa: BLE001
                    attempt.replay_confirmed = False
                    attempt.reason = f"replay_error:{type(exc).__name__}"
                    solve_attempts.append(attempt)
                    continue

                if not isinstance(replay_resp, Mapping):
                    attempt.replay_confirmed = False
                    attempt.reason = "replay_invalid_response"
                    solve_attempts.append(attempt)
                    continue

                all_env_blocks.extend(_parse_env_blocks(replay_resp.get("env_blocks")))
                replay_hits = set(normalize_hit_offsets(replay_resp.get("hit_block_offsets") or ()))
                replay_blocks_mapped, replay_funcs_mapped, _ = map_hit_blocks_and_functions(
                    static_map, replay_hits
                )

                if frontier.kind == "branch":
                    target_confirmed = (
                        frontier.target_offset in replay_hits
                        or frontier.target_offset in replay_blocks_mapped
                    )
                else:
                    target_confirmed = (
                        frontier.target_offset in replay_hits
                        or frontier.target_offset in replay_blocks_mapped
                        or frontier.target_function in replay_funcs_mapped
                    )

                attempt.replay_confirmed = target_confirmed
                if target_confirmed:
                    newly_hit = replay_hits - (initial_hits | confirmed_replay_hits)
                    attempt.replay_new_blocks = tuple(sorted(newly_hit))
                    confirmed_replay_hits.update(replay_hits - initial_hits)
                    for fn_off in replay_funcs_mapped:
                        if fn_off not in trigger_witnesses:
                            trigger_witnesses[fn_off] = {
                                "frontier_id": frontier.frontier_id,
                                "method": method,
                                "witness_input": copy.deepcopy(witness_input),
                            }
                    made_confirmed_progress = True
                else:
                    attempt.reason = "replay_target_not_hit"

            solve_attempts.append(attempt)

            if made_confirmed_progress:
                # Re-extract frontiers with newly discovered blocks
                break

        if not made_confirmed_progress or budget_exhausted:
            break

    final_hits = initial_hits | confirmed_replay_hits
    dedup_env = _dedup_env_blocks(all_env_blocks)

    def _finalize_graph() -> tuple[list[FrontierEdge], dict[int, FunctionClassification], dict[str, int], bool]:
        f_list = extract_frontiers(
            static_map,
            final_hits,
            env_blocks=dedup_env,
            dynamic_call_edges=dyn_edges,
        )
        reach_truncated = any(f.reachability_truncated for f in f_list)
        cls_map, summary = classify_functions(
            static_map,
            initial_hit_blocks=initial_hits,
            replay_hit_blocks=confirmed_replay_hits,
            frontiers=f_list,
            solve_attempts=solve_attempts,
            env_blocks=dedup_env,
            dynamic_call_edges=dyn_edges,
            trigger_witnesses=trigger_witnesses,
            budget_was_exhausted=budget_exhausted,
            reachability_truncated=reach_truncated,
        )
        return f_list, cls_map, summary, reach_truncated

    final_frontiers, classifications, counts, reach_truncated = await asyncio.to_thread(_finalize_graph)
    return CoverageFrontierReport(
        ok=stage1_ok,
        status=stage1_status,
        classifications=classifications,
        summary_counts=counts,
        frontiers=tuple(final_frontiers),
        solve_attempts=tuple(solve_attempts),
        hit_block_offsets=tuple(sorted(final_hits)),
        initial_hit_block_offsets=tuple(sorted(initial_hits)),
        replay_hit_block_offsets=tuple(sorted(confirmed_replay_hits)),
        env_blocks=dedup_env,
        unidbg_telemetry=telemetry,
        budget_exhausted=budget_exhausted,
        reachability_truncated=reach_truncated,
        elapsed_ms=(clock() - start_ts) * 1000.0,
        error=stage1_err,
    )


def make_symexec_plugin_runner(
    symexec_plugin: Any,
) -> Callable[[str, dict[str, Any], float], Any] | None:
    """Wrap an active ``SymExecPlugin`` into a runner callable for ``run_coverage_frontier_probe``."""
    if symexec_plugin is None:
        return None
    enabled = getattr(symexec_plugin, "enabled", None)
    if enabled is None:
        enabled = getattr(getattr(symexec_plugin, "config", None), "enabled", False)
    if not enabled or not callable(getattr(symexec_plugin, "run_job", None)):
        return None

    async def _run(method: str, payload: dict[str, Any], timeout_seconds: float) -> dict[str, Any]:
        if method == "flip_branch" and not payload.get("trace"):
            return {"ok": False, "status": "unknown", "reason": "missing_trace_for_flip_branch"}
        if method == "solve_path" and not payload.get("code_hex"):
            return {"ok": False, "status": "unknown", "reason": "missing_code_hex_for_solve_path"}
        return await symexec_plugin.run_job(method, payload, timeout_seconds=max(0.5, timeout_seconds))

    return _run


__all__ = [
    "ALL_CLASSIFICATION_STATES",
    "CoverageFrontierReport",
    "CoverageProbeConfig",
    "DEFAULT_MAX_BLOCKS",
    "DEFAULT_MAX_EDGES",
    "DEFAULT_MAX_ENV_BLOCKS",
    "DEFAULT_MAX_FRONTIER_SOLVES",
    "DEFAULT_MAX_ROUNDS",
    "DEFAULT_SNAPSHOT_MB",
    "DEFAULT_SOLVE_TIMEOUT_MS",
    "DEFAULT_STALL_ROUNDS",
    "DEFAULT_TOTAL_BUDGET_MS",
    "EnvBlockEvent",
    "FrontierEdge",
    "FunctionClassification",
    "FunctionCoverageState",
    "MAX_BLOCKS_CAP",
    "MAX_EDGES_CAP",
    "MAX_ENV_BLOCKS_CAP",
    "MAX_FRONTIER_SOLVES_CAP",
    "MAX_ROUNDS_CAP",
    "MAX_SNAPSHOT_MB_CAP",
    "MAX_SOLVE_TIMEOUT_MS",
    "MAX_STALL_ROUNDS_CAP",
    "MAX_TOTAL_BUDGET_MS",
    "MIN_SOLVE_TIMEOUT_MS",
    "MIN_TOTAL_BUDGET_MS",
    "SUPPORTED_SNAPSHOT_MODES",
    "SUPPORTED_SYMEXEC_MODES",
    "StaticBlock",
    "StaticFunction",
    "StaticProgramMap",
    "SymExecSolveAttempt",
    "build_seed_inputs",
    "classify_functions",
    "compute_static_reachable_functions",
    "extract_frontiers",
    "format_offset",
    "make_symexec_plugin_runner",
    "map_hit_blocks_and_functions",
    "normalize_hit_offsets",
    "normalize_probe_input_item",
    "parse_offset",
    "propagate_env_blocks",
    "run_coverage_frontier_probe",
]
