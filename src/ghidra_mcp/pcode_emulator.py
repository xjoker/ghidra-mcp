"""Bounded copy-on-write P-Code micro-emulation engine around Ghidra's EmulatorHelper."""

from __future__ import annotations

import bisect
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
import math
from time import monotonic
from typing import Any, Protocol, runtime_checkable
import unicodedata

from .memory_cache import MemoryMirror

DEFAULT_MAX_STEPS, HARD_MAX_STEPS = 50_000, 500_000
DEFAULT_MAX_DIRTY_BYTES, HARD_MAX_DIRTY_BYTES = 2 * 1024 * 1024, 16 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS, HARD_MAX_TIMEOUT_SECONDS = 5.0, 30.0
DEFAULT_STACK_SIZE, DEFAULT_STACK_HEADROOM = 64 * 1024, 0x1000
DEFAULT_RETURN_SENTINEL = 0xDEAD_BEE0
DEFAULT_MIN_STRING_LEN, DEFAULT_ASCII_PREVIEW_LEN = 4, 128
_STACK64, _STACK32 = 0x0000_7FFF_F000_0000, 0x7FFF_0000
_EXTERNAL_BLOCK_NAMES: frozenset[str] = frozenset(
    "EXTERNAL .plt .plt.got .plt.sec __stubs __auth_stubs __symbol_stub1 "
    "__la_symbol_ptr __got .got.plt .idata".split()
)


class StopReason(StrEnum):
    RETURNED = "returned"
    TAINTED_EXTERNAL_CALL = "tainted_external_call"
    UNMAPPED_ACCESS = "unmapped_access"
    STEP_LIMIT = "step_limit"
    DIRTY_LIMIT = "dirty_limit"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ArchProfile:
    name: str
    pointer_size: int
    endianness: str
    pc_register: str
    sp_register: str
    link_register: str | None
    context_thumb_register: str | None
    default_stack_base: int
    default_stack_size: int = DEFAULT_STACK_SIZE
    return_sentinel: int = DEFAULT_RETURN_SENTINEL
    default_inspect_registers: tuple[str, ...] = ()

    @property
    def default_sp(self) -> int:
        return (self.default_stack_base + self.default_stack_size - DEFAULT_STACK_HEADROOM) & ~0xF


ARCH_ARM64 = ArchProfile("arm64", 8, "little", "pc", "sp", "x30", None, _STACK64, default_inspect_registers=("pc", "sp", "x0", "x1", "x2", "x3", "x30"))
ARCH_ARM32 = ArchProfile("arm32", 4, "little", "pc", "sp", "lr", "TMode", _STACK32, default_inspect_registers=("pc", "sp", "r0", "r1", "r2", "r3", "lr", "TMode"))
ARCH_X86_64 = ArchProfile("x86_64", 8, "little", "RIP", "RSP", None, None, _STACK64, default_inspect_registers=("RIP", "RSP", "RAX", "RBX", "RCX", "RDX", "RDI", "RSI"))
ARCH_X86 = ArchProfile("x86", 4, "little", "EIP", "ESP", None, None, _STACK32, default_inspect_registers=("EIP", "ESP", "EAX", "EBX", "ECX", "EDX"))
ARCH_MIPS32 = ArchProfile("mips32", 4, "big", "pc", "sp", "ra", None, _STACK32, default_inspect_registers=("pc", "sp", "v0", "v1", "a0", "a1", "ra"))
ARCH_RISCV64 = ArchProfile("riscv64", 8, "little", "pc", "sp", "ra", None, _STACK64, default_inspect_registers=("pc", "sp", "a0", "a1", "a2", "a3", "ra"))

_ARCH_RULES: tuple[tuple[Callable[[str, int | None], bool], ArchProfile], ...] = (
    (lambda r, _: "AARCH64" in r or "ARM64" in r, ARCH_ARM64),
    (lambda r, p: (r == "ARM" or r.startswith(("ARM:", "ARMV")) or "ARM32" in r or "THUMB" in r) and p in (None, 4), ARCH_ARM32),
    (lambda r, p: "X86_64" in r or "AMD64" in r or ("X86" in r and (":64:" in r or p == 8)), ARCH_X86_64),
    (lambda r, _: any(k in r for k in ("X86", "I386", "I686")), ARCH_X86),
    (lambda r, _: "MIPS" in r, ARCH_MIPS32),
    (lambda r, _: "RISCV" in r, ARCH_RISCV64),
)


def _opt_call(obj: Any, name: str, *args: Any) -> Any:
    return fn(*args) if callable(fn := getattr(obj, name, None)) else None


def _try_call(obj: Any, name: str, *args: Any) -> Any:
    try:
        return _opt_call(obj, name, *args)
    except Exception:
        return None


def detect_arch_profile(
    arch_hint: str | None = None, *, pointer_size: int | None = None, endianness: str | None = None
) -> ArchProfile:
    """Resolve an ArchProfile from a Ghidra language ID or arch name."""
    raw = (arch_hint or "").strip().upper()
    resolved_endian = endianness or ("big" if ":BE:" in raw else "little" if ":LE:" in raw else None)
    if (base := next((prof for pred, prof in _ARCH_RULES if pred(raw, pointer_size)), None)) is None:
        ptr = pointer_size if pointer_size in (4, 8) else 8
        base = ArchProfile(f"generic{ptr * 8}", ptr, resolved_endian or "little", "pc", "sp", None, None, _STACK64 if ptr == 8 else _STACK32, default_inspect_registers=("pc", "sp"))
    final_endian, final_ptr = resolved_endian or base.endianness, (pointer_size if pointer_size in (4, 8) else base.pointer_size)
    if final_endian == base.endianness and final_ptr == base.pointer_size:
        return base
    return replace(base, pointer_size=final_ptr, endianness=final_endian, default_stack_base=_STACK64 if final_ptr == 8 else _STACK32)


def detect_arch_profile_from_program(program: Any) -> ArchProfile:
    """Inspect a Ghidra Program (read-only) and return its ArchProfile."""
    raw_lang, raw_ptr, mem = _try_call(program, "getLanguageID"), _try_call(program, "getDefaultPointerSize"), _try_call(program, "getMemory")
    is_be = _try_call(mem, "isBigEndian") if mem is not None else None
    return detect_arch_profile(
        str(raw_lang) if raw_lang is not None else "",
        pointer_size=int(raw_ptr) if raw_ptr is not None else None,
        endianness=("big" if bool(is_be) else "little") if is_be is not None else None,
    )


@dataclass(frozen=True, slots=True)
class TaintOrigin:
    address: int
    symbol: str | None = None
    reason: str = "external_call"

    def to_dict(self) -> dict[str, Any]:
        return {"address": f"0x{self.address:x}", "address_int": self.address, "symbol": self.symbol, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class DirtyRegion:
    address: int
    length: int
    data: bytes
    ascii_preview: str
    utf8_strings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}", "address_int": self.address, "length": self.length,
            "hex": self.data.hex(), "ascii_preview": self.ascii_preview, "utf8_strings": list(self.utf8_strings),
        }


@dataclass(frozen=True, slots=True)
class EmulationResult:
    stop_reason: StopReason
    steps: int
    elapsed_ms: float
    entry_address: int
    effective_entry_address: int
    thumb_mode: bool
    taint_origin: TaintOrigin | None
    final_registers: dict[str, int]
    dirty_regions: tuple[DirtyRegion, ...]
    decrypted_strings: tuple[str, ...]
    total_dirty_bytes: int
    error_detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "stop_reason": str(self.stop_reason), "steps": self.steps, "elapsed_ms": round(self.elapsed_ms, 3),
            "entry_address": f"0x{self.entry_address:x}", "effective_entry_address": f"0x{self.effective_entry_address:x}",
            "thumb_mode": self.thumb_mode, "taint_origin": self.taint_origin.to_dict() if self.taint_origin is not None else None,
            "final_registers": {n: f"0x{v:x}" for n, v in self.final_registers.items()},
            "dirty_regions": [r.to_dict() for r in self.dirty_regions],
            "decrypted_strings": list(self.decrypted_strings), "total_dirty_bytes": self.total_dirty_bytes,
        }
        if self.error_detail:
            payload["error_detail"] = self.error_detail
        return payload


@runtime_checkable
class EmulatorBackend(Protocol):
    @property
    def arch_profile(self) -> ArchProfile: ...
    def read_register(self, name: str) -> int: ...
    def write_register(self, name: str, value: int) -> None: ...
    def set_context_register(self, name: str, value: int, address: int | None = None) -> None: ...
    def get_pc(self) -> int: ...
    def set_pc(self, address: int) -> None: ...
    def read_memory(self, address: int, length: int) -> bytes: ...
    def write_memory(self, address: int, data: bytes) -> None: ...
    def step(self) -> bool: ...
    def get_last_error(self) -> str | None: ...
    def is_address_mapped(self, address: int) -> bool: ...
    def resolve_external(self, address: int) -> tuple[bool, str | None]: ...
    def get_written_ranges(self) -> Sequence[tuple[int, int]]: ...
    def read_original_memory(self, address: int, length: int) -> bytes | None: ...
    def dispose(self) -> None: ...


def extract_utf8_strings(data: bytes, *, min_length: int = DEFAULT_MIN_STRING_LEN) -> tuple[str, ...]:
    """Extract deduplicated printable ASCII/UTF-8 strings of length >= min_length."""
    if min_length < 1 or not data:
        return ()
    results, seen, buf, idx, n = [], set(), [], 0, len(data)

    def _flush() -> None:
        if len(buf) >= min_length and (s := "".join(buf)) not in seen:
            seen.add(s)
            results.append(s)
        buf.clear()

    while idx < n:
        b = data[idx]
        if 0x20 <= b <= 0x7E:
            buf.append(chr(b))
            idx += 1
            continue
        if 0xC2 <= b <= 0xF4 and idx + (w := 2 if b < 0xE0 else 3 if b < 0xF0 else 4) <= n:
            try:
                ch = data[idx : idx + w].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                ch = ""
            if len(ch) == 1 and (cat := unicodedata.category(ch)) and (cat == "Zs" if cat[0] in ("C", "Z") else ch.isprintable()):
                buf.append(ch)
                idx += w
                continue
        _flush()
        idx += 1
    _flush()
    return tuple(results)


def make_ascii_preview(data: bytes, *, max_bytes: int = DEFAULT_ASCII_PREVIEW_LEN) -> str:
    preview = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data[:max_bytes])
    return f"{preview}..." if len(data) > max_bytes else preview


def coalesce_ranges(ranges: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge overlapping or contiguous (start, length) byte intervals."""
    merged: list[tuple[int, int]] = []
    for s, e in sorted((s, s + length) for s, length in ranges if length > 0):
        if merged and s <= merged[-1][0] + merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e - merged[-1][0]))
        else:
            merged.append((s, e - s))
    return merged


def exclude_interval(ranges: Sequence[tuple[int, int]], excl_start: int, excl_end: int) -> list[tuple[int, int]]:
    """Subtract [excl_start, excl_end) from (start, length) ranges."""
    if excl_end <= excl_start:
        return list(ranges)
    out: list[tuple[int, int]] = []
    for start, length in ranges:
        end = start + length
        if end <= excl_start or start >= excl_end:
            out.append((start, length))
        else:
            out.extend(r for r in ((start, excl_start - start), (excl_end, end - excl_end)) if r[1] > 0)
    return out


def diff_memory_snapshots(base_address: int, original: bytes, mutated: bytes, *, min_gap: int = 16) -> list[tuple[int, bytes]]:
    """Diff two byte buffers and return contiguous changed (address, bytes) spans."""
    spans: list[tuple[int, int]] = []
    for idx in range(min(len(original), len(mutated))):
        if original[idx] != mutated[idx]:
            if spans and idx - spans[-1][1] < min_gap:
                spans[-1] = (spans[-1][0], idx + 1)
            else:
                spans.append((idx, idx + 1))
    return [(base_address + lo, mutated[lo:hi]) for lo, hi in spans]


def _filtered_written_ranges(backend: EmulatorBackend, stack_base: int, stack_end: int, include_stack: bool) -> list[tuple[int, int]]:
    raw = coalesce_ranges(backend.get_written_ranges())
    return raw if include_stack else exclude_interval(raw, stack_base, stack_end)


class _DirtyByteTracker:
    """Incremental coalesced dirty-byte counter with O(1) amortized interval insertion."""

    __slots__ = ("_starts", "_ends", "_stack_base", "_stack_end", "_include_stack", "total_bytes")

    def __init__(self, stack_base: int, stack_end: int, include_stack: bool) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._stack_base = stack_base
        self._stack_end = stack_end
        self._include_stack = include_stack
        self.total_bytes = 0

    def _insert_span(self, s: int, e: int) -> None:
        if e <= s:
            return
        starts, ends = self._starts, self._ends
        if not starts or s > ends[-1]:
            starts.append(s)
            ends.append(e)
            self.total_bytes += e - s
            return
        if s >= starts[-1]:
            if e > ends[-1]:
                self.total_bytes += e - ends[-1]
                ends[-1] = e
            return
        if s <= starts[0] and e >= starts[0] and (len(starts) == 1 or e < starts[1]):
            self.total_bytes += starts[0] - s
            starts[0] = s
            if e > ends[0]:
                self.total_bytes += e - ends[0]
                ends[0] = e
            return
        lo = bisect.bisect_left(ends, s)
        hi = bisect.bisect_right(starts, e)
        if lo == hi:
            starts.insert(lo, s)
            ends.insert(lo, e)
            self.total_bytes += e - s
            return
        removed = 0
        for idx in range(lo, hi):
            removed += ends[idx] - starts[idx]
        merged_s = s if s < starts[lo] else starts[lo]
        merged_e = e if e > ends[hi - 1] else ends[hi - 1]
        starts[lo:hi] = [merged_s]
        ends[lo:hi] = [merged_e]
        self.total_bytes += (merged_e - merged_s) - removed

    def intervals(self) -> Iterator[tuple[int, int]]:
        return zip(self._starts, self._ends)

    def add_range(self, start: int, length: int) -> None:
        if length <= 0:
            return
        end = start + length
        if self._include_stack or self._stack_end <= self._stack_base:
            self._insert_span(start, end)
            return
        sb, se = self._stack_base, self._stack_end
        if end <= sb or start >= se:
            self._insert_span(start, end)
            return
        if start < sb:
            self._insert_span(start, sb)
        if end > se:
            self._insert_span(se, end)

    def reset_from_ranges(self, ranges: Sequence[tuple[int, int]]) -> None:
        self._starts.clear()
        self._ends.clear()
        self.total_bytes = 0
        for s, ln in ranges:
            self.add_range(s, ln)


def _build_dirty_regions(
    backend: EmulatorBackend, *, stack_base: int, stack_end: int, include_stack: bool, min_string_length: int, max_dirty_bytes: int
) -> tuple[tuple[DirtyRegion, ...], tuple[str, ...], int]:
    regions, all_strings, seen_strings, total_dirty = [], [], set(), 0
    for start, length in _filtered_written_ranges(backend, stack_base, stack_end, include_stack):
        if (read_len := min(length, max(0, max_dirty_bytes - total_dirty))) <= 0:
            break
        if not (current := backend.read_memory(start, read_len)):
            continue
        if (orig := backend.read_original_memory(start, len(current))) is not None and orig == current:
            continue
        strings = extract_utf8_strings(current, min_length=min_string_length)
        for s in strings:
            if s not in seen_strings:
                seen_strings.add(s)
                all_strings.append(s)
        regions.append(DirtyRegion(start, len(current), current, make_ascii_preview(current), strings))
        total_dirty += len(current)
    return tuple(regions), tuple(all_strings), total_dirty


class GhidraEmulatorBackend:
    """Read-only-ProgramDB wrapper around ghidra.app.emulator.EmulatorHelper."""

    def __init__(
        self, program: Any, *, mirror: MemoryMirror | None = None, stack_base: int | None = None,
        stack_size: int | None = None, helper_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self._program, self._mirror, self._arch = program, mirror, detect_arch_profile_from_program(program)
        self._stack_base = self._arch.default_stack_base if stack_base is None else stack_base
        self._stack_size = self._arch.default_stack_size if stack_size is None else stack_size
        self._stack_end = self._stack_base + self._stack_size
        self._default_space = program.getAddressFactory().getDefaultAddressSpace()
        self._manual_writes: list[tuple[int, int]] = []
        self._dirty_cache_key: tuple[Any, ...] | None = None
        self._dirty_cache_bytes = 0
        self._prev_tracked_tuples: tuple[tuple[int, int], ...] = ()
        self._prev_manual_tuples: tuple[tuple[int, int], ...] = ()
        self._manual_only_tracker: _DirtyByteTracker | None = None
        self._prev_manual_only_tuples: tuple[tuple[int, int], ...] = ()
        self._incremental_tracker: _DirtyByteTracker | None = None
        self._incremental_cfg: tuple[int, int, bool] | None = None
        self._disposed = False
        if helper_factory is not None:
            self._helper = helper_factory(program)
        else:
            from ghidra.app.emulator import EmulatorHelper  # type: ignore[import-not-found]
            self._helper = EmulatorHelper(program)
        _opt_call(self._helper, "enableMemoryWriteTracking", True)

    @property
    def arch_profile(self) -> ArchProfile:
        return self._arch

    def _to_addr(self, address: int) -> Any:
        return self._default_space.getAddress(address)

    def read_register(self, name: str) -> int:
        val = self._helper.readRegister(name)
        return 0 if val is None else (int(val.longValue()) if hasattr(val, "longValue") else int(val))

    def write_register(self, name: str, value: int) -> None:
        self._helper.writeRegister(name, int(value))

    def set_context_register(self, name: str, value: int, address: int | None = None) -> None:
        applied = False
        if callable(set_ctx := getattr(self._helper, "setContextRegister", None)):
            try:
                from ghidra.program.model.lang import RegisterValue  # type: ignore[import-not-found]
                from java.math import BigInteger  # type: ignore[import-not-found]
                if (reg := self._program.getProgramContext().getRegister(name)) is not None:
                    set_ctx(RegisterValue(reg, BigInteger.valueOf(int(value))))
                    applied = True
            except Exception:
                applied = False
        try:
            self._helper.writeRegister(name, int(value))
        except Exception:
            if not applied:
                raise

    def get_pc(self) -> int:
        addr = self._helper.getExecutionAddress()
        return self.read_register(self._arch.pc_register) if addr is None else int(addr.getOffset())

    def set_pc(self, address: int) -> None:
        self._helper.writeRegister(self._arch.pc_register, int(address))

    def read_memory(self, address: int, length: int) -> bytes:
        if length <= 0:
            return b""
        raw = self._helper.readMemory(self._to_addr(address), int(length))
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
        return raw.tobytes() if isinstance(raw, memoryview) else bytes(int(b) & 0xFF for b in raw)

    def write_memory(self, address: int, data: bytes) -> None:
        if data:
            self._helper.writeMemory(self._to_addr(address), data)
            self._manual_writes.append((address, len(data)))

    def step(self) -> bool:
        try:
            from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]
            monitor: Any = TaskMonitor.DUMMY
        except Exception:
            monitor = None
        return bool(self._helper.step(monitor))

    def get_last_error(self) -> str | None:
        return str(err) if (err := _opt_call(self._helper, "getLastError")) else None

    def is_address_mapped(self, address: int) -> bool:
        if self._stack_base <= address < self._stack_end:
            return True
        block = self._program.getMemory().getBlock(self._to_addr(address))
        if block is None or bool(_opt_call(block, "isExternalBlock")):
            return False
        return True if (init := _opt_call(block, "isInitialized")) is None else bool(init)

    def resolve_external(self, address: int) -> tuple[bool, str | None]:
        addr = self._to_addr(address)
        st = _opt_call(self._program, "getSymbolTable")
        sym = st.getPrimarySymbol(addr) if st is not None else None
        sym_name = str(sym.getName()) if sym is not None else None
        if bool(_opt_call(addr, "isExternalAddress")):
            return True, sym_name
        fm = _opt_call(self._program, "getFunctionManager")
        if (func := fm.getFunctionAt(addr) if fm is not None else None) is not None:
            if bool(_opt_call(func, "isExternal")):
                return True, str(func.getName())
            if bool(_opt_call(func, "isThunk")) and (th := _opt_call(func, "getThunkedFunction", True)) is not None and bool(_opt_call(th, "isExternal")):
                return True, str(th.getName())
        if sym is not None and bool(_opt_call(sym, "isExternal")):
            return True, sym_name
        if (block := self._program.getMemory().getBlock(addr)) is not None:
            bname = str(block.getName())
            if bool(_opt_call(block, "isExternalBlock")) or bname in _EXTERNAL_BLOCK_NAMES or bname.lower().startswith(".plt"):
                return True, sym_name or bname
        return False, None

    def get_written_ranges(self) -> Sequence[tuple[int, int]]:
        ranges = list(self._manual_writes)
        if (addr_set := _opt_call(self._helper, "getTrackedMemoryWriteSet")) is not None:
            default_name = str(self._default_space.getName())
            for rng in addr_set.getAddressRanges():
                ma = rng.getMinAddress()
                if (sp := ma.getAddressSpace()) is None or str(sp.getName()) == default_name:
                    ranges.append((int(ma.getOffset()), int(rng.getLength())))
        return ranges

    def _sync_manual_only_tracker(self, stack_base: int, stack_end: int, include_stack: bool) -> _DirtyByteTracker:
        cfg = (stack_base, stack_end, include_stack)
        if self._manual_only_tracker is None or self._incremental_cfg != cfg:
            self._incremental_cfg = cfg
            self._manual_only_tracker = _DirtyByteTracker(stack_base, stack_end, include_stack)
            self._prev_manual_only_tuples = ()
            self._incremental_tracker = None
            self._prev_manual_tuples = ()
            self._prev_tracked_tuples = ()
        cur_tuple = tuple(self._manual_writes)
        prev_tuple = self._prev_manual_only_tuples
        prev_len = len(prev_tuple)
        cur_len = len(cur_tuple)
        if cur_tuple == prev_tuple:
            pass
        elif cur_len > prev_len and (prev_len == 0 or cur_tuple[:prev_len] == prev_tuple):
            for s, ln in cur_tuple[prev_len:]:
                self._manual_only_tracker.add_range(s, ln)
            self._prev_manual_only_tuples = cur_tuple
        else:
            self._manual_only_tracker.reset_from_ranges(cur_tuple)
            self._prev_manual_only_tuples = cur_tuple
        return self._manual_only_tracker

    def get_dirty_byte_count(self, stack_base: int, stack_end: int, include_stack: bool) -> int:
        addr_set = _opt_call(self._helper, "getTrackedMemoryWriteSet")
        if addr_set is not None and callable(get_num := getattr(addr_set, "getNumAddresses", None)):
            num_addrs = int(get_num())
            manual_tracker = self._sync_manual_only_tracker(stack_base, stack_end, include_stack)
            manual_bytes = manual_tracker.total_bytes
            manual_intervals = tuple(manual_tracker.intervals()) if manual_bytes > 0 else ()
            intersect_fn = getattr(addr_set, "intersectRange", None)
            tracked_dirty: int | None = None
            if include_stack or stack_end <= stack_base:
                tracked_dirty = num_addrs
            elif callable(intersect_fn):
                try:
                    stack_set = intersect_fn(self._to_addr(stack_base), self._to_addr(stack_end - 1))
                    if stack_set is not None and callable(s_num := getattr(stack_set, "getNumAddresses", None)):
                        tracked_dirty = max(0, num_addrs - int(s_num()))
                except Exception:
                    tracked_dirty = None
            cache_key = (stack_base, stack_end, include_stack, num_addrs, tracked_dirty, manual_intervals)
            if cache_key == self._dirty_cache_key and tracked_dirty is not None:
                return self._dirty_cache_bytes
            if tracked_dirty is not None:
                if manual_bytes == 0:
                    self._dirty_cache_key, self._dirty_cache_bytes = cache_key, tracked_dirty
                    return tracked_dirty
                if callable(intersect_fn):
                    overlap = 0
                    overlap_ok = True
                    for ms, me in manual_intervals:
                        try:
                            ov_set = intersect_fn(self._to_addr(ms), self._to_addr(me - 1))
                            if ov_set is None or not callable(o_num := getattr(ov_set, "getNumAddresses", None)):
                                overlap_ok = False
                                break
                            overlap += int(o_num())
                        except Exception:
                            overlap_ok = False
                            break
                    if overlap_ok:
                        dirty = max(0, tracked_dirty + manual_bytes - overlap)
                        self._dirty_cache_key, self._dirty_cache_bytes = cache_key, dirty
                        return dirty
            dirty = sum(n for _, n in _filtered_written_ranges(self, stack_base, stack_end, include_stack) if n > 0)
            self._dirty_cache_key, self._dirty_cache_bytes = cache_key, dirty
            return dirty

        cfg = (stack_base, stack_end, include_stack)
        tracked_list = getattr(self._helper, "tracked", None)
        if isinstance(tracked_list, list):
            if self._incremental_tracker is None or self._incremental_cfg != cfg:
                self._incremental_cfg = cfg
                self._incremental_tracker = _DirtyByteTracker(stack_base, stack_end, include_stack)
                self._prev_manual_tuples = ()
                self._prev_tracked_tuples = ()
                self._manual_only_tracker = None
                self._prev_manual_only_tuples = ()
            cur_manual = tuple(self._manual_writes)
            default_name = str(self._default_space.getName())
            cur_tracked_items: list[tuple[int, int]] = []
            for rng in tracked_list:
                ma = rng.getMinAddress()
                if (sp := ma.getAddressSpace()) is None or str(sp.getName()) == default_name:
                    cur_tracked_items.append((int(ma.getOffset()), int(rng.getLength())))
            cur_tracked = tuple(cur_tracked_items)
            pm_len, pt_len = len(self._prev_manual_tuples), len(self._prev_tracked_tuples)
            manual_append_only = len(cur_manual) >= pm_len and (pm_len == 0 or cur_manual[:pm_len] == self._prev_manual_tuples)
            tracked_append_only = len(cur_tracked) >= pt_len and (pt_len == 0 or cur_tracked[:pt_len] == self._prev_tracked_tuples)
            if manual_append_only and tracked_append_only:
                for s, ln in cur_manual[pm_len:]:
                    self._incremental_tracker.add_range(s, ln)
                for s, ln in cur_tracked[pt_len:]:
                    self._incremental_tracker.add_range(s, ln)
            else:
                self._incremental_tracker.reset_from_ranges((*cur_manual, *cur_tracked))
            self._prev_manual_tuples = cur_manual
            self._prev_tracked_tuples = cur_tracked
            return self._incremental_tracker.total_bytes

        return sum(n for _, n in _filtered_written_ranges(self, stack_base, stack_end, include_stack) if n > 0)

    def read_original_memory(self, address: int, length: int) -> bytes | None:
        if length <= 0:
            return b""
        if self._mirror is not None and (hit := self._mirror.read_bytes(f"0x{address:x}", length)) is not None and len(hit[1]) == length:
            return hit[1]
        try:
            from .memory_cache import read_memory_bytes_java_safe

            return read_memory_bytes_java_safe(self._program.getMemory(), self._to_addr(address), length)
        except Exception:
            return None

    def dispose(self) -> None:
        if not self._disposed:
            self._disposed = True
            _opt_call(self._helper, "dispose")


def _parse_address(address: int | str) -> int:
    val = address if isinstance(address, int) else (
        int(t, 16) if (t := address.strip()).lower().startswith("0x") or any(c in "abcdefABCDEF" for c in t) else int(t, 0)
    )
    if val < 0:
        raise ValueError(f"entry_address must be non-negative, got {address!r}")
    return val


def emulate_function_bounded(
    entry_address: int | str, *, backend: EmulatorBackend | None = None, program: Any | None = None,
    mirror: MemoryMirror | None = None, initial_registers: Mapping[str, int] | None = None,
    initial_memory: Mapping[int, bytes] | None = None, taint_addresses: Iterable[int] | Mapping[int, str] | None = None,
    taint_symbols: Mapping[int, str] | None = None, max_steps: int = DEFAULT_MAX_STEPS,
    max_dirty_bytes: int = DEFAULT_MAX_DIRTY_BYTES, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    return_sentinel: int | None = None, stack_base: int | None = None, stack_size: int | None = None,
    include_stack: bool = False, thumb_mode: bool | None = None, inspect_registers: Sequence[str] | None = None,
    min_string_length: int = DEFAULT_MIN_STRING_LEN, dispose_backend: bool | None = None,
    clock: Callable[[], float] = monotonic,
) -> EmulationResult:
    """Execute bounded copy-on-write micro-emulation starting at entry_address."""
    if backend is None and program is None:
        raise ValueError("Either 'backend' or 'program' must be provided.")
    for label, val in (("max_steps", max_steps), ("max_dirty_bytes", max_dirty_bytes), ("timeout_seconds", timeout_seconds)):
        if not math.isfinite(val) or val <= 0:
            raise ValueError(f"{label} must be > 0, got {val}")

    capped_steps, capped_dirty = min(int(max_steps), HARD_MAX_STEPS), min(int(max_dirty_bytes), HARD_MAX_DIRTY_BYTES)
    capped_timeout, raw_entry = min(float(timeout_seconds), HARD_MAX_TIMEOUT_SECONDS), _parse_address(entry_address)
    taint_set: set[int] = set()
    taint_sym_map: dict[int, str] = {}
    for src in (taint_addresses, taint_symbols):
        if isinstance(src, Mapping):
            for addr, sym in src.items():
                taint_set.add(ai := int(addr))
                if sym:
                    taint_sym_map[ai] = str(sym)
        elif src is not None:
            taint_set.update(int(addr) for addr in src)

    owned_backend = backend is None
    if backend is None:
        backend = GhidraEmulatorBackend(program, mirror=mirror, stack_base=stack_base, stack_size=stack_size)
    should_dispose, arch = (owned_backend if dispose_backend is None else dispose_backend), backend.arch_profile
    eff_stack_base = arch.default_stack_base if stack_base is None else stack_base
    eff_stack_size = arch.default_stack_size if stack_size is None else stack_size
    eff_stack_end, eff_sentinel = eff_stack_base + eff_stack_size, (arch.return_sentinel if return_sentinel is None else return_sentinel)
    is_thumb_arch = arch.context_thumb_register is not None
    resolved_thumb = (bool(raw_entry & 1) if thumb_mode is None else bool(thumb_mode)) if is_thumb_arch else False
    effective_entry = raw_entry & ~1 if is_thumb_arch else raw_entry
    start_ts, steps, stop_reason = clock(), 0, StopReason.STEP_LIMIT
    taint_origin: TaintOrigin | None = None
    error_detail: str | None = None

    try:
        init_regs = dict(initial_registers or {})
        eff_sp = int(init_regs.get(arch.sp_register, (eff_stack_base + eff_stack_size - DEFAULT_STACK_HEADROOM) & ~0xF))
        backend.write_register(arch.sp_register, eff_sp)
        if arch.link_register is not None:
            if arch.link_register not in init_regs:
                backend.write_register(arch.link_register, eff_sentinel)
        else:
            backend.write_memory(eff_sp, eff_sentinel.to_bytes(arch.pointer_size, arch.endianness))
        if arch.context_thumb_register is not None:
            backend.set_context_register(arch.context_thumb_register, 1 if resolved_thumb else 0, effective_entry)
        for reg_name, reg_val in init_regs.items():
            backend.write_register(reg_name, int(reg_val))
        for mem_addr, mem_bytes in (initial_memory or {}).items():
            if mem_bytes:
                backend.write_memory(int(mem_addr), bytes(mem_bytes))
        backend.set_pc(effective_entry)
        dirty_count_fn = getattr(backend, "get_dirty_byte_count", None)
        has_dirty_count_fn = callable(dirty_count_fn)
        append_log = getattr(backend, "_written_ranges", None) if not has_dirty_count_fn else None
        use_append_list = isinstance(append_log, list)
        dirty_tracker = _DirtyByteTracker(eff_stack_base, eff_stack_end, include_stack)
        prev_ranges: tuple[tuple[int, int], ...] = ()
        if not has_dirty_count_fn:
            init_ranges = append_log if use_append_list and append_log is not None else backend.get_written_ranges()
            if init_ranges:
                prev_ranges = tuple(init_ranges)
                for s, ln in prev_ranges:
                    dirty_tracker.add_range(s, ln)

        while True:
            pc = backend.get_pc()
            if pc == eff_sentinel or (is_thumb_arch and (pc & ~1) == (eff_sentinel & ~1)):
                stop_reason = StopReason.RETURNED
            elif (clock() - start_ts) >= capped_timeout:
                stop_reason = StopReason.TIMEOUT
            elif steps >= capped_steps:
                stop_reason = StopReason.STEP_LIMIT
            elif (th := pc if pc in taint_set else ((pc & ~1) if is_thumb_arch and (pc & ~1) in taint_set else None)) is not None:
                stop_reason, taint_origin = StopReason.TAINTED_EXTERNAL_CALL, TaintOrigin(pc, taint_sym_map.get(th), "taint_address")
            elif (ext := backend.resolve_external(pc))[0]:
                stop_reason, taint_origin = StopReason.TAINTED_EXTERNAL_CALL, TaintOrigin(pc, ext[1], "external_call")
            elif not backend.is_address_mapped(pc):
                stop_reason, taint_origin = StopReason.UNMAPPED_ACCESS, TaintOrigin(pc, None, "unmapped_pc")
            else:
                step_ok = backend.step()
                steps += 1
                if not step_ok:
                    error_detail = backend.get_last_error()
                    if error_detail and "unmapped" in error_detail.lower():
                        stop_reason, taint_origin = StopReason.UNMAPPED_ACCESS, TaintOrigin(backend.get_pc(), None, "unmapped_access")
                    else:
                        stop_reason = StopReason.ERROR
                    break
                if has_dirty_count_fn:
                    cur_dirty = int(dirty_count_fn(eff_stack_base, eff_stack_end, include_stack))  # type: ignore[misc]
                else:
                    cur_ranges = append_log if use_append_list and append_log is not None else backend.get_written_ranges()
                    cur_tuple = tuple(cur_ranges)
                    prev_len = len(prev_ranges)
                    cur_len = len(cur_tuple)
                    if cur_tuple == prev_ranges:
                        pass
                    elif cur_len > prev_len and (prev_len == 0 or cur_tuple[:prev_len] == prev_ranges):
                        for s, ln in cur_tuple[prev_len:]:
                            dirty_tracker.add_range(s, ln)
                        prev_ranges = cur_tuple
                    else:
                        dirty_tracker.reset_from_ranges(cur_tuple)
                        prev_ranges = cur_tuple
                    cur_dirty = dirty_tracker.total_bytes
                if cur_dirty > capped_dirty:
                    stop_reason = StopReason.DIRTY_LIMIT
                    break
                continue
            break

        dirty_regions, decrypted_strings, total_dirty_bytes = _build_dirty_regions(
            backend, stack_base=eff_stack_base, stack_end=eff_stack_end, include_stack=include_stack,
            min_string_length=min_string_length, max_dirty_bytes=capped_dirty,
        )
        base_regs = inspect_registers if inspect_registers is not None else arch.default_inspect_registers
        final_regs: dict[str, int] = {}
        for name in dict.fromkeys((*base_regs, *init_regs)):
            try:
                final_regs[name] = int(backend.read_register(name))
            except Exception:
                continue
        return EmulationResult(
            stop_reason, steps, (clock() - start_ts) * 1000.0, raw_entry, effective_entry, resolved_thumb,
            taint_origin, final_regs, dirty_regions, decrypted_strings, total_dirty_bytes, error_detail,
        )
    finally:
        if should_dispose:
            backend.dispose()
