"""Bounded copy-on-write P-Code micro-emulation engine around Ghidra's ``EmulatorHelper``.

Provides safe, non-mutating function micro-emulation with:

- **Strict COW isolation**: never writes to ``ProgramDB``; all register/memory
  mutations live inside an ephemeral ``EmulatorHelper`` (or injectable
  :class:`EmulatorBackend` for pure-Python testing without a JVM).
- **Hard resource caps**: bounded ``max_steps``, ``max_dirty_bytes``, and
  wall-clock ``timeout_seconds``, plus synthetic stack and return-address
  sentinel detection.
- **ARMv7a / ARM32 Thumb interworking**: odd entry addresses automatically
  align PC to ``entry_address & ~1`` and set context register ``TMode = 1``.
- **External taint stop-loss**: halts immediately when PC enters external,
  import, PLT/stub, unmapped, or caller-specified taint addresses, recording
  the exact :class:`TaintOrigin`.
- **Dirty-memory diff & string extraction**: coalesces modified non-stack
  byte ranges into :class:`DirtyRegion` artifacts and automatically extracts
  printable ASCII/UTF-8 strings (``len >= 4``) from decrypted buffers.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from time import monotonic
from typing import Any, Protocol, runtime_checkable
import unicodedata

from .memory_cache import MemoryMirror

DEFAULT_MAX_STEPS = 50_000
HARD_MAX_STEPS = 500_000

DEFAULT_MAX_DIRTY_BYTES = 2 * 1024 * 1024  # 2 MiB
HARD_MAX_DIRTY_BYTES = 16 * 1024 * 1024  # 16 MiB

DEFAULT_TIMEOUT_SECONDS = 5.0
HARD_MAX_TIMEOUT_SECONDS = 30.0

DEFAULT_STACK_SIZE = 64 * 1024  # 64 KiB
DEFAULT_STACK_HEADROOM = 0x1000
DEFAULT_RETURN_SENTINEL = 0xDEAD_BEE0
DEFAULT_MIN_STRING_LEN = 4
DEFAULT_ASCII_PREVIEW_LEN = 128

_EXTERNAL_BLOCK_NAMES: frozenset[str] = frozenset(
    {
        "EXTERNAL",
        ".plt",
        ".plt.got",
        ".plt.sec",
        "__stubs",
        "__auth_stubs",
        "__symbol_stub1",
        "__la_symbol_ptr",
        "__got",
        ".got.plt",
        ".idata",
    }
)


class StopReason(StrEnum):
    """Terminal reason for a bounded micro-emulation run."""

    RETURNED = "returned"
    TAINTED_EXTERNAL_CALL = "tainted_external_call"
    UNMAPPED_ACCESS = "unmapped_access"
    STEP_LIMIT = "step_limit"
    DIRTY_LIMIT = "dirty_limit"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ArchProfile:
    """Architecture-specific register, stack, and sentinel conventions."""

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


ARCH_ARM64 = ArchProfile(
    name="arm64",
    pointer_size=8,
    endianness="little",
    pc_register="pc",
    sp_register="sp",
    link_register="x30",
    context_thumb_register=None,
    default_stack_base=0x0000_7FFF_F000_0000,
    default_inspect_registers=("pc", "sp", "x0", "x1", "x2", "x3", "x30"),
)

ARCH_ARM32 = ArchProfile(
    name="arm32",
    pointer_size=4,
    endianness="little",
    pc_register="pc",
    sp_register="sp",
    link_register="lr",
    context_thumb_register="TMode",
    default_stack_base=0x7FFF_0000,
    default_inspect_registers=("pc", "sp", "r0", "r1", "r2", "r3", "lr", "TMode"),
)

ARCH_X86_64 = ArchProfile(
    name="x86_64",
    pointer_size=8,
    endianness="little",
    pc_register="RIP",
    sp_register="RSP",
    link_register=None,
    context_thumb_register=None,
    default_stack_base=0x0000_7FFF_F000_0000,
    default_inspect_registers=("RIP", "RSP", "RAX", "RBX", "RCX", "RDX", "RDI", "RSI"),
)

ARCH_X86 = ArchProfile(
    name="x86",
    pointer_size=4,
    endianness="little",
    pc_register="EIP",
    sp_register="ESP",
    link_register=None,
    context_thumb_register=None,
    default_stack_base=0x7FFF_0000,
    default_inspect_registers=("EIP", "ESP", "EAX", "EBX", "ECX", "EDX"),
)

ARCH_MIPS32 = ArchProfile(
    name="mips32",
    pointer_size=4,
    endianness="big",
    pc_register="pc",
    sp_register="sp",
    link_register="ra",
    context_thumb_register=None,
    default_stack_base=0x7FFF_0000,
    default_inspect_registers=("pc", "sp", "v0", "v1", "a0", "a1", "ra"),
)

ARCH_RISCV64 = ArchProfile(
    name="riscv64",
    pointer_size=8,
    endianness="little",
    pc_register="pc",
    sp_register="sp",
    link_register="ra",
    context_thumb_register=None,
    default_stack_base=0x0000_7FFF_F000_0000,
    default_inspect_registers=("pc", "sp", "a0", "a1", "a2", "a3", "ra"),
)


def detect_arch_profile(
    arch_hint: str | None = None,
    *,
    pointer_size: int | None = None,
    endianness: str | None = None,
) -> ArchProfile:
    """Resolve an :class:`ArchProfile` from a Ghidra language ID or arch name."""

    raw = (arch_hint or "").strip().upper()
    resolved_endian = endianness
    if resolved_endian is None:
        if ":BE:" in raw:
            resolved_endian = "big"
        elif ":LE:" in raw:
            resolved_endian = "little"

    if "AARCH64" in raw or "ARM64" in raw:
        base = ARCH_ARM64
    elif (
        raw == "ARM"
        or raw.startswith("ARM:")
        or raw.startswith("ARMV")
        or "ARM32" in raw
        or "THUMB" in raw
    ) and (pointer_size is None or pointer_size == 4):
        base = ARCH_ARM32
    elif "X86_64" in raw or "AMD64" in raw or ("X86" in raw and (":64:" in raw or pointer_size == 8)):
        base = ARCH_X86_64
    elif "X86" in raw or "I386" in raw or "I686" in raw:
        base = ARCH_X86
    elif "MIPS" in raw:
        base = ARCH_MIPS32
    elif "RISCV" in raw:
        base = ARCH_RISCV64
    else:
        ptr = pointer_size if pointer_size in (4, 8) else 8
        base = ArchProfile(
            name=f"generic{ptr * 8}",
            pointer_size=ptr,
            endianness=resolved_endian or "little",
            pc_register="pc",
            sp_register="sp",
            link_register=None,
            context_thumb_register=None,
            default_stack_base=0x0000_7FFF_F000_0000 if ptr == 8 else 0x7FFF_0000,
            default_inspect_registers=("pc", "sp"),
        )

    final_endian = resolved_endian or base.endianness
    final_ptr = pointer_size if pointer_size in (4, 8) else base.pointer_size
    if final_endian == base.endianness and final_ptr == base.pointer_size:
        return base
    return ArchProfile(
        name=base.name,
        pointer_size=final_ptr,
        endianness=final_endian,
        pc_register=base.pc_register,
        sp_register=base.sp_register,
        link_register=base.link_register,
        context_thumb_register=base.context_thumb_register,
        default_stack_base=0x0000_7FFF_F000_0000 if final_ptr == 8 else 0x7FFF_0000,
        default_stack_size=base.default_stack_size,
        return_sentinel=base.return_sentinel,
        default_inspect_registers=base.default_inspect_registers,
    )


def detect_arch_profile_from_program(program: Any) -> ArchProfile:
    """Inspect a Ghidra ``Program`` (read-only) and return its :class:`ArchProfile`."""

    lang_id = ""
    get_lang_id = getattr(program, "getLanguageID", None)
    if callable(get_lang_id):
        try:
            lang_id = str(get_lang_id())
        except Exception:
            lang_id = ""

    ptr_size: int | None = None
    get_ptr_size = getattr(program, "getDefaultPointerSize", None)
    if callable(get_ptr_size):
        try:
            ptr_size = int(get_ptr_size())
        except Exception:
            ptr_size = None

    endianness: str | None = None
    get_mem = getattr(program, "getMemory", None)
    if callable(get_mem):
        try:
            mem = get_mem()
            is_be = getattr(mem, "isBigEndian", None)
            if callable(is_be):
                endianness = "big" if bool(is_be()) else "little"
        except Exception:
            endianness = None

    return detect_arch_profile(lang_id, pointer_size=ptr_size, endianness=endianness)


@dataclass(frozen=True, slots=True)
class TaintOrigin:
    """Address and optional symbol where execution hit an external taint or unmapped boundary."""

    address: int
    symbol: str | None = None
    reason: str = "external_call"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "address_int": self.address,
            "symbol": self.symbol,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class DirtyRegion:
    """Contiguous range of memory modified during micro-emulation."""

    address: int
    length: int
    data: bytes
    ascii_preview: str
    utf8_strings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "address_int": self.address,
            "length": self.length,
            "hex": self.data.hex(),
            "ascii_preview": self.ascii_preview,
            "utf8_strings": list(self.utf8_strings),
        }


@dataclass(frozen=True, slots=True)
class EmulationResult:
    """Structured outcome of a bounded micro-emulation run."""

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
            "stop_reason": str(self.stop_reason),
            "steps": self.steps,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "entry_address": f"0x{self.entry_address:x}",
            "effective_entry_address": f"0x{self.effective_entry_address:x}",
            "thumb_mode": self.thumb_mode,
            "taint_origin": self.taint_origin.to_dict() if self.taint_origin is not None else None,
            "final_registers": {name: f"0x{val:x}" for name, val in self.final_registers.items()},
            "dirty_regions": [region.to_dict() for region in self.dirty_regions],
            "decrypted_strings": list(self.decrypted_strings),
            "total_dirty_bytes": self.total_dirty_bytes,
        }
        if self.error_detail:
            payload["error_detail"] = self.error_detail
        return payload


@runtime_checkable
class EmulatorBackend(Protocol):
    """Injectable backend protocol decoupling emulation logic from Ghidra's JVM."""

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


# ---------------------------------------------------------------------------
# String extraction & dirty-region diff utilities
# ---------------------------------------------------------------------------


def _is_printable_unicode_char(ch: str) -> bool:
    """Return True if *ch* is a printable non-control, non-private Unicode character."""

    if len(ch) != 1:
        return False
    code = ord(ch)
    if 0x20 <= code <= 0x7E:
        return True
    if code < 0x80:
        return False
    cat = unicodedata.category(ch)
    if cat[0] in ("C", "Z"):
        # Allow normal space-like separators (Zs) if needed, reject control/surrogate/unassigned.
        return cat == "Zs"
    return ch.isprintable()


def extract_utf8_strings(data: bytes, *, min_length: int = DEFAULT_MIN_STRING_LEN) -> tuple[str, ...]:
    """Extract deduplicated printable ASCII/UTF-8 strings of length >= *min_length* from *data*."""

    if min_length < 1 or not data:
        return ()

    results: list[str] = []
    seen: set[str] = set()
    buf: list[str] = []
    n = len(data)
    idx = 0

    def _flush() -> None:
        if len(buf) >= min_length:
            s = "".join(buf)
            if s not in seen:
                seen.add(s)
                results.append(s)
        buf.clear()

    while idx < n:
        b = data[idx]
        if 0x20 <= b <= 0x7E:
            buf.append(chr(b))
            idx += 1
            continue

        if 0xC2 <= b <= 0xF4:
            if b < 0xE0:
                width = 2
            elif b < 0xF0:
                width = 3
            else:
                width = 4
            if idx + width <= n:
                try:
                    ch = data[idx : idx + width].decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    ch = ""
                if len(ch) == 1 and _is_printable_unicode_char(ch):
                    buf.append(ch)
                    idx += width
                    continue

        _flush()
        idx += 1

    _flush()
    return tuple(results)


def make_ascii_preview(data: bytes, *, max_bytes: int = DEFAULT_ASCII_PREVIEW_LEN) -> str:
    """Build a compact printable-ASCII preview string (non-printable bytes shown as ``.``)."""

    sample = data[:max_bytes]
    preview = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in sample)
    if len(data) > max_bytes:
        return f"{preview}..."
    return preview


def coalesce_ranges(ranges: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge overlapping or contiguous ``(start, length)`` byte intervals."""

    intervals = sorted((start, start + length) for start, length in ranges if length > 0)
    if not intervals:
        return []
    merged: list[tuple[int, int]] = []
    cur_start, cur_end = intervals[0]
    for start, end in intervals[1:]:
        if start <= cur_end:
            if end > cur_end:
                cur_end = end
        else:
            merged.append((cur_start, cur_end - cur_start))
            cur_start, cur_end = start, end
    merged.append((cur_start, cur_end - cur_start))
    return merged


def exclude_interval(
    ranges: Sequence[tuple[int, int]],
    excl_start: int,
    excl_end: int,
) -> list[tuple[int, int]]:
    """Subtract ``[excl_start, excl_end)`` from a list of ``(start, length)`` ranges."""

    if excl_end <= excl_start:
        return list(ranges)
    out: list[tuple[int, int]] = []
    for start, length in ranges:
        end = start + length
        if end <= excl_start or start >= excl_end:
            out.append((start, length))
        else:
            if start < excl_start:
                out.append((start, excl_start - start))
            if end > excl_end:
                out.append((excl_end, end - excl_end))
    return out


def diff_memory_snapshots(
    base_address: int,
    original: bytes,
    mutated: bytes,
    *,
    min_gap: int = 16,
) -> list[tuple[int, bytes]]:
    """Diff two equal-length byte buffers and return contiguous changed ``(address, bytes)`` spans."""

    limit = min(len(original), len(mutated))
    diff_indices = [i for i in range(limit) if original[i] != mutated[i]]
    if not diff_indices:
        return []

    spans: list[tuple[int, bytes]] = []
    span_start = diff_indices[0]
    span_end = diff_indices[0] + 1
    for idx in diff_indices[1:]:
        if idx - span_end < min_gap:
            span_end = idx + 1
        else:
            spans.append((base_address + span_start, mutated[span_start:span_end]))
            span_start = idx
            span_end = idx + 1
    spans.append((base_address + span_start, mutated[span_start:span_end]))
    return spans


def _build_dirty_regions(
    backend: EmulatorBackend,
    *,
    stack_base: int,
    stack_end: int,
    include_stack: bool,
    min_string_length: int,
    max_dirty_bytes: int,
) -> tuple[tuple[DirtyRegion, ...], tuple[str, ...], int]:
    """Collect, filter, diff, and extract strings from all dirty memory regions."""

    raw_ranges = coalesce_ranges(backend.get_written_ranges())
    if not include_stack:
        raw_ranges = exclude_interval(raw_ranges, stack_base, stack_end)

    regions: list[DirtyRegion] = []
    all_strings: list[str] = []
    seen_strings: set[str] = set()
    total_dirty = 0

    for start, length in raw_ranges:
        if length <= 0:
            continue
        read_len = min(length, max(0, max_dirty_bytes - total_dirty))
        if read_len <= 0:
            break
        current = backend.read_memory(start, read_len)
        if not current:
            continue
        original = backend.read_original_memory(start, len(current))
        if original is not None and len(original) == len(current) and original == current:
            continue

        strings = extract_utf8_strings(current, min_length=min_string_length)
        for s in strings:
            if s not in seen_strings:
                seen_strings.add(s)
                all_strings.append(s)

        regions.append(
            DirtyRegion(
                address=start,
                length=len(current),
                data=current,
                ascii_preview=make_ascii_preview(current),
                utf8_strings=strings,
            )
        )
        total_dirty += len(current)

    return tuple(regions), tuple(all_strings), total_dirty


def _estimate_dirty_bytes(
    backend: EmulatorBackend,
    *,
    stack_base: int,
    stack_end: int,
    include_stack: bool,
) -> int:
    """Fast upper-bound calculation of dirty byte count for mid-run cap enforcement."""

    raw_ranges = coalesce_ranges(backend.get_written_ranges())
    if not include_stack:
        raw_ranges = exclude_interval(raw_ranges, stack_base, stack_end)
    return sum(length for _, length in raw_ranges if length > 0)


# ---------------------------------------------------------------------------
# Ghidra EmulatorHelper COW backend (JVM, zero ProgramDB mutation)
# ---------------------------------------------------------------------------


def _java_bytes_to_python(raw: Any) -> bytes:
    """Convert Java ``byte[]`` or Python buffer to unsigned Python ``bytes``."""

    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, memoryview):
        return raw.tobytes()
    return bytes(int(b) & 0xFF for b in raw)


class GhidraEmulatorBackend:
    """Read-only-ProgramDB wrapper around ``ghidra.app.emulator.EmulatorHelper``.

    All register and memory mutations are confined to ``EmulatorHelper``'s
    internal copy-on-write state. ``ProgramDB`` is never modified.
    """

    def __init__(
        self,
        program: Any,
        *,
        mirror: MemoryMirror | None = None,
        stack_base: int | None = None,
        stack_size: int | None = None,
        helper_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self._program = program
        self._mirror = mirror
        self._arch = detect_arch_profile_from_program(program)
        self._stack_base = self._arch.default_stack_base if stack_base is None else stack_base
        self._stack_size = self._arch.default_stack_size if stack_size is None else stack_size
        self._stack_end = self._stack_base + self._stack_size
        self._default_space = program.getAddressFactory().getDefaultAddressSpace()
        self._manual_writes: list[tuple[int, int]] = []
        self._disposed = False

        if helper_factory is not None:
            self._helper = helper_factory(program)
        else:
            from ghidra.app.emulator import EmulatorHelper  # type: ignore[import-not-found]

            self._helper = EmulatorHelper(program)

        enable_tracking = getattr(self._helper, "enableMemoryWriteTracking", None)
        if callable(enable_tracking):
            enable_tracking(True)

    @property
    def arch_profile(self) -> ArchProfile:
        return self._arch

    def _to_addr(self, address: int) -> Any:
        return self._default_space.getAddress(address)

    def read_register(self, name: str) -> int:
        val = self._helper.readRegister(name)
        if val is None:
            return 0
        if hasattr(val, "longValue"):
            return int(val.longValue())
        return int(val)

    def write_register(self, name: str, value: int) -> None:
        self._helper.writeRegister(name, int(value))

    def set_context_register(self, name: str, value: int, address: int | None = None) -> None:
        """Set a context register (such as ARM32 ``TMode``) on the emulator only."""

        applied = False
        set_ctx = getattr(self._helper, "setContextRegister", None)
        if callable(set_ctx):
            try:
                from ghidra.program.model.lang import RegisterValue  # type: ignore[import-not-found]
                from java.math import BigInteger  # type: ignore[import-not-found]

                reg = self._program.getProgramContext().getRegister(name)
                if reg is not None:
                    set_ctx(RegisterValue(reg, BigInteger.valueOf(int(value))))
                    applied = True
            except Exception:
                applied = False
        try:
            self._helper.writeRegister(name, int(value))
            applied = True
        except Exception:
            if not applied:
                raise

    def get_pc(self) -> int:
        addr = self._helper.getExecutionAddress()
        if addr is None:
            return self.read_register(self._arch.pc_register)
        return int(addr.getOffset())

    def set_pc(self, address: int) -> None:
        self._helper.writeRegister(self._arch.pc_register, int(address))

    def read_memory(self, address: int, length: int) -> bytes:
        if length <= 0:
            return b""
        raw = self._helper.readMemory(self._to_addr(address), int(length))
        return _java_bytes_to_python(raw)

    def write_memory(self, address: int, data: bytes) -> None:
        if not data:
            return
        self._helper.writeMemory(self._to_addr(address), data)
        self._manual_writes.append((address, len(data)))

    def step(self) -> bool:
        monitor: Any = None
        try:
            from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

            monitor = TaskMonitor.DUMMY
        except Exception:
            monitor = None
        return bool(self._helper.step(monitor))

    def get_last_error(self) -> str | None:
        fn = getattr(self._helper, "getLastError", None)
        if not callable(fn):
            return None
        err = fn()
        return str(err) if err else None

    def is_address_mapped(self, address: int) -> bool:
        if self._stack_base <= address < self._stack_end:
            return True
        mem = self._program.getMemory()
        block = mem.getBlock(self._to_addr(address))
        if block is None:
            return False
        is_ext = getattr(block, "isExternalBlock", None)
        if callable(is_ext) and bool(is_ext()):
            return False
        is_init = getattr(block, "isInitialized", None)
        if callable(is_init) and not bool(is_init()):
            return False
        return True

    def resolve_external(self, address: int) -> tuple[bool, str | None]:
        addr = self._to_addr(address)
        is_ext_addr = getattr(addr, "isExternalAddress", None)
        if callable(is_ext_addr) and bool(is_ext_addr()):
            return True, self._lookup_symbol_name(addr)

        sym_name = self._lookup_symbol_name(addr)

        # Check function manager (external functions and external thunks)
        get_fm = getattr(self._program, "getFunctionManager", None)
        if callable(get_fm):
            fm = get_fm()
            func = fm.getFunctionAt(addr) if fm is not None else None
            if func is not None:
                is_ext_fn = getattr(func, "isExternal", None)
                if callable(is_ext_fn) and bool(is_ext_fn()):
                    return True, str(func.getName())
                is_thunk = getattr(func, "isThunk", None)
                if callable(is_thunk) and bool(is_thunk()):
                    get_thunked = getattr(func, "getThunkedFunction", None)
                    thunked = get_thunked(True) if callable(get_thunked) else None
                    if thunked is not None:
                        t_ext = getattr(thunked, "isExternal", None)
                        if callable(t_ext) and bool(t_ext()):
                            return True, str(thunked.getName())

        # Check symbol table
        get_st = getattr(self._program, "getSymbolTable", None)
        if callable(get_st):
            st = get_st()
            sym = st.getPrimarySymbol(addr) if st is not None else None
            if sym is not None:
                is_ext_sym = getattr(sym, "isExternal", None)
                if callable(is_ext_sym) and bool(is_ext_sym()):
                    return True, str(sym.getName())

        # Check memory block (EXTERNAL, .plt, __stubs, etc.)
        mem = self._program.getMemory()
        block = mem.getBlock(addr)
        if block is not None:
            is_ext_blk = getattr(block, "isExternalBlock", None)
            if callable(is_ext_blk) and bool(is_ext_blk()):
                return True, sym_name or str(block.getName())
            bname = str(block.getName())
            if bname in _EXTERNAL_BLOCK_NAMES or bname.lower().startswith(".plt"):
                return True, sym_name or bname

        return False, None

    def _lookup_symbol_name(self, addr: Any) -> str | None:
        get_st = getattr(self._program, "getSymbolTable", None)
        if not callable(get_st):
            return None
        st = get_st()
        if st is None:
            return None
        sym = st.getPrimarySymbol(addr)
        return str(sym.getName()) if sym is not None else None

    def get_written_ranges(self) -> Sequence[tuple[int, int]]:
        ranges: list[tuple[int, int]] = list(self._manual_writes)
        get_set = getattr(self._helper, "getTrackedMemoryWriteSet", None)
        if callable(get_set):
            addr_set = get_set()
            if addr_set is not None:
                default_space_name = str(self._default_space.getName())
                it = addr_set.getAddressRanges()
                for rng in it:
                    min_addr = rng.getMinAddress()
                    space = min_addr.getAddressSpace()
                    if space is not None and str(space.getName()) != default_space_name:
                        continue
                    ranges.append((int(min_addr.getOffset()), int(rng.getLength())))
        return ranges

    def read_original_memory(self, address: int, length: int) -> bytes | None:
        if length <= 0:
            return b""
        if self._mirror is not None:
            hit = self._mirror.read_bytes(f"0x{address:x}", length)
            if hit is not None and len(hit[1]) == length:
                return hit[1]
        try:
            mem = self._program.getMemory()
            buf = bytearray(length)
            read_count = mem.getBytes(self._to_addr(address), buf)
            if int(read_count) == length:
                return bytes(buf)
        except Exception:
            return None
        return None

    def dispose(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        dispose_fn = getattr(self._helper, "dispose", None)
        if callable(dispose_fn):
            dispose_fn()


# ---------------------------------------------------------------------------
# Bounded COW micro-emulation driver
# ---------------------------------------------------------------------------


def _parse_address(address: int | str) -> int:
    if isinstance(address, int):
        if address < 0:
            raise ValueError(f"entry_address must be non-negative, got {address}")
        return address
    text = address.strip()
    if text.lower().startswith("0x"):
        val = int(text, 16)
    else:
        val = int(text, 16) if any(c in "abcdefABCDEF" for c in text) else int(text, 0)
    if val < 0:
        raise ValueError(f"entry_address must be non-negative, got {address!r}")
    return val


def _normalize_taint_map(
    taint_addresses: Iterable[int] | Mapping[int, str] | None,
    taint_symbols: Mapping[int, str] | None,
) -> tuple[frozenset[int], dict[int, str]]:
    addr_set: set[int] = set()
    sym_map: dict[int, str] = {}
    if isinstance(taint_addresses, Mapping):
        for addr, sym in taint_addresses.items():
            addr_int = int(addr)
            addr_set.add(addr_int)
            if sym:
                sym_map[addr_int] = str(sym)
    elif taint_addresses is not None:
        for addr in taint_addresses:
            addr_set.add(int(addr))
    if taint_symbols is not None:
        for addr, sym in taint_symbols.items():
            addr_int = int(addr)
            addr_set.add(addr_int)
            if sym:
                sym_map[addr_int] = str(sym)
    return frozenset(addr_set), sym_map


def _collect_final_registers(
    backend: EmulatorBackend,
    arch: ArchProfile,
    inspect_registers: Sequence[str] | None,
    extra_registers: Iterable[str],
) -> dict[str, int]:
    names: list[str] = []
    seen: set[str] = set()
    base_list = (
        inspect_registers if inspect_registers is not None else arch.default_inspect_registers
    )
    for name in (*base_list, *extra_registers):
        if name not in seen:
            seen.add(name)
            names.append(name)

    final_regs: dict[str, int] = {}
    for name in names:
        try:
            final_regs[name] = int(backend.read_register(name))
        except Exception:
            continue
    return final_regs


def emulate_function_bounded(
    entry_address: int | str,
    *,
    backend: EmulatorBackend | None = None,
    program: Any | None = None,
    mirror: MemoryMirror | None = None,
    initial_registers: Mapping[str, int] | None = None,
    initial_memory: Mapping[int, bytes] | None = None,
    taint_addresses: Iterable[int] | Mapping[int, str] | None = None,
    taint_symbols: Mapping[int, str] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    max_dirty_bytes: int = DEFAULT_MAX_DIRTY_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    return_sentinel: int | None = None,
    stack_base: int | None = None,
    stack_size: int | None = None,
    include_stack: bool = False,
    thumb_mode: bool | None = None,
    inspect_registers: Sequence[str] | None = None,
    min_string_length: int = DEFAULT_MIN_STRING_LEN,
    dispose_backend: bool | None = None,
    clock: Callable[[], float] = monotonic,
) -> EmulationResult:
    """Execute bounded copy-on-write micro-emulation starting at *entry_address*.

    Either *backend* (an :class:`EmulatorBackend`) or *program* (a Ghidra
    ``Program``) must be provided. ``ProgramDB`` is never mutated.
    """

    if backend is None and program is None:
        raise ValueError("Either 'backend' or 'program' must be provided.")
    if max_steps <= 0:
        raise ValueError(f"max_steps must be > 0, got {max_steps}")
    if max_dirty_bytes <= 0:
        raise ValueError(f"max_dirty_bytes must be > 0, got {max_dirty_bytes}")
    if timeout_seconds <= 0:
        raise ValueError(f"timeout_seconds must be > 0, got {timeout_seconds}")

    capped_steps = min(int(max_steps), HARD_MAX_STEPS)
    capped_dirty = min(int(max_dirty_bytes), HARD_MAX_DIRTY_BYTES)
    capped_timeout = min(float(timeout_seconds), HARD_MAX_TIMEOUT_SECONDS)

    raw_entry = _parse_address(entry_address)
    taint_set, taint_sym_map = _normalize_taint_map(taint_addresses, taint_symbols)

    owned_backend = False
    if backend is None:
        backend = GhidraEmulatorBackend(
            program,
            mirror=mirror,
            stack_base=stack_base,
            stack_size=stack_size,
        )
        owned_backend = True

    should_dispose = owned_backend if dispose_backend is None else dispose_backend
    arch = backend.arch_profile

    eff_stack_base = arch.default_stack_base if stack_base is None else stack_base
    eff_stack_size = arch.default_stack_size if stack_size is None else stack_size
    eff_stack_end = eff_stack_base + eff_stack_size
    eff_sentinel = arch.return_sentinel if return_sentinel is None else return_sentinel

    # ARM32 / Thumb interworking: odd entry address => align PC & ~1 and set TMode = 1.
    is_thumb_arch = arch.context_thumb_register is not None
    if is_thumb_arch:
        resolved_thumb = bool(raw_entry & 1) if thumb_mode is None else bool(thumb_mode)
        effective_entry = raw_entry & ~1
    else:
        resolved_thumb = False
        effective_entry = raw_entry

    start_ts = clock()
    steps = 0
    stop_reason = StopReason.STEP_LIMIT
    taint_origin: TaintOrigin | None = None
    error_detail: str | None = None

    try:
        # 1. Configure synthetic stack and return-address sentinel.
        init_regs = dict(initial_registers or {})
        eff_sp = int(
            init_regs.get(
                arch.sp_register,
                (eff_stack_base + eff_stack_size - DEFAULT_STACK_HEADROOM) & ~0xF,
            )
        )
        backend.write_register(arch.sp_register, eff_sp)

        if arch.link_register is not None:
            if arch.link_register not in init_regs:
                backend.write_register(arch.link_register, eff_sentinel)
        else:
            sentinel_bytes = eff_sentinel.to_bytes(arch.pointer_size, arch.endianness)
            backend.write_memory(eff_sp, sentinel_bytes)

        # 2. Apply ARM32 Thumb TMode context register when applicable.
        if is_thumb_arch and arch.context_thumb_register is not None:
            backend.set_context_register(
                arch.context_thumb_register,
                1 if resolved_thumb else 0,
                effective_entry,
            )

        # 3. Apply caller-supplied initial registers and seeded memory buffers.
        for reg_name, reg_val in init_regs.items():
            backend.write_register(reg_name, int(reg_val))

        if initial_memory:
            for mem_addr, mem_bytes in initial_memory.items():
                if mem_bytes:
                    backend.write_memory(int(mem_addr), bytes(mem_bytes))

        # 4. Set aligned entry PC.
        backend.set_pc(effective_entry)

        # 5. Bounded execution loop with pre-step taint & resource checks.
        while True:
            pc = backend.get_pc()

            # Check return-address sentinel (mask bit0 on Thumb architectures).
            if pc == eff_sentinel or (is_thumb_arch and (pc & ~1) == (eff_sentinel & ~1)):
                stop_reason = StopReason.RETURNED
                break

            # Check wall-clock timeout.
            if (clock() - start_ts) >= capped_timeout:
                stop_reason = StopReason.TIMEOUT
                break

            # Check instruction step limit.
            if steps >= capped_steps:
                stop_reason = StopReason.STEP_LIMIT
                break

            # Check caller-provided taint addresses.
            taint_hit: int | None = None
            if pc in taint_set:
                taint_hit = pc
            elif is_thumb_arch and (pc & ~1) in taint_set:
                taint_hit = pc & ~1

            if taint_hit is not None:
                stop_reason = StopReason.TAINTED_EXTERNAL_CALL
                taint_origin = TaintOrigin(
                    address=pc,
                    symbol=taint_sym_map.get(taint_hit),
                    reason="taint_address",
                )
                break

            # Check backend-detected external / import / PLT / stub targets.
            is_ext, ext_sym = backend.resolve_external(pc)
            if is_ext:
                stop_reason = StopReason.TAINTED_EXTERNAL_CALL
                taint_origin = TaintOrigin(
                    address=pc,
                    symbol=ext_sym,
                    reason="external_call",
                )
                break

            # Check unmapped PC.
            if not backend.is_address_mapped(pc):
                stop_reason = StopReason.UNMAPPED_ACCESS
                taint_origin = TaintOrigin(
                    address=pc,
                    symbol=None,
                    reason="unmapped_pc",
                )
                break

            # Execute single instruction.
            step_ok = backend.step()
            steps += 1
            if not step_ok:
                last_err = backend.get_last_error()
                error_detail = last_err
                if last_err and "unmapped" in last_err.lower():
                    stop_reason = StopReason.UNMAPPED_ACCESS
                    taint_origin = TaintOrigin(
                        address=backend.get_pc(),
                        symbol=None,
                        reason="unmapped_access",
                    )
                else:
                    stop_reason = StopReason.ERROR
                break

            # Enforce dirty-byte budget.
            dirty_bytes_so_far = _estimate_dirty_bytes(
                backend,
                stack_base=eff_stack_base,
                stack_end=eff_stack_end,
                include_stack=include_stack,
            )
            if dirty_bytes_so_far > capped_dirty:
                stop_reason = StopReason.DIRTY_LIMIT
                break

        dirty_regions, decrypted_strings, total_dirty_bytes = _build_dirty_regions(
            backend,
            stack_base=eff_stack_base,
            stack_end=eff_stack_end,
            include_stack=include_stack,
            min_string_length=min_string_length,
            max_dirty_bytes=capped_dirty,
        )
        final_registers = _collect_final_registers(
            backend,
            arch,
            inspect_registers,
            init_regs.keys(),
        )
        elapsed_ms = (clock() - start_ts) * 1000.0
        return EmulationResult(
            stop_reason=stop_reason,
            steps=steps,
            elapsed_ms=elapsed_ms,
            entry_address=raw_entry,
            effective_entry_address=effective_entry,
            thumb_mode=resolved_thumb,
            taint_origin=taint_origin,
            final_registers=final_registers,
            dirty_regions=dirty_regions,
            decrypted_strings=decrypted_strings,
            total_dirty_bytes=total_dirty_bytes,
            error_detail=error_detail,
        )
    finally:
        if should_dispose:
            backend.dispose()
