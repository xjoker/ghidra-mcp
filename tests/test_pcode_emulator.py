"""Unit tests for bounded copy-on-write P-Code micro-emulation (no JVM required)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import struct
from typing import Any

import pytest

from ghidra_mcp.pcode_emulator import (
    ARCH_ARM32,
    ARCH_ARM64,
    ARCH_X86_64,
    DEFAULT_RETURN_SENTINEL,
    ArchProfile,
    GhidraEmulatorBackend,
    StopReason,
    coalesce_ranges,
    detect_arch_profile,
    diff_memory_snapshots,
    emulate_function_bounded,
    exclude_interval,
    extract_utf8_strings,
)


class FakeEmulatorBackend:
    """Pure-Python programmable backend implementing ``EmulatorBackend`` for unit tests."""

    def __init__(
        self,
        arch: ArchProfile = ARCH_ARM64,
        *,
        mapped_ranges: list[tuple[int, int]] | None = None,
        external_symbols: Mapping[int, str] | None = None,
        original_memory: Mapping[int, bytes] | None = None,
        step_program: Mapping[int, Callable[[FakeEmulatorBackend], None]] | None = None,
    ) -> None:
        self._arch = arch
        self.registers: dict[str, int] = {}
        self.context_calls: list[tuple[str, int, int | None]] = []
        self._memory: bytearray | dict[int, int] = {}
        self._original_memory: dict[int, int] = {}
        self._written_ranges: list[tuple[int, int]] = []
        self._mapped_ranges: list[tuple[int, int]] = list(mapped_ranges or [])
        self._mapped_ranges.append(
            (arch.default_stack_base, arch.default_stack_base + arch.default_stack_size)
        )
        self._external_symbols: dict[int, str] = dict(external_symbols or {})
        self._step_program: dict[int, Callable[[FakeEmulatorBackend], None]] = dict(
            step_program or {}
        )
        self.last_error: str | None = None
        self.disposed = False

        if original_memory:
            for base, data in original_memory.items():
                for i, b in enumerate(data):
                    self._original_memory[base + i] = b
                    self._memory[base + i] = b

    @property
    def arch_profile(self) -> ArchProfile:
        return self._arch

    def read_register(self, name: str) -> int:
        return self.registers.get(name, 0)

    def write_register(self, name: str, value: int) -> None:
        self.registers[name] = int(value)

    def set_context_register(self, name: str, value: int, address: int | None = None) -> None:
        self.context_calls.append((name, int(value), address))
        self.registers[name] = int(value)

    def get_pc(self) -> int:
        return self.registers.get(self._arch.pc_register, 0)

    def set_pc(self, address: int) -> None:
        self.registers[self._arch.pc_register] = int(address)

    def read_memory(self, address: int, length: int) -> bytes:
        assert isinstance(self._memory, dict)
        return bytes(self._memory.get(address + i, 0) for i in range(length))

    def write_memory(self, address: int, data: bytes) -> None:
        assert isinstance(self._memory, dict)
        for i, b in enumerate(data):
            self._memory[address + i] = b
        if data:
            self._written_ranges.append((address, len(data)))

    def step(self) -> bool:
        pc = self.get_pc()
        handler = self._step_program.get(pc)
        if handler is None:
            self.last_error = f"no fake instruction at 0x{pc:x}"
            return False
        handler(self)
        return self.last_error is None

    def get_last_error(self) -> str | None:
        return self.last_error

    def is_address_mapped(self, address: int) -> bool:
        return any(start <= address < end for start, end in self._mapped_ranges)

    def resolve_external(self, address: int) -> tuple[bool, str | None]:
        if address in self._external_symbols:
            return True, self._external_symbols[address]
        return False, None

    def get_written_ranges(self) -> list[tuple[int, int]]:
        return list(self._written_ranges)

    def read_original_memory(self, address: int, length: int) -> bytes | None:
        if any((address + i) in self._original_memory for i in range(length)):
            return bytes(self._original_memory.get(address + i, 0) for i in range(length))
        return None

    def dispose(self) -> None:
        self.disposed = True


# ---------------------------------------------------------------------------
# 1. Normal return with dirty s1 permutation table [2, 4, 1, 6, 7, 3, 8, 5]
# ---------------------------------------------------------------------------


def test_emulate_normal_return_with_s1_dirty_table() -> None:
    """Emulating a table-builder function coalesces dirty writes and returns cleanly."""

    table_addr = 0x20_0000
    s1_values = [2, 4, 1, 6, 7, 3, 8, 5]

    def step_write_first_half(emu: FakeEmulatorBackend) -> None:
        emu.write_memory(table_addr, bytes(s1_values[:4]))
        emu.set_pc(0x1004)

    def step_write_second_half(emu: FakeEmulatorBackend) -> None:
        emu.write_memory(table_addr + 4, bytes(s1_values[4:]))
        emu.write_register("x0", table_addr)
        emu.set_pc(0x1008)

    def step_ret(emu: FakeEmulatorBackend) -> None:
        emu.set_pc(emu.read_register("x30"))

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000), (table_addr, table_addr + 0x1000)],
        original_memory={table_addr: b"\x00" * 16},
        step_program={
            0x1000: step_write_first_half,
            0x1004: step_write_second_half,
            0x1008: step_ret,
        },
    )

    res = emulate_function_bounded(0x1000, backend=backend)

    assert res.stop_reason is StopReason.RETURNED
    assert res.steps == 3
    assert res.taint_origin is None
    assert res.final_registers["x0"] == table_addr
    assert res.final_registers["pc"] == DEFAULT_RETURN_SENTINEL
    assert res.total_dirty_bytes == 8
    assert len(res.dirty_regions) == 1
    region = res.dirty_regions[0]
    assert region.address == table_addr
    assert region.length == 8
    assert list(region.data) == s1_values

    # JSON serialization contract
    payload = res.to_dict()
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert decoded["stop_reason"] == "returned"
    assert decoded["steps"] == 3
    assert decoded["total_dirty_bytes"] == 8
    assert decoded["dirty_regions"][0]["hex"] == bytes(s1_values).hex()
    assert decoded["final_registers"]["x0"] == f"0x{table_addr:x}"


# ---------------------------------------------------------------------------
# 2. Decrypted UTF-8 & ASCII string extraction
# ---------------------------------------------------------------------------


def test_emulate_decrypted_utf8_string_extraction() -> None:
    """XOR string decryption routine surfaces ASCII and UTF-8 plaintext automatically."""

    buf_addr = 0x30_0000
    plaintext = b"https://c2.example.invalid/api\x00\x01\x02" + "密钥_Secret_2026".encode("utf-8") + b"\x00"
    xor_key = 0x5A
    ciphertext = bytes(b ^ xor_key for b in plaintext)

    def step_decrypt(emu: FakeEmulatorBackend) -> None:
        raw = emu.read_memory(buf_addr, len(ciphertext))
        emu.write_memory(buf_addr, bytes(b ^ xor_key for b in raw))
        emu.set_pc(0x1004)

    def step_ret(emu: FakeEmulatorBackend) -> None:
        emu.set_pc(emu.read_register("x30"))

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000), (buf_addr, buf_addr + 0x1000)],
        original_memory={buf_addr: ciphertext},
        step_program={0x1000: step_decrypt, 0x1004: step_ret},
    )

    res = emulate_function_bounded(0x1000, backend=backend)

    assert res.stop_reason is StopReason.RETURNED
    assert "https://c2.example.invalid/api" in res.decrypted_strings
    assert "密钥_Secret_2026" in res.decrypted_strings
    assert res.dirty_regions[0].utf8_strings == res.decrypted_strings
    assert res.to_dict()["decrypted_strings"] == list(res.decrypted_strings)


def test_extract_utf8_strings_filters_short_and_invalid_bytes() -> None:
    blob = (
        b"abc\x00"  # too short (< 4)
        b"valid_ascii_str\x00"
        b"\xff\xfe\x80\x81"  # invalid UTF-8
        + "中文测试OK".encode("utf-8")
        + b"\x00valid_ascii_str\x00"  # duplicate
    )
    extracted = extract_utf8_strings(blob, min_length=4)
    assert extracted == ("valid_ascii_str", "中文测试OK")


# ---------------------------------------------------------------------------
# 3. External taint stop-loss & unmapped access
# ---------------------------------------------------------------------------


def test_emulate_stops_on_backend_external_call_and_preserves_dirty_writes() -> None:
    """Entering an external/PLT address stops immediately and records taint_origin."""

    out_addr = 0x40_0000
    plt_dlopen = 0x90_0010

    def step_write_and_call_ext(emu: FakeEmulatorBackend) -> None:
        emu.write_memory(out_addr, b"libtarget.so\x00")
        emu.set_pc(plt_dlopen)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000), (out_addr, out_addr + 0x1000)],
        external_symbols={plt_dlopen: "dlopen"},
        step_program={0x1000: step_write_and_call_ext},
    )

    res = emulate_function_bounded(0x1000, backend=backend)

    assert res.stop_reason is StopReason.TAINTED_EXTERNAL_CALL
    assert res.steps == 1
    assert res.taint_origin is not None
    assert res.taint_origin.address == plt_dlopen
    assert res.taint_origin.symbol == "dlopen"
    assert res.decrypted_strings == ("libtarget.so",)


def test_emulate_stops_on_user_taint_addresses() -> None:
    """Caller-provided taint_addresses halt emulation with recorded symbol."""

    jni_target = 0x80_0040

    def step_jump(emu: FakeEmulatorBackend) -> None:
        emu.set_pc(jni_target)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000), (jni_target, jni_target + 0x100)],
        step_program={0x1000: step_jump},
    )

    res = emulate_function_bounded(
        0x1000,
        backend=backend,
        taint_addresses={jni_target: "JNIEnv::GetStringUTFChars"},
    )

    assert res.stop_reason is StopReason.TAINTED_EXTERNAL_CALL
    assert res.taint_origin is not None
    assert res.taint_origin.address == jni_target
    assert res.taint_origin.symbol == "JNIEnv::GetStringUTFChars"
    assert res.taint_origin.reason == "taint_address"


def test_emulate_stops_on_unmapped_pc() -> None:
    def step_bad_branch(emu: FakeEmulatorBackend) -> None:
        emu.set_pc(0xCAFE_0000)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000)],
        step_program={0x1000: step_bad_branch},
    )

    res = emulate_function_bounded(0x1000, backend=backend)

    assert res.stop_reason is StopReason.UNMAPPED_ACCESS
    assert res.taint_origin is not None
    assert res.taint_origin.address == 0xCAFE_0000
    assert res.taint_origin.reason == "unmapped_pc"


# ---------------------------------------------------------------------------
# 4. Hard resource caps: max_steps, max_dirty_bytes, timeout_seconds
# ---------------------------------------------------------------------------


def test_emulate_enforces_step_limit() -> None:
    def step_loop(emu: FakeEmulatorBackend) -> None:
        emu.write_register("x0", emu.read_register("x0") + 1)
        emu.set_pc(0x1000)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000)],
        step_program={0x1000: step_loop},
    )

    res = emulate_function_bounded(0x1000, backend=backend, max_steps=25)

    assert res.stop_reason is StopReason.STEP_LIMIT
    assert res.steps == 25
    assert res.final_registers["x0"] == 25


def test_emulate_enforces_dirty_byte_limit() -> None:
    base = 0x50_0000
    offset = 0

    def step_spray(emu: FakeEmulatorBackend) -> None:
        nonlocal offset
        emu.write_memory(base + offset, b"A" * 64)
        offset += 64
        emu.set_pc(0x1000)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000), (base, base + 0x10000)],
        step_program={0x1000: step_spray},
    )

    res = emulate_function_bounded(0x1000, backend=backend, max_dirty_bytes=128)

    assert res.stop_reason is StopReason.DIRTY_LIMIT
    # 64 (step 1) -> 128 (step 2) -> 192 > 128 (step 3 triggers stop)
    assert res.steps == 3
    assert res.total_dirty_bytes <= 128


def test_emulate_enforces_timeout_limit() -> None:
    now = 100.0

    def fake_clock() -> float:
        return now

    def step_slow(emu: FakeEmulatorBackend) -> None:
        nonlocal now
        now += 0.4
        emu.set_pc(0x1000)

    backend = FakeEmulatorBackend(
        ARCH_ARM64,
        mapped_ranges=[(0x1000, 0x2000)],
        step_program={0x1000: step_slow},
    )

    res = emulate_function_bounded(
        0x1000,
        backend=backend,
        timeout_seconds=1.0,
        clock=fake_clock,
    )

    assert res.stop_reason is StopReason.TIMEOUT
    assert res.steps == 3
    assert res.elapsed_ms >= 1000.0


def test_emulate_rejects_non_positive_caps() -> None:
    backend = FakeEmulatorBackend(ARCH_ARM64, mapped_ranges=[(0x1000, 0x2000)])
    with pytest.raises(ValueError, match="max_steps"):
        emulate_function_bounded(0x1000, backend=backend, max_steps=0)
    with pytest.raises(ValueError, match="max_dirty_bytes"):
        emulate_function_bounded(0x1000, backend=backend, max_dirty_bytes=-1)
    with pytest.raises(ValueError, match="timeout_seconds"):
        emulate_function_bounded(0x1000, backend=backend, timeout_seconds=0.0)


# ---------------------------------------------------------------------------
# 5. Stack-write exclusion (default vs include_stack=True) + x86_64 stack sentinel
# ---------------------------------------------------------------------------


def test_emulate_excludes_synthetic_stack_writes_by_default() -> None:
    global_addr = 0x60_0000

    def step_spill_and_store(emu: FakeEmulatorBackend) -> None:
        sp = emu.read_register("RSP")
        # Local stack scratch write (should be excluded when include_stack=False)
        emu.write_memory(sp - 32, b"STACK_TEMP_SECRET_1234\x00")
        # Global heap/data write (should always be included)
        emu.write_memory(global_addr, b"GLOBAL_PLAINTEXT\x00")
        # x86_64 RET pops return sentinel from [RSP]
        ret_addr = struct.unpack("<Q", emu.read_memory(sp, 8))[0]
        emu.write_register("RSP", sp + 8)
        emu.set_pc(ret_addr)

    # Run 1: default include_stack=False
    backend_excl = FakeEmulatorBackend(
        ARCH_X86_64,
        mapped_ranges=[(0x1000, 0x2000), (global_addr, global_addr + 0x1000)],
        step_program={0x1000: step_spill_and_store},
    )
    res_excl = emulate_function_bounded(0x1000, backend=backend_excl, include_stack=False)
    assert res_excl.stop_reason is StopReason.RETURNED
    assert len(res_excl.dirty_regions) == 1
    assert res_excl.dirty_regions[0].address == global_addr
    assert res_excl.decrypted_strings == ("GLOBAL_PLAINTEXT",)

    # Run 2: include_stack=True
    backend_incl = FakeEmulatorBackend(
        ARCH_X86_64,
        mapped_ranges=[(0x1000, 0x2000), (global_addr, global_addr + 0x1000)],
        step_program={0x1000: step_spill_and_store},
    )
    res_incl = emulate_function_bounded(0x1000, backend=backend_incl, include_stack=True)
    assert res_incl.stop_reason is StopReason.RETURNED
    assert len(res_incl.dirty_regions) >= 2
    assert "STACK_TEMP_SECRET_1234" in res_incl.decrypted_strings
    assert "GLOBAL_PLAINTEXT" in res_incl.decrypted_strings


# ---------------------------------------------------------------------------
# 6. ARM32 / Thumb TMode=1 alignment & interworking
# ---------------------------------------------------------------------------


def test_emulate_arm32_thumb_odd_entry_aligns_pc_and_sets_tmode() -> None:
    """Odd entry address on ARM32 aligns PC to entry & ~1 and sets TMode = 1."""

    out_addr = 0x20_0000

    def step_thumb_body(emu: FakeEmulatorBackend) -> None:
        assert emu.read_register("TMode") == 1
        emu.write_memory(out_addr, b"ThumbDecrypted!\x00")
        emu.write_register("r0", 0)
        # Simulate BX LR returning to sentinel (with bit0 set or cleared)
        emu.set_pc(emu.read_register("lr") | 1)

    backend = FakeEmulatorBackend(
        ARCH_ARM32,
        mapped_ranges=[(0x10000, 0x11000), (out_addr, out_addr + 0x1000)],
        step_program={0x10000: step_thumb_body},
    )

    res = emulate_function_bounded(0x10001, backend=backend)

    assert res.stop_reason is StopReason.RETURNED
    assert res.entry_address == 0x10001
    assert res.effective_entry_address == 0x10000
    assert res.thumb_mode is True
    assert ("TMode", 1, 0x10000) in backend.context_calls
    assert res.final_registers["TMode"] == 1
    assert res.decrypted_strings == ("ThumbDecrypted!",)


def test_emulate_arm32_even_entry_sets_tmode_zero() -> None:
    def step_arm_ret(emu: FakeEmulatorBackend) -> None:
        assert emu.read_register("TMode") == 0
        emu.set_pc(emu.read_register("lr"))

    backend = FakeEmulatorBackend(
        ARCH_ARM32,
        mapped_ranges=[(0x10000, 0x11000)],
        step_program={0x10000: step_arm_ret},
    )

    res = emulate_function_bounded(0x10000, backend=backend)

    assert res.stop_reason is StopReason.RETURNED
    assert res.effective_entry_address == 0x10000
    assert res.thumb_mode is False
    assert ("TMode", 0, 0x10000) in backend.context_calls


# ---------------------------------------------------------------------------
# 7. GhidraEmulatorBackend COW isolation + helper utilities
# ---------------------------------------------------------------------------


def test_ghidra_backend_cow_isolation_and_external_detection() -> None:
    """GhidraEmulatorBackend never mutates ProgramDB and detects PLT/external symbols."""

    class _FakeSpace:
        def getName(self) -> str:
            return "ram"

        def getAddress(self, offset: int) -> _FakeAddr:
            return _FakeAddr(offset, self)

    class _FakeAddr:
        def __init__(self, offset: int, space: _FakeSpace) -> None:
            self._offset = offset
            self._space = space

        def getOffset(self) -> int:
            return self._offset

        def getAddressSpace(self) -> _FakeSpace:
            return self._space

        def isExternalAddress(self) -> bool:
            return False

    class _FakeRange:
        def __init__(self, start: int, length: int, space: _FakeSpace) -> None:
            self._min = _FakeAddr(start, space)
            self._length = length

        def getMinAddress(self) -> _FakeAddr:
            return self._min

        def getLength(self) -> int:
            return self._length

    class _FakeAddrSet:
        def __init__(self, ranges: list[_FakeRange]) -> None:
            self._ranges = ranges

        def getAddressRanges(self) -> list[_FakeRange]:
            return list(self._ranges)

    class _FakeBlock:
        def __init__(self, name: str, *, external: bool = False) -> None:
            self._name = name
            self._external = external

        def getName(self) -> str:
            return self._name

        def isExternalBlock(self) -> bool:
            return self._external

        def isInitialized(self) -> bool:
            return True

    class _FakeMemory:
        def isBigEndian(self) -> bool:
            return False

        def getBlock(self, addr: _FakeAddr) -> _FakeBlock | None:
            off = addr.getOffset()
            if 0x1000 <= off < 0x2000:
                return _FakeBlock(".text")
            if 0x2000 <= off < 0x3000:
                return _FakeBlock(".plt")
            return None

        def getBytes(self, addr: _FakeAddr, buf: bytearray) -> int:
            return len(buf)

        def setBytes(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("ProgramDB memory must never be mutated!")

    class _FakeSymbol:
        def __init__(self, name: str, *, external: bool = False) -> None:
            self._name = name
            self._external = external

        def getName(self) -> str:
            return self._name

        def isExternal(self) -> bool:
            return self._external

    class _FakeSymTable:
        def getPrimarySymbol(self, addr: _FakeAddr) -> _FakeSymbol | None:
            if addr.getOffset() == 0x2010:
                return _FakeSymbol("strcmp")
            return None

    class _FakeAddrFactory:
        def __init__(self) -> None:
            self.space = _FakeSpace()

        def getDefaultAddressSpace(self) -> _FakeSpace:
            return self.space

    class _FakeProgram:
        def __init__(self) -> None:
            self.af = _FakeAddrFactory()
            self.mem = _FakeMemory()
            self.st = _FakeSymTable()

        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

        def getDefaultPointerSize(self) -> int:
            return 8

        def getMemory(self) -> _FakeMemory:
            return self.mem

        def getAddressFactory(self) -> _FakeAddrFactory:
            return self.af

        def getSymbolTable(self) -> _FakeSymTable:
            return self.st

    class _FakeGhidraHelper:
        def __init__(self, prog: _FakeProgram) -> None:
            self.prog = prog
            self.regs: dict[str, int] = {}
            self.mem: dict[int, int] = {}
            self.tracked: list[_FakeRange] = []
            self.tracking_enabled = False
            self.disposed = False

        def enableMemoryWriteTracking(self, enabled: bool) -> None:
            self.tracking_enabled = enabled

        def readRegister(self, name: str) -> int:
            return self.regs.get(name, 0)

        def writeRegister(self, name: str, value: int) -> None:
            self.regs[name] = value

        def getExecutionAddress(self) -> _FakeAddr:
            return self.prog.af.space.getAddress(self.regs.get("pc", 0))

        def readMemory(self, addr: _FakeAddr, length: int) -> bytes:
            off = addr.getOffset()
            return bytes(self.mem.get(off + i, 0) for i in range(length))

        def writeMemory(self, addr: _FakeAddr, data: bytes) -> None:
            off = addr.getOffset()
            for i, b in enumerate(data):
                self.mem[off + i] = b
            self.tracked.append(_FakeRange(off, len(data), self.prog.af.space))

        def step(self, _monitor: Any) -> bool:
            # Write a dirty string then jump into .plt strcmp
            self.writeMemory(self.prog.af.space.getAddress(0x1800), b"DECODED_TOKEN\x00")
            self.regs["pc"] = 0x2010
            return True

        def getLastError(self) -> str | None:
            return None

        def getTrackedMemoryWriteSet(self) -> _FakeAddrSet:
            return _FakeAddrSet(self.tracked)

        def dispose(self) -> None:
            self.disposed = True

    prog = _FakeProgram()
    helper_ref: list[_FakeGhidraHelper] = []

    def _make_helper(p: Any) -> _FakeGhidraHelper:
        h = _FakeGhidraHelper(p)
        helper_ref.append(h)
        return h

    backend = GhidraEmulatorBackend(prog, helper_factory=_make_helper)
    assert helper_ref[0].tracking_enabled is True
    assert backend.arch_profile.name == "arm64"

    res = emulate_function_bounded(0x1000, backend=backend, dispose_backend=True)

    assert helper_ref[0].disposed is True
    assert res.stop_reason is StopReason.TAINTED_EXTERNAL_CALL
    assert res.taint_origin is not None
    assert res.taint_origin.address == 0x2010
    assert res.taint_origin.symbol == "strcmp"
    assert res.decrypted_strings == ("DECODED_TOKEN",)


def test_helper_functions_arch_coalesce_exclude_and_diff() -> None:
    assert detect_arch_profile("ARM:LE:32:v7").context_thumb_register == "TMode"
    assert detect_arch_profile("AARCH64:LE:64:v8A").context_thumb_register is None
    assert detect_arch_profile("x86:LE:64:default").link_register is None

    assert coalesce_ranges([(0x10, 4), (0x14, 4), (0x12, 8), (0x30, 2)]) == [
        (0x10, 10),
        (0x30, 2),
    ]
    assert exclude_interval([(0x0, 0x100)], 0x40, 0x80) == [(0x0, 0x40), (0x80, 0x80)]

    orig = b"\x00" * 64
    mut = b"\x00" * 4 + b"ABCD" + b"\x00" * 40 + b"WXYZ" + b"\x00" * 12
    spans = diff_memory_snapshots(0x1000, orig, mut, min_gap=16)
    assert spans == [(0x1004, b"ABCD"), (0x1030, b"WXYZ")]
