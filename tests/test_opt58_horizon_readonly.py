"""Opt-58: P0/P1 read-only horizon PseudoDisassembler gap-filling, micro_slice safety,
monotonic decompile timeout, uncreated-function preview, and raw file-backed fixup decoding.
"""

from __future__ import annotations

from typing import Any

import pytest

from ghidra_mcp import objc_chained
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, navigation
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Minimal synthetic Ghidra-like fakes (zero ProgramDB mutations)
# ---------------------------------------------------------------------------


class _Addr:
    def __init__(self, offset: int) -> None:
        self.offset = int(offset)

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta))

    def getNewAddress(self, offset: int) -> _Addr:
        return _Addr(offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"0x{self.offset:x}"


class _AddrSet:
    def __init__(self, start: int, end: int) -> None:
        self.start, self.end = start, end

    def contains(self, addr: _Addr) -> bool:
        return self.start <= addr.getOffset() <= self.end

    def getMinAddress(self) -> _Addr:
        return _Addr(self.start)

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.end)

    def getNumAddresses(self) -> int:
        return self.end - self.start + 1


class _Insn:
    def __init__(
        self,
        addr: int,
        text: str,
        *,
        size: int = 4,
        flows: list[int] | None = None,
    ) -> None:
        self.addr = addr
        self.text = text
        self.size = size
        self._flows = [_Addr(target) for target in (flows or ())]

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getMinAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getLength(self) -> int:
        return self.size

    def getMnemonicString(self) -> str:
        return self.text.split(None, 1)[0]

    def getFlowType(self) -> Any:
        return None

    def getReferencesFrom(self) -> list[Any]:
        return []

    def getFlows(self) -> list[_Addr]:
        return list(self._flows)

    def __str__(self) -> str:
        return self.text


class _Func:
    def __init__(self, entry: int, body: _AddrSet, name: str) -> None:
        self._entry, self.body, self._name = _Addr(entry), body, name

    def getEntryPoint(self) -> _Addr:
        return self._entry

    def getBody(self) -> _AddrSet:
        return self.body

    def getName(self) -> str:
        return self._name


class _Listing:
    def __init__(self, insns: list[_Insn]) -> None:
        self.insns = sorted(insns, key=lambda i: i.addr)
        self._by_addr = {i.addr: i for i in self.insns}

    def getInstructions(self, where: Any, forward: bool) -> Any:
        assert forward
        if isinstance(where, _AddrSet):
            return iter([i for i in self.insns if where.contains(_Addr(i.addr))])
        return iter([i for i in self.insns if i.addr >= where.getOffset()])

    def getInstructionAt(self, addr: _Addr) -> _Insn | None:
        return self._by_addr.get(addr.getOffset())

    def getDataAt(self, _addr: _Addr) -> Any:
        return None


class _FM:
    def __init__(self, funcs: list[_Func]) -> None:
        self.funcs = funcs

    def getFunctions(self, start: _Addr, forward: bool) -> Any:
        return iter([f for f in self.funcs if f._entry.offset >= start.offset])

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        for f in self.funcs:
            if f.body.contains(addr):
                return f
        return None

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return next((f for f in self.funcs if f._entry == addr), None)


class _SymTab:
    def getPrimarySymbolIterator(self, _start: _Addr, _forward: bool) -> Any:
        return iter(())

    def getPrimarySymbol(self, _addr: _Addr) -> Any:
        return None


class _Block:
    def __init__(
        self,
        start: int,
        end: int,
        *,
        name: str = "__text",
        read: bool = True,
        write: bool = False,
        execute: bool = True,
        initialized: bool = True,
    ) -> None:
        self.start = start
        self.end = end
        self._name = name
        self._read = read
        self._write = write
        self._execute = execute
        self._initialized = initialized

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _Addr:
        return _Addr(self.start)

    def getEnd(self) -> _Addr:
        return _Addr(self.end)

    def isRead(self) -> bool:
        return self._read

    def isWrite(self) -> bool:
        return self._write

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return self._initialized


class _Memory:
    def __init__(self, blocks: list[_Block]) -> None:
        self.blocks = blocks

    def getBlock(self, addr: _Addr) -> _Block | None:
        return next((b for b in self.blocks if b.start <= addr.offset <= b.end), None)


class _Lang:
    def __init__(self, proc: str = "AARCH64") -> None:
        self._proc = proc

    def getProcessor(self) -> str:
        return self._proc


class _Program:
    def __init__(
        self,
        insns: list[_Insn],
        funcs: list[_Func],
        *,
        blocks: list[_Block] | None = None,
        proc: str = "AARCH64",
    ) -> None:
        self.listing = _Listing(insns)
        self.fm = _FM(funcs)
        self.symtab = _SymTab()
        self.memory = _Memory(blocks or [_Block(0x100000, 0x10FFFF)])
        self.lang = _Lang(proc)
        self.tx_started = 0

    def getListing(self) -> _Listing:
        return self.listing

    def getFunctionManager(self) -> _FM:
        return self.fm

    def getSymbolTable(self) -> _SymTab:
        return self.symtab

    def getMemory(self) -> _Memory:
        return self.memory

    def getLanguage(self) -> _Lang:
        return self.lang

    def getDefaultPointerSize(self) -> int:
        return 8

    def startTransaction(self, _description: str) -> int:
        self.tx_started += 1
        raise AssertionError("read-only path must never start a ProgramDB transaction")


class _API:
    def __init__(self, program: _Program) -> None:
        self.program = program

    def getCurrentProgram(self) -> _Program:
        return self.program

    def toAddr(self, value: str | int) -> _Addr:
        if isinstance(value, int):
            return _Addr(value)
        return _Addr(int(str(value), 16))

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        return self.program.fm.getFunctionContaining(addr)


def _decompile_tool(workspace: Any) -> Any:
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, workspace)
    return {item.name: item.handler for item in registry.enabled_tools()}["decompile_function"]


def _mem_read_tool(workspace: Any) -> Any:
    registry = ToolRegistry()
    navigation.register_navigation_tools(registry, workspace)
    return {item.name: item.handler for item in registry.enabled_tools()}["memory_read"]


# ---------------------------------------------------------------------------
# 1. P0 Read-Only PseudoDisassembler Undefined-Tail Gap-Filling
# ---------------------------------------------------------------------------


def test_horizon_gap_fills_undefined_tail_after_br_x8_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = 0x100000
    next_fn_entry = 0x100400

    # Ghidra Listing only has 3 instructions ending at an OLLVM indirect branch `br x8`.
    listing_insns = [
        _Insn(entry + 0x0, "stp x29, x30, [sp, #-0x10]!"),
        _Insn(entry + 0x4, "ldr x8, [x9, x10, lsl #3]"),
        _Insn(entry + 0x8, "br x8"),
    ]
    # Bytes after 0x10000c are UNDEFINED in Listing, but PseudoDisassembler decodes them!
    pseudo_map: dict[int, _Insn] = {
        entry + 0x0C: _Insn(entry + 0x0C, "movz x0, #0x2301"),
        entry + 0x10: _Insn(entry + 0x10, "movk x0, #0x6745, lsl #16"),
        entry + 0x14: _Insn(entry + 0x14, "bl 0x108000", flows=[0x108000]),
        entry + 0x18: _Insn(entry + 0x18, "ret"),
        # Followed by >16 undefined/invalid data pool slots (returns None) so cap stops scanning.
    }
    probes: list[int] = []

    class _FakePseudo:
        def __init__(self, _program: Any) -> None:
            pass

        def disassemble(self, addr: _Addr) -> _Insn | None:
            off = addr.getOffset()
            probes.append(off)
            return pseudo_map.get(off)

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _FakePseudo)

    fn_target = _Func(entry, _AddrSet(entry, entry + 0xB), "ollvm_fn")
    fn_next = _Func(next_fn_entry, _AddrSet(next_fn_entry, next_fn_entry + 0x10), "next_fn")
    prog = _Program(listing_insns, [fn_target, fn_next])

    hz = analysis._collect_function_horizon_instructions(prog, fn_target)
    assert hz["horizon_expanded"] is True
    assert hz["body_instruction_count"] == 3
    assert hz["pseudo_disassembled_count"] == 4
    assert hz["horizon_instruction_count"] == 7
    assert prog.tx_started == 0
    # Must stop after 16 consecutive decode failures (4 valid + 16 failed = 20 probes, not 250+).
    assert len(probes) == 4 + 16

    skel = analysis._build_degraded_skeleton(prog, fn_target)
    assert skel["pseudo_disassembled_count"] == 4
    assert skel["horizon_expanded"] is True
    assert any(c["target"] == "0x108000" for c in skel["calls"])
    assert any(c["value"] == "0x67452301" for c in skel["constants"])

    # Also verify micro_decompile_slice receives these pseudo-disassembled instructions.
    class _WS:
        def get(self, _pid: str) -> _API:
            return _API(prog)

    decompile = _decompile_tool(_WS())
    res = decompile("p1", hex(entry), slice_addresses=[hex(entry + 0x0C)])
    assert res["decompile_status"] == "micro_slice"
    assert res["pseudo_disassembled_count"] == 4
    assert res["horizon_expanded"] is True
    assert "0x67452301" in res["pseudocode"] or "108000" in res["pseudocode"]


def test_horizon_skips_pseudo_disassembly_on_non_exec_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = 0x100000
    called = 0

    class _CountingPseudo:
        def __init__(self, _program: Any) -> None:
            pass

        def disassemble(self, _addr: _Addr) -> _Insn | None:
            nonlocal called
            called += 1
            return _Insn(entry + 0x4, "nop")

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _CountingPseudo)

    fn = _Func(entry, _AddrSet(entry, entry + 0x3), "ro_fn")
    prog = _Program(
        [_Insn(entry, "br x8")],
        [fn],
        blocks=[_Block(0x100000, 0x1000FF, name="__const", execute=False, initialized=True)],
    )
    hz = analysis._collect_function_horizon_instructions(prog, fn)
    assert hz["pseudo_disassembled_count"] == 0
    assert called == 0


# ---------------------------------------------------------------------------
# 2. P0 micro_slice True Read-Only Safety (never calls seed materialization)
# ---------------------------------------------------------------------------


def test_micro_slice_never_calls_seed_materialization_and_decodes_uncreated_addr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = 0x102000
    pseudo_map = {
        entry + 0x0: _Insn(entry + 0x0, "movz x0, #0x1234"),
        entry + 0x4: _Insn(entry + 0x4, "add x0, x0, #0x1"),
        entry + 0x8: _Insn(entry + 0x8, "ret"),
    }

    class _FakePseudo:
        def __init__(self, _program: Any) -> None:
            pass

        def disassemble(self, addr: _Addr) -> _Insn | None:
            return pseudo_map.get(addr.getOffset())

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _FakePseudo)

    prog = _Program([], [], blocks=[_Block(0x100000, 0x10FFFF)])
    materialize_calls = 0

    class _SeedWorkspace:
        def get(self, _pid: str) -> _API:
            return _API(prog)

        def needs_seed_materialization(self, _pid: str, _addr: str | None = None) -> bool:
            return True

        def materialize_seed_function(self, _pid: str, _addr_int: int) -> Any:
            nonlocal materialize_calls
            materialize_calls += 1
            raise AssertionError("micro_slice must never call materialize_seed_function")

    decompile = _decompile_tool(_SeedWorkspace())
    res = decompile("p1", hex(entry), slice_addresses=[hex(entry)])
    assert materialize_calls == 0
    assert prog.tx_started == 0
    assert res["decompile_status"] == "micro_slice"
    assert res["pseudo_disassembled_count"] == 3
    assert "0x1234" in res["pseudocode"]


# ---------------------------------------------------------------------------
# 3. P0 decompile Monotonic Total Timeout Budget Deduction
# ---------------------------------------------------------------------------


def test_decompile_monotonic_timeout_caps_objc_and_deducts_from_decompiler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = 0x100000
    fn = _Func(entry, _AddrSet(entry, entry + 0x10), "target_fn")
    prog = _Program([_Insn(entry, "ret")], [fn])

    clock = [1000.0]
    monkeypatch.setattr(analysis.time, "monotonic", lambda: clock[0])

    seen_objc_timeout: list[int] = []
    seen_decomp_timeout: list[int] = []

    class _TimedWS:
        def get(self, _pid: str) -> _API:
            return _API(prog)

        def resolve_objc_messages(self, _pid: str, _fn: Any, *, timeout_seconds: int) -> bool:
            seen_objc_timeout.append(timeout_seconds)
            # Simulate ObjC resolver burning its full 8.0s budget.
            clock[0] += 8.0
            return True

    class _FakeDecompResults:
        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> Any:
            return type("_DF", (), {"getC": lambda self: "int target_fn(void) { return 0; }"})()

    class _RecordingDecompiler:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _fn: Any, timeout_seconds: int, _mon: Any) -> Any:
            seen_decomp_timeout.append(timeout_seconds)
            return _FakeDecompResults()

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_decompiler", _RecordingDecompiler)

    decompile = _decompile_tool(_TimedWS())
    res = decompile("p1", hex(entry), timeout_seconds=30)
    assert "target_fn" in res["c"]
    # min(30 * 0.3, 8.0) == 8
    assert seen_objc_timeout == [8]
    # Remaining after 8.0s burned: 30 - 8 == 22 (never 30!)
    assert seen_decomp_timeout == [22]


def test_decompile_monotonic_timeout_floors_at_one_when_objc_overruns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = 0x100000
    fn = _Func(entry, _AddrSet(entry, entry + 0x10), "target_fn")
    prog = _Program([_Insn(entry, "ret")], [fn])

    clock = [500.0]
    monkeypatch.setattr(analysis.time, "monotonic", lambda: clock[0])

    seen_objc_timeout: list[int] = []
    seen_decomp_timeout: list[int] = []

    class _TimedWS:
        def get(self, _pid: str) -> _API:
            return _API(prog)

        def resolve_objc_messages(self, _pid: str, _fn: Any, *, timeout_seconds: int) -> bool:
            seen_objc_timeout.append(timeout_seconds)
            # Simulate overrun past total deadline.
            clock[0] += 15.0
            return False

    class _FakeDecompResults:
        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> Any:
            return type("_DF", (), {"getC": lambda self: "void target_fn(void) {}"})()

    class _RecordingDecompiler:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _fn: Any, timeout_seconds: int, _mon: Any) -> Any:
            seen_decomp_timeout.append(timeout_seconds)
            return _FakeDecompResults()

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_decompiler", _RecordingDecompiler)

    decompile = _decompile_tool(_TimedWS())
    decompile("p1", hex(entry), timeout_seconds=10)
    # min(10 * 0.3, 8.0) == 3
    assert seen_objc_timeout == [3]
    # Overran deadline -> clamped to max(1, ...) == 1
    assert seen_decomp_timeout == [1]


# ---------------------------------------------------------------------------
# 4. P1 Uncreated-Function Read-Only Preview
# ---------------------------------------------------------------------------


def test_uncreated_function_error_includes_block_and_exec_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub_addr = 0x105000
    data_addr = 0x200010

    pseudo_insns = {
        stub_addr + i * 4: _Insn(stub_addr + i * 4, f"nop_{i}")
        for i in range(8)
    }

    class _FakePseudo:
        def __init__(self, _program: Any) -> None:
            pass

        def disassemble(self, addr: _Addr) -> _Insn | None:
            return pseudo_insns.get(addr.getOffset())

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _FakePseudo)

    prog = _Program(
        [],
        [],
        blocks=[
            _Block(0x105000, 0x105FFF, name="__stubs", read=True, write=False, execute=True),
            _Block(0x200000, 0x200FFF, name="__data", read=True, write=True, execute=False),
        ],
    )

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API(prog)

    decompile = _decompile_tool(_WS())

    with pytest.raises(ToolInputError) as exc_exec:
        decompile("p1", hex(stub_addr))
    msg_exec = str(exc_exec.value)
    assert "地址未包含在函数中" in msg_exec
    assert "block=__stubs" in msg_exec
    assert "perm=r-x" in msg_exec
    assert "nop_0" in msg_exec
    assert "nop_5" in msg_exec
    assert "nop_6" not in msg_exec  # capped at 6 instructions

    with pytest.raises(ToolInputError) as exc_data:
        decompile("p1", hex(data_addr))
    msg_data = str(exc_data.value)
    assert "地址未包含在函数中" in msg_data
    assert "block=__data" in msg_data
    assert "perm=rw-" in msg_data
    assert "preview=" not in msg_data
    assert prog.tx_started == 0


# ---------------------------------------------------------------------------
# 5. P0 memory_read(resolve_fixups=True) Raw File-Backed Fixup Decoding
# ---------------------------------------------------------------------------


def test_memory_read_resolve_fixups_reads_original_file_bytes_not_zeroed_ram(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = 0x100000000
    slot_va = base + 0x10000
    file_off_base = 0x4000

    rebase_raw = (1 << 51) | 0x4000  # DYLD_CHAINED_PTR_64_OFFSET rebase -> base + 0x4000
    bind_raw = (1 << 63) | 0x7  # bind ordinal 7
    raw_file_payload = (
        b"\x00" * file_off_base
        + rebase_raw.to_bytes(8, "little")
        + (0).to_bytes(8, "little")
        + bind_raw.to_bytes(8, "little")
    )
    zeroed_ram = b"\x00" * 24

    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda _va, _n: None,
        mapped_ranges=((base, base + 0x20000),),
        image_base=base,
        pointer_format=objc_chained.DYLD_CHAINED_PTR_64_OFFSET,
    )
    monkeypatch.setattr(objc_chained, "build_context_from_program", lambda *_a, **_k: ctx)

    class _FakeFileBytes:
        def getModifiedBytes(self, offset: int, buf: bytearray) -> int:
            # Modified bytes in ProgramDB were zeroed/rebased by Ghidra's loader.
            for i in range(len(buf)):
                buf[i] = 0
            return len(buf)

        def getOriginalBytes(self, offset: int, buf: bytearray) -> int:
            chunk = raw_file_payload[offset : offset + len(buf)]
            buf[: len(chunk)] = chunk
            return len(chunk)

    class _SourceInfo:
        def getMinAddress(self) -> _Addr:
            return _Addr(slot_va)

        def getMaxAddress(self) -> _Addr:
            return _Addr(slot_va + 0xFFF)

        def getFileBytesOffset(self, addr: _Addr) -> int:
            return file_off_base + (addr.getOffset() - slot_va)

        def getFileBytes(self) -> Any:
            return _FakeFileBytes()

    class _FixupBlock:
        def getStart(self) -> _Addr:
            return _Addr(slot_va)

        def getSourceInfos(self) -> list[_SourceInfo]:
            return [_SourceInfo()]

    class _FixupMemory:
        def getBlock(self, _addr: _Addr) -> _FixupBlock:
            return _FixupBlock()

    class _FixupProgram:
        def getMemory(self) -> _FixupMemory:
            return _FixupMemory()

    class _FixupApi:
        def getCurrentProgram(self) -> _FixupProgram:
            return _FixupProgram()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value, 16))

        def getBytes(self, _addr: _Addr, length: int) -> bytes:
            # ProgramDB RAM is zeroed!
            return zeroed_ram[:length]

    class _FixupWS:
        def get(self, _pid: str) -> _FixupApi:
            return _FixupApi()

    mem_read = _mem_read_tool(_FixupWS())
    res = mem_read("p1", hex(slot_va), 24, resolve_fixups=True)

    # Raw hex output MUST remain untouched ProgramDB RAM bytes.
    assert res["hex"] == zeroed_ram.hex()
    assert res["fixup_source"] == "raw_file_bytes"
    assert res["fixup_format"] == objc_chained.DYLD_CHAINED_PTR_64_OFFSET
    fixups = res["resolved_fixups"]
    assert len(fixups) == 2
    assert fixups[0] == {
        "slot": hex(slot_va),
        "offset": 0,
        "raw": f"0x{rebase_raw:016x}",
        "kind": "rebase",
        "target": hex(base + 0x4000),
    }
    assert fixups[1]["kind"] == "bind" and fixups[1]["ordinal"] == 7


def test_memory_read_resolve_fixups_uses_get_all_file_bytes_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = 0x100000000
    slot_va = base + 0x12000
    file_off_base = 0x2000
    rebase_raw = (1 << 51) | 0x5000
    raw_file_payload = b"\x00" * file_off_base + rebase_raw.to_bytes(8, "little")
    zeroed_ram = b"\x00" * 8

    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda _va, _n: None,
        mapped_ranges=((base, base + 0x20000),),
        image_base=base,
        pointer_format=objc_chained.DYLD_CHAINED_PTR_64_OFFSET,
    )
    monkeypatch.setattr(objc_chained, "build_context_from_program", lambda *_a, **_k: ctx)

    class _FakeFileBytes:
        def getOriginalBytes(self, offset: int, buf: bytearray) -> int:
            chunk = raw_file_payload[offset : offset + len(buf)]
            buf[: len(chunk)] = chunk
            return len(chunk)

    class _BlockWithOffset:
        file_offset = file_off_base

        def getStart(self) -> _Addr:
            return _Addr(slot_va)

    class _MemAllFB:
        def getBlock(self, _addr: _Addr) -> _BlockWithOffset:
            return _BlockWithOffset()

        def getAllFileBytes(self) -> list[_FakeFileBytes]:
            return [_FakeFileBytes()]

    class _Prog:
        def getMemory(self) -> _MemAllFB:
            return _MemAllFB()

    class _Api:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value, 16))

        def getBytes(self, _addr: _Addr, length: int) -> bytes:
            return zeroed_ram[:length]

    class _WS:
        def get(self, _pid: str) -> _Api:
            return _Api()

    mem_read = _mem_read_tool(_WS())
    res = mem_read("p1", hex(slot_va), 8, resolve_fixups=True)
    assert res["hex"] == zeroed_ram.hex()
    assert res["fixup_source"] == "raw_file_bytes"
    assert len(res["resolved_fixups"]) == 1
    assert res["resolved_fixups"][0]["target"] == hex(base + 0x5000)


# ---------------------------------------------------------------------------
# 6. P1 disassemble_range length_bytes / instruction_count / filter_pattern
# ---------------------------------------------------------------------------


def test_disassemble_range_length_bytes_and_filter_pattern() -> None:
    base = 0x100000
    insns = [
        _Insn(base + 0x00, "stp x29, x30, [sp, #-0x10]!"),
        _Insn(base + 0x04, "mov x29, sp"),
        _Insn(base + 0x08, "movz x0, #0x1"),
        _Insn(base + 0x0C, "bl 0x108000"),
        _Insn(base + 0x10, "add x0, x0, #0x2"),
        _Insn(base + 0x14, "mov x1, x0"),
        _Insn(base + 0x18, "ldp x29, x30, [sp], #0x10"),
        _Insn(base + 0x1C, "ret"),
    ]
    prog = _Program(insns, [])

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API(prog)

    registry = ToolRegistry()
    navigation.register_navigation_tools(registry, _WS())
    disasm = {item.name: item.handler for item in registry.enabled_tools()}["disassemble_range"]

    full = disasm("p1", hex(base), length_bytes=32)
    assert full["length"] == 32
    assert full["length_bytes"] == 32
    assert full["instruction_count"] == 8
    assert full["count"] == 8

    filtered = disasm("p1", hex(base), length_bytes=32, filter_pattern="bl\\s+0x108000", context_lines=1)
    assert filtered["filtered"] is True
    assert filtered["matched_count"] == 1
    assert filtered["total_instructions_scanned"] == 8
    assert filtered["instruction_count"] == 3
    assert [item["text"] for item in filtered["instructions"]] == [
        "movz x0, #0x1",
        "bl 0x108000",
        "add x0, x0, #0x2",
    ]
