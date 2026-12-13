"""Opt-60 P0+P1 tests for zero-write decompile trampoline/synthesis and batch function_create."""

from __future__ import annotations

from pathlib import Path
from threading import RLock
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction
from ghidra_mcp.tools import analysis, writes
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Generic read-only Ghidra test doubles (zero sample hardcoding)
# ---------------------------------------------------------------------------


class _Addr:
    def __init__(self, offset: int) -> None:
        self.offset = int(offset)

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta))

    def getNewAddress(self, offset: int) -> _Addr:
        return _Addr(int(offset))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"0x{self.offset:x}"


class _AddrRange:
    def __init__(self, start: int, end: int) -> None:
        self.start = int(start)
        self.end = int(end)

    def getMinAddress(self) -> _Addr:
        return _Addr(self.start)

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.end)


class _AddrSet:
    def __init__(self, start: int, end: int) -> None:
        self.start = int(start)
        self.end = int(end)

    def contains(self, addr: _Addr) -> bool:
        return self.start <= addr.getOffset() <= self.end

    def getMinAddress(self) -> _Addr:
        return _Addr(self.start)

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.end)

    def getNumAddresses(self) -> int:
        return max(0, self.end - self.start + 1)

    def getAddressRanges(self) -> list[_AddrRange]:
        return [_AddrRange(self.start, self.end)]


class _Insn:
    def __init__(
        self,
        addr: int,
        text: str,
        *,
        size: int = 4,
        flows: list[int] | None = None,
    ) -> None:
        self.addr = int(addr)
        self.text = text
        self.size = int(size)
        self._flows = [_Addr(v) for v in (flows or [])]

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getMinAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getLength(self) -> int:
        return self.size

    def getMnemonicString(self) -> str:
        return self.text.split(None, 1)[0]

    def getFlows(self) -> list[_Addr]:
        return list(self._flows)

    def __str__(self) -> str:
        return self.text


class _StringData:
    def __init__(self, value: str) -> None:
        self._value = value

    def hasStringValue(self) -> bool:
        return True

    def getValue(self) -> str:
        return self._value


class _Func:
    def __init__(self, entry: int, end: int, name: str, c_code: str = "") -> None:
        self.entry = int(entry)
        self.body = _AddrSet(entry, end)
        self.name = name
        self.c_code = c_code or f"int {name}(void) {{ return 1; }}"

    def getEntryPoint(self) -> _Addr:
        return _Addr(self.entry)

    def getBody(self) -> _AddrSet:
        return self.body

    def getName(self) -> str:
        return self.name

    def getPrototypeString(self, _formal: bool, _calling: bool) -> str:
        return f"int {self.name}(void)"

    def isExternal(self) -> bool:
        return False

    def isThunk(self) -> bool:
        return False


class _Sym:
    def __init__(self, addr: int, name: str, sym_type: str = "Function") -> None:
        self.addr = int(addr)
        self.name = name
        self.sym_type = sym_type

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getName(self) -> str:
        return self.name

    def getSymbolType(self) -> str:
        return self.sym_type

    def isExternal(self) -> bool:
        return False


class _SymTab:
    def __init__(self, syms: list[_Sym] | None = None) -> None:
        self.syms = {s.addr: s for s in (syms or [])}

    def getPrimarySymbol(self, addr: _Addr) -> _Sym | None:
        return self.syms.get(addr.getOffset())

    def getPrimarySymbolIterator(self, start: _Addr, forward: bool) -> Any:
        assert forward
        return iter([s for a, s in sorted(self.syms.items()) if a >= start.getOffset()])


class _Block:
    def __init__(
        self,
        start: int,
        end: int,
        *,
        name: str = ".text",
        read: bool = True,
        write: bool = False,
        execute: bool = True,
        initialized: bool = True,
    ) -> None:
        self.start = int(start)
        self.end = int(end)
        self._name = name
        self._r = read
        self._w = write
        self._x = execute
        self._init = initialized

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _Addr:
        return _Addr(self.start)

    def getEnd(self) -> _Addr:
        return _Addr(self.end)

    def isRead(self) -> bool:
        return self._r

    def isWrite(self) -> bool:
        return self._w

    def isExecute(self) -> bool:
        return self._x

    def isInitialized(self) -> bool:
        return self._init


class _Memory:
    def __init__(self, blocks: list[_Block]) -> None:
        self.blocks = blocks

    def getBlock(self, addr: _Addr) -> _Block | None:
        off = addr.getOffset()
        return next((b for b in self.blocks if b.start <= off <= b.end), None)


class _Listing:
    def __init__(
        self,
        listing_insns: dict[int, _Insn] | None = None,
        strings: dict[int, str] | None = None,
    ) -> None:
        self.insns = dict(listing_insns or {})
        self.strings = dict(strings or {})

    def getInstructionAt(self, addr: _Addr) -> _Insn | None:
        return self.insns.get(addr.getOffset())

    def getInstructions(self, where: Any, forward: bool) -> Any:
        assert forward
        if isinstance(where, _AddrSet):
            return iter(
                [ins for a, ins in sorted(self.insns.items()) if where.contains(_Addr(a))]
            )
        start = where.getOffset()
        return iter([ins for a, ins in sorted(self.insns.items()) if a >= start])

    def getDataAt(self, addr: _Addr) -> _StringData | None:
        val = self.strings.get(addr.getOffset())
        return _StringData(val) if val is not None else None

    def getDefinedDataAt(self, _addr: _Addr) -> None:
        return None


class _FM:
    def __init__(self, funcs: list[_Func] | None = None) -> None:
        self.funcs: list[_Func] = list(funcs or [])

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return next((f for f in self.funcs if f.entry == addr.getOffset()), None)

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        return next((f for f in self.funcs if f.body.contains(addr)), None)

    def getFunctions(self, start: _Addr, forward: bool) -> Any:
        assert forward
        lo = start.getOffset()
        return iter([f for f in sorted(self.funcs, key=lambda x: x.entry) if f.entry >= lo])


class _Lang:
    def __init__(self, processor: str = "AARCH64", alignment: int = 4) -> None:
        self._proc = processor
        self._align = alignment

    def getProcessor(self) -> str:
        return self._proc

    def getInstructionAlignment(self) -> int:
        return self._align


class _ReadOnlyProgram:
    """Program double that fails immediately if any write transaction is attempted."""

    def __init__(
        self,
        *,
        funcs: list[_Func] | None = None,
        listing_insns: dict[int, _Insn] | None = None,
        strings: dict[int, str] | None = None,
        syms: list[_Sym] | None = None,
        blocks: list[_Block] | None = None,
        processor: str = "AARCH64",
    ) -> None:
        self.fm = _FM(funcs)
        self.listing = _Listing(listing_insns, strings)
        self.symtab = _SymTab(syms)
        self.memory = _Memory(
            blocks
            if blocks is not None
            else [
                _Block(0x100000, 0x1FFFFF, name=".text", execute=True, initialized=True),
                _Block(0x200000, 0x2FFFFF, name=".rodata", execute=False, initialized=True),
            ]
        )
        self.lang = _Lang(processor=processor)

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

    def startTransaction(self, desc: str) -> int:
        raise AssertionError(f"decompile_function must NEVER start a transaction: {desc}")


class _ReadOnlyAPI:
    def __init__(self, program: _ReadOnlyProgram) -> None:
        self.program = program

    def getCurrentProgram(self) -> _ReadOnlyProgram:
        return self.program

    def toAddr(self, raw: Any) -> _Addr | None:
        text = str(raw).strip().lower()
        if ":" in text:
            text = text.rsplit(":", 1)[-1]
        try:
            return _Addr(int(text, 16))
        except ValueError:
            return None

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        return self.program.fm.getFunctionContaining(addr)

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return self.program.fm.getFunctionAt(addr)


class _ReadOnlyWS:
    def __init__(
        self,
        program: _ReadOnlyProgram,
        *,
        catalog: SeedCatalog | None = None,
        need_seed_materialize: bool = False,
    ) -> None:
        self.api = _ReadOnlyAPI(program)
        self.catalog = catalog
        self.need_seed_materialize = need_seed_materialize

    def get(self, _pid: str) -> _ReadOnlyAPI:
        return self.api

    def load_seed_catalog(self, _pid: str) -> SeedCatalog | None:
        return self.catalog

    def needs_seed_materialization(self, _pid: str, _addr: str | None = None) -> bool:
        return self.need_seed_materialize

    def materialize_seed_function(self, _pid: str, _addr_int: int) -> Any:
        raise AssertionError("read-only synthesis / trampoline must NOT materialize seed")

    def resolve_objc_messages(self, *_args: Any, **_kwargs: Any) -> bool:
        return False

    def save(self, *_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("decompile_function must NEVER save ProgramDB")


class _FakeDecompiler:
    def openProgram(self, _program: Any) -> bool:
        return True

    def decompileFunction(self, fn: _Func, _timeout: int, _monitor: Any) -> Any:
        c_text = fn.c_code

        class _DF:
            def getC(self) -> str:
                return c_text

        class _Res:
            def decompileCompleted(self) -> bool:
                return True

            def getDecompiledFunction(self) -> _DF:
                return _DF()

        return _Res()

    def getLastMessage(self) -> str:
        return ""

    def dispose(self) -> None:
        pass


def _make_decompile_tool(
    monkeypatch: pytest.MonkeyPatch,
    ws: _ReadOnlyWS,
    pseudo_map: dict[int, _Insn],
):
    class _FakePseudo:
        def __init__(self, _prog: Any = None) -> None:
            pass

        def disassemble(self, addr: _Addr) -> _Insn | None:
            return pseudo_map.get(addr.getOffset())

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _FakePseudo)
    monkeypatch.setattr(analysis, "_new_decompiler", _FakeDecompiler)
    reg = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    return reg.get("decompile_function").handler


# ---------------------------------------------------------------------------
# 1. Toxic hint replacement & fallback contract tests
# ---------------------------------------------------------------------------


def test_unassigned_fallback_hint_uses_valid_function_create_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prog = _ReadOnlyProgram()
    pseudo_map = {
        0x101000: _Insn(0x101000, "nop"),
        0x101004: _Insn(0x101004, "nop"),
    }
    ws = _ReadOnlyWS(prog)
    decompile = _make_decompile_tool(monkeypatch, ws, pseudo_map)

    # force=False, auto_synthesize omitted -> preserves ToolInputError contract
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decompile("p1", "0x101000", force=False)

    # force=True on pure NOPs fails synthesis and falls back with corrected hint
    res = decompile("p1", "0x101000", force=True)
    assert res["decompile_status"] == "unassigned_disassembly_fallback"
    hint = res["next_step_hint"]
    assert "edit(action='function_create', args={'address': ...})" in hint
    assert "create_function" not in hint


# ---------------------------------------------------------------------------
# 2. Read-only trampoline following (1..3 hops, cycle guard, non-trampoline)
# ---------------------------------------------------------------------------


def test_readonly_trampoline_follows_arm64_and_x86_up_to_three_hops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_fn = _Func(
        0x108000,
        0x10801F,
        "target_impl",
        "int target_impl(int a) { return a + 7; }",
    )
    prog = _ReadOnlyProgram(funcs=[real_fn])
    pseudo_map = {
        # 1-hop ARM64 unconditional b
        0x100100: _Insn(0x100100, "b 0x108000"),
        # 3-hop chain (x86 jmp -> ARM/generic b -> jmp -> real_fn)
        0x100200: _Insn(0x100200, "jmp 0x100240"),
        0x100240: _Insn(0x100240, "b #0x100280"),
        0x100280: _Insn(0x100280, "jmp 0x108000"),
        # 4-hop chain (exceeds 3-hop limit -> must NOT resolve on force=False)
        0x100300: _Insn(0x100300, "b 0x100200"),
        # Self/2-node cycle -> must terminate safely without infinite loop
        0x100400: _Insn(0x100400, "b 0x100404"),
        0x100404: _Insn(0x100404, "b 0x100400"),
        # Non-trampolines: call (bl), conditional (b.eq), indirect (br x16)
        0x100500: _Insn(0x100500, "bl 0x108000"),
        0x100510: _Insn(0x100510, "b.eq 0x108000"),
        0x100520: _Insn(0x100520, "br x16"),
    }
    ws = _ReadOnlyWS(prog)
    decompile = _make_decompile_tool(monkeypatch, ws, pseudo_map)

    assert decompile._requires_write_lock({"program_id": "p1", "address": "0x100100"}) is False

    # 1-hop resolves read-only even with force=False
    one_hop = decompile("p1", "0x100100", force=False)
    assert one_hop["name"] == "target_impl"
    assert one_hop["entry_point"] == "0x108000"
    assert "return a + 7;" in one_hop["c"]
    assert one_hop["trampoline_hops"] == [
        {"from": "0x100100", "to": "0x108000", "instruction": "b 0x108000"}
    ]

    # 3-hop chain resolves read-only
    three_hop = decompile("p1", "0x100200", force=False)
    assert three_hop["name"] == "target_impl"
    assert len(three_hop["trampoline_hops"]) == 3
    assert [h["to"] for h in three_hop["trampoline_hops"]] == [
        "0x100240",
        "0x100280",
        "0x108000",
    ]

    # 4-hop chain stops at 3 hops
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decompile("p1", "0x100300", force=False)

    # Cycle terminates cleanly
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decompile("p1", "0x100400", force=False)

    # bl / b.eq / br x16 are NOT pure unconditional direct trampolines
    for non_tramp in ("0x100500", "0x100510", "0x100520"):
        with pytest.raises(ToolInputError, match="地址未包含在函数中"):
            decompile("p1", non_tramp, force=False)


# ---------------------------------------------------------------------------
# 3. Zero-write read-only function synthesis (seed_catalog & pseudo-disassembly)
# ---------------------------------------------------------------------------


def test_readonly_synthesis_with_seed_catalog_bounds_and_zero_write_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_entry = 0x104000
    seed_end = 0x104018  # 6 ARM64 insns (24 bytes): 0x104000..0x104017
    catalog = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000,
        functions=(
            SeedFunction(
                entry=seed_entry,
                end=seed_end,
                name="seeded_compute",
                source="macho_func_starts",
            ),
            SeedFunction(
                entry=0x104018,
                end=0x104030,
                name="next_neighbor_fn",
                source="macho_func_starts",
            ),
        ),
        data_in_code=(),
        file_size=4096,
        file_mtime_ns=1,
    )
    prog = _ReadOnlyProgram(
        strings={0x201020: "token_ok"},
        syms=[_Sym(0x109000, "verify_mac", "Function")],
    )
    pseudo_map = {
        0x104000: _Insn(0x104000, "stp x29, x30, [sp, #-0x10]!"),
        0x104004: _Insn(0x104004, "adrp x0, 0x201000"),
        0x104008: _Insn(0x104008, "add x0, x0, #0x20"),
        0x10400C: _Insn(0x10400C, "bl 0x109000"),
        0x104010: _Insn(0x104010, "ldp x29, x30, [sp], #0x10"),
        0x104014: _Insn(0x104014, "ret"),
        # Neighbor function instruction must NOT be included in synthesized bounds
        0x104018: _Insn(0x104018, "mov w0, #0x999"),
        0x10401C: _Insn(0x10401C, "ret"),
    }
    # Simulate analyzed workspace (need_seed_materialize=False -> shared read lock)
    ws = _ReadOnlyWS(prog, catalog=catalog, need_seed_materialize=False)
    decompile = _make_decompile_tool(monkeypatch, ws, pseudo_map)

    # Explicit auto_synthesize=True NEVER requests a write lock even if workspace has unmaterialized seeds
    ws_turbo = _ReadOnlyWS(prog, catalog=catalog, need_seed_materialize=True)
    decomp_turbo = _make_decompile_tool(monkeypatch, ws_turbo, pseudo_map)
    assert (
        decomp_turbo._requires_write_lock(
            {"program_id": "p1", "address": "0x104008", "auto_synthesize": True}
        )
        is False
    )

    # Querying interior address 0x104008 with force=True synthesizes [0x104000..0x104017] read-only
    res = decompile("p1", "0x104008", force=True)
    assert res["decompile_status"] == "synthesized_readonly"
    assert res["bounds_source"] == "seed_catalog"
    assert res["synthesized_bounds"] == {"start": "0x104000", "end": "0x104017"}
    assert res["name"] == "seeded_compute"
    assert res["instruction_count"] == 6
    assert '"token_ok"' in res["c"]
    assert "verify_mac(" in res["c"]
    assert "0x999" not in res["c"]
    assert "edit(action='function_create', args={'address': '0x104000'})" in res["next_step_hint"]

    # Explicit auto_synthesize=True works even when force=False without acquiring write lock
    res_auto = decomp_turbo("p1", "0x104000", force=False, auto_synthesize=True)
    assert res_auto["decompile_status"] == "synthesized_readonly"
    assert res_auto["synthesized_bounds"] == {"start": "0x104000", "end": "0x104017"}


def test_readonly_synthesis_pseudo_disassembly_multi_block_and_4kb_512_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prog = _ReadOnlyProgram()
    # Multi-block uncreated function with forward conditional branch over early ret:
    # 0x105000: cbz w0, 0x105010
    # 0x105004: add w0, w0, #0x10
    # 0x105008: ret
    # 0x10500c: nop
    # 0x105010: mov w0, #0x2a
    # 0x105014: ret
    # 0x105018: mov w0, #0xdead   <-- unrelated following function, must stop at 0x105014!
    pseudo_map: dict[int, _Insn] = {
        0x105000: _Insn(0x105000, "cbz w0, 0x105010"),
        0x105004: _Insn(0x105004, "add w0, w0, #0x10"),
        0x105008: _Insn(0x105008, "ret"),
        0x10500C: _Insn(0x10500C, "nop"),
        0x105010: _Insn(0x105010, "mov w0, #0x2a"),
        0x105014: _Insn(0x105014, "ret"),
        0x105018: _Insn(0x105018, "mov w0, #0xdead"),
        0x10501C: _Insn(0x10501C, "ret"),
        # Trampoline at 0x105100 -> unassigned function at 0x105000
        0x105100: _Insn(0x105100, "b 0x105000"),
    }
    # Also populate a 700-instruction non-terminating stream at 0x120000 to verify 512-insn cap
    for i in range(700):
        va = 0x120000 + i * 4
        pseudo_map[va] = _Insn(va, f"add x0, x0, #{(i % 16) + 1}")

    ws = _ReadOnlyWS(prog)
    decompile = _make_decompile_tool(monkeypatch, ws, pseudo_map)

    res = decompile("p1", "0x105000", force=True)
    assert res["decompile_status"] == "synthesized_readonly"
    assert res["bounds_source"] == "pseudo_disassembly"
    assert res["synthesized_bounds"] == {"start": "0x105000", "end": "0x105017"}
    assert "0x2a" in res["c"]
    assert "0xdead" not in res["c"]

    # auto_synthesize=False with force=True explicitly opts out to unassigned_disassembly_fallback
    res_no_synth = decompile("p1", "0x105000", force=True, auto_synthesize=False)
    assert res_no_synth["decompile_status"] == "unassigned_disassembly_fallback"

    # Trampoline -> unassigned target with force=True synthesizes target & preserves trampoline_hops
    res_tramp_synth = decompile("p1", "0x105100", force=True)
    assert res_tramp_synth["decompile_status"] == "synthesized_readonly"
    assert res_tramp_synth["synthesized_bounds"] == {"start": "0x105000", "end": "0x105017"}
    assert res_tramp_synth["trampoline_hops"] == [
        {"from": "0x105100", "to": "0x105000", "instruction": "b 0x105000"}
    ]

    # 700-insn stream is strictly bounded to 512 instructions (2048 bytes <= 4KB)
    res_capped = decompile("p1", "0x120000", force=True)
    assert res_capped["decompile_status"] == "synthesized_readonly"
    assert res_capped["instruction_count"] == 512
    assert res_capped["truncated"] is True
    assert res_capped["synthesized_bounds"] == {
        "start": "0x120000",
        "end": hex(0x120000 + 512 * 4 - 1),
    }


# ---------------------------------------------------------------------------
# 4. Batch single-transaction function_create in writes.py
# ---------------------------------------------------------------------------


class _WriteProgram:
    def __init__(self, *, fail_save_undo: bool = False) -> None:
        self.memory = _Memory(
            [
                _Block(0x400000, 0x40FFFF, name=".text", execute=True, initialized=True),
                _Block(0x500000, 0x50FFFF, name=".data", execute=False, initialized=True),
            ]
        )
        self.lang = _Lang(processor="AARCH64", alignment=4)
        self.events: list[tuple[Any, ...]] = []
        self._tx_seq = 0
        self._last_desc = ""
        self._fail_save_undo = fail_save_undo
        self.created_snapshot: dict[int, _Func] = {}
        self.functions: dict[int, _Func] = {
            0x400010: _Func(0x400010, 0x40001F, "existing_fn")
        }

    def getMemory(self) -> _Memory:
        return self.memory

    def getLanguage(self) -> _Lang:
        return self.lang

    def setEventsEnabled(self, enabled: bool) -> None:
        self.events.append(("events_enabled", bool(enabled)))

    def startTransaction(self, description: str) -> int:
        self._tx_seq += 1
        self._last_desc = description
        self.created_snapshot = dict(self.functions)
        self.events.append(("start", self._tx_seq, description))
        return self._tx_seq

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        self.events.append(("end", tx_id, bool(commit)))
        if not commit:
            self.functions = dict(self.created_snapshot)

    def canUndo(self) -> bool:
        return not self._fail_save_undo

    def getUndoName(self) -> str:
        return self._last_desc

    def undo(self) -> None:
        self.events.append(("undo", self._last_desc))
        self.functions = dict(self.created_snapshot)


class _WriteAPI:
    def __init__(self, program: _WriteProgram, *, fail_addrs: set[int] | None = None) -> None:
        self.program = program
        self.fail_addrs = set(fail_addrs or ())

    def getCurrentProgram(self) -> _WriteProgram:
        return self.program

    def toAddr(self, raw: Any) -> _Addr | None:
        text = str(raw).strip().lower()
        if ":" in text:
            text = text.rsplit(":", 1)[-1]
        try:
            return _Addr(int(text, 16))
        except ValueError:
            return None

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return self.program.functions.get(addr.getOffset())

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        return next(
            (f for f in self.program.functions.values() if f.body.contains(addr)),
            None,
        )

    def createFunction(self, addr: _Addr, name: str) -> _Func | None:
        off = addr.getOffset()
        if off in self.fail_addrs:
            return None
        fn = _Func(off, off + 0xF, name)
        self.program.functions[off] = fn
        return fn


class _WriteWS:
    def __init__(
        self,
        api: _WriteAPI,
        *,
        db_path: Path | None = None,
        fail_save: bool = False,
    ) -> None:
        self.api = api
        self.db_path = db_path
        self.fail_save = fail_save
        self.save_calls: list[tuple[str, dict[str, Any]]] = []
        self._lock = RLock()

    def get(self, _pid: str) -> _WriteAPI:
        return self.api

    def search_index_path(self, _pid: str) -> Path | None:
        return self.db_path

    def search_index_lock(self, _pid: str) -> RLock:
        return self._lock

    def save(self, program_id: str, **kwargs: Any) -> None:
        self.save_calls.append((program_id, dict(kwargs)))
        if self.fail_save:
            raise RuntimeError("disk full during save")


def _make_function_create(ws: _WriteWS):
    reg = ToolRegistry(max_default_tools=None)
    writes.register_write_tools(reg, ws)  # type: ignore[arg-type]
    return reg.get("function_create").handler


def test_batch_function_create_single_tx_single_save_and_sqlite_sync(
    tmp_path: Path,
) -> None:
    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "0x400010\texisting_fn\t0\t0\tint existing_fn(void)\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "prog.mcp_index.sqlite3"
    assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 1

    prog = _WriteProgram()
    ws = _WriteWS(_WriteAPI(prog), db_path=db_path)
    fn_create = _make_function_create(ws)

    # 1. Single-address call remains 100% backward compatible
    single = fn_create("prog-1", "0x400100", "single_helper")
    assert single == {"name": "single_helper", "entry_point": "0x400100"}
    assert len(ws.save_calls) == 1

    prog.events.clear()
    ws.save_calls.clear()
    gen_before = search_index.get_program_generation("prog-1")

    # 2. Batch via addresses=[...] with mixed strings & {address, name} dicts:
    #    1 transaction, 1 save(), 1 generation bump!
    batch = fn_create(
        "prog-1",
        addresses=[
            "0x400200",
            {"address": "0x400300", "name": "parse_packet"},
            "0x400400",
        ],
    )
    assert batch["ok"] is True
    assert batch["created_count"] == 3
    assert batch["failed_count"] == 0
    assert [r["name"] for r in batch["results"]] == [
        "FUN_00400200",
        "parse_packet",
        "FUN_00400400",
    ]
    assert all(r["ok"] is True for r in batch["results"])

    starts = [e for e in prog.events if e[0] == "start"]
    ends = [e for e in prog.events if e[0] == "end"]
    assert len(starts) == 1
    assert len(ends) == 1 and ends[0][2] is True
    assert len(ws.save_calls) == 1
    assert ws.save_calls[0][1]["preserve_search_index"] is True
    assert search_index.get_program_generation("prog-1") == gen_before + 1
    assert [
        r["name"]
        for r in search_index.query_functions(
            db_path, offset=0, limit=10, contains="parse_packet"
        )
    ] == ["parse_packet"]

    # 3. Batch via address=[...] list + names=[...] list also runs in 1 tx & 1 save
    prog.events.clear()
    ws.save_calls.clear()
    batch2 = fn_create(
        "prog-1",
        address=["0x400500", "0x400600"],
        names=["stage_one", None],
    )
    assert batch2["ok"] is True
    assert batch2["created_count"] == 2
    assert batch2["failed_count"] == 0
    assert [r["name"] for r in batch2["results"]] == ["stage_one", "FUN_00400600"]
    assert len([e for e in prog.events if e[0] == "start"]) == 1
    assert len(ws.save_calls) == 1


def test_batch_function_create_partial_failures_total_failure_and_save_rollback() -> None:
    prog = _WriteProgram()
    ws = _WriteWS(_WriteAPI(prog, fail_addrs={0x400900}))
    fn_create = _make_function_create(ws)

    # Partial success: valid + existing + data segment + misaligned + duplicate-in-batch + Ghidra None
    partial = fn_create(
        "prog-1",
        addresses=[
            "0x400700",  # ok
            "0x400010",  # existing function
            "0x500010",  # non-exec .data
            "0x400802",  # misaligned ARM64
            "0x400700",  # duplicate of #0 created earlier in the same tx
            "0x400704",  # inside body [0x400700..0x40070f] of #0
            "0x400900",  # createFunction returns None
            "0x400a00",  # ok
        ],
    )
    assert partial["ok"] is True
    assert partial["created_count"] == 2
    assert partial["failed_count"] == 6
    assert [r["ok"] for r in partial["results"]] == [
        True,
        False,
        False,
        False,
        False,
        False,
        False,
        True,
    ]
    assert len([e for e in prog.events if e[0] == "start"]) == 1
    assert len(ws.save_calls) == 1

    # Total batch failure (all invalid pre-checks): 0 transactions, 0 saves, ok=False
    prog.events.clear()
    ws.save_calls.clear()
    all_bad = fn_create("prog-1", addresses=["0x400010", "0x500020", "0x999000"])
    assert all_bad["ok"] is False
    assert all_bad["created_count"] == 0
    assert all_bad["failed_count"] == 3
    assert all_bad["status"] == "batch_failed"
    assert prog.events == []
    assert ws.save_calls == []

    # Total batch failure inside tx (createFunction returns None): rolled back, 0 saves
    prog.events.clear()
    ws.save_calls.clear()
    tx_bad = fn_create("prog-1", addresses=["0x400900"])
    assert tx_bad["ok"] is False
    assert tx_bad["created_count"] == 0
    assert tx_bad["failed_count"] == 1
    assert [e for e in prog.events if e[0] == "end"] == [("end", prog._tx_seq, False)]
    assert ws.save_calls == []

    # Persistence failure triggers atomic batch undo
    ws_fail_save = _WriteWS(_WriteAPI(prog), fail_save=True)
    fn_create_fail = _make_function_create(ws_fail_save)
    with pytest.raises(RuntimeError, match="disk full"):
        fn_create_fail("prog-1", addresses=["0x401000", "0x401100"])
    assert prog.events[-1] == ("undo", "Batch create functions")
    assert 0x401000 not in prog.functions
    assert 0x401100 not in prog.functions


def test_batch_function_create_input_validation_errors() -> None:
    prog = _WriteProgram()
    fn_create = _make_function_create(_WriteWS(_WriteAPI(prog)))

    with pytest.raises(ToolInputError, match="必须提供 address 或 addresses"):
        fn_create("prog-1")

    with pytest.raises(ToolInputError, match="不能同时提供"):
        fn_create("prog-1", address="0x401000", addresses=["0x401020"])

    with pytest.raises(ToolInputError, match="不能为空"):
        fn_create("prog-1", addresses=[])

    with pytest.raises(ToolInputError, match="地址列表"):
        fn_create("prog-1", addresses="0x401000")  # type: ignore[arg-type]

    with pytest.raises(ToolInputError, match="names 列表长度"):
        fn_create("prog-1", addresses=["0x401000", "0x401020"], names=["only_one"])
