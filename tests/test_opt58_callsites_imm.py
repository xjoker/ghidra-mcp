"""Opt-58 tests: inspect_call_sites, PseudoDisassembler tail gap-filling, disassemble filtering, arm64_imm full encodings."""

from __future__ import annotations

import struct
from typing import Any

import pytest

from ghidra_mcp import arm64_imm
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import inspection, listing
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Lightweight Ghidra test doubles
# ---------------------------------------------------------------------------


class FakeAddr(str):
    def __new__(cls, offset: int) -> "FakeAddr":
        obj = super().__new__(cls, f"0x{offset:x}")
        obj._offset = offset
        return obj

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> "FakeAddr":
        return FakeAddr(self._offset + delta)

    def subtract(self, other: Any) -> int:
        other_off = other.getOffset() if hasattr(other, "getOffset") else int(str(other), 16)
        return self._offset - other_off

    def getAddressSpace(self) -> str:
        return "ram"


class FakeInsn:
    def __init__(
        self,
        offset: int,
        mnemonic: str,
        operands: str = "",
        *,
        length: int = 4,
        flows: tuple[int, ...] = (),
    ) -> None:
        self._addr = FakeAddr(offset)
        self._mnemonic = mnemonic
        self._operands = operands
        self._length = length
        self._flows = tuple(FakeAddr(f) for f in flows)

    def getAddress(self) -> FakeAddr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getLength(self) -> int:
        return self._length

    def getNumOperands(self) -> int:
        if not self._operands:
            return 0
        return len(inspection._split_asm_operands(self._operands))

    def getDefaultOperandRepresentation(self, index: int) -> str:
        return inspection._split_asm_operands(self._operands)[index]

    def getFlows(self) -> tuple[FakeAddr, ...]:
        return self._flows

    def __str__(self) -> str:
        return f"{self._mnemonic} {self._operands}".strip()


class FakeRangeBody:
    def __init__(self, start: int, end_inclusive: int) -> None:
        self._start = FakeAddr(start)
        self._end = FakeAddr(end_inclusive)

    def getMinAddress(self) -> FakeAddr:
        return self._start

    def getMaxAddress(self) -> FakeAddr:
        return self._end

    def contains(self, addr: Any) -> bool:
        off = addr.getOffset() if hasattr(addr, "getOffset") else int(str(addr), 16)
        return self._start.getOffset() <= off <= self._end.getOffset()


class FakeMemBlock:
    def __init__(self, start: int, end_inclusive: int, *, execute: bool = True, initialized: bool = True) -> None:
        self._start = FakeAddr(start)
        self._end = FakeAddr(end_inclusive)
        self._execute = execute
        self._initialized = initialized

    def getStart(self) -> FakeAddr:
        return self._start

    def getEnd(self) -> FakeAddr:
        return self._end

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return self._initialized


class FakeMemory:
    def __init__(self, blocks: list[FakeMemBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[FakeMemBlock]:
        return list(self._blocks)

    def getBlock(self, addr: Any) -> FakeMemBlock | None:
        off = addr.getOffset() if hasattr(addr, "getOffset") else int(str(addr), 16)
        for b in self._blocks:
            if b.getStart().getOffset() <= off <= b.getEnd().getOffset():
                return b
        return None


class FakeFunc:
    def __init__(self, name: str, entry: int, end_inclusive: int) -> None:
        self._name = name
        self._entry = FakeAddr(entry)
        self._body = FakeRangeBody(entry, end_inclusive)

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> FakeAddr:
        return self._entry

    def getBody(self) -> FakeRangeBody:
        return self._body


class FakeFunctionManager:
    def __init__(self, funcs: list[FakeFunc]) -> None:
        self._funcs = sorted(funcs, key=lambda f: f.getEntryPoint().getOffset())

    def getFunctionAt(self, addr: Any) -> FakeFunc | None:
        off = addr.getOffset() if hasattr(addr, "getOffset") else int(str(addr), 16)
        for f in self._funcs:
            if f.getEntryPoint().getOffset() == off:
                return f
        return None

    def getFunctionContaining(self, addr: Any) -> FakeFunc | None:
        for f in self._funcs:
            if f.getBody().contains(addr):
                return f
        return None

    def getFunctions(self, start_addr: Any, forward: bool = True) -> list[FakeFunc]:
        off = start_addr.getOffset() if hasattr(start_addr, "getOffset") else int(str(start_addr), 16)
        if forward:
            return [f for f in self._funcs if f.getEntryPoint().getOffset() >= off]
        return [f for f in reversed(self._funcs) if f.getEntryPoint().getOffset() <= off]


class FakeListing:
    def __init__(self, insns: list[FakeInsn]) -> None:
        self._by_addr = {i.getAddress().getOffset(): i for i in insns}
        self._ordered = sorted(insns, key=lambda i: i.getAddress().getOffset())

    def getInstructionAt(self, addr: Any) -> FakeInsn | None:
        off = addr.getOffset() if hasattr(addr, "getOffset") else int(str(addr), 16)
        return self._by_addr.get(off)

    def getDefinedDataContaining(self, _addr: Any) -> None:
        return None

    def getInstructions(self, target: Any, _forward: bool = True) -> list[FakeInsn]:
        if isinstance(target, FakeRangeBody):
            return [i for i in self._ordered if target.contains(i.getAddress())]
        if isinstance(target, bool):
            return list(self._ordered)
        off = target.getOffset() if hasattr(target, "getOffset") else int(str(target), 16)
        return [i for i in self._ordered if i.getAddress().getOffset() >= off]


class FakeLanguage:
    def __init__(self, alignment: int = 4) -> None:
        self._alignment = alignment

    def getInstructionAlignment(self) -> int:
        return self._alignment


class FakeProgram:
    def __init__(
        self,
        *,
        listing_obj: FakeListing,
        funcs: list[FakeFunc],
        blocks: list[FakeMemBlock],
        lang_id: str = "AARCH64:LE:64:v8A",
        alignment: int = 4,
    ) -> None:
        self._listing = listing_obj
        self._fm = FakeFunctionManager(funcs)
        self._mem = FakeMemory(blocks)
        self._lang_id = lang_id
        self._lang = FakeLanguage(alignment)

    def getListing(self) -> FakeListing:
        return self._listing

    def getFunctionManager(self) -> FakeFunctionManager:
        return self._fm

    def getMemory(self) -> FakeMemory:
        return self._mem

    def getLanguageID(self) -> str:
        return self._lang_id

    def getLanguage(self) -> FakeLanguage:
        return self._lang

    def getSymbolTable(self) -> Any:
        return type("SymTab", (), {"getPrimarySymbol": lambda _self, _addr: None})()


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self._program

    def toAddr(self, value: Any) -> FakeAddr | None:
        text = str(value).strip()
        try:
            return FakeAddr(int(text, 16 if not text.lower().startswith("0x") else 0))
        except ValueError:
            return None

    def getFunctionContaining(self, addr: Any) -> FakeFunc | None:
        return self._program.getFunctionManager().getFunctionContaining(addr)


class FakeWorkspace:
    def __init__(self, api: FakeAPI) -> None:
        self._api = api

    def get(self, _program_id: str) -> FakeAPI:
        return self._api


# ---------------------------------------------------------------------------
# 1. inspect_call_sites: ABI arg_setup + post_use + stack_slot_timeline + PseudoDisassembler
# ---------------------------------------------------------------------------


def test_inspect_call_sites_arm64_arg_setup_and_stack_timeline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    defined_insns = [
        FakeInsn(0x1000, "sub", "sp, sp, #0x3000"),
        FakeInsn(0x1004, "str", "x8, [sp, #0x40]"),
        FakeInsn(0x1008, "add", "x0, sp, #0x2, lsl #12"),
        FakeInsn(0x100C, "add", "x0, x0, #0xc30"),
        FakeInsn(0x1010, "str", "x9, [x0]"),
        FakeInsn(0x1014, "adrp", "x1, #0x200000"),
        FakeInsn(0x1018, "add", "x1, x1, #0x40"),
        FakeInsn(0x101C, "movz", "x2, #0x20"),
        FakeInsn(0x1020, "ldr", "x3, [sp, #0x40]"),
        FakeInsn(0x1024, "bl", "0x9000", flows=(0x9000,)),
        FakeInsn(0x1028, "cbz", "x0, 0x1050"),
        FakeInsn(0x102C, "str", "x0, [sp, #0x40]"),
    ]
    # Undefined tail decoded read-only via PseudoDisassembler
    pseudo_insns = {
        0x1030: FakeInsn(0x1030, "movz", "x0, #0x5678"),
        0x1034: FakeInsn(0x1034, "movk", "x0, #0x1234, lsl #16"),
        0x1038: FakeInsn(0x1038, "blr", "x19"),
        0x103C: FakeInsn(0x103C, "ret", ""),
    }

    class FakePseudo:
        def disassemble(self, addr: FakeAddr) -> FakeInsn | None:
            return pseudo_insns.get(addr.getOffset())

    monkeypatch.setattr(inspection, "_new_pseudo_disassembler", lambda _prog: FakePseudo())

    host_fn = FakeFunc("target_fn", 0x1000, 0x102F)
    next_fn = FakeFunc("next_fn", 0x1040, 0x1060)
    callee_fn = FakeFunc("memcpy", 0x9000, 0x9020)
    program = FakeProgram(
        listing_obj=FakeListing(defined_insns),
        funcs=[host_fn, next_fn, callee_fn],
        blocks=[FakeMemBlock(0x1000, 0x1FFF)],
    )
    registry = ToolRegistry()
    inspection.register_inspection_tools(registry, FakeWorkspace(FakeAPI(program)))
    tool = registry.get("inspect_call_sites")
    assert tool is not None

    # Default function scope strictly stays inside host_fn body (0x1000..0x102F)
    strict = tool.handler("prog-1", target="0x1000", context_insns=8)
    assert strict["scope"] == "function"
    assert strict["call_sites_total"] == 1
    assert strict["pseudo_disassembled_count"] == 0
    assert strict["insns_scanned"] == 12
    assert strict["scan_truncated"] is False

    # Opt-in recovery scope additionally scans unassigned tail up to next_fn (0x1040)
    res = tool.handler("prog-1", target="0x1000", context_insns=8, scope="recovery")
    assert res["scope"] == "recovery"
    assert res["arch"] == "arm64"
    assert res["call_sites_total"] == 2
    assert res["truncated"] is False
    assert res["scan_truncated"] is False
    assert res["pseudo_disassembled_count"] == 4
    assert res["insns_scanned"] == 16

    first = res["call_sites"][0]
    assert first["address"] == "0x1024"
    assert first["callee"] == "memcpy"
    assert first["callee_address"] == "0x9000"
    assert first["indirect"] is False
    assert first["arg_setup"]["x0"] == "sp+0x2c30"
    assert first["arg_setup"]["x1"] == "0x200040"
    assert first["arg_setup"]["x2"] == "0x20"
    assert first["arg_setup"]["x3"] == "*(sp+0x40)"
    assert len(first["post_use"]) == 2
    assert first["post_use"][0]["address"] == "0x1028"
    assert first["post_use"][1]["address"] == "0x102c"

    second = res["call_sites"][1]
    assert second["address"] == "0x1038"
    assert second["indirect"] is True
    assert second["callee"] == "x19"
    assert second["arg_setup"]["x0"] == "0x12345678"

    # Auto-collected stack slots include sp+0x2c30 and sp+0x40
    timeline = res["stack_slot_timeline"]
    assert "sp+0x2c30" in timeline
    assert "sp+0x40" in timeline
    ops_2c30 = [(e["address"], e["op"]) for e in timeline["sp+0x2c30"]]
    assert ("0x100c", "addr_of") in ops_2c30
    assert ("0x1010", "write") in ops_2c30
    ops_40 = [(e["address"], e["op"]) for e in timeline["sp+0x40"]]
    assert ops_40 == [
        ("0x1004", "write"),
        ("0x1020", "read"),
        ("0x102c", "write"),
    ]

    # callee_filter by symbol substring
    filtered_sym = tool.handler("prog-1", target="0x1000", callee_filter="MEMCPY")
    assert filtered_sym["call_sites_total"] == 1
    assert filtered_sym["call_sites"][0]["address"] == "0x1024"

    # callee_filter by hex address + explicit stack_slots
    filtered_hex = tool.handler(
        "prog-1",
        target="0x1000",
        callee_filter="0x9000",
        stack_slots=["sp+0x40"],
    )
    assert filtered_hex["call_sites_total"] == 1
    assert list(filtered_hex["stack_slot_timeline"].keys()) == ["sp+0x40"]

    # Input validation
    with pytest.raises(ToolInputError):
        tool.handler("prog-1", target="0x1000", context_insns=0)
    with pytest.raises(ToolInputError):
        tool.handler("prog-1", target="0x1000", max_sites=0)
    with pytest.raises(ToolInputError):
        tool.handler("prog-1", target="0x1000", stack_slots=["not_a_slot"])


# ---------------------------------------------------------------------------
# 2. _extract_basic_blocks_for_strip: PseudoDisassembler undefined-tail gap-filling
# ---------------------------------------------------------------------------


def test_extract_basic_blocks_fills_undefined_tail_after_br_x8(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Listing stops at br x8 (0x2004); bytes 0x2008..0x2018 are undefined in Listing
    defined_insns = [
        FakeInsn(0x2000, "adr", "x8, 0x2008"),
        FakeInsn(0x2004, "br", "x8"),
    ]
    tail_map = {
        0x2008: FakeInsn(0x2008, "movz", "w9, #0x1"),
        0x200C: FakeInsn(0x200C, "b", "0x2014"),
        0x2010: FakeInsn(0x2010, "nop", ""),
        0x2014: FakeInsn(0x2014, "ret", ""),
    }

    class FakePseudo:
        def disassemble(self, addr: FakeAddr) -> FakeInsn | None:
            return tail_map.get(addr.getOffset())

    monkeypatch.setattr(inspection, "_new_pseudo_disassembler", lambda _prog: FakePseudo())

    fn = FakeFunc("obf_fn", 0x2000, 0x2007)
    next_fn = FakeFunc("after_fn", 0x2018, 0x2030)
    program = FakeProgram(
        listing_obj=FakeListing(defined_insns),
        funcs=[fn, next_fn],
        blocks=[FakeMemBlock(0x2000, 0x2FFF)],
    )

    blocks = inspection._extract_basic_blocks_for_strip(program, fn)
    all_addrs = sorted(ins.address for blk in blocks for ins in blk.instructions)
    assert all_addrs == [0x2000, 0x2004, 0x2008, 0x200C, 0x2010, 0x2014]
    assert len(blocks) >= 3  # entry block + tail blocks split at b / target


# ---------------------------------------------------------------------------
# 3. Server-side disassembly filtering (filter_pattern + context_lines)
# ---------------------------------------------------------------------------


def test_filter_instructions_with_context_and_instructions_list() -> None:
    insns = [
        {"address": f"0x{0x1000 + i * 4:x}", "mnemonic": mn, "operands": ops, "text": f"{mn} {ops}".strip()}
        for i, (mn, ops) in enumerate(
            [
                ("stp", "x29, x30, [sp, #-0x20]!"),
                ("mov", "x29, sp"),
                ("adrp", "x0, #0x40000"),
                ("add", "x0, x0, #0x4c9"),
                ("bl", "0x9000"),
                ("cbz", "x0, 0x1020"),
                ("mov", "w0, #0"),
                ("ret", ""),
            ]
        )
    ]

    # Case-insensitive regex match with context_lines=1
    filtered, matched = listing.filter_instructions_with_context(
        insns, filter_pattern=r"BL\s+0x9000", context_lines=1
    )
    assert matched == 1
    assert [row["address"] for row in filtered] == ["0x100c", "0x1010", "0x1014"]
    assert [row["matched"] for row in filtered] == [False, True, False]

    # Unescaped bracket literal falls back cleanly to case-insensitive substring
    filtered_lit, matched_lit = listing.filter_instructions_with_context(
        insns, filter_pattern="[sp, #-0x20", context_lines=0
    )
    assert matched_lit == 1
    assert len(filtered_lit) == 1
    assert filtered_lit[0]["address"] == "0x1000"

    # Invalid context_lines rejected
    with pytest.raises(ToolInputError):
        listing.filter_instructions_with_context(insns, filter_pattern="bl", context_lines=11)

    # instructions_list with filter_pattern
    fake_insns = [
        FakeInsn(0x1000, "mov", "x0, #1"),
        FakeInsn(0x1004, "add", "x14, x14, #0x4c9"),
        FakeInsn(0x1008, "ret", ""),
    ]
    program = FakeProgram(
        listing_obj=FakeListing(fake_insns),
        funcs=[],
        blocks=[FakeMemBlock(0x1000, 0x10FF)],
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace(FakeAPI(program)))
    ins_list_tool = registry.get("instructions_list")
    assert ins_list_tool is not None

    out = ins_list_tool.handler("prog-1", address="0x1000", filter_pattern="0x4c9", context_lines=0)
    assert out["instruction_count"] == 1
    assert out["matched_count"] == 1
    assert out["total_before_filter"] == 3
    assert out["instructions"][0]["address"] == "0x1004"


# ---------------------------------------------------------------------------
# 4. arm64_imm.py: ADD / SUB / CMP / CMN / LDR / STR immediate encodings
# ---------------------------------------------------------------------------


def test_arm64_imm_matches_add_cmp_lsl12_ldr_str_and_cmn() -> None:
    # 0x911325ce: add x14, x14, #0x4c9
    # 0x7113251f: cmp w8, #0x4c9
    # 0x3113251f: cmn w8, #0x4c9
    # 0x91400be0: add x0, sp, #0x2, lsl #12  (imm = 0x2000)
    # 0xf94013e0: ldr x0, [sp, #0x20]        (scale=3, imm12=4 -> 0x20)
    # 0xb9002041: str w1, [x2, #0x20]        (scale=2, imm12=8 -> 0x20)
    # 0xd503201f: nop
    words = [
        0xD503201F,  # 0x1000: nop
        0x911325CE,  # 0x1004: add x14, x14, #0x4c9
        0x7113251F,  # 0x1008: cmp w8, #0x4c9
        0x3113251F,  # 0x100c: cmn w8, #0x4c9
        0x91400BE0,  # 0x1010: add x0, sp, #0x2, lsl #12
        0xF94013E0,  # 0x1014: ldr x0, [sp, #0x20]
        0xB9002041,  # 0x1018: str w1, [x2, #0x20]
    ]
    buf = struct.pack(f"<{len(words)}I", *words)

    hits_4c9 = arm64_imm.scan_buffer_arm64_immediates(
        buf,
        buf_start=0,
        buf_end=len(buf),
        base_address=0x1000,
        address_template="0x00001000",
        target=0x4C9,
    )
    by_off = {h.start_offset: h for h in hits_4c9}
    assert 0x1004 in by_off
    assert by_off[0x1004].instructions == ("add x14, x14, #0x4c9",)
    assert by_off[0x1004].register == "x14"
    assert 0x1008 in by_off
    assert by_off[0x1008].instructions == ("cmp w8, #0x4c9",)
    assert by_off[0x1008].register == "w8"
    assert 0x100C in by_off
    assert by_off[0x100C].instructions == ("cmn w8, #0x4c9",)

    # Negative query -0x4c9 matches cmn w8, #0x4c9
    hits_neg = arm64_imm.scan_buffer_arm64_immediates(
        buf,
        buf_start=0,
        buf_end=len(buf),
        base_address=0x1000,
        address_template="0x00001000",
        target=-0x4C9,
    )
    assert any(h.start_offset == 0x100C and h.instructions == ("cmn w8, #0x4c9",) for h in hits_neg)

    # Shifted lsl #12: 0x2000
    hits_2000 = arm64_imm.scan_buffer_arm64_immediates(
        buf,
        buf_start=0,
        buf_end=len(buf),
        base_address=0x1000,
        address_template="0x00001000",
        target=0x2000,
    )
    assert any(
        h.start_offset == 0x1010 and h.instructions == ("add x0, sp, #0x2, lsl #12",)
        for h in hits_2000
    )

    # Unsigned-offset LDR/STR: 0x20
    hits_20 = arm64_imm.scan_buffer_arm64_immediates(
        buf,
        buf_start=0,
        buf_end=len(buf),
        base_address=0x1000,
        address_template="0x00001000",
        target=0x20,
    )
    by_off_20 = {h.start_offset: h for h in hits_20}
    assert 0x1014 in by_off_20
    assert by_off_20[0x1014].instructions == ("ldr x0, [sp, #0x20]",)
    assert 0x1018 in by_off_20
    assert by_off_20[0x1018].instructions == ("str w1, [x2, #0x20]",)
