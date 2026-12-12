"""Opt-56: function horizon builder, apply_deobfuscation safe closure/rollback, radar mirror lookup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import ollvm_radar, search_index
from ghidra_mcp.patch_journal import get_patch_journal
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, writes
from ghidra_mcp.tools.writes import register_write_tools

# ---------------------------------------------------------------------------
# Generic Ghidra-like fakes
# ---------------------------------------------------------------------------


class _Addr:
    def __init__(self, offset: int) -> None:
        self.offset = int(offset)

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta))

    def subtract(self, delta: int) -> _Addr:
        return _Addr(self.offset - int(delta))

    def getNewAddress(self, offset: int) -> _Addr:
        return _Addr(offset)

    def compareTo(self, other: _Addr) -> int:
        return (self.offset > other.offset) - (self.offset < other.offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class _AddrSet:
    """Minimal AddressSet: inclusive integer ranges."""

    def __init__(self, ranges: list[tuple[int, int]] | None = None) -> None:
        self.ranges = sorted(ranges or [])

    @staticmethod
    def of(start: Any, end: Any) -> _AddrSet:
        return _AddrSet([(start.getOffset(), end.getOffset())])

    def _addrs(self) -> set[int]:
        out: set[int] = set()
        for s, e in self.ranges:
            out.update(range(s, e + 1))
        return out

    @staticmethod
    def _from_addrs(addrs: set[int]) -> _AddrSet:
        ranges: list[tuple[int, int]] = []
        for a in sorted(addrs):
            if ranges and ranges[-1][1] + 1 == a:
                ranges[-1] = (ranges[-1][0], a)
            else:
                ranges.append((a, a))
        return _AddrSet(ranges)

    def union(self, other: _AddrSet) -> _AddrSet:
        return self._from_addrs(self._addrs() | other._addrs())

    def subtract(self, other: _AddrSet) -> _AddrSet:
        return self._from_addrs(self._addrs() - other._addrs())

    def intersect(self, other: _AddrSet) -> _AddrSet:
        return self._from_addrs(self._addrs() & other._addrs())

    def contains(self, addr: Any) -> bool:
        off = addr.getOffset()
        return any(s <= off <= e for s, e in self.ranges)

    def isEmpty(self) -> bool:
        return not self.ranges

    def getMinAddress(self) -> _Addr:
        return _Addr(self.ranges[0][0])

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.ranges[-1][1])

    def getNumAddresses(self) -> int:
        return sum(e - s + 1 for s, e in self.ranges)

    def getAddressRanges(self) -> list[Any]:
        class _R:
            def __init__(self, s: int, e: int) -> None:
                self.s, self.e = s, e

            def getMinAddress(self) -> _Addr:
                return _Addr(self.s)

            def getMaxAddress(self) -> _Addr:
                return _Addr(self.e)

        return [_R(s, e) for s, e in self.ranges]


class _Flow:
    def __init__(self, *, call: bool = False, terminal: bool = False) -> None:
        self._call, self._terminal = call, terminal

    def isCall(self) -> bool:
        return self._call

    def isFlow(self) -> bool:
        return self._call

    def isTerminal(self) -> bool:
        return self._terminal


class _Ref:
    def __init__(self, to: int, call: bool) -> None:
        self._to, self._call = _Addr(to), call

    def getToAddress(self) -> _Addr:
        return self._to

    def getReferenceType(self) -> _Flow:
        return _Flow(call=self._call)


class _Insn:
    def __init__(self, addr: int, text: str, *, refs: list[_Ref] | None = None, size: int = 4) -> None:
        self.addr, self.text, self.refs, self.size = addr, text, refs or [], size

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getMinAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.addr + self.size - 1)

    def getMnemonicString(self) -> str:
        return self.text.split(None, 1)[0]

    def getFlowType(self) -> _Flow:
        mn = self.getMnemonicString().lower()
        return _Flow(call=mn in {"bl", "blr"}, terminal=mn == "ret")

    def getReferencesFrom(self) -> list[_Ref]:
        return self.refs

    def getFlows(self) -> list[_Addr]:
        return []

    def __str__(self) -> str:
        return self.text


class _Func:
    def __init__(self, entry: int, body: _AddrSet, name: str) -> None:
        self._entry, self.body, self._name = _Addr(entry), body, name
        self.set_body_calls = 0

    def getEntryPoint(self) -> _Addr:
        return self._entry

    def getBody(self) -> _AddrSet:
        return self.body

    def setBody(self, body: _AddrSet) -> None:
        self.set_body_calls += 1
        self.body = body

    def getName(self) -> str:
        return self._name


class _FM:
    def __init__(self, funcs: list[_Func]) -> None:
        self.funcs = funcs

    def getFunctions(self, start: _Addr, forward: bool) -> Any:
        assert forward
        return iter(sorted((f for f in self.funcs if f._entry.offset >= start.offset), key=lambda f: f._entry.offset))

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        for f in self.funcs:
            if f.body.contains(addr):
                return f
        return None

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return next((f for f in self.funcs if f._entry == addr), None)

    def getFunctionsOverlapping(self, aset: _AddrSet) -> list[_Func]:
        return [f for f in self.funcs if not f.body.intersect(aset).isEmpty()]


class _Block:
    def __init__(self, start: int, end: int, *, execute: bool = True) -> None:
        self.start, self.end, self.execute = start, end, execute

    def getEnd(self) -> _Addr:
        return _Addr(self.end)

    def isInitialized(self) -> bool:
        return True

    def isExecute(self) -> bool:
        return self.execute


class _Memory:
    def __init__(self, blocks: list[_Block]) -> None:
        self.blocks = blocks

    def getBlock(self, addr: _Addr) -> _Block | None:
        return next((b for b in self.blocks if b.start <= addr.offset <= b.end), None)


class _Sym:
    def __init__(self, addr: int, sym_type: str) -> None:
        self.addr, self.sym_type = addr, sym_type

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getSymbolType(self) -> str:
        return self.sym_type

    def isExternal(self) -> bool:
        return False


class _SymTab:
    def __init__(self, syms: list[_Sym]) -> None:
        self.syms = sorted(syms, key=lambda s: s.addr)

    def getPrimarySymbolIterator(self, start: _Addr, forward: bool) -> Any:
        return iter([s for s in self.syms if s.addr >= start.offset])

    def getPrimarySymbol(self, addr: _Addr) -> None:
        return None


class _Listing:
    def __init__(self, insns: list[_Insn]) -> None:
        self.insns: dict[int, _Insn] = {i.addr: i for i in insns}
        self.comments: dict[tuple[int, str], str | None] = {}
        self.cleared: list[tuple[int, int]] = []

    def _sorted(self) -> list[_Insn]:
        return [self.insns[a] for a in sorted(self.insns)]

    def getInstructions(self, where: Any, forward: bool) -> Any:
        assert forward
        if isinstance(where, _AddrSet):
            return iter([i for i in self._sorted() if where.contains(_Addr(i.addr))])
        return iter([i for i in self._sorted() if i.addr >= where.getOffset()])

    def getInstructionAt(self, addr: _Addr) -> _Insn | None:
        return self.insns.get(addr.getOffset())

    def getInstructionAfter(self, addr: _Addr) -> _Insn | None:
        return next((i for i in self._sorted() if i.addr > addr.getOffset()), None)

    def getDataAt(self, addr: _Addr) -> Any:
        return None

    def getComment(self, comment_type: Any, addr: _Addr) -> str | None:
        return self.comments.get((addr.getOffset(), str(comment_type)))

    def setComment(self, addr: _Addr, comment_type: Any, text: str | None) -> None:
        self.comments[(addr.getOffset(), str(comment_type))] = text

    def clearCodeUnits(self, start: _Addr, end: _Addr, clear_ctx: bool) -> None:
        self.cleared.append((start.getOffset(), end.getOffset()))
        for a in list(self.insns):
            if start.getOffset() <= a <= end.getOffset():
                del self.insns[a]


class _Lang:
    def __init__(self, proc: str) -> None:
        self.proc = proc

    def getProcessor(self) -> str:
        return self.proc


class _Ctx:
    def __init__(self) -> None:
        self.tmode: list[int] = []

    def getRegister(self, name: str) -> str | None:
        return name if name == "TMode" else None

    def setValue(self, reg: Any, start: _Addr, end: _Addr, value: Any) -> None:
        self.tmode.append(start.getOffset())


class _RefMgr:
    def __init__(self) -> None:
        self.refs: list[tuple[_Addr, _Addr, Any]] = []

    def getReferencesFrom(self, addr: _Addr) -> list[Any]:
        out = []
        for src, dst, rt in self.refs:
            if src == addr:
                ref = _Ref(dst.offset, False)
                ref.getReferenceType = lambda rt=rt: rt  # type: ignore[method-assign]
                ref.key = (src, dst, rt)  # type: ignore[attr-defined]
                out.append(ref)
        return out

    def addMemoryReference(self, src: _Addr, dst: _Addr, rt: Any, source: Any, op: int) -> None:
        self.refs.append((src, dst, rt))

    def delete(self, ref: Any) -> None:
        self.refs.remove(ref.key)


class _Program:
    def __init__(
        self,
        insns: list[_Insn],
        funcs: list[_Func],
        *,
        blocks: list[_Block] | None = None,
        syms: list[_Sym] | None = None,
        proc: str = "AARCH64",
        ptr_size: int = 8,
    ) -> None:
        self.listing = _Listing(insns)
        self.fm = _FM(funcs)
        self.memory = _Memory(blocks or [_Block(0x100000, 0x1FFFFF)])
        self.symtab = _SymTab(syms or [])
        self.lang = _Lang(proc)
        self.ptr_size = ptr_size
        self.ctx = _Ctx()
        self.ref_mgr = _RefMgr()
        self.events: list[str] = []
        self.undone = 0

    def getListing(self) -> _Listing:
        return self.listing

    def getFunctionManager(self) -> _FM:
        return self.fm

    def getMemory(self) -> _Memory:
        return self.memory

    def getSymbolTable(self) -> _SymTab:
        return self.symtab

    def getLanguage(self) -> _Lang:
        return self.lang

    def getDefaultPointerSize(self) -> int:
        return self.ptr_size

    def getProgramContext(self) -> _Ctx:
        return self.ctx

    def getReferenceManager(self) -> _RefMgr:
        return self.ref_mgr

    def getImageBase(self) -> _Addr:
        return _Addr(0x100000)

    def startTransaction(self, description: str) -> int:
        self.events.append("start")
        return 1

    def endTransaction(self, tx: int, commit: bool) -> None:
        self.events.append(f"end:{commit}")

    def canUndo(self) -> bool:
        return True

    def getUndoName(self) -> str:
        return "Apply deobfuscation"

    def undo(self) -> None:
        self.undone += 1
        self.events.append("undo")


class _API:
    def __init__(self, program: _Program, *, disasm_runs: dict[int, list[_Insn]] | None = None) -> None:
        self.program = program
        self.disasm_runs = disasm_runs or {}
        self.disassembled: list[int] = []

    def getCurrentProgram(self) -> _Program:
        return self.program

    def toAddr(self, value: Any) -> _Addr | None:
        text = str(value).strip()
        if ":" in text:
            text = text.rsplit(":", 1)[-1]
        try:
            return _Addr(int(text, 16))
        except ValueError:
            return None

    def getFunctionAt(self, addr: _Addr) -> _Func | None:
        return self.program.fm.getFunctionAt(addr)

    def disassemble(self, addr: _Addr) -> bool:
        self.disassembled.append(addr.getOffset())
        run = self.disasm_runs.get(addr.getOffset())
        if not run:
            return False
        for insn in run:
            self.program.listing.insns[insn.addr] = insn
        return True


class _WS:
    def __init__(self, api: _API, tmp_path: Path) -> None:
        self.api = api
        self.project_location = tmp_path
        self.save_calls = 0
        self.fail_save = False

    def get(self, program_id: str) -> _API:
        return self.api

    def save(self, program_id: str, **kwargs: Any) -> None:
        self.api.program.events.append("save")
        if self.fail_save:
            raise RuntimeError("disk full")
        self.save_calls += 1


@pytest.fixture(autouse=True)
def _fake_address_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(writes, "_address_set", _AddrSet.of)


def _tools(program: _Program, tmp_path: Path, **api_kw: Any) -> tuple[Any, Any, _API, _WS]:
    api = _API(program, **api_kw)
    ws = _WS(api, tmp_path)
    reg = ToolRegistry()
    register_write_tools(reg, ws)  # type: ignore[arg-type]
    return reg.get("apply_deobfuscation").handler, reg.get("revert_patch").handler, api, ws


# ---------------------------------------------------------------------------
# 1. Function horizon builder
# ---------------------------------------------------------------------------

_A = 0x101000
_B = 0x101100
_CALLEE = 0x105000


def _horizon_program(*, with_next_function: bool = True, syms: list[_Sym] | None = None) -> tuple[_Program, _Func]:
    insns = [
        _Insn(_A, "mov w8, #0x1"),
        _Insn(_A + 4, "cmp w8, #0x2"),
        _Insn(_A + 8, "csel w8, w9, w10, eq"),
        _Insn(_A + 12, "add x8, x8, x9"),
        _Insn(_A + 16, "br x8"),
    ]
    addr = _A + 20
    while addr < _B:
        if addr == _A + 0x80:
            insns.append(_Insn(addr, f"bl 0x{_CALLEE:x}", refs=[_Ref(_CALLEE, True)]))
        else:
            insns.append(_Insn(addr, "add x0, x0, #0x1"))
        addr += 4
    insns += [_Insn(_B + i * 4, "nop") for i in range(8)]
    fa = _Func(_A, _AddrSet([(_A, _A + 19)]), "FUN_obf")  # Ghidra truncated the body at br x8
    funcs = [fa]
    if with_next_function:
        funcs.append(_Func(_B, _AddrSet([(_B, _B + 31)]), "FUN_next"))
    return _Program(insns, funcs, syms=syms), fa


def test_horizon_expands_past_br_truncated_body_to_next_function() -> None:
    prog, fa = _horizon_program()
    hz = analysis._collect_function_horizon_instructions(prog, fa)
    assert hz["horizon_expanded"] is True
    assert hz["body_instruction_count"] == 5
    assert hz["horizon_instruction_count"] == (_B - _A) // 4
    assert hz["horizon_end"] == f"0x{_B - 1:x}"
    assert hz["horizon_boundary"] == "next_function"
    addrs = [i.addr for i in hz["instructions"]]
    assert addrs == sorted(addrs) and max(addrs) < _B

    skel = analysis._build_degraded_skeleton(prog, fa)
    assert skel["horizon_expanded"] is True
    assert skel["body_instruction_count"] == 5
    assert skel["horizon_instruction_count"] == (_B - _A) // 4
    assert skel["instruction_count"] == (_B - _A) // 4
    assert {c["target"] for c in skel["calls"]} == {f"0x{_CALLEE:x}"}
    assert skel["ollvm_signal"]["indirect_branch_count"] == 1


def test_horizon_respects_max_span_bytes() -> None:
    prog, fa = _horizon_program()
    hz = analysis._collect_function_horizon_instructions(prog, fa, max_span_bytes=0x40)
    assert hz["horizon_end"] == f"0x{_A + 0x3F:x}"
    assert hz["horizon_boundary"] == "max_span_bytes"
    assert hz["horizon_instruction_count"] == 0x40 // 4
    hz_small = analysis._collect_function_horizon_instructions(prog, fa, max_instructions=8)
    assert hz_small["horizon_instruction_count"] == 8
    assert hz_small["scan_truncated"] is True


def test_horizon_uses_function_symbol_boundary_and_memory_block_end() -> None:
    prog, fa = _horizon_program(with_next_function=False, syms=[_Sym(_A + 0x40, "Label"), _Sym(_A + 0x60, "Function")])
    hz = analysis._collect_function_horizon_instructions(prog, fa)
    assert hz["horizon_boundary"] == "next_function_symbol"
    assert hz["horizon_end"] == f"0x{_A + 0x5F:x}"
    assert hz["horizon_instruction_count"] == 0x60 // 4

    prog2, fa2 = _horizon_program(with_next_function=False)
    prog2.memory = _Memory([_Block(_A, _A + 0x2F)])
    hz2 = analysis._collect_function_horizon_instructions(prog2, fa2)
    assert hz2["horizon_boundary"] == "memory_block_end"
    assert hz2["horizon_instruction_count"] == 0x30 // 4


def test_horizon_stops_at_code_owned_by_another_function() -> None:
    prog, fa = _horizon_program(with_next_function=False)
    # A function whose entry lies elsewhere but owns a chunk inside A's horizon.
    prog.fm.funcs.append(_Func(0x180000, _AddrSet([(0x180000, 0x18000F), (_A + 0x20, _A + 0x2F)]), "FUN_other"))
    hz = analysis._collect_function_horizon_instructions(prog, fa)
    assert hz["horizon_expanded"] is True
    assert max(i.addr for i in hz["instructions"]) == _A + 0x1C


def test_horizon_not_expanded_for_complete_body() -> None:
    insns = [_Insn(_A + i * 4, "add x0, x0, #0x1") for i in range(7)] + [_Insn(_A + 28, "ret")]
    fa = _Func(_A, _AddrSet([(_A, _A + 31)]), "FUN_plain")
    prog = _Program(insns, [fa, _Func(_A + 32, _AddrSet([(_A + 32, _A + 63)]), "FUN_b")])
    hz = analysis._collect_function_horizon_instructions(prog, fa)
    assert hz["horizon_expanded"] is False
    assert hz["body_instruction_count"] == hz["horizon_instruction_count"] == 8
    skel = analysis._build_degraded_skeleton(prog, fa)
    assert skel["horizon_expanded"] is False and "horizon_end" not in skel


# ---------------------------------------------------------------------------
# 2. apply_deobfuscation
# ---------------------------------------------------------------------------

_BR = 0x101010
_PLAIN = 0x101020


def _deobf_program(**kw: Any) -> _Program:
    insns = [
        _Insn(0x101000, "mov w8, #0x1"),
        _Insn(_BR, "br x8"),
        _Insn(_PLAIN, "add x0, x0, #0x1"),
        _Insn(0x101030, "b 0x101040"),
        _Insn(0x101040, "ret"),
        _Insn(0x101060, "ret"),
    ]
    fa = _Func(0x101000, _AddrSet([(0x101000, 0x10104F)]), "FUN_cff")
    return _Program(insns, [fa], **kw)


def test_logical_edges_are_annotated_not_written_as_physical_refs(tmp_path: Path) -> None:
    prog = _deobf_program()
    apply_deobf, revert, _api, _ws = _tools(prog, tmp_path)
    pid = "opt56_logical"
    edges = [
        {"src": f"0x{_BR:x}", "dst": "0x101040"},  # verified physical (br x8)
        {"src": f"0x{_PLAIN:x}", "dst": "0x101060"},  # source is not an indirect branch -> logical
        {"src": "0x101030", "dst": "0x101060", "state_value": "0x1234"},  # declared logical
        {"src": "0x101040", "dst": None, "status": "unknown"},  # unresolved -> skipped
    ]
    preview = apply_deobf(program_id=pid, edges=edges, dry_run=True)
    assert [r["from_addr"] for r in preview["planned_refs"]] == [str(_Addr(_BR))]
    assert len(preview["planned_logical_edges"]) == 2
    assert preview["verified_physical_refs"] == 1 and preview["skipped_unresolved_edges"] == 1
    assert prog.ref_mgr.refs == []

    res = apply_deobf(program_id=pid, edges=edges)
    assert res["applied_refs"] == 1 and res["logical_edges"] == 2
    assert [(s.offset, d.offset) for s, d, _ in prog.ref_mgr.refs] == [(_BR, 0x101040)]
    assert res["logical_notes_written"] == 2
    note = prog.listing.comments[(_PLAIN, "EOL")]
    assert note is not None and note.startswith("[deobf] logical CFG edge -> ")

    rev = revert(program_id=pid, op_id=res["op_id"])
    assert rev["reverted_refs"] == 1 and rev["reverted_notes"] == 2
    assert prog.ref_mgr.refs == []
    assert prog.listing.comments[(_PLAIN, "EOL")] is None


def test_logical_note_revert_preserves_existing_user_comment(tmp_path: Path) -> None:
    prog = _deobf_program()
    prog.listing.comments[(_PLAIN, "EOL")] = "user analysis"
    apply_deobf, revert, _api, _ws = _tools(prog, tmp_path)
    res = apply_deobf(program_id="opt56_note", edges=[{"src": f"0x{_PLAIN:x}", "dst": "0x101060", "kind": "logical"}])
    assert res["applied_refs"] == 0
    assert prog.listing.comments[(_PLAIN, "EOL")].split("\n")[0] == "user analysis"
    revert(program_id="opt56_note", op_id=res["op_id"])
    assert prog.listing.comments[(_PLAIN, "EOL")] == "user analysis"


def test_thumb_odd_addresses_are_normalized_before_refs_and_disassembly(tmp_path: Path) -> None:
    prog = _Program(
        [_Insn(0x101010, "bx r3", size=2)],
        [_Func(0x101000, _AddrSet([(0x101000, 0x10101F)]), "FUN_t")],
        proc="ARM",
        ptr_size=4,
    )
    run = [_Insn(0x101040, "movs r0, #0x1", size=2), _Insn(0x101042, "bx lr", size=2)]
    apply_deobf, _revert, api, _ws = _tools(prog, tmp_path, disasm_runs={0x101040: run})
    res = apply_deobf(
        program_id="opt56_thumb",
        indirect_branches=[{"br_addr": "0x101011", "resolved_targets": ["0x101041"]}],
    )
    assert res["thumb_normalized"] == 2
    assert [(s.offset, d.offset) for s, d, _ in prog.ref_mgr.refs] == [(0x101010, 0x101040)]
    assert api.disassembled == [0x101040]
    assert prog.ctx.tmode == [0x101040]
    assert res["disassembled_targets"] == [str(_Addr(0x101040))]


def test_disassemble_targets_records_range_and_revert_clears_it(tmp_path: Path) -> None:
    prog = _deobf_program()
    run = [_Insn(0x101080, "mov x0, #0x1"), _Insn(0x101084, "ret")]
    apply_deobf, revert, api, _ws = _tools(prog, tmp_path, disasm_runs={0x101080: run})
    res = apply_deobf(program_id="opt56_disasm", indirect_branches=[{"br_addr": f"0x{_BR:x}", "resolved_targets": ["0x101080"]}])
    assert res["disassembled_targets"] == [str(_Addr(0x101080))]
    assert 0x101084 in prog.listing.insns
    rev = revert(program_id="opt56_disasm", op_id=res["op_id"])
    assert rev["cleared_disassembly"] == 1
    assert (0x101080, 0x101087) in prog.listing.cleared
    assert 0x101080 not in prog.listing.insns

    prog2 = _deobf_program()
    apply2, _r, api2, _w = _tools(prog2, tmp_path / "off", disasm_runs={0x101080: run})
    res2 = apply2(
        program_id="opt56_disasm_off",
        indirect_branches=[{"br_addr": f"0x{_BR:x}", "resolved_targets": ["0x101080"]}],
        disassemble_targets=False,
    )
    assert api2.disassembled == [] and res2["disassembled_targets"] == []


def test_expand_body_is_opt_in_and_skips_other_function_owned_blocks(tmp_path: Path) -> None:
    def _prog() -> tuple[_Program, _Func, _Func]:
        insns = [
            _Insn(0x101000, "mov w8, #0x1"),
            _Insn(_BR, "br x8"),
            _Insn(0x101080, "add x0, x0, #0x1"),
            _Insn(0x101084, "add x0, x0, #0x2"),
            _Insn(0x101088, "ret"),
            _Insn(0x10108C, "nop"),
            _Insn(0x101100, "ret"),
        ]
        fa = _Func(0x101000, _AddrSet([(0x101000, 0x101013)]), "FUN_cff")
        fb = _Func(0x101100, _AddrSet([(0x101100, 0x10113F)]), "FUN_b")
        return _Program(insns, [fa, fb]), fa, fb

    ib = [{"br_addr": f"0x{_BR:x}", "resolved_targets": ["0x101080", "0x101100"]}]
    prog, fa, fb = _prog()
    apply_deobf, revert, _api, _ws = _tools(prog, tmp_path / "a")
    res = apply_deobf(program_id="opt56_body_default", indirect_branches=ib)
    assert res["body_expansions"] == [] and fa.set_body_calls == 0

    prog, fa, fb = _prog()
    apply_deobf, revert, _api, _ws = _tools(prog, tmp_path / "b")
    res = apply_deobf(program_id="opt56_body", indirect_branches=ib, expand_body=True)
    assert res["applied_refs"] == 2
    assert fa.body.contains(_Addr(0x101080)) and fa.body.contains(_Addr(0x10108B))
    assert not fa.body.contains(_Addr(0x10108C))  # stops after the terminating ret
    assert not fa.body.contains(_Addr(0x101100))
    assert fb.body.ranges == [(0x101100, 0x10113F)]
    skipped = {s["target"]: s["reason"] for s in res["body_expansion_skipped"]}
    assert skipped == {str(_Addr(0x101100)): "owned_by_other_function"}

    rev = revert(program_id="opt56_body", op_id=res["op_id"])
    assert rev["restored_bodies"] == 1 and rev["reverted_refs"] == 2
    assert fa.body.ranges == [(0x101000, 0x101013)]


def test_rollback_log_is_recorded_only_after_commit(tmp_path: Path) -> None:
    prog = _deobf_program()
    apply_deobf, _revert, _api, ws = _tools(prog, tmp_path)
    journal = get_patch_journal(ws)
    seen_events: list[list[str]] = []
    original = journal.record_operation

    def _spy(*args: Any, **kwargs: Any) -> Any:
        seen_events.append(list(prog.events))
        return original(*args, **kwargs)

    journal.record_operation = _spy  # type: ignore[method-assign]
    try:
        res = apply_deobf(program_id="opt56_atomic_ok", edges=[{"src": f"0x{_BR:x}", "dst": "0x101040"}])
    finally:
        del journal.record_operation
    assert seen_events and seen_events[0] == ["start", "end:True"]
    assert prog.events[:3] == ["start", "end:True", "save"]
    op = journal.get_operation("opt56_atomic_ok", res["op_id"])
    assert op is not None and op["added_refs"][0]["ref_type"] == "COMPUTED_JUMP"
    assert op["generation_after"] == res["generation"]


def test_journal_failure_undoes_transaction_and_save_failure_retires_log(tmp_path: Path) -> None:
    prog = _deobf_program()
    apply_deobf, _revert, _api, ws = _tools(prog, tmp_path)
    journal = get_patch_journal(ws)
    pid = "opt56_atomic_fail"
    gen0 = search_index.get_program_generation(pid)

    def _boom(*_a: Any, **_k: Any) -> Any:
        raise OSError("journal unwritable")

    journal.record_operation = _boom  # type: ignore[method-assign]
    try:
        with pytest.raises(OSError):
            apply_deobf(program_id=pid, edges=[{"src": f"0x{_BR:x}", "dst": "0x101040"}])
    finally:
        del journal.record_operation
    assert prog.undone == 1 and ws.save_calls == 0
    assert search_index.get_program_generation(pid) == gen0
    assert journal.list_operations(pid) == []

    ws.fail_save = True
    with pytest.raises(RuntimeError):
        apply_deobf(program_id=pid, edges=[{"src": f"0x{_BR:x}", "dst": "0x101040"}])
    assert prog.undone == 2
    ops = journal.list_operations(pid)
    assert len(ops) == 1 and ops[0]["reverted"] is True
    assert search_index.get_program_generation(pid) == gen0


# ---------------------------------------------------------------------------
# 3. ollvm_radar workspace mirror lookup
# ---------------------------------------------------------------------------


class _RealShapedWorkspace:
    """Mirrors ProgramWorkspace's real signatures."""

    def __init__(self, existing: Any = None, built: Any = None) -> None:
        self.existing, self.built = existing, built
        self.build_calls: list[tuple[Any, ...]] = []

    def get_existing_memory_mirror(self, program_id: str) -> Any:
        return self.existing

    def get_memory_mirror(self, program_id: str, api: Any, blocks: list[Any], unsigned_bytes_fn: Any) -> Any:
        self.build_calls.append((program_id, api, tuple(blocks), unsigned_bytes_fn))
        return self.built


class _LegacyWorkspace:
    def get_memory_mirror(self, program_id: str) -> Any:
        return "legacy-mirror"


class _BlockMeta:
    def isInitialized(self) -> bool:
        return True

    def getSize(self) -> int:
        return 16


class _MemProg:
    def getMemory(self) -> Any:
        class _M:
            def getBlocks(self) -> list[_BlockMeta]:
                return [_BlockMeta()]

        return _M()


def test_resolve_workspace_mirror_uses_real_workspace_signatures() -> None:
    ws = _RealShapedWorkspace(existing="existing-mirror", built="built-mirror")
    assert ollvm_radar.resolve_workspace_mirror(ws, "p") == "existing-mirror"

    ws_cold = _RealShapedWorkspace(existing=None, built="built-mirror")
    # No silent TypeError: the 4-arg builder is never called with only program_id.
    assert ollvm_radar.resolve_workspace_mirror(ws_cold, "p") is None
    assert ws_cold.build_calls == []
    built = ollvm_radar.resolve_workspace_mirror(
        ws_cold, "p", api="api", program=_MemProg(), unsigned_bytes_fn=len, allow_build=True
    )
    assert built == "built-mirror" and len(ws_cold.build_calls) == 1

    assert ollvm_radar.resolve_workspace_mirror(_LegacyWorkspace(), "p") == "legacy-mirror"
    assert ollvm_radar.resolve_workspace_mirror(object(), "p") is None
    assert ollvm_radar.resolve_workspace_mirror(None, "p") is None

    class _Raises:
        def get_existing_memory_mirror(self, program_id: str) -> Any:
            raise RuntimeError("session closed")

    assert ollvm_radar.resolve_workspace_mirror(_Raises(), "p") is None


def test_radar_arch_for_program() -> None:
    assert ollvm_radar.radar_arch_for_program(_Program([], [], proc="AARCH64")) == "arm64"
    assert ollvm_radar.radar_arch_for_program(_Program([], [], proc="ARM", ptr_size=4)) == "arm32"
    assert ollvm_radar.radar_arch_for_program(object()) == "auto"


def test_radar_finding_uses_existing_mirror_and_horizon_end(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def _fake_scan(source: Any, intervals: Any, **kw: Any) -> list[str]:
        seen["source"], seen["intervals"], seen["arch"] = source, list(intervals), kw.get("arch")
        return ["finding"]

    monkeypatch.setattr(ollvm_radar, "scan_arm64_ollvm_functions", _fake_scan)
    prog, fa = _horizon_program()
    ws = _RealShapedWorkspace(existing="mirror")
    out = analysis._radar_finding_for(ws, "p", fa, "FUN_obf", horizon_end=_B - 1, program=prog)
    assert out == "finding"
    assert seen["source"] == "mirror"
    assert seen["intervals"] == [(_A, _B, "FUN_obf")]
    assert seen["arch"] == "arm64"
