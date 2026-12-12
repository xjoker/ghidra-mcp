"""Opt-57: Read-only per-case / hot-path micro-decompiler and analysis.py integration."""

from __future__ import annotations

from typing import Any

import pytest

from ghidra_mcp.micro_decompile import micro_decompile_slice
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis
from ghidra_mcp.tools.navigation import ToolInputError

# ---------------------------------------------------------------------------
# Generic synthetic Ghidra-like fakes (strictly read-only assertions)
# ---------------------------------------------------------------------------

_ENTRY = 0x100000
_STR_VA = 0x201040
_GLOBAL_VA = 0x202080
_CALLEE_HASH = 0x108000
_CALLEE_LOG = 0x108100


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
        return f"{self.offset:08x}"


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
    def __init__(self, addr: int, text: str, *, size: int = 4) -> None:
        self.addr = addr
        self.text = text
        self.size = size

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
        return []

    def __str__(self) -> str:
        return self.text


class _StringData:
    def __init__(self, value: str) -> None:
        self._value = value

    def hasStringValue(self) -> bool:
        return True

    def getValue(self) -> str:
        return self._value


class _Sym:
    def __init__(self, addr: int, name: str, sym_type: str = "Label") -> None:
        self.addr, self.name, self.sym_type = addr, name, sym_type

    def getAddress(self) -> _Addr:
        return _Addr(self.addr)

    def getName(self) -> str:
        return self.name

    def getSymbolType(self) -> str:
        return self.sym_type

    def isExternal(self) -> bool:
        return False


class _Func:
    def __init__(self, entry: int, body: _AddrSet, name: str) -> None:
        self._entry, self.body, self._name = _Addr(entry), body, name
        self.mutations = 0

    def getEntryPoint(self) -> _Addr:
        return self._entry

    def getBody(self) -> _AddrSet:
        return self.body

    def setBody(self, body: _AddrSet) -> None:
        self.mutations += 1
        raise AssertionError("micro-decompile must never mutate function body")

    def getName(self) -> str:
        return self._name


class _Listing:
    def __init__(self, insns: list[_Insn], strings: dict[int, str] | None = None) -> None:
        self.insns = sorted(insns, key=lambda i: i.addr)
        self.strings = strings or {}

    def getInstructions(self, where: Any, forward: bool) -> Any:
        assert forward
        if isinstance(where, _AddrSet):
            return iter([i for i in self.insns if where.contains(_Addr(i.addr))])
        return iter([i for i in self.insns if i.addr >= where.getOffset()])

    def getDataAt(self, addr: _Addr) -> Any:
        val = self.strings.get(addr.getOffset())
        return _StringData(val) if val is not None else None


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
    def __init__(self, syms: list[_Sym]) -> None:
        self.syms = {s.addr: s for s in syms}

    def getPrimarySymbolIterator(self, start: _Addr, forward: bool) -> Any:
        return iter([s for a, s in sorted(self.syms.items()) if a >= start.offset])

    def getPrimarySymbol(self, addr: _Addr) -> _Sym | None:
        return self.syms.get(addr.getOffset())


class _Block:
    def __init__(self, start: int, end: int) -> None:
        self.start, self.end = start, end

    def getEnd(self) -> _Addr:
        return _Addr(self.end)


class _Memory:
    def __init__(self, blocks: list[_Block]) -> None:
        self.blocks = blocks

    def getBlock(self, addr: _Addr) -> _Block | None:
        return next((b for b in self.blocks if b.start <= addr.offset <= b.end), None)


class _Lang:
    def getProcessor(self) -> str:
        return "AARCH64"


class _Program:
    def __init__(
        self,
        insns: list[_Insn],
        funcs: list[_Func],
        *,
        strings: dict[int, str] | None = None,
        syms: list[_Sym] | None = None,
    ) -> None:
        self.listing = _Listing(insns, strings=strings)
        self.fm = _FM(funcs)
        self.symtab = _SymTab(syms or [])
        self.memory = _Memory([_Block(0x100000, 0x1FFFFF)])
        self.lang = _Lang()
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

    def startTransaction(self, description: str) -> int:
        self.tx_started += 1
        raise AssertionError("micro-decompile must never start a ProgramDB transaction")


class _API:
    def __init__(self, program: _Program) -> None:
        self.program = program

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

    def getFunctionContaining(self, addr: _Addr) -> _Func | None:
        return self.program.fm.getFunctionContaining(addr)


class _WS:
    def __init__(self, api: _API) -> None:
        self.api = api
        self.objc_calls = 0
        self.save_calls = 0

    def get(self, program_id: str) -> _API:
        return self.api

    def resolve_objc_messages(self, *args: Any, **kwargs: Any) -> bool:
        self.objc_calls += 1
        raise AssertionError("micro-decompile must never invoke resolve_objc_messages")

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.save_calls += 1
        raise AssertionError("micro-decompile must never save ProgramDB")


# ---------------------------------------------------------------------------
# Synthetic 500-instruction OLLVM-flattened ARM64 function builder
# ---------------------------------------------------------------------------


def _build_500_insn_ollvm_function() -> tuple[list[_Insn], dict[str, int]]:
    """Build a 500-instruction OLLVM-flattened ARM64 function with:
    - an entry + indirect dispatcher block (br x8),
    - 3 real case blocks (case_a, case_b, case_exit),
    - ~60 dead/bogus OLLVM state blocks filling up to 500 instructions total.
    """
    insns: list[_Insn] = []
    pc = _ENTRY

    def emit(text: str) -> int:
        nonlocal pc
        a = pc
        insns.append(_Insn(a, text))
        pc += 4
        return a

    # Dispatcher block (at _ENTRY): pure OLLVM state-variable routing
    dispatcher = emit("movz w8, #0x1337")
    emit("cmp w8, #0x1337")
    emit("csel w8, w9, w10, eq")
    emit("br x8")

    # 20 dead bogus OLLVM blocks before case_a
    dead_first = pc
    for idx in range(20):
        emit(f"movz w11, #{0xdead + idx:#x}")
        emit("eor w11, w11, #0x55")
        emit("str w11, [sp, #0x70]")
        emit(f"b 0x{dispatcher:x}")

    # Real Case A: adrp+add string, movz+movk 64-bit constant, stack store, call, conditional branch
    case_a = emit("sub sp, sp, #0x40")
    emit("str x0, [sp, #0x20]")
    emit("adrp x0, 0x201000")
    emit("add x0, x0, #0x40")
    emit("movz x1, #0x79b9")
    emit("movk x1, #0x9e37, lsl #16")
    emit("movk x1, #0x1122, lsl #32")
    emit(f"bl 0x{_CALLEE_HASH:x}")
    emit("cmp x0, #0x0")
    case_b_placeholder_idx = len(insns)
    emit("b.ne 0x0")  # patched below to case_b
    emit(f"b 0x{dispatcher:x}")

    # 20 dead bogus OLLVM blocks between case_a and case_b
    for idx in range(20):
        emit(f"movz w12, #{0xbeef + idx:#x}")
        emit("add w12, w12, #0x3")
        emit("str w12, [sp, #0x78]")
        emit(f"b 0x{dispatcher:x}")

    # Real Case B: adrp+ldr global, stack load, call log, branch to case_exit
    case_b = emit("adrp x9, 0x202000")
    emit("ldr x1, [x9, #0x80]")
    emit("ldr x0, [sp, #0x20]")
    emit(f"bl 0x{_CALLEE_LOG:x}")
    case_exit_placeholder_idx = len(insns)
    emit("b 0x0")  # patched below to case_exit

    # Real Case Exit: stack restore and return
    case_exit = emit("add sp, sp, #0x40")
    emit("ret")

    # Patch forward branch targets
    insns[case_b_placeholder_idx] = _Insn(insns[case_b_placeholder_idx].addr, f"b.ne 0x{case_b:x}")
    insns[case_exit_placeholder_idx] = _Insn(insns[case_exit_placeholder_idx].addr, f"b 0x{case_exit:x}")

    # Pad remaining dead OLLVM blocks up to exactly 500 instructions
    dead_tail = pc
    while len(insns) < 500:
        rem = 500 - len(insns)
        if rem >= 4:
            emit("movz w13, #0x4242")
            emit("orr w13, w13, #0x7")
            emit("str w13, [sp, #0x80]")
            emit(f"b 0x{dispatcher:x}")
        else:
            emit("nop")

    assert len(insns) == 500
    return insns, {
        "dispatcher": dispatcher,
        "dead_first": dead_first,
        "case_a": case_a,
        "case_b": case_b,
        "case_exit": case_exit,
        "dead_tail": dead_tail,
    }


# ---------------------------------------------------------------------------
# 1. Pure micro_decompile_slice unit tests
# ---------------------------------------------------------------------------


def test_micro_decompile_slice_by_slice_addresses_on_500_insn_ollvm() -> None:
    insns, marks = _build_500_insn_ollvm_function()
    syms = {
        _CALLEE_HASH: "helper_hash",
        _CALLEE_LOG: "helper_log",
        _GLOBAL_VA: "g_state_table",
    }
    strs = {_STR_VA: "token_prefix"}

    res = micro_decompile_slice(
        insns,
        entry_va=_ENTRY,
        slice_addrs=[marks["case_a"], marks["case_b"], marks["case_exit"]],
        arch="arm64",
        symbol_resolver=syms.get,
        string_resolver=strs.get,
    )

    assert res["ok"] is True
    assert res["mode"] == "micro_slice"
    assert res["evidence_level"] == "partial_slice"
    assert res["blocks_included"] == 3
    assert res["blocks_excluded"] > 50
    assert res["truncated"] is False

    code = res["pseudocode"]
    # Selected blocks present; dead blocks & dispatcher excluded
    assert f"block_0x{marks['case_a']:x}:" in code
    assert f"block_0x{marks['case_b']:x}:" in code
    assert f"block_0x{marks['case_exit']:x}:" in code
    assert f"block_0x{marks['dead_first']:x}:" not in code
    assert f"block_0x{marks['dead_tail']:x}:" not in code
    assert "0xdead" not in code
    assert "0xbeef" not in code

    # adrp+add folded with string comment, adrp+ldr folded with symbol
    assert '"token_prefix"' in code
    assert f"0x{_STR_VA:x}" in code
    assert "g_state_table" in code

    # movz+movk folded into single 64-bit constant
    assert "0x11229e3779b9" in code
    assert any(c["value"] == "0x11229e3779b9" for c in res["constants"])

    # Stack frame simplified
    assert "local_0x20 = x0;" in code
    assert "x0 = local_0x20;" in code

    # Calls and conditional branch lifted
    assert "x0 = helper_hash(x0, x1);" in code
    assert "x0 = helper_log(x0, x1);" in code
    assert f"if (x0 != 0x0) goto block_0x{marks['case_b']:x};" in code
    assert "return x0;" in code

    # Metadata lists populated
    assert {c["name"] for c in res["calls"]} == {"helper_hash", "helper_log"}
    assert res["strings"] == [{"address": f"0x{_STR_VA:x}", "value": "token_prefix"}]


def test_micro_decompile_slice_by_hot_path_pcs_elides_dispatcher() -> None:
    insns, marks = _build_500_insn_ollvm_function()
    # Simulate emulate(action='trace') hitting dispatcher -> case_a -> case_b -> case_exit
    # plus a callee PC outside the function that must be counted, not crashed on.
    hot_pcs = [
        marks["dispatcher"],
        marks["dispatcher"] + 4,
        marks["dispatcher"] + 8,
        marks["dispatcher"] + 12,
        marks["case_a"],
        marks["case_a"] + 4,
        _CALLEE_HASH,  # outside function
        marks["case_b"],
        marks["case_exit"],
    ]

    res = micro_decompile_slice(
        insns,
        entry_va=_ENTRY,
        hot_path_pcs=hot_pcs,
        arch="arm64",
        symbol_resolver={_CALLEE_HASH: "helper_hash", _CALLEE_LOG: "helper_log"}.get,
        string_resolver={_STR_VA: "token_prefix"}.get,
    )

    assert res["ok"] is True
    assert res["evidence_level"] == "partial_slice"
    assert res["selection"] == "hot_path"
    assert res["dispatcher_blocks_elided"] == 1
    assert res["blocks_included"] == 3
    assert res["hot_path_pcs_outside_function"] == 1
    assert f"block_0x{marks['dispatcher']:x}:" not in res["pseudocode"]
    assert f"block_0x{marks['case_a']:x}:" in res["pseudocode"]
    assert f"block_0x{marks['case_b']:x}:" in res["pseudocode"]
    assert f"block_0x{marks['case_exit']:x}:" in res["pseudocode"]


def test_micro_decompile_slice_range_follows_direct_edges_and_bounds_max_lines() -> None:
    insns, marks = _build_500_insn_ollvm_function()
    # Range covering case_b..case_exit follows direct b case_exit
    res = micro_decompile_slice(
        insns,
        entry_va=_ENTRY,
        slice_addrs=[[marks["case_b"], marks["case_exit"] + 4]],
        arch="arm64",
    )
    assert res["blocks_included"] == 2
    assert f"block_0x{marks['case_b']:x}:" in res["pseudocode"]
    assert f"block_0x{marks['case_exit']:x}:" in res["pseudocode"]

    # Strict max_lines cap
    capped = micro_decompile_slice(
        insns,
        entry_va=_ENTRY,
        slice_addrs=[marks["case_a"], marks["case_b"], marks["case_exit"]],
        max_lines=10,
    )
    assert capped["truncated"] is True
    assert len(capped["pseudocode"].splitlines()) <= 10


# ---------------------------------------------------------------------------
# 2. analysis.py integration tests (read-only, horizon, degraded hint)
# ---------------------------------------------------------------------------


def _register_decompile(program: _Program) -> tuple[Any, _WS, ToolRegistry]:
    api = _API(program)
    ws = _WS(api)
    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    return reg.get("decompile_function").handler, ws, reg


def test_analysis_decompile_micro_slice_read_only_over_horizon(monkeypatch: pytest.MonkeyPatch) -> None:
    insns, marks = _build_500_insn_ollvm_function()
    # Ghidra truncated body at dispatcher br x8 (only 16 bytes!), so cases live in the horizon.
    fn = _Func(_ENTRY, _AddrSet(_ENTRY, _ENTRY + 15), "FUN_ollvm_big")
    callee_hash = _Func(_CALLEE_HASH, _AddrSet(_CALLEE_HASH, _CALLEE_HASH + 15), "helper_hash")
    callee_log = _Func(_CALLEE_LOG, _AddrSet(_CALLEE_LOG, _CALLEE_LOG + 15), "helper_log")
    prog = _Program(
        insns,
        [fn, callee_hash, callee_log],
        strings={_STR_VA: "token_prefix"},
        syms=[_Sym(_GLOBAL_VA, "g_state_table")],
    )
    decompile_fn, ws, _reg = _register_decompile(prog)

    # Full Ghidra decompiler must NEVER be opened in micro-slice mode
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("full Ghidra decompiler must be skipped for micro_slice")

    monkeypatch.setattr(analysis, "_new_decompiler", _boom)

    # Write-lock predicate must be False for micro-slice
    assert decompile_fn._requires_write_lock(
        {"program_id": "p1", "address": f"0x{_ENTRY:x}", "slice_addresses": [f"0x{marks['case_a']:x}"]}
    ) is False

    res = decompile_fn(
        program_id="p1",
        address=f"0x{_ENTRY:x}",
        slice_addresses=[f"0x{marks['case_a']:x}", f"0x{marks['case_b']:x}", f"0x{marks['case_exit']:x}"],
    )

    assert res["ok"] is True
    assert res["mode"] == "micro_slice"
    assert res["evidence_level"] == "partial_slice"
    assert res["decompile_status"] == "micro_slice"
    assert res["horizon_expanded"] is True
    assert res["horizon_instruction_count"] == 500
    assert res["blocks_included"] == 3
    assert '"token_prefix"' in res["c"]
    assert "helper_hash(x0, x1)" in res["c"]
    assert "g_state_table" in res["c"]
    assert "0x11229e3779b9" in res["c"]

    # Zero ProgramDB mutations
    assert prog.tx_started == 0
    assert fn.mutations == 0
    assert ws.objc_calls == 0
    assert ws.save_calls == 0


def test_analysis_decompile_invalid_slice_args_clean_tool_input_error() -> None:
    insns, _marks = _build_500_insn_ollvm_function()
    fn = _Func(_ENTRY, _AddrSet(_ENTRY, _ENTRY + 15), "FUN_ollvm_big")
    prog = _Program(insns, [fn])
    decompile_fn, _ws, _reg = _register_decompile(prog)

    with pytest.raises(ToolInputError) as exc_empty:
        decompile_fn(program_id="p1", address=f"0x{_ENTRY:x}", slice_addresses=[])
    assert "slice_addresses" in str(exc_empty.value)

    with pytest.raises(ToolInputError) as exc_bad:
        decompile_fn(program_id="p1", address=f"0x{_ENTRY:x}", slice_addresses=["/secret/path/not_an_addr"])
    assert "/secret/path" not in str(exc_bad.value)


def test_skeleton_next_step_mentions_micro_slice_without_leaking_optional_plugins() -> None:
    reg = ToolRegistry()
    hint = analysis._skeleton_next_step("0x100000", reg)
    assert "slice_addresses" in hint
    assert "hot_path_pcs" in hint
    # Strict optional-plugin zero-exposure when unidbg/symexec are not registered
    assert "emulate(" not in hint
    assert "sym_analyze(" not in hint
