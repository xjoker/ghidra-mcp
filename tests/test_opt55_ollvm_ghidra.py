"""Opt-55 regression tests: OLLVM fail-soft decompile, strip safety, deobfuscate CFG, Mach-O memory_read."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import inspect
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import objc_chained, ollvm_strip
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.tools import analysis, inspection, navigation
from ghidra_mcp.tools.navigation import ToolInputError

_DESC = "x\n\n输入输出与副作用：x\n\n何时使用：x"
_DISABLED_PLUGIN_WORDS = ("emulate", "unidbg", "sym_analyze", "symexec", "z3", "jadx")


@dataclass(frozen=True)
class _Addr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> "_Addr":
        return _Addr(self.offset + delta)

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class _Body:
    def __init__(self, start: int, end: int) -> None:
        self.start, self.end = start, end

    def getMaxAddress(self) -> _Addr:
        return _Addr(self.end)

    def getMinAddress(self) -> _Addr:
        return _Addr(self.start)

    def getNumAddresses(self) -> int:
        return self.end - self.start + 1


class _Flow:
    def __init__(self, call: bool) -> None:
        self._call = call

    def isCall(self) -> bool:
        return self._call

    def isFlow(self) -> bool:
        return self._call


class _Ref:
    def __init__(self, to: int, call: bool) -> None:
        self._to, self._call = _Addr(to), call

    def getToAddress(self) -> _Addr:
        return self._to

    def getReferenceType(self) -> _Flow:
        return _Flow(self._call)


class _Insn:
    def __init__(self, addr: int, text: str, refs: list[_Ref] | None = None, call: bool = False) -> None:
        self._addr, self._text, self._refs, self._call = _Addr(addr), text, refs or [], call

    def getAddress(self) -> _Addr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._text.split(None, 1)[0]

    def getFlowType(self) -> _Flow:
        return _Flow(self._call)

    def getReferencesFrom(self) -> list[_Ref]:
        return self._refs

    def getFlows(self) -> list[_Addr]:
        return []

    def __str__(self) -> str:
        return self._text


_ENTRY = 0x100004000
_STR_VA = 0x100008000
_GLOBAL_VA = 0x10000C000
_CALLEE_VA = 0x100005000


def _make_insns(n: int) -> list[_Insn]:
    insns = [
        _Insn(_ENTRY, "mov w8, #0x2301"),
        _Insn(_ENTRY + 4, "movk w8, #0x6745, LSL #16"),
        _Insn(_ENTRY + 8, "adrp x0, 0x100008000", refs=[_Ref(_STR_VA, False)]),
        _Insn(_ENTRY + 12, "ldr x1, [x9, #0x10]", refs=[_Ref(_GLOBAL_VA, False)]),
        _Insn(_ENTRY + 16, "bl 0x100005000", refs=[_Ref(_CALLEE_VA, True)], call=True),
        _Insn(_ENTRY + 20, "bl 0x100005000", refs=[_Ref(_CALLEE_VA, True)], call=True),
        _Insn(_ENTRY + 24, "csel w8, w9, w10, eq"),
        _Insn(_ENTRY + 28, "br x8"),
    ]
    addr = _ENTRY + 32
    while len(insns) < n:
        insns.append(_Insn(addr, "add x0, x0, #0x1"))
        addr += 4
    return insns


class _Data:
    def __init__(self, value: str) -> None:
        self._value = value

    def hasStringValue(self) -> bool:
        return True

    def getValue(self) -> str:
        return self._value


class _Listing:
    def __init__(self, insns: list[_Insn]) -> None:
        self._insns = insns

    def getInstructions(self, _body: Any, _fwd: bool) -> Any:
        return iter(self._insns)

    def getInstructionAt(self, _addr: Any) -> None:
        return None

    def getDataAt(self, addr: _Addr) -> _Data | None:
        return _Data("secret_key_fmt=%s") if addr.offset == _STR_VA else None


class _Callee:
    def getName(self) -> str:
        return "callee_fn"


class _FM:
    def getFunctionAt(self, addr: _Addr) -> _Callee | None:
        return _Callee() if addr.offset == _CALLEE_VA else None


class _Program:
    def __init__(self, insns: list[_Insn]) -> None:
        self._listing = _Listing(insns)

    def getListing(self) -> _Listing:
        return self._listing

    def getFunctionManager(self) -> _FM:
        return _FM()


class _Fn:
    def __init__(self, n: int) -> None:
        self._n = n

    def getName(self) -> str:
        return "FUN_obf"

    def getEntryPoint(self) -> _Addr:
        return _Addr(_ENTRY)

    def getBody(self) -> _Body:
        return _Body(_ENTRY, _ENTRY + self._n * 4 - 1)


class _API:
    def __init__(self, n: int) -> None:
        self._program = _Program(_make_insns(n))
        self._fn = _Fn(n)

    def getCurrentProgram(self) -> _Program:
        return self._program

    def toAddr(self, _value: str) -> _Addr:
        return _Addr(_ENTRY)

    def getFunctionContaining(self, _addr: Any) -> _Fn:
        return self._fn


class _WS:
    def __init__(self, n: int) -> None:
        self.api = _API(n)

    def get(self, _pid: str) -> _API:
        return self.api

    def resolve_objc_messages(self, *_a: Any, **_k: Any) -> bool:
        return False


def _failing_decompiler(message: str, *, record: list[tuple[int, int | None]] | None = None) -> type:
    class _Results:
        def decompileCompleted(self) -> bool:
            return False

        def isTimedOut(self) -> bool:
            return "timed out" in message

    class _Decomp:
        max_insns: int | None = None

        def setOptions(self, options: Any) -> None:
            self.max_insns = getattr(options, "value", None)

        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _fn: Any, timeout: int, _mon: Any) -> _Results:
            if record is not None:
                record.append((timeout, self.max_insns))
            return _Results()

        def getLastMessage(self) -> str:
            return message

        def dispose(self) -> None:
            pass

    return _Decomp


class _Opts:
    value: int | None = None

    def setMaxInstructions(self, v: int) -> None:
        self.value = v


def _decompile_handler(reg: ToolRegistry) -> Any:
    return {t.name: t.handler for t in reg.all_tools()}["decompile_function"]


@pytest.fixture(autouse=True)
def _clear_neg_cache() -> Any:
    analysis._DECOMPILE_TIMEOUT_NEG_CACHE.clear()
    navigation._FIXUP_CTX_CACHE.clear()
    yield
    analysis._DECOMPILE_TIMEOUT_NEG_CACHE.clear()
    navigation._FIXUP_CTX_CACHE.clear()


# ---- 1. negative cache key + fail-soft skeleton ---------------------------------------------


def test_neg_cache_key_includes_budget() -> None:
    ws = object()
    payload = {"decompile_status": "decompile_timed_out"}
    analysis._neg_cache_put(ws, "p", "ep", 1, 30, payload, max_instructions=None)
    assert analysis._neg_cache_get(ws, "p", "ep", 1, 30, max_instructions=None) is not None
    assert analysis._neg_cache_get(ws, "p", "ep", 1, 10, max_instructions=None) is not None
    # Larger timeout or different max_instructions never hits the stale failure entry.
    assert analysis._neg_cache_get(ws, "p", "ep", 1, 60, max_instructions=None) is None
    assert analysis._neg_cache_get(ws, "p", "ep", 1, 30, max_instructions=500_000) is None
    key = analysis._neg_cache_key(ws, "p", "ep", 1, 500_000)
    assert 500_000 in key
    analysis._neg_cache_put(ws, "p", "ep", 1, 30, payload, max_instructions=500_000)
    analysis._neg_cache_evict(ws, "p", "ep", 1)
    assert analysis._DECOMPILE_TIMEOUT_NEG_CACHE == {}


def test_decompile_timeout_retry_with_higher_max_instructions_bypasses_neg_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record: list[tuple[int, int | None]] = []
    monkeypatch.setattr(analysis, "_new_decompiler", _failing_decompiler("Decompiler timed out", record=record))
    monkeypatch.setattr(analysis, "_new_decompile_options", _Opts)
    reg = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(reg, _WS(10))  # type: ignore[arg-type]
    decompile = _decompile_handler(reg)

    r1 = decompile("p1", "0x100004000", timeout_seconds=30)
    assert r1["decompile_status"] == "decompile_timed_out"
    r2 = decompile("p1", "0x100004000", timeout_seconds=30)
    assert r2.get("negative_cache_hit") is True
    assert len(record) == 1
    r3 = decompile("p1", "0x100004000", timeout_seconds=30, max_instructions=2_000_000)
    assert "negative_cache_hit" not in r3
    assert record[-1] == (30, 2_000_000)
    r4 = decompile("p1", "0x100004000", timeout_seconds=90)
    assert "negative_cache_hit" not in r4
    assert len(record) == 3


@pytest.mark.parametrize(
    "message",
    ["No pcode could be generated at address", "Bad instruction count exceeded", "Decompiler timed out"],
)
def test_decompile_fail_soft_returns_bounded_skeleton_without_plugin_leak(
    monkeypatch: pytest.MonkeyPatch, message: str
) -> None:
    monkeypatch.setattr(analysis, "_new_decompiler", _failing_decompiler(message))
    reg = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(reg, _WS(300))  # type: ignore[arg-type]
    res = _decompile_handler(reg)("p1", "0x100004000", timeout_seconds=5)

    assert res["degraded"] is True
    assert res["c"] == ""
    # 300 instructions > fallback cap of 120 -> truncated must be True
    assert res["instruction_count"] == analysis._DECOMPILE_FALLBACK_MAX_INSNS
    assert res["truncated"] is True
    skel = res["degraded_skeleton"]
    assert skel["instruction_count"] == 300
    assert skel["function_size"] == 1200
    assert skel["calls"] == [{"target": f"0x{_CALLEE_VA:x}", "name": "callee_fn", "count": 2}]
    assert skel["strings"] == [{"address": f"0x{_STR_VA:x}", "value": "secret_key_fmt=%s"}]
    assert {"address": f"0x{_GLOBAL_VA:x}", "count": 1} in skel["global_refs"]
    assert any(c["value"] == "0x67452301" and "label" in c for c in skel["constants"])
    assert skel["ollvm_signal"]["indirect_branch_count"] == 1
    assert skel["ollvm_signal"]["detected"] is True
    assert len(skel["calls"]) <= 80 and len(skel["strings"]) <= 40
    assert len(skel["global_refs"]) <= 40 and len(skel["constants"]) <= 20
    assert "inspect(kind='deobfuscate'" in res["next_step"]
    blob = (str(res["next_step"]) + str(res["next_step_hint"])).lower()
    for word in _DISABLED_PLUGIN_WORDS:
        assert word not in blob


def test_decompile_skeleton_mentions_optional_tools_only_when_registered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(analysis, "_new_decompiler", _failing_decompiler("No pcode could be generated"))
    reg = ToolRegistry(max_default_tools=None)
    reg.register(ToolDefinition("unidbg_emulate", _DESC, lambda: {}))
    reg.register(ToolDefinition("sym_analyze", _DESC, lambda: {}))
    analysis.register_analysis_tools(reg, _WS(10))  # type: ignore[arg-type]
    res = _decompile_handler(reg)("p1", "0x100004000")
    assert "emulate(action='call'" in res["next_step"]
    assert "analyze(engine='symexec'" in res["next_step"]
    assert res["truncated"] is False


def test_skeleton_caps_calls_and_constants() -> None:
    insns = [
        _Insn(0x1000 + i * 8, f"bl 0x{0x200000 + i * 16:x}", refs=[_Ref(0x200000 + i * 16, True)], call=True)
        for i in range(200)
    ] + [_Insn(0x9000 + i * 4, f"mov x1, #0x{0x5A5A1234 + i * 0x1111:x}") for i in range(60)]
    prog = _Program(insns)

    class _F:
        def getBody(self) -> _Body:
            return _Body(0x1000, 0x9FFF)

    skel = analysis._build_degraded_skeleton(prog, _F())
    assert len(skel["calls"]) == 80 and skel["calls_truncated"] is True and skel["calls_total"] == 200
    assert len(skel["constants"]) <= 20 and skel["constants_truncated"] is True


# ---- 2. facade forwarding --------------------------------------------------------------------


class _Runner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def run_async(self, name: str, kwargs: dict[str, Any], **_kw: Any) -> Any:
        self.calls.append((name, dict(kwargs)))
        return {"ok": True}


def _call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    return asyncio.run(res) if inspect.isawaitable(res) else res


def test_facade_decompile_forwards_budget_params() -> None:
    internal = ToolRegistry(max_default_tools=None)

    def decompile_function(
        program_id: str,
        address: str,
        timeout_seconds: int = 30,
        max_chars: int = 50_000,
        max_instructions: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        return {}

    internal.register(ToolDefinition("decompile_function", _DESC, decompile_function))
    runner = _Runner()
    public = build_facade_registry(internal, runner)  # type: ignore[arg-type]
    handler = {t.name: t.handler for t in public.all_tools()}["decompile"]
    _call(handler, program_id="p1", address="0x1000", max_instructions=3_000_000, timeout_seconds=120)
    name, kwargs = runner.calls[-1]
    assert name == "decompile_function"
    assert kwargs["max_instructions"] == 3_000_000
    assert kwargs["timeout_seconds"] == 120
    _call(handler, program_id="p1", address="0x1000")
    assert "max_instructions" not in runner.calls[-1][1]
    assert "timeout_seconds" not in runner.calls[-1][1]


def test_facade_sym_analyze_fallback_carries_arch_in_args(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.tools import symexec_plugin_tools

    seen: dict[str, Any] = {}

    async def _fake_dispatch(
        *,
        plugin: Any,
        workspace: Any | None = None,
        action: str,
        program_id: str | None = None,
        address: str | None = None,
        length: int | None = None,
        timeout_seconds: float | None = None,
        args: Any = None,
    ) -> dict[str, Any]:
        seen.update(action=action, args=args)
        return {"ok": True}

    monkeypatch.setattr(symexec_plugin_tools, "_dispatch_symexec_action", _fake_dispatch)

    class _Plugin:
        enabled = True

    public = build_facade_registry(  # type: ignore[arg-type]
        ToolRegistry(max_default_tools=None), _Runner(), symexec_plugin=_Plugin()
    )
    handler = {t.name: t.handler for t in public.all_tools()}["analyze"]
    _call(handler, engine="symexec", action="status", args={"arch": "arm64"})
    assert seen["action"] == "status"
    assert seen["args"] == {"arch": "arm64"}


# ---- 3. ollvm_strip / inspection ---------------------------------------------------------------


def _eval_res(indices: set[int]) -> Any:
    return ollvm_strip._BlockEvalResult(
        state_value=None,
        state_written=True,
        state_write_indices=indices,
        bcf_live_dst=None,
        bcf_dead_dst=None,
        bcf_dead_cond=None,
        bcf_guard_addr=None,
        bcf_cond_result=None,
    )


def test_strip_preserves_movz_movk_used_in_memory_index_operand() -> None:
    Ins = ollvm_strip.InstructionNode
    block = ollvm_strip.BasicBlockNode(
        address=0x1000,
        end_address=0x1014,
        successors=(0x2000,),
        instructions=(
            Ins(0x1000, "MOVZ", "x9, #0x1234"),
            Ins(0x1004, "MOVK", "x9, #0x5678, LSL #16"),
            Ins(0x1008, "MOV", "w8, #0x11"),  # true state plumbing, never read
            Ins(0x100C, "LDR", "x0, [x10, x9, lsl #3]"),
            Ins(0x1010, "B", "0x2000"),
        ),
    )
    kept, stripped = ollvm_strip._strip_state_instructions(
        block, _eval_res({0, 1, 2}), {0x2000}, {0x1000: [0x2000]}
    )
    kept_addrs = {i.address for i in kept}
    assert 0x1000 in kept_addrs and 0x1004 in kept_addrs
    assert {i.address for i in stripped} == {0x1008, 0x1010}


def test_strip_preserves_regs_used_as_store_base_and_writeback() -> None:
    Ins = ollvm_strip.InstructionNode
    block = ollvm_strip.BasicBlockNode(
        address=0x1000,
        end_address=0x100C,
        successors=(),
        instructions=(
            Ins(0x1000, "MOVZ", "x11, #0x40"),
            Ins(0x1004, "LDR", "x0, [x11], #8"),
            Ins(0x1008, "MOVZ", "x12, #0x80"),
        ),
    )
    kept, _ = ollvm_strip._strip_state_instructions(block, _eval_res({0, 2}), set(), {})
    assert [i.address for i in kept] == [0x1000, 0x1004]
    assert ollvm_strip._operand_read_regs("[x8, w9, uxtw #2]") == {"r8", "r9"}


def test_deobfuscate_helpers_filter_call_edges_and_image_base() -> None:
    class _Ref:
        def __init__(self, call: bool) -> None:
            self._call = call

        def getFlowType(self) -> _Flow:
            return _Flow(self._call)

    assert inspection._is_call_flow_ref(_Ref(True)) is True
    assert inspection._is_call_flow_ref(_Ref(False)) is False
    assert inspection._is_call_flow_ref(object()) is False

    class _P:
        def getImageBase(self) -> _Addr:
            return _Addr(0x100000000)

    assert inspection._program_image_base(_P()) == 0x100000000
    assert inspection._program_image_base(object()) is None


# ---- 4. navigation: raw-file offset + chained fixups -------------------------------------------


class MemoryAccessException(Exception):
    pass


def _nav_ws(raw_file: Path, fmt: str, block_present: bool) -> Any:
    class _Block:
        def getStart(self) -> _Addr:
            return _Addr(0x100010000)

        def getSourceInfos(self) -> list[Any]:
            return []  # e.g. zerofill / uninitialized: no file bytes

    class _Memory:
        def getBlock(self, _addr: _Addr) -> Any:
            return _Block() if block_present else None

    class _Prog:
        def getMemory(self) -> _Memory:
            return _Memory()

        def getExecutablePath(self) -> str:
            return str(raw_file)

        def getExecutableFormat(self) -> str:
            return fmt

        def getImageBase(self) -> _Addr:
            return _Addr(0x100000000)

    class _Api:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value, 16))

        def getBytes(self, _addr: _Addr, _length: int) -> bytes:
            raise MemoryAccessException("uninitialized")

    class _W:
        def get(self, _pid: str) -> _Api:
            return _Api()

    return _W()


def _mem_read(ws: Any) -> Any:
    reg = ToolRegistry(max_default_tools=None)
    navigation.register_navigation_tools(reg, ws)
    return {t.name: t.handler for t in reg.all_tools()}["memory_read"]


def test_raw_file_fallback_never_guesses_va_minus_base_for_macho(tmp_path: Path) -> None:
    raw = tmp_path / "bin"
    raw.write_bytes(b"\x00" * 0x10000 + b"WRONGSEG" + b"\x00" * 16)
    mem_read = _mem_read(_nav_ws(raw, "Mac OS X Mach-O", block_present=True))
    with pytest.raises(ToolInputError):
        mem_read("p1", "0x100010000", 8, file_fallback=True)

    # Flat raw-binary loads keep the VA - image_base fallback.
    mem_read_raw = _mem_read(_nav_ws(raw, "Raw Binary", block_present=False))
    res = mem_read_raw("p1", "0x100010000", 8, file_fallback=True)
    assert bytes.fromhex(str(res["hex"])) == b"WRONGSEG"
    assert navigation._is_structured_container_format(type("P", (), {"getExecutableFormat": lambda s: "Executable and Linking Format (ELF)"})())
    assert navigation._is_structured_container_format(type("P", (), {"getExecutableFormat": lambda s: "Portable Executable (PE)"})())


def test_memory_read_resolves_chained_fixups_without_mutating_hex(monkeypatch: pytest.MonkeyPatch) -> None:
    base = 0x100000000
    rebase_raw = (1 << 51) | 0x4000  # DYLD_CHAINED_PTR_64_OFFSET rebase -> base + 0x4000
    bind_raw = (1 << 63) | 0x3  # bind ordinal 3
    data = rebase_raw.to_bytes(8, "little") + (0).to_bytes(8, "little") + bind_raw.to_bytes(8, "little")

    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda _va, _n: None,
        mapped_ranges=((base, base + 0x20000),),
        image_base=base,
        pointer_format=objc_chained.DYLD_CHAINED_PTR_64_OFFSET,
    )
    monkeypatch.setattr(objc_chained, "build_context_from_program", lambda *_a, **_k: ctx)

    class _Api:
        def getCurrentProgram(self) -> Any:
            return object()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value, 16))

        def getBytes(self, _addr: _Addr, length: int) -> bytes:
            return data[:length]

    class _W:
        def get(self, _pid: str) -> _Api:
            return _Api()

    mem_read = _mem_read(_W())
    plain = mem_read("p1", "0x100010000", 24)
    assert "resolved_fixups" not in plain
    res = mem_read("p1", "0x100010000", 24, resolve_fixups=True)
    assert res["hex"] == data.hex()
    fixups = res["resolved_fixups"]
    assert fixups[0] == {
        "slot": "0x100010000",
        "offset": 0,
        "raw": f"0x{rebase_raw:016x}",
        "kind": "rebase",
        "target": f"0x{base + 0x4000:x}",
    }
    assert fixups[1]["kind"] == "bind" and fixups[1]["ordinal"] == 3
    assert res["fixup_format"] == objc_chained.DYLD_CHAINED_PTR_64_OFFSET


def test_annotate_chained_fixups_no_context_is_empty() -> None:
    assert navigation._annotate_chained_fixups(None, 0x1000, b"\x01" * 16) == {
        "fixup_format": None,
        "resolved_fixups": [],
    }
