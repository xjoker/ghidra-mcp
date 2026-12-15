"""Opt-68 P1 ergonomics regression tests:
1. function_rename auto-create at unassigned executable code + comment_set default kind.
2. disassemble_range aliases (start_address, end_address, count) and positional range disambiguation.
3. call_graph direction/depth/max_depth support + legacy 1-hop contract preservation.
4. Dockerfile JDK 25 retention + pyproject.toml/uv.lock JPype 1.8.0/1.8.1 exclusion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import tomllib
from typing import Any

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools._address import ToolInputError


# ---------------------------------------------------------------------------
# Helpers for writes.py (function_rename / comment_set)
# ---------------------------------------------------------------------------


class _Addr(str):
    def __new__(cls, offset: int) -> _Addr:
        obj = super().__new__(cls, f"{offset:08x}")
        obj.offset = offset
        return obj

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta))

    def subtract(self, other: _Addr) -> int:
        return self.offset - other.offset


@dataclass
class _MemBlock:
    name: str
    start: int
    end: int
    read: bool = True
    write: bool = False
    execute: bool = True
    initialized: bool = True

    def getName(self) -> str:
        return self.name

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute

    def isInitialized(self) -> bool:
        return self.initialized

    def contains(self, addr: _Addr) -> bool:
        return self.start <= addr.offset <= self.end


class _Memory:
    def __init__(self, blocks: list[_MemBlock]) -> None:
        self._blocks = blocks

    def getBlock(self, addr: _Addr) -> _MemBlock | None:
        for blk in self._blocks:
            if blk.contains(addr):
                return blk
        return None


class _Language:
    def __init__(self, align: int = 4) -> None:
        self._align = align

    def getInstructionAlignment(self) -> int:
        return self._align


class _Listing:
    def __init__(self, events: list[tuple[Any, ...]]) -> None:
        self._events = events

    def setComment(self, address: Any, kind: Any, text: str | None) -> None:
        self._events.append(("comment", str(address), kind, text))


class _WriteProgram:
    def __init__(self, blocks: list[_MemBlock], *, align: int = 4) -> None:
        self.events: list[tuple[Any, ...]] = []
        self._memory = _Memory(blocks)
        self._language = _Language(align)
        self._listing = _Listing(self.events)
        self._undo_name: str | None = None

    def startTransaction(self, description: str) -> int:
        self.events.append(("start", description))
        return len(self.events)

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        self.events.append(("end", tx_id, commit))
        if commit:
            self._undo_name = str(self.events[tx_id - 1][1])

    def canUndo(self) -> bool:
        return self._undo_name is not None

    def getUndoName(self) -> str:
        return self._undo_name or ""

    def undo(self) -> None:
        self.events.append(("undo", self._undo_name))
        self._undo_name = None

    def getMemory(self) -> _Memory:
        return self._memory

    def getLanguage(self) -> _Language:
        return self._language

    def getListing(self) -> _Listing:
        return self._listing

    def getAddressFactory(self) -> Any:
        class _Space:
            def getAddress(self, offset: int) -> _Addr:
                return _Addr(int(offset))

        class _Factory:
            def getDefaultAddressSpace(self) -> _Space:
                return _Space()

            def getAddressSpace(self, _name: str) -> _Space:
                return _Space()

        return _Factory()


@dataclass
class _FnObj:
    name: str
    entry: _Addr
    events: list[tuple[Any, ...]]

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> _Addr:
        return self.entry

    def setName(self, new_name: str, source: Any) -> None:
        self.events.append(("rename", str(self.entry), new_name, source))
        self.name = new_name

    def getPrototypeString(self, _a: bool, _b: bool) -> str:
        return f"void {self.name}(void)"

    def isExternal(self) -> bool:
        return False

    def isThunk(self) -> bool:
        return False


class _WriteAPI:
    def __init__(self, program: _WriteProgram, existing: dict[int, _FnObj] | None = None) -> None:
        self.program = program
        self.functions: dict[int, _FnObj] = dict(existing or {})
        self.disassembled: list[int] = []

    def getCurrentProgram(self) -> _WriteProgram:
        return self.program

    def toAddr(self, value: Any) -> _Addr:
        if isinstance(value, int):
            return _Addr(value)
        raw = str(value).strip()
        if raw.lower().startswith("0x"):
            raw = raw[2:]
        return _Addr(int(raw, 16))

    def getFunctionContaining(self, addr: _Addr) -> _FnObj | None:
        return self.functions.get(addr.offset)

    def getFunctionAt(self, addr: _Addr) -> _FnObj | None:
        return self.functions.get(addr.offset)

    def createFunction(self, addr: _Addr, name: str) -> _FnObj | None:
        fn = _FnObj(name=name, entry=addr, events=self.program.events)
        self.functions[addr.offset] = fn
        self.program.events.append(("create", str(addr), name))
        return fn

    def disassemble(self, addr: _Addr) -> bool:
        self.disassembled.append(addr.offset)
        return True


class _WriteWorkspace:
    def __init__(self, api: _WriteAPI) -> None:
        self.api = api
        self.saved: list[str] = []

    def get(self, program_id: str) -> _WriteAPI:
        return self.api

    def save(self, program_id: str) -> None:
        self.saved.append(program_id)


def _write_tools(ws: _WriteWorkspace, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from ghidra_mcp.tools import writes

    monkeypatch.setattr(writes, "_user_defined_source", lambda: "USER_DEFINED")
    monkeypatch.setattr(writes, "_comment_type", lambda v: v.upper() if v.upper() in {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"} else (_ for _ in ()).throw(ToolInputError("kind 必须是 eol、pre、post、plate 或 repeatable")))
    reg = ToolRegistry()
    writes.register_write_tools(reg, ws)  # type: ignore[arg-type]
    return {t.name: t.handler for t in reg.enabled_tools()}


def test_function_rename_auto_creates_missing_function_on_executable_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blocks = [
        _MemBlock(".text", 0x100000, 0x10FFFF, read=True, write=False, execute=True),
        _MemBlock(".data", 0x200000, 0x20FFFF, read=True, write=True, execute=False),
    ]
    prog = _WriteProgram(blocks, align=4)
    existing = {0x100010: _FnObj("FUN_00100010", _Addr(0x100010), prog.events)}
    ws = _WriteWorkspace(_WriteAPI(prog, existing))
    tools = _write_tools(ws, monkeypatch)

    # 1. Existing function renames in-place without created_function flag
    renamed = tools["function_rename"]("p1", "0x100010", "existing_fn")
    assert renamed == {"entry_point": "00100010", "old_name": "FUN_00100010", "name": "existing_fn"}

    # 2. Unassigned executable address auto-creates and names function by default
    created = tools["function_rename"]("p1", "0x100200", "decrypt_payload")
    assert created == {
        "entry_point": "00100200",
        "old_name": None,
        "name": "decrypt_payload",
        "created_function": True,
    }
    assert 0x100200 in ws.api.functions
    assert ws.api.functions[0x100200].getName() == "decrypt_payload"

    # 3. create_if_missing=False preserves hard failure with actionable hint
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        tools["function_rename"]("p1", "0x100300", "wont_create", create_if_missing=False)

    # 4. Non-executable block rejects auto-creation cleanly
    with pytest.raises(ToolInputError, match="非可执行"):
        tools["function_rename"]("p1", "0x200010", "bad_data_fn")

    # 5. Misaligned address rejects auto-creation cleanly
    with pytest.raises(ToolInputError, match="对齐"):
        tools["function_rename"]("p1", "0x100302", "misaligned_fn")

    # 6. Unmapped address rejects auto-creation cleanly
    with pytest.raises(ToolInputError, match="未映射|不在任何已映射"):
        tools["function_rename"]("p1", "0x900000", "unmapped_fn")


def test_comment_set_defaults_kind_and_accepts_3arg_and_comment_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prog = _WriteProgram([_MemBlock(".text", 0x100000, 0x10FFFF)])
    ws = _WriteWorkspace(_WriteAPI(prog))
    tools = _write_tools(ws, monkeypatch)

    # 3-arg call: (pid, addr, text) -> defaults kind="plate"
    res3 = tools["comment_set"]("p1", "0x100010", "aes key schedule")
    assert res3 == {"address": "00100010", "kind": "plate", "text": "aes key schedule"}

    # keyword text= without kind
    res_kw = tools["comment_set"]("p1", "0x100014", text="round loop")
    assert res_kw == {"address": "00100014", "kind": "plate", "text": "round loop"}

    # keyword comment= alias
    res_alias = tools["comment_set"]("p1", "0x100018", comment="exit")
    assert res_alias == {"address": "00100018", "kind": "plate", "text": "exit"}

    # Explicit clear with (pid, addr, kind, None) still clears that kind
    res_clr = tools["comment_set"]("p1", "0x100010", "eol", None)
    assert res_clr == {"address": "00100010", "kind": "eol", "text": None}

    # Explicit invalid kind + text still raises ToolInputError
    with pytest.raises(ToolInputError, match="kind 必须是"):
        tools["comment_set"]("p1", "0x100010", "bogus", "note")


# ---------------------------------------------------------------------------
# Helpers for navigation.py (disassemble_range)
# ---------------------------------------------------------------------------


class _FakeInsn:
    def __init__(self, offset: int) -> None:
        self._addr = _Addr(offset)

    def getAddress(self) -> _Addr:
        return self._addr

    def getLength(self) -> int:
        return 4

    def getBytes(self) -> bytes:
        return b"\x1f\x20\x03\xd5"

    def getMnemonicString(self) -> str:
        return "nop"

    def getFlowType(self) -> str:
        return "FALL_THROUGH"

    def __str__(self) -> str:
        return "nop"


class _DisasmProgram:
    def __init__(self, blocks: list[_MemBlock]) -> None:
        self._memory = _Memory(blocks)

    def getMemory(self) -> _Memory:
        return self._memory

    def getListing(self) -> Any:
        class _L:
            def getInstructionAt(self, addr: _Addr) -> _FakeInsn:
                return _FakeInsn(addr.offset)

        return _L()

    def getAddressFactory(self) -> Any:
        class _Space:
            def getAddress(self, offset: int) -> _Addr:
                return _Addr(int(offset))

        class _Factory:
            def getDefaultAddressSpace(self) -> _Space:
                return _Space()

            def getAddressSpace(self, _name: str) -> _Space:
                return _Space()

        return _Factory()


def _disasm_tool(blocks: list[_MemBlock]) -> Any:
    from ghidra_mcp.tools import navigation

    prog = _DisasmProgram(blocks)

    class _API:
        def getCurrentProgram(self) -> _DisasmProgram:
            return prog

        def toAddr(self, value: Any) -> _Addr:
            if isinstance(value, int):
                return _Addr(value)
            raw = str(value).strip()
            if raw.lower().startswith("0x"):
                raw = raw[2:]
            return _Addr(int(raw, 16))

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    return {t.name: t.handler for t in reg.enabled_tools()}["disassemble_range"]


def test_disassemble_range_aliases_and_positional_range_disambiguation() -> None:
    blocks = [
        _MemBlock(".text_lo", 0x1000, 0xFFFFF),
        _MemBlock(".text_mid", 0x100000, 0x7FFFFF),
        _MemBlock(".text_hi", 0x101900000, 0x101AFFFFF),
    ]
    dis = _disasm_tool(blocks)

    # 1. start_address + end_address aliases
    res1 = dis("p1", start_address="0x100000", end_address="0x100020")
    assert res1["length"] == 32
    assert res1["count"] == 8

    # 2. count alias without explicit length/end decodes full count (not capped at 64 bytes = 16 insns)
    res2 = dis("p1", start_address="0x100000", count=25)
    assert res2["max_instructions"] == 25
    assert res2["count"] == 25

    # 3. Positional (pid, start_int, end_int) from production logs: (pid, 6095520, 6095608) -> 88 bytes
    res3 = dis("p1", 6095520, 6095608)
    assert res3["length"] == 88
    assert res3["count"] == 22

    # 4. Positional (pid, hex_start, end_int) where end_int > max_len
    res4 = dis("p1", "0x5d02a0", 6095608)
    assert res4["length"] == 88
    assert res4["count"] == 22

    # 5. Positional (pid, 0x1000, 0x1040) both ints >= 0x1000
    res5 = dis("p1", 0x1000, 0x1040)
    assert res5["length"] == 64
    assert res5["count"] == 16

    # 6. start == end with max_instructions (production failure: 0x1019febc8, 0x1019febc8, max_instructions=20)
    res6 = dis("p1", "0x1019febc8", "0x1019febc8", max_instructions=20)
    assert res6["count"] == 20
    assert res6["max_instructions"] == 20

    # 7. start == end via end= with count=
    res7 = dis("p1", start="0x1019febc8", end="0x1019febc8", count=10)
    assert res7["count"] == 10

    # 8. start == end WITHOUT max_instructions/count raises clear range error (never 4.3GB length error)
    with pytest.raises(ToolInputError, match="end 必须大于 start"):
        dis("p1", "0x1019febc8", "0x1019febc8")

    # 9. Conflicting aliases raise ToolInputError
    with pytest.raises(ToolInputError, match="max_instructions 与 count"):
        dis("p1", "0x100000", max_instructions=10, count=20)
    with pytest.raises(ToolInputError, match="end 与 end_address"):
        dis("p1", start="0x100000", end="0x100020", end_address="0x100040")

    # 10. Genuine over-limit length at 0x100000 still fails cleanly
    with pytest.raises(ToolInputError, match="65536"):
        dis("p1", "0x100000", length=65537)


# ---------------------------------------------------------------------------
# Helpers for analysis.py (call_graph)
# ---------------------------------------------------------------------------


@dataclass
class _GraphFn:
    name: str
    entry: str
    callers: list[_GraphFn] = field(default_factory=list)
    callees: list[_GraphFn] = field(default_factory=list)

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> str:
        return self.entry

    def getCallingFunctions(self, _monitor: Any) -> list[_GraphFn]:
        return list(self.callers)

    def getCalledFunctions(self, _monitor: Any) -> list[_GraphFn]:
        return list(self.callees)


def _call_graph_tool() -> Any:
    from ghidra_mcp.tools import analysis

    grandcaller = _GraphFn("grandcaller", "00400000")
    caller = _GraphFn("caller", "00400010", callers=[grandcaller])
    target = _GraphFn("target", "00400020", callers=[caller])
    callee = _GraphFn("callee", "00400030")
    grandcallee = _GraphFn("grandcallee", "00400040")
    callee.callees.append(grandcallee)
    target.callees.append(callee)
    # Introduce a cycle back to target to verify cycle-safe BFS
    grandcallee.callees.append(target)

    by_addr = {fn.entry: fn for fn in (grandcaller, caller, target, callee, grandcallee)}

    class _API:
        def toAddr(self, addr: str) -> str:
            raw = str(addr).strip().lower()
            if raw.startswith("0x"):
                raw = raw[2:]
            return raw.zfill(8)

        def getFunctionContaining(self, addr: str) -> _GraphFn | None:
            return by_addr.get(addr)

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, _WS())  # type: ignore[arg-type]
    return {t.name: t.handler for t in reg.enabled_tools()}["call_graph"]


def test_call_graph_direction_and_depth_aliases() -> None:
    cg = _call_graph_tool()

    # 1. Default call preserves exact legacy 5-key contract
    default_res = cg("p1", "00400020")
    assert default_res == {
        "function": {"name": "target", "entry_point": "00400020"},
        "callers": [{"name": "caller", "entry_point": "00400010"}],
        "callees": [{"name": "callee", "entry_point": "00400030"}],
        "callers_truncated": False,
        "callees_truncated": False,
    }

    # 2. direction="callers" (and alias "to") skips callees
    for alias in ("callers", "caller", "to", "incoming"):
        res = cg("p1", "00400020", direction=alias)
        assert res["direction"] == "callers"
        assert res["callers"] == [{"name": "caller", "entry_point": "00400010"}]
        assert res["callees"] == []

    # 3. direction="callees" (and alias "from") skips callers
    for alias in ("callees", "callee", "from", "outgoing"):
        res = cg("p1", "00400020", direction=alias)
        assert res["direction"] == "callees"
        assert res["callers"] == []
        assert res["callees"] == [{"name": "callee", "entry_point": "00400030"}]

    # 4. Multi-hop depth=2 and max_depth=2 traverse 2 hops and avoid cycles
    res_d2 = cg("p1", "00400020", direction="both", depth=2)
    assert res_d2["depth"] == 2
    assert res_d2["callers"] == [
        {"name": "caller", "entry_point": "00400010", "depth": 1},
        {"name": "grandcaller", "entry_point": "00400000", "depth": 2},
    ]
    assert res_d2["callees"] == [
        {"name": "callee", "entry_point": "00400030", "depth": 1},
        {"name": "grandcallee", "entry_point": "00400040", "depth": 2},
    ]

    res_md2 = cg("p1", "00400020", direction="callees", max_depth=2)
    assert res_md2["direction"] == "callees"
    assert res_md2["depth"] == 2
    assert len(res_md2["callees"]) == 2
    assert res_md2["callers"] == []

    # 5. Truncation at limit with depth=2
    res_trunc = cg("p1", "00400020", direction="callees", depth=2, limit=1)
    assert len(res_trunc["callees"]) == 1
    assert res_trunc["callees_truncated"] is True

    # 6. Validation errors
    with pytest.raises(ToolInputError, match="direction"):
        cg("p1", "00400020", direction="sideways")
    with pytest.raises(ToolInputError, match="depth"):
        cg("p1", "00400020", depth=6)
    with pytest.raises(ToolInputError, match="depth 与 max_depth"):
        cg("p1", "00400020", depth=2, max_depth=3)


# ---------------------------------------------------------------------------
# Packaging & Dockerfile JDK 25 / JPype compatibility contract
# ---------------------------------------------------------------------------


def test_dockerfile_keeps_jdk25_and_lockfile_excludes_broken_jpype_1_8() -> None:
    root = Path(__file__).parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert "openjdk-25-jre-headless=" in dockerfile
    assert "JAVA_HOME=/usr/lib/jvm/java-25-openjdk-${TARGETARCH}" in dockerfile

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    jpype_specs = [d for d in deps if d.lower().startswith("jpype1")]
    assert jpype_specs, "pyproject.toml must explicitly constrain jpype1 to exclude 1.8.0/1.8.1"
    assert "!=1.8.0" in jpype_specs[0] and "!=1.8.1" in jpype_specs[0]

    uv_lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    jpype_pkgs = [p for p in uv_lock.get("package", []) if p.get("name") == "jpype1"]
    assert len(jpype_pkgs) == 1
    assert jpype_pkgs[0]["version"] not in {"1.8.0", "1.8.1"}
    assert jpype_pkgs[0]["version"] == "1.7.1"
