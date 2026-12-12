"""Opt-53 regression tests for Ghidra MCP tools (navigation, analysis, writes, inspection, operations, binary)."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, binary, inspection, navigation, operations, writes
from ghidra_mcp.tools.navigation import ToolInputError


# ---- Helpers ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Addr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> "_Addr":
        return _Addr(self.offset + delta)

    def subtract(self, other: "_Addr") -> int:
        return self.offset - other.offset

    def compareTo(self, other: "_Addr") -> int:
        return (self.offset > other.offset) - (self.offset < other.offset)

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class _Range:
    def __init__(self, start: _Addr, end: _Addr) -> None:
        self._start = start
        self._end = end

    def getMinAddress(self) -> _Addr:
        return self._start

    def getMaxAddress(self) -> _Addr:
        return self._end


class _AddressSet:
    def __init__(self, intervals: list[tuple[int, int]] | None = None) -> None:
        self._intervals: list[tuple[int, int]] = self._merge(intervals or [])

    @staticmethod
    def _merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
        valid = sorted((s, e) for s, e in intervals if s <= e)
        merged: list[tuple[int, int]] = []
        for s, e in valid:
            if merged and s <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        return merged

    def getAddressRanges(self) -> list[_Range]:
        return [_Range(_Addr(s), _Addr(e)) for s, e in self._intervals]

    def getMinAddress(self) -> _Addr | None:
        return _Addr(self._intervals[0][0]) if self._intervals else None

    def getMaxAddress(self) -> _Addr | None:
        return _Addr(self._intervals[-1][1]) if self._intervals else None

    def union(self, other: "_AddressSet") -> "_AddressSet":
        return _AddressSet(self._intervals + other._intervals)

    def intersect(self, other: "_AddressSet") -> "_AddressSet":
        out: list[tuple[int, int]] = []
        for s1, e1 in self._intervals:
            for s2, e2 in other._intervals:
                lo = max(s1, s2)
                hi = min(e1, e2)
                if lo <= hi:
                    out.append((lo, hi))
        return _AddressSet(out)

    def subtract(self, other: "_AddressSet") -> "_AddressSet":
        current = list(self._intervals)
        for os, oe in other._intervals:
            nxt: list[tuple[int, int]] = []
            for s, e in current:
                if oe < s or os > e:
                    nxt.append((s, e))
                else:
                    if s < os:
                        nxt.append((s, os - 1))
                    if oe < e:
                        nxt.append((oe + 1, e))
            current = nxt
        return _AddressSet(current)


def _make_address_set(start: _Addr, end: _Addr) -> _AddressSet:
    return _AddressSet([(start.offset, end.offset)])


class _Insn:
    def __init__(self, addr: _Addr, length: int = 4, text: str = "nop") -> None:
        self._addr = addr
        self._len = length
        self._text = text

    def getAddress(self) -> _Addr:
        return self._addr

    def getLength(self) -> int:
        return self._len

    def getMnemonicString(self) -> str:
        return self._text.split()[0]

    def getBytes(self) -> bytes:
        return b"\x1f\x20\x03\xd5"[: self._len]

    def getFlowType(self) -> str:
        return "FALL_THROUGH"

    def __str__(self) -> str:
        return self._text


# ---- 1. tools/navigation.py ------------------------------------------------------------------


def test_disassemble_range_caps_aliases_and_stop_reasons(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Block:
        def __init__(self, start: int, end: int) -> None:
            self._start = start
            self._end = end

        def contains(self, addr: _Addr) -> bool:
            return self._start <= addr.offset <= self._end

    class _Memory:
        def __init__(self, block: _Block) -> None:
            self._block = block

        def getBlock(self, addr: _Addr) -> _Block | None:
            return self._block if self._block.contains(addr) else None

    class _Listing:
        def getInstructionAt(self, _addr: _Addr) -> None:
            return None

    class _Program:
        def __init__(self, block: _Block) -> None:
            self._mem = _Memory(block)

        def getListing(self) -> _Listing:
            return _Listing()

        def getMemory(self) -> _Memory:
            return self._mem

    class _API:
        def __init__(self, block: _Block) -> None:
            self._prog = _Program(block)

        def getCurrentProgram(self) -> _Program:
            return self._prog

        def toAddr(self, value: str) -> _Addr | None:
            cleaned = str(value).strip()
            if cleaned.startswith("0x"):
                cleaned = cleaned[2:]
            try:
                return _Addr(int(cleaned, 16))
            except ValueError:
                return None

    class _WS:
        def __init__(self, block: _Block) -> None:
            self._api = _API(block)

        def get(self, _pid: str) -> _API:
            return self._api

    fail_at: set[int] = set()

    class _FakePseudo:
        def disassemble(self, addr: _Addr) -> _Insn | None:
            if addr.offset in fail_at:
                return None
            return _Insn(addr, 4, f"add x0, x0, #{addr.offset & 0xff}")

    monkeypatch.setattr(navigation, "_new_pseudo_disassembler", lambda _p: _FakePseudo())

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS(_Block(0x1000, 0x1000 + 20000)))
    dis = {t.name: t.handler for t in reg.all_tools()}["disassemble_range"]

    # 1a. Large length up to 16384 with auto-computed max_instructions=max(64, min(4096, length))
    res_big = dis("p1", address="0x1000", length=16384)
    assert res_big["complete"] is True
    assert res_big["truncated"] is False
    assert res_big["stop_reason"] == "length_reached"
    assert res_big["next_address"] is None
    assert res_big["max_instructions"] == 4096
    assert res_big["count"] == 4096
    assert res_big["bytes_disassembled"] == 16384

    # 1b. Cap enforcement (> 65536 unfiltered since opt59 and > 4096)
    with pytest.raises(ToolInputError, match="65536"):
        dis("p1", address="0x1000", length=65537)
    with pytest.raises(ToolInputError, match="4096"):
        dis("p1", address="0x1000", length=64, max_instructions=4097)

    # 1c. start/end aliases
    res_alias = dis("p1", start="0x1000", end="0x1020")
    assert res_alias["length"] == 0x20
    assert res_alias["count"] == 8
    assert res_alias["complete"] is True
    assert res_alias["stop_reason"] == "length_reached"
    assert res_alias["next_address"] is None

    with pytest.raises(ToolInputError, match="end"):
        dis("p1", start="0x1020", end="0x1010")

    # 1d. max_instructions truncation returns explicit next_address
    res_trunc = dis("p1", address="0x1000", length=64, max_instructions=3)
    assert res_trunc["complete"] is False
    assert res_trunc["truncated"] is True
    assert res_trunc["stop_reason"] == "max_instructions"
    assert res_trunc["next_address"] == "0000100c"

    # 1e. decode_failed returns incomplete + next_address
    fail_at.add(0x1008)
    res_fail = dis("p1", address="0x1000", length=32)
    assert res_fail["complete"] is False
    assert res_fail["truncated"] is False
    assert res_fail["stop_reason"] == "decode_failed"
    assert res_fail["next_address"] == "00001008"
    fail_at.clear()

    # 1f. end_of_block returns incomplete + next_address
    reg_small = ToolRegistry()
    navigation.register_navigation_tools(reg_small, _WS(_Block(0x1000, 0x1007)))
    dis_small = {t.name: t.handler for t in reg_small.all_tools()}["disassemble_range"]
    res_eob = dis_small("p1", address="0x1000", length=32)
    assert res_eob["complete"] is False
    assert res_eob["stop_reason"] == "end_of_block"
    assert res_eob["count"] == 2
    assert res_eob["next_address"] == "00001008"


def test_memory_read_catches_memory_access_exception_cleanly() -> None:
    class MemoryAccessException(Exception):
        pass

    class _API:
        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value.replace("0x", ""), 16))

        def getBytes(self, _addr: _Addr, _length: int) -> bytes:
            raise MemoryAccessException(
                "ghidra.program.model.mem.MemoryAccessException: Uninitialized memory at 0x9000"
            )

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS())
    mem_read = {t.name: t.handler for t in reg.all_tools()}["memory_read"]

    with pytest.raises(ToolInputError) as exc_info:
        mem_read("p1", "0x9000", 16)
    msg = str(exc_info.value)
    assert "0x9000" in msg
    assert "MemoryAccessException" not in msg
    assert "ghidra.program" not in msg


def test_functions_list_address_range_filter_and_aliases() -> None:
    class _Fn:
        def __init__(self, name: str, entry: int, end: int) -> None:
            self._name = name
            self._entry = _Addr(entry)
            self._body = _AddressSet([(entry, end)])

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> _Addr:
            return self._entry

        def getBody(self) -> _AddressSet:
            return self._body

        def getSignature(self) -> str:
            return f"void {self._name}(void)"

        def isExternal(self) -> bool:
            return False

        def isThunk(self) -> bool:
            return False

    fns = [
        _Fn("fn_before", 0x1000, 0x1040),
        _Fn("fn_overlap", 0x1080, 0x1120),
        _Fn("fn_inside", 0x1140, 0x1180),
        _Fn("fn_after", 0x1300, 0x1340),
    ]

    class _FM:
        def getFunctions(self, *args: Any):
            if len(args) == 2:
                start_addr, _fwd = args
                return [f for f in fns if f.getEntryPoint().offset >= start_addr.offset]
            return list(fns)

    class _Program:
        def getFunctionManager(self) -> _FM:
            return _FM()

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value.replace("0x", ""), 16))

        def getFunctionContaining(self, addr: _Addr) -> _Fn | None:
            for f in fns:
                rng = f.getBody().getAddressRanges()[0]
                if rng.getMinAddress().offset <= addr.offset <= rng.getMaxAddress().offset:
                    return f
            return None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS())
    fn_list = {t.name: t.handler for t in reg.all_tools()}["functions_list"]

    # Intersecting range [0x1100, 0x1200] includes fn_overlap (0x1080..0x1120) and fn_inside
    rows = fn_list("p1", start_address="0x1100", end_address="0x1200")
    assert [r["name"] for r in rows] == ["fn_overlap", "fn_inside"]

    # start/end aliases work identically
    rows_alias = fn_list("p1", start="0x1140", end="0x1200")
    assert [r["name"] for r in rows_alias] == ["fn_inside"]

    with pytest.raises(ToolInputError, match="start_address"):
        fn_list("p1", start="0x1200", end="0x1100")


# ---- 2. tools/analysis.py --------------------------------------------------------------------


def test_decompile_empty_c_and_timeout_pseudo_fallback_and_negative_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Fn:
        def getName(self) -> str:
            return "FUN_103613f5c"

        def getEntryPoint(self) -> _Addr:
            return _Addr(0x103613F5C)

        def getBody(self) -> _AddressSet:
            return _AddressSet([(0x103613F5C, 0x103613F7B)])

    class _EmptyListing:
        def getInstructions(self, _body: Any, _fwd: bool):
            return iter(())

        def getInstructionAt(self, _addr: _Addr) -> None:
            return None

    class _Program:
        def getListing(self) -> _EmptyListing:
            return _EmptyListing()

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, _addr: str) -> _Addr:
            return _Addr(0x103613F5C)

        def getFunctionContaining(self, _addr: _Addr) -> _Fn:
            return _Fn()

    class _WS:
        def __init__(self) -> None:
            self.cache: dict[str, Any] = {}

        def get(self, _pid: str) -> _API:
            return _API()

        def resolve_objc_messages(self, *_args: Any, **_kwargs: Any) -> bool:
            return False

        def cached_artifact(self, _pid: str, key: str, loader: Any) -> Any:
            if key not in self.cache:
                self.cache[key] = loader()
            return self.cache[key]

    class _FakePseudo:
        def disassemble(self, addr: _Addr) -> _Insn | None:
            if addr.offset >= 0x103613F5C + 12:
                return None
            return _Insn(addr, 4, "sub sp, sp, #0x20")

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", lambda _p: _FakePseudo())

    # 2a. Empty C string must NOT be returned as normal success or cached; falls back to disassemble_range
    class _BlankCDecomp:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, *_args: Any) -> Any:
            return type(
                "R",
                (),
                {
                    "decompileCompleted": lambda _s: True,
                    "getDecompiledFunction": lambda _s: type("DF", (), {"getC": lambda _s2: "   \n"})(),
                },
            )()

        def getLastMessage(self) -> str:
            return ""

        def dispose(self) -> None:
            pass

    ws = _WS()
    monkeypatch.setattr(analysis, "_new_decompiler", _BlankCDecomp)
    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)
    decompile = {t.name: t.handler for t in reg.all_tools()}["decompile_function"]

    blank_res = decompile("p1", "0x103613f5c", timeout_seconds=30)
    assert blank_res["decompile_status"] == "empty_c_fallback"
    assert blank_res["empty_c_fallback"] is True
    assert blank_res["decompile_timed_out"] is False
    assert blank_res["shielded"] is False
    assert blank_res["degraded"] is True
    assert blank_res["disassembly_source"] == "disassemble_range"
    assert blank_res["instruction_count"] == 3
    assert ws.cache == {}

    # 2b. Timeout degraded fallback + in-memory negative cache
    calls = 0

    class _TimeoutDecomp:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _fn: Any, timeout: int, _mon: Any) -> Any:
            nonlocal calls
            calls += 1
            if timeout >= 60:
                return type(
                    "R",
                    (),
                    {
                        "decompileCompleted": lambda _s: True,
                        "getDecompiledFunction": lambda _s: type(
                            "DF", (), {"getC": lambda _s2: "void recovered(void) {}"}
                        )(),
                    },
                )()
            return type(
                "R",
                (),
                {
                    "decompileCompleted": lambda _s: False,
                    "isTimedOut": lambda _s: True,
                },
            )()

        def getLastMessage(self) -> str:
            return "Decompiler timed out after 30 seconds"

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_decompiler", _TimeoutDecomp)
    t1 = decompile("p1", "0x103613f5c", timeout_seconds=30)
    assert calls == 1
    assert t1["decompile_status"] == "decompile_timed_out"
    assert t1["decompile_timed_out"] is True
    assert t1["empty_c_fallback"] is False
    assert t1["shielded"] is False
    assert t1["instruction_count"] == 3

    # Repeat with same or smaller timeout hits negative cache (no decompiler call!)
    t2 = decompile("p1", "0x103613f5c", timeout_seconds=30)
    assert calls == 1
    assert t2["negative_cache_hit"] is True
    assert t2["decompile_status"] == "decompile_timed_out"

    # force=True bypasses negative cache
    t3 = decompile("p1", "0x103613f5c", timeout_seconds=30, force=True)
    assert calls == 2
    assert t3["decompile_status"] == "decompile_timed_out"

    # Strictly larger timeout_seconds bypasses negative cache and succeeds
    t4 = decompile("p1", "0x103613f5c", timeout_seconds=60)
    assert calls == 3
    assert t4["c"] == "void recovered(void) {}"


# ---- 3. tools/inspection.py & tools/writes.py ------------------------------------------------


def test_inspection_unassigned_hint_uses_correct_function_body_add_params() -> None:
    class _Fn:
        def getEntryPoint(self) -> str:
            return "0018b900"

        def getName(self) -> str:
            return "FUN_0018b900"

    class _FM:
        def getFunctionBefore(self, _addr: Any) -> _Fn:
            return _Fn()

    class _Program:
        def getFunctionManager(self) -> _FM:
            return _FM()

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, value: str) -> str:
            return value

        def getFunctionContaining(self, _addr: Any) -> None:
            return None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    inspection.register_inspection_tools(reg, _WS())  # type: ignore[arg-type]
    deob = {t.name: t.handler for t in reg.all_tools()}["ollvm_deobfuscate"]

    with pytest.raises(ToolInputError) as exc_info:
        deob("p1", address="0x18ba14", mode="cfg")
    msg = str(exc_info.value)
    assert '"entry_point"' in msg
    assert '"start"' in msg
    assert '"end"' in msg
    assert '"function_address"' not in msg
    assert '"size"' not in msg


def test_function_body_add_overlap_handling_ranges_and_aliases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(writes, "_address_set", _make_address_set)

    class _Fn:
        def __init__(self, name: str, entry: int, intervals: list[tuple[int, int]]) -> None:
            self._name = name
            self._entry = _Addr(entry)
            self._body = _AddressSet(intervals)

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> _Addr:
            return self._entry

        def getBody(self) -> _AddressSet:
            return self._body

        def setBody(self, body: _AddressSet) -> None:
            self._body = body

    host = _Fn("host_fn", 0x1000, [(0x1000, 0x100F)])
    other = _Fn("other_fn", 0x1020, [(0x1020, 0x102F)])

    class _FM:
        def getFunctionsOverlapping(self, req: _AddressSet) -> list[_Fn]:
            out = []
            for fn in (host, other):
                if req.intersect(fn.getBody()).getAddressRanges():
                    out.append(fn)
            return out

    class _Program:
        def __init__(self) -> None:
            self.tx_count = 0

        def getFunctionManager(self) -> _FM:
            return _FM()

        def startTransaction(self, _name: str) -> int:
            self.tx_count += 1
            return self.tx_count

        def endTransaction(self, _tid: int, _commit: bool) -> None:
            pass

    prog = _Program()

    class _API:
        def getCurrentProgram(self) -> _Program:
            return prog

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value.replace("0x", ""), 16))

        def getFunctionAt(self, addr: _Addr) -> _Fn | None:
            return host if addr.offset == host.getEntryPoint().offset else None

    class _WS:
        def __init__(self) -> None:
            self.saves = 0

        def get(self, _pid: str) -> _API:
            return _API()

        def save(self, _pid: str, **_kwargs: Any) -> None:
            self.saves += 1

    ws = _WS()
    reg = ToolRegistry()
    writes.register_write_tools(reg, ws)  # type: ignore[arg-type]
    add_body = {t.name: t.handler for t in reg.all_tools()}["function_body_add"]

    # 3a. skip_overlapping=False returns structured conflict without mutating or saving
    conflict = add_body(
        "p1",
        function_address="0x1000",
        address="0x1018",
        size=0x20,
        skip_overlapping=False,
    )
    assert conflict["applied"] is False
    assert conflict["conflict"] is True
    assert conflict["added_ranges"] == []
    assert len(conflict["conflicts"]) == 1
    assert conflict["conflicts"][0]["owner_function"] == "other_fn"
    assert conflict["conflicts"][0]["owner_entry_point"] == "00001020"
    assert conflict["conflicts"][0]["ranges"] == [{"start": "00001020", "end": "0000102f"}]
    assert prog.tx_count == 0
    assert ws.saves == 0

    # 3b. skip_overlapping=True subtracts other_fn and adds multiple ranges in ONE transaction + ONE save
    res = add_body(
        "p1",
        function_address="0x1000",
        ranges=[
            {"start": "0x1018", "end": "0x1037"},  # overlaps other_fn [0x1020, 0x102f]
            {"address": "0x1050", "length": 16},  # clean [0x1050, 0x105f]
        ],
        skip_overlapping=True,
    )
    assert prog.tx_count == 1
    assert ws.saves == 1
    assert res["added_ranges"] == [
        {"start": "00001018", "end": "0000101f"},
        {"start": "00001030", "end": "00001037"},
        {"start": "00001050", "end": "0000105f"},
    ]
    assert len(res["skipped_overlaps"]) == 1
    assert res["skipped_overlaps"][0]["owner_function"] == "other_fn"


# ---- 4. tools/operations.py ------------------------------------------------------------------


def test_memory_search_enriches_hits_with_function_and_next_start_address(tmp_path: Path) -> None:
    # 4a. Mirror fast path + SQLite search_index lookup
    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "00400000\tmy_target_fn\t0\t0\tvoid my_target_fn(void)\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "idx.sqlite"
    search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv)

    bin_path = tmp_path / "mem.bin"
    meta_path = tmp_path / "mem.meta.json"
    raw = b"\x00\x00\xde\xad\x00\xde\xad\x00"
    bin_path.write_bytes(raw)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(raw),
                "blocks": [{"start": "00400000", "size": len(raw), "file_offset": 0}],
            }
        ),
        encoding="utf-8",
    )
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00400000", size=len(raw), file_offset=0),),
        len(raw),
    )

    class _MirrorWS:
        def get(self, _pid: str):
            raise AssertionError("should not call workspace.get on mirror fast-path")

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def search_index_path(self, _pid: str) -> Path:
            return db_path

    try:
        reg = ToolRegistry(max_default_tools=None)
        operations.register_operation_tools(reg, _MirrorWS(), object(), lambda _p: {})  # type: ignore[arg-type]
        search = {t.name: t.handler for t in reg.all_tools()}["memory_search"]

        first = search("p1", "dead", max_results=1)
        assert first["matches"] == ["00400002"]
        assert first["next_start_address"] == "00400003"
        assert first["hits"] == [
            {
                "address": "00400002",
                "function": "my_target_fn",
                "entry_point": "00400000",
            }
        ]
    finally:
        mirror.close()


# ---- 5. tools/binary.py ----------------------------------------------------------------------


def test_objc_classes_filters_and_paginates_before_method_decoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decoded_methods_for: list[str] = []

    class _Method:
        def __init__(self, name: str, impl: int) -> None:
            self._name = name
            self._impl = impl

        def getName(self) -> str:
            return self._name

        def getImplementation(self) -> int:
            return self._impl

        def getTypes(self) -> str:
            return "v16@0:8"

    class _MethodList:
        def __init__(self, methods: list[_Method]) -> None:
            self._methods = methods

        def getMethods(self) -> list[_Method]:
            return self._methods

    class _ClassData:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

        def getBaseProtocols(self) -> None:
            return None

        def getBaseMethods(self) -> _MethodList:
            decoded_methods_for.append(self._name)
            return _MethodList([_Method(f"{self._name}_run", 0x1000)])

    class _ClassEntry:
        def __init__(self, name: str) -> None:
            self._data = _ClassData(name)

        def getData(self) -> _ClassData:
            return self._data

        def getSuperClass(self) -> None:
            return None

        def getISA(self) -> Any:
            decoded_methods_for.append(f"meta:{self._data.getName()}")
            return None

    entries = [_ClassEntry(f"NoiseClass{i}") for i in range(50)] + [
        _ClassEntry("TargetAuthManager"),
        _ClassEntry("TargetTokenStore"),
    ]

    class _Metadata:
        def getClasses(self) -> list[_ClassEntry]:
            return entries

        def getProtocols(self) -> list[Any]:
            return []

        def getCategories(self) -> list[Any]:
            return []

        def close(self) -> None:
            pass

    class _Program:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

    class _WS:
        def __init__(self) -> None:
            self.cache: dict[tuple[str, str], Any] = {}

        def get(self, _pid: str) -> _API:
            return _API()

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            k = (pid, key)
            if k not in self.cache:
                self.cache[k] = loader()
            return self.cache[k]

    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _ws, _prog: _Metadata())
    monkeypatch.setattr(binary, "_build_chained_fixup_context", lambda *_a, **_kw: None)

    reg = ToolRegistry()
    binary.register_binary_tools(reg, _WS())  # type: ignore[arg-type]
    objc_classes = {t.name: t.handler for t in reg.all_tools()}["objc_classes"]

    result = objc_classes("p1", contains="Target", offset=0, limit=1)
    assert len(result) == 1
    assert result[0]["name"] == "TargetAuthManager"
    assert result[0]["instance_methods"][0]["selector"] == "TargetAuthManager_run"
    # Critical: ONLY TargetAuthManager had its methods/metaclass decoded — ZERO NoiseClass* decoded!
    assert decoded_methods_for == ["meta:TargetAuthManager", "TargetAuthManager"]
