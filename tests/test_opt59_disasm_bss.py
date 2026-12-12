"""Opt-59: disassemble_range large-range chunking + structured extract, mapped
uninitialized (.bss) zero-fill memory_read, and bounded imports_resolve scans."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import navigation, triage
from ghidra_mcp.tools.navigation import ToolInputError


class _Addr:
    def __init__(self, offset: int) -> None:
        self.offset = int(offset)

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta))

    def subtract(self, other: _Addr) -> int:
        return self.offset - other.offset

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class _Insn:
    def __init__(self, addr: _Addr, mnemonic: str, operands: str) -> None:
        self._addr = addr
        self._mnemonic = mnemonic
        self._text = f"{mnemonic} {operands}".strip()

    def getLength(self) -> int:
        return 4

    def getAddress(self) -> _Addr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getBytes(self) -> bytes:
        return b"\x00\x00\x00\x94"

    def getFlowType(self) -> str:
        return "FALL_THROUGH"

    def __str__(self) -> str:
        return self._text


class _Block:
    def __init__(self, name: str, start: int, end: int, initialized: bool = True) -> None:
        self._name = name
        self._start = start
        self._end = end
        self._init = initialized

    def contains(self, addr: _Addr) -> bool:
        return self._start <= addr.offset <= self._end

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _Addr:
        return _Addr(self._start)

    def getEnd(self) -> _Addr:
        return _Addr(self._end)

    def isInitialized(self) -> bool:
        return self._init


class _Memory:
    def __init__(self, blocks: list[_Block]) -> None:
        self._blocks = blocks

    def getBlock(self, addr: _Addr) -> _Block | None:
        return next((b for b in self._blocks if b.contains(addr)), None)


class MemoryAccessException(Exception):
    pass


class _Program:
    def __init__(self, blocks: list[_Block]) -> None:
        self._mem = _Memory(blocks)

    def getListing(self) -> Any:
        return SimpleNamespace(getInstructionAt=lambda _a: None)

    def getMemory(self) -> _Memory:
        return self._mem


class _API:
    def __init__(self, blocks: list[_Block]) -> None:
        self._prog = _Program(blocks)

    def getCurrentProgram(self) -> _Program:
        return self._prog

    def toAddr(self, value: Any) -> _Addr | None:
        cleaned = str(value).strip().lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        try:
            return _Addr(int(cleaned, 16))
        except ValueError:
            return None

    def getBytes(self, addr: _Addr, length: int) -> bytes:
        block = self._prog.getMemory().getBlock(addr)
        if block is None or not block.isInitialized():
            raise MemoryAccessException("Unable to read bytes")
        return bytes(length)


class _WS:
    def __init__(self, blocks: list[_Block]) -> None:
        self._api = _API(blocks)

    def get(self, _pid: str) -> _API:
        return self._api


class _Pseudo:
    """Every 64th instruction is a ``bl``; the rest are ``add``."""

    def disassemble(self, addr: _Addr) -> _Insn:
        if (addr.offset // 4) % 64 == 3:
            return _Insn(addr, "bl", f"0x{addr.offset + 0x1000:x}")
        return _Insn(addr, "add", "x0, x0, #1")


def _tools(monkeypatch: pytest.MonkeyPatch, blocks: list[_Block]) -> dict[str, Any]:
    monkeypatch.setattr(navigation, "_new_pseudo_disassembler", lambda _p: _Pseudo())
    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS(blocks))  # type: ignore[arg-type]
    return {t.name: t.handler for t in reg.all_tools()}


_TEXT = [_Block(".text", 0x100000, 0x100000 + 0x40000 - 1)]


def test_disassemble_range_64k_unfiltered_bounded_with_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    dis = _tools(monkeypatch, _TEXT)["disassemble_range"]
    res = dis("p1", "0x100000", length=65536)
    assert res["length"] == 65536
    assert res["max_instructions"] == 2000
    assert res["count"] == 2000
    assert res["truncated"] is True
    assert res["complete"] is False
    assert res["next_address"] == f"{0x100000 + 2000 * 4:08x}"
    assert "filter_pattern" in res["hint"] and "call_sites" in res["hint"]

    with pytest.raises(ToolInputError, match="65536"):
        dis("p1", "0x100000", length=65537)


def test_disassemble_range_128k_extract_returns_calls_with_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dis = _tools(monkeypatch, _TEXT)["disassemble_range"]
    res = dis(
        "p1", "0x100000", length=131072, extract={"mnemonics": ["BL"], "window": 1}
    )
    assert res["complete"] is True
    assert res["bytes_disassembled"] == 131072
    assert res["total_instructions_scanned"] == 131072 // 4
    assert res["chunks"] == 8
    assert res["match_count"] == 200  # default max_matches
    res = dis(
        "p1",
        "0x100000",
        length=131072,
        extract={"mnemonics": ["bl"], "window": 1, "max_matches": 1000},
    )
    assert res["match_count"] == (131072 // 4) // 64 == 512
    assert res["matches_truncated"] is False
    # default max_matches=200 caps match collection
    res = dis(
        "p1",
        "0x100000",
        length_bytes=131072,
        extract={"mnemonics": ["bl"], "window": 1, "max_matches": 500},
    )
    assert res["match_count"] == 500
    assert res["matches_truncated"] is True
    first = res["matches"][0]
    assert first["mnemonic"] == "bl"
    assert first["address"] == f"{0x100000 + 12:08x}"
    assert len(first["context"]) == 3
    assert first["context"][1].endswith(first["text"])
    # returned rows = matches + window context, capped at max_instructions (2000 default)
    assert res["count"] == 1500
    assert all(row["mnemonic"] in {"bl", "add"} for row in res["instructions"])

    with pytest.raises(ToolInputError, match="131072"):
        dis("p1", "0x100000", length=131073, extract={"mnemonics": ["bl"]})


def test_disassemble_range_extract_default_cap_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    dis = _tools(monkeypatch, _TEXT)["disassemble_range"]
    res = dis("p1", "0x100000", length=131072, extract={"mnemonics": ["bl", "blr"]})
    assert res["match_count"] == 200
    assert res["matches_truncated"] is True
    assert "hint" not in res or "max_instructions" in res["hint"]

    for bad in (
        "bl",
        {"mnemonics": []},
        {"mnemonics": ["(a+)+$"]},
        {"mnemonics": ["bl"], "window": 11},
        {"mnemonics": ["bl"], "max_matches": 0},
        {"mnemonics": ["bl"], "bogus": 1},
    ):
        with pytest.raises(ToolInputError):
            dis("p1", "0x100000", length=64, extract=bad)


def test_disassemble_range_filter_pattern_allows_128k_and_caps_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dis = _tools(monkeypatch, _TEXT)["disassemble_range"]
    res = dis("p1", "0x100000", length=131072, filter_pattern=r"^add", context_lines=0)
    assert res["matched_count"] == 32768 - 512
    assert res["count"] == 2000
    assert res["truncated"] is True
    last = int(res["instructions"][-1]["address"], 16)
    assert res["next_address"] == f"{last + 4:08x}"
    assert "max_instructions" in res["hint"]


def test_memory_read_bss_zero_fill_and_unmapped_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    blocks = [
        _Block(".data", 0x200000, 0x200fff),
        _Block(".bss", 0x300000, 0x3000ff, initialized=False),
    ]
    read = _tools(monkeypatch, blocks)["memory_read"]

    ok = read("p1", "0x200010", 8)
    assert ok["hex"] == "00" * 8
    assert "zero_filled" not in ok

    bss = read("p1", "0x300010", 16)
    assert bss["hex"] == "00" * 16
    assert bss["length"] == 16
    assert bss["initialized"] is False
    assert bss["zero_filled"] is True
    assert bss["block_name"] == ".bss"
    assert ".bss" in bss["note"]

    tail = read("p1", "0x3000f8", 64)
    assert tail["length"] == 8
    assert tail["truncated_at_block_end"] is True

    with pytest.raises(ToolInputError):
        read("p1", "0x900000", 8)


def _import_location(name: str) -> SimpleNamespace:
    return SimpleNamespace(
        getLabel=lambda: name,
        getLibraryName=lambda: "libfoo.so",
        getAddress=lambda: None,
        getExternalSpaceAddress=lambda: None,
        getOriginalImportedName=lambda: None,
        isFunction=lambda: True,
    )


def test_imports_resolve_unfiltered_scan_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    program = SimpleNamespace(
        getExecutableFormat=lambda: "Executable and Linking Format (ELF)",
        getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"),
        getDefaultPointerSize=lambda: 8,
    )

    class Workspace:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: program)

        def source_of(self, _pid: str) -> dict[str, Any]:
            return {"file_id": "F", "member": "lib/arm64-v8a/libapp.so"}

        def list_open(self, parent: Any = None) -> list[dict[str, Any]]:
            return []

    pulled: list[int] = []

    def imports(_p: Any) -> Any:
        for i in range(5000):
            pulled.append(i)
            yield _import_location(f"sym_{i}")

    monkeypatch.setattr(triage, "_imports", imports)
    monkeypatch.setattr(triage, "_linked_libraries", lambda _p, _fmt: [])
    monkeypatch.setattr(triage, "_soname", lambda _p: None)
    reg = ToolRegistry()
    triage.register_triage_tools(reg, Workspace(), SimpleNamespace(active_job_for=lambda _p: None))
    handler = {t.name: t.handler for t in reg.enabled_tools()}["imports_resolve"]

    report = handler("p1", None)
    assert report["imports_total"] == 500
    assert report["truncated"] is True
    assert report["imports_truncated"] is True
    assert "names" in report["hint"]
    assert len(pulled) <= 501

    pulled.clear()
    small = handler("p1", None, max_symbols=10)
    assert small["imports_total"] == 10 and small["truncated"] is True

    named = handler("p1", names=["sym_4999"])
    assert named["imports_total"] == 1
    assert named["truncated"] is False
    assert "hint" not in named

    with pytest.raises(Exception):
        handler("p1", None, max_symbols=0)
