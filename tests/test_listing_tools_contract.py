import asyncio
from dataclasses import dataclass
from pathlib import Path

import pytest

from ghidra_mcp.registry import ToolRegistry


@dataclass
class FakeInstruction:
    address: str
    mnemonic: str
    operands: tuple[str, ...]
    length: int

    def getAddress(self) -> "FakeAddress":
        return FakeAddress(self.address)

    def getMnemonicString(self) -> str:
        return self.mnemonic

    def getNumOperands(self) -> int:
        return len(self.operands)

    def getDefaultOperandRepresentation(self, index: int) -> str:
        return self.operands[index]

    def getLength(self) -> int:
        return self.length

    def getFlowType(self) -> object:
        return type("FlowType", (), {"isComputed": lambda _self: False})()


class FakeAddress(str):
    def add(self, offset: int) -> "FakeAddress":
        return FakeAddress(f"{int(self, 16) + offset:08x}")

    def subtract(self, other: object) -> int:
        return int(self, 16) - int(str(other), 16)

    def getAddressSpace(self) -> str:
        return "ram"

    def getOffset(self) -> int:
        return int(self, 16)


class OtherSpaceAddress(FakeAddress):
    def getAddressSpace(self) -> str:
        return "other"


@dataclass
class FakeSymbol:
    name: str
    address: str

    def getName(self) -> str:
        return self.name

    def getAddress(self) -> str:
        return self.address

    def getSymbolType(self) -> str:
        return "Function"

    def getSource(self) -> str:
        return "ANALYSIS"

    def isPrimary(self) -> bool:
        return True


@dataclass
class FakeReference:
    source: str
    target: str

    def getFromAddress(self) -> str:
        return self.source

    def getToAddress(self) -> str:
        return self.target

    def getReferenceType(self) -> object:
        return type(
            "ReferenceType",
            (),
            {
                "__str__": lambda _self: "UNCONDITIONAL_CALL",
                "isFlow": lambda _self: True,
            },
        )()

    def getOperandIndex(self) -> int:
        return 0

    def isPrimary(self) -> bool:
        return True

    def getSource(self) -> str:
        return "ANALYSIS"


@dataclass
class FakeData:
    address: str
    value: str

    def hasStringValue(self) -> bool:
        return True

    def getAddress(self) -> str:
        return self.address

    def getLength(self) -> int:
        return len(self.value) + 1

    def getDataType(self) -> str:
        return "string"

    def getDefaultValueRepresentation(self) -> str:
        return f'"{self.value}"'


class FakeListing:
    def getInstructions(self, *args: object) -> list[FakeInstruction]:
        assert args in (
            (True,),
            (FakeAddress("00400010"), True),
            (FakeAddress("00400008"), True),
            (OtherSpaceAddress("00000008"), True),
        )
        return [FakeInstruction("00400010", "MOV", ("EAX", "EBX"), 2)]

    def getDefinedData(self, forward: bool) -> list[FakeData]:
        assert forward is True
        return [FakeData("00401000", "hello")]

    def getInstructionAt(self, address: FakeAddress) -> FakeInstruction | None:
        return (
            None
            if str(address) == "00400008"
            else FakeInstruction(str(address), "MOV", ("EAX", "EBX"), 2)
        )

    def getInstructionContaining(self, address: FakeAddress) -> object | None:
        return self.getInstructionAt(address)

    def getDefinedDataContaining(self, _address: FakeAddress) -> object | None:
        return None


class FakeSymbolTable:
    def getAllSymbols(self, include_dynamic: bool) -> list[FakeSymbol]:
        assert include_dynamic is True
        return [FakeSymbol("entry", "00400010")]


class FakeReferenceManager:
    def getReferencesFrom(self, address: str) -> list[FakeReference]:
        return [FakeReference(address, "00400030")]

    def getReferencesTo(self, address: str) -> list[FakeReference]:
        return [FakeReference("00400008", address)]


class FakeProgram:
    def getListing(self) -> FakeListing:
        return FakeListing()

    def getSymbolTable(self) -> FakeSymbolTable:
        return FakeSymbolTable()

    def getReferenceManager(self) -> FakeReferenceManager:
        return FakeReferenceManager()

    def getLanguage(self) -> object:
        return type("Language", (), {"getInstructionAlignment": lambda _self: 4})()


class FakeAPI:
    def getCurrentProgram(self) -> FakeProgram:
        return FakeProgram()

    def toAddr(self, address: str) -> str | None:
        return FakeAddress(address) if address.startswith("0040") else None


class FakeWorkspace:
    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "program-1"
        return FakeAPI()


def test_references_list_exposes_direction_enum_in_mcp_input_schema(transfer) -> None:
    from ghidra_mcp.server import create_mcp_app
    from ghidra_mcp.tools.listing import register_listing_tools

    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tools = asyncio.run(
        create_mcp_app(registry, host="127.0.0.1", port=8765, transfer=transfer).list_tools()
    )
    references_list = next(tool for tool in tools if tool.name == "references_list")

    assert references_list.inputSchema["properties"]["direction"]["enum"] == [
        "from",
        "to",
        "both",
    ]


def test_listing_tools_return_stable_json_contracts() -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    assert list(tools) == ["instructions_list", "symbols_list", "references_list", "strings_list"]
    assert tools["instructions_list"]("program-1", address="00400010") == {
        "requested_address": "00400010",
        "effective_address": "00400010",
        "returned_start_address": "00400010",
        "exact_start": True,
        "skipped_bytes": 0,
        "instructions": [
            {
                "address": "00400010",
                "mnemonic": "MOV",
                "operands": ["EAX", "EBX"],
                "text": "MOV EAX, EBX",
                "length": 2,
            }
        ],
    }
    assert tools["symbols_list"]("program-1") == [
        {
            "name": "entry",
            "address": "00400010",
            "type": "Function",
            "source": "ANALYSIS",
            "primary": True,
        }
    ]
    assert tools["references_list"]("program-1", "00400010", direction="both") == {
        "requested_address": "00400010",
        "references": [
            {
                "from": "00400010",
                "to": "00400030",
                "type": "UNCONDITIONAL_CALL",
                "operand_index": 0,
                "primary": True,
                "direction": "from",
                "provenance": "ghidra_reference_manager",
                "source": "ANALYSIS",
                "confidence": "high",
            },
            {
                "from": "00400008",
                "to": "00400010",
                "type": "UNCONDITIONAL_CALL",
                "operand_index": 0,
                "primary": True,
                "direction": "to",
                "provenance": "ghidra_reference_manager",
                "source": "ANALYSIS",
                "confidence": "high",
            },
        ],
        "coverage": {"mode": "listing_only", "scan": None},
        "coverage_model": "ghidra_reference_manager_depends_on_defined_listing",
        "notes": ["ghidra_reference_manager_depends_on_defined_listing"],
        "incomplete": False,
        "incomplete_reasons": [],
        "truncated": False,
    }
    assert tools["strings_list"]("program-1", contains="ell") == [
        {"address": "00401000", "length": 6, "data_type": "string", "value": '"hello"'}
    ]


def test_listing_tools_validate_direction_address_and_page_size() -> None:
    from ghidra_mcp.tools.listing import ToolInputError, register_listing_tools

    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    with pytest.raises(ToolInputError, match="limit"):
        tools["instructions_list"]("program-1", limit=0)
    with pytest.raises(ToolInputError, match="direction"):
        tools["references_list"]("program-1", "00400010", direction="sideways")
    with pytest.raises(ToolInputError, match="地址"):
        tools["references_list"]("program-1", "invalid")


def test_instructions_list_reports_when_ghidra_advances_to_defined_instruction() -> None:
    from ghidra_mcp.tools.listing import ToolInputError, register_listing_tools

    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["instructions_list"]

    assert tool("program-1", address="00400008") == {
        "requested_address": "00400008",
        "effective_address": "00400010",
        "returned_start_address": "00400010",
        "exact_start": False,
        "skipped_bytes": 8,
        "instructions": [
            {
                "address": "00400010",
                "mnemonic": "MOV",
                "operands": ["EAX", "EBX"],
                "text": "MOV EAX, EBX",
                "length": 2,
            }
        ],
    }
    with pytest.raises(ToolInputError, match="下一条已定义指令.*00400010"):
        tool("program-1", address="00400008", require_exact_start=True)


def test_instructions_list_does_not_subtract_addresses_from_different_spaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    monkeypatch.setattr(FakeAPI, "toAddr", lambda _self, _value: OtherSpaceAddress("00000008"))
    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["instructions_list"]

    result = tool("program-1", address="other:00000008")

    assert result["requested_address"] == "00000008"
    assert result["effective_address"] == "00400010"
    assert result["exact_start"] is False
    assert result["skipped_bytes"] is None


def test_listing_page_does_not_consume_past_requested_window() -> None:
    from ghidra_mcp.tools.listing import _page

    def guarded():
        yield "skip"
        yield "first"
        yield "second"
        raise AssertionError("分页读取越过 offset + limit")

    assert _page(guarded(), offset=1, limit=2) == ["first", "second"]


def test_references_stop_after_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    def guarded_from(_self, address):
        yield FakeReference(address, "00400030")
        yield FakeReference(address, "00400034")
        raise AssertionError("引用读取越过 limit")

    def forbidden_to(_self, _address):
        raise AssertionError("已有足够结果后不应读取另一方向")

    monkeypatch.setattr(FakeReferenceManager, "getReferencesFrom", guarded_from)
    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", forbidden_to)
    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    result = tools["references_list"]("program-1", "00400010", limit=1)
    assert len(result["references"]) == 1
    assert result["truncated"] is True


def test_references_scan_undefined_instructions_for_direct_flows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import listing

    class FakePseudoInstruction:
        def getDefaultFlows(self) -> tuple[FakeAddress, ...]:
            return (FakeAddress("00400010"),)

        def getFlowType(self) -> str:
            return "UNCONDITIONAL_JUMP"

    class FakePseudoDisassembler:
        def disassemble(self, address: FakeAddress) -> FakePseudoInstruction:
            assert str(address) == "00400008"
            return FakePseudoInstruction()

    monkeypatch.setattr(
        listing, "_new_pseudo_disassembler", lambda _program: FakePseudoDisassembler()
    )
    monkeypatch.setattr(
        FakeReferenceManager,
        "getReferencesTo",
        lambda _self, address: [FakeReference("00400004", address)],
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool(
        "program-1",
        "00400010",
        direction="to",
        scan_start="00400008",
        scan_end="0040000c",
    )

    assert result["references"] == [
        {
            "from": "00400004",
            "to": "00400010",
            "type": "UNCONDITIONAL_CALL",
            "operand_index": 0,
            "primary": True,
            "direction": "to",
            "provenance": "ghidra_reference_manager",
            "source": "ANALYSIS",
            "confidence": "high",
        },
        {
            "from": "00400008",
            "to": "00400010",
            "type": "UNCONDITIONAL_JUMP",
            "operand_index": -1,
            "primary": False,
            "direction": "to",
            "provenance": "pseudo_disassembly",
            "source": "PSEUDO_DISASSEMBLY",
            "confidence": "inferred",
        },
    ]
    assert result["coverage"] == {
        "mode": "listing_and_pseudo_disassembly",
        "scan": {
            "start": "00400008",
            "end": "0040000c",
            "instruction_alignment": 4,
            "candidate_addresses": 2,
            "scanned_addresses": 2,
            "decoded_instructions": 1,
            "decode_failures": 0,
            "complete": True,
        },
    }
    assert result["incomplete"] is False
    assert result["incomplete_reasons"] == []
    assert result["coverage_model"] == "ghidra_reference_manager_depends_on_defined_listing"
    assert result["notes"] == [
        "ghidra_reference_manager_depends_on_defined_listing",
        "pseudo_scan_is_explicit_range_only",
    ]


def test_references_scan_counts_null_decode_as_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import listing

    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _address: [])
    monkeypatch.setattr(
        listing,
        "_new_pseudo_disassembler",
        lambda _program: type(
            "NullPseudoDisassembler",
            (),
            {"disassemble": lambda _self, _address: None},
        )(),
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool(
        "program-1",
        "00400010",
        direction="to",
        scan_start="00400008",
        scan_end="00400008",
    )

    assert result["references"] == []
    assert result["coverage"]["scan"]["decoded_instructions"] == 0
    assert result["coverage"]["scan"]["decode_failures"] == 1
    assert result["coverage"]["scan"]["complete"] is False


def test_references_scan_rejects_more_than_65536_candidates() -> None:
    from ghidra_mcp.tools import listing
    from ghidra_mcp.tools.navigation import ToolInputError

    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    with pytest.raises(ToolInputError, match="65536"):
        tool(
            "program-1",
            "00400010",
            direction="to",
            scan_start="004000000",
            scan_end="004040000",
        )


def test_references_scan_stops_when_result_limit_is_reached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import listing

    calls = 0

    class FakePseudoInstruction:
        def getDefaultFlows(self) -> tuple[FakeAddress, ...]:
            return (FakeAddress("00400010"),)

        def getFlowType(self) -> str:
            return "UNCONDITIONAL_JUMP"

    class CountingPseudoDisassembler:
        def disassemble(self, _address: FakeAddress) -> FakePseudoInstruction:
            nonlocal calls
            calls += 1
            return FakePseudoInstruction()

    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _address: [])
    monkeypatch.setattr(
        listing,
        "_new_pseudo_disassembler",
        lambda _program: CountingPseudoDisassembler(),
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool(
        "program-1",
        "00400010",
        direction="to",
        limit=1,
        scan_start="00400008",
        scan_end="0040000c",
    )

    assert calls == 1
    assert result["truncated"] is True
    assert result["coverage"]["scan"]["scanned_addresses"] == 1
    assert result["coverage"]["scan"]["complete"] is False


def test_references_report_reference_source_without_overstating_provenance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import listing

    computed_instruction = type(
        "ComputedInstruction",
        (),
        {"getFlowType": lambda _self: type("Flow", (), {"isComputed": lambda _self: True})()},
    )()
    monkeypatch.setattr(
        FakeListing,
        "getInstructionContaining",
        lambda _self, _address: computed_instruction,
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool("program-1", "00400010", direction="to")

    assert result["references"][0]["provenance"] == "ghidra_reference_manager"
    assert result["references"][0]["source"] == "ANALYSIS"
    assert result["references"][0]["confidence"] == "inferred"


def test_references_scan_skips_instruction_offcuts_and_defined_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools import listing

    monkeypatch.setattr(FakeListing, "getInstructionAt", lambda _self, _address: None)
    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _address: [])
    monkeypatch.setattr(
        FakeListing,
        "getInstructionContaining",
        lambda _self, address: object() if str(address) == "00400008" else None,
    )
    monkeypatch.setattr(
        FakeListing,
        "getDefinedDataContaining",
        lambda _self, address: object() if str(address) == "0040000c" else None,
    )
    monkeypatch.setattr(
        listing,
        "_new_pseudo_disassembler",
        lambda _program: type(
            "ForbiddenPseudoDisassembler",
            (),
            {"disassemble": lambda _self, _address: pytest.fail("offcut/data 不得解码")},
        )(),
    )
    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool(
        "program-1",
        "00400010",
        direction="to",
        scan_start="00400008",
        scan_end="0040000c",
    )

    assert result["coverage"]["scan"]["decoded_instructions"] == 0


def test_references_scan_rejects_unaligned_range() -> None:
    from ghidra_mcp.tools import listing
    from ghidra_mcp.tools.navigation import ToolInputError

    registry = ToolRegistry()
    listing.register_listing_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    with pytest.raises(ToolInputError, match="对齐"):
        tool(
            "program-1",
            "00400010",
            direction="to",
            scan_start="00400009",
            scan_end="00400010",
        )


def test_symbols_list_uses_cached_artifact_and_preserves_case_sensitive_contains() -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    scans = 0
    cache: dict[tuple[str, str], object] = {}

    class CountingSymbolTable:
        def getAllSymbols(self, include_dynamic: bool) -> list[FakeSymbol]:
            nonlocal scans
            assert include_dynamic is True
            scans += 1
            return [
                FakeSymbol("EntryPoint", "00400010"),
                FakeSymbol("entry_helper", "00400020"),
                FakeSymbol("worker", "00400030"),
            ]

    class CountingProgram(FakeProgram):
        def getSymbolTable(self) -> CountingSymbolTable:
            return CountingSymbolTable()

    class CountingAPI(FakeAPI):
        def getCurrentProgram(self) -> CountingProgram:
            return CountingProgram()

    class CachingWorkspace:
        def get(self, program_id: str) -> CountingAPI:
            assert program_id == "program-1"
            return CountingAPI()

        def cached_artifact(self, program_id: str, key: str, loader):
            cache_key = (program_id, key)
            if cache_key not in cache:
                cache[cache_key] = loader()
            return cache[cache_key]

    registry = ToolRegistry()
    register_listing_tools(registry, CachingWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["symbols_list"]

    page = tool("program-1", offset=1, limit=2)
    assert [row["name"] for row in page] == ["entry_helper", "worker"]
    assert tool("program-1", contains="Entry") == [
        {
            "name": "EntryPoint",
            "address": "00400010",
            "type": "Function",
            "source": "ANALYSIS",
            "primary": True,
        }
    ]
    assert [row["name"] for row in tool("program-1", contains="entry")] == ["entry_helper"]
    assert scans == 1
    assert ("program-1", "symbols_index") in cache


@pytest.mark.parametrize("profile", ["fast", "fast+overrides"])
@pytest.mark.parametrize("direction", ["to", "both"])
def test_references_list_attaches_fast_profile_hint_when_empty(
    monkeypatch: pytest.MonkeyPatch, profile: str, direction: str
) -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    monkeypatch.setattr(FakeReferenceManager, "getReferencesFrom", lambda _self, _addr: [])
    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _addr: [])

    class FastWorkspace(FakeWorkspace):
        def analysis_state(self, program_id: str) -> dict[str, str | None]:
            assert program_id == "program-1"
            return {"analysis_profile": profile, "objc_messages": "pending"}

    registry = ToolRegistry()
    register_listing_tools(registry, FastWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

    result = tool("program-1", "00400010", direction=direction)
    assert result["references"] == []
    assert "hint" in result
    hint = str(result["hint"])
    assert "Basic Constant Reference Analyzer" in hint
    assert 'analyzer_run(analyzer="Basic Constant Reference Analyzer")' in hint
    assert 'analysis_start(profile="full")' in hint


def test_references_list_omits_hint_for_from_nonempty_or_full_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.tools.listing import register_listing_tools

    class ProfileWorkspace(FakeWorkspace):
        def __init__(self, profile: str | None) -> None:
            self.profile = profile

        def analysis_state(self, _program_id: str) -> dict[str, str | None]:
            return {"analysis_profile": self.profile, "objc_messages": "resolved"}

    # Non-empty references under fast profile -> no hint
    registry = ToolRegistry()
    register_listing_tools(registry, ProfileWorkspace("fast"))
    fast_tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]
    assert "hint" not in fast_tool("program-1", "00400010", direction="to")

    # Empty references with direction="from" under fast profile -> no hint
    monkeypatch.setattr(FakeReferenceManager, "getReferencesFrom", lambda _self, _addr: [])
    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _addr: [])
    assert "hint" not in fast_tool("program-1", "00400010", direction="from")

    # Empty references under full or None profile -> no hint
    for profile in ("full", None):
        reg = ToolRegistry()
        register_listing_tools(reg, ProfileWorkspace(profile))
        tool = {item.name: item.handler for item in reg.enabled_tools()}["references_list"]
        assert "hint" not in tool("program-1", "00400010", direction="to")


def test_references_list_fast_profile_arm64_and_xref_cache_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import xref_cache
    from ghidra_mcp.tools.listing import (
        _FAST_PROFILE_ARM64_XREF_HINT,
        _FAST_PROFILE_XREF_CACHE_HINT,
        register_listing_tools,
    )

    monkeypatch.setattr(FakeReferenceManager, "getReferencesFrom", lambda _self, _addr: [])
    monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _addr: [])

    class Arm64Program(FakeProgram):
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

    class Arm64Api(FakeAPI):
        def __init__(self) -> None:
            self._program = Arm64Program()

        def getCurrentProgram(self):
            return self._program

    class Arm64FastWorkspace(FakeWorkspace):
        def __init__(self, xref_path: Path | None = None) -> None:
            self._api = Arm64Api()
            self._xref_path = xref_path

        def get(self, program_id: str) -> FakeAPI:
            assert program_id == "program-1"
            return self._api

        def analysis_state(self, _program_id: str) -> dict[str, str | None]:
            return {"analysis_profile": "fast", "objc_messages": "pending"}

        def xref_cache_path(self, _program_id: str) -> Path | None:
            return self._xref_path

    # 1. ARM64 without .mcp_xrefs.bin -> ARM64-specific hint (does not steer to profile="full")
    reg1 = ToolRegistry()
    register_listing_tools(reg1, Arm64FastWorkspace(xref_path=None))
    tool1 = {item.name: item.handler for item in reg1.enabled_tools()}["references_list"]
    res1 = tool1("program-1", "00400010", direction="to")
    assert res1["hint"] == _FAST_PROFILE_ARM64_XREF_HINT
    assert 'analysis_start(profile="full")' not in str(res1["hint"])

    # 2. ARM64 with .mcp_xrefs.bin queried and empty -> xref-cache hint (avoids full-program rerun)
    xref_path = tmp_path / "prog.mcp_xrefs.bin"
    xref_cache.write_xref_cache(xref_path, [(0x00409999, 0x00401000, xref_cache.KIND_DATA)])
    reg2 = ToolRegistry()
    register_listing_tools(reg2, Arm64FastWorkspace(xref_path=xref_path))
    tool2 = {item.name: item.handler for item in reg2.enabled_tools()}["references_list"]
    res2 = tool2("program-1", "00400010", direction="to")
    assert res2["coverage"]["mode"] == "listing_and_xref_cache"
    assert res2["hint"] == _FAST_PROFILE_XREF_CACHE_HINT
    assert 'analysis_start(profile="full")' not in str(res2["hint"])


def test_strings_list_match_modes_and_case_sensitivity(transfer) -> None:
    from ghidra_mcp.server import create_mcp_app
    from ghidra_mcp.tools.listing import ToolInputError, register_listing_tools

    rows_data = [
        FakeData("00401000", "Hello"),
        FakeData("00401010", "hello_world"),
        FakeData("00401020", "say_hello"),
        FakeData("00401030", "WORLD"),
    ]
    scans = 0
    cache: dict[str, tuple[dict[str, object], ...]] = {}

    class MultiStringListing(FakeListing):
        def getDefinedData(self, forward: bool) -> list[FakeData]:
            nonlocal scans
            assert forward is True
            scans += 1
            return rows_data

    class MultiStringProgram(FakeProgram):
        def getListing(self) -> MultiStringListing:
            return MultiStringListing()

    class MultiStringAPI(FakeAPI):
        def getCurrentProgram(self) -> MultiStringProgram:
            return MultiStringProgram()

    class CachedStringsWorkspace:
        def get(self, program_id: str) -> MultiStringAPI:
            assert program_id == "program-1"
            return MultiStringAPI()

        def cached_strings(self, program_id: str, loader):
            if program_id not in cache:
                cache[program_id] = loader()
            return cache[program_id]

    class UncachedStringsWorkspace:
        def get(self, program_id: str) -> MultiStringAPI:
            assert program_id == "program-1"
            return MultiStringAPI()

    for workspace_obj in (CachedStringsWorkspace(), UncachedStringsWorkspace()):
        registry = ToolRegistry()
        register_listing_tools(registry, workspace_obj)
        tool = {item.name: item.handler for item in registry.enabled_tools()}["strings_list"]

        # Default contains + case_sensitive=True
        assert [r["value"] for r in tool("program-1", contains="hello")] == [
            '"hello_world"',
            '"say_hello"',
        ]
        # contains + case_sensitive=False
        assert [r["value"] for r in tool("program-1", contains="hello", case_sensitive=False)] == [
            '"Hello"',
            '"hello_world"',
            '"say_hello"',
        ]
        # exact strips outer quotes
        assert [r["value"] for r in tool("program-1", contains="Hello", match_mode="exact")] == [
            '"Hello"'
        ]
        assert [
            r["value"]
            for r in tool("program-1", contains="hello", match_mode="exact", case_sensitive=False)
        ] == ['"Hello"']
        # prefix strips outer quotes
        assert [r["value"] for r in tool("program-1", contains="hello", match_mode="prefix")] == [
            '"hello_world"'
        ]
        assert [
            r["value"]
            for r in tool("program-1", contains="hello", match_mode="prefix", case_sensitive=False)
        ] == ['"Hello"', '"hello_world"']
        # suffix strips outer quotes
        assert [r["value"] for r in tool("program-1", contains="world", match_mode="suffix")] == [
            '"hello_world"'
        ]
        assert [
            r["value"]
            for r in tool("program-1", contains="world", match_mode="suffix", case_sensitive=False)
        ] == ['"hello_world"', '"WORLD"']
        # regex supports anchors on unquoted value and case_sensitive flag
        assert [
            r["value"] for r in tool("program-1", contains=r"^hello_.*$", match_mode="regex")
        ] == ['"hello_world"']
        assert [
            r["value"]
            for r in tool(
                "program-1", contains=r"^world$", match_mode="regex", case_sensitive=False
            )
        ] == ['"WORLD"']
        # Validation errors
        with pytest.raises(ToolInputError, match="match_mode"):
            tool("program-1", contains="hello", match_mode="glob")
        with pytest.raises(ToolInputError, match="正则"):
            tool("program-1", contains="[unclosed", match_mode="regex")

    # Verify MCP schema exposes match_mode enum
    registry = ToolRegistry()
    register_listing_tools(registry, FakeWorkspace())
    mcp_tools = asyncio.run(
        create_mcp_app(registry, host="127.0.0.1", port=8765, transfer=transfer).list_tools()
    )
    strings_tool = next(t for t in mcp_tools if t.name == "strings_list")
    assert strings_tool.inputSchema["properties"]["match_mode"]["enum"] == [
        "contains",
        "exact",
        "prefix",
        "suffix",
        "regex",
    ]
    assert scans >= 1


def _encode_arm64_adr(rd: int, pc: int, target: int) -> int:
    delta = target - pc
    assert -(1 << 20) <= delta < (1 << 20)
    imm21 = delta & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_arm64_adrp(rd: int, pc: int, target_addr: int) -> int:
    page_delta = ((target_addr & ~0xFFF) - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= page_delta < (1 << 20)
    imm21 = page_delta & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_arm64_add_imm(rd: int, rn: int, imm12: int, *, shift12: bool = False) -> int:
    sh = 1 if shift12 else 0
    return 0x91000000 | (sh << 22) | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _encode_arm64_ldr_uoff(
    rt: int, rn: int, offset: int, *, size: int = 3, v_bit: int = 0, opc: int = 1
) -> int:
    scale = 4 if (v_bit and opc >= 2) else size
    assert offset % (1 << scale) == 0
    imm12 = (offset >> scale) & 0xFFF
    return (
        ((size & 3) << 30)
        | 0x39000000
        | ((v_bit & 1) << 26)
        | ((opc & 3) << 22)
        | (imm12 << 10)
        | ((rn & 0x1F) << 5)
        | (rt & 0x1F)
    )


def _build_test_mirror(tmp_path, start_hex: str, words: list[int]):
    import json
    import struct

    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror

    raw = b"".join(struct.pack("<I", w) for w in words)
    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(raw)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(raw),
                "blocks": [{"start": start_hex, "size": len(raw), "file_offset": 0}],
            }
        ),
        encoding="utf-8",
    )
    return MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text=start_hex, size=len(raw), file_offset=0),),
        len(raw),
    )


def test_scan_arm64_adrp_refs_decodes_adrp_add_ldr_simd_and_adr(tmp_path) -> None:
    from ghidra_mcp.memory_cache import scan_arm64_adrp_refs

    base = 0x100004000
    target = 0x100008120  # page 0x100008000, offset 0x120 (16-byte aligned)
    nop = 0xD503201F
    ret = 0xD65F03C0

    words = [
        # 0x00: ADRP X0, #page(target); 0x04: ADD X0, X0, #0x120 -> match at +0x04
        _encode_arm64_adrp(0, base + 0x00, target),
        _encode_arm64_add_imm(0, 0, 0x120),
        # 0x08: ADD X1, X0, #0x120 -> X0 was invalidated by previous ADD, must NOT match
        _encode_arm64_add_imm(1, 0, 0x120),
        # 0x0c: ADRP X2, #page(target); 0x10: LDR X3, [X2, #0x120] -> match at +0x10
        _encode_arm64_adrp(2, base + 0x0C, target),
        _encode_arm64_ldr_uoff(3, 2, 0x120, size=3, v_bit=0, opc=1),
        # 0x14: LDR Q0, [X2, #0x120] (128-bit SIMD, V=1, size=0, opc=3) -> match at +0x14
        _encode_arm64_ldr_uoff(0, 2, 0x120, size=0, v_bit=1, opc=3),
        # 0x18: RET clears X2; 0x1c: ADD X4, X2, #0x120 -> must NOT match
        ret,
        _encode_arm64_add_imm(4, 2, 0x120),
        # 0x20: ADR X5, target -> match at +0x20
        _encode_arm64_adr(5, base + 0x20, target),
        # 0x24: ADRP X6, #page(target) followed by 17 NOPs then ADD -> expired (>16), must NOT match
        _encode_arm64_adrp(6, base + 0x24, target),
        *([nop] * 17),
        _encode_arm64_add_imm(6, 6, 0x120),
    ]
    mirror = _build_test_mirror(tmp_path, f"{base:09x}", words)
    try:
        scan_end = base + (len(words) - 1) * 4
        matches = scan_arm64_adrp_refs(mirror, target, base, scan_end, limit=10)
        assert matches is not None
        assert [m["from"] for m in matches] == [
            f"{base + 0x04:09x}",
            f"{base + 0x10:09x}",
            f"{base + 0x14:09x}",
            f"{base + 0x20:09x}",
        ]
        assert all(m["to"] == f"{target:09x}" for m in matches)
        assert all(m["type"] == "DATA" and m["source"] == "mmap_arm64_scan" for m in matches)

        # Limit stops early
        limited = scan_arm64_adrp_refs(mirror, target, base, scan_end, limit=2)
        assert limited is not None
        assert len(limited) == 2

        # Unmapped range returns None
        assert scan_arm64_adrp_refs(mirror, target, base, scan_end + 4, limit=10) is None
    finally:
        mirror.close()


def test_references_list_uses_mmap_arm64_scan_and_falls_back_cleanly(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.tools import listing

    base = 0x00400000
    target = 0x00402040
    words = [
        _encode_arm64_adrp(0, base + 0x00, target),
        _encode_arm64_add_imm(0, 0, 0x040),
        _encode_arm64_adr(1, base + 0x08, target),
    ]
    mirror = _build_test_mirror(tmp_path, f"{base:08x}", words)
    try:
        monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _addr: [])
        monkeypatch.setattr(
            listing,
            "_new_pseudo_disassembler",
            lambda _program: pytest.fail("AARCH64 + mirror 时不应回退到 Ghidra PseudoDisassembler"),
        )

        class Arm64Program(FakeProgram):
            def getLanguageID(self) -> str:
                return "AARCH64:LE:64:AppleSilicon"

        class Arm64API(FakeAPI):
            def getCurrentProgram(self) -> Arm64Program:
                return Arm64Program()

        class Arm64Workspace:
            def get(self, program_id: str) -> Arm64API:
                assert program_id == "program-1"
                return Arm64API()

            def get_memory_mirror(self, _program_id: str):
                return mirror

        registry = ToolRegistry()
        listing.register_listing_tools(registry, Arm64Workspace())
        tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

        result = tool(
            "program-1",
            f"{target:08x}",
            direction="to",
            scan_start=f"{base:08x}",
            scan_end=f"{base + 8:08x}",
        )
        assert [ref["from"] for ref in result["references"]] == ["00400004", "00400008"]
        assert all(ref["source"] == "mmap_arm64_scan" for ref in result["references"])
        assert result["coverage"]["scan"]["source"] == "mmap_arm64_scan"
        assert result["truncated"] is False
    finally:
        mirror.close()


def test_utf16_and_prefixed_strings_unquote_for_exact_and_prefix_match(tmp_path) -> None:
    from ghidra_mcp import search_index
    from ghidra_mcp.tools.listing import _unquote_string_value, register_listing_tools

    for fn in (_unquote_string_value, search_index._unquote_string_value):
        assert fn('u"https://api.example.com"') == "https://api.example.com"
        assert fn('L"wide_str"') == "wide_str"
        assert fn('U"utf32_str"') == "utf32_str"
        assert fn('u8"utf8_str"') == "utf8_str"
        assert fn('"ascii_str"') == "ascii_str"
        assert fn('u""') == ""
        assert fn('u"unclosed') == 'u"unclosed'

    # Test via listing fallback with iOS __ustring u"..." representation
    @dataclass
    class RawFakeData:
        address: str
        raw_value: str

        def hasStringValue(self) -> bool:
            return True

        def getAddress(self) -> str:
            return self.address

        def getLength(self) -> int:
            return len(self.raw_value)

        def getDataType(self) -> str:
            return "unicode"

        def getDefaultValueRepresentation(self) -> str:
            return self.raw_value

    rows_data = [
        RawFakeData("00401000", 'u"https://api.example.com/v1"'),
        RawFakeData("00401040", 'L"https://wide.example.com"'),
        RawFakeData("00401080", 'u8"https://utf8.example.com"'),
    ]

    class UStringListing(FakeListing):
        def getDefinedData(self, forward: bool) -> list[RawFakeData]:
            assert forward is True
            return rows_data

    class UStringProgram(FakeProgram):
        def getListing(self) -> UStringListing:
            return UStringListing()

    class UStringAPI(FakeAPI):
        def getCurrentProgram(self) -> UStringProgram:
            return UStringProgram()

    class UStringWorkspace:
        def get(self, program_id: str) -> UStringAPI:
            assert program_id == "program-1"
            return UStringAPI()

    registry = ToolRegistry()
    register_listing_tools(registry, UStringWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["strings_list"]

    assert [
        r["value"]
        for r in tool("program-1", contains="https://api.example.com/v1", match_mode="exact")
    ] == ['u"https://api.example.com/v1"']
    assert [
        r["value"] for r in tool("program-1", contains="https://", match_mode="prefix")
    ] == [
        'u"https://api.example.com/v1"',
        'L"https://wide.example.com"',
        'u8"https://utf8.example.com"',
    ]

    # Also test via SQLite search_index
    db_path = tmp_path / "strings.sqlite3"
    tsv_path = tmp_path / "strings.tsv"
    tsv_path.write_text(
        '00401000\t52\tunicode\tu"https://api.example.com/v1"\n'
        '00401040\t48\tunicode\tL"https://wide.example.com"\n',
        encoding="utf-8",
    )
    search_index.build_domain_from_tsv(db_path, domain="strings", tsv_path=tsv_path)
    exact_hits = search_index.query_strings(
        db_path,
        offset=0,
        limit=10,
        contains="https://api.example.com/v1",
        match_mode="exact",
        case_sensitive=True,
        matcher=lambda v: _unquote_string_value(v) == "https://api.example.com/v1",
    )
    assert [r["value"] for r in exact_hits] == ['u"https://api.example.com/v1"']
    prefix_hits = search_index.query_strings(
        db_path,
        offset=0,
        limit=10,
        contains="https://",
        match_mode="prefix",
        case_sensitive=True,
        matcher=lambda v: _unquote_string_value(v).startswith("https://"),
    )
    assert len(prefix_hits) == 2


def test_sqlite_ro_connection_lru_cap_generation_and_mtime_cleanup(tmp_path) -> None:
    import os
    import sqlite3

    from ghidra_mcp import search_index

    def _make_db(name: str):
        p = tmp_path / name
        c = sqlite3.connect(str(p))
        c.execute("CREATE TABLE t (x INT)")
        c.commit()
        c.close()
        return p

    # Clear thread-local state before test
    search_index.invalidate_index()
    dbs = [_make_db(f"db_{i}.sqlite3") for i in range(6)]
    conns = [search_index._get_ro_connection(p) for p in dbs]

    # LRU cap = 4 -> first 2 connections must have been evicted and closed
    cached = getattr(search_index._THREAD_LOCAL, "conns")
    assert len(cached) <= 4
    for evicted in conns[:2]:
        with pytest.raises(sqlite3.ProgrammingError):
            evicted.execute("SELECT 1")
    # Most recent 4 remain open
    for live in conns[2:]:
        assert live.execute("SELECT 1").fetchone() == (1,)

    # Generation bump closes all stale connections on next access
    search_index.invalidate_index()
    fresh = search_index._get_ro_connection(dbs[5])
    assert fresh is not conns[5]
    with pytest.raises(sqlite3.ProgrammingError):
        conns[5].execute("SELECT 1")

    # mtime change closes old connection and opens a new one
    st = dbs[5].stat()
    os.utime(dbs[5], ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    after_mtime = search_index._get_ro_connection(dbs[5])
    assert after_mtime is not fresh
    with pytest.raises(sqlite3.ProgrammingError):
        fresh.execute("SELECT 1")


def test_sqlite_auto_hex_fts5_split_matches_semantic_and_hex_identically(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    from ghidra_mcp import search_index

    monkeypatch.setenv("GHIDRA_MCP_SQLITE_MMAP_MB", "64")
    search_index.invalidate_index()

    fn_tsv = tmp_path / "functions.tsv"
    sym_tsv = tmp_path / "symbols.tsv"
    fn_tsv.write_text(
        "\n".join(
            [
                "100001000\tFUN_100001000\t0\t0\tvoid FUN_100001000(void)",
                "100002000\t_my_FUN_1000_helper\t0\t0\tint _my_FUN_1000_helper(int)",
                "100003000\tFUN_100003000\t0\t0\tvoid FUN_100003000(void)",
                "100004000\t-[FooBar doWork:]\t0\t0\tvoid -[FooBar doWork:](id)",
                "100005000\tswitchD_1000dead\t0\t0\tvoid switchD_1000dead(void)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sym_tsv.write_text(
        "\n".join(
            [
                "LAB_100001000\t100001000\tLabel\tDEFAULT\t1",
                "DAT_100002000\t100002000\tData\tDEFAULT\t1",
                "_custom_LAB_1000\t100003000\tFunction\tUSER_DEFINED\t1",
                "PTR_1000dead\t100004000\tData\tDEFAULT\t1",
                "-[KeychainStore save:]\t100005000\tFunction\tANALYSIS\t1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "split.mcp_index.sqlite3"
    assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 5
    assert search_index.build_domain_from_tsv(db_path, domain="symbols", tsv_path=sym_tsv) == 5

    # Verify auto-hex rows are excluded from FTS5 inverted index while semantic rows are indexed
    ro = search_index._get_ro_connection(db_path)
    assert ro.execute("PRAGMA query_only").fetchone() == (1,)
    assert ro.execute("SELECT COUNT(*) FROM functions WHERE is_auto_hex = 1").fetchone() == (3,)
    assert ro.execute("SELECT COUNT(*) FROM functions_fts_docsize").fetchone() == (2,)
    assert ro.execute(
        "SELECT rowid FROM functions_fts WHERE functions_fts MATCH '\"switchD\"'"
    ).fetchall() == []
    assert ro.execute("SELECT COUNT(*) FROM symbols WHERE is_auto_hex = 1").fetchone() == (3,)
    assert ro.execute("SELECT COUNT(*) FROM symbols_fts_docsize").fetchone() == (2,)
    assert ro.execute(
        "SELECT rowid FROM symbols_fts WHERE symbols_fts MATCH '\"PTR_1000\"'"
    ).fetchall() == []
    # Verify secondary indexes exist (deferred after bulk insert)
    idx_names = {
        row[0]
        for row in ro.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
    }
    assert "idx_functions_entry" in idx_names
    assert "idx_symbols_addr" in idx_names

    # Union query preserves exact id order across auto-hex and semantic functions
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="FUN_1000")
    ] == ["FUN_100001000", "_my_FUN_1000_helper", "FUN_100003000"]
    # Case sensitivity preserved (lowercase 'fun_1000' must NOT match 'FUN_1000')
    assert search_index.query_functions(db_path, offset=0, limit=10, contains="fun_1000") == []
    # Exact auto-hex match
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="switchD_1000")
    ] == ["switchD_1000dead"]
    # Non-auto-hex chars (ObjC) hit FTS5-only path
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="[FooBar")
    ] == ["-[FooBar doWork:]"]
    # Pagination over unioned results
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=1, limit=1, contains="FUN_1000")
    ] == ["_my_FUN_1000_helper"]

    # Same guarantees for symbols
    assert [
        r["name"] for r in search_index.query_symbols(db_path, offset=0, limit=10, contains="LAB_1000")
    ] == ["LAB_100001000", "_custom_LAB_1000"]
    assert [
        r["name"] for r in search_index.query_symbols(db_path, offset=0, limit=10, contains="1000dead")
    ] == ["PTR_1000dead"]
    assert [
        r["name"] for r in search_index.query_symbols(db_path, offset=0, limit=10, contains="[Keychain")
    ] == ["-[KeychainStore save:]"]

    # Renaming auto-hex -> semantic adds to FTS5 cleanly
    assert search_index.update_function_name(db_path, "100001000", "parse_auth_header") is True
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="auth_header")
    ] == ["parse_auth_header"]
    assert search_index.query_functions(db_path, offset=0, limit=10, contains="FUN_100001000") == []

    # Verify RO connection rejects writes
    ro2 = search_index._get_ro_connection(db_path)
    with pytest.raises(sqlite3.OperationalError):
        ro2.execute("DELETE FROM functions")


class _StubXrefCache:
    def __init__(
        self,
        *,
        to_map: dict[int, list[tuple[int, str]]] | None = None,
        from_map: dict[int, list[tuple[int, str]]] | None = None,
    ) -> None:
        self.to_map = to_map or {}
        self.from_map = from_map or {}
        self.closed = False
        self.queries: list[tuple[str, int, int]] = []

    def query_to(self, target_addr: int, limit: int = 100) -> list[tuple[int, str]]:
        self.queries.append(("to", target_addr, limit))
        return list(self.to_map.get(target_addr, ()))[:limit]

    def query_from(self, source_addr: int, limit: int = 100) -> list[tuple[int, str]]:
        self.queries.append(("from", source_addr, limit))
        return list(self.from_map.get(source_addr, ()))[:limit]

    def close(self) -> None:
        self.closed = True


def test_references_list_merges_csr_xref_cache_with_dedup_and_limit(monkeypatch, tmp_path) -> None:
    import sys
    from types import ModuleType

    import ghidra_mcp
    from ghidra_mcp.tools.listing import register_listing_tools

    opened_paths: list[object] = []
    caches: list[_StubXrefCache] = []

    def _open_existing(path):
        opened_paths.append(path)
        cache = _StubXrefCache(
            to_map={
                0x00400010: [
                    (0x00400008, "DATA"),  # duplicate of FakeReferenceManager
                    (0x00400040, "ADRP_ADD"),
                    (0x00400048, "ADRP_LDR"),
                ]
            },
            from_map={
                0x00400010: [
                    (0x00400030, "CALL"),  # duplicate of FakeReferenceManager
                    (0x00400050, "ADRP_ADD"),
                ]
            },
        )
        caches.append(cache)
        return cache

    stub_mod = ModuleType("ghidra_mcp.xref_cache")
    stub_mod.open_existing_xref_cache = _open_existing  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.xref_cache", stub_mod)
    monkeypatch.setattr(ghidra_mcp, "xref_cache", stub_mod, raising=False)

    class CacheWorkspace(FakeWorkspace):
        def search_index_path(self, _program_id: str):
            return tmp_path / "demo.mcp_index.sqlite3"

    registry = ToolRegistry()
    register_listing_tools(registry, CacheWorkspace())
    ref_list = {tool.name: tool.handler for tool in registry.enabled_tools()}["references_list"]

    # Both directions without scan_start/scan_end: merges + deduplicates
    both = ref_list("program-1", "00400010", direction="both")
    assert opened_paths == [tmp_path / "demo.mcp_xrefs.bin"]
    assert caches[-1].closed is True
    assert both["coverage"] == {"mode": "listing_and_xref_cache", "scan": None}
    assert both["truncated"] is False
    pairs = [(r["from"], r["to"], r["direction"], r["provenance"]) for r in both["references"]]
    assert pairs == [
        ("00400010", "00400030", "from", "ghidra_reference_manager"),
        ("00400008", "00400010", "to", "ghidra_reference_manager"),
        ("00400010", "00400050", "from", "xref_cache"),
        ("00400040", "00400010", "to", "xref_cache"),
        ("00400048", "00400010", "to", "xref_cache"),
    ]

    # Respects direction="to"
    to_only = ref_list("program-1", "00400010", direction="to")
    assert [r["direction"] for r in to_only["references"]] == ["to", "to", "to"]
    assert [r["from"] for r in to_only["references"]] == ["00400008", "00400040", "00400048"]

    # Respects direction="from"
    from_only = ref_list("program-1", "00400010", direction="from")
    assert [r["direction"] for r in from_only["references"]] == ["from", "from"]
    assert [r["to"] for r in from_only["references"]] == ["00400030", "00400050"]

    # Respects limit and sets truncated=True
    limited = ref_list("program-1", "00400010", direction="to", limit=2)
    assert len(limited["references"]) == 2
    assert limited["truncated"] is True


def test_security_scan_populates_referenced_from_via_csr_xref_cache(monkeypatch, tmp_path) -> None:
    import sys
    from types import ModuleType, SimpleNamespace

    import ghidra_mcp
    from ghidra_mcp import memory_cache
    from ghidra_mcp.tools import triage

    cstring_payload = b"\x00http://insecure.example.com/api\x00"
    url_addr = 0x2001

    stub_cache = _StubXrefCache(to_map={url_addr: [(0x1010, "ADRP_ADD")]})
    stub_mod = ModuleType("ghidra_mcp.xref_cache")
    stub_mod.open_existing_xref_cache = lambda _p: stub_cache  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.xref_cache", stub_mod)
    monkeypatch.setattr(ghidra_mcp, "xref_cache", stub_mod, raising=False)

    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def __str__(self) -> str:
            return f"{self._off:08x}"

    func = SimpleNamespace(
        getName=lambda: "fetch_config",
        getEntryPoint=lambda: _Addr(0x1000),
        isThunk=lambda: False,
    )
    block = SimpleNamespace(
        getName=lambda: "__cstring",
        getStart=lambda: _Addr(0x2000),
        getSize=lambda: len(cstring_payload),
        isInitialized=lambda: True,
        isOverlay=lambda: False,
        isExecute=lambda: False,
    )
    program = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: [block]),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionContaining=lambda a: func if str(a) == "00001010" else None
        ),
        getListing=lambda: SimpleNamespace(getDataContaining=lambda _a: None),
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=lambda _a: []),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _Addr(off))
        ),
    )

    bin_path = tmp_path / "fast.mcp_mem.bin"
    bin_path.write_bytes(cstring_payload)
    mirror = memory_cache.MemoryMirror(
        bin_path,
        memory_cache._meta_path_for(bin_path),
        (memory_cache.MappedBlockMeta("00002000", len(cstring_payload), 0),),
        len(cstring_payload),
    )
    try:
        workspace = SimpleNamespace(
            get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: program),
            get_memory_mirror=lambda _pid, _api, _blocks, _fn: mirror,
            xref_cache_path=lambda _pid: tmp_path / "fast.mcp_xrefs.bin",
            analysis_state=lambda _pid: {"analysis_profile": "fast"},
        )
        registry = ToolRegistry()
        triage.register_triage_tools(
            registry, workspace, SimpleNamespace(active_job_for=lambda _: None)
        )
        scan = {t.name: t.handler for t in registry.enabled_tools()}["security_scan"]
        monkeypatch.setattr(triage, "_imports", lambda _p: iter([]))

        report = scan("fast")
        url_finding = next(f for f in report["findings"] if f["rule"] == "network.cleartext_url")
        assert url_finding["referenced_from"] == [
            {"address": "00001010", "function": "fetch_config", "entry": "00001000"}
        ]
        assert stub_cache.queries == [("to", url_addr, 5)]
        assert stub_cache.closed is True
    finally:
        mirror.close()


def test_scan_arm64_adrp_refs_handles_non_4b_aligned_block_slices(tmp_path) -> None:
    import json
    import struct

    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror, scan_arm64_adrp_refs

    base = 0x100004000
    target = 0x100008120
    # Block 1 (size 10, non-4B aligned): ADRP at +0x00, ADD at +0x04, plus 2 trailing bytes
    blk1_raw = (
        struct.pack("<I", _encode_arm64_adrp(0, base + 0x00, target))
        + struct.pack("<I", _encode_arm64_add_imm(0, 0, 0x120))
        + b"\xaa\xbb"
    )
    # Block 2 (starts at +0x0a, size 6, non-4B aligned): 2 leading bytes + ADR at +0x0c
    blk2_raw = b"\xcc\xdd" + struct.pack("<I", _encode_arm64_adr(1, base + 0x0C, target))
    # Block 3 & 4 (each size 2, < 4 bytes): must be skipped cleanly without ValueError
    blk3_raw = b"\xee\xff"
    blk4_raw = b"\x11\x22"

    raw = blk1_raw + blk2_raw + blk3_raw + blk4_raw
    blocks = (
        MappedBlockMeta(start_text=f"{base:09x}", size=len(blk1_raw), file_offset=0),
        MappedBlockMeta(
            start_text=f"{base + 0x0A:09x}", size=len(blk2_raw), file_offset=len(blk1_raw)
        ),
        MappedBlockMeta(
            start_text=f"{base + 0x10:09x}",
            size=len(blk3_raw),
            file_offset=len(blk1_raw) + len(blk2_raw),
        ),
        MappedBlockMeta(
            start_text=f"{base + 0x12:09x}",
            size=len(blk4_raw),
            file_offset=len(blk1_raw) + len(blk2_raw) + len(blk3_raw),
        ),
    )
    bin_path = tmp_path / "unaligned.mcp_mem.bin"
    meta_path = tmp_path / "unaligned.mcp_mem.meta.json"
    bin_path.write_bytes(raw)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(raw),
                "blocks": [
                    {"start": b.start_text, "size": b.size, "file_offset": b.file_offset}
                    for b in blocks
                ],
            }
        ),
        encoding="utf-8",
    )
    mirror = MemoryMirror(bin_path, meta_path, blocks, len(raw))
    try:
        matches = scan_arm64_adrp_refs(mirror, target, base, base + 0x10, limit=10)
        assert matches is not None
        assert [m["from"] for m in matches] == [f"{base + 0x04:09x}", f"{base + 0x0C:09x}"]
        assert all(m["to"] == f"{target:09x}" for m in matches)
    finally:
        mirror.close()


def test_references_list_allows_16mib_mmap_arm64_scan_window_and_rejects_above(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import memory_cache
    from ghidra_mcp.tools import listing
    from ghidra_mcp.tools.navigation import ToolInputError

    base = 0x100000000
    target = 0x100090040
    # 131,072 instructions = 512 KiB (> 65,536 pseudo-disassembly cap, well within 16 MiB mmap cap)
    nop = 0xD503201F
    word_count = 131_072
    words = [nop] * word_count
    ref_pc = base + (word_count - 4) * 4
    words[word_count - 4] = _encode_arm64_adrp(0, ref_pc, target)
    words[word_count - 3] = _encode_arm64_add_imm(0, 0, 0x040)

    mirror = _build_test_mirror(tmp_path, f"{base:09x}", words)
    try:
        monkeypatch.setattr(FakeReferenceManager, "getReferencesTo", lambda _self, _addr: [])
        monkeypatch.setattr(
            listing,
            "_new_pseudo_disassembler",
            lambda _program: pytest.fail("AARCH64 + mirror 时不应回退到 Ghidra PseudoDisassembler"),
        )

        class Arm64Program(FakeProgram):
            def getLanguageID(self) -> str:
                return "AARCH64:LE:64:AppleSilicon"

        class Arm64API(FakeAPI):
            def getCurrentProgram(self) -> Arm64Program:
                return Arm64Program()

            def toAddr(self, address: str) -> FakeAddress | None:
                return FakeAddress(address)

        class Arm64Workspace:
            def __init__(self, active_mirror) -> None:
                self._mirror = active_mirror

            def get(self, program_id: str) -> Arm64API:
                assert program_id == "program-1"
                return Arm64API()

            def get_memory_mirror(self, _program_id: str):
                return self._mirror

        registry = ToolRegistry()
        listing.register_listing_tools(registry, Arm64Workspace(mirror))
        tool = {item.name: item.handler for item in registry.enabled_tools()}["references_list"]

        # 1. Real 512 KiB scan succeeds via mmap_arm64_scan
        res = tool(
            "program-1",
            f"{target:09x}",
            direction="to",
            scan_start=f"{base:09x}",
            scan_end=f"{base + (word_count - 1) * 4:09x}",
        )
        assert [r["from"] for r in res["references"]] == [f"{ref_pc + 4:09x}"]
        assert res["coverage"]["scan"]["source"] == "mmap_arm64_scan"
        assert res["coverage"]["scan"]["candidate_addresses"] == word_count

        # 2. Exact 16 MiB boundary (4,194,304 candidates) is accepted for AARCH64 mmap scan
        seen_ranges: list[tuple[int, int]] = []

        def fake_scan(_mirror, _target, s_start, s_end, *, limit=100):
            seen_ranges.append((s_start, s_end))
            return []

        monkeypatch.setattr(memory_cache, "scan_arm64_adrp_refs", fake_scan)
        max_end = base + (4_194_304 - 1) * 4
        res_16m = tool(
            "program-1",
            f"{target:09x}",
            direction="to",
            scan_start=f"{base:09x}",
            scan_end=f"{max_end:09x}",
        )
        assert seen_ranges == [(base, max_end)]
        assert res_16m["coverage"]["scan"]["candidate_addresses"] == 4_194_304

        # 3. Above 16 MiB (4,194,305 candidates) is rejected cleanly
        with pytest.raises(ToolInputError, match="4194304"):
            tool(
                "program-1",
                f"{target:09x}",
                direction="to",
                scan_start=f"{base:09x}",
                scan_end=f"{base + 4_194_304 * 4:09x}",
            )

        # 4. AARCH64 without mirror falls back to 65,536 pseudo-disassembly cap
        no_mirror_reg = ToolRegistry()
        listing.register_listing_tools(no_mirror_reg, Arm64Workspace(None))
        no_mirror_tool = {item.name: item.handler for item in no_mirror_reg.enabled_tools()}[
            "references_list"
        ]
        with pytest.raises(ToolInputError, match="65536"):
            no_mirror_tool(
                "program-1",
                f"{target:09x}",
                direction="to",
                scan_start=f"{base:09x}",
                scan_end=f"{base + 65_536 * 4:09x}",
            )
    finally:
        mirror.close()


def test_strings_list_bypasses_program_busy_via_memory_mirror(tmp_path) -> None:
    from ghidra_mcp import memory_cache
    from ghidra_mcp.analysis_jobs import ProgramBusyError
    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.server import InternalToolRunner, _can_bypass_program_busy
    from ghidra_mcp.tools import listing

    mem_bin = tmp_path / "prog.mcp_mem.bin"
    mem_meta = tmp_path / "prog.mcp_mem.meta.json"
    payload = b"\x00\x00TI_SDK_2.2.50_release\x00\x00other_text_value\x00"
    mem_bin.write_bytes(payload)
    meta = memory_cache.MappedBlockMeta(
        start_text="100000000",
        size=len(payload),
        file_offset=0,
    )
    mirror = memory_cache.MemoryMirror(mem_bin, mem_meta, (meta,), len(payload))

    class _BusyWorkspace:
        def search_index_path(self, _pid: str):
            return None

        def has_existing_memory_mirror(self, pid: str) -> bool:
            return pid == "p1"

        def get_existing_memory_mirror(self, pid: str):
            return mirror if pid == "p1" else None

        def get(self, _pid: str):
            raise AssertionError("Must not touch ProgramDB during busy bypass!")

    try:
        reg = ToolRegistry(max_default_tools=None)
        listing.register_listing_tools(reg, _BusyWorkspace())  # type: ignore[arg-type]
        tool = reg._tools["strings_list"]
        assert _can_bypass_program_busy(tool, (), {"program_id": "p1", "contains": "2.2.50"}) is True

        def _always_busy(pid: str) -> None:
            raise ProgramBusyError(f"busy {pid}")

        runner = InternalToolRunner(reg, program_guard=_always_busy)
        res = runner.run_sync(
            "strings_list",
            {"program_id": "p1", "contains": "2.2.50", "limit": 20, "offset": 0},
        )
        assert len(res) == 1
        assert res[0]["value"] == "TI_SDK_2.2.50_release"
        assert res[0]["source"] == "mmap_during_analysis"
        assert res[0]["address"] == "100000002"
    finally:
        mirror.close()
