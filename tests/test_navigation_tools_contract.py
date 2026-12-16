from dataclasses import dataclass

import pytest

from ghidra_mcp.registry import ToolRegistry


@dataclass
class FakeBlock:
    name: str
    start: str
    end: str
    size: int
    read: bool = True
    write: bool = False
    execute: bool = True
    initialized: bool = True

    def getName(self) -> str:
        return self.name

    def getStart(self) -> str:
        return self.start

    def getEnd(self) -> str:
        return self.end

    def getSize(self) -> int:
        return self.size

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute

    def isInitialized(self) -> bool:
        return self.initialized


class FakeMemory:
    def getBlocks(self) -> list[FakeBlock]:
        return [FakeBlock(".text", "00400000", "004000ff", 256)]


@dataclass
class FakeFunction:
    name: str
    entry: str

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> str:
        return self.entry

    def getSignature(self) -> str:
        return f"void {self.name}(void)"

    def isExternal(self) -> bool:
        return False

    def isThunk(self) -> bool:
        return False


class FakeFunctionManager:
    def getFunctions(self, forward: bool) -> list[FakeFunction]:
        assert forward is True
        return [FakeFunction("entry", "00400010"), FakeFunction("worker", "00400030")]


class FakeProgram:
    def getMemory(self) -> FakeMemory:
        return FakeMemory()

    def getFunctionManager(self) -> FakeFunctionManager:
        return FakeFunctionManager()


class FakeAPI:
    def getCurrentProgram(self) -> FakeProgram:
        return FakeProgram()

    def toAddr(self, address: str) -> str | None:
        return address if address.startswith("0040") else None

    def getBytes(self, address: str, length: int) -> list[int]:
        assert address == "00400000"
        assert length == 3
        return [-1, 0, 65]

    def getFunctionContaining(self, address: str) -> FakeFunction | None:
        return FakeFunction("worker", "00400030") if address == "00400031" else None


class FakeWorkspace:
    def get(self, program_id: str) -> FakeAPI:
        if program_id != "program-1":
            raise AssertionError("unexpected program id")
        return FakeAPI()


def test_navigation_tools_return_stable_json_contracts() -> None:
    from ghidra_mcp.tools.navigation import register_navigation_tools

    registry = ToolRegistry()
    register_navigation_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    assert list(tools) == ["memory_blocks_list", "memory_read", "disassemble_range", "functions_list", "function_get"]
    assert tools["memory_blocks_list"]("program-1") == [
        {
            "name": ".text",
            "start": "00400000",
            "end": "004000ff",
            "size": 256,
            "read": True,
            "write": False,
            "execute": True,
            "initialized": True,
        }
    ]
    assert tools["memory_read"]("program-1", "00400000", 3) == {
        "address": "00400000",
        "length": 3,
        "hex": "ff0041",
    }
    assert tools["memory_read"](
        "program-1",
        "00400000",
        3,
        interpret=True,
        unit_size=2,
        byte_order="little",
    ) == {
        "address": "00400000",
        "length": 3,
        "hex": "ff0041",
        "ascii": "..A",
        "unit_size": 2,
        "byte_order": "little",
        "unsigned_values": [255],
        "trailing_hex": "41",
    }
    assert tools["functions_list"]("program-1", offset=1, limit=1) == [
        {
            "name": "worker",
            "entry_point": "00400030",
            "signature": "void worker(void)",
            "external": False,
            "thunk": False,
        }
    ]
    assert tools["function_get"]("program-1", "00400031") == {
        "requested_address": "00400031",
        "resolution": "contained",
        "function": {
            "name": "worker",
            "entry_point": "00400030",
            "signature": "void worker(void)",
            "external": False,
            "thunk": False,
        },
        "reason": None,
        "offset_from_entry": 1,
        "symbol_source": "symbol_table",
        "prev_instruction": None,
        "is_call_return_site": False,
    }
    assert tools["function_get"]("program-1", "00400020") == {
        "requested_address": "00400020",
        "resolution": "unassigned",
        "function": None,
        "reason": "address_not_in_ghidra_function_body",
        "memory": {
            "classification": "executable_unassigned",
            "mapped": True,
            "initialized": True,
            "executable": True,
            "block_name": ".text",
            "permissions": "r-x",
        },
    }


def test_navigation_tools_reject_invalid_bounds_and_addresses() -> None:
    from ghidra_mcp.tools.navigation import ToolInputError, register_navigation_tools

    registry = ToolRegistry()
    register_navigation_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    with pytest.raises(ToolInputError, match="length"):
        tools["memory_read"]("program-1", "00400000", 0)
    with pytest.raises(ToolInputError, match="地址"):
        tools["memory_read"]("program-1", "invalid", 3)
    with pytest.raises(ToolInputError, match="unit_size"):
        tools["memory_read"]("program-1", "00400000", 3, interpret=True, unit_size=3)
    with pytest.raises(ToolInputError, match="byte_order"):
        tools["memory_read"]("program-1", "00400000", 3, interpret=True, byte_order="middle")
    with pytest.raises(ToolInputError, match="limit"):
        tools["functions_list"]("program-1", offset=0, limit=1001)


def test_functions_list_stops_after_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.tools.navigation import register_navigation_tools

    def guarded(_self, _forward):
        yield FakeFunction("entry", "00400010")
        raise AssertionError("函数分页读取越过 limit")

    monkeypatch.setattr(FakeFunctionManager, "getFunctions", guarded)
    registry = ToolRegistry()
    register_navigation_tools(registry, FakeWorkspace())
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    assert tools["functions_list"]("program-1", limit=1)[0]["name"] == "entry"


def test_functions_list_uses_cached_artifact_and_filters_contains() -> None:
    from ghidra_mcp.tools.navigation import register_navigation_tools

    scans = 0
    cache: dict[tuple[str, str], object] = {}

    class CountingFunctionManager:
        def getFunctions(self, forward: bool) -> list[FakeFunction]:
            nonlocal scans
            assert forward is True
            scans += 1
            return [
                FakeFunction("entry", "00400010"),
                FakeFunction("worker_alpha", "00400030"),
                FakeFunction("worker_beta", "00400050"),
            ]

    class CountingProgram(FakeProgram):
        def getFunctionManager(self) -> CountingFunctionManager:
            return CountingFunctionManager()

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
    register_navigation_tools(registry, CachingWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["functions_list"]

    assert [row["name"] for row in tool("program-1", offset=1, limit=2)] == [
        "worker_alpha",
        "worker_beta",
    ]
    assert [row["name"] for row in tool("program-1", contains="worker", offset=1, limit=1)] == [
        "worker_beta"
    ]
    assert scans == 1
    assert ("program-1", "functions_index") in cache


def test_functions_list_fallback_supports_contains() -> None:
    from ghidra_mcp.tools.navigation import register_navigation_tools

    registry = ToolRegistry()
    register_navigation_tools(registry, FakeWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["functions_list"]

    assert [row["name"] for row in tool("program-1", contains="work")] == ["worker"]


def test_memory_read_busy_bypass_never_falls_back_to_lockless_ghidra(tmp_path) -> None:
    import json

    from ghidra_mcp.analysis_jobs import ProgramBusyError
    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
    from ghidra_mcp.tools.navigation import register_navigation_tools

    bin_path = tmp_path / "busy.mcp_mem.bin"
    meta_path = tmp_path / "busy.mcp_mem.meta.json"
    raw = bytes([0xDE, 0xAD, 0xBE, 0xEF])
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

    class BusyWorkspace:
        def get(self, _program_id: str):
            raise AssertionError("忙碌状态下禁止无锁回退到 workspace.get()")

        def has_existing_memory_mirror(self, program_id: str) -> bool:
            return program_id == "program-1"

        def get_existing_memory_mirror(self, program_id: str):
            return mirror if program_id == "program-1" else None

        def is_analyzing(self, program_id: str) -> bool:
            return program_id == "program-1"

    try:
        registry = ToolRegistry()
        register_navigation_tools(registry, BusyWorkspace())
        tool = {item.name: item.handler for item in registry.enabled_tools()}["memory_read"]
        bypass = getattr(tool, "_can_bypass_program_busy")

        # In-range read can bypass busy and reads from mmap without touching workspace.get()
        assert bypass({"program_id": "program-1", "address": "00400000", "length": 4}) is True
        assert tool("program-1", "00400000", 4) == {
            "address": "00400000",
            "length": 4,
            "hex": "deadbeef",
        }

        # Out-of-range read cannot bypass busy and raises ProgramBusyError directly
        assert bypass({"program_id": "program-1", "address": "00500000", "length": 4}) is False
        with pytest.raises(ProgramBusyError, match="program_busy"):
            tool("program-1", "00500000", 4)

        # Length spanning past mirror end also raises ProgramBusyError without touching workspace.get()
        assert bypass({"program_id": "program-1", "address": "00400002", "length": 8}) is False
        with pytest.raises(ProgramBusyError, match="program_busy"):
            tool("program-1", "00400002", 8)
    finally:
        mirror.close()


def test_functions_list_uses_sqlite_signature_with_zero_jni_calls(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import search_index
    from ghidra_mcp.tools import navigation

    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "\n".join(
            [
                "00400010\tentry\t0\t0\tint entry(int argc, char **argv)",
                "00400030\tFUN_00400030\t0\t1\tvoid FUN_00400030(void)",
                "00400050\tlegacy_no_sig\t0\t0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "funcs.mcp_index.sqlite3"
    assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 3

    jni_calls = 0

    class TrackingFunctionManager:
        def getFunctionAt(self, addr: str) -> FakeFunction | None:
            nonlocal jni_calls
            jni_calls += 1
            return FakeFunction("legacy_no_sig", addr) if addr == "00400050" else None

    class TrackingProgram:
        def getFunctionManager(self) -> TrackingFunctionManager:
            return TrackingFunctionManager()

    class TrackingAPI:
        def getCurrentProgram(self) -> TrackingProgram:
            return TrackingProgram()

        def toAddr(self, address: str) -> str:
            return address

    class SqliteWorkspace:
        def get(self, _program_id: str) -> TrackingAPI:
            nonlocal jni_calls
            jni_calls += 1
            return TrackingAPI()

    monkeypatch.setattr(navigation, "ensure_search_index", lambda _ws, _pid, domain="functions": db_path)
    registry = ToolRegistry()
    navigation.register_navigation_tools(registry, SqliteWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["functions_list"]

    # First two rows have populated SQLite signatures -> ZERO JNI calls (workspace.get not even invoked)
    page = tool("program-1", offset=0, limit=2)
    assert jni_calls == 0
    assert page == [
        {
            "name": "entry",
            "entry_point": "00400010",
            "signature": "int entry(int argc, char **argv)",
            "external": False,
            "thunk": False,
        },
        {
            "name": "FUN_00400030",
            "entry_point": "00400030",
            "signature": "void FUN_00400030(void)",
            "external": False,
            "thunk": True,
        },
    ]

    # Third row has empty signature (legacy 4-col TSV) -> falls back to Ghidra getFunctionAt()
    legacy_page = tool("program-1", offset=2, limit=1)
    assert jni_calls > 0
    assert legacy_page == [
        {
            "name": "legacy_no_sig",
            "entry_point": "00400050",
            "signature": "void legacy_no_sig(void)",
            "external": False,
            "thunk": False,
        }
    ]
