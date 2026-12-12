from dataclasses import dataclass

import pytest

from ghidra_mcp.registry import ToolRegistry


class FakeAddress(str):
    def compareTo(self, other: object) -> int:
        return (self > str(other)) - (self < str(other))


class FakeProgram:
    def __init__(self) -> None:
        self.events: list[tuple[object, ...]] = []
        self.listing = FakeListing(self)
        self.symbol_table = FakeSymbolTable(self)
        self.undo_name: str | None = None

    def startTransaction(self, description: str) -> int:
        self.events.append(("start", description))
        return len(self.events)

    def endTransaction(self, transaction_id: int, commit: bool) -> None:
        self.events.append(("end", transaction_id, commit))
        if commit:
            self.undo_name = str(self.events[transaction_id - 1][1])

    def canUndo(self) -> bool:
        return self.undo_name is not None

    def getUndoName(self) -> str:
        return self.undo_name or ""

    def undo(self) -> None:
        self.events.append(("undo", self.undo_name))
        self.undo_name = None

    def getListing(self) -> "FakeListing":
        return self.listing

    def getSymbolTable(self) -> "FakeSymbolTable":
        return self.symbol_table


@dataclass
class FakeFunction:
    program: FakeProgram
    name: str = "FUN_00400010"
    entry: str = "00400010"
    fail_rename: bool = False
    body: "FakeBody | None" = None

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> str:
        return self.entry

    def setName(self, name: str, source: object) -> None:
        if self.fail_rename:
            raise RuntimeError("rename failed")
        self.program.events.append(("function_name", name, source))
        self.name = name

    def getBody(self) -> "FakeBody":
        return self.body or FakeBody([("00400010", "0040001f")])

    def setBody(self, body: "FakeBody") -> None:
        self.program.events.append(("function_body", body.ranges))
        self.body = body


@dataclass
class FakeRange:
    start: str
    end: str

    def getMinAddress(self) -> str:
        return self.start

    def getMaxAddress(self) -> str:
        return self.end


@dataclass
class FakeBody:
    ranges: list[tuple[str, str]]

    def getAddressRanges(self) -> list[FakeRange]:
        return [FakeRange(start, end) for start, end in self.ranges]

    def union(self, other: "FakeBody") -> "FakeBody":
        return FakeBody([*self.ranges, *other.ranges])


class FakeSymbol:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program
        self.name = "label_1"

    def getName(self) -> str:
        return self.name

    def getAddress(self) -> str:
        return "00400020"

    def setName(self, name: str, source: object) -> None:
        self.program.events.append(("symbol_name", name, source))
        self.name = name


class FakeSymbolTable:
    def __init__(self, program: FakeProgram) -> None:
        self.symbol = FakeSymbol(program)

    def getPrimarySymbol(self, address: str) -> FakeSymbol | None:
        return self.symbol if address == "00400020" else None


class FakeListing:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program

    def setComment(self, address: str, kind: object, text: str | None) -> None:
        self.program.events.append(("comment", address, kind, text))


class FakeAPI:
    def __init__(self, *, fail_rename: bool = False) -> None:
        self.program = FakeProgram()
        self.function = FakeFunction(self.program, fail_rename=fail_rename)

    def getCurrentProgram(self) -> FakeProgram:
        return self.program

    def toAddr(self, address: str) -> str | None:
        return FakeAddress(address) if address.startswith("0040") else None

    def getFunctionContaining(self, address: str) -> FakeFunction | None:
        return self.function if address in {"00400010", "00400011"} else None

    def getFunctionAt(self, address: str) -> FakeFunction | None:
        return self.function if address == "00400010" else None

    def createFunction(self, address: str, name: str) -> FakeFunction:
        self.program.events.append(("create", address, name))
        return FakeFunction(self.program, name=name, entry=address)

    def removeFunction(self, function: FakeFunction) -> None:
        self.program.events.append(("delete", function.entry))


class FakeWorkspace:
    def __init__(self, *, fail_rename: bool = False, fail_save: bool = False) -> None:
        self.api = FakeAPI(fail_rename=fail_rename)
        self.saved: list[str] = []
        self.fail_save = fail_save

    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "program-1"
        return self.api

    def save(self, program_id: str) -> None:
        self.saved.append(program_id)
        if self.fail_save:
            raise RuntimeError("disk unavailable")


def _tools(workspace: FakeWorkspace, monkeypatch: pytest.MonkeyPatch):
    from ghidra_mcp.tools import writes

    monkeypatch.setattr(writes, "_user_defined_source", lambda: "USER_DEFINED")
    monkeypatch.setattr(writes, "_comment_type", lambda value: value.upper())
    monkeypatch.setattr(writes, "_address_set", lambda start, end: FakeBody([(start, end)]))
    registry = ToolRegistry()
    writes.register_write_tools(registry, workspace)
    return {tool.name: tool.handler for tool in registry.enabled_tools()}


def test_write_tools_commit_successful_transactions(monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = FakeWorkspace()
    tools = _tools(workspace, monkeypatch)

    assert list(tools) == [
        "function_rename",
        "symbol_rename",
        "comment_set",
        "function_create",
        "function_delete",
        "function_body_add",
        "apply_deobfuscation",
        "apply_unpack",
        "revert_patch",
    ]
    assert tools["function_rename"]("program-1", "00400011", "worker")["name"] == "worker"
    assert tools["symbol_rename"]("program-1", "00400020", "target")["name"] == "target"
    assert tools["comment_set"]("program-1", "00400020", "eol", "checked") == {
        "address": "00400020",
        "kind": "eol",
        "text": "checked",
    }
    assert tools["function_create"]("program-1", "00400030", "created") == {
        "name": "created",
        "entry_point": "00400030",
    }
    assert tools["function_delete"]("program-1", "00400010") == {"deleted": "00400010"}
    assert tools["function_body_add"]("program-1", "00400010", "00400030", "0040003f") == {
        "entry_point": "00400010",
        "added_range": {"start": "00400030", "end": "0040003f"},
        "added_ranges": [{"start": "00400030", "end": "0040003f"}],
        "skipped_overlaps": [],
        "previous_body_ranges": [{"start": "00400010", "end": "0040001f"}],
        "body_ranges": [
            {"start": "00400010", "end": "0040001f"},
            {"start": "00400030", "end": "0040003f"},
        ],
    }
    ends = [event for event in workspace.api.program.events if event[0] == "end"]
    assert len(ends) == 6
    assert all(event[2] is True for event in ends)
    assert workspace.saved == ["program-1"] * 6


def test_function_body_add_requires_exact_function_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _tools(FakeWorkspace(), monkeypatch)

    with pytest.raises(Exception, match="函数入口"):
        tools["function_body_add"]("program-1", "00400011", "00400030", "0040003f")


def test_write_tool_rolls_back_when_mutation_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = FakeWorkspace(fail_rename=True)
    tools = _tools(workspace, monkeypatch)

    with pytest.raises(RuntimeError, match="rename failed"):
        tools["function_rename"]("program-1", "00400010", "worker")

    assert workspace.api.program.events[-1][0] == "end"
    assert workspace.api.program.events[-1][2] is False
    assert workspace.saved == []


def test_write_tool_rolls_back_when_persistence_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = FakeWorkspace(fail_save=True)
    tools = _tools(workspace, monkeypatch)

    with pytest.raises(RuntimeError, match="disk unavailable"):
        tools["function_rename"]("program-1", "00400010", "worker")

    assert workspace.api.program.events[-1] == ("undo", "Rename function")
    assert workspace.saved == ["program-1"]


def test_function_create_and_delete_sync_sqlite_in_place_and_preserve_index(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threading import RLock

    from ghidra_mcp import search_index

    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "00400010\tFUN_00400010\t0\t0\tvoid FUN_00400010(void)\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "prog.mcp_index.sqlite3"
    assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 1

    class IndexedWorkspace(FakeWorkspace):
        def __init__(self) -> None:
            super().__init__()
            self.save_kwargs: list[dict[str, object]] = []
            self._lock = RLock()

        def search_index_path(self, _program_id: str):
            return db_path

        def search_index_lock(self, _program_id: str) -> RLock:
            return self._lock

        def save(
            self,
            program_id: str,
            *,
            preserve_search_index: bool = False,
            preserve_memory_mirror: bool = False,
            **_extra: object,
        ) -> None:
            self.saved.append(program_id)
            self.save_kwargs.append(
                {
                    "preserve_search_index": preserve_search_index,
                    "preserve_memory_mirror": preserve_memory_mirror,
                }
            )

    workspace = IndexedWorkspace()
    tools = _tools(workspace, monkeypatch)

    # Create semantic function -> inserted into SQLite + FTS5, index preserved
    created = tools["function_create"]("program-1", "00400030", "verify_token")
    assert created == {"name": "verify_token", "entry_point": "00400030"}
    assert workspace.save_kwargs[-1] == {
        "preserve_search_index": True,
        "preserve_memory_mirror": True,
    }
    assert db_path.is_file()
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="verify_token")
    ] == ["verify_token"]
    assert search_index._read_meta(db_path)["function_count"] == "2"

    # Direct insert_function with auto-hex name skips FTS5 but is still queryable
    assert search_index.insert_function(
        db_path,
        "00400040",
        "FUN_00400040",
        signature="void FUN_00400040(void)",
    ) is True
    assert [
        r["name"] for r in search_index.query_functions(db_path, offset=0, limit=10, contains="FUN_00400040")
    ] == ["FUN_00400040"]
    assert search_index._read_meta(db_path)["function_count"] == "3"

    # Delete function via tool -> removed from SQLite in-place, index preserved
    deleted = tools["function_delete"]("program-1", "00400010")
    assert deleted == {"deleted": "00400010"}
    assert workspace.save_kwargs[-1] == {
        "preserve_search_index": True,
        "preserve_memory_mirror": True,
    }
    assert search_index.query_functions(db_path, offset=0, limit=10, contains="FUN_00400010") == []
    assert search_index._read_meta(db_path)["function_count"] == "2"

    # Direct delete_function removes semantic function from both table and FTS5
    assert search_index.delete_function(db_path, "00400030") is True
    assert search_index.query_functions(db_path, offset=0, limit=10, contains="verify_token") == []
    assert search_index._read_meta(db_path)["function_count"] == "1"


def test_function_create_auto_generates_name_when_omitted_or_blank(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = FakeWorkspace()
    tools = _tools(workspace, monkeypatch)

    # 1. Omitted name (defaults to None) -> FUN_<addr:08x>
    assert tools["function_create"]("program-1", "00400030") == {
        "name": "FUN_00400030",
        "entry_point": "00400030",
    }
    # 2. Explicit name=None -> FUN_<addr:08x>
    assert tools["function_create"]("program-1", "00400034", None) == {
        "name": "FUN_00400034",
        "entry_point": "00400034",
    }
    # 3. Whitespace-only name -> FUN_<addr:08x>
    assert tools["function_create"]("program-1", "00400038", "   ") == {
        "name": "FUN_00400038",
        "entry_point": "00400038",
    }
    # 4. Address with getOffset() (real Ghidra Address interface, including 64-bit iOS VA)
    class OffsetAddress(FakeAddress):
        def getOffset(self) -> int:
            return int(str(self), 16)

    monkeypatch.setattr(
        workspace.api,
        "toAddr",
        lambda address: OffsetAddress(address),
    )
    assert tools["function_create"]("program-1", "100004010", None) == {
        "name": "FUN_100004010",
        "entry_point": "100004010",
    }

