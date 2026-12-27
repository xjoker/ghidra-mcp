from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.files import FileTransfer
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import reverse
from ghidra_mcp.tools.navigation import ToolInputError


class FakeAddress:
    def __init__(self, value: int) -> None:
        self.value = value

    def add(self, offset: int) -> "FakeAddress":
        return FakeAddress(self.value + offset)

    def __str__(self) -> str:
        return f"{self.value:08x}"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FakeAddress) and other.value == self.value

    def __hash__(self) -> int:
        return self.value


class FakeFunction:
    def __init__(self) -> None:
        self.name = "old_name"
        self.prototype = "int old_name(int a)"

    def getEntryPoint(self) -> FakeAddress:
        return FakeAddress(0x400010)

    def getName(self) -> str:
        return self.name

    def getSignature(self) -> str:
        return "fake-signature"

    def getPrototypeString(self, formal: bool, convention: bool) -> str:
        assert (formal, convention) == (False, False)
        return self.prototype


class FakeBlock:
    def __init__(self, initialized: bool = True) -> None:
        self.initialized = initialized

    def isInitialized(self) -> bool:
        return self.initialized

    def contains(self, address: FakeAddress) -> bool:
        return address.value <= 0x4000FF


class FakeMemory:
    def __init__(self, program: "FakeProgram") -> None:
        self.program = program
        self.block: FakeBlock | None = FakeBlock()

    def getBlock(self, address: FakeAddress) -> FakeBlock | None:
        return self.block

    def setBytes(self, address: FakeAddress, data: bytes) -> None:
        self.program.events.append(("set_bytes", str(address), data.hex()))


class FakeCodeUnit:
    def __init__(self, low: int, high: int) -> None:
        self.low, self.high = low, high

    def getMinAddress(self) -> FakeAddress:
        return FakeAddress(self.low)

    def getMaxAddress(self) -> FakeAddress:
        return FakeAddress(self.high)


class FakeListing:
    def __init__(self, program: "FakeProgram") -> None:
        self.program = program
        self.instruction: Any = None

    def getInstructionAt(self, address: FakeAddress) -> Any:
        return self.instruction if address == FakeAddress(0x400020) else None

    def getCodeUnitContaining(self, address: FakeAddress) -> FakeCodeUnit:
        return FakeCodeUnit(address.value - 1, address.value + 4)

    def clearCodeUnits(self, start: FakeAddress, end: FakeAddress, clear_context: bool) -> None:
        self.program.events.append(("clear", str(start), str(end), clear_context))


class FakeInstruction:
    def __init__(self, operands: list[list[Any]]) -> None:
        self.operands = operands

    def getNumOperands(self) -> int:
        return len(self.operands)

    def getOpObjects(self, index: int) -> list[Any]:
        return self.operands[index]


class FakeScalar:
    def __init__(self, value: int) -> None:
        self.value = value

    def getValue(self) -> int:
        return self.value

    def getSignedValue(self) -> int:
        return self.value

    def getUnsignedValue(self) -> int:
        return self.value


class FakeEquate:
    def __init__(self, table: "FakeEquateTable", name: str, value: int) -> None:
        self.table, self.name, self.value = table, name, value
        self.references: list[tuple[str, int]] = []

    def getName(self) -> str:
        return self.name

    def getValue(self) -> int:
        return self.value

    def getReferenceCount(self) -> int:
        return len(self.references)

    def addReference(self, address: FakeAddress, operand: int) -> None:
        self.references.append((str(address), operand))

    def removeReference(self, address: FakeAddress, operand: int) -> None:
        self.references.remove((str(address), operand))


class FakeEquateTable:
    def __init__(self) -> None:
        self.by_name: dict[str, FakeEquate] = {}

    def getEquate(self, *key: Any) -> FakeEquate | None:
        if len(key) == 1:
            return self.by_name.get(key[0])
        address, operand, value = key
        return next(
            (
                item
                for item in self.by_name.values()
                if item.value == value and (str(address), operand) in item.references
            ),
            None,
        )

    def createEquate(self, name: str, value: int) -> FakeEquate:
        self.by_name[name] = FakeEquate(self, name, value)
        return self.by_name[name]

    def removeEquate(self, name: str) -> None:
        del self.by_name[name]


class FakeProgram:
    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []
        self.listing = FakeListing(self)
        self.memory = FakeMemory(self)
        self.equates = FakeEquateTable()
        self.undo_name: str | None = None

    def startTransaction(self, description: str) -> int:
        self.events.append(("start", description))
        return len(self.events)

    def endTransaction(self, transaction_id: int, commit: bool) -> None:
        self.events.append(("end", commit))
        if commit:
            self.undo_name = str(self.events[transaction_id - 1][1])

    def canUndo(self) -> bool:
        return self.undo_name is not None

    def getUndoName(self) -> str:
        return self.undo_name or ""

    def undo(self) -> None:
        self.events.append(("undo",))

    def getListing(self) -> FakeListing:
        return self.listing

    def getMemory(self) -> FakeMemory:
        return self.memory

    def getEquateTable(self) -> FakeEquateTable:
        return self.equates

    def getName(self) -> str:
        return "libdemo.so"


class FakeAPI:
    def __init__(self) -> None:
        self.program = FakeProgram()
        self.function = FakeFunction()

    def getCurrentProgram(self) -> FakeProgram:
        return self.program

    def toAddr(self, text: str) -> FakeAddress | None:
        return None if text == "bad" else FakeAddress(int(text, 16))

    def getFunctionContaining(self, address: FakeAddress) -> FakeFunction | None:
        return self.function if address.value == 0x400010 else None

    def getBytes(self, address: FakeAddress, length: int) -> list[int]:
        return [0x55, 0x89, 0xE5, 0xFF, 0x90][:length]


class FakeWorkspace:
    def __init__(self) -> None:
        self.api = FakeAPI()
        self.saved: list[str] = []

    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "p"
        return self.api

    def save(self, program_id: str) -> None:
        self.saved.append(program_id)


@pytest.fixture
def setup(transfer: FileTransfer, monkeypatch: pytest.MonkeyPatch):
    workspace = FakeWorkspace()
    monkeypatch.setattr(reverse, "_user_defined_source", lambda: "USER")
    monkeypatch.setattr(reverse, "_dummy_monitor", lambda: "MONITOR")
    registry = ToolRegistry()
    reverse.register_reverse_tools(registry, workspace, transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}
    return workspace, tools, monkeypatch


def _events(workspace: FakeWorkspace) -> list[tuple[Any, ...]]:
    return workspace.api.program.events


def test_registers_six_tools_with_one_destructive_patch(setup) -> None:
    _, tools, _ = setup

    assert list(tools) == [
        "function_signature_set",
        "variable_update",
        "data_type_define",
        "equate_set",
        "memory_patch",
        "program_export",
    ]
    assert tools["memory_patch"].annotations.destructiveHint is True
    assert tools["program_export"].annotations.destructiveHint is False
    assert all(tool.execution_lane == "ghidra" for tool in tools.values())


def test_function_signature_set_applies_parsed_signature_and_reports_both_prototypes(
    setup,
) -> None:
    workspace, tools, patch = setup
    applied: list[tuple[Any, ...]] = []
    patch.setattr(reverse, "_parse_signature", lambda program, function, text: ("parsed", text))

    def apply(program: Any, entry: Any, definition: Any) -> None:
        applied.append((str(entry), definition))
        workspace.api.function.prototype = "long checkPin(char * pin)"

    patch.setattr(reverse, "_apply_signature", apply)

    result = tools["function_signature_set"].handler("p", "400010", " long checkPin(char *pin) ")

    assert result == {
        "entry_point": "00400010",
        "old_signature": "int old_name(int a)",
        "signature": "long checkPin(char * pin)",
    }
    assert applied == [("00400010", ("parsed", "long checkPin(char *pin)"))]
    assert workspace.saved == ["p"]
    assert _events(workspace)[-1] == ("end", True)


def test_function_signature_set_invalidates_search_index_on_rename(setup) -> None:
    workspace, tools, patch = setup
    save_calls: list[tuple[str, dict[str, Any]]] = []

    def tracking_save(program_id: str, **kwargs: Any) -> None:
        save_calls.append((program_id, kwargs))

    workspace.save = tracking_save
    patch.setattr(reverse, "_parse_signature", lambda program, function, text: ("parsed", text))

    # 1) Same name and unchanged signature -> preserve_search_index=True
    def apply_noop(program: Any, entry: Any, definition: Any) -> None:
        pass

    patch.setattr(reverse, "_apply_signature", apply_noop)
    tools["function_signature_set"].handler("p", "400010", workspace.api.function.prototype)
    assert save_calls[-1][1]["preserve_search_index"] is True

    # 2) Same name but changed signature -> preserve_search_index=False (M8: avoid stale stored signature)
    def apply_same_name(program: Any, entry: Any, definition: Any) -> None:
        workspace.api.function.prototype = "long old_name(char * pin)"

    patch.setattr(reverse, "_apply_signature", apply_same_name)
    tools["function_signature_set"].handler("p", "400010", "long old_name(char *pin)")
    assert save_calls[-1][1]["preserve_search_index"] is False

    # 3) Renamed -> preserve_search_index=False
    def apply_rename(program: Any, entry: Any, definition: Any) -> None:
        workspace.api.function.name = "checkPin"
        workspace.api.function.prototype = "long checkPin(char * pin)"

    patch.setattr(reverse, "_apply_signature", apply_rename)
    tools["function_signature_set"].handler("p", "400010", "long checkPin(char *pin)")
    assert save_calls[-1][1]["preserve_search_index"] is False


def test_function_signature_set_rejects_bad_input_and_rolls_back(setup) -> None:
    workspace, tools, patch = setup
    handler = tools["function_signature_set"].handler

    with pytest.raises(ToolInputError, match="signature"):
        handler("p", "400010", "  ")
    with pytest.raises(ToolInputError, match="未包含在函数中"):
        handler("p", "500000", "int f(void)")

    def unknown(program: Any, function: Any, text: str) -> Any:
        raise ToolInputError("无法解析函数签名：未知类型 Bogus")

    patch.setattr(reverse, "_parse_signature", unknown)
    with pytest.raises(ToolInputError, match="Bogus"):
        handler("p", "400010", "int f(Bogus *x)")
    assert _events(workspace) == []

    patch.setattr(reverse, "_parse_signature", lambda *_: "def")

    def broken(*_: Any) -> None:
        raise RuntimeError("apply failed")

    patch.setattr(reverse, "_apply_signature", broken)
    with pytest.raises(RuntimeError, match="apply failed"):
        handler("p", "400010", "int f(void)")
    assert _events(workspace)[-1] == ("end", False)
    assert workspace.saved == []


class FakeSymbol:
    def __init__(self, name: str, data_type: str, *, parameter: bool) -> None:
        self.name, self.data_type, self.parameter = name, data_type, parameter

    def getName(self) -> str:
        return self.name

    def getDataType(self) -> str:
        return self.data_type

    def getStorage(self) -> str:
        return "Stack[-0x18]:4"

    def isParameter(self) -> bool:
        return self.parameter


class FakeHigh:
    def __init__(self, symbols: list[FakeSymbol]) -> None:
        self.symbols = symbols

    def getLocalSymbolMap(self) -> "FakeHigh":
        return self

    def getSymbols(self) -> list[FakeSymbol]:
        return self.symbols


def _decompiled(high: FakeHigh | None):
    @contextmanager
    def fake(program: Any, function: Any, timeout: int):
        class Results:
            def getHighFunction(self) -> FakeHigh | None:
                return high

        yield Results()

    return fake


def test_variable_update_commits_locals_and_parameters_by_decompiler_name(setup) -> None:
    workspace, tools, patch = setup
    calls: list[tuple[Any, ...]] = []
    symbols = [
        FakeSymbol("local_18", "int", parameter=False),
        FakeSymbol("param_1", "long", parameter=True),
    ]
    patch.setattr(reverse, "decompiled", _decompiled(FakeHigh(symbols)))
    patch.setattr(reverse, "_data_type", lambda program, text: f"DT({text})")
    patch.setattr(reverse, "_commit_params", lambda high: calls.append(("commit",)))
    patch.setattr(
        reverse,
        "_update_variable",
        lambda symbol, name, data_type: calls.append((symbol.name, name, data_type)),
    )
    handler = tools["variable_update"].handler

    local = handler("p", "400010", "local_18", new_name="attempts")
    param = handler("p", "400010", "param_1", data_type="char *")

    assert local == {
        "function": {"name": "old_name", "entry_point": "00400010"},
        "old": {"name": "local_18", "data_type": "int", "storage": "Stack[-0x18]:4"},
        "new": {"name": "attempts", "data_type": "int", "storage": "Stack[-0x18]:4"},
    }
    assert param["new"] == {
        "name": "param_1",
        "data_type": "DT(char *)",
        "storage": "Stack[-0x18]:4",
    }
    assert calls == [("local_18", "attempts", None), ("commit",), ("param_1", None, "DT(char *)")]
    assert workspace.saved == ["p", "p"]


def test_variable_update_validates_names_and_lists_known_variables(setup) -> None:
    workspace, tools, patch = setup
    handler = tools["variable_update"].handler
    patch.setattr(
        reverse, "decompiled", _decompiled(FakeHigh([FakeSymbol("a", "int", parameter=False)]))
    )

    with pytest.raises(ToolInputError, match="至少"):
        handler("p", "400010", "a")
    with pytest.raises(ToolInputError, match="name 不得为空"):
        handler("p", "400010", "a", new_name=" ")
    with pytest.raises(ToolInputError, match=r"missing.*可用变量：a"):
        handler("p", "400010", "missing", new_name="x")
    patch.setattr(reverse, "decompiled", _decompiled(None))
    with pytest.raises(RuntimeError, match="高层函数"):
        handler("p", "400010", "a", new_name="x")
    assert _events(workspace) == []


class FakeType:
    def __init__(self, name: str, kind: str, size: int) -> None:
        self.name, self.kind, self.size = name, kind, size

    def getName(self) -> str:
        return self.name

    def getPathName(self) -> str:
        return f"/mcp/{self.name}"

    def getLength(self) -> int:
        return self.size

    def getClass(self) -> "FakeType":
        return self

    def getSimpleName(self) -> str:
        return self.kind


def test_data_type_define_reports_kind_path_and_size(setup) -> None:
    workspace, tools, patch = setup
    seen: list[tuple[str, str]] = []

    def define(program: Any, source: str, category: str) -> list[FakeType]:
        seen.append((source, category))
        return [
            FakeType("pin", "StructureDB", 12),
            FakeType("mode", "EnumDB", 4),
            FakeType("cb", "TypedefDB", 8),
            FakeType("u", "UnionDB", 4),
            FakeType("fn", "FunctionDefinitionDB", 0),
        ]

    patch.setattr(reverse, "_define_types", define)

    result = tools["data_type_define"].handler("p", "struct pin { int a; };")

    assert [(item["name"], item["kind"], item["size"]) for item in result["types"]] == [
        ("pin", "struct", 12),
        ("mode", "enum", 4),
        ("cb", "typedef", 8),
        ("u", "union", 4),
        ("fn", "function", 0),
    ]
    assert result["types"][0]["path"] == "/mcp/pin"
    assert seen == [("struct pin { int a; };", "/mcp")]
    assert workspace.saved == ["p"]


def test_data_type_define_rejects_empty_source_and_relative_category_and_rolls_back(
    setup,
) -> None:
    workspace, tools, patch = setup
    handler = tools["data_type_define"].handler

    with pytest.raises(ToolInputError, match="c_source"):
        handler("p", " ")
    with pytest.raises(ToolInputError, match="category"):
        handler("p", "int x;", category="mcp")

    def broken(*_: Any) -> None:
        raise ToolInputError("C 声明解析失败：line 3")

    patch.setattr(reverse, "_define_types", broken)
    with pytest.raises(ToolInputError, match="line 3"):
        handler("p", "struct {", category="/custom")
    assert _events(workspace)[-1] == ("end", False)
    assert workspace.saved == []


def test_equate_set_uses_the_single_scalar_and_replaces_previous_name(setup) -> None:
    workspace, tools, _ = setup
    program = workspace.api.program
    program.listing.instruction = FakeInstruction([["EAX"], [FakeScalar(0x1234)]])
    handler = tools["equate_set"].handler

    first = handler("p", "400020", 1, "kFirst")
    second = handler("p", "400020", 1, "kSecond")

    assert first == {
        "address": "00400020",
        "operand_index": 1,
        "name": "kFirst",
        "value": 0x1234,
        "previous_name": None,
    }
    assert second["previous_name"] == "kFirst"
    assert list(program.equates.by_name) == ["kSecond"]
    assert program.equates.by_name["kSecond"].references == [("00400020", 1)]
    assert workspace.saved == ["p", "p"]


def test_equate_set_validates_operand_value_and_name_conflicts(setup) -> None:
    workspace, tools, _ = setup
    program = workspace.api.program
    handler = tools["equate_set"].handler
    program.listing.instruction = FakeInstruction(
        [["EAX"], [FakeScalar(1), FakeScalar(2)], [FakeScalar(7)]]
    )

    with pytest.raises(ToolInputError, match="指令起点"):
        handler("p", "400030", 0, "x")
    with pytest.raises(ToolInputError, match="超出范围"):
        handler("p", "400020", 3, "x")
    with pytest.raises(ToolInputError, match="0 个标量"):
        handler("p", "400020", 0, "x")
    with pytest.raises(ToolInputError, match="2 个标量"):
        handler("p", "400020", 1, "x")
    with pytest.raises(ToolInputError, match="name 不得为空"):
        handler("p", "400020", 2, " ")
    assert handler("p", "400020", 1, "kTwo", value=2)["value"] == 2
    with pytest.raises(ToolInputError, match="已存在且值为 2"):
        handler("p", "400020", 2, "kTwo")
    assert [event for event in _events(workspace) if event[0] == "end"] == [("end", True)]


def test_memory_patch_writes_bytes_clears_code_and_returns_instructions(setup) -> None:
    workspace, tools, patch = setup
    patch.setattr(
        reverse,
        "_redisassemble",
        lambda program, start, end: (True, [{"address": str(start), "text": f"NOP..{end}"}]),
    )

    result = tools["memory_patch"].handler("p", "400010", bytes_hex="90 90")

    assert result == {
        "address": "00400010",
        "old_bytes": "5589",
        "new_bytes": "9090",
        "redisassembled": True,
        "instructions": [{"address": "00400010", "text": "NOP..00400011"}],
    }
    assert [event for event in _events(workspace) if event[0] in {"clear", "set_bytes"}] == [
        ("clear", "0040000f", "00400015", False),
        ("set_bytes", "00400010", "9090"),
    ]
    assert workspace.saved == ["p"]


def test_memory_patch_reports_failed_redisassembly(setup) -> None:
    _, tools, patch = setup
    patch.setattr(reverse, "_redisassemble", lambda *_: (False, []))

    result = tools["memory_patch"].handler("p", "400010", bytes_hex="ff ff")

    assert result["redisassembled"] is False
    assert result["instructions"] == []


def test_redisassemble_checks_disassemble_command_return_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    applied: list[bool] = []

    class FakeCommand:
        def __init__(self, address_set: Any, restricted: Any, follow: bool) -> None:
            self.address_set = address_set

        def applyTo(self, program: Any, monitor: Any) -> bool:
            return applied.pop(0)

    disassemble_mod = types.ModuleType("ghidra.app.cmd.disassemble")
    disassemble_mod.DisassembleCommand = FakeCommand
    for name in ("ghidra", "ghidra.app", "ghidra.app.cmd"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "ghidra.app.cmd.disassemble", disassemble_mod)
    monkeypatch.setattr(reverse, "_address_set", lambda start, end: (start, end))
    monkeypatch.setattr(reverse, "_dummy_monitor", lambda: "MONITOR")

    class Listing:
        def getInstructions(self, address_set: Any, forward: bool) -> list[Any]:
            return []

    program = types.SimpleNamespace(getListing=lambda: Listing())

    applied.extend([True, False])
    assert reverse._redisassemble(program, FakeAddress(0x400010), FakeAddress(0x400011)) == (
        True,
        [],
    )
    assert reverse._redisassemble(program, FakeAddress(0x400010), FakeAddress(0x400011)) == (
        False,
        [],
    )


def test_memory_patch_assembles_every_line_in_sequence(setup) -> None:
    _, tools, patch = setup
    lines: list[str] = []

    def assemble(program: Any, start: Any, parsed: list[str]) -> bytes:
        lines.extend(parsed)
        return bytes(range(len(parsed)))

    patch.setattr(reverse, "_assemble", assemble)
    patch.setattr(reverse, "_redisassemble", lambda *_: (True, []))

    result = tools["memory_patch"].handler("p", "400010", assembly="mov w0,#0; ret\n nop ;")

    assert lines == ["mov w0,#0", "ret", "nop"]
    assert result["new_bytes"] == "000102"
    assert result["redisassembled"] is True


def test_memory_patch_rejects_invalid_requests_without_touching_memory(setup) -> None:
    workspace, tools, patch = setup
    handler = tools["memory_patch"].handler

    with pytest.raises(ToolInputError, match="必须且只能"):
        handler("p", "400010")
    with pytest.raises(ToolInputError, match="必须且只能"):
        handler("p", "400010", bytes_hex="90", assembly="nop")
    with pytest.raises(ToolInputError, match="十六进制"):
        handler("p", "400010", bytes_hex="9")
    with pytest.raises(ToolInputError, match="长度"):
        handler("p", "400010", bytes_hex="90" * 4097)
    with pytest.raises(ToolInputError, match="指令数"):
        handler("p", "400010", assembly=" ; ")
    with pytest.raises(ToolInputError, match="无法解析地址"):
        handler("p", "bad", bytes_hex="90")
    with pytest.raises(ToolInputError, match="内存块"):
        handler("p", "4000ff", bytes_hex="9090")
    workspace.api.program.memory.block = FakeBlock(initialized=False)
    with pytest.raises(ToolInputError, match="内存块"):
        handler("p", "400010", bytes_hex="90")
    workspace.api.program.memory.block = None
    with pytest.raises(ToolInputError, match="内存块"):
        handler("p", "400010", bytes_hex="90")
    assert _events(workspace) == []
    patch.setattr(reverse, "_assemble", lambda *_: b"")
    with pytest.raises(ToolInputError, match="长度"):
        handler("p", "400010", assembly="nop")


class FakeMonitor:
    def __init__(self, cancelled: bool = False) -> None:
        self.cancelled = cancelled

    def isCancelled(self) -> bool:
        return self.cancelled


def test_program_export_streams_exporter_output_into_the_file_store(
    setup, transfer: FileTransfer
) -> None:
    _, tools, patch = setup
    seen: list[tuple[str, Any]] = []
    patch.setattr(reverse, "_timeout_monitor", lambda seconds: FakeMonitor())

    def export_c(program: Any, destination: Path, monitor: Any, *, header: bool) -> Path:
        seen.append(("header" if header else "c", destination.name))
        produced = destination.with_suffix(".h" if header else ".c")
        produced.write_text("header" if header else "int main(void);")
        return produced

    def export_original(program: Any, destination: Path, monitor: Any) -> Path:
        seen.append(("binary", destination.name))
        destination.write_bytes(b"\x7fELF-patched")
        return destination

    patch.setattr(reverse, "_export_c", export_c)
    patch.setattr(reverse, "_export_original", export_original)
    handler = tools["program_export"].handler

    c_file = handler("p", "c")
    header = handler("p", "header")
    binary = handler("p", "binary")

    assert [item["name"] for item in (c_file, header, binary)] == [
        "libdemo.so.c",
        "libdemo.so.h",
        "libdemo.patched.so",
    ]
    assert [item[0] for item in seen] == ["c", "header", "binary"]
    assert transfer.store.blob_path(c_file["file_id"]).read_text() == "int main(void);"
    assert transfer.store.blob_path(header["file_id"]).read_text() == "header"
    assert transfer.store.blob_path(binary["file_id"]).read_bytes() == b"\x7fELF-patched"
    assert binary["size_bytes"] == len(b"\x7fELF-patched")
    assert binary["kind"] == "export"
    assert len(binary["sha256"]) == 64


def test_program_export_validates_arguments_and_discards_cancelled_exports(
    setup, transfer: FileTransfer
) -> None:
    _, tools, patch = setup
    handler = tools["program_export"].handler

    with pytest.raises(ToolInputError, match="format"):
        handler("p", "pdf")
    with pytest.raises(ToolInputError, match="timeout_seconds"):
        handler("p", "c", timeout_seconds=0)

    patch.setattr(reverse, "_timeout_monitor", lambda seconds: FakeMonitor(cancelled=True))
    patch.setattr(reverse, "_export_c", lambda program, destination, monitor, header: destination)

    def cancelled_export(program: Any, destination: Path, monitor: Any, *, header: bool) -> Path:
        destination.write_text("partial")
        return destination

    patch.setattr(reverse, "_export_c", cancelled_export)
    with pytest.raises(RuntimeError, match="取消"):
        handler("p", "c", timeout_seconds=1)
    assert transfer.store.list() == []


def test_gzf_export_saves_first_and_stores_a_packed_file_named_for_gzf_loader(
    setup, transfer: FileTransfer
) -> None:
    workspace, tools, patch = setup
    patch.setattr(reverse, "_timeout_monitor", lambda seconds: FakeMonitor())
    order: list[str] = []

    def export_gzf(program: Any, destination: Path, monitor: Any) -> Path:
        order.append(f"pack after save={workspace.saved == ['p']}")
        packed = destination.with_suffix(".gzf")
        packed.write_bytes(b"\xac\xed\x00\x05packed")
        return packed

    patch.setattr(reverse, "_export_gzf", export_gzf)

    stored = tools["program_export"].handler("p", "gzf")

    assert order == ["pack after save=True"]
    assert stored["name"] == "libdemo.so.gzf"
    assert transfer.store.blob_path(stored["file_id"]).read_bytes() == b"\xac\xed\x00\x05packed"


def test_binary_export_name_keeps_extensionless_names() -> None:
    assert reverse._export_name("Payload", "binary") == "Payload.patched"
    assert reverse._export_name("a.b.dylib", "binary") == "a.b.patched.dylib"


def test_program_export_documents_objc_header_timeout_behavior(setup) -> None:
    _, tools, _ = setup
    description = tools["program_export"].description
    assert "objc_header" in description and "不使用该超时" in description
