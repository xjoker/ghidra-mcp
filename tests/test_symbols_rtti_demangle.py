"""Phase 2 (P1) 本地 PDB/DWARF 符号加载、统一多语言反重整、RTTI 与 apply_recovered 测试。"""

from __future__ import annotations

from pathlib import Path
import struct
from typing import Any

import pytest

from ghidra_mcp import demangler, rtti, swift_demangler
from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import ImportOptions
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools import symbols as symbol_tools


# ---------------------------------------------------------------- helpers / fakes


class FakeAddress:
    def __init__(self, offset: int) -> None:
        self.offset = int(offset)

    def add(self, delta: int) -> FakeAddress:
        return FakeAddress(self.offset + int(delta))

    def subtract(self, delta: int) -> FakeAddress:
        return FakeAddress(self.offset - int(delta))

    def getNewAddress(self, value: int) -> FakeAddress:
        return FakeAddress(int(value))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FakeAddress) and self.offset == other.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"0x{self.offset:08x}"


class FakeAddressSpace:
    def __init__(self, ptr_size: int = 8) -> None:
        self._ptr_size = ptr_size

    def getPointerSize(self) -> int:
        return self._ptr_size

    def getAddress(self, value: int | str) -> FakeAddress:
        if isinstance(value, str):
            return FakeAddress(int(value, 16))
        return FakeAddress(int(value))


class FakeAddressFactory:
    def __init__(self, ptr_size: int = 8) -> None:
        self._space = FakeAddressSpace(ptr_size)

    def getDefaultAddressSpace(self) -> FakeAddressSpace:
        return self._space


class FakeBlock:
    def __init__(self, start: int, end: int, *, execute: bool = False) -> None:
        self.start = start
        self.end = end
        self._execute = execute

    def isExecute(self) -> bool:
        return self._execute


class FakeMemory:
    """模拟 Ghidra 重定位后的程序内存（包含已重定位的 .data.rel.ro / .rdata 指针槽）。"""

    def __init__(self, *, big_endian: bool = False) -> None:
        self._big_endian = big_endian
        self._bytes: dict[int, int] = {}
        self._blocks: list[FakeBlock] = []

    def add_block(self, start: int, size: int, *, execute: bool = False) -> None:
        self._blocks.append(FakeBlock(start, start + size, execute=execute))

    def write_bytes(self, addr: int, data: bytes) -> None:
        for i, b in enumerate(data):
            self._bytes[addr + i] = b

    def write_ptr(self, addr: int, value: int, ptr_size: int = 8) -> None:
        fmt = (">Q" if self._big_endian else "<Q") if ptr_size == 8 else (">I" if self._big_endian else "<I")
        self.write_bytes(addr, struct.pack(fmt, value))

    def isBigEndian(self) -> bool:
        return self._big_endian

    def contains(self, addr: FakeAddress) -> bool:
        return addr.offset in self._bytes or any(b.start <= addr.offset < b.end for b in self._blocks)

    def getBlock(self, addr: FakeAddress) -> FakeBlock | None:
        for block in self._blocks:
            if block.start <= addr.offset < block.end:
                return block
        return None

    def getBytes(self, addr: FakeAddress, buf: bytearray) -> int:
        for i in range(len(buf)):
            key = addr.offset + i
            if key not in self._bytes:
                raise MemoryError(f"unmapped at {key:#x}")
            buf[i] = self._bytes[key]
        return len(buf)


class FakeNamespace:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self, include_namespace: bool = False) -> str:
        return self._name


class FakeSymbol:
    def __init__(self, name: str, addr: FakeAddress, namespace: str = "Global") -> None:
        self._name = name
        self._addr = addr
        self._ns = FakeNamespace(namespace)

    def getName(self) -> str:
        return self._name

    def getAddress(self) -> FakeAddress:
        return self._addr

    def getParentNamespace(self) -> FakeNamespace:
        return self._ns


class FakeSymbolTable:
    def __init__(self, symbols: list[FakeSymbol]) -> None:
        self._symbols = list(symbols)

    def getAllSymbols(self, include_dynamic: bool = True) -> list[FakeSymbol]:
        return list(self._symbols)

    def getPrimarySymbol(self, addr: FakeAddress) -> FakeSymbol | None:
        for sym in self._symbols:
            if sym.getAddress() == addr:
                return sym
        return None

    def getSymbols(self, addr: FakeAddress) -> list[FakeSymbol]:
        return [sym for sym in self._symbols if sym.getAddress() == addr]


class FakeFunction:
    def __init__(self, name: str, entry: FakeAddress) -> None:
        self._name = name
        self._entry = entry

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> FakeAddress:
        return self._entry

    def setName(self, new_name: str, source: object) -> None:
        self._name = new_name


class FakeFunctionManager:
    def __init__(self, functions: list[FakeFunction]) -> None:
        self._by_addr = {fn.getEntryPoint(): fn for fn in functions}

    def getFunctionAt(self, addr: FakeAddress) -> FakeFunction | None:
        return self._by_addr.get(addr)

    def getFunctions(self, forward: bool = True) -> list[FakeFunction]:
        return list(self._by_addr.values())


class FakeInstruction:
    def __init__(self, addr: FakeAddress, mnemonic: str, text: str) -> None:
        self._addr = addr
        self._mnemonic = mnemonic
        self._text = text

    def getAddress(self) -> FakeAddress:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def __str__(self) -> str:
        return self._text


class FakeListing:
    def __init__(
        self,
        *,
        instructions: list[FakeInstruction] | None = None,
        comments: dict[tuple[object, FakeAddress], str] | None = None,
    ) -> None:
        self._instructions = instructions or []
        self.comments: dict[tuple[object, FakeAddress], str] = dict(comments or {})

    def getInstructions(self, forward: bool = True) -> list[FakeInstruction]:
        return list(self._instructions)

    def getComment(self, comment_type: object, addr: FakeAddress) -> str | None:
        return self.comments.get((comment_type, addr))

    def setComment(self, addr: FakeAddress, comment_type: object, text: str) -> None:
        self.comments[(comment_type, addr)] = text


class FakeOptions:
    def __init__(self) -> None:
        self.booleans: dict[str, bool] = {}
        self.strings: dict[str, str] = {}

    def contains(self, name: str) -> bool:
        return True

    def setBoolean(self, name: str, value: bool) -> None:
        self.booleans[name] = value

    def setString(self, name: str, value: str) -> None:
        self.strings[name] = value


class FakeProgram:
    def __init__(
        self,
        *,
        memory: FakeMemory | None = None,
        symbols: list[FakeSymbol] | None = None,
        functions: list[FakeFunction] | None = None,
        listing: FakeListing | None = None,
        ptr_size: int = 8,
        language_id: str = "x86:LE:64:default",
    ) -> None:
        self._memory = memory or FakeMemory()
        self._symbol_table = FakeSymbolTable(symbols or [])
        self._fn_manager = FakeFunctionManager(functions or [])
        self._listing = listing or FakeListing()
        self._ptr_size = ptr_size
        self._af = FakeAddressFactory(ptr_size)
        self._language_id = language_id
        self.options: dict[str, FakeOptions] = {
            "Analyzers": FakeOptions(),
            "Program Information": FakeOptions(),
        }
        self.transactions: list[tuple[str, bool]] = []
        self._tx_counter = 0
        self._active_tx: dict[int, str] = {}

    def getMemory(self) -> FakeMemory:
        return self._memory

    def getSymbolTable(self) -> FakeSymbolTable:
        return self._symbol_table

    def getFunctionManager(self) -> FakeFunctionManager:
        return self._fn_manager

    def getListing(self) -> FakeListing:
        return self._listing

    def getDefaultPointerSize(self) -> int:
        return self._ptr_size

    def getAddressFactory(self) -> FakeAddressFactory:
        return self._af

    def getLanguageID(self) -> str:
        return self._language_id

    def getOptions(self, name: str) -> FakeOptions:
        return self.options.setdefault(name, FakeOptions())

    def startTransaction(self, description: str) -> int:
        self._tx_counter += 1
        self._active_tx[self._tx_counter] = description
        return self._tx_counter

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        desc = self._active_tx.pop(tx_id, "")
        self.transactions.append((desc, commit))

    def canUndo(self) -> bool:
        return False

    def getUndoName(self) -> str:
        return ""


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self._program

    def toAddr(self, value: str) -> FakeAddress | None:
        try:
            return FakeAddress(int(value, 16))
        except ValueError:
            return None

    def getFunctionAt(self, addr: FakeAddress) -> FakeFunction | None:
        return self._program.getFunctionManager().getFunctionAt(addr)


class FakeWorkspace:
    def __init__(self, programs: dict[str, FakeProgram], store: FileStore | None = None) -> None:
        self._apis = {pid: FakeAPI(prog) for pid, prog in programs.items()}
        self.file_store = store
        self.save_calls: list[tuple[str, dict[str, Any]]] = []
        self.runtime = None

    def get(self, program_id: str) -> FakeAPI:
        if program_id not in self._apis:
            raise KeyError(program_id)
        return self._apis[program_id]

    def save(self, program_id: str, **kwargs: Any) -> None:
        self.save_calls.append((program_id, kwargs))


# ---------------------------------------------------------------- 1. ImportOptions


def test_import_options_symbols_sha256_identity_contract() -> None:
    legacy = ImportOptions()
    assert legacy.is_default is True
    assert legacy.identity() == "||||"

    legacy_with_base = ImportOptions(language_id="x86:LE:64:default", base_address="0x1000")
    assert legacy_with_base.identity() == "x86:LE:64:default|||||base=0x1000"

    digest = "a" * 64
    with_symbols = ImportOptions(symbols_sha256=digest)
    assert with_symbols.is_default is False
    assert with_symbols.identity() == f"|||||symbols={digest}"
    assert with_symbols.identity() != legacy.identity()

    with_both = ImportOptions(
        language_id="x86:LE:64:default",
        base_address="0x1000",
        symbols_sha256=digest,
    )
    assert with_both.identity() == f"x86:LE:64:default|||||base=0x1000|symbols={digest}"


# ---------------------------------------------------------------- 2. Zero-network contract


def test_disable_remote_symbol_servers_clears_pdb_and_dwarf_debuginfod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEBUGINFOD_URLS", "https://debuginfod.elfutils.org")
    monkeypatch.setenv("_NT_SYMBOL_PATH", "srv*https://msdl.microsoft.com/download/symbols")

    recorded: list[tuple[str, Any]] = []

    class FakePdbPlugin:
        @staticmethod
        def saveSymbolServerServiceConfig(cfg: Any) -> None:
            recorded.append(("pdb_plugin.saveSymbolServerServiceConfig", cfg))

    class FakeSymbolServerService:
        @staticmethod
        def setSymbolServers(servers: list[Any]) -> None:
            recorded.append(("symbol_server_service.setSymbolServers", servers))

    class FakeDebugInfoDProvider:
        @staticmethod
        def setEnabled(enabled: bool) -> None:
            recorded.append(("dwarf_debuginfod.setEnabled", enabled))

        @staticmethod
        def setUrls(urls: list[str]) -> None:
            recorded.append(("dwarf_debuginfod.setUrls", urls))

    class FakeExternalDebugService:
        @staticmethod
        def setSearchLocations(locs: list[Any]) -> None:
            recorded.append(("external_debug_service.setSearchLocations", locs))

    program = FakeProgram()
    result = symbol_tools.disable_remote_symbol_servers(
        program,
        pdb_plugin=FakePdbPlugin,
        symbol_server_service=FakeSymbolServerService,
        dwarf_debuginfod=FakeDebugInfoDProvider,
        external_debug_service=FakeExternalDebugService,
    )

    assert result["pdb_remote_disabled"] is True
    assert result["dwarf_debuginfod_disabled"] is True
    assert ("pdb_plugin.saveSymbolServerServiceConfig", None) in recorded
    assert ("symbol_server_service.setSymbolServers", []) in recorded
    assert ("dwarf_debuginfod.setEnabled", False) in recorded
    assert ("dwarf_debuginfod.setUrls", []) in recorded
    assert ("external_debug_service.setSearchLocations", []) in recorded
    assert program.options["Analyzers"].booleans["PDB Universal.Allow Remote Access"] is False
    assert program.options["Analyzers"].booleans["DWARF.Enable debuginfod"] is False


# ---------------------------------------------------------------- 3. program_load_symbols


def test_load_symbols_rejects_split_dwarf_dwo_and_dwp(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    dwo = store.add_export("foo.dwo", lambda s: s.write(b"\x7fELF" + bytes(32)))
    dwp = store.add_export("bar.dwp", lambda s: s.write(b"\x7fELF" + bytes(32)))
    workspace = FakeWorkspace({"p1": FakeProgram()}, store=store)
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace, store=store)
    load_fn = registry.get("program_load_symbols").handler

    for bad_id in (dwo.file_id, dwp.file_id):
        with pytest.raises(ToolInputError, match="split DWARF"):
            load_fn("p1", bad_id)


def test_load_symbols_rejects_oversized_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileStore(tmp_path / "files")
    pdb = store.add_export("big.pdb", lambda s: s.write(b"Microsoft C/C++ MSF 7.00\r\n" + bytes(32)))
    workspace = FakeWorkspace({"p1": FakeProgram()}, store=store)
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace, store=store)
    load_fn = registry.get("program_load_symbols").handler

    monkeypatch.setattr(symbol_tools, "MAX_SYMBOL_FILE_BYTES", 16)
    with pytest.raises(ToolInputError, match="512 MiB"):
        load_fn("p1", pdb.file_id)


def test_load_symbols_enforces_pdb_universal_analyzer_and_invalidates_caches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileStore(tmp_path / "files")
    pdb = store.add_export(
        "app.pdb", lambda s: s.write(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00" + bytes(32))
    )
    program = FakeProgram()
    workspace = FakeWorkspace({"p1": program}, store=store)
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace, store=store)
    load_fn = registry.get("program_load_symbols").handler

    created_analyzers: list[str] = []

    class PdbUniversalAnalyzer:
        def __init__(self) -> None:
            self.pdb_path: Path | None = None
            created_analyzers.append(type(self).__name__)

        def setPdbFile(self, path: Path) -> None:
            self.pdb_path = path

        def added(self, prog: Any, addr_set: Any, monitor: Any, log: Any) -> bool:
            log.appendMsg("PDB Universal applied")
            return True

    monkeypatch.setattr(symbol_tools, "_create_pdb_universal_analyzer", PdbUniversalAnalyzer)

    result = load_fn("p1", pdb.file_id, kind="auto")
    assert result["kind"] == "pdb"
    assert result["analyzer"] == "PDB Universal"
    assert result["applied"] is True
    assert result["caches_invalidated"] is True
    assert result["network_disabled"]["pdb_remote_disabled"] is True
    assert result["network_disabled"]["dwarf_debuginfod_disabled"] is True
    assert created_analyzers == ["PdbUniversalAnalyzer"]
    assert program.transactions == [("Load local PDB symbols", True)]
    assert workspace.save_calls == [
        ("p1", {"preserve_search_index": False, "preserve_memory_mirror": True})
    ]
    assert program.options["Analyzers"].strings["PDB Universal.PDB File"].endswith("app.pdb")


def test_load_symbols_rejects_legacy_pdb_analyzer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileStore(tmp_path / "files")
    pdb = store.add_export(
        "legacy.pdb", lambda s: s.write(b"Microsoft C/C++ MSF 7.00\r\n" + bytes(32))
    )
    workspace = FakeWorkspace({"p1": FakeProgram()}, store=store)
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace, store=store)
    load_fn = registry.get("program_load_symbols").handler

    class PdbAnalyzer:
        def added(self, prog: Any, addr_set: Any, monitor: Any, log: Any) -> bool:
            return True

    monkeypatch.setattr(symbol_tools, "_create_pdb_universal_analyzer", PdbAnalyzer)

    with pytest.raises(RuntimeError, match="PdbUniversalAnalyzer"):
        load_fn("p1", pdb.file_id, kind="pdb")


def test_load_symbols_dwarf_invokes_dwarf_analyzer_and_invalidates_caches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileStore(tmp_path / "files")
    dbg = store.add_export("libapp.so.debug", lambda s: s.write(b"\x7fELF" + bytes(48)))
    program = FakeProgram()
    workspace = FakeWorkspace({"p1": program}, store=store)
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace, store=store)
    load_fn = registry.get("program_load_symbols").handler

    class FakeDwarfAnalyzer:
        def __init__(self) -> None:
            self.debug_file: Path | None = None

        def setExternalDebugFile(self, path: Path) -> None:
            self.debug_file = path

        def added(self, prog: Any, addr_set: Any, monitor: Any, log: Any) -> bool:
            log.appendMsg("DWARF loaded")
            return True

    monkeypatch.setattr(symbol_tools, "_create_dwarf_analyzer", FakeDwarfAnalyzer)

    result = load_fn("p1", dbg.file_id, kind="auto")
    assert result["kind"] == "dwarf"
    assert result["analyzer"] == "DWARF"
    assert result["applied"] is True
    assert program.transactions == [("Load local DWARF symbols", True)]
    assert workspace.save_calls == [
        ("p1", {"preserve_search_index": False, "preserve_memory_mirror": True})
    ]
    assert program.options["Analyzers"].strings["DWARF.External Debug File"].endswith(
        "libapp.so.debug"
    )


# ---------------------------------------------------------------- 4. demangle_names


def test_demangle_names_routes_swift_msvc_itanium_rust(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    swift_calls: list[list[str]] = []

    def fake_expand_many(names: list[str], *, max_workers: int | None = None) -> dict[str, str]:
        swift_calls.append(list(names))
        return {
            "$s4main3FooC3baryyF": (
                "Demangling for $s4main3FooC3baryyF\n"
                "kind=Global\n"
                "main.Foo.bar() -> ()\n"
            )
        }

    monkeypatch.setattr(swift_demangler, "expand_many", fake_expand_many)

    inputs = [
        "$s4main3FooC3baryyF",
        "??_7Widget@ui@@6B@",
        "_ZN3app6Engine4tickEi",
        "_ZN4core3ptr13drop_in_place17h0123456789abcdefE",
        "_RNvCs1234_4demo3run",
        "plain_c_symbol",
    ]
    results = demangler.demangle_names(inputs, scheme="auto")
    assert len(results) == len(inputs)
    assert swift_calls == [["$s4main3FooC3baryyF"]]

    assert results[0]["scheme"] == "swift"
    assert results[0]["demangled"] == "main.Foo.bar() -> ()"
    assert results[0]["backend"] == "swift-demangle"

    assert results[1]["scheme"] == "msvc"
    assert results[1]["demangled"] == "ui::Widget::`vftable'"

    assert results[2]["scheme"] == "itanium"
    assert results[2]["demangled"] == "app::Engine::tick(int)"

    assert results[3]["scheme"] == "rust"
    assert results[3]["demangled"] == "core::ptr::drop_in_place"

    assert results[4]["scheme"] == "rust"
    assert results[4]["demangled"] == "demo::run"

    assert results[5]["scheme"] == "unknown"
    assert results[5]["demangled"] is None
    assert results[5]["error"] is not None


def test_demangle_names_batch_limit_and_scheme_validation() -> None:
    with pytest.raises(ValueError, match="500"):
        demangler.demangle_names(["_Z3foov"] * 501)
    with pytest.raises(ValueError, match="scheme"):
        demangler.demangle_names(["_Z3foov"], scheme="bogus")

    workspace = FakeWorkspace({})
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace)
    tool_fn = registry.get("demangle_symbols").handler
    with pytest.raises(ToolInputError, match="500"):
        tool_fn(["_Z3foov"] * 501)
    with pytest.raises(ToolInputError, match="scheme"):
        tool_fn(["_Z3foov"], scheme="bogus")


# ---------------------------------------------------------------- 5. rtti.py (relocated memory)


def test_rtti_extracts_msvc_and_itanium_from_relocated_memory() -> None:
    memory = FakeMemory(big_endian=False)
    memory.add_block(0x1000, 0x1000, execute=True)  # .text
    memory.add_block(0x2000, 0x1000, execute=False)  # .data.rel.ro / .rdata

    # --- Itanium C++ fixture (PIE/SO relocated .data.rel.ro) ---
    # _ZTVN3app6EngineE at 0x2100:
    #   slot 0: offset-to-top = 0
    #   slot 1: typeinfo ptr  = 0x2200 (_ZTIN3app6EngineE)
    #   slot 2: method 0      = 0x1100 (_ZN3app6Engine4tickEi)
    #   slot 3: method 1      = 0x1140 (FUN_00001140)
    #   slot 4: terminator    = 0
    memory.write_ptr(0x2100, 0)
    memory.write_ptr(0x2108, 0x2200)
    memory.write_ptr(0x2110, 0x1100)
    memory.write_ptr(0x2118, 0x1140)
    memory.write_ptr(0x2120, 0)

    # --- MSVC fixture ---
    # Complete Object Locator at 0x2300, pointed to by vftable[-1] (0x23f8)
    # ??_7Widget@ui@@6B@ at 0x2400:
    #   slot 0: method 0 = 0x1200 (FUN_00001200)
    #   slot 1: method 1 = 0x1240 (?draw@Widget@ui@@UEAAXXZ)
    #   slot 2: 0
    memory.write_ptr(0x23F8, 0x2300)
    memory.write_ptr(0x2400, 0x1200)
    memory.write_ptr(0x2408, 0x1240)
    memory.write_ptr(0x2410, 0)

    symbols = [
        FakeSymbol("_ZTVN3app6EngineE", FakeAddress(0x2100)),
        FakeSymbol("_ZTIN3app6EngineE", FakeAddress(0x2200)),
        FakeSymbol("RTTI_Complete_Object_Locator", FakeAddress(0x2300), namespace="ui::Widget"),
        FakeSymbol("??_7Widget@ui@@6B@", FakeAddress(0x2400)),
    ]
    functions = [
        FakeFunction("_ZN3app6Engine4tickEi", FakeAddress(0x1100)),
        FakeFunction("FUN_00001140", FakeAddress(0x1140)),
        FakeFunction("FUN_00001200", FakeAddress(0x1200)),
        FakeFunction("?draw@Widget@ui@@UEAAXXZ", FakeAddress(0x1240)),
    ]
    program = FakeProgram(memory=memory, symbols=symbols, functions=functions, ptr_size=8)

    result = rtti.extract_rtti_classes(program)
    assert result["memory_source"] == "ghidra_relocated_memory"
    assert result["abi"] == "mixed"
    assert result["total"] == 2

    by_name = {cls["name"]: cls for cls in result["classes"]}
    assert set(by_name) == {"app::Engine", "ui::Widget"}

    engine = by_name["app::Engine"]
    assert engine["abi"] == "itanium"
    assert engine["vtable_address"] == "0x00002100"
    assert engine["rtti_address"] == "0x00002200"
    assert engine["method_count"] == 2
    assert engine["methods"][0]["target_address"] == "0x00001100"
    assert engine["methods"][0]["demangled"] == "app::Engine::tick(int)"
    assert engine["methods"][1]["name"] == "FUN_00001140"

    widget = by_name["ui::Widget"]
    assert widget["abi"] == "msvc"
    assert widget["vtable_address"] == "0x00002400"
    assert widget["rtti_address"] == "0x00002300"
    assert widget["method_count"] == 2
    assert widget["methods"][0]["target_address"] == "0x00001200"
    assert widget["methods"][1]["demangled"] == "ui::Widget::draw"

    filtered = rtti.extract_rtti_classes(program, contains="widget", include_vtable_methods=False)
    assert filtered["total"] == 1
    assert filtered["classes"][0]["name"] == "ui::Widget"
    assert filtered["classes"][0]["methods"] == []


# ---------------------------------------------------------------- 6. apply_recovered


def test_apply_recovered_rtti_dry_run_and_apply() -> None:
    memory = FakeMemory(big_endian=False)
    memory.add_block(0x1000, 0x1000, execute=True)
    memory.add_block(0x2000, 0x1000, execute=False)
    memory.write_ptr(0x2100, 0)
    memory.write_ptr(0x2108, 0x2200)
    memory.write_ptr(0x2110, 0x1100)
    memory.write_ptr(0x2118, 0x1140)
    memory.write_ptr(0x2120, 0)

    fn_mangled = FakeFunction("_ZN3app6Engine4tickEi", FakeAddress(0x1100))
    fn_default = FakeFunction("FUN_00001140", FakeAddress(0x1140))
    program = FakeProgram(
        memory=memory,
        symbols=[FakeSymbol("_ZTVN3app6EngineE", FakeAddress(0x2100))],
        functions=[fn_mangled, fn_default],
    )
    workspace = FakeWorkspace({"p1": program})
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace)
    apply_fn = registry.get("apply_recovered").handler

    # dry_run=True: preview only, no mutation, no transaction, no save
    preview = apply_fn("p1", source="rtti", dry_run=True, limit=50)
    assert preview["dry_run"] is True
    assert preview["proposed_count"] == 2
    assert preview["applied_count"] == 0
    assert fn_default.getName() == "FUN_00001140"
    assert program.transactions == []
    assert workspace.save_calls == []

    # dry_run=False: applies both edits inside one transaction and saves
    applied = apply_fn("p1", source="rtti", dry_run=False, limit=50)
    assert applied["dry_run"] is False
    assert applied["applied_count"] == 2
    assert applied["skipped_count"] == 0
    assert fn_default.getName() == "app::Engine::vfunc_1"
    assert ("PLATE", FakeAddress(0x1100)) in program.getListing().comments
    assert program.transactions == [("Apply recovered rtti", True)]
    assert workspace.save_calls == [
        ("p1", {"preserve_search_index": False, "preserve_memory_mirror": True})
    ]


def test_apply_recovered_go_syscalls_and_fid() -> None:
    fn_go = FakeFunction("FUN_00001000", FakeAddress(0x1000))
    fn_fid = FakeFunction("FUN_00001080", FakeAddress(0x1080))
    listing = FakeListing(
        instructions=[
            FakeInstruction(FakeAddress(0x1010), "mov", "mov x8, #0x40"),
            FakeInstruction(FakeAddress(0x1014), "svc", "svc #0x0"),
        ],
        comments={("PLATE", FakeAddress(0x1080)): "FID: crypto_sha256_init"},
    )
    program = FakeProgram(
        symbols=[FakeSymbol("main.handleRequest", FakeAddress(0x1000))],
        functions=[fn_go, fn_fid],
        listing=listing,
        language_id="AARCH64:LE:64:v8A",
    )
    workspace = FakeWorkspace({"p1": program})
    registry = ToolRegistry()
    symbol_tools.register_symbol_tools(registry, workspace)
    apply_fn = registry.get("apply_recovered").handler

    go_res = apply_fn("p1", source="go", dry_run=False)
    assert go_res["applied_count"] == 1
    assert fn_go.getName() == "main.handleRequest"

    sc_res = apply_fn("p1", source="syscalls", dry_run=False)
    assert sc_res["applied_count"] == 1
    assert "write" in listing.comments[("EOL", FakeAddress(0x1014))]

    fid_res = apply_fn("p1", source="fid", dry_run=False)
    assert fid_res["applied_count"] == 1
    assert fn_fid.getName() == "crypto_sha256_init"

    with pytest.raises(ToolInputError, match="source"):
        apply_fn("p1", source="invalid")
