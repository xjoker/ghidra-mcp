from __future__ import annotations

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError


class Address:
    def __init__(self, offset: int) -> None:
        self.offset = offset

    def __str__(self) -> str:
        return f"{self.offset:08x}"

    def add(self, delta: int) -> Address:
        return Address(self.offset + delta)

    def subtract(self, other: Address) -> int:
        return self.offset - other.offset


class Block:
    def __init__(self, name: str, start: int) -> None:
        self.name, self.start = name, Address(start)

    def getName(self) -> str:
        return self.name

    def getStart(self) -> Address:
        return self.start


class Function:
    def __init__(self, name: str, entry: int) -> None:
        self.name, self.entry = name, Address(entry)

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> Address:
        return self.entry


class Reference:
    def __init__(self, origin: int) -> None:
        self.origin = Address(origin)

    def getFromAddress(self) -> Address:
        return self.origin


class Program:
    """selref 0x5000 被函数 0x2010 直接引用，selref 0x5008 被 0x3000 处的桩引用，桩被 0x2100 调用。"""

    def __init__(self) -> None:
        self.stub_block = Block("__objc_stubs", 0x3000)
        self.functions = [Function("caller", 0x2000), Function("other", 0x2100)]
        self.refs = {0x5000: [0x2010], 0x5008: [0x3004], 0x3000: [0x2104]}

    def getExecutableFormat(self) -> str:
        return "Mac OS X Mach-O"

    def getMemory(self):
        return self

    def getBlock(self, address: Address):
        return self.stub_block if address.offset in range(0x3000, 0x3100) else None

    def getReferenceManager(self):
        return self

    def getReferencesTo(self, address: Address):
        return [Reference(origin) for origin in self.refs.get(address.offset, [])]

    def getFunctionManager(self):
        return self

    def getFunctionContaining(self, address: Address):
        for function in reversed(self.functions):
            if (
                address.offset >= function.entry.offset
                and address.offset < function.entry.offset + 0x100
            ):
                return function
        return None


class Method:
    def __init__(self, name: str, implementation: int) -> None:
        self.name, self.implementation = name, implementation

    def getName(self) -> str:
        return self.name

    def getImplementation(self) -> int:
        return self.implementation


class Methods:
    def __init__(self, *methods: Method) -> None:
        self.methods = list(methods)

    def getMethods(self) -> list[Method]:
        return self.methods


class Data:
    def __init__(self, name: str, methods: Methods | None) -> None:
        self.name, self.methods = name, methods

    def getName(self) -> str:
        return self.name

    def getBaseMethods(self) -> Methods | None:
        return self.methods


class Class:
    def __init__(self, name: str, instance: Methods | None, meta: Methods | None) -> None:
        self.data, self.meta = Data(name, instance), Data(name, meta)

    def getData(self) -> Data:
        return self.data

    def getISA(self):
        return type("Meta", (), {"getData": lambda _s: self.meta})()


class Category:
    def __init__(self, name: str, cls: Class, instance: Methods) -> None:
        self.name, self.cls, self.instance = name, cls, instance

    def getName(self) -> str:
        return self.name

    def getCls(self) -> Class:
        return self.cls

    def getInstanceMethods(self) -> Methods:
        return self.instance

    def getClassMethods(self) -> None:
        return None


class Metadata:
    def __init__(self) -> None:
        vault = Class(
            "Vault",
            Methods(Method("open:", 0x4000), Method("close", 0x4010)),
            Methods(Method("open:", 0x4020)),
        )
        self.classes = [vault]
        self.categories = [Category("Extras", vault, Methods(Method("open:", 0x4030)))]
        self.closed = False

    def getClasses(self):
        return self.classes

    def getCategories(self):
        return self.categories

    def close(self) -> None:
        self.closed = True


def build(monkeypatch, *, strings, slots, objc_messages: str | None = None):
    import ghidra_mcp.tools.objc as objc

    program, metadata = Program(), Metadata()
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, selector: strings)
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _strings: [Address(a) for a in slots])
    monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: metadata)
    workspace = type(
        "W",
        (),
        {
            "get": lambda _s, _id: type("A", (), {"getCurrentProgram": lambda _a: program})(),
            "analysis_state": lambda _s, _id: {
                "analysis_profile": "fast" if objc_messages == "pending" else None,
                "objc_messages": objc_messages,
            },
        },
    )()
    registry = ToolRegistry()
    objc.register_objc_tools(registry, workspace)
    return {tool.name: tool for tool in registry.enabled_tools()}["objc_xrefs"], metadata


def test_objc_xrefs_returns_selref_users_stub_callers_and_implementations(monkeypatch) -> None:
    tool, metadata = build(monkeypatch, strings=[Address(0x6000)], slots=[0x5000, 0x5008])

    result = tool.handler("p1", "open:")

    assert tool.annotations.readOnlyHint is True
    assert result["selector_known"] is True and "hint" not in result
    assert result["call_sites"] == [
        {
            "address": "00002010",
            "via": "selref",
            "function": "caller",
            "function_entry": "00002000",
        },
        {
            "address": "00002104",
            "via": "objc_msgSend$ stub",
            "stub": "00003000",
            "dispatch": "objc_stub",
            "stub_address": "00003000",
            "function": "other",
            "function_entry": "00002100",
        },
    ]
    assert result["data_refs"] == []
    assert result["data_refs_truncated"] is False
    assert result["implementations"] == [
        {"class": "Vault", "kind": "instance", "address": "0x4000"},
        {"class": "Vault", "kind": "class", "address": "0x4020"},
        {"class": "Vault", "kind": "instance", "address": "0x4030", "category": "Extras"},
    ]
    assert metadata.closed is True


def test_objc_xrefs_hints_when_the_selector_or_its_references_are_missing(monkeypatch) -> None:
    unknown, _ = build(monkeypatch, strings=[], slots=[])
    assert unknown.handler("p1", "nope:")["selector_known"] is False
    assert "拼写" in unknown.handler("p1", "nope:")["hint"]

    unreferenced, _ = build(monkeypatch, strings=[Address(0x6000)], slots=[0x5100])
    result = unreferenced.handler("p1", "open:")
    assert result["call_sites"] == [] and "analysis_start" in result["hint"]

    pending, _ = build(
        monkeypatch, strings=[Address(0x6000)], slots=[0x5100], objc_messages="pending"
    )
    pending_result = pending.handler("p1", "open:")
    assert pending_result["call_sites"] == []
    assert "fast" in pending_result["hint"]
    assert 'analysis_start(profile="full")' in pending_result["hint"]
    assert "Objective-C Message Analyzer" in pending_result["hint"]


def test_objc_xrefs_bounds_call_sites_and_validates_arguments(monkeypatch) -> None:
    tool, _ = build(monkeypatch, strings=[Address(0x6000)], slots=[0x5000, 0x5008])

    limited = tool.handler("p1", "open:", limit=1)
    assert len(limited["call_sites"]) == 1 and limited["call_sites_truncated"] is True
    assert len(limited["implementations"]) == 1 and limited["implementations_truncated"] is True
    assert limited["selrefs_truncated"] is False

    many_slots, _ = build(
        monkeypatch,
        strings=[Address(0x6000)],
        slots=[0x5000 + index * 8 for index in range(70)],
    )
    truncated_slots = many_slots.handler("p1", "open:")
    assert len(truncated_slots["selrefs"]) == 64 and truncated_slots["selrefs_truncated"] is True
    for bad in ({"selector": ""}, {"selector": "x" * 300}, {"selector": "a", "limit": 0}):
        with pytest.raises(ToolInputError):
            tool.handler("p1", **bad)


def test_objc_xrefs_separates_non_executable_data_refs_from_call_sites(monkeypatch) -> None:
    import ghidra_mcp.tools.objc as objc

    class ExecBlock(Block):
        def __init__(self, name: str, start: int, *, execute: bool) -> None:
            super().__init__(name, start)
            self._execute = execute

        def isExecute(self) -> bool:
            return self._execute

    class SegmentedProgram(Program):
        def __init__(self) -> None:
            super().__init__()
            self.text_block = ExecBlock("__text", 0x2000, execute=True)
            self.stub_block = ExecBlock("__objc_stubs", 0x3000, execute=True)
            self.data_block = ExecBlock("__DATA_CONST", 0x7000, execute=False)
            self.refs = {
                0x5000: [0x2010, 0x7010],
                0x5008: [0x3004],
                0x3000: [0x2104, 0x7020],
            }

        def getBlock(self, address: Address):
            if address.offset in range(0x2000, 0x2200):
                return self.text_block
            if address.offset in range(0x3000, 0x3100):
                return self.stub_block
            if address.offset in range(0x7000, 0x7100):
                return self.data_block
            return None

    program, metadata = SegmentedProgram(), Metadata()
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, _s: [Address(0x6000)])
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _s: [Address(0x5000), Address(0x5008)])
    monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: metadata)
    workspace = type(
        "W",
        (),
        {"get": lambda _s, _id: type("A", (), {"getCurrentProgram": lambda _a: program})()},
    )()
    registry = ToolRegistry()
    objc.register_objc_tools(registry, workspace)
    tool = {t.name: t for t in registry.enabled_tools()}["objc_xrefs"]

    result = tool.handler("p1", "open:")
    assert [site["address"] for site in result["call_sites"]] == ["00002010", "00002104"]
    assert result["data_refs"] == [
        {
            "address": "00007010",
            "via": "selref",
            "function": None,
            "function_entry": None,
        },
        {
            "address": "00007020",
            "via": "objc_msgSend$ stub",
            "stub": "00003000",
            "dispatch": "objc_stub",
            "stub_address": "00003000",
            "function": None,
            "function_entry": None,
        },
    ]
    assert result["data_refs_truncated"] is False

    limited = tool.handler("p1", "open:", limit=1)
    assert len(limited["data_refs"]) == 1
    assert limited["data_refs_truncated"] is True


def test_objc_xrefs_falls_back_to_listing_instruction_when_block_missing(monkeypatch) -> None:
    import ghidra_mcp.tools.objc as objc

    class ListingProgram(Program):
        def __init__(self) -> None:
            super().__init__()
            self.refs = {0x5000: [0x2010, 0x8000]}
            self.instructions = {0x2010: object()}

        def getBlock(self, address: Address):
            return None

        def getListing(self):
            return self

        def getInstructionContaining(self, address: Address):
            return self.instructions.get(address.offset)

    program, metadata = ListingProgram(), Metadata()
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, _s: [Address(0x6000)])
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _s: [Address(0x5000)])
    monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: metadata)
    workspace = type(
        "W",
        (),
        {"get": lambda _s, _id: type("A", (), {"getCurrentProgram": lambda _a: program})()},
    )()
    registry = ToolRegistry()
    objc.register_objc_tools(registry, workspace)
    tool = {t.name: t for t in registry.enabled_tools()}["objc_xrefs"]

    result = tool.handler("p1", "open:")
    assert [site["address"] for site in result["call_sites"]] == ["00002010"]
    assert [ref["address"] for ref in result["data_refs"]] == ["00008000"]
    assert result["data_refs_truncated"] is False


def test_objc_xrefs_uses_memory_mirror_for_methname_and_selrefs(monkeypatch, tmp_path) -> None:
    from ghidra_mcp import memory_cache
    import ghidra_mcp.tools.objc as objc

    # __objc_methname at 0x6000:
    #   0x6000: "open:\0" (block start match!)
    #   0x6006: "reopen:\0" (must NOT match "open:")
    #   0x600e: "open:\0" (NUL-preceded match!)
    methname_bytes = b"open:\x00reopen:\x00open:\x00"
    # __objc_selrefs at 0x5000: 8-byte little-endian pointers to 0x6000 and 0x600e
    selrefs_bytes = (0x6000).to_bytes(8, "little") + (0x600E).to_bytes(8, "little")

    class SizedBlock(Block):
        def __init__(self, name: str, start: int, size: int) -> None:
            super().__init__(name, start)
            self._size = size

        def getSize(self) -> int:
            return self._size

        def isInitialized(self) -> bool:
            return True

    meth_block = SizedBlock("__objc_methname", 0x6000, len(methname_bytes))
    selref_block = SizedBlock("__objc_selrefs", 0x5000, len(selrefs_bytes))

    class MirrorProgram(Program):
        def getDefaultPointerSize(self) -> int:
            return 8

        def getBlocks(self):
            return [meth_block, selref_block]

        def findBytes(self, *_args):
            raise AssertionError("should search mmap mirror instead of Ghidra findBytes")

    bin_path = tmp_path / "objc.mcp_mem.bin"
    raw = methname_bytes + selrefs_bytes
    bin_path.write_bytes(raw)
    mirror = memory_cache.MemoryMirror(
        bin_path,
        memory_cache._meta_path_for(bin_path),
        (
            memory_cache.MappedBlockMeta("00006000", len(methname_bytes), 0),
            memory_cache.MappedBlockMeta("00005000", len(selrefs_bytes), len(methname_bytes)),
        ),
        len(raw),
    )
    try:
        program, metadata = MirrorProgram(), Metadata()
        monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: metadata)
        workspace = type(
            "W",
            (),
            {
                "get": lambda _s, _id: type("A", (), {"getCurrentProgram": lambda _a: program})(),
                "get_existing_memory_mirror": lambda _s, _id: mirror,
            },
        )()
        registry = ToolRegistry()
        objc.register_objc_tools(registry, workspace)
        tool = {t.name: t for t in registry.enabled_tools()}["objc_xrefs"]

        result = tool.handler("p1", "open:")
        assert result["selector_known"] is True
        assert result["selrefs"] == ["00005000", "00005008"]
        assert [site["address"] for site in result["call_sites"]] == ["00002010", "00002104"]
    finally:
        mirror.close()


def test_objc_xrefs_merges_csr_xref_cache_with_executable_filter(monkeypatch, tmp_path) -> None:
    import sys
    from types import ModuleType

    import ghidra_mcp
    import ghidra_mcp.tools.objc as objc

    class ExecBlock(Block):
        def __init__(self, name: str, start: int, *, execute: bool) -> None:
            super().__init__(name, start)
            self._execute = execute

        def isExecute(self) -> bool:
            return self._execute

    class FastProfileProgram(Program):
        def __init__(self) -> None:
            super().__init__()
            self.text_block = ExecBlock("__text", 0x2000, execute=True)
            self.stub_block = ExecBlock("__objc_stubs", 0x3000, execute=True)
            self.data_block = ExecBlock("__DATA_CONST", 0x7000, execute=False)
            self.refs = {0x5000: [0x2010]}  # Ghidra only knows 0x2010

        def getBlock(self, address: Address):
            if address.offset in range(0x2000, 0x2200):
                return self.text_block
            if address.offset in range(0x3000, 0x3100):
                return self.stub_block
            if address.offset in range(0x7000, 0x7100):
                return self.data_block
            return None

    class StubCache:
        def __init__(self) -> None:
            self.closed = False

        def query_to(self, target_addr: int, limit: int = 100) -> list[tuple[int, str]]:
            mapping = {
                0x5000: [
                    (0x2010, "ADRP_LDR"),  # duplicate of Ghidra
                    (0x2040, "ADRP_LDR"),  # executable code ref from CSR
                    (0x7010, "DATA"),  # non-executable data ref from CSR
                ],
                0x5008: [(0x3004, "ADRP_LDR")],  # stub ref from CSR
                0x3000: [(0x2104, "CALL")],  # stub caller from CSR
            }
            return mapping.get(target_addr, [])[:limit]

        def close(self) -> None:
            self.closed = True

    stub_cache = StubCache()
    stub_mod = ModuleType("ghidra_mcp.xref_cache")
    stub_mod.open_existing_xref_cache = lambda _p: stub_cache  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.xref_cache", stub_mod)
    monkeypatch.setattr(ghidra_mcp, "xref_cache", stub_mod, raising=False)

    program, metadata = FastProfileProgram(), Metadata()
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, _s: [Address(0x6000)])
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _s: [Address(0x5000), Address(0x5008)])
    monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: metadata)
    workspace = type(
        "W",
        (),
        {
            "get": lambda _s, _id: type("A", (), {"getCurrentProgram": lambda _a: program})(),
            "xref_cache_path": lambda _s, _id: tmp_path / "fast.mcp_xrefs.bin",
        },
    )()
    registry = ToolRegistry()
    objc.register_objc_tools(registry, workspace)
    tool = {t.name: t for t in registry.enabled_tools()}["objc_xrefs"]

    result = tool.handler("p1", "open:")
    assert stub_cache.closed is True
    assert [(s["address"], s["via"]) for s in result["call_sites"]] == [
        ("00002010", "selref"),
        ("00002040", "selref"),
        ("00002104", "objc_msgSend$ stub"),
    ]
    assert result["data_refs"] == [
        {
            "address": "00007010",
            "via": "selref",
            "function": None,
            "function_entry": None,
        }
    ]
