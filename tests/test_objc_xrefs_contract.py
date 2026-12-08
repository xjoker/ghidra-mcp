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
            "function": "other",
            "function_entry": "00002100",
        },
    ]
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
