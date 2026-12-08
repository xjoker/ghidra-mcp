from __future__ import annotations

from dataclasses import dataclass, field
import struct

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError

BASE = 0x1000


# ---- 内存与 Ghidra 假对象 ---------------------------------------------------------------------


class Memory:
    def __init__(self) -> None:
        self.data = bytearray(0x400)

    def put(self, address: int, raw: bytes) -> None:
        self.data[address - BASE : address - BASE + len(raw)] = raw

    def relative(self, field_address: int, target: int) -> None:
        self.put(field_address, struct.pack("<i", target - field_address))

    def getInt(self, address: int) -> int:
        return struct.unpack_from("<i", self.data, address - BASE)[0]

    def getByte(self, address: int) -> int:
        value = self.data[address - BASE]
        return value - 256 if value > 127 else value

    def getLong(self, address: int) -> int:
        return struct.unpack_from("<q", self.data, address - BASE)[0]


class Named:
    def __init__(self, name: str) -> None:
        self.name = name

    def getName(self, _qualified: bool = False) -> str:
        return self.name


class SymbolTable:
    def __init__(self, names: dict[int, str]) -> None:
        self.names = names

    def getPrimarySymbol(self, address: int):
        return Named(self.names[address]) if address in self.names else None


class Functions:
    def __init__(self, names: dict[int, str]) -> None:
        self.names = names

    def getFunctionAt(self, address: int):
        return Named(self.names[address]) if address in self.names else None


class Language:
    def __init__(self, name: str) -> None:
        self.name = name

    def getIdAsString(self) -> str:
        return self.name


class Program:
    def __init__(self, memory: Memory, *, languages=("Swift",), symbols=None, functions=None):
        self.memory, self.languages = memory, languages
        self.symbols, self.functions = symbols or {}, functions or {}

    def getExecutableFormat(self) -> str:
        return "Mac OS X Mach-O"

    def getMemory(self) -> Memory:
        return self.memory

    def getSymbolTable(self) -> SymbolTable:
        return SymbolTable(self.symbols)

    def getFunctionManager(self) -> Functions:
        return Functions(self.functions)

    def getReferenceManager(self):
        return type("Refs", (), {"getReferencesFrom": lambda _s, _a: []})()

    def getSourceLanguageIDs(self) -> list[Language]:
        return [Language(name) for name in self.languages]


class API:
    def __init__(self, program: Program) -> None:
        self.program = program

    def getCurrentProgram(self) -> Program:
        return self.program

    def toAddr(self, offset: int) -> int:
        return offset


class Workspace:
    def __init__(self, program: Program) -> None:
        self.api = API(program)

    def get(self, program_id: str) -> API:
        assert program_id == "p1"
        return self.api


@dataclass
class Kind:
    value: str

    def __str__(self) -> str:
        return self.value


@dataclass
class TargetClassDescriptor:
    base: int
    name: str
    flags: int
    superclass: int = 0
    fields: object = None
    vtable: list = field(default_factory=list)
    overrides: list = field(default_factory=list)
    generic: object = None

    def getBase(self):
        return self.base

    def getName(self):
        return self.name

    def getSuperclassType(self):
        return self.superclass

    def getFieldDescriptor(self, _all):
        return self.fields

    def getMethodDescriptors(self):
        return self.vtable

    def getMethodOverrideDescriptors(self):
        return self.overrides

    def getGenericHeader(self):
        return self.generic


@dataclass
class TargetStructDescriptor:
    base: int
    name: str
    fields: object = None

    def getBase(self):
        return self.base

    def getName(self):
        return self.name

    def getFieldDescriptor(self, _all):
        return self.fields

    def getGenericHeader(self):
        return None


@dataclass
class MethodFlags:
    kind: str
    instance: bool

    def getKind(self):
        return Kind(self.kind)

    def isInstance(self):
        return self.instance


@dataclass
class Method:
    base: int
    flags: MethodFlags

    def getBase(self):
        return self.base

    def getFlags(self):
        return self.flags


@dataclass
class Record:
    base: int
    name: str
    flags: int

    def getBase(self):
        return self.base

    def getFieldName(self):
        return self.name

    def getFlags(self):
        return self.flags


class Fields:
    def __init__(self, *records: Record) -> None:
        self.records = list(records)

    def getFieldRecords(self):
        return self.records


class Header:
    def __init__(self, count: int) -> None:
        self.count = count

    def getBaseHeader(self):
        return self

    def getNumParams(self):
        return self.count


@dataclass
class Protocol:
    base: int
    name: str

    def getBase(self):
        return self.base

    def getName(self):
        return self.name

    def getNumRequirements(self):
        return 1

    def getRequirements(self):
        flags = MethodFlags("Method", True)
        return [type("Req", (), {"getFlags": lambda _s: flags, "getImpl": lambda _s: 0})()]


@dataclass
class Conformance:
    base: int
    protocol: int
    type_ref: int
    kind: str
    witness: int

    def getBase(self):
        return self.base

    def getProtocol(self):
        return self.protocol

    def getTypeRef(self):
        return self.type_ref

    def getWitnessTablePattern(self):
        return self.witness

    def getConformanceFlags(self):
        return type("Flags", (), {"getKind": lambda _s: Kind(self.kind)})()


class Metadata:
    def __init__(self, types=(), protocols=(), conformances=()) -> None:
        self.types = {item.getName(): item for item in types}
        self.protocols, self.conformances = list(protocols), list(conformances)

    def getTargetTypeContextDescriptors(self):
        return self.types

    def getTargetProtocolDescriptors(self):
        return self.protocols

    def getTargetProtocolConformanceDescriptors(self):
        return self.conformances

    def getFieldDescriptors(self):
        return {}


def build_world():
    """模块 App 里有 struct Point、class Acct（继承 NSObject）、协议 Greeter 与 Acct 对它的遵循。"""
    memory = Memory()
    memory.put(0x1000, struct.pack("<i", 0))  # 模块描述符：kind 0
    memory.relative(0x1008, 0x1100)
    memory.put(0x1100, b"App\x00")
    for descriptor, flags in ((0x1020, 17), (0x1040, 16), (0x10E0, 3)):
        memory.put(descriptor, struct.pack("<i", flags))
        memory.relative(descriptor + 4, 0x1000)
    memory.relative(0x1054, 0x1200)  # 父类
    memory.put(0x1200, b"So8NSObjectC\x00")
    memory.relative(0x10F0 + 4, 0x1210)  # 字段 x: Int
    memory.put(0x1210, b"Si\x00")
    memory.relative(0x1104 + 0x10, 0x1220)  # 字段 origin: Point（符号引用）
    memory.put(0x1220, b"\x01" + struct.pack("<i", 0x1020 - 0x1221) + b"\x00")
    memory.relative(0x1124 + 0x10, 0x1240)  # 字段 mystery: 外部类型（间接引用）
    memory.put(0x1240, b"\x02" + struct.pack("<i", 0x1260 - 0x1241) + b"\x00")
    memory.relative(0x1084, 0x1300)  # 方法实现
    memory.relative(0x1098, 0x1310)  # 重写实现
    memory.relative(0x1164, 0x1040)  # 遵循的类型
    program = Program(
        memory,
        symbols={0x1260: "_$s10Foundation3URLVMn", 0x1300: "_$s3App4AcctC3fooyyF"},
        functions={0x1300: "Acct.foo()"},
    )
    return memory, program


def tools(program: Program, metadata: Metadata, monkeypatch):
    import ghidra_mcp.tools.swift as swift

    monkeypatch.setattr(swift, "_load_swift_metadata", lambda _w, _p: metadata)
    from ghidra_mcp.tools.swift import register_swift_tools

    registry = ToolRegistry()
    register_swift_tools(registry, Workspace(program))
    return {tool.name: tool for tool in registry.enabled_tools()}


@pytest.fixture(autouse=True)
def no_native_demangler(monkeypatch, tmp_path):
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing"))


def sample_metadata():
    _, program = build_world()
    point = TargetStructDescriptor(0x1020, "Point", Fields(Record(0x10F0, "x", 2)))
    acct = TargetClassDescriptor(
        0x1040,
        "Acct",
        16,
        superclass=-1,
        fields=Fields(Record(0x1104 + 0xC, "origin", 0), Record(0x1124 + 0xC, "mystery", 2)),
        vtable=[Method(0x1080, MethodFlags("Method", True))],
        overrides=[Method(0x1090, MethodFlags("Method", True))],
        generic=Header(2),
    )
    return program, Metadata(
        types=[acct, point],
        protocols=[Protocol(0x10E0, "Greeter")],
        conformances=[
            Conformance(0x1160, 0x10E0 - 0x1160, 0x1040 - 0x1164, "DirectTypeDescriptor", 0x100)
        ],
    )


# ---- swift_types ------------------------------------------------------------------------------


def test_swift_types_resolves_names_fields_superclass_and_methods(monkeypatch) -> None:
    program, metadata = sample_metadata()
    handler = tools(program, metadata, monkeypatch)["swift_types"].handler

    point, acct = handler("p1")

    assert (point["kind"], point["name"], point["descriptor"]) == ("struct", "Point", "0x1020")
    assert point["qualified_name"] == "App.Point"
    assert point["mangled_name"] == "$s3App5PointV"
    assert point["fields"] == [{"name": "x", "is_var": True, "type": None, "type_mangled": "Si"}]
    assert (acct["kind"], acct["qualified_name"], acct["mangled_name"]) == (
        "class",
        "App.Acct",
        "$s3App4AcctC",
    )
    assert acct["generic_param_count"] == 2
    assert acct["superclass"] is None and acct["superclass_mangled"] == "So8NSObjectC"
    assert [field["name"] for field in acct["fields"]] == ["origin", "mystery"]
    assert acct["fields"][0]["type"] == "App.Point"
    assert acct["fields"][1]["type"] == "_$s10Foundation3URLVMn"
    assert acct["methods"] == [
        {
            "kind": "Method",
            "instance": True,
            "implementation": "0x1300",
            "function": "Acct.foo()",
        },
        {
            "kind": "Override",
            "instance": None,
            "implementation": "0x1310",
            "function": None,
        },
    ]


def test_swift_types_filters_pages_and_drops_fields_and_methods(monkeypatch) -> None:
    program, metadata = sample_metadata()
    handler = tools(program, metadata, monkeypatch)["swift_types"].handler

    assert [item["name"] for item in handler("p1", contains="acc")] == ["Acct"]
    assert [item["name"] for item in handler("p1", offset=1, limit=1)] == ["Acct"]
    slim = handler("p1", contains="Acct", include_fields=False, include_methods=False)[0]
    assert "fields" not in slim and "methods" not in slim
    for bad in ({"kind": "ivars"}, {"offset": -1}, {"limit": 0}):
        with pytest.raises(ToolInputError):
            handler("p1", **bad)


def test_swift_types_lists_protocols_and_conformances(monkeypatch) -> None:
    program, metadata = sample_metadata()
    handler = tools(program, metadata, monkeypatch)["swift_types"].handler

    protocols = handler("p1", kind="protocols")
    assert protocols == [
        {
            "name": "Greeter",
            "qualified_name": "App.Greeter",
            "descriptor": "0x10e0",
            "requirement_count": 1,
            "requirements": [
                {"kind": "Method", "instance": True, "has_default_implementation": False}
            ],
        }
    ]
    conformances = handler("p1", kind="conformances")
    assert conformances == [
        {
            "conformance": "0x1160",
            "witness_table": "0x1268",
            "protocol": "App.Greeter",
            "type": "App.Acct",
            "type_kind": "DirectTypeDescriptor",
        }
    ]
    assert handler("p1", kind="conformances", contains="nothing") == []


def test_swift_types_reports_programs_without_swift_metadata(monkeypatch) -> None:
    _, program = build_world()
    program.languages = ("Objective-C",)
    handler = tools(program, Metadata(), monkeypatch)["swift_types"].handler

    with pytest.raises(ToolInputError, match="Swift"):
        handler("p1")
    program.languages = ("Swift",)
    assert handler("p1") == []


def test_swift_types_uses_the_native_demangler_when_available(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text('#!/bin/sh\nsed -e "s/^_\\{0,1\\}\\$s\\(.*\\)/D(\\1)/"\n', encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    program, metadata = sample_metadata()
    handler = tools(program, metadata, monkeypatch)["swift_types"].handler

    point, acct = handler("p1")

    assert point["fields"][0]["type"] == "D(SiD)"
    assert point["qualified_name_demangled"] == "D(3App5PointV)"
    assert acct["fields"][1]["type"] == "D(10Foundation3URLVMn)"
    assert acct["methods"][0]["function"] == "Acct.foo()"


def test_swift_types_conformances_filters_external_protocols_and_deduplicates_demangling(
    monkeypatch,
) -> None:
    import ghidra_mcp.swift_demangler as swift_demangler
    import ghidra_mcp.tools.swift as swift

    memory, program = build_world()
    # 两个外部协议（间接指针，低位置 1）：Codable @ 0x1280, View @ 0x1290
    # 两个 conformance：0x1180 -> Acct: Codable，0x11A0 -> Point: View，0x11C0 -> Point: Codable
    memory.relative(0x1184, 0x1040)  # Acct
    memory.relative(0x11A4, 0x1020)  # Point
    memory.relative(0x11C4, 0x1020)  # Point
    program.symbols[0x1280] = "_$sSEp"
    program.symbols[0x1290] = "_$s7SwiftUI4ViewMp"
    metadata = Metadata(
        types=[
            TargetStructDescriptor(0x1020, "Point"),
            TargetClassDescriptor(0x1040, "Acct", 16),
        ],
        conformances=[
            Conformance(0x1180, (0x1280 - 0x1180) | 1, 0x1040 - 0x1184, "DirectTypeDescriptor", 0),
            Conformance(0x11A0, (0x1290 - 0x11A0) | 1, 0x1020 - 0x11A4, "DirectTypeDescriptor", 0),
            Conformance(0x11C0, (0x1280 - 0x11C0) | 1, 0x1020 - 0x11C4, "DirectTypeDescriptor", 0),
        ],
    )

    demangle_calls: list[list[str]] = []
    fake_map = {
        "_$sSEp": "protocol descriptor for Swift.Encodable",
        "_$s7SwiftUI4ViewMp": "protocol descriptor for SwiftUI.View",
    }

    def fake_demangle_many(names: list[str]) -> list[dict[str, object]]:
        demangle_calls.append(list(names))
        return [{"mangled": n, "demangled": fake_map.get(n), "error": None} for n in names]

    monkeypatch.setattr(swift_demangler, "demangler_available", lambda: True)
    monkeypatch.setattr(swift_demangler, "demangle_many", fake_demangle_many)
    monkeypatch.setattr(swift, "_load_swift_metadata", lambda _w, _p: metadata)

    cache: dict[tuple[str, str], object] = {}

    class CachingWorkspace(Workspace):
        def cached_artifact(self, program_id: str, key: str, loader):
            cache_key = (program_id, key)
            if cache_key not in cache:
                cache[cache_key] = loader()
            return cache[cache_key]

    registry = ToolRegistry()
    swift.register_swift_tools(registry, CachingWorkspace(program))
    handler = {tool.name: tool.handler for tool in registry.enabled_tools()}["swift_types"]

    encodable = handler("p1", kind="conformances", contains="Encodable")
    assert [(item["type"], item["protocol"]) for item in encodable] == [
        ("App.Acct", "Swift.Encodable"),
        ("App.Point", "Swift.Encodable"),
    ]
    # 批量去重：3 条 conformance 仅 2 个唯一外部协议，且只调用 1 次 demangle_many
    assert demangle_calls == [["_$sSEp", "_$s7SwiftUI4ViewMp"]]

    # 第二次按不同关键词过滤直接命中缓存，不再重复调用 demangler
    views = handler("p1", kind="conformances", contains="view")
    assert [(item["type"], item["protocol"]) for item in views] == [
        ("App.Point", "SwiftUI.View"),
    ]
    assert len(demangle_calls) == 1


def test_swift_types_conformances_matches_raw_external_symbol_without_demangler(
    monkeypatch,
) -> None:
    memory, program = build_world()
    memory.relative(0x11A4, 0x1020)
    program.symbols[0x1290] = "_$s7SwiftUI4ViewMp"
    metadata = Metadata(
        types=[TargetStructDescriptor(0x1020, "Point")],
        conformances=[
            Conformance(0x11A0, (0x1290 - 0x11A0) | 1, 0x1020 - 0x11A4, "DirectTypeDescriptor", 0),
        ],
    )
    handler = tools(program, metadata, monkeypatch)["swift_types"].handler

    views = handler("p1", kind="conformances", contains="View")
    assert len(views) == 1
    assert views[0]["protocol"] == "_$s7SwiftUI4ViewMp"
    assert views[0]["type"] == "App.Point"


# ---- swift_demangle ---------------------------------------------------------------------------


def test_swift_demangle_batches_names_and_flags_unrecognized_ones(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text(
        '#!/bin/sh\nwhile read line; do case "$line" in \\$s*) echo "demangled:$line";; '
        '*) echo "$line";; esac; done\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    handler = tools(*sample_metadata(), monkeypatch)["swift_demangle"].handler

    result = handler(["$s3App5PointV", "plain", "  "])

    assert result[0] == {
        "mangled": "$s3App5PointV",
        "demangled": "demangled:$s3App5PointV",
        "error": None,
    }
    assert result[1]["demangled"] is None and result[1]["error"]
    assert result[2]["demangled"] is None and result[2]["error"]


def test_swift_demangle_validates_and_names_the_missing_demangler(monkeypatch) -> None:
    tool = tools(*sample_metadata(), monkeypatch)["swift_demangle"]

    assert tool.execution_lane == "control"
    with pytest.raises(ToolInputError, match="GHIDRA_SWIFT_DEMANGLER"):
        tool.handler(["$s3AppV"])
    for bad in ([], ["x"] * 501):
        with pytest.raises(ToolInputError):
            tool.handler(bad)


def _assert_pure_python_value(value: object) -> None:
    if value is None or isinstance(value, (str, int, float, bool)):
        return
    if isinstance(value, (tuple, list)):
        for item in value:
            _assert_pure_python_value(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            assert isinstance(key, str), f"non-str dict key: {type(key)}"
            _assert_pure_python_value(item)
        return
    raise AssertionError(f"cached artifact contains non-pure-Python object: {type(value)!r}")


def test_image_reads_scalars_and_cstrings_from_memory_mirror_without_jni(tmp_path) -> None:
    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
    from ghidra_mcp.tools.swift import _Image

    payload = bytearray(0x100)
    payload[0x00] = 0xAB
    struct.pack_into("<H", payload, 0x02, 0xBEEF)
    struct.pack_into("<I", payload, 0x04, 0xCAFEBABE)
    struct.pack_into("<i", payload, 0x08, -123456)
    struct.pack_into("<Q", payload, 0x10, 0x0123456789ABCDEF)
    payload[0x20 : 0x20 + len(b"HelloSwift\x00")] = b"HelloSwift\x00"
    payload[0x40] = 0x00

    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(payload)
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="1000", size=len(payload), file_offset=0),),
        len(payload),
    )

    class FallbackMemory:
        def __init__(self) -> None:
            self.calls: list[tuple[str, int]] = []

        def getByte(self, address: int) -> int:
            self.calls.append(("getByte", address))
            if address == 0x2000:
                return 0x5A
            raise IndexError(address)

        def getShort(self, address: int) -> int:
            self.calls.append(("getShort", address))
            raise IndexError(address)

        def getInt(self, address: int) -> int:
            self.calls.append(("getInt", address))
            if address == 0x2004:
                return -42
            raise IndexError(address)

        def getLong(self, address: int) -> int:
            self.calls.append(("getLong", address))
            raise IndexError(address)

    fb_memory = FallbackMemory()
    image = _Image(API(Program(fb_memory)), mirror=mirror)
    try:
        assert image.u8(0x1000) == 0xAB
        assert image.u16(0x1002) == 0xBEEF
        assert image.u32(0x1004) == 0xCAFEBABE
        assert image.i32(0x1008) == -123456
        assert image.s32(0x1008) == -123456
        assert image.u64(0x1010) == 0x0123456789ABCDEF
        assert image.cstring(0x1020) == "HelloSwift"
        assert image.cstring(0x1040) is None
        assert fb_memory.calls == []

        # Unmapped address falls back cleanly to Ghidra memory
        assert image.u8(0x2000) == 0x5A
        assert image.i32(0x2004) == -42
        assert fb_memory.calls == [("getByte", 0x2000), ("getInt", 0x2004)]
    finally:
        mirror.close()


def test_swift_types_uses_memory_mirror_and_caches_only_pure_python_artifacts(
    monkeypatch, tmp_path
) -> None:
    from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
    import ghidra_mcp.tools.swift as swift

    memory, program = build_world()
    _, metadata = sample_metadata()

    bin_path = tmp_path / "world.mcp_mem.bin"
    meta_path = tmp_path / "world.mcp_mem.meta.json"
    bin_path.write_bytes(memory.data)
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text=f"{BASE:x}", size=len(memory.data), file_offset=0),),
        len(memory.data),
    )

    class NoJniMemory:
        def getByte(self, address: int) -> int:
            raise AssertionError(f"unexpected JNI getByte({hex(address)})")

        def getInt(self, address: int) -> int:
            raise AssertionError(f"unexpected JNI getInt({hex(address)})")

        def getLong(self, address: int) -> int:
            raise AssertionError(f"unexpected JNI getLong({hex(address)})")

    program.memory = NoJniMemory()
    monkeypatch.setattr(swift, "_load_swift_metadata", lambda _w, _p: metadata)

    cache: dict[tuple[str, str], object] = {}

    class CachingMirrorWorkspace(Workspace):
        def get_existing_memory_mirror(self, program_id: str):
            assert program_id == "p1"
            return mirror

        def cached_artifact(self, program_id: str, key: str, loader):
            cache_key = (program_id, key)
            if cache_key not in cache:
                cache[cache_key] = loader()
            return cache[cache_key]

    registry = ToolRegistry()
    swift.register_swift_tools(registry, CachingMirrorWorkspace(program))
    handler = {tool.name: tool.handler for tool in registry.enabled_tools()}["swift_types"]

    try:
        point, acct = handler("p1", kind="types")
        assert point["qualified_name"] == "App.Point"
        assert acct["qualified_name"] == "App.Acct"
        assert acct["fields"][0]["type"] == "App.Point"
        assert handler("p1", kind="protocols")[0]["qualified_name"] == "App.Greeter"
        assert handler("p1", kind="conformances")[0]["type"] == "App.Acct"

        assert ("p1", "swift_types_index") in cache
        assert ("p1", "swift_conformances_index") in cache
        _assert_pure_python_value(cache[("p1", "swift_types_index")])
        _assert_pure_python_value(cache[("p1", "swift_conformances_index")])
    finally:
        mirror.close()


def test_objc_classes_caches_only_pure_python_artifacts(monkeypatch) -> None:
    import ghidra_mcp.tools.binary as binary

    class _ObjcMethod:
        def __init__(self, name: str, impl: int, types: str = "v16@0:8") -> None:
            self._name, self._impl, self._types = name, impl, types

        def getName(self) -> str:
            return self._name

        def getImplementation(self) -> int:
            return self._impl

        def getTypes(self) -> str:
            return self._types

    class _ObjcMethodList:
        def __init__(self, methods: list[_ObjcMethod]) -> None:
            self._methods = methods

        def getMethods(self) -> list[_ObjcMethod]:
            return self._methods

    class _ObjcProto:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

        def getInstanceMethods(self):
            return _ObjcMethodList([_ObjcMethod("req:", 0x10)])

        def getClassMethods(self):
            return None

        def getOptionalInstanceMethods(self):
            return None

        def getOptionalClassMethods(self):
            return None

    class _ObjcProtoList:
        def __init__(self, protos: list[_ObjcProto]) -> None:
            self._protos = protos

        def getProtocols(self):
            return self._protos

    class _ObjcClassData:
        def __init__(self, name: str, methods: list[_ObjcMethod]) -> None:
            self._name, self._methods = name, methods

        def getName(self) -> str:
            return self._name

        def getBaseMethods(self):
            return _ObjcMethodList(self._methods)

        def getBaseProtocols(self):
            return _ObjcProtoList([_ObjcProto("P1")])

    class _ObjcClass:
        def __init__(self, name: str, superclass=None) -> None:
            self._data = _ObjcClassData(
                name, [_ObjcMethod("a", 0x1000), _ObjcMethod("b", 0x1010)]
            )
            self._meta = type("M", (), {"getData": lambda _s: _ObjcClassData(name, [])})()
            self._super = superclass

        def getData(self):
            return self._data

        def getISA(self):
            return self._meta

        def getSuperClass(self):
            return self._super

    class _ObjcCat:
        def __init__(self, name: str, cls: _ObjcClass) -> None:
            self._name, self._cls = name, cls

        def getName(self) -> str:
            return self._name

        def getCls(self):
            return self._cls

        def getProtocols(self):
            return None

        def getInstanceMethods(self):
            return _ObjcMethodList([_ObjcMethod("ext", 0x2000)])

        def getClassMethods(self):
            return None

    cls = _ObjcClass("Demo", superclass=_ObjcClass("Base"))
    meta = type(
        "ObjcMeta",
        (),
        {
            "getClasses": lambda _s: [cls],
            "getProtocols": lambda _s: [_ObjcProto("Auth")],
            "getCategories": lambda _s: [_ObjcCat("Ext", cls)],
            "close": lambda _s: None,
        },
    )()
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _w, _p: meta)

    cache: dict[tuple[str, str], object] = {}

    class CachingWorkspace(Workspace):
        def cached_artifact(self, program_id: str, key: str, loader):
            cache_key = (program_id, key)
            if cache_key not in cache:
                cache[cache_key] = loader()
            return cache[cache_key]

    _, program = build_world()
    registry = ToolRegistry()
    binary.register_binary_tools(registry, CachingWorkspace(program))
    handler = {tool.name: tool.handler for tool in registry.enabled_tools()}["objc_classes"]

    classes = handler("p1", kind="classes", max_methods=1)
    assert classes[0]["name"] == "Demo"
    assert classes[0]["superclass"] == "Base"
    assert classes[0]["protocols"] == ["P1"]
    assert len(classes[0]["instance_methods"]) == 1
    assert classes[0]["methods_truncated"] is True
    assert "instance_methods" not in handler("p1", kind="classes", include_methods=False)[0]
    assert handler("p1", kind="protocols")[0]["name"] == "Auth"
    assert handler("p1", kind="categories")[0]["class"] == "Demo"

    for kind in ("classes", "protocols", "categories"):
        key = ("p1", f"objc_index:{kind}:0")
        assert key in cache
        _assert_pure_python_value(cache[key])
