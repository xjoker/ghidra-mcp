from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import struct

import pytest

from ghidra_mcp.macho import (
    CSMAGIC_EMBEDDED_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_SIGNATURE,
    LC_BUILD_VERSION,
    LC_CODE_SIGNATURE,
    LC_ENCRYPTION_INFO_64,
    LC_ID_DYLIB,
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_RPATH,
    LC_SEGMENT_64,
    LC_UUID,
    LC_VERSION_MIN_IPHONEOS,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError

ARM64 = 0x0100000C


# ---- Mach-O 假对象 ----------------------------------------------------------------------------


@dataclass
class Command:
    type: int
    size: int = 24
    extra: dict[str, object] = field(default_factory=dict)

    def getCommandType(self) -> int:
        return self.type - (1 << 32) if self.type >= 1 << 31 else self.type

    def getCommandSize(self) -> int:
        return self.size

    def __getattr__(self, name: str):
        if name in self.extra:
            value = self.extra[name]
            return lambda: value
        raise AttributeError(name)


class Text:
    def __init__(self, value: str) -> None:
        self.value = value

    def getString(self) -> str:
        return self.value


def dylib(command_type: int, name: str, current: int, compat: int) -> Command:
    library = Command(
        0,
        extra={
            "getName": Text(name),
            "getCurrentVersion": current,
            "getCompatibilityVersion": compat,
            "getTimestamp": 2,
        },
    )
    return Command(command_type, extra={"getDynamicLibrary": library})


class Header:
    def __init__(
        self, commands: list[Command], *, file_type: int = 2, flags: int = 0x200085
    ) -> None:
        self.commands = commands
        self.file_type = file_type
        self.flags = flags

    def getMagic(self) -> int:
        return -17958193  # 0xFEEDFACF

    def getCpuType(self) -> int:
        return ARM64

    def getCpuSubType(self) -> int:
        return 0x80000002

    def getFileType(self) -> int:
        return self.file_type

    def getFlags(self) -> int:
        return self.flags

    def getNumberOfCommands(self) -> int:
        return len(self.commands)

    def getSizeOfCommands(self) -> int:
        return sum(item.size for item in self.commands)

    def is32bit(self) -> bool:
        return False

    def getLoadCommands(self) -> list[Command]:
        return self.commands


def signature_blob(xml: bytes) -> bytes:
    header = 12 + 8
    blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(xml)) + xml
    return (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, header + len(blob), 1)
        + struct.pack(">II", 5, header)
        + blob
    )


class FakeProgram:
    def __init__(self, executable_format: str = "Mac OS X Mach-O") -> None:
        self.format = executable_format

    def getExecutableFormat(self) -> str:
        return self.format


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self.program

    def toAddr(self, offset: int) -> str:
        return f"{offset:08x}"


class FakeWorkspace:
    def __init__(self, program: FakeProgram) -> None:
        self.api = FakeAPI(program)

    def get(self, program_id: str) -> FakeAPI:
        assert program_id == "p1"
        return self.api


def tools_for(program: FakeProgram) -> dict:
    from ghidra_mcp.tools.binary import register_binary_tools

    registry = ToolRegistry()
    register_binary_tools(registry, FakeWorkspace(program))
    return {tool.name: tool for tool in registry.enabled_tools()}


def macho_tools(monkeypatch: pytest.MonkeyPatch, header: Header, file_bytes: bytes = b""):
    import ghidra_mcp.tools.binary as binary

    @contextmanager
    def open_header(_program):
        yield header

    monkeypatch.setattr(binary, "_open_macho_header", open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, offset, size: file_bytes[offset : offset + size]
    )
    return tools_for(FakeProgram())


def full_header(
    xml: bytes = b"<plist><dict/></plist>", *, cryptid: int = 0
) -> tuple[Header, bytes]:
    blob = signature_blob(xml)
    commands = [
        Command(LC_SEGMENT_64),
        Command(LC_UUID, extra={"getUUID": bytes(range(16))}),
        Command(
            LC_BUILD_VERSION, extra={"getPlatform": 2, "getMinOS": 0x000F0000, "getSdk": 0x00110200}
        ),
        dylib(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib", 0x04F70000 | 0x100, 0x10000),
        dylib(LC_LOAD_WEAK_DYLIB, "@rpath/Foo.framework/Foo", 0x10203, 0x10000),
        dylib(LC_ID_DYLIB, "@rpath/App", 0x10000, 0x10000),
        Command(LC_RPATH, extra={"getPath": Text("@executable_path/Frameworks")}),
        Command(
            LC_ENCRYPTION_INFO_64,
            extra={"getCryptID": cryptid, "getCryptOffset": 0x4000, "getCryptSize": 0x8000},
        ),
        Command(
            LC_CODE_SIGNATURE, extra={"getLinkerDataOffset": 0, "getLinkerDataSize": len(blob)}
        ),
    ]
    return Header(commands), blob


# ---- macho_info ------------------------------------------------------------------------------


def test_macho_info_summarizes_header_dylibs_platform_uuid_and_entitlements(monkeypatch) -> None:
    header, blob = full_header()
    tools = macho_tools(monkeypatch, header, blob)

    info = tools["macho_info"].handler("p1")

    assert tools["macho_info"].annotations.readOnlyHint is True
    assert info["header"]["cpu_type"] == "arm64"
    assert info["header"]["cpu_subtype"] == "arm64e"
    assert info["header"]["file_type"] == "execute"
    assert info["header"]["flags"] == ["NOUNDEFS", "DYLDLINK", "TWOLEVEL", "PIE"]
    assert info["header"]["is_64bit"] is True
    assert info["uuid"] == "00010203-0405-0607-0809-0a0b0c0d0e0f"
    assert info["platforms"] == [
        {"platform": "iOS", "minos": "15.0", "sdk": "17.2", "source": "LC_BUILD_VERSION"}
    ]
    assert [(d["kind"], d["name"]) for d in info["dylibs"]] == [
        ("load", "/usr/lib/libSystem.B.dylib"),
        ("weak", "@rpath/Foo.framework/Foo"),
    ]
    assert info["dylibs"][1]["current_version"] == "1.2.3"
    assert info["install_name"] == "@rpath/App"
    assert info["rpaths"] == ["@executable_path/Frameworks"]
    assert info["encrypted"] is False and info["warnings"] == []
    assert info["encryption"] == [
        {"command": "LC_ENCRYPTION_INFO_64", "cryptid": 0, "offset": 0x4000, "size": 0x8000}
    ]
    assert info["code_signature"]["entitlements"] == "<plist><dict/></plist>"
    assert info["load_command_counts"]["LC_LOAD_DYLIB"] == 1


def test_macho_info_warns_when_the_binary_is_still_fairplay_encrypted(monkeypatch) -> None:
    header, blob = full_header(cryptid=1)
    tools = macho_tools(monkeypatch, header, blob)

    info = tools["macho_info"].handler("p1")

    assert info["encrypted"] is True
    assert len(info["warnings"]) == 1 and "cryptid" in info["warnings"][0]


def test_macho_info_reads_legacy_version_min_and_is_bounded(monkeypatch) -> None:
    commands = [
        Command(LC_VERSION_MIN_IPHONEOS, extra={"getVersion": 0x000C0000, "getSdk": 0x000D0100})
    ] + [dylib(LC_LOAD_DYLIB, f"/lib{index}.dylib", 0x10000, 0x10000) for index in range(600)]
    tools = macho_tools(monkeypatch, Header(commands))

    info = tools["macho_info"].handler("p1", max_load_commands=5)

    assert info["platforms"][0] == {
        "platform": "iOS",
        "minos": "12.0",
        "sdk": "13.1",
        "source": "LC_VERSION_MIN_IPHONEOS",
    }
    assert len(info["load_commands"]) == 5 and info["load_commands_truncated"] is True
    assert len(info["dylibs"]) == 512 and info["dylibs_truncated"] is True
    assert info["code_signature"]["present"] is False
    for bad in (
        {"max_load_commands": 0},
        {"max_load_commands": 1001},
        {"max_entitlement_chars": 0},
    ):
        with pytest.raises(ToolInputError):
            tools["macho_info"].handler("p1", **bad)


def test_macho_info_rejects_non_macho_programs_before_parsing() -> None:
    tools = tools_for(FakeProgram("Executable and Linking Format (ELF)"))

    with pytest.raises(ToolInputError, match="不是 Mach-O"):
        tools["macho_info"].handler("p1")
    with pytest.raises(ToolInputError, match="不是 Mach-O"):
        tools["objc_classes"].handler("p1")


def test_dyld_cache_components_count_as_macho_programs() -> None:
    from ghidra_mcp.tools.binary import _require_macho

    _require_macho(FakeProgram("Extracted DYLD Component"), "macho_info")
    with pytest.raises(ToolInputError, match="不是 Mach-O"):
        _require_macho(FakeProgram("Raw Binary"), "macho_info")


# ---- imports_exports_list ---------------------------------------------------------------------


class Loc:
    def __init__(self, library: str, label: str, original: str | None = None, address=None) -> None:
        self.library, self.label, self.original, self.address = library, label, original, address

    def getLibraryName(self) -> str:
        return self.library

    def getLabel(self) -> str:
        return self.label

    def getOriginalImportedName(self) -> str | None:
        return self.original

    def getAddress(self):
        return self.address

    def isFunction(self) -> bool:
        return True

    def getExternalSpaceAddress(self) -> str:
        return "EXTERNAL:00000010"


class ExternalManager:
    def __init__(self, libraries: dict[str, list[Loc]]) -> None:
        self.libraries = libraries

    def getExternalLibraryNames(self) -> list[str]:
        return list(self.libraries)

    def getExternalLibraryPath(self, name: str) -> str | None:
        return f"/usr/lib/{name}" if name != "<EXTERNAL>" else None

    def getLibraryOrdinal(self, name: str) -> int:
        return list(self.libraries).index(name)

    def getExternalLocations(self, name: str):
        return iter(self.libraries[name])


class Sym:
    def __init__(self, name: str) -> None:
        self.name = name

    def getName(self) -> str:
        return self.name


class SymbolTable:
    def __init__(self, entries: dict[str, str | None]) -> None:
        self.entries = entries

    def getExternalEntryPointIterator(self):
        return iter(self.entries)

    def getPrimarySymbol(self, address):
        name = self.entries[address]
        return None if name is None else Sym(name)


class ImportProgram(FakeProgram):
    def __init__(self) -> None:
        super().__init__()
        self.external = ExternalManager(
            {
                "libSystem.B.dylib": [
                    Loc("libSystem.B.dylib", "_malloc", None, "0001"),
                    Loc("libSystem.B.dylib", "_free"),
                ],
                "UIKit": [Loc("UIKit", "_UIApplicationMain")],
            }
        )
        self.symbols = SymbolTable({"00001000": "_main", "00002000": None})

    def getExternalManager(self) -> ExternalManager:
        return self.external

    def getSymbolTable(self) -> SymbolTable:
        return self.symbols


def test_imports_exports_list_pages_libraries_imports_and_exports() -> None:
    tools = tools_for(ImportProgram())
    handler = tools["imports_exports_list"].handler

    assert tools["imports_exports_list"].annotations.readOnlyHint is True
    assert handler("p1", kind="libraries") == [
        {"name": "libSystem.B.dylib", "path": "/usr/lib/libSystem.B.dylib", "ordinal": 0},
        {"name": "UIKit", "path": "/usr/lib/UIKit", "ordinal": 1},
    ]
    imports = handler("p1", kind="imports")
    assert [(item["library"], item["name"]) for item in imports] == [
        ("libSystem.B.dylib", "_malloc"),
        ("libSystem.B.dylib", "_free"),
        ("UIKit", "_UIApplicationMain"),
    ]
    assert imports[0]["address"] == "0001" and imports[1]["address"] is None
    assert [item["name"] for item in handler("p1", kind="imports", library="UIKit")] == [
        "_UIApplicationMain"
    ]
    assert [item["name"] for item in handler("p1", kind="imports", contains="free")] == ["_free"]
    assert [item["name"] for item in handler("p1", kind="imports", offset=1, limit=1)] == ["_free"]
    assert handler("p1", kind="exports") == [
        {"address": "00001000", "name": "_main"},
        {"address": "00002000", "name": None},
    ]
    assert len(handler("p1", kind="exports", limit=1)) == 1


def test_imports_exports_list_validates_arguments() -> None:
    handler = tools_for(ImportProgram())["imports_exports_list"].handler

    for bad in ({"kind": "symbols"}, {"offset": -1}, {"limit": 0}, {"limit": 1001}):
        with pytest.raises(ToolInputError):
            handler("p1", **bad)


# ---- objc_classes -----------------------------------------------------------------------------


class Method:
    def __init__(self, name: str, implementation: int) -> None:
        self.name, self.implementation = name, implementation

    def getName(self) -> str:
        return self.name

    def getImplementation(self) -> int:
        return self.implementation

    def getTypes(self) -> str:
        return "v16@0:8"


class MethodList:
    def __init__(self, methods: list[Method]) -> None:
        self.methods = methods

    def getMethods(self) -> list[Method]:
        return self.methods


class Protocol:
    def __init__(self, name: str, methods=()) -> None:
        self.name = name
        self.methods = list(methods)

    def getName(self) -> str:
        return self.name

    def getInstanceMethods(self) -> MethodList:
        return MethodList(self.methods)

    def getClassMethods(self) -> MethodList:
        return MethodList([])

    def getOptionalInstanceMethods(self) -> MethodList:
        return MethodList([])

    def getOptionalClassMethods(self) -> MethodList:
        return MethodList([])


class ProtocolList:
    def __init__(self, protocols: list[Protocol]) -> None:
        self.protocols = protocols

    def getProtocols(self) -> list[Protocol]:
        return self.protocols


class ClassData:
    def __init__(self, name: str, methods: list[Method], protocols: list[Protocol]) -> None:
        self.name, self.methods, self.protocols = name, methods, protocols

    def getName(self) -> str:
        return self.name

    def getBaseMethods(self) -> MethodList | None:
        return MethodList(self.methods) if self.methods else None

    def getBaseProtocols(self) -> ProtocolList | None:
        return ProtocolList(self.protocols) if self.protocols else None


class ObjcClass:
    def __init__(self, name, *, instance=(), meta=(), protocols=(), superclass=None) -> None:
        self.data = ClassData(name, list(instance), list(protocols))
        self.isa = type("Meta", (), {"getData": lambda _s: ClassData(name, list(meta), [])})()
        self.superclass = superclass

    def getData(self) -> ClassData:
        return self.data

    def getISA(self):
        return self.isa

    def getSuperClass(self):
        return self.superclass


class Category:
    def __init__(self, name: str, cls: ObjcClass | None, instance=(), class_methods=()) -> None:
        self.name, self.cls = name, cls
        self.instance, self.class_methods = list(instance), list(class_methods)

    def getName(self) -> str:
        return self.name

    def getCls(self):
        return self.cls

    def getInstanceMethods(self) -> MethodList | None:
        return MethodList(self.instance)

    def getClassMethods(self) -> MethodList | None:
        return MethodList(self.class_methods)

    def getProtocols(self) -> None:
        return None


class Metadata:
    def __init__(self) -> None:
        base = ObjcClass("NSObjectish")
        self.classes = [
            ObjcClass(
                "AppDelegate",
                instance=[
                    Method("applicationDidFinishLaunching:", 0x1000),
                    Method("dealloc", 0x1010),
                ],
                meta=[Method("sharedInstance", 0x1020)],
                protocols=[Protocol("UIApplicationDelegate")],
                superclass=base,
            ),
            ObjcClass("Helper", instance=[Method(f"m{index}", index) for index in range(5)]),
        ]
        self.protocols = [Protocol("Auth", [Method("login:", 0)])]
        self.categories = [Category("Extras", self.classes[0], [Method("extra", 0x2000)])]
        self.closed = False

    def getClasses(self):
        return self.classes

    def getProtocols(self):
        return self.protocols

    def getCategories(self):
        return self.categories

    def close(self) -> None:
        self.closed = True


def objc_tools(monkeypatch: pytest.MonkeyPatch):
    import ghidra_mcp.tools.binary as binary

    metadata = Metadata()
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _workspace, _program: metadata)
    return tools_for(FakeProgram()), metadata


def test_objc_classes_lists_classes_with_selectors_and_implementations(monkeypatch) -> None:
    tools, metadata = objc_tools(monkeypatch)

    result = tools["objc_classes"].handler("p1")

    assert tools["objc_classes"].annotations.readOnlyHint is True
    assert [item["name"] for item in result] == ["AppDelegate", "Helper"]
    delegate = result[0]
    assert delegate["superclass"] == "NSObjectish"
    assert delegate["instance_methods"] == [
        {
            "selector": "applicationDidFinishLaunching:",
            "implementation": "0x1000",
            "types": "v16@0:8",
        },
        {"selector": "dealloc", "implementation": "0x1010", "types": "v16@0:8"},
    ]
    assert delegate["class_methods"][0]["selector"] == "sharedInstance"
    assert delegate["protocols"] == ["UIApplicationDelegate"]
    assert result[1]["superclass"] is None
    assert metadata.closed is True


def test_objc_classes_filters_pages_and_bounds_methods(monkeypatch) -> None:
    tools, _ = objc_tools(monkeypatch)
    handler = tools["objc_classes"].handler

    assert [item["name"] for item in handler("p1", contains="help")] == ["Helper"]
    assert [item["name"] for item in handler("p1", offset=1, limit=1)] == ["Helper"]
    bounded = handler("p1", contains="Helper", max_methods=2)[0]
    assert len(bounded["instance_methods"]) == 2 and bounded["methods_truncated"] is True
    no_methods = handler("p1", include_methods=False)[0]
    assert "instance_methods" not in no_methods
    categories = handler("p1", kind="categories")
    assert categories[0]["name"] == "Extras" and categories[0]["class"] == "AppDelegate"
    assert categories[0]["instance_methods"][0]["selector"] == "extra"
    protocols = handler("p1", kind="protocols")
    assert protocols[0]["name"] == "Auth"
    assert protocols[0]["instance_methods"][0]["selector"] == "login:"
    for bad in ({"kind": "ivars"}, {"offset": -1}, {"limit": 0}, {"max_methods": 0}):
        with pytest.raises(ToolInputError):
            handler("p1", **bad)


class ExternalSuperclass:
    """外部父类（如 NSObject）：Ghidra 12.2 给出 getData() 为 null 的 Objc2Class。"""

    def getData(self) -> None:
        return None

    def getIndex(self) -> int:
        return 0x10010100


class ExternalSuperclassProgram(FakeProgram):
    def getSymbolTable(self) -> SymbolTable:
        return SymbolTable({"10010100": "_OBJC_CLASS_$_NSObject"})


def test_objc_classes_names_external_superclass_from_its_class_symbol(monkeypatch) -> None:
    import ghidra_mcp.tools.binary as binary

    metadata = Metadata()
    metadata.classes = [ObjcClass("SecretVault", superclass=ExternalSuperclass())]
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _workspace, _program: metadata)
    tools = tools_for(ExternalSuperclassProgram())

    result = tools["objc_classes"].handler("p1")

    assert result[0]["superclass"] == "NSObject"


class Placed:
    """带地址的 ObjC 条目：dyld 缓存组件里 libobjc 的条目落在本镜像段之外。"""

    def __init__(self, entry, address: int) -> None:
        self.entry, self.address = entry, address

    def getIndex(self) -> int:
        return self.address

    def __getattr__(self, name: str):
        return getattr(self.entry, name)


def dyld_objc_tools(monkeypatch: pytest.MonkeyPatch):
    import ghidra_mcp.tools.binary as binary

    metadata = Metadata()
    metadata.classes = [
        Placed(ObjcClass("OwnClass"), 0x1800),
        Placed(ObjcClass("NSObject"), 0x9000),
    ]
    metadata.protocols = [Placed(Protocol("OwnProto"), 0x1900), Placed(Protocol("OSProto"), 0x9100)]
    metadata.categories = [
        Placed(Category("OwnCat", None), 0x1A00),
        Placed(Category("Sys", None), 0x9200),
    ]
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _workspace, _program: metadata)
    monkeypatch.setattr(binary, "_own_image_ranges", lambda _program: [(0x1000, 0x2000)])
    return tools_for(FakeProgram("Extracted DYLD Component"))["objc_classes"].handler


def test_objc_classes_on_dyld_components_lists_only_the_programs_own_image(monkeypatch) -> None:
    handler = dyld_objc_tools(monkeypatch)

    assert [item["name"] for item in handler("p1")] == ["OwnClass"]
    assert [item["name"] for item in handler("p1", kind="protocols")] == ["OwnProto"]
    assert [item["name"] for item in handler("p1", kind="categories")] == ["OwnCat"]


def test_objc_classes_can_include_added_dyld_components(monkeypatch) -> None:
    handler = dyld_objc_tools(monkeypatch)

    names = [item["name"] for item in handler("p1", include_added_components=True)]

    assert names == ["OwnClass", "NSObject"]


def test_objc_classes_scoping_is_skipped_when_the_image_ranges_are_unknown(monkeypatch) -> None:
    import ghidra_mcp.tools.binary as binary

    handler = dyld_objc_tools(monkeypatch)
    monkeypatch.setattr(binary, "_own_image_ranges", lambda _program: None)

    assert len(handler("p1")) == 2


def test_objc_classes_on_plain_macho_programs_is_never_scoped(monkeypatch) -> None:
    tools, _ = objc_tools(monkeypatch)

    assert [item["name"] for item in tools["objc_classes"].handler("p1")] == [
        "AppDelegate",
        "Helper",
    ]
