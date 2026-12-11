from __future__ import annotations

from pathlib import Path
import random
import struct
from types import SimpleNamespace

import pytest

from android_samples import build_elf
from ghidra_mcp import elf
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError


def parse(data: bytes, **kwargs) -> elf.ElfReport:
    return elf.parse_elf(lambda offset, length: data[offset : offset + length], len(data), **kwargs)


def protections(**kwargs) -> dict:
    return parse(build_elf(**kwargs)).info["protections"]


# ---- 头部、依赖与注记 ---------------------------------------------------------------------------


def test_header_dependencies_and_android_ident() -> None:
    info = parse(
        build_elf(
            needed=("libc.so", "liblog.so"),
            soname="libgame.so",
            runpath="$ORIGIN/../lib:/vendor/lib",
            rpath="/old",
            build_id=bytes.fromhex("deadbeef00112233"),
            android_api=29,
        )
    ).info

    assert info["header"]["class"] == "ELF64" and info["header"]["endian"] == "little"
    assert info["header"]["machine"] == "aarch64" and info["header"]["file_type"] == "dyn"
    assert info["soname"] == "libgame.so"
    assert info["needed"] == ["libc.so", "liblog.so"]
    assert info["runpath"] == ["$ORIGIN/../lib", "/vendor/lib"] and info["rpath"] == ["/old"]
    assert info["build_id"] == "deadbeef00112233"
    assert info["android"] == {"api_level": 29, "ndk_version": "r27", "ndk_build": "12345678"}
    assert info["compiler"] == ["Android clang version 21", "Linker: LLD 21"]


@pytest.mark.parametrize(
    "kwargs, machine, bits, endian",
    [
        ({"bits": 32, "machine": 40}, "arm", 32, "little"),
        ({"bits": 64, "machine": 62}, "x86_64", 64, "little"),
        ({"bits": 32, "machine": 3}, "x86", 32, "little"),
        ({"bits": 32, "machine": 8, "big": True}, "mips", 32, "big"),
        ({"bits": 64, "machine": 21, "big": True}, "ppc64", 64, "big"),
    ],
)
def test_every_class_and_byte_order_parses(kwargs, machine, bits, endian) -> None:
    info = parse(build_elf(**kwargs, init_array=(0x1100,))).info

    assert (info["header"]["machine"], info["header"]["bits"], info["header"]["endian"]) == (
        machine,
        bits,
        endian,
    )
    assert info["needed"] == ["libc.so", "libdl.so"]
    assert info["symbols"] == {"imported": 2, "exported": 1, "dynamic_total": 3}
    assert info["android"]["api_level"] == 24


def test_without_an_android_note_the_field_is_null() -> None:
    assert parse(build_elf(android_api=None)).info["android"] is None


def test_sections_report_size_flags_and_entropy() -> None:
    sections = {
        s["name"]: s for s in parse(build_elf(text=bytes(range(256)) * 16)).info["sections"]
    }

    assert sections[".text"]["size"] == 4096 and sections[".text"]["flags"] == "AX"
    assert sections[".text"]["entropy"] == 8.0
    assert sections[".bss"]["entropy"] is None  # NOBITS 没有文件内容
    assert sections[".dynsym"]["address"].startswith("0x1")
    zeros = {s["name"]: s for s in parse(build_elf(text=bytes(4096))).info["sections"]}
    assert zeros[".text"]["entropy"] == 0.0


def test_section_list_is_bounded_and_extended_numbering_works() -> None:
    capped = parse(build_elf(), max_sections=3).info
    assert len(capped["sections"]) == 3 and capped["sections_truncated"] is True
    extended = parse(build_elf(ext_shnum=True)).info
    assert extended["header"]["section_header_count"] == len(extended["sections"]) == 10
    assert extended["sections"][1]["name"] == ".dynsym"


# ---- 符号 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("sections", [True, False])
@pytest.mark.parametrize("hash_kind", ["sysv", "gnu"])
def test_symbol_counts_with_section_headers_and_through_either_hash_table(
    sections: bool, hash_kind: str
) -> None:
    info = parse(
        build_elf(
            imports=("a", "b", "c"),
            exports=("X", "Y"),
            sections=sections,
            hash_kind=hash_kind,
        )
    ).info

    assert info["symbols"] == {"imported": 3, "exported": 2, "dynamic_total": 5}


# ---- 保护措施 -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs, relro, bind_now",
    [
        ({"relro": False}, "none", False),
        ({"relro": True}, "partial", False),
        ({"relro": True, "dt_flags": 8}, "full", True),
        ({"relro": True, "dt_flags_1": 1}, "full", True),
        ({"relro": True, "dt_bind_now": True}, "full", True),
        ({"relro": False, "dt_flags": 8}, "none", True),
    ],
)
def test_relro_matrix(kwargs, relro, bind_now) -> None:
    found = protections(**kwargs)

    assert (found["relro"], found["bind_now"]) == (relro, bind_now)


@pytest.mark.parametrize(
    "stack, nx", [(6, True), (7, False), (None, None)], ids=["rw", "rwx", "absent"]
)
def test_nx_follows_the_gnu_stack_header(stack, nx) -> None:
    assert protections(gnu_stack_flags=stack)["nx"] is nx


@pytest.mark.parametrize(
    "imports, canary, fortify",
    [
        (("strlen",), False, []),
        (("__stack_chk_fail", "strlen"), True, []),
        (("__stack_chk_guard",), True, []),
        (("__memcpy_chk", "__strlen_chk", "__strlen_chk"), False, ["__memcpy_chk", "__strlen_chk"]),
        (("__stack_chk_fail", "__sprintf_chk"), True, ["__sprintf_chk"]),
        (("__cxa_finalize", "__errno"), False, []),
    ],
)
def test_canary_and_fortify_come_from_imported_names(imports, canary, fortify) -> None:
    found = protections(imports=imports)

    assert found["stack_canary"] is canary
    assert found["fortify"] == {"enabled": bool(fortify), "functions": fortify}


def test_a_defined_symbol_with_a_canary_name_does_not_count_as_a_canary() -> None:
    assert protections(imports=(), exports=("__stack_chk_fail",))["stack_canary"] is False


def test_position_independence_textrel_rwx_and_stripping() -> None:
    assert protections(e_type=3)["position_independent"] is True
    assert protections(e_type=2)["position_independent"] is False
    assert protections(dt_textrel=True)["textrel"] is True
    assert protections(dt_flags=4)["textrel"] is True
    assert protections()["textrel"] is False
    assert protections(load_flags=7)["rwx_segments"] == 1
    assert protections(load_flags=5)["rwx_segments"] == 0
    assert protections(symtab=True)["stripped"] is False
    assert protections(symtab=False)["stripped"] is True
    assert protections(sections=False)["stripped"] is True


# ---- 加壳提示 -----------------------------------------------------------------------------------


def test_a_healthy_library_has_no_packer_hints() -> None:
    assert (
        parse(build_elf(text=b"\x90" * 8192, imports=tuple("fn%d" % i for i in range(8)))).info[
            "packer_hints"
        ]
        == []
    )


def test_missing_section_headers_are_a_hint() -> None:
    hints = parse(build_elf(sections=False)).info["packer_hints"]

    assert any("节头表" in hint for hint in hints)


def test_high_entropy_executable_segment_is_a_hint() -> None:
    noise = random.Random(1).randbytes(64 * 1024)
    report = parse(build_elf(text=noise, imports=tuple("fn%d" % i for i in range(8))))

    assert report.info["executable_entropy"] > 7.2
    assert any("熵" in hint for hint in report.info["packer_hints"])


def test_few_imports_with_a_large_code_segment_is_a_hint_but_tiny_libs_are_not() -> None:
    large = parse(build_elf(text=b"\x90" * 40_000, imports=("a",))).info["packer_hints"]
    tiny = parse(build_elf(text=b"\x90" * 64, imports=("a",))).info["packer_hints"]

    assert any("导入符号只有" in hint for hint in large)
    assert tiny == []


def test_rwx_upx_marker_and_entry_outside_code_are_hints() -> None:
    hints = parse(build_elf(load_flags=7, head_extra=b"UPX!" + bytes(16), entry=0x5000_0000)).info[
        "packer_hints"
    ]

    assert any("RWX" in hint for hint in hints)
    assert any("UPX" in hint for hint in hints)
    assert any("入口点" in hint for hint in hints)
    inside = parse(build_elf(entry=0x1000 + 0x100)).info["packer_hints"]
    assert not any("入口点" in hint for hint in inside)


def test_init_and_fini_tables_are_reported_for_the_caller_to_resolve() -> None:
    report = parse(build_elf(init_array=(0x1111, 0x2222), fini_array=(0x3333,), init=0x1500))

    assert report.init_tables["init_array"].count == 2
    assert report.init_tables["fini_array"].count == 1
    assert report.init == 0x1500 and report.fini is None
    plain = parse(build_elf())
    assert plain.init_tables == {}


# ---- 畸形输入 -----------------------------------------------------------------------------------


def test_non_elf_and_broken_headers_raise_elf_error() -> None:
    good = bytearray(build_elf())
    cases = {
        "empty": b"",
        "text": b"MZ this is not an elf file at all, sorry",
        "bad class": bytes(good[:4]) + b"\x07" + bytes(good[5:]),
        "bad endian": bytes(good[:5]) + b"\x09" + bytes(good[6:]),
        "short header": bytes(good[:40]),
    }
    for name, data in cases.items():
        with pytest.raises(elf.ElfError):
            parse(data)


def test_program_header_table_out_of_file_is_rejected() -> None:
    data = bytearray(build_elf())
    struct.pack_into("<Q", data, 32, 10**9)  # e_phoff

    with pytest.raises(elf.ElfError, match="程序头表"):
        parse(bytes(data))


def test_broken_section_headers_degrade_to_a_hint_instead_of_failing() -> None:
    data = bytearray(build_elf())
    struct.pack_into("<Q", data, 40, 10**9)  # e_shoff 越界
    report = parse(bytes(data))

    assert report.info["sections"] == []
    assert any("节头表" in hint for hint in report.info["packer_hints"])


def test_every_prefix_and_random_corruption_fails_only_with_elf_error() -> None:
    data = build_elf(init_array=(0x1111,), android_api=24, build_id=b"\x01\x02\x03\x04")
    for length in range(0, len(data), 7):
        try:
            parse(data[:length])
        except elf.ElfError:
            pass
    rng = random.Random(3)
    for _ in range(300):
        broken = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        try:
            parse(bytes(broken))
        except elf.ElfError:
            pass


def test_oversized_dynamic_symbol_table_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(elf, "_MAX_SYMBOLS", 2)

    assert parse(build_elf(imports=("a", "b", "c", "d"))).info["symbols"]["dynamic_total"] == 1


def gnu_hash_only_elf(program_headers: int, chain_words: int) -> bytes:
    """No section headers, a DT_GNU_HASH whose chain ends after `chain_words` words, and
    `program_headers` program headers that every vaddr lookup has to scan."""

    ph_off, entry = 64, 56
    dyn_off = ph_off + entry * program_headers
    hash_off = dyn_off + 48
    chain = bytes(4 * (chain_words - 1)) + struct.pack("<I", 1)
    gnu = struct.pack("<IIIII", 1, 0, 0, 0, 0) + chain
    size = hash_off + len(gnu)
    dyn = struct.pack("<qQqQqQ", elf.DT_SYMTAB, 0, elf.DT_GNU_HASH, hash_off, 0, 0)
    phdr = struct.Struct("<IIQQQQQQ")
    headers = phdr.pack(elf.PT_DYNAMIC, 6, dyn_off, dyn_off, dyn_off, 48, 48, 8)
    headers += phdr.pack(0, 0, 0, 0, 0, 0, 0, 0) * (program_headers - 2)
    headers += phdr.pack(elf.PT_LOAD, 5, 0, 0, 0, size, size, 0x1000)
    header = (
        b"\x7fELF\x02\x01\x01"
        + bytes(9)
        + struct.pack(
            "<HHIQQQIHHHHHH", 3, 183, 1, 0, ph_off, 0, 0, 64, entry, program_headers, 64, 0, 0
        )
    )
    return header + headers + dyn + gnu


def test_a_long_gnu_hash_chain_is_read_in_bulk() -> None:
    data = gnu_hash_only_elf(program_headers=2000, chain_words=300_000)
    reads = 0

    def read(offset: int, length: int) -> bytes:
        nonlocal reads
        reads += 1
        return data[offset : offset + length]

    info = elf.parse_elf(read, len(data)).info

    assert info["symbols"]["dynamic_total"] > 0
    assert reads < 2000 + 100  # 每个程序头读一次，链只读几块；逐字读要 30 万次


# ---- 工具 ---------------------------------------------------------------------------------------


class FakeAddress:
    def __init__(self, offset: int) -> None:
        self.offset = offset

    def add(self, value: int) -> FakeAddress:
        return FakeAddress(self.offset + value)

    def getOffset(self) -> int:
        return self.offset

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class FakeSpace:
    def getAddress(self, offset: int) -> FakeAddress:
        return FakeAddress(offset)


class FakeFunction:
    def __init__(self, name: str) -> None:
        self.name = name

    def getName(self) -> str:
        return self.name


class FakeProgram:
    """加载后的程序：`memory` 是地址到指针值，`functions` 是地址到函数名。"""

    def __init__(
        self,
        data: bytes,
        *,
        executable_format: str = "Executable and Linking Format (ELF)",
        memory: dict[int, int] | None = None,
        functions: dict[int, str] | None = None,
        processor: str = "AARCH64",
        pointer_size: int = 8,
    ) -> None:
        self.data = data
        self.format = executable_format
        self.cells = memory or {}
        self.named = functions or {}
        self.processor = processor
        self.pointer_size = pointer_size
        self.base = 0x100000

    def getExecutableFormat(self) -> str:
        return self.format

    def getMemory(self):
        outer = self

        class Memory:
            def getAllFileBytes(self):
                return [SimpleNamespace(getSize=lambda: len(outer.data))]

            def getLong(self, address):
                return outer.cells[address.offset]

            getInt = getLong

        return Memory()

    def getImageBase(self) -> FakeAddress:
        return FakeAddress(self.base)

    def getAddressFactory(self):
        return SimpleNamespace(getDefaultAddressSpace=lambda: FakeSpace())

    def getFunctionManager(self):
        named = self.named
        return SimpleNamespace(
            getFunctionAt=lambda a: FakeFunction(named[a.offset]) if a.offset in named else None
        )

    def getSymbolTable(self):
        return SimpleNamespace(getPrimarySymbol=lambda _a: None)

    def getLanguage(self):
        return SimpleNamespace(getProcessor=lambda: self.processor)

    def getDefaultPointerSize(self) -> int:
        return self.pointer_size


class FakeWorkspace:
    def __init__(self, program: FakeProgram) -> None:
        self.api = SimpleNamespace(getCurrentProgram=lambda: program)

    def get(self, program_id: str):
        assert program_id == "p1"
        return self.api


def elf_tool(monkeypatch: pytest.MonkeyPatch, program: FakeProgram):
    import ghidra_mcp.tools.android as android

    monkeypatch.setattr(
        android,
        "_read_file_bytes",
        lambda _p, offset, length: program.data[offset : offset + length],
    )
    registry = ToolRegistry()
    android.register_android_tools(registry, FakeWorkspace(program))
    return {t.name: t for t in registry.enabled_tools()}["elf_info"]


def test_elf_info_resolves_init_entries_through_loaded_memory(monkeypatch) -> None:
    data = build_elf(init_array=(0, 0, 0), fini_array=(0,), init=0x1500)
    # 共享库加载在 0x100000 之上；数组槽在 vaddr 0x1000+offset，内存里存的是重定位后的绝对地址
    report = parse(data)
    slots = report.init_tables["init_array"].address
    fini = report.init_tables["fini_array"].address
    program = FakeProgram(
        data,
        memory={
            0x100000 + slots: 0x101200,
            0x100000 + slots + 8: 0x101300,
            0x100000 + fini: 0x101400,
        },
        functions={0x101200: "probe_init", 0x101400: "probe_fini", 0x100000 + 0x1500: "_init"},
    )
    tool = elf_tool(monkeypatch, program)

    info = tool.handler("p1")

    assert tool.annotations.readOnlyHint is True and tool.scope == "program"
    assert info["init"]["init"] == {"address": "00101500", "function": "_init"}
    first = info["init"]["init_array"]["entries"]
    assert first[0] == {"index": 0, "address": "00101200", "function": "probe_init"}
    assert first[1] == {"index": 1, "address": "00101300", "function": None}
    assert first[2] == {"index": 2, "address": None, "function": None}  # 槽位不可读
    assert info["init"]["fini_array"]["entries"][0]["function"] == "probe_fini"
    assert info["header"]["machine"] == "aarch64"


def test_elf_info_clears_the_thumb_bit_of_arm32_constructors(monkeypatch) -> None:
    data = build_elf(bits=32, machine=40, init_array=(0,))
    slot = parse(data).init_tables["init_array"].address
    program = FakeProgram(
        data,
        memory={0x100000 + slot: 0x101201},  # 最低位置位表示 Thumb 函数
        functions={0x101200: "thumb_init"},
        processor="ARM",
        pointer_size=4,
    )

    entry = elf_tool(monkeypatch, program).handler("p1")["init"]["init_array"]["entries"][0]

    assert entry == {
        "index": 0,
        "address": "00101200",
        "function": "thumb_init",
        "isa_mode": "thumb",
        "interworking_address": "0x101201",
    }


def test_elf_info_uses_loaded_addresses_for_executables(monkeypatch) -> None:
    data = build_elf(e_type=2, init=0x1500)
    program = FakeProgram(data, functions={0x1500: "_init"})

    assert elf_tool(monkeypatch, program).handler("p1")["init"]["init"]["address"] == "00001500"


def test_elf_info_rejects_non_elf_programs_and_bad_arguments(monkeypatch) -> None:
    program = FakeProgram(b"MZ", executable_format="Portable Executable (PE)")
    tool = elf_tool(monkeypatch, program)

    with pytest.raises(ToolInputError, match="只支持 ELF"):
        tool.handler("p1")
    for bad in (0, 2001):
        with pytest.raises(ToolInputError, match="max_sections"):
            tool.handler("p1", max_sections=bad)


def test_elf_info_turns_a_corrupt_file_into_an_input_error(monkeypatch) -> None:
    program = FakeProgram(b"\x7fELF" + bytes(20))
    tool = elf_tool(monkeypatch, program)

    with pytest.raises(ToolInputError):
        tool.handler("p1")


# ---- 真实 NDK 产物（tests/fixtures/libprobe.c → tests/fixtures/generated/，用本机 NDK r30 的 clang 构建）------------------

NDK_LIBS = Path(__file__).parent / "fixtures" / "generated"
needs_ndk_libs = pytest.mark.skipif(
    not (NDK_LIBS / "libprobe-arm64.so").exists(),
    reason="未构建 tests/fixtures/generated/libprobe-*.so（见 tests/fixtures/README.md）",
)


@needs_ndk_libs
@pytest.mark.parametrize(
    "name, machine, bits, imported",
    [("arm64", "aarch64", 64, 13), ("armv7", "arm", 32, 14)],
)
def test_real_ndk_libraries_parse(name: str, machine: str, bits: int, imported: int) -> None:
    data = (NDK_LIBS / f"libprobe-{name}.so").read_bytes()
    report = parse(data)
    info = report.info

    assert (info["header"]["machine"], info["header"]["bits"]) == (machine, bits)
    assert info["soname"] == "libprobe.so" and info["needed"] == ["libdl.so", "libc.so"]
    assert info["android"] == {"api_level": 24, "ndk_version": "r30", "ndk_build": "16248370"}
    expected_protections = {
        "position_independent": True,
        "nx": True,
        "relro": "full",
        "bind_now": True,
        "stack_canary": True,
        "fortify": {"enabled": True, "functions": ["__memcpy_chk"]},
        "textrel": False,
        "rwx_segments": 0,
        "stripped": False,
    }
    assert expected_protections.items() <= info["protections"].items()
    assert info["symbols"]["imported"] == imported and info["symbols"]["exported"] == 5
    assert report.init_tables["init_array"].count == 1
    assert report.init_tables["fini_array"].count == 2
    assert info["packer_hints"] == []


def test_gnu_hash_hitting_max_symbols_caps_instead_of_returning_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = gnu_hash_only_elf(program_headers=4, chain_words=100)
    monkeypatch.setattr(elf, "_MAX_SYMBOLS", 20)

    info = elf.parse_elf(lambda off, ln: data[off : off + ln], len(data)).info

    assert info["symbols"]["dynamic_total"] == 19  # 20 symbols minus reserved index 0
    assert info["symbols_truncated"] is True
