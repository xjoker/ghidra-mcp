"""Phase 0: ARMv7a Thumb bit0 / TMode interworking 回归测试。

覆盖：
1. rtti.py: ARM32/Thumb 虚表奇地址清除 bit0 解析函数/符号，并输出 isa_mode 与 interworking_address。
2. jni.py & tools/android.py: ARM32 JNI 动态注册表与 ELF .init_array/DT_INIT 保留 isa_mode 与 interworking_address。
3. tools/writes.py: function_create 在 ARM32 奇地址上自动对齐并设置 ProgramContext TMode=1，非 ARM32 仍拒绝未对齐地址。
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from types import SimpleNamespace

import pytest

from ghidra_mcp import elf, jni, rtti
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import android, writes
from ghidra_mcp.tools.navigation import ToolInputError

from android_samples import build_elf


# ---------------------------------------------------------------- helpers


class _Addr:
    def __init__(self, offset: int) -> None:
        self._offset = int(offset)

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self._offset + int(delta))

    def subtract(self, delta: int) -> _Addr:
        return _Addr(self._offset - int(delta))

    def getNewAddress(self, value: int) -> _Addr:
        return _Addr(int(value))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and self._offset == other._offset

    def __hash__(self) -> int:
        return hash(self._offset)

    def __str__(self) -> str:
        return f"{self._offset:08x}"


class _FakeMemory:
    def __init__(self, *, big_endian: bool = False) -> None:
        self._big_endian = big_endian
        self._bytes: dict[int, int] = {}
        self._blocks: list[tuple[int, int, bool]] = []

    def add_block(self, start: int, size: int, *, execute: bool = False) -> None:
        self._blocks.append((start, start + size, execute))

    def write_ptr(self, addr: int, value: int, ptr_size: int = 4) -> None:
        fmt = (">Q" if self._big_endian else "<Q") if ptr_size == 8 else (">I" if self._big_endian else "<I")
        for idx, byte in enumerate(struct.pack(fmt, value)):
            self._bytes[addr + idx] = byte

    def isBigEndian(self) -> bool:
        return self._big_endian

    def contains(self, addr: _Addr) -> bool:
        off = addr.getOffset()
        return off in self._bytes or any(s <= off < e for s, e, _ in self._blocks)

    def getBlock(self, addr: _Addr):
        off = addr.getOffset()
        for s, e, exe in self._blocks:
            if s <= off < e:
                return SimpleNamespace(isExecute=lambda exe=exe: exe)
        return None

    def getBytes(self, addr: _Addr, buf: bytearray) -> int:
        for i in range(len(buf)):
            key = addr.getOffset() + i
            if key not in self._bytes:
                raise MemoryError(f"unmapped {key:#x}")
            buf[i] = self._bytes[key]
        return len(buf)


def _make_rtti_program(
    *,
    memory: _FakeMemory,
    symbols: list[object],
    functions: dict[int, str],
    ptr_size: int = 4,
    processor: str | None = "ARM",
    language_id: str | None = "ARM:LE:32:v7",
):
    space = SimpleNamespace(getPointerSize=lambda: ptr_size, getAddress=lambda v: _Addr(v))
    af = SimpleNamespace(getDefaultAddressSpace=lambda: space)
    fn_map = {_Addr(addr): SimpleNamespace(getName=lambda n=name: n) for addr, name in functions.items()}
    sym_table = SimpleNamespace(
        getAllSymbols=lambda _inc=True: list(symbols),
        getPrimarySymbol=lambda addr: next((s for s in symbols if s.getAddress() == addr), None),
    )
    fn_mgr = SimpleNamespace(getFunctionAt=lambda addr: fn_map.get(addr))
    lang_attrs: dict[str, object] = {"isBigEndian": lambda: False}
    if processor is not None:
        lang_attrs["getProcessor"] = lambda: processor
    if language_id is not None:
        lang_attrs["getLanguageID"] = lambda: language_id
    program_attrs: dict[str, object] = {
        "getMemory": lambda: memory,
        "getSymbolTable": lambda: sym_table,
        "getFunctionManager": lambda: fn_mgr,
        "getDefaultPointerSize": lambda: ptr_size,
        "getAddressFactory": lambda: af,
        "getLanguage": lambda: SimpleNamespace(**lang_attrs),
    }
    if language_id is not None:
        program_attrs["getLanguageID"] = lambda: language_id
    return SimpleNamespace(**program_attrs)


def _sym(name: str, addr: int, ns: str = "Global"):
    parent = SimpleNamespace(getName=lambda _inc=False: ns)
    return SimpleNamespace(
        getName=lambda: name,
        getAddress=lambda: _Addr(addr),
        getParentNamespace=lambda: parent,
    )


# ---------------------------------------------------------------- 1. rtti.py


def test_rtti_resolves_arm32_thumb_vtable_pointers_and_annotates_isa_mode() -> None:
    memory = _FakeMemory()
    memory.add_block(0x1000, 0x1000, execute=True)
    memory.add_block(0x2000, 0x1000, execute=False)

    # Itanium vtable on ARM32 (ptr_size=4):
    # slot 0: offset-to-top = 0
    # slot 1: typeinfo      = 0x2200
    # slot 2: Thumb fn      = 0x1101 (real entry 0x1100)
    # slot 3: Thumb-2 sym   = 0x1143 (real entry 0x1142, symbol only)
    # slot 4: ARM fn        = 0x1180 (real entry 0x1180)
    # slot 5: terminator    = 0
    memory.write_ptr(0x2100, 0, ptr_size=4)
    memory.write_ptr(0x2104, 0x2200, ptr_size=4)
    memory.write_ptr(0x2108, 0x1101, ptr_size=4)
    memory.write_ptr(0x210C, 0x1143, ptr_size=4)
    memory.write_ptr(0x2110, 0x1180, ptr_size=4)
    memory.write_ptr(0x2114, 0, ptr_size=4)

    symbols = [
        _sym("_ZTVN3app6CryptoE", 0x2100),
        _sym("_ZTIN3app6CryptoE", 0x2200),
        _sym("_ZN3app6Crypto7decryptEv", 0x1142),
    ]
    functions = {
        0x1100: "_ZN3app6Crypto7encryptEv",
        0x1180: "FUN_00001180",
    }
    program = _make_rtti_program(memory=memory, symbols=symbols, functions=functions, ptr_size=4)

    result = rtti.extract_rtti_classes(program)
    assert result["total"] == 1
    cls = result["classes"][0]
    assert cls["name"] == "app::Crypto"
    assert cls["method_count"] == 3

    m0, m1, m2 = cls["methods"]
    assert m0["target_address"] == "00001100"
    assert m0["name"] == "_ZN3app6Crypto7encryptEv"
    assert m0["isa_mode"] == "thumb"
    assert m0["interworking_address"] == "0x1101"

    assert m1["target_address"] == "00001142"
    assert m1["name"] == "_ZN3app6Crypto7decryptEv"
    assert m1["isa_mode"] == "thumb"
    assert m1["interworking_address"] == "0x1143"

    assert m2["target_address"] == "00001180"
    assert m2["name"] == "FUN_00001180"
    assert m2["isa_mode"] == "arm"
    assert m2["interworking_address"] == "0x1180"


def test_rtti_detects_arm32_from_language_id_fallback_and_leaves_arm64_untouched() -> None:
    memory = _FakeMemory()
    memory.add_block(0x1000, 0x1000, execute=True)
    memory.add_block(0x2000, 0x1000, execute=False)
    memory.write_ptr(0x2100, 0, ptr_size=4)
    memory.write_ptr(0x2104, 0x2200, ptr_size=4)
    memory.write_ptr(0x2108, 0x1101, ptr_size=4)
    memory.write_ptr(0x210C, 0, ptr_size=4)

    arm32_lid_only = _make_rtti_program(
        memory=memory,
        symbols=[_sym("_ZTV3Foo", 0x2100)],
        functions={0x1100: "FUN_00001100"},
        ptr_size=4,
        processor=None,
        language_id="ARM:LE:32:Cortex",
    )
    res_arm32 = rtti.extract_rtti_classes(arm32_lid_only)
    assert res_arm32["classes"][0]["methods"][0]["isa_mode"] == "thumb"
    assert res_arm32["classes"][0]["methods"][0]["interworking_address"] == "0x1101"

    # AArch64 (64-bit) must NOT clear bit0 and must NOT add isa_mode
    mem64 = _FakeMemory()
    mem64.add_block(0x1000, 0x1000, execute=True)
    mem64.add_block(0x2000, 0x1000, execute=False)
    mem64.write_ptr(0x2100, 0, ptr_size=8)
    mem64.write_ptr(0x2108, 0x2200, ptr_size=8)
    mem64.write_ptr(0x2110, 0x1100, ptr_size=8)
    mem64.write_ptr(0x2118, 0, ptr_size=8)
    arm64_prog = _make_rtti_program(
        memory=mem64,
        symbols=[_sym("_ZTV3Bar", 0x2100)],
        functions={0x1100: "FUN_00001100"},
        ptr_size=8,
        processor="AARCH64",
        language_id="AARCH64:LE:64:v8A",
    )
    res_arm64 = rtti.extract_rtti_classes(arm64_prog)
    m64 = res_arm64["classes"][0]["methods"][0]
    assert "isa_mode" not in m64
    assert "interworking_address" not in m64


# ---------------------------------------------------------------- 2. jni.py & tools/android.py


def test_jni_scanner_and_method_row_preserve_arm32_thumb_and_arm_isa_mode() -> None:
    rodata = bytearray()
    ptrs: list[int] = []
    entries = [
        ("thumbMethod", "(I)V", 0x1101),  # Thumb (bit0 = 1)
        ("armMethod", "()I", 0x1200),  # ARM (bit0 = 0)
    ]
    for name, sig, _fn in entries:
        ptrs.append(0x2000 + len(rodata))
        rodata += name.encode() + b"\0"
        ptrs.append(0x2000 + len(rodata))
        rodata += sig.encode() + b"\0"

    words: list[int] = []
    for idx, (_n, _s, fn) in enumerate(entries):
        words.extend([ptrs[2 * idx], ptrs[2 * idx + 1], fn])

    image = jni.MemoryImage(
        blocks=(
            jni.Block(".text", 0x1000, b"\x00" * 0x400, True),
            jni.Block(".rodata", 0x2000, bytes(rodata), False),
            jni.Block(".data.rel.ro", 0x3000, struct.pack(f"<{len(words)}I", *words), False),
        ),
        pointer_size=4,
        big_endian=False,
        clear_low_bit=True,
    )
    (table,) = jni.find_native_tables(image)
    thumb_m, arm_m = table.methods

    assert thumb_m.implementation == 0x1100
    assert thumb_m.isa_mode == "thumb"
    assert thumb_m.interworking_address == 0x1101

    assert arm_m.implementation == 0x1200
    assert arm_m.isa_mode == "arm"
    assert arm_m.interworking_address == 0x1200

    # Verify android._method_row emits isa_mode and interworking_address
    space = SimpleNamespace(getAddress=lambda off: _Addr(off))
    fake_prog = SimpleNamespace(
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda addr: (
                SimpleNamespace(getName=lambda: f"FUN_{addr}") if addr.getOffset() in (0x1100, 0x1200) else None
            )
        ),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda _a: None),
    )
    thumb_row = android._method_row(fake_prog, thumb_m)
    assert thumb_row["implementation"] == "00001100"
    assert thumb_row["isa_mode"] == "thumb"
    assert thumb_row["interworking_address"] == "0x1101"

    arm_row = android._method_row(fake_prog, arm_m)
    assert arm_row["implementation"] == "00001200"
    assert arm_row["isa_mode"] == "arm"
    assert arm_row["interworking_address"] == "0x1200"


def test_jni_scanner_non_arm32_keeps_isa_mode_none() -> None:
    rodata = b"plain\x00()V\x00"
    words = [0x2000, 0x2006, 0x1100]
    image = jni.MemoryImage(
        blocks=(
            jni.Block(".text", 0x1000, b"\x90" * 0x400, True),
            jni.Block(".rodata", 0x2000, rodata, False),
            jni.Block(".data.rel.ro", 0x3000, struct.pack("<3Q", *words), False),
        ),
        pointer_size=8,
        big_endian=False,
        clear_low_bit=False,
    )
    (table,) = jni.find_native_tables(image)
    m = table.methods[0]
    assert m.implementation == 0x1100
    assert m.isa_mode is None
    assert m.interworking_address is None


def test_elf_init_entries_preserves_thumb_and_arm_mode_on_arm32() -> None:
    data = build_elf(bits=32, machine=40, init_array=(0, 0), init=0x1501)
    report = elf.parse_elf(lambda off, n: data[off : off + n], len(data))
    slot_base = report.init_tables["init_array"].address

    mem_words = {
        0x100000 + slot_base: 0x101201,  # Thumb constructor
        0x100000 + slot_base + 4: 0x101300,  # ARM constructor
    }
    fn_names = {
        0x101200: "thumb_ctor",
        0x101300: "arm_ctor",
        0x101500: "_init_thumb",
    }
    space = SimpleNamespace(getAddress=lambda off: _Addr(off))
    program = SimpleNamespace(
        getImageBase=lambda: _Addr(0x100000),
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: space),
        getMemory=lambda: SimpleNamespace(getInt=lambda addr: mem_words[addr.getOffset()]),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda addr: (
                SimpleNamespace(getName=lambda n=fn_names[addr.getOffset()]: n)
                if addr.getOffset() in fn_names
                else None
            )
        ),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda _a: None),
        getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "ARM"),
        getDefaultPointerSize=lambda: 4,
    )

    init_info = android._init_entries(program, report)
    assert init_info["init"] == {
        "address": "00101500",
        "function": "_init_thumb",
        "isa_mode": "thumb",
        "interworking_address": "0x101501",
    }
    e0, e1 = init_info["init_array"]["entries"]
    assert e0 == {
        "index": 0,
        "address": "00101200",
        "function": "thumb_ctor",
        "isa_mode": "thumb",
        "interworking_address": "0x101201",
    }
    assert e1 == {
        "index": 1,
        "address": "00101300",
        "function": "arm_ctor",
        "isa_mode": "arm",
        "interworking_address": "0x101300",
    }


# ---------------------------------------------------------------- 3. tools/writes.py


@dataclass
class _ExecBlock:
    name: str = ".text"
    initialized: bool = True
    read: bool = True
    write: bool = False
    execute: bool = True

    def getName(self) -> str:
        return self.name

    def isInitialized(self) -> bool:
        return self.initialized

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute


class _ThumbProgram:
    def __init__(
        self,
        *,
        processor: str = "ARM",
        ptr_size: int = 4,
        alignment: int = 4,
        blocks: dict[int, _ExecBlock] | None = None,
        with_context: bool = True,
    ) -> None:
        self._processor = processor
        self._ptr_size = ptr_size
        self._alignment = alignment
        self._blocks = blocks or {}
        self._with_context = with_context
        self.tmode_calls: list[tuple[object, object, object, object]] = []
        self.events: list[tuple[object, ...]] = []
        self._undo: str | None = None

    def getDefaultPointerSize(self) -> int:
        return self._ptr_size

    def getLanguage(self):
        return SimpleNamespace(
            getProcessor=lambda: self._processor,
            getInstructionAlignment=lambda: self._alignment,
        )

    def getMemory(self):
        return SimpleNamespace(getBlock=lambda addr: self._blocks.get(addr.getOffset()))

    def getProgramContext(self):
        if not self._with_context:
            return None
        tmode_reg = object()

        def set_value(reg, start, end, val):
            self.tmode_calls.append((reg, str(start), str(end), int(str(val))))

        return SimpleNamespace(
            getRegister=lambda name: tmode_reg if name == "TMode" else None,
            setValue=set_value,
        )

    def startTransaction(self, desc: str) -> int:
        self.events.append(("start", desc))
        return len(self.events)

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        self.events.append(("end", tx_id, commit))
        if commit:
            self._undo = str(self.events[tx_id - 1][1])

    def canUndo(self) -> bool:
        return self._undo is not None

    def getUndoName(self) -> str:
        return self._undo or ""

    def undo(self) -> None:
        self.events.append(("undo", self._undo))
        self._undo = None


class _ThumbAPI:
    def __init__(
        self,
        program: _ThumbProgram,
        *,
        existing_funcs: set[int] | None = None,
        need_disassemble: bool = False,
    ) -> None:
        self.program = program
        self._existing = set(existing_funcs or ())
        self._need_disassemble = need_disassemble
        self.disassembled: list[str] = []
        self.created: list[tuple[str, str]] = []
        self.call_order: list[str] = []

    def getCurrentProgram(self) -> _ThumbProgram:
        return self.program

    def toAddr(self, value: str) -> _Addr:
        return _Addr(int(value, 16))

    def getFunctionAt(self, addr: _Addr):
        if addr.getOffset() in self._existing:
            return SimpleNamespace(getName=lambda: "existing_fn", getEntryPoint=lambda: str(addr))
        return None

    def getFunctionContaining(self, _addr: _Addr):
        return None

    def getInstructionAt(self, _addr: _Addr):
        return None if self._need_disassemble else object()

    def disassemble(self, addr: _Addr) -> bool:
        self.call_order.append("disassemble")
        self.disassembled.append(str(addr))
        self._need_disassemble = False
        return True

    def createFunction(self, addr: _Addr, name: str):
        self.call_order.append("createFunction")
        if self._need_disassemble:
            return None
        self.created.append((str(addr), name))
        return SimpleNamespace(getName=lambda: name, getEntryPoint=lambda: str(addr))


def _fn_create_tool(api: _ThumbAPI):
    workspace = SimpleNamespace(get=lambda _pid: api, save=lambda _pid, **_kw: None)
    registry = ToolRegistry()
    writes.register_write_tools(registry, workspace)
    return {t.name: t.handler for t in registry.enabled_tools()}["function_create"]


def test_function_create_arm32_odd_thumb_address_aligns_sets_tmode_and_disassembles() -> None:
    text = _ExecBlock()
    # Both 4-byte aligned Thumb entry (0x10001001 -> 0x10001000) and 2-byte aligned Thumb-2 entry (0x10001003 -> 0x10001002)
    program = _ThumbProgram(
        processor="ARM",
        ptr_size=4,
        alignment=4,
        blocks={0x10001000: text, 0x10001002: text},
        with_context=True,
    )
    api = _ThumbAPI(program, need_disassemble=True)
    fn_create = _fn_create_tool(api)

    res = fn_create("p1", "0x10001001", "thumb_handler")
    assert res == {
        "name": "thumb_handler",
        "entry_point": "10001000",
        "isa_mode": "thumb",
        "interworking_address": "0x10001001",
    }
    assert api.disassembled == ["10001000"]
    assert api.created == [("10001000", "thumb_handler")]
    assert len(program.tmode_calls) == 1
    assert program.tmode_calls[0][1:] == ("10001000", "10001000", 1)

    res2 = fn_create("p1", "0x10001003", "thumb2_handler")
    assert res2 == {
        "name": "thumb2_handler",
        "entry_point": "10001002",
        "isa_mode": "thumb",
        "interworking_address": "0x10001003",
    }
    assert program.tmode_calls[1][1:] == ("10001002", "10001002", 1)


def test_function_create_arm32_thumb_skips_tmode_gracefully_when_context_missing() -> None:
    text = _ExecBlock()
    program = _ThumbProgram(
        processor="ARM",
        ptr_size=4,
        alignment=4,
        blocks={0x10002000: text},
        with_context=False,
    )
    api = _ThumbAPI(program)
    fn_create = _fn_create_tool(api)

    res = fn_create("p1", "0x10002001", "thumb_no_ctx")
    assert res["entry_point"] == "10002000"
    assert res["isa_mode"] == "thumb"
    assert res["interworking_address"] == "0x10002001"
    assert program.tmode_calls == []


def test_function_create_arm32_thumb_rejects_duplicate_at_aligned_entry() -> None:
    text = _ExecBlock()
    program = _ThumbProgram(processor="ARM", ptr_size=4, alignment=4, blocks={0x10001000: text})
    api = _ThumbAPI(program, existing_funcs={0x10001000})
    fn_create = _fn_create_tool(api)

    with pytest.raises(ToolInputError, match="地址已有函数"):
        fn_create("p1", "0x10001001", "dup_thumb")
    assert api.created == []


def test_function_create_still_rejects_odd_offset_on_arm64() -> None:
    text = _ExecBlock()
    program = _ThumbProgram(
        processor="AARCH64",
        ptr_size=8,
        alignment=4,
        blocks={0x10001001: text, 0x10001000: text},
    )
    api = _ThumbAPI(program)
    fn_create = _fn_create_tool(api)

    with pytest.raises(ToolInputError, match="地址未按指令对齐"):
        fn_create("p1", "0x10001001", "bad_arm64")
    assert api.created == []
    assert program.tmode_calls == []
    assert program.events == []
