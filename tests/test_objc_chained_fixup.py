from __future__ import annotations

from contextlib import contextmanager
import struct
from typing import Any

import pytest

from ghidra_mcp.macho import LC_DYLD_CHAINED_FIXUPS, LC_SEGMENT_64
from ghidra_mcp.objc_chained import (
    CLASS_RO_BASE_METHODS_OFFSET_64,
    DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_64_OFFSET,
    DYLD_CHAINED_PTR_ARM64E,
    DYLD_CHAINED_PTR_ARM64E_USERLAND,
    METHOD_LIST_DIRECT_SELECTOR_FLAG,
    METHOD_LIST_IS_SMALL_FLAG,
    ChainedFixupContext,
    decode_chained_pointer,
    parse_chained_fixups_pointer_format,
    parse_method_list,
)
from ghidra_mcp.registry import ToolRegistry

IMAGE_BASE = 0x100000000
SEG_START = IMAGE_BASE
SEG_SIZE = 0x20000
MAPPED_RANGES = ((SEG_START, SEG_START + SEG_SIZE),)


class FlatImage:
    """纯 Python 模拟 64 位 Mach-O 内存段，便于构造真实字节布局。"""

    def __init__(self, base: int = SEG_START, size: int = SEG_SIZE) -> None:
        self.base = base
        self.buf = bytearray(size)

    @property
    def ranges(self) -> tuple[tuple[int, int], ...]:
        return ((self.base, self.base + len(self.buf)),)

    def write(self, va: int, data: bytes) -> int:
        off = va - self.base
        assert 0 <= off and off + len(data) <= len(self.buf)
        self.buf[off : off + len(data)] = data
        return va

    def write_cstr(self, va: int, text: str) -> int:
        return self.write(va, text.encode("utf-8") + b"\x00")

    def write_u64(self, va: int, value: int) -> int:
        return self.write(va, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def read_bytes(self, va: int, length: int) -> bytes | None:
        off = va - self.base
        if off < 0 or off + length > len(self.buf):
            return None
        return bytes(self.buf[off : off + length])

    def context(self, *, pointer_format: int | None = None) -> ChainedFixupContext:
        return ChainedFixupContext(
            read_bytes=self.read_bytes,
            mapped_ranges=self.ranges,
            image_base=self.base,
            pointer_format=pointer_format,
        )


def _encode_ptr64(va: int, *, next_delta: int = 4, high8: int = 0) -> int:
    return ((next_delta & 0xFFF) << 51) | ((high8 & 0xFF) << 36) | (va & 0xFFFFFFFFF)


def _encode_ptr64_offset(va: int, *, image_base: int = IMAGE_BASE, next_delta: int = 2) -> int:
    offset = va - image_base
    return ((next_delta & 0xFFF) << 51) | (offset & 0xFFFFFFFFF)


def _encode_arm64e_auth_rebase(
    va: int,
    *,
    image_base: int = IMAGE_BASE,
    diversity: int = 0x1234,
    addr_div: int = 1,
    key: int = 2,
    next_delta: int = 1,
) -> int:
    offset32 = (va - image_base) & 0xFFFFFFFF
    return (
        (1 << 63)
        | ((next_delta & 0x7FF) << 51)
        | ((key & 0x3) << 49)
        | ((addr_div & 0x1) << 48)
        | ((diversity & 0xFFFF) << 32)
        | offset32
    )


def _build_chained_fixups_blob(pointer_format: int) -> bytes:
    # dyld_chained_fixups_header (28 bytes) + starts_in_image (12 bytes) + starts_in_segment (24 bytes)
    starts_offset = 28
    seg_info_rel = 12  # 4 (seg_count) + 2*4 (seg_info_offset[2])
    header = struct.pack("<7I", 0, starts_offset, 0, 0, 0, 1, 0)
    starts_in_image = struct.pack("<3I", 2, 0, seg_info_rel)
    starts_in_seg = struct.pack("<IHHQIH", 24, 0x4000, pointer_format, 0x4000, 0, 0)
    return header + starts_in_image + starts_in_seg


# ---- 1. LC_DYLD_CHAINED_FIXUPS 头解析与指针解码 ------------------------------------------------


def test_parse_chained_fixups_pointer_format_reads_segment_format() -> None:
    for fmt in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E_USERLAND):
        blob = _build_chained_fixups_blob(fmt)
        assert parse_chained_fixups_pointer_format(blob) == fmt

    assert parse_chained_fixups_pointer_format(b"short") is None
    assert parse_chained_fixups_pointer_format(struct.pack("<7I", 99, 28, 0, 0, 0, 1, 0)) is None


def test_decode_chained_pointer_supports_ptr64_offset_arm64e_and_rejects_binds() -> None:
    target_va = IMAGE_BASE + 0x8420

    # DYLD_CHAINED_PTR_64: 低 36 位是 VA，高位携带 next 链表标签
    raw_ptr64 = _encode_ptr64(target_va, next_delta=7)
    assert (
        decode_chained_pointer(
            raw_ptr64,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_64,
        )
        == target_va
    )

    # DYLD_CHAINED_PTR_64_OFFSET: 低 36 位是相对 image_base 的偏移
    raw_offset = _encode_ptr64_offset(target_va, next_delta=5)
    assert (
        decode_chained_pointer(
            raw_offset,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_64_OFFSET,
        )
        == target_va
    )

    # DYLD_CHAINED_PTR_ARM64E_USERLAND auth rebase: auth=1, bind=0, low32=offset
    raw_auth = _encode_arm64e_auth_rebase(target_va)
    assert (
        decode_chained_pointer(
            raw_auth,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_ARM64E_USERLAND,
        )
        == target_va
    )

    # ARM64E unauthenticated rebase
    raw_unauth = (3 << 51) | target_va
    assert (
        decode_chained_pointer(
            raw_unauth,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_ARM64E,
        )
        == target_va
    )

    # bind=1 必须被拒绝（外部符号绑定，不是本地 VA）
    raw_bind_ptr64 = (1 << 63) | 0x42
    assert (
        decode_chained_pointer(
            raw_bind_ptr64,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_64_OFFSET,
        )
        is None
    )
    raw_bind_arm64e = (1 << 63) | (1 << 62) | 0x42
    assert (
        decode_chained_pointer(
            raw_bind_arm64e,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_ARM64E_USERLAND,
        )
        is None
    )

    # 启发式模式（pointer_format=None）同样能解码 PTR_64 / PTR_64_OFFSET / ARM64E auth
    assert (
        decode_chained_pointer(raw_ptr64, image_base=IMAGE_BASE, mapped_ranges=MAPPED_RANGES)
        == target_va
    )
    assert (
        decode_chained_pointer(raw_offset, image_base=IMAGE_BASE, mapped_ranges=MAPPED_RANGES)
        == target_va
    )
    assert (
        decode_chained_pointer(raw_auth, image_base=IMAGE_BASE, mapped_ranges=MAPPED_RANGES)
        == target_va
    )

    # 落在已映射段之外的地址必须被拒绝
    out_of_range = _encode_ptr64_offset(IMAGE_BASE + 0x90000)
    assert (
        decode_chained_pointer(
            out_of_range,
            image_base=IMAGE_BASE,
            mapped_ranges=MAPPED_RANGES,
            pointer_format=DYLD_CHAINED_PTR_64_OFFSET,
        )
        is None
    )


# ---- 2. Relative Method List（间接 SEL* 与 0x40000000 直接选择子）与 Classic Method List -------


def test_parse_relative_method_list_with_indirect_chained_selectors() -> None:
    img = FlatImage()
    sel1_str = img.write_cstr(IMAGE_BASE + 0x2000, "viewDidLoad")
    sel2_str = img.write_cstr(IMAGE_BASE + 0x2020, "tableView:numberOfRowsInSection:")
    types1 = img.write_cstr(IMAGE_BASE + 0x2100, "v16@0:8")
    types2 = img.write_cstr(IMAGE_BASE + 0x2120, "q32@0:8@16q24")
    imp1 = IMAGE_BASE + 0x1000
    imp2 = IMAGE_BASE + 0x1080

    # __objc_selrefs 里存放 chained-fixup 编码的 SEL 指针
    selref1 = img.write_u64(IMAGE_BASE + 0x3000, _encode_ptr64_offset(sel1_str, next_delta=1))
    selref2 = img.write_u64(IMAGE_BASE + 0x3008, _encode_ptr64_offset(sel2_str, next_delta=0))

    list_va = IMAGE_BASE + 0x4000
    # 相对方法列表：0x80000000 | 12 (entsize=12，测试正负 int32 偏移)
    e0 = list_va + 8
    e1 = list_va + 8 + 12
    blob = struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 12, 2)
    blob += struct.pack("<iii", selref1 - e0, types1 - (e0 + 4), imp1 - (e0 + 8))
    blob += struct.pack("<iii", selref2 - e1, types2 - (e1 + 4), imp2 - (e1 + 8))
    img.write(list_va, blob)

    raw_base_methods = _encode_ptr64_offset(list_va, next_delta=3)
    res = parse_method_list(img.context(pointer_format=DYLD_CHAINED_PTR_64_OFFSET), raw_base_methods)

    assert res.status == "chained_fallback"
    assert res.decoded_address == list_va
    assert res.methods == (
        ("viewDidLoad", hex(imp1), "v16@0:8"),
        ("tableView:numberOfRowsInSection:", hex(imp2), "q32@0:8@16q24"),
    )


def test_parse_relative_method_list_with_direct_selector_flag_0x40000000() -> None:
    img = FlatImage()
    sel_str = img.write_cstr(IMAGE_BASE + 0x2200, "directSelector:")
    types_str = img.write_cstr(IMAGE_BASE + 0x2240, "v24@0:8@16")
    imp_va = IMAGE_BASE + 0x1200

    list_va = IMAGE_BASE + 0x4400
    e0 = list_va + 8
    flags = METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12
    blob = struct.pack("<II", flags, 1) + struct.pack(
        "<iii", sel_str - e0, types_str - (e0 + 4), imp_va - (e0 + 8)
    )
    img.write(list_va, blob)

    raw_base_methods = _encode_arm64e_auth_rebase(list_va)
    res = parse_method_list(
        img.context(pointer_format=DYLD_CHAINED_PTR_ARM64E_USERLAND), raw_base_methods
    )

    assert res.status == "chained_fallback"
    assert res.methods == (("directSelector:", hex(imp_va), "v24@0:8@16"),)


def test_parse_classic_64bit_method_list_with_chained_entries() -> None:
    img = FlatImage()
    sel_str = img.write_cstr(IMAGE_BASE + 0x2500, "classicInit")
    types_str = img.write_cstr(IMAGE_BASE + 0x2540, "@16@0:8")
    imp_va = IMAGE_BASE + 0x1400

    list_va = IMAGE_BASE + 0x4800
    # entsize=24，低 2 位带运行时标志 0x3（fixed_up）也应正确掩码为 24
    blob = struct.pack("<II", 24 | 3, 1) + struct.pack(
        "<QQQ",
        _encode_ptr64(sel_str, next_delta=1),
        _encode_ptr64(types_str, next_delta=1),
        _encode_ptr64(imp_va, next_delta=0),
    )
    img.write(list_va, blob)

    raw_base_methods = _encode_ptr64(list_va, next_delta=2)
    res = parse_method_list(img.context(pointer_format=DYLD_CHAINED_PTR_64), raw_base_methods)

    assert res.status == "chained_fallback"
    assert res.methods == (("classicInit", hex(imp_va), "@16@0:8"),)


def test_parse_method_list_flags_invalid_or_unfixed_pointers() -> None:
    img = FlatImage()
    ctx = img.context(pointer_format=DYLD_CHAINED_PTR_64_OFFSET)

    # 1. raw_ptr == 0 -> genuinely empty
    assert parse_method_list(ctx, 0).status == "empty"

    # 2. 落在已映射段之外的未修复指针
    res_unmapped = parse_method_list(ctx, 0xDEADBEEFCAFEBABE)
    assert res_unmapped.status == "invalid_or_unfixed"
    assert res_unmapped.methods == ()

    # 3. 非法 entsize（例如相对标志但 entsize=24）
    bad_entsize_va = IMAGE_BASE + 0x5000
    img.write(bad_entsize_va, struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 24, 1))
    assert parse_method_list(ctx, _encode_ptr64_offset(bad_entsize_va)).status == "invalid_or_unfixed"

    # 4. 异常巨大的 count（> 65536）
    bad_count_va = IMAGE_BASE + 0x5100
    img.write(bad_count_va, struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 12, 99999))
    assert parse_method_list(ctx, _encode_ptr64_offset(bad_count_va)).status == "invalid_or_unfixed"

    # 5. count == 0 且头合法 -> empty
    zero_count_va = IMAGE_BASE + 0x5200
    img.write(zero_count_va, struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 12, 0))
    assert parse_method_list(ctx, _encode_ptr64_offset(zero_count_va)).status == "empty"

    # 6. 选择子指向不可打印垃圾字节 -> invalid_or_unfixed
    garbage_str_va = img.write(IMAGE_BASE + 0x5300, b"\x01\x02\x03\x04\x00")
    garbage_list_va = IMAGE_BASE + 0x5400
    e0 = garbage_list_va + 8
    img.write(
        garbage_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", garbage_str_va - e0, 0, (IMAGE_BASE + 0x1000) - (e0 + 8)),
    )
    assert (
        parse_method_list(ctx, _encode_ptr64_offset(garbage_list_va)).status == "invalid_or_unfixed"
    )


# ---- 3. objc_classes 端到端集成测试（binary.py）-----------------------------------------------


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset


class _FakeBlock:
    def __init__(self, start: int, size: int, *, initialized: bool = True, overlay: bool = False) -> None:
        self._start = start
        self._size = size
        self._initialized = initialized
        self._overlay = overlay

    def isInitialized(self) -> bool:
        return self._initialized

    def isOverlay(self) -> bool:
        return self._overlay

    def getSize(self) -> int:
        return self._size

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self._start)


class _FakeMemory:
    def __init__(self, img: FlatImage) -> None:
        self._img = img

    def isBigEndian(self) -> bool:
        return False

    def getBlocks(self) -> list[_FakeBlock]:
        # 包含一个未初始化的 __PAGEZERO 块，确保会被过滤掉
        return [
            _FakeBlock(0, IMAGE_BASE, initialized=False),
            _FakeBlock(self._img.base, len(self._img.buf), initialized=True),
        ]

    def getBytes(self, addr: _FakeAddr, buf: bytearray) -> int:
        raw = self._img.read_bytes(addr.getOffset(), len(buf))
        if raw is None:
            return 0
        buf[: len(raw)] = raw
        return len(raw)


class _FakeProgram:
    def __init__(self, img: FlatImage) -> None:
        self._img = img
        self._memory = _FakeMemory(img)

    def getExecutableFormat(self) -> str:
        return "Mac OS X Mach-O"

    def getImageBase(self) -> _FakeAddr:
        return _FakeAddr(self._img.base)

    def getMemory(self) -> _FakeMemory:
        return self._memory


class _FakeAPI:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, offset: int) -> _FakeAddr:
        return _FakeAddr(offset)


class _FakeMirrorBlock:
    def __init__(self, start_int: int, size: int) -> None:
        self.start_int = start_int
        self.size = size
        self.start_text = f"{start_int:016x}"
        self.space_name = "ram"


class _FakeMemoryMirror:
    def __init__(self, img: FlatImage) -> None:
        self._img = img
        self.blocks = (_FakeMirrorBlock(img.base, len(img.buf)),)
        self.read_calls = 0

    def read_bytes(self, address_text: str, length: int) -> tuple[str, bytes] | None:
        self.read_calls += 1
        va = int(address_text, 16)
        raw = self._img.read_bytes(va, length)
        return None if raw is None else (address_text, raw)


class _FakeWorkspace:
    def __init__(self, program: _FakeProgram, *, mirror: _FakeMemoryMirror | None = None) -> None:
        self._api = _FakeAPI(program)
        self._mirror = mirror

    def get(self, program_id: str) -> _FakeAPI:
        assert program_id == "p1"
        return self._api

    def get_existing_memory_mirror(self, program_id: str) -> _FakeMemoryMirror | None:
        assert program_id == "p1"
        return self._mirror


class _FakeMethod:
    def __init__(self, name: str, imp: int, types: str = "v16@0:8") -> None:
        self._name, self._imp, self._types = name, imp, types

    def getName(self) -> str:
        return self._name

    def getImplementation(self) -> int:
        return self._imp

    def getTypes(self) -> str:
        return self._types


class _FakeMethodList:
    def __init__(self, methods: list[_FakeMethod]) -> None:
        self._methods = methods

    def getMethods(self) -> list[_FakeMethod]:
        return self._methods


class _FakeClassData:
    def __init__(
        self,
        name: str,
        *,
        class_ro_va: int,
        ghidra_methods: list[_FakeMethod] | None = None,
    ) -> None:
        self._name = name
        self._class_ro_va = class_ro_va
        self._ghidra_methods = ghidra_methods

    def getName(self) -> str:
        return self._name

    def getIndex(self) -> int:
        return self._class_ro_va

    def getBaseMethods(self) -> _FakeMethodList | None:
        if self._ghidra_methods is None:
            return None
        return _FakeMethodList(self._ghidra_methods)

    def getBaseProtocols(self) -> None:
        return None


class _FakeObjcClass:
    def __init__(self, data: _FakeClassData, meta_data: _FakeClassData | None = None) -> None:
        self._data = data
        self._meta = None if meta_data is None else type("Meta", (), {"getData": lambda _s: meta_data})()

    def getData(self) -> _FakeClassData:
        return self._data

    def getISA(self) -> Any:
        return self._meta

    def getSuperClass(self) -> None:
        return None


class _FakeMetadata:
    def __init__(self, classes: list[_FakeObjcClass]) -> None:
        self._classes = classes
        self.closed = False

    def getClasses(self) -> list[_FakeObjcClass]:
        return self._classes

    def getProtocols(self) -> list[Any]:
        return []

    def getCategories(self) -> list[Any]:
        return []

    def close(self) -> None:
        self.closed = True


def _write_class_ro(img: FlatImage, ro_va: int, raw_base_methods: int) -> int:
    img.write_u64(ro_va + CLASS_RO_BASE_METHODS_OFFSET_64, raw_base_methods)
    return ro_va


def _setup_chained_binary_tools(
    monkeypatch: pytest.MonkeyPatch,
    img: FlatImage,
    classes: list[_FakeObjcClass],
    *,
    pointer_format: int = DYLD_CHAINED_PTR_64_OFFSET,
    use_mirror: bool = False,
) -> tuple[dict[str, Any], _FakeMemoryMirror | None]:
    import ghidra_mcp.tools.binary as binary
    from ghidra_mcp.tools.binary import register_binary_tools

    fixups_blob = _build_chained_fixups_blob(pointer_format)

    class _SegCmd:
        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return "__TEXT"

        def getVMaddress(self) -> int:
            return img.base

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(fixups_blob)

    class _Header:
        def getLoadCommands(self) -> list[Any]:
            return [_SegCmd(), _FixupCmd()]

    @contextmanager
    def _open_header(_program: Any):
        yield _Header()

    metadata = _FakeMetadata(classes)
    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: fixups_blob[off : off + size]
    )
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _w, _p: metadata)

    program = _FakeProgram(img)
    mirror = _FakeMemoryMirror(img) if use_mirror else None
    registry = ToolRegistry()
    register_binary_tools(registry, _FakeWorkspace(program, mirror=mirror))
    return {t.name: t for t in registry.enabled_tools()}, mirror


def test_objc_classes_recovers_chained_relative_methods_and_flags_invalid(monkeypatch) -> None:
    img = FlatImage()

    # 1. ChainedRelativeClass: Ghidra getBaseMethods() 返回 None，但 class_ro_t->baseMethods 指向相对方法列表
    inst_sel = img.write_cstr(IMAGE_BASE + 0x2000, "authenticateUser:")
    inst_types = img.write_cstr(IMAGE_BASE + 0x2040, "B24@0:8@16")
    inst_imp = IMAGE_BASE + 0x1100
    inst_list_va = IMAGE_BASE + 0x6000
    e0 = inst_list_va + 8
    img.write(
        inst_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", inst_sel - e0, inst_types - (e0 + 4), inst_imp - (e0 + 8)),
    )

    cls_sel = img.write_cstr(IMAGE_BASE + 0x2080, "sharedVault")
    cls_types = img.write_cstr(IMAGE_BASE + 0x20C0, "@16@0:8")
    cls_imp = IMAGE_BASE + 0x1180
    cls_selref = img.write_u64(IMAGE_BASE + 0x3000, _encode_ptr64_offset(cls_sel, next_delta=0))
    cls_list_va = IMAGE_BASE + 0x6100
    ce0 = cls_list_va + 8
    img.write(
        cls_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 12, 1)
        + struct.pack("<iii", cls_selref - ce0, cls_types - (ce0 + 4), cls_imp - (ce0 + 8)),
    )

    ro_good = _write_class_ro(img, IMAGE_BASE + 0x7000, _encode_ptr64_offset(inst_list_va))
    meta_good = _write_class_ro(img, IMAGE_BASE + 0x7100, _encode_ptr64_offset(cls_list_va))

    # 2. BrokenPointerClass: baseMethods 非零但指向未修复/未映射地址 -> 必须标注 invalid_or_unfixed
    ro_bad = _write_class_ro(img, IMAGE_BASE + 0x7200, 0x00F0DEAD00001234)
    meta_empty = _write_class_ro(img, IMAGE_BASE + 0x7300, 0)

    # 3. TrulyEmptyClass: baseMethods == 0 -> 不带 method_list_status（向后兼容）
    ro_empty = _write_class_ro(img, IMAGE_BASE + 0x7400, 0)

    # 4. BogusGhidraClass: Ghidra 返回带高位未修复标签的伪造实现地址，fallback 应接管恢复真实方法
    bogus_methods = [_FakeMethod("authenticateUser:", (1 << 52) | 0x1100, "B24@0:8@16")]

    # 5. NormalClass: Ghidra 正常解析出位于映射段内的方法 -> 保持向后兼容，不输出 method_list_status
    normal_methods = [_FakeMethod("plainMethod", IMAGE_BASE + 0x1500, "v16@0:8")]
    ro_normal = _write_class_ro(img, IMAGE_BASE + 0x7500, 0)

    classes = [
        _FakeObjcClass(
            _FakeClassData("ChainedRelativeClass", class_ro_va=ro_good, ghidra_methods=None),
            _FakeClassData("ChainedRelativeClass", class_ro_va=meta_good, ghidra_methods=None),
        ),
        _FakeObjcClass(
            _FakeClassData("BrokenPointerClass", class_ro_va=ro_bad, ghidra_methods=None),
            _FakeClassData("BrokenPointerClass", class_ro_va=meta_empty, ghidra_methods=None),
        ),
        _FakeObjcClass(
            _FakeClassData("TrulyEmptyClass", class_ro_va=ro_empty, ghidra_methods=None),
        ),
        _FakeObjcClass(
            _FakeClassData("BogusGhidraClass", class_ro_va=ro_good, ghidra_methods=bogus_methods),
        ),
        _FakeObjcClass(
            _FakeClassData("NormalClass", class_ro_va=ro_normal, ghidra_methods=normal_methods),
        ),
    ]

    tools, mirror = _setup_chained_binary_tools(monkeypatch, img, classes, use_mirror=True)
    result = tools["objc_classes"].handler("p1")
    by_name = {item["name"]: item for item in result}

    assert mirror is not None and mirror.read_calls > 0

    # ChainedRelativeClass: 成功恢复实例方法与类方法
    chained = by_name["ChainedRelativeClass"]
    assert chained["method_list_status"] == "chained_fallback"
    assert chained["instance_methods"] == [
        {"selector": "authenticateUser:", "implementation": hex(inst_imp), "types": "B24@0:8@16"}
    ]
    assert chained["class_methods"] == [
        {"selector": "sharedVault", "implementation": hex(cls_imp), "types": "@16@0:8"}
    ]

    # BrokenPointerClass: 清晰标记 invalid_or_unfixed，不返回伪造地址
    broken = by_name["BrokenPointerClass"]
    assert broken["instance_methods"] == []
    assert broken["method_list_status"] == "invalid_or_unfixed"

    # TrulyEmptyClass: 真 0 方法，无 method_list_status
    empty = by_name["TrulyEmptyClass"]
    assert empty["instance_methods"] == []
    assert "method_list_status" not in empty

    # BogusGhidraClass: 覆盖掉 Ghidra 的伪造高位地址，恢复正确实现地址
    bogus = by_name["BogusGhidraClass"]
    assert bogus["method_list_status"] == "chained_fallback"
    assert bogus["instance_methods"][0]["implementation"] == hex(inst_imp)

    # NormalClass: 正常类保持完全向后兼容
    normal = by_name["NormalClass"]
    assert normal["instance_methods"] == [
        {"selector": "plainMethod", "implementation": hex(IMAGE_BASE + 0x1500), "types": "v16@0:8"}
    ]
    assert "method_list_status" not in normal


def test_objc_classes_fallback_works_without_memory_mirror(monkeypatch) -> None:
    img = FlatImage()
    sel = img.write_cstr(IMAGE_BASE + 0x2800, "fromProgramMemory")
    types = img.write_cstr(IMAGE_BASE + 0x2840, "v16@0:8")
    imp = IMAGE_BASE + 0x1600
    list_va = IMAGE_BASE + 0x6800
    e0 = list_va + 8
    img.write(
        list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", sel - e0, types - (e0 + 4), imp - (e0 + 8)),
    )
    ro_va = _write_class_ro(img, IMAGE_BASE + 0x7800, _encode_ptr64_offset(list_va))
    classes = [_FakeObjcClass(_FakeClassData("MemFallbackClass", class_ro_va=ro_va))]

    tools, mirror = _setup_chained_binary_tools(monkeypatch, img, classes, use_mirror=False)
    assert mirror is None

    result = tools["objc_classes"].handler("p1")
    assert result[0]["method_list_status"] == "chained_fallback"
    assert result[0]["instance_methods"] == [
        {"selector": "fromProgramMemory", "implementation": hex(imp), "types": "v16@0:8"}
    ]


def test_build_context_from_real_mapped_block_meta() -> None:
    from ghidra_mcp.memory_cache import MappedBlockMeta
    from ghidra_mcp.objc_chained import build_context_from_program

    class _RealMetaMirror:
        def __init__(self) -> None:
            self.blocks = (
                MappedBlockMeta(start_text="100000000", size=0x2000, file_offset=0, space_name="ram"),
                MappedBlockMeta(start_text="OTHER::0000", size=0x100, file_offset=0, space_name="OTHER"),
            )

        def read_bytes(self, address_text: str, length: int) -> tuple[str, bytes] | None:
            return (address_text, b"\x00" * length)

    ctx = build_context_from_program(object(), mirror=_RealMetaMirror())
    assert ctx is not None
    assert ctx.mapped_ranges == ((0x100000000, 0x100002000),)
    assert ctx.image_base == 0x100000000
    assert ctx.read_bytes(0x100000000, 4) == b"\x00\x00\x00\x00"
