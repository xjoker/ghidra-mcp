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


# ---- 4. Apple <mach-o/fixup-chains.h> 精确位域、内存头解析与 F1 (0x11222c600 vs 0x11122C600) ----


def _encode_arm64e_unauth_rebase(
    target43: int,
    *,
    high8: int = 0,
    next_delta: int = 1,
) -> int:
    return (
        ((next_delta & 0x7FF) << 51)
        | ((high8 & 0xFF) << 43)
        | (target43 & 0x7FFFFFFFFFF)
    )


def _encode_arm64e_bind24(
    ordinal: int,
    *,
    auth: bool = False,
    next_delta: int = 1,
) -> int:
    return (
        ((1 if auth else 0) << 63)
        | (1 << 62)
        | ((next_delta & 0x7FF) << 51)
        | (ordinal & 0xFFFFFF)
    )


def _build_multi_segment_fixups_blob(
    seg_specs: list[tuple[int, int, int]],
) -> bytes:
    """构造多段 dyld_chained_fixups_header；seg_specs 为 [(pointer_format, seg_offset, page_count), ...]。"""

    starts_offset = 28
    seg_count = len(seg_specs)
    seg_info_offsets: list[int] = []
    seg_chunks = bytearray()
    base_rel = 4 + seg_count * 4
    for pointer_format, seg_offset, page_count in seg_specs:
        if pointer_format == 0:
            seg_info_offsets.append(0)
            continue
        seg_info_offsets.append(base_rel + len(seg_chunks))
        # dyld_chained_starts_in_segment: size(4) + page_size(2) + pointer_format(2) +
        # segment_offset(8) + max_valid_pointer(4) + page_count(2) + page_start[1](2) = 24
        seg_chunks.extend(
            struct.pack("<IHHQIHH", 24, 0x4000, pointer_format, seg_offset, 0, page_count, 0xFFFF)
        )
    header = struct.pack("<7I", 0, starts_offset, 0, 0, 0, 1, 0)
    starts_in_image = struct.pack(f"<{1 + seg_count}I", seg_count, *seg_info_offsets)
    return header + starts_in_image + bytes(seg_chunks)


def _pack_lc_segment_64(
    name: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    initprot: int,
) -> bytes:
    name_bytes = name.encode("ascii")[:16].ljust(16, b"\x00")
    return struct.pack(
        "<II16sQQQQIIII",
        LC_SEGMENT_64,
        72,
        name_bytes,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        initprot,
        initprot,
        0,
        0,
    )


def test_apple_fixup_chains_enum_values_and_arm64e_userland24_bitfields() -> None:
    from ghidra_mcp.objc_chained import (
        DYLD_CHAINED_PTR_64_KERNEL_CACHE,
        DYLD_CHAINED_PTR_ARM64E_FIRMWARE,
        DYLD_CHAINED_PTR_ARM64E_KERNEL,
        DYLD_CHAINED_PTR_ARM64E_OFFSET,
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    )

    # 严格对齐 Apple <mach-o/fixup-chains.h> 枚举值
    assert DYLD_CHAINED_PTR_ARM64E == 1
    assert DYLD_CHAINED_PTR_64 == 2
    assert DYLD_CHAINED_PTR_64_OFFSET == 6
    assert DYLD_CHAINED_PTR_ARM64E_OFFSET == 7
    assert DYLD_CHAINED_PTR_ARM64E_KERNEL == 7
    assert DYLD_CHAINED_PTR_64_KERNEL_CACHE == 8
    assert DYLD_CHAINED_PTR_ARM64E_USERLAND == 9
    assert DYLD_CHAINED_PTR_ARM64E_FIRMWARE == 10
    assert DYLD_CHAINED_PTR_ARM64E_USERLAND24 == 12

    true_va = 0x11122C600
    runtime_off = true_va - IMAGE_BASE  # 0x1122C600
    wide_ranges = ((IMAGE_BASE, 0x113000000),)

    # 1. DYLD_CHAINED_PTR_64 (2): target=vmaddr (36-bit), high8 (TBI)
    raw_ptr64 = _encode_ptr64(true_va, next_delta=9, high8=0xAB)
    assert (
        decode_chained_pointer(
            raw_ptr64,
            image_base=IMAGE_BASE,
            mapped_ranges=wide_ranges,
            pointer_format=DYLD_CHAINED_PTR_64,
        )
        == true_va
    )

    # 2. DYLD_CHAINED_PTR_64_OFFSET (6): target=runtimeOffset (36-bit)
    raw_ptr64_off = _encode_ptr64_offset(true_va, image_base=IMAGE_BASE, next_delta=4)
    assert (
        decode_chained_pointer(
            raw_ptr64_off,
            image_base=IMAGE_BASE,
            mapped_ranges=wide_ranges,
            pointer_format=DYLD_CHAINED_PTR_64_OFFSET,
        )
        == true_va
    )

    # 3. DYLD_CHAINED_PTR_ARM64E (1): unauth target=vmaddr (43-bit), auth target=offset (32-bit)
    raw_arm64e_unauth = _encode_arm64e_unauth_rebase(true_va, next_delta=3)
    raw_arm64e_auth = _encode_arm64e_auth_rebase(true_va, image_base=IMAGE_BASE, diversity=0xBEEF)
    assert (
        decode_chained_pointer(
            raw_arm64e_unauth,
            image_base=IMAGE_BASE,
            mapped_ranges=wide_ranges,
            pointer_format=DYLD_CHAINED_PTR_ARM64E,
        )
        == true_va
    )
    assert (
        decode_chained_pointer(
            raw_arm64e_auth,
            image_base=IMAGE_BASE,
            mapped_ranges=wide_ranges,
            pointer_format=DYLD_CHAINED_PTR_ARM64E,
        )
        == true_va
    )

    # 4. DYLD_CHAINED_PTR_ARM64E_USERLAND (9) & USERLAND24 (12): unauth/auth 均为 runtimeOffset
    raw_userland_unauth = _encode_arm64e_unauth_rebase(runtime_off, next_delta=2)
    for fmt in (DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_USERLAND24):
        assert (
            decode_chained_pointer(
                raw_userland_unauth,
                image_base=IMAGE_BASE,
                mapped_ranges=wide_ranges,
                pointer_format=fmt,
            )
            == true_va
        )
        assert (
            decode_chained_pointer(
                raw_arm64e_auth,
                image_base=IMAGE_BASE,
                mapped_ranges=wide_ranges,
                pointer_format=fmt,
            )
            == true_va
        )
        # 24-bit ordinal bind (auth=0 和 auth=1) 必须被拒绝
        assert (
            decode_chained_pointer(
                _encode_arm64e_bind24(0x123456, auth=False),
                image_base=IMAGE_BASE,
                mapped_ranges=wide_ranges,
                pointer_format=fmt,
            )
            is None
        )
        assert (
            decode_chained_pointer(
                _encode_arm64e_bind24(0x123456, auth=True),
                image_base=IMAGE_BASE,
                mapped_ranges=wide_ranges,
                pointer_format=fmt,
            )
            is None
        )


def test_build_context_parses_in_memory_macho_chained_fixups_per_segment() -> None:
    from ghidra_mcp.objc_chained import (
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
        build_context_from_program,
    )

    img = FlatImage(base=IMAGE_BASE, size=0x20000)
    text_va = IMAGE_BASE
    data_const_va = IMAGE_BASE + 0x8000
    data_va = IMAGE_BASE + 0xC000
    linkedit_va = IMAGE_BASE + 0x10000

    fixups_blob = _build_multi_segment_fixups_blob(
        [
            (0, 0, 0),  # __TEXT
            (DYLD_CHAINED_PTR_ARM64E_USERLAND24, 0x8000, 1),  # __DATA_CONST
            (DYLD_CHAINED_PTR_64_OFFSET, 0xC000, 1),  # __DATA
            (0, 0, 0),  # __LINKEDIT
        ]
    )
    fixups_fileoff = 0x10200
    img.write(linkedit_va + 0x200, fixups_blob)

    load_cmds = b"".join(
        [
            _pack_lc_segment_64("__TEXT", text_va, 0x8000, 0, 0x8000, initprot=5),
            _pack_lc_segment_64("__DATA_CONST", data_const_va, 0x4000, 0x8000, 0x4000, initprot=3),
            _pack_lc_segment_64("__DATA", data_va, 0x4000, 0xC000, 0x4000, initprot=3),
            _pack_lc_segment_64("__LINKEDIT", linkedit_va, 0x10000, 0x10000, 0x10000, initprot=1),
            struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, fixups_fileoff, len(fixups_blob)),
        ]
    )
    mach_hdr = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x0100000C,
        2,
        2,
        5,
        len(load_cmds),
        0x200085,
        0,
    )
    img.write(text_va, mach_hdr + load_cmds)

    # pointer_format=None 时，build_context_from_program 自动从内存 Mach-O 头提取每段格式与可执行段
    ctx = build_context_from_program(_FakeProgram(img), mirror=_FakeMemoryMirror(img))
    assert ctx is not None
    assert ctx.image_base == IMAGE_BASE
    assert ctx.pointer_format == DYLD_CHAINED_PTR_ARM64E_USERLAND24
    assert ctx.pointer_format_for(data_const_va + 0x20) == DYLD_CHAINED_PTR_ARM64E_USERLAND24
    assert ctx.pointer_format_for(data_va + 0x20) == DYLD_CHAINED_PTR_64_OFFSET
    assert ctx.exec_ranges == ((text_va, text_va + 0x8000),)
    assert ctx.contains_exec(text_va + 0x1000) is True
    assert ctx.contains_exec(data_va + 0x100) is False


class _MultiSegmentImage:
    """支持稀疏高地址段（如 0x11122C600 与 0x11222c600）的只读模拟镜像。"""

    def __init__(self, segments: list[tuple[int, int, bool]]) -> None:
        self._segments: list[tuple[int, bytearray, bool]] = [
            (start, bytearray(size), is_exec) for start, size, is_exec in segments
        ]

    @property
    def base(self) -> int:
        return self._segments[0][0]

    @property
    def ranges(self) -> tuple[tuple[int, int], ...]:
        return tuple((start, start + len(buf)) for start, buf, _ in self._segments)

    @property
    def exec_ranges(self) -> tuple[tuple[int, int], ...]:
        return tuple((start, start + len(buf)) for start, buf, is_exec in self._segments if is_exec)

    def write(self, va: int, data: bytes) -> int:
        for start, buf, _ in self._segments:
            if start <= va and va + len(data) <= start + len(buf):
                off = va - start
                buf[off : off + len(data)] = data
                return va
        raise AssertionError(f"address {hex(va)} out of segments")

    def write_cstr(self, va: int, text: str) -> int:
        return self.write(va, text.encode("utf-8") + b"\x00")

    def write_u64(self, va: int, value: int) -> int:
        return self.write(va, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def read_bytes(self, va: int, length: int) -> bytes | None:
        for start, buf, _ in self._segments:
            if start <= va and va + length <= start + len(buf):
                off = va - start
                return bytes(buf[off : off + length])
        return None


def test_f1_rejects_bogus_0x11222c600_and_recovers_true_0x11122C600(monkeypatch) -> None:
    """回归 F1：拒绝偏移错位 16 MiB 的伪造 0x11222c600 候选，精确恢复 0x11122C600 真实方法列表。"""
    import ghidra_mcp.tools.binary as binary
    from ghidra_mcp.objc_chained import DYLD_CHAINED_PTR_ARM64E_USERLAND24
    from ghidra_mcp.tools.binary import register_binary_tools

    text_va = IMAGE_BASE
    true_list_va = 0x11122C600
    bogus_list_va = 0x11222C600  # +0x01000000 (16 MiB) 错位地址

    img = _MultiSegmentImage(
        [
            (text_va, 0x10000, True),  # __TEXT (executable)
            (0x111220000, 0x20000, False),  # __DATA_CONST (含真实 class_ro_t 与 method_list_t)
            (0x112220000, 0x20000, False),  # __DATA (含 0x11222c600 错位垃圾数据)
        ]
    )

    # 在 0x11122C600 放置真实的相对方法列表（selector 在 __TEXT，IMP 在 __TEXT 可执行段）
    true_sel = img.write_cstr(text_va + 0x4000, "handleSecurePayment:")
    true_types = img.write_cstr(text_va + 0x4040, "v24@0:8@16")
    true_imp = text_va + 0x2400
    e0 = true_list_va + 8
    img.write(
        true_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", true_sel - e0, true_types - (e0 + 4), true_imp - (e0 + 8)),
    )

    # 在 0x11222c600 放置看似合法头但指向非可执行数据段 IMP 的伪造方法列表
    bogus_sel = img.write_cstr(0x11222C700, "not a selector!!")  # 含空格，非合法 ObjC selector
    bogus_imp = 0x11222C800  # 落在不可执行的 __DATA 段内
    be0 = bogus_list_va + 8
    img.write(
        bogus_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", bogus_sel - be0, 0, bogus_imp - (be0 + 8)),
    )

    # class_ro_t 位于 __DATA_CONST，其 +0x20 原始槽位编码了指向 0x11122C600 的 ARM64E_USERLAND24 指针
    class_ro_va = 0x111228000
    raw_true_ptr = _encode_arm64e_unauth_rebase(true_list_va - IMAGE_BASE, next_delta=2)
    img.write_u64(class_ro_va + CLASS_RO_BASE_METHODS_OFFSET_64, raw_true_ptr)

    # 1. 直接验证 parse_method_list 拒绝 bogus_list_va 并接受 true_list_va
    direct_ctx = ChainedFixupContext(
        read_bytes=img.read_bytes,
        mapped_ranges=img.ranges,
        image_base=IMAGE_BASE,
        pointer_format=DYLD_CHAINED_PTR_ARM64E_USERLAND24,
        exec_ranges=img.exec_ranges,
    )
    assert parse_method_list(direct_ctx, bogus_list_va).status == "invalid_or_unfixed"
    good_res = parse_method_list(direct_ctx, raw_true_ptr, slot_va=class_ro_va + 0x20)
    assert good_res.status == "chained_fallback"
    assert good_res.decoded_address == true_list_va
    assert good_res.methods == (("handleSecurePayment:", hex(true_imp), "v24@0:8@16"),)

    # 2. 端到端验证 objc_classes：即使 Ghidra 误解码出 0x11222c600 并返回非可执行 IMP / 垃圾选择子，
    #    binary.py 仍能从 class_ro_t + 0x20 原始槽位恢复 0x11122C600 的真实方法列表
    class _BogusClassData(_FakeClassData):
        def getBaseMethodsPointer(self) -> int:
            return bogus_list_va

    ghidra_bogus_methods = [_FakeMethod("bad selector", bogus_imp, "v16@0:8")]
    classes = [
        _FakeObjcClass(
            _BogusClassData(
                "PaymentController",
                class_ro_va=class_ro_va,
                ghidra_methods=ghidra_bogus_methods,
            )
        )
    ]

    fixups_blob = _build_multi_segment_fixups_blob(
        [
            (0, 0, 0),
            (DYLD_CHAINED_PTR_ARM64E_USERLAND24, 0x11220000, 8),
            (DYLD_CHAINED_PTR_ARM64E_USERLAND24, 0x12220000, 8),
        ]
    )

    class _SegCmd:
        def __init__(self, name: str, vmaddr: int, vmsize: int, prot: int) -> None:
            self._name, self._vmaddr, self._vmsize, self._prot = name, vmaddr, vmsize, prot

        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return self._name

        def getVMaddress(self) -> int:
            return self._vmaddr

        def getVMsize(self) -> int:
            return self._vmsize

        def getInitProtection(self) -> int:
            return self._prot

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(fixups_blob)

    class _Header:
        def getLoadCommands(self) -> list[Any]:
            return [
                _SegCmd("__TEXT", text_va, 0x10000, 5),
                _SegCmd("__DATA_CONST", 0x111220000, 0x20000, 3),
                _SegCmd("__DATA", 0x112220000, 0x20000, 3),
                _FixupCmd(),
            ]

    @contextmanager
    def _open_header(_program: Any):
        yield _Header()

    class _MultiMirror:
        def __init__(self) -> None:
            self.blocks = tuple(
                _FakeMirrorBlock(start, end - start) for start, end in img.ranges
            )

        def read_bytes(self, address_text: str, length: int) -> tuple[str, bytes] | None:
            raw = img.read_bytes(int(address_text, 16), length)
            return None if raw is None else (address_text, raw)

    metadata = _FakeMetadata(classes)
    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: fixups_blob[off : off + size]
    )
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _w, _p: metadata)

    program = type(
        "MultiProg",
        (),
        {
            "getExecutableFormat": lambda _s: "Mac OS X Mach-O",
            "getImageBase": lambda _s: _FakeAddr(IMAGE_BASE),
        },
    )()
    registry = ToolRegistry()
    register_binary_tools(registry, _FakeWorkspace(program, mirror=_MultiMirror()))
    tools = {t.name: t for t in registry.enabled_tools()}

    result = tools["objc_classes"].handler("p1")
    assert len(result) == 1
    assert result[0]["name"] == "PaymentController"
    assert result[0]["method_list_status"] == "chained_fallback"
    assert result[0]["instance_methods"] == [
        {"selector": "handleSecurePayment:", "implementation": hex(true_imp), "types": "v24@0:8@16"}
    ]


# ---- 5. Phase 0: 32 MiB fixup 上限、image_base slide、objc_xrefs 与 objc_export 接入 ----------


def _build_large_chained_fixups_blob(
    *,
    padding_bytes: int,
    data_pointer_format: int,
    data_seg_offset: int,
) -> bytes:
    """构造超过 256 KiB 的 LC_DYLD_CHAINED_FIXUPS 表，把 __DATA 段描述放在高偏移处。"""

    starts_offset = 28
    seg_count = 3  # __TEXT(0), __DATA_CONST(1), __DATA(2)
    base_rel = 4 + seg_count * 4  # 16
    seg1_rel = base_rel
    # 第 1 段放一个较大的结构 + 填充，把第 2 段 (__DATA) 推到 > 512 KiB 之外
    seg1_header = struct.pack(
        "<IHHQIH", 22 + padding_bytes, 0x4000, DYLD_CHAINED_PTR_64_OFFSET, 0x4000, 0, 16
    )
    seg1_blob = seg1_header + (b"\xff\xff" * (padding_bytes // 2))
    seg2_rel = seg1_rel + len(seg1_blob)
    seg2_blob = struct.pack(
        "<IHHQIHH", 24, 0x4000, data_pointer_format, data_seg_offset, 0, 4, 0xFFFF
    )
    header = struct.pack("<7I", 0, starts_offset, 0, 0, 0, 1, 0)
    starts_in_image = struct.pack("<4I", seg_count, 0, seg1_rel, seg2_rel)
    return header + starts_in_image + seg1_blob + seg2_blob


def test_large_chained_fixups_beyond_256kib_is_not_truncated(monkeypatch) -> None:
    import ghidra_mcp.tools.binary as binary
    from ghidra_mcp.objc_chained import (
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
        MAX_CHAINED_FIXUPS_BYTES,
        build_context_from_program,
    )

    assert MAX_CHAINED_FIXUPS_BYTES == 32 * 1024 * 1024

    # 600 KiB 的 fixups 表，__DATA 的 starts_in_segment 位于 > 512 KiB 处
    large_blob = _build_large_chained_fixups_blob(
        padding_bytes=520 * 1024,
        data_pointer_format=DYLD_CHAINED_PTR_ARM64E_USERLAND24,
        data_seg_offset=0x8000,
    )
    assert len(large_blob) > 512 * 1024

    # 1. 验证 binary._chained_fixup_header_hints 不再在 64 KiB / 256 KiB 处截断
    class _SegCmd:
        def __init__(self, name: str, vmaddr: int, vmsize: int, prot: int) -> None:
            self._name, self._vmaddr, self._vmsize, self._prot = name, vmaddr, vmsize, prot

        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return self._name

        def getVMaddress(self) -> int:
            return self._vmaddr

        def getVMsize(self) -> int:
            return self._vmsize

        def getInitProtection(self) -> int:
            return self._prot

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(large_blob)

    @contextmanager
    def _open_header(_program: Any):
        yield type(
            "Hdr",
            (),
            {
                "getLoadCommands": lambda _s: [
                    _SegCmd("__TEXT", IMAGE_BASE, 0x4000, 5),
                    _SegCmd("__DATA_CONST", IMAGE_BASE + 0x4000, 0x4000, 3),
                    _SegCmd("__DATA", IMAGE_BASE + 0x8000, 0x4000, 3),
                    _FixupCmd(),
                ]
            },
        )()

    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: large_blob[off : off + size]
    )
    fake_prog = type("P", (), {"getImageBase": lambda _s: _FakeAddr(IMAGE_BASE)})()
    _base, _slide, _fmt, seg_formats, _exec = binary._chained_fixup_header_hints(fake_prog)
    by_idx = {seg.segment_index: seg for seg in seg_formats}
    assert 2 in by_idx
    assert by_idx[2].pointer_format == DYLD_CHAINED_PTR_ARM64E_USERLAND24

    # 2. 验证 objc_chained.parse_macho_chained_fixups_from_memory 同样不截断 > 512 KiB 的表
    linkedit_size = (len(large_blob) + 0x4000) & ~0xFFF
    img = FlatImage(base=IMAGE_BASE, size=0x10000 + linkedit_size)
    linkedit_va = IMAGE_BASE + 0x10000
    img.write(linkedit_va + 0x100, large_blob)
    load_cmds = b"".join(
        [
            _pack_lc_segment_64("__TEXT", IMAGE_BASE, 0x4000, 0, 0x4000, initprot=5),
            _pack_lc_segment_64("__DATA_CONST", IMAGE_BASE + 0x4000, 0x4000, 0x4000, 0x4000, initprot=3),
            _pack_lc_segment_64("__DATA", IMAGE_BASE + 0x8000, 0x4000, 0x8000, 0x4000, initprot=3),
            _pack_lc_segment_64("__LINKEDIT", linkedit_va, linkedit_size, 0x10000, linkedit_size, initprot=1),
            struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, 0x10100, len(large_blob)),
        ]
    )
    mach_hdr = struct.pack(
        "<IiiIIIII", 0xFEEDFACF, 0x0100000C, 2, 2, 5, len(load_cmds), 0x200085, 0
    )
    img.write(IMAGE_BASE, mach_hdr + load_cmds)

    ctx = build_context_from_program(_FakeProgram(img), mirror=_FakeMemoryMirror(img))
    assert ctx is not None
    assert ctx.pointer_format_for(IMAGE_BASE + 0x8020) == DYLD_CHAINED_PTR_ARM64E_USERLAND24


def test_decode_chained_pointer_applies_image_base_slide_consistently() -> None:
    from ghidra_mcp.objc_chained import DYLD_CHAINED_PTR_ARM64E_USERLAND24

    # 1. 重基址 App：__TEXT vmaddr = 0x100000000，Ghidra 加载在 0x200000000 (slide = +0x100000000)
    text_vmaddr = 0x100000000
    loaded_base = 0x200000000
    slide = loaded_base - text_vmaddr
    ranges = ((loaded_base, loaded_base + 0x20000),)
    offset = 0x8420
    unslid_va = text_vmaddr + offset
    slid_va = loaded_base + offset

    # DYLD_CHAINED_PTR_64: target 是 unslid vmaddr，必须加 slide
    raw_ptr64 = _encode_ptr64(unslid_va, next_delta=5)
    assert (
        decode_chained_pointer(
            raw_ptr64,
            image_base=loaded_base,
            slide=slide,
            mapped_ranges=ranges,
            pointer_format=DYLD_CHAINED_PTR_64,
        )
        == slid_va
    )

    # DYLD_CHAINED_PTR_64_OFFSET: target 是 runtimeOffset，加 loaded_base
    raw_ptr64_off = _encode_ptr64_offset(unslid_va, image_base=text_vmaddr, next_delta=3)
    assert (
        decode_chained_pointer(
            raw_ptr64_off,
            image_base=loaded_base,
            slide=slide,
            mapped_ranges=ranges,
            pointer_format=DYLD_CHAINED_PTR_64_OFFSET,
        )
        == slid_va
    )

    # DYLD_CHAINED_PTR_ARM64E: unauth target 是 unslid vmaddr（加 slide），auth target32 是 offset（加 loaded_base）
    raw_arm64e_unauth = _encode_arm64e_unauth_rebase(unslid_va, next_delta=2)
    raw_arm64e_auth = _encode_arm64e_auth_rebase(unslid_va, image_base=text_vmaddr)
    assert (
        decode_chained_pointer(
            raw_arm64e_unauth,
            image_base=loaded_base,
            slide=slide,
            mapped_ranges=ranges,
            pointer_format=DYLD_CHAINED_PTR_ARM64E,
        )
        == slid_va
    )
    assert (
        decode_chained_pointer(
            raw_arm64e_auth,
            image_base=loaded_base,
            slide=slide,
            mapped_ranges=ranges,
            pointer_format=DYLD_CHAINED_PTR_ARM64E,
        )
        == slid_va
    )

    # DYLD_CHAINED_PTR_ARM64E_USERLAND / USERLAND24: unauth & auth 均为 runtimeOffset
    raw_userland_unauth = _encode_arm64e_unauth_rebase(offset, next_delta=2)
    for fmt in (DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_USERLAND24):
        assert (
            decode_chained_pointer(
                raw_userland_unauth,
                image_base=loaded_base,
                slide=slide,
                mapped_ranges=ranges,
                pointer_format=fmt,
            )
            == slid_va
        )
        assert (
            decode_chained_pointer(
                raw_arm64e_auth,
                image_base=loaded_base,
                slide=slide,
                mapped_ranges=ranges,
                pointer_format=fmt,
            )
            == slid_va
        )

    # 启发式模式 (pointer_format=None) 同样支持 slide
    assert (
        decode_chained_pointer(raw_ptr64, image_base=loaded_base, slide=slide, mapped_ranges=ranges)
        == slid_va
    )
    assert (
        decode_chained_pointer(
            raw_ptr64_off, image_base=loaded_base, slide=slide, mapped_ranges=ranges
        )
        == slid_va
    )

    # 2. Dylib 场景：__TEXT vmaddr = 0x0，Ghidra 加载在 0x180000000 (slide = +0x180000000)
    dylib_base = 0x180000000
    dylib_ranges = ((dylib_base, dylib_base + 0x20000),)
    raw_dylib_ptr64 = _encode_ptr64(offset, next_delta=1)
    assert (
        decode_chained_pointer(
            raw_dylib_ptr64,
            image_base=dylib_base,
            slide=dylib_base,
            mapped_ranges=dylib_ranges,
            pointer_format=DYLD_CHAINED_PTR_64,
        )
        == dylib_base + offset
    )


def test_objc_classes_handles_rebased_macho_slide_for_ptr64(monkeypatch) -> None:
    """Mach-O __TEXT vmaddr (0x100000000) 与 Ghidra image_base (0x200000000) 不同时，slide 正确解码 PTR_64。"""
    import ghidra_mcp.tools.binary as binary
    from ghidra_mcp.tools.binary import register_binary_tools

    text_vmaddr = 0x100000000
    loaded_base = 0x200000000
    slide = loaded_base - text_vmaddr

    img = FlatImage(base=loaded_base, size=0x20000)
    sel_va = img.write_cstr(loaded_base + 0x2000, "slidSelector:")
    types_va = img.write_cstr(loaded_base + 0x2040, "v24@0:8@16")
    imp_va = loaded_base + 0x1200

    # 经典 64 位方法表，所有指针以未滑动的 unslid vmaddr 编码为 DYLD_CHAINED_PTR_64
    list_va = loaded_base + 0x6000
    img.write(
        list_va,
        struct.pack("<II", 24, 1)
        + struct.pack(
            "<QQQ",
            _encode_ptr64(sel_va - slide, next_delta=1),
            _encode_ptr64(types_va - slide, next_delta=1),
            _encode_ptr64(imp_va - slide, next_delta=0),
        ),
    )
    ro_va = _write_class_ro(img, loaded_base + 0x7000, _encode_ptr64(list_va - slide, next_delta=2))
    classes = [_FakeObjcClass(_FakeClassData("SlidClass", class_ro_va=ro_va, ghidra_methods=None))]

    fixups_blob = _build_chained_fixups_blob(DYLD_CHAINED_PTR_64)

    class _SegCmd:
        def __init__(self, name: str, vmaddr: int, vmsize: int, prot: int) -> None:
            self._name, self._vmaddr, self._vmsize, self._prot = name, vmaddr, vmsize, prot

        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return self._name

        def getVMaddress(self) -> int:
            return self._vmaddr

        def getVMsize(self) -> int:
            return self._vmsize

        def getInitProtection(self) -> int:
            return self._prot

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(fixups_blob)

    @contextmanager
    def _open_header(_program: Any):
        yield type(
            "Hdr",
            (),
            {
                "getLoadCommands": lambda _s: [
                    _SegCmd("__TEXT", text_vmaddr, 0x4000, 5),
                    _SegCmd("__DATA", text_vmaddr + 0x4000, 0x1C000, 3),
                    _FixupCmd(),
                ]
            },
        )()

    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: fixups_blob[off : off + size]
    )
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _w, _p: _FakeMetadata(classes))

    registry = ToolRegistry()
    register_binary_tools(registry, _FakeWorkspace(_FakeProgram(img), mirror=_FakeMemoryMirror(img)))
    tools = {t.name: t for t in registry.enabled_tools()}

    result = tools["objc_classes"].handler("p1")
    assert len(result) == 1
    assert result[0]["method_list_status"] == "chained_fallback"
    assert result[0]["instance_methods"] == [
        {"selector": "slidSelector:", "implementation": hex(imp_va), "types": "v24@0:8@16"}
    ]


def test_objc_xrefs_recovers_chained_implementations_and_selrefs(monkeypatch) -> None:
    """objc_xrefs 在 iOS 15+ chained-fixup 二进制中通过 objc_chained 回退恢复实现与 selref 槽位。"""
    import ghidra_mcp.tools.binary as binary
    import ghidra_mcp.tools.objc as objc

    img = FlatImage(base=IMAGE_BASE, size=0x20000)
    sel_va = img.write_cstr(IMAGE_BASE + 0x2000, "unlockVault:")
    types_va = img.write_cstr(IMAGE_BASE + 0x2040, "v24@0:8@16")
    inst_imp = IMAGE_BASE + 0x1100
    cls_imp = IMAGE_BASE + 0x1180

    # __objc_selrefs 槽位存放带高位 next_delta 的 chained-fixup 指针
    selref_va = img.write_u64(IMAGE_BASE + 0x3000, _encode_ptr64_offset(sel_va, next_delta=3))

    # 实例方法与类方法均使用相对方法列表
    inst_list_va = IMAGE_BASE + 0x6000
    e0 = inst_list_va + 8
    img.write(
        inst_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", sel_va - e0, types_va - (e0 + 4), inst_imp - (e0 + 8)),
    )
    cls_list_va = IMAGE_BASE + 0x6100
    ce0 = cls_list_va + 8
    img.write(
        cls_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | 12, 1)
        + struct.pack("<iii", selref_va - ce0, types_va - (ce0 + 4), cls_imp - (ce0 + 8)),
    )
    ro_va = _write_class_ro(img, IMAGE_BASE + 0x7000, _encode_ptr64_offset(inst_list_va))
    meta_va = _write_class_ro(img, IMAGE_BASE + 0x7100, _encode_ptr64_offset(cls_list_va))

    classes = [
        _FakeObjcClass(
            _FakeClassData("ChainedVault", class_ro_va=ro_va, ghidra_methods=None),
            _FakeClassData("ChainedVault", class_ro_va=meta_va, ghidra_methods=None),
        )
    ]

    class _XrefAddr(_FakeAddr):
        def __str__(self) -> str:
            return f"{self._offset:016x}"

        def add(self, delta: int) -> _XrefAddr:
            return _XrefAddr(self._offset + delta)

        def getNewAddress(self, offset: int) -> _XrefAddr:
            return _XrefAddr(offset)

    class _NamedBlock(_FakeBlock):
        def __init__(self, name: str, start: int, size: int, *, execute: bool = False) -> None:
            super().__init__(start, size, initialized=True)
            self._name = name
            self._execute = execute

        def getName(self) -> str:
            return self._name

        def getStart(self) -> _XrefAddr:
            return _XrefAddr(self._start)

        def isExecute(self) -> bool:
            return self._execute

    text_blk = _NamedBlock("__text", IMAGE_BASE, 0x2000, execute=True)
    selref_blk = _NamedBlock("__objc_selrefs", IMAGE_BASE + 0x3000, 0x100, execute=False)

    class _XrefMemory(_FakeMemory):
        def getBlocks(self) -> list[_FakeBlock]:
            return [text_blk, selref_blk, _NamedBlock("__DATA", img.base + 0x4000, 0x1C000)]

        def getBlock(self, addr: _FakeAddr) -> _FakeBlock | None:
            off = addr.getOffset()
            if IMAGE_BASE <= off < IMAGE_BASE + 0x2000:
                return text_blk
            if IMAGE_BASE + 0x3000 <= off < IMAGE_BASE + 0x3100:
                return selref_blk
            return None

    caller_va = IMAGE_BASE + 0x1400

    class _XrefProgram(_FakeProgram):
        def __init__(self) -> None:
            super().__init__(img)
            self._memory = _XrefMemory(img)

        def getDefaultPointerSize(self) -> int:
            return 8

        def getReferenceManager(self) -> Any:
            return type(
                "RefMgr",
                (),
                {
                    "getReferencesTo": lambda _s, addr: (
                        [type("Ref", (), {"getFromAddress": lambda _r: _XrefAddr(caller_va)})()]
                        if addr.getOffset() == selref_va
                        else []
                    )
                },
            )()

        def getFunctionManager(self) -> Any:
            return type(
                "FnMgr",
                (),
                {
                    "getFunctionContaining": lambda _s, addr: (
                        type(
                            "Fn",
                            (),
                            {
                                "getName": lambda _f: "triggerUnlock",
                                "getEntryPoint": lambda _f: _XrefAddr(IMAGE_BASE + 0x13E0),
                            },
                        )()
                        if addr.getOffset() == caller_va
                        else None
                    )
                },
            )()

    fixups_blob = _build_chained_fixups_blob(DYLD_CHAINED_PTR_64_OFFSET)

    class _SegCmd:
        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return "__TEXT"

        def getVMaddress(self) -> int:
            return IMAGE_BASE

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(fixups_blob)

    @contextmanager
    def _open_header(_program: Any):
        yield type("Hdr", (), {"getLoadCommands": lambda _s: [_SegCmd(), _FixupCmd()]})()

    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: fixups_blob[off : off + size]
    )
    monkeypatch.setattr(objc, "_load_objc_metadata", lambda _w, _p: _FakeMetadata(classes))
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, _s, mirror=None: [_XrefAddr(sel_va)])
    # _selref_slots 模拟精确字节匹配失败（因为槽位带高位 chained 标签），触发 _chained_selref_slots 回退
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _s, mirror=None: [])

    program = _XrefProgram()
    mirror = _FakeMemoryMirror(img)
    registry = ToolRegistry()
    objc.register_objc_tools(registry, _FakeWorkspace(program, mirror=mirror))
    tool = {t.name: t for t in registry.enabled_tools()}["objc_xrefs"]

    res = tool.handler("p1", "unlockVault:")
    assert res["selector_known"] is True
    assert res["selrefs"] == [f"{selref_va:016x}"]
    assert res["call_sites"] == [
        {
            "address": f"{caller_va:016x}",
            "via": "selref",
            "function": "triggerUnlock",
            "function_entry": f"{IMAGE_BASE + 0x13E0:016x}",
        }
    ]
    assert res["implementations"] == [
        {"class": "ChainedVault", "kind": "instance", "address": hex(inst_imp)},
        {"class": "ChainedVault", "kind": "class", "address": hex(cls_imp)},
    ]


def test_objc_export_recovers_chained_relative_methods(monkeypatch) -> None:
    """objc_export (export_objc_header) 通过 objc_chained 回退导出相对方法列表，并兼容普通类。"""
    import ghidra_mcp.tools.binary as binary
    import ghidra_mcp.tools.objc_export as objc_export

    img = FlatImage(base=IMAGE_BASE, size=0x20000)
    inst_sel = img.write_cstr(IMAGE_BASE + 0x2000, "signPayload:")
    inst_types = img.write_cstr(IMAGE_BASE + 0x2040, "B24@0:8@16")
    inst_imp = IMAGE_BASE + 0x1100
    inst_list_va = IMAGE_BASE + 0x6000
    e0 = inst_list_va + 8
    img.write(
        inst_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", inst_sel - e0, inst_types - (e0 + 4), inst_imp - (e0 + 8)),
    )

    cls_sel = img.write_cstr(IMAGE_BASE + 0x2080, "defaultSigner")
    cls_types = img.write_cstr(IMAGE_BASE + 0x20C0, "@16@0:8")
    cls_imp = IMAGE_BASE + 0x1180
    cls_list_va = IMAGE_BASE + 0x6100
    ce0 = cls_list_va + 8
    img.write(
        cls_list_va,
        struct.pack("<II", METHOD_LIST_IS_SMALL_FLAG | METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, 1)
        + struct.pack("<iii", cls_sel - ce0, cls_types - (ce0 + 4), cls_imp - (ce0 + 8)),
    )

    ro_chained = _write_class_ro(img, IMAGE_BASE + 0x7000, _encode_ptr64_offset(inst_list_va))
    meta_chained = _write_class_ro(img, IMAGE_BASE + 0x7100, _encode_ptr64_offset(cls_list_va))
    ro_normal = _write_class_ro(img, IMAGE_BASE + 0x7200, 0)

    class _ExportClassData(_FakeClassData):
        def getInstanceVariables(self) -> None:
            return None

        def getBaseProperties(self) -> None:
            return None

    classes = [
        _FakeObjcClass(
            _ExportClassData("ChainedSigner", class_ro_va=ro_chained, ghidra_methods=None),
            _ExportClassData("ChainedSigner", class_ro_va=meta_chained, ghidra_methods=None),
        ),
        _FakeObjcClass(
            _ExportClassData(
                "ClassicHelper",
                class_ro_va=ro_normal,
                ghidra_methods=[_FakeMethod("ping", IMAGE_BASE + 0x1500, "v16@0:8")],
            )
        ),
    ]

    fixups_blob = _build_chained_fixups_blob(DYLD_CHAINED_PTR_64_OFFSET)

    class _SegCmd:
        def getCommandType(self) -> int:
            return LC_SEGMENT_64

        def getSegmentName(self) -> str:
            return "__TEXT"

        def getVMaddress(self) -> int:
            return IMAGE_BASE

    class _FixupCmd:
        def getCommandType(self) -> int:
            return LC_DYLD_CHAINED_FIXUPS - (1 << 32)

        def getLinkerDataOffset(self) -> int:
            return 0

        def getLinkerDataSize(self) -> int:
            return len(fixups_blob)

    @contextmanager
    def _open_header(_program: Any):
        yield type("Hdr", (), {"getLoadCommands": lambda _s: [_SegCmd(), _FixupCmd()]})()

    class _ExportProgram(_FakeProgram):
        def getName(self) -> str:
            return "SignerApp"

    monkeypatch.setattr(binary, "_open_macho_header", _open_header)
    monkeypatch.setattr(
        binary, "_read_file_bytes", lambda _p, off, size: fixups_blob[off : off + size]
    )
    monkeypatch.setattr(objc_export, "_load_objc_metadata", lambda _w, _p: _FakeMetadata(classes))

    workspace = _FakeWorkspace(_ExportProgram(img), mirror=_FakeMemoryMirror(img))
    text, stats = objc_export.export_objc_header(workspace, "p1", None)

    assert stats["classes"] == 2
    assert stats["methods"] == 3
    assert "@interface ChainedSigner" in text
    assert "signPayload:" in text
    assert "defaultSigner" in text
    assert "@interface ClassicHelper" in text
    assert "ping" in text
