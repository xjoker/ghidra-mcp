"""Opt-70 unit tests for P0-3 (objc_classes mmap + single-flight, objc_xrefs ARM64 mirror/stub/IMP)
and Astra P1-2 (inspect_call_sites function boundary scoping & independent truncation flags).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import memory_cache, objc_chained
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import binary, inspection, objc
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Helpers for building synthetic ARM64 instructions & Mach-O ObjC2 mirrors
# ---------------------------------------------------------------------------


def _encode_arm64_adrp(pc: int, target_va: int, rd: int) -> int:
    page_delta = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= page_delta < (1 << 20)
    imm = page_delta & ((1 << 21) - 1)
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_arm64_ldr_uimm64(rn: int, rt: int, byte_offset: int) -> int:
    assert byte_offset % 8 == 0 and 0 <= byte_offset < (4096 * 8)
    imm12 = (byte_offset // 8) & 0xFFF
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _encode_arm64_bl(pc: int, target_va: int) -> int:
    delta = target_va - pc
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    imm26 = (delta >> 2) & 0x03FFFFFF
    return 0x94000000 | imm26


def _encode_arm64_br(rn: int) -> int:
    return 0xD61F0000 | ((rn & 0x1F) << 5)


def _encode_ptr64_offset(target_va: int, image_base: int, *, next_stride: int = 1) -> int:
    return (next_stride << 51) | ((target_va - image_base) & 0xFFFFFFFFF)


def _build_chained_fixups_blob(pointer_format: int) -> bytes:
    header = struct.pack("<IIIIIII", 0, 28, 0, 0, 0, 0, 0)
    seg_starts = struct.pack("<II", 1, 8)
    seg_info = struct.pack("<IHHQIH", 22, 0x4000, pointer_format, 0, 0, 1)
    return header + seg_starts + seg_info


@dataclass(frozen=True)
class _FakeAddr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self.offset + int(delta))

    def subtract(self, other: _FakeAddr) -> int:
        return self.offset - other.offset

    def getNewAddress(self, offset: int) -> _FakeAddr:
        return _FakeAddr(int(offset))

    def equals(self, other: _FakeAddr) -> bool:
        return isinstance(other, _FakeAddr) and self.offset == other.offset

    def __str__(self) -> str:
        return f"{self.offset:016x}"


class _FakeBlock:
    def __init__(self, name: str, start: int, size: int, *, execute: bool = False) -> None:
        self._name = name
        self._start = start
        self._size = size
        self._execute = execute

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self._start)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self._start + self._size - 1)

    def getSize(self) -> int:
        return self._size

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return True

    def isOverlay(self) -> bool:
        return False


class _FlatImage:
    def __init__(self, base: int, size: int) -> None:
        self.base = base
        self.buf = bytearray(size)

    def write(self, va: int, data: bytes) -> int:
        off = va - self.base
        assert 0 <= off and off + len(data) <= len(self.buf)
        self.buf[off : off + len(data)] = data
        return va

    def write_u32(self, va: int, val: int) -> int:
        return self.write(va, struct.pack("<I", val & 0xFFFFFFFF))

    def write_u64(self, va: int, val: int) -> int:
        return self.write(va, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    def write_cstr(self, va: int, text: str) -> int:
        return self.write(va, text.encode("utf-8") + b"\x00")


def _materialize_mirror(
    tmp_path: Path, name: str, img: _FlatImage, blocks: list[_FakeBlock]
) -> memory_cache.MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    raw = bytearray()
    metas: list[memory_cache.MappedBlockMeta] = []
    for blk in blocks:
        file_off = len(raw)
        start_va = blk.getStart().getOffset()
        chunk = bytes(img.buf[start_va - img.base : start_va - img.base + blk.getSize()])
        raw.extend(chunk)
        metas.append(memory_cache.MappedBlockMeta(f"{start_va:016x}", blk.getSize(), file_off))
    bin_path.write_bytes(bytes(raw))
    return memory_cache.MemoryMirror(
        bin_path, memory_cache._meta_path_for(bin_path), tuple(metas), len(raw)
    )


# ---------------------------------------------------------------------------
# 1. P0-3: Pure-Python mmap ObjC2 metadata parser + objc_classes fast path
# ---------------------------------------------------------------------------


def test_p0_3_objc_classes_pure_python_mmap_classic_relative_and_chained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify fast mmap ObjC2 parsing of classes (classic + relative + chained + Swift bit),
    categories, protocols, and caching via workspace.cached_artifact without invoking Java Objc2TypeMetadata.
    """
    base = 0x100000000
    img = _FlatImage(base, 0x20000)

    # Layout blocks:
    #   __text           0x100001000..0x100002000 (exec)
    #   __objc_methname  0x100004000..0x100005000
    #   __objc_selrefs   0x100005000..0x100006000
    #   __objc_classlist 0x100006000..0x100006010 (2 classes)
    #   __objc_catlist   0x100006100..0x100006108 (1 category)
    #   __objc_protolist 0x100006200..0x100006208 (1 protocol)
    #   __objc_data      0x100008000..0x100010000 (structs, ro, method lists, cstrings)
    #   __LINKEDIT       0x100010000..0x100011000 (chained fixups blob)

    # Mach-O header + LC_SEGMENT_64 + LC_DYLD_CHAINED_FIXUPS at image base
    fixups_blob = _build_chained_fixups_blob(objc_chained.DYLD_CHAINED_PTR_64_OFFSET)
    img.write(base + 0x10000, fixups_blob)

    seg_text = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__TEXT", base, 0x6000, 0, 0x6000, 5, 5, 0, 0
    )
    seg_data = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__DATA", base + 0x6000, 0xA000, 0x6000, 0xA000, 3, 3, 0, 0
    )
    seg_link = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT", base + 0x10000, 0x1000, 0x10000, 0x1000, 1, 1, 0, 0
    )
    lc_fix = struct.pack("<IIII", 0x80000034, 16, 0x10000, len(fixups_blob))
    cmds = seg_text + seg_data + seg_link + lc_fix
    hdr = struct.pack("<IiiIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(cmds), 0)
    img.write(base, hdr + cmds)

    # Strings
    sel_sign = img.write_cstr(base + 0x4000, "signToken:")
    sel_shared = img.write_cstr(base + 0x4020, "sharedVault")
    sel_legacy = img.write_cstr(base + 0x4040, "legacyRun")
    sel_cat = img.write_cstr(base + 0x4060, "extraCheck:")
    sel_proto = img.write_cstr(base + 0x4080, "verify:")
    sel_proto_opt = img.write_cstr(base + 0x40A0, "optionalHook")
    types_str = img.write_cstr(base + 0x8000, "v24@0:8@16")
    cls_vault_name = img.write_cstr(base + 0x8020, "SecureVault")
    cls_sub_name = img.write_cstr(base + 0x8040, "SwiftSubVault")
    cat_name = img.write_cstr(base + 0x8060, "Hardening")
    proto_name = img.write_cstr(base + 0x8080, "VaultProtocol")

    # Selref slot for relative indirect selector test
    selref_sign = base + 0x5000
    img.write_u64(selref_sign, _encode_ptr64_offset(sel_sign, base))

    # IMPs in __text
    imp_sign = base + 0x1040
    imp_shared = base + 0x1080
    imp_legacy = base + 0x10C0
    imp_cat = base + 0x1100

    # Protocol struct at 0x100008100
    proto_inst_ml = base + 0x8200
    img.write(
        proto_inst_ml,
        struct.pack("<II", 24, 1)
        + struct.pack("<QQQ", _encode_ptr64_offset(sel_proto, base), _encode_ptr64_offset(types_str, base), 0),
    )
    proto_opt_ml = base + 0x8240
    img.write(
        proto_opt_ml,
        struct.pack("<II", 24, 1)
        + struct.pack("<QQQ", _encode_ptr64_offset(sel_proto_opt, base), _encode_ptr64_offset(types_str, base), 0),
    )
    proto_va = base + 0x8100
    img.write(
        proto_va,
        struct.pack(
            "<QQQQQQQ",
            0,
            _encode_ptr64_offset(proto_name, base),
            0,
            _encode_ptr64_offset(proto_inst_ml, base),
            0,
            _encode_ptr64_offset(proto_opt_ml, base),
            0,
        ),
    )
    # protocol_list_t at 0x100008180
    proto_list_va = base + 0x8180
    img.write(proto_list_va, struct.pack("<QQ", 1, _encode_ptr64_offset(proto_va, base)))

    # Class 1: SecureVault (ARM64 12-byte relative method list with indirect selref + metaclass direct relative)
    vault_inst_ml = base + 0x8300
    e0 = vault_inst_ml + 8
    img.write(
        vault_inst_ml,
        struct.pack("<II", objc_chained.METHOD_LIST_IS_SMALL_FLAG | 12, 1)
        + struct.pack("<iii", selref_sign - e0, types_str - (e0 + 4), imp_sign - (e0 + 8)),
    )
    vault_cls_ml = base + 0x8340
    ce0 = vault_cls_ml + 8
    img.write(
        vault_cls_ml,
        struct.pack(
            "<II",
            objc_chained.METHOD_LIST_IS_SMALL_FLAG | objc_chained.METHOD_LIST_DIRECT_SELECTOR_FLAG | 12,
            1,
        )
        + struct.pack("<iii", sel_shared - ce0, types_str - (ce0 + 4), imp_shared - (ce0 + 8)),
    )
    vault_ro = base + 0x8400
    img.write(
        vault_ro,
        struct.pack(
            "<IIIIQQQQ",
            0, 8, 16, 0, 0,
            _encode_ptr64_offset(cls_vault_name, base),
            _encode_ptr64_offset(vault_inst_ml, base),
            _encode_ptr64_offset(proto_list_va, base),
        ),
    )
    vault_meta_ro = base + 0x8480
    img.write(
        vault_meta_ro,
        struct.pack(
            "<IIIIQQQQ",
            1, 40, 40, 0, 0,
            _encode_ptr64_offset(cls_vault_name, base),
            _encode_ptr64_offset(vault_cls_ml, base),
            0,
        ),
    )
    vault_meta = base + 0x8500
    img.write(vault_meta, struct.pack("<QQQQQ", 0, 0, 0, 0, _encode_ptr64_offset(vault_meta_ro, base)))
    vault_cls = base + 0x8540
    # superclass slot at vault_cls + 8 is external (resolved via SymbolTable -> _OBJC_CLASS_$_NSObject)
    img.write(vault_cls, struct.pack("<QQQQQ", _encode_ptr64_offset(vault_meta, base), 0, 0, 0, _encode_ptr64_offset(vault_ro, base)))

    # Class 2: SwiftSubVault (classic 24-byte method list, Swift bit 0x2 set in data pointer, superclass = SecureVault)
    sub_inst_ml = base + 0x8600
    img.write(
        sub_inst_ml,
        struct.pack("<II", 24, 1)
        + struct.pack(
            "<QQQ",
            _encode_ptr64_offset(sel_legacy, base),
            _encode_ptr64_offset(types_str, base),
            _encode_ptr64_offset(imp_legacy, base),
        ),
    )
    sub_ro = base + 0x8680
    img.write(
        sub_ro,
        struct.pack(
            "<IIIIQQQQ",
            0, 8, 24, 0, 0,
            _encode_ptr64_offset(cls_sub_name, base),
            sub_inst_ml,  # direct unchained VA
            0,
        ),
    )
    sub_cls = base + 0x8700
    img.write(
        sub_cls,
        struct.pack(
            "<QQQQQ",
            0,
            _encode_ptr64_offset(vault_cls, base),
            0,
            0,
            _encode_ptr64_offset(sub_ro, base) | 0x2,  # Swift stable flag bit!
        ),
    )

    # Category: SecureVault(Hardening)
    cat_ml = base + 0x8800
    cat_e0 = cat_ml + 8
    img.write(
        cat_ml,
        struct.pack(
            "<II",
            objc_chained.METHOD_LIST_IS_SMALL_FLAG | objc_chained.METHOD_LIST_DIRECT_SELECTOR_FLAG | 12,
            1,
        )
        + struct.pack("<iii", sel_cat - cat_e0, types_str - (cat_e0 + 4), imp_cat - (cat_e0 + 8)),
    )
    cat_va = base + 0x8840
    img.write(
        cat_va,
        struct.pack(
            "<QQQQQ",
            _encode_ptr64_offset(cat_name, base),
            _encode_ptr64_offset(vault_cls, base),
            _encode_ptr64_offset(cat_ml, base),
            0,
            _encode_ptr64_offset(proto_list_va, base),
        ),
    )

    # Section pointer lists
    img.write(base + 0x6000, struct.pack("<QQ", _encode_ptr64_offset(vault_cls, base), _encode_ptr64_offset(sub_cls, base)))
    img.write(base + 0x6100, struct.pack("<Q", _encode_ptr64_offset(cat_va, base)))
    img.write(base + 0x6200, struct.pack("<Q", _encode_ptr64_offset(proto_va, base)))

    blocks = [
        _FakeBlock("__header", base, 0x1000, execute=False),
        _FakeBlock("__text", base + 0x1000, 0x1000, execute=True),
        _FakeBlock("__objc_methname", base + 0x4000, 0x1000, execute=False),
        _FakeBlock("__objc_selrefs", base + 0x5000, 0x1000, execute=False),
        _FakeBlock("__objc_classlist", base + 0x6000, 16, execute=False),
        _FakeBlock("__objc_catlist", base + 0x6100, 8, execute=False),
        _FakeBlock("__objc_protolist", base + 0x6200, 8, execute=False),
        _FakeBlock("__objc_data", base + 0x8000, 0x2000, execute=False),
        _FakeBlock("__LINKEDIT", base + 0x10000, 0x1000, execute=False),
    ]
    mirror = _materialize_mirror(tmp_path, "objc_mmap", img, blocks)

    class _FakeSym:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

    class _FakeProgram:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getDefaultPointerSize(self) -> int:
            return 8

        def getImageBase(self) -> _FakeAddr:
            return _FakeAddr(base)

        def getMemory(self) -> Any:
            return SimpleNamespace(
                getBlocks=lambda: blocks,
                getBlock=lambda a: next((b for b in blocks if b.getStart().getOffset() <= a.getOffset() < b.getStart().getOffset() + b.getSize()), None),
                isBigEndian=lambda: False,
            )

        def getSymbolTable(self) -> Any:
            syms = {vault_cls + 8: _FakeSym("_OBJC_CLASS_$_NSObject")}
            return SimpleNamespace(getPrimarySymbol=lambda a: syms.get(a.getOffset()))

        def getReferenceManager(self) -> Any:
            return SimpleNamespace(getReferencesFrom=lambda _a: [])

        def getAddressFactory(self) -> Any:
            return SimpleNamespace(getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _FakeAddr(int(off))))

    program = _FakeProgram()
    artifact_cache: dict[tuple[str, str], Any] = {}
    build_counts = {"cache_builds": 0}

    class _FakeWorkspace:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: program, toAddr=lambda off: _FakeAddr(int(off, 16) if isinstance(off, str) else int(off)))

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
            return mirror

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in artifact_cache:
                build_counts["cache_builds"] += 1
                artifact_cache[(pid, key)] = loader()
            return artifact_cache[(pid, key)]

    # Fail hard if Java Objc2TypeMetadata fallback is touched!
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not fall back to Java Objc2TypeMetadata")))

    try:
        reg = ToolRegistry()
        binary.register_binary_tools(reg, _FakeWorkspace())  # type: ignore[arg-type]
        objc_classes = {t.name: t.handler for t in reg.enabled_tools()}["objc_classes"]

        classes = objc_classes("p1")
        assert [c["name"] for c in classes] == ["SecureVault", "SwiftSubVault"]
        assert classes[0]["superclass"] == "NSObject"
        assert classes[0]["protocols"] == ["VaultProtocol"]
        assert classes[0]["instance_methods"] == [{"selector": "signToken:", "implementation": hex(imp_sign), "types": "v24@0:8@16"}]
        assert classes[0]["class_methods"] == [{"selector": "sharedVault", "implementation": hex(imp_shared), "types": "v24@0:8@16"}]
        assert classes[0]["method_list_status"] == "chained_fallback"

        assert classes[1]["superclass"] == "SecureVault"
        assert classes[1]["instance_methods"] == [{"selector": "legacyRun", "implementation": hex(imp_legacy), "types": "v24@0:8@16"}]
        assert "method_list_status" not in classes[1]  # direct unchained pointer -> status "ok"

        # Categories & Protocols served from the exact same cached mmap artifact!
        cats = objc_classes("p1", kind="categories")
        assert len(cats) == 1
        assert cats[0]["name"] == "Hardening"
        assert cats[0]["class"] == "SecureVault"
        assert cats[0]["protocols"] == ["VaultProtocol"]
        assert cats[0]["instance_methods"] == [{"selector": "extraCheck:", "implementation": hex(imp_cat), "types": "v24@0:8@16"}]

        protos = objc_classes("p1", kind="protocols")
        assert len(protos) == 1
        assert protos[0]["name"] == "VaultProtocol"
        assert protos[0]["instance_methods"][0]["selector"] == "verify:"
        assert protos[0]["optional_instance_methods"][0]["selector"] == "optionalHook"

        # Filtered query hits the same single cached artifact
        filtered = objc_classes("p1", contains="swift", include_methods=False)
        assert filtered == [{"name": "SwiftSubVault", "superclass": "SecureVault", "protocols": []}]
        assert build_counts["cache_builds"] == 1
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 2. P0-3: Single-flight non-cancelling background Objc2TypeMetadata fallback
# ---------------------------------------------------------------------------


def test_p0_3_single_flight_background_objc_metadata_survives_foreground_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When falling back to Java Objc2TypeMetadata, a short foreground wait returns
    background_build_in_progress=True WITHOUT cancelling the JVM build; concurrent & retry
    calls share the single-flight future and hit the warm cache cleanly.
    """
    build_started = threading.Event()
    allow_finish = threading.Event()
    build_invocations = {"count": 0}
    seen_monitor_timeouts: list[int | None] = []

    class _FakeMonitor:
        def __init__(self) -> None:
            self.cancelled = False

        def isCancelled(self) -> bool:
            return self.cancelled

    class _FakeRuntime:
        class pyghidra:
            @staticmethod
            def task_monitor(timeout: int | None = None) -> _FakeMonitor:
                seen_monitor_timeouts.append(timeout)
                return _FakeMonitor()

    class _FakeEntry:
        def getData(self) -> Any:
            return SimpleNamespace(getName=lambda: "WarmCachedClass", getBaseProtocols=lambda: None, getBaseMethods=lambda: None)

        def getISA(self) -> None:
            return None

        def getSuperClass(self) -> None:
            return None

    class _FakeMeta:
        def getClasses(self) -> list[_FakeEntry]:
            return [_FakeEntry()]

        def close(self) -> None:
            return None

    class _SlowObjc2:
        def __init__(self, _target: Any, _monitor: Any, _log: Any) -> None:
            build_invocations["count"] += 1
            build_started.set()
            assert allow_finish.wait(timeout=5.0)

        def getClasses(self) -> list[_FakeEntry]:
            return [_FakeEntry()]

        def close(self) -> None:
            return None

    prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")

    class _WS:
        runtime = _FakeRuntime()

        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._objc_metadata_cache: dict[str, Any] = {}

        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: prog)

        def cached_objc_metadata(self, _p: Any, loader: Any) -> Any:
            with self._lock:
                if "p1" in self._objc_metadata_cache:
                    return self._objc_metadata_cache["p1"]
            built = loader(_p)
            with self._lock:
                self._objc_metadata_cache["p1"] = built
            return built

    monkeypatch.setitem(sys.modules, "ghidra", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format.objc", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "ghidra.app.util.bin.format.objc.objc2", SimpleNamespace(Objc2TypeMetadata=_SlowObjc2)
    )
    monkeypatch.setitem(sys.modules, "ghidra.app.util.importer", SimpleNamespace(MessageLog=lambda: object()))

    ws = _WS()
    reg = ToolRegistry()
    binary.register_binary_tools(reg, ws)  # type: ignore[arg-type]
    objc_classes = {t.name: t.handler for t in reg.all_tools()}["objc_classes"]

    # Foreground call 1 times out at 0.08s while background build is still in flight
    res1 = objc_classes("p1", include_methods=False, timeout_seconds=0.08)
    assert build_started.wait(timeout=2.0)
    assert isinstance(res1, dict)
    assert res1["timed_out"] is True
    assert res1["metadata_init_timed_out"] is True
    assert res1["background_build_in_progress"] is True
    assert seen_monitor_timeouts == [binary._OBJC_BACKGROUND_BUILD_TIMEOUT_SECONDS]

    # Foreground call 2 while still building attaches to the SAME single-flight future
    res2 = objc_classes("p1", include_methods=False, timeout_seconds=0.06)
    assert isinstance(res2, dict) and res2["background_build_in_progress"] is True
    assert build_invocations["count"] == 1

    # Let the background build finish, then call 3 hits the warm cache cleanly!
    allow_finish.set()
    deadline = time.monotonic() + 2.0
    while "p1" not in ws._objc_metadata_cache and time.monotonic() < deadline:
        time.sleep(0.01)

    res3 = objc_classes("p1", include_methods=False, timeout_seconds=1.0)
    assert isinstance(res3, list)
    assert [c["name"] for c in res3] == ["WarmCachedClass"]
    assert build_invocations["count"] == 1


# ---------------------------------------------------------------------------
# 3. P0-3: objc_xrefs ARM64 mirror scan, __objc_stubs second-hop, IMP bridge
# ---------------------------------------------------------------------------


def test_p0_3_objc_xrefs_arm64_mirror_scan_second_hop_stub_and_imp_bridge(
    tmp_path: Path,
) -> None:
    """Verify objc_xrefs:
    1) Finds direct ADRP+LDR in __text via scan_mirror_arm64_exec_refs_bounded when RefMgr has 0 refs.
    2) Finds ADRP+LDR inside __objc_stubs -> aligns stub entry -> runs second-hop BL scan in __text
       and annotates caller with dispatch='objc_stub' and stub_address.
    3) Auto-resolves hex IMP address (both via mmap ObjC index and -[Class sel] symbol) -> selector xrefs
       with resolved_from_imp.
    """
    base = 0x100000000
    img = _FlatImage(base, 0x10000)

    # Blocks:
    #   __text           0x100001000..0x100002000 (exec)
    #   __objc_stubs     0x100003000..0x100003100 (exec)
    #   __objc_methname  0x100004000..0x100004100 (data)
    #   __objc_selrefs   0x100005000..0x100005100 (data)
    #   __objc_classlist 0x100006000..0x100006008 (data)
    #   __objc_data      0x100008000..0x100009000 (data)
    sel_va = img.write_cstr(base + 0x4000, "generateToken:")
    sel_sym_va = img.write_cstr(base + 0x4040, "handleEvent:")
    types_va = img.write_cstr(base + 0x8000, "@16@0:8")
    cls_name_va = img.write_cstr(base + 0x8020, "TokenService")

    selref_va = base + 0x5000
    img.write_u64(selref_va, sel_va)
    selref_sym_va = base + 0x5008
    img.write_u64(selref_sym_va, sel_sym_va)

    # 1) Direct ADRP + LDR in __text at 0x100001010..0x100001014 loading selref_va
    direct_adrp_pc = base + 0x1010
    direct_ldr_pc = base + 0x1014
    img.write_u32(direct_adrp_pc, _encode_arm64_adrp(direct_adrp_pc, selref_va, rd=1))
    img.write_u32(direct_ldr_pc, _encode_arm64_ldr_uimm64(rn=1, rt=1, byte_offset=selref_va & 0xFFF))

    # 2) __objc_stubs entry at 0x100003020 (32-byte aligned inside __objc_stubs):
    #    0x100003020: ADRP x1, selref_page
    #    0x100003024: LDR  x1, [x1, #selref_off]
    #    0x100003028: BR   x17
    stub_entry = base + 0x3020
    img.write_u32(stub_entry, _encode_arm64_adrp(stub_entry, selref_va, rd=1))
    img.write_u32(stub_entry + 4, _encode_arm64_ldr_uimm64(rn=1, rt=1, byte_offset=selref_va & 0xFFF))
    img.write_u32(stub_entry + 8, _encode_arm64_br(17))

    # Caller in __text at 0x100001204 doing BL stub_entry
    stub_caller_pc = base + 0x1204
    img.write_u32(stub_caller_pc, _encode_arm64_bl(stub_caller_pc, stub_entry))

    # Direct ADRP + LDR for handleEvent: at 0x100001300..0x100001304
    img.write_u32(base + 0x1300, _encode_arm64_adrp(base + 0x1300, selref_sym_va, rd=1))
    img.write_u32(base + 0x1304, _encode_arm64_ldr_uimm64(rn=1, rt=1, byte_offset=selref_sym_va & 0xFFF))

    # Class TokenService implementing generateToken: at IMP 0x100001500
    imp_gen = base + 0x1500
    imp_sym_only = base + 0x1600
    ml_va = base + 0x8100
    img.write(ml_va, struct.pack("<II", 24, 1) + struct.pack("<QQQ", sel_va, types_va, imp_gen))
    ro_va = base + 0x8200
    img.write(ro_va, struct.pack("<IIIIQQQQ", 0, 8, 16, 0, 0, cls_name_va, ml_va, 0))
    cls_va = base + 0x8300
    img.write(cls_va, struct.pack("<QQQQQ", 0, 0, 0, 0, ro_va))
    img.write_u64(base + 0x6000, cls_va)

    blocks = [
        _FakeBlock("__text", base + 0x1000, 0x1000, execute=True),
        _FakeBlock("__objc_stubs", base + 0x3000, 0x100, execute=True),
        _FakeBlock("__objc_methname", base + 0x4000, 0x100, execute=False),
        _FakeBlock("__objc_selrefs", base + 0x5000, 0x100, execute=False),
        _FakeBlock("__objc_classlist", base + 0x6000, 8, execute=False),
        _FakeBlock("__objc_data", base + 0x8000, 0x1000, execute=False),
    ]
    mirror = _materialize_mirror(tmp_path, "objc_xrefs_arm64", img, blocks)

    class _Fn:
        def __init__(self, name: str, start: int, end: int) -> None:
            self._name, self._start, self._end = name, start, end

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> _FakeAddr:
            return _FakeAddr(self._start)

        def contains(self, off: int) -> bool:
            return self._start <= off <= self._end

    funcs = [
        _Fn("direct_caller", base + 0x1000, base + 0x1040),
        _Fn("stub_caller", base + 0x1200, base + 0x1240),
        _Fn("event_caller", base + 0x1300, base + 0x1340),
        _Fn("-[EventHandler handleEvent:]", imp_sym_only, imp_sym_only + 0x40),
    ]

    class _Program:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:AppleSilicon"

        def getDefaultPointerSize(self) -> int:
            return 8

        def getImageBase(self) -> _FakeAddr:
            return _FakeAddr(base)

        def getMemory(self) -> Any:
            return SimpleNamespace(
                getBlocks=lambda: blocks,
                getBlock=lambda a: next((b for b in blocks if b.getStart().getOffset() <= a.getOffset() < b.getStart().getOffset() + b.getSize()), None),
                isBigEndian=lambda: False,
            )

        def getReferenceManager(self) -> Any:
            # Ghidra ReferenceManager has ZERO references! Everything must come from ARM64 mirror scan.
            return SimpleNamespace(getReferencesTo=lambda _a: [], getReferencesFrom=lambda _a: [])

        def getFunctionManager(self) -> Any:
            return SimpleNamespace(
                getFunctionContaining=lambda a: next((f for f in funcs if f.contains(a.getOffset())), None),
            )

        def getSymbolTable(self) -> Any:
            return SimpleNamespace(getPrimarySymbol=lambda _a: None)

        def getAddressFactory(self) -> Any:
            return SimpleNamespace(getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _FakeAddr(int(off))))

    program = _Program()
    artifacts: dict[tuple[str, str], Any] = {}

    class _Workspace:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(
                getCurrentProgram=lambda: program,
                toAddr=lambda v: _FakeAddr(int(v, 16) if isinstance(v, str) else int(v)),
            )

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
            return mirror

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in artifacts:
                artifacts[(pid, key)] = loader()
            return artifacts[(pid, key)]

    try:
        reg = ToolRegistry()
        objc.register_objc_tools(reg, _Workspace())  # type: ignore[arg-type]
        objc_xrefs = {t.name: t.handler for t in reg.enabled_tools()}["objc_xrefs"]

        # 1) Selector query finds BOTH direct ADRP+LDR caller AND second-hop __objc_stubs BL caller
        res = objc_xrefs("p1", "generateToken:")
        assert res["selector"] == "generateToken:"
        assert res["selector_known"] is True
        assert res["selrefs"] == [f"{selref_va:016x}"]
        assert len(res["call_sites"]) == 2

        direct_site = res["call_sites"][0]
        assert direct_site["address"] == f"{direct_ldr_pc:016x}"
        assert direct_site["via"] == "selref"
        assert direct_site["function"] == "direct_caller"

        stub_site = res["call_sites"][1]
        assert stub_site["address"] == f"{stub_caller_pc:016x}"
        assert stub_site["via"] == "objc_msgSend$ stub"
        assert stub_site["dispatch"] == "objc_stub"
        assert stub_site["stub_address"] == f"{stub_entry:016x}"
        assert stub_site["function"] == "stub_caller"

        # 2) IMP address -> selector auto-resolution via ObjC method index (0x-prefixed & bare hex)
        imp_res = objc_xrefs("p1", hex(imp_gen))
        assert imp_res["selector"] == "generateToken:"
        assert imp_res["resolved_from_imp"] == hex(imp_gen)
        assert len(imp_res["call_sites"]) == 2

        bare_res = objc_xrefs("p1", f"{imp_gen:x}")
        assert bare_res["selector"] == "generateToken:"
        assert bare_res["resolved_from_imp"] == hex(imp_gen)

        # 3) Interior address inside -[EventHandler handleEvent:] resolves via function ObjC symbol
        sym_res = objc_xrefs("p1", hex(imp_sym_only + 0x10))
        assert sym_res["selector"] == "handleEvent:"
        assert sym_res["resolved_from_imp"] == hex(imp_sym_only + 0x10)
        assert [s["address"] for s in sym_res["call_sites"]] == [f"{base + 0x1304:016x}"]

        # 4) Unknown hex address returns selector_known=False with address-specific hint
        miss = objc_xrefs("p1", "0x100001f00")
        assert miss["selector_known"] is False
        assert "resolved_from_imp" not in miss
        assert "IMP" in str(miss.get("hint", ""))
    finally:
        mirror.close()


def test_p0_3_objc_xrefs_only_stub_ref_still_scans_mirror_for_direct_callers(
    tmp_path: Path,
) -> None:
    """When ReferenceManager only knows an __objc_stubs reference to selref, objc_xrefs must
    still run bounded ARM64 mirror scan to surface direct ADRP+LDR callers and second-hop BL callers.
    """
    base = 0x100000000
    img = _FlatImage(base, 0x8000)
    sel_va = img.write_cstr(base + 0x4000, "ping")
    selref_va = base + 0x5000
    img.write_u64(selref_va, sel_va)

    # Direct ADRP+LDR in __text (unknown to ReferenceManager)
    img.write_u32(base + 0x1010, _encode_arm64_adrp(base + 0x1010, selref_va, rd=1))
    img.write_u32(base + 0x1014, _encode_arm64_ldr_uimm64(rn=1, rt=1, byte_offset=selref_va & 0xFFF))

    # Stub in __objc_stubs + BL caller in __text (BL unknown to ReferenceManager)
    stub_entry = base + 0x3000
    img.write_u32(stub_entry, _encode_arm64_adrp(stub_entry, selref_va, rd=1))
    img.write_u32(stub_entry + 4, _encode_arm64_ldr_uimm64(rn=1, rt=1, byte_offset=selref_va & 0xFFF))
    img.write_u32(stub_entry + 8, _encode_arm64_br(17))
    img.write_u32(base + 0x1100, _encode_arm64_bl(base + 0x1100, stub_entry))

    blocks = [
        _FakeBlock("__text", base + 0x1000, 0x1000, execute=True),
        _FakeBlock("__objc_stubs", base + 0x3000, 0x100, execute=True),
        _FakeBlock("__objc_methname", base + 0x4000, 0x100, execute=False),
        _FakeBlock("__objc_selrefs", base + 0x5000, 0x100, execute=False),
    ]
    mirror = _materialize_mirror(tmp_path, "objc_only_stub", img, blocks)

    class _Ref:
        def __init__(self, off: int) -> None:
            self._off = off

        def getFromAddress(self) -> _FakeAddr:
            return _FakeAddr(self._off)

    class _Program:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:AppleSilicon"

        def getDefaultPointerSize(self) -> int:
            return 8

        def getMemory(self) -> Any:
            return SimpleNamespace(
                getBlocks=lambda: blocks,
                getBlock=lambda a: next((b for b in blocks if b.getStart().getOffset() <= a.getOffset() < b.getStart().getOffset() + b.getSize()), None),
            )

        def getReferenceManager(self) -> Any:
            # Only knows the __objc_stubs reference to selref_va!
            return SimpleNamespace(
                getReferencesTo=lambda a: [_Ref(stub_entry + 4)] if a.getOffset() == selref_va else [],
                getReferencesFrom=lambda _a: [],
            )

        def getFunctionManager(self) -> Any:
            return SimpleNamespace(getFunctionContaining=lambda _a: None)

        def getSymbolTable(self) -> Any:
            return SimpleNamespace(getPrimarySymbol=lambda _a: None)

        def getAddressFactory(self) -> Any:
            return SimpleNamespace(getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _FakeAddr(int(off))))

    program = _Program()

    class _Workspace:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: program, toAddr=lambda v: _FakeAddr(int(v, 16) if isinstance(v, str) else int(v)))

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
            return mirror

        def cached_artifact(self, _pid: str, _key: str, _loader: Any) -> dict[str, Any]:
            return {}

    try:
        reg = ToolRegistry()
        objc.register_objc_tools(reg, _Workspace())  # type: ignore[arg-type]
        objc_xrefs = {t.name: t.handler for t in reg.enabled_tools()}["objc_xrefs"]
        res = objc_xrefs("p1", "ping")
        assert [(s["address"], s["via"]) for s in res["call_sites"]] == [
            (f"{base + 0x1014:016x}", "selref"),
            (f"{base + 0x1100:016x}", "objc_msgSend$ stub"),
        ]
        assert res["call_sites"][1]["dispatch"] == "objc_stub"
        assert res["call_sites"][1]["stub_address"] == f"{stub_entry:016x}"
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 4. Astra P1-2: inspect_call_sites strict function scoping & truncation flags
# ---------------------------------------------------------------------------


class _CallSiteAddr:
    def __init__(self, off: int) -> None:
        self._off = off

    def getOffset(self) -> int:
        return self._off

    def add(self, delta: int) -> _CallSiteAddr:
        return _CallSiteAddr(self._off + int(delta))

    def __str__(self) -> str:
        return f"0x{self._off:x}"


class _CallSiteInsn:
    def __init__(self, addr: int, mnem: str, ops: str = "", flows: tuple[int, ...] = ()) -> None:
        self._addr = _CallSiteAddr(addr)
        self._mnem = mnem
        self._ops = ops
        self._flows = tuple(_CallSiteAddr(f) for f in flows)

    def getAddress(self) -> _CallSiteAddr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnem

    def getNumOperands(self) -> int:
        return len([o for o in self._ops.split(",") if o.strip()]) if self._ops else 0

    def getDefaultOperandRepresentation(self, idx: int) -> str:
        return [o.strip() for o in self._ops.split(",") if o.strip()][idx]

    def getLength(self) -> int:
        return 4

    def getFlows(self) -> tuple[_CallSiteAddr, ...]:
        return self._flows

    def __str__(self) -> str:
        return f"{self._mnem} {self._ops}".strip()


class _AddrRange:
    def __init__(self, start: int, end_inclusive: int) -> None:
        self._start = start
        self._end = end_inclusive

    def getMinAddress(self) -> _CallSiteAddr:
        return _CallSiteAddr(self._start)

    def getMaxAddress(self) -> _CallSiteAddr:
        return _CallSiteAddr(self._end)


class _MultiRangeBody:
    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = sorted(ranges)

    def getAddressRanges(self) -> list[_AddrRange]:
        return [_AddrRange(lo, hi) for lo, hi in self._ranges]

    def getMinAddress(self) -> _CallSiteAddr:
        return _CallSiteAddr(self._ranges[0][0])

    def getMaxAddress(self) -> _CallSiteAddr:
        return _CallSiteAddr(self._ranges[-1][1])

    def contains(self, addr: _CallSiteAddr) -> bool:
        off = addr.getOffset()
        return any(lo <= off <= hi for lo, hi in self._ranges)


class _ScopedFunc:
    def __init__(self, name: str, ranges: list[tuple[int, int]]) -> None:
        self._name = name
        self._body = _MultiRangeBody(ranges)
        self._entry = _CallSiteAddr(ranges[0][0])

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> _CallSiteAddr:
        return self._entry

    def getBody(self) -> _MultiRangeBody:
        return self._body


def _make_call_sites_tool(insns: list[_CallSiteInsn], funcs: list[_ScopedFunc], block_end: int = 0x2FFF) -> Any:
    by_addr = {i.getAddress().getOffset(): i for i in insns}

    class _Listing:
        def getInstructionAt(self, addr: _CallSiteAddr) -> _CallSiteInsn | None:
            return by_addr.get(addr.getOffset())

        def getDefinedDataContaining(self, _addr: _CallSiteAddr) -> None:
            return None

    class _FM:
        def getFunctionContaining(self, addr: _CallSiteAddr) -> _ScopedFunc | None:
            return next((f for f in funcs if f.getBody().contains(addr)), None)

        def getFunctionAt(self, addr: _CallSiteAddr) -> _ScopedFunc | None:
            return next((f for f in funcs if f.getEntryPoint().getOffset() == addr.getOffset()), None)

        def getFunctions(self, addr: _CallSiteAddr, _fwd: bool) -> Any:
            return iter(sorted((f for f in funcs if f.getEntryPoint().getOffset() >= addr.getOffset()), key=lambda f: f.getEntryPoint().getOffset()))

    blk = SimpleNamespace(
        getStart=lambda: _CallSiteAddr(0x1000),
        getEnd=lambda: _CallSiteAddr(block_end),
        isExecute=lambda: True,
        isInitialized=lambda: True,
    )
    fm = _FM()
    program = SimpleNamespace(
        getListing=lambda: _Listing(),
        getFunctionManager=lambda: fm,
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda _a: None),
        getMemory=lambda: SimpleNamespace(getBlock=lambda a: blk if 0x1000 <= a.getOffset() <= block_end else None),
        getLanguage=lambda: SimpleNamespace(getInstructionAlignment=lambda: 4),
        getLanguageID=lambda: "AARCH64:LE:64:default",
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: program,
        toAddr=lambda s: _CallSiteAddr(int(str(s), 16) if isinstance(s, str) else int(s)),
        getFunctionContaining=fm.getFunctionContaining,
    )
    ws = SimpleNamespace(get=lambda _pid: api)
    reg = ToolRegistry()
    inspection.register_inspection_tools(reg, ws)  # type: ignore[arg-type]
    tool = reg.get("inspect_call_sites")
    assert tool is not None
    return tool.handler


def test_p1_2_inspect_call_sites_adjacent_functions_never_leak() -> None:
    """Exact Astra P1-2 reproduction: when fn_b starts immediately at fn_a.body_max + 1,
    function-scoped inspect_call_sites must NEVER scan into fn_b or fn_c.
    """
    insns = [
        # fn_a: 0x1000..0x100F
        _CallSiteInsn(0x1000, "movz", "x0, #0x1"),
        _CallSiteInsn(0x1004, "bl", "0x9000", flows=(0x9000,)),
        _CallSiteInsn(0x1008, "nop", ""),
        _CallSiteInsn(0x100C, "ret", ""),
        # fn_b: 0x1010..0x101F (immediately adjacent: body_max + 1 == 0x1010)
        _CallSiteInsn(0x1010, "movz", "x0, #0x2"),
        _CallSiteInsn(0x1014, "bl", "0x1000", flows=(0x1000,)),
        _CallSiteInsn(0x1018, "bl", "0x9100", flows=(0x9100,)),
        _CallSiteInsn(0x101C, "ret", ""),
        # fn_c: 0x1020..0x102F
        _CallSiteInsn(0x1020, "bl", "0x9200", flows=(0x9200,)),
        _CallSiteInsn(0x1024, "ret", ""),
    ]
    funcs = [
        _ScopedFunc("fn_a", [(0x1000, 0x100F)]),
        _ScopedFunc("fn_b", [(0x1010, 0x101F)]),
        _ScopedFunc("fn_c", [(0x1020, 0x102F)]),
        _ScopedFunc("target_a", [(0x9000, 0x9010)]),
        _ScopedFunc("target_b", [(0x9100, 0x9110)]),
        _ScopedFunc("target_c", [(0x9200, 0x9210)]),
    ]
    handler = _make_call_sites_tool(insns, funcs)

    # Default function scope strictly stays inside fn_a
    res = handler("p1", target="0x1000")
    assert res["scope"] == "function"
    assert res["function"] == "fn_a"
    assert res["insns_scanned"] == 4
    assert res["call_sites_total"] == 1
    assert res["truncated"] is False
    assert res["scan_truncated"] is False
    assert res["covered_ranges"] == [["0x1000", "0x1010"]]
    assert len(res["call_sites"]) == 1
    assert res["call_sites"][0]["address"] == "0x1004"
    assert res["call_sites"][0]["callee"] == "target_a"
    assert res["call_sites"][0]["function"] == "fn_a"
    assert res["call_sites"][0]["in_target_function"] is True

    # Explicit end_address honors requested range and annotates per-site function ownership
    rng_res = handler("p1", target="0x1000", end_address="0x1020")
    assert rng_res["scope"] == "range"
    assert rng_res["call_sites_total"] == 3
    assert [(s["address"], s["function"], s["in_target_function"]) for s in rng_res["call_sites"]] == [
        ("0x1004", "fn_a", True),
        ("0x1014", "fn_b", False),
        ("0x1018", "fn_b", False),
    ]


def test_p1_2_inspect_call_sites_discontiguous_function_body_skips_middle_function() -> None:
    """Function with discontiguous body ranges scans all its own chunks and skips intervening functions."""
    insns = [
        # fn_split chunk 1: 0x1000..0x100B
        _CallSiteInsn(0x1000, "movz", "x0, #0x10"),
        _CallSiteInsn(0x1004, "bl", "0x9000", flows=(0x9000,)),
        _CallSiteInsn(0x1008, "b", "0x1100"),
        # fn_middle: 0x1010..0x101F (unrelated function sitting in the middle!)
        _CallSiteInsn(0x1010, "bl", "0x9999", flows=(0x9999,)),
        _CallSiteInsn(0x1014, "ret", ""),
        # fn_split chunk 2: 0x1100..0x110B
        _CallSiteInsn(0x1100, "movz", "x0, #0x20"),
        _CallSiteInsn(0x1104, "bl", "0x9004", flows=(0x9004,)),
        _CallSiteInsn(0x1108, "ret", ""),
    ]
    funcs = [
        _ScopedFunc("fn_split", [(0x1000, 0x100B), (0x1100, 0x110B)]),
        _ScopedFunc("fn_middle", [(0x1010, 0x101F)]),
        _ScopedFunc("callee_1", [(0x9000, 0x9003)]),
        _ScopedFunc("callee_2", [(0x9004, 0x9007)]),
        _ScopedFunc("evil_middle_callee", [(0x9999, 0x999F)]),
    ]
    handler = _make_call_sites_tool(insns, funcs)

    res = handler("p1", target="0x1000")
    assert res["scope"] == "function"
    assert res["covered_ranges"] == [["0x1000", "0x100c"], ["0x1100", "0x110c"]]
    assert res["insns_scanned"] == 6
    assert [s["callee"] for s in res["call_sites"]] == ["callee_1", "callee_2"]
    assert all(s["function"] == "fn_split" and s["in_target_function"] is True for s in res["call_sites"])
    assert res["call_sites"][1]["arg_setup"]["x0"] == "0x20"


def test_p1_2_inspect_call_sites_independent_truncation_flags_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify truncated (page cap) and scan_truncated (instruction budget) are independent,
    recovery hard-stops at neighboring functions, and SAF-48 input validation rejects bad scopes.
    """
    insns = [
        _CallSiteInsn(0x1000, "nop", ""),
        _CallSiteInsn(0x1004, "bl", "0x9000", flows=(0x9000,)),
        _CallSiteInsn(0x1008, "nop", ""),
        _CallSiteInsn(0x100C, "nop", ""),
        _CallSiteInsn(0x1010, "bl", "0x9004", flows=(0x9004,)),
        _CallSiteInsn(0x1014, "ret", ""),
        # Unassigned gap 0x1018..0x101F decoded only in recovery scope
        _CallSiteInsn(0x1018, "bl", "0x9008", flows=(0x9008,)),
        _CallSiteInsn(0x101C, "ret", ""),
        # Neighboring function fn_next at 0x1020
        _CallSiteInsn(0x1020, "bl", "0x900C", flows=(0x900C,)),
        _CallSiteInsn(0x1024, "ret", ""),
    ]
    funcs = [
        _ScopedFunc("fn_main", [(0x1000, 0x1017)]),
        _ScopedFunc("fn_next", [(0x1020, 0x1027)]),
        _ScopedFunc("c1", [(0x9000, 0x9003)]),
        _ScopedFunc("c2", [(0x9004, 0x9007)]),
        _ScopedFunc("c_gap", [(0x9008, 0x900B)]),
        _ScopedFunc("c_next", [(0x900C, 0x900F)]),
    ]
    handler = _make_call_sites_tool(insns, funcs)

    # 1) Page truncation only (max_sites=1 < 2 matched calls; full 6-insn scan completes)
    paged = handler("p1", target="0x1000", max_sites=1)
    assert paged["call_sites_total"] == 2
    assert len(paged["call_sites"]) == 1
    assert paged["truncated"] is True
    assert paged["scan_truncated"] is False

    # 2) Recovery scope recovers unassigned gap 0x1018..0x101F and hard-stops at fn_next (0x1020)
    rec = handler("p1", target="0x1000", scope="recovery")
    assert rec["scope"] == "recovery"
    assert [s["callee"] for s in rec["call_sites"]] == ["c1", "c2", "c_gap"]
    assert rec["call_sites"][2]["function"] is None
    assert rec["call_sites"][2]["in_target_function"] is False

    # 3) Instruction-budget exhaustion only (scan_truncated=True, truncated=False)
    monkeypatch.setattr(inspection, "_MAX_SCAN_INSNS", 3)
    budgeted = handler("p1", target="0x1000", max_sites=10)
    assert budgeted["insns_scanned"] == 3
    assert budgeted["call_sites_total"] == 1
    assert budgeted["truncated"] is False
    assert budgeted["scan_truncated"] is True

    # 4) SAF-48 input validation
    with pytest.raises(ToolInputError, match="scope"):
        handler("p1", target="0x1000", scope="bogus")
    with pytest.raises(ToolInputError, match="end_address"):
        handler("p1", target="0x1000", end_address="0x1020", scope="function")
