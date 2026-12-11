"""Tests for build-independent magic-offset pointer table solver."""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import struct
import time
from typing import Any

import pytest

from ghidra_mcp.magic_tables import (
    MagicTableCluster,
    scan_program_magic_tables,
    solve_magic_offset_tables,
)
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction

_MASK64 = (1 << 64) - 1
_MASK32 = (1 << 32) - 1


def _pack_table(
    targets: list[int],
    magic: int,
    *,
    ptr_size: int = 8,
    byteorder: str = "little",
) -> bytes:
    mask = _MASK64 if ptr_size == 8 else _MASK32
    fmt = ("<" if byteorder == "little" else ">") + ("Q" if ptr_size == 8 else "I")
    return b"".join(struct.pack(fmt, (t - magic) & mask) for t in targets)


def _make_anchors(
    seed: int = 1,
    count: int = 200,
    start: int = 0x100000,
    end: int = 0x500000,
    alignment: int = 4,
) -> dict[int, str]:
    rng = random.Random(seed)
    addrs = sorted(rng.sample(range(start, end, alignment), count))
    return {addr: f"sub_{addr:x}" for addr in addrs}


# ---------------------------------------------------------------------------
# Core solver unit tests
# ---------------------------------------------------------------------------


def test_single_magic_cluster_64bit() -> None:
    anchors = _make_anchors(seed=10, count=200)
    anchor_list = sorted(anchors)
    targets = anchor_list[10:22]
    magic = 0x123456789ABCDEF0

    buf = bytearray(b"\x00" * 64)
    table_offset = len(buf)
    buf.extend(_pack_table(targets, magic, ptr_size=8))
    buf.extend(b"\x00" * 64)

    base_va = 0x40000000
    clusters = solve_magic_offset_tables(
        buf,
        base_va,
        anchors,
        exec_ranges=[(0x100000, 0x500000)],
        ptr_size=8,
        alignment=4,
    )

    assert len(clusters) == 1
    c = clusters[0]
    assert isinstance(c, MagicTableCluster)
    assert c.magic == magic
    assert c.count == len(targets)
    assert c.table_start == base_va + table_offset
    assert c.table_end == base_va + table_offset + len(targets) * 8
    assert c.anchor_hit_ratio == pytest.approx(1.0)
    assert [e.target for e in c.entries] == targets
    assert [e.target_name for e in c.entries] == [anchors[t] for t in targets]
    assert all(e.is_anchor for e in c.entries)


def test_three_distinct_magics_across_builds() -> None:
    """Three distinct magic clusters in one .data.rel.ro, changing magics across builds."""

    anchors = _make_anchors(seed=20, count=500, start=0x100000, end=0x900000)
    anchor_list = sorted(anchors)
    rng = random.Random(21)
    t_groups = [
        rng.sample(anchor_list, 12),
        rng.sample(anchor_list, 15),
        rng.sample(anchor_list, 10),
    ]

    build_magics = [
        # Build A magics
        [0x1111222233334444, 0x9988776655443322, 0x00007FFF12340000],
        # Build B completely different magics
        [0xCAFEBABEDEADBEEF, 0x0000000000050000, 0xFFFFFFFE10203040],
    ]

    for magics in build_magics:
        buf = bytearray(os.urandom(128))
        offsets: list[int] = []
        for targets, magic in zip(t_groups, magics, strict=True):
            offsets.append(len(buf))
            buf.extend(_pack_table(targets, magic, ptr_size=8))
            # Adjacent on second boundary, padded with noise on first
            if len(offsets) == 1:
                buf.extend(os.urandom(64))

        clusters = solve_magic_offset_tables(
            buf,
            0x800000,
            anchors,
            exec_ranges=[(0x100000, 0x900000)],
            ptr_size=8,
            alignment=4,
        )

        assert len(clusters) == 3
        recovered = {c.magic: [e.target for e in c.entries] for c in clusters}
        for targets, magic in zip(t_groups, magics, strict=True):
            assert magic in recovered
            assert recovered[magic] == targets


def test_interleaved_three_magic_clusters() -> None:
    """Interleaved M1, M2, M3 slots in a single table (both far and close magics)."""

    anchors = _make_anchors(seed=30, count=400, start=0x100000, end=0x800000)
    anchor_list = sorted(anchors)
    rng = random.Random(31)

    for magics in (
        # Far-apart magics (distinct hi32)
        [0xAAAA000011110000, 0xBBBB000022220000, 0xCCCC000033330000],
        # Close magics (same hi32 and within max_span of each other!)
        [0x5555000000010000, 0x5555000000020000, 0x5555000000030000],
    ):
        t_groups = [rng.sample(anchor_list, 8) for _ in range(3)]
        buf = bytearray()
        for row in range(8):
            for ci in range(3):
                val = (t_groups[ci][row] - magics[ci]) & _MASK64
                buf.extend(struct.pack("<Q", val))

        clusters = solve_magic_offset_tables(
            buf,
            0x900000,
            anchors,
            exec_ranges=[(0x100000, 0x800000)],
            ptr_size=8,
            alignment=4,
        )

        assert len(clusters) == 3
        by_magic = {c.magic: c for c in clusters}
        for ci, magic in enumerate(magics):
            assert magic in by_magic
            assert [e.target for e in by_magic[magic].entries] == t_groups[ci]


def test_32bit_pointers_and_wraparound() -> None:
    """32-bit Thumb/x86 pointers with alignment=2 and uint32 wrap-around."""

    anchors = _make_anchors(seed=40, count=300, start=0x00010000, end=0x00200000, alignment=2)
    anchor_list = sorted(anchors)
    rng = random.Random(41)

    # Magic chosen right inside [0x00010000, 0x00200000] so some slots wrap around 2^32!
    magic1 = 0x00100000
    magic2 = 0xDEADBEEF
    t1 = sorted(rng.sample(anchor_list, 10))
    t2 = rng.sample(anchor_list, 8)
    # Ensure t1 genuinely spans across magic1 (both negative and positive wrapped deltas)
    assert t1[0] < magic1 < t1[-1]

    buf = bytearray(b"\x00" * 32)
    buf.extend(_pack_table(t1, magic1, ptr_size=4))
    buf.extend(os.urandom(32))
    buf.extend(_pack_table(t2, magic2, ptr_size=4))

    clusters = solve_magic_offset_tables(
        buf,
        0x00500000,
        anchors,
        exec_ranges=[(0x00010000, 0x00200000)],
        ptr_size=4,
        alignment=2,
    )

    assert len(clusters) == 2
    by_magic = {c.magic: [e.target for e in c.entries] for c in clusters}
    assert by_magic[magic1] == t1
    assert by_magic[magic2] == t2


def test_64bit_hi32_boundary_crossing() -> None:
    """Cluster whose encoded values cross a 2^32 carry boundary."""

    anchors = _make_anchors(seed=50, count=300, start=0x100000, end=0x500000)
    anchor_list = sorted(anchors)
    # Choose magic = 0x00000001_00300000 so t < 0x300000 has hi32 == 0xFFFFFFFE
    # and t >= 0x300000 has hi32 == 0xFFFFFFFF
    magic = 0x0000000100300000
    low_t = [a for a in anchor_list if a < 0x300000][:4]
    high_t = [a for a in anchor_list if a >= 0x300000][:4]
    targets = low_t + high_t

    buf = _pack_table(targets, magic, ptr_size=8)
    clusters = solve_magic_offset_tables(
        buf,
        0x700000,
        anchors,
        exec_ranges=[(0x100000, 0x500000)],
        ptr_size=8,
        alignment=4,
    )

    assert len(clusters) == 1
    assert clusters[0].magic == magic
    assert [e.target for e in clusters[0].entries] == targets


def test_excludes_trivial_zero_magic() -> None:
    """Normal unencoded function pointers (magic == 0) must not be reported."""

    anchors = _make_anchors(seed=60, count=200)
    targets = sorted(anchors)[:12]
    buf = _pack_table(targets, magic=0, ptr_size=8)

    clusters = solve_magic_offset_tables(
        buf,
        0x800000,
        anchors,
        exec_ranges=[(0x100000, 0x500000)],
        ptr_size=8,
        alignment=4,
    )
    assert clusters == []


def test_partial_anchor_hit_ratio_threshold() -> None:
    """Accept >= min_anchor_ratio (0.7) inside exec_ranges; reject below threshold."""

    anchors = _make_anchors(seed=70, count=200, start=0x100000, end=0x500000)
    anchor_set = set(anchors)
    anchor_list = sorted(anchors)
    magic = 0x0102030405060708

    # Pick non-anchor addresses inside exec_ranges (aligned to 4)
    non_anchors = [a for a in range(0x100000, 0x500000, 4) if a not in anchor_set][:6]

    # 8 anchors + 2 non-anchor exec addresses = 80% >= 70% -> accepted
    good_targets = anchor_list[:8] + non_anchors[:2]
    buf_good = _pack_table(good_targets, magic, ptr_size=8)
    clusters_good = solve_magic_offset_tables(
        buf_good,
        0x800000,
        anchors,
        exec_ranges=[(0x100000, 0x500000)],
        ptr_size=8,
        min_anchor_ratio=0.7,
    )
    assert len(clusters_good) == 1
    assert clusters_good[0].magic == magic
    assert clusters_good[0].count == 10
    assert clusters_good[0].anchor_hit_ratio == pytest.approx(0.8)

    # 5 anchors + 5 non-anchor exec addresses = 50% < 70% -> rejected
    bad_targets = anchor_list[:5] + non_anchors[:5]
    buf_bad = _pack_table(bad_targets, magic, ptr_size=8)
    clusters_bad = solve_magic_offset_tables(
        buf_bad,
        0x800000,
        anchors,
        exec_ranges=[(0x100000, 0x500000)],
        ptr_size=8,
        min_anchor_ratio=0.7,
    )
    assert clusters_bad == []


def test_constant_and_zero_buffers_rejected() -> None:
    anchors = _make_anchors(seed=80, count=200)
    exec_ranges = [(0x100000, 0x500000)]

    assert solve_magic_offset_tables(b"\x00" * 4096, 0x800000, anchors, exec_ranges=exec_ranges) == []
    repeated = struct.pack("<Q", 0x1122334455667788) * 100
    assert solve_magic_offset_tables(repeated, 0x800000, anchors, exec_ranges=exec_ranges) == []


def test_random_noise_rejection_64bit_and_32bit() -> None:
    """Zero false positives on high-entropy random data (64-bit and 32-bit)."""

    anchors = _make_anchors(seed=90, count=2000, start=0x100000, end=0x1100000)
    rng = random.Random(91)
    noise_64 = rng.randbytes(256 * 1024)
    noise_32 = rng.randbytes(256 * 1024)

    assert (
        solve_magic_offset_tables(
            noise_64, 0x2000000, anchors, exec_ranges=[(0x100000, 0x1100000)], ptr_size=8
        )
        == []
    )
    assert (
        solve_magic_offset_tables(
            noise_32,
            0x2000000,
            anchors,
            exec_ranges=[(0x100000, 0x1100000)],
            ptr_size=4,
            alignment=4,
        )
        == []
    )


def test_performance_10k_anchors_1mib_data_rel_ro() -> None:
    """Performance check: <50ms on 10k anchors + 1 MiB .data.rel.ro."""

    rng = random.Random(100)
    anchor_addrs = sorted(rng.sample(range(0x100000, 0x1100000, 4), 10_000))
    anchors = {addr: f"fn_{addr:x}" for addr in anchor_addrs}
    exec_ranges = [(0x100000, 0x1100000)]

    # 1 MiB high-entropy .data.rel.ro with 3 embedded magic clusters
    buf = bytearray(rng.randbytes(1024 * 1024))
    magics = [0x123456789ABCDEF0, 0xFEDCBA9876543210, 0x0000555512340000]
    for ci, magic in enumerate(magics):
        off = (ci + 1) * 0x20000
        chosen = rng.sample(anchor_addrs, 20)
        packed = _pack_table(chosen, magic, ptr_size=8)
        buf[off : off + len(packed)] = packed

    t0 = time.perf_counter()
    clusters = solve_magic_offset_tables(
        buf,
        0x2000000,
        anchors,
        exec_ranges=exec_ranges,
        ptr_size=8,
        alignment=4,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(clusters) == 3
    assert {c.magic for c in clusters} == set(magics)
    assert elapsed_ms < 50.0, f"Solver took {elapsed_ms:.2f}ms (budget: <50ms)"


# ---------------------------------------------------------------------------
# Program / MemoryMirror / SeedCatalog adapter tests
# ---------------------------------------------------------------------------


class _FakeAddress:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def __str__(self) -> str:
        return f"{self._offset:08x}"


class _FakeBlock:
    def __init__(
        self,
        name: str,
        start: int,
        data: bytes,
        *,
        read: bool = True,
        execute: bool = False,
        initialized: bool = True,
        overlay: bool = False,
    ) -> None:
        self._name = name
        self._start = _FakeAddress(start)
        self._data = data
        self._read = read
        self._execute = execute
        self._initialized = initialized
        self._overlay = overlay

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddress:
        return self._start

    def getSize(self) -> int:
        return len(self._data)

    def isRead(self) -> bool:
        return self._read

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return self._initialized

    def isOverlay(self) -> bool:
        return self._overlay

    def getBytes(self, _addr: _FakeAddress, buf: bytearray) -> int:
        n = min(len(buf), len(self._data))
        buf[:n] = self._data[:n]
        return n


class _FakeMemory:
    def __init__(self, blocks: list[_FakeBlock], *, big_endian: bool = False) -> None:
        self._blocks = blocks
        self._big_endian = big_endian

    def getBlocks(self) -> list[_FakeBlock]:
        return self._blocks

    def isBigEndian(self) -> bool:
        return self._big_endian


class _FakeFunction:
    def __init__(self, entry: int, name: str) -> None:
        self._entry = _FakeAddress(entry)
        self._name = name

    def getEntryPoint(self) -> _FakeAddress:
        return self._entry

    def getName(self) -> str:
        return self._name


class _FakeFunctionManager:
    def __init__(self, functions: list[_FakeFunction]) -> None:
        self._functions = functions

    def getFunctions(self, _forward: bool = True) -> list[_FakeFunction]:
        return self._functions


class _FakeLanguage:
    def __init__(self, processor: str = "AARCH64", *, big_endian: bool = False) -> None:
        self._processor = processor
        self._big_endian = big_endian

    def getProcessor(self) -> str:
        return self._processor

    def isBigEndian(self) -> bool:
        return self._big_endian


class _FakeProgram:
    def __init__(
        self,
        memory: _FakeMemory,
        fn_mgr: _FakeFunctionManager,
        *,
        ptr_size: int = 8,
        processor: str = "AARCH64",
    ) -> None:
        self._memory = memory
        self._fn_mgr = fn_mgr
        self._ptr_size = ptr_size
        self._language = _FakeLanguage(processor)

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getFunctionManager(self) -> _FakeFunctionManager:
        return self._fn_mgr

    def getDefaultPointerSize(self) -> int:
        return self._ptr_size

    def getLanguage(self) -> _FakeLanguage:
        return self._language


def test_scan_program_magic_tables_with_mock_program() -> None:
    anchors = _make_anchors(seed=110, count=100, start=0x100000, end=0x200000)
    anchor_list = sorted(anchors)
    magic = 0x7777666655554444
    targets = anchor_list[5:13]
    relro_bytes = b"\x00" * 16 + _pack_table(targets, magic, ptr_size=8)

    blocks = [
        _FakeBlock(".text", 0x100000, b"\x00" * 0x100000, read=True, execute=True),
        _FakeBlock(".bss", 0x300000, b"\x00" * 0x1000, read=True, execute=False, initialized=False),
        _FakeBlock(".data.rel.ro", 0x400000, relro_bytes, read=True, execute=False),
        _FakeBlock("__const", 0x500000, b"\x00" * 128, read=True, execute=False),
    ]
    funcs = [_FakeFunction(va, name) for va, name in anchors.items()]
    program = _FakeProgram(_FakeMemory(blocks), _FakeFunctionManager(funcs), ptr_size=8)

    result = scan_program_magic_tables(program)

    # Verify JSON serializability and exact schema
    encoded = json.dumps(result)
    decoded: dict[str, Any] = json.loads(encoded)
    assert decoded["total_clusters"] == 1
    assert ".data.rel.ro" in decoded["scanned_blocks"]
    assert ".text" not in decoded["scanned_blocks"]
    assert ".bss" not in decoded["scanned_blocks"]

    cluster = decoded["clusters"][0]
    assert cluster["magic"] == f"0x{magic:x}"
    assert cluster["count"] == len(targets)
    assert cluster["table_start"] == f"0x{0x400000 + 16:x}"
    assert cluster["table_end"] == f"0x{0x400000 + 16 + len(targets) * 8:x}"
    assert cluster["anchor_hit_ratio"] == pytest.approx(1.0)
    assert len(cluster["entries"]) == len(targets)
    assert cluster["entries"][0] == {
        "slot": f"0x{0x400000 + 16:x}",
        "raw": f"0x{(targets[0] - magic) & _MASK64:x}",
        "target": f"0x{targets[0]:x}",
        "target_name": anchors[targets[0]],
    }


def test_scan_program_magic_tables_zero_jvm_mirror_and_seed_catalog(tmp_path: Path) -> None:
    anchors = _make_anchors(seed=120, count=80, start=0x100000, end=0x200000)
    anchor_list = sorted(anchors)
    magic = 0x0011223344556677
    targets = anchor_list[2:9]
    const_bytes = _pack_table(targets, magic, ptr_size=8)

    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(const_bytes)
    meta_path.write_text("{}", encoding="utf-8")

    mirror = MemoryMirror(
        bin_path=bin_path,
        meta_path=meta_path,
        blocks=(MappedBlockMeta(start_text="00600000", size=len(const_bytes), file_offset=0),),
        total_bytes=len(const_bytes),
    )
    catalog = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000,
        functions=tuple(
            SeedFunction(entry=va, end=va + 16, name=name, source="macho_func_starts")
            for va, name in sorted(anchors.items())
        ),
        data_in_code=(),
        file_size=1024,
        file_mtime_ns=0,
    )

    try:
        result = scan_program_magic_tables(program=None, mirror=mirror, seed_catalog=catalog)
    finally:
        mirror.close()

    assert result["total_clusters"] == 1
    c = result["clusters"][0]
    assert c["magic"] == f"0x{magic:x}"
    assert c["count"] == len(targets)
    assert [e["target"] for e in c["entries"]] == [f"0x{t:x}" for t in targets]
    assert [e["target_name"] for e in c["entries"]] == [anchors[t] for t in targets]
