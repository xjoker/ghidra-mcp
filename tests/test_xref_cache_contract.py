"""Contract tests for the GMCPXRF1 bidirectional CSR zero-copy mmap xref cache."""

from __future__ import annotations

from pathlib import Path
import struct

import pytest

from ghidra_mcp.xref_cache import (
    FLAG_AARCH64_COMPLETE,
    FLAG_HAS_INDIRECT_SLOTS,
    HEADER_SIZE,
    KIND_CALL,
    KIND_DATA,
    KIND_READ,
    KIND_WRITE,
    MAGIC,
    XrefCache,
    XrefEdge,
    open_existing_xref_cache,
    write_xref_cache,
)


def test_roundtrip_bidirectional_queries_and_dedup(tmp_path: Path) -> None:
    cache_path = tmp_path / "sample.mcp_xrefs.bin"
    raw_edges = [
        (0x100004000, 0x100080000, KIND_DATA),
        (0x100004000, 0x100080000, KIND_DATA),  # exact duplicate -> deduped
        (0x100004010, 0x100080000, "READ"),
        (0x100004020, 0x100080000, KIND_WRITE),
        (0x100004000, 0x100090000, KIND_CALL),
        XrefEdge(from_addr=0x100005000, to_addr=0x100090000, kind=KIND_DATA),
    ]

    n_to, total_edges = write_xref_cache(
        cache_path,
        raw_edges,
        flags=FLAG_AARCH64_COMPLETE | FLAG_HAS_INDIRECT_SLOTS,
    )
    assert n_to == 2
    assert total_edges == 5

    with XrefCache(cache_path) as cache:
        assert cache.unique_target_count == 2
        assert cache.edge_count == 5
        assert cache.unique_source_count == 4
        assert cache.flags == (FLAG_AARCH64_COMPLETE | FLAG_HAS_INDIRECT_SLOTS)

        to_80000 = cache.query_to(0x100080000)
        assert len(to_80000) == 3
        assert {(e.from_addr, e.to_addr, e.kind, e.kind_name) for e in to_80000} == {
            (0x100004000, 0x100080000, KIND_DATA, "DATA"),
            (0x100004010, 0x100080000, KIND_READ, "READ"),
            (0x100004020, 0x100080000, KIND_WRITE, "WRITE"),
        }

        from_4000 = cache.query_from(0x100004000)
        assert len(from_4000) == 2
        assert {(e.from_addr, e.to_addr, e.kind_name) for e in from_4000} == {
            (0x100004000, 0x100080000, "DATA"),
            (0x100004000, 0x100090000, "CALL"),
        }

        # Missing keys return empty lists
        assert cache.query_to(0x1000FFFFF) == []
        assert cache.query_from(0x1000FFFFF) == []


def test_limit_truncation_and_zero_limit(tmp_path: Path) -> None:
    cache_path = tmp_path / "limits.mcp_xrefs.bin"
    edges = [(0x100000000 + i * 4, 0x100500000, KIND_READ) for i in range(50)]
    write_xref_cache(cache_path, edges)

    with XrefCache(cache_path) as cache:
        assert len(cache.query_to(0x100500000)) == 50
        assert len(cache.query_to(0x100500000, limit=5)) == 5
        assert cache.query_to(0x100500000, limit=0) == []
        assert cache.query_to(0x100500000, limit=-1) == []
        assert len(cache.query_from(0x100000000, limit=1)) == 1
        assert cache.query_from(0x100000000, limit=0) == []


def test_empty_edges_cache(tmp_path: Path) -> None:
    cache_path = tmp_path / "empty.mcp_xrefs.bin"
    n_to, total_edges = write_xref_cache(cache_path, [])
    assert n_to == 0
    assert total_edges == 0
    assert cache_path.stat().st_size >= HEADER_SIZE

    cache = open_existing_xref_cache(cache_path)
    assert cache is not None
    try:
        assert cache.unique_target_count == 0
        assert cache.unique_source_count == 0
        assert cache.edge_count == 0
        assert cache.query_to(0x100000000) == []
        assert cache.query_from(0x100000000) == []
    finally:
        cache.close()


def test_corrupt_magic_and_missing_file_rejection(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.mcp_xrefs.bin"
    assert open_existing_xref_cache(missing) is None

    bad_magic = tmp_path / "bad_magic.mcp_xrefs.bin"
    bad_magic.write_bytes(b"NOTXREF!" + b"\x00" * (HEADER_SIZE - 8))
    with pytest.raises(ValueError, match="magic"):
        XrefCache(bad_magic)
    assert open_existing_xref_cache(bad_magic) is None

    truncated = tmp_path / "truncated.mcp_xrefs.bin"
    truncated.write_bytes(MAGIC + b"\x01\x00\x00\x00")
    with pytest.raises(ValueError, match="header"):
        XrefCache(truncated)

    bad_version = tmp_path / "bad_version.mcp_xrefs.bin"
    hdr = bytearray(HEADER_SIZE)
    struct.pack_into("<8sI", hdr, 0, MAGIC, 99)
    bad_version.write_bytes(bytes(hdr))
    with pytest.raises(ValueError, match="version"):
        XrefCache(bad_version)


def test_large_binary_search_scale(tmp_path: Path) -> None:
    cache_path = tmp_path / "scale.mcp_xrefs.bin"
    edges = [
        (0x100000000 + i * 4, 0x101000000 + (i % 500) * 16, KIND_DATA)
        for i in range(5000)
    ]
    n_to, total_edges = write_xref_cache(cache_path, edges)
    assert n_to == 500
    assert total_edges == 5000

    with XrefCache(cache_path) as cache:
        hits = cache.query_to(0x101000000 + 42 * 16)
        assert len(hits) == 10
        assert all(e.to_addr == 0x101000000 + 42 * 16 for e in hits)
        out = cache.query_from(0x100000000 + 42 * 4)
        assert len(out) == 1
        assert out[0].to_addr == 0x101000000 + 42 * 16
