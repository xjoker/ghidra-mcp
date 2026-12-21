"""Tests for nibble wildcards and byte-rarity anchor selection in memory_cache."""

from __future__ import annotations

from pathlib import Path
import time

import pytest

from ghidra_mcp.memory_cache import (
    BytePattern,
    MappedBlockMeta,
    MemoryMirror,
    _meta_path_for,
    compile_hex_pattern,
    find_byte_pattern,
    search_bytes_in_mirror,
)


def test_exact_pattern_unchanged() -> None:
    pat = compile_hex_pattern("48 8b 05 de ad be ef")
    assert pat.exact == bytes.fromhex("488b05deadbeef")
    assert pat.anchor == pat.exact
    assert pat.anchor_offset == 0
    assert pat.checks == ()
    assert pat.mask_checks == ()
    assert pat.length == 7


def test_all_wildcards_and_invalid_hex() -> None:
    with pytest.raises(ValueError, match="all_wildcards"):
        compile_hex_pattern("?? ?? ??")
    with pytest.raises(ValueError, match="odd_hex"):
        compile_hex_pattern("4? 8")
    with pytest.raises(ValueError, match="pattern_length"):
        compile_hex_pattern("")
    with pytest.raises(ValueError, match="pattern_length"):
        compile_hex_pattern("?? " * 4097)
    for bad in ("zz ??", "4z ??", "?z ??", "-? ??", "?+ ??"):
        with pytest.raises(ValueError):
            compile_hex_pattern(bad)


def test_nibble_wildcard_matching_and_non_matching() -> None:
    pat_hi = compile_hex_pattern("4? 8b")
    assert pat_hi.mask_checks == ((0, 0xF0, 0x40),)
    assert pat_hi.anchor == b"\x8b"
    assert pat_hi.anchor_offset == 1

    assert find_byte_pattern(b"\x40\x8b", pat_hi, 0, 2) == 0
    assert find_byte_pattern(b"\x4f\x8b", pat_hi, 0, 2) == 0
    assert find_byte_pattern(b"\x48\x8b", pat_hi, 0, 2) == 0
    assert find_byte_pattern(b"\x50\x8b", pat_hi, 0, 2) == -1
    assert find_byte_pattern(b"\x3f\x8b", pat_hi, 0, 2) == -1

    pat_lo = compile_hex_pattern("?f 20 03 d5")
    assert pat_lo.mask_checks == ((0, 0x0F, 0x0F),)
    assert pat_lo.anchor == b"\x20\x03\xd5"
    assert pat_lo.anchor_offset == 1

    assert find_byte_pattern(b"\x1f\x20\x03\xd5", pat_lo, 0, 4) == 0
    assert find_byte_pattern(b"\xdf\x20\x03\xd5", pat_lo, 0, 4) == 0
    assert find_byte_pattern(b"\x1e\x20\x03\xd5", pat_lo, 0, 4) == -1
    assert find_byte_pattern(b"\x1f\x20\x03\xd4", pat_lo, 0, 4) == -1


def test_nibble_mixed_and_boundary_cases() -> None:
    pat = compile_hex_pattern("0? ?? ?f de ad")
    buf = b"\x00\x00\x00\x00\x0a\x99\x3f\xde\xad\x01"
    assert find_byte_pattern(buf, pat, 0, len(buf)) == 4
    # Start right at the match and end right at the match boundary.
    assert find_byte_pattern(buf, pat, 4, 9) == 4
    # Truncated by 1 byte on either side must miss.
    assert find_byte_pattern(buf, pat, 5, len(buf)) == -1
    assert find_byte_pattern(buf, pat, 4, 8) == -1

    # Nibble-only pattern (no full exact byte to anchor mmap.find).
    nibble_only = compile_hex_pattern("4? ?f")
    assert nibble_only.anchor == b""
    assert find_byte_pattern(b"\x3f\x1f\x4a\x2f", nibble_only, 0, 4) == 2
    assert find_byte_pattern(b"\x4a\x2e", nibble_only, 0, 2) == -1
    assert find_byte_pattern(b"\x4a", nibble_only, 0, 1) == -1


def test_nibble_overlapping_false_anchor_skips_correctly() -> None:
    pat = compile_hex_pattern("4? de ad")
    buf = b"\x50\xde\xad\x99\x4c\xde\xad"
    assert find_byte_pattern(buf, pat, 0, len(buf)) == 4


def test_rarity_anchor_selection() -> None:
    # Penalizes 0x00 run in favor of rarer 2-byte run.
    p_zero = compile_hex_pattern("00 00 00 00 ?? ?? de ad")
    assert p_zero.anchor == b"\xde\xad"
    assert p_zero.anchor_offset == 6
    assert p_zero.checks == ((0, 0), (1, 0), (2, 0), (3, 0))

    # Penalizes 0xff run in favor of rarer 1-byte anchor.
    p_ff = compile_hex_pattern("ff ff ff ff ff ff ?? ?? de")
    assert p_ff.anchor == b"\xde"
    assert p_ff.anchor_offset == 8

    # Penalizes common x86-64 prologue/REX/opcode run (0x48, 0x8b, 0x89, 0x0f, 0xe8).
    p_x86 = compile_hex_pattern("48 8b 89 0f e8 ?? ?? 9a 7c")
    assert p_x86.anchor == b"\x9a\x7c"
    assert p_x86.anchor_offset == 7

    # Tie-breaking: equal rarity and equal length picks earliest index.
    p_tie = compile_hex_pattern("de ad ?? be ef")
    assert p_tie.anchor == b"\xde\xad"
    assert p_tie.anchor_offset == 0

    # Tie-breaking: longer run wins when rarity per byte is equal.
    p_len = compile_hex_pattern("11 22 ?? 33 44 55")
    assert p_len.anchor == b"\x33\x44\x55"
    assert p_len.anchor_offset == 3


def test_search_bytes_in_mirror_with_nibble_pattern(tmp_path: Path) -> None:
    payload = b"\x00" * 16 + b"\x41\xaa\x1f\x20\x03\xd5" + b"\xff" * 16 + b"\x4e\xbb\x9f\x20\x03\xd5"
    bin_path = tmp_path / "nibble.mcp_mem.bin"
    bin_path.write_bytes(payload)
    meta_path = _meta_path_for(bin_path)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(bin_path, meta_path, (MappedBlockMeta("10000000", len(payload), 0),), len(payload))
    try:
        pat = compile_hex_pattern("4? ?? ?f 20 03 d5")
        res = search_bytes_in_mirror(mirror, pat, start_address=None, max_results=10, scan_limit=1024)
        assert res is not None
        assert res["matches"] == ["10000010", "10000026"]
        assert res["truncated"] is False
    finally:
        mirror.close()


def test_rarity_anchor_benchmark_prints_honest_numbers() -> None:
    # Synthetic buffer dominated by 0x00 and 0xff with a single rare match near the end.
    buf = (b"\x00\x00\x00\x00\xff\xff\x00\x00" * 65_536) + b"\x00\x00\x00\x00\x12\x34\xde\xad"
    pattern_text = "00 00 00 00 ?? ?? de ad"

    new_pat = compile_hex_pattern(pattern_text)
    assert new_pat.anchor == b"\xde\xad"

    # Legacy strategy: longest exact run picks b"\x00\x00\x00\x00" at offset 0.
    old_pat = BytePattern(
        length=8,
        exact=None,
        anchor=b"\x00\x00\x00\x00",
        anchor_offset=0,
        checks=((6, 0xDE), (7, 0xAD)),
    )

    expected = len(buf) - 8
    assert find_byte_pattern(buf, old_pat, 0, len(buf)) == expected
    assert find_byte_pattern(buf, new_pat, 0, len(buf)) == expected

    t0 = time.perf_counter()
    for _ in range(5):
        assert find_byte_pattern(buf, old_pat, 0, len(buf)) == expected
    old_ms = (time.perf_counter() - t0) * 1000.0 / 5

    t1 = time.perf_counter()
    for _ in range(5):
        assert find_byte_pattern(buf, new_pat, 0, len(buf)) == expected
    new_ms = (time.perf_counter() - t1) * 1000.0 / 5

    speedup = old_ms / new_ms if new_ms > 0 else float("inf")
    print(f"\n[bench] 512KB 0x00/0xff buffer, pattern={pattern_text!r}: old={old_ms:.3f}ms new={new_ms:.3f}ms speedup={speedup:.1f}x")
    assert new_ms < old_ms
