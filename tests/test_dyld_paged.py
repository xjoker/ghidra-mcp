"""Tests for lazy offset/limit pagination in dyld.images."""

from __future__ import annotations

from pathlib import Path
import struct
from uuid import UUID

import pytest

from ghidra_mcp import dyld

HEADER_SIZE = 0x200
SAMPLE_IMAGES = [
    ("/usr/lib/libobjc.A.dylib", 0x180000000),
    ("/System/Library/Frameworks/Foundation.framework/Foundation", 0x181000000),
    ("/System/Library/Frameworks/Security.framework/Security", 0x182000000),
    ("/System/Library/Frameworks/UIKit.framework/UIKit", 0x183000000),
    ("/usr/lib/system/libsystem_c.dylib", 0x184000000),
    ("/usr/lib/system/libdispatch.dylib", 0x185000000),
]


def _build_cache(path: Path, entries: list[tuple[str, int]], *, corrupt_indices: set[int] | None = None) -> dyld.DyldCacheInfo:
    head = bytearray(HEADER_SIZE)
    head[:16] = b"dyld_v1   arm64e\0"[:16]
    table_offset = HEADER_SIZE
    pool_offset = table_offset + 32 * len(entries)
    table = bytearray()
    pool = bytearray()
    for idx, (install_path, address) in enumerate(entries):
        if corrupt_indices and idx in corrupt_indices:
            path_off = 0x7FFF_FFFF  # Intentionally out of bounds
        else:
            path_off = pool_offset + len(pool)
            pool.extend(install_path.encode("utf-8") + b"\0")
        table.extend(struct.pack("<QQQII", address, 0, 0, path_off, 0))
    struct.pack_into("<I", head, 0x10, HEADER_SIZE)
    head[0x58:0x68] = UUID(int=42).bytes
    struct.pack_into("<II", head, 0x1C0, table_offset, len(entries))
    path.write_bytes(bytes(head) + bytes(table) + bytes(pool))
    return dyld.parse_cache(path)


def test_images_default_and_paged_windows(tmp_path: Path) -> None:
    cache_path = tmp_path / "dyld_shared_cache_arm64e"
    info = _build_cache(cache_path, SAMPLE_IMAGES)

    # Default signature remains 100% backward compatible.
    assert dyld.images(cache_path, info) == SAMPLE_IMAGES
    assert dyld.images(cache_path, info, offset=0, limit=None) == SAMPLE_IMAGES

    # Positional and keyword forms.
    assert dyld.images(cache_path, info, 1, 2) == SAMPLE_IMAGES[1:3]
    assert dyld.images(cache_path, info, offset=2, limit=3) == SAMPLE_IMAGES[2:5]
    assert dyld.images(cache_path, info, offset=4, limit=10) == SAMPLE_IMAGES[4:]
    assert dyld.images(cache_path, info, offset=0, limit=0) == []
    assert dyld.images(cache_path, info, offset=len(SAMPLE_IMAGES), limit=5) == []
    assert dyld.images(cache_path, info, offset=len(SAMPLE_IMAGES) + 10, limit=5) == []


def test_images_lazy_window_skips_decoding_outside_page(tmp_path: Path) -> None:
    cache_path = tmp_path / "dyld_shared_cache_arm64e"
    info = _build_cache(cache_path, SAMPLE_IMAGES, corrupt_indices={0, 1, 5})

    # Full enumeration decodes index 0 and fails.
    with pytest.raises(dyld.DyldError, match="镜像路径超出文件末尾"):
        dyld.images(cache_path, info)

    # Requesting only [2, 5) never decodes indices 0, 1, or 5.
    page = dyld.images(cache_path, info, offset=2, limit=3)
    assert page == SAMPLE_IMAGES[2:5]


def test_images_invalid_args_and_empty_or_truncated(tmp_path: Path) -> None:
    cache_path = tmp_path / "dyld_shared_cache_arm64e"
    info = _build_cache(cache_path, SAMPLE_IMAGES)

    with pytest.raises(ValueError, match="offset"):
        dyld.images(cache_path, info, offset=-1)
    with pytest.raises(ValueError, match="limit"):
        dyld.images(cache_path, info, limit=-1)

    empty_path = tmp_path / "empty_cache"
    empty_info = _build_cache(empty_path, [])
    assert dyld.images(empty_path, empty_info) == []
    assert dyld.images(empty_path, empty_info, offset=0, limit=10) == []

    # Truncated image table still fails when decoding a non-empty window.
    trunc_path = tmp_path / "trunc_cache"
    trunc_path.write_bytes(cache_path.read_bytes()[:HEADER_SIZE + 16])
    trunc_info = dyld.parse_cache(trunc_path)
    with pytest.raises(dyld.DyldError, match="镜像表超出文件末尾"):
        dyld.images(trunc_path, trunc_info, offset=0, limit=1)
