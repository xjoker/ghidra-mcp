"""tracemalloc peak-live-heap regression tests for hostile inputs in pure-Python parsers."""

from __future__ import annotations

import gzip
import io
from pathlib import Path
import struct
import tracemalloc
import zipfile

import pytest

from ghidra_mcp import archives, dex, dyld, formats, objc_chained

MAX_PEAK_BYTES = 8 * 1024 * 1024  # 8 MiB peak live heap ceiling per hostile input.
EXPECTED_PARSE_ERRORS = (
    ValueError,
    OSError,
    struct.error,
    dyld.DyldError,
    dex.DexError,
    archives.ArchiveError,
    zipfile.BadZipFile,
)


def _run_bounded(fn, *args, expected_errors=EXPECTED_PARSE_ERRORS, allow_return: bool = False):
    """Run ``fn(*args)`` under tracemalloc and verify both exception type and peak heap."""
    tracemalloc.start()
    exc: BaseException | None = None
    result = None
    try:
        result = fn(*args)
    except expected_errors as err:
        exc = err
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    assert peak < MAX_PEAK_BYTES, f"peak live heap {peak} exceeded {MAX_PEAK_BYTES} bytes"
    if not allow_return and exc is None:
        pytest.fail(f"expected parse error from {fn.__name__}, got {result!r}")
    return result


# ---- dyld.py -------------------------------------------------------------------------------


def test_dyld_hostile_inputs_bounded_heap(tmp_path: Path) -> None:
    truncated = tmp_path / "trunc.dyld"
    truncated.write_bytes(b"dyld_v1  arm64e\x00" + b"\x00" * 16)
    _run_bounded(dyld.parse_cache, truncated)

    huge_images = tmp_path / "huge_images.dyld"
    buf = bytearray(0x200)
    buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<I", buf, dyld._OFF_MAPPING, 0x200)
    struct.pack_into("<II", buf, dyld._OFF_IMAGES, 0x200, 0xFFFFFFFF)
    huge_images.write_bytes(bytes(buf))
    _run_bounded(dyld.parse_cache, huge_images)

    huge_subcaches = tmp_path / "huge_sub.dyld"
    buf = bytearray(0x200)
    buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<I", buf, dyld._OFF_MAPPING, 0x200)
    struct.pack_into("<II", buf, dyld._OFF_SUBCACHE_ARRAY, 0x100, 0xFFFFFFFF)
    huge_subcaches.write_bytes(bytes(buf))
    _run_bounded(dyld.parse_cache, huge_subcaches)

    oob_table = tmp_path / "oob_table.dyld"
    buf = bytearray(0x200)
    buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<I", buf, dyld._OFF_MAPPING, 0x200)
    struct.pack_into("<II", buf, dyld._OFF_IMAGES, 0x1F0, 100)
    oob_table.write_bytes(bytes(buf))
    info = _run_bounded(dyld.parse_cache, oob_table, allow_return=True)
    assert info is not None
    _run_bounded(dyld.images, oob_table, info)

    unterminated = tmp_path / "unterm.dyld"
    buf = bytearray(0x200 + 32 * 4)
    buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<I", buf, dyld._OFF_MAPPING, 0x200)
    struct.pack_into("<II", buf, dyld._OFF_IMAGES, 0x200, 4)
    for i in range(4):
        struct.pack_into("<QQQII", buf, 0x200 + i * 32, 0x1000, 0, 0, 0x200 + 4 * 32 - 1, 0)
    buf[-1] = ord("A")
    unterminated.write_bytes(bytes(buf))
    info2 = _run_bounded(dyld.parse_cache, unterminated, allow_return=True)
    assert info2 is not None
    _run_bounded(dyld.images, unterminated, info2)


# ---- dex.py --------------------------------------------------------------------------------


def test_dex_hostile_inputs_bounded_heap() -> None:
    _run_bounded(dex.native_methods, b"dex\n035\x00" + b"\x00" * 32)

    for field_off in (0x38, 0x40, 0x48, 0x58, 0x60):
        buf = bytearray(0x70)
        buf[0:8] = b"dex\n035\x00"
        struct.pack_into("<II", buf, 0x24, 0x70, 0x12345678)
        struct.pack_into("<II", buf, field_off, 0x7FFFFFFF, 0x70)
        _run_bounded(dex.native_methods, bytes(buf))

    # class_data claiming 2^32 - 1 direct methods.
    buf = bytearray(0x90 + 16)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", buf, 0x24, 0x70, 0x12345678)
    struct.pack_into("<II", buf, 0x60, 1, 0x70)
    struct.pack_into("<8I", buf, 0x70, 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0x90, 0)
    buf[0x90 : 0x90 + 7] = b"\x00\x00\xff\xff\xff\xff\x0f"
    _run_bounded(dex.native_methods, bytes(buf))

    # Unterminated uleb128 in class_data.
    buf[0x90 : 0x90 + 6] = b"\x80" * 6
    _run_bounded(dex.native_methods, bytes(buf))


# ---- objc_chained.py -----------------------------------------------------------------------


def test_objc_chained_hostile_inputs_bounded_heap() -> None:
    # Truncated and huge starts_offset / starts_count headers.
    _run_bounded(objc_chained.parse_chained_fixups_segments, b"\x00" * 8, allow_return=True)
    huge_header = struct.pack("<7I", 0, 0xFFFFFFFF, 0, 0, 0, 0, 0)
    _run_bounded(objc_chained.parse_chained_fixups_segments, huge_header, allow_return=True)
    _run_bounded(objc_chained.parse_chained_fixups_pointer_format, huge_header, allow_return=True)

    # Hostile method list declaring huge entry count (0xFFFFFFFF) at a mapped VA.
    raw = struct.pack("<II", objc_chained.METHOD_LIST_IS_SMALL_FLAG | 12, 0xFFFFFFFF) + b"\x00" * 64
    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda va, n: raw[va - 0x1000 : va - 0x1000 + n] if 0x1000 <= va < 0x1000 + len(raw) else None,
        mapped_ranges=((0x1000, 0x1000 + len(raw)),),
        image_base=0x1000,
    )
    _run_bounded(objc_chained.parse_method_list, ctx, 0x1000, allow_return=True)

    # Self-looping / out-of-range pointer candidates.
    _run_bounded(
        objc_chained.decode_chained_pointer_candidates,
        0xFFFFFFFFFFFFFFFF,
        allow_return=True,
    )


# ---- formats.py ----------------------------------------------------------------------------


def test_formats_hostile_inputs_bounded_heap(tmp_path: Path) -> None:
    # Gzip bomb prefix: 16 MiB of zeros compressed to ~16 KiB.
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(b"\x00" * (16 * 1024 * 1024))
    gz_bytes = gz_buf.getvalue()

    samples = [
        b"",
        b"\xcf\xfa\xed\xfe" + b"\x00" * 4,
        b"\xca\xfe\xba\xbe" + struct.pack(">I", 0xFFFFFFFF) + b"\x00" * 32,
        b"\x7fELF\x02\x01" + b"\x00" * 8,
        b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0xFFFFFF00),
        b"dex\n035\x00",
        struct.pack("<4I", 4, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF) + b"{",
        b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack(">iiii", 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0),
        gz_bytes,
    ]
    for sample in samples:
        res = _run_bounded(formats.detect_bytes, sample, len(sample), allow_return=True)
        assert isinstance(res, formats.DetectedFormat)

    # Malformed ZIP64 locator pointing outside the file.
    bad_zip = tmp_path / "bad64.zip"
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    loc = struct.pack("<4sLQL", b"PK\x06\x07", 0, 0xFFFFFFFFFFFFFFFF, 1)
    bad_zip.write_bytes(loc + eocd)
    _run_bounded(formats.zip_directory_too_large, bad_zip, allow_return=True)
    _run_bounded(formats.detect_path, bad_zip, allow_return=True)


# ---- archives.py ---------------------------------------------------------------------------


def test_archives_hostile_inputs_bounded_heap(tmp_path: Path) -> None:
    # Build a valid zip containing a small member, then patch its central directory
    # declared uncompressed file_size to 10 GiB to simulate a bomb header.
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lib/arm64-v8a/libevil.so", b"\x7fELF" + b"\x00" * 64)

    data = bytearray(bomb_zip.read_bytes())
    cd_pos = data.find(b"PK\x01\x02")
    assert cd_pos >= 0
    struct.pack_into("<I", data, cd_pos + 24, 0xFFFFFFFF)  # uncompressed size ~4 GiB
    bomb_zip.write_bytes(bytes(data))

    def _read_bomb() -> bytes:
        with archives.open_zip(bomb_zip) as zf:
            return archives.read_member(zf, "lib/arm64-v8a/libevil.so", limit=1024 * 1024)

    def _copy_bomb() -> None:
        with archives.open_zip(bomb_zip) as zf:
            archives.copy_member(
                zf, "lib/arm64-v8a/libevil.so", tmp_path / "out.bin", limit=1024 * 1024
            )

    _run_bounded(_read_bomb)
    _run_bounded(_copy_bomb)

    # Completely corrupt file passed to open_zip / loadable_members.
    corrupt_zip = tmp_path / "corrupt.zip"
    corrupt_zip.write_bytes(b"PK\x03\x04" + b"\xff" * 64)
    _run_bounded(archives.open_zip, corrupt_zip)
    _run_bounded(archives.loadable_members, corrupt_zip, None)
