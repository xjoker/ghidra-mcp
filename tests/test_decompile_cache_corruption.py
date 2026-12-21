"""Regression tests ensuring corrupt rows in decompile_cache always miss cleanly."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import zlib

import pytest

from ghidra_mcp import decompile_cache


def _seed_db(db_path: Path) -> None:
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=1,
        c_text="int ok(void) { return 0; }\n",
    )
    decompile_cache.close_thread_connections()


def _overwrite_row(
    db_path: Path,
    *,
    entry_point: str = "0x1000",
    max_instructions: int = -1,
    objc_resolved: int = 0,
    generation: object = 1,
    payload: object = b"",
    codec: object = "zlib",
    relaxed_schema: bool = False,
) -> None:
    decompile_cache.close_thread_connections()
    with sqlite3.connect(str(db_path)) as conn:
        if relaxed_schema:
            conn.execute("DROP TABLE IF EXISTS entries")
            conn.execute(
                """
                CREATE TABLE entries (
                    entry_point TEXT,
                    max_instructions INT,
                    objc_resolved INT,
                    generation INT,
                    payload BLOB,
                    codec TEXT,
                    updated_at REAL
                )
                """
            )
        conn.execute(
            """
            INSERT OR REPLACE INTO entries (
                entry_point, max_instructions, objc_resolved,
                generation, payload, codec, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_point, max_instructions, objc_resolved, generation, payload, codec, 0.0),
        )
        conn.commit()


def _fetch(db_path: Path, *, generation: int = 1) -> str | None:
    return decompile_cache.get_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=generation,
    )


@pytest.mark.parametrize(
    ("payload", "codec"),
    [
        (b"not valid zstd frame", "zstd"),
        (b"\x28\xb5\x2f\xfd\x00", "zstd"),  # truncated zstd magic
        (zlib.compress(b"int x;"), "zstd"),  # codec mismatch
        (b"not valid zlib stream", "zlib"),
        (b"\x78\x9c\x03", "zlib"),  # truncated zlib stream
        (b"plain text", "zlib"),
        (b"\xff\xfe\xfd\xfc", "none"),  # invalid UTF-8
        (zlib.compress(b"\xff\xfe\xfd"), "zlib"),  # valid zlib, invalid UTF-8
        (b"int x;", "lz4"),  # unknown codec
        (b"int x;", ""),
        (b"int x;", "bogus"),
        (b"int x;", None),  # wrong codec type
        (b"int x;", 123),
        ("not-bytes", "none"),  # wrong payload type
        ("not-bytes", "zlib"),
        ("not-bytes", "zstd"),
        (42, "zlib"),
        (3.14, "zstd"),
        (None, "none"),
    ],
    ids=[
        "corrupt-zstd",
        "truncated-zstd",
        "zlib-labeled-zstd",
        "corrupt-zlib",
        "truncated-zlib",
        "plain-labeled-zlib",
        "invalid-utf8-none",
        "invalid-utf8-zlib",
        "unknown-codec-lz4",
        "empty-codec",
        "bogus-codec",
        "null-codec",
        "int-codec",
        "text-payload-none",
        "text-payload-zlib",
        "text-payload-zstd",
        "int-payload",
        "float-payload",
        "null-payload",
    ],
)
def test_corrupt_payload_or_codec_always_misses(
    tmp_path: Path, payload: object, codec: object
) -> None:
    db_path = tmp_path / "corrupt.mcp_decomp.sqlite3"
    _seed_db(db_path)
    _overwrite_row(
        db_path,
        generation=1,
        payload=payload,
        codec=codec,
        relaxed_schema=(payload is None or codec is None),
    )

    assert _fetch(db_path, generation=1) is None


@pytest.mark.parametrize(
    "bad_generation",
    [0, 2, -1, "1-corrupt", "not-an-int", b"bad", None],
    ids=["gen-0", "gen-2", "gen-neg", "str-prefix", "str-alpha", "blob-bad", "null"],
)
def test_corrupt_or_mismatched_generation_always_misses(
    tmp_path: Path, bad_generation: object
) -> None:
    db_path = tmp_path / "gen.mcp_decomp.sqlite3"
    _seed_db(db_path)
    _overwrite_row(
        db_path,
        generation=bad_generation,
        payload=zlib.compress(b"int stale(void) { return 99; }\n"),
        codec="zlib",
        relaxed_schema=(bad_generation is None),
    )

    assert _fetch(db_path, generation=1) is None


def test_corrupt_blob_numeric_generation_rejected_as_miss(tmp_path: Path) -> None:
    """Rejects BLOB b'1' that previously matched generation=1 via int(b'1')."""
    db_path = tmp_path / "gen_blob.mcp_decomp.sqlite3"
    _seed_db(db_path)
    _overwrite_row(
        db_path,
        generation=b"1",
        payload=zlib.compress(b"int stale(void) { return 99; }\n"),
        codec="zlib",
    )
    assert _fetch(db_path, generation=1) is None


@pytest.mark.parametrize(
    "bad_generation",
    [b"1", "1", 1.0, True],
    ids=["blob-1", "str-1", "float-1", "bool-true"],
)
def test_corrupt_non_int_generation_rejected_by_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_generation: object
) -> None:
    """Direct guard test ensuring non-int generation values (incl. bool/str/float/bytes) miss."""
    payload = zlib.compress(b"int stale(void) { return 99; }\n")

    class _FakeCursor:
        def fetchone(self) -> tuple[object, bytes, str]:
            return (bad_generation, payload, "zlib")

    class _FakeConn:
        def execute(self, _sql: str, _params: tuple[object, ...]) -> _FakeCursor:
            return _FakeCursor()

    monkeypatch.setattr(decompile_cache, "_get_connection", lambda *_args, **_kwargs: _FakeConn())
    assert _fetch(tmp_path / "fake.mcp_decomp.sqlite3", generation=1) is None


def test_corrupt_sqlite_files_and_missing_table_miss_cleanly(tmp_path: Path) -> None:
    garbage = tmp_path / "garbage.mcp_decomp.sqlite3"
    garbage.write_bytes(b"definitely not a sqlite database" * 16)
    assert _fetch(garbage) is None

    empty = tmp_path / "empty.mcp_decomp.sqlite3"
    empty.write_bytes(b"")
    assert _fetch(empty) is None

    wrong_schema = tmp_path / "wrong.mcp_decomp.sqlite3"
    with sqlite3.connect(str(wrong_schema)) as conn:
        conn.execute("CREATE TABLE other (id INT)")
        conn.commit()
    assert _fetch(wrong_schema) is None


def test_valid_write_recovers_corrupt_row(tmp_path: Path) -> None:
    db_path = tmp_path / "recover.mcp_decomp.sqlite3"
    _seed_db(db_path)
    _overwrite_row(db_path, generation="corrupt", payload="bad", codec=999)
    assert _fetch(db_path, generation=1) is None

    repaired = "int repaired(void) { return 1; }\n"
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=1,
        c_text=repaired,
    )
    decompile_cache.close_thread_connections()
    assert _fetch(db_path, generation=1) == repaired
