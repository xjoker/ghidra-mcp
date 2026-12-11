"""持久化 Zstd/zlib 磁盘反编译缓存契约测试。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import decompile_cache, search_index
from ghidra_mcp.cache_policy import DiskCacheBudget
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis as analysis_mod
from ghidra_mcp.tools.analysis import register_analysis_tools


def test_decompile_cache_path_derivation(tmp_path: Path) -> None:
    assert (
        decompile_cache.decompile_cache_path(tmp_path / "target.mcp_index.sqlite3")
        == tmp_path / "target.mcp_decomp.sqlite3"
    )
    assert (
        decompile_cache.decompile_cache_path(tmp_path / "app.v1.2.mcp_index.sqlite3")
        == tmp_path / "app.v1.2.mcp_decomp.sqlite3"
    )
    assert (
        decompile_cache.decompile_cache_path(tmp_path / "custom.sqlite3")
        == tmp_path / "custom.mcp_decomp.sqlite3"
    )


def test_zstd_and_zlib_roundtrip_and_persistence_across_fresh_connections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "proj.mcp_decomp.sqlite3"
    sample_c = "int foo(int x) {\n" + ("    x += 1;\n" * 64) + "    return x;\n}\n"

    # Non-existent DB returns None without creating a file.
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=True,
            generation=0,
        )
        is None
    )
    assert not db_path.exists()

    # 1. Default codec (zstd when zstandard is installed).
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=True,
        generation=0,
        c_text=sample_c,
    )
    assert db_path.is_file()

    # Verify schema, WAL mode, and codec via an independent fresh sqlite3 connection.
    with sqlite3.connect(str(db_path)) as raw_conn:
        journal_mode = raw_conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        row = raw_conn.execute(
            "SELECT entry_point, max_instructions, objc_resolved, generation, payload, codec, updated_at "
            "FROM entries WHERE entry_point = '0x1000'"
        ).fetchone()
        assert row is not None
        assert row[0] == "0x1000"
        assert row[2] == 1
        assert row[3] == 0
        expected_codec = "zstd" if decompile_cache._zstd is not None else "zlib"
        assert row[5] == expected_codec
        assert len(row[4]) < len(sample_c.encode("utf-8"))
        assert isinstance(row[6], float)

    # Simulate restart by closing cached thread-local connections.
    decompile_cache.close_thread_connections()
    loaded = decompile_cache.get_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=True,
        generation=0,
    )
    assert loaded == sample_c

    # 2. Force transparent zlib fallback when zstandard is unavailable.
    monkeypatch.setattr(decompile_cache, "_zstd", None)
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x2000",
        max_instructions=50_000,
        objc_resolved=False,
        generation=3,
        c_text="void bar(void) { /* zlib */ }",
    )
    with sqlite3.connect(str(db_path)) as raw_conn:
        codec = raw_conn.execute(
            "SELECT codec FROM entries WHERE entry_point = '0x2000'"
        ).fetchone()[0]
        assert codec == "zlib"

    decompile_cache.close_thread_connections()
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x2000",
            max_instructions=50_000,
            objc_resolved=False,
            generation=3,
        )
        == "void bar(void) { /* zlib */ }"
    )

    # Key isolation: different max_instructions or objc_resolved must miss.
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x2000",
            max_instructions=None,
            objc_resolved=False,
            generation=3,
        )
        is None
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x2000",
            max_instructions=50_000,
            objc_resolved=True,
            generation=3,
        )
        is None
    )


def test_generation_invalidation_and_overwrite(tmp_path: Path) -> None:
    db_path = tmp_path / "gen.mcp_decomp.sqlite3"
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x401000",
        max_instructions=None,
        objc_resolved=False,
        generation=1,
        c_text="int v1(void) { return 1; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x401000",
            max_instructions=None,
            objc_resolved=False,
            generation=1,
        )
        == "int v1(void) { return 1; }"
    )
    # Generation bump invalidates the cached entry automatically.
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x401000",
            max_instructions=None,
            objc_resolved=False,
            generation=2,
        )
        is None
    )
    # Overwriting with new generation replaces the row in place (no duplicate PKs).
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x401000",
        max_instructions=None,
        objc_resolved=False,
        generation=2,
        c_text="int v2(void) { return 2; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x401000",
            max_instructions=None,
            objc_resolved=False,
            generation=2,
        )
        == "int v2(void) { return 2; }"
    )
    with sqlite3.connect(str(db_path)) as raw_conn:
        count = raw_conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        assert count == 1


def test_thread_safe_concurrent_puts_and_gets(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.mcp_decomp.sqlite3"

    def _worker(idx: int) -> str | None:
        ep = f"0x{0x10000 + idx:x}"
        text = f"int fn_{idx}(void) {{ return {idx}; }}"
        decompile_cache.put_cached_decompile(
            db_path,
            entry_point=ep,
            max_instructions=None,
            objc_resolved=False,
            generation=0,
            c_text=text,
        )
        return decompile_cache.get_cached_decompile(
            db_path,
            entry_point=ep,
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(32)))

    for idx, res in enumerate(results):
        assert res == f"int fn_{idx}(void) {{ return {idx}; }}"


def test_corrupt_or_unwritable_cache_is_non_fatal(tmp_path: Path) -> None:
    corrupt_db = tmp_path / "corrupt.mcp_decomp.sqlite3"
    corrupt_db.write_bytes(b"not a valid sqlite database")

    assert (
        decompile_cache.get_cached_decompile(
            corrupt_db,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )
    # Writing to a corrupt file or a directory path must not raise.
    decompile_cache.put_cached_decompile(
        corrupt_db,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int x(void) {}",
    )
    dir_as_db = tmp_path / "is_a_dir.mcp_decomp.sqlite3"
    dir_as_db.mkdir()
    decompile_cache.put_cached_decompile(
        dir_as_db,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int x(void) {}",
    )
    assert (
        decompile_cache.get_cached_decompile(
            dir_as_db,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )


def test_decompile_function_uses_disk_cache_across_restarts_and_respects_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prog_id = f"decomp-disk-test-{tmp_path.name}"
    index_path = tmp_path / "sample.mcp_index.sqlite3"
    expected_decomp_db = tmp_path / "sample.mcp_decomp.sqlite3"

    native_calls: list[tuple[str, int | None]] = []
    version = {"n": 1}

    @contextmanager
    def _fake_decompiled(
        _program: Any,
        function: Any,
        _timeout: int,
        *,
        max_instructions: int | None = None,
        workspace: Any = None,
        program_id: str | None = None,
    ):
        native_calls.append((str(function.getEntryPoint()), max_instructions))
        c_code = f"int main_v{version['n']}(void) {{ return {version['n']}; }}"
        yield SimpleNamespace(
            getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: c_code)
        )

    monkeypatch.setattr(analysis_mod, "decompiled", _fake_decompiled)

    def _make_registry() -> Any:
        fn = SimpleNamespace(
            getName=lambda: "main",
            getEntryPoint=lambda: "0x100001000",
        )
        api = SimpleNamespace(
            getCurrentProgram=lambda: object(),
            toAddr=lambda a: a,
            getFunctionContaining=lambda _a: fn,
        )
        mem_cache: dict[tuple[str, str], Any] = {}

        class _FakeWorkspace:
            def get(self, _pid: str) -> Any:
                return api

            def resolve_objc_messages(self, _pid: str, _fn: Any, *, timeout_seconds: int = 30) -> bool:
                return False

            def search_index_path(self, _pid: str) -> Path:
                return index_path

            def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
                k = (pid, key)
                if k not in mem_cache:
                    mem_cache[k] = loader()
                return mem_cache[k]

        reg = ToolRegistry()
        register_analysis_tools(reg, _FakeWorkspace())  # type: ignore[arg-type]
        return {item.name: item.handler for item in reg.enabled_tools()}["decompile_function"]

    # 1. Cold start: in-memory miss + disk miss -> calls native decompiled() and persists to disk.
    fn1 = _make_registry()
    out1 = fn1(prog_id, "0x100001000")
    assert out1["c"] == "int main_v1(void) { return 1; }"
    assert len(native_calls) == 1
    assert expected_decomp_db.is_file()

    # 2. Simulated restart: brand new registry/workspace (empty in-memory cache) + closed SQLite conns.
    decompile_cache.close_thread_connections()
    version["n"] = 2
    fn2 = _make_registry()
    out2 = fn2(prog_id, "0x100001000")
    assert out2["c"] == "int main_v1(void) { return 1; }"
    assert len(native_calls) == 1  # Hit disk cache without invoking native decompiler!

    # 3. Generation bump invalidates disk cache and triggers fresh native decompile.
    search_index.bump_program_generation(prog_id)
    fn3 = _make_registry()
    out3 = fn3(prog_id, "0x100001000")
    assert out3["c"] == "int main_v2(void) { return 2; }"
    assert len(native_calls) == 2

    # 4. Subsequent restart hits the updated generation-2 entry on disk.
    decompile_cache.close_thread_connections()
    version["n"] = 3
    fn4 = _make_registry()
    out4 = fn4(prog_id, "0x100001000")
    assert out4["c"] == "int main_v2(void) { return 2; }"
    assert len(native_calls) == 2


def test_disk_cache_budget_accounts_and_evicts_decomp_sqlite_groups(tmp_path: Path) -> None:
    old_decomp = tmp_path / "old.mcp_decomp.sqlite3"
    old_wal = tmp_path / "old.mcp_decomp.sqlite3-wal"
    old_shm = tmp_path / "old.mcp_decomp.sqlite3-shm"
    active_decomp = tmp_path / "active.mcp_decomp.sqlite3"

    old_decomp.write_bytes(b"d" * (40 * 1024 * 1024))
    old_wal.write_bytes(b"w" * 4096)
    old_shm.write_bytes(b"s" * 4096)
    active_decomp.write_bytes(b"a" * (40 * 1024 * 1024))

    os.utime(old_decomp, (1000, 1000))
    os.utime(active_decomp, (2000, 2000))

    budget = DiskCacheBudget(tmp_path, max_bytes=64 * 1024 * 1024, min_free_bytes=0)
    stats_before = budget.stats()
    assert stats_before["files"] == 2
    assert stats_before["used_gb"] > 0.0

    evicted = budget.enforce(protected=(active_decomp,))
    assert evicted == 1
    assert not old_decomp.exists()
    assert not old_wal.exists()
    assert not old_shm.exists()
    assert active_decomp.exists()


def test_schema_ddl_executes_once_per_db_file_and_not_per_write(tmp_path: Path) -> None:
    db_path = tmp_path / "ddl_once.mcp_decomp.sqlite3"
    decompile_cache.close_thread_connections()

    # First write creates the DB and initializes schema once.
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int f0(void) { return 0; }",
    )
    st = db_path.stat()
    assert (st.st_dev, st.st_ino) in decompile_cache._INITIALIZED_DBS

    # Subsequent writes on the cached connection must NOT re-execute CREATE TABLE DDL.
    conns = getattr(decompile_cache._THREAD_LOCAL, "conns")
    _, cached_conn = conns[str(db_path)]
    traced: list[str] = []
    cached_conn.set_trace_callback(traced.append)
    try:
        for idx in range(1, 6):
            decompile_cache.put_cached_decompile(
                db_path,
                entry_point=f"0x{0x1000 + idx:x}",
                max_instructions=None,
                objc_resolved=False,
                generation=0,
                c_text=f"int f{idx}(void) {{ return {idx}; }}",
            )
    finally:
        cached_conn.set_trace_callback(None)

    assert not any("CREATE TABLE" in sql.upper() for sql in traced)
    assert not any("JOURNAL_MODE" in sql.upper() for sql in traced)

    # After closing thread connections, reopening the same initialized DB also skips DDL.
    decompile_cache.close_thread_connections()
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x2000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int f_reopen(void) { return 42; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x2000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        == "int f_reopen(void) { return 42; }"
    )

    # If the file is deleted and recreated, schema DDL runs again cleanly.
    decompile_cache.close_thread_connections()
    db_path.unlink()
    for suffix in ("-wal", "-shm"):
        sidecar = db_path.with_name(db_path.name + suffix)
        if sidecar.exists():
            sidecar.unlink()
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x3000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int f_recreated(void) { return 99; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x3000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        == "int f_recreated(void) { return 99; }"
    )


def test_max_thread_conns_capped_at_4(tmp_path: Path) -> None:
    assert decompile_cache._MAX_THREAD_CONNS == 4
    decompile_cache.close_thread_connections()

    opened_conns: list[sqlite3.Connection] = []
    for idx in range(6):
        db_path = tmp_path / f"cap_{idx}.mcp_decomp.sqlite3"
        decompile_cache.put_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
            c_text=f"int c{idx}(void) {{ return {idx}; }}",
        )
        conns = getattr(decompile_cache._THREAD_LOCAL, "conns")
        opened_conns.append(conns[str(db_path)][1])

    conns = getattr(decompile_cache._THREAD_LOCAL, "conns")
    assert len(conns) == 4
    for evicted in opened_conns[:2]:
        with pytest.raises(sqlite3.ProgrammingError):
            evicted.execute("SELECT 1")
    for live in opened_conns[2:]:
        assert live.execute("SELECT 1").fetchone() == (1,)
