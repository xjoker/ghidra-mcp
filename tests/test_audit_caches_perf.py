"""Regression tests for caches, memory mirror, xref, RTTI/JPype, and perf fixes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import mmap
import os
from pathlib import Path
import sqlite3
import sys
import threading
import types
from types import SimpleNamespace

import pytest

from ghidra_mcp import (
    decompile_cache as dc,
    memory_cache,
    pcode_emulator,
    rtti,
    search_index as si,
    xref_cache,
)
from ghidra_mcp.cache_policy import (
    BoundedArtifactCache,
    DiskCacheBudget,
    cleanup_dead_pid_temp_files,
)
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.runtime import (
    GhidraRuntime,
    ProgramWorkspace,
    _ProgramRecord,
    _ensure_program_instance_id,
    _optional_subtransaction,
)
from ghidra_mcp.tools import analysis, listing


class _DummyRuntime(GhidraRuntime):
    def __init__(self) -> None:
        self.saved = 0

    def save(self, api: object) -> None:
        self.saved += 1


@pytest.fixture
def ws(tmp_path: Path):
    w = ProgramWorkspace(_DummyRuntime(), project_location=tmp_path)
    api = SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace(isChanged=lambda: False))
    w._programs["p1"] = _ProgramRecord(
        path=tmp_path / "a.bin",
        context=nullcontext(api),
        api=api,
        project_key=(str(tmp_path), "proj"),
        source={},
    )
    yield w
    w._stop_program_reaper()
    w._decompiler_pool.dispose_all()


# ---------------------------------------------------------------------------
# H2: patch_memory_mirror clears const_prop_index: artifacts
# ---------------------------------------------------------------------------
def test_patch_memory_mirror_clears_const_prop_index_cache(ws: ProgramWorkspace) -> None:
    ws._artifact_cache.put(("p1", "const_prop_index:12345"), "stale_index")
    ws._artifact_cache.put(("p1", "other_artifact"), "keep_me")
    assert ws.patch_memory_mirror("p1", "00100000", 0, b"\x00\x00\x00\x00") is True
    assert ("p1", "const_prop_index:12345") not in ws._artifact_cache
    assert ("p1", "other_artifact") in ws._artifact_cache


# ---------------------------------------------------------------------------
# H3: save_after_rename invalidates search index if save raises
# ---------------------------------------------------------------------------
def test_save_after_rename_invalidates_search_index_on_save_failure(
    ws: ProgramWorkspace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tsv = tmp_path / "functions.tsv"
    tsv.write_text("00400010\tFUN_00400010\t0\t0\tvoid FUN_00400010(void)\n", encoding="utf-8")
    db = ws.search_index_path("p1")
    assert db is not None
    si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv)

    def _boom(_api: object) -> None:
        raise RuntimeError("disk unavailable")

    monkeypatch.setattr(ws.runtime, "save", _boom)
    with pytest.raises(RuntimeError, match="disk unavailable"):
        ws.save_after_rename(
            "p1",
            address="00400010",
            old_name="FUN_00400010",
            new_name="renamed_fn",
            is_function=True,
        )
    assert not db.exists()


# ---------------------------------------------------------------------------
# H5: Java-safe getBytes uses JArray(JByte) for JPype JObject instances
# ---------------------------------------------------------------------------
def test_read_memory_bytes_java_safe_uses_jarray_for_jpype_jobject(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeJObject:
        pass

    class _FakeJByteArray(bytearray):
        pass

    fake_jpype = types.ModuleType("jpype")
    fake_jpype.JObject = _FakeJObject  # type: ignore[attr-defined]
    fake_jpype.JByte = int  # type: ignore[attr-defined]
    fake_jpype.isJVMStarted = lambda: True  # type: ignore[attr-defined]
    fake_jpype.JArray = lambda _elem: (lambda n: _FakeJByteArray(n))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "jpype", fake_jpype)

    payload = bytes.fromhex("78563412efcdab90")

    class _FakeJavaMemory(_FakeJObject):
        def contains(self, _addr: object) -> bool:
            return True

        def getBytes(self, _addr: object, buf: object) -> int:
            # Simulate JPype: only fills JArray, leaves raw Python bytearray zeroed
            if isinstance(buf, _FakeJByteArray):
                buf[:] = payload[: len(buf)]
            return len(buf)  # type: ignore[arg-type]

        def getLong(self, _addr: object) -> int:
            raise AssertionError("should not fall back when JArray read succeeds")

    mem = _FakeJavaMemory()
    assert memory_cache.read_memory_bytes_java_safe(mem, object(), 8) == payload
    assert rtti._read_pointer(mem, object(), 8, big_endian=False) == 0x90ABCDEF12345678

    # pcode_emulator.read_original_memory also uses Java-safe path
    emu = object.__new__(pcode_emulator.GhidraEmulatorBackend)
    emu._mirror = None
    emu._program = SimpleNamespace(getMemory=lambda: mem)
    emu._to_addr = lambda a: a
    assert emu.read_original_memory(0x1000, 8) == payload


# ---------------------------------------------------------------------------
# H6: Memory mirror dirty marker rejects stale mirror on open
# ---------------------------------------------------------------------------
def test_memory_mirror_dirty_marker_rejects_stale_mirror_until_cleared(tmp_path: Path) -> None:
    bin_path = tmp_path / "p.mcp_mem.bin"
    start = type("A", (), {"__str__": lambda s: "00100000", "add": lambda s, _n: s})()
    block = SimpleNamespace(getStart=lambda: start, getSize=lambda: 8)
    api = SimpleNamespace(getBytes=lambda _a, n: b"\x11" * n)

    m = memory_cache.build_or_open_memory_mirror(bin_path, api, [block], bytes)
    m.close()
    assert memory_cache.open_existing_memory_mirror(bin_path) is not None

    memory_cache.mark_memory_mirror_dirty(bin_path)
    assert memory_cache.open_existing_memory_mirror(bin_path) is None

    memory_cache.clear_memory_mirror_dirty(bin_path)
    m2 = memory_cache.open_existing_memory_mirror(bin_path)
    assert m2 is not None
    m2.close()


# ---------------------------------------------------------------------------
# R2-M3: Paged memory search covers every address space in block order
# ---------------------------------------------------------------------------
def test_paged_memory_search_covers_multiple_address_spaces(tmp_path: Path) -> None:
    starts = ["00100000", ".comment::00000000", ".note::00000000"]
    data = b"\xde\xad\x00\x00"
    b = tmp_path / "x.mcp_mem.bin"
    m = tmp_path / "x.mcp_mem.meta.json"
    b.write_bytes(data * 3)
    m.write_text("{}", encoding="utf-8")
    blocks = tuple(
        MappedBlockMeta(
            start_text=s,
            size=4,
            file_offset=4 * i,
            space_name=s.split("::")[0] if "::" in s else "ram",
        )
        for i, s in enumerate(starts)
    )
    mirror = MemoryMirror(b, m, blocks, 12)
    found: list[str] = []
    cur: str | None = None
    try:
        for _ in range(10):
            res = memory_cache.search_bytes_in_mirror(
                mirror, b"\xde\xad", start_address=cur, max_results=1, scan_limit=1 << 20
            )
            assert res is not None
            found.extend(res["matches"])  # type: ignore[arg-type]
            cur = res["next_address"]  # type: ignore[assignment]
            if cur is None:
                break
    finally:
        mirror.close()
    assert found == starts


# ---------------------------------------------------------------------------
# M1-Python: 64-bit kernel address round-trip in xref_cache
# ---------------------------------------------------------------------------
def test_xref_cache_kernel_64bit_address_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "k.mcp_xrefs.bin"
    k_src, k_dst = 0xFFFFFFF007004000, 0xFFFFFFF007008000
    u_src, u_dst = 0x0000000100004000, 0x0000000100008000
    xref_cache.write_xref_cache(
        path,
        [(k_src, k_dst, xref_cache.KIND_CALL), (u_src, u_dst, xref_cache.KIND_READ)],
    )
    with xref_cache.XrefCache(path) as xc:
        to_k = xc.query_to(k_dst)
        assert len(to_k) == 1
        assert to_k[0].from_addr == k_src and to_k[0].to_addr == k_dst
        from_k = xc.query_from(k_src)
        assert len(from_k) == 1
        assert from_k[0].from_addr == k_src and from_k[0].to_addr == k_dst
        to_u = xc.query_to(u_dst)
        assert len(to_u) == 1
        assert to_u[0].from_addr == u_src and to_u[0].to_addr == u_dst


# ---------------------------------------------------------------------------
# M2, M3, M4, M8, P1-6, P2-1: search_index hardening & perf
# ---------------------------------------------------------------------------
def test_search_index_orphan_wal_corrupt_rebuild_and_meta_error(tmp_path: Path) -> None:
    tsv = tmp_path / "f.tsv"
    tsv.write_text("00400010\talpha\t0\t0\tvoid alpha(void)\n", encoding="utf-8")
    db = tmp_path / "p.mcp_index.sqlite3"
    orphan_wal = Path(f"{db}-wal")
    orphan_wal.write_bytes(b"stale wal garbage")

    # M2: orphan WAL removed before publish
    assert si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv) == 1
    assert not orphan_wal.exists() or orphan_wal.stat().st_size == 0

    # M8: update_function_name with signature & update_function_signature
    assert si.update_function_name(db, "00400010", "beta", signature="int beta(int)") is True
    rows = si.query_functions(db, offset=0, limit=10, contains="beta")
    assert rows[0]["name"] == "beta" and rows[0]["signature"] == "int beta(int)"
    assert si.update_function_signature(db, "00400010", "long beta(void)") is True
    rows = si.query_functions(db, offset=0, limit=10, contains="beta")
    assert rows[0]["signature"] == "long beta(void)"

    # M3: unreadable metadata returns False (not synced), missing file returns True
    db.write_bytes(b"corrupt sqlite bytes")
    si.invalidate_index(db)
    assert si.update_function_name(db, "00400010", "gamma") is False
    assert si.update_function_name(tmp_path / "missing.sqlite3", "00400010", "gamma") is True

    # M4: corrupt DB rebuilds cleanly via _atomic_build
    assert si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv) == 1
    assert si.query_functions(db, offset=0, limit=10, contains="alpha")[0]["name"] == "alpha"


def test_search_index_rebuild_truncates_wal_and_auto_hex_uses_prefix_index(tmp_path: Path) -> None:
    tsv = tmp_path / "f.tsv"
    tsv.write_text(
        "".join(f"{i:08x}\tFUN_{i:08x}\t0\t0\tvoid f()\n" for i in range(4096)),
        encoding="utf-8",
    )
    db = tmp_path / "p.mcp_index.sqlite3"
    si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv)

    # P1-6: non-exclusive rebuild truncates WAL and tolerates concurrent reader
    si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv)
    wal = Path(f"{db}-wal")
    assert not wal.exists() or wal.stat().st_size == 0
    reader = sqlite3.connect(db)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM functions").fetchone()
        assert si.build_domain_from_tsv(db, domain="functions", tsv_path=tsv) == 4096
    finally:
        reader.close()

    # P2-1: FUN_ prefix query uses idx_functions_auto_hex_name
    statements: list[str] = []
    conn = si._get_ro_connection(db)
    conn.set_trace_callback(statements.append)
    rows = si.query_functions(db, offset=0, limit=5000, contains="FUN_000001")
    conn.set_trace_callback(None)
    assert [r["name"] for r in rows] == [f"FUN_{i:08x}" for i in range(0x100, 0x200)]
    sql = next(s for s in statements if "UNION ALL" in s)
    plan = " ".join(str(r[3]) for r in conn.execute("EXPLAIN QUERY PLAN " + sql))
    assert "idx_functions_auto_hex_name" in plan


# ---------------------------------------------------------------------------
# M5 + P2-5: decompile_cache failed put rollback/eviction & skip unchanged meta
# ---------------------------------------------------------------------------
def test_decompile_cache_failed_put_releases_lock_and_repeat_put_skips_meta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "p.mcp_decomp.sqlite3"
    dc.put_cached_decompile(
        db, entry_point="1000", max_instructions=None, objc_resolved=False, generation=1, c_text="int a;"
    )

    # P2-5: repeat put with same generation/epoch skips meta writes
    statements: list[str] = []
    conn = dc._get_connection(db, create=True)
    assert conn is not None
    conn.set_trace_callback(statements.append)
    dc.put_cached_decompile(
        db, entry_point="1000", max_instructions=None, objc_resolved=False, generation=1, c_text="int b;"
    )
    conn.set_trace_callback(None)
    assert not any("INTO meta" in s for s in statements)
    assert dc.get_cached_decompile(
        db, entry_point="1000", max_instructions=None, objc_resolved=False, generation=1
    ) == "int b;"

    # M5: failed put rolls back and evicts connection so a second connection can write immediately
    real_get = dc._get_connection

    class _FailingCommitConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

        def commit(self) -> None:
            raise sqlite3.OperationalError("simulated commit failure")

    monkeypatch.setattr(dc, "_get_connection", lambda p, create=False: _FailingCommitConn(real_get(p, create=create)))
    dc.put_cached_decompile(
        db, entry_point="2000", max_instructions=None, objc_resolved=False, generation=1, c_text="int c;"
    )
    monkeypatch.setattr(dc, "_get_connection", real_get)

    other = sqlite3.connect(str(db), timeout=0.5, isolation_level=None)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.execute("ROLLBACK")
    finally:
        other.close()


# ---------------------------------------------------------------------------
# M6 / P1-3: mirror build protects other open programs
# ---------------------------------------------------------------------------
def test_mirror_build_protects_other_open_programs(tmp_path: Path) -> None:
    seen: list[Path] = []
    budget = SimpleNamespace(
        touch=lambda _p: None,
        enforce=lambda *, protected: seen.extend(protected),
    )
    start = type("A", (), {"__str__": lambda s: "1000", "add": lambda s, _n: s})()
    block = SimpleNamespace(getStart=lambda: start, getSize=lambda: 4)
    api = SimpleNamespace(getBytes=lambda _a, n: b"\0" * n)
    target, other = tmp_path / "a.mcp_mem.bin", tmp_path / "b.mcp_index.sqlite3"
    memory_cache.build_or_open_memory_mirror(
        target, api, [block], bytes, disk_budget=budget, protected_paths=lambda: [other]
    ).close()
    assert set(seen) == {target, other}


# ---------------------------------------------------------------------------
# M7: dead-PID tmp cleanup & _is_xref_cache_building ignores orphan tmp
# ---------------------------------------------------------------------------
def test_dead_pid_tmp_files_cleaned_and_xref_building_ignores_orphan(tmp_path: Path) -> None:
    xref_path = tmp_path / "prog.mcp_xrefs.bin"
    dead_tmp = tmp_path / "prog.mcp_xrefs.bin.tmp.99999999.1"
    live_tmp = tmp_path / f"other.mcp_mem.bin.tmp.{os.getpid()}.1"
    dead_tmp.write_bytes(b"orphan")
    live_tmp.write_bytes(b"active")

    fake_ws = SimpleNamespace(xref_cache_path=lambda _pid: xref_path)
    assert listing._is_xref_cache_building(fake_ws, "p1") is False
    assert not dead_tmp.exists()

    dead_mem = tmp_path / "other.mcp_mem.bin.tmp.99999999.2"
    dead_mem.write_bytes(b"orphan")
    assert cleanup_dead_pid_temp_files(tmp_path) == 1
    assert not dead_mem.exists()
    assert live_tmp.exists()


# ---------------------------------------------------------------------------
# L6 & L7: lock retention & mmap failure closes fd
# ---------------------------------------------------------------------------
def test_invalidate_objc_caches_keeps_mirror_lock(ws: ProgramWorkspace) -> None:
    ws._memory_mirror_locks["p1"] = threading.RLock()
    orig_lock = ws._memory_mirror_locks["p1"]
    ws._invalidate_objc_caches("p1", refresh_objc_state=False)
    assert ws._memory_mirror_locks.get("p1") is orig_lock


def test_memory_mirror_closes_file_if_mmap_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_path = tmp_path / "x.mcp_mem.bin"
    meta_path = tmp_path / "x.mcp_mem.meta.json"
    bin_path.write_bytes(b"\x00" * 16)
    meta_path.write_text("{}", encoding="utf-8")

    opened_files: list[object] = []
    real_open = Path.open

    def _track_open(self: Path, *a, **kw):
        fh = real_open(self, *a, **kw)
        if self == bin_path:
            opened_files.append(fh)
        return fh

    monkeypatch.setattr(Path, "open", _track_open)
    monkeypatch.setattr(mmap, "mmap", lambda *a, **kw: (_ for _ in ()).throw(OSError("mmap failed")))

    with pytest.raises(OSError, match="mmap failed"):
        MemoryMirror(bin_path, meta_path, (), 16)
    assert len(opened_files) == 1
    assert getattr(opened_files[0], "closed") is True


# ---------------------------------------------------------------------------
# P0-3: per-key artifact build locks don't serialize same-stripe distinct keys
# ---------------------------------------------------------------------------
def test_same_stripe_artifact_keys_run_concurrently(ws: ProgramWorkspace) -> None:
    n = len(ws._artifact_build_locks)
    first = "k0"
    second = next(
        f"k{i}" for i in range(1, 100_000) if hash(("p1", f"k{i}")) % n == hash(("p1", first)) % n
    )
    barrier = threading.Barrier(2, timeout=5)

    def _load() -> int:
        barrier.wait()
        return 1

    with ThreadPoolExecutor(2) as ex:
        jobs = [ex.submit(ws.cached_artifact, "p1", k, _load) for k in (first, second)]
        assert [j.result(10) for j in jobs] == [1, 1]
    assert ws._artifact_inflight == {}


# ---------------------------------------------------------------------------
# P1-2, P1-5, P2-4: touch non-blocking, mtime preserved, artifact TTL & oversized put
# ---------------------------------------------------------------------------
def test_touch_preserves_mtime_and_does_not_block_on_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = tmp_path / "old.mcp_mem.bin"
    active = tmp_path / "active.mcp_mem.bin"
    old.write_bytes(b"x")
    active.write_bytes(b"y")
    os.utime(active, (1000, 1000))
    monkeypatch.setattr(DiskCacheBudget, "_TOUCH_THROTTLE_SECONDS", 0.0)
    budget = DiskCacheBudget(tmp_path, min_free_bytes=2**62)

    budget.touch(active)
    assert int(active.stat().st_mtime) == 1000
    assert budget._scan_groups()[-1][0] > 1000

    entered, release = threading.Event(), threading.Event()
    real_unlink = Path.unlink

    def _slow_unlink(self: Path, *a, **kw):
        if self == old:
            entered.set()
            assert release.wait(10)
        return real_unlink(self, *a, **kw)

    monkeypatch.setattr(Path, "unlink", _slow_unlink)
    with ThreadPoolExecutor(2) as ex:
        job = ex.submit(budget.enforce, protected=(active,))
        try:
            assert entered.wait(5)
            ex.submit(budget.touch, active).result(3)
        finally:
            release.set()
        assert job.result(5) == 1
    assert active.exists()


def test_artifact_cache_reap_expired_and_oversized_put_evicts_old() -> None:
    cache = BoundedArtifactCache(max_bytes=1 << 20, idle_seconds=10)
    cache.put(("p", "a"), "v", size_bytes=100, now=0)
    assert cache.reap_expired(now=11) == 1
    assert cache._used_bytes == 0
    cache.put(("p", "a"), "old", size_bytes=100, now=20)
    assert cache.put(("p", "a"), "new", size_bytes=2 << 20, now=21) is False
    assert ("p", "a") not in cache and cache._used_bytes == 0


# ---------------------------------------------------------------------------
# Rust #3: chunked exact byte search respects cancel_event on no-match buffer
# ---------------------------------------------------------------------------
def test_exact_byte_search_chunked_cancellation_on_no_match() -> None:
    buf = b"\x00" * (6 * 1024 * 1024)
    ev = threading.Event()
    ev.set()
    hits = list(memory_cache._iter_exact_matches(buf, b"\xde\xad\xbe\xef", 0, len(buf), cancel_event=ev))
    assert hits == []

    # Verify match spanning a 2 MiB chunk boundary is still found
    boundary = memory_cache._EXACT_FIND_CHUNK_BYTES
    data = bytearray(boundary + 64)
    data[boundary - 2 : boundary + 2] = b"\xde\xad\xbe\xef"
    hits2 = list(memory_cache._iter_exact_matches(bytes(data), b"\xde\xad\xbe\xef", 0, len(data)))
    assert hits2 == [boundary - 2]


# ---------------------------------------------------------------------------
# Coordinated runtime.py fixes: #8 H5, #8 H7, #9 w15r-H2
# ---------------------------------------------------------------------------
def test_find_open_by_project_key_skips_closing_program(ws: ProgramWorkspace) -> None:
    pk = ws._programs["p1"].project_key
    assert ws._find_open_by_project_key(pk) is not None
    ws._closing_program_ids.add("p1")
    assert ws._find_open_by_project_key(pk) is None
    ws._closing_program_ids.discard("p1")
    assert ws._find_open_by_project_key(pk) is not None


def test_optional_subtransaction_skips_nested_tx_when_outer_active() -> None:
    tx_calls: list[tuple[str, object]] = []

    class _FakeProg:
        def __init__(self, in_tx: bool) -> None:
            self._in_tx = in_tx

        def getCurrentTransactionInfo(self) -> object | None:
            return object() if self._in_tx else None

        def startTransaction(self, desc: str) -> int:
            tx_calls.append(("start", desc))
            return 1

        def endTransaction(self, tid: int, commit: bool) -> None:
            tx_calls.append(("end", commit))

    # Inside outer tx: exception must NOT start/abort a nested tx
    outer = _FakeProg(in_tx=True)
    with pytest.raises(RuntimeError):
        with _optional_subtransaction(outer, "sub"):
            raise RuntimeError("boom")
    assert tx_calls == []

    # Outside outer tx: opens and aborts its own tx normally
    standalone = _FakeProg(in_tx=False)
    with pytest.raises(RuntimeError):
        with _optional_subtransaction(standalone, "sub"):
            raise RuntimeError("boom")
    assert tx_calls == [("start", "sub"), ("end", False)]


def test_ensure_program_instance_id_fails_loud_and_persists_durably() -> None:
    stored: dict[str, str] = {}
    tx_events: list[str] = []

    class _FailingOpts:
        def getString(self, k: str, default: str | None = None) -> str | None:
            return stored.get(k, default)

        def setString(self, k: str, v: str) -> None:
            raise OSError("cannot write option")

    prog_fail = SimpleNamespace(getOptions=lambda _ns: _FailingOpts())
    with pytest.raises(OSError, match="cannot write option"):
        _ensure_program_instance_id(prog_fail, write_in_tx=True)

    class _GoodOpts:
        def getString(self, k: str, default: str | None = None) -> str | None:
            return stored.get(k, default)

        def setString(self, k: str, v: str) -> None:
            stored[k] = v

    prog_ok = SimpleNamespace(
        getOptions=lambda _ns: _GoodOpts(),
        startTransaction=lambda d: (tx_events.append(f"start:{d}"), 1)[1],
        endTransaction=lambda _t, ok: tx_events.append(f"end:{ok}"),
    )
    persisted_flag: list[bool] = []
    uid = _ensure_program_instance_id(prog_ok, persist=lambda: persisted_flag.append(True))
    assert stored["program_instance_id"] == uid
    assert persisted_flag == [True]
    assert tx_events == ["start:Persist program instance id", "end:True"]


# ---------------------------------------------------------------------------
# P0-2: decompile indirect-jump scan cached when complete, never cached when truncated
# ---------------------------------------------------------------------------
def test_decompile_indirect_jump_scan_cached_and_skips_truncated(
    ws: ProgramWorkspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.registry import ToolRegistry

    scan_calls: list[int] = []
    mod_state = {"mod": 1, "trunc": False}

    def _fake_scan(_prog, _fn, *, deadline=None, truncated_out=None):
        scan_calls.append(1)
        if mod_state["trunc"] and truncated_out is not None:
            truncated_out.append(True)
        return ["00401000"]

    monkeypatch.setattr(analysis, "_find_unresolved_indirect_jumps", _fake_scan)
    monkeypatch.setattr(ws, "resolve_objc_messages", lambda *a, **kw: False)
    fake_fn = SimpleNamespace(
        getEntryPoint=lambda: "00400000",
        getName=lambda: "f",
        getSignature=lambda: "void f()",
        isExternal=lambda: False,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 16),
    )
    prog = SimpleNamespace(
        getModificationNumber=lambda: mod_state["mod"],
        getListing=lambda: SimpleNamespace(getInstructions=lambda *a, **kw: ()),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionContaining=lambda _a: fake_fn,
            getFunctionAt=lambda _a: fake_fn,
        ),
    )
    ws._programs["p1"].api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda a: str(a),
        getFunctionContaining=lambda _a: fake_fn,
        getFunctionAt=lambda _a: fake_fn,
    )

    # Seed disk cache so decompile_function hits disk cache and goes straight to IBR scan
    db = ws.decompile_cache_path("p1")
    assert db is not None
    dc.put_cached_decompile(
        db,
        entry_point="00400000",
        max_instructions=None,
        objc_resolved=False,
        generation=si.get_program_generation("p1"),
        c_text="void f(void) { return; }\n",
    )

    reg = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(reg, ws)
    decompile_fn = reg.get("decompile_function").handler

    # 1. Complete scan runs once and is cached on second call
    r1 = decompile_fn("p1", "00400000")
    r2 = decompile_fn("p1", "00400000")
    assert r1["unresolved_indirect_branches"] == ["00401000"]
    assert r2["unresolved_indirect_branches"] == ["00401000"]
    assert len(scan_calls) == 1

    # 2. Modification number bump invalidates cached IBR scan
    mod_state["mod"] = 2
    decompile_fn("p1", "00400000")
    assert len(scan_calls) == 2

    # 3. Truncated scan is never cached
    mod_state["mod"] = 3
    mod_state["trunc"] = True
    r3 = decompile_fn("p1", "00400000")
    r4 = decompile_fn("p1", "00400000")
    assert r3.get("indirect_branch_scan_truncated") is True
    assert r4.get("indirect_branch_scan_truncated") is True
    assert len(scan_calls) == 4

