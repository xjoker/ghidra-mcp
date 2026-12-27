"""Clean-shutdown decompile cache seal, single-use consumption, and gen-0 crash safety tests."""

from __future__ import annotations

from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import decompile_cache, runtime as runtime_mod, search_index
from ghidra_mcp.runtime import ProgramWorkspace, WorkspaceError


class _FakeProgram:
    def __init__(self, *, name: str = "sample.bin", changed: bool = False) -> None:
        self._name = name
        self.changed = changed
        self.tx_count = 0
        self._options: dict[str, str] = {}

    def getName(self) -> str:
        return self._name

    def isChanged(self) -> bool:
        return self.changed

    def startTransaction(self, _desc: str) -> int:
        self.tx_count += 1
        return self.tx_count

    def endTransaction(self, _tx: int, _commit: bool) -> None:
        return None

    def getOptions(self, _name: str) -> Any:
        store = self._options
        return SimpleNamespace(
            getString=lambda k, d=None: store.get(k, d),
            setString=lambda k, v: store.__setitem__(k, str(v)),
        )

    def getFunctionManager(self) -> Any:
        return SimpleNamespace(getFunctionContaining=lambda _a: None)

    def getListing(self) -> Any:
        return SimpleNamespace(getDefinedDataContaining=lambda _a: None)


class _FakeContext:
    def __init__(self, api: Any) -> None:
        self._api = api
        self.entered = False
        self.exited = False
        self.exit_exc: tuple[Any, Any, Any] | None = None

    def __enter__(self) -> Any:
        self.entered = True
        return self._api

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.exited = True
        self.exit_exc = (exc_type, exc, tb)
        return False


class _FakeRuntime:
    def __init__(self, program: _FakeProgram) -> None:
        self.program = program
        self.contexts: list[_FakeContext] = []
        self.save_calls = 0

    def ensure_started(self) -> object:
        return object()

    def _make_api(self) -> Any:
        prog = self.program
        return SimpleNamespace(
            getCurrentProgram=lambda: prog,
            toAddr=lambda a: a,
        )

    def program_context(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        import_options: Any = None,
    ) -> _FakeContext:
        if project_location is not None and project_name:
            (project_location / f"{project_name}.gpr").write_text("gpr", encoding="utf-8")
        ctx = _FakeContext(self._make_api())
        self.contexts.append(ctx)
        return ctx

    def existing_project_context(
        self, *, project_location: Path, project_name: str
    ) -> _FakeContext:
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        ctx = _FakeContext(self._make_api())
        self.contexts.append(ctx)
        return ctx

    def save(self, _api: Any) -> None:
        self.save_calls += 1
        self.program.changed = False


def _simulate_process_restart(program_id: str) -> None:
    """Clear volatile in-memory generation and thread-local SQLite connections."""
    with search_index._PROGRAM_GEN_LOCK:
        search_index._PROGRAM_GENERATIONS.pop(program_id, None)
    decompile_cache.close_thread_connections()
    with decompile_cache._EPOCH_STATE_LOCK:
        decompile_cache._UNTRUSTED_PATHS.clear()
        decompile_cache._MIN_TRUSTED_EPOCHS.clear()


def test_seed_program_generation_monotonic() -> None:
    pid = "seed-gen-monotonic-test"
    with search_index._PROGRAM_GEN_LOCK:
        search_index._PROGRAM_GENERATIONS.pop(pid, None)
    try:
        assert search_index.get_program_generation(pid) == 0
        assert search_index.seed_program_generation(pid, 5) == 5
        assert search_index.get_program_generation(pid) == 5
        # Must never regress below existing generation.
        assert search_index.seed_program_generation(pid, 2) == 5
        assert search_index.seed_program_generation(pid, -1) == 5
        assert search_index.bump_program_generation(pid) == 6
        assert search_index.seed_program_generation(pid, 10) == 10
    finally:
        with search_index._PROGRAM_GEN_LOCK:
            search_index._PROGRAM_GENERATIONS.pop(pid, None)


def test_seal_and_single_use_consume_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "seal_roundtrip.mcp_decomp.sqlite3"
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=3,
        c_text="int clean_v3(void) { return 3; }",
    )

    # Mismatched / invalid generations refuse to seal.
    assert decompile_cache.seal_decompile_cache(db_path, 2) is False
    assert decompile_cache.seal_decompile_cache(db_path, -1) is False
    assert decompile_cache.seal_decompile_cache(db_path, True) is False  # type: ignore[arg-type]

    # Exact matching generation seals cleanly.
    assert decompile_cache.seal_decompile_cache(db_path, 3) is True
    with sqlite3.connect(str(db_path)) as raw:
        row = raw.execute("SELECT int_value FROM meta WHERE key = 'clean_generation'").fetchone()
        assert row == (3,)

    # First consume succeeds and durably deletes clean_generation.
    assert decompile_cache.consume_decompile_seal(db_path) == 3
    with sqlite3.connect(str(db_path)) as raw:
        row = raw.execute("SELECT int_value FROM meta WHERE key = 'clean_generation'").fetchone()
        assert row is None

    # Second consume is a single-use miss.
    assert decompile_cache.consume_decompile_seal(db_path) is None

    # Cached entry remains readable at generation 3.
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=3,
        )
        == "int clean_v3(void) { return 3; }"
    )


def test_seal_voided_by_put_invalidate_and_purge(tmp_path: Path) -> None:
    db_path = tmp_path / "seal_void.mcp_decomp.sqlite3"
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=2,
        c_text="int v2(void) { return 2; }",
    )
    assert decompile_cache.seal_decompile_cache(db_path, 2) is True

    # Any write voids the prior seal, even at the same generation.
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x2000",
        max_instructions=None,
        objc_resolved=False,
        generation=2,
        c_text="int other_v2(void) { return 22; }",
    )
    assert decompile_cache.consume_decompile_seal(db_path) is None

    # Re-seal, then invalidate: invalidation clears seal and blocks re-sealing.
    assert decompile_cache.seal_decompile_cache(db_path, 2) is True
    assert decompile_cache.invalidate_decompile_cache(db_path) is True
    assert decompile_cache.consume_decompile_seal(db_path) is None
    assert decompile_cache.seal_decompile_cache(db_path, 2) is False

    # Re-populate, seal, then purge via generation regression: purge clears seal.
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=4,
        c_text="int v4(void) { return 4; }",
    )
    assert decompile_cache.seal_decompile_cache(db_path, 4) is True
    decompile_cache._purge_stale_or_untrusted_db(db_path, 1)
    assert decompile_cache.consume_decompile_seal(db_path) is None


def test_consume_seal_quarantines_when_delete_commit_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "seal_fail_delete.mcp_decomp.sqlite3"
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=1,
        c_text="int f(void) { return 1; }",
    )
    assert decompile_cache.seal_decompile_cache(db_path, 1) is True

    real_conn = sqlite3.connect(str(db_path))

    class _FailingDeleteConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner
            self.in_transaction = False

        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
            if "DELETE FROM meta WHERE key = 'clean_generation'" in sql:
                raise sqlite3.OperationalError("disk I/O error")
            return self._inner.execute(sql, params)

        def commit(self) -> None:
            self._inner.commit()

        def rollback(self) -> None:
            self._inner.rollback()

        def close(self) -> None:
            self._inner.close()

    quarantined: list[Path] = []
    real_quarantine = decompile_cache.quarantine_decompile_cache

    def _spy_quarantine(path: Path | None) -> bool:
        if path is not None:
            quarantined.append(path)
        return real_quarantine(path)

    monkeypatch.setattr(decompile_cache, "_get_connection", lambda *_a, **_kw: _FailingDeleteConn(real_conn))
    monkeypatch.setattr(decompile_cache, "quarantine_decompile_cache", _spy_quarantine)

    try:
        assert decompile_cache.consume_decompile_seal(db_path) is None
        assert quarantined == [db_path]
        assert not db_path.exists()
    finally:
        real_conn.close()


def test_clean_close_and_restore_preserves_cache_across_simulated_restart(tmp_path: Path) -> None:
    binary = tmp_path / "target.bin"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 64)
    proj_dir = tmp_path / "projects"

    prog = _FakeProgram(name="target.bin", changed=False)
    rt = _FakeRuntime(prog)
    ws1 = ProgramWorkspace(rt, project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws1.open(binary, analyze=False)

    try:
        # Simulate a mutation + save (bumps generation to 1), then populate cache at gen 1.
        ws1.save(pid)
        gen_before = search_index.get_program_generation(pid)
        assert gen_before >= 1
        decomp_path = ws1.decompile_cache_path(pid)
        assert decomp_path is not None
        decompile_cache.put_cached_decompile(
            decomp_path,
            entry_point="0x401000",
            max_instructions=None,
            objc_resolved=False,
            generation=gen_before,
            c_text="int persisted_after_clean_close(void) { return 42; }",
        )
        # Clean close (isChanged == False) writes the single-use seal.
        ws1.close(pid)

        # Simulate full process restart: volatile generation map & connections wiped.
        _simulate_process_restart(pid)
        assert search_index.get_program_generation(pid) == 0

        ws2 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="target.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
        ws2.restore_program(pid)
        try:
            assert search_index.get_program_generation(pid) == gen_before
            hit = decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x401000",
                max_instructions=None,
                objc_resolved=False,
                generation=search_index.get_program_generation(pid),
            )
            assert hit == "int persisted_after_clean_close(void) { return 42; }"
        finally:
            # Simulate crash (do NOT call ws2.close) -> seal was already consumed!
            ws2._stop_program_reaper()

        _simulate_process_restart(pid)
        ws3 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="target.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
        ws3.restore_program(pid)
        try:
            assert search_index.get_program_generation(pid) == 0
            miss = decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x401000",
                max_instructions=None,
                objc_resolved=False,
                generation=search_index.get_program_generation(pid),
            )
            assert miss is None
        finally:
            ws3.close(pid)
    finally:
        ws1._stop_program_reaper()


def test_dirty_close_does_not_seal_and_invalidates_cache(tmp_path: Path) -> None:
    binary = tmp_path / "dirty.bin"
    binary.write_bytes(b"DIRTY_TEST_BINARY")
    proj_dir = tmp_path / "projects"

    prog = _FakeProgram(name="dirty.bin", changed=False)
    rt = _FakeRuntime(prog)
    ws1 = ProgramWorkspace(rt, project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws1.open(binary, analyze=False)
    decomp_path = ws1.decompile_cache_path(pid)
    assert decomp_path is not None

    decompile_cache.put_cached_decompile(
        decomp_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=search_index.get_program_generation(pid),
        c_text="int stale_dirty(void) { return 0; }",
    )
    # Mark program dirty before close -> close must invalidate + save, and NOT seal.
    prog.changed = True
    ws1.close(pid)
    assert rt.save_calls == 1
    assert decompile_cache.consume_decompile_seal(decomp_path) is None

    _simulate_process_restart(pid)
    ws2 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="dirty.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    ws2.restore_program(pid)
    try:
        assert (
            decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x1000",
                max_instructions=None,
                objc_resolved=False,
                generation=search_index.get_program_generation(pid),
            )
            is None
        )
    finally:
        ws2.close(pid)


def test_gen0_unsaved_edit_crash_never_serves_stale_cache(tmp_path: Path) -> None:
    """Regression test for the 6-state TLC gen-0 crash counterexample."""
    binary = tmp_path / "gen0_crash.bin"
    binary.write_bytes(b"GEN0_CRASH_BINARY")
    proj_dir = tmp_path / "projects"

    prog = _FakeProgram(name="gen0_crash.bin", changed=False)
    ws1 = ProgramWorkspace(_FakeRuntime(prog), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws1.open(binary, analyze=False)
    _simulate_process_restart(pid)  # Ensure gen starts at 0
    assert search_index.get_program_generation(pid) == 0

    decomp_path = ws1.decompile_cache_path(pid)
    assert decomp_path is not None

    # Unsaved in-memory mutation at gen=0, followed by decompile cache write at gen=0 (unsealed).
    prog.changed = True
    decompile_cache.put_cached_decompile(
        decomp_path,
        entry_point="0x401000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int stale_unsaved_b2(void) { return 999; }",
    )
    # Process crashes without calling ws1.close(pid).
    ws1._stop_program_reaper()
    _simulate_process_restart(pid)

    ws2 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="gen0_crash.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    ws2.restore_program(pid)
    try:
        # Unsealed gen-0 cache MUST have been fail-closed invalidated on restore!
        assert (
            decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x401000",
                max_instructions=None,
                objc_resolved=False,
                generation=0,
            )
            is None
        )
    finally:
        ws2.close(pid)


def test_open_program_never_honours_seal(tmp_path: Path) -> None:
    binary = tmp_path / "fresh_open.bin"
    binary.write_bytes(b"FRESH_OPEN_BINARY")
    proj_dir = tmp_path / "projects"

    ws1 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="fresh_open.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws1.open(binary, analyze=False)
    ws1.save(pid)
    gen_before = search_index.get_program_generation(pid)
    decomp_path = ws1.decompile_cache_path(pid)
    assert decomp_path is not None
    decompile_cache.put_cached_decompile(
        decomp_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=gen_before,
        c_text="int sealed_c(void) { return 7; }",
    )
    ws1.close(pid)
    _simulate_process_restart(pid)

    # Fresh open_program (honour=False) must NOT honour the seal and must invalidate the cache.
    ws2 = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="fresh_open.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid2 = ws2.open(binary, analyze=False)
    try:
        assert pid2 == pid
        assert search_index.get_program_generation(pid2) == 0
        assert (
            decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x1000",
                max_instructions=None,
                objc_resolved=False,
                generation=0,
            )
            is None
        )
    finally:
        ws2.close(pid2)


def test_open_and_restore_fail_closed_exits_context_when_invalidation_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "fail_closed.bin"
    binary.write_bytes(b"FAIL_CLOSED_BINARY")
    proj_dir = tmp_path / "projects"

    ws_seed = ProgramWorkspace(_FakeRuntime(_FakeProgram(name="fail_closed.bin")), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws_seed.open(binary, analyze=False)
    decomp_path = ws_seed.decompile_cache_path(pid)
    assert decomp_path is not None
    decompile_cache.put_cached_decompile(
        decomp_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int unsealed(void) { return 0; }",
    )
    ws_seed._stop_program_reaper()
    _simulate_process_restart(pid)

    monkeypatch.setattr(decompile_cache, "invalidate_decompile_cache", lambda _p: False)
    monkeypatch.setattr(decompile_cache, "quarantine_decompile_cache", lambda _p: False)

    rt_open = _FakeRuntime(_FakeProgram(name="fail_closed.bin"))
    ws_open = ProgramWorkspace(rt_open, project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError) as exc_open:
        ws_open.open(binary, analyze=False)
    assert str(tmp_path) not in str(exc_open.value)
    assert len(rt_open.contexts) == 1 and rt_open.contexts[0].exited is True
    assert not ws_open.contains(pid)

    rt_restore = _FakeRuntime(_FakeProgram(name="fail_closed.bin"))
    ws_restore = ProgramWorkspace(rt_restore, project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError) as exc_restore:
        ws_restore.restore_program(pid)
    assert str(tmp_path) not in str(exc_restore.value)
    assert len(rt_restore.contexts) == 1 and rt_restore.contexts[0].exited is True
    assert not ws_restore.contains(pid)


def test_materialize_seed_function_invalidates_decompile_cache_and_bumps_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "seed_mat.bin"
    binary.write_bytes(b"SEED_MAT_BINARY")
    proj_dir = tmp_path / "projects"

    prog = _FakeProgram(name="seed_mat.bin", changed=False)
    ws = ProgramWorkspace(_FakeRuntime(prog), project_location=proj_dir, program_idle_seconds=0)  # type: ignore[arg-type]
    pid = ws.open(binary, analyze=False)
    _simulate_process_restart(pid)

    try:
        decomp_path = ws.decompile_cache_path(pid)
        assert decomp_path is not None
        decompile_cache.put_cached_decompile(
            decomp_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
            c_text="int before_seed(void) { return 0; }",
        )
        fake_seed = SimpleNamespace(entry=0x1000, end=0x1020, name="FUN_1000", source="eh_frame")
        fake_catalog = SimpleNamespace(lookup_enclosing=lambda _a: fake_seed)
        fake_fn = SimpleNamespace(
            getEntryPoint=lambda: "0x1000",
            getName=lambda: "FUN_1000",
            getSignature=lambda: "void FUN_1000(void)",
            isExternal=lambda: False,
            isThunk=lambda: False,
        )
        monkeypatch.setattr(ws, "load_seed_catalog", lambda _pid: fake_catalog)
        monkeypatch.setattr(runtime_mod, "_run_materialize_commands", lambda _p, _e: fake_fn)

        gen_before = search_index.get_program_generation(pid)
        created = ws.materialize_seed_function(pid, 0x1000)
        assert created is fake_fn
        assert search_index.get_program_generation(pid) == gen_before + 1
        assert (
            decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x1000",
                max_instructions=None,
                objc_resolved=False,
                generation=gen_before,
            )
            is None
        )
    finally:
        ws.close(pid)
