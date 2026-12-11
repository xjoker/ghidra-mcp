from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import threading
import time
from typing import Any, Iterator

import pytest

from ghidra_mcp import cache_policy
from ghidra_mcp.cache_policy import CacheLimits, GlobalDecompilerPool
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.hardware import build_hardware_profile
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace

_GIB = 1024 * 1024 * 1024
_HTTP = {
    "public_url": "https://mcp.example",
    "auth_token": "test-token-0123456789012345678901",
}


class _FakeProgram:
    def __init__(self, name: str) -> None:
        self._name = name
        self.changed = False

    def getName(self) -> str:
        return self._name

    def isChanged(self) -> bool:
        return self.changed

    def save(self, _comment: str, _monitor: Any) -> None:
        self.changed = False


class _FakeApi:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program


class _FakeLockException(RuntimeError):
    pass


class LockException(_FakeLockException):
    pass


class _LifecycleFakePyGhidra:
    """Fake pyghidra supporting .gpr/.lock tracking, LockException injection, and close hooks."""

    def __init__(self) -> None:
        self.started = False
        self.open_projects: set[str] = set()
        self.lock_failures_remaining: dict[str, int] = {}
        self.on_close_enter: threading.Event | None = None
        self.allow_close_finish: threading.Event | None = None
        self.overlap_detected = False
        self.open_calls: list[str] = []
        self.restore_calls: list[str] = []

    def start(self, *, install_dir: Path) -> object:
        self.started = True
        return install_dir

    def task_monitor(self, _timeout: int = 0) -> object:
        return object()

    @contextmanager
    def _program_context_factory(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        **_extra: Any,
    ) -> Iterator[_FakeApi]:
        assert project_location is not None and project_name is not None
        self.open_calls.append(project_name)
        yield from self._enter_project(project_location, project_name, binary.name)

    @contextmanager
    def _existing_project_context_factory(
        self,
        *,
        project_location: Path,
        project_name: str,
    ) -> Iterator[_FakeApi]:
        self.restore_calls.append(project_name)
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        yield from self._enter_project(project_location, project_name, project_name)

    def _enter_project(
        self, project_location: Path, project_name: str, label: str
    ) -> Iterator[_FakeApi]:
        if project_name in self.open_projects:
            self.overlap_detected = True
            raise LockException("Unable to lock project! (concurrent open)")
        remaining = self.lock_failures_remaining.get(project_name, 0)
        if remaining > 0:
            self.lock_failures_remaining[project_name] = remaining - 1
            raise LockException(f"Unable to lock project! {project_name}")
        (project_location / f"{project_name}.gpr").write_text("gpr", encoding="utf-8")
        lock_file = project_location / f"{project_name}.lock"
        lock_file.write_text("locked", encoding="utf-8")
        self.open_projects.add(project_name)
        try:
            yield _FakeApi(_FakeProgram(label))
        finally:
            if self.on_close_enter is not None:
                self.on_close_enter.set()
            if self.allow_close_finish is not None:
                self.allow_close_finish.wait(timeout=5.0)
            self.open_projects.discard(project_name)
            lock_file.unlink(missing_ok=True)


def _make_install_dir(tmp_path: Path) -> Path:
    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2.0\n", encoding="utf-8")
    return install_dir


def test_close_holds_project_lock_until_context_exit_preventing_open_race(tmp_path: Path) -> None:
    fake = _LifecycleFakePyGhidra()
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        max_open_programs=0,
        program_idle_seconds=0,
    )
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"ELF-race-test")

    pid = workspace.open(binary, analyze=False)

    fake.on_close_enter = threading.Event()
    fake.allow_close_finish = threading.Event()
    close_done = threading.Event()
    reopen_result: list[str] = []
    errors: list[BaseException] = []

    def _run_close() -> None:
        try:
            workspace.close(pid)
        except BaseException as exc:
            errors.append(exc)
        finally:
            close_done.set()

    def _run_reopen() -> None:
        try:
            opened = workspace.open_program(binary, analyze=False)
            reopen_result.append(opened.program_id)
        except BaseException as exc:
            errors.append(exc)

    t_close = threading.Thread(target=_run_close)
    t_close.start()
    assert fake.on_close_enter.wait(2.0), "close did not reach context.__exit__"

    # While close() is mid-context.__exit__ (holding project lock), open_program must wait.
    t_open = threading.Thread(target=_run_reopen)
    t_open.start()
    time.sleep(0.05)
    assert not reopen_result, "open_program must wait until close() finishes context.__exit__"

    fake.allow_close_finish.set()
    t_close.join(2.0)
    t_open.join(2.0)

    assert not errors
    assert close_done.is_set()
    assert fake.overlap_detected is False
    assert reopen_result == [pid]
    workspace.close_all()


def test_sweep_stale_project_locks_preserves_service_lock_and_open_projects(tmp_path: Path) -> None:
    fake = _LifecycleFakePyGhidra()
    projects = tmp_path / "projects"
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        max_open_programs=0,
        program_idle_seconds=0,
    )
    binary = tmp_path / "open.bin"
    binary.write_bytes(b"open-binary")
    pid = workspace.open(binary, analyze=False)
    open_project_name = workspace._programs[pid].project_key[1]

    service_lock = projects / ".ghidra-mcp.lock"
    stale_lock = projects / "crashed_proj.lock"
    stale_tilde = projects / "crashed_proj.lock~"
    service_lock.write_text("service", encoding="utf-8")
    stale_lock.write_text("stale", encoding="utf-8")
    stale_tilde.write_text("stale~", encoding="utf-8")

    removed = workspace.sweep_stale_project_locks()

    assert removed == 2
    assert not stale_lock.exists()
    assert not stale_tilde.exists()
    assert service_lock.exists(), ".ghidra-mcp.lock must never be unlinked"
    assert (projects / f"{open_project_name}.lock").exists(), "open project lock must survive"
    workspace.close_all()


def test_create_service_sweeps_stale_project_locks_after_storage_lock(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, Settings
    from ghidra_mcp.service import create_service

    install_dir = _make_install_dir(tmp_path)
    storage_root = tmp_path / "projects"
    storage_root.mkdir()
    stale_lock = storage_root / "orphaned.lock"
    stale_tilde = storage_root / "orphaned.lock~"
    stale_lock.write_text("stale", encoding="utf-8")
    stale_tilde.write_text("stale~", encoding="utf-8")

    svc = create_service(
        Settings(install_dir=install_dir, storage_root=storage_root, **_HTTP),
        pyghidra_module=_LifecycleFakePyGhidra(),
    )
    try:
        assert not stale_lock.exists()
        assert not stale_tilde.exists()
        assert (storage_root / ".ghidra-mcp.lock").exists()

        # A second service failing StorageRootLock must not sweep any locks created by the owner.
        active_lock = storage_root / "in_use_by_owner.lock"
        active_lock.write_text("owner", encoding="utf-8")
        with pytest.raises(ConfigurationError):
            create_service(
                Settings(install_dir=install_dir, storage_root=storage_root, **_HTTP),
                pyghidra_module=_LifecycleFakePyGhidra(),
            )
        assert active_lock.exists()
    finally:
        svc.shutdown()


def test_open_and_restore_retry_once_on_stale_lock_exception(tmp_path: Path) -> None:
    fake = _LifecycleFakePyGhidra()
    projects = tmp_path / "projects"
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        max_open_programs=0,
        program_idle_seconds=0,
    )
    binary = tmp_path / "retry.bin"
    binary.write_bytes(b"retry-binary")

    from ghidra_mcp.runtime import _content_project_name, file_sha256

    project_name = _content_project_name(file_sha256(binary))
    stale_lock = projects / f"{project_name}.lock"
    stale_tilde = projects / f"{project_name}.lock~"
    stale_lock.write_text("stale", encoding="utf-8")
    stale_tilde.write_text("stale~", encoding="utf-8")
    fake.lock_failures_remaining[project_name] = 1

    opened = workspace.open_program(binary, analyze=False)
    assert opened.reused is False
    assert fake.open_calls == [project_name, project_name]
    assert not stale_tilde.exists()

    # Evict and test _restore_from_manifest single retry on LockException
    workspace.close(opened.program_id, evict=True)
    stale_lock.write_text("stale2", encoding="utf-8")
    stale_tilde.write_text("stale2~", encoding="utf-8")
    fake.lock_failures_remaining[project_name] = 1

    restored = workspace.restore_program(opened.program_id)
    assert restored.program_id == opened.program_id
    assert restored.reused is False
    assert fake.restore_calls == [project_name, project_name]
    assert not stale_tilde.exists()

    # If LockException persists past the single retry, it must propagate.
    workspace.close(opened.program_id, evict=True)
    fake.lock_failures_remaining[project_name] = 2
    with pytest.raises(LockException):
        workspace.restore_program(opened.program_id)

    workspace.close_all()


def test_lru_eviction_skips_busy_and_auto_reopens_evicted_program(tmp_path: Path) -> None:
    fake = _LifecycleFakePyGhidra()
    projects = tmp_path / "projects"
    locks = ProgramLocks()
    analyzing: set[str] = set()
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        max_open_programs=2,
        program_idle_seconds=0,
        program_locks=locks,
        is_analysis_active=lambda pid: pid in analyzing,
    )
    bin_a = tmp_path / "a.bin"
    bin_b = tmp_path / "b.bin"
    bin_c = tmp_path / "c.bin"
    bin_d = tmp_path / "d.bin"
    for idx, path in enumerate((bin_a, bin_b, bin_c, bin_d)):
        path.write_bytes(f"binary-{idx}".encode())

    pid_a = workspace.open(bin_a, analyze=False)
    time.sleep(0.005)
    pid_b = workspace.open(bin_b, analyze=False)
    time.sleep(0.005)
    # Touch A so B becomes the LRU program
    workspace.get(pid_a)
    time.sleep(0.005)

    # Opening C at capacity=2 evicts B (not explicitly closed)
    pid_c = workspace.open(bin_c, analyze=False)
    assert workspace.contains(pid_a)
    assert not workspace.contains(pid_b)
    assert workspace.contains(pid_c)
    assert workspace.cache_stats()["programs"]["evictions"] == 1

    # Transparent auto-reopen restores B on get() without needing program_open!
    api_b = workspace.get(pid_b)
    assert api_b is not None
    assert workspace.contains(pid_b)
    # Restoring B at capacity=2 evicted A (oldest of {A, C})
    assert not workspace.contains(pid_a)
    assert workspace.contains(pid_c)

    # Now hold a read lock on C and mark B as analyzing -> opening D must skip both and not block!
    analyzing.add(pid_b)
    with locks.hold_read(pid_c):
        pid_d = workspace.open(bin_d, analyze=False)
        assert workspace.contains(pid_b)
        assert workspace.contains(pid_c)
        assert workspace.contains(pid_d)

    analyzing.discard(pid_b)
    workspace.close_all()


def test_reap_idle_programs_evicts_expired_unlocked_only(tmp_path: Path) -> None:
    fake = _LifecycleFakePyGhidra()
    locks = ProgramLocks()
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        max_open_programs=0,
        program_idle_seconds=60.0,
        program_locks=locks,
    )
    try:
        bin_a = tmp_path / "idle_a.bin"
        bin_b = tmp_path / "idle_b.bin"
        bin_a.write_bytes(b"idle-a")
        bin_b.write_bytes(b"idle-b")
        pid_a = workspace.open(bin_a, analyze=False)
        pid_b = workspace.open(bin_b, analyze=False)

        now = time.monotonic()
        workspace._programs[pid_a].last_used = now - 120.0
        workspace._programs[pid_b].last_used = now - 120.0

        with locks.hold_read(pid_b):
            evicted = workspace.reap_idle_programs(now=now)
        assert evicted == 1
        assert not workspace.contains(pid_a)
        assert workspace.contains(pid_b)

        # Evicted program A transparently auto-reopens on get()
        assert workspace.get(pid_a) is not None
        assert workspace.contains(pid_a)
    finally:
        workspace.close_all()


def test_hardware_profile_buffer_mgr_total_mb_and_jvm_arg() -> None:
    p16 = build_hardware_profile(effective_cpus=4, memory_bytes=16 * _GIB)
    assert p16.ghidra_buffer_mgr_mb == 262
    assert p16.ghidra_buffer_mgr_total_mb == int(8 * 1024 * 0.18)
    assert f"-Dghidra.mcp.db.cache.total.mb={p16.ghidra_buffer_mgr_total_mb}" in p16.jvm_extra_args()
    assert p16.summary()["ghidra_buffer_mgr_total_mb"] == p16.ghidra_buffer_mgr_total_mb

    p88 = build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB)
    assert p88.ghidra_buffer_mgr_total_mb == int(31 * 1024 * 0.18)
    assert f"-Dghidra.mcp.db.cache.total.mb={p88.ghidra_buffer_mgr_total_mb}" in p88.jvm_extra_args()

    p128 = build_hardware_profile(effective_cpus=64, memory_bytes=128 * _GIB)
    assert p128.ghidra_buffer_mgr_total_mb == 8192
    assert "-Dghidra.mcp.db.cache.total.mb=8192" in p128.jvm_extra_args()


def test_cache_limits_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    profile = build_hardware_profile(effective_cpus=16, memory_bytes=32 * _GIB)
    monkeypatch.setattr(cache_policy, "detect_hardware_profile", lambda: profile)
    for key in (
        "GHIDRA_MCP_DECOMPILER_IDLE_SECONDS",
        "GHIDRA_MCP_DECOMPILER_MAX_USES",
        "GHIDRA_MCP_MAX_OPEN_PROGRAMS",
        "GHIDRA_MCP_PROGRAM_IDLE_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)

    limits = CacheLimits.from_env()
    assert limits.decompiler_idle_seconds == 120
    assert limits.decompiler_max_uses == 200
    assert limits.max_open_programs == 8  # 32 GiB // 4
    assert limits.program_idle_seconds == 1800

    monkeypatch.setenv("GHIDRA_MCP_MAX_OPEN_PROGRAMS", "0")
    monkeypatch.setenv("GHIDRA_MCP_PROGRAM_IDLE_SECONDS", "0")
    monkeypatch.setenv("GHIDRA_MCP_DECOMPILER_MAX_USES", "50")
    overridden = CacheLimits.from_env()
    assert overridden.max_open_programs == 0
    assert overridden.program_idle_seconds == 0
    assert overridden.decompiler_max_uses == 50


def test_global_decompiler_pool_recycles_after_max_uses() -> None:
    class _FakeDecompiler:
        def __init__(self) -> None:
            self.disposed = False

        def dispose(self) -> None:
            self.disposed = True

    pool = GlobalDecompilerPool(max_total=2, max_uses=3)
    assert pool.stats()["idle_seconds"] == 120
    assert pool.stats()["max_uses"] == 3

    d = _FakeDecompiler()
    # Use 1
    assert pool.checkout("p1", None) is None
    assert pool.checkin("p1", None, d) is True
    assert d.disposed is False

    # return_idle (e.g. after flushCache) must not consume a use
    with pool._lock:
        entry_id = pool._by_key[("p1", None)].pop()
        pool._by_key.pop(("p1", None), None)
        entry = pool._idle.pop(entry_id)
    assert pool.return_idle("p1", None, entry.decompiler) is True

    # Use 2
    assert pool.checkout("p1", None) is d
    assert pool.checkin("p1", None, d) is True
    assert d.disposed is False

    # Use 3 -> hits max_uses=3 -> recycled & disposed
    assert pool.checkout("p1", None) is d
    assert pool.checkin("p1", None, d) is False
    assert d.disposed is True
    stats = pool.stats()
    assert stats["recycled"] == 1
    assert stats["idle"] == 0
    assert stats["in_use"] == 0
    assert pool.checkout("p1", None) is None
    pool.release_slot()


def test_resolve_cache_paths_and_objc_metadata_call_jni_outside_workspace_lock(
    tmp_path: Path,
) -> None:
    entered_jni = threading.Event()
    release_jni = threading.Event()
    target_program = _FakeProgram("jni-test")

    class _BlockingApi:
        def getCurrentProgram(self) -> _FakeProgram:
            entered_jni.set()
            assert release_jni.wait(2.0), "timed out waiting for release_jni"
            return target_program

    fake = _LifecycleFakePyGhidra()
    runtime = GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        max_open_programs=0,
        program_idle_seconds=0,
    )
    from ghidra_mcp.runtime import _ProgramRecord

    class _NoopCtx:
        def __exit__(self, *_args: object) -> None:
            return None

    workspace._programs["prog-jni"] = _ProgramRecord(
        path=None,
        context=_NoopCtx(),
        api=_BlockingApi(),
        project_key=(str(tmp_path / "projects"), "proj_jni"),
    )

    # 1. _resolve_cache_paths_for_program must NOT hold workspace._lock during getCurrentProgram()
    result_paths: list[tuple[Path | None, Path | None]] = []
    t1 = threading.Thread(
        target=lambda: result_paths.append(workspace._resolve_cache_paths_for_program(target_program))
    )
    t1.start()
    assert entered_jni.wait(2.0)
    # Another thread must be able to acquire workspace._lock without blocking!
    acquired = workspace._lock.acquire(blocking=False)
    if acquired:
        workspace._lock.release()
    release_jni.set()
    t1.join(2.0)
    assert acquired is True, "_resolve_cache_paths_for_program held _lock across getCurrentProgram()"
    assert result_paths and result_paths[0][0] is not None

    # 2. cached_objc_metadata must NOT hold workspace._lock during getCurrentProgram()
    entered_jni.clear()
    release_jni.clear()
    loaded: list[object] = []
    t2 = threading.Thread(
        target=lambda: loaded.append(
            workspace.cached_objc_metadata(target_program, lambda _p: {"ok": True})
        )
    )
    t2.start()
    assert entered_jni.wait(2.0)
    acquired2 = workspace._lock.acquire(blocking=False)
    if acquired2:
        workspace._lock.release()
    release_jni.set()
    t2.join(2.0)
    assert acquired2 is True, "cached_objc_metadata held _lock across getCurrentProgram()"
    assert loaded
    workspace.close_all()
