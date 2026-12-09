"""P0 预热协作取消、读写锁解耦与 SQLite 进度处理器中断契约测试。"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.prewarm import PreWarmCoordinator


def _wait_until(predicate: Any, *, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("timed out waiting for condition")


class _FakeWorkspace:
    def __init__(self, db_path: Path, program: Any) -> None:
        self._db_path = db_path
        self._program = program
        self._idx_lock = threading.Lock()

    def contains(self, _program_id: str) -> bool:
        return True

    def get(self, _program_id: str) -> Any:
        return SimpleNamespace(getCurrentProgram=lambda: self._program)

    def search_index_path(self, _program_id: str) -> Path:
        return self._db_path

    @contextmanager
    def search_index_lock(self, _program_id: str) -> Any:
        with self._idx_lock:
            yield


class _FakeAtomicBoolean:
    def __init__(self, initial: bool = False) -> None:
        self._value = initial
        self.changed = threading.Event()
        if initial:
            self.changed.set()

    def get(self) -> bool:
        return self._value

    def set(self, value: bool) -> None:
        self._value = bool(value)
        if self._value:
            self.changed.set()


def test_prewarm_decoupled_read_lock_allows_writer_during_phase_b_under_200ms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Phase A 释放 ProgramLocks.hold_read 后，长耗时 Phase B 绝不阻塞写者，且 cancel 及时收敛。"""

    locks = ProgramLocks()
    db_path = tmp_path / "prog.idx.sqlite3"
    workspace = _FakeWorkspace(db_path, program=SimpleNamespace())
    phase_b_entered = threading.Event()
    phase_b_cancelled = threading.Event()

    class _FastExporter:
        @staticmethod
        def exportFunctions(_program: Any, output_path: str, _cancelled: Any = None) -> int:
            Path(output_path).write_text("00401000\tmain\t0\t0\tint main()\n", encoding="utf-8")
            return 1

    def _slow_build_domain_from_tsv(
        _db_path: Path,
        *,
        domain: search_index.IndexDomain,
        tsv_path: Path,
        expected_fn_count: int | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        assert domain == "functions"
        assert tsv_path.is_file()
        assert expected_fn_count is None
        phase_b_entered.set()
        if cancel_event is not None and cancel_event.wait(timeout=5.0):
            phase_b_cancelled.set()
            raise search_index.IndexBuildCancelled("cancelled in slow phase B")
        return 1

    monkeypatch.setattr(search_index, "_load_exporter_class", lambda: _FastExporter)
    monkeypatch.setattr(search_index, "build_domain_from_tsv", _slow_build_domain_from_tsv)

    coord = PreWarmCoordinator(max_workers=2, program_locks=locks)
    try:
        def _warm_functions(cancel_event: threading.Event) -> object:
            return search_index.ensure_search_index(
                workspace,
                "prog-1",
                domain="functions",
                cancel_event=cancel_event,
                read_lock_factory=lambda: locks.hold_read("prog-1"),
            )

        assert coord.schedule(
            "prog-1",
            [("index:functions", _warm_functions)],
            hold_read_lock=False,
        )
        assert phase_b_entered.wait(timeout=2.0)

        # Phase B 仍在运行，但 ProgramLocks 读锁已释放：并发写者必须 < 200ms 拿到独占锁
        t0 = time.monotonic()
        with locks.hold("prog-1"):
            acquire_ms = (time.monotonic() - t0) * 1000.0
        assert acquire_ms < 200.0

        # 取消预热后 Phase B 协作退出
        cancel_t0 = time.monotonic()
        coord.cancel("prog-1")
        assert phase_b_cancelled.wait(timeout=0.2)
        _wait_until(lambda: coord.stats()["in_flight"] == 0, timeout=0.5)
        assert (time.monotonic() - cancel_t0) * 1000.0 < 200.0
        assert coord.stats()["failed"] == 0
        assert coord.stats()["cancelled"] >= 1
    finally:
        coord.shutdown()


def test_prewarm_cancel_mid_loop_releases_read_lock_for_writer_under_200ms() -> None:
    """持读锁的预热任务收到 cancel_event 后应迅速退出，让并发写者在 < 200ms 内拿到写锁。"""

    locks = ProgramLocks()
    started = threading.Event()
    coord = PreWarmCoordinator(max_workers=1, program_locks=locks)
    try:
        def _loop_task(cancel_event: threading.Event) -> None:
            started.set()
            while not cancel_event.is_set():
                cancel_event.wait(timeout=0.01)

        assert coord.schedule("prog-2", [("loop", _loop_task)], hold_read_lock=True)
        assert started.wait(timeout=2.0)

        writer_acquired_ms: list[float] = []

        def _writer() -> None:
            t0 = time.monotonic()
            with locks.hold("prog-2"):
                writer_acquired_ms.append((time.monotonic() - t0) * 1000.0)

        writer_thread = threading.Thread(target=_writer)
        writer_thread.start()
        time.sleep(0.01)
        coord.cancel("prog-2")
        writer_thread.join(timeout=2.0)

        assert len(writer_acquired_ms) == 1
        assert writer_acquired_ms[0] < 200.0
        _wait_until(lambda: coord.stats()["in_flight"] == 0)
        assert coord.stats()["cancelled"] >= 1
    finally:
        coord.shutdown()


def test_sqlite_progress_handler_aborts_new_db_build_cleanly(tmp_path: Path) -> None:
    """新建 DB 时，cancel_event 触发 SQLite progress_handler 中断，不留下半成品或损坏文件。"""

    db_path = tmp_path / "new.idx.sqlite3"
    tsv_path = tmp_path / "functions.tsv"
    rows = [
        f"{0x401000 + i:08x}\tcustom_symbol_func_{i:06d}\t0\t0\tvoid fn_{i}(void)\n"
        for i in range(40_000)
    ]
    tsv_path.write_text("".join(rows), encoding="utf-8")

    cancel_event = threading.Event()
    errors: list[BaseException] = []

    def _run_build() -> None:
        try:
            search_index.build_domain_from_tsv(
                db_path,
                domain="functions",
                tsv_path=tsv_path,
                cancel_event=cancel_event,
            )
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=_run_build)
    worker.start()
    time.sleep(0.01)
    cancel_event.set()
    worker.join(timeout=5.0)

    assert not worker.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], search_index.IndexBuildCancelled)
    assert not db_path.exists()
    assert list(tmp_path.glob("*.tmp.*")) == []


def test_sqlite_progress_handler_rolls_back_existing_db_without_corruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """已有 DB 增量构建第二域时，SQLite progress_handler 中断必须完整回滚且不破坏已有域。"""

    db_path = tmp_path / "existing.idx.sqlite3"
    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "00401000\talpha_entry\t0\t0\tvoid alpha_entry()\n"
        "00401040\tbeta_helper\t0\t0\tvoid beta_helper()\n",
        encoding="utf-8",
    )
    assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 2

    sym_tsv = tmp_path / "symbols.tsv"
    sym_rows = [
        f"sym_exported_name_{i:06d}\t{0x500000 + i:08x}\tLabel\tANALYSIS\t1\n"
        for i in range(30_000)
    ]
    sym_tsv.write_text("".join(sym_rows), encoding="utf-8")

    cancel_event = threading.Event()
    real_import_symbols = search_index._import_symbols

    def _import_then_cancel(
        conn: sqlite3.Connection,
        path: Path,
        *,
        cancel_event: threading.Event | None = None,
    ) -> int:
        # 让 TSV 导入完成，然后在 FTS5 SQLite 建索引阶段由 set_progress_handler 真正中断 SQLite VM！
        count = real_import_symbols(conn, path, cancel_event=None)
        if cancel_event is not None:
            cancel_event.set()
        return count

    monkeypatch.setattr(search_index, "_import_symbols", _import_then_cancel)

    with pytest.raises(search_index.IndexBuildCancelled) as exc_info:
        search_index.build_domain_from_tsv(
            db_path,
            domain="symbols",
            tsv_path=sym_tsv,
            cancel_event=cancel_event,
        )
    # 确认是由 SQLite OperationalError("interrupted") 触发的中断
    assert isinstance(exc_info.value.__cause__, sqlite3.OperationalError)
    assert "interrupted" in str(exc_info.value.__cause__).lower()

    # 校验数据库完整性与原有 functions 域完好无损，且 symbols 未留下脏状态
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        meta = dict(conn.execute("SELECT key, value FROM _meta").fetchall())
        assert meta.get("functions_built") == "1"
        assert meta.get("symbols_built") is None
        fn_count = conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        assert fn_count == 2
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "symbols" not in tables
        assert "symbols_fts" not in tables
    finally:
        conn.close()


def test_phase_a_cancel_bridges_to_java_atomic_boolean_and_skips_phase_b(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Phase A 导出期间设置 cancel_event，应实时置位 Java AtomicBoolean 并跳过 Phase B。"""

    locks = ProgramLocks()
    db_path = tmp_path / "bridge.idx.sqlite3"
    workspace = _FakeWorkspace(db_path, program=SimpleNamespace())
    fake_atomic = _FakeAtomicBoolean(False)
    phase_b_called = threading.Event()
    export_started = threading.Event()

    class _CancelAwareExporter:
        @staticmethod
        def exportStrings(_program: Any, _output_path: str, cancelled: Any) -> int:
            export_started.set()
            assert cancelled is fake_atomic
            assert cancelled.changed.wait(timeout=2.0)
            return -1

    def _unexpected_build(*_args: Any, **_kwargs: Any) -> int:
        phase_b_called.set()
        return 0

    monkeypatch.setattr(search_index, "_load_exporter_class", lambda: _CancelAwareExporter)
    monkeypatch.setattr(search_index, "_make_java_atomic_boolean", lambda _init=False: fake_atomic)
    monkeypatch.setattr(search_index, "build_domain_from_tsv", _unexpected_build)

    cancel_event = threading.Event()
    result: list[Path | None] = []

    def _run() -> None:
        result.append(
            search_index.ensure_search_index(
                workspace,
                "prog-3",
                domain="strings",
                cancel_event=cancel_event,
                read_lock_factory=lambda: locks.hold_read("prog-3"),
            )
        )

    worker = threading.Thread(target=_run)
    worker.start()
    assert export_started.wait(timeout=2.0)
    cancel_event.set()
    worker.join(timeout=2.0)

    assert not worker.is_alive()
    assert result == [None]
    assert not phase_b_called.is_set()
    assert not locks.is_held("prog-3")


def test_fast_index_exporter_java_has_cancel_overloads_and_dalvik_string_support() -> None:
    """校验 FastIndexExporter.java 包含 AtomicBoolean 重载与 Issue #5 Dalvik StringIDItem 导出。"""

    java_path = (
        Path(__file__).resolve().parent.parent
        / "docker"
        / "ghidra-patch"
        / "ghidra"
        / "mcp"
        / "FastIndexExporter.java"
    )
    src = java_path.read_text(encoding="utf-8")
    assert "AtomicBoolean" in src
    assert "exportFunctions(Program program, String outputPath)" in src
    assert "exportSymbols(Program program, String outputPath)" in src
    assert "exportStrings(Program program, String outputPath)" in src
    assert "AtomicBoolean cancelled" in src
    assert "StringIDItem" in src
    assert "CommentType.PLATE" in src
