from __future__ import annotations

import asyncio
from contextlib import nullcontext
from pathlib import Path
import sqlite3
import threading
import types
from typing import Any

import pytest

from ghidra_mcp import memory_cache, search_index, xref_cache
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.analysis_jobs import ProgramBusyError
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _IN_BUSY_BYPASS,
    _async_handler,
    in_busy_bypass,
)
from ghidra_mcp.tools.listing import register_listing_tools as register_listing
from ghidra_mcp.tools.navigation import register_navigation_tools as register_navigation
from ghidra_mcp.tools.reverse import register_reverse_tools as register_reverse
from ghidra_mcp.registry import ToolDefinition, ToolRegistry


# ---------------------------------------------------------------------------
# P0-3: Busy-bypass context propagation & zero lockless ProgramDB reads
# ---------------------------------------------------------------------------


def test_internal_runner_sync_and_async_set_busy_bypass_in_both_branches() -> None:
    seen: list[bool] = []

    def reader(program_id: str) -> dict[str, Any]:
        flag = in_busy_bypass()
        seen.append(flag)
        return {"program_id": program_id, "in_bypass": flag}

    reader._can_bypass_program_busy = lambda bound: True  # type: ignore[attr-defined]

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            "fast_reader",
            "快速读取。\n\n输入输出与副作用：只读。\n\n何时使用：测试。",
            reader,
        )
    )

    # 1. Busy branch (guard raises ProgramBusyError)
    def busy_guard(pid: str) -> None:
        raise ProgramBusyError(f"{pid} busy")

    runner_busy = InternalToolRunner(registry, program_guard=busy_guard)
    assert runner_busy.run_sync("fast_reader", {"program_id": "p1"})["in_bypass"] is True
    assert in_busy_bypass() is False

    res_async_busy = asyncio.run(runner_busy.run_async("fast_reader", {"program_id": "p1"}))
    assert res_async_busy["in_bypass"] is True
    assert in_busy_bypass() is False

    # 2. Non-busy fast branch (guard succeeds, locks skipped via bypass)
    executor = GhidraToolExecutor(max_workers=2)
    control_executor = ControlToolExecutor(max_workers=2)
    locks = ProgramLocks()
    try:
        runner_idle = InternalToolRunner(
            registry,
            executor=executor,
            control_executor=control_executor,
            program_locks=locks,
            program_guard=lambda _pid: None,
        )
        assert runner_idle.run_sync("fast_reader", {"program_id": "p1"})["in_bypass"] is True
        assert in_busy_bypass() is False

        res_async_idle = asyncio.run(runner_idle.run_async("fast_reader", {"program_id": "p1"}))
        assert res_async_idle["in_bypass"] is True
        assert in_busy_bypass() is False

        # 3. MCP _async_handler non-busy fast branch
        wrapped = _async_handler(
            registry.get("fast_reader"),  # type: ignore[arg-type]
            executor,
            control_executor,
            locks,
            lambda _pid: None,
        )
        res_mcp_idle = asyncio.run(wrapped(program_id="p1"))
        assert res_mcp_idle["in_bypass"] is True
        assert in_busy_bypass() is False
    finally:
        executor.shutdown()
        control_executor.shutdown()

    assert seen == [True, True, True, True, True]


def test_strings_list_never_touches_program_db_in_busy_bypass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ensure_called = False

    def fail_ensure(*_args: Any, **_kwargs: Any) -> Path | None:
        nonlocal ensure_called
        ensure_called = True
        raise AssertionError("ensure_search_index must not be called during busy bypass")

    monkeypatch.setattr("ghidra_mcp.tools.listing.ensure_search_index", fail_ensure)

    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    payload = b"\x00\x00hello_mirror_string\x00\x00"
    bin_path.write_bytes(payload)
    mirror = memory_cache.MemoryMirror(
        bin_path,
        meta_path,
        (memory_cache.MappedBlockMeta(start_text="00400000", size=len(payload), file_offset=0),),
        len(payload),
    )

    class _MirrorOnlyWorkspace:
        def __init__(self, active_mirror: memory_cache.MemoryMirror | None) -> None:
            self._mirror = active_mirror

        def search_index_path(self, _pid: str) -> Path:
            return tmp_path / "missing.mcp_index.sqlite3"

        def has_existing_memory_mirror(self, _pid: str) -> bool:
            return self._mirror is not None

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror | None:
            return self._mirror

        def get(self, _pid: str) -> Any:
            raise AssertionError("workspace.get must not be called during busy bypass")

    try:
        ws = _MirrorOnlyWorkspace(mirror)
        reg = ToolRegistry()
        register_listing(reg, ws)  # type: ignore[arg-type]
        strings_list = reg.get("strings_list").handler  # type: ignore[union-attr]

        token = _IN_BUSY_BYPASS.set(True)
        try:
            rows = strings_list("p1", contains="hello_mirror")
            assert len(rows) == 1
            assert rows[0]["value"] == "hello_mirror_string"

            # Even if the mirror disappears mid-bypass, must return explicit building status and NEVER touch ProgramDB.
            ws._mirror = None
            building_res = strings_list("p1", contains="hello_mirror")
            assert isinstance(building_res, dict)
            assert building_res["index_status"] == "building"
            assert building_res["partial"] is True
            assert building_res["strings"] == []
        finally:
            _IN_BUSY_BYPASS.reset(token)
        assert not ensure_called
    finally:
        mirror.close()


def test_functions_list_does_not_touch_program_db_for_empty_signature_in_busy_bypass(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "prog.mcp_index.sqlite3"
    tsv_path = tmp_path / "functions.tsv"
    tsv_path.write_text("00401000\tmy_func\t0\t0\t\n", encoding="utf-8")
    search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=tsv_path)

    class _IndexOnlyWorkspace:
        def search_index_path(self, _pid: str) -> Path:
            return db_path

        def get(self, _pid: str) -> Any:
            raise AssertionError("workspace.get must not be called during busy bypass")

    reg = ToolRegistry()
    register_navigation(reg, _IndexOnlyWorkspace())  # type: ignore[arg-type]
    functions_list = reg.get("functions_list").handler  # type: ignore[union-attr]

    token = _IN_BUSY_BYPASS.set(True)
    try:
        rows = functions_list("p1")
    finally:
        _IN_BUSY_BYPASS.reset(token)

    assert len(rows) == 1
    assert rows[0]["name"] == "my_func"
    assert rows[0]["signature"] == ""


# ---------------------------------------------------------------------------
# P1-7: Empty strings poisoning & adaptive hardware profile
# ---------------------------------------------------------------------------


def test_empty_strings_does_not_poison_unanalyzed_program(tmp_path: Path) -> None:
    empty_tsv = tmp_path / "strings.tsv"
    empty_tsv.write_text("", encoding="utf-8")

    db_unanalyzed = tmp_path / "unanalyzed.sqlite3"
    count = search_index.build_domain_from_tsv(
        db_unanalyzed, domain="strings", tsv_path=empty_tsv, program_analyzed=False
    )
    assert count == 0
    assert search_index._is_domain_ready(db_unanalyzed, "strings", None) is False
    meta = search_index._read_meta(db_unanalyzed)
    assert meta is not None
    assert meta["strings_built"] == "0"
    assert meta["strings_unanalyzed"] == "1"

    # Analyzed program with genuinely 0 strings IS ready.
    db_analyzed = tmp_path / "analyzed.sqlite3"
    count2 = search_index.build_domain_from_tsv(
        db_analyzed, domain="strings", tsv_path=empty_tsv, program_analyzed=True
    )
    assert count2 == 0
    assert search_index._is_domain_ready(db_analyzed, "strings", None) is True


def test_ensure_search_index_skips_empty_strings_for_unanalyzed_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "prog.mcp_index.sqlite3"
    lock = threading.Lock()

    class _FakeExporter:
        @staticmethod
        def exportStrings(_program: Any, tsv_path: str) -> int:
            Path(tsv_path).write_text("", encoding="utf-8")
            return 0

    class _FakeWorkspace:
        def search_index_path(self, _pid: str) -> Path:
            return db_path

        def search_index_lock(self, _pid: str) -> threading.Lock:
            return lock

        def analysis_state(self, _pid: str) -> dict[str, str | None]:
            return {"analysis_profile": None}

        def get(self, _pid: str) -> Any:
            return types.SimpleNamespace(getCurrentProgram=lambda: object())

    monkeypatch.setattr(search_index, "_load_exporter_class", lambda: _FakeExporter)

    result = search_index.ensure_search_index(_FakeWorkspace(), "p1", domain="strings")
    assert result is None
    assert not db_path.exists()


def test_sqlite_build_pragmas_use_hardware_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_profile = types.SimpleNamespace(
        effective_cpus=6,
        memory_bytes=4 * 1024**3,  # 4 GiB -> 2% = ~81 MiB
        sqlite_threads=3,
    )
    monkeypatch.setattr("ghidra_mcp.hardware.current_hardware_profile", lambda: fake_profile)

    assert search_index._sqlite_build_threads() == 3
    assert search_index._sqlite_build_cache_kib() == int(4096 * 0.02) * 1024


# ---------------------------------------------------------------------------
# P2-14: SQLite pagination offset regression after deletions
# ---------------------------------------------------------------------------


def test_pagination_after_deletion_does_not_duplicate_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "paging.sqlite3"
    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "\n".join(
            [
                "00401000\tfn_a\t0\t0\tvoid fn_a()",
                "00401010\tfn_b\t0\t0\tvoid fn_b()",
                "00401020\tfn_c\t0\t0\tvoid fn_c()",
                "00401030\tfn_d\t0\t0\tvoid fn_d()",
                "00401040\tfn_e\t0\t0\tvoid fn_e()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sym_tsv = tmp_path / "symbols.tsv"
    sym_tsv.write_text(
        "\n".join(
            [
                "sym_a\t00401000\tFunction\tUSER_DEFINED\t1",
                "sym_b\t00401010\tFunction\tUSER_DEFINED\t1",
                "sym_c\t00401020\tFunction\tUSER_DEFINED\t1",
                "sym_d\t00401030\tFunction\tUSER_DEFINED\t1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    str_tsv = tmp_path / "strings.tsv"
    str_tsv.write_text(
        "\n".join(
            [
                '00500000\t5\tstring\t"str_a"',
                '00500010\t5\tstring\t"str_b"',
                '00500020\t5\tstring\t"str_c"',
                '00500030\t5\tstring\t"str_d"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    search_index.build_sqlite_from_tsvs(
        db_path, functions_tsv=fn_tsv, symbols_tsv=sym_tsv, strings_tsv=str_tsv
    )

    # Delete the first function (id=1), creating a gap in primary keys.
    assert search_index.delete_function(db_path, "00401000") is True

    page1 = search_index.query_functions(db_path, offset=0, limit=2, contains=None)
    page2 = search_index.query_functions(db_path, offset=2, limit=2, contains=None)
    page3 = search_index.query_functions(db_path, offset=4, limit=2, contains=None)
    names = [row["name"] for row in page1 + page2 + page3]
    assert names == ["fn_b", "fn_c", "fn_d", "fn_e"]

    # Also verify symbols and strings pagination when id=1 is removed.
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("DELETE FROM symbols WHERE id = 1")
        conn.execute("DELETE FROM strings WHERE id = 1")
        conn.commit()
    finally:
        conn.close()
    search_index.invalidate_index()

    s_p1 = search_index.query_symbols(db_path, offset=0, limit=2, contains=None)
    s_p2 = search_index.query_symbols(db_path, offset=2, limit=2, contains=None)
    assert [r["name"] for r in s_p1 + s_p2] == ["sym_b", "sym_c", "sym_d"]

    st_p1 = search_index.query_strings(
        db_path,
        offset=0,
        limit=2,
        contains=None,
        match_mode="contains",
        case_sensitive=True,
        matcher=None,
    )
    st_p2 = search_index.query_strings(
        db_path,
        offset=2,
        limit=2,
        contains=None,
        match_mode="contains",
        case_sensitive=True,
        matcher=None,
    )
    assert [r["value"] for r in st_p1 + st_p2] == ['"str_b"', '"str_c"', '"str_d"']


# ---------------------------------------------------------------------------
# P1-9: memory_cache short-read validation & refcounted mmap close lease
# ---------------------------------------------------------------------------


def test_memory_mirror_rejects_short_reads_and_cleans_up(tmp_path: Path) -> None:
    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"

    class _Addr:
        def __init__(self, val: int) -> None:
            self.val = val

        def add(self, off: int) -> _Addr:
            return _Addr(self.val + off)

        def __str__(self) -> str:
            return f"{self.val:08x}"

    block = types.SimpleNamespace(getStart=lambda: _Addr(0x400000), getSize=lambda: 16)
    # Returns only 8 bytes when 16 were requested (short read).
    api = types.SimpleNamespace(getBytes=lambda _addr, _size: b"\xaa" * 8)

    with pytest.raises(OSError, match="Short read"):
        memory_cache.build_or_open_memory_mirror(bin_path, api, [block], lambda b: bytes(b))

    assert not bin_path.exists()
    assert not meta_path.exists()
    assert list(tmp_path.glob("*.tmp.*")) == []


def test_memory_mirror_lease_defers_close_until_active_reader_finishes(tmp_path: Path) -> None:
    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(b"0123456789abcdef")
    mirror = memory_cache.MemoryMirror(
        bin_path,
        meta_path,
        (memory_cache.MappedBlockMeta(start_text="00400000", size=16, file_offset=0),),
        16,
    )

    entered = threading.Event()
    allow_exit = threading.Event()
    read_result: list[bytes] = []

    def reader() -> None:
        with mirror.lease() as mm:
            assert mm is not None
            entered.set()
            allow_exit.wait(timeout=5.0)
            read_result.append(mm[0:16])

    t = threading.Thread(target=reader)
    t.start()
    assert entered.wait(timeout=5.0)

    # Close while reader is active: must NOT close underlying mmap yet.
    mirror.close()
    assert mirror.mapping is None
    assert mirror._closed is False
    # New reader after close() sees None cleanly.
    with mirror.lease() as mm_new:
        assert mm_new is None

    allow_exit.set()
    t.join(timeout=5.0)
    assert read_result == [b"0123456789abcdef"]
    assert mirror._closed is True


# ---------------------------------------------------------------------------
# P1-4: memory_patch CSR xref cache invalidation & save-before-mirror-patch
# ---------------------------------------------------------------------------


def test_memory_patch_saves_before_patching_mirror_and_invalidates_xref_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xref_path = tmp_path / "prog.mcp_xrefs.bin"
    xref_cache.write_xref_cache(xref_path, [(0x401000, 0x402000, xref_cache.KIND_DATA)])
    assert xref_path.is_file()

    order: list[str] = []

    class _Addr:
        def __init__(self, val: int) -> None:
            self.val = val

        def add(self, n: int) -> _Addr:
            return _Addr(self.val + n)

        def subtract(self, other: _Addr) -> int:
            return self.val - other.val

        def __str__(self) -> str:
            return f"{self.val:08x}"

    class _Block:
        def getStart(self) -> _Addr:
            return _Addr(0x400000)

        def isInitialized(self) -> bool:
            return True

        def contains(self, _addr: _Addr) -> bool:
            return True

    class _Listing:
        def getCodeUnitContaining(self, _addr: _Addr) -> None:
            return None

        def clearCodeUnits(self, *_args: Any) -> None:
            pass

    class _Memory:
        def getBlock(self, _addr: _Addr) -> _Block:
            return _Block()

        def setBytes(self, _addr: _Addr, _data: bytes) -> None:
            pass

    class _Program:
        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            order.append("end_tx")

        def canUndo(self) -> bool:
            return False

        def getMemory(self) -> _Memory:
            return _Memory()

        def getListing(self) -> _Listing:
            return _Listing()

    class _API:
        def __init__(self) -> None:
            self._prog = _Program()

        def getCurrentProgram(self) -> _Program:
            return self._prog

        def toAddr(self, text: str) -> _Addr:
            return _Addr(int(text, 16))

        def getBytes(self, _addr: _Addr, length: int) -> bytes:
            return b"\x90" * length

    class _Workspace:
        def __init__(self, *, fail_save: bool = False, patch_ok: bool = True) -> None:
            self._api = _API()
            self.fail_save = fail_save
            self.patch_ok = patch_ok
            self.invalidated_mirrors = 0

        def get(self, _pid: str) -> _API:
            return self._api

        def xref_cache_path(self, _pid: str) -> Path:
            return xref_path

        def patch_memory_mirror(
            self, _pid: str, _blk_start: str, _offset: int, _data: bytes
        ) -> bool:
            order.append("patch_mirror")
            return self.patch_ok

        def invalidate_memory_mirror(self, _pid: str) -> None:
            order.append("invalidate_mirror")
            self.invalidated_mirrors += 1

        def save(self, _pid: str, **_kwargs: Any) -> None:
            order.append("save")
            if self.fail_save:
                raise RuntimeError("disk full")

    monkeypatch.setattr("ghidra_mcp.tools.reverse._redisassemble", lambda *_a: (True, []))

    # Case 1: save succeeds -> save runs BEFORE patch_mirror, and .mcp_xrefs.bin is removed.
    ws_ok = _Workspace(fail_save=False, patch_ok=True)
    reg = ToolRegistry()
    register_reverse(reg, ws_ok, transfer=types.SimpleNamespace(store=None))  # type: ignore[arg-type]
    reg.get("memory_patch").handler("p1", "400010", bytes_hex="9090")  # type: ignore[union-attr]

    assert order == ["end_tx", "save", "patch_mirror"]
    assert not xref_path.exists()
    assert ws_ok.invalidated_mirrors == 0

    # Case 2: save fails -> patch_mirror is NEVER called, mirror IS invalidated.
    order.clear()
    ws_fail = _Workspace(fail_save=True, patch_ok=True)
    reg2 = ToolRegistry()
    register_reverse(reg2, ws_fail, transfer=types.SimpleNamespace(store=None))  # type: ignore[arg-type]
    with pytest.raises(RuntimeError):
        reg2.get("memory_patch").handler("p1", "400010", bytes_hex="9090")  # type: ignore[union-attr]

    assert order == ["end_tx", "save", "invalidate_mirror"]
    assert ws_fail.invalidated_mirrors == 1


# ---------------------------------------------------------------------------
# AddressSpace isolation in memory_cache.py
# ---------------------------------------------------------------------------


def test_memory_mirror_address_space_isolation_and_legacy_meta_compat(tmp_path: Path) -> None:
    import json

    bin_path = tmp_path / "spaces.mcp_mem.bin"
    meta_path = tmp_path / "spaces.mcp_mem.meta.json"

    class _Space:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

    class _Addr:
        def __init__(self, val: int, text: str, space: str | None = None) -> None:
            self.val = val
            self._text = text
            self._space = space

        def add(self, off: int) -> _Addr:
            return _Addr(self.val + off, self._text, self._space)

        def getAddressSpace(self) -> Any:
            return _Space(self._space) if self._space is not None else None

        def __str__(self) -> str:
            return self._text

    # Overlay block placed BEFORE main RAM block at the exact same offset 0x1000.
    ovl_bytes = b"OVL_DATA_BYTES!!"
    ram_bytes = b"RAM_MAIN_BYTES!!"
    blocks = [
        types.SimpleNamespace(
            getStart=lambda: _Addr(0x1000, "overlay::00001000", space=None),
            getSize=lambda: len(ovl_bytes),
        ),
        types.SimpleNamespace(
            getStart=lambda: _Addr(0x1000, "00001000", space="ram"),
            getSize=lambda: len(ram_bytes),
        ),
    ]

    def _get_bytes(addr: _Addr, size: int) -> bytes:
        if addr._text.startswith("overlay::"):
            return ovl_bytes[:size]
        return ram_bytes[:size]

    api = types.SimpleNamespace(getBytes=_get_bytes)
    mirror = memory_cache.build_or_open_memory_mirror(bin_path, api, blocks, lambda b: bytes(b))
    try:
        assert mirror.blocks[0].space_name == "overlay"
        assert mirror.blocks[1].space_name == "ram"

        # Unqualified lookup prefers main RAM, so overlay never shadows RAM.
        res_default = mirror.read_bytes("0x1000", 8)
        assert res_default == ("00001000", b"RAM_MAIN")
        assert memory_cache.read_bytes_from_mirror(mirror, "00001004", 4) == ("00001004", b"MAIN")

        # Explicit space prefix matches ONLY blocks in that space.
        res_ovl = mirror.read_bytes("overlay::0x1000", 8)
        assert res_ovl == ("overlay::00001000", b"OVL_DATA")
        res_ram = mirror.read_bytes("ram:0x1000", 8)
        assert res_ram == ("00001000", b"RAM_MAIN")
        assert mirror.read_bytes("other:0x1000", 4) is None
    finally:
        mirror.close()

    # Verify backward compatibility with older .mcp_mem.meta.json lacking space_name.
    payload = json.loads(meta_path.read_text(encoding="utf-8"))
    for blk_entry in payload["blocks"]:
        blk_entry.pop("space_name", None)
    meta_path.write_text(json.dumps(payload), encoding="utf-8")

    reopened = memory_cache.open_existing_memory_mirror(bin_path)
    assert reopened is not None
    try:
        assert reopened.blocks[0].space_name == "overlay"
        assert reopened.blocks[1].space_name == ""
        assert reopened.read_bytes("0x1000", 8) == ("00001000", b"RAM_MAIN")
        assert reopened.read_bytes("overlay::0x1000", 8) == ("overlay::00001000", b"OVL_DATA")
    finally:
        reopened.close()

    # build_or_open_memory_mirror also reuses legacy meta without rebuilding.
    rebuilt = memory_cache.build_or_open_memory_mirror(
        bin_path,
        types.SimpleNamespace(getBytes=lambda *_a: (_ for _ in ()).throw(AssertionError("should reuse"))),
        blocks,
        lambda b: bytes(b),
    )
    try:
        assert rebuilt.blocks[0].space_name == "overlay"
        assert rebuilt.blocks[1].space_name == "ram"
        assert rebuilt.read_bytes("ram:0x1000", 8) == ("00001000", b"RAM_MAIN")
    finally:
        rebuilt.close()


# ---------------------------------------------------------------------------
# Prewarm generation guard in search_index.py
# ---------------------------------------------------------------------------


def test_ensure_search_index_aborts_stale_tsv_when_generation_bumped_mid_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prog_id = "prog-gen-guard-test"
    gen0 = search_index.get_program_generation(prog_id)
    assert search_index.bump_program_generation(prog_id) == gen0 + 1
    assert search_index.get_program_generation(prog_id) == gen0 + 1

    db_path_sync = tmp_path / "sync.mcp_index.sqlite3"
    db_path_decoupled = tmp_path / "decoupled.mcp_index.sqlite3"
    lock = threading.Lock()
    should_bump = True

    class _MutatingExporter:
        @staticmethod
        def exportFunctions(_program: Any, tsv_path: str) -> int:
            Path(tsv_path).write_text("00401000\tstale_fn\t0\t0\tvoid stale_fn()\n", encoding="utf-8")
            if should_bump:
                search_index.bump_program_generation(prog_id)
            return 1

    class _FakeWorkspace:
        def __init__(self, target_db: Path) -> None:
            self._db = target_db

        def search_index_path(self, _pid: str) -> Path:
            return self._db

        def search_index_lock(self, _pid: str) -> threading.Lock:
            return lock

        def get(self, _pid: str) -> Any:
            return types.SimpleNamespace(getCurrentProgram=lambda: object())

    monkeypatch.setattr(search_index, "_load_exporter_class", lambda: _MutatingExporter)

    # 1. Synchronous path: mid-export bump aborts publishing stale TSV.
    assert search_index.ensure_search_index(_FakeWorkspace(db_path_sync), prog_id, domain="functions") is None
    assert not db_path_sync.exists()

    # 2. Decoupled read_lock_factory path: mid-export bump aborts publishing stale TSV.
    assert (
        search_index.ensure_search_index(
            _FakeWorkspace(db_path_decoupled),
            prog_id,
            domain="functions",
            read_lock_factory=nullcontext,
        )
        is None
    )
    assert not db_path_decoupled.exists()

    # 3. Without concurrent bump, publishing succeeds cleanly.
    should_bump = False
    published = search_index.ensure_search_index(
        _FakeWorkspace(db_path_decoupled),
        prog_id,
        domain="functions",
        read_lock_factory=nullcontext,
    )
    assert published == db_path_decoupled
    assert db_path_decoupled.is_file()
    rows = search_index.query_functions(db_path_decoupled, offset=0, limit=10, contains=None)
    assert [r["name"] for r in rows] == ["stale_fn"]


# ---------------------------------------------------------------------------
# W4 / P1.1: Per-DB-path RO connection invalidation & bounded SQLite PRAGMAs
# ---------------------------------------------------------------------------


def test_invalidate_index_per_db_path_preserves_other_program_ro_connections(
    tmp_path: Path,
) -> None:
    db_a = tmp_path / "prog_a.mcp_index.sqlite3"
    db_b = tmp_path / "prog_b.mcp_index.sqlite3"
    tsv_a = tmp_path / "a.tsv"
    tsv_b = tmp_path / "b.tsv"
    tsv_a.write_text("00401000\talpha_fn\t0\t0\tvoid alpha_fn()\n", encoding="utf-8")
    tsv_b.write_text("00501000\tbeta_fn\t0\t0\tvoid beta_fn()\n", encoding="utf-8")

    search_index.build_domain_from_tsv(db_a, domain="functions", tsv_path=tsv_a)
    search_index.build_domain_from_tsv(db_b, domain="functions", tsv_path=tsv_b)

    search_index.invalidate_index()
    conn_a = search_index._get_ro_connection(db_a)
    conn_b = search_index._get_ro_connection(db_b)

    # Invalidating db_a must NOT close or replace db_b's RO connection.
    search_index.invalidate_index(db_a)
    conn_b_after = search_index._get_ro_connection(db_b)
    assert conn_b_after is conn_b
    assert conn_b.execute("SELECT 1").fetchone() == (1,)

    # db_a's old connection was invalidated and closed; a fresh one is opened.
    with pytest.raises(sqlite3.ProgrammingError):
        conn_a.execute("SELECT 1")
    conn_a_after = search_index._get_ro_connection(db_a)
    assert conn_a_after is not conn_a

    # Incremental mutation on db_a also invalidates only db_a, leaving db_b untouched.
    assert search_index.update_function_name(db_a, "00401000", "alpha_renamed") is True
    assert search_index._get_ro_connection(db_b) is conn_b
    conn_a_after_rename = search_index._get_ro_connection(db_a)
    assert conn_a_after_rename is not conn_a_after
    rows_a = search_index.query_functions(db_a, offset=0, limit=10, contains=None)
    assert [r["name"] for r in rows_a] == ["alpha_renamed"]

    # Global invalidate_index(None) resets all cached RO connections.
    search_index.invalidate_index(None)
    conn_b_global = search_index._get_ro_connection(db_b)
    assert conn_b_global is not conn_b
    with pytest.raises(sqlite3.ProgrammingError):
        conn_b.execute("SELECT 1")
    with pytest.raises(sqlite3.ProgrammingError):
        conn_a_after_rename.execute("SELECT 1")


def test_ro_connection_pragmas_wire_hardware_profile_and_cap_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GHIDRA_MCP_SQLITE_MMAP_MB", raising=False)
    db_path = tmp_path / "pragmas.mcp_index.sqlite3"
    tsv = tmp_path / "fns.tsv"
    tsv.write_text("00401000\tfn1\t0\t0\tvoid fn1()\n", encoding="utf-8")
    search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=tsv)

    # 1. Large host profile is capped to 16 MiB RO cache and 512 MiB mmap.
    large_profile = types.SimpleNamespace(
        sqlite_ro_cache_kb=65536,
        sqlite_mmap_bytes=6 * 1024 * 1024 * 1024,
    )
    monkeypatch.setattr("ghidra_mcp.hardware.current_hardware_profile", lambda: large_profile)
    assert search_index._sqlite_ro_cache_kib() == 16384
    assert search_index._sqlite_mmap_bytes() == 512 * 1024 * 1024

    search_index.invalidate_index(db_path)
    conn = search_index._get_ro_connection(db_path)
    assert conn.execute("PRAGMA cache_size").fetchone()[0] == -16384
    mmap_val = conn.execute("PRAGMA mmap_size").fetchone()[0]
    assert 0 <= mmap_val <= 512 * 1024 * 1024

    # 2. Smaller profile values within bounds are respected directly.
    small_profile = types.SimpleNamespace(
        sqlite_ro_cache_kb=8192,
        sqlite_mmap_bytes=256 * 1024 * 1024,
    )
    monkeypatch.setattr("ghidra_mcp.hardware.current_hardware_profile", lambda: small_profile)
    assert search_index._sqlite_ro_cache_kib() == 8192
    assert search_index._sqlite_mmap_bytes() == 256 * 1024 * 1024

    search_index.invalidate_index(db_path)
    conn2 = search_index._get_ro_connection(db_path)
    assert conn2.execute("PRAGMA cache_size").fetchone()[0] == -8192

    # 3. Missing profile fields fall back to bounded defaults (8 MiB cache, 256 MiB mmap).
    monkeypatch.setattr(
        "ghidra_mcp.hardware.current_hardware_profile", lambda: types.SimpleNamespace()
    )
    assert search_index._sqlite_ro_cache_kib() == 8192
    assert search_index._sqlite_mmap_bytes() == 256 * 1024 * 1024

    # 4. Explicit GHIDRA_MCP_SQLITE_MMAP_MB env var still overrides profile.
    monkeypatch.setenv("GHIDRA_MCP_SQLITE_MMAP_MB", "64")
    assert search_index._sqlite_mmap_bytes() == 64 * 1024 * 1024
