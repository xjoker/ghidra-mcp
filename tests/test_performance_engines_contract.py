from __future__ import annotations

from pathlib import Path
import queue
from typing import Any

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.search_index import (
    build_sqlite_from_tsvs,
    query_functions,
    query_strings,
    query_symbols,
    unescape_tsv_field,
)
from ghidra_mcp.tools import analysis, listing, operations


class _PooledFakeWorkspace:
    def __init__(self, api: Any) -> None:
        self._api = api
        self._pools: dict[tuple[str, int | None], queue.LifoQueue[Any]] = {}
        self._artifacts: dict[tuple[str, str], Any] = {}
        self.open_ids = {"prog-1"}

    def get(self, program_id: str) -> Any:
        assert program_id == "prog-1"
        return self._api

    def resolve_objc_messages(self, program_id: str, function: Any, *, timeout_seconds: int) -> bool:
        return False

    def checkout_decompiler(self, program_id: str, max_instructions: int | None = None) -> Any | None:
        pool = self._pools.get((program_id, max_instructions))
        if pool is None:
            return None
        try:
            return pool.get_nowait()
        except queue.Empty:
            return None

    def checkin_decompiler(
        self, program_id: str, max_instructions: int | None, decompiler: Any
    ) -> bool:
        if program_id not in self.open_ids:
            return False
        pool = self._pools.setdefault((program_id, max_instructions), queue.LifoQueue(maxsize=4))
        pool.put_nowait(decompiler)
        return True

    def dispose_all(self, program_id: str) -> None:
        self.open_ids.discard(program_id)
        for key in [k for k in self._pools if k[0] == program_id]:
            pool = self._pools.pop(key)
            while not pool.empty():
                pool.get_nowait().dispose()

    def cached_artifact(self, program_id: str, key: str, loader: Any) -> Any:
        cache_key = (program_id, key)
        if cache_key not in self._artifacts:
            self._artifacts[cache_key] = loader()
        return self._artifacts[cache_key]


class _FakeFunction:
    def __init__(self, entry: str = "00400010") -> None:
        self._entry = entry

    def getName(self) -> str:
        return f"fn_{self._entry}"

    def getEntryPoint(self) -> str:
        return self._entry


class _FakeAPI:
    def getCurrentProgram(self) -> object:
        return object()

    def toAddr(self, address: str) -> str:
        return address

    def getFunctionContaining(self, address: str) -> _FakeFunction:
        return _FakeFunction(address)


def test_decompiler_pool_reuses_healthy_and_evicts_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[Any] = []
    should_fail = {"flag": False}

    class _Decomp:
        def __init__(self) -> None:
            self.opened = 0
            self.disposed = False
            self.max_instructions: int | None = None
            created.append(self)

        def setOptions(self, options: Any) -> None:
            self.max_instructions = options.max_instructions

        def openProgram(self, program: Any) -> bool:
            self.opened += 1
            return True

        def decompileFunction(self, fn: Any, timeout: int, monitor: Any) -> Any:
            if should_fail["flag"]:
                return type(
                    "BadRes",
                    (),
                    {"decompileCompleted": lambda _s: False},
                )()
            return type(
                "GoodRes",
                (),
                {
                    "decompileCompleted": lambda _s: True,
                    "getDecompiledFunction": lambda _s: type(
                        "DF", (), {"getC": lambda _d: "void fn_a(void) {}"}
                    )(),
                },
            )()

        def getLastMessage(self) -> str:
            return "timeout"

        def dispose(self) -> None:
            self.disposed = True

    class _Opts:
        def __init__(self) -> None:
            self.max_instructions: int | None = None

        def setMaxInstructions(self, val: int) -> None:
            self.max_instructions = val

    monkeypatch.setattr(analysis, "_new_decompiler", _Decomp)
    monkeypatch.setattr(analysis, "_new_decompile_options", _Opts)

    ws = _PooledFakeWorkspace(_FakeAPI())
    registry = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(registry, ws)  # type: ignore[arg-type]
    decompile = {t.name: t.handler for t in registry.enabled_tools()}["decompile_function"]

    # 连续对两个不同函数调用应复用同一个 DecompInterface
    decompile("prog-1", "00400010", resolve_objc=False)
    decompile("prog-1", "00400020", resolve_objc=False)
    assert len(created) == 1
    assert created[0].opened == 1
    assert created[0].disposed is False

    # 同一函数不同 max_chars 直接命中结果缓存（不再调用反编译器）
    r_short = decompile("prog-1", "00400010", resolve_objc=False, max_chars=4)
    assert r_short["c"] == "void"
    assert r_short["truncated"] is True
    assert len(created) == 1

    # 不同 max_instructions 应分桶新建
    decompile("prog-1", "00400010", resolve_objc=False, max_instructions=200_000)
    assert len(created) == 2
    assert created[1].max_instructions == 200_000

    # 失败时应立即 dispose，不归还池中（换新地址绕过结果缓存）
    should_fail["flag"] = True
    with pytest.raises(RuntimeError, match="反编译失败"):
        decompile("prog-1", "00400030", resolve_objc=False)
    assert created[0].disposed is True

    # 释放全部池中实例
    ws.dispose_all("prog-1")
    assert created[1].disposed is True


def test_sqlite_search_index_queries_and_fts5_trigram(tmp_path: Path) -> None:
    fn_tsv = tmp_path / "functions.tsv"
    sym_tsv = tmp_path / "symbols.tsv"
    str_tsv = tmp_path / "strings.tsv"

    fn_tsv.write_text(
        "\n".join(
            [
                "100001000\t-[FooBar doWork:]\t0\t0",
                "100002000\t-[foobar dowork:]\t0\t1",
                "100003000\t_helper_ab\t1\t0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sym_tsv.write_text(
        "\n".join(
            [
                "sym_Alpha\t100001000\tFunction\tUSER_DEFINED\t1",
                "sym_alpha\t100002000\tLabel\tIMPORTED\t0",
                "x\\ty\t100003000\tLabel\tDEFAULT\t1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    str_tsv.write_text(
        "\n".join(
            [
                '100010000\t12\tstring\t"HelloWorld"',
                '100010020\t12\tstring\t"helloworld"',
                '100010040\t16\tstring\t"prefix_Mid_sfx"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "test.mcp_index.sqlite3"
    counts = build_sqlite_from_tsvs(
        db_path,
        functions_tsv=fn_tsv,
        symbols_tsv=sym_tsv,
        strings_tsv=str_tsv,
        expected_fn_count=3,
    )
    assert counts == {"functions": 3, "symbols": 3, "strings": 3}

    # 无过滤深分页
    assert [r["entry_point"] for r in query_functions(db_path, offset=1, limit=2, contains=None)] == [
        "100002000",
        "100003000",
    ]
    # FTS5 trigram + 特殊字符 + 大小写精确
    assert [
        r["name"] for r in query_functions(db_path, offset=0, limit=10, contains="[FooBar doWork:]")
    ] == ["-[FooBar doWork:]"]
    # 短关键词 (<3) 走精确子串
    assert [r["name"] for r in query_functions(db_path, offset=0, limit=10, contains="ab")] == [
        "_helper_ab"
    ]

    # 符号转义还原与大小写敏感
    assert unescape_tsv_field("a\\tb\\nc\\\\d") == "a\tb\nc\\d"
    assert [r["name"] for r in query_symbols(db_path, offset=0, limit=10, contains="Alpha")] == [
        "sym_Alpha"
    ]
    assert query_symbols(db_path, offset=2, limit=1, contains=None)[0]["name"] == "x\ty"

    # 字符串匹配模式：exact / prefix / suffix / regex / 大小写不敏感
    exact_ci = listing._build_string_matcher("helloworld", match_mode="exact", case_sensitive=False)
    assert len(
        query_strings(
            db_path,
            offset=0,
            limit=10,
            contains="helloworld",
            match_mode="exact",
            case_sensitive=False,
            matcher=exact_ci,
        )
    ) == 2
    prefix_cs = listing._build_string_matcher("prefix_", match_mode="prefix", case_sensitive=True)
    assert [
        r["address"]
        for r in query_strings(
            db_path,
            offset=0,
            limit=10,
            contains="prefix_",
            match_mode="prefix",
            case_sensitive=True,
            matcher=prefix_cs,
        )
    ] == ["100010040"]


def test_cached_memory_search_avoids_repeated_get_bytes() -> None:
    get_bytes_calls = {"count": 0}
    blob = b"\x00" * 16 + b"\xcf\xfa\xed\xfe" + b"\x00" * 16 + b"\xcf\xfa\xed\xfe" + b"\x00" * 8

    class _Addr:
        def __init__(self, value: int) -> None:
            self.value = value

        def add(self, delta: int) -> "_Addr":
            return _Addr(self.value + delta)

        def subtract(self, other: "_Addr") -> int:
            return self.value - other.value

        def compareTo(self, other: "_Addr") -> int:
            return (self.value > other.value) - (self.value < other.value)

        def __str__(self) -> str:
            return f"{self.value:08x}"

    class _Block:
        def isInitialized(self) -> bool:
            return True

        def getSize(self) -> int:
            return len(blob)

        def getStart(self) -> _Addr:
            return _Addr(0x1000)

    class _MemAPI:
        def toAddr(self, text: str) -> _Addr:
            return _Addr(int(text, 16))

        def getCurrentProgram(self) -> Any:
            return type(
                "P",
                (),
                {"getMemory": lambda _s: type("M", (), {"getBlocks": lambda _m: [_Block()]})()},
            )()

        def getBytes(self, addr: _Addr, length: int) -> bytes:
            get_bytes_calls["count"] += 1
            start = addr.value - 0x1000
            return blob[start : start + length]

    ws = _PooledFakeWorkspace(_MemAPI())
    registry = ToolRegistry(max_default_tools=None)
    operations.register_operation_tools(registry, ws, None, lambda _pid: None)  # type: ignore[arg-type]
    search = {t.name: t.handler for t in registry.enabled_tools()}["memory_search"]

    r1 = search("prog-1", "cf fa ed fe", max_results=1)
    assert r1["matches"] == ["00001010"]
    assert r1["truncated"] is True
    assert r1["truncated_reason"] == "max_results"
    assert r1["next_address"] == "00001011"

    r2 = search("prog-1", "cf fa ed fe", max_results=10, start_address=r1["next_address"])
    assert r2["matches"] == ["00001024"]
    assert r2["truncated"] is False
    # 两次搜索仅调用一次底层 getBytes
    assert get_bytes_calls["count"] == 1


def test_global_decompiler_pool_enforces_max_total_lru_and_idle_ttl() -> None:
    from ghidra_mcp.cache_policy import GlobalDecompilerPool

    class _D:
        def __init__(self, tag: str) -> None:
            self.tag = tag
            self.disposed = False

        def dispose(self) -> None:
            self.disposed = True

    pool = GlobalDecompilerPool(max_total=2, idle_seconds=60.0)
    d1, d2, d3 = _D("d1"), _D("d2"), _D("d3")

    pool.checkin("p1", None, d1, now=100.0)
    pool.checkin("p2", None, d2, now=105.0)
    # 超过全局上限 2，应 LRU 淘汰最旧的 d1
    pool.checkin("p3", None, d3, now=110.0)
    assert d1.disposed is True
    assert d2.disposed is False
    assert d3.disposed is False

    # 超过空闲 TTL (60s) 自动回收 d2，保留仍在有效期内的 d3
    reaped = pool.reap_expired(now=166.0)
    assert reaped == 1
    assert d2.disposed is True
    assert d3.disposed is False

    assert pool.checkout("p3", None, now=166.0) is d3
    assert pool.stats()["evictions"] == 2


def test_bounded_artifact_cache_evicts_by_bytes_and_ttl() -> None:
    from ghidra_mcp.cache_policy import BoundedArtifactCache

    cache = BoundedArtifactCache(max_bytes=2 * 1024 * 1024, idle_seconds=100.0)
    assert cache.put(("p1", "k1"), b"a", size_bytes=1_200_000, now=10.0) is True
    assert cache.put(("p2", "k2"), b"b", size_bytes=1_200_000, now=20.0) is True
    # 总量超 2 MiB，应淘汰 p1
    assert cache.get(("p1", "k1"), now=25.0) == (False, None)
    assert cache.get(("p2", "k2"), now=25.0)[0] is True
    # 超过 TTL 后自动淘汰 p2
    assert cache.get(("p2", "k2"), now=130.0) == (False, None)
    assert cache.stats()["evictions"] == 2


def test_disk_cache_budget_evicts_oldest_unprotected_groups(tmp_path: Path) -> None:
    import os

    from ghidra_mcp.cache_policy import DiskCacheBudget

    old_db = tmp_path / "old.mcp_index.sqlite3"
    old_wal = tmp_path / "old.mcp_index.sqlite3-wal"
    active_db = tmp_path / "active.mcp_index.sqlite3"
    old_mem = tmp_path / "old2.mcp_mem.bin"
    old_meta = tmp_path / "old2.mcp_mem.meta.json"

    old_db.write_bytes(b"x" * (40 * 1024 * 1024))
    old_wal.write_bytes(b"w" * 1024)
    old_mem.write_bytes(b"m" * (40 * 1024 * 1024))
    old_meta.write_text("{}", encoding="utf-8")
    active_db.write_bytes(b"a" * (40 * 1024 * 1024))

    os.utime(old_db, (1000, 1000))
    os.utime(old_mem, (2000, 2000))
    os.utime(active_db, (3000, 3000))

    budget = DiskCacheBudget(tmp_path, max_bytes=64 * 1024 * 1024, min_free_bytes=0)
    evicted = budget.enforce(protected=(active_db,))
    assert evicted == 2
    assert not old_db.exists()
    assert not old_wal.exists()
    assert not old_mem.exists()
    assert not old_meta.exists()
    assert active_db.exists()


def test_mmap_memory_mirror_search_and_in_place_patch(tmp_path: Path) -> None:
    from ghidra_mcp.memory_cache import build_or_open_memory_mirror, patch_memory_mirror

    blob = bytearray(b"\x00" * 32 + b"\xde\xad\xbe\xef" + b"\x00" * 32)

    class _Addr:
        def __init__(self, v: int) -> None:
            self.v = v

        def add(self, d: int) -> "_Addr":
            return _Addr(self.v + d)

        def __str__(self) -> str:
            return f"{self.v:08x}"

    class _Blk:
        def getStart(self) -> _Addr:
            return _Addr(0x2000)

        def getSize(self) -> int:
            return len(blob)

    class _Api:
        def getBytes(self, addr: _Addr, length: int) -> bytes:
            off = addr.v - 0x2000
            return bytes(blob[off : off + length])

    bin_path = tmp_path / "prog.mcp_mem.bin"
    mirror = build_or_open_memory_mirror(bin_path, _Api(), [_Blk()], lambda b: b)
    try:
        assert mirror.mapping is not None
        assert mirror.mapping.find(b"\xde\xad\xbe\xef") == 32
        # 原地 pwrite 更新 4 字节，只读 mmap 立即看到新字节，无需重建文件
        assert patch_memory_mirror(bin_path, "00002000", 32, b"\xca\xfe\xba\xbe") is True
        assert mirror.mapping.find(b"\xde\xad\xbe\xef") == -1
        assert mirror.mapping.find(b"\xca\xfe\xba\xbe") == 32
    finally:
        mirror.close()


def test_lazy_per_domain_sqlite_build_and_incremental_rename(tmp_path: Path) -> None:
    from ghidra_mcp.search_index import (
        build_domain_from_tsv,
        update_function_name,
    )

    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text("100001000\t_old_func_name\t0\t0\n", encoding="utf-8")
    db_path = tmp_path / "lazy.mcp_index.sqlite3"

    # 仅按需构建 functions 域
    assert build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv) == 1
    assert [r["name"] for r in query_functions(db_path, offset=0, limit=10, contains="old_func")] == [
        "_old_func_name"
    ]

    # 单点原地重命名并增量同步 FTS5（不重建整库）
    assert update_function_name(db_path, "100001000", "_new_super_func") is True
    assert query_functions(db_path, offset=0, limit=10, contains="old_func") == []
    assert [
        r["name"] for r in query_functions(db_path, offset=0, limit=10, contains="super_func")
    ] == ["_new_super_func"]


def test_objc_selector_impls_sqlite_persistence_and_clear_prefix(tmp_path: Path) -> None:
    from ghidra_mcp.cache_policy import BoundedArtifactCache
    from ghidra_mcp.search_index import (
        has_objc_selector_impls,
        query_objc_selector_impls,
        save_objc_selector_impls,
    )

    db_path = tmp_path / "objc.mcp_index.sqlite3"
    assert has_objc_selector_impls(db_path) is False
    saved = save_objc_selector_impls(
        db_path,
        {
            "saveString:forKey:": (
                {"class": "KeychainStore", "kind": "instance", "address": "0x100010000"},
                {
                    "class": "NSUserDefaults",
                    "kind": "instance",
                    "address": "0x100020000",
                    "category": "Secure",
                },
            ),
        },
    )
    assert saved == 2
    assert has_objc_selector_impls(db_path) is True

    rows, trunc = query_objc_selector_impls(db_path, "saveString:forKey:", limit=1)
    assert trunc is True
    assert rows == [{"class": "KeychainStore", "kind": "instance", "address": "0x100010000"}]

    rows_all, trunc_all = query_objc_selector_impls(db_path, "saveString:forKey:", limit=10)
    assert trunc_all is False
    assert len(rows_all) == 2
    assert rows_all[1]["category"] == "Secure"

    cache = BoundedArtifactCache(max_bytes=4 * 1024 * 1024, idle_seconds=300.0)
    cache.put(("p1", "decompile:1000:None:0"), "int f(){}")
    cache.put(("p1", "objc_classes"), ["A"])
    cache.clear_prefix("p1", "decompile:")
    assert ("p1", "decompile:1000:None:0") not in cache
    assert ("p1", "objc_classes") in cache


def test_mmap_read_and_search_zero_ghidra_api(tmp_path: Path) -> None:
    from ghidra_mcp.memory_cache import (
        build_or_open_memory_mirror,
        open_existing_memory_mirror,
        read_bytes_from_mirror,
        search_bytes_in_mirror,
    )

    blob = b"\x11\x22\x33\x44" + b"\x00" * 12 + b"\xde\xad\xbe\xef" + b"\x00" * 12

    class _Addr:
        def __init__(self, v: int) -> None:
            self.v = v

        def add(self, d: int) -> "_Addr":
            return _Addr(self.v + d)

        def __str__(self) -> str:
            return f"{self.v:09x}"

    class _Blk:
        def getStart(self) -> _Addr:
            return _Addr(0x100000000)

        def getSize(self) -> int:
            return len(blob)

    class _Api:
        def getBytes(self, addr: _Addr, length: int) -> bytes:
            off = addr.v - 0x100000000
            return blob[off : off + length]

    bin_path = tmp_path / "p.mcp_mem.bin"
    built = build_or_open_memory_mirror(bin_path, _Api(), [_Blk()], lambda b: b)
    built.close()

    # 无需任何 Ghidra API 即可打开只读 mmap 并完成读字节 + 搜字节（供分析期豁免使用）
    mirror = open_existing_memory_mirror(bin_path)
    assert mirror is not None
    try:
        read_out = read_bytes_from_mirror(mirror, "0x100000000", 4)
        assert read_out == ("100000000", b"\x11\x22\x33\x44")
        search_out = search_bytes_in_mirror(
            mirror, b"\xde\xad\xbe\xef", start_address=None, max_results=5, scan_limit=1024
        )
        assert search_out is not None
        assert search_out["matches"] == ["100000010"]
        assert search_out["truncated"] is False
    finally:
        mirror.close()


def test_program_list_include_restorable_discovers_closed_projects(tmp_path: Path) -> None:
    import json

    from ghidra_mcp.runtime import ProgramWorkspace

    ws = object.__new__(ProgramWorkspace)
    ws._lock = __import__("threading").RLock()
    ws._programs = {}
    ws.project_location = tmp_path

    # 构造一个已落盘但未打开的 .gpr + .mcp_session.json
    (tmp_path / "proj_abc.gpr").write_text("gpr", encoding="utf-8")
    (tmp_path / "proj_abc.mcp_session.json").write_text(
        json.dumps(
            {
                "program_id": "deadbeef" * 4,
                "project_name": "proj_abc",
                "source": {"file_id": "a" * 32, "member": "Payload/App.app/App"},
            }
        ),
        encoding="utf-8",
    )

    # 默认保持空（兼容旧契约）
    assert ws.list_open() == []
    # include_restorable=True 可发现磁盘上的可恢复项目
    restorable = ws.list_open(include_restorable=True)
    assert restorable == [
        {
            "program_id": "deadbeef" * 4,
            "source": {"file_id": "a" * 32, "member": "Payload/App.app/App"},
            "state": "restorable",
        }
    ]


def test_workspace_save_fine_grained_preservation_and_hardening(tmp_path: Path) -> None:
    from contextlib import nullcontext
    import json

    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, _ProgramRecord

    class _Prog:
        def __init__(self, changed: bool) -> None:
            self._changed = changed

        def isChanged(self) -> bool:
            return self._changed

    class _Api:
        def __init__(self, prog: _Prog) -> None:
            self._prog = prog

        def getCurrentProgram(self) -> _Prog:
            return self._prog

    class _Decomp:
        def __init__(self) -> None:
            self.disposed = False

        def dispose(self) -> None:
            self.disposed = True

    class _Runtime(GhidraRuntime):
        def __init__(self) -> None:
            self.saves = 0

        def save(self, api: object) -> None:
            self.saves += 1

    runtime = _Runtime()
    ws = ProgramWorkspace(runtime, project_location=tmp_path)
    prog = _Prog(changed=False)
    api = _Api(prog)
    ws._programs["p1"] = _ProgramRecord(
        path=tmp_path / "a.bin",
        context=nullcontext(api),
        api=api,
        project_key=(str(tmp_path), "proj_fine"),
        source={},
    )

    # 1. Fixed 64-shard _artifact_build_locks never grows unboundedly.
    assert isinstance(ws._artifact_build_locks, tuple)
    assert len(ws._artifact_build_locks) == 64
    for i in range(200):
        assert ws.cached_artifact("p1", f"k{i}", lambda idx=i: idx) == i
    assert len(ws._artifact_build_locks) == 64

    # 2. Atomic _write_session_manifest writes valid JSON and leaves no temp files.
    ws._write_session_manifest(
        tmp_path,
        "proj_fine",
        program_id="p1",
        source={"file_id": "abc", "binary_path": "/secret/path"},
        fat_arch="arm64",
    )
    manifest_file = tmp_path / "proj_fine.mcp_session.json"
    assert manifest_file.is_file()
    assert json.loads(manifest_file.read_text(encoding="utf-8")) == {
        "program_id": "p1",
        "project_name": "proj_fine",
        "source": {"file_id": "abc"},
        "fat_arch": "arm64",
    }
    assert list(tmp_path.glob("*.mcp_session.tmp")) == []

    # 3. Fine-grained save() preserves decompilers, decompile cache, sqlite index, and mmap mirror.
    decomp = _Decomp()
    assert ws.checkin_decompiler("p1", None, decomp) is True
    ws._artifact_cache.put(("p1", "decompile:1000:None:0"), "int f(){}")
    idx_file = tmp_path / "proj_fine.mcp_index.sqlite3"
    mem_file = tmp_path / "proj_fine.mcp_mem.bin"
    idx_file.write_bytes(b"idx")
    mem_file.write_bytes(b"mem")

    ws.save(
        "p1",
        preserve_search_index=True,
        preserve_memory_mirror=True,
        preserve_decompilers=True,
        preserve_decompile_cache=True,
    )
    assert runtime.saves == 1
    assert decomp.disposed is False
    assert ("p1", "decompile:1000:None:0") in ws._artifact_cache
    assert idx_file.is_file()
    assert mem_file.is_file()

    # Default save() still invalidates all four layers for backwards compatibility.
    ws.save("p1")
    assert runtime.saves == 2
    assert decomp.disposed is True
    assert ("p1", "decompile:1000:None:0") not in ws._artifact_cache
    assert not idx_file.exists()
    assert not mem_file.exists()

    # 4. close() skips redundant runtime.save() when program.isChanged() is False.
    ws.close("p1")
    assert runtime.saves == 2

    # close() calls runtime.save() when program.isChanged() is True.
    prog_dirty = _Prog(changed=True)
    api_dirty = _Api(prog_dirty)
    ws._programs["p2"] = _ProgramRecord(
        path=tmp_path / "b.bin",
        context=nullcontext(api_dirty),
        api=api_dirty,
        project_key=(str(tmp_path), "proj_dirty"),
        source={},
    )
    ws.close("p2")
    assert runtime.saves == 3


def test_metadata_write_tools_preserve_search_index_and_memory_mirror() -> None:
    from ghidra_mcp.tools import operations, reverse

    save_calls: list[dict[str, bool]] = []

    class _Tag:
        def __init__(self, name: str) -> None:
            self._name = name

        def getName(self) -> str:
            return self._name

        def getComment(self) -> str:
            return ""

    class _Function:
        def __init__(self) -> None:
            self._tags: dict[str, _Tag] = {}

        def getName(self) -> str:
            return "f"

        def getEntryPoint(self) -> str:
            return "00400010"

        def addTag(self, name: str) -> None:
            self._tags[name] = _Tag(name)

        def removeTag(self, name: str) -> None:
            self._tags.pop(name, None)

        def getTags(self) -> list[_Tag]:
            return list(self._tags.values())

    class _BookmarkMgr:
        def setBookmark(self, *_args: object) -> None:
            pass

    class _Listing:
        def createData(self, addr: str, dt: object) -> object:
            return type(
                "D",
                (),
                {
                    "getAddress": lambda _s: addr,
                    "getLength": lambda _s: 4,
                    "getDataType": lambda _s: str(dt),
                },
            )()

    class _DTM:
        def getDataType(self, path: str) -> object:
            return path

    class _Prog:
        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            pass

        def getBookmarkManager(self) -> _BookmarkMgr:
            return _BookmarkMgr()

        def getListing(self) -> _Listing:
            return _Listing()

        def getDataTypeManager(self) -> _DTM:
            return _DTM()

    class _Api:
        def __init__(self) -> None:
            self._prog = _Prog()
            self._fn = _Function()

        def getCurrentProgram(self) -> _Prog:
            return self._prog

        def toAddr(self, addr: str) -> str:
            return addr

        def getFunctionContaining(self, _addr: str) -> _Function:
            return self._fn

    class _RecordingWorkspace:
        def __init__(self) -> None:
            self._api = _Api()

        def get(self, _pid: str) -> _Api:
            return self._api

        def save(
            self,
            _pid: str,
            *,
            preserve_search_index: bool = False,
            preserve_memory_mirror: bool = False,
            preserve_decompilers: bool = False,
            preserve_decompile_cache: bool = False,
        ) -> None:
            save_calls.append(
                {
                    "preserve_search_index": preserve_search_index,
                    "preserve_memory_mirror": preserve_memory_mirror,
                    "preserve_decompilers": preserve_decompilers,
                    "preserve_decompile_cache": preserve_decompile_cache,
                }
            )

    ws = _RecordingWorkspace()
    reg = ToolRegistry(max_default_tools=None)
    operations.register_operation_tools(reg, ws, None, lambda _pid: None)  # type: ignore[arg-type]
    reverse.register_reverse_tools(reg, ws, None)  # type: ignore[arg-type]
    tools = {t.name: t.handler for t in reg.enabled_tools()}

    tools["bookmark_set"]("p1", "00400010", "Note", "cat", "hi")
    tools["function_tag_update"]("p1", "00400010", "add", "crypto")
    tools["data_type_apply"]("p1", "00400010", "/int")

    assert save_calls == [
        {
            "preserve_search_index": True,
            "preserve_memory_mirror": True,
            "preserve_decompilers": True,
            "preserve_decompile_cache": True,
        },
        {
            "preserve_search_index": True,
            "preserve_memory_mirror": True,
            "preserve_decompilers": True,
            "preserve_decompile_cache": True,
        },
        {
            "preserve_search_index": True,
            "preserve_memory_mirror": True,
            "preserve_decompilers": False,
            "preserve_decompile_cache": False,
        },
    ]


def test_ghidra_runtime_jvm_extra_args_deduplicates_xmx(tmp_path: Path) -> None:
    from ghidra_mcp.runtime import GhidraRuntime

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )

    launcher_vmargs: list[str] = []

    class _FakeLauncher:
        def __init__(self, install_dir: Path) -> None:
            self.install_dir = install_dir

        def add_vmargs(self, *args: str) -> None:
            launcher_vmargs.extend(args)

        def start(self) -> None:
            pass

    module_with_launcher = type(
        "FakePyGhidraWithLauncher",
        (),
        {"HeadlessPyGhidraLauncher": _FakeLauncher},
    )()

    rt = GhidraRuntime(
        install,
        pyghidra_module=module_with_launcher,
        jvm_max_heap="24g",
        jvm_extra_args=("-Xmx48g", "-XX:+UseZGC", "-Dcpu.core.override=32", "-XX:+UseZGC", " "),
    )
    assert rt.jvm_args == ("-Xmx24g", "-XX:+UseZGC", "-Dcpu.core.override=32")
    assert sum(arg.startswith("-Xmx") for arg in rt.jvm_args) == 1
    rt.ensure_started()
    assert tuple(launcher_vmargs) == rt.jvm_args

    # Also verify pyghidra.start(..., jvm_args=...) fallback and -Xmx dedup when jvm_max_heap is %.
    start_calls: list[dict[str, object]] = []

    class _FakePyGhidraStart:
        @staticmethod
        def start(*, install_dir: Path, jvm_args: list[str] | None = None) -> object:
            start_calls.append({"install_dir": install_dir, "jvm_args": jvm_args})
            return object()

    rt_pct = GhidraRuntime(
        install,
        pyghidra_module=_FakePyGhidraStart,
        jvm_max_heap="70%",
        jvm_extra_args=("-Xmx48g", "-Xmx32g", "-Xms24g"),
    )
    assert rt_pct.jvm_args == ("-XX:MaxRAMPercentage=70", "-Xmx48g", "-Xms24g")
    assert sum(arg.startswith("-Xmx") for arg in rt_pct.jvm_args) == 1
    rt_pct.ensure_started()
    assert len(start_calls) == 1
    assert start_calls[0]["jvm_args"] == list(rt_pct.jvm_args)


def test_debounced_save_worker_coalesces_and_flushes_synchronously(tmp_path: Path) -> None:
    from contextlib import nullcontext
    import time

    from ghidra_mcp.runtime import (
        DebouncedSaveWorker,
        GhidraRuntime,
        ProgramWorkspace,
        _ProgramRecord,
    )

    # 1. Coalescing multiple rapid schedule_save calls into a single flush after quiet window.
    flushed_ids: list[str] = []
    worker = DebouncedSaveWorker(
        flushed_ids.append,
        quiet_seconds=0.05,
        max_dirty_seconds=0.5,
    )
    try:
        for _ in range(5):
            worker.schedule_save("p1")
            time.sleep(0.01)
        deadline = time.monotonic() + 1.0
        while not flushed_ids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert flushed_ids == ["p1"]
    finally:
        worker.stop()

    # 2. Workspace opt-in defer_disk_save + synchronous flush on flush_pending_saves/close/close_all.
    class _Prog:
        def __init__(self, changed: bool) -> None:
            self._changed = changed

        def isChanged(self) -> bool:
            return self._changed

    class _Api:
        def __init__(self, prog: _Prog) -> None:
            self._prog = prog

        def getCurrentProgram(self) -> _Prog:
            return self._prog

    class _Runtime(GhidraRuntime):
        def __init__(self) -> None:
            self.saved_apis: list[_Api] = []

        def save(self, api: _Api) -> None:  # type: ignore[override]
            self.saved_apis.append(api)

    runtime = _Runtime()
    ws = ProgramWorkspace(runtime, project_location=tmp_path)
    p_dirty = _Prog(changed=True)
    p_clean = _Prog(changed=False)
    api_dirty = _Api(p_dirty)
    api_clean = _Api(p_clean)

    ws._programs["p_dirty"] = _ProgramRecord(
        path=tmp_path / "dirty.bin",
        context=nullcontext(api_dirty),
        api=api_dirty,
        project_key=(str(tmp_path), "proj_d"),
        source={},
    )
    ws._programs["p_clean"] = _ProgramRecord(
        path=tmp_path / "clean.bin",
        context=nullcontext(api_clean),
        api=api_clean,
        project_key=(str(tmp_path), "proj_c"),
        source={},
    )

    try:
        # Deferred save does not immediately write to disk.
        ws.save(
            "p_dirty",
            preserve_search_index=True,
            preserve_memory_mirror=True,
            preserve_decompilers=True,
            preserve_decompile_cache=True,
            defer_disk_save=True,
        )
        ws.save(
            "p_clean",
            preserve_search_index=True,
            preserve_memory_mirror=True,
            preserve_decompilers=True,
            preserve_decompile_cache=True,
            defer_disk_save=True,
        )
        assert len(runtime.saved_apis) == 0

        # Synchronous flush writes p_dirty (isChanged=True) and skips p_clean (isChanged=False).
        assert ws.flush_pending_saves("p_dirty") == 1
        assert runtime.saved_apis == [api_dirty]
        assert ws.flush_pending_saves("p_clean") == 1
        assert runtime.saved_apis == [api_dirty]

        # Re-schedule p_dirty and close(): close flushes once and does not double-save.
        ws.save("p_dirty", preserve_search_index=True, preserve_memory_mirror=True, defer_disk_save=True)
        ws.close("p_dirty")
        assert runtime.saved_apis == [api_dirty, api_dirty]
    finally:
        ws.close_all()

