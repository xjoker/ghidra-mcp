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
    def getName(self) -> str:
        return "fn_a"

    def getEntryPoint(self) -> str:
        return "00400010"


class _FakeAPI:
    def getCurrentProgram(self) -> object:
        return object()

    def toAddr(self, address: str) -> str:
        return address

    def getFunctionContaining(self, address: str) -> _FakeFunction:
        return _FakeFunction()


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
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, ws)  # type: ignore[arg-type]
    decompile = {t.name: t.handler for t in registry.enabled_tools()}["decompile_function"]

    # 连续两次同配置调用应复用同一个 DecompInterface
    decompile("prog-1", "00400010", resolve_objc=False)
    decompile("prog-1", "00400010", resolve_objc=False)
    assert len(created) == 1
    assert created[0].opened == 1
    assert created[0].disposed is False

    # 不同 max_instructions 应分桶新建
    decompile("prog-1", "00400010", resolve_objc=False, max_instructions=200_000)
    assert len(created) == 2
    assert created[1].max_instructions == 200_000

    # 失败时应立即 dispose，不归还池中
    should_fail["flag"] = True
    with pytest.raises(RuntimeError, match="反编译失败"):
        decompile("prog-1", "00400010", resolve_objc=False)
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
    registry = ToolRegistry()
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
