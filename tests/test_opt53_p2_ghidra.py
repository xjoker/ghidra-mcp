"""Opt-53 P2 regression tests for Ghidra tools & facade polish."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.tools import navigation, operations, writes
from ghidra_mcp.tools.navigation import ToolInputError


_DUMMY_DESC = "测试工具。\n\n输入输出与副作用：测试。\n\n何时使用：测试。"


@dataclass(frozen=True)
class _Addr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> "_Addr":
        return _Addr(self.offset + delta)

    def subtract(self, other: "_Addr") -> int:
        return self.offset - other.offset

    def compareTo(self, other: "_Addr") -> int:
        return (self.offset > other.offset) - (self.offset < other.offset)

    def __str__(self) -> str:
        return f"{self.offset:08x}"


class _SyncRunner:
    def __init__(self, registry: ToolRegistry) -> None:
        self._registry = registry
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def run_sync(self, tool_name: str, kwargs: dict[str, Any]) -> Any:
        self.calls.append((tool_name, dict(kwargs)))
        tool = self._registry.get(tool_name)
        assert tool is not None, f"missing internal tool: {tool_name}"
        return tool.handler(**kwargs)

    async def run_async(
        self,
        tool_name: str,
        kwargs: dict[str, Any],
        *,
        post_unlock_enricher: Any = None,
    ) -> Any:
        res = self.run_sync(tool_name, kwargs)
        if callable(post_unlock_enricher):
            return post_unlock_enricher(res)
        return res


# ---- 1. operations.py memory_search align + facade forwarding -------------------------------


def test_memory_search_align_validation_and_filtering_across_backends(tmp_path: Path) -> None:
    # Pattern "dead" placed at offsets +0 (aligned 4), +2 (unaligned), +4 (aligned 4), +9 (unaligned), +12 (aligned 4)
    raw = bytearray(16)
    for pos in (0, 2, 4, 9, 12):
        raw[pos : pos + 2] = b"\xde\xad"
    data = bytes(raw)

    # 1a. Mirror fast path
    bin_path = tmp_path / "mem.bin"
    meta_path = tmp_path / "mem.meta.json"
    bin_path.write_bytes(data)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(data),
                "blocks": [{"start": "00400000", "size": len(data), "file_offset": 0}],
            }
        ),
        encoding="utf-8",
    )
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00400000", size=len(data), file_offset=0),),
        len(data),
    )

    class _MirrorWS:
        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

    try:
        reg = ToolRegistry(max_default_tools=None)
        operations.register_operation_tools(reg, _MirrorWS(), object(), lambda _p: {})  # type: ignore[arg-type]
        mem_search = {t.name: t.handler for t in reg.all_tools()}["memory_search"]

        # Validation errors
        for bad_align in (0, -4, 4097, True):
            with pytest.raises(ToolInputError, match="align"):
                mem_search("p1", "dead", align=bad_align)  # type: ignore[arg-type]

        # Unaligned returns all 5
        all_res = mem_search("p1", "dead")
        assert all_res["matches"] == ["00400000", "00400002", "00400004", "00400009", "0040000c"]

        # align=4 filters out +2 and +9
        aligned_res = mem_search("p1", "dead", align=4)
        assert aligned_res["matches"] == ["00400000", "00400004", "0040000c"]

        # align=4 with max_results=1 paginates cleanly via next_start_address
        page1 = mem_search("p1", "dead", max_results=1, align=4)
        assert page1["matches"] == ["00400000"]
        assert page1["truncated"] is True
        assert page1["truncated_reason"] == "max_results"
        assert page1["next_start_address"] is not None

        page2 = mem_search(
            "p1", "dead", max_results=2, start_address=str(page1["next_start_address"]), align=4
        )
        assert page2["matches"] == ["00400004", "0040000c"]
    finally:
        mirror.close()

    # 1b. Non-mirror streaming & cached-blocks paths
    class _Block:
        def isInitialized(self) -> bool:
            return True

        def getSize(self) -> int:
            return len(data)

        def getStart(self) -> _Addr:
            return _Addr(0x400000)

    class _Memory:
        def getBlocks(self) -> list[_Block]:
            return [_Block()]

    class _Program:
        def getMemory(self) -> _Memory:
            return _Memory()

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value.replace("0x", ""), 16))

        def getBytes(self, addr: _Addr, length: int) -> bytes:
            rel = addr.offset - 0x400000
            return data[rel : rel + length]

    class _StreamWS:
        def get(self, _pid: str) -> _API:
            return _API()

    class _CachedWS(_StreamWS):
        def cached_artifact(self, _pid: str, _key: str, loader: Any) -> Any:
            return loader()

    for ws in (_StreamWS(), _CachedWS()):
        reg = ToolRegistry(max_default_tools=None)
        operations.register_operation_tools(reg, ws, object(), lambda _p: {})  # type: ignore[arg-type]
        mem_search = {t.name: t.handler for t in reg.all_tools()}["memory_search"]
        res = mem_search("p1", "dead", align=4)
        assert res["matches"] == ["00400000", "00400004", "0040000c"]


def test_facade_search_memory_forwards_align_and_strips_on_split_immediate() -> None:
    internal = ToolRegistry(max_default_tools=None)

    def memory_search(
        program_id: str,
        hex_pattern: str,
        max_results: int = 100,
        start_address: str | None = None,
        align: int | None = None,
    ) -> dict[str, Any]:
        return {
            "matches": ["00400000", "00400004"],
            "hits": [
                {"address": "00400000", "function": "f0", "entry_point": "00400000"},
                {"address": "00400004", "function": "f0", "entry_point": "00400000"},
            ],
            "align": align,
            "next_address": None,
        }

    def memory_search_immediate(
        program_id: str,
        value: str | int,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return {"value": str(value), "matches": []}

    internal.register(ToolDefinition("memory_search", _DUMMY_DESC, memory_search))
    internal.register(ToolDefinition("memory_search_immediate", _DUMMY_DESC, memory_search_immediate))
    runner = _SyncRunner(internal)
    facade = build_facade_registry(internal, runner)
    search_tool = facade.get("search")
    assert search_tool is not None

    res = asyncio.run(
        search_tool.handler(program_id="p1", kind="memory", query="dead", args={"align": 4})
    )
    assert res["align"] == 4
    assert runner.calls[-1][0] == "memory_search"
    assert runner.calls[-1][1]["align"] == 4

    # When split_immediate=True routes to memory_search_immediate, align is stripped cleanly
    res_imm = asyncio.run(
        search_tool.handler(
            program_id="p1",
            kind="memory",
            query="0x1234",
            args={"split_immediate": True, "align": 4},
        )
    )
    assert res_imm["value"] == "0x1234"
    assert runner.calls[-1][0] == "memory_search_immediate"
    assert "align" not in runner.calls[-1][1]


# ---- 2. memory_search_immediate enrichment with function & entry_point ----------------------


def test_immediate_search_enrichment_populates_function_and_entry_point(tmp_path: Path) -> None:
    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text(
        "00401000\tcrypto_round\t0\t0\tvoid crypto_round(void)\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "idx.sqlite"
    search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv)

    class _IndexWS:
        def search_index_path(self, _pid: str) -> Path:
            return db_path

    raw_payload = {
        "value": "0x9e3779b9",
        "matches": [
            {
                "address": "00401024",
                "end_address": "00401028",
                "register": "w8",
                "instructions": ["movz w8, #0x79b9", "movk w8, #0x9e37, lsl #16"],
                "function": None,
            }
        ],
        "total": 1,
        "limit": 50,
        "offset": 0,
    }

    # Direct helper call
    enriched = operations.enrich_immediate_search_result(raw_payload, _IndexWS(), "p1")
    assert enriched["matches"][0]["function"] == "crypto_round"
    assert enriched["matches"][0]["entry_point"] == "00401000"

    # Via facade search(kind="immediate")
    internal = ToolRegistry(max_default_tools=None)
    internal.register(
        ToolDefinition(
            "memory_search_immediate",
            _DUMMY_DESC,
            lambda program_id, value, limit=50, offset=0: raw_payload,
        )
    )
    runner = _SyncRunner(internal)
    facade = build_facade_registry(internal, runner, workspace=_IndexWS())
    search_tool = facade.get("search")
    assert search_tool is not None

    facade_res = asyncio.run(
        search_tool.handler(program_id="p1", kind="immediate", query="0x9e3779b9")
    )
    assert facade_res["matches"][0]["function"] == "crypto_round"
    assert facade_res["matches"][0]["entry_point"] == "00401000"


# ---- 3. navigation.py memory_read file_fallback ---------------------------------------------


def test_memory_read_file_fallback_strict_by_default_and_reads_raw_file(tmp_path: Path) -> None:
    class MemoryAccessException(Exception):
        pass

    raw_file = tmp_path / "secret_host_dir" / "target.bin"
    raw_file.parent.mkdir()
    raw_file.write_bytes(b"\x00" * 0x200 + b"DEADBEEF" + b"\x11\x22\x33\x44")

    class _SourceInfo:
        def getMinAddress(self) -> _Addr:
            return _Addr(0x10000)

        def getMaxAddress(self) -> _Addr:
            return _Addr(0x100FF)

        def getFileBytesOffset(self, addr: _Addr) -> int:
            return 0x200 + (addr.offset - 0x10000)

    class _Block:
        def getStart(self) -> _Addr:
            return _Addr(0x10000)

        def getSourceInfos(self) -> list[_SourceInfo]:
            return [_SourceInfo()]

    class _Memory:
        def getBlock(self, addr: _Addr) -> _Block | None:
            return _Block() if 0x10000 <= addr.offset <= 0x100FF else None

    class _Program:
        def getMemory(self) -> _Memory:
            return _Memory()

        def getExecutablePath(self) -> str:
            return str(raw_file)

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, value: str) -> _Addr:
            return _Addr(int(value.replace("0x", ""), 16))

        def getBytes(self, _addr: _Addr, _length: int) -> bytes:
            raise MemoryAccessException("Uninitialized block")

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry(max_default_tools=None)
    navigation.register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    mem_read = {t.name: t.handler for t in reg.all_tools()}["memory_read"]

    # Default file_fallback=False stays strict
    with pytest.raises(ToolInputError) as exc_info:
        mem_read("p1", "0x10000", 8)
    assert "MemoryAccessException" not in str(exc_info.value)
    assert "secret_host_dir" not in str(exc_info.value)

    # file_fallback=True reads from raw file via MemoryBlockSourceInfo offset
    res = mem_read("p1", "0x10000", 8, interpret=True, file_fallback=True)
    assert res["hex"] == b"DEADBEEF".hex()
    assert res["ascii"] == "DEADBEEF"
    assert res["source"] == "raw_file_fallback"
    assert isinstance(res["warning"], str) and res["warning"]
    assert "secret_host_dir" not in str(res["warning"])

    # Out-of-file-range address with file_fallback=True raises clean ToolInputError without host path
    with pytest.raises(ToolInputError) as miss_exc:
        mem_read("p1", "0x99999999", 8, file_fallback=True)
    assert "secret_host_dir" not in str(miss_exc.value)
    assert "MemoryAccessException" not in str(miss_exc.value)


# ---- 4. writes.py function_create auto-naming -----------------------------------------------


def test_function_create_empty_or_none_name_generates_fun_without_0x(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_names: list[str] = []

    class _Fn:
        def __init__(self, ep: str, name: str) -> None:
            self._ep = ep
            self._name = name

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> str:
            return self._ep

        def getSignature(self) -> str:
            return f"void {self._name}(void)"

        def isExternal(self) -> bool:
            return False

        def isThunk(self) -> bool:
            return False

    class _Program:
        def startTransaction(self, _desc: str) -> int:
            return 1

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            return None

    class _API:
        def getCurrentProgram(self) -> _Program:
            return _Program()

        def toAddr(self, value: str) -> str:
            return value

        def getFunctionAt(self, _addr: Any) -> None:
            return None

        def getFunctionContaining(self, _addr: Any) -> None:
            return None

        def createFunction(self, addr: Any, name: str) -> _Fn:
            created_names.append(name)
            return _Fn(str(addr), name)

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

        def save(self, _pid: str, **_kw: Any) -> None:
            return None

    reg = ToolRegistry(max_default_tools=None)
    writes.register_write_tools(reg, _WS())  # type: ignore[arg-type]
    fn_create = {t.name: t.handler for t in reg.all_tools()}["function_create"]

    res_none = fn_create("p1", "0x401234", None)
    assert res_none["name"] == "FUN_00401234"
    res_empty = fn_create("p1", "0x401238", "")
    assert res_empty["name"] == "FUN_00401238"
    assert created_names == ["FUN_00401234", "FUN_00401238"]


# ---- 5. facade.py program(action="analysis_cancel") -----------------------------------------


def test_facade_program_analysis_cancel_validates_job_id_without_leaking_locals() -> None:
    cancelled: list[tuple[str, bool]] = []

    class _Jobs:
        def cancel(self, analysis_job_id: str, force: bool = False) -> dict[str, Any]:
            cancelled.append((analysis_job_id, force))
            return {"analysis_job_id": analysis_job_id, "status": "cancelling"}

    internal = ToolRegistry(max_default_tools=None)
    operations.register_operation_tools(internal, object(), _Jobs(), lambda _p: {})  # type: ignore[arg-type]
    runner = _SyncRunner(internal)
    facade = build_facade_registry(internal, runner)
    program_tool = facade.get("workspace")
    assert program_tool is not None

    # Missing analysis_job_id raises clean ToolInputError and never leaks register_operation_tools.<locals>
    for kwargs in (
        {"action": "analysis_cancel"},
        {"action": "analysis_cancel", "program_id": "p1"},
        {"action": "analysis_cancel", "args": {"analysis_job_id": "   "}},
    ):
        with pytest.raises(ToolInputError) as exc_info:
            asyncio.run(program_tool.handler(**kwargs))
        msg = str(exc_info.value)
        assert "analysis_job_id" in msg
        assert "register_operation_tools" not in msg
        assert "<locals>" not in msg

    # Valid args={"analysis_job_id": ...} works
    ok = asyncio.run(
        program_tool.handler(
            action="analysis_cancel", args={"analysis_job_id": "job-99", "force": True}
        )
    )
    assert ok["status"] == "cancelling"
    assert cancelled[-1] == ("job-99", True)

    # Alias args={"job_id": ...} works
    ok_alias = asyncio.run(
        program_tool.handler(action="analysis_cancel", args={"job_id": "job-100"})
    )
    assert ok_alias["analysis_job_id"] == "job-100"
    assert cancelled[-1] == ("job-100", False)

    # Direct internal call without job id also raises clean ToolInputError
    cancel_fn = {t.name: t.handler for t in internal.all_tools()}["analysis_cancel"]
    with pytest.raises(ToolInputError, match="analysis_job_id"):
        cancel_fn()
