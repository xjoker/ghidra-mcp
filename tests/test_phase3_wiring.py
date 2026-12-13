"""Phase 3 wiring tests: 5 internal read-only tools wired into search/inspect facade & _PARALLEL_READ_TOOLS."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
import struct
from typing import Any

import pytest

from ghidra_mcp import memory_cache, ollvm_strip
from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.facade import MAX_PUBLIC_CORE_TOOLS
from ghidra_mcp.server import _PARALLEL_READ_TOOLS, _uses_read_lock, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError


def _call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def _encode_arm64_movz(rd: int, imm16: int, shift: int = 0, is64: bool = False) -> int:
    sf = 1 if is64 else 0
    hw = shift // 16
    return (sf << 31) | (0b10 << 29) | (0b100101 << 23) | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _encode_arm64_movk(rd: int, imm16: int, shift: int = 0, is64: bool = False) -> int:
    sf = 1 if is64 else 0
    hw = shift // 16
    return (sf << 31) | (0b11 << 29) | (0b100101 << 23) | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _encode_arm64_cmp_reg(rn: int, rm: int, is64: bool = False) -> int:
    sf = 1 if is64 else 0
    return (sf << 31) | (0b11 << 29) | (0b01011 << 24) | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | 31


def _make_arm64_code_bytes(const32: int = 0x12345678) -> bytes:
    insns = [
        _encode_arm64_movz(0, const32 & 0xFFFF, shift=0, is64=False),
        _encode_arm64_movk(0, (const32 >> 16) & 0xFFFF, shift=16, is64=False),
        _encode_arm64_cmp_reg(1, 0, is64=False),
        0xD65F03C0,  # RET
    ]
    return b"".join(struct.pack("<I", w) for w in insns)


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> "_FakeAddr":
        return _FakeAddr(self._offset + int(delta))

    def __str__(self) -> str:
        return f"{self._offset:08x}"


class _FakeMemBlock:
    def __init__(self, name: str, start: int, data: bytes, *, execute: bool, write: bool = False) -> None:
        self._name = name
        self._start = start
        self._data = data
        self._execute = execute
        self._write = write

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self._start)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self._start + len(self._data) - 1)

    def getSize(self) -> int:
        return len(self._data)

    def isRead(self) -> bool:
        return True

    def isWrite(self) -> bool:
        return self._write

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return True


class _FakeMemory:
    def __init__(self, blocks: list[_FakeMemBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_FakeMemBlock]:
        return list(self._blocks)

    def getBytes(self, addr: Any, buf: bytearray) -> int:
        off = addr.getOffset() if hasattr(addr, "getOffset") else int(str(addr), 16)
        for blk in self._blocks:
            if blk._start <= off < blk._start + len(blk._data):
                rel = off - blk._start
                chunk = blk._data[rel : rel + len(buf)]
                buf[: len(chunk)] = chunk
                return len(chunk)
        raise RuntimeError("unmapped")


class _FakeBody:
    def __init__(self, start: int, end: int) -> None:
        self._start = start
        self._end = end

    def getMinAddress(self) -> _FakeAddr:
        return _FakeAddr(self._start)

    def getMaxAddress(self) -> _FakeAddr:
        return _FakeAddr(self._end)


class _FakeFunction:
    def __init__(
        self,
        name: str,
        start: int,
        end: int,
        basic_blocks: list[ollvm_strip.BasicBlockNode] | None = None,
    ) -> None:
        self._name = name
        self._start = start
        self._end = end
        self._basic_blocks = basic_blocks or []

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> _FakeAddr:
        return _FakeAddr(self._start)

    def getBody(self) -> _FakeBody:
        return _FakeBody(self._start, self._end)

    def getBasicBlocks(self) -> list[ollvm_strip.BasicBlockNode]:
        return list(self._basic_blocks)


class _FakeWorkspace:
    def __init__(self, tmp_path: Path) -> None:
        code_base = 0x1000
        code_bytes = _make_arm64_code_bytes(0x12345678)
        full_code = code_bytes + b"\x1f\x20\x03\xd5" * ((0x200 - len(code_bytes)) // 4)

        magic = 0x55550000
        anchors = [0x1000 + i * 0x40 for i in range(6)]
        table_bytes = b"".join(struct.pack("<Q", (a - magic) & 0xFFFFFFFFFFFFFFFF) for a in anchors)
        blob_bytes = b"\x00" * 64

        self._mem_blocks = [
            _FakeMemBlock(".text", code_base, full_code, execute=True),
            _FakeMemBlock(".data.rel.ro", 0x4000, table_bytes, execute=False),
            _FakeMemBlock(".rodata", 0x5000, blob_bytes, execute=False),
        ]

        cfg_blocks = [
            ollvm_strip.BasicBlockNode(
                address=0x1000,
                end_address=0x1010,
                successors=(0x1010,),
                instructions=(
                    ollvm_strip.InstructionNode(0x1000, "mov", "w8, #0x1", "mov w8, #0x1"),
                    ollvm_strip.InstructionNode(0x1004, "b", "0x1010", "b 0x1010"),
                ),
            ),
            ollvm_strip.BasicBlockNode(
                address=0x1010,
                end_address=0x1020,
                successors=(),
                instructions=(
                    ollvm_strip.InstructionNode(0x1010, "ret", "", "ret"),
                ),
            ),
        ]
        self._functions = [
            _FakeFunction(f"func_{i}", a, a + 0x3F, cfg_blocks if i == 0 else None)
            for i, a in enumerate(anchors)
        ]

        # Build a real MemoryMirror on disk for zero-JVM engines
        api = self.get("p1")

        self._mirror = memory_cache.build_or_open_memory_mirror(
            tmp_path / "p1.mirror.bin",
            api,
            self._mem_blocks,
            bytes,
        )

    def close(self) -> None:
        self._mirror.close()

    def get_memory_mirror(self, program_id: str) -> memory_cache.MemoryMirror:
        assert program_id == "p1"
        return self._mirror

    def get(self, program_id: str) -> Any:
        assert program_id == "p1"
        ws = self

        class _FM:
            def getFunctions(self, _forward: bool) -> list[_FakeFunction]:
                return list(ws._functions)

        class _Listing:
            def getInstructions(self, _body: Any, _forward: bool) -> list[Any]:
                return []

        class _Prog:
            def getFunctionManager(self) -> _FM:
                return _FM()

            def getMemory(self) -> _FakeMemory:
                return _FakeMemory(ws._mem_blocks)

            def getListing(self) -> _Listing:
                return _Listing()

            def getAddressFactory(self) -> Any:
                return None

        class _Api:
            def getCurrentProgram(self) -> _Prog:
                return _Prog()

            def toAddr(self, value: str) -> _FakeAddr | None:
                try:
                    return _FakeAddr(int(value, 16 if not value.lower().startswith("0x") else 0))
                except ValueError:
                    return None

            def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunction | None:
                off = addr.getOffset()
                for fn in ws._functions:
                    if fn._start <= off <= fn._end:
                        return fn
                return None

            def getBytes(self, addr: _FakeAddr, size: int) -> bytes:
                buf = bytearray(size)
                n = _FakeMemory(ws._mem_blocks).getBytes(addr, buf)
                return bytes(buf[:n])

        return _Api()


PHASE3_INTERNAL_TOOLS = (
    "ollvm_scan",
    "magic_tables_scan",
    "const_prop_search",
    "artifact_falsify",
    "ollvm_deobfuscate",
)


def test_zero_new_top_level_tools_and_parallel_read_lock_classification(transfer, tmp_path: Path) -> None:
    ws = _FakeWorkspace(tmp_path)
    try:
        reg = build_default_registry(ws, object(), lambda _jid: None, transfer)  # type: ignore[arg-type]

        app = create_mcp_app(reg, host="127.0.0.1", port=8765, transfer=transfer)
        exposed = asyncio.run(app.list_tools())
        assert len(exposed) == MAX_PUBLIC_CORE_TOOLS == 6

        for name in PHASE3_INTERNAL_TOOLS:
            tool_def = reg.internal_registry.get(name)
            assert tool_def is not None, f"missing internal tool {name}"
            assert tool_def.group == "internal"
            assert name in _PARALLEL_READ_TOOLS
            assert _uses_read_lock(tool_def) is True
    finally:
        ws.close()


def test_facade_help_exposes_all_five_new_kinds(transfer, tmp_path: Path) -> None:
    ws = _FakeWorkspace(tmp_path)
    try:
        reg = build_default_registry(ws, object(), lambda _jid: None, transfer)  # type: ignore[arg-type]
        handlers = {t.name: t.handler for t in reg.enabled_tools()}

        search_help = _call(handlers["search"], program_id="p1", kind="help")
        assert {"ollvm", "magic_tables", "computed_const"} <= set(search_help["supported"])

        inspect_help = _call(handlers["inspect"], program_id="p1", kind="help")
        assert {"falsify", "deobfuscate"} <= set(inspect_help["supported"])
    finally:
        ws.close()


def test_search_routes_ollvm_magic_tables_and_computed_const_end_to_end(transfer, tmp_path: Path) -> None:
    ws = _FakeWorkspace(tmp_path)
    try:
        reg = build_default_registry(ws, object(), lambda _jid: None, transfer)  # type: ignore[arg-type]
        search = {t.name: t.handler for t in reg.enabled_tools()}["search"]

        # 1. search(kind="ollvm")
        ollvm_res = _call(
            search,
            program_id="p1",
            kind="ollvm",
            query="cff",
            limit=10,
            offset=0,
            args={"min_score": 0},
        )
        assert "findings" in ollvm_res and "summary" in ollvm_res
        assert ollvm_res["obf_type"] == "cff"
        assert ollvm_res["limit"] == 10

        # 2. search(kind="magic_tables")
        mt_res = _call(
            search,
            program_id="p1",
            kind="magic_tables",
            args={"min_cluster_size": 5, "min_anchor_ratio": 0.7},
        )
        assert mt_res["total_clusters"] >= 1
        assert any(c["magic"] == "0x55550000" or c["magic"] == 0x55550000 for c in mt_res["clusters"])

        # 3. search(kind="computed_const")
        cp_res = _call(
            search,
            program_id="p1",
            kind="computed_const",
            query="0x12345678",
            limit=20,
            offset=0,
        )
        assert cp_res["total"] >= 1
        assert cp_res["matches"][0]["value"] == "0x12345678" or cp_res["matches"][0]["value"] == 0x12345678
    finally:
        ws.close()


def test_inspect_routes_falsify_and_deobfuscate_end_to_end(transfer, tmp_path: Path) -> None:
    ws = _FakeWorkspace(tmp_path)
    try:
        reg = build_default_registry(ws, object(), lambda _jid: None, transfer)  # type: ignore[arg-type]
        inspect_tool = {t.name: t.handler for t in reg.enabled_tools()}["inspect"]

        # 4a. inspect(kind="falsify") -> blob
        blob_res = _call(
            inspect_tool,
            program_id="p1",
            kind="falsify",
            target="0x5000",
            args={"kind": "blob", "length": 32},
        )
        assert blob_res["size"] == 32
        assert blob_res["zero_ratio"] == 1.0
        assert blob_res["verdict"] == "LOW_ENTROPY_DATA"

        # 4b. inspect(kind="falsify") -> constant (present in ARM64 MOVZ+MOVK)
        const_res = _call(
            inspect_tool,
            program_id="p1",
            kind="falsify",
            target="0x12345678",
            args={"kind": "constant"},
        )
        assert const_res["total_hits"] >= 1

        # 4c. inspect(kind="falsify") -> gf256
        gf_res = _call(
            inspect_tool,
            program_id="p1",
            kind="falsify",
            args={"kind": "gf256", "matrix_a": [[1, 0], [0, 1]], "vector_b": [3, 5]},
        )
        assert gf_res["solution"] == [3, 5]
        assert gf_res["rank"] == 2

        # 5a. inspect(kind="deobfuscate") -> mode="mba"
        mba_res = _call(
            inspect_tool,
            program_id="p1",
            kind="deobfuscate",
            args={"mode": "mba", "expression": "(x ^ y) + 2 * (x & y)"},
        )
        assert mba_res["simplified"] == "x + y"
        assert mba_res["verified"] is True

        # 5b. inspect(kind="deobfuscate") -> mode="cfg"
        cfg_res = _call(
            inspect_tool,
            program_id="p1",
            kind="deobfuscate",
            target="0x1000",
            args={"mode": "cfg"},
        )
        assert cfg_res["original_block_count"] == 2
        assert "mermaid" in cfg_res
    finally:
        ws.close()


def test_phase3_tools_input_validation_errors(transfer, tmp_path: Path) -> None:
    ws = _FakeWorkspace(tmp_path)
    try:
        reg = build_default_registry(ws, object(), lambda _jid: None, transfer)  # type: ignore[arg-type]
        handlers = {t.name: t.handler for t in reg.enabled_tools()}

        with pytest.raises(ToolInputError, match="无效的 obf_type"):
            _call(handlers["search"], program_id="p1", kind="ollvm", query="unknown_mode")

        with pytest.raises(ToolInputError, match="不支持的 falsify 类型"):
            _call(handlers["inspect"], program_id="p1", kind="falsify", args={"kind": "bogus"})

        with pytest.raises(ToolInputError, match="不支持的 deobfuscate 模式"):
            _call(handlers["inspect"], program_id="p1", kind="deobfuscate", args={"mode": "bogus"})

        with pytest.raises(ToolInputError, match="必须提供非空 expression"):
            _call(handlers["inspect"], program_id="p1", kind="deobfuscate", args={"mode": "mba"})
    finally:
        ws.close()
