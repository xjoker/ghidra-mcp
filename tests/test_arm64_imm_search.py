from __future__ import annotations

import json
import struct
import time
from pathlib import Path

import pytest

from ghidra_mcp.arm64_imm import (
    parse_immediate_value,
    scan_buffer_arm64_immediates,
    scan_mirror_arm64_immediates,
)
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.listing import register_listing_tools
from ghidra_mcp.tools.navigation import ToolInputError


# ---- ARM64 指令编码辅助函数 ----------------------------------------------------------------------

NOP = 0xD503201F
RET = 0xD65F03C0


def enc_movz(rd: int, imm16: int, hw: int = 0, *, sf: int = 0) -> int:
    return (sf << 31) | 0x52800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_movn(rd: int, imm16: int, hw: int = 0, *, sf: int = 0) -> int:
    return (sf << 31) | 0x12800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_movk(rd: int, imm16: int, hw: int = 0, *, sf: int = 0) -> int:
    return (sf << 31) | 0x72800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_add_imm(rd: int, rn: int, imm12: int = 1, *, sf: int = 0, sh: int = 0) -> int:
    return (
        (sf << 31)
        | 0x11000000
        | ((sh & 1) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_sub_imm(rd: int, rn: int, imm12: int = 1, *, sf: int = 0, sh: int = 0) -> int:
    return (
        (sf << 31)
        | 0x51000000
        | ((sh & 1) << 22)
        | ((imm12 & 0xFFF) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_orr_imm(rd: int, rn: int, n_bit: int, immr: int, imms: int, *, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x32000000
        | ((n_bit & 1) << 22)
        | ((immr & 0x3F) << 16)
        | ((imms & 0x3F) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_eor_imm(rd: int, rn: int, n_bit: int, immr: int, imms: int, *, sf: int = 0) -> int:
    return (
        (sf << 31)
        | 0x52000000
        | ((n_bit & 1) << 22)
        | ((immr & 0x3F) << 16)
        | ((imms & 0x3F) << 10)
        | ((rn & 31) << 5)
        | (rd & 31)
    )


def enc_cmn_reg(rn: int, rm: int, *, sf: int = 0) -> int:
    # CMN <W|X>n, <W|X>m  (ADDS WZR/XZR, Rn, Rm)
    return (sf << 31) | 0x2B00001F | ((rm & 31) << 16) | ((rn & 31) << 5)


def enc_str_uoff(rt: int, rn: int, imm12: int = 0, *, sf: int = 0) -> int:
    # STR Wt/Xt, [Xn, #imm]
    base = 0xF9000000 if sf else 0xB9000000
    return base | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_ldr_uoff(rt: int, rn: int, imm12: int = 0, *, sf: int = 0) -> int:
    # LDR Wt/Xt, [Xn, #imm]
    base = 0xF9400000 if sf else 0xB9400000
    return base | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def enc_b(imm26: int = 2) -> int:
    return 0x14000000 | (imm26 & 0x03FFFFFF)


def pack_insns(*words: int) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


# ---- Mock Ghidra 对象 ----------------------------------------------------------------------------


class _FakeAddr(str):
    def add(self, offset: int) -> "_FakeAddr":
        return _FakeAddr(f"{int(self, 16) + offset:016x}")

    def getOffset(self) -> int:
        return int(self, 16)

    def getAddressSpace(self) -> object:
        return type("Space", (), {"getName": lambda _self: "ram"})()


class _FakeBlock:
    def __init__(
        self,
        name: str,
        start: int,
        data: bytes,
        *,
        execute: bool = True,
        initialized: bool = True,
    ) -> None:
        self._name = name
        self._start = start
        self._data = data
        self._execute = execute
        self._initialized = initialized

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(f"{self._start:016x}")

    def getSize(self) -> int:
        return len(self._data)

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return self._initialized


class _FakeFunction:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class _FakeFunctionManager:
    def __init__(self, ranges: list[tuple[int, int, str]]) -> None:
        self._ranges = ranges

    def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunction | None:
        off = addr.getOffset()
        for start, end, name in self._ranges:
            if start <= off < end:
                return _FakeFunction(name)
        return None


class _FakeProgram:
    def __init__(self, blocks: list[_FakeBlock], functions: list[tuple[int, int, str]] = ()) -> None:
        self._blocks = blocks
        self._fm = _FakeFunctionManager(list(functions))

    def getMemory(self) -> object:
        return type("Mem", (), {"getBlocks": lambda _self: self._blocks})()

    def getFunctionManager(self) -> _FakeFunctionManager:
        return self._fm

    def getLanguageID(self) -> str:
        return "AARCH64:LE:64:default"


class _FakeAPI:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program
        self._blocks = program._blocks

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, text: str) -> _FakeAddr | None:
        try:
            return _FakeAddr(f"{int(text, 16):016x}")
        except ValueError:
            return None

    def getBytes(self, addr: _FakeAddr, length: int) -> bytes:
        off = addr.getOffset()
        for blk in self._blocks:
            if blk._start <= off < blk._start + len(blk._data):
                rel = off - blk._start
                return blk._data[rel : rel + length]
        return b""


class _FakeWorkspace:
    def __init__(self, api: _FakeAPI, mirror: MemoryMirror | None = None) -> None:
        self._api = api
        self._mirror = mirror

    def get(self, program_id: str) -> _FakeAPI:
        assert program_id == "prog-arm64"
        return self._api

    def get_existing_memory_mirror(self, program_id: str) -> MemoryMirror | None:
        return self._mirror

    def has_existing_memory_mirror(self, program_id: str) -> bool:
        return self._mirror is not None


def _build_mirror(tmp_path: Path, blocks: list[_FakeBlock]) -> MemoryMirror:
    bin_path = tmp_path / "test.mcp_mem.bin"
    meta_path = tmp_path / "test.mcp_mem.meta.json"
    metas: list[MappedBlockMeta] = []
    offset = 0
    with bin_path.open("wb") as fh:
        for blk in blocks:
            fh.write(blk._data)
            metas.append(
                MappedBlockMeta(
                    start_text=str(blk.getStart()),
                    size=len(blk._data),
                    file_offset=offset,
                    space_name="ram",
                )
            )
            offset += len(blk._data)
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "blocks": [
                    {
                        "start": m.start_text,
                        "size": m.size,
                        "file_offset": m.file_offset,
                        "space_name": m.space_name,
                    }
                    for m in metas
                ],
            }
        ),
        encoding="utf-8",
    )
    return MemoryMirror(bin_path, meta_path, tuple(metas), offset)


def _get_tool(workspace: _FakeWorkspace):
    registry = ToolRegistry()
    register_listing_tools(registry, workspace)  # type: ignore[arg-type]
    tool = registry.get("memory_search_immediate")
    assert tool is not None
    return tool.handler


# ---- 测试用例 ------------------------------------------------------------------------------------


def test_parse_immediate_value_variants_and_errors() -> None:
    assert parse_immediate_value("0x01affaec") == 0x01AFFAEC
    assert parse_immediate_value("01affaec") == 0x01AFFAEC
    assert parse_immediate_value("0XDEADBEEF") == 0xDEADBEEF
    assert parse_immediate_value("deadbeef") == 0xDEADBEEF
    assert parse_immediate_value("00010000") == 0x00010000
    assert parse_immediate_value("12345") == 12345
    assert parse_immediate_value("0") == 0
    assert parse_immediate_value(0x01AFFAEC) == 0x01AFFAEC
    assert parse_immediate_value("0xffffffffffffffff") == 0xFFFFFFFFFFFFFFFF
    assert parse_immediate_value(-776187529) == -776187529
    assert parse_immediate_value("-776187529") == -776187529
    assert parse_immediate_value("-0x2e43ae89") == -776187529
    assert parse_immediate_value("-0x2e43b289") == -0x2E43B289
    assert parse_immediate_value("-1") == -1
    assert parse_immediate_value("-0x8000000000000000") == -0x8000000000000000

    for bad in (
        "",
        "   ",
        "-",
        "+",
        "--1",
        "-+1",
        "-0x8000000000000001",
        "0x10000000000000000",
        "xyz",
        True,
        False,
    ):
        with pytest.raises(ValueError):
            parse_immediate_value(bad)  # type: ignore[arg-type]


def test_32bit_movz_movk_both_lane_orders_and_interleaved_insns() -> None:
    target = 0x01AFFAEC
    code = pack_insns(
        # 1) 常规顺序: hw=0 -> hw=1 (w0)
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
        # 2) 反序 + 中间插排无关指令: hw=1 -> NOP -> STR -> LDR(x3) -> hw=0 (w8)
        enc_movz(8, 0x01AF, hw=1, sf=0),
        NOP,
        enc_str_uoff(8, 31, 0, sf=0),
        enc_ldr_uoff(3, 31, 1, sf=1),
        enc_movk(8, 0xFAEC, hw=0, sf=0),
        RET,
        # 3) 64 位寄存器构造 32 位常量 (x5)
        enc_movz(5, 0xFAEC, hw=0, sf=1),
        enc_movk(5, 0x01AF, hw=1, sf=1),
        RET,
    )
    hits = scan_buffer_arm64_immediates(
        code,
        buf_start=0,
        buf_end=len(code),
        base_address=0x100004000,
        address_template="0000000100004000",
        target=target,
        window=8,
    )
    assert len(hits) == 3
    assert hits[0].address == "0000000100004000"
    assert hits[0].end_address == "0000000100004004"
    assert hits[0].register == "w0"
    assert hits[0].instructions == ("movz w0, #0xfaec", "movk w0, #0x1af, lsl #16")

    assert hits[1].address == "000000010000400c"
    assert hits[1].end_address == "000000010000401c"
    assert hits[1].register == "w8"
    assert hits[1].instructions == ("movz w8, #0x1af, lsl #16", "movk w8, #0xfaec")

    assert hits[2].address == "0000000100004024"
    assert hits[2].end_address == "0000000100004028"
    assert hits[2].register == "x5"


def test_64bit_constant_and_movn_patterns() -> None:
    # 64-bit 4-instruction MOVZ+MOVK
    target64 = 0x123456789ABCDEF0
    code64 = pack_insns(
        enc_movz(10, 0xDEF0, hw=0, sf=1),
        enc_movk(10, 0x9ABC, hw=1, sf=1),
        NOP,
        enc_movk(10, 0x5678, hw=2, sf=1),
        enc_movk(10, 0x1234, hw=3, sf=1),
        RET,
    )
    hits64 = scan_buffer_arm64_immediates(
        code64,
        buf_start=0,
        buf_end=len(code64),
        base_address=0x400000,
        address_template="00400000",
        target=target64,
    )
    assert len(hits64) == 1
    assert hits64[0].register == "x10"
    assert len(hits64[0].instructions) == 4
    assert hits64[0].end_address == "00400010"

    # 32-bit MOVN single instruction: ~0x0513 & 0xFFFFFFFF = 0xFFFFFAEC
    target_movn32 = 0xFFFFFAEC
    code_movn32 = pack_insns(enc_movn(2, 0x0513, hw=0, sf=0), RET)
    hits_m32 = scan_buffer_arm64_immediates(
        code_movn32,
        buf_start=0,
        buf_end=len(code_movn32),
        base_address=0x1000,
        address_template="00001000",
        target=target_movn32,
    )
    assert len(hits_m32) == 1
    assert hits_m32[0].register == "w2"
    assert hits_m32[0].instructions == ("movn w2, #0x513",)

    # 64-bit MOVN + MOVK: 0xFFFF_01AF_FFFF_FAEC
    target_movn64 = 0xFFFF01AFFFFFFAEC
    code_movn64 = pack_insns(
        enc_movn(4, 0x0513, hw=0, sf=1),
        enc_movk(4, 0x01AF, hw=2, sf=1),
        RET,
    )
    hits_m64 = scan_buffer_arm64_immediates(
        code_movn64,
        buf_start=0,
        buf_end=len(code_movn64),
        base_address=0x2000,
        address_template="00002000",
        target=target_movn64,
    )
    assert len(hits_m64) == 1
    assert hits_m64[0].register == "x4"
    assert hits_m64[0].instructions == ("movn x4, #0x513", "movk x4, #0x1af, lsl #32")


def test_barriers_overwrite_window_and_false_positive_suppression() -> None:
    target = 0x01AFFAEC
    code = pack_insns(
        # 1) 被 ADD 覆写 w0 -> 不得命中
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_add_imm(0, 0, 1, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        # 2) 被 LDR 覆写 w1 -> 不得命中
        enc_movz(1, 0xFAEC, hw=0, sf=0),
        enc_ldr_uoff(1, 31, 0, sf=0),
        enc_movk(1, 0x01AF, hw=1, sf=0),
        # 3) 中间有无条件跳转 B -> 不得命中
        enc_movz(2, 0xFAEC, hw=0, sf=0),
        enc_b(2),
        enc_movk(2, 0x01AF, hw=1, sf=0),
        # 4) 超出 window=2 -> 不得命中
        enc_movz(3, 0xFAEC, hw=0, sf=0),
        NOP,
        NOP,
        enc_movk(3, 0x01AF, hw=1, sf=0),
        # 5) 写入 WZR (rd=31) -> 不得命中
        enc_movz(31, 0xFAEC, hw=0, sf=0),
        enc_movk(31, 0x01AF, hw=1, sf=0),
        # 6) 复用低 16 位后重用相同 lane (hw=1) 构造另一个常量 -> 仍应命中 0x01affaec
        enc_movz(4, 0xFAEC, hw=0, sf=0),
        enc_movk(4, 0x01AF, hw=1, sf=0),
        enc_str_uoff(4, 31, 0, sf=0),
        enc_movk(4, 0x1234, hw=1, sf=0),
        RET,
    )
    hits = scan_buffer_arm64_immediates(
        code,
        buf_start=0,
        buf_end=len(code),
        base_address=0x10000,
        address_template="00010000",
        target=target,
        window=2,
    )
    assert len(hits) == 1
    assert hits[0].register == "w4"
    assert hits[0].instructions == ("movz w4, #0xfaec", "movk w4, #0x1af, lsl #16")

    # 搜索 0xfaec 时，不应误报正在构造 0x01affaec 的序列，但应命中独立 movz w6, #0xfaec
    code_single = pack_insns(
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
        enc_movz(6, 0xFAEC, hw=0, sf=0),
        RET,
    )
    hits_small = scan_buffer_arm64_immediates(
        code_single,
        buf_start=0,
        buf_end=len(code_single),
        base_address=0x20000,
        address_template="00020000",
        target=0xFAEC,
    )
    assert len(hits_small) == 1
    assert hits_small[0].register == "w6"
    assert hits_small[0].address == "0002000c"


def test_tool_with_memory_mirror_exec_filter_function_and_pagination(tmp_path: Path) -> None:
    text_bytes = pack_insns(
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
        enc_movz(1, 0xFAEC, hw=0, sf=0),
        enc_movk(1, 0x01AF, hw=1, sf=0),
        RET,
    )
    # 非可执行块包含完全相同的字节，必须被忽略
    rodata_bytes = text_bytes
    blocks = [
        _FakeBlock(".text", 0x100004000, text_bytes, execute=True),
        _FakeBlock(".rodata", 0x100010000, rodata_bytes, execute=False),
    ]
    funcs = [
        (0x100004000, 0x10000400C, "sub_magic_1"),
        (0x10000400C, 0x100004018, "sub_magic_2"),
    ]
    program = _FakeProgram(blocks, funcs)
    api = _FakeAPI(program)
    mirror = _build_mirror(tmp_path, blocks)
    try:
        tool = _get_tool(_FakeWorkspace(api, mirror))
        res = tool("prog-arm64", "01affaec", limit=1, offset=1)
        assert res == {
            "value": "0x1affaec",
            "matches": [
                {
                    "address": "000000010000400c",
                    "end_address": "0000000100004010",
                    "register": "w1",
                    "instructions": ["movz w1, #0xfaec", "movk w1, #0x1af, lsl #16"],
                    "function": "sub_magic_2",
                }
            ],
            "total": 2,
            "limit": 1,
            "offset": 1,
        }
        # 确认非法输入抛出 ToolInputError
        with pytest.raises(ToolInputError):
            tool("prog-arm64", "not_hex_at_all")
        with pytest.raises(ToolInputError):
            tool("prog-arm64", "0x1affaec", window=0)
    finally:
        mirror.close()


def test_tool_fallback_without_mirror() -> None:
    text_bytes = pack_insns(
        enc_movz(9, 0xFAEC, hw=0, sf=0),
        NOP,
        enc_movk(9, 0x01AF, hw=1, sf=0),
        RET,
    )
    blocks = [_FakeBlock(".text", 0x400000, text_bytes, execute=True)]
    program = _FakeProgram(blocks, [(0x400000, 0x400010, "check_magic")])
    tool = _get_tool(_FakeWorkspace(_FakeAPI(program), mirror=None))
    res = tool("prog-arm64", 0x01AFFAEC)
    assert res["total"] == 1
    assert res["value"] == "0x1affaec"
    assert res["matches"][0]["register"] == "w9"
    assert res["matches"][0]["function"] == "check_magic"


def test_fast_path_large_buffer_performance(tmp_path: Path) -> None:
    # 32 MiB 缓冲区中嵌入 1 处目标序列，验证 3 字节锚点零拷贝扫描速度（远低于 1 秒）
    size = 32 * 1024 * 1024
    buf = bytearray(size)
    seq = pack_insns(
        enc_movz(12, 0xFAEC, hw=0, sf=0),
        enc_movk(12, 0x01AF, hw=1, sf=0),
    )
    inject_off = size - 4096
    buf[inject_off : inject_off + len(seq)] = seq

    blk = _FakeBlock(".text", 0x100000000, bytes(buf), execute=True)
    mirror = _build_mirror(tmp_path, [blk])
    try:
        t0 = time.perf_counter()
        hits = scan_mirror_arm64_immediates(mirror, 0x01AFFAEC, window=8)
        elapsed = time.perf_counter() - t0
        assert hits is not None
        assert len(hits) == 1
        assert hits[0].register == "w12"
        assert hits[0].start_offset == 0x100000000 + inject_off
        assert elapsed < 1.0, f"32 MiB scan took {elapsed:.3f}s"
    finally:
        mirror.close()


def test_busy_bypass_resolves_functions_from_sqlite_and_respects_format_and_distance(
    tmp_path: Path,
) -> None:
    from ghidra_mcp import search_index, server

    text_bytes = pack_insns(
        # hit 0 @ 0x100004000 (exact entry of fn_entry_match)
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
        # hit 1 @ 0x10000400c (inside fn_entry_match, +12 bytes)
        NOP,
        enc_movz(1, 0xFAEC, hw=0, sf=0),
        enc_movk(1, 0x01AF, hw=1, sf=0),
        RET,
        # hit 2 @ 0x10000401c (inside fn_second, +4 bytes)
        NOP,
        enc_movz(2, 0xFAEC, hw=0, sf=0),
        enc_movk(2, 0x01AF, hw=1, sf=0),
        RET,
    )
    far_bytes = pack_insns(
        # hit 3 @ 0x100400000 (> 1 MiB past fn_second -> must NOT mis-attribute)
        enc_movz(3, 0xFAEC, hw=0, sf=0),
        enc_movk(3, 0x01AF, hw=1, sf=0),
        RET,
    )
    blocks = [
        _FakeBlock(".text", 0x100004000, text_bytes, execute=True),
        _FakeBlock(".text2", 0x100400000, far_bytes, execute=True),
    ]
    mirror = _build_mirror(tmp_path, blocks)

    # SQLite uses Ghidra's unpadded 9-digit hex ("100004000"), while mirror uses 16-digit ("0000000100004000")
    db_path = tmp_path / "prog.mcp_index.sqlite3"
    tsv_path = tmp_path / "functions.tsv"
    tsv_path.write_text(
        "\n".join(
            [
                "EXTERNAL:00000001\text_sym\t1\t0\tvoid ext_sym()",
                "100004000\tfn_entry_match\t0\t0\tvoid fn_entry_match()",
                "10000401c\tfn_second\t0\t0\tvoid fn_second()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=tsv_path)

    class _BypassWorkspace(_FakeWorkspace):
        def get(self, program_id: str) -> _FakeAPI:
            raise AssertionError("busy bypass must not touch Ghidra API / ProgramDB")

        def search_index_path(self, program_id: str) -> Path:
            return db_path

    try:
        tool = _get_tool(_BypassWorkspace(_FakeAPI(_FakeProgram(blocks)), mirror))
        token = server._IN_BUSY_BYPASS.set(True)
        try:
            res = tool("prog-arm64", "0x01affaec", limit=10, offset=0)
        finally:
            server._IN_BUSY_BYPASS.reset(token)

        assert res["total"] == 4
        assert [m["function"] for m in res["matches"]] == [
            "fn_entry_match",
            "fn_entry_match",
            "fn_second",
            None,
        ]
    finally:
        mirror.close()


def test_busy_bypass_falls_back_to_seed_catalog_when_sqlite_missing(tmp_path: Path) -> None:
    from ghidra_mcp import server
    from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction

    text_bytes = pack_insns(
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
    )
    blocks = [_FakeBlock(".text", 0x100008000, text_bytes, execute=True)]
    mirror = _build_mirror(tmp_path, blocks)
    catalog = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000000,
        functions=(
            SeedFunction(
                entry=0x100008000,
                end=0x100008020,
                name="FUN_100008000",
                source="macho_func_starts",
            ),
        ),
        data_in_code=(),
        file_size=1024,
        file_mtime_ns=0,
    )

    class _SeedBypassWorkspace(_FakeWorkspace):
        def get(self, program_id: str) -> _FakeAPI:
            raise AssertionError("busy bypass must not touch Ghidra API / ProgramDB")

        def load_seed_catalog(self, program_id: str) -> SeedCatalog:
            return catalog

    try:
        tool = _get_tool(_SeedBypassWorkspace(_FakeAPI(_FakeProgram(blocks)), mirror))
        token = server._IN_BUSY_BYPASS.set(True)
        try:
            res = tool("prog-arm64", "0x01affaec")
        finally:
            server._IN_BUSY_BYPASS.reset(token)

        assert res["total"] == 1
        assert res["matches"][0]["function"] == "FUN_100008000"
    finally:
        mirror.close()


def test_normal_path_resolves_only_page_hits_and_handles_address_factory_fallback(
    tmp_path: Path,
) -> None:
    # 5 hits across 5 functions, request limit=2, offset=1 -> FunctionManager must only be queried twice
    insns: list[int] = []
    funcs: list[tuple[int, int, str]] = []
    base = 0x100004000
    for i in range(5):
        start = base + i * 12
        insns.extend(
            [
                enc_movz(i, 0xFAEC, hw=0, sf=0),
                enc_movk(i, 0x01AF, hw=1, sf=0),
                RET,
            ]
        )
        funcs.append((start, start + 12, f"fn_{i}"))

    blocks = [_FakeBlock(".text", base, pack_insns(*insns), execute=True)]

    class _CountingFM(_FakeFunctionManager):
        def __init__(self, ranges: list[tuple[int, int, str]]) -> None:
            super().__init__(ranges)
            self.calls = 0

        def getFunctionContaining(self, addr: _FakeAddr) -> _FakeFunction | None:
            self.calls += 1
            return super().getFunctionContaining(addr)

    class _StrictToAddrAPI(_FakeAPI):
        # Rejects bare zero-padded strings like "000000010000400c"; forces fallback to AddressFactory
        def toAddr(self, text: str) -> _FakeAddr | None:
            return None

    class _ProgramWithFactory(_FakeProgram):
        def __init__(self, blks: list[_FakeBlock], fns: list[tuple[int, int, str]]) -> None:
            super().__init__(blks, fns)
            self._fm = _CountingFM(list(fns))

        def getAddressFactory(self) -> object:
            space = type(
                "Space",
                (),
                {"getAddress": lambda _self, off: _FakeAddr(f"{int(off):016x}")},
            )()
            return type(
                "Factory",
                (),
                {
                    "getAddress": lambda _self, _text: None,
                    "getDefaultAddressSpace": lambda _self: space,
                },
            )()

    program = _ProgramWithFactory(blocks, funcs)
    api = _StrictToAddrAPI(program)
    mirror = _build_mirror(tmp_path, blocks)
    try:
        tool = _get_tool(_FakeWorkspace(api, mirror))
        res = tool("prog-arm64", "0x01affaec", limit=2, offset=1)
        assert res["total"] == 5
        assert [m["function"] for m in res["matches"]] == ["fn_1", "fn_2"]
        assert program._fm.calls == 2
    finally:
        mirror.close()


def test_normal_path_falls_back_to_seed_catalog_when_fm_unmaterialized(tmp_path: Path) -> None:
    from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction

    text_bytes = pack_insns(
        enc_movz(0, 0xFAEC, hw=0, sf=0),
        enc_movk(0, 0x01AF, hw=1, sf=0),
        RET,
    )
    blocks = [_FakeBlock(".text", 0x100009000, text_bytes, execute=True)]
    program = _FakeProgram(blocks, functions=[])  # unanalyzed / turbo: FunctionManager empty
    catalog = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000000,
        functions=(
            SeedFunction(
                entry=0x100009000,
                end=0x100009010,
                name="_seed_target_fn",
                source="macho_func_starts",
            ),
        ),
        data_in_code=(),
        file_size=1024,
        file_mtime_ns=0,
    )

    class _SeedNormalWorkspace(_FakeWorkspace):
        def load_seed_catalog(self, program_id: str) -> SeedCatalog:
            return catalog

    mirror = _build_mirror(tmp_path, blocks)
    try:
        tool = _get_tool(_SeedNormalWorkspace(_FakeAPI(program), mirror))
        res = tool("prog-arm64", "0x01affaec")
        assert res["total"] == 1
        assert res["matches"][0]["function"] == "_seed_target_fn"
    finally:
        mirror.close()


def test_negative_immediate_twos_complement_and_clang_cmn_idiom() -> None:
    # -776187529 == -0x2e43ae89 -> u32 = 0xd1bc5177, u64 = 0xffffffffd1bc5177, pos = 0x2e43ae89
    neg_val = parse_immediate_value("-776187529")
    assert neg_val == -776187529

    code = pack_insns(
        # 1) 32-bit two's complement: MOVZ/MOVK -> 0xd1bc5177 (w0)
        enc_movz(0, 0x5177, hw=0, sf=0),
        enc_movk(0, 0xD1BC, hw=1, sf=0),
        RET,
        # 2) 64-bit two's complement: MOVN/MOVK -> 0xffffffffd1bc5177 (x1)
        #    ~0xae88 = 0xffffffffffff5177, then MOVK hw=1 0xd1bc -> 0xffffffffd1bc5177
        enc_movn(1, 0xAE88, hw=0, sf=1),
        enc_movk(1, 0xD1BC, hw=1, sf=1),
        RET,
        # 3) Clang CMN idiom (32-bit): materialize +0x2e43ae89 in w8, then CMN w0, w8
        enc_movz(8, 0xAE89, hw=0, sf=0),
        enc_movk(8, 0x2E43, hw=1, sf=0),
        NOP,
        enc_cmn_reg(0, 8, sf=0),
        RET,
        # 4) Clang CMN idiom (64-bit, swapped operands): materialize +0x2e43ae89 in x9, then CMN x9, x2
        enc_movz(9, 0xAE89, hw=0, sf=1),
        enc_movk(9, 0x2E43, hw=1, sf=1),
        enc_cmn_reg(9, 2, sf=1),
        RET,
        # 5) Positive +0x2e43ae89 WITHOUT CMN -> must NOT match -776187529
        enc_movz(10, 0xAE89, hw=0, sf=0),
        enc_movk(10, 0x2E43, hw=1, sf=0),
        RET,
    )
    hits = scan_buffer_arm64_immediates(
        code,
        buf_start=0,
        buf_end=len(code),
        base_address=0x10000,
        address_template="00010000",
        target=neg_val,
        window=8,
    )
    assert len(hits) == 4
    assert [h.register for h in hits] == ["w0", "x1", "w8", "x9"]
    assert hits[2].instructions == (
        "movz w8, #0xae89",
        "movk w8, #0x2e43, lsl #16",
        "cmn w0, w8",
    )
    assert hits[3].instructions == (
        "movz x9, #0xae89",
        "movk x9, #0x2e43, lsl #16",
        "cmn x9, x2",
    )

    # End-to-end tool invocation with negative decimal string
    blocks = [_FakeBlock(".text", 0x10000, code, execute=True)]
    program = _FakeProgram(blocks, [(0x10000, 0x10100, "dispatch_opcode")])
    tool = _get_tool(_FakeWorkspace(_FakeAPI(program), mirror=None))
    res = tool("prog-arm64", "-776187529")
    assert res["total"] == 4
    assert res["value"] == "-0x2e43ae89"


def test_in_window_constant_folding_add_sub_orr_eor() -> None:
    # 1) 2-insn MOVZ + ADD imm: 0x12340000 + 0x567 = 0x12340567
    code_add = pack_insns(
        enc_movz(0, 0x1234, hw=1, sf=0),
        enc_add_imm(0, 0, 0x567, sf=0),
        RET,
    )
    hits_add = scan_buffer_arm64_immediates(
        code_add,
        buf_start=0,
        buf_end=len(code_add),
        base_address=0x20000,
        address_template="00020000",
        target=0x12340567,
    )
    assert len(hits_add) == 1
    assert hits_add[0].instructions == ("movz w0, #0x1234, lsl #16", "add w0, w0, #0x567")

    # 2) 2-insn MOVZ + SUB imm with borrow: 0x12340000 - 0x567 = 0x1233fa99
    code_sub = pack_insns(
        enc_movz(1, 0x1234, hw=1, sf=0),
        enc_sub_imm(1, 1, 0x567, sf=0),
        RET,
    )
    hits_sub = scan_buffer_arm64_immediates(
        code_sub,
        buf_start=0,
        buf_end=len(code_sub),
        base_address=0x21000,
        address_template="00021000",
        target=0x1233FA99,
    )
    assert len(hits_sub) == 1
    assert hits_sub[0].instructions == ("movz w1, #0x1234, lsl #16", "sub w1, w1, #0x567")

    # 3) 2-insn MOVZ + ORR imm: 0x12340000 | 0xFF = 0x123400FF (N=0, immr=0, imms=7 -> 0xFF)
    code_orr = pack_insns(
        enc_movz(2, 0x1234, hw=1, sf=0),
        enc_orr_imm(2, 2, 0, 0, 7, sf=0),
        RET,
    )
    hits_orr = scan_buffer_arm64_immediates(
        code_orr,
        buf_start=0,
        buf_end=len(code_orr),
        base_address=0x22000,
        address_template="00022000",
        target=0x123400FF,
    )
    assert len(hits_orr) == 1
    assert hits_orr[0].instructions == ("movz w2, #0x1234, lsl #16", "orr w2, w2, #0xff")

    # 4) 3-insn MOVZ(perturbed) + MOVK + EOR imm: (0x12345687 ^ 0xFF) = 0x12345678
    code_eor = pack_insns(
        enc_movz(3, 0x5687, hw=0, sf=0),
        enc_movk(3, 0x1234, hw=1, sf=0),
        enc_eor_imm(3, 3, 0, 0, 7, sf=0),
        RET,
    )
    hits_eor = scan_buffer_arm64_immediates(
        code_eor,
        buf_start=0,
        buf_end=len(code_eor),
        base_address=0x23000,
        address_template="00023000",
        target=0x12345678,
    )
    assert len(hits_eor) == 1
    assert hits_eor[0].instructions == (
        "movz w3, #0x5687",
        "movk w3, #0x1234, lsl #16",
        "eor w3, w3, #0xff",
    )


def test_apihash_floss_java_fnv1a_murmur3_and_registry() -> None:
    from ghidra_mcp.apihash_floss import (
        HASH_REGISTRY,
        build_hash_lookup_table,
        compute_hash,
        fnv1a_32,
        fnv1a_64,
        java_string_hashcode,
        murmur3_32,
    )

    # Java String.hashCode() canonical test vectors (signed int32)
    assert java_string_hashcode("") == 0
    assert java_string_hashcode("a") == 97
    assert java_string_hashcode("abc") == 96354
    assert java_string_hashcode("hello") == 99162322
    assert java_string_hashcode("polygenelubricants") == -2147483648
    assert java_string_hashcode("VirtualAlloc") < 0

    # FNV-1a 32-bit and 64-bit IETF test vectors
    assert fnv1a_32(b"") == 0x811C9DC5
    assert fnv1a_32(b"a") == 0xE40C292C
    assert fnv1a_32(b"foobar") == 0xBF9CF968

    assert fnv1a_64(b"") == 0xCBF29CE484222325
    assert fnv1a_64(b"a") == 0xAF63DC4C8601EC8C
    assert fnv1a_64(b"foobar") == 0x85944171F73967E8

    # MurmurHash3 x86 32-bit canonical test vectors
    assert murmur3_32(b"", 0) == 0x00000000
    assert murmur3_32(b"", 1) == 0x514E28B7
    assert murmur3_32(b"", 0xFFFFFFFF) == 0x81F16F39
    assert murmur3_32(b"hello", 0) == 0x248BFA47
    assert murmur3_32(b"The quick brown fox jumps over the lazy dog", 0) == 0x2E4FF723
    assert murmur3_32(b"The quick brown fox jumps over the lazy dog", 0x9747B28C) == 0x2FA826CD

    # Registry & lookup table integration
    for algo in ("ror13", "djb2", "crc32", "java_string_hashcode", "fnv1a_32", "fnv1a_64", "murmur3_32"):
        assert algo in HASH_REGISTRY

    assert compute_hash("java_string_hashcode", "hello") == 99162322
    assert compute_hash("fnv1a_32", b"foobar") == 0xBF9CF968
    assert compute_hash("fnv1a_64", b"foobar") == 0x85944171F73967E8
    assert compute_hash("murmur3_32", b"hello", seed=0) == 0x248BFA47

    lookup = build_hash_lookup_table(
        ["polygenelubricants", "foobar"],
        algorithms=["java_string_hashcode", "fnv1a_32"],
    )
    assert lookup[-2147483648] == ("java_string_hashcode", "polygenelubricants")
    assert lookup[0x80000000] == ("java_string_hashcode", "polygenelubricants")
    assert lookup[0xBF9CF968] == ("fnv1a_32", "foobar")
