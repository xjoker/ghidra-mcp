"""Opt-60 tests for listing, navigation, binary, and arm64_imm upgrades.

Covers:
1. listing.strings_list:
   - Explicit index_status="building" response when string index is building and no mirror exists
   - Monotonic time budget on synchronous cold fallback listing scan without cache poisoning
2. listing.memory_search_constant & memory_search_immediate(include_literal_loads=True):
   - Unified constant search across insn_imm, ARM64 PC-relative literal_pool (Wt/Xt/LDRSW/St/Dt/Qt),
     and aligned raw_data on MemoryMirror, busy-bypass, and fallback blocks
3. listing.references_list(fallback_scan="auto" | "always" | "never"):
   - Bounded MemoryMirror executable-segment auto scan (ARM64 ADRP+ADD/LDR, ADR, B/BL, B.cond,
     CBZ/TBZ, LDR literal, and x86_64 RIP-rel) with cooperative monotonic budget
4. navigation.memory_read:
   - Archive member (IPA/APK source.member) file_fallback via program.getMemory().getAllFileBytes()
   - Cross-boundary reads spanning initialized blocks into uninitialized (.bss) blocks
5. binary.objc_classes:
   - name and query aliases for contains
   - Cooperative monotonic deadline returning partial results + truncated=True, timed_out=True
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import arm64_imm, memory_cache, server
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import binary, listing, navigation
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# ARM64 instruction encoding helpers for tests
# ---------------------------------------------------------------------------


def _enc_movz(rd: int, imm16: int, *, hw: int = 0, sf: int = 0) -> int:
    return (
        ((sf & 1) << 31)
        | 0x52800000
        | ((hw & 3) << 21)
        | ((imm16 & 0xFFFF) << 5)
        | (rd & 0x1F)
    )


def _enc_movn(rd: int, imm16: int, *, hw: int = 0, sf: int = 0) -> int:
    return (
        ((sf & 1) << 31)
        | 0x12800000
        | ((hw & 3) << 21)
        | ((imm16 & 0xFFFF) << 5)
        | (rd & 0x1F)
    )


def _enc_movk(rd: int, imm16: int, *, hw: int = 0, sf: int = 0) -> int:
    return (
        ((sf & 1) << 31)
        | 0x72800000
        | ((hw & 3) << 21)
        | ((imm16 & 0xFFFF) << 5)
        | (rd & 0x1F)
    )


def _enc_ldr_literal(rt: int, pc: int, target_va: int, *, opc: int = 0, v_bit: int = 0) -> int:
    delta = target_va - pc
    assert (delta & 3) == 0
    imm19 = (delta >> 2) & 0x7FFFF
    return (
        ((opc & 3) << 30)
        | 0x18000000
        | ((v_bit & 1) << 26)
        | (imm19 << 5)
        | (rt & 0x1F)
    )


def _enc_adr(rd: int, pc: int, target_va: int) -> int:
    delta = target_va - pc
    imm21 = delta & 0x1FFFFF
    return 0x10000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def _enc_adrp(rd: int, pc: int, target_va: int) -> int:
    page_delta = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm21 = page_delta & 0x1FFFFF
    return 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def _enc_add_imm64(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _enc_ldr_uoff64(rt: int, rn: int, byte_off: int) -> int:
    assert (byte_off & 7) == 0
    imm12 = (byte_off >> 3) & 0xFFF
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _enc_b_or_bl(pc: int, target_va: int, *, is_bl: bool) -> int:
    delta = target_va - pc
    assert (delta & 3) == 0
    imm26 = (delta >> 2) & 0x03FFFFFF
    return (0x94000000 if is_bl else 0x14000000) | imm26


def _enc_b_cond(pc: int, target_va: int, *, cond: int = 0) -> int:
    imm19 = ((target_va - pc) >> 2) & 0x7FFFF
    return 0x54000000 | (imm19 << 5) | (cond & 0xF)


def _enc_cbz64(rt: int, pc: int, target_va: int) -> int:
    imm19 = ((target_va - pc) >> 2) & 0x7FFFF
    return 0xB4000000 | (imm19 << 5) | (rt & 0x1F)


def _enc_tbz(rt: int, bit: int, pc: int, target_va: int) -> int:
    imm14 = ((target_va - pc) >> 2) & 0x3FFF
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    return (b5 << 31) | 0x36000000 | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)


def _make_mirror(
    tmp_path: Path,
    blocks_spec: list[tuple[str, bytes]],
    *,
    name: str = "opt60",
) -> memory_cache.MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    meta_path = tmp_path / f"{name}.mcp_mem.meta.json"
    chunks: list[bytes] = []
    metas: list[memory_cache.MappedBlockMeta] = []
    off = 0
    for start_text, payload in blocks_spec:
        chunks.append(payload)
        metas.append(
            memory_cache.MappedBlockMeta(
                start_text=start_text,
                size=len(payload),
                file_offset=off,
            )
        )
        off += len(payload)
    bin_path.write_bytes(b"".join(chunks))
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": off,
                "blocks": [
                    {"start": m.start_text, "size": m.size, "file_offset": m.file_offset}
                    for m in metas
                ],
            }
        ),
        encoding="utf-8",
    )
    return memory_cache.MemoryMirror(bin_path, meta_path, tuple(metas), off)


class _Addr:
    def __init__(self, offset: int, width: int = 8) -> None:
        self.offset = int(offset)
        self._width = width

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta), self._width)

    def subtract(self, other: _Addr) -> int:
        return self.offset - other.offset

    def getAddressSpace(self) -> str:
        return "ram"

    def getNewAddress(self, offset: int) -> _Addr:
        return _Addr(int(offset), self._width)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self) -> int:
        return hash(self.offset)

    def __str__(self) -> str:
        return f"{self.offset:0{self._width}x}"


# ===========================================================================
# 1. strings_list: building status & monotonic cold-scan budget
# ===========================================================================


def test_strings_list_returns_building_status_when_busy_or_contended_without_mirror(
    tmp_path: Path,
) -> None:
    held_lock = threading.Lock()
    held_lock.acquire()
    released = False

    class _BuildingWorkspace:
        def __init__(self, mirror: memory_cache.MemoryMirror | None = None) -> None:
            self._mirror = mirror

        def search_index_path(self, _pid: str) -> Path:
            return tmp_path / "building.mcp_index.sqlite3"

        def search_index_lock(self, _pid: str) -> threading.Lock:
            return held_lock

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror | None:
            return self._mirror

        def get(self, _pid: str) -> Any:
            raise AssertionError("strings_list must not block on ProgramDB while index is building")

    try:
        reg = ToolRegistry()
        listing.register_listing_tools(reg, _BuildingWorkspace())  # type: ignore[arg-type]
        strings_list = reg.get("strings_list").handler  # type: ignore[union-attr]

        # A) In busy bypass without mirror -> explicit building dict instead of silent []
        token = server._IN_BUSY_BYPASS.set(True)
        try:
            busy_res = strings_list("p1", contains="secret")
        finally:
            server._IN_BUSY_BYPASS.reset(token)

        assert isinstance(busy_res, dict)
        assert busy_res["index_status"] == "building"
        assert busy_res["partial"] is True
        assert busy_res["retry_after_seconds"] == 3
        assert busy_res["strings"] == []
        assert "note" in busy_res and busy_res["note"]

        # B) Outside busy bypass, background thread holds search_index_lock -> non-blocking building dict
        other_thread_res: dict[str, Any] = {}

        def _query_from_caller() -> None:
            other_thread_res["out"] = strings_list("p1", contains="secret")

        t = threading.Thread(target=_query_from_caller)
        t.start()
        t.join(timeout=2.0)
        assert not t.is_alive()
        contended_res = other_thread_res["out"]
        assert isinstance(contended_res, dict)
        assert contended_res["index_status"] == "building"
        assert contended_res["partial"] is True
        assert contended_res["retry_after_seconds"] == 3

        # C) Contended lock WITH ready MemoryMirror -> serves immediately from mirror
        mirror = _make_mirror(tmp_path, [("00400000", b"\x00\x00secret_token_alpha\x00\x00")])
        try:
            reg_m = ToolRegistry()
            listing.register_listing_tools(reg_m, _BuildingWorkspace(mirror))  # type: ignore[arg-type]
            sl_mirror = reg_m.get("strings_list").handler  # type: ignore[union-attr]
            mirror_rows = sl_mirror("p1", contains="secret_token")
            assert isinstance(mirror_rows, list)
            assert len(mirror_rows) == 1
            assert mirror_rows[0]["value"] == "secret_token_alpha"
        finally:
            mirror.close()
    finally:
        if not released:
            held_lock.release()


def test_strings_list_cold_fallback_monotonic_budget_returns_partial_without_cache_poisoning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeStringData:
        def __init__(self, idx: int) -> None:
            self._addr = f"{0x400000 + idx * 16:08x}"
            self._val = f'"str_item_{idx:03d}"'

        def hasStringValue(self) -> bool:
            return True

        def getAddress(self) -> str:
            return self._addr

        def getLength(self) -> int:
            return len(self._val)

        def getDataType(self) -> str:
            return "string"

        def getDefaultValueRepresentation(self) -> str:
            return self._val

    clock = {"now": 100.0, "step": 6.0}

    def _fake_monotonic() -> float:
        val = clock["now"]
        clock["now"] += clock["step"]
        return val

    monkeypatch.setattr(listing, "monotonic", _fake_monotonic)

    cache_store: dict[str, Any] = {}

    class _SlowListing:
        def getDefinedData(self, forward: bool) -> list[_FakeStringData]:
            assert forward is True
            return [_FakeStringData(i) for i in range(20)]

    class _SlowWS:
        def __init__(self, with_cache: bool) -> None:
            self._with_cache = with_cache
            if with_cache:
                self.cached_strings = self._cached_strings  # type: ignore[attr-defined]

        def _cached_strings(self, pid: str, loader: Any) -> Any:
            if pid not in cache_store:
                cache_store[pid] = loader()
            return cache_store[pid]

        def get(self, _pid: str) -> Any:
            return SimpleNamespace(
                getCurrentProgram=lambda: SimpleNamespace(getListing=lambda: _SlowListing())
            )

    # 1) Cached workspace: hits budget mid-scan -> partial_scan dict AND cache NOT poisoned
    reg_cached = ToolRegistry()
    listing.register_listing_tools(reg_cached, _SlowWS(with_cache=True))  # type: ignore[arg-type]
    sl_cached = reg_cached.get("strings_list").handler  # type: ignore[union-attr]

    partial_res = sl_cached("p1", contains="str_item_", offset=0, limit=50, max_scan_seconds=15.0)
    assert isinstance(partial_res, dict)
    assert partial_res["index_status"] == "partial_scan"
    assert partial_res["partial"] is True
    assert partial_res["truncated"] is True
    assert 1 <= len(partial_res["strings"]) < 20
    assert partial_res["next_offset"] == len(partial_res["strings"])
    assert "hint" in partial_res
    assert "p1" not in cache_store, "Partial timed-out scan must NEVER poison cached_strings"

    # Subsequent call with fast clock completes and populates cache cleanly
    clock["step"] = 0.01
    full_res = sl_cached("p1", contains="str_item_", offset=0, limit=50, max_scan_seconds=15.0)
    assert isinstance(full_res, list)
    assert len(full_res) == 20
    assert "p1" in cache_store and len(cache_store["p1"]) == 20

    # 2) Uncached workspace: hits budget mid-scan -> partial_scan dict
    clock["step"] = 6.0
    reg_uncached = ToolRegistry()
    listing.register_listing_tools(reg_uncached, _SlowWS(with_cache=False))  # type: ignore[arg-type]
    sl_uncached = reg_uncached.get("strings_list").handler  # type: ignore[union-attr]
    partial_uncached = sl_uncached("p1", offset=1, limit=10, max_scan_seconds=15.0)
    assert isinstance(partial_uncached, dict)
    assert partial_uncached["index_status"] == "partial_scan"
    assert partial_uncached["truncated"] is True
    assert partial_uncached["partial"] is True
    assert partial_uncached["next_offset"] == 1 + len(partial_uncached["strings"])

    with pytest.raises(ToolInputError):
        sl_uncached("p1", max_scan_seconds=0)


# ===========================================================================
# 2. memory_search_constant & memory_search_immediate(include_literal_loads=True)
# ===========================================================================


def test_memory_search_constant_across_immediates_literal_pools_and_raw_data(
    tmp_path: Path,
) -> None:
    magic32 = 0x67452301
    text_base = 0x100000
    rodata_base = 0x104000

    # .rodata layout:
    # +0x00 (0x104000): 4B magic32 (pool for LDR W1 and LDR S2)
    # +0x08 (0x104008): 16B SIMD vector [0, 0, magic32, 0] (pool for LDR Q3 @ lane 2)
    # +0x19 (0x104019): unaligned magic32 (must NOT match default align=4)
    # +0x20 (0x104020): 8B 64-bit constant 0xDEADBEEFCAFEBABE (pool for LDR X4 / LDR D5)
    magic64 = 0xDEADBEEFCAFEBABE
    rodata = bytearray(0x40)
    struct.pack_into("<I", rodata, 0x00, magic32)
    struct.pack_into("<4I", rodata, 0x08, 0, 0, magic32, 0)
    struct.pack_into("<I", rodata, 0x19, magic32)
    struct.pack_into("<Q", rodata, 0x20, magic64)

    # .text layout at 0x100000:
    # +0x00: movz w0, #0x2301; +0x04: movk w0, #0x6745, lsl #16   (insn_imm for magic32)
    # +0x08: ldr w1, 0x104000                                     (literal_pool GPR 32)
    # +0x0c: ldr s2, 0x104000                                     (literal_pool SIMD 32)
    # +0x10: ldr q3, 0x104008                                     (literal_pool SIMD 128 lane 2)
    # +0x14: ldr x4, 0x104020                                     (literal_pool GPR 64)
    # +0x18: ldr d5, 0x104020                                     (literal_pool SIMD 64)
    # +0x1c: ret
    insns = [
        _enc_movz(0, 0x2301, hw=0, sf=0),
        _enc_movk(0, 0x6745, hw=1, sf=0),
        _enc_ldr_literal(1, text_base + 0x08, rodata_base + 0x00, opc=0, v_bit=0),
        _enc_ldr_literal(2, text_base + 0x0C, rodata_base + 0x00, opc=0, v_bit=1),
        _enc_ldr_literal(3, text_base + 0x10, rodata_base + 0x08, opc=2, v_bit=1),
        _enc_ldr_literal(4, text_base + 0x14, rodata_base + 0x20, opc=1, v_bit=0),
        _enc_ldr_literal(5, text_base + 0x18, rodata_base + 0x20, opc=1, v_bit=1),
        0xD65F03C0,
    ]
    text_bytes = struct.pack(f"<{len(insns)}I", *insns)

    mirror = _make_mirror(
        tmp_path,
        [
            (f"{text_base:08x}", text_bytes),
            (f"{rodata_base:08x}", bytes(rodata)),
        ],
        name="const_search",
    )

    class _Blk:
        def __init__(self, start: int, payload: bytes, execute: bool) -> None:
            self._start = _Addr(start)
            self._payload = payload
            self._exec = execute

        def getStart(self) -> _Addr:
            return self._start

        def getSize(self) -> int:
            return len(self._payload)

        def isInitialized(self) -> bool:
            return True

        def isExecute(self) -> bool:
            return self._exec

    blocks = [
        _Blk(text_base, text_bytes, execute=True),
        _Blk(rodata_base, bytes(rodata), execute=False),
    ]

    class _FM:
        def getFunctionCount(self) -> int:
            return 1

        def getFunctionContaining(self, addr: _Addr) -> Any:
            if text_base <= addr.offset < text_base + len(text_bytes):
                return SimpleNamespace(getName=lambda: "crypto_init")
            return None

    class _Prog:
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

        def getMemory(self) -> Any:
            return SimpleNamespace(getBlocks=lambda: blocks)

        def getFunctionManager(self) -> _FM:
            return _FM()

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, text: str) -> _Addr | None:
            cleaned = str(text).strip().lower().removeprefix("0x")
            try:
                return _Addr(int(cleaned, 16))
            except ValueError:
                return None

        def getBytes(self, addr: _Addr, length: int) -> bytes:
            for b in blocks:
                s = b.getStart().offset
                if s <= addr.offset and addr.offset + length <= s + b.getSize():
                    rel = addr.offset - s
                    return b._payload[rel : rel + length]
            return b""

    class _WS:
        def __init__(self, active_mirror: memory_cache.MemoryMirror | None) -> None:
            self._mirror = active_mirror

        def get(self, _pid: str) -> _API:
            return _API()

        def has_existing_memory_mirror(self, _pid: str) -> bool:
            return self._mirror is not None

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror | None:
            return self._mirror

    try:
        reg = ToolRegistry()
        listing.register_listing_tools(reg, _WS(mirror))  # type: ignore[arg-type]
        search_const = reg.get("memory_search_constant")
        assert search_const is not None
        assert search_const.group == "internal"
        assert search_const.annotations is not None and search_const.annotations.readOnlyHint is True

        # 1) 32-bit magic: 1 insn_imm + 3 literal_pool (w1, s2, q3) + 2 aligned raw_data (0x104000, 0x104010)
        res32 = search_const.handler("p1", "0x67452301")
        assert res32["value"] == "0x67452301"
        assert res32["counts_by_kind"] == {
            "insn_imm": 1,
            "literal_pool": 3,
            "raw_data": 2,
        }
        assert res32["total"] == 6
        kinds_regs = [(m["address"], m["encoding_kind"], m.get("register")) for m in res32["matches"]]
        assert kinds_regs == [
            ("00100000", "insn_imm", "w0"),
            ("00100008", "literal_pool", "w1"),
            ("0010000c", "literal_pool", "s2"),
            ("00100010", "literal_pool", "q3"),
            ("00104000", "raw_data", None),
            ("00104010", "raw_data", None),
        ]
        assert res32["matches"][0]["function"] == "crypto_init"
        assert res32["matches"][1]["pool_address"] == "00104000"
        assert res32["matches"][3]["pool_address"] == "00104008"
        assert res32["matches"][4]["width_bytes"] == 4

        # Unaligned raw_data at 0x104019 appears when align=1
        res_unaligned = search_const.handler(
            "p1",
            magic32,
            include_immediates=False,
            include_literal_loads=False,
            include_raw_data=True,
            align=1,
        )
        assert any(m["address"] == "00104019" for m in res_unaligned["matches"])

        # 2) 64-bit magic: 2 literal_pool (x4, d5) + 1 raw_data (0x104020)
        res64 = search_const.handler("p1", magic64)
        assert res64["counts_by_kind"] == {
            "insn_imm": 0,
            "literal_pool": 2,
            "raw_data": 1,
        }
        assert [(m["encoding_kind"], m.get("register")) for m in res64["matches"]] == [
            ("literal_pool", "x4"),
            ("literal_pool", "d5"),
            ("raw_data", None),
        ]

        # 3) memory_search_immediate(include_literal_loads=True) returns insn_imm + literal_pool
        search_imm = reg.get("memory_search_immediate").handler  # type: ignore[union-attr]
        imm_plus_lit = search_imm("p1", "0x67452301", include_literal_loads=True)
        assert imm_plus_lit["total"] == 4
        assert [m["encoding_kind"] for m in imm_plus_lit["matches"]] == [
            "insn_imm",
            "literal_pool",
            "literal_pool",
            "literal_pool",
        ]

        # 4) Busy-bypass mode works directly on MemoryMirror without calling workspace.get()
        class _BusyOnlyWS(_WS):
            def get(self, _pid: str) -> Any:
                raise AssertionError("busy bypass must not call workspace.get()")

        reg_busy = ToolRegistry()
        listing.register_listing_tools(reg_busy, _BusyOnlyWS(mirror))  # type: ignore[arg-type]
        const_busy = reg_busy.get("memory_search_constant").handler  # type: ignore[union-attr]
        token = server._IN_BUSY_BYPASS.set(True)
        try:
            busy_out = const_busy("p1", "0x67452301")
        finally:
            server._IN_BUSY_BYPASS.reset(token)
        assert busy_out["total"] == 6

        # 5) Mirror-less fallback still finds all 6 hits via block reads
        reg_nomirror = ToolRegistry()
        listing.register_listing_tools(reg_nomirror, _WS(None))  # type: ignore[arg-type]
        nomirror_out = reg_nomirror.get("memory_search_constant").handler("p1", "0x67452301")  # type: ignore[union-attr]
        assert nomirror_out["total"] == 6
    finally:
        mirror.close()


# ===========================================================================
# 3. references_list: fallback_scan="auto" | "always" | "never"
# ===========================================================================


def test_references_list_auto_mirror_scan_arm64_and_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text_base = 0x100000
    # Make .text 2 MiB + 64B so we exercise BOTH <=1 MiB window AND >1 MiB (<=128 MiB) B/BL + 128 KiB ADRP boundary!
    text_size = 0x200040
    target_func = text_base + 0x180000  # 0x280000 (> 1.5 MiB from text_base)
    target_data = 0x300040

    buf = bytearray(b"\x1f\x20\x03\xd5" * (text_size // 4))

    def _put_insn(va: int, word: int) -> None:
        struct.pack_into("<I", buf, va - text_base, word)

    # Far call (> 1 MiB away): BL target_func at 0x100004
    _put_insn(text_base + 0x04, _enc_b_or_bl(text_base + 0x04, target_func, is_bl=True))
    # Cross-128KiB-chunk ADRP+ADD to target_data: ADRP at 0x11FFFC, ADD at 0x120000
    _put_insn(text_base + 0x1FFFC, _enc_adrp(8, text_base + 0x1FFFC, target_data))
    _put_insn(text_base + 0x20000, _enc_add_imm64(8, 8, target_data & 0xFFF))
    # ADRP+LDR to target_data at 0x100010..0x100014
    _put_insn(text_base + 0x10, _enc_adrp(9, text_base + 0x10, target_data))
    _put_insn(text_base + 0x14, _enc_ldr_uoff64(9, 9, target_data & 0xFFF))
    # Near branches (< 1 MiB from target_func = 0x280000):
    near_pc = target_func - 0x100
    _put_insn(near_pc, _enc_b_cond(near_pc, target_func, cond=0))
    _put_insn(near_pc + 4, _enc_cbz64(0, near_pc + 4, target_func))
    _put_insn(near_pc + 8, _enc_tbz(1, 3, near_pc + 8, target_func))
    _put_insn(near_pc + 12, _enc_adr(2, near_pc + 12, target_func))
    _put_insn(near_pc + 16, _enc_ldr_literal(3, near_pc + 16, target_func, opc=1, v_bit=0))

    mirror = _make_mirror(tmp_path, [(f"{text_base:08x}", bytes(buf))], name="auto_xrefs")

    incoming_map: dict[int, list[int]] = {}
    assigned_addrs: set[int] = set()

    class _Ref:
        def __init__(self, frm: int, to: int) -> None:
            self._frm = _Addr(frm)
            self._to = _Addr(to)

        def getFromAddress(self) -> _Addr:
            return self._frm

        def getToAddress(self) -> _Addr:
            return self._to

        def getReferenceType(self) -> Any:
            return SimpleNamespace(isFlow=lambda: True, __str__=lambda _s="CALL": "UNCONDITIONAL_CALL")

        def getOperandIndex(self) -> int:
            return 0

        def isPrimary(self) -> bool:
            return True

        def getSource(self) -> str:
            return "ANALYSIS"

    class _Listing:
        def getInstructionContaining(self, addr: _Addr) -> Any:
            return object() if addr.offset in assigned_addrs else None

        def getDefinedDataContaining(self, _addr: _Addr) -> Any:
            return None

    class _Prog:
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

        def getLanguage(self) -> Any:
            return SimpleNamespace(getInstructionAlignment=lambda: 4)

        def getListing(self) -> _Listing:
            return _Listing()

        def getReferenceManager(self) -> Any:
            return SimpleNamespace(
                getReferencesFrom=lambda _a: [],
                getReferencesTo=lambda a: [_Ref(src, a.offset) for src in incoming_map.get(a.offset, [])],
            )

        def getMemory(self) -> Any:
            blk = SimpleNamespace(
                getStart=lambda: _Addr(text_base),
                getSize=lambda: text_size,
                isInitialized=lambda: True,
                isExecute=lambda: True,
            )
            return SimpleNamespace(getBlocks=lambda: [blk])

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, val: str) -> _Addr | None:
            cleaned = str(val).strip().lower().removeprefix("0x")
            return _Addr(int(cleaned, 16))

        def getFunctionContaining(self, addr: _Addr) -> Any:
            return object() if addr.offset in assigned_addrs else None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
            return mirror

    try:
        reg = ToolRegistry()
        listing.register_listing_tools(reg, _WS())  # type: ignore[arg-type]
        ref_list = reg.get("references_list").handler  # type: ignore[union-attr]

        # 1) Auto scan on 0 Listing refs to target_data discovers ADRP+LDR and cross-chunk ADRP+ADD
        res_data = ref_list("p1", f"0x{target_data:x}", direction="to")
        assert res_data["coverage"]["mode"] == "auto_mirror_scan"
        assert [r["from"] for r in res_data["references"]] == [
            f"{text_base + 0x14:08x}",
            f"{text_base + 0x20000:08x}",
        ]

        # 2) Auto scan on target_func discovers far BL (>1.5 MiB) + near B.cond, CBZ, TBZ, ADR, LDR(literal)
        res_fn = ref_list("p1", f"0x{target_func:x}", direction="to")
        assert res_fn["coverage"]["mode"] == "auto_mirror_scan"
        found_froms = {r["from"]: r["type"] for r in res_fn["references"]}
        assert found_froms[f"{text_base + 0x04:08x}"] == "UNCONDITIONAL_CALL"
        assert found_froms[f"{near_pc:08x}"] == "CONDITIONAL_JUMP"
        assert found_froms[f"{near_pc + 4:08x}"] == "CONDITIONAL_JUMP"
        assert found_froms[f"{near_pc + 8:08x}"] == "CONDITIONAL_JUMP"
        assert found_froms[f"{near_pc + 12:08x}"] == "DATA"
        assert found_froms[f"{near_pc + 16:08x}"] == "DATA"

        # 3) fallback_scan="never" disables auto mirror scan
        res_never = ref_list("p1", f"0x{target_data:x}", direction="to", fallback_scan="never")
        assert res_never["coverage"]["mode"] == "listing_only"
        assert res_never["references"] == []

        # 4) Assigned target with existing Listing ref: "auto" skips mirror scan, "always" runs & merges
        assigned_addrs.add(target_func)
        incoming_map[target_func] = [text_base + 0x04]  # already known in Listing
        res_assigned_auto = ref_list("p1", f"0x{target_func:x}", direction="to", fallback_scan="auto")
        assert res_assigned_auto["coverage"]["mode"] == "listing_only"
        assert len(res_assigned_auto["references"]) == 1

        res_assigned_always = ref_list("p1", f"0x{target_func:x}", direction="to", fallback_scan="always")
        assert res_assigned_always["coverage"]["mode"] == "auto_mirror_scan"
        assert len(res_assigned_always["references"]) == 6  # deduplicated text_base+0x04 + 5 near refs

        # 5) Unassigned target EVEN WITH 1 Listing ref still triggers auto_mirror_scan!
        assigned_addrs.clear()
        res_unassigned_auto = ref_list("p1", f"0x{target_func:x}", direction="to", fallback_scan="auto")
        assert res_unassigned_auto["coverage"]["mode"] == "auto_mirror_scan"
        assert len(res_unassigned_auto["references"]) == 6

        # 6) Monotonic budget timeout stops cleanly at chunk boundary
        tick = {"t": 10.0}

        def _fast_expire() -> float:
            val = tick["t"]
            tick["t"] += 2.0
            return val

        monkeypatch.setattr(arm64_imm, "monotonic", _fast_expire)
        incoming_map.clear()
        res_timed_out = ref_list("p1", f"0x{target_func:x}", direction="to")
        assert res_timed_out["coverage"]["mode"] == "auto_mirror_scan"
        assert res_timed_out["coverage"]["scan"]["timed_out"] is True
        assert res_timed_out["truncated"] is True
        assert "auto_mirror_scan_timed_out" in res_timed_out["incomplete_reasons"]

        with pytest.raises(ToolInputError):
            ref_list("p1", f"0x{target_func:x}", fallback_scan="bogus")
    finally:
        mirror.close()


# ===========================================================================
# 4. navigation.memory_read: archive member file_fallback & .data->.bss stitch
# ===========================================================================


class _SimMemoryAccessException(Exception):
    pass


class MemoryAccessException(_SimMemoryAccessException):
    pass


def _build_minimal_macho64_with_payload(vmaddr: int, payload: bytes) -> bytes:
    # Minimal 64-bit Mach-O with 1 LC_SEGMENT_64 (__TEXT) mapping fileoff=0..filesize
    file_size = 0x1000
    assert 32 + 72 + len(payload) <= file_size
    buf = bytearray(file_size)
    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds=1, sizeofcmds=72, flags, reserved
    struct.pack_into("<IIIIIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 72, 0, 0)
    # segment_command_64: cmd=LC_SEGMENT_64(0x19), cmdsize=72, segname="__TEXT", vmaddr, vmsize, fileoff=0, filesize, maxprot, initprot, nsects=0, flags=0
    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        32,
        0x19,
        72,
        b"__TEXT\x00" + b"\x00" * 9,
        vmaddr,
        file_size,
        0,
        file_size,
        7,
        5,
        0,
        0,
    )
    buf[0x200 : 0x200 + len(payload)] = payload
    return bytes(buf)


def test_memory_read_archive_member_file_fallback_uses_ghidra_all_file_bytes(
    tmp_path: Path,
) -> None:
    # Simulate an IPA member where source_of has non-empty "member" and parent file_id is a ZIP container!
    zip_blob = tmp_path / "outer_container.ipa"
    zip_blob.write_bytes(b"PK\x03\x04FAKE_OUTER_ZIP_BYTES_MUST_NOT_BE_READ" * 32)

    macho_base = 0x100000000
    secret_payload = b"\xca\xfe\xba\xbeARCHIVE_MEMBER_FILEBYTES!"
    macho_raw = _build_minimal_macho64_with_payload(macho_base, secret_payload)

    class _FakeFileBytes:
        def __init__(self, filename: str, raw: bytes) -> None:
            self._filename = filename
            self._raw = raw

        def getFilename(self) -> str:
            return self._filename

        def getSize(self) -> int:
            return len(self._raw)

        def getOriginalBytes(self, offset: int, buf: bytearray) -> int:
            chunk = self._raw[offset : offset + len(buf)]
            buf[: len(chunk)] = chunk
            return len(chunk)

    other_fb = _FakeFileBytes("Frameworks/Other.framework/Other", b"\x00" * 0x1000)
    target_fb = _FakeFileBytes("Payload/Demo.app/Demo", macho_raw)

    class _Prog:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getImageBase(self) -> _Addr:
            return _Addr(macho_base, width=9)

        def getMemory(self) -> Any:
            return SimpleNamespace(
                getBlock=lambda _a: None,
                getAllFileBytes=lambda: [other_fb, target_fb],
            )

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def toAddr(self, val: str) -> _Addr | None:
            cleaned = str(val).strip().lower().removeprefix("0x")
            return _Addr(int(cleaned, 16), width=9)

        def getBytes(self, _addr: _Addr, _length: int) -> bytes:
            raise MemoryAccessException("Unmapped or stripped section in RAM")

    class _FakeStore:
        def blob_path(self, _fid: str) -> Path:
            # Returns outer IPA zip path — navigation MUST NOT read raw bytes from outer archive!
            return zip_blob

    class _WS:
        file_store = _FakeStore()

        def source_of(self, _pid: str) -> dict[str, Any]:
            return {"file_id": "a" * 32, "member": "Payload/Demo.app/Demo"}

        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    mem_read = reg.get("memory_read").handler  # type: ignore[union-attr]

    target_va = macho_base + 0x200
    res = mem_read("p1", hex(target_va), len(secret_payload), file_fallback=True)
    assert res["source"] == "raw_file_fallback"
    assert bytes.fromhex(res["hex"]) == secret_payload


def test_memory_read_cross_boundary_initialized_into_bss_stitches_and_marks_partial_zero_fill() -> None:
    data_payload = bytes(range(0xA0, 0xB0))  # 16 bytes [0x200ff0..0x200fff]

    class _Block:
        def __init__(self, name: str, start: int, end: int, initialized: bool) -> None:
            self._name = name
            self._start = start
            self._end = end
            self._init = initialized

        def contains(self, addr: _Addr) -> bool:
            return self._start <= addr.offset <= self._end

        def getName(self) -> str:
            return self._name

        def getStart(self) -> _Addr:
            return _Addr(self._start)

        def getEnd(self) -> _Addr:
            return _Addr(self._end)

        def isInitialized(self) -> bool:
            return self._init

    blocks = [
        _Block(".data", 0x200000, 0x200FFF, initialized=True),
        _Block(".bss", 0x201000, 0x20101F, initialized=False),  # 32-byte .bss
    ]

    class _Mem:
        def getBlock(self, addr: _Addr) -> _Block | None:
            return next((b for b in blocks if b.contains(addr)), None)

    class _API:
        def getCurrentProgram(self) -> Any:
            return SimpleNamespace(getMemory=lambda: _Mem())

        def toAddr(self, val: str) -> _Addr | None:
            cleaned = str(val).strip().lower().removeprefix("0x")
            try:
                return _Addr(int(cleaned, 16))
            except ValueError:
                return None

        def getBytes(self, addr: _Addr, length: int) -> bytes:
            # Like real Ghidra MemoryImpl.getBytes: raises MemoryAccessException if ANY byte in range
            # crosses into uninitialized (.bss) or unmapped memory.
            end_off = addr.offset + length - 1
            blk = next((b for b in blocks if b.contains(addr)), None)
            if blk is None or not blk.isInitialized() or end_off > blk._end:
                raise MemoryAccessException("Memory range crosses uninitialized or unmapped block")
            if addr.offset >= 0x200FF0:
                rel = addr.offset - 0x200FF0
                return data_payload[rel : rel + length]
            return b"\x11" * length

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    mem_read = reg.get("memory_read").handler  # type: ignore[union-attr]

    # 1) Cross-boundary 16B .data + 16B .bss
    stitched = mem_read("p1", "0x200ff0", 32, interpret=True, unit_size=8)
    assert stitched["length"] == 32
    assert stitched["hex"] == (data_payload + bytes(16)).hex()
    assert stitched["zero_filled"] is True
    assert stitched["partial_zero_fill"] is True
    assert stitched["initialized_bytes"] == 16
    assert stitched["zero_filled_bytes"] == 16
    assert stitched["block_name"] == ".bss"
    assert "truncated_at_block_end" not in stitched
    assert len(stitched["unsigned_values"]) == 4
    assert stitched["unsigned_values"][2:] == [0, 0]

    # 2) Cross-boundary 16B .data + 32B .bss + overflow into unmapped -> truncates cleanly at .bss end
    stitched_tail = mem_read("p1", "0x200ff0", 64)
    assert stitched_tail["length"] == 48
    assert stitched_tail["zero_filled"] is True
    assert stitched_tail["partial_zero_fill"] is True
    assert stitched_tail["truncated_at_block_end"] is True

    # 3) Pure initialized -> unmapped (with NO .bss block) MUST still raise ToolInputError
    blocks_no_bss = [_Block(".data", 0x200000, 0x200FFF, initialized=True)]
    blocks[:] = blocks_no_bss
    with pytest.raises(ToolInputError):
        mem_read("p1", "0x200ff0", 32)


# ===========================================================================
# 5. binary.objc_classes: name/query aliases & cooperative monotonic deadline
# ===========================================================================


class _FakeObjcMethod:
    def __init__(self, sel: str, imp: int) -> None:
        self._sel = sel
        self._imp = imp

    def getName(self) -> str:
        return self._sel

    def getImplementation(self) -> int:
        return self._imp

    def getTypes(self) -> str:
        return "v16@0:8"


class _FakeObjcClassEntry:
    def __init__(self, cls_name: str, imp: int) -> None:
        self._name = cls_name
        self._imp = imp

    def getData(self) -> Any:
        mlist = SimpleNamespace(getMethods=lambda: [_FakeObjcMethod("handleAuth:", self._imp)])
        return SimpleNamespace(
            getName=lambda: self._name,
            getBaseProtocols=lambda: None,
            getBaseMethods=lambda: mlist,
        )

    def getISA(self) -> Any:
        return None

    def getSuperClass(self) -> Any:
        return None


def test_objc_classes_name_and_query_aliases_and_monotonic_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = [
        _FakeObjcClassEntry("AuthSessionManager", 0x100004000),
        _FakeObjcClassEntry("NetworkTransport", 0x100005000),
        _FakeObjcClassEntry("AuthTokenVault", 0x100006000),
        _FakeObjcClassEntry("CryptoSigner", 0x100007000),
    ]

    class _FakeMetadata:
        def getClasses(self) -> list[_FakeObjcClassEntry]:
            return entries

        def getProtocols(self) -> list[Any]:
            return []

        def getCategories(self) -> list[Any]:
            return []

        def close(self) -> None:
            return None

    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _ws, _prog: _FakeMetadata())
    monkeypatch.setattr(binary, "_build_chained_fixup_context", lambda *_a, **_k: None)

    artifact_store: dict[tuple[str, str], Any] = {}

    class _MachoWS:
        def __init__(self, cached: bool = True) -> None:
            if cached:
                self.cached_artifact = self._cached_artifact  # type: ignore[attr-defined]

        def _cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in artifact_store:
                artifact_store[(pid, key)] = loader()
            return artifact_store[(pid, key)]

        def get(self, _pid: str) -> Any:
            prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")
            return SimpleNamespace(
                getCurrentProgram=lambda: prog,
                toAddr=lambda off: f"{int(off):08x}",
            )

    reg = ToolRegistry()
    binary.register_binary_tools(reg, _MachoWS(cached=True))  # type: ignore[arg-type]
    objc_tool = reg.get("objc_classes").handler  # type: ignore[union-attr]

    # 1) name and query aliases filter case-insensitively identically to contains
    by_name = objc_tool("p1", name="auth")
    assert [c["name"] for c in by_name] == ["AuthSessionManager", "AuthTokenVault"]

    by_query = objc_tool("p1", query="SIGNER")
    assert [c["name"] for c in by_query] == ["CryptoSigner"]

    with pytest.raises(ToolInputError):
        objc_tool("p1", contains="Auth", name="Crypto")

    # 2) Cooperative monotonic deadline on cold scan returns partial results + truncated=True, timed_out=True
    artifact_store.clear()
    clock = {"t": 50.0, "step": 8.0}

    def _tick_clock() -> float:
        now = clock["t"]
        clock["t"] += clock["step"]
        return now

    monkeypatch.setattr(binary, "monotonic", _tick_clock)
    timed_res = objc_tool("p1", timeout_seconds=20.0)
    assert isinstance(timed_res, dict)
    assert timed_res["truncated"] is True
    assert timed_res["timed_out"] is True
    assert timed_res["partial"] is True
    assert isinstance(timed_res["items"], list)
    assert timed_res["classes"] == timed_res["items"]
    assert "next_offset" in timed_res and "hint" in timed_res
    # Cold name table must NOT be poisoned by incomplete timed-out scan
    cache_entry = artifact_store[("p1", "objc_index:classes:0")]
    assert cache_entry["names"] is None

    # Subsequent call with fast clock succeeds completely and returns full list
    clock["step"] = 0.01
    full_classes = objc_tool("p1", timeout_seconds=20.0)
    assert isinstance(full_classes, list)
    assert len(full_classes) == 4
    assert cache_entry["names"] is not None and len(cache_entry["names"]) == 4

    # 3) Uncached workspace path also honors cooperative monotonic deadline
    clock["step"] = 12.0
    reg_uncached = ToolRegistry()
    binary.register_binary_tools(reg_uncached, _MachoWS(cached=False))  # type: ignore[arg-type]
    objc_uncached = reg_uncached.get("objc_classes").handler  # type: ignore[union-attr]
    uncached_timed = objc_uncached("p1", timeout_seconds=20.0)
    assert isinstance(uncached_timed, dict)
    assert uncached_timed["truncated"] is True
    assert uncached_timed["timed_out"] is True


def test_memory_search_constant_signed_ldrsw_and_x86_64_auto_mirror_xrefs(
    tmp_path: Path,
) -> None:
    # 1) Signed negative 32-bit constant via LDRSW X2, label + MOVN W1
    neg_val = -0x1234
    text_base = 0x100000
    pool_base = 0x102000
    pool_bytes = struct.pack("<i", neg_val)
    insns = [
        _enc_movn(1, 0x1233, hw=0, sf=0),  # ~0x1233 = -0x1234 (32-bit)
        _enc_ldr_literal(2, text_base + 4, pool_base, opc=2, v_bit=0),  # ldrsw x2, 0x102000
        0xD65F03C0,
    ]
    text_bytes = struct.pack(f"<{len(insns)}I", *insns)
    arm_mirror = _make_mirror(
        tmp_path,
        [(f"{text_base:08x}", text_bytes), (f"{pool_base:08x}", pool_bytes)],
        name="signed_ldrsw",
    )
    try:
        class _ArmWS:
            def get(self, _pid: str) -> Any:
                prog = SimpleNamespace(
                    getLanguageID=lambda: "AARCH64:LE:64:v8A",
                    getMemory=lambda: None,
                    getFunctionManager=lambda: None,
                )
                return SimpleNamespace(getCurrentProgram=lambda: prog, toAddr=lambda _v: None)

            def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
                return arm_mirror

        reg = ToolRegistry()
        listing.register_listing_tools(reg, _ArmWS())  # type: ignore[arg-type]
        sc = reg.get("memory_search_constant").handler  # type: ignore[union-attr]
        res_neg = sc("p1", "-0x1234")
        assert res_neg["counts_by_kind"] == {"insn_imm": 1, "literal_pool": 1, "raw_data": 1}
        lit_hit = next(m for m in res_neg["matches"] if m["encoding_kind"] == "literal_pool")
        assert lit_hit["register"] == "x2"
        assert lit_hit["instructions"] == ["ldrsw x2, 0x102000"]
    finally:
        arm_mirror.close()

    # 2) x86_64 auto_mirror_scan in references_list
    x86_base = 0x401000
    x86_target = 0x403000
    # 0x401000: 48 8d 05 <rel32> -> lea rax, [rip + (0x403000 - 0x401007)]
    disp = x86_target - (x86_base + 7)
    x86_code = b"\x48\x8d\x05" + struct.pack("<i", disp) + b"\x90" * 25
    x86_mirror = _make_mirror(tmp_path, [(f"{x86_base:08x}", x86_code)], name="x86_auto_xrefs")
    try:
        class _X86WS:
            def get(self, _pid: str) -> Any:
                listing_obj = SimpleNamespace(
                    getInstructionAt=lambda a: object() if a.offset == x86_base else None,
                    getInstructionContaining=lambda a: (
                        SimpleNamespace(getAddress=lambda: _Addr(x86_base))
                        if x86_base <= a.offset < x86_base + 7
                        else None
                    ),
                    getDefinedDataContaining=lambda _a: None,
                )
                ref_mgr = SimpleNamespace(
                    getReferencesFrom=lambda _a: [],
                    getReferencesTo=lambda _a: [],
                )
                blk = SimpleNamespace(
                    getStart=lambda: _Addr(x86_base),
                    getSize=lambda: len(x86_code),
                    isInitialized=lambda: True,
                    isExecute=lambda: True,
                )
                prog = SimpleNamespace(
                    getLanguageID=lambda: "x86:LE:64:default",
                    getLanguage=lambda: SimpleNamespace(getInstructionAlignment=lambda: 1),
                    getListing=lambda: listing_obj,
                    getReferenceManager=lambda: ref_mgr,
                    getMemory=lambda: SimpleNamespace(getBlocks=lambda: [blk]),
                )
                return SimpleNamespace(
                    getCurrentProgram=lambda: prog,
                    toAddr=lambda s: _Addr(int(str(s).strip().lower().removeprefix("0x"), 16)),
                )

            def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
                return x86_mirror

        reg_x86 = ToolRegistry()
        listing.register_listing_tools(reg_x86, _X86WS())  # type: ignore[arg-type]
        ref_x86 = reg_x86.get("references_list").handler  # type: ignore[union-attr]
        res_x86 = ref_x86("p1", f"0x{x86_target:x}", direction="to")
        assert res_x86["coverage"]["mode"] == "auto_mirror_scan"
        assert res_x86["coverage"]["scan"]["source"] == "mmap_x86_64_scan"
        assert [r["from"] for r in res_x86["references"]] == [f"{x86_base:08x}"]
    finally:
        x86_mirror.close()


def test_apk_elf64_member_file_fallback_and_objc_warm_names_partial_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Minimal ELF64 PIE (ET_DYN=3) in Ghidra FileBytes for APK member lib/arm64-v8a/libdemo.so
    elf_size = 0x400
    elf_buf = bytearray(elf_size)
    elf_buf[0:4] = b"\x7fELF"
    elf_buf[4] = 2  # ELFCLASS64
    elf_buf[5] = 1  # ELFDATA2LSB
    elf_buf[6] = 1  # EV_CURRENT
    # e_type=3 (ET_DYN), e_machine=183 (AARCH64), e_version=1, e_entry=0, e_phoff=64
    struct.pack_into("<HHIQQQ", elf_buf, 16, 3, 183, 1, 0, 64, 0)
    # e_flags=0, e_ehsize=64, e_phentsize=56, e_phnum=1
    struct.pack_into("<IHHHHHH", elf_buf, 48, 0, 64, 56, 1, 0, 0, 0)
    # PT_LOAD (p_type=1, p_flags=5, p_offset=0, p_vaddr=0, p_paddr=0, p_filesz=elf_size, p_memsz=elf_size, p_align=0x1000)
    struct.pack_into("<IIQQQQQQ", elf_buf, 64, 1, 5, 0, 0, 0, elf_size, elf_size, 0x1000)
    marker = b"APK_ELF64_FILEBYTES_OK!"
    elf_buf[0x180 : 0x180 + len(marker)] = marker

    pie_base = 0x100000

    class _ElfFB:
        def getFilename(self) -> str:
            return "libdemo.so"

        def getSize(self) -> int:
            return len(elf_buf)

        def getOriginalBytes(self, offset: int, buf: bytearray) -> int:
            chunk = elf_buf[offset : offset + len(buf)]
            buf[: len(chunk)] = chunk
            return len(chunk)

    class _ApkWS:
        def source_of(self, _pid: str) -> dict[str, Any]:
            return {"file_id": "b" * 32, "member": "lib/arm64-v8a/libdemo.so"}

        def get(self, _pid: str) -> Any:
            prog = SimpleNamespace(
                getExecutableFormat=lambda: "Executable and Linking Format (ELF)",
                getImageBase=lambda: _Addr(pie_base),
                getMemory=lambda: SimpleNamespace(
                    getBlock=lambda _a: None,
                    getAllFileBytes=lambda: [_ElfFB()],
                ),
            )
            return SimpleNamespace(
                getCurrentProgram=lambda: prog,
                toAddr=lambda v: _Addr(int(str(v).strip().lower().removeprefix("0x"), 16)),
                getBytes=self._fail_bytes,
            )

        @staticmethod
        def _fail_bytes(_addr: _Addr, _length: int) -> bytes:
            raise MemoryAccessException("Stripped section")

    reg_nav = ToolRegistry()
    navigation.register_navigation_tools(reg_nav, _ApkWS())  # type: ignore[arg-type]
    mr = reg_nav.get("memory_read").handler  # type: ignore[union-attr]
    apk_res = mr("p1", hex(pie_base + 0x180), len(marker), file_fallback=True)
    assert apk_res["source"] == "raw_file_fallback"
    assert bytes.fromhex(apk_res["hex"]) == marker

    # 2) objc_classes warm names cache + deadline during missing_indices method extraction
    entries = [_FakeObjcClassEntry(f"Cls_{i}", 0x100004000 + i * 16) for i in range(5)]

    class _Meta:
        def getClasses(self) -> list[_FakeObjcClassEntry]:
            return entries

        def close(self) -> None:
            return None

    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _ws, _p: _Meta())
    monkeypatch.setattr(binary, "_build_chained_fixup_context", lambda *_a, **_k: None)

    store: dict[tuple[str, str], Any] = {
        (
            "p1",
            "objc_index:classes:0",
        ): {
            "names": tuple((i, f"cls_{i}") for i in range(5)),
            "records": {},
        }
    }

    class _WarmNamesWS:
        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in store:
                store[(pid, key)] = loader()
            return store[(pid, key)]

        def get(self, _pid: str) -> Any:
            prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")
            return SimpleNamespace(getCurrentProgram=lambda: prog, toAddr=lambda o: f"{int(o):08x}")

    # t0=0, entry loop checks idx=1..4 (4 ticks of 1.0 -> t=4.0), pre-ctx check (t=5.0),
    # record 0 extracted, pos=1 check (t=25.0 >= 20.0) -> stops after extracting record 0!
    ticks = iter([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 25.0, 26.0, 27.0])
    monkeypatch.setattr(binary, "monotonic", lambda: next(ticks, 30.0))

    reg_bin = ToolRegistry()
    binary.register_binary_tools(reg_bin, _WarmNamesWS())  # type: ignore[arg-type]
    oc = reg_bin.get("objc_classes").handler  # type: ignore[union-attr]
    partial_warm = oc("p1", timeout_seconds=20.0)
    assert isinstance(partial_warm, dict)
    assert partial_warm["timed_out"] is True
    assert partial_warm["truncated"] is True
    assert len(partial_warm["items"]) == 1
    assert partial_warm["items"][0]["name"] == "Cls_0"
    assert partial_warm["next_offset"] == 1
