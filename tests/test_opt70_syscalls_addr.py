"""Comprehensive unit tests for opt70 P1-1, P1-2, P2-2, and P1-3 fixes.

Covers:
1. P1-1: ``linux_syscalls.py`` + ``os_helpers.py`` — mmap direct syscall pre-filtering
   (ARM64/ARM32/Thumb/x86_64/x86), upfront wrapper target resolution via SymbolTable +
   ReferenceManager + xref_cache + ARM64 mirror scan, workspace ``cached_artifact``
   caching with write-transaction invalidation, and cooperative cancellation/timeout.
2. P1-2: ``_address.py`` + ``navigation.py`` + ``operations.py`` — shared
   ``classify_memory_address()`` (unmapped + hex-digit-typo hint, uninitialized,
   non-executable, executable_unassigned), ``function_get`` resolution diagnostics,
   ``disassemble_range`` ``unmapped_address`` / ``uninitialized_memory`` stop reasons,
   and SAF-48 literal-only uncontained errors without ``force=True``/``function_create``.
3. P2-2: ``navigation.py`` ``function_get`` enrichment — ``offset_from_entry``,
   ``symbol_source``, ``nearest_preceding_export`` for stripped ``FUN_*`` functions,
   and ``prev_instruction`` / ``is_call_return_site``.
4. P1-3: ``operations.py`` ``memory_search`` — ``end_address`` across all backends,
   mmap large-binary scan limit upgrade, and honest ``scan_truncated=True`` /
   ``incomplete=True`` / ``resume_start_address`` whenever ``scan_limit`` halts early.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import struct
from time import monotonic
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.linux_syscalls import collect_linux_syscalls, resolve_syscalls
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import operations
from ghidra_mcp.tools._address import classify_memory_address
from ghidra_mcp.tools.navigation import ToolInputError, register_navigation_tools
from ghidra_mcp.tools.operations import register_operation_tools
from ghidra_mcp.tools.os_helpers import register_os_helper_tools


# ---------------------------------------------------------------------------
# Shared test doubles
# ---------------------------------------------------------------------------


class _Addr:
    def __init__(self, offset: int, space: str = "ram", *, width: int = 8) -> None:
        self._offset = offset
        self._space = space
        self._width = width

    def getOffset(self) -> int:
        return self._offset

    def getAddressSpace(self) -> Any:
        return _Space(self._space, width=self._width)

    def isMemoryAddress(self) -> bool:
        return self._space.upper() != "EXTERNAL"

    def isExternalAddress(self) -> bool:
        return self._space.upper() == "EXTERNAL"

    def add(self, delta: int) -> _Addr:
        return _Addr(self._offset + delta, self._space, width=self._width)

    def subtract(self, other: _Addr) -> int:
        return self._offset - other._offset

    def compareTo(self, other: _Addr) -> int:
        return (self._offset > other._offset) - (self._offset < other._offset)

    def __str__(self) -> str:
        if self._space.upper() == "EXTERNAL":
            return f"EXTERNAL:{self._offset:08x}"
        return f"{self._offset:0{self._width}x}"


class _Space:
    def __init__(self, name: str = "ram", *, width: int = 8) -> None:
        self._name = name
        self._width = width

    def getName(self) -> str:
        return self._name

    def getAddress(self, offset: int) -> _Addr:
        return _Addr(int(offset), self._name, width=self._width)


class _Factory:
    def __init__(self, *, width: int = 8) -> None:
        self._width = width

    def getDefaultAddressSpace(self) -> _Space:
        return _Space("ram", width=self._width)

    def getAddressSpace(self, name: str) -> _Space | None:
        return _Space(name, width=self._width) if name in ("ram", "EXTERNAL") else None


@dataclass
class _MemBlock:
    name: str
    start_off: int
    size: int
    read: bool = True
    write: bool = False
    execute: bool = True
    initialized: bool = True
    width: int = 8

    def getName(self) -> str:
        return self.name

    def getStart(self) -> _Addr:
        return _Addr(self.start_off, width=self.width)

    def getEnd(self) -> _Addr:
        return _Addr(self.start_off + self.size - 1, width=self.width)

    def getSize(self) -> int:
        return self.size

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute

    def isInitialized(self) -> bool:
        return self.initialized

    def contains(self, addr: _Addr) -> bool:
        return self.start_off <= addr.getOffset() < self.start_off + self.size


class _Memory:
    def __init__(self, blocks: list[_MemBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_MemBlock]:
        return list(self._blocks)

    def getBlock(self, addr: _Addr) -> _MemBlock | None:
        off = addr.getOffset()
        for blk in self._blocks:
            if blk.start_off <= off < blk.start_off + blk.size:
                return blk
        return None


def _make_mirror(tmp_path: Path, name: str, segments: list[tuple[str, bytes]]) -> MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    meta_path = tmp_path / f"{name}.mcp_mem.meta.json"
    raw_chunks: list[bytes] = []
    meta_blocks: list[dict[str, Any]] = []
    parsed_blocks: list[MappedBlockMeta] = []
    file_off = 0
    for start_hex, data in segments:
        raw_chunks.append(data)
        meta_blocks.append({"start": start_hex, "size": len(data), "file_offset": file_off})
        parsed_blocks.append(MappedBlockMeta(start_text=start_hex, size=len(data), file_offset=file_off))
        file_off += len(data)
    bin_path.write_bytes(b"".join(raw_chunks))
    meta_path.write_text(
        json.dumps({"schema_version": 1, "total_bytes": file_off, "blocks": meta_blocks}),
        encoding="utf-8",
    )
    return MemoryMirror(bin_path, meta_path, tuple(parsed_blocks), file_off)


def _encode_arm64_bl(pc: int, target: int) -> bytes:
    imm26 = ((target - pc) >> 2) & 0x03FFFFFF
    word = 0x94000000 | imm26
    return struct.pack("<I", word)


# ---------------------------------------------------------------------------
# 1. P1-1: Fast mmap linux_syscalls + caching + cancellation
# ---------------------------------------------------------------------------


class _SyscallInsn:
    def __init__(
        self,
        addr: _Addr,
        mnemonic: str,
        operands: list[str] | None = None,
        *,
        length: int = 4,
        flows: list[_Addr] | None = None,
        prev: _SyscallInsn | None = None,
        is_call: bool = False,
    ) -> None:
        self._addr = addr
        self._mnemonic = mnemonic
        self._operands = list(operands or [])
        self._length = length
        self._flows = list(flows or [])
        self._prev = prev
        self._is_call = is_call

    def getAddress(self) -> _Addr:
        return self._addr

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getNumOperands(self) -> int:
        return len(self._operands)

    def getDefaultOperandRepresentation(self, idx: int) -> str:
        return self._operands[idx]

    def getFlows(self) -> list[_Addr]:
        return list(self._flows)

    def getPrevious(self) -> _SyscallInsn | None:
        return self._prev

    def getLength(self) -> int:
        return self._length

    def getFlowType(self) -> Any:
        is_call = self._is_call
        return type(
            "Flow",
            (),
            {
                "isCall": lambda _s: is_call,
                "isJump": lambda _s: False,
                "isTerminal": lambda _s: False,
                "isConditional": lambda _s: False,
                "__str__": lambda _s: "UNCONDITIONAL_CALL" if is_call else "FALL_THROUGH",
            },
        )()

    def __str__(self) -> str:
        return self._mnemonic if not self._operands else f"{self._mnemonic} {', '.join(self._operands)}"


class _SyscallFunc:
    def __init__(self, name: str, entry: _Addr, *, thunks: list[_Addr] | None = None) -> None:
        self._name = name
        self._entry = entry
        self._thunks = list(thunks or [])

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> _Addr:
        return self._entry

    def getFunctionThunkAddresses(self, _recursive: bool = True) -> list[_Addr]:
        return list(self._thunks)


class _SyscallSym:
    def __init__(self, name: str, addr: _Addr) -> None:
        self._name = name
        self._addr = addr

    def getName(self) -> str:
        return self._name

    def getAddress(self) -> _Addr:
        return self._addr


def test_p1_1_mmap_prefilter_direct_and_wrapper_syscalls_without_listing_walk(tmp_path: Path) -> None:
    """With MemoryMirror, collect_linux_syscalls NEVER walks listing.getInstructions()."""
    base = 0x400000
    rodata = 0x401000
    wrapper_thunk = 0x400100
    # Executable .text layout (512 bytes):
    # +0x00: mov x8, #279 (nop placeholder in bytes)
    # +0x04: svc #0  (01 00 00 d4) -> direct memfd_create (279)
    # +0x09: misaligned 01 00 00 d4 inside noise -> MUST be ignored by 4-byte alignment
    # +0x20: mov x0, #221 (execve)
    # +0x24: bl wrapper_thunk -> discovered via ARM64 mirror scan!
    # +0x40: mov x0, #93 (exit)
    # +0x44: bl wrapper_thunk -> discovered via ReferenceManager
    # +0x60: mov x0, #64 (write)
    # +0x64: bl wrapper_thunk -> discovered via xref_cache
    text_buf = bytearray(b"\x1f\x20\x03\xd5" * 128)  # NOPs
    text_buf[0x04:0x08] = b"\x01\x00\x00\xd4"
    text_buf[0x09:0x0D] = b"\x01\x00\x00\xd4"  # misaligned!
    text_buf[0x24:0x28] = _encode_arm64_bl(base + 0x24, wrapper_thunk)
    # .rodata also contains 01 00 00 d4 -> MUST be skipped because non-executable!
    rodata_buf = b"\x01\x00\x00\xd4" * 16

    mirror = _make_mirror(tmp_path, "arm64_sys", [("00400000", bytes(text_buf)), ("00401000", rodata_buf)])
    try:
        fn_direct = _SyscallFunc("direct_loader", _Addr(base))
        fn_wrap1 = _SyscallFunc("wrap_mirror", _Addr(base + 0x20))
        fn_wrap2 = _SyscallFunc("wrap_refmgr", _Addr(base + 0x40))
        fn_wrap3 = _SyscallFunc("wrap_xcache", _Addr(base + 0x60))
        fn_wrapper = _SyscallFunc("syscall", _Addr(wrapper_thunk))

        i_mov_d = _SyscallInsn(_Addr(base), "MOV", ["x8", "#279"])
        i_svc = _SyscallInsn(_Addr(base + 0x04), "SVC", ["#0"], prev=i_mov_d)
        i_mov_w1 = _SyscallInsn(_Addr(base + 0x20), "MOV", ["x0", "#221"])
        i_bl_w1 = _SyscallInsn(_Addr(base + 0x24), "BL", ["syscall"], flows=[_Addr(wrapper_thunk)], prev=i_mov_w1, is_call=True)
        i_mov_w2 = _SyscallInsn(_Addr(base + 0x40), "MOV", ["x0", "#93"])
        i_bl_w2 = _SyscallInsn(_Addr(base + 0x44), "BL", ["syscall"], flows=[_Addr(wrapper_thunk)], prev=i_mov_w2, is_call=True)
        i_mov_w3 = _SyscallInsn(_Addr(base + 0x60), "MOV", ["x0", "#64"])
        i_bl_w3 = _SyscallInsn(_Addr(base + 0x64), "BL", ["syscall"], flows=[_Addr(wrapper_thunk)], prev=i_mov_w3, is_call=True)

        ins_by_off = {
            base + 0x04: i_svc,
            base + 0x24: i_bl_w1,
            base + 0x44: i_bl_w2,
            base + 0x64: i_bl_w3,
            rodata: _SyscallInsn(_Addr(rodata), "SVC", ["#0"]),
        }

        class _StrictListing:
            def getInstructionAt(self, addr: _Addr) -> _SyscallInsn | None:
                return ins_by_off.get(addr.getOffset())

            def getInstructions(self, _forward: bool = True) -> list[Any]:
                raise AssertionError("Full-listing JPype getInstructions() must NOT be called when MemoryMirror is available")

        class _FM:
            def getFunctionContaining(self, addr: _Addr) -> _SyscallFunc | None:
                off = addr.getOffset()
                if off < base + 0x20:
                    return fn_direct
                if off < base + 0x40:
                    return fn_wrap1
                if off < base + 0x60:
                    return fn_wrap2
                return fn_wrap3

            def getFunctionAt(self, addr: _Addr) -> _SyscallFunc | None:
                return fn_wrapper if addr.getOffset() == wrapper_thunk else None

        class _ST:
            def getGlobalSymbols(self, name: str) -> list[_SyscallSym]:
                return [_SyscallSym("syscall", _Addr(wrapper_thunk))] if name == "syscall" else []

            def getPrimarySymbol(self, addr: _Addr) -> _SyscallSym | None:
                return _SyscallSym("syscall", addr) if addr.getOffset() == wrapper_thunk else None

        class _Ref:
            def __init__(self, from_addr: _Addr) -> None:
                self._from = from_addr

            def getFromAddress(self) -> _Addr:
                return self._from

        class _RefMgr:
            def getReferencesTo(self, addr: _Addr) -> list[_Ref]:
                return [_Ref(_Addr(base + 0x44))] if addr.getOffset() == wrapper_thunk else []

        class _XrefCache:
            def query_to(self, target_off: int, limit: int = 1000) -> list[Any]:
                if target_off == wrapper_thunk:
                    return [type("Edge", (), {"from_addr": base + 0x64})()]
                return []

        mem = _Memory(
            [
                _MemBlock(".text", base, len(text_buf), read=True, write=False, execute=True, initialized=True),
                _MemBlock(".rodata", rodata, len(rodata_buf), read=True, write=False, execute=False, initialized=True),
            ]
        )

        class _Program:
            def getLanguageID(self) -> str:
                return "AARCH64:LE:64:v8A"

            def getAddressFactory(self) -> _Factory:
                return _Factory()

            def getMemory(self) -> _Memory:
                return mem

            def getListing(self) -> _StrictListing:
                return _StrictListing()

            def getFunctionManager(self) -> _FM:
                return _FM()

            def getSymbolTable(self) -> _ST:
                return _ST()

            def getReferenceManager(self) -> _RefMgr:
                return _RefMgr()

        out = resolve_syscalls(_Program(), mirror=mirror, xref_cache_handle=_XrefCache())
        assert out["arch"] == "aarch64"
        assert out["total"] == 4
        items = out["items"]
        assert isinstance(items, list)
        assert [(it["address"], it["name"], it["via_wrapper"]) for it in items] == [
            ("00400004", "memfd_create", False),
            ("00400024", "execve", True),
            ("00400044", "exit", True),
            ("00400064", "write", True),
        ]
    finally:
        mirror.close()


@pytest.mark.parametrize(
    ("lang_id", "code_bytes", "svc_off", "prev_mnem", "prev_ops", "svc_mnem", "svc_ops", "expected_name"),
    [
        ("ARM:LE:32:v7", b"\x00\x00\x00\x00\x00\x00\x00\xef", 4, "MOV", ["r7", "#11"], "SVC", ["#0"], "execve"),
        ("ARM:LE:32:v7", b"\x00\x00\x00\xdf\x00\x00", 2, "MOV", ["r7", "#11"], "SVC", ["#0"], "execve"),
        ("x86:LE:64:default", b"\x90\x90\x0f\x05\x90", 2, "MOV", ["EAX", "319"], "SYSCALL", [], "memfd_create"),
        ("x86:LE:32:default", b"\x90\xcd\x80\x90", 1, "MOV", ["EAX", "11"], "INT", ["0x80"], "execve"),
    ],
)
def test_p1_1_mmap_prefilter_all_architectures(
    tmp_path: Path,
    lang_id: str,
    code_bytes: bytes,
    svc_off: int,
    prev_mnem: str,
    prev_ops: list[str],
    svc_mnem: str,
    svc_ops: list[str],
    expected_name: str,
) -> None:
    base = 0x10000
    mirror = _make_mirror(tmp_path, f"arch_{svc_mnem}_{svc_off}", [("00010000", code_bytes)])
    try:
        prev_ins = _SyscallInsn(_Addr(base), prev_mnem, prev_ops)
        svc_ins = _SyscallInsn(_Addr(base + svc_off), svc_mnem, svc_ops, prev=prev_ins)

        class _Listing:
            def getInstructionAt(self, addr: _Addr) -> _SyscallInsn | None:
                return svc_ins if addr.getOffset() == base + svc_off else None

            def getInstructions(self, _forward: bool = True) -> list[Any]:
                raise AssertionError("must not fall back to getInstructions()")

        mem = _Memory([_MemBlock(".text", base, len(code_bytes), execute=True, initialized=True)])

        class _Prog:
            def getLanguageID(self) -> str:
                return lang_id

            def getAddressFactory(self) -> _Factory:
                return _Factory()

            def getMemory(self) -> _Memory:
                return mem

            def getListing(self) -> _Listing:
                return _Listing()

        res = resolve_syscalls(_Prog(), mirror=mirror)
        assert res["total"] == 1
        assert res["items"][0]["name"] == expected_name  # type: ignore[index]
    finally:
        mirror.close()


def test_p1_1_os_helpers_caches_catalog_and_invalidates_on_write_transaction() -> None:
    scan_calls = 0

    class _CountingProgram:
        def __init__(self) -> None:
            self.mod_num = 1
            self._insns: list[_SyscallInsn] = []
            self._set_syscalls([(0x401000, 319), (0x401010, 59), (0x401020, 321)])

        def _set_syscalls(self, pairs: list[tuple[int, int]]) -> None:
            insns: list[_SyscallInsn] = []
            for addr, num in pairs:
                mov = _SyscallInsn(_Addr(addr), "MOV", ["EAX", str(num)])
                sc = _SyscallInsn(_Addr(addr + 5), "SYSCALL", prev=mov)
                insns.extend([mov, sc])
            self._insns = insns

        def getLanguageID(self) -> str:
            return "x86:LE:64:default"

        def getModificationNumber(self) -> int:
            return self.mod_num

        def getListing(self) -> Any:
            prog = self

            class _L:
                def getInstructions(self, _fwd: bool = True) -> list[_SyscallInsn]:
                    nonlocal scan_calls
                    scan_calls += 1
                    return list(prog._insns)

            return _L()

    prog = _CountingProgram()
    artifact_store: dict[tuple[str, str], Any] = {}

    class _Cache:
        def pop_key(self, key: tuple[str, str]) -> None:
            artifact_store.pop(key, None)

    class _CachingWorkspace:
        def __init__(self) -> None:
            self._artifact_cache = _Cache()

        def get(self, _pid: str) -> Any:
            return type("API", (), {"getCurrentProgram": lambda _s: prog})()

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in artifact_store:
                artifact_store[(pid, key)] = loader()
            return artifact_store[(pid, key)]

    reg = ToolRegistry()
    register_os_helper_tools(reg, _CachingWorkspace())  # type: ignore[arg-type]
    handler = reg.get("linux_syscalls_list").handler  # type: ignore[union-attr]

    # Page 1 triggers initial build; page 2 & filtered query hit cache (zero rescans)
    p1 = handler("prog-cache-1", limit=2, offset=0)
    assert p1["total"] == 3
    assert len(p1["items"]) == 2
    assert p1["next_offset"] == 2
    assert scan_calls == 1
    assert ("prog-cache-1", "linux_syscalls") in artifact_store

    p2 = handler("prog-cache-1", limit=2, offset=2)
    assert p2["total"] == 3
    assert len(p2["items"]) == 1
    assert p2["next_offset"] is None
    assert scan_calls == 1

    flt = handler("prog-cache-1", contains="memfd", limit=10, offset=0)
    assert flt["total"] == 1
    assert flt["items"][0]["name"] == "memfd_create"
    assert scan_calls == 1

    # Write transaction bumps modification number -> invalidates cache and rescans
    prog._set_syscalls([(0x401000, 319), (0x401010, 59)])
    prog.mod_num += 1
    after_tx = handler("prog-cache-1", limit=10, offset=0)
    assert after_tx["total"] == 2
    assert scan_calls == 2

    # Bumping program generation also invalidates cache
    search_index.bump_program_generation("prog-cache-1")
    after_gen = handler("prog-cache-1", limit=10, offset=0)
    assert after_gen["total"] == 2
    assert scan_calls == 3


def test_p1_1_cooperative_cancellation_returns_partial_and_skips_cache() -> None:
    insns: list[_SyscallInsn] = []
    for i in range(150):
        base = 0x500000 + i * 16
        mov = _SyscallInsn(_Addr(base), "MOV", ["EAX", "319"])
        sc = _SyscallInsn(_Addr(base + 5), "SYSCALL", prev=mov)
        insns.extend([mov, sc])

    class _Prog:
        def getLanguageID(self) -> str:
            return "x86:LE:64:default"

        def getListing(self) -> Any:
            return type("L", (), {"getInstructions": lambda _s, _f=True: list(insns)})()

    checks = 0

    def _cancel_after_two_checks() -> bool:
        nonlocal checks
        checks += 1
        return checks >= 3

    partial = collect_linux_syscalls(_Prog(), is_cancelled=_cancel_after_two_checks)
    assert partial["cancelled"] is True
    assert partial["incomplete"] is True
    assert 0 < len(partial["items"]) < 150

    # Immediate deadline expiry returns cleanly with timed_out=True
    timed = resolve_syscalls(_Prog(), deadline=monotonic() - 1.0)
    assert timed["incomplete"] is True
    assert timed["timed_out"] is True
    assert timed["items"] == []

    # Verify os_helpers does NOT cache a cancelled partial result
    cache: dict[tuple[str, str], Any] = {}
    cancel_flag = {"on": True}

    class _MonitorCancelWS:
        def get(self, _pid: str) -> Any:
            return type("API", (), {"getCurrentProgram": lambda _s: _Prog()})()

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in cache:
                cache[(pid, key)] = loader()
            return cache[(pid, key)]

    import sys
    fake_sb = type(
        "FakeSB",
        (),
        {
            "is_sandbox_cancelled": staticmethod(lambda: cancel_flag["on"]),
            "current_sandbox_deadline": staticmethod(lambda: None),
        },
    )
    prev_sb = sys.modules.get("ghidra_mcp.code_sandbox")
    sys.modules["ghidra_mcp.code_sandbox"] = fake_sb  # type: ignore[assignment]
    try:
        reg = ToolRegistry()
        register_os_helper_tools(reg, _MonitorCancelWS())  # type: ignore[arg-type]
        handler = reg.get("linux_syscalls_list").handler  # type: ignore[union-attr]

        cancelled_res = handler("p-cancel", limit=50, offset=0)
        assert cancelled_res["incomplete"] is True
        assert cancelled_res["cancelled"] is True
        assert ("p-cancel", "linux_syscalls") not in cache

        cancel_flag["on"] = False
        full_res = handler("p-cancel", limit=50, offset=0)
        assert full_res["total"] == 150
        assert "incomplete" not in full_res
        assert ("p-cancel", "linux_syscalls") in cache
    finally:
        if prev_sb is None:
            sys.modules.pop("ghidra_mcp.code_sandbox", None)
        else:
            sys.modules["ghidra_mcp.code_sandbox"] = prev_sb


# ---------------------------------------------------------------------------
# 2. P1-2 + P2-2: classify_memory_address, function_get, disassemble_range
# ---------------------------------------------------------------------------


def _build_macho_like_memory() -> _Memory:
    return _Memory(
        [
            _MemBlock("__PAGEZERO", 0x0, 0x100000000, read=False, write=False, execute=False, initialized=False, width=9),
            _MemBlock("__text", 0x100000000, 0x10000000, read=True, write=False, execute=True, initialized=True, width=9),
            _MemBlock("__cstring", 0x110000000, 0x04000000, read=True, write=False, execute=False, initialized=True, width=9),
            _MemBlock("__bss", 0x114000000, 0x04607000, read=True, write=True, execute=False, initialized=False, width=9),
        ]
    )


def test_p1_2_classify_memory_address_all_categories_and_typo_hint() -> None:
    mem = _build_macho_like_memory()
    prog = type(
        "Prog",
        (),
        {
            "getMemory": lambda _s: mem,
            "getImageBase": lambda _s: _Addr(0x100000000, width=9),
        },
    )()

    # 1) Unmapped extra-hex-digit typo: 0x10a632e6c4 >> 4 == 0x10a632e6c in [0x100000000, 0x113ffffff]
    unmapped = classify_memory_address(prog, _Addr(0x10A632E6C4, width=10))
    assert unmapped is not None
    assert unmapped["classification"] == "unmapped_address"
    assert unmapped["mapped"] is False
    assert unmapped["valid_address_range"] == ["0x100000000", "0x113ffffff"]
    assert unmapped["digit_typo_candidate"] == "0x10a632e6c"
    assert "0x10a632e6c" in str(unmapped["hint"])

    # 2) Uninitialized __PAGEZERO (---) and .bss (rw- uninitialized)
    pagezero = classify_memory_address(prog, _Addr(0x114BD1C0, width=9))
    assert pagezero is not None
    assert pagezero["classification"] == "uninitialized_block"
    assert pagezero["block_name"] == "__PAGEZERO"
    assert pagezero["permissions"] == "---"

    bss = classify_memory_address(prog, _Addr(0x114000100, width=9))
    assert bss is not None
    assert bss["classification"] == "uninitialized_block"
    assert bss["block_name"] == "__bss"
    assert bss["permissions"] == "rw-"

    # 3) Non-executable initialized block (__cstring)
    cstring = classify_memory_address(prog, _Addr(0x110001234, width=9))
    assert cstring is not None
    assert cstring["classification"] == "non_executable_block"
    assert cstring["block_name"] == "__cstring"
    assert cstring["permissions"] == "r--"
    assert cstring["executable"] is False

    # 4) Executable unassigned block (__text)
    exec_blk = classify_memory_address(prog, _Addr(0x100001000, width=9))
    assert exec_blk is not None
    assert exec_blk["classification"] == "executable_unassigned"
    assert exec_blk["block_name"] == "__text"
    assert exec_blk["permissions"] == "r-x"
    assert exec_blk["executable"] is True


def test_p1_2_navigation_function_get_and_disassemble_range_diagnostics() -> None:
    mem = _build_macho_like_memory()

    class _Listing:
        def getInstructionAt(self, _addr: _Addr) -> None:
            return None

    class _Prog:
        def getMemory(self) -> _Memory:
            return mem

        def getListing(self) -> _Listing:
            return _Listing()

        def getAddressFactory(self) -> _Factory:
            return _Factory(width=9)

        def getImageBase(self) -> _Addr:
            return _Addr(0x100000000, width=9)

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def getFunctionContaining(self, _addr: _Addr) -> None:
            return None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    fn_get = reg.get("function_get").handler  # type: ignore[union-attr]
    disasm = reg.get("disassemble_range").handler  # type: ignore[union-attr]

    # function_get distinguishes unmapped / uninitialized / non_executable / unassigned
    r_unmapped = fn_get("p1", "0x10a632e6c4")
    assert r_unmapped["resolution"] == "unmapped"
    assert r_unmapped["reason"] == "unmapped_address"
    assert r_unmapped["memory"]["digit_typo_candidate"] == "0x10a632e6c"

    r_pagezero = fn_get("p1", "0x114bd1c0")
    assert r_pagezero["resolution"] == "uninitialized"
    assert r_pagezero["reason"] == "uninitialized_memory_block"
    assert r_pagezero["memory"]["block_name"] == "__PAGEZERO"

    r_rodata = fn_get("p1", "0x110001000")
    assert r_rodata["resolution"] == "non_executable"
    assert r_rodata["reason"] == "non_executable_memory_block"
    assert r_rodata["memory"]["block_name"] == "__cstring"

    r_exec = fn_get("p1", "0x100002000")
    assert r_exec["resolution"] == "unassigned"
    assert r_exec["reason"] == "address_not_in_ghidra_function_body"

    # disassemble_range returns unmapped_address / uninitialized_memory (NOT decode_failed!)
    d_unmapped = disasm("p1", "0x10a632e6c4", length=32)
    assert d_unmapped["stop_reason"] == "unmapped_address"
    assert d_unmapped["stopped_reason"] == "unmapped_address"
    assert d_unmapped["complete"] is False
    assert d_unmapped["bytes_disassembled"] == 0
    assert d_unmapped["memory"]["valid_address_range"] == ["0x100000000", "0x113ffffff"]
    assert "0x10a632e6c" in str(d_unmapped["hint"])

    d_pagezero = disasm("p1", "0x114bd1c0", length=32)
    assert d_pagezero["stop_reason"] == "uninitialized_memory"
    assert d_pagezero["stopped_reason"] == "uninitialized_memory"
    assert d_pagezero["complete"] is False
    assert d_pagezero["bytes_disassembled"] == 0
    assert d_pagezero["memory"]["block_name"] == "__PAGEZERO"


def test_p1_2_operations_uncontained_errors_are_saf48_without_function_create() -> None:
    mem = _build_macho_like_memory()

    class _Prog:
        def getMemory(self) -> _Memory:
            return mem

        def getAddressFactory(self) -> _Factory:
            return _Factory(width=9)

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def getFunctionContaining(self, _addr: _Addr) -> None:
            return None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry(max_default_tools=None)
    register_operation_tools(reg, _WS(), None, lambda _x: None)  # type: ignore[arg-type]
    tag_update = reg.get("function_tag_update").handler  # type: ignore[union-attr]

    for addr_str, expected_fragment in (
        ("0x10a632e6c4", "未映射"),
        ("0x114bd1c0", "未初始化"),
        ("0x110001000", "非可执行"),
    ):
        with pytest.raises(ToolInputError) as exc:
            tag_update("p1", addr_str, "add", "reviewed")
        msg = str(exc.value)
        assert expected_fragment in msg
        assert addr_str not in msg  # SAF-48 literal-only
        assert "force=True" not in msg
        assert "function_create" not in msg


def test_p2_2_function_get_symbol_provenance_nearest_export_and_call_return_site() -> None:
    mem = _build_macho_like_memory()

    class _RichFunc:
        def __init__(self, name: str, entry_off: int, *, source: str = "IMPORTED", exported: bool = False) -> None:
            self._name = name
            self._entry = _Addr(entry_off, width=9)
            self._source = source
            self._exported = exported

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> _Addr:
            return self._entry

        def getSignature(self) -> str:
            return f"void {self._name}(void)"

        def isExternal(self) -> bool:
            return False

        def isThunk(self) -> bool:
            return False

        def getSymbol(self) -> Any:
            src, exp = self._source, self._exported
            return type(
                "Sym",
                (),
                {
                    "getSource": lambda _s: src,
                    "isExternalEntryPoint": lambda _s: exp,
                    "getName": lambda _s: self._name,
                },
            )()

    fn_export = _RichFunc("__cxa_throw", 0x100010000, source="IMPORTED", exported=True)
    fn_stripped = _RichFunc("FUN_10e485fac", 0x10E485FAC, source="DEFAULT", exported=False)
    fn_objc = _RichFunc("-[NFCTagReaderSession tagReaderSession:didInvalidateWithError:]", 0x101B22800, source="ANALYSIS", exported=False)
    fn_sym = _RichFunc("crypto_sign_init", 0x102000000, source="IMPORTED", exported=False)

    # Instructions:
    # 0x10e4860f8: bl 0x10e490000 -> 0x10e4860fc IS a call return site
    # 0x101b22860: b.eq 0x101b22768 -> 0x101b22864 is NOT a call return site
    # 0x101fffffc: bl 0x102000100 -> preceding fn_sym entry (offset_from_entry=0 MUST NOT report call return!)
    ins_bl = _SyscallInsn(_Addr(0x10E4860F8, width=9), "bl", ["0x10e490000"], length=4, is_call=True)
    ins_after_bl = _SyscallInsn(_Addr(0x10E4860FC, width=9), "mov", ["x0", "x1"], length=4, prev=ins_bl)

    ins_beq = _SyscallInsn(_Addr(0x101B22860, width=9), "b.eq", ["0x101b22768"], length=4, is_call=False)
    ins_after_beq = _SyscallInsn(_Addr(0x101B22864, width=9), "adrp", ["x27", "0x114325000"], length=4, prev=ins_beq)

    ins_prev_tail = _SyscallInsn(_Addr(0x101FFFFFC, width=9), "bl", ["0x102000100"], length=4, is_call=True)
    ins_entry = _SyscallInsn(_Addr(0x102000000, width=9), "stp", ["x29", "x30"], length=4, prev=ins_prev_tail)

    ins_map = {
        0x10E4860FC: ins_after_bl,
        0x101B22864: ins_after_beq,
        0x102000000: ins_entry,
    }

    class _Listing:
        def getInstructionAt(self, addr: _Addr) -> _SyscallInsn | None:
            return ins_map.get(addr.getOffset())

    class _SymTable:
        def isExternalEntryPoint(self, addr: _Addr) -> bool:
            return addr.getOffset() == 0x100010000

        def getExternalEntryPointIterator(self) -> list[_Addr]:
            return [_Addr(0x100010000, width=9), _Addr(0x10F000000, width=9)]

        def getPrimarySymbol(self, addr: _Addr) -> Any | None:
            if addr.getOffset() == 0x100010000:
                return _SyscallSym("__cxa_throw", addr)
            if addr.getOffset() == 0x10F000000:
                return _SyscallSym("_later_export", addr)
            return None

    class _Prog:
        def getMemory(self) -> _Memory:
            return mem

        def getListing(self) -> _Listing:
            return _Listing()

        def getSymbolTable(self) -> _SymTable:
            return _SymTable()

        def getAddressFactory(self) -> _Factory:
            return _Factory(width=9)

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def getFunctionContaining(self, addr: _Addr) -> _RichFunc | None:
            off = addr.getOffset()
            if 0x100010000 <= off < 0x100010100:
                return fn_export
            if 0x10E485FAC <= off < 0x10E486200:
                return fn_stripped
            if 0x101B22800 <= off < 0x101B22900:
                return fn_objc
            if 0x102000000 <= off < 0x102000100:
                return fn_sym
            return None

    class _WS:
        def get(self, _pid: str) -> _API:
            return _API()

    reg = ToolRegistry()
    register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    fn_get = reg.get("function_get").handler  # type: ignore[union-attr]

    # 1) Stripped FUN_* after BL -> auto_generated + nearest_preceding_export + is_call_return_site=True
    r_stripped = fn_get("p1", "0x10e4860fc")
    assert r_stripped["resolution"] == "contained"
    assert r_stripped["offset_from_entry"] == 0x10E4860FC - 0x10E485FAC
    assert r_stripped["symbol_source"] == "auto_generated"
    assert r_stripped["nearest_preceding_export"] == {
        "name": "__cxa_throw",
        "address": "100010000",
        "distance": 0x10E4860FC - 0x100010000,
    }
    assert r_stripped["is_call_return_site"] is True
    assert r_stripped["prev_instruction"]["mnemonic"] == "bl"

    # 2) ObjC method after b.eq -> objc_metadata + is_call_return_site=False
    r_objc = fn_get("p1", "0x101b22864")
    assert r_objc["symbol_source"] == "objc_metadata"
    assert r_objc["offset_from_entry"] == 0x64
    assert r_objc["is_call_return_site"] is False
    assert r_objc["prev_instruction"]["mnemonic"] == "b.eq"
    assert "nearest_preceding_export" not in r_objc

    # 3) Exported function -> symbol_source="exported"
    r_exp = fn_get("p1", "0x100010004")
    assert r_exp["symbol_source"] == "exported"
    assert r_exp["offset_from_entry"] == 4
    assert "nearest_preceding_export" not in r_exp

    # 4) Function entry (offset_from_entry == 0) does NOT bleed previous function's tail BL
    r_entry = fn_get("p1", "0x102000000")
    assert r_entry["symbol_source"] == "symbol_table"
    assert r_entry["offset_from_entry"] == 0
    assert r_entry["is_call_return_site"] is False
    assert r_entry["prev_instruction"] is None


# ---------------------------------------------------------------------------
# 3. P1-3: memory_search end_address, mmap large limit, honest scan_truncated
# ---------------------------------------------------------------------------


def test_p1_3_memory_search_end_address_and_scan_truncated_across_all_backends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Block 1: 0x00400000..0x0040000f (16 bytes): "de ad" at +0x02 and +0x0c
    # Block 2: 0x00401000..0x00401007 (8 bytes): "de ad" at +0x04
    b1 = bytes.fromhex("00 00 de ad 00 00 00 00 00 00 00 00 de ad 00 00")
    b2 = bytes.fromhex("00 00 00 00 de ad 00 00")
    mirror = _make_mirror(tmp_path, "ms_range", [("00400000", b1), ("00401000", b2)])

    mem = _Memory(
        [
            _MemBlock(".text", 0x00400000, len(b1), execute=True, initialized=True),
            _MemBlock(".data", 0x00401000, len(b2), execute=False, initialized=True),
        ]
    )

    class _Prog:
        def getMemory(self) -> _Memory:
            return mem

        def getAddressFactory(self) -> _Factory:
            return _Factory()

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return _Prog()

        def getBytes(self, addr: _Addr, length: int) -> bytes:
            off = addr.getOffset()
            if 0x00400000 <= off < 0x00400000 + len(b1):
                rel = off - 0x00400000
                return b1[rel : rel + length]
            if 0x00401000 <= off < 0x00401000 + len(b2):
                rel = off - 0x00401000
                return b2[rel : rel + length]
            raise AssertionError(f"unexpected read at {addr}")

    class _MirrorWS:
        def get(self, _pid: str) -> _API:
            return _API()

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

    class _CachedWS:
        def __init__(self) -> None:
            self._c: dict[tuple[str, str], Any] = {}

        def get(self, _pid: str) -> _API:
            return _API()

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in self._c:
                self._c[(pid, key)] = loader()
            return self._c[(pid, key)]

    class _ChunkedWS:
        def get(self, _pid: str) -> _API:
            return _API()

    try:
        # Default mirror scan limit is upgraded (>= 512 MiB) so large binaries don't halt at 64 MiB
        assert operations._effective_mirror_scan_limit() >= 512 * 1024 * 1024

        for ws in (_MirrorWS(), _CachedWS(), _ChunkedWS()):
            reg = ToolRegistry(max_default_tools=None)
            register_operation_tools(reg, ws, None, lambda _x: None)  # type: ignore[arg-type]
            search = reg.get("memory_search").handler  # type: ignore[union-attr]

            # 1) end_address clips search to [0x00400000, 0x00400008] -> only 00400002, complete!
            bounded = search("p", "de ad", start_address="0x00400000", end_address="0x00400008")
            assert bounded["matches"] == ["00400002"]
            assert bounded["truncated"] is False
            assert "scan_truncated" not in bounded
            assert "incomplete" not in bounded

            # 2) end_address spanning both blocks finds all 3 matches cleanly
            full_span = search("p", "de ad", start_address="0x00400000", end_address="0x00401007")
            assert full_span["matches"] == ["00400002", "0040000c", "00401004"]
            assert full_span["truncated"] is False

            # 3) start_address > end_address raises SAF-48 ToolInputError
            with pytest.raises(ToolInputError, match="start_address") as exc_order:
                search("p", "de ad", start_address="0x00401000", end_address="0x00400000")
            assert "0x00401000" not in str(exc_order.value)

            # 4) scan_limit halting before end_address explicitly sets scan_truncated + incomplete + resume_start_address
            monkeypatch.setattr(operations, "_MEMORY_SEARCH_SCAN_LIMIT", 6)
            part1 = search("p", "de ad", start_address="0x00400000", end_address="0x0040000f")
            assert part1["matches"] == ["00400002"]
            assert part1["truncated"] is True
            assert part1["truncated_reason"] == "scan_limit"
            assert part1["scan_truncated"] is True
            assert part1["incomplete"] is True
            assert part1["resume_start_address"] == part1["next_address"]
            assert part1["resume_start_address"] is not None

            # Resume from resume_start_address -> eventually reaches end_address cleanly
            found_all = list(part1["matches"])
            cur_start = part1["resume_start_address"]
            for _ in range(5):
                nxt_page = search("p", "de ad", start_address=cur_start, end_address="0x0040000f")
                found_all.extend(nxt_page["matches"])
                if not nxt_page.get("scan_truncated"):
                    assert nxt_page["truncated"] is False
                    assert "incomplete" not in nxt_page
                    break
                cur_start = nxt_page["resume_start_address"]
            assert found_all == ["00400002", "0040000c"]
            monkeypatch.undo()
    finally:
        mirror.close()
