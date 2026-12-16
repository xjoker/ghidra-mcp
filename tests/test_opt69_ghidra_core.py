"""Opt-69 regression tests for Ghidra Core & Static Analysis P0/P1 audit findings:

1. P0-5: SeedCatalog PIE ET_DYN 0x0 vs Ghidra image_base (0x100000) rebasing + no bogus
   seed_readonly_blocked or impossible edit(function_create) hints on unmapped / non-exec blocks.
2. P1: disassemble_range lazy serialization & sequential listing iteration (avoid JPype
   amplification before filtering) + deadline/cancellation checks.
3. P1: objc_classes deadline-monitored Objc2TypeMetadata init, non-poisoned partial scan
   progress caching, and no next_offset=0 stall.
4. P1: _address.parse_address symbol/external/PLT-thunk resolution, const_prop_search
   early validation + per-program index caching, and memory_search bytes/bytearray support.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import const_prop, elf, seed_catalog
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.tools import analysis, binary, inspection, navigation, operations
from ghidra_mcp.tools._address import ToolInputError, parse_address


# ---------------------------------------------------------------------------
# Shared test doubles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Addr:
    offset: int
    external: bool = False

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self.offset + int(delta), external=self.external)

    def subtract(self, other: _Addr) -> int:
        return self.offset - other.offset

    def compareTo(self, other: _Addr) -> int:
        return (self.offset > other.offset) - (self.offset < other.offset)

    def isMemoryAddress(self) -> bool:
        return not self.external

    def isExternalAddress(self) -> bool:
        return self.external

    def __str__(self) -> str:
        return f"EXTERNAL:{self.offset:08x}" if self.external else f"{self.offset:08x}"


@dataclass
class _MemBlock:
    name: str
    start: int
    end: int
    read: bool = True
    write: bool = False
    execute: bool = True
    initialized: bool = True
    contains_calls: int = 0

    def getName(self) -> str:
        return self.name

    def getStart(self) -> _Addr:
        return _Addr(self.start)

    def getEnd(self) -> _Addr:
        return _Addr(self.end)

    def getSize(self) -> int:
        return self.end - self.start + 1

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute

    def isInitialized(self) -> bool:
        return self.initialized

    def contains(self, addr: _Addr) -> bool:
        self.contains_calls += 1
        return self.start <= addr.offset <= self.end


class _Memory:
    def __init__(self, blocks: list[_MemBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_MemBlock]:
        return list(self._blocks)

    def getBlock(self, addr: _Addr) -> _MemBlock | None:
        off = addr.offset if isinstance(addr, _Addr) else int(str(addr), 16)
        for blk in self._blocks:
            if blk.start <= off <= blk.end:
                return blk
        return None


def _write_ghidra_version(install_dir: Path) -> None:
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")


def _build_pie_et_dyn_elf64(funcs: list[tuple[str, int, int]]) -> bytes:
    """Build a minimal 64-bit little-endian ET_DYN PIE ELF with PT_LOAD at vaddr=0x0 and .symtab."""
    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64

    strtab = bytearray(b"\x00")
    shstrtab = bytearray(b"\x00")

    def _add_str(buf: bytearray, s: str) -> int:
        off = len(buf)
        buf.extend(s.encode("utf-8") + b"\x00")
        return off

    sh_strtab_name = _add_str(shstrtab, ".strtab")
    sh_symtab_name = _add_str(shstrtab, ".symtab")
    sh_shstrtab_name = _add_str(shstrtab, ".shstrtab")
    sh_text_name = _add_str(shstrtab, ".text")

    sym_entries = [b"\x00" * 24]  # STN_UNDEF
    for fname, fval, fsize in funcs:
        name_off = _add_str(strtab, fname) if fname else 0
        # st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
        st_info = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
        sym_entries.append(struct.pack("<IBBHQQ", name_off, st_info, 0, 1, fval, fsize))
    symtab_bytes = b"".join(sym_entries)

    phoff = ehdr_size
    text_off = phoff + phdr_size
    text_bytes = b"\x1f\x20\x03\xd5" * 16
    strtab_off = text_off + len(text_bytes)
    symtab_off = strtab_off + len(strtab)
    shstrtab_off = symtab_off + len(symtab_bytes)
    shoff = shstrtab_off + len(shstrtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        elf.ET_DYN,
        0xB7,  # EM_AARCH64
        1,
        0,
        phoff,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        1,
        shdr_size,
        5,
        4,  # .shstrtab index
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        elf.PT_LOAD,
        elf.PF_X | 4,  # PF_R | PF_X
        0,
        0,  # p_vaddr = 0x0 (PIE ET_DYN)
        0,
        shoff,
        0x300000,
        0x1000,
    )
    shdrs = b"".join(
        [
            b"\x00" * shdr_size,  # 0: NULL
            struct.pack("<IIQQQQIIQQ", sh_text_name, 1, 0x6, 0x1000, text_off, len(text_bytes), 0, 0, 4, 0),
            struct.pack("<IIQQQQIIQQ", sh_strtab_name, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIQQQQIIQQ", sh_symtab_name, elf.SHT_SYMTAB, 0, 0, symtab_off, len(symtab_bytes), 2, 1, 8, 24),
            struct.pack("<IIQQQQIIQQ", sh_shstrtab_name, 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
        ]
    )
    return ehdr + phdr + text_bytes + bytes(strtab) + symtab_bytes + bytes(shstrtab) + shdrs


# ---------------------------------------------------------------------------
# 1. P0-5: SeedCatalog PIE ET_DYN rebasing + bogus seed_readonly_blocked
# ---------------------------------------------------------------------------


def test_p0_5_pie_elf_seed_catalog_rebased_to_ghidra_image_base(tmp_path: Path) -> None:
    elf_bytes = _build_pie_et_dyn_elf64([("target_entry", 0x4F51C, 0x80), ("", 0x1876B0, 0x40)])
    binary_path = tmp_path / "libpie.so"
    binary_path.write_bytes(elf_bytes)

    def _read(off: int, length: int) -> bytes:
        return elf_bytes[off : off + length]

    # Raw extraction preserves 0x0 base; optional image_base rebases cleanly
    raw_seeds = elf.extract_elf_seeds(_read, len(elf_bytes))
    assert raw_seeds is not None
    assert raw_seeds.image_base == 0
    assert [f[0] for f in raw_seeds.functions] == [0x4F51C, 0x1876B0]

    rebased_direct = elf.extract_elf_seeds(_read, len(elf_bytes), image_base=0x100000)
    assert rebased_direct is not None
    assert rebased_direct.image_base == 0x100000
    assert [(f[0], f[1], f[2]) for f in rebased_direct.functions] == [
        (0x14F51C, 0x14F59C, "target_entry"),
        (0x2876B0, 0x2876F0, "FUN_2876b0"),
    ]

    # Workspace integration: Ghidra loads PIE ET_DYN at 0x100000 -> SeedCatalog rebased automatically
    install_dir = tmp_path / "ghidra"
    _write_ghidra_version(install_dir)
    project_dir = tmp_path / "projects"

    blocks = [
        _MemBlock(".rela.dyn", 0x100000, 0x13FFFF, read=True, write=False, execute=False),
        _MemBlock(".text", 0x140000, 0x2FFFFF, read=True, write=False, execute=True),
    ]

    class _PieProgram:
        def getImageBase(self) -> _Addr:
            return _Addr(0x100000)

        def getMemory(self) -> _Memory:
            return _Memory(blocks)

        def getOptions(self, _name: str) -> Any:
            return SimpleNamespace(getString=lambda _k, d: d)

        def save(self, _comment: str, _monitor: object) -> None:
            pass

    class _PieAPI:
        def __init__(self, prog: _PieProgram) -> None:
            self._prog = prog

        def getCurrentProgram(self) -> _PieProgram:
            return self._prog

        def toAddr(self, v: Any) -> _Addr:
            return _Addr(v if isinstance(v, int) else int(str(v).replace("0x", ""), 16))

    class _PiePyGhidra:
        def __init__(self, prog: _PieProgram) -> None:
            self._prog = prog

        def start(self, *, install_dir: Path) -> object:
            return install_dir

        def task_monitor(self, *_a: object) -> object:
            return SimpleNamespace(isCancelled=lambda: False)

        @contextmanager
        def _program_context_factory(self, _binary: Path, **_opts: object):
            yield _PieAPI(self._prog)

    prog = _PieProgram()
    ws = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=_PiePyGhidra(prog)),
        project_location=project_dir,
        input_root=tmp_path,
    )
    try:
        pid = ws.open_program(binary_path, analyze=False).program_id
        cat = ws.load_seed_catalog(pid)
        assert cat is not None
        assert cat.image_base == 0x100000
        # Un-rebased raw offset 0x4f51c MUST NOT match; rebased 0x14f51c MUST match
        assert cat.lookup_enclosing(0x4F51C) is None
        hit1 = cat.lookup_enclosing(0x14F520)
        assert hit1 is not None and hit1.entry == 0x14F51C and hit1.name == "target_entry"
        hit2 = cat.lookup_enclosing(0x2876B0)
        assert hit2 is not None and hit2.entry == 0x2876B0 and hit2.name == "FUN_2876b0"

        # Persisted .mcp_seeds.json on disk is already rebased
        seed_path = ws.seed_catalog_path(pid)
        assert seed_path is not None and seed_path.is_file()
        persisted = seed_catalog.load_seed_catalog(seed_path)
        assert persisted is not None and persisted.image_base == 0x100000

        # Even if a legacy un-rebased (image_base=0) .mcp_seeds.json sits on disk,
        # load_seed_catalog rebases it cleanly without double-rebasing.
        stale_cat = seed_catalog.extract_seed_catalog(binary_path)
        assert stale_cat is not None and stale_cat.image_base == 0
        seed_catalog.save_seed_catalog(stale_cat, seed_path)
        ws._seed_catalogs.pop(pid, None)
        reloaded = ws.load_seed_catalog(pid)
        assert reloaded is not None and reloaded.image_base == 0x100000
        assert reloaded.lookup_enclosing(0x14F51C) is not None
        # Second call does not double-rebase
        reloaded2 = ws.load_seed_catalog(pid)
        assert reloaded2 is not None and reloaded2.image_base == 0x100000
        assert reloaded2.lookup_enclosing(0x14F51C) is not None
    finally:
        ws.close_all()


def test_p0_5_decompile_never_claims_seed_readonly_blocked_on_unmapped_or_non_exec() -> None:
    blocks = [
        _MemBlock(".rela.dyn", 0x100000, 0x19FFFF, read=True, write=False, execute=False),
        _MemBlock(".text", 0x1A0000, 0x2FFFFF, read=True, write=False, execute=True),
    ]
    mem = _Memory(blocks)

    class _Listing:
        def getInstructionAt(self, _addr: Any) -> None:
            return None

        def getDefinedDataContaining(self, _addr: Any) -> None:
            return None

    class _Prog:
        def getImageBase(self) -> _Addr:
            return _Addr(0x100000)

        def getMemory(self) -> _Memory:
            return mem

        def getListing(self) -> _Listing:
            return _Listing()

        def getFunctionManager(self) -> Any:
            return SimpleNamespace(getFunctionContaining=lambda _a: None, getFunctionAt=lambda _a: None)

    prog = _Prog()

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return prog

        def toAddr(self, v: Any) -> _Addr:
            s = str(v).strip().lower()
            if s.startswith("0x"):
                s = s[2:]
            return _Addr(int(s, 16))

        def getFunctionContaining(self, _a: Any) -> None:
            return None

    # Deliberately supply a catalog containing unmapped 0x4f51c AND non-exec .rela.dyn 0x1876b0
    # to prove analysis.py defends against BOTH even without catalog rebasing.
    bad_catalog = seed_catalog.SeedCatalog(
        format="elf",
        arch="aarch64",
        image_base=0,
        functions=(
            seed_catalog.SeedFunction(0x4F51C, 0x4F59C, "bogus_unmapped", "elf_symtab"),
            seed_catalog.SeedFunction(0x1876B0, 0x1876F0, "bogus_rela", "elf_symtab"),
        ),
        data_in_code=(),
        file_size=1024,
        file_mtime_ns=1,
    )

    materialize_calls: list[int] = []

    class _WS:
        def __init__(self) -> None:
            self._api = _API()
            self._materialized_seed_entries: dict[str, set[int]] = {}

        def get(self, _pid: str) -> _API:
            return self._api

        def load_seed_catalog(self, _pid: str) -> seed_catalog.SeedCatalog:
            return bad_catalog

        def needs_seed_materialization(self, _pid: str, _addr: str | None = None) -> bool:
            return False  # simulates analysis_profile == "full"

        def materialize_seed_function(self, _pid: str, addr_int: int) -> None:
            materialize_calls.append(addr_int)
            return None

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, _WS())  # type: ignore[arg-type]
    decompile = {t.name: t.handler for t in reg.all_tools()}["decompile_function"]

    # 1) Unmapped address 0x4f51c: MUST NOT claim 只读并发锁 or suggest function_create
    with pytest.raises(ToolInputError) as exc_unmapped:
        decompile("p1", "0x4f51c", resolve_objc=False)
    msg_u = str(exc_unmapped.value)
    assert "unmapped" in msg_u
    assert "只读并发锁" not in msg_u
    assert "function_create" not in msg_u

    # 2) Non-exec .rela.dyn 0x1876b0: MUST NOT claim 只读并发锁 or suggest function_create,
    #    and suggests rebased 0x2876b0 (which lands in .text!)
    with pytest.raises(ToolInputError) as exc_rela:
        decompile("p1", "0x1876b0", resolve_objc=False)
    msg_r = str(exc_rela.value)
    assert ".rela.dyn" in msg_r
    assert "非可执行段" in msg_r
    assert "0x2876b0" in msg_r
    assert "只读并发锁" not in msg_r
    assert "function_create" not in msg_r

    # 3) force=True on unmapped / non-exec must NOT recommend function_create in next_step_hint
    forced = decompile("p1", "0x1876b0", force=True, resolve_objc=False)
    assert "function_create" not in str(forced.get("next_step_hint", ""))
    assert materialize_calls == []


def test_p0_5_needs_seed_materialization_rejects_unmapped_and_non_exec(tmp_path: Path) -> None:
    install_dir = tmp_path / "ghidra"
    _write_ghidra_version(install_dir)
    binary_path = tmp_path / "dummy.bin"
    binary_path.write_bytes(b"dummy")

    blocks = [
        _MemBlock(".rela.dyn", 0x100000, 0x13FFFF, read=True, write=False, execute=False),
        _MemBlock(".text", 0x140000, 0x1FFFFF, read=True, write=False, execute=True),
    ]
    mem = _Memory(blocks)

    class _Prog:
        def getImageBase(self) -> _Addr:
            return _Addr(0x100000)

        def getMemory(self) -> _Memory:
            return mem

        def getListing(self) -> Any:
            return SimpleNamespace(getDefinedDataContaining=lambda _a: None)

        def getFunctionManager(self) -> Any:
            return SimpleNamespace(getFunctionContaining=lambda _a: None, getFunctionAt=lambda _a: None)

        def getOptions(self, _n: str) -> Any:
            return SimpleNamespace(getString=lambda _k, d: "turbo")

        def save(self, _c: str, _m: object) -> None:
            pass

    prog = _Prog()

    class _API:
        def getCurrentProgram(self) -> _Prog:
            return prog

        def toAddr(self, v: Any) -> _Addr:
            return _Addr(v if isinstance(v, int) else int(str(v).replace("0x", ""), 16))

    class _FakePG:
        def start(self, *, install_dir: Path) -> object:
            return install_dir

        def task_monitor(self, *_a: object) -> object:
            return SimpleNamespace(isCancelled=lambda: False)

        @contextmanager
        def _program_context_factory(self, _b: Path, **_o: object):
            yield _API()

    ws = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=_FakePG()),
        project_location=tmp_path / "proj",
        input_root=tmp_path,
    )
    try:
        pid = ws.open_program(binary_path, analyze=False).program_id
        ws._seed_catalogs[pid] = seed_catalog.SeedCatalog(
            format="elf",
            arch="aarch64",
            image_base=0x100000,
            functions=(
                seed_catalog.SeedFunction(0x4F51C, 0x4F59C, "unmapped_fn", "elf_symtab"),
                seed_catalog.SeedFunction(0x120000, 0x120040, "rela_fn", "elf_symtab"),
                seed_catalog.SeedFunction(0x150000, 0x150040, "text_fn", "elf_symtab"),
            ),
            data_in_code=(),
            file_size=5,
            file_mtime_ns=1,
        )
        assert ws.needs_seed_materialization(pid, "0x4f51c") is False
        assert ws.needs_seed_materialization(pid, "0x120010") is False
        assert ws.needs_seed_materialization(pid, "0x150010") is True
        assert ws.materialize_seed_function(pid, 0x120010) is None
    finally:
        ws.close_all()


# ---------------------------------------------------------------------------
# 2. P1: disassemble_range JPype amplification + deadline/cancellation
# ---------------------------------------------------------------------------


def test_p1_disassemble_range_avoids_jpype_amplification_before_filtering() -> None:
    counters = {
        "getBytes": 0,
        "getFlowType": 0,
        "getMnemonicString": 0,
        "str": 0,
        "getInstructionAt": 0,
    }

    class _CountingInsn:
        def __init__(self, off: int, text: str) -> None:
            self._addr = _Addr(off)
            self._text = text

        def getAddress(self) -> _Addr:
            return self._addr

        def getLength(self) -> int:
            return 4

        def getBytes(self) -> bytes:
            counters["getBytes"] += 1
            return b"\x1f\x20\x03\xd5"

        def getFlowType(self) -> str:
            counters["getFlowType"] += 1
            return "FALL_THROUGH"

        def getMnemonicString(self) -> str:
            counters["getMnemonicString"] += 1
            return self._text.split()[0]

        def __str__(self) -> str:
            counters["str"] += 1
            return self._text

    base = 0x100000
    total_insns = 1024
    insns = [
        _CountingInsn(
            base + i * 4,
            "aese v0.16b, v1.16b" if i in (100, 700) else ("bl 0x102000" if i in (200, 800) else "add x0, x0, #1"),
        )
        for i in range(total_insns)
    ]
    block = _MemBlock(".text", base, base + total_insns * 4 - 1)

    class _Listing:
        def getInstructions(self, start_addr: _Addr, _fwd: bool) -> Any:
            start_idx = max(0, (start_addr.offset - base) // 4)
            return iter(insns[start_idx:])

        def getInstructionAt(self, _addr: _Addr) -> None:
            counters["getInstructionAt"] += 1
            return None

    prog = SimpleNamespace(getListing=lambda: _Listing(), getMemory=lambda: _Memory([block]))
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda v: _Addr(int(str(v).replace("0x", ""), 16)),
    )
    ws = SimpleNamespace(get=lambda _pid: api)

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, ws)  # type: ignore[arg-type]
    dis = {t.name: t.handler for t in reg.all_tools()}["disassemble_range"]

    # 1) filter_pattern scan over 1024 insns with 2 matches and context_lines=1 (6 kept rows):
    #    must NOT call getBytes / getFlowType / getMnemonicString / block.contains for non-matches!
    res_f = dis("p1", "0x100000", length=total_insns * 4, filter_pattern="aese", context_lines=1)
    assert res_f["complete"] is True
    assert res_f["total_instructions_scanned"] == total_insns
    assert res_f["matched_count"] == 2
    assert res_f["count"] == 6
    assert block.contains_calls == 0
    assert counters["getInstructionAt"] == 0
    assert counters["getBytes"] == 6
    assert counters["getFlowType"] == 6
    assert counters["getMnemonicString"] == 6

    # 2) extract scan over 1024 insns with 2 matches and window=1 (6 kept rows):
    #    must NOT call __str__ / getBytes / getFlowType for the 1018 non-kept instructions!
    for k in counters:
        counters[k] = 0
    res_e = dis("p1", "0x100000", length=total_insns * 4, extract={"mnemonics": ["bl"], "window": 1})
    assert res_e["complete"] is True
    assert res_e["match_count"] == 2
    assert res_e["count"] == 6
    assert counters["getBytes"] == 6
    assert counters["getFlowType"] == 6
    assert counters["str"] == 6


def test_p1_disassemble_range_honors_timeout_and_sandbox_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = 0x100000
    total_insns = 512
    block = _MemBlock(".text", base, base + total_insns * 4 - 1)

    class _SimpleInsn:
        def __init__(self, off: int) -> None:
            self._addr = _Addr(off)

        def getAddress(self) -> _Addr:
            return self._addr

        def getLength(self) -> int:
            return 4

        def getBytes(self) -> bytes:
            return b"\x1f\x20\x03\xd5"

        def getFlowType(self) -> str:
            return "FALL_THROUGH"

        def getMnemonicString(self) -> str:
            return "nop"

        def __str__(self) -> str:
            return "nop"

    insns = [_SimpleInsn(base + i * 4) for i in range(total_insns)]
    listing = SimpleNamespace(
        getInstructions=lambda start_addr, _fwd: iter(insns[max(0, (start_addr.offset - base) // 4) :]),
        getInstructionAt=lambda _a: None,
    )
    prog = SimpleNamespace(getListing=lambda: listing, getMemory=lambda: _Memory([block]))
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda v: _Addr(int(str(v).replace("0x", ""), 16)),
    )
    ws = SimpleNamespace(get=lambda _pid: api)
    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, ws)  # type: ignore[arg-type]
    dis = {t.name: t.handler for t in reg.all_tools()}["disassemble_range"]

    # 1) Explicit timeout_seconds stops mid-scan on 64-insn stride
    ticks = iter([100.0, 100.5, 105.0, 106.0])
    monkeypatch.setattr(navigation, "monotonic", lambda: next(ticks, 110.0))
    res_to = dis("p1", "0x100000", length=total_insns * 4, filter_pattern="nop", timeout_seconds=2.0)
    assert res_to["timed_out"] is True
    assert res_to["stop_reason"] == "timeout"
    assert res_to["complete"] is False
    assert res_to["truncated"] is True
    assert 64 <= res_to["total_instructions_scanned"] < total_insns
    assert res_to["next_address"] is not None

    # 2) Active sandbox cancel event stops mid-scan cleanly
    monkeypatch.setattr(navigation, "monotonic", lambda: 100.0)
    calls = {"n": 0}

    def _fake_budget() -> tuple[float | None, bool]:
        calls["n"] += 1
        return None, calls["n"] >= 3

    monkeypatch.setattr(navigation, "_sandbox_budget_state", _fake_budget)
    res_cancel = dis("p1", "0x100000", length=total_insns * 4, filter_pattern="nop")
    assert res_cancel["timed_out"] is True
    assert res_cancel["stop_reason"] == "cancelled"
    assert res_cancel["complete"] is False
    assert res_cancel["truncated"] is True
    assert res_cancel["total_instructions_scanned"] < total_insns


# ---------------------------------------------------------------------------
# 3. P1: objc_classes deadline monitor + resumable partial progress cache
# ---------------------------------------------------------------------------


def test_p1_objc_classes_monitors_metadata_init_and_never_caches_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_timeouts: list[int | None] = []
    cached_store: dict[str, Any] = {}

    class _FakeCancelledException(Exception):
        pass

    _FakeCancelledException.__name__ = "CancelledException"

    class _FakeMonitor:
        def __init__(self, cancelled: bool = False) -> None:
            self._cancelled = cancelled

        def isCancelled(self) -> bool:
            return self._cancelled

    class _FakeRuntime:
        class pyghidra:
            @staticmethod
            def task_monitor(timeout: int | None = None) -> _FakeMonitor:
                seen_timeouts.append(timeout)
                return _FakeMonitor(cancelled=True)

    prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")

    class _WS:
        runtime = _FakeRuntime()

        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: prog)

        def cached_objc_metadata(self, p: Any, loader: Any) -> Any:
            val = loader(p)
            cached_store["meta"] = val
            return val

    # Stub the Java imports used inside _load_objc_metadata
    class _FakeObjc2:
        def __init__(self, _target: Any, _monitor: Any, _log: Any) -> None:
            raise _FakeCancelledException("timeout")

    fake_objc2_mod = SimpleNamespace(Objc2TypeMetadata=_FakeObjc2)
    fake_imp_mod = SimpleNamespace(MessageLog=lambda: object())
    monkeypatch.setitem(sys.modules, "ghidra", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format.objc", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format.objc.objc2", fake_objc2_mod)
    monkeypatch.setitem(sys.modules, "ghidra.app.util.importer", fake_imp_mod)

    reg = ToolRegistry()
    binary.register_binary_tools(reg, _WS())  # type: ignore[arg-type]
    objc_tool = {t.name: t.handler for t in reg.all_tools()}["objc_classes"]

    res = objc_tool("p1", contains="Auth", include_methods=False, timeout_seconds=12.0)
    assert isinstance(res, dict)
    assert res["timed_out"] is True
    assert res["metadata_init_timed_out"] is True
    assert res["count"] == 0
    assert res["next_offset"] is None
    # Opt70 P0-3: background single-flight uses generous build timeout instead of cancelling at 12s
    assert seen_timeouts == [binary._OBJC_BACKGROUND_BUILD_TIMEOUT_SECONDS]
    # Cancelled metadata MUST NOT be stored in cache
    assert cached_store == {}


def test_p1_objc_classes_caches_partial_progress_and_resumes_without_zero_stall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name_reads: list[str] = []

    class _Entry:
        def __init__(self, cls_name: str) -> None:
            self._name = cls_name

        def getData(self) -> Any:
            name_reads.append(self._name)
            return SimpleNamespace(
                getName=lambda: self._name,
                getBaseProtocols=lambda: None,
                getBaseMethods=lambda: None,
            )

        def getISA(self) -> None:
            return None

        def getSuperClass(self) -> None:
            return None

    entries = [_Entry(f"Noise_{i}") for i in range(5)] + [_Entry("TargetMatchClass")]

    class _Meta:
        def getClasses(self) -> list[_Entry]:
            return entries

        def close(self) -> None:
            return None

    monkeypatch.setattr(binary, "_load_objc_metadata", lambda _ws, _prog, **_kw: _Meta())
    monkeypatch.setattr(binary, "_build_chained_fixup_context", lambda *_a, **_k: None)

    artifact_store: dict[tuple[str, str], Any] = {}

    class _WS:
        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in artifact_store:
                artifact_store[(pid, key)] = loader()
            return artifact_store[(pid, key)]

        def get(self, _pid: str) -> Any:
            prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")
            return SimpleNamespace(getCurrentProgram=lambda: prog, toAddr=lambda o: _Addr(int(o)))

    # Call 1: times out after scanning entries 0..2 (3 entries, 0 matches for "targetmatch")
    clock = {"t": 0.0, "step": 9.0}

    def _tick() -> float:
        cur = clock["t"]
        clock["t"] += clock["step"]
        return cur

    monkeypatch.setattr(binary, "monotonic", _tick)
    reg = ToolRegistry()
    binary.register_binary_tools(reg, _WS())  # type: ignore[arg-type]
    objc_tool = {t.name: t.handler for t in reg.all_tools()}["objc_classes"]

    r1 = objc_tool("p1", contains="TargetMatch", include_methods=False, timeout_seconds=20.0)
    assert isinstance(r1, dict)
    assert r1["timed_out"] is True
    assert r1["count"] == 0
    # Must NOT stall at next_offset=0; exposes resume_cursor > 0 and next_offset=None
    assert r1["next_offset"] is None
    assert r1["resume_cursor"] == 3
    assert r1["scanned_entries"] == 3
    # Hint must not redundantly recommend contains or include_methods=False when already passed
    assert "include_methods=False" not in str(r1["hint"])
    cache_entry = artifact_store[("p1", "objc_index:classes:0")]
    assert cache_entry["names"] is None
    assert cache_entry["scan_cursor"] == 3
    assert len(cache_entry["partial_names"]) == 3

    # Call 2: resumes from cursor 3 WITHOUT re-reading names 0..2, completes and finds match!
    name_reads.clear()
    clock["step"] = 0.01
    r2 = objc_tool("p1", contains="TargetMatch", include_methods=False, timeout_seconds=20.0)
    assert isinstance(r2, list)
    assert [c["name"] for c in r2] == ["TargetMatchClass"]
    # Entries 0..2 were NOT re-read for name extraction
    assert all(n not in {"Noise_0", "Noise_1", "Noise_2"} for n in name_reads)
    assert cache_entry["names"] is not None and len(cache_entry["names"]) == 6


# ---------------------------------------------------------------------------
# 4. P1: _address symbol resolution, const_prop_search cache, memory_search bytes
# ---------------------------------------------------------------------------


def test_p1_parse_address_resolves_symbols_externals_and_plt_thunks() -> None:
    @dataclass
    class _FakeFn:
        entry: _Addr
        external: bool = False
        thunks: tuple[_Addr, ...] = ()

        def getEntryPoint(self) -> _Addr:
            return self.entry

        def isExternal(self) -> bool:
            return self.external

        def getFunctionThunkAddresses(self, _recursive: bool = True) -> list[_Addr]:
            return list(self.thunks)

    @dataclass
    class _FakeSym:
        name: str
        addr: _Addr
        external: bool = False
        namespace: str = "Global"

        def getName(self) -> str:
            return self.name

        def getAddress(self) -> _Addr:
            return self.addr

        def isExternal(self) -> bool:
            return self.external

        def getParentNamespace(self) -> str:
            return self.namespace

    fn_map = {
        _Addr(0x101000): _FakeFn(_Addr(0x101000), external=False),
        _Addr(0x1, external=True): _FakeFn(_Addr(0x1, external=True), external=True, thunks=(_Addr(0x101200),)),
        _Addr(0x2, external=True): _FakeFn(_Addr(0x2, external=True), external=True, thunks=()),
        _Addr(0x101400): _FakeFn(_Addr(0x101400), external=False),
    }
    sym_index = {
        "decrypt_block": [_FakeSym("decrypt_block", _Addr(0x101000))],
        "getrandom": [_FakeSym("getrandom", _Addr(0x1, external=True), external=True, namespace="<EXTERNAL>")],
        "syscall": [_FakeSym("syscall", _Addr(0x2, external=True), external=True, namespace="<EXTERNAL>")],
        "_malloc": [_FakeSym("_malloc", _Addr(0x101400))],
        "helper": [
            _FakeSym("helper", _Addr(0x102000), namespace="OtherNS"),
            _FakeSym("helper", _Addr(0x103000), namespace="TargetNS"),
        ],
    }

    class _SymTable:
        def getGlobalSymbols(self, name: str) -> list[_FakeSym]:
            return [s for s in sym_index.get(name, []) if s.namespace == "Global"]

        def getSymbols(self, name: str) -> list[_FakeSym]:
            return list(sym_index.get(name, []))

    class _ExtMgr:
        def getExternalLocations(self, _lib: str | None, name: str) -> list[Any]:
            if name == "openat":
                return [
                    SimpleNamespace(
                        getLibraryName=lambda: "libc.so",
                        getFunction=lambda: _FakeFn(_Addr(0x3, external=True), external=True, thunks=(_Addr(0x101600),)),
                        getAddress=lambda: None,
                        getExternalSpaceAddress=lambda: _Addr(0x3, external=True),
                    )
                ]
            return []

    prog = SimpleNamespace(
        getSymbolTable=lambda: _SymTable(),
        getFunctionManager=lambda: SimpleNamespace(getFunctionAt=lambda a: fn_map.get(a)),
        getExternalManager=lambda: _ExtMgr(),
        getAddressFactory=lambda: None,
    )

    class _API:
        def getCurrentProgram(self) -> Any:
            return prog

        def toAddr(self, raw: Any) -> _Addr | None:
            if isinstance(raw, int):
                return _Addr(raw)
            txt = str(raw).strip().lower()
            if txt.startswith("0x"):
                txt = txt[2:]
            try:
                return _Addr(int(txt, 16))
            except ValueError:
                return None

    api = _API()

    # Local function symbol
    assert parse_address(api, "decrypt_block") == _Addr(0x101000)
    # External symbol with PLT thunk prefers in-memory PLT thunk address
    assert parse_address(api, "getrandom") == _Addr(0x101200)
    # External-only symbol falls back to EXTERNAL address cleanly
    assert parse_address(api, "syscall") == _Addr(0x2, external=True)
    # ExternalManager lookup (openat) resolves PLT thunk cleanly
    assert parse_address(api, "openat") == _Addr(0x101600)
    # Leading underscore Mach-O fallback
    assert parse_address(api, "malloc") == _Addr(0x101400)
    # Namespace-qualified disambiguation
    assert parse_address(api, "TargetNS::helper") == _Addr(0x103000)
    # Hex strings still parse identically
    assert parse_address(api, "0x101000") == _Addr(0x101000)
    # Unknown symbol raises ToolInputError
    with pytest.raises(ToolInputError, match="无法解析地址：no_such_symbol"):
        parse_address(api, "no_such_symbol")


def test_p1_const_prop_search_validates_early_and_caches_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Synthesize MOVZ w8, #0xbeef; MOVK w8, #0xdead, lsl #16; CMP w0, w8
    movz = 0x52800000 | (0xBEEF << 5) | 8
    movk = 0x72800000 | (1 << 21) | (0xDEAD << 5) | 8
    cmp_w = (1 << 30) | (1 << 29) | 0x0B000000 | (8 << 16) | (0 << 5) | 31
    code = struct.pack("<III", movz, movk, cmp_w)

    bin_path = tmp_path / "prog.mcp_mem.bin"
    meta_path = tmp_path / "prog.mcp_mem.meta.json"
    bin_path.write_bytes(code)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00100000", size=len(code), file_offset=0, space_name="ram"),),
        len(code),
    )

    scan_calls = {"count": 0}
    real_scan = const_prop.scan_arm64_computed_constants

    def _counting_scan(*a: Any, **k: Any) -> Any:
        scan_calls["count"] += 1
        return real_scan(*a, **k)

    monkeypatch.setattr(const_prop, "scan_arm64_computed_constants", _counting_scan)

    cache_store: dict[tuple[str, str], Any] = {}

    class _WS:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: SimpleNamespace())

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            if (pid, key) not in cache_store:
                cache_store[(pid, key)] = loader()
            return cache_store[(pid, key)]

    try:
        reg = ToolRegistry()
        inspection.register_inspection_tools(reg, _WS())  # type: ignore[arg-type]
        search_const = {t.name: t.handler for t in reg.all_tools()}["const_prop_search"]

        # 1) Invalid inputs fail BEFORE touching scanner (0 scan calls!)
        with pytest.raises(ToolInputError, match="无效常量值"):
            search_const("p1", value="not_a_number")
        with pytest.raises(ToolInputError, match="无效常量值"):
            search_const("p1", value=True)
        with pytest.raises(ToolInputError, match="candidate_names"):
            search_const("p1", candidate_names="single_string_not_list")  # type: ignore[arg-type]
        assert scan_calls["count"] == 0

        # 2) 4 repeated queries reuse the cached index (exactly 1 scan call total!)
        for val in (0xDEADBEEF, "0xdeadbeef", 0x12345678, 0xDEADBEEF):
            res = search_const("p1", value=val)
            if val in (0xDEADBEEF, "0xdeadbeef"):
                assert res["total"] == 1
            else:
                assert res["total"] == 0
        assert scan_calls["count"] == 1
    finally:
        mirror.close()


def test_p1_memory_search_accepts_bytes_bytearray_and_memoryview(tmp_path: Path) -> None:
    payload = b"\x00\x01\x1f\x20\x03\xd5\xaa\xbb\x1f\x20\x03\xd5"
    bin_path = tmp_path / "mem.bin"
    meta_path = tmp_path / "mem.meta.json"
    bin_path.write_bytes(payload)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text="00100000", size=len(payload), file_offset=0, space_name="ram"),),
        len(payload),
    )

    class _WS:
        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

    try:
        reg = ToolRegistry(max_default_tools=None)
        operations.register_operation_tools(reg, _WS(), None, lambda _pid: None)  # type: ignore[arg-type]
        mem_search = {t.name: t.handler for t in reg.all_tools()}["memory_search"]

        expected_addrs = ["00100002", "00100008"]
        for needle in (
            "1f2003d5",
            b"\x1f\x20\x03\xd5",
            bytearray(b"\x1f\x20\x03\xd5"),
            memoryview(b"\x1f\x20\x03\xd5"),
        ):
            res = mem_search("p1", needle)  # type: ignore[arg-type]
            assert res["matches"] == expected_addrs
            assert res["truncated"] is False

        with pytest.raises(ToolInputError):
            mem_search("p1", b"")  # type: ignore[arg-type]
        with pytest.raises(ToolInputError):
            mem_search("p1", 12345)  # type: ignore[arg-type]
    finally:
        mirror.close()
