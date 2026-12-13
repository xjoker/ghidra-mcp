"""Opt-64 core Ghidra root-cause fix tests (P0-1, P0-4c, P0-5, P0-6, P1-1, P1-3, P1-8)."""

from __future__ import annotations

import json
from pathlib import Path
import struct
from threading import RLock
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import runtime as runtime_mod
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.ollvm_strip import (
    BasicBlockNode,
    InstructionNode,
    _parse_indexed_mem_operand,
    _parse_shift,
    strip_ollvm_cfg,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.server import _IN_BUSY_BYPASS
from ghidra_mcp.tools import analysis, listing, navigation, writes
from ghidra_mcp.tools.navigation import ToolInputError


def _ins(addr: int, mnem: str, ops: str = "") -> InstructionNode:
    return InstructionNode(address=addr, mnemonic=mnem, operands=ops)


# ---------------------------------------------------------------------------
# 1. ollvm_strip.py (P0-1): hex shifts, unresolved shifts, post-arith fixups, evidence downgrade
# ---------------------------------------------------------------------------


def test_ollvm_strip_hex_shift_parsing_and_no_silent_zero_default() -> None:
    # Lowercase and uppercase hex shifts in indexed memory operands and shift operands
    assert _parse_indexed_mem_operand("[x20, w8, UXTW #0x3]") == ("r20", "r8", None, 3)
    assert _parse_indexed_mem_operand("[x20, w8, UXTW #0X3]") == ("r20", "r8", None, 3)
    assert _parse_indexed_mem_operand("[x20, w8, SXTW #0x2]") == ("r20", "r8", None, 2)
    assert _parse_indexed_mem_operand("[x20, x8, LSL #0x3]") == ("r20", "r8", None, 3)
    assert _parse_indexed_mem_operand("[x20, w8, UXTW]") == ("r20", "r8", None, 0)

    # Explicit unparseable / unsupported shifts MUST return None (never silently 0)
    assert _parse_indexed_mem_operand("[x20, w8, UXTW #bad]") == ("r20", "r8", None, None)
    assert _parse_indexed_mem_operand("[x20, w8, UXTW #9]") == ("r20", "r8", None, None)
    assert _parse_indexed_mem_operand("[x20, x8, LSL]") == ("r20", "r8", None, None)
    assert _parse_indexed_mem_operand("[x20, x8, LSR #2]") == ("r20", "r8", None, None)

    assert _parse_shift(["x8", "x20", "x9", "LSL #0x3"], 3) == 3
    assert _parse_shift(["x8", "x20", "x9", "LSL #0X3"], 3) == 3
    assert _parse_shift(["x8", "x20", "w9", "UXTW #0x3"], 3) == 3
    assert _parse_shift(["x8", "x20", "x9", "LSR #2"], 3) is None
    assert _parse_shift(["x8", "x20", "x9", "LSL #bad"], 3) is None

    # End-to-end jump table using UXTW #0x3: index=1 MUST read offset 8 (not 1!)
    table_base = 0x100080200
    dst0, dst1 = 0x100004100, 0x100004200
    mem = {
        table_base + 0: dst0.to_bytes(8, "little"),
        table_base + 8: dst1.to_bytes(8, "little"),
    }
    blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004028,
            instructions=(
                _ins(0x100004000, "ADRP", "x20, 0x100080000"),
                _ins(0x100004004, "ADD", "x20, x20, #0x200"),
                _ins(0x100004008, "MOV", "w9, #0x0"),
                _ins(0x10000400C, "MOV", "w10, #0x1"),
                _ins(0x100004010, "CMP", "w0, #0"),
                _ins(0x100004014, "CSEL", "w8, w9, w10, eq"),
                _ins(0x100004018, "LDR", "x8, [x20, w8, UXTW #0x3]"),
                _ins(0x10000401C, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=dst0, end_address=dst0 + 4, instructions=(_ins(dst0, "RET"),)),
        BasicBlockNode(address=dst1, end_address=dst1 + 4, instructions=(_ins(dst1, "RET"),)),
    ]
    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.resolved_targets == (dst0, dst1)
    assert site.offsets == (0, 8)
    assert site.unresolved_reason is None

    # Unparseable shift marks site unresolved instead of silently reading offset 0/1
    bad_blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004028,
            instructions=(
                _ins(0x100004000, "ADRP", "x20, 0x100080000"),
                _ins(0x100004004, "ADD", "x20, x20, #0x200"),
                _ins(0x100004008, "MOV", "w8, #0x1"),
                _ins(0x10000400C, "LDR", "x8, [x20, w8, LSR #0x3]"),
                _ins(0x100004010, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=dst0, end_address=dst0 + 4, instructions=(_ins(dst0, "RET"),)),
    ]
    bad_res = strip_ollvm_cfg(bad_blocks, memory=mem)
    assert bad_res.indirect_branches[0].resolved_targets == ()
    assert bad_res.indirect_branches[0].unresolved_reason == "unresolved_shift_expression"
    assert bad_res.recovered_edges[0].evidence == "unresolved"


def test_ollvm_strip_chained_fixup_post_arithmetic_and_evidence_downgrade() -> None:
    image_base = 0x100000000
    table_base = 0x100080200
    magic = 0x200
    # Pre-arithmetic decoded pointer is 0x100003f00 (OUTSIDE block range [0x100004000..0x100004300]),
    # post-arithmetic (dec + 0x200) is 0x100004100 (INSIDE valid target block!).
    raw_slot = ((1 << 51) | (0x100003F00 - image_base)).to_bytes(8, "little")
    dst_valid = 0x100004100
    blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004024,
            instructions=(
                _ins(0x100004000, "ADRP", "x20, 0x100080000"),
                _ins(0x100004004, "ADD", "x20, x20, #0x200"),
                _ins(0x100004008, "MOV", "x8, #0"),
                _ins(0x10000400C, "LDR", "x8, [x20, x8, LSL #0x3]"),
                _ins(0x100004010, "ADD", f"x8, x8, #{hex(magic)}"),
                _ins(0x100004014, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=dst_valid, end_address=dst_valid + 4, instructions=(_ins(dst_valid, "RET"),)),
    ]
    res = strip_ollvm_cfg(blocks, memory={table_base: raw_slot}, image_base=image_base)
    site = res.indirect_branches[0]
    assert site.chained_fixup_decoded is True
    assert site.resolved_targets == (dst_valid,)
    # Chained-fixup heuristic decoding MUST downgrade proved_complete -> inferred
    ibr_edges = [e for e in res.recovered_edges if e.src == 0x100004000]
    assert ibr_edges and all(e.evidence == "inferred" for e in ibr_edges)

    # Far-outside-neighborhood target (in broad valid_target_ranges) MUST also downgrade to inferred
    far_dst = 0x101000000
    far_blocks = [
        BasicBlockNode(
            address=0x100004000,
            end_address=0x100004020,
            instructions=(
                _ins(0x100004000, "ADRP", "x20, 0x100080000"),
                _ins(0x100004004, "ADD", "x20, x20, #0x200"),
                _ins(0x100004008, "MOV", "x8, #0"),
                _ins(0x10000400C, "LDR", "x8, [x20, x8]"),
                _ins(0x100004010, "BR", "x8"),
            ),
        ),
    ]
    far_res = strip_ollvm_cfg(
        far_blocks,
        memory={table_base: far_dst.to_bytes(8, "little")},
        valid_target_ranges=[(0x100000000, 0x102000000)],
    )
    assert far_res.indirect_branches[0].resolved_targets == (far_dst,)
    assert far_res.recovered_edges[0].evidence == "inferred"


# ---------------------------------------------------------------------------
# 2. runtime.py (P0-4c + P1-1): source_of restorable fallback & seed_catalog profiles
# ---------------------------------------------------------------------------


def test_runtime_source_of_restorable_manifest_zero_jvm_and_fast_seed_materialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")

    project_dir = tmp_path / "projects"
    project_dir.mkdir()
    pid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    (project_dir / "proj_evicted.gpr").write_text("gpr", encoding="utf-8")
    (project_dir / "proj_evicted.mcp_session.json").write_text(
        json.dumps({
            "program_id": pid,
            "project_name": "proj_evicted",
            "source": {"file_id": "f" * 32, "filename": "evicted.so"},
        }),
        encoding="utf-8",
    )

    class _NoJvmRuntime(GhidraRuntime):
        def ensure_started(self) -> object:
            raise AssertionError("source_of fallback must NOT start JVM")

    ws = ProgramWorkspace(_NoJvmRuntime(install_dir, pyghidra_module=SimpleNamespace()), project_location=project_dir)
    try:
        # Full ID and 8-char prefix resolve directly from disk manifest with zero JVM cost
        assert ws.source_of(pid) == {"file_id": "f" * 32, "filename": "evicted.so"}
        assert ws.source_of(pid[:8]) == {"file_id": "f" * 32, "filename": "evicted.so"}

        # needs_seed_materialization works on fast / fast+overrides / turbo / None (not only turbo/None)
        fake_seed = SimpleNamespace(entry=0x401000, end=0x401040, name="fn_fast")
        fake_cat = SimpleNamespace(lookup_enclosing=lambda addr: fake_seed if 0x401000 <= addr < 0x401040 else None)
        ws._programs[pid] = runtime_mod._ProgramRecord(
            path=None, context=None, api=None, project_key=(str(project_dir), "proj_evicted"), source={}
        )
        ws._seed_catalogs[pid] = fake_cat
        for prof in (None, "turbo", "fast", "fast+overrides"):
            ws._program_analysis_profiles[pid] = prof
            assert ws.needs_seed_materialization(pid, "0x401008") is True
        ws._program_analysis_profiles[pid] = "full"
        assert ws.needs_seed_materialization(pid, "0x401008") is False
    finally:
        ws._programs.clear()
        ws.close_all()


# ---------------------------------------------------------------------------
# 3. tools/writes.py (P0-6): idempotent function_create, deferred save, ToolInputError refusal
# ---------------------------------------------------------------------------


def test_writes_function_create_idempotent_deferred_save_and_structured_refusal() -> None:
    class _Addr:
        def __init__(self, off: int) -> None:
            self.off = off

        def getOffset(self) -> int:
            return self.off

        def __str__(self) -> str:
            return f"0x{self.off:x}"

    class _Fn:
        def __init__(self, off: int, name: str) -> None:
            self.off, self.name = off, name

        def getEntryPoint(self) -> _Addr:
            return _Addr(self.off)

        def getName(self) -> str:
            return self.name

        def getSignature(self) -> str:
            return f"void {self.name}(void)"

    class _Prog:
        def __init__(self) -> None:
            self.tx_count = 0
            self.defined_data: set[int] = {0x400900}

        def startTransaction(self, _d: str) -> int:
            self.tx_count += 1
            return self.tx_count

        def endTransaction(self, _tid: int, _commit: bool) -> None:
            pass

        def getListing(self) -> Any:
            return SimpleNamespace(
                getDefinedDataContaining=lambda a: (
                    SimpleNamespace(getDataType=lambda: "string") if a.getOffset() in self.defined_data else None
                ),
                getInstructionContaining=lambda _a: None,
            )

        def getMemory(self) -> Any:
            blk = SimpleNamespace(
                getName=lambda: ".text",
                isInitialized=lambda: True,
                isExecute=lambda: True,
                isRead=lambda: True,
                isWrite=lambda: False,
            )
            return SimpleNamespace(getBlock=lambda _a: blk)

        def getLanguage(self) -> Any:
            return SimpleNamespace(getInstructionAlignment=lambda: 4)

    class _Api:
        def __init__(self) -> None:
            self.prog = _Prog()
            self.funcs: dict[int, _Fn] = {0x400100: _Fn(0x400100, "already_here")}

        def getCurrentProgram(self) -> _Prog:
            return self.prog

        def toAddr(self, s: str) -> _Addr:
            return _Addr(int(s, 16))

        def getFunctionAt(self, a: _Addr) -> _Fn | None:
            return self.funcs.get(a.getOffset())

        def getFunctionContaining(self, a: _Addr) -> _Fn | None:
            return self.funcs.get(a.getOffset())

        def getInstructionAt(self, a: _Addr) -> Any:
            return None if a.getOffset() == 0x400900 else object()

        def createFunction(self, a: _Addr, name: str) -> _Fn | None:
            if a.getOffset() == 0x400900:
                return None
            fn = _Fn(a.getOffset(), name)
            self.funcs[a.getOffset()] = fn
            return fn

    class _WS:
        def __init__(self) -> None:
            self.api = _Api()
            self.saves: list[str] = []

        def get(self, _pid: str) -> _Api:
            return self.api

        def save(self, pid: str, **_kw: Any) -> None:
            self.saves.append(pid)

    ws = _WS()
    reg = ToolRegistry(max_default_tools=None)
    writes.register_write_tools(reg, ws)  # type: ignore[arg-type]
    fn_create = reg.get("function_create").handler  # type: ignore[union-attr]

    # 1) Default single function_create is idempotent when no conflicting name is given
    res_same = fn_create("p1", "0x400100")
    assert res_same == {"name": "already_here", "entry_point": "0x400100", "already_existed": True}
    assert fn_create("p1", "0x400100", "already_here")["already_existed"] is True
    assert ws.api.prog.tx_count == 0
    assert ws.saves == []

    # 2) Conflicting name or explicit if_exists="error" still raises ToolInputError
    with pytest.raises(ToolInputError, match="冲突"):
        fn_create("p1", "0x400100", "other_name")
    with pytest.raises(ToolInputError, match="地址已有函数"):
        fn_create("p1", "0x400100", if_exists="error")

    # 3) Batch with if_exists="return" succeeds idempotently
    batch = fn_create("p1", addresses=["0x400100", "0x400200"], if_exists="return")
    assert batch["ok"] is True
    assert batch["created_count"] == 1
    assert batch["already_existed_count"] == 1
    assert batch["failed_count"] == 0
    assert batch["results"][0]["already_existed"] is True
    ws.saves.clear()

    # 4) defer_save=True coalesces multiple calls into a single save
    r1 = fn_create("p1", "0x400300", "f300", defer_save=True)
    r2 = fn_create("p1", "0x400310", "f310", defer_save=True)
    assert r1["save_deferred"] is True and r2["save_deferred"] is True
    assert ws.saves == []
    assert writes.flush_deferred_saves(ws, "p1") == 1
    assert ws.saves == ["p1"]

    # 5) Ghidra refusal raises structured ToolInputError (not bare RuntimeError) with SAF-48 safe diagnosis
    with pytest.raises(ToolInputError, match="未能在目标地址创建函数"):
        fn_create("p1", "0x400900", "bad_data_fn")


# ---------------------------------------------------------------------------
# 4. tools/analysis.py (P1-1 + P1-8): default readonly synthesis & degraded slice hints
# ---------------------------------------------------------------------------


def test_analysis_default_auto_synthesize_and_degraded_slice_hints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Addr:
        def __init__(self, off: int) -> None:
            self.off = off

        def getOffset(self) -> int:
            return self.off

        def add(self, d: int) -> _Addr:
            return _Addr(self.off + int(d))

        def getNewAddress(self, off: int) -> _Addr:
            return _Addr(int(off))

        def __str__(self) -> str:
            return f"0x{self.off:x}"

    class _Insn:
        def __init__(self, off: int, text: str) -> None:
            self.off, self.text = off, text

        def getAddress(self) -> _Addr:
            return _Addr(self.off)

        def getMinAddress(self) -> _Addr:
            return _Addr(self.off)

        def getLength(self) -> int:
            return 4

        def getMnemonicString(self) -> str:
            return self.text.split(None, 1)[0]

        def __str__(self) -> str:
            return self.text

    pseudo_insns = {
        0x104000: _Insn(0x104000, "stp x29, x30, [sp, #-0x10]!"),
        0x104004: _Insn(0x104004, "mov w0, #0x2a"),
        0x104008: _Insn(0x104008, "ldp x29, x30, [sp], #0x10"),
        0x10400C: _Insn(0x10400C, "ret"),
    }
    blk = SimpleNamespace(
        getName=lambda: ".text",
        getStart=lambda: _Addr(0x100000),
        getEnd=lambda: _Addr(0x10FFFF),
        isRead=lambda: True,
        isWrite=lambda: False,
        isExecute=lambda: True,
        isInitialized=lambda: True,
    )
    fn_insns = [
        _Insn(0x108000, "stp x29, x30, [sp, #-0x10]!"),
        _Insn(0x108004, "bl 0x109000"),
        _Insn(0x108008, "cbz w0, 0x108014"),
        _Insn(0x10800C, "add w0, w0, #1"),
        _Insn(0x108010, "b 0x108018"),
        _Insn(0x108014, "mov w0, #0"),
        _Insn(0x108018, "ret"),
    ]
    real_fn = SimpleNamespace(
        getName=lambda: "slow_fn",
        getEntryPoint=lambda: _Addr(0x108000),
        getBody=lambda: SimpleNamespace(
            getMinAddress=lambda: _Addr(0x108000),
            getMaxAddress=lambda: _Addr(0x10801B),
            getNumAddresses=lambda: 28,
        ),
    )

    class _Listing:
        def getInstructionAt(self, a: _Addr) -> Any:
            return next((i for i in fn_insns if i.off == a.off), None)

        def getInstructions(self, where: Any, _fwd: bool) -> Any:
            return iter(fn_insns)

        def getDefinedDataAt(self, _a: _Addr) -> None:
            return None

    class _Prog:
        def getMemory(self) -> Any:
            return SimpleNamespace(getBlock=lambda _a: blk)

        def getListing(self) -> _Listing:
            return _Listing()

        def getFunctionManager(self) -> Any:
            return SimpleNamespace(
                getFunctionContaining=lambda a: real_fn if 0x108000 <= a.off <= 0x10801B else None,
                getFunctionAt=lambda a: real_fn if a.off == 0x108000 else None,
                getFunctions=lambda _s, _f: iter([]),
            )

        def getLanguage(self) -> Any:
            return SimpleNamespace(getProcessor=lambda: "AARCH64")

        def startTransaction(self, _d: str) -> int:
            raise AssertionError("read-only decompile must not start transaction")

    prog = _Prog()
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda s: _Addr(int(str(s), 16)),
        getFunctionContaining=lambda a: real_fn if 0x108000 <= a.off <= 0x10801B else None,
        getFunctionAt=lambda a: real_fn if a.off == 0x108000 else None,
    )
    ws = SimpleNamespace(get=lambda _pid: api, resolve_objc_messages=lambda *_a, **_k: False)

    class _Pseudo:
        def __init__(self, _p: Any = None) -> None:
            pass

        def disassemble(self, a: _Addr) -> Any:
            return pseudo_insns.get(a.off)

    class _TimeoutDecomp:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _f: Any, _t: int, _m: Any) -> Any:
            return SimpleNamespace(decompileCompleted=lambda: False, isTimedOut=lambda: True)

        def getLastMessage(self) -> str:
            return "Decompile timed out"

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", _Pseudo)
    monkeypatch.setattr(analysis, "_new_decompiler", _TimeoutDecomp)
    reg = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    decomp = reg.get("decompile_function").handler  # type: ignore[union-attr]

    # Default auto_synthesize=None synthesizes valid executable prologue function read-only!
    synth = decomp("p1", "0x104000")
    assert synth["decompile_status"] == "synthesized_readonly"
    assert "0x2a" in synth["c"]

    # Explicit auto_synthesize=False opts out cleanly
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decomp("p1", "0x104000", auto_synthesize=False)

    # Timeout/degraded output includes suggested_slice_addresses & suggested_slice_blocks
    timed = decomp("p1", "0x108000", timeout_seconds=5)
    assert timed["decompile_status"] == "decompile_timed_out"
    assert "0x108000" in timed["suggested_slice_addresses"]
    assert "0x108004" in timed["suggested_slice_addresses"]
    assert any(b["reason"] == "call_site" and b["address"] == "0x108004" for b in timed["suggested_slice_blocks"])


# ---------------------------------------------------------------------------
# 5. listing.py & navigation.py (P0-5 + P1-1 + P1-3)
# ---------------------------------------------------------------------------


def _enc_adrp(rd: int, pc: int, target_page: int) -> int:
    imm = (target_page - (pc & ~0xFFF)) >> 12
    immlo, immhi = imm & 3, (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _enc_add_imm(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _enc_bl(pc: int, target: int) -> int:
    imm26 = ((target - pc) >> 2) & 0x03FFFFFF
    return 0x94000000 | imm26


def test_listing_symbols_int_guard_alias_building_and_batch_references_and_imm_hint(
    tmp_path: Path,
) -> None:
    # Build a small ARM64 MemoryMirror containing ADRP+ADD to 0x10002010 and BL to 0x10000040
    base = 0x10000000
    insns = [
        _enc_adrp(0, base + 0x0, 0x10002000),      # 0x10000000: adrp x0, 0x10002000
        _enc_add_imm(0, 0, 0x10),                  # 0x10000004: add  x0, x0, #0x10 -> 0x10002010
        _enc_bl(base + 0x8, 0x10000040),           # 0x10000008: bl   0x10000040
        0xD65F03C0,                                # 0x1000000c: ret
    ] + [0xD503201F] * 16
    raw_bytes = b"".join(struct.pack("<I", w) for w in insns)
    bin_path = tmp_path / "arm64.mcp_mem.bin"
    meta_path = tmp_path / "arm64.mcp_mem.meta.json"
    bin_path.write_bytes(raw_bytes)
    meta_path.write_text(
        json.dumps({"schema_version": 1, "total_bytes": len(raw_bytes), "blocks": [{"start": "10000000", "size": len(raw_bytes), "file_offset": 0}]}),
        encoding="utf-8",
    )
    mirror = MemoryMirror(
        bin_path, meta_path, (MappedBlockMeta(start_text="10000000", size=len(raw_bytes), file_offset=0),), len(raw_bytes)
    )

    class _Sym:
        def __init__(self, name: str, addr: str) -> None:
            self._n, self._a = name, addr

        def getName(self) -> str:
            return self._n

        def getAddress(self) -> str:
            return self._a

        def getSymbolType(self) -> str:
            return "Function"

        def getSource(self) -> str:
            return "ANALYSIS"

        def isPrimary(self) -> bool:
            return True

    class _Addr(str):
        def getOffset(self) -> int:
            return int(self, 16)

    class _Prog:
        def getLanguageID(self) -> str:
            return "AARCH64:LE:64:v8A"

        def getSymbolTable(self) -> Any:
            return SimpleNamespace(getAllSymbols=lambda _d: [_Sym("AuthCheck", "10000000"), _Sym("Other", "10000040")])

        def getReferenceManager(self) -> Any:
            return SimpleNamespace(getReferencesFrom=lambda _a: [], getReferencesTo=lambda _a: [])

        def getListing(self) -> Any:
            return SimpleNamespace(getInstructionContaining=lambda _a: None, getDefinedDataContaining=lambda _a: None)

        def getMemory(self) -> Any:
            blk = SimpleNamespace(
                getStart=lambda: _Addr("10000000"),
                getSize=lambda: len(raw_bytes),
                isInitialized=lambda: True,
                isExecute=lambda: True,
            )
            return SimpleNamespace(getBlocks=lambda: [blk])

    class _WS:
        def __init__(self) -> None:
            self.api = SimpleNamespace(
                getCurrentProgram=lambda: _Prog(),
                toAddr=lambda s: _Addr(str(s).removeprefix("0x")),
            )
            self.idx_lock = RLock()
            self.get_calls = 0

        def get(self, _pid: str) -> Any:
            self.get_calls += 1
            return self.api

        def has_existing_memory_mirror(self, _pid: str) -> bool:
            return True

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def search_index_lock(self, _pid: str) -> RLock:
            return self.idx_lock

    ws = _WS()
    reg = ToolRegistry(max_default_tools=None)
    listing.register_listing_tools(reg, ws)  # type: ignore[arg-type]
    sym_tool = reg.get("symbols_list").handler  # type: ignore[union-attr]
    ref_tool = reg.get("references_list").handler  # type: ignore[union-attr]
    imm_tool = reg.get("memory_search_immediate").handler  # type: ignore[union-attr]

    try:
        # 1) symbols_list: int contains -> ToolInputError (not TypeError), name alias works
        with pytest.raises(ToolInputError, match="不能传入整数"):
            sym_tool("p1", contains=0x10000000)  # type: ignore[arg-type]
        assert [s["name"] for s in sym_tool("p1", name="Auth")] == ["AuthCheck"]

        # symbols_list during busy bypass -> structured building status (not silent [])
        tok = _IN_BUSY_BYPASS.set(True)
        try:
            building = sym_tool("p1", contains="Auth")
            assert isinstance(building, dict) and building["index_status"] == "building" and building["items"] == []
        finally:
            _IN_BUSY_BYPASS.reset(tok)

        # 2) references_list(addresses=[...]): single lock-free ARM64 ADRP+BL multi-target scan!
        assert ref_tool._can_bypass_program_busy({"program_id": "p1", "addresses": ["0x10002010"], "direction": "to"}) is True
        ws.get_calls = 0
        tok = _IN_BUSY_BYPASS.set(True)
        try:
            busy_batch = ref_tool("p1", addresses=["0x10002010", "0x10000040"], direction="to")
        finally:
            _IN_BUSY_BYPASS.reset(tok)
        assert ws.get_calls == 0  # strictly lock-free!
        assert busy_batch["coverage"]["mode"] == "mmap_arm64_multi_scan"
        assert [r["from"] for r in busy_batch["results"]["0x10002010"]["references"]] == ["10000004"]
        assert [r["from"] for r in busy_batch["results"]["0x10000040"]["references"]] == ["10000008"]
        assert busy_batch["results"]["0x10000040"]["references"][0]["type"] == "UNCONDITIONAL_CALL"

        # Normal mode batch scan + >128 cap guard
        normal_batch = ref_tool("p1", addresses=["0x10002010", "0x10000040"], direction="to")
        assert normal_batch["total_references"] == 2
        with pytest.raises(ToolInputError, match="128"):
            ref_tool("p1", addresses=[f"0x{0x1000 + i * 4:x}" for i in range(129)], direction="to")

        # 3) memory_search_immediate: 0 hits with include_literal_loads=False gives clear hint
        zero_imm = imm_tool("p1", "0xdeadbeef", include_literal_loads=False)
        assert zero_imm["total"] == 0
        assert "include_literal_loads=True" in zero_imm["hint"]
        assert 'search(kind="constant")' in zero_imm["hint"]
    finally:
        mirror.close()


def test_navigation_memory_read_default_length_64() -> None:
    seen_lengths: list[int] = []
    api = SimpleNamespace(
        getCurrentProgram=lambda: SimpleNamespace(),
        toAddr=lambda a: a,
        getBytes=lambda _a, n: (seen_lengths.append(n) or bytes(n)),
    )
    ws = SimpleNamespace(get=lambda _pid: api)
    reg = ToolRegistry(max_default_tools=None)
    navigation.register_navigation_tools(reg, ws)  # type: ignore[arg-type]
    read_tool = reg.get("memory_read").handler  # type: ignore[union-attr]

    out = read_tool("p1", "0x400000")
    assert seen_lengths == [64]
    assert out["length"] == 64
    assert len(str(out["hex"])) == 128
