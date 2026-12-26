"""Round-3 behavioral regression tests for gpt-6.3-astra findings H2, H6, H7, N3, M2, M8, and M9."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import struct
import subprocess
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import ollvm_radar, runtime as runtime_mod, server as server_mod
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.server import GhidraToolExecutor
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode, strip_ollvm_cfg
from ghidra_mcp.pcode_emulator import (
    ARCH_ARM64,
    ArchProfile,
    GhidraEmulatorBackend,
    StopReason,
    coalesce_ranges,
    emulate_function_bounded,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction, save_seed_catalog
from ghidra_mcp.tools import analysis, listing
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.xref_cache import KIND_READ, KIND_WRITE, XrefCache, write_xref_cache


REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_JAVA_DIR = REPO_ROOT / "docker" / "ghidra-patch" / "ghidra" / "mcp"


def _ins(addr: int, mnemonic: str, operands: str = "") -> InstructionNode:
    text = f"{mnemonic} {operands}".strip()
    return InstructionNode(address=addr, mnemonic=mnemonic, operands=operands, text=text)


def _adrp(rd: int, pc: int, target_page: int) -> int:
    diff_pages = ((target_page & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm21 = diff_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _ldr_uoff(rt: int, rn: int, byte_offset: int, *, size: int = 2) -> int:
    scale = 1 << size
    assert byte_offset % scale == 0
    imm12 = byte_offset // scale
    return (size << 30) | 0x39400000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _str_uoff(rt: int, rn: int, byte_offset: int, *, size: int = 2) -> int:
    scale = 1 << size
    assert byte_offset % scale == 0
    imm12 = byte_offset // scale
    return (size << 30) | 0x39000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _str_reg(rt: int, rn: int, rm: int, *, size: int = 2, option: int = 3, s_bit: int = 0) -> int:
    return (
        (size << 30)
        | 0x38200800
        | ((rm & 0x1F) << 16)
        | ((option & 0x7) << 13)
        | ((s_bit & 0x1) << 12)
        | ((rn & 0x1F) << 5)
        | (rt & 0x1F)
    )


def _make_mirror(tmp_path: Path, name: str, blocks: list[tuple[int, bytes, str]]) -> MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    meta_path = tmp_path / f"{name}.mcp_mem.meta.json"
    blob = bytearray()
    metas: list[MappedBlockMeta] = []
    json_blocks: list[dict[str, Any]] = []
    for start_va, data, space in blocks:
        while len(blob) % 8 != 0:
            blob.append(0)
        fo = len(blob)
        blob.extend(data)
        st = f"{start_va:08x}"
        metas.append(MappedBlockMeta(start_text=st, size=len(data), file_offset=fo, space_name=space))
        json_blocks.append({"start": st, "size": len(data), "file_offset": fo, "space_name": space})
    bin_path.write_bytes(bytes(blob))
    meta_path.write_text(
        json.dumps({"schema_version": 1, "total_bytes": len(blob), "blocks": json_blocks}),
        encoding="utf-8",
    )
    return MemoryMirror(bin_path, meta_path, tuple(metas), len(blob))


def _find_jdk_tool(tool_name: str) -> str | None:
    candidates = [
        f"/Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home/bin/{tool_name}",
        shutil.which(tool_name),
        f"/usr/bin/{tool_name}",
    ]
    for cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        proc = subprocess.run([cand, "-version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return cand
    return None


# ---------------------------------------------------------------------------
# 1. H2: Pure-Python lock-mode decision never touches getCurrentProgram() / JVM
# ---------------------------------------------------------------------------


def test_h2_decompile_lock_mode_never_touches_jvm_outside_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locks = ProgramLocks(default_sync_timeout=2.0)
    executor = GhidraToolExecutor()
    catalog_obj = SeedCatalog(
        format="elf",
        arch="aarch64",
        image_base=0x400000,
        functions=(
            SeedFunction(0x401000, 0x401040, "exec_seed_fn", "eh_frame"),
            SeedFunction(0x402000, 0x402040, "nonexec_rodata_seed", "eh_frame"),
        ),
        data_in_code=(),
        file_size=4096,
        file_mtime_ns=0,
    )

    install_dir = tmp_path / "ghidra_install"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")

    project_dir = tmp_path / "projects"
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 60)

    strict_worker_gate = False
    outside_worker_jvm_calls = 0

    def _assert_on_worker() -> None:
        nonlocal outside_worker_jvm_calls
        if strict_worker_gate and server_mod.current_ghidra_executor() is not executor:
            outside_worker_jvm_calls += 1
            raise AssertionError("JVM object accessed outside GhidraToolExecutor worker thread!")

    class _FakeFnObj:
        def __init__(self, name: str, ep: str) -> None:
            self._name, self._ep = name, ep

        def getName(self) -> str:
            _assert_on_worker()
            return self._name

        def getEntryPoint(self) -> str:
            _assert_on_worker()
            return self._ep

    class _FakeFnMgr:
        def __init__(self) -> None:
            self.functions: dict[str, _FakeFnObj] = {}

        def getFunctionContaining(self, addr: Any) -> _FakeFnObj | None:
            _assert_on_worker()
            s = str(addr)
            if s in self.functions:
                return self.functions[s]
            try:
                va = int(s, 16)
            except ValueError:
                return None
            return self.functions.get("0x401000") if 0x401000 <= va < 0x401040 else None

        def getFunctionAt(self, addr: Any) -> _FakeFnObj | None:
            _assert_on_worker()
            return self.functions.get(str(addr))

    class _FakeProg:
        def __init__(self) -> None:
            self.fm = _FakeFnMgr()
            self.transactions: list[str] = []

        def getFunctionManager(self) -> _FakeFnMgr:
            _assert_on_worker()
            return self.fm

        def getListing(self) -> Any:
            _assert_on_worker()
            return SimpleNamespace(getDefinedDataContaining=lambda _a: None, getInstructions=lambda *_a: iter(()))

        def getMemory(self) -> Any:
            _assert_on_worker()
            exec_blk = SimpleNamespace(
                getName=lambda: ".text",
                isRead=lambda: True,
                isWrite=lambda: False,
                isExecute=lambda: True,
                isInitialized=lambda: True,
                getEnd=lambda: "0x401fff",
            )
            ro_blk = SimpleNamespace(
                getName=lambda: ".rodata",
                isRead=lambda: True,
                isWrite=lambda: False,
                isExecute=lambda: False,
                isInitialized=lambda: True,
                getEnd=lambda: "0x402fff",
            )

            def _get_block(addr: Any) -> Any:
                _assert_on_worker()
                va = int(str(addr), 16)
                if 0x401000 <= va < 0x402000:
                    return exec_blk
                if 0x402000 <= va < 0x403000:
                    return ro_blk
                return None

            return SimpleNamespace(getBlock=_get_block, getBlocks=lambda: [exec_blk, ro_blk])

        def getImageBase(self) -> Any:
            _assert_on_worker()
            return SimpleNamespace(getOffset=lambda: 0x400000)

        def getOptions(self, _name: str) -> Any:
            _assert_on_worker()
            return SimpleNamespace(getString=lambda k, d=None: "fast" if k == "analysis_profile" else d)

        def startTransaction(self, desc: str) -> int:
            _assert_on_worker()
            self.transactions.append(desc)
            return len(self.transactions)

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            _assert_on_worker()

        def save(self, _c: str, _m: Any) -> None:
            _assert_on_worker()

    class _FakeApi:
        def __init__(self, prog: _FakeProg) -> None:
            self._prog = prog

        def getCurrentProgram(self) -> _FakeProg:
            _assert_on_worker()
            return self._prog

        def toAddr(self, val: Any) -> str:
            _assert_on_worker()
            v = int(val) if isinstance(val, int) else int(str(val), 16)
            return f"0x{v:x}"

        def getFunctionContaining(self, addr: Any) -> _FakeFnObj | None:
            _assert_on_worker()
            return self._prog.fm.getFunctionContaining(addr)

    class _FakePyGhidra:
        def __init__(self, prog: _FakeProg) -> None:
            self._prog = prog

        def start(self, *, install_dir: Path) -> Path:
            return install_dir

        def task_monitor(self) -> object:
            return object()

        @contextmanager
        def _program_context_factory(self, _binary_path: Path | None = None, **kwargs: Any) -> Any:
            loc = kwargs.get("project_location")
            pname = kwargs.get("project_name")
            if loc is not None and pname is not None:
                pdir = Path(loc)
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / f"{pname}.gpr").write_text("", encoding="utf-8")
                (pdir / f"{pname}.rep").mkdir(parents=True, exist_ok=True)
            yield _FakeApi(self._prog)

        @contextmanager
        def _existing_project_context_factory(self, **_kwargs: Any) -> Any:
            yield _FakeApi(self._prog)

    fake_prog = _FakeProg()
    materialize_calls = 0

    def _fake_materialize(prog: _FakeProg, entry_addr: str) -> _FakeFnObj:
        nonlocal materialize_calls
        _assert_on_worker()
        materialize_calls += 1
        fn = _FakeFnObj("exec_seed_fn", str(entry_addr))
        prog.fm.functions[str(entry_addr)] = fn
        return fn

    class _FakeDecompiler:
        def openProgram(self, _p: object) -> bool:
            _assert_on_worker()
            return True

        def decompileFunction(self, *_a: object) -> Any:
            _assert_on_worker()
            return SimpleNamespace(
                decompileCompleted=lambda: True,
                getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: "int exec_seed_fn(void) { return 99; }"),
            )

        def getLastMessage(self) -> str:
            return ""

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(runtime_mod, "_run_materialize_commands", _fake_materialize)
    monkeypatch.setattr(analysis, "_new_decompiler", _FakeDecompiler)

    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=_FakePyGhidra(fake_prog)),
        project_location=project_dir,
        input_root=tmp_path,
        program_locks=locks,
    )
    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, workspace)
    tool_def = next(t for t in reg.enabled_tools() if t.name == "decompile_function")
    req_write = getattr(tool_def.handler, "_requires_write_lock")

    try:
        pid = executor.run_sync(lambda: workspace.open_program(binary, analyze=False).program_id)
        with workspace._lock:
            rec = workspace._programs[pid]
            rep_dir = Path(rec.project_key[0]) / f"{rec.project_key[1]}.rep"
        save_seed_catalog(catalog_obj, rep_dir / ".mcp_seeds.json")

        # Turn ON strict worker gate: ANY JVM call outside GhidraToolExecutor immediately fails!
        strict_worker_gate = True

        # Clear cached catalog AND cached image base to prove disk reload in lock-mode check is 100% pure Python
        with workspace._lock:
            workspace._seed_catalogs.pop(pid, None)
            cached_base = workspace._program_image_bases.pop(pid, None)

        # Simulate Astra's exact repro: another worker thread holds the write lock on pid while
        # the control/event-loop thread invokes _requires_write_lock / _needs_read_lock!
        writer_ready = threading.Event()
        release_writer = threading.Event()

        def _hold_write_lock_on_worker() -> None:
            with locks.hold(pid):
                writer_ready.set()
                release_writer.wait(timeout=5.0)

        fut = executor.submit(_hold_write_lock_on_worker)
        assert writer_ready.wait(timeout=2.0)
        try:
            assert req_write({"program_id": pid, "address": "0x401010"}) is True
            assert outside_worker_jvm_calls == 0

            # Restore cached_base and verify exact candidate vs non-seed discrimination without touching JVM
            with workspace._lock:
                workspace._program_image_bases[pid] = cached_base
            assert req_write({"program_id": pid, "address": "0x401010"}) is True
            assert req_write({"program_id": pid, "address": "0x402010"}) is True  # conservative write lock up front
            assert req_write({"program_id": pid, "address": "0x409999"}) is False
            assert req_write({"program_id": "deadbeef" * 4, "address": "0x401010"}) is False
            assert server_mod._needs_read_lock(tool_def, (pid, "0x401010"), {}) is False
            assert server_mod._needs_read_lock(tool_def, (pid, "0x409999"), {}) is True
            assert outside_worker_jvm_calls == 0
        finally:
            release_writer.set()
            fut.result(timeout=2.0)

        # Execute through real server._run_holding_turn:
        # 1) Non-executable candidate seed (0x402010 in .rodata) acquires write lock up front,
        #    verifies executability INSIDE GhidraToolExecutor, and refuses to materialize!
        async def _call_nonexec() -> None:
            with pytest.raises(ToolInputError, match="地址未包含在函数中"):
                await server_mod._run_holding_turn(
                    executor, locks, pid, None, tool_def, (pid, "0x402010"), {"resolve_objc": False}
                )

        asyncio.run(_call_nonexec())
        assert materialize_calls == 0
        assert fake_prog.transactions == []
        assert outside_worker_jvm_calls == 0

        # 2) Valid executable seed (0x401010 in .text) acquires write lock, verifies executability
        #    inside GhidraToolExecutor, materializes 0x401000, and decompiles cleanly!
        async def _call_exec() -> tuple[Any, str, float, float]:
            return await server_mod._run_holding_turn(
                executor, locks, pid, None, tool_def, (pid, "0x401010"), {"resolve_objc": False}
            )

        out, mode, _, _ = asyncio.run(_call_exec())
        assert mode == "write"
        assert materialize_calls == 1
        assert "return 99;" in out["c"]
        assert outside_worker_jvm_calls == 0

        # 3) Subsequent calls see seed already materialized in pure Python -> concurrent read lock!
        assert req_write({"program_id": pid, "address": "0x401010"}) is False
        _, mode_after, _, _ = asyncio.run(_call_exec())
        assert mode_after == "read"
        assert outside_worker_jvm_calls == 0
    finally:
        strict_worker_gate = False
        executor.run_sync(workspace.close_all)
        executor.shutdown()


# ---------------------------------------------------------------------------
# 2. H6: max_hops backward truncation never leaks stale entry registers or proves complete
# ---------------------------------------------------------------------------


def test_h6_max_hops_truncation_never_injects_stale_entry_regs_or_proves_complete() -> None:
    full_table = 0x400200
    partial_table = 0x400300
    dst_old_a = 0x100200
    dst_old_b = 0x100240
    dst_new_only = 0x100280

    mem = {
        full_table + 0x0: dst_old_a.to_bytes(8, "little"),
        full_table + 0x8: dst_old_b.to_bytes(8, "little"),
        partial_table + 0x0: dst_new_only.to_bytes(8, "little"),
        # partial_table + 0x8 intentionally unmapped/missing!
    }

    def _build_cfg(pass_through_count: int, *, rebind_mode: str = "partial") -> list[BasicBlockNode]:
        first_pass = 0x100040
        br_blk_addr = first_pass + pass_through_count * 0x10
        if rebind_mode == "partial":
            rebind_insns = (
                _ins(0x100010, "ADRP", "x20, 0x400000"),
                _ins(0x100014, "ADD", "x20, x20, #0x300"),
                _ins(0x100018, "B", f"0x{first_pass:x}"),
            )
        elif rebind_mode == "dynamic":
            rebind_insns = (
                _ins(0x100010, "LDR", "x20, [x0]"),
                _ins(0x100014, "B", f"0x{first_pass:x}"),
            )
        else:
            rebind_insns = (_ins(0x100010, "B", f"0x{first_pass:x}"),)

        blocks: list[BasicBlockNode] = [
            BasicBlockNode(
                address=0x100000,
                end_address=0x10000C,
                successors=(0x100010,),
                instructions=(
                    _ins(0x100000, "ADRP", "x20, 0x400000"),
                    _ins(0x100004, "ADD", "x20, x20, #0x200"),
                    _ins(0x100008, "B", "0x100010"),
                ),
            ),
            BasicBlockNode(
                address=0x100010,
                end_address=0x100020,
                successors=(first_pass,),
                instructions=rebind_insns,
            ),
        ]
        for i in range(pass_through_count):
            cur = first_pass + i * 0x10
            nxt = br_blk_addr if i + 1 == pass_through_count else (cur + 0x10)
            blocks.append(
                BasicBlockNode(
                    address=cur,
                    end_address=cur + 4,
                    successors=(nxt,),
                    instructions=(_ins(cur, "B", f"0x{nxt:x}"),),
                )
            )
        blocks.extend(
            [
                BasicBlockNode(
                    address=br_blk_addr,
                    end_address=br_blk_addr + 0x18,
                    successors=(),
                    instructions=(
                        _ins(br_blk_addr + 0x00, "MOV", "w9, #0"),
                        _ins(br_blk_addr + 0x04, "MOV", "w10, #1"),
                        _ins(br_blk_addr + 0x08, "CSEL", "x8, x9, x10, eq"),
                        _ins(br_blk_addr + 0x0C, "LDR", "x8, [x20, x8, LSL #3]"),
                        _ins(br_blk_addr + 0x10, "BR", "x8"),
                    ),
                ),
                BasicBlockNode(address=dst_old_a, end_address=dst_old_a + 4, successors=(), instructions=(_ins(dst_old_a, "RET"),)),
                BasicBlockNode(address=dst_old_b, end_address=dst_old_b + 4, successors=(), instructions=(_ins(dst_old_b, "RET"),)),
                BasicBlockNode(address=dst_new_only, end_address=dst_new_only + 4, successors=(), instructions=(_ins(dst_new_only, "RET"),)),
            ]
        )
        return blocks

    # 1) Exact Astra Round-2 counterexample: BOTH 4 and 5 (and 7) pass-through blocks after X20 reassignment!
    for n_pass in (4, 5, 7):
        cfg = _build_cfg(n_pass, rebind_mode="partial")
        br_blk = 0x100040 + n_pass * 0x10
        res = strip_ollvm_cfg(cfg, memory=mem)
        site = res.indirect_branches[0]
        assert dst_old_a not in site.resolved_targets
        assert dst_old_b not in site.resolved_targets
        assert site.resolved_targets == (dst_new_only,)
        assert site.status == "partial"
        assert site.effective_status == "partial"
        assert site.advisory is True
        edges = [e for e in res.recovered_edges if e.src == br_blk]
        assert not any(e.dst in (dst_old_a, dst_old_b) for e in edges)
        assert any(e.dst == dst_new_only and e.evidence == "inferred" for e in edges)
        assert any(e.dst is None and e.status == "unknown" and e.evidence == "unresolved" for e in edges)
        if n_pass >= 5:
            assert any(
                e.dst is None and e.status == "unknown" and e.reason == "backward_path_scan_truncated"
                for e in edges
            )
        assert "proved_complete" not in res.to_dict()["edge_summary"]["by_evidence"]

    # 2) Dynamic overwrite (LDR X20, [X0]) before 5 pass-through blocks -> ZERO stale entry targets!
    res_dyn = strip_ollvm_cfg(_build_cfg(5, rebind_mode="dynamic"), memory=mem)
    site_dyn = res_dyn.indirect_branches[0]
    assert site_dyn.resolved_targets == ()
    assert site_dyn.effective_status == "unresolved"
    assert "proved_complete" not in res_dyn.to_dict()["edge_summary"]["by_evidence"]

    # 3) Even when X20 is NOT overwritten and table is complete, hitting max_hops with unvisited
    #    predecessors MUST downgrade to partial + inferred + advisory=True + unknown edge!
    res_deep = strip_ollvm_cfg(_build_cfg(5, rebind_mode="keep_entry"), memory=mem)
    site_deep = res_deep.indirect_branches[0]
    assert site_deep.resolved_targets == (dst_old_a, dst_old_b)
    assert site_deep.status == "partial"
    assert site_deep.effective_status == "partial"
    assert site_deep.advisory is True
    br_blk_deep = 0x100040 + 5 * 0x10
    edges_deep = [e for e in res_deep.recovered_edges if e.src == br_blk_deep]
    assert all(e.evidence != "proved_complete" for e in edges_deep)
    assert any(e.dst == dst_old_a and e.evidence == "inferred" for e in edges_deep)
    assert any(
        e.dst is None and e.status == "unknown" and e.reason == "backward_path_scan_truncated"
        for e in edges_deep
    )


# ---------------------------------------------------------------------------
# 3. H7: Full reader width scan beyond 16 samples & conservative unknown-width reject
# ---------------------------------------------------------------------------


def test_h7_full_reader_width_scan_beyond_16_samples_and_unknown_width_reject(tmp_path: Path) -> None:
    bss_start, bss_end = 0x200000, 0x201000
    wide_17th_guard = 0x200000   # 16x LDR W (+0) + 17th LDR X (+0) + STRB (+4) -> NOT zero-write!
    undecodable_guard = 0x200010 # 16x LDR W (+0) + 17th LD1 {v0.16b}, [x8] (+0) -> unknown width -> REJECTED!
    true_guard = 0x200030        # 20x LDR W (+0) + adjacent STRB (+4) -> clean 4-byte guard, display capped at 16!

    insns: list[int] = []
    edges: list[tuple[int, int, int]] = []
    base_pc = 0x100000

    def _emit_mem_edge(word: int, target: int, kind: int) -> None:
        pc = base_pc + len(insns) * 4
        insns.append(word & 0xFFFFFFFF)
        edges.append((pc, target, kind))

    # Astra Counterexample: 16x LDR W0, [X8, #0] + 17th LDR X0, [X8, #0] + STRB W1, [X8, #4]
    for _ in range(16):
        _emit_mem_edge(_ldr_uoff(0, 8, 0, size=2), wide_17th_guard, KIND_READ)
    _emit_mem_edge(_ldr_uoff(0, 8, 0, size=3), wide_17th_guard, KIND_READ)  # 17th reader is 8-byte LDR X!
    _emit_mem_edge(_str_uoff(1, 8, 4, size=0), wide_17th_guard + 4, KIND_WRITE)  # STRB at +4!

    # Undecodable 17th reader: 16x LDR W0 + 17th LD1 {v0.16b}, [x8] (0x4C407100)
    for _ in range(16):
        _emit_mem_edge(_ldr_uoff(0, 8, 0x10, size=2), undecodable_guard, KIND_READ)
    _emit_mem_edge(0x4C407100, undecodable_guard, KIND_READ)

    # Clean 4-byte guard with 20 readers (proves 16-item cap is used ONLY for sample_readers display metadata)
    for _ in range(20):
        _emit_mem_edge(_ldr_uoff(0, 8, 0x30, size=2), true_guard, KIND_READ)
    _emit_mem_edge(_str_uoff(1, 8, 0x34, size=0), true_guard + 4, KIND_WRITE)

    code_bytes = struct.pack(f"<{len(insns)}I", *insns)
    mirror = _make_mirror(
        tmp_path,
        "h7_r3",
        [
            (base_pc, code_bytes, "ram"),
            (bss_start, b"\x00" * (bss_end - bss_start), "ram"),
        ],
    )
    xrf_path = tmp_path / "h7_r3.mcp_xrefs.bin"
    write_xref_cache(xrf_path, edges)

    try:
        with XrefCache(xrf_path) as cache:
            report = ollvm_radar.find_zero_write_bss_guards(
                cache,
                bss_ranges=[(bss_start, bss_end, ".bss")],
                mirror=mirror,
                min_reads=5,
                max_sample_readers=16,
            )
    finally:
        mirror.close()

    guard_map = {g.address: g for g in report.guards}
    assert wide_17th_guard not in guard_map
    assert undecodable_guard not in guard_map
    assert set(guard_map) == {true_guard}
    assert guard_map[true_guard].read_count == 20
    assert len(guard_map[true_guard].sample_readers) == 16

    # End-to-end strip_ollvm_cfg verification: both branches on wide_17th_guard MUST be preserved!
    bcf_blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3014,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "LDR", "x8, [x8, #0x0]"),
                _ins(0x3008, "CMP", "x8, #0"),
                _ins(0x300C, "B.EQ", "0x3100"),
                _ins(0x3010, "B", "0x3200"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]
    stripped = strip_ollvm_cfg(bcf_blocks, zero_write_bss_guards=set(guard_map))
    out_edges = [e for e in stripped.recovered_edges if e.src == 0x3000]
    assert {e.dst for e in out_edges} == {0x3100, 0x3200}
    assert not any(e.status == "bcf_pruned" for e in stripped.recovered_edges)
    assert not any(e.evidence == "proved_complete" for e in stripped.recovered_edges)


# ---------------------------------------------------------------------------
# 4. N3: Arm64ParallelConstRefEngine O(N + M) uncertain write propagation (no N*M blowup)
# ---------------------------------------------------------------------------


def test_n3_java_uncertain_indexed_writes_emit_at_most_one_edge_per_read_target(tmp_path: Path) -> None:
    javac = _find_jdk_tool("javac")
    java = _find_jdk_tool("java")
    assert javac is not None and java is not None, "JDK javac/java required for N3 Java test"

    src_dir = tmp_path / "java_src"
    cls_dir = tmp_path / "java_classes"
    cls_dir.mkdir(parents=True)

    stubs: dict[str, str] = {
        "ghidra/util/task/TaskMonitor.java": """
            package ghidra.util.task;
            public interface TaskMonitor {
                TaskMonitor DUMMY = () -> false;
                boolean isCancelled();
            }
        """,
        "ghidra/program/model/address/Address.java": """
            package ghidra.program.model.address;
            public interface Address { long getOffset(); }
        """,
        "ghidra/program/model/mem/MemoryBlock.java": """
            package ghidra.program.model.mem;
            import ghidra.program.model.address.Address;
            public interface MemoryBlock {
                String getName();
                boolean isExecute();
                boolean isInitialized();
                Address getStart();
            }
        """,
        "ghidra/program/model/mem/Memory.java": """
            package ghidra.program.model.mem;
            public interface Memory { MemoryBlock[] getBlocks(); }
        """,
        "ghidra/program/model/listing/Function.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            public interface Function { Address getEntryPoint(); }
        """,
        "ghidra/program/model/listing/FunctionIterator.java": """
            package ghidra.program.model.listing;
            import java.util.Iterator;
            public interface FunctionIterator extends Iterator<Function> {}
        """,
        "ghidra/program/model/listing/FunctionManager.java": """
            package ghidra.program.model.listing;
            public interface FunctionManager {
                int getFunctionCount();
                FunctionIterator getFunctions(boolean forward);
            }
        """,
        "ghidra/program/model/listing/Program.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.mem.Memory;
            public interface Program {
                Memory getMemory();
                FunctionManager getFunctionManager();
            }
        """,
        "ghidra/mcp/N3Harness.java": """
            package ghidra.mcp;

            import ghidra.program.model.address.Address;
            import ghidra.program.model.listing.*;
            import ghidra.program.model.mem.*;
            import ghidra.util.task.TaskMonitor;
            import java.lang.reflect.Constructor;
            import java.lang.reflect.Field;
            import java.lang.reflect.Method;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import java.util.ArrayList;
            import java.util.Iterator;
            import java.util.List;
            import java.util.concurrent.atomic.AtomicBoolean;

            public final class N3Harness {
                static Program makeProgram() {
                    MemoryBlock text = new MemoryBlock() {
                        public String getName() { return ".text"; }
                        public boolean isExecute() { return true; }
                        public boolean isInitialized() { return true; }
                        public Address getStart() { return () -> 0x100000L; }
                    };
                    MemoryBlock bss1 = new MemoryBlock() {
                        public String getName() { return ".bss1"; }
                        public boolean isExecute() { return false; }
                        public boolean isInitialized() { return true; }
                        public Address getStart() { return () -> 0x200000L; }
                    };
                    MemoryBlock bss2 = new MemoryBlock() {
                        public String getName() { return ".bss2"; }
                        public boolean isExecute() { return false; }
                        public boolean isInitialized() { return true; }
                        public Address getStart() { return () -> 0x210000L; }
                    };
                    Memory mem = () -> new MemoryBlock[] { text, bss1, bss2 };
                    List<Function> fns = List.of(() -> () -> 0x100000L);
                    FunctionManager fm = new FunctionManager() {
                        public int getFunctionCount() { return fns.size(); }
                        public FunctionIterator getFunctions(boolean fwd) {
                            Iterator<Function> it = fns.iterator();
                            return new FunctionIterator() {
                                public boolean hasNext() { return it.hasNext(); }
                                public Function next() { return it.next(); }
                            };
                        }
                    };
                    return new Program() {
                        public Memory getMemory() { return mem; }
                        public FunctionManager getFunctionManager() { return fm; }
                    };
                }

                @SuppressWarnings("unchecked")
                static int runDirectPropagate(int nReads, int mWrites, boolean bypassChunkCoalesce) throws Exception {
                    Class<?> chunkCls = Class.forName("ghidra.mcp.Arm64ParallelConstRefEngine$EdgeChunk");
                    Constructor<?> ctor = chunkCls.getDeclaredConstructor();
                    ctor.setAccessible(true);
                    Method addEdge = chunkCls.getDeclaredMethod("add", long.class, long.class, byte.class);
                    addEdge.setAccessible(true);
                    Method addSpan = chunkCls.getDeclaredMethod("addUncertainWriteSpan", long.class, long.class, long.class);
                    addSpan.setAccessible(true);
                    Field sizeField = chunkCls.getDeclaredField("size");
                    sizeField.setAccessible(true);

                    List<Object> chunks = new ArrayList<>();
                    Object readChunk = ctor.newInstance();
                    for (int i = 0; i < nReads; i++) {
                        addEdge.invoke(readChunk, 0x100000L + i * 4L, 0x200000L + i * 4L, Arm64ParallelConstRefEngine.KIND_READ);
                    }
                    chunks.add(readChunk);

                    if (bypassChunkCoalesce) {
                        for (int j = 0; j < mWrites; j++) {
                            Object wc = ctor.newInstance();
                            addSpan.invoke(wc, 0x120000L + j * 4L, 0x200000L, 0x204000L);
                            chunks.add(wc);
                        }
                    } else {
                        Object wc = ctor.newInstance();
                        for (int j = 0; j < mWrites; j++) {
                            addSpan.invoke(wc, 0x120000L + j * 4L, 0x200000L, 0x204000L);
                        }
                        chunks.add(wc);
                    }

                    int beforeCount = chunks.size();
                    Method prop = Arm64ParallelConstRefEngine.class.getDeclaredMethod(
                        "propagateUncertainIndexedWrites", List.class, TaskMonitor.class
                    );
                    prop.setAccessible(true);
                    prop.invoke(null, chunks, TaskMonitor.DUMMY);
                    if (chunks.size() == beforeCount) {
                        return 0;
                    }
                    return ((Integer) sizeField.get(chunks.get(chunks.size() - 1))).intValue();
                }

                public static void main(String[] args) throws Exception {
                    // 1. Reproduce Astra's exact (16,16), (32,32), (64,64) + scaled (2048,2048) table:
                    //    Old engine emitted N*M (256, 1024, 4096, 4194304); fixed engine emits exactly N!
                    for (int n : new int[] { 16, 32, 64, 2048 }) {
                        int synSame = runDirectPropagate(n, n, false);
                        int synMulti = runDirectPropagate(n, n, true);
                        if (synSame != n || synMulti != n) {
                            throw new AssertionError(
                                "Expected <= " + n + " synthetic edges, got same=" + synSame + " multi=" + synMulti
                            );
                        }
                    }

                    // 2. End-to-end buildXrefCache on real ARM64 slice + cancellation verification
                    Program prog = makeProgram();
                    String binPath = args[0];
                    String metaPath = args[1];
                    String outPath = args[2];
                    String cancelPath = outPath + ".cancelled";

                    AtomicBoolean cancelled = new AtomicBoolean(true);
                    long[] cancelRes = Arm64ParallelConstRefEngine.buildXrefCache(
                        prog, binPath, metaPath, cancelPath, 2, cancelled::get
                    );
                    if (cancelRes[0] != 0L || cancelRes[1] != 0L || Files.exists(Path.of(cancelPath))) {
                        throw new AssertionError("Cancelled buildXrefCache must abort without writing output");
                    }

                    long[] stats = Arm64ParallelConstRefEngine.buildXrefCache(
                        prog, binPath, metaPath, outPath, 2, TaskMonitor.DUMMY
                    );
                    System.out.println("N3_STATS=" + stats[0] + "," + stats[1]);
                }
            }
        """,
    }

    java_files: list[str] = []
    for rel, src in stubs.items():
        p = src_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src.strip() + "\n", encoding="utf-8")
        java_files.append(str(p))
    java_files.append(str(MCP_JAVA_DIR / "Arm64ParallelConstRefEngine.java"))

    comp = subprocess.run(
        [javac, "-Xlint:all", "-Werror", "-d", str(cls_dir), *java_files],
        capture_output=True,
        text=True,
        check=False,
    )
    assert comp.returncode == 0, f"javac failed:\nstdout={comp.stdout}\nstderr={comp.stderr}"

    # Build real ARM64 machine code with 64 distinct read targets in .bss1 + 64 uncertain indexed writes in .bss1
    # + 1 clean zero-write guard (6 reads, 0 writes) in .bss2!
    insns: list[int] = []
    cur_pc = 0x100000

    def _emit(word: int) -> None:
        nonlocal cur_pc
        insns.append(word & 0xFFFFFFFF)
        cur_pc += 4

    _emit(_adrp(8, cur_pc, 0x200000))
    for i in range(64):
        for _ in range(5):
            _emit(_ldr_uoff(0, 8, i * 4, size=2))  # 64 distinct read targets in .bss1 (5 reads each = 320 reads)
    for _ in range(64):
        # 64 dynamic register-offset stores into .bss1: STR W9, [X8, X11, LSL #2]
        # Each store emits 1 base KIND_WRITE to 0x200000 + records 1 uncertain write span [0x200000, 0x201000)
        _emit(_str_reg(9, 8, 11, size=2, option=3, s_bit=1))

    # Clean zero-write guard in .bss2 at 0x210020 (6 reads, 0 writes)
    _emit(_adrp(10, cur_pc, 0x210000))
    for _ in range(6):
        _emit(_ldr_uoff(0, 10, 0x20, size=2))
    _emit(0xD65F03C0)

    text_bytes = struct.pack(f"<{len(insns)}I", *insns)
    mirror = _make_mirror(
        tmp_path,
        "n3_e2e",
        [
            (0x100000, text_bytes, "ram"),
            (0x200000, b"\x00" * 0x1000, "ram"),
            (0x210000, b"\x00" * 0x1000, "ram"),
        ],
    )
    out_xrefs = tmp_path / "n3_e2e.mcp_xrefs.bin"
    try:
        run_proc = subprocess.run(
            [
                java,
                "-cp",
                str(cls_dir),
                "ghidra.mcp.N3Harness",
                str(mirror.bin_path),
                str(mirror.meta_path),
                str(out_xrefs),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_proc.returncode == 0, f"java failed:\nstdout={run_proc.stdout}\nstderr={run_proc.stderr}"
        assert "N3_STATS=" in run_proc.stdout

        with XrefCache(out_xrefs) as xc:
            # Total edges MUST be O(N + M): 320 reads (.bss1) + 64 base writes (0x200000) + <=64 synthetic writes + 6 reads (.bss2) <= 454
            # (Old N*M bug produced 320 + 64 + 4096 + 6 = 4486 edges!)
            assert xc.edge_count <= 320 + 64 + 64 + 6
            for i in range(1, 64):
                target_va = 0x200000 + i * 4
                write_edges = [e for e in xc.query_to(target_va, limit=256) if e.kind == KIND_WRITE]
                assert len(write_edges) == 1, f"Expected at most 1 synthetic KIND_WRITE at 0x{target_va:x}, got {len(write_edges)}"

            report = ollvm_radar.find_zero_write_bss_guards(
                xc,
                bss_ranges=[(0x200000, 0x201000, ".bss1"), (0x210000, 0x211000, ".bss2")],
                mirror=mirror,
                min_reads=5,
            )
            assert [g.address for g in report.guards] == [0x210020]
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 5. M2: pcode_emulator observes middle written-range growth when head/tail/count stay constant
# ---------------------------------------------------------------------------


def test_m2_pcode_emulator_middle_range_growth_triggers_dirty_limit() -> None:
    class _CoalescingRangeBackend:
        """Protocol EmulatorBackend returning coalesced sorted (start, length) ranges."""

        def __init__(self, *, also_append_fourth_on_growth: bool = False) -> None:
            self._arch: ArchProfile = ARCH_ARM64
            self._regs: dict[str, int] = {}
            self._mem: dict[int, int] = {}
            self._raw_writes: list[tuple[int, int]] = []
            self._step_idx = 0
            self._also_append = also_append_fourth_on_growth

        @property
        def arch_profile(self) -> ArchProfile:
            return self._arch

        def read_register(self, name: str) -> int:
            return self._regs.get(name, 0)

        def write_register(self, name: str, value: int) -> None:
            self._regs[name] = int(value)

        def set_context_register(self, name: str, value: int, address: int | None = None) -> None:
            self._regs[name] = int(value)

        def get_pc(self) -> int:
            return self._regs.get("pc", 0)

        def set_pc(self, address: int) -> None:
            self._regs["pc"] = int(address)

        def read_memory(self, address: int, length: int) -> bytes:
            return bytes(self._mem.get(address + i, 0) for i in range(length))

        def write_memory(self, address: int, data: bytes) -> None:
            for i, b in enumerate(data):
                self._mem[address + i] = b
            if data:
                self._raw_writes.append((address, len(data)))

        def step(self) -> bool:
            if self._step_idx == 0:
                # 3 disjoint 4-byte intervals: [(0x500000, 4), (0x501000, 4), (0x502000, 4)] -> 12 bytes <= 32
                self.write_memory(0x500000, b"AAAA")
                self.write_memory(0x501000, b"BBBB")
                self.write_memory(0x502000, b"CCCC")
                self._step_idx = 1
                self._regs["pc"] = 0x400004
                return True
            if self._step_idx == 1:
                # Grow ONLY the middle interval: (0x501000, 4) -> (0x501000, 64)!
                # First=(0x500000, 4), Last=(0x502000, 4), and len=3 ALL remain unchanged,
                # while total dirty bytes jumps from 12 to 72 > max_dirty_bytes=32!
                self.write_memory(0x501004, b"M" * 60)
                if self._also_append:
                    self.write_memory(0x503000, b"DDDD")
                self._step_idx = 2
                self._regs["pc"] = self._regs["x30"]
                return True
            return False

        def get_last_error(self) -> str | None:
            return None

        def is_address_mapped(self, _address: int) -> bool:
            return True

        def resolve_external(self, _address: int) -> tuple[bool, str | None]:
            return False, None

        def get_written_ranges(self) -> list[tuple[int, int]]:
            return coalesce_ranges(self._raw_writes)

        def read_original_memory(self, _address: int, _length: int) -> bytes | None:
            return None

        def dispose(self) -> None:
            pass

    # Case A: count=3, head=(0x500000, 4), tail=(0x502000, 4) all unchanged while middle grows to 64 bytes
    res_same_len = emulate_function_bounded(0x400000, backend=_CoalescingRangeBackend(), max_dirty_bytes=32)
    assert res_same_len.stop_reason == StopReason.DIRTY_LIMIT
    assert res_same_len.steps == 2

    # Case B: middle range grows AND a new 4th range is appended while [0] and [2] remain unchanged
    res_grew_len = emulate_function_bounded(
        0x400000,
        backend=_CoalescingRangeBackend(also_append_fourth_on_growth=True),
        max_dirty_bytes=32,
    )
    assert res_grew_len.stop_reason == StopReason.DIRTY_LIMIT
    assert res_grew_len.steps == 2

    # Case C: GhidraEmulatorBackend with helper.tracked list mutating a middle range in place
    class _MutRange:
        def __init__(self, lo: int, length: int) -> None:
            self.lo, self.length = lo, length

        def getMinAddress(self) -> Any:
            return SimpleNamespace(getOffset=lambda: self.lo, getAddressSpace=lambda: SimpleNamespace(getName=lambda: "ram"))

        def getLength(self) -> int:
            return self.length

    tracked_list = [_MutRange(0x500000, 4), _MutRange(0x501000, 4), _MutRange(0x502000, 4)]
    fake_prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: SimpleNamespace(isBigEndian=lambda: False),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getName=lambda: "ram", getAddress=lambda o: int(o))
        ),
    )
    g_backend = GhidraEmulatorBackend(
        fake_prog,
        helper_factory=lambda _p: SimpleNamespace(
            enableMemoryWriteTracking=lambda _e: None,
            getTrackedMemoryWriteSet=lambda: None,
            tracked=tracked_list,
        ),
    )
    assert g_backend.get_dirty_byte_count(0x7000, 0x8000, include_stack=False) == 12
    tracked_list[1] = _MutRange(0x501000, 64)
    assert g_backend.get_dirty_byte_count(0x7000, 0x8000, include_stack=False) == 72


# ---------------------------------------------------------------------------
# 6. M8 & M9: Truncation flags for _REF_PRE_SORT_SCAN_CAP and 250k/deadline indirect jump scan
# ---------------------------------------------------------------------------


def test_m8_references_list_marks_truncated_and_incomplete_on_raw_scan_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def getAddressSpace(self) -> str:
            return "ram"

        def __str__(self) -> str:
            return f"{self._off:08x}"

    class _RefType:
        def __init__(self, name: str, is_flow: bool) -> None:
            self._name, self._flow = name, is_flow

        def isFlow(self) -> bool:
            return self._flow

        def __str__(self) -> str:
            return self._name

    class _Ref:
        def __init__(self, from_off: int, to_off: int, rtype: str, is_flow: bool) -> None:
            self._from = _Addr(from_off)
            self._to = _Addr(to_off)
            self._rt = _RefType(rtype, is_flow)

        def getFromAddress(self) -> _Addr:
            return self._from

        def getToAddress(self) -> _Addr:
            return self._to

        def getReferenceType(self) -> _RefType:
            return self._rt

        def getOperandIndex(self) -> int:
            return 0

        def isPrimary(self) -> bool:
            return True

        def getSource(self) -> str:
            return "ANALYSIS"

    class _Block:
        def __init__(self, name: str, start: int, size: int, exec_: bool) -> None:
            self._name, self._start, self._size, self._exec = name, start, size, exec_

        def getName(self) -> str:
            return self._name

        def getStart(self) -> _Addr:
            return _Addr(self._start)

        def getSize(self) -> int:
            return self._size

        def isExecute(self) -> bool:
            return self._exec

        def isInitialized(self) -> bool:
            return True

    target_off = 0x00401000
    # 4,100 .eh_frame unwind refs (> _REF_PRE_SORT_SCAN_CAP = 4096) followed by 3 real .text call refs!
    all_to_refs = [
        *[_Ref(0x00500000 + i * 8, target_off, "DATA", False) for i in range(4_100)],
        _Ref(0x00402010, target_off, "UNCONDITIONAL_CALL", True),
        _Ref(0x00402050, target_off, "UNCONDITIONAL_CALL", True),
        _Ref(0x00402090, target_off, "UNCONDITIONAL_CALL", True),
    ]
    blocks = [
        _Block(".text", 0x00400000, 0x20000, True),
        _Block(".eh_frame", 0x00500000, 0x40000, False),
    ]
    mem = SimpleNamespace(getBlocks=lambda: blocks, getBlock=lambda _a: None)
    mgr = SimpleNamespace(getReferencesTo=lambda _a: iter(all_to_refs), getReferencesFrom=lambda _a: iter(()))
    listing_obj = SimpleNamespace(getInstructionContaining=lambda _a: None, getDefinedDataContaining=lambda _a: None)
    prog = SimpleNamespace(
        getReferenceManager=lambda: mgr,
        getListing=lambda: listing_obj,
        getMemory=lambda: mem,
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda s: _Addr(int(str(s), 16)),
        getFunctionContaining=lambda _a: object(),
    )
    ws = SimpleNamespace(get=lambda _pid: api)
    reg = ToolRegistry()
    listing.register_listing_tools(reg, ws)  # type: ignore[arg-type]
    refs_tool = {t.name: t.handler for t in reg.all_tools()}["references_list"]

    # 1) Full-scale default _REF_PRE_SORT_SCAN_CAP (4096) hit: single & batch both surface reference_scan_cap_reached!
    out_single = refs_tool("p1", address="0x401000", direction="to", limit=10, fallback_scan="never")
    assert out_single["truncated"] is True
    assert out_single["incomplete"] is True
    assert out_single["reference_scan_cap_reached"] is True
    assert "reference_scan_cap_reached" in out_single["incomplete_reasons"]

    out_batch = refs_tool("p1", addresses=["0x401000"], direction="to", limit=10, fallback_scan="never")
    item_batch = out_batch["results"]["0x401000"]
    assert item_batch["truncated"] is True
    assert item_batch["reference_scan_cap_reached"] is True
    assert out_batch["incomplete"] is True
    assert "reference_scan_cap_reached" in out_batch["incomplete_reasons"]

    # 2) Even when returned count < limit (e.g. scan cap=5, total refs=8, limit=20), truncated MUST still be True!
    small_refs = [_Ref(0x00500000 + i * 8, target_off, "DATA", False) for i in range(7)] + [
        _Ref(0x00402010, target_off, "UNCONDITIONAL_CALL", True)
    ]
    mgr_small = SimpleNamespace(getReferencesTo=lambda _a: iter(small_refs), getReferencesFrom=lambda _a: iter(()))
    prog_small = SimpleNamespace(
        getReferenceManager=lambda: mgr_small,
        getListing=lambda: listing_obj,
        getMemory=lambda: mem,
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
    )
    api_small = SimpleNamespace(
        getCurrentProgram=lambda: prog_small,
        toAddr=lambda s: _Addr(int(str(s), 16)),
        getFunctionContaining=lambda _a: object(),
    )
    reg_small = ToolRegistry()
    listing.register_listing_tools(reg_small, SimpleNamespace(get=lambda _pid: api_small))  # type: ignore[arg-type]
    refs_small = {t.name: t.handler for t in reg_small.all_tools()}["references_list"]

    monkeypatch.setattr(listing, "_REF_PRE_SORT_SCAN_CAP", 5)
    out_under_limit = refs_small("p1", address="0x401000", direction="to", limit=20, fallback_scan="never")
    assert len(out_under_limit["references"]) == 5
    assert out_under_limit["truncated"] is True
    assert out_under_limit["incomplete"] is True
    assert out_under_limit["reference_scan_cap_reached"] is True
    assert out_under_limit["incomplete_reasons"] == ["reference_scan_cap_reached"]


def test_m9_decompile_indirect_branch_scan_flags_250k_cap_and_deadline_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    normal_flow = SimpleNamespace(isJump=lambda: False, isComputed=lambda: False)
    normal_insn = SimpleNamespace(getAddress=lambda: "0x400000", getFlowType=lambda: normal_flow, getFlows=lambda: [])

    # 250,001 lightweight instructions (> _INDIRECT_JUMP_WARN_MAX_SCAN_INSNS = 250_000!)
    huge_listing = SimpleNamespace(
        getInstructions=lambda _body, _fwd: (normal_insn for _ in range(250_001))
    )
    fn_obj = SimpleNamespace(
        getName=lambda: "giant_fn",
        getEntryPoint=lambda: "0x400000",
        getBody=lambda: object(),
    )
    prog_obj = SimpleNamespace(getListing=lambda: huge_listing, getMemory=lambda: None)
    api_obj = SimpleNamespace(
        getCurrentProgram=lambda: prog_obj,
        toAddr=lambda s: s,
        getFunctionContaining=lambda _a: fn_obj,
    )
    ws = SimpleNamespace(get=lambda _pid: api_obj, resolve_objc_messages=lambda *_a, **_k: False)

    class _FakeDecompResults:
        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> Any:
            return SimpleNamespace(getC=lambda: "int giant_fn(void) { return 0; }\n")

    class _FakeDecompiler:
        def decompileFunction(self, *_a: Any) -> _FakeDecompResults:
            return _FakeDecompResults()

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda *_a, **_k: _FakeDecompiler())

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    decomp = {t.name: t.handler for t in reg.enabled_tools()}["decompile_function"]

    # 1) Exceeding 250,000 instruction cap sets indirect_branch_scan_truncated=True & warning
    out_cap = decomp("p1", "0x400000", resolve_objc=False)
    assert out_cap["indirect_branch_scan_truncated"] is True
    assert "indirect_branch_scan_truncated" in out_cap["warnings"]

    # 2) Deadline expiration mid-scan ALSO sets indirect_branch_scan_truncated=True & warning
    short_listing = SimpleNamespace(
        getInstructions=lambda _body, _fwd: (normal_insn for _ in range(2_048))
    )
    prog_deadline = SimpleNamespace(getListing=lambda: short_listing, getMemory=lambda: None)
    api_deadline = SimpleNamespace(
        getCurrentProgram=lambda: prog_deadline,
        toAddr=lambda s: s,
        getFunctionContaining=lambda _a: fn_obj,
    )
    ws_deadline = SimpleNamespace(get=lambda _pid: api_deadline, resolve_objc_messages=lambda *_a, **_k: False)
    reg_dl = ToolRegistry()
    analysis.register_analysis_tools(reg_dl, ws_deadline)  # type: ignore[arg-type]
    decomp_dl = {t.name: t.handler for t in reg_dl.enabled_tools()}["decompile_function"]

    class _ExpiringDecompiler:
        def decompileFunction(self, *_a: Any) -> _FakeDecompResults:
            nonlocal fake_now
            fake_now += 5.0  # advance past 1s deadline right as decompile finishes!
            return _FakeDecompResults()

        def dispose(self) -> None:
            pass

    fake_now = 1_000.0
    monkeypatch.setattr(time, "monotonic", lambda: fake_now)
    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda *_a, **_k: _ExpiringDecompiler())

    out_dl = decomp_dl("p1", "0x400000", timeout_seconds=1, resolve_objc=False)
    assert out_dl["indirect_branch_scan_truncated"] is True
    assert "indirect_branch_scan_truncated" in out_dl["warnings"]
