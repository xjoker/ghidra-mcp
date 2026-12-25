"""Regression tests for Ghidra Java patches, ARM64 decoders, SQLite search_index, memory_cache, and pcode_emulator."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import ollvm_radar, search_index
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.memory_cache import (
    BytePattern,
    MappedBlockMeta,
    MemoryMirror,
    _meta_path_for,
    compile_hex_pattern,
    find_byte_pattern,
    search_bytes_in_mirror,
)
from ghidra_mcp.pcode_emulator import (
    ARCH_ARM64,
    ArchProfile,
    GhidraEmulatorBackend,
    StopReason,
    _DirtyByteTracker,
    coalesce_ranges,
    emulate_function_bounded,
    exclude_interval,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, navigation
from ghidra_mcp.xref_cache import KIND_DATA, KIND_READ, KIND_WRITE, XrefCache, write_xref_cache


REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_JAVA_DIR = REPO_ROOT / "docker" / "ghidra-patch" / "ghidra" / "mcp"
OWNED_JAVA_FILES = (
    "OutlinedFunctionHelper.java",
    "FastCallGraphHelper.java",
    "FastFlowHelper.java",
    "FastIndexExporter.java",
    "Arm64ParallelConstRefEngine.java",
    "Arm64ObjcParallelResolver.java",
)


def _strip_java_comments_and_literals(src: str) -> tuple[str, list[str]]:
    """Lex Java source, verifying string/char/comment termination and balanced delimiters."""
    out: list[str] = []
    stack: list[tuple[str, int]] = []
    pairs = {"}": "{", ")": "(", "]": "["}
    errors: list[str] = []
    i, n, line = 0, len(src), 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            out.append("\n")
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            start_line = line
            i += 2
            closed = False
            while i + 1 < n:
                if src[i] == "\n":
                    line += 1
                if src[i] == "*" and src[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                errors.append(f"unclosed block comment starting at line {start_line}")
                break
            out.append(" ")
            continue
        if ch in ('"', "'"):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    errors.append(f"unclosed {quote} literal at line {start_line}")
                    break
                if c == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed and not errors:
                errors.append(f"unclosed {quote} literal at EOF from line {start_line}")
            out.append('""' if quote == '"' else "'x'")
            continue
        if ch in "{([":
            stack.append((ch, line))
        elif ch in "})]":
            if not stack or stack[-1][0] != pairs[ch]:
                errors.append(f"mismatched '{ch}' at line {line}")
            else:
                stack.pop()
        out.append(ch)
        i += 1
    for opener, ln in stack:
        errors.append(f"unclosed '{opener}' from line {ln}")
    return "".join(out), errors


# ---------------------------------------------------------------------------
# 1. Java Patch Governance, Delimiter/Lexical Verification & Public API Check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", OWNED_JAVA_FILES)
def test_java_patches_have_balanced_syntax_and_public_ghidra_imports(filename: str) -> None:
    path = MCP_JAVA_DIR / filename
    assert path.is_file(), f"missing {path}"
    raw = path.read_text(encoding="utf-8")
    cleaned, errors = _strip_java_comments_and_literals(raw)
    assert errors == [], f"{filename} syntax/delimiter errors: {errors}"
    assert "package ghidra.mcp;" in cleaned

    imports = re.findall(r"^\s*import\s+([A-Za-z0-9_.*]+)\s*;", cleaned, re.MULTILINE)
    assert imports
    forbidden = (
        "java.lang.reflect.",
        "sun.",
        "jdk.internal.",
        "db.buffers.",
        "ghidra.program.database.",
    )
    for imp in imports:
        assert not imp.startswith(forbidden), f"{filename} has forbidden import {imp}"
    assert "setAccessible(" not in cleaned


# ---------------------------------------------------------------------------
# 2. MED-08: OutlinedFunctionHelper rejects computed & out-of-body jumps
# ---------------------------------------------------------------------------


def test_med08_outlined_function_helper_rejects_external_and_computed_jumps() -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "OutlinedFunctionHelper.java").read_text("utf-8"))
    assert "hasExternalJump" in src
    assert "flow.isJump()" in src
    assert "flow.isComputed()" in src
    assert "!body.contains(target)" in src
    assert "!hasCalls && !hasExternalJump" in src


# ---------------------------------------------------------------------------
# 3. w2-M2 & w2-M3: FastCallGraphHelper contract + call_graph Python wiring
# ---------------------------------------------------------------------------


def test_w2_m3_fast_call_graph_helper_java_directional_bfs_and_null_not_found() -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "FastCallGraphHelper.java").read_text("utf-8"))
    assert "emptyResultJson" not in src
    assert "TaskMonitor monitor" in src
    assert "effMonitor.isCancelled()" in src
    assert "curr.func.getCallingFunctions(effMonitor)" in src
    assert "curr.func.getCalledFunctions(effMonitor)" in src

    # Ensure Callers BFS block + helper only call getCallingFunctions and Callees BFS block only calls getCalledFunctions.
    incoming_idx = src.index("collectIncomingCallers(")
    callers_idx = src.index("if (includeCallers && maxDepth > 0)")
    callees_idx = src.index("if (includeCallees && maxDepth > 0)")
    incoming_helper_section = src[incoming_idx:callers_idx]
    callers_section = src[callers_idx:callees_idx]
    callees_section = src[callees_idx:]
    assert "getCallingFunctions(effMonitor)" in incoming_helper_section
    assert "getCalledFunctions" not in incoming_helper_section
    assert "collectIncomingCallers(" in callers_section
    assert "getCalledFunctions" not in callers_section
    assert "getCalledFunctions(effMonitor)" in callees_section
    assert "getCallingFunctions" not in callees_section
    assert "collectIncomingCallers" not in callees_section


def test_w2_m2_m3_call_graph_wires_java_helper_prevents_sibling_leakage_and_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _StrictFn:
        def __init__(self, name: str, entry: str, *, allow_python: bool = False) -> None:
            self._name = name
            self._entry = entry
            self.allow_python = allow_python
            self.callers: list[_StrictFn] = []
            self.callees: list[_StrictFn] = []

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> str:
            return self._entry

        def getCallingFunctions(self, _m: Any) -> list[_StrictFn]:
            if not self.allow_python:
                raise AssertionError("Python getCallingFunctions should not run when FastCallGraphHelper succeeds")
            return list(self.callers)

        def getCalledFunctions(self, _m: Any) -> list[_StrictFn]:
            if not self.allow_python:
                raise AssertionError("Python getCalledFunctions should not run when FastCallGraphHelper succeeds")
            return list(self.callees)

    root_fn = _StrictFn("root_fn", "00401000", allow_python=False)
    py_caller = _StrictFn("py_caller", "00400500", allow_python=True)
    py_callee = _StrictFn("py_callee", "00402000", allow_python=True)
    root_fn.callers = [py_caller]
    root_fn.callees = [py_callee]

    prog = object()
    monitors_cancelled: list[bool] = []

    class _FakeMonitor:
        def cancel(self) -> None:
            monitors_cancelled.append(True)

    class _API:
        def getCurrentProgram(self) -> Any:
            return prog

        def toAddr(self, addr: str) -> str:
            return addr

        def getFunctionContaining(self, addr: str) -> _StrictFn | None:
            return root_fn if addr == "00401000" else None

    ws = SimpleNamespace(
        get=lambda _pid: _API(),
        runtime=SimpleNamespace(pyghidra=SimpleNamespace(task_monitor=lambda _to: _FakeMonitor())),
    )
    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    cg = {t.name: t.handler for t in reg.enabled_tools()}["call_graph"]

    # 1. Java helper succeeds (directional payload with depth=2) -> used directly, monitor cancelled!
    seen_calls: list[tuple[Any, ...]] = []
    java_payload = {
        "root": "00401000",
        "callers": [
            {"name": "caller_d1", "entry_point": "00400900", "depth": 1},
            {"name": "caller_d2", "entry_point": "00400800", "depth": 2},
        ],
        "callees": [
            {"name": "callee_d1", "entry_point": "00401100", "depth": 1},
            {"name": "callee_d2", "entry_point": "00401200", "depth": 2},
        ],
        "callers_truncated": False,
        "callees_truncated": True,
    }
    helper = SimpleNamespace(
        collectCallGraphJson=lambda *args: (seen_calls.append(args) or json.dumps(java_payload))
    )
    monkeypatch.setitem(
        sys.modules,
        "jpype",
        SimpleNamespace(
            isJVMStarted=lambda: True,
            JClass=lambda name: helper if name == "ghidra.mcp.FastCallGraphHelper" else (_ for _ in ()).throw(RuntimeError(name)),
        ),
    )

    res = cg("p1", "00401000", direction="both", depth=2, limit=10)
    assert res == {
        "function": {"name": "root_fn", "entry_point": "00401000"},
        "callers": [
            {"name": "caller_d1", "entry_point": "00400900", "depth": 1},
            {"name": "caller_d2", "entry_point": "00400800", "depth": 2},
        ],
        "callees": [
            {"name": "callee_d1", "entry_point": "00401100", "depth": 1},
            {"name": "callee_d2", "entry_point": "00401200", "depth": 2},
        ],
        "callers_truncated": False,
        "callees_truncated": True,
        "depth": 2,
    }
    assert len(seen_calls) == 1 and len(seen_calls[0]) == 7
    assert monitors_cancelled == [True]

    # 2. Legacy {root, nodes, edges} graph containing a sibling (caller -> sibling):
    #    directional reconstruction must NEVER leak sibling into callers OR callees!
    legacy_with_sibling = {
        "root": "00401000",
        "nodes": [
            {"address": "00401000", "name": "root_fn", "depth": 0},
            {"address": "00400900", "name": "caller_d1", "depth": 1},
            {"address": "00409999", "name": "leaked_sibling", "depth": 2},
            {"address": "00401100", "name": "callee_d1", "depth": 1},
        ],
        "edges": [
            {"from": "00400900", "to": "00401000", "kind": "call", "depth": 1},
            {"from": "00400900", "to": "00409999", "kind": "call", "depth": 2},
            {"from": "00401000", "to": "00401100", "kind": "call", "depth": 1},
        ],
        "truncated": False,
    }
    helper.collectCallGraphJson = lambda *_args: json.dumps(legacy_with_sibling)
    res_legacy = cg("p1", "00401000", direction="both", depth=2, limit=10)
    assert [c["name"] for c in res_legacy["callers"]] == ["caller_d1"]
    assert [c["name"] for c in res_legacy["callees"]] == ["callee_d1"]

    # 3. Java helper returns null (root not found / cancelled) -> Python fallback runs!
    root_fn.allow_python = True
    helper.collectCallGraphJson = lambda *_args: None
    res_fb = cg("p1", "00401000", direction="both", depth=1)
    assert res_fb["callers"] == [{"name": "py_caller", "entry_point": "00400500"}]
    assert res_fb["callees"] == [{"name": "py_callee", "entry_point": "00402000"}]


# ---------------------------------------------------------------------------
# 4. w7p-java H1, H2, M1: ARM64 PAC BLRAA/BLRAB, Store Forms, ObjC Clobber & KIND_DATA Escape
# ---------------------------------------------------------------------------


def _java_is_indirect_call(w: int) -> bool:
    """Exact mirror of isIndirectCall(int w) in Arm64ParallelConstRefEngine & Arm64ObjcParallelResolver."""
    w &= 0xFFFFFFFF
    return (
        (w & 0xFFFFFC1F) == 0xD63F0000
        or (w & 0xFFFFF81F) == 0xD63F081F
        or (w & 0xFFFFF800) == 0xD73F0800
    )


def test_w7p_m1_arm64_pac_indirect_call_mask_matches_all_blr_variants() -> None:
    for fname in ("Arm64ParallelConstRefEngine.java", "Arm64ObjcParallelResolver.java"):
        src = (MCP_JAVA_DIR / fname).read_text("utf-8")
        assert "(w & 0xFEFFF800) == 0xD63F0000" not in src
        assert "(w & 0xFFFFFC1F) == 0xD63F0000" in src
        assert "(w & 0xFFFFF81F) == 0xD63F081F" in src
        assert "(w & 0xFFFFF800) == 0xD73F0800" in src

    # Must match BLR, BLRAAZ, BLRABZ, BLRAA, BLRAB
    for call_word in (
        0xD63F0100,  # BLR X8
        0xD63F091F,  # BLRAAZ X8
        0xD63F0D1F,  # BLRABZ X8
        0xD73F0909,  # BLRAA X8, X9
        0xD73F0D1F,  # BLRAB X8, SP
    ):
        assert _java_is_indirect_call(call_word) is True, f"missed indirect call 0x{call_word:08x}"

    # Must NOT match BR, BRAA, BRAB, RET, RETAA, RETAB
    for non_call in (
        0xD61F0100,  # BR X8
        0xD71F0909,  # BRAA X8, X9
        0xD71F0D09,  # BRAB X8, X9
        0xD65F03C0,  # RET
        0xD65F0BFF,  # RETAA
        0xD65F0FFF,  # RETAB
    ):
        assert _java_is_indirect_call(non_call) is False, f"false positive on 0x{non_call:08x}"

    # ollvm_radar also counts BLRAA/BLRAB/BLRAAZ/BLRABZ in call_count
    code = struct.pack("<5I", 0xD63F0100, 0xD63F091F, 0xD63F0D1F, 0xD73F0909, 0xD73F0D1F)
    mv = memoryview(code).cast("I")
    try:
        finding = ollvm_radar._scan_arm64_function_words(mv, entry=0x1000, end=0x1014, name="pac_fn", bss_guard_addrs=())
    finally:
        mv.release()
    assert finding.call_count == 5


def test_w7p_h1_const_ref_engine_covers_all_arm64_store_forms_and_radar_rejects_kind_data_escapes(
    tmp_path: Path,
) -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "Arm64ParallelConstRefEngine.java").read_text("utf-8"))
    # Verify dedicated decoders for STP/STNP/STGP, STLUR, STUR/pre/post-index, LSE atomics, reg-offset STR, and STLR/STXR/CAS/CASP
    for required_mask in (
        "(w & 0x3A000000) == 0x28000000",  # STP / LDP
        "(w & 0x3F200C00) == 0x19000000",  # STLUR / LDAPUR
        "(w & 0x3B200000) == 0x38000000",  # STUR / pre-index / post-index
        "(w & 0x3F200C00) == 0x38200000",  # LSE atomics (STADD/LDADD/SWP/...)
        "(w & 0x00000C00) == 0x00000800",  # Register-offset STR / LDR
        "(w & 0x3F000000) == 0x08000000",  # STLR / STXR / STLXR / CAS / CASP
    ):
        assert required_mask in src, f"missing store decoder {required_mask}"

    # Verify ollvm_radar.find_zero_write_bss_guards disqualifies globals with KIND_DATA escape!
    bss_start, bss_end = 0x200000, 0x201000
    true_guard = 0x200010     # 6 KIND_READ, 0 KIND_WRITE, 0 KIND_DATA -> valid guard
    escaped_guard = 0x200020  # 6 KIND_READ, 0 KIND_WRITE, 1 KIND_DATA (&g passed to init(&g)) -> MUST BE REJECTED
    written_guard = 0x200030  # 6 KIND_READ, 1 KIND_WRITE -> MUST BE REJECTED

    edges = [
        *[(0x1000 + i * 4, true_guard, KIND_READ) for i in range(6)],
        *[(0x1100 + i * 4, escaped_guard, KIND_READ) for i in range(6)],
        (0x1200, escaped_guard, KIND_DATA),
        *[(0x1300 + i * 4, written_guard, KIND_READ) for i in range(6)],
        (0x1400, written_guard, KIND_WRITE),
    ]
    xrf_path = tmp_path / "h1.mcp_xrefs.bin"
    write_xref_cache(xrf_path, edges)
    with XrefCache(xrf_path) as cache:
        report = ollvm_radar.find_zero_write_bss_guards(
            cache,
            bss_ranges=[(bss_start, bss_end, ".bss")],
            functions=[(0x1000, 0x1500, "fn")],
            min_reads=5,
        )
    assert [g.address for g in report.guards] == [true_guard]


def test_w7p_h1_arm64_store_encodings_match_const_ref_engine_decoders() -> None:
    """Bit-exact check of real A64 machine words against Arm64ParallelConstRefEngine store decoders."""

    def _classify_store_offsets(w: int, rn_val: int) -> list[int]:
        w &= 0xFFFFFFFF
        # 4. Unsigned-offset STR
        if (w & 0x3B000000) == 0x39000000:
            size, v, opc = (w >> 30) & 3, (w >> 26) & 1, (w >> 22) & 3
            if v == 0 and size == 3 and opc == 2:
                return []
            is_store = (opc == 0) if v == 0 else ((opc & 1) == 0)
            if not is_store:
                return []
            scale = 16 if (v == 1 and size == 0 and (opc & 2) != 0) else (1 << size)
            return [rn_val + ((w >> 10) & 0xFFF) * scale]
        # 4b. STP / STNP / STGP
        if (w & 0x3A000000) == 0x28000000:
            opc, v, mode, is_load = (w >> 30) & 3, (w >> 26) & 1, (w >> 23) & 3, ((w >> 22) & 1) != 0
            if opc == 3 or is_load:
                return []
            shift = (2 + opc) if v == 1 else (2 if opc == 0 else (4 if opc == 1 else 3))
            raw7 = (w >> 15) & 0x7F
            simm7 = raw7 - 0x80 if (raw7 & 0x40) else raw7
            offset = simm7 << shift
            mem_addr = rn_val if mode == 1 else (rn_val + offset)
            is_stgp = v == 0 and opc == 1
            return [mem_addr] if is_stgp else [mem_addr, mem_addr + (1 << shift)]
        # 4c. STLUR
        if (w & 0x3F200C00) == 0x19000000:
            if ((w >> 22) & 3) != 0:
                return []
            raw9 = (w >> 12) & 0x1FF
            simm9 = raw9 - 0x200 if (raw9 & 0x100) else raw9
            return [rn_val + simm9]
        # 4d. STUR / pre-index / post-index / STTR
        if (w & 0x3B200000) == 0x38000000:
            size, v, opc, op2 = (w >> 30) & 3, (w >> 26) & 1, (w >> 22) & 3, (w >> 10) & 3
            if v == 0 and size == 3 and opc == 2 and op2 == 0:
                return []
            is_store = (opc == 0) if v == 0 else ((opc & 1) == 0)
            if not is_store:
                return []
            raw9 = (w >> 12) & 0x1FF
            simm9 = raw9 - 0x200 if (raw9 & 0x100) else raw9
            return [rn_val if op2 == 1 else (rn_val + simm9)]
        # 4e. LSE Atomics (excluding LDAPR)
        if (w & 0x3F200C00) == 0x38200000:
            return [] if (w & 0x3FFFFC00) == 0x38BFC000 else [rn_val]
        # 4f. Register-offset STR
        if (w & 0x3B200C00) == 0x38200800:
            size, v, opc = (w >> 30) & 3, (w >> 26) & 1, (w >> 22) & 3
            if v == 0 and size == 3 and opc == 2:
                return []
            is_store = (opc == 0) if v == 0 else ((opc & 1) == 0)
            return [rn_val] if is_store else []
        # 4g. STLR / STXR / STLXR / STXP / STLXP / CAS / CASP
        if (w & 0x3F000000) == 0x08000000:
            size, o2, l_bit, o1 = (w >> 30) & 3, (w >> 23) & 1, (w >> 22) & 1, (w >> 21) & 1
            is_cas = o2 == 1 and o1 == 1
            is_casp = ((w >> 31) & 1) == 0 and o2 == 0 and o1 == 1
            if not (is_cas or is_casp or l_bit == 0):
                return []
            is_pair = is_casp or (not is_cas and o1 == 1)
            if not is_pair:
                return [rn_val]
            elem = (4 << (size & 1)) if is_casp else (1 << size)
            return [rn_val, rn_val + elem]
        return []

    base = 0x200040
    assert _classify_store_offsets(0xB9000109, base) == [base]               # STR W9, [X8]
    assert _classify_store_offsets(0x29002509, base) == [base, base + 4]     # STP W9, W9, [X8] (both pair slots!)
    assert _classify_store_offsets(0xA9012509, base) == [base + 16, base + 24]  # STP X9, X9, [X8, #16]
    assert _classify_store_offsets(0xB8004109, base) == [base + 4]           # STUR W9, [X8, #4]
    assert _classify_store_offsets(0xB8004D09, base) == [base + 4]           # STR W9, [X8, #4]! (pre-index)
    assert _classify_store_offsets(0xB8004509, base) == [base]               # STR W9, [X8], #4 (post-index)
    assert _classify_store_offsets(0x99004109, base) == [base + 4]           # STLUR W9, [X8, #4]
    assert _classify_store_offsets(0x889FFC00 | (8 << 5) | 9, base) == [base]  # STLR W9, [X8]
    assert _classify_store_offsets(0x880A7D09, base) == [base]               # STXR W10, W9, [X8]
    assert _classify_store_offsets(0x882A7D09, base) == [base, base + 4]     # STXP W10, W9, W9, [X8]
    assert _classify_store_offsets(0x88EA7D09, base) == [base]               # CASAL W10, W9, [X8]
    assert _classify_store_offsets(0x082A7D08, base) == [base, base + 4]     # CASP W10, W11, W8, W9, [X8]
    assert _classify_store_offsets(0xB82A7909, base) == [base]               # STR W9, [X8, X10, LSL #2]
    assert _classify_store_offsets(0xB829011F, base) == [base]               # STADD W9, [X8]
    assert _classify_store_offsets(0xF8298100, base) == [base]               # SWP X9, X0, [X8]
    assert _classify_store_offsets(0xB8BFC100, base) == []                   # LDAPR W0, [X8] (pure load, NOT write)


def test_w7p_h2_objc_parallel_resolver_clobbers_unhandled_gpr_writes() -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "Arm64ObjcParallelResolver.java").read_text("utf-8"))
    assert "invalidateUnhandledGprWrites(w, regState, regSel);" in src
    assert "collectLocalBranchTargets(bb, insnCount)" in src
    assert "size == 3 && opc == 1" in src  # Only 64-bit LDR accepted for __objc_selrefs

    # Verify our Java GPR write predicate accurately distinguishes GPR writes from FP-only writes:
    def _clobbers_reg_1(w: int) -> bool:
        w &= 0xFFFFFFFF
        if (w & 0x1C000000) == 0x10000000:
            return (w & 0x1F) == 1
        if (w & 0x0E000000) == 0x0A000000:
            return (w & 0x1FE00000) != 0x1A400000 and (w & 0x1F) == 1
        if (w & 0xFFD00000) == 0xD5300000:
            return (w & 0x1F) == 1
        if (w & 0x5F20FC00) == 0x1E200000:
            op = (w >> 16) & 0x7
            if op in (0, 1, 4, 5) or (op == 6 and ((w >> 19) & 0x3) <= 1):
                return (w & 0x1F) == 1
            return False
        if (w & 0x3A000000) == 0x28000000 and ((w >> 26) & 1) == 0 and ((w >> 22) & 1) == 1:
            return (w & 0x1F) == 1 or ((w >> 10) & 0x1F) == 1
        if (w & 0x3B200000) == 0x38000000 and ((w >> 26) & 1) == 0 and ((w >> 22) & 3) != 0:
            return (w & 0x1F) == 1
        return False

    assert _clobbers_reg_1(0xA94007E0) is True   # LDP X0, X1, [SP] -> clobbers Rt2 = X1!
    assert _clobbers_reg_1(0xF84003E1) is True   # LDUR X1, [SP] -> clobbers X1!
    assert _clobbers_reg_1(0xD2800021) is True   # MOVZ X1, #1 -> clobbers X1!
    assert _clobbers_reg_1(0x9A830041) is True   # CSEL X1, X2, X3, EQ -> clobbers X1!
    assert _clobbers_reg_1(0x9B037C41) is True   # MUL X1, X2, X3 -> clobbers X1!
    assert _clobbers_reg_1(0x2A0203E1) is True   # MOV W1, W2 -> clobbers X1!
    assert _clobbers_reg_1(0x9E660001) is True   # FMOV X1, D0 -> clobbers X1!
    assert _clobbers_reg_1(0x1E621001) is False  # FMOV D1, #0.5 -> writes FP D1, preserves X1!
    assert _clobbers_reg_1(0xFA430841) is False  # CCMP X2, X3, #1, EQ -> nzcv=1, preserves X1!


# ---------------------------------------------------------------------------
# 5. w7p-java H3: FastFlowHelper checks jumps before ft.isTerminal()
# ---------------------------------------------------------------------------


def test_w7p_h3_fast_flow_helper_checks_jumps_before_terminal() -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "FastFlowHelper.java").read_text("utf-8"))
    fn_start = src.index("isSmallNoReturnWrapper(")
    fn_end = src.index("applyFastTailCalls(", fn_start)
    body = src[fn_start:fn_end]

    jump_pos = body.index("if (ft.isJump())")
    call_pos = body.index("if (ft.isCall())")
    term_pos = body.index("if (ft.isTerminal())")
    assert jump_pos < call_pos < term_pos
    assert "FlowOverride.CALL_RETURN" in body

    # Behavioural simulation of isSmallNoReturnWrapper on `cbz x0, F; b real_impl; F: bl abort`
    def _sim_is_small_noreturn(insns: list[dict[str, Any]], body_addrs: set[int], noreturn_fns: set[int]) -> bool:
        nr_calls = 0
        for ins in insns:
            if ins.get("computed"):
                return False
            if ins.get("jump"):
                flows = ins.get("flows") or []
                if not flows:
                    return False
                for t in flows:
                    if t not in body_addrs:
                        if t not in noreturn_fns:
                            return False
                        if ins.get("unconditional"):
                            nr_calls += 1
                ft_addr = ins.get("fallthrough")
                if ft_addr is not None and ft_addr not in body_addrs:
                    return False
                continue
            if ins.get("call"):
                flows = ins.get("flows") or []
                target_nr = len(flows) == 1 and flows[0] in noreturn_fns
                if target_nr:
                    nr_calls += 1
                else:
                    if ins.get("terminal") or ins.get("call_return_override"):
                        return False
                    ft_addr = ins.get("fallthrough")
                    if ft_addr is not None and ft_addr not in body_addrs:
                        return False
                continue
            if ins.get("terminal"):
                mn = str(ins.get("mnem", "")).lower()
                if not mn.startswith(("brk", "udf", "ud2", "hlt")):
                    return False
        return nr_calls > 0

    # Returning branch `b real_impl` (0x9000 not in noreturn_fns) MUST be rejected!
    assert (
        _sim_is_small_noreturn(
            [
                {"jump": True, "unconditional": False, "flows": [0x1008], "fallthrough": 0x1004},
                {"jump": True, "unconditional": True, "flows": [0x9000], "fallthrough": None},
                {"call": True, "flows": [0xDEAD], "fallthrough": None},
            ],
            body_addrs={0x1000, 0x1004, 0x1008},
            noreturn_fns={0xDEAD},
        )
        is False
    )
    # True noreturn wrapper where all external exits target noreturn functions MUST be accepted!
    assert (
        _sim_is_small_noreturn(
            [
                {"jump": True, "unconditional": False, "flows": [0x1008], "fallthrough": 0x1004},
                {"jump": True, "unconditional": True, "flows": [0xBEEF], "fallthrough": None},
                {"call": True, "flows": [0xDEAD], "fallthrough": None},
            ],
            body_addrs={0x1000, 0x1004, 0x1008},
            noreturn_fns={0xDEAD, 0xBEEF},
        )
        is True
    )


# ---------------------------------------------------------------------------
# 6. w7p-java H4 & H5: FastIndexExporter RX blocks & search_index schema migration
# ---------------------------------------------------------------------------


def test_w7p_h4_fast_index_exporter_includes_executable_initialized_blocks() -> None:
    src, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "FastIndexExporter.java").read_text("utf-8"))
    export_strings_body = src[src.index("public static long exportStrings(") :]
    assert "!block.isExecute()" not in export_strings_body
    assert "block.isInitialized()" in export_strings_body


def test_w7p_h5_search_index_schema_mismatch_drops_old_domains_and_resets_built_flags(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "stale_schema.mcp_index.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany(
            "INSERT INTO _meta(key, value) VALUES (?, ?)",
            [
                ("schema_version", "1"),
                ("built", "1"),
                ("symbols_built", "1"),
                ("symbol_count", "99"),
                ("strings_built", "1"),
                ("string_count", "42"),
                ("objc_impls_built", "1"),
            ],
        )
        # Old schema symbols table intentionally lacks the modern `is_auto_hex` column!
        conn.execute("CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL)")
        conn.execute("INSERT INTO symbols(name, address) VALUES ('legacy_sym', '00401000')")
        conn.execute("CREATE TABLE strings (id INTEGER PRIMARY KEY, address TEXT NOT NULL, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE objc_selector_impls (id INTEGER PRIMARY KEY, selector TEXT NOT NULL)")
        conn.commit()
    finally:
        conn.close()

    fn_tsv = tmp_path / "functions.tsv"
    fn_tsv.write_text("00401000\tmodern_fn\t0\t0\tint modern_fn(void)\n", encoding="utf-8")

    count = search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=fn_tsv)
    assert count == 1

    assert search_index._is_domain_ready(db_path, "functions", 1) is True
    assert search_index._is_domain_ready(db_path, "symbols", None) is False
    assert search_index._is_domain_ready(db_path, "strings", None) is False
    assert search_index.has_objc_selector_impls(db_path) is False

    meta = search_index._read_meta(db_path)
    assert meta is not None
    assert meta["schema_version"] == search_index._SCHEMA_VERSION
    assert meta["functions_built"] == "1"
    assert meta["symbols_built"] == "0"
    assert meta["strings_built"] == "0"
    assert meta["objc_impls_built"] == "0"
    assert meta["built"] == "0"

    check_conn = sqlite3.connect(str(db_path))
    try:
        tables = {
            r[0]
            for r in check_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        check_conn.close()
    assert "functions" in tables
    assert "symbols" not in tables
    assert "strings" not in tables
    assert "objc_selector_impls" not in tables
    assert search_index.query_functions(db_path, offset=0, limit=10, contains="modern") == [
        {
            "name": "modern_fn",
            "entry_point": "00401000",
            "signature": "int modern_fn(void)",
            "external": False,
            "thunk": False,
        }
    ]


def test_w7p_h5_save_objc_selector_impls_also_migrates_old_schema_db(tmp_path: Path) -> None:
    db_path = tmp_path / "stale_objc.mcp_index.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.executemany(
            "INSERT INTO _meta(key, value) VALUES (?, ?)",
            [("schema_version", "1"), ("functions_built", "1"), ("built", "1")],
        )
        conn.execute("CREATE TABLE functions (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        conn.commit()
    finally:
        conn.close()

    saved = search_index.save_objc_selector_impls(
        db_path,
        {"initWithKey:": ({"class": "Vault", "kind": "instance", "address": "0x100004000"},)},
    )
    assert saved == 1
    assert search_index.has_objc_selector_impls(db_path) is True
    assert search_index._is_domain_ready(db_path, "functions", None) is False


# ---------------------------------------------------------------------------
# 7. w2-H2 & w2-M1: memory_cache nibble-only acceleration & block-start resume
# ---------------------------------------------------------------------------


def test_w2_m1_truncated_search_resumes_without_skipping_next_block_start(tmp_path: Path) -> None:
    blk0 = b"\x00" * 5
    blk1 = b"\xde\xad\xbe\xef" + b"\x00" * 8
    bin_path = tmp_path / "resume.mcp_mem.bin"
    bin_path.write_bytes(blk0 + blk1)
    meta_path = _meta_path_for(bin_path)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (
            MappedBlockMeta("00001000", len(blk0), 0),
            MappedBlockMeta("00002000", len(blk1), len(blk0)),
        ),
        len(blk0) + len(blk1),
    )
    try:
        for pat in (b"\xde\xad\xbe\xef", compile_hex_pattern("de ?? be ef")):
            # scan_limit=6 scans 5 bytes of blk0 and leaves rem=1 (< pat_len=4) entering blk1!
            page1 = search_bytes_in_mirror(mirror, pat, start_address=None, max_results=10, scan_limit=6)
            assert page1 is not None
            assert page1["matches"] == []
            assert page1["truncated"] is True
            assert page1["truncated_reason"] == "scan_limit"
            assert page1["next_address"] == "00002000"

            page2 = search_bytes_in_mirror(
                mirror, pat, start_address=str(page1["next_address"]), max_results=10, scan_limit=16
            )
            assert page2 is not None
            assert page2["matches"] == ["00002000"]
            assert page2["truncated"] is False
    finally:
        mirror.close()


def test_w2_h2_unanchored_nibble_only_fast_scan_adversarial_and_cancellation() -> None:
    # 1. Sparse 16 MiB buffer with match near the end completes rapidly via LUT + memchr
    size = 16 * 1024 * 1024
    buf = bytearray(b"\x00\xff" * (size // 2))
    target_pos = size - 32
    buf[target_pos : target_pos + 4] = b"\x77\x4c\x99\x3f"
    pat = compile_hex_pattern("?? 4? ?? ?f")
    assert pat.anchor == b""
    assert len(pat.nibble_pivot_lut) == 256

    t0 = time.perf_counter()
    found = find_byte_pattern(bytes(buf), pat, 0, len(buf))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert found == target_pos
    assert elapsed_ms < 500.0, f"16 MiB nibble scan took too long: {elapsed_ms:.1f}ms"

    # 2. Adversarial dense false-hit buffer triggers C regex fallback cleanly
    adv = b"\x40" * 100_000 + b"\x4a\x3f"
    pat_dense = compile_hex_pattern("4? ?f")
    assert find_byte_pattern(adv, pat_dense, 0, len(adv)) == 100_000

    # 3. Manually constructed BytePattern (empty nibble_pivot_lut) still works
    manual = BytePattern(length=2, exact=None, anchor=b"", anchor_offset=0, checks=(), mask_checks=((0, 0xF0, 0x40), (1, 0x0F, 0x0F)))
    assert find_byte_pattern(b"\x00\x4b\x2f\x00", manual, 0, 4) == 1

    # 4. Pre-set cancel_event stops immediately without scanning
    cancel = threading.Event()
    cancel.set()
    assert find_byte_pattern(bytes(buf), pat, 0, len(buf), cancel_event=cancel) == -1


# ---------------------------------------------------------------------------
# 8. w2-L1: tools/navigation.py does not cache None on transient errors
# ---------------------------------------------------------------------------


def test_w2_l1_navigation_chained_fixup_context_does_not_cache_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import objc_chained

    navigation._FIXUP_CTX_CACHE.clear()
    ws = object()
    attempts = 0
    sentinel_ctx = SimpleNamespace(pointer_format=None, segment_formats=())

    def _flaky_builder(_prog: Any, *, api: Any = None, mirror: Any = None) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient mirror read error")
        if attempts == 2:
            return None
        return sentinel_ctx

    monkeypatch.setattr(objc_chained, "build_context_from_program", _flaky_builder)

    assert navigation._chained_fixup_context(ws, "prog-transient", None, None, None) is None
    assert navigation._chained_fixup_context(ws, "prog-transient", None, None, None) is None
    assert (id(ws), "prog-transient", 0) not in navigation._FIXUP_CTX_CACHE

    assert navigation._chained_fixup_context(ws, "prog-transient", None, None, None) is sentinel_ctx
    assert navigation._chained_fixup_context(ws, "prog-transient", None, None, None) is sentinel_ctx
    assert attempts == 3


# ---------------------------------------------------------------------------
# 9. w7p-java M13b: pcode_emulator incremental dirty-byte tracking
# ---------------------------------------------------------------------------


def test_w7p_m13b_dirty_byte_tracker_matches_coalesce_and_exclude_exact() -> None:
    stack_base, stack_end = 0x7000_0000, 0x7001_0000
    writes = [
        (0x200010, 8),
        (0x200000, 4),
        (0x200004, 8),             # extends to [0x200000, 0x20000c) (12) + [0x200010, 0x200018) (8) = 20
        (0x200002, 4),             # subset overwrite -> still 20
        (stack_base + 0x100, 32),  # purely inside stack
        (stack_base - 8, 24),      # straddles stack start -> 8 bytes outside stack
        (stack_end - 8, 20),       # straddles stack end -> 12 bytes outside stack
    ]
    tracker_excl = _DirtyByteTracker(stack_base, stack_end, include_stack=False)
    tracker_incl = _DirtyByteTracker(stack_base, stack_end, include_stack=True)
    for s, ln in writes:
        tracker_excl.add_range(s, ln)
        tracker_incl.add_range(s, ln)

    expected_excl = sum(n for _, n in exclude_interval(coalesce_ranges(writes), stack_base, stack_end))
    expected_incl = sum(n for _, n in coalesce_ranges(writes))
    assert tracker_excl.total_bytes == expected_excl == 20 + 8 + 12
    assert tracker_incl.total_bytes == expected_incl

    # Now bridge the 4-byte gap [0x20000c, 0x200010) -> merges two intervals into [0x200000, 0x200018) = 24
    tracker_excl.add_range(0x20000A, 8)
    assert tracker_excl.total_bytes == 24 + 8 + 12


def test_w7p_m13b_emulate_scattered_writes_avoids_per_step_range_recomputation() -> None:
    class _CountingBackend:
        def __init__(self, total_steps: int) -> None:
            self._arch: ArchProfile = ARCH_ARM64
            self.regs: dict[str, int] = {"pc": 0x1000}
            self.mem: dict[int, int] = {}
            self._written_ranges: list[tuple[int, int]] = []
            self.get_written_ranges_calls = 0
            self._step_idx = 0
            self._total_steps = total_steps

        @property
        def arch_profile(self) -> ArchProfile:
            return self._arch

        def read_register(self, name: str) -> int:
            return self.regs.get(name, 0)

        def write_register(self, name: str, value: int) -> None:
            self.regs[name] = int(value)

        def set_context_register(self, name: str, value: int, address: int | None = None) -> None:
            self.regs[name] = int(value)

        def get_pc(self) -> int:
            return self.regs.get("pc", 0)

        def set_pc(self, address: int) -> None:
            self.regs["pc"] = int(address)

        def read_memory(self, address: int, length: int) -> bytes:
            return bytes(self.mem.get(address + i, 0) for i in range(length))

        def write_memory(self, address: int, data: bytes) -> None:
            for i, b in enumerate(data):
                self.mem[address + i] = b
            if data:
                self._written_ranges.append((address, len(data)))

        def step(self) -> bool:
            # Scattered 4-byte writes spaced 16 bytes apart so ranges never coalesce!
            addr = 0x50_0000 + self._step_idx * 16
            self.write_memory(addr, b"ABCD")
            self._step_idx += 1
            if self._step_idx >= self._total_steps:
                self.regs["pc"] = self.regs["x30"]
            return True

        def get_last_error(self) -> str | None:
            return None

        def is_address_mapped(self, _address: int) -> bool:
            return True

        def resolve_external(self, _address: int) -> tuple[bool, str | None]:
            return False, None

        def get_written_ranges(self) -> list[tuple[int, int]]:
            self.get_written_ranges_calls += 1
            return list(self._written_ranges)

        def read_original_memory(self, _address: int, _length: int) -> bytes | None:
            return None

        def dispose(self) -> None:
            pass

    backend = _CountingBackend(total_steps=2000)
    res = emulate_function_bounded(0x1000, backend=backend, max_steps=5000, max_dirty_bytes=100_000)
    assert res.stop_reason is StopReason.RETURNED
    assert res.steps == 2000
    assert res.total_dirty_bytes == 2000 * 4
    # Incremental tracking during the 2000-step loop never calls get_written_ranges();
    # it is called only once at the end inside _build_dirty_regions!
    assert backend.get_written_ranges_calls == 1

    # Also verify GhidraEmulatorBackend.get_dirty_byte_count O(1) AddressSetView fast path
    class _FastAddrSet:
        def __init__(self, total: int, stack_overlap: int) -> None:
            self._total = total
            self._stack_overlap = stack_overlap
            self.range_iter_calls = 0

        def getNumAddresses(self) -> int:
            return self._total

        def intersectRange(self, _lo: Any, _hi: Any) -> Any:
            return SimpleNamespace(getNumAddresses=lambda: self._stack_overlap)

        def getAddressRanges(self) -> list[Any]:
            self.range_iter_calls += 1
            return []

    fast_set = _FastAddrSet(total=1024, stack_overlap=256)
    fake_prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: SimpleNamespace(isBigEndian=lambda: False),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getName=lambda: "ram", getAddress=lambda off: off)
        ),
    )
    g_backend = GhidraEmulatorBackend(
        fake_prog,
        helper_factory=lambda _p: SimpleNamespace(
            enableMemoryWriteTracking=lambda _e: None,
            getTrackedMemoryWriteSet=lambda: fast_set,
        ),
    )
    assert g_backend.get_dirty_byte_count(0x7000, 0x8000, include_stack=False) == 768
    assert g_backend.get_dirty_byte_count(0x7000, 0x8000, include_stack=True) == 1024
    assert fast_set.range_iter_calls == 0

    with pytest.raises(ValueError, match="timeout_seconds"):
        emulate_function_bounded(0x1000, backend=backend, timeout_seconds=float("nan"))


# ---------------------------------------------------------------------------
# 10. Verifier #21: P0-4 branch-island & sibling-stub callers with live JPype FastCallGraphHelper
# ---------------------------------------------------------------------------


def test_verifier_p0_4_call_graph_branch_island_and_sibling_stub_with_live_jpype(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src_java, _ = _strip_java_comments_and_literals((MCP_JAVA_DIR / "FastCallGraphHelper.java").read_text("utf-8"))
    assert "rootFunc.getThunkedFunction(true)" in src_java
    assert "thunked.getFunctionThunkAddresses(true)" in src_java
    assert "refMgr.getReferencesTo(curr.entry)" in src_java
    assert "ref.getReferenceType().isJump()" in src_java

    class _Addr:
        def __init__(self, off: int, space: str = "ram") -> None:
            self._off = off
            self._space = space

        def getOffset(self) -> int:
            return self._off

        def __int__(self) -> int:
            return self._off

        def __str__(self) -> str:
            return f"{self._space}:{self._off:04x}" if self._space != "ram" else f"{self._off:08x}"

    def _mk_fn(
        name: str,
        ep: _Addr,
        *,
        callers: list[Any] | None = None,
        is_thunk: bool = False,
        is_external: bool = False,
        thunked: Any = None,
        thunk_addrs: list[Any] | None = None,
        body_size: int = 32,
    ) -> Any:
        return SimpleNamespace(
            getName=lambda: name,
            getEntryPoint=lambda: ep,
            getCallingFunctions=lambda _m=None: list(callers or ()),
            getCalledFunctions=lambda _m=None: [],
            isThunk=lambda: is_thunk,
            isExternal=lambda: is_external,
            getThunkedFunction=lambda _rec=True: thunked,
            getFunctionThunkAddresses=lambda _rec=True: list(thunk_addrs or ()),
            getBody=lambda: SimpleNamespace(getNumAddresses=lambda: body_size),
            getSymbol=lambda: None,
        )

    ext_ep = _Addr(0x1252, "EXTERNAL")
    stub_ep = _Addr(0x1104EA754)
    island1_ep = _Addr(0x10FA2F5C0)
    island2_ep = _Addr(0x107DAB0F0)
    caller_via_islands_ep = _Addr(0x106905554)
    caller_direct_stub_ep = _Addr(0x11042CA00)

    fn_caller_islands = _mk_fn("FUN_106905554", caller_via_islands_ep)
    fn_caller_direct = _mk_fn("FUN_11042ca00", caller_direct_stub_ep)
    fn_ext = _mk_fn("_task_set_exception_ports", ext_ep, is_external=True, thunk_addrs=[stub_ep])
    fn_stub = _mk_fn(
        "_task_set_exception_ports",
        stub_ep,
        callers=[fn_caller_direct],
        is_thunk=True,
        thunked=fn_ext,
        body_size=12,
    )
    fn_island1 = _mk_fn("island_1", island1_ep, callers=[], body_size=4)
    fn_island2 = _mk_fn("island_2", island2_ep, callers=[fn_caller_islands], body_size=4)

    fn_by_ep = {
        int(fn.getEntryPoint()): fn
        for fn in (fn_ext, fn_stub, fn_island1, fn_island2, fn_caller_islands, fn_caller_direct)
    }
    ins_by_ep = {
        int(island1_ep): SimpleNamespace(
            getMnemonicString=lambda: "b",
            getFlowType=lambda: SimpleNamespace(isJump=lambda: True, isCall=lambda: False, isConditional=lambda: False, isComputed=lambda: False),
            getLength=lambda: 4,
            getFlows=lambda: [stub_ep],
            getDefaultFlows=lambda: [stub_ep],
        ),
        int(island2_ep): SimpleNamespace(
            getMnemonicString=lambda: "b",
            getFlowType=lambda: SimpleNamespace(isJump=lambda: True, isCall=lambda: False, isConditional=lambda: False, isComputed=lambda: False),
            getLength=lambda: 4,
            getFlows=lambda: [island1_ep],
            getDefaultFlows=lambda: [island1_ep],
        ),
    }
    jump_rt = SimpleNamespace(isJump=lambda: True, isCall=lambda: False, isFlow=lambda: True, getName=lambda: "UNCONDITIONAL_JUMP")
    refs_to = {
        int(stub_ep): [SimpleNamespace(getFromAddress=lambda: island1_ep, getToAddress=lambda: stub_ep, getReferenceType=lambda: jump_rt)],
        int(island1_ep): [SimpleNamespace(getFromAddress=lambda: island2_ep, getToAddress=lambda: island1_ep, getReferenceType=lambda: jump_rt)],
    }

    prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=lambda a: fn_by_ep.get(int(a)),
            getFunctionContaining=lambda a: fn_by_ep.get(int(a)),
        ),
        getListing=lambda: SimpleNamespace(getInstructionAt=lambda a: ins_by_ep.get(int(a))),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda a: refs_to.get(int(a), []),
            getReferencesFrom=lambda _a: [],
        ),
        getSymbolTable=lambda: SimpleNamespace(
            getSymbols=lambda name: [SimpleNamespace(getAddress=lambda ep=ep: ep) for ep in (stub_ep, island1_ep, island2_ep)]
            if name == "_task_set_exception_ports"
            else [],
            getGlobalSymbols=lambda _n: [],
        ),
        getMemory=lambda: SimpleNamespace(
            getBlock=lambda a: SimpleNamespace(
                getName=lambda: "__stubs" if int(a) == int(stub_ep) else "__text",
                isExecute=lambda: True,
                isInitialized=lambda: True,
            )
        ),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _Addr(int(str(val).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=lambda a: fn_by_ep.get(int(a)),
    )

    # Mock live JPype where FastCallGraphHelper ONLY returns direct getCallingFunctions() edges
    def _direct_only_java_cg(_p: Any, entry: Any, max_d: int, max_n: int, inc_in: bool, inc_out: bool, *_rest: Any) -> str:
        fn = fn_by_ep[int(entry)]
        direct = (
            [
                {"name": c.getName(), "entry_point": str(c.getEntryPoint()), "depth": 1}
                for c in fn.getCallingFunctions(None)
            ][:max_n]
            if inc_in and max_d > 0
            else []
        )
        return json.dumps(
            {
                "root": str(entry),
                "callers": direct,
                "callees": [],
                "callers_truncated": False,
                "callees_truncated": False,
            }
        )

    helper = SimpleNamespace(collectCallGraphJson=_direct_only_java_cg)
    monkeypatch.setitem(
        sys.modules,
        "jpype",
        SimpleNamespace(
            isJVMStarted=lambda: True,
            JClass=lambda name: helper if name == "ghidra.mcp.FastCallGraphHelper" else (_ for _ in ()).throw(RuntimeError(name)),
        ),
    )

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, SimpleNamespace(get=lambda _pid: api))  # type: ignore[arg-type]
    cg = {t.name: t.handler for t in reg.enabled_tools()}["call_graph"]

    # Case A: Middle branch island (direct callers = [], no sidecar files) -> discovers both callers!
    res_island = cg("p1", f"0x{int(island1_ep):x}", direction="callers", depth=3)
    by_name_island = {c["name"]: c for c in res_island["callers"]}
    assert "FUN_106905554" in by_name_island and by_name_island["FUN_106905554"]["edge_kind"] == "thunk_jump"
    assert "FUN_11042ca00" in by_name_island and by_name_island["FUN_11042ca00"]["edge_kind"] == "thunk_jump"

    # Case B: Stub thunk with 1 direct caller (not callers == False!) + branch-island caller -> merges BOTH!
    res_stub = cg("p1", f"0x{int(stub_ep):x}", direction="callers", depth=3)
    by_name_stub = {c["name"]: c for c in res_stub["callers"]}
    assert "FUN_11042ca00" in by_name_stub
    assert "FUN_106905554" in by_name_stub and by_name_stub["FUN_106905554"]["edge_kind"] == "thunk_jump"


# ---------------------------------------------------------------------------
# 11. Coordinator #24: Live Feedback Fixes C-6a, C-6b, C-6c, C-7b & Real javac Check
# ---------------------------------------------------------------------------


def test_live_c6a_function_get_populates_enclosing_seed_and_function_span() -> None:
    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def __str__(self) -> str:
            return f"0x{self._off:x}"

    # Function FUN_4073b4 defined at 0x4073b4, Ghidra body truncated to [0x4073b4, 0x407400],
    # while eh_frame seed_catalog spans [0x4073b4, 0x410000); also test disjoint body [0x500000, 0x501000]
    fn_seeded = SimpleNamespace(
        getName=lambda: "FUN_4073b4",
        getEntryPoint=lambda: _Addr(0x4073B4),
        getSignature=lambda: "void FUN_4073b4(void)",
        isExternal=lambda: False,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getMinAddress=lambda: _Addr(0x4073B4), getMaxAddress=lambda: _Addr(0x407400)),
    )
    fn_disjoint = SimpleNamespace(
        getName=lambda: "FUN_500000",
        getEntryPoint=lambda: _Addr(0x500000),
        getSignature=lambda: "void FUN_500000(void)",
        isExternal=lambda: False,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getMinAddress=lambda: _Addr(0x500000), getMaxAddress=lambda: _Addr(0x501000)),
    )
    exec_blk = SimpleNamespace(
        getName=lambda: ".text",
        getStart=lambda: _Addr(0x400000),
        getEnd=lambda: _Addr(0x600000),
        isInitialized=lambda: True,
        isExecute=lambda: True,
        isRead=lambda: True,
        isWrite=lambda: False,
    )
    prog = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: exec_blk, getBlocks=lambda: [exec_blk]),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctions=lambda *args: [fn_disjoint, fn_seeded] if len(args) == 2 and int(args[0].getOffset()) >= 0x500000 else ([fn_seeded] if len(args) == 2 else [fn_seeded, fn_disjoint]),
            getFunctionAt=lambda a: fn_seeded if a.getOffset() == 0x4073B4 else (fn_disjoint if a.getOffset() == 0x500000 else None),
            getFunctionContaining=lambda _a: None,
        ),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda v: _Addr(int(str(v).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=lambda _a: None,
    )
    cat = SeedCatalog(
        format="elf",
        arch="aarch64",
        image_base=0x400000,
        functions=(SeedFunction(0x4073B4, 0x410000, "FUN_4073b4", "elf_eh_frame"),),
        data_in_code=(),
        file_size=1024,
        file_mtime_ns=1,
    )
    ws = SimpleNamespace(get=lambda _pid: api, load_seed_catalog=lambda _pid: cat)
    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, ws)  # type: ignore[arg-type]
    fn_get = {t.name: t.handler for t in reg.enabled_tools()}["function_get"]

    # 1. Seeded FDE span lookup on fragmented OLLVM tail 0x40f76c
    r1 = fn_get("p1", "0x40f76c")
    assert r1["resolution"] == "unassigned"
    assert r1["enclosing_seed"] == {
        "name": "FUN_4073b4",
        "entry_point": "0x4073b4",
        "end": "0x410000",
        "source": "elf_eh_frame",
        "offset_from_entry": 0x40F76C - 0x4073B4,
    }
    assert r1["enclosing_function_span"]["name"] == "FUN_4073b4"
    assert r1["enclosing_function_span"]["span_source"] == "seed_catalog"

    # 2. Disjoint Ghidra body [minAddress, maxAddress] gap at 0x500800
    r2 = fn_get("p1", "0x500800")
    assert r2["resolution"] == "unassigned"
    assert "enclosing_seed" not in r2
    assert r2["enclosing_function_span"]["name"] == "FUN_500000"
    assert r2["enclosing_function_span"]["span_source"] == "ghidra_body_minmax"
    assert r2["enclosing_function_span"]["offset_from_entry"] == 0x800


def test_live_c6b_c6c_c7b_decompile_and_call_graph_enhancements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def add(self, delta: int) -> _Addr:
            return _Addr(self._off + delta)

        def getNewAddress(self, off: int) -> _Addr:
            return _Addr(off)

        def __str__(self) -> str:
            return f"0x{self._off:x}"

    class _Insn:
        def __init__(self, va: int, text: str, *, computed_jump: bool = False, flows: tuple[_Addr, ...] = ()) -> None:
            self._va = va
            self._text = text
            self._mn = text.split()[0]
            self._cj = computed_jump
            self._flows = flows

        def getAddress(self) -> _Addr:
            return _Addr(self._va)

        def getLength(self) -> int:
            return 4

        def getMnemonicString(self) -> str:
            return self._mn

        def getFlows(self) -> tuple[_Addr, ...]:
            return self._flows

        def getFlowType(self) -> Any:
            return SimpleNamespace(
                isCall=lambda: False,
                isConditional=lambda: False,
                isJump=lambda: self._cj,
                isComputed=lambda: self._cj,
            )

        def __str__(self) -> str:
            return self._text

    # Frameless direct-BL target at 0x103644d5c (no prologue STP/PACIBSP, ends in indirect tail jump `br x16`)
    bl_target_va = 0x103644D5C
    unreferenced_va = 0x103646000
    trunc_fn_va = 0x1019BA778
    ins_map: dict[int, _Insn] = {
        bl_target_va: _Insn(bl_target_va, "mov w0, #0x7"),
        bl_target_va + 4: _Insn(bl_target_va + 4, "br x16"),
        unreferenced_va: _Insn(unreferenced_va, "mov w0, #0x1"),
        unreferenced_va + 4: _Insn(unreferenced_va + 4, "br x16"),
        trunc_fn_va: _Insn(trunc_fn_va, "ldr x16, [x8]"),
        trunc_fn_va + 4: _Insn(trunc_fn_va + 4, "br x16", computed_jump=True, flows=()),
    }
    trunc_fn = SimpleNamespace(
        getName=lambda: "FUN_1019ba778",
        getEntryPoint=lambda: _Addr(trunc_fn_va),
        getBody=lambda: "trunc_body",
    )
    exec_blk = SimpleNamespace(
        getName=lambda: "__text",
        getStart=lambda: _Addr(0x100000000),
        getEnd=lambda: _Addr(0x105000000),
        isInitialized=lambda: True,
        isExecute=lambda: True,
        isRead=lambda: True,
        isWrite=lambda: False,
    )
    call_ref = SimpleNamespace(getReferenceType=lambda: SimpleNamespace(isCall=lambda: True))
    prog = SimpleNamespace(
        getLanguage=lambda: SimpleNamespace(getProcessor=lambda: "AARCH64"),
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: exec_blk),
        getListing=lambda: SimpleNamespace(
            getInstructionAt=lambda a: ins_map.get(a.getOffset()),
            getDefinedDataAt=lambda _a: None,
            getInstructions=lambda body, _fwd: [ins_map[trunc_fn_va], ins_map[trunc_fn_va + 4]] if body == "trunc_body" else [],
        ),
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionContaining=lambda a: trunc_fn if a.getOffset() == trunc_fn_va else None,
            getFunctionAt=lambda a: trunc_fn if a.getOffset() == trunc_fn_va else None,
        ),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda a: [call_ref] if a.getOffset() == bl_target_va else [],
        ),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda _a: None),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda v: _Addr(int(str(v).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=lambda a: trunc_fn if a.getOffset() == trunc_fn_va else None,
    )

    class _FakeDecomp:
        def openProgram(self, _p: Any) -> bool:
            return True

        def decompileFunction(self, _f: Any, _t: int, _m: Any) -> Any:
            return SimpleNamespace(
                decompileCompleted=lambda: True,
                getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: "undefined8 FUN_1019ba778(void) {\n  return 0;\n}\n"),
            )

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_decompiler", _FakeDecomp)
    ws = SimpleNamespace(get=lambda _pid: api, resolve_objc_messages=lambda *_a, **_kw: False)
    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    tools = {t.name: t.handler for t in reg.enabled_tools()}

    # C-6b: Frameless direct-BL target synthesizes read-only with default auto_synthesize=None, force=False!
    synth = tools["decompile_function"]("p1", hex(bl_target_va))
    assert synth["decompile_status"] == "synthesized_readonly"
    assert "0x7" in synth["c"]

    # Unreferenced frameless non-returning address still raises ToolInputError
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        tools["decompile_function"]("p1", hex(unreferenced_va))

    # C-6c: call_graph on unassigned address includes actionable inspect(kind='call_sites', ..., scope='range') hint!
    with pytest.raises(ToolInputError) as cg_err:
        tools["call_graph"]("p1", hex(bl_target_va))
    assert "地址未包含在函数中" in str(cg_err.value)
    assert "inspect(kind='call_sites'" in str(cg_err.value)
    assert "'scope': 'range'" in str(cg_err.value)

    # C-7b: Function with unresolved computed BR and silent `return 0;` gets warning + inline header!
    dec_trunc = tools["decompile_function"]("p1", hex(trunc_fn_va))
    assert dec_trunc["warnings"] == ["unresolved_indirect_branch_in_function"]
    assert dec_trunc["unresolved_indirect_branches"] == [hex(trunc_fn_va + 4)]
    assert "WARNING: unresolved_indirect_branch_in_function" in dec_trunc["c"]


def _find_working_javac() -> str | None:
    candidates = [
        "/Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home/bin/javac",
        shutil.which("javac"),
    ]
    for cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        proc = subprocess.run([cand, "-version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return cand
    return None


def test_javac_typechecks_and_compiles_all_owned_java_patches(tmp_path: Path) -> None:
    javac = _find_working_javac()
    if javac is None:
        pytest.skip("no working JDK javac installed on host")

    stub_dir = tmp_path / "stubs"
    out_dir = tmp_path / "classes"
    out_dir.mkdir(parents=True)

    stubs: dict[str, str] = {
        "ghidra/util/task/TaskMonitor.java": """
            package ghidra.util.task;
            public interface TaskMonitor {
                TaskMonitor DUMMY = new TaskMonitor() { public boolean isCancelled() { return false; } };
                boolean isCancelled();
            }
        """,
        "ghidra/program/model/address/AddressSpace.java": """
            package ghidra.program.model.address;
            public interface AddressSpace { Address getAddress(long offset); }
        """,
        "ghidra/program/model/address/AddressFactory.java": """
            package ghidra.program.model.address;
            public interface AddressFactory { AddressSpace getDefaultAddressSpace(); }
        """,
        "ghidra/program/model/address/Address.java": """
            package ghidra.program.model.address;
            public interface Address {
                long getOffset();
                Address add(long displacement);
            }
        """,
        "ghidra/program/model/address/AddressRange.java": """
            package ghidra.program.model.address;
            public interface AddressRange {
                Address getMinAddress();
                long getLength();
            }
        """,
        "ghidra/program/model/address/AddressRangeIterator.java": """
            package ghidra.program.model.address;
            import java.util.Iterator;
            public interface AddressRangeIterator extends Iterator<AddressRange> {}
        """,
        "ghidra/program/model/address/AddressSetView.java": """
            package ghidra.program.model.address;
            public interface AddressSetView {
                boolean isEmpty();
                boolean contains(Address addr);
                long getNumAddresses();
                AddressRangeIterator getAddressRanges(boolean forward);
            }
        """,
        "ghidra/program/model/address/AddressSet.java": """
            package ghidra.program.model.address;
            public class AddressSet implements AddressSetView {
                public AddressSet() {}
                public AddressSet(Address start, Address end) {}
                public void add(Address start, Address end) {}
                public boolean isEmpty() { return false; }
                public boolean contains(Address addr) { return false; }
                public long getNumAddresses() { return 0L; }
                public AddressRangeIterator getAddressRanges(boolean forward) { return null; }
            }
        """,
        "ghidra/program/model/lang/Processor.java": """
            package ghidra.program.model.lang;
            public interface Processor {}
        """,
        "ghidra/program/model/lang/Language.java": """
            package ghidra.program.model.lang;
            public interface Language { Processor getProcessor(); }
        """,
        "ghidra/program/model/lang/LanguageID.java": """
            package ghidra.program.model.lang;
            public interface LanguageID {}
        """,
        "ghidra/program/model/mem/MemoryAccessException.java": """
            package ghidra.program.model.mem;
            public class MemoryAccessException extends Exception {
                private static final long serialVersionUID = 1L;
            }
        """,
        "ghidra/program/model/mem/MemoryBlock.java": """
            package ghidra.program.model.mem;
            import ghidra.program.model.address.Address;
            public interface MemoryBlock {
                String getName();
                boolean isExecute();
                boolean isInitialized();
                long getSize();
                Address getStart();
                Address getEnd();
                boolean contains(Address addr);
                int getBytes(Address addr, byte[] b) throws MemoryAccessException;
            }
        """,
        "ghidra/program/model/mem/Memory.java": """
            package ghidra.program.model.mem;
            import ghidra.program.model.address.Address;
            public interface Memory {
                boolean isBigEndian();
                boolean contains(Address addr);
                MemoryBlock getBlock(Address addr);
                MemoryBlock[] getBlocks();
                int getBytes(Address addr, byte[] dest) throws MemoryAccessException;
                int getBytes(Address addr, byte[] dest, int destIndex, int size) throws MemoryAccessException;
            }
        """,
        "ghidra/program/model/symbol/FlowType.java": """
            package ghidra.program.model.symbol;
            public interface FlowType {
                boolean isCall();
                boolean isJump();
                boolean isUnConditional();
                boolean isComputed();
                boolean isTerminal();
                boolean isFlow();
            }
        """,
        "ghidra/program/model/symbol/Reference.java": """
            package ghidra.program.model.symbol;
            import ghidra.program.model.address.Address;
            public interface Reference {
                Address getFromAddress();
                FlowType getReferenceType();
            }
        """,
        "ghidra/program/model/symbol/ReferenceIterator.java": """
            package ghidra.program.model.symbol;
            import java.util.Iterator;
            public interface ReferenceIterator extends Iterator<Reference> {}
        """,
        "ghidra/program/model/symbol/ReferenceManager.java": """
            package ghidra.program.model.symbol;
            import ghidra.program.model.address.Address;
            public interface ReferenceManager { ReferenceIterator getReferencesTo(Address addr); }
        """,
        "ghidra/program/model/symbol/SourceType.java": """
            package ghidra.program.model.symbol;
            public enum SourceType { DEFAULT, USER_DEFINED, IMPORTED, ANALYSIS }
        """,
        "ghidra/program/model/symbol/SymbolType.java": """
            package ghidra.program.model.symbol;
            public interface SymbolType {}
        """,
        "ghidra/program/model/symbol/Symbol.java": """
            package ghidra.program.model.symbol;
            import ghidra.program.model.address.Address;
            public interface Symbol {
                String getName();
                Address getAddress();
                SourceType getSource();
                SymbolType getSymbolType();
                boolean isPrimary();
            }
        """,
        "ghidra/program/model/symbol/SymbolIterator.java": """
            package ghidra.program.model.symbol;
            import java.util.Iterator;
            public interface SymbolIterator extends Iterator<Symbol> {}
        """,
        "ghidra/program/model/symbol/SymbolTable.java": """
            package ghidra.program.model.symbol;
            public interface SymbolTable { SymbolIterator getAllSymbols(boolean includeDynamicSymbols); }
        """,
        "ghidra/program/model/data/DataType.java": """
            package ghidra.program.model.data;
            public interface DataType { String getName(); }
        """,
        "ghidra/program/model/data/AbstractFloatDataType.java": "package ghidra.program.model.data; public abstract class AbstractFloatDataType implements DataType {}",
        "ghidra/program/model/data/AbstractIntegerDataType.java": "package ghidra.program.model.data; public abstract class AbstractIntegerDataType implements DataType {}",
        "ghidra/program/model/data/AbstractStringDataType.java": "package ghidra.program.model.data; public abstract class AbstractStringDataType implements DataType {}",
        "ghidra/program/model/data/DefaultDataType.java": "package ghidra.program.model.data; public class DefaultDataType implements DataType { public String getName() { return \"\"; } }",
        "ghidra/program/model/data/Enum.java": "package ghidra.program.model.data; public interface Enum extends DataType {}",
        "ghidra/program/model/data/FunctionDefinition.java": "package ghidra.program.model.data; public interface FunctionDefinition extends DataType {}",
        "ghidra/program/model/data/Pointer.java": "package ghidra.program.model.data; public interface Pointer extends DataType {}",
        "ghidra/program/model/data/Structure.java": "package ghidra.program.model.data; public interface Structure extends DataType {}",
        "ghidra/program/model/data/Undefined.java": "package ghidra.program.model.data; public abstract class Undefined implements DataType {}",
        "ghidra/program/model/data/Union.java": "package ghidra.program.model.data; public interface Union extends DataType {}",
        "ghidra/program/model/listing/CommentType.java": "package ghidra.program.model.listing; public enum CommentType { EOL, PLATE }",
        "ghidra/program/model/listing/FlowOverride.java": "package ghidra.program.model.listing; public enum FlowOverride { NONE, CALL_RETURN }",
        "ghidra/program/model/listing/CodeUnit.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            public interface CodeUnit {
                Address getAddress();
                Address getMinAddress();
                int getLength();
                String getComment(CommentType commentType);
                void setComment(CommentType commentType, String comment);
            }
        """,
        "ghidra/program/model/listing/Data.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.data.DataType;
            public interface Data extends CodeUnit {
                DataType getDataType();
                DataType getBaseDataType();
                boolean hasStringValue();
                String getDefaultValueRepresentation();
            }
        """,
        "ghidra/program/model/listing/DataIterator.java": """
            package ghidra.program.model.listing;
            import java.util.Iterator;
            public interface DataIterator extends Iterator<Data> {}
        """,
        "ghidra/program/model/listing/Instruction.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            import ghidra.program.model.symbol.FlowType;
            public interface Instruction extends CodeUnit {
                FlowType getFlowType();
                FlowOverride getFlowOverride();
                void setFlowOverride(FlowOverride flowOverride);
                Address[] getFlows();
                Address getFallThrough();
                String getMnemonicString();
            }
        """,
        "ghidra/program/model/listing/InstructionIterator.java": """
            package ghidra.program.model.listing;
            import java.util.Iterator;
            public interface InstructionIterator extends Iterator<Instruction> {}
        """,
        "ghidra/program/model/listing/Function.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            import ghidra.program.model.address.AddressSetView;
            import ghidra.util.task.TaskMonitor;
            import java.util.Set;
            public interface Function {
                String getName();
                String getName(boolean includeNamespacePath);
                Address getEntryPoint();
                AddressSetView getBody();
                boolean isExternal();
                boolean isThunk();
                boolean isInline();
                void setInline(boolean isInline);
                boolean hasNoReturn();
                void setNoReturn(boolean hasNoReturn);
                Function getThunkedFunction(boolean recursive);
                Address[] getFunctionThunkAddresses(boolean recursive);
                Set<Function> getCallingFunctions(TaskMonitor monitor);
                Set<Function> getCalledFunctions(TaskMonitor monitor);
                String getPrototypeString(boolean formalSignature, boolean includeCallingConvention);
            }
        """,
        "ghidra/program/model/listing/FunctionIterator.java": """
            package ghidra.program.model.listing;
            import java.util.Iterator;
            public interface FunctionIterator extends Iterator<Function> {}
        """,
        "ghidra/program/model/listing/FunctionManager.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            public interface FunctionManager {
                int getFunctionCount();
                Function getFunctionAt(Address entryPoint);
                Function getFunctionContaining(Address addr);
                FunctionIterator getFunctions(boolean forward);
                FunctionIterator getFunctions(Address start, boolean forward);
            }
        """,
        "ghidra/program/model/listing/Listing.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            import ghidra.program.model.address.AddressSetView;
            public interface Listing {
                CodeUnit getCodeUnitAt(Address addr);
                Instruction getInstructionAt(Address addr);
                InstructionIterator getInstructions(AddressSetView addrSet, boolean forward);
                DataIterator getDefinedData(boolean forward);
                DataIterator getDefinedData(AddressSetView addrSet, boolean forward);
                String getComment(CommentType commentType, Address addr);
            }
        """,
        "ghidra/program/model/listing/Program.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.AddressFactory;
            import ghidra.program.model.lang.Language;
            import ghidra.program.model.lang.LanguageID;
            import ghidra.program.model.mem.Memory;
            import ghidra.program.model.symbol.ReferenceManager;
            import ghidra.program.model.symbol.SymbolTable;
            public interface Program {
                FunctionManager getFunctionManager();
                Listing getListing();
                Memory getMemory();
                ReferenceManager getReferenceManager();
                SymbolTable getSymbolTable();
                AddressFactory getAddressFactory();
                Language getLanguage();
                LanguageID getLanguageID();
            }
        """,
    }
    stub_files: list[str] = []
    for rel, code in stubs.items():
        p = stub_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code.strip() + "\n", encoding="utf-8")
        stub_files.append(str(p))

    target_files = [str(MCP_JAVA_DIR / name) for name in OWNED_JAVA_FILES]
    proc = subprocess.run(
        [javac, "-Xlint:all", "-Werror", "-d", str(out_dir), *stub_files, *target_files],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"javac failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    for name in OWNED_JAVA_FILES:
        cls_file = out_dir / "ghidra" / "mcp" / name.replace(".java", ".class")
        assert cls_file.is_file(), f"missing compiled class {cls_file}"

