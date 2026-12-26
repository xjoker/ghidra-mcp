"""Behavioral regression tests for gpt-6.3-astra findings H2 (analysis), H5, H6, H7, H8, and Mediums."""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import const_prop, memory_cache, ollvm_radar, runtime as runtime_mod
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror, compile_hex_pattern, search_bytes_in_mirror
from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode, strip_ollvm_cfg
from ghidra_mcp.pcode_emulator import (
    ARCH_X86_64,
    ArchProfile,
    GhidraEmulatorBackend,
    StopReason,
    emulate_function_bounded,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.seed_catalog import SeedCatalog, SeedFunction, save_seed_catalog
from ghidra_mcp.tools import analysis, inspection, listing
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.xref_cache import KIND_READ, KIND_WRITE, XrefCache, write_xref_cache


REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_JAVA_DIR = REPO_ROOT / "docker" / "ghidra-patch" / "ghidra" / "mcp"
ALL_MCP_JAVA_FILES = sorted(p.name for p in MCP_JAVA_DIR.glob("*.java"))


def _ins(addr: int, mnemonic: str, operands: str = "") -> InstructionNode:
    text = f"{mnemonic} {operands}".strip()
    return InstructionNode(address=addr, mnemonic=mnemonic, operands=operands, text=text)


def _movz(rd: int, imm16: int, hw: int = 0, sf: int = 0) -> int:
    return (sf << 31) | 0x52800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _b(rel_insns: int) -> int:
    return 0x14000000 | (rel_insns & 0x03FFFFFF)


def _bl(rel_insns: int = 4) -> int:
    return 0x94000000 | (rel_insns & 0x03FFFFFF)


def _adrp(rd: int, pc: int, target_page: int) -> int:
    diff_pages = ((target_page & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm21 = diff_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _add_imm64(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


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


def _strip_java_comments_and_strings(src: str) -> str:
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n and src[i] != q:
                if src[i] == "\\":
                    i += 2
                    continue
                i += 1
            i += 1
            out.append('""')
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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
# 1. H5: ARM64 const_prop across 256 KiB chunk boundaries
# ---------------------------------------------------------------------------


def test_h5_const_prop_preserves_regs_and_branch_targets_across_256kib_boundary(tmp_path: Path) -> None:
    nop = 0xD503201F
    boundary_word_idx = 0x10000  # word 65536 = byte offset 0x40000 (256 KiB)
    total_words = boundary_word_idx + 16
    base_va = 0x100000

    # Counterexample 1: MOVZ W0, #7 at 0x13fffc followed by BL at 0x140000 -> MUST hit 7!
    small_1 = struct.pack("<2I", _movz(0, 7), _bl(4))
    small_hits_1 = const_prop.scan_arm64_computed_constants(small_1, base_address=base_va + (boundary_word_idx - 1) * 4)
    assert [(h.value, h.register, h.sink_kind, h.address) for h in small_hits_1] == [
        (7, "w0", "bl", base_va + boundary_word_idx * 4)
    ]

    words_1 = [nop] * total_words
    words_1[boundary_word_idx - 1] = _movz(0, 7)
    words_1[boundary_word_idx] = _bl(4)
    buf_1 = struct.pack(f"<{total_words}I", *words_1)

    cross_hits_1 = const_prop.scan_arm64_computed_constants(buf_1, base_address=base_va)
    assert [(h.value, h.register, h.sink_kind, h.address) for h in cross_hits_1] == [
        (7, "w0", "bl", base_va + boundary_word_idx * 4)
    ]

    mirror_1 = _make_mirror(tmp_path, "h5_case1", [(base_va, buf_1, "ram")])
    try:
        mirror_hits_1 = const_prop.scan_arm64_computed_constants(mirror_1)
        assert [(h.value, h.register, h.sink_kind, h.address) for h in mirror_hits_1] == [
            (7, "w0", "bl", base_va + boundary_word_idx * 4)
        ]
    finally:
        mirror_1.close()

    # Counterexample 2: B +8 at 0x13fffc skipping MOVZ W0, #7 at 0x140000 and landing on BL at 0x140004
    # -> 0x140004 is a branch target join point, so W0=7 MUST be cleared (ZERO false positive hits)!
    small_2 = struct.pack("<3I", _b(2), _movz(0, 7), _bl(4))
    small_hits_2 = const_prop.scan_arm64_computed_constants(small_2, base_address=base_va + (boundary_word_idx - 1) * 4)
    assert small_hits_2 == []

    words_2 = [nop] * total_words
    words_2[boundary_word_idx - 1] = _b(2)        # 0x13fffc -> jumps to 0x140004
    words_2[boundary_word_idx] = _movz(0, 7)      # 0x140000 (skipped)
    words_2[boundary_word_idx + 1] = _bl(4)       # 0x140004 (branch target -> must clear W0!)
    buf_2 = struct.pack(f"<{total_words}I", *words_2)

    cross_hits_2 = const_prop.scan_arm64_computed_constants(buf_2, base_address=base_va)
    assert cross_hits_2 == []


# ---------------------------------------------------------------------------
# 2. H6: OLLVM jump-table candidate path completeness & downgrade
# ---------------------------------------------------------------------------


def test_h6_ollvm_strip_incomplete_jump_table_downgrades_and_preserves_unknown_edges() -> None:
    table_base = 0x400200
    magic = 0x1000
    dst_a = 0x100200
    dst_b = 0x100240
    mask64 = 0xFFFFFFFFFFFFFFFF

    def _dual_csel_blocks(*, second_reg_known: bool = True) -> list[BasicBlockNode]:
        b2_insns = [
            _ins(0x100020, "MOV", "w9, #0"),
            *(
                [_ins(0x100024, "MOV", "w10, #1")]
                if second_reg_known
                else [_ins(0x100024, "NOP")]
            ),
            _ins(0x100028, "CSEL", "x8, x9, x10, eq"),
            _ins(0x10002C, "LDR", "x8, [x20, x8, LSL #3]"),
            _ins(0x100030, "ADD", "x8, x8, #0x1000"),
            _ins(0x100034, "B", "0x100040"),
        ]
        return [
            BasicBlockNode(
                address=0x100000,
                end_address=0x100010,
                successors=(0x100020,),
                instructions=(
                    _ins(0x100000, "ADRP", "x20, 0x400000"),
                    _ins(0x100004, "ADD", "x20, x20, #0x200"),
                    _ins(0x100008, "B", "0x100020"),
                ),
            ),
            BasicBlockNode(
                address=0x100020,
                end_address=0x100038,
                successors=(0x100040,),
                instructions=tuple(b2_insns),
            ),
            BasicBlockNode(
                address=0x100040,
                end_address=0x100044,
                successors=(),
                instructions=(_ins(0x100040, "BR", "x8"),),
            ),
            BasicBlockNode(address=dst_a, end_address=dst_a + 4, successors=(), instructions=(_ins(dst_a, "RET"),)),
            BasicBlockNode(address=dst_b, end_address=dst_b + 4, successors=(), instructions=(_ins(dst_b, "RET"),)),
        ]

    # Baseline complete table: both arms valid -> proved_complete & advisory=False
    full_mem = {
        table_base + 0x0: ((dst_a - magic) & mask64).to_bytes(8, "little"),
        table_base + 0x8: ((dst_b - magic) & mask64).to_bytes(8, "little"),
    }
    res_full = strip_ollvm_cfg(_dual_csel_blocks(), memory=full_mem)
    assert res_full.indirect_branches[0].effective_status == "proved_complete"
    assert res_full.indirect_branches[0].advisory is False

    # Counterexample A: Second table entry missing (unmapped / read failure)
    partial_mem = {
        table_base + 0x0: ((dst_a - magic) & mask64).to_bytes(8, "little"),
    }
    res_missing = strip_ollvm_cfg(_dual_csel_blocks(), memory=partial_mem)
    site_missing = res_missing.indirect_branches[0]
    assert site_missing.resolved_targets == (dst_a,)
    assert site_missing.effective_status == "partial"
    assert site_missing.status == "partial"
    assert site_missing.advisory is True
    edges_missing = [e for e in res_missing.recovered_edges if e.src == 0x100040]
    assert any(e.dst == dst_a and e.condition == "eq" and e.evidence == "inferred" for e in edges_missing)
    assert any(
        e.dst is None and e.status == "unknown" and e.condition == "ne" and e.evidence == "unresolved"
        for e in edges_missing
    )
    assert "proved_complete" not in res_missing.to_dict()["edge_summary"]["by_evidence"]

    # Counterexample B: Second table entry points to invalid/unaligned target
    invalid_mem = {
        table_base + 0x0: ((dst_a - magic) & mask64).to_bytes(8, "little"),
        table_base + 0x8: (0xDEADBEEF).to_bytes(8, "little"),
    }
    res_invalid = strip_ollvm_cfg(_dual_csel_blocks(), memory=invalid_mem)
    site_invalid = res_invalid.indirect_branches[0]
    assert site_invalid.effective_status == "partial"
    assert site_invalid.advisory is True
    edges_invalid = [e for e in res_invalid.recovered_edges if e.src == 0x100040]
    assert any(e.dst == dst_a and e.evidence == "inferred" for e in edges_invalid)
    assert any(e.dst is None and e.status == "unknown" and e.condition == "ne" for e in edges_invalid)

    # Counterexample C: Second CSEL arm register is unknown (None)
    res_unknown_arm = strip_ollvm_cfg(_dual_csel_blocks(second_reg_known=False), memory=full_mem)
    site_unknown_arm = res_unknown_arm.indirect_branches[0]
    assert site_unknown_arm.effective_status == "partial"
    assert site_unknown_arm.advisory is True
    edges_unknown_arm = [e for e in res_unknown_arm.recovered_edges if e.src == 0x100040]
    assert any(e.dst is None and e.status == "unknown" and e.condition == "ne" for e in edges_unknown_arm)

    # Counterexample D: Table scan truncated by max_table_entries
    dst_c = 0x100280
    trunc_blocks = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100014,
            successors=(),
            instructions=(
                _ins(0x100000, "ADRP", "x20, 0x400000"),
                _ins(0x100004, "ADD", "x20, x20, #0x200"),
                _ins(0x100008, "LDR", "x8, [x20, x0, LSL #3]"),
                _ins(0x10000C, "BR", "x8"),
            ),
        ),
        BasicBlockNode(address=dst_a, end_address=dst_a + 4, successors=(), instructions=(_ins(dst_a, "RET"),)),
        BasicBlockNode(address=dst_b, end_address=dst_b + 4, successors=(), instructions=(_ins(dst_b, "RET"),)),
        BasicBlockNode(address=dst_c, end_address=dst_c + 4, successors=(), instructions=(_ins(dst_c, "RET"),)),
    ]
    trunc_blob = b"".join(t.to_bytes(8, "little") for t in (dst_a, dst_b, dst_c))
    res_trunc = strip_ollvm_cfg(trunc_blocks, memory={table_base: trunc_blob}, max_table_entries=2)
    assert res_trunc.indirect_branches[0].effective_status == "partial"
    assert res_trunc.indirect_branches[0].advisory is True
    assert any(
        e.src == 0x100000 and e.dst is None and e.reason == "table_scan_truncated"
        for e in res_trunc.recovered_edges
    )


# ---------------------------------------------------------------------------
# 3. H7: Overlapping write spans & register-offset stores never BCF-prune
# ---------------------------------------------------------------------------


def test_h7_overlapping_writes_and_indexed_stores_never_bcf_prune(tmp_path: Path) -> None:
    bss_start, bss_end = 0x200000, 0x201000
    overlapped_guard = 0x200000  # 4-byte global read 6x at +0, written 1x at +1 (second byte!)
    true_guard = 0x200010        # 4-byte global read 6x at +0, 0 overlapping writes

    edges = [
        *[(0x1000 + i * 4, overlapped_guard, KIND_READ) for i in range(6)],
        (0x1100, overlapped_guard + 1, KIND_WRITE),  # write to second byte (+1) of 4-byte global!
        *[(0x1200 + i * 4, true_guard, KIND_READ) for i in range(6)],
        (0x1300, true_guard + 4, KIND_WRITE),        # write to adjacent NEXT global (+4) must NOT clobber true_guard
    ]
    xrf_path = tmp_path / "h7_overlap.mcp_xrefs.bin"
    write_xref_cache(xrf_path, edges)

    with XrefCache(xrf_path) as cache:
        report = ollvm_radar.find_zero_write_bss_guards(
            cache,
            bss_ranges=[(bss_start, bss_end, ".bss")],
            min_reads=5,
        )
    guard_addrs = {g.address for g in report.guards}
    assert overlapped_guard not in guard_addrs
    assert guard_addrs == {true_guard}

    # Verify end-to-end with strip_ollvm_cfg: branch on overlapped_guard MUST NOT be bcf_pruned / proved_complete!
    bcf_blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3014,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "LDR", "w8, [x8, #0x0]"),
                _ins(0x3008, "CMP", "w8, #0"),
                _ins(0x300C, "B.EQ", "0x3100"),
                _ins(0x3010, "B", "0x3200"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]
    stripped = strip_ollvm_cfg(bcf_blocks, zero_write_bss_guards=guard_addrs)
    assert not any(e.status == "bcf_pruned" for e in stripped.recovered_edges)
    assert not any(e.evidence == "proved_complete" for e in stripped.recovered_edges)

    # Defense-in-depth in strip_ollvm_cfg: even if caller passes {0x200000} directly,
    # an in-function sub-byte write (STRB [x8, #2]) or indexed store (STR [x8, x9, LSL #2])
    # or indexed load (LDR w8, [x8, x9, LSL #2]) MUST NOT prune!
    subword_store_blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3018,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "STRB", "w1, [x8, #0x2]"),
                _ins(0x3008, "LDR", "w8, [x8, #0x0]"),
                _ins(0x300C, "CMP", "w8, #0"),
                _ins(0x3010, "B.EQ", "0x3100"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]
    res_subword = strip_ollvm_cfg(subword_store_blocks, zero_write_bss_guards={0x200000})
    assert not any(e.status == "bcf_pruned" for e in res_subword.recovered_edges)

    indexed_load_blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3014,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "LDR", "w8, [x8, x1, LSL #2]"),
                _ins(0x3008, "CMP", "w8, #0"),
                _ins(0x300C, "B.EQ", "0x3100"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]
    res_idx_load = strip_ollvm_cfg(indexed_load_blocks, zero_write_bss_guards={0x200000})
    assert not any(e.status == "bcf_pruned" for e in res_idx_load.recovered_edges)


# ---------------------------------------------------------------------------
# 4. H8 + H7 + FastCallGraphHelper: Static mask proof + REAL javac/java execution
# ---------------------------------------------------------------------------


def test_h8_all_java_arm64_bitmasks_are_mathematically_satisfiable() -> None:
    mask_eq_re = re.compile(
        r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*&\s*(0x[0-9A-Fa-f]+L?)\s*\)\s*(==|!=)\s*(0x[0-9A-Fa-f]+L?)"
    )
    checked_count = 0
    per_file_counts: dict[str, int] = {}
    for fname in ALL_MCP_JAVA_FILES:
        src = _strip_java_comments_and_strings((MCP_JAVA_DIR / fname).read_text(encoding="utf-8"))
        file_hits = 0
        for m in mask_eq_re.finditer(src):
            var_name, mask_raw, op, val_raw = m.groups()
            mask = int(mask_raw.rstrip("Ll"), 16)
            val = int(val_raw.rstrip("Ll"), 16)
            assert mask != 0, f"{fname}: zero mask in {m.group(0)}"
            assert (val & mask) == val, (
                f"Unsatisfiable bitmask in {fname}: ({var_name} & 0x{mask:08X}) {op} 0x{val:08X} "
                f"because (0x{val:08X} & 0x{mask:08X}) == 0x{val & mask:08X} != 0x{val:08X}"
            )
            checked_count += 1
            file_hits += 1
        per_file_counts[fname] = file_hits

    assert per_file_counts.get("Arm64ParallelConstRefEngine.java", 0) >= 25
    assert per_file_counts.get("Arm64ObjcParallelResolver.java", 0) >= 20
    assert checked_count >= 45


def test_h8_h7_and_fast_call_graph_compile_and_execute_real_java_sequences(tmp_path: Path) -> None:
    javac = _find_jdk_tool("javac")
    java = _find_jdk_tool("java")
    assert javac is not None and java is not None, "JDK javac/java required for behavioral Java patch test"

    src_dir = tmp_path / "java_src"
    cls_dir = tmp_path / "java_classes"
    cls_dir.mkdir(parents=True)

    # Minimal working in-memory Ghidra model implementation to execute the real Java patch classes
    ghidra_model_files: dict[str, str] = {
        "ghidra/util/task/TaskMonitor.java": """
            package ghidra.util.task;
            public interface TaskMonitor {
                TaskMonitor DUMMY = () -> false;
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
        "ghidra/program/model/mem/MemoryAccessException.java": """
            package ghidra.program.model.mem;
            public class MemoryAccessException extends Exception {
                private static final long serialVersionUID = 1L;
                public MemoryAccessException(String msg) { super(msg); }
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
        "ghidra/program/model/symbol/Symbol.java": """
            package ghidra.program.model.symbol;
            import ghidra.program.model.address.Address;
            public interface Symbol {
                String getName();
                Address getAddress();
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
        "ghidra/program/model/listing/CommentType.java": """
            package ghidra.program.model.listing;
            public enum CommentType { EOL, PLATE }
        """,
        "ghidra/program/model/listing/CodeUnit.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.Address;
            public interface CodeUnit {
                Address getAddress();
                String getComment(CommentType commentType);
                void setComment(CommentType commentType, String comment);
            }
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
                boolean hasNoReturn();
                Function getThunkedFunction(boolean recursive);
                Address[] getFunctionThunkAddresses(boolean recursive);
                Set<Function> getCallingFunctions(TaskMonitor monitor);
                Set<Function> getCalledFunctions(TaskMonitor monitor);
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
            public interface Listing { CodeUnit getCodeUnitAt(Address addr); }
        """,
        "ghidra/program/model/listing/Program.java": """
            package ghidra.program.model.listing;
            import ghidra.program.model.address.AddressFactory;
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
            }
        """,
        "ghidra/mcp/HarnessMain.java": """
            package ghidra.mcp;

            import ghidra.program.model.address.*;
            import ghidra.program.model.listing.*;
            import ghidra.program.model.mem.*;
            import ghidra.program.model.symbol.*;
            import ghidra.util.task.TaskMonitor;
            import java.nio.ByteBuffer;
            import java.nio.ByteOrder;
            import java.nio.charset.StandardCharsets;
            import java.util.*;

            public final class HarnessMain {
                static final class Addr implements Address {
                    final long off;
                    Addr(long off) { this.off = off; }
                    public long getOffset() { return off; }
                    public Address add(long d) { return new Addr(off + d); }
                    @Override public boolean equals(Object o) { return (o instanceof Addr a) && a.off == off; }
                    @Override public int hashCode() { return Long.hashCode(off); }
                    @Override public String toString() { return String.format("%08x", off); }
                }

                static final class Block implements MemoryBlock {
                    final String name;
                    final long start;
                    final byte[] data;
                    final boolean exec;
                    final boolean init;
                    Block(String name, long start, byte[] data, boolean exec, boolean init) {
                        this.name = name; this.start = start; this.data = data; this.exec = exec; this.init = init;
                    }
                    public String getName() { return name; }
                    public boolean isExecute() { return exec; }
                    public boolean isInitialized() { return init; }
                    public long getSize() { return data.length; }
                    public Address getStart() { return new Addr(start); }
                    public Address getEnd() { return new Addr(start + data.length - 1); }
                    public boolean contains(Address a) {
                        long o = a.getOffset();
                        return o >= start && o < start + data.length;
                    }
                    public int getBytes(Address a, byte[] dest) throws MemoryAccessException {
                        return getBytes(a, dest, 0, dest.length);
                    }
                    public int getBytes(Address a, byte[] dest, int dstOff, int len) throws MemoryAccessException {
                        int rel = (int) (a.getOffset() - start);
                        if (rel < 0 || rel >= data.length) throw new MemoryAccessException("oob");
                        int n = Math.min(len, data.length - rel);
                        System.arraycopy(data, rel, dest, dstOff, n);
                        return n;
                    }
                }

                static final class Mem implements Memory {
                    final List<Block> blocks;
                    Mem(List<Block> blocks) { this.blocks = blocks; }
                    public boolean isBigEndian() { return false; }
                    public boolean contains(Address a) { return getBlock(a) != null; }
                    public MemoryBlock getBlock(Address a) {
                        for (Block b : blocks) if (b.contains(a)) return b;
                        return null;
                    }
                    public MemoryBlock[] getBlocks() { return blocks.toArray(new MemoryBlock[0]); }
                    public int getBytes(Address a, byte[] dest) throws MemoryAccessException {
                        return getBytes(a, dest, 0, dest.length);
                    }
                    public int getBytes(Address a, byte[] dest, int dstOff, int size) throws MemoryAccessException {
                        Block b = (Block) getBlock(a);
                        if (b == null) throw new MemoryAccessException("unmapped");
                        return b.getBytes(a, dest, dstOff, size);
                    }
                }

                static final class Fn implements Function {
                    final String name;
                    final long start;
                    final long len;
                    final Set<Function> callers = new LinkedHashSet<>();
                    final Set<Function> callees = new LinkedHashSet<>();
                    Fn(String name, long start, long len) { this.name = name; this.start = start; this.len = len; }
                    public String getName() { return name; }
                    public String getName(boolean ns) { return name; }
                    public Address getEntryPoint() { return new Addr(start); }
                    public boolean isExternal() { return false; }
                    public boolean isThunk() { return false; }
                    public boolean isInline() { return false; }
                    public boolean hasNoReturn() { return false; }
                    public Function getThunkedFunction(boolean r) { return null; }
                    public Address[] getFunctionThunkAddresses(boolean r) { return null; }
                    public Set<Function> getCallingFunctions(TaskMonitor m) { return callers; }
                    public Set<Function> getCalledFunctions(TaskMonitor m) { return callees; }
                    public AddressSetView getBody() {
                        AddressRange rng = new AddressRange() {
                            public Address getMinAddress() { return new Addr(start); }
                            public long getLength() { return len; }
                        };
                        return new AddressSetView() {
                            public boolean isEmpty() { return len <= 0; }
                            public boolean contains(Address a) {
                                long o = a.getOffset();
                                return o >= start && o < start + len;
                            }
                            public long getNumAddresses() { return len; }
                            public AddressRangeIterator getAddressRanges(boolean fwd) {
                                Iterator<AddressRange> it = List.of(rng).iterator();
                                return new AddressRangeIterator() {
                                    public boolean hasNext() { return it.hasNext(); }
                                    public AddressRange next() { return it.next(); }
                                };
                            }
                        };
                    }
                }

                static final class CU implements CodeUnit {
                    final Address addr;
                    String eol;
                    CU(Address addr) { this.addr = addr; }
                    public Address getAddress() { return addr; }
                    public String getComment(CommentType t) { return eol; }
                    public void setComment(CommentType t, String c) { eol = c; }
                }

                static final class Prog implements Program {
                    final Mem mem;
                    final List<Fn> fns;
                    final List<Symbol> syms;
                    final Map<Long, List<Reference>> refsTo = new HashMap<>();
                    final Map<Long, CU> codeUnits = new HashMap<>();
                    Prog(Mem mem, List<Fn> fns, List<Symbol> syms) {
                        this.mem = mem; this.fns = fns; this.syms = syms;
                    }
                    public Memory getMemory() { return mem; }
                    public AddressFactory getAddressFactory() {
                        AddressSpace sp = Addr::new;
                        return () -> sp;
                    }
                    public Listing getListing() {
                        return addr -> codeUnits.computeIfAbsent(addr.getOffset(), k -> new CU(addr));
                    }
                    public SymbolTable getSymbolTable() {
                        return inc -> {
                            Iterator<Symbol> it = syms.iterator();
                            return new SymbolIterator() {
                                public boolean hasNext() { return it.hasNext(); }
                                public Symbol next() { return it.next(); }
                            };
                        };
                    }
                    public ReferenceManager getReferenceManager() {
                        return addr -> {
                            Iterator<Reference> it = refsTo.getOrDefault(addr.getOffset(), List.of()).iterator();
                            return new ReferenceIterator() {
                                public boolean hasNext() { return it.hasNext(); }
                                public Reference next() { return it.next(); }
                            };
                        };
                    }
                    public FunctionManager getFunctionManager() {
                        return new FunctionManager() {
                            public int getFunctionCount() { return fns.size(); }
                            public Function getFunctionAt(Address ep) {
                                for (Fn f : fns) if (f.start == ep.getOffset()) return f;
                                return null;
                            }
                            public Function getFunctionContaining(Address a) {
                                for (Fn f : fns) if (f.getBody().contains(a)) return f;
                                return null;
                            }
                            public FunctionIterator getFunctions(boolean fwd) {
                                Iterator<Fn> it = fns.iterator();
                                return new FunctionIterator() {
                                    public boolean hasNext() { return it.hasNext(); }
                                    public Function next() { return it.next(); }
                                };
                            }
                            public FunctionIterator getFunctions(Address s, boolean fwd) {
                                List<Fn> sub = new ArrayList<>();
                                for (Fn f : fns) if (f.start >= s.getOffset()) sub.add(f);
                                Iterator<Fn> it = sub.iterator();
                                return new FunctionIterator() {
                                    public boolean hasNext() { return it.hasNext(); }
                                    public Function next() { return it.next(); }
                                };
                            }
                        };
                    }
                }

                static int bl(long pc, long target) {
                    int imm26 = (int) (((target - pc) >> 2) & 0x03FFFFFFL);
                    return 0x94000000 | imm26;
                }

                private static void testObjcClobbers() throws Exception {
                    // Layout:
                    // 0x100000 (__TEXT,__text): 5 functions + _objc_msgSend stub at 0x100200
                    // 0x101000 (__DATA,__objc_selrefs): 8-byte pointer at 0x101000 -> 0x102000
                    // 0x102000 (__TEXT,__objc_methname): "initWithFrame:\\0"
                    ByteBuffer text = ByteBuffer.allocate(0x300).order(ByteOrder.LITTLE_ENDIAN);
                    long msgSendVa = 0x100200L;
                    // ADRP X8, 0x101000 from page 0x100000 -> imm21 = +1 -> immlo=1 (1<<29)
                    int adrpX8 = 0x90000000 | (1 << 29) | 8;
                    int ldrX1FromX8 = 0xF9400101; // LDR X1, [X8, #0]
                    int ret = 0xD65F03C0;

                    int[] clobbers = new int[] {
                        0xD53BD041, // Fn0 (0x100000): MRS X1, TPIDR_EL0 -> MUST clobber X1!
                        0x0E013C01, // Fn1 (0x100020): UMOV W1, V0.B[0]  -> MUST clobber X1!
                        0x4E183C41, // Fn2 (0x100040): UMOV X1, V2.D[1]  -> MUST clobber X1!
                        0x0E052C61, // Fn3 (0x100060): SMOV W1, V3.B[2]  -> MUST clobber X1!
                        0x4E0E2C81, // Fn4 (0x100080): SMOV X1, V4.H[3]  -> MUST clobber X1!
                        0x1E621001, // Fn5 (0x1000A0): FMOV D1, #0.5 (FP-only!) -> MUST NOT clobber X1!
                    };
                    List<Fn> fns = new ArrayList<>();
                    for (int idx = 0; idx < clobbers.length; idx++) {
                        int off = idx * 0x20;
                        long fnVa = 0x100000L + off;
                        text.putInt(off, adrpX8);
                        text.putInt(off + 4, ldrX1FromX8);
                        text.putInt(off + 8, clobbers[idx]);
                        text.putInt(off + 12, bl(fnVa + 12, msgSendVa));
                        text.putInt(off + 16, ret);
                        fns.add(new Fn("fn_" + idx, fnVa, 20));
                    }
                    text.putInt(0x200, ret);

                    ByteBuffer selrefs = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
                    selrefs.putLong(0, 0x102000L);
                    byte[] meth = "initWithFrame:\\0".getBytes(StandardCharsets.US_ASCII);

                    Mem mem = new Mem(List.of(
                        new Block("__text", 0x100000L, text.array(), true, true),
                        new Block("__objc_selrefs", 0x101000L, selrefs.array(), false, true),
                        new Block("__objc_methname", 0x102000L, meth, false, true)
                    ));
                    Symbol msgSym = new Symbol() {
                        public String getName() { return "_objc_msgSend"; }
                        public Address getAddress() { return new Addr(msgSendVa); }
                    };
                    Prog prog = new Prog(mem, fns, List.of(msgSym));
                    Map<String, Object> stats = Arm64ObjcParallelResolver.resolveWithStats(prog, 1, TaskMonitor.DUMMY);
                    int resolved = ((Integer) stats.get("resolved_calls")).intValue();
                    if (resolved != 1) {
                        throw new AssertionError("Expected exactly 1 resolved call (FMOV D1 only), got " + resolved);
                    }
                    for (int idx = 0; idx < 5; idx++) {
                        long callVa = 0x100000L + idx * 0x20L + 12L;
                        CU cu = prog.codeUnits.get(callVa);
                        if (cu != null && cu.eol != null) {
                            throw new AssertionError("Stale selector leaked at fn_" + idx + ": " + cu.eol);
                        }
                    }
                    CU okCu = prog.codeUnits.get(0x1000A0L + 12L);
                    if (okCu == null || !"objc_msgSend: initWithFrame:".equals(okCu.eol)) {
                        throw new AssertionError("Missing valid selector comment on fn_5");
                    }
                }

                private static void testCallGraphRefCapTruncation() {
                    Fn root = new Fn("target_fn", 0x401000L, 16);
                    Fn tailCaller = new Fn("tail_caller", 0x402000L, 16);
                    Prog prog = new Prog(new Mem(List.of()), List.of(root, tailCaller), List.of());
                    List<Reference> refs = new ArrayList<>();
                    FlowType dataFlow = new FlowType() {
                        public boolean isCall() { return false; }
                        public boolean isJump() { return false; }
                    };
                    FlowType jumpFlow = new FlowType() {
                        public boolean isCall() { return false; }
                        public boolean isJump() { return true; }
                    };
                    // 300 non-jump DATA/unwind refs before 1 JUMP ref -> exceeds cap=256 for maxNodes=10
                    for (int i = 0; i < 300; i++) {
                        final long fAddr = 0x500000L + i * 8L;
                        refs.add(new Reference() {
                            public Address getFromAddress() { return new Addr(fAddr); }
                            public FlowType getReferenceType() { return dataFlow; }
                        });
                    }
                    refs.add(new Reference() {
                        public Address getFromAddress() { return new Addr(0x402004L); }
                        public FlowType getReferenceType() { return jumpFlow; }
                    });
                    prog.refsTo.put(0x401000L, refs);

                    String json = FastCallGraphHelper.collectCallGraphJson(
                        prog, new Addr(0x401000L), 1, 10, true, false, TaskMonitor.DUMMY
                    );
                    if (json == null || !json.contains("\\"callers_truncated\\":true") || !json.contains("\\"truncated\\":true")) {
                        throw new AssertionError("Expected callers_truncated:true & truncated:true, got: " + json);
                    }
                }

                private static void buildXrefs(String binPath, String metaPath, String outPath) throws Exception {
                    // Build Program with .text (0x100000..0x100400), .bss1 (0x200000..0x201000), .bss2 (0x210000..0x211000)
                    Mem mem = new Mem(List.of(
                        new Block(".text", 0x100000L, new byte[0x400], true, true),
                        new Block(".bss1", 0x200000L, new byte[0x1000], false, true),
                        new Block(".bss2", 0x210000L, new byte[0x1000], false, true)
                    ));
                    Prog prog = new Prog(mem, List.of(new Fn("main", 0x100000L, 0x400)), List.of());
                    Arm64ParallelConstRefEngine.buildXrefCache(prog, binPath, metaPath, outPath, 2, TaskMonitor.DUMMY);
                }

                public static void main(String[] args) throws Exception {
                    testObjcClobbers();
                    testCallGraphRefCapTruncation();
                    if (args.length == 3) {
                        buildXrefs(args[0], args[1], args[2]);
                    }
                    System.out.println("JAVA_HARNESS_OK");
                }
            }
        """,
    }

    java_sources: list[str] = []
    for rel, content in ghidra_model_files.items():
        p = src_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content.strip() + "\n", encoding="utf-8")
        java_sources.append(str(p))

    for target_java in (
        "Arm64ObjcParallelResolver.java",
        "Arm64ParallelConstRefEngine.java",
        "FastCallGraphHelper.java",
    ):
        java_sources.append(str(MCP_JAVA_DIR / target_java))

    comp = subprocess.run(
        [javac, "-Xlint:all", "-Werror", "-d", str(cls_dir), *java_sources],
        capture_output=True,
        text=True,
        check=False,
    )
    assert comp.returncode == 0, f"javac failed:\nstdout={comp.stdout}\nstderr={comp.stderr}"

    # Build real ARM64 machine-code mirror for Arm64ParallelConstRefEngine:
    # - 0x200010 (.bss1): read 6x, written via sub-byte STRB [X8, #0x12] -> REJECTED
    # - 0x200024 (.bss1): read 6x, written via 8-byte STR X9, [X8, #0x20] -> REJECTED
    # - 0x200030 (.bss1): read 6x, written via constant reg-offset MOVZ X10, #0x30; STR W9, [X8, X10] -> REJECTED
    # - 0x200040 (.bss1): read 6x, in same block as dynamic reg-offset STR W9, [X8, X11, LSL #2] -> REJECTED
    # - 0x210040 (.bss2): ADRP X8, 0x210000 clobbered by MRS/UMOV/SMOV before LDR W0, [X8, #0x40] -> 0 stale reads!
    # - 0x210050 (.bss2): read 6x, 0 writes -> ONLY surviving zero-write guard!
    insns: list[int] = []
    cur_pc = 0x100000

    def _emit(word: int) -> None:
        nonlocal cur_pc
        insns.append(word & 0xFFFFFFFF)
        cur_pc += 4

    # 6 reads each for 0x200010, 0x200024, 0x200030, 0x200040 in .bss1
    _emit(_adrp(8, cur_pc, 0x200000))
    for off in (0x10, 0x24, 0x30, 0x40):
        for _ in range(6):
            _emit(_ldr_uoff(0, 8, off, size=2))
    # Sub-byte store at 0x200012 (byte +2 of 0x200010)
    _emit(_str_uoff(9, 8, 0x12, size=0))
    # Wide 8-byte store at 0x200020 (covers 0x200020..0x200027, overlapping 0x200024!)
    _emit(_str_uoff(9, 8, 0x20, size=3))
    # Constant register-offset store at 0x200030: MOVZ X10, #0x30; STR W9, [X8, X10]
    _emit(_movz(10, 0x30, sf=1))
    _emit(_str_reg(9, 8, 10, size=2, option=3, s_bit=0))
    # Dynamic register-offset store into .bss1: STR W9, [X8, X11, LSL #2] (X11 unknown!)
    _emit(_str_reg(9, 8, 11, size=2, option=3, s_bit=1))

    # H8 clobber proof in Arm64ParallelConstRefEngine on .bss2 (0x210040):
    # Each ADRP X8, 0x210000 is immediately overwritten by MRS / UMOV / SMOV before LDR W0, [X8, #0x40]!
    for clobber_x8 in (0xD53BD048, 0x0E013C08, 0x4E183C48, 0x0E052C68, 0x4E0E2C88, 0xD5280008):
        _emit(_adrp(8, cur_pc, 0x210000))
        _emit(clobber_x8)
        _emit(_ldr_uoff(0, 8, 0x40, size=2))

    # True zero-write guard in .bss2 at 0x210050: 6 clean reads, 0 writes
    _emit(_adrp(8, cur_pc, 0x210000))
    for _ in range(6):
        _emit(_ldr_uoff(0, 8, 0x50, size=2))
    _emit(0xD65F03C0)

    while len(insns) < 0x400 // 4:
        insns.append(0xD503201F)

    text_bytes = struct.pack(f"<{len(insns)}I", *insns)
    mirror = _make_mirror(
        tmp_path,
        "java_e2e",
        [
            (0x100000, text_bytes, "ram"),
            (0x200000, b"\x00" * 0x1000, "ram"),
            (0x210000, b"\x00" * 0x1000, "ram"),
        ],
    )
    xref_out = tmp_path / "java_e2e.mcp_xrefs.bin"
    try:
        run_proc = subprocess.run(
            [
                java,
                "-cp",
                str(cls_dir),
                "ghidra.mcp.HarnessMain",
                str(mirror.bin_path),
                str(mirror.meta_path),
                str(xref_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_proc.returncode == 0, f"java failed:\nstdout={run_proc.stdout}\nstderr={run_proc.stderr}"
        assert "JAVA_HARNESS_OK" in run_proc.stdout

        with XrefCache(xref_out) as xc:
            # MRS/UMOV/SMOV/SYSL killed X8 -> ZERO stale reads to 0x210040!
            assert xc.query_to(0x210040) == []
            # Sub-byte, wide, constant-indexed, and dynamic-indexed stores all flagged in .bss1!
            report = ollvm_radar.find_zero_write_bss_guards(
                xc,
                bss_ranges=[(0x200000, 0x201000, ".bss1"), (0x210000, 0x211000, ".bss2")],
                mirror=mirror,
                min_reads=5,
            )
            assert [g.address for g in report.guards] == [0x210050]
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 5. H2 (analysis) & Indirect-branch warning Medium
# ---------------------------------------------------------------------------


def test_h2_decompile_auto_recovery_requests_write_lock_and_never_materializes_under_read_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    locks = ProgramLocks(default_sync_timeout=1.0)
    catalog_obj = SeedCatalog(
        format="elf",
        arch="aarch64",
        image_base=0x400000,
        functions=(SeedFunction(0x401000, 0x401040, "seed_fn", "eh_frame"),),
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

    class _FakeFnObj:
        def __init__(self, name: str, ep: str) -> None:
            self._name, self._ep = name, ep

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> str:
            return self._ep

    class _FakeFnMgr:
        def __init__(self) -> None:
            self.functions: dict[str, _FakeFnObj] = {}

        def getFunctionContaining(self, addr: Any) -> _FakeFnObj | None:
            s = str(addr)
            if s in self.functions:
                return self.functions[s]
            try:
                va = int(s, 16)
            except ValueError:
                return None
            return self.functions.get("0x401000") if 0x401000 <= va < 0x401040 else None

        def getFunctionAt(self, addr: Any) -> _FakeFnObj | None:
            return self.functions.get(str(addr))

    class _FakeProg:
        def __init__(self) -> None:
            self.fm = _FakeFnMgr()
            self.transactions: list[str] = []

        def getFunctionManager(self) -> _FakeFnMgr:
            return self.fm

        def getListing(self) -> Any:
            return SimpleNamespace(getDefinedDataContaining=lambda _a: None, getInstructions=lambda *_a: iter(()))

        def getMemory(self) -> Any:
            blk = SimpleNamespace(isExecute=lambda: True, isInitialized=lambda: True)
            return SimpleNamespace(getBlock=lambda _a: blk, getBlocks=lambda: [blk])

        def getOptions(self, _name: str) -> Any:
            return SimpleNamespace(getString=lambda k, d=None: "fast" if k == "analysis_profile" else d)

        def startTransaction(self, desc: str) -> int:
            self.transactions.append(desc)
            return len(self.transactions)

        def endTransaction(self, _tx: int, _commit: bool) -> None:
            pass

        def save(self, _c: str, _m: Any) -> None:
            pass

    class _FakeApi:
        def __init__(self, prog: _FakeProg) -> None:
            self._prog = prog

        def getCurrentProgram(self) -> _FakeProg:
            return self._prog

        def toAddr(self, val: Any) -> str:
            v = int(val) if isinstance(val, int) else int(str(val), 16)
            return f"0x{v:x}"

        def getMemoryBlock(self, _addr: Any) -> Any:
            return SimpleNamespace(isExecute=lambda: True, isInitialized=lambda: True)

        def getFunctionContaining(self, addr: Any) -> _FakeFnObj | None:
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
        materialize_calls += 1
        fn = _FakeFnObj("seed_fn", str(entry_addr))
        prog.fm.functions[str(entry_addr)] = fn
        return fn

    class _FakeDecompiler:
        def openProgram(self, _p: object) -> bool:
            return True

        def decompileFunction(self, *_a: object) -> Any:
            return SimpleNamespace(
                decompileCompleted=lambda: True,
                getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: "int seed_fn(void) { return 7; }"),
            )

        def getLastMessage(self) -> str:
            return ""

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(runtime_mod, "_run_materialize_commands", _fake_materialize)
    monkeypatch.setattr(analysis, "_new_decompiler", _FakeDecompiler)

    # Real ProgramWorkspace stores ProgramLocks on self._eviction_program_locks (NOT self.locks)!
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=_FakePyGhidra(fake_prog)),
        project_location=project_dir,
        input_root=tmp_path,
        program_locks=locks,
    )
    assert getattr(workspace, "_eviction_program_locks") is locks
    assert not hasattr(workspace, "locks")

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, workspace)
    decomp = {t.name: t.handler for t in reg.enabled_tools()}["decompile_function"]
    req_write = getattr(decomp, "_requires_write_lock")

    try:
        pid = workspace.open_program(binary, analyze=False).program_id
        # Persist seed catalog into the real project .rep directory
        with workspace._lock:
            rec = workspace._programs[pid]
            rep_dir = Path(rec.project_key[0]) / f"{rec.project_key[1]}.rep"
        save_seed_catalog(catalog_obj, rep_dir / ".mcp_seeds.json")

        # Simulate real idle/LRU eviction (workspace.close(pid, evict=True))
        workspace.close(pid, evict=True)
        assert workspace.contains(pid) is False
        assert workspace.resolve_program_id(pid, include_restorable=True) == pid

        # 1) Before auto-reopen, _requires_write_lock MUST return True!
        assert req_write({"program_id": pid, "address": "0x401010"}) is True

        # 2) Under a real ProgramLocks read lock (both hold_read and delegated_turn(is_read=True)),
        #    auto-reopen MUST NOT materialize or start any ProgramDB transaction!
        with locks.hold_read(pid):
            with pytest.raises(ToolInputError, match="只读并发锁"):
                decomp(pid, "0x401010", auto_synthesize=False)
        assert materialize_calls == 0
        assert fake_prog.transactions == []

        # Evict again and verify worker-thread delegated read turn is also blocked
        workspace.close(pid, evict=True)
        assert workspace.contains(pid) is False
        with locks.delegated_turn(pid, is_read=True):
            with pytest.raises(ToolInputError, match="只读并发锁"):
                decomp(pid, "0x401010", auto_synthesize=False)
        assert materialize_calls == 0
        assert fake_prog.transactions == []

        # 3) Evict once more and call under a real write lock -> auto-reopens, materializes cleanly, and decompiles!
        workspace.close(pid, evict=True)
        with locks.hold(pid):
            out = decomp(pid, "0x401010", resolve_objc=False)
        assert materialize_calls == 1
        assert "return 7;" in out["c"]
    finally:
        workspace.close_all()


def test_medium_decompile_indirect_branch_warning_ignores_jumptable_text_and_scans_past_20k(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Flow:
        def __init__(self, computed_jump: bool) -> None:
            self._cj = computed_jump

        def isJump(self) -> bool:
            return self._cj

        def isComputed(self) -> bool:
            return self._cj

    class _Insn:
        def __init__(self, addr: int, computed_jump: bool = False) -> None:
            self._addr = f"0x{addr:x}"
            self._flow = _Flow(computed_jump)

        def getAddress(self) -> str:
            return self._addr

        def getFlowType(self) -> _Flow:
            return self._flow

        def getFlows(self) -> list[Any]:
            return []

    # Place unresolved indirect jump at instruction #24,500 (past old 20,000 _SKELETON_MAX_SCAN_INSNS cap!)
    insns = [_Insn(0x400000 + i * 4, computed_jump=(i == 24_500)) for i in range(25_000)]
    br_addr_hex = f"0x{0x400000 + 24_500 * 4:x}"

    listing_obj = SimpleNamespace(getInstructions=lambda _body, _fwd: iter(insns))
    fn_obj = SimpleNamespace(
        getName=lambda: "big_switch_fn",
        getEntryPoint=lambda: "0x400000",
        getBody=lambda: object(),
    )
    prog_obj = SimpleNamespace(getListing=lambda: listing_obj, getMemory=lambda: None)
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
            # Incidental "jumptable" string literal & comment MUST NOT mask the warning!
            return SimpleNamespace(
                getC=lambda: 'int big_switch_fn(void) {\n  // jumptable dispatch\n  puts("jumptable ok");\n  return 0;\n}\n'
            )

    class _FakeDecompiler:
        def decompileFunction(self, *_a: Any) -> _FakeDecompResults:
            return _FakeDecompResults()

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_configure_and_open_decompiler", lambda *_a, **_k: _FakeDecompiler())

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, ws)  # type: ignore[arg-type]
    decomp = {t.name: t.handler for t in reg.enabled_tools()}["decompile_function"]

    out = decomp("p1", "0x400000", resolve_objc=False)
    assert out["warnings"] == ["unresolved_indirect_branch_in_function"]
    assert out["unresolved_indirect_branches"] == [br_addr_hex]
    assert "WARNING: unresolved_indirect_branch_in_function" in out["c"]


# ---------------------------------------------------------------------------
# 6. Mediums: inspection const_prop timeout cache & unscanned no-mirror notice
# ---------------------------------------------------------------------------


def test_medium_const_prop_search_never_caches_non_sandbox_timeout_and_flags_unscanned_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = struct.pack("<2I", _movz(0, 0x1337), _bl(4))
    mirror = _make_mirror(tmp_path, "cp_timeout", [(0x1000, code, "ram")])
    artifact_store: dict[tuple[str, str], Any] = {}

    def _cached_artifact(pid: str, key: str, loader: Any) -> Any:
        ck = (pid, key)
        if ck not in artifact_store:
            artifact_store[ck] = loader()
        return artifact_store[ck]

    api_obj = SimpleNamespace(
        getCurrentProgram=lambda: SimpleNamespace(getMemory=lambda: None),
        toAddr=lambda s: int(str(s), 16),
    )
    current_mirror: list[MemoryMirror | None] = [mirror]
    ws = SimpleNamespace(
        get=lambda _pid: api_obj,
        get_existing_memory_mirror=lambda _pid: current_mirror[0],
        cached_artifact=_cached_artifact,
    )
    reg = ToolRegistry()
    inspection.register_inspection_tools(reg, ws)  # type: ignore[arg-type]
    cp_search = {t.name: t.handler for t in reg.all_tools()}["const_prop_search"]

    try:
        # 1) Simulate non-sandbox scan budget expiration (sandbox deadline is None!)
        assert const_prop._sandbox_budget_state() == (None, False)
        monkeypatch.setattr(const_prop, "DEFAULT_SCAN_BUDGET_SECONDS", -1.0)
        res_to = cp_search("p1", value=0x1337)
        assert res_to["timed_out"] is True
        assert res_to["partial"] is True
        assert res_to["total"] == 0
        assert artifact_store == {}

        # Restore normal budget -> next query MUST rebuild cleanly and find 0x1337!
        monkeypatch.setattr(const_prop, "DEFAULT_SCAN_BUDGET_SECONDS", 15.0)
        res_ok = cp_search("p1", value=0x1337)
        assert res_ok.get("timed_out") is not True
        assert res_ok["total"] == 1
        assert res_ok["matches"][0]["value"] == 0x1337
        assert len(artifact_store) == 1

        # 2) Mirror absent + single-sided bound or >16 MiB range -> explicit incomplete & unscanned_reason!
        current_mirror[0] = None
        res_single = cp_search("p1", value=0x1337, start_address="0x1000")
        assert res_single["incomplete"] is True
        assert res_single["partial"] is True
        assert res_single["unscanned_reason"] == "single_sided_bound_without_memory_mirror"

        res_huge = cp_search("p1", value=0x1337, start_address="0x1000", end_address="0x2001000")
        assert res_huge["incomplete"] is True
        assert res_huge["partial"] is True
        assert res_huge["unscanned_reason"] == "range_exceeds_16mib_without_memory_mirror"
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 7. Medium: tools/listing.py sorts real refs ahead of .eh_frame before limit
# ---------------------------------------------------------------------------


def test_medium_references_list_prioritizes_code_over_eh_frame_before_limit_truncation() -> None:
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
            self._name = name
            self._flow = is_flow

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
    # 30 .eh_frame unwind records followed by 3 real .text call references!
    all_to_refs = [
        *[_Ref(0x00500000 + i * 8, target_off, "DATA", False) for i in range(30)],
        _Ref(0x00402010, target_off, "UNCONDITIONAL_CALL", True),
        _Ref(0x00402050, target_off, "UNCONDITIONAL_CALL", True),
        _Ref(0x00402090, target_off, "UNCONDITIONAL_CALL", True),
    ]
    blocks = [
        _Block(".text", 0x00400000, 0x10000, True),
        _Block(".eh_frame", 0x00500000, 0x10000, False),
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

    # Single-address query with small limit=3 -> MUST return the 3 real .text callers, NOT .eh_frame!
    out_single = refs_tool("p1", address="0x401000", direction="to", limit=3, fallback_scan="never")
    assert [r["from"] for r in out_single["references"]] == ["00402010", "00402050", "00402090"]
    assert all(not r.get("is_unwind_metadata") for r in out_single["references"])
    assert out_single["truncated"] is True

    # Batch-addresses query with small limit=3 -> MUST also return the 3 real .text callers!
    out_batch = refs_tool("p1", addresses=["0x401000"], direction="to", limit=3, fallback_scan="never")
    batch_item = out_batch["results"]["0x401000"]
    assert [r["from"] for r in batch_item["references"]] == ["00402010", "00402050", "00402090"]
    assert batch_item["truncated"] is True


# ---------------------------------------------------------------------------
# 8. Medium: memory_cache nibble wildcard translates <= 2 MiB on 2 MiB zeros
# ---------------------------------------------------------------------------


def test_medium_memory_cache_nibble_wildcard_translates_each_1mib_chunk_once(tmp_path: Path) -> None:
    two_mib = 2 * 1024 * 1024
    pat = compile_hex_pattern("0? 0?")
    assert not pat.anchor

    translated_bytes = 0

    class _CountingBytesWrapper:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __len__(self) -> int:
            return len(self._raw)

        def __getitem__(self, item: Any) -> Any:
            if isinstance(item, slice):
                chunk = self._raw[item]

                class _TrProxy:
                    def translate(self, table: bytes) -> bytes:
                        nonlocal translated_bytes
                        translated_bytes += len(chunk)
                        return chunk.translate(table)

                return _TrProxy()
            return self._raw[item]

    buf = _CountingBytesWrapper(b"\x00" * two_mib)
    it = memory_cache.iter_byte_pattern_matches(buf, pat, 0, two_mib)  # type: ignore[arg-type]
    first_100 = [next(it) for _ in range(100)]
    assert first_100 == list(range(100))
    # First 100 hits all reside in chunk 0 -> translates strictly ONE 1 MiB chunk (<= 2 MiB, NOT ~100 MiB!)
    assert translated_bytes == 1024 * 1024

    # Even scanning hits across BOTH 1 MiB chunks translates strictly 2 MiB total!
    mirror = _make_mirror(tmp_path, "nibble_2mib", [(0x100000, b"\x00" * two_mib, "ram")])
    try:
        res = search_bytes_in_mirror(mirror, pat, start_address=None, max_results=100, scan_limit=two_mib)
        assert res is not None
        assert len(res["matches"]) == 100  # type: ignore[arg-type]
        assert res["matches"][0] == "00100000"  # type: ignore[index]
        assert res["matches"][99] == f"{0x100000 + 99:08x}"  # type: ignore[index]
        assert res["truncated"] is True
    finally:
        mirror.close()


# ---------------------------------------------------------------------------
# 9. Medium: pcode_emulator incremental dirty tracking on x86_64 + manual writes
# ---------------------------------------------------------------------------


def test_medium_pcode_emulator_incremental_dirty_bytes_across_manual_writes_and_x86_64() -> None:
    # 1) GhidraEmulatorBackend on x86_64 (link_register=None -> pushes stack sentinel via write_memory)
    #    PLUS initial_memory manual write overlapping emulated writes!
    get_ranges_calls = 0

    class _Addr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def getAddressSpace(self) -> Any:
            return SimpleNamespace(getName=lambda: "ram")

    class _Range:
        def __init__(self, lo: int, length: int) -> None:
            self._lo, self._len = lo, length

        def getMinAddress(self) -> _Addr:
            return _Addr(self._lo)

        def getLength(self) -> int:
            return self._len

    class _TrackedSet:
        def __init__(self) -> None:
            self.bytes_set: set[int] = set()

        def getNumAddresses(self) -> int:
            return len(self.bytes_set)

        def intersectRange(self, lo: _Addr, hi: _Addr) -> Any:
            lo_v, hi_v = lo.getOffset(), hi.getOffset()
            cnt = sum(1 for a in self.bytes_set if lo_v <= a <= hi_v)
            return SimpleNamespace(getNumAddresses=lambda: cnt)

        def getAddressRanges(self) -> list[_Range]:
            nonlocal get_ranges_calls
            get_ranges_calls += 1
            return [_Range(a, 1) for a in sorted(self.bytes_set)]

    class _FakeHelper:
        def __init__(self) -> None:
            self.regs: dict[str, int] = {}
            self.mem: dict[int, int] = {}
            self.tracked_set = _TrackedSet()
            self.step_idx = 0

        def enableMemoryWriteTracking(self, _en: bool) -> None:
            pass

        def readRegister(self, name: str) -> int:
            return self.regs.get(name, 0)

        def writeRegister(self, name: str, val: int) -> None:
            self.regs[name] = int(val)

        def getExecutionAddress(self) -> _Addr:
            return _Addr(self.regs.get("RIP", 0))

        def readMemory(self, addr: _Addr, length: int) -> bytes:
            base = addr.getOffset()
            return bytes(self.mem.get(base + i, 0) for i in range(length))

        def writeMemory(self, addr: _Addr, data: bytes) -> None:
            base = addr.getOffset()
            for i, b in enumerate(data):
                self.mem[base + i] = b

        def getTrackedMemoryWriteSet(self) -> _TrackedSet:
            return self.tracked_set

        def step(self, _mon: Any) -> bool:
            if self.step_idx < 200:
                # Step 0..1 overlap the 8-byte initial_memory at 0x500000..0x500007!
                dst = 0x500000 + self.step_idx * 4
                for i in range(4):
                    self.mem[dst + i] = 0x41
                    self.tracked_set.bytes_set.add(dst + i)
                self.step_idx += 1
                self.regs["RIP"] = 0x401000
                return True
            # Simulated RET on x86_64: pop return sentinel from RSP into RIP
            rsp = self.regs["RSP"]
            ret_va = int.from_bytes(bytes(self.mem.get(rsp + i, 0) for i in range(8)), "little")
            self.regs["RSP"] = rsp + 8
            self.regs["RIP"] = ret_va
            return True

        def dispose(self) -> None:
            pass

    prog = SimpleNamespace(
        getLanguageID=lambda: "x86:LE:64:default",
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: SimpleNamespace(
            isBigEndian=lambda: False,
            getBlock=lambda _a: SimpleNamespace(isExternalBlock=lambda: False, isInitialized=lambda: True, getName=lambda: ".text"),
            getBytes=lambda _a, _b: 0,
        ),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getName=lambda: "ram", getAddress=lambda o: _Addr(int(o)))
        ),
        getSymbolTable=lambda: None,
        getFunctionManager=lambda: None,
    )
    helper = _FakeHelper()
    backend = GhidraEmulatorBackend(prog, helper_factory=lambda _p: helper)
    res = emulate_function_bounded(
        0x401000,
        backend=backend,
        initial_memory={0x500000: b"INITDATA"},  # 8 manual bytes [0x500000, 0x500008)
        max_steps=500,
        max_dirty_bytes=10_000,
    )
    assert res.stop_reason == StopReason.RETURNED
    assert res.steps == 201
    # 200 * 4 = 800 bytes [0x500000, 0x500320), overlapping [0x500000, 0x500008) -> exact union = 800 bytes!
    assert res.total_dirty_bytes == 800
    # Crucial O(1) proof: getAddressRanges() was NEVER called during any of the 201 steps
    # (only once at the end in _build_dirty_regions)!
    assert get_ranges_calls == 1

    # 2) Pure-protocol custom EmulatorBackend on x86_64 (NO get_dirty_byte_count, NO private _written_ranges)
    class _ProtocolOnlyX86Backend:
        def __init__(self) -> None:
            self._arch: ArchProfile = ARCH_X86_64
            self._regs: dict[str, int] = {}
            self._mem: dict[int, int] = {}
            self._log: list[tuple[int, int]] = []
            self._step = 0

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
            return self._regs.get("RIP", 0)

        def set_pc(self, address: int) -> None:
            self._regs["RIP"] = int(address)

        def read_memory(self, address: int, length: int) -> bytes:
            return bytes(self._mem.get(address + i, 0) for i in range(length))

        def write_memory(self, address: int, data: bytes) -> None:
            for i, b in enumerate(data):
                self._mem[address + i] = b
            if data:
                self._log.append((address, len(data)))

        def step(self) -> bool:
            if self._step < 12:
                self.write_memory(0x600000 + self._step * 4, b"ABCD")
                self._step += 1
                return True
            rsp = self._regs["RSP"]
            self._regs["RIP"] = int.from_bytes(self.read_memory(rsp, 8), "little")
            return True

        def get_last_error(self) -> str | None:
            return None

        def is_address_mapped(self, _address: int) -> bool:
            return True

        def resolve_external(self, _address: int) -> tuple[bool, str | None]:
            return False, None

        def get_written_ranges(self) -> tuple[tuple[int, int], ...]:
            return tuple(self._log)

        def read_original_memory(self, _address: int, _length: int) -> bytes | None:
            return None

        def dispose(self) -> None:
            pass

    proto_res = emulate_function_bounded(
        0x401000,
        backend=_ProtocolOnlyX86Backend(),
        initial_memory={0x600000: b"01234567"},
        # Steps 1..2 overlap initial_memory [0x600000, 0x600008) (still 8 bytes);
        # Steps 3..5 reach 12, 16, 20 bytes; Step 6 reaches 24 > 20 -> DIRTY_LIMIT at step 6!
        max_dirty_bytes=20,
    )
    assert proto_res.stop_reason == StopReason.DIRTY_LIMIT
    assert proto_res.steps == 6
