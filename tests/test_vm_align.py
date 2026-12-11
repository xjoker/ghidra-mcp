"""Unit tests for cross-build VM handler behavioral fingerprinting & alignment."""

from __future__ import annotations

import random

import pytest

from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode
from ghidra_mcp.vm_align import (
    SEMANTIC_CATEGORIES,
    VmHandlerProfile,
    align_vm_handlers,
    compute_handler_fingerprint,
    extract_vm_handlers,
)


def _ins(addr: int, mn: str, ops: str = "") -> InstructionNode:
    text = f"{mn} {ops}".strip()
    return InstructionNode(address=addr, mnemonic=mn, operands=ops, text=text)


# ---------------------------------------------------------------------------
# 1. Behavioral Fingerprinting: Invariance & Categorization
# ---------------------------------------------------------------------------


def test_fingerprint_register_and_immediate_invariance() -> None:
    """Renaming GPRs, randomizing immediates, and inserting NOP/BTI yields identical hash."""
    build_a = [
        _ins(0x1000, "LDR", "x0, [x19, #0x10]"),
        _ins(0x1004, "MOVZ", "w1, #0x1337"),
        _ins(0x1008, "EOR", "w0, w0, w1"),
        _ins(0x100C, "LSL", "w0, w0, #3"),
        _ins(0x1010, "ADD", "w0, w0, #0x42"),
        _ins(0x1014, "STR", "w0, [x19, #0x18]"),
        _ins(0x1018, "B", "0x1000"),
    ]
    build_b = [
        _ins(0x9000, "BTI", "j"),
        _ins(0x9004, "LDR", "x12, [x25, #0x70]"),
        _ins(0x9008, "NOP", ""),
        _ins(0x900C, "MOVZ", "w14, #0xBEEF"),
        _ins(0x9010, "EOR", "w12, w12, w14"),
        _ins(0x9014, "LSL", "w12, w12, #7"),
        _ins(0x9018, "ADD", "w12, w12, #0x99"),
        _ins(0x901C, "STR", "w12, [x25, #0x88]"),
        _ins(0x9020, "B", "0x8F00"),
    ]

    fp_a = compute_handler_fingerprint(build_a, block_count=1)
    fp_b = compute_handler_fingerprint(build_b, block_count=1)

    assert fp_a.counts == fp_b.counts
    assert fp_a.vector == fp_b.vector
    assert fp_a.ext_calls == fp_b.ext_calls == ()
    assert fp_a.semantic_hash == fp_b.semantic_hash
    assert len(fp_a.semantic_hash) == 16
    assert sum(fp_a.vector) == pytest.approx(1.0)
    assert fp_a.counts["mem_load"] == 1
    assert fp_a.counts["move"] == 1
    assert fp_a.counts["logic"] == 1
    assert fp_a.counts["shift"] == 1
    assert fp_a.counts["arith"] == 1
    assert fp_a.counts["mem_store"] == 1
    assert fp_a.counts["branch"] == 1


def test_fingerprint_all_categories_and_ext_call_normalization() -> None:
    """Verify all 11 semantic buckets across ARM64/x86-64 and external call filtering."""
    insns = [
        # stack
        _ins(0x100, "STP", "x29, x30, [sp, #-0x10]!"),
        _ins(0x104, "PUSH", "rbx"),
        # mem_load & mem_store (ARM64 + x86)
        _ins(0x108, "LDR", "x0, [x1, #8]"),
        _ins(0x10C, "MOV", "rax, [rbx + 0x10]"),
        _ins(0x110, "STR", "x0, [x2, #4]"),
        _ins(0x114, "MOV", "[rcx + 0x20], rdx"),
        # arith, logic, shift, mul_div
        _ins(0x118, "SUBS", "w3, w4, #1"),
        _ins(0x11C, "XOR", "eax, ebx"),
        _ins(0x120, "ROR", "x5, x6, #5"),
        _ins(0x124, "MUL", "x7, x8, x9"),
        # cmp (flag-only SUBS wzr + CMP)
        _ins(0x128, "SUBS", "wzr, w3, #0"),
        _ins(0x12C, "CMP", "x0, x1"),
        # move (including LEA and CSEL)
        _ins(0x130, "LEA", "rdi, [rsi + 0x8]"),
        _ins(0x134, "CSEL", "x0, x1, x2, eq"),
        # calls: named externals vs register/address/auto-label
        _ins(0x138, "BL", "sym.imp.memcpy"),
        _ins(0x13C, "CALL", "0x401000 <SHA256_Update@plt>"),
        _ins(0x140, "BL", "EXTERNAL::memcpy"),
        _ins(0x144, "BLR", "x8"),
        _ins(0x148, "BL", "0x402000"),
        _ins(0x14C, "BL", "FUN_00102030"),
        # branch
        _ins(0x150, "B.NE", "0x100"),
    ]

    fp = compute_handler_fingerprint(insns, block_count=2)
    assert set(fp.counts.keys()) == set(SEMANTIC_CATEGORIES)
    assert fp.counts["stack"] == 2
    assert fp.counts["mem_load"] == 2
    assert fp.counts["mem_store"] == 2
    assert fp.counts["arith"] == 1
    assert fp.counts["logic"] == 1
    assert fp.counts["shift"] == 1
    assert fp.counts["mul_div"] == 1
    assert fp.counts["cmp"] == 2
    assert fp.counts["move"] == 2
    assert fp.counts["call"] == 6
    assert fp.counts["branch"] == 1
    assert fp.ext_calls == ("SHA256_Update", "memcpy")
    assert fp.block_count == 2
    assert fp.insn_count == len(insns)

    # Different block count must change semantic_hash even with identical instructions
    fp_other_blocks = compute_handler_fingerprint(insns, block_count=3)
    assert fp_other_blocks.semantic_hash != fp.semantic_hash

    d = fp.to_dict()
    assert d["semantic_hash"] == fp.semantic_hash
    assert d["ext_calls"] == ["SHA256_Update", "memcpy"]
    assert set(d["vector"].keys()) == set(SEMANTIC_CATEGORIES)


# ---------------------------------------------------------------------------
# 2. Dispatcher & Handler Extraction
# ---------------------------------------------------------------------------


def test_extract_handlers_with_pre_dispatcher_multiblock_and_shared_tail() -> None:
    """Extracts private handler bodies while stopping at pre-dispatcher & shared tail."""
    # Entry (0x1000) -> Pre-dispatcher P (0x1010) -> Dispatcher D (0x1020)
    # Handlers:
    #   H1 (0x2000): 1 block -> SharedTail (0x9000) -> P
    #   H2 (0x2100): 2 blocks (0x2100 -> 0x2120) -> SharedTail (0x9000) -> P
    #   H3 (0x2200): 3-block diamond (0x2200 -> 0x2220 / 0x2240 -> P)
    #   H4 (0x2300): VM_HALT -> RET (no back-edge)
    blocks = [
        BasicBlockNode(
            address=0x1000,
            end_address=0x1010,
            successors=(0x1010,),
            instructions=(_ins(0x1000, "MOV", "x19, x0"), _ins(0x1004, "B", "0x1010")),
        ),
        BasicBlockNode(
            address=0x1010,
            end_address=0x1020,
            successors=(0x1020,),
            instructions=(_ins(0x1010, "LDRB", "w8, [x19], #1"), _ins(0x1014, "B", "0x1020")),
        ),
        BasicBlockNode(
            address=0x1020,
            end_address=0x1030,
            successors=(0x2000, 0x2100, 0x2200, 0x2300),
            instructions=(_ins(0x1020, "BR", "x9"),),
        ),
        # H1
        BasicBlockNode(
            address=0x2000,
            end_address=0x2010,
            successors=(0x9000,),
            instructions=(_ins(0x2000, "ADD", "x0, x1, x2"), _ins(0x2004, "B", "0x9000")),
        ),
        # H2 (2 private blocks)
        BasicBlockNode(
            address=0x2100,
            end_address=0x2110,
            successors=(0x2120,),
            instructions=(_ins(0x2100, "EOR", "x0, x1, x2"), _ins(0x2104, "B", "0x2120")),
        ),
        BasicBlockNode(
            address=0x2120,
            end_address=0x2130,
            successors=(0x9000,),
            instructions=(_ins(0x2120, "LSR", "x0, x0, #4"), _ins(0x2124, "B", "0x9000")),
        ),
        # H3 (3 private blocks)
        BasicBlockNode(
            address=0x2200,
            end_address=0x2210,
            successors=(0x2220, 0x2240),
            instructions=(_ins(0x2200, "CMP", "x0, #0"), _ins(0x2204, "B.EQ", "0x2220")),
        ),
        BasicBlockNode(
            address=0x2220,
            end_address=0x2230,
            successors=(0x1010,),
            instructions=(_ins(0x2220, "MUL", "x0, x0, x1"), _ins(0x2224, "B", "0x1010")),
        ),
        BasicBlockNode(
            address=0x2240,
            end_address=0x2250,
            successors=(0x1010,),
            instructions=(_ins(0x2240, "UDIV", "x0, x0, x1"), _ins(0x2244, "B", "0x1010")),
        ),
        # H4 (halt)
        BasicBlockNode(
            address=0x2300,
            end_address=0x2308,
            successors=(),
            instructions=(_ins(0x2300, "MOV", "x0, #0"), _ins(0x2304, "RET", "")),
        ),
        # Shared epilogue tail (reachable from H1 and H2, must be excluded from both)
        BasicBlockNode(
            address=0x9000,
            end_address=0x9010,
            successors=(0x1010,),
            instructions=(
                _ins(0x9000, "STR", "x0, [x20]"),
                _ins(0x9004, "ADD", "x20, x20, #8"),
                _ins(0x9008, "B", "0x1010"),
            ),
        ),
    ]

    labels = {0x2000: "VM_ADD", 0x2100: "VM_XOR_SHIFT", 0x2200: "VM_MULDIV", 0x2300: "VM_HALT"}
    profiles = extract_vm_handlers(blocks, min_handlers=4, opcode_labels=labels)
    assert len(profiles) == 4

    by_addr = {p.entry_address: p for p in profiles}
    assert by_addr[0x2000].opcode_label == "VM_ADD"
    assert by_addr[0x2000].block_addresses == (0x2000,)
    assert by_addr[0x2000].block_count == 1
    assert by_addr[0x2000].insn_count == 2
    assert by_addr[0x2000].dispatcher_address == 0x1020

    assert by_addr[0x2100].block_addresses == (0x2100, 0x2120)
    assert by_addr[0x2100].block_count == 2
    assert by_addr[0x2100].insn_count == 4

    assert by_addr[0x2200].block_addresses == (0x2200, 0x2220, 0x2240)
    assert by_addr[0x2200].block_count == 3
    assert by_addr[0x2200].fingerprint.counts["mul_div"] == 2

    assert by_addr[0x2300].opcode_label == "VM_HALT"
    assert by_addr[0x2300].block_count == 1


def test_extract_handlers_ignores_non_looping_switch_and_accepts_dicts() -> None:
    """A high-fanout switch with no back-edge is not a VM dispatcher; dict inputs work."""
    non_looping_switch = [
        {"address": "0x1000", "successors": ["0x2000", "0x2010", "0x2020", "0x2030"], "instructions": ["BR x8"]},
        {"address": "0x2000", "successors": ["0x3000"], "instructions": ["ADD x0, x0, #1"]},
        {"address": "0x2010", "successors": ["0x3000"], "instructions": ["SUB x0, x0, #1"]},
        {"address": "0x2020", "successors": ["0x3000"], "instructions": ["EOR x0, x0, #1"]},
        {"address": "0x2030", "successors": ["0x3000"], "instructions": ["LSL x0, x0, #1"]},
        {"address": "0x3000", "successors": [], "instructions": ["RET"]},
    ]
    assert extract_vm_handlers(non_looping_switch, min_handlers=4) == []

    # Turn it into a loop by adding back-edges to 0x1000
    looping = list(non_looping_switch[:-1])
    for blk in looping[1:]:
        blk["successors"] = ["0x1000"]
    profiles = extract_vm_handlers(looping, min_handlers=4, opcode_labels={"0x2000": "OP_INC"})
    assert len(profiles) == 4
    assert profiles[0].opcode_label == "OP_INC"


# ---------------------------------------------------------------------------
# 3. 14-Opcode Shuffled Cross-Build VM Alignment (>=90% 1-to-1 recovery)
# ---------------------------------------------------------------------------


def _make_14_opcode_vm_specs() -> list[tuple[str, list[list[tuple[str, str]]]]]:
    """Return 14 distinct VM opcode handler templates as lists of basic blocks.

    Each template uses abstract register placeholders ``{r0}..{r4}`` and
    immediate placeholders ``{imm0}..{imm2}`` so build v2.10.5 and build v2.10.9
    can instantiate the exact same semantic VM with renamed registers,
    randomized opcode constants, and shuffled layout.
    """
    return [
        # 1. VM_ADD: pure arithmetic accumulation
        (
            "VM_ADD",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("ADD", "{r1}, {r0}, #{imm1}"),
                    ("ADD", "{r1}, {r1}, {r2}"),
                    ("SUB", "{r1}, {r1}, #{imm2}"),
                    ("ADD", "{r0}, {r1}, {r3}"),
                    ("STR", "{r0}, [{r4}, #{imm0}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 2. VM_XOR_MIX: bitwise logic heavy
        (
            "VM_XOR_MIX",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("EOR", "{r0}, {r0}, {r1}"),
                    ("ORR", "{r2}, {r0}, {r3}"),
                    ("AND", "{r0}, {r2}, #{imm1}"),
                    ("BIC", "{r0}, {r0}, {r1}"),
                    ("EOR", "{r0}, {r0}, #{imm2}"),
                    ("STR", "{r0}, [{r4}, #{imm0}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 3. VM_SHL_ROT: shift/rotate heavy
        (
            "VM_SHL_ROT",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("LSL", "{r1}, {r0}, #{imm1}"),
                    ("LSR", "{r2}, {r0}, #{imm2}"),
                    ("ROR", "{r1}, {r1}, #5"),
                    ("ASR", "{r2}, {r2}, #3"),
                    ("ORR", "{r0}, {r1}, {r2}"),
                    ("STR", "{r0}, [{r4}, #{imm0}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 4. VM_MUL_DIV: multiply/divide heavy
        (
            "VM_MUL_DIV",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("MUL", "{r1}, {r0}, {r2}"),
                    ("MADD", "{r1}, {r1}, {r3}, {r0}"),
                    ("UDIV", "{r0}, {r1}, {r2}"),
                    ("MSUB", "{r0}, {r0}, {r2}, {r1}"),
                    ("STR", "{r0}, [{r4}, #{imm0}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 5. VM_MEM_LOAD: bulk memory load
        (
            "VM_MEM_LOAD",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("LDR", "{r1}, [{r0}, #8]"),
                    ("LDRB", "{r2}, [{r0}, #16]"),
                    ("LDRH", "{r3}, [{r0}, #24]"),
                    ("LDUR", "{r0}, [{r1}, #-8]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 6. VM_MEM_STORE: bulk memory store
        (
            "VM_MEM_STORE",
            [
                [
                    ("STR", "{r0}, [{r4}, #{imm0}]"),
                    ("STR", "{r1}, [{r4}, #16]"),
                    ("STRB", "{r2}, [{r4}, #24]"),
                    ("STRH", "{r3}, [{r4}, #28]"),
                    ("STUR", "{r0}, [{r4}, #-8]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 7. VM_CMP_JCC: multi-block conditional compare/branch
        (
            "VM_CMP_JCC",
            [
                [
                    ("CMP", "{r0}, {r1}"),
                    ("TST", "{r0}, #{imm0}"),
                    ("CCMP", "{r2}, {r3}, #0, ne"),
                    ("B.EQ", "NEXT1"),
                ],
                [
                    ("CSET", "{r0}, lt"),
                    ("CMP", "{r0}, #{imm1}"),
                    ("B", "DISP"),
                ],
            ],
        ),
        # 8. VM_STACK_FRAME: stack spill/fill heavy
        (
            "VM_STACK_FRAME",
            [
                [
                    ("STP", "{r0}, {r1}, [sp, #-0x20]!"),
                    ("STP", "{r2}, {r3}, [sp, #0x10]"),
                    ("LDR", "{r0}, [sp, #0x08]"),
                    ("STR", "{r1}, [sp, #0x18]"),
                    ("LDP", "{r2}, {r3}, [sp, #0x10]"),
                    ("LDP", "{r0}, {r1}, [sp], #0x20"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 9. VM_MOV_CONST: move/constant materialization heavy
        (
            "VM_MOV_CONST",
            [
                [
                    ("MOVZ", "{r0}, #{imm0}"),
                    ("MOVK", "{r0}, #{imm1}, LSL #16"),
                    ("MOV", "{r1}, {r0}"),
                    ("CSEL", "{r2}, {r1}, {r3}, ne"),
                    ("SXTW", "{r0}, {r2}"),
                    ("UXTB", "{r1}, {r0}"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 10. VM_CALL_MEMCPY: external call wrapper (memcpy)
        (
            "VM_CALL_MEMCPY",
            [
                [
                    ("MOV", "{r0}, {r1}"),
                    ("MOV", "{r2}, #{imm0}"),
                    ("BL", "sym.imp.memcpy"),
                    ("STR", "{r0}, [{r4}, #{imm1}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 11. VM_CALL_MALLOC: same wrapper shape as memcpy, distinguished by ext_calls
        (
            "VM_CALL_MALLOC",
            [
                [
                    ("MOV", "{r0}, {r1}"),
                    ("MOV", "{r2}, #{imm0}"),
                    ("BL", "sym.imp.malloc"),
                    ("STR", "{r0}, [{r4}, #{imm1}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 12. VM_CALL_SHA256: multi-call crypto handler
        (
            "VM_CALL_SHA256",
            [
                [
                    ("LDR", "{r0}, [{r4}, #{imm0}]"),
                    ("BL", "SHA256_Init"),
                    ("BL", "SHA256_Update"),
                    ("BL", "SHA256_Final"),
                    ("STR", "{r0}, [{r4}, #{imm1}]"),
                    ("B", "DISP"),
                ]
            ],
        ),
        # 13. VM_HASH_LOOP: 3-block handler mixing shift + logic + arith + cmp
        (
            "VM_HASH_LOOP",
            [
                [
                    ("MOVZ", "{r0}, #{imm0}"),
                    ("B", "NEXT1"),
                ],
                [
                    ("LSL", "{r1}, {r0}, #5"),
                    ("ADD", "{r0}, {r1}, {r0}"),
                    ("EOR", "{r0}, {r0}, {r2}"),
                    ("SUB", "{r3}, {r3}, #1"),
                    ("CMP", "{r3}, #0"),
                    ("B.NE", "NEXT2"),
                ],
                [
                    ("STR", "{r0}, [{r4}, #{imm1}]"),
                    ("B", "DISP"),
                ],
            ],
        ),
        # 14. VM_HALT_RET: exit handler with no back-edge
        (
            "VM_HALT_RET",
            [
                [
                    ("LDP", "{r0}, {r1}, [sp], #0x10"),
                    ("MOV", "{r0}, #{imm0}"),
                    ("RET", ""),
                ]
            ],
        ),
    ]


def _instantiate_vm_cfg(
    specs: list[tuple[str, list[list[tuple[str, str]]]]],
    *,
    base_addr: int,
    reg_map: dict[str, str],
    imm_values: tuple[int, int, int],
    perturb_labels: set[str] | None = None,
) -> tuple[list[BasicBlockNode], dict[int, str]]:
    """Build a complete CFG from handler specs with custom registers & immediates."""
    disp_addr = base_addr
    handler_entries: list[int] = []
    blocks: list[BasicBlockNode] = []
    label_by_entry: dict[int, str] = {}
    perturb = perturb_labels or set()

    cursor = base_addr + 0x1000
    for label, block_templates in specs:
        entry_addr = cursor
        handler_entries.append(entry_addr)
        label_by_entry[entry_addr] = label

        block_addrs = [cursor + i * 0x80 for i in range(len(block_templates))]
        for b_idx, insn_specs in enumerate(block_templates):
            b_addr = block_addrs[b_idx]
            insns: list[InstructionNode] = []
            succs: list[int] = []

            if label in perturb and b_idx == 0:
                # Simulate minor cross-build compiler drift (padding + extra move)
                insns.append(_ins(b_addr, "NOP", ""))
                insns.append(_ins(b_addr + 2, "MOV", f"{reg_map['r4']}, {reg_map['r4']}"))

            for i_idx, (mn, op_tmpl) in enumerate(insn_specs):
                if op_tmpl == "DISP":
                    ops = f"0x{disp_addr:x}"
                    succs.append(disp_addr)
                elif op_tmpl == "NEXT1":
                    nxt = block_addrs[1]
                    ops = f"0x{nxt:x}"
                    succs.append(nxt)
                    if mn.startswith("B.") and b_idx + 1 < len(block_addrs):
                        # fallthrough stays inside handler
                        pass
                elif op_tmpl == "NEXT2":
                    nxt = block_addrs[2]
                    ops = f"0x{nxt:x}"
                    succs.append(nxt)
                else:
                    ops = op_tmpl.format(
                        r0=reg_map["r0"],
                        r1=reg_map["r1"],
                        r2=reg_map["r2"],
                        r3=reg_map["r3"],
                        r4=reg_map["r4"],
                        imm0=hex(imm_values[0]),
                        imm1=hex(imm_values[1]),
                        imm2=hex(imm_values[2]),
                    )
                insns.append(_ins(b_addr + (i_idx + 1) * 4, mn, ops))

            blocks.append(
                BasicBlockNode(
                    address=b_addr,
                    end_address=b_addr + 0x40,
                    successors=tuple(succs),
                    instructions=tuple(insns),
                )
            )
        cursor += 0x400

    disp_block = BasicBlockNode(
        address=disp_addr,
        end_address=disp_addr + 0x20,
        successors=tuple(handler_entries),
        instructions=(
            _ins(disp_addr, "LDRB", f"{reg_map['r0']}, [{reg_map['r4']}], #1"),
            _ins(disp_addr + 4, "BR", reg_map["r1"]),
        ),
    )
    blocks.insert(0, disp_block)
    return blocks, label_by_entry


def test_shuffled_14_opcode_vm_cross_build_alignment() -> None:
    """Shuffled 14-opcode VM across v2.10.5 -> v2.10.9 achieves >=90% accurate 1-to-1 recovery."""
    specs_v1 = _make_14_opcode_vm_specs()
    assert len(specs_v1) == 14

    # Build v2.10.5 (baseline)
    blocks_v1, labels_v1 = _instantiate_vm_cfg(
        specs_v1,
        base_addr=0x10000,
        reg_map={"r0": "x0", "r1": "x1", "r2": "x2", "r3": "x3", "r4": "x19"},
        imm_values=(0x10, 0x24, 0x7),
    )

    # Build v2.10.9 (target): deterministic shuffle, renamed registers,
    # randomized immediates, and minor compiler drift on 2 handlers
    rng = random.Random(20261211)
    specs_v2 = list(specs_v1)
    rng.shuffle(specs_v2)
    blocks_v2, ground_truth_v2 = _instantiate_vm_cfg(
        specs_v2,
        base_addr=0x80000,
        reg_map={"r0": "x9", "r1": "x10", "r2": "x11", "r3": "x12", "r4": "x24"},
        imm_values=(0x38, 0x5C, 0x13),
        perturb_labels={"VM_ADD", "VM_HASH_LOOP"},
    )

    baseline_profiles = extract_vm_handlers(blocks_v1, min_handlers=4, opcode_labels=labels_v1)
    target_profiles = extract_vm_handlers(blocks_v2, min_handlers=4)

    assert len(baseline_profiles) == 14
    assert len(target_profiles) == 14

    result = align_vm_handlers(baseline_profiles, target_profiles)

    assert result["match_rate"] >= 0.90
    assert len(result["matched"]) >= 13

    correct = 0
    by_label = {}
    for entry in result["matched"]:
        tgt_addr = int(entry["target_address"], 16)
        true_label = ground_truth_v2[tgt_addr]
        by_label[entry["baseline_label"]] = entry
        if entry["baseline_label"] == true_label:
            correct += 1

    accuracy = correct / 14
    assert accuracy >= 0.90, f"Expected >=90% accurate 1-to-1 recovery, got {correct}/14"

    # Unperturbed handlers should achieve exact semantic_hash match
    assert by_label["VM_XOR_MIX"]["exact_hash_match"] is True
    assert by_label["VM_XOR_MIX"]["similarity"] == pytest.approx(1.0)
    assert by_label["VM_XOR_MIX"]["ambiguous"] is False

    # Compiler-perturbed handlers still match accurately via cosine similarity
    assert by_label["VM_ADD"]["exact_hash_match"] is False
    assert by_label["VM_ADD"]["similarity"] >= 0.85

    # External call Jaccard disambiguates identical-shape memcpy vs malloc wrappers
    assert int(by_label["VM_CALL_MEMCPY"]["target_address"], 16) != int(
        by_label["VM_CALL_MALLOC"]["target_address"], 16
    )
    assert by_label["VM_CALL_MEMCPY"]["ambiguous"] is False
    assert by_label["VM_CALL_MALLOC"]["ambiguous"] is False


# ---------------------------------------------------------------------------
# 4. Ambiguity Detection, Tie-Breaking & Unmatched Handlers
# ---------------------------------------------------------------------------


def _profile(
    handler_id: str,
    addr: int,
    insns: list[InstructionNode],
    *,
    label: str | None = None,
    block_count: int = 1,
) -> VmHandlerProfile:
    fp = compute_handler_fingerprint(insns, block_count=block_count)
    return VmHandlerProfile(
        handler_id=handler_id,
        entry_address=addr,
        block_count=block_count,
        insn_count=len(insns),
        fingerprint=fp,
        opcode_label=label,
        block_addresses=(addr,),
    )


def test_align_flags_ambiguous_ties_symmetrically() -> None:
    """Identical or near-tied handlers within 0.03 margin are flagged ambiguous=True."""
    body_a = [_ins(0x10, "ADD", "x0, x1, x2"), _ins(0x14, "STR", "x0, [x3]"), _ins(0x18, "B", "0x0")]
    body_b = [_ins(0x20, "SUB", "x4, x5, x6"), _ins(0x24, "STR", "x4, [x7]"), _ins(0x28, "B", "0x0")]
    # Both ADD and SUB map to `arith`, so body_a and body_b have identical fingerprints!
    base = [
        _profile("b_add", 0x1000, body_a, label="VM_ADD"),
        _profile("b_sub", 0x1100, body_b, label="VM_SUB"),
    ]
    tgt = [
        _profile("t_0", 0x5000, body_a),
        _profile("t_1", 0x5100, body_b),
    ]

    res = align_vm_handlers(base, tgt)
    assert res["match_rate"] == pytest.approx(1.0)
    assert len(res["matched"]) == 2
    assert all(m["ambiguous"] is True for m in res["matched"])
    assert all(m["exact_hash_match"] is True for m in res["matched"])


def test_exact_hash_bonus_breaks_scaled_vector_tie() -> None:
    """Exact semantic_hash match (+0.05) cleanly beats a 2x-scaled handler (same cosine)."""
    single = [_ins(0x10, "EOR", "x0, x1, x2"), _ins(0x14, "LSL", "x0, x0, #1")]
    doubled = [
        _ins(0x20, "EOR", "x0, x1, x2"),
        _ins(0x24, "EOR", "x3, x4, x5"),
        _ins(0x28, "LSL", "x0, x0, #1"),
        _ins(0x2C, "LSL", "x3, x3, #2"),
    ]
    base = [_profile("b_single", 0x1000, single, label="VM_XOR_SHL")]
    tgt = [
        _profile("t_doubled", 0x5000, doubled),
        _profile("t_exact", 0x5100, single),
    ]

    res = align_vm_handlers(base, tgt)
    assert len(res["matched"]) == 1
    m = res["matched"][0]
    assert m["target_id"] == "t_exact"
    assert m["exact_hash_match"] is True
    assert m["similarity"] == pytest.approx(1.0)
    # 1.00 vs 0.95 -> margin 0.05 > 0.03, so NOT ambiguous
    assert m["ambiguous"] is False
    assert [u["target_id"] for u in res["unmatched_target"]] == ["t_doubled"]


def test_unmatched_handlers_and_empty_inputs() -> None:
    """Dissimilar handlers below min_similarity stay unmatched; empty inputs return cleanly."""
    base = [
        _profile("b_load", 0x1000, [_ins(0x10, "LDR", "x0, [x1]")], label="VM_LOAD"),
        _profile("b_mul", 0x1100, [_ins(0x20, "MUL", "x0, x1, x2")], label="VM_MUL"),
    ]
    tgt = [
        _profile("t_load", 0x5000, [_ins(0x30, "LDR", "x8, [x9]")]),
        _profile("t_shift", 0x5100, [_ins(0x40, "LSL", "x8, x9, #2")]),
    ]

    res = align_vm_handlers(base, tgt, min_similarity=0.65)
    assert res["match_rate"] == pytest.approx(0.5)
    assert len(res["matched"]) == 1
    assert res["matched"][0]["baseline_id"] == "b_load"
    assert res["matched"][0]["target_id"] == "t_load"
    assert [u["baseline_id"] for u in res["unmatched_baseline"]] == ["b_mul"]
    assert [u["target_id"] for u in res["unmatched_target"]] == ["t_shift"]

    empty_res = align_vm_handlers([], [])
    assert empty_res == {
        "matched": [],
        "unmatched_baseline": [],
        "unmatched_target": [],
        "match_rate": 0.0,
    }
    assert extract_vm_handlers([]) == []
