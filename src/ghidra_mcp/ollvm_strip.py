"""Read-only OLLVM CFF/BCF skeleton stripper & fast linear MBA simplifier.

Pure-Python static analysis utilities that operate on structured basic blocks
and expression strings with zero mutation to Ghidra ``ProgramDB``:

1. **Read-Only CFF Skeleton Stripping & Real-CFG Reconstruction**
   (:func:`strip_ollvm_cfg`):
   - Identifies the dominant loop-header dispatcher inside the main strongly
     connected component (SCC), pre-dispatcher routing blocks, and switch-chain
     sub-dispatchers.
   - Identifies the state variable (register or stack slot) compared against
     multiple 32-bit state constants in the dispatcher / switch-chain.
   - Extracts real business-logic blocks with state-assignment plumbing
     stripped out so downstream consumers see compact, clean logic.
   - Evaluates local 1-path (direct ``MOVZ``/``MOVK``/``MOV``) and 2-path
     (``CSEL``/``CMOV``) state updates to recover real control-flow edges.
     Unresolved state transitions are NEVER guessed: they emit explicit
     ``Edge(..., dst=None, status="unknown")``.
   - Folds Bogus Control Flow (BCF) dead branches guarded by known
     ``zero_write_bss_guards`` globals (e.g. ``(x * (x - 1)) & 1 == 0`` or
     zero-guarded predicates), marking the dead branch ``status="bcf_pruned"``.
2. **Fast Linear MBA Truth-Table Simplifier** (:func:`simplify_linear_mba`):
   - Safely parses bitwise/arithmetic expressions over :math:`k \\le 3`
     variables using Python's ``ast`` module.
   - Evaluates the expression on the :math:`2^k` boolean hypercube
     ``{0, 1}^k`` and applies Möbius inversion to recover the unique canonical
     linear MBA form, collapsing common OLLVM ``-sub`` identities.
   - Verifies equivalence against 8 deterministic 64-bit test vectors; if any
     vector disagrees, returns ``verified=False`` and preserves ``original``.
"""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import re
from typing import Any

# ---------------------------------------------------------------------------
# Constants & Regexes
# ---------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF
_SIGN64 = 1 << 63
_MOD64 = 1 << 64

_HEX_RE = re.compile(r"(?:^|[^0-9a-zA-Z_])#?(-?0x[0-9a-fA-F]+)(?:$|[^0-9a-fA-F])")
_DEC_IMM_RE = re.compile(r"^#(-?\d+)$")
_PLAIN_INT_RE = re.compile(r"^#?(-?(?:0x[0-9a-fA-F]+|\d+))$")
_DAT_ADDR_RE = re.compile(r"\b(?:DAT|LAB|FUN|PTR)_([0-9a-fA-F]{4,16})\b")
_ARM_REG_RE = re.compile(r"^([wx])(\d{1,2}|zr)$", re.IGNORECASE)
_ARM32_REG_RE = re.compile(r"^r(\d{1,2})$", re.IGNORECASE)
_STACK_SLOT_RE = re.compile(
    r"^\[\s*(sp|x29|fp|rbp|rsp|ebp|esp)\s*(?:,\s*#?(-?(?:0x[0-9a-fA-F]+|\d+))|([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]$",
    re.IGNORECASE,
)

_CALL_MNEMONICS = frozenset({"BL", "BLR", "BLRAA", "BLRAB", "BLX", "CALL"})
_RET_MNEMONICS = frozenset({"RET", "RETAA", "RETAB", "RETN"})
_UNCOND_BRANCH_MNEMONICS = frozenset({"B", "B.W", "JMP"})
_INDIRECT_BRANCH_MNEMONICS = frozenset({"BR", "BRAA", "BRAB", "BRAAZ", "BRABZ", "TBB", "TBH"})
_PAC_MNEMONICS = frozenset(
    {
        "AUTIA", "AUTIB", "AUTIASP", "AUTIBSP", "AUTIAZ", "AUTIBZ", "AUTIZA", "AUTIZB",
        "AUTDA", "AUTDB", "AUTDZA", "AUTDZB",
        "PACIA", "PACIB", "PACIASP", "PACIBSP", "PACIAZ", "PACIBZ", "PACIZA", "PACIZB",
        "PACDA", "PACDB", "PACDZA", "PACDZB",
        "XPACI", "XPACD", "XPACLRI",
    }
)
_NOP_MNEMONICS = frozenset({"NOP", "HINT", "BTI"})
_CMP_MNEMONICS = frozenset({"CMP", "CMN", "SUBS", "ADDS", "TST", "ANDS", "TEST", "TEQ"})
_FLAG_SETTING_MNEMONICS = frozenset(
    {
        "CMP", "CMN", "TST", "TEST", "TEQ",
        "SUBS", "ADDS", "ANDS", "BICS", "NEGS", "NGCS",
        "CCMP", "CCMN", "FCMP", "FCMPE", "RSBS", "ADCS", "SBCS",
    }
)
_LOAD_MNEMONICS = frozenset(
    {"LDR", "LDRB", "LDRH", "LDRSW", "LDRSB", "LDRSH", "LDUR", "LDP", "LDAR", "LDAXR", "LDR.W", "LDRB.W", "LDRH.W"}
)
_STORE_MNEMONICS = frozenset(
    {"STR", "STRB", "STRH", "STUR", "STP", "STLR", "STXR", "STR.W"}
)

_ARM64_CALLER_SAVED = frozenset([*(f"r{i}" for i in range(19)), "r30"])
_ARM32_CALLER_SAVED = frozenset({"r0", "r1", "r2", "r3", "r12", "r14"})
_X86_CALLER_SAVED = frozenset(
    {"rax", "rcx", "rdx", "rsi", "rdi", "x86_r8", "x86_r9", "x86_r10", "x86_r11"}
)
_ARM64_CALLEE_SAVED = frozenset(f"r{i}" for i in range(19, 29))
_ARM32_CALLEE_SAVED = frozenset(f"r{i}" for i in range(4, 12))

_COND_NEGATE: dict[str, str] = {
    "eq": "ne",
    "ne": "eq",
    "lt": "ge",
    "ge": "lt",
    "le": "gt",
    "gt": "le",
    "lo": "hs",
    "hs": "lo",
    "cc": "cs",
    "cs": "cc",
    "ls": "hi",
    "hi": "ls",
    "mi": "pl",
    "pl": "mi",
    "vs": "vc",
    "vc": "vs",
    # x86 aliases
    "e": "ne",
    "z": "nz",
    "nz": "z",
    "l": "ge",
    "g": "le",
    "b": "ae",
    "ae": "b",
    "be": "a",
    "a": "be",
}

_ARM_BCOND_PREFIX = "B."
_ARM_BCOND_ALIASES: dict[str, str] = {
    "BEQ": "eq",
    "BNE": "ne",
    "BLT": "lt",
    "BGE": "ge",
    "BLE": "le",
    "BGT": "gt",
    "BLO": "lo",
    "BHS": "hs",
    "BCC": "cc",
    "BCS": "cs",
    "BLS": "ls",
    "BHI": "hi",
    "BMI": "mi",
    "BPL": "pl",
    "BVS": "vs",
    "BVC": "vc",
}

_X86_JCC_MAP: dict[str, str] = {
    "JE": "eq",
    "JZ": "eq",
    "JNE": "ne",
    "JNZ": "ne",
    "JL": "lt",
    "JNGE": "lt",
    "JGE": "ge",
    "JNL": "ge",
    "JLE": "le",
    "JNG": "le",
    "JG": "gt",
    "JNLE": "gt",
    "JB": "lo",
    "JNAE": "lo",
    "JC": "lo",
    "JAE": "hs",
    "JNB": "hs",
    "JNC": "hs",
    "JBE": "ls",
    "JNA": "ls",
    "JA": "hi",
    "JNBE": "hi",
}

# 8 deterministic 64-bit verification vectors (up to 4 variables: w, x, y, z)
_MBA_VERIFY_VECTORS: tuple[tuple[int, int, int, int], ...] = (
    (0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000),
    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
    (0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 0x3333333333333333, 0xCCCCCCCCCCCCCCCC),
    (0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0x0000000000000001, 0x0000000100000000),
    (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xCAFEBABEDEADBEEF, 0x0F1E2D3C4B5A6978),
    (0xDEADBEEFCAFEBABE, 0x1337C0DE42424242, 0x9E3779B97F4A7C15, 0xA5A55A5AF0F00F0F),
    (0x0000FFFF0000FFFF, 0xFFFF0000FFFF0000, 0x0F0F0F0F0F0F0F0F, 0x00FF00FF00FF00FF),
    (0x7A3B91C4E5D2086F, 0xB419E62D80C753A1, 0x4E82F19A36B0C5D7, 0xD1C2B3A495867768),
)


# ---------------------------------------------------------------------------
# Public Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InstructionNode:
    """Structured assembly instruction inside a :class:`BasicBlockNode`."""

    address: int
    mnemonic: str
    operands: str | tuple[str, ...] = ""
    text: str = ""
    operand_meta: tuple[dict[str, Any], ...] = ()
    pcode_ops: tuple[str, ...] = ()

    def display_text(self) -> str:
        if self.text:
            return self.text
        ops = (
            ", ".join(self.operands)
            if isinstance(self.operands, (tuple, list))
            else str(self.operands)
        )
        return f"{self.mnemonic} {ops}".strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "mnemonic": self.mnemonic,
            "operands": (
                list(self.operands)
                if isinstance(self.operands, (tuple, list))
                else self.operands
            ),
            "text": self.display_text(),
        }


@dataclass(frozen=True, slots=True)
class BasicBlockNode:
    """Structured basic block input for read-only OLLVM CFG stripping."""

    address: int
    end_address: int
    successors: tuple[int, ...] | Sequence[int] = ()
    instructions: tuple[InstructionNode, ...] | Sequence[Any] = ()


@dataclass(frozen=True, slots=True)
class Edge:
    """Recovered control-flow edge between real blocks."""

    src: int
    dst: int | None
    status: str  # "resolved" | "conditional" | "bcf_pruned" | "unknown"
    condition: str | None = None
    state_value: int | None = None
    reason: str | None = None
    origin: str = "ghidra_listing"  # "ghidra_listing" | "static_cff" | "static_indirect_table" | "dynamic_trace"
    evidence: str = "observed"  # "observed" | "inferred" | "proved_complete" | "unresolved"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "src": f"0x{self.src:x}",
            "dst": f"0x{self.dst:x}" if self.dst is not None else None,
            "status": self.status,
            "condition": self.condition,
            "origin": self.origin,
            "evidence": self.evidence,
        }
        if self.state_value is not None:
            out["state_value"] = f"0x{self.state_value & _MASK64:x}"
        if self.reason is not None:
            out["reason"] = self.reason
        return out


RecoveredEdge = Edge


@dataclass(frozen=True, slots=True)
class RealBlock:
    """Business-logic basic block with CFF state-assignment plumbing stripped."""

    address: int
    end_address: int
    instructions: tuple[InstructionNode, ...]
    stripped_instructions: tuple[InstructionNode, ...] = ()
    original_instruction_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "end_address": f"0x{self.end_address:x}",
            "instructions": [insn.display_text() for insn in self.instructions],
            "stripped_count": len(self.stripped_instructions),
            "original_instruction_count": self.original_instruction_count,
        }


@dataclass(frozen=True, slots=True)
class IndirectBranchSite:
    """Recovered indirect-branch jump table site (e.g. ARM64 ``BR <reg>``, ARM32 ``BX``/``TBB``/``TBH``)."""

    br_addr: int
    block_addr: int
    target_reg: str
    table_base: int | None
    magic: int | None
    op: str | None  # "add" | "sub" | "eor" | "base_add" | "direct" | "tbb" | "tbh" | None
    resolved_targets: tuple[int, ...] = ()
    offsets: tuple[int, ...] = ()
    advisory: bool = False
    unresolved_reason: str | None = None
    chained_fixup_decoded: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "br_addr": f"0x{self.br_addr:x}",
            "block_addr": f"0x{self.block_addr:x}",
            "target_reg": self.target_reg,
            "table_base": f"0x{self.table_base:x}" if self.table_base is not None else None,
            "magic": f"0x{self.magic:x}" if self.magic is not None else None,
            "op": self.op,
            "resolved_targets": [f"0x{t:x}" for t in self.resolved_targets],
            "offsets": [f"0x{o:x}" for o in self.offsets],
            "advisory": self.advisory,
            "chained_fixup_decoded": self.chained_fixup_decoded,
        }
        if self.unresolved_reason is not None:
            out["unresolved_reason"] = self.unresolved_reason
        return out


@dataclass(frozen=True, slots=True)
class DispatcherInfo:
    """Summary of a single recovered CFF dispatcher SCC."""

    address: int
    state_var: str | None
    state_storage: str  # "reg32" | "reg64" | "stack_slot"
    case_count: int
    recovered_edges: int
    pre_dispatchers: tuple[int, ...] = ()
    dispatcher_blocks: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}",
            "state_var": self.state_var,
            "state_storage": self.state_storage,
            "case_count": self.case_count,
            "recovered_edges": self.recovered_edges,
        }


@dataclass(frozen=True, slots=True)
class StrippedCfgResult:
    """Read-only OLLVM CFF/BCF stripping and real-CFG reconstruction result."""

    dispatcher: int | None
    pre_dispatchers: tuple[int, ...]
    dispatcher_blocks: tuple[int, ...]
    state_var: str | None
    state_map: dict[int, int]
    real_blocks: tuple[RealBlock, ...]
    recovered_edges: tuple[Edge, ...]
    original_block_count: int
    original_instruction_count: int
    retained_instruction_count: int
    compression_ratio: float
    mermaid: str
    indirect_branches: tuple[IndirectBranchSite, ...] = ()
    obfuscation_pattern: str = "none"
    dispatchers_found: int = 0
    dispatchers: tuple[DispatcherInfo, ...] = ()

    @property
    def state_storage_kinds(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(d.state_storage for d in self.dispatchers if d.state_storage))

    def _edge_summary(self) -> dict[str, Any]:
        by_status: Counter[str] = Counter()
        by_origin: Counter[str] = Counter()
        by_evidence: Counter[str] = Counter()
        for e in self.recovered_edges:
            by_status[e.status] += 1
            by_origin[e.origin] += 1
            by_evidence[e.evidence] += 1
        return {
            "total": len(self.recovered_edges),
            "by_status": dict(sorted(by_status.items())),
            "by_origin": dict(sorted(by_origin.items())),
            "by_evidence": dict(sorted(by_evidence.items())),
        }

    def _next_step_hint(self) -> str:
        unresolved_ibr = [s for s in self.indirect_branches if not s.resolved_targets]
        if unresolved_ibr:
            addrs = ", ".join(f"0x{s.br_addr:x}" for s in unresolved_ibr[:4])
            return (
                f"{len(unresolved_ibr)} indirect branch site(s) unresolved statically ({addrs}); "
                "use dynamic emulation trace or targeted disassembly on those sites."
            )
        if self.dispatcher is not None:
            if self.dispatchers_found > 1:
                return (
                    f"Recovered {self.dispatchers_found} CFF dispatchers (primary at 0x{self.dispatcher:x}) "
                    f"with {len(self.real_blocks)} real blocks; "
                    "pass include_details=True for full real_blocks and Mermaid CFG."
                )
            return (
                f"Recovered CFF dispatcher at 0x{self.dispatcher:x} with {len(self.real_blocks)} real blocks; "
                "pass include_details=True for full real_blocks and Mermaid CFG."
            )
        if self.indirect_branches:
            return (
                f"Recovered {len(self.indirect_branches)} indirect jump-table site(s); "
                "pass include_details=True for full real_blocks and Mermaid CFG."
            )
        return "No OLLVM CFF/indirect-table obfuscation detected; standard decompile or disassembly is safe."

    def to_dict(self, *, compact: bool = False, max_compact_edges: int = 64) -> dict[str, Any]:
        edge_summary = self._edge_summary()
        dispatchers_list = [d.to_dict() for d in self.dispatchers]
        storage_kinds = list(self.state_storage_kinds)
        if compact:
            cap = max(1, int(max_compact_edges))
            capped_edges = [e.to_dict() for e in self.recovered_edges[:cap]]
            return {
                "dispatcher": f"0x{self.dispatcher:x}" if self.dispatcher is not None else None,
                "dispatchers_found": self.dispatchers_found,
                "dispatchers": dispatchers_list,
                "pre_dispatchers": [f"0x{a:x}" for a in self.pre_dispatchers],
                "dispatcher_blocks": [f"0x{a:x}" for a in self.dispatcher_blocks],
                "state_var": self.state_var,
                "state_storage_kinds": storage_kinds,
                "state_count": len(self.state_map),
                "edge_summary": edge_summary,
                "recovered_edges": capped_edges,
                "recovered_edges_truncated": len(self.recovered_edges) > cap,
                "indirect_branches": [s.to_dict() for s in self.indirect_branches],
                "obfuscation_pattern": self.obfuscation_pattern,
                "evidence_level": "static_cfg_recovery",
                "original_block_count": self.original_block_count,
                "real_block_count": len(self.real_blocks),
                "original_instruction_count": self.original_instruction_count,
                "retained_instruction_count": self.retained_instruction_count,
                "compression_ratio": self.compression_ratio,
                "real_blocks_omitted": True,
                "include_details": False,
                "mermaid": "",
                "next_step_hint": self._next_step_hint(),
            }
        return {
            "dispatcher": f"0x{self.dispatcher:x}" if self.dispatcher is not None else None,
            "dispatchers_found": self.dispatchers_found,
            "dispatchers": dispatchers_list,
            "pre_dispatchers": [f"0x{a:x}" for a in self.pre_dispatchers],
            "dispatcher_blocks": [f"0x{a:x}" for a in self.dispatcher_blocks],
            "state_var": self.state_var,
            "state_storage_kinds": storage_kinds,
            "state_map": {
                f"0x{k & _MASK64:x}": f"0x{v:x}"
                for k, v in sorted(self.state_map.items())
            },
            "real_blocks": [b.to_dict() for b in self.real_blocks],
            "recovered_edges": [e.to_dict() for e in self.recovered_edges],
            "edge_summary": edge_summary,
            "indirect_branches": [s.to_dict() for s in self.indirect_branches],
            "obfuscation_pattern": self.obfuscation_pattern,
            "evidence_level": "static_cfg_recovery",
            "original_block_count": self.original_block_count,
            "real_block_count": len(self.real_blocks),
            "original_instruction_count": self.original_instruction_count,
            "retained_instruction_count": self.retained_instruction_count,
            "compression_ratio": self.compression_ratio,
            "include_details": True,
            "mermaid": self.mermaid,
            "next_step_hint": self._next_step_hint(),
        }


# ---------------------------------------------------------------------------
# Internal Symbolic / Instruction Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _CondState:
    """Two-path conditional state produced by CSEL / CMOV."""

    true_val: int | None
    false_val: int | None
    condition: str


@dataclass(frozen=True, slots=True)
class _BcfFlags:
    """Concrete flag state derived from a zero-write .bss guard."""

    kind: str  # "cmp" | "tst"
    lhs: int
    rhs: int
    guard_addr: int
    bit_width: int = 32


def _coerce_instruction(raw: Any) -> InstructionNode:
    if isinstance(raw, InstructionNode):
        return raw
    if isinstance(raw, dict):
        raw_meta = raw.get("operand_meta")
        meta = tuple(raw_meta) if isinstance(raw_meta, (list, tuple)) else ()
        raw_pcode = raw.get("pcode_ops")
        pcode = tuple(str(p) for p in raw_pcode) if isinstance(raw_pcode, (list, tuple)) else ()
        return InstructionNode(
            address=int(raw["address"]),
            mnemonic=str(raw.get("mnemonic", "")),
            operands=raw.get("operands", ""),
            text=str(raw.get("text", "")),
            operand_meta=meta,
            pcode_ops=pcode,
        )
    raw_meta = getattr(raw, "operand_meta", ())
    meta = tuple(raw_meta) if isinstance(raw_meta, (list, tuple)) else ()
    raw_pcode = getattr(raw, "pcode_ops", ())
    pcode = tuple(str(p) for p in raw_pcode) if isinstance(raw_pcode, (list, tuple)) else ()
    return InstructionNode(
        address=int(getattr(raw, "address", 0)),
        mnemonic=str(getattr(raw, "mnemonic", "")),
        operands=getattr(raw, "operands", ""),
        text=str(getattr(raw, "text", "")),
        operand_meta=meta,
        pcode_ops=pcode,
    )


def _insn_operands(insn: InstructionNode) -> list[str]:
    """Return operand tokens, preferring structured Ghidra operand metadata when present."""
    if insn.operand_meta:
        parts = [
            str(m.get("repr", "")).strip()
            for m in insn.operand_meta
            if isinstance(m, dict) and str(m.get("repr", "")).strip()
        ]
        if parts:
            return parts
    return _split_operands(insn.operands)


def _insn_operand_meta(insn: InstructionNode, idx: int) -> dict[str, Any] | None:
    if insn.operand_meta and 0 <= idx < len(insn.operand_meta):
        item = insn.operand_meta[idx]
        if isinstance(item, dict):
            return item
    return None


def _insn_operand_scalar(insn: InstructionNode, idx: int, token: str) -> int | None:
    """Return immediate scalar for operand ``idx``, preferring structured Ghidra metadata."""
    meta = _insn_operand_meta(insn, idx)
    if meta is not None:
        regs = meta.get("regs") or ()
        scalars = meta.get("scalars") or ()
        if not regs and len(scalars) == 1 and isinstance(scalars[0], int) and not isinstance(scalars[0], bool):
            return int(scalars[0])
    return _parse_int(token)


def _insn_operand_is_64bit(insn: InstructionNode, idx: int, token: str) -> bool:
    """True if operand ``idx`` is a 64-bit register, preferring structured Ghidra metadata."""
    meta = _insn_operand_meta(insn, idx)
    if meta is not None:
        reg_bits = meta.get("reg_bits")
        if isinstance(reg_bits, dict) and reg_bits:
            for bits in reg_bits.values():
                if isinstance(bits, int) and bits >= 64:
                    return True
            return False
    return _is_64bit_reg(token)


def _split_operands(operands: str | Sequence[str]) -> list[str]:
    if isinstance(operands, (tuple, list)):
        parts: list[str] = []
        for item in operands:
            s = str(item).strip()
            if s:
                parts.append(s)
        return parts
    text = str(operands).strip()
    if not text:
        return []
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "[({":
            depth += 1
            cur.append(ch)
        elif ch in "])}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            token = "".join(cur).strip()
            if token:
                out.append(token)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _parse_int(token: str) -> int | None:
    s = token.strip()
    if not s:
        return None
    if s.startswith("="):
        s = s[1:].strip()
    m = _PLAIN_INT_RE.match(s)
    if m is not None:
        raw = m.group(1)
        try:
            return int(raw, 0)
        except ValueError:
            return None
    return None


def _parse_shift(ops: list[str], start_idx: int) -> int:
    for tok in ops[start_idx:]:
        up = tok.strip().upper()
        if up.startswith("LSL"):
            rest = up[3:].strip()
            val = _parse_int(rest)
            if val is not None:
                return val
    return 0


def _detect_arch(blocks: Sequence[BasicBlockNode]) -> str:
    """Infer architecture ('arm64', 'arm32', or 'x86') from block instructions."""
    arm64_score = 0
    arm32_score = 0
    x86_score = 0
    seen = 0
    for blk in blocks:
        for raw in blk.instructions:
            insn = _coerce_instruction(raw)
            mn = insn.mnemonic.upper()
            ops = _split_operands(insn.operands)
            seen += 1
            if mn in (
                "ADRP", "CSEL", "CSINC", "CSINV", "CSNEG", "CSET",
                "BR", "BRAA", "BRAB", "BRAAZ", "BRABZ",
                "CBZ", "CBNZ", "TBZ", "TBNZ", "MOVZ", "MOVK", "STP", "LDP",
            ) or mn in _PAC_MNEMONICS:
                arm64_score += 2
            elif mn in ("BX", "BLX", "TBB", "TBH", "MOVW", "MOVT"):
                arm32_score += 2
            elif mn in ("JMP", "CALL", "RETN") or mn in _X86_JCC_MAP or mn.startswith("CMOV"):
                x86_score += 2
            for op in ops:
                low = op.strip().lower()
                if _ARM_REG_RE.match(low):
                    arm64_score += 1
                elif low in ("eax", "rax", "ebx", "rbx", "ecx", "rcx", "edx", "rdx", "rsi", "rdi", "rbp", "rsp"):
                    x86_score += 1
                elif _ARM32_REG_RE.match(low):
                    idx = int(low[1:])
                    if idx <= 7:
                        arm32_score += 1
                elif low in ("lr", "pc", "ip"):
                    arm32_score += 1
            if seen >= 200:
                break
        if seen >= 200:
            break
    if arm32_score > arm64_score and arm32_score >= x86_score:
        return "arm32"
    if x86_score > arm64_score and x86_score > arm32_score:
        return "x86"
    return "arm64"


def _caller_saved_for_arch(arch: str) -> frozenset[str]:
    if arch == "arm32":
        return _ARM32_CALLER_SAVED
    if arch == "x86":
        return _X86_CALLER_SAVED
    return _ARM64_CALLER_SAVED


def _callee_saved_for_arch(arch: str) -> frozenset[str]:
    if arch == "arm32":
        return _ARM32_CALLEE_SAVED
    if arch == "arm64":
        return _ARM64_CALLEE_SAVED
    return frozenset()


def _is_64bit_reg(token: str) -> bool:
    s = token.strip().lower()
    if s.startswith("x") and len(s) >= 2 and (s[1:].isdigit() or s == "xzr"):
        return True
    if s in (
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    ):
        return True
    return False


def _canon_reg(token: str, *, arch: str = "arm64") -> str | None:
    """Canonicalize register names across ARM64, ARM32/Thumb, and x86/x86-64."""
    s = token.strip().lower()
    if not s or s.startswith("#") or s.startswith("["):
        return None
    m = _ARM_REG_RE.match(s)
    if m is not None:
        num = m.group(2)
        if num == "zr":
            return "zr"
        return f"r{int(num)}"
    # ARM32 registers r0..r15 and aliases (note: x86 uses r8..r15)
    m32 = _ARM32_REG_RE.match(s)
    if m32 is not None:
        idx = int(m32.group(1))
        if 0 <= idx <= 15:
            if arch == "x86" and idx >= 8:
                return f"x86_r{idx}"
            return f"r{idx}"
    if arch != "x86":
        if s == "ip":
            return "r12"
        if s == "lr":
            return "r14"
        if s == "pc":
            return "r15"
    # x86-64 / x86 GPR aliasing
    x86_groups = {
        "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
        "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
        "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
        "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
        "rsi": "rsi", "esi": "rsi", "si": "rsi",
        "rdi": "rdi", "edi": "rdi", "di": "rdi",
        "r8d": "x86_r8", "r9d": "x86_r9", "r10d": "x86_r10", "r11d": "x86_r11",
        "r12d": "x86_r12", "r13d": "x86_r13", "r14d": "x86_r14", "r15d": "x86_r15",
    }
    return x86_groups.get(s)


def _is_zero_reg(token: str) -> bool:
    return token.strip().lower() in ("wzr", "xzr")


def _canon_stack_slot_parts(token: str) -> tuple[str, int] | None:
    """Parse stack memory operands like ``[sp, #0x10]`` or ``[rbp - 0x10]`` into ``(base, offset)``."""
    s = token.strip()
    # Strip optional x86 size qualifiers like "dword ptr " / "qword ptr "
    lower = s.lower()
    for prefix in ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr "):
        if lower.startswith(prefix):
            s = s[len(prefix):].strip()
            break
    m = _STACK_SLOT_RE.match(s)
    if m is None:
        return None
    base = m.group(1).lower()
    if m.group(2) is not None:
        off = int(m.group(2), 0)
    elif m.group(3) is not None and m.group(4) is not None:
        sign = -1 if m.group(3) == "-" else 1
        off = sign * int(m.group(4), 0)
    else:
        off = 0
    return base, off


def _canon_stack_slot(token: str) -> str | None:
    """Normalize stack memory operands like ``[sp, #0x10]`` or ``[rbp - 0x10]``."""
    parts = _canon_stack_slot_parts(token)
    if parts is None:
        return None
    base, off = parts
    if off < 0:
        return f"[{base}, #-0x{-off:x}]"
    return f"[{base}, #0x{off:x}]"


def _canonical_stack_slot_key(token: str) -> str | None:
    """Normalize a stack slot to a canonical key: ``stack:sp+0x18`` / ``stack:fp-0x10``."""
    s = token.strip().lower()
    if s.startswith("stack:"):
        return s
    parts = _canon_stack_slot_parts(token)
    if parts is None:
        return None
    base, off = parts
    norm_base = "fp" if base in ("x29", "fp") else base
    if off < 0:
        return f"stack:{norm_base}-0x{-off:x}"
    return f"stack:{norm_base}+0x{off:x}"


def _insn_operand_stack_slot(
    insn: InstructionNode,
    idx: int,
    token: str,
) -> tuple[str | None, str | None]:
    """Return ``(canonical_slot_key, display_slot)`` for operand ``idx``, preferring Ghidra metadata."""
    meta = _insn_operand_meta(insn, idx)
    if meta is not None:
        explicit = meta.get("stack_slot")
        if isinstance(explicit, str) and explicit.strip():
            key = _canonical_stack_slot_key(explicit)
            disp = _canon_stack_slot(token) or explicit.strip()
            if key is not None:
                return key, disp
        regs = [str(r).strip().lower() for r in (meta.get("regs") or ()) if str(r).strip()]
        scalars = [
            int(v)
            for v in (meta.get("scalars") or ())
            if isinstance(v, int) and not isinstance(v, bool)
        ]
        if len(regs) == 1 and regs[0] in ("sp", "x29", "fp", "rbp", "rsp", "ebp", "esp"):
            base = regs[0]
            off = scalars[0] if scalars else 0
            # Handle signed 64-bit representation from Ghidra Scalar if needed
            if off >= (1 << 63):
                off -= 1 << 64
            norm_base = "fp" if base in ("x29", "fp") else base
            key = f"stack:{norm_base}-0x{-off:x}" if off < 0 else f"stack:{norm_base}+0x{off:x}"
            disp = f"[{base}, #-0x{-off:x}]" if off < 0 else f"[{base}, #0x{off:x}]"
            return key, disp
    parts = _canon_stack_slot_parts(token)
    if parts is None:
        return None, None
    base, off = parts
    norm_base = "fp" if base in ("x29", "fp") else base
    key = f"stack:{norm_base}-0x{-off:x}" if off < 0 else f"stack:{norm_base}+0x{off:x}"
    disp = f"[{base}, #-0x{-off:x}]" if off < 0 else f"[{base}, #0x{off:x}]"
    return key, disp


def _extract_cond_branch(mnemonic: str) -> str | None:
    up = mnemonic.strip().upper()
    if up.startswith(_ARM_BCOND_PREFIX):
        cond = up[len(_ARM_BCOND_PREFIX):].lower()
        return cond if cond in _COND_NEGATE else None
    if up in _ARM_BCOND_ALIASES:
        return _ARM_BCOND_ALIASES[up]
    if up in _X86_JCC_MAP:
        return _X86_JCC_MAP[up]
    return None


def _extract_cmov_cond(mnemonic: str) -> str | None:
    up = mnemonic.strip().upper()
    if not up.startswith("CMOV") or len(up) <= 4:
        return None
    suffix = up[4:].lower()
    alias = {
        "e": "eq",
        "z": "eq",
        "ne": "ne",
        "nz": "ne",
        "l": "lt",
        "nge": "lt",
        "ge": "ge",
        "nl": "ge",
        "le": "le",
        "ng": "le",
        "g": "gt",
        "nle": "gt",
        "b": "lo",
        "nae": "lo",
        "c": "lo",
        "ae": "hs",
        "nb": "hs",
        "nc": "hs",
        "be": "ls",
        "na": "ls",
        "a": "hi",
        "nbe": "hi",
    }
    return alias.get(suffix, suffix if suffix in _COND_NEGATE else None)


def _negate_cond(cond: str | None) -> str | None:
    if cond is None:
        return None
    return _COND_NEGATE.get(cond.lower(), f"!{cond}")


def _eval_cond(cond: str, flags: _BcfFlags) -> bool | None:
    c = cond.lower()
    is_64 = flags.bit_width == 64
    mask = _MASK64 if is_64 else _MASK32
    sign_bit = _SIGN64 if is_64 else 0x80000000
    mod = _MOD64 if is_64 else 0x100000000

    if flags.kind == "tst":
        val = flags.lhs & mask
        if c in ("eq", "e", "z"):
            return val == 0
        if c in ("ne", "nz"):
            return val != 0
        if c == "mi":
            return (val & sign_bit) != 0
        if c == "pl":
            return (val & sign_bit) == 0
        return None
    # cmp: flags are set from subtraction (lhs - rhs) at full bit_width
    a_u = flags.lhs & mask
    b_u = flags.rhs & mask
    a_s = a_u - mod if (a_u & sign_bit) else a_u
    b_s = b_u - mod if (b_u & sign_bit) else b_u
    diff = (a_u - b_u) & mask
    if c in ("eq", "e", "z"):
        return a_u == b_u
    if c in ("ne", "nz"):
        return a_u != b_u
    if c in ("lt", "l"):
        return a_s < b_s
    if c == "le":
        return a_s <= b_s
    if c in ("gt", "g"):
        return a_s > b_s
    if c == "ge":
        return a_s >= b_s
    if c in ("lo", "cc", "b"):
        return a_u < b_u
    if c in ("ls", "be"):
        return a_u <= b_u
    if c in ("hi", "a"):
        return a_u > b_u
    if c in ("hs", "cs", "ae"):
        return a_u >= b_u
    if c == "mi":
        return (diff & sign_bit) != 0
    if c == "pl":
        return (diff & sign_bit) == 0
    return None


def _parse_branch_target(insn: InstructionNode, successors: Sequence[int]) -> int | None:
    ops = _split_operands(insn.operands)
    if not ops:
        return None
    # Target is the last operand for B/B.cond/CBZ/CBNZ/TBZ/TBNZ/Jcc/JMP
    target = _parse_int(ops[-1])
    if target is not None:
        return target
    m = _DAT_ADDR_RE.search(ops[-1])
    if m is not None:
        return int(m.group(1), 16)
    if len(successors) == 1:
        return successors[0]
    return None


def _parse_mem_base_offset(operand: str) -> tuple[str | None, int]:
    """Parse ``[reg, #off]`` or ``[reg]`` into ``(canon_reg, offset)``."""
    s = operand.strip()
    lower = s.lower()
    for prefix in ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr "):
        if lower.startswith(prefix):
            s = s[len(prefix):].strip()
            break
    if not (s.startswith("[") and s.endswith("]")):
        return None, 0
    inner = s[1:-1].strip()
    parts = [p.strip() for p in inner.split(",")]
    base = _canon_reg(parts[0])
    off = 0
    if len(parts) >= 2:
        parsed = _parse_int(parts[1])
        if parsed is not None:
            off = parsed
    return base, off


# ---------------------------------------------------------------------------
# Graph / SCC Analysis
# ---------------------------------------------------------------------------


def _tarjan_sccs(nodes: Sequence[int], adj: dict[int, list[int]]) -> list[list[int]]:
    """Iterative Tarjan's SCC algorithm (safe for very deep CFGs)."""
    index_counter = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    sccs: list[list[int]] = []

    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[int, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            nbrs = adj.get(v, ())
            if ni < len(nbrs):
                call_stack[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if lowlink[v] == indices[v]:
                    comp: list[int] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(comp)
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]

    return sccs


def _dfs_back_edges(
    entry: int,
    adj: dict[int, list[int]],
    scc_set: set[int],
) -> set[tuple[int, int]]:
    """Return DFS back-edges ``(u, v)`` whose endpoints both lie in ``scc_set``."""
    color: dict[int, int] = {}  # 0=unvisited, 1=visiting, 2=done
    back_edges: set[tuple[int, int]] = set()

    def _visit(root: int) -> None:
        stack: list[tuple[int, int]] = [(root, 0)]
        color[root] = 1
        while stack:
            u, idx = stack[-1]
            nbrs = adj.get(u, ())
            if idx < len(nbrs):
                stack[-1] = (u, idx + 1)
                v = nbrs[idx]
                c = color.get(v, 0)
                if c == 0:
                    color[v] = 1
                    stack.append((v, 0))
                elif c == 1 and u in scc_set and v in scc_set:
                    back_edges.add((u, v))
            else:
                color[u] = 2
                stack.pop()

    _visit(entry)
    for node in sorted(scc_set):
        if color.get(node, 0) == 0:
            _visit(node)
    return back_edges


def _has_business_logic_without_state(
    block: BasicBlockNode,
    state_reg: str | None = None,
    state_slot: str | None = None,
) -> bool:
    """True if ``block`` contains calls, returns, or non-state memory/arithmetic work."""
    state_slot_key = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _CALL_MNEMONICS or mn in _RET_MNEMONICS:
            return True
        if mn in _STORE_MNEMONICS:
            ops = _insn_operands(insn)
            slot_key, _ = _insn_operand_stack_slot(insn, len(ops) - 1, ops[-1]) if ops else (None, None)
            if state_slot_key is None or slot_key != state_slot_key:
                return True
    return False


def _is_switch_chain_block(
    block: BasicBlockNode,
    state_reg: str | None,
    state_slot: str | None,
    *,
    candidate_regs: set[str] | None = None,
    candidate_slots: set[str] | None = None,
) -> bool:
    """True if ``block`` only performs state constant loads, compares, and branches."""
    if not block.instructions:
        return False
    state_slot_key = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    allowed_slots: set[str] = set()
    if state_slot_key is not None:
        allowed_slots.add(state_slot_key)
    if candidate_slots:
        for s in candidate_slots:
            k = _canonical_stack_slot_key(s)
            if k is not None:
                allowed_slots.add(k)
    allowed_regs: set[str] = set()
    if state_reg is not None:
        allowed_regs.add(state_reg)
    if candidate_regs:
        allowed_regs.update(candidate_regs)

    has_cmp_or_branch = False
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _NOP_MNEMONICS:
            continue
        if mn in _CALL_MNEMONICS or mn in _RET_MNEMONICS:
            return False
        if mn in _STORE_MNEMONICS:
            return False
        if mn in _LOAD_MNEMONICS:
            ops = _insn_operands(insn)
            slot_key, _ = _insn_operand_stack_slot(insn, 1, ops[1]) if len(ops) >= 2 else (None, None)
            if slot_key is not None and slot_key in allowed_slots:
                continue
            # Allow reloading state_reg from stack in dispatcher entry
            if ops and slot_key is not None:
                dst_r = _canon_reg(ops[0])
                if dst_r is not None and (dst_r in allowed_regs or not allowed_slots):
                    continue
            return False
        if mn in _CMP_MNEMONICS:
            has_cmp_or_branch = True
            continue
        if mn in ("MOV", "MOVZ", "MOVK", "MOVN"):
            continue
        if mn in _UNCOND_BRANCH_MNEMONICS or _extract_cond_branch(mn) is not None:
            has_cmp_or_branch = True
            continue
        if mn in ("CBZ", "CBNZ", "TBZ", "TBNZ"):
            has_cmp_or_branch = True
            continue
        return False
    return has_cmp_or_branch


def _is_pre_dispatcher_glue(
    block: BasicBlockNode,
    dispatcher_addr: int,
    adj: dict[int, list[int]],
    state_slot: str | None = None,
) -> bool:
    """True if ``block`` unconditionally routes to ``dispatcher_addr`` with only glue."""
    succs = adj.get(block.address, [])
    if succs != [dispatcher_addr]:
        return False
    state_slot_key = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _NOP_MNEMONICS or mn in _UNCOND_BRANCH_MNEMONICS:
            continue
        if mn in ("MOV", "LDR", "LDUR"):
            ops = _insn_operands(insn)
            if mn in ("LDR", "LDUR"):
                slot_key, _ = _insn_operand_stack_slot(insn, 1, ops[1]) if len(ops) >= 2 else (None, None)
                if slot_key is None:
                    return False
                if state_slot_key is not None and slot_key != state_slot_key:
                    return False
            continue
        return False
    return True


# ---------------------------------------------------------------------------
# State Variable & Switch-Chain Extraction
# ---------------------------------------------------------------------------


def _analyze_switch_block(
    block: BasicBlockNode,
    adj: dict[int, list[int]],
) -> tuple[list[tuple[str | None, str | None, int, int | None, int]], str | None, dict[str, str]]:
    """Extract ``(state_reg, state_slot_key, const_val, eq_target, bit_width)`` tuples from a switch block."""
    reg_consts: dict[str, int] = {}
    reg_from_slot: dict[str, str] = {}
    reg_bit_width: dict[str, int] = {}
    slot_displays: dict[str, str] = {}
    reloaded_slot: str | None = None
    last_cmp: tuple[str | None, str | None, int, int] | None = None
    last_subs_dst: dict[str, tuple[str | None, str | None, int, int]] = {}
    matches: list[tuple[str | None, str | None, int, int | None, int]] = []
    succs = adj.get(block.address, list(block.successors))

    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        ops = _insn_operands(insn)

        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            is_64 = _insn_operand_is_64bit(insn, 0, ops[0])
            mask = _MASK64 if is_64 else _MASK32
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                reg_consts[dst] = (imm << shift) & mask
                reg_bit_width[dst] = 64 if is_64 else 32
                reg_from_slot.pop(dst, None)
            elif dst is not None:
                src = _canon_reg(ops[1])
                if src in reg_consts:
                    reg_consts[dst] = reg_consts[src] & mask
                    reg_bit_width[dst] = 64 if is_64 else 32
                else:
                    reg_consts.pop(dst, None)
                if src in reg_from_slot:
                    reg_from_slot[dst] = reg_from_slot[src]
                else:
                    reg_from_slot.pop(dst, None)
            continue

        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            is_64 = _insn_operand_is_64bit(insn, 0, ops[0])
            mask = _MASK64 if is_64 else _MASK32
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                reg_consts[dst] = (~(imm << shift)) & mask
                reg_bit_width[dst] = 64 if is_64 else 32
                reg_from_slot.pop(dst, None)
            continue

        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            is_64 = _insn_operand_is_64bit(insn, 0, ops[0])
            mask = _MASK64 if is_64 else _MASK32
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                cur = reg_consts.get(dst, 0)
                clear_mask = (~(0xFFFF << shift)) & mask
                reg_consts[dst] = ((cur & clear_mask) | ((imm & 0xFFFF) << shift)) & mask
                reg_bit_width[dst] = 64 if is_64 else 32
            continue

        if mn in ("LDR", "LDUR") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            slot_key, slot_disp = _insn_operand_stack_slot(insn, 1, ops[1])
            if dst is not None and slot_key is not None:
                reg_from_slot[dst] = slot_key
                reg_bit_width[dst] = 64 if _insn_operand_is_64bit(insn, 0, ops[0]) else 32
                reg_consts.pop(dst, None)
                reloaded_slot = slot_key
                if slot_disp is not None:
                    slot_displays.setdefault(slot_key, slot_disp)
            continue

        if mn in ("CMP", "CMN", "SUBS") and len(ops) >= 2:
            # SUBS dst, rn, rm  vs  CMP rn, rm
            if mn == "SUBS" and len(ops) >= 3:
                dst_r = _canon_reg(ops[0])
                op1_idx, op2_idx = 1, 2
                op1, op2 = ops[1], ops[2]
            else:
                dst_r = None
                op1_idx, op2_idx = 0, 1
                op1, op2 = ops[0], ops[1]

            r1 = _canon_reg(op1)
            r2 = _canon_reg(op2)
            imm2 = _insn_operand_scalar(insn, op2_idx, op2)
            is_64 = _insn_operand_is_64bit(insn, op1_idx, op1) or _insn_operand_is_64bit(insn, op2_idx, op2)
            bit_width = 64 if is_64 else 32
            mask = _MASK64 if is_64 else _MASK32
            state_r: str | None = None
            const_v: int | None = None

            if r1 is not None and imm2 is not None:
                state_r = r1
                const_v = (-imm2 & mask) if mn == "CMN" else (imm2 & mask)
            elif r1 is not None and r2 is not None:
                if r2 in reg_consts and r1 not in reg_consts:
                    state_r = r1
                    const_v = (-reg_consts[r2] & mask) if mn == "CMN" else (reg_consts[r2] & mask)
                elif r1 in reg_consts and r2 not in reg_consts:
                    state_r = r2
                    const_v = (-reg_consts[r1] & mask) if mn == "CMN" else (reg_consts[r1] & mask)

            if state_r is not None and const_v is not None:
                slot = reg_from_slot.get(state_r)
                last_cmp = (state_r, slot, const_v, bit_width)
                if dst_r is not None and dst_r != "zr":
                    last_subs_dst[dst_r] = last_cmp
            continue

        cond = _extract_cond_branch(mn)
        if cond is not None and last_cmp is not None:
            state_r, slot, const_v, bit_width = last_cmp
            target = _parse_branch_target(insn, succs)
            other = next((s for s in succs if s != target), None)
            if cond in ("eq", "e", "z"):
                matches.append((state_r, slot, const_v, target, bit_width))
            elif cond in ("ne", "nz"):
                matches.append((state_r, slot, const_v, other, bit_width))
            else:
                # Ordering branch in a binary-search switch tree (still votes for state_var)
                matches.append((state_r, slot, const_v, None, bit_width))
            continue

        if mn in ("CBZ", "CBNZ") and len(ops) >= 2:
            test_r = _canon_reg(ops[0])
            if test_r is not None and test_r in last_subs_dst:
                state_r, slot, const_v, bit_width = last_subs_dst[test_r]
                target = _parse_branch_target(insn, succs)
                other = next((s for s in succs if s != target), None)
                if mn == "CBZ":
                    matches.append((state_r, slot, const_v, target, bit_width))
                else:
                    matches.append((state_r, slot, const_v, other, bit_width))

    return matches, reloaded_slot, slot_displays


def _display_reg_name(canon_reg: str, blocks: Sequence[BasicBlockNode]) -> str:
    """Recover the original register spelling (e.g. ``w8`` instead of ``r8``)."""
    for blk in blocks:
        for raw in blk.instructions:
            insn = _coerce_instruction(raw)
            for op in _split_operands(insn.operands):
                if _canon_reg(op) == canon_reg:
                    return op.strip().lower()
    return canon_reg


# ---------------------------------------------------------------------------
# Local Evaluator (2-Path State Evaluation + BCF Guard Folding + Stripping)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _BlockEvalResult:
    state_value: int | _CondState | None
    state_written: bool
    state_write_indices: set[int]
    bcf_live_dst: int | None
    bcf_dead_dst: int | None
    bcf_dead_cond: str | None
    bcf_guard_addr: int | None
    bcf_cond_result: bool | None


def _eval_block_local(
    block: BasicBlockNode,
    state_reg: str | None,
    state_slot: str | None,
    zero_write_bss_guards: set[int],
    adj: dict[int, list[int]],
    *,
    arch: str = "arm64",
) -> _BlockEvalResult:
    """Evaluate local constants, CSEL/CMOV 2-path state, and BCF guards in ``block``."""
    insns = [_coerce_instruction(raw) for raw in block.instructions]
    succs = adj.get(block.address, list(block.successors))

    # Map canon_reg -> int | _CondState
    reg_vals: dict[str, int | _CondState] = {}
    # Map canon_reg -> set of instruction indices that solely built this value
    reg_def_indices: dict[str, set[int]] = {}
    # Track ADRP / ADR page addresses for global guard detection
    reg_addr_base: dict[str, int] = {}
    # Track which registers hold values derived from a zero-write .bss guard
    reg_guard_origin: dict[str, int] = {}
    # Track stack slots written in this block (keyed by canonical stack slot key)
    slot_vals: dict[str, int | _CondState] = {}
    state_slot_key = _canonical_stack_slot_key(state_slot) if state_slot is not None else None

    state_written = False
    state_value: int | _CondState | None = None
    state_write_indices: set[int] = set()

    last_bcf_flags: _BcfFlags | None = None
    bcf_live_dst: int | None = None
    bcf_dead_dst: int | None = None
    bcf_dead_cond: str | None = None
    bcf_guard_addr: int | None = None
    bcf_cond_result: bool | None = None

    caller_saved = _caller_saved_for_arch(arch)

    def _kill_reg(rk: str | None) -> None:
        if rk is None:
            return
        reg_vals.pop(rk, None)
        reg_def_indices.pop(rk, None)
        reg_guard_origin.pop(rk, None)
        reg_addr_base.pop(rk, None)

    def _find_guard_in_text(text: str) -> int | None:
        if not zero_write_bss_guards:
            return None
        for m in _HEX_RE.finditer(text):
            try:
                val = int(m.group(1), 0)
            except ValueError:
                continue
            if val in zero_write_bss_guards:
                return val
        for m in _DAT_ADDR_RE.finditer(text):
            val = int(m.group(1), 16)
            if val in zero_write_bss_guards:
                return val
        return None

    for idx, insn in enumerate(insns):
        mn = insn.mnemonic.upper()
        ops = _insn_operands(insn)

        # PAC instructions are transparent to pointer values and do not touch flags
        if mn in _PAC_MNEMONICS or mn in _NOP_MNEMONICS:
            continue

        # ADRP / ADR address materialization (for .bss guard loads)
        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            addr = _parse_int(ops[1])
            if addr is None:
                m = _DAT_ADDR_RE.search(ops[1])
                if m is not None:
                    addr = int(m.group(1), 16)
            if dst is not None:
                _kill_reg(dst)
                if addr is not None:
                    reg_addr_base[dst] = addr
            continue

        # Loads (check for zero_write_bss_guards read or state_slot read)
        if mn in _LOAD_MNEMONICS and len(ops) >= 2:
            if mn == "LDP" and len(ops) >= 3:
                d0 = _canon_reg(ops[0], arch=arch)
                d1 = _canon_reg(ops[1], arch=arch)
                _kill_reg(d0)
                _kill_reg(d1)
                for d in (d0, d1):
                    if state_reg is not None and d == state_reg and state_slot is None:
                        state_written = True
                        state_value = None
                        state_write_indices.add(idx)
                continue
            dst = _canon_reg(ops[0], arch=arch)
            guard_hit: int | None = None
            base_reg, off = _parse_mem_base_offset(ops[1])
            if base_reg is not None and base_reg in reg_addr_base:
                eff = reg_addr_base[base_reg] + off
                if eff in zero_write_bss_guards:
                    guard_hit = eff
            if guard_hit is None:
                guard_hit = _find_guard_in_text(ops[1]) or _find_guard_in_text(insn.display_text())

            if dst is not None:
                if guard_hit is not None:
                    # Zero-write .bss guard is guaranteed 0 at runtime
                    reg_vals[dst] = 0
                    reg_guard_origin[dst] = guard_hit
                    reg_def_indices.pop(dst, None)
                    reg_addr_base.pop(dst, None)
                else:
                    slot, _ = _insn_operand_stack_slot(insn, 1, ops[1])
                    if slot is not None and slot in slot_vals:
                        reg_vals[dst] = slot_vals[slot]
                    else:
                        reg_vals.pop(dst, None)
                    reg_guard_origin.pop(dst, None)
                    reg_def_indices.pop(dst, None)
                    reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.add(idx)
            continue

        # Stores (check for state_slot write)
        if mn in _STORE_MNEMONICS and len(ops) >= 2:
            src_r = _canon_reg(ops[0], arch=arch)
            slot, _ = _insn_operand_stack_slot(insn, len(ops) - 1, ops[-1])
            if slot is not None:
                if _is_zero_reg(ops[0]):
                    stored_val: int | _CondState | None = 0
                elif src_r is not None and src_r in reg_vals:
                    stored_val = reg_vals[src_r]
                else:
                    stored_val = None
                if stored_val is not None:
                    slot_vals[slot] = stored_val
                else:
                    slot_vals.pop(slot, None)
                if state_slot_key is not None and slot == state_slot_key:
                    state_written = True
                    state_value = stored_val
                    state_write_indices.add(idx)
                    if src_r is not None and src_r in reg_def_indices:
                        state_write_indices.update(reg_def_indices[src_r])
            continue

        # ARM32 MOVW / MOVT
        if mn == "MOVW" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                reg_vals[dst] = imm & 0xFFFF
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
            elif dst is not None:
                _kill_reg(dst)
            continue

        if mn == "MOVT" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                cur = reg_vals.get(dst)
                if isinstance(cur, int):
                    reg_vals[dst] = (cur & 0xFFFF) | ((imm & 0xFFFF) << 16)
                    reg_def_indices.setdefault(dst, set()).add(idx)
                else:
                    reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
            elif dst is not None:
                _kill_reg(dst)
            continue

        # MOVZ / MOV / MOVN / MOVK
        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            # Check x86 memory store `MOV [rbp - 0x10], eax` / `MOV [rbp - 0x10], 0x1234`
            if ops[0].strip().startswith("[") or "ptr [" in ops[0].lower():
                slot, _ = _insn_operand_stack_slot(insn, 0, ops[0])
                if slot is not None:
                    imm = _insn_operand_scalar(insn, 1, ops[1])
                    src_r = _canon_reg(ops[1], arch=arch)
                    is_qword = "qword ptr" in ops[0].lower() or _insn_operand_is_64bit(insn, 1, ops[1])
                    store_mask = _MASK64 if is_qword else _MASK32
                    val = (
                        (imm & store_mask)
                        if imm is not None
                        else (reg_vals.get(src_r) if src_r else None)
                    )
                    if val is not None:
                        slot_vals[slot] = val
                    else:
                        slot_vals.pop(slot, None)
                    if state_slot_key is not None and slot == state_slot_key:
                        state_written = True
                        state_value = val
                        state_write_indices.add(idx)
                        if src_r is not None and src_r in reg_def_indices:
                            state_write_indices.update(reg_def_indices[src_r])
                continue

            dst = _canon_reg(ops[0], arch=arch)
            if dst is None:
                continue
            # Also check x86 memory load `MOV eax, dword ptr [0x404010]`
            if ops[1].strip().startswith("[") or "ptr [" in ops[1].lower():
                guard_hit = _find_guard_in_text(ops[1]) or _find_guard_in_text(insn.display_text())
                if guard_hit is not None:
                    reg_vals[dst] = 0
                    reg_guard_origin[dst] = guard_hit
                    reg_def_indices.pop(dst, None)
                    reg_addr_base.pop(dst, None)
                    continue
                slot, _ = _insn_operand_stack_slot(insn, 1, ops[1])
                if slot is not None and slot in slot_vals:
                    reg_vals[dst] = slot_vals[slot]
                else:
                    reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                reg_def_indices.pop(dst, None)
                reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.add(idx)
                continue

            mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if imm is not None:
                shift = _parse_shift(ops, 2)
                reg_vals[dst] = (imm << shift) & mask
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
            elif _is_zero_reg(ops[1]):
                reg_vals[dst] = 0
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
            else:
                src = _canon_reg(ops[1], arch=arch)
                if src is not None and src in reg_vals:
                    reg_vals[dst] = reg_vals[src]
                    reg_def_indices[dst] = set(reg_def_indices.get(src, set())) | {idx}
                    if src in reg_guard_origin:
                        reg_guard_origin[dst] = reg_guard_origin[src]
                    else:
                        reg_guard_origin.pop(dst, None)
                    if src in reg_addr_base:
                        reg_addr_base[dst] = reg_addr_base[src]
                    else:
                        reg_addr_base.pop(dst, None)
                else:
                    _kill_reg(dst)

            if state_reg is not None and dst == state_reg and state_slot_key is None:
                state_written = True
                state_value = reg_vals.get(dst)
                state_write_indices.add(idx)
                state_write_indices.update(reg_def_indices.get(dst, set()))
            continue

        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
                shift = _parse_shift(ops, 2)
                reg_vals[dst] = (~(imm << shift)) & mask
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.add(idx)
            elif dst is not None:
                _kill_reg(dst)
            continue

        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
                shift = _parse_shift(ops, 2)
                cur = reg_vals.get(dst)
                if isinstance(cur, int):
                    clear_mask = (~(0xFFFF << shift)) & mask
                    reg_vals[dst] = ((cur & clear_mask) | ((imm & 0xFFFF) << shift)) & mask
                    reg_def_indices.setdefault(dst, set()).add(idx)
                else:
                    reg_vals.pop(dst, None)
                reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.update(reg_def_indices.get(dst, {idx}))
            elif dst is not None:
                _kill_reg(dst)
            continue

        # CSEL / CSINC / CSINV / CSNEG / CSET (ARM64)
        if mn in ("CSEL", "CSINC", "CSINV", "CSNEG") and len(ops) >= 4:
            dst = _canon_reg(ops[0], arch=arch)
            rn = _canon_reg(ops[1], arch=arch)
            rm = _canon_reg(ops[2], arch=arch)
            cond = ops[3].strip().lower()
            mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
            if dst is not None:
                v_true = 0 if _is_zero_reg(ops[1]) else reg_vals.get(rn) if rn else None
                v_false = 0 if _is_zero_reg(ops[2]) else reg_vals.get(rm) if rm else None
                t_int = v_true if isinstance(v_true, int) else None
                f_int = v_false if isinstance(v_false, int) else None
                if f_int is not None:
                    if mn == "CSINC":
                        f_int = (f_int + 1) & mask
                    elif mn == "CSINV":
                        f_int = (~f_int) & mask
                    elif mn == "CSNEG":
                        f_int = (-f_int) & mask

                # If flags came from a zero-write BCF guard, fold directly!
                if last_bcf_flags is not None:
                    eval_res = _eval_cond(cond, last_bcf_flags)
                    if eval_res is not None:
                        bcf_guard_addr = last_bcf_flags.guard_addr
                        bcf_cond_result = eval_res
                        chosen = t_int if eval_res else f_int
                        if chosen is not None:
                            reg_vals[dst] = chosen
                        else:
                            reg_vals.pop(dst, None)
                        deps = {idx}
                        if rn:
                            deps |= reg_def_indices.get(rn, set())
                        if rm:
                            deps |= reg_def_indices.get(rm, set())
                        reg_def_indices[dst] = deps
                        reg_addr_base.pop(dst, None)
                        if state_reg is not None and dst == state_reg and state_slot_key is None:
                            state_written = True
                            state_value = _CondState(t_int, f_int, cond)
                            state_write_indices.update(deps)
                        continue

                reg_vals[dst] = _CondState(t_int, f_int, cond)
                deps = {idx}
                if rn:
                    deps |= reg_def_indices.get(rn, set())
                if rm:
                    deps |= reg_def_indices.get(rm, set())
                reg_def_indices[dst] = deps
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.update(deps)
            continue

        if mn == "CSET" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            cond = ops[1].strip().lower()
            if dst is not None:
                if last_bcf_flags is not None:
                    eval_res = _eval_cond(cond, last_bcf_flags)
                    if eval_res is not None:
                        reg_vals[dst] = 1 if eval_res else 0
                        reg_guard_origin[dst] = last_bcf_flags.guard_addr
                        reg_def_indices[dst] = {idx}
                        reg_addr_base.pop(dst, None)
                        continue
                reg_vals[dst] = _CondState(1, 0, cond)
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                reg_addr_base.pop(dst, None)
            continue

        # CMOV<cc> dst, src (x86/x86-64)
        cmov_cond = _extract_cmov_cond(mn)
        if cmov_cond is not None and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            src = _canon_reg(ops[1], arch=arch)
            if dst is not None:
                v_true = reg_vals.get(src) if src else None
                v_false = reg_vals.get(dst)
                t_int = v_true if isinstance(v_true, int) else None
                f_int = v_false if isinstance(v_false, int) else None
                reg_vals[dst] = _CondState(t_int, f_int, cmov_cond)
                deps = {idx} | reg_def_indices.get(dst, set())
                if src:
                    deps |= reg_def_indices.get(src, set())
                reg_def_indices[dst] = deps
                reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.update(deps)
            continue

        # Simple integer arithmetic for BCF opaque-predicate evaluation & ADRP+ADD
        if mn in ("ADD", "ADDS", "SUB", "SUBS", "MUL", "AND", "ANDS", "ORR", "EOR", "XOR") and len(ops) >= 2:
            if len(ops) >= 3:
                dst = _canon_reg(ops[0], arch=arch)
                lhs_tok, rhs_tok = ops[1], ops[2]
            else:
                # 2-operand x86 form: `ADD eax, ebx`
                dst = _canon_reg(ops[0], arch=arch)
                lhs_tok, rhs_tok = ops[0], ops[1]

            sets_flags = mn in _FLAG_SETTING_MNEMONICS
            if dst is None:
                if sets_flags:
                    last_bcf_flags = None
                continue
            lhs_r = _canon_reg(lhs_tok, arch=arch)
            rhs_r = _canon_reg(rhs_tok, arch=arch)
            rhs_imm = _parse_int(rhs_tok)

            # ADRP + ADD page offset tracking
            if mn == "ADD" and lhs_r is not None and lhs_r in reg_addr_base and rhs_imm is not None:
                reg_addr_base[dst] = reg_addr_base[lhs_r] + rhs_imm
                reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                continue

            # XOR reg, reg -> 0
            if mn in ("EOR", "XOR") and lhs_r is not None and lhs_r == rhs_r:
                reg_vals[dst] = 0
                reg_def_indices[dst] = {idx}
                reg_addr_base.pop(dst, None)
                continue

            is_64 = _is_64bit_reg(ops[0]) or _is_64bit_reg(lhs_tok)
            mask = _MASK64 if is_64 else _MASK32
            bit_width = 64 if is_64 else 32

            lhs_v = 0 if _is_zero_reg(lhs_tok) else reg_vals.get(lhs_r) if lhs_r else None
            rhs_v = (
                rhs_imm
                if rhs_imm is not None
                else (0 if _is_zero_reg(rhs_tok) else reg_vals.get(rhs_r) if rhs_r else None)
            )
            guard_src = (
                reg_guard_origin.get(lhs_r) if lhs_r else None
            ) or (reg_guard_origin.get(rhs_r) if rhs_r else None)

            if isinstance(lhs_v, int) and isinstance(rhs_v, int):
                if mn in ("ADD", "ADDS"):
                    res = (lhs_v + rhs_v) & mask
                elif mn in ("SUB", "SUBS"):
                    res = (lhs_v - rhs_v) & mask
                elif mn == "MUL":
                    res = (lhs_v * rhs_v) & mask
                elif mn in ("AND", "ANDS"):
                    res = (lhs_v & rhs_v) & mask
                elif mn == "ORR":
                    res = (lhs_v | rhs_v) & mask
                else:
                    res = (lhs_v ^ rhs_v) & mask
                reg_vals[dst] = res
                if guard_src is not None:
                    reg_guard_origin[dst] = guard_src
                    if mn == "ANDS":
                        last_bcf_flags = _BcfFlags("tst", res, 0, guard_src, bit_width=bit_width)
                    elif mn == "SUBS":
                        last_bcf_flags = _BcfFlags("cmp", lhs_v, rhs_v, guard_src, bit_width=bit_width)
                    elif sets_flags:
                        last_bcf_flags = None
                else:
                    reg_guard_origin.pop(dst, None)
                    if sets_flags:
                        last_bcf_flags = None
            else:
                reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                if sets_flags:
                    last_bcf_flags = None
            reg_def_indices.pop(dst, None)
            reg_addr_base.pop(dst, None)
            if state_reg is not None and dst == state_reg and state_slot_key is None:
                # Non-constant arithmetic into state_reg invalidates static resolution
                state_written = True
                state_value = reg_vals.get(dst)
                state_write_indices.add(idx)
            continue

        # CMP / TST / TEST (update BCF flags if operand is guard-derived)
        if mn in ("CMP", "TST", "TEST") and len(ops) >= 2:
            lhs_r = _canon_reg(ops[0], arch=arch)
            rhs_r = _canon_reg(ops[1], arch=arch)
            rhs_imm = _parse_int(ops[1])
            lhs_v = 0 if _is_zero_reg(ops[0]) else (reg_vals.get(lhs_r) if lhs_r else None)
            rhs_v = (
                rhs_imm
                if rhs_imm is not None
                else (0 if _is_zero_reg(ops[1]) else (reg_vals.get(rhs_r) if rhs_r else None))
            )
            guard_src = (
                reg_guard_origin.get(lhs_r) if lhs_r else None
            ) or (reg_guard_origin.get(rhs_r) if rhs_r else None)
            is_64 = _is_64bit_reg(ops[0]) or _is_64bit_reg(ops[1])
            mask = _MASK64 if is_64 else _MASK32
            bit_width = 64 if is_64 else 32
            if guard_src is not None and isinstance(lhs_v, int) and isinstance(rhs_v, int):
                if mn in ("TST", "TEST"):
                    last_bcf_flags = _BcfFlags("tst", (lhs_v & rhs_v) & mask, 0, guard_src, bit_width=bit_width)
                else:
                    last_bcf_flags = _BcfFlags("cmp", lhs_v, rhs_v, guard_src, bit_width=bit_width)
            else:
                last_bcf_flags = None
            continue

        # Any other flag-setting instruction clears guard-derived flags
        if mn in _FLAG_SETTING_MNEMONICS:
            last_bcf_flags = None

        # BCF conditional branch evaluation (B.cond / Jcc / CBZ / CBNZ / TBZ / TBNZ)
        cond_br = _extract_cond_branch(mn)
        if cond_br is not None and last_bcf_flags is not None and len(succs) >= 2:
            taken = _eval_cond(cond_br, last_bcf_flags)
            if taken is not None:
                target = _parse_branch_target(insn, succs)
                other = next((s for s in succs if s != target), None)
                if target is not None and other is not None:
                    bcf_guard_addr = last_bcf_flags.guard_addr
                    bcf_cond_result = taken
                    if taken:
                        bcf_live_dst = target
                        bcf_dead_dst = other
                        bcf_dead_cond = _negate_cond(cond_br)
                    else:
                        bcf_live_dst = other
                        bcf_dead_dst = target
                        bcf_dead_cond = cond_br
            continue

        if mn in ("CBZ", "CBNZ") and len(ops) >= 2 and len(succs) >= 2:
            test_r = _canon_reg(ops[0], arch=arch)
            if test_r is not None and test_r in reg_guard_origin and isinstance(reg_vals.get(test_r), int):
                mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                val = int(reg_vals[test_r]) & mask  # type: ignore[arg-type]
                taken = (val == 0) if mn == "CBZ" else (val != 0)
                target = _parse_branch_target(insn, succs)
                other = next((s for s in succs if s != target), None)
                if target is not None and other is not None:
                    bcf_guard_addr = reg_guard_origin[test_r]
                    bcf_cond_result = taken
                    if taken:
                        bcf_live_dst = target
                        bcf_dead_dst = other
                        bcf_dead_cond = "ne" if mn == "CBZ" else "eq"
                    else:
                        bcf_live_dst = other
                        bcf_dead_dst = target
                        bcf_dead_cond = "eq" if mn == "CBZ" else "ne"
            continue

        if mn in ("TBZ", "TBNZ") and len(ops) >= 3 and len(succs) >= 2:
            test_r = _canon_reg(ops[0], arch=arch)
            bit_idx = _parse_int(ops[1])
            if (
                test_r is not None
                and bit_idx is not None
                and test_r in reg_guard_origin
                and isinstance(reg_vals.get(test_r), int)
            ):
                mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                val = int(reg_vals[test_r]) & mask  # type: ignore[arg-type]
                bit = (val >> bit_idx) & 1
                taken = (bit == 0) if mn == "TBZ" else (bit != 0)
                target = _parse_branch_target(insn, succs)
                other = next((s for s in succs if s != target), None)
                if target is not None and other is not None:
                    bcf_guard_addr = reg_guard_origin[test_r]
                    bcf_cond_result = taken
                    if taken:
                        bcf_live_dst = target
                        bcf_dead_dst = other
                        bcf_dead_cond = f"bit{bit_idx}!=0" if mn == "TBZ" else f"bit{bit_idx}==0"
                    else:
                        bcf_live_dst = other
                        bcf_dead_dst = target
                        bcf_dead_cond = f"bit{bit_idx}==0" if mn == "TBZ" else f"bit{bit_idx}!=0"
            continue

        # Calls clobber full ABI caller-saved registers, flags, and stack-spilled slot_vals
        if mn in _CALL_MNEMONICS:
            last_bcf_flags = None
            for rk in caller_saved:
                _kill_reg(rk)
            slot_vals.clear()
            continue

        # Any other instruction that writes to a register invalidates its tracked value
        if ops:
            maybe_dst = _canon_reg(ops[0], arch=arch)
            if (
                maybe_dst is not None
                and mn not in _UNCOND_BRANCH_MNEMONICS
                and mn not in _RET_MNEMONICS
                and mn not in _INDIRECT_BRANCH_MNEMONICS
                and mn != "BX"
            ):
                _kill_reg(maybe_dst)
                if state_reg is not None and maybe_dst == state_reg and state_slot_key is None:
                    state_written = True
                    state_value = None
                    state_write_indices.add(idx)

    return _BlockEvalResult(
        state_value=state_value,
        state_written=state_written,
        state_write_indices=state_write_indices,
        bcf_live_dst=bcf_live_dst,
        bcf_dead_dst=bcf_dead_dst,
        bcf_dead_cond=bcf_dead_cond,
        bcf_guard_addr=bcf_guard_addr,
        bcf_cond_result=bcf_cond_result,
    )


_RMW_DST_MNEMONICS = frozenset({"MOVK", "BFI", "BFXIL", "BFM", "INS"})
_OPERAND_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _operand_read_regs(op: str) -> set[str]:
    """Return canonical registers read by ``op``, including memory addressing components.

    Handles plain registers (``x9``), shifted/extended registers, and memory operands such as
    ``[x8, x9, lsl #3]``, ``[x8, #0x10]!``, ``[x8], #8`` or x86 ``[rax+rcx*8]``.
    """
    direct = _canon_reg(op)
    if direct is not None:
        return {direct}
    regs: set[str] = set()
    for token in _OPERAND_TOKEN_RE.findall(op):
        r = _canon_reg(token)
        if r is not None:
            regs.add(r)
    return regs


def _strip_state_instructions(
    block: BasicBlockNode,
    eval_res: _BlockEvalResult,
    skeleton_addrs: set[int],
    adj: dict[int, list[int]],
) -> tuple[tuple[InstructionNode, ...], tuple[InstructionNode, ...]]:
    """Strip CFF state-assignment plumbing and trailing jump to dispatcher."""
    insns = [_coerce_instruction(raw) for raw in block.instructions]
    succs = adj.get(block.address, list(block.successors))
    to_strip = set(eval_res.state_write_indices)

    # Also strip trailing unconditional branch to dispatcher / pre-dispatcher
    if insns:
        last = insns[-1]
        if last.mnemonic.upper() in _UNCOND_BRANCH_MNEMONICS:
            target = _parse_branch_target(last, succs)
            if target is not None and target in skeleton_addrs:
                to_strip.add(len(insns) - 1)

    # Safety check: never strip a register def that is read by a kept instruction
    kept_reads: set[str] = set()
    for idx, insn in enumerate(insns):
        if idx in to_strip:
            continue
        mn = insn.mnemonic.upper()
        ops = _split_operands(insn.operands)
        read_ops = ops if mn in (_CMP_MNEMONICS | _STORE_MNEMONICS | _CALL_MNEMONICS) else ops[1:]
        for op in read_ops:
            kept_reads.update(_operand_read_regs(op))
        # Memory destination operands (e.g. x86 ``mov [rax+rcx*8], ebx``) read their address regs.
        if ops and ops[0] not in read_ops and "[" in ops[0]:
            kept_reads.update(_operand_read_regs(ops[0]))
        # Read-modify-write moves (MOVK / BFI-style inserts) read their destination too.
        if mn in _RMW_DST_MNEMONICS and ops:
            r0 = _canon_reg(ops[0])
            if r0 is not None:
                kept_reads.add(r0)

    safe_strip: set[int] = set()
    for idx in to_strip:
        insn = insns[idx]
        mn = insn.mnemonic.upper()
        if mn in _UNCOND_BRANCH_MNEMONICS or mn in _STORE_MNEMONICS:
            safe_strip.add(idx)
            continue
        ops = _split_operands(insn.operands)
        dst = _canon_reg(ops[0]) if ops else None
        if dst is not None and dst in kept_reads:
            continue
        safe_strip.add(idx)

    kept = tuple(insn for i, insn in enumerate(insns) if i not in safe_strip)
    stripped = tuple(insn for i, insn in enumerate(insns) if i in safe_strip)
    return kept, stripped


def _is_pure_state_glue_block(
    block: BasicBlockNode,
    eval_res: _BlockEvalResult,
    skeleton_addrs: set[int],
    adj: dict[int, list[int]],
) -> bool:
    """True if ``block`` ONLY assigns a constant to ``state_var`` and jumps to skeleton."""
    succs = adj.get(block.address, list(block.successors))
    if len(succs) != 1 or succs[0] not in skeleton_addrs:
        return False
    if not eval_res.state_written or not isinstance(eval_res.state_value, int):
        return False
    kept, _ = _strip_state_instructions(block, eval_res, skeleton_addrs, adj)
    return all(insn.mnemonic.upper() in _NOP_MNEMONICS for insn in kept)


# ---------------------------------------------------------------------------
# ARM64 / ARM32 Indirect-Branch Encrypted Jump Table Recovery (Read-Only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _TableLoadExpr:
    """Symbolic expression representing a load from a jump table plus optional magic arithmetic."""

    table_base: int
    entry_size: int  # 8 for LDR xN, 4 for LDR wN / LDRSW
    signed: bool
    index_expr: int | _CondState | None
    index_shift: int = 0
    magic: int | None = None
    op: str = "direct"  # "direct" | "add" | "sub" | "eor" | "base_add"


def _is_64bit_arm_reg(token: str) -> bool:
    s = token.strip().lower()
    return s.startswith("x") and len(s) >= 2 and (s[1:].isdigit() or s == "xzr")


@dataclass(slots=True)
class _SymBlockState:
    """Symbolic state propagated across predecessor blocks for indirect-branch slicing."""

    reg_addr: dict[str, int]
    reg_vals: dict[str, int | _CondState]
    reg_indexed_ptr: dict[str, tuple[int, int | _CondState | None, int]]
    reg_table_load: dict[str, _TableLoadExpr]
    slot_vals: dict[str, int | _CondState]
    killed_regs: set[str]

    @classmethod
    def empty(cls) -> _SymBlockState:
        return cls(
            reg_addr={},
            reg_vals={},
            reg_indexed_ptr={},
            reg_table_load={},
            slot_vals={},
            killed_regs=set(),
        )

    def kill(self, rk: str | None, *, mark_killed: bool = False) -> None:
        if rk is None:
            return
        self.reg_addr.pop(rk, None)
        self.reg_vals.pop(rk, None)
        self.reg_indexed_ptr.pop(rk, None)
        self.reg_table_load.pop(rk, None)
        if mark_killed:
            self.killed_regs.add(rk)


def _apply_unary_to_val(
    val: int | _CondState | None,
    fn: Callable[[int], int],
) -> int | _CondState | None:
    if isinstance(val, int):
        return fn(val)
    if isinstance(val, _CondState):
        return _CondState(
            true_val=fn(val.true_val) if val.true_val is not None else None,
            false_val=fn(val.false_val) if val.false_val is not None else None,
            condition=val.condition,
        )
    return None


def _parse_indexed_mem_operand(
    operand: str,
    *,
    arch: str = "arm64",
) -> tuple[str | None, str | None, int | None, int]:
    """Parse ARM64/ARM32 memory operand ``[base, idx, lsl #s]`` / ``[base, #off]`` / ``[base]``.

    Returns ``(base_canon_reg, index_canon_reg, imm_offset, index_shift)``.
    """
    s = operand.strip()
    lower = s.lower()
    for prefix in ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr "):
        if lower.startswith(prefix):
            s = s[len(prefix) :].strip()
            break
    if not (s.startswith("[") and s.endswith("]")):
        return None, None, None, 0
    inner = s[1:-1].strip()
    parts = [p.strip() for p in inner.split(",") if p.strip()]
    if not parts:
        return None, None, None, 0
    base = _canon_reg(parts[0], arch=arch)
    if base is None:
        return None, None, None, 0
    if len(parts) == 1:
        return base, None, 0, 0
    # Second operand: either immediate offset or index register
    imm = _parse_int(parts[1])
    if imm is not None:
        return base, None, imm, 0
    idx_reg = _canon_reg(parts[1], arch=arch)
    if idx_reg is None:
        return base, None, None, 0
    shift = 0
    if len(parts) >= 3:
        ext_tok = parts[2].strip().upper()
        for kw in ("LSL", "SXTW", "UXTW", "SXTX"):
            if ext_tok.startswith(kw):
                rest = ext_tok[len(kw) :].strip()
                if rest:
                    parsed_shift = _parse_int(rest)
                    if parsed_shift is not None and 0 <= parsed_shift <= 4:
                        shift = parsed_shift
                break
    return base, idx_reg, None, shift


def _make_memory_reader(
    memory: Any,
) -> Callable[[int, int], bytes | None] | None:
    """Adapt a callable, MemoryMirror, Ghidra Memory, or dict into ``(addr, size) -> bytes | None``."""
    if memory is None:
        return None
    if callable(memory):
        return memory

    if isinstance(memory, dict):
        # Support dict[int, bytes] (base_addr -> blob) or dict[int, int] (byte/word map)
        sorted_blobs = sorted(
            (k, v) for k, v in memory.items() if isinstance(v, (bytes, bytearray))
        )

        def _read_dict(addr: int, size: int) -> bytes | None:
            for base, blob in sorted_blobs:
                if base <= addr and addr + size <= base + len(blob):
                    off = addr - base
                    return bytes(blob[off : off + size])
            return None

        return _read_dict

    read_bytes_fn = getattr(memory, "read_bytes", None)
    if callable(read_bytes_fn):

        def _read_mirror(addr: int, size: int) -> bytes | None:
            try:
                res = read_bytes_fn(f"0x{addr:x}", size)
                if res is None:
                    return None
                if isinstance(res, tuple) and len(res) >= 2:
                    raw = bytes(res[1])
                else:
                    raw = bytes(res)
                return raw if len(raw) == size else None
            except Exception:
                return None

        return _read_mirror

    get_bytes_fn = getattr(memory, "getBytes", None)
    if callable(get_bytes_fn):

        def _read_ghidra_mem(addr: int, size: int) -> bytes | None:
            try:
                buf = bytearray(size)
                count = get_bytes_fn(addr, buf)
                if isinstance(count, int):
                    return bytes(buf[:count]) if count == size else None
                return bytes(buf) if len(buf) == size else None
            except TypeError:
                try:
                    raw = get_bytes_fn(addr, size)
                    return bytes(raw) if raw is not None and len(raw) == size else None
                except Exception:
                    return None
            except Exception:
                return None

        return _read_ghidra_mem

    return None


def _compute_block_exit_state(
    block: BasicBlockNode,
    *,
    arch: str = "arm64",
) -> tuple[dict[str, int], dict[str, int]]:
    """Fast single-pass summary of ``ADRP+ADD``/``ADR`` bases and ``MOV``/``MOVK``/``MOVW+MOVT`` constants."""
    state = _SymBlockState.empty()
    _step_block_sym_state(block, state, arch=arch, collect_branches=False)
    consts = {k: v for k, v in state.reg_vals.items() if isinstance(v, int)}
    return state.reg_addr, consts


def _block_has_indirect_branch(block: BasicBlockNode) -> bool:
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _INDIRECT_BRANCH_MNEMONICS:
            return True
        if mn == "BX":
            ops = _split_operands(insn.operands)
            if ops and ops[0].strip().lower() != "lr":
                return True
        if mn == "ADD":
            ops = _split_operands(insn.operands)
            if ops and ops[0].strip().lower() == "pc":
                return True
    return False


def _apply_table_arithmetic(entry: int, magic: int | None, op: str) -> int:
    if op in ("tbb", "tbh") and magic is not None:
        return (magic + (entry * 2)) & _MASK64
    if op in ("add", "base_add") and magic is not None:
        return (entry + magic) & _MASK64
    if op == "sub" and magic is not None:
        return (entry - magic) & _MASK64
    if op == "eor" and magic is not None:
        return (entry ^ magic) & _MASK64
    return entry & _MASK64


@dataclass(frozen=True, slots=True)
class _ObservedBranchEvent:
    """Single indirect-branch observation captured along one backward-sliced path."""

    br_addr: int
    block_addr: int
    target_reg: str
    tload: _TableLoadExpr | None
    direct_target: int | None = None
    unresolved_reason: str | None = None


def _step_block_sym_state(
    block: BasicBlockNode,
    state: _SymBlockState,
    *,
    arch: str = "arm64",
    collect_branches: bool = False,
) -> list[_ObservedBranchEvent]:
    """Symbolically execute ``block`` updating ``state`` in-place with strict kill semantics."""
    events: list[_ObservedBranchEvent] = []
    caller_saved = _caller_saved_for_arch(arch)
    insns = [_coerce_instruction(raw) for raw in block.instructions]

    for insn in insns:
        mn = insn.mnemonic.upper()
        ops = _split_operands(insn.operands)

        # PAC & NOP instructions are transparent to pointer values
        if mn in _PAC_MNEMONICS or mn in _NOP_MNEMONICS:
            continue

        # ADRP / ADR
        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            addr = _parse_int(ops[1])
            if addr is None:
                m = _DAT_ADDR_RE.search(ops[1])
                if m is not None:
                    addr = int(m.group(1), 16)
            if dst is not None:
                state.kill(dst, mark_killed=(addr is None))
                if addr is not None:
                    state.reg_addr[dst] = addr
                    state.killed_regs.discard(dst)
            continue

        # ARM32 MOVW / MOVT (32-bit immediate/address construction)
        if mn == "MOVW" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None:
                state.kill(dst, mark_killed=(imm is None))
                if imm is not None:
                    state.reg_vals[dst] = imm & 0xFFFF
                    state.killed_regs.discard(dst)
            continue

        if mn == "MOVT" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None:
                cur = state.reg_vals.get(dst)
                state.kill(dst, mark_killed=(imm is None))
                if imm is not None:
                    low = cur if isinstance(cur, int) else 0
                    state.reg_vals[dst] = ((low & 0xFFFF) | ((imm & 0xFFFF) << 16)) & _MASK32
                    state.killed_regs.discard(dst)
            continue

        # MOVZ / MOV
        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            if dst is None:
                continue
            mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
            imm = _parse_int(ops[1])
            if imm is not None:
                shift = _parse_shift(ops, 2)
                state.kill(dst)
                state.reg_vals[dst] = (imm << shift) & mask
                state.killed_regs.discard(dst)
            elif _is_zero_reg(ops[1]):
                state.kill(dst)
                state.reg_vals[dst] = 0
                state.killed_regs.discard(dst)
            else:
                src = _canon_reg(ops[1], arch=arch)
                if src is not None:
                    tl = state.reg_table_load.get(src)
                    ab = state.reg_addr.get(src)
                    rv = state.reg_vals.get(src)
                    ip = state.reg_indexed_ptr.get(src)
                    was_killed = src in state.killed_regs
                    state.kill(dst, mark_killed=(tl is None and ab is None and rv is None and ip is None and was_killed))
                    if tl is not None:
                        state.reg_table_load[dst] = tl
                        state.killed_regs.discard(dst)
                    if ab is not None:
                        state.reg_addr[dst] = ab
                        state.killed_regs.discard(dst)
                    if rv is not None:
                        state.reg_vals[dst] = rv
                        state.killed_regs.discard(dst)
                    if ip is not None:
                        state.reg_indexed_ptr[dst] = ip
                        state.killed_regs.discard(dst)
                else:
                    state.kill(dst, mark_killed=True)
            continue

        # MOVN
        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None:
                state.kill(dst, mark_killed=(imm is None))
                if imm is not None:
                    mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                    shift = _parse_shift(ops, 2)
                    state.reg_vals[dst] = (~(imm << shift)) & mask
                    state.killed_regs.discard(dst)
            continue

        # MOVK
        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            imm = _parse_int(ops[1])
            if dst is not None:
                cur = state.reg_vals.get(dst)
                state.kill(dst, mark_killed=(imm is None))
                if imm is not None:
                    mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                    shift = _parse_shift(ops, 2)
                    base_cur = cur if isinstance(cur, int) else 0
                    clear_mask = (~(0xFFFF << shift)) & mask
                    state.reg_vals[dst] = ((base_cur & clear_mask) | ((imm & 0xFFFF) << shift)) & mask
                    state.killed_regs.discard(dst)
            continue

        # CSEL / CSINC / CSINV / CSNEG / CSET
        if mn in ("CSEL", "CSINC", "CSINV", "CSNEG") and len(ops) >= 4:
            dst = _canon_reg(ops[0], arch=arch)
            rn = _canon_reg(ops[1], arch=arch)
            rm = _canon_reg(ops[2], arch=arch)
            cond = ops[3].strip().lower()
            mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
            if dst is not None:
                v_true = 0 if _is_zero_reg(ops[1]) else (state.reg_vals.get(rn) if rn else None)
                v_false = 0 if _is_zero_reg(ops[2]) else (state.reg_vals.get(rm) if rm else None)
                t_int = v_true if isinstance(v_true, int) else None
                f_int = v_false if isinstance(v_false, int) else None
                if f_int is not None:
                    if mn == "CSINC":
                        f_int = (f_int + 1) & mask
                    elif mn == "CSINV":
                        f_int = (~f_int) & mask
                    elif mn == "CSNEG":
                        f_int = (-f_int) & mask
                state.kill(dst)
                state.reg_vals[dst] = _CondState(t_int, f_int, cond)
                state.killed_regs.discard(dst)
            continue

        if mn == "CSET" and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            cond = ops[1].strip().lower()
            if dst is not None:
                state.kill(dst)
                state.reg_vals[dst] = _CondState(1, 0, cond)
                state.killed_regs.discard(dst)
            continue

        # Index transforms: SXTW / UXTW / LSL / UBFX
        if mn in ("SXTW", "UXTW") and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            src = _canon_reg(ops[1], arch=arch)
            if dst is not None:
                src_v = state.reg_vals.get(src) if src is not None else None
                if mn == "SXTW":
                    new_v = _apply_unary_to_val(
                        src_v,
                        lambda v: ((v & _MASK32) - 0x100000000) if (v & 0x80000000) else (v & _MASK32),
                    )
                else:
                    new_v = _apply_unary_to_val(src_v, lambda v: v & _MASK32)
                state.kill(dst, mark_killed=(new_v is None))
                if new_v is not None:
                    state.reg_vals[dst] = new_v
                    state.killed_regs.discard(dst)
            continue

        if mn == "LSL" and len(ops) >= 3:
            dst = _canon_reg(ops[0], arch=arch)
            src = _canon_reg(ops[1], arch=arch)
            sh = _parse_int(ops[2])
            if dst is not None:
                src_v = state.reg_vals.get(src) if src is not None else None
                mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                new_v = (
                    _apply_unary_to_val(src_v, lambda v, s=sh, m=mask: (v << s) & m)
                    if sh is not None and 0 <= sh <= 63
                    else None
                )
                state.kill(dst, mark_killed=(new_v is None))
                if new_v is not None:
                    state.reg_vals[dst] = new_v
                    state.killed_regs.discard(dst)
            continue

        if mn == "UBFX" and len(ops) >= 4:
            dst = _canon_reg(ops[0], arch=arch)
            src = _canon_reg(ops[1], arch=arch)
            lsb = _parse_int(ops[2])
            width = _parse_int(ops[3])
            if dst is not None:
                src_v = state.reg_vals.get(src) if src is not None else None
                if lsb is not None and width is not None and 0 <= lsb < 64 and 1 <= width <= 64:
                    wmask = (1 << width) - 1
                    new_v = _apply_unary_to_val(src_v, lambda v, l=lsb, wm=wmask: (v >> l) & wm)
                else:
                    new_v = None
                state.kill(dst, mark_killed=(new_v is None))
                if new_v is not None:
                    state.reg_vals[dst] = new_v
                    state.killed_regs.discard(dst)
            continue

        # Stores (track stack spills)
        if mn in _STORE_MNEMONICS and len(ops) >= 2:
            src_r = _canon_reg(ops[0], arch=arch)
            slot = _canon_stack_slot(ops[-1])
            if slot is not None:
                if src_r is not None and src_r in state.reg_vals:
                    state.slot_vals[slot] = state.reg_vals[src_r]
                else:
                    state.slot_vals.pop(slot, None)
            continue

        # Loads: LDR / LDRSW / LDRB / LDRH / LDRSB / LDRSH / LDUR / LDP
        if mn in _LOAD_MNEMONICS and len(ops) >= 2:
            if mn == "LDP" and len(ops) >= 3:
                state.kill(_canon_reg(ops[0], arch=arch), mark_killed=True)
                state.kill(_canon_reg(ops[1], arch=arch), mark_killed=True)
                continue
            dst = _canon_reg(ops[0], arch=arch)
            if dst is None:
                continue
            mn_base = mn.split(".", 1)[0]
            if mn_base == "LDRB":
                entry_size, signed = 1, False
            elif mn_base == "LDRSB":
                entry_size, signed = 1, True
            elif mn_base == "LDRH":
                entry_size, signed = 2, False
            elif mn_base == "LDRSH":
                entry_size, signed = 2, True
            elif mn_base == "LDRSW":
                entry_size, signed = 4, True
            elif _is_64bit_arm_reg(ops[0]):
                entry_size, signed = 8, False
            else:
                entry_size, signed = 4, False

            base_r, idx_r, imm_off, idx_shift = _parse_indexed_mem_operand(ops[1], arch=arch)
            new_tload: _TableLoadExpr | None = None
            restored_val: int | _CondState | None = None

            tbase_val: int | None = None
            if base_r is not None:
                if base_r in state.reg_addr:
                    tbase_val = state.reg_addr[base_r]
                elif isinstance(state.reg_vals.get(base_r), int):
                    tbase_val = int(state.reg_vals[base_r])  # type: ignore[arg-type]

            if tbase_val is not None:
                if idx_r is not None:
                    idx_expr = state.reg_vals.get(idx_r)
                    new_tload = _TableLoadExpr(
                        table_base=tbase_val,
                        entry_size=entry_size,
                        signed=signed,
                        index_expr=idx_expr,
                        index_shift=idx_shift,
                    )
                elif imm_off is not None:
                    new_tload = _TableLoadExpr(
                        table_base=tbase_val,
                        entry_size=entry_size,
                        signed=signed,
                        index_expr=imm_off,
                        index_shift=0,
                    )
            elif base_r is not None and base_r in state.reg_indexed_ptr and idx_r is None:
                tbase, idx_expr, ptr_shift = state.reg_indexed_ptr[base_r]
                if imm_off:
                    tbase = (tbase + imm_off) & _MASK64
                new_tload = _TableLoadExpr(
                    table_base=tbase,
                    entry_size=entry_size,
                    signed=signed,
                    index_expr=idx_expr,
                    index_shift=ptr_shift,
                )
            else:
                slot = _canon_stack_slot(ops[1])
                if slot is not None and slot in state.slot_vals:
                    restored_val = state.slot_vals[slot]

            # Update destination AFTER reading operands (handles ldr x8, [x22, x8]!)
            state.kill(dst, mark_killed=(new_tload is None and restored_val is None))
            if new_tload is not None:
                state.reg_table_load[dst] = new_tload
                state.killed_regs.discard(dst)
            elif restored_val is not None:
                state.reg_vals[dst] = restored_val
                state.killed_regs.discard(dst)
            continue

        # Thumb-2 TBB / TBH table branch
        if mn in ("TBB", "TBH") and ops:
            if collect_branches:
                base_r, idx_r, imm_off, idx_shift = _parse_indexed_mem_operand(ops[0], arch="arm32")
                entry_size = 1 if mn == "TBB" else 2
                eff_shift = idx_shift if idx_shift > 0 else (1 if mn == "TBH" else 0)
                tbase_val = None
                if base_r == "r15":  # PC-relative in Thumb-2: PC == insn.address + 4
                    tbase_val = insn.address + 4
                elif base_r is not None:
                    if base_r in state.reg_addr:
                        tbase_val = state.reg_addr[base_r]
                    elif isinstance(state.reg_vals.get(base_r), int):
                        tbase_val = int(state.reg_vals[base_r])  # type: ignore[arg-type]
                if tbase_val is not None:
                    idx_expr = (
                        state.reg_vals.get(idx_r)
                        if idx_r is not None
                        else imm_off
                    )
                    tload = _TableLoadExpr(
                        table_base=tbase_val,
                        entry_size=entry_size,
                        signed=False,
                        index_expr=idx_expr,
                        index_shift=eff_shift,
                        magic=insn.address + 4,
                        op=mn.lower(),
                    )
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=ops[0].strip().lower(),
                            tload=tload,
                        )
                    )
                else:
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=ops[0].strip().lower(),
                            tload=None,
                            unresolved_reason="unknown_table_base",
                        )
                    )
            continue

        # ADD / SUB / EOR: ADRP+ADD, table_base+idx, or table_entry (+|-|^) magic
        if mn in ("ADD", "SUB", "EOR") and len(ops) >= 3:
            dst_tok = ops[0].strip().lower()
            dst = _canon_reg(ops[0], arch=arch)
            lhs_r = _canon_reg(ops[1], arch=arch)
            rhs_r = _canon_reg(ops[2], arch=arch)
            rhs_imm = _parse_int(ops[2])
            shift = _parse_shift(ops, 3)

            is_arm32_pc_add = mn == "ADD" and dst_tok == "pc"

            # Case A: ADRP + ADD immediate -> table base address
            if mn == "ADD" and lhs_r is not None and lhs_r in state.reg_addr and rhs_imm is not None:
                if dst is not None:
                    new_addr = (state.reg_addr[lhs_r] + (rhs_imm << shift)) & _MASK64
                    state.kill(dst)
                    state.reg_addr[dst] = new_addr
                    state.killed_regs.discard(dst)
                continue

            # Case B: table_load (+|-|^) magic_const  OR  table_load + table_base
            lhs_tl = state.reg_table_load.get(lhs_r) if lhs_r is not None else None
            rhs_tl = state.reg_table_load.get(rhs_r) if rhs_r is not None else None
            updated_tl: _TableLoadExpr | None = None

            if lhs_tl is not None:
                magic_v: int | None = None
                op_kind = mn.lower()
                if rhs_imm is not None:
                    magic_v = rhs_imm << shift
                elif rhs_r is not None:
                    rv = state.reg_vals.get(rhs_r)
                    if isinstance(rv, int):
                        magic_v = rv << shift
                    elif rhs_r in state.reg_addr and mn == "ADD":
                        magic_v = state.reg_addr[rhs_r]
                        op_kind = "base_add"
                if magic_v is not None:
                    updated_tl = _TableLoadExpr(
                        table_base=lhs_tl.table_base,
                        entry_size=lhs_tl.entry_size,
                        signed=lhs_tl.signed,
                        index_expr=lhs_tl.index_expr,
                        index_shift=lhs_tl.index_shift,
                        magic=magic_v,
                        op=op_kind,
                    )
            elif rhs_tl is not None and mn in ("ADD", "EOR"):
                magic_v = None
                op_kind = mn.lower()
                if lhs_r is not None:
                    lv = state.reg_vals.get(lhs_r)
                    if isinstance(lv, int):
                        magic_v = lv
                    elif lhs_r in state.reg_addr and mn == "ADD":
                        magic_v = state.reg_addr[lhs_r]
                        op_kind = "base_add"
                if magic_v is not None:
                    updated_tl = _TableLoadExpr(
                        table_base=rhs_tl.table_base,
                        entry_size=rhs_tl.entry_size,
                        signed=rhs_tl.signed,
                        index_expr=rhs_tl.index_expr,
                        index_shift=rhs_tl.index_shift,
                        magic=magic_v,
                        op=op_kind,
                    )

            if is_arm32_pc_add:
                if collect_branches:
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg="pc",
                            tload=updated_tl,
                            unresolved_reason=None if updated_tl is not None else "unknown_target_register",
                        )
                    )
                continue

            if updated_tl is not None and dst is not None:
                state.kill(dst)
                state.reg_table_load[dst] = updated_tl
                state.killed_regs.discard(dst)
                continue

            # Case C: ADD dst, table_base_reg, idx_reg (for subsequent LDR dst, [dst])
            if mn == "ADD" and dst is not None and lhs_r is not None and rhs_r is not None:
                if lhs_r in state.reg_addr:
                    base_v = state.reg_addr[lhs_r]
                    idx_v = state.reg_vals.get(rhs_r)
                    state.kill(dst)
                    state.reg_indexed_ptr[dst] = (base_v, idx_v, shift)
                    state.killed_regs.discard(dst)
                    continue
                if rhs_r in state.reg_addr:
                    base_v = state.reg_addr[rhs_r]
                    idx_v = state.reg_vals.get(lhs_r)
                    state.kill(dst)
                    state.reg_indexed_ptr[dst] = (base_v, idx_v, shift)
                    state.killed_regs.discard(dst)
                    continue

            # Case D: constant folding
            if dst is not None:
                lv = state.reg_vals.get(lhs_r) if lhs_r is not None else None
                rv = rhs_imm if rhs_imm is not None else (state.reg_vals.get(rhs_r) if rhs_r is not None else None)
                mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                folded: int | _CondState | None = None
                if isinstance(lv, int) and isinstance(rv, int):
                    rv_s = rv << shift
                    if mn == "ADD":
                        folded = (lv + rv_s) & mask
                    elif mn == "SUB":
                        folded = (lv - rv_s) & mask
                    else:
                        folded = (lv ^ rv_s) & mask
                elif isinstance(lv, _CondState) and isinstance(rv, int):
                    rv_s = rv << shift
                    if mn == "ADD":
                        folded = _apply_unary_to_val(lv, lambda v, r=rv_s, m=mask: (v + r) & m)
                    elif mn == "SUB":
                        folded = _apply_unary_to_val(lv, lambda v, r=rv_s, m=mask: (v - r) & m)
                    else:
                        folded = _apply_unary_to_val(lv, lambda v, r=rv_s, m=mask: (v ^ r) & m)
                state.kill(dst, mark_killed=(folded is None))
                if folded is not None:
                    state.reg_vals[dst] = folded
                    state.killed_regs.discard(dst)
            continue

        # Indirect branch: ARM64 BR / BRAA / BRAB / BRAAZ / BRABZ or ARM32 BX <reg != lr>
        is_ibr = mn in ("BR", "BRAA", "BRAB", "BRAAZ", "BRABZ") or (
            mn == "BX" and ops and ops[0].strip().lower() != "lr"
        )
        if is_ibr and ops:
            if collect_branches:
                br_reg_tok = ops[0].strip().lower()
                br_reg = _canon_reg(ops[0], arch=arch)
                tload = state.reg_table_load.get(br_reg) if br_reg is not None else None
                if tload is not None:
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=br_reg_tok,
                            tload=tload,
                        )
                    )
                elif br_reg is not None and br_reg in state.reg_addr:
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=br_reg_tok,
                            tload=None,
                            direct_target=state.reg_addr[br_reg],
                        )
                    )
                elif br_reg is not None and isinstance(state.reg_vals.get(br_reg), int):
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=br_reg_tok,
                            tload=None,
                            direct_target=int(state.reg_vals[br_reg]),  # type: ignore[arg-type]
                        )
                    )
                else:
                    reason = (
                        "killed_by_call_or_overwrite"
                        if (br_reg is not None and br_reg in state.killed_regs)
                        else "unknown_target_register"
                    )
                    events.append(
                        _ObservedBranchEvent(
                            br_addr=insn.address,
                            block_addr=block.address,
                            target_reg=br_reg_tok,
                            tload=None,
                            unresolved_reason=reason,
                        )
                    )
            continue

        # Calls clobber full ABI caller-saved registers AND stack-spilled slot_vals
        if mn in _CALL_MNEMONICS:
            for rk in caller_saved:
                state.kill(rk, mark_killed=True)
            state.slot_vals.clear()
            continue

        # Any other instruction writing a register strictly kills it
        if (
            ops
            and mn not in _UNCOND_BRANCH_MNEMONICS
            and mn not in _RET_MNEMONICS
            and mn not in _STORE_MNEMONICS
            and mn not in _CMP_MNEMONICS
            and mn not in _FLAG_SETTING_MNEMONICS
            and _extract_cond_branch(mn) is None
            and mn not in ("CBZ", "CBNZ", "TBZ", "TBNZ")
        ):
            dst = _canon_reg(ops[0], arch=arch)
            if dst is not None:
                state.kill(dst, mark_killed=True)

    return events


def _collect_backward_paths(
    target_addr: int,
    preds: dict[int, list[int]],
    *,
    max_hops: int = 5,
    max_paths: int = 16,
) -> list[list[int]]:
    """Enumerate bounded simple predecessor paths ending at ``target_addr`` (<= max_hops, <= max_paths)."""
    paths: list[list[int]] = []

    def _dfs(rev_path: list[int]) -> None:
        if len(paths) >= max_paths:
            return
        cur = rev_path[-1]
        if len(rev_path) - 1 >= max_hops:
            paths.append(list(reversed(rev_path)))
            return
        next_preds = [p for p in preds.get(cur, ()) if p not in rev_path]
        if not next_preds:
            paths.append(list(reversed(rev_path)))
            return
        for p in next_preds:
            if len(paths) >= max_paths:
                break
            rev_path.append(p)
            _dfs(rev_path)
            rev_path.pop()

    _dfs([target_addr])
    return paths or [[target_addr]]


def _try_decode_chained_fixup_target(
    raw_u64: int,
    valid_ranges: Sequence[tuple[int, int]],
    image_base: int | None = None,
    *,
    is_valid_target: Callable[[int], bool] | None = None,
) -> int | None:
    """Decode an iOS/macOS ``LC_DYLD_CHAINED_FIXUPS`` 64-bit rebase pointer.

    Only triggers when ``raw_u64`` has high metadata bits set (``raw_u64 >> 36 != 0``),
    is a rebase rather than a bind (bit 63 == 0), and is not already a valid target.
    Tries standard Apple chained-fixup rebase formats in order and returns the first
    candidate that falls strictly within a valid executable/function target range.
    """
    u64 = raw_u64 & _MASK64
    if (u64 >> 36) == 0 or (u64 >> 63) != 0:
        return None

    def _default_valid(cand: int) -> bool:
        if cand == 0 or (cand & 0x3) != 0:
            return False
        return any(lo <= cand < hi for lo, hi in valid_ranges)

    check = is_valid_target if is_valid_target is not None else _default_valid
    if check(u64):
        return None

    bases: list[int] = []
    if image_base is not None and image_base > 0:
        bases.append(int(image_base))
    for lo, _hi in valid_ranges:
        aligned_4g = int(lo) & ~((1 << 32) - 1)
        if aligned_4g > 0 and aligned_4g not in bases:
            bases.append(aligned_4g)

    # (a) DYLD_CHAINED_PTR_64: low 36 bits hold the unslid VM target address
    low36 = u64 & ((1 << 36) - 1)
    if check(low36):
        return low36

    # (b) DYLD_CHAINED_PTR_64_OFFSET: low 36 bits hold offset from image_base
    for base in bases:
        cand = (base + low36) & _MASK64
        if check(cand):
            return cand

    # (c) DYLD_CHAINED_PTR_ARM64E_USERLAND / ARM64E rebase formats:
    #     - 34-bit offset from image_base (USERLAND24 / fmt6)
    #     - 32-bit offset from image_base (ARM64E auth rebase with diversity in bits [47:32])
    #     - 43-bit target / offset when bit 62 == 0 (non-authenticated ARM64E rebase)
    low34 = u64 & ((1 << 34) - 1)
    for base in bases:
        cand = (base + low34) & _MASK64
        if check(cand):
            return cand

    low32 = u64 & ((1 << 32) - 1)
    for base in bases:
        cand = (base + low32) & _MASK64
        if check(cand):
            return cand

    if ((u64 >> 62) & 1) == 0:
        low43 = u64 & ((1 << 43) - 1)
        if check(low43):
            return low43
        for base in bases:
            cand = (base + low43) & _MASK64
            if check(cand):
                return cand

    return None


def _analyze_indirect_branches(
    blocks: Sequence[BasicBlockNode],
    block_map: dict[int, BasicBlockNode],
    ordered_addrs: Sequence[int],
    preds: dict[int, list[int]],
    entry_addr: int,
    memory_reader: Callable[[int, int], bytes | None] | None,
    valid_target_ranges: Sequence[tuple[int, int]] | None,
    max_table_entries: int = 64,
    *,
    arch: str = "arm64",
    max_hops: int = 5,
    max_paths: int = 16,
    image_base: int | None = None,
) -> tuple[list[IndirectBranchSite], dict[int, list[Edge]]]:
    """Detect and resolve ARM64/ARM32/Thumb indirect-branch jump tables via bounded cross-block slicing."""
    candidate_blocks = [block_map[a] for a in ordered_addrs if _block_has_indirect_branch(block_map[a])]
    if not candidate_blocks:
        return [], {}

    # Compute valid target ranges (function body + optional executable ranges)
    func_min = min(b.address for b in blocks)
    func_max = max(b.end_address for b in blocks)
    ranges: list[tuple[int, int]] = [(func_min, func_max)]
    if valid_target_ranges:
        for lo, hi in valid_target_ranges:
            if hi > lo:
                ranges.append((int(lo), int(hi)))

    is_arm32 = arch == "arm32"

    def _is_valid_target(target: int) -> bool:
        if target == 0:
            return False
        if is_arm32:
            # ARM32/Thumb allows bit0 == 1 (interworking) and 2-byte aligned Thumb targets
            aligned = target & ~1
            if target in block_map or aligned in block_map:
                return True
            return any(lo <= aligned < hi for lo, hi in ranges)
        # ARM64 requires 4-byte instruction alignment
        if (target & 0x3) != 0:
            return False
        if target in block_map:
            return True
        return any(lo <= target < hi for lo, hi in ranges)

    # Precompute entry block exit state ONLY for callee-saved hoisted bases
    callee_saved = _callee_saved_for_arch(arch)
    entry_addr_base: dict[str, int] = {}
    entry_consts: dict[str, int] = {}
    if entry_addr in block_map:
        raw_ab, raw_co = _compute_block_exit_state(block_map[entry_addr], arch=arch)
        entry_addr_base = {k: v for k, v in raw_ab.items() if k in callee_saved}
        entry_consts = {k: v for k, v in raw_co.items() if k in callee_saved}

    sites: list[IndirectBranchSite] = []
    ibr_edges_by_block: dict[int, list[Edge]] = defaultdict(list)

    for blk in candidate_blocks:
        paths = _collect_backward_paths(
            blk.address,
            preds,
            max_hops=max_hops,
            max_paths=max_paths,
        )

        # Aggregate observations per br_addr across all bounded paths
        events_by_br: dict[int, list[_ObservedBranchEvent]] = defaultdict(list)
        br_order: list[int] = []

        for path in paths:
            state = _SymBlockState.empty()
            # Seed callee-saved hoisted bases if path doesn't start at entry_addr
            if path[0] != entry_addr and blk.address != entry_addr:
                state.reg_addr.update(entry_addr_base)
                state.reg_vals.update(entry_consts)
            for p_addr in path[:-1]:
                if p_addr in block_map:
                    _step_block_sym_state(block_map[p_addr], state, arch=arch, collect_branches=False)
            obs = _step_block_sym_state(blk, state, arch=arch, collect_branches=True)
            for ev in obs:
                if ev.br_addr not in events_by_br:
                    br_order.append(ev.br_addr)
                events_by_br[ev.br_addr].append(ev)

        for br_addr in br_order:
            obs_list = events_by_br[br_addr]
            first_ev = obs_list[0]
            all_pairs: list[tuple[int, int, str | None]] = []
            seen_pair_keys: set[tuple[int, int, str | None]] = set()
            chosen_tload: _TableLoadExpr | None = None
            any_advisory = False
            any_concrete = False
            any_chained_fixup = False
            unresolved_reasons: list[str] = []

            for ev in obs_list:
                if ev.tload is not None:
                    if chosen_tload is None:
                        chosen_tload = ev.tload
                    is_advisory = ev.tload.index_expr is None
                    if memory_reader is None:
                        unresolved_reasons.append("no_memory_reader")
                        continue
                    resolved_pairs, used_chained_fixup = _resolve_table_load_targets(
                        ev.tload,
                        memory_reader,
                        _is_valid_target,
                        max_entries=max_table_entries,
                        valid_ranges=ranges,
                        image_base=image_base,
                    )
                    if resolved_pairs:
                        if used_chained_fixup:
                            any_chained_fixup = True
                        if is_advisory:
                            any_advisory = True
                        else:
                            any_concrete = True
                        for pair in resolved_pairs[:16]:
                            if pair not in seen_pair_keys:
                                seen_pair_keys.add(pair)
                                all_pairs.append(pair)
                    else:
                        unresolved_reasons.append("no_valid_targets_in_table")
                elif ev.direct_target is not None:
                    if _is_valid_target(ev.direct_target):
                        any_concrete = True
                        pair = (ev.direct_target, 0, None)
                        if pair not in seen_pair_keys:
                            seen_pair_keys.add(pair)
                            all_pairs.append(pair)
                    else:
                        unresolved_reasons.append("invalid_direct_target")
                elif ev.unresolved_reason is not None:
                    unresolved_reasons.append(ev.unresolved_reason)

            resolved_targets = tuple(dict.fromkeys(t for t, _, _ in all_pairs))
            resolved_offsets = tuple(dict.fromkeys(o for _, o, _ in all_pairs))
            site_advisory = bool(any_advisory and not any_concrete)
            site_unresolved_reason: str | None = None
            if not resolved_targets:
                site_unresolved_reason = (
                    unresolved_reasons[0] if unresolved_reasons else "unknown_target_register"
                )

            sites.append(
                IndirectBranchSite(
                    br_addr=br_addr,
                    block_addr=blk.address,
                    target_reg=first_ev.target_reg,
                    table_base=chosen_tload.table_base if chosen_tload is not None else None,
                    magic=chosen_tload.magic if chosen_tload is not None else None,
                    op=chosen_tload.op if chosen_tload is not None else ("direct" if resolved_targets else None),
                    resolved_targets=resolved_targets,
                    offsets=resolved_offsets,
                    advisory=site_advisory,
                    unresolved_reason=site_unresolved_reason,
                    chained_fixup_decoded=any_chained_fixup,
                )
            )
            if all_pairs:
                _append_ibr_edges(
                    blk.address,
                    all_pairs,
                    ibr_edges_by_block,
                    advisory=site_advisory,
                )
            else:
                ibr_edges_by_block[blk.address].append(
                    Edge(
                        src=blk.address,
                        dst=None,
                        status="unknown",
                        condition=None,
                        reason=site_unresolved_reason,
                        origin="static_indirect_table",
                        evidence="unresolved",
                    )
                )

    return sites, dict(ibr_edges_by_block)


def _resolve_table_load_targets(
    tload: _TableLoadExpr,
    memory_reader: Callable[[int, int], bytes | None] | None,
    is_valid_target: Callable[[int], bool],
    *,
    max_entries: int = 64,
    valid_ranges: Sequence[tuple[int, int]] = (),
    image_base: int | None = None,
) -> tuple[list[tuple[int, int, str | None]], bool]:
    """Read jump table entries from memory and return ``([(target, offset, condition), ...], chained_fixup_decoded)``."""
    if memory_reader is None:
        return [], False

    candidate_offsets: list[tuple[int, str | None]] = []
    explicit_offsets = True

    if isinstance(tload.index_expr, int):
        candidate_offsets.append((tload.index_expr << tload.index_shift, None))
    elif isinstance(tload.index_expr, _CondState):
        if tload.index_expr.true_val is not None:
            candidate_offsets.append(
                (tload.index_expr.true_val << tload.index_shift, tload.index_expr.condition)
            )
        if tload.index_expr.false_val is not None:
            candidate_offsets.append(
                (
                    tload.index_expr.false_val << tload.index_shift,
                    _negate_cond(tload.index_expr.condition),
                )
            )
    else:
        explicit_offsets = False
        stride = (1 << tload.index_shift) if tload.index_shift > 0 else tload.entry_size
        limit = max(1, min(int(max_entries), 64))
        for i in range(limit):
            candidate_offsets.append((i * stride, None))

    results: list[tuple[int, int, str | None]] = []
    used_chained_fixup = False
    invalid_streak = 0
    for off, cond in candidate_offsets[: max(1, min(int(max_entries), 64))]:
        entry_addr = (tload.table_base + off) & _MASK64
        raw = memory_reader(entry_addr, tload.entry_size)
        if raw is None or len(raw) != tload.entry_size:
            if not explicit_offsets and results:
                break
            continue
        entry_val = int.from_bytes(raw, "little", signed=tload.signed)
        if tload.op in ("tbb", "tbh") and entry_val == 0:
            if not explicit_offsets:
                invalid_streak += 1
                if results and invalid_streak >= 2:
                    break
                if not results and invalid_streak >= 4:
                    break
            continue
        target = _apply_table_arithmetic(entry_val, tload.magic, tload.op)
        valid = is_valid_target(target)
        if not valid and tload.entry_size == 8:
            raw_u64 = int.from_bytes(raw, "little", signed=False)
            decoded = _try_decode_chained_fixup_target(
                raw_u64,
                valid_ranges,
                image_base,
                is_valid_target=is_valid_target,
            )
            if decoded is not None:
                if tload.op == "direct" or tload.magic is None:
                    target = decoded
                    valid = True
                    used_chained_fixup = True
                elif tload.op in ("add", "sub", "base_add"):
                    shifted = _apply_table_arithmetic(decoded, tload.magic, tload.op)
                    if is_valid_target(shifted):
                        target = shifted
                        valid = True
                        used_chained_fixup = True
        if valid:
            results.append((target, off, cond))
            invalid_streak = 0
        else:
            if not explicit_offsets:
                invalid_streak += 1
                if results and invalid_streak >= 2:
                    break
                if not results and invalid_streak >= 4:
                    break

    return results, used_chained_fixup


def _append_ibr_edges(
    block_addr: int,
    resolved_pairs: Sequence[tuple[int, int, str | None]],
    ibr_edges_by_block: dict[int, list[Edge]],
    *,
    advisory: bool = False,
) -> None:
    if not resolved_pairs:
        return
    evidence = "inferred" if advisory else "proved_complete"
    if len(resolved_pairs) == 1:
        target, _off, cond = resolved_pairs[0]
        ibr_edges_by_block[block_addr].append(
            Edge(
                src=block_addr,
                dst=target,
                status="conditional" if cond is not None else "resolved",
                condition=cond,
                reason="indirect_jump_table",
                origin="static_indirect_table",
                evidence=evidence,
            )
        )
        return
    seen: set[tuple[int, str | None]] = set()
    for target, off, cond in resolved_pairs:
        lbl = cond if cond is not None else f"off=0x{off:x}"
        key = (target, lbl)
        if key in seen:
            continue
        seen.add(key)
        ibr_edges_by_block[block_addr].append(
            Edge(
                src=block_addr,
                dst=target,
                status="conditional",
                condition=lbl,
                reason="indirect_jump_table",
                origin="static_indirect_table",
                evidence=evidence,
            )
        )


# ---------------------------------------------------------------------------
# Mermaid Renderer
# ---------------------------------------------------------------------------


def _render_mermaid(
    real_blocks: Sequence[RealBlock],
    edges: Sequence[Edge],
) -> str:
    lines: list[str] = ["flowchart TD"]
    real_addrs = {b.address for b in real_blocks}
    emitted_extra: set[int] = set()

    for blk in real_blocks:
        node_id = f"B_{blk.address:x}"
        summary_parts: list[str] = [f"0x{blk.address:x}"]
        for insn in blk.instructions[:2]:
            txt = insn.display_text().replace('"', "'")
            if len(txt) > 36:
                txt = txt[:33] + "..."
            summary_parts.append(txt)
        if len(blk.instructions) > 2:
            summary_parts.append(f"+{len(blk.instructions) - 2} insns")
        label = "\\n".join(summary_parts)
        lines.append(f'  {node_id}["{label}"]')

    unk_counter = 0
    for edge in edges:
        src_id = f"B_{edge.src:x}"
        if edge.dst is None or edge.status == "unknown":
            unk_counter += 1
            unk_id = f"UNK_{edge.src:x}_{unk_counter}"
            lines.append(f'  {unk_id}["? unknown"]')
            lbl = f"{edge.condition}: unknown" if edge.condition else "unknown"
            lines.append(f"  {src_id} -.->|{lbl}| {unk_id}")
        elif edge.status == "bcf_pruned":
            dst_id = f"B_{edge.dst:x}"
            if edge.dst not in real_addrs and edge.dst not in emitted_extra:
                emitted_extra.add(edge.dst)
                lines.append(f'  {dst_id}["0x{edge.dst:x} (pruned)"]')
            lbl = f"bcf_pruned ({edge.condition})" if edge.condition else "bcf_pruned"
            lines.append(f"  {src_id} -.->|{lbl}| {dst_id}")
        elif edge.status == "conditional":
            dst_id = f"B_{edge.dst:x}"
            if edge.dst not in real_addrs and edge.dst not in emitted_extra:
                emitted_extra.add(edge.dst)
                lines.append(f'  {dst_id}["0x{edge.dst:x}"]')
            lbl = edge.condition or "cond"
            lines.append(f"  {src_id} -->|{lbl}| {dst_id}")
        else:
            dst_id = f"B_{edge.dst:x}"
            if edge.dst not in real_addrs and edge.dst not in emitted_extra:
                emitted_extra.add(edge.dst)
                lines.append(f'  {dst_id}["0x{edge.dst:x}"]')
            lines.append(f"  {src_id} --> {dst_id}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public API 1: Read-Only OLLVM CFF/BCF Skeleton Stripper
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _DispatcherCtx:
    """Internal per-dispatcher state during multi-dispatcher CFF recovery."""

    address: int
    scc_set: set[int]
    pre_dispatchers: set[int]
    dispatcher_blocks: set[int]
    state_reg: str | None
    state_slot: str | None  # canonical slot key e.g. "stack:sp+0x18"
    state_slot_display: str | None  # bracket form e.g. "[sp, #0x18]"
    state_var_display: str | None  # top-level backward-compat display
    state_var_canonical: str | None  # DispatcherInfo.state_var
    state_bit_width: int  # 32 or 64
    state_storage: str  # "reg32" | "reg64" | "stack_slot"
    raw_state_targets: dict[int, int]
    state_map: dict[int, int]
    recovered_edges: int = 0

    @property
    def skeleton_addrs(self) -> set[int]:
        return self.dispatcher_blocks | self.pre_dispatchers

    @property
    def state_mask(self) -> int:
        return _MASK64 if self.state_bit_width == 64 else _MASK32


def _discover_dispatcher_in_scc(
    comp: Sequence[int],
    *,
    adj: dict[int, list[int]],
    preds: dict[int, list[int]],
    block_map: dict[int, BasicBlockNode],
    entry_addr: int,
    already_claimed_skeleton: set[int],
    require_min_cases: int = 1,
) -> _DispatcherCtx | None:
    """Attempt to discover a CFF dispatcher + switch-chain inside ``comp``."""
    comp_set = set(comp) - already_claimed_skeleton
    if not comp_set:
        return None
    if len(comp_set) == 1:
        only = next(iter(comp_set))
        if only not in adj.get(only, ()):
            return None

    # Choose SCC-local entry for back-edge DFS
    if entry_addr in comp_set:
        scc_entry = entry_addr
    else:
        ext_entries = [
            a
            for a in sorted(comp_set)
            if any(p not in comp_set for p in preds.get(a, ()))
        ]
        scc_entry = ext_entries[0] if ext_entries else min(comp_set)

    back_edges = _dfs_back_edges(scc_entry, adj, comp_set)
    back_in: Counter[int] = Counter(v for _, v in back_edges)
    scc_in: Counter[int] = Counter(
        v for u in comp_set for v in adj.get(u, ()) if v in comp_set
    )

    def _disp_score(addr: int) -> tuple[int, int, int]:
        return (back_in[addr], scc_in[addr], -addr)

    top_candidate = max(comp_set, key=_disp_score)
    pre_dispatchers: set[int] = set()
    dispatcher_blocks: set[int] = set()

    # Distinguish Pre-Dispatcher -> Dispatcher topology
    cand_succs = adj.get(top_candidate, [])
    if (
        len(cand_succs) == 1
        and cand_succs[0] in comp_set
        and cand_succs[0] != top_candidate
        and not _has_business_logic_without_state(block_map[top_candidate])
        and _is_pre_dispatcher_glue(block_map[top_candidate], cand_succs[0], adj)
    ):
        pre_dispatchers.add(top_candidate)
        dispatcher = cand_succs[0]
    else:
        dispatcher = top_candidate

    # Identify any additional pre-dispatchers feeding the dispatcher
    for p in preds.get(dispatcher, ()):
        if p != dispatcher and p in comp_set:
            if _is_pre_dispatcher_glue(block_map[p], dispatcher, adj):
                pre_dispatchers.add(p)

    # Walk switch-chain starting at dispatcher
    queue: list[int] = [dispatcher]
    visited_sw: set[int] = set()
    reg_votes: Counter[str] = Counter()
    slot_votes: Counter[str] = Counter()
    slot_displays: dict[str, str] = {}
    bit_width_votes: Counter[int] = Counter()
    switch_matches_by_block: dict[int, list[tuple[str | None, str | None, int, int | None, int]]] = {}

    # Check if pre-dispatchers reload a stack slot
    for pre in pre_dispatchers:
        _, pre_slot, pre_slot_disps = _analyze_switch_block(block_map[pre], adj)
        slot_displays.update(pre_slot_disps)
        if pre_slot is not None:
            slot_votes[pre_slot] += 2

    while queue:
        cur = queue.pop(0)
        if cur in visited_sw or cur not in block_map or cur in already_claimed_skeleton:
            continue
        blk = block_map[cur]
        if cur != dispatcher and not _is_switch_chain_block(
            blk,
            None,
            None,
            candidate_regs=set(reg_votes.keys()),
            candidate_slots=set(slot_votes.keys()),
        ):
            continue
        visited_sw.add(cur)
        matches, reloaded_slot, blk_slot_disps = _analyze_switch_block(blk, adj)
        slot_displays.update(blk_slot_disps)
        if reloaded_slot is not None:
            slot_votes[reloaded_slot] += 2
        if matches:
            dispatcher_blocks.add(cur)
            switch_matches_by_block[cur] = matches
            for s_reg, s_slot, _, _, bw in matches:
                if s_reg is not None:
                    reg_votes[s_reg] += 1
                if s_slot is not None:
                    slot_votes[s_slot] += 1
                bit_width_votes[bw] += 1
            # Continue exploring switch-chain children
            for nxt in adj.get(cur, ()):
                if nxt not in visited_sw and nxt not in pre_dispatchers and nxt not in already_claimed_skeleton:
                    queue.append(nxt)
        elif cur == dispatcher:
            dispatcher_blocks.add(cur)

    state_reg: str | None = reg_votes.most_common(1)[0][0] if reg_votes else None
    state_slot: str | None = slot_votes.most_common(1)[0][0] if slot_votes else None

    if state_reg is None and state_slot is None:
        return None

    state_bit_width = 64 if bit_width_votes.get(64, 0) > bit_width_votes.get(32, 0) else 32
    state_mask = _MASK64 if state_bit_width == 64 else _MASK32

    raw_state_targets: dict[int, int] = {}
    for matches in switch_matches_by_block.values():
        for s_reg, s_slot, const_v, eq_target, _bw in matches:
            if eq_target is None:
                continue
            if state_slot is not None:
                # Accept matches from the state slot (even if reloaded into a different scratch reg)
                if s_slot is not None and s_slot != state_slot:
                    continue
                if s_slot is None and state_reg is not None and s_reg != state_reg:
                    continue
            elif state_reg is not None and s_reg != state_reg:
                continue
            raw_state_targets[const_v & state_mask] = eq_target

    if len(raw_state_targets) < require_min_cases:
        return None

    slot_disp = slot_displays.get(state_slot) if state_slot is not None else None
    if state_slot is not None:
        state_storage = "stack_slot"
        state_var_display = slot_disp or state_slot
        state_var_canonical = state_slot
    else:
        assert state_reg is not None
        reg_disp = _display_reg_name(
            state_reg,
            [block_map[a] for a in sorted(dispatcher_blocks)],
        )
        state_storage = "reg64" if state_bit_width == 64 else "reg32"
        state_var_display = reg_disp
        state_var_canonical = reg_disp

    return _DispatcherCtx(
        address=dispatcher,
        scc_set=comp_set,
        pre_dispatchers=pre_dispatchers,
        dispatcher_blocks=dispatcher_blocks,
        state_reg=state_reg,
        state_slot=state_slot,
        state_slot_display=slot_disp,
        state_var_display=state_var_display,
        state_var_canonical=state_var_canonical,
        state_bit_width=state_bit_width,
        state_storage=state_storage,
        raw_state_targets=raw_state_targets,
        state_map={},
    )


def strip_ollvm_cfg(
    blocks: Sequence[BasicBlockNode],
    *,
    zero_write_bss_guards: set[int] | Iterable[int] | None = None,
    memory: Any = None,
    valid_target_ranges: Sequence[tuple[int, int]] | None = None,
    max_table_entries: int = 64,
    image_base: int | None = None,
    max_dispatchers: int = 8,
) -> StrippedCfgResult:
    """Strip OLLVM CFF/BCF skeleton blocks and reconstruct the real CFG (read-only).

    Parameters
    ----------
    blocks:
        Structured basic blocks for a single function.
    zero_write_bss_guards:
        Optional set of zero-write ``.bss`` global addresses (e.g. from
        :func:`~ghidra_mcp.ollvm_radar.find_zero_write_bss_guards`) used to
        fold Bogus Control Flow (BCF) dead branches.
    memory:
        Optional read-only memory accessor (callable ``(addr, size) -> bytes | None``,
        ``MemoryMirror``, Ghidra ``Memory``, or ``dict[int, bytes]``) used to resolve
        ARM64/ARM32 indirect-branch encrypted jump tables.
    valid_target_ranges:
        Optional sequence of ``(start_addr, end_addr_exclusive)`` executable ranges
        used to validate decoded indirect-branch jump table targets.
    max_table_entries:
        Upper bound on table entries read per indirect-branch site (capped at 64).
    max_dispatchers:
        Upper bound on distinct CFF dispatcher SCCs recovered per function (default 8).
    """
    guards: set[int] = set(zero_write_bss_guards) if zero_write_bss_guards is not None else set()

    if not blocks:
        return StrippedCfgResult(
            dispatcher=None,
            pre_dispatchers=(),
            dispatcher_blocks=(),
            state_var=None,
            state_map={},
            real_blocks=(),
            recovered_edges=(),
            original_block_count=0,
            original_instruction_count=0,
            retained_instruction_count=0,
            compression_ratio=1.0,
            mermaid="flowchart TD",
            indirect_branches=(),
            obfuscation_pattern="none",
            dispatchers_found=0,
            dispatchers=(),
        )

    block_map: dict[int, BasicBlockNode] = {b.address: b for b in blocks}
    ordered_addrs = sorted(block_map.keys())
    arch = _detect_arch(blocks)
    listing_adj: dict[int, list[int]] = {
        b.address: [s for s in b.successors if s in block_map] for b in blocks
    }
    adj: dict[int, list[int]] = {a: list(succs) for a, succs in listing_adj.items()}
    preds: dict[int, list[int]] = defaultdict(list)
    for src, succs in adj.items():
        for dst in succs:
            preds[dst].append(src)

    # Entry block: lowest-address block with in-degree 0, fallback to lowest address
    zero_in = [a for a in ordered_addrs if not preds.get(a)]
    entry_addr = zero_in[0] if zero_in else ordered_addrs[0]

    # ------------------------------------------------------------------
    # Step (0): Indirect-Branch Recovery BEFORE Dispatcher Ranking
    # ------------------------------------------------------------------
    memory_reader = _make_memory_reader(memory)
    indirect_sites, ibr_edges_by_block = _analyze_indirect_branches(
        blocks,
        block_map,
        ordered_addrs,
        preds,
        entry_addr,
        memory_reader,
        valid_target_ranges,
        max_table_entries=max_table_entries,
        arch=arch,
        image_base=image_base,
    )

    # Augment CFG adjacency with non-advisory resolved indirect targets before SCC/dispatcher ranking
    for site in indirect_sites:
        if site.advisory or not site.resolved_targets:
            continue
        src_succs = adj.setdefault(site.block_addr, [])
        for raw_t in site.resolved_targets:
            dst_blk = raw_t if raw_t in block_map else ((raw_t & ~1) if (arch == "arm32" and (raw_t & ~1) in block_map) else None)
            if dst_blk is not None and dst_blk not in src_succs:
                src_succs.append(dst_blk)
                preds[dst_blk].append(site.block_addr)

    # ------------------------------------------------------------------
    # Step (a) & (b): Multi-Dispatcher & Nested SCC Discovery
    # ------------------------------------------------------------------
    def _scc_rank(comp: list[int]) -> tuple[int, int, int]:
        cset = set(comp)
        internal_edges = sum(1 for u in comp for v in adj.get(u, ()) if v in cset)
        return (len(comp), internal_edges, -min(comp))

    sccs = _tarjan_sccs(ordered_addrs, adj)
    worklist: list[list[int]] = sorted(
        [
            comp
            for comp in sccs
            if len(comp) >= 2 or (len(comp) == 1 and comp[0] in adj.get(comp[0], ()))
        ],
        key=_scc_rank,
        reverse=True,
    )

    cap_dispatchers = max(1, int(max_dispatchers))
    claimed_skeleton: set[int] = set()
    dispatcher_ctxs: list[_DispatcherCtx] = []

    while worklist and len(dispatcher_ctxs) < cap_dispatchers:
        comp = worklist.pop(0)
        ctx = _discover_dispatcher_in_scc(
            comp,
            adj=adj,
            preds=preds,
            block_map=block_map,
            entry_addr=entry_addr,
            already_claimed_skeleton=claimed_skeleton,
            require_min_cases=1 if not dispatcher_ctxs else 2,
        )
        if ctx is None:
            continue
        dispatcher_ctxs.append(ctx)
        claimed_skeleton.update(ctx.skeleton_addrs)

        # Look for nested state machines inside the remainder of this SCC
        rem_nodes = sorted(set(comp) - claimed_skeleton)
        if len(rem_nodes) >= 2 and len(dispatcher_ctxs) < cap_dispatchers:
            rem_set = set(rem_nodes)
            sub_adj = {
                u: [v for v in adj.get(u, ()) if v in rem_set]
                for u in rem_nodes
            }
            sub_sccs = [
                sc
                for sc in _tarjan_sccs(rem_nodes, sub_adj)
                if len(sc) >= 2
            ]
            if sub_sccs:
                worklist.extend(sub_sccs)
                worklist.sort(key=_scc_rank, reverse=True)

    primary_ctx = dispatcher_ctxs[0] if dispatcher_ctxs else None
    dispatcher: int | None = primary_ctx.address if primary_ctx is not None else None
    pre_dispatchers: set[int] = set().union(*(d.pre_dispatchers for d in dispatcher_ctxs)) if dispatcher_ctxs else set()
    dispatcher_blocks: set[int] = set().union(*(d.dispatcher_blocks for d in dispatcher_ctxs)) if dispatcher_ctxs else set()
    state_var_display: str | None = primary_ctx.state_var_display if primary_ctx is not None else None
    skeleton_addrs = dispatcher_blocks | pre_dispatchers

    skeleton_to_disp: dict[int, _DispatcherCtx] = {}
    for d in dispatcher_ctxs:
        for a in d.skeleton_addrs:
            skeleton_to_disp[a] = d

    def _dispatcher_for_block(addr: int) -> _DispatcherCtx | None:
        if not dispatcher_ctxs:
            return None
        succs = listing_adj.get(addr, ())
        target_disps = [skeleton_to_disp[s] for s in succs if s in skeleton_to_disp]
        if target_disps:
            return target_disps[0]
        # Otherwise prefer the smallest enclosing SCC's dispatcher
        enclosing = [d for d in dispatcher_ctxs if addr in d.scc_set]
        if enclosing:
            return min(enclosing, key=lambda d: len(d.scc_set))
        return primary_ctx

    # ------------------------------------------------------------------
    # Step (c) & (d) & (e): Local Evaluation, Real Block Extraction, Edge Recovery
    # ------------------------------------------------------------------
    eval_by_addr: dict[int, _BlockEvalResult] = {}
    disp_by_addr: dict[int, _DispatcherCtx | None] = {}
    for addr in ordered_addrs:
        if addr in skeleton_addrs:
            continue
        blk_disp = _dispatcher_for_block(addr)
        disp_by_addr[addr] = blk_disp
        eval_by_addr[addr] = _eval_block_local(
            block_map[addr],
            blk_disp.state_reg if blk_disp is not None else None,
            blk_disp.state_slot if blk_disp is not None else None,
            guards,
            listing_adj,
            arch=arch,
        )

    # Identify pure state-assignment glue blocks (non-entry split-edge blocks)
    glue_state_map: dict[int, tuple[_DispatcherCtx, int]] = {}
    for addr in ordered_addrs:
        if addr in skeleton_addrs or addr == entry_addr:
            continue
        succs = adj.get(addr, [])
        if len(succs) != 1 or succs[0] not in skeleton_to_disp:
            continue
        target_disp = skeleton_to_disp[succs[0]]
        ev = eval_by_addr[addr]
        if _is_pure_state_glue_block(block_map[addr], ev, target_disp.skeleton_addrs, adj):
            assert isinstance(ev.state_value, int)
            glue_state_map[addr] = (target_disp, ev.state_value & target_disp.state_mask)

    excluded_addrs = skeleton_addrs | set(glue_state_map.keys())

    # Resolve per-dispatcher state_map targets through trampoline glue blocks
    for d in dispatcher_ctxs:
        for const_v, raw_dst in d.raw_state_targets.items():
            cur_dst = raw_dst
            seen_tramp: set[int] = set()
            while cur_dst in glue_state_map and cur_dst not in seen_tramp:
                seen_tramp.add(cur_dst)
                g_disp, next_state = glue_state_map[cur_dst]
                if g_disp is d and next_state in d.raw_state_targets:
                    cur_dst = d.raw_state_targets[next_state]
                else:
                    break
            if cur_dst not in skeleton_addrs:
                d.state_map[const_v] = cur_dst

    # Merged state_map (primary dispatcher wins on any key collision)
    state_map: dict[int, int] = {}
    for d in reversed(dispatcher_ctxs):
        state_map.update(d.state_map)

    # Identify blocks that are ONLY reachable via BCF-pruned dead branches
    bcf_dead_targets: set[int] = set()
    bcf_live_targets: set[int] = set()
    for addr, ev in eval_by_addr.items():
        if ev.bcf_dead_dst is not None:
            bcf_dead_targets.add(ev.bcf_dead_dst)
        if ev.bcf_live_dst is not None:
            bcf_live_targets.add(ev.bcf_live_dst)

    # Extract Real Blocks (with state_assignments stripped out)
    real_blocks: list[RealBlock] = []
    for addr in ordered_addrs:
        if addr in excluded_addrs:
            continue
        blk = block_map[addr]
        ev = eval_by_addr[addr]
        kept, stripped = _strip_state_instructions(blk, ev, skeleton_addrs, adj)
        real_blocks.append(
            RealBlock(
                address=blk.address,
                end_address=blk.end_address,
                instructions=kept,
                stripped_instructions=stripped,
                original_instruction_count=len(blk.instructions),
            )
        )

    # Helper to resolve a target state constant to a Real Block via a specific dispatcher
    def _emit_state_edge(
        src: int,
        disp: _DispatcherCtx,
        state_val: int | None,
        *,
        is_conditional: bool,
        condition: str | None = None,
        force_bcf_pruned: bool = False,
    ) -> Edge:
        mask = disp.state_mask
        if state_val is not None and (state_val & mask) in disp.state_map:
            dst = disp.state_map[state_val & mask]
            disp.recovered_edges += 1
            if force_bcf_pruned:
                return Edge(
                    src=src,
                    dst=dst,
                    status="bcf_pruned",
                    condition=condition,
                    state_value=state_val & mask,
                    reason="zero_write_bss_guard",
                    origin="static_cff",
                    evidence="proved_complete",
                )
            return Edge(
                src=src,
                dst=dst,
                status="conditional" if is_conditional else "resolved",
                condition=condition,
                state_value=state_val & mask,
                origin="static_cff",
                evidence="proved_complete",
            )
        return Edge(
            src=src,
            dst=None,
            status="unknown",
            condition=condition,
            state_value=(state_val & mask) if state_val is not None else None,
            reason=(
                "unmapped_state_constant"
                if state_val is not None
                else "unresolved_dynamic_state"
            ),
            origin="static_cff",
            evidence="unresolved",
        )

    # Recover edges for each Real Block
    recovered_edges: list[Edge] = []
    for rb in real_blocks:
        addr = rb.address
        blk = block_map[addr]
        ev = eval_by_addr[addr]
        succs = listing_adj[addr]

        # Case 1: Block has a BCF-folded conditional branch (not via CSEL)
        if ev.bcf_live_dst is not None and ev.bcf_dead_dst is not None:
            # Resolve live destination (through glue block if needed)
            live_dst = ev.bcf_live_dst
            if live_dst in glue_state_map:
                g_disp, g_val = glue_state_map[live_dst]
                if g_val in g_disp.state_map:
                    live_dst = g_disp.state_map[g_val]
                    g_disp.recovered_edges += 1
            recovered_edges.append(
                Edge(
                    src=addr,
                    dst=live_dst,
                    status="resolved",
                    condition=None,
                    reason="bcf_folded",
                    origin="ghidra_listing",
                    evidence="proved_complete",
                )
            )
            dead_dst = ev.bcf_dead_dst
            if dead_dst in glue_state_map:
                g_disp, g_val = glue_state_map[dead_dst]
                if g_val in g_disp.state_map:
                    dead_dst = g_disp.state_map[g_val]
            recovered_edges.append(
                Edge(
                    src=addr,
                    dst=dead_dst,
                    status="bcf_pruned",
                    condition=ev.bcf_dead_cond,
                    reason=f"zero_write_bss_guard:0x{ev.bcf_guard_addr:x}"
                    if ev.bcf_guard_addr is not None
                    else "zero_write_bss_guard",
                    origin="ghidra_listing",
                    evidence="proved_complete",
                )
            )
            continue

        # Case 2: Block routes back to a dispatcher / pre-dispatcher (CFF edge)
        goes_to_skeleton = bool(succs) and all(s in skeleton_addrs for s in succs)
        if goes_to_skeleton and dispatcher_ctxs:
            target_disp = skeleton_to_disp[succs[0]]
            sv = ev.state_value
            if isinstance(sv, _CondState):
                # Check if BCF guard folded this CSEL
                if ev.bcf_cond_result is not None:
                    live_val = sv.true_val if ev.bcf_cond_result else sv.false_val
                    dead_val = sv.false_val if ev.bcf_cond_result else sv.true_val
                    dead_cond = _negate_cond(sv.condition) if ev.bcf_cond_result else sv.condition
                    recovered_edges.append(
                        _emit_state_edge(addr, target_disp, live_val, is_conditional=False)
                    )
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            target_disp,
                            dead_val,
                            is_conditional=True,
                            condition=dead_cond,
                            force_bcf_pruned=True,
                        )
                    )
                else:
                    recovered_edges.append(
                        _emit_state_edge(
                            addr, target_disp, sv.true_val, is_conditional=True, condition=sv.condition
                        )
                    )
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            target_disp,
                            sv.false_val,
                            is_conditional=True,
                            condition=_negate_cond(sv.condition),
                        )
                    )
            elif isinstance(sv, int):
                recovered_edges.append(
                    _emit_state_edge(addr, target_disp, sv, is_conditional=False)
                )
            else:
                # NEVER guess unresolved edges!
                recovered_edges.append(
                    Edge(
                        src=addr,
                        dst=None,
                        status="unknown",
                        condition=None,
                        reason="unresolved_dynamic_state",
                        origin="static_cff",
                        evidence="unresolved",
                    )
                )
            continue

        # Case 3: Block branches to pure state-assignment glue blocks or direct real blocks
        if not succs:
            continue

        if len(succs) == 1:
            dst = succs[0]
            if dst in glue_state_map:
                g_disp, g_val = glue_state_map[dst]
                recovered_edges.append(
                    _emit_state_edge(addr, g_disp, g_val, is_conditional=False)
                )
            elif dst not in skeleton_addrs:
                recovered_edges.append(
                    Edge(
                        src=addr,
                        dst=dst,
                        status="resolved",
                        origin="ghidra_listing",
                        evidence="observed",
                    )
                )
            else:
                recovered_edges.append(
                    Edge(
                        src=addr,
                        dst=None,
                        status="unknown",
                        reason="unresolved_skeleton_target",
                        origin="static_cff",
                        evidence="unresolved",
                    )
                )
        else:
            # Multi-successor direct branch (possibly into glue blocks)
            last_insn = _coerce_instruction(blk.instructions[-1]) if blk.instructions else None
            br_cond = _extract_cond_branch(last_insn.mnemonic) if last_insn else None
            br_target = _parse_branch_target(last_insn, succs) if last_insn else None
            for dst in succs:
                edge_cond: str | None = None
                if br_cond is not None and br_target is not None:
                    edge_cond = br_cond if dst == br_target else _negate_cond(br_cond)
                if dst in glue_state_map:
                    g_disp, g_val = glue_state_map[dst]
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            g_disp,
                            g_val,
                            is_conditional=True,
                            condition=edge_cond,
                        )
                    )
                elif dst not in skeleton_addrs:
                    recovered_edges.append(
                        Edge(
                            src=addr,
                            dst=dst,
                            status="conditional",
                            condition=edge_cond,
                            origin="ghidra_listing",
                            evidence="observed",
                        )
                    )
                else:
                    recovered_edges.append(
                        Edge(
                            src=addr,
                            dst=None,
                            status="unknown",
                            condition=edge_cond,
                            reason="unresolved_skeleton_target",
                            origin="static_cff",
                            evidence="unresolved",
                        )
                    )

    # Merge recovered indirect-branch edges (computed in Step 0; deduplicating against existing edges)
    existing_edge_keys = {(e.src, e.dst) for e in recovered_edges}
    for rb in real_blocks:
        for edge in ibr_edges_by_block.get(rb.address, ()):
            if (edge.src, edge.dst) not in existing_edge_keys:
                existing_edge_keys.add((edge.src, edge.dst))
                recovered_edges.append(edge)

    has_cff = dispatcher is not None
    has_ibr = bool(indirect_sites)
    has_bcf = any(e.status == "bcf_pruned" for e in recovered_edges)
    if has_cff and has_ibr:
        obfuscation_pattern = "hybrid"
    elif has_ibr:
        obfuscation_pattern = "indirect_jump_table"
    elif has_cff:
        obfuscation_pattern = "cff"
    elif has_bcf:
        obfuscation_pattern = "bcf"
    else:
        obfuscation_pattern = "none"

    orig_insn_count = sum(len(b.instructions) for b in blocks)
    kept_insn_count = sum(len(rb.instructions) for rb in real_blocks)
    if orig_insn_count == 0:
        compression_ratio = 1.0
    elif kept_insn_count == 0:
        compression_ratio = float(orig_insn_count)
    else:
        compression_ratio = round(orig_insn_count / kept_insn_count, 4)

    mermaid = _render_mermaid(real_blocks, recovered_edges)

    dispatcher_infos = tuple(
        DispatcherInfo(
            address=d.address,
            state_var=d.state_var_canonical,
            state_storage=d.state_storage,
            case_count=len(d.state_map),
            recovered_edges=d.recovered_edges,
            pre_dispatchers=tuple(sorted(d.pre_dispatchers)),
            dispatcher_blocks=tuple(sorted(d.dispatcher_blocks)),
        )
        for d in dispatcher_ctxs
    )

    return StrippedCfgResult(
        dispatcher=dispatcher,
        pre_dispatchers=tuple(sorted(pre_dispatchers)),
        dispatcher_blocks=tuple(sorted(dispatcher_blocks)),
        state_var=state_var_display,
        state_map=state_map,
        real_blocks=tuple(real_blocks),
        recovered_edges=tuple(recovered_edges),
        original_block_count=len(blocks),
        original_instruction_count=orig_insn_count,
        retained_instruction_count=kept_insn_count,
        compression_ratio=compression_ratio,
        mermaid=mermaid,
        indirect_branches=tuple(indirect_sites),
        obfuscation_pattern=obfuscation_pattern,
        dispatchers_found=len(dispatcher_infos),
        dispatchers=dispatcher_infos,
    )


strip_ollvm_function = strip_ollvm_cfg


# ---------------------------------------------------------------------------
# Public API 2: Fast Linear MBA Truth-Table Simplifier (k <= 3)
# ---------------------------------------------------------------------------


def _to_i64(val: int) -> int:
    v = val & _MASK64
    return v - _MOD64 if v >= _SIGN64 else v


def _validate_and_collect_vars(tree: ast.AST) -> list[str]:
    """Validate AST safety (whitelist only) and collect sorted variable names."""
    var_order: list[str] = []
    seen: set[str] = set()

    def _walk(node: ast.AST) -> None:
        if isinstance(node, ast.Expression):
            _walk(node.body)
        elif isinstance(node, ast.BinOp):
            if not isinstance(
                node.op,
                (ast.Add, ast.Sub, ast.Mult, ast.BitXor, ast.BitAnd, ast.BitOr),
            ):
                raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
            _walk(node.left)
            _walk(node.right)
        elif isinstance(node, ast.UnaryOp):
            if not isinstance(node.op, (ast.Invert, ast.USub, ast.UAdd)):
                raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
            _walk(node.operand)
        elif isinstance(node, ast.Name):
            if node.id not in seen:
                seen.add(node.id)
                var_order.append(node.id)
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, int):
                raise ValueError(f"Only integer constants are supported, got {type(node.value).__name__}")
        else:
            raise ValueError(f"Unsupported AST node: {type(node).__name__}")

    _walk(tree)
    return sorted(var_order)


def _eval_ast_u64(node: ast.AST, env: dict[str, int]) -> int:
    """Evaluate a validated AST node in exact 64-bit modular arithmetic."""
    if isinstance(node, ast.Expression):
        return _eval_ast_u64(node.body, env)
    if isinstance(node, ast.Constant):
        return int(node.value) & _MASK64  # type: ignore[arg-type]
    if isinstance(node, ast.Name):
        return env[node.id] & _MASK64
    if isinstance(node, ast.UnaryOp):
        v = _eval_ast_u64(node.operand, env)
        if isinstance(node.op, ast.Invert):
            return (~v) & _MASK64
        if isinstance(node.op, ast.USub):
            return (-v) & _MASK64
        if isinstance(node.op, ast.UAdd):
            return v & _MASK64
        raise ValueError(f"Unsupported unary op: {type(node.op).__name__}")
    if isinstance(node, ast.BinOp):
        lhs = _eval_ast_u64(node.left, env)
        rhs = _eval_ast_u64(node.right, env)
        if isinstance(node.op, ast.Add):
            return (lhs + rhs) & _MASK64
        if isinstance(node.op, ast.Sub):
            return (lhs - rhs) & _MASK64
        if isinstance(node.op, ast.Mult):
            return (lhs * rhs) & _MASK64
        if isinstance(node.op, ast.BitXor):
            return (lhs ^ rhs) & _MASK64
        if isinstance(node.op, ast.BitAnd):
            return (lhs & rhs) & _MASK64
        if isinstance(node.op, ast.BitOr):
            return (lhs | rhs) & _MASK64
        raise ValueError(f"Unsupported binary op: {type(node.op).__name__}")
    raise ValueError(f"Unsupported AST node: {type(node).__name__}")


def _format_bool_pattern(bits: tuple[int, ...], variables: Sequence[str]) -> str | None:
    """Recognize compact single bitwise expressions for a 0-preserving boolean table."""
    k = len(variables)
    if k == 1:
        x = variables[0]
        if bits == (0, 1):
            return x
        return None
    if k == 2:
        x, y = variables[0], variables[1]
        table_2: dict[tuple[int, ...], str] = {
            (0, 1, 0, 1): x,
            (0, 0, 1, 1): y,
            (0, 0, 0, 1): f"{x} & {y}",
            (0, 1, 1, 1): f"{x} | {y}",
            (0, 1, 1, 0): f"{x} ^ {y}",
            (0, 1, 0, 0): f"{x} & ~{y}",
            (0, 0, 1, 0): f"~{x} & {y}",
        }
        return table_2.get(bits)
    if k == 3:
        x, y, z = variables[0], variables[1], variables[2]
        # Index encoding: idx = (b0) | (b1 << 1) | (b2 << 2)
        patterns_3: dict[tuple[int, ...], str] = {
            tuple((i & 1) for i in range(8)): x,
            tuple(((i >> 1) & 1) for i in range(8)): y,
            tuple(((i >> 2) & 1) for i in range(8)): z,
            tuple(((i & 1) & ((i >> 1) & 1)) for i in range(8)): f"{x} & {y}",
            tuple(((i & 1) | ((i >> 1) & 1)) for i in range(8)): f"{x} | {y}",
            tuple(((i & 1) ^ ((i >> 1) & 1)) for i in range(8)): f"{x} ^ {y}",
            tuple(((i & 1) & ((i >> 2) & 1)) for i in range(8)): f"{x} & {z}",
            tuple(((i & 1) | ((i >> 2) & 1)) for i in range(8)): f"{x} | {z}",
            tuple(((i & 1) ^ ((i >> 2) & 1)) for i in range(8)): f"{x} ^ {z}",
            tuple((((i >> 1) & 1) & ((i >> 2) & 1)) for i in range(8)): f"{y} & {z}",
            tuple((((i >> 1) & 1) | ((i >> 2) & 1)) for i in range(8)): f"{y} | {z}",
            tuple((((i >> 1) & 1) ^ ((i >> 2) & 1)) for i in range(8)): f"{y} ^ {z}",
            tuple(((i & 1) & ((i >> 1) & 1) & ((i >> 2) & 1)) for i in range(8)): f"{x} & {y} & {z}",
            tuple(((i & 1) | ((i >> 1) & 1) | ((i >> 2) & 1)) for i in range(8)): f"{x} | {y} | {z}",
            tuple(((i & 1) ^ ((i >> 1) & 1) ^ ((i >> 2) & 1)) for i in range(8)): f"{x} ^ {y} ^ {z}",
        }
        return patterns_3.get(bits)
    return None


def _format_linear_terms(terms: list[tuple[int, str]], const: int) -> str:
    """Render ``const + sum(coeff * atom)`` as a clean Python/C-style expression."""
    # Sort so positive terms come first when possible
    ordered = sorted(terms, key=lambda t: (0 if t[0] > 0 else 1, t[1]))
    parts: list[str] = []

    for coeff, atom in ordered:
        if coeff == 0:
            continue
        is_compound = any(op in atom for op in (" & ", " | ", " ^ "))
        if not parts:
            if coeff == 1:
                parts.append(atom)
            elif coeff == -1:
                parts.append(f"-({atom})" if is_compound else f"-{atom}")
            else:
                wrapped = f"({atom})" if is_compound else atom
                parts.append(f"{coeff}*{wrapped}")
        else:
            sign = "+" if coeff > 0 else "-"
            mag = abs(coeff)
            if mag == 1:
                wrapped = f"({atom})" if is_compound else atom
                parts.append(f" {sign} {wrapped}")
            else:
                wrapped = f"({atom})" if is_compound else atom
                parts.append(f" {sign} {mag}*{wrapped}")

    if const != 0:
        if not parts:
            return str(const)
        if const > 0:
            parts.append(f" + {const}")
        else:
            parts.append(f" - {-const}")

    return "".join(parts) if parts else "0"


def _synthesize_from_truth_table(
    truth_table: list[int],
    variables: Sequence[str],
) -> str:
    """Re-synthesize a compact expression from the signed ``{0, 1}^k`` truth table."""
    k = len(variables)
    n_pts = 1 << k

    # Möbius inversion on the boolean lattice {0, 1}^k:
    # c[mask] = sum_{sub <= mask} (-1)^(popcount(mask) - popcount(sub)) * v[sub]
    coeffs: list[int] = list(truth_table)
    for bit in range(k):
        step = 1 << bit
        for mask in range(n_pts):
            if mask & step:
                coeffs[mask] = _to_i64(coeffs[mask] - coeffs[mask ^ step])

    c0 = coeffs[0]

    # 1. Pure constant
    if all(coeffs[m] == 0 for m in range(1, n_pts)):
        return str(c0)

    # 2. Single bitwise boolean expression: c0 + a * f(x), including ~f(x) = -1 - f(x)
    shifted = [_to_i64(v - c0) for v in truth_table]
    nonzero_vals = {u for u in shifted if u != 0}
    if len(nonzero_vals) == 1:
        a = next(iter(nonzero_vals))
        bits = tuple(1 if u == a else 0 for u in shifted)
        pat = _format_bool_pattern(bits, variables)
        if pat is not None:
            # Recognize ~pat = -1 - pat (so c0 == -1 and a == -1 -> ~pat)
            if a == -1 and c0 == -1:
                return f"~({pat})" if any(op in pat for op in (" & ", " | ", " ^ ")) else f"~{pat}"
            if a == 1 and c0 == 0:
                return pat
            return _format_linear_terms([(a, pat)], c0)

    # 3. Try factoring pairwise XOR / OR identities to reduce term count
    #    x ^ y = x + y - 2*(x & y)
    #    x | y = x + y - (x & y)
    work = list(coeffs)
    factored_terms: list[tuple[int, str]] = []
    if k >= 2:
        for i in range(k):
            for j in range(i + 1, k):
                pair_mask = (1 << i) | (1 << j)
                c_pair = work[pair_mask]
                if c_pair == 0:
                    continue
                ci = work[1 << i]
                cj = work[1 << j]
                # Try XOR: m * (x ^ y) consumes (m, m, -2m)
                if c_pair % 2 == 0:
                    m_xor = -c_pair // 2
                    if ci == m_xor and cj == m_xor:
                        factored_terms.append((m_xor, f"{variables[i]} ^ {variables[j]}"))
                        work[1 << i] = 0
                        work[1 << j] = 0
                        work[pair_mask] = 0
                        continue
                # Try OR: m * (x | y) consumes (m, m, -m)
                m_or = -c_pair
                if ci == m_or and cj == m_or:
                    factored_terms.append((m_or, f"{variables[i]} | {variables[j]}"))
                    work[1 << i] = 0
                    work[1 << j] = 0
                    work[pair_mask] = 0

    for mask in range(1, n_pts):
        if work[mask] == 0:
            continue
        atom_vars = [variables[b] for b in range(k) if mask & (1 << b)]
        atom = " & ".join(atom_vars)
        factored_terms.append((work[mask], atom))

    return _format_linear_terms(factored_terms, c0)


def simplify_linear_mba(expr: str) -> dict[str, Any]:
    """Simplify a linear Mixed Boolean-Arithmetic (MBA) expression over ``k <= 4`` variables.

    Evaluates ``expr`` on the :math:`2^k` boolean basis points ``{0, 1}^k`` to
    solve the unique canonical linear combination, re-synthesizes a compact
    expression, and verifies equivalence on 8 deterministic 64-bit test vectors.

    If equivalence fails on any of the 8 vectors (e.g. non-linear expression
    such as ``x * y``), returns ``verified=False`` and keeps ``original``.
    """
    original = expr.strip()
    if not original:
        raise ValueError("Expression must be non-empty")

    try:
        orig_tree = ast.parse(original, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid expression syntax: {exc}") from exc

    variables = _validate_and_collect_vars(orig_tree)
    k = len(variables)
    if k > 4:
        raise ValueError(
            f"Linear MBA truth-table simplifier supports at most 4 variables, got {k}: {variables}"
        )

    # Evaluate on {0, 1}^k in 64-bit modular arithmetic -> signed int64 truth table
    n_pts = 1 << k
    truth_table: list[int] = []
    for mask in range(n_pts):
        env = {variables[b]: (mask >> b) & 1 for b in range(k)}
        truth_table.append(_to_i64(_eval_ast_u64(orig_tree, env)))

    candidate = _synthesize_from_truth_table(truth_table, variables)
    cand_tree = ast.parse(candidate, mode="eval")

    # Verify equivalence across 8 deterministic 64-bit test vectors
    equivalent_vectors = 0
    for vec in _MBA_VERIFY_VECTORS:
        env = {variables[b]: vec[b] for b in range(k)}
        if _eval_ast_u64(orig_tree, env) == _eval_ast_u64(cand_tree, env):
            equivalent_vectors += 1

    verified = equivalent_vectors == len(_MBA_VERIFY_VECTORS)
    return {
        "original": original,
        "simplified": candidate if verified else original,
        "verified": verified,
        "variables": variables,
        "equivalent_vectors": equivalent_vectors,
    }


# ---------------------------------------------------------------------------
# Public API 3: Function-Level Linear MBA Scanner (Read-Only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SymExpr:
    expr: str
    variables: frozenset[str]
    op_count: int
    start_addr: int
    has_bitwise: bool


def _count_ast_ops(expr: str) -> int:
    tree = ast.parse(expr, mode="eval")
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.BinOp, ast.UnaryOp)):
            count += 1
    return count


def _mba_var_name(token: str, canon: str) -> str:
    s = token.strip().lower()
    if s.isidentifier():
        return s
    return canon


def _parse_mba_shift_strict(ops: list[str], start_idx: int) -> tuple[int, bool]:
    """Strictly parse optional shift modifier for linear MBA; reject any unhandled shift/extend."""
    if start_idx >= len(ops):
        return 0, True
    if len(ops) - start_idx > 1:
        return 0, False
    tok = ops[start_idx].strip().upper()
    if not tok:
        return 0, True
    if tok.startswith("LSL"):
        val = _parse_int(tok[3:].strip())
        if val is not None and 0 <= val <= 3:
            return val, True
        return 0, False
    # Reject LSR, ASR, ROR, UXTW, SXTW, etc. rather than silently dropping them
    return 0, False


def scan_function_mba(
    blocks: Sequence[BasicBlockNode],
    *,
    max_sites: int = 64,
) -> dict[str, Any]:
    """Scan a function's basic blocks for linear MBA instruction sequences and simplify them.

    Tracks lightweight symbolic bitwise/arithmetic expressions per basic block
    (supporting ARM64 ``EOR``/``AND``/``ORR``/``BIC``/``ORN``/``EON``/``MVN``/``NEG``/
    ``ADD``/``SUB``/``LSL`` and x86 equivalents) over up to 4 variables, strictly
    validates shifts and linearity, verifies candidates with
    :func:`simplify_linear_mba`, and returns strictly simplified sites.
    """
    total_insns = 0
    sites: list[dict[str, Any]] = []
    cap = max(1, min(int(max_sites), 256))
    arch = _detect_arch(blocks)

    for blk in blocks:
        insns = [_coerce_instruction(raw) for raw in blk.instructions]
        total_insns += len(insns)
        sym: dict[str, _SymExpr] = {}
        block_sites: list[dict[str, Any]] = []

        def _get_operand_sym(tok: str, insn_addr: int) -> _SymExpr | None:
            if _is_zero_reg(tok):
                return _SymExpr("0", frozenset(), 0, insn_addr, False)
            imm = _parse_int(tok)
            if imm is not None:
                if -65536 <= imm <= 65536:
                    return _SymExpr(str(imm), frozenset(), 0, insn_addr, False)
                return None
            cr = _canon_reg(tok, arch=arch)
            if cr is None:
                return None
            existing = sym.get(cr)
            if existing is not None:
                return existing
            vname = _mba_var_name(tok, cr)
            return _SymExpr(vname, frozenset({vname}), 0, insn_addr, False)

        for insn in insns:
            mn = insn.mnemonic.upper()
            ops = _split_operands(insn.operands)
            if not ops:
                continue

            new_sym: _SymExpr | None = None
            dst_reg: str | None = None
            dst_tok = ops[0].strip().lower()

            if mn in ("MOV", "MOVZ") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0], arch=arch)
                if dst_reg is not None:
                    imm_val = _parse_int(ops[1])
                    if imm_val is not None:
                        if len(ops) >= 3:
                            sh_tok = ops[2].strip().upper()
                            if sh_tok.startswith("LSL"):
                                sh_amt = _parse_int(sh_tok[3:].strip())
                            else:
                                sh_amt = None
                            if sh_amt is None or sh_amt < 0 or sh_amt > 48:
                                sym.pop(dst_reg, None)
                                continue
                            shifted_imm = imm_val << sh_amt
                        else:
                            shifted_imm = imm_val
                        if -65536 <= shifted_imm <= 65536:
                            sym[dst_reg] = _SymExpr(str(shifted_imm), frozenset(), 0, insn.address, False)
                        else:
                            sym.pop(dst_reg, None)
                    else:
                        sh_val, sh_ok = _parse_mba_shift_strict(ops, 2)
                        if not sh_ok:
                            sym.pop(dst_reg, None)
                            continue
                        src_s = _get_operand_sym(ops[1], insn.address)
                        if src_s is not None and src_s.op_count <= 16:
                            if sh_val > 0:
                                sym[dst_reg] = _SymExpr(
                                    f"({1 << sh_val} * {src_s.expr})",
                                    src_s.variables,
                                    src_s.op_count + 1,
                                    src_s.start_addr,
                                    src_s.has_bitwise,
                                )
                            else:
                                sym[dst_reg] = src_s
                        else:
                            sym.pop(dst_reg, None)
                continue

            if mn in ("MVN", "NOT") and len(ops) >= 1:
                dst_reg = _canon_reg(ops[0], arch=arch)
                src_tok = ops[1] if len(ops) >= 2 else ops[0]
                sh_val, sh_ok = _parse_mba_shift_strict(ops, 2) if len(ops) >= 3 else (0, True)
                src_s = _get_operand_sym(src_tok, insn.address) if sh_ok else None
                if dst_reg is not None and src_s is not None and src_s.op_count < 16:
                    inner_expr = f"({1 << sh_val} * {src_s.expr})" if sh_val > 0 else src_s.expr
                    extra = 1 if sh_val > 0 else 0
                    new_sym = _SymExpr(
                        expr=f"(~{inner_expr})",
                        variables=src_s.variables,
                        op_count=src_s.op_count + 1 + extra,
                        start_addr=src_s.start_addr,
                        has_bitwise=True,
                    )

            elif mn in ("NEG", "NEGS") and len(ops) >= 1:
                dst_reg = _canon_reg(ops[0], arch=arch)
                src_tok = ops[1] if len(ops) >= 2 else ops[0]
                sh_val, sh_ok = _parse_mba_shift_strict(ops, 2) if len(ops) >= 3 else (0, True)
                src_s = _get_operand_sym(src_tok, insn.address) if sh_ok else None
                if dst_reg is not None and src_s is not None and src_s.op_count < 16:
                    inner_expr = f"({1 << sh_val} * {src_s.expr})" if sh_val > 0 else src_s.expr
                    extra = 1 if sh_val > 0 else 0
                    new_sym = _SymExpr(
                        expr=f"(-{inner_expr})",
                        variables=src_s.variables,
                        op_count=src_s.op_count + 1 + extra,
                        start_addr=src_s.start_addr,
                        has_bitwise=src_s.has_bitwise,
                    )

            elif mn in ("LSL", "SHL") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0], arch=arch)
                if len(ops) >= 3:
                    src_tok, sh_tok = ops[1], ops[2]
                else:
                    src_tok, sh_tok = ops[0], ops[1]
                src_s = _get_operand_sym(src_tok, insn.address)
                sh_val = _parse_int(sh_tok)
                if (
                    dst_reg is not None
                    and src_s is not None
                    and sh_val is not None
                    and 1 <= sh_val <= 3
                    and src_s.op_count < 16
                ):
                    mult = 1 << sh_val
                    new_sym = _SymExpr(
                        expr=f"({mult} * {src_s.expr})",
                        variables=src_s.variables,
                        op_count=src_s.op_count + 1,
                        start_addr=src_s.start_addr,
                        has_bitwise=src_s.has_bitwise,
                    )

            elif mn in (
                "ADD", "ADDS", "SUB", "SUBS",
                "AND", "ANDS", "ORR", "OR", "EOR", "XOR",
                "BIC", "BICS", "ORN", "EON",
                "MUL",
            ) and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0], arch=arch)
                if len(ops) >= 3:
                    lhs_tok, rhs_tok = ops[1], ops[2]
                    shift, shift_ok = _parse_mba_shift_strict(ops, 3)
                else:
                    lhs_tok, rhs_tok = ops[0], ops[1]
                    shift, shift_ok = 0, True

                lhs_s = _get_operand_sym(lhs_tok, insn.address) if shift_ok else None
                rhs_s = _get_operand_sym(rhs_tok, insn.address) if shift_ok else None
                if (
                    dst_reg is not None
                    and shift_ok
                    and lhs_s is not None
                    and rhs_s is not None
                    and (lhs_s.op_count + rhs_s.op_count) < 16
                ):
                    combined_vars = lhs_s.variables | rhs_s.variables
                    if len(combined_vars) <= 4:
                        rhs_expr = rhs_s.expr
                        extra_ops = 0
                        if 1 <= shift <= 3:
                            rhs_expr = f"({1 << shift} * {rhs_expr})"
                            extra_ops = 1
                        start_a = min(lhs_s.start_addr, rhs_s.start_addr)
                        base_ops = lhs_s.op_count + rhs_s.op_count + extra_ops + 1
                        has_bw = lhs_s.has_bitwise or rhs_s.has_bitwise

                        if mn in ("ADD", "ADDS"):
                            new_sym = _SymExpr(f"({lhs_s.expr} + {rhs_expr})", combined_vars, base_ops, start_a, has_bw)
                        elif mn in ("SUB", "SUBS"):
                            new_sym = _SymExpr(f"({lhs_s.expr} - {rhs_expr})", combined_vars, base_ops, start_a, has_bw)
                        elif mn in ("AND", "ANDS"):
                            new_sym = _SymExpr(f"({lhs_s.expr} & {rhs_expr})", combined_vars, base_ops, start_a, True)
                        elif mn in ("ORR", "OR"):
                            new_sym = _SymExpr(f"({lhs_s.expr} | {rhs_expr})", combined_vars, base_ops, start_a, True)
                        elif mn in ("EOR", "XOR"):
                            new_sym = _SymExpr(f"({lhs_s.expr} ^ {rhs_expr})", combined_vars, base_ops, start_a, True)
                        elif mn in ("BIC", "BICS"):
                            new_sym = _SymExpr(f"({lhs_s.expr} & (~{rhs_expr}))", combined_vars, base_ops + 1, start_a, True)
                        elif mn == "ORN":
                            new_sym = _SymExpr(f"({lhs_s.expr} | (~{rhs_expr}))", combined_vars, base_ops + 1, start_a, True)
                        elif mn == "EON":
                            new_sym = _SymExpr(f"({lhs_s.expr} ^ (~{rhs_expr}))", combined_vars, base_ops + 1, start_a, True)
                        elif mn == "MUL":
                            # Only linear if at least one side is a constant and no shift was applied
                            if shift == 0 and (not lhs_s.variables or not rhs_s.variables):
                                new_sym = _SymExpr(f"({lhs_s.expr} * {rhs_expr})", combined_vars, base_ops, start_a, has_bw)
            else:
                # Non-MBA instruction: invalidate destination register (or caller-saved on call)
                if mn in _CALL_MNEMONICS:
                    sym.clear()
                elif (
                    mn not in _UNCOND_BRANCH_MNEMONICS
                    and mn not in _RET_MNEMONICS
                    and mn not in _STORE_MNEMONICS
                    and mn not in _CMP_MNEMONICS
                    and _extract_cond_branch(mn) is None
                ):
                    inv_reg = _canon_reg(ops[0], arch=arch)
                    if inv_reg is not None:
                        sym.pop(inv_reg, None)
                continue

            if dst_reg is None:
                continue

            if new_sym is None:
                sym.pop(dst_reg, None)
                continue

            sym[dst_reg] = new_sym

            # Attempt linear MBA simplification when expression has >=2 ops and bitwise involvement
            if (
                new_sym.has_bitwise
                and new_sym.op_count >= 2
                and 1 <= len(new_sym.variables) <= 4
            ):
                try:
                    res = simplify_linear_mba(new_sym.expr)
                except ValueError:
                    continue
                if not res.get("verified"):
                    continue
                orig_ops = _count_ast_ops(new_sym.expr)
                simp_ops = _count_ast_ops(res["simplified"])
                if simp_ops < orig_ops:
                    site = {
                        "address": f"0x{insn.address:x}",
                        "start_address": f"0x{new_sym.start_addr:x}",
                        "block_address": f"0x{blk.address:x}",
                        "dst_reg": dst_tok,
                        "original": new_sym.expr,
                        "simplified": res["simplified"],
                        "verified": True,
                        "variables": res["variables"],
                        "equivalent_vectors": res["equivalent_vectors"],
                        "original_ops": orig_ops,
                        "simplified_ops": simp_ops,
                        "_start_int": new_sym.start_addr,
                        "_end_int": insn.address,
                    }
                    # Replace any earlier intermediate site in this block subsumed by this expression
                    block_sites = [
                        prev
                        for prev in block_sites
                        if not (
                            prev["_start_int"] >= new_sym.start_addr
                            and prev["_end_int"] < insn.address
                            and prev["dst_reg"] == dst_tok
                        )
                    ]
                    block_sites.append(site)

        for s in block_sites:
            s.pop("_start_int", None)
            s.pop("_end_int", None)
            sites.append(s)
            if len(sites) >= cap:
                break
        if len(sites) >= cap:
            break

    return {
        "mode": "mba",
        "scanned_blocks": len(blocks),
        "scanned_instructions": total_insns,
        "mba_count": len(sites),
        "sites": sites,
    }
