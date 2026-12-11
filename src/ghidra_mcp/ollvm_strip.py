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

_HEX_RE = re.compile(r"(?:^|[^0-9a-zA-Z_])#?(-?0x[0-9a-fA-F]+)(?:$|[^0-9a-zA-F])")
_DEC_IMM_RE = re.compile(r"^#(-?\d+)$")
_PLAIN_INT_RE = re.compile(r"^#?(-?(?:0x[0-9a-fA-F]+|\d+))$")
_DAT_ADDR_RE = re.compile(r"\b(?:DAT|LAB|FUN|PTR)_([0-9a-fA-F]{4,16})\b")
_ARM_REG_RE = re.compile(r"^([wx])(\d{1,2}|zr)$", re.IGNORECASE)
_STACK_SLOT_RE = re.compile(
    r"^\[\s*(sp|x29|fp|rbp|rsp|ebp|esp)\s*(?:,\s*#?(-?(?:0x[0-9a-fA-F]+|\d+))|([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]$",
    re.IGNORECASE,
)

_CALL_MNEMONICS = frozenset({"BL", "BLR", "BLRAA", "BLRAB", "CALL"})
_RET_MNEMONICS = frozenset({"RET", "RETAA", "RETAB", "RETN"})
_UNCOND_BRANCH_MNEMONICS = frozenset({"B", "JMP"})
_INDIRECT_BRANCH_MNEMONICS = frozenset({"BR", "BRAA", "BRAB", "BRAAZ", "BRABZ"})
_NOP_MNEMONICS = frozenset({"NOP", "HINT", "BTI"})
_CMP_MNEMONICS = frozenset({"CMP", "CMN", "SUBS", "ADDS", "TST", "ANDS", "TEST"})
_LOAD_MNEMONICS = frozenset(
    {"LDR", "LDRB", "LDRH", "LDRSW", "LDRSB", "LDRSH", "LDUR", "LDP", "LDAR", "LDAXR"}
)
_STORE_MNEMONICS = frozenset(
    {"STR", "STRB", "STRH", "STUR", "STP", "STLR", "STXR"}
)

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

# 8 deterministic 64-bit verification vectors (up to 3 variables: x, y, z)
_MBA_VERIFY_VECTORS: tuple[tuple[int, int, int], ...] = (
    (0x0000000000000000, 0x0000000000000000, 0x0000000000000000),
    (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
    (0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 0x3333333333333333),
    (0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0x0000000000000001),
    (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xCAFEBABEDEADBEEF),
    (0xDEADBEEFCAFEBABE, 0x1337C0DE42424242, 0x9E3779B97F4A7C15),
    (0x0000FFFF0000FFFF, 0xFFFF0000FFFF0000, 0x0F0F0F0F0F0F0F0F),
    (0x7A3B91C4E5D2086F, 0xB419E62D80C753A1, 0x4E82F19A36B0C5D7),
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

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "src": f"0x{self.src:x}",
            "dst": f"0x{self.dst:x}" if self.dst is not None else None,
            "status": self.status,
            "condition": self.condition,
        }
        if self.state_value is not None:
            out["state_value"] = f"0x{self.state_value & _MASK32:x}"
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
    """Recovered indirect-branch jump table site (e.g. ARM64 ``BR <reg>``)."""

    br_addr: int
    block_addr: int
    target_reg: str
    table_base: int | None
    magic: int | None
    op: str | None  # "add" | "sub" | "eor" | "base_add" | "direct" | None
    resolved_targets: tuple[int, ...] = ()
    offsets: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "br_addr": f"0x{self.br_addr:x}",
            "block_addr": f"0x{self.block_addr:x}",
            "target_reg": self.target_reg,
            "table_base": f"0x{self.table_base:x}" if self.table_base is not None else None,
            "magic": f"0x{self.magic:x}" if self.magic is not None else None,
            "op": self.op,
            "resolved_targets": [f"0x{t:x}" for t in self.resolved_targets],
            "offsets": [f"0x{o:x}" for o in self.offsets],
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "dispatcher": f"0x{self.dispatcher:x}" if self.dispatcher is not None else None,
            "pre_dispatchers": [f"0x{a:x}" for a in self.pre_dispatchers],
            "dispatcher_blocks": [f"0x{a:x}" for a in self.dispatcher_blocks],
            "state_var": self.state_var,
            "state_map": {
                f"0x{k & _MASK32:x}": f"0x{v:x}"
                for k, v in sorted(self.state_map.items())
            },
            "real_blocks": [b.to_dict() for b in self.real_blocks],
            "recovered_edges": [e.to_dict() for e in self.recovered_edges],
            "indirect_branches": [s.to_dict() for s in self.indirect_branches],
            "obfuscation_pattern": self.obfuscation_pattern,
            "original_block_count": self.original_block_count,
            "real_block_count": len(self.real_blocks),
            "original_instruction_count": self.original_instruction_count,
            "retained_instruction_count": self.retained_instruction_count,
            "compression_ratio": self.compression_ratio,
            "mermaid": self.mermaid,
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


def _coerce_instruction(raw: Any) -> InstructionNode:
    if isinstance(raw, InstructionNode):
        return raw
    if isinstance(raw, dict):
        return InstructionNode(
            address=int(raw["address"]),
            mnemonic=str(raw.get("mnemonic", "")),
            operands=raw.get("operands", ""),
            text=str(raw.get("text", "")),
        )
    return InstructionNode(
        address=int(getattr(raw, "address", 0)),
        mnemonic=str(getattr(raw, "mnemonic", "")),
        operands=getattr(raw, "operands", ""),
        text=str(getattr(raw, "text", "")),
    )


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


def _canon_reg(token: str) -> str | None:
    """Canonicalize register names so ARM64 wN/xN share a canonical key."""
    s = token.strip().lower()
    if not s or s.startswith("#") or s.startswith("["):
        return None
    m = _ARM_REG_RE.match(s)
    if m is not None:
        num = m.group(2)
        if num == "zr":
            return "zr"
        return f"r{int(num)}"
    # x86-64 / x86 GPR aliasing
    x86_groups = {
        "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
        "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
        "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
        "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
        "rsi": "rsi", "esi": "rsi", "si": "rsi",
        "rdi": "rdi", "edi": "rdi", "di": "rdi",
        "r8": "x86_r8", "r8d": "x86_r8",
        "r9": "x86_r9", "r9d": "x86_r9",
        "r10": "x86_r10", "r10d": "x86_r10",
        "r11": "x86_r11", "r11d": "x86_r11",
        "r12": "x86_r12", "r12d": "x86_r12",
        "r13": "x86_r13", "r13d": "x86_r13",
        "r14": "x86_r14", "r14d": "x86_r14",
        "r15": "x86_r15", "r15d": "x86_r15",
    }
    return x86_groups.get(s)


def _is_zero_reg(token: str) -> bool:
    return token.strip().lower() in ("wzr", "xzr")


def _canon_stack_slot(token: str) -> str | None:
    """Normalize stack memory operands like ``[sp, #0x10]`` or ``[rbp - 0x10]``."""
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
    if off < 0:
        return f"[{base}, #-0x{-off:x}]"
    return f"[{base}, #0x{off:x}]"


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
    if flags.kind == "tst":
        val = flags.lhs & _MASK32
        if c in ("eq", "e", "z"):
            return val == 0
        if c in ("ne", "nz"):
            return val != 0
        return None
    # cmp
    a_u = flags.lhs & _MASK32
    b_u = flags.rhs & _MASK32
    a_s = a_u - 0x100000000 if a_u & 0x80000000 else a_u
    b_s = b_u - 0x100000000 if b_u & 0x80000000 else b_u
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
        return a_s < 0
    if c == "pl":
        return a_s >= 0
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
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _CALL_MNEMONICS or mn in _RET_MNEMONICS:
            return True
        if mn in _STORE_MNEMONICS:
            ops = _split_operands(insn.operands)
            slot = _canon_stack_slot(ops[-1]) if ops else None
            if state_slot is None or slot != state_slot:
                return True
    return False


def _is_switch_chain_block(
    block: BasicBlockNode,
    state_reg: str | None,
    state_slot: str | None,
) -> bool:
    """True if ``block`` only performs state constant loads, compares, and branches."""
    if not block.instructions:
        return False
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
            ops = _split_operands(insn.operands)
            slot = _canon_stack_slot(ops[1]) if len(ops) >= 2 else None
            if state_slot is not None and slot == state_slot:
                continue
            # Allow reloading state_reg from stack in dispatcher entry
            if state_reg is not None and ops and _canon_reg(ops[0]) == state_reg and slot is not None:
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
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _NOP_MNEMONICS or mn in _UNCOND_BRANCH_MNEMONICS:
            continue
        if mn in ("MOV", "LDR", "LDUR"):
            ops = _split_operands(insn.operands)
            if mn in ("LDR", "LDUR"):
                slot = _canon_stack_slot(ops[1]) if len(ops) >= 2 else None
                if slot is None:
                    return False
                if state_slot is not None and slot != state_slot:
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
) -> tuple[list[tuple[str | None, str | None, int, int | None]], str | None]:
    """Extract ``(state_reg, state_slot, const_val, eq_target)`` tuples from a switch block."""
    reg_consts: dict[str, int] = {}
    reg_from_slot: dict[str, str] = {}
    reloaded_slot: str | None = None
    last_cmp: tuple[str | None, str | None, int] | None = None
    last_subs_dst: dict[str, tuple[str | None, str | None, int]] = {}
    matches: list[tuple[str | None, str | None, int, int | None]] = []
    succs = adj.get(block.address, list(block.successors))

    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        ops = _split_operands(insn.operands)

        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                reg_consts[dst] = ((imm << shift) & _MASK32)
                reg_from_slot.pop(dst, None)
            elif dst is not None:
                src = _canon_reg(ops[1])
                if src in reg_consts:
                    reg_consts[dst] = reg_consts[src]
                else:
                    reg_consts.pop(dst, None)
                if src in reg_from_slot:
                    reg_from_slot[dst] = reg_from_slot[src]
                else:
                    reg_from_slot.pop(dst, None)
            continue

        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                reg_consts[dst] = (~(imm << shift)) & _MASK32
                reg_from_slot.pop(dst, None)
            continue

        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                cur = reg_consts.get(dst, 0)
                mask = ~((0xFFFF) << shift) & _MASK32
                reg_consts[dst] = (cur & mask) | ((imm & 0xFFFF) << shift)
            continue

        if mn in ("LDR", "LDUR") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            slot = _canon_stack_slot(ops[1])
            if dst is not None and slot is not None:
                reg_from_slot[dst] = slot
                reg_consts.pop(dst, None)
                reloaded_slot = slot
            continue

        if mn in ("CMP", "CMN", "SUBS") and len(ops) >= 2:
            # SUBS dst, rn, rm  vs  CMP rn, rm
            if mn == "SUBS" and len(ops) >= 3:
                dst_r = _canon_reg(ops[0])
                op1, op2 = ops[1], ops[2]
            else:
                dst_r = None
                op1, op2 = ops[0], ops[1]

            r1 = _canon_reg(op1)
            r2 = _canon_reg(op2)
            imm2 = _parse_int(op2)
            state_r: str | None = None
            const_v: int | None = None

            if r1 is not None and imm2 is not None:
                state_r = r1
                const_v = (-imm2 & _MASK32) if mn == "CMN" else (imm2 & _MASK32)
            elif r1 is not None and r2 is not None:
                if r2 in reg_consts and r1 not in reg_consts:
                    state_r = r1
                    const_v = (-reg_consts[r2] & _MASK32) if mn == "CMN" else reg_consts[r2]
                elif r1 in reg_consts and r2 not in reg_consts:
                    state_r = r2
                    const_v = (-reg_consts[r1] & _MASK32) if mn == "CMN" else reg_consts[r1]

            if state_r is not None and const_v is not None:
                slot = reg_from_slot.get(state_r)
                last_cmp = (state_r, slot, const_v)
                if dst_r is not None and dst_r != "zr":
                    last_subs_dst[dst_r] = last_cmp
            continue

        cond = _extract_cond_branch(mn)
        if cond is not None and last_cmp is not None:
            state_r, slot, const_v = last_cmp
            target = _parse_branch_target(insn, succs)
            other = next((s for s in succs if s != target), None)
            if cond in ("eq", "e", "z"):
                matches.append((state_r, slot, const_v, target))
            elif cond in ("ne", "nz"):
                matches.append((state_r, slot, const_v, other))
            else:
                # Ordering branch in a binary-search switch tree (still votes for state_var)
                matches.append((state_r, slot, const_v, None))
            continue

        if mn in ("CBZ", "CBNZ") and len(ops) >= 2:
            test_r = _canon_reg(ops[0])
            if test_r is not None and test_r in last_subs_dst:
                state_r, slot, const_v = last_subs_dst[test_r]
                target = _parse_branch_target(insn, succs)
                other = next((s for s in succs if s != target), None)
                if mn == "CBZ":
                    matches.append((state_r, slot, const_v, target))
                else:
                    matches.append((state_r, slot, const_v, other))

    return matches, reloaded_slot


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
    # Track stack slots written in this block
    slot_vals: dict[str, int | _CondState] = {}

    state_written = False
    state_value: int | _CondState | None = None
    state_write_indices: set[int] = set()

    last_bcf_flags: _BcfFlags | None = None
    bcf_live_dst: int | None = None
    bcf_dead_dst: int | None = None
    bcf_dead_cond: str | None = None
    bcf_guard_addr: int | None = None
    bcf_cond_result: bool | None = None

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
        ops = _split_operands(insn.operands)

        # ADRP / ADR address materialization (for .bss guard loads)
        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            addr = _parse_int(ops[1])
            if addr is None:
                m = _DAT_ADDR_RE.search(ops[1])
                if m is not None:
                    addr = int(m.group(1), 16)
            if dst is not None:
                if addr is not None:
                    reg_addr_base[dst] = addr
                else:
                    reg_addr_base.pop(dst, None)
                reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                reg_def_indices.pop(dst, None)
            continue

        # Loads (check for zero_write_bss_guards read or state_slot read)
        if mn in _LOAD_MNEMONICS and len(ops) >= 2:
            dst = _canon_reg(ops[0])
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
                    slot = _canon_stack_slot(ops[1])
                    if slot is not None and slot in slot_vals:
                        reg_vals[dst] = slot_vals[slot]
                    else:
                        reg_vals.pop(dst, None)
                    reg_guard_origin.pop(dst, None)
                    reg_def_indices.pop(dst, None)
                    reg_addr_base.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.add(idx)
            continue

        # Stores (check for state_slot write)
        if mn in _STORE_MNEMONICS and len(ops) >= 2:
            src_r = _canon_reg(ops[0])
            slot = _canon_stack_slot(ops[-1])
            if slot is not None:
                if src_r is not None and src_r in reg_vals:
                    slot_vals[slot] = reg_vals[src_r]
                else:
                    slot_vals.pop(slot, None)
                if state_slot is not None and slot == state_slot:
                    state_written = True
                    state_value = reg_vals.get(src_r) if src_r is not None else None
                    state_write_indices.add(idx)
                    if src_r is not None and src_r in reg_def_indices:
                        state_write_indices.update(reg_def_indices[src_r])
            continue

        # MOVZ / MOV / MOVN / MOVK
        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            # Check x86 memory store `MOV [rbp - 0x10], eax` / `MOV [rbp - 0x10], 0x1234`
            if ops[0].strip().startswith("[") or "ptr [" in ops[0].lower():
                slot = _canon_stack_slot(ops[0])
                if slot is not None:
                    imm = _parse_int(ops[1])
                    src_r = _canon_reg(ops[1])
                    val = (
                        (imm & _MASK32)
                        if imm is not None
                        else (reg_vals.get(src_r) if src_r else None)
                    )
                    if val is not None:
                        slot_vals[slot] = val
                    else:
                        slot_vals.pop(slot, None)
                    if state_slot is not None and slot == state_slot:
                        state_written = True
                        state_value = val
                        state_write_indices.add(idx)
                        if src_r is not None and src_r in reg_def_indices:
                            state_write_indices.update(reg_def_indices[src_r])
                continue

            dst = _canon_reg(ops[0])
            if dst is None:
                continue
            # Also check x86 memory load `MOV eax, dword ptr [0x404010]`
            if ops[1].strip().startswith("[") or "ptr [" in ops[1].lower():
                guard_hit = _find_guard_in_text(ops[1]) or _find_guard_in_text(insn.display_text())
                if guard_hit is not None:
                    reg_vals[dst] = 0
                    reg_guard_origin[dst] = guard_hit
                    reg_def_indices.pop(dst, None)
                    continue
                slot = _canon_stack_slot(ops[1])
                if slot is not None and slot in slot_vals:
                    reg_vals[dst] = slot_vals[slot]
                else:
                    reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
                reg_def_indices.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.add(idx)
                continue

            imm = _parse_int(ops[1])
            if imm is not None:
                shift = _parse_shift(ops, 2)
                reg_vals[dst] = (imm << shift) & _MASK32
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
            elif _is_zero_reg(ops[1]):
                reg_vals[dst] = 0
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
            else:
                src = _canon_reg(ops[1])
                if src is not None and src in reg_vals:
                    reg_vals[dst] = reg_vals[src]
                    reg_def_indices[dst] = set(reg_def_indices.get(src, set())) | {idx}
                    if src in reg_guard_origin:
                        reg_guard_origin[dst] = reg_guard_origin[src]
                    else:
                        reg_guard_origin.pop(dst, None)
                else:
                    reg_vals.pop(dst, None)
                    reg_def_indices.pop(dst, None)
                    reg_guard_origin.pop(dst, None)

            if state_reg is not None and dst == state_reg and state_slot is None:
                state_written = True
                state_value = reg_vals.get(dst)
                state_write_indices.add(idx)
                state_write_indices.update(reg_def_indices.get(dst, set()))
            continue

        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                reg_vals[dst] = (~(imm << shift)) & _MASK32
                reg_def_indices[dst] = {idx}
                reg_guard_origin.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.add(idx)
            continue

        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                shift = _parse_shift(ops, 2)
                cur = reg_vals.get(dst)
                if isinstance(cur, int):
                    mask = (~(0xFFFF << shift)) & _MASK32
                    reg_vals[dst] = (cur & mask) | ((imm & 0xFFFF) << shift)
                    reg_def_indices.setdefault(dst, set()).add(idx)
                else:
                    reg_vals.pop(dst, None)
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals.get(dst)
                    state_write_indices.update(reg_def_indices.get(dst, {idx}))
            continue

        # CSEL dst, rn, rm, cond (ARM64)
        if mn == "CSEL" and len(ops) >= 4:
            dst = _canon_reg(ops[0])
            rn = _canon_reg(ops[1])
            rm = _canon_reg(ops[2])
            cond = ops[3].strip().lower()
            if dst is not None:
                v_true = 0 if _is_zero_reg(ops[1]) else reg_vals.get(rn) if rn else None
                v_false = 0 if _is_zero_reg(ops[2]) else reg_vals.get(rm) if rm else None
                t_int = v_true if isinstance(v_true, int) else None
                f_int = v_false if isinstance(v_false, int) else None

                # If flags came from a zero-write BCF guard, fold CSEL directly!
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
                        if state_reg is not None and dst == state_reg and state_slot is None:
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
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.update(deps)
            continue

        # CMOV<cc> dst, src (x86/x86-64)
        cmov_cond = _extract_cmov_cond(mn)
        if cmov_cond is not None and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            src = _canon_reg(ops[1])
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
                if state_reg is not None and dst == state_reg and state_slot is None:
                    state_written = True
                    state_value = reg_vals[dst]
                    state_write_indices.update(deps)
            continue

        # Simple integer arithmetic for BCF opaque-predicate evaluation & ADRP+ADD
        if mn in ("ADD", "ADDS", "SUB", "SUBS", "MUL", "AND", "ANDS", "ORR", "EOR", "XOR") and len(ops) >= 2:
            if len(ops) >= 3:
                dst = _canon_reg(ops[0])
                lhs_tok, rhs_tok = ops[1], ops[2]
            else:
                # 2-operand x86 form: `ADD eax, ebx`
                dst = _canon_reg(ops[0])
                lhs_tok, rhs_tok = ops[0], ops[1]

            if dst is None:
                continue
            lhs_r = _canon_reg(lhs_tok)
            rhs_r = _canon_reg(rhs_tok)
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
                continue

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
                    res = (lhs_v + rhs_v) & _MASK32
                elif mn in ("SUB", "SUBS"):
                    res = (lhs_v - rhs_v) & _MASK32
                elif mn == "MUL":
                    res = (lhs_v * rhs_v) & _MASK32
                elif mn in ("AND", "ANDS"):
                    res = (lhs_v & rhs_v) & _MASK32
                elif mn == "ORR":
                    res = (lhs_v | rhs_v) & _MASK32
                else:
                    res = (lhs_v ^ rhs_v) & _MASK32
                reg_vals[dst] = res
                if guard_src is not None:
                    reg_guard_origin[dst] = guard_src
                    if mn == "ANDS":
                        last_bcf_flags = _BcfFlags("tst", res, 0, guard_src)
                    elif mn == "SUBS":
                        last_bcf_flags = _BcfFlags("cmp", lhs_v, rhs_v, guard_src)
                else:
                    reg_guard_origin.pop(dst, None)
            else:
                reg_vals.pop(dst, None)
                reg_guard_origin.pop(dst, None)
            reg_def_indices.pop(dst, None)
            reg_addr_base.pop(dst, None)
            if state_reg is not None and dst == state_reg and state_slot is None:
                # Non-constant arithmetic into state_reg invalidates static resolution
                state_written = True
                state_value = reg_vals.get(dst)
                state_write_indices.add(idx)
            continue

        # CMP / TST / TEST (update BCF flags if operand is guard-derived)
        if mn in ("CMP", "TST", "TEST") and len(ops) >= 2:
            lhs_r = _canon_reg(ops[0])
            rhs_r = _canon_reg(ops[1])
            rhs_imm = _parse_int(ops[1])
            lhs_v = reg_vals.get(lhs_r) if lhs_r else None
            rhs_v = rhs_imm if rhs_imm is not None else (reg_vals.get(rhs_r) if rhs_r else None)
            guard_src = (
                reg_guard_origin.get(lhs_r) if lhs_r else None
            ) or (reg_guard_origin.get(rhs_r) if rhs_r else None)
            if guard_src is not None and isinstance(lhs_v, int) and isinstance(rhs_v, int):
                if mn in ("TST", "TEST"):
                    last_bcf_flags = _BcfFlags("tst", (lhs_v & rhs_v) & _MASK32, 0, guard_src)
                else:
                    last_bcf_flags = _BcfFlags("cmp", lhs_v, rhs_v, guard_src)
            else:
                last_bcf_flags = None
            continue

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
            test_r = _canon_reg(ops[0])
            if test_r is not None and test_r in reg_guard_origin and isinstance(reg_vals.get(test_r), int):
                val = int(reg_vals[test_r]) & _MASK32  # type: ignore[arg-type]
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
            test_r = _canon_reg(ops[0])
            bit_idx = _parse_int(ops[1])
            if (
                test_r is not None
                and bit_idx is not None
                and test_r in reg_guard_origin
                and isinstance(reg_vals.get(test_r), int)
            ):
                val = int(reg_vals[test_r]) & _MASK32  # type: ignore[arg-type]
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

        # Calls clobber caller-saved flags & unknown regs
        if mn in _CALL_MNEMONICS:
            last_bcf_flags = None
            reg_vals.pop("r0", None)
            reg_vals.pop("rax", None)
            reg_def_indices.pop("r0", None)
            reg_def_indices.pop("rax", None)
            reg_guard_origin.pop("r0", None)
            reg_guard_origin.pop("rax", None)
            continue

        # Any other instruction that writes to a register invalidates its tracked value
        if ops:
            maybe_dst = _canon_reg(ops[0])
            if maybe_dst is not None and mn not in _UNCOND_BRANCH_MNEMONICS and mn not in _RET_MNEMONICS:
                reg_vals.pop(maybe_dst, None)
                reg_def_indices.pop(maybe_dst, None)
                reg_guard_origin.pop(maybe_dst, None)
                reg_addr_base.pop(maybe_dst, None)
                if state_reg is not None and maybe_dst == state_reg and state_slot is None:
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
            r = _canon_reg(op)
            if r is not None:
                kept_reads.add(r)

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


def _parse_indexed_mem_operand(
    operand: str,
) -> tuple[str | None, str | None, int | None, int]:
    """Parse ARM64 memory operand ``[base, idx, lsl #s]`` / ``[base, #off]`` / ``[base]``.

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
    base = _canon_reg(parts[0])
    if base is None:
        return None, None, None, 0
    if len(parts) == 1:
        return base, None, 0, 0
    # Second operand: either immediate offset or index register
    imm = _parse_int(parts[1])
    if imm is not None:
        return base, None, imm, 0
    idx_reg = _canon_reg(parts[1])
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
) -> tuple[dict[str, int], dict[str, int]]:
    """Fast single-pass summary of ``ADRP+ADD``/``ADR`` bases and ``MOV``/``MOVK`` constants."""
    addr_base: dict[str, int] = {}
    consts: dict[str, int] = {}

    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        ops = _split_operands(insn.operands)

        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            addr = _parse_int(ops[1])
            if addr is None:
                m = _DAT_ADDR_RE.search(ops[1])
                if m is not None:
                    addr = int(m.group(1), 16)
            if dst is not None:
                if addr is not None:
                    addr_base[dst] = addr
                else:
                    addr_base.pop(dst, None)
                consts.pop(dst, None)
            continue

        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            if dst is None:
                continue
            mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
            imm = _parse_int(ops[1])
            if imm is not None:
                shift = _parse_shift(ops, 2)
                consts[dst] = (imm << shift) & mask
                addr_base.pop(dst, None)
            elif _is_zero_reg(ops[1]):
                consts[dst] = 0
                addr_base.pop(dst, None)
            else:
                src = _canon_reg(ops[1])
                if src is not None and src in addr_base:
                    addr_base[dst] = addr_base[src]
                    consts.pop(dst, None)
                elif src is not None and src in consts:
                    consts[dst] = consts[src]
                    addr_base.pop(dst, None)
                else:
                    addr_base.pop(dst, None)
                    consts.pop(dst, None)
            continue

        if mn == "MOVN" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                shift = _parse_shift(ops, 2)
                consts[dst] = (~(imm << shift)) & mask
                addr_base.pop(dst, None)
            continue

        if mn == "MOVK" and len(ops) >= 2:
            dst = _canon_reg(ops[0])
            imm = _parse_int(ops[1])
            if dst is not None and imm is not None:
                mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                shift = _parse_shift(ops, 2)
                cur = consts.get(dst, 0)
                clear_mask = (~(0xFFFF << shift)) & mask
                consts[dst] = ((cur & clear_mask) | ((imm & 0xFFFF) << shift)) & mask
                addr_base.pop(dst, None)
            continue

        if mn == "ADD" and len(ops) >= 3:
            dst = _canon_reg(ops[0])
            lhs = _canon_reg(ops[1])
            imm = _parse_int(ops[2])
            if dst is not None and lhs is not None and lhs in addr_base and imm is not None:
                shift = _parse_shift(ops, 3)
                addr_base[dst] = (addr_base[lhs] + (imm << shift)) & _MASK64
                consts.pop(dst, None)
                continue

        if mn in _CALL_MNEMONICS:
            # Caller-saved ARM64 regs x0..x17 clobbered; callee-saved x19..x28 preserved
            for r_idx in range(18):
                rk = f"r{r_idx}"
                addr_base.pop(rk, None)
                consts.pop(rk, None)
            continue

        if ops and mn not in _UNCOND_BRANCH_MNEMONICS and mn not in _RET_MNEMONICS and mn not in _STORE_MNEMONICS:
            dst = _canon_reg(ops[0])
            if dst is not None:
                addr_base.pop(dst, None)
                consts.pop(dst, None)

    return addr_base, consts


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
    if op in ("add", "base_add") and magic is not None:
        return (entry + magic) & _MASK64
    if op == "sub" and magic is not None:
        return (entry - magic) & _MASK64
    if op == "eor" and magic is not None:
        return (entry ^ magic) & _MASK64
    return entry & _MASK64


def _analyze_indirect_branches(
    blocks: Sequence[BasicBlockNode],
    block_map: dict[int, BasicBlockNode],
    ordered_addrs: Sequence[int],
    preds: dict[int, list[int]],
    entry_addr: int,
    memory_reader: Callable[[int, int], bytes | None] | None,
    valid_target_ranges: Sequence[tuple[int, int]] | None,
    max_table_entries: int = 64,
) -> tuple[list[IndirectBranchSite], dict[int, list[Edge]]]:
    """Detect and resolve ARM64/ARM32 indirect-branch encrypted jump tables (read-only)."""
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

    def _is_valid_target(target: int) -> bool:
        if target == 0 or (target & 0x3) != 0:
            return False
        if target in block_map:
            return True
        return any(lo <= target < hi for lo, hi in ranges)

    # Precompute exit state for entry block + immediate predecessors of candidate blocks
    needed_exit_addrs: set[int] = {entry_addr}
    for blk in candidate_blocks:
        for p in preds.get(blk.address, ()):
            needed_exit_addrs.add(p)

    exit_addr_map: dict[int, dict[str, int]] = {}
    exit_const_map: dict[int, dict[str, int]] = {}
    for a in needed_exit_addrs:
        if a in block_map:
            ab, co = _compute_block_exit_state(block_map[a])
            exit_addr_map[a] = ab
            exit_const_map[a] = co

    entry_addr_base = exit_addr_map.get(entry_addr, {})
    entry_consts = exit_const_map.get(entry_addr, {})

    sites: list[IndirectBranchSite] = []
    ibr_edges_by_block: dict[int, list[Edge]] = defaultdict(list)

    for blk in candidate_blocks:
        # Seed from entry block (callee-saved hoisted bases), then overlay immediate predecessor(s)
        reg_addr: dict[str, int] = dict(entry_addr_base) if blk.address != entry_addr else {}
        reg_vals: dict[str, int | _CondState] = (
            dict(entry_consts) if blk.address != entry_addr else {}
        )
        p_list = preds.get(blk.address, [])
        if len(p_list) == 1:
            reg_addr.update(exit_addr_map.get(p_list[0], {}))
            reg_vals.update(exit_const_map.get(p_list[0], {}))
        elif len(p_list) > 1:
            # Overlay keys that all predecessors agree on
            first_ab = exit_addr_map.get(p_list[0], {})
            for rk, rv in first_ab.items():
                if all(exit_addr_map.get(p, {}).get(rk) == rv for p in p_list[1:]):
                    reg_addr[rk] = rv
            first_co = exit_const_map.get(p_list[0], {})
            for rk, rv in first_co.items():
                if all(exit_const_map.get(p, {}).get(rk) == rv for p in p_list[1:]):
                    reg_vals[rk] = rv

        # Track computed table pointer: reg -> (table_base, index_expr, index_shift)
        reg_indexed_ptr: dict[str, tuple[int, int | _CondState | None, int]] = {}
        # Track loaded table entry (possibly with magic arithmetic): reg -> _TableLoadExpr
        reg_table_load: dict[str, _TableLoadExpr] = {}

        insns = [_coerce_instruction(raw) for raw in blk.instructions]
        for insn in insns:
            mn = insn.mnemonic.upper()
            ops = _split_operands(insn.operands)

            # ADRP / ADR
            if mn in ("ADRP", "ADR") and len(ops) >= 2:
                dst = _canon_reg(ops[0])
                addr = _parse_int(ops[1])
                if addr is None:
                    m = _DAT_ADDR_RE.search(ops[1])
                    if m is not None:
                        addr = int(m.group(1), 16)
                if dst is not None:
                    if addr is not None:
                        reg_addr[dst] = addr
                    else:
                        reg_addr.pop(dst, None)
                    reg_vals.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                continue

            # MOVZ / MOV
            if mn in ("MOVZ", "MOV") and len(ops) >= 2:
                dst = _canon_reg(ops[0])
                if dst is None:
                    continue
                mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                imm = _parse_int(ops[1])
                if imm is not None:
                    shift = _parse_shift(ops, 2)
                    reg_vals[dst] = (imm << shift) & mask
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                elif _is_zero_reg(ops[1]):
                    reg_vals[dst] = 0
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                else:
                    src = _canon_reg(ops[1])
                    if src is not None:
                        if src in reg_table_load:
                            reg_table_load[dst] = reg_table_load[src]
                        else:
                            reg_table_load.pop(dst, None)
                        if src in reg_addr:
                            reg_addr[dst] = reg_addr[src]
                        else:
                            reg_addr.pop(dst, None)
                        if src in reg_vals:
                            reg_vals[dst] = reg_vals[src]
                        else:
                            reg_vals.pop(dst, None)
                        if src in reg_indexed_ptr:
                            reg_indexed_ptr[dst] = reg_indexed_ptr[src]
                        else:
                            reg_indexed_ptr.pop(dst, None)
                continue

            # MOVN
            if mn == "MOVN" and len(ops) >= 2:
                dst = _canon_reg(ops[0])
                imm = _parse_int(ops[1])
                if dst is not None and imm is not None:
                    mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                    shift = _parse_shift(ops, 2)
                    reg_vals[dst] = (~(imm << shift)) & mask
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                continue

            # MOVK
            if mn == "MOVK" and len(ops) >= 2:
                dst = _canon_reg(ops[0])
                imm = _parse_int(ops[1])
                if dst is not None and imm is not None:
                    mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                    shift = _parse_shift(ops, 2)
                    cur = reg_vals.get(dst)
                    base_cur = cur if isinstance(cur, int) else 0
                    clear_mask = (~(0xFFFF << shift)) & mask
                    reg_vals[dst] = ((base_cur & clear_mask) | ((imm & 0xFFFF) << shift)) & mask
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                continue

            # CSEL dst, rn, rm, cond
            if mn == "CSEL" and len(ops) >= 4:
                dst = _canon_reg(ops[0])
                rn = _canon_reg(ops[1])
                rm = _canon_reg(ops[2])
                cond = ops[3].strip().lower()
                if dst is not None:
                    v_true = 0 if _is_zero_reg(ops[1]) else reg_vals.get(rn) if rn else None
                    v_false = 0 if _is_zero_reg(ops[2]) else reg_vals.get(rm) if rm else None
                    t_int = v_true if isinstance(v_true, int) else None
                    f_int = v_false if isinstance(v_false, int) else None
                    reg_vals[dst] = _CondState(t_int, f_int, cond)
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                continue

            # LDR / LDRSW / LDUR: check for jump table load
            if mn in ("LDR", "LDRSW", "LDUR") and len(ops) >= 2:
                dst = _canon_reg(ops[0])
                if dst is None:
                    continue
                is_64 = _is_64bit_arm_reg(ops[0])
                if mn == "LDRSW":
                    entry_size, signed = 4, True
                elif is_64:
                    entry_size, signed = 8, False
                else:
                    entry_size, signed = 4, False

                base_r, idx_r, imm_off, idx_shift = _parse_indexed_mem_operand(ops[1])
                new_tload: _TableLoadExpr | None = None

                if base_r is not None and base_r in reg_addr:
                    tbase = reg_addr[base_r]
                    if idx_r is not None:
                        idx_expr = reg_vals.get(idx_r)
                        new_tload = _TableLoadExpr(
                            table_base=tbase,
                            entry_size=entry_size,
                            signed=signed,
                            index_expr=idx_expr,
                            index_shift=idx_shift,
                        )
                    elif imm_off is not None:
                        new_tload = _TableLoadExpr(
                            table_base=tbase,
                            entry_size=entry_size,
                            signed=signed,
                            index_expr=imm_off,
                            index_shift=0,
                        )
                elif base_r is not None and base_r in reg_indexed_ptr and idx_r is None:
                    tbase, idx_expr, ptr_shift = reg_indexed_ptr[base_r]
                    if imm_off:
                        tbase = (tbase + imm_off) & _MASK64
                    new_tload = _TableLoadExpr(
                        table_base=tbase,
                        entry_size=entry_size,
                        signed=signed,
                        index_expr=idx_expr,
                        index_shift=ptr_shift,
                    )

                # Update destination AFTER reading operands (handles ldr x8, [x22, x8]!)
                if new_tload is not None:
                    reg_table_load[dst] = new_tload
                else:
                    reg_table_load.pop(dst, None)
                reg_vals.pop(dst, None)
                reg_addr.pop(dst, None)
                reg_indexed_ptr.pop(dst, None)
                continue

            # ADD / SUB / EOR: ADRP+ADD, table_base+idx, or table_entry (+|-|^) magic
            if mn in ("ADD", "SUB", "EOR") and len(ops) >= 3:
                dst_tok = ops[0].strip().lower()
                dst = _canon_reg(ops[0])
                lhs_r = _canon_reg(ops[1])
                rhs_r = _canon_reg(ops[2])
                rhs_imm = _parse_int(ops[2])
                shift = _parse_shift(ops, 3)

                # Check if ADD pc, ... (ARM32 indirect branch)
                is_arm32_pc_add = mn == "ADD" and dst_tok == "pc"

                # Case A: ADRP + ADD immediate -> table base address
                if mn == "ADD" and lhs_r is not None and lhs_r in reg_addr and rhs_imm is not None:
                    if dst is not None:
                        reg_addr[dst] = (reg_addr[lhs_r] + (rhs_imm << shift)) & _MASK64
                        reg_vals.pop(dst, None)
                        reg_indexed_ptr.pop(dst, None)
                        reg_table_load.pop(dst, None)
                    continue

                # Case B: table_load (+|-|^) magic_const  OR  table_load + table_base
                lhs_tl = reg_table_load.get(lhs_r) if lhs_r is not None else None
                rhs_tl = reg_table_load.get(rhs_r) if rhs_r is not None else None
                updated_tl: _TableLoadExpr | None = None

                if lhs_tl is not None:
                    magic_v: int | None = None
                    op_kind = mn.lower()
                    if rhs_imm is not None:
                        magic_v = rhs_imm << shift
                    elif rhs_r is not None:
                        rv = reg_vals.get(rhs_r)
                        if isinstance(rv, int):
                            magic_v = rv << shift
                        elif rhs_r in reg_addr and mn == "ADD":
                            magic_v = reg_addr[rhs_r]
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
                        lv = reg_vals.get(lhs_r)
                        if isinstance(lv, int):
                            magic_v = lv
                        elif lhs_r in reg_addr and mn == "ADD":
                            magic_v = reg_addr[lhs_r]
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

                if is_arm32_pc_add and updated_tl is not None:
                    # Treat as indirect branch site directly
                    tload = updated_tl
                    resolved_pairs = _resolve_table_load_targets(
                        tload,
                        memory_reader,
                        _is_valid_target,
                        max_entries=max_table_entries,
                    )
                    resolved_targets = tuple(dict.fromkeys(t for t, _, _ in resolved_pairs))
                    resolved_offsets = tuple(dict.fromkeys(o for _, o, _ in resolved_pairs))
                    sites.append(
                        IndirectBranchSite(
                            br_addr=insn.address,
                            block_addr=blk.address,
                            target_reg="pc",
                            table_base=tload.table_base,
                            magic=tload.magic,
                            op=tload.op,
                            resolved_targets=resolved_targets,
                            offsets=resolved_offsets,
                        )
                    )
                    _append_ibr_edges(blk.address, resolved_pairs, ibr_edges_by_block)
                    continue

                if updated_tl is not None and dst is not None:
                    reg_table_load[dst] = updated_tl
                    reg_vals.pop(dst, None)
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    continue

                # Case C: ADD dst, table_base_reg, idx_reg (for subsequent LDR dst, [dst])
                if mn == "ADD" and dst is not None and lhs_r is not None and rhs_r is not None:
                    if lhs_r in reg_addr:
                        reg_indexed_ptr[dst] = (reg_addr[lhs_r], reg_vals.get(rhs_r), shift)
                        reg_table_load.pop(dst, None)
                        reg_vals.pop(dst, None)
                        reg_addr.pop(dst, None)
                        continue
                    if rhs_r in reg_addr:
                        reg_indexed_ptr[dst] = (reg_addr[rhs_r], reg_vals.get(lhs_r), shift)
                        reg_table_load.pop(dst, None)
                        reg_vals.pop(dst, None)
                        reg_addr.pop(dst, None)
                        continue

                # Case D: constant folding
                if dst is not None:
                    lv = reg_vals.get(lhs_r) if lhs_r is not None else None
                    rv = rhs_imm if rhs_imm is not None else (reg_vals.get(rhs_r) if rhs_r is not None else None)
                    mask = _MASK64 if _is_64bit_arm_reg(ops[0]) else _MASK32
                    if isinstance(lv, int) and isinstance(rv, int):
                        rv_s = rv << shift
                        if mn == "ADD":
                            reg_vals[dst] = (lv + rv_s) & mask
                        elif mn == "SUB":
                            reg_vals[dst] = (lv - rv_s) & mask
                        else:
                            reg_vals[dst] = (lv ^ rv_s) & mask
                    else:
                        reg_vals.pop(dst, None)
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)
                continue

            # Indirect branch: ARM64 BR / BRAA / BRAB or ARM32 BX <reg>
            is_ibr = mn in _INDIRECT_BRANCH_MNEMONICS or (
                mn == "BX" and ops and ops[0].strip().lower() != "lr"
            )
            if is_ibr and ops:
                br_reg_tok = ops[0].strip().lower()
                br_reg = _canon_reg(ops[0])
                tload = reg_table_load.get(br_reg) if br_reg is not None else None
                if tload is not None:
                    resolved_pairs = _resolve_table_load_targets(
                        tload,
                        memory_reader,
                        _is_valid_target,
                        max_entries=max_table_entries,
                    )
                    resolved_targets = tuple(dict.fromkeys(t for t, _, _ in resolved_pairs))
                    resolved_offsets = tuple(dict.fromkeys(o for _, o, _ in resolved_pairs))
                    sites.append(
                        IndirectBranchSite(
                            br_addr=insn.address,
                            block_addr=blk.address,
                            target_reg=br_reg_tok,
                            table_base=tload.table_base,
                            magic=tload.magic,
                            op=tload.op,
                            resolved_targets=resolved_targets,
                            offsets=resolved_offsets,
                        )
                    )
                    _append_ibr_edges(blk.address, resolved_pairs, ibr_edges_by_block)
                else:
                    # Record unresolved indirect branch site for visibility
                    sites.append(
                        IndirectBranchSite(
                            br_addr=insn.address,
                            block_addr=blk.address,
                            target_reg=br_reg_tok,
                            table_base=None,
                            magic=None,
                            op=None,
                            resolved_targets=(),
                            offsets=(),
                        )
                    )
                continue

            # Calls clobber caller-saved regs
            if mn in _CALL_MNEMONICS:
                for r_idx in range(18):
                    rk = f"r{r_idx}"
                    reg_vals.pop(rk, None)
                    reg_addr.pop(rk, None)
                    reg_indexed_ptr.pop(rk, None)
                    reg_table_load.pop(rk, None)
                continue

            # Any other instruction writing a register invalidates it
            if (
                ops
                and mn not in _UNCOND_BRANCH_MNEMONICS
                and mn not in _RET_MNEMONICS
                and mn not in _STORE_MNEMONICS
                and mn not in _CMP_MNEMONICS
            ):
                dst = _canon_reg(ops[0])
                if dst is not None:
                    reg_vals.pop(dst, None)
                    reg_addr.pop(dst, None)
                    reg_indexed_ptr.pop(dst, None)
                    reg_table_load.pop(dst, None)

    return sites, dict(ibr_edges_by_block)


def _resolve_table_load_targets(
    tload: _TableLoadExpr,
    memory_reader: Callable[[int, int], bytes | None] | None,
    is_valid_target: Callable[[int], bool],
    *,
    max_entries: int = 64,
) -> list[tuple[int, int, str | None]]:
    """Read jump table entries from memory and return ``[(target, offset, condition), ...]``."""
    if memory_reader is None:
        return []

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
    invalid_streak = 0
    for off, cond in candidate_offsets[: max(1, min(int(max_entries), 64))]:
        entry_addr = (tload.table_base + off) & _MASK64
        raw = memory_reader(entry_addr, tload.entry_size)
        if raw is None or len(raw) != tload.entry_size:
            if not explicit_offsets and results:
                break
            continue
        entry_val = int.from_bytes(raw, "little", signed=tload.signed)
        target = _apply_table_arithmetic(entry_val, tload.magic, tload.op)
        if is_valid_target(target):
            results.append((target, off, cond))
            invalid_streak = 0
        else:
            if not explicit_offsets:
                invalid_streak += 1
                if results and invalid_streak >= 2:
                    break
                if not results and invalid_streak >= 4:
                    break

    return results


def _append_ibr_edges(
    block_addr: int,
    resolved_pairs: Sequence[tuple[int, int, str | None]],
    ibr_edges_by_block: dict[int, list[Edge]],
) -> None:
    if not resolved_pairs:
        return
    if len(resolved_pairs) == 1:
        target, _off, cond = resolved_pairs[0]
        ibr_edges_by_block[block_addr].append(
            Edge(
                src=block_addr,
                dst=target,
                status="conditional" if cond is not None else "resolved",
                condition=cond,
                reason="indirect_jump_table",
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


def strip_ollvm_cfg(
    blocks: Sequence[BasicBlockNode],
    *,
    zero_write_bss_guards: set[int] | Iterable[int] | None = None,
    memory: Any = None,
    valid_target_ranges: Sequence[tuple[int, int]] | None = None,
    max_table_entries: int = 64,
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
        )

    block_map: dict[int, BasicBlockNode] = {b.address: b for b in blocks}
    ordered_addrs = sorted(block_map.keys())
    adj: dict[int, list[int]] = {
        b.address: [s for s in b.successors if s in block_map] for b in blocks
    }
    preds: dict[int, list[int]] = defaultdict(list)
    for src, succs in adj.items():
        for dst in succs:
            preds[dst].append(src)

    # Entry block: lowest-address block with in-degree 0, fallback to lowest address
    zero_in = [a for a in ordered_addrs if not preds.get(a)]
    entry_addr = zero_in[0] if zero_in else ordered_addrs[0]

    # ------------------------------------------------------------------
    # Step (a): Dispatcher & Pre-Dispatcher Detection (Main SCC)
    # ------------------------------------------------------------------
    sccs = _tarjan_sccs(ordered_addrs, adj)
    non_trivial_sccs = [
        comp
        for comp in sccs
        if len(comp) >= 2 or (len(comp) == 1 and comp[0] in adj.get(comp[0], ()))
    ]

    dispatcher: int | None = None
    pre_dispatchers: set[int] = set()
    dispatcher_blocks: set[int] = set()

    if non_trivial_sccs:
        # Select main SCC: largest node count, tie-break by internal edges, then lowest address
        def _scc_rank(comp: list[int]) -> tuple[int, int, int]:
            cset = set(comp)
            internal_edges = sum(1 for u in comp for v in adj[u] if v in cset)
            return (len(comp), internal_edges, -min(comp))

        main_scc = max(non_trivial_sccs, key=_scc_rank)
        main_scc_set = set(main_scc)

        back_edges = _dfs_back_edges(entry_addr, adj, main_scc_set)
        back_in: Counter[int] = Counter(v for _, v in back_edges)
        scc_in: Counter[int] = Counter(
            v for u in main_scc for v in adj[u] if v in main_scc_set
        )

        # Rank loop-header candidates by back-edge in-degree, then SCC in-degree
        def _disp_score(addr: int) -> tuple[int, int, int]:
            return (back_in[addr], scc_in[addr], -addr)

        top_candidate = max(main_scc, key=_disp_score)

        # Distinguish Pre-Dispatcher -> Dispatcher topology
        cand_succs = adj[top_candidate]
        if (
            len(cand_succs) == 1
            and cand_succs[0] in main_scc_set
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
            if p != dispatcher and p in main_scc_set:
                if _is_pre_dispatcher_glue(block_map[p], dispatcher, adj):
                    pre_dispatchers.add(p)

    # ------------------------------------------------------------------
    # Step (b): State Variable Identification & Switch-Chain Discovery
    # ------------------------------------------------------------------
    state_reg: str | None = None
    state_slot: str | None = None
    state_var_display: str | None = None
    raw_state_targets: dict[int, int] = {}

    if dispatcher is not None:
        # Walk switch-chain starting at dispatcher
        queue: list[int] = [dispatcher]
        visited_sw: set[int] = set()
        reg_votes: Counter[str] = Counter()
        slot_votes: Counter[str] = Counter()
        switch_matches_by_block: dict[int, list[tuple[str | None, str | None, int, int | None]]] = {}

        # Check if pre-dispatchers reload a stack slot
        for pre in pre_dispatchers:
            _, pre_slot = _analyze_switch_block(block_map[pre], adj)
            if pre_slot is not None:
                slot_votes[pre_slot] += 2

        while queue:
            cur = queue.pop(0)
            if cur in visited_sw or cur not in block_map:
                continue
            blk = block_map[cur]
            if cur != dispatcher and not _is_switch_chain_block(blk, state_reg, state_slot):
                continue
            visited_sw.add(cur)
            matches, reloaded_slot = _analyze_switch_block(blk, adj)
            if reloaded_slot is not None:
                slot_votes[reloaded_slot] += 2
            if matches:
                dispatcher_blocks.add(cur)
                switch_matches_by_block[cur] = matches
                for s_reg, s_slot, _, _ in matches:
                    if s_reg is not None:
                        reg_votes[s_reg] += 1
                    if s_slot is not None:
                        slot_votes[s_slot] += 1
                # Continue exploring switch-chain children
                for nxt in adj[cur]:
                    if nxt not in visited_sw and nxt not in pre_dispatchers:
                        queue.append(nxt)
            elif cur == dispatcher:
                dispatcher_blocks.add(cur)

        if reg_votes:
            state_reg = reg_votes.most_common(1)[0][0]
        if slot_votes:
            state_slot = slot_votes.most_common(1)[0][0]

        # If state_reg wasn't found in switch chain, this isn't a CFF dispatcher
        if state_reg is None and state_slot is None:
            dispatcher = None
            pre_dispatchers.clear()
            dispatcher_blocks.clear()
        else:
            # Build state_const -> target block address mapping
            for matches in switch_matches_by_block.values():
                for s_reg, s_slot, const_v, eq_target in matches:
                    if eq_target is None:
                        continue
                    if state_reg is not None and s_reg != state_reg:
                        continue
                    raw_state_targets[const_v & _MASK32] = eq_target

            if state_slot is not None:
                state_var_display = state_slot
            elif state_reg is not None:
                state_var_display = _display_reg_name(
                    state_reg,
                    [block_map[a] for a in sorted(dispatcher_blocks)],
                )

    skeleton_addrs = dispatcher_blocks | pre_dispatchers

    # ------------------------------------------------------------------
    # Step (c) & (d) & (e): Local Evaluation, Real Block Extraction, Edge Recovery
    # ------------------------------------------------------------------
    eval_by_addr: dict[int, _BlockEvalResult] = {}
    for addr in ordered_addrs:
        if addr in skeleton_addrs:
            continue
        eval_by_addr[addr] = _eval_block_local(
            block_map[addr],
            state_reg,
            state_slot,
            guards,
            adj,
        )

    # Identify pure state-assignment glue blocks (non-entry split-edge blocks)
    glue_state_map: dict[int, int] = {}
    for addr in ordered_addrs:
        if addr in skeleton_addrs or addr == entry_addr:
            continue
        ev = eval_by_addr[addr]
        if _is_pure_state_glue_block(block_map[addr], ev, skeleton_addrs, adj):
            assert isinstance(ev.state_value, int)
            glue_state_map[addr] = ev.state_value & _MASK32

    excluded_addrs = skeleton_addrs | set(glue_state_map.keys())

    # Resolve state_map targets through any single-successor trampoline glue blocks
    state_map: dict[int, int] = {}
    for const_v, raw_dst in raw_state_targets.items():
        cur_dst = raw_dst
        seen_tramp: set[int] = set()
        while (
            cur_dst in glue_state_map
            and cur_dst not in seen_tramp
        ):
            seen_tramp.add(cur_dst)
            next_state = glue_state_map[cur_dst]
            if next_state in raw_state_targets:
                cur_dst = raw_state_targets[next_state]
            else:
                break
        if cur_dst not in skeleton_addrs:
            state_map[const_v] = cur_dst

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

    # Helper to resolve a target state constant to a Real Block
    def _emit_state_edge(
        src: int,
        state_val: int | None,
        *,
        is_conditional: bool,
        condition: str | None = None,
        force_bcf_pruned: bool = False,
    ) -> Edge:
        if state_val is not None and (state_val & _MASK32) in state_map:
            dst = state_map[state_val & _MASK32]
            if force_bcf_pruned:
                return Edge(
                    src=src,
                    dst=dst,
                    status="bcf_pruned",
                    condition=condition,
                    state_value=state_val & _MASK32,
                    reason="zero_write_bss_guard",
                )
            return Edge(
                src=src,
                dst=dst,
                status="conditional" if is_conditional else "resolved",
                condition=condition,
                state_value=state_val & _MASK32,
            )
        return Edge(
            src=src,
            dst=None,
            status="unknown",
            condition=condition,
            state_value=(state_val & _MASK32) if state_val is not None else None,
            reason=(
                "unmapped_state_constant"
                if state_val is not None
                else "unresolved_dynamic_state"
            ),
        )

    # Recover edges for each Real Block
    recovered_edges: list[Edge] = []
    for rb in real_blocks:
        addr = rb.address
        blk = block_map[addr]
        ev = eval_by_addr[addr]
        succs = adj[addr]

        # Case 1: Block has a BCF-folded conditional branch (not via CSEL)
        if ev.bcf_live_dst is not None and ev.bcf_dead_dst is not None:
            # Resolve live destination (through glue block if needed)
            live_dst = ev.bcf_live_dst
            if live_dst in glue_state_map and glue_state_map[live_dst] in state_map:
                live_dst = state_map[glue_state_map[live_dst]]
            recovered_edges.append(
                Edge(
                    src=addr,
                    dst=live_dst,
                    status="resolved",
                    condition=None,
                    reason="bcf_folded",
                )
            )
            dead_dst = ev.bcf_dead_dst
            if dead_dst in glue_state_map and glue_state_map[dead_dst] in state_map:
                dead_dst = state_map[glue_state_map[dead_dst]]
            recovered_edges.append(
                Edge(
                    src=addr,
                    dst=dead_dst,
                    status="bcf_pruned",
                    condition=ev.bcf_dead_cond,
                    reason=f"zero_write_bss_guard:0x{ev.bcf_guard_addr:x}"
                    if ev.bcf_guard_addr is not None
                    else "zero_write_bss_guard",
                )
            )
            continue

        # Case 2: Block routes back to dispatcher / pre-dispatcher (CFF edge)
        goes_to_skeleton = bool(succs) and all(s in skeleton_addrs for s in succs)
        if goes_to_skeleton and dispatcher is not None:
            sv = ev.state_value
            if isinstance(sv, _CondState):
                # Check if BCF guard folded this CSEL
                if ev.bcf_cond_result is not None:
                    live_val = sv.true_val if ev.bcf_cond_result else sv.false_val
                    dead_val = sv.false_val if ev.bcf_cond_result else sv.true_val
                    dead_cond = _negate_cond(sv.condition) if ev.bcf_cond_result else sv.condition
                    recovered_edges.append(
                        _emit_state_edge(addr, live_val, is_conditional=False)
                    )
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            dead_val,
                            is_conditional=True,
                            condition=dead_cond,
                            force_bcf_pruned=True,
                        )
                    )
                else:
                    recovered_edges.append(
                        _emit_state_edge(
                            addr, sv.true_val, is_conditional=True, condition=sv.condition
                        )
                    )
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            sv.false_val,
                            is_conditional=True,
                            condition=_negate_cond(sv.condition),
                        )
                    )
            elif isinstance(sv, int):
                recovered_edges.append(
                    _emit_state_edge(addr, sv, is_conditional=False)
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
                    )
                )
            continue

        # Case 3: Block branches to pure state-assignment glue blocks or direct real blocks
        if not succs:
            continue

        if len(succs) == 1:
            dst = succs[0]
            if dst in glue_state_map:
                recovered_edges.append(
                    _emit_state_edge(addr, glue_state_map[dst], is_conditional=False)
                )
            elif dst not in skeleton_addrs:
                recovered_edges.append(Edge(src=addr, dst=dst, status="resolved"))
            else:
                recovered_edges.append(
                    Edge(
                        src=addr,
                        dst=None,
                        status="unknown",
                        reason="unresolved_skeleton_target",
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
                    recovered_edges.append(
                        _emit_state_edge(
                            addr,
                            glue_state_map[dst],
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
                        )
                    )

    # Recover indirect-branch encrypted jump tables (ARM64 BR / ARM32 BX)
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
    )

    # Merge recovered indirect-branch edges (deduplicating against existing edges)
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
    """Simplify a linear Mixed Boolean-Arithmetic (MBA) expression over ``k <= 3`` variables.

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
    if k > 3:
        raise ValueError(
            f"Linear MBA truth-table simplifier supports at most 3 variables, got {k}: {variables}"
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


def scan_function_mba(
    blocks: Sequence[BasicBlockNode],
    *,
    max_sites: int = 64,
) -> dict[str, Any]:
    """Scan a function's basic blocks for linear MBA instruction sequences and simplify them.

    Tracks lightweight symbolic bitwise/arithmetic expressions per basic block
    (supporting ARM64 ``EOR``/``AND``/``ORR``/``BIC``/``ORN``/``EON``/``MVN``/``NEG``/
    ``ADD``/``SUB``/``LSL`` and x86 equivalents), verifies candidates with
    :func:`simplify_linear_mba`, and returns strictly simplified sites.
    """
    total_insns = 0
    sites: list[dict[str, Any]] = []
    cap = max(1, min(int(max_sites), 256))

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
            cr = _canon_reg(tok)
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
                dst_reg = _canon_reg(ops[0])
                if dst_reg is not None:
                    src_s = _get_operand_sym(ops[1], insn.address)
                    if src_s is not None and src_s.op_count <= 16:
                        sym[dst_reg] = src_s
                    else:
                        sym.pop(dst_reg, None)
                continue

            if mn in ("MVN", "NOT") and len(ops) >= 1:
                dst_reg = _canon_reg(ops[0])
                src_tok = ops[1] if len(ops) >= 2 else ops[0]
                src_s = _get_operand_sym(src_tok, insn.address)
                if dst_reg is not None and src_s is not None and src_s.op_count < 16:
                    new_sym = _SymExpr(
                        expr=f"(~{src_s.expr})",
                        variables=src_s.variables,
                        op_count=src_s.op_count + 1,
                        start_addr=src_s.start_addr,
                        has_bitwise=True,
                    )

            elif mn in ("NEG", "NEGS") and len(ops) >= 1:
                dst_reg = _canon_reg(ops[0])
                src_tok = ops[1] if len(ops) >= 2 else ops[0]
                src_s = _get_operand_sym(src_tok, insn.address)
                if dst_reg is not None and src_s is not None and src_s.op_count < 16:
                    new_sym = _SymExpr(
                        expr=f"(-{src_s.expr})",
                        variables=src_s.variables,
                        op_count=src_s.op_count + 1,
                        start_addr=src_s.start_addr,
                        has_bitwise=src_s.has_bitwise,
                    )

            elif mn in ("LSL", "SHL") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0])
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
                dst_reg = _canon_reg(ops[0])
                if len(ops) >= 3:
                    lhs_tok, rhs_tok = ops[1], ops[2]
                    shift = _parse_shift(ops, 3)
                else:
                    lhs_tok, rhs_tok = ops[0], ops[1]
                    shift = 0

                lhs_s = _get_operand_sym(lhs_tok, insn.address)
                rhs_s = _get_operand_sym(rhs_tok, insn.address)
                if (
                    dst_reg is not None
                    and lhs_s is not None
                    and rhs_s is not None
                    and (lhs_s.op_count + rhs_s.op_count) < 16
                ):
                    combined_vars = lhs_s.variables | rhs_s.variables
                    if len(combined_vars) <= 3:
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
                            # Only linear if at least one side is a constant
                            if not lhs_s.variables or not rhs_s.variables:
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
                    inv_reg = _canon_reg(ops[0])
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
                and 1 <= len(new_sym.variables) <= 3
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
