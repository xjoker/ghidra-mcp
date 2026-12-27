"""Read-only OLLVM CFF/BCF skeleton stripper & fast linear MBA simplifier."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import operator
import re
from typing import Any

_MASK32, _MASK64, _SIGN64, _MOD64 = 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 1 << 63, 1 << 64

_HEX_RE = re.compile(r"(?:^|[^0-9a-zA-Z_])#?(-?0[xX][0-9a-fA-F]+)(?:$|[^0-9a-fA-F])")
_PLAIN_INT_RE = re.compile(r"^#?(-?(?:0[xX][0-9a-fA-F]+|\d+))$")
_DAT_ADDR_RE = re.compile(r"\b(?:DAT|LAB|FUN|PTR)_([0-9a-fA-F]{4,16})\b")
_ARM_REG_RE = re.compile(r"^([wx])(\d{1,2}|zr)$", re.IGNORECASE)
_ARM32_REG_RE = re.compile(r"^r(\d{1,2})$", re.IGNORECASE)
_STACK_SLOT_RE = re.compile(
    r"^\[\s*(sp|x29|fp|rbp|rsp|ebp|esp)\s*(?:,\s*#?(-?(?:0x[0-9a-fA-F]+|\d+))|([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]$",
    re.IGNORECASE,
)
_OPERAND_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_CALL_MNEMONICS = frozenset({"BL", "BLR", "BLRAA", "BLRAB", "BLX", "CALL"})
_RET_MNEMONICS = frozenset({"RET", "RETAA", "RETAB", "RETN"})
_UNCOND_BRANCH_MNEMONICS = frozenset({"B", "B.W", "JMP"})
_INDIRECT_BRANCH_MNEMONICS = frozenset({"BR", "BRAA", "BRAB", "BRAAZ", "BRABZ", "TBB", "TBH"})
_PAC_MNEMONICS = frozenset({
    "AUTIA", "AUTIB", "AUTIASP", "AUTIBSP", "AUTIAZ", "AUTIBZ", "AUTIZA", "AUTIZB",
    "AUTDA", "AUTDB", "AUTDZA", "AUTDZB", "PACIA", "PACIB", "PACIASP", "PACIBSP",
    "PACIAZ", "PACIBZ", "PACIZA", "PACIZB", "PACDA", "PACDB", "PACDZA", "PACDZB",
    "XPACI", "XPACD", "XPACLRI",
})
_NOP_MNEMONICS = frozenset({"NOP", "HINT", "BTI"})
_CMP_MNEMONICS = frozenset({"CMP", "CMN", "SUBS", "ADDS", "TST", "ANDS", "TEST", "TEQ"})
_FLAG_SETTING_MNEMONICS = _CMP_MNEMONICS | frozenset(
    {"BICS", "NEGS", "NGCS", "CCMP", "CCMN", "FCMP", "FCMPE", "RSBS", "ADCS", "SBCS"}
)
_LOAD_MNEMONICS = frozenset(
    {"LDR", "LDRB", "LDRH", "LDRSW", "LDRSB", "LDRSH", "LDUR", "LDP", "LDAR", "LDAXR", "LDR.W", "LDRB.W", "LDRH.W"}
)
_STORE_MNEMONICS = frozenset({"STR", "STRB", "STRH", "STUR", "STP", "STLR", "STXR", "STR.W"})
_ALL_STORE_MNEMONICS = _STORE_MNEMONICS | frozenset(
    {
        "STNP", "STGP", "STLUR", "STLXR", "STXP", "STLXP", "STTR", "STTRB", "STTRH",
        "STRB.W", "STRH.W", "STADD", "STADDB", "STADDH", "STCLR", "STEOR", "STSET",
        "SWP", "SWPB", "SWPH", "CAS", "CASB", "CASH", "CASP",
    }
)
_RMW_DST_MNEMONICS = frozenset({"MOVK", "BFI", "BFXIL", "BFM", "INS"})
_NON_WRITE_MNEMONICS = _UNCOND_BRANCH_MNEMONICS | _RET_MNEMONICS | _STORE_MNEMONICS | _CMP_MNEMONICS | _FLAG_SETTING_MNEMONICS | frozenset({"CBZ", "CBNZ", "TBZ", "TBNZ"})
_STACK_BASES = frozenset({"sp", "x29", "fp", "rbp", "rsp", "ebp", "esp"})
_PTR_PREFIXES = ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr ")
_X86_64_REGS = frozenset({"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", *(f"r{i}" for i in range(8, 16))})
_X86_REG_MAP: dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "rdi": "rdi", "edi": "rdi", "di": "rdi",
    **{f"r{i}d": f"x86_r{i}" for i in range(8, 16)},
}
_CALLER_SAVED = {
    "arm64": frozenset([*(f"r{i}" for i in range(19)), "r30"]),
    "arm32": frozenset({"r0", "r1", "r2", "r3", "r12", "r14"}),
    "x86": frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "x86_r8", "x86_r9", "x86_r10", "x86_r11"}),
}
_CALLEE_SAVED = {"arm64": frozenset(f"r{i}" for i in range(19, 29)), "arm32": frozenset(f"r{i}" for i in range(4, 12))}

_ARM_CONDS = ("eq", "ne", "lt", "ge", "le", "gt", "lo", "hs", "cc", "cs", "ls", "hi", "mi", "pl", "vs", "vc")
_COND_PAIRS = (
    ("eq", "ne"), ("lt", "ge"), ("le", "gt"), ("lo", "hs"), ("cc", "cs"),
    ("ls", "hi"), ("mi", "pl"), ("vs", "vc"), ("z", "nz"), ("b", "ae"), ("be", "a"),
)
_COND_NEGATE: dict[str, str] = {**{a: b for a, b in _COND_PAIRS}, **{b: a for a, b in _COND_PAIRS}, "e": "ne", "l": "ge", "g": "le"}
_ARM_BCOND_ALIASES: dict[str, str] = {f"B{c.upper()}": c for c in _ARM_CONDS}
_X86_CC_ALIAS: dict[str, str] = {
    "e": "eq", "z": "eq", "ne": "ne", "nz": "ne", "l": "lt", "nge": "lt", "ge": "ge", "nl": "ge",
    "le": "le", "ng": "le", "g": "gt", "nle": "gt", "b": "lo", "nae": "lo", "c": "lo",
    "ae": "hs", "nb": "hs", "nc": "hs", "be": "ls", "na": "ls", "a": "hi", "nbe": "hi",
}
_X86_JCC_MAP: dict[str, str] = {f"J{k.upper()}": v for k, v in _X86_CC_ALIAS.items()}
_ALU_OPS: dict[str, Callable[[int, int], int]] = {
    "ADD": operator.add, "ADDS": operator.add, "SUB": operator.sub, "SUBS": operator.sub, "MUL": operator.mul,
    "AND": operator.and_, "ANDS": operator.and_, "ORR": operator.or_, "EOR": operator.xor, "XOR": operator.xor,
}
_LDR_SIZE_SIGN: dict[str, tuple[int, bool]] = {
    "LDRB": (1, False), "LDRSB": (1, True), "LDRH": (2, False), "LDRSH": (2, True), "LDRSW": (4, True),
}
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
        ops = ", ".join(self.operands) if isinstance(self.operands, (tuple, list)) else str(self.operands)
        return f"{self.mnemonic} {ops}".strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}", "mnemonic": self.mnemonic,
            "operands": list(self.operands) if isinstance(self.operands, (tuple, list)) else self.operands,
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
    status: str
    condition: str | None = None
    state_value: int | None = None
    reason: str | None = None
    origin: str = "ghidra_listing"
    evidence: str = "observed"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "src": f"0x{self.src:x}", "dst": f"0x{self.dst:x}" if self.dst is not None else None,
            "status": self.status, "condition": self.condition, "origin": self.origin, "evidence": self.evidence,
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
            "address": f"0x{self.address:x}", "end_address": f"0x{self.end_address:x}",
            "instructions": [i.display_text() for i in self.instructions],
            "stripped_count": len(self.stripped_instructions),
            "original_instruction_count": self.original_instruction_count,
        }


@dataclass(frozen=True, slots=True)
class IndirectBranchSite:
    """Recovered indirect-branch jump table site."""

    br_addr: int
    block_addr: int
    target_reg: str
    table_base: int | None
    magic: int | None
    op: str | None
    resolved_targets: tuple[int, ...] = ()
    offsets: tuple[int, ...] = ()
    advisory: bool = False
    unresolved_reason: str | None = None
    chained_fixup_decoded: bool = False
    status: str = ""

    @property
    def effective_status(self) -> str:
        if self.status:
            return self.status
        if not self.resolved_targets:
            return "unresolved"
        if self.advisory or self.chained_fixup_decoded or self.table_base is None:
            return "partial"
        return "proved_complete"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "br_addr": f"0x{self.br_addr:x}", "block_addr": f"0x{self.block_addr:x}",
            "target_reg": self.target_reg,
            "table_base": f"0x{self.table_base:x}" if self.table_base is not None else None,
            "magic": f"0x{self.magic:x}" if self.magic is not None else None, "op": self.op,
            "resolved_targets": [f"0x{t:x}" for t in self.resolved_targets],
            "offsets": [f"0x{o:x}" for o in self.offsets],
            "advisory": self.advisory, "chained_fixup_decoded": self.chained_fixup_decoded,
            "status": self.effective_status,
        }
        if self.unresolved_reason is not None:
            out["unresolved_reason"] = self.unresolved_reason
        return out


@dataclass(frozen=True, slots=True)
class DispatcherInfo:
    """Summary of a single recovered CFF dispatcher SCC."""

    address: int
    state_var: str | None
    state_storage: str
    case_count: int
    recovered_edges: int
    pre_dispatchers: tuple[int, ...] = ()
    dispatcher_blocks: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": f"0x{self.address:x}", "state_var": self.state_var,
            "state_storage": self.state_storage, "case_count": self.case_count,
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
        return {
            "total": len(self.recovered_edges),
            "by_status": dict(sorted(Counter(e.status for e in self.recovered_edges).items())),
            "by_origin": dict(sorted(Counter(e.origin for e in self.recovered_edges).items())),
            "by_evidence": dict(sorted(Counter(e.evidence for e in self.recovered_edges).items())),
        }

    def _next_step_hint(self) -> str:
        if unresolved := [s for s in self.indirect_branches if not s.resolved_targets]:
            addrs = ", ".join(f"0x{s.br_addr:x}" for s in unresolved[:4])
            return f"{len(unresolved)} indirect branch site(s) unresolved statically ({addrs}); use dynamic emulation trace or targeted disassembly on those sites."
        if self.dispatcher is not None:
            head = f"Recovered {self.dispatchers_found} CFF dispatchers (primary at 0x{self.dispatcher:x})" if self.dispatchers_found > 1 else f"Recovered CFF dispatcher at 0x{self.dispatcher:x}"
            return f"{head} with {len(self.real_blocks)} real blocks; pass include_details=True for full real_blocks and Mermaid CFG."
        if self.indirect_branches:
            return f"Recovered {len(self.indirect_branches)} indirect jump-table site(s); pass include_details=True for full real_blocks and Mermaid CFG."
        return "No OLLVM CFF/indirect-table obfuscation detected; standard decompile or disassembly is safe."

    def to_dict(self, *, compact: bool = False, max_compact_edges: int = 64) -> dict[str, Any]:
        base: dict[str, Any] = {
            "dispatcher": f"0x{self.dispatcher:x}" if self.dispatcher is not None else None,
            "dispatchers_found": self.dispatchers_found, "dispatchers": [d.to_dict() for d in self.dispatchers],
            "pre_dispatchers": [f"0x{a:x}" for a in self.pre_dispatchers],
            "dispatcher_blocks": [f"0x{a:x}" for a in self.dispatcher_blocks],
            "state_var": self.state_var, "state_storage_kinds": list(self.state_storage_kinds),
            "edge_summary": self._edge_summary(), "indirect_branches": [s.to_dict() for s in self.indirect_branches],
            "obfuscation_pattern": self.obfuscation_pattern, "evidence_level": "static_cfg_recovery",
            "original_block_count": self.original_block_count, "real_block_count": len(self.real_blocks),
            "original_instruction_count": self.original_instruction_count,
            "retained_instruction_count": self.retained_instruction_count,
            "compression_ratio": self.compression_ratio, "next_step_hint": self._next_step_hint(),
        }
        if compact:
            cap = max(1, int(max_compact_edges))
            base.update(state_count=len(self.state_map), recovered_edges=[e.to_dict() for e in self.recovered_edges[:cap]], recovered_edges_truncated=len(self.recovered_edges) > cap, real_blocks_omitted=True, include_details=False, mermaid="")
        else:
            base.update(state_map={f"0x{k & _MASK64:x}": f"0x{v:x}" for k, v in sorted(self.state_map.items())}, real_blocks=[b.to_dict() for b in self.real_blocks], recovered_edges=[e.to_dict() for e in self.recovered_edges], include_details=True, mermaid=self.mermaid)
        return base


@dataclass(frozen=True, slots=True)
class _CondState:
    true_val: int | None
    false_val: int | None
    condition: str
    taken: bool | None = None


@dataclass(frozen=True, slots=True)
class _BcfFlags:
    kind: str
    lhs: int
    rhs: int
    guards: frozenset[int]
    bit_width: int = 32


@dataclass(slots=True)
class _BlockEvalResult:
    state_value: int | _CondState | None
    state_written: bool
    state_write_indices: set[int]
    bcf_live_dst: int | None
    bcf_dead_dst: int | None
    bcf_dead_cond: str | None
    bcf_guard_addr: int | None
    bcf_guards: frozenset[int] = frozenset()
    state_guards: frozenset[int] = frozenset()


_RMW_PREFIXES = ("SWP", "CAS", "LDADD", "LDCLR", "LDEOR", "LDSET", "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN")
_FP_WIDTH = {"q": 16, "d": 8, "s": 4, "h": 2, "b": 1}
_FP_REG_RE = re.compile(r"^([qdshb])\d{1,2}$", re.IGNORECASE)
_SLOT_KEY_RE = re.compile(r"^stack:(\w+)([+-])0x([0-9a-f]+)$")
_PAIR_LOAD_MNEMONICS = frozenset({"LDP", "LDPSW", "LDNP", "LDXP", "LDAXP"})
_X86_FLAG_ALU = frozenset({"ADD", "SUB", "AND", "OR", "ORR", "XOR", "EOR", "INC", "DEC", "SHL", "SHR", "NEG"})


def _is_arm_store(mn: str, arch: str) -> bool:
    return arch != "x86" and mn.startswith(("ST", *_RMW_PREFIXES))


def _mem_operand_index(ops: list[str]) -> int:
    return next((i for i, tok in enumerate(ops) if _is_mem_operand(tok)), len(ops) - 1)


def _store_result_regs(mn: str, ops: list[str]) -> list[str]:
    if mn.startswith(("STXR", "STLXR", "STXP", "STLXP")):
        return ops[:1]
    return ops[:_mem_operand_index(ops)] if mn.startswith(_RMW_PREFIXES) else []


def _writeback_base(ops: list[str]) -> str | None:
    for i, tok in enumerate(ops):
        s = tok.strip()
        if s.startswith("[") and (s.endswith("!") or i + 1 < len(ops)):
            return s[1:].split(",")[0].rstrip("]! ").strip().lower()
    return None


def _lsl_operand(value: Any, ops: list[str], idx: int, mask: int) -> int | None:
    """Apply an optional LSL; any other shift/extend modifier is treated as unknown."""
    if not isinstance(value, int):
        return None
    if idx >= len(ops):
        return value
    sh = _parse_shift(ops, idx) if ops[idx].strip().upper().startswith("LSL") else None
    return None if sh is None else (value << sh) & mask


def _slot_pos(key: str) -> tuple[str, int] | None:
    if (m := _SLOT_KEY_RE.match(key)) is None:
        return None
    return m.group(1), int(m.group(3), 16) * (-1 if m.group(2) == "-" else 1)


def _coerce_instruction(raw: Any) -> InstructionNode:
    if isinstance(raw, InstructionNode):
        return raw
    get = raw.get if isinstance(raw, dict) else lambda k, d=None: getattr(raw, k, d)
    rm, rp = get("operand_meta"), get("pcode_ops")
    return InstructionNode(
        int(get("address", 0)), str(get("mnemonic", "")), get("operands", ""), str(get("text", "")),
        tuple(rm) if isinstance(rm, (list, tuple)) else (),
        tuple(str(p) for p in rp) if isinstance(rp, (list, tuple)) else (),
    )


def _insn_operands(insn: InstructionNode) -> list[str]:
    if insn.operand_meta and (parts := [str(m.get("repr", "")).strip() for m in insn.operand_meta if isinstance(m, dict) and str(m.get("repr", "")).strip()]):
        return parts
    return _split_operands(insn.operands)


def _insn_operand_meta(insn: InstructionNode, idx: int) -> dict[str, Any] | None:
    if insn.operand_meta and 0 <= idx < len(insn.operand_meta) and isinstance(item := insn.operand_meta[idx], dict):
        return item
    return None


def _insn_operand_scalar(insn: InstructionNode, idx: int, token: str) -> int | None:
    if (meta := _insn_operand_meta(insn, idx)) is not None and not (meta.get("regs") or ()):
        sc = meta.get("scalars") or ()
        if len(sc) == 1 and isinstance(sc[0], int) and not isinstance(sc[0], bool):
            return int(sc[0])
    return _parse_int(token)


def _insn_operand_is_64bit(insn: InstructionNode, idx: int, token: str) -> bool:
    if (meta := _insn_operand_meta(insn, idx)) is not None and isinstance(rb := meta.get("reg_bits"), dict) and rb:
        return any(isinstance(b, int) and b >= 64 for b in rb.values())
    return _is_64bit_reg(token)


def _split_operands(operands: str | Sequence[str]) -> list[str]:
    if isinstance(operands, (tuple, list)):
        return [s for item in operands if (s := str(item).strip())]
    text = str(operands).strip()
    if not text:
        return []
    out, cur, depth = [], [], 0
    for ch in text:
        if ch in "[({":
            depth += 1
            cur.append(ch)
        elif ch in "])}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            if tok := "".join(cur).strip():
                out.append(tok)
            cur = []
        else:
            cur.append(ch)
    if tail := "".join(cur).strip():
        out.append(tail)
    return out


def _strip_ptr_prefix(token: str) -> str:
    s = token.strip()
    low = s.lower()
    for p in _PTR_PREFIXES:
        if low.startswith(p):
            return s[len(p) :].strip()
    return s


def _is_mem_operand(token: str) -> bool:
    return token.strip().startswith("[") or "ptr [" in token.lower()


def _parse_int(token: str) -> int | None:
    s = token.strip()
    if s.startswith("="):
        s = s[1:].strip()
    if (m := _PLAIN_INT_RE.match(s)) is None:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _parse_addr_token(token: str) -> int | None:
    if (val := _parse_int(token)) is not None:
        return val
    return int(m.group(1), 16) if (m := _DAT_ADDR_RE.search(token)) is not None else None


def _parse_shift(ops: list[str], start_idx: int) -> int | None:
    if start_idx >= len(ops):
        return 0
    if len(ops) - start_idx > 1:
        return None
    raw = ops[start_idx].strip()
    if not raw:
        return 0
    up = raw.upper()
    if up.startswith("LSL"):
        rest = raw[3:].strip()
        if rest and (v := _parse_int(rest)) is not None and 0 <= v <= 63:
            return v
        return None
    for kw in ("UXTW", "SXTW", "SXTX", "UXTX"):
        if up.startswith(kw):
            rest = raw[len(kw) :].strip()
            if not rest:
                return 0
            if (v := _parse_int(rest)) is not None and 0 <= v <= 4:
                return v
            return None
    return None


def _detect_arch(blocks: Sequence[BasicBlockNode]) -> str:
    arm64 = arm32 = x86 = seen = 0
    arm64_mns = _PAC_MNEMONICS | {"ADRP", "CSEL", "CSINC", "CSINV", "CSNEG", "CSET", "BR", "BRAA", "BRAB", "BRAAZ", "BRABZ", "CBZ", "CBNZ", "TBZ", "TBNZ", "MOVZ", "MOVK", "STP", "LDP"}
    x86_regs = {"eax", "rax", "ebx", "rbx", "ecx", "rcx", "edx", "rdx", "rsi", "rdi", "rbp", "rsp"}
    for blk in blocks:
        for raw in blk.instructions:
            insn = _coerce_instruction(raw)
            mn = insn.mnemonic.upper()
            seen += 1
            if mn in arm64_mns:
                arm64 += 2
            elif mn in {"BX", "BLX", "TBB", "TBH", "MOVW", "MOVT"}:
                arm32 += 2
            elif mn in ("JMP", "CALL", "RETN") or mn in _X86_JCC_MAP or mn.startswith("CMOV"):
                x86 += 2
            for op in _split_operands(insn.operands):
                low = op.strip().lower()
                if _ARM_REG_RE.match(low):
                    arm64 += 1
                elif low in x86_regs:
                    x86 += 1
                elif (_ARM32_REG_RE.match(low) and int(low[1:]) <= 7) or low in ("lr", "pc", "ip"):
                    arm32 += 1
            if seen >= 200:
                break
        if seen >= 200:
            break
    if arm32 > arm64 and arm32 >= x86:
        return "arm32"
    return "x86" if (x86 > arm64 and x86 > arm32) else "arm64"


def _is_64bit_arm_reg(token: str) -> bool:
    s = token.strip().lower()
    return s.startswith("x") and len(s) >= 2 and (s[1:].isdigit() or s == "xzr")


def _is_64bit_reg(token: str) -> bool:
    s = token.strip().lower()
    return _is_64bit_arm_reg(s) or s in _X86_64_REGS


def _canon_reg(token: str, *, arch: str = "arm64") -> str | None:
    s = token.strip().lower()
    if not s or s[0] in "#[":
        return None
    if m := _ARM_REG_RE.match(s):
        return "zr" if m.group(2) == "zr" else f"r{int(m.group(2))}"
    if (m32 := _ARM32_REG_RE.match(s)) and 0 <= (idx := int(m32.group(1))) <= 15:
        return f"x86_r{idx}" if (arch == "x86" and idx >= 8) else f"r{idx}"
    if arch != "x86" and s in ("ip", "lr", "pc"):
        return {"ip": "r12", "lr": "r14", "pc": "r15"}[s]
    return _X86_REG_MAP.get(s)


def _is_zero_reg(token: str) -> bool:
    return token.strip().lower() in ("wzr", "xzr")


def _format_stack_slot(base: str, off: int) -> tuple[str, str]:
    nb = "fp" if base in ("x29", "fp") else base
    return (f"stack:{nb}-0x{-off:x}", f"[{base}, #-0x{-off:x}]") if off < 0 else (f"stack:{nb}+0x{off:x}", f"[{base}, #0x{off:x}]")


def _canon_stack_slot_parts(token: str) -> tuple[str, int] | None:
    if (m := _STACK_SLOT_RE.match(_strip_ptr_prefix(token))) is None:
        return None
    base = m.group(1).lower()
    if m.group(2) is not None:
        off = int(m.group(2), 0)
    elif m.group(3) is not None and m.group(4) is not None:
        off = (-1 if m.group(3) == "-" else 1) * int(m.group(4), 0)
    else:
        off = 0
    return base, off


def _canon_stack_slot(token: str) -> str | None:
    return _format_stack_slot(*p)[1] if (p := _canon_stack_slot_parts(token)) is not None else None


def _canonical_stack_slot_key(token: str) -> str | None:
    s = token.strip().lower()
    if s.startswith("stack:"):
        return s
    return _format_stack_slot(*p)[0] if (p := _canon_stack_slot_parts(token)) is not None else None


def _insn_operand_stack_slot(insn: InstructionNode, idx: int, token: str) -> tuple[str | None, str | None]:
    if (meta := _insn_operand_meta(insn, idx)) is not None:
        if isinstance(exp := meta.get("stack_slot"), str) and exp.strip() and (key := _canonical_stack_slot_key(exp)) is not None:
            return key, _canon_stack_slot(token) or exp.strip()
        regs = [str(r).strip().lower() for r in (meta.get("regs") or ()) if str(r).strip()]
        scalars = [int(v) for v in (meta.get("scalars") or ()) if isinstance(v, int) and not isinstance(v, bool)]
        if len(regs) == 1 and regs[0] in _STACK_BASES:
            off = scalars[0] if scalars else 0
            return _format_stack_slot(regs[0], off - _MOD64 if off >= _SIGN64 else off)
    return _format_stack_slot(*p) if (p := _canon_stack_slot_parts(token)) is not None else (None, None)


def _extract_cond_branch(mnemonic: str) -> str | None:
    up = mnemonic.strip().upper()
    if up.startswith("B."):
        return c if (c := up[2:].lower()) in _COND_NEGATE else None
    return _ARM_BCOND_ALIASES.get(up) or _X86_JCC_MAP.get(up)


def _extract_cmov_cond(mnemonic: str) -> str | None:
    up = mnemonic.strip().upper()
    if not up.startswith("CMOV") or len(up) <= 4:
        return None
    s = up[4:].lower()
    return _X86_CC_ALIAS.get(s, s if s in _COND_NEGATE else None)


def _negate_cond(cond: str | None) -> str | None:
    return None if cond is None else _COND_NEGATE.get(cond.lower(), f"!{cond}")


def _eval_cond(cond: str, flags: _BcfFlags) -> bool | None:
    c = cond.lower()
    mask, sb, mod = (_MASK64, _SIGN64, _MOD64) if flags.bit_width == 64 else (_MASK32, 0x80000000, 0x100000000)
    if flags.kind == "tst":
        v = flags.lhs & mask
        return {"eq": v == 0, "e": v == 0, "z": v == 0, "ne": v != 0, "nz": v != 0, "mi": (v & sb) != 0, "pl": (v & sb) == 0}.get(c)
    au, bu = flags.lhs & mask, flags.rhs & mask
    a_s, b_s = (au - mod if au & sb else au), (bu - mod if bu & sb else bu)
    diff = (au - bu) & mask
    return {
        "eq": au == bu, "e": au == bu, "z": au == bu, "ne": au != bu, "nz": au != bu,
        "lt": a_s < b_s, "l": a_s < b_s, "le": a_s <= b_s, "gt": a_s > b_s, "g": a_s > b_s, "ge": a_s >= b_s,
        "lo": au < bu, "cc": au < bu, "b": au < bu, "ls": au <= bu, "be": au <= bu,
        "hi": au > bu, "a": au > bu, "hs": au >= bu, "cs": au >= bu, "ae": au >= bu,
        "mi": (diff & sb) != 0, "pl": (diff & sb) == 0,
    }.get(c)


def _parse_branch_target(insn: InstructionNode, successors: Sequence[int]) -> int | None:
    if not (ops := _split_operands(insn.operands)):
        return None
    if (target := _parse_addr_token(ops[-1])) is not None:
        return target
    return successors[0] if len(successors) == 1 else None


def _parse_indexed_mem_operand(operand: str, *, arch: str = "arm64") -> tuple[str | None, str | None, int | None, int | None]:
    s = _strip_ptr_prefix(operand).rstrip("! ")
    if not (s.startswith("[") and s.endswith("]")):
        return None, None, None, 0
    parts = [p.strip() for p in s[1:-1].split(",") if p.strip()]
    if not parts or (base := _canon_reg(parts[0], arch=arch)) is None:
        return None, None, None, 0
    if len(parts) == 1:
        return base, None, 0, 0
    if (imm := _parse_int(parts[1])) is not None:
        return base, None, imm, 0
    if (idx_reg := _canon_reg(parts[1], arch=arch)) is None:
        return base, None, None, 0
    shift: int | None = 0
    if len(parts) >= 3:
        shift = None
        if len(parts) == 3:
            raw_ext = parts[2].strip()
            up_ext = raw_ext.upper()
            for kw in ("LSL", "SXTW", "UXTW", "SXTX", "UXTX"):
                if up_ext.startswith(kw):
                    rest = raw_ext[len(kw) :].strip()
                    if not rest:
                        shift = 0 if kw != "LSL" else None
                    elif (ps := _parse_int(rest)) is not None and 0 <= ps <= 4:
                        shift = ps
                    break
    return base, idx_reg, None, shift


def _eval_movk(cur: int, imm: int, shift: int, mask: int) -> int:
    return ((cur & ((~(0xFFFF << shift)) & mask)) | ((imm & 0xFFFF) << shift)) & mask


def _eval_csel_pair(
    mn: str, ops: list[str], reg_vals: dict[str, int | _CondState], arch: str
) -> tuple[int | None, int | None, str, str | None, str | None]:
    rn, rm, cond = _canon_reg(ops[1], arch=arch), _canon_reg(ops[2], arch=arch), ops[3].strip().lower()
    mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
    vt = 0 if _is_zero_reg(ops[1]) else (reg_vals.get(rn) if rn else None)
    vf = 0 if _is_zero_reg(ops[2]) else (reg_vals.get(rm) if rm else None)
    t_int, f_int = (vt if isinstance(vt, int) else None), (vf if isinstance(vf, int) else None)
    if f_int is not None and mn != "CSEL":
        f_int = ((f_int + 1) if mn == "CSINC" else ((~f_int) if mn == "CSINV" else (-f_int))) & mask
    return t_int, f_int, cond, rn, rm


def _tarjan_sccs(nodes: Sequence[int], adj: dict[int, list[int]]) -> list[list[int]]:
    idx_c, indices, lowlink, on_stack, stack, sccs = 0, {}, {}, set(), [], []
    for start in nodes:
        if start in indices:
            continue
        call_stack = [(start, 0)]
        indices[start] = lowlink[start] = idx_c
        idx_c += 1
        stack.append(start)
        on_stack.add(start)
        while call_stack:
            v, ni = call_stack[-1]
            nbrs = adj.get(v, ())
            if ni < len(nbrs):
                call_stack[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = idx_c
                    idx_c += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack and indices[w] < lowlink[v]:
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
                if call_stack and lowlink[v] < lowlink[call_stack[-1][0]]:
                    lowlink[call_stack[-1][0]] = lowlink[v]
    return sccs


def _dfs_back_edges(entry: int, adj: dict[int, list[int]], scc_set: set[int]) -> set[tuple[int, int]]:
    color: dict[int, int] = {}
    back_edges: set[tuple[int, int]] = set()
    for root in [entry, *sorted(scc_set)]:
        if color.get(root, 0) != 0:
            continue
        stack = [(root, 0)]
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
    return back_edges


def _has_business_logic_without_state(block: BasicBlockNode, state_reg: str | None = None, state_slot: str | None = None) -> bool:
    sk = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _CALL_MNEMONICS or mn in _RET_MNEMONICS:
            return True
        if mn in _STORE_MNEMONICS:
            ops = _insn_operands(insn)
            if sk is None or (_insn_operand_stack_slot(insn, len(ops) - 1, ops[-1])[0] if ops else None) != sk:
                return True
    return False


def _is_switch_chain_block(
    block: BasicBlockNode, state_reg: str | None, state_slot: str | None, *,
    candidate_regs: set[str] | None = None, candidate_slots: set[str] | None = None,
) -> bool:
    if not block.instructions:
        return False
    allowed_slots = {k for s in ([state_slot] if state_slot is not None else []) + list(candidate_slots or ()) if (k := _canonical_stack_slot_key(s)) is not None}
    allowed_regs = ({state_reg} if state_reg is not None else set()) | set(candidate_regs or ())
    has_ctrl = False
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _NOP_MNEMONICS or mn in ("MOV", "MOVZ", "MOVK", "MOVN"):
            continue
        if mn in _CALL_MNEMONICS or mn in _RET_MNEMONICS or mn in _STORE_MNEMONICS:
            return False
        if mn in _LOAD_MNEMONICS:
            ops = _insn_operands(insn)
            sk = _insn_operand_stack_slot(insn, 1, ops[1])[0] if len(ops) >= 2 else None
            if sk is not None and (sk in allowed_slots or ((dr := _canon_reg(ops[0])) is not None and (dr in allowed_regs or not allowed_slots))):
                continue
            return False
        if mn in _CMP_MNEMONICS or mn in _UNCOND_BRANCH_MNEMONICS or _extract_cond_branch(mn) is not None or mn in ("CBZ", "CBNZ", "TBZ", "TBNZ"):
            has_ctrl = True
            continue
        return False
    return has_ctrl


def _is_pre_dispatcher_glue(block: BasicBlockNode, dispatcher_addr: int, adj: dict[int, list[int]], state_slot: str | None = None) -> bool:
    if adj.get(block.address, []) != [dispatcher_addr]:
        return False
    sk = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _NOP_MNEMONICS or mn in _UNCOND_BRANCH_MNEMONICS or mn == "MOV":
            continue
        if mn in ("LDR", "LDUR"):
            ops = _insn_operands(insn)
            slot_k = _insn_operand_stack_slot(insn, 1, ops[1])[0] if len(ops) >= 2 else None
            if slot_k is not None and (sk is None or slot_k == sk):
                continue
        return False
    return True


def _analyze_switch_block(
    block: BasicBlockNode, adj: dict[int, list[int]]
) -> tuple[list[tuple[str | None, str | None, int, int | None, int]], str | None, dict[str, str]]:
    reg_consts: dict[str, int] = {}
    reg_from_slot: dict[str, str] = {}
    slot_displays: dict[str, str] = {}
    reloaded_slot: str | None = None
    last_cmp: tuple[str | None, str | None, int, int] | None = None
    last_subs_dst: dict[str, tuple[str | None, str | None, int, int]] = {}
    matches: list[tuple[str | None, str | None, int, int | None, int]] = []
    succs = adj.get(block.address, list(block.successors))

    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn, ops = insn.mnemonic.upper(), _insn_operands(insn)
        if mn in ("MOVZ", "MOV", "MOVN", "MOVK") and len(ops) >= 2 and (dst := _canon_reg(ops[0])) is not None:
            mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
            if (imm := _insn_operand_scalar(insn, 1, ops[1])) is not None:
                shift = _parse_shift(ops, 2)
                if shift is None:
                    reg_consts.pop(dst, None)
                    reg_from_slot.pop(dst, None)
                elif mn == "MOVK":
                    if dst in reg_consts:
                        reg_consts[dst] = _eval_movk(reg_consts[dst], imm, shift, mask)
                    else:
                        reg_consts.pop(dst, None)
                else:
                    reg_consts[dst] = ((~(imm << shift)) if mn == "MOVN" else (imm << shift)) & mask
                    reg_from_slot.pop(dst, None)
            elif mn in ("MOVZ", "MOV"):
                src = _canon_reg(ops[1])
                if src in reg_consts:
                    reg_consts[dst] = reg_consts[src] & mask
                else:
                    reg_consts.pop(dst, None)
                if src in reg_from_slot:
                    reg_from_slot[dst] = reg_from_slot[src]
                else:
                    reg_from_slot.pop(dst, None)
        elif mn in ("LDR", "LDUR") and len(ops) >= 2:
            dst, (sk, sdisp) = _canon_reg(ops[0]), _insn_operand_stack_slot(insn, 1, ops[1])
            if dst is not None and sk is not None:
                reg_from_slot[dst] = reloaded_slot = sk
                reg_consts.pop(dst, None)
                if sdisp is not None:
                    slot_displays.setdefault(sk, sdisp)
        elif mn in ("CMP", "CMN", "SUBS") and len(ops) >= 2:
            dst_r, i1, i2 = (_canon_reg(ops[0]), 1, 2) if (mn == "SUBS" and len(ops) >= 3) else (None, 0, 1)
            r1, r2, imm2 = _canon_reg(ops[i1]), _canon_reg(ops[i2]), _insn_operand_scalar(insn, i2, ops[i2])
            bw, mask = (64, _MASK64) if (_insn_operand_is_64bit(insn, i1, ops[i1]) or _insn_operand_is_64bit(insn, i2, ops[i2])) else (32, _MASK32)
            sr = rc = None
            last_cmp = None
            imm2 = _lsl_operand(imm2, ops, i2 + 1, mask)
            if r1 is not None and imm2 is not None:
                sr, rc = r1, imm2
            elif r1 is not None and r2 is not None and len(ops) == i2 + 1:
                if r2 in reg_consts and r1 not in reg_consts:
                    sr, rc = r1, reg_consts[r2]
                elif r1 in reg_consts and r2 not in reg_consts:
                    sr, rc = r2, reg_consts[r1]
            if sr is not None and rc is not None:
                last_cmp = (sr, reg_from_slot.get(sr), (-rc if mn == "CMN" else rc) & mask, bw)
                if dst_r is not None and dst_r != "zr":
                    last_subs_dst[dst_r] = last_cmp
        elif mn in _FLAG_SETTING_MNEMONICS:
            last_cmp = None
        elif (cond := _extract_cond_branch(mn)) is not None and last_cmp is not None:
            sr, slot, cv, bw = last_cmp
            target = _parse_branch_target(insn, succs)
            other = next((s for s in succs if s != target), None)
            matches.append((sr, slot, cv, target if cond in ("eq", "e", "z") else (other if cond in ("ne", "nz") else None), bw))
        elif mn in ("CBZ", "CBNZ") and len(ops) >= 2 and (tr := _canon_reg(ops[0])) in last_subs_dst:
            sr, slot, cv, bw = last_subs_dst[tr]
            target = _parse_branch_target(insn, succs)
            other = next((s for s in succs if s != target), None)
            matches.append((sr, slot, cv, target if mn == "CBZ" else other, bw))
    return matches, reloaded_slot, slot_displays


def _display_reg_name(canon_reg: str, blocks: Sequence[BasicBlockNode]) -> str:
    for blk in blocks:
        for raw in blk.instructions:
            for op in _split_operands(_coerce_instruction(raw).operands):
                if _canon_reg(op) == canon_reg:
                    return op.strip().lower()
    return canon_reg


def _eval_block_local(
    block: BasicBlockNode, state_reg: str | None, state_slot: str | None,
    zero_write_bss_guards: set[int], adj: dict[int, list[int]], *, arch: str = "arm64",
    guard_max_widths: dict[int, int] | None = None,
) -> _BlockEvalResult:
    """Evaluate local constants, CSEL/CMOV 2-path state, and BCF guards in ``block``."""
    insns = [_coerce_instruction(raw) for raw in block.instructions]
    succs = adj.get(block.address, list(block.successors))
    reg_vals: dict[str, int | _CondState] = {}
    reg_defs: dict[str, set[int]] = {}
    reg_addr: dict[str, int] = {}
    reg_guard: dict[str, frozenset[int]] = {}
    slot_vals: dict[str, int | _CondState] = {}
    slot_guard: dict[str, frozenset[int]] = {}
    slot_width: dict[str, int] = {}
    no_guards: frozenset[int] = frozenset()
    state_slot_key = _canonical_stack_slot_key(state_slot) if state_slot is not None else None
    caller_saved = _CALLER_SAVED.get(arch, _CALLER_SAVED["arm64"])
    res = _BlockEvalResult(None, False, set(), None, None, None, None)
    last_bcf: _BcfFlags | None = None
    pending_wb: str | None = None

    def _kill(rk: str | None) -> None:
        if rk is not None:
            for d in (reg_vals, reg_defs, reg_guard, reg_addr):
                d.pop(rk, None)

    def _mark_state(dst: str, idx: int, val: int | _CondState | None, deps: Iterable[int] = ()) -> None:
        if state_reg is not None and dst == state_reg and state_slot_key is None:
            res.state_written, res.state_value = True, val
            res.state_guards = reg_guard.get(dst, no_guards)
            res.state_write_indices.add(idx)
            res.state_write_indices.update(deps)

    def _write_slot(slot: str, val: int | _CondState | None, idx: int, src_r: str | None, width: int = 4) -> None:
        if (pos := _slot_pos(slot)) is not None:
            candidates = set(slot_vals) | ({state_slot_key} if state_slot_key else set())
            for other in candidates:
                op = _slot_pos(other)
                if other != slot and op is not None and op[0] == pos[0] and (
                    max(op[1], pos[1]) < min(op[1] + slot_width.get(other, 4), pos[1] + width)
                ):
                    slot_vals.pop(other, None)
                    slot_guard.pop(other, None)
                    if other == state_slot_key:
                        res.state_written, res.state_value = True, None
                        res.state_guards = no_guards
        slot_width[slot] = width
        slot_guard[slot] = reg_guard.get(src_r, no_guards) if src_r else no_guards
        if val is not None:
            slot_vals[slot] = val
        else:
            slot_vals.pop(slot, None)
        if state_slot_key is not None and slot == state_slot_key:
            res.state_written, res.state_value = True, val
            res.state_guards = slot_guard[slot]
            res.state_write_indices.add(idx)
            if src_r is not None and src_r in reg_defs:
                res.state_write_indices.update(reg_defs[src_r])

    def _guard_allows_width(gaddr: int, span_end_offset: int) -> bool:
        if guard_max_widths is None or gaddr not in guard_max_widths:
            return True
        return span_end_offset <= guard_max_widths[gaddr]

    def _find_guard(text: str, load_bytes: int = 4) -> int | None:
        if not zero_write_bss_guards:
            return None
        for m in _HEX_RE.finditer(text):
            try:
                if (v := int(m.group(1), 0)) in zero_write_bss_guards and _guard_allows_width(v, load_bytes):
                    return v
            except ValueError:
                pass
        for m in _DAT_ADDR_RE.finditer(text):
            if (v := int(m.group(1), 16)) in zero_write_bss_guards and _guard_allows_width(v, load_bytes):
                return v
        return None

    def _op_val(tok: str, reg: str | None) -> int | _CondState | None:
        return 0 if _is_zero_reg(tok) else (reg_vals.get(reg) if reg else None)

    def _record_bcf(taken: bool, insn: InstructionNode, guards: frozenset[int], dead_t: str | None, dead_f: str | None) -> None:
        target = _parse_branch_target(insn, succs)
        other = next((s for s in succs if s != target), None)
        if target in succs and other is not None and guards:
            res.bcf_guard_addr, res.bcf_guards = min(guards), guards
            res.bcf_live_dst, res.bcf_dead_dst = (target, other) if taken else (other, target)
            res.bcf_dead_cond = dead_t if taken else dead_f

    for idx, insn in enumerate(insns):
        if pending_wb is not None:
            if pending_wb in _STACK_BASES:
                slot_vals.clear()
                slot_guard.clear()
            elif (wb_rk := _canon_reg(pending_wb, arch=arch)) is not None:
                _kill(wb_rk)
                _mark_state(wb_rk, idx, None)
            pending_wb = None
        mn, ops = insn.mnemonic.upper(), _insn_operands(insn)
        if mn in _PAC_MNEMONICS or mn in _NOP_MNEMONICS:
            continue
        if mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS or _is_arm_store(mn, arch):
            pending_wb = _writeback_base(ops)
        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                _kill(dst)
                if (addr := _parse_addr_token(ops[1])) is not None:
                    reg_addr[dst] = addr
            continue
        if (mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS) and len(ops) >= 2:
            if mn in _PAIR_LOAD_MNEMONICS and len(ops) >= 3:
                for tok in ops[:2]:
                    _kill(d := _canon_reg(tok, arch=arch))
                    if d is not None:
                        _mark_state(d, idx, None)
                continue
            if (dst := _canon_reg(ops[0], arch=arch)) is None:
                continue
            br, idx_reg, off, _ = _parse_indexed_mem_operand(ops[1], arch=arch)
            load_bytes = _LDR_SIZE_SIGN.get(mn.split(".", 1)[0], (8, False) if _is_64bit_reg(ops[0]) else (4, False))[0]
            gh: int | None = None
            if idx_reg is None:
                if br in reg_addr and off is not None:
                    eff = reg_addr[br] + off
                    if eff in zero_write_bss_guards and _guard_allows_width(eff, load_bytes):
                        gh = eff
                    elif (
                        load_bytes <= 4
                        and (aligned := eff & ~3) in zero_write_bss_guards
                        and eff + load_bytes <= aligned + 4
                        and _guard_allows_width(aligned, (eff - aligned) + load_bytes)
                    ):
                        gh = aligned
                if gh is None and (br is None or br in reg_addr):
                    gh = _find_guard(ops[1], load_bytes) or _find_guard(insn.display_text(), load_bytes)
            _kill(dst)
            if gh is not None:
                reg_vals[dst], reg_guard[dst] = 0, frozenset({gh})
            elif (slot := _insn_operand_stack_slot(insn, 1, ops[1])[0]) is not None and slot in slot_vals:
                reg_vals[dst] = slot_vals[slot]
                if slot_guard.get(slot):
                    reg_guard[dst] = slot_guard[slot]
            _mark_state(dst, idx, reg_vals.get(dst))
            continue
        if _is_arm_store(mn, arch) and len(ops) >= 2:
            mi = _mem_operand_index(ops)
            if (slot := _insn_operand_stack_slot(insn, mi, ops[mi])[0]) is not None:
                pair = mn in {"STP", "STNP", "STXP", "STLXP"}
                data = ops[max(0, mi - (2 if pair else 1)):mi]
                total = _store_access_width(mn, ops)
                step, pos = max(1, total // max(1, len(data))), _slot_pos(slot)
                for n, tok in enumerate(data):
                    key = slot if (n == 0 or pos is None) else _format_stack_slot(pos[0], pos[1] + n * step)[0]
                    reg = _canon_reg(tok, arch=arch)
                    plain = mn.startswith("ST") and not mn.startswith(("STXR", "STLXR", "STXP", "STLXP")) and step in (4, 8)
                    _write_slot(key, _op_val(tok, reg) if plain else None, idx, reg, step)
            for tok in _store_result_regs(mn, ops):
                if (rk := _canon_reg(tok, arch=arch)) is not None:
                    _kill(rk)
                    _mark_state(rk, idx, None)
            continue
        if mn in ("MOVW", "MOVT") and len(ops) >= 2:
            dst, imm = _canon_reg(ops[0], arch=arch), _parse_int(ops[1])
            if dst is not None and imm is not None:
                if mn == "MOVW":
                    reg_vals[dst], reg_defs[dst] = imm & 0xFFFF, {idx}
                elif isinstance(cur := reg_vals.get(dst), int):
                    reg_vals[dst] = (cur & 0xFFFF) | ((imm & 0xFFFF) << 16)
                    reg_defs.setdefault(dst, set()).add(idx)
                else:
                    reg_vals.pop(dst, None)
                reg_guard.pop(dst, None)
                reg_addr.pop(dst, None)
                _mark_state(dst, idx, reg_vals.get(dst), reg_defs.get(dst, ()))
            elif dst is not None:
                _kill(dst)
                _mark_state(dst, idx, None)
            continue
        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            if _is_mem_operand(ops[0]):
                if (slot := _insn_operand_stack_slot(insn, 0, ops[0])[0]) is not None:
                    imm, src_r = _insn_operand_scalar(insn, 1, ops[1]), _canon_reg(ops[1], arch=arch)
                    smask = _MASK64 if ("qword ptr" in ops[0].lower() or _insn_operand_is_64bit(insn, 1, ops[1])) else _MASK32
                    swidth = 8 if smask == _MASK64 else 4
                    _write_slot(slot, (imm & smask) if imm is not None else (reg_vals.get(src_r) if src_r else None), idx, src_r, swidth)
                continue
            if (dst := _canon_reg(ops[0], arch=arch)) is None:
                continue
            if _is_mem_operand(ops[1]):
                mov_load_bytes = 8 if _insn_operand_is_64bit(insn, 0, ops[0]) else 4
                br_x, ir_x, _, _ = _parse_indexed_mem_operand(ops[1], arch=arch)
                has_x86_reg = arch == "x86" and (br_x is not None or ir_x is not None)
                gh = None if has_x86_reg else (_find_guard(ops[1], mov_load_bytes) or _find_guard(insn.display_text(), mov_load_bytes))
                _kill(dst)
                if gh is not None:
                    reg_vals[dst], reg_guard[dst] = 0, frozenset({gh})
                    _mark_state(dst, idx, 0)
                    continue
                if (slot := _insn_operand_stack_slot(insn, 1, ops[1])[0]) is not None and slot in slot_vals:
                    reg_vals[dst] = slot_vals[slot]
                    if slot_guard.get(slot):
                        reg_guard[dst] = slot_guard[slot]
                _mark_state(dst, idx, reg_vals.get(dst))
                continue
            mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
            imm = _insn_operand_scalar(insn, 1, ops[1])
            if imm is not None or _is_zero_reg(ops[1]):
                _kill(dst)
                shift = 0 if imm is None else _parse_shift(ops, 2)
                if shift is not None:
                    reg_vals[dst] = 0 if imm is None else ((imm << shift) & mask)
                    reg_defs[dst] = {idx}
            elif (src := _canon_reg(ops[1], arch=arch)) is not None and src in reg_vals:
                src_val = reg_vals[src]
                reg_vals[dst] = (src_val & mask) if isinstance(src_val, int) else src_val
                reg_defs[dst] = set(reg_defs.get(src, set())) | {idx}
                for d in (reg_guard, reg_addr):
                    if src in d:
                        d[dst] = d[src]
                    else:
                        d.pop(dst, None)
            else:
                _kill(dst)
            _mark_state(dst, idx, reg_vals.get(dst), reg_defs.get(dst, ()))
            continue
        if mn in ("MOVN", "MOVK") and len(ops) >= 2:
            dst, imm = _canon_reg(ops[0], arch=arch), _insn_operand_scalar(insn, 1, ops[1])
            if dst is not None and imm is not None:
                mask, shift = (_MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32), _parse_shift(ops, 2)
                if shift is None:
                    _kill(dst)
                elif mn == "MOVN":
                    _kill(dst)
                    reg_vals[dst], reg_defs[dst] = (~(imm << shift)) & mask, {idx}
                    _mark_state(dst, idx, reg_vals[dst])
                else:
                    if isinstance(cur := reg_vals.get(dst), int):
                        reg_vals[dst] = _eval_movk(cur, imm, shift, mask)
                        reg_defs.setdefault(dst, set()).add(idx)
                    else:
                        reg_vals.pop(dst, None)
                    reg_addr.pop(dst, None)
                    _mark_state(dst, idx, reg_vals.get(dst), reg_defs.get(dst, ()))
            elif dst is not None:
                _kill(dst)
            continue
        if mn in ("CSEL", "CSINC", "CSINV", "CSNEG") and len(ops) >= 4:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                t_int, f_int, cond, rn, rm = _eval_csel_pair(mn, ops, reg_vals, arch)
                deps = {idx} | (reg_defs.get(rn, set()) if rn else set()) | (reg_defs.get(rm, set()) if rm else set())
                src_guards = (reg_guard.get(rn, no_guards) if rn else no_guards) | (reg_guard.get(rm, no_guards) if rm else no_guards)
                ev = _eval_cond(cond, last_bcf) if last_bcf is not None else None
                cs = _CondState(t_int, f_int, cond, ev)
                if ev is not None and last_bcf is not None:
                    src_guards |= last_bcf.guards
                reg_defs[dst] = deps
                reg_addr.pop(dst, None)
                reg_guard.pop(dst, None)
                if src_guards:
                    reg_guard[dst] = src_guards
                if ev is not None and last_bcf is not None:
                    chosen = t_int if ev else f_int
                    if chosen is not None:
                        reg_vals[dst] = chosen
                    else:
                        reg_vals.pop(dst, None)
                else:
                    reg_vals[dst] = cs
                _mark_state(dst, idx, cs, deps)
            continue
        if mn == "CSET" and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                cond = ops[1].strip().lower()
                ev = _eval_cond(cond, last_bcf) if last_bcf is not None else None
                _kill(dst)
                reg_defs[dst] = {idx}
                if ev is not None and last_bcf is not None:
                    reg_vals[dst], reg_guard[dst] = (1 if ev else 0), last_bcf.guards
                else:
                    reg_vals[dst] = _CondState(1, 0, cond)
                _mark_state(dst, idx, reg_vals[dst])
            continue
        if (cc := _extract_cmov_cond(mn)) is not None and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                src = _canon_reg(ops[1], arch=arch)
                vt, vf = (reg_vals.get(src) if src else None), reg_vals.get(dst)
                deps = {idx} | reg_defs.get(dst, set()) | (reg_defs.get(src, set()) if src else set())
                reg_vals[dst] = _CondState(vt if isinstance(vt, int) else None, vf if isinstance(vf, int) else None, cc)
                reg_defs[dst] = deps
                reg_addr.pop(dst, None)
                _mark_state(dst, idx, reg_vals[dst], deps)
            continue
        if mn in _ALU_OPS and len(ops) >= 2:
            dst = _canon_reg(ops[0], arch=arch)
            lt, rt = (ops[1], ops[2]) if len(ops) >= 3 else (ops[0], ops[1])
            sets_flags = mn in _FLAG_SETTING_MNEMONICS or (arch == "x86" and mn in _X86_FLAG_ALU)
            if dst is None:
                if sets_flags:
                    last_bcf = None
                continue
            lr, rr, rimm = _canon_reg(lt, arch=arch), _canon_reg(rt, arch=arch), _parse_int(rt)
            mask, bw = (_MASK64, 64) if (_is_64bit_reg(ops[0]) or _is_64bit_reg(lt)) else (_MASK32, 32)
            rimm = _lsl_operand(rimm, ops, 3, mask)
            if mn == "ADD" and lr in reg_addr and rimm is not None:
                reg_addr[dst] = (reg_addr[lr] + rimm) & _MASK64
                reg_vals.pop(dst, None)
                reg_guard.pop(dst, None)
                if sets_flags:
                    last_bcf = None
                _mark_state(dst, idx, None)
                continue
            if mn in ("EOR", "XOR") and lr is not None and lr == rr and len(ops) <= 3:
                reg_vals[dst], reg_defs[dst] = 0, {idx}
                reg_addr.pop(dst, None)
                reg_guard.pop(dst, None)
                if sets_flags:
                    last_bcf = None
                _mark_state(dst, idx, 0, {idx})
                continue
            lv = _op_val(lt, lr)
            rv = rimm if rimm is not None else _lsl_operand(_op_val(rt, rr), ops, 3, mask)
            gsrc = (reg_guard.get(lr, no_guards) if lr else no_guards) | (reg_guard.get(rr, no_guards) if rr else no_guards)
            if isinstance(lv, int) and isinstance(rv, int):
                ov = _ALU_OPS[mn](lv, rv) & mask
                reg_vals[dst] = ov
                if gsrc:
                    reg_guard[dst] = gsrc
                    last_bcf = _BcfFlags("tst", ov, 0, gsrc, bw) if mn == "ANDS" else (_BcfFlags("cmp", lv, rv, gsrc, bw) if mn == "SUBS" else (None if sets_flags else last_bcf))
                else:
                    reg_guard.pop(dst, None)
                    if sets_flags:
                        last_bcf = None
            else:
                reg_vals.pop(dst, None)
                reg_guard.pop(dst, None)
                if sets_flags:
                    last_bcf = None
            reg_defs.pop(dst, None)
            reg_addr.pop(dst, None)
            _mark_state(dst, idx, reg_vals.get(dst))
            continue
        if mn in ("CMP", "TST", "TEST") and len(ops) >= 2:
            lr, rr, rimm = _canon_reg(ops[0], arch=arch), _canon_reg(ops[1], arch=arch), _parse_int(ops[1])
            mask, bw = (_MASK64, 64) if (_is_64bit_reg(ops[0]) or _is_64bit_reg(ops[1])) else (_MASK32, 32)
            lv = _op_val(ops[0], lr)
            rv = _lsl_operand(rimm if rimm is not None else _op_val(ops[1], rr), ops, 2, mask)
            gsrc = (reg_guard.get(lr, no_guards) if lr else no_guards) | (reg_guard.get(rr, no_guards) if rr else no_guards)
            last_bcf = (
                (_BcfFlags("tst", (lv & rv) & mask, 0, gsrc, bw) if mn in ("TST", "TEST") else _BcfFlags("cmp", lv, rv, gsrc, bw))
                if (gsrc and isinstance(lv, int) and isinstance(rv, int))
                else None
            )
            continue
        if mn in _FLAG_SETTING_MNEMONICS or (arch == "x86" and mn in _X86_FLAG_ALU):
            last_bcf = None
        if (cb := _extract_cond_branch(mn)) is not None and last_bcf is not None and len(succs) >= 2:
            if (taken := _eval_cond(cb, last_bcf)) is not None:
                _record_bcf(taken, insn, last_bcf.guards, _negate_cond(cb), cb)
            continue
        if mn in ("CBZ", "CBNZ", "TBZ", "TBNZ") and len(succs) >= 2 and len(ops) >= (3 if mn[0] == "T" else 2):
            tr = _canon_reg(ops[0], arch=arch)
            bit_i = _parse_int(ops[1]) if mn[0] == "T" else 0
            if tr is not None and bit_i is not None and tr in reg_guard and isinstance(rv := reg_vals.get(tr), int):
                v = rv & (_MASK64 if _is_64bit_reg(ops[0]) else _MASK32)
                test_v = ((v >> bit_i) & 1) if mn[0] == "T" else v
                is_zero_br = mn in ("CBZ", "TBZ")
                taken = (test_v == 0) if is_zero_br else (test_v != 0)
                c_nz, c_z = (f"bit{bit_i}!=0", f"bit{bit_i}==0") if mn[0] == "T" else ("ne", "eq")
                _record_bcf(taken, insn, reg_guard[tr], c_nz if is_zero_br else c_z, c_z if is_zero_br else c_nz)
            continue
        if mn in _CALL_MNEMONICS:
            last_bcf = None
            for rk in caller_saved:
                _kill(rk)
            slot_vals.clear()
            slot_guard.clear()
            continue
        if ops and mn not in (_UNCOND_BRANCH_MNEMONICS | _RET_MNEMONICS | _INDIRECT_BRANCH_MNEMONICS | {"BX"}):
            if (md := _canon_reg(ops[0], arch=arch)) is not None:
                _kill(md)
                _mark_state(md, idx, None)
    return res


def _operand_read_regs(op: str) -> set[str]:
    """Return canonical registers read by ``op``, including memory addressing components."""
    if (direct := _canon_reg(op)) is not None:
        return {direct}
    return {r for tok in _OPERAND_TOKEN_RE.findall(op) if (r := _canon_reg(tok)) is not None}


def _strip_state_instructions(
    block: BasicBlockNode, eval_res: _BlockEvalResult, skeleton_addrs: set[int], adj: dict[int, list[int]]
) -> tuple[tuple[InstructionNode, ...], tuple[InstructionNode, ...]]:
    """Strip CFF state-assignment plumbing and trailing jump to dispatcher."""
    insns = [_coerce_instruction(raw) for raw in block.instructions]
    succs = adj.get(block.address, list(block.successors))
    to_strip = set(eval_res.state_write_indices)
    if insns and insns[-1].mnemonic.upper() in _UNCOND_BRANCH_MNEMONICS:
        if (target := _parse_branch_target(insns[-1], succs)) is not None and target in skeleton_addrs:
            to_strip.add(len(insns) - 1)

    kept_reads: set[str] = set()
    for idx, insn in enumerate(insns):
        if idx in to_strip:
            continue
        mn, ops = insn.mnemonic.upper(), _split_operands(insn.operands)
        read_ops = ops if mn in (_CMP_MNEMONICS | _STORE_MNEMONICS | _CALL_MNEMONICS) else ops[1:]
        for op in read_ops:
            kept_reads.update(_operand_read_regs(op))
        if ops and ops[0] not in read_ops and "[" in ops[0]:
            kept_reads.update(_operand_read_regs(ops[0]))
        if mn in _RMW_DST_MNEMONICS and ops and (r0 := _canon_reg(ops[0])) is not None:
            kept_reads.add(r0)

    safe_strip = {
        idx
        for idx in to_strip
        if (mn := insns[idx].mnemonic.upper()) in (_UNCOND_BRANCH_MNEMONICS | _STORE_MNEMONICS)
        or not ((ops := _split_operands(insns[idx].operands)) and (dst := _canon_reg(ops[0])) is not None and dst in kept_reads)
    }
    return (
        tuple(i for idx, i in enumerate(insns) if idx not in safe_strip),
        tuple(i for idx, i in enumerate(insns) if idx in safe_strip),
    )


def _is_pure_state_glue_block(block: BasicBlockNode, eval_res: _BlockEvalResult, skeleton_addrs: set[int], adj: dict[int, list[int]]) -> bool:
    succs = adj.get(block.address, list(block.successors))
    if len(succs) != 1 or succs[0] not in skeleton_addrs or not eval_res.state_written or not isinstance(eval_res.state_value, int):
        return False
    return all(i.mnemonic.upper() in _NOP_MNEMONICS for i in _strip_state_instructions(block, eval_res, skeleton_addrs, adj)[0])


@dataclass(frozen=True, slots=True)
class _TableLoadExpr:
    table_base: int
    entry_size: int
    signed: bool
    index_expr: int | _CondState | None
    index_shift: int = 0
    magic: int | None = None
    op: str = "direct"


@dataclass(slots=True)
class _SymBlockState:
    reg_addr: dict[str, int]
    reg_vals: dict[str, int | _CondState]
    reg_indexed_ptr: dict[str, tuple[int, int | _CondState | None, int]]
    reg_table_load: dict[str, _TableLoadExpr]
    slot_vals: dict[str, int | _CondState]
    killed_regs: set[str]
    unresolved_reasons: dict[str, str]

    @classmethod
    def empty(cls) -> _SymBlockState:
        return cls({}, {}, {}, {}, {}, set(), {})

    def kill(self, rk: str | None, *, mark_killed: bool = False, reason: str | None = None) -> None:
        if rk is not None:
            for d in (self.reg_addr, self.reg_vals, self.reg_indexed_ptr, self.reg_table_load):
                d.pop(rk, None)
            if reason is not None:
                self.unresolved_reasons[rk] = reason
            else:
                self.unresolved_reasons.pop(rk, None)
            if mark_killed:
                self.killed_regs.add(rk)

    def set_field(self, dst: str, target_dict: dict[str, Any], val: Any) -> None:
        self.kill(dst, mark_killed=(val is None))
        if val is not None:
            target_dict[dst] = val
            self.killed_regs.discard(dst)
            self.unresolved_reasons.pop(dst, None)

    def base_addr_of(self, reg: str | None) -> int | None:
        if reg is None:
            return None
        if reg in self.reg_addr:
            return self.reg_addr[reg]
        return rv if isinstance(rv := self.reg_vals.get(reg), int) else None


def _apply_unary_to_val(val: int | _CondState | None, fn: Callable[[int], int]) -> int | _CondState | None:
    if isinstance(val, int):
        return fn(val)
    if isinstance(val, _CondState):
        return _CondState(fn(val.true_val) if val.true_val is not None else None, fn(val.false_val) if val.false_val is not None else None, val.condition)
    return None


def _make_memory_reader(memory: Any) -> Callable[[int, int], bytes | None] | None:
    if memory is None or callable(memory):
        return memory
    if isinstance(memory, dict):
        blobs = sorted((k, v) for k, v in memory.items() if isinstance(v, (bytes, bytearray)))
        return lambda addr, size: next((bytes(b[addr - base : addr - base + size]) for base, b in blobs if base <= addr and addr + size <= base + len(b)), None)
    if callable(rb := getattr(memory, "read_bytes", None)):
        def _read_mirror(addr: int, size: int) -> bytes | None:
            try:
                if (res := rb(f"0x{addr:x}", size)) is None:
                    return None
                raw = bytes(res[1]) if (isinstance(res, tuple) and len(res) >= 2) else bytes(res)
                return raw if len(raw) == size else None
            except Exception:
                return None
        return _read_mirror
    if callable(gb := getattr(memory, "getBytes", None)):
        def _read_ghidra(addr: int, size: int) -> bytes | None:
            try:
                buf = bytearray(size)
                cnt = gb(addr, buf)
                return (bytes(buf[:cnt]) if cnt == size else None) if isinstance(cnt, int) else bytes(buf)
            except TypeError:
                try:
                    raw = gb(addr, size)
                    return bytes(raw) if raw is not None and len(raw) == size else None
                except Exception:
                    return None
            except Exception:
                return None
        return _read_ghidra
    return None


def _block_has_indirect_branch(block: BasicBlockNode) -> bool:
    for raw in block.instructions:
        insn = _coerce_instruction(raw)
        mn = insn.mnemonic.upper()
        if mn in _INDIRECT_BRANCH_MNEMONICS:
            return True
        if mn in ("BX", "ADD"):
            tok = (ops[0].strip().lower() if (ops := _split_operands(insn.operands)) else "")
            if (mn == "BX" and tok and tok != "lr") or (mn == "ADD" and tok == "pc"):
                return True
    return False


def _apply_table_arithmetic(entry: int, magic: int | None, op: str) -> int:
    if magic is None:
        return entry & _MASK64
    if op in ("tbb", "tbh"):
        return (magic + entry * 2) & _MASK64
    if op in ("add", "base_add"):
        return (entry + magic) & _MASK64
    if op == "sub":
        return (entry - magic) & _MASK64
    return (entry ^ magic) & _MASK64 if op == "eor" else (entry & _MASK64)


@dataclass(frozen=True, slots=True)
class _ObservedBranchEvent:
    br_addr: int
    block_addr: int
    target_reg: str
    tload: _TableLoadExpr | None
    direct_target: int | None = None
    unresolved_reason: str | None = None


def _combine_table_load(
    tl: _TableLoadExpr, other_r: str | None, other_imm: int | None, shift: int, mn: str, state: _SymBlockState
) -> _TableLoadExpr | None:
    magic_v, op_kind = None, mn.lower()
    if other_imm is not None:
        magic_v = other_imm << shift
    elif other_r is not None:
        if isinstance(rv := state.reg_vals.get(other_r), int):
            magic_v = rv << shift
        elif other_r in state.reg_addr and mn == "ADD":
            magic_v, op_kind = state.reg_addr[other_r], "base_add"
    return _TableLoadExpr(tl.table_base, tl.entry_size, tl.signed, tl.index_expr, tl.index_shift, magic_v, op_kind) if magic_v is not None else None


def _step_block_sym_state(
    block: BasicBlockNode, state: _SymBlockState, *, arch: str = "arm64", collect_branches: bool = False
) -> list[_ObservedBranchEvent]:
    events: list[_ObservedBranchEvent] = []
    caller_saved = _CALLER_SAVED.get(arch, _CALLER_SAVED["arm64"])
    pending_wb: str | None = None
    slot_width: dict[str, int] = {}
    for raw in block.instructions:
        if pending_wb is not None:
            if pending_wb in _STACK_BASES:
                state.slot_vals.clear()
                slot_width.clear()
            elif (wb_rk := _canon_reg(pending_wb, arch=arch)) is not None:
                state.kill(wb_rk, mark_killed=True)
            pending_wb = None
        insn = _coerce_instruction(raw)
        mn, ops = insn.mnemonic.upper(), _split_operands(insn.operands)
        if mn in _PAC_MNEMONICS or mn in _NOP_MNEMONICS:
            continue
        if mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS or _is_arm_store(mn, arch):
            pending_wb = _writeback_base(ops)
        if mn in ("ADRP", "ADR") and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                state.set_field(dst, state.reg_addr, _parse_addr_token(ops[1]))
            continue
        if mn in ("MOVW", "MOVT", "MOVN", "MOVK") and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                imm, cur = _parse_int(ops[1]), state.reg_vals.get(dst)
                if imm is None:
                    val: int | _CondState | None = None
                elif mn == "MOVW":
                    val = imm & 0xFFFF
                elif mn == "MOVT":
                    val = _apply_unary_to_val(
                        cur, lambda v, im=imm: ((v & 0xFFFF) | ((im & 0xFFFF) << 16)) & _MASK32
                    )
                else:
                    mask, sh = (_MASK64 if _is_64bit_reg(ops[0]) else _MASK32), _parse_shift(ops, 2)
                    if sh is None:
                        state.kill(dst, mark_killed=True, reason="unresolved_shift_expression")
                        continue
                    if mn == "MOVN":
                        val = (~(imm << sh)) & mask
                    else:
                        val = _apply_unary_to_val(cur, lambda v, im=imm, s=sh, m=mask: _eval_movk(v, im, s, m))
                if isinstance(val, _CondState) and val.true_val is None and val.false_val is None:
                    val = None
                state.set_field(dst, state.reg_vals, val)
            continue
        if mn in ("MOVZ", "MOV") and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is None:
                continue
            mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
            if (imm := _parse_int(ops[1])) is not None:
                if (sh := _parse_shift(ops, 2)) is None:
                    state.kill(dst, mark_killed=True, reason="unresolved_shift_expression")
                else:
                    state.set_field(dst, state.reg_vals, (imm << sh) & mask)
            elif _is_zero_reg(ops[1]):
                state.set_field(dst, state.reg_vals, 0)
            elif (src := _canon_reg(ops[1], arch=arch)) is not None:
                copies = [(d, d.get(src)) for d in (state.reg_table_load, state.reg_addr, state.reg_vals, state.reg_indexed_ptr)]
                has_any = any(v is not None for _, v in copies)
                src_reason = state.unresolved_reasons.get(src) if not has_any else None
                state.kill(dst, mark_killed=(not has_any and src in state.killed_regs), reason=src_reason)
                if has_any:
                    state.killed_regs.discard(dst)
                    for d, v in copies:
                        if v is not None:
                            d[dst] = v
            else:
                state.kill(dst, mark_killed=True)
            continue
        if mn in ("CSEL", "CSINC", "CSINV", "CSNEG") and len(ops) >= 4:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                t_int, f_int, cond, _, _ = _eval_csel_pair(mn, ops, state.reg_vals, arch)
                state.set_field(dst, state.reg_vals, _CondState(t_int, f_int, cond))
            continue
        if mn == "CSET" and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                state.set_field(dst, state.reg_vals, _CondState(1, 0, ops[1].strip().lower()))
            continue
        if mn in ("SXTW", "UXTW", "LSL", "UBFX") and len(ops) >= 2:
            if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                src = _canon_reg(ops[1], arch=arch)
                src_v = state.reg_vals.get(src) if src is not None else None
                new_v: int | _CondState | None = None
                if mn == "SXTW":
                    new_v = _apply_unary_to_val(src_v, lambda v: ((v & _MASK32) - 0x100000000) if (v & 0x80000000) else (v & _MASK32))
                elif mn == "UXTW":
                    new_v = _apply_unary_to_val(src_v, lambda v: v & _MASK32)
                elif mn == "LSL" and len(ops) >= 3 and (sh := _parse_int(ops[2])) is not None and 0 <= sh <= 63:
                    mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                    new_v = _apply_unary_to_val(src_v, lambda v, s=sh, m=mask: (v << s) & m)
                elif mn == "UBFX" and len(ops) >= 4 and (lsb := _parse_int(ops[2])) is not None and (w := _parse_int(ops[3])) is not None and 0 <= lsb < 64 and 1 <= w <= 64:
                    wm = (1 << w) - 1
                    new_v = _apply_unary_to_val(src_v, lambda v, shift=lsb, m=wm: (v >> shift) & m)
                state.set_field(dst, state.reg_vals, new_v)
            continue
        if _is_arm_store(mn, arch) and len(ops) >= 2:
            mi = _mem_operand_index(ops)
            slot = _canon_stack_slot(ops[mi])
            if slot is not None:
                pair = mn in {"STP", "STNP", "STXP", "STLXP"}
                data = ops[max(0, mi - (2 if pair else 1)):mi]
                total = _store_access_width(mn, ops)
                step, pos = max(1, total // max(1, len(data))), _slot_pos(slot)
                if pos is not None:
                    for other in list(state.slot_vals):
                        op = _slot_pos(other)
                        if op is not None and op[0] == pos[0] and max(op[1], pos[1]) < min(op[1] + slot_width.get(other, 4), pos[1] + total):
                            state.slot_vals.pop(other, None)
                plain = mn.startswith("ST") and not mn.startswith(("STXR", "STLXR", "STXP", "STLXP")) and step in (4, 8)
                for n, tok in enumerate(data):
                    key = slot if (n == 0 or pos is None) else _format_stack_slot(pos[0], pos[1] + n * step)[0]
                    src_r = _canon_reg(tok, arch=arch)
                    slot_width[key] = step
                    if plain and src_r is not None and src_r in state.reg_vals:
                        state.slot_vals[key] = state.reg_vals[src_r]
                    else:
                        state.slot_vals.pop(key, None)
            for tok in _store_result_regs(mn, ops):
                state.kill(_canon_reg(tok, arch=arch), mark_killed=True)
            continue
        if (mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS) and len(ops) >= 2:
            if mn in _PAIR_LOAD_MNEMONICS and len(ops) >= 3:
                state.kill(_canon_reg(ops[0], arch=arch), mark_killed=True)
                state.kill(_canon_reg(ops[1], arch=arch), mark_killed=True)
                continue
            if (dst := _canon_reg(ops[0], arch=arch)) is None:
                continue
            esize, signed = _LDR_SIZE_SIGN.get(mn.split(".", 1)[0], (8, False) if _is_64bit_arm_reg(ops[0]) else (4, False))
            br, ir, imm_off, ishift = _parse_indexed_mem_operand(ops[1], arch=arch)
            if ishift is None:
                state.kill(dst, mark_killed=True, reason="unresolved_shift_expression")
                continue
            new_tl: _TableLoadExpr | None = None
            restored: int | _CondState | None = None
            if (tb := state.base_addr_of(br)) is not None:
                if ir is not None:
                    new_tl = _TableLoadExpr(tb, esize, signed, state.reg_vals.get(ir), ishift)
                elif imm_off is not None:
                    new_tl = _TableLoadExpr(tb, esize, signed, imm_off, 0)
            elif br in state.reg_indexed_ptr and ir is None:
                tb2, ie, psh = state.reg_indexed_ptr[br]
                new_tl = _TableLoadExpr((tb2 + (imm_off or 0)) & _MASK64, esize, signed, ie, psh)
            elif (slot := _canon_stack_slot(ops[1])) is not None and slot in state.slot_vals:
                restored = state.slot_vals[slot]
            if new_tl is not None:
                state.set_field(dst, state.reg_table_load, new_tl)
            else:
                state.set_field(dst, state.reg_vals, restored)
            continue
        if mn in ("TBB", "TBH") and ops:
            if collect_branches:
                br, ir, imm_off, ishift = _parse_indexed_mem_operand(ops[0], arch="arm32")
                if ishift is None:
                    events.append(_ObservedBranchEvent(insn.address, block.address, ops[0].strip().lower(), None, unresolved_reason="unresolved_shift_expression"))
                    continue
                tb = (insn.address + 4) if br == "r15" else state.base_addr_of(br)
                tl = _TableLoadExpr(tb, 1 if mn == "TBB" else 2, False, state.reg_vals.get(ir) if ir is not None else imm_off, ishift if ishift > 0 else (1 if mn == "TBH" else 0), insn.address + 4, mn.lower()) if tb is not None else None
                events.append(_ObservedBranchEvent(insn.address, block.address, ops[0].strip().lower(), tl, unresolved_reason=None if tl else "unknown_table_base"))
            continue
        if mn in ("ADD", "SUB", "EOR") and len(ops) >= 3:
            dst_tok, dst = ops[0].strip().lower(), _canon_reg(ops[0], arch=arch)
            lr, rr, rimm, shift = _canon_reg(ops[1], arch=arch), _canon_reg(ops[2], arch=arch), _parse_int(ops[2]), _parse_shift(ops, 3)
            if shift is None:
                if mn == "ADD" and dst_tok == "pc" and collect_branches:
                    events.append(_ObservedBranchEvent(insn.address, block.address, "pc", None, unresolved_reason="unresolved_shift_expression"))
                elif dst is not None:
                    state.kill(dst, mark_killed=True, reason="unresolved_shift_expression")
                continue
            if mn == "ADD" and lr in state.reg_addr and rimm is not None:
                if dst is not None:
                    state.set_field(dst, state.reg_addr, (state.reg_addr[lr] + (rimm << shift)) & _MASK64)
                continue
            ltl = state.reg_table_load.get(lr) if lr is not None else None
            rtl = state.reg_table_load.get(rr) if rr is not None else None
            utl = _combine_table_load(ltl, rr, rimm, shift, mn, state) if ltl is not None else (_combine_table_load(rtl, lr, None, 0, mn, state) if (rtl is not None and mn in ("ADD", "EOR")) else None)
            if mn == "ADD" and dst_tok == "pc":
                if collect_branches:
                    events.append(_ObservedBranchEvent(insn.address, block.address, "pc", utl, unresolved_reason=None if utl else "unknown_target_register"))
                continue
            if utl is not None and dst is not None:
                state.set_field(dst, state.reg_table_load, utl)
                continue
            if mn == "ADD" and dst is not None and lr is not None and rr is not None and (lr in state.reg_addr or rr in state.reg_addr):
                br, ir = (lr, rr) if lr in state.reg_addr else (rr, lr)
                state.set_field(dst, state.reg_indexed_ptr, (state.reg_addr[br], state.reg_vals.get(ir), shift))
                continue
            if dst is not None:
                lv = state.reg_vals.get(lr) if lr is not None else None
                rv = rimm if rimm is not None else (state.reg_vals.get(rr) if rr is not None else None)
                mask = _MASK64 if _is_64bit_reg(ops[0]) else _MASK32
                state.set_field(dst, state.reg_vals, _apply_unary_to_val(lv, lambda v, r=(rv << shift), m=mask, f=_ALU_OPS[mn]: f(v, r) & m) if isinstance(rv, int) else None)
            continue
        if (mn in ("BR", "BRAA", "BRAB", "BRAAZ", "BRABZ") or (mn == "BX" and ops and ops[0].strip().lower() != "lr")) and ops:
            if collect_branches:
                btok, breg = ops[0].strip().lower(), _canon_reg(ops[0], arch=arch)
                if breg is not None and (tl := state.reg_table_load.get(breg)) is not None:
                    events.append(_ObservedBranchEvent(insn.address, block.address, btok, tl))
                elif (direct := state.base_addr_of(breg)) is not None:
                    events.append(_ObservedBranchEvent(insn.address, block.address, btok, None, direct_target=direct))
                else:
                    reason = (state.unresolved_reasons.get(breg) if breg is not None else None) or (
                        "killed_by_call_or_overwrite" if (breg in state.killed_regs) else "unknown_target_register"
                    )
                    events.append(_ObservedBranchEvent(insn.address, block.address, btok, None, unresolved_reason=reason))
            continue
        if mn in _CALL_MNEMONICS:
            for rk in caller_saved:
                state.kill(rk, mark_killed=True)
            state.slot_vals.clear()
            continue
        if ops and mn not in _NON_WRITE_MNEMONICS and _extract_cond_branch(mn) is None:
            state.kill(_canon_reg(ops[0], arch=arch), mark_killed=True)
    return events


def _collect_backward_paths(
    target_addr: int, preds: dict[int, list[int]], *, max_hops: int = 5, max_paths: int = 16
) -> tuple[list[list[int]], bool]:
    paths: list[list[int]] = []
    truncated = False

    def _dfs(rev: list[int]) -> None:
        nonlocal truncated
        if len(paths) >= max_paths:
            truncated = True
            return
        unvisited = [p for p in preds.get(rev[-1], ()) if p not in rev]
        if len(rev) - 1 >= max_hops:
            if unvisited:
                truncated = True
            paths.append(list(reversed(rev)))
            return
        if not unvisited:
            paths.append(list(reversed(rev)))
            return
        for idx, p in enumerate(unvisited):
            if len(paths) >= max_paths:
                if idx < len(unvisited):
                    truncated = True
                break
            rev.append(p)
            _dfs(rev)
            rev.pop()

    _dfs([target_addr])
    return paths or [[target_addr]], truncated


def _compute_must_live_entry_facts(
    block_map: dict[int, BasicBlockNode],
    preds: dict[int, list[int]],
    entry_addr: int,
    *,
    arch: str = "arm64",
) -> tuple[dict[int, dict[str, int]], dict[int, dict[str, int]]]:
    """Sound forward meet-over-all-paths fixed point for dominating block-entry reg_addr/reg_vals.

    Never injects unverified entry registers across blocks where a register may have been
    reassigned, clobbered on a branch, or modified along a loop back-edge.
    """
    if entry_addr not in block_map:
        return {}, {}
    succs: dict[int, list[int]] = defaultdict(list)
    for dst, ps in preds.items():
        if dst in block_map:
            for src in ps:
                if src in block_map:
                    succs[src].append(dst)

    forward_reachable: set[int] = {entry_addr}
    reach_stack: list[int] = [entry_addr]
    while reach_stack:
        cur_b = reach_stack.pop()
        for nxt_b in succs.get(cur_b, ()):
            if nxt_b not in forward_reachable:
                forward_reachable.add(nxt_b)
                reach_stack.append(nxt_b)

    in_addr: dict[int, dict[str, int]] = {entry_addr: {}}
    in_vals: dict[int, dict[str, int]] = {entry_addr: {}}
    out_addr: dict[int, dict[str, int]] = {}
    out_vals: dict[int, dict[str, int]] = {}
    bot_addr: dict[int, set[str]] = defaultdict(set)
    bot_vals: dict[int, set[str]] = defaultdict(set)
    visited: set[int] = set()
    queue: list[int] = [entry_addr]
    in_queue: set[int] = {entry_addr}

    def _meet_map(
        b: int,
        r_preds: list[int],
        out_map: dict[int, dict[str, int]],
        cur_in: dict[str, int],
        bot: set[str],
    ) -> tuple[dict[str, int], bool]:
        if not r_preds:
            return {}, bool(cur_in)
        first = out_map[r_preds[0]]
        cand_keys = (set(first) | set(cur_in)) - bot
        changed = False
        new_in: dict[str, int] = {}
        for k in cand_keys:
            if k not in first:
                bot.add(k)
                if k in cur_in:
                    changed = True
                continue
            v = first[k]
            if any(out_map[p].get(k) != v or k not in out_map[p] for p in r_preds[1:]):
                bot.add(k)
                if k in cur_in:
                    changed = True
                continue
            if k in cur_in and cur_in[k] != v:
                bot.add(k)
                changed = True
                continue
            new_in[k] = v
            if cur_in.get(k) != v:
                changed = True
        return new_in, changed

    while queue:
        b = queue.pop(0)
        in_queue.discard(b)
        first_visit = b not in visited
        if b != entry_addr:
            r_preds = [p for p in preds.get(b, ()) if p in visited]
            has_unreached_root = any(p not in forward_reachable for p in preds.get(b, ()))
            if not r_preds or has_unreached_root:
                na, ca = {}, bool(in_addr.get(b))
                nv, cv = {}, bool(in_vals.get(b))
            else:
                na, ca = _meet_map(b, r_preds, out_addr, in_addr.get(b, {}), bot_addr[b])
                nv, cv = _meet_map(b, r_preds, out_vals, in_vals.get(b, {}), bot_vals[b])
            if not first_visit and not ca and not cv:
                continue
            in_addr[b], in_vals[b] = na, nv

        st = _SymBlockState.empty()
        st.reg_addr.update(in_addr.get(b, {}))
        st.reg_vals.update(in_vals.get(b, {}))
        _step_block_sym_state(block_map[b], st, arch=arch)
        oa = dict(st.reg_addr)
        ov = {k: v for k, v in st.reg_vals.items() if isinstance(v, int)}
        visited.add(b)
        if first_visit or out_addr.get(b) != oa or out_vals.get(b) != ov:
            out_addr[b], out_vals[b] = oa, ov
            for s in succs.get(b, ()):
                if s != entry_addr and s not in in_queue:
                    in_queue.add(s)
                    queue.append(s)

    return in_addr, in_vals


def _try_decode_chained_fixup_target(
    raw_u64: int, valid_ranges: Sequence[tuple[int, int]], image_base: int | None = None, *, is_valid_target: Callable[[int], bool] | None = None
) -> int | None:
    """Decode an iOS/macOS ``LC_DYLD_CHAINED_FIXUPS`` 64-bit rebase pointer."""
    u64 = raw_u64 & _MASK64
    if (u64 >> 36) == 0 or (u64 >> 63) != 0:
        return None
    check = is_valid_target or (lambda c: c != 0 and (c & 3) == 0 and any(lo <= c < hi for lo, hi in valid_ranges))
    if check(u64):
        return None
    bases = [int(image_base)] if (image_base is not None and image_base > 0) else []
    for lo, _ in valid_ranges:
        if (a4g := int(lo) & ~((1 << 32) - 1)) > 0 and a4g not in bases:
            bases.append(a4g)
    for bits, try_raw in [(36, True), (34, False), (32, False)] + ([(43, True)] if ((u64 >> 62) & 1) == 0 else []):
        low = u64 & ((1 << bits) - 1)
        if try_raw and check(low):
            return low
        for base in bases:
            if check(cand := (base + low) & _MASK64):
                return cand
    return None


@dataclass(frozen=True, slots=True)
class _TableLoadResolution:
    entries: list[tuple[int, int, str | None]]
    used_fixup: bool
    complete: bool
    missing_arms: list[tuple[str | None, str]]


def _resolve_table_load_targets(
    tload: _TableLoadExpr, memory_reader: Callable[[int, int], bytes | None] | None, is_valid_target: Callable[[int], bool], *,
    max_entries: int = 64, valid_ranges: Sequence[tuple[int, int]] = (), image_base: int | None = None,
    chained_fixup_slots: set[int] | frozenset[int] | None = None,
) -> _TableLoadResolution:
    if memory_reader is None:
        return _TableLoadResolution([], False, False, [(None, "no_memory_reader")])
    limit = max(1, min(int(max_entries), 64))
    explicit = True
    complete = True
    missing_arms: list[tuple[str | None, str]] = []
    if isinstance(tload.index_expr, int):
        cand_offs: list[tuple[int, str | None]] = [(tload.index_expr << tload.index_shift, None)]
    elif isinstance(tload.index_expr, _CondState):
        cand_offs = []
        for v, c in (
            (tload.index_expr.true_val, tload.index_expr.condition),
            (tload.index_expr.false_val, _negate_cond(tload.index_expr.condition)),
        ):
            if v is None:
                complete = False
                missing_arms.append((c, "unresolved_branch_index"))
            else:
                cand_offs.append((v << tload.index_shift, c))
    else:
        explicit = False
        complete = False
        stride = (1 << tload.index_shift) if tload.index_shift > 0 else tload.entry_size
        cand_offs = [(i * stride, None) for i in range(limit + 1)]

    if explicit and len(cand_offs) > limit:
        complete = False
        missing_arms.append((None, "table_scan_truncated"))

    results: list[tuple[int, int, str | None]] = []
    used_fixup, bad_streak = False, 0
    terminated_unbounded = False
    scan_slice = cand_offs[:limit] if explicit else cand_offs
    for idx_cand, (off, cond) in enumerate(scan_slice):
        if not explicit and idx_cand >= limit:
            # Check whether entry `limit` is ALSO a valid target -> table scan truncated by max_entries!
            probe_addr = (tload.table_base + off) & _MASK64
            probe_raw = memory_reader(probe_addr, tload.entry_size)
            if probe_raw is not None and len(probe_raw) == tload.entry_size:
                pev = int.from_bytes(probe_raw, "little", signed=tload.signed)
                if not (tload.op in ("tbb", "tbh") and pev == 0) and is_valid_target(_apply_table_arithmetic(pev, tload.magic, tload.op)):
                    missing_arms.append((None, "table_scan_truncated"))
            break
        slot_addr = (tload.table_base + off) & _MASK64
        raw = memory_reader(slot_addr, tload.entry_size)
        if raw is None or len(raw) != tload.entry_size:
            if explicit:
                complete = False
                missing_arms.append((cond, "table_entry_read_failed"))
            elif results:
                terminated_unbounded = True
                break
            continue
        slot_predecoded = bool(chained_fixup_slots and slot_addr in chained_fixup_slots)
        ev = int.from_bytes(raw, "little", signed=tload.signed)
        valid, target = False, 0
        if not (tload.op in ("tbb", "tbh") and ev == 0):
            target = _apply_table_arithmetic(ev, tload.magic, tload.op)
            valid = is_valid_target(target)
            if valid and slot_predecoded:
                used_fixup = True
            if not valid and tload.entry_size == 8:
                raw_u64 = int.from_bytes(raw, "little", signed=False)
                if tload.op == "direct" or tload.magic is None:
                    dec = _try_decode_chained_fixup_target(raw_u64, valid_ranges, image_base, is_valid_target=is_valid_target)
                    if dec is not None:
                        target, valid, used_fixup = dec, True, True
                elif tload.op in ("add", "sub", "base_add", "eor"):
                    dec = _try_decode_chained_fixup_target(
                        raw_u64, valid_ranges, image_base,
                        is_valid_target=lambda cand: cand != 0 and is_valid_target(_apply_table_arithmetic(cand, tload.magic, tload.op)),
                    )
                    if dec is not None:
                        target, valid, used_fixup = _apply_table_arithmetic(dec, tload.magic, tload.op), True, True
        if valid:
            results.append((target, off, cond))
            bad_streak = 0
        elif explicit:
            complete = False
            missing_arms.append((cond, "invalid_table_target"))
        else:
            bad_streak += 1
            if (results and bad_streak >= 2) or (not results and bad_streak >= 4):
                terminated_unbounded = True
                break
    if not explicit and not results and not terminated_unbounded and not missing_arms:
        missing_arms.append((None, "no_valid_targets_in_table"))
    return _TableLoadResolution(results, used_fixup, complete, missing_arms)


def _analyze_indirect_branches(
    blocks: Sequence[BasicBlockNode], block_map: dict[int, BasicBlockNode], ordered_addrs: Sequence[int],
    preds: dict[int, list[int]], entry_addr: int, memory_reader: Callable[[int, int], bytes | None] | None,
    valid_target_ranges: Sequence[tuple[int, int]] | None, max_table_entries: int = 64, *,
    arch: str = "arm64", max_hops: int = 5, max_paths: int = 16, image_base: int | None = None,
    chained_fixup_slots: set[int] | frozenset[int] | None = None,
) -> tuple[list[IndirectBranchSite], dict[int, list[Edge]]]:
    cand_blocks = [block_map[a] for a in ordered_addrs if _block_has_indirect_branch(block_map[a])]
    if not cand_blocks:
        return [], {}
    func_lo, func_hi = min(b.address for b in blocks), max(b.end_address for b in blocks)
    explicit_exec_ranges = [(int(lo), int(hi)) for lo, hi in (valid_target_ranges or ()) if hi > lo]
    ranges = explicit_exec_ranges if explicit_exec_ranges else [(func_lo, func_hi)]
    is_arm32 = arch == "arm32"

    def _is_valid(t: int) -> bool:
        if t == 0:
            return False
        if is_arm32:
            al = t & ~1
            return t in block_map or al in block_map or any(lo <= al < hi for lo, hi in ranges)
        return (t & 3) == 0 and (t in block_map or any(lo <= t < hi for lo, hi in ranges))

    must_in_addr, must_in_vals = _compute_must_live_entry_facts(
        block_map, preds, entry_addr, arch=arch
    )

    sites: list[IndirectBranchSite] = []
    ibr_edges: dict[int, list[Edge]] = defaultdict(list)

    for blk in cand_blocks:
        ev_by_br: dict[int, list[_ObservedBranchEvent]] = defaultdict(list)
        br_order: list[int] = []
        backward_paths, paths_truncated = _collect_backward_paths(
            blk.address, preds, max_hops=max_hops, max_paths=max_paths
        )
        for path in backward_paths:
            st = _SymBlockState.empty()
            if path[0] != entry_addr and blk.address != entry_addr:
                if (dom_ab := must_in_addr.get(path[0])) is not None:
                    st.reg_addr.update(dom_ab)
                if (dom_co := must_in_vals.get(path[0])) is not None:
                    st.reg_vals.update(dom_co)
            for pa in path[:-1]:
                if pa in block_map:
                    _step_block_sym_state(block_map[pa], st, arch=arch)
            for ev in _step_block_sym_state(blk, st, arch=arch, collect_branches=True):
                if ev.br_addr not in ev_by_br:
                    br_order.append(ev.br_addr)
                ev_by_br[ev.br_addr].append(ev)

        for br_addr in br_order:
            obs_list = ev_by_br[br_addr]
            all_pairs, seen_p, chosen_tl, any_adv, any_conc, any_fixup, reasons = [], set(), None, False, False, False, []
            unknown_arms: list[tuple[str | None, str]] = []
            all_paths_complete = not paths_truncated and bool(obs_list)
            if paths_truncated:
                unknown_arms.append((None, "backward_path_scan_truncated"))
            for ev in obs_list:
                if ev.tload is not None:
                    chosen_tl = chosen_tl or ev.tload
                    if memory_reader is None:
                        all_paths_complete = False
                        reasons.append("no_memory_reader")
                        unknown_arms.append((None, "no_memory_reader"))
                        continue
                    tres = _resolve_table_load_targets(
                        ev.tload, memory_reader, _is_valid,
                        max_entries=max_table_entries, valid_ranges=ranges,
                        image_base=image_base, chained_fixup_slots=chained_fixup_slots,
                    )
                    pairs = tres.entries
                    if not tres.complete:
                        all_paths_complete = False
                        unknown_arms.extend(tres.missing_arms)
                    if len(pairs) > 16:
                        all_paths_complete = False
                        unknown_arms.append((None, "table_scan_truncated"))
                    if pairs:
                        any_fixup = any_fixup or tres.used_fixup
                        any_adv = any_adv or (ev.tload.index_expr is None) or (not tres.complete) or (len(pairs) > 16)
                        any_conc = any_conc or (ev.tload.index_expr is not None and tres.complete and len(pairs) <= 16)
                        for p in pairs[:16]:
                            if p not in seen_p:
                                seen_p.add(p)
                                all_pairs.append(p)
                    else:
                        all_paths_complete = False
                        reasons.append("no_valid_targets_in_table")
                        if not tres.missing_arms:
                            unknown_arms.append((None, "no_valid_targets_in_table"))
                elif ev.direct_target is not None:
                    if _is_valid(ev.direct_target):
                        any_conc = True
                        if (p := (ev.direct_target, 0, None)) not in seen_p:
                            seen_p.add(p)
                            all_pairs.append(p)
                    else:
                        all_paths_complete = False
                        reasons.append("invalid_direct_target")
                        unknown_arms.append((None, "invalid_direct_target"))
                else:
                    all_paths_complete = False
                    r = ev.unresolved_reason or "unknown_target_register"
                    reasons.append(r)
                    unknown_arms.append((None, r))

            targets, offsets = tuple(dict.fromkeys(t for t, _, _ in all_pairs)), tuple(dict.fromkeys(o for _, o, _ in all_pairs))
            eff_table_base = chosen_tl.table_base if chosen_tl else None
            unresolved_table = eff_table_base is None
            outside_blocks = any(
                (t not in block_map)
                and not (is_arm32 and (t & ~1) in block_map)
                for t in targets
            )
            outside_exec = bool(explicit_exec_ranges) and any(
                not any(lo <= ((t & ~1) if is_arm32 else t) < hi for lo, hi in explicit_exec_ranges)
                for t in targets
            )
            s_adv = bool(
                (bool(targets) and not all_paths_complete)
                or (any_adv and not any_conc)
                or (bool(targets) and (unresolved_table or outside_exec))
            )
            s_reason = None if targets else (reasons[0] if reasons else "unknown_target_register")
            is_downgraded = bool(
                (not all_paths_complete) or s_adv or any_adv or any_fixup or unresolved_table or outside_blocks or outside_exec
            )
            site_status = "unresolved" if not targets else ("partial" if is_downgraded else "proved_complete")
            sites.append(IndirectBranchSite(
                br_addr, blk.address, obs_list[0].target_reg,
                eff_table_base, chosen_tl.magic if chosen_tl else None,
                chosen_tl.op if chosen_tl else ("direct" if targets else None),
                targets, offsets, s_adv, s_reason, any_fixup, status=site_status,
            ))
            ev_lbl = "inferred" if is_downgraded else "proved_complete"
            if len(all_pairs) == 1 and not unknown_arms:
                t, _, c = all_pairs[0]
                ibr_edges[blk.address].append(Edge(blk.address, t, "conditional" if c is not None else "resolved", c, None, "indirect_jump_table", "static_indirect_table", ev_lbl))
            elif all_pairs:
                seen_e: set[tuple[int, str]] = set()
                for t, o, c in all_pairs:
                    lbl = c if c is not None else f"off=0x{o:x}"
                    if (t, lbl) not in seen_e:
                        seen_e.add((t, lbl))
                        ibr_edges[blk.address].append(Edge(blk.address, t, "conditional", lbl, None, "indirect_jump_table", "static_indirect_table", ev_lbl))
                seen_unk: set[tuple[str | None, str]] = set()
                for u_cond, u_reason in unknown_arms:
                    if (u_cond, u_reason) not in seen_unk:
                        seen_unk.add((u_cond, u_reason))
                        ibr_edges[blk.address].append(Edge(blk.address, None, "unknown", u_cond, None, u_reason, "static_indirect_table", "unresolved"))
            else:
                ibr_edges[blk.address].append(Edge(blk.address, None, "unknown", None, None, s_reason, "static_indirect_table", "unresolved"))
    return sites, dict(ibr_edges)


def _render_mermaid(real_blocks: Sequence[RealBlock], edges: Sequence[Edge]) -> str:
    lines, real_addrs, emitted = ["flowchart TD"], {b.address for b in real_blocks}, set()

    def _dst_node(dst: int, suffix: str = "") -> str:
        did = f"B_{dst:x}"
        if dst not in real_addrs and dst not in emitted:
            emitted.add(dst)
            lines.append(f'  {did}["0x{dst:x}{suffix}"]')
        return did

    for blk in real_blocks:
        parts = [f"0x{blk.address:x}"] + [(t[:33] + "..." if len(t) > 36 else t) for i in blk.instructions[:2] for t in [i.display_text().replace('"', "'")]]
        if len(blk.instructions) > 2:
            parts.append(f"+{len(blk.instructions) - 2} insns")
        lines.append(f'  B_{blk.address:x}["' + "\\n".join(parts) + '"]')

    unk = 0
    for e in edges:
        sid = f"B_{e.src:x}"
        if e.dst is None or e.status == "unknown":
            unk += 1
            uid = f"UNK_{e.src:x}_{unk}"
            lines.extend([f'  {uid}["? unknown"]', f"  {sid} -.->|{f'{e.condition}: unknown' if e.condition else 'unknown'}| {uid}"])
        elif e.status == "bcf_pruned":
            lines.append(f"  {sid} -.->|{f'bcf_pruned ({e.condition})' if e.condition else 'bcf_pruned'}| {_dst_node(e.dst, ' (pruned)')}")
        elif e.status == "conditional":
            lines.append(f"  {sid} -->|{e.condition or 'cond'}| {_dst_node(e.dst)}")
        else:
            lines.append(f"  {sid} --> {_dst_node(e.dst)}")
    return "\n".join(lines)


@dataclass(slots=True)
class _DispatcherCtx:
    address: int
    scc_set: set[int]
    pre_dispatchers: set[int]
    dispatcher_blocks: set[int]
    state_reg: str | None
    state_slot: str | None
    state_slot_display: str | None
    state_var_display: str | None
    state_var_canonical: str | None
    state_bit_width: int
    state_storage: str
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
    comp: Sequence[int], *, adj: dict[int, list[int]], preds: dict[int, list[int]],
    block_map: dict[int, BasicBlockNode], entry_addr: int, already_claimed_skeleton: set[int], require_min_cases: int = 1,
) -> _DispatcherCtx | None:
    comp_set = set(comp) - already_claimed_skeleton
    if not comp_set or (len(comp_set) == 1 and next(iter(comp_set)) not in adj.get(next(iter(comp_set)), ())):
        return None
    scc_entry = entry_addr if entry_addr in comp_set else (next((a for a in sorted(comp_set) if any(p not in comp_set for p in preds.get(a, ()))), min(comp_set)))
    back_in = Counter(v for _, v in _dfs_back_edges(scc_entry, adj, comp_set))
    scc_in = Counter(v for u in comp_set for v in adj.get(u, ()) if v in comp_set)
    top = max(comp_set, key=lambda a: (back_in[a], scc_in[a], -a))

    pre_disps, disp_blocks, cand_succs = set(), set(), adj.get(top, [])
    if len(cand_succs) == 1 and cand_succs[0] in comp_set and cand_succs[0] != top and not _has_business_logic_without_state(block_map[top]) and _is_pre_dispatcher_glue(block_map[top], cand_succs[0], adj):
        pre_disps.add(top)
        dispatcher = cand_succs[0]
    else:
        dispatcher = top
    pre_disps.update(p for p in preds.get(dispatcher, ()) if p != dispatcher and p in comp_set and _is_pre_dispatcher_glue(block_map[p], dispatcher, adj))

    queue, visited_sw = [dispatcher], set()
    reg_votes, slot_votes, bw_votes = Counter(), Counter(), Counter()
    slot_displays: dict[str, str] = {}
    switch_matches: dict[int, list[tuple[str | None, str | None, int, int | None, int]]] = {}
    for pre in pre_disps:
        _, ps, disps = _analyze_switch_block(block_map[pre], adj)
        slot_displays.update(disps)
        if ps is not None:
            slot_votes[ps] += 2

    while queue:
        cur = queue.pop(0)
        if cur in visited_sw or cur not in block_map or cur in already_claimed_skeleton:
            continue
        blk = block_map[cur]
        if cur != dispatcher and not _is_switch_chain_block(blk, None, None, candidate_regs=set(reg_votes), candidate_slots=set(slot_votes)):
            continue
        visited_sw.add(cur)
        matches, rslot, disps = _analyze_switch_block(blk, adj)
        slot_displays.update(disps)
        if rslot is not None:
            slot_votes[rslot] += 2
        if matches:
            disp_blocks.add(cur)
            switch_matches[cur] = matches
            for sr, ss, _, _, bw in matches:
                if sr is not None:
                    reg_votes[sr] += 1
                if ss is not None:
                    slot_votes[ss] += 1
                bw_votes[bw] += 1
            queue.extend(n for n in adj.get(cur, ()) if n not in visited_sw and n not in pre_disps and n not in already_claimed_skeleton)
        elif cur == dispatcher:
            disp_blocks.add(cur)

    state_reg = reg_votes.most_common(1)[0][0] if reg_votes else None
    state_slot = slot_votes.most_common(1)[0][0] if slot_votes else None
    if state_reg is None and state_slot is None:
        return None
    bw = 64 if bw_votes.get(64, 0) > bw_votes.get(32, 0) else 32
    mask = _MASK64 if bw == 64 else _MASK32
    raw_targets: dict[int, int] = {}
    conflicts: set[int] = set()
    for ms in switch_matches.values():
        for sr, ss, cv, eq_t, _ in ms:
            if eq_t is None:
                continue
            if state_slot is not None:
                if (ss is not None and ss != state_slot) or (ss is None and state_reg is not None and sr != state_reg):
                    continue
            elif state_reg is not None and sr != state_reg:
                continue
            key_v = cv & mask
            if raw_targets.setdefault(key_v, eq_t) != eq_t:
                conflicts.add(key_v)
    for key_v in conflicts:
        raw_targets.pop(key_v, None)
    if len(raw_targets) < require_min_cases:
        return None

    slot_disp = slot_displays.get(state_slot) if state_slot is not None else None
    if state_slot is not None:
        storage, var_disp, var_canon = "stack_slot", slot_disp or state_slot, state_slot
    else:
        assert state_reg is not None
        rdisp = _display_reg_name(state_reg, [block_map[a] for a in sorted(disp_blocks)])
        storage, var_disp, var_canon = ("reg64" if bw == 64 else "reg32"), rdisp, rdisp
    return _DispatcherCtx(dispatcher, comp_set, pre_disps, disp_blocks, state_reg, state_slot, slot_disp, var_disp, var_canon, bw, storage, raw_targets, {})


def _store_access_width(mn: str, ops: list[str]) -> int:
    up = mn.split(".", 1)[0].upper()
    if ops and (fp := _FP_REG_RE.match(ops[0].strip())):
        return _FP_WIDTH[fp.group(1).lower()] * (2 if up in ("STP", "STNP") else 1)
    if up.startswith(("ST1", "ST2", "ST3", "ST4")) or (ops and ops[0].lstrip().startswith("{")):
        return 64
    if up.endswith("B"):
        return 1
    if up.endswith("H"):
        return 2
    if up == "STGP":
        return 16
    if up in ("STP", "STNP"):
        return 16 if (ops and _is_64bit_reg(ops[0])) else 8
    if up in ("STXP", "STLXP", "CASP"):
        return 16 if (len(ops) >= 2 and _is_64bit_reg(ops[1])) else 8
    if up in ("MOV", "MOVZ"):
        low0 = ops[0].lower() if ops else ""
        if "byte ptr" in low0:
            return 1
        if "word ptr" in low0 and "dword ptr" not in low0 and "qword ptr" not in low0:
            return 2
        if "qword ptr" in low0 or (len(ops) >= 2 and _is_64bit_reg(ops[1])):
            return 8
        return 4
    reg_idx = 1 if up in ("STXR", "STLXR") and len(ops) >= 3 else 0
    return 8 if (len(ops) > reg_idx and _is_64bit_reg(ops[reg_idx])) else 4


def _extract_literal_addrs(text: str) -> list[int]:
    addrs: list[int] = []
    for m in _HEX_RE.finditer(text):
        try:
            v = int(m.group(1), 0)
            if v >= 0x1000 and v not in addrs:
                addrs.append(v)
        except ValueError:
            pass
    for m in _DAT_ADDR_RE.finditer(text):
        v = int(m.group(1), 16)
        if v not in addrs:
            addrs.append(v)
    return addrs


def _filter_unwritten_bss_guards(
    blocks: Sequence[BasicBlockNode], guards: set[int], *, arch: str = "arm64"
) -> set[int]:
    if not guards:
        return set()
    remaining = set(guards)
    guard_widths: dict[int, int] = {g: 4 for g in remaining}
    caller_saved = _CALLER_SAVED.get(arch, _CALLER_SAVED["arm64"])
    arg_regs = (
        frozenset(f"r{i}" for i in range(8))
        if arch == "arm64"
        else (
            frozenset(f"r{i}" for i in range(4))
            if arch == "arm32"
            else frozenset({"rdi", "rsi", "rdx", "rcx", "x86_r8", "x86_r9"})
        )
    )

    # Pass 1: record widest load span per guard across the function
    for blk in blocks:
        reg_addr: dict[str, int] = {}
        pending_wb: str | None = None
        for raw in blk.instructions:
            if pending_wb is not None:
                if (wb_rk := _canon_reg(pending_wb, arch=arch)) is not None:
                    reg_addr.pop(wb_rk, None)
                pending_wb = None
            insn = _coerce_instruction(raw)
            mn, ops = insn.mnemonic.upper(), _insn_operands(insn)
            if mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS or _is_arm_store(mn, arch):
                pending_wb = _writeback_base(ops)
            if mn in ("ADRP", "ADR") and len(ops) >= 2 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                if (addr := _parse_addr_token(ops[1])) is not None:
                    reg_addr[dst] = addr
                else:
                    reg_addr.pop(dst, None)
            elif mn == "ADD" and len(ops) >= 3 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                lr, rimm, sh = _canon_reg(ops[1], arch=arch), _parse_int(ops[2]), _parse_shift(ops, 3)
                if lr in reg_addr and rimm is not None and sh is not None:
                    reg_addr[dst] = reg_addr[lr] + (rimm << sh)
                else:
                    reg_addr.pop(dst, None)
            elif mn in _LOAD_MNEMONICS and len(ops) >= 2:
                is_ldp = mn == "LDP" and len(ops) >= 3
                mem_tok = ops[2] if is_ldp else ops[1]
                br, idx_reg, off, _ = _parse_indexed_mem_operand(mem_tok, arch=arch)
                lw = (
                    (16 if _is_64bit_reg(ops[0]) else 8)
                    if is_ldp
                    else _LDR_SIZE_SIGN.get(mn.split(".", 1)[0], (8, False) if _is_64bit_reg(ops[0]) else (4, False))[0]
                )
                if idx_reg is None:
                    cand = (reg_addr[br] + off) if (br in reg_addr and off is not None) else None
                    if cand in guard_widths and lw > guard_widths[cand]:
                        guard_widths[cand] = lw
                    for lit in _extract_literal_addrs(mem_tok) + _extract_literal_addrs(insn.display_text()):
                        if lit in guard_widths and lw > guard_widths[lit]:
                            guard_widths[lit] = lw
                for dst_tok in (ops[:2] if is_ldp else ops[:1]):
                    if (dst := _canon_reg(dst_tok, arch=arch)) is not None:
                        reg_addr.pop(dst, None)
            elif mn in _CALL_MNEMONICS:
                for rk in caller_saved:
                    reg_addr.pop(rk, None)
            elif ops and mn not in _NON_WRITE_MNEMONICS and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                reg_addr.pop(dst, None)

    def _prune_span(w_lo: int, w_hi: int) -> None:
        for g in [g for g in remaining if max(g, w_lo) < min(g + guard_widths.get(g, 4), w_hi)]:
            remaining.discard(g)

    # Pass 2: disqualify any guard overlapped by a store, escaped to a call, or under uncertain indexed global store
    for blk in blocks:
        reg_addr = {}
        reg_const: dict[str, int] = {}
        pending_wb = None
        for raw in blk.instructions:
            if not remaining:
                return set()
            if pending_wb is not None:
                if (wb_rk := _canon_reg(pending_wb, arch=arch)) is not None:
                    reg_addr.pop(wb_rk, None)
                    reg_const.pop(wb_rk, None)
                pending_wb = None
            insn = _coerce_instruction(raw)
            mn, ops = insn.mnemonic.upper(), _insn_operands(insn)
            if mn in _PAC_MNEMONICS or mn in _NOP_MNEMONICS:
                continue
            if mn in _LOAD_MNEMONICS or mn in _PAIR_LOAD_MNEMONICS or _is_arm_store(mn, arch):
                pending_wb = _writeback_base(ops)
            if mn in ("ADRP", "ADR") and len(ops) >= 2 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                reg_const.pop(dst, None)
                if (addr := _parse_addr_token(ops[1])) is not None:
                    reg_addr[dst] = addr
                else:
                    reg_addr.pop(dst, None)
                continue
            if mn in ("MOVW", "MOVT") and len(ops) >= 2 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                reg_addr.pop(dst, None)
                imm = _parse_int(ops[1])
                if imm is None:
                    reg_const.pop(dst, None)
                elif mn == "MOVW":
                    reg_const[dst] = imm & 0xFFFF
                elif dst in reg_const:
                    reg_const[dst] = (reg_const[dst] & 0xFFFF) | ((imm & 0xFFFF) << 16)
                else:
                    reg_const.pop(dst, None)
                continue
            is_x86_mem_store = (
                arch == "x86"
                and bool(ops)
                and _is_mem_operand(ops[0])
                and mn not in (_CALL_MNEMONICS | {"CMP", "TEST", "PUSH", "JMP"})
            )
            is_arm_store = _is_arm_store(mn, arch) and bool(ops)
            if is_x86_mem_store or is_arm_store:
                mem_idx = 0 if is_x86_mem_store else _mem_operand_index(ops)
                mem_op = ops[mem_idx]
                if is_arm_store:
                    for tok in _store_result_regs(mn, ops):
                        if (rk := _canon_reg(tok, arch=arch)) is not None:
                            reg_addr.pop(rk, None)
                            reg_const.pop(rk, None)
                if _insn_operand_stack_slot(insn, mem_idx, mem_op)[0] is not None:
                    continue
                sw = 64 if (is_x86_mem_store and mn not in ("MOV", "MOVZ")) else _store_access_width(mn, ops)
                br, idx_reg, off, shift = _parse_indexed_mem_operand(mem_op, arch=arch)
                if br is not None and br in reg_addr:
                    if idx_reg is None and off is not None:
                        eff = reg_addr[br] + off
                        _prune_span(eff, eff + sw)
                    elif idx_reg is not None and shift is not None and "XTW" not in mem_op.upper() and (idx_reg == "zr" or idx_reg in reg_const):
                        idx_v = 0 if idx_reg == "zr" else reg_const[idx_reg]
                        eff = reg_addr[br] + (idx_v << shift)
                        _prune_span(eff, eff + sw)
                    else:
                        return set()
                else:
                    exp_addrs = _extract_literal_addrs(mem_op) or _extract_literal_addrs(insn.display_text())
                    if exp_addrs:
                        if idx_reg is not None:
                            return set()
                        for ea in exp_addrs:
                            _prune_span(ea, ea + sw)
                    elif idx_reg is not None and br not in _STACK_BASES:
                        return set()
                continue
            if mn in ("MOVZ", "MOV", "MOVN", "MOVK") and len(ops) >= 2 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                mask = _MASK64 if _insn_operand_is_64bit(insn, 0, ops[0]) else _MASK32
                imm = _insn_operand_scalar(insn, 1, ops[1])
                if imm is not None or _is_zero_reg(ops[1]):
                    reg_addr.pop(dst, None)
                    sh = 0 if imm is None else _parse_shift(ops, 2)
                    if sh is None:
                        reg_const.pop(dst, None)
                    elif mn == "MOVK":
                        if dst in reg_const:
                            reg_const[dst] = _eval_movk(reg_const[dst], imm or 0, sh, mask)
                        else:
                            reg_const.pop(dst, None)
                    elif mn == "MOVN":
                        reg_const[dst] = (~((imm or 0) << sh)) & mask
                    else:
                        reg_const[dst] = 0 if imm is None else (((imm or 0) << sh) & mask)
                elif mn in ("MOV", "MOVZ") and (src := _canon_reg(ops[1], arch=arch)) is not None:
                    if src in reg_addr:
                        reg_addr[dst] = reg_addr[src]
                    else:
                        reg_addr.pop(dst, None)
                    if src in reg_const:
                        reg_const[dst] = reg_const[src] & mask
                    else:
                        reg_const.pop(dst, None)
                else:
                    reg_addr.pop(dst, None)
                    reg_const.pop(dst, None)
                continue
            if mn == "ADD" and len(ops) >= 3 and (dst := _canon_reg(ops[0], arch=arch)) is not None:
                lr, rr, rimm, sh = _canon_reg(ops[1], arch=arch), _canon_reg(ops[2], arch=arch), _parse_int(ops[2]), _parse_shift(ops, 3)
                if sh is not None and lr in reg_addr and rimm is not None:
                    reg_addr[dst] = reg_addr[lr] + (rimm << sh)
                    reg_const.pop(dst, None)
                elif sh is not None and lr in reg_addr and rr in reg_const:
                    reg_addr[dst] = reg_addr[lr] + (reg_const[rr] << sh)
                    reg_const.pop(dst, None)
                else:
                    reg_addr.pop(dst, None)
                    reg_const.pop(dst, None)
                continue
            if mn in _CALL_MNEMONICS:
                for ar in arg_regs:
                    if ar in reg_addr:
                        ea = reg_addr[ar]
                        _prune_span(ea, ea + 8)
                for rk in caller_saved:
                    reg_addr.pop(rk, None)
                    reg_const.pop(rk, None)
                continue
            if ops and mn not in _NON_WRITE_MNEMONICS and _extract_cond_branch(mn) is None:
                if (dst := _canon_reg(ops[0], arch=arch)) is not None:
                    reg_addr.pop(dst, None)
                    reg_const.pop(dst, None)
    return remaining


def strip_ollvm_cfg(
    blocks: Sequence[BasicBlockNode], *, zero_write_bss_guards: set[int] | Iterable[int] | None = None,
    memory: Any = None, valid_target_ranges: Sequence[tuple[int, int]] | None = None,
    max_table_entries: int = 64, image_base: int | None = None, max_dispatchers: int = 8,
    chained_fixup_slots: set[int] | frozenset[int] | None = None,
) -> StrippedCfgResult:
    """Strip OLLVM CFF/BCF skeleton blocks and reconstruct the real CFG (read-only)."""
    raw_guards: set[int] = set()
    proved_guards: set[int] = set()
    disqualified_guards: set[int] = set()
    guard_max_widths: dict[int, int] = {}
    for g in zero_write_bss_guards or ():
        is_explicitly_proved = False
        if isinstance(g, dict):
            raw_addr = g.get("address_int", g.get("address"))
            if isinstance(raw_addr, bool) or raw_addr is None:
                continue
            try:
                addr_int = int(raw_addr, 0) if isinstance(raw_addr, str) else int(raw_addr)
            except (TypeError, ValueError):
                continue
            if g.get("proved_zero_write") is not True or not getattr(raw_addr, "proved_zero_write", True):
                disqualified_guards.add(addr_int)
                continue
            is_explicitly_proved = True
            pw = g.get("proved_max_width")
            if pw is None:
                pw = getattr(raw_addr, "proved_max_width", None)
        else:
            raw_addr = getattr(g, "address", g)
            if isinstance(raw_addr, bool) or not isinstance(raw_addr, int):
                continue
            addr_int = int(raw_addr)
            if not getattr(g, "proved_zero_write", True) or not getattr(raw_addr, "proved_zero_write", True):
                disqualified_guards.add(addr_int)
                continue
            is_explicitly_proved = (
                getattr(g, "proved_zero_write", None) is True
                or getattr(raw_addr, "proved_zero_write", None) is True
            )
            pw = getattr(raw_addr, "proved_max_width", None)
        raw_guards.add(addr_int)
        if is_explicitly_proved:
            proved_guards.add(addr_int)
        eff_pw = pw if (isinstance(pw, int) and not isinstance(pw, bool) and pw > 0) else 4
        prev_pw = guard_max_widths.get(addr_int)
        guard_max_widths[addr_int] = eff_pw if prev_pw is None else min(prev_pw, eff_pw)
    if disqualified_guards:
        raw_guards.difference_update(disqualified_guards)
        proved_guards.difference_update(disqualified_guards)
        for dq in disqualified_guards:
            guard_max_widths.pop(dq, None)
    if not blocks:
        return StrippedCfgResult(None, (), (), None, {}, (), (), 0, 0, 0, 1.0, "flowchart TD")

    block_map = {b.address: b for b in blocks}
    ordered_addrs, arch = sorted(block_map), _detect_arch(blocks)
    guards = _filter_unwritten_bss_guards(blocks, raw_guards, arch=arch)
    listing_adj = {b.address: [s for s in b.successors if s in block_map] for b in blocks}
    adj = {a: list(s) for a, s in listing_adj.items()}
    preds: dict[int, list[int]] = defaultdict(list)
    for src, succs in adj.items():
        for dst in succs:
            preds[dst].append(src)
    entry_addr = next((a for a in ordered_addrs if not preds.get(a)), ordered_addrs[0])

    indirect_sites, ibr_edges = _analyze_indirect_branches(
        blocks, block_map, ordered_addrs, preds, entry_addr, _make_memory_reader(memory),
        valid_target_ranges, max_table_entries=max_table_entries, arch=arch, image_base=image_base,
        chained_fixup_slots=chained_fixup_slots,
    )
    for site in indirect_sites:
        if not site.advisory and site.resolved_targets:
            ss = adj.setdefault(site.block_addr, [])
            for rt in site.resolved_targets:
                db = rt if rt in block_map else ((rt & ~1) if (arch == "arm32" and (rt & ~1) in block_map) else None)
                if db is not None and db not in ss:
                    ss.append(db)
                    preds[db].append(site.block_addr)

    def _scc_rank(c: list[int]) -> tuple[int, int, int]:
        cs = set(c)
        return (len(c), sum(1 for u in c for v in adj.get(u, ()) if v in cs), -min(c))

    worklist = sorted([c for c in _tarjan_sccs(ordered_addrs, adj) if len(c) >= 2 or (len(c) == 1 and c[0] in adj.get(c[0], ()))], key=_scc_rank, reverse=True)
    cap_d, claimed, disp_ctxs = max(1, int(max_dispatchers)), set(), []
    while worklist and len(disp_ctxs) < cap_d:
        comp = worklist.pop(0)
        if (ctx := _discover_dispatcher_in_scc(comp, adj=adj, preds=preds, block_map=block_map, entry_addr=entry_addr, already_claimed_skeleton=claimed, require_min_cases=1 if not disp_ctxs else 2)) is None:
            continue
        disp_ctxs.append(ctx)
        claimed.update(ctx.skeleton_addrs)
        if len(rem := sorted(set(comp) - claimed)) >= 2 and len(disp_ctxs) < cap_d:
            rset = set(rem)
            if subs := [sc for sc in _tarjan_sccs(rem, {u: [v for v in adj.get(u, ()) if v in rset] for u in rem}) if len(sc) >= 2]:
                worklist = sorted(worklist + subs, key=_scc_rank, reverse=True)

    primary = disp_ctxs[0] if disp_ctxs else None
    dispatcher = primary.address if primary else None
    pre_disps: set[int] = set().union(*(d.pre_dispatchers for d in disp_ctxs)) if disp_ctxs else set()
    disp_blocks: set[int] = set().union(*(d.dispatcher_blocks for d in disp_ctxs)) if disp_ctxs else set()
    skeleton = disp_blocks | pre_disps
    skel_to_disp = {a: d for d in disp_ctxs for a in d.skeleton_addrs}

    def _disp_for(addr: int) -> _DispatcherCtx | None:
        if not disp_ctxs:
            return None
        for s in listing_adj.get(addr, ()):
            if s in skel_to_disp:
                return skel_to_disp[s]
        enc = [d for d in disp_ctxs if addr in d.scc_set]
        return min(enc, key=lambda d: len(d.scc_set)) if enc else primary

    eval_by_addr = {
        a: _eval_block_local(
            block_map[a],
            bd.state_reg if bd else None,
            bd.state_slot if bd else None,
            guards,
            listing_adj,
            arch=arch,
            guard_max_widths=guard_max_widths or None,
        )
        for a in ordered_addrs if a not in skeleton for bd in [_disp_for(a)]
    }
    glue_map: dict[int, tuple[_DispatcherCtx, int]] = {}
    for a in ordered_addrs:
        if a not in skeleton and a != entry_addr and len(ss := adj.get(a, [])) == 1 and ss[0] in skel_to_disp:
            td, ev = skel_to_disp[ss[0]], eval_by_addr[a]
            if not ev.state_guards and _is_pure_state_glue_block(block_map[a], ev, td.skeleton_addrs, adj):
                assert isinstance(ev.state_value, int)
                glue_map[a] = (td, ev.state_value & td.state_mask)

    for d in disp_ctxs:
        for cv, raw_dst in d.raw_state_targets.items():
            cur, seen_t = raw_dst, set()
            while cur in glue_map and cur not in seen_t:
                seen_t.add(cur)
                gd, ns = glue_map[cur]
                if gd is d and ns in d.raw_state_targets:
                    cur = d.raw_state_targets[ns]
                else:
                    break
            if cur not in skeleton:
                d.state_map[cv] = cur

    state_map: dict[int, int] = {}
    for d in reversed(disp_ctxs):
        state_map.update(d.state_map)

    excluded = skeleton | set(glue_map)
    real_blocks = [
        RealBlock(b.address, b.end_address, kept, stripped, len(b.instructions))
        for a in ordered_addrs if a not in excluded
        for b in [block_map[a]] for kept, stripped in [_strip_state_instructions(b, eval_by_addr[a], skeleton, adj)]
    ]

    def _bcf_evidence(used: frozenset[int]) -> str:
        return "proved_complete" if used and used <= proved_guards else "inferred"

    def _emit_state(
        src: int,
        disp: _DispatcherCtx,
        sv: int | None,
        *,
        is_cond: bool,
        cond: str | None = None,
        bcf: bool = False,
        evidence: str,
    ) -> Edge:
        mask = disp.state_mask
        if sv is not None and (m := sv & mask) in disp.state_map:
            disp.recovered_edges += 1
            return Edge(src, disp.state_map[m], "bcf_pruned" if bcf else ("conditional" if is_cond else "resolved"), cond, m, "zero_write_bss_guard" if bcf else None, "static_cff", evidence)
        return Edge(src, None, "unknown", cond, (sv & mask) if sv is not None else None, "unmapped_state_constant" if sv is not None else "unresolved_dynamic_state", "static_cff", "unresolved")

    def _follow_glue(dst: int, *, bump: bool = False) -> int:
        if dst in glue_map:
            gd, gv = glue_map[dst]
            if gv in gd.state_map:
                gd.recovered_edges += bump
                return gd.state_map[gv]
        return dst

    recovered_edges: list[Edge] = []
    for rb in real_blocks:
        addr = rb.address
        blk, ev, succs = block_map[addr], eval_by_addr[addr], listing_adj[addr]
        if ev.bcf_live_dst is not None and ev.bcf_dead_dst is not None:
            reason = f"zero_write_bss_guard:0x{ev.bcf_guard_addr:x}" if ev.bcf_guard_addr is not None else "zero_write_bss_guard"
            bcf_ev = _bcf_evidence(ev.bcf_guards)
            recovered_edges.extend([
                Edge(addr, _follow_glue(ev.bcf_live_dst, bump=True), "resolved", None, None, "bcf_folded", "ghidra_listing", bcf_ev),
                Edge(addr, _follow_glue(ev.bcf_dead_dst), "bcf_pruned", ev.bcf_dead_cond, None, reason, "ghidra_listing", bcf_ev),
            ])
        elif succs and all(s in skeleton for s in succs) and disp_ctxs:
            td, sv = skel_to_disp[succs[0]], ev.state_value
            state_ev = _bcf_evidence(ev.state_guards) if ev.state_guards else "proved_complete"
            if isinstance(sv, _CondState):
                if sv.taken is not None:
                    lv, dv = (sv.true_val, sv.false_val) if sv.taken else (sv.false_val, sv.true_val)
                    dc = _negate_cond(sv.condition) if sv.taken else sv.condition
                    recovered_edges.extend([
                        _emit_state(addr, td, lv, is_cond=False, evidence=state_ev),
                        _emit_state(addr, td, dv, is_cond=True, cond=dc, bcf=True, evidence=state_ev),
                    ])
                else:
                    recovered_edges.extend([
                        _emit_state(addr, td, sv.true_val, is_cond=True, cond=sv.condition, evidence=state_ev),
                        _emit_state(addr, td, sv.false_val, is_cond=True, cond=_negate_cond(sv.condition), evidence=state_ev),
                    ])
            elif isinstance(sv, int):
                recovered_edges.append(_emit_state(addr, td, sv, is_cond=False, evidence=state_ev))
            else:
                recovered_edges.append(Edge(addr, None, "unknown", None, None, "unresolved_dynamic_state", "static_cff", "unresolved"))
        elif succs:
            is_multi = len(succs) > 1
            li = _coerce_instruction(blk.instructions[-1]) if (is_multi and blk.instructions) else None
            bc, bt = (_extract_cond_branch(li.mnemonic) if li else None), (_parse_branch_target(li, succs) if li else None)
            for dst in succs:
                ec = (bc if dst == bt else _negate_cond(bc)) if (is_multi and bc and bt is not None) else None
                if dst in glue_map:
                    recovered_edges.append(_emit_state(addr, *glue_map[dst], is_cond=is_multi, cond=ec, evidence="proved_complete"))
                elif dst not in skeleton:
                    recovered_edges.append(Edge(addr, dst, "conditional" if is_multi else "resolved", ec, None, None, "ghidra_listing", "observed"))
                else:
                    recovered_edges.append(Edge(addr, None, "unknown", ec, None, "unresolved_skeleton_target", "static_cff", "unresolved"))

    ekeys = {(e.src, e.dst, e.condition if e.dst is None else None) for e in recovered_edges}
    for rb in real_blocks:
        for e in ibr_edges.get(rb.address, ()):
            ek = (e.src, e.dst, e.condition if e.dst is None else None)
            if ek not in ekeys:
                ekeys.add(ek)
                recovered_edges.append(e)

    has_cff, has_ibr, has_bcf = dispatcher is not None, bool(indirect_sites), any(e.status == "bcf_pruned" for e in recovered_edges)
    pattern = "hybrid" if (has_cff and has_ibr) else ("indirect_jump_table" if has_ibr else ("cff" if has_cff else ("bcf" if has_bcf else "none")))
    orig_i, kept_i = sum(len(b.instructions) for b in blocks), sum(len(rb.instructions) for rb in real_blocks)
    comp = 1.0 if orig_i == 0 else (float(orig_i) if kept_i == 0 else round(orig_i / kept_i, 4))
    dinfos = tuple(DispatcherInfo(d.address, d.state_var_canonical, d.state_storage, len(d.state_map), d.recovered_edges, tuple(sorted(d.pre_dispatchers)), tuple(sorted(d.dispatcher_blocks))) for d in disp_ctxs)
    return StrippedCfgResult(
        dispatcher, tuple(sorted(pre_disps)), tuple(sorted(disp_blocks)),
        primary.state_var_display if primary else None, state_map, tuple(real_blocks), tuple(recovered_edges),
        len(blocks), orig_i, kept_i, comp, _render_mermaid(real_blocks, recovered_edges),
        tuple(indirect_sites), pattern, len(dinfos), dinfos,
    )


strip_ollvm_function = strip_ollvm_cfg

_UNARY_AST_OPS: dict[type[ast.unaryop], Callable[[int], int]] = {ast.Invert: operator.invert, ast.USub: operator.neg, ast.UAdd: operator.pos}
_BIN_AST_OPS: dict[type[ast.operator], Callable[[int, int], int]] = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.BitXor: operator.xor, ast.BitAnd: operator.and_, ast.BitOr: operator.or_}


def _to_i64(val: int) -> int:
    v = val & _MASK64
    return v - _MOD64 if v >= _SIGN64 else v


def _validate_and_collect_vars(tree: ast.AST) -> list[str]:
    seen: set[str] = set()

    def _walk(node: ast.AST) -> None:
        if isinstance(node, ast.Expression):
            _walk(node.body)
        elif isinstance(node, ast.BinOp):
            if type(node.op) not in _BIN_AST_OPS:
                raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
            _walk(node.left)
            _walk(node.right)
        elif isinstance(node, ast.UnaryOp):
            if type(node.op) not in _UNARY_AST_OPS:
                raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
            _walk(node.operand)
        elif isinstance(node, ast.Name):
            seen.add(node.id)
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, int):
                raise ValueError(f"Only integer constants are supported, got {type(node.value).__name__}")
        else:
            raise ValueError(f"Unsupported AST node: {type(node).__name__}")

    _walk(tree)
    return sorted(seen)


def _eval_ast_u64(node: ast.AST, env: dict[str, int]) -> int:
    if isinstance(node, ast.Expression):
        return _eval_ast_u64(node.body, env)
    if isinstance(node, ast.Constant):
        return int(node.value) & _MASK64  # type: ignore[arg-type]
    if isinstance(node, ast.Name):
        return env[node.id] & _MASK64
    if isinstance(node, ast.UnaryOp) and (fn := _UNARY_AST_OPS.get(type(node.op))) is not None:
        return fn(_eval_ast_u64(node.operand, env)) & _MASK64
    if isinstance(node, ast.BinOp) and (fn := _BIN_AST_OPS.get(type(node.op))) is not None:
        return fn(_eval_ast_u64(node.left, env), _eval_ast_u64(node.right, env)) & _MASK64
    raise ValueError(f"Unsupported AST node: {type(node).__name__}")


def _format_bool_pattern(bits: tuple[int, ...], variables: Sequence[str]) -> str | None:
    k = len(variables)
    if k == 1:
        return variables[0] if bits == (0, 1) else None
    if k == 2:
        x, y = variables
        return {(0, 1, 0, 1): x, (0, 0, 1, 1): y, (0, 0, 0, 1): f"{x} & {y}", (0, 1, 1, 1): f"{x} | {y}", (0, 1, 1, 0): f"{x} ^ {y}", (0, 1, 0, 0): f"{x} & ~{y}", (0, 0, 1, 0): f"~{x} & {y}"}.get(bits)
    if k == 3:
        x, y, z = variables
        b = [tuple((i >> idx) & 1 for i in range(8)) for idx in range(3)]
        pats: dict[tuple[int, ...], str] = {b[0]: x, b[1]: y, b[2]: z}
        for (i, j), (vi, vj) in (((0, 1), (x, y)), ((0, 2), (x, z)), ((1, 2), (y, z))):
            for fn, sym in ((operator.and_, "&"), (operator.or_, "|"), (operator.xor, "^")):
                pats[tuple(fn(p, q) for p, q in zip(b[i], b[j]))] = f"{vi} {sym} {vj}"
        for fn, sym in ((operator.and_, "&"), (operator.or_, "|"), (operator.xor, "^")):
            pats[tuple(fn(fn(p, q), r) for p, q, r in zip(b[0], b[1], b[2]))] = f"{x} {sym} {y} {sym} {z}"
        return pats.get(bits)
    return None


def _format_linear_terms(terms: list[tuple[int, str]], const: int) -> str:
    parts: list[str] = []
    for coeff, atom in sorted(terms, key=lambda t: (0 if t[0] > 0 else 1, t[1])):
        if coeff == 0:
            continue
        w = f"({atom})" if any(op in atom for op in (" & ", " | ", " ^ ")) else atom
        if not parts:
            parts.append(atom if coeff == 1 else (f"-{w}" if coeff == -1 else f"{coeff}*{w}"))
        else:
            sign, mag = ("+" if coeff > 0 else "-"), abs(coeff)
            parts.append(f" {sign} {w}" if mag == 1 else f" {sign} {mag}*{w}")
    if const != 0:
        return str(const) if not parts else "".join(parts) + (f" + {const}" if const > 0 else f" - {-const}")
    return "".join(parts) if parts else "0"


def _synthesize_from_truth_table(truth_table: list[int], variables: Sequence[str]) -> str:
    k, n_pts = len(variables), 1 << len(variables)
    coeffs = list(truth_table)
    for bit in range(k):
        step = 1 << bit
        for mask in range(n_pts):
            if mask & step:
                coeffs[mask] = _to_i64(coeffs[mask] - coeffs[mask ^ step])
    c0 = coeffs[0]
    if all(coeffs[m] == 0 for m in range(1, n_pts)):
        return str(c0)
    shifted = [_to_i64(v - c0) for v in truth_table]
    if len(nz := {u for u in shifted if u != 0}) == 1:
        a = next(iter(nz))
        if (pat := _format_bool_pattern(tuple(1 if u == a else 0 for u in shifted), variables)) is not None:
            if a == -1 and c0 == -1:
                return f"~({pat})" if any(op in pat for op in (" & ", " | ", " ^ ")) else f"~{pat}"
            return pat if (a == 1 and c0 == 0) else _format_linear_terms([(a, pat)], c0)
    work, factored = list(coeffs), []
    for i in range(k):
        for j in range(i + 1, k):
            pm = (1 << i) | (1 << j)
            if (cp := work[pm]) == 0:
                continue
            ci, cj = work[1 << i], work[1 << j]
            if cp % 2 == 0 and ci == -cp // 2 and cj == -cp // 2:
                factored.append((-cp // 2, f"{variables[i]} ^ {variables[j]}"))
                work[1 << i] = work[1 << j] = work[pm] = 0
            elif ci == -cp and cj == -cp:
                factored.append((-cp, f"{variables[i]} | {variables[j]}"))
                work[1 << i] = work[1 << j] = work[pm] = 0
    for mask in range(1, n_pts):
        if work[mask] != 0:
            factored.append((work[mask], " & ".join(variables[b] for b in range(k) if mask & (1 << b))))
    return _format_linear_terms(factored, c0)


def _mba_kind(node: ast.AST) -> str | None:
    """Return 'bitwise', 'linear', or None; truth-table identity holds for linear MBAs."""
    if isinstance(node, ast.Expression):
        return _mba_kind(node.body)
    if not any(isinstance(n, ast.Name) for n in ast.walk(node)):
        return "bitwise"
    if isinstance(node, ast.Name):
        return "bitwise"
    if isinstance(node, ast.UnaryOp):
        kind = _mba_kind(node.operand)
        return kind if isinstance(node.op, (ast.Invert, ast.UAdd)) else ("linear" if kind else None)
    if not isinstance(node, ast.BinOp):
        return None
    left, right = _mba_kind(node.left), _mba_kind(node.right)
    if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor)):
        return "bitwise" if left == right == "bitwise" else None
    if isinstance(node.op, ast.Mult):
        has_const = any(not any(isinstance(n, ast.Name) for n in ast.walk(s)) for s in (node.left, node.right))
        return "linear" if has_const and left and right else None
    return "linear" if left and right else None


def simplify_linear_mba(expr: str) -> dict[str, Any]:
    """Simplify a linear Mixed Boolean-Arithmetic (MBA) expression over ``k <= 4`` variables."""
    original = expr.strip()
    if not original:
        raise ValueError("Expression must be non-empty")
    try:
        orig_tree = ast.parse(original, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid expression syntax: {exc}") from exc
    variables = _validate_and_collect_vars(orig_tree)
    if (k := len(variables)) > 4:
        raise ValueError(f"Linear MBA truth-table simplifier supports at most 4 variables, got {k}: {variables}")
    tt = [_to_i64(_eval_ast_u64(orig_tree, {variables[b]: (m >> b) & 1 for b in range(k)})) for m in range(1 << k)]
    candidate = _synthesize_from_truth_table(tt, variables)
    cand_tree = ast.parse(candidate, mode="eval")
    eq_vecs = sum(
        _eval_ast_u64(orig_tree, env) == _eval_ast_u64(cand_tree, env)
        for vec in _MBA_VERIFY_VECTORS for env in [{variables[b]: vec[b] for b in range(k)}]
    )
    sampled = eq_vecs == len(_MBA_VERIFY_VECTORS)
    linear = _mba_kind(orig_tree) is not None
    verified = sampled and linear
    return {
        "original": original,
        "simplified": candidate if verified else original,
        "verified": verified,
        "proof": "linear_identity" if verified else ("sampled_only" if sampled else "none"),
        "variables": variables,
        "equivalent_vectors": eq_vecs,
    }


@dataclass(frozen=True, slots=True)
class _SymExpr:
    expr: str
    variables: frozenset[str]
    op_count: int
    start_addr: int
    has_bitwise: bool


_MBA_UNARY = {"MVN": ("~", True), "NOT": ("~", True), "NEG": ("-", False), "NEGS": ("-", False)}
_MBA_BINOPS = {
    "ADD": ("+", False, False), "ADDS": ("+", False, False), "SUB": ("-", False, False), "SUBS": ("-", False, False),
    "AND": ("&", True, False), "ANDS": ("&", True, False), "ORR": ("|", True, False), "OR": ("|", True, False),
    "EOR": ("^", True, False), "XOR": ("^", True, False), "BIC": ("&", True, True), "BICS": ("&", True, True),
    "ORN": ("|", True, True), "EON": ("^", True, True),
}


def _count_ast_ops(expr: str) -> int:
    return sum(isinstance(n, (ast.BinOp, ast.UnaryOp)) for n in ast.walk(ast.parse(expr, mode="eval")))


def _parse_mba_shift_strict(ops: list[str], start_idx: int) -> tuple[int, bool]:
    if start_idx >= len(ops):
        return 0, True
    if len(ops) - start_idx > 1:
        return 0, False
    if not (tok := ops[start_idx].strip().upper()):
        return 0, True
    return (v, True) if tok.startswith("LSL") and (v := _parse_int(tok[3:].strip())) is not None and 0 <= v <= 3 else (0, False)


def scan_function_mba(blocks: Sequence[BasicBlockNode], *, max_sites: int = 64) -> dict[str, Any]:
    """Scan a function's basic blocks for linear MBA instruction sequences and simplify them."""
    total_insns, sites, cap, arch = 0, [], max(1, min(int(max_sites), 256)), _detect_arch(blocks)
    for blk in blocks:
        insns = [_coerce_instruction(raw) for raw in blk.instructions]
        total_insns += len(insns)
        sym: dict[str, _SymExpr] = {}
        block_sites: list[dict[str, Any]] = []

        def _get_sym(tok: str, addr: int) -> _SymExpr | None:
            if _is_zero_reg(tok):
                return _SymExpr("0", frozenset(), 0, addr, False)
            if (imm := _parse_int(tok)) is not None:
                return _SymExpr(str(imm), frozenset(), 0, addr, False) if -65536 <= imm <= 65536 else None
            if (cr := _canon_reg(tok, arch=arch)) is None:
                return None
            if (ex := sym.get(cr)) is not None:
                return ex
            vname = low if (low := tok.strip().lower()).isidentifier() else cr
            return _SymExpr(vname, frozenset({vname}), 0, addr, False)

        for insn in insns:
            mn, ops = insn.mnemonic.upper(), _split_operands(insn.operands)
            if not ops:
                continue
            dst_tok, dst_reg, new_sym = ops[0].strip().lower(), None, None
            if mn in ("MOV", "MOVZ") and len(ops) >= 2:
                if (dst_reg := _canon_reg(ops[0], arch=arch)) is not None:
                    if (imm := _parse_int(ops[1])) is not None:
                        sh = (_parse_int(t[3:].strip()) if (t := ops[2].strip().upper()).startswith("LSL") else None) if len(ops) >= 3 else 0
                        if sh is not None and 0 <= sh <= 48 and -65536 <= (sv := imm << sh) <= 65536:
                            sym[dst_reg] = _SymExpr(str(sv), frozenset(), 0, insn.address, False)
                        else:
                            sym.pop(dst_reg, None)
                    else:
                        sh_v, sh_ok = _parse_mba_shift_strict(ops, 2)
                        if sh_ok and (ss := _get_sym(ops[1], insn.address)) is not None and ss.op_count <= 16:
                            sym[dst_reg] = _SymExpr(f"({1 << sh_v} * {ss.expr})", ss.variables, ss.op_count + 1, ss.start_addr, ss.has_bitwise) if sh_v > 0 else ss
                        else:
                            sym.pop(dst_reg, None)
                continue
            if mn in _MBA_UNARY:
                op_ch, sets_bw = _MBA_UNARY[mn]
                dst_reg = _canon_reg(ops[0], arch=arch)
                sh_v, sh_ok = _parse_mba_shift_strict(ops, 2) if len(ops) >= 3 else (0, True)
                if dst_reg is not None and sh_ok and (ss := _get_sym(ops[1] if len(ops) >= 2 else ops[0], insn.address)) is not None and ss.op_count < 16:
                    inner = f"({1 << sh_v} * {ss.expr})" if sh_v > 0 else ss.expr
                    new_sym = _SymExpr(f"({op_ch}{inner})", ss.variables, ss.op_count + 1 + (sh_v > 0), ss.start_addr, sets_bw or ss.has_bitwise)
            elif mn in ("LSL", "SHL") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0], arch=arch)
                st, sh_t = (ops[1], ops[2]) if len(ops) >= 3 else (ops[0], ops[1])
                if dst_reg is not None and (ss := _get_sym(st, insn.address)) is not None and (sh_v := _parse_int(sh_t)) is not None and 1 <= sh_v <= 3 and ss.op_count < 16:
                    new_sym = _SymExpr(f"({1 << sh_v} * {ss.expr})", ss.variables, ss.op_count + 1, ss.start_addr, ss.has_bitwise)
            elif (mn in _MBA_BINOPS or mn == "MUL") and len(ops) >= 2:
                dst_reg = _canon_reg(ops[0], arch=arch)
                lt, rt = (ops[1], ops[2]) if len(ops) >= 3 else (ops[0], ops[1])
                sh, sh_ok = _parse_mba_shift_strict(ops, 3) if len(ops) >= 3 else (0, True)
                if dst_reg is not None and sh_ok and (ls := _get_sym(lt, insn.address)) is not None and (rs := _get_sym(rt, insn.address)) is not None and ls.op_count + rs.op_count < 16 and len(cv := ls.variables | rs.variables) <= 4:
                    re_ = f"({1 << sh} * {rs.expr})" if 1 <= sh <= 3 else rs.expr
                    sa, bops, hbw = min(ls.start_addr, rs.start_addr), ls.op_count + rs.op_count + (1 <= sh <= 3) + 1, ls.has_bitwise or rs.has_bitwise
                    if mn == "MUL":
                        if sh == 0 and (not ls.variables or not rs.variables):
                            new_sym = _SymExpr(f"({ls.expr} * {re_})", cv, bops, sa, hbw)
                    else:
                        sop, ibw, irhs = _MBA_BINOPS[mn]
                        new_sym = _SymExpr(f"({ls.expr} {sop} {f'(~{re_})' if irhs else re_})", cv, bops + irhs, sa, hbw or ibw)
            else:
                if mn in _CALL_MNEMONICS:
                    sym.clear()
                elif mn not in (_UNCOND_BRANCH_MNEMONICS | _RET_MNEMONICS | _STORE_MNEMONICS | _CMP_MNEMONICS) and _extract_cond_branch(mn) is None:
                    if (ir := _canon_reg(ops[0], arch=arch)) is not None:
                        sym.pop(ir, None)
                continue

            if dst_reg is None:
                continue
            if new_sym is None:
                sym.pop(dst_reg, None)
                continue
            sym[dst_reg] = new_sym
            if new_sym.has_bitwise and new_sym.op_count >= 2 and 1 <= len(new_sym.variables) <= 4:
                try:
                    res = simplify_linear_mba(new_sym.expr)
                except ValueError:
                    continue
                if res.get("verified") and (so := _count_ast_ops(res["simplified"])) < (oo := _count_ast_ops(new_sym.expr)):
                    block_sites = [p for p in block_sites if not (p["_s"] >= new_sym.start_addr and p["_e"] < insn.address and p["dst_reg"] == dst_tok)]
                    block_sites.append({
                        "address": f"0x{insn.address:x}", "start_address": f"0x{new_sym.start_addr:x}",
                        "block_address": f"0x{blk.address:x}", "dst_reg": dst_tok,
                        "original": new_sym.expr, "simplified": res["simplified"], "verified": True,
                        "variables": res["variables"], "equivalent_vectors": res["equivalent_vectors"],
                        "original_ops": oo, "simplified_ops": so, "_s": new_sym.start_addr, "_e": insn.address,
                    })

        for s in block_sites:
            s.pop("_s", None)
            s.pop("_e", None)
            sites.append(s)
            if len(sites) >= cap:
                break
        if len(sites) >= cap:
            break
    return {"mode": "mba", "scanned_blocks": len(blocks), "scanned_instructions": total_insns, "mba_count": len(sites), "sites": sites}
