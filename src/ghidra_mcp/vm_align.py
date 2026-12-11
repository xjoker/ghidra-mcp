"""Cross-build VM handler behavioral fingerprinting and semantic-hash alignment.

Pure-Python static analysis utilities that defeat per-build opcode randomization
across multiple binary versions loaded in ``ghidra-mcp``:

1. **Handler Behavioral Fingerprinting** (:func:`compute_handler_fingerprint`):
   - Maps ARM64 / ARM32 / x86 / x86-64 instructions into 11 register-name- and
     immediate-constant-invariant semantic categories (``arith``, ``logic``,
     ``shift``, ``mul_div``, ``mem_load``, ``mem_store``, ``branch``, ``call``,
     ``cmp``, ``stack``, ``move``) plus canonicalized external call targets
     (``ext_calls``).
   - Computes an L1-normalized frequency vector and a deterministic SHA-256
     ``semantic_hash`` over the sorted bucket multiset, external call set, and
     basic-block count.
2. **Dispatcher & Handler Extraction** (:func:`extract_vm_handlers`):
   - Reuses :class:`BasicBlockNode` and :class:`InstructionNode` (or compatible
     dicts/dataclasses) from :mod:`ghidra_mcp.ollvm_strip`.
   - Detects high-fanout dispatch headers (``out_deg >= min_handlers``) with
     back-edges returning to the dispatch loop header (supporting both direct
     dispatchers and pre-dispatcher fetch/decode loops).
   - Extracts each handler's entry block plus reachable private body blocks
     (stopping at the dispatcher boundary, other handler entries, and shared
     post-handler merge tails).
3. **Cross-Build Handler Alignment** (:func:`align_vm_handlers`):
   - Scores baseline-to-target handler pairs using cosine similarity of
     normalized op-category vectors, Jaccard similarity of external call sets,
     and an exact ``semantic_hash`` bonus.
   - Performs deterministic greedy 1-to-1 matching above ``min_similarity`` and
     flags ambiguous near-ties within ``ambiguity_margin`` (default ``0.03``).
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any

from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode

__all__ = [
    "BasicBlockNode",
    "HandlerFingerprint",
    "InstructionNode",
    "SEMANTIC_CATEGORIES",
    "VmHandlerProfile",
    "align_vm_handlers",
    "compute_handler_fingerprint",
    "extract_vm_handlers",
]

# ---------------------------------------------------------------------------
# Canonical Semantic Categories & Mnemonic Tables
# ---------------------------------------------------------------------------

SEMANTIC_CATEGORIES: tuple[str, ...] = (
    "arith",
    "logic",
    "shift",
    "mul_div",
    "mem_load",
    "mem_store",
    "branch",
    "call",
    "cmp",
    "stack",
    "move",
)

_IGNORED_MNEMONICS: frozenset[str] = frozenset(
    {
        "NOP",
        "HINT",
        "BTI",
        "ENDBR64",
        "ENDBR32",
        "DMB",
        "DSB",
        "ISB",
        "YIELD",
        "WFE",
        "WFI",
        "SEV",
        "SEVL",
        "UD2",
        "BRK",
        "PACIA",
        "PACIB",
        "PACIASP",
        "PACIBSP",
        "PACIAZ",
        "PACIBZ",
        "AUTIA",
        "AUTIB",
        "AUTIASP",
        "AUTIBSP",
        "AUTIAZ",
        "AUTIBZ",
        "XPACI",
        "XPACD",
    }
)

_ARITH_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "ADD",
        "ADDS",
        "ADC",
        "ADCS",
        "SUB",
        "SUBS",
        "SBC",
        "SBCS",
        "NEG",
        "NEGS",
        "NGC",
        "NGCS",
        "RSB",
        "RSBS",
        "RSC",
        "ABS",
        "FADD",
        "FSUB",
        "FNEG",
        "FABS",
        "SADDL",
        "UADDL",
        "SSUBL",
        "USUBL",
        "ADDW",
        "SUBW",
        # x86 / x86-64
        "SBB",
        "INC",
        "DEC",
        "XADD",
        "ADDSS",
        "ADDSD",
        "SUBSS",
        "SUBSD",
        "PADDB",
        "PADDW",
        "PADDD",
        "PADDQ",
        "PSUBB",
        "PSUBW",
        "PSUBD",
        "PSUBQ",
    }
)

_LOGIC_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "AND",
        "ANDS",
        "ORR",
        "ORN",
        "EOR",
        "EON",
        "BIC",
        "BICS",
        "MVN",
        "CLZ",
        "CLS",
        "RBIT",
        "REV",
        "REV16",
        "REV32",
        "REV64",
        "CNT",
        "BFI",
        "BFXIL",
        "BFM",
        "UBFX",
        "SBFX",
        # x86 / x86-64
        "OR",
        "XOR",
        "NOT",
        "ANDN",
        "PXOR",
        "POR",
        "PAND",
        "PANDN",
        "BSWAP",
        "POPCNT",
        "LZCNT",
        "TZCNT",
        "BSF",
        "BSR",
        "BT",
        "BTS",
        "BTR",
        "BTC",
    }
)

_SHIFT_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "LSL",
        "LSLV",
        "LSR",
        "LSRV",
        "ASR",
        "ASRV",
        "ROR",
        "RORV",
        "RRX",
        "EXTR",
        "UBFM",
        "SBFM",
        # x86 / x86-64
        "SHL",
        "SHR",
        "SAL",
        "SAR",
        "ROL",
        "RCL",
        "RCR",
        "SHLD",
        "SHRD",
        "SHLX",
        "SHRX",
        "SARX",
        "RORX",
        "PSLLW",
        "PSLLD",
        "PSLLQ",
        "PSRLW",
        "PSRLD",
        "PSRLQ",
        "PSRAW",
        "PSRAD",
    }
)

_MUL_DIV_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "MUL",
        "MADD",
        "MSUB",
        "MNEG",
        "SMULL",
        "UMULL",
        "SMADDL",
        "UMADDL",
        "SMSUBL",
        "UMSUBL",
        "SMULH",
        "UMULH",
        "SDIV",
        "UDIV",
        "MLA",
        "MLS",
        "FMUL",
        "FDIV",
        "FMADD",
        "FMSUB",
        "PMUL",
        "PMULL",
        # x86 / x86-64
        "IMUL",
        "DIV",
        "IDIV",
        "MULX",
        "MULSS",
        "MULSD",
        "DIVSS",
        "DIVSD",
        "PMULLW",
        "PMULLD",
        "PMULUDQ",
    }
)

_MEM_LOAD_MNEMONICS: frozenset[str] = frozenset(
    {
        "LDR",
        "LDRB",
        "LDRH",
        "LDRSB",
        "LDRSH",
        "LDRSW",
        "LDUR",
        "LDURB",
        "LDURH",
        "LDURSB",
        "LDURSH",
        "LDURSW",
        "LDP",
        "LDNP",
        "LDAR",
        "LDARB",
        "LDARH",
        "LDAXR",
        "LDXR",
        "LDM",
        "LDMIA",
        "LDMDB",
        "LDRD",
        "VLDR",
        "LD1",
        "LD2",
        "LD3",
        "LD4",
        "LODSB",
        "LODSW",
        "LODSD",
        "LODSQ",
    }
)

_MEM_STORE_MNEMONICS: frozenset[str] = frozenset(
    {
        "STR",
        "STRB",
        "STRH",
        "STUR",
        "STURB",
        "STURH",
        "STP",
        "STNP",
        "STLR",
        "STLRB",
        "STLRH",
        "STLXR",
        "STXR",
        "STM",
        "STMIA",
        "STMDB",
        "STRD",
        "VSTR",
        "ST1",
        "ST2",
        "ST3",
        "ST4",
        "STOSB",
        "STOSW",
        "STOSD",
        "STOSQ",
    }
)

_STACK_MNEMONICS: frozenset[str] = frozenset(
    {
        "PUSH",
        "POP",
        "PUSHF",
        "POPF",
        "PUSHFQ",
        "POPFQ",
        "PUSHA",
        "POPA",
        "ENTER",
        "LEAVE",
    }
)

_CALL_MNEMONICS: frozenset[str] = frozenset(
    {
        "BL",
        "BLR",
        "BLX",
        "BLRAA",
        "BLRAB",
        "BLRAAZ",
        "BLRABZ",
        "CALL",
        "SVC",
        "HVC",
        "SMC",
        "SYSCALL",
        "SYSENTER",
        "INT",
    }
)

_BRANCH_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "B",
        "BR",
        "BRAA",
        "BRAB",
        "BX",
        "BEQ",
        "BNE",
        "BLT",
        "BGE",
        "BLE",
        "BGT",
        "BLO",
        "BHS",
        "BCC",
        "BCS",
        "BLS",
        "BHI",
        "BMI",
        "BPL",
        "BVS",
        "BVC",
        "CBZ",
        "CBNZ",
        "TBZ",
        "TBNZ",
        "RET",
        "RETAA",
        "RETAB",
        # x86 / x86-64
        "JMP",
        "JE",
        "JZ",
        "JNE",
        "JNZ",
        "JL",
        "JNGE",
        "JGE",
        "JNL",
        "JLE",
        "JNG",
        "JG",
        "JNLE",
        "JB",
        "JNAE",
        "JC",
        "JAE",
        "JNB",
        "JNC",
        "JBE",
        "JNA",
        "JA",
        "JNBE",
        "JS",
        "JNS",
        "JO",
        "JNO",
        "JP",
        "JPE",
        "JNP",
        "JPO",
        "JCXZ",
        "JECXZ",
        "JRCXZ",
        "LOOP",
        "LOOPE",
        "LOOPNE",
        "RETN",
        "RETF",
    }
)

_CMP_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "CMP",
        "CMN",
        "TST",
        "TEQ",
        "CCMP",
        "CCMN",
        "FCMP",
        "FCMPE",
        "CSET",
        "CSETM",
        # x86 / x86-64
        "TEST",
        "UCOMISS",
        "UCOMISD",
        "COMISS",
        "COMISD",
        "PCMPEQB",
        "PCMPEQW",
        "PCMPEQD",
        "PCMPGTB",
        "PCMPGTW",
        "PCMPGTD",
    }
)

_MOVE_MNEMONICS: frozenset[str] = frozenset(
    {
        # ARM64 / ARM32
        "MOV",
        "MOVZ",
        "MOVN",
        "MOVK",
        "FMOV",
        "CSEL",
        "CSINC",
        "CSINV",
        "CSNEG",
        "ADR",
        "ADRP",
        "SXTB",
        "SXTH",
        "SXTW",
        "UXTB",
        "UXTH",
        "UXTW",
        "DUP",
        "INS",
        "UMOV",
        "SMOV",
        "FCVT",
        "SCVTF",
        "UCVTF",
        "FCVTZS",
        "FCVTZU",
        # x86 / x86-64
        "MOVZX",
        "MOVSX",
        "MOVSXD",
        "LEA",
        "CDQ",
        "CQO",
        "CBW",
        "CWDE",
        "CDQE",
        "XCHG",
        "MOVAPS",
        "MOVUPS",
        "MOVDQA",
        "MOVDQU",
        "MOVQ",
        "MOVD",
    }
)

_X86_MEM_MOV_MNEMONICS: frozenset[str] = frozenset(
    {
        "MOV",
        "MOVZX",
        "MOVSX",
        "MOVSXD",
        "MOVAPS",
        "MOVUPS",
        "MOVDQA",
        "MOVDQU",
        "MOVQ",
        "MOVD",
    }
)

_STACK_BASE_RE = re.compile(r"\[\s*(?:sp|rsp|esp)\b", re.IGNORECASE)
_HEX_ONLY_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")
_AUTO_LABEL_RE = re.compile(r"^(?:FUN|sub|LAB|loc|off|DAT|PTR|unk)_[0-9a-fA-F]+$", re.IGNORECASE)
_PURE_REG_RE = re.compile(
    r"^(?:[wx](?:\d{1,2}|zr)|r(?:1[0-5]|[0-9])[dwb]?|e?[abcd]x|r[abcd]x|"
    r"[er]?[sd]i|[er]?[sb]p|[abcd][hl]|sp|lr|pc|fp|ip|xzr|wzr|"
    r"[xyz]?mm\d{1,2}|[vqdhsb]\d{1,2})$",
    re.IGNORECASE,
)
_EXT_CALL_PREFIX_RE = re.compile(r"^(?:EXTERNAL::|sym\.imp\.|imp\.|plt\.)", re.IGNORECASE)
_EXT_CALL_SUFFIX_RE = re.compile(r"(?:@plt|@got)$", re.IGNORECASE)
_ZERO_REG_RE = re.compile(r"^[wx]zr$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Public Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HandlerFingerprint:
    """Register- and constant-invariant behavioral fingerprint of a VM handler."""

    counts: dict[str, int]
    vector: tuple[float, ...]
    ext_calls: tuple[str, ...]
    block_count: int
    insn_count: int
    semantic_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": {cat: self.counts.get(cat, 0) for cat in SEMANTIC_CATEGORIES},
            "vector": {
                cat: round(val, 6)
                for cat, val in zip(SEMANTIC_CATEGORIES, self.vector, strict=True)
            },
            "ext_calls": list(self.ext_calls),
            "block_count": self.block_count,
            "insn_count": self.insn_count,
            "semantic_hash": self.semantic_hash,
        }


@dataclass(frozen=True, slots=True)
class VmHandlerProfile:
    """Extracted VM handler slice and its behavioral fingerprint."""

    handler_id: str
    entry_address: int
    block_count: int
    insn_count: int
    fingerprint: HandlerFingerprint
    opcode_label: str | None = None
    block_addresses: tuple[int, ...] = ()
    dispatcher_address: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "handler_id": self.handler_id,
            "entry_address": f"0x{self.entry_address:x}",
            "block_count": self.block_count,
            "insn_count": self.insn_count,
            "fingerprint": self.fingerprint.to_dict(),
            "opcode_label": self.opcode_label,
            "block_addresses": [f"0x{addr:x}" for addr in self.block_addresses],
            "dispatcher_address": (
                f"0x{self.dispatcher_address:x}"
                if self.dispatcher_address is not None
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Internal Input Coercion & Classification Helpers
# ---------------------------------------------------------------------------


def _parse_addr(value: Any) -> int:
    if isinstance(value, int):
        return value
    s = str(value).strip()
    return int(s, 0)


def _coerce_instruction(raw: Any) -> InstructionNode:
    if isinstance(raw, InstructionNode):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        parts = text.split(None, 1)
        mn = parts[0] if parts else ""
        ops = parts[1].strip() if len(parts) > 1 else ""
        return InstructionNode(address=0, mnemonic=mn, operands=ops, text=text)
    if isinstance(raw, Mapping):
        raw_addr = raw.get("address", 0)
        return InstructionNode(
            address=_parse_addr(raw_addr) if raw_addr is not None else 0,
            mnemonic=str(raw.get("mnemonic", "")),
            operands=raw.get("operands", ""),
            text=str(raw.get("text", "")),
        )
    raw_addr = getattr(raw, "address", 0)
    return InstructionNode(
        address=_parse_addr(raw_addr) if raw_addr is not None else 0,
        mnemonic=str(getattr(raw, "mnemonic", "")),
        operands=getattr(raw, "operands", ""),
        text=str(getattr(raw, "text", "")),
    )


def _coerce_block(raw: Any) -> BasicBlockNode:
    if isinstance(raw, BasicBlockNode):
        insns = tuple(_coerce_instruction(i) for i in raw.instructions)
        succs = tuple(_parse_addr(s) for s in raw.successors)
        return BasicBlockNode(
            address=_parse_addr(raw.address),
            end_address=_parse_addr(raw.end_address),
            successors=succs,
            instructions=insns,
        )
    if isinstance(raw, Mapping):
        addr = _parse_addr(raw["address"])
        end_addr = _parse_addr(raw.get("end_address", addr))
        succs = tuple(_parse_addr(s) for s in raw.get("successors", ()))
        insns = tuple(_coerce_instruction(i) for i in raw.get("instructions", ()))
        return BasicBlockNode(
            address=addr,
            end_address=end_addr,
            successors=succs,
            instructions=insns,
        )
    addr = _parse_addr(getattr(raw, "address", 0))
    end_addr = _parse_addr(getattr(raw, "end_address", addr))
    succs = tuple(_parse_addr(s) for s in getattr(raw, "successors", ()))
    insns = tuple(_coerce_instruction(i) for i in getattr(raw, "instructions", ()))
    return BasicBlockNode(
        address=addr,
        end_address=end_addr,
        successors=succs,
        instructions=insns,
    )


def _split_operands(operands: str | Sequence[str]) -> list[str]:
    if isinstance(operands, (tuple, list)):
        return [str(item).strip() for item in operands if str(item).strip()]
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
            tok = "".join(cur).strip()
            if tok:
                out.append(tok)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _normalize_ext_call_target(operands: str | Sequence[str], text: str) -> str | None:
    """Extract a canonical external symbol name from a call instruction, if any."""
    ops = _split_operands(operands)
    candidate = ops[0] if ops else ""
    if not candidate and text:
        parts = text.strip().split(None, 1)
        candidate = parts[1].strip() if len(parts) > 1 else ""
    if not candidate:
        return None

    # Strip trailing comments or decorators like "0x1000 <memcpy@plt>"
    angle_match = re.search(r"<([^>]+)>", candidate)
    if angle_match is not None:
        candidate = angle_match.group(1).strip()
    else:
        # Remove x86 memory/pointer qualifiers like "qword ptr [...]"
        candidate = candidate.split(";")[0].strip()
        if "[" in candidate or "]" in candidate:
            return None
        candidate = candidate.split()[-1].strip()

    candidate = candidate.strip("<>\"'`(),")
    if not candidate or candidate.startswith("#"):
        return None

    candidate = _EXT_CALL_PREFIX_RE.sub("", candidate)
    candidate = _EXT_CALL_SUFFIX_RE.sub("", candidate)
    # Strip offset suffixes like "memcpy+0x0"
    if "+" in candidate:
        candidate = candidate.split("+", 1)[0].strip()
    if not candidate:
        return None

    if _HEX_ONLY_RE.match(candidate):
        return None
    if _PURE_REG_RE.match(candidate):
        return None
    if _AUTO_LABEL_RE.match(candidate):
        return None
    return candidate


def _classify_instruction(insn: InstructionNode) -> tuple[str | None, str | None]:
    """Return ``(semantic_category, ext_call_name)`` for an instruction."""
    mn = insn.mnemonic.strip().upper()
    if not mn:
        if insn.text:
            parts = insn.text.strip().split(None, 1)
            mn = parts[0].upper() if parts else ""
        if not mn:
            return (None, None)

    if mn in _IGNORED_MNEMONICS:
        return (None, None)

    ops = _split_operands(insn.operands)
    ops_joined = ", ".join(ops)

    # 1. Explicit stack instructions
    if mn in _STACK_MNEMONICS:
        return ("stack", None)

    # 2. Calls (and optional external symbol extraction)
    if mn in _CALL_MNEMONICS:
        ext_name = _normalize_ext_call_target(insn.operands, insn.text)
        return ("call", ext_name)

    # 3. Branches (including ARM64 B.<cc>)
    if mn in _BRANCH_MNEMONICS or mn.startswith("B."):
        return ("branch", None)

    # 4. Flag-only ARM64 comparisons encoded as SUBS/ADDS/ANDS wzr/xzr, ...
    if mn in {"SUBS", "ADDS", "ANDS"} and ops and _ZERO_REG_RE.match(ops[0]):
        return ("cmp", None)

    # 5. Comparisons and flag materialization (SETcc on x86)
    if mn in _CMP_MNEMONICS or (mn.startswith("SET") and len(mn) in {4, 5}):
        return ("cmp", None)

    # 6. Memory loads & stores (distinguishing stack-frame [sp/rsp/esp] ops)
    if mn in _MEM_LOAD_MNEMONICS:
        if _STACK_BASE_RE.search(ops_joined):
            return ("stack", None)
        return ("mem_load", None)
    if mn in _MEM_STORE_MNEMONICS:
        if _STACK_BASE_RE.search(ops_joined):
            return ("stack", None)
        return ("mem_store", None)

    # x86 memory-referencing MOV variants (MOV reg, [mem] vs MOV [mem], reg)
    if mn in _X86_MEM_MOV_MNEMONICS and len(ops) >= 2:
        dst_has_mem = "[" in ops[0]
        src_has_mem = "[" in ops[1]
        if dst_has_mem or src_has_mem:
            if _STACK_BASE_RE.search(ops[0] if dst_has_mem else ops[1]):
                return ("stack", None)
            return ("mem_store" if dst_has_mem else "mem_load", None)

    # 7. Multiply / Divide
    if mn in _MUL_DIV_MNEMONICS:
        return ("mul_div", None)

    # 8. Shifts & Rotates
    if mn in _SHIFT_MNEMONICS:
        return ("shift", None)

    # 9. Bitwise / Logic
    if mn in _LOGIC_MNEMONICS:
        return ("logic", None)

    # 10. Arithmetic
    if mn in _ARITH_MNEMONICS:
        return ("arith", None)

    # 11. Moves & Conditional Moves (CMOV*)
    if mn in _MOVE_MNEMONICS or mn.startswith("CMOV"):
        return ("move", None)

    return (None, None)


# ---------------------------------------------------------------------------
# 1. Handler Behavioral Fingerprinting
# ---------------------------------------------------------------------------


def compute_handler_fingerprint(
    instructions: Sequence[InstructionNode | Mapping[str, Any] | str],
    *,
    block_count: int = 1,
) -> HandlerFingerprint:
    """Compute a register- and immediate-invariant behavioral fingerprint.

    Buckets operations into the 11 canonical :data:`SEMANTIC_CATEGORIES` plus
    sorted unique external call names (``ext_calls``), computes an L1-normalized
    frequency vector, and hashes the sorted bucket multiset + ``ext_calls`` +
    ``block_count`` into a 16-hex-character SHA-256 ``semantic_hash``.
    """
    counts: dict[str, int] = {cat: 0 for cat in SEMANTIC_CATEGORIES}
    ext_calls_set: set[str] = set()
    coerced = [_coerce_instruction(raw) for raw in instructions]

    for insn in coerced:
        cat, ext_name = _classify_instruction(insn)
        if cat is not None:
            counts[cat] += 1
        if ext_name is not None:
            ext_calls_set.add(ext_name)

    total = sum(counts.values())
    if total > 0:
        vector = tuple(counts[cat] / total for cat in SEMANTIC_CATEGORIES)
    else:
        vector = tuple(0.0 for _ in SEMANTIC_CATEGORIES)

    ext_calls = tuple(sorted(ext_calls_set))
    eff_blocks = max(0, int(block_count))

    bucket_multiset = sorted(
        (cat, counts[cat]) for cat in SEMANTIC_CATEGORIES if counts[cat] > 0
    )
    canonical_payload = json.dumps(
        {
            "block_count": eff_blocks,
            "buckets": bucket_multiset,
            "ext_calls": list(ext_calls),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    semantic_hash = hashlib.sha256(canonical_payload).hexdigest()[:16]

    return HandlerFingerprint(
        counts=counts,
        vector=vector,
        ext_calls=ext_calls,
        block_count=eff_blocks,
        insn_count=len(coerced),
        semantic_hash=semantic_hash,
    )


# ---------------------------------------------------------------------------
# 2. Dispatcher & Handler Extraction
# ---------------------------------------------------------------------------


def _can_reach(
    start: int,
    target: int,
    succ_map: Mapping[int, tuple[int, ...]],
) -> bool:
    """Return True if ``target`` is reachable from ``start`` (in >= 1 step)."""
    visited: set[int] = set()
    queue: deque[int] = deque(succ_map.get(start, ()))
    while queue:
        node = queue.popleft()
        if node == target:
            return True
        if node in visited:
            continue
        visited.add(node)
        for nxt in succ_map.get(node, ()):
            if nxt not in visited:
                queue.append(nxt)
    return False


def _find_pre_dispatcher_spine(
    dispatcher: int,
    succ_map: Mapping[int, tuple[int, ...]],
    pred_map: Mapping[int, list[int]],
) -> set[int]:
    """Identify any single-successor fetch/decode loop header feeding ``dispatcher``.

    In a typical VM interpreter loop ``P -> D -> H_i -> P``, handlers jump back
    to the fetch/decode header ``P`` rather than directly to the jump-table
    block ``D``. Walking backwards along single-successor predecessors of ``D``
    that have multiple incoming edges (``in_deg >= 2``) cleanly captures ``P``
    so handler BFS stops at ``P`` instead of leaking into the fetch prologue.
    """
    spine: set[int] = {dispatcher}
    cur = dispatcher
    while True:
        preds = [p for p in pred_map.get(cur, ()) if p not in spine]
        if len(preds) != 1:
            break
        parent = preds[0]
        parent_succs = succ_map.get(parent, ())
        # Only walk up if `parent` unconditionally feeds `cur` (no side exits
        # other than possibly a loop-exit check) and is itself a merge header.
        if len(parent_succs) == 1 and parent_succs[0] == cur:
            spine.add(parent)
            cur = parent
            if len(pred_map.get(parent, ())) >= 2:
                break
        else:
            break
    return spine


def _lookup_opcode_label(
    entry_addr: int,
    handler_id: str,
    opcode_labels: Mapping[int | str, str] | None,
) -> str | None:
    if not opcode_labels:
        return None
    if entry_addr in opcode_labels:
        return opcode_labels[entry_addr]
    hex_key = f"0x{entry_addr:x}"
    if hex_key in opcode_labels:
        return opcode_labels[hex_key]
    if handler_id in opcode_labels:
        return opcode_labels[handler_id]
    return None


def extract_vm_handlers(
    blocks: Sequence[BasicBlockNode | Mapping[str, Any]],
    *,
    min_handlers: int = 4,
    opcode_labels: Mapping[int | str, str] | None = None,
) -> list[VmHandlerProfile]:
    """Detect VM dispatcher header(s) and extract per-handler behavioral profiles.

    Identifies high-fanout dispatch headers (``out_deg >= min_handlers``) that
    possess back-edges returning to the dispatch loop header, then extracts
    each handler's entry block plus all reachable private body blocks (stopping
    at the dispatcher boundary, other handler entries, and shared merge tails).
    """
    if not blocks or min_handlers < 1:
        return []

    block_map: dict[int, BasicBlockNode] = {}
    for raw in blocks:
        blk = _coerce_block(raw)
        block_map[blk.address] = blk

    # Build deduplicated intra-CFG successor & predecessor adjacency maps
    succ_map: dict[int, tuple[int, ...]] = {}
    pred_map: dict[int, list[int]] = {addr: [] for addr in block_map}
    for addr, blk in block_map.items():
        valid_succs: list[int] = []
        seen_s: set[int] = set()
        for s in blk.successors:
            if s in block_map and s not in seen_s:
                seen_s.add(s)
                valid_succs.append(s)
                pred_map[s].append(addr)
        succ_map[addr] = tuple(valid_succs)

    # Identify candidate dispatch headers: out_deg >= min_handlers with at least
    # one back-edge path returning to the dispatcher loop header.
    candidates: list[tuple[int, int, int, set[int], list[int]]] = []
    for addr, succs in succ_map.items():
        if len(succs) < min_handlers:
            continue
        boundary = _find_pre_dispatcher_spine(addr, succ_map, pred_map)
        handler_entries = [s for s in succs if s not in boundary]
        if len(handler_entries) < min_handlers:
            continue
        looping_handlers = sum(
            1 for h in handler_entries if _can_reach(h, addr, succ_map)
        )
        if looping_handlers == 0:
            continue
        candidates.append((looping_handlers, len(handler_entries), -addr, boundary, handler_entries))

    if not candidates:
        return []

    # Select primary dispatcher (most looping handlers, highest fanout, lowest addr)
    candidates.sort(reverse=True)
    _, _, neg_disp_addr, boundary, handler_entries = candidates[0]
    disp_addr = -neg_disp_addr
    handler_entry_set = set(handler_entries)

    # BFS from each handler entry stopping at dispatcher boundary & other entries
    raw_reachable: dict[int, list[int]] = {}
    owner_counts: Counter[int] = Counter()

    for entry in sorted(handler_entries):
        visited_order: list[int] = [entry]
        visited_set: set[int] = {entry}
        queue: deque[int] = deque([entry])
        while queue:
            cur = queue.popleft()
            for nxt in succ_map.get(cur, ()):
                if nxt in visited_set or nxt in boundary:
                    continue
                if nxt in handler_entry_set and nxt != entry:
                    continue
                visited_set.add(nxt)
                visited_order.append(nxt)
                queue.append(nxt)
        raw_reachable[entry] = visited_order
        for b_addr in visited_order:
            owner_counts[b_addr] += 1

    # Keep only each handler's entry block + private body blocks (not shared
    # with another handler's tail/epilogue).
    profiles: list[VmHandlerProfile] = []
    for entry in sorted(handler_entries):
        private_addrs = tuple(
            b_addr
            for b_addr in raw_reachable[entry]
            if b_addr == entry or owner_counts[b_addr] == 1
        )
        insns: list[InstructionNode] = []
        for b_addr in private_addrs:
            insns.extend(block_map[b_addr].instructions)

        fp = compute_handler_fingerprint(insns, block_count=len(private_addrs))
        handler_id = f"handler_0x{entry:x}"
        label = _lookup_opcode_label(entry, handler_id, opcode_labels)
        profiles.append(
            VmHandlerProfile(
                handler_id=handler_id,
                entry_address=entry,
                block_count=len(private_addrs),
                insn_count=len(insns),
                fingerprint=fp,
                opcode_label=label,
                block_addresses=private_addrs,
                dispatcher_address=disp_addr,
            )
        )

    return profiles


# ---------------------------------------------------------------------------
# 3. Cross-Build Handler Alignment
# ---------------------------------------------------------------------------


def _cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (norm_a * norm_b)))


def _jaccard_similarity(set_a: frozenset[str], set_b: frozenset[str]) -> float:
    union = set_a | set_b
    if not union:
        return 1.0
    return len(set_a & set_b) / len(union)


def _pair_similarity(
    baseline: VmHandlerProfile,
    target: VmHandlerProfile,
    *,
    ext_call_weight: float = 0.40,
    exact_hash_bonus: float = 0.05,
) -> tuple[float, bool]:
    """Compute bounded ``[0.0, 1.0]`` similarity and ``exact_hash_match`` flag."""
    fp_b = baseline.fingerprint
    fp_t = target.fingerprint

    cos_sim = _cosine_similarity(fp_b.vector, fp_t.vector)
    ext_b = frozenset(fp_b.ext_calls)
    ext_t = frozenset(fp_t.ext_calls)

    if ext_b or ext_t:
        jaccard = _jaccard_similarity(ext_b, ext_t)
        base_sim = (1.0 - ext_call_weight) * cos_sim + ext_call_weight * jaccard
    else:
        base_sim = cos_sim

    exact_hash_match = bool(
        fp_b.semantic_hash and fp_b.semantic_hash == fp_t.semantic_hash
    )
    score = (1.0 - exact_hash_bonus) * base_sim + (
        exact_hash_bonus if exact_hash_match else 0.0
    )
    return (max(0.0, min(1.0, score)), exact_hash_match)


def align_vm_handlers(
    baseline_handlers: Sequence[VmHandlerProfile],
    target_handlers: Sequence[VmHandlerProfile],
    *,
    min_similarity: float = 0.65,
    ambiguity_margin: float = 0.03,
) -> dict[str, Any]:
    """Align baseline VM handlers to target-build handlers via greedy 1-to-1 matching.

    Combines cosine similarity of normalized semantic-category vectors, Jaccard
    similarity of external call sets, and an exact ``semantic_hash`` bonus.
    Flags matches as ``ambiguous=True`` whenever a runner-up candidate for the
    same baseline or target handler scores within ``ambiguity_margin``.
    """
    n_base = len(baseline_handlers)
    n_tgt = len(target_handlers)

    score_matrix: list[list[float]] = [[0.0] * n_tgt for _ in range(n_base)]
    exact_matrix: list[list[bool]] = [[False] * n_tgt for _ in range(n_base)]
    candidates: list[tuple[float, bool, int, int]] = []

    for i, b_prof in enumerate(baseline_handlers):
        for j, t_prof in enumerate(target_handlers):
            sim, exact = _pair_similarity(b_prof, t_prof)
            score_matrix[i][j] = sim
            exact_matrix[i][j] = exact
            if sim >= min_similarity:
                candidates.append((sim, exact, i, j))

    # Deterministic descending sort by (similarity, exact_hash_match), then IDs
    candidates.sort(
        key=lambda item: (
            -item[0],
            not item[1],
            baseline_handlers[item[2]].handler_id,
            target_handlers[item[3]].handler_id,
        )
    )

    used_base: set[int] = set()
    used_tgt: set[int] = set()
    matched: list[dict[str, Any]] = []

    for sim, exact, i, j in candidates:
        if i in used_base or j in used_tgt:
            continue
        used_base.add(i)
        used_tgt.add(j)

        runner_up_tgt = max(
            (score_matrix[i][j2] for j2 in range(n_tgt) if j2 != j),
            default=-1.0,
        )
        runner_up_base = max(
            (score_matrix[i2][j] for i2 in range(n_base) if i2 != i),
            default=-1.0,
        )
        runner_up = max(runner_up_tgt, runner_up_base)
        is_ambiguous = runner_up >= 0.0 and (sim - runner_up) <= ambiguity_margin + 1e-12

        b_prof = baseline_handlers[i]
        t_prof = target_handlers[j]
        matched.append(
            {
                "baseline_id": b_prof.handler_id,
                "baseline_label": b_prof.opcode_label,
                "target_id": t_prof.handler_id,
                "target_address": f"0x{t_prof.entry_address:x}",
                "similarity": round(sim, 6),
                "exact_hash_match": exact,
                "ambiguous": is_ambiguous,
            }
        )

    unmatched_baseline = [
        {
            "baseline_id": b_prof.handler_id,
            "baseline_label": b_prof.opcode_label,
            "entry_address": f"0x{b_prof.entry_address:x}",
        }
        for idx, b_prof in enumerate(baseline_handlers)
        if idx not in used_base
    ]
    unmatched_target = [
        {
            "target_id": t_prof.handler_id,
            "target_address": f"0x{t_prof.entry_address:x}",
        }
        for idx, t_prof in enumerate(target_handlers)
        if idx not in used_tgt
    ]

    match_rate = round(len(matched) / n_base, 6) if n_base > 0 else 0.0

    return {
        "matched": matched,
        "unmatched_baseline": unmatched_baseline,
        "unmatched_target": unmatched_target,
        "match_rate": match_rate,
    }
