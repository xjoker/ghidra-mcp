"""Cross-build VM handler behavioral fingerprinting, extraction, and alignment."""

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

_MNEMONIC_GROUPS: dict[str, str] = {
    "ignored": (
        "NOP HINT BTI ENDBR64 ENDBR32 DMB DSB ISB YIELD WFE WFI SEV SEVL UD2 BRK "
        "PACIA PACIB PACIASP PACIBSP PACIAZ PACIBZ AUTIA AUTIB AUTIASP AUTIBSP "
        "AUTIAZ AUTIBZ XPACI XPACD"
    ),
    "arith": (
        "ADD ADDS ADC ADCS SUB SUBS SBC SBCS NEG NEGS NGC NGCS RSB RSBS RSC ABS "
        "FADD FSUB FNEG FABS SADDL UADDL SSUBL USUBL ADDW SUBW SBB INC DEC XADD "
        "ADDSS ADDSD SUBSS SUBSD PADDB PADDW PADDD PADDQ PSUBB PSUBW PSUBD PSUBQ"
    ),
    "logic": (
        "AND ANDS ORR ORN EOR EON BIC BICS MVN CLZ CLS RBIT REV REV16 REV32 REV64 "
        "CNT BFI BFXIL BFM UBFX SBFX OR XOR NOT ANDN PXOR POR PAND PANDN BSWAP "
        "POPCNT LZCNT TZCNT BSF BSR BT BTS BTR BTC"
    ),
    "shift": (
        "LSL LSLV LSR LSRV ASR ASRV ROR RORV RRX EXTR UBFM SBFM SHL SHR SAL SAR "
        "ROL RCL RCR SHLD SHRD SHLX SHRX SARX RORX PSLLW PSLLD PSLLQ PSRLW PSRLD "
        "PSRLQ PSRAW PSRAD"
    ),
    "mul_div": (
        "MUL MADD MSUB MNEG SMULL UMULL SMADDL UMADDL SMSUBL UMSUBL SMULH UMULH "
        "SDIV UDIV MLA MLS FMUL FDIV FMADD FMSUB PMUL PMULL IMUL DIV IDIV MULX "
        "MULSS MULSD DIVSS DIVSD PMULLW PMULLD PMULUDQ"
    ),
    "mem_load": (
        "LDR LDRB LDRH LDRSB LDRSH LDRSW LDUR LDURB LDURH LDURSB LDURSH LDURSW "
        "LDP LDNP LDAR LDARB LDARH LDAXR LDXR LDM LDMIA LDMDB LDRD VLDR LD1 LD2 "
        "LD3 LD4 LODSB LODSW LODSD LODSQ"
    ),
    "mem_store": (
        "STR STRB STRH STUR STURB STURH STP STNP STLR STLRB STLRH STLXR STXR STM "
        "STMIA STMDB STRD VSTR ST1 ST2 ST3 ST4 STOSB STOSW STOSD STOSQ"
    ),
    "stack": "PUSH POP PUSHF POPF PUSHFQ POPFQ PUSHA POPA ENTER LEAVE",
    "call": "BL BLR BLX BLRAA BLRAB BLRAAZ BLRABZ CALL SVC HVC SMC SYSCALL SYSENTER INT",
    "branch": (
        "B BR BRAA BRAB BX BEQ BNE BLT BGE BLE BGT BLO BHS BCC BCS BLS BHI BMI "
        "BPL BVS BVC CBZ CBNZ TBZ TBNZ RET RETAA RETAB JMP JE JZ JNE JNZ JL JNGE "
        "JGE JNL JLE JNG JG JNLE JB JNAE JC JAE JNB JNC JBE JNA JA JNBE JS JNS JO "
        "JNO JP JPE JNP JPO JCXZ JECXZ JRCXZ LOOP LOOPE LOOPNE RETN RETF"
    ),
    "cmp": (
        "CMP CMN TST TEQ CCMP CCMN FCMP FCMPE CSET CSETM TEST UCOMISS UCOMISD "
        "COMISS COMISD PCMPEQB PCMPEQW PCMPEQD PCMPGTB PCMPGTW PCMPGTD"
    ),
    "move": (
        "MOV MOVZ MOVN MOVK FMOV CSEL CSINC CSINV CSNEG ADR ADRP SXTB SXTH SXTW "
        "UXTB UXTH UXTW DUP INS UMOV SMOV FCVT SCVTF UCVTF FCVTZS FCVTZU MOVZX "
        "MOVSX MOVSXD LEA CDQ CQO CBW CWDE CDQE XCHG MOVAPS MOVUPS MOVDQA MOVDQU "
        "MOVQ MOVD"
    ),
}

_MNEMONIC_TO_CAT: dict[str, str] = {
    mn: cat for cat, group in _MNEMONIC_GROUPS.items() for mn in group.split()
}
_X86_MEM_MOV_MNEMONICS: frozenset[str] = frozenset(
    "MOV MOVZX MOVSX MOVSXD MOVAPS MOVUPS MOVDQA MOVDQU MOVQ MOVD".split()
)
_ZERO_CMP_MNEMONICS: frozenset[str] = frozenset({"SUBS", "ADDS", "ANDS"})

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
                f"0x{self.dispatcher_address:x}" if self.dispatcher_address is not None else None
            ),
        }


def _parse_addr(value: Any) -> int:
    return value if isinstance(value, int) else int(str(value).strip(), 0)


def _coerce_instruction(raw: Any) -> InstructionNode:
    if isinstance(raw, InstructionNode):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        parts = text.split(None, 1)
        return InstructionNode(
            address=0,
            mnemonic=parts[0] if parts else "",
            operands=parts[1].strip() if len(parts) > 1 else "",
            text=text,
        )
    get = raw.get if isinstance(raw, Mapping) else lambda k, d=None: getattr(raw, k, d)
    raw_addr = get("address", 0)
    return InstructionNode(
        address=_parse_addr(raw_addr) if raw_addr is not None else 0,
        mnemonic=str(get("mnemonic", "")),
        operands=get("operands", ""),
        text=str(get("text", "")),
    )


def _coerce_block(raw: Any) -> BasicBlockNode:
    if isinstance(raw, Mapping):
        addr = _parse_addr(raw["address"])
        end_addr = _parse_addr(raw.get("end_address", addr))
        raw_succs, raw_insns = raw.get("successors", ()), raw.get("instructions", ())
    else:
        addr = _parse_addr(getattr(raw, "address", 0))
        end_addr = _parse_addr(getattr(raw, "end_address", addr))
        raw_succs, raw_insns = getattr(raw, "successors", ()), getattr(raw, "instructions", ())
    return BasicBlockNode(
        address=addr,
        end_address=end_addr,
        successors=tuple(_parse_addr(s) for s in raw_succs),
        instructions=tuple(_coerce_instruction(i) for i in raw_insns),
    )


def _split_operands(operands: str | Sequence[str]) -> list[str]:
    if isinstance(operands, (tuple, list)):
        return [s for item in operands if (s := str(item).strip())]
    text = str(operands).strip()
    if not text:
        return []
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "[({":
            depth += 1
        elif ch in "])}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            if tok := "".join(cur).strip():
                out.append(tok)
            cur = []
            continue
        cur.append(ch)
    if tail := "".join(cur).strip():
        out.append(tail)
    return out


def _normalize_ext_call_target(operands: str | Sequence[str], text: str) -> str | None:
    ops = _split_operands(operands)
    cand = ops[0] if ops else ""
    if not cand and text:
        parts = text.strip().split(None, 1)
        cand = parts[1].strip() if len(parts) > 1 else ""
    if not cand:
        return None
    if m := re.search(r"<([^>]+)>", cand):
        cand = m.group(1).strip()
    else:
        cand = cand.split(";")[0].strip()
        if "[" in cand or "]" in cand:
            return None
        cand = cand.split()[-1].strip()
    cand = cand.strip("<>\"'`(),")
    if not cand or cand.startswith("#"):
        return None
    cand = _EXT_CALL_SUFFIX_RE.sub("", _EXT_CALL_PREFIX_RE.sub("", cand)).split("+", 1)[0].strip()
    if not cand or _HEX_ONLY_RE.match(cand) or _PURE_REG_RE.match(cand) or _AUTO_LABEL_RE.match(cand):
        return None
    return cand


def _classify_instruction(insn: InstructionNode) -> tuple[str | None, str | None]:
    mn = insn.mnemonic.strip().upper()
    if not mn and insn.text:
        parts = insn.text.strip().split(None, 1)
        mn = parts[0].upper() if parts else ""
    if not mn:
        return (None, None)

    cat = _MNEMONIC_TO_CAT.get(mn)
    if cat == "ignored":
        return (None, None)
    if cat == "stack":
        return ("stack", None)
    if cat == "call":
        return ("call", _normalize_ext_call_target(insn.operands, insn.text))
    if cat == "branch" or mn.startswith("B."):
        return ("branch", None)

    ops = _split_operands(insn.operands)
    if mn in _ZERO_CMP_MNEMONICS and ops and _ZERO_REG_RE.match(ops[0]):
        return ("cmp", None)
    if cat == "cmp" or (mn.startswith("SET") and len(mn) in {4, 5}):
        return ("cmp", None)
    if cat in {"mem_load", "mem_store"}:
        return ("stack" if _STACK_BASE_RE.search(", ".join(ops)) else cat, None)
    if mn in _X86_MEM_MOV_MNEMONICS and len(ops) >= 2:
        dst_mem, src_mem = "[" in ops[0], "[" in ops[1]
        if dst_mem or src_mem:
            if _STACK_BASE_RE.search(ops[0] if dst_mem else ops[1]):
                return ("stack", None)
            return ("mem_store" if dst_mem else "mem_load", None)
    if cat is not None:
        return (cat, None)
    return ("move", None) if mn.startswith("CMOV") else (None, None)


def compute_handler_fingerprint(
    instructions: Sequence[InstructionNode | Mapping[str, Any] | str],
    *,
    block_count: int = 1,
) -> HandlerFingerprint:
    """Compute a register- and immediate-invariant behavioral fingerprint."""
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
    vector = tuple(counts[c] / total if total else 0.0 for c in SEMANTIC_CATEGORIES)
    ext_calls = tuple(sorted(ext_calls_set))
    eff_blocks = max(0, int(block_count))
    payload = json.dumps(
        {
            "block_count": eff_blocks,
            "buckets": sorted((c, counts[c]) for c in SEMANTIC_CATEGORIES if counts[c] > 0),
            "ext_calls": list(ext_calls),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return HandlerFingerprint(
        counts=counts,
        vector=vector,
        ext_calls=ext_calls,
        block_count=eff_blocks,
        insn_count=len(coerced),
        semantic_hash=hashlib.sha256(payload).hexdigest()[:16],
    )


def _can_reach(start: int, target: int, succ_map: Mapping[int, tuple[int, ...]]) -> bool:
    visited: set[int] = set()
    queue: deque[int] = deque(succ_map.get(start, ()))
    while queue:
        node = queue.popleft()
        if node == target:
            return True
        if node not in visited:
            visited.add(node)
            queue.extend(n for n in succ_map.get(node, ()) if n not in visited)
    return False


def _find_pre_dispatcher_spine(
    dispatcher: int,
    succ_map: Mapping[int, tuple[int, ...]],
    pred_map: Mapping[int, list[int]],
) -> set[int]:
    spine: set[int] = {dispatcher}
    cur = dispatcher
    while True:
        preds = [p for p in pred_map.get(cur, ()) if p not in spine]
        if len(preds) != 1:
            break
        parent = preds[0]
        if succ_map.get(parent, ()) != (cur,):
            break
        spine.add(parent)
        cur = parent
        if len(pred_map.get(parent, ())) >= 2:
            break
    return spine


def extract_vm_handlers(
    blocks: Sequence[BasicBlockNode | Mapping[str, Any]],
    *,
    min_handlers: int = 4,
    opcode_labels: Mapping[int | str, str] | None = None,
) -> list[VmHandlerProfile]:
    """Detect VM dispatcher header(s) and extract per-handler behavioral profiles."""
    if not blocks or min_handlers < 1:
        return []
    block_map = {blk.address: blk for blk in (_coerce_block(raw) for raw in blocks)}
    succ_map: dict[int, tuple[int, ...]] = {}
    pred_map: dict[int, list[int]] = {addr: [] for addr in block_map}
    for addr, blk in block_map.items():
        valid = tuple(dict.fromkeys(s for s in blk.successors if s in block_map))
        succ_map[addr] = valid
        for s in valid:
            pred_map[s].append(addr)

    candidates: list[tuple[int, int, int, set[int], list[int]]] = []
    for addr, succs in succ_map.items():
        if len(succs) < min_handlers:
            continue
        boundary = _find_pre_dispatcher_spine(addr, succ_map, pred_map)
        entries = [s for s in succs if s not in boundary]
        if len(entries) < min_handlers:
            continue
        looping = sum(1 for h in entries if _can_reach(h, addr, succ_map))
        if looping:
            candidates.append((looping, len(entries), -addr, boundary, entries))
    if not candidates:
        return []

    _, _, neg_disp, boundary, handler_entries = max(candidates)
    disp_addr = -neg_disp
    entry_set = set(handler_entries)
    sorted_entries = sorted(handler_entries)

    raw_reachable: dict[int, list[int]] = {}
    owner_counts: Counter[int] = Counter()
    for entry in sorted_entries:
        order, seen, queue = [entry], {entry}, deque([entry])
        while queue:
            for nxt in succ_map.get(queue.popleft(), ()):
                if nxt in seen or nxt in boundary or (nxt in entry_set and nxt != entry):
                    continue
                seen.add(nxt)
                order.append(nxt)
                queue.append(nxt)
        raw_reachable[entry] = order
        owner_counts.update(order)

    profiles: list[VmHandlerProfile] = []
    for entry in sorted_entries:
        priv = tuple(b for b in raw_reachable[entry] if b == entry or owner_counts[b] == 1)
        insns = [i for b in priv for i in block_map[b].instructions]
        hid = f"handler_0x{entry:x}"
        label = (
            next(
                (opcode_labels[k] for k in (entry, f"0x{entry:x}", hid) if k in opcode_labels),
                None,
            )
            if opcode_labels
            else None
        )
        profiles.append(
            VmHandlerProfile(
                handler_id=hid,
                entry_address=entry,
                block_count=len(priv),
                insn_count=len(insns),
                fingerprint=compute_handler_fingerprint(insns, block_count=len(priv)),
                opcode_label=label,
                block_addresses=priv,
                dispatcher_address=disp_addr,
            )
        )
    return profiles


def _pair_similarity(
    baseline: VmHandlerProfile,
    target: VmHandlerProfile,
    *,
    ext_call_weight: float = 0.40,
    exact_hash_bonus: float = 0.05,
) -> tuple[float, bool]:
    fp_b, fp_t = baseline.fingerprint, target.fingerprint
    na = math.sqrt(sum(a * a for a in fp_b.vector))
    nb = math.sqrt(sum(b * b for b in fp_t.vector))
    cos = (
        max(0.0, min(1.0, sum(a * b for a, b in zip(fp_b.vector, fp_t.vector, strict=True)) / (na * nb)))
        if na and nb
        else 0.0
    )
    ext_b, ext_t = frozenset(fp_b.ext_calls), frozenset(fp_t.ext_calls)
    if ext_b or ext_t:
        jacc = len(ext_b & ext_t) / len(ext_b | ext_t)
        base_sim = (1.0 - ext_call_weight) * cos + ext_call_weight * jacc
    else:
        base_sim = cos
    exact = bool(fp_b.semantic_hash and fp_b.semantic_hash == fp_t.semantic_hash)
    score = (1.0 - exact_hash_bonus) * base_sim + (exact_hash_bonus if exact else 0.0)
    return (max(0.0, min(1.0, score)), exact)


def align_vm_handlers(
    baseline_handlers: Sequence[VmHandlerProfile],
    target_handlers: Sequence[VmHandlerProfile],
    *,
    min_similarity: float = 0.65,
    ambiguity_margin: float = 0.03,
) -> dict[str, Any]:
    """Align baseline VM handlers to target-build handlers via greedy 1-to-1 matching."""
    n_base, n_tgt = len(baseline_handlers), len(target_handlers)
    scores = [[0.0] * n_tgt for _ in range(n_base)]
    candidates: list[tuple[float, bool, int, int]] = []
    for i, b_prof in enumerate(baseline_handlers):
        for j, t_prof in enumerate(target_handlers):
            sim, exact = _pair_similarity(b_prof, t_prof)
            scores[i][j] = sim
            if sim >= min_similarity:
                candidates.append((sim, exact, i, j))

    candidates.sort(
        key=lambda x: (-x[0], not x[1], baseline_handlers[x[2]].handler_id, target_handlers[x[3]].handler_id)
    )
    used_base: set[int] = set()
    used_tgt: set[int] = set()
    matched: list[dict[str, Any]] = []
    for sim, exact, i, j in candidates:
        if i in used_base or j in used_tgt:
            continue
        used_base.add(i)
        used_tgt.add(j)
        runner_up = max(
            max((scores[i][j2] for j2 in range(n_tgt) if j2 != j), default=-1.0),
            max((scores[i2][j] for i2 in range(n_base) if i2 != i), default=-1.0),
        )
        b_prof, t_prof = baseline_handlers[i], target_handlers[j]
        matched.append(
            {
                "baseline_id": b_prof.handler_id,
                "baseline_label": b_prof.opcode_label,
                "target_id": t_prof.handler_id,
                "target_address": f"0x{t_prof.entry_address:x}",
                "similarity": round(sim, 6),
                "exact_hash_match": exact,
                "ambiguous": runner_up >= 0.0 and (sim - runner_up) <= ambiguity_margin + 1e-12,
            }
        )

    return {
        "matched": matched,
        "unmatched_baseline": [
            {
                "baseline_id": p.handler_id,
                "baseline_label": p.opcode_label,
                "entry_address": f"0x{p.entry_address:x}",
            }
            for idx, p in enumerate(baseline_handlers)
            if idx not in used_base
        ],
        "unmatched_target": [
            {"target_id": p.handler_id, "target_address": f"0x{p.entry_address:x}"}
            for idx, p in enumerate(target_handlers)
            if idx not in used_tgt
        ],
        "match_rate": round(len(matched) / n_base, 6) if n_base else 0.0,
    }
