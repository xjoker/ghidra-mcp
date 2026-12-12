"""Read-only per-case / hot-path micro-decompiler (pure Python, no ProgramDB access).

Giant OLLVM-flattened functions routinely crash or time out the Ghidra decompiler. When the
caller only needs a handful of switch cases (``slice_addrs``) or the blocks actually executed on
a dynamic trace (``hot_path_pcs``), this module lifts just those basic blocks into concise C-like
pseudo-code straight from the instruction listing:

* ``adrp`` + ``add``/``ldr`` pairs collapse into concrete virtual addresses (with optional
  symbol/string annotations supplied by the caller's resolvers);
* ``movz``/``movk``/``movn`` multi-instruction constant builds fold into one immediate;
* ``[sp, #off]`` stack slots become ``local_0x..`` names; loads/stores, calls and conditional
  branches are rendered as assignments, ``name(x0, ...)`` calls and ``if (...) goto`` lines.

Everything is generic (no sample specific constants or addresses) and strictly read-only: the
input instructions are only inspected via ``str()``/getter calls and the resolvers are expected
to be read-only lookups. Output is bounded by ``max_lines``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import re
from typing import Any

__all__ = ["micro_decompile_slice", "parse_slice_spec"]

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MAX_SEEDS = 4096
_MAX_TRACE_PCS = 500_000
_MAX_INSNS = 200_000
_MAX_LIST_ITEMS = 64

_HEX_RE = re.compile(r"(?<![\w])#?(-?0x[0-9a-fA-F]+|-?\d+)\b")
_LABEL_RE = re.compile(r"\b(?:LAB|FUN|SUB|DAT|PTR|switchD|caseD|code)_(?:[\w]*_)?([0-9a-fA-F]{4,16})\b")
_SHIFT_RE = re.compile(r"lsl\s*#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_REG_RE = re.compile(r"^(?:[xw](?:[12]?\d|3[01])|sp|wsp|xzr|wzr|fp|lr)$")

_COND_OPS = {
    "eq": "==",
    "ne": "!=",
    "hs": ">=u",
    "cs": ">=u",
    "lo": "<u",
    "cc": "<u",
    "hi": ">u",
    "ls": "<=u",
    "ge": ">=",
    "lt": "<",
    "gt": ">",
    "le": "<=",
    "mi": "<0",
    "pl": ">=0",
    "vs": "overflow",
    "vc": "!overflow",
    "al": "true",
}
_BINOPS = {
    "add": "+",
    "adds": "+",
    "sub": "-",
    "subs": "-",
    "mul": "*",
    "and": "&",
    "ands": "&",
    "orr": "|",
    "eor": "^",
    "lsl": "<<",
    "lslv": "<<",
    "lsr": ">>",
    "lsrv": ">>",
    "asr": ">>",
    "asrv": ">>",
    "udiv": "/",
    "sdiv": "/",
    "bic": "& ~",
    "orn": "| ~",
    "eon": "^ ~",
}
_CALL_DIRECT = frozenset({"bl", "blx", "call", "callq", "jal"})
_CALL_INDIRECT = frozenset({"blr", "blraa", "blrab", "blraaz", "blrabz", "jalr"})
_BR_INDIRECT = frozenset({"br", "braa", "brab", "braaz", "brabz", "bx", "jr"})
_RET = frozenset({"ret", "retaa", "retab", "eret", "retq"})
_LOADS = {
    "ldr": None,
    "ldur": None,
    "ldar": None,
    "ldxr": None,
    "ldaxr": None,
    "ldrb": "uint8_t",
    "ldurb": "uint8_t",
    "ldarb": "uint8_t",
    "ldrh": "uint16_t",
    "ldurh": "uint16_t",
    "ldarh": "uint16_t",
    "ldrsb": "int8_t",
    "ldursb": "int8_t",
    "ldrsh": "int16_t",
    "ldursh": "int16_t",
    "ldrsw": "int32_t",
    "ldursw": "int32_t",
}
_STORES = {
    "str": None,
    "stur": None,
    "stlr": None,
    "strb": "uint8_t",
    "sturb": "uint8_t",
    "stlrb": "uint8_t",
    "strh": "uint16_t",
    "sturh": "uint16_t",
    "stlrh": "uint16_t",
}
# Instructions that only shuffle the OLLVM state variable / flags (dispatcher material).
_DISPATCH_MNEMONICS = frozenset(
    {
        "cmp", "cmn", "tst", "subs", "adds", "mov", "movz", "movk", "movn", "csel", "csinc",
        "cset", "b", "nop", "sub", "add", "eor", "and", "orr", "br",
    }
)


@dataclass
class _MInsn:
    addr: int
    mnem: str
    ops: str
    size: int = 4
    flows: tuple[int, ...] = ()

    @property
    def operands(self) -> list[str]:
        return _split_operands(self.ops)


@dataclass
class _Block:
    start: int
    insns: list[_MInsn] = field(default_factory=list)
    succs: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _parse_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    get_off = getattr(value, "getOffset", None)
    if callable(get_off):
        try:
            return int(get_off())
        except Exception:
            return None
    text = str(value).strip().lower()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    text = text.lstrip("#")
    if not text:
        return None
    try:
        if text.startswith(("0x", "-0x")):
            return int(text, 16)
        if re.fullmatch(r"[0-9a-f]+", text) and re.search(r"[a-f]", text):
            return int(text, 16)
        if re.fullmatch(r"\d+", text):
            # Bare digit strings are treated as hex addresses (Ghidra prints offsets unprefixed)
            # once they look like an address, otherwise as decimal.
            return int(text, 16) if len(text) >= 6 else int(text, 10)
    except ValueError:
        return None
    return None


def parse_slice_spec(items: Iterable[Any] | None) -> list[tuple[int, int | None]]:
    """Normalize ``slice_addrs`` to ``(start, end_inclusive_or_None)`` tuples.

    Accepts ints, hex strings, ``[start, end]`` pairs and ``"start-end"`` / ``"start..end"``
    strings. Raises ``ValueError`` (no input echoed) on unparsable entries.
    """

    out: list[tuple[int, int | None]] = []
    if items is None:
        return out
    if isinstance(items, (str, int)):
        items = [items]
    for item in items:
        if len(out) >= _MAX_SEEDS:
            break
        if isinstance(item, (list, tuple)):
            if len(item) != 2:
                raise ValueError("slice range must have exactly two bounds")
            lo, hi = _parse_int(item[0]), _parse_int(item[1])
            if lo is None or hi is None:
                raise ValueError("unparsable slice range bound")
            out.append((min(lo, hi), max(lo, hi)))
            continue
        if isinstance(item, dict):
            lo = _parse_int(item.get("start"))
            hi = _parse_int(item.get("end"))
            if lo is None:
                raise ValueError("unparsable slice start")
            out.append((lo, hi) if hi is None else (min(lo, hi), max(lo, hi)))
            continue
        if isinstance(item, str) and re.search(r"(?:\.\.|-)\s*(?:0x)?[0-9a-fA-F]", item.strip()[1:]):
            text = item.strip()
            parts = re.split(r"\s*(?:\.\.|(?<=[0-9a-fA-F])-)\s*", text, maxsplit=1)
            if len(parts) == 2:
                lo, hi = _parse_int(parts[0]), _parse_int(parts[1])
                if lo is None or hi is None:
                    raise ValueError("unparsable slice range")
                out.append((min(lo, hi), max(lo, hi)))
                continue
        val = _parse_int(item)
        if val is None:
            raise ValueError("unparsable slice address")
        out.append((val, None))
    return out


def _parse_pcs(items: Iterable[Any] | None) -> list[int]:
    if items is None:
        return []
    if isinstance(items, (str, int)):
        items = [items]
    out: list[int] = []
    for item in items:
        if len(out) >= _MAX_TRACE_PCS:
            break
        if isinstance(item, dict):
            item = item.get("pc", item.get("address"))
        val = _parse_int(item)
        if val is None:
            raise ValueError("unparsable hot-path pc")
        out.append(val)
    return out


def _split_operands(ops: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in ops:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _safe(obj: Any, name: str) -> Any:
    fn = getattr(obj, name, None)
    if not callable(fn):
        return None
    try:
        return fn()
    except Exception:
        return None


def _normalize_insn(raw: Any) -> _MInsn | None:
    """Accept Ghidra Instruction-like objects, dicts or ``(addr, text)`` tuples."""

    if isinstance(raw, _MInsn):
        return raw
    if isinstance(raw, dict):
        addr = _parse_int(raw.get("address", raw.get("addr")))
        text = str(raw.get("text") or raw.get("disasm") or "").strip()
        mnem = str(raw.get("mnemonic") or "").strip()
        ops = raw.get("operands", raw.get("op_str"))
        if not mnem and text:
            bits = text.split(None, 1)
            mnem, ops = bits[0], (bits[1] if len(bits) > 1 else "")
        size = _parse_int(raw.get("size") or raw.get("length")) or 4
        if addr is None or not mnem:
            return None
        return _MInsn(addr, mnem.lower(), str(ops or "").strip(), int(size))
    if isinstance(raw, (tuple, list)) and len(raw) >= 2:
        addr = _parse_int(raw[0])
        bits = str(raw[1]).strip().split(None, 1)
        if addr is None or not bits:
            return None
        return _MInsn(addr, bits[0].lower(), bits[1] if len(bits) > 1 else "")
    addr_obj = _safe(raw, "getAddress") or _safe(raw, "getMinAddress")
    addr = _parse_int(addr_obj)
    if addr is None:
        return None
    text = str(raw).strip()
    mn = _safe(raw, "getMnemonicString")
    if mn is not None:
        mn_s = str(mn)
        ops = text[len(mn_s):].strip() if text.startswith(mn_s) else (text.split(None, 1)[1] if " " in text else "")
    else:
        bits = text.split(None, 1)
        if not bits:
            return None
        mn_s, ops = bits[0], (bits[1] if len(bits) > 1 else "")
    size = _parse_int(_safe(raw, "getLength")) or 4
    flows: list[int] = []
    flow_objs = _safe(raw, "getFlows")
    if flow_objs is not None:
        try:
            for f in list(flow_objs)[:4]:
                fv = _parse_int(f)
                if fv is not None:
                    flows.append(fv)
        except TypeError:
            pass
    return _MInsn(addr, mn_s.lower(), ops, int(size), tuple(flows))


def _base_mnem(mnem: str) -> str:
    return mnem.split(".", 1)[0] if not mnem.startswith("b.") else mnem


def _cond_of(mnem: str) -> str | None:
    if mnem.startswith("b.") and len(mnem) > 2:
        return mnem[2:]
    if mnem.startswith("b") and mnem[1:] in _COND_OPS and mnem not in ("bl",):
        return mnem[1:]
    return None


def _target_of(insn: _MInsn) -> int | None:
    ops = insn.operands
    if ops:
        last = ops[-1]
        m = _LABEL_RE.search(last)
        if m:
            return int(m.group(1), 16)
        v = _parse_int(last) if re.fullmatch(r"#?-?(?:0x)?[0-9a-fA-F]+", last.strip()) else None
        if v is not None:
            return v & _MASK64
    if insn.flows:
        return insn.flows[0]
    return None


def _is_branch(insn: _MInsn) -> tuple[bool, bool, int | None]:
    """(ends_block, is_conditional, direct_target)."""

    mn = insn.mnem
    if mn in _RET or mn in _BR_INDIRECT:
        return True, False, None
    if mn in ("b", "jmp", "j", "b.w"):
        return True, False, _target_of(insn)
    if _cond_of(mn) is not None or mn in ("cbz", "cbnz", "tbz", "tbnz"):
        return True, True, _target_of(insn)
    return False, False, None


# ---------------------------------------------------------------------------
# CFG
# ---------------------------------------------------------------------------


def _build_blocks(insns: list[_MInsn]) -> tuple[dict[int, _Block], list[int]]:
    addr_set = {i.addr for i in insns}
    leaders: set[int] = {insns[0].addr} if insns else set()
    for idx, insn in enumerate(insns):
        ends, _cond, target = _is_branch(insn)
        if target is not None and target in addr_set:
            leaders.add(target)
        if ends and idx + 1 < len(insns):
            leaders.add(insns[idx + 1].addr)
    blocks: dict[int, _Block] = {}
    order: list[int] = []
    cur: _Block | None = None
    for idx, insn in enumerate(insns):
        if cur is None or insn.addr in leaders:
            cur = _Block(insn.addr)
            blocks[insn.addr] = cur
            order.append(insn.addr)
        cur.insns.append(insn)
    for pos, start in enumerate(order):
        blk = blocks[start]
        last = blk.insns[-1]
        ends, cond, target = _is_branch(last)
        nxt = order[pos + 1] if pos + 1 < len(order) else None
        if target is not None and target in blocks:
            blk.succs.append(target)
        if (not ends or cond) and nxt is not None:
            blk.succs.append(nxt)
    return blocks, order


def _block_of(starts: list[int], blocks: dict[int, _Block], addr: int) -> int | None:
    lo, hi = 0, len(starts) - 1
    found = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if starts[mid] <= addr:
            found = starts[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    if found is None:
        return None
    blk = blocks[found]
    last = blk.insns[-1]
    return found if addr <= last.addr + max(1, last.size) - 1 else None


def _is_dispatcher_block(blk: _Block) -> bool:
    """Pure state-variable shuffling (cmp/mov/csel/b) with no memory access or call."""

    if not blk.insns:
        return False
    for insn in blk.insns:
        mn = insn.mnem
        base = mn[2:] if mn.startswith("b.") else None
        if base is not None and base in _COND_OPS:
            continue
        if mn not in _DISPATCH_MNEMONICS:
            return False
        if "[" in insn.ops:
            return False
        if mn == "br":
            continue
        first = insn.operands[0].lower() if insn.operands else ""
        if mn in ("add", "sub", "eor", "and", "orr") and first.startswith(("x", "sp")) and mn != "eor":
            # 64-bit pointer arithmetic is real work, the state variable lives in a w-register.
            return False
    return True


# ---------------------------------------------------------------------------
# Lifting
# ---------------------------------------------------------------------------


def _hex(v: int) -> str:
    return f"0x{v & _MASK64:x}" if v >= 0 else f"-0x{-v:x}"


def _imm(text: str) -> int | None:
    t = text.strip()
    if not t.startswith("#") and not re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", t):
        return None
    t = t.lstrip("#").strip()
    try:
        return int(t, 0)
    except ValueError:
        return None


def _reg_name(text: str) -> str:
    t = text.strip().lower()
    return {"x29": "fp", "x30": "lr", "wzr": "0", "xzr": "0"}.get(t, t)


def _width_type(reg: str, explicit: str | None) -> str:
    if explicit:
        return explicit
    r = reg.strip().lower()
    if r.startswith("w"):
        return "uint32_t"
    if r.startswith(("s",)) and r != "sp":
        return "float"
    if r.startswith("d"):
        return "double"
    if r.startswith("q"):
        return "uint128_t"
    return "uint64_t"


class _Lifter:
    def __init__(
        self,
        *,
        symbol_resolver: Callable[[int], str | None] | None,
        string_resolver: Callable[[int], str | None] | None,
        selected: set[int],
    ) -> None:
        self.symbol_resolver = symbol_resolver
        self.string_resolver = string_resolver
        self.selected = selected
        self.calls: list[dict[str, Any]] = []
        self.strings: dict[int, str] = {}
        self.constants: dict[int, int] = {}
        self.globals: dict[int, str | None] = {}
        self.insns_lifted = 0

    # -- resolvers -------------------------------------------------------
    def _sym(self, va: int) -> str | None:
        if self.symbol_resolver is None:
            return None
        try:
            name = self.symbol_resolver(va)
        except Exception:
            return None
        return str(name) if name else None

    def _str(self, va: int) -> str | None:
        if self.string_resolver is None:
            return None
        try:
            text = self.string_resolver(va)
        except Exception:
            return None
        if text is None:
            return None
        return str(text)[:120]

    def _annotate_va(self, va: int) -> tuple[str, str]:
        """(expression, comment) for an absolute VA."""

        text = self._str(va)
        if text is not None:
            self.strings.setdefault(va, text)
            escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            return f'"{escaped}"', f"  // {_hex(va)}"
        name = self._sym(va)
        self.globals.setdefault(va, name)
        if name:
            return f"&{name}", f"  // {_hex(va)}"
        return _hex(va), ""

    def _note_const(self, v: int) -> None:
        v &= _MASK64
        if v >= 0x100 and v not in (0xFFFFFFFF, _MASK64):
            self.constants[v] = self.constants.get(v, 0) + 1

    def _label(self, target: int | None) -> str:
        if target is None:
            return "?"
        tag = f"block_{_hex(target)}"
        return tag if target in self.selected else f"{tag} /* outside slice */"

    # -- operands ----------------------------------------------------------
    def _mem(self, text: str, state: dict[str, Any]) -> tuple[str, str | None, str | None, int | None]:
        """Render a memory operand; returns (lvalue_expr, pre_writeback, post_writeback, absolute_va).

        Pre-indexed (``[sp, #-0x10]!``) accesses update the base first, so the slot is rendered
        relative to the updated base; post-indexed (``[sp], #0x10``) update it afterwards.
        """

        t = text.strip()
        pre_wb: str | None = None
        post_wb: str | None = None
        pre = t.endswith("!")
        if pre:
            t = t[:-1].strip()
        m = re.match(r"^\[(.*?)\](.*)$", t)
        if not m:
            return f"*({t})", None, None, None
        inner, post = _split_operands(m.group(1)), m.group(2).strip().lstrip(",").strip()
        base = inner[0].strip().lower() if inner else "?"
        off = 0
        index_expr = None
        if len(inner) >= 2:
            iv = _imm(inner[1])
            if iv is not None:
                off = iv
            else:
                idx_reg = _reg_name(inner[1])
                shift = ""
                if len(inner) >= 3:
                    sm = _SHIFT_RE.search(inner[2])
                    if sm:
                        shift = f" << {int(sm.group(1), 0)}"
                index_expr = f"{idx_reg}{shift}"
        def _adj(delta: int) -> str:
            r = _reg_name(base)
            return f"{r} += {_hex(delta)};" if delta >= 0 else f"{r} -= {_hex(-delta)};"

        if pre and index_expr is None:
            pre_wb = _adj(off)
        if post:
            pv = _imm(post)
            if pv is not None:
                post_wb = _adj(pv)
        eff = 0 if pre else off
        if base in ("sp", "wsp") and index_expr is None:
            return f"local_{_hex(eff)}", pre_wb, post_wb, None
        if base in ("x29", "fp") and index_expr is None:
            name = f"fp_local_m0x{-eff:x}" if eff < 0 else f"fp_local_{_hex(eff)}"
            return name, pre_wb, post_wb, None
        page = state["pages"].get(base)
        if page is not None and index_expr is None and not pre:
            return "", pre_wb, post_wb, (page + off) & _MASK64
        cv = state["consts"].get(base)
        if cv is not None and index_expr is None and not pre:
            return "", pre_wb, post_wb, (cv + off) & _MASK64
        b = _reg_name(base)
        if index_expr is not None:
            addr_expr = f"{b} + ({index_expr})"
        elif eff:
            addr_expr = f"{b} + {_hex(eff)}" if eff > 0 else f"{b} - {_hex(-eff)}"
        else:
            addr_expr = b
        return f"({addr_expr})", pre_wb, post_wb, None

    def _src(self, text: str, state: dict[str, Any]) -> str:
        t = text.strip()
        v = _imm(t)
        if v is not None:
            self._note_const(v)
            return _hex(v)
        sm = re.match(r"^(\w+)\s*,?\s*(lsl|lsr|asr|ror)\s*#?(\w+)$", t, re.IGNORECASE)
        if sm:
            op = {"lsl": "<<", "lsr": ">>", "asr": ">>", "ror": "ror"}[sm.group(2).lower()]
            return f"({_reg_name(sm.group(1))} {op} {sm.group(3)})"
        return _reg_name(t)

    # -- per block -------------------------------------------------------
    def lift_block(self, blk: _Block) -> list[str]:
        out: list[str] = []
        state: dict[str, Any] = {"pages": {}, "consts": {}, "flags": None, "written": set()}
        pending_adrp: dict[str, tuple[int, int]] = {}  # reg -> (line index, page)
        insns = blk.insns
        consumed: set[int] = set()

        def emit(line: str) -> None:
            out.append(line)

        def kill(reg: str) -> None:
            r = reg.strip().lower()
            alias = ("x" + r[1:]) if r.startswith("w") else ("w" + r[1:]) if r.startswith("x") else r
            for k in (r, alias):
                state["pages"].pop(k, None)
                state["consts"].pop(k, None)
                if k in pending_adrp:
                    idx, page = pending_adrp.pop(k)
                    out[idx] = f"{_reg_name(k)} = {_hex(page)};  // adrp page"

        def note_written(reg: str) -> None:
            r = reg.strip().lower()
            m = re.fullmatch(r"[xw]([0-7])", r)
            if m:
                state["written"].add(int(m.group(1)))

        def consume_page(reg: str) -> int | None:
            r = reg.strip().lower()
            page = state["pages"].get(r)
            if page is not None and r in pending_adrp:
                idx, _ = pending_adrp.pop(r)
                out[idx] = ""
            return page

        for i, insn in enumerate(insns):
            if i in consumed:
                continue
            self.insns_lifted += 1
            mn = insn.mnem
            ops = insn.operands
            dst = ops[0].strip().lower() if ops else ""

            if mn == "nop":
                continue

            # --- adrp page materialization -------------------------------------
            if mn in ("adrp", "adr") and len(ops) >= 2:
                page = _parse_int(ops[1].lstrip("#"))
                m = _LABEL_RE.search(ops[1])
                if m:
                    page = int(m.group(1), 16)
                if page is None:
                    emit(f"{_reg_name(dst)} = {ops[1]};  // {mn}")
                    continue
                kill(dst)
                if mn == "adr":
                    expr, comment = self._annotate_va(page)
                    emit(f"{_reg_name(dst)} = {expr};{comment}")
                    state["consts"][dst] = page
                    note_written(dst)
                    continue
                state["pages"][dst] = page
                pending_adrp[dst] = (len(out), page)
                emit("")
                note_written(dst)
                continue

            # --- movz/movk/movn constant folding -----------------------------
            if mn in ("movz", "movn", "mov", "movw") and len(ops) >= 2 and _imm(ops[1]) is not None:
                imm = _imm(ops[1]) or 0
                shift_m = _SHIFT_RE.search(insn.ops)
                shift = int(shift_m.group(1), 0) if shift_m else 0
                width = 32 if dst.startswith("w") else 64
                wmask = (1 << width) - 1
                if mn == "movn":
                    val = ~(imm << shift) & wmask
                else:
                    val = (imm << shift) & wmask
                folded = 1
                for j in range(i + 1, len(insns)):
                    nxt = insns[j]
                    nops = nxt.operands
                    if nxt.mnem == "movk" and nops and nops[0].strip().lower() == dst:
                        kimm = _imm(nops[1]) if len(nops) >= 2 else None
                        if kimm is None:
                            break
                        km = _SHIFT_RE.search(nxt.ops)
                        ks = int(km.group(1), 0) if km else 0
                        val = ((val & ~(0xFFFF << ks)) | ((kimm & 0xFFFF) << ks)) & wmask
                        consumed.add(j)
                        folded += 1
                        self.insns_lifted += 1
                        continue
                    if re.search(rf"\b{re.escape(dst)}\b", nxt.ops.lower()) or re.search(
                        rf"\b{re.escape(_alias(dst))}\b", nxt.ops.lower()
                    ):
                        break
                    if _is_branch(nxt)[0] or nxt.mnem in _CALL_DIRECT or nxt.mnem in _CALL_INDIRECT:
                        break
                kill(dst)
                state["consts"][dst] = val
                note_written(dst)
                self._note_const(val)
                suffix = f"  // folded {mn}+movk x{folded - 1}" if folded > 1 else ""
                emit(f"{_reg_name(dst)} = {_hex(val)};{suffix}")
                continue
            if mn == "movk" and len(ops) >= 2:
                kimm = _imm(ops[1]) or 0
                km = _SHIFT_RE.search(insn.ops)
                ks = int(km.group(1), 0) if km else 0
                base_v = state["consts"].get(dst)
                if base_v is not None:
                    val = ((base_v & ~(0xFFFF << ks)) | ((kimm & 0xFFFF) << ks)) & _MASK64
                    state["consts"][dst] = val
                    self._note_const(val)
                    emit(f"{_reg_name(dst)} = {_hex(val)};  // movk")
                else:
                    emit(
                        f"{_reg_name(dst)} = ({_reg_name(dst)} & ~{_hex(0xFFFF << ks)}) | {_hex((kimm & 0xFFFF) << ks)};"
                    )
                continue

            # --- add/ldr off an adrp page -> concrete VA -------------------------
            if mn == "add" and len(ops) == 3 and ops[1].strip().lower() in state["pages"] and _imm(ops[2]) is not None:
                page = consume_page(ops[1])
                va = ((page or 0) + (_imm(ops[2]) or 0)) & _MASK64
                kill(dst)
                expr, comment = self._annotate_va(va)
                emit(f"{_reg_name(dst)} = {expr};{comment}")
                state["consts"][dst] = va
                note_written(dst)
                continue

            # --- loads / stores -------------------------------------------------
            if (mn in _LOADS or mn in _STORES) and len(ops) >= 2:
                is_load = mn in _LOADS
                explicit = _LOADS.get(mn) if is_load else _STORES.get(mn)
                ctype = _width_type(dst, explicit)
                mem_text = ops[1]
                if len(ops) >= 3 and ops[1].strip().startswith("[") and not ops[1].strip().endswith(("]", "]!")):
                    mem_text = ",".join(ops[1:])
                post = ops[2] if len(ops) >= 3 and ops[1].strip().endswith("]") else ""
                lv, pre_wb, wb, va = self._mem(mem_text + (f", {post}" if post else ""), state)
                if pre_wb:
                    emit(pre_wb)
                if va is not None:
                    base_r = mem_text.strip().lstrip("[").split(",")[0].strip().lower()
                    if base_r in state["pages"]:
                        consume_page(base_r)
                    expr, comment = self._annotate_va(va)
                    target = f"*({ctype} *){_hex(va)}"
                    name = self.globals.get(va)
                    if name:
                        target = f"*({ctype} *)&{name}"
                    if va in self.strings:
                        comment = f"  // {expr}"
                    lv = target
                elif lv.startswith("("):
                    lv = f"*({ctype} *){lv}"
                    comment = ""
                else:
                    comment = ""
                if is_load:
                    kill(dst)
                    note_written(dst)
                    emit(f"{_reg_name(dst)} = {lv};{comment}")
                else:
                    emit(f"{lv} = {_reg_name(dst)};{comment}")
                if wb:
                    emit(wb)
                continue
            if mn in ("ldp", "stp", "ldnp", "stnp", "ldpsw") and len(ops) >= 3:
                r1, r2 = ops[0].strip().lower(), ops[1].strip().lower()
                mem_text = ops[2]
                post = ops[3] if len(ops) >= 4 else ""
                lv, pre_wb, wb, va = self._mem(mem_text + (f", {post}" if post else ""), state)
                if pre_wb:
                    emit(pre_wb)
                step = 4 if r1.startswith("w") else 8
                if va is not None:
                    lv1, lv2 = f"*(uint64_t *){_hex(va)}", f"*(uint64_t *){_hex(va + step)}"
                elif lv.startswith(("local_", "fp_local_")):
                    prefix, _, tail = lv.rpartition("_")
                    base_off = int(tail[1:], 16) * -1 if tail.startswith("m") else int(tail, 16)
                    off2 = base_off + step
                    lv1 = lv
                    lv2 = f"{prefix}_{_hex(off2)}" if off2 >= 0 else f"{prefix}_m0x{-off2:x}"
                else:
                    inner = lv[1:-1] if lv.startswith("(") else lv
                    lv1 = f"*({_width_type(r1, None)} *)({inner})"
                    lv2 = f"*({_width_type(r1, None)} *)({inner} + {step})"
                if mn.startswith("ld"):
                    for r in (r1, r2):
                        kill(r)
                        note_written(r)
                    emit(f"{_reg_name(r1)} = {lv1}; {_reg_name(r2)} = {lv2};")
                else:
                    emit(f"{lv1} = {_reg_name(r1)}; {lv2} = {_reg_name(r2)};")
                if wb:
                    emit(wb)
                continue

            # --- compares (folded into next branch / csel) -----------------------
            if mn in ("cmp", "cmn", "tst") and len(ops) >= 2:
                a, b = _reg_name(ops[0]), self._src(",".join(ops[1:]), state)
                if mn == "cmn":
                    b = f"-{b}"
                state["flags"] = (a, b, mn)
                continue
            if mn in ("subs", "adds", "ands") and len(ops) >= 3:
                a, b = self._src(ops[1], state), self._src(",".join(ops[2:]), state)
                op = _BINOPS[mn]
                kill(dst)
                note_written(dst)
                if dst not in ("xzr", "wzr"):
                    emit(f"{_reg_name(dst)} = {a} {op} {b};")
                state["flags"] = (_reg_name(dst), "0", "res") if dst not in ("xzr", "wzr") else (a, b, "cmp")
                if mn == "subs":
                    state["flags"] = (a, b, "cmp")
                continue

            # --- conditional selects -------------------------------------------
            if mn in ("csel", "csinc", "csinv", "csneg") and len(ops) >= 4:
                cond = ops[3].strip().lower()
                a, b = _reg_name(ops[1]), _reg_name(ops[2])
                if mn == "csinc":
                    b = f"{b} + 1"
                elif mn == "csinv":
                    b = f"~{b}"
                elif mn == "csneg":
                    b = f"-{b}"
                kill(dst)
                note_written(dst)
                emit(f"{_reg_name(dst)} = {self._cond_expr(cond, state)} ? {a} : {b};")
                continue
            if mn in ("cset", "csetm") and len(ops) >= 2:
                kill(dst)
                note_written(dst)
                one = "1" if mn == "cset" else "-1"
                emit(f"{_reg_name(dst)} = {self._cond_expr(ops[1].strip().lower(), state)} ? {one} : 0;")
                continue

            # --- arithmetic --------------------------------------------------
            if mn in _BINOPS and len(ops) >= 3:
                a = self._src(ops[1], state)
                b = self._src(",".join(ops[2:]), state)
                kill(dst)
                note_written(dst)
                op = _BINOPS[mn]
                if dst == "sp" and ops[1].strip().lower() == "sp" and mn in ("add", "sub"):
                    emit(f"sp {op}= {b};")
                else:
                    emit(f"{_reg_name(dst)} = {a} {op} {b};")
                continue
            if mn in ("mov", "movw", "mvn", "neg", "negs", "sxtw", "uxtw", "sxtb", "uxtb", "sxth", "uxth") and len(ops) >= 2:
                src = self._src(ops[1], state)
                kill(dst)
                note_written(dst)
                cv = state["consts"].get(ops[1].strip().lower())
                if cv is not None and mn in ("mov", "movw"):
                    state["consts"][dst] = cv
                expr = {
                    "mvn": f"~{src}",
                    "neg": f"-{src}",
                    "negs": f"-{src}",
                    "sxtw": f"(int64_t)(int32_t){src}",
                    "uxtw": f"(uint32_t){src}",
                    "sxtb": f"(int8_t){src}",
                    "uxtb": f"(uint8_t){src}",
                    "sxth": f"(int16_t){src}",
                    "uxth": f"(uint16_t){src}",
                }.get(mn, src)
                emit(f"{_reg_name(dst)} = {expr};")
                continue
            if mn in ("madd", "msub") and len(ops) >= 4:
                a, b, c = (_reg_name(o) for o in ops[1:4])
                kill(dst)
                note_written(dst)
                emit(f"{_reg_name(dst)} = {c} {'+' if mn == 'madd' else '-'} {a} * {b};")
                continue

            # --- calls ---------------------------------------------------------
            if mn in _CALL_DIRECT or mn in _CALL_INDIRECT:
                nargs = (max(state["written"]) + 1) if state["written"] else 0
                args = ", ".join(f"x{k}" for k in range(nargs))
                if mn in _CALL_DIRECT:
                    target = _target_of(insn)
                    name = self._sym(target) if target is not None else None
                    callee = name or (f"sub_{target:x}" if target is not None else "?")
                    self.calls.append(
                        {
                            "site": _hex(insn.addr),
                            "target": _hex(target) if target is not None else None,
                            "name": name,
                        }
                    )
                    emit(f"x0 = {callee}({args});")
                else:
                    reg = _reg_name(ops[0]) if ops else "?"
                    cv = state["consts"].get(ops[0].strip().lower()) if ops else None
                    name = self._sym(cv) if cv is not None else None
                    self.calls.append(
                        {
                            "site": _hex(insn.addr),
                            "target": _hex(cv) if cv is not None else None,
                            "name": name,
                            "indirect": True,
                        }
                    )
                    emit(f"x0 = {name or f'(*{reg})'}({args});  // indirect")
                for r in ("x0", "x1", "x8", "x16", "x17"):
                    kill(r)
                state["written"] = set()
                state["flags"] = None
                continue

            # --- branches ---------------------------------------------------------
            cond = _cond_of(mn)
            if cond is not None:
                emit(f"if ({self._cond_expr(cond, state)}) goto {self._label(_target_of(insn))};")
                continue
            if mn in ("cbz", "cbnz") and len(ops) >= 2:
                op = "==" if mn == "cbz" else "!="
                emit(f"if ({_reg_name(ops[0])} {op} 0) goto {self._label(_target_of(insn))};")
                continue
            if mn in ("tbz", "tbnz") and len(ops) >= 3:
                bit = _imm(ops[1]) or 0
                op = "==" if mn == "tbz" else "!="
                emit(f"if ((({_reg_name(ops[0])} >> {bit}) & 1) {op} 0) goto {self._label(_target_of(insn))};")
                continue
            if mn in ("b", "jmp", "j", "b.w"):
                emit(f"goto {self._label(_target_of(insn))};")
                continue
            if mn in _BR_INDIRECT:
                reg = _reg_name(ops[0]) if ops else "?"
                cv = state["consts"].get(ops[0].strip().lower()) if ops else None
                if cv is not None:
                    emit(f"goto {self._label(cv)};  // br resolved")
                else:
                    emit(f"goto *{reg};  // indirect branch (dispatcher)")
                continue
            if mn in _RET:
                emit("return x0;")
                continue

            emit(f'__asm__("{mn} {insn.ops}");')

        for reg, (idx, page) in list(pending_adrp.items()):
            out[idx] = f"{_reg_name(reg)} = {_hex(page)};  // adrp page"
        return [line for line in out if line]

    def _cond_expr(self, cond: str, state: dict[str, Any]) -> str:
        op = _COND_OPS.get(cond, cond)
        flags = state.get("flags")
        if flags is None:
            return f"flags.{cond}"
        a, b, kind = flags
        if kind == "tst":
            if cond == "eq":
                return f"({a} & {b}) == 0"
            if cond == "ne":
                return f"({a} & {b}) != 0"
            return f"({a} & {b}) {op} 0"
        if op in ("<0", ">=0"):
            return f"({a} - {b}) {op[0:-1]} 0" if kind == "cmp" else f"{a} {op[:-1]} 0"
        if op.endswith("u") and op not in ("true",):
            return f"(uint64_t){a} {op[:-1]} (uint64_t){b}"
        if op in ("overflow", "!overflow", "true"):
            return op
        return f"{a} {op} {b}"


def _alias(reg: str) -> str:
    r = reg.strip().lower()
    if r.startswith("w"):
        return "x" + r[1:]
    if r.startswith("x"):
        return "w" + r[1:]
    return r


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def micro_decompile_slice(
    instructions: Iterable[Any],
    *,
    entry_va: int | str | None,
    slice_addrs: Iterable[Any] | None = None,
    hot_path_pcs: Iterable[Any] | None = None,
    arch: str = "arm64",
    symbol_resolver: Callable[[int], str | None] | None = None,
    string_resolver: Callable[[int], str | None] | None = None,
    max_lines: int = 160,
) -> dict[str, Any]:
    """Lift only the selected basic blocks of a (huge / flattened) function into C-like text.

    ``instructions``: Ghidra Instruction-like objects, ``{"address", "text"}`` dicts or
    ``(address, text)`` tuples. Exactly one of ``slice_addrs`` / ``hot_path_pcs`` should be given
    (both are unioned). Raises ``ValueError`` on unparsable seeds or when neither is supplied.
    Read-only: never mutates the inputs.
    """

    seeds = parse_slice_spec(slice_addrs)
    pcs = _parse_pcs(hot_path_pcs)
    if not seeds and not pcs:
        raise ValueError("slice_addrs or hot_path_pcs is required")
    max_lines = max(8, min(int(max_lines), 5000))
    is_thumbish = str(arch).lower().startswith(("arm", "thumb")) and not str(arch).lower().startswith(("arm64", "aarch64"))

    norm: list[_MInsn] = []
    seen_addrs: set[int] = set()
    for raw in instructions:
        if len(norm) >= _MAX_INSNS:
            break
        mi = _normalize_insn(raw)
        if mi is None or mi.addr in seen_addrs:
            continue
        seen_addrs.add(mi.addr)
        norm.append(mi)
    norm.sort(key=lambda m: m.addr)
    entry = _parse_int(entry_va)
    if entry is None and norm:
        entry = norm[0].addr

    blocks, order = _build_blocks(norm)
    starts = order  # already address ordered
    unresolved: list[str] = []

    def locate(addr: int) -> int | None:
        hit = _block_of(starts, blocks, addr)
        if hit is None and is_thumbish and addr & 1:
            hit = _block_of(starts, blocks, addr & ~1)
        return hit

    explicit_points: set[int] = set()
    selected_order: list[int] = []
    selected: set[int] = set()

    def add(start: int) -> None:
        if start not in selected:
            selected.add(start)
            selected_order.append(start)

    for lo, hi in seeds:
        if hi is None:
            b = locate(lo)
            if b is None:
                unresolved.append(_hex(lo))
                continue
            explicit_points.add(b)
            add(b)
            continue
        # Range: blocks inside [lo, hi] reachable from the range head via direct edges.
        head = locate(lo)
        if head is None:
            in_range = [s for s in starts if lo <= s <= hi]
            head = in_range[0] if in_range else None
        if head is None:
            unresolved.append(f"{_hex(lo)}-{_hex(hi)}")
            continue
        stack = [head]
        visited: set[int] = set()
        while stack:
            cur = stack.pop()
            if cur in visited or not (lo <= cur <= hi or cur == head):
                continue
            visited.add(cur)
            for s in blocks[cur].succs:
                if lo <= s <= hi:
                    stack.append(s)
        explicit_points.add(head)
        for s in sorted(visited):
            add(s)

    observed: dict[int, list[int]] = {}
    pcs_outside = 0
    hit_counts: dict[int, int] = {}
    prev_block: int | None = None
    for pc in pcs:
        b = locate(pc)
        if b is None:
            # PCs inside callees / other functions: the caller block resumes afterwards.
            pcs_outside += 1
            continue
        if b != prev_block or pc == b:  # entering a block (or looping back to its head)
            hit_counts[b] = hit_counts.get(b, 0) + 1
            if prev_block is not None:
                succs = observed.setdefault(prev_block, [])
                if b not in succs and len(succs) < 8:
                    succs.append(b)
        prev_block = b
        add(b)

    # Elide pure OLLVM dispatcher/state blocks that were not explicitly requested.
    elided: list[int] = []
    final_order: list[int] = []
    for s in selected_order:
        if s not in explicit_points and _is_dispatcher_block(blocks[s]):
            elided.append(s)
            continue
        final_order.append(s)
    final_order.sort()  # address order gives a stable, readable case layout
    kept = set(final_order)

    lifter = _Lifter(symbol_resolver=symbol_resolver, string_resolver=string_resolver, selected=kept)
    lines: list[str] = []
    mode_desc = "hot_path" if pcs and not seeds else ("slice+hot_path" if pcs else "slice")
    lines.append(
        f"// micro_slice ({mode_desc}) of function @ {_hex(entry or 0)}: "
        f"{len(final_order)}/{len(order)} blocks; read-only partial view"
    )
    truncated = False
    for s in final_order:
        blk = blocks[s]
        body = lifter.lift_block(blk)
        header = f"block_{_hex(s)}:"
        if s in hit_counts:
            header += f"  // executed x{hit_counts[s]}"
        block_lines = [header, *(f"    {line}" for line in body)]
        if s in observed:
            block_lines.append(
                "    // observed -> "
                + ", ".join(f"block_{_hex(o)}" + ("" if o in kept else " (elided)") for o in observed[s])
            )
        succ_out = [x for x in blk.succs if x not in kept]
        if succ_out and not body:
            block_lines.append("    // falls out of slice")
        for line in block_lines:
            if len(lines) >= max_lines:
                truncated = True
                break
            lines.append(line)
        if truncated:
            break
    if truncated:
        if len(lines) >= max_lines:
            lines = lines[: max_lines - 1]
        lines.append(f"// ... truncated at max_lines={max_lines}")

    dead_total = len(order) - len(final_order)
    consts_sorted = sorted(lifter.constants.items(), key=lambda kv: (-kv[1], kv[0]))
    return {
        "ok": True,
        "mode": "micro_slice",
        "evidence_level": "partial_slice",
        "arch": str(arch),
        "entry": _hex(entry) if entry is not None else None,
        "selection": "hot_path" if pcs and not seeds else ("slice_and_hot_path" if pcs else "slice"),
        "blocks_included": len(final_order),
        "blocks_total": len(order),
        "blocks_excluded": dead_total,
        "dispatcher_blocks_elided": len(elided),
        "block_starts": [_hex(s) for s in final_order[:_MAX_LIST_ITEMS]],
        "unresolved_seeds": unresolved[:_MAX_LIST_ITEMS],
        "hot_path_pcs_outside_function": pcs_outside,
        "insns_lifted": lifter.insns_lifted,
        "pseudocode": "\n".join(lines),
        "calls": lifter.calls[:_MAX_LIST_ITEMS],
        "strings": [{"address": _hex(a), "value": v} for a, v in list(lifter.strings.items())[:_MAX_LIST_ITEMS]],
        "constants": [{"value": _hex(v), "count": c} for v, c in consts_sorted[:_MAX_LIST_ITEMS]],
        "truncated": truncated,
    }
