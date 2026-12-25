"""Read-only per-case / hot-path micro-decompiler (pure Python, no ProgramDB access)."""

from __future__ import annotations

from bisect import bisect_right
from collections import namedtuple
from collections.abc import Callable, Iterable
import re
from typing import Any

__all__ = ["micro_decompile_slice", "parse_slice_spec"]

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MAX_SEEDS, _MAX_TRACE_PCS, _MAX_INSNS, _MAX_LIST_ITEMS = 4096, 500_000, 200_000, 64
_LABEL_RE = re.compile(r"\b(?:LAB|FUN|SUB|DAT|PTR|switchD|caseD|code)_(?:[\w]*_)?([0-9a-fA-F]{4,16})\b")
_SHIFT_RE = re.compile(r"lsl\s*#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_SHIFTED_SRC_RE = re.compile(r"^(\w+)\s*,?\s*(lsl|lsr|asr|ror)\s*#?(\w+)$", re.IGNORECASE)
_RANGE_TEST_RE = re.compile(r"(?:\.\.|-)\s*(?:0x)?[0-9a-fA-F]")
_RANGE_SPLIT_RE = re.compile(r"\s*(?:\.\.|(?<=[0-9a-fA-F])-)\s*")

_COND_OPS = dict(p.split(":") for p in "eq:== ne:!= hs:>=u cs:>=u lo:<u cc:<u hi:>u ls:<=u ge:>= lt:< gt:> le:<= mi:<0 pl:>=0 vs:overflow vc:!overflow al:true".split())
_BINOPS = {
    **dict(p.split(":") for p in "add:+ adds:+ sub:- subs:- mul:* and:& ands:& orr:| eor:^ lsl:<< lslv:<< lsr:>> lsrv:>> asr:>> asrv:>> udiv:/ sdiv:/".split()),
    "bic": "& ~", "orn": "| ~", "eon": "^ ~",
}
_UNARY_FMTS = {
    "mov": "{s}", "movw": "{s}", "mvn": "~{s}", "neg": "-{s}", "negs": "-{s}",
    "sxtw": "(int64_t)(int32_t){s}", "uxtw": "(uint32_t){s}",
    "sxtb": "(int8_t){s}", "uxtb": "(uint8_t){s}", "sxth": "(int16_t){s}", "uxth": "(uint16_t){s}",
}
_CSEL_FMTS = {"csel": "{b}", "csinc": "{b} + 1", "csinv": "~{b}", "csneg": "-{b}"}
_SHIFT_OPS = {"lsl": "<<", "lsr": ">>", "asr": ">>", "ror": "ror"}
_REG_MAP, _WIDTH_MAP = {"x29": "fp", "x30": "lr", "wzr": "0", "xzr": "0"}, {"w": "uint32_t", "d": "double", "q": "uint128_t"}
_CALL_DIRECT, _CALL_INDIRECT = frozenset("bl blx call callq jal".split()), frozenset("blr blraa blrab blraaz blrabz jalr".split())
_BR_INDIRECT, _RET, _UNCOND_BR = frozenset("br braa brab braaz brabz bx jr".split()), frozenset("ret retaa retab eret retq".split()), frozenset("b jmp j b.w".split())
_PAIR_OPS = frozenset("ldp stp ldnp stnp ldpsw".split())
_DISPATCH_MNEMS = frozenset("cmp cmn tst subs adds mov movz movk movn csel csinc cset b nop sub add eor and orr br".split())
_MEM_TYPES: dict[str, str | None] = {
    k: t for ks, t in (
        ("ldr ldur ldar ldxr ldaxr str stur stlr", None), ("ldrb ldurb ldarb strb sturb stlrb", "uint8_t"),
        ("ldrh ldurh ldarh strh sturh stlrh", "uint16_t"), ("ldrsb ldursb", "int8_t"),
        ("ldrsh ldursh", "int16_t"), ("ldrsw ldursw", "int32_t"),
    ) for k in ks.split()
}
_MInsn = namedtuple("_MInsn", "addr mnem ops size flows", defaults=(4, ()))


def _safe(obj: Any, name: str) -> Any:
    try:
        return fn() if callable(fn := getattr(obj, name, None)) else None
    except Exception:
        return None


def _hex(v: int) -> str:
    return f"0x{v & _MASK64:x}" if v >= 0 else f"-0x{-v:x}"


def _reg_name(text: str) -> str:
    return _REG_MAP.get((t := text.strip().lower()), t)


def _imm(text: str) -> int | None:
    t = text.strip()
    if not t.startswith("#") and not re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", t):
        return None
    try:
        return int(t.lstrip("#").strip(), 0)
    except ValueError:
        return None


def _parse_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if (off := _safe(value, "getOffset")) is not None:
        return int(off)
    text = str(value).strip().lower().rsplit(":", 1)[-1].lstrip("#")
    try:
        if text.startswith(("0x", "-0x")):
            return int(text, 16)
        return int(text, 16 if len(text) >= 6 or not text.isdigit() else 10) if re.fullmatch(r"[0-9a-f]+", text) else None
    except ValueError:
        return None


def parse_slice_spec(items: Iterable[Any] | None) -> list[tuple[int, int | None]]:
    """Normalize slice_addrs to (start, end_inclusive_or_None) tuples."""
    out: list[tuple[int, int | None]] = []
    for item in [] if items is None else ([items] if isinstance(items, (str, int)) else items):
        if len(out) >= _MAX_SEEDS:
            break
        if isinstance(item, dict):
            if (lo := _parse_int(item.get("start"))) is None:
                raise ValueError("unparsable slice start")
            hi = _parse_int(item.get("end"))
            out.append((lo, hi) if hi is None else (min(lo, hi), max(lo, hi)))
        elif isinstance(item, (list, tuple)) or (
            isinstance(item, str) and _RANGE_TEST_RE.search(item.strip()[1:])
            and len(item := _RANGE_SPLIT_RE.split(item.strip(), maxsplit=1)) == 2
        ):
            if len(item) != 2:
                raise ValueError("slice range must have exactly two bounds")
            lo, hi = _parse_int(item[0]), _parse_int(item[1])
            if lo is None or hi is None:
                raise ValueError("unparsable slice range")
            out.append((min(lo, hi), max(lo, hi)))
        else:
            if (val := _parse_int(item)) is None:
                raise ValueError("unparsable slice address")
            out.append((val, None))
    return out


def _split_operands(ops: str) -> list[str]:
    parts, cur, depth = [], [], 0
    for ch in ops:
        depth += (ch in "[{") - (ch in "]}" and depth > 0)
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    return [*parts, tail] if (tail := "".join(cur).strip()) else parts


def _normalize_insn(raw: Any) -> Any:
    if isinstance(raw, _MInsn):
        return raw
    if isinstance(raw, dict):
        addr, mnem, ops = _parse_int(raw.get("address", raw.get("addr"))), str(raw.get("mnemonic") or "").strip().lower(), str(raw.get("operands", raw.get("op_str")) or "").strip()
        if not mnem and (bits := str(raw.get("text") or raw.get("disasm") or "").strip().split(None, 1)):
            mnem, ops = bits[0].lower(), (bits[1] if len(bits) > 1 else "")
        return _MInsn(addr, mnem, ops, int(_parse_int(raw.get("size") or raw.get("length")) or 4)) if addr is not None and mnem else None
    if isinstance(raw, (tuple, list)) and len(raw) >= 2:
        addr, bits = _parse_int(raw[0]), str(raw[1]).strip().split(None, 1)
        return _MInsn(addr, bits[0].lower(), bits[1] if len(bits) > 1 else "") if addr is not None and bits else None
    if (addr := _parse_int(_safe(raw, "getAddress") or _safe(raw, "getMinAddress"))) is None:
        return None
    text, mn = str(raw).strip(), _safe(raw, "getMnemonicString")
    if mn is not None:
        mn_s = str(mn)
        ops = text[len(mn_s):].strip() if text.startswith(mn_s) else (text.split(None, 1)[1] if " " in text else "")
    elif bits := text.split(None, 1):
        mn_s, ops = bits[0], (bits[1] if len(bits) > 1 else "")
    else:
        return None
    try:
        flows = tuple(fv for f in list(_safe(raw, "getFlows") or ())[:4] if (fv := _parse_int(f)) is not None)
    except TypeError:
        flows = ()
    return _MInsn(addr, mn_s.lower(), ops, int(_parse_int(_safe(raw, "getLength")) or 4), flows)


def _cond_of(mnem: str) -> str | None:
    return mnem[2:] if mnem.startswith("b.") and len(mnem) > 2 else (mnem[1:] if mnem.startswith("b") and mnem[1:] in _COND_OPS and mnem != "bl" else None)


def _target_of(insn: Any) -> int | None:
    if ops := _split_operands(insn.ops):
        last = ops[-1]
        if m := _LABEL_RE.search(last):
            return int(m.group(1), 16)
        if re.fullmatch(r"#?-?(?:0x)?[0-9a-fA-F]+", last.strip()) and (v := _parse_int(last)) is not None:
            return v & _MASK64
    return insn.flows[0] if insn.flows else None


def _is_branch(insn: Any) -> tuple[bool, bool, int | None]:
    mn = insn.mnem
    if mn in _RET or mn in _BR_INDIRECT:
        return True, False, None
    if mn in _UNCOND_BR:
        return True, False, _target_of(insn)
    return (True, True, _target_of(insn)) if (_cond_of(mn) is not None or mn in ("cbz", "cbnz", "tbz", "tbnz")) else (False, False, None)


def _build_blocks(insns: list[Any]) -> tuple[dict[int, tuple[list[Any], list[int]]], list[int]]:
    addr_set, leaders = {i.addr for i in insns}, ({insns[0].addr} if insns else set())
    for idx, insn in enumerate(insns):
        ends, _, target = _is_branch(insn)
        if target in addr_set:
            leaders.add(target)
        if ends and idx + 1 < len(insns):
            leaders.add(insns[idx + 1].addr)
    blocks, order, cur = {}, [], None
    for insn in insns:
        if cur is None or insn.addr in leaders:
            blocks[insn.addr] = (cur := [], [])
            order.append(insn.addr)
        cur.append(insn)
    for pos, start in enumerate(order):
        binsns, succs = blocks[start]
        ends, cond, target = _is_branch(binsns[-1])
        if target in blocks:
            succs.append(target)
        if (not ends or cond) and pos + 1 < len(order):
            succs.append(order[pos + 1])
    return blocks, order


class _Lifter:
    def __init__(
        self, *, symbol_resolver: Callable[[int], str | None] | None,
        string_resolver: Callable[[int], str | None] | None, selected: set[int],
    ) -> None:
        self.symbol_resolver, self.string_resolver, self.selected = symbol_resolver, string_resolver, selected
        self.calls: list[dict[str, Any]] = []
        self.strings, self.constants, self.globals, self.insns_lifted = {}, {}, {}, 0

    def _resolve(self, fn: Callable[[int], str | None] | None, va: int) -> str | None:
        try:
            return fn(va) if fn is not None else None
        except Exception:
            return None

    def _annotate_va(self, va: int) -> tuple[str, str]:
        if (raw_s := self._resolve(self.string_resolver, va)) is not None:
            text = str(raw_s)[:120]
            self.strings.setdefault(va, text)
            esc = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            return f'"{esc}"', f"  // {_hex(va)}"
        name = str(n) if (n := self._resolve(self.symbol_resolver, va)) else None
        self.globals.setdefault(va, name)
        return (f"&{name}", f"  // {_hex(va)}") if name else (_hex(va), "")

    def _note_const(self, v: int) -> None:
        if (v := v & _MASK64) >= 0x100 and v not in (0xFFFFFFFF, _MASK64):
            self.constants[v] = self.constants.get(v, 0) + 1

    def _mem(self, text: str, state: dict[str, Any]) -> tuple[str, str | None, str | None, int | None]:
        t = text.strip()
        pre = t.endswith("!")
        if not (m := re.match(r"^\[(.*?)\](.*)$", t[:-1].strip() if pre else t)):
            return f"*({t})", None, None, None
        inner, post = _split_operands(m.group(1)), m.group(2).strip().lstrip(",").strip()
        base, off, idx_expr = (inner[0].strip().lower() if inner else "?"), 0, None
        if len(inner) >= 2:
            if (iv := _imm(inner[1])) is not None:
                off = iv
            else:
                sh = f" << {int(sm.group(1), 0)}" if len(inner) >= 3 and (sm := _SHIFT_RE.search(inner[2])) else ""
                idx_expr = f"{_reg_name(inner[1])}{sh}"
        b = _reg_name(base)
        adj = lambda d: f"{b} += {_hex(d)};" if d >= 0 else f"{b} -= {_hex(-d)};"  # noqa: E731
        pre_wb, post_wb, eff = (adj(off) if pre and idx_expr is None else None), (adj(pv) if post and (pv := _imm(post)) is not None else None), (0 if pre else off)
        if idx_expr is None and base in ("sp", "wsp", "x29", "fp"):
            lbl = f"local_{_hex(eff)}" if base in ("sp", "wsp") else (f"fp_local_m0x{-eff:x}" if eff < 0 else f"fp_local_{_hex(eff)}")
            return lbl, pre_wb, post_wb, None
        if idx_expr is None and not pre and (known := state["pages"].get(base, state["consts"].get(base))) is not None:
            return "", pre_wb, post_wb, (known + off) & _MASK64
        expr = f"{b} + ({idx_expr})" if idx_expr is not None else ((f"{b} + {_hex(eff)}" if eff > 0 else f"{b} - {_hex(-eff)}") if eff else b)
        return f"({expr})", pre_wb, post_wb, None

    def _src(self, text: str) -> str:
        if (v := _imm(t := text.strip())) is not None:
            self._note_const(v)
            return _hex(v)
        return f"({_reg_name(sm.group(1))} {_SHIFT_OPS[sm.group(2).lower()]} {sm.group(3)})" if (sm := _SHIFTED_SRC_RE.match(t)) else _reg_name(t)

    def _cond_expr(self, cond: str, state: dict[str, Any]) -> str:
        op, flags = _COND_OPS.get(cond, cond), state.get("flags")
        if flags is None:
            return f"flags.{cond}"
        a, b, kind = flags
        if kind == "tst":
            return f"({a} & {b}) {'==' if cond == 'eq' else '!=' if cond == 'ne' else op} 0"
        if op in ("<0", ">=0"):
            return f"({a} - {b}) {op[:-1]} 0" if kind == "cmp" else f"{a} {op[:-1]} 0"
        if op.endswith("u") and op != "true":
            return f"(uint64_t){a} {op[:-1]} (uint64_t){b}"
        return op if op in ("overflow", "!overflow", "true") else f"{a} {op} {b}"

    def lift_block(self, insns: list[Any]) -> list[str]:
        out: list[str] = []
        state: dict[str, Any] = {"pages": {}, "consts": {}, "flags": None, "written": set()}
        pending_adrp: dict[str, tuple[int, int]] = {}
        consumed: set[int] = set()
        alias = lambda r: ("x" + r[1:]) if r.startswith("w") else ("w" + r[1:]) if r.startswith("x") else r  # noqa: E731
        ins16 = lambda base, imm, sh, m: ((base & ~(0xFFFF << sh)) | ((imm & 0xFFFF) << sh)) & m  # noqa: E731
        shift_of = lambda s: int(m.group(1), 0) if (m := _SHIFT_RE.search(s)) else 0  # noqa: E731
        wtype = lambda r, ex: ex or ("float" if (rl := r.strip().lower()).startswith("s") and rl != "sp" else _WIDTH_MAP.get(rl[:1], "uint64_t"))  # noqa: E731
        lbl = lambda t: "?" if t is None else (f"block_{_hex(t)}" if t in self.selected else f"block_{_hex(t)} /* outside slice */")  # noqa: E731

        def kill(reg: str) -> None:
            for k in ((r := reg.strip().lower()), alias(r)):
                state["pages"].pop(k, None)
                state["consts"].pop(k, None)
                if k in pending_adrp:
                    idx, page = pending_adrp.pop(k)
                    out[idx] = f"{_reg_name(k)} = {_hex(page)};  // adrp page"

        def touch(reg: str) -> None:
            kill(reg)
            if m := re.fullmatch(r"[xw]([0-7])", reg.strip().lower()):
                state["written"].add(int(m.group(1)))

        def set_va(reg: str, va: int) -> None:
            touch(reg)
            expr, comment = self._annotate_va(va)
            out.append(f"{_reg_name(reg)} = {expr};{comment}")
            state["consts"][reg] = va

        def set_const(v: int, suffix: str = "") -> None:
            state["consts"][dst] = v
            self._note_const(v)
            out.append(f"{rd} = {_hex(v)};{suffix}")

        for i, insn in enumerate(insns):
            if i in consumed:
                continue
            self.insns_lifted += 1
            mn, ops = insn.mnem, _split_operands(insn.ops)
            dst, rd = (ops[0].strip().lower() if ops else ""), (_reg_name(ops[0]) if ops else "")
            if mn == "nop":
                continue
            if mn in ("adrp", "adr") and len(ops) >= 2:
                page = int(lm.group(1), 16) if (lm := _LABEL_RE.search(ops[1])) else _parse_int(ops[1].lstrip("#"))
                if page is None:
                    out.append(f"{rd} = {ops[1]};  // {mn}")
                elif mn == "adr":
                    set_va(dst, page)
                else:
                    touch(dst)
                    state["pages"][dst], pending_adrp[dst] = page, (len(out), page)
                    out.append("")
            elif mn in ("movz", "movn", "mov", "movw") and len(ops) >= 2 and (imm := _imm(ops[1])) is not None:
                shift, wmask = shift_of(insn.ops), (1 << (32 if dst.startswith("w") else 64)) - 1
                val, folded, alias_d = (~(imm << shift) if mn == "movn" else (imm << shift)) & wmask, 1, alias(dst)
                for j in range(i + 1, len(insns)):
                    nxt, nops = insns[j], _split_operands(insns[j].ops)
                    if nxt.mnem == "movk" and nops and nops[0].strip().lower() == dst:
                        if len(nops) < 2 or (kimm := _imm(nops[1])) is None:
                            break
                        val = ins16(val, kimm, shift_of(nxt.ops), wmask)
                        consumed.add(j)
                        folded, self.insns_lifted = folded + 1, self.insns_lifted + 1
                    elif re.search(rf"\b(?:{re.escape(dst)}|{re.escape(alias_d)})\b", nxt.ops.lower()) or _is_branch(nxt)[0] or nxt.mnem in _CALL_DIRECT or nxt.mnem in _CALL_INDIRECT:
                        break
                touch(dst)
                set_const(val, f"  // folded {mn}+movk x{folded - 1}" if folded > 1 else "")
            elif mn == "movk" and len(ops) >= 2:
                kimm, ks = _imm(ops[1]) or 0, shift_of(insn.ops)
                if (base_v := state["consts"].get(dst)) is not None:
                    set_const(ins16(base_v, kimm, ks, _MASK64), "  // movk")
                else:
                    out.append(f"{rd} = ({rd} & ~{_hex(0xFFFF << ks)}) | {_hex((kimm & 0xFFFF) << ks)};")
            elif mn == "add" and len(ops) == 3 and (p_reg := ops[1].strip().lower()) in state["pages"] and (off := _imm(ops[2])) is not None:
                if p_reg in pending_adrp:
                    out[pending_adrp.pop(p_reg)[0]] = ""
                set_va(dst, (state["pages"][p_reg] + off) & _MASK64)
            elif mn in _MEM_TYPES and len(ops) >= 2:
                is_load, ctype, o1 = mn.startswith("ld"), wtype(dst, _MEM_TYPES[mn]), ops[1].strip()
                mem_text = ",".join(ops[1:]) if len(ops) >= 3 and o1.startswith("[") and not o1.endswith(("]", "]!")) else ops[1]
                lv, pre_wb, wb, va = self._mem(mem_text + (f", {ops[2]}" if len(ops) >= 3 and o1.endswith("]") else ""), state)
                comment = ""
                if va is not None:
                    if (base_r := mem_text.strip().lstrip("[").split(",")[0].strip().lower()) in state["pages"] and base_r in pending_adrp:
                        out[pending_adrp.pop(base_r)[0]] = ""
                    expr, comment = self._annotate_va(va)
                    lv = f"*({ctype} *)&{name}" if (name := self.globals.get(va)) else f"*({ctype} *){_hex(va)}"
                    comment = f"  // {expr}" if va in self.strings else comment
                elif lv.startswith("("):
                    lv = f"*({ctype} *){lv}"
                if is_load:
                    touch(dst)
                out.extend(x for x in (pre_wb, f"{rd} = {lv};{comment}" if is_load else f"{lv} = {rd};{comment}", wb) if x)
            elif mn in _PAIR_OPS and len(ops) >= 3:
                r1, r2 = ops[0].strip().lower(), ops[1].strip().lower()
                lv, pre_wb, wb, va = self._mem(ops[2] + (f", {ops[3]}" if len(ops) >= 4 else ""), state)
                step = 4 if r1.startswith("w") else 8
                if va is not None:
                    lv1, lv2 = f"*(uint64_t *){_hex(va)}", f"*(uint64_t *){_hex(va + step)}"
                elif lv.startswith(("local_", "fp_local_")):
                    pfx, _, tail = lv.rpartition("_")
                    o2 = (-int(tail[1:], 16) if tail.startswith("m") else int(tail, 16)) + step
                    lv1, lv2 = lv, (f"{pfx}_{_hex(o2)}" if o2 >= 0 else f"{pfx}_m0x{-o2:x}")
                else:
                    inner, ct = (lv[1:-1] if lv.startswith("(") else lv), wtype(r1, None)
                    lv1, lv2 = f"*({ct} *)({inner})", f"*({ct} *)({inner} + {step})"
                for r in (r1, r2) if mn.startswith("ld") else ():
                    touch(r)
                stmt = f"{_reg_name(r1)} = {lv1}; {_reg_name(r2)} = {lv2};" if mn.startswith("ld") else f"{lv1} = {_reg_name(r1)}; {lv2} = {_reg_name(r2)};"
                out.extend(x for x in (pre_wb, stmt, wb) if x)
            elif mn in ("cmp", "cmn", "tst") and len(ops) >= 2:
                b = self._src(",".join(ops[1:]))
                state["flags"] = (rd, f"-{b}" if mn == "cmn" else b, mn)
            elif mn in ("subs", "adds", "ands") and len(ops) >= 3:
                a, b = self._src(ops[1]), self._src(",".join(ops[2:]))
                touch(dst)
                if dst not in ("xzr", "wzr"):
                    out.append(f"{rd} = {a} {_BINOPS[mn]} {b};")
                state["flags"] = (a, b, "cmp") if (mn == "subs" or dst in ("xzr", "wzr")) else (rd, "0", "res")
            elif mn in _CSEL_FMTS and len(ops) >= 4:
                touch(dst)
                out.append(f"{rd} = {self._cond_expr(ops[3].strip().lower(), state)} ? {_reg_name(ops[1])} : {_CSEL_FMTS[mn].format(b=_reg_name(ops[2]))};")
            elif mn in ("cset", "csetm") and len(ops) >= 2:
                touch(dst)
                out.append(f"{rd} = {self._cond_expr(ops[1].strip().lower(), state)} ? {'1' if mn == 'cset' else '-1'} : 0;")
            elif mn in _BINOPS and len(ops) >= 3:
                a, b, op = self._src(ops[1]), self._src(",".join(ops[2:])), _BINOPS[mn]
                touch(dst)
                out.append(f"sp {op}= {b};" if dst == "sp" and ops[1].strip().lower() == "sp" and mn in ("add", "sub") else f"{rd} = {a} {op} {b};")
            elif mn in _UNARY_FMTS and len(ops) >= 2:
                src = self._src(ops[1])
                touch(dst)
                if mn in ("mov", "movw") and (cv := state["consts"].get(ops[1].strip().lower())) is not None:
                    state["consts"][dst] = cv
                out.append(f"{rd} = {_UNARY_FMTS[mn].format(s=src)};")
            elif mn in ("madd", "msub") and len(ops) >= 4:
                a, b, c = (_reg_name(o) for o in ops[1:4])
                touch(dst)
                out.append(f"{rd} = {c} {'+' if mn == 'madd' else '-'} {a} * {b};")
            elif mn in _CALL_DIRECT or mn in _CALL_INDIRECT:
                args, indirect = ", ".join(f"x{k}" for k in range((max(state["written"]) + 1) if state["written"] else 0)), mn in _CALL_INDIRECT
                target = (state["consts"].get(dst) if ops else None) if indirect else _target_of(insn)
                name = str(n) if target is not None and (n := self._resolve(self.symbol_resolver, target)) else None
                self.calls.append({"site": _hex(insn.addr), "target": _hex(target) if target is not None else None, "name": name, **({"indirect": True} if indirect else {})})
                out.append(f"x0 = {name or f'(*{rd or chr(63)})'}({args});  // indirect" if indirect else f"x0 = {name or (f'sub_{target:x}' if target is not None else '?')}({args});")
                for r in ("x0", "x1", "x8", "x16", "x17"):
                    kill(r)
                state["written"], state["flags"] = set(), None
            elif (cond := _cond_of(mn)) is not None or (mn in ("cbz", "cbnz") and len(ops) >= 2) or (mn in ("tbz", "tbnz") and len(ops) >= 3):
                c_expr = self._cond_expr(cond, state) if cond is not None else (
                    f"{rd} {'==' if mn == 'cbz' else '!='} 0" if mn in ("cbz", "cbnz") else f"(({rd} >> {_imm(ops[1]) or 0}) & 1) {'==' if mn == 'tbz' else '!='} 0"
                )
                out.append(f"if ({c_expr}) goto {lbl(_target_of(insn))};")
            elif mn in _UNCOND_BR:
                out.append(f"goto {lbl(_target_of(insn))};")
            elif mn in _BR_INDIRECT:
                out.append(f"goto {lbl(cv)};  // br resolved" if (cv := state["consts"].get(dst) if ops else None) is not None else f"goto *{rd or '?'};  // indirect branch (dispatcher)")
            else:
                out.append("return x0;" if mn in _RET else f'__asm__("{mn} {insn.ops}");')

        for reg, (idx, page) in list(pending_adrp.items()):
            out[idx] = f"{_reg_name(reg)} = {_hex(page)};  // adrp page"
        return [line for line in out if line]


def micro_decompile_slice(
    instructions: Iterable[Any], *, entry_va: int | str | None,
    slice_addrs: Iterable[Any] | None = None, hot_path_pcs: Iterable[Any] | None = None,
    arch: str = "arm64", symbol_resolver: Callable[[int], str | None] | None = None,
    string_resolver: Callable[[int], str | None] | None = None, max_lines: int = 160,
) -> dict[str, Any]:
    """Lift only selected basic blocks into bounded C-like pseudo-code (strictly read-only)."""
    seeds, pcs = parse_slice_spec(slice_addrs), []
    for item in [] if hot_path_pcs is None else ([hot_path_pcs] if isinstance(hot_path_pcs, (str, int)) else hot_path_pcs):
        if len(pcs) >= _MAX_TRACE_PCS:
            break
        if (val := _parse_int(item.get("pc", item.get("address")) if isinstance(item, dict) else item)) is None:
            raise ValueError("unparsable hot-path pc")
        pcs.append(val)
    if not seeds and not pcs:
        raise ValueError("slice_addrs or hot_path_pcs is required")
    max_lines, arch_l = max(8, min(int(max_lines), 5000)), str(arch).lower()
    is_thumbish = arch_l.startswith(("arm", "thumb")) and not arch_l.startswith(("arm64", "aarch64"))

    seen_norm: dict[int, Any] = {}
    for raw in instructions:
        if len(seen_norm) >= _MAX_INSNS:
            break
        if (mi := _normalize_insn(raw)) is not None:
            seen_norm.setdefault(mi.addr, mi)
    norm = sorted(seen_norm.values(), key=lambda m: m.addr)
    entry = norm[0].addr if (entry := _parse_int(entry_va)) is None and norm else entry
    blocks, order = _build_blocks(norm)
    unresolved: list[str] = []
    explicit_points: set[int] = set()
    selected: dict[int, None] = {}

    def locate(addr: int) -> int | None:
        for cand in (addr, addr & ~1) if is_thumbish and (addr & 1) else (addr,):
            if (idx := bisect_right(order, cand) - 1) >= 0 and cand <= (last := blocks[found := order[idx]][0][-1]).addr + max(1, last.size) - 1:
                return found
        return None

    for lo, hi in seeds:
        if hi is None:
            if (b := locate(lo)) is None:
                unresolved.append(_hex(lo))
            else:
                explicit_points.add(b)
                selected[b] = None
        elif (head := locate(lo) or next((s for s in order if lo <= s <= hi), None)) is None:
            unresolved.append(f"{_hex(lo)}-{_hex(hi)}")
        else:
            stack, visited = [head], set()
            while stack:
                if (cur := stack.pop()) not in visited and (lo <= cur <= hi or cur == head):
                    visited.add(cur)
                    stack.extend(s for s in blocks[cur][1] if lo <= s <= hi)
            explicit_points.add(head)
            selected.update(dict.fromkeys(sorted(visited)))

    observed, hit_counts, pcs_outside, prev_block = {}, {}, 0, None
    for pc in pcs:
        if (b := locate(pc)) is None:
            pcs_outside += 1
            continue
        if b != prev_block or pc == b:
            hit_counts[b] = hit_counts.get(b, 0) + 1
            if prev_block is not None and b not in (succs := observed.setdefault(prev_block, [])) and len(succs) < 8:
                succs.append(b)
        prev_block = b
        selected[b] = None

    elided = {s for s in selected if s not in explicit_points and bool(blocks[s][0]) and all(
        (i.mnem.startswith("b.") and i.mnem[2:] in _COND_OPS) or (
            i.mnem in _DISPATCH_MNEMS and "[" not in i.ops and not (
                i.mnem in ("add", "sub", "and", "orr") and (_split_operands(i.ops)[:1] or [""])[0].lower().startswith(("x", "sp"))
            )
        ) for i in blocks[s][0]
    )}
    final_order = sorted(s for s in selected if s not in elided)
    kept = set(final_order)
    lifter = _Lifter(symbol_resolver=symbol_resolver, string_resolver=string_resolver, selected=kept)
    mode_desc = "hot_path" if pcs and not seeds else ("slice+hot_path" if pcs else "slice")
    lines, truncated = [f"// micro_slice ({mode_desc}) of function @ {_hex(entry or 0)}: {len(final_order)}/{len(order)} blocks; read-only partial view"], False
    for s in final_order:
        binsns, succs = blocks[s]
        body = lifter.lift_block(binsns)
        bl = [f"block_{_hex(s)}:" + (f"  // executed x{hit_counts[s]}" if s in hit_counts else ""), *(f"    {line}" for line in body)]
        if s in observed:
            bl.append("    // observed -> " + ", ".join(f"block_{_hex(o)}" + ("" if o in kept else " (elided)") for o in observed[s]))
        if not body and any(x not in kept for x in succs):
            bl.append("    // falls out of slice")
        if len(lines) + len(bl) > max_lines:
            lines, truncated = (lines + bl)[: max_lines - 1] + [f"// ... truncated at max_lines={max_lines}"], True
            break
        lines.extend(bl)

    consts_sorted = sorted(lifter.constants.items(), key=lambda kv: (-kv[1], kv[0]))[:_MAX_LIST_ITEMS]
    return {
        "ok": True, "mode": "micro_slice", "evidence_level": "partial_slice", "arch": str(arch),
        "entry": _hex(entry) if entry is not None else None,
        "selection": "hot_path" if pcs and not seeds else ("slice_and_hot_path" if pcs else "slice"),
        "blocks_included": len(final_order), "blocks_total": len(order), "blocks_excluded": len(order) - len(final_order),
        "dispatcher_blocks_elided": len(elided), "block_starts": [_hex(s) for s in final_order[:_MAX_LIST_ITEMS]],
        "unresolved_seeds": unresolved[:_MAX_LIST_ITEMS], "hot_path_pcs_outside_function": pcs_outside,
        "insns_lifted": lifter.insns_lifted, "pseudocode": "\n".join(lines), "calls": lifter.calls[:_MAX_LIST_ITEMS],
        "strings": [{"address": _hex(a), "value": v} for a, v in list(lifter.strings.items())[:_MAX_LIST_ITEMS]],
        "constants": [{"value": _hex(v), "count": c} for v, c in consts_sorted], "truncated": truncated,
    }
