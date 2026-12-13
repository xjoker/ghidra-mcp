"""Generic dynamic-trace -> straight-line SSA / pseudo-code folder (ARM64 + ARM32/Thumb)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

_DEFAULT_MAX_LINES, _HARD_MAX_LINES = 200, 500
_COND = frozenset({"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"})
_FLAG_ONLY = frozenset({"cmp", "cmn", "tst", "teq", "ccmp", "ccmn", "fcmp", "fccmp"})
_IT_INSNS = frozenset({"it", "ite", "itt", "itte", "ittt", "itee", "itet", "ittee"})
_SELECTS = frozenset({"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"})
_COMPARE_BRANCH = frozenset({"cbz", "cbnz", "tbz", "tbnz"})
_BRANCH_EXACT = frozenset({"b", "br", "bx", "braa", "brab", "bxj", "tbb", "tbh"}) | _COMPARE_BRANCH
_NOP = frozenset({"nop", "isb", "dmb", "dsb", "hint", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "yield", "wfi"})
_OPAQUE = frozenset({"sxtw", "uxtw", "uxtb", "uxth", "sxtb", "sxth", "ubfx", "sbfx", "ubfm", "sbfm", "bfi", "bfxil", "neg", "negs", "mvn", "madd", "msub", "udiv", "sdiv", "umulh", "smulh", "rev", "rbit", "clz"})
_BIN_OPS = {"add": "+", "sub": "-", "orr": "|", "eor": "^", "and": "&", "lsl": "<<", "lsr": ">>", "mul": "*", "bic": "&~", "orn": "|~", "eon": "^~", "asr": ">>s", "ror": ">>>", "rsb": "r-", "adds": "+", "subs": "-", "ands": "&", "orrs": "|", "eors": "^"}
_CALLEE_SAVED64 = frozenset({f"x{i}" for i in range(19, 31)} | {"fp", "lr"})
_CALLEE_SAVED32 = frozenset({"r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "fp", "lr", "sl", "ip"})
_ARG_REGS64, _ARG_REGS32 = [f"x{i}" for i in range(8)], [f"r{i}" for i in range(4)]
_ALIAS, _CTYPES = {"fp": "x29", "lr": "x30", "ip0": "x16", "ip1": "x17"}, {1: "u8", 2: "u16", 4: "u32", 8: "u64", 16: "u128"}
_RE_XW, _RE_R = re.compile(r"([xw])(\d{1,2})"), re.compile(r"r(\d{1,2})")
_RE_NUM, _RE_SHIFT = re.compile(r"-?(0x[0-9a-fA-F]+|\d+)"), re.compile(r"(lsl|lsr|asr|ror)\b")
_RE_MEM, _RE_PAIR_OFF = re.compile(r"\[\s*([^,\]]+)\s*(?:,\s*([^\]]+))?\]\s*(!)?"), re.compile(r",\s*#?(-?(?:0x)?[0-9a-fA-F]+)")

def _to_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v.strip().lstrip("#"), 0)
        except ValueError:
            return None
    return None

def _split_ops(op_str: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in op_str:
        depth += (ch in "[{") - (ch in "]}")
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur.clear()
        else:
            cur.append(ch)
    if tail := "".join(cur).strip():
        out.append(tail)
    return out

def _reg_info(name: str) -> tuple[str, int] | None:
    n = name.strip().lower()
    if n in ("sp", "wsp"):
        return "sp", 64 if n == "sp" else 32
    if n in ("xzr", "wzr"):
        return "zr", 64 if n == "xzr" else 32
    n = _ALIAS.get(n, n)
    if m := _RE_XW.fullmatch(n):
        return f"x{int(m.group(2))}", 64 if m.group(1) == "x" else 32
    return (f"x{int(m.group(1))}", 32) if (m := _RE_R.fullmatch(n)) else None

def _is_callee_saved(name: str, arm32: bool) -> bool:
    n = name.strip().lower()
    return (n in _CALLEE_SAVED32) if arm32 else (_ALIAS.get(n, n) in _CALLEE_SAVED64)

def _mem_width(mnem: str, rt: str) -> int:
    if mnem.startswith(("ldrb", "strb", "ldurb", "sturb", "ldrsb", "ldarb", "stlrb", "ldxrb", "stxrb")):
        return 1
    if mnem.startswith(("ldrh", "strh", "ldurh", "sturh", "ldrsh", "ldarh", "stlrh")):
        return 2
    if mnem.startswith(("ldrsw", "ldursw")):
        return 4
    r = rt.strip().lower()
    return 8 if (r[:1] in ("x", "d") or r == "xzr") else (16 if r[:1] == "q" else 4)

def _fmt(v: Any) -> str:
    return (f"0x{v:x}" if v > 9 else str(v)) if (isinstance(v, int) and not isinstance(v, bool)) else str(v)

class _Folder:
    def __init__(self, arch: str, max_lines: int) -> None:
        self.arm32 = arch.lower() in {"arm32", "arm", "armv7", "thumb", "thumb2", "armeabi-v7a"}
        self.max_lines, self.lines, self.truncated, self.sp_delta, self.vn = max_lines, [], False, 0, 0
        self.known: dict[str, int] = {}
        self.sym: dict[str, str] = {}
        self.slots: dict[int, tuple[int | None, str | None]] = {}
        self.stats = {"raw_insns": 0, "folded_lines": 0, "dispatcher_insns_stripped": 0, "constants_folded": 0, "calls_inlined": 0}
    def emit(self, text: str) -> None:
        if len(self.lines) >= self.max_lines:
            self.truncated = True
        else:
            self.lines.append(text)
    def newvar(self) -> str:
        self.vn += 1
        return f"v{self.vn}"
    def _set_reg(self, reg: str, *, const: tuple[int, int] | None = None, sym: str | None = None) -> None:
        if not (info := _reg_info(reg)) or info[0] == "zr":
            return
        self.known.pop(info[0], None)
        self.sym.pop(info[0], None)
        if const is not None:
            self.known[info[0]] = const[1] & ((1 << const[0]) - 1)
        elif sym is not None:
            self.sym[info[0]] = sym
    def val(self, op: str) -> tuple[int | None, str]:
        t = op.strip()
        if (t.startswith("#") or _RE_NUM.fullmatch(t)) and (v := _to_int(t)) is not None:
            return v, f"0x{v:x}" if v >= 0 else f"-0x{-v:x}"
        if (info := _reg_info(t)) is None:
            return None, t
        if info[0] == "zr":
            return 0, "0"
        if info[0] == "sp":
            return None, "sp" if self.sp_delta == 0 else f"(sp{self.sp_delta:+#x})".replace("+0x", " + 0x").replace("-0x", " - 0x")
        if info[0] in self.known:
            v = self.known[info[0]] & ((1 << info[1]) - 1)
            return v, f"0x{v:x}"
        return (None, self.sym[info[0]]) if info[0] in self.sym else (None, t.lower())
    def _addr(self, mem: str) -> tuple[int | None, int | None, str, bool, bool]:
        if not (m := _RE_MEM.fullmatch(mem.strip())):
            return None, None, mem, False, False
        base, off_s, wb, off, off_txt = m.group(1).strip(), m.group(2), bool(m.group(3)), 0, ""
        if off_s:
            ov, ot = self.val(off_s.split(",")[0])
            if ov is None:
                off_txt = f" + {ot}"
            else:
                off = ov
        if (binfo := _reg_info(base)) and binfo[0] == "sp":
            slot = self.sp_delta + off
            if wb:
                self.sp_delta = slot
            return None, slot, f"sp + 0x{off:x}" if off >= 0 else f"sp - 0x{-off:x}", wb, True
        bv, bt = self.val(base)
        if bv is not None and not off_txt:
            res = (bv + off) & ((1 << 64) - 1)
            return res, None, f"0x{res:x}", wb, False
        o = f" + 0x{off:x}" if off > 0 else (f" - 0x{-off:x}" if off < 0 else "")
        return None, None, f"{bt}{o}{off_txt}", wb, False
    def process(self, mnem: str, ops: list[str], op_str: str, nxt: Sequence[tuple[str, list[str]]], hooks: list[dict[str, Any]], pc: int | None) -> None:
        mn = mnem.lower().strip()
        if mn.endswith((".w", ".n")):
            mn = mn[:-2]
        if mn in _NOP:
            return
        if mn in ("bl", "blr", "blx", "blraa", "blrab"):
            self._call(ops, hooks, pc)
        elif mn == "ret" or (mn == "bx" and ops and ops[0].lower() == "lr"):
            self.emit(f"return {self.val('r0' if self.arm32 else 'x0')[1]}")
        elif mn in ("pop", "ldm", "ldmia", "ldmfd") and "pc" in op_str.lower():
            self.stats["dispatcher_insns_stripped"] += 1
            self.emit(f"return {self.val('r0' if self.arm32 else 'x0')[1]}")
        elif mn in _BRANCH_EXACT or (mn.startswith("b.") and mn[2:] in _COND) or (mn.startswith("b") and mn[1:] in _COND) or mn in _FLAG_ONLY or mn in _IT_INSNS:
            self.stats["dispatcher_insns_stripped"] += 1
        elif mn in _SELECTS:
            self._select(mn, ops, nxt)
        elif mn in ("stp", "ldp") and len(ops) >= 3 and all(_is_callee_saved(r, self.arm32) for r in ops[:2]) and "sp" in ops[2].lower():
            if ops[2].endswith("!"):
                if (m := _RE_PAIR_OFF.search(ops[2])) and (v := _to_int(m.group(1))) is not None:
                    self.sp_delta += v
            elif len(ops) >= 4 and (v := _to_int(ops[3])) is not None:
                self.sp_delta += v
            self.stats["dispatcher_insns_stripped"] += 1
            if mn == "ldp":
                for r in ops[:2]:
                    self._set_reg(r)
        elif mn in ("push", "stmdb", "stmfd", "pop", "ldmia", "ldm", "ldmfd"):
            regs = re.findall(r"[a-z]+\d*", op_str.lower().split("{", 1)[-1])
            if all(_is_callee_saved(r, True) for r in regs if r != "sp"):
                self.stats["dispatcher_insns_stripped"] += 1
                self.sp_delta += (-4 if mn in ("push", "stmdb", "stmfd") else 4) * len(regs)
                if mn.startswith(("pop", "ldm")):
                    for r in regs:
                        self._set_reg(r)
            elif ops and _reg_info(ops[0]):
                self._opaque_assign(mn, ops)
            else:
                self.emit(f"asm({mn} {op_str})".strip())
        elif mn in ("adrp", "adr") and len(ops) >= 2 and (v := _to_int(ops[1])) is not None:
            self._set_reg(ops[0], const=(64, v))
            self.stats["constants_folded"] += 1
        elif mn in ("mov", "movz", "movw", "movn", "mvn", "movk", "movt", "orr", "mov.w") and self._mov_family(mn, ops):
            return
        elif mn in _BIN_OPS and len(ops) >= 2:
            self._binop(mn, ops)
        elif mn in _OPAQUE:
            self._opaque_assign(mn, ops)
        elif mn.startswith(("ldr", "ldur", "ldar", "ldxr", "ldp", "ldnp")) and not mn.startswith("ldm"):
            self._mem_op(mn, ops, is_load=True)
        elif mn.startswith(("str", "stur", "stlr", "stxr", "stp", "stnp")) and not mn.startswith("stm"):
            self._mem_op(mn, ops, is_load=False)
        elif mn.startswith("b") and mn.rstrip("rx") == "b":
            self.stats["dispatcher_insns_stripped"] += 1
        elif ops and _reg_info(ops[0]):
            self._opaque_assign(mn, ops)
        else:
            self.emit(f"asm({mn} {op_str})".strip())
    def _call(self, ops: list[str], hooks: list[dict[str, Any]], pc: int | None) -> None:
        target, ttxt = None, ""
        if ops:
            tv, tt = self.val(ops[0])
            target, ttxt = (tv, f"0x{tv:x}") if tv is not None else (None, tt)
        hook = None
        for h in hooks:
            if not h.get("_used"):
                addrs = [_to_int(h.get(k)) for k in ("address", "target", "pc", "site", "call_site", "callee")]
                if (target is not None and target in addrs) or (pc is not None and pc in addrs):
                    hook = h
                    break
        arg_names, parts, previews = (_ARG_REGS32 if self.arm32 else _ARG_REGS64), [], {}
        if hook is not None:
            hook["_used"] = True
            self.stats["calls_inlined"] += 1
            previews = _normalize_previews(hook.get("ptr_previews"), arg_names)
            if isinstance(hargs := hook.get("args"), Mapping):
                parts = [f"{k}={_fmt(v)}" for k, v in hargs.items()]
            elif isinstance(hargs, Sequence) and not isinstance(hargs, (str, bytes)):
                parts = [f"{arg_names[i] if i < len(arg_names) else f'a{i}'}={_fmt(v)}" for i, v in enumerate(hargs)]
        if not parts:
            parts = [f"{r}={t}" for r in arg_names for v, t in (self.val(r),) if v is not None or ((ri := _reg_info(r)) and ri[0] in self.sym)]
        parts = [f"{p} /* {previews[p.split('=')[0]]} */" if p.split("=")[0] in previews else p for p in parts]
        dst = self.newvar()
        self.emit(f"{dst} = call {ttxt or '?'}({', '.join(parts)})")
        if hook is not None and (ret := hook.get("ret", hook.get("retval", hook.get("return")))) is not None and self.lines and not self.truncated:
            self.lines[-1] += f"  // {hook.get('kind') or hook.get('action') or 'hook'} -> {_fmt(ret)}"
        for i in range(4 if self.arm32 else 19):
            self.known.pop(f"x{i}", None)
            self.sym.pop(f"x{i}", None)
        self.known.pop("x12" if self.arm32 else "x30", None)
        self._set_reg("r0" if self.arm32 else "x0", sym=dst)
    def _select(self, mn: str, ops: list[str], nxt: Sequence[tuple[str, list[str]]]) -> None:
        dst = ops[0] if ops else ""
        if dinfo := _reg_info(dst):
            for nm, nops in nxt[:8]:
                nm = nm.lower()
                if any((_reg_info(o) or ("",))[0] == dinfo[0] for o in nops):
                    if nm in _FLAG_ONLY or nm in ("br", "bx") or nm in _COMPARE_BRANCH:
                        self.stats["dispatcher_insns_stripped"] += 1
                        self._set_reg(dst)
                        return
                    if nm.startswith(("ldr", "str")):
                        break
        self._opaque_assign(mn, ops)
    def _mov_family(self, mn: str, ops: list[str]) -> bool:
        if len(ops) < 2 or (mn == "orr" and not (len(ops) >= 3 and (_reg_info(ops[1]) or ("",))[0] == "zr")) or not (dinfo := _reg_info(ops[0])):
            return False
        width, src_ops, shift = dinfo[1], ops[1:], 0
        if len(src_ops) >= 2 and src_ops[1].lower().startswith("lsl"):
            shift, src_ops = _to_int(src_ops[1].split()[-1]) or 0, src_ops[:1]
        if mn == "orr":
            src_ops = ops[2:3]
        sv, st = self.val(src_ops[0])
        if mn in ("movk", "movt"):
            if sv is None:
                self._opaque_assign(mn, ops)
                return True
            shift = 16 if mn == "movt" else shift
            if (cur := self.known.get(dinfo[0])) is None:
                v = self.newvar()
                self.emit(f"{v} = {self.val(ops[0])[1]} | (0x{sv:x} << {shift})")
                self._set_reg(ops[0], sym=v)
                return True
            self._set_reg(ops[0], const=(width, (cur & ~(0xFFFF << shift)) | ((sv & 0xFFFF) << shift)))
            self.stats["constants_folded"] += 1
            return True
        if sv is not None:
            self._set_reg(ops[0], const=(width, ~(sv << shift) if mn in ("movn", "mvn") else (sv << shift)))
            self.stats["constants_folded"] += 1
            return True
        if mn in ("movn", "mvn"):
            self._opaque_assign(mn, ops)
            return True
        self._set_reg(ops[0], sym=st)
        if (_reg_info(src_ops[0]) or ("",))[0] == "sp":
            self.emit(f"{ops[0].lower()} = {st}")
            self._set_reg(ops[0], sym=ops[0].lower())
        return True
    def _binop(self, mn: str, ops: list[str]) -> None:
        sym = _BIN_OPS[mn]
        operands = ops if (len(ops) >= 3 or (mn not in ("lsl", "lsr", "asr", "ror") and len(ops) != 2)) else [ops[0], ops[0], ops[1]]
        dst, dinfo = operands[0], _reg_info(operands[0])
        if not dinfo:
            self.emit(f"asm({mn} {', '.join(ops)})")
            return
        a_v, a_t = self.val(operands[1])
        rest, shift = operands[2:], None
        if len(rest) >= 2 and _RE_SHIFT.match(rest[1].lower()):
            shift, rest = (rest[1].split()[0].lower(), _to_int(rest[1].split()[-1])), rest[:1]
        b_v, b_t = self.val(rest[0]) if rest else (0, "0")
        if shift and shift[1] is not None and b_v is not None:
            b_v = (b_v << shift[1]) if shift[0] == "lsl" else (b_v >> shift[1])
            b_t = f"0x{b_v:x}"
        elif shift:
            b_t, b_v = f"({b_t} {shift[0]} {shift[1]})", None
        if dinfo[0] == "sp" and (_reg_info(operands[1]) or ("",))[0] == "sp" and b_v is not None and mn.startswith(("add", "sub")):
            self.sp_delta += b_v if mn.startswith("add") else -b_v
            return
        w = dinfo[1]
        if a_v is not None and b_v is not None and sym not in ("&~", "|~", "^~", ">>s", ">>>"):
            r = b_v - a_v if sym == "r-" else {"+": a_v + b_v, "-": a_v - b_v, "|": a_v | b_v, "^": a_v ^ b_v, "&": a_v & b_v, "<<": a_v << (b_v % w), ">>": (a_v & ((1 << w) - 1)) >> (b_v % w), "*": a_v * b_v}[sym]
            self._set_reg(dst, const=(w, r))
            self.stats["constants_folded"] += 1
            return
        v = self.newvar()
        self.emit(f"{v} = {a_t} {sym} {b_t}")
        self._set_reg(dst, sym=v)
    def _opaque_assign(self, mn: str, ops: list[str]) -> None:
        if ops and _reg_info(ops[0]):
            v = self.newvar()
            self.emit(f"{v} = {mn}({', '.join(self.val(o)[1] for o in ops[1:])})")
            self._set_reg(ops[0], sym=v)
    def _mem_op(self, mn: str, ops: list[str], *, is_load: bool) -> None:
        n_regs = 2 if mn.startswith(("ldp", "ldnp", "stp", "stnp")) else 1
        mem_idx = next((i for i, o in enumerate(ops) if o.startswith("[")), None)
        if is_load and (mem_idx is None or mem_idx < n_regs):
            if len(ops) >= 2 and not ops[1].startswith("["):
                v = self.newvar()
                self.emit(f"{v} = *({_CTYPES[4 if self.arm32 else 8]}*)({self.val(ops[1])[1]})")
                self._set_reg(ops[0], sym=v)
            return
        if not is_load and mem_idx is None:
            self.emit(f"asm({mn} {', '.join(ops)})")
            return
        assert mem_idx is not None
        first = 1 if (not is_load and mn.startswith(("stxr", "stlxr"))) else 0
        addr_const, slot, text, _, is_sp = self._addr(ops[mem_idx])
        post = ops[mem_idx + 1] if mem_idx + 1 < len(ops) else None
        for i, rt in enumerate(ops[first : first + n_regs]):
            width = _mem_width(mn, rt)
            t_addr = f"0x{addr_const + i * width:x}" if (addr_const is not None and i) else (text if i == 0 else f"{text} + 0x{i * width:x}")
            slot_i = None if slot is None else slot + i * width
            if is_load:
                if (hit := self.slots.get(slot_i) if slot_i is not None else None) is not None:
                    if hit[0] is not None:
                        self._set_reg(rt, const=(8 * width if width <= 8 else 64, hit[0]))
                        self.stats["constants_folded"] += 1
                        continue
                    if hit[1] is not None:
                        self._set_reg(rt, sym=hit[1])
                        continue
                v = self.newvar()
                self.emit(f"{v} = *({_CTYPES.get(width, 'u64')}*)({t_addr})")
                self._set_reg(rt, sym=v)
                if slot_i is not None:
                    self.slots[slot_i] = (None, v)
            else:
                v, t = self.val(rt)
                if v is not None and width < 8:
                    v &= (1 << (8 * width)) - 1
                    t = f"0x{v:x}"
                self.emit(f"*({_CTYPES.get(width, 'u64')}*)({t_addr}) = {t}")
                if slot_i is not None:
                    self.slots[slot_i] = (v, None if v is not None else t)
        if post is not None and is_sp and (pv := _to_int(post)) is not None:
            self.sp_delta += pv

def _normalize_previews(raw: Any, arg_names: Sequence[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    def render(v: Any) -> str | None:
        if isinstance(v, str):
            return v
        if isinstance(v, Mapping):
            for k in ("hex", "value_hex"):
                if v.get(k):
                    return f"hex:{v[k]}"
            for k in ("text", "preview", "cstring", "str", "ascii"):
                if v.get(k):
                    return str(v[k]) if k == "preview" else f"{k}:{v[k]}"
        return None
    def key_of(k: Any) -> str | None:
        if isinstance(k, int) and 0 <= k < len(arg_names):
            return arg_names[k]
        return (arg_names[int(k)] if (k.isdigit() and int(k) < len(arg_names)) else k.lower()) if isinstance(k, str) else None
    if isinstance(raw, Mapping):
        for k, v in raw.items():
            if (kk := key_of(k)) and (r := render(v)):
                out[kk] = r
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for idx, item in enumerate(raw):
            if isinstance(item, Mapping):
                if (kk := key_of(item.get("arg", item.get("reg", item.get("index", item.get("name", idx)))))) and (r := render(item)):
                    out[kk] = r
            elif (r := render(item)) and idx < len(arg_names):
                out[arg_names[idx]] = r
    return out

def fold_trace_to_pseudocode(trace: Sequence[Mapping[str, Any]], *, hook_events: Sequence[Mapping[str, Any]] | None = None, arch: str = "arm64", max_lines: int = _DEFAULT_MAX_LINES) -> dict[str, Any]:
    if isinstance(max_lines, bool) or not isinstance(max_lines, int):
        max_lines = _DEFAULT_MAX_LINES
    folder = _Folder(arch or "arm64", max(1, min(max_lines, _HARD_MAX_LINES)))
    hooks = [dict(h) for h in (hook_events or []) if isinstance(h, Mapping)]
    parsed: list[tuple[str, list[str], str, int | None]] = []
    for e in trace or []:
        if not isinstance(e, Mapping):
            continue
        mn, ops_s = e.get("mnemonic"), e.get("op_str", e.get("operands", ""))
        if mn is None:
            parts = str(e.get("insn") or e.get("asm") or e.get("text") or "").strip().split(None, 1)
            mn, ops_s = (parts[0] if parts else ""), (parts[1] if len(parts) > 1 else "")
        if mn_s := str(mn).lower():
            op_s = str(ops_s or "")
            parsed.append((mn_s, _split_ops(op_s), op_s, _to_int(e.get("address", e.get("pc", e.get("addr"))))))
    folder.stats["raw_insns"] = len(parsed)
    for i, (mn, ops, op_str, pc) in enumerate(parsed):
        try:
            folder.process(mn, ops, op_str, [(m, o) for m, o, _, _ in parsed[i + 1 : i + 9]], hooks, pc)
        except (IndexError, ValueError, KeyError):
            folder.emit(f"asm({mn} {op_str})")
        if folder.truncated:
            break
    folder.stats["folded_lines"] = len(folder.lines)
    return {"lines": list(folder.lines), "pseudocode": "\n".join(folder.lines), "truncated": folder.truncated, "stats": dict(folder.stats)}
