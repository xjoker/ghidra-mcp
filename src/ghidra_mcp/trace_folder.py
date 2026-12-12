"""Generic dynamic-trace -> straight-line SSA / pseudo-code folder (ARM64 + ARM32/Thumb).

Pure Python, sample-agnostic.  Input is the instruction trace returned by
``emulate(action='trace')`` (entries with ``address`` / ``mnemonic`` / ``op_str``)
plus optional ``hook_events`` from ``native_hooks`` tap/replace.  The folder

* strips control-flow-flattening dispatcher noise (taken branches, flag-only
  compares, dispatcher selects) and callee-saved prologue/epilogue spills,
* folds adrp/adr/movz/movk/movn/mov chains and constant arithmetic,
* tracks stack slots (``[sp, #off]``) and emits SSA-ish ``vN`` assignments,
* inlines matched hook events as ``call 0x...(x0=..., x2=5 /* hex:.. */)``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

_DEFAULT_MAX_LINES = 200
_HARD_MAX_LINES = 500

_COND = {
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
}
_FLAG_ONLY = {"cmp", "cmn", "tst", "teq", "ccmp", "ccmn", "fcmp", "fccmp"}
_SELECTS = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"}
_COMPARE_BRANCH = {"cbz", "cbnz", "tbz", "tbnz"}
_NOP = {"nop", "isb", "dmb", "dsb", "hint", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "yield", "wfi"}
_BIN_OPS = {
    "add": "+", "sub": "-", "orr": "|", "eor": "^", "and": "&", "lsl": "<<", "lsr": ">>",
    "mul": "*", "bic": "&~", "orn": "|~", "eon": "^~", "asr": ">>s", "ror": ">>>", "rsb": "r-",
    "adds": "+", "subs": "-", "ands": "&", "orrs": "|", "eors": "^",
}
_CALLEE_SAVED64 = {f"x{i}" for i in range(19, 31)} | {"fp", "lr"}
_CALLEE_SAVED32 = {"r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "fp", "lr", "sl", "ip"}
_ARG_REGS64 = [f"x{i}" for i in range(8)]
_ARG_REGS32 = [f"r{i}" for i in range(4)]
_ALIAS = {"fp": "x29", "lr": "x30", "ip0": "x16", "ip1": "x17"}


def _to_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        t = v.strip().lstrip("#")
        try:
            return int(t, 0)
        except ValueError:
            return None
    return None


def _split_ops(op_str: str) -> list[str]:
    out: list[str] = []
    depth = 0
    cur = ""
    for ch in op_str:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _hex(v: int) -> str:
    return f"0x{v:x}"


def _reg_info(name: str) -> tuple[str, int] | None:
    """Return (canonical register, bit width) or None if not a GPR."""
    n = name.strip().lower()
    if n in ("sp", "wsp"):
        return "sp", 64 if n == "sp" else 32
    if n in ("xzr", "wzr"):
        return "zr", 64 if n == "xzr" else 32
    n = _ALIAS.get(n, n)
    m = re.fullmatch(r"([xw])(\d{1,2})", n)
    if m:
        return f"x{int(m.group(2))}", 64 if m.group(1) == "x" else 32
    m = re.fullmatch(r"r(\d{1,2})", n)
    if m:
        return f"x{int(m.group(1))}", 32
    if n in ("pc", "sl", "ip"):
        return None
    return None


def _is_callee_saved(name: str, arm32: bool) -> bool:
    n = name.strip().lower()
    if arm32:
        return n in _CALLEE_SAVED32
    n = _ALIAS.get(n, n)
    return n in _CALLEE_SAVED64


def _mem_width(mnem: str, rt: str) -> tuple[int, bool]:
    """(bytes, signed) for a load/store."""
    m = mnem.rstrip("r") if False else mnem
    if m.startswith(("ldrb", "strb", "ldurb", "sturb", "ldrsb", "ldarb", "stlrb", "ldxrb", "stxrb")):
        return 1, "s" in m[3:5]
    if m.startswith(("ldrh", "strh", "ldurh", "sturh", "ldrsh", "ldarh", "stlrh")):
        return 2, "s" in m[3:5]
    if m.startswith(("ldrsw", "ldursw")):
        return 4, True
    r = rt.strip().lower()
    if r[:1] in ("x", "d") or r == "xzr":
        return 8, False
    if r[:1] == "q":
        return 16, False
    return 4, False


def _ctype(width: int) -> str:
    return {1: "u8", 2: "u16", 4: "u32", 8: "u64", 16: "u128"}.get(width, "u64")


class _Folder:
    def __init__(self, arch: str, max_lines: int) -> None:
        self.arm32 = arch.lower() in {"arm32", "arm", "armv7", "thumb", "thumb2", "armeabi-v7a"}
        self.max_lines = max_lines
        self.lines: list[str] = []
        self.truncated = False
        self.known: dict[str, int] = {}
        self.sym: dict[str, str] = {}
        self.slots: dict[int, tuple[int | None, str | None]] = {}
        self.sp_delta = 0
        self.vn = 0
        self.stats = {
            "raw_insns": 0,
            "folded_lines": 0,
            "dispatcher_insns_stripped": 0,
            "constants_folded": 0,
            "calls_inlined": 0,
        }

    # ---- helpers -------------------------------------------------------
    def emit(self, text: str) -> None:
        if len(self.lines) >= self.max_lines:
            self.truncated = True
            return
        self.lines.append(text)

    def newvar(self) -> str:
        self.vn += 1
        return f"v{self.vn}"

    def _mask(self, width: int) -> int:
        return (1 << width) - 1

    def set_const(self, reg: str, width: int, value: int) -> None:
        info = _reg_info(reg)
        if not info or info[0] == "zr":
            return
        self.known[info[0]] = value & self._mask(width)
        self.sym.pop(info[0], None)

    def set_sym(self, reg: str, name: str) -> None:
        info = _reg_info(reg)
        if not info or info[0] == "zr":
            return
        self.known.pop(info[0], None)
        self.sym[info[0]] = name

    def clobber(self, reg: str) -> None:
        info = _reg_info(reg)
        if info and info[0] != "zr":
            self.known.pop(info[0], None)
            self.sym.pop(info[0], None)

    def val(self, op: str) -> tuple[int | None, str]:
        """Resolve operand -> (known const or None, rendered text)."""
        t = op.strip()
        if t.startswith("#") or re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", t):
            v = _to_int(t)
            if v is not None:
                return v, _hex(v) if v >= 0 else f"-{_hex(-v)}"
        info = _reg_info(t)
        if info is None:
            return None, t
        if info[0] == "zr":
            return 0, "0"
        if info[0] == "sp":
            return None, "sp" if self.sp_delta == 0 else f"(sp{self.sp_delta:+#x})".replace("+0x", " + 0x").replace("-0x", " - 0x")
        if info[0] in self.known:
            v = self.known[info[0]] & self._mask(info[1])
            return v, _hex(v)
        if info[0] in self.sym:
            return None, self.sym[info[0]]
        return None, t.lower()

    def _addr(self, mem: str) -> tuple[int | None, int | None, str, bool, bool]:
        """Parse '[base, #off]' -> (const_addr, sp_slot, text, preindex_wb, is_sp)."""
        m = re.fullmatch(r"\[\s*([^,\]]+)\s*(?:,\s*([^\]]+))?\]\s*(!)?", mem.strip())
        if not m:
            return None, None, mem, False, False
        base, off_s, wb = m.group(1).strip(), m.group(2), bool(m.group(3))
        off = 0
        off_txt = ""
        if off_s:
            ov, ot = self.val(off_s.split(",")[0])
            if ov is None:
                off_txt = f" + {ot}"
            else:
                off = ov
        binfo = _reg_info(base)
        if binfo and binfo[0] == "sp":
            slot = self.sp_delta + off
            if wb:
                self.sp_delta += off
                slot = self.sp_delta
            return None, slot, f"sp + {_hex(off)}" if off >= 0 else f"sp - {_hex(-off)}", wb, True
        bv, bt = self.val(base)
        if bv is not None and not off_txt:
            return (bv + off) & ((1 << 64) - 1), None, _hex((bv + off) & ((1 << 64) - 1)), wb, False
        o = f" + {_hex(off)}" if off > 0 else (f" - {_hex(-off)}" if off < 0 else "")
        return None, None, f"{bt}{o}{off_txt}", wb, False

    # ---- main per-insn --------------------------------------------------
    def strip(self) -> None:
        self.stats["dispatcher_insns_stripped"] += 1

    def process(self, mnem: str, ops: list[str], op_str: str, nxt: Sequence[tuple[str, list[str]]], hooks: list[dict[str, Any]], pc: int | None, next_pc: int | None) -> None:
        mn = mnem.lower().strip()
        if mn.endswith((".w", ".n")):
            mn = mn[:-2]
        if mn in _NOP:
            return
        # branches --------------------------------------------------------
        if mn in ("bl", "blr", "blx", "blraa", "blrab"):
            self._call(mn, ops, hooks, pc)
            return
        if mn == "ret" or (mn == "bx" and ops and ops[0].lower() == "lr"):
            self.emit(f"return {self._retval()}")
            return
        if mn in ("pop", "ldm", "ldmia", "ldmfd") and "pc" in op_str.lower():
            self.strip()
            self.emit(f"return {self._retval()}")
            return
        if self._is_branch(mn):
            self.strip()
            return
        if mn in _FLAG_ONLY or mn in ("it", "ite", "itt", "itte", "ittt", "itee", "itet", "itte", "ittee"):
            self.strip()
            return
        if mn in _SELECTS:
            self._select(mn, ops, nxt)
            return
        # prologue/epilogue ----------------------------------------------
        if mn in ("stp", "ldp") and len(ops) >= 3 and self._both_callee_saved(ops[:2]) and "sp" in ops[2].lower():
            self._sp_adjust_pair(mn, ops)
            self.strip()
            if mn == "ldp":
                for r in ops[:2]:
                    self.clobber(r)
            return
        if mn in ("push", "stmdb", "stmfd") or (mn in ("pop", "ldmia", "ldm", "ldmfd")):
            regs = re.findall(r"[a-z]+\d*", op_str.lower().split("{", 1)[-1])
            if all(_is_callee_saved(r, True) for r in regs if r not in ("sp",)):
                self.strip()
                self.sp_delta += (-4 if mn in ("push", "stmdb", "stmfd") else 4) * len(regs)
                if mn.startswith(("pop", "ldm")):
                    for r in regs:
                        self.clobber(r)
                return
        # constants / arithmetic -----------------------------------------
        if mn in ("adrp", "adr") and len(ops) >= 2:
            v = _to_int(ops[1])
            if v is not None:
                self.set_const(ops[0], 64, v)
                self.stats["constants_folded"] += 1
                return
        if mn in ("mov", "movz", "movw", "movn", "mvn", "movk", "movt", "orr", "mov.w") and self._mov_family(mn, ops):
            return
        if mn in _BIN_OPS and len(ops) >= 2:
            self._binop(mn, ops)
            return
        if mn in ("sxtw", "uxtw", "uxtb", "uxth", "sxtb", "sxth", "ubfx", "sbfx", "ubfm", "sbfm", "bfi", "bfxil", "neg", "negs", "mvn", "madd", "msub", "udiv", "sdiv", "umulh", "smulh", "rev", "rbit", "clz"):
            self._opaque_assign(mn, ops)
            return
        if mn.startswith(("ldr", "ldur", "ldar", "ldxr", "ldp", "ldnp")) and not mn.startswith("ldm"):
            self._load(mn, ops)
            return
        if mn.startswith(("str", "stur", "stlr", "stxr", "stp", "stnp")) and not mn.startswith("stm"):
            self._store(mn, ops)
            return
        # generic fallback -------------------------------------------------
        if mn.startswith("b") and mn.rstrip("rx") in ("b",):
            self.strip()
            return
        if ops and _reg_info(ops[0]):
            self._opaque_assign(mn, ops)
        else:
            self.emit(f"asm({mn} {op_str})".strip())

    def _is_branch(self, mn: str) -> bool:
        if mn in ("b", "br", "bx", "braa", "brab", "bxj", "tbb", "tbh") or mn in _COMPARE_BRANCH:
            return True
        if mn.startswith("b."):
            return mn[2:] in _COND
        if mn.startswith("b") and mn[1:] in _COND:
            return True
        return False

    def _both_callee_saved(self, regs: Sequence[str]) -> bool:
        return all(_is_callee_saved(r, self.arm32) for r in regs)

    def _sp_adjust_pair(self, mn: str, ops: list[str]) -> None:
        mem = ops[2]
        if mem.endswith("!"):
            m = re.search(r",\s*#?(-?(?:0x)?[0-9a-fA-F]+)", mem)
            if m:
                v = _to_int(m.group(1))
                if v is not None:
                    self.sp_delta += v
        elif len(ops) >= 4:
            v = _to_int(ops[3])
            if v is not None:
                self.sp_delta += v

    def _retval(self) -> str:
        reg = "r0" if self.arm32 else "x0"
        v, t = self.val(reg)
        return t

    def _arg_regs(self) -> list[str]:
        return _ARG_REGS32 if self.arm32 else _ARG_REGS64

    def _clobber_caller_saved(self) -> None:
        for i in range(0, 4 if self.arm32 else 19):
            self.known.pop(f"x{i}", None)
            self.sym.pop(f"x{i}", None)
        self.known.pop("x12" if self.arm32 else "x30", None)

    def _call(self, mn: str, ops: list[str], hooks: list[dict[str, Any]], pc: int | None) -> None:
        target: int | None = None
        ttxt = ""
        if ops:
            tv, tt = self.val(ops[0])
            if tv is not None:
                target, ttxt = tv, _hex(tv)
            else:
                ttxt = tt
        hook = None
        for h in hooks:
            if h.get("_used"):
                continue
            addrs = [_to_int(h.get(k)) for k in ("address", "target", "pc", "site", "call_site", "callee")]
            if (target is not None and target in addrs) or (pc is not None and pc in addrs):
                hook = h
                break
        arg_names = self._arg_regs()
        parts: list[str] = []
        previews: Mapping[str, str] = {}
        if hook is not None:
            hook["_used"] = True
            self.stats["calls_inlined"] += 1
            previews = _normalize_previews(hook.get("ptr_previews"), arg_names)
            hargs = hook.get("args")
            if isinstance(hargs, Mapping):
                parts = [f"{k}={_fmt(v)}" for k, v in hargs.items()]
            elif isinstance(hargs, Sequence) and not isinstance(hargs, (str, bytes)):
                parts = [f"{arg_names[i] if i < len(arg_names) else f'a{i}'}={_fmt(v)}" for i, v in enumerate(hargs)]
        if not parts:
            for r in arg_names:
                v, t = self.val(r)
                if v is not None or _reg_info(r) and _reg_info(r)[0] in self.sym:
                    parts.append(f"{r}={t}")
        parts = [f"{p} /* {previews[p.split('=')[0]]} */" if p.split("=")[0] in previews else p for p in parts]
        dst = self.newvar()
        label = ttxt or "?"
        self.emit(f"{dst} = call {label}({', '.join(parts)})")
        if hook is not None:
            note = hook.get("kind") or hook.get("action")
            ret = hook.get("ret", hook.get("retval", hook.get("return")))
            if ret is not None and self.lines and not self.truncated:
                self.lines[-1] += f"  // {note or 'hook'} -> {_fmt(ret)}"
        self._clobber_caller_saved()
        self.set_sym("r0" if self.arm32 else "x0", dst)

    def _select(self, mn: str, ops: list[str], nxt: Sequence[tuple[str, list[str]]]) -> None:
        dst = ops[0] if ops else ""
        dinfo = _reg_info(dst)
        dispatcher = False
        if dinfo:
            for nm, nops in nxt[:8]:
                nm = nm.lower()
                uses = any((_reg_info(o) or ("",))[0] == dinfo[0] for o in nops)
                if uses and (nm in _FLAG_ONLY or nm in ("br", "bx") or nm in _COMPARE_BRANCH):
                    dispatcher = True
                    break
                if nm.startswith(("ldr", "str")) and uses:
                    break
        if dispatcher:
            self.strip()
            self.clobber(dst)
            return
        v = self.newvar()
        self.emit(f"{v} = {mn}({', '.join(self.val(o)[1] for o in ops[1:])})")
        self.set_sym(dst, v)

    def _mov_family(self, mn: str, ops: list[str]) -> bool:
        if mn == "orr" and not (len(ops) >= 3 and _reg_info(ops[1]) and _reg_info(ops[1])[0] == "zr"):
            return False
        if len(ops) < 2:
            return False
        dinfo = _reg_info(ops[0])
        if not dinfo:
            return False
        width = dinfo[1]
        src_ops = ops[1:]
        shift = 0
        if len(src_ops) >= 2 and src_ops[1].lower().startswith("lsl"):
            shift = _to_int(src_ops[1].split()[-1]) or 0
            src_ops = src_ops[:1]
        if mn == "orr":
            src_ops = ops[2:3]
        sv, st = self.val(src_ops[0])
        if mn in ("movk", "movt"):
            cur = self.known.get(dinfo[0])
            if sv is None:
                self._opaque_assign(mn, ops)
                return True
            if mn == "movt":
                shift = 16
            if cur is None:
                v = self.newvar()
                self.emit(f"{v} = {self.val(ops[0])[1]} | ({_hex(sv)} << {shift})")
                self.set_sym(ops[0], v)
                return True
            mask = 0xFFFF << shift
            self.set_const(ops[0], width, (cur & ~mask) | ((sv & 0xFFFF) << shift))
            self.stats["constants_folded"] += 1
            return True
        if sv is not None:
            sv = (sv << shift)
            if mn in ("movn", "mvn"):
                sv = ~sv
            self.set_const(ops[0], width, sv)
            self.stats["constants_folded"] += 1
            return True
        if mn in ("movn", "mvn"):
            self._opaque_assign(mn, ops)
            return True
        # reg-to-reg copy of unknown value: alias by name
        self.set_sym(ops[0], st)
        if _reg_info(src_ops[0]) and _reg_info(src_ops[0])[0] == "sp":
            self.emit(f"{ops[0].lower()} = {st}")
            self.set_sym(ops[0], ops[0].lower())
        return True

    def _binop(self, mn: str, ops: list[str]) -> None:
        sym = _BIN_OPS[mn]
        if mn in ("lsl", "lsr", "asr", "ror") or len(ops) == 2:
            operands = ops if len(ops) >= 3 else [ops[0], ops[0], ops[1]]
        else:
            operands = ops
        dst = operands[0]
        dinfo = _reg_info(dst)
        if not dinfo:
            self.emit(f"asm({mn} {', '.join(ops)})")
            return
        a_v, a_t = self.val(operands[1])
        rest = operands[2:]
        shift = None
        if len(rest) >= 2 and re.match(r"(lsl|lsr|asr|ror)\b", rest[1].lower()):
            shift = (rest[1].split()[0].lower(), _to_int(rest[1].split()[-1]))
            rest = rest[:1]
        b_v, b_t = self.val(rest[0]) if rest else (0, "0")
        if shift and shift[1] is not None and b_v is not None:
            b_v = (b_v << shift[1]) if shift[0] == "lsl" else (b_v >> shift[1])
            b_t = _hex(b_v)
        elif shift:
            b_t = f"({b_t} {shift[0]} {shift[1]})"
            b_v = None
        # sp arithmetic
        ainfo = _reg_info(operands[1])
        if dinfo[0] == "sp" and ainfo and ainfo[0] == "sp" and b_v is not None and mn.startswith(("add", "sub")):
            self.sp_delta += b_v if mn.startswith("add") else -b_v
            if dinfo[0] == "sp":
                self.strip() if False else None
            return
        width = dinfo[1]
        if a_v is not None and b_v is not None and sym not in ("&~", "|~", "^~", ">>s", ">>>", "r-"):
            m = self._mask(width)
            r = {
                "+": a_v + b_v, "-": a_v - b_v, "|": a_v | b_v, "^": a_v ^ b_v, "&": a_v & b_v,
                "<<": a_v << (b_v % width), ">>": (a_v & m) >> (b_v % width), "*": a_v * b_v,
            }[sym]
            self.set_const(dst, width, r)
            self.stats["constants_folded"] += 1
            return
        if sym == "r-" and a_v is not None and b_v is not None:
            self.set_const(dst, width, b_v - a_v)
            self.stats["constants_folded"] += 1
            return
        v = self.newvar()
        self.emit(f"{v} = {a_t} {sym} {b_t}")
        self.set_sym(dst, v)

    def _opaque_assign(self, mn: str, ops: list[str]) -> None:
        dst = ops[0]
        if not _reg_info(dst):
            return
        v = self.newvar()
        self.emit(f"{v} = {mn}({', '.join(self.val(o)[1] for o in ops[1:])})")
        self.set_sym(dst, v)

    def _load(self, mn: str, ops: list[str]) -> None:
        is_pair = mn.startswith(("ldp", "ldnp"))
        n_regs = 2 if is_pair else 1
        mem_idx = next((i for i, o in enumerate(ops) if o.startswith("[")), None)
        if mem_idx is None or mem_idx < n_regs:
            if len(ops) >= 2 and not ops[1].startswith("["):  # ldr r0, =label / literal
                v = self.newvar()
                self.emit(f"{v} = *({_ctype(4 if self.arm32 else 8)}*)({self.val(ops[1])[1]})")
                self.set_sym(ops[0], v)
            return
        addr_const, slot, text, wb, is_sp = self._addr(ops[mem_idx])
        post = ops[mem_idx + 1] if mem_idx + 1 < len(ops) else None
        for i, rt in enumerate(ops[:n_regs]):
            width, _signed = _mem_width(mn, rt)
            ctype = _ctype(width)
            slot_i = None if slot is None else slot + i * width
            hit = self.slots.get(slot_i) if slot_i is not None else None
            if hit is not None and hit[0] is not None:
                self.set_const(rt, 8 * width if width <= 8 else 64, hit[0])
                self.stats["constants_folded"] += 1
                continue
            if hit is not None and hit[1] is not None:
                self.set_sym(rt, hit[1])
                continue
            v = self.newvar()
            t = text if i == 0 else f"{text} + {_hex(i * width)}"
            if addr_const is not None and i:
                t = _hex(addr_const + i * width)
            self.emit(f"{v} = *({ctype}*)({t})")
            self.set_sym(rt, v)
            if slot_i is not None:
                self.slots[slot_i] = (None, v)
        self._post_index(ops, mem_idx, post, is_sp)

    def _post_index(self, ops: list[str], mem_idx: int, post: str | None, is_sp: bool) -> None:
        if post is None:
            return
        pv = _to_int(post)
        if pv is not None and is_sp:
            self.sp_delta += pv

    def _store(self, mn: str, ops: list[str]) -> None:
        is_pair = mn.startswith(("stp", "stnp"))
        n_regs = 2 if is_pair else 1
        mem_idx = next((i for i, o in enumerate(ops) if o.startswith("[")), None)
        if mem_idx is None:
            self.emit(f"asm({mn} {', '.join(ops)})")
            return
        first = 1 if mn.startswith(("stxr", "stlxr")) else 0
        regs = ops[first:first + n_regs]
        addr_const, slot, text, wb, is_sp = self._addr(ops[mem_idx])
        post = ops[mem_idx + 1] if mem_idx + 1 < len(ops) else None
        for i, rt in enumerate(regs):
            width, _ = _mem_width(mn, rt)
            v, t = self.val(rt)
            if v is not None and width < 8:
                v &= (1 << (8 * width)) - 1
                t = _hex(v)
            tt = text if i == 0 else f"{text} + {_hex(i * width)}"
            if addr_const is not None and i:
                tt = _hex(addr_const + i * width)
            self.emit(f"*({_ctype(width)}*)({tt}) = {t}")
            if slot is not None:
                self.slots[slot + i * width] = (v, None if v is not None else t)
        self._post_index(ops, mem_idx, post, is_sp)


def _fmt(v: Any) -> str:
    if isinstance(v, int) and not isinstance(v, bool):
        return _hex(v) if v > 9 else str(v)
    return str(v)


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
                    return f"{k}:{v[k]}" if k != "preview" else str(v[k])
        return None

    def key_of(k: Any) -> str | None:
        if isinstance(k, int) and 0 <= k < len(arg_names):
            return arg_names[k]
        if isinstance(k, str):
            if k.isdigit() and int(k) < len(arg_names):
                return arg_names[int(k)]
            return k.lower()
        return None

    if isinstance(raw, Mapping):
        for k, v in raw.items():
            kk, r = key_of(k), render(v)
            if kk and r:
                out[kk] = r
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for idx, item in enumerate(raw):
            if isinstance(item, Mapping):
                kk = key_of(item.get("arg", item.get("reg", item.get("index", item.get("name", idx)))))
                r = render(item)
                if kk and r:
                    out[kk] = r
            else:
                r = render(item)
                if r and idx < len(arg_names):
                    out[arg_names[idx]] = r
    return out


def _entry_fields(e: Mapping[str, Any]) -> tuple[str, str, int | None]:
    mn = e.get("mnemonic")
    ops = e.get("op_str", e.get("operands", ""))
    if mn is None:
        text = str(e.get("insn") or e.get("asm") or e.get("text") or "").strip()
        parts = text.split(None, 1)
        mn = parts[0] if parts else ""
        ops = parts[1] if len(parts) > 1 else ""
    pc = _to_int(e.get("address", e.get("pc", e.get("addr"))))
    return str(mn).lower(), str(ops or ""), pc


def fold_trace_to_pseudocode(
    trace: Sequence[Mapping[str, Any]],
    *,
    hook_events: Sequence[Mapping[str, Any]] | None = None,
    arch: str = "arm64",
    max_lines: int = _DEFAULT_MAX_LINES,
) -> dict[str, Any]:
    """Fold an instruction trace into straight-line pseudo-code (see module docstring)."""

    if isinstance(max_lines, bool) or not isinstance(max_lines, int):
        max_lines = _DEFAULT_MAX_LINES
    max_lines = max(1, min(max_lines, _HARD_MAX_LINES))
    folder = _Folder(arch or "arm64", max_lines)
    hooks = [dict(h) for h in (hook_events or []) if isinstance(h, Mapping)]
    parsed: list[tuple[str, list[str], str, int | None]] = []
    for e in trace or []:
        if not isinstance(e, Mapping):
            continue
        mn, op_str, pc = _entry_fields(e)
        if not mn:
            continue
        parsed.append((mn, _split_ops(op_str), op_str, pc))
    folder.stats["raw_insns"] = len(parsed)
    for i, (mn, ops, op_str, pc) in enumerate(parsed):
        nxt = [(m, o) for m, o, _s, _p in parsed[i + 1:i + 9]]
        next_pc = parsed[i + 1][3] if i + 1 < len(parsed) else None
        try:
            folder.process(mn, ops, op_str, nxt, hooks, pc, next_pc)
        except (IndexError, ValueError, KeyError):
            folder.emit(f"asm({mn} {op_str})")
        if folder.truncated:
            break
    folder.stats["folded_lines"] = len(folder.lines)
    return {
        "lines": list(folder.lines),
        "pseudocode": "\n".join(folder.lines),
        "truncated": folder.truncated,
        "stats": dict(folder.stats),
    }
