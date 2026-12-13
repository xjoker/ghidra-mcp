"""Cross-architecture Linux 6.x syscall tables and static resolution (x86_64, x86, aarch64, arm)."""

from __future__ import annotations

import base64
import json
import re
import sys
from typing import Any
import zlib

_MAX_BACKWARD_STEPS = 16
_SYSCALL_WRAPPER_NAMES = frozenset({"syscall", "__syscall", "_syscall"})

_SYSCALL_TABLES_ZLIB_B64 = (
    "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"
)

_LOADED_TABLES: dict[str, dict[int, dict[str, Any]]] = {
    k: {n: {"number": n, "name": name, "category": cat} for n, name, cat in rows}
    for k, rows in json.loads(zlib.decompress(base64.b64decode(_SYSCALL_TABLES_ZLIB_B64))).items()
}
X86_64_SYSCALLS, X86_SYSCALLS = _LOADED_TABLES["X86_64_SYSCALLS"], _LOADED_TABLES["X86_SYSCALLS"]
AARCH64_SYSCALLS, ARM_SYSCALLS = _LOADED_TABLES["AARCH64_SYSCALLS"], _LOADED_TABLES["ARM_SYSCALLS"]
SYSCALL_TABLES = {"x86_64": X86_64_SYSCALLS, "x86": X86_SYSCALLS, "aarch64": AARCH64_SYSCALLS, "arm": ARM_SYSCALLS}

_ARCH_SPECS: dict[str, dict[str, Any]] = {
    "x86_64": {"direct_regs": ("RAX", "EAX"), "direct_aliases": frozenset({"rax", "eax", "ax", "al"}), "wrapper_regs": ("RDI", "EDI"), "wrapper_aliases": frozenset({"rdi", "edi", "di", "dil"}), "call_mnemonics": frozenset({"call"})},
    "x86": {"direct_regs": ("EAX",), "direct_aliases": frozenset({"eax", "ax", "al"}), "wrapper_regs": (), "wrapper_aliases": frozenset(), "call_mnemonics": frozenset({"call"})},
    "aarch64": {"direct_regs": ("x8", "w8"), "direct_aliases": frozenset({"x8", "w8"}), "wrapper_regs": ("x0", "w0"), "wrapper_aliases": frozenset({"x0", "w0"}), "call_mnemonics": frozenset({"bl", "blr"})},
    "arm": {"direct_regs": ("r7",), "direct_aliases": frozenset({"r7"}), "wrapper_regs": ("r0",), "wrapper_aliases": frozenset({"r0"}), "call_mnemonics": frozenset({"bl", "blx"})},
}
_ZERO_REGISTERS = frozenset({"xzr", "wzr"})
_BARRIER_MNEMONICS = frozenset("call ret retn jmp jo jno jb jnae jc jnb jae jnc jz je jnz jne jbe jna jnbe ja js jns jp jpe jnp jpo jl jnge jnl jge jle jng jnle jg bl blr blx br bx b cbz cbnz tbz tbnz syscall svc int".split())
_REG_GROUPS = tuple(frozenset(g.split()) for g in ("rax eax ax al", "rbx ebx bx bl", "rcx ecx cx cl", "rdx edx dx dl", "rsi esi si sil", "rdi edi di dil", "r8 r8d r8w r8b", "r9 r9d r9w r9b", "r10 r10d r10w r10b", "r11 r11d r11w r11b"))
_IMM_RE, _REG_TOKEN_RE = re.compile(r"^#?(0x[0-9a-fA-F]+|-?\d+)$"), re.compile(r"^[a-zA-Z][a-zA-Z0-9]{0,5}$")


def detect_arch(program: Any) -> str:
    if not callable(lang_fn := getattr(program, "getLanguageID", None)):
        return "unknown"
    raw = str(lang_fn()).lower()
    if "aarch64" in raw or "arm64" in raw:
        return "aarch64"
    if raw == "arm" or "arm:" in raw:
        return "arm"
    if any(t in raw for t in ("x86", "amd64", "i386")):
        return "x86_64" if any(t in raw for t in (":64", "x86_64", "x86-64", "amd64")) else "x86"
    return "unknown"


def lookup_syscall(arch: str, number: int) -> dict[str, Any] | None:
    entry = SYSCALL_TABLES.get(arch, {}).get(number)
    return dict(entry) if entry is not None else None


def _parse_immediate(token: str) -> int | None:
    if not (m := _IMM_RE.match(token.strip())):
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _get_mnemonic(instr: Any) -> str:
    if callable(fn := getattr(instr, "getMnemonicString", None)):
        return str(fn()).strip().lower()
    return (text.split(None, 1)[0].lower() if (text := str(instr).strip()) else "")


def _get_operands(instr: Any) -> list[str]:
    num_fn, rep_fn = getattr(instr, "getNumOperands", None), getattr(instr, "getDefaultOperandRepresentation", None)
    if callable(num_fn) and callable(rep_fn):
        try:
            return [str(rep_fn(i)).strip() for i in range(int(num_fn()))]
        except Exception:  # noqa: BLE001
            pass
    parts = str(instr).strip().split(None, 1)
    return [p.strip() for p in parts[1].split(",") if p.strip()] if len(parts) >= 2 else []


def _is_direct_syscall_instruction(arch: str, instr: Any) -> bool:
    mnem = _get_mnemonic(instr)
    if arch == "x86_64":
        return mnem == "syscall"
    if arch == "x86":
        return mnem == "int" and bool(ops := _get_operands(instr)) and _parse_immediate(ops[0]) == 0x80
    return arch in ("aarch64", "arm") and mnem == "svc" and bool(ops := _get_operands(instr)) and _parse_immediate(ops[0]) == 0


def _norm_sym(name: str) -> str:
    return name.strip().rsplit("::", 1)[-1].split("@", 1)[0].lower()


def _is_wrapper_call_instruction(program: Any, arch: str, instr: Any) -> bool:
    if (spec := _ARCH_SPECS.get(arch)) is None or _get_mnemonic(instr) not in spec["call_mnemonics"]:
        return False
    fm = program.getFunctionManager() if callable(getattr(program, "getFunctionManager", None)) else None
    st = program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    if callable(flows_fn := getattr(instr, "getFlows", None)):
        try:
            for target in flows_fn() or ():
                for obj in (fm.getFunctionAt(target) if fm else None, st.getPrimarySymbol(target) if st else None):
                    if obj is not None and _norm_sym(str(obj.getName())) in _SYSCALL_WRAPPER_NAMES:
                        return True
        except Exception:  # noqa: BLE001
            pass
    return any(_norm_sym(op) in _SYSCALL_WRAPPER_NAMES for op in _get_operands(instr))


def _function_at_instruction(program: Any, instr: Any) -> Any | None:
    fm = fm_fn() if callable(fm_fn := getattr(program, "getFunctionManager", None)) else None
    if fm is None:
        return None
    addr = instr.getAddress()
    for method in ("getFunctionContaining", "getFunctionAt"):
        if callable(fn_getter := getattr(fm, method, None)):
            try:
                if (fn := fn_getter(addr)) is not None:
                    return fn
            except Exception:  # noqa: BLE001
                pass
    return None


def _is_jvm_active() -> bool:
    jpype = sys.modules.get("jpype")
    if jpype is None:
        try:
            import jpype as _jpype  # type: ignore[import-not-found]
            jpype = _jpype
        except Exception:  # noqa: BLE001
            return False
    try:
        return bool(jpype.isJVMStarted())
    except Exception:  # noqa: BLE001
        return False


def _resolve_via_symbolic_propagator(program: Any, func: Any, instr: Any, reg_names: tuple[str, ...], cache: dict[str, Any]) -> int | None:
    if not reg_names or func is None or not _is_jvm_active():
        return None
    try:
        from ghidra.program.util import ContextEvaluatorAdapter, SymbolicPropogator  # type: ignore[import-not-found]
        from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

        entry = func.getEntryPoint()
        if (sym_eval := cache.get(str(entry))) is None:
            sym_eval = SymbolicPropogator(program)
            sym_eval.flowConstants(entry, func.getBody(), ContextEvaluatorAdapter(), True, TaskMonitor.DUMMY)
            cache[str(entry)] = sym_eval
        addr = instr.getAddress()
        for reg_name in reg_names:
            reg = program.getRegister(reg_name)
            if reg is not None and (val := sym_eval.getRegisterValue(addr, reg)) is not None and not val.isRegisterRelativeValue():
                return int(val.getValue())
    except Exception:  # noqa: BLE001
        return None
    return None


def _is_control_flow_barrier(instr: Any) -> bool:
    if callable(flow_fn := getattr(instr, "getFlowType", None)):
        try:
            if (flow := flow_fn()) is not None and any(callable(p := getattr(flow, n, None)) and p() for n in ("isCall", "isJump", "isTerminal", "isConditional")):
                return True
        except Exception:  # noqa: BLE001
            pass
    mnem = _get_mnemonic(instr)
    return mnem in _BARRIER_MNEMONICS or mnem.startswith("b.")


def _same_function(program: Any, func: Any | None, instr: Any) -> bool:
    if func is None or (other := _function_at_instruction(program, instr)) is None:
        return True
    try:
        return str(other.getEntryPoint()) == str(func.getEntryPoint())
    except Exception:  # noqa: BLE001
        return str(other.getName()) == str(func.getName())


def _reg_aliases_for_token(token: str) -> frozenset[str]:
    low = token.strip().lower()
    for grp in _REG_GROUPS:
        if low in grp:
            return grp
    return frozenset({f"x{low[1:]}", f"w{low[1:]}"}) if len(low) >= 2 and low[0] in ("x", "w") and low[1:].isdigit() else frozenset({low})


def _resolve_via_backward_scan(program: Any, func: Any | None, instr: Any, arch: str, target_aliases: frozenset[str], via_wrapper: bool) -> int | None:
    if not callable(getattr(instr, "getPrevious", None)):
        return None
    if arch == "x86" and via_wrapper:
        curr = instr.getPrevious()
        for _ in range(_MAX_BACKWARD_STEPS):
            if curr is None or not _same_function(program, func, curr) or _is_control_flow_barrier(curr):
                return None
            mnem, ops = _get_mnemonic(curr), _get_operands(curr)
            if mnem == "push" and len(ops) == 1:
                if (imm := _parse_immediate(ops[0])) is not None:
                    return imm
                if not _REG_TOKEN_RE.match(ops[0]):
                    return None
                target_aliases, instr = _reg_aliases_for_token(ops[0]), curr
                break
            curr = curr.getPrevious()
        else:
            return None
    if not target_aliases:
        return None
    watched, curr = set(target_aliases), instr.getPrevious()
    for _ in range(_MAX_BACKWARD_STEPS):
        if curr is None or not _same_function(program, func, curr) or _is_control_flow_barrier(curr):
            return None
        mnem, ops = _get_mnemonic(curr), _get_operands(curr)
        if ops and (dst := ops[0].strip().lower()) in watched:
            if mnem in ("xor", "sub", "eor"):
                return 0 if (len(ops) == 2 and ops[1].strip().lower() == dst) or (len(ops) == 3 and ops[1].strip().lower() == ops[2].strip().lower()) else None
            if mnem in ("mov", "movz", "movw", "movs") and len(ops) >= 2:
                src = ops[1].strip()
                if (imm := _parse_immediate(src)) is not None:
                    return imm
                if (src_low := src.lower()) in _ZERO_REGISTERS:
                    return 0
                if not _REG_TOKEN_RE.match(src_low):
                    return None
                watched, curr = set(_reg_aliases_for_token(src_low)), curr.getPrevious()
                continue
            return _parse_immediate(ops[2]) if mnem == "add" and len(ops) == 3 and ops[1].strip().lower() in _ZERO_REGISTERS else None
        curr = curr.getPrevious()
    return None


def resolve_syscalls(program: Any, *, contains: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, object]:
    """Scan decoded instructions for Linux syscalls and resolve syscall numbers."""
    arch = detect_arch(program)
    if (spec := _ARCH_SPECS.get(arch)) is None:
        return {"arch": arch, "total": 0, "offset": offset, "next_offset": None, "items": []}
    sym_cache, matched = {}, []
    needle = contains.strip().lower() if isinstance(contains, str) and contains.strip() else None
    for instr in program.getListing().getInstructions(True):
        is_direct = _is_direct_syscall_instruction(arch, instr)
        is_wrapper = False if is_direct else _is_wrapper_call_instruction(program, arch, instr)
        if not is_direct and not is_wrapper:
            continue
        func = _function_at_instruction(program, instr)
        reg_names, aliases = spec["wrapper_regs" if is_wrapper else "direct_regs"], spec["wrapper_aliases" if is_wrapper else "direct_aliases"]
        number = _resolve_via_symbolic_propagator(program, func, instr, reg_names, sym_cache)
        if number is None:
            number = _resolve_via_backward_scan(program, func, instr, arch, aliases, via_wrapper=is_wrapper)
        meta = lookup_syscall(arch, number) if number is not None else None
        item: dict[str, Any] = {
            "address": str(instr.getAddress()), "function": str(func.getName()) if func is not None else None,
            "instruction": str(instr), "via_wrapper": is_wrapper, "number": number,
            "name": meta["name"] if meta else None, "category": meta["category"] if meta else None,
            "confidence": "exact" if number is not None else "unresolved",
        }
        if needle is None or any(item.get(k) is not None and needle in str(item[k]).lower() for k in ("name", "category", "function", "instruction", "address", "number")):
            matched.append(item)
    total, page = len(matched), matched[offset : offset + limit]
    return {"arch": arch, "total": total, "offset": offset, "next_offset": offset + len(page) if offset + len(page) < total else None, "items": page}
