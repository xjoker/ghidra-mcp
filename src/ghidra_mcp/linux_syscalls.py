"""Cross-architecture Linux 6.x syscall tables and static resolution.

Supports x86_64, x86 (32-bit), aarch64, and arm (32-bit EABI).
Inspects only decoded instructions from Ghidra's Listing (never raw memory bytes)
to avoid data-section false positives, using Ghidra's SymbolicPropogator when
the JVM is active with a bounded backward in-block scan fallback.
"""

from __future__ import annotations

import re
import sys
from typing import Any

# Maximum number of instructions to scan backward in the pure-Python fallback.
_MAX_BACKWARD_STEPS = 16

# Wrapper symbol names recognized as libc syscall() entry points.
_SYSCALL_WRAPPER_NAMES = frozenset({"syscall", "__syscall", "_syscall"})


def _build_table(entries: list[tuple[int, str, str]]) -> dict[int, dict[str, Any]]:
    return {
        num: {"number": num, "name": name, "category": category}
        for num, name, category in entries
    }


# ---------------------------------------------------------------------------
# Curated Linux 6.x syscall tables (0..462)
# ---------------------------------------------------------------------------

_SYSCALL_TABLES_ZLIB_B64 = (
    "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"
)


def _load_tables() -> dict[str, dict[int, dict[str, Any]]]:
    import base64
    import json
    import zlib

    raw = json.loads(zlib.decompress(base64.b64decode(_SYSCALL_TABLES_ZLIB_B64)))
    return {k: _build_table([(n, name, cat) for n, name, cat in rows]) for k, rows in raw.items()}


_LOADED_TABLES = _load_tables()
X86_64_SYSCALLS: dict[int, dict[str, Any]] = _LOADED_TABLES["X86_64_SYSCALLS"]
X86_SYSCALLS: dict[int, dict[str, Any]] = _LOADED_TABLES["X86_SYSCALLS"]
AARCH64_SYSCALLS: dict[int, dict[str, Any]] = _LOADED_TABLES["AARCH64_SYSCALLS"]
ARM_SYSCALLS: dict[int, dict[str, Any]] = _LOADED_TABLES["ARM_SYSCALLS"]


SYSCALL_TABLES: dict[str, dict[int, dict[str, Any]]] = {
    "x86_64": X86_64_SYSCALLS,
    "x86": X86_SYSCALLS,
    "aarch64": AARCH64_SYSCALLS,
    "arm": ARM_SYSCALLS,
}

# Architecture specifications: primary registers for SymbolicPropogator and aliases for scan.
_ARCH_SPECS: dict[str, dict[str, Any]] = {
    "x86_64": {
        "direct_regs": ("RAX", "EAX"),
        "direct_aliases": frozenset({"rax", "eax", "ax", "al"}),
        "wrapper_regs": ("RDI", "EDI"),
        "wrapper_aliases": frozenset({"rdi", "edi", "di", "dil"}),
        "call_mnemonics": frozenset({"call"}),
    },
    "x86": {
        "direct_regs": ("EAX",),
        "direct_aliases": frozenset({"eax", "ax", "al"}),
        "wrapper_regs": (),
        "wrapper_aliases": frozenset(),
        "call_mnemonics": frozenset({"call"}),
    },
    "aarch64": {
        "direct_regs": ("x8", "w8"),
        "direct_aliases": frozenset({"x8", "w8"}),
        "wrapper_regs": ("x0", "w0"),
        "wrapper_aliases": frozenset({"x0", "w0"}),
        "call_mnemonics": frozenset({"bl", "blr"}),
    },
    "arm": {
        "direct_regs": ("r7",),
        "direct_aliases": frozenset({"r7"}),
        "wrapper_regs": ("r0",),
        "wrapper_aliases": frozenset({"r0"}),
        "call_mnemonics": frozenset({"bl", "blx"}),
    },
}

_ZERO_REGISTERS = frozenset({"xzr", "wzr"})

# Control-flow mnemonics that terminate the backward in-block scan.
_BARRIER_MNEMONICS = frozenset(
    {
        "call",
        "ret",
        "retn",
        "jmp",
        "jo",
        "jno",
        "jb",
        "jnae",
        "jc",
        "jnb",
        "jae",
        "jnc",
        "jz",
        "je",
        "jnz",
        "jne",
        "jbe",
        "jna",
        "jnbe",
        "ja",
        "js",
        "jns",
        "jp",
        "jpe",
        "jnp",
        "jpo",
        "jl",
        "jnge",
        "jnl",
        "jge",
        "jle",
        "jng",
        "jnle",
        "jg",
        "bl",
        "blr",
        "blx",
        "br",
        "bx",
        "b",
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
        "syscall",
        "svc",
        "int",
    }
)

_IMM_RE = re.compile(r"^#?(0x[0-9a-fA-F]+|-?\d+)$")
_REG_TOKEN_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9]{0,5}$")


def detect_arch(program: Any) -> str:
    """Detect Linux syscall architecture from Ghidra's program.getLanguageID()."""
    lang_fn = getattr(program, "getLanguageID", None)
    if not callable(lang_fn):
        return "unknown"
    raw = str(lang_fn()).lower()
    if "aarch64" in raw or "arm64" in raw:
        return "aarch64"
    if raw.startswith("arm:") or raw == "arm" or "arm:" in raw:
        return "arm"
    if "x86" in raw or "amd64" in raw or "i386" in raw:
        if ":64" in raw or "x86_64" in raw or "x86-64" in raw or "amd64" in raw:
            return "x86_64"
        if ":32" in raw or "i386" in raw or "x86" in raw:
            return "x86"
    return "unknown"


def lookup_syscall(arch: str, number: int) -> dict[str, Any] | None:
    """Look up syscall metadata `{number, name, category}` for `(arch, number)`."""
    table = SYSCALL_TABLES.get(arch)
    if table is None:
        return None
    entry = table.get(number)
    return dict(entry) if entry is not None else None


def _parse_immediate(token: str) -> int | None:
    text = token.strip()
    match = _IMM_RE.match(text)
    if not match:
        return None
    raw = match.group(1)
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
    except ValueError:
        return None


def _get_mnemonic(instr: Any) -> str:
    fn = getattr(instr, "getMnemonicString", None)
    if callable(fn):
        return str(fn()).strip().lower()
    text = str(instr).strip()
    return text.split(None, 1)[0].lower() if text else ""


def _get_operands(instr: Any) -> list[str]:
    num_fn = getattr(instr, "getNumOperands", None)
    rep_fn = getattr(instr, "getDefaultOperandRepresentation", None)
    if callable(num_fn) and callable(rep_fn):
        try:
            count = int(num_fn())
            return [str(rep_fn(i)).strip() for i in range(count)]
        except Exception:  # noqa: BLE001
            pass
    text = str(instr).strip()
    parts = text.split(None, 1)
    if len(parts) < 2:
        return []
    return [part.strip() for part in parts[1].split(",") if part.strip()]


def _is_direct_syscall_instruction(arch: str, instr: Any) -> bool:
    mnemonic = _get_mnemonic(instr)
    if arch == "x86_64":
        return mnemonic == "syscall"
    if arch == "x86":
        if mnemonic != "int":
            return False
        ops = _get_operands(instr)
        if not ops:
            return False
        imm = _parse_immediate(ops[0])
        return imm == 0x80
    if arch in ("aarch64", "arm"):
        if mnemonic != "svc":
            return False
        ops = _get_operands(instr)
        if not ops:
            return False
        imm = _parse_immediate(ops[0])
        return imm == 0
    return False


def _normalize_symbol_name(name: str) -> str:
    cleaned = name.strip()
    if "::" in cleaned:
        cleaned = cleaned.rsplit("::", 1)[-1]
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0]
    return cleaned.lower()


def _is_wrapper_call_instruction(program: Any, arch: str, instr: Any) -> bool:
    spec = _ARCH_SPECS.get(arch)
    if spec is None:
        return False
    mnemonic = _get_mnemonic(instr)
    if mnemonic not in spec["call_mnemonics"]:
        return False

    fm_fn = getattr(program, "getFunctionManager", None)
    fm = fm_fn() if callable(fm_fn) else None
    st_fn = getattr(program, "getSymbolTable", None)
    st = st_fn() if callable(st_fn) else None

    flows_fn = getattr(instr, "getFlows", None)
    if callable(flows_fn):
        try:
            flows = flows_fn() or ()
            for target in flows:
                if fm is not None:
                    fn = fm.getFunctionAt(target)
                    if fn is not None and _normalize_symbol_name(str(fn.getName())) in _SYSCALL_WRAPPER_NAMES:
                        return True
                if st is not None:
                    sym = st.getPrimarySymbol(target)
                    if sym is not None and _normalize_symbol_name(str(sym.getName())) in _SYSCALL_WRAPPER_NAMES:
                        return True
        except Exception:  # noqa: BLE001
            pass

    # Fallback: check operand text directly (handles external/mock call representations).
    for op in _get_operands(instr):
        if _normalize_symbol_name(op) in _SYSCALL_WRAPPER_NAMES:
            return True
    return False


def _function_at_instruction(program: Any, instr: Any) -> Any | None:
    fm_fn = getattr(program, "getFunctionManager", None)
    if not callable(fm_fn):
        return None
    fm = fm_fn()
    if fm is None:
        return None
    addr = instr.getAddress()
    containing = getattr(fm, "getFunctionContaining", None)
    if callable(containing):
        try:
            fn = containing(addr)
            if fn is not None:
                return fn
        except Exception:  # noqa: BLE001
            pass
    at_fn = getattr(fm, "getFunctionAt", None)
    if callable(at_fn):
        try:
            return at_fn(addr)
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


def _resolve_via_symbolic_propagator(
    program: Any,
    func: Any,
    instr: Any,
    reg_names: tuple[str, ...],
    cache: dict[str, Any],
) -> int | None:
    """Resolve syscall register constant via Ghidra SymbolicPropogator when JVM is active."""
    if not reg_names or func is None or not _is_jvm_active():
        return None
    try:
        from ghidra.program.util import (  # type: ignore[import-not-found]
            ContextEvaluatorAdapter,
            SymbolicPropogator,
        )
        from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

        entry = func.getEntryPoint()
        cache_key = str(entry)
        sym_eval = cache.get(cache_key)
        if sym_eval is None:
            sym_eval = SymbolicPropogator(program)
            evaluator = ContextEvaluatorAdapter()
            sym_eval.flowConstants(entry, func.getBody(), evaluator, True, TaskMonitor.DUMMY)
            cache[cache_key] = sym_eval

        addr = instr.getAddress()
        for reg_name in reg_names:
            reg = program.getRegister(reg_name)
            if reg is None:
                continue
            val = sym_eval.getRegisterValue(addr, reg)
            if val is not None and not val.isRegisterRelativeValue():
                return int(val.getValue())
    except Exception:  # noqa: BLE001
        return None
    return None


def _is_control_flow_barrier(instr: Any) -> bool:
    flow_fn = getattr(instr, "getFlowType", None)
    if callable(flow_fn):
        try:
            flow = flow_fn()
            if flow is not None:
                for pred in ("isCall", "isJump", "isTerminal", "isConditional"):
                    fn = getattr(flow, pred, None)
                    if callable(fn) and fn():
                        return True
        except Exception:  # noqa: BLE001
            pass
    mnemonic = _get_mnemonic(instr)
    if mnemonic in _BARRIER_MNEMONICS:
        return True
    if mnemonic.startswith("b."):
        return True
    return False


def _same_function(program: Any, func: Any | None, instr: Any) -> bool:
    if func is None:
        return True
    other = _function_at_instruction(program, instr)
    if other is None:
        return True
    try:
        return str(other.getEntryPoint()) == str(func.getEntryPoint())
    except Exception:  # noqa: BLE001
        return str(other.getName()) == str(func.getName())


def _reg_aliases_for_token(token: str) -> frozenset[str]:
    low = token.strip().lower()
    groups = (
        frozenset({"rax", "eax", "ax", "al"}),
        frozenset({"rbx", "ebx", "bx", "bl"}),
        frozenset({"rcx", "ecx", "cx", "cl"}),
        frozenset({"rdx", "edx", "dx", "dl"}),
        frozenset({"rsi", "esi", "si", "sil"}),
        frozenset({"rdi", "edi", "di", "dil"}),
        frozenset({"r8", "r8d", "r8w", "r8b"}),
        frozenset({"r9", "r9d", "r9w", "r9b"}),
        frozenset({"r10", "r10d", "r10w", "r10b"}),
        frozenset({"r11", "r11d", "r11w", "r11b"}),
    )
    for grp in groups:
        if low in grp:
            return grp
    if len(low) >= 2 and low[0] in ("x", "w") and low[1:].isdigit():
        num = low[1:]
        return frozenset({f"x{num}", f"w{num}"})
    return frozenset({low})


def _resolve_via_backward_scan(
    program: Any,
    func: Any | None,
    instr: Any,
    arch: str,
    target_aliases: frozenset[str],
    via_wrapper: bool,
) -> int | None:
    """Bounded backward in-block scan (up to 16 instructions) for constant syscall number."""
    get_prev = getattr(instr, "getPrevious", None)
    if not callable(get_prev):
        return None

    # 32-bit x86 syscall() wrapper passes the syscall number on the stack (cdecl).
    if arch == "x86" and via_wrapper:
        curr = get_prev()
        for _ in range(_MAX_BACKWARD_STEPS):
            if curr is None or not _same_function(program, func, curr):
                return None
            if _is_control_flow_barrier(curr):
                return None
            mnem = _get_mnemonic(curr)
            ops = _get_operands(curr)
            if mnem == "push" and len(ops) == 1:
                imm = _parse_immediate(ops[0])
                if imm is not None:
                    return imm
                if _REG_TOKEN_RE.match(ops[0]):
                    target_aliases = _reg_aliases_for_token(ops[0])
                    instr = curr
                    break
                return None
            curr = curr.getPrevious()
        else:
            return None

    if not target_aliases:
        return None

    watched = set(target_aliases)
    curr = instr.getPrevious()
    for _ in range(_MAX_BACKWARD_STEPS):
        if curr is None or not _same_function(program, func, curr):
            return None
        if _is_control_flow_barrier(curr):
            return None

        mnem = _get_mnemonic(curr)
        ops = _get_operands(curr)
        if ops:
            dst = ops[0].strip().lower()
            if dst in watched:
                # Zeroing idioms: xor eax, eax / sub eax, eax / eor x8, x8, x8
                if mnem in ("xor", "sub", "eor"):
                    if len(ops) == 2 and ops[1].strip().lower() == dst:
                        return 0
                    if (
                        len(ops) == 3
                        and ops[1].strip().lower() == ops[2].strip().lower()
                    ):
                        return 0
                    return None

                # Direct constant moves: mov / movz / movw / movs
                if mnem in ("mov", "movz", "movw", "movs") and len(ops) >= 2:
                    src = ops[1].strip()
                    imm = _parse_immediate(src)
                    if imm is not None:
                        return imm
                    src_low = src.lower()
                    if src_low in _ZERO_REGISTERS:
                        return 0
                    if _REG_TOKEN_RE.match(src_low):
                        watched = set(_reg_aliases_for_token(src_low))
                        curr = curr.getPrevious()
                        continue
                    # Memory load or complex expression -> dynamically determined.
                    return None

                # AArch64 add x8, xzr, #imm
                if mnem == "add" and len(ops) == 3:
                    if ops[1].strip().lower() in _ZERO_REGISTERS:
                        imm = _parse_immediate(ops[2])
                        if imm is not None:
                            return imm
                    return None

                # Any other write to the watched register (ldr, pop, add, etc.) clobbers it.
                return None

        curr = curr.getPrevious()
    return None


def _matches_contains(item: dict[str, Any], needle: str) -> bool:
    low = needle.lower()
    for key in ("name", "category", "function", "instruction", "address"):
        val = item.get(key)
        if val is not None and low in str(val).lower():
            return True
    num = item.get("number")
    if num is not None and low in str(num):
        return True
    return False


def resolve_syscalls(
    program: Any,
    *,
    contains: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, object]:
    """Scan decoded instructions for Linux syscalls and resolve syscall numbers.

    Only inspects decoded instructions from `program.getListing().getInstructions(True)`
    to prevent false positives in data sections.
    """
    arch = detect_arch(program)
    spec = _ARCH_SPECS.get(arch)
    if spec is None:
        return {
            "arch": arch,
            "total": 0,
            "offset": offset,
            "next_offset": None,
            "items": [],
        }

    listing = program.getListing()
    instructions = listing.getInstructions(True)
    sym_cache: dict[str, Any] = {}
    matched: list[dict[str, Any]] = []
    needle = contains.strip() if isinstance(contains, str) and contains.strip() else None

    for instr in instructions:
        is_direct = _is_direct_syscall_instruction(arch, instr)
        is_wrapper = False if is_direct else _is_wrapper_call_instruction(program, arch, instr)
        if not is_direct and not is_wrapper:
            continue

        func = _function_at_instruction(program, instr)
        func_name = str(func.getName()) if func is not None else None
        reg_names = spec["wrapper_regs"] if is_wrapper else spec["direct_regs"]
        aliases = spec["wrapper_aliases"] if is_wrapper else spec["direct_aliases"]

        number = _resolve_via_symbolic_propagator(program, func, instr, reg_names, sym_cache)
        if number is None:
            number = _resolve_via_backward_scan(
                program, func, instr, arch, aliases, via_wrapper=is_wrapper
            )

        if number is not None:
            meta = lookup_syscall(arch, number)
            name = meta["name"] if meta is not None else None
            category = meta["category"] if meta is not None else None
            confidence = "exact"
        else:
            name = None
            category = None
            confidence = "unresolved"

        item: dict[str, Any] = {
            "address": str(instr.getAddress()),
            "function": func_name,
            "instruction": str(instr),
            "via_wrapper": is_wrapper,
            "number": number,
            "name": name,
            "category": category,
            "confidence": confidence,
        }
        if needle is None or _matches_contains(item, needle):
            matched.append(item)

    total = len(matched)
    page = matched[offset : offset + limit]
    next_offset = offset + len(page) if offset + len(page) < total else None
    return {
        "arch": arch,
        "total": total,
        "offset": offset,
        "next_offset": next_offset,
        "items": page,
    }
