"""Cross-architecture Linux 6.x syscall tables and static resolution (x86_64, x86, aarch64, arm)."""

from __future__ import annotations

import base64
import json
import math
import re
import sys
from time import monotonic
from typing import Any, Callable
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


_DIRECT_SYSCALL_PATTERNS: dict[str, tuple[tuple[tuple[bytes, int], ...], tuple[tuple[bytes, int], ...]]] = {
    # (little_endian_patterns, big_endian_patterns), each item is (bytes_pattern, alignment)
    "aarch64": (((b"\x01\x00\x00\xd4", 4),), ((b"\xd4\x00\x00\x01", 4),)),
    "arm": (((b"\x00\x00\x00\xef", 4), (b"\x00\xdf", 2)), ((b"\xef\x00\x00\x00", 4), (b"\xdf\x00", 2))),
    "x86_64": (((b"\x0f\x05", 1),), ((b"\x0f\x05", 1),)),
    "x86": (((b"\xcd\x80", 1),), ((b"\xcd\x80", 1),)),
}
_CANCEL_CHECK_INTERVAL = 64


def _is_big_endian(program: Any) -> bool:
    if callable(lang_fn := getattr(program, "getLanguage", None)):
        try:
            lang = lang_fn()
            if lang is not None and callable(be_fn := getattr(lang, "isBigEndian", None)):
                return bool(be_fn())
        except Exception:
            pass
    if callable(lid_fn := getattr(program, "getLanguageID", None)):
        try:
            return ":be:" in str(lid_fn()).lower()
        except Exception:
            pass
    return False


def _addr_to_int(addr: Any) -> int | None:
    if addr is None or isinstance(addr, bool):
        return None
    if isinstance(addr, int):
        return addr if addr >= 0 else None
    if callable(off_fn := getattr(addr, "getOffset", None)):
        try:
            off = int(off_fn())
            return off if off >= 0 else None
        except Exception:
            pass
    text = str(addr).strip()
    if "::" in text:
        text = text.rsplit("::", 1)[-1].strip()
    elif ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        off = int(text, 16) if text else -1
        return off if off >= 0 else None
    except ValueError:
        return None


def _is_memory_addr(addr: Any) -> bool:
    if addr is None:
        return False
    if callable(is_mem := getattr(addr, "isMemoryAddress", None)):
        try:
            return bool(is_mem())
        except Exception:
            pass
    if callable(is_ext := getattr(addr, "isExternalAddress", None)):
        try:
            return not bool(is_ext())
        except Exception:
            pass
    return not str(addr).strip().upper().startswith("EXTERNAL:")


def _make_program_address(program: Any, offset: int) -> Any | None:
    if callable(get_factory := getattr(program, "getAddressFactory", None)):
        try:
            factory = get_factory()
            space = factory.getDefaultAddressSpace() if factory is not None else None
            if space is not None and callable(get_addr := getattr(space, "getAddress", None)):
                jpype = sys.modules.get("jpype")
                arg: Any = offset
                if jpype is not None:
                    try:
                        if jpype.isJVMStarted():
                            arg = jpype.JLong(offset)
                    except Exception:
                        arg = offset
                try:
                    return get_addr(arg)
                except Exception:
                    return get_addr(offset)
        except Exception:
            pass
    if callable(to_addr := getattr(program, "toAddr", None)):
        for fmt in (f"0x{offset:x}", f"{offset:x}", offset):
            try:
                if (resolved := to_addr(fmt)) is not None:
                    return resolved
            except Exception:
                continue
    return None


def _sandbox_deadline_and_cancelled() -> tuple[float | None, bool]:
    mod = sys.modules.get("ghidra_mcp.code_sandbox")
    if mod is None:
        return None, False
    dl: float | None = None
    if callable(get_dl := getattr(mod, "current_sandbox_deadline", None)):
        try:
            raw = get_dl()
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                dl = float(raw)
        except Exception:
            pass
    cancelled = False
    if callable(is_cancel := getattr(mod, "is_sandbox_cancelled", None)):
        try:
            cancelled = bool(is_cancel())
        except Exception:
            pass
    return dl, cancelled


def _make_cancel_checker(
    *,
    is_cancelled: Callable[[], bool] | None = None,
    monitor: Any | None = None,
    deadline: float | None = None,
) -> tuple[Callable[[], tuple[bool, bool]], float | None]:
    """Return (check_fn -> (cancelled, timed_out), effective_deadline)."""
    sb_dl, _ = _sandbox_deadline_and_cancelled()
    deadlines = [d for d in (deadline, sb_dl) if d is not None]
    eff_dl = min(deadlines) if deadlines else None

    def _check() -> tuple[bool, bool]:
        if is_cancelled is not None:
            try:
                if is_cancelled():
                    return True, eff_dl is not None and monotonic() >= eff_dl
            except Exception:
                pass
        if monitor is not None and callable(mon_c := getattr(monitor, "isCancelled", None)):
            try:
                if mon_c():
                    return True, eff_dl is not None and monotonic() >= eff_dl
            except Exception:
                pass
        cur_dl, sb_c = _sandbox_deadline_and_cancelled()
        active_dl = min(eff_dl, cur_dl) if (eff_dl is not None and cur_dl is not None) else (eff_dl or cur_dl)
        if active_dl is not None and monotonic() >= active_dl:
            return True, True
        if sb_c:
            return True, False
        return False, False

    return _check, eff_dl


def _build_symbolic_monitor(monitor: Any | None, deadline: float | None) -> Any:
    if monitor is not None:
        return monitor
    if deadline is not None:
        remaining = max(1, int(math.ceil(deadline - monotonic())))
        try:
            from java.util.concurrent import TimeUnit  # type: ignore[import-not-found]
            from ghidra.util.task import TimeoutTaskMonitor  # type: ignore[import-not-found]

            return TimeoutTaskMonitor.timeoutIn(remaining, TimeUnit.SECONDS)
        except Exception:
            pass
    from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

    return TaskMonitor.DUMMY


def _get_operands(instr: Any) -> list[str]:
    num_fn, rep_fn = getattr(instr, "getNumOperands", None), getattr(instr, "getDefaultOperandRepresentation", None)
    if callable(num_fn) and callable(rep_fn):
        try:
            return [str(rep_fn(i)).strip() for i in range(int(num_fn()))]
        except Exception:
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


def _is_wrapper_call_instruction(
    program: Any, arch: str, instr: Any, *, wrapper_target_strs: frozenset[str] | None = None
) -> bool:
    if (spec := _ARCH_SPECS.get(arch)) is None or _get_mnemonic(instr) not in spec["call_mnemonics"]:
        return False
    if callable(flows_fn := getattr(instr, "getFlows", None)):
        try:
            flows = list(flows_fn() or ())
        except Exception:
            flows = []
        if flows:
            if wrapper_target_strs:
                for target in flows:
                    if str(target) in wrapper_target_strs:
                        return True
            fm = program.getFunctionManager() if callable(getattr(program, "getFunctionManager", None)) else None
            st = program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
            try:
                for target in flows:
                    for obj in (fm.getFunctionAt(target) if fm else None, st.getPrimarySymbol(target) if st else None):
                        if obj is not None and _norm_sym(str(obj.getName())) in _SYSCALL_WRAPPER_NAMES:
                            return True
            except Exception:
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
            except Exception:
                pass
    return None


def _is_jvm_active() -> bool:
    jpype = sys.modules.get("jpype")
    if jpype is None:
        try:
            import jpype as _jpype  # type: ignore[import-not-found]
            jpype = _jpype
        except Exception:
            return False
    try:
        return bool(jpype.isJVMStarted())
    except Exception:
        return False


def _resolve_via_symbolic_propagator(
    program: Any,
    func: Any,
    instr: Any,
    reg_names: tuple[str, ...],
    cache: dict[str, Any],
    *,
    monitor: Any | None = None,
    deadline: float | None = None,
) -> int | None:
    if not reg_names or func is None or not _is_jvm_active():
        return None
    try:
        from ghidra.program.util import ContextEvaluatorAdapter, SymbolicPropogator  # type: ignore[import-not-found]

        entry = func.getEntryPoint()
        if (sym_eval := cache.get(str(entry))) is None:
            active_monitor = _build_symbolic_monitor(monitor, deadline)
            sym_eval = SymbolicPropogator(program)
            sym_eval.flowConstants(entry, func.getBody(), ContextEvaluatorAdapter(), True, active_monitor)
            if callable(is_c := getattr(active_monitor, "isCancelled", None)) and is_c():
                return None
            cache[str(entry)] = sym_eval
        addr = instr.getAddress()
        for reg_name in reg_names:
            reg = program.getRegister(reg_name)
            if reg is not None and (val := sym_eval.getRegisterValue(addr, reg)) is not None and not val.isRegisterRelativeValue():
                return int(val.getValue())
    except Exception:
        return None
    return None


def _is_control_flow_barrier(instr: Any) -> bool:
    if callable(flow_fn := getattr(instr, "getFlowType", None)):
        try:
            if (flow := flow_fn()) is not None and any(callable(p := getattr(flow, n, None)) and p() for n in ("isCall", "isJump", "isTerminal", "isConditional")):
                return True
        except Exception:
            pass
    mnem = _get_mnemonic(instr)
    return mnem in _BARRIER_MNEMONICS or mnem.startswith("b.")


def _same_function(program: Any, func: Any | None, instr: Any) -> bool:
    if func is None or (other := _function_at_instruction(program, instr)) is None:
        return True
    try:
        return str(other.getEntryPoint()) == str(func.getEntryPoint())
    except Exception:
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


def _executable_ranges(program: Any) -> set[tuple[int, int]] | None:
    if not callable(get_mem := getattr(program, "getMemory", None)):
        return None
    try:
        memory = get_mem()
        if memory is None or not callable(get_blocks := getattr(memory, "getBlocks", None)):
            return None
        blocks = list(get_blocks() or ())
    except Exception:
        return None
    if not blocks:
        return None
    ranges: set[tuple[int, int]] = set()
    saw_exec_attr = False
    for blk in blocks:
        try:
            if callable(is_init := getattr(blk, "isInitialized", None)) and not is_init():
                continue
            if callable(is_exec := getattr(blk, "isExecute", None)):
                saw_exec_attr = True
                if not is_exec():
                    continue
            start_off = _addr_to_int(blk.getStart()) if callable(getattr(blk, "getStart", None)) else None
            size = int(blk.getSize()) if callable(getattr(blk, "getSize", None)) else 0
            if start_off is not None and size > 0:
                ranges.add((start_off, size))
        except Exception:
            continue
    return ranges if (ranges or saw_exec_attr) else None


def _find_wrapper_target_addresses(program: Any) -> list[Any]:
    """Resolve _SYSCALL_WRAPPER_NAMES once upfront via SymbolTable / FunctionManager / ExternalManager."""
    found: dict[str, Any] = {}
    fm = program.getFunctionManager() if callable(getattr(program, "getFunctionManager", None)) else None
    st = program.getSymbolTable() if callable(getattr(program, "getSymbolTable", None)) else None
    ext_mgr = program.getExternalManager() if callable(getattr(program, "getExternalManager", None)) else None

    def _add_addr(addr: Any) -> None:
        if addr is not None:
            found.setdefault(str(addr), addr)

    def _add_function_and_thunks(fn: Any) -> None:
        if fn is None:
            return
        if callable(get_ep := getattr(fn, "getEntryPoint", None)):
            try:
                _add_addr(get_ep())
            except Exception:
                pass
        if callable(get_thunks := getattr(fn, "getFunctionThunkAddresses", None)):
            try:
                thunks = get_thunks(True)
            except TypeError:
                try:
                    thunks = get_thunks()
                except Exception:
                    thunks = None
            except Exception:
                thunks = None
            for thunk_addr in thunks or ():
                _add_addr(thunk_addr)

    if st is not None:
        for name in _SYSCALL_WRAPPER_NAMES:
            for method in ("getGlobalSymbols", "getSymbols"):
                if callable(getter := getattr(st, method, None)):
                    try:
                        for sym in getter(name) or ():
                            if callable(ga := getattr(sym, "getAddress", None)):
                                _add_addr(ga())
                    except Exception:
                        pass
        if callable(get_ext_syms := getattr(st, "getExternalSymbols", None)):
            try:
                for sym in get_ext_syms() or ():
                    if callable(gn := getattr(sym, "getName", None)) and _norm_sym(str(gn())) in _SYSCALL_WRAPPER_NAMES:
                        if callable(ga := getattr(sym, "getAddress", None)):
                            _add_addr(ga())
            except Exception:
                pass

    if fm is not None:
        for addr in list(found.values()):
            if callable(get_fn_at := getattr(fm, "getFunctionAt", None)):
                try:
                    _add_function_and_thunks(get_fn_at(addr))
                except Exception:
                    pass
        if callable(get_ext_fns := getattr(fm, "getExternalFunctions", None)):
            try:
                for fn in get_ext_fns() or ():
                    if callable(gn := getattr(fn, "getName", None)) and _norm_sym(str(gn())) in _SYSCALL_WRAPPER_NAMES:
                        _add_function_and_thunks(fn)
            except Exception:
                pass

    if ext_mgr is not None and callable(get_locs := getattr(ext_mgr, "getExternalLocations", None)):
        for name in _SYSCALL_WRAPPER_NAMES:
            try:
                locs = list(get_locs(None, name) or ())
            except Exception:
                locs = []
            for loc in locs:
                if callable(gf := getattr(loc, "getFunction", None)):
                    try:
                        _add_function_and_thunks(gf())
                    except Exception:
                        pass
                for method in ("getAddress", "getExternalSpaceAddress"):
                    if callable(ga := getattr(loc, method, None)):
                        try:
                            _add_addr(ga())
                        except Exception:
                            pass

    return list(found.values())


def _scan_mirror_direct_syscall_pcs(
    mirror: Any,
    arch: str,
    *,
    big_endian: bool,
    exec_ranges: set[tuple[int, int]] | None,
    cancel_check: Callable[[], tuple[bool, bool]],
) -> tuple[list[int], bool, bool] | None:
    """Pre-filter direct syscall instruction PCs via fast mmap find()."""
    from . import memory_cache

    pattern_pair = _DIRECT_SYSCALL_PATTERNS.get(arch)
    if pattern_pair is None:
        return None
    patterns = pattern_pair[1] if big_endian else pattern_pair[0]
    with memory_cache._lease_mapping(mirror) as mm:
        if mm is None:
            return None
        blocks = list(getattr(mirror, "blocks", ()) or ())
        has_non_overlay = any(not memory_cache._is_overlay_block(b) and b.size > 0 for b in blocks)
        sorted_ranges = sorted(exec_ranges) if exec_ranges is not None else None
        pcs: set[int] = set()
        cancelled = timed_out = False
        hits_seen = 0

        for blk in blocks:
            if cancelled:
                break
            if blk.size <= 0 or (has_non_overlay and memory_cache._is_overlay_block(blk)):
                continue
            blk_start = memory_cache._parse_hex_address(blk.start_text)
            if blk_start is None:
                continue
            blk_end_excl = blk_start + blk.size
            if sorted_ranges is None:
                segments = [(blk_start, blk_end_excl)]
            else:
                segments = []
                for r_lo, r_size in sorted_ranges:
                    r_hi_excl = r_lo + r_size
                    if r_hi_excl <= blk_start:
                        continue
                    if r_lo >= blk_end_excl:
                        break
                    lo, hi = max(blk_start, r_lo), min(blk_end_excl, r_hi_excl)
                    if lo < hi:
                        segments.append((lo, hi))
            for seg_lo, seg_hi_excl in segments:
                if cancelled:
                    break
                fs = blk.file_offset + (seg_lo - blk_start)
                fe = blk.file_offset + (seg_hi_excl - blk_start)
                for pat, align in patterns:
                    cursor = fs
                    while (pos := mm.find(pat, cursor, fe)) >= 0:
                        pc = seg_lo + (pos - fs)
                        if align <= 1 or (pc % align) == 0:
                            pcs.add(pc)
                        cursor = pos + 1
                        hits_seen += 1
                        if (hits_seen & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
                            cancelled, timed_out = cancel_check()
                            if cancelled:
                                break
                    if cancelled:
                        break
        return sorted(pcs), cancelled, timed_out


def _collect_wrapper_callers(
    program: Any,
    arch: str,
    wrapper_addrs: list[Any],
    *,
    mirror: Any | None,
    exec_ranges: set[tuple[int, int]] | None,
    xref_cache_handle: Any | None,
    cancel_check: Callable[[], tuple[bool, bool]],
    deadline: float | None,
) -> tuple[list[Any], set[int], bool, bool]:
    """Query ReferenceManager + xref_cache + ARM64 mirror scan for callers of syscall wrappers."""
    from . import arm64_imm

    caller_addrs: list[Any] = []
    caller_pcs: set[int] = set()
    ref_mgr = program.getReferenceManager() if callable(getattr(program, "getReferenceManager", None)) else None
    cancelled = timed_out = False

    for idx, target in enumerate(wrapper_addrs):
        if idx > 0 and (idx & 7) == 0:
            cancelled, timed_out = cancel_check()
            if cancelled:
                break
        if ref_mgr is not None and callable(get_refs := getattr(ref_mgr, "getReferencesTo", None)):
            try:
                for ref in get_refs(target) or ():
                    if callable(get_from := getattr(ref, "getFromAddress", None)):
                        if (fa := get_from()) is not None:
                            caller_addrs.append(fa)
            except Exception:
                pass
        target_off = _addr_to_int(target)
        if target_off is None:
            continue
        if xref_cache_handle is not None:
            try:
                for edge in xref_cache_handle.query_to(target_off, limit=2000) or ():
                    from_off = int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])
                    caller_pcs.add(from_off)
            except Exception:
                pass
        if mirror is not None and arch == "aarch64" and _is_memory_addr(target):
            budget = 2.0
            if deadline is not None:
                rem = deadline - monotonic()
                if rem <= 0:
                    cancelled, timed_out = True, True
                    break
                budget = min(budget, max(0.05, rem))
            try:
                scan_res = arm64_imm.scan_mirror_arm64_exec_refs_bounded(
                    mirror, target_off, exec_ranges=exec_ranges, limit=1000, budget_seconds=budget
                )
            except Exception:
                scan_res = None
            if scan_res is not None:
                refs, meta = scan_res
                for ref in refs:
                    if (from_off := _addr_to_int(ref.get("from"))) is not None:
                        caller_pcs.add(from_off)
                if meta.get("timed_out"):
                    cancelled, timed_out = cancel_check()
                    if cancelled:
                        break

    return caller_addrs, caller_pcs, cancelled, timed_out


def _build_syscall_item(
    program: Any,
    arch: str,
    spec: dict[str, Any],
    instr: Any,
    is_wrapper: bool,
    sym_cache: dict[str, Any],
    *,
    monitor: Any | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    func = _function_at_instruction(program, instr)
    reg_names = spec["wrapper_regs" if is_wrapper else "direct_regs"]
    aliases = spec["wrapper_aliases" if is_wrapper else "direct_aliases"]
    number = _resolve_via_symbolic_propagator(
        program, func, instr, reg_names, sym_cache, monitor=monitor, deadline=deadline
    )
    if number is None:
        number = _resolve_via_backward_scan(program, func, instr, arch, aliases, via_wrapper=is_wrapper)
    meta = lookup_syscall(arch, number) if number is not None else None
    return {
        "address": str(instr.getAddress()),
        "function": str(func.getName()) if func is not None else None,
        "instruction": str(instr),
        "via_wrapper": is_wrapper,
        "number": number,
        "name": meta["name"] if meta else None,
        "category": meta["category"] if meta else None,
        "confidence": "exact" if number is not None else "unresolved",
    }


def collect_linux_syscalls(
    program: Any,
    *,
    mirror: Any | None = None,
    xref_cache_handle: Any | None = None,
    monitor: Any | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Collect the full syscall catalog for a program, using mmap pre-filtering & cooperative cancellation."""
    arch = detect_arch(program)
    if (spec := _ARCH_SPECS.get(arch)) is None:
        return {"arch": arch, "items": [], "cancelled": False, "timed_out": False, "incomplete": False}

    cancel_check, eff_deadline = _make_cancel_checker(
        is_cancelled=is_cancelled, monitor=monitor, deadline=deadline
    )
    cancelled, timed_out = cancel_check()
    if cancelled:
        return {"arch": arch, "items": [], "cancelled": True, "timed_out": timed_out, "incomplete": True}

    listing = program.getListing() if callable(getattr(program, "getListing", None)) else None
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    sym_cache: dict[str, Any] = {}
    items: list[dict[str, Any]] = []

    wrapper_addrs = _find_wrapper_target_addresses(program)
    wrapper_addr_strs = frozenset(str(a) for a in wrapper_addrs)
    exec_ranges = _executable_ranges(program) if mirror is not None else None

    if mirror is not None and callable(get_ins_at):
        scan_out = _scan_mirror_direct_syscall_pcs(
            mirror,
            arch,
            big_endian=_is_big_endian(program),
            exec_ranges=exec_ranges,
            cancel_check=cancel_check,
        )
        if scan_out is not None:
            direct_pcs, cancelled, timed_out = scan_out
            candidates_by_addr: dict[str, tuple[int, Any, bool]] = {}

            def _register_candidate(addr_obj: Any, is_wrapper: bool) -> None:
                if addr_obj is None:
                    return
                addr_str = str(addr_obj)
                if addr_str in candidates_by_addr and not candidates_by_addr[addr_str][2]:
                    return
                try:
                    instr = get_ins_at(addr_obj)
                except Exception:
                    instr = None
                if instr is None:
                    return
                if is_wrapper:
                    if _get_mnemonic(instr) not in spec["call_mnemonics"]:
                        return
                else:
                    if not _is_direct_syscall_instruction(arch, instr):
                        return
                off = _addr_to_int(instr.getAddress())
                candidates_by_addr[str(instr.getAddress())] = (off if off is not None else -1, instr, is_wrapper)

            for idx, pc in enumerate(direct_pcs):
                if idx > 0 and (idx & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
                    cancelled, timed_out = cancel_check()
                    if cancelled:
                        break
                addr_obj = _make_program_address(program, pc)
                _register_candidate(addr_obj, False)

            if not cancelled and wrapper_addrs:
                caller_addrs, caller_pcs, w_cancel, w_to = _collect_wrapper_callers(
                    program,
                    arch,
                    wrapper_addrs,
                    mirror=mirror,
                    exec_ranges=exec_ranges,
                    xref_cache_handle=xref_cache_handle,
                    cancel_check=cancel_check,
                    deadline=eff_deadline,
                )
                cancelled, timed_out = cancelled or w_cancel, timed_out or w_to
                for idx, fa in enumerate(caller_addrs):
                    if idx > 0 and (idx & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
                        cancelled, timed_out = cancel_check()
                        if cancelled:
                            break
                    _register_candidate(fa, True)
                if not cancelled:
                    for idx, pc in enumerate(sorted(caller_pcs)):
                        if idx > 0 and (idx & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
                            cancelled, timed_out = cancel_check()
                            if cancelled:
                                break
                        _register_candidate(_make_program_address(program, pc), True)

            ordered = sorted(candidates_by_addr.values(), key=lambda entry: (entry[0], str(entry[1].getAddress())))
            for idx, (_, instr, is_wrapper) in enumerate(ordered):
                if idx > 0 and (idx & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
                    cancelled, timed_out = cancel_check()
                    if cancelled:
                        break
                items.append(
                    _build_syscall_item(
                        program, arch, spec, instr, is_wrapper, sym_cache, monitor=monitor, deadline=eff_deadline
                    )
                )
            return {
                "arch": arch,
                "items": items,
                "cancelled": cancelled,
                "timed_out": timed_out,
                "incomplete": cancelled or timed_out,
            }

    if listing is None or not callable(getattr(listing, "getInstructions", None)):
        return {"arch": arch, "items": [], "cancelled": False, "timed_out": False, "incomplete": False}

    for idx, instr in enumerate(listing.getInstructions(True)):
        if idx > 0 and (idx & (_CANCEL_CHECK_INTERVAL - 1)) == 0:
            cancelled, timed_out = cancel_check()
            if cancelled:
                break
        is_direct = _is_direct_syscall_instruction(arch, instr)
        is_wrapper = (
            False
            if is_direct
            else _is_wrapper_call_instruction(program, arch, instr, wrapper_target_strs=wrapper_addr_strs or None)
        )
        if not is_direct and not is_wrapper:
            continue
        items.append(
            _build_syscall_item(
                program, arch, spec, instr, is_wrapper, sym_cache, monitor=monitor, deadline=eff_deadline
            )
        )
    return {
        "arch": arch,
        "items": items,
        "cancelled": cancelled,
        "timed_out": timed_out,
        "incomplete": cancelled or timed_out,
    }


def filter_and_paginate_syscalls(
    catalog: dict[str, Any], *, contains: str | None = None, limit: int = 50, offset: int = 0
) -> dict[str, object]:
    """Filter and paginate a pre-collected syscall catalog in O(N) without touching Ghidra/JPype."""
    arch = str(catalog.get("arch", "unknown"))
    raw_items = catalog.get("items") or []
    needle = contains.strip().lower() if isinstance(contains, str) and contains.strip() else None
    if needle is None:
        matched = list(raw_items)
    else:
        matched = [
            item
            for item in raw_items
            if any(
                item.get(k) is not None and needle in str(item[k]).lower()
                for k in ("name", "category", "function", "instruction", "address", "number")
            )
        ]
    total = len(matched)
    page = matched[offset : offset + limit]
    result: dict[str, object] = {
        "arch": arch,
        "total": total,
        "offset": offset,
        "next_offset": offset + len(page) if offset + len(page) < total else None,
        "items": page,
    }
    if catalog.get("incomplete") or catalog.get("cancelled") or catalog.get("timed_out"):
        result["incomplete"] = True
        if catalog.get("cancelled"):
            result["cancelled"] = True
        if catalog.get("timed_out"):
            result["timed_out"] = True
    return result


def resolve_syscalls(
    program: Any,
    *,
    contains: str | None = None,
    limit: int = 50,
    offset: int = 0,
    mirror: Any | None = None,
    xref_cache_handle: Any | None = None,
    monitor: Any | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    deadline: float | None = None,
) -> dict[str, object]:
    """Scan decoded instructions for Linux syscalls and resolve syscall numbers."""
    catalog = collect_linux_syscalls(
        program,
        mirror=mirror,
        xref_cache_handle=xref_cache_handle,
        monitor=monitor,
        is_cancelled=is_cancelled,
        deadline=deadline,
    )
    return filter_and_paginate_syscalls(catalog, contains=contains, limit=limit, offset=offset)
