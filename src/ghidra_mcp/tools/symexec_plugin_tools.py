"""可选 SymExec (Z3+Capstone+SymPy) 有界符号执行与反混淆插件工具注册（group="symexec"，仅显式启用后挂载）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from typing import Any

from .. import memory_cache
from ..registry import ToolRegistry
from ..symexec_plugin import (
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    SymExecPlugin,
    run_coro_on_symexec_loop,
)
from ._plugin_common import (
    HEX_RE,
    build_help_payload,
    build_sandbox_api,
    copy_present,
    dispatch_plugin_status,
    register_plugin_tool,
    validate_action_and_args,
    validate_hex_string,
    validate_positive_int,
    validate_sequence,
    validate_str,
    validate_timeout_seconds,
)
from .navigation import ToolInputError, _address, _assert_not_busy_for_fallback, unsigned_bytes

_SUPPORTED_ARCHES = frozenset({"arm64", "arm", "thumb", "x86_64", "x86"})
_ARCH_ALIASES: dict[str, str] = {
    "aarch64": "arm64", "arm64-v8a": "arm64", "arm64e": "arm64",
    "arm32": "arm", "armv7": "arm", "armv7a": "arm", "armeabi": "arm", "armeabi-v7a": "arm",
    "thumb2": "thumb", "amd64": "x86_64", "x64": "x86_64", "x86-64": "x86_64",
    "i386": "x86", "i686": "x86", "x86_32": "x86", "x86-32": "x86",
}
_VALID_BITWIDTHS = frozenset({8, 16, 32, 64})
_DEFAULT_CODE_LENGTH = 64
_MAX_CODE_LENGTH = 1024
_MAX_EXPLICIT_CODE_HEX_BYTES = 4096
_MAX_TABLE_SIZE = 65536
_MAX_INDEX_ENTRIES = 256
_MAX_FLIP_SYMBOLIC_MEM_BYTES = 256
_MAX_SOLUTIONS = 16
_MAX_TRACE_INSNS = 2048
_MAX_STATE_ENTRIES = 4096

_ARM32_REG_ALIASES = frozenset({"sp", "lr", "pc", "fp", "ip", "sb", "sl"})
_X86_32_REGS = frozenset(
    {"eax", "ax", "al", "ah", "ebx", "bx", "bl", "bh", "ecx", "cx", "cl", "ch", "edx", "dx", "dl", "dh", "esi", "si", "edi", "di", "ebp", "bp", "esp", "sp", "eip"}
)
_X86_64_REGS = _X86_32_REGS | frozenset(
    {"rax", "rbx", "rcx", "rdx", "rsi", "sil", "rdi", "dil", "rbp", "bpl", "rsp", "spl", "rip", *(f"r{i}{s}" for i in range(8, 16) for s in ("", "d", "w", "b"))}
)

_CODE_REQ = ("(program_id + address) OR (args.code_hex + args.arch)",)
_SYMEXEC_HELP_ACTIONS: dict[str, tuple[Any, ...]] = {
    "simplify_mba": ("化简 Mixed Boolean-Arithmetic (MBA) 混淆表达式并用 Z3 SMT 证明等价性。", ("args.expr",), ("args.bitwidth(8|16|32|64, 默认 64)", "args.vars(list[str])", "args.timeout_ms"), {"action": "simplify_mba", "args": {"expr": "(x ^ y) + 2 * (x & y)", "bitwidth": 64, "vars": ["x", "y"]}}),
    "prove_opaque": ("对机器码块执行有界符号执行，用 Z3 证明分支谓词属于 ALWAYS_TAKEN / NEVER_TAKEN / INPUT_DEPENDENT。", _CODE_REQ, ("length(1..1024, 默认 64)", "args.base_addr", "args.predicate_expr", "args.branch_addr", "args.concrete_state", "args.memory_writes", "args.timeout_ms"), {"action": "prove_opaque", "program_id": "prog_abc", "address": "0x401000", "length": 64}),
    "solve_path": ("对指定代码块执行有界符号执行，按 target_constraints 求解输入寄存器 witness（可直接回灌 emulate）。", _CODE_REQ, ("length(1..1024, 默认 64)", "args.base_addr", "args.symbolic_vars(list[str])", "args.target_constraints(list[str|dict])", "args.concrete_state(dict)", "args.timeout_ms"), {"action": "solve_path", "program_id": "prog_abc", "address": "0x401200", "length": 128, "args": {"symbolic_vars": ["x0", "x1"], "target_constraints": ["x0 == 0x1337"]}}),
    "slice_trace": ("对指令追踪列表或代码块针对 target_reg 做后向依赖切片并尝试 MBA 化简。", ("args.target_reg", "(args.trace) OR (program_id + address) OR (args.code_hex + args.arch)"), ("length(1..1024, 默认 64)", "args.max_insns(默认 512, 上限 2048)", "args.base_addr"), {"action": "slice_trace", "args": {"target_reg": "x0", "trace": [{"address": "0x1000", "mnemonic": "eor", "op_str": "x2, x0, x1"}]}}),
    "solve_indirect": ("对算术间接跳转（如 jump table + 位运算混淆）在有界索引域内求解全部目标地址。", (*_CODE_REQ, "args.target_reg"), ("length(1..1024, 默认 64)", "args.table_address + args.table_size(1..65536)", "args.table_hex", "args.table_base", "args.entry_size(4|8)", "args.signed(bool)", "args.index_reg", "args.index_range([min, max])", "args.concrete_state", "args.base_addr"), {"action": "solve_indirect", "program_id": "prog_abc", "address": "0x402000", "length": 64, "args": {"target_reg": "x14", "index_reg": "w8", "index_range": [0, 15], "table_address": "0x410000", "table_size": 64, "entry_size": 4, "signed": True}}),
    "flip_branch": ("单路径 concolic 分支翻转：符号重放具体 trace（含 unidbg trace），取反指定条件分支并用 Z3 求使其翻转的寄存器/内存输入。", ("args.trace", "args.arch", "args.symbolic_regs OR args.symbolic_memory"), ("args.branch_address(默认 trace 中最后一个条件分支)", "args.symbolic_memory([{address,size}])", "args.initial_regs", "args.initial_memory"), {"action": "flip_branch", "args": {"arch": "arm64", "trace": [{"address": "0x1000", "mnemonic": "ldrb", "op_str": "w8, [x0]"}, {"address": "0x1004", "mnemonic": "cbz", "op_str": "w8, #0x1010"}], "initial_regs": {"x0": "0x2000"}, "symbolic_memory": [{"address": "0x2000", "size": 1}]}}, {"returns": "status(sat|unsat|no_branch|timeout), model_regs, model_memory, suggested_pre_state"}),
    "solve_constraints": ("通用有界 Z3 BitVec 约束求解器（支持 +, -, *, /, %, &, |, ^, ~, <<, >>, udiv, urem, ashr, lshr, ult/ule/ugt/uge, zext, sext, extract）。", ("args.constraints(list[str])",), ("args.vars(dict[str,int]|list[str])", "args.bitwidth(8|16|32|64, 默认 64)", "args.max_solutions(1..16, 默认 1)"), {"action": "solve_constraints", "args": {"vars": {"x": 32, "y": 32}, "constraints": ["(x ^ y) == 0xdeadbeef", "(x + y) == 0x12345678"], "max_solutions": 1}}),
    "status": ("探测 SymExec UDS worker 池健康状态、忙碌状态、断路器与 P95 延迟。", (), ("timeout_seconds",), {"action": "status"}),
    "help": ("返回 sym_analyze 全部 action 的 schema 说明与示例。", (), (), {"action": "help"}),
}
_SYMEXEC_ACTIONS = frozenset(_SYMEXEC_HELP_ACTIONS)
_SYMEXEC_SANDBOX_API_TEXT = (
    "在 ghidra_exec 中可直接调用同步只读接口：sym.simplify_mba(...)、sym.prove_opaque(...)、"
    "sym.solve_path(...)、sym.slice_trace(...)、sym.solve_indirect(...)、"
    "sym.solve_constraints(...)、sym.status()。"
)


def _is_supported_reg_for_arch(name: str, arch: str) -> bool:
    r = name.strip().lower()
    if not r:
        return False
    if arch == "arm64":
        return r in ("xzr", "wzr", "sp", "wsp", "lr", "fp", "pc") or (len(r) >= 2 and r[0] in ("x", "w") and r[1:].isdigit() and 0 <= int(r[1:]) <= 30)
    if arch in ("arm", "thumb"):
        return r in _ARM32_REG_ALIASES or (len(r) >= 2 and r[0] == "r" and r[1:].isdigit() and 0 <= int(r[1:]) <= 15)
    return r in (_X86_64_REGS if arch == "x86_64" else _X86_32_REGS if arch == "x86" else ())


def _validate_target_reg_for_arch(target_reg: str, arch: str) -> str:
    value, requested = target_reg.strip(), arch
    if not _is_supported_reg_for_arch(value, requested):
        raise ToolInputError(f"不支持的 target_reg '{value}'（arch='{requested}'）；请提供该架构支持的标量通用寄存器")
    return value


def _normalize_arch(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("arch 必须是 arm64、arm、thumb、x86_64 或 x86")
    lowered = raw.strip().lower()
    canonical = _ARCH_ALIASES.get(lowered, lowered)
    if canonical not in _SUPPORTED_ARCHES:
        raise ToolInputError("arch 必须是 arm64、arm、thumb、x86_64 或 x86")
    return canonical


def _parse_int_address(address: str | int | None) -> int | None:
    if isinstance(address, int) and not isinstance(address, bool):
        return address
    if not isinstance(address, str) or not address.strip():
        return None
    raw = address.strip()
    if ":" in raw and "::" not in raw:
        raw = raw.rpartition(":")[2].strip()
    try:
        return int(raw, 16)
    except ValueError:
        return None


def _arch_from_language_string(lang_str: str, *, thumb_hint: bool = False) -> str | None:
    upper = lang_str.strip().upper()
    if "AARCH64" in upper or "ARM64" in upper:
        return "arm64"
    if upper.startswith("ARM:") or ":ARM:" in upper or upper == "ARM":
        return "arm64" if ":64:" in upper else ("thumb" if thumb_hint else "arm")
    if upper.startswith("X86:") or "X86_64" in upper or "AMD64" in upper or upper == "X86":
        return "x86_64" if (":64:" in upper or "X86_64" in upper or "AMD64" in upper) else "x86"
    return None


def _is_thumb_at_address(program: Any, resolved_addr: Any, address_int: int | None) -> bool:
    if address_int is not None and (address_int & 1) == 1:
        return True
    get_ctx = getattr(program, "getProgramContext", None)
    if program is None or resolved_addr is None or not callable(get_ctx):
        return False
    try:
        ctx = get_ctx()
        tmode_reg = ctx.getRegister("TMode") if ctx is not None else None
        val = ctx.getValue(tmode_reg, resolved_addr, False) if tmode_reg is not None else None
        return val is not None and int(val) == 1
    except Exception:
        return False


def _detect_arch_from_program(program: Any, *, resolved_addr: Any = None, address_int: int | None = None) -> str | None:
    if program is None:
        return None
    thumb_hint = _is_thumb_at_address(program, resolved_addr, address_int)
    for getter in (getattr(program, "getLanguageID", None), getattr(program, "getLanguage", None)):
        if not callable(getter):
            continue
        try:
            obj = getter()
            if obj is None:
                continue
            lang_id_fn = getattr(obj, "getLanguageID", None)
            lang_text = str(lang_id_fn() or "") if callable(lang_id_fn) else str(obj)
            detected = _arch_from_language_string(lang_text, thumb_hint=thumb_hint)
            if detected is not None:
                return detected
            proc_fn = getattr(obj, "getProcessor", None)
            if callable(proc_fn):
                proc = str(proc_fn() or "").upper()
                ptr_fn = getattr(program, "getDefaultPointerSize", None)
                ptr_size = int(ptr_fn()) if callable(ptr_fn) else 0
                if "AARCH64" in proc or "ARM64" in proc:
                    return "arm64"
                if "ARM" in proc:
                    return "arm64" if ptr_size == 8 else ("thumb" if thumb_hint else "arm")
                if "X86" in proc:
                    return "x86_64" if ptr_size == 8 else "x86"
        except Exception:
            pass
    return None


def _detect_arch_from_workspace(
    workspace: Any, program_id: str, *, resolved_addr: Any = None, address_int: int | None = None
) -> str | None:
    get_fn, info_fn = getattr(workspace, "get", None), getattr(workspace, "info", None)
    if callable(get_fn):
        try:
            api = get_fn(program_id)
            get_prog = getattr(api, "getCurrentProgram", None)
            detected = _detect_arch_from_program(get_prog() if callable(get_prog) else None, resolved_addr=resolved_addr, address_int=address_int)
            if detected is not None:
                return detected
        except Exception:
            pass
    if callable(info_fn):
        try:
            info = info_fn(program_id)
            if isinstance(info, Mapping):
                return _arch_from_language_string(str(info.get("language") or info.get("language_id") or ""), thumb_hint=address_int is not None and (address_int & 1) == 1)
        except Exception:
            pass
    return None


def _resolve_symexec_gate(
    workspace: Any | None,
    *,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> tuple[Any | None, Any | None, Callable[[str], None] | None, Any | None]:
    from ..server import current_control_executor, current_ghidra_executor, current_program_locks

    eff_exec = executor or current_ghidra_executor() or (getattr(workspace, "_tool_executor", None) if workspace is not None else None)
    eff_locks = (
        program_locks
        or current_program_locks()
        or (getattr(workspace, "_program_locks", None) if workspace is not None else None)
        or (getattr(workspace, "_eviction_program_locks", None) if workspace is not None else None)
    )
    eff_guard = program_guard or (getattr(workspace, "_program_guard", None) if workspace is not None else None)
    eff_ctrl = current_control_executor() or (getattr(workspace, "_control_executor", None) if workspace is not None else None)
    return eff_exec, eff_locks, eff_guard, eff_ctrl


def _resolve_canonical_pid(workspace: Any, pid: str) -> str:
    resolver = getattr(workspace, "resolve_program_id", None)
    return str(resolver(pid)) if callable(resolver) else pid


def _read_program_bytes_and_arch(
    workspace: Any | None,
    program_id: str,
    address: str,
    length: int,
    *,
    max_length: int = _MAX_CODE_LENGTH,
    need_arch: bool = True,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> tuple[str, str, str | None]:
    if workspace is None:
        raise ToolInputError("当前未绑定 Ghidra workspace，无法按 program_id 自动读取字节；请直接传入 code_hex 与 arch")
    raw_pid, addr_str = validate_str(program_id, non_empty=True), validate_str(address, non_empty=True)
    validate_positive_int(length, minimum=1, maximum=max_length)
    pid = _resolve_canonical_pid(workspace, raw_pid)
    addr_int = _parse_int_address(addr_str)
    mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
    mirror = mirror_fn(pid) if callable(mirror_fn) else None
    mirrored = memory_cache.read_bytes_from_mirror(mirror, addr_str, length) if mirror is not None else None
    has_jvm_get = callable(getattr(workspace, "get", None))
    if mirrored is not None and not need_arch:
        return mirrored[0], mirrored[1].hex(), None
    if mirrored is not None and need_arch and not has_jvm_get:
        detected_info = _detect_arch_from_workspace(workspace, pid, resolved_addr=None, address_int=addr_int)
        return mirrored[0], mirrored[1].hex(), detected_info

    eff_exec, eff_locks, eff_guard, _ = _resolve_symexec_gate(
        workspace, executor=executor, program_locks=program_locks, program_guard=program_guard
    )
    if callable(eff_guard):
        eff_guard(pid)
    if mirrored is None:
        _assert_not_busy_for_fallback(workspace, pid)

    reuse_turn = eff_locks is not None and (
        (callable(has_turn := getattr(eff_locks, "has_current_thread_turn", None)) and bool(has_turn(pid, is_read=True)))
        or (callable(can_reuse := getattr(eff_locks, "can_reuse_delegated_turn", None)) and bool(can_reuse(pid, is_read=True)))
    )
    lock_ctx = (
        nullcontext()
        if (eff_locks is None or reuse_turn or not callable(hold_read := getattr(eff_locks, "hold_read", None)))
        else hold_read(pid)
    )
    with lock_ctx:
        if callable(eff_guard):
            eff_guard(pid)

        def _jvm_fetch() -> tuple[str, str, str | None]:
            delegated = (
                eff_locks.delegated_turn(pid, is_read=True)
                if (eff_locks is not None and not reuse_turn and hasattr(eff_locks, "delegated_turn"))
                else nullcontext()
            )
            with delegated:
                resolved_addr = None
                if mirrored is not None:
                    res_text, raw_data = mirrored
                    if need_arch and has_jvm_get:
                        try:
                            resolved_addr = _address(workspace.get(pid), addr_str)
                        except Exception:
                            resolved_addr = None
                else:
                    _assert_not_busy_for_fallback(workspace, pid)
                    api = workspace.get(pid)
                    resolved_addr = _address(api, addr_str)
                    res_text, raw_data = str(resolved_addr), unsigned_bytes(api.getBytes(resolved_addr, length))
                det = _detect_arch_from_workspace(workspace, pid, resolved_addr=resolved_addr, address_int=addr_int) if need_arch else None
                return res_text, raw_data.hex(), det

        if eff_exec is not None and callable(run_sync := getattr(eff_exec, "run_sync", None)):
            return run_sync(_jvm_fetch)
        return _jvm_fetch()


async def _read_program_bytes_and_arch_async(
    workspace: Any | None,
    program_id: str,
    address: str,
    length: int,
    *,
    max_length: int = _MAX_CODE_LENGTH,
    need_arch: bool = True,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> tuple[str, str, str | None]:
    from ..server import _on_worker, _run_off_default_pool, _submit_off_default_pool

    if workspace is None:
        raise ToolInputError("当前未绑定 Ghidra workspace，无法按 program_id 自动读取字节；请直接传入 code_hex 与 arch")
    raw_pid, addr_str = validate_str(program_id, non_empty=True), validate_str(address, non_empty=True)
    validate_positive_int(length, minimum=1, maximum=max_length)
    eff_exec, eff_locks, eff_guard, eff_ctrl = _resolve_symexec_gate(
        workspace, executor=executor, program_locks=program_locks, program_guard=program_guard
    )
    if callable(resolver := getattr(workspace, "resolve_program_id", None)):
        pid = str(await _run_off_default_pool(eff_ctrl, resolver, raw_pid))
    else:
        pid = raw_pid
    addr_int = _parse_int_address(addr_str)
    mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
    mirror = await _run_off_default_pool(eff_ctrl, mirror_fn, pid) if callable(mirror_fn) else None
    mirrored = (
        await _run_off_default_pool(eff_ctrl, memory_cache.read_bytes_from_mirror, mirror, addr_str, length)
        if mirror is not None
        else None
    )
    has_jvm_get = callable(getattr(workspace, "get", None))
    if mirrored is not None and not need_arch:
        return mirrored[0], mirrored[1].hex(), None
    if mirrored is not None and need_arch and not has_jvm_get:
        detected_info = await _run_off_default_pool(
            eff_ctrl, lambda: _detect_arch_from_workspace(workspace, pid, resolved_addr=None, address_int=addr_int)
        )
        return mirrored[0], mirrored[1].hex(), detected_info

    if callable(eff_guard):
        await _run_off_default_pool(eff_ctrl, eff_guard, pid)
    if mirrored is None:
        await _run_off_default_pool(eff_ctrl, _assert_not_busy_for_fallback, workspace, pid)

    def _jvm_fetch() -> tuple[str, str, str | None]:
        delegated = (
            eff_locks.delegated_turn(pid, is_read=True)
            if (eff_locks is not None and hasattr(eff_locks, "delegated_turn"))
            else nullcontext()
        )
        with delegated:
            if callable(eff_guard):
                eff_guard(pid)
            resolved_addr = None
            if mirrored is not None:
                res_text, raw_data = mirrored
                if need_arch and has_jvm_get:
                    try:
                        resolved_addr = _address(workspace.get(pid), addr_str)
                    except Exception:
                        resolved_addr = None
            else:
                _assert_not_busy_for_fallback(workspace, pid)
                api = workspace.get(pid)
                resolved_addr = _address(api, addr_str)
                res_text, raw_data = str(resolved_addr), unsigned_bytes(api.getBytes(resolved_addr, length))
            det = _detect_arch_from_workspace(workspace, pid, resolved_addr=resolved_addr, address_int=addr_int) if need_arch else None
            return res_text, raw_data.hex(), det

    if eff_locks is not None and callable(acq := getattr(eff_locks, "acquire_read_async", None)) and callable(rel := getattr(eff_locks, "release_read", None)):
        await acq(pid)
        if eff_exec is not None and callable(sub := getattr(eff_exec, "submit", None)):
            try:
                future = sub(_jvm_fetch)
            except BaseException:
                rel(pid)
                raise
            future.add_done_callback(lambda _f: rel(pid))
            return await asyncio.wrap_future(future)
        if eff_exec is not None and callable(run_async_exec := getattr(eff_exec, "run", None)):
            try:
                exec_task = asyncio.ensure_future(run_async_exec(_jvm_fetch))
            except BaseException:
                rel(pid)
                raise
            exec_task.add_done_callback(lambda _t: rel(pid))
            return await asyncio.shield(exec_task)
        try:
            fallback_future = _submit_off_default_pool(eff_ctrl, _on_worker(_jvm_fetch))
        except BaseException:
            rel(pid)
            raise
        fallback_future.add_done_callback(lambda _f: rel(pid))
        return await asyncio.wrap_future(fallback_future)

    def _sync_fallback() -> tuple[str, str, str | None]:
        lock_ctx = (
            hold_read(pid)
            if (eff_locks is not None and callable(hold_read := getattr(eff_locks, "hold_read", None)))
            else nullcontext()
        )
        with lock_ctx:
            if eff_exec is not None and callable(run_sync := getattr(eff_exec, "run_sync", None)):
                return run_sync(_jvm_fetch)
            return _on_worker(_jvm_fetch)()

    return await _run_off_default_pool(eff_ctrl, _sync_fallback)


def _normalize_base_addr(raw: str | int | None) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0:
            raise ToolInputError("base_addr 不能为负数")
        return hex(raw)
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return None
        if ":" in cleaned and "::" not in cleaned:
            cleaned = cleaned.rpartition(":")[2].strip()
        if cleaned.lower().startswith("0x"):
            return cleaned.lower()
        return f"0x{cleaned.lower()}" if HEX_RE.fullmatch(cleaned) else cleaned
    raise ToolInputError("base_addr 必须是十六进制字符串或非负整数")


def _validate_bitwidth(raw: Any) -> int:
    if raw is None:
        return 64
    if isinstance(raw, bool) or not isinstance(raw, int) or raw not in _VALID_BITWIDTHS:
        raise ToolInputError("bitwidth 必须是 8、16、32 或 64")
    return raw


async def _resolve_code_and_arch_async(
    *,
    workspace: Any | None,
    program_id: str | None,
    address: str | None,
    length: int | None,
    merged: Mapping[str, Any],
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> tuple[str, str, str | None, bool]:
    raw_code_hex, raw_arch, raw_base = merged.get("code_hex"), merged.get("arch"), merged.get("base_addr")
    if raw_code_hex is not None:
        return validate_hex_string(raw_code_hex, max_bytes=_MAX_EXPLICIT_CODE_HEX_BYTES), _normalize_arch(raw_arch), _normalize_base_addr(raw_base), False
    if program_id and address:
        resolved_text, code_hex, detected_arch = await _read_program_bytes_and_arch_async(
            workspace,
            program_id,
            address,
            _DEFAULT_CODE_LENGTH if length is None else length,
            max_length=_MAX_CODE_LENGTH,
            need_arch=(raw_arch is None),
            executor=executor,
            program_locks=program_locks,
            program_guard=program_guard,
        )
        arch = _normalize_arch(raw_arch) if raw_arch is not None else detected_arch
        if arch is None:
            raise ToolInputError("无法从程序自动识别架构，请显式提供 args.arch（arm64|arm|thumb|x86_64|x86）")
        return code_hex, arch, _normalize_base_addr(raw_base if raw_base is not None else resolved_text), True
    raise ToolInputError("必须提供 (program_id + address) 或 (args.code_hex + args.arch)")


def _collect_state_inputs(merged: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("initial_regs", "concrete_state"):
        val = merged.get(key)
        if val is not None:
            if not isinstance(val, Mapping) or len(val) > _MAX_STATE_ENTRIES:
                raise ToolInputError("args.initial_regs/concrete_state 必须是合法的寄存器值对象")
            for rk, rv in val.items():
                if not isinstance(rk, str) or not rk.strip() or isinstance(rv, bool) or not isinstance(rv, (int, str)):
                    raise ToolInputError("args.initial_regs/concrete_state 键值类型无效")
            out[key] = dict(val)
    for key in ("initial_memory", "memory_writes"):
        val = merged.get(key)
        if val is None:
            continue
        if isinstance(val, Mapping) and len(val) <= _MAX_STATE_ENTRIES:
            out[key] = dict(val)
        elif isinstance(val, Sequence) and not isinstance(val, (str, bytes)) and len(val) <= _MAX_STATE_ENTRIES and all(isinstance(i, Mapping) for i in val):
            out[key] = [dict(i) for i in val]
        else:
            raise ToolInputError("args.initial_memory/memory_writes 格式无效或超过上限")
    return out


def _normalize_trace_input(trace: Any) -> Any:
    if isinstance(trace, Mapping):
        for wrap in ("trace", "instructions", "insns", "items"):
            inner = trace.get(wrap)
            if isinstance(inner, Sequence) and not isinstance(inner, (str, bytes)):
                trace = inner
                break
        else:
            return trace
    if not isinstance(trace, Sequence) or isinstance(trace, (str, bytes)):
        return trace
    out: list[Any] = []
    for item in trace:
        if not isinstance(item, Mapping):
            out.append(item)
            continue
        norm: dict[str, Any] = {}
        addr = item.get("address", item.get("pc", item.get("addr")))
        if addr is not None:
            norm["address"] = addr
        mnemonic, op_str = item.get("mnemonic"), item.get("op_str", item.get("operands"))
        if not (isinstance(mnemonic, str) and mnemonic.strip()):
            text = item.get("insn", item.get("disasm", item.get("text")))
            if isinstance(text, str) and text.strip():
                parts = text.strip().split(None, 1)
                mnemonic, op_str = parts[0], (parts[1] if len(parts) > 1 else "")
        if isinstance(mnemonic, str) and mnemonic.strip():
            norm["mnemonic"] = mnemonic.strip().lower()
        norm["op_str"] = op_str if isinstance(op_str, str) else ""
        bx = item.get("bytes_hex", item.get("bytes"))
        if isinstance(bx, str) and bx.strip():
            norm["bytes_hex"] = bx.strip()
        elif isinstance(item.get("size"), int) and not isinstance(item.get("size"), bool):
            norm["size"] = item["size"]
        out.append(norm)
    return out


def _validate_index_range(raw_range: Any) -> None:
    items = validate_sequence(raw_range, min_len=2, max_len=2)
    try:
        lo_v, hi_v = (int(str(x), 0) if isinstance(x, str) else x for x in items)
    except (TypeError, ValueError):
        raise ToolInputError("args.index_range 元素必须是整数") from None
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (lo_v, hi_v)) or hi_v < lo_v or (hi_v - lo_v + 1) > _MAX_INDEX_ENTRIES:
        raise ToolInputError("args.index_range 元素无效或条目数超过上限（最大 256）")


def _build_flip_branch_payload(merged: Mapping[str, Any]) -> dict[str, Any]:
    trace = validate_sequence(_normalize_trace_input(merged.get("trace")), min_len=1, max_len=_MAX_TRACE_INSNS)
    if merged.get("arch") is None:
        raise ToolInputError("flip_branch 必须提供 args.arch（arm64|arm|thumb|x86_64|x86）")
    arch = _normalize_arch(merged["arch"])
    payload: dict[str, Any] = {"trace": trace, "arch": arch}
    if merged.get("branch_address") is not None:
        payload["branch_address"] = _normalize_base_addr(merged["branch_address"])
    if merged.get("symbolic_regs") is not None:
        regs = validate_sequence(merged["symbolic_regs"], max_len=64)
        if not all(isinstance(r, str) and r.strip() for r in regs):
            raise ToolInputError("args.symbolic_regs 必须是寄存器名字符串列表（最多 64 个）")
        payload["symbolic_regs"] = [_validate_target_reg_for_arch(r, arch) for r in regs]
    if merged.get("symbolic_memory") is not None:
        total, norm_mem = 0, []
        for item in validate_sequence(merged["symbolic_memory"], max_len=64):
            if not isinstance(item, Mapping) or item.get("address") is None:
                raise ToolInputError("args.symbolic_memory 每项必须是含 address 的对象")
            size = validate_positive_int(item.get("size", 1), minimum=1, maximum=_MAX_FLIP_SYMBOLIC_MEM_BYTES)
            total += size
            if total > _MAX_FLIP_SYMBOLIC_MEM_BYTES:
                raise ToolInputError("args.symbolic_memory 总字节数超过上限（最大 256）")
            norm_mem.append({"address": _normalize_base_addr(item["address"]), "size": size})
        payload["symbolic_memory"] = norm_mem
    if not payload.get("symbolic_regs") and not payload.get("symbolic_memory"):
        raise ToolInputError("flip_branch 必须提供 args.symbolic_regs 或 args.symbolic_memory 至少一项")
    payload.update(_collect_state_inputs(merged))
    if merged.get("timeout_ms") is not None:
        payload["timeout_ms"] = int(merged["timeout_ms"])
    return payload


async def _dispatch_symexec_action(
    *,
    plugin: SymExecPlugin,
    workspace: Any | None = None,
    action: str,
    program_id: str | None = None,
    address: str | None = None,
    length: int | None = None,
    timeout_seconds: float | None = None,
    args: Mapping[str, Any] | None = None,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """统一分发 `sym_analyze` 与 `sym.*` 沙箱动作。"""
    clean_action, merged = validate_action_and_args(action, args, allowed=_SYMEXEC_ACTIONS)
    eff_program_id = program_id if program_id is not None else merged.get("program_id")
    eff_address = address if address is not None else merged.get("address")
    eff_length = length if length is not None else merged.get("length")
    eff_timeout = validate_timeout_seconds(
        timeout_seconds if timeout_seconds is not None else merged.get("timeout_seconds"),
        max_timeout=MAX_TIMEOUT_SECONDS,
    )

    if clean_action == "help":
        return build_help_payload(plugin, tool="sym_analyze", actions=_SYMEXEC_HELP_ACTIONS, sandbox_api=_SYMEXEC_SANDBOX_API_TEXT)
    if clean_action == "status":
        return await dispatch_plugin_status(plugin, timeout_seconds=eff_timeout, default_timeout=DEFAULT_HEALTH_TIMEOUT_SECONDS, flatten_stats=False)

    async def _resolve_code() -> tuple[str, str, str | None, bool]:
        return await _resolve_code_and_arch_async(
            workspace=workspace,
            program_id=eff_program_id,
            address=eff_address,
            length=eff_length,
            merged=merged,
            executor=executor,
            program_locks=program_locks,
            program_guard=program_guard,
        )

    if clean_action == "simplify_mba":
        payload: dict[str, Any] = {"expr": validate_str(merged.get("expr"), non_empty=True), "bitwidth": _validate_bitwidth(merged.get("bitwidth"))}
        if merged.get("vars") is not None:
            payload["vars"] = [str(v) for v in validate_sequence(merged["vars"])]
        if merged.get("timeout_ms") is not None:
            payload["timeout_ms"] = int(merged["timeout_ms"])
        return await plugin.run_job("simplify_mba", payload, timeout_seconds=eff_timeout)

    if clean_action in ("prove_opaque", "solve_path"):
        code_hex, arch, base_addr, auto_read = await _resolve_code()
        payload = {"code_hex": code_hex, "arch": arch, **({"base_addr": base_addr} if base_addr is not None else {})}
        copy_present(merged, payload, ("predicate_expr", "branch_addr", "timeout_ms") if clean_action == "prove_opaque" else ("symbolic_vars", "target_constraints", "concrete_state", "memory_writes", "timeout_ms"))
        if clean_action == "prove_opaque":
            payload.update(_collect_state_inputs(merged))
        res = await plugin.run_job(clean_action, payload, timeout_seconds=eff_timeout)
        if auto_read:
            res.setdefault("arch", arch)
            if base_addr is not None:
                res.setdefault("base_addr", base_addr)
        return res

    if clean_action == "slice_trace":
        payload = {"target_reg": validate_str(merged.get("target_reg"), non_empty=True)}
        trace = _normalize_trace_input(merged.get("trace"))
        if trace is not None:
            norm_trace = validate_sequence(trace, min_len=1, max_len=_MAX_TRACE_INSNS)
            eff_arch = _normalize_arch(merged["arch"]) if merged.get("arch") is not None else "arm64"
            _validate_target_reg_for_arch(payload["target_reg"], eff_arch)
            payload["trace"] = norm_trace
            if merged.get("arch") is not None:
                payload["arch"] = eff_arch
        else:
            code_hex, arch, base_addr, _ = await _resolve_code()
            _validate_target_reg_for_arch(payload["target_reg"], arch)
            payload.update({"code_hex": code_hex, "arch": arch, **({"base_addr": base_addr} if base_addr is not None else {})})
        if merged.get("max_insns") is not None:
            payload["max_insns"] = validate_positive_int(merged["max_insns"], minimum=1, maximum=_MAX_TRACE_INSNS)
        payload.update(_collect_state_inputs(merged))
        if merged.get("timeout_ms") is not None:
            payload["timeout_ms"] = int(merged["timeout_ms"])
        res = await plugin.run_job("slice_trace", payload, timeout_seconds=eff_timeout)
        if isinstance(res, dict):
            res.setdefault("mode", "linear_window")
            res.setdefault("length_unit", "bytes")
        return res

    if clean_action == "solve_indirect":
        target_reg = validate_str(merged.get("target_reg"), non_empty=True)
        code_hex, arch, base_addr, auto_read = await _resolve_code()
        _validate_target_reg_for_arch(target_reg, arch)
        payload = {"code_hex": code_hex, "arch": arch, "target_reg": target_reg, **({"base_addr": base_addr} if base_addr is not None else {})}
        if merged.get("table_hex") is not None:
            payload["table_hex"] = validate_hex_string(merged["table_hex"], max_bytes=_MAX_TABLE_SIZE)
            if merged.get("table_base") is not None:
                payload["table_base"] = _normalize_base_addr(merged["table_base"])
        elif merged.get("table_address") is not None:
            if not eff_program_id or merged.get("table_size") is None:
                raise ToolInputError("使用 args.table_address 自动读取跳转表时必须提供 program_id 与 args.table_size")
            resolved_taddr, table_hex, _ = await _read_program_bytes_and_arch_async(
                workspace,
                eff_program_id,
                str(merged["table_address"]),
                merged["table_size"],
                max_length=_MAX_TABLE_SIZE,
                need_arch=False,
                executor=executor,
                program_locks=program_locks,
                program_guard=program_guard,
            )
            payload.update({"table_hex": table_hex, "table_base": _normalize_base_addr(merged["table_base"] if merged.get("table_base") is not None else resolved_taddr)})
        elif merged.get("table_base") is not None:
            payload["table_base"] = _normalize_base_addr(merged["table_base"])
        if merged.get("index_range") is not None:
            _validate_index_range(merged["index_range"])
        copy_present(merged, payload, ("index_reg", "index_range", "entry_size", "signed", "concrete_state", "timeout_ms"))
        res = await plugin.run_job("solve_indirect", payload, timeout_seconds=eff_timeout)
        if isinstance(res, dict) and res.get("truncated"):
            res.update({"complete": False, "exhaustive": False, "proved_complete": False})
        if auto_read:
            res.setdefault("arch", arch)
            if base_addr is not None:
                res.setdefault("base_addr", base_addr)
        return res

    if clean_action == "flip_branch":
        return await plugin.run_job("flip_branch", _build_flip_branch_payload(merged), timeout_seconds=eff_timeout)

    if clean_action == "solve_constraints":
        constraints = validate_sequence(merged.get("constraints"), min_len=1)
        payload = {"constraints": [str(c) for c in constraints], "bitwidth": _validate_bitwidth(merged.get("bitwidth")), "max_solutions": validate_positive_int(merged.get("max_solutions", 1), minimum=1, maximum=_MAX_SOLUTIONS)}
        if merged.get("vars") is not None:
            raw_vars = merged["vars"]
            if isinstance(raw_vars, Mapping):
                payload["vars"] = dict(raw_vars)
            elif isinstance(raw_vars, Sequence) and not isinstance(raw_vars, (str, bytes)):
                payload["vars"] = [str(v) for v in raw_vars]
            else:
                raise ToolInputError("args.vars 必须是变量名列表或 {变量名: 位宽} 映射")
        if merged.get("timeout_ms") is not None:
            payload["timeout_ms"] = int(merged["timeout_ms"])
        return await plugin.run_job("solve_constraints", payload, timeout_seconds=eff_timeout)

    raise ToolInputError("不支持的 sym_analyze action")


_SYM_SANDBOX_METHODS: dict[str, Any] = {
    "simplify_mba": (("expr",), ("expr",), {"bitwidth": 64}),
    "prove_opaque": ("program_id", "address"),
    "solve_path": ("program_id", "address"),
    "slice_trace": (("target_reg",), ("target_reg",), {}),
    "solve_indirect": ("program_id", "address"),
    "solve_constraints": (("constraints",), ("constraints",), {"bitwidth": 64, "max_solutions": 1}),
    "flip_branch": (("trace", "arch"), ("trace", "arch"), {}),
    "status": (),
    "help": (),
}


def build_sym_sandbox_api(
    plugin: SymExecPlugin,
    workspace: Any | None = None,
    *,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `sym.*` 方法字典（运行于 SymExec 专属事件循环）。"""
    return build_sandbox_api(
        run_on_loop=run_coro_on_symexec_loop,
        dispatcher=_dispatch_symexec_action,
        fixed_kwargs={
            "plugin": plugin,
            "workspace": workspace,
            "executor": executor,
            "program_locks": program_locks,
            "program_guard": program_guard,
        },
        top_level_keys=frozenset({"program_id", "address", "length", "timeout_seconds"}),
        method_specs=_SYM_SANDBOX_METHODS,
    )


def register_symexec_plugin_tools(
    registry: ToolRegistry,
    *,
    plugin: SymExecPlugin,
    workspace: Any | None = None,
    executor: Any | None = None,
    program_locks: Any | None = None,
    program_guard: Callable[[str], None] | None = None,
) -> None:
    """将可选 `sym_analyze` 工具注册到 group='symexec'（仅显式启用时挂载）。"""

    async def sym_analyze(
        action: str,
        program_id: str | None = None,
        address: str | None = None,
        length: int | None = None,
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_symexec_action(
            plugin=plugin, workspace=workspace, action=action,
            program_id=program_id, address=address, length=length,
            timeout_seconds=timeout_seconds, args=args,
            executor=executor, program_locks=program_locks, program_guard=program_guard,
        )

    register_plugin_tool(
        registry,
        name="sym_analyze",
        group="symexec",
        description=(
            "输入输出与副作用：可选 SymExec (Z3+Capstone+SymPy) 有界符号执行与反混淆侧车工具（只读、隔离 UDS worker 池，"
            "支持传入 program_id+address 自动读取 Ghidra 字节与检测架构 arm64/arm/thumb/x86_64/x86）；"
            "按 action 分发：simplify_mba（MBA 化简与 Z3 等价性证明）、prove_opaque（不透明谓词证明）、"
            "solve_path（路径约束求解并输出 witness）、slice_trace（指令追踪后向切片）、"
            "solve_indirect（算术间接跳转目标解析，支持自动读取 Ghidra 跳转表）、"
            "solve_constraints（通用 Z3 BitVec 求解）、status、help。\n"
            "何时使用：面对 MBA 混淆、不透明谓词、算术间接跳转、分支条件逆推或指令切片时直接调用；"
            "亦可在 ghidra_exec 中直接调用只读同步接口 sym.*。"
        ),
        handler=sym_analyze,
    )


__all__ = ["_dispatch_symexec_action", "build_sym_sandbox_api", "register_symexec_plugin_tools"]
