"""可选 SymExec (Z3+Capstone+SymPy) 有界符号执行与反混淆插件工具注册（group="symexec"，仅显式启用后挂载）。

支持 action（单工具 `sym_analyze` 渐进式披露）：
- `simplify_mba`：MBA（Mixed Boolean-Arithmetic）表达式化简与 Z3 SMT 等价性证明
- `prove_opaque`：不透明谓词证明（支持直接传入 `program_id` + `address` 自动读取字节与架构）
- `solve_path`：有界路径约束求解并生成可直接用于 `emulate(action="call")` 的具体 witness
- `slice_trace`：对指令追踪或机器码片段按目标寄存器进行后向切片与 MBA 化简
- `solve_indirect`：算术间接跳转目标解析（支持从 Ghidra 内存自动读取指令块与跳转表）
- `solve_constraints`：通用有界 Z3 BitVec 约束求解
- `status`：并发探测全部 SymExec UDS worker 健康状态、忙碌态、断路器与 P95 延迟
- `help`：返回全部 action 的完整参数 schema 与可直接复制使用的示例
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
import re
from typing import Any

from mcp.types import ToolAnnotations

from .. import memory_cache
from ..registry import ToolDefinition, ToolRegistry
from ..symexec_plugin import (
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    SymExecPlugin,
    run_coro_on_symexec_loop,
)
from .navigation import (
    ToolInputError,
    _address,
    _assert_not_busy_for_fallback,
    unsigned_bytes,
)

_SYMEXEC_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
)

_SYMEXEC_ACTIONS = frozenset(
    {
        "simplify_mba",
        "prove_opaque",
        "solve_path",
        "slice_trace",
        "solve_indirect",
        "solve_constraints",
        "flip_branch",
        "status",
        "help",
    }
)

_SUPPORTED_ARCHES = frozenset({"arm64", "arm", "thumb", "x86_64", "x86"})
_ARCH_ALIASES: dict[str, str] = {
    "aarch64": "arm64",
    "arm64-v8a": "arm64",
    "arm64e": "arm64",
    "arm32": "arm",
    "armv7": "arm",
    "armv7a": "arm",
    "armeabi": "arm",
    "armeabi-v7a": "arm",
    "thumb2": "thumb",
    "amd64": "x86_64",
    "x64": "x86_64",
    "x86-64": "x86_64",
    "i386": "x86",
    "i686": "x86",
    "x86_32": "x86",
    "x86-32": "x86",
}
_VALID_BITWIDTHS = frozenset({8, 16, 32, 64})
_DEFAULT_CODE_LENGTH = 64
_MAX_CODE_LENGTH = 1024
_MAX_EXPLICIT_CODE_HEX_BYTES = 4096
_MAX_TABLE_SIZE = 65536
_MAX_INDEX_ENTRIES = 256  # keep in sync with sidecar engine MAX_INDEX_ENTRIES
_MAX_FLIP_SYMBOLIC_MEM_BYTES = 256
_MAX_SOLUTIONS = 16
_MAX_TRACE_INSNS = 2048
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


_ARM32_REG_ALIASES = frozenset({"sp", "lr", "pc", "fp", "ip", "sb", "sl"})
_X86_64_REGS = frozenset(
    {
        "rax", "eax", "ax", "al", "ah",
        "rbx", "ebx", "bx", "bl", "bh",
        "rcx", "ecx", "cx", "cl", "ch",
        "rdx", "edx", "dx", "dl", "dh",
        "rsi", "esi", "si", "sil",
        "rdi", "edi", "di", "dil",
        "rbp", "ebp", "bp", "bpl",
        "rsp", "esp", "sp", "spl",
        "rip", "eip",
        *(f"r{i}" for i in range(8, 16)),
        *(f"r{i}d" for i in range(8, 16)),
        *(f"r{i}w" for i in range(8, 16)),
        *(f"r{i}b" for i in range(8, 16)),
    }
)
_X86_32_REGS = frozenset(
    {
        "eax", "ax", "al", "ah",
        "ebx", "bx", "bl", "bh",
        "ecx", "cx", "cl", "ch",
        "edx", "dx", "dl", "dh",
        "esi", "si",
        "edi", "di",
        "ebp", "bp",
        "esp", "sp",
        "eip",
    }
)


def _is_supported_reg_for_arch(name: str, arch: str) -> bool:
    r = name.strip().lower()
    if not r:
        return False
    if arch == "arm64":
        if r in ("xzr", "wzr", "sp", "wsp", "lr", "fp", "pc"):
            return True
        if len(r) >= 2 and r[0] in ("x", "w") and r[1:].isdigit():
            return 0 <= int(r[1:]) <= 30
        return False
    if arch in ("arm", "thumb"):
        if r in _ARM32_REG_ALIASES:
            return True
        if len(r) >= 2 and r[0] == "r" and r[1:].isdigit():
            return 0 <= int(r[1:]) <= 15
        return False
    if arch == "x86_64":
        return r in _X86_64_REGS
    if arch == "x86":
        return r in _X86_32_REGS
    return False


def _validate_target_reg_for_arch(target_reg: str, arch: str) -> str:
    value = target_reg.strip()
    requested = arch
    if not _is_supported_reg_for_arch(value, requested):
        raise ToolInputError(
            f"不支持的 target_reg '{value}'（arch='{requested}'）；请提供该架构支持的标量通用寄存器"
        )
    return value


def _normalize_arch(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("arch 必须是 arm64、arm、thumb、x86_64 或 x86")
    lowered = raw.strip().lower()
    canonical = _ARCH_ALIASES.get(lowered, lowered)
    if canonical not in _SUPPORTED_ARCHES:
        raise ToolInputError("arch 必须是 arm64、arm、thumb、x86_64 或 x86")
    return canonical


def _normalize_hex_bytes(raw: Any, *, max_bytes: int, field_label: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("机器码或内存字节 hex 不能为空")
    cleaned = re.sub(r"[\s_]+", "", raw.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0 or not _HEX_RE.fullmatch(cleaned):
        raise ToolInputError("提供的十六进制字节串格式无效（须为偶数位合法十六进制字符）")
    byte_len = len(cleaned) // 2
    if byte_len > max_bytes:
        if field_label == "table_hex":
            raise ToolInputError("table_hex 长度超过上限（最大 65536 字节）")
        raise ToolInputError("code_hex 长度超过上限（最大 4096 字节）")
    return cleaned.lower()


def _parse_int_address(address: str | int | None) -> int | None:
    if isinstance(address, int) and not isinstance(address, bool):
        return address
    if not isinstance(address, str):
        return None
    raw = address.strip()
    if not raw:
        return None
    if ":" in raw and "::" not in raw:
        raw = raw.rpartition(":")[2].strip()
    try:
        if raw.lower().startswith("0x"):
            return int(raw, 16)
        return int(raw, 16)
    except ValueError:
        return None


def _arch_from_language_string(lang_str: str, *, thumb_hint: bool = False) -> str | None:
    upper = lang_str.strip().upper()
    if not upper:
        return None
    if "AARCH64" in upper or "ARM64" in upper:
        return "arm64"
    if upper.startswith("ARM:") or ":ARM:" in upper or upper == "ARM":
        if ":64:" in upper:
            return "arm64"
        return "thumb" if thumb_hint else "arm"
    if upper.startswith("X86:") or "X86_64" in upper or "AMD64" in upper or upper == "X86":
        if ":64:" in upper or "X86_64" in upper or "AMD64" in upper:
            return "x86_64"
        return "x86"
    return None


def _is_thumb_at_address(program: Any, resolved_addr: Any, address_int: int | None) -> bool:
    if address_int is not None and (address_int & 1) == 1:
        return True
    if program is None or resolved_addr is None:
        return False
    get_ctx = getattr(program, "getProgramContext", None)
    if not callable(get_ctx):
        return False
    try:
        ctx = get_ctx()
        if ctx is None:
            return False
        tmode_reg = ctx.getRegister("TMode")
        if tmode_reg is None:
            return False
        val = ctx.getValue(tmode_reg, resolved_addr, False)
        return val is not None and int(val) == 1
    except Exception:
        return False


def _detect_arch_from_program(
    program: Any,
    *,
    resolved_addr: Any = None,
    address_int: int | None = None,
) -> str | None:
    if program is None:
        return None
    thumb_hint = _is_thumb_at_address(program, resolved_addr, address_int)

    get_lang_id = getattr(program, "getLanguageID", None)
    if callable(get_lang_id):
        try:
            lang_id = str(get_lang_id() or "")
            detected = _arch_from_language_string(lang_id, thumb_hint=thumb_hint)
            if detected is not None:
                return detected
        except Exception:
            pass

    get_lang = getattr(program, "getLanguage", None)
    if callable(get_lang):
        try:
            lang = get_lang()
            if lang is not None:
                lang_id_fn = getattr(lang, "getLanguageID", None)
                if callable(lang_id_fn):
                    detected = _arch_from_language_string(str(lang_id_fn() or ""), thumb_hint=thumb_hint)
                    if detected is not None:
                        return detected
                proc_fn = getattr(lang, "getProcessor", None)
                proc = str(proc_fn() or "").upper() if callable(proc_fn) else ""
                ptr_fn = getattr(program, "getDefaultPointerSize", None)
                ptr_size = int(ptr_fn()) if callable(ptr_fn) else 0
                if "AARCH64" in proc or "ARM64" in proc:
                    return "arm64"
                if "ARM" in proc:
                    if ptr_size == 8:
                        return "arm64"
                    return "thumb" if thumb_hint else "arm"
                if "X86" in proc:
                    return "x86_64" if ptr_size == 8 else "x86"
        except Exception:
            pass
    return None


def _detect_arch_from_workspace(
    workspace: Any,
    program_id: str,
    *,
    resolved_addr: Any = None,
    address_int: int | None = None,
) -> str | None:
    thumb_hint = address_int is not None and (address_int & 1) == 1

    # 1. 优先通过已打开会话的 Program 对象检测（含精确 TMode 上下文）
    get_fn = getattr(workspace, "get", None)
    if callable(get_fn):
        try:
            api = get_fn(program_id)
            get_prog = getattr(api, "getCurrentProgram", None)
            program = get_prog() if callable(get_prog) else None
            detected = _detect_arch_from_program(
                program,
                resolved_addr=resolved_addr,
                address_int=address_int,
            )
            if detected is not None:
                return detected
        except Exception:
            pass

    # 2. 回退：检查 workspace.info(program_id) 中的 language / language_id 字段
    info_fn = getattr(workspace, "info", None)
    if callable(info_fn):
        try:
            info = info_fn(program_id)
            if isinstance(info, Mapping):
                lang = str(info.get("language") or info.get("language_id") or "")
                detected = _arch_from_language_string(lang, thumb_hint=thumb_hint)
                if detected is not None:
                    return detected
        except Exception:
            pass

    return None


def _read_program_bytes_and_arch(
    workspace: Any | None,
    program_id: str,
    address: str,
    length: int,
    *,
    max_length: int = _MAX_CODE_LENGTH,
    need_arch: bool = True,
) -> tuple[str, str, str | None]:
    """从 Ghidra workspace 读取指定地址范围字节（优先零锁 mmap 镜像），并自动检测架构。"""

    if workspace is None:
        raise ToolInputError("当前未绑定 Ghidra workspace，无法按 program_id 自动读取字节；请直接传入 code_hex 与 arch")
    if not isinstance(program_id, str) or not program_id.strip():
        raise ToolInputError("program_id 不能为空")
    if not isinstance(address, str) or not address.strip():
        raise ToolInputError("address 不能为空")
    if isinstance(length, bool) or not isinstance(length, int) or not (1 <= length <= max_length):
        if max_length == _MAX_TABLE_SIZE:
            raise ToolInputError("table_size 必须是 1 到 65536 之间的整数")
        raise ToolInputError("length 必须是 1 到 1024 之间的整数")

    pid = program_id.strip()
    addr_str = address.strip()
    addr_int = _parse_int_address(addr_str)
    resolved_addr: Any = None
    resolved_text: str
    data: bytes

    existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
    mirror = existing_mirror_fn(pid) if callable(existing_mirror_fn) else None
    mirrored = (
        memory_cache.read_bytes_from_mirror(mirror, addr_str, length)
        if mirror is not None
        else None
    )
    if mirrored is not None:
        resolved_text, data = mirrored
    else:
        _assert_not_busy_for_fallback(workspace, pid)
        api = workspace.get(pid)
        resolved_addr = _address(api, addr_str)
        resolved_text = str(resolved_addr)
        data = unsigned_bytes(api.getBytes(resolved_addr, length))

    detected_arch: str | None = None
    if need_arch:
        detected_arch = _detect_arch_from_workspace(
            workspace,
            pid,
            resolved_addr=resolved_addr,
            address_int=addr_int,
        )

    return resolved_text, data.hex(), detected_arch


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
        if _HEX_RE.fullmatch(cleaned):
            return f"0x{cleaned.lower()}"
        return cleaned
    raise ToolInputError("base_addr 必须是十六进制字符串或非负整数")


def _validate_bitwidth(raw: Any) -> int:
    if raw is None:
        return 64
    if isinstance(raw, bool) or not isinstance(raw, int) or raw not in _VALID_BITWIDTHS:
        raise ToolInputError("bitwidth 必须是 8、16、32 或 64")
    return raw


def _validate_timeout_seconds(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ToolInputError("timeout_seconds 必须是正数")
    val = float(raw)
    if val <= 0.0:
        raise ToolInputError("timeout_seconds 必须大于 0")
    return min(val, MAX_TIMEOUT_SECONDS)


def _build_help_payload(plugin: SymExecPlugin) -> dict[str, Any]:
    return {
        "ok": True,
        "tool": "sym_analyze",
        "action": "help",
        "status": plugin.stats(),
        "actions": {
            "simplify_mba": {
                "summary": "化简 Mixed Boolean-Arithmetic (MBA) 混淆表达式并用 Z3 SMT 证明等价性。",
                "required": ["args.expr"],
                "optional": ["args.bitwidth(8|16|32|64, 默认 64)", "args.vars(list[str])", "args.timeout_ms"],
                "example": {
                    "action": "simplify_mba",
                    "args": {
                        "expr": "(x ^ y) + 2 * (x & y)",
                        "bitwidth": 64,
                        "vars": ["x", "y"],
                    },
                },
            },
            "prove_opaque": {
                "summary": "对机器码块执行有界符号执行，用 Z3 证明分支谓词属于 ALWAYS_TAKEN / NEVER_TAKEN / INPUT_DEPENDENT。",
                "required": ["(program_id + address) OR (args.code_hex + args.arch)"],
                "optional": [
                    "length(1..1024, 默认 64)",
                    "args.base_addr",
                    "args.predicate_expr",
                    "args.branch_addr",
                    "args.concrete_state",
                    "args.memory_writes",
                    "args.timeout_ms",
                ],
                "example": {
                    "action": "prove_opaque",
                    "program_id": "prog_abc",
                    "address": "0x401000",
                    "length": 64,
                },
            },
            "solve_path": {
                "summary": "对指定代码块执行有界符号执行，按 target_constraints 求解输入寄存器 witness（可直接回灌 emulate）。",
                "required": ["(program_id + address) OR (args.code_hex + args.arch)"],
                "optional": [
                    "length(1..1024, 默认 64)",
                    "args.base_addr",
                    "args.symbolic_vars(list[str])",
                    "args.target_constraints(list[str|dict])",
                    "args.concrete_state(dict)",
                    "args.timeout_ms",
                ],
                "example": {
                    "action": "solve_path",
                    "program_id": "prog_abc",
                    "address": "0x401200",
                    "length": 128,
                    "args": {
                        "symbolic_vars": ["x0", "x1"],
                        "target_constraints": ["x0 == 0x1337"],
                    },
                },
            },
            "slice_trace": {
                "summary": "对指令追踪列表或代码块针对 target_reg 做后向依赖切片并尝试 MBA 化简。",
                "required": ["args.target_reg", "(args.trace) OR (program_id + address) OR (args.code_hex + args.arch)"],
                "optional": ["length(1..1024, 默认 64)", "args.max_insns(默认 512, 上限 2048)", "args.base_addr"],
                "example": {
                    "action": "slice_trace",
                    "args": {
                        "target_reg": "x0",
                        "trace": [
                            {"address": "0x1000", "mnemonic": "eor", "op_str": "x2, x0, x1"},
                            {"address": "0x1004", "mnemonic": "and", "op_str": "x3, x0, x1"},
                            {"address": "0x1008", "mnemonic": "add", "op_str": "x0, x2, x3, lsl #1"},
                        ],
                    },
                },
            },
            "solve_indirect": {
                "summary": "对算术间接跳转（如 jump table + 位运算混淆）在有界索引域内求解全部目标地址。",
                "required": ["(program_id + address) OR (args.code_hex + args.arch)", "args.target_reg"],
                "optional": [
                    "length(1..1024, 默认 64)",
                    "args.table_address + args.table_size(1..65536, 与 program_id 联动自动读取 Ghidra 内存)",
                    "args.table_hex",
                    "args.table_base",
                    "args.entry_size(4|8)",
                    "args.signed(bool)",
                    "args.index_reg",
                    "args.index_range([min, max])",
                    "args.concrete_state",
                    "args.base_addr",
                ],
                "example": {
                    "action": "solve_indirect",
                    "program_id": "prog_abc",
                    "address": "0x402000",
                    "length": 64,
                    "args": {
                        "target_reg": "x14",
                        "index_reg": "w8",
                        "index_range": [0, 15],
                        "table_address": "0x410000",
                        "table_size": 64,
                        "entry_size": 4,
                        "signed": True,
                    },
                },
            },
            "flip_branch": {
                "summary": "单路径 concolic 分支翻转：符号重放具体 trace（含 unidbg trace），取反指定条件分支并用 Z3 求使其翻转的寄存器/内存输入。",
                "required": ["args.trace", "args.arch", "args.symbolic_regs OR args.symbolic_memory"],
                "optional": [
                    "args.branch_address(默认 trace 中最后一个条件分支)",
                    "args.symbolic_memory([{address,size}])",
                    "args.initial_regs",
                    "args.initial_memory",
                ],
                "returns": "status(sat|unsat|no_branch|timeout), model_regs, model_memory, suggested_pre_state",
                "example": {
                    "action": "flip_branch",
                    "args": {
                        "arch": "arm64",
                        "trace": [
                            {"address": "0x1000", "mnemonic": "ldrb", "op_str": "w8, [x0]"},
                            {"address": "0x1004", "mnemonic": "cbz", "op_str": "w8, #0x1010"},
                            {"address": "0x1010", "mnemonic": "ret", "op_str": ""},
                        ],
                        "initial_regs": {"x0": "0x2000"},
                        "symbolic_memory": [{"address": "0x2000", "size": 1}],
                    },
                },
            },
            "solve_constraints": {
                "summary": "通用有界 Z3 BitVec 约束求解器（支持 +, -, *, /, %, &, |, ^, ~, <<, >>, udiv, urem, ashr, lshr, ult/ule/ugt/uge, zext, sext, extract）。",
                "required": ["args.constraints(list[str])"],
                "optional": ["args.vars(dict[str,int]|list[str])", "args.bitwidth(8|16|32|64, 默认 64)", "args.max_solutions(1..16, 默认 1)"],
                "example": {
                    "action": "solve_constraints",
                    "args": {
                        "vars": {"x": 32, "y": 32},
                        "constraints": ["(x ^ y) == 0xdeadbeef", "(x + y) == 0x12345678"],
                        "max_solutions": 1,
                    },
                },
            },
            "status": {
                "summary": "探测 SymExec UDS worker 池健康状态、忙碌状态、断路器与 P95 延迟。",
                "required": [],
                "optional": ["timeout_seconds"],
                "example": {"action": "status"},
            },
            "help": {
                "summary": "返回 sym_analyze 全部 action 的 schema 说明与示例。",
                "required": [],
                "optional": [],
                "example": {"action": "help"},
            },
        },
        "sandbox_api": (
            "在 ghidra_exec 中可直接调用同步只读接口：sym.simplify_mba(...)、sym.prove_opaque(...)、"
            "sym.solve_path(...)、sym.slice_trace(...)、sym.solve_indirect(...)、"
            "sym.solve_constraints(...)、sym.status()。"
        ),
    }


def _resolve_code_and_arch(
    *,
    workspace: Any | None,
    program_id: str | None,
    address: str | None,
    length: int | None,
    merged: Mapping[str, Any],
) -> tuple[str, str, str | None, bool]:
    """解析 (code_hex, arch, base_addr, auto_read_used)。"""

    raw_code_hex = merged.get("code_hex")
    raw_arch = merged.get("arch")
    raw_base_addr = merged.get("base_addr")

    if raw_code_hex is not None:
        code_hex = _normalize_hex_bytes(
            raw_code_hex,
            max_bytes=_MAX_EXPLICIT_CODE_HEX_BYTES,
            field_label="code_hex",
        )
        arch = _normalize_arch(raw_arch)
        base_addr = _normalize_base_addr(raw_base_addr)
        return code_hex, arch, base_addr, False

    if program_id and address:
        eff_length = _DEFAULT_CODE_LENGTH if length is None else length
        resolved_text, code_hex, detected_arch = _read_program_bytes_and_arch(
            workspace,
            program_id,
            address,
            eff_length,
            max_length=_MAX_CODE_LENGTH,
            need_arch=(raw_arch is None),
        )
        if raw_arch is not None:
            arch = _normalize_arch(raw_arch)
        elif detected_arch is not None:
            arch = detected_arch
        else:
            raise ToolInputError("无法从程序自动识别架构，请显式提供 args.arch（arm64|arm|thumb|x86_64|x86）")
        base_addr = _normalize_base_addr(raw_base_addr if raw_base_addr is not None else resolved_text)
        return code_hex, arch, base_addr, True

    raise ToolInputError("必须提供 (program_id + address) 或 (args.code_hex + args.arch)")


_STATE_REG_KEYS = ("initial_regs", "concrete_state")
_STATE_MEM_KEYS = ("initial_memory", "memory_writes")
_MAX_STATE_ENTRIES = 4096


def _collect_state_inputs(merged: Mapping[str, Any]) -> dict[str, Any]:
    """校验并透传 initial_regs / concrete_state / initial_memory / memory_writes。"""
    out: dict[str, Any] = {}
    for key in _STATE_REG_KEYS:
        val = merged.get(key)
        if val is None:
            continue
        if not isinstance(val, Mapping):
            raise ToolInputError("args.initial_regs/concrete_state 必须是 寄存器名 -> 值 的对象")
        if len(val) > _MAX_STATE_ENTRIES:
            raise ToolInputError("args 初始状态条目数超过上限（最大 4096）")
        for rk, rv in val.items():
            if not isinstance(rk, str) or not rk.strip():
                raise ToolInputError("args.initial_regs/concrete_state 的键必须是非空寄存器名")
            if isinstance(rv, bool) or not isinstance(rv, (int, str)):
                raise ToolInputError("args.initial_regs/concrete_state 的值必须是整数或十六进制字符串")
        out[key] = dict(val)
    for key in _STATE_MEM_KEYS:
        val = merged.get(key)
        if val is None:
            continue
        if isinstance(val, Mapping):
            if len(val) > _MAX_STATE_ENTRIES:
                raise ToolInputError("args 初始状态条目数超过上限（最大 4096）")
            out[key] = dict(val)
        elif isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            if len(val) > _MAX_STATE_ENTRIES:
                raise ToolInputError("args 初始状态条目数超过上限（最大 4096）")
            if not all(isinstance(item, Mapping) for item in val):
                raise ToolInputError("args.initial_memory/memory_writes 列表项必须是对象")
            out[key] = [dict(item) for item in val]
        else:
            raise ToolInputError("args.initial_memory/memory_writes 必须是对象或对象列表")
    return out


def _normalize_trace_input(trace: Any) -> Any:
    """接受 unidbg(action='trace') 输出并归一化为 symexec 指令字典列表。

    支持: {address|pc|addr, mnemonic, op_str} / {pc, insn:"mov x0, #1"} / 包裹在
    {"trace"|"instructions"|"insns"|"items": [...]} 中的列表。
    """
    if trace is None:
        return None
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
        mnemonic = item.get("mnemonic")
        op_str = item.get("op_str", item.get("operands"))
        if not (isinstance(mnemonic, str) and mnemonic.strip()):
            text = item.get("insn", item.get("disasm", item.get("text")))
            if isinstance(text, str) and text.strip():
                parts = text.strip().split(None, 1)
                mnemonic = parts[0]
                op_str = parts[1] if len(parts) > 1 else ""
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
) -> dict[str, Any]:
    """统一分发 `sym_analyze` 与 `sym.*` 沙箱动作。"""

    if not isinstance(action, str) or not action.strip():
        raise ToolInputError("action 不能为空；支持 simplify_mba、prove_opaque、solve_path、slice_trace、solve_indirect、solve_constraints、flip_branch、status、help")
    clean_action = action.strip().lower()
    if clean_action not in _SYMEXEC_ACTIONS:
        raise ToolInputError("不支持的 sym_analyze action；请调用 sym_analyze(action='help') 查看支持列表")

    if args is not None and not isinstance(args, Mapping):
        raise ToolInputError("args 必须是 JSON 对象")
    merged: dict[str, Any] = dict(args) if args else {}

    eff_program_id = program_id if program_id is not None else merged.get("program_id")
    eff_address = address if address is not None else merged.get("address")
    eff_length = length if length is not None else merged.get("length")
    eff_timeout = _validate_timeout_seconds(
        timeout_seconds if timeout_seconds is not None else merged.get("timeout_seconds")
    )

    if clean_action == "help":
        return _build_help_payload(plugin)

    if clean_action == "status":
        probe_timeout = eff_timeout if eff_timeout is not None else DEFAULT_HEALTH_TIMEOUT_SECONDS
        health = await plugin.health_check(timeout_seconds=probe_timeout)
        return {
            "ok": True,
            "action": "status",
            "stats": health["stats"],
            "workers": health["workers"],
        }

    if clean_action == "simplify_mba":
        expr = merged.get("expr")
        if not isinstance(expr, str) or not expr.strip():
            raise ToolInputError("simplify_mba 必须提供非空字符串 args.expr")
        bitwidth = _validate_bitwidth(merged.get("bitwidth"))
        payload: dict[str, Any] = {
            "expr": expr.strip(),
            "bitwidth": bitwidth,
        }
        if merged.get("vars") is not None:
            raw_vars = merged["vars"]
            if not isinstance(raw_vars, Sequence) or isinstance(raw_vars, (str, bytes)):
                raise ToolInputError("args.vars 必须是变量名列表")
            payload["vars"] = [str(v) for v in raw_vars]
        if merged.get("timeout_ms") is not None:
            payload["timeout_ms"] = int(merged["timeout_ms"])
        return await plugin.run_job("simplify_mba", payload, timeout_seconds=eff_timeout)

    if clean_action == "prove_opaque":
        code_hex, arch, base_addr, auto_read = await asyncio.to_thread(
            _resolve_code_and_arch,
            workspace=workspace,
            program_id=eff_program_id,
            address=eff_address,
            length=eff_length,
            merged=merged,
        )
        payload = {
            "code_hex": code_hex,
            "arch": arch,
        }
        if base_addr is not None:
            payload["base_addr"] = base_addr
        for opt_key in ("predicate_expr", "branch_addr", "timeout_ms"):
            if merged.get(opt_key) is not None:
                payload[opt_key] = merged[opt_key]
        payload.update(_collect_state_inputs(merged))
        res = await plugin.run_job("prove_opaque", payload, timeout_seconds=eff_timeout)
        if auto_read:
            res.setdefault("arch", arch)
            if base_addr is not None:
                res.setdefault("base_addr", base_addr)
        return res

    if clean_action == "solve_path":
        code_hex, arch, base_addr, auto_read = await asyncio.to_thread(
            _resolve_code_and_arch,
            workspace=workspace,
            program_id=eff_program_id,
            address=eff_address,
            length=eff_length,
            merged=merged,
        )
        payload = {
            "code_hex": code_hex,
            "arch": arch,
        }
        if base_addr is not None:
            payload["base_addr"] = base_addr
        for opt_key in ("symbolic_vars", "target_constraints", "concrete_state", "memory_writes", "timeout_ms"):
            if merged.get(opt_key) is not None:
                payload[opt_key] = merged[opt_key]
        res = await plugin.run_job("solve_path", payload, timeout_seconds=eff_timeout)
        if auto_read:
            res.setdefault("arch", arch)
            if base_addr is not None:
                res.setdefault("base_addr", base_addr)
        return res

    if clean_action == "slice_trace":
        target_reg = merged.get("target_reg")
        if not isinstance(target_reg, str) or not target_reg.strip():
            raise ToolInputError("slice_trace 必须提供非空字符串 args.target_reg")
        payload: dict[str, Any] = {
            "target_reg": target_reg.strip(),
        }
        trace = _normalize_trace_input(merged.get("trace"))
        if trace is not None:
            if not isinstance(trace, Sequence) or isinstance(trace, (str, bytes)) or len(trace) == 0:
                raise ToolInputError("args.trace 必须是非空指令字典列表")
            if len(trace) > _MAX_TRACE_INSNS:
                raise ToolInputError("args.trace 指令条数超过上限（最大 2048 条）")
            eff_arch = _normalize_arch(merged["arch"]) if merged.get("arch") is not None else "arm64"
            _validate_target_reg_for_arch(payload["target_reg"], eff_arch)
            payload["trace"] = list(trace)
            if merged.get("arch") is not None:
                payload["arch"] = eff_arch
        else:
            code_hex, arch, base_addr, _ = await asyncio.to_thread(
                _resolve_code_and_arch,
                workspace=workspace,
                program_id=eff_program_id,
                address=eff_address,
                length=eff_length,
                merged=merged,
            )
            _validate_target_reg_for_arch(payload["target_reg"], arch)
            payload["code_hex"] = code_hex
            payload["arch"] = arch
            if base_addr is not None:
                payload["base_addr"] = base_addr

        if merged.get("max_insns") is not None:
            max_insns = merged["max_insns"]
            if isinstance(max_insns, bool) or not isinstance(max_insns, int) or not (1 <= max_insns <= _MAX_TRACE_INSNS):
                raise ToolInputError("args.max_insns 必须是 1 到 2048 之间的整数")
            payload["max_insns"] = max_insns
        payload.update(_collect_state_inputs(merged))
        if merged.get("timeout_ms") is not None:
            payload["timeout_ms"] = int(merged["timeout_ms"])
        res = await plugin.run_job("slice_trace", payload, timeout_seconds=eff_timeout)
        if isinstance(res, dict):
            res.setdefault("mode", "linear_window")
            res.setdefault("length_unit", "bytes")
        return res

    if clean_action == "solve_indirect":
        target_reg = merged.get("target_reg")
        if not isinstance(target_reg, str) or not target_reg.strip():
            raise ToolInputError("solve_indirect 必须提供非空字符串 args.target_reg")

        code_hex, arch, base_addr, auto_read = await asyncio.to_thread(
            _resolve_code_and_arch,
            workspace=workspace,
            program_id=eff_program_id,
            address=eff_address,
            length=eff_length,
            merged=merged,
        )
        _validate_target_reg_for_arch(target_reg, arch)
        payload = {
            "code_hex": code_hex,
            "arch": arch,
            "target_reg": target_reg.strip(),
        }
        if base_addr is not None:
            payload["base_addr"] = base_addr

        raw_table_hex = merged.get("table_hex")
        table_address = merged.get("table_address")
        table_size = merged.get("table_size")
        if raw_table_hex is not None:
            payload["table_hex"] = _normalize_hex_bytes(
                raw_table_hex,
                max_bytes=_MAX_TABLE_SIZE,
                field_label="table_hex",
            )
            if merged.get("table_base") is not None:
                payload["table_base"] = _normalize_base_addr(merged["table_base"])
        elif table_address is not None:
            if not eff_program_id:
                raise ToolInputError("使用 args.table_address 自动读取跳转表时必须提供 program_id")
            if table_size is None:
                raise ToolInputError("使用 args.table_address 自动读取跳转表时必须提供 args.table_size")
            resolved_table_addr, table_hex, _ = await asyncio.to_thread(
                _read_program_bytes_and_arch,
                workspace,
                eff_program_id,
                str(table_address),
                table_size,
                max_length=_MAX_TABLE_SIZE,
                need_arch=False,
            )
            payload["table_hex"] = table_hex
            payload["table_base"] = _normalize_base_addr(
                merged.get("table_base") if merged.get("table_base") is not None else resolved_table_addr
            )
        elif merged.get("table_base") is not None:
            payload["table_base"] = _normalize_base_addr(merged["table_base"])

        raw_range = merged.get("index_range")
        if raw_range is not None:
            if (
                not isinstance(raw_range, Sequence)
                or isinstance(raw_range, (str, bytes))
                or len(raw_range) != 2
            ):
                raise ToolInputError("args.index_range 必须是 [min, max] 两元素列表")
            try:
                lo_v, hi_v = (int(str(x), 0) if isinstance(x, str) else x for x in raw_range)
            except (TypeError, ValueError):
                raise ToolInputError("args.index_range 元素必须是整数") from None
            if any(isinstance(x, bool) or not isinstance(x, int) for x in (lo_v, hi_v)):
                raise ToolInputError("args.index_range 元素必须是整数")
            if hi_v < lo_v:
                raise ToolInputError("args.index_range 的 max 必须 >= min")
            if hi_v - lo_v + 1 > _MAX_INDEX_ENTRIES:
                raise ToolInputError("args.index_range 条目数超过上限（最大 256）")

        for opt_key in ("index_reg", "index_range", "entry_size", "signed", "concrete_state", "timeout_ms"):
            if merged.get(opt_key) is not None:
                payload[opt_key] = merged[opt_key]

        res = await plugin.run_job("solve_indirect", payload, timeout_seconds=eff_timeout)
        if isinstance(res, dict) and res.get("truncated"):
            res["complete"] = False
            res["exhaustive"] = False
            res["proved_complete"] = False
        if auto_read:
            res.setdefault("arch", arch)
            if base_addr is not None:
                res.setdefault("base_addr", base_addr)
        return res

    if clean_action == "flip_branch":
        trace = _normalize_trace_input(merged.get("trace"))
        if not isinstance(trace, Sequence) or isinstance(trace, (str, bytes)) or len(trace) == 0:
            raise ToolInputError("flip_branch 必须提供非空指令字典列表 args.trace")
        if len(trace) > _MAX_TRACE_INSNS:
            raise ToolInputError("args.trace 指令条数超过上限（最大 2048）")
        if merged.get("arch") is None:
            raise ToolInputError("flip_branch 必须提供 args.arch（arm64|arm|thumb|x86_64|x86）")
        payload = {"trace": list(trace), "arch": _normalize_arch(merged["arch"])}
        if merged.get("branch_address") is not None:
            payload["branch_address"] = _normalize_base_addr(merged["branch_address"])
        sym_regs = merged.get("symbolic_regs")
        if sym_regs is not None:
            if (
                not isinstance(sym_regs, Sequence)
                or isinstance(sym_regs, (str, bytes))
                or len(sym_regs) > 64
                or not all(isinstance(r, str) and r.strip() for r in sym_regs)
            ):
                raise ToolInputError("args.symbolic_regs 必须是寄存器名字符串列表（最多 64 个）")
            for r in sym_regs:
                _validate_target_reg_for_arch(r, payload["arch"])
            payload["symbolic_regs"] = [r.strip() for r in sym_regs]
        sym_mem = merged.get("symbolic_memory")
        if sym_mem is not None:
            if not isinstance(sym_mem, Sequence) or isinstance(sym_mem, (str, bytes)) or len(sym_mem) > 64:
                raise ToolInputError("args.symbolic_memory 必须是 {address,size} 对象列表（最多 64 项）")
            total = 0
            norm_mem: list[dict[str, Any]] = []
            for item in sym_mem:
                if not isinstance(item, Mapping) or item.get("address") is None:
                    raise ToolInputError("args.symbolic_memory 每项必须是含 address 的对象")
                size = item.get("size", 1)
                if isinstance(size, bool) or not isinstance(size, int) or size < 1:
                    raise ToolInputError("args.symbolic_memory.size 必须是正整数")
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
        return await plugin.run_job("flip_branch", payload, timeout_seconds=eff_timeout)

    if clean_action == "solve_constraints":
        constraints = merged.get("constraints")
        if not isinstance(constraints, Sequence) or isinstance(constraints, (str, bytes)) or len(constraints) == 0:
            raise ToolInputError("solve_constraints 必须提供非空列表 args.constraints")
        bitwidth = _validate_bitwidth(merged.get("bitwidth"))
        raw_max_sol = merged.get("max_solutions", 1)
        if isinstance(raw_max_sol, bool) or not isinstance(raw_max_sol, int) or not (1 <= raw_max_sol <= _MAX_SOLUTIONS):
            raise ToolInputError("args.max_solutions 必须是 1 到 16 之间的整数")
        payload = {
            "constraints": [str(c) for c in constraints],
            "bitwidth": bitwidth,
            "max_solutions": raw_max_sol,
        }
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


def build_sym_sandbox_api(
    plugin: SymExecPlugin,
    workspace: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `sym.*` 方法字典（运行于 SymExec 专属事件循环）。"""

    def _call(
        action: str,
        *,
        program_id: str | None = None,
        address: str | None = None,
        length: int | None = None,
        timeout_seconds: float | None = None,
        args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return run_coro_on_symexec_loop(
            _dispatch_symexec_action(
                plugin=plugin,
                workspace=workspace,
                action=action,
                program_id=program_id,
                address=address,
                length=length,
                timeout_seconds=timeout_seconds,
                args=args,
            )
        )

    def simplify_mba(
        expr: str,
        *,
        bitwidth: int = 64,
        vars: Sequence[str] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = {"expr": expr, "bitwidth": bitwidth, **kwargs}
        if vars is not None:
            call_args["vars"] = list(vars)
        return _call("simplify_mba", timeout_seconds=timeout_seconds, args=call_args)

    def prove_opaque(
        program_id: str | None = None,
        address: str | None = None,
        *,
        length: int | None = None,
        code_hex: str | None = None,
        arch: str | None = None,
        predicate_expr: str | None = None,
        branch_addr: str | None = None,
        concrete_state: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if code_hex is not None:
            call_args["code_hex"] = code_hex
        if arch is not None:
            call_args["arch"] = arch
        if predicate_expr is not None:
            call_args["predicate_expr"] = predicate_expr
        if branch_addr is not None:
            call_args["branch_addr"] = branch_addr
        if concrete_state is not None:
            call_args["concrete_state"] = dict(concrete_state)
        return _call(
            "prove_opaque",
            program_id=program_id,
            address=address,
            length=length,
            timeout_seconds=timeout_seconds,
            args=call_args,
        )

    def solve_path(
        program_id: str | None = None,
        address: str | None = None,
        *,
        length: int | None = None,
        code_hex: str | None = None,
        arch: str | None = None,
        symbolic_vars: Sequence[str] | None = None,
        target_constraints: Sequence[Any] | None = None,
        concrete_state: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if code_hex is not None:
            call_args["code_hex"] = code_hex
        if arch is not None:
            call_args["arch"] = arch
        if symbolic_vars is not None:
            call_args["symbolic_vars"] = list(symbolic_vars)
        if target_constraints is not None:
            call_args["target_constraints"] = list(target_constraints)
        if concrete_state is not None:
            call_args["concrete_state"] = dict(concrete_state)
        return _call(
            "solve_path",
            program_id=program_id,
            address=address,
            length=length,
            timeout_seconds=timeout_seconds,
            args=call_args,
        )

    def slice_trace(
        target_reg: str,
        *,
        trace: Sequence[Mapping[str, Any]] | None = None,
        program_id: str | None = None,
        address: str | None = None,
        length: int | None = None,
        code_hex: str | None = None,
        arch: str | None = None,
        max_insns: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = {"target_reg": target_reg, **kwargs}
        if trace is not None:
            call_args["trace"] = list(trace)
        if code_hex is not None:
            call_args["code_hex"] = code_hex
        if arch is not None:
            call_args["arch"] = arch
        if max_insns is not None:
            call_args["max_insns"] = max_insns
        return _call(
            "slice_trace",
            program_id=program_id,
            address=address,
            length=length,
            timeout_seconds=timeout_seconds,
            args=call_args,
        )

    def solve_indirect(
        program_id: str | None = None,
        address: str | None = None,
        *,
        length: int | None = None,
        code_hex: str | None = None,
        arch: str | None = None,
        target_reg: str | None = None,
        index_reg: str | None = None,
        index_range: Sequence[int] | None = None,
        table_address: str | None = None,
        table_size: int | None = None,
        table_hex: str | None = None,
        entry_size: int | None = None,
        signed: bool | None = None,
        concrete_state: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if code_hex is not None:
            call_args["code_hex"] = code_hex
        if arch is not None:
            call_args["arch"] = arch
        if target_reg is not None:
            call_args["target_reg"] = target_reg
        if index_reg is not None:
            call_args["index_reg"] = index_reg
        if index_range is not None:
            call_args["index_range"] = list(index_range)
        if table_address is not None:
            call_args["table_address"] = table_address
        if table_size is not None:
            call_args["table_size"] = table_size
        if table_hex is not None:
            call_args["table_hex"] = table_hex
        if entry_size is not None:
            call_args["entry_size"] = entry_size
        if signed is not None:
            call_args["signed"] = signed
        if concrete_state is not None:
            call_args["concrete_state"] = dict(concrete_state)
        return _call(
            "solve_indirect",
            program_id=program_id,
            address=address,
            length=length,
            timeout_seconds=timeout_seconds,
            args=call_args,
        )

    def solve_constraints(
        constraints: Sequence[str],
        *,
        vars: Mapping[str, int] | Sequence[str] | None = None,
        bitwidth: int = 64,
        max_solutions: int = 1,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = {
            "constraints": list(constraints),
            "bitwidth": bitwidth,
            "max_solutions": max_solutions,
            **kwargs,
        }
        if vars is not None:
            call_args["vars"] = dict(vars) if isinstance(vars, Mapping) else list(vars)
        return _call("solve_constraints", timeout_seconds=timeout_seconds, args=call_args)

    def flip_branch(
        trace: Sequence[Mapping[str, Any]],
        arch: str,
        *,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = {"trace": list(trace), "arch": arch, **kwargs}
        return _call("flip_branch", timeout_seconds=timeout_seconds, args=call_args)

    def status(*, timeout_seconds: float | None = None) -> dict[str, Any]:
        return _call("status", timeout_seconds=timeout_seconds)

    def help_info() -> dict[str, Any]:
        return _call("help")

    return {
        "simplify_mba": simplify_mba,
        "prove_opaque": prove_opaque,
        "solve_path": solve_path,
        "slice_trace": slice_trace,
        "solve_indirect": solve_indirect,
        "solve_constraints": solve_constraints,
        "flip_branch": flip_branch,
        "status": status,
        "help": help_info,
    }


def register_symexec_plugin_tools(
    registry: ToolRegistry,
    *,
    plugin: SymExecPlugin,
    workspace: Any | None = None,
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
            plugin=plugin,
            workspace=workspace,
            action=action,
            program_id=program_id,
            address=address,
            length=length,
            timeout_seconds=timeout_seconds,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="sym_analyze",
            group="symexec",
            scope="workspace",
            execution_lane="control",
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
            annotations=_SYMEXEC_ANNOTATIONS,
        )
    )


__all__ = [
    "_dispatch_symexec_action",
    "build_sym_sandbox_api",
    "register_symexec_plugin_tools",
]
