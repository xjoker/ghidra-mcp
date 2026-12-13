"""反编译与函数图分析工具。"""

from collections.abc import Iterator
from contextlib import contextmanager
import inspect
from itertools import islice
import json
import math
from pathlib import Path
import re
import threading
import time
from typing import Any

from .. import micro_decompile, ollvm_radar, search_index
from ..decompile_cache import (
    decompile_cache_path,
    get_cached_decompile,
    put_cached_decompile,
)
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace, _parse_addr_int
from .navigation import ToolInputError, _new_pseudo_disassembler, unsigned_bytes


def _load_fast_listing_helper() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastListingHelper")
    except Exception:
        return None


def _new_decompiler() -> Any:
    from ghidra.app.decompiler import DecompInterface

    return DecompInterface()


def _new_decompile_options() -> Any:
    from ghidra.app.decompiler import DecompileOptions

    return DecompileOptions()


from ghidra_mcp.tools._address import parse_address as _address


def _function(api: Any, address: str | int) -> Any:
    resolved = _address(api, address)
    function = api.getFunctionContaining(resolved)
    if function is None:
        raise ToolInputError(f"地址未包含在函数中：{address}")
    return function


def _configure_and_open_decompiler(
    program: Any,
    *,
    max_instructions: int | None = None,
) -> Any:
    decompiler = _new_decompiler()
    try:
        if max_instructions is not None:
            set_options = getattr(decompiler, "setOptions", None)
            if callable(set_options):
                try:
                    options = _new_decompile_options()
                except Exception:
                    options = None
                if options is not None and callable(getattr(options, "setMaxInstructions", None)):
                    options.setMaxInstructions(max_instructions)
                    set_options(options)
        if not decompiler.openProgram(program):
            raise RuntimeError(f"反编译器无法打开程序：{decompiler.getLastMessage()}")
        return decompiler
    except BaseException:
        decompiler.dispose()
        raise


_DECOMPILER_CHECKOUT_TIMEOUT_CAP_SECONDS = 30.0
_DECOMPILE_FALLBACK_MAX_INSNS = 120
_DECOMPILE_PSEUDO_FALLBACK_BYTES = 512
_DECOMPILE_NEG_CACHE_MAX_ENTRIES = 512
_DECOMPILE_NEG_CACHE_LOCK = threading.Lock()
_DECOMPILE_TIMEOUT_NEG_CACHE: dict[tuple[int, str, str, int, int | None], tuple[int, dict[str, Any]]] = {}
_DECOMPILE_FALLBACK_HINT = (
    "反编译器遇到 OLLVM/异常指令失败，已自动降级返回反汇编清单；"
    "可调用 inspect(kind='deobfuscate', target=...) 提取控制流/跳表，"
    "或用 edit(action='apply_deobfuscation') 写回后重试反编译"
)


def _neg_cache_key(
    workspace: Any,
    program_id: str,
    entry_point: str,
    generation: int,
    max_instructions: int | None,
) -> tuple[int, str, str, int, int | None]:
    """Negative-cache key; the decompile budget (max_instructions) is part of the identity.

    ``timeout_seconds`` is stored with the entry and compared monotonically: a retry with the
    same/smaller timeout reuses the failure, a strictly larger timeout (or a different
    ``max_instructions``) never hits the stale failure entry.
    """
    return (id(workspace), program_id, entry_point, generation, max_instructions)


def _neg_cache_get(
    workspace: Any,
    program_id: str,
    entry_point: str,
    generation: int,
    timeout_seconds: int,
    max_instructions: int | None = None,
) -> dict[str, Any] | None:
    key = _neg_cache_key(workspace, program_id, entry_point, generation, max_instructions)
    with _DECOMPILE_NEG_CACHE_LOCK:
        entry = _DECOMPILE_TIMEOUT_NEG_CACHE.get(key)
        if entry is None:
            return None
        cached_timeout, payload = entry
        if int(timeout_seconds) <= cached_timeout:
            return dict(payload)
        return None


def _neg_cache_put(
    workspace: Any,
    program_id: str,
    entry_point: str,
    generation: int,
    timeout_seconds: int,
    payload: dict[str, Any],
    max_instructions: int | None = None,
) -> None:
    key = _neg_cache_key(workspace, program_id, entry_point, generation, max_instructions)
    with _DECOMPILE_NEG_CACHE_LOCK:
        if len(_DECOMPILE_TIMEOUT_NEG_CACHE) >= _DECOMPILE_NEG_CACHE_MAX_ENTRIES and key not in _DECOMPILE_TIMEOUT_NEG_CACHE:
            oldest = next(iter(_DECOMPILE_TIMEOUT_NEG_CACHE))
            _DECOMPILE_TIMEOUT_NEG_CACHE.pop(oldest, None)
        _DECOMPILE_TIMEOUT_NEG_CACHE[key] = (int(timeout_seconds), dict(payload))


def _neg_cache_evict(
    workspace: Any, program_id: str, entry_point: str, generation: int
) -> None:
    prefix = (id(workspace), program_id, entry_point, generation)
    with _DECOMPILE_NEG_CACHE_LOCK:
        for key in [k for k in _DECOMPILE_TIMEOUT_NEG_CACHE if k[:4] == prefix]:
            _DECOMPILE_TIMEOUT_NEG_CACHE.pop(key, None)


def _is_timeout_message(text: str) -> bool:
    lowered = text.lower()
    return (
        "timed out" in lowered
        or "timeout" in lowered
        or "time out" in lowered
        or "超时" in text
    )


class _DecompileFailedError(RuntimeError):
    """Internal RuntimeError subclass marking a decompiler failure eligible for fail-soft fallback."""

    def __init__(self, message: str, *, reason: str = "decompile_failed") -> None:
        super().__init__(message)
        self.reason = reason


def _try_new_pseudo_disassembler(program: Any) -> Any | None:
    """Return a read-only Ghidra PseudoDisassembler without touching ProgramDB, or None."""
    try:
        return _new_pseudo_disassembler(program)
    except Exception:
        pass
    try:
        import jpype

        if jpype.isJVMStarted():
            cls = jpype.JClass("ghidra.app.util.PseudoDisassembler")
            return cls(program)
    except Exception:
        pass
    return None


def _default_insn_step(program: Any) -> int:
    """Fallback byte step on pseudo-disassembly decode failure."""
    arch = ""
    try:
        arch = str(ollvm_radar.radar_arch_for_program(program) or "").lower()
    except Exception:
        arch = ""
    lang = str(_safe_call(_safe_call(program, "getLanguage"), "getProcessor") or "").lower()
    combined = f"{arch} {lang}"
    if "thumb" in combined:
        return 2
    if any(tok in combined for tok in ("arm", "aarch64", "mips", "ppc", "powerpc", "riscv", "sparc")):
        return 4
    if any(tok in combined for tok in ("x86", "8086", "amd64")):
        return 1
    return 4


def _addr_at_offset(base_addr: Any, base_int: int, target_int: int) -> Any | None:
    delta = target_int - base_int
    if delta == 0:
        return base_addr
    addr = _safe_call(base_addr, "add", delta)
    if addr is not None:
        return addr
    return _safe_call(base_addr, "getNewAddress", target_int)


def _block_is_exec_initialized(program: Any, addr_obj: Any) -> tuple[bool, int | None]:
    memory = _safe_call(program, "getMemory")
    if memory is None:
        return False, None
    block = _safe_call(memory, "getBlock", addr_obj)
    if block is None:
        return False, None
    if _safe_call(block, "isExecute") is False:
        return False, None
    if _safe_call(block, "isInitialized") is False:
        return False, None
    return True, _addr_int(_safe_call(block, "getEnd"))


def _uncreated_function_preview(program: Any, target_addr: Any) -> str:
    """Read-only context summary (block name, rwx, up to 6 decoded insns) for uncreated addresses."""
    try:
        memory = _safe_call(program, "getMemory")
        block = _safe_call(memory, "getBlock", target_addr) if memory is not None else None
        if block is None:
            return ""
        blk_name = str(_safe_call(block, "getName") or "?").replace("/", "_")
        r = "r" if _safe_call(block, "isRead") else "-"
        w = "w" if _safe_call(block, "isWrite") else "-"
        x = "x" if _safe_call(block, "isExecute") else "-"
        parts = [f"block={blk_name}", f"perm={r}{w}{x}"]
        is_init = _safe_call(block, "isInitialized")
        if is_init is False:
            parts.append("uninitialized")
        elif _safe_call(block, "isExecute"):
            insns = _collect_pseudo_fallback_disassembly(program, target_addr, length=64, limit=6)
            if insns:
                preview_text = "; ".join(f"{item['address']}: {item['text']}" for item in insns[:6])
                parts.append(f"preview=[{preview_text}]")
        return f"（{', '.join(parts)}）"
    except Exception:
        return ""


def _collect_pseudo_fallback_disassembly(
    program: Any,
    start_addr: Any,
    *,
    length: int = _DECOMPILE_PSEUDO_FALLBACK_BYTES,
    limit: int = _DECOMPILE_FALLBACK_MAX_INSNS,
) -> list[dict[str, str]]:
    """Read-only disassemble_range fallback using Listing/PseudoDisassembler when Listing has 0 insns."""
    if start_addr is None:
        return []
    try:
        get_listing = getattr(program, "getListing", None)
        listing = get_listing() if callable(get_listing) else None
        get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
        pseudo: Any | None = None
        cursor = start_addr
        consumed = 0
        insns: list[dict[str, str]] = []
        while consumed < length and len(insns) < limit:
            ins = get_ins_at(cursor) if callable(get_ins_at) else None
            source = "listing"
            if ins is None:
                if pseudo is None:
                    pseudo = _try_new_pseudo_disassembler(program)
                if pseudo is None:
                    break
                ins = pseudo.disassemble(cursor)
                source = "pseudo_disassembly"
            if ins is None:
                break
            get_len = getattr(ins, "getLength", None)
            ins_len = max(1, int(get_len())) if callable(get_len) else 1
            get_addr = getattr(ins, "getAddress", None)
            addr_text = str(get_addr()) if callable(get_addr) else str(cursor)
            get_bytes = getattr(ins, "getBytes", None)
            ins_bytes = ""
            if callable(get_bytes):
                try:
                    ins_bytes = unsigned_bytes(get_bytes()).hex()
                except Exception:
                    ins_bytes = ""
            entry: dict[str, str] = {
                "address": addr_text,
                "text": str(ins),
                "source": source,
            }
            if ins_bytes:
                entry["bytes"] = ins_bytes
            insns.append(entry)
            consumed += ins_len
            add_fn = getattr(cursor, "add", None)
            if not callable(add_fn):
                break
            cursor = add_fn(ins_len)
        return insns
    except Exception:
        return []


def _collect_fallback_disassembly(
    program: Any,
    function: Any,
    *,
    limit: int = _DECOMPILE_FALLBACK_MAX_INSNS,
    truncated_out: list[bool] | None = None,
) -> list[dict[str, str]]:
    """Collect bounded disassembly [{address, text}] for fail-soft decompile fallback.

    When more than ``limit`` instructions exist, ``True`` is appended to ``truncated_out``.
    """
    try:
        get_listing = getattr(program, "getListing", None)
        get_body = getattr(function, "getBody", None)
        if not callable(get_listing) or not callable(get_body):
            return []
        listing = get_listing()
        body = get_body()
        if listing is None or body is None:
            return []
        get_insns = getattr(listing, "getInstructions", None)
        if not callable(get_insns):
            return []
        raw_insns = islice(get_insns(body, True), limit + 1)
        insns: list[dict[str, str]] = []
        for insn in raw_insns:
            if len(insns) >= limit:
                if truncated_out is not None:
                    truncated_out.append(True)
                break
            get_addr = getattr(insn, "getAddress", None)
            addr_text = str(get_addr()) if callable(get_addr) else str(getattr(insn, "address", ""))
            insns.append({"address": addr_text, "text": str(insn)})
        return insns
    except Exception:
        return []


def _checkout_decompiler_bounded(
    workspace: Any,
    checkout: Any,
    program_id: str,
    max_instructions: int | None,
    timeout: float,
) -> Any | None:
    """以有界超时向工作区借出反编译器，避免过多并发反编译持读锁无限等待而饿死写者。"""
    try:
        params = inspect.signature(checkout).parameters
        accepts_timeout = "timeout" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_timeout = False
    if accepts_timeout:
        return checkout(program_id, max_instructions, timeout=timeout)
    if "checkout_decompiler" not in getattr(workspace, "__dict__", {}):
        pool = getattr(workspace, "_decompiler_pool", None)
        pool_checkout = getattr(pool, "checkout", None)
        resolve_id = getattr(workspace, "_resolve_open_id", None)
        if callable(pool_checkout) and callable(resolve_id):
            resolved_id = resolve_id(program_id)
            return pool_checkout(resolved_id, max_instructions, timeout=timeout)
    return checkout(program_id, max_instructions)


@contextmanager
def decompiled(
    program: Any,
    function: Any,
    timeout_seconds: int,
    *,
    max_instructions: int | None = None,
    workspace: Any = None,
    program_id: str | None = None,
    deadline: float | None = None,
) -> Iterator[Any]:
    """借出或创建反编译器并产出完成的结果；健康实例归还复用池，异常或未池化时立即释放。"""
    checkout = getattr(workspace, "checkout_decompiler", None) if workspace is not None else None
    checkin = getattr(workspace, "checkin_decompiler", None) if workspace is not None else None
    release_slot = (
        getattr(workspace, "release_decompiler_slot", None) if workspace is not None else None
    )
    pooled = program_id is not None and callable(checkout) and callable(checkin)

    slot_acquired = False
    decompiler = None
    try:
        if pooled:
            rem_checkout = (
                max(0.0, deadline - time.monotonic())
                if deadline is not None
                else float(timeout_seconds)
            )
            checkout_timeout = max(
                0.0, min(rem_checkout, _DECOMPILER_CHECKOUT_TIMEOUT_CAP_SECONDS)
            )
            decompiler = _checkout_decompiler_bounded(
                workspace, checkout, program_id, max_instructions, checkout_timeout
            )
            slot_acquired = True
        if decompiler is None:
            decompiler = _configure_and_open_decompiler(program, max_instructions=max_instructions)
    except BaseException:
        if slot_acquired and callable(release_slot):
            release_slot(None)
        raise

    healthy = False
    try:
        try:
            call_timeout = (
                max(1, min(timeout_seconds, int(math.ceil(deadline - time.monotonic()))))
                if deadline is not None
                else timeout_seconds
            )
            results = decompiler.decompileFunction(function, call_timeout, None)
        except Exception as exc:
            if isinstance(exc, _DecompileFailedError):
                raise
            reason = (
                "decompile_timed_out"
                if isinstance(exc, TimeoutError) or _is_timeout_message(str(exc))
                else "decompile_failed"
            )
            raise _DecompileFailedError(f"反编译失败：{exc}", reason=reason) from exc
        if not results.decompileCompleted():
            last_msg = str(decompiler.getLastMessage() or "")
            is_timed_out_fn = getattr(results, "isTimedOut", None)
            timed_out = False
            if callable(is_timed_out_fn):
                try:
                    timed_out = bool(is_timed_out_fn())
                except Exception:
                    timed_out = False
            if not timed_out and _is_timeout_message(last_msg):
                timed_out = True
            reason = "decompile_timed_out" if timed_out else "decompile_failed"
            raise _DecompileFailedError(f"反编译失败：{last_msg}", reason=reason)
        yield results
        healthy = True
    finally:
        if pooled and healthy:
            if not checkin(program_id, max_instructions, decompiler):
                decompiler.dispose()
        elif slot_acquired and callable(release_slot):
            release_slot(decompiler)
        else:
            decompiler.dispose()


def _identity(function: Any) -> dict[str, str]:
    return {"name": str(function.getName()), "entry_point": str(function.getEntryPoint())}


def _check_decompile_shield(
    workspace: Any,
    program_id: str,
    function: Any,
    identity: dict[str, str],
) -> ollvm_radar.OllvmDecompileGuard | None:
    """Fast O(1)-memory pre-decompile check for giant high-CFF functions."""
    try:
        get_body = getattr(function, "getBody", None)
        body = get_body() if callable(get_body) else None
        if body is None:
            return None
        get_entry = getattr(function, "getEntryPoint", None)
        entry_obj = get_entry() if callable(get_entry) else None
        get_max = getattr(body, "getMaxAddress", None)
        max_obj = get_max() if callable(get_max) else None
        if entry_obj is None or max_obj is None:
            return None
        entry_int = ollvm_radar._coerce_addr(entry_obj)
        max_int = ollvm_radar._coerce_addr(max_obj)
        if entry_int is None or max_int is None or max_int < entry_int:
            return None
        end_int = max_int + 1
        if end_int - entry_int < 8192:
            return None

        mirror = ollvm_radar.resolve_workspace_mirror(workspace, program_id)
        if mirror is None:
            return None

        findings = ollvm_radar.scan_arm64_ollvm_functions(
            mirror,
            [(entry_int, end_int, identity["name"])],
            min_score=0,
            arch=ollvm_radar.radar_arch_for_program(_safe_call(function, "getProgram")),
        )
        if not findings:
            return None
        guard = ollvm_radar.should_shield_decompile(findings[0])
        return guard if guard.should_shield else None
    except Exception:
        return None


_SKELETON_MAX_SCAN_INSNS = 20_000
_SKELETON_MAX_CALLS = 80
_SKELETON_MAX_STRINGS = 40
_SKELETON_MAX_GLOBALS = 40
_SKELETON_MAX_CONSTANTS = 20
_SKELETON_STRING_MAX_CHARS = 120
_CALL_MNEMONIC_SET = frozenset({"bl", "blr", "blx", "call", "callq", "blraa", "blrab", "blraaz", "blrabz", "jal", "jalr"})
_IMM_RE = re.compile(r"(?<![\w.])#?(-?0x[0-9a-fA-F]+|-?\d+)\b")
_SHIFT_RE = re.compile(r"lsl\s*#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
# Well-known public algorithm constants (generic, never sample specific).
_WELL_KNOWN_CONSTANTS: dict[int, str] = {
    0x67452301: "md5/sha1_init_a",
    0xEFCDAB89: "md5/sha1_init_b",
    0x98BADCFE: "md5/sha1_init_c",
    0x10325476: "md5/sha1_init_d",
    0xC3D2E1F0: "sha1_init_e",
    0x5A827999: "sha1_k0",
    0x6ED9EBA1: "sha1_k1",
    0x8F1BBCDC: "sha1_k2",
    0xCA62C1D6: "sha1_k3",
    0x6A09E667: "sha256_init_h0",
    0xBB67AE85: "sha256_init_h1",
    0x3C6EF372: "sha256_init_h2",
    0xA54FF53A: "sha256_init_h3",
    0x428A2F98: "sha256_k0",
    0x71374491: "sha256_k1",
    0xD76AA478: "md5_t1",
    0xE8C7B756: "md5_t2",
    0x9E3779B9: "tea/xtea_delta",
    0x61C88647: "tea_delta_neg",
    0xEDB88320: "crc32_poly_reflected",
    0x04C11DB7: "crc32_poly",
    0x82F63B78: "crc32c_poly_reflected",
    0x01000193: "fnv1a32_prime",
    0x811C9DC5: "fnv1a32_offset",
    0x100000001B3: "fnv1a64_prime",
    0xCBF29CE484222325: "fnv1a64_offset",
    0x61707865: "chacha/salsa_sigma0",
    0x3320646E: "chacha/salsa_sigma1",
    0x79622D32: "chacha/salsa_sigma2",
    0x6B206574: "chacha/salsa_sigma3",
    0xC66363A5: "aes_te0",
    0x51F4A750: "aes_td0",
    0x5BD1E995: "murmur2_m",
    0xCC9E2D51: "murmur3_c1",
    0x1B873593: "murmur3_c2",
    0xA3B195354A39B70D: "wyhash_p",
}


def _safe_call(obj: Any, name: str, *args: Any) -> Any:
    fn = getattr(obj, name, None)
    if not callable(fn):
        return None
    try:
        return fn(*args)
    except Exception:
        return None


def _addr_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    off = _safe_call(value, "getOffset")
    if off is not None:
        try:
            return int(off)
        except Exception:
            return None
    return _parse_addr_int(str(value))


def _insn_mnemonic_ops(insn: Any) -> tuple[str, str]:
    text = str(insn)
    mn = _safe_call(insn, "getMnemonicString")
    if mn is None:
        parts = text.split(None, 1)
        return (parts[0].lower() if parts else "", parts[1] if len(parts) > 1 else "")
    mn_s = str(mn)
    ops = text[len(mn_s) :].strip() if text.startswith(mn_s) else (text.split(None, 1)[1] if " " in text else "")
    return mn_s.lower(), ops


def _target_name(program: Any, addr_obj: Any) -> str | None:
    fm = _safe_call(program, "getFunctionManager")
    func = _safe_call(fm, "getFunctionAt", addr_obj) if fm is not None else None
    if func is not None:
        name = _safe_call(func, "getName")
        if name:
            return str(name)
    st = _safe_call(program, "getSymbolTable")
    sym = _safe_call(st, "getPrimarySymbol", addr_obj) if st is not None else None
    if sym is not None:
        name = _safe_call(sym, "getName")
        if name:
            return str(name)
    return None


def _string_at(listing: Any, addr_obj: Any) -> str | None:
    data = _safe_call(listing, "getDataAt", addr_obj) if listing is not None else None
    if data is None:
        return None
    has_str = _safe_call(data, "hasStringValue")
    if not has_str:
        return None
    value = _safe_call(data, "getValue")
    if value is None:
        return None
    text = str(value)
    return text[:_SKELETON_STRING_MAX_CHARS]


def _is_interesting_constant(value: int) -> bool:
    if value in _WELL_KNOWN_CONSTANTS:
        return True
    v = value & 0xFFFFFFFFFFFFFFFF
    if v < 0x10000 or v in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFF0000, 0x80000000):
        return False
    # Prefer "random-looking" immediates (balanced bit population) typical of magic/hash constants.
    pop = bin(v).count("1")
    width = 64 if v > 0xFFFFFFFF else 32
    return width * 0.25 <= pop <= width * 0.75


_HORIZON_INDIRECT_MNEMONICS = frozenset(
    {
        "br", "braa", "brab", "braaz", "brabz",
        "blr", "blraa", "blrab", "blraaz", "blrabz",
        "bx", "blx", "jmp", "jalr", "jr",
    }
)
_HORIZON_JUMP_TABLE_MNEMONICS = frozenset({"tbb", "tbh", "tbb.w", "tbh.w"})
_HORIZON_MAX_SYMBOL_PROBES = 512
_HORIZON_MAX_FUNCTION_PROBES = 64
_HORIZON_MAX_PSEUDO_FAILURES = 16

_SYNTH_MAX_BYTES = 4096
_SYNTH_MAX_INSNS = 512
_TRAMPOLINE_MAX_HOPS = 3
_TRAMPOLINE_BRANCH_MNEMONICS = frozenset(
    {"b", "b.w", "ba", "bal", "b.al", "jmp", "jmpq", "j", "bra"}
)
_SYNTH_RET_MNEMONICS = frozenset({"ret", "retaa", "retab", "eret", "retq", "retn"})
_SYNTH_TRAP_MNEMONICS = frozenset({"udf", "brk", "hlt", "int3", "ud2"})
_BRANCH_TARGET_LABEL_RE = re.compile(
    r"\b(?:LAB|FUN|SUB|sub|loc|thunk|code|switchD|caseD)_(?:[\w]*_)?([0-9a-fA-F]{4,16})\b"
)


def _resolve_va_to_addr(api: Any, ref_addr: Any, ref_va: int | None, target_va: int) -> Any | None:
    if ref_addr is not None and ref_va is not None:
        cand = _addr_at_offset(ref_addr, ref_va, target_va)
        if cand is not None:
            return cand
    if ref_addr is not None:
        cand = _safe_call(ref_addr, "getNewAddress", target_va)
        if cand is not None:
            return cand
    cand = _safe_call(api, "toAddr", f"0x{target_va:x}")
    if cand is not None:
        return cand
    return _safe_call(api, "toAddr", f"{target_va:x}")


def _parse_direct_branch_operand_va(ops: str) -> int | None:
    tok = ops.strip()
    if not tok or "[" in tok or "]" in tok or "*" in tok:
        return None
    low = tok.lower()
    if "ptr" in low.split():
        return None
    if tok.startswith("#"):
        tok = tok[1:].strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+", tok):
        return int(tok, 16)
    m = _BRANCH_TARGET_LABEL_RE.search(tok)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r"[0-9a-fA-F]{6,16}", tok):
        return int(tok, 16)
    return None


def _extract_unconditional_trampoline_target(
    api: Any, ins: Any, cur_addr: Any, cur_va: int | None
) -> tuple[Any, int] | None:
    """If ``ins`` is a pure direct unconditional branch (``b <target>`` / ``jmp <target>``), return ``(addr_obj, va)``."""
    flow_type = _safe_call(ins, "getFlowType")
    if flow_type is not None:
        if (
            bool(_safe_call(flow_type, "isCall"))
            or bool(_safe_call(flow_type, "isConditional"))
            or bool(_safe_call(flow_type, "isComputed"))
        ):
            return None
    try:
        mn, ops = _insn_mnemonic_ops(ins)
    except Exception:
        return None
    if mn not in _TRAMPOLINE_BRANCH_MNEMONICS:
        return None
    op_clean = ops.strip()
    if "," in op_clean or "[" in op_clean or "]" in op_clean or "*" in op_clean:
        return None
    if "ptr" in op_clean.lower().split():
        return None

    flows = _safe_call(ins, "getFlows")
    if flows is not None:
        try:
            flow_list = list(flows)[:2]
        except TypeError:
            flow_list = []
        if len(flow_list) == 1:
            f0 = flow_list[0]
            fva = _addr_int(f0)
            if fva is not None:
                faddr = (
                    f0
                    if not isinstance(f0, int)
                    else _resolve_va_to_addr(api, cur_addr, cur_va, fva)
                )
                if faddr is not None:
                    return faddr, fva

    target_va = _parse_direct_branch_operand_va(op_clean)
    if target_va is None:
        return None
    target_addr = _resolve_va_to_addr(api, cur_addr, cur_va, target_va)
    if target_addr is None:
        return None
    return target_addr, target_va


def _lookup_defined_function(api: Any, program: Any, addr_obj: Any) -> Any | None:
    fn = _safe_call(api, "getFunctionContaining", addr_obj)
    if fn is not None:
        return fn
    fn = _safe_call(api, "getFunctionAt", addr_obj)
    if fn is not None:
        return fn
    fm = _safe_call(program, "getFunctionManager")
    if fm is not None:
        fn = _safe_call(fm, "getFunctionContaining", addr_obj)
        if fn is not None:
            return fn
        return _safe_call(fm, "getFunctionAt", addr_obj)
    return None


def _follow_readonly_trampoline(
    api: Any,
    program: Any,
    start_addr: Any,
    *,
    max_hops: int = _TRAMPOLINE_MAX_HOPS,
) -> tuple[Any | None, Any, list[dict[str, str]]]:
    """Read-only follow up to ``max_hops`` pure unconditional branch trampolines without ProgramDB writes."""
    if start_addr is None or max_hops <= 0:
        return None, start_addr, []
    listing = _safe_call(program, "getListing")
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    memory = _safe_call(program, "getMemory")
    pseudo: Any | None = None
    cur_addr = start_addr
    cur_va = _addr_int(cur_addr)
    visited: set[int] = {cur_va} if cur_va is not None else set()
    hops: list[dict[str, str]] = []

    for _ in range(max_hops):
        if memory is not None:
            block = _safe_call(memory, "getBlock", cur_addr)
            if block is None:
                break
            if _safe_call(block, "isExecute") is False or _safe_call(block, "isInitialized") is False:
                break
        ins = get_ins_at(cur_addr) if callable(get_ins_at) else None
        if ins is None:
            if pseudo is None:
                pseudo = _try_new_pseudo_disassembler(program)
            if pseudo is None:
                break
            try:
                ins = pseudo.disassemble(cur_addr)
            except Exception:
                ins = None
        if ins is None:
            break
        resolved_hop = _extract_unconditional_trampoline_target(api, ins, cur_addr, cur_va)
        if resolved_hop is None:
            break
        next_addr, next_va = resolved_hop
        if next_va in visited:
            break
        visited.add(next_va)
        hops.append(
            {
                "from": f"0x{cur_va:x}" if cur_va is not None else str(cur_addr),
                "to": f"0x{next_va:x}",
                "instruction": str(ins).strip(),
            }
        )
        cur_addr = next_addr
        cur_va = next_va
        fn = _lookup_defined_function(api, program, cur_addr)
        if fn is not None:
            return fn, cur_addr, hops
    return None, cur_addr, hops


def _extract_local_branch_target_va(ins: Any, mn: str, ops: str) -> int | None:
    if mn in {"bl", "blx", "call", "callq", "jal", "blr", "blraa", "blrab", "jalr"}:
        return None
    is_cond = (
        (mn.startswith("b.") and len(mn) > 2)
        or (mn.startswith("b") and len(mn) == 3 and mn not in {"brk", "bic", "bfi", "bfm", "bti"})
        or mn in {"cbz", "cbnz", "tbz", "tbnz", "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe", "js", "jns"}
    )
    if not (is_cond or mn in _TRAMPOLINE_BRANCH_MNEMONICS):
        return None
    flows = _safe_call(ins, "getFlows")
    if flows is not None:
        try:
            for f in list(flows)[:2]:
                fva = _addr_int(f)
                if fva is not None:
                    return fva
        except TypeError:
            pass
    parts = [p.strip() for p in ops.split(",") if p.strip()]
    if not parts:
        return None
    return _parse_direct_branch_operand_va(parts[-1])


def _is_unconditional_terminator(mn: str, ops: str) -> bool:
    if mn in _SYNTH_RET_MNEMONICS or mn in _TRAMPOLINE_BRANCH_MNEMONICS:
        return True
    if mn in {"br", "braa", "brab", "braaz", "brabz", "jr"}:
        return True
    low_ops = ops.strip().lower()
    if mn == "bx":
        return True
    if mn in {"pop", "ldmia", "ldmfd", "ldm"} and "pc" in [
        tok.strip().strip("{}") for tok in low_ops.split(",")
    ]:
        return True
    if mn in {"ldr", "ldr.w", "mov", "mov.w"} and low_ops.split(",", 1)[0].strip() == "pc":
        return True
    return False


def _synthesize_readonly_function(
    workspace: Any,
    api: Any,
    program: Any,
    program_id: str,
    target_addr: Any,
    *,
    requested_address: str,
    max_chars: int,
    trampoline_hops: list[dict[str, str]] | None = None,
) -> dict[str, Any] | None:
    """Zero-write read-only function synthesis via seed_catalog or bounded pseudo-disassembly + micro_decompile."""
    if target_addr is None:
        return None
    target_va = _addr_int(target_addr)
    if target_va is None:
        return None

    memory = _safe_call(program, "getMemory")
    if memory is not None:
        block = _safe_call(memory, "getBlock", target_addr)
        if block is None:
            return None
        if _safe_call(block, "isExecute") is False or _safe_call(block, "isInitialized") is False:
            return None

    load_seeds = getattr(workspace, "load_seed_catalog", None)
    catalog = load_seeds(program_id) if callable(load_seeds) else None
    seed = catalog.lookup_enclosing(target_va) if catalog is not None else None

    synth_start_va = target_va
    synth_start_addr = target_addr
    seed_end_incl: int | None = None
    has_seed = False

    if seed is not None:
        s_entry = int(seed.entry)
        if s_entry <= target_va < s_entry + _SYNTH_MAX_BYTES:
            cand_addr = _resolve_va_to_addr(api, target_addr, target_va, s_entry)
            if cand_addr is not None:
                if memory is None or _block_is_exec_initialized(program, cand_addr)[0]:
                    synth_start_va = s_entry
                    synth_start_addr = cand_addr
                    has_seed = True
        if seed.end is not None and int(seed.end) > synth_start_va:
            seed_end_incl = int(seed.end) - 1
        elif catalog is not None and getattr(catalog, "functions", None):
            for fn_item in catalog.functions:
                if int(fn_item.entry) > synth_start_va:
                    seed_end_incl = int(fn_item.entry) - 1
                    break

    if catalog is not None and getattr(catalog, "data_in_code", None):
        for dic_start, dic_end in catalog.data_in_code:
            d_lo, d_hi = int(dic_start), int(dic_end)
            if d_lo <= synth_start_va < d_hi:
                return None
            if d_lo > synth_start_va:
                if seed_end_incl is None or d_lo - 1 < seed_end_incl:
                    seed_end_incl = d_lo - 1
                break

    horizon_end, _ = _function_horizon_end(
        program, synth_start_addr, synth_start_va, _SYNTH_MAX_BYTES
    )
    upper_va = min(horizon_end, synth_start_va + _SYNTH_MAX_BYTES - 1)
    if seed_end_incl is not None:
        upper_va = min(upper_va, seed_end_incl)
    if upper_va < synth_start_va:
        return None

    listing = _safe_call(program, "getListing")
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    get_defined_data = (
        getattr(listing, "getDefinedDataAt", None) if listing is not None else None
    )
    fm = _safe_call(program, "getFunctionManager")
    pseudo_disasm: Any | None = None
    step_fallback = _default_insn_step(program)

    collected: list[tuple[int, int, Any]] = []
    cur_va = synth_start_va
    max_local_target = synth_start_va
    scan_truncated = False

    while cur_va <= upper_va:
        if len(collected) >= _SYNTH_MAX_INSNS:
            scan_truncated = True
            break
        cur_addr = _resolve_va_to_addr(api, synth_start_addr, synth_start_va, cur_va)
        if cur_addr is None:
            break
        if fm is not None and cur_va > synth_start_va:
            owner = _safe_call(fm, "getFunctionContaining", cur_addr) or _safe_call(
                fm, "getFunctionAt", cur_addr
            )
            if owner is not None:
                break
        if callable(get_defined_data):
            try:
                if get_defined_data(cur_addr) is not None:
                    break
            except Exception:
                pass
        ins = get_ins_at(cur_addr) if callable(get_ins_at) else None
        if ins is None:
            if pseudo_disasm is None:
                pseudo_disasm = _try_new_pseudo_disassembler(program)
            if pseudo_disasm is None:
                break
            try:
                ins = pseudo_disasm.disassemble(cur_addr)
            except Exception:
                ins = None
        if ins is None:
            break
        raw_len = _safe_call(ins, "getLength")
        ins_len = (
            max(1, int(raw_len))
            if isinstance(raw_len, int) and raw_len > 0
            else step_fallback
        )
        if cur_va + ins_len - 1 > synth_start_va + _SYNTH_MAX_BYTES - 1:
            scan_truncated = True
            break
        try:
            mn, ops = _insn_mnemonic_ops(ins)
        except Exception:
            mn, ops = "", ""
        if mn in _SYNTH_TRAP_MNEMONICS and collected and cur_va > max_local_target:
            break
        collected.append((cur_va, ins_len, ins))
        br_target = _extract_local_branch_target_va(ins, mn, ops)
        if br_target is not None and synth_start_va < br_target <= upper_va:
            max_local_target = max(max_local_target, br_target)
        if seed_end_incl is None and _is_unconditional_terminator(mn, ops):
            if cur_va >= max_local_target:
                break
        cur_va += ins_len

    if not collected:
        return None

    def _va_to_addr(va: int) -> Any | None:
        return _resolve_va_to_addr(api, synth_start_addr, synth_start_va, va)

    def _resolve_symbol(va: int) -> str | None:
        addr_obj = _va_to_addr(va)
        return _target_name(program, addr_obj) if addr_obj is not None else None

    def _resolve_string(va: int) -> str | None:
        addr_obj = _va_to_addr(va)
        return _string_at(listing, addr_obj) if addr_obj is not None else None

    try:
        arch_name = str(ollvm_radar.radar_arch_for_program(program) or "arm64")
    except Exception:
        arch_name = "arm64"

    try:
        slice_result = micro_decompile.micro_decompile_slice(
            [ins for _, _, ins in collected],
            entry_va=synth_start_va,
            slice_addrs=[va for va, _, _ in collected],
            arch=arch_name,
            symbol_resolver=_resolve_symbol,
            string_resolver=_resolve_string,
            max_lines=1024,
        )
    except Exception:
        return None

    raw_pseudo = str(slice_result.get("pseudocode") or "")
    raw_lines = raw_pseudo.splitlines()
    meaningful_c_lines = [
        ln
        for ln in raw_lines
        if ln.startswith("    ") and not ln.lstrip().startswith(("//", "__asm__("))
    ]
    if not meaningful_c_lines:
        return None

    actual_start = collected[0][0]
    last_va, last_len, _ = collected[-1]
    actual_end = last_va + last_len - 1
    bounds_source = "seed_catalog" if has_seed else "pseudo_disassembly"
    header = (
        f"// synthesized_readonly function @ 0x{actual_start:x}..0x{actual_end:x} "
        f"({len(collected)} insns, {slice_result.get('blocks_included', 1)} blocks, "
        f"bounds={bounds_source}; zero-write read-only view)"
    )
    body_lines = (
        raw_lines[1:]
        if (raw_lines and raw_lines[0].startswith("// micro_slice"))
        else raw_lines
    )
    pseudo = "\n".join([header, *body_lines])
    truncated = bool(slice_result.get("truncated")) or scan_truncated or len(pseudo) > max_chars

    entry_str = str(synth_start_addr)
    seed_name = str(seed.name) if (has_seed and seed is not None and getattr(seed, "name", "")) else None
    sym_name = _target_name(program, synth_start_addr)
    synth_name = seed_name or sym_name or f"synthesized_{entry_str}"

    payload: dict[str, Any] = {
        "name": synth_name,
        "entry_point": entry_str,
        "function_name": synth_name,
        "address": str(target_addr),
        "c": pseudo[:max_chars],
        "code": pseudo[:max_chars],
        "pseudocode": pseudo[:max_chars],
        "truncated": truncated,
        "objc_messages_resolved": False,
        "decompile_status": "synthesized_readonly",
        "synthesized_bounds": {
            "start": f"0x{actual_start:x}",
            "end": f"0x{actual_end:x}",
        },
        "bounds_source": bounds_source,
        "degraded": False,
        "shielded": False,
        "decompile_timed_out": False,
        "empty_c_fallback": False,
        "instruction_count": len(collected),
        "calls": slice_result.get("calls", []),
        "strings": slice_result.get("strings", []),
        "constants": slice_result.get("constants", []),
        "next_step_hint": (
            f"地址 {requested_address} 未包含在已建 Ghidra 函数内，已零写入只读合成伪代码；"
            f"如需持久化完整 Ghidra 反编译，请调用 edit(action='function_create', args={{'address': '0x{actual_start:x}'}})。"
        ),
    }
    if trampoline_hops:
        payload["trampoline_hops"] = list(trampoline_hops)
    return payload


def _insn_addr(insn: Any) -> tuple[Any, int | None]:
    addr_obj = _safe_call(insn, "getAddress")
    if addr_obj is None:
        addr_obj = _safe_call(insn, "getMinAddress")
    return addr_obj, _addr_int(addr_obj)


def _insn_is_indirect_branch(insn: Any) -> bool:
    """Register-indirect branch/call (``br x8``/``blr``/``bx r3``/``jmp rax``) or jump table."""

    try:
        mn, ops = _insn_mnemonic_ops(insn)
    except Exception:
        return False
    first = ops.split(",", 1)[0].strip().lower() if ops else ""
    if mn in _HORIZON_JUMP_TABLE_MNEMONICS:
        return True
    if mn in _HORIZON_INDIRECT_MNEMONICS:
        if not first or "0x" in first or first.startswith("#") or first[:1].isdigit():
            return False
        return not (mn == "bx" and first == "lr")
    if mn in ("ldr", "ldr.w", "mov", "mov.w") and first == "pc":
        return True
    return False


def _function_horizon_end(
    program: Any, entry_obj: Any, entry: int, max_span_bytes: int
) -> tuple[int, str]:
    """Inclusive upper bound of ``function``'s true extent and the boundary that set it.

    The bound is the smallest of: ``entry + max_span_bytes - 1``, the end of the executable
    memory block holding the entry, the next function entry point (FunctionManager), and the
    next FUNCTION symbol (SymbolTable) after the entry.
    """

    cap = entry + max(1, int(max_span_bytes)) - 1
    reason = "max_span_bytes"
    memory = _safe_call(program, "getMemory")
    block = _safe_call(memory, "getBlock", entry_obj) if memory is not None else None
    if block is not None:
        block_end = _addr_int(_safe_call(block, "getEnd"))
        if block_end is not None and block_end < cap:
            cap, reason = block_end, "memory_block_end"

    start_obj = _safe_call(entry_obj, "add", 1)
    if start_obj is None:
        return cap, reason

    fm = _safe_call(program, "getFunctionManager")
    funcs = _safe_call(fm, "getFunctions", start_obj, True) if fm is not None else None
    if funcs is not None:
        try:
            for probes, other in enumerate(funcs):
                if probes >= _HORIZON_MAX_FUNCTION_PROBES:
                    break
                other_entry = _addr_int(_safe_call(other, "getEntryPoint"))
                if other_entry is None or other_entry <= entry:
                    continue
                if other_entry - 1 < cap:
                    cap, reason = other_entry - 1, "next_function"
                break
        except Exception:
            pass

    st = _safe_call(program, "getSymbolTable")
    syms = _safe_call(st, "getPrimarySymbolIterator", start_obj, True) if st is not None else None
    if syms is not None:
        try:
            for probes, sym in enumerate(syms):
                if probes >= _HORIZON_MAX_SYMBOL_PROBES:
                    break
                sym_addr = _addr_int(_safe_call(sym, "getAddress"))
                if sym_addr is None or sym_addr <= entry:
                    continue
                if sym_addr > cap:
                    break
                if bool(_safe_call(sym, "isExternal")):
                    continue
                if str(_safe_call(sym, "getSymbolType") or "").strip().lower() == "function":
                    cap, reason = sym_addr - 1, "next_function_symbol"
                    break
        except Exception:
            pass
    return cap, reason


def _collect_function_horizon_instructions(
    program: Any,
    func: Any,
    max_instructions: int = 4000,
    max_span_bytes: int = 262144,
    *,
    entry_obj: Any = None,
) -> dict[str, Any]:
    """Instructions of ``func`` across its true horizon (read-only, bounded).

    OLLVM indirect branches (``BR xN``) routinely truncate Ghidra's ``getBody()`` to the prefix
    before the first unresolved jump, and leave undefined bytes after ``br x8``. When the body
    contains an indirect branch, its span ends before the horizon, or ``func`` is ``None``
    (uncreated-function read-only slice), the listing is scanned forward from the entry up to
    that horizon and any executable/initialized undefined gaps are decoded in-memory via
    Ghidra's read-only ``PseudoDisassembler`` without mutating ProgramDB.
    """

    cap = max(1, int(max_instructions))
    listing = _safe_call(program, "getListing")
    body = _safe_call(func, "getBody") if func is not None else None
    body_insns: list[Any] = []
    scan_truncated = False
    if listing is not None and body is not None:
        insn_iter = _safe_call(listing, "getInstructions", body, True)
        if insn_iter is not None:
            try:
                for insn in insn_iter:
                    if len(body_insns) >= cap:
                        scan_truncated = True
                        break
                    body_insns.append(insn)
            except TypeError:
                pass

    result: dict[str, Any] = {
        "instructions": body_insns,
        "horizon_expanded": False,
        "body_instruction_count": len(body_insns),
        "horizon_instruction_count": len(body_insns),
        "pseudo_disassembled_count": 0,
        "scan_truncated": scan_truncated,
        "horizon_end": None,
        "horizon_boundary": None,
        "horizon_end_int": None,
    }
    if entry_obj is None and func is not None:
        entry_obj = _safe_call(func, "getEntryPoint")
    entry = _addr_int(entry_obj)
    if entry_obj is None or entry is None:
        return result

    horizon_end, boundary = _function_horizon_end(program, entry_obj, entry, max_span_bytes)
    result["horizon_end"] = f"0x{horizon_end:x}"
    result["horizon_boundary"] = boundary
    result["horizon_end_int"] = horizon_end

    body_max = _addr_int(_safe_call(body, "getMaxAddress")) if body is not None else None
    has_indirect = any(_insn_is_indirect_branch(insn) for insn in body_insns)
    span_short = func is None or (body_max is not None and body_max < horizon_end)
    if scan_truncated or not (has_indirect or span_short):
        return result

    fm = _safe_call(program, "getFunctionManager")
    seen: set[int] = set()
    merged: list[tuple[int, Any]] = []
    for insn in body_insns:
        _, a = _insn_addr(insn)
        if a is not None:
            seen.add(a)
        merged.append((a if a is not None else -1, insn))
    added = 0
    visited = 0
    effective_end = horizon_end

    fwd_iter = _safe_call(listing, "getInstructions", entry_obj, True) if listing is not None else None
    if fwd_iter is not None:
        try:
            for insn in fwd_iter:
                visited += 1
                if visited > cap * 4:
                    break
                addr_obj, a = _insn_addr(insn)
                if a is None or a < entry:
                    continue
                if a > effective_end:
                    break
                if a in seen:
                    continue
                if len(merged) >= cap:
                    scan_truncated = True
                    break
                owner = _safe_call(fm, "getFunctionContaining", addr_obj) if fm is not None else None
                if owner is not None:
                    owner_entry = _addr_int(_safe_call(owner, "getEntryPoint"))
                    if func is None or (owner_entry is not None and owner_entry != entry):
                        effective_end = min(effective_end, a - 1)
                        break
                seen.add(a)
                merged.append((a, insn))
                added += 1
        except TypeError:
            pass

    # Gap-fill undefined bytes inside [entry, effective_end] using read-only PseudoDisassembler.
    pseudo_count = 0
    if not scan_truncated and len(merged) < cap and entry <= effective_end:
        step_fallback = _default_insn_step(program)
        in_range = sorted(
            ((a, insn) for a, insn in merged if entry <= a <= effective_end),
            key=lambda pair: pair[0],
        )
        gaps: list[tuple[int, int]] = []
        cursor = entry
        for a, insn in in_range:
            if a > cursor:
                gaps.append((cursor, a - 1))
            ilen = _safe_call(insn, "getLength")
            step = max(1, int(ilen)) if isinstance(ilen, int) and ilen > 0 else step_fallback
            cursor = max(cursor, a + step)
        if cursor <= effective_end:
            gaps.append((cursor, effective_end))

        if gaps:
            pseudo = _try_new_pseudo_disassembler(program)
            disasm_fn = getattr(pseudo, "disassemble", None) if pseudo is not None else None
            if callable(disasm_fn):
                get_defined_data = (
                    getattr(listing, "getDefinedDataAt", None) if listing is not None else None
                )
                hit_other_func = False
                for gap_start, gap_end in gaps:
                    if len(merged) >= cap or hit_other_func:
                        if len(merged) >= cap:
                            scan_truncated = True
                        break
                    start_addr_obj = _addr_at_offset(entry_obj, entry, gap_start)
                    if start_addr_obj is None:
                        continue
                    ok_exec, block_end = _block_is_exec_initialized(program, start_addr_obj)
                    if not ok_exec:
                        continue
                    if block_end is not None:
                        gap_end = min(gap_end, block_end)
                    cur = gap_start
                    consec_failures = 0
                    while cur <= gap_end and len(merged) < cap:
                        if cur in seen:
                            cur += step_fallback
                            continue
                        cur_addr = _addr_at_offset(entry_obj, entry, cur)
                        if cur_addr is None:
                            break
                        owner = (
                            _safe_call(fm, "getFunctionContaining", cur_addr)
                            if fm is not None
                            else None
                        )
                        if owner is not None:
                            owner_entry = _addr_int(_safe_call(owner, "getEntryPoint"))
                            if func is None or (owner_entry is not None and owner_entry != entry):
                                hit_other_func = True
                                break
                        if callable(get_defined_data):
                            try:
                                ddata = get_defined_data(cur_addr)
                            except Exception:
                                ddata = None
                            if ddata is not None:
                                dlen = _safe_call(ddata, "getLength")
                                dstep = (
                                    max(step_fallback, int(dlen))
                                    if isinstance(dlen, int) and dlen > 0
                                    else step_fallback
                                )
                                consec_failures += 1
                                if consec_failures >= _HORIZON_MAX_PSEUDO_FAILURES:
                                    break
                                cur += dstep
                                continue
                        try:
                            pinsn = disasm_fn(cur_addr)
                        except Exception:
                            pinsn = None
                        if pinsn is not None:
                            consec_failures = 0
                            plen = _safe_call(pinsn, "getLength")
                            ins_len = (
                                max(1, int(plen))
                                if isinstance(plen, int) and plen > 0
                                else step_fallback
                            )
                            seen.add(cur)
                            merged.append((cur, pinsn))
                            added += 1
                            pseudo_count += 1
                            cur += ins_len
                        else:
                            consec_failures += 1
                            if consec_failures >= _HORIZON_MAX_PSEUDO_FAILURES:
                                break
                            cur += step_fallback
                    if len(merged) >= cap:
                        scan_truncated = True
                        break

    result["pseudo_disassembled_count"] = pseudo_count
    if added:
        merged.sort(key=lambda pair: pair[0])
        result["instructions"] = [insn for _, insn in merged]
        result["horizon_expanded"] = True
        result["horizon_instruction_count"] = len(merged)
    result["scan_truncated"] = scan_truncated
    return result


def _build_degraded_skeleton(
    program: Any,
    function: Any,
    *,
    radar_finding: Any = None,
    horizon: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bounded semantic summary of a function the decompiler could not render (read-only).

    Scans the full function horizon (see :func:`_collect_function_horizon_instructions`) so an
    indirect-branch-truncated Ghidra body still yields the complete call/string/constant set.
    """
    listing = _safe_call(program, "getListing")
    body = _safe_call(function, "getBody")
    size_bytes: int | None = None
    num = _safe_call(body, "getNumAddresses") if body is not None else None
    if num is not None:
        try:
            size_bytes = int(num)
        except Exception:
            size_bytes = None
    if horizon is None:
        horizon = _collect_function_horizon_instructions(
            program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS
        )
    insn_iter: Any = horizon.get("instructions") or ()

    call_counts: dict[str, int] = {}
    call_names: dict[str, str | None] = {}
    indirect_calls = 0
    strings: dict[str, str] = {}
    globals_: dict[str, int] = {}
    constants: dict[int, int] = {}
    csel_count = 0
    cmp_count = 0
    indirect_branch_count = 0
    insn_count = 0
    scan_truncated = bool(horizon.get("scan_truncated"))
    movz_regs: dict[str, int] = {}

    def _note_constant(value: int) -> None:
        v = value & 0xFFFFFFFFFFFFFFFF
        if _is_interesting_constant(v):
            constants[v] = constants.get(v, 0) + 1

    if insn_iter is not None:
        try:
            iterator = iter(insn_iter)
        except TypeError:
            iterator = iter(())
        for insn in iterator:
            if insn_count >= _SKELETON_MAX_SCAN_INSNS:
                scan_truncated = True
                break
            insn_count += 1
            try:
                mn, ops = _insn_mnemonic_ops(insn)
            except Exception:
                continue
            if mn.startswith("csel") or mn.startswith("csinc") or mn.startswith("cmov"):
                csel_count += 1
            elif mn in ("cmp", "cmn", "tst", "subs"):
                cmp_count += 1
            elif mn in ("br", "braa", "brab", "braaz", "brabz", "jmp") and ops and "0x" not in ops.lower():
                indirect_branch_count += 1

            flow = _safe_call(insn, "getFlowType")
            is_call = bool(_safe_call(flow, "isCall")) if flow is not None else False
            if not is_call and mn in _CALL_MNEMONIC_SET:
                is_call = True

            refs = _safe_call(insn, "getReferencesFrom") or ()
            call_target_seen = False
            try:
                ref_list = list(refs)
            except TypeError:
                ref_list = []
            for ref in ref_list:
                to_addr = _safe_call(ref, "getToAddress")
                if to_addr is None:
                    continue
                rtype = _safe_call(ref, "getReferenceType")
                ref_is_call = bool(_safe_call(rtype, "isCall")) if rtype is not None else False
                ref_is_flow = bool(_safe_call(rtype, "isFlow")) if rtype is not None else False
                key = f"0x{_addr_int(to_addr) or 0:x}"
                if is_call and (ref_is_call or ref_is_flow or rtype is None):
                    call_counts[key] = call_counts.get(key, 0) + 1
                    if key not in call_names:
                        call_names[key] = _target_name(program, to_addr)
                    call_target_seen = True
                    continue
                if ref_is_flow:
                    continue
                text = _string_at(listing, to_addr)
                if text is not None:
                    if key not in strings and len(strings) < _SKELETON_MAX_STRINGS * 4:
                        strings[key] = text
                else:
                    globals_[key] = globals_.get(key, 0) + 1
            if is_call and not call_target_seen:
                flows = _safe_call(insn, "getFlows") or ()
                try:
                    flow_list = list(flows)
                except TypeError:
                    flow_list = []
                if flow_list:
                    for dest in flow_list:
                        key = f"0x{_addr_int(dest) or 0:x}"
                        call_counts[key] = call_counts.get(key, 0) + 1
                        if key not in call_names:
                            call_names[key] = _target_name(program, dest)
                else:
                    indirect_calls += 1

            # Immediates: direct scalars and ARM64 MOVZ/MOVK split constants.
            imm_matches = _IMM_RE.findall(ops.split("[", 1)[0]) if ops else []
            reg = ops.split(",", 1)[0].strip().lower() if ops else ""
            if mn in ("movz", "mov", "movn") and imm_matches and reg:
                try:
                    imm = int(imm_matches[0], 0)
                except ValueError:
                    imm = None
                if imm is not None:
                    shift_m = _SHIFT_RE.search(ops)
                    shift = int(shift_m.group(1), 0) if shift_m else 0
                    if mn == "movn":
                        imm = ~(imm << shift) & 0xFFFFFFFFFFFFFFFF
                    else:
                        imm = (imm << shift) & 0xFFFFFFFFFFFFFFFF
                    movz_regs[reg] = imm
                    _note_constant(imm)
                continue
            if mn == "movk" and imm_matches and reg in movz_regs:
                try:
                    imm = int(imm_matches[0], 0) & 0xFFFF
                except ValueError:
                    continue
                shift_m = _SHIFT_RE.search(ops)
                shift = int(shift_m.group(1), 0) if shift_m else 0
                merged = (movz_regs[reg] & ~(0xFFFF << shift)) | (imm << shift)
                movz_regs[reg] = merged & 0xFFFFFFFFFFFFFFFF
                _note_constant(movz_regs[reg])
                continue
            if reg:
                movz_regs.pop(reg, None)
            for raw_imm in imm_matches[:2]:
                try:
                    _note_constant(int(raw_imm, 0))
                except ValueError:
                    continue

    calls_sorted = sorted(call_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    globals_sorted = sorted(globals_.items(), key=lambda kv: (-kv[1], kv[0]))
    consts_sorted = sorted(constants.items(), key=lambda kv: (-kv[1], kv[0]))

    cff: dict[str, Any] = {
        "csel_count": csel_count,
        "cmp_count": cmp_count,
        "indirect_branch_count": indirect_branch_count,
    }
    if radar_finding is not None:
        for field in ("cff_score", "bcf_score", "mba_score", "overall_score"):
            val = getattr(radar_finding, field, None)
            if isinstance(val, int):
                cff[field] = val
        tags = getattr(radar_finding, "tags", None)
        if tags:
            cff["tags"] = list(tags)[:8]
        cff["detected"] = bool(getattr(radar_finding, "cff_score", 0) >= 50 or tags)
    else:
        cff["detected"] = bool(
            insn_count >= 64 and (indirect_branch_count > 0 or csel_count * 20 >= insn_count)
        )

    skeleton: dict[str, Any] = {
        "function_size": size_bytes,
        "instruction_count": insn_count,
        "instruction_scan_truncated": scan_truncated,
        "horizon_expanded": bool(horizon.get("horizon_expanded")),
        "body_instruction_count": int(horizon.get("body_instruction_count") or 0),
        "horizon_instruction_count": int(horizon.get("horizon_instruction_count") or 0),
        "pseudo_disassembled_count": int(horizon.get("pseudo_disassembled_count") or 0),
        **(
            {"horizon_end": horizon["horizon_end"], "horizon_boundary": horizon.get("horizon_boundary")}
            if horizon.get("horizon_expanded") and horizon.get("horizon_end")
            else {}
        ),
        "ollvm_signal": cff,
        "calls": [
            {"target": addr, "name": call_names.get(addr), "count": count}
            for addr, count in calls_sorted[:_SKELETON_MAX_CALLS]
        ],
        "calls_total": len(calls_sorted),
        "calls_truncated": len(calls_sorted) > _SKELETON_MAX_CALLS,
        "indirect_call_sites": indirect_calls,
        "strings": [
            {"address": addr, "value": text}
            for addr, text in list(strings.items())[:_SKELETON_MAX_STRINGS]
        ],
        "strings_truncated": len(strings) > _SKELETON_MAX_STRINGS,
        "global_refs": [
            {"address": addr, "count": count}
            for addr, count in globals_sorted[:_SKELETON_MAX_GLOBALS]
        ],
        "global_refs_truncated": len(globals_sorted) > _SKELETON_MAX_GLOBALS,
        "constants": [
            {
                "value": f"0x{value:x}",
                "count": count,
                **({"label": _WELL_KNOWN_CONSTANTS[value]} if value in _WELL_KNOWN_CONSTANTS else {}),
            }
            for value, count in consts_sorted[:_SKELETON_MAX_CONSTANTS]
        ],
        "constants_truncated": len(consts_sorted) > _SKELETON_MAX_CONSTANTS,
    }
    return skeleton


def _skeleton_next_step(entry_point: str, registry: Any) -> str:
    """Actionable next step; optional dynamic/symbolic tools are mentioned only when registered."""
    steps = [
        f"inspect(kind='deobfuscate', target='{entry_point}') 恢复真实 CFG/跳表",
        f"decompile(address='{entry_point}', slice_addresses=[...]/hot_path_pcs=[...]) 只读微反编译局部切片",
        "edit(action='apply_deobfuscation') 写回后用更大 timeout_seconds/max_instructions 重试 decompile",
    ]
    get_tool = getattr(registry, "get", None)
    if callable(get_tool):
        try:
            if get_tool("unidbg_emulate") is not None:
                steps.append(f"emulate(action='call', entry='{entry_point}') 动态求值")
        except Exception:
            pass
        try:
            if get_tool("sym_analyze") is not None:
                steps.append("sym_analyze(action='simplify_mba') 化简 MBA 表达式")
        except Exception:
            pass
    return "；".join(steps)


def _radar_finding_for(
    workspace: Any,
    program_id: str,
    function: Any,
    name: str,
    *,
    horizon_end: int | None = None,
    program: Any = None,
) -> Any:
    """Best-effort OLLVM radar finding for ``function`` (no size threshold); None when unavailable.

    ``horizon_end`` (inclusive) widens the scan past an indirect-branch-truncated Ghidra body.
    """
    try:
        body = _safe_call(function, "getBody")
        entry_int = ollvm_radar._coerce_addr(_safe_call(function, "getEntryPoint"))
        max_int = ollvm_radar._coerce_addr(_safe_call(body, "getMaxAddress")) if body is not None else None
        if horizon_end is not None and (max_int is None or horizon_end > max_int):
            max_int = horizon_end
        if entry_int is None or max_int is None or max_int < entry_int:
            return None
        mirror = ollvm_radar.resolve_workspace_mirror(workspace, program_id)
        if mirror is None:
            return None
        prog = program if program is not None else _safe_call(function, "getProgram")
        findings = ollvm_radar.scan_arm64_ollvm_functions(
            mirror,
            [(entry_int, max_int + 1, name)],
            min_score=0,
            arch=ollvm_radar.radar_arch_for_program(prog),
        )
        return findings[0] if findings else None
    except Exception:
        return None


def register_analysis_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def decompile_function(
        program_id: str,
        address: str,
        timeout_seconds: int = 30,
        max_chars: int = 50_000,
        resolve_objc: bool = True,
        max_instructions: int | None = None,
        force: bool = False,
        slice_addresses: list[str | int] | None = None,
        hot_path_pcs: list[str | int] | None = None,
        auto_synthesize: bool | None = None,
    ) -> dict[str, Any]:
        if not 1 <= timeout_seconds <= 300:
            raise ToolInputError("timeout_seconds 必须在 1 到 300 之间")
        if not 1 <= max_chars <= 200_000:
            raise ToolInputError("max_chars 必须在 1 到 200000 之间")
        if max_instructions is not None and not 1_000 <= max_instructions <= 10_000_000:
            raise ToolInputError("max_instructions 必须在 1000 到 10000000 之间")
        want_micro_slice = slice_addresses is not None or hot_path_pcs is not None
        if want_micro_slice and not slice_addresses and not hot_path_pcs:
            raise ToolInputError("slice_addresses 或 hot_path_pcs 至少需要提供一个目标地址")
        should_synthesize = bool(force) if auto_synthesize is None else bool(auto_synthesize)
        deadline = time.monotonic() + float(timeout_seconds)
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        target_addr = _address(api, address)
        function = api.getFunctionContaining(target_addr)
        trampoline_hops: list[dict[str, str]] = []
        trampoline_tail_addr = target_addr
        trampoline_tail_hops: list[dict[str, str]] = []
        if function is None and not want_micro_slice:
            tramp_fn, tramp_addr, tramp_hops = _follow_readonly_trampoline(
                api, program, target_addr
            )
            if tramp_fn is not None:
                function = tramp_fn
                target_addr = tramp_addr
                trampoline_hops = tramp_hops
            elif tramp_hops:
                trampoline_tail_addr = tramp_addr
                trampoline_tail_hops = tramp_hops
        if want_micro_slice:
            # 严格只读：在任何种子函数物化或 ProgramDB 写路径之前直接执行局部微反编译。
            if function is not None:
                identity = _identity(function)
                entry_obj = _safe_call(function, "getEntryPoint")
                horizon = _collect_function_horizon_instructions(
                    program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS
                )
            else:
                target_str = str(target_addr)
                identity = {"name": f"unassigned_{target_str}", "entry_point": target_str}
                entry_obj = target_addr
                horizon = _collect_function_horizon_instructions(
                    program,
                    None,
                    max_instructions=_SKELETON_MAX_SCAN_INSNS,
                    entry_obj=target_addr,
                )
            listing = _safe_call(program, "getListing")
            entry_int = _addr_int(entry_obj)

            def _va_to_addr(va: int) -> Any | None:
                if entry_obj is not None:
                    addr_obj = _safe_call(entry_obj, "getNewAddress", va)
                    if addr_obj is not None:
                        return addr_obj
                return _safe_call(api, "toAddr", f"0x{va:x}")

            def _resolve_symbol(va: int) -> str | None:
                addr_obj = _va_to_addr(va)
                return _target_name(program, addr_obj) if addr_obj is not None else None

            def _resolve_string(va: int) -> str | None:
                addr_obj = _va_to_addr(va)
                return _string_at(listing, addr_obj) if addr_obj is not None else None

            try:
                arch_name = str(ollvm_radar.radar_arch_for_program(program) or "arm64")
            except Exception:
                arch_name = "arm64"

            try:
                slice_result = micro_decompile.micro_decompile_slice(
                    horizon.get("instructions") or (),
                    entry_va=entry_int if entry_int is not None else identity["entry_point"],
                    slice_addrs=slice_addresses,
                    hot_path_pcs=hot_path_pcs,
                    arch=arch_name,
                    symbol_resolver=_resolve_symbol,
                    string_resolver=_resolve_string,
                )
            except ValueError as exc:
                raise ToolInputError(
                    "slice_addresses 或 hot_path_pcs 包含无法解析的地址或区间参数"
                ) from exc

            pseudo = str(slice_result.get("pseudocode") or "")
            truncated = bool(slice_result.get("truncated")) or len(pseudo) > max_chars
            return {
                **identity,
                **slice_result,
                "pseudocode": pseudo[:max_chars],
                "c": pseudo[:max_chars],
                "truncated": truncated,
                "objc_messages_resolved": False,
                "decompile_status": "micro_slice",
                "degraded": False,
                "shielded": False,
                "horizon_expanded": bool(horizon.get("horizon_expanded")),
                "horizon_instruction_count": int(horizon.get("horizon_instruction_count") or 0),
                "pseudo_disassembled_count": int(horizon.get("pseudo_disassembled_count") or 0),
            }
        if function is None:
            addr_int = _parse_addr_int(address)
            if addr_int is None:
                get_offset = getattr(target_addr, "getOffset", None)
                if callable(get_offset):
                    try:
                        addr_int = int(get_offset())
                    except Exception:
                        addr_int = None
            materialize_fn = getattr(workspace, "materialize_seed_function", None)
            if addr_int is not None and callable(materialize_fn) and auto_synthesize is not True:
                seed_checker = getattr(workspace, "needs_seed_materialization", None)
                if callable(seed_checker):
                    # 仅当 _decompile_requires_write_lock 已为该请求申请独占写锁时才允许就地物化，
                    # 绝不在共享读锁下修改 ProgramDB。
                    if bool(seed_checker(program_id, address)):
                        function = materialize_fn(program_id, addr_int)
                    elif not should_synthesize and not force:
                        load_seeds = getattr(workspace, "load_seed_catalog", None)
                        catalog = load_seeds(program_id) if callable(load_seeds) else None
                        seed = (
                            catalog.lookup_enclosing(addr_int)
                            if catalog is not None
                            else None
                        )
                        if seed is not None:
                            reason = _uncreated_function_preview(program, target_addr)
                            raise ToolInputError(
                                f"地址未包含在函数中：{address}{reason}"
                                "（检测到种子函数，但当前为只读并发锁，禁止就地物化；"
                                "请先使用 edit(action='function_create', args={'address': ...}) 或重新分析）"
                            )
                else:
                    function = materialize_fn(program_id, addr_int)
            if function is None:
                if should_synthesize:
                    synthesized: dict[str, Any] | None = None
                    if trampoline_tail_hops:
                        synthesized = _synthesize_readonly_function(
                            workspace,
                            api,
                            program,
                            program_id,
                            trampoline_tail_addr,
                            requested_address=address,
                            max_chars=max_chars,
                            trampoline_hops=trampoline_tail_hops,
                        )
                    if synthesized is None:
                        synthesized = _synthesize_readonly_function(
                            workspace,
                            api,
                            program,
                            program_id,
                            target_addr,
                            requested_address=address,
                            max_chars=max_chars,
                        )
                    if synthesized is not None:
                        return synthesized
                if force or should_synthesize:
                    insns = _collect_pseudo_fallback_disassembly(program, target_addr)
                    target_str = str(target_addr)
                    fallback_out: dict[str, Any] = {
                        "name": f"unassigned_{target_str}",
                        "entry_point": target_str,
                        "function_name": None,
                        "address": target_str,
                        "c": "",
                        "code": "",
                        "truncated": False,
                        "objc_messages_resolved": False,
                        "decompile_status": "unassigned_disassembly_fallback",
                        "degraded": True,
                        "shielded": False,
                        "decompile_timed_out": False,
                        "empty_c_fallback": False,
                        "disassembly": insns,
                        "disassembly_source": "disassemble_range",
                        "instruction_count": len(insns),
                        "next_step_hint": (
                            f"地址 {address} 未包含在任何 Ghidra 函数内，已只读反汇编降级返回；"
                            "如需反编译，请先使用 edit(action='function_create', args={'address': ...}) 创建函数或检查入口地址。"
                        ),
                    }
                    if trampoline_tail_hops:
                        fallback_out["trampoline_hops"] = list(trampoline_tail_hops)
                    return fallback_out
                reason = _uncreated_function_preview(program, target_addr)
                raise ToolInputError(f"地址未包含在函数中：{address}{reason}")
        identity = _identity(function)
        if not force:
            shield_guard = _check_decompile_shield(workspace, program_id, function, identity)
            if shield_guard is not None:
                shielded_out: dict[str, Any] = {
                    **identity,
                    "c": "",
                    "truncated": False,
                    "objc_messages_resolved": False,
                    "decompile_status": "shielded",
                    "degraded": True,
                    "shielded": True,
                    "decompile_timed_out": False,
                    "empty_c_fallback": False,
                    "decompile_guard": shield_guard.to_dict(),
                    "degraded_skeleton": _build_degraded_skeleton(program, function),
                    "next_step": _skeleton_next_step(identity["entry_point"], registry),
                    "recommended_action": shield_guard.recommended_action,
                    "next_step_hint": (
                        f"Function {identity['name']} ({shield_guard.function_size} bytes, "
                        f"cff_score={shield_guard.cff_score}) was shielded from direct decompilation. "
                        "Run inspect(kind='deobfuscate', target=...) first, or re-call with force=True to bypass."
                    ),
                }
                if trampoline_hops:
                    shielded_out["trampoline_hops"] = list(trampoline_hops)
                return shielded_out
        # 严禁在 decompile 共享读锁下触发按需 ObjC 写库解析（避免 97.9% 写锁护航）：
        # 若程序处于 objc_messages=="pending" 且该函数尚未解析，跳过按需解析直接反编译；
        # 调用方可用 analyzer_run 或 Arm64ObjcParallelResolver 显式解析。
        messages_resolved = False
        if resolve_objc:
            objc_checker = getattr(workspace, "needs_objc_resolve", None)
            pending_objc = False
            if callable(objc_checker):
                try:
                    pending_objc = bool(objc_checker(program_id, identity["entry_point"]))
                except TypeError:
                    pending_objc = bool(objc_checker(program_id))
            if not pending_objc:
                remaining_for_objc = max(0.0, deadline - time.monotonic())
                objc_cap = min(remaining_for_objc * 0.3, 8.0)
                if objc_cap > 0.0:
                    objc_budget = max(1, int(objc_cap))
                    messages_resolved = workspace.resolve_objc_messages(
                        program_id, function, timeout_seconds=objc_budget
                    )

        search_path_fn = getattr(workspace, "search_index_path", None)
        index_path = search_path_fn(program_id) if callable(search_path_fn) else None
        decomp_db = decompile_cache_path(index_path) if isinstance(index_path, Path) else None
        gen = search_index.get_program_generation(program_id)

        if not force:
            neg_hit = _neg_cache_get(
                workspace,
                program_id,
                identity["entry_point"],
                gen,
                timeout_seconds,
                max_instructions=max_instructions,
            )
            if neg_hit is not None:
                neg_hit["negative_cache_hit"] = True
                if trampoline_hops:
                    neg_hit["trampoline_hops"] = list(trampoline_hops)
                return neg_hit

        def _run_decompile() -> str:
            if decomp_db is not None and not force:
                cached_text = get_cached_decompile(
                    decomp_db,
                    entry_point=identity["entry_point"],
                    max_instructions=max_instructions,
                    objc_resolved=messages_resolved,
                    generation=gen,
                )
                if cached_text is not None and cached_text.strip():
                    return cached_text
            remaining_decomp = max(
                1, min(timeout_seconds, int(math.ceil(deadline - time.monotonic())))
            )
            with decompiled(
                program,
                function,
                remaining_decomp,
                max_instructions=max_instructions,
                workspace=workspace,
                program_id=program_id,
                deadline=deadline,
            ) as results:
                decompiled_function = results.getDecompiledFunction()
                if decompiled_function is None:
                    raise _DecompileFailedError(
                        "反编译完成但没有生成 C 文本", reason="empty_c_fallback"
                    )
                c_text = str(decompiled_function.getC() or "")
                if not c_text.strip():
                    raise _DecompileFailedError(
                        "反编译完成但生成了空 C 文本", reason="empty_c_fallback"
                    )
            if decomp_db is not None:
                put_cached_decompile(
                    decomp_db,
                    entry_point=identity["entry_point"],
                    max_instructions=max_instructions,
                    objc_resolved=messages_resolved,
                    generation=gen,
                    c_text=c_text,
                )
            return c_text

        cached_loader = getattr(workspace, "cached_artifact", None)
        try:
            if callable(cached_loader) and not force:
                cache_key = (
                    f"decompile:{identity['entry_point']}:{max_instructions}:"
                    f"{1 if messages_resolved else 0}:gen{gen}"
                )
                text = str(cached_loader(program_id, cache_key, _run_decompile))
            else:
                text = _run_decompile()
            if not text.strip():
                raise _DecompileFailedError(
                    "反编译完成但生成了空 C 文本", reason="empty_c_fallback"
                )
        except _DecompileFailedError as exc:
            reason = getattr(exc, "reason", "decompile_failed")
            truncated_flag: list[bool] = []
            insns = _collect_fallback_disassembly(program, function, truncated_out=truncated_flag)
            fallback_source = "listing"
            if not insns:
                fallback_addr = target_addr
                get_ep = getattr(function, "getEntryPoint", None)
                if callable(get_ep):
                    try:
                        ep_obj = get_ep()
                        if ep_obj is not None and callable(getattr(ep_obj, "add", None)):
                            fallback_addr = ep_obj
                    except Exception:
                        pass
                insns = _collect_pseudo_fallback_disassembly(program, fallback_addr)
                if not insns and fallback_addr is not target_addr:
                    insns = _collect_pseudo_fallback_disassembly(program, target_addr)
                if insns:
                    fallback_source = "disassemble_range"
                    if len(insns) >= _DECOMPILE_FALLBACK_MAX_INSNS:
                        truncated_flag.append(True)
            if not insns and reason == "decompile_failed":
                raise
            horizon = _collect_function_horizon_instructions(
                program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS
            )
            skeleton = _build_degraded_skeleton(
                program,
                function,
                radar_finding=_radar_finding_for(
                    workspace,
                    program_id,
                    function,
                    identity["name"],
                    horizon_end=horizon["horizon_end_int"] if horizon["horizon_expanded"] else None,
                    program=program,
                ),
                horizon=horizon,
            )
            skel_count = skeleton.get("instruction_count")
            if isinstance(skel_count, int) and skel_count > len(insns):
                truncated_flag.append(True)
            is_timed_out = reason == "decompile_timed_out"
            is_empty_c = reason == "empty_c_fallback"
            status = (
                "decompile_timed_out"
                if is_timed_out
                else "empty_c_fallback"
                if is_empty_c
                else "degraded_fallback"
            )
            degraded_payload: dict[str, Any] = {
                **identity,
                "function_name": identity["name"],
                "address": identity["entry_point"],
                "c": "",
                "code": "",
                "truncated": bool(truncated_flag),
                "objc_messages_resolved": messages_resolved,
                "decompile_status": status,
                "degraded": True,
                "shielded": False,
                "decompile_timed_out": is_timed_out,
                "empty_c_fallback": is_empty_c,
                "decompile_error": str(exc),
                "disassembly": insns,
                "disassembly_source": fallback_source,
                "instruction_count": len(insns),
                "disassembly_truncated": bool(truncated_flag),
                "degraded_skeleton": skeleton,
                "next_step": _skeleton_next_step(identity["entry_point"], registry),
                "next_step_hint": _DECOMPILE_FALLBACK_HINT,
            }
            if is_timed_out:
                _neg_cache_put(
                    workspace,
                    program_id,
                    identity["entry_point"],
                    gen,
                    timeout_seconds,
                    degraded_payload,
                    max_instructions=max_instructions,
                )
            if trampoline_hops:
                degraded_payload["trampoline_hops"] = list(trampoline_hops)
            return degraded_payload
        _neg_cache_evict(workspace, program_id, identity["entry_point"], gen)
        ok_out: dict[str, Any] = {
            **identity,
            "c": text[:max_chars],
            "truncated": len(text) > max_chars,
            "objc_messages_resolved": messages_resolved,
        }
        if trampoline_hops:
            ok_out["trampoline_hops"] = list(trampoline_hops)
        return ok_out

    def _decompile_requires_write_lock(bound_args: dict[str, Any]) -> bool:
        if bound_args.get("slice_addresses") is not None or bound_args.get("hot_path_pcs") is not None:
            return False
        if bound_args.get("auto_synthesize") is True:
            return False
        program_id = bound_args.get("program_id")
        if not isinstance(program_id, str):
            return False
        address = bound_args.get("address")
        seed_checker = getattr(workspace, "needs_seed_materialization", None)
        if callable(seed_checker):
            try:
                if bool(seed_checker(program_id, address if isinstance(address, str) else None)):
                    return True
            except Exception:
                pass
        return False

    decompile_function._requires_write_lock = _decompile_requires_write_lock  # type: ignore[attr-defined]

    def call_graph(program_id: str, address: str, limit: int = 100) -> dict[str, object]:
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        api = workspace.get(program_id)
        function = _function(api, address)
        callers = list(islice(function.getCallingFunctions(None), limit + 1))
        callees = list(islice(function.getCalledFunctions(None), limit + 1))
        callers_truncated = len(callers) > limit
        callees_truncated = len(callees) > limit
        callers = sorted(callers[:limit], key=lambda item: str(item.getEntryPoint()))
        callees = sorted(callees[:limit], key=lambda item: str(item.getEntryPoint()))
        return {
            "function": _identity(function),
            "callers": [_identity(item) for item in callers],
            "callees": [_identity(item) for item in callees],
            "callers_truncated": callers_truncated,
            "callees_truncated": callees_truncated,
        }

    def control_flow_graph(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        function = _function(api, address)
        helper = _load_fast_listing_helper()
        if helper is not None:
            payload: dict[str, Any] | None = None
            try:
                cfg_fn = getattr(helper, "exportInstructionCfgJson", None)
                if callable(cfg_fn):
                    raw = cfg_fn(program, function, 10_000)
                    if raw is not None:
                        parsed = json.loads(str(raw))
                        if isinstance(parsed, dict):
                            payload = parsed
            except Exception:
                payload = None
            if payload is not None:
                if payload.get("exceeded"):
                    raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
                has_inferred_flow = bool(payload.get("has_inferred_flow"))
                has_computed_flow = bool(payload.get("has_computed_flow"))
                nodes = list(payload.get("nodes") or ())
                edges = list(payload.get("edges") or ())
                return {
                    "function": _identity(function),
                    "nodes": nodes,
                    "edges": edges,
                    "coverage": {
                        "scope": "ghidra_function_body",
                        "defined_instructions": int(
                            payload.get("defined_instructions", len(nodes))
                        ),
                    },
                    "incomplete": True,
                    "incomplete_reasons": [
                        "ghidra_function_body_only",
                        *(
                            ["non_default_flow_targets_are_inferred"]
                            if has_inferred_flow
                            else []
                        ),
                        *(
                            ["computed_flow_targets_are_inferred"]
                            if has_computed_flow
                            else []
                        ),
                    ],
                }
        instructions = list(
            islice(
                program.getListing().getInstructions(function.getBody(), True),
                10_001,
            )
        )
        if len(instructions) > 10_000:
            raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
        nodes = [str(instruction.getAddress()) for instruction in instructions]
        node_addresses = set(nodes)
        edges: list[dict[str, str]] = []
        has_computed_flow = False
        has_inferred_flow = False
        for instruction in instructions:
            source = str(instruction.getAddress())
            fallthrough = instruction.getFallThrough()
            if fallthrough is not None and str(fallthrough) in node_addresses:
                edges.append(
                    {
                        "from": source,
                        "to": str(fallthrough),
                        "kind": "fallthrough",
                        "provenance": "instruction_fallthrough",
                        "confidence": "high",
                    }
                )
            default_flows = {str(target) for target in instruction.getDefaultFlows() or ()}
            flow_type = instruction.getFlowType()
            if flow_type.isCall():
                continue
            computed = bool(flow_type.isComputed())
            has_computed_flow = has_computed_flow or computed
            for target in instruction.getFlows() or ():
                target_text = str(target)
                if target_text not in node_addresses:
                    continue
                inferred = target_text not in default_flows
                has_inferred_flow = has_inferred_flow or inferred
                edges.append(
                    {
                        "from": source,
                        "to": target_text,
                        "kind": (
                            "computed_flow"
                            if inferred and computed
                            else "inferred_flow"
                            if inferred
                            else "direct_flow"
                        ),
                        "provenance": (
                            "ghidra_non_default_flow" if inferred else "instruction_default_flow"
                        ),
                        "confidence": "inferred" if inferred else "high",
                    }
                )
        return {
            "function": _identity(function),
            "nodes": nodes,
            "edges": edges,
            "coverage": {
                "scope": "ghidra_function_body",
                "defined_instructions": len(instructions),
            },
            "incomplete": True,
            "incomplete_reasons": [
                "ghidra_function_body_only",
                *(["non_default_flow_targets_are_inferred"] if has_inferred_flow else []),
                *(["computed_flow_targets_are_inferred"] if has_computed_flow else []),
            ],
        }

    definitions = (
        ToolDefinition(
            "decompile_function",
            """将包含指定地址的函数反编译为 C 风格文本。

输入输出与副作用：输入程序会话、函数内地址、1 到 300 秒超时、文本字符上限、可选 resolve_objc（默认 true）、可选 max_instructions（1000 到 10000000，提高超大函数的反编译器指令上限），以及可选只读局部微反编译参数 slice_addresses / hot_path_pcs（提供任一项时跳过完整 Ghidra 反编译器，零 ProgramDB 写入直接对目标块/热路径做只读伪代码切片）；返回函数身份、受限 C 文本、截断标记，以及 objc_messages_resolved（该函数的 Objective-C 消息是否已解析为 类::选择子 形式）；以 fast 档位分析且含 Objective-C 的程序，首次反编译某函数前默认会对其函数体运行 Objective-C Message Analyzer（每个函数仅一次，在事务内完成并持久化；超大二进制传 resolve_objc=false 可直接跳过，若首次按需解析超时则该会话后续自动熔断跳过以免反复等待）；除此之外只读并在调用后释放反编译器。

何时使用：理解函数高层语义时调用；核对具体机器指令时改用 instructions_list。
""",
            decompile_function,
            contract_version=2,
        ),
        ToolDefinition(
            "call_graph",
            """读取函数的一跳调用者与被调用者。

输入输出与副作用：输入程序会话、函数内地址和每个方向的结果上限；返回目标函数、受限调用者/被调用者及截断标记；只读。

何时使用：定位调用关系和影响范围时调用；分析函数内部跳转结构时改用 control_flow_graph。
""",
            call_graph,
        ),
        ToolDefinition(
            "control_flow_graph",
            """构建函数的指令级控制流边集合。

输入输出与副作用：输入程序会话和函数内地址；返回函数体内已定义指令、带来源/置信度的边、覆盖范围与不完整状态；只读，拒绝超过 10000 条指令的图。

何时使用：分析分支、循环或混淆控制流时调用；跨函数调用关系应改用 call_graph。
""",
            control_flow_graph,
            contract_version=2,
        ),
    )
    for definition in definitions:
        registry.register(definition)
