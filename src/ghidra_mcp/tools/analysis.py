"""反编译与函数图分析工具。"""

from collections.abc import Iterator
from contextlib import contextmanager
import inspect
from itertools import islice
import json
import math
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any

from .. import arm64_imm, micro_decompile, observability, ollvm_radar, search_index, seed_catalog as _seed_catalog_mod
from ..decompile_cache import decompile_cache_path, get_cached_decompile, put_cached_decompile
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace, _parse_addr_int, _rebase_seed_catalog
from ._address import parse_address as _address
from .listing import (
    _extract_exec_ranges_from_program,
    _language_id,
    _open_xref_cache,
    _try_get_memory_mirror,
)
from .navigation import ToolInputError, _new_pseudo_disassembler, unsigned_bytes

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

_SKELETON_MAX_SCAN_INSNS, _SKELETON_MAX_CALLS, _SKELETON_MAX_STRINGS = 20_000, 80, 40
_INDIRECT_JUMP_WARN_MAX_SCAN_INSNS = 250_000
_SKELETON_MAX_GLOBALS, _SKELETON_MAX_CONSTANTS, _SKELETON_STRING_MAX_CHARS = 40, 20, 120
_HORIZON_MAX_SYMBOL_PROBES, _HORIZON_MAX_FUNCTION_PROBES, _HORIZON_MAX_PSEUDO_FAILURES = 512, 64, 16
_SYNTH_MAX_BYTES, _SYNTH_MAX_INSNS, _TRAMPOLINE_MAX_HOPS = 4096, 512, 3
_MAX_CALL_GRAPH_EQUIV_ROOTS = 64
_MAX_CALL_GRAPH_THUNK_HOPS = 3
_CALL_GRAPH_MIRROR_BUDGET_SECONDS = 2.0
_CALL_GRAPH_STUB_BLOCK_RE = re.compile(
    r"(?:^|\.)(?:__stubs|__auth_stubs|__stub_helper|__objc_stubs|plt(?:\.sec|\.got)?)$",
    re.IGNORECASE,
)
_CALL_GRAPH_STUB_MNEMONICS = frozenset("b b.w ba bal b.al br braa brab braaz brabz jmp jmpq j bra adrp".split())

_CALL_MNEMONIC_SET = frozenset("bl blr blx call callq blraa blrab blraaz blrabz jal jalr".split())
_HORIZON_INDIRECT_MNEMONICS = frozenset("br braa brab braaz brabz blr blraa blrab blraaz blrabz bx blx jmp jalr jr".split())
_HORIZON_JUMP_TABLE_MNEMONICS = frozenset("tbb tbh tbb.w tbh.w".split())
_TRAMPOLINE_BRANCH_MNEMONICS = frozenset("b b.w ba bal b.al jmp jmpq j bra".split())
_SYNTH_RET_MNEMONICS = frozenset("ret retaa retab eret retq retn".split())
_SYNTH_TRAP_MNEMONICS = frozenset("udf brk hlt int3 ud2".split())
_COND_BRANCH_MNEMONICS = frozenset("cbz cbnz tbz tbnz je jne jz jnz jg jge jl jle ja jae jb jbe js jns".split())
_IMM_RE = re.compile(r"(?<![\w.])#?(-?0x[0-9a-fA-F]+|-?\d+)\b")
_SHIFT_RE = re.compile(r"lsl\s*#?(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
_BRANCH_TARGET_LABEL_RE = re.compile(r"\b(?:LAB|FUN|SUB|sub|loc|thunk|code|switchD|caseD)_(?:[\w]*_)?([0-9a-fA-F]{4,16})\b")
_WELL_KNOWN_CONSTANTS: dict[int, str] = {
    0x67452301: "md5/sha1_init_a", 0xEFCDAB89: "md5/sha1_init_b", 0x98BADCFE: "md5/sha1_init_c", 0x10325476: "md5/sha1_init_d",
    0xC3D2E1F0: "sha1_init_e", 0x5A827999: "sha1_k0", 0x6ED9EBA1: "sha1_k1", 0x8F1BBCDC: "sha1_k2", 0xCA62C1D6: "sha1_k3",
    0x6A09E667: "sha256_init_h0", 0xBB67AE85: "sha256_init_h1", 0x3C6EF372: "sha256_init_h2", 0xA54FF53A: "sha256_init_h3",
    0x428A2F98: "sha256_k0", 0x71374491: "sha256_k1", 0xD76AA478: "md5_t1", 0xE8C7B756: "md5_t2", 0x9E3779B9: "tea/xtea_delta",
    0x61C88647: "tea_delta_neg", 0xEDB88320: "crc32_poly_reflected", 0x04C11DB7: "crc32_poly", 0x82F63B78: "crc32c_poly_reflected",
    0x01000193: "fnv1a32_prime", 0x811C9DC5: "fnv1a32_offset", 0x100000001B3: "fnv1a64_prime", 0xCBF29CE484222325: "fnv1a64_offset",
    0x61707865: "chacha/salsa_sigma0", 0x3320646E: "chacha/salsa_sigma1", 0x79622D32: "chacha/salsa_sigma2",
    0x6B206574: "chacha/salsa_sigma3", 0xC66363A5: "aes_te0", 0x51F4A750: "aes_td0", 0x5BD1E995: "murmur2_m",
    0xCC9E2D51: "murmur3_c1", 0x1B873593: "murmur3_c2", 0xA3B195354A39B70D: "wyhash_p",
}


def _safe_call(obj: Any, name: str, *args: Any) -> Any:
    if not callable(fn := getattr(obj, name, None)):
        return None
    try:
        return fn(*args)
    except Exception:
        return None


def _safe_list(val: Any, limit: int | None = None) -> list[Any]:
    if val is None:
        return []
    try:
        return list(islice(val, limit)) if limit is not None else list(val)
    except TypeError:
        return []


def _addr_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if (off := _safe_call(value, "getOffset")) is not None:
        try:
            return int(off)
        except Exception:
            return None
    return _parse_addr_int(str(value))


def _insn_len(obj: Any, fallback: int) -> int:
    raw = _safe_call(obj, "getLength")
    return max(1, int(raw)) if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else fallback


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
        return name in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        return False


def _new_decompiler() -> Any:
    from ghidra.app.decompiler import DecompInterface

    return DecompInterface()


def _new_decompile_options() -> Any:
    from ghidra.app.decompiler import DecompileOptions

    return DecompileOptions()


def _function(api: Any, address: str | int) -> Any:
    if (function := api.getFunctionContaining(_address(api, address))) is None:
        raise ToolInputError(f"地址未包含在函数中：{address}")
    return function


def _identity(function: Any) -> dict[str, str]:
    return {"name": str(function.getName()), "entry_point": str(function.getEntryPoint())}


def _with_hops(payload: dict[str, Any], hops: list[dict[str, str]]) -> dict[str, Any]:
    if hops:
        payload["trampoline_hops"] = list(hops)
    return payload


def _status_fields(
    status: str, *, degraded: bool = False, shielded: bool = False,
    timed_out: bool = False, empty_c: bool = False, objc: bool = False,
) -> dict[str, Any]:
    return {
        "objc_messages_resolved": objc, "decompile_status": status, "degraded": degraded,
        "shielded": shielded, "decompile_timed_out": timed_out, "empty_c_fallback": empty_c,
    }


def _configure_and_open_decompiler(program: Any, *, max_instructions: int | None = None) -> Any:
    decompiler = _new_decompiler()
    try:
        if max_instructions is not None and callable(getattr(decompiler, "setOptions", None)):
            try:
                options = _new_decompile_options()
            except Exception:
                options = None
            if options is not None and callable(getattr(options, "setMaxInstructions", None)):
                options.setMaxInstructions(max_instructions)
                decompiler.setOptions(options)
        if not decompiler.openProgram(program):
            raise RuntimeError(f"反编译器无法打开程序：{decompiler.getLastMessage()}")
        return decompiler
    except BaseException:
        decompiler.dispose()
        raise


def _neg_cache_key(
    workspace: Any, program_id: str, entry_point: str, generation: int, max_instructions: int | None
) -> tuple[int, str, str, int, int | None]:
    return (id(workspace), program_id, entry_point, generation, max_instructions)


def _neg_cache_get(
    workspace: Any, program_id: str, entry_point: str, generation: int, timeout_seconds: int,
    max_instructions: int | None = None,
) -> dict[str, Any] | None:
    key = _neg_cache_key(workspace, program_id, entry_point, generation, max_instructions)
    with _DECOMPILE_NEG_CACHE_LOCK:
        entry = _DECOMPILE_TIMEOUT_NEG_CACHE.get(key)
        return dict(entry[1]) if entry is not None and int(timeout_seconds) <= entry[0] else None


def _neg_cache_put(
    workspace: Any, program_id: str, entry_point: str, generation: int, timeout_seconds: int,
    payload: dict[str, Any], max_instructions: int | None = None,
) -> None:
    key = _neg_cache_key(workspace, program_id, entry_point, generation, max_instructions)
    with _DECOMPILE_NEG_CACHE_LOCK:
        if len(_DECOMPILE_TIMEOUT_NEG_CACHE) >= _DECOMPILE_NEG_CACHE_MAX_ENTRIES and key not in _DECOMPILE_TIMEOUT_NEG_CACHE:
            _DECOMPILE_TIMEOUT_NEG_CACHE.pop(next(iter(_DECOMPILE_TIMEOUT_NEG_CACHE)), None)
        _DECOMPILE_TIMEOUT_NEG_CACHE[key] = (int(timeout_seconds), dict(payload))


def _neg_cache_evict(workspace: Any, program_id: str, entry_point: str, generation: int) -> None:
    prefix = (id(workspace), program_id, entry_point, generation)
    with _DECOMPILE_NEG_CACHE_LOCK:
        for key in [k for k in _DECOMPILE_TIMEOUT_NEG_CACHE if k[:4] == prefix]:
            _DECOMPILE_TIMEOUT_NEG_CACHE.pop(key, None)


def _is_timeout_message(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in ("timed out", "timeout", "time out")) or "超时" in text


class _DecompileFailedError(RuntimeError):
    def __init__(self, message: str, *, reason: str = "decompile_failed") -> None:
        super().__init__(message)
        self.reason = reason


def _try_new_pseudo_disassembler(program: Any) -> Any | None:
    try:
        return _new_pseudo_disassembler(program)
    except Exception:
        try:
            import jpype

            return jpype.JClass("ghidra.app.util.PseudoDisassembler")(program) if jpype.isJVMStarted() else None
        except Exception:
            return None


def _decode_insn(get_ins_at: Any, program: Any, addr: Any, pseudo_box: list[Any]) -> tuple[Any | None, str]:
    if callable(get_ins_at) and (ins := get_ins_at(addr)) is not None:
        return ins, "listing"
    if pseudo_box[0] is None:
        pseudo_box[0] = _try_new_pseudo_disassembler(program) or False
    return (_safe_call(pseudo_box[0], "disassemble", addr) if pseudo_box[0] else None), "pseudo_disassembly"


def _default_insn_step(program: Any) -> int:
    try:
        arch = str(ollvm_radar.radar_arch_for_program(program) or "").lower()
    except Exception:
        arch = ""
    combined = f"{arch} {str(_safe_call(_safe_call(program, 'getLanguage'), 'getProcessor') or '').lower()}"
    if "thumb" in combined:
        return 2
    if any(t in combined for t in ("arm", "aarch64", "mips", "ppc", "powerpc", "riscv", "sparc")):
        return 4
    return 1 if any(t in combined for t in ("x86", "8086", "amd64")) else 4


def _addr_at_offset(base_addr: Any, base_int: int, target_int: int) -> Any | None:
    delta = target_int - base_int
    return base_addr if delta == 0 else (_safe_call(base_addr, "add", delta) or _safe_call(base_addr, "getNewAddress", target_int))


def _block_exec_ok(program: Any, addr_obj: Any, *, allow_no_memory: bool = False) -> tuple[bool, int | None]:
    if (memory := _safe_call(program, "getMemory")) is None:
        return allow_no_memory, None
    block = _safe_call(memory, "getBlock", addr_obj)
    if block is None or _safe_call(block, "isExecute") is False or _safe_call(block, "isInitialized") is False:
        return False, None
    return True, _addr_int(_safe_call(block, "getEnd"))


def _rebased_exec_hint(program: Any, memory: Any, target_addr: Any) -> tuple[int, int] | None:
    img_base = _addr_int(_safe_call(program, "getImageBase"))
    raw_va = _addr_int(target_addr)
    if img_base is None or img_base <= 0 or raw_va is None or raw_va < 0:
        return None
    shifted_va = raw_va + img_base
    shifted_addr = _addr_at_offset(target_addr, raw_va, shifted_va)
    if shifted_addr is None:
        return None
    shifted_blk = _safe_call(memory, "getBlock", shifted_addr)
    if shifted_blk is not None and _safe_call(shifted_blk, "isInitialized") is not False and _safe_call(shifted_blk, "isExecute") is True:
        return img_base, shifted_va
    return None


def _uncreated_function_preview(program: Any, target_addr: Any) -> str:
    try:
        memory = _safe_call(program, "getMemory")
        if memory is None:
            return ""
        if (block := _safe_call(memory, "getBlock", target_addr)) is None:
            if (hint := _rebased_exec_hint(program, memory, target_addr)) is not None:
                img_base, shifted_va = hint
                return f"（unmapped；程序 image_base=0x{img_base:x}，若为未重定位偏移请尝试 0x{shifted_va:x}）"
            return "（unmapped；地址不在任何已映射内存段中）"
        blk = str(_safe_call(block, "getName") or "?").replace("/", "_")
        perm = "".join(c if _safe_call(block, fn) else "-" for c, fn in (("r", "isRead"), ("w", "isWrite"), ("x", "isExecute")))
        parts = [f"block={blk}", f"perm={perm}"]
        if _safe_call(block, "isInitialized") is False:
            parts.append("uninitialized")
        elif _safe_call(block, "isExecute") is False:
            parts.append("非可执行段")
            if (hint := _rebased_exec_hint(program, memory, target_addr)) is not None:
                _, shifted_va = hint
                parts.append(f"若为未重定位偏移请尝试 0x{shifted_va:x}")
        elif _safe_call(block, "isExecute") and (insns := _collect_pseudo_fallback_disassembly(program, target_addr, length=64, limit=6)):
            parts.append("preview=[" + "; ".join(f"{i['address']}: {i['text']}" for i in insns[:6]) + "]")
        return f"（{', '.join(parts)}）"
    except Exception:
        return ""


def _collect_pseudo_fallback_disassembly(
    program: Any, start_addr: Any, *,
    length: int = _DECOMPILE_PSEUDO_FALLBACK_BYTES, limit: int = _DECOMPILE_FALLBACK_MAX_INSNS,
) -> list[dict[str, str]]:
    if start_addr is None:
        return []
    try:
        listing = _safe_call(program, "getListing")
        get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
        pseudo_box, cursor, consumed, insns = [None], start_addr, 0, []
        while consumed < length and len(insns) < limit:
            ins, source = _decode_insn(get_ins_at, program, cursor, pseudo_box)
            if ins is None:
                break
            ins_len = max(1, int(raw_len)) if (raw_len := _safe_call(ins, "getLength")) is not None else 1
            entry: dict[str, str] = {"address": str(_safe_call(ins, "getAddress") or cursor), "text": str(ins), "source": source}
            if (raw_bytes := _safe_call(ins, "getBytes")) is not None:
                try:
                    if hx := unsigned_bytes(raw_bytes).hex():
                        entry["bytes"] = hx
                except Exception:
                    pass
            insns.append(entry)
            consumed += ins_len
            if not callable(add_fn := getattr(cursor, "add", None)):
                break
            cursor = add_fn(ins_len)
        return insns
    except Exception:
        return []


def _collect_fallback_disassembly(
    program: Any, function: Any, *,
    limit: int = _DECOMPILE_FALLBACK_MAX_INSNS, truncated_out: list[bool] | None = None,
) -> list[dict[str, str]]:
    try:
        listing, body = _safe_call(program, "getListing"), _safe_call(function, "getBody")
        items = _safe_list(_safe_call(listing, "getInstructions", body, True) if listing and body else None, limit + 1)
        if len(items) > limit and truncated_out is not None:
            truncated_out.append(True)
        return [
            {"address": str(a) if (a := _safe_call(i, "getAddress")) is not None else str(getattr(i, "address", "")), "text": str(i)}
            for i in items[:limit]
        ]
    except Exception:
        return []


def _checkout_decompiler_bounded(
    workspace: Any, checkout: Any, program_id: str, max_instructions: int | None, timeout: float
) -> Any | None:
    if _accepts_kwarg(checkout, "timeout"):
        return checkout(program_id, max_instructions, timeout=timeout)
    if "checkout_decompiler" not in getattr(workspace, "__dict__", {}):
        pool_co = getattr(getattr(workspace, "_decompiler_pool", None), "checkout", None)
        resolve_id = getattr(workspace, "_resolve_open_id", None)
        if callable(pool_co) and callable(resolve_id):
            return pool_co(resolve_id(program_id), max_instructions, timeout=timeout)
    return checkout(program_id, max_instructions)


def _record_jvm_decompile(function: Any, elapsed_ns: int, failed: bool) -> None:
    """Best-effort JVM PerfRegistry telemetry for interactive decompile calls."""
    try:
        reg = observability._load_jvm_perf_registry()
        if reg is None:
            return
        entry = _safe_call(function, "getEntryPoint")
        label = str(entry) if entry is not None else str(_safe_call(function, "getName") or "<unknown>")
        reg.recordDecompile(label, int(max(0, elapsed_ns)), bool(failed))
    except Exception:
        return


def _try_java_call_graph(
    program: Any,
    function: Any,
    *,
    direction: str = "both",
    max_depth: int = 1,
    limit: int = 100,
    monitor: Any = None,
) -> dict[str, object] | None:
    """Best-effort FastCallGraphHelper lookup; returns None when helper is unavailable or root is not found."""
    if program is None or function is None:
        return None
    try:
        import jpype

        helper = jpype.JClass("ghidra.mcp.FastCallGraphHelper") if jpype.isJVMStarted() else None
    except Exception:
        return None
    if helper is None:
        return None
    entry = _safe_call(function, "getEntryPoint")
    if entry is None:
        return None
    method = getattr(helper, "collectCallGraphJson", None)
    if not callable(method):
        return None
    try:
        include_callers = direction in {"both", "callers"}
        include_callees = direction in {"both", "callees"}
        if monitor is not None:
            try:
                raw = method(program, entry, int(max_depth), int(limit), include_callers, include_callees, monitor)
            except TypeError:
                raw = method(program, entry, int(max_depth), int(limit), include_callers, include_callees)
        else:
            raw = method(program, entry, int(max_depth), int(limit), include_callers, include_callees)
        if raw is None:
            return None
        parsed = json.loads(str(raw))
        if not isinstance(parsed, dict) or parsed.get("not_found") or parsed.get("root") is None:
            return None
        return parsed
    except Exception:
        return None


def _extract_java_call_graph_lists(
    java_cg: dict[str, object],
    *,
    eff_dir: str,
    eff_depth: int,
    limit: int,
) -> tuple[list[dict[str, object]], bool, list[dict[str, object]], bool]:
    """Normalize FastCallGraphHelper JSON output into call_graph's callers/callees contract."""

    def _fmt_records(raw_items: Any, trunc_flag: bool) -> tuple[list[dict[str, object]], bool]:
        if not isinstance(raw_items, list):
            return [], trunc_flag
        formatted: list[tuple[int, str, dict[str, object]]] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            ep = str(item.get("entry_point") if item.get("entry_point") is not None else (item.get("address") or ""))
            if not ep:
                continue
            hop = int(item.get("depth", 1) or 1)
            if hop < 1 or hop > eff_depth:
                continue
            rec: dict[str, object] = {"name": str(item.get("name") or ""), "entry_point": ep}
            if eff_depth > 1:
                rec["depth"] = hop
            if item.get("edge_kind"):
                rec["edge_kind"] = str(item["edge_kind"])
            formatted.append((hop, ep, rec))
        if eff_depth == 1:
            formatted.sort(key=lambda t: t[1])
        else:
            formatted.sort(key=lambda t: (t[0], t[1]))
        is_trunc = trunc_flag or len(formatted) > limit
        return [t[2] for t in formatted[:limit]], is_trunc

    if "callers" in java_cg or "callees" in java_cg:
        if eff_dir in {"both", "callers"}:
            callers, callers_trunc = _fmt_records(
                java_cg.get("callers"),
                bool(java_cg.get("callers_truncated", java_cg.get("truncated", False))),
            )
        else:
            callers, callers_trunc = [], False
        if eff_dir in {"both", "callees"}:
            callees, callees_trunc = _fmt_records(
                java_cg.get("callees"),
                bool(java_cg.get("callees_truncated", java_cg.get("truncated", False))),
            )
        else:
            callees, callees_trunc = [], False
        return callers, callers_trunc, callees, callees_trunc

    # Legacy {root, nodes, edges, truncated} schema: reconstruct strictly directional BFS hops.
    root_ep = str(java_cg.get("root") or "")
    nodes_by_ep: dict[str, str] = {}
    for node in (java_cg.get("nodes") if isinstance(java_cg.get("nodes"), list) else ()):  # type: ignore[union-attr]
        if isinstance(node, dict) and (addr := str(node.get("address") or node.get("entry_point") or "")):
            nodes_by_ep[addr] = str(node.get("name") or "")
    in_adj: dict[str, list[str]] = {}
    out_adj: dict[str, list[str]] = {}
    for edge in (java_cg.get("edges") if isinstance(java_cg.get("edges"), list) else ()):  # type: ignore[union-attr]
        if not isinstance(edge, dict) or str(edge.get("kind") or "call") != "call":
            continue
        src, dst = str(edge.get("from") or ""), str(edge.get("to") or "")
        if src and dst:
            in_adj.setdefault(dst, []).append(src)
            out_adj.setdefault(src, []).append(dst)

    def _bfs_dir(adj: dict[str, list[str]]) -> tuple[list[dict[str, object]], bool]:
        if not root_ep:
            return [], False
        seen = {root_ep}
        frontier = [root_ep]
        out_items: list[dict[str, object]] = []
        trunc = bool(java_cg.get("truncated", False))
        for hop in range(1, eff_depth + 1):
            nxt: list[str] = []
            candidates = sorted({nb for cur in frontier for nb in adj.get(cur, ()) if nb not in seen})
            for nb in candidates:
                if len(out_items) >= limit:
                    trunc = True
                    break
                seen.add(nb)
                rec: dict[str, object] = {"name": nodes_by_ep.get(nb, ""), "entry_point": nb}
                if eff_depth > 1:
                    rec["depth"] = hop
                out_items.append(rec)
                nxt.append(nb)
            if len(out_items) >= limit or not nxt:
                break
            frontier = nxt
        if eff_depth == 1:
            out_items.sort(key=lambda r: str(r["entry_point"]))
        else:
            out_items.sort(key=lambda r: (int(r.get("depth", 1)), str(r["entry_point"])))  # type: ignore[arg-type]
        return out_items, trunc

    callers, callers_trunc = _bfs_dir(in_adj) if eff_dir in {"both", "callers"} else ([], False)
    callees, callees_trunc = _bfs_dir(out_adj) if eff_dir in {"both", "callees"} else ([], False)
    return callers, callers_trunc, callees, callees_trunc


def _merge_call_graph_neighbors(
    primary: list[dict[str, object]],
    secondary: list[dict[str, object]],
    *,
    eff_depth: int,
    limit: int,
) -> tuple[list[dict[str, object]], bool]:
    merged_by_ep: dict[str, dict[str, object]] = {}
    for src in (primary, secondary):
        for item in src:
            ep = str(item.get("entry_point") or "")
            if not ep:
                continue
            existing = merged_by_ep.get(ep)
            if existing is None:
                merged_by_ep[ep] = dict(item)
                continue
            cur_d = int(existing.get("depth", 1))  # type: ignore[arg-type]
            new_d = int(item.get("depth", 1))  # type: ignore[arg-type]
            if new_d < cur_d or (new_d == cur_d and existing.get("edge_kind") and not item.get("edge_kind")):
                merged_by_ep[ep] = dict(item)
    items = list(merged_by_ep.values())
    if eff_depth == 1:
        items.sort(key=lambda r: str(r.get("entry_point", "")))
    else:
        items.sort(key=lambda r: (int(r.get("depth", 1)), str(r.get("entry_point", ""))))  # type: ignore[arg-type]
    return items[:limit], len(items) > limit


def _is_confirmed_uncreated_entry(
    workspace: Any, program: Any, program_id: str, cand_addr: Any
) -> bool:
    if cand_addr is None or not _block_exec_ok(program, cand_addr, allow_no_memory=True)[0]:
        return False
    cand_va = _addr_int(cand_addr)
    if cand_va is not None and (catalog := _safe_call(workspace, "load_seed_catalog", program_id)) is not None:
        if (seed := _safe_call(catalog, "lookup_enclosing", cand_va)) is not None and int(seed.entry) == cand_va:
            return True
    if (ref_mgr := _safe_call(program, "getReferenceManager")) is not None:
        for ref in _safe_list(_safe_call(ref_mgr, "getReferencesTo", cand_addr), 64):
            rt = _safe_call(ref, "getReferenceType")
            if rt is not None and bool(_safe_call(rt, "isCall")):
                return True
    if (sym_tbl := _safe_call(program, "getSymbolTable")) is not None:
        sym = _safe_call(sym_tbl, "getPrimarySymbol", cand_addr)
        if sym is not None and "block_invoke" in str(_safe_call(sym, "getName") or "").lower():
            return True
    return False


class _IbrScanTruncated(Exception):
    def __init__(self, found: tuple[str, ...]) -> None:
        super().__init__("indirect branch scan truncated")
        self.found = found


def _ibr_scan(
    program: Any,
    function: Any,
    *,
    deadline: float | None = None,
    truncated_out: list[bool] | None = None,
) -> list[str]:
    from .listing import _load_fast_listing_helper

    helper = _load_fast_listing_helper()
    if helper is not None:
        budget_ms = -1 if deadline is None else max(0, int((deadline - time.monotonic()) * 1000))
        raw = _safe_call(
            helper,
            "findUnresolvedIndirectJumps",
            program,
            function,
            max(1, int(_INDIRECT_JUMP_WARN_MAX_SCAN_INSNS)),
            int(budget_ms),
        )
        if raw is not None:
            try:
                rows = [str(x) for x in raw]
            except TypeError:
                rows = []
            if rows and rows[0] in {"0", "1"}:
                if rows[0] == "1" and truncated_out is not None:
                    truncated_out.append(True)
                return rows[1:]
    return _find_unresolved_indirect_jumps(
        program, function, deadline=deadline, truncated_out=truncated_out
    )


def _find_unresolved_indirect_jumps(
    program: Any,
    function: Any,
    *,
    deadline: float | None = None,
    truncated_out: list[bool] | None = None,
) -> list[str]:
    listing = _safe_call(program, "getListing")
    body = _safe_call(function, "getBody")
    if listing is None or body is None:
        return []
    raw_iter = _safe_call(listing, "getInstructions", body, True)
    if raw_iter is None:
        return []
    unresolved: list[str] = []
    seen: set[str] = set()
    try:
        iterator = iter(raw_iter)
    except TypeError:
        return []
    max_scan = max(1, int(_INDIRECT_JUMP_WARN_MAX_SCAN_INSNS))
    for idx, insn in enumerate(iterator):
        if idx >= max_scan:
            if truncated_out is not None:
                truncated_out.append(True)
            break
        if deadline is not None and (idx & 0x3FF) == 0 and time.monotonic() >= deadline:
            if truncated_out is not None:
                truncated_out.append(True)
            break
        flow = _safe_call(insn, "getFlowType")
        if flow is None or not (bool(_safe_call(flow, "isJump")) and bool(_safe_call(flow, "isComputed"))):
            continue
        targets = [t for t in (_safe_call(insn, "getFlows") or ()) if t is not None]
        if not targets:
            addr_str = str(_safe_call(insn, "getAddress") or "")
            if addr_str and addr_str not in seen:
                seen.add(addr_str)
                unresolved.append(addr_str)
    return unresolved


@contextmanager
def decompiled(
    program: Any, function: Any, timeout_seconds: int, *,
    max_instructions: int | None = None, workspace: Any = None,
    program_id: str | None = None, deadline: float | None = None,
) -> Iterator[Any]:
    checkout = getattr(workspace, "checkout_decompiler", None) if workspace is not None else None
    checkin = getattr(workspace, "checkin_decompiler", None) if workspace is not None else None
    release_slot = getattr(workspace, "release_decompiler_slot", None) if workspace is not None else None
    pooled = program_id is not None and callable(checkout) and callable(checkin)
    slot_acquired, decompiler = False, None
    try:
        if pooled:
            rem = max(0.0, deadline - time.monotonic()) if deadline is not None else float(timeout_seconds)
            decompiler = _checkout_decompiler_bounded(
                workspace, checkout, program_id, max_instructions,
                max(0.0, min(rem, _DECOMPILER_CHECKOUT_TIMEOUT_CAP_SECONDS)),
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
        decompile_started_ns = time.monotonic_ns()
        decompile_failed = True
        try:
            call_to = max(1, min(timeout_seconds, int(math.ceil(deadline - time.monotonic())))) if deadline is not None else timeout_seconds
            results = decompiler.decompileFunction(function, call_to, None)
            decompile_failed = not bool(results.decompileCompleted())
        except Exception as exc:
            if isinstance(exc, _DecompileFailedError):
                raise
            reason = "decompile_timed_out" if isinstance(exc, TimeoutError) or _is_timeout_message(str(exc)) else "decompile_failed"
            raise _DecompileFailedError(f"反编译失败：{exc}", reason=reason) from exc
        finally:
            _record_jvm_decompile(function, time.monotonic_ns() - decompile_started_ns, decompile_failed)
        if decompile_failed:
            last_msg = str(decompiler.getLastMessage() or "")
            timed_out = bool(_safe_call(results, "isTimedOut")) or _is_timeout_message(last_msg)
            raise _DecompileFailedError(f"反编译失败：{last_msg}", reason="decompile_timed_out" if timed_out else "decompile_failed")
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


def _radar_finding_for(
    workspace: Any, program_id: str, function: Any, name: str, *,
    horizon_end: int | None = None, program: Any = None, min_size_bytes: int = 0,
) -> Any:
    try:
        body = _safe_call(function, "getBody")
        if min_size_bytes and body is None:
            return None
        spec = ollvm_radar.extract_ghidra_body_spec(function, name=name, horizon_end=horizon_end)
        if spec is None or spec.body_bytes < min_size_bytes:
            return None
        if (mirror := ollvm_radar.resolve_workspace_mirror(workspace, program_id)) is None:
            return None
        prog = program if program is not None else _safe_call(function, "getProgram")
        is_simple_contiguous = (
            spec.range_count == 1
            and spec.body_bytes == spec.span_bytes
            and spec.ranges == ((spec.entry, spec.end),)
        )
        targets: Any = [(spec.entry, spec.end, spec.name)] if is_simple_contiguous else [spec]
        findings = ollvm_radar.scan_arm64_ollvm_functions(
            mirror, targets, min_score=0, arch=ollvm_radar.radar_arch_for_program(prog),
        )
        return findings[0] if findings else None
    except Exception:
        return None


def _check_decompile_shield(
    workspace: Any, program_id: str, function: Any, identity: dict[str, str]
) -> ollvm_radar.OllvmDecompileGuard | None:
    try:
        finding = _radar_finding_for(workspace, program_id, function, identity["name"], min_size_bytes=8192)
        guard = ollvm_radar.should_shield_decompile(finding) if finding is not None else None
        return guard if guard is not None and guard.should_shield else None
    except Exception:
        return None


def _insn_mnemonic_ops(insn: Any) -> tuple[str, str]:
    text = str(insn)
    if (mn := _safe_call(insn, "getMnemonicString")) is None:
        parts = text.split(None, 1)
        return (parts[0].lower() if parts else "", parts[1] if len(parts) > 1 else "")
    mn_s = str(mn)
    ops = text[len(mn_s) :].strip() if text.startswith(mn_s) else (text.split(None, 1)[1] if " " in text else "")
    return mn_s.lower(), ops


def _target_name(program: Any, addr_obj: Any) -> str | None:
    for mgr_fn, get_fn in (("getFunctionManager", "getFunctionAt"), ("getSymbolTable", "getPrimarySymbol")):
        if (mgr := _safe_call(program, mgr_fn)) is not None and (obj := _safe_call(mgr, get_fn, addr_obj)) is not None:
            if name := _safe_call(obj, "getName"):
                return str(name)
    return None


def _string_at(listing: Any, addr_obj: Any) -> str | None:
    data = _safe_call(listing, "getDataAt", addr_obj) if listing is not None else None
    if data is not None and _safe_call(data, "hasStringValue") and (val := _safe_call(data, "getValue")) is not None:
        return str(val)[:_SKELETON_STRING_MAX_CHARS]
    return None


def _is_interesting_constant(value: int) -> bool:
    if value in _WELL_KNOWN_CONSTANTS:
        return True
    v = value & 0xFFFFFFFFFFFFFFFF
    if v < 0x10000 or v in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFF0000, 0x80000000):
        return False
    pop, width = bin(v).count("1"), (64 if v > 0xFFFFFFFF else 32)
    return width * 0.25 <= pop <= width * 0.75


def _resolve_va_to_addr(api: Any, ref_addr: Any, ref_va: int | None, target_va: int) -> Any | None:
    if ref_addr is not None and ref_va is not None and (cand := _addr_at_offset(ref_addr, ref_va, target_va)) is not None:
        return cand
    if ref_addr is not None and (cand := _safe_call(ref_addr, "getNewAddress", target_va)) is not None:
        return cand
    return _safe_call(api, "toAddr", f"0x{target_va:x}") or _safe_call(api, "toAddr", f"{target_va:x}")


def _micro_resolvers(api: Any, program: Any, ref_addr: Any, ref_va: int | None) -> tuple[Any, Any, str]:
    listing = _safe_call(program, "getListing")

    def _resolve_symbol(va: int) -> str | None:
        return _target_name(program, a) if (a := _resolve_va_to_addr(api, ref_addr, ref_va, va)) is not None else None

    def _resolve_string(va: int) -> str | None:
        return _string_at(listing, a) if (a := _resolve_va_to_addr(api, ref_addr, ref_va, va)) is not None else None

    try:
        arch = str(ollvm_radar.radar_arch_for_program(program) or "arm64")
    except Exception:
        arch = "arm64"
    return _resolve_symbol, _resolve_string, arch


def _parse_direct_branch_operand_va(ops: str) -> int | None:
    tok = ops.strip()
    if not tok or any(ch in tok for ch in "[]*") or "ptr" in tok.lower().split():
        return None
    tok = tok[1:].strip() if tok.startswith("#") else tok
    if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9a-fA-F]{6,16}", tok):
        return int(tok, 16)
    return int(m.group(1), 16) if (m := _BRANCH_TARGET_LABEL_RE.search(tok)) else None


def _extract_unconditional_trampoline_target(api: Any, ins: Any, cur_addr: Any, cur_va: int | None) -> tuple[Any, int] | None:
    ft = _safe_call(ins, "getFlowType")
    if ft is not None and any(bool(_safe_call(ft, m)) for m in ("isCall", "isConditional", "isComputed")):
        return None
    try:
        mn, ops = _insn_mnemonic_ops(ins)
    except Exception:
        return None
    op_clean = ops.strip()
    if mn not in _TRAMPOLINE_BRANCH_MNEMONICS or any(ch in op_clean for ch in ",[]*") or "ptr" in op_clean.lower().split():
        return None
    if len(flows := _safe_list(_safe_call(ins, "getFlows"), 2)) == 1 and (fva := _addr_int(flows[0])) is not None:
        if (faddr := _resolve_va_to_addr(api, cur_addr, cur_va, fva) if isinstance(flows[0], int) else flows[0]) is not None:
            return faddr, fva
    target_va = _parse_direct_branch_operand_va(op_clean)
    target_addr = _resolve_va_to_addr(api, cur_addr, cur_va, target_va) if target_va is not None else None
    return (target_addr, target_va) if target_va is not None and target_addr is not None else None


def _lookup_defined_function(api: Any, program: Any, addr_obj: Any) -> Any | None:
    for owner in (api, _safe_call(program, "getFunctionManager")):
        if owner is not None and (fn := _safe_call(owner, "getFunctionContaining", addr_obj) or _safe_call(owner, "getFunctionAt", addr_obj)):
            return fn
    return None


def _follow_readonly_trampoline(
    api: Any, program: Any, start_addr: Any, *, max_hops: int = _TRAMPOLINE_MAX_HOPS
) -> tuple[Any | None, Any, list[dict[str, str]]]:
    if start_addr is None or max_hops <= 0:
        return None, start_addr, []
    listing = _safe_call(program, "getListing")
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    pseudo_box, cur_addr, cur_va = [None], start_addr, _addr_int(start_addr)
    visited, hops = ({cur_va} if cur_va is not None else set()), []
    for _ in range(max_hops):
        if not _block_exec_ok(program, cur_addr, allow_no_memory=True)[0]:
            break
        ins, _ = _decode_insn(get_ins_at, program, cur_addr, pseudo_box)
        hop = _extract_unconditional_trampoline_target(api, ins, cur_addr, cur_va) if ins is not None else None
        if hop is None or hop[1] in visited:
            break
        next_addr, next_va = hop
        visited.add(next_va)
        hops.append({"from": f"0x{cur_va:x}" if cur_va is not None else str(cur_addr), "to": f"0x{next_va:x}", "instruction": str(ins).strip()})
        cur_addr, cur_va = next_addr, next_va
        if (fn := _lookup_defined_function(api, program, cur_addr)) is not None:
            return fn, cur_addr, hops
    return None, cur_addr, hops


def _extract_local_branch_target_va(ins: Any, mn: str, ops: str) -> int | None:
    if mn in _CALL_MNEMONIC_SET:
        return None
    is_cond = (mn.startswith("b.") and len(mn) > 2) or (mn.startswith("b") and len(mn) == 3 and mn not in {"brk", "bic", "bfi", "bfm", "bti"}) or mn in _COND_BRANCH_MNEMONICS
    if not (is_cond or mn in _TRAMPOLINE_BRANCH_MNEMONICS):
        return None
    for f in _safe_list(_safe_call(ins, "getFlows"), 2):
        if (fva := _addr_int(f)) is not None:
            return fva
    parts = [p.strip() for p in ops.split(",") if p.strip()]
    return _parse_direct_branch_operand_va(parts[-1]) if parts else None


def _is_unconditional_terminator(mn: str, ops: str) -> bool:
    if mn in _SYNTH_RET_MNEMONICS or mn in _TRAMPOLINE_BRANCH_MNEMONICS or mn in {"br", "braa", "brab", "braaz", "brabz", "jr", "bx"}:
        return True
    low = ops.strip().lower()
    if mn in {"pop", "ldmia", "ldmfd", "ldm"}:
        return "pc" in (tok.strip().strip("{}") for tok in low.split(","))
    return mn in {"ldr", "ldr.w", "mov", "mov.w"} and low.split(",", 1)[0].strip() == "pc"


def _is_prologue_or_returning_fn(collected: list[tuple[int, int, Any]]) -> bool:
    if len(collected) < 2:
        return False
    try:
        mn0, ops0 = _insn_mnemonic_ops(collected[0][2])
    except Exception:
        mn0, ops0 = "", ""
    low0 = ops0.strip().lower()
    if mn0 in {"pacibsp", "paciasp", "bti", "stp", "endbr64", "endbr32", "push", "stmdb", "stmfd"}:
        return True
    if mn0 == "sub" and low0.startswith(("sp", "rsp", "esp")):
        return True
    if mn0 in {"str", "stur"} and "sp" in low0:
        return True
    try:
        mn_last, ops_last = _insn_mnemonic_ops(collected[-1][2])
    except Exception:
        mn_last, ops_last = "", ""
    low_last = ops_last.strip().lower()
    if mn_last in _SYNTH_RET_MNEMONICS or (mn_last == "bx" and low_last == "lr"):
        return True
    return mn_last in {"pop", "ldmia", "ldmfd", "ldm"} and "pc" in low_last


def _synthesize_readonly_function(
    workspace: Any, api: Any, program: Any, program_id: str, target_addr: Any, *,
    requested_address: str, max_chars: int, trampoline_hops: list[dict[str, str]] | None = None,
    require_function_like: bool = False,
) -> dict[str, Any] | None:
    target_va = _addr_int(target_addr) if target_addr is not None else None
    if target_va is None:
        return None
    catalog = _safe_call(workspace, "load_seed_catalog", program_id)
    seed = catalog.lookup_enclosing(target_va) if catalog is not None else None
    if not _block_exec_ok(program, target_addr, allow_no_memory=(not require_function_like or seed is not None))[0]:
        return None
    synth_start_va, synth_start_addr, seed_end_incl, has_seed, seed_windowed = target_va, target_addr, None, False, False
    if seed is not None:
        has_seed = True
        s_entry = int(seed.entry)
        if s_entry <= target_va < s_entry + _SYNTH_MAX_BYTES:
            if (cand := _resolve_va_to_addr(api, target_addr, target_va, s_entry)) is not None and _block_exec_ok(program, cand, allow_no_memory=True)[0]:
                synth_start_va, synth_start_addr = s_entry, cand
            else:
                seed_windowed = True
        else:
            seed_windowed = True
        if seed.end is not None and int(seed.end) > synth_start_va:
            seed_end_incl = int(seed.end) - 1
        elif catalog is not None and getattr(catalog, "functions", None):
            if (next_fn := next((int(f.entry) for f in catalog.functions if int(f.entry) > synth_start_va), None)) is not None:
                seed_end_incl = next_fn - 1
    if catalog is not None and getattr(catalog, "data_in_code", None):
        for d_lo, d_hi in ((int(a), int(b)) for a, b in catalog.data_in_code):
            if d_lo <= synth_start_va < d_hi:
                return None
            if d_lo > synth_start_va:
                seed_end_incl = d_lo - 1 if seed_end_incl is None else min(seed_end_incl, d_lo - 1)
                break

    horizon_end, _ = _function_horizon_end(program, synth_start_addr, synth_start_va, _SYNTH_MAX_BYTES)
    upper_va = min(horizon_end, synth_start_va + _SYNTH_MAX_BYTES - 1, *([seed_end_incl] if seed_end_incl is not None else []))
    if upper_va < synth_start_va:
        return None
    listing, fm = _safe_call(program, "getListing"), _safe_call(program, "getFunctionManager")
    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    pseudo_box, step_fb, collected = [None], _default_insn_step(program), []
    cur_va, max_local_target, scan_truncated = synth_start_va, synth_start_va, False

    while cur_va <= upper_va:
        if len(collected) >= _SYNTH_MAX_INSNS:
            scan_truncated = True
            break
        if (cur_addr := _resolve_va_to_addr(api, synth_start_addr, synth_start_va, cur_va)) is None:
            break
        if (fm is not None and cur_va > synth_start_va and (_safe_call(fm, "getFunctionContaining", cur_addr) or _safe_call(fm, "getFunctionAt", cur_addr))) or _safe_call(listing, "getDefinedDataAt", cur_addr) is not None:
            break
        ins, _ = _decode_insn(get_ins_at, program, cur_addr, pseudo_box)
        if ins is None:
            break
        ins_len = _insn_len(ins, step_fb)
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
        if (br := _extract_local_branch_target_va(ins, mn, ops)) is not None and synth_start_va < br <= upper_va:
            max_local_target = max(max_local_target, br)
        if seed_end_incl is None and _is_unconditional_terminator(mn, ops) and cur_va >= max_local_target:
            break
        cur_va += ins_len

    if not collected:
        return None
    if require_function_like and not has_seed and not _is_prologue_or_returning_fn(collected):
        return None
    resolve_sym, resolve_str, arch_name = _micro_resolvers(api, program, synth_start_addr, synth_start_va)
    try:
        slice_result = micro_decompile.micro_decompile_slice(
            [ins for _, _, ins in collected], entry_va=synth_start_va, slice_addrs=[va for va, _, _ in collected],
            arch=arch_name, symbol_resolver=resolve_sym, string_resolver=resolve_str, max_lines=1024,
        )
    except Exception:
        return None
    raw_lines = str(slice_result.get("pseudocode") or "").splitlines()
    if not any(ln.startswith("    ") and not ln.lstrip().startswith(("//", "__asm__(")) for ln in raw_lines):
        return None

    actual_start, actual_end = collected[0][0], collected[-1][0] + collected[-1][1] - 1
    bounds_source = (
        "seed_catalog_window" if (has_seed and seed_windowed)
        else "seed_catalog" if has_seed
        else "pseudo_disassembly"
    )
    header = (
        f"// synthesized_readonly function @ 0x{actual_start:x}..0x{actual_end:x} "
        f"({len(collected)} insns, {slice_result.get('blocks_included', 1)} blocks, bounds={bounds_source}; zero-write read-only view)"
    )
    pseudo = "\n".join([header, *(raw_lines[1:] if raw_lines and raw_lines[0].startswith("// micro_slice") else raw_lines)])
    entry_str = str(synth_start_addr)
    seed_name = str(seed.name) if has_seed and seed is not None and getattr(seed, "name", "") else None
    synth_name = seed_name or _target_name(program, synth_start_addr) or f"synthesized_{entry_str}"
    clipped = pseudo[:max_chars]
    return _with_hops(
        {
            "name": synth_name, "entry_point": entry_str, "function_name": synth_name, "address": str(target_addr),
            "c": clipped, "code": clipped, "pseudocode": clipped,
            "truncated": bool(slice_result.get("truncated")) or scan_truncated or len(pseudo) > max_chars,
            **_status_fields("synthesized_readonly"),
            "synthesized_bounds": {"start": f"0x{actual_start:x}", "end": f"0x{actual_end:x}"},
            "bounds_source": bounds_source, "instruction_count": len(collected),
            "calls": slice_result.get("calls", []), "strings": slice_result.get("strings", []),
            "constants": slice_result.get("constants", []),
            "next_step_hint": (
                f"地址 {requested_address} 未包含在已建 Ghidra 函数内，已零写入只读合成伪代码；"
                f"如需持久化完整 Ghidra 反编译，请调用 edit(action='function_create', args={{'address': '0x{actual_start:x}'}})。"
            ),
        },
        trampoline_hops or [],
    )


def _insn_is_indirect_branch(insn: Any) -> bool:
    try:
        mn, ops = _insn_mnemonic_ops(insn)
    except Exception:
        return False
    first = ops.split(",", 1)[0].strip().lower() if ops else ""
    if mn in _HORIZON_JUMP_TABLE_MNEMONICS:
        return True
    if mn in _HORIZON_INDIRECT_MNEMONICS:
        return bool(first and "0x" not in first and not first.startswith("#") and not first[:1].isdigit() and not (mn == "bx" and first == "lr"))
    return mn in ("ldr", "ldr.w", "mov", "mov.w") and first == "pc"


def _function_horizon_end(program: Any, entry_obj: Any, entry: int, max_span_bytes: int) -> tuple[int, str]:
    cap, reason = entry + max(1, int(max_span_bytes)) - 1, "max_span_bytes"
    if (memory := _safe_call(program, "getMemory")) is not None and (block := _safe_call(memory, "getBlock", entry_obj)) is not None:
        if (block_end := _addr_int(_safe_call(block, "getEnd"))) is not None and block_end < cap:
            cap, reason = block_end, "memory_block_end"
    if (start_obj := _safe_call(entry_obj, "add", 1)) is None:
        return cap, reason
    if (fm := _safe_call(program, "getFunctionManager")) is not None and (funcs := _safe_call(fm, "getFunctions", start_obj, True)) is not None:
        try:
            for other in islice(funcs, _HORIZON_MAX_FUNCTION_PROBES):
                if (other_entry := _addr_int(_safe_call(other, "getEntryPoint"))) is None or other_entry <= entry:
                    continue
                if other_entry - 1 < cap:
                    cap, reason = other_entry - 1, "next_function"
                break
        except Exception:
            pass
    if (st := _safe_call(program, "getSymbolTable")) is not None and (syms := _safe_call(st, "getPrimarySymbolIterator", start_obj, True)) is not None:
        try:
            for sym in islice(syms, _HORIZON_MAX_SYMBOL_PROBES):
                if (sym_addr := _addr_int(_safe_call(sym, "getAddress"))) is None or sym_addr <= entry:
                    continue
                if sym_addr > cap:
                    break
                if not bool(_safe_call(sym, "isExternal")) and str(_safe_call(sym, "getSymbolType") or "").strip().lower() == "function":
                    cap, reason = sym_addr - 1, "next_function_symbol"
                    break
        except Exception:
            pass
    return cap, reason


def _collect_function_horizon_instructions(
    program: Any, func: Any, max_instructions: int = 4000, max_span_bytes: int = 262144, *, entry_obj: Any = None
) -> dict[str, Any]:
    cap = max(1, int(max_instructions))
    listing, body = _safe_call(program, "getListing"), (_safe_call(func, "getBody") if func is not None else None)
    raw_body = _safe_list(_safe_call(listing, "getInstructions", body, True) if listing and body else None, cap + 1)
    scan_truncated, body_insns = len(raw_body) > cap, raw_body[:cap]
    result: dict[str, Any] = {
        "instructions": body_insns, "horizon_expanded": False, "body_instruction_count": len(body_insns),
        "horizon_instruction_count": len(body_insns), "pseudo_disassembled_count": 0,
        "scan_truncated": scan_truncated, "horizon_end": None, "horizon_boundary": None, "horizon_end_int": None,
    }
    if entry_obj is None and func is not None:
        entry_obj = _safe_call(func, "getEntryPoint")
    if entry_obj is None or (entry := _addr_int(entry_obj)) is None:
        return result

    horizon_end, boundary = _function_horizon_end(program, entry_obj, entry, max_span_bytes)
    result.update(horizon_end=f"0x{horizon_end:x}", horizon_boundary=boundary, horizon_end_int=horizon_end)
    body_max = _addr_int(_safe_call(body, "getMaxAddress")) if body is not None else None
    if scan_truncated or not (any(_insn_is_indirect_branch(i) for i in body_insns) or func is None or (body_max is not None and body_max < horizon_end)):
        return result

    fm = _safe_call(program, "getFunctionManager")

    def _is_other(addr_obj: Any) -> bool:
        if (owner := _safe_call(fm, "getFunctionContaining", addr_obj) if fm is not None else None) is None:
            return False
        owner_entry = _addr_int(_safe_call(owner, "getEntryPoint"))
        return func is None or (owner_entry is not None and owner_entry != entry)

    merged: list[tuple[int, Any]] = [
        (a if (a := _addr_int(_safe_call(i, "getAddress") or _safe_call(i, "getMinAddress"))) is not None else -1, i)
        for i in body_insns
    ]
    seen: set[int] = {a for a, _ in merged if a >= 0}
    added, effective_end = 0, horizon_end
    if listing is not None and (fwd_iter := _safe_call(listing, "getInstructions", entry_obj, True)) is not None:
        try:
            for insn in islice(fwd_iter, cap * 4):
                addr_obj = _safe_call(insn, "getAddress") or _safe_call(insn, "getMinAddress")
                if (a := _addr_int(addr_obj)) is None or a < entry or a in seen:
                    continue
                if a > effective_end:
                    break
                if len(merged) >= cap:
                    scan_truncated = True
                    break
                if _is_other(addr_obj):
                    effective_end = min(effective_end, a - 1)
                    break
                seen.add(a)
                merged.append((a, insn))
                added += 1
        except TypeError:
            pass

    pseudo_count = 0
    if not scan_truncated and len(merged) < cap and entry <= effective_end:
        step_fb, gaps, cursor = _default_insn_step(program), [], entry
        for a, insn in sorted(((a, i) for a, i in merged if entry <= a <= effective_end), key=lambda p: p[0]):
            if a > cursor:
                gaps.append((cursor, a - 1))
            cursor = max(cursor, a + _insn_len(insn, step_fb))
        if cursor <= effective_end:
            gaps.append((cursor, effective_end))
        pseudo = _try_new_pseudo_disassembler(program) if gaps else None
        if pseudo is not None and callable(getattr(pseudo, "disassemble", None)):
            hit_other = False
            for gap_start, gap_end in gaps:
                if len(merged) >= cap or hit_other:
                    scan_truncated = scan_truncated or len(merged) >= cap
                    break
                start_obj = _addr_at_offset(entry_obj, entry, gap_start)
                ok_exec, blk_end = _block_exec_ok(program, start_obj) if start_obj is not None else (False, None)
                if not ok_exec:
                    continue
                gap_end = min(gap_end, blk_end) if blk_end is not None else gap_end
                cur, consec_fail = gap_start, 0
                while cur <= gap_end and len(merged) < cap:
                    if cur in seen:
                        cur += step_fb
                        continue
                    if (cur_addr := _addr_at_offset(entry_obj, entry, cur)) is None:
                        break
                    if _is_other(cur_addr):
                        hit_other = True
                        break
                    ddata = _safe_call(listing, "getDefinedDataAt", cur_addr)
                    pinsn = None if ddata is not None else _safe_call(pseudo, "disassemble", cur_addr)
                    if pinsn is not None:
                        consec_fail = 0
                        seen.add(cur)
                        merged.append((cur, pinsn))
                        added += 1
                        pseudo_count += 1
                        cur += _insn_len(pinsn, step_fb)
                    else:
                        consec_fail += 1
                        if consec_fail >= _HORIZON_MAX_PSEUDO_FAILURES:
                            break
                        cur += max(step_fb, _insn_len(ddata, step_fb)) if ddata is not None else step_fb
                if len(merged) >= cap:
                    scan_truncated = True
                    break

    result["pseudo_disassembled_count"] = pseudo_count
    if added:
        merged.sort(key=lambda pair: pair[0])
        result.update(instructions=[insn for _, insn in merged], horizon_expanded=True, horizon_instruction_count=len(merged))
    result["scan_truncated"] = scan_truncated
    return result


def _build_degraded_skeleton(
    program: Any, function: Any, *, radar_finding: Any = None, horizon: dict[str, Any] | None = None
) -> dict[str, Any]:
    listing, body = _safe_call(program, "getListing"), _safe_call(function, "getBody")
    num = _safe_call(body, "getNumAddresses") if body is not None else None
    try:
        size_bytes: int | None = int(num) if num is not None else None
    except Exception:
        size_bytes = None
    if horizon is None:
        horizon = _collect_function_horizon_instructions(program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS)

    call_counts: dict[str, int] = {}
    call_names: dict[str, str | None] = {}
    strings: dict[str, str] = {}
    globals_: dict[str, int] = {}
    constants: dict[int, int] = {}
    movz_regs: dict[str, int] = {}
    indirect_calls = csel_count = cmp_count = indirect_branch_count = insn_count = 0
    scan_truncated = bool(horizon.get("scan_truncated"))

    def _note_const(value: int) -> None:
        if _is_interesting_constant(v := value & 0xFFFFFFFFFFFFFFFF):
            constants[v] = constants.get(v, 0) + 1

    def _record_call(addr_obj: Any) -> None:
        key = f"0x{_addr_int(addr_obj) or 0:x}"
        call_counts[key] = call_counts.get(key, 0) + 1
        call_names.setdefault(key, _target_name(program, addr_obj))

    for insn in _safe_list(horizon.get("instructions")):
        if insn_count >= _SKELETON_MAX_SCAN_INSNS:
            scan_truncated = True
            break
        insn_count += 1
        try:
            mn, ops = _insn_mnemonic_ops(insn)
        except Exception:
            continue
        if mn.startswith(("csel", "csinc", "cmov")):
            csel_count += 1
        elif mn in ("cmp", "cmn", "tst", "subs"):
            cmp_count += 1
        elif mn in ("br", "braa", "brab", "braaz", "brabz", "jmp") and ops and "0x" not in ops.lower():
            indirect_branch_count += 1

        is_call = bool(_safe_call(_safe_call(insn, "getFlowType"), "isCall")) or mn in _CALL_MNEMONIC_SET
        call_target_seen = False
        for ref in _safe_list(_safe_call(insn, "getReferencesFrom")):
            if (to_addr := _safe_call(ref, "getToAddress")) is None:
                continue
            rtype = _safe_call(ref, "getReferenceType")
            ref_is_call = bool(_safe_call(rtype, "isCall")) if rtype is not None else False
            ref_is_flow = bool(_safe_call(rtype, "isFlow")) if rtype is not None else False
            if is_call and (ref_is_call or ref_is_flow or rtype is None):
                _record_call(to_addr)
                call_target_seen = True
                continue
            if ref_is_flow:
                continue
            key = f"0x{_addr_int(to_addr) or 0:x}"
            if (text := _string_at(listing, to_addr)) is not None:
                if key not in strings and len(strings) < _SKELETON_MAX_STRINGS * 4:
                    strings[key] = text
            else:
                globals_[key] = globals_.get(key, 0) + 1
        if is_call and not call_target_seen:
            if flow_list := _safe_list(_safe_call(insn, "getFlows")):
                for dest in flow_list:
                    _record_call(dest)
            else:
                indirect_calls += 1

        imm_matches = _IMM_RE.findall(ops.split("[", 1)[0]) if ops else []
        reg = ops.split(",", 1)[0].strip().lower() if ops else ""
        if imm_matches and reg and (mn in ("movz", "mov", "movn") or (mn == "movk" and reg in movz_regs)):
            try:
                imm = int(imm_matches[0], 0)
            except ValueError:
                continue
            shift = int(m.group(1), 0) if (m := _SHIFT_RE.search(ops)) else 0
            val = (
                ((movz_regs[reg] & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift))
                if mn == "movk" else (~(imm << shift) if mn == "movn" else (imm << shift))
            ) & 0xFFFFFFFFFFFFFFFF
            movz_regs[reg] = val
            _note_const(val)
            continue
        if reg:
            movz_regs.pop(reg, None)
        for raw_imm in imm_matches[:2]:
            try:
                _note_const(int(raw_imm, 0))
            except ValueError:
                continue

    calls_sorted = sorted(call_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    globals_sorted = sorted(globals_.items(), key=lambda kv: (-kv[1], kv[0]))
    consts_sorted = sorted(constants.items(), key=lambda kv: (-kv[1], kv[0]))
    cff: dict[str, Any] = {"csel_count": csel_count, "cmp_count": cmp_count, "indirect_branch_count": indirect_branch_count}
    if radar_finding is not None:
        cff.update({f: v for f in ("cff_score", "bcf_score", "mba_score", "overall_score", "span_bytes", "range_count") if isinstance(v := getattr(radar_finding, f, None), int)})
        if tags := getattr(radar_finding, "tags", None):
            cff["tags"] = list(tags)[:8]
        cff["detected"] = bool(getattr(radar_finding, "cff_score", 0) >= 50 or tags)
    else:
        cff["detected"] = bool(insn_count >= 64 and (indirect_branch_count > 0 or csel_count * 20 >= insn_count))

    return {
        "function_size": size_bytes, "instruction_count": insn_count, "instruction_scan_truncated": scan_truncated,
        "horizon_expanded": bool(horizon.get("horizon_expanded")),
        "body_instruction_count": int(horizon.get("body_instruction_count") or 0),
        "horizon_instruction_count": int(horizon.get("horizon_instruction_count") or 0),
        "pseudo_disassembled_count": int(horizon.get("pseudo_disassembled_count") or 0),
        **({"horizon_end": horizon["horizon_end"], "horizon_boundary": horizon.get("horizon_boundary")}
           if horizon.get("horizon_expanded") and horizon.get("horizon_end") else {}),
        "ollvm_signal": cff,
        "calls": [{"target": a, "name": call_names.get(a), "count": c} for a, c in calls_sorted[:_SKELETON_MAX_CALLS]],
        "calls_total": len(calls_sorted), "calls_truncated": len(calls_sorted) > _SKELETON_MAX_CALLS,
        "indirect_call_sites": indirect_calls,
        "strings": [{"address": a, "value": t} for a, t in list(strings.items())[:_SKELETON_MAX_STRINGS]],
        "strings_truncated": len(strings) > _SKELETON_MAX_STRINGS,
        "global_refs": [{"address": a, "count": c} for a, c in globals_sorted[:_SKELETON_MAX_GLOBALS]],
        "global_refs_truncated": len(globals_sorted) > _SKELETON_MAX_GLOBALS,
        "constants": [
            {"value": f"0x{v:x}", "count": c, **({"label": _WELL_KNOWN_CONSTANTS[v]} if v in _WELL_KNOWN_CONSTANTS else {})}
            for v, c in consts_sorted[:_SKELETON_MAX_CONSTANTS]
        ],
        "constants_truncated": len(consts_sorted) > _SKELETON_MAX_CONSTANTS,
    }


def _suggest_slice_addresses(
    function: Any, horizon: dict[str, Any] | None, insns: list[dict[str, str]] | None = None, *, max_slices: int = 8
) -> tuple[list[str], list[dict[str, str]]]:
    hints: list[dict[str, str]] = []
    seen: set[int] = set()

    def _add(va: int | None, reason: str, preview: str = "") -> None:
        if va is None or va in seen or len(hints) >= max_slices:
            return
        seen.add(va)
        entry: dict[str, str] = {"address": f"0x{va:x}", "reason": reason}
        if preview:
            entry["preview"] = preview[:80]
        hints.append(entry)

    ep_va = _addr_int(_safe_call(function, "getEntryPoint")) if function is not None else None
    _add(ep_va, "entry")
    h_insns = _safe_list((horizon or {}).get("instructions"))
    call_cands: list[tuple[int, str]] = []
    block_cands: list[tuple[int, str]] = []
    all_pts: list[tuple[int, str]] = []
    prev_was_branch = False
    for ins in h_insns:
        va = _addr_int(_safe_call(ins, "getAddress") or _safe_call(ins, "getMinAddress"))
        if va is None:
            continue
        text = str(ins).strip()
        all_pts.append((va, text))
        try:
            mn, ops = _insn_mnemonic_ops(ins)
        except Exception:
            mn, ops = "", ""
        if prev_was_branch:
            block_cands.append((va, text))
        is_call = bool(_safe_call(_safe_call(ins, "getFlowType"), "isCall")) or mn in _CALL_MNEMONIC_SET
        if is_call:
            call_cands.append((va, text))
        prev_was_branch = (
            mn in _TRAMPOLINE_BRANCH_MNEMONICS or mn in _COND_BRANCH_MNEMONICS
            or mn in _HORIZON_INDIRECT_MNEMONICS or (mn.startswith("b.") and len(mn) > 2)
        )
        if not prev_was_branch and (br := _extract_local_branch_target_va(ins, mn, ops)) is not None:
            block_cands.append((br, ""))
    for va, text in call_cands:
        _add(va, "call_site", text)
    for va, text in block_cands:
        _add(va, "branch_target", text)
    if len(hints) < max_slices and all_pts:
        step = max(1, len(all_pts) // max(1, max_slices - len(hints) + 1))
        for idx in range(0, len(all_pts), step):
            _add(all_pts[idx][0], "sample", all_pts[idx][1])
    if not hints and insns:
        for item in insns[:max_slices]:
            _add(_addr_int(item.get("address")), "sample", str(item.get("text") or ""))
    return [h["address"] for h in hints], hints


def _skeleton_next_step(entry_point: str, registry: Any) -> str:
    steps = [
        f"inspect(kind='deobfuscate', target='{entry_point}') 恢复真实 CFG/跳表",
        f"decompile(address='{entry_point}', slice_addresses=[...]/hot_path_pcs=[...]) 只读微反编译局部切片",
        "edit(action='apply_deobfuscation') 写回后用更大 timeout_seconds/max_instructions 重试 decompile",
        *(hint for tool_name, hint in (
            ("unidbg_emulate", f"emulate(action='call', entry='{entry_point}') 动态求值"),
            ("sym_analyze", "analyze(engine='symexec', action='simplify_mba') 化简 MBA 表达式"),
        ) if _safe_call(registry, "get", tool_name) is not None),
    ]
    return "；".join(steps)


def _cfg_payload(
    function: Any, nodes: list[Any], edges: list[Any], defined_instructions: int,
    has_inferred: bool, has_computed: bool,
) -> dict[str, object]:
    return {
        "function": _identity(function), "nodes": nodes, "edges": edges,
        "coverage": {"scope": "ghidra_function_body", "defined_instructions": defined_instructions},
        "incomplete": True,
        "incomplete_reasons": [
            "ghidra_function_body_only",
            *(["non_default_flow_targets_are_inferred"] if has_inferred else []),
            *(["computed_flow_targets_are_inferred"] if has_computed else []),
        ],
    }


def _is_island_or_thunk_fn(program: Any, fn: Any) -> bool:
    if fn is None:
        return False
    if bool(_safe_call(fn, "isThunk")):
        return True
    if program is None:
        return False
    entry = _safe_call(fn, "getEntryPoint")
    if entry is None:
        return False
    mem = _safe_call(program, "getMemory")
    block = _safe_call(mem, "getBlock", entry) if mem is not None else None
    if block is not None and _CALL_GRAPH_STUB_BLOCK_RE.search(str(_safe_call(block, "getName") or "")) is not None:
        return True
    listing = _safe_call(program, "getListing")
    ins = _safe_call(listing, "getInstructionAt", entry) if listing is not None else None
    if ins is None:
        return False
    mnem = str(_safe_call(ins, "getMnemonicString") or "").strip().lower()
    flow = _safe_call(ins, "getFlowType")
    is_uncond_jump = mnem in _TRAMPOLINE_BRANCH_MNEMONICS or (
        flow is not None
        and bool(_safe_call(flow, "isJump"))
        and bool(_safe_call(flow, "isUnConditional"))
        and not bool(_safe_call(flow, "isCall"))
    )
    body = _safe_call(fn, "getBody")
    num_addrs = _safe_call(body, "getNumAddresses") if body is not None else None
    has_num = isinstance(num_addrs, int) and not isinstance(num_addrs, bool) and num_addrs > 0
    if is_uncond_jump:
        return (not has_num) or num_addrs <= _insn_len(ins, 4)
    return has_num and num_addrs < 16 and mnem in _CALL_GRAPH_STUB_MNEMONICS


def _island_jump_target_fn(program: Any, fn: Any) -> Any | None:
    if fn is None:
        return None
    if (thunked := _safe_call(fn, "getThunkedFunction", True)) is not None:
        return thunked
    if (thunked := _safe_call(fn, "getThunkedFunction")) is not None:
        return thunked
    if program is None or not _is_island_or_thunk_fn(program, fn):
        return None
    entry = _safe_call(fn, "getEntryPoint")
    fm = _safe_call(program, "getFunctionManager")
    if entry is None or fm is None:
        return None
    entry_str = str(entry)
    listing = _safe_call(program, "getListing")
    ins = _safe_call(listing, "getInstructionAt", entry) if listing is not None else None
    if ins is not None:
        for dst in (*(_safe_call(ins, "getFlows") or ()), *(_safe_call(ins, "getDefaultFlows") or ())):
            target_fn = _safe_call(fm, "getFunctionAt", dst) or _safe_call(fm, "getFunctionContaining", dst)
            if target_fn is not None and str(_safe_call(target_fn, "getEntryPoint")) != entry_str:
                return target_fn
    ref_mgr = _safe_call(program, "getReferenceManager")
    if ref_mgr is not None:
        for ref in _safe_list(_safe_call(ref_mgr, "getReferencesFrom", entry), 16):
            rtype = str(_safe_call(ref, "getReferenceType") or "").upper()
            if "JUMP" in rtype or "CALL" in rtype:
                dst = _safe_call(ref, "getToAddress")
                if dst is not None:
                    target_fn = _safe_call(fm, "getFunctionAt", dst) or _safe_call(fm, "getFunctionContaining", dst)
                    if target_fn is not None and str(_safe_call(target_fn, "getEntryPoint")) != entry_str:
                        return target_fn
    return None


def _canonical_target_fn(program: Any, fn: Any) -> Any:
    cur = fn
    seen: set[str] = {str(_safe_call(cur, "getEntryPoint"))}
    for _ in range(6):
        nxt = _island_jump_target_fn(program, cur)
        if nxt is None:
            break
        ep = str(_safe_call(nxt, "getEntryPoint"))
        if ep in seen:
            break
        seen.add(ep)
        cur = nxt
    return cur


def _resolve_fn_at_offset(program: Any, api: Any, offset: int, *, addr_template: Any | None = None) -> Any | None:
    addr_obj: Any | None = None
    if addr_template is not None:
        addr_obj = _safe_call(addr_template, "getNewAddress", offset)
    if addr_obj is None and program is not None:
        factory = _safe_call(program, "getAddressFactory")
        space = _safe_call(factory, "getDefaultAddressSpace") if factory is not None else None
        addr_obj = _safe_call(space, "getAddress", offset) if space is not None else None
    if addr_obj is None and api is not None:
        addr_obj = _safe_call(api, "toAddr", f"0x{offset:x}")
    if addr_obj is None:
        return None
    fm = _safe_call(program, "getFunctionManager") if program is not None else None
    if fm is not None:
        fn = _safe_call(fm, "getFunctionContaining", addr_obj) or _safe_call(fm, "getFunctionAt", addr_obj)
        if fn is not None:
            return fn
    return _safe_call(api, "getFunctionContaining", addr_obj) if api is not None else None


def _fn_is_executable(program: Any, fn: Any) -> bool:
    if fn is None or bool(_safe_call(fn, "isExternal")):
        return False
    entry = _safe_call(fn, "getEntryPoint")
    if entry is None:
        return False
    if program is None:
        return False
    mem = _safe_call(program, "getMemory")
    if mem is None:
        return True
    if (blk := _safe_call(mem, "getBlock", entry)) is not None:
        is_exec = _safe_call(blk, "isExecute")
        is_init = _safe_call(blk, "isInitialized")
        return (is_exec is not False) and (is_init is not False)
    raw_blocks = _safe_call(mem, "getBlocks")
    if raw_blocks is not None and (entry_off := _addr_int(entry)) is not None:
        for blk in _safe_list(raw_blocks):
            b_start = _addr_int(_safe_call(blk, "getStart"))
            b_size = _safe_call(blk, "getSize")
            if b_start is not None and isinstance(b_size, int) and b_start <= entry_off < b_start + b_size:
                return (_safe_call(blk, "isExecute") is not False) and (_safe_call(blk, "isInitialized") is not False)
    return False


def _ref_is_jump(ref: Any) -> bool:
    rtype_obj = _safe_call(ref, "getReferenceType")
    if rtype_obj is not None and bool(_safe_call(rtype_obj, "isJump")):
        return True
    return "JUMP" in str(rtype_obj or "").upper()


def _xref_query_to(xref_cache_obj: Any | None, target_offset: int, *, limit: int) -> list[Any]:
    if xref_cache_obj is None:
        return []
    fn = getattr(xref_cache_obj, "query_to", None)
    if not callable(fn):
        return []
    try:
        return list(islice(fn(target_offset, limit=limit), limit))
    except Exception:
        return []


def _expand_caller_equivalence_roots(
    program: Any, root: Any, *, xref_cache_obj: Any | None = None, api: Any | None = None
) -> dict[str, Any]:
    root_ep = str(_safe_call(root, "getEntryPoint"))
    equiv: dict[str, Any] = {root_ep: root}
    if program is None:
        return equiv
    fm = _safe_call(program, "getFunctionManager")
    ref_mgr = _safe_call(program, "getReferenceManager")
    sym_table = _safe_call(program, "getSymbolTable")
    queue: list[Any] = [root]

    def _add(fn: Any) -> None:
        if fn is None or len(equiv) >= _MAX_CALL_GRAPH_EQUIV_ROOTS:
            return
        ep = str(_safe_call(fn, "getEntryPoint"))
        if ep not in equiv:
            equiv[ep] = fn
            queue.append(fn)

    canon = _canonical_target_fn(program, root)
    canon_ep = str(_safe_call(canon, "getEntryPoint"))
    canon_is_ext = bool(_safe_call(canon, "isExternal"))
    if canon_is_ext:
        _add(canon)
        canon_name = str(_safe_call(canon, "getName") or "")
        if sym_table is not None and canon_name and fm is not None:
            syms = _safe_list(_safe_call(sym_table, "getSymbols", canon_name), 32)
            if not syms:
                syms = _safe_list(_safe_call(sym_table, "getGlobalSymbols", canon_name), 32)
            for sym in syms:
                saddr = _safe_call(sym, "getAddress")
                if saddr is None:
                    continue
                sfn = _safe_call(fm, "getFunctionAt", saddr) or _safe_call(fm, "getFunctionContaining", saddr)
                if sfn is not None and _is_island_or_thunk_fn(program, sfn):
                    s_canon = _canonical_target_fn(program, sfn)
                    if str(_safe_call(s_canon, "getEntryPoint")) == canon_ep or str(_safe_call(s_canon, "getName") or "") == canon_name:
                        _add(sfn)
        ext_sym = _safe_call(canon, "getSymbol")
        ext_refs = _safe_list(_safe_call(ext_sym, "getReferences"), 64) if ext_sym is not None else []
        if ref_mgr is not None and (cep_obj := _safe_call(canon, "getEntryPoint")) is not None:
            ext_refs.extend(_safe_list(_safe_call(ref_mgr, "getReferencesTo", cep_obj), 64))
        for ref in ext_refs:
            origin = _safe_call(ref, "getFromAddress")
            if origin is None or fm is None:
                continue
            sfn = _safe_call(fm, "getFunctionContaining", origin) or _safe_call(fm, "getFunctionAt", origin)
            if sfn is not None and _is_island_or_thunk_fn(program, sfn):
                _add(sfn)
            elif sfn is None:
                slot_refs = _safe_list(_safe_call(ref_mgr, "getReferencesTo", origin), 32) if ref_mgr is not None else []
                for sref in slot_refs:
                    sorig = _safe_call(sref, "getFromAddress")
                    if sorig is not None:
                        stub_fn = _safe_call(fm, "getFunctionContaining", sorig)
                        if stub_fn is not None and _is_island_or_thunk_fn(program, stub_fn):
                            _add(stub_fn)
                if xref_cache_obj is not None and (slot_off := _addr_int(origin)) is not None:
                    for edge in _xref_query_to(xref_cache_obj, slot_off, limit=32):
                        from_off = int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])
                        stub_fn = _resolve_fn_at_offset(program, api, from_off, addr_template=origin)
                        if stub_fn is not None and _is_island_or_thunk_fn(program, stub_fn):
                            _add(stub_fn)

    idx = 0
    while idx < len(queue) and len(equiv) < _MAX_CALL_GRAPH_EQUIV_ROOTS:
        cur = queue[idx]
        idx += 1
        cur_ep = _safe_call(cur, "getEntryPoint")
        thunk_addrs = _safe_call(cur, "getFunctionThunkAddresses", True)
        if thunk_addrs is None:
            thunk_addrs = _safe_call(cur, "getFunctionThunkAddresses")
        if fm is not None and thunk_addrs is not None:
            for taddr in _safe_list(thunk_addrs, 64):
                tfn = _safe_call(fm, "getFunctionAt", taddr) or _safe_call(fm, "getFunctionContaining", taddr)
                _add(tfn)
        if cur_ep is not None and ref_mgr is not None and fm is not None:
            for ref in _safe_list(_safe_call(ref_mgr, "getReferencesTo", cur_ep), 128):
                if not _ref_is_jump(ref):
                    continue
                origin = _safe_call(ref, "getFromAddress")
                if origin is None:
                    continue
                src_fn = _safe_call(fm, "getFunctionContaining", origin) or _safe_call(fm, "getFunctionAt", origin)
                if src_fn is not None and _is_island_or_thunk_fn(program, src_fn):
                    _add(src_fn)
        if cur_ep is not None and xref_cache_obj is not None and not bool(_safe_call(cur, "isExternal")):
            if (cur_off := _addr_int(cur_ep)) is not None:
                for edge in _xref_query_to(xref_cache_obj, cur_off, limit=64):
                    from_off = int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])
                    src_fn = _resolve_fn_at_offset(program, api, from_off, addr_template=cur_ep)
                    if src_fn is not None and _is_island_or_thunk_fn(program, src_fn):
                        _add(src_fn)

    return equiv


def _discover_node_callers(
    program: Any,
    api: Any,
    workspace: Any,
    program_id: str,
    node: Any,
    *,
    via_thunk_base: bool,
    excluded_eps: set[str],
    xref_cache_obj: Any | None,
    mirror_box: list[Any],
    exec_ranges_box: list[Any],
    limit: int,
) -> list[tuple[Any, bool]]:
    found_map: dict[str, tuple[Any, bool]] = {}

    def _record(fn: Any, is_thunk_jump: bool) -> None:
        if fn is None:
            return
        ep = str(_safe_call(fn, "getEntryPoint"))
        if ep in excluded_eps:
            return
        if ep not in found_map:
            found_map[ep] = (fn, is_thunk_jump)
        elif not is_thunk_jump and found_map[ep][1]:
            found_map[ep] = (fn, False)

    direct_callers = _safe_list(_safe_call(node, "getCallingFunctions", None), limit + 1)
    for caller in direct_callers:
        _record(caller, via_thunk_base)

    ref_mgr = _safe_call(program, "getReferenceManager") if program is not None else None
    fm = _safe_call(program, "getFunctionManager") if program is not None else None
    node_ep = _safe_call(node, "getEntryPoint")
    if ref_mgr is not None and fm is not None and node_ep is not None:
        for ref in _safe_list(_safe_call(ref_mgr, "getReferencesTo", node_ep), max(limit * 2, 128)):
            if not _ref_is_jump(ref):
                continue
            origin = _safe_call(ref, "getFromAddress")
            if origin is None:
                continue
            src_fn = _safe_call(fm, "getFunctionContaining", origin) or _safe_call(fm, "getFunctionAt", origin)
            if src_fn is not None:
                _record(src_fn, True)

    if not direct_callers and program is not None and _fn_is_executable(program, node):
        node_off = _addr_int(node_ep)
        if node_off is not None and xref_cache_obj is not None:
            listing = _safe_call(program, "getListing")
            for edge in _xref_query_to(xref_cache_obj, node_off, limit=max(limit * 2, 64)):
                from_off = int(edge.from_addr if hasattr(edge, "from_addr") else edge[0])
                kind_str = str(getattr(edge, "kind_name", None) or (edge[1] if isinstance(edge, tuple) and len(edge) > 1 else "")).upper()
                is_flow = ("CALL" in kind_str) or ("JUMP" in kind_str)
                if not is_flow and listing is not None:
                    cand_addr = _safe_call(node_ep, "getNewAddress", from_off) if node_ep is not None else None
                    ins = _safe_call(listing, "getInstructionAt", cand_addr) if cand_addr is not None else None
                    flow = _safe_call(ins, "getFlowType") if ins is not None else None
                    is_flow = flow is not None and (bool(_safe_call(flow, "isCall")) or bool(_safe_call(flow, "isJump")))
                if not is_flow:
                    continue
                src_fn = _resolve_fn_at_offset(program, api, from_off, addr_template=node_ep)
                if src_fn is not None:
                    _record(src_fn, via_thunk_base or ("JUMP" in kind_str))

        if not found_map and node_off is not None and "aarch64" in _language_id(program):
            if mirror_box[0] is None:
                mirror_box[0] = _try_get_memory_mirror(workspace, program_id, api, program) or False
            if mirror_box[0]:
                if exec_ranges_box[0] is None:
                    exec_ranges_box[0] = _extract_exec_ranges_from_program(program)
                scan_out = arm64_imm.scan_mirror_arm64_exec_refs_bounded(
                    mirror_box[0],
                    node_off,
                    exec_ranges=exec_ranges_box[0],
                    limit=limit + 1,
                    budget_seconds=_CALL_GRAPH_MIRROR_BUDGET_SECONDS,
                )
                if scan_out is not None:
                    for item in scan_out[0]:
                        mtype = str(item.get("type", "")).upper()
                        if "CALL" not in mtype and "JUMP" not in mtype:
                            continue
                        from_off = _addr_int(item.get("from"))
                        if from_off is None:
                            continue
                        src_fn = _resolve_fn_at_offset(program, api, from_off, addr_template=node_ep)
                        if src_fn is not None:
                            _record(src_fn, via_thunk_base or ("JUMP" in mtype))

    return list(found_map.values())


def _collect_call_neighbors(
    root: Any, getter_name: str, *, max_depth: int, limit: int
) -> tuple[list[dict[str, object]], bool]:
    if max_depth == 1:
        items = list(islice(getattr(root, getter_name)(None), limit + 1))
        return [_identity(i) for i in sorted(items[:limit], key=lambda i: str(i.getEntryPoint()))], len(items) > limit
    seen: set[str] = {str(root.getEntryPoint())}
    collected: list[dict[str, object]] = []
    truncated = False
    frontier: list[Any] = [root]
    for hop in range(1, max_depth + 1):
        next_frontier: list[Any] = []
        for cur in frontier:
            for neighbor in getattr(cur, getter_name)(None):
                ep = str(neighbor.getEntryPoint())
                if ep in seen:
                    continue
                if len(collected) >= limit:
                    truncated = True
                    break
                seen.add(ep)
                ident: dict[str, object] = {**_identity(neighbor), "depth": hop}
                collected.append(ident)
                next_frontier.append(neighbor)
            if truncated:
                break
        if truncated or not next_frontier:
            break
        frontier = next_frontier
    collected.sort(key=lambda item: (int(item.get("depth", 1)), str(item.get("entry_point", ""))))
    return collected, truncated


def _collect_callers_enhanced(
    api: Any,
    program: Any,
    workspace: Any,
    program_id: str,
    root: Any,
    *,
    max_depth: int,
    limit: int,
) -> tuple[list[dict[str, object]], bool]:
    if program is None:
        return _collect_call_neighbors(root, "getCallingFunctions", max_depth=max_depth, limit=limit)

    xref_cache_obj = _open_xref_cache(workspace, program_id)
    mirror_box: list[Any] = [None]
    exec_ranges_box: list[Any] = [None]
    try:
        root_ep = str(_safe_call(root, "getEntryPoint"))
        equiv_roots = _expand_caller_equivalence_roots(program, root, xref_cache_obj=xref_cache_obj, api=api)
        seen: set[str] = set(equiv_roots.keys())
        collected: list[dict[str, object]] = []
        truncated = False
        frontier: list[tuple[Any, bool]] = [(fn, ep != root_ep) for ep, fn in equiv_roots.items()]

        def _expand_through_islands(
            seed_items: list[tuple[Any, bool]],
        ) -> list[tuple[Any, bool]]:
            resolved: list[tuple[Any, bool]] = []
            resolved_eps: set[str] = set()
            island_queue: list[tuple[Any, int]] = []
            island_seen: set[str] = set(seen)
            for cand_fn, is_thunk_jump in seed_items:
                ep = str(_safe_call(cand_fn, "getEntryPoint"))
                if ep in seen:
                    continue
                if _is_island_or_thunk_fn(program, cand_fn):
                    if ep not in island_seen:
                        island_seen.add(ep)
                        island_queue.append((cand_fn, 0))
                elif ep not in resolved_eps:
                    resolved_eps.add(ep)
                    resolved.append((cand_fn, is_thunk_jump))
            while island_queue:
                isl_fn, isl_hop = island_queue.pop(0)
                if isl_hop >= _MAX_CALL_GRAPH_THUNK_HOPS:
                    ep = str(_safe_call(isl_fn, "getEntryPoint"))
                    if ep not in resolved_eps:
                        resolved_eps.add(ep)
                        resolved.append((isl_fn, True))
                    continue
                upstream = _discover_node_callers(
                    program,
                    api,
                    workspace,
                    program_id,
                    isl_fn,
                    via_thunk_base=True,
                    excluded_eps=island_seen,
                    xref_cache_obj=xref_cache_obj,
                    mirror_box=mirror_box,
                    exec_ranges_box=exec_ranges_box,
                    limit=limit,
                )
                if not upstream:
                    ep = str(_safe_call(isl_fn, "getEntryPoint"))
                    if ep not in resolved_eps:
                        resolved_eps.add(ep)
                        resolved.append((isl_fn, True))
                    continue
                for up_fn, _ in upstream:
                    up_ep = str(_safe_call(up_fn, "getEntryPoint"))
                    if up_ep in seen or up_ep in resolved_eps:
                        continue
                    if _is_island_or_thunk_fn(program, up_fn):
                        if up_ep not in island_seen:
                            island_seen.add(up_ep)
                            island_queue.append((up_fn, isl_hop + 1))
                    else:
                        resolved_eps.add(up_ep)
                        resolved.append((up_fn, True))
            return resolved

        for hop in range(1, max_depth + 1):
            hop_raw: list[tuple[Any, bool]] = []
            for cur_fn, via_base in frontier:
                hop_raw.extend(
                    _discover_node_callers(
                        program,
                        api,
                        workspace,
                        program_id,
                        cur_fn,
                        via_thunk_base=via_base,
                        excluded_eps=seen,
                        xref_cache_obj=xref_cache_obj,
                        mirror_box=mirror_box,
                        exec_ranges_box=exec_ranges_box,
                        limit=limit,
                    )
                )
            hop_callers = _expand_through_islands(hop_raw)
            hop_callers.sort(key=lambda pair: str(_safe_call(pair[0], "getEntryPoint")))
            next_frontier: list[tuple[Any, bool]] = []
            for caller_fn, is_thunk_jump in hop_callers:
                ep = str(_safe_call(caller_fn, "getEntryPoint"))
                if ep in seen:
                    continue
                if len(collected) >= limit:
                    truncated = True
                    break
                seen.add(ep)
                ident: dict[str, object] = dict(_identity(caller_fn))
                if max_depth > 1:
                    ident["depth"] = hop
                if is_thunk_jump:
                    ident["edge_kind"] = "thunk_jump"
                collected.append(ident)
                next_frontier.append((caller_fn, False))
            if truncated or not next_frontier:
                break
            frontier = next_frontier

        if max_depth == 1:
            collected.sort(key=lambda item: str(item.get("entry_point", "")))
        else:
            collected.sort(key=lambda item: (int(item.get("depth", 1)), str(item.get("entry_point", ""))))
        return collected, truncated
    finally:
        if xref_cache_obj is not None:
            _safe_call(xref_cache_obj, "close")


def _clip_pseudocode_page(
    text: str, *, offset: int | None, max_chars: int, program_id: str, address: str
) -> dict[str, Any]:
    total = len(text)
    paged = offset is not None
    start = 0 if offset is None else offset
    chunk = text[start : start + max_chars]
    end = start + len(chunk)
    truncated = end < total
    out: dict[str, Any] = {"c": chunk, "truncated": truncated}
    if paged and start > 0:
        out["offset"] = start
    if paged and truncated:
        out["next_offset"] = end
        out["next_call"] = {
            "tool": "decompile_function",
            "args": {
                "program_id": program_id,
                "address": address,
                "offset": end,
                "max_chars": max_chars,
            },
        }
    return out


def register_analysis_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def _is_restorable_unopened_program(pid: str) -> bool:
        if not callable(getattr(workspace, "contains", None)) or bool(_safe_call(workspace, "contains", pid)):
            return False
        res_fn = getattr(workspace, "resolve_program_id", None)
        if not callable(res_fn):
            return False
        try:
            resolved = res_fn(pid, include_restorable=True)
        except TypeError:
            resolved = _safe_call(workspace, "resolve_program_id", pid, True)
        except Exception:
            resolved = None
        explicitly_closed = getattr(workspace, "_explicitly_closed", ()) or ()
        if not isinstance(resolved, str) or resolved in explicitly_closed:
            return False
        if callable(find_manifest := getattr(workspace, "_find_restorable_manifest", None)):
            try:
                return find_manifest(resolved) is not None
            except Exception:
                return False
        return True

    def _pure_python_needs_seed_materialization(pid: str, addr: str | None) -> bool:
        """Inspect pure-Python workspace/seed-catalog state without touching JVM objects."""
        if (
            not isinstance(workspace, ProgramWorkspace)
            or type(workspace).needs_seed_materialization is not ProgramWorkspace.needs_seed_materialization
            or "needs_seed_materialization" in getattr(workspace, "__dict__", {})
        ):
            return bool(_safe_call(workspace, "needs_seed_materialization", pid, addr))

        try:
            open_id = workspace._resolve_open_id(pid)
        except Exception:
            return False
        with workspace._lock:
            rec = workspace._programs.get(open_id)
            if rec is None:
                return False
            profile = workspace._program_analysis_profiles.get(open_id)
            materialized = frozenset(workspace._materialized_seed_entries.get(open_id, ()))
            cached_catalog = workspace._seed_catalogs.get(open_id)
            has_cached_base = open_id in workspace._program_image_bases
            ghidra_base = workspace._program_image_bases.get(open_id)
            project_key = rec.project_key
        if profile == "full":
            return False

        catalog = cached_catalog
        if catalog is None:
            seed_path = workspace.seed_catalog_path(open_id)
            cands = [seed_path] if seed_path is not None else []
            if project_key[0] and project_key[0] != "None":
                alt = _seed_catalog_mod.seed_catalog_path(Path(project_key[0]) / f"{project_key[1]}.rep")
                if alt not in cands:
                    cands.append(alt)
            for path in cands:
                if path.is_file():
                    try:
                        loaded = _seed_catalog_mod.load_seed_catalog(path)
                    except Exception:
                        loaded = None
                    if loaded is not None:
                        workspace._cache_seed_catalog(open_id, loaded, path)
                        catalog = loaded
                        break
        if catalog is None:
            return False
        catalog = _rebase_seed_catalog(catalog, ghidra_base)
        if addr is None:
            return True
        addr_int = _parse_addr_int(addr)
        if addr_int is None:
            return False
        seed = _safe_call(catalog, "lookup_enclosing", addr_int)
        if seed is not None:
            return int(seed.entry) not in materialized
        if not has_cached_base:
            funcs = getattr(catalog, "functions", ()) or ()
            return any(int(f.entry) not in materialized for f in funcs)
        return False

    def _is_read_lock_held(*pids: str) -> bool:
        lock_sources: list[Any] = [
            getattr(workspace, "_eviction_program_locks", None),
            getattr(workspace, "_program_locks", None),
            getattr(workspace, "program_locks", None),
            getattr(workspace, "locks", None),
            getattr(workspace, "_locks", None),
        ]
        if (srv_mod := sys.modules.get("ghidra_mcp.server")) is not None and callable(
            cur_locks_fn := getattr(srv_mod, "current_program_locks", None)
        ):
            try:
                lock_sources.append(cur_locks_fn())
            except Exception:
                pass
        seen_ids: set[int] = set()
        for locks in lock_sources:
            if locks is None or id(locks) in seen_ids:
                continue
            seen_ids.add(id(locks))
            tls_fn = getattr(locks, "_thread_lock_state", None)
            if not callable(tls_fn):
                continue
            try:
                reads, writes, delegated = tls_fn()
            except Exception:
                continue
            for pid in pids:
                if not pid:
                    continue
                if writes.get(pid, 0) == 0 and (reads.get(pid, 0) > 0 or delegated.get(pid) == "read"):
                    return True
        return False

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
        offset: int | None = None,
    ) -> dict[str, Any]:
        if not 1 <= timeout_seconds <= 300:
            raise ToolInputError("timeout_seconds 必须在 1 到 300 之间")
        if not 1 <= max_chars <= 200_000:
            raise ToolInputError("max_chars 必须在 1 到 200000 之间")
        if offset is not None and (isinstance(offset, bool) or not isinstance(offset, int) or offset < 0):
            raise ToolInputError("offset 必须是大于等于 0 的整数")
        if max_instructions is not None and not 1_000 <= max_instructions <= 10_000_000:
            raise ToolInputError("max_instructions 必须在 1000 到 10000000 之间")
        want_micro_slice = slice_addresses is not None or hot_path_pcs is not None
        if want_micro_slice and not slice_addresses and not hot_path_pcs:
            raise ToolInputError("slice_addresses 或 hot_path_pcs 至少需要提供一个目标地址")
        should_synthesize = True if auto_synthesize is None else bool(auto_synthesize)
        strict_auto_synth = auto_synthesize is None and not force
        deadline = time.monotonic() + float(timeout_seconds)
        write_lock_eligible_before_get = (
            not want_micro_slice
            and auto_synthesize is not True
            and (
                _pure_python_needs_seed_materialization(program_id, address)
                or _is_restorable_unopened_program(program_id)
            )
        )
        api = workspace.get(program_id)
        program, target_addr = api.getCurrentProgram(), _address(api, address)
        function = api.getFunctionContaining(target_addr)
        trampoline_hops, trampoline_tail_addr, trampoline_tail_hops = [], target_addr, []

        if function is None and not want_micro_slice:
            tramp_fn, tramp_addr, tramp_hops = _follow_readonly_trampoline(api, program, target_addr)
            if tramp_fn is not None:
                function, target_addr, trampoline_hops = tramp_fn, tramp_addr, tramp_hops
            elif tramp_hops:
                trampoline_tail_addr, trampoline_tail_hops = tramp_addr, tramp_hops

        if want_micro_slice:
            target_str = str(target_addr)
            identity = _identity(function) if function is not None else {"name": f"unassigned_{target_str}", "entry_point": target_str}
            entry_obj = _safe_call(function, "getEntryPoint") if function is not None else target_addr
            horizon = _collect_function_horizon_instructions(
                program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS,
                entry_obj=None if function is not None else target_addr,
            )
            entry_int = _addr_int(entry_obj)
            resolve_sym, resolve_str, arch_name = _micro_resolvers(api, program, entry_obj, None)
            try:
                slice_result = micro_decompile.micro_decompile_slice(
                    horizon.get("instructions") or (),
                    entry_va=entry_int if entry_int is not None else identity["entry_point"],
                    slice_addrs=slice_addresses, hot_path_pcs=hot_path_pcs, arch=arch_name,
                    symbol_resolver=resolve_sym, string_resolver=resolve_str,
                )
            except ValueError as exc:
                raise ToolInputError("slice_addresses 或 hot_path_pcs 包含无法解析的地址或区间参数") from exc
            pseudo = str(slice_result.get("pseudocode") or "")
            page = _clip_pseudocode_page(
                pseudo, offset=offset, max_chars=max_chars,
                program_id=program_id, address=address,
            )
            return {
                **identity, **slice_result, "pseudocode": page["c"], **page,
                "truncated": bool(slice_result.get("truncated")) or page["truncated"],
                "objc_messages_resolved": False, "decompile_status": "micro_slice",
                "degraded": False, "shielded": False,
                "horizon_expanded": bool(horizon.get("horizon_expanded")),
                "horizon_instruction_count": int(horizon.get("horizon_instruction_count") or 0),
                "pseudo_disassembled_count": int(horizon.get("pseudo_disassembled_count") or 0),
            }

        if function is None:
            addr_int = _parse_addr_int(address)
            if addr_int is None:
                addr_int = _addr_int(target_addr)
            exec_ok, _ = _block_exec_ok(program, target_addr, allow_no_memory=True)
            seed_readonly_blocked = False
            resolved_pid = str(_safe_call(workspace, "resolve_program_id", program_id) or program_id)
            can_materialize_in_turn = write_lock_eligible_before_get and not _is_read_lock_held(program_id, resolved_pid)
            if exec_ok and addr_int is not None and callable(materialize_fn := getattr(workspace, "materialize_seed_function", None)) and auto_synthesize is not True:
                if callable(seed_checker := getattr(workspace, "needs_seed_materialization", None)):
                    if bool(seed_checker(program_id, address)):
                        if can_materialize_in_turn:
                            function = materialize_fn(program_id, addr_int)
                        elif not force:
                            seed_readonly_blocked = True
                    elif not force:
                        catalog = _safe_call(workspace, "load_seed_catalog", program_id)
                        seed = catalog.lookup_enclosing(addr_int) if catalog is not None else None
                        if seed is not None:
                            seed_entry_va = int(seed.entry)
                            seed_entry_addr = _resolve_va_to_addr(api, target_addr, addr_int, seed_entry_va)
                            seed_exec_ok = (
                                _block_exec_ok(program, seed_entry_addr, allow_no_memory=True)[0]
                                if seed_entry_addr is not None
                                else (_safe_call(program, "getMemory") is None)
                            )
                            materialized_map = getattr(workspace, "_materialized_seed_entries", None)
                            already_materialized = (
                                isinstance(materialized_map, dict)
                                and seed_entry_va in (materialized_map.get(program_id) or ())
                            )
                            if seed_exec_ok and not already_materialized:
                                seed_readonly_blocked = True
                elif not force:
                    seed_readonly_blocked = True
            if function is None:
                if should_synthesize:
                    for cand_addr, cand_hops in ([(trampoline_tail_addr, trampoline_tail_hops)] if trampoline_tail_hops else []) + [(target_addr, None)]:
                        req_fn_like = strict_auto_synth and not (
                            exec_ok and _is_confirmed_uncreated_entry(workspace, program, program_id, cand_addr)
                        )
                        if (synthesized := _synthesize_readonly_function(
                            workspace, api, program, program_id, cand_addr,
                            requested_address=address, max_chars=max_chars, trampoline_hops=cand_hops,
                            require_function_like=req_fn_like,
                        )) is not None:
                            return synthesized
                if force or auto_synthesize is True:
                    insns, target_str = _collect_pseudo_fallback_disassembly(program, target_addr), str(target_addr)
                    fallback_hint = (
                        f"地址 {address} 未包含在任何 Ghidra 函数内，已只读反汇编降级返回；"
                        "如需反编译，请先使用 edit(action='function_create', args={'address': ...}) 创建函数或检查入口地址。"
                        if exec_ok
                        else f"地址 {address} 位于未映射或非可执行内存段，无法创建函数或反编译；请检查程序 image_base 与有效代码段地址。"
                    )
                    return _with_hops(
                        {
                            "name": f"unassigned_{target_str}", "entry_point": target_str, "function_name": None,
                            "address": target_str, "c": "", "code": "", "truncated": False,
                            **_status_fields("unassigned_disassembly_fallback", degraded=True),
                            "disassembly": insns, "disassembly_source": "disassemble_range", "instruction_count": len(insns),
                            "next_step_hint": fallback_hint,
                        },
                        trampoline_tail_hops,
                    )
                reason = _uncreated_function_preview(program, target_addr)
                if seed_readonly_blocked:
                    raise ToolInputError(
                        f"地址未包含在函数中：{address}{reason}"
                        "（检测到种子函数，但当前为只读并发锁，禁止就地物化；"
                        "请先使用 edit(action='function_create', args={'address': ...}) 或重新分析）"
                    )
                raise ToolInputError(f"地址未包含在函数中：{address}{reason}")

        identity = _identity(function)
        if not force and (shield := _check_decompile_shield(workspace, program_id, function, identity)) is not None:
            shield_horizon = _collect_function_horizon_instructions(program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS)
            slice_addrs, slice_blocks = _suggest_slice_addresses(function, shield_horizon)
            return _with_hops(
                {
                    **identity, "c": "", "truncated": False, **_status_fields("shielded", degraded=True, shielded=True),
                    "decompile_guard": shield.to_dict(), "degraded_skeleton": _build_degraded_skeleton(program, function, horizon=shield_horizon),
                    "suggested_slice_addresses": slice_addrs, "suggested_slice_blocks": slice_blocks,
                    "next_step": _skeleton_next_step(identity["entry_point"], registry),
                    "recommended_action": shield.recommended_action,
                    "next_step_hint": (
                        f"Function {identity['name']} ({shield.function_size} bytes, cff_score={shield.cff_score}) "
                        "was shielded from direct decompilation. Run inspect(kind='deobfuscate', target=...) first, "
                        "or re-call with force=True to bypass."
                    ),
                },
                trampoline_hops,
            )

        messages_resolved = False
        if resolve_objc:
            pending_objc = False
            if callable(objc_checker := getattr(workspace, "needs_objc_resolve", None)):
                try:
                    pending_objc = bool(objc_checker(program_id, identity["entry_point"]))
                except TypeError:
                    pending_objc = bool(objc_checker(program_id))
            if not pending_objc and (objc_cap := min(max(0.0, deadline - time.monotonic()) * 0.3, 8.0)) > 0.0:
                messages_resolved = workspace.resolve_objc_messages(program_id, function, timeout_seconds=max(1, int(objc_cap)))

        index_path = _safe_call(workspace, "search_index_path", program_id)
        decomp_db = decompile_cache_path(index_path) if isinstance(index_path, Path) else None
        gen = search_index.get_program_generation(program_id)

        if not force and (neg_hit := _neg_cache_get(
            workspace, program_id, identity["entry_point"], gen, timeout_seconds, max_instructions=max_instructions
        )) is not None:
            neg_hit["negative_cache_hit"] = True
            return _with_hops(neg_hit, trampoline_hops)

        def _run_decompile() -> str:
            if decomp_db is not None and not force:
                cached = get_cached_decompile(
                    decomp_db, entry_point=identity["entry_point"], max_instructions=max_instructions,
                    objc_resolved=messages_resolved, generation=gen,
                )
                if cached is not None and cached.strip():
                    return cached
            rem = max(1, min(timeout_seconds, int(math.ceil(deadline - time.monotonic()))))
            kw: dict[str, Any] = {"max_instructions": max_instructions, "workspace": workspace, "program_id": program_id}
            if _accepts_kwarg(decompiled, "deadline"):
                kw["deadline"] = deadline
            with decompiled(program, function, rem, **kw) as results:
                if (df := results.getDecompiledFunction()) is None:
                    raise _DecompileFailedError("反编译完成但没有生成 C 文本", reason="empty_c_fallback")
                if not (c_text := str(df.getC() or "")).strip():
                    raise _DecompileFailedError("反编译完成但生成了空 C 文本", reason="empty_c_fallback")
            if decomp_db is not None:
                put_cached_decompile(
                    decomp_db, entry_point=identity["entry_point"], max_instructions=max_instructions,
                    objc_resolved=messages_resolved, generation=gen, c_text=c_text,
                )
            return c_text

        try:
            if callable(cached_loader := getattr(workspace, "cached_artifact", None)) and not force:
                key = f"decompile:{identity['entry_point']}:{max_instructions}:{1 if messages_resolved else 0}:gen{gen}"
                text = str(cached_loader(program_id, key, _run_decompile))
            else:
                text = _run_decompile()
            if not text.strip():
                raise _DecompileFailedError("反编译完成但生成了空 C 文本", reason="empty_c_fallback")
        except _DecompileFailedError as exc:
            reason_code = getattr(exc, "reason", "decompile_failed")
            truncated_flag: list[bool] = []
            insns = _collect_fallback_disassembly(program, function, truncated_out=truncated_flag)
            fallback_source = "listing"
            if not insns:
                ep_obj = _safe_call(function, "getEntryPoint")
                fb_addr = ep_obj if ep_obj is not None and callable(getattr(ep_obj, "add", None)) else target_addr
                insns = _collect_pseudo_fallback_disassembly(program, fb_addr) or (
                    _collect_pseudo_fallback_disassembly(program, target_addr) if fb_addr is not target_addr else []
                )
                if insns:
                    fallback_source = "disassemble_range"
                    if len(insns) >= _DECOMPILE_FALLBACK_MAX_INSNS:
                        truncated_flag.append(True)
            if not insns and reason_code == "decompile_failed":
                raise
            horizon = _collect_function_horizon_instructions(program, function, max_instructions=_SKELETON_MAX_SCAN_INSNS)
            skeleton = _build_degraded_skeleton(
                program, function, horizon=horizon,
                radar_finding=_radar_finding_for(
                    workspace, program_id, function, identity["name"],
                    horizon_end=horizon["horizon_end_int"] if horizon["horizon_expanded"] else None, program=program,
                ),
            )
            if isinstance(skeleton.get("instruction_count"), int) and skeleton["instruction_count"] > len(insns):
                truncated_flag.append(True)
            is_timed_out, is_empty_c = reason_code == "decompile_timed_out", reason_code == "empty_c_fallback"
            status = "decompile_timed_out" if is_timed_out else "empty_c_fallback" if is_empty_c else "degraded_fallback"
            slice_addrs, slice_blocks = _suggest_slice_addresses(function, horizon, insns)
            degraded_payload: dict[str, Any] = {
                **identity, "function_name": identity["name"], "address": identity["entry_point"],
                "c": "", "code": "", "truncated": bool(truncated_flag),
                **_status_fields(status, degraded=True, timed_out=is_timed_out, empty_c=is_empty_c, objc=messages_resolved),
                "decompile_error": str(exc), "disassembly": insns, "disassembly_source": fallback_source,
                "instruction_count": len(insns), "disassembly_truncated": bool(truncated_flag),
                "degraded_skeleton": skeleton, "suggested_slice_addresses": slice_addrs,
                "suggested_slice_blocks": slice_blocks, "next_step": _skeleton_next_step(identity["entry_point"], registry),
                "next_step_hint": _DECOMPILE_FALLBACK_HINT,
            }
            if is_timed_out:
                _neg_cache_put(
                    workspace, program_id, identity["entry_point"], gen, timeout_seconds,
                    degraded_payload, max_instructions=max_instructions,
                )
            return _with_hops(degraded_payload, trampoline_hops)

        _neg_cache_evict(workspace, program_id, identity["entry_point"], gen)
        extra_warnings: dict[str, Any] = {}
        rendered_text = text
        ibr_scan_trunc: list[bool] = []

        def _scan_ibr() -> tuple[str, ...]:
            flags: list[bool] = []
            found = tuple(
                _ibr_scan(
                    program, function, deadline=deadline, truncated_out=flags
                )
            )
            if flags:
                raise _IbrScanTruncated(found)
            return found

        loader = getattr(workspace, "cached_artifact", None)
        mod_num = _safe_call(program, "getModificationNumber")
        mod_suffix = f":mod{int(mod_num)}" if isinstance(mod_num, int) and not isinstance(mod_num, bool) else ""
        try:
            if callable(loader) and not force:
                unresolved_jumps = list(
                    loader(program_id, f"decompile:{identity['entry_point']}:ibr:gen{gen}{mod_suffix}", _scan_ibr)
                )
            else:
                unresolved_jumps = list(_scan_ibr())
        except _IbrScanTruncated as exc:
            unresolved_jumps = list(exc.found)
            ibr_scan_trunc.append(True)
        warn_codes: list[str] = []
        if unresolved_jumps:
            warn_codes.append("unresolved_indirect_branch_in_function")
            extra_warnings["unresolved_indirect_branches"] = unresolved_jumps
            warn_hdr = (
                "/* WARNING: unresolved_indirect_branch_in_function "
                f"({', '.join(unresolved_jumps[:8])}) — indirect branch target was not recovered; "
                "pseudocode control flow may be truncated */\n"
            )
            if "unresolved_indirect_branch_in_function" not in rendered_text:
                rendered_text = warn_hdr + rendered_text
        if ibr_scan_trunc:
            warn_codes.append("indirect_branch_scan_truncated")
            extra_warnings["indirect_branch_scan_truncated"] = True
        if warn_codes:
            extra_warnings["warnings"] = warn_codes
        page = _clip_pseudocode_page(
            rendered_text, offset=offset, max_chars=max_chars,
            program_id=program_id, address=address,
        )
        return _with_hops(
            {**identity, **page, "objc_messages_resolved": messages_resolved, **extra_warnings},
            trampoline_hops,
        )

    def _decompile_requires_write_lock(bound_args: dict[str, Any]) -> bool:
        if bound_args.get("slice_addresses") is not None or bound_args.get("hot_path_pcs") is not None or bound_args.get("auto_synthesize") is True:
            return False
        if not isinstance(program_id := bound_args.get("program_id"), str):
            return False
        address = bound_args.get("address")
        if _pure_python_needs_seed_materialization(program_id, address if isinstance(address, str) else None):
            return True
        return _is_restorable_unopened_program(program_id)

    decompile_function._requires_write_lock = _decompile_requires_write_lock  # type: ignore[attr-defined]

    _call_graph_dir_aliases = {
        "both": "both", "all": "both",
        "callers": "callers", "caller": "callers", "to": "callers", "in": "callers", "incoming": "callers", "up": "callers",
        "callees": "callees", "callee": "callees", "from": "callees", "out": "callees", "outgoing": "callees", "down": "callees",
    }

    def call_graph(
        program_id: str,
        address: str,
        limit: int = 100,
        direction: str = "both",
        depth: int = 1,
        max_depth: int | None = None,
    ) -> dict[str, object]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        raw_dir = "both" if direction is None else str(direction).strip().lower()
        eff_dir = _call_graph_dir_aliases.get(raw_dir)
        if eff_dir is None:
            raise ToolInputError("direction 必须是 both、callers 或 callees")
        if max_depth is not None:
            if isinstance(max_depth, bool) or not isinstance(max_depth, int):
                raise ToolInputError("depth 必须在 1 到 5 之间")
            if depth != 1 and depth != max_depth:
                raise ToolInputError("depth 与 max_depth 不能同时提供且值不同")
            eff_depth = max_depth
        else:
            eff_depth = depth
        if isinstance(eff_depth, bool) or not isinstance(eff_depth, int) or not 1 <= eff_depth <= 5:
            raise ToolInputError("depth 必须在 1 到 5 之间")

        api = workspace.get(program_id)
        try:
            function = _function(api, address)
        except ToolInputError as exc:
            if "地址未包含在函数中" in str(exc):
                raise ToolInputError(
                    f"地址未包含在函数中：{address}；若目标为未定义函数的裸代码区或内存转储，可改用 "
                    f"inspect(kind='call_sites', target='{address}', args={{'scope': 'range', 'end_address': ...}}) 扫描区间调用点"
                ) from None
            raise
        program = _safe_call(api, "getCurrentProgram")
        pyghidra_mod = getattr(getattr(workspace, "runtime", None), "pyghidra", None)
        cg_monitor = _safe_call(pyghidra_mod, "task_monitor", 30) if pyghidra_mod is not None else None
        try:
            java_cg = _try_java_call_graph(
                program,
                function,
                direction=eff_dir,
                max_depth=eff_depth,
                limit=limit,
                monitor=cg_monitor,
            )
        finally:
            if cg_monitor is not None:
                _safe_call(cg_monitor, "cancel")

        if java_cg is not None:
            callers, callers_truncated, callees, callees_truncated = _extract_java_call_graph_lists(
                java_cg, eff_dir=eff_dir, eff_depth=eff_depth, limit=limit
            )
            if eff_dir in {"both", "callers"} and (
                not callers
                or bool(_safe_call(function, "isExternal"))
                or _is_island_or_thunk_fn(program, function)
            ):
                py_callers, py_trunc = _collect_callers_enhanced(
                    api, program, workspace, program_id, function, max_depth=eff_depth, limit=limit
                )
                callers, overflow = _merge_call_graph_neighbors(
                    callers, py_callers, eff_depth=eff_depth, limit=limit
                )
                callers_truncated = callers_truncated or py_trunc or overflow
        else:
            if eff_dir in {"both", "callers"}:
                callers, callers_truncated = _collect_callers_enhanced(
                    api, program, workspace, program_id, function, max_depth=eff_depth, limit=limit
                )
            else:
                callers, callers_truncated = [], False
            if eff_dir in {"both", "callees"}:
                callees, callees_truncated = _collect_call_neighbors(
                    function, "getCalledFunctions", max_depth=eff_depth, limit=limit
                )
            else:
                callees, callees_truncated = [], False

        result: dict[str, object] = {
            "function": _identity(function),
            "callers": callers,
            "callees": callees,
            "callers_truncated": callers_truncated,
            "callees_truncated": callees_truncated,
        }
        if eff_dir != "both":
            result["direction"] = eff_dir
        if eff_depth > 1:
            result["depth"] = eff_depth
        return result

    def control_flow_graph(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program, function = api.getCurrentProgram(), _function(api, address)
        try:
            import jpype

            helper = jpype.JClass("ghidra.mcp.FastListingHelper") if jpype.isJVMStarted() else None
        except Exception:
            helper = None
        if helper is not None:
            try:
                raw = _safe_call(helper, "exportInstructionCfgJson", program, function, 10_000)
                payload = parsed if raw is not None and isinstance(parsed := json.loads(str(raw)), dict) else None
            except Exception:
                payload = None
            if payload is not None:
                if payload.get("exceeded"):
                    raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
                nodes, edges = list(payload.get("nodes") or ()), list(payload.get("edges") or ())
                return _cfg_payload(
                    function, nodes, edges, int(payload.get("defined_instructions", len(nodes))),
                    bool(payload.get("has_inferred_flow")), bool(payload.get("has_computed_flow")),
                )

        instructions = list(islice(program.getListing().getInstructions(function.getBody(), True), 10_001))
        if len(instructions) > 10_000:
            raise RuntimeError("函数指令超过 10000 条，拒绝生成过大的控制流图")
        nodes = [str(insn.getAddress()) for insn in instructions]
        node_set, edges, has_computed, has_inferred = set(nodes), [], False, False
        for insn in instructions:
            src = str(insn.getAddress())
            if (ft := insn.getFallThrough()) is not None and str(ft) in node_set:
                edges.append({"from": src, "to": str(ft), "kind": "fallthrough", "provenance": "instruction_fallthrough", "confidence": "high"})
            if (flow_type := insn.getFlowType()).isCall():
                continue
            default_flows = {str(t) for t in insn.getDefaultFlows() or ()}
            computed = bool(flow_type.isComputed())
            has_computed = has_computed or computed
            for target in insn.getFlows() or ():
                if (dst := str(target)) not in node_set:
                    continue
                inferred = dst not in default_flows
                has_inferred = has_inferred or inferred
                edges.append({
                    "from": src, "to": dst,
                    "kind": "computed_flow" if inferred and computed else "inferred_flow" if inferred else "direct_flow",
                    "provenance": "ghidra_non_default_flow" if inferred else "instruction_default_flow",
                    "confidence": "inferred" if inferred else "high",
                })
        return _cfg_payload(function, nodes, edges, len(instructions), has_inferred, has_computed)

    for name, desc, handler, ver in (
        (
            "decompile_function",
            "将包含指定地址的函数反编译为 C 风格文本。\n\n"
            "输入输出与副作用：输入程序会话、函数内地址、1 到 300 秒超时、文本字符上限、可选 resolve_objc（默认 true）、"
            "可选 max_instructions（1000 到 10000000，提高超大函数的反编译器指令上限），以及可选只读局部微反编译参数 "
            "slice_addresses / hot_path_pcs（提供任一项时跳过完整 Ghidra 反编译器，零 ProgramDB 写入直接对目标块/热路径做只读伪代码切片）；"
            "返回函数身份、受限 C 文本、截断标记，以及 objc_messages_resolved（该函数的 Objective-C 消息是否已解析为 类::选择子 形式）；"
            "以 fast 档位分析且含 Objective-C 的程序，首次反编译某函数前默认会对其函数体运行 Objective-C Message Analyzer"
            "（每个函数仅一次，在事务内完成并持久化；超大二进制传 resolve_objc=false 可直接跳过，若首次按需解析超时则该会话后续自动熔断跳过以免反复等待）；"
            "除此之外只读并在调用后释放反编译器。\n\n何时使用：理解函数高层语义时调用；核对具体机器指令时改用 instructions_list。\n",
            decompile_function, 2,
        ),
        (
            "call_graph",
            "读取函数的调用者与被调用者（支持 direction=both/callers/callees 与 depth/max_depth 1..5 跳）。\n\n输入输出与副作用：输入程序会话、函数内地址、结果上限、可选方向 direction 与深度 depth/max_depth；"
            "返回目标函数、受限调用者/被调用者及截断标记；只读。\n\n何时使用：定位调用关系和影响范围时调用；分析函数内部跳转结构时改用 control_flow_graph。\n",
            call_graph, 1,
        ),
        (
            "control_flow_graph",
            "构建函数的指令级控制流边集合。\n\n输入输出与副作用：输入程序会话和函数内地址；返回函数体内已定义指令、带来源/置信度的边、"
            "覆盖范围与不完整状态；只读，拒绝超过 10000 条指令的图。\n\n何时使用：分析分支、循环或混淆控制流时调用；跨函数调用关系应改用 call_graph。\n",
            control_flow_graph, 2,
        ),
    ):
        registry.register(ToolDefinition(name, desc, handler, contract_version=ver))
