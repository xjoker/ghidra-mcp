"""指令、符号、引用与字符串只读工具。"""

from bisect import bisect_right
from collections.abc import Callable
from contextlib import nullcontext
from itertools import chain, islice
import json
from pathlib import Path
import re
import struct
import sys
from time import monotonic
from typing import Any, Iterable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers, arm64_imm, memory_cache
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    ensure_search_index,
    existing_ready_index,
    query_strings,
    query_symbols,
    resolve_functions_for_addresses,
)
from ._address import parse_address as _address
from .navigation import ToolInputError, unsigned_bytes

_PSEUDO_SCAN_MAX_CANDIDATES = 65_536
_MMAP_ARM64_SCAN_MAX_CANDIDATES = 4_194_304
_MMAP_X86_SCAN_MAX_BYTES = 16 * 1024 * 1024
_AUTO_MIRROR_SCAN_BUDGET_SECONDS = 3.0
_BATCH_MULTI_REF_BUDGET_SECONDS = 5.0
_MAX_BATCH_REFERENCE_ADDRESSES = 128
_REF_PRE_SORT_SCAN_CAP = 4096
_AUTO_X86_CHUNK_BYTES = 1024 * 1024
_STRINGS_COLD_SCAN_DEFAULT_SECONDS = 15.0
_IMMEDIATE_ZERO_HITS_HINT = (
    "未命中拆分立即数（MOVZ/MOVN+MOVK）；该常量可能存储在文字池或只读数据段中，"
    '请重试并传 include_literal_loads=True，或改用 search(kind="constant") 跨立即数/文字池/原始数据联合搜索。'
)
_STRING_MATCH_MODES = frozenset({"contains", "exact", "prefix", "suffix", "regex"})
_FALLBACK_SCAN_MODES = frozenset({"auto", "always", "never"})
_UNWIND_BLOCK_NAMES = frozenset({
    ".eh_frame", ".eh_frame_hdr", "__eh_frame",
    ".arm.exidx", ".arm.extab", "__unwind_info",
    ".debug_frame", "__debug_frame",
})
_STATIC_LISTING_CAVEAT = "ghidra_reference_manager_depends_on_defined_listing"
_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
_FAST_PROFILE_XREF_HINT = (
    "当前程序按 fast 档位分析，跳过了 Basic Constant Reference Analyzer，"
    "部分数据/常量交叉引用可能缺失；可调用 "
    'analyzer_run(analyzer="Basic Constant Reference Analyzer") 补跑，'
    '或运行 analysis_start(profile="full")。'
)
_FAST_PROFILE_XREF_CACHE_HINT = (
    "已查询 ARM64 常量引用缓存（.mcp_xrefs.bin）且未命中，无需全程序补跑 "
    "Basic Constant Reference Analyzer；若怀疑存在动态/间接引用，可用 "
    "search_range / pseudo_disassemble 扫描，或对特定函数传入 addresses 参数定向运行。"
)
_FAST_PROFILE_ARM64_XREF_HINT = (
    "当前 ARM64 程序按 fast 档位分析且尚未生成 .mcp_xrefs.bin 常量引用缓存；"
    '可调用 analyzer_run(analyzer="Basic Constant Reference Analyzer") '
    "通过 ARM64 并行引擎快速构建 .mcp_xrefs.bin，或对特定函数传入 addresses 参数定向运行。"
)


class _ColdStringsBudgetExceeded(Exception):
    def __init__(self, page_items: list[dict[str, object]], matched_count: int, scanned_count: int, elapsed: float) -> None:
        super().__init__("cold strings scan budget exceeded")
        self.page_items, self.matched_count, self.scanned_count, self.elapsed = (
            page_items, matched_count, scanned_count, elapsed
        )


def _safe_call(obj: Any, attr: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, attr, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _validate_page(*, offset: int, limit: int) -> None:
    if isinstance(offset, bool) or not isinstance(offset, int):
        if isinstance(offset, str):
            s = offset.strip()
            if s.lower().startswith("0x") or (len(s) >= 4 and all(c in "0123456789abcdefABCDEF" for c in s)):
                raise ToolInputError(
                    "offset 必须是非负整数（注意：第 3 个参数是分页偏移 offset，不是结束地址；"
                    "按地址范围反汇编请用 disassemble_range(program_id, start=..., end=...) 或 ghidra.disassemble(program_id, start, length)）"
                )
        raise ToolInputError("offset 必须是非负整数")
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ToolInputError("limit 必须是 1 到 1000 之间的整数")
    if offset < 0:
        raise ToolInputError("offset 不得小于 0")
    if not 1 <= limit <= 1000:
        raise ToolInputError("limit 必须在 1 到 1000 之间")


def _page(values: Iterable[Any], *, offset: int, limit: int) -> list[Any]:
    _validate_page(offset=offset, limit=limit)
    return list(islice(values, offset, offset + limit))


def _symbol_entry(symbol: Any) -> tuple[str, dict[str, object]]:
    name = str(symbol.getName())
    return name, {
        "name": name, "address": str(symbol.getAddress()), "type": str(symbol.getSymbolType()),
        "source": str(symbol.getSource()), "primary": bool(symbol.isPrimary()),
    }


def _unquote_string_value(value: str) -> str:
    for prefix in ('u8"', 'u"', 'U"', 'L"', '"'):
        if value.startswith(prefix) and value.endswith('"') and len(value) >= len(prefix) + 1:
            return value[len(prefix) : -1]
    return value


def _extract_string_value(data: Any) -> str | None:
    if data.hasStringValue():
        return str(data.getDefaultValueRepresentation())
    data_type = data.getDataType()
    if data_type is None or "StringIDItem" not in str(data_type):
        return None
    get_comment = getattr(data, "getComment", None)
    if not callable(get_comment):
        return None
    try:
        from ghidra.program.model.listing import CommentType

        comment = get_comment(CommentType.PLATE)
    except Exception:
        try:
            comment = get_comment(3)
        except Exception:
            return None
    return None if comment is None else (str(comment).strip() or None)


def _string_row(data: Any, value: str) -> dict[str, object]:
    return {"address": str(data.getAddress()), "length": int(data.getLength()), "data_type": str(data.getDataType()), "value": value}


def _build_string_matcher(needle: str, *, match_mode: str, case_sensitive: bool) -> Callable[[str], bool]:
    if match_mode not in _STRING_MATCH_MODES:
        raise ToolInputError("match_mode 必须是 contains、exact、prefix、suffix 或 regex")
    if match_mode == "regex":
        try:
            pattern = re.compile(needle, 0 if case_sensitive else re.IGNORECASE)
        except re.error as error:
            raise ToolInputError("无效的正则表达式") from error
        return lambda value: pattern.search(_unquote_string_value(value)) is not None
    target = needle if case_sensitive else needle.lower()
    if match_mode == "contains":
        return (lambda v: target in v) if case_sensitive else (lambda v: target in v.lower())
    norm = _unquote_string_value if case_sensitive else (lambda v: _unquote_string_value(v).lower())
    if match_mode == "exact":
        return lambda v: norm(v) == target
    if match_mode == "prefix":
        return lambda v: norm(v).startswith(target)
    return lambda v: norm(v).endswith(target)


def _ref_type_str(ref_type: Any) -> str:
    inst_dict = getattr(ref_type, "__dict__", None)
    if isinstance(inst_dict, dict) and callable(custom_str := inst_dict.get("__str__")):
        try:
            return str(custom_str())
        except Exception:
            pass
    return str(ref_type)


def _is_unwind_block_name(name: str) -> bool:
    low = name.strip().lower()
    if "::" in low:
        low = low.rsplit("::", 1)[-1].strip()
    return low in _UNWIND_BLOCK_NAMES or low.startswith((".eh_frame.", "__eh_frame.", ".arm.exidx.", ".arm.extab."))


def _make_from_block_enricher(program: Any, api: Any = None) -> Callable[[list[dict[str, object]]], list[dict[str, object]]]:
    mem = _safe_call(program, "getMemory")
    spans: list[tuple[int, int, str, bool]] = []
    for blk in (_program_memory_blocks(program) or ()):
        get_name = getattr(blk, "getName", None)
        if not callable(get_name):
            continue
        raw_name = _safe_call(blk, "getName")
        if raw_name is None or not (b_name := str(raw_name).strip()):
            continue
        b_start = _block_start_offset(_safe_call(blk, "getStart"))
        b_size = _safe_call(blk, "getSize")
        if b_start is None:
            continue
        if isinstance(b_size, int) and b_size > 0:
            b_end = b_start + b_size
        elif (end_off := _block_start_offset(_safe_call(blk, "getEnd"))) is not None and end_off >= b_start:
            b_end = end_off + 1
        else:
            continue
        spans.append((b_start, b_end, b_name, _is_unwind_block_name(b_name)))
    spans.sort(key=lambda item: item[0])
    starts = [s[0] for s in spans]
    get_block_fn = getattr(mem, "getBlock", None) if (mem is not None and not spans) else None

    def _lookup(from_val: Any) -> tuple[str | None, bool]:
        from_text = str(from_val or "").strip()
        if not from_text:
            return None, False
        if spans and (off := memory_cache._parse_hex_address(from_text)) is not None:
            idx = bisect_right(starts, off) - 1
            if idx >= 0:
                s_lo, s_hi, s_name, s_unwind = spans[idx]
                if s_lo <= off < s_hi:
                    return s_name, s_unwind
        if callable(get_block_fn) and api is not None and callable(getattr(api, "toAddr", None)):
            if (addr_obj := _safe_call(api, "toAddr", from_text)) is not None:
                if (blk := _safe_call(mem, "getBlock", addr_obj)) is not None and callable(getattr(blk, "getName", None)):
                    if (raw_n := _safe_call(blk, "getName")) is not None and (b_name := str(raw_n).strip()):
                        return b_name, _is_unwind_block_name(b_name)
        return None, False

    def _enrich(refs: list[dict[str, object]]) -> list[dict[str, object]]:
        if not refs or (not spans and not callable(get_block_fn)):
            return refs
        has_unwind = False
        for item in refs:
            b_name, is_unwind = _lookup(item.get("from"))
            if b_name is not None:
                item.setdefault("from_block", b_name)
                if is_unwind:
                    item["is_unwind_metadata"] = True
                    has_unwind = True
            elif item.get("is_unwind_metadata") is True:
                has_unwind = True
        if has_unwind:
            refs.sort(key=lambda r: 1 if r.get("is_unwind_metadata") is True else 0)
        return refs

    _enrich.is_unwind = lambda from_val: _lookup(from_val)[1]  # type: ignore[attr-defined]
    return _enrich


def _reference_json(reference: Any, direction: str, listing: Any) -> dict[str, object]:
    ins = listing.getInstructionContaining(reference.getFromAddress())
    ref_type = reference.getReferenceType()
    inferred = bool(ins is not None and ins.getFlowType().isComputed() and ref_type.isFlow())
    return {
        "from": str(reference.getFromAddress()), "to": str(reference.getToAddress()),
        "type": _ref_type_str(ref_type), "operand_index": int(reference.getOperandIndex()),
        "primary": bool(reference.isPrimary()), "direction": direction,
        "provenance": "ghidra_reference_manager", "source": str(reference.getSource()),
        "confidence": "inferred" if inferred else "high",
    }


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)


def _language_id(program: Any) -> str:
    fn = getattr(program, "getLanguageID", None)
    return str(fn()).lower() if callable(fn) else ""


def _is_big_endian_program(program: Any) -> bool:
    return ":be:" in _language_id(program) or bool(_safe_call(_safe_call(program, "getLanguage"), "isBigEndian", default=False))


def _is_target_unassigned(api: Any, program: Any, listing: Any, resolved: Any) -> bool:
    checked_any = False
    fn_getter = getattr(api, "getFunctionContaining", None)
    if not callable(fn_getter):
        fm = _safe_call(program, "getFunctionManager")
        fn_getter = getattr(fm, "getFunctionContaining", None) if fm is not None else None
    getters = [fn_getter]
    if listing is not None:
        getters.extend(getattr(listing, n, None) for n in ("getInstructionContaining", "getDefinedDataContaining"))
    for getter in getters:
        if not callable(getter):
            continue
        checked_any = True
        try:
            if getter(resolved) is not None:
                return False
        except Exception:
            pass
    return checked_any


def _is_executable_target(api: Any, program: Any, resolved: Any) -> bool:
    mem = _safe_call(program, "getMemory")
    if mem is not None:
        if (blk := _safe_call(mem, "getBlock", resolved)) is not None:
            is_exec = getattr(blk, "isExecute", None)
            if callable(is_exec):
                return bool(is_exec())
        elif callable(getattr(mem, "getBlocks", None)):
            target_off = _block_start_offset(resolved)
            if target_off is not None:
                for b in _safe_call(mem, "getBlocks", default=()) or ():
                    b_start = _block_start_offset(_safe_call(b, "getStart"))
                    b_size = _safe_call(b, "getSize")
                    if b_start is not None and isinstance(b_size, int) and b_start <= target_off < b_start + b_size:
                        is_exec = getattr(b, "isExecute", None)
                        return not callable(is_exec) or bool(is_exec())
    if callable(getattr(api, "getFunctionContaining", None)) and _safe_call(api, "getFunctionContaining", resolved) is not None:
        return True
    fm = _safe_call(program, "getFunctionManager")
    return fm is not None and _safe_call(fm, "getFunctionContaining", resolved) is not None


def _is_xref_cache_building(workspace: Any, program_id: str) -> bool:
    if any(bool(_safe_call(workspace, a, program_id, default=False)) for a in ("is_analyzing", "is_program_busy")):
        return True
    if (xpath := _resolve_xref_cache_path(workspace, program_id)) is not None:
        try:
            if not xpath.exists() and xpath.parent.is_dir():
                from ..cache_policy import _parse_tmp_pid, is_pid_alive

                for candidate in xpath.parent.glob(f"{xpath.name}.tmp.*"):
                    pid = _parse_tmp_pid(candidate.name)
                    if pid is not None and not is_pid_alive(pid):
                        try:
                            candidate.unlink(missing_ok=True)
                        except OSError:
                            pass
                        continue
                    return True
        except OSError:
            pass
    return False


def _format_instruction_text(mnemonic: Any, operands: Any) -> str:
    ops_str = ", ".join(str(o) for o in operands) if isinstance(operands, (list, tuple)) else ("" if operands is None else str(operands))
    return f"{mnemonic or ''} {ops_str}".strip()


def _addr_gt(addr: Any, bound: Any) -> bool:
    s1 = _safe_call(addr, "getAddressSpace")
    s2 = _safe_call(bound, "getAddressSpace")
    if s1 is not None and s2 is not None and s1 != s2:
        return True
    if callable(getattr(bound, "subtract", None)):
        try:
            return int(bound.subtract(addr)) < 0
        except Exception:
            pass
    o1, o2 = _block_start_offset(addr), _block_start_offset(bound)
    return o1 is not None and o2 is not None and o1 > o2


def _block_start_offset(start_obj: Any, start_text: str | None = None) -> int | None:
    get_off = getattr(start_obj, "getOffset", None)
    return int(get_off()) if callable(get_off) else memory_cache._parse_hex_address(str(start_obj) if start_text is None else start_text)


def _program_memory_blocks(program: Any) -> list[Any] | None:
    raw = _safe_call(_safe_call(program, "getMemory"), "getBlocks")
    return list(raw) if raw is not None else None


def _iter_init_blocks(raw_blocks: list[Any], *, min_size: int = 4, exec_only: bool = False) -> list[tuple[Any, Any, int, int, str, bool]]:
    result: list[tuple[Any, Any, int, int, str, bool]] = []
    for block in raw_blocks:
        is_init = getattr(block, "isInitialized", None)
        if callable(is_init) and not bool(is_init()):
            continue
        size = int(block.getSize())
        if size < min_size:
            continue
        is_exec_fn = getattr(block, "isExecute", None)
        is_exec = not callable(is_exec_fn) or bool(is_exec_fn())
        if exec_only and not is_exec:
            continue
        start_obj = block.getStart()
        start_text = str(start_obj)
        if (start_val := _block_start_offset(start_obj, start_text)) is not None:
            result.append((block, start_obj, start_val, size, start_text, is_exec))
    return result


def _extract_exec_ranges_from_program(program: Any) -> set[tuple[int, int]] | None:
    if (raw_blocks := _program_memory_blocks(program)) is None:
        return None
    exec_ranges: set[tuple[int, int]] = set()
    for block in raw_blocks:
        try:
            is_init, is_exec, size = getattr(block, "isInitialized", None), getattr(block, "isExecute", None), int(block.getSize())
            if size >= 1 and (not callable(is_init) or bool(is_init())) and (not callable(is_exec) or bool(is_exec())):
                if (start_val := _block_start_offset(block.getStart())) is not None:
                    exec_ranges.add((start_val, size))
        except Exception:
            continue
    return exec_ranges


def _parse_batch_ref_address(raw: Any) -> tuple[str, int]:
    if isinstance(raw, bool) or raw is None:
        raise ToolInputError("addresses 中的每项都必须是有效地址字符串或非负整数")
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("addresses 中包含无效地址（不能为负数）")
        return f"0x{raw:x}", raw
    if isinstance(raw, str) and (text := raw.strip()):
        if (parsed := memory_cache._parse_hex_address(text)) is not None:
            return text, parsed
        raise ToolInputError("addresses 中包含无法解析的地址（必须为十六进制或十进制地址）")
    raise ToolInputError("addresses 中的每项都必须是有效地址字符串或非负整数")


def _scan_mirror_arm64_multi_refs(
    mirror: Any,
    target_addrs: set[int],
    *,
    exec_ranges: set[tuple[int, int]] | None = None,
    scan_range: tuple[int, int] | None = None,
    limit_per_target: int = 100,
    budget_seconds: float = _BATCH_MULTI_REF_BUDGET_SECONDS,
) -> tuple[dict[int, list[dict[str, object]]], dict[str, object]] | None:
    """单趟无锁扫描 MemoryMirror 可执行段，同时匹配 set[int] 中所有目标的 ARM64 ADRP/ADR/BL/B/LDR 引用。"""
    t0 = monotonic()
    deadline = t0 + max(0.001, float(budget_seconds))
    with memory_cache._lease_mapping(mirror) as mm:
        if mm is None or not target_addrs:
            return None
        has_non_overlay = any(not memory_cache._is_overlay_block(b) and b.size > 0 for b in mirror.blocks)
        target_blocks = sorted(
            (
                (b_start, blk) for blk in mirror.blocks
                if blk.size >= 4 and not (has_non_overlay and memory_cache._is_overlay_block(blk))
                and (b_start := memory_cache._parse_hex_address(blk.start_text)) is not None
                and (exec_ranges is None or (b_start, blk.size) in exec_ranges)
            ),
            key=lambda item: item[0],
        )
        if not target_blocks:
            return None
        target_pages = {t & ~0xFFF for t in target_addrs}
        per_cap = max(1, int(limit_per_target)) + 1
        hits_by_target: dict[int, dict[int, dict[str, object]]] = {t: {} for t in target_addrs}
        saturated: set[int] = set()
        scanned_bytes = blocks_scanned = 0
        timed_out = False
        is_le = sys.byteorder == "little"
        chunk_bytes = 262_144

        def _record(dst: int, from_pc: int, tmpl: str, ref_type: str) -> None:
            if dst in saturated:
                return
            bucket = hits_by_target[dst]
            if from_pc not in bucket:
                bucket[from_pc] = {
                    "from": memory_cache._format_hex_address(from_pc, tmpl),
                    "to": memory_cache._format_hex_address(dst, tmpl),
                    "type": ref_type, "operand_index": -1, "primary": False, "direction": "to",
                    "provenance": "mmap_arm64_multi_scan", "source": "mmap_arm64_multi_scan", "confidence": "inferred",
                }
                if len(bucket) >= per_cap:
                    saturated.add(dst)

        for blk_start, blk in target_blocks:
            if timed_out or len(saturated) >= len(target_addrs):
                break
            lo_va = blk_start if scan_range is None else max(blk_start, scan_range[0])
            hi_va = (blk_start + blk.size) if scan_range is None else min(blk_start + blk.size, scan_range[1] + 4)
            lo_va += (-lo_va) & 3
            avail = (hi_va - lo_va) & ~3
            if avail < 4:
                continue
            blocks_scanned += 1
            base_fo, tmpl = blk.file_offset + (lo_va - blk_start), blk.start_text
            adrp_regs: dict[int, tuple[int, int]] = {}
            idx = 0
            for rel in range(0, avail, chunk_bytes):
                if scanned_bytes > 0 and monotonic() >= deadline:
                    timed_out = True
                    break
                c_len = min(chunk_bytes, avail - rel)
                c_fs, c_fe, pc = base_fo + rel, base_fo + rel + c_len, lo_va + rel
                scanned_bytes += c_len
                mv = words_mv = None
                try:
                    if is_le:
                        mv = memoryview(mm)[c_fs:c_fe]
                        words_mv = mv.cast("I")
                        seq: Any = words_mv
                    else:
                        seq = (struct.unpack_from("<I", mm, pos)[0] for pos in range(c_fs, c_fe, 4))
                    for word in seq:
                        op_b = word & 0x7C000000
                        if op_b == 0x14000000:  # B / BL
                            imm26 = word & 0x03FFFFFF
                            if imm26 & 0x02000000:
                                imm26 -= 0x04000000
                            dst = pc + (imm26 << 2)
                            if dst in target_addrs:
                                _record(dst, pc, tmpl, "UNCONDITIONAL_CALL" if (word & 0x80000000) else "UNCONDITIONAL_JUMP")
                            if not (word & 0x80000000):
                                adrp_regs.clear()
                        else:
                            op_adr = word & 0x9F000000
                            if op_adr == 0x90000000:  # ADRP
                                rd = word & 0x1F
                                if rd != 31:
                                    imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)
                                    if imm21 & 0x100000:
                                        imm21 -= 0x200000
                                    page = (pc & ~0xFFF) + (imm21 << 12)
                                    if page in target_pages:
                                        adrp_regs[rd] = (page, idx)
                                    else:
                                        adrp_regs.pop(rd, None)
                            elif op_adr == 0x10000000:  # ADR
                                adrp_regs.pop(word & 0x1F, None)
                                imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)
                                if imm21 & 0x100000:
                                    imm21 -= 0x200000
                                if (dst := pc + imm21) in target_addrs:
                                    _record(dst, pc, tmpl, "DATA")
                            elif (word & 0x3B000000) == 0x18000000 and not (((word >> 26) & 1) == 1 and ((word >> 30) & 3) == 3):
                                imm19 = (word >> 5) & 0x7FFFF
                                if imm19 & 0x40000:
                                    imm19 -= 0x80000
                                if (dst := pc + (imm19 << 2)) in target_addrs:
                                    _record(dst, pc, tmpl, "DATA")
                            elif (word & 0xFF000010) == 0x54000000 or (word & 0x7E000000) == 0x34000000:
                                imm19 = (word >> 5) & 0x7FFFF
                                if imm19 & 0x40000:
                                    imm19 -= 0x80000
                                if (dst := pc + (imm19 << 2)) in target_addrs:
                                    _record(dst, pc, tmpl, "CONDITIONAL_JUMP")
                            elif (word & 0x7E000000) == 0x36000000:
                                imm14 = (word >> 5) & 0x3FFF
                                if imm14 & 0x2000:
                                    imm14 -= 0x4000
                                if (dst := pc + (imm14 << 2)) in target_addrs:
                                    _record(dst, pc, tmpl, "CONDITIONAL_JUMP")
                            elif adrp_regs:
                                is_add = (word & 0xFF800000) == 0x91000000
                                if is_add or (word & 0x3B000000) == 0x39000000:
                                    rn = (word >> 5) & 0x1F
                                    if (entry := adrp_regs.get(rn)) is not None:
                                        if idx - entry[1] <= 16:
                                            scale = (12 if (word & 0x00400000) else 0) if is_add else (4 if (((word >> 26) & 1) and ((word >> 22) & 3) >= 2) else ((word >> 30) & 3))
                                            if (dst := entry[0] + (((word >> 10) & 0xFFF) << scale)) in target_addrs:
                                                _record(dst, pc, tmpl, "DATA")
                                        else:
                                            del adrp_regs[rn]
                                    if is_add or (((word >> 26) & 1) == 0 and ((word >> 22) & 3) != 0):
                                        adrp_regs.pop(word & 0x1F, None)
                                elif (word & 0xFFFFFC1F) in (0xD61F0000, 0xD65F0000) or (word & 0xFFFFFBFF) == 0xD65F0BFF:
                                    adrp_regs.clear()
                        pc += 4
                        idx += 1
                finally:
                    if words_mv is not None:
                        words_mv.release()
                    if mv is not None:
                        mv.release()
                if len(saturated) >= len(target_addrs):
                    break

        out_map = {t: [bucket[k] for k in sorted(bucket)] for t, bucket in hits_by_target.items()}
        return out_map, {
            "source": "mmap_arm64_multi_scan", "target_count": len(target_addrs),
            "blocks_scanned": blocks_scanned, "scanned_bytes": scanned_bytes,
            "elapsed_seconds": round(monotonic() - t0, 4), "timed_out": timed_out,
            "complete": not (timed_out or bool(saturated)),
        }


def _run_auto_mirror_exec_scan(
    mirror: Any, *, api: Any, program: Any, listing: Any, resolved: Any, limit: int,
    budget_seconds: float = _AUTO_MIRROR_SCAN_BUDGET_SECONDS,
) -> tuple[list[dict[str, object]], dict[str, object]] | None:
    target_offset, exec_ranges, lang = int(resolved.getOffset()), _extract_exec_ranges_from_program(program), _language_id(program)
    if "aarch64" in lang:
        return arm64_imm.scan_mirror_arm64_exec_refs_bounded(
            mirror, target_offset, exec_ranges=exec_ranges, limit=limit + 1, budget_seconds=budget_seconds
        )
    is_x86_64 = lang.startswith("x86:le:64")
    if not (is_x86_64 or lang.startswith("x86:le:32")):
        return None
    scan_fn = memory_cache.scan_x86_64_rip_refs if is_x86_64 else memory_cache.scan_x86_32_abs_refs
    t0, deadline = monotonic(), 0.0
    deadline = t0 + max(0.001, float(budget_seconds))
    has_non_overlay = any(not memory_cache._is_overlay_block(b) and b.size > 0 for b in mirror.blocks)
    target_blocks = sorted(
        (
            (b_start, blk) for blk in mirror.blocks
            if blk.size >= 4 and not (has_non_overlay and memory_cache._is_overlay_block(blk))
            and (b_start := memory_cache._parse_hex_address(blk.start_text)) is not None
            and (exec_ranges is None or (b_start, blk.size) in exec_ranges)
        ),
        key=lambda item: item[0],
    )
    if not target_blocks:
        return None
    collected: list[dict[str, object]] = []
    seen_from: set[str] = set()
    scanned_bytes = blocks_scanned = 0
    timed_out = limit_reached = False
    per_chunk_limit = max((limit + 1) * 4, 256)
    for b_start, blk in target_blocks:
        if timed_out or limit_reached:
            break
        blocks_scanned += 1
        for rel in range(0, blk.size, _AUTO_X86_CHUNK_BYTES):
            if scanned_bytes > 0 and monotonic() >= deadline:
                timed_out = True
                break
            c_len, c_start = min(_AUTO_X86_CHUNK_BYTES, blk.size - rel), b_start + rel
            scanned_bytes += c_len
            raw = scan_fn(mirror, target_offset, c_start, c_start + c_len - 1, limit=per_chunk_limit)
            for item in _validate_x86_mmap_matches(raw or [], api=api, listing=listing, is_64bit=is_x86_64):
                if (from_text := str(item["from"])) not in seen_from:
                    seen_from.add(from_text)
                    collected.append(item)
                    if len(collected) >= limit + 1:
                        limit_reached = True
                        break
            if limit_reached:
                break
    return collected, {
        "source": "mmap_x86_64_scan" if is_x86_64 else "mmap_x86_32_scan",
        "blocks_scanned": blocks_scanned, "scanned_bytes": scanned_bytes,
        "elapsed_seconds": round(monotonic() - t0, 4), "timed_out": timed_out, "complete": not (timed_out or limit_reached),
    }


def _validate_x86_mmap_matches(
    matches: list[dict[str, object]], *, api: Any, listing: Any, is_64bit: bool
) -> list[dict[str, object]]:
    get_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    get_in = getattr(listing, "getInstructionContaining", None) if listing is not None else None
    has_at, has_in = callable(get_at), callable(get_in)
    validated: list[dict[str, object]] = []
    for item in matches:
        cand = api.toAddr(str(item["from"])) if listing is not None else None
        if cand is None or not (has_at or has_in):
            validated.append({**item, "confidence": "unverified"})
        elif is_64bit:
            if has_at and get_at(cand) is not None:
                validated.append({**item, "confidence": "exact"})
            elif not (has_in and get_in(cand) is not None):
                validated.append({**item, "confidence": "unverified"})
        elif has_in and (ins := get_in(cand)) is not None:
            validated.append({**item, "from": str(ins.getAddress()), "confidence": "exact"})
        elif has_at and get_at(cand) is not None:
            validated.append({**item, "confidence": "exact"})
        else:
            validated.append({**item, "confidence": "unverified"})
    return validated


def _try_get_memory_mirror(workspace: Any, program_id: str, api: Any, program: Any) -> Any | None:
    existing_fn = getattr(workspace, "get_existing_memory_mirror", None)
    if callable(existing_fn) and (mirror := existing_fn(program_id)) is not None:
        return mirror
    getter = getattr(workspace, "get_memory_mirror", None)
    if not callable(getter):
        return None
    memory = _safe_call(program, "getMemory")
    get_blocks = getattr(memory, "getBlocks", None)
    if callable(get_blocks):
        blocks = [b for b in get_blocks() if b.isInitialized() and int(b.getSize()) > 0]
        try:
            return getter(program_id, api, blocks, unsigned_bytes)
        except TypeError:
            pass
    try:
        return getter(program_id)
    except TypeError:
        return None


def _resolve_ready_index(workspace: Any, program_id: str, domain: str) -> tuple[Any | None, bool]:
    if (db_path := existing_ready_index(workspace, program_id, domain=domain)) is not None:
        return db_path, False
    from ..server import in_busy_bypass

    return (None, True) if in_busy_bypass() else (ensure_search_index(workspace, program_id, domain=domain), False)


def _resolve_xref_cache_path(workspace: Any, program_id: str) -> Path | None:
    xref_fn = getattr(workspace, "xref_cache_path", None)
    if callable(xref_fn) and (path := xref_fn(program_id)) is not None:
        return Path(path)
    for attr, suffix in (("search_index_path", ".mcp_index.sqlite3"), ("memory_mirror_path", ".mcp_mem.bin")):
        fn = getattr(workspace, attr, None)
        if callable(fn) and (raw := fn(program_id)) is not None:
            text = str(raw)
            return Path(text.removesuffix(suffix) + ".mcp_xrefs.bin") if text.endswith(suffix) else Path(raw).with_suffix(".mcp_xrefs.bin")
    return None


def _open_xref_cache(workspace: Any, program_id: str) -> Any | None:
    try:
        from .. import xref_cache
    except ImportError:
        return None
    open_fn = getattr(xref_cache, "open_existing_xref_cache", None)
    path = _resolve_xref_cache_path(workspace, program_id) if callable(open_fn) else None
    return _safe_call(xref_cache, "open_existing_xref_cache", path) if path is not None else None


def _load_fast_listing_helper() -> Any | None:
    try:
        import jpype

        return jpype.JClass("ghidra.mcp.FastListingHelper") if jpype.isJVMStarted() else None
    except Exception:
        return None


def _format_address_like(resolved: Any, offset: int) -> str:
    if (new_addr := _safe_call(resolved, "getNewAddress", offset)) is not None:
        return str(new_addr)
    template = str(resolved)
    prefix = ""
    if ":" in template:
        space, sep, template = template.rpartition(":")
        prefix = space + sep
    return f"{prefix}{offset:0{max(len(template.removeprefix('0x').removeprefix('0X')), 1)}x}"


def _validate_instruction_filter(filter_pattern: str, context_lines: int) -> str:
    if isinstance(context_lines, bool) or not isinstance(context_lines, int) or not 0 <= context_lines <= 10:
        raise ToolInputError("context_lines 必须在 0 到 10 之间")
    pattern_text = str(filter_pattern).strip()
    if not pattern_text:
        raise ToolInputError("filter_pattern 不能为空字符串")
    return pattern_text


def filter_instructions_with_context(
    instructions: list[dict[str, object]], *, filter_pattern: str, context_lines: int = 2
) -> tuple[list[dict[str, object]], int]:
    pattern_text = _validate_instruction_filter(filter_pattern, context_lines)
    try:
        compiled: re.Pattern[str] | None = re.compile(pattern_text, re.IGNORECASE)
    except re.error:
        compiled = None
    needle_cf = pattern_text.casefold()

    def _insn_text(item: dict[str, object]) -> str:
        if isinstance((text := item.get("text")), str) and text:
            return text
        ops = item.get("operands")
        ops_str = ", ".join(str(o) for o in ops) if isinstance(ops, (list, tuple)) else ("" if ops is None else str(ops))
        return f"{item.get('mnemonic') or ''} {ops_str}".strip()

    matched = {
        idx
        for idx, item in enumerate(instructions)
        for text in (_insn_text(item),)
        if (compiled.search(text) is not None if compiled is not None else needle_cf in text.casefold())
    }
    if not matched:
        return [], 0
    total = len(instructions)
    keep = {pos for idx in matched for pos in range(max(0, idx - context_lines), min(total, idx + context_lines + 1))}
    return [{**instructions[idx], "matched": idx in matched} for idx in sorted(keep)], len(matched)


def _edge_parts(edge: Any, attr: str) -> tuple[int, str]:
    if hasattr(edge, attr):
        return int(getattr(edge, attr)), str(getattr(edge, "kind_name", "DATA") or "DATA")
    addr, raw_kind = edge
    return int(addr), str(raw_kind) if raw_kind else "DATA"


def _strings_partial_scan_response(
    page_items: list[dict[str, object]], *, offset: int, limit: int, scanned_count: int, matched_count: int, elapsed: float
) -> dict[str, object]:
    return {
        "strings": page_items, "items": page_items, "count": len(page_items),
        "offset": offset, "limit": limit, "next_offset": offset + len(page_items),
        "truncated": True, "partial": True, "index_status": "partial_scan",
        "scanned_items": scanned_count, "matched_so_far": matched_count, "elapsed_seconds": round(elapsed, 3),
        "hint": (
            "冷启动 Listing 字符串全表扫描达到时间预算上限，已返回当前收集的部分结果；"
            "可使用 next_offset 继续分页、收窄 contains 过滤条件，或等待后台 SQLite 字符串索引构建完成。"
        ),
    }


def _read_block_chunk(api: Any, block: Any, start_obj: Any, rel_off: int, length: int) -> bytes:
    chunk_addr = start_obj.add(rel_off) if rel_off and callable(getattr(start_obj, "add", None)) else start_obj
    if callable(get_bytes := getattr(api, "getBytes", None)):
        return unsigned_bytes(get_bytes(chunk_addr, length))
    if callable(blk_get_bytes := getattr(block, "getBytes", None)):
        buf = bytearray(length)
        read = blk_get_bytes(chunk_addr, buf)
        return bytes(buf[: int(read)]) if isinstance(read, int) else unsigned_bytes(read)
    return b""


def _resolve_ghidra_address(api: Any, program: Any, addr_text: str, start_offset: int | None = None) -> Any | None:
    if callable(getattr(api, "toAddr", None)):
        cands = [addr_text] + ([] if start_offset is None else [f"0x{start_offset:x}", f"{start_offset:x}"])
        for cand in dict.fromkeys(cands):
            if (resolved := _safe_call(api, "toAddr", cand)) is not None:
                return resolved
    factory = _safe_call(program, "getAddressFactory")
    if factory is None:
        return None
    if (resolved := _safe_call(factory, "getAddress", addr_text)) is not None:
        return resolved
    if start_offset is not None and (space := _safe_call(factory, "getDefaultAddressSpace")) is not None:
        offset_arg: Any = start_offset
        try:
            import jpype

            if jpype.isJVMStarted():
                offset_arg = jpype.JLong(start_offset)
        except Exception:
            pass
        return _safe_call(space, "getAddress", offset_arg)
    return None


def _serialize_constant_match(
    hit: arm64_imm.Arm64ConstantMatch, fn_name: str | None, *, include_encoding_kind: bool = True
) -> dict[str, Any]:
    if not include_encoding_kind:
        return {"address": hit.address, "end_address": hit.end_address, "register": hit.register, "instructions": list(hit.instructions), "function": fn_name}
    entry: dict[str, Any] = {"address": hit.address, "end_address": hit.end_address, "encoding_kind": hit.encoding_kind, "function": fn_name}
    for key, val in (("register", hit.register), ("pool_address", hit.pool_address), ("width_bytes", hit.width_bytes)):
        if val is not None:
            entry[key] = val
    if hit.instructions:
        entry["instructions"] = list(hit.instructions)
    return entry


def _format_constant_response(
    target: int, all_hits: list[Any], page_hits: list[Any], page_functions: list[str | None],
    *, limit: int, offset: int, include_encoding_kind: bool, include_counts: bool,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "value": hex(target),
        "matches": [_serialize_constant_match(h, fn, include_encoding_kind=include_encoding_kind) for h, fn in zip(page_hits, page_functions, strict=True)],
        "total": len(all_hits), "limit": limit, "offset": offset,
    }
    if include_counts:
        counts = {"insn_imm": 0, "literal_pool": 0, "raw_data": 0}
        for h in all_hits:
            counts[h.encoding_kind] = counts.get(h.encoding_kind, 0) + 1
        out["counts_by_kind"] = counts
    return out


def _find_mirror_block(mirror: Any, mm: Any, start_obj: Any, start_val: int, size: int, start_text: str) -> Any | None:
    if mm is None:
        return None
    return arm64_imm.find_mirror_block_for(
        mirror, start_val=start_val, size=size, space_name=memory_cache._extract_space_name(start_obj, start_text)
    )


def register_listing_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def instructions_list(
        program_id: str, address: str | int | None = None, offset: int = 0, limit: int = 100,
        require_exact_start: bool = False, filter_pattern: str | None = None, context_lines: int = 2,
        start_address: str | int | None = None, end_address: str | int | None = None,
    ) -> dict[str, object]:
        _validate_page(offset=offset, limit=limit)
        if filter_pattern is not None:
            _validate_instruction_filter(filter_pattern, context_lines)
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        requested: Any | None = None
        if address is not None and start_address is not None:
            addr_a, addr_b = _address(api, address), _address(api, start_address)
            if addr_a != addr_b:
                raise ToolInputError("address 与 start_address 不能同时提供不同值")
            requested = addr_a
        elif start_address is not None:
            requested = _address(api, start_address)
        elif address is not None:
            requested = _address(api, address)
        resolved_end: Any | None = None
        if end_address is not None:
            resolved_end = _address(api, end_address)
            if requested is not None and _addr_gt(requested, resolved_end):
                raise ToolInputError("end_address 必须与起始地址在同一地址空间且不小于起始地址")

        payload: dict[str, Any] | None = None
        if (resolved_end is None or requested is not None) and (helper := _load_fast_listing_helper()) is not None:
            bounds = (requested,) if resolved_end is None else (requested, resolved_end)
            if (raw := _safe_call(helper, "exportInstructionsPageJson", program, *bounds, int(offset), int(limit))) is not None:
                try:
                    parsed = json.loads(str(raw))
                    payload = parsed if isinstance(parsed, dict) else None
                except Exception:
                    payload = None
        if payload is not None:
            effective_text, exact_start, skipped_bytes = payload.get("effective_address"), payload.get("exact_start"), payload.get("skipped_bytes")
            if require_exact_start and exact_start is not True:
                next_address = "无" if effective_text is None else str(effective_text)
                raise ToolInputError(f"请求地址不是已定义指令起点；下一条已定义指令：{next_address}")
            instruction_json: list[dict[str, object]] = [
                (
                    item
                    if isinstance(item.get("text"), str) and item.get("text")
                    else {**item, "text": _format_instruction_text(item.get("mnemonic"), item.get("operands"))}
                )
                for item in (payload.get("instructions") or ())
            ]
        else:
            listing = program.getListing()
            raw_iter = iter(listing.getInstructions(True) if requested is None else listing.getInstructions(requested, True))

            def _bounded_insns() -> Iterable[Any]:
                for ins in raw_iter:
                    if resolved_end is not None and _addr_gt(ins.getAddress(), resolved_end):
                        break
                    yield ins

            iterator = iter(_bounded_insns()) if resolved_end is not None else raw_iter
            first = next(iterator, None)
            effective = None if first is None else first.getAddress()
            effective_text, exact_start = (None if effective is None else str(effective)), (None if requested is None else effective == requested)
            skipped_bytes = None if requested is None or effective is None or effective.getAddressSpace() != requested.getAddressSpace() else int(effective.subtract(requested))
            if require_exact_start and exact_start is not True:
                next_address = "无" if effective is None else str(effective)
                raise ToolInputError(f"请求地址不是已定义指令起点；下一条已定义指令：{next_address}")
            instruction_json = []
            for ins in _page(() if first is None else chain((first,), iterator), offset=offset, limit=limit):
                mnem = str(ins.getMnemonicString())
                ops = [str(ins.getDefaultOperandRepresentation(i)) for i in range(ins.getNumOperands())]
                instruction_json.append({
                    "address": str(ins.getAddress()),
                    "mnemonic": mnem,
                    "operands": ops,
                    "text": _format_instruction_text(mnem, ops),
                    "length": int(ins.getLength()),
                })
        out: dict[str, object] = {
            "requested_address": None if requested is None else str(requested),
            "effective_address": None if effective_text is None else str(effective_text),
            "returned_start_address": None if not instruction_json else str(instruction_json[0]["address"]),
            "exact_start": exact_start, "skipped_bytes": skipped_bytes, "instructions": instruction_json,
        }
        if resolved_end is not None:
            out["end_address"] = str(resolved_end)
        if filter_pattern is not None:
            filtered, matched_count = filter_instructions_with_context(instruction_json, filter_pattern=filter_pattern, context_lines=context_lines)
            out.update(instructions=filtered, instruction_count=len(filtered), matched_count=matched_count, total_before_filter=len(instruction_json))
        return out

    def _is_index_building_contended(program_id: str) -> bool:
        idx_lock = _safe_call(workspace, "search_index_lock", program_id)
        acquire, release = getattr(idx_lock, "acquire", None), getattr(idx_lock, "release", None)
        if not (callable(acquire) and callable(release)):
            return False
        try:
            got = bool(acquire(blocking=False))
        except TypeError:
            got = bool(_safe_call(idx_lock, "acquire", False, default=True))
        except Exception:
            return False
        if got:
            _safe_call(idx_lock, "release")
            return False
        return True

    def symbols_list(
        program_id: str, contains: str | None = None, offset: int = 0, limit: int = 100,
        name: str | None = None, address: str | int | None = None,
    ) -> list[dict[str, object]] | dict[str, object]:
        _validate_page(offset=offset, limit=limit)
        if contains is not None and name is not None and contains != name:
            raise ToolInputError("contains 与 name 不能同时提供不同值")
        eff_contains = contains if contains is not None else name
        if eff_contains is not None and not isinstance(eff_contains, str):
            if isinstance(eff_contains, int) and not isinstance(eff_contains, bool):
                raise ToolInputError(
                    "contains 必须是字符串名称片段，不能传入整数；"
                    "按地址查询函数或符号请用 function_get / disassemble_range，或传入十六进制字符串"
                )
            raise ToolInputError("contains 必须是字符串类型")
        if address is not None:
            if isinstance(address, bool) or not isinstance(address, (str, int)):
                raise ToolInputError("address 必须是有效的十六进制地址字符串或非负整数")
            api = workspace.get(program_id)
            resolved = _address(api, address)
            resolved_str = str(resolved).lower()
            resolved_off = _block_start_offset(resolved, resolved_str)
            resolved_space = _safe_call(resolved, "getAddressSpace")
            sym_table = api.getCurrentProgram().getSymbolTable()
            matched_syms: list[Any] | None = None
            if callable(get_syms := getattr(sym_table, "getSymbols", None)):
                try:
                    matched_syms = list(get_syms(resolved))
                except Exception:
                    matched_syms = None
            if matched_syms is None:
                matched_syms = []
                for sym in sym_table.getAllSymbols(True):
                    sym_addr = sym.getAddress()
                    sym_str = str(sym_addr).lower()
                    if sym_str == resolved_str:
                        matched_syms.append(sym)
                        continue
                    if resolved_off is not None and _block_start_offset(sym_addr, sym_str) == resolved_off:
                        sym_space = _safe_call(sym_addr, "getAddressSpace")
                        if resolved_space is None or sym_space is None or sym_space == resolved_space:
                            matched_syms.append(sym)
            if eff_contains is not None:
                matched_syms = [s for s in matched_syms if eff_contains in str(s.getName())]
            return [_symbol_entry(s)[1] for s in _page(matched_syms, offset=offset, limit=limit)]
        db_path, busy = _resolve_ready_index(workspace, program_id, "symbols")
        if busy or (db_path is None and _is_index_building_contended(program_id)):
            if (rechecked := existing_ready_index(workspace, program_id, domain="symbols")) is not None:
                return query_symbols(rechecked, offset=offset, limit=limit, contains=eff_contains)
            return {
                "items": [], "symbols": [], "index_status": "building", "partial": True, "retry_after_seconds": 3,
                "note": "符号索引正在后台构建中，请约 3 秒后重试 (symbol index is still building).",
            }
        if db_path is not None:
            return query_symbols(db_path, offset=offset, limit=limit, contains=eff_contains)
        if callable(cached_loader := getattr(workspace, "cached_artifact", None)):
            entries = cached_loader(
                program_id,
                "symbols_index",
                lambda: tuple(_symbol_entry(s) for s in workspace.get(program_id).getCurrentProgram().getSymbolTable().getAllSymbols(True)),
            )
            return _page((row for sym_name, row in entries if eff_contains is None or eff_contains in sym_name), offset=offset, limit=limit)
        symbols = workspace.get(program_id).getCurrentProgram().getSymbolTable().getAllSymbols(True)
        if eff_contains is not None:
            symbols = (s for s in symbols if eff_contains in str(s.getName()))
        return [_symbol_entry(s)[1] for s in _page(symbols, offset=offset, limit=limit)]

    def references_list(
        program_id: str, address: str | None = None, direction: Literal["from", "to", "both"] = "both", limit: int = 100,
        scan_start: str | None = None, scan_end: str | None = None, fallback_scan: Literal["auto", "always", "never"] = "auto",
        addresses: list[str | int] | None = None,
    ) -> dict[str, object]:
        if direction not in {"from", "to", "both"}:
            raise ToolInputError("direction 必须是 from、to 或 both")
        if fallback_scan not in _FALLBACK_SCAN_MODES:
            raise ToolInputError("fallback_scan 必须是 auto、always 或 never")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        if (scan_start is None) != (scan_end is None):
            raise ToolInputError("scan_start 与 scan_end 必须同时提供")
        if scan_start is not None and direction == "from":
            raise ToolInputError("伪反汇编扫描仅用于 to 或 both 方向")
        if address is not None and addresses is not None:
            raise ToolInputError("address 与 addresses 不能同时提供，请只传其一")
        if address is None and addresses is None:
            raise ToolInputError("必须提供 address 或 addresses")

        def _collect_prioritized_manager_refs(
            manager_obj: Any,
            listing_obj: Any,
            resolved_target: Any,
            is_unwind_fn: Callable[[Any], bool],
        ) -> tuple[list[dict[str, object]], list[dict[str, object]], bool, bool]:
            scan_cap = max(1, int(_REF_PRE_SORT_SCAN_CAP))
            code_refs: list[dict[str, object]] = []
            unwind_refs: list[dict[str, object]] = []
            raw_seen = 0
            dropped_unwind = False
            hit_scan_cap = False
            ref_stream = (
                (d, ref)
                for d, m in (("from", "getReferencesFrom"), ("to", "getReferencesTo"))
                if direction in {d, "both"}
                for ref in getattr(manager_obj, m)(resolved_target)
            )
            for d, ref in ref_stream:
                from_addr = _safe_call(ref, "getFromAddress")
                if not is_unwind_fn(from_addr):
                    code_refs.append(_reference_json(ref, d, listing_obj))
                    raw_seen += 1
                    if len(code_refs) > limit:
                        return code_refs[:limit], [], True, False
                else:
                    raw_seen += 1
                    if len(unwind_refs) <= limit:
                        unwind_refs.append(_reference_json(ref, d, listing_obj))
                    else:
                        dropped_unwind = True
                if raw_seen >= scan_cap:
                    if next(ref_stream, None) is not None:
                        hit_scan_cap = True
                    break
            was_trunc = hit_scan_cap or dropped_unwind or (len(code_refs) + len(unwind_refs) > limit)
            return code_refs, unwind_refs, was_trunc, hit_scan_cap

        if addresses is not None:
            if isinstance(addresses, (str, bytes)) or not isinstance(addresses, (list, tuple)):
                raise ToolInputError("addresses 必须是地址列表")
            if not 1 <= len(addresses) <= _MAX_BATCH_REFERENCE_ADDRESSES:
                raise ToolInputError("addresses 数量必须在 1 到 128 之间")
            parsed_items = [_parse_batch_ref_address(raw) for raw in addresses]
            target_set = {off for _, off in parsed_items}
            scan_bounds: tuple[int, int] | None = None
            if scan_start is not None and scan_end is not None:
                _, s_off = _parse_batch_ref_address(scan_start)
                _, e_off = _parse_batch_ref_address(scan_end)
                if e_off < s_off:
                    raise ToolInputError("scan_end 不得小于 scan_start")
                scan_bounds = (s_off, e_off)

            from ..server import in_busy_bypass

            if in_busy_bypass():
                mirror = _safe_call(workspace, "get_existing_memory_mirror", program_id)
                multi_out = (
                    _scan_mirror_arm64_multi_refs(
                        mirror, target_set, scan_range=scan_bounds,
                        limit_per_target=limit, budget_seconds=_BATCH_MULTI_REF_BUDGET_SECONDS,
                    )
                    if mirror is not None and direction in {"to", "both"} and fallback_scan != "never"
                    else None
                )
                multi_map, scan_meta = multi_out if multi_out is not None else ({}, None)
                by_addr: dict[str, dict[str, object]] = {}
                total_refs = 0
                for req_str, off in parsed_items:
                    raw_refs = list(multi_map.get(off, ()))
                    is_trunc = len(raw_refs) > limit
                    refs = raw_refs[:limit]
                    total_refs += len(refs)
                    by_addr[req_str] = {"references": refs, "count": len(refs), "truncated": is_trunc}
                busy_reasons = ["lock_free_memory_mirror_batch_scan"]
                if scan_meta is None:
                    busy_reasons.append("busy_no_mirror")
                elif isinstance(scan_meta, dict):
                    if scan_meta.get("timed_out"):
                        busy_reasons.append("auto_mirror_scan_timed_out")
                    elif scan_meta.get("complete") is False:
                        busy_reasons.append("scan_incomplete")
                if any(bool(v.get("truncated")) for v in by_addr.values()):
                    busy_reasons.append("result_limit_reached")
                return {
                    "addresses": [s for s, _ in parsed_items], "count": len(parsed_items),
                    "results": by_addr, "total_references": total_refs,
                    "coverage": {"mode": "mmap_arm64_multi_scan" if scan_meta is not None else "busy_no_mirror", "scan": scan_meta},
                    "coverage_model": _STATIC_LISTING_CAVEAT, "notes": [_STATIC_LISTING_CAVEAT],
                    "incomplete": True, "incomplete_reasons": busy_reasons,
                }

            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            manager, listing = program.getReferenceManager(), program.getListing()
            enrich_blocks = _make_from_block_enricher(program, api)
            is_unwind_addr: Callable[[Any], bool] = getattr(enrich_blocks, "is_unwind", lambda _a: False)
            lang = _language_id(program)
            mirror = _try_get_memory_mirror(workspace, program_id, api, program)
            multi_map: dict[int, list[dict[str, object]]] = {}
            scan_meta: dict[str, object] | None = None
            if mirror is not None and direction in {"to", "both"} and fallback_scan != "never" and ("aarch64" in lang or not lang):
                if (multi_out := _scan_mirror_arm64_multi_refs(
                    mirror, target_set, exec_ranges=_extract_exec_ranges_from_program(program),
                    scan_range=scan_bounds, limit_per_target=limit, budget_seconds=_BATCH_MULTI_REF_BUDGET_SECONDS,
                )) is not None:
                    multi_map, scan_meta = multi_out

            xref_cache_obj = _open_xref_cache(workspace, program_id)
            xref_cache_failed = False
            xref_query_cap = max((limit + 1) * 4, 256)
            batch_hit_scan_cap = False
            batch_hit_result_limit = False
            try:
                by_addr = {}
                total_refs = 0
                for req_str, off in parsed_items:
                    resolved_item = _address(api, req_str)
                    res_str = str(resolved_item)
                    code_refs, unwind_refs, item_trunc, item_cap_hit = _collect_prioritized_manager_refs(
                        manager, listing, resolved_item, is_unwind_addr
                    )
                    if item_cap_hit:
                        batch_hit_scan_cap = True
                    if item_trunc and not item_cap_hit:
                        batch_hit_result_limit = True
                    seen_pairs = {(str(it["from"]), str(it["to"])) for it in chain(code_refs, unwind_refs)}
                    if xref_cache_obj is not None and len(code_refs) < limit:
                        try:
                            for entry_dir, method, attr in (("from", "query_from", "to_addr"), ("to", "query_to", "from_addr")):
                                if direction not in {entry_dir, "both"}:
                                    continue
                                for edge in getattr(xref_cache_obj, method)(off, limit=xref_query_cap):
                                    other_addr, kind_str = _edge_parts(edge, attr)
                                    other_str = _format_address_like(resolved_item, other_addr)
                                    f_t, t_t = (res_str, other_str) if entry_dir == "from" else (other_str, res_str)
                                    if (f_t, t_t) in seen_pairs:
                                        continue
                                    cand_entry: dict[str, object] = {
                                        "from": f_t, "to": t_t, "type": kind_str, "operand_index": -1,
                                        "primary": False, "direction": entry_dir, "provenance": "xref_cache",
                                        "source": "XREF_CACHE", "confidence": "inferred",
                                    }
                                    if not is_unwind_addr(f_t):
                                        if len(code_refs) >= limit:
                                            item_trunc = True
                                            batch_hit_result_limit = True
                                            break
                                        seen_pairs.add((f_t, t_t))
                                        code_refs.append(cand_entry)
                                    else:
                                        if len(code_refs) + len(unwind_refs) >= limit:
                                            item_trunc = True
                                            batch_hit_result_limit = True
                                        else:
                                            seen_pairs.add((f_t, t_t))
                                            unwind_refs.append(cand_entry)
                        except Exception:
                            xref_cache_failed = True
                    for entry in multi_map.get(off, ()):
                        f_t = str(entry["from"])
                        if (f_t, res_str) in seen_pairs:
                            continue
                        if not is_unwind_addr(f_t):
                            if len(code_refs) >= limit:
                                item_trunc = True
                                batch_hit_result_limit = True
                                break
                            seen_pairs.add((f_t, res_str))
                            code_refs.append({**entry, "to": res_str})
                        else:
                            if len(code_refs) + len(unwind_refs) >= limit:
                                item_trunc = True
                                batch_hit_result_limit = True
                            else:
                                seen_pairs.add((f_t, res_str))
                                unwind_refs.append({**entry, "to": res_str})
                    item_refs = enrich_blocks(code_refs + unwind_refs)
                    if len(item_refs) > limit:
                        item_trunc = True
                        batch_hit_result_limit = True
                        item_refs = item_refs[:limit]
                    total_refs += len(item_refs)
                    item_payload: dict[str, object] = {"references": item_refs, "count": len(item_refs), "truncated": item_trunc}
                    if item_cap_hit:
                        item_payload["reference_scan_cap_reached"] = True
                    by_addr[req_str] = item_payload
            finally:
                if xref_cache_obj is not None:
                    _safe_call(xref_cache_obj, "close")

            cov_mode = (
                "mmap_arm64_multi_scan" if scan_meta is not None
                else "listing_and_xref_cache" if xref_cache_obj is not None
                else "listing_only"
            )
            batch_reasons: list[str] = []
            if isinstance(scan_meta, dict) and scan_meta.get("timed_out"):
                batch_reasons.append("auto_mirror_scan_timed_out")
            elif isinstance(scan_meta, dict) and scan_meta.get("complete") is False:
                batch_reasons.append("scan_incomplete")
            if batch_hit_scan_cap:
                batch_reasons.append("reference_scan_cap_reached")
            if batch_hit_result_limit or (any(bool(v.get("truncated")) for v in by_addr.values()) and not batch_hit_scan_cap):
                batch_reasons.append("result_limit_reached")
            if (
                (xref_cache_failed or (xref_cache_obj is None and _is_xref_cache_building(workspace, program_id)))
                and not (isinstance(scan_meta, dict) and scan_meta.get("complete") is True)
            ):
                batch_reasons.append("xref_cache_unavailable")
            return {
                "addresses": [s for s, _ in parsed_items], "count": len(parsed_items),
                "results": by_addr, "total_references": total_refs,
                "coverage": {"mode": cov_mode, "scan": scan_meta},
                "coverage_model": _STATIC_LISTING_CAVEAT, "notes": [_STATIC_LISTING_CAVEAT],
                "incomplete": bool(batch_reasons), "incomplete_reasons": batch_reasons,
            }

        api = workspace.get(program_id)
        resolved = _address(api, address)
        resolved_str, program = str(resolved), api.getCurrentProgram()
        manager, listing = program.getReferenceManager(), program.getListing()
        enrich_blocks = _make_from_block_enricher(program, api)
        is_unwind_single: Callable[[Any], bool] = getattr(enrich_blocks, "is_unwind", lambda _a: False)
        code_found, unwind_found, truncated, hit_scan_cap = _collect_prioritized_manager_refs(
            manager, listing, resolved, is_unwind_single
        )
        hit_result_limit = truncated and not hit_scan_cap
        non_unwind_count = len(code_found)
        scan = None
        existing_pairs = {(str(item["from"]), str(item["to"])) for item in chain(code_found, unwind_found)}
        existing_triples = {(str(item["from"]), str(item["to"]), str(item.get("type", ""))) for item in chain(code_found, unwind_found)}

        def _merge_refs(entries: Iterable[dict[str, object]], *, by_type: bool = False) -> bool:
            nonlocal truncated, hit_result_limit, non_unwind_count
            for entry in entries:
                pair = (str(entry["from"]), str(entry["to"]))
                rtype = str(entry.get("type", ""))
                triple = (pair[0], pair[1], rtype)
                if by_type:
                    if triple in existing_triples:
                        continue
                    if pair in existing_pairs and (
                        (rtype.endswith("CALL") and any(t[0] == pair[0] and t[1] == pair[1] and t[2].endswith("CALL") for t in existing_triples))
                        or (rtype.endswith("JUMP") and any(t[0] == pair[0] and t[1] == pair[1] and t[2].endswith("JUMP") for t in existing_triples))
                    ):
                        continue
                elif pair in existing_pairs:
                    continue
                if not is_unwind_single(pair[0]):
                    if non_unwind_count >= limit:
                        truncated = True
                        hit_result_limit = True
                        return True
                    non_unwind_count += 1
                    existing_pairs.add(pair)
                    existing_triples.add(triple)
                    code_found.append(entry)
                else:
                    if len(code_found) + len(unwind_found) >= limit:
                        truncated = True
                        hit_result_limit = True
                        continue
                    existing_pairs.add(pair)
                    existing_triples.add(triple)
                    unwind_found.append(entry)
            return False

        xref_cache_used = False
        xref_cache_failed = False
        if (cache := _open_xref_cache(workspace, program_id)) is not None:
            try:
                xref_cache_used = True
                resolved_offset = int(resolved.getOffset())
                csr_entries: list[dict[str, object]] = []
                xref_single_cap = max((limit + 1) * 4, 256)
                for entry_dir, method, attr in (("from", "query_from", "to_addr"), ("to", "query_to", "from_addr")):
                    if direction not in {entry_dir, "both"}:
                        continue
                    for edge in getattr(cache, method)(resolved_offset, limit=xref_single_cap):
                        other_addr, kind_str = _edge_parts(edge, attr)
                        other_str = _format_address_like(resolved, other_addr)
                        f_t, t_t = (resolved_str, other_str) if entry_dir == "from" else (other_str, resolved_str)
                        csr_entries.append({
                            "from": f_t, "to": t_t, "type": kind_str, "operand_index": -1,
                            "primary": False, "direction": entry_dir, "provenance": "xref_cache",
                            "source": "XREF_CACHE", "confidence": "inferred",
                        })
                _merge_refs(csr_entries)
            except Exception:
                xref_cache_used = False
                xref_cache_failed = True
            finally:
                _safe_call(cache, "close")

        if scan_start is not None and scan_end is not None:
            start, end = _address(api, scan_start), _address(api, scan_end)
            if start.getAddressSpace() != end.getAddressSpace() or end.subtract(start) < 0:
                raise ToolInputError("扫描范围必须位于同一地址空间且 scan_end 不小于 scan_start")
            alignment = int(program.getLanguage().getInstructionAlignment())
            if start.getOffset() % alignment or end.getOffset() % alignment:
                raise ToolInputError("scan_start 与 scan_end 必须满足语言指令对齐")
            candidate_count = int(end.subtract(start)) // alignment + 1

            lang = _language_id(program)
            mmap_matches: list[dict[str, object]] | None = None
            mmap_source: str | None = None
            mmap_spec: tuple[str, Callable[..., Any], int, bool | None] | None = None
            if "aarch64" in lang:
                if candidate_count > _MMAP_ARM64_SCAN_MAX_CANDIDATES:
                    raise ToolInputError("ARM64 mmap 扫描范围最多包含 4194304 个对齐地址（闭区间，16 MiB）；更大范围请分块查询")
                mmap_spec = ("mmap_arm64_scan", memory_cache.scan_arm64_adrp_refs, limit + 1, None)
            elif lang.startswith("x86:le:64"):
                if candidate_count > _MMAP_X86_SCAN_MAX_BYTES:
                    raise ToolInputError("x86_64 mmap 扫描范围最多包含 16777216 字节（闭区间，16 MiB）；更大范围请分块查询")
                mmap_spec = ("mmap_x86_64_scan", memory_cache.scan_x86_64_rip_refs, max((limit + 1) * 4, 256), True)
            elif lang.startswith("x86:le:32"):
                if candidate_count > _MMAP_X86_SCAN_MAX_BYTES:
                    raise ToolInputError("x86-32 mmap 扫描范围最多包含 16777216 字节（闭区间，16 MiB）；更大范围请分块查询")
                mmap_spec = ("mmap_x86_32_scan", memory_cache.scan_x86_32_abs_refs, max((limit + 1) * 4, 256), False)

            if mmap_spec is not None and (mirror := _try_get_memory_mirror(workspace, program_id, api, program)) is not None:
                src_name, scan_fn, scan_limit_arg, x86_64_flag = mmap_spec
                raw_matches = scan_fn(mirror, int(resolved.getOffset()), int(start.getOffset()), int(end.getOffset()), limit=scan_limit_arg)
                if raw_matches is not None:
                    mmap_matches = raw_matches if x86_64_flag is None else _validate_x86_mmap_matches(raw_matches, api=api, listing=listing, is_64bit=x86_64_flag)
                    mmap_source = src_name

            if mmap_matches is None and candidate_count > _PSEUDO_SCAN_MAX_CANDIDATES:
                raise ToolInputError("扫描范围最多包含 65536 个对齐地址（闭区间，scan_end - scan_start <= 65535 * 指令对齐字节数）；更大范围请分块查询")
            if mmap_matches is not None:
                scan_truncated = non_unwind_count >= limit
                if scan_truncated:
                    truncated = True
                elif _merge_refs({**item, "to": resolved_str} for item in mmap_matches):
                    scan_truncated = True
                scan = {
                    "start": str(start), "end": str(end), "instruction_alignment": alignment,
                    "candidate_addresses": candidate_count, "scanned_addresses": candidate_count,
                    "decoded_instructions": candidate_count, "decode_failures": 0,
                    "complete": not scan_truncated, "source": mmap_source or "mmap_arm64_scan",
                }
            else:
                pseudo = _new_pseudo_disassembler(program)
                decoded = failures = scanned = 0
                for idx in range(candidate_count):
                    if non_unwind_count >= limit:
                        truncated = True
                        hit_result_limit = True
                        break
                    cand = start.add(idx * alignment)
                    scanned += 1
                    if listing.getInstructionContaining(cand) is not None or listing.getDefinedDataContaining(cand) is not None:
                        continue
                    try:
                        ins = pseudo.disassemble(cand)
                    except Exception:
                        ins = None
                    if ins is None:
                        failures += 1
                        continue
                    decoded += 1
                    if direction not in {"to", "both"} or resolved not in (ins.getDefaultFlows() or ()):
                        continue
                    pair = (str(cand), resolved_str)
                    if pair not in existing_pairs:
                        existing_pairs.add(pair)
                        cand_ref: dict[str, object] = {
                            "from": pair[0], "to": pair[1], "type": str(ins.getFlowType()), "operand_index": -1,
                            "primary": False, "direction": "to", "provenance": "pseudo_disassembly",
                            "source": "PSEUDO_DISASSEMBLY", "confidence": "inferred",
                        }
                        if not is_unwind_single(pair[0]):
                            non_unwind_count += 1
                            code_found.append(cand_ref)
                        else:
                            unwind_found.append(cand_ref)
                scan = {
                    "start": str(start), "end": str(end), "instruction_alignment": alignment,
                    "candidate_addresses": candidate_count, "scanned_addresses": scanned,
                    "decoded_instructions": decoded, "decode_failures": failures,
                    "complete": failures == 0 and scanned == candidate_count,
                }

        auto_mirror_scan_used = False
        if scan_start is None and scan_end is None and direction in {"to", "both"} and fallback_scan != "never":
            to_refs = [item for item in code_found if item.get("direction") == "to"]
            has_call_to_ref = any(str(r.get("type", "")).endswith("CALL") for r in to_refs)
            should_auto = (
                fallback_scan == "always"
                or hit_scan_cap
                or not to_refs
                or (not has_call_to_ref and _is_executable_target(api, program, resolved))
                or _is_target_unassigned(api, program, listing, resolved)
            )
            if should_auto and (mirror := _try_get_memory_mirror(workspace, program_id, api, program)) is not None:
                auto_out = _run_auto_mirror_exec_scan(
                    mirror, api=api, program=program, listing=listing, resolved=resolved,
                    limit=limit, budget_seconds=_AUTO_MIRROR_SCAN_BUDGET_SECONDS,
                )
                if auto_out is not None:
                    auto_matches, auto_scan_meta = auto_out
                    auto_mirror_scan_used = True
                    if _merge_refs(({**item, "to": resolved_str} for item in auto_matches), by_type=True):
                        auto_scan_meta["complete"] = False
                    if auto_scan_meta.get("timed_out"):
                        truncated = True
                    scan = auto_scan_meta

        found = code_found + unwind_found
        enriched_found = enrich_blocks(found)
        if len(enriched_found) > limit:
            truncated = True
            hit_result_limit = True
            enriched_found = enriched_found[:limit]

        coverage_mode = (
            "auto_mirror_scan" if auto_mirror_scan_used
            else "listing_and_pseudo_disassembly" if scan is not None
            else "listing_and_xref_cache" if xref_cache_used
            else "listing_only"
        )
        notes = [_STATIC_LISTING_CAVEAT]
        if scan is not None and not auto_mirror_scan_used:
            notes.append("pseudo_scan_is_explicit_range_only")
        incomplete_reasons: list[str] = []
        if isinstance(scan, dict) and scan.get("timed_out"):
            incomplete_reasons.append("auto_mirror_scan_timed_out")
        elif isinstance(scan, dict) and scan.get("complete") is False:
            incomplete_reasons.append("scan_incomplete")
        if hit_scan_cap:
            incomplete_reasons.append("reference_scan_cap_reached")
        if hit_result_limit or (truncated and not hit_scan_cap and not (isinstance(scan, dict) and scan.get("timed_out"))):
            incomplete_reasons.append("result_limit_reached")
        if (
            (xref_cache_failed or (not xref_cache_used and _is_xref_cache_building(workspace, program_id)))
            and not (isinstance(scan, dict) and scan.get("complete") is True)
        ):
            incomplete_reasons.append("xref_cache_unavailable")
        result: dict[str, object] = {
            "requested_address": resolved_str, "references": enriched_found,
            "coverage": {"mode": coverage_mode, "scan": scan},
            "coverage_model": _STATIC_LISTING_CAVEAT, "notes": notes,
            "incomplete": bool(incomplete_reasons), "incomplete_reasons": incomplete_reasons, "truncated": truncated,
        }
        if hit_scan_cap:
            result["reference_scan_cap_reached"] = True
        if direction in {"to", "both"} and not found:
            state = _safe_call(workspace, "analysis_state", program_id)
            profile = state.get("analysis_profile") if isinstance(state, dict) else None
            if isinstance(profile, str) and profile.startswith("fast"):
                result["hint"] = (
                    _FAST_PROFILE_XREF_CACHE_HINT if xref_cache_used
                    else _FAST_PROFILE_ARM64_XREF_HINT if analyzers.is_arm64_program(program)
                    else _FAST_PROFILE_XREF_HINT
                )
        return result

    def strings_list(
        program_id: str, contains: str | None = None, offset: int = 0, limit: int = 100,
        match_mode: Literal["contains", "exact", "prefix", "suffix", "regex"] = "contains",
        case_sensitive: bool = True, max_scan_seconds: float = _STRINGS_COLD_SCAN_DEFAULT_SECONDS,
    ) -> list[dict[str, object]] | dict[str, object]:
        if match_mode not in _STRING_MATCH_MODES:
            raise ToolInputError("match_mode 必须是 contains、exact、prefix、suffix 或 regex")
        if isinstance(max_scan_seconds, bool) or not isinstance(max_scan_seconds, (int, float)) or not (0.0 < float(max_scan_seconds) <= 300.0):
            raise ToolInputError("max_scan_seconds 必须是 (0, 300] 之间的数值")
        _validate_page(offset=offset, limit=limit)
        matcher = None if contains is None else _build_string_matcher(contains, match_mode=match_mode, case_sensitive=case_sensitive)

        def _query(db: Any) -> list[dict[str, object]]:
            return query_strings(db, offset=offset, limit=limit, contains=contains, match_mode=match_mode, case_sensitive=case_sensitive, matcher=matcher)

        if (ready_db := existing_ready_index(workspace, program_id, domain="strings")) is not None:
            return _query(ready_db)

        from ..server import in_busy_bypass

        program_busy = in_busy_bypass() or any(bool(_safe_call(workspace, a, program_id, default=False)) for a in ("is_analyzing", "is_program_busy"))
        if program_busy or _is_index_building_contended(program_id):
            if (rechecked := existing_ready_index(workspace, program_id, domain="strings")) is not None:
                return _query(rechecked)
            mirror = _safe_call(workspace, "get_existing_memory_mirror", program_id)
            if mirror is not None:
                return memory_cache.search_strings_in_mirror(
                    mirror, contains=contains, match_mode=match_mode, case_sensitive=case_sensitive, matcher=matcher, offset=offset, limit=limit
                )
            return {
                "strings": [], "items": [], "index_status": "building", "partial": True, "retry_after_seconds": 3,
                "note": "字符串索引正在后台构建中且只读内存镜像尚未就绪；请约 3 秒后重试 (string index is still building and memory mirror is not ready yet).",
            }

        if (db_path := ensure_search_index(workspace, program_id, domain="strings")) is not None:
            return _query(db_path)

        scan_t0 = monotonic()
        deadline = scan_t0 + float(max_scan_seconds)

        def _scan_all_bounded() -> tuple[dict[str, object], ...]:
            collected_all: list[dict[str, object]] = []
            scanned = 0
            for data in workspace.get(program_id).getCurrentProgram().getListing().getDefinedData(True):
                if scanned > 0 and monotonic() >= deadline:
                    matched_rows = [r for r in collected_all if matcher is None or matcher(str(r["value"]))]
                    raise _ColdStringsBudgetExceeded(matched_rows[offset : offset + limit], len(matched_rows), scanned, monotonic() - scan_t0)
                scanned += 1
                if (value := _extract_string_value(data)) is not None:
                    collected_all.append(_string_row(data, value))
            return tuple(collected_all)

        if callable(cached_loader := getattr(workspace, "cached_strings", None)):
            try:
                rows = cached_loader(program_id, _scan_all_bounded)
            except _ColdStringsBudgetExceeded as exc:
                return _strings_partial_scan_response(
                    exc.page_items, offset=offset, limit=limit,
                    scanned_count=exc.scanned_count, matched_count=exc.matched_count, elapsed=exc.elapsed,
                )
            return _page((r for r in rows if matcher is None or matcher(str(r["value"]))), offset=offset, limit=limit)

        page_items: list[dict[str, object]] = []
        scanned_count = matched_count = 0
        target_end = offset + limit
        for data in workspace.get(program_id).getCurrentProgram().getListing().getDefinedData(True):
            if scanned_count > 0 and monotonic() >= deadline:
                return _strings_partial_scan_response(
                    page_items, offset=offset, limit=limit, scanned_count=scanned_count, matched_count=matched_count, elapsed=monotonic() - scan_t0
                )
            scanned_count += 1
            value = _extract_string_value(data)
            if value is None or (matcher is not None and not matcher(value)):
                continue
            if matched_count >= offset:
                page_items.append(_string_row(data, value))
                if len(page_items) >= limit:
                    matched_count += 1
                    break
            matched_count += 1
            if matched_count >= target_end:
                break
        return page_items

    def _has_mirror(pid: Any) -> bool:
        return isinstance(pid, str) and bool(_safe_call(workspace, "has_existing_memory_mirror", pid, default=False))

    def _resolve_page_functions(program_id: str, page_hits: list[Any], api: Any = None, program: Any = None) -> list[str | None]:
        if not page_hits:
            return []
        names: list[str | None] = [None] * len(page_hits)
        need_sql_fallback = False
        if api is None:
            if (db_path := existing_ready_index(workspace, program_id, domain="functions")) is not None:
                names = resolve_functions_for_addresses(db_path, [(h.address, h.start_offset) for h in page_hits])
        else:
            fm = _safe_call(program, "getFunctionManager")
            get_containing = getattr(fm, "getFunctionContaining", None) if fm is not None else None
            fm_count_raw = _safe_call(fm, "getFunctionCount")
            fm_count = int(fm_count_raw) if fm_count_raw is not None else None
            addr_failed = False
            if callable(get_containing):
                for idx, hit in enumerate(page_hits):
                    resolved = _resolve_ghidra_address(api, program, hit.address, hit.start_offset)
                    if resolved is None:
                        addr_failed = True
                        continue
                    if (fn := _safe_call(fm, "getFunctionContaining", resolved)) is not None:
                        names[idx] = str(fn.getName())
            need_sql_fallback = not callable(get_containing) or fm_count == 0 or addr_failed

        if any(n is None for n in names) and (catalog := _safe_call(workspace, "load_seed_catalog", program_id)) is not None:
            if callable(getattr(catalog, "lookup_enclosing", None)):
                for idx, hit in enumerate(page_hits):
                    if names[idx] is None and (seed := _safe_call(catalog, "lookup_enclosing", hit.start_offset)) is not None:
                        if (seed_name := getattr(seed, "name", None)):
                            names[idx] = str(seed_name)

        if api is not None and need_sql_fallback and any(n is None for n in names):
            if (db_path := existing_ready_index(workspace, program_id, domain="functions")) is not None:
                missing = [i for i, n in enumerate(names) if n is None]
                for i, fn_name in zip(missing, resolve_functions_for_addresses(db_path, [(page_hits[i].address, page_hits[i].start_offset) for i in missing]), strict=True):
                    if fn_name is not None:
                        names[i] = fn_name
        return names

    def _run_constant_search(
        program_id: str, value: str | int, *, limit: int, offset: int, window: int,
        include_immediates: bool, include_literal_loads: bool, include_raw_data: bool, align: int | None, include_counts: bool,
    ) -> dict[str, Any]:
        _validate_page(offset=offset, limit=limit)
        if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 64:
            raise ToolInputError("window 必须在 1 到 64 之间")
        if align is not None and (isinstance(align, bool) or align not in {1, 2, 4, 8}):
            raise ToolInputError("align 必须是 1、2、4 或 8")
        if not (include_immediates or include_literal_loads or include_raw_data):
            raise ToolInputError("include_immediates、include_literal_loads 与 include_raw_data 至少需启用一项")
        try:
            target = arm64_imm.parse_immediate_value(value)
        except ValueError as error:
            raise ToolInputError(f"无效立即数：{value!r}（仅支持无符号或有符号 32/64 位十六进制或十进制整数）") from error

        scan_kw: dict[str, Any] = dict(
            window=window, include_immediates=include_immediates,
            include_literal_loads=include_literal_loads, include_raw_data=include_raw_data, align=align,
        )
        from ..server import in_busy_bypass

        if in_busy_bypass():
            mirror = _safe_call(workspace, "get_existing_memory_mirror", program_id)
            hits = (arm64_imm.scan_mirror_arm64_constants(mirror, target, **scan_kw) or []) if mirror is not None else []
            page_hits = hits[offset : offset + limit]
            return _format_constant_response(
                target, hits, page_hits, _resolve_page_functions(program_id, page_hits),
                limit=limit, offset=offset, include_encoding_kind=True, include_counts=include_counts,
            )

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        big_endian, mirror, raw_blocks = _is_big_endian_program(program), _try_get_memory_mirror(workspace, program_id, api, program), _program_memory_blocks(program)
        all_hits: list[arm64_imm.Arm64ConstantMatch] = []
        if raw_blocks is not None:
            init_blocks = _iter_init_blocks(raw_blocks, min_size=4)
            with (memory_cache._lease_mapping(mirror) if mirror is not None and init_blocks else nullcontext(None)) as mm:
                slices: list[arm64_imm.ConstantScanSlice] = []
                for block, start_obj, start_val, size, start_text, is_exec in init_blocks:
                    if (meta := _find_mirror_block(mirror, mm, start_obj, start_val, size, start_text)) is not None:
                        slices.append(arm64_imm.ConstantScanSlice(start_val, meta.start_text, mm, meta.file_offset, meta.size, is_exec))
                    elif (raw := _read_block_chunk(api, block, start_obj, 0, size)):
                        slices.append(arm64_imm.ConstantScanSlice(start_val, start_text, raw, 0, len(raw), is_exec))
                all_hits = arm64_imm.scan_slices_arm64_constants(slices, target, big_endian=big_endian, **scan_kw)
        elif mirror is not None:
            all_hits = arm64_imm.scan_mirror_arm64_constants(mirror, target, big_endian=big_endian, **scan_kw) or []

        page_hits = all_hits[offset : offset + limit]
        return _format_constant_response(
            target, all_hits, page_hits, _resolve_page_functions(program_id, page_hits, api, program),
            limit=limit, offset=offset, include_encoding_kind=True, include_counts=include_counts,
        )

    def memory_search_immediate(
        program_id: str, value: str | int, limit: int = 50, offset: int = 0,
        window: int = 8, include_literal_loads: bool = False,
    ) -> dict[str, Any]:
        if include_literal_loads:
            return _run_constant_search(
                program_id, value, limit=limit, offset=offset, window=window,
                include_immediates=True, include_literal_loads=True, include_raw_data=False, align=None, include_counts=False,
            )
        _validate_page(offset=offset, limit=limit)
        if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 64:
            raise ToolInputError("window 必须在 1 到 64 之间")
        try:
            target = arm64_imm.parse_immediate_value(value)
        except ValueError as error:
            raise ToolInputError(f"无效立即数：{value!r}（仅支持无符号 32/64 位十六进制或十进制整数）") from error

        from ..server import in_busy_bypass

        if in_busy_bypass():
            mirror = _safe_call(workspace, "get_existing_memory_mirror", program_id)
            hits = (arm64_imm.scan_mirror_arm64_immediates(mirror, target, window=window) or []) if mirror is not None else []
            page_hits = hits[offset : offset + limit]
            out = _format_constant_response(
                target, hits, page_hits, _resolve_page_functions(program_id, page_hits),
                limit=limit, offset=offset, include_encoding_kind=False, include_counts=False,
            )
            if out["total"] == 0:
                out["hint"] = _IMMEDIATE_ZERO_HITS_HINT
            return out

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        mirror, raw_blocks = _try_get_memory_mirror(workspace, program_id, api, program), _program_memory_blocks(program)
        all_hits: list[arm64_imm.Arm64ImmMatch] = []
        if raw_blocks is not None:
            exec_blocks, needles = _iter_init_blocks(raw_blocks, min_size=4, exec_only=True), arm64_imm.build_start_needles(target)
            fallback_blocks: list[tuple[Any, Any, int, int, str]] = []
            with (memory_cache._lease_mapping(mirror) if mirror is not None and exec_blocks else nullcontext(None)) as mm:
                for block, start_obj, start_val, size, start_text, _ in exec_blocks:
                    if (meta := _find_mirror_block(mirror, mm, start_obj, start_val, size, start_text)) is not None:
                        all_hits.extend(arm64_imm.scan_buffer_arm64_immediates(
                            mm, buf_start=meta.file_offset, buf_end=meta.file_offset + meta.size,
                            base_address=start_val, address_template=meta.start_text, target=target, window=window, needles=needles,
                        ))
                    else:
                        fallback_blocks.append((block, start_obj, start_val, size, start_text))
            chunk_size, overlap = 4 * 1024 * 1024, window * 4
            for block, start_obj, start_val, size, start_text in fallback_blocks:
                rel = 0
                while rel < size:
                    step_len = min(chunk_size, size - rel)
                    if not (raw := _read_block_chunk(api, block, start_obj, rel, min(size - rel, step_len + overlap))):
                        break
                    cutoff = start_val + rel + step_len
                    all_hits.extend(
                        h for h in arm64_imm.scan_buffer_arm64_immediates(
                            raw, buf_start=0, buf_end=len(raw), base_address=start_val + rel,
                            address_template=start_text, target=target, window=window, needles=needles,
                        ) if h.start_offset < cutoff
                    )
                    rel += step_len
        elif mirror is not None:
            all_hits = arm64_imm.scan_mirror_arm64_immediates(mirror, target, window=window) or []

        all_hits.sort(key=lambda item: item.start_offset)
        page_hits = all_hits[offset : offset + limit]
        out = _format_constant_response(
            target, all_hits, page_hits, _resolve_page_functions(program_id, page_hits, api, program),
            limit=limit, offset=offset, include_encoding_kind=False, include_counts=False,
        )
        if out["total"] == 0:
            out["hint"] = _IMMEDIATE_ZERO_HITS_HINT
        return out

    def memory_search_constant(
        program_id: str, value: str | int, limit: int = 50, offset: int = 0, window: int = 8,
        include_immediates: bool = True, include_literal_loads: bool = True,
        include_raw_data: bool = True, align: int | None = None,
    ) -> dict[str, Any]:
        return _run_constant_search(
            program_id, value, limit=limit, offset=offset, window=window, include_immediates=include_immediates,
            include_literal_loads=include_literal_loads, include_raw_data=include_raw_data, align=align, include_counts=True,
        )

    symbols_list._can_bypass_program_busy = lambda a: isinstance((p := a.get("program_id")), str) and existing_ready_index(workspace, p, domain="symbols") is not None  # type: ignore[attr-defined]
    references_list._can_bypass_program_busy = lambda a: a.get("addresses") is not None and a.get("direction", "both") in {"to", "both"} and _has_mirror(a.get("program_id"))  # type: ignore[attr-defined]
    strings_list._can_bypass_program_busy = lambda a: isinstance((p := a.get("program_id")), str) and (existing_ready_index(workspace, p, domain="strings") is not None or _has_mirror(p))  # type: ignore[attr-defined]
    memory_search_immediate._can_bypass_program_busy = lambda a: _has_mirror(a.get("program_id"))  # type: ignore[attr-defined]
    memory_search_constant._can_bypass_program_busy = memory_search_immediate._can_bypass_program_busy  # type: ignore[attr-defined]

    for definition in (
        ToolDefinition(
            "instructions_list",
            """从程序起点或指定地址分页读取指令。

输入输出与副作用：输入程序会话、可选起始地址和分页参数；返回请求起点、Ghidra 实际起点、跳过字节数和指令列表；require_exact_start 为 true 时拒绝未定义指令起点；只读。

何时使用：检查具体机器指令或验证反编译结果时调用；只需原始字节时改用 memory_read。
            """,
            instructions_list,
            contract_version=2,
        ),
        ToolDefinition(
            "symbols_list",
            """分页列出符号并可按名称片段过滤。

输入输出与副作用：输入程序会话、可选名称片段和分页参数；返回名称、地址、类型、来源与主符号状态；只读。

何时使用：按名称发现函数、标签或外部符号时调用；只需函数集合时优先使用 functions_list。
""",
            symbols_list,
        ),
        ToolDefinition(
            "references_list",
            """读取指定地址的入向、出向或双向引用。

输入输出与副作用：输入程序会话、地址、方向（from=出向、to=入向、both=双向）、数量上限及可选伪反汇编/mmap 扫描范围；scan_start 与 scan_end 必须成对提供、位于同一地址空间并满足指令对齐，ARM64 mmap 扫描按闭区间最多支持 4194304 个对齐地址（16 MiB），回退伪反汇编扫描最多支持 65536 个候选地址（如 4 字节对齐时 scan_end - scan_start <= 0x3fffc）。返回引用、来源/置信度、覆盖范围、不完整与截断状态；只读，不修改 Listing。

何时使用：追踪调用者、被调用者或数据交叉引用时调用；需要完整函数集合时改用 functions_list。
""",
            references_list,
            contract_version=2,
        ),
        ToolDefinition(
            "strings_list",
            """分页列出已定义字符串并可按内容过滤。

输入输出与副作用：输入程序会话、可选内容片段、匹配模式（contains/exact/prefix/suffix/regex）、大小写敏感开关和分页参数；返回地址、长度、数据类型与显示值；只读。

何时使用：从文本线索定位行为和引用时调用；搜索任意原始字节模式时不应使用本工具。
""",
            strings_list,
        ),
        ToolDefinition(
            "memory_search_immediate",
            """在可执行内存块中零拷贝搜索 ARM64 拆分立即数（MOVZ/MOVN + MOVK）及可选文字池加载构造的 32/64 位常量。

输入输出与副作用：输入程序会话、无符号或有符号 32/64 位常量（支持 int、0x 十六进制或纯十六进制串）、分页参数（limit/offset）、前向指令追踪窗口（window，默认 8）与可选 include_literal_loads；优先复用只读 mmap 镜像并回退到 Ghidra 内存块读取，返回命中地址范围、寄存器、解码指令序列、所属函数与总数；只读。

何时使用：在 ARM64 二进制中定位被编译器拆分到多条 MOVZ/MOVN+MOVK 指令中的魔数、哈希种子或常量时调用；同时搜索文字池与原始数据常量时改用 memory_search_constant，搜索连续原始字节串时改用 memory_search。
""",
            memory_search_immediate,
            group="internal",
            annotations=_READ_ONLY_ANNOTATIONS,
        ),
        ToolDefinition(
            "memory_search_constant",
            """在只读内存镜像中跨指令立即数、ARM64 文字池加载与对齐已初始化数据统一搜索 32/64 位常量。

输入输出与副作用：输入程序会话、32/64 位整数或十六进制常量串、分页参数（limit/offset）、窗口大小（window）与三类形态开关（include_immediates / include_literal_loads / include_raw_data）；在 MemoryMirror 上零拷贝搜索指令立即数（insn_imm）、PC 相对文字池加载（LDR Wt/Xt/LDRSW/St/Dt/Qt, label -> literal_pool）及对齐已初始化数据（raw_data），每条命中标注 encoding_kind 并附带所属函数与按形态计数；只读。

何时使用：定位加密魔数、协议常量、哈希初值或错误码时调用（无需关心编译器将其编译为拆分立即数、文字池加载还是全局只读表项）；搜索任意字节通配模式时改用 memory_search。
""",
            memory_search_constant,
            group="internal",
            annotations=_READ_ONLY_ANNOTATIONS,
        ),
    ):
        registry.register(definition)
