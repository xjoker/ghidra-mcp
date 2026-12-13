"""指令、符号、引用与字符串只读工具。"""

from collections.abc import Callable
from itertools import chain, islice
import json
from pathlib import Path
import re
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
from .navigation import ToolInputError, unsigned_bytes

_PSEUDO_SCAN_MAX_CANDIDATES = 65_536
_MMAP_ARM64_SCAN_MAX_CANDIDATES = 4_194_304
_MMAP_X86_SCAN_MAX_BYTES = 16 * 1024 * 1024
_AUTO_MIRROR_SCAN_BUDGET_SECONDS = 3.0
_AUTO_X86_CHUNK_BYTES = 1024 * 1024
_STRINGS_COLD_SCAN_DEFAULT_SECONDS = 15.0
_STRING_MATCH_MODES = frozenset({"contains", "exact", "prefix", "suffix", "regex"})
_FALLBACK_SCAN_MODES = frozenset({"auto", "always", "never"})
_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


class _ColdStringsBudgetExceeded(Exception):
    """Internal control-flow signal: abort cold Listing string scan without poisoning artifact cache."""

    def __init__(
        self,
        *,
        page_items: list[dict[str, object]],
        matched_count: int,
        scanned_count: int,
        elapsed: float,
    ) -> None:
        super().__init__("cold strings scan budget exceeded")
        self.page_items = page_items
        self.matched_count = matched_count
        self.scanned_count = scanned_count
        self.elapsed = elapsed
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


def _validate_page(*, offset: int, limit: int) -> None:
    if isinstance(offset, bool) or not isinstance(offset, int):
        if isinstance(offset, str) and (
            offset.strip().lower().startswith("0x")
            or (len(offset.strip()) >= 4 and all(c in "0123456789abcdefABCDEF" for c in offset.strip()))
        ):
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
    return (
        name,
        {
            "name": name,
            "address": str(symbol.getAddress()),
            "type": str(symbol.getSymbolType()),
            "source": str(symbol.getSource()),
            "primary": bool(symbol.isPrimary()),
        },
    )


def _unquote_string_value(value: str) -> str:
    for prefix in ('u8"', 'u"', 'U"', 'L"', '"'):
        if value.startswith(prefix) and value.endswith('"') and len(value) >= len(prefix) + 1:
            return value[len(prefix) : -1]
    return value


def _extract_plate_comment(data: Any) -> str | None:
    get_comment = getattr(data, "getComment", None)
    if not callable(get_comment):
        return None
    comment: Any = None
    try:
        from ghidra.program.model.listing import CommentType

        comment = get_comment(CommentType.PLATE)
    except Exception:
        try:
            comment = get_comment(3)
        except Exception:
            return None
    if comment is None:
        return None
    text = str(comment).strip()
    return text if text else None


def _extract_string_value(data: Any) -> str | None:
    if data.hasStringValue():
        return str(data.getDefaultValueRepresentation())
    data_type = data.getDataType()
    type_name = "" if data_type is None else str(data_type)
    if "StringIDItem" in type_name:
        return _extract_plate_comment(data)
    return None


def _build_string_matcher(
    needle: str,
    *,
    match_mode: str,
    case_sensitive: bool,
) -> Callable[[str], bool]:
    if match_mode == "contains":
        if case_sensitive:
            return lambda value: needle in value
        folded = needle.lower()
        return lambda value: folded in value.lower()
    if match_mode == "exact":
        if case_sensitive:
            return lambda value: _unquote_string_value(value) == needle
        folded = needle.lower()
        return lambda value: _unquote_string_value(value).lower() == folded
    if match_mode == "prefix":
        if case_sensitive:
            return lambda value: _unquote_string_value(value).startswith(needle)
        folded = needle.lower()
        return lambda value: _unquote_string_value(value).lower().startswith(folded)
    if match_mode == "suffix":
        if case_sensitive:
            return lambda value: _unquote_string_value(value).endswith(needle)
        folded = needle.lower()
        return lambda value: _unquote_string_value(value).lower().endswith(folded)
    if match_mode == "regex":
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(needle, flags)
        except re.error as error:
            raise ToolInputError("无效的正则表达式") from error
        return lambda value: pattern.search(_unquote_string_value(value)) is not None
    raise ToolInputError("match_mode 必须是 contains、exact、prefix、suffix 或 regex")


from ghidra_mcp.tools._address import parse_address as _address


def _reference_json(reference: Any, direction: str, listing: Any) -> dict[str, object]:
    source_instruction = listing.getInstructionContaining(reference.getFromAddress())
    inferred = bool(
        source_instruction is not None
        and source_instruction.getFlowType().isComputed()
        and reference.getReferenceType().isFlow()
    )
    return {
        "from": str(reference.getFromAddress()),
        "to": str(reference.getToAddress()),
        "type": str(reference.getReferenceType()),
        "operand_index": int(reference.getOperandIndex()),
        "primary": bool(reference.isPrimary()),
        "direction": direction,
        "provenance": "ghidra_reference_manager",
        "source": str(reference.getSource()),
        "confidence": "inferred" if inferred else "high",
    }


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)


def _language_id(program: Any) -> str:
    lang_id_fn = getattr(program, "getLanguageID", None)
    return str(lang_id_fn()).lower() if callable(lang_id_fn) else ""


def _is_aarch64_program(program: Any) -> bool:
    return "aarch64" in _language_id(program)


def _is_x86_64_program(program: Any) -> bool:
    return _language_id(program).startswith("x86:le:64")


def _is_x86_32_program(program: Any) -> bool:
    return _language_id(program).startswith("x86:le:32")


def _is_big_endian_program(program: Any) -> bool:
    lang = _language_id(program)
    if ":be:" in lang:
        return True
    get_lang = getattr(program, "getLanguage", None)
    if callable(get_lang):
        try:
            lang_obj = get_lang()
            is_big = getattr(lang_obj, "isBigEndian", None)
            if callable(is_big):
                return bool(is_big())
        except Exception:
            pass
    return False


def _is_target_unassigned(api: Any, program: Any, listing: Any, resolved: Any) -> bool:
    checked_any = False
    get_fn_api = getattr(api, "getFunctionContaining", None)
    if callable(get_fn_api):
        checked_any = True
        try:
            if get_fn_api(resolved) is not None:
                return False
        except Exception:
            pass
    else:
        get_fm = getattr(program, "getFunctionManager", None)
        if callable(get_fm):
            try:
                fm = get_fm()
                get_fn_fm = getattr(fm, "getFunctionContaining", None) if fm is not None else None
                if callable(get_fn_fm):
                    checked_any = True
                    if get_fn_fm(resolved) is not None:
                        return False
            except Exception:
                pass

    if listing is not None:
        for method_name in ("getInstructionContaining", "getDefinedDataContaining"):
            getter = getattr(listing, method_name, None)
            if callable(getter):
                checked_any = True
                try:
                    if getter(resolved) is not None:
                        return False
                except Exception:
                    pass
    return checked_any


def _extract_exec_ranges_from_program(program: Any) -> set[tuple[int, int]] | None:
    get_memory = getattr(program, "getMemory", None)
    if not callable(get_memory):
        return None
    try:
        memory = get_memory()
        get_blocks = getattr(memory, "getBlocks", None) if memory is not None else None
        if not callable(get_blocks):
            return None
        raw_blocks = list(get_blocks())
    except Exception:
        return None
    exec_ranges: set[tuple[int, int]] = set()
    for block in raw_blocks:
        try:
            is_init = getattr(block, "isInitialized", None)
            is_exec = getattr(block, "isExecute", None)
            size = int(block.getSize())
            if size < 1:
                continue
            if callable(is_init) and not bool(is_init()):
                continue
            if callable(is_exec) and not bool(is_exec()):
                continue
            start_obj = block.getStart()
            get_off = getattr(start_obj, "getOffset", None)
            start_val = (
                int(get_off())
                if callable(get_off)
                else memory_cache._parse_hex_address(str(start_obj))
            )
            if start_val is not None:
                exec_ranges.add((start_val, size))
        except Exception:
            continue
    return exec_ranges


def _run_auto_mirror_exec_scan(
    mirror: Any,
    *,
    api: Any,
    program: Any,
    listing: Any,
    resolved: Any,
    limit: int,
    budget_seconds: float = _AUTO_MIRROR_SCAN_BUDGET_SECONDS,
) -> tuple[list[dict[str, object]], dict[str, object]] | None:
    target_offset = int(resolved.getOffset())
    exec_ranges = _extract_exec_ranges_from_program(program)

    if _is_aarch64_program(program):
        return arm64_imm.scan_mirror_arm64_exec_refs_bounded(
            mirror,
            target_offset,
            exec_ranges=exec_ranges,
            limit=limit + 1,
            budget_seconds=budget_seconds,
        )

    is_x86_64 = _is_x86_64_program(program)
    is_x86_32 = _is_x86_32_program(program) if not is_x86_64 else False
    if not (is_x86_64 or is_x86_32):
        return None

    scan_fn = memory_cache.scan_x86_64_rip_refs if is_x86_64 else memory_cache.scan_x86_32_abs_refs
    src_name = "mmap_x86_64_scan" if is_x86_64 else "mmap_x86_32_scan"
    t0 = monotonic()
    deadline = t0 + max(0.001, float(budget_seconds))
    has_non_overlay = any(
        not memory_cache._is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks
    )
    target_blocks: list[tuple[int, memory_cache.MappedBlockMeta]] = []
    for blk in mirror.blocks:
        if blk.size < 4:
            continue
        if has_non_overlay and memory_cache._is_overlay_block(blk):
            continue
        b_start = memory_cache._parse_hex_address(blk.start_text)
        if b_start is None:
            continue
        if exec_ranges is not None and (b_start, blk.size) not in exec_ranges:
            continue
        target_blocks.append((b_start, blk))

    if not target_blocks:
        return None
    target_blocks.sort(key=lambda item: item[0])

    collected: list[dict[str, object]] = []
    seen_from: set[str] = set()
    scanned_bytes = 0
    blocks_scanned = 0
    timed_out = False
    limit_reached = False
    per_chunk_limit = max((limit + 1) * 4, 256)

    for b_start, blk in target_blocks:
        if timed_out or limit_reached:
            break
        blocks_scanned += 1
        for rel in range(0, blk.size, _AUTO_X86_CHUNK_BYTES):
            if scanned_bytes > 0 and monotonic() >= deadline:
                timed_out = True
                break
            c_len = min(_AUTO_X86_CHUNK_BYTES, blk.size - rel)
            c_start = b_start + rel
            c_end = c_start + c_len - 1
            scanned_bytes += c_len
            raw_matches = scan_fn(
                mirror,
                target_offset,
                c_start,
                c_end,
                limit=per_chunk_limit,
            )
            if not raw_matches:
                continue
            validated = _validate_x86_mmap_matches(
                raw_matches, api=api, listing=listing, is_64bit=is_x86_64
            )
            for item in validated:
                from_text = str(item["from"])
                if from_text in seen_from:
                    continue
                seen_from.add(from_text)
                collected.append(item)
                if len(collected) >= limit + 1:
                    limit_reached = True
                    break
            if limit_reached:
                break

    scan_meta: dict[str, object] = {
        "source": src_name,
        "blocks_scanned": blocks_scanned,
        "scanned_bytes": scanned_bytes,
        "elapsed_seconds": round(monotonic() - t0, 4),
        "timed_out": timed_out,
        "complete": not (timed_out or limit_reached),
    }
    return collected, scan_meta


def _validate_x86_mmap_matches(
    matches: list[dict[str, object]],
    *,
    api: Any,
    listing: Any,
    is_64bit: bool,
) -> list[dict[str, object]]:
    """用 Listing 校验 x86 mmap 扫描候选：确认指令起点、跳过指令中部误报。"""

    get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None
    get_ins_containing = (
        getattr(listing, "getInstructionContaining", None) if listing is not None else None
    )
    has_at = callable(get_ins_at)
    has_containing = callable(get_ins_containing)
    validated: list[dict[str, object]] = []
    for item in matches:
        from_text = str(item["from"])
        cand_addr = api.toAddr(from_text) if listing is not None else None
        if cand_addr is None or (not has_at and not has_containing):
            validated.append({**item, "confidence": "unverified"})
            continue
        if is_64bit:
            if has_at and get_ins_at(cand_addr) is not None:
                validated.append({**item, "confidence": "exact"})
            elif has_containing and get_ins_containing(cand_addr) is not None:
                continue
            else:
                validated.append({**item, "confidence": "unverified"})
        else:
            ins = get_ins_containing(cand_addr) if has_containing else None
            if ins is not None:
                validated.append({**item, "from": str(ins.getAddress()), "confidence": "exact"})
            elif has_at and get_ins_at(cand_addr) is not None:
                validated.append({**item, "confidence": "exact"})
            else:
                validated.append({**item, "confidence": "unverified"})
    return validated


def _try_get_memory_mirror(workspace: Any, program_id: str, api: Any, program: Any) -> Any | None:
    existing_fn = getattr(workspace, "get_existing_memory_mirror", None)
    if callable(existing_fn):
        mirror = existing_fn(program_id)
        if mirror is not None:
            return mirror
    getter = getattr(workspace, "get_memory_mirror", None)
    if not callable(getter):
        return None
    get_memory = getattr(program, "getMemory", None)
    memory = get_memory() if callable(get_memory) else None
    get_blocks = getattr(memory, "getBlocks", None)
    if callable(get_blocks):
        blocks = [
            block
            for block in get_blocks()
            if block.isInitialized() and int(block.getSize()) > 0
        ]
        try:
            return getter(program_id, api, blocks, unsigned_bytes)
        except TypeError:
            pass
    try:
        return getter(program_id)
    except TypeError:
        return None


def _resolve_ready_index(workspace: Any, program_id: str, domain: str) -> tuple[Any | None, bool]:
    """返回 (db_path, busy_bypassed)。优先复用就绪索引，繁忙绕过时不触发建索引。"""
    db_path = existing_ready_index(workspace, program_id, domain=domain)
    if db_path is not None:
        return db_path, False
    from ..server import in_busy_bypass

    if in_busy_bypass():
        return None, True
    return ensure_search_index(workspace, program_id, domain=domain), False


def _resolve_xref_cache_path(workspace: Any, program_id: str) -> Path | None:
    xref_path_fn = getattr(workspace, "xref_cache_path", None)
    if callable(xref_path_fn):
        path = xref_path_fn(program_id)
        if path is not None:
            return Path(path)
    search_path_fn = getattr(workspace, "search_index_path", None)
    if callable(search_path_fn):
        search_path = search_path_fn(program_id)
        if search_path is not None:
            text = str(search_path)
            if text.endswith(".mcp_index.sqlite3"):
                return Path(text.removesuffix(".mcp_index.sqlite3") + ".mcp_xrefs.bin")
            return Path(search_path).with_suffix(".mcp_xrefs.bin")
    mirror_path_fn = getattr(workspace, "memory_mirror_path", None)
    if callable(mirror_path_fn):
        mirror_path = mirror_path_fn(program_id)
        if mirror_path is not None:
            text = str(mirror_path)
            if text.endswith(".mcp_mem.bin"):
                return Path(text.removesuffix(".mcp_mem.bin") + ".mcp_xrefs.bin")
            return Path(mirror_path).with_suffix(".mcp_xrefs.bin")
    return None


def _open_xref_cache(workspace: Any, program_id: str) -> Any | None:
    try:
        from .. import xref_cache
    except ImportError:
        xref_cache = None
    if xref_cache is None:
        return None
    open_fn = getattr(xref_cache, "open_existing_xref_cache", None)
    if not callable(open_fn):
        return None
    path = _resolve_xref_cache_path(workspace, program_id)
    if path is None:
        return None
    try:
        return open_fn(path)
    except Exception:
        return None


def _load_fast_listing_helper() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastListingHelper")
    except Exception:
        return None


def _format_address_like(resolved: Any, offset: int) -> str:
    new_addr = getattr(resolved, "getNewAddress", None)
    if callable(new_addr):
        try:
            return str(new_addr(offset))
        except Exception:
            pass
    template = str(resolved)
    prefix = ""
    if ":" in template:
        space, sep, rest = template.rpartition(":")
        prefix = space + sep
        template = rest
    width = len(template.removeprefix("0x").removeprefix("0X"))
    return f"{prefix}{offset:0{max(width, 1)}x}"


def filter_instructions_with_context(
    instructions: list[dict[str, object]],
    *,
    filter_pattern: str,
    context_lines: int = 2,
) -> tuple[list[dict[str, object]], int]:
    """Filter serialized instructions by case-insensitive regex or substring with context lines.

    Returns ``(filtered_instructions, matched_count)``.
    """

    if isinstance(context_lines, bool) or not isinstance(context_lines, int) or not 0 <= context_lines <= 10:
        raise ToolInputError("context_lines 必须在 0 到 10 之间")
    pattern_text = str(filter_pattern).strip()
    if not pattern_text:
        raise ToolInputError("filter_pattern 不能为空字符串")

    compiled: re.Pattern[str] | None = None
    try:
        compiled = re.compile(pattern_text, re.IGNORECASE)
    except re.error:
        compiled = None
    needle_cf = pattern_text.casefold()

    def _insn_text(item: dict[str, object]) -> str:
        text = item.get("text")
        if isinstance(text, str) and text:
            return text
        mnem = str(item.get("mnemonic") or "")
        ops = item.get("operands")
        if isinstance(ops, (list, tuple)):
            ops_str = ", ".join(str(op) for op in ops)
        elif ops is None:
            ops_str = ""
        else:
            ops_str = str(ops)
        return f"{mnem} {ops_str}".strip()

    def _matches(text: str) -> bool:
        if compiled is not None:
            return compiled.search(text) is not None
        return needle_cf in text.casefold()

    total = len(instructions)
    matched_indices: set[int] = set()
    for idx, item in enumerate(instructions):
        if _matches(_insn_text(item)):
            matched_indices.add(idx)

    if not matched_indices:
        return [], 0

    keep_indices: set[int] = set()
    for idx in matched_indices:
        lo = max(0, idx - context_lines)
        hi = min(total - 1, idx + context_lines)
        for pos in range(lo, hi + 1):
            keep_indices.add(pos)

    filtered: list[dict[str, object]] = []
    for idx in sorted(keep_indices):
        entry = dict(instructions[idx])
        entry["matched"] = idx in matched_indices
        filtered.append(entry)
    return filtered, len(matched_indices)


def register_listing_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def instructions_list(
        program_id: str,
        address: str | int | None = None,
        offset: int = 0,
        limit: int = 100,
        require_exact_start: bool = False,
        filter_pattern: str | None = None,
        context_lines: int = 2,
    ) -> dict[str, object]:
        _validate_page(offset=offset, limit=limit)
        if filter_pattern is not None:
            if (
                isinstance(context_lines, bool)
                or not isinstance(context_lines, int)
                or not 0 <= context_lines <= 10
            ):
                raise ToolInputError("context_lines 必须在 0 到 10 之间")
            if not str(filter_pattern).strip():
                raise ToolInputError("filter_pattern 不能为空字符串")
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        requested = None if address is None else _address(api, address)
        helper = _load_fast_listing_helper()
        if helper is not None:
            payload: dict[str, Any] | None = None
            try:
                page_fn = getattr(helper, "exportInstructionsPageJson", None)
                if callable(page_fn):
                    raw = page_fn(program, requested, int(offset), int(limit))
                    if raw is not None:
                        parsed = json.loads(str(raw))
                        if isinstance(parsed, dict):
                            payload = parsed
            except Exception:
                payload = None
            if payload is not None:
                effective_text = payload.get("effective_address")
                exact_start = payload.get("exact_start")
                skipped_bytes = payload.get("skipped_bytes")
                if require_exact_start and exact_start is not True:
                    next_address = "无" if effective_text is None else str(effective_text)
                    raise ToolInputError(
                        f"请求地址不是已定义指令起点；下一条已定义指令：{next_address}"
                    )
                _validate_page(offset=offset, limit=limit)
                instruction_json = list(payload.get("instructions") or ())
                out: dict[str, object] = {
                    "requested_address": None if requested is None else str(requested),
                    "effective_address": None if effective_text is None else str(effective_text),
                    "returned_start_address": (
                        None if not instruction_json else str(instruction_json[0]["address"])
                    ),
                    "exact_start": exact_start,
                    "skipped_bytes": skipped_bytes,
                    "instructions": instruction_json,
                }
                if filter_pattern is not None:
                    total_before = len(instruction_json)
                    filtered_insns, matched_count = filter_instructions_with_context(
                        instruction_json,
                        filter_pattern=filter_pattern,
                        context_lines=context_lines,
                    )
                    out["instructions"] = filtered_insns
                    out["instruction_count"] = len(filtered_insns)
                    out["matched_count"] = matched_count
                    out["total_before_filter"] = total_before
                return out
        listing = program.getListing()
        iterator = iter(
            listing.getInstructions(True)
            if requested is None
            else listing.getInstructions(requested, True)
        )
        first = next(iterator, None)
        effective = None if first is None else first.getAddress()
        exact_start = None if requested is None else effective == requested
        skipped_bytes = (
            None
            if requested is None
            or effective is None
            or effective.getAddressSpace() != requested.getAddressSpace()
            else int(effective.subtract(requested))
        )
        if require_exact_start and exact_start is not True:
            next_address = "无" if effective is None else str(effective)
            raise ToolInputError(f"请求地址不是已定义指令起点；下一条已定义指令：{next_address}")
        instructions = _page(
            () if first is None else chain((first,), iterator), offset=offset, limit=limit
        )
        instruction_json: list[dict[str, object]] = [
            {
                "address": str(instruction.getAddress()),
                "mnemonic": str(instruction.getMnemonicString()),
                "operands": [
                    str(instruction.getDefaultOperandRepresentation(index))
                    for index in range(instruction.getNumOperands())
                ],
                "length": int(instruction.getLength()),
            }
            for instruction in instructions
        ]
        result_out: dict[str, object] = {
            "requested_address": None if requested is None else str(requested),
            "effective_address": None if effective is None else str(effective),
            "returned_start_address": (
                None if not instructions else str(instructions[0].getAddress())
            ),
            "exact_start": exact_start,
            "skipped_bytes": skipped_bytes,
            "instructions": instruction_json,
        }
        if filter_pattern is not None:
            total_before = len(instruction_json)
            filtered_insns, matched_count = filter_instructions_with_context(
                instruction_json,
                filter_pattern=filter_pattern,
                context_lines=context_lines,
            )
            result_out["instructions"] = filtered_insns
            result_out["instruction_count"] = len(filtered_insns)
            result_out["matched_count"] = matched_count
            result_out["total_before_filter"] = total_before
        return result_out

    def symbols_list(
        program_id: str, contains: str | None = None, offset: int = 0, limit: int = 100
    ) -> list[dict[str, object]]:
        _validate_page(offset=offset, limit=limit)
        db_path, busy = _resolve_ready_index(workspace, program_id, "symbols")
        if busy:
            return []
        if db_path is not None:
            return query_symbols(db_path, offset=offset, limit=limit, contains=contains)

        def _scan_all() -> tuple[tuple[str, dict[str, object]], ...]:
            program = workspace.get(program_id).getCurrentProgram()
            return tuple(
                _symbol_entry(symbol) for symbol in program.getSymbolTable().getAllSymbols(True)
            )

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader):
            entries = cached_loader(program_id, "symbols_index", _scan_all)
            rows = (row for name, row in entries if contains is None or contains in name)
            return _page(rows, offset=offset, limit=limit)

        program = workspace.get(program_id).getCurrentProgram()
        symbols = program.getSymbolTable().getAllSymbols(True)
        if contains is not None:
            symbols = (symbol for symbol in symbols if contains in str(symbol.getName()))
        return [_symbol_entry(symbol)[1] for symbol in _page(symbols, offset=offset, limit=limit)]

    def references_list(
        program_id: str,
        address: str,
        direction: Literal["from", "to", "both"] = "both",
        limit: int = 100,
        scan_start: str | None = None,
        scan_end: str | None = None,
        fallback_scan: Literal["auto", "always", "never"] = "auto",
    ) -> dict[str, object]:
        if direction not in {"from", "to", "both"}:
            raise ToolInputError("direction 必须是 from、to 或 both")
        if fallback_scan not in _FALLBACK_SCAN_MODES:
            raise ToolInputError("fallback_scan 必须是 auto、always 或 never")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        api = workspace.get(program_id)
        resolved = _address(api, address)
        program = api.getCurrentProgram()
        manager = program.getReferenceManager()
        listing = program.getListing()

        def references() -> Iterable[dict[str, object]]:
            if direction in {"from", "both"}:
                for reference in manager.getReferencesFrom(resolved):
                    yield _reference_json(reference, "from", listing)
            if direction in {"to", "both"}:
                for reference in manager.getReferencesTo(resolved):
                    yield _reference_json(reference, "to", listing)

        found = list(islice(references(), limit + 1))
        truncated = len(found) > limit
        found = found[:limit]
        scan = None
        if (scan_start is None) != (scan_end is None):
            raise ToolInputError("scan_start 与 scan_end 必须同时提供")
        if scan_start is not None and direction == "from":
            raise ToolInputError("伪反汇编扫描仅用于 to 或 both 方向")
        existing_pairs = {(str(item["from"]), str(item["to"])) for item in found}
        xref_cache_used = False
        cache = _open_xref_cache(workspace, program_id)
        if cache is not None:
            try:
                xref_cache_used = True
                resolved_offset = int(resolved.getOffset())
                resolved_text = str(resolved)
                csr_entries: list[tuple[str, str, str, str]] = []
                if direction in {"from", "both"}:
                    for edge in cache.query_from(resolved_offset, limit=limit + 1):
                        if hasattr(edge, "to_addr"):
                            to_addr = int(edge.to_addr)
                            kind_str = str(getattr(edge, "kind_name", "DATA") or "DATA")
                        else:
                            to_addr, raw_kind = edge
                            to_addr = int(to_addr)
                            kind_str = str(raw_kind) if raw_kind else "DATA"
                        csr_entries.append(
                            (
                                resolved_text,
                                _format_address_like(resolved, to_addr),
                                kind_str,
                                "from",
                            )
                        )
                if direction in {"to", "both"}:
                    for edge in cache.query_to(resolved_offset, limit=limit + 1):
                        if hasattr(edge, "from_addr"):
                            from_addr = int(edge.from_addr)
                            kind_str = str(getattr(edge, "kind_name", "DATA") or "DATA")
                        else:
                            from_addr, raw_kind = edge
                            from_addr = int(from_addr)
                            kind_str = str(raw_kind) if raw_kind else "DATA"
                        csr_entries.append(
                            (
                                _format_address_like(resolved, from_addr),
                                resolved_text,
                                kind_str,
                                "to",
                            )
                        )
                for from_text, to_text, kind_text, entry_dir in csr_entries:
                    pair = (from_text, to_text)
                    if pair in existing_pairs:
                        continue
                    if len(found) >= limit:
                        truncated = True
                        break
                    existing_pairs.add(pair)
                    found.append(
                        {
                            "from": from_text,
                            "to": to_text,
                            "type": kind_text,
                            "operand_index": -1,
                            "primary": False,
                            "direction": entry_dir,
                            "provenance": "xref_cache",
                            "source": "XREF_CACHE",
                            "confidence": "inferred",
                        }
                    )
            except Exception:
                xref_cache_used = False
            finally:
                close_fn = getattr(cache, "close", None)
                if callable(close_fn):
                    close_fn()
        if scan_start is not None and scan_end is not None:
            start = _address(api, scan_start)
            end = _address(api, scan_end)
            if start.getAddressSpace() != end.getAddressSpace() or end.subtract(start) < 0:
                raise ToolInputError("扫描范围必须位于同一地址空间且 scan_end 不小于 scan_start")
            alignment = int(program.getLanguage().getInstructionAlignment())
            if start.getOffset() % alignment or end.getOffset() % alignment:
                raise ToolInputError("scan_start 与 scan_end 必须满足语言指令对齐")
            candidate_count = int(end.subtract(start)) // alignment + 1
            mmap_matches: list[dict[str, object]] | None = None
            mmap_source: str | None = None
            mmap_spec: tuple[str, Callable[..., Any], int, bool | None] | None = None
            if _is_aarch64_program(program):
                if candidate_count > _MMAP_ARM64_SCAN_MAX_CANDIDATES:
                    raise ToolInputError(
                        "ARM64 mmap 扫描范围最多包含 4194304 个对齐地址（闭区间，16 MiB）；"
                        "更大范围请分块查询"
                    )
                mmap_spec = (
                    "mmap_arm64_scan",
                    memory_cache.scan_arm64_adrp_refs,
                    limit + 1,
                    None,
                )
            elif _is_x86_64_program(program):
                if candidate_count > _MMAP_X86_SCAN_MAX_BYTES:
                    raise ToolInputError(
                        "x86_64 mmap 扫描范围最多包含 16777216 字节（闭区间，16 MiB）；"
                        "更大范围请分块查询"
                    )
                mmap_spec = (
                    "mmap_x86_64_scan",
                    memory_cache.scan_x86_64_rip_refs,
                    max((limit + 1) * 4, 256),
                    True,
                )
            elif _is_x86_32_program(program):
                if candidate_count > _MMAP_X86_SCAN_MAX_BYTES:
                    raise ToolInputError(
                        "x86-32 mmap 扫描范围最多包含 16777216 字节（闭区间，16 MiB）；"
                        "更大范围请分块查询"
                    )
                mmap_spec = (
                    "mmap_x86_32_scan",
                    memory_cache.scan_x86_32_abs_refs,
                    max((limit + 1) * 4, 256),
                    False,
                )
            if mmap_spec is not None:
                src_name, scan_fn, scan_limit_arg, x86_64_flag = mmap_spec
                mirror = _try_get_memory_mirror(workspace, program_id, api, program)
                if mirror is not None:
                    raw_matches = scan_fn(
                        mirror,
                        int(resolved.getOffset()),
                        int(start.getOffset()),
                        int(end.getOffset()),
                        limit=scan_limit_arg,
                    )
                    if raw_matches is not None:
                        mmap_matches = (
                            raw_matches
                            if x86_64_flag is None
                            else _validate_x86_mmap_matches(
                                raw_matches, api=api, listing=listing, is_64bit=x86_64_flag
                            )
                        )
                        mmap_source = src_name
            if mmap_matches is None and candidate_count > _PSEUDO_SCAN_MAX_CANDIDATES:
                raise ToolInputError(
                    "扫描范围最多包含 65536 个对齐地址（闭区间，scan_end - scan_start <= 65535 * 指令对齐字节数）；"
                    "更大范围请分块查询"
                )
            if mmap_matches is not None:
                scan_truncated = len(found) >= limit
                if scan_truncated:
                    truncated = True
                else:
                    for item in mmap_matches:
                        pair = (str(item["from"]), str(resolved))
                        if pair in existing_pairs:
                            continue
                        if len(found) >= limit:
                            truncated = True
                            scan_truncated = True
                            break
                        existing_pairs.add(pair)
                        found.append({**item, "to": pair[1]})
                scan = {
                    "start": str(start),
                    "end": str(end),
                    "instruction_alignment": alignment,
                    "candidate_addresses": candidate_count,
                    "scanned_addresses": candidate_count,
                    "decoded_instructions": candidate_count,
                    "decode_failures": 0,
                    "complete": not scan_truncated,
                    "source": mmap_source or "mmap_arm64_scan",
                }
            else:
                pseudo = _new_pseudo_disassembler(program)
                decoded = 0
                failures = 0
                scanned = 0
                for index in range(candidate_count):
                    if len(found) >= limit:
                        truncated = True
                        break
                    candidate = start.add(index * alignment)
                    scanned += 1
                    if (
                        listing.getInstructionContaining(candidate) is not None
                        or listing.getDefinedDataContaining(candidate) is not None
                    ):
                        continue
                    try:
                        instruction = pseudo.disassemble(candidate)
                    except Exception:
                        failures += 1
                        continue
                    if instruction is None:
                        failures += 1
                        continue
                    decoded += 1
                    if direction not in {"to", "both"}:
                        continue
                    flows = instruction.getDefaultFlows() or ()
                    if resolved not in flows:
                        continue
                    pair = (str(candidate), str(resolved))
                    if pair in existing_pairs:
                        continue
                    existing_pairs.add(pair)
                    found.append(
                        {
                            "from": pair[0],
                            "to": pair[1],
                            "type": str(instruction.getFlowType()),
                            "operand_index": -1,
                            "primary": False,
                            "direction": "to",
                            "provenance": "pseudo_disassembly",
                            "source": "PSEUDO_DISASSEMBLY",
                            "confidence": "inferred",
                        }
                    )
                if len(found) > limit:
                    truncated = True
                    found = found[:limit]
                scan = {
                    "start": str(start),
                    "end": str(end),
                    "instruction_alignment": alignment,
                    "candidate_addresses": candidate_count,
                    "scanned_addresses": scanned,
                    "decoded_instructions": decoded,
                    "decode_failures": failures,
                    "complete": failures == 0 and scanned == candidate_count,
                }
        auto_mirror_scan_used = False
        if (
            scan_start is None
            and scan_end is None
            and direction in {"to", "both"}
            and fallback_scan != "never"
        ):
            incoming_count = sum(1 for item in found if item.get("direction") == "to")
            should_auto_scan = (
                fallback_scan == "always"
                or incoming_count == 0
                or _is_target_unassigned(api, program, listing, resolved)
            )
            if should_auto_scan:
                mirror = _try_get_memory_mirror(workspace, program_id, api, program)
                if mirror is not None:
                    auto_out = _run_auto_mirror_exec_scan(
                        mirror,
                        api=api,
                        program=program,
                        listing=listing,
                        resolved=resolved,
                        limit=limit,
                        budget_seconds=_AUTO_MIRROR_SCAN_BUDGET_SECONDS,
                    )
                    if auto_out is not None:
                        auto_matches, auto_scan_meta = auto_out
                        auto_mirror_scan_used = True
                        resolved_str = str(resolved)
                        for item in auto_matches:
                            pair = (str(item["from"]), resolved_str)
                            if pair in existing_pairs:
                                continue
                            if len(found) >= limit:
                                truncated = True
                                auto_scan_meta["complete"] = False
                                break
                            existing_pairs.add(pair)
                            found.append({**item, "to": resolved_str})
                        if auto_scan_meta.get("timed_out"):
                            truncated = True
                        scan = auto_scan_meta

        if auto_mirror_scan_used:
            coverage_mode = "auto_mirror_scan"
        elif scan is not None:
            coverage_mode = "listing_and_pseudo_disassembly"
        elif xref_cache_used:
            coverage_mode = "listing_and_xref_cache"
        else:
            coverage_mode = "listing_only"
        result: dict[str, object] = {
            "requested_address": str(resolved),
            "references": found,
            "coverage": {
                "mode": coverage_mode,
                "scan": scan,
            },
            "incomplete": True,
            "incomplete_reasons": [
                "ghidra_reference_manager_depends_on_defined_listing",
                *(
                    ["pseudo_scan_is_explicit_range_only"]
                    if (scan is not None and not auto_mirror_scan_used)
                    else []
                ),
                *(
                    ["auto_mirror_scan_timed_out"]
                    if (auto_mirror_scan_used and isinstance(scan, dict) and scan.get("timed_out"))
                    else []
                ),
            ],
            "truncated": truncated,
        }
        if direction in {"to", "both"} and not found:
            state_reader = getattr(workspace, "analysis_state", None)
            if callable(state_reader):
                state = state_reader(program_id)
                profile = state.get("analysis_profile") if isinstance(state, dict) else None
                if isinstance(profile, str) and profile.startswith("fast"):
                    if xref_cache_used:
                        result["hint"] = _FAST_PROFILE_XREF_CACHE_HINT
                    elif analyzers.is_arm64_program(program):
                        result["hint"] = _FAST_PROFILE_ARM64_XREF_HINT
                    else:
                        result["hint"] = _FAST_PROFILE_XREF_HINT
        return result

    def _strings_building_response() -> dict[str, object]:
        return {
            "strings": [],
            "items": [],
            "index_status": "building",
            "partial": True,
            "retry_after_seconds": 3,
            "note": (
                "字符串索引正在后台构建中且只读内存镜像尚未就绪；请约 3 秒后重试 "
                "(string index is still building and memory mirror is not ready yet)."
            ),
        }

    def _strings_partial_scan_response(
        page_items: list[dict[str, object]],
        *,
        offset: int,
        limit: int,
        scanned_count: int,
        matched_count: int,
        elapsed: float,
    ) -> dict[str, object]:
        return {
            "strings": page_items,
            "items": page_items,
            "count": len(page_items),
            "offset": offset,
            "limit": limit,
            "next_offset": offset + len(page_items),
            "truncated": True,
            "partial": True,
            "index_status": "partial_scan",
            "scanned_items": scanned_count,
            "matched_so_far": matched_count,
            "elapsed_seconds": round(elapsed, 3),
            "hint": (
                "冷启动 Listing 字符串全表扫描达到时间预算上限，已返回当前收集的部分结果；"
                "可使用 next_offset 继续分页、收窄 contains 过滤条件，或等待后台 SQLite 字符串索引构建完成。"
            ),
        }

    def _is_strings_index_building_contended(program_id: str) -> bool:
        lock_fn = getattr(workspace, "search_index_lock", None)
        if not callable(lock_fn):
            return False
        try:
            idx_lock = lock_fn(program_id)
        except Exception:
            return False
        acquire = getattr(idx_lock, "acquire", None)
        release = getattr(idx_lock, "release", None)
        if not (callable(acquire) and callable(release)):
            return False
        try:
            got = bool(acquire(blocking=False))
        except TypeError:
            try:
                got = bool(acquire(False))
            except Exception:
                return False
        except Exception:
            return False
        if got:
            try:
                release()
            except Exception:
                pass
            return False
        return True

    def strings_list(
        program_id: str,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
        match_mode: Literal["contains", "exact", "prefix", "suffix", "regex"] = "contains",
        case_sensitive: bool = True,
        max_scan_seconds: float = _STRINGS_COLD_SCAN_DEFAULT_SECONDS,
    ) -> list[dict[str, object]] | dict[str, object]:
        if match_mode not in _STRING_MATCH_MODES:
            raise ToolInputError("match_mode 必须是 contains、exact、prefix、suffix 或 regex")
        if (
            isinstance(max_scan_seconds, bool)
            or not isinstance(max_scan_seconds, (int, float))
            or not (0.0 < float(max_scan_seconds) <= 300.0)
        ):
            raise ToolInputError("max_scan_seconds 必须是 (0, 300] 之间的数值")
        _validate_page(offset=offset, limit=limit)
        matcher = (
            None
            if contains is None
            else _build_string_matcher(
                contains, match_mode=match_mode, case_sensitive=case_sensitive
            )
        )

        ready_db = existing_ready_index(workspace, program_id, domain="strings")
        if ready_db is not None:
            return query_strings(
                ready_db,
                offset=offset,
                limit=limit,
                contains=contains,
                match_mode=match_mode,
                case_sensitive=case_sensitive,
                matcher=matcher,
            )

        from ..server import in_busy_bypass

        program_busy = in_busy_bypass() or any(
            callable(getattr(workspace, attr, None)) and bool(getattr(workspace, attr)(program_id))
            for attr in ("is_analyzing", "is_program_busy")
        )
        if program_busy or _is_strings_index_building_contended(program_id):
            rechecked = existing_ready_index(workspace, program_id, domain="strings")
            if rechecked is not None:
                return query_strings(
                    rechecked,
                    offset=offset,
                    limit=limit,
                    contains=contains,
                    match_mode=match_mode,
                    case_sensitive=case_sensitive,
                    matcher=matcher,
                )
            mirror_getter = getattr(workspace, "get_existing_memory_mirror", None)
            mirror = mirror_getter(program_id) if callable(mirror_getter) else None
            if mirror is not None:
                return memory_cache.search_strings_in_mirror(
                    mirror,
                    contains=contains,
                    match_mode=match_mode,
                    case_sensitive=case_sensitive,
                    matcher=matcher,
                    offset=offset,
                    limit=limit,
                )
            return _strings_building_response()

        db_path = ensure_search_index(workspace, program_id, domain="strings")
        if db_path is not None:
            return query_strings(
                db_path,
                offset=offset,
                limit=limit,
                contains=contains,
                match_mode=match_mode,
                case_sensitive=case_sensitive,
                matcher=matcher,
            )

        scan_t0 = monotonic()
        deadline = scan_t0 + float(max_scan_seconds)

        def _scan_all_bounded() -> tuple[dict[str, object], ...]:
            listing_obj = workspace.get(program_id).getCurrentProgram().getListing()
            collected_all: list[dict[str, object]] = []
            scanned = 0
            for data in listing_obj.getDefinedData(True):
                if scanned > 0 and monotonic() >= deadline:
                    matched_rows = [
                        row
                        for row in collected_all
                        if matcher is None or matcher(str(row["value"]))
                    ]
                    raise _ColdStringsBudgetExceeded(
                        page_items=matched_rows[offset : offset + limit],
                        matched_count=len(matched_rows),
                        scanned_count=scanned,
                        elapsed=monotonic() - scan_t0,
                    )
                scanned += 1
                value = _extract_string_value(data)
                if value is None:
                    continue
                collected_all.append(
                    {
                        "address": str(data.getAddress()),
                        "length": int(data.getLength()),
                        "data_type": str(data.getDataType()),
                        "value": value,
                    }
                )
            return tuple(collected_all)

        cached_loader = getattr(workspace, "cached_strings", None)
        if callable(cached_loader):
            try:
                rows = cached_loader(program_id, _scan_all_bounded)
            except _ColdStringsBudgetExceeded as exceeded:
                return _strings_partial_scan_response(
                    exceeded.page_items,
                    offset=offset,
                    limit=limit,
                    scanned_count=exceeded.scanned_count,
                    matched_count=exceeded.matched_count,
                    elapsed=exceeded.elapsed,
                )
            matched = (row for row in rows if matcher is None or matcher(str(row["value"])))
            return _page(matched, offset=offset, limit=limit)

        listing_obj = workspace.get(program_id).getCurrentProgram().getListing()
        page_items: list[dict[str, object]] = []
        scanned_count = 0
        matched_count = 0
        target_end = offset + limit
        for data in listing_obj.getDefinedData(True):
            if scanned_count > 0 and monotonic() >= deadline:
                return _strings_partial_scan_response(
                    page_items,
                    offset=offset,
                    limit=limit,
                    scanned_count=scanned_count,
                    matched_count=matched_count,
                    elapsed=monotonic() - scan_t0,
                )
            scanned_count += 1
            value = _extract_string_value(data)
            if value is None or (matcher is not None and not matcher(value)):
                continue
            if matched_count >= offset:
                page_items.append(
                    {
                        "address": str(data.getAddress()),
                        "length": int(data.getLength()),
                        "data_type": str(data.getDataType()),
                        "value": value,
                    }
                )
                if len(page_items) >= limit:
                    matched_count += 1
                    break
            matched_count += 1
            if matched_count >= target_end:
                break
        return page_items

    def _symbols_list_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        return isinstance(pid, str) and existing_ready_index(workspace, pid, domain="symbols") is not None

    def _strings_list_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        if not isinstance(pid, str):
            return False
        if existing_ready_index(workspace, pid, domain="strings") is not None:
            return True
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        return callable(checker) and bool(checker(pid))

    def _memory_search_immediate_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        if not isinstance(pid, str):
            return False
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        return callable(checker) and bool(checker(pid))

    def _read_block_chunk(api: Any, block: Any, start_obj: Any, rel_off: int, length: int) -> bytes:
        get_bytes = getattr(api, "getBytes", None)
        if callable(get_bytes):
            chunk_addr = start_obj.add(rel_off) if rel_off and callable(getattr(start_obj, "add", None)) else start_obj
            return unsigned_bytes(get_bytes(chunk_addr, length))
        blk_get_bytes = getattr(block, "getBytes", None)
        if callable(blk_get_bytes):
            buf = bytearray(length)
            chunk_addr = start_obj.add(rel_off) if rel_off and callable(getattr(start_obj, "add", None)) else start_obj
            read = blk_get_bytes(chunk_addr, buf)
            return bytes(buf[: int(read)]) if isinstance(read, int) else unsigned_bytes(read)
        return b""

    def _try_load_seed_catalog(program_id: str) -> Any | None:
        loader = getattr(workspace, "load_seed_catalog", None)
        if not callable(loader):
            return None
        try:
            return loader(program_id)
        except Exception:
            return None

    def _resolve_ghidra_address(
        api: Any, program: Any, addr_text: str, start_offset: int | None = None
    ) -> Any | None:
        to_addr = getattr(api, "toAddr", None)
        if callable(to_addr):
            candidates: list[str] = [addr_text]
            if start_offset is not None:
                for cand in (f"0x{start_offset:x}", f"{start_offset:x}"):
                    if cand not in candidates:
                        candidates.append(cand)
            for cand in candidates:
                try:
                    resolved = to_addr(cand)
                except Exception:
                    resolved = None
                if resolved is not None:
                    return resolved
        get_factory = getattr(program, "getAddressFactory", None)
        if callable(get_factory):
            try:
                factory = get_factory()
            except Exception:
                factory = None
            if factory is not None:
                get_address = getattr(factory, "getAddress", None)
                if callable(get_address):
                    try:
                        resolved = get_address(addr_text)
                        if resolved is not None:
                            return resolved
                    except Exception:
                        pass
                if start_offset is not None:
                    get_default_space = getattr(factory, "getDefaultAddressSpace", None)
                    space = get_default_space() if callable(get_default_space) else None
                    space_get_addr = getattr(space, "getAddress", None) if space is not None else None
                    if callable(space_get_addr):
                        offset_arg: Any = start_offset
                        try:
                            import jpype

                            if jpype.isJVMStarted():
                                offset_arg = jpype.JLong(start_offset)
                        except Exception:
                            pass
                        try:
                            resolved = space_get_addr(offset_arg)
                            if resolved is not None:
                                return resolved
                        except Exception:
                            pass
        return None

    def _resolve_page_functions_bypass(
        program_id: str, page_hits: list[arm64_imm.Arm64ImmMatch]
    ) -> list[str | None]:
        if not page_hits:
            return []
        db_path = existing_ready_index(workspace, program_id, domain="functions")
        if db_path is not None:
            names = resolve_functions_for_addresses(
                db_path,
                [(hit.address, hit.start_offset) for hit in page_hits],
            )
        else:
            names = [None] * len(page_hits)
        if any(name is None for name in names):
            catalog = _try_load_seed_catalog(program_id)
            lookup = getattr(catalog, "lookup_enclosing", None) if catalog is not None else None
            if callable(lookup):
                for idx, hit in enumerate(page_hits):
                    if names[idx] is not None:
                        continue
                    try:
                        seed = lookup(hit.start_offset)
                    except Exception:
                        seed = None
                    if seed is not None:
                        seed_name = getattr(seed, "name", None)
                        if seed_name:
                            names[idx] = str(seed_name)
        return names

    def _resolve_page_functions_normal(
        program_id: str,
        api: Any,
        program: Any,
        page_hits: list[arm64_imm.Arm64ImmMatch],
    ) -> list[str | None]:
        if not page_hits:
            return []
        get_fm = getattr(program, "getFunctionManager", None)
        fm: Any = None
        if callable(get_fm):
            try:
                fm = get_fm()
            except Exception:
                fm = None
        get_containing = getattr(fm, "getFunctionContaining", None) if fm is not None else None
        fm_count: int | None = None
        if fm is not None:
            get_count = getattr(fm, "getFunctionCount", None)
            if callable(get_count):
                try:
                    fm_count = int(get_count())
                except Exception:
                    fm_count = None

        names: list[str | None] = [None] * len(page_hits)
        addr_failed = False
        if callable(get_containing):
            for idx, hit in enumerate(page_hits):
                resolved = _resolve_ghidra_address(api, program, hit.address, hit.start_offset)
                if resolved is None:
                    addr_failed = True
                    continue
                try:
                    fn = get_containing(resolved)
                except Exception:
                    fn = None
                if fn is not None:
                    names[idx] = str(fn.getName())

        if any(name is None for name in names):
            catalog = _try_load_seed_catalog(program_id)
            lookup = getattr(catalog, "lookup_enclosing", None) if catalog is not None else None
            if callable(lookup):
                for idx, hit in enumerate(page_hits):
                    if names[idx] is not None:
                        continue
                    try:
                        seed = lookup(hit.start_offset)
                    except Exception:
                        seed = None
                    if seed is not None:
                        seed_name = getattr(seed, "name", None)
                        if seed_name:
                            names[idx] = str(seed_name)

        if (
            any(name is None for name in names)
            and (not callable(get_containing) or fm_count == 0 or addr_failed)
        ):
            db_path = existing_ready_index(workspace, program_id, domain="functions")
            if db_path is not None:
                missing_idxs = [idx for idx, name in enumerate(names) if name is None]
                fallback_names = resolve_functions_for_addresses(
                    db_path,
                    [(page_hits[idx].address, page_hits[idx].start_offset) for idx in missing_idxs],
                )
                for idx, fn_name in zip(missing_idxs, fallback_names, strict=True):
                    if fn_name is not None:
                        names[idx] = fn_name

        return names

    def _serialize_constant_match(
        hit: arm64_imm.Arm64ConstantMatch,
        fn_name: str | None,
        *,
        include_encoding_kind: bool = True,
    ) -> dict[str, Any]:
        if not include_encoding_kind:
            return {
                "address": hit.address,
                "end_address": hit.end_address,
                "register": hit.register,
                "instructions": list(hit.instructions),
                "function": fn_name,
            }
        entry: dict[str, Any] = {
            "address": hit.address,
            "end_address": hit.end_address,
            "encoding_kind": hit.encoding_kind,
            "function": fn_name,
        }
        if hit.register is not None:
            entry["register"] = hit.register
        if hit.instructions:
            entry["instructions"] = list(hit.instructions)
        if hit.pool_address is not None:
            entry["pool_address"] = hit.pool_address
        if hit.width_bytes is not None:
            entry["width_bytes"] = hit.width_bytes
        return entry

    def _run_constant_search(
        program_id: str,
        value: str | int,
        *,
        limit: int,
        offset: int,
        window: int,
        include_immediates: bool,
        include_literal_loads: bool,
        include_raw_data: bool,
        align: int | None,
        include_counts: bool,
    ) -> dict[str, Any]:
        _validate_page(offset=offset, limit=limit)
        if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 64:
            raise ToolInputError("window 必须在 1 到 64 之间")
        if align is not None and (isinstance(align, bool) or align not in {1, 2, 4, 8}):
            raise ToolInputError("align 必须是 1、2、4 或 8")
        if not (include_immediates or include_literal_loads or include_raw_data):
            raise ToolInputError(
                "include_immediates、include_literal_loads 与 include_raw_data 至少需启用一项"
            )
        try:
            target = arm64_imm.parse_immediate_value(value)
        except ValueError as error:
            raise ToolInputError(
                f"无效立即数：{value!r}（仅支持无符号或有符号 32/64 位十六进制或十进制整数）"
            ) from error

        from ..server import in_busy_bypass

        if in_busy_bypass():
            mirror_getter = getattr(workspace, "get_existing_memory_mirror", None)
            mirror = mirror_getter(program_id) if callable(mirror_getter) else None
            hits = (
                arm64_imm.scan_mirror_arm64_constants(
                    mirror,
                    target,
                    window=window,
                    include_immediates=include_immediates,
                    include_literal_loads=include_literal_loads,
                    include_raw_data=include_raw_data,
                    align=align,
                )
                or []
                if mirror is not None
                else []
            )
            page_hits = hits[offset : offset + limit]
            page_functions = _resolve_page_functions_bypass(program_id, page_hits)  # type: ignore[arg-type]
            out_bypass: dict[str, Any] = {
                "value": hex(target),
                "matches": [
                    _serialize_constant_match(hit, fn_name, include_encoding_kind=True)
                    for hit, fn_name in zip(page_hits, page_functions, strict=True)
                ],
                "total": len(hits),
                "limit": limit,
                "offset": offset,
            }
            if include_counts:
                counts = {"insn_imm": 0, "literal_pool": 0, "raw_data": 0}
                for h in hits:
                    counts[h.encoding_kind] = counts.get(h.encoding_kind, 0) + 1
                out_bypass["counts_by_kind"] = counts
            return out_bypass

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        big_endian = _is_big_endian_program(program)
        mirror = _try_get_memory_mirror(workspace, program_id, api, program)

        get_memory = getattr(program, "getMemory", None)
        memory = get_memory() if callable(get_memory) else None
        get_blocks = getattr(memory, "getBlocks", None) if memory is not None else None
        raw_blocks = list(get_blocks()) if callable(get_blocks) else None

        all_hits: list[arm64_imm.Arm64ConstantMatch] = []
        if raw_blocks is not None:
            init_blocks: list[tuple[Any, Any, int, int, str, bool]] = []
            for block in raw_blocks:
                is_init = getattr(block, "isInitialized", None)
                if callable(is_init) and not bool(is_init()):
                    continue
                size = int(block.getSize())
                if size < 4:
                    continue
                is_exec_fn = getattr(block, "isExecute", None)
                is_exec = not callable(is_exec_fn) or bool(is_exec_fn())
                start_obj = block.getStart()
                start_text = str(start_obj)
                get_off = getattr(start_obj, "getOffset", None)
                start_val = (
                    int(get_off())
                    if callable(get_off)
                    else memory_cache._parse_hex_address(start_text)
                )
                if start_val is None:
                    continue
                init_blocks.append((block, start_obj, start_val, size, start_text, is_exec))

            if mirror is not None and init_blocks:
                with memory_cache._lease_mapping(mirror) as mm:
                    slices: list[arm64_imm.ConstantScanSlice] = []
                    for block, start_obj, start_val, size, start_text, is_exec in init_blocks:
                        space_name = memory_cache._extract_space_name(start_obj, start_text)
                        meta = (
                            arm64_imm.find_mirror_block_for(
                                mirror, start_val=start_val, size=size, space_name=space_name
                            )
                            if mm is not None
                            else None
                        )
                        if mm is not None and meta is not None:
                            slices.append(
                                arm64_imm.ConstantScanSlice(
                                    base_address=start_val,
                                    address_template=meta.start_text,
                                    buf=mm,
                                    buf_start=meta.file_offset,
                                    size=meta.size,
                                    is_exec=is_exec,
                                )
                            )
                        else:
                            raw = _read_block_chunk(api, block, start_obj, 0, size)
                            if raw:
                                slices.append(
                                    arm64_imm.ConstantScanSlice(
                                        base_address=start_val,
                                        address_template=start_text,
                                        buf=raw,
                                        buf_start=0,
                                        size=len(raw),
                                        is_exec=is_exec,
                                    )
                                )
                    all_hits = arm64_imm.scan_slices_arm64_constants(
                        slices,
                        target,
                        window=window,
                        include_immediates=include_immediates,
                        include_literal_loads=include_literal_loads,
                        include_raw_data=include_raw_data,
                        align=align,
                        big_endian=big_endian,
                    )
            else:
                slices_fallback: list[arm64_imm.ConstantScanSlice] = []
                for block, start_obj, start_val, size, start_text, is_exec in init_blocks:
                    raw = _read_block_chunk(api, block, start_obj, 0, size)
                    if raw:
                        slices_fallback.append(
                            arm64_imm.ConstantScanSlice(
                                base_address=start_val,
                                address_template=start_text,
                                buf=raw,
                                buf_start=0,
                                size=len(raw),
                                is_exec=is_exec,
                            )
                        )
                all_hits = arm64_imm.scan_slices_arm64_constants(
                    slices_fallback,
                    target,
                    window=window,
                    include_immediates=include_immediates,
                    include_literal_loads=include_literal_loads,
                    include_raw_data=include_raw_data,
                    align=align,
                    big_endian=big_endian,
                )
        elif mirror is not None:
            all_hits = (
                arm64_imm.scan_mirror_arm64_constants(
                    mirror,
                    target,
                    window=window,
                    include_immediates=include_immediates,
                    include_literal_loads=include_literal_loads,
                    include_raw_data=include_raw_data,
                    align=align,
                    big_endian=big_endian,
                )
                or []
            )

        total = len(all_hits)
        page_hits = all_hits[offset : offset + limit]
        page_functions = _resolve_page_functions_normal(
            program_id, api, program, page_hits  # type: ignore[arg-type]
        )
        out: dict[str, Any] = {
            "value": hex(target),
            "matches": [
                _serialize_constant_match(hit, fn_name, include_encoding_kind=True)
                for hit, fn_name in zip(page_hits, page_functions, strict=True)
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
        if include_counts:
            counts = {"insn_imm": 0, "literal_pool": 0, "raw_data": 0}
            for h in all_hits:
                counts[h.encoding_kind] = counts.get(h.encoding_kind, 0) + 1
            out["counts_by_kind"] = counts
        return out

    def memory_search_immediate(
        program_id: str,
        value: str | int,
        limit: int = 50,
        offset: int = 0,
        window: int = 8,
        include_literal_loads: bool = False,
    ) -> dict[str, Any]:
        if include_literal_loads:
            return _run_constant_search(
                program_id,
                value,
                limit=limit,
                offset=offset,
                window=window,
                include_immediates=True,
                include_literal_loads=True,
                include_raw_data=False,
                align=None,
                include_counts=False,
            )
        _validate_page(offset=offset, limit=limit)
        if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 64:
            raise ToolInputError("window 必须在 1 到 64 之间")
        try:
            target = arm64_imm.parse_immediate_value(value)
        except ValueError as error:
            raise ToolInputError(
                f"无效立即数：{value!r}（仅支持无符号 32/64 位十六进制或十进制整数）"
            ) from error

        from ..server import in_busy_bypass

        if in_busy_bypass():
            mirror_getter = getattr(workspace, "get_existing_memory_mirror", None)
            mirror = mirror_getter(program_id) if callable(mirror_getter) else None
            hits = (
                arm64_imm.scan_mirror_arm64_immediates(mirror, target, window=window) or []
                if mirror is not None
                else []
            )
            page_hits = hits[offset : offset + limit]
            page_functions = _resolve_page_functions_bypass(program_id, page_hits)
            return {
                "value": hex(target),
                "matches": [
                    {
                        "address": hit.address,
                        "end_address": hit.end_address,
                        "register": hit.register,
                        "instructions": list(hit.instructions),
                        "function": fn_name,
                    }
                    for hit, fn_name in zip(page_hits, page_functions, strict=True)
                ],
                "total": len(hits),
                "limit": limit,
                "offset": offset,
            }

        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        mirror = _try_get_memory_mirror(workspace, program_id, api, program)

        get_memory = getattr(program, "getMemory", None)
        memory = get_memory() if callable(get_memory) else None
        get_blocks = getattr(memory, "getBlocks", None) if memory is not None else None
        raw_blocks = list(get_blocks()) if callable(get_blocks) else None

        all_hits: list[arm64_imm.Arm64ImmMatch] = []
        if raw_blocks is not None:
            exec_blocks = []
            for block in raw_blocks:
                is_init = getattr(block, "isInitialized", None)
                is_exec = getattr(block, "isExecute", None)
                size = int(block.getSize())
                if (
                    size >= 4
                    and (not callable(is_init) or bool(is_init()))
                    and (not callable(is_exec) or bool(is_exec()))
                ):
                    exec_blocks.append(block)

            needles = arm64_imm.build_start_needles(target)
            fallback_blocks: list[tuple[Any, Any, int, int, str]] = []
            if mirror is not None and exec_blocks:
                with memory_cache._lease_mapping(mirror) as mm:
                    for block in exec_blocks:
                        start_obj = block.getStart()
                        start_text = str(start_obj)
                        size = int(block.getSize())
                        get_off = getattr(start_obj, "getOffset", None)
                        start_val = (
                            int(get_off())
                            if callable(get_off)
                            else memory_cache._parse_hex_address(start_text)
                        )
                        if start_val is None:
                            continue
                        space_name = memory_cache._extract_space_name(start_obj, start_text)
                        meta = (
                            arm64_imm.find_mirror_block_for(
                                mirror, start_val=start_val, size=size, space_name=space_name
                            )
                            if mm is not None
                            else None
                        )
                        if mm is not None and meta is not None:
                            all_hits.extend(
                                arm64_imm.scan_buffer_arm64_immediates(
                                    mm,
                                    buf_start=meta.file_offset,
                                    buf_end=meta.file_offset + meta.size,
                                    base_address=start_val,
                                    address_template=meta.start_text,
                                    target=target,
                                    window=window,
                                    needles=needles,
                                )
                            )
                        else:
                            fallback_blocks.append((block, start_obj, start_val, size, start_text))
            else:
                for block in exec_blocks:
                    start_obj = block.getStart()
                    start_text = str(start_obj)
                    size = int(block.getSize())
                    get_off = getattr(start_obj, "getOffset", None)
                    start_val = (
                        int(get_off())
                        if callable(get_off)
                        else memory_cache._parse_hex_address(start_text)
                    )
                    if start_val is not None:
                        fallback_blocks.append((block, start_obj, start_val, size, start_text))

            chunk_size = 4 * 1024 * 1024
            overlap = window * 4
            for block, start_obj, start_val, size, start_text in fallback_blocks:
                rel = 0
                while rel < size:
                    step_len = min(chunk_size, size - rel)
                    read_len = min(size - rel, step_len + overlap)
                    raw = _read_block_chunk(api, block, start_obj, rel, read_len)
                    if not raw:
                        break
                    chunk_hits = arm64_imm.scan_buffer_arm64_immediates(
                        raw,
                        buf_start=0,
                        buf_end=len(raw),
                        base_address=start_val + rel,
                        address_template=start_text,
                        target=target,
                        window=window,
                        needles=needles,
                    )
                    cutoff = start_val + rel + step_len
                    all_hits.extend(hit for hit in chunk_hits if hit.start_offset < cutoff)
                    rel += step_len
        elif mirror is not None:
            all_hits = arm64_imm.scan_mirror_arm64_immediates(mirror, target, window=window) or []

        all_hits.sort(key=lambda item: item.start_offset)
        total = len(all_hits)
        page_hits = all_hits[offset : offset + limit]
        page_functions = _resolve_page_functions_normal(program_id, api, program, page_hits)
        return {
            "value": hex(target),
            "matches": [
                {
                    "address": hit.address,
                    "end_address": hit.end_address,
                    "register": hit.register,
                    "instructions": list(hit.instructions),
                    "function": fn_name,
                }
                for hit, fn_name in zip(page_hits, page_functions, strict=True)
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def memory_search_constant(
        program_id: str,
        value: str | int,
        limit: int = 50,
        offset: int = 0,
        window: int = 8,
        include_immediates: bool = True,
        include_literal_loads: bool = True,
        include_raw_data: bool = True,
        align: int | None = None,
    ) -> dict[str, Any]:
        return _run_constant_search(
            program_id,
            value,
            limit=limit,
            offset=offset,
            window=window,
            include_immediates=include_immediates,
            include_literal_loads=include_literal_loads,
            include_raw_data=include_raw_data,
            align=align,
            include_counts=True,
        )

    symbols_list._can_bypass_program_busy = _symbols_list_can_bypass_busy  # type: ignore[attr-defined]
    strings_list._can_bypass_program_busy = _strings_list_can_bypass_busy  # type: ignore[attr-defined]
    memory_search_immediate._can_bypass_program_busy = _memory_search_immediate_can_bypass_busy  # type: ignore[attr-defined]
    memory_search_constant._can_bypass_program_busy = _memory_search_immediate_can_bypass_busy  # type: ignore[attr-defined]

    definitions = (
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
    )
    for definition in definitions:
        registry.register(definition)
