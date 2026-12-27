"""搜索、分析和分类写入工具。"""
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Callable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers as profiles, decompile_cache, memory_cache, search_index
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from ._address import (
    classify_memory_address,
    parse_address as _address,
    raise_uncontained_address_error,
)
from .navigation import ToolInputError, _parse_addr_offset, unsigned_bytes

_DEFAULT_MEMORY_SEARCH_SCAN_LIMIT = 64 * 1024 * 1024
_MEMORY_SEARCH_SCAN_LIMIT = _DEFAULT_MEMORY_SEARCH_SCAN_LIMIT
_MEMORY_SEARCH_MIRROR_SCAN_LIMIT = 512 * 1024 * 1024
_MEMORY_SEARCH_CHUNK_SIZE = 1024 * 1024
_MEMORY_CACHE_MAX_TOTAL_BYTES = 1024 * 1024 * 1024
_MEMORY_CACHE_READ_CHUNK = 4 * 1024 * 1024
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)

def _compare_address(left: Any, right: Any) -> int:
    return int(left.compareTo(right)) if hasattr(left, "compareTo") else int(str(left), 16) - int(str(right), 16)

def _address_offset(address: Any, base: Any) -> int:
    return int(address.subtract(base)) if hasattr(address, "subtract") else int(str(address), 16) - int(str(base), 16)

def _parse_data_type(manager: Any, text: str) -> Any:
    from ghidra.util.data import DataTypeParser
    from ghidra.util.data.DataTypeParser import AllowedDataTypes
    try:
        return DataTypeParser(manager, manager, None, AllowedDataTypes.ALL).parse(text)
    except Exception as error:
        raise ToolInputError(f"数据类型不存在或无法解析：{text}") from error

def _data_type(program: Any, path: str) -> Any:
    manager = program.getDataTypeManager()
    value = manager.getDataType(path)
    if value is None:
        value = _parse_data_type(manager, path)
    if value is None:
        raise ToolInputError(f"数据类型不存在：{path}")
    return value

def _data_type_json(v: Any) -> dict[str, object]:
    return {"name": str(v.getName()), "path": str(v.getPathName()), "length": int(v.getLength()), "description": str(v.getDescription())}

def _effective_mirror_scan_limit() -> int:
    if _MEMORY_SEARCH_SCAN_LIMIT != _DEFAULT_MEMORY_SEARCH_SCAN_LIMIT:
        return _MEMORY_SEARCH_SCAN_LIMIT
    return max(_MEMORY_SEARCH_SCAN_LIMIT, _MEMORY_SEARCH_MIRROR_SCAN_LIMIT)


def _search_result(
    matches: list[str], *, bytes_scanned: int, truncated: bool, truncated_reason: str | None,
    scan_limit: int, total_bytes: int, next_address: str | None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "matches": matches,
        "bytes_scanned": bytes_scanned,
        "truncated": truncated,
        "truncated_reason": truncated_reason,
        "scan_limit_bytes": scan_limit,
        "total_bytes": total_bytes,
        "next_address": next_address,
        "next_start_address": next_address,
    }
    if truncated and truncated_reason == "scan_limit":
        payload["scan_truncated"] = True
        payload["incomplete"] = True
        payload["resume_start_address"] = next_address
    return payload

def _resolve_hits_from_index(db_path: Any, matches: list[str]) -> list[tuple[str | None, str | None]]:
    try:
        conn = search_index._get_ro_connection(db_path)
    except Exception:
        return [(None, None)] * len(matches)
    max_dist = getattr(search_index, "_DEFAULT_MAX_FUNCTION_DISTANCE", 0x100000)
    out: list[tuple[str | None, str | None]] = []
    for addr_text in matches:
        key_info = search_index._candidate_entry_keys(addr_text, None)
        if key_info is None:
            out.append((None, None))
            continue
        space, target_off, candidates = key_info
        space_lower = space.lower()
        best_name: str | None = None
        best_ep: str | None = None
        best_dist: int | None = None
        for cand in candidates:
            try:
                sql = (
                    "SELECT entry_point, name FROM functions WHERE external = 0 AND entry_point >= ? AND entry_point <= ? ORDER BY entry_point DESC LIMIT 1"
                    if space else
                    "SELECT entry_point, name FROM functions WHERE external = 0 AND entry_point <= ? ORDER BY entry_point DESC LIMIT 1"
                )
                row = conn.execute(sql, (space, cand) if space else (cand,)).fetchone()
            except Exception:
                row = None
            if row is None or (parsed := search_index._parse_entry_address(str(row[0]))) is None:
                continue
            row_space, row_off = parsed
            dist = target_off - row_off
            if row_space.lower() == space_lower and 0 <= dist <= max_dist and (best_dist is None or dist < best_dist):
                best_dist, best_ep, best_name = dist, str(row[0]), str(row[1])
                if dist == 0:
                    break
        out.append((best_name, best_ep))
    return out

def _resolve_functions_for_addresses(
    matches: list[str], workspace: Any, program_id: str, api: Any | None = None
) -> list[tuple[str | None, str | None]]:
    if not matches:
        return []
    resolved: list[tuple[str | None, str | None]] = [(None, None)] * len(matches)
    if api is not None:
        get_fn = getattr(api, "getFunctionContaining", None)
        if not callable(get_fn):
            prog = gp() if callable(gp := getattr(api, "getCurrentProgram", None)) else None
            fm = gfm() if prog is not None and callable(gfm := getattr(prog, "getFunctionManager", None)) else None
            get_fn = getattr(fm, "getFunctionContaining", None) if fm is not None else None
        to_addr = getattr(api, "toAddr", None)
        if callable(get_fn) and callable(to_addr):
            for idx, addr_text in enumerate(matches):
                try:
                    a = to_addr(addr_text)
                    fn = get_fn(a) if a is not None else None
                except Exception:
                    fn = None
                if fn is not None:
                    resolved[idx] = (
                        str(gn()) if callable(gn := getattr(fn, "getName", None)) else None,
                        str(ge()) if callable(ge := getattr(fn, "getEntryPoint", None)) else None,
                    )
    missing = [i for i, (n, e) in enumerate(resolved) if n is None or e is None]
    if missing and (db_path := search_index.existing_ready_index(workspace, program_id, domain="functions")) is not None:
        for i, (fn_name, fn_ep) in zip(missing, _resolve_hits_from_index(db_path, [matches[i] for i in missing])):
            cn, ce = resolved[i]
            resolved[i] = (cn or fn_name, ce or fn_ep)
    missing = [i for i, (n, e) in enumerate(resolved) if n is None or e is None]
    if missing and callable(load_seed := getattr(workspace, "load_seed_catalog", None)):
        try:
            cat = load_seed(program_id)
        except Exception:
            cat = None
        if cat is not None and callable(getattr(cat, "lookup_enclosing", None)):
            for i in missing:
                if (off := _parse_addr_offset(matches[i])) is not None and (seed := cat.lookup_enclosing(off)) is not None:
                    cn, ce = resolved[i]
                    resolved[i] = (cn or (seed.name or f"sub_{seed.entry:x}"), ce or f"0x{seed.entry:x}")
    return resolved

def _enrich_memory_search_result(payload: dict[str, object], workspace: Any, program_id: str, api: Any | None = None) -> dict[str, object]:
    next_addr = payload.get("next_address")
    res: dict[str, object] = {**payload, "next_start_address": next_addr}
    if res.get("truncated") is True and res.get("truncated_reason") == "scan_limit":
        res["scan_truncated"] = True
        res["incomplete"] = True
        res["resume_start_address"] = next_addr
    raw = res.get("matches")
    if not isinstance(raw, list) or not raw:
        res["hits"] = []
        return res
    matches = [str(m) for m in raw]
    res["hits"] = [
        {"address": a, "function": n, "entry_point": ep}
        for a, (n, ep) in zip(matches, _resolve_functions_for_addresses(matches, workspace, program_id, api=api))
    ]
    return res

def enrich_immediate_search_result(payload: dict[str, Any], workspace: Any, program_id: str, api: Any | None = None) -> dict[str, Any]:
    raw = payload.get("matches")
    if not isinstance(raw, list) or not raw:
        return payload
    need = [
        (i, it["address"])
        for i, it in enumerate(raw)
        if isinstance(it, dict) and isinstance(it.get("address"), str) and it["address"]
        and (it.get("function") is None or it.get("entry_point") is None)
    ]
    if not need:
        return payload
    pairs = _resolve_functions_for_addresses([a for _, a in need], workspace, program_id, api=api)
    enriched = list(raw)
    for (i, _), (fn_name, ep) in zip(need, pairs):
        it = dict(enriched[i])
        it["function"] = fn_name if it.get("function") is None else it["function"]
        it["entry_point"] = ep if it.get("entry_point") is None else it["entry_point"]
        enriched[i] = it
    return {**payload, "matches": enriched}

def _matches_alignment(addr: Any, align: int | None) -> bool:
    if align is None or align <= 1:
        return True
    off = _parse_addr_offset(addr)
    return off is not None and (off % align) == 0

def _search_mirror_bounded(
    mirror: Any,
    compiled: memory_cache.BytePattern,
    *,
    start_address: str | None,
    end_address: str | None,
    max_results: int,
    scan_limit: int,
    align: int | None,
) -> dict[str, object] | None:
    with memory_cache._lease_mapping(mirror) as mm:
        if mm is None:
            return None
        start_space, start_val = "", None
        if start_address is not None:
            if (parsed_start := memory_cache._parse_address_with_space(start_address)) is None:
                return None
            start_space, start_val = parsed_start
        end_space, end_val = "", None
        if end_address is not None:
            if (parsed_end := memory_cache._parse_address_with_space(end_address)) is None:
                return None
            end_space, end_val = parsed_end
        if start_space and end_space and start_space != end_space:
            raise ToolInputError("start_address 与 end_address 必须位于同一地址空间")
        if start_val is not None and end_val is not None and start_val > end_val:
            raise ToolInputError("start_address 不得大于 end_address")
        range_blocks: list[tuple[int, int, int, Any]] = []
        if end_val is not None:
            want_space = start_space or end_space
            for blk in mirror.blocks:
                if want_space and memory_cache._effective_space(blk) != want_space:
                    continue
                if (s_val := memory_cache._parse_hex_address(blk.start_text)) is None:
                    return None
                b_end = s_val + blk.size - 1
                if start_val is not None and start_val > b_end:
                    continue
                if end_val < s_val:
                    continue
                off_start = max(0, start_val - s_val) if start_val is not None else 0
                eff_size = min(blk.size, (end_val - s_val) + 1)
                if off_start < eff_size:
                    range_blocks.append((s_val, off_start, eff_size, blk))
        else:
            started = start_val is None
            for blk in mirror.blocks:
                if (s_val := memory_cache._parse_hex_address(blk.start_text)) is None:
                    return None
                if not started:
                    if start_space and memory_cache._effective_space(blk) != start_space:
                        continue
                    b_end = s_val + blk.size - 1
                    if start_val is not None and start_val > b_end:
                        continue
                    started = True
                    off_start = max(0, start_val - s_val) if start_val is not None else 0
                else:
                    off_start = 0
                if off_start < blk.size:
                    range_blocks.append((s_val, off_start, blk.size, blk))

        results: list[str] = []
        scanned = 0
        total_bytes = int(getattr(mirror, "total_bytes", 0))
        pat_len = compiled.length
        for idx, (blk_start, offset, eff_size, meta) in enumerate(range_blocks):
            if (rem := scan_limit - scanned) <= 0:
                return _search_result(
                    results,
                    bytes_scanned=scanned,
                    truncated=True,
                    truncated_reason="scan_limit",
                    scan_limit=scan_limit,
                    total_bytes=total_bytes,
                    next_address=memory_cache._format_hex_address(blk_start + offset, meta.start_text),
                )
            win_len = min(eff_size - offset, rem)
            win_end = offset + win_len
            base_off = meta.file_offset
            for found_file in memory_cache.iter_byte_pattern_matches(
                mm, compiled, base_off + offset, base_off + win_end
            ):
                found = found_file - base_off
                hit_val = blk_start + found
                if _matches_alignment(hit_val, align):
                    results.append(memory_cache._format_hex_address(hit_val, meta.start_text))
                    if len(results) >= max_results:
                        if found + 1 < eff_size:
                            nxt: str | None = memory_cache._format_hex_address(blk_start + found + 1, meta.start_text)
                        elif idx + 1 < len(range_blocks):
                            ns, noff, _, nmeta = range_blocks[idx + 1]
                            nxt = memory_cache._format_hex_address(ns + noff, nmeta.start_text)
                        else:
                            nxt = None
                        return _search_result(
                            results,
                            bytes_scanned=scanned + min(win_len, max(0, found + 1 - offset)),
                            truncated=nxt is not None,
                            truncated_reason="max_results" if nxt is not None else None,
                            scan_limit=scan_limit,
                            total_bytes=total_bytes,
                            next_address=nxt,
                        )
            scanned += win_len
            if win_end < eff_size:
                resume = max(offset, win_end - max(0, pat_len - 1)) if win_end > offset else win_end
                return _search_result(
                    results,
                    bytes_scanned=scanned,
                    truncated=True,
                    truncated_reason="scan_limit",
                    scan_limit=scan_limit,
                    total_bytes=total_bytes,
                    next_address=memory_cache._format_hex_address(blk_start + resume, meta.start_text),
                )
            if scanned >= scan_limit and idx + 1 < len(range_blocks):
                ns, noff, _, nmeta = range_blocks[idx + 1]
                return _search_result(
                    results,
                    bytes_scanned=scanned,
                    truncated=True,
                    truncated_reason="scan_limit",
                    scan_limit=scan_limit,
                    total_bytes=total_bytes,
                    next_address=memory_cache._format_hex_address(ns + noff, nmeta.start_text),
                )
        return _search_result(
            results,
            bytes_scanned=scanned,
            truncated=False,
            truncated_reason=None,
            scan_limit=scan_limit,
            total_bytes=total_bytes,
            next_address=None,
        )


def _search_mirror_aligned(
    mirror: Any, compiled: memory_cache.BytePattern, *,
    start_address: str | None, end_address: str | None = None, max_results: int, scan_limit: int, align: int | None,
) -> dict[str, object] | None:
    if end_address is not None or (align is not None and align > 1):
        return _search_mirror_bounded(
            mirror,
            compiled,
            start_address=start_address,
            end_address=end_address,
            max_results=max_results,
            scan_limit=scan_limit,
            align=align,
        )
    return memory_cache.search_bytes_in_mirror(
        mirror, compiled, start_address=start_address, max_results=max_results, scan_limit=scan_limit
    )

def _iter_in_buf(buf: bytes, compiled: memory_cache.BytePattern, start: int, end: int) -> Any:
    return memory_cache.iter_byte_pattern_matches(buf, compiled, start, end)

def _block_scan_bounds(start_addr: Any, end_addr: Any, block_start: Any, block_end: Any, size: int) -> tuple[int, int] | None:
    if start_addr is not None and _compare_address(start_addr, block_end) > 0:
        return None
    if end_addr is not None and _compare_address(end_addr, block_start) < 0:
        return None
    off = _address_offset(start_addr, block_start) if (start_addr is not None and _compare_address(start_addr, block_start) > 0) else 0
    eff_size = (_address_offset(end_addr, block_start) + 1) if (end_addr is not None and _compare_address(end_addr, block_end) < 0) else size
    return (off, eff_size) if off < eff_size else None

def register_operation_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, analysis_jobs: Any, submit_analysis: Callable[[str], object]
) -> None:
    def _save_with_options(
        program_id: str, *, preserve_search_index: bool = False, preserve_memory_mirror: bool = False,
        preserve_decompilers: bool = False, preserve_decompile_cache: bool = False,
    ) -> None:
        try:
            workspace.save(
                program_id, preserve_search_index=preserve_search_index, preserve_memory_mirror=preserve_memory_mirror,
                preserve_decompilers=preserve_decompilers, preserve_decompile_cache=preserve_decompile_cache,
            )
        except TypeError:
            workspace.save(program_id)

    def memory_search(
        program_id: str,
        hex_pattern: str | bytes | bytearray | memoryview | None = None,
        max_results: int = 100,
        start_address: str | None = None,
        align: int | None = None,
        end_address: str | None = None,
        text: str | None = None,
        ascii: str | None = None,
    ) -> dict[str, object]:
        provided_forms = sum(x is not None for x in (hex_pattern, text, ascii))
        if provided_forms == 0:
            raise ToolInputError("必须提供 hex_pattern、text 或 ascii 之一")
        if provided_forms > 1:
            raise ToolInputError("hex_pattern、text 与 ascii 互斥，请只提供其中一个")
        if text is not None or ascii is not None:
            text_arg = text if text is not None else ascii
            label = "text" if text is not None else "ascii"
            if not isinstance(text_arg, str):
                raise ToolInputError(f"{label} 必须是非空 UTF-8 字符串")
            if not text_arg:
                raise ToolInputError(f"{label} 不能为空字符串")
            hex_pattern = text_arg.encode("utf-8").hex()
        elif isinstance(hex_pattern, (bytes, bytearray)):
            hex_pattern = bytes(hex_pattern).hex()
        elif isinstance(hex_pattern, memoryview):
            hex_pattern = hex_pattern.tobytes().hex()
        elif not isinstance(hex_pattern, str):
            raise ToolInputError("hex_pattern 必须是偶数位十六进制字节（支持 ?? 通配符）")
        try:
            compiled = memory_cache.compile_hex_pattern(hex_pattern)
        except ValueError as error:
            reason = str(error)
            if reason == "pattern_length":
                raise ToolInputError("十六进制模式长度必须在 1 到 4096 字节之间") from error
            if reason == "all_wildcards":
                raise ToolInputError("hex_pattern 不能全为 ?? 通配符，至少需要包含 1 个固定字节") from error
            if reason == "partial_wildcard":
                raise ToolInputError("hex_pattern 必须是偶数位十六进制字节，通配符仅支持完整字节 ??") from error
            raise ToolInputError("hex_pattern 必须是偶数位十六进制字节（支持 ?? 通配符）") from error
        if not 1 <= max_results <= 1000:
            raise ToolInputError("max_results 必须在 1 到 1000 之间")
        if align is not None and (isinstance(align, bool) or not isinstance(align, int) or not 1 <= align <= 4096):
            raise ToolInputError("align 必须是 1 到 4096 之间的整数")

        norm_start: str | None = None
        if start_address is not None:
            if isinstance(start_address, bool):
                raise ToolInputError("start_address 必须是有效的十六进制地址或符号")
            if isinstance(start_address, int):
                if start_address < 0:
                    raise ToolInputError("start_address 不能为负数")
                norm_start = f"0x{start_address:x}"
            elif isinstance(start_address, str) and start_address.strip():
                norm_start = start_address.strip()
            else:
                raise ToolInputError("start_address 必须是有效的十六进制地址或符号")

        norm_end: str | None = None
        if end_address is not None:
            if isinstance(end_address, bool):
                raise ToolInputError("end_address 必须是有效的十六进制地址或符号")
            if isinstance(end_address, int):
                if end_address < 0:
                    raise ToolInputError("end_address 不能为负数")
                norm_end = f"0x{end_address:x}"
            elif isinstance(end_address, str) and end_address.strip():
                norm_end = end_address.strip()
            else:
                raise ToolInputError("end_address 必须是有效的十六进制地址或符号")

        pat_len = compiled.length
        scan_limit = _MEMORY_SEARCH_SCAN_LIMIT
        mirror_scan_limit = _effective_mirror_scan_limit()
        em_fn = getattr(workspace, "get_existing_memory_mirror", None)
        if callable(em_fn) and (em := em_fn(program_id)) is not None:
            if (
                fast := _search_mirror_aligned(
                    em,
                    compiled,
                    start_address=norm_start,
                    end_address=norm_end,
                    max_results=max_results,
                    scan_limit=mirror_scan_limit,
                    align=align,
                )
            ) is not None:
                return _enrich_memory_search_result(fast, workspace, program_id)
        from ..server import in_busy_bypass
        if in_busy_bypass():
            raise ProgramBusyError(f"program_busy：程序 {program_id} 正在分析且内存镜像不可用或无法在镜像中完成检索；请等待分析完成后重试")

        api = workspace.get(program_id)
        try:
            start_addr = _address(api, norm_start) if norm_start is not None else None
        except ToolInputError as err:
            raise ToolInputError("start_address 无法解析为有效地址") from err
        try:
            end_addr = _address(api, norm_end) if norm_end is not None else None
        except ToolInputError as err:
            raise ToolInputError("end_address 无法解析为有效地址") from err
        if start_addr is not None and end_addr is not None and _compare_address(start_addr, end_addr) > 0:
            raise ToolInputError("start_address 不得大于 end_address")

        resolved_start_str = str(start_addr) if start_addr is not None else None
        resolved_end_str = str(end_addr) if end_addr is not None else None
        blocks = [b for b in api.getCurrentProgram().getMemory().getBlocks() if b.isInitialized() and int(b.getSize()) > 0]
        total_bytes = sum(int(b.getSize()) for b in blocks)
        mg = getattr(workspace, "get_memory_mirror", None)
        if callable(mg) and (mirror := mg(program_id, api, blocks, unsigned_bytes)) is not None:
            if (
                mr := _search_mirror_aligned(
                    mirror,
                    compiled,
                    start_address=resolved_start_str,
                    end_address=resolved_end_str,
                    max_results=max_results,
                    scan_limit=mirror_scan_limit,
                    align=align,
                )
            ) is not None:
                return _enrich_memory_search_result(mr, workspace, program_id, api=api)

        results: list[str] = []
        scanned, chunk_size = 0, _MEMORY_SEARCH_CHUNK_SIZE

        def _finish(bs: int, trunc: bool, reason: str | None, na: str | None) -> dict[str, object]:
            return _enrich_memory_search_result(
                _search_result(results, bytes_scanned=bs, truncated=trunc, truncated_reason=reason, scan_limit=scan_limit, total_bytes=total_bytes, next_address=na),
                workspace, program_id, api=api,
            )

        def _max_reply(bstart: Any, next_blk: Any | None, eff_size: int, found_abs: int, so_far: int) -> dict[str, object]:
            na = str(bstart.add(found_abs + 1)) if found_abs + 1 < eff_size else (str(next_blk) if next_blk is not None else None)
            return _finish(so_far, na is not None, "max_results" if na is not None else None, na)

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader) and total_bytes <= _MEMORY_CACHE_MAX_TOTAL_BYTES:
            def _load_blocks() -> tuple[tuple[Any, Any, int, bytes], ...]:
                loaded = []
                for blk in blocks:
                    bsz, bs = int(blk.getSize()), blk.getStart()
                    raw = (
                        unsigned_bytes(api.getBytes(bs, bsz))
                        if bsz <= _MEMORY_CACHE_READ_CHUNK
                        else b"".join(unsigned_bytes(api.getBytes(bs.add(p), min(_MEMORY_CACHE_READ_CHUNK, bsz - p))) for p in range(0, bsz, _MEMORY_CACHE_READ_CHUNK))
                    )
                    loaded.append((bs, bs.add(bsz - 1), bsz, raw))
                return tuple(loaded)

            cached_blocks = cached_loader(program_id, "memory_blocks_bytes", _load_blocks)
            active_cached = []
            for bstart, bend, size, data in cached_blocks:
                if (bounds := _block_scan_bounds(start_addr, end_addr, bstart, bend, size)) is not None:
                    active_cached.append((bstart, bounds[0], bounds[1], data))
            for idx, (bstart, off, eff_size, data) in enumerate(active_cached):
                if (rem := scan_limit - scanned) <= 0:
                    return _finish(scanned, True, "scan_limit", str(bstart.add(off)))
                wlen = min(eff_size - off, rem)
                wend = off + wlen
                next_blk = active_cached[idx + 1][0].add(active_cached[idx + 1][1]) if idx + 1 < len(active_cached) else None
                for found in _iter_in_buf(data, compiled, off, wend):
                    ha = bstart.add(found)
                    if _matches_alignment(ha, align):
                        results.append(str(ha))
                        if len(results) >= max_results:
                            return _max_reply(bstart, next_blk, eff_size, found, scanned + min(wlen, max(0, found + 1 - off)))
                scanned += wlen
                if wend < eff_size:
                    resume = max(off, wend - max(0, pat_len - 1)) if wend > off else wend
                    return _finish(scanned, True, "scan_limit", str(bstart.add(resume)))
                if scanned >= scan_limit and next_blk is not None:
                    return _finish(scanned, True, "scan_limit", str(next_blk))
            return _finish(scanned, False, None, None)

        active_blocks = []
        for block in blocks:
            size, bstart = int(block.getSize()), block.getStart()
            if (bounds := _block_scan_bounds(start_addr, end_addr, bstart, bstart.add(size - 1), size)) is not None:
                active_blocks.append((bstart, bounds[0], bounds[1]))

        for idx, (bstart, off, eff_size) in enumerate(active_blocks):
            next_blk = active_blocks[idx + 1][0].add(active_blocks[idx + 1][1]) if idx + 1 < len(active_blocks) else None
            init_off, carry = off, b""
            while off < eff_size:
                if scanned >= scan_limit:
                    resume = max(init_off, off - max(0, pat_len - 1)) if off > init_off else off
                    return _finish(scanned, True, "scan_limit", str(bstart.add(resume)))
                length = min(chunk_size, eff_size - off, scan_limit - scanned)
                data = carry + unsigned_bytes(api.getBytes(bstart.add(off), length))
                for found in _iter_in_buf(data, compiled, 0, len(data)):
                    abs_pos = off - len(carry) + found
                    ha = bstart.add(abs_pos)
                    if _matches_alignment(ha, align):
                        results.append(str(ha))
                        if len(results) >= max_results:
                            return _max_reply(bstart, next_blk, eff_size, abs_pos, scanned + min(length, max(0, abs_pos + 1 - off)))
                carry = data[-(pat_len - 1) :] if pat_len > 1 else b""
                off += length
                scanned += length
            if scanned >= scan_limit and next_blk is not None:
                return _finish(scanned, True, "scan_limit", str(next_blk))
        return _finish(scanned, False, None, None)

    def _memory_search_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        return isinstance(pid, str) and callable(checker) and bool(checker(pid))

    memory_search._can_bypass_program_busy = _memory_search_can_bypass_busy  # type: ignore[attr-defined]

    def analysis_start(
        program_id: str, profile: Literal["turbo", "fast", "full"] = "fast", analyzers: dict[str, bool] | None = None
    ) -> dict[str, str | None]:
        from ..server import current_ghidra_executor, current_program_locks

        traits = None
        known: list[str] | None = None
        has_active = getattr(analysis_jobs, "has_active_for", None)
        if not (callable(has_active) and has_active(program_id)):
            locks = (
                getattr(workspace, "_program_locks", None)
                or getattr(workspace, "_eviction_program_locks", None)
                or current_program_locks()
            )
            executor = getattr(workspace, "_tool_executor", None) or current_ghidra_executor()
            reuse_read = locks is not None and (
                (callable(has_turn := getattr(locks, "has_current_thread_turn", None)) and bool(has_turn(program_id, is_read=True)))
                or (callable(can_reuse := getattr(locks, "can_reuse_delegated_turn", None)) and bool(can_reuse(program_id, is_read=True)))
            )
            lock_ctx = (
                nullcontext()
                if (locks is None or reuse_read or not callable(hold_read := getattr(locks, "hold_read", None)))
                else hold_read(program_id)
            )

            def _preflight() -> tuple[Any, list[str] | None]:
                delegated = (
                    locks.delegated_turn(program_id, is_read=True)
                    if (locks is not None and not reuse_read and hasattr(locks, "delegated_turn"))
                    else nullcontext()
                )
                with delegated:
                    local_traits = None
                    cfn, gfn = getattr(workspace, "contains", None), getattr(workspace, "get", None)
                    if callable(gfn) and (not callable(cfn) or cfn(program_id)):
                        try:
                            api = gfn(program_id)
                            cp = gp() if callable(gp := getattr(api, "getCurrentProgram", None)) else None
                            if cp is not None:
                                local_traits = profiles.detect_program_traits(cp)
                        except Exception:
                            local_traits = None
                    local_known: list[str] | None = None
                    if analyzers:
                        local_known = workspace.analyzer_names(program_id)
                    elif callable(nf := getattr(workspace, "analyzer_names", None)):
                        try:
                            local_known = list(nf(program_id)) or None
                        except Exception:
                            local_known = None
                    return local_traits, local_known

            with lock_ctx:
                if executor is not None and not (callable(iw := getattr(executor, "in_worker_thread", None)) and iw()):
                    if callable(run_sync := getattr(executor, "run_sync", None)):
                        traits, known = run_sync(_preflight)
                    elif callable(sub := getattr(executor, "submit", None)):
                        traits, known = sub(_preflight).result()
                    else:
                        traits, known = _preflight()
                else:
                    traits, known = _preflight()
        try:
            plan = profiles.plan_for_profile(profile, analyzers, known, traits=traits)
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        return analysis_jobs.create_and_submit(program_id, submit_analysis, plan)

    def analysis_status(analysis_job_id: str | None = None, program_id: str | None = None) -> dict[str, Any]:
        if analysis_job_id is not None and str(analysis_job_id).strip():
            return analysis_jobs.status(str(analysis_job_id))
        if callable(lf := getattr(analysis_jobs, "list_status", None)):
            jobs = lf(program_id=program_id)
            return {"active_job": next((j for j in jobs if j.get("status") in {"queued", "running", "cancelling"}), None), "jobs": jobs}
        raise ToolInputError("analysis_job_id 不得为空")

    def analyzers_list(program_id: str) -> list[dict[str, object]]:
        return workspace.analyzer_catalog(program_id)

    def analyzer_run(
        program_id: str, analyzer: str, addresses: list[str] | None = None, timeout_seconds: int = 300
    ) -> dict[str, object]:
        if not 1 <= timeout_seconds <= 3600:
            raise ToolInputError("timeout_seconds 必须在 1 到 3600 之间")
        try:
            known = workspace.analyzer_names(program_id)
            profiles.require_analyzer(analyzer, known)
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        if addresses is None:
            plan = profiles.plan_for_analyzer(analyzer, known)
            try:
                job = analysis_jobs.create_and_submit(program_id, submit_analysis, plan, timeout_seconds=timeout_seconds)
            except TypeError:
                job = analysis_jobs.create_and_submit(program_id, submit_analysis, plan)
            return {"mode": "program", **job}
        if not 1 <= len(addresses) <= 500:
            raise ToolInputError("addresses 必须包含 1 到 500 个函数内地址")
        api, functions = workspace.get(program_id), {}
        get_prog = getattr(api, "getCurrentProgram", None)
        program = get_prog() if callable(get_prog) else None
        for text in addresses:
            resolved_addr = _address(api, text)
            fn = api.getFunctionContaining(resolved_addr)
            if fn is None:
                mem_info = classify_memory_address(program, resolved_addr) if program is not None else None
                raise_uncontained_address_error(mem_info)
            functions[str(fn.getEntryPoint())] = fn
        try:
            outcome = workspace.run_analyzer(program_id, analyzer, list(functions.values()), timeout_seconds=timeout_seconds)
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        return {"mode": "functions", **outcome}

    def analysis_cancel(analysis_job_id: str | None = None, force: bool = False) -> dict[str, str | None]:
        if not isinstance(analysis_job_id, str) or not analysis_job_id.strip():
            raise ToolInputError("analysis_cancel 缺少必填参数 analysis_job_id；请传入 args={'analysis_job_id': '<任务ID>'}")
        job_id = analysis_job_id.strip()
        try:
            return analysis_jobs.cancel(job_id, force=force)
        except TypeError:
            return analysis_jobs.cancel(job_id)

    def data_type_get(program_id: str, path: str) -> dict[str, object]:
        return _data_type_json(_data_type(workspace.get(program_id).getCurrentProgram(), path))

    def data_type_apply(program_id: str, address: str, path: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program, resolved, value = api.getCurrentProgram(), _address(api, address), _data_type(api.getCurrentProgram(), path)

        def _persist_data_type() -> None:
            _save_with_options(
                program_id,
                preserve_search_index=False,
                preserve_memory_mirror=True,
                preserve_decompile_cache=False,
            )
            if callable(idx_fn := getattr(workspace, "search_index_path", None)):
                idx_path = idx_fn(program_id)
                if isinstance(idx_path, Path):
                    decomp_path = decompile_cache.decompile_cache_path(idx_path)
                    try:
                        had_db = (
                            decomp_path.exists()
                            or decomp_path.is_symlink()
                            or Path(f"{decomp_path}-wal").exists()
                            or Path(f"{decomp_path}-shm").exists()
                        )
                    except OSError:
                        had_db = True
                    if not decompile_cache.invalidate_decompile_cache(decomp_path) and had_db:
                        if not decompile_cache.quarantine_decompile_cache(decomp_path):
                            raise RuntimeError(
                                f"无法失效或隔离程序的磁盘反编译缓存：{program_id}"
                            )

        with program_transaction(program, "Apply data type", persist=_persist_data_type):
            data = program.getListing().createData(resolved, value)
        search_index.bump_program_generation(program_id)
        return {"address": str(data.getAddress()), "length": int(data.getLength()), "data_type": str(data.getDataType())}

    def function_tag_update(program_id: str, address: str, action: str, name: str) -> dict[str, object]:
        if action not in {"add", "remove"}:
            raise ToolInputError("action 必须是 add 或 remove")
        normalized = name.strip()
        if not normalized:
            raise ToolInputError("name 不得为空")
        api = workspace.get(program_id)
        resolved_addr = _address(api, address)
        fn = api.getFunctionContaining(resolved_addr)
        if fn is None:
            raise_uncontained_address_error(
                classify_memory_address(api.getCurrentProgram(), resolved_addr)
            )
        with program_transaction(
            api.getCurrentProgram(), "Update function tag",
            persist=lambda: _save_with_options(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True, preserve_decompile_cache=True),
        ):
            fn.addTag(normalized) if action == "add" else fn.removeTag(normalized)
        tags = sorted(fn.getTags(), key=lambda t: str(t.getName()))
        return {"tags": [{"name": str(t.getName()), "comment": str(t.getComment())} for t in tags]}

    def bookmark_set(program_id: str, address: str, kind: str, category: str, comment: str | None) -> dict[str, str | None]:
        api = workspace.get(program_id)
        program, resolved = api.getCurrentProgram(), _address(api, address)
        mgr = program.getBookmarkManager()
        with program_transaction(
            program, "Set bookmark",
            persist=lambda: _save_with_options(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True, preserve_decompile_cache=True),
        ):
            if comment is None:
                if (existing := mgr.getBookmark(resolved, kind, category)) is not None:
                    mgr.removeBookmark(existing)
            else:
                mgr.setBookmark(resolved, kind, category, comment)
        return {"address": str(resolved), "type": kind, "category": category, "comment": comment}

    for name, summary, io, when, fn, kw in (
        ("memory_search", "在已初始化内存中搜索字节模式（支持精确字节、?? 通配符与 text/ascii 字符串自动 UTF-8 编码）。", "输入程序会话、hex_pattern（或互斥的 text/ascii 字符串）、max_results、可选 start_address、end_address 与 align；优先使用 mmap MemoryMirror 快速扫描，返回 matches/hits、bytes_scanned、truncated、next_address（达到 scan_limit 时显式返回 scan_truncated=True、incomplete=True 与 resume_start_address）；只读。", "按机器码、字符串、常量或签名定位地址；支持 start_address/end_address 限定范围，大程序截断时用 resume_start_address 续扫。", memory_search, {"contract_version": 2}),
        ("analysis_start", "为已打开程序启动持久化异步自动分析。", "输入程序会话、profile（turbo/fast/full，默认 fast）与可选 analyzers；快速返回任务状态字段；异步运行。", "补分析、重分析或从 fast 升级到 full 时调用；随后用 analysis_status 轮询。", analysis_start, {"contract_version": 3, "execution_lane": "control"}),
        ("analysis_status", "读取持久化异步分析任务状态。", "输入可选 analysis_job_id 或 program_id；返回安全状态字段、progress 与 log_tail；只读且不进 Ghidra worker。", "program_open(analyze=true) 或 analysis_start 后轮询状态。", analysis_status, {"contract_version": 3, "execution_lane": "control"}),
        ("analysis_cancel", "协作式取消持久化异步分析任务。", "输入 analysis_job_id 与可选 force；返回取消后的任务状态字段。", "不再需要分析或准备关闭程序时调用。", analysis_cancel, {"contract_version": 2, "execution_lane": "control"}),
        ("data_type_get", "按完整路径读取一个数据类型。", "输入程序会话和类型路径；返回名称、路径、长度与说明；只读。", "应用类型前核对精确定义。", data_type_get, {}),
        ("data_type_apply", "在指定地址创建现有数据类型定义。", "输入程序会话、地址和完整类型路径；返回创建的数据定义；事务失败自动回滚。", "已确认地址与类型且无冲突定义时调用。", data_type_apply, {}),
        ("function_tag_update", "精确添加或移除函数标签。", "输入程序会话、函数内地址、add/remove 和完整标签名；返回更新后标签；事务失败自动回滚。", "维护函数分类时调用。", function_tag_update, {}),
        ("bookmark_set", "设置或删除指定地址的书签。", "输入程序会话、地址、类型、分类和注释；comment 为 null 时删除；事务失败自动回滚。", "记录待办或审查锚点时调用。", bookmark_set, {}),
        ("analyzers_list", "列出程序可用的 Ghidra 自动分析器。", "输入程序会话；返回每个分析器的精确名称、启用状态与说明；只读。", "调用 analysis_start/analyzer_run 前查询精确名称。", analyzers_list, {"annotations": _READ_ONLY}),
        ("analyzer_run", "在函数范围或整个程序上只运行一个 Ghidra 分析器。", "输入程序会话、analyzer 精确名称、可选 1..500 个 addresses 与 timeout_seconds；同步作用于函数或异步提交整程序任务。", "按需补跑单个分析器或批量解析一组函数的 ObjC 消息。", analyzer_run, {"annotations": _WRITE_IDEMPOTENT}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, **kw))
