"""搜索、分析和分类写入工具。"""

from typing import Any, Callable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers as profiles, memory_cache, search_index
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..transaction import program_transaction
from .navigation import ToolInputError, _parse_addr_offset, unsigned_bytes


_MEMORY_SEARCH_SCAN_LIMIT = 64 * 1024 * 1024
_MEMORY_SEARCH_CHUNK_SIZE = 1024 * 1024
_MEMORY_CACHE_MAX_TOTAL_BYTES = 1024 * 1024 * 1024
_MEMORY_CACHE_READ_CHUNK = 4 * 1024 * 1024


def _compare_address(left: Any, right: Any) -> int:
    if hasattr(left, "compareTo"):
        return int(left.compareTo(right))
    return int(str(left), 16) - int(str(right), 16)


def _address_offset(address: Any, base: Any) -> int:
    if hasattr(address, "subtract"):
        return int(address.subtract(base))
    return int(str(address), 16) - int(str(base), 16)


def _address(api: Any, value: str) -> Any:
    resolved = api.toAddr(value)
    if resolved is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return resolved


def _parse_data_type(manager: Any, text: str) -> Any:
    from ghidra.util.data import DataTypeParser
    from ghidra.util.data.DataTypeParser import AllowedDataTypes

    try:
        return DataTypeParser(manager, manager, None, AllowedDataTypes.ALL).parse(text)
    except Exception as error:
        raise ToolInputError(f"数据类型不存在或无法解析：{text}") from error


def _data_type(program: Any, path: str) -> Any:
    """按完整路径解析，否则按 `int`、`char *`、`MyStruct[4]` 这类类型表达式解析。"""
    manager = program.getDataTypeManager()
    value = manager.getDataType(path)
    if value is None:
        value = _parse_data_type(manager, path)
    if value is None:
        raise ToolInputError(f"数据类型不存在：{path}")
    return value


def _data_type_json(value: Any) -> dict[str, object]:
    return {
        "name": str(value.getName()),
        "path": str(value.getPathName()),
        "length": int(value.getLength()),
        "description": str(value.getDescription()),
    }


def _search_result(
    matches: list[str],
    *,
    bytes_scanned: int,
    truncated: bool,
    truncated_reason: str | None,
    scan_limit: int,
    total_bytes: int,
    next_address: str | None,
) -> dict[str, object]:
    return {
        "matches": matches,
        "bytes_scanned": bytes_scanned,
        "truncated": truncated,
        "truncated_reason": truncated_reason,
        "scan_limit_bytes": scan_limit,
        "total_bytes": total_bytes,
        "next_address": next_address,
        "next_start_address": next_address,
    }


def _resolve_hits_from_index(
    db_path: Any,
    matches: list[str],
) -> list[tuple[str | None, str | None]]:
    out: list[tuple[str | None, str | None]] = []
    try:
        conn = search_index._get_ro_connection(db_path)
    except Exception:
        return [(None, None)] * len(matches)
    max_dist = getattr(search_index, "_DEFAULT_MAX_FUNCTION_DISTANCE", 0x100000)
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
                if space:
                    row = conn.execute(
                        "SELECT entry_point, name FROM functions "
                        "WHERE external = 0 AND entry_point >= ? AND entry_point <= ? "
                        "ORDER BY entry_point DESC LIMIT 1",
                        (space, cand),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT entry_point, name FROM functions "
                        "WHERE external = 0 AND entry_point <= ? "
                        "ORDER BY entry_point DESC LIMIT 1",
                        (cand,),
                    ).fetchone()
            except Exception:
                row = None
            if row is None:
                continue
            parsed_row = search_index._parse_entry_address(str(row[0]))
            if parsed_row is None:
                continue
            row_space, row_off = parsed_row
            if row_space.lower() != space_lower:
                continue
            dist = target_off - row_off
            if dist < 0 or dist > max_dist:
                continue
            if best_dist is None or dist < best_dist:
                best_dist = dist
                best_ep = str(row[0])
                best_name = str(row[1])
                if dist == 0:
                    break
        out.append((best_name, best_ep))
    return out


def _resolve_functions_for_addresses(
    matches: list[str],
    workspace: Any,
    program_id: str,
    api: Any | None = None,
) -> list[tuple[str | None, str | None]]:
    if not matches:
        return []

    resolved: list[tuple[str | None, str | None]] = [(None, None)] * len(matches)

    if api is not None:
        get_fn = getattr(api, "getFunctionContaining", None)
        if not callable(get_fn):
            get_prog = getattr(api, "getCurrentProgram", None)
            prog = get_prog() if callable(get_prog) else None
            get_fm = getattr(prog, "getFunctionManager", None) if prog is not None else None
            fm = get_fm() if callable(get_fm) else None
            get_fn = getattr(fm, "getFunctionContaining", None) if fm is not None else None
        to_addr = getattr(api, "toAddr", None)
        if callable(get_fn) and callable(to_addr):
            for idx, addr_text in enumerate(matches):
                try:
                    addr_obj = to_addr(addr_text)
                    fn = get_fn(addr_obj) if addr_obj is not None else None
                except Exception:
                    fn = None
                if fn is not None:
                    get_name = getattr(fn, "getName", None)
                    get_ep = getattr(fn, "getEntryPoint", None)
                    fn_name = str(get_name()) if callable(get_name) else None
                    fn_ep = str(get_ep()) if callable(get_ep) else None
                    resolved[idx] = (fn_name, fn_ep)

    missing_idxs = [
        idx for idx, (fn_name, fn_ep) in enumerate(resolved) if fn_name is None or fn_ep is None
    ]
    if missing_idxs:
        db_path = search_index.existing_ready_index(workspace, program_id, domain="functions")
        if db_path is not None:
            idx_pairs = _resolve_hits_from_index(db_path, [matches[i] for i in missing_idxs])
            for idx, (fn_name, fn_ep) in zip(missing_idxs, idx_pairs):
                cur_name, cur_ep = resolved[idx]
                resolved[idx] = (cur_name or fn_name, cur_ep or fn_ep)

    missing_idxs = [
        idx for idx, (fn_name, fn_ep) in enumerate(resolved) if fn_name is None or fn_ep is None
    ]
    if missing_idxs:
        load_seed = getattr(workspace, "load_seed_catalog", None)
        catalog = None
        if callable(load_seed):
            try:
                catalog = load_seed(program_id)
            except Exception:
                catalog = None
        if catalog is not None and callable(getattr(catalog, "lookup_enclosing", None)):
            for idx in missing_idxs:
                off = _parse_addr_offset(matches[idx])
                seed = catalog.lookup_enclosing(off) if off is not None else None
                if seed is not None:
                    cur_name, cur_ep = resolved[idx]
                    seed_name = seed.name or f"sub_{seed.entry:x}"
                    seed_ep = f"0x{seed.entry:x}"
                    resolved[idx] = (cur_name or seed_name, cur_ep or seed_ep)

    return resolved


def _enrich_memory_search_result(
    payload: dict[str, object],
    workspace: Any,
    program_id: str,
    api: Any | None = None,
) -> dict[str, object]:
    result = dict(payload)
    result["next_start_address"] = result.get("next_address")
    raw_matches = result.get("matches")
    if not isinstance(raw_matches, list) or not raw_matches:
        result["hits"] = []
        return result

    matches = [str(m) for m in raw_matches]
    resolved_pairs = _resolve_functions_for_addresses(matches, workspace, program_id, api=api)

    result["hits"] = [
        {
            "address": addr_text,
            "function": fn_name,
            "entry_point": entry_point,
        }
        for addr_text, (fn_name, entry_point) in zip(matches, resolved_pairs)
    ]
    return result


def enrich_immediate_search_result(
    payload: dict[str, Any],
    workspace: Any,
    program_id: str,
    api: Any | None = None,
) -> dict[str, Any]:
    raw_matches = payload.get("matches")
    if not isinstance(raw_matches, list) or not raw_matches:
        return payload

    need_idxs: list[int] = []
    need_addrs: list[str] = []
    for idx, item in enumerate(raw_matches):
        if not isinstance(item, dict):
            continue
        addr = item.get("address")
        if not isinstance(addr, str) or not addr:
            continue
        if item.get("function") is None or item.get("entry_point") is None:
            need_idxs.append(idx)
            need_addrs.append(addr)

    if not need_idxs:
        return payload

    resolved_pairs = _resolve_functions_for_addresses(need_addrs, workspace, program_id, api=api)
    enriched_matches = list(raw_matches)
    for idx, (fn_name, entry_point) in zip(need_idxs, resolved_pairs):
        item = dict(enriched_matches[idx])
        if item.get("function") is None:
            item["function"] = fn_name
        if item.get("entry_point") is None:
            item["entry_point"] = entry_point
        enriched_matches[idx] = item

    return {**payload, "matches": enriched_matches}


def _matches_alignment(addr: Any, align: int | None) -> bool:
    if align is None or align <= 1:
        return True
    off = _parse_addr_offset(addr)
    return off is not None and (off % align) == 0


def _search_mirror_aligned(
    mirror: Any,
    compiled: memory_cache.BytePattern,
    *,
    start_address: str | None,
    max_results: int,
    scan_limit: int,
    align: int | None,
) -> dict[str, object] | None:
    if align is None or align <= 1:
        return memory_cache.search_bytes_in_mirror(
            mirror,
            compiled,
            start_address=start_address,
            max_results=max_results,
            scan_limit=scan_limit,
        )

    aligned_matches: list[str] = []
    total_scanned = 0
    total_bytes = int(getattr(mirror, "total_bytes", 0))
    cur_start = start_address
    while total_scanned < scan_limit and len(aligned_matches) < max_results:
        remaining_scan = scan_limit - total_scanned
        batch_limit = min(1000, max(max_results - len(aligned_matches), 256))
        batch = memory_cache.search_bytes_in_mirror(
            mirror,
            compiled,
            start_address=cur_start,
            max_results=batch_limit,
            scan_limit=remaining_scan,
        )
        if batch is None:
            return None
        total_scanned += int(batch.get("bytes_scanned", 0))
        total_bytes = int(batch.get("total_bytes", total_bytes))
        raw_matches = batch.get("matches")
        matches_list = [str(m) for m in raw_matches] if isinstance(raw_matches, list) else []
        for idx, addr_text in enumerate(matches_list):
            if _matches_alignment(addr_text, align):
                aligned_matches.append(addr_text)
                if len(aligned_matches) >= max_results:
                    if idx + 1 < len(matches_list):
                        addr_off = _parse_addr_offset(addr_text)
                        next_addr: str | None = (
                            memory_cache._format_hex_address(addr_off + 1, addr_text)
                            if addr_off is not None
                            else matches_list[idx + 1]
                        )
                    else:
                        raw_next = batch.get("next_address")
                        next_addr = str(raw_next) if raw_next is not None else None
                    truncated = next_addr is not None
                    return _search_result(
                        aligned_matches,
                        bytes_scanned=min(total_scanned, scan_limit),
                        truncated=truncated,
                        truncated_reason="max_results" if truncated else None,
                        scan_limit=scan_limit,
                        total_bytes=total_bytes,
                        next_address=next_addr,
                    )
        raw_next = batch.get("next_address")
        next_cur = str(raw_next) if raw_next is not None else None
        if not batch.get("truncated") or next_cur is None:
            return _search_result(
                aligned_matches,
                bytes_scanned=min(total_scanned, scan_limit),
                truncated=False,
                truncated_reason=None,
                scan_limit=scan_limit,
                total_bytes=total_bytes,
                next_address=None,
            )
        if batch.get("truncated_reason") == "scan_limit" or total_scanned >= scan_limit:
            return _search_result(
                aligned_matches,
                bytes_scanned=min(total_scanned, scan_limit),
                truncated=True,
                truncated_reason="scan_limit",
                scan_limit=scan_limit,
                total_bytes=total_bytes,
                next_address=next_cur,
            )
        if next_cur == cur_start:
            return _search_result(
                aligned_matches,
                bytes_scanned=min(total_scanned, scan_limit),
                truncated=True,
                truncated_reason="scan_limit",
                scan_limit=scan_limit,
                total_bytes=total_bytes,
                next_address=next_cur,
            )
        cur_start = next_cur
    return _search_result(
        aligned_matches,
        bytes_scanned=min(total_scanned, scan_limit),
        truncated=False,
        truncated_reason=None,
        scan_limit=scan_limit,
        total_bytes=total_bytes,
        next_address=None,
    )


def _find_in_buf(buf: bytes, compiled: memory_cache.BytePattern, start: int, end: int) -> int:
    if compiled.exact is not None:
        return buf.find(compiled.exact, start, end)
    return memory_cache.find_byte_pattern(buf, compiled, start, end)


def _block_start_offset(start_addr: Any, block_start: Any, block_end: Any) -> int | None:
    if start_addr is None:
        return 0
    if _compare_address(start_addr, block_end) > 0:
        return None
    return _address_offset(start_addr, block_start) if _compare_address(start_addr, block_start) > 0 else 0


def register_operation_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
) -> None:
    def memory_search(
        program_id: str,
        hex_pattern: str,
        max_results: int = 100,
        start_address: str | None = None,
        align: int | None = None,
    ) -> dict[str, object]:
        try:
            compiled = memory_cache.compile_hex_pattern(hex_pattern)
        except ValueError as error:
            reason = str(error)
            if reason == "pattern_length":
                raise ToolInputError("十六进制模式长度必须在 1 到 4096 字节之间") from error
            if reason == "all_wildcards":
                raise ToolInputError(
                    "hex_pattern 不能全为 ?? 通配符，至少需要包含 1 个固定字节"
                ) from error
            if reason == "partial_wildcard":
                raise ToolInputError(
                    "hex_pattern 必须是偶数位十六进制字节，通配符仅支持完整字节 ??"
                ) from error
            raise ToolInputError("hex_pattern 必须是偶数位十六进制字节（支持 ?? 通配符）") from error
        pat_len = compiled.length
        if not 1 <= max_results <= 1000:
            raise ToolInputError("max_results 必须在 1 到 1000 之间")
        if align is not None:
            if isinstance(align, bool) or not isinstance(align, int) or not 1 <= align <= 4096:
                raise ToolInputError("align 必须是 1 到 4096 之间的整数")
        scan_limit = _MEMORY_SEARCH_SCAN_LIMIT
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        existing_mirror = (
            existing_mirror_fn(program_id) if callable(existing_mirror_fn) else None
        )
        if existing_mirror is not None:
            fast_res = _search_mirror_aligned(
                existing_mirror,
                compiled,
                start_address=start_address,
                max_results=max_results,
                scan_limit=scan_limit,
                align=align,
            )
            if fast_res is not None:
                return _enrich_memory_search_result(fast_res, workspace, program_id)
        from ..server import in_busy_bypass

        if in_busy_bypass():
            raise ProgramBusyError(
                f"program_busy：程序 {program_id} 正在分析且内存镜像不可用或无法在镜像中完成检索；"
                "请等待分析完成后重试"
            )
        api = workspace.get(program_id)
        start_addr = _address(api, start_address) if start_address is not None else None
        blocks = [
            block
            for block in api.getCurrentProgram().getMemory().getBlocks()
            if block.isInitialized() and int(block.getSize()) > 0
        ]
        total_bytes = sum(int(block.getSize()) for block in blocks)
        mirror_getter = getattr(workspace, "get_memory_mirror", None)
        mirror = (
            mirror_getter(program_id, api, blocks, unsigned_bytes)
            if callable(mirror_getter)
            else None
        )
        if mirror is not None:
            mirror_res = _search_mirror_aligned(
                mirror,
                compiled,
                start_address=start_address,
                max_results=max_results,
                scan_limit=scan_limit,
                align=align,
            )
            if mirror_res is not None:
                return _enrich_memory_search_result(mirror_res, workspace, program_id, api=api)

        results: list[str] = []
        scanned = 0
        chunk_size = _MEMORY_SEARCH_CHUNK_SIZE

        def _finish(
            matches: list[str],
            *,
            bytes_scanned: int,
            truncated: bool,
            truncated_reason: str | None,
            next_address: str | None,
        ) -> dict[str, object]:
            return _enrich_memory_search_result(
                _search_result(
                    matches,
                    bytes_scanned=bytes_scanned,
                    truncated=truncated,
                    truncated_reason=truncated_reason,
                    scan_limit=scan_limit,
                    total_bytes=total_bytes,
                    next_address=next_address,
                ),
                workspace,
                program_id,
                api=api,
            )

        def _make_max_results_reply(
            block_start: Any, next_block_start: Any | None, size: int, found_abs: int, scanned_so_far: int
        ) -> dict[str, object]:
            if found_abs + 1 < size:
                next_addr: str | None = str(block_start.add(found_abs + 1))
            elif next_block_start is not None:
                next_addr = str(next_block_start)
            else:
                next_addr = None
            truncated = next_addr is not None
            return _finish(
                results,
                bytes_scanned=scanned_so_far,
                truncated=truncated,
                truncated_reason="max_results" if truncated else None,
                next_address=next_addr,
            )

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader) and total_bytes <= _MEMORY_CACHE_MAX_TOTAL_BYTES:

            def _load_blocks() -> tuple[tuple[Any, Any, int, bytes], ...]:
                loaded: list[tuple[Any, Any, int, bytes]] = []
                for blk in blocks:
                    blk_size = int(blk.getSize())
                    blk_start = blk.getStart()
                    blk_end = blk_start.add(blk_size - 1)
                    if blk_size <= _MEMORY_CACHE_READ_CHUNK:
                        raw = unsigned_bytes(api.getBytes(blk_start, blk_size))
                    else:
                        raw = b"".join(
                            unsigned_bytes(
                                api.getBytes(blk_start.add(pos), min(_MEMORY_CACHE_READ_CHUNK, blk_size - pos))
                            )
                            for pos in range(0, blk_size, _MEMORY_CACHE_READ_CHUNK)
                        )
                    loaded.append((blk_start, blk_end, blk_size, raw))
                return tuple(loaded)

            cached_blocks = cached_loader(program_id, "memory_blocks_bytes", _load_blocks)
            for index, (block_start, block_end, size, data) in enumerate(cached_blocks):
                offset = _block_start_offset(start_addr, block_start, block_end)
                if offset is None:
                    continue
                remaining_budget = scan_limit - scanned
                if remaining_budget <= 0:
                    return _finish(
                        results,
                        bytes_scanned=scanned,
                        truncated=True,
                        truncated_reason="scan_limit",
                        next_address=str(block_start.add(offset)),
                    )
                window_len = min(size - offset, remaining_budget)
                window_end = offset + window_len
                cursor = offset
                next_blk = cached_blocks[index + 1][0] if index + 1 < len(cached_blocks) else None
                while (found := _find_in_buf(data, compiled, cursor, window_end)) >= 0:
                    hit_addr = block_start.add(found)
                    if _matches_alignment(hit_addr, align):
                        results.append(str(hit_addr))
                        if len(results) >= max_results:
                            return _make_max_results_reply(
                                block_start,
                                next_blk,
                                size,
                                found,
                                scanned + min(window_len, max(0, found + 1 - offset)),
                            )
                    cursor = found + 1
                scanned += window_len
                if window_end < size:
                    resume = (
                        max(offset + 1, window_end - (pat_len - 1))
                        if window_end > offset
                        else window_end
                    )
                    return _finish(
                        results,
                        bytes_scanned=scanned,
                        truncated=True,
                        truncated_reason="scan_limit",
                        next_address=str(block_start.add(resume)),
                    )
                if scanned >= scan_limit and next_blk is not None:
                    return _finish(
                        results,
                        bytes_scanned=scanned,
                        truncated=True,
                        truncated_reason="scan_limit",
                        next_address=str(next_blk),
                    )
            return _finish(
                results,
                bytes_scanned=scanned,
                truncated=False,
                truncated_reason=None,
                next_address=None,
            )

        for index, block in enumerate(blocks):
            size = int(block.getSize())
            block_start = block.getStart()
            block_end = block_start.add(size - 1)
            offset = _block_start_offset(start_addr, block_start, block_end)
            if offset is None:
                continue
            next_blk = blocks[index + 1].getStart() if index + 1 < len(blocks) else None
            initial_offset = offset
            carry = b""
            while offset < size:
                if scanned >= scan_limit:
                    resume = (
                        max(initial_offset + 1, offset - (pat_len - 1))
                        if offset > initial_offset
                        else offset
                    )
                    return _finish(
                        results,
                        bytes_scanned=scanned,
                        truncated=True,
                        truncated_reason="scan_limit",
                        next_address=str(block_start.add(resume)),
                    )
                length = min(chunk_size, size - offset, scan_limit - scanned)
                raw = unsigned_bytes(api.getBytes(block_start.add(offset), length))
                data = carry + raw
                cursor = 0
                while (found := _find_in_buf(data, compiled, cursor, len(data))) >= 0:
                    absolute = offset - len(carry) + found
                    hit_addr = block_start.add(absolute)
                    if _matches_alignment(hit_addr, align):
                        results.append(str(hit_addr))
                        if len(results) >= max_results:
                            return _make_max_results_reply(
                                block_start,
                                next_blk,
                                size,
                                absolute,
                                scanned + min(length, max(0, absolute + 1 - offset)),
                            )
                    cursor = found + 1
                carry = data[-(pat_len - 1) :] if pat_len > 1 else b""
                offset += length
                scanned += length
            if scanned >= scan_limit and next_blk is not None:
                return _finish(
                    results,
                    bytes_scanned=scanned,
                    truncated=True,
                    truncated_reason="scan_limit",
                    next_address=str(next_blk),
                )
        return _finish(
            results,
            bytes_scanned=scanned,
            truncated=False,
            truncated_reason=None,
            next_address=None,
        )

    def _memory_search_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        return isinstance(pid, str) and callable(checker) and bool(checker(pid))

    memory_search._can_bypass_program_busy = _memory_search_can_bypass_busy  # type: ignore[attr-defined]

    def _known_analyzers(program_id: str) -> list[str]:
        return workspace.analyzer_names(program_id)

    def analysis_start(
        program_id: str,
        profile: Literal["turbo", "fast", "full"] = "fast",
        analyzers: dict[str, bool] | None = None,
    ) -> dict[str, str | None]:
        traits = None
        contains_fn = getattr(workspace, "contains", None)
        get_fn = getattr(workspace, "get", None)
        if callable(get_fn) and (not callable(contains_fn) or contains_fn(program_id)):
            try:
                api = get_fn(program_id)
                get_program = getattr(api, "getCurrentProgram", None)
                current_program = get_program() if callable(get_program) else None
                if current_program is not None:
                    traits = profiles.detect_program_traits(current_program)
            except Exception:
                traits = None
        known_analyzers: list[str] | None
        if analyzers:
            known_analyzers = _known_analyzers(program_id)
        else:
            known_analyzers = None
            names_fn = getattr(workspace, "analyzer_names", None)
            if callable(names_fn):
                try:
                    detected_names = list(names_fn(program_id))
                    if detected_names:
                        known_analyzers = detected_names
                except Exception:
                    known_analyzers = None
        try:
            plan = profiles.plan_for_profile(
                profile,
                analyzers,
                known_analyzers,
                traits=traits,
            )
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        return analysis_jobs.create_and_submit(program_id, submit_analysis, plan)

    def analysis_status(
        analysis_job_id: str | None = None,
        program_id: str | None = None,
    ) -> dict[str, Any]:
        if analysis_job_id is not None and str(analysis_job_id).strip():
            return analysis_jobs.status(str(analysis_job_id))
        list_fn = getattr(analysis_jobs, "list_status", None)
        if callable(list_fn):
            jobs = list_fn(program_id=program_id)
            active = next(
                (j for j in jobs if j.get("status") in {"queued", "running", "cancelling"}),
                None,
            )
            return {"active_job": active, "jobs": jobs}
        raise ToolInputError("analysis_job_id 不得为空")

    def analyzers_list(program_id: str) -> list[dict[str, object]]:
        return workspace.analyzer_catalog(program_id)

    def analyzer_run(
        program_id: str,
        analyzer: str,
        addresses: list[str] | None = None,
        timeout_seconds: int = 300,
    ) -> dict[str, object]:
        if not 1 <= timeout_seconds <= 3600:
            raise ToolInputError("timeout_seconds 必须在 1 到 3600 之间")
        try:
            profiles.require_analyzer(analyzer, _known_analyzers(program_id))
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        if addresses is None:
            plan = profiles.plan_for_analyzer(analyzer, _known_analyzers(program_id))
            try:
                job = analysis_jobs.create_and_submit(
                    program_id, submit_analysis, plan, timeout_seconds=timeout_seconds
                )
            except TypeError:
                job = analysis_jobs.create_and_submit(program_id, submit_analysis, plan)
            return {"mode": "program", **job}
        if not 1 <= len(addresses) <= 500:
            raise ToolInputError("addresses 必须包含 1 到 500 个函数内地址")
        api = workspace.get(program_id)
        functions: dict[str, Any] = {}
        for text in addresses:
            function = api.getFunctionContaining(_address(api, text))
            if function is None:
                raise ToolInputError(f"地址未包含在函数中：{text}")
            functions[str(function.getEntryPoint())] = function
        try:
            outcome = workspace.run_analyzer(
                program_id, analyzer, list(functions.values()), timeout_seconds=timeout_seconds
            )
        except profiles.AnalyzerSelectionError as error:
            raise ToolInputError(str(error)) from error
        return {"mode": "functions", **outcome}

    def analysis_cancel(
        analysis_job_id: str | None = None, force: bool = False
    ) -> dict[str, str | None]:
        if not isinstance(analysis_job_id, str) or not analysis_job_id.strip():
            raise ToolInputError(
                "analysis_cancel 缺少必填参数 analysis_job_id；请传入 args={'analysis_job_id': '<任务ID>'}"
            )
        job_id = analysis_job_id.strip()
        try:
            return analysis_jobs.cancel(job_id, force=force)
        except TypeError:
            return analysis_jobs.cancel(job_id)

    def data_type_get(program_id: str, path: str) -> dict[str, object]:
        program = workspace.get(program_id).getCurrentProgram()
        return _data_type_json(_data_type(program, path))

    def _save_with_options(
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
        preserve_decompilers: bool = False,
        preserve_decompile_cache: bool = False,
    ) -> None:
        try:
            workspace.save(
                program_id,
                preserve_search_index=preserve_search_index,
                preserve_memory_mirror=preserve_memory_mirror,
                preserve_decompilers=preserve_decompilers,
                preserve_decompile_cache=preserve_decompile_cache,
            )
        except TypeError:
            workspace.save(program_id)

    def data_type_apply(program_id: str, address: str, path: str) -> dict[str, object]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = _address(api, address)
        value = _data_type(program, path)
        with program_transaction(
            program,
            "Apply data type",
            persist=lambda: _save_with_options(
                program_id, preserve_search_index=True, preserve_memory_mirror=True
            ),
        ):
            data = program.getListing().createData(resolved, value)
        return {
            "address": str(data.getAddress()),
            "length": int(data.getLength()),
            "data_type": str(data.getDataType()),
        }

    def function_tag_update(
        program_id: str, address: str, action: str, name: str
    ) -> dict[str, object]:
        if action not in {"add", "remove"}:
            raise ToolInputError("action 必须是 add 或 remove")
        normalized = name.strip()
        if not normalized:
            raise ToolInputError("name 不得为空")
        api = workspace.get(program_id)
        function = api.getFunctionContaining(_address(api, address))
        if function is None:
            raise ToolInputError(f"地址未包含在函数中：{address}")
        program = api.getCurrentProgram()
        with program_transaction(
            program,
            "Update function tag",
            persist=lambda: _save_with_options(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
                preserve_decompile_cache=True,
            ),
        ):
            if action == "add":
                function.addTag(normalized)
            else:
                function.removeTag(normalized)
        tags = sorted(function.getTags(), key=lambda item: str(item.getName()))
        return {
            "tags": [{"name": str(tag.getName()), "comment": str(tag.getComment())} for tag in tags]
        }

    def bookmark_set(
        program_id: str, address: str, kind: str, category: str, comment: str | None
    ) -> dict[str, str | None]:
        api = workspace.get(program_id)
        program = api.getCurrentProgram()
        resolved = _address(api, address)
        manager = program.getBookmarkManager()
        with program_transaction(
            program,
            "Set bookmark",
            persist=lambda: _save_with_options(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
                preserve_decompile_cache=True,
            ),
        ):
            if comment is None:
                existing = manager.getBookmark(resolved, kind, category)
                if existing is not None:
                    manager.removeBookmark(existing)
            else:
                manager.setBookmark(resolved, kind, category, comment)
        return {"address": str(resolved), "type": kind, "category": category, "comment": comment}

    definitions = (
        ToolDefinition(
            "memory_search",
            """在已初始化内存中搜索字节模式（支持精确字节与 ?? 通配符）。\n\n输入输出与副作用：输入程序会话、十六进制模式（支持 ?? 单字节通配符，至少包含 1 个固定字节）、结果上限与可选起始地址 start_address；返回 matches（匹配地址列表）、bytes_scanned（本次已扫描字节数）、truncated（是否截断）、truncated_reason（scan_limit、max_results 或 null）、scan_limit_bytes（单次扫描上限字节数）、total_bytes（所有已初始化内存块总字节数）与 next_address（可传回 start_address 继续扫描的地址，扫描完成时为 null）；只读。\n\n何时使用：按机器码、常量或文件签名定位地址时调用；大程序 truncated=true 时用 next_address 继续；已知地址读取内容用 memory_read，文本线索用 strings_list。\n""",
            memory_search,
            contract_version=2,
        ),
        ToolDefinition(
            "analysis_start",
            """为已打开程序启动持久化异步自动分析。

输入输出与副作用：输入程序会话、档位 profile（fast 为默认，关闭 Objective-C Message Analyzer、Decompiler Switch Analysis、Call-Fixup Installer、Basic Constant Reference Analyzer、Create Address Tables 与 Stack，其中 Objective-C 消息解析推迟到 decompile_function 时按需完成，其余重型分析器可用 analyzer_run 按需补跑；full 为全部默认分析器）与可选的 analyzers（按 Ghidra 精确名称逐个开关，未知名称报错并列出相近名称，名称见 analyzers_list）；快速返回共享任务的固定状态字段（含 log_tail，初始为 null，失败时含异常摘要；profile 为所用档位）；任务进入独立的分析线程池（并行数由 GHIDRA_MCP_ANALYSIS_WORKERS 限定，超出的任务保持 queued）；每个程序同一时间只允许一个活跃任务，不同程序的分析可以并行，且分析期间其他程序的工具照常运行，只有被分析的程序会快速失败。

何时使用：以 analyze=false 打开后补分析、需要重分析，或要把 fast 分析过的程序补成 full 时调用；随后使用 analysis_status 轮询；只想补跑某一个分析器时改用 analyzer_run。
""",
            analysis_start,
            contract_version=3,
            execution_lane="control",
        ),
        ToolDefinition(
            "analysis_status",
            """读取持久化异步分析任务状态。

输入输出与副作用：输入分析任务标识；返回固定安全状态字段，其中 log_tail 是分析完成后 Ghidra 分析日志的有界尾部（如 Swift 反混淆器缺失的提示），未完成或失败时为 null；运行中另含 progress（当前分析器消息 message、progress 与 maximum、已运行秒数 elapsed_seconds，均来自该任务自己的 TaskMonitor）；只读且不进入 Ghidra worker，同一服务 token 下的客户端共享任务视图。

何时使用：program_open(analyze=true) 或 analysis_start 后轮询；客户端请求超时不代表任务停止，本工具是状态真相源。
""",
            analysis_status,
            contract_version=3,
            execution_lane="control",
        ),
        ToolDefinition(
            "analysis_cancel",
            """协作式取消持久化异步分析任务。

输入输出与副作用：输入分析任务标识；queued 任务立即取消，running 任务转 cancelling 并仅调用 monitor.cancel；返回固定安全状态字段（含 log_tail）。

何时使用：不再需要分析或准备关闭程序时调用；取消后继续用 analysis_status 等待终态。
""",
            analysis_cancel,
            contract_version=2,
            execution_lane="control",
        ),
        ToolDefinition(
            "data_type_get",
            """按完整路径读取一个数据类型。\n\n输入输出与副作用：输入程序会话和类型路径；返回名称、路径、长度与说明；只读。\n\n何时使用：应用类型前核对精确定义；按片段发现候选类型用 data_types_list。\n""",
            data_type_get,
        ),
        ToolDefinition(
            "data_type_apply",
            """在指定地址创建现有数据类型定义。\n\n输入输出与副作用：输入程序会话、地址和完整类型路径；返回创建的数据定义；事务失败自动回滚且不主动清除冲突代码单元。\n\n何时使用：已确认地址与类型且无冲突定义时调用；先发现类型用 data_types_list，查看现有定义用 data_get。\n""",
            data_type_apply,
        ),
        ToolDefinition(
            "function_tag_update",
            """精确添加或移除函数标签。\n\n输入输出与副作用：输入程序会话、函数内地址、add/remove 和完整标签名；返回更新后标签；事务失败自动回滚。\n\n何时使用：维护客观函数分类时调用；读取标签用 function_tags，修改函数名用 function_rename。\n""",
            function_tag_update,
        ),
        ToolDefinition(
            "bookmark_set",
            """设置或删除指定地址的书签。\n\n输入输出与副作用：输入程序会话、地址、类型、分类和注释；comment 为 null 时删除精确匹配书签；事务失败自动回滚。\n\n何时使用：记录待办或审查锚点时调用；保存分析正文用 comment_set。\n""",
            bookmark_set,
        ),
        ToolDefinition(
            "analyzers_list",
            """列出程序可用的 Ghidra 自动分析器。

输入输出与副作用：输入程序会话；返回每个分析器的精确名称、当前是否启用与说明；只读。

何时使用：调用 analysis_start 的 analyzers 或 analyzer_run 前查精确名称与当前开关时调用；程序正在分析时本工具会快速失败，先用 analysis_status 等待。
""",
            analyzers_list,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        ToolDefinition(
            "analyzer_run",
            """在函数范围或整个程序上只运行一个 Ghidra 分析器。

输入输出与副作用：输入程序会话、分析器精确名称（见 analyzers_list）、可选的 1 到 500 个函数内地址与超时秒数；给出 addresses 时在这些函数体上同步运行并持久化，返回函数数量与分析器日志尾部，不触发其他待处理分析；addresses 为空时把整个程序的运行提交为异步分析任务（返回任务字段，用 analysis_status 轮询，期间只有该程序的工具快速失败）；对 Objective-C Message Analyzer 整程序运行完成后，按需解析不再重复。

何时使用：fast 分析后想批量解析一组函数的 Objective-C 消息，或只补跑某个被关闭的分析器时调用；单个函数的消息解析由 decompile_function 自动完成，无需手工调用；想重新跑全部分析器时改用 analysis_start。
""",
            analyzer_run,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
    )
    for definition in definitions:
        registry.register(definition)
