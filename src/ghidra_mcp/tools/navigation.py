"""内存与函数的只读导航工具。"""

from itertools import islice
from pathlib import Path
import re
from typing import Any

from mcp.types import ToolAnnotations

from .. import memory_cache
from ..analysis_jobs import ProgramBusyError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from ..search_index import (
    ensure_search_index,
    existing_ready_index,
    query_functions,
)


class ToolInputError(ValueError):
    """工具输入不能解析或超出公开边界。"""


def unsigned_bytes(data: Any) -> bytes:
    """把 Java byte[]（支持 buffer protocol）或整数序列零循环转为无符号 bytes。"""

    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    try:
        return memoryview(data).cast("B").tobytes()
    except TypeError:
        return bytes((int(value) & 0xFF) for value in data)


_HEX_OFFSET_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _parse_addr_offset(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    get_offset = getattr(value, "getOffset", None)
    if callable(get_offset):
        try:
            off = int(get_offset())
            return off if off >= 0 else None
        except Exception:
            pass
    text = str(value).strip()
    if not text:
        return None
    if "::" in text:
        text = text.rsplit("::", 1)[-1].strip()
    elif ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        return None
    try:
        off = int(text, 16)
        return off if off >= 0 else None
    except ValueError:
        return None


def _is_memory_access_error(exc: BaseException) -> bool:
    for cls in type(exc).__mro__:
        if "MemoryAccessException" in cls.__name__:
            return True
    return False


def _resolve_raw_program_file(workspace: Any, program_id: str, program: Any) -> Path | None:
    source_of = getattr(workspace, "source_of", None)
    store = getattr(workspace, "file_store", None) or getattr(workspace, "_file_store", None)
    if callable(source_of) and store is not None:
        try:
            source = source_of(program_id)
        except Exception:
            source = None
        if isinstance(source, dict) and source.get("file_id") and not source.get("member"):
            blob_path_fn = getattr(store, "blob_path", None)
            if callable(blob_path_fn):
                try:
                    candidate = Path(blob_path_fn(str(source["file_id"])))
                    if candidate.is_file():
                        return candidate
                except Exception:
                    pass
    if program is not None:
        get_exec = getattr(program, "getExecutablePath", None)
        if callable(get_exec):
            try:
                exec_path = get_exec()
                if exec_path:
                    candidate = Path(str(exec_path))
                    if candidate.is_file():
                        return candidate
            except Exception:
                pass
    return None


def _read_from_ghidra_file_bytes(file_bytes_obj: Any, file_offset: int, length: int) -> bytes | None:
    fb = file_bytes_obj
    if fb is None:
        return None
    is_present = getattr(fb, "isPresent", None)
    if callable(is_present):
        try:
            if not is_present():
                return None
            fb = fb.get()
        except Exception:
            return None
    if fb is None:
        return None
    for method_name in ("getModifiedBytes", "getOriginalBytes"):
        reader = getattr(fb, method_name, None)
        if not callable(reader):
            continue
        try:
            buf = bytearray(length)
            count = reader(file_offset, buf)
            if isinstance(count, int) and count > 0:
                return bytes(buf[:count])
        except Exception:
            continue
    return None


def _try_raw_file_fallback(
    workspace: Any,
    program_id: str,
    api: Any,
    resolved: Any,
    length: int,
) -> bytes | None:
    get_program = getattr(api, "getCurrentProgram", None)
    program = None
    if callable(get_program):
        try:
            program = get_program()
        except Exception:
            program = None

    addr_off = _parse_addr_offset(resolved)
    resolved_file_offset: int | None = None

    if program is not None:
        get_memory = getattr(program, "getMemory", None)
        memory = None
        if callable(get_memory):
            try:
                memory = get_memory()
            except Exception:
                memory = None
        get_block = getattr(memory, "getBlock", None) if memory is not None else None
        block = None
        if callable(get_block):
            try:
                block = get_block(resolved)
            except Exception:
                block = None

        if block is not None:
            blk_start_off = None
            get_start = getattr(block, "getStart", None)
            if callable(get_start):
                try:
                    blk_start_off = _parse_addr_offset(get_start())
                except Exception:
                    blk_start_off = None

            get_sources = getattr(block, "getSourceInfos", None)
            if callable(get_sources):
                try:
                    sources = list(get_sources())
                except Exception:
                    sources = []
                for info in sources:
                    min_off: int | None = None
                    max_off: int | None = None
                    get_min = getattr(info, "getMinAddress", None)
                    get_max = getattr(info, "getMaxAddress", None)
                    if callable(get_min) and callable(get_max):
                        try:
                            min_off = _parse_addr_offset(get_min())
                            max_off = _parse_addr_offset(get_max())
                        except Exception:
                            min_off = max_off = None
                    if (
                        addr_off is not None
                        and min_off is not None
                        and max_off is not None
                        and not (min_off <= addr_off <= max_off)
                    ):
                        continue

                    file_off: int | None = None
                    get_fo = getattr(info, "getFileBytesOffset", None)
                    if callable(get_fo):
                        try:
                            fo_val = int(get_fo(resolved))
                            if fo_val >= 0:
                                file_off = fo_val
                        except TypeError:
                            try:
                                base_fo = int(get_fo())
                                base_addr = min_off if min_off is not None else blk_start_off
                                if (
                                    base_fo >= 0
                                    and addr_off is not None
                                    and base_addr is not None
                                    and addr_off >= base_addr
                                ):
                                    file_off = base_fo + (addr_off - base_addr)
                            except Exception:
                                pass
                        except Exception:
                            pass

                    if file_off is not None and file_off >= 0:
                        get_fb = getattr(info, "getFileBytes", None)
                        if callable(get_fb):
                            try:
                                fb_data = _read_from_ghidra_file_bytes(get_fb(), file_off, length)
                                if fb_data:
                                    return fb_data
                            except Exception:
                                pass
                        resolved_file_offset = file_off
                        break

            if resolved_file_offset is None:
                raw_fo = getattr(block, "file_offset", None)
                if (
                    isinstance(raw_fo, int)
                    and raw_fo >= 0
                    and addr_off is not None
                    and blk_start_off is not None
                    and addr_off >= blk_start_off
                ):
                    resolved_file_offset = raw_fo + (addr_off - blk_start_off)

    file_path = _resolve_raw_program_file(workspace, program_id, program)
    if file_path is None:
        return None
    try:
        file_size = file_path.stat().st_size
    except OSError:
        return None

    if resolved_file_offset is None and addr_off is not None:
        image_base_off: int | None = None
        if program is not None:
            get_base = getattr(program, "getImageBase", None)
            if callable(get_base):
                try:
                    image_base_off = _parse_addr_offset(get_base())
                except Exception:
                    image_base_off = None
        if (
            image_base_off is not None
            and addr_off >= image_base_off
            and (addr_off - image_base_off) < file_size
        ):
            resolved_file_offset = addr_off - image_base_off
        elif 0 <= addr_off < file_size:
            resolved_file_offset = addr_off

    if resolved_file_offset is None or resolved_file_offset < 0 or resolved_file_offset >= file_size:
        return None
    try:
        with file_path.open("rb") as handle:
            handle.seek(resolved_file_offset)
            raw = handle.read(length)
        return raw if raw else None
    except OSError:
        return None


def _new_pseudo_disassembler(program: Any) -> Any:
    from ghidra.app.util import PseudoDisassembler

    return PseudoDisassembler(program)


def _address_from_space(api: Any, offset: int, space_name: str | None = None) -> Any | None:
    """通过 AddressFactory / AddressSpace.getAddress(int) 规范化解析十六进制偏移，避免前导零长度差异。"""

    get_program = getattr(api, "getCurrentProgram", None)
    program = get_program() if callable(get_program) else None
    get_factory = getattr(program, "getAddressFactory", None) if program is not None else None
    factory = get_factory() if callable(get_factory) else None
    if factory is None:
        return None
    space = None
    if space_name:
        get_space = getattr(factory, "getAddressSpace", None)
        if callable(get_space):
            try:
                space = get_space(space_name)
            except Exception:
                space = None
    else:
        get_default = getattr(factory, "getDefaultAddressSpace", None)
        if callable(get_default):
            try:
                space = get_default()
            except Exception:
                space = None
    if space is None:
        return None
    get_addr = getattr(space, "getAddress", None)
    if not callable(get_addr):
        return None
    try:
        return get_addr(offset)
    except Exception:
        return None


def _address(api: Any, value: str) -> Any:
    raw = str(value).strip() if value is not None else ""
    if not raw:
        raise ToolInputError(f"无法解析地址：{value}")

    # 规范化常见十六进制形式（0x18ba14 / 18ba14 / 0x0018ba14 / ram:0x18ba14）
    space_name: str | None = None
    hex_part = raw
    if "::" not in raw and ":" in raw:
        prefix, _, rest = raw.rpartition(":")
        if prefix.strip() and rest.strip():
            space_name = prefix.strip()
            hex_part = rest.strip()

    if _HEX_OFFSET_RE.fullmatch(hex_part):
        try:
            offset = int(hex_part, 16)
        except ValueError:
            offset = -1
        if offset >= 0:
            resolved = _address_from_space(api, offset, space_name=space_name)
            if resolved is not None:
                return resolved

    address = api.toAddr(raw)
    if address is None and _HEX_OFFSET_RE.fullmatch(hex_part):
        try:
            offset = int(hex_part, 16)
        except ValueError:
            offset = -1
        if offset >= 0:
            if space_name:
                address = api.toAddr(f"{space_name}:{offset:x}")
            else:
                try:
                    address = api.toAddr(offset)
                except Exception:
                    address = None
                if address is None:
                    address = api.toAddr(f"{offset:x}")
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address


def _assert_not_busy_for_fallback(workspace: Any, program_id: str) -> None:
    """在镜像无法满足读取、准备回退到 Ghidra API 前，确保程序未处于后台分析忙碌状态。"""

    ensure_idle = getattr(workspace, "ensure_idle", None)
    if callable(ensure_idle):
        ensure_idle(program_id)
    for attr in ("is_analyzing", "is_program_busy"):
        checker = getattr(workspace, attr, None)
        if callable(checker) and checker(program_id):
            raise ProgramBusyError(
                "program_busy：程序正在分析中，所请求内存范围不在 mmap 镜像内，禁止无锁回退到 Ghidra"
            )


def _function_json(function: Any) -> dict[str, object]:
    return {
        "name": str(function.getName()),
        "entry_point": str(function.getEntryPoint()),
        "signature": str(function.getSignature()),
        "external": bool(function.isExternal()),
        "thunk": bool(function.isThunk()),
    }


def register_navigation_tools(registry: ToolRegistry, workspace: ProgramWorkspace) -> None:
    def memory_blocks_list(program_id: str) -> list[dict[str, object]]:
        memory = workspace.get(program_id).getCurrentProgram().getMemory()
        return [
            {
                "name": str(block.getName()),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": int(block.getSize()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
            }
            for block in memory.getBlocks()
        ]

    def memory_read(
        program_id: str,
        address: str,
        length: int,
        interpret: bool = False,
        unit_size: int = 8,
        byte_order: str = "little",
        file_fallback: bool = False,
    ) -> dict[str, object]:
        if not 1 <= length <= 1_048_576:
            raise ToolInputError("length 必须在 1 到 1048576 之间")
        if unit_size not in {1, 2, 4, 8}:
            raise ToolInputError("unit_size 必须是 1、2、4 或 8")
        if byte_order not in {"little", "big"}:
            raise ToolInputError("byte_order 必须是 little 或 big")
        if interpret and length > 4096:
            raise ToolInputError("解释型 memory_read 的 length 不得超过 4096")
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        mirror = existing_mirror_fn(program_id) if callable(existing_mirror_fn) else None
        resolved_text: str
        data: bytes
        used_raw_file_fallback = False
        mirrored = (
            memory_cache.read_bytes_from_mirror(mirror, address, length)
            if mirror is not None
            else None
        )
        if mirrored is not None:
            resolved_text, data = mirrored
        else:
            _assert_not_busy_for_fallback(workspace, program_id)
            api = workspace.get(program_id)
            resolved = _address(api, address)
            resolved_text = str(resolved)
            try:
                raw_bytes = api.getBytes(resolved, length)
            except Exception as exc:
                if _is_memory_access_error(exc):
                    if file_fallback:
                        fallback_data = _try_raw_file_fallback(
                            workspace, program_id, api, resolved, length
                        )
                        if fallback_data is not None:
                            data = fallback_data
                            used_raw_file_fallback = True
                        else:
                            raise ToolInputError(
                                f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问，且原始文件回退不可用"
                            ) from exc
                    else:
                        raise ToolInputError(
                            f"无法读取内存：地址 {address} 超出已初始化内存范围或不可访问"
                        ) from exc
                else:
                    raise
            else:
                data = unsigned_bytes(raw_bytes)
        result: dict[str, object] = {
            "address": resolved_text,
            "length": len(data),
            "hex": data.hex(),
        }
        if used_raw_file_fallback:
            result["source"] = "raw_file_fallback"
            result["warning"] = (
                "Ghidra 内存读取失败（未初始化或不可访问），已从程序原始文件偏移回退读取字节，"
                "可能与运行时或重定位后内存内容存在差异"
            )
        if not interpret:
            return result
        complete_length = len(data) - (len(data) % unit_size)
        result.update(
            {
                "ascii": "".join(chr(value) if 32 <= value < 127 else "." for value in data),
                "unit_size": unit_size,
                "byte_order": byte_order,
                "unsigned_values": [
                    int.from_bytes(data[offset : offset + unit_size], byte_order)
                    for offset in range(0, complete_length, unit_size)
                ],
                "trailing_hex": data[complete_length:].hex(),
            }
        )
        return result

    def _memory_read_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        checker = getattr(workspace, "has_existing_memory_mirror", None)
        if not (isinstance(pid, str) and callable(checker) and bool(checker(pid))):
            return False
        existing_mirror_fn = getattr(workspace, "get_existing_memory_mirror", None)
        if not callable(existing_mirror_fn):
            return True
        mirror = existing_mirror_fn(pid)
        if mirror is None:
            return False
        address = bound_args.get("address")
        length = bound_args.get("length")
        if not isinstance(address, str) or not isinstance(length, int):
            return False
        if not 1 <= length <= 1_048_576:
            return False
        return memory_cache.read_bytes_from_mirror(mirror, address, length) is not None

    memory_read._can_bypass_program_busy = _memory_read_can_bypass_busy  # type: ignore[attr-defined]

    def _load_seed_catalog(program_id: str) -> Any | None:
        loader = getattr(workspace, "load_seed_catalog", None)
        if not callable(loader):
            return None
        try:
            return loader(program_id)
        except Exception:
            return None

    def _is_program_busy(program_id: str) -> bool:
        for attr in ("is_analyzing", "is_program_busy"):
            checker = getattr(workspace, attr, None)
            if callable(checker) and checker(program_id):
                return True
        return False

    def _fn_intersects_range(
        function: Any, start_int: int | None, end_int: int | None
    ) -> bool:
        get_body = getattr(function, "getBody", None)
        body = get_body() if callable(get_body) else None
        if body is not None:
            get_min = getattr(body, "getMinAddress", None)
            get_max = getattr(body, "getMaxAddress", None)
            if callable(get_min) and callable(get_max):
                try:
                    min_int = _parse_addr_offset(get_min())
                    max_int = _parse_addr_offset(get_max())
                    if min_int is not None and max_int is not None:
                        return (end_int is None or min_int <= end_int) and (
                            start_int is None or max_int >= start_int
                        )
                except Exception:
                    pass
        entry_int = _parse_addr_offset(function.getEntryPoint())
        if entry_int is None:
            return False
        return (start_int is None or entry_int >= start_int) and (
            end_int is None or entry_int <= end_int
        )

    def functions_list(
        program_id: str,
        offset: int = 0,
        limit: int = 100,
        contains: str | None = None,
        start_address: str | None = None,
        end_address: str | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict[str, object]] | dict[str, object]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")

        eff_start = start_address if start_address is not None else start
        eff_end = end_address if end_address is not None else end
        start_int: int | None = None
        end_int: int | None = None
        if eff_start is not None:
            start_int = _parse_addr_offset(eff_start)
            if start_int is None:
                value = eff_start
                raise ToolInputError(f"无法解析起始地址：{value}")
        if eff_end is not None:
            end_int = _parse_addr_offset(eff_end)
            if end_int is None:
                value = eff_end
                raise ToolInputError(f"无法解析结束地址：{value}")
        if start_int is not None and end_int is not None and start_int > end_int:
            raise ToolInputError("start_address 不得大于 end_address")
        has_range = start_int is not None or end_int is not None

        if has_range:
            from ..server import in_busy_bypass

            if in_busy_bypass() or _is_program_busy(program_id):
                catalog = _load_seed_catalog(program_id)
                if catalog is not None:
                    raw_items, _ = catalog.query(pattern=contains, offset=0, limit=1_000_000)
                    filtered_seeds = [
                        fn
                        for fn in raw_items
                        if (end_int is None or fn.entry <= end_int)
                        and (
                            start_int is None
                            or (fn.end if fn.end is not None else fn.entry) >= start_int
                        )
                    ]
                    page_items = filtered_seeds[offset : offset + limit]
                    return {
                        "functions": [
                            {
                                "name": fn.name or f"sub_{fn.entry:x}",
                                "address": f"0x{fn.entry:x}",
                                "size": (fn.end - fn.entry) if fn.end is not None else None,
                                "signature": "",
                                "source": fn.source,
                            }
                            for fn in page_items
                        ],
                        "total": len(filtered_seeds),
                        "source": "seed_catalog",
                        "approximate": True,
                    }
                db_path_busy = existing_ready_index(workspace, program_id, domain="functions")
                if db_path_busy is not None:
                    all_rows = query_functions(
                        db_path_busy, offset=0, limit=100_000, contains=contains
                    )
                    matched_rows = [
                        row
                        for row in all_rows
                        if (entry_v := _parse_addr_offset(row.get("entry_point"))) is not None
                        and (start_int is None or entry_v >= start_int)
                        and (end_int is None or entry_v <= end_int)
                    ]
                    return matched_rows[offset : offset + limit]
                return []

            api = workspace.get(program_id)
            program = api.getCurrentProgram()
            fm = program.getFunctionManager()

            def _iter_range_functions():
                seen_entries: set[str] = set()
                start_addr_obj = _address(api, eff_start) if eff_start is not None else None
                if start_addr_obj is not None:
                    get_containing = getattr(api, "getFunctionContaining", None)
                    if callable(get_containing):
                        try:
                            containing = get_containing(start_addr_obj)
                        except Exception:
                            containing = None
                        if containing is not None and _fn_intersects_range(
                            containing, start_int, end_int
                        ):
                            ep = str(containing.getEntryPoint())
                            seen_entries.add(ep)
                            yield containing
                    try:
                        iterator = fm.getFunctions(start_addr_obj, True)
                    except TypeError:
                        iterator = fm.getFunctions(True)
                else:
                    iterator = fm.getFunctions(True)

                for fn in iterator:
                    ep = str(fn.getEntryPoint())
                    if ep in seen_entries:
                        continue
                    entry_v = _parse_addr_offset(fn.getEntryPoint())
                    if end_int is not None and entry_v is not None and entry_v > end_int:
                        if not _fn_intersects_range(fn, start_int, end_int):
                            break
                    if _fn_intersects_range(fn, start_int, end_int):
                        seen_entries.add(ep)
                        yield fn

            matched_fns = _iter_range_functions()
            if contains is not None:
                matched_fns = (fn for fn in matched_fns if contains in str(fn.getName()))
            return [_function_json(fn) for fn in islice(matched_fns, offset, offset + limit)]

        db_path = existing_ready_index(workspace, program_id, domain="functions")
        if db_path is None:
            from ..server import in_busy_bypass

            if in_busy_bypass() or _is_program_busy(program_id):
                catalog = _load_seed_catalog(program_id)
                if catalog is not None:
                    seed_items, total = catalog.query(
                        pattern=contains, offset=offset, limit=limit
                    )
                    return {
                        "functions": [
                            {
                                "name": fn.name or f"sub_{fn.entry:x}",
                                "address": f"0x{fn.entry:x}",
                                "size": (fn.end - fn.entry) if fn.end is not None else None,
                                "signature": "",
                                "source": fn.source,
                            }
                            for fn in seed_items
                        ],
                        "total": total,
                        "source": "seed_catalog",
                        "approximate": True,
                    }
                return []
            db_path = ensure_search_index(workspace, program_id, domain="functions")
        if db_path is not None:
            rows = query_functions(db_path, offset=offset, limit=limit, contains=contains)
            missing_sig = [row for row in rows if not row.get("signature")]
            if missing_sig:
                from ..server import in_busy_bypass

                if in_busy_bypass():
                    for row in missing_sig:
                        row["signature"] = ""
                else:
                    try:
                        api = workspace.get(program_id)
                        manager = api.getCurrentProgram().getFunctionManager()
                        for row in missing_sig:
                            addr = api.toAddr(str(row["entry_point"]))
                            fn = manager.getFunctionAt(addr) if addr is not None else None
                            row["signature"] = (
                                str(fn.getSignature()) if fn is not None else f"undefined {row['name']}()"
                            )
                    except Exception:
                        for row in missing_sig:
                            row["signature"] = f"undefined {row['name']}()"
            return rows

        def _scan_all() -> tuple[tuple[str, dict[str, object]], ...]:
            program = workspace.get(program_id).getCurrentProgram()
            rows: list[tuple[str, dict[str, object]]] = []
            for function in program.getFunctionManager().getFunctions(True):
                row = _function_json(function)
                rows.append((str(row["name"]), row))
            return tuple(rows)

        cached_loader = getattr(workspace, "cached_artifact", None)
        if callable(cached_loader):
            entries = cached_loader(program_id, "functions_index", _scan_all)
            if contains is None:
                return [row for _, row in entries[offset : offset + limit]]
            matched = (row for name, row in entries if contains in name)
            return list(islice(matched, offset, offset + limit))

        program = workspace.get(program_id).getCurrentProgram()
        functions = program.getFunctionManager().getFunctions(True)
        if contains is not None:
            functions = (fn for fn in functions if contains in str(fn.getName()))
        return [_function_json(function) for function in islice(functions, offset, offset + limit)]

    def _functions_list_can_bypass_busy(bound_args: dict[str, Any]) -> bool:
        pid = bound_args.get("program_id")
        if not isinstance(pid, str):
            return False
        if existing_ready_index(workspace, pid, domain="functions") is not None:
            return True
        return _load_seed_catalog(pid) is not None

    functions_list._can_bypass_program_busy = _functions_list_can_bypass_busy  # type: ignore[attr-defined]

    def function_get(program_id: str, address: str) -> dict[str, object]:
        api = workspace.get(program_id)
        resolved = _address(api, address)
        function = api.getFunctionContaining(resolved)
        if function is None:
            return {
                "requested_address": str(resolved),
                "resolution": "unassigned",
                "function": None,
                "reason": "address_not_in_ghidra_function_body",
            }
        return {
            "requested_address": str(resolved),
            "resolution": "contained",
            "function": _function_json(function),
            "reason": None,
        }

    def disassemble_range(
        program_id: str,
        address: str | None = None,
        length: int | None = None,
        max_instructions: int | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, object]:
        target_address = address if address is not None else start
        if target_address is None or not str(target_address).strip():
            raise ToolInputError("必须提供 address 或 start")

        api = workspace.get(program_id)
        resolved = _address(api, target_address)

        effective_length: int
        if length is not None:
            effective_length = length
        elif end is not None:
            resolved_end = _address(api, end)
            sub_fn = getattr(resolved_end, "subtract", None)
            span: int | None = None
            if callable(sub_fn):
                try:
                    span = int(sub_fn(resolved))
                except Exception:
                    span = None
            if span is None:
                s_off = _parse_addr_offset(resolved)
                e_off = _parse_addr_offset(resolved_end)
                if s_off is not None and e_off is not None:
                    span = e_off - s_off
            if span is None or span <= 0:
                raise ToolInputError("end 必须大于 start")
            effective_length = span
        else:
            effective_length = 64

        if (
            isinstance(effective_length, bool)
            or not isinstance(effective_length, int)
            or not 1 <= effective_length <= 16384
        ):
            raise ToolInputError("length 必须在 1 到 16384 之间")

        if max_instructions is None:
            effective_max_instructions = max(64, min(4096, effective_length))
        else:
            if (
                isinstance(max_instructions, bool)
                or not isinstance(max_instructions, int)
                or not 1 <= max_instructions <= 4096
            ):
                raise ToolInputError("max_instructions 必须在 1 到 4096 之间")
            effective_max_instructions = max_instructions

        program = api.getCurrentProgram()
        get_listing = getattr(program, "getListing", None)
        listing = get_listing() if callable(get_listing) else None
        get_ins_at = getattr(listing, "getInstructionAt", None) if listing is not None else None

        get_memory = getattr(program, "getMemory", None)
        memory = get_memory() if callable(get_memory) else None
        get_block = getattr(memory, "getBlock", None) if memory is not None else None
        start_block = None
        if callable(get_block):
            try:
                start_block = get_block(resolved)
            except Exception:
                start_block = None

        pseudo: Any | None = None
        cursor = resolved
        consumed = 0
        instructions: list[dict[str, object]] = []
        stop_reason: str | None = None

        while consumed < effective_length and len(instructions) < effective_max_instructions:
            if start_block is not None:
                contains_fn = getattr(start_block, "contains", None)
                if callable(contains_fn):
                    try:
                        if not contains_fn(cursor):
                            stop_reason = "end_of_block"
                            break
                    except Exception:
                        pass

            ins = get_ins_at(cursor) if callable(get_ins_at) else None
            source = "listing"
            if ins is None:
                if pseudo is None:
                    try:
                        pseudo = _new_pseudo_disassembler(program)
                    except Exception:
                        stop_reason = "decode_failed"
                        break
                try:
                    ins = pseudo.disassemble(cursor)
                except Exception:
                    ins = None
                source = "pseudo_disassembly"
            if ins is None:
                stop_reason = "decode_failed"
                break

            get_len = getattr(ins, "getLength", None)
            ins_len = max(1, int(get_len())) if callable(get_len) else 1
            get_addr = getattr(ins, "getAddress", None)
            ins_addr = str(get_addr()) if callable(get_addr) else str(cursor)
            get_mnemonic = getattr(ins, "getMnemonicString", None)
            mnemonic = str(get_mnemonic()) if callable(get_mnemonic) else ""
            get_bytes = getattr(ins, "getBytes", None)
            ins_bytes = ""
            if callable(get_bytes):
                try:
                    ins_bytes = unsigned_bytes(get_bytes()).hex()
                except Exception:
                    ins_bytes = ""
            get_flow = getattr(ins, "getFlowType", None)
            flow_type = str(get_flow()) if callable(get_flow) else ""

            instructions.append(
                {
                    "address": ins_addr,
                    "length": ins_len,
                    "bytes": ins_bytes,
                    "mnemonic": mnemonic,
                    "text": str(ins),
                    "flow_type": flow_type,
                    "source": source,
                }
            )
            consumed += ins_len
            add_fn = getattr(cursor, "add", None)
            if not callable(add_fn):
                if consumed < effective_length:
                    stop_reason = "end_of_block"
                break
            try:
                cursor = add_fn(ins_len)
            except Exception:
                stop_reason = "end_of_block"
                break

        if stop_reason is None:
            if consumed >= effective_length:
                stop_reason = "length_reached"
            elif len(instructions) >= effective_max_instructions:
                stop_reason = "max_instructions"
            else:
                stop_reason = "end_of_block"

        complete = stop_reason == "length_reached"
        truncated = stop_reason == "max_instructions" or (
            consumed < effective_length and len(instructions) >= effective_max_instructions
        )
        next_address = str(cursor) if (truncated or not complete) else None

        return {
            "requested_address": str(resolved),
            "length": effective_length,
            "max_instructions": effective_max_instructions,
            "bytes_disassembled": consumed,
            "count": len(instructions),
            "complete": complete,
            "truncated": truncated,
            "stop_reason": stop_reason,
            "stopped_reason": None if complete else stop_reason,
            "next_address": next_address,
            "instructions": instructions,
        }

    definitions = (
        ToolDefinition(
            "memory_blocks_list",
            """列出程序的全部内存块及访问属性。

输入输出与副作用：输入程序会话标识；返回块名、地址范围、大小和读写执行属性；只读。

何时使用：判断代码与数据布局或选择读取范围时调用；读取实际字节时改用 memory_read。
""",
            memory_blocks_list,
        ),
        ToolDefinition(
            "memory_read",
            """从程序内存读取有界字节序列。

输入输出与副作用：输入程序会话标识、地址和长度；默认返回十六进制字节；可选解释最多 4096 字节为 ASCII 和指定字节序的 1/2/4/8 字节无符号值；只读，原始读取最多 1 MiB。

何时使用：需要原始字节、字符串线索、整数或指针候选时调用；只需查看内存布局时改用 memory_blocks_list，机器指令用 instructions_list。
""",
            memory_read,
        ),
        ToolDefinition(
            "disassemble_range",
            """只读反汇编指定地址起连续字节范围的机器指令（即使地址不在任何 Ghidra 函数或未建立指令单元也可反汇编）。

输入输出与副作用：输入程序会话标识、起始地址（或 start/end 别名）、length（默认 64，最大 16384 字节）与可选 max_instructions（默认自动按 max(64, min(4096, length)) 计算，最大 4096 条）；优先读取既有 Listing 指令，对未定义/OLLVM 平坦化孤立代码块使用只读 PseudoDisassembler 即时解码，不修改程序数据库也无需写锁；返回每条指令的地址、长度、原始字节、助记符、文本、流类型与来源，以及显式 complete、truncated、stop_reason 与 next_address。

何时使用：在 ghidra_exec 或分析 OLLVM 孤立基本块、未定义函数区域、shellcode 或间接跳转目标时直接查看指令；查看已定义函数内指令分页改用 instructions_list。
""",
            disassemble_range,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        ToolDefinition(
            "functions_list",
            """按地址顺序分页列出已定义函数，并可按名称片段与地址范围（start_address/end_address 或 start/end）过滤。

输入输出与副作用：输入程序会话标识、偏移、数量、可选名称片段与可选起止地址范围；返回名称、入口、签名及外部或 thunk 属性；只读。

何时使用：浏览函数集合或寻找候选目标时调用；已知函数内地址并需单项详情时改用 function_get；若候选函数过多需要按逆向目标快速排序且服务端启用了分诊插件，可配合 triage_rank_functions。
""",
            functions_list,
        ),
        ToolDefinition(
            "function_get",
            """读取包含指定地址的函数详情。

输入输出与副作用：输入程序会话标识和地址；返回 contained 或 unassigned 解析状态，命中时包含函数详情，未命中时明确说明地址不在 Ghidra Function body；只读。

何时使用：已知地址并需要所属函数时调用；需要遍历或分页发现函数时改用 functions_list。
            """,
            function_get,
            contract_version=2,
        ),
    )
    for definition in definitions:
        registry.register(definition)
