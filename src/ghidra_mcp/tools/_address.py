from __future__ import annotations

import re
from typing import Any, NoReturn

class ToolInputError(ValueError):
    """客户端参数无效；作为结构化工具错误返回，而不是未预期异常。"""


_HEX_OFFSET_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _to_java_long(offset: int) -> Any:
    """在 JVM 已启动时显式转为 Java long，避免超过 32 位的 Python int 触发 JPype int 溢出。"""

    try:
        import jpype

        if jpype.isJVMStarted():
            return jpype.JLong(offset)
    except Exception:
        pass
    return offset


def address_from_space(api: Any, offset: int, space_name: str | None = None) -> Any | None:
    """通过 AddressFactory / AddressSpace.getAddress(long) 规范化解析地址偏移。"""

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
        return get_addr(_to_java_long(offset))
    except Exception:
        try:
            return get_addr(offset)
        except Exception:
            return None


def _is_memory_address(addr: Any) -> bool:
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


def _function_thunk_memory_addresses(fn: Any) -> list[Any]:
    if fn is None:
        return []
    get_thunks = getattr(fn, "getFunctionThunkAddresses", None)
    if not callable(get_thunks):
        return []
    raw_thunks: Any = None
    try:
        raw_thunks = get_thunks(True)
    except TypeError:
        try:
            raw_thunks = get_thunks()
        except Exception:
            raw_thunks = None
    except Exception:
        raw_thunks = None
    if not raw_thunks:
        return []
    out: list[Any] = []
    try:
        for addr in raw_thunks:
            if addr is not None and _is_memory_address(addr):
                out.append(addr)
    except Exception:
        return []
    return out


def _symbol_namespace_matches(sym: Any, ns_want: str) -> bool:
    get_ns = getattr(sym, "getParentNamespace", None)
    if not callable(get_ns):
        return False
    try:
        ns_obj = get_ns()
    except Exception:
        return False
    if ns_obj is None:
        return False
    actual = str(ns_obj).strip().strip("<>").lower()
    target = ns_want.strip().strip("<>").lower()
    return bool(actual) and (actual == target or actual.endswith(f"::{target}"))


def _collect_symbol_candidates(
    api: Any, program: Any, cand: str, *, ns_want: str | None
) -> list[tuple[int, int, Any]]:
    """Collect (ns_penalty, priority, address) candidates for a single symbol name."""
    candidates: list[tuple[int, int, Any]] = []
    seen_ids: set[tuple[str, int]] = set()

    def _add(priority: int, addr: Any, *, ns_matched: bool = True) -> None:
        if addr is None:
            return
        ns_pen = 0 if (ns_want is None or ns_matched) else 1
        key = (str(addr), priority)
        if key not in seen_ids:
            seen_ids.add(key)
            candidates.append((ns_pen, priority, addr))

    fm = get_fm() if callable(get_fm := getattr(program, "getFunctionManager", None)) else None
    sym_table = get_st() if callable(get_st := getattr(program, "getSymbolTable", None)) else None
    ext_mgr = get_em() if callable(get_em := getattr(program, "getExternalManager", None)) else None

    def _consider_function(fn: Any, *, ns_matched: bool = True) -> None:
        if fn is None:
            return
        ep = get_ep() if callable(get_ep := getattr(fn, "getEntryPoint", None)) else None
        is_ext = False
        if callable(ext_fn := getattr(fn, "isExternal", None)):
            try:
                is_ext = bool(ext_fn())
            except Exception:
                is_ext = False
        if not is_ext and _is_memory_address(ep):
            _add(0, ep, ns_matched=ns_matched)
            return
        for thunk_addr in _function_thunk_memory_addresses(fn):
            _add(1, thunk_addr, ns_matched=ns_matched)
        if ep is not None:
            _add(4, ep, ns_matched=ns_matched)

    if callable(get_global_fns := getattr(api, "getGlobalFunctions", None)):
        try:
            for fn in get_global_fns(cand) or ():
                _consider_function(fn, ns_matched=ns_want is None)
        except Exception:
            pass

    if sym_table is not None:
        raw_syms: list[Any] = []
        for method_name in ("getGlobalSymbols", "getSymbols"):
            if callable(getter := getattr(sym_table, method_name, None)):
                try:
                    found = getter(cand)
                    if found is not None:
                        for sym in found:
                            raw_syms.append(sym)
                except Exception:
                    pass
        for sym in raw_syms:
            if not callable(get_addr := getattr(sym, "getAddress", None)):
                continue
            try:
                addr = get_addr()
            except Exception:
                continue
            if addr is None:
                continue
            ns_ok = True if ns_want is None else _symbol_namespace_matches(sym, ns_want)
            is_ext = False
            if callable(ext_check := getattr(sym, "isExternal", None)):
                try:
                    is_ext = bool(ext_check())
                except Exception:
                    is_ext = False
            fn_at = None
            if fm is not None and callable(get_fn_at := getattr(fm, "getFunctionAt", None)):
                try:
                    fn_at = get_fn_at(addr)
                except Exception:
                    fn_at = None
            if fn_at is not None:
                _consider_function(fn_at, ns_matched=ns_ok)
            elif not is_ext and _is_memory_address(addr):
                _add(2, addr, ns_matched=ns_ok)
            else:
                _add(4, addr, ns_matched=ns_ok)

    if ext_mgr is not None and not any(pri <= 2 for _, pri, _ in candidates):
        locs: list[Any] = []
        if callable(get_locs := getattr(ext_mgr, "getExternalLocations", None)):
            try:
                found_locs = get_locs(None, cand)
                if found_locs is not None:
                    locs.extend(found_locs)
            except TypeError:
                pass
            except Exception:
                pass
            if not locs and callable(get_libs := getattr(ext_mgr, "getExternalLibraryNames", None)):
                try:
                    for lib in get_libs() or ():
                        try:
                            lib_locs = get_locs(lib, cand)
                        except TypeError:
                            lib_locs = [
                                loc
                                for loc in (get_locs(lib) or ())
                                if callable(gl := getattr(loc, "getLabel", None)) and str(gl()) == cand
                            ]
                        if lib_locs:
                            locs.extend(lib_locs)
                except Exception:
                    pass
        for loc in locs:
            ns_ok = True
            if ns_want is not None and callable(get_lib := getattr(loc, "getLibraryName", None)):
                try:
                    lib_name = str(get_lib()).strip().strip("<>").lower()
                    want_low = ns_want.strip().strip("<>").lower()
                    ns_ok = want_low in ("external", lib_name)
                except Exception:
                    ns_ok = False
            loc_fn = get_fn() if callable(get_fn := getattr(loc, "getFunction", None)) else None
            if loc_fn is not None:
                _consider_function(loc_fn, ns_matched=ns_ok)
            mem_addr = get_a() if callable(get_a := getattr(loc, "getAddress", None)) else None
            if mem_addr is not None and _is_memory_address(mem_addr):
                _add(3, mem_addr, ns_matched=ns_ok)
            ext_addr = get_ea() if callable(get_ea := getattr(loc, "getExternalSpaceAddress", None)) else None
            if ext_addr is not None:
                _add(4, ext_addr, ns_matched=ns_ok)

    return candidates


def _resolve_symbol_address(api: Any, raw: str) -> Any | None:
    if not raw or any(ch.isspace() for ch in raw):
        return None
    get_program = getattr(api, "getCurrentProgram", None)
    program = get_program() if callable(get_program) else None
    if program is None:
        return None

    ns_want: str | None = None
    sym_name = raw
    if "::" in raw:
        ns_part, _, name_part = raw.rpartition("::")
        if ns_part.strip() and name_part.strip():
            ns_want, sym_name = ns_part.strip(), name_part.strip()

    primary = _collect_symbol_candidates(api, program, sym_name, ns_want=ns_want)
    if primary:
        primary.sort(key=lambda item: (item[0], item[1]))
        return primary[0][2]

    if ns_want is None:
        alt = sym_name[1:] if sym_name.startswith("_") and len(sym_name) > 1 else f"_{sym_name}"
        secondary = _collect_symbol_candidates(api, program, alt, ns_want=None)
        if secondary:
            secondary.sort(key=lambda item: (item[0], item[1]))
            return secondary[0][2]
    return None


def parse_address(api: Any, value: str | int) -> Any:
    """统一解析地址：同时支持 Python int（含 64 位大地址）与常见字符串格式（0x... / hex / space:hex / 符号）。"""

    if value is None or isinstance(value, bool):
        raise ToolInputError(f"无法解析地址：{value}")

    if isinstance(value, int):
        if value < 0:
            raise ToolInputError(f"无法解析地址：{value}")
        resolved = address_from_space(api, value)
        if resolved is not None:
            return resolved
        address = None
        try:
            address = api.toAddr(f"0x{value:x}")
        except Exception:
            address = None
        if address is None:
            try:
                address = api.toAddr(f"{value:x}")
            except Exception:
                address = None
        if address is None:
            try:
                address = api.toAddr(_to_java_long(value))
            except Exception:
                address = None
        if address is None:
            raise ToolInputError(f"无法解析地址：{value}")
        return address

    raw = str(value).strip()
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
            resolved = address_from_space(api, offset, space_name=space_name)
            if resolved is not None:
                return resolved

    try:
        address = api.toAddr(raw)
    except Exception:
        address = None
    if address is None and _HEX_OFFSET_RE.fullmatch(hex_part):
        try:
            offset = int(hex_part, 16)
        except ValueError:
            offset = -1
        if offset >= 0:
            if space_name:
                try:
                    address = api.toAddr(f"{space_name}:{offset:x}")
                except Exception:
                    address = None
            else:
                try:
                    address = api.toAddr(f"{offset:x}")
                except Exception:
                    address = None
                if address is None:
                    try:
                        address = api.toAddr(_to_java_long(offset))
                    except Exception:
                        address = None
    if address is None:
        address = _resolve_symbol_address(api, raw)
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address


def _safe_addr_call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _extract_addr_offset(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    off = _safe_addr_call(value, "getOffset")
    if off is not None and not isinstance(off, bool):
        try:
            off_int = int(off)
            return off_int if off_int >= 0 else None
        except Exception:
            pass
    text = str(value).strip()
    if "::" in text:
        text = text.rsplit("::", 1)[-1].strip()
    elif ":" in text:
        text = text.rsplit(":", 1)[-1].strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        off_int = int(text, 16) if text else -1
        return off_int if off_int >= 0 else None
    except ValueError:
        return None


def _block_permissions(block: Any) -> str | None:
    if not any(callable(getattr(block, m, None)) for m in ("isRead", "isWrite", "isExecute")):
        return None
    return "".join(
        ch if bool(_safe_addr_call(block, m, default=False)) else "-"
        for ch, m in (("r", "isRead"), ("w", "isWrite"), ("x", "isExecute"))
    )


def _block_bounds(block: Any) -> tuple[int | None, int | None]:
    start_off = _extract_addr_offset(_safe_addr_call(block, "getStart"))
    end_off = _extract_addr_offset(_safe_addr_call(block, "getEnd"))
    raw_size = _safe_addr_call(block, "getSize")
    size: int | None = None
    if raw_size is not None and not isinstance(raw_size, bool):
        try:
            size = int(raw_size)
        except Exception:
            size = None
    if size is not None and size <= 0:
        return None, None
    if end_off is None and start_off is not None and size is not None and size > 0:
        end_off = start_off + size - 1
    return start_off, end_off


def classify_memory_address(program: Any, addr: Any) -> dict[str, Any] | None:
    """Classify a resolved address against the program's memory map.

    Returns one of four classifications:
    - ``unmapped_address``: address is not covered by any memory block
    - ``uninitialized_block``: block is uninitialized (e.g., ``.bss``) or ``---`` (e.g., ``__PAGEZERO``)
    - ``non_executable_block``: initialized non-executable block (e.g., ``.rodata``, ``__cstring``, ``__got``)
    - ``executable_unassigned``: initialized executable block
    Returns ``None`` if the program exposes no memory map.
    """
    if program is None or addr is None:
        return None
    memory = _safe_addr_call(program, "getMemory")
    if memory is None:
        return None
    has_get_block = callable(getattr(memory, "getBlock", None))
    has_get_blocks = callable(getattr(memory, "getBlocks", None))
    if not has_get_block and not has_get_blocks:
        return None

    addr_off = _extract_addr_offset(addr)
    blocks = list(_safe_addr_call(memory, "getBlocks", default=()) or ()) if has_get_blocks else []

    min_init: int | None = None
    max_init: int | None = None
    for blk in blocks:
        has_init = callable(getattr(blk, "isInitialized", None))
        if has_init and not bool(_safe_addr_call(blk, "isInitialized", default=True)):
            continue
        if _block_permissions(blk) == "---":
            continue
        b_start, b_end = _block_bounds(blk)
        if b_start is not None and b_end is not None:
            min_init = b_start if min_init is None else min(min_init, b_start)
            max_init = b_end if max_init is None else max(max_init, b_end)

    valid_range = [f"0x{min_init:x}", f"0x{max_init:x}"] if (min_init is not None and max_init is not None) else None

    block = _safe_addr_call(memory, "getBlock", addr) if has_get_block else None
    if block is None and not has_get_block and blocks:
        for blk in blocks:
            if callable(getattr(blk, "contains", None)) and bool(_safe_addr_call(blk, "contains", addr, default=False)):
                block = blk
                break
            b_start, b_end = _block_bounds(blk)
            if addr_off is not None and b_start is not None and b_end is not None and b_start <= addr_off <= b_end:
                block = blk
                break

    if block is None:
        info: dict[str, Any] = {
            "classification": "unmapped_address",
            "mapped": False,
            "initialized": False,
            "executable": False,
            "block_name": None,
            "permissions": None,
            "valid_address_range": valid_range,
        }
        if addr_off is not None and min_init is not None and max_init is not None and valid_range is not None:
            shifted_right = addr_off >> 4
            if min_init <= shifted_right <= max_init:
                info["digit_typo_candidate"] = f"0x{shifted_right:x}"
                info["hint"] = (
                    f"Address 0x{addr_off:x} is outside mapped memory [{valid_range[0]}, {valid_range[1]}]; "
                    f"0x{addr_off:x} >> 4 = 0x{shifted_right:x} falls inside the valid range (possible extra hex digit typo)."
                )
            else:
                img_base = _extract_addr_offset(_safe_addr_call(program, "getImageBase"))
                if img_base is not None and img_base > 0 and addr_off < min_init:
                    rebased = addr_off + img_base
                    if min_init <= rebased <= max_init:
                        info["rebased_candidate"] = f"0x{rebased:x}"
                        info["hint"] = (
                            f"Address 0x{addr_off:x} is outside mapped memory [{valid_range[0]}, {valid_range[1]}]; "
                            f"adding image_base 0x{img_base:x} gives 0x{rebased:x}."
                        )
        return info

    raw_name = _safe_addr_call(block, "getName")
    block_name = str(raw_name) if raw_name is not None and str(raw_name) else None
    perms = _block_permissions(block)
    has_init = callable(getattr(block, "isInitialized", None))
    is_init = bool(_safe_addr_call(block, "isInitialized", default=True)) if has_init else True
    has_exec = callable(getattr(block, "isExecute", None))
    is_exec = bool(_safe_addr_call(block, "isExecute", default=True)) if has_exec else True

    if not is_init or perms == "---":
        return {
            "classification": "uninitialized_block",
            "mapped": True,
            "initialized": is_init,
            "executable": is_exec,
            "block_name": block_name,
            "permissions": perms,
            "valid_address_range": valid_range,
        }
    if not is_exec:
        return {
            "classification": "non_executable_block",
            "mapped": True,
            "initialized": True,
            "executable": False,
            "block_name": block_name,
            "permissions": perms,
        }
    return {
        "classification": "executable_unassigned",
        "mapped": True,
        "initialized": True,
        "executable": True,
        "block_name": block_name,
        "permissions": perms,
    }


def raise_uncontained_address_error(mem_info: dict[str, Any] | None) -> NoReturn:
    """Raise a SAF-48 literal-only ToolInputError for an address not in any function."""
    cls = mem_info.get("classification") if isinstance(mem_info, dict) else None
    if cls == "unmapped_address":
        raise ToolInputError("地址未包含在函数中：目标地址位于未映射内存区域，请核对程序有效地址范围")
    if cls == "uninitialized_block":
        raise ToolInputError("地址未包含在函数中：目标地址位于未初始化或不可访问内存段")
    if cls == "non_executable_block":
        raise ToolInputError("地址未包含在函数中：目标地址位于非可执行内存段")
    raise ToolInputError("地址未包含在函数中")
