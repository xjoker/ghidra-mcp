"""基于 Ghidra 重定位后程序内存与符号表的 C++ RTTI / vtable 检查器。"""

from __future__ import annotations

import struct
from typing import Any

from . import demangler

_GLOBAL_NAMESPACES = frozenset({"Global", "global", ""})
_MSVC_VFTABLE_MARKERS = ("vftable", "??_7")
_MSVC_COL_MARKERS = ("RTTI_Complete_Object_Locator", "RTTI Complete Object Locator", "??_R4")
_ITANIUM_VTABLE_PREFIXES = ("_ZTV", "__ZTV")
_ITANIUM_TYPEINFO_PREFIXES = ("_ZTI", "__ZTI")


def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _iter_symbols(symbol_table: Any) -> list[Any]:
    for method in ("getAllSymbols", "getSymbolIterator"):
        if (res := _call(symbol_table, method, True)) is not None:
            return list(res)
    return []


def _pointer_size(program: Any) -> int:
    for size in (_call(program, "getDefaultPointerSize"), _call(_call(_call(program, "getAddressFactory"), "getDefaultAddressSpace"), "getPointerSize")):
        if size in (4, 8):
            return int(size)
    return 8


def _is_arm32(program: Any, ptr_size: int | None = None) -> bool:
    if (ptr_size if ptr_size is not None else _pointer_size(program)) != 4:
        return False
    lang = _call(program, "getLanguage")
    if (proc := _call(lang, "getProcessor")) is not None:
        return str(proc).strip().upper() == "ARM"
    if (lang_id := _call(program, "getLanguageID") or _call(lang, "getLanguageID")) is not None:
        lid = str(lang_id).strip().upper()
        return not lid.startswith(("AARCH64", "ARM64")) and (lid == "ARM" or lid.startswith("ARM:") or "THUMB" in lid)
    return False


def _is_big_endian(program: Any, memory: Any) -> bool:
    for cand in (memory, _call(program, "getLanguage")):
        if (res := _call(cand, "isBigEndian")) is not None:
            return bool(res)
    return False


def _make_address(program: Any, value: int, *, reference: Any | None = None) -> Any | None:
    if reference is not None and (addr := _call(reference, "getNewAddress", value)) is not None:
        return addr
    return _call(_call(_call(program, "getAddressFactory"), "getDefaultAddressSpace"), "getAddress", value)


def _read_pointer(memory: Any, address: Any, ptr_size: int, big_endian: bool) -> int | None:
    if memory is None or address is None or _call(memory, "contains", address, default=True) is False:
        return None
    if callable(getattr(memory, "getBytes", None)):
        from .memory_cache import read_memory_bytes_java_safe

        try:
            raw = read_memory_bytes_java_safe(memory, address, ptr_size)
            if raw is not None and len(raw) == ptr_size:
                return int(struct.unpack((">" if big_endian else "<") + ("Q" if ptr_size == 8 else "I"), raw)[0])
        except Exception:
            pass
    val = _call(memory, "getLong" if ptr_size == 8 else "getInt", address)
    return None if val is None else int(val) & (0xFFFFFFFFFFFFFFFF if ptr_size == 8 else 0xFFFFFFFF)


def _is_executable_address(memory: Any, address: Any) -> bool:
    if memory is None or address is None:
        return False
    if not callable(getattr(memory, "getBlock", None)):
        return True
    block = memory.getBlock(address)
    return False if block is None else bool(_call(block, "isExecute", default=True))


def _parent_namespace_name(symbol: Any) -> str:
    parent = _call(symbol, "getParentNamespace")
    if parent is None:
        return ""
    ns = _call(parent, "getName", True)
    ns_str = str((_call(parent, "getName", default="") if ns is None else ns) or "")
    return "" if ns_str in _GLOBAL_NAMESPACES else ns_str


def _clean_msvc_class_name(raw_name: str, namespace: str) -> str:
    if raw_name.startswith(("??_7", "??_R4", "??_R0")):
        demangled = demangler.demangle_names([raw_name], scheme="msvc")[0].get("demangled")
        if isinstance(demangled, str) and demangled:
            for suffix in ("::`vftable'", "::`RTTI Complete Object Locator'", " `RTTI Type Descriptor'"):
                if demangled.endswith(suffix):
                    return demangled[: -len(suffix)].strip()
            return demangled
    if namespace:
        return namespace
    for suffix in ("::vftable", "::RTTI_Complete_Object_Locator", "::RTTI Complete Object Locator", "_vftable"):
        if raw_name.endswith(suffix):
            return raw_name[: -len(suffix)].strip()
    return raw_name


def _clean_itanium_class_name(raw_name: str, namespace: str) -> str:
    if raw_name.startswith((*_ITANIUM_VTABLE_PREFIXES, *_ITANIUM_TYPEINFO_PREFIXES)):
        demangled = demangler.demangle_names([raw_name], scheme="itanium")[0].get("demangled")
        if isinstance(demangled, str) and demangled:
            for prefix in ("vtable for ", "typeinfo for "):
                if demangled.startswith(prefix):
                    return demangled[len(prefix) :].strip()
            return demangled
    return namespace or raw_name


def _demangle_method_name(name: str) -> str | None:
    if (scheme := demangler.detect_scheme(name)) == "unknown":
        return None
    val = demangler.demangle_names([name], scheme=scheme)[0].get("demangled")
    return val if isinstance(val, str) and val != name else None


def _resolve_target(
    program: Any, memory: Any, function_manager: Any, symbol_table: Any,
    target_val: int, reference_addr: Any, *, clear_thumb_bit: bool = False,
) -> tuple[Any | None, str | None, bool]:
    lookup_val = (target_val & ~1) if clear_thumb_bit else target_val
    if target_val == 0 or lookup_val == 0 or (target_addr := _make_address(program, lookup_val, reference=reference_addr)) is None:
        return None, None, False
    if (fn := _call(function_manager, "getFunctionAt", target_addr)) is not None:
        return target_addr, str(fn.getName()), True
    if _is_executable_address(memory, target_addr) and (sym := _call(symbol_table, "getPrimarySymbol", target_addr)) is not None:
        return target_addr, str(sym.getName()), True
    return target_addr, None, False


def _scan_vtable_methods(
    program: Any, memory: Any, function_manager: Any, symbol_table: Any, vtable_addr: Any,
    *, abi: str, ptr_size: int, big_endian: bool, max_methods: int, known_vtable_addrs: set[str], is_arm32: bool = False,
) -> tuple[list[dict[str, object]], str | None]:
    inferred_rtti, start_slot = None, 0
    if abi == "itanium":
        slot0 = _read_pointer(memory, vtable_addr, ptr_size, big_endian)
        slot0_is_code = _resolve_target(program, memory, function_manager, symbol_table, slot0, vtable_addr, clear_thumb_bit=is_arm32)[2] if slot0 is not None else False
        if not slot0_is_code:
            slot1 = _read_pointer(memory, vtable_addr.add(ptr_size), ptr_size, big_endian)
            if slot1 and (rtti_addr := _make_address(program, slot1, reference=vtable_addr)) is not None:
                inferred_rtti = str(rtti_addr)
            start_slot = 2
    elif abi == "msvc" and (col_slot := _call(vtable_addr, "subtract", ptr_size)) is not None:
        col_ptr = _read_pointer(memory, col_slot, ptr_size, big_endian)
        if col_ptr and (col_addr := _make_address(program, col_ptr, reference=vtable_addr)) is not None:
            inferred_rtti = str(col_addr)

    methods: list[dict[str, object]] = []
    for idx in range(max_methods):
        off = (start_slot + idx) * ptr_size
        slot_addr = vtable_addr.add(off) if off > 0 else vtable_addr
        if idx > 0 and str(slot_addr) in known_vtable_addrs:
            break
        if not (ptr_val := _read_pointer(memory, slot_addr, ptr_size, big_endian)):
            break
        target_addr, name, is_valid = _resolve_target(program, memory, function_manager, symbol_table, ptr_val, vtable_addr, clear_thumb_bit=is_arm32)
        if not is_valid or target_addr is None or name is None:
            break
        entry: dict[str, object] = {
            "index": idx, "slot_address": str(slot_addr), "target_address": str(target_addr),
            "name": name, "demangled": _demangle_method_name(name),
        }
        if is_arm32:
            is_thumb, entry_val = bool(ptr_val & 1), ptr_val & ~1
            entry["isa_mode"] = "thumb" if is_thumb else "arm"
            entry["interworking_address"] = hex(entry_val | 1 if is_thumb else entry_val)
        methods.append(entry)
    return methods, inferred_rtti


def extract_rtti_classes(
    program: Any, *, contains: str | None = None, limit: int = 50, offset: int = 0,
    include_vtable_methods: bool = True, max_methods: int = 64,
) -> dict[str, object]:
    """从 Ghidra 重定位后的程序内存与符号表提取 MSVC / Itanium C++ RTTI 与虚表信息。"""
    memory, symbol_table, function_manager = program.getMemory(), program.getSymbolTable(), _call(program, "getFunctionManager")
    ptr_size, big_endian = _pointer_size(program), _is_big_endian(program, memory)
    is_arm32 = _is_arm32(program, ptr_size)
    records: dict[tuple[str, str], dict[str, Any]] = {}
    known_vtable_addrs: set[str] = set()

    for symbol in _iter_symbols(symbol_table):
        raw_name, addr = str(symbol.getName()), symbol.getAddress()
        if addr is None:
            continue
        ns = _parent_namespace_name(symbol)
        is_msvc_vft = any(m in raw_name for m in _MSVC_VFTABLE_MARKERS)
        is_msvc_col = any(m in raw_name for m in _MSVC_COL_MARKERS)
        is_it_vt = raw_name.startswith(_ITANIUM_VTABLE_PREFIXES) or (raw_name == "vtable" and bool(ns))
        is_it_ti = raw_name.startswith(_ITANIUM_TYPEINFO_PREFIXES) or (raw_name == "typeinfo" and bool(ns))
        if is_msvc_vft or is_msvc_col:
            abi, cls, is_vt = "msvc", _clean_msvc_class_name(raw_name, ns), is_msvc_vft
        elif is_it_vt or is_it_ti:
            abi, cls, is_vt = "itanium", _clean_itanium_class_name(raw_name, ns), is_it_vt
        else:
            continue
        entry = records.setdefault((abi, cls), {"name": cls, "abi": abi, "vtable_addr_obj": None, "vtable_address": None, "rtti_address": None, "symbol": raw_name})
        if is_vt:
            entry["vtable_addr_obj"], entry["vtable_address"], entry["symbol"] = addr, str(addr), raw_name
            known_vtable_addrs.add(str(addr))
        elif entry["rtti_address"] is None:
            entry["rtti_address"] = str(addr)

    needle = contains.strip().lower() if isinstance(contains, str) and contains.strip() else None
    all_classes: list[dict[str, object]] = []
    abis_seen: set[str] = set()
    for _, entry in sorted(records.items(), key=lambda kv: (str(kv[1]["name"]).lower(), str(kv[1]["vtable_address"] or kv[1]["rtti_address"] or ""))):
        methods, inferred_rtti = (
            _scan_vtable_methods(program, memory, function_manager, symbol_table, entry["vtable_addr_obj"], abi=entry["abi"], ptr_size=ptr_size, big_endian=big_endian, max_methods=max_methods, known_vtable_addrs=known_vtable_addrs, is_arm32=is_arm32)
            if entry["vtable_addr_obj"] is not None
            else ([], None)
        )
        item: dict[str, object] = {
            "name": entry["name"], "abi": entry["abi"], "vtable_address": entry["vtable_address"],
            "rtti_address": entry["rtti_address"] or inferred_rtti, "symbol": entry["symbol"],
            "method_count": len(methods), "methods": methods if include_vtable_methods else [],
        }
        if needle is not None:
            haystacks = [str(item["name"]).lower(), str(item["symbol"]).lower(), *(str(m["name"]).lower() for m in methods), *(str(m["demangled"]).lower() for m in methods if m.get("demangled"))]
            if not any(needle in h for h in haystacks):
                continue
        abis_seen.add(str(entry["abi"]))
        all_classes.append(item)

    total, safe_offset, safe_limit = len(all_classes), max(0, int(offset)), max(1, int(limit))
    page = all_classes[safe_offset : safe_offset + safe_limit]
    abi_summary = "none" if not abis_seen else (next(iter(abis_seen)) if len(abis_seen) == 1 else "mixed")
    return {"abi": abi_summary, "memory_source": "ghidra_relocated_memory", "total": total, "offset": safe_offset, "limit": safe_limit, "has_more": safe_offset + len(page) < total, "classes": page}
