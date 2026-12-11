"""基于 Ghidra 重定位后程序内存与符号表的 C++ RTTI / vtable 检查器。

注意：所有指针槽必须从 ``program.getMemory()`` 读取（Ghidra 已应用 ELF RELA / PE 重定位），
不得直接读取原始磁盘文件字节，否则 PIE/SO 的 ``.data.rel.ro`` 在重定位前全为零。
"""

from __future__ import annotations

import struct
from typing import Any

from . import demangler

_GLOBAL_NAMESPACES = frozenset({"Global", "global", ""})
_MSVC_VFTABLE_MARKERS = ("vftable", "??_7")
_MSVC_COL_MARKERS = (
    "RTTI_Complete_Object_Locator",
    "RTTI Complete Object Locator",
    "??_R4",
)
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
        res = _call(symbol_table, method, True)
        if res is not None:
            return list(res)
    return []


def _pointer_size(program: Any) -> int:
    for size in (
        _call(program, "getDefaultPointerSize"),
        _call(_call(_call(program, "getAddressFactory"), "getDefaultAddressSpace"), "getPointerSize"),
    ):
        if size in (4, 8):
            return int(size)
    return 8


def _is_arm32(program: Any, ptr_size: int | None = None) -> bool:
    """判断目标程序是否为 32 位 ARM（支持 Thumb interworking bit0）。"""

    size = ptr_size if ptr_size is not None else _pointer_size(program)
    if size != 4:
        return False
    language = _call(program, "getLanguage")
    processor = _call(language, "getProcessor")
    if processor is not None:
        return str(processor).strip().upper() == "ARM"
    lang_id = _call(program, "getLanguageID") or _call(language, "getLanguageID")
    if lang_id is not None:
        lid = str(lang_id).strip().upper()
        if lid.startswith(("AARCH64", "ARM64")):
            return False
        if lid == "ARM" or lid.startswith("ARM:") or "THUMB" in lid:
            return True
    return False


def _is_big_endian(program: Any, memory: Any) -> bool:
    for candidate in (memory, _call(program, "getLanguage")):
        res = _call(candidate, "isBigEndian")
        if res is not None:
            return bool(res)
    return False


def _make_address(program: Any, value: int, *, reference: Any | None = None) -> Any | None:
    if reference is not None and (addr := _call(reference, "getNewAddress", value)) is not None:
        return addr
    space = _call(_call(program, "getAddressFactory"), "getDefaultAddressSpace")
    return _call(space, "getAddress", value)


def _read_pointer(memory: Any, address: Any, ptr_size: int, big_endian: bool) -> int | None:
    """从 Ghidra 重定位后的程序内存中读取一个指针槽值。"""

    if memory is None or address is None:
        return None
    if _call(memory, "contains", address, default=True) is False:
        return None
    if callable(getattr(memory, "getBytes", None)):
        buf = bytearray(ptr_size)
        try:
            read_count = memory.getBytes(address, buf)
            if read_count is None or int(read_count) == ptr_size:
                fmt = (">Q" if big_endian else "<Q") if ptr_size == 8 else (">I" if big_endian else "<I")
                return int(struct.unpack(fmt, bytes(buf))[0])
        except Exception:
            pass
    val = _call(memory, "getLong" if ptr_size == 8 else "getInt", address)
    if val is None:
        return None
    return int(val) & (0xFFFFFFFFFFFFFFFF if ptr_size == 8 else 0xFFFFFFFF)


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
    if ns is None:
        ns = _call(parent, "getName", default="")
    ns_str = str(ns or "")
    return "" if ns_str in _GLOBAL_NAMESPACES else ns_str


def _clean_msvc_class_name(raw_name: str, namespace: str) -> str:
    if raw_name.startswith(("??_7", "??_R4", "??_R0")):
        demangled = demangler.demangle_names([raw_name], scheme="msvc")[0].get("demangled")
        if isinstance(demangled, str) and demangled:
            for suffix in (
                "::`vftable'",
                "::`RTTI Complete Object Locator'",
                " `RTTI Type Descriptor'",
            ):
                if demangled.endswith(suffix):
                    return demangled[: -len(suffix)].strip()
            return demangled
    if namespace:
        return namespace
    for suffix in (
        "::vftable",
        "::RTTI_Complete_Object_Locator",
        "::RTTI Complete Object Locator",
        "_vftable",
    ):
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
    if namespace:
        return namespace
    return raw_name


def _demangle_method_name(name: str) -> str | None:
    scheme = demangler.detect_scheme(name)
    if scheme == "unknown":
        return None
    item = demangler.demangle_names([name], scheme=scheme)[0]
    val = item.get("demangled")
    return val if isinstance(val, str) and val != name else None


def _resolve_target(
    program: Any,
    memory: Any,
    function_manager: Any,
    symbol_table: Any,
    target_val: int,
    reference_addr: Any,
    *,
    clear_thumb_bit: bool = False,
) -> tuple[Any | None, str | None, bool]:
    """将指针值解析为 (target_address, name, is_valid_code_target)。"""

    if target_val == 0:
        return None, None, False
    lookup_val = target_val & ~1 if clear_thumb_bit else target_val
    if lookup_val == 0:
        return None, None, False
    target_addr = _make_address(program, lookup_val, reference=reference_addr)
    if target_addr is None:
        return None, None, False
    if function_manager is not None:
        get_fn = getattr(function_manager, "getFunctionAt", None)
        if callable(get_fn):
            fn = get_fn(target_addr)
            if fn is not None:
                return target_addr, str(fn.getName()), True
    if _is_executable_address(memory, target_addr) and symbol_table is not None:
        get_sym = getattr(symbol_table, "getPrimarySymbol", None)
        if callable(get_sym):
            sym = get_sym(target_addr)
            if sym is not None:
                return target_addr, str(sym.getName()), True
    return target_addr, None, False


def _scan_vtable_methods(
    program: Any,
    memory: Any,
    function_manager: Any,
    symbol_table: Any,
    vtable_addr: Any,
    *,
    abi: str,
    ptr_size: int,
    big_endian: bool,
    max_methods: int,
    known_vtable_addrs: set[str],
    is_arm32: bool = False,
) -> tuple[list[dict[str, object]], str | None]:
    """从重定位内存扫描虚表槽，返回 (methods, inferred_rtti_address)。"""

    inferred_rtti: str | None = None
    start_slot = 0

    if abi == "itanium":
        # Itanium C++ ABI: slot 0 = offset-to-top, slot 1 = typeinfo pointer, slot 2+ = virtual methods.
        slot0 = _read_pointer(memory, vtable_addr, ptr_size, big_endian)
        _, _, slot0_is_code = (
            _resolve_target(
                program,
                memory,
                function_manager,
                symbol_table,
                slot0,
                vtable_addr,
                clear_thumb_bit=is_arm32,
            )
            if slot0 is not None
            else (None, None, False)
        )
        if not slot0_is_code:
            slot1_addr = vtable_addr.add(ptr_size)
            slot1 = _read_pointer(memory, slot1_addr, ptr_size, big_endian)
            if slot1 is not None and slot1 != 0:
                rtti_addr = _make_address(program, slot1, reference=vtable_addr)
                if rtti_addr is not None:
                    inferred_rtti = str(rtti_addr)
            start_slot = 2
    elif abi == "msvc":
        # MSVC 在 vftable[-1] 处保存 Complete Object Locator 指针。
        subtract = getattr(vtable_addr, "subtract", None)
        if callable(subtract):
            try:
                col_slot = subtract(ptr_size)
                col_ptr = _read_pointer(memory, col_slot, ptr_size, big_endian)
                if col_ptr is not None and col_ptr != 0:
                    col_addr = _make_address(program, col_ptr, reference=vtable_addr)
                    if col_addr is not None:
                        inferred_rtti = str(col_addr)
            except Exception:
                pass

    methods: list[dict[str, object]] = []
    for method_idx in range(max_methods):
        slot_offset = (start_slot + method_idx) * ptr_size
        slot_addr = vtable_addr.add(slot_offset) if slot_offset > 0 else vtable_addr
        if method_idx > 0 and str(slot_addr) in known_vtable_addrs:
            break
        ptr_val = _read_pointer(memory, slot_addr, ptr_size, big_endian)
        if ptr_val is None or ptr_val == 0:
            break
        target_addr, name, is_valid = _resolve_target(
            program,
            memory,
            function_manager,
            symbol_table,
            ptr_val,
            vtable_addr,
            clear_thumb_bit=is_arm32,
        )
        if not is_valid or target_addr is None or name is None:
            break
        method_entry: dict[str, object] = {
            "index": method_idx,
            "slot_address": str(slot_addr),
            "target_address": str(target_addr),
            "name": name,
            "demangled": _demangle_method_name(name),
        }
        if is_arm32:
            is_thumb = bool(ptr_val & 1)
            entry_val = ptr_val & ~1
            method_entry["isa_mode"] = "thumb" if is_thumb else "arm"
            method_entry["interworking_address"] = (
                hex(entry_val | 1) if is_thumb else hex(entry_val)
            )
        methods.append(method_entry)
    return methods, inferred_rtti


def extract_rtti_classes(
    program: Any,
    *,
    contains: str | None = None,
    limit: int = 50,
    offset: int = 0,
    include_vtable_methods: bool = True,
    max_methods: int = 64,
) -> dict[str, object]:
    """从 Ghidra 重定位后的程序内存与符号表提取 MSVC / Itanium C++ RTTI 与虚表信息。"""

    memory = program.getMemory()
    symbol_table = program.getSymbolTable()
    function_manager = (
        program.getFunctionManager() if callable(getattr(program, "getFunctionManager", None)) else None
    )
    ptr_size = _pointer_size(program)
    big_endian = _is_big_endian(program, memory)
    is_arm32 = _is_arm32(program, ptr_size)

    symbols = _iter_symbols(symbol_table)
    records: dict[tuple[str, str], dict[str, Any]] = {}
    known_vtable_addrs: set[str] = set()

    for symbol in symbols:
        raw_name = str(symbol.getName())
        addr = symbol.getAddress()
        if addr is None:
            continue
        namespace = _parent_namespace_name(symbol)

        is_msvc_vftable = any(marker in raw_name for marker in _MSVC_VFTABLE_MARKERS)
        is_msvc_col = any(marker in raw_name for marker in _MSVC_COL_MARKERS)
        is_itanium_vtable = raw_name.startswith(_ITANIUM_VTABLE_PREFIXES) or (
            raw_name == "vtable" and bool(namespace)
        )
        is_itanium_typeinfo = raw_name.startswith(_ITANIUM_TYPEINFO_PREFIXES) or (
            raw_name == "typeinfo" and bool(namespace)
        )

        if is_msvc_vftable or is_msvc_col:
            abi, class_name, is_vtable = "msvc", _clean_msvc_class_name(raw_name, namespace), is_msvc_vftable
        elif is_itanium_vtable or is_itanium_typeinfo:
            abi, class_name, is_vtable = "itanium", _clean_itanium_class_name(raw_name, namespace), is_itanium_vtable
        else:
            continue
        entry = records.setdefault(
            (abi, class_name),
            {"name": class_name, "abi": abi, "vtable_addr_obj": None, "vtable_address": None, "rtti_address": None, "symbol": raw_name},
        )
        if is_vtable:
            entry["vtable_addr_obj"] = addr
            entry["vtable_address"] = str(addr)
            entry["symbol"] = raw_name
            known_vtable_addrs.add(str(addr))
        elif entry["rtti_address"] is None:
            entry["rtti_address"] = str(addr)

    needle = contains.strip().lower() if isinstance(contains, str) and contains.strip() else None
    all_classes: list[dict[str, object]] = []
    abis_seen: set[str] = set()

    for (_, _), entry in sorted(
        records.items(),
        key=lambda item: (
            str(item[1]["name"]).lower(),
            str(item[1]["vtable_address"] or item[1]["rtti_address"] or ""),
        ),
    ):
        vtable_addr = entry["vtable_addr_obj"]
        methods: list[dict[str, object]] = []
        inferred_rtti: str | None = None
        if vtable_addr is not None:
            methods, inferred_rtti = _scan_vtable_methods(
                program,
                memory,
                function_manager,
                symbol_table,
                vtable_addr,
                abi=entry["abi"],
                ptr_size=ptr_size,
                big_endian=big_endian,
                max_methods=max_methods,
                known_vtable_addrs=known_vtable_addrs,
                is_arm32=is_arm32,
            )
        rtti_address = entry["rtti_address"] or inferred_rtti
        item: dict[str, object] = {
            "name": entry["name"],
            "abi": entry["abi"],
            "vtable_address": entry["vtable_address"],
            "rtti_address": rtti_address,
            "symbol": entry["symbol"],
            "method_count": len(methods),
            "methods": methods if include_vtable_methods else [],
        }
        if needle is not None:
            haystacks = [
                str(item["name"]).lower(),
                str(item["symbol"]).lower(),
                *(str(m["name"]).lower() for m in methods),
                *(str(m["demangled"]).lower() for m in methods if m.get("demangled")),
            ]
            if not any(needle in text for text in haystacks):
                continue
        abis_seen.add(str(entry["abi"]))
        all_classes.append(item)

    total = len(all_classes)
    safe_offset = max(0, int(offset))
    safe_limit = max(1, int(limit))
    page = all_classes[safe_offset : safe_offset + safe_limit]
    if not abis_seen:
        abi_summary = "none"
    elif len(abis_seen) == 1:
        abi_summary = next(iter(abis_seen))
    else:
        abi_summary = "mixed"

    return {
        "abi": abi_summary,
        "memory_source": "ghidra_relocated_memory",
        "total": total,
        "offset": safe_offset,
        "limit": safe_limit,
        "has_more": safe_offset + len(page) < total,
        "classes": page,
    }
