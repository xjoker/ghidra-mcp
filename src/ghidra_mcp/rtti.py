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


def _iter_symbols(symbol_table: Any) -> list[Any]:
    get_all = getattr(symbol_table, "getAllSymbols", None)
    if callable(get_all):
        return list(get_all(True))
    get_iter = getattr(symbol_table, "getSymbolIterator", None)
    if callable(get_iter):
        return list(get_iter(True))
    return []


def _pointer_size(program: Any) -> int:
    get_size = getattr(program, "getDefaultPointerSize", None)
    if callable(get_size):
        size = int(get_size())
        if size in (4, 8):
            return size
    factory = getattr(program, "getAddressFactory", None)
    if callable(factory):
        space = factory().getDefaultAddressSpace()
        space_ptr = getattr(space, "getPointerSize", None)
        if callable(space_ptr):
            size = int(space_ptr())
            if size in (4, 8):
                return size
    return 8


def _is_big_endian(program: Any, memory: Any) -> bool:
    is_be = getattr(memory, "isBigEndian", None)
    if callable(is_be):
        return bool(is_be())
    lang = getattr(program, "getLanguage", None)
    if callable(lang):
        lang_be = getattr(lang(), "isBigEndian", None)
        if callable(lang_be):
            return bool(lang_be())
    return False


def _default_address_space(program: Any) -> Any | None:
    factory = getattr(program, "getAddressFactory", None)
    if not callable(factory):
        return None
    af = factory()
    get_space = getattr(af, "getDefaultAddressSpace", None)
    return get_space() if callable(get_space) else None


def _make_address(program: Any, value: int, *, reference: Any | None = None) -> Any | None:
    if reference is not None:
        get_new = getattr(reference, "getNewAddress", None)
        if callable(get_new):
            try:
                return get_new(value)
            except Exception:
                pass
    space = _default_address_space(program)
    if space is not None:
        get_addr = getattr(space, "getAddress", None)
        if callable(get_addr):
            try:
                return get_addr(value)
            except Exception:
                pass
    return None


def _read_pointer(memory: Any, address: Any, ptr_size: int, big_endian: bool) -> int | None:
    """从 Ghidra 重定位后的程序内存中读取一个指针槽值。"""

    if memory is None or address is None:
        return None
    contains = getattr(memory, "contains", None)
    if callable(contains) and not contains(address):
        return None
    # 优先使用 getBytes（与字节序解耦，避免有符号 int/long 扩展差异）
    get_bytes = getattr(memory, "getBytes", None)
    if callable(get_bytes):
        buf = bytearray(ptr_size)
        try:
            read_count = get_bytes(address, buf)
            if read_count is None or int(read_count) == ptr_size:
                fmt = (">Q" if big_endian else "<Q") if ptr_size == 8 else (">I" if big_endian else "<I")
                return int(struct.unpack(fmt, bytes(buf))[0])
        except Exception:
            pass
    # 回退到 Ghidra Memory.getLong / getInt（需屏蔽 Java 有符号位）
    try:
        if ptr_size == 8:
            get_long = getattr(memory, "getLong", None)
            if callable(get_long):
                return int(get_long(address)) & 0xFFFFFFFFFFFFFFFF
        else:
            get_int = getattr(memory, "getInt", None)
            if callable(get_int):
                return int(get_int(address)) & 0xFFFFFFFF
    except Exception:
        return None
    return None


def _is_executable_address(memory: Any, address: Any) -> bool:
    if memory is None or address is None:
        return False
    get_block = getattr(memory, "getBlock", None)
    if not callable(get_block):
        return True
    block = get_block(address)
    if block is None:
        return False
    is_exec = getattr(block, "isExecute", None)
    return bool(is_exec()) if callable(is_exec) else True


def _parent_namespace_name(symbol: Any) -> str:
    get_parent = getattr(symbol, "getParentNamespace", None)
    if not callable(get_parent):
        return ""
    parent = get_parent()
    if parent is None:
        return ""
    get_name = getattr(parent, "getName", None)
    if not callable(get_name):
        return ""
    try:
        ns = str(get_name(True))
    except TypeError:
        ns = str(get_name())
    return "" if ns in _GLOBAL_NAMESPACES else ns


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
) -> tuple[Any | None, str | None, bool]:
    """将指针值解析为 (target_address, name, is_valid_code_target)。"""

    if target_val == 0:
        return None, None, False
    target_addr = _make_address(program, target_val, reference=reference_addr)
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
) -> tuple[list[dict[str, object]], str | None]:
    """从重定位内存扫描虚表槽，返回 (methods, inferred_rtti_address)。"""

    inferred_rtti: str | None = None
    start_slot = 0

    if abi == "itanium":
        # Itanium C++ ABI: slot 0 = offset-to-top, slot 1 = typeinfo pointer, slot 2+ = virtual methods.
        slot0 = _read_pointer(memory, vtable_addr, ptr_size, big_endian)
        _, _, slot0_is_code = (
            _resolve_target(program, memory, function_manager, symbol_table, slot0, vtable_addr)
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
            program, memory, function_manager, symbol_table, ptr_val, vtable_addr
        )
        if not is_valid or target_addr is None or name is None:
            break
        methods.append(
            {
                "index": method_idx,
                "slot_address": str(slot_addr),
                "target_address": str(target_addr),
                "name": name,
                "demangled": _demangle_method_name(name),
            }
        )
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
            class_name = _clean_msvc_class_name(raw_name, namespace)
            key = ("msvc", class_name)
            entry = records.setdefault(
                key,
                {
                    "name": class_name,
                    "abi": "msvc",
                    "vtable_addr_obj": None,
                    "vtable_address": None,
                    "rtti_address": None,
                    "symbol": raw_name,
                },
            )
            if is_msvc_vftable:
                entry["vtable_addr_obj"] = addr
                entry["vtable_address"] = str(addr)
                entry["symbol"] = raw_name
                known_vtable_addrs.add(str(addr))
            elif is_msvc_col and entry["rtti_address"] is None:
                entry["rtti_address"] = str(addr)
        elif is_itanium_vtable or is_itanium_typeinfo:
            class_name = _clean_itanium_class_name(raw_name, namespace)
            key = ("itanium", class_name)
            entry = records.setdefault(
                key,
                {
                    "name": class_name,
                    "abi": "itanium",
                    "vtable_addr_obj": None,
                    "vtable_address": None,
                    "rtti_address": None,
                    "symbol": raw_name,
                },
            )
            if is_itanium_vtable:
                entry["vtable_addr_obj"] = addr
                entry["vtable_address"] = str(addr)
                entry["symbol"] = raw_name
                known_vtable_addrs.add(str(addr))
            elif is_itanium_typeinfo and entry["rtti_address"] is None:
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
