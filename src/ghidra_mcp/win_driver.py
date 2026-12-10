"""Windows 内核驱动静态分析与 IOCTL（CTL_CODE）解码模块。

提供：
1. 纯 Python 32 位 Windows ``CTL_CODE`` 解码器（``decode_ctl_code``）；
2. 基于 Ghidra ``Program`` 与可选 PE 报告的驱动模型识别（WDM / WDF / Minifilter）、
   ``DriverEntry`` / ``GsDriverEntry`` / ``DriverUnload`` 解析、
   ``IoCreateDevice`` / ``IoCreateSymbolicLink`` 设备与符号链接提取、
   ``MajorFunction`` 分发表定位及限域 IOCTL 立即数提取（``inspect_win_driver``）。
"""

from __future__ import annotations

import re
from typing import Any

_MAX_IOCTLS_LIMIT = 1000
_MAX_WARNINGS = 64
_MAX_INSNS_PER_FUNC = 20_000
_MAX_DEVICE_NAMES = 64

# 常见 WDK FILE_DEVICE_* 常量
_DEVICE_TYPES: dict[int, str] = {
    0x0001: "FILE_DEVICE_BEEP",
    0x0002: "FILE_DEVICE_CD_ROM",
    0x0003: "FILE_DEVICE_CD_ROM_FILE_SYSTEM",
    0x0004: "FILE_DEVICE_CONTROLLER",
    0x0005: "FILE_DEVICE_DATALINK",
    0x0006: "FILE_DEVICE_DFS",
    0x0007: "FILE_DEVICE_DISK",
    0x0008: "FILE_DEVICE_DISK_FILE_SYSTEM",
    0x0009: "FILE_DEVICE_FILE_SYSTEM",
    0x000A: "FILE_DEVICE_INPORT_PORT",
    0x000B: "FILE_DEVICE_KEYBOARD",
    0x000C: "FILE_DEVICE_MAILSLOT",
    0x000D: "FILE_DEVICE_MIDI_IN",
    0x000E: "FILE_DEVICE_MIDI_OUT",
    0x000F: "FILE_DEVICE_MOUSE",
    0x0010: "FILE_DEVICE_MULTI_UNC_PROVIDER",
    0x0011: "FILE_DEVICE_NAMED_PIPE",
    0x0012: "FILE_DEVICE_NETWORK",
    0x0013: "FILE_DEVICE_NETWORK_BROWSER",
    0x0014: "FILE_DEVICE_NETWORK_FILE_SYSTEM",
    0x0015: "FILE_DEVICE_NULL",
    0x0016: "FILE_DEVICE_PARALLEL_PORT",
    0x0017: "FILE_DEVICE_PHYSICAL_NETCARD",
    0x0018: "FILE_DEVICE_PRINTER",
    0x0019: "FILE_DEVICE_SCANNER",
    0x001A: "FILE_DEVICE_SERIAL_MOUSE_PORT",
    0x001B: "FILE_DEVICE_SERIAL_PORT",
    0x001C: "FILE_DEVICE_SCREEN",
    0x001D: "FILE_DEVICE_SOUND",
    0x001E: "FILE_DEVICE_STREAMS",
    0x001F: "FILE_DEVICE_TAPE",
    0x0020: "FILE_DEVICE_TAPE_FILE_SYSTEM",
    0x0021: "FILE_DEVICE_TRANSPORT",
    0x0022: "FILE_DEVICE_UNKNOWN",
    0x0023: "FILE_DEVICE_VIDEO",
    0x0024: "FILE_DEVICE_VIRTUAL_DISK",
    0x0025: "FILE_DEVICE_WAVE_IN",
    0x0026: "FILE_DEVICE_WAVE_OUT",
    0x0027: "FILE_DEVICE_8042_PORT",
    0x0028: "FILE_DEVICE_NETWORK_REDIRECTOR",
    0x0029: "FILE_DEVICE_BATTERY",
    0x002A: "FILE_DEVICE_BUS_EXTENDER",
    0x002B: "FILE_DEVICE_MODEM",
    0x002C: "FILE_DEVICE_VDM",
    0x002D: "FILE_DEVICE_MASS_STORAGE",
    0x002E: "FILE_DEVICE_SMB",
    0x002F: "FILE_DEVICE_KS",
    0x0030: "FILE_DEVICE_CHANGER",
    0x0031: "FILE_DEVICE_SMARTCARD",
    0x0032: "FILE_DEVICE_ACPI",
    0x0033: "FILE_DEVICE_DVD",
    0x0034: "FILE_DEVICE_FULLSCREEN_VIDEO",
    0x0035: "FILE_DEVICE_DFS_FILE_SYSTEM",
    0x0036: "FILE_DEVICE_DFS_VOLUME",
    0x0037: "FILE_DEVICE_SERENUM",
    0x0038: "FILE_DEVICE_TERMSRV",
    0x0039: "FILE_DEVICE_KSEC",
    0x003A: "FILE_DEVICE_FIPS",
    0x003B: "FILE_DEVICE_INFINIBAND",
    0x003E: "FILE_DEVICE_VMBUS",
    0x003F: "FILE_DEVICE_CRYPT_PROVIDER",
    0x0040: "FILE_DEVICE_WPD",
    0x0041: "FILE_DEVICE_BLUETOOTH",
    0x0042: "FILE_DEVICE_MT_COMPOSITE",
    0x0043: "FILE_DEVICE_MT_TRANSPORT",
    0x0044: "FILE_DEVICE_BIOMETRIC",
    0x0045: "FILE_DEVICE_PMI",
    0x004D: "FILE_DEVICE_TPM",
}

_METHOD_NAMES: dict[int, str] = {
    0: "METHOD_BUFFERED",
    1: "METHOD_IN_DIRECT",
    2: "METHOD_OUT_DIRECT",
    3: "METHOD_NEITHER",
}

_ACCESS_NAMES: dict[int, str] = {
    0: "FILE_ANY_ACCESS",
    1: "FILE_READ_ACCESS",
    2: "FILE_WRITE_ACCESS",
    3: "FILE_READ_WRITE_ACCESS",
}

_IRP_MJ_NAMES: dict[int, str] = {
    0x00: "IRP_MJ_CREATE",
    0x01: "IRP_MJ_CREATE_NAMED_PIPE",
    0x02: "IRP_MJ_CLOSE",
    0x03: "IRP_MJ_READ",
    0x04: "IRP_MJ_WRITE",
    0x05: "IRP_MJ_QUERY_INFORMATION",
    0x06: "IRP_MJ_SET_INFORMATION",
    0x07: "IRP_MJ_QUERY_EA",
    0x08: "IRP_MJ_SET_EA",
    0x09: "IRP_MJ_FLUSH_BUFFERS",
    0x0A: "IRP_MJ_QUERY_VOLUME_INFORMATION",
    0x0B: "IRP_MJ_SET_VOLUME_INFORMATION",
    0x0C: "IRP_MJ_DIRECTORY_CONTROL",
    0x0D: "IRP_MJ_FILE_SYSTEM_CONTROL",
    0x0E: "IRP_MJ_DEVICE_CONTROL",
    0x0F: "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    0x10: "IRP_MJ_SHUTDOWN",
    0x11: "IRP_MJ_LOCK_CONTROL",
    0x12: "IRP_MJ_CLEANUP",
    0x13: "IRP_MJ_CREATE_MAILSLOT",
    0x14: "IRP_MJ_QUERY_SECURITY",
    0x15: "IRP_MJ_SET_SECURITY",
    0x16: "IRP_MJ_POWER",
    0x17: "IRP_MJ_SYSTEM_CONTROL",
    0x18: "IRP_MJ_DEVICE_CHANGE",
    0x19: "IRP_MJ_QUERY_QUOTA",
    0x1A: "IRP_MJ_SET_QUOTA",
    0x1B: "IRP_MJ_PNP",
}

_IRP_MJ_MAXIMUM_FUNCTION = 0x1B
_DEVICE_API_NAMES = frozenset(
    {
        "IoCreateDevice",
        "IoCreateDeviceSecure",
        "IoCreateSymbolicLink",
        "IoCreateUnprotectedSymbolicLink",
        "WdfDeviceInitAssignName",
        "WdfDeviceCreateSymbolicLink",
    }
)
_MINIFILTER_IMPORTS = frozenset({"fltregisterfilter", "fltstartfiltering"})
_WDF_IMPORTS = frozenset({"wdfversionbind", "wdfversionbindclass", "wdfdrivercreate"})
_WDM_DLLS = frozenset({"ntoskrnl.exe", "hal.dll", "ndis.sys", "wdmsec.sys"})
_WDM_IMPORTS = frozenset(
    {
        "iocreatedevice",
        "iocreatedevicesecure",
        "iocreatesymboliclink",
        "iofcompleterequest",
        "exallocatepool",
        "exallocatepoolwithtag",
        "exallocatepool2",
    }
)
_IOCTL_MNEMONICS = frozenset({"CMP", "SUB", "MOV", "ADD", "TEST", "XOR", "LEA"})
_HEX_OFFSET_RE = re.compile(r"\+\s*0x([0-9a-fA-F]+)\b")
_HEX_IMM_RE = re.compile(r"\b0x([0-9a-fA-F]{5,8})\b")
_DEVICE_PATH_RE = re.compile(r"^\\{1,2}Device\\[^\x00]+$", re.IGNORECASE)
_SYMLINK_PATH_RE = re.compile(r"^\\{1,2}(?:DosDevices|\?\?)\\[^\x00]+$", re.IGNORECASE)


def decode_ctl_code(ioctl: int) -> dict[str, object]:
    """将 32 位 Windows ``CTL_CODE`` 解码为结构化字典。"""

    code = int(ioctl) & 0xFFFFFFFF
    device_type = (code >> 16) & 0xFFFF
    access = (code >> 14) & 0x3
    function_code = (code >> 2) & 0xFFF
    method = code & 0x3

    device_type_name = _DEVICE_TYPES.get(device_type)
    if device_type_name is None:
        device_type_name = "FILE_DEVICE_CUSTOM" if device_type >= 0x8000 else "UNKNOWN"

    return {
        "ioctl_hex": f"0x{code:08x}",
        "device_type": device_type,
        "device_type_name": device_type_name,
        "function_code": function_code,
        "method": method,
        "method_name": _METHOD_NAMES[method],
        "access": access,
        "access_name": _ACCESS_NAMES[access],
    }


def _add_warning(warnings: list[str], message: str) -> None:
    if len(warnings) < _MAX_WARNINGS and message not in warnings:
        warnings.append(message)


def _safe_iter(obj: Any) -> list[Any]:
    if obj is None:
        return []
    try:
        return list(obj)
    except TypeError:
        out: list[Any] = []
        has_next = getattr(obj, "hasNext", None)
        next_fn = getattr(obj, "next", None)
        if callable(has_next) and callable(next_fn):
            while has_next():
                out.append(next_fn())
        return out


def _addr_str(addr: Any) -> str | None:
    if addr is None:
        return None
    return str(addr)


def _detect_bits(program: Any, pe_report: dict[str, Any] | None) -> int:
    if isinstance(pe_report, dict):
        header = pe_report.get("header")
        if isinstance(header, dict) and header.get("bits") in (32, 64):
            return int(header["bits"])
    get_ptr_size = getattr(program, "getDefaultPointerSize", None)
    if callable(get_ptr_size):
        try:
            ptr_size = int(get_ptr_size())
            if ptr_size == 4:
                return 32
            if ptr_size == 8:
                return 64
        except Exception:
            pass
    return 64


def _collect_imports(
    program: Any, pe_report: dict[str, Any] | None
) -> tuple[set[str], set[str]]:
    """收集导入 DLL 与函数名（小写），融合 PE 报告与 Ghidra 符号表。"""

    dlls: set[str] = set()
    funcs: set[str] = set()

    if isinstance(pe_report, dict):
        imports = pe_report.get("imports")
        if isinstance(imports, dict):
            for dll_entry in imports.get("dlls") or ():
                if not isinstance(dll_entry, dict):
                    continue
                dll_name = str(dll_entry.get("name") or "").strip().lower()
                if dll_name:
                    dlls.add(dll_name)
                for fn in dll_entry.get("functions") or ():
                    if isinstance(fn, dict):
                        fn_name = str(fn.get("name") or "").strip().lower()
                        if fn_name:
                            funcs.add(fn_name)

    get_sym_table = getattr(program, "getSymbolTable", None)
    if callable(get_sym_table):
        sym_table = get_sym_table()
        get_ext_syms = getattr(sym_table, "getExternalSymbols", None)
        if callable(get_ext_syms):
            for sym in _safe_iter(get_ext_syms()):
                name = str(getattr(sym, "getName", lambda: "")() or "").strip().lower()
                if name:
                    funcs.add(name)
                parent_ns = getattr(sym, "getParentNamespace", None)
                if callable(parent_ns):
                    ns = parent_ns()
                    ns_name = str(getattr(ns, "getName", lambda: "")() or "").strip().lower()
                    if ns_name and ns_name != "global":
                        dlls.add(ns_name)

    get_fm = getattr(program, "getFunctionManager", None)
    if callable(get_fm):
        fm = get_fm()
        get_ext_fns = getattr(fm, "getExternalFunctions", None)
        if callable(get_ext_fns):
            for fn in _safe_iter(get_ext_fns()):
                name = str(getattr(fn, "getName", lambda: "")() or "").strip().lower()
                if name:
                    funcs.add(name)

    return dlls, funcs


def _classify_driver_model(dlls: set[str], funcs: set[str]) -> str:
    if (funcs & _MINIFILTER_IMPORTS) or "fltmgr.sys" in dlls:
        return "Minifilter"
    if (funcs & _WDF_IMPORTS) or "wdfldr.sys" in dlls:
        return "WDF"
    if (dlls & _WDM_DLLS) or (funcs & _WDM_IMPORTS):
        return "WDM"
    return "unknown"


def _all_functions(program: Any) -> list[Any]:
    get_fm = getattr(program, "getFunctionManager", None)
    if not callable(get_fm):
        return []
    fm = get_fm()
    get_fns = getattr(fm, "getFunctions", None)
    if not callable(get_fns):
        return []
    return _safe_iter(get_fns(True))


def _func_info(func: Any) -> dict[str, object]:
    name = str(getattr(func, "getName", lambda: "")() or "")
    entry = getattr(func, "getEntryPoint", lambda: None)()
    return {"name": name, "address": _addr_str(entry)}


def _get_instructions_for_function(program: Any, func: Any) -> list[Any]:
    get_listing = getattr(program, "getListing", None)
    if not callable(get_listing):
        return []
    listing = get_listing()
    get_insns = getattr(listing, "getInstructions", None)
    if not callable(get_insns):
        return []
    body = getattr(func, "getBody", lambda: None)()
    if body is None:
        return []
    out: list[Any] = []
    for insn in _safe_iter(get_insns(body, True)):
        out.append(insn)
        if len(out) >= _MAX_INSNS_PER_FUNC:
            break
    return out


def _get_refs_from(program: Any, addr: Any) -> list[Any]:
    if addr is None:
        return []
    get_rm = getattr(program, "getReferenceManager", None)
    if not callable(get_rm):
        return []
    rm = get_rm()
    get_from = getattr(rm, "getReferencesFrom", None)
    if not callable(get_from):
        return []
    return _safe_iter(get_from(addr))


def _get_function_at(program: Any, addr: Any) -> Any | None:
    if addr is None:
        return None
    get_fm = getattr(program, "getFunctionManager", None)
    if not callable(get_fm):
        return None
    fm = get_fm()
    get_at = getattr(fm, "getFunctionAt", None)
    if not callable(get_at):
        return None
    try:
        return get_at(addr)
    except Exception:
        return None


def _is_security_cookie_init(name: str) -> bool:
    low = name.lower()
    return "security_init_cookie" in low or "security_check_cookie" in low


def _resolve_gs_wrapper_target(program: Any, wrapper_fn: Any) -> Any | None:
    get_called = getattr(wrapper_fn, "getCalledFunctions", None)
    if callable(get_called):
        try:
            called = _safe_iter(get_called(None))
        except TypeError:
            called = _safe_iter(get_called())
        for target in called:
            t_name = str(getattr(target, "getName", lambda: "")() or "")
            if t_name and not _is_security_cookie_init(t_name):
                return target

    for insn in _get_instructions_for_function(program, wrapper_fn):
        addr = getattr(insn, "getAddress", lambda: None)()
        for ref in _get_refs_from(program, addr):
            to_addr = getattr(ref, "getToAddress", lambda: None)()
            target = _get_function_at(program, to_addr)
            if target is not None and target is not wrapper_fn:
                t_name = str(getattr(target, "getName", lambda: "")() or "")
                if t_name and not _is_security_cookie_init(t_name):
                    return target
    return None


def _resolve_driver_entry_and_unload(
    program: Any,
    functions: list[Any],
    pe_report: dict[str, Any] | None,
) -> tuple[Any | None, dict[str, object] | None, dict[str, object] | None]:
    gs_wrapper: Any | None = None
    driver_entry_fn: Any | None = None
    driver_unload_fn: Any | None = None

    for fn in functions:
        name = str(getattr(fn, "getName", lambda: "")() or "")
        low = name.lower().lstrip("_").split("@")[0]
        if low == "gsdriverentry":
            gs_wrapper = fn
        elif low in ("driverentry", "fxdriverentry", "realdriverentry") and driver_entry_fn is None:
            driver_entry_fn = fn
        elif "driverunload" in low or low == "unload":
            if driver_unload_fn is None:
                driver_unload_fn = fn

    # 若入口 RVA 对应函数尚未匹配，尝试按入口地址定位
    if driver_entry_fn is None and gs_wrapper is None and isinstance(pe_report, dict):
        header = pe_report.get("header")
        entry_rva = (
            (header.get("entry_rva") or header.get("entry_point_rva"))
            if isinstance(header, dict)
            else None
        )
        get_base = getattr(program, "getImageBase", None)
        if isinstance(entry_rva, int) and entry_rva > 0 and callable(get_base):
            try:
                entry_addr = get_base().add(entry_rva)
                fn_at_entry = _get_function_at(program, entry_addr)
                if fn_at_entry is not None:
                    name = str(getattr(fn_at_entry, "getName", lambda: "")() or "")
                    if "gsdriverentry" in name.lower():
                        gs_wrapper = fn_at_entry
                    else:
                        driver_entry_fn = fn_at_entry
            except Exception:
                pass

    wrapper_name: str | None = None
    if gs_wrapper is not None:
        wrapper_name = str(getattr(gs_wrapper, "getName", lambda: "GsDriverEntry")() or "GsDriverEntry")
        if driver_entry_fn is None:
            resolved = _resolve_gs_wrapper_target(program, gs_wrapper)
            driver_entry_fn = resolved if resolved is not None else gs_wrapper

    entry_info: dict[str, object] | None = None
    if driver_entry_fn is not None:
        entry_info = {
            **_func_info(driver_entry_fn),
            "wrapper": wrapper_name,
        }

    unload_info = _func_info(driver_unload_fn) if driver_unload_fn is not None else None
    return driver_entry_fn, entry_info, unload_info


def _extract_string_at(program: Any, addr: Any) -> str | None:
    if addr is None:
        return None
    get_listing = getattr(program, "getListing", None)
    if not callable(get_listing):
        return None
    listing = get_listing()
    get_data_at = getattr(listing, "getDataAt", None)
    if not callable(get_data_at):
        return None
    try:
        data = get_data_at(addr)
    except Exception:
        return None
    if data is None:
        return None
    val = getattr(data, "getValue", lambda: None)()
    if isinstance(val, str):
        return val
    return None


def _collect_device_and_symlink_refs(
    program: Any,
    functions: list[Any],
) -> tuple[list[str], list[str], list[dict[str, object]]]:
    device_names: list[str] = []
    symlink_names: list[str] = []
    device_apis: list[dict[str, object]] = []
    seen_dev: set[str] = set()
    seen_sym: set[str] = set()

    def _record_str(text: str) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        if _DEVICE_PATH_RE.match(cleaned) and cleaned not in seen_dev:
            if len(device_names) < _MAX_DEVICE_NAMES:
                seen_dev.add(cleaned)
                device_names.append(cleaned)
        elif _SYMLINK_PATH_RE.match(cleaned) and cleaned not in seen_sym:
            if len(symlink_names) < _MAX_DEVICE_NAMES:
                seen_sym.add(cleaned)
                symlink_names.append(cleaned)

    api_lookup = {name.lower(): name for name in _DEVICE_API_NAMES}
    seen_api_calls: set[tuple[str, str]] = set()

    for fn in functions:
        fn_name = str(getattr(fn, "getName", lambda: "")() or "")
        for insn in _get_instructions_for_function(program, fn):
            insn_addr = getattr(insn, "getAddress", lambda: None)()
            for ref in _get_refs_from(program, insn_addr):
                to_addr = getattr(ref, "getToAddress", lambda: None)()
                # 检查字符串引用
                text = _extract_string_at(program, to_addr)
                if text:
                    _record_str(text)
                # 检查 IoCreateDevice / IoCreateSymbolicLink 调用
                target_fn = _get_function_at(program, to_addr)
                target_name = ""
                if target_fn is not None:
                    target_name = str(getattr(target_fn, "getName", lambda: "")() or "")
                else:
                    get_st = getattr(program, "getSymbolTable", None)
                    if callable(get_st) and to_addr is not None:
                        sym = getattr(get_st(), "getPrimarySymbol", lambda _a: None)(to_addr)
                        if sym is not None:
                            target_name = str(getattr(sym, "getName", lambda: "")() or "")
                canon = api_lookup.get(target_name.lower())
                if canon is not None:
                    key = (canon, _addr_str(insn_addr) or "")
                    if key not in seen_api_calls:
                        seen_api_calls.add(key)
                        device_apis.append(
                            {
                                "api": canon,
                                "caller": fn_name,
                                "address": _addr_str(insn_addr),
                            }
                        )

    # 补充扫描已定义数据中的 \Device\ / \DosDevices\ / \??\ 字符串
    get_listing = getattr(program, "getListing", None)
    if callable(get_listing):
        get_defined = getattr(get_listing(), "getDefinedData", None)
        if callable(get_defined):
            for data in _safe_iter(get_defined(True)):
                val = getattr(data, "getValue", lambda: None)()
                if isinstance(val, str):
                    _record_str(val)

    return device_names, symlink_names, device_apis


def _extract_scalar_values(insn: Any) -> list[int]:
    """从指令操作数中提取 32 位立即数，兼容 Ghidra Instruction 与测试 Mock。"""

    values: list[int] = []
    num_ops_fn = getattr(insn, "getNumOperands", None)
    get_op_objs = getattr(insn, "getOpObjects", None)
    if callable(num_ops_fn) and callable(get_op_objs):
        try:
            num_ops = int(num_ops_fn())
        except Exception:
            num_ops = 0
        for idx in range(num_ops):
            for obj in _safe_iter(get_op_objs(idx)):
                get_uval = getattr(obj, "getUnsignedValue", None)
                if callable(get_uval):
                    try:
                        values.append(int(get_uval()))
                        continue
                    except Exception:
                        pass
                get_val = getattr(obj, "getValue", None)
                if callable(get_val):
                    try:
                        values.append(int(get_val()) & 0xFFFFFFFF)
                    except Exception:
                        pass

    if not values:
        text = str(insn)
        for match in _HEX_IMM_RE.finditer(text):
            try:
                values.append(int(match.group(1), 16))
            except ValueError:
                pass
    return values


def _extract_struct_offsets(insn: Any) -> list[int]:
    """提取指令中类似 `[reg + 0x70]` 的结构体偏移。"""

    offsets: list[int] = []
    text = str(insn)
    for match in _HEX_OFFSET_RE.finditer(text):
        try:
            offsets.append(int(match.group(1), 16))
        except ValueError:
            pass
    if not offsets:
        for val in _extract_scalar_values(insn):
            if 0x30 <= val <= 0x160:
                offsets.append(val)
    return offsets


def _inspect_major_functions(
    program: Any,
    driver_entry_fn: Any | None,
    bits: int,
    unload_info: dict[str, object] | None,
) -> tuple[list[dict[str, object]], list[Any], dict[str, object] | None]:
    """分析 ``DriverEntry`` 中的 ``MajorFunction`` 分发表与 ``DriverUnload`` 赋值。"""

    if driver_entry_fn is None:
        return [], [], unload_info

    major_base = 0x70 if bits == 64 else 0x38
    ptr_size = 8 if bits == 64 else 4
    unload_offset = 0x68 if bits == 64 else 0x34
    major_end = major_base + _IRP_MJ_MAXIMUM_FUNCTION * ptr_size

    major_functions: list[dict[str, object]] = []
    dispatch_handlers: list[Any] = []
    seen_handler_addrs: set[str] = set()
    seen_major_offsets: set[tuple[int, str]] = set()

    for insn in _get_instructions_for_function(program, driver_entry_fn):
        insn_addr = getattr(insn, "getAddress", lambda: None)()
        offsets = _extract_struct_offsets(insn)
        if not offsets:
            continue

        # 查找该指令引用的目标函数（或前一条 LEA 装入的函数地址）
        referenced_fn: Any | None = None
        for ref in _get_refs_from(program, insn_addr):
            to_addr = getattr(ref, "getToAddress", lambda: None)()
            candidate = _get_function_at(program, to_addr)
            if candidate is not None and candidate is not driver_entry_fn:
                referenced_fn = candidate
                break

        for off in offsets:
            if off == unload_offset and unload_info is None and referenced_fn is not None:
                unload_info = _func_info(referenced_fn)
                continue

            if major_base <= off <= major_end and (off - major_base) % ptr_size == 0:
                mj_idx = (off - major_base) // ptr_size
                mj_name = _IRP_MJ_NAMES.get(mj_idx, f"IRP_MJ_0x{mj_idx:02X}")
                h_name = (
                    str(getattr(referenced_fn, "getName", lambda: "")() or "")
                    if referenced_fn is not None
                    else None
                )
                h_addr = (
                    _addr_str(getattr(referenced_fn, "getEntryPoint", lambda: None)())
                    if referenced_fn is not None
                    else None
                )
                key = (off, h_addr or "")
                if key not in seen_major_offsets:
                    seen_major_offsets.add(key)
                    major_functions.append(
                        {
                            "irp_mj_index": mj_idx,
                            "irp_mj_name": mj_name,
                            "offset": f"0x{off:x}",
                            "handler_name": h_name,
                            "handler_address": h_addr,
                            "instruction_address": _addr_str(insn_addr),
                        }
                    )
                if referenced_fn is not None and mj_idx in (0x0E, 0x0F):
                    addr_key = h_addr or h_name or ""
                    if addr_key not in seen_handler_addrs:
                        seen_handler_addrs.add(addr_key)
                        dispatch_handlers.append(referenced_fn)

    # 若未显式匹配到 0x0E/0x0F，但找到了 MajorFunction[0] (+0x70 / +0x38) 的通用分发函数，也纳入候选
    if not dispatch_handlers and major_functions:
        for insn in _get_instructions_for_function(program, driver_entry_fn):
            offsets = _extract_struct_offsets(insn)
            if major_base not in offsets:
                continue
            insn_addr = getattr(insn, "getAddress", lambda: None)()
            for ref in _get_refs_from(program, insn_addr):
                candidate = _get_function_at(program, getattr(ref, "getToAddress", lambda: None)())
                if candidate is not None and candidate is not driver_entry_fn:
                    h_addr = _addr_str(getattr(candidate, "getEntryPoint", lambda: None)()) or ""
                    if h_addr not in seen_handler_addrs:
                        seen_handler_addrs.add(h_addr)
                        dispatch_handlers.append(candidate)

    return major_functions, dispatch_handlers, unload_info


def _is_plausible_ctl_code(val: int) -> bool:
    code = val & 0xFFFFFFFF
    if code < 0x00010000 or code in (0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        return False
    # 排除常见 NTSTATUS 失败码（0xC0000000..0xC0000FFF）
    if 0xC0000000 <= code <= 0xC0000FFF:
        return False
    device_type = (code >> 16) & 0xFFFF
    return device_type != 0


def _extract_ioctls_from_handlers(
    program: Any,
    handlers: list[Any],
    *,
    max_ioctls: int,
    warnings: list[str],
) -> tuple[list[dict[str, object]], bool]:
    ioctls: list[dict[str, object]] = []
    truncated = False
    seen: set[tuple[int, str]] = set()

    for handler in handlers:
        h_info = _func_info(handler)
        h_name = str(h_info["name"] or "")
        h_addr = str(h_info["address"] or "")
        for insn in _get_instructions_for_function(program, handler):
            mnemonic = str(getattr(insn, "getMnemonicString", lambda: "")() or "").upper()
            if mnemonic and mnemonic not in _IOCTL_MNEMONICS:
                continue
            insn_addr = _addr_str(getattr(insn, "getAddress", lambda: None)())
            for val in _extract_scalar_values(insn):
                if not _is_plausible_ctl_code(val):
                    continue
                code = val & 0xFFFFFFFF
                key = (code, h_addr)
                if key in seen:
                    continue
                if len(ioctls) >= max_ioctls:
                    truncated = True
                    _add_warning(warnings, f"IOCTL 候选列表已截断至 {max_ioctls} 条")
                    return ioctls, truncated
                seen.add(key)
                decoded = decode_ctl_code(code)
                decoded["handler_name"] = h_name
                decoded["handler_address"] = h_addr or None
                decoded["instruction_address"] = insn_addr
                ioctls.append(decoded)

    return ioctls, truncated


def inspect_win_driver(
    program: Any,
    *,
    pe_report: dict[str, Any] | None = None,
    max_ioctls: int = 100,
) -> dict[str, object]:
    """分析 Windows 内核驱动程序的模型、入口、设备名、MajorFunction 分发表及 IOCTL 码。"""

    max_ioctls = max(0, min(int(max_ioctls), _MAX_IOCTLS_LIMIT))
    warnings: list[str] = []

    bits = _detect_bits(program, pe_report)
    dlls, import_funcs = _collect_imports(program, pe_report)
    driver_model = _classify_driver_model(dlls, import_funcs)
    pe_is_driver = bool(
        isinstance(pe_report, dict)
        and isinstance(pe_report.get("header"), dict)
        and pe_report["header"].get("is_driver")
    )
    is_driver = driver_model != "unknown" or pe_is_driver

    functions = _all_functions(program)
    driver_entry_fn, driver_entry_info, driver_unload_info = _resolve_driver_entry_and_unload(
        program, functions, pe_report
    )
    device_names, symlink_names, device_apis = _collect_device_and_symlink_refs(program, functions)
    major_functions, dispatch_handlers, driver_unload_info = _inspect_major_functions(
        program, driver_entry_fn, bits, driver_unload_info
    )

    # 补充 WDF / 命名启发式：按函数名查找 DeviceControl / EvtIoDeviceControl 处理函数
    seen_dispatch = {
        _addr_str(getattr(fn, "getEntryPoint", lambda: None)()) or str(getattr(fn, "getName", lambda: "")())
        for fn in dispatch_handlers
    }
    for fn in functions:
        fn_name = str(getattr(fn, "getName", lambda: "")() or "")
        low = fn_name.lower()
        if any(tok in low for tok in ("devicecontrol", "evtio", "ioctl")):
            key = _addr_str(getattr(fn, "getEntryPoint", lambda: None)()) or fn_name
            if key not in seen_dispatch:
                seen_dispatch.add(key)
                dispatch_handlers.append(fn)

    ioctls, ioctls_truncated = _extract_ioctls_from_handlers(
        program, dispatch_handlers, max_ioctls=max_ioctls, warnings=warnings
    )

    return {
        "is_driver": is_driver,
        "driver_model": driver_model,
        "bits": bits,
        "driver_entry": driver_entry_info,
        "driver_unload": driver_unload_info,
        "device_names": device_names,
        "symlink_names": symlink_names,
        "device_apis": device_apis,
        "major_functions": major_functions,
        "dispatch_handlers": [_func_info(fn) for fn in dispatch_handlers],
        "ioctls": ioctls,
        "ioctls_truncated": ioctls_truncated,
        "warnings": warnings,
    }
