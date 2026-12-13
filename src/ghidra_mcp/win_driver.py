"""Windows 内核驱动静态分析与 IOCTL（CTL_CODE）解码模块。"""

from __future__ import annotations

import re
from typing import Any

_MAX_IOCTLS_LIMIT, _MAX_WARNINGS, _MAX_INSNS_PER_FUNC, _MAX_DEVICE_NAMES, _IRP_MJ_MAXIMUM_FUNCTION = 1000, 64, 20_000, 64, 0x1B

_DEVICE_TYPES: dict[int, str] = {
    int(k, 16): f"FILE_DEVICE_{v}"
    for k, v in (
        pair.split(":")
        for pair in (
            "01:BEEP 02:CD_ROM 03:CD_ROM_FILE_SYSTEM 04:CONTROLLER 05:DATALINK 06:DFS 07:DISK 08:DISK_FILE_SYSTEM "
            "09:FILE_SYSTEM 0A:INPORT_PORT 0B:KEYBOARD 0C:MAILSLOT 0D:MIDI_IN 0E:MIDI_OUT 0F:MOUSE 10:MULTI_UNC_PROVIDER "
            "11:NAMED_PIPE 12:NETWORK 13:NETWORK_BROWSER 14:NETWORK_FILE_SYSTEM 15:NULL 16:PARALLEL_PORT 17:PHYSICAL_NETCARD "
            "18:PRINTER 19:SCANNER 1A:SERIAL_MOUSE_PORT 1B:SERIAL_PORT 1C:SCREEN 1D:SOUND 1E:STREAMS 1F:TAPE "
            "20:TAPE_FILE_SYSTEM 21:TRANSPORT 22:UNKNOWN 23:VIDEO 24:VIRTUAL_DISK 25:WAVE_IN 26:WAVE_OUT 27:8042_PORT "
            "28:NETWORK_REDIRECTOR 29:BATTERY 2A:BUS_EXTENDER 2B:MODEM 2C:VDM 2D:MASS_STORAGE 2E:SMB 2F:KS 30:CHANGER "
            "31:SMARTCARD 32:ACPI 33:DVD 34:FULLSCREEN_VIDEO 35:DFS_FILE_SYSTEM 36:DFS_VOLUME 37:SERENUM 38:TERMSRV "
            "39:KSEC 3A:FIPS 3B:INFINIBAND 3E:VMBUS 3F:CRYPT_PROVIDER 40:WPD 41:BLUETOOTH 42:MT_COMPOSITE 43:MT_TRANSPORT "
            "44:BIOMETRIC 45:PMI 4D:TPM"
        ).split()
    )
}
_METHOD_NAMES = {0: "METHOD_BUFFERED", 1: "METHOD_IN_DIRECT", 2: "METHOD_OUT_DIRECT", 3: "METHOD_NEITHER"}
_ACCESS_NAMES = {0: "FILE_ANY_ACCESS", 1: "FILE_READ_ACCESS", 2: "FILE_WRITE_ACCESS", 3: "FILE_READ_WRITE_ACCESS"}
_IRP_MJ_NAMES: dict[int, str] = dict(
    enumerate(
        f"IRP_MJ_{n}"
        for n in (
            "CREATE CREATE_NAMED_PIPE CLOSE READ WRITE QUERY_INFORMATION SET_INFORMATION QUERY_EA SET_EA FLUSH_BUFFERS "
            "QUERY_VOLUME_INFORMATION SET_VOLUME_INFORMATION DIRECTORY_CONTROL FILE_SYSTEM_CONTROL DEVICE_CONTROL "
            "INTERNAL_DEVICE_CONTROL SHUTDOWN LOCK_CONTROL CLEANUP CREATE_MAILSLOT QUERY_SECURITY SET_SECURITY POWER "
            "SYSTEM_CONTROL DEVICE_CHANGE QUERY_QUOTA SET_QUOTA PNP"
        ).split()
    )
)
_DEVICE_API_LOOKUP = {n.lower(): n for n in "IoCreateDevice IoCreateDeviceSecure IoCreateSymbolicLink IoCreateUnprotectedSymbolicLink WdfDeviceInitAssignName WdfDeviceCreateSymbolicLink".split()}
_MINIFILTER_IMPORTS = frozenset({"fltregisterfilter", "fltstartfiltering"})
_WDF_IMPORTS = frozenset({"wdfversionbind", "wdfversionbindclass", "wdfdrivercreate"})
_WDM_DLLS = frozenset({"ntoskrnl.exe", "hal.dll", "ndis.sys", "wdmsec.sys"})
_WDM_IMPORTS = frozenset("iocreatedevice iocreatedevicesecure iocreatesymboliclink iofcompleterequest exallocatepool exallocatepoolwithtag exallocatepool2".split())
_IOCTL_MNEMONICS = frozenset({"CMP", "SUB", "MOV", "ADD", "TEST", "XOR", "LEA"})
_HEX_OFFSET_RE = re.compile(r"\+\s*0x([0-9a-fA-F]+)\b")
_HEX_IMM_RE = re.compile(r"\b0x([0-9a-fA-F]{5,8})\b")
_DEVICE_PATH_RE = re.compile(r"^\\{1,2}Device\\[^\x00]+$", re.IGNORECASE)
_SYMLINK_PATH_RE = re.compile(r"^\\{1,2}(?:DosDevices|\?\?)\\[^\x00]+$", re.IGNORECASE)


def decode_ctl_code(ioctl: int) -> dict[str, object]:
    code = int(ioctl) & 0xFFFFFFFF
    device_type, access, function_code, method = (code >> 16) & 0xFFFF, (code >> 14) & 0x3, (code >> 2) & 0xFFF, code & 0x3
    return {
        "ioctl_hex": f"0x{code:08x}", "device_type": device_type,
        "device_type_name": _DEVICE_TYPES.get(device_type, "FILE_DEVICE_CUSTOM" if device_type >= 0x8000 else "UNKNOWN"),
        "function_code": function_code, "method": method, "method_name": _METHOD_NAMES[method],
        "access": access, "access_name": _ACCESS_NAMES[access],
    }


def _safe_iter(obj: Any) -> list[Any]:
    if obj is None:
        return []
    try:
        return list(obj)
    except TypeError:
        out, has_next, next_fn = [], getattr(obj, "hasNext", None), getattr(obj, "next", None)
        if callable(has_next) and callable(next_fn):
            while has_next():
                out.append(next_fn())
        return out


def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    if not callable(fn := getattr(obj, method, None)):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _name(obj: Any) -> str:
    return str(_call(obj, "getName", default="") or "")


def _addr_str(addr: Any) -> str | None:
    return None if addr is None else str(addr)


def _func_info(func: Any) -> dict[str, object]:
    return {"name": _name(func), "address": _addr_str(_call(func, "getEntryPoint"))}


def _insns(program: Any, func: Any) -> list[Any]:
    return [] if (body := _call(func, "getBody")) is None else _safe_iter(_call(_call(program, "getListing"), "getInstructions", body, True))[:_MAX_INSNS_PER_FUNC]


def _refs_from(program: Any, addr: Any) -> list[Any]:
    return [] if addr is None else _safe_iter(_call(_call(program, "getReferenceManager"), "getReferencesFrom", addr))


def _func_at(program: Any, addr: Any) -> Any | None:
    return None if addr is None else _call(_call(program, "getFunctionManager"), "getFunctionAt", addr)


def _detect_bits(program: Any, pe_report: dict[str, Any] | None) -> int:
    header = pe_report.get("header") if isinstance(pe_report, dict) else None
    return int(header["bits"]) if isinstance(header, dict) and header.get("bits") in (32, 64) else (32 if _call(program, "getDefaultPointerSize") == 4 else 64)


def _collect_imports(program: Any, pe_report: dict[str, Any] | None) -> tuple[set[str], set[str]]:
    dlls, funcs = set(), set()
    if isinstance(pe_report, dict) and isinstance(pe_report.get("imports"), dict):
        for dll_entry in pe_report["imports"].get("dlls") or ():
            if isinstance(dll_entry, dict):
                if d := str(dll_entry.get("name") or "").strip().lower():
                    dlls.add(d)
                funcs.update(fn_name for fn in (dll_entry.get("functions") or ()) if isinstance(fn, dict) and (fn_name := str(fn.get("name") or "").strip().lower()))
    for sym in _safe_iter(_call(_call(program, "getSymbolTable"), "getExternalSymbols")):
        if n := _name(sym).strip().lower():
            funcs.add(n)
        if (ns := _name(_call(sym, "getParentNamespace")).strip().lower()) and ns != "global":
            dlls.add(ns)
    funcs.update(n for fn in _safe_iter(_call(_call(program, "getFunctionManager"), "getExternalFunctions")) if (n := _name(fn).strip().lower()))
    return dlls, funcs


def _classify_driver_model(dlls: set[str], funcs: set[str]) -> str:
    if (funcs & _MINIFILTER_IMPORTS) or "fltmgr.sys" in dlls:
        return "Minifilter"
    if (funcs & _WDF_IMPORTS) or "wdfldr.sys" in dlls:
        return "WDF"
    return "WDM" if (dlls & _WDM_DLLS) or (funcs & _WDM_IMPORTS) else "unknown"


def _is_cookie_init(name: str) -> bool:
    return "security_init_cookie" in (low := name.lower()) or "security_check_cookie" in low


def _resolve_gs_wrapper_target(program: Any, wrapper_fn: Any) -> Any | None:
    if callable(get_called := getattr(wrapper_fn, "getCalledFunctions", None)):
        try:
            called = _safe_iter(get_called(None))
        except TypeError:
            called = _safe_iter(get_called())
        for target in called:
            if (t := _name(target)) and not _is_cookie_init(t):
                return target
    for insn in _insns(program, wrapper_fn):
        for ref in _refs_from(program, _call(insn, "getAddress")):
            t = _func_at(program, _call(ref, "getToAddress"))
            if t is not None and t is not wrapper_fn and (tn := _name(t)) and not _is_cookie_init(tn):
                return t
    return None


def _resolve_driver_entry_and_unload(
    program: Any, functions: list[Any], pe_report: dict[str, Any] | None
) -> tuple[Any | None, dict[str, object] | None, dict[str, object] | None]:
    gs_wrapper = entry_fn = unload_fn = None
    for fn in functions:
        low = _name(fn).lower().lstrip("_").split("@")[0]
        if low == "gsdriverentry":
            gs_wrapper = fn
        elif low in ("driverentry", "fxdriverentry", "realdriverentry") and entry_fn is None:
            entry_fn = fn
        elif ("driverunload" in low or low == "unload") and unload_fn is None:
            unload_fn = fn
    if entry_fn is None and gs_wrapper is None and isinstance(pe_report, dict):
        header = pe_report.get("header")
        rva = (header.get("entry_rva") or header.get("entry_point_rva")) if isinstance(header, dict) else None
        if isinstance(rva, int) and rva > 0 and (base := _call(program, "getImageBase")) is not None:
            if (fn_at := _func_at(program, _call(base, "add", rva))) is not None:
                if "gsdriverentry" in _name(fn_at).lower():
                    gs_wrapper = fn_at
                else:
                    entry_fn = fn_at
    wrapper_name = None
    if gs_wrapper is not None:
        wrapper_name = _name(gs_wrapper) or "GsDriverEntry"
        if entry_fn is None:
            entry_fn = _resolve_gs_wrapper_target(program, gs_wrapper) or gs_wrapper
    return entry_fn, ({**_func_info(entry_fn), "wrapper": wrapper_name} if entry_fn is not None else None), (_func_info(unload_fn) if unload_fn is not None else None)


def _collect_device_and_symlink_refs(program: Any, functions: list[Any]) -> tuple[list[str], list[str], list[dict[str, object]]]:
    devs, syms, apis, seen_dev, seen_sym, seen_api = [], [], [], set(), set(), set()

    def _rec(text: str) -> None:
        if not (c := text.strip()):
            return
        if _DEVICE_PATH_RE.match(c) and c not in seen_dev and len(devs) < _MAX_DEVICE_NAMES:
            seen_dev.add(c)
            devs.append(c)
        elif _SYMLINK_PATH_RE.match(c) and c not in seen_sym and len(syms) < _MAX_DEVICE_NAMES:
            seen_sym.add(c)
            syms.append(c)

    listing, symtab = _call(program, "getListing"), _call(program, "getSymbolTable")
    for fn in functions:
        fn_name = _name(fn)
        for insn in _insns(program, fn):
            insn_addr = _call(insn, "getAddress")
            for ref in _refs_from(program, insn_addr):
                if (to_addr := _call(ref, "getToAddress")) is None:
                    continue
                if isinstance(val := _call(_call(listing, "getDataAt", to_addr), "getValue"), str) and val:
                    _rec(val)
                target = _func_at(program, to_addr) or _call(symtab, "getPrimarySymbol", to_addr)
                if (canon := _DEVICE_API_LOOKUP.get(_name(target).lower())) is not None:
                    addr_s = _addr_str(insn_addr)
                    if (canon, addr_s or "") not in seen_api:
                        seen_api.add((canon, addr_s or ""))
                        apis.append({"api": canon, "caller": fn_name, "address": addr_s})
    for data in _safe_iter(_call(listing, "getDefinedData", True)):
        if isinstance(val := _call(data, "getValue"), str):
            _rec(val)
    return devs, syms, apis


def _extract_scalar_values(insn: Any) -> list[int]:
    values: list[int] = []
    for idx in range(int(_call(insn, "getNumOperands", default=0) or 0)):
        for obj in _safe_iter(_call(insn, "getOpObjects", idx)):
            if (uval := _call(obj, "getUnsignedValue")) is not None:
                values.append(int(uval))
            elif (val := _call(obj, "getValue")) is not None:
                values.append(int(val) & 0xFFFFFFFF)
    return values or [int(m.group(1), 16) for m in _HEX_IMM_RE.finditer(str(insn))]


def _extract_struct_offsets(insn: Any) -> list[int]:
    return [int(m.group(1), 16) for m in _HEX_OFFSET_RE.finditer(str(insn))] or [v for v in _extract_scalar_values(insn) if 0x30 <= v <= 0x160]


def _inspect_major_functions(
    program: Any, entry_fn: Any | None, bits: int, unload_info: dict[str, object] | None
) -> tuple[list[dict[str, object]], list[Any], dict[str, object] | None]:
    if entry_fn is None:
        return [], [], unload_info
    major_base, ptr_size, unload_offset = (0x70, 8, 0x68) if bits == 64 else (0x38, 4, 0x34)
    major_end = major_base + _IRP_MJ_MAXIMUM_FUNCTION * ptr_size
    majors, handlers, seen_h, seen_off, entry_insns = [], [], set(), set(), _insns(program, entry_fn)

    for insn in entry_insns:
        if not (offsets := _extract_struct_offsets(insn)):
            continue
        insn_addr = _call(insn, "getAddress")
        ref_fn = next((c for r in _refs_from(program, insn_addr) if (c := _func_at(program, _call(r, "getToAddress"))) is not None and c is not entry_fn), None)
        for off in offsets:
            if off == unload_offset and unload_info is None and ref_fn is not None:
                unload_info = _func_info(ref_fn)
                continue
            if major_base <= off <= major_end and (off - major_base) % ptr_size == 0:
                mj_idx = (off - major_base) // ptr_size
                h_name = _name(ref_fn) if ref_fn is not None else None
                h_addr = _addr_str(_call(ref_fn, "getEntryPoint")) if ref_fn is not None else None
                if (off, h_addr or "") not in seen_off:
                    seen_off.add((off, h_addr or ""))
                    majors.append({"irp_mj_index": mj_idx, "irp_mj_name": _IRP_MJ_NAMES.get(mj_idx, f"IRP_MJ_0x{mj_idx:02X}"), "offset": f"0x{off:x}", "handler_name": h_name, "handler_address": h_addr, "instruction_address": _addr_str(insn_addr)})
                if ref_fn is not None and mj_idx in (0x0E, 0x0F) and (ak := h_addr or h_name or "") not in seen_h:
                    seen_h.add(ak)
                    handlers.append(ref_fn)
    if not handlers and majors:
        for insn in entry_insns:
            if major_base in _extract_struct_offsets(insn):
                for ref in _refs_from(program, _call(insn, "getAddress")):
                    cand = _func_at(program, _call(ref, "getToAddress"))
                    if cand is not None and cand is not entry_fn and (ha := _addr_str(_call(cand, "getEntryPoint")) or "") not in seen_h:
                        seen_h.add(ha)
                        handlers.append(cand)
    return majors, handlers, unload_info


def _is_plausible_ctl_code(val: int) -> bool:
    code = val & 0xFFFFFFFF
    return code >= 0x00010000 and code not in (0x7FFFFFFF, 0x80000000, 0xFFFFFFFF) and not (0xC0000000 <= code <= 0xC0000FFF) and ((code >> 16) & 0xFFFF) != 0


def _extract_ioctls_from_handlers(program: Any, handlers: list[Any], *, max_ioctls: int, warnings: list[str]) -> tuple[list[dict[str, object]], bool]:
    ioctls, seen = [], set()
    for handler in handlers:
        h_name, h_addr = _name(handler), _addr_str(_call(handler, "getEntryPoint")) or ""
        for insn in _insns(program, handler):
            mnem = str(_call(insn, "getMnemonicString", default="") or "").upper()
            if mnem and mnem not in _IOCTL_MNEMONICS:
                continue
            insn_addr = _addr_str(_call(insn, "getAddress"))
            for val in _extract_scalar_values(insn):
                code = val & 0xFFFFFFFF
                if not _is_plausible_ctl_code(val) or (code, h_addr) in seen:
                    continue
                if len(ioctls) >= max_ioctls:
                    if len(warnings) < _MAX_WARNINGS and (msg := f"IOCTL 候选列表已截断至 {max_ioctls} 条") not in warnings:
                        warnings.append(msg)
                    return ioctls, True
                seen.add((code, h_addr))
                ioctls.append({**decode_ctl_code(code), "handler_name": h_name, "handler_address": h_addr or None, "instruction_address": insn_addr})
    return ioctls, False


def inspect_win_driver(program: Any, *, pe_report: dict[str, Any] | None = None, max_ioctls: int = 100) -> dict[str, object]:
    """分析 Windows 内核驱动程序的模型、入口、设备名、MajorFunction 分发表及 IOCTL 码。"""
    max_ioctls, warnings = max(0, min(int(max_ioctls), _MAX_IOCTLS_LIMIT)), []
    bits = _detect_bits(program, pe_report)
    driver_model = _classify_driver_model(*_collect_imports(program, pe_report))
    pe_is_driver = bool(isinstance(pe_report, dict) and isinstance(pe_report.get("header"), dict) and pe_report["header"].get("is_driver"))
    functions = _safe_iter(_call(_call(program, "getFunctionManager"), "getFunctions", True))
    entry_fn, entry_info, unload_info = _resolve_driver_entry_and_unload(program, functions, pe_report)
    devs, syms, apis = _collect_device_and_symlink_refs(program, functions)
    majors, handlers, unload_info = _inspect_major_functions(program, entry_fn, bits, unload_info)
    seen_dispatch = {_addr_str(_call(fn, "getEntryPoint")) or _name(fn) for fn in handlers}
    for fn in functions:
        fn_name = _name(fn)
        if any(tok in fn_name.lower() for tok in ("devicecontrol", "evtio", "ioctl")) and (key := _addr_str(_call(fn, "getEntryPoint")) or fn_name) not in seen_dispatch:
            seen_dispatch.add(key)
            handlers.append(fn)
    ioctls, truncated = _extract_ioctls_from_handlers(program, handlers, max_ioctls=max_ioctls, warnings=warnings)
    return {
        "is_driver": driver_model != "unknown" or pe_is_driver, "driver_model": driver_model, "bits": bits,
        "driver_entry": entry_info, "driver_unload": unload_info, "device_names": devs, "symlink_names": syms,
        "device_apis": apis, "major_functions": majors, "dispatch_handlers": [_func_info(fn) for fn in handlers],
        "ioctls": ioctls, "ioctls_truncated": truncated, "warnings": warnings,
    }
