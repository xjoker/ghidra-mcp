"""Windows PE（PE32 / PE32+ / DLL / SYS）结构化解析：纯 Python，不依赖 JVM。

基于 pefile（fast_load + 按需解析数据目录），对畸形或加壳样本降级记录 warnings 而不崩溃。
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import math
from pathlib import Path
import re
import struct
import uuid

import pefile

from .formats import _PE_MACHINES

_MAX_FILE_BYTES = 512 * 1024 * 1024
_MAX_ENTROPY_BYTES = 8 * 1024 * 1024
_HIGH_ENTROPY = 7.2
_LARGE_OVERLAY_BYTES = 64 * 1024
_MAX_TLS_CALLBACKS = 64
_MAX_HIJACK_RISKS = 50
_MAX_WARNINGS = 64
_GO_SCAN_BYTES = 4 * 1024 * 1024

_IMAGE_FILE_RELOCS_STRIPPED = 0x0001
_IMAGE_FILE_SYSTEM = 0x1000
_IMAGE_FILE_DLL = 0x2000

_IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
_IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
_IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
_IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
_IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
_IMAGE_DLLCHARACTERISTICS_APPCONTAINER = 0x1000
_IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

_IMAGE_GUARD_CF_INSTRUMENTED = 0x00000100

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000

_IMAGE_SUBSYSTEM_NATIVE = 1
_SUBSYSTEM_NAMES: dict[int, str] = {
    0: "unknown",
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    5: "os2_cui",
    7: "posix_cui",
    8: "native_windows",
    9: "windows_ce_gui",
    10: "efi_application",
    11: "efi_boot_service_driver",
    12: "efi_runtime_driver",
    13: "efi_rom",
    14: "xbox",
    16: "windows_boot_application",
}

_DEBUG_TYPES: dict[int, str] = {
    0: "unknown",
    1: "coff",
    2: "codeview",
    3: "fpo",
    4: "misc",
    5: "exception",
    6: "fixup",
    7: "omap_to_src",
    8: "omap_from_src",
    9: "borland",
    10: "reserved10",
    11: "clsid",
    12: "vc_feature",
    13: "pogo",
    14: "iltcg",
    15: "mpx",
    16: "repro",
    20: "ex_dllcharacteristics",
}

_KNOWN_PACKER_SECTIONS: tuple[tuple[str, str], ...] = (
    ("upx", "UPX"),
    (".vmp", "VMProtect"),
    ("vmp0", "VMProtect"),
    ("vmp1", "VMProtect"),
    (".themida", "Themida"),
    ("themida", "Themida"),
    (".aspack", "ASPack"),
    ("aspack", "ASPack"),
    (".adata", "ASPack"),
    (".nsp", "NsPack"),
    (".petite", "Petite"),
    ("mpress", "MPRESS"),
    (".enigma", "Enigma"),
)

_KNOWN_SYSTEM_DLLS: frozenset[str] = frozenset(
    {
        "advapi32.dll",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "clbcatq.dll",
        "combase.dll",
        "comctl32.dll",
        "comdlg32.dll",
        "crypt32.dll",
        "cryptbase.dll",
        "difxapi.dll",
        "fltmgr.sys",
        "gdi32.dll",
        "gdi32full.dll",
        "hal.dll",
        "imagehlp.dll",
        "imm32.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "lpk.dll",
        "mscoree.dll",
        "msctf.dll",
        "msvcp140.dll",
        "msvcrt.dll",
        "ndis.sys",
        "normaliz.dll",
        "nsi.dll",
        "ntdll.dll",
        "ntoskrnl.exe",
        "ole32.dll",
        "oleaut32.dll",
        "psapi.dll",
        "rpcrt4.dll",
        "sechost.dll",
        "setupapi.dll",
        "shcore.dll",
        "shell32.dll",
        "shlwapi.dll",
        "ucrtbase.dll",
        "user32.dll",
        "usp10.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "wdfldr.sys",
        "win32u.dll",
        "winhttp.dll",
        "wininet.dll",
        "wldap32.dll",
        "wow64.dll",
        "wow64cpu.dll",
        "wow64win.dll",
        "ws2_32.dll",
    }
)

_GO_PCLNTAB_MAGICS: tuple[bytes, ...] = (
    b"\xfb\xff\xff\xff\x00\x00",  # Go 1.2 - 1.15 (0xFFFFFFFB)
    b"\xfa\xff\xff\xff\x00\x00",  # Go 1.16 - 1.17 (0xFFFFFFFA)
    b"\xf0\xff\xff\xff\x00\x00",  # Go 1.18 - 1.19 (0xFFFFFFF0)
    b"\xf1\xff\xff\xff\x00\x00",  # Go 1.20+      (0xFFFFFFF1)
)
_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
_GO_VERSION_RE = re.compile(rb"go1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?")

_CLR_HEADER_STRUCT = struct.Struct("<IHHIIII")


class PeError(ValueError):
    """输入不是可解析的 PE 文件，或读取失败。"""


def _shannon_entropy(chunk: bytes) -> float:
    length = len(chunk)
    if length == 0:
        return 0.0
    counts = Counter(chunk)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def _decode_bytes(value: bytes | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.rstrip("\x00")
    return value.rstrip(b"\x00").decode("utf-8", errors="replace")


def _timestamp_iso(timestamp: int) -> str | None:
    if timestamp <= 0:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _directory_entry(pe: pefile.PE, index: int) -> tuple[int, int]:
    optional = getattr(pe, "OPTIONAL_HEADER", None)
    directories = getattr(optional, "DATA_DIRECTORY", None)
    if not directories or index >= len(directories):
        return 0, 0
    entry = directories[index]
    return int(entry.VirtualAddress), int(entry.Size)


def _safe_parse_directories(pe: pefile.PE, warnings: list[str]) -> None:
    targets = (
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    )
    for directory in targets:
        try:
            pe.parse_data_directories(directories=[directory])
        except Exception as error:  # noqa: BLE001 - 畸形数据目录只记告警，不影响其他目录
            warnings.append(f"directory[{directory}] parse failed: {error}")


def _parse_header(pe: pefile.PE) -> dict[str, object]:
    file_header = pe.FILE_HEADER
    optional = pe.OPTIONAL_HEADER
    machine_id = int(file_header.Machine)
    characteristics = int(file_header.Characteristics)
    timestamp = int(file_header.TimeDateStamp)
    magic = int(optional.Magic)
    if magic == pefile.OPTIONAL_HEADER_MAGIC_PE:
        variant, bits = "PE32", 32
    elif magic == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS:
        variant, bits = "PE32+", 64
    else:
        variant, bits = None, None

    subsystem_id = int(getattr(optional, "Subsystem", 0))
    dll_characteristics = int(getattr(optional, "DllCharacteristics", 0))
    is_driver = bool(characteristics & _IMAGE_FILE_SYSTEM) or (
        subsystem_id == _IMAGE_SUBSYSTEM_NATIVE
    )
    if is_driver:
        file_type = "sys"
    elif characteristics & _IMAGE_FILE_DLL:
        file_type = "dll"
    else:
        file_type = "exe"

    load_config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    lc_struct = getattr(load_config, "struct", None) if load_config is not None else None
    guard_flags = int(getattr(lc_struct, "GuardFlags", 0)) if lc_struct is not None else 0
    se_handler_table = int(getattr(lc_struct, "SEHandlerTable", 0)) if lc_struct is not None else 0
    se_handler_count = int(getattr(lc_struct, "SEHandlerCount", 0)) if lc_struct is not None else 0

    seh_disabled = bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_NO_SEH)
    safe_seh = (
        bits == 32 and not seh_disabled and se_handler_table != 0 and se_handler_count > 0
    )
    cfg = bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_GUARD_CF) and bool(
        guard_flags & _IMAGE_GUARD_CF_INSTRUMENTED
    )

    security_mitigations = {
        "aslr": bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
        and not bool(characteristics & _IMAGE_FILE_RELOCS_STRIPPED),
        "high_entropy_va": bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
        "dep_nx": bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        "cfg": cfg,
        "safe_seh": safe_seh,
        "seh_disabled": seh_disabled,
        "force_integrity": bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY),
        "appcontainer": bool(dll_characteristics & _IMAGE_DLLCHARACTERISTICS_APPCONTAINER),
    }

    return {
        "machine": _PE_MACHINES.get(machine_id, f"machine_{machine_id:#x}"),
        "bits": bits,
        "variant": variant,
        "file_type": file_type,
        "timestamp": timestamp,
        "timestamp_iso": _timestamp_iso(timestamp),
        "entry_rva": int(getattr(optional, "AddressOfEntryPoint", 0)),
        "image_base": int(getattr(optional, "ImageBase", 0)),
        "subsystem": _SUBSYSTEM_NAMES.get(subsystem_id, f"subsystem_{subsystem_id}"),
        "subsystem_id": subsystem_id,
        "is_driver": is_driver,
        "characteristics": characteristics,
        "dll_characteristics": dll_characteristics,
        "security_mitigations": security_mitigations,
    }


def _section_flags(characteristics: int) -> str:
    flags = []
    if characteristics & _IMAGE_SCN_MEM_READ:
        flags.append("R")
    if characteristics & _IMAGE_SCN_MEM_WRITE:
        flags.append("W")
    if characteristics & _IMAGE_SCN_MEM_EXECUTE:
        flags.append("X")
    return "".join(flags)


def _match_packer_section(name: str) -> str | None:
    lowered = name.lower()
    for token, packer in _KNOWN_PACKER_SECTIONS:
        if lowered.startswith(token) or token in lowered:
            return packer
    return None


def _parse_sections_and_packers(
    pe: pefile.PE, data: bytes, max_sections: int, overlay: dict[str, object]
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    all_sections = list(getattr(pe, "sections", []) or [])
    result_sections: list[dict[str, object]] = []
    reasons: list[str] = []
    known_packers: list[str] = []
    seen_packers: set[str] = set()

    for index, section in enumerate(all_sections):
        name = _decode_bytes(section.Name) or ""
        chars = int(section.Characteristics)
        executable = bool(chars & _IMAGE_SCN_MEM_EXECUTE)
        writable = bool(chars & _IMAGE_SCN_MEM_WRITE)
        raw_offset = int(section.PointerToRawData)
        raw_size = int(section.SizeOfRawData)
        sample_end = min(len(data), raw_offset + min(raw_size, _MAX_ENTROPY_BYTES))
        chunk = data[raw_offset:sample_end] if 0 <= raw_offset < len(data) and raw_size > 0 else b""
        entropy = _shannon_entropy(chunk)
        # 仅对可执行节标记 high_entropy，避免把 .rsrc 中的 PNG/压缩资源误报为加壳。
        high_entropy = executable and entropy > _HIGH_ENTROPY

        if high_entropy:
            reasons.append(f"high_entropy_code_section:{name}({entropy:.2f})")
        if executable and writable:
            reasons.append(f"rwx_section:{name}")
        packer = _match_packer_section(name)
        if packer is not None:
            reasons.append(f"known_packer_section:{name}({packer})")
            if packer not in seen_packers:
                seen_packers.add(packer)
                known_packers.append(packer)

        if index < max_sections:
            result_sections.append(
                {
                    "name": name,
                    "virtual_address": int(section.VirtualAddress),
                    "virtual_size": int(section.Misc_VirtualSize),
                    "raw_offset": raw_offset,
                    "raw_size": raw_size,
                    "flags": _section_flags(chars),
                    "executable": executable,
                    "entropy": entropy,
                    "high_entropy": high_entropy,
                }
            )

    overlay_size = int(overlay.get("size", 0))
    if overlay.get("present") and overlay_size >= _LARGE_OVERLAY_BYTES:
        reasons.append(f"large_overlay:{overlay_size}")

    packer_hints = {
        "likely_packed": bool(reasons),
        "reasons": reasons,
        "known_packers": known_packers,
    }
    return result_sections, len(all_sections) > max_sections, packer_hints


def _parse_authenticode(pe: pefile.PE, file_len: int) -> dict[str, object]:
    file_offset, size = _directory_entry(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"])
    present = 0 < file_offset < file_len and size > 0
    if not present:
        return {"present": False, "file_offset": 0, "size": 0}
    return {"present": True, "file_offset": file_offset, "size": size}


def _parse_overlay(
    pe: pefile.PE, file_len: int, authenticode: dict[str, object]
) -> dict[str, object]:
    raw_end = 0
    for section in getattr(pe, "sections", []) or []:
        raw_offset = int(section.PointerToRawData)
        raw_size = int(section.SizeOfRawData)
        if raw_size > 0:
            raw_end = max(raw_end, raw_offset + raw_size)
    if raw_end == 0:
        raw_end = int(getattr(pe.OPTIONAL_HEADER, "SizeOfHeaders", 0))

    if raw_end <= 0 or raw_end >= file_len:
        return {"present": False, "offset": 0, "size": 0}

    raw_overlay = file_len - raw_end
    cert_in_overlay = 0
    if authenticode.get("present"):
        cert_start = int(authenticode["file_offset"])
        cert_end = min(file_len, cert_start + int(authenticode["size"]))
        overlap_start = max(raw_end, cert_start)
        overlap_end = min(file_len, cert_end)
        cert_in_overlay = max(0, overlap_end - overlap_start)

    effective_size = raw_overlay - cert_in_overlay
    if effective_size <= 0:
        return {"present": False, "offset": 0, "size": 0}
    return {"present": True, "offset": raw_end, "size": effective_size}


def _is_standard_windows_dll(dll_name: str) -> bool:
    lowered = dll_name.strip().lower()
    if not lowered:
        return True
    base = lowered.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if base.startswith(("api-ms-win-", "ext-ms-")):
        return True
    return base in _KNOWN_SYSTEM_DLLS


def _parse_imports_and_hijacks(
    pe: pefile.PE, max_imports: int
) -> tuple[dict[str, object], list[str]]:
    dlls: list[dict[str, object]] = []
    hijack_risks: list[str] = []
    seen_hijacks: set[str] = set()
    total_dlls = 0
    total_functions = 0
    emitted_functions = 0
    truncated = False

    groups = (
        (getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or [], False),
        (getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) or [], True),
    )
    for entries, delay_load in groups:
        for entry in entries:
            dll_name = _decode_bytes(getattr(entry, "dll", None)) or ""
            total_dlls += 1
            if (
                dll_name
                and not _is_standard_windows_dll(dll_name)
                and dll_name.lower() not in seen_hijacks
                and len(hijack_risks) < _MAX_HIJACK_RISKS
            ):
                seen_hijacks.add(dll_name.lower())
                hijack_risks.append(dll_name)

            raw_imports = getattr(entry, "imports", None) or []
            total_functions += len(raw_imports)
            if emitted_functions >= max_imports:
                if raw_imports:
                    truncated = True
                continue

            functions: list[dict[str, object]] = []
            for imp in raw_imports:
                if emitted_functions >= max_imports:
                    truncated = True
                    break
                by_ordinal = bool(getattr(imp, "import_by_ordinal", False))
                name = None if by_ordinal else _decode_bytes(getattr(imp, "name", None))
                ordinal = getattr(imp, "ordinal", None)
                hint = None if by_ordinal else getattr(imp, "hint", None)
                functions.append(
                    {
                        "name": name,
                        "ordinal": None if ordinal is None else int(ordinal),
                        "hint": None if hint is None else int(hint),
                    }
                )
                emitted_functions += 1

            dlls.append(
                {
                    "name": dll_name,
                    "delay_load": delay_load,
                    "functions": functions,
                }
            )

    return (
        {
            "dlls": dlls,
            "total_dlls": total_dlls,
            "total_functions": total_functions,
            "truncated": truncated,
        },
        hijack_risks,
    )


def _parse_exports(pe: pefile.PE, max_exports: int) -> dict[str, object]:
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export_dir is None:
        return {
            "dll_name": None,
            "ordinal_base": 0,
            "functions": [],
            "total": 0,
            "truncated": False,
        }

    struct_info = getattr(export_dir, "struct", None)
    ordinal_base = int(getattr(struct_info, "Base", 0)) if struct_info is not None else 0
    dll_name = _decode_bytes(getattr(export_dir, "name", None))
    symbols = list(getattr(export_dir, "symbols", None) or [])
    functions: list[dict[str, object]] = []
    for symbol in symbols[:max_exports]:
        functions.append(
            {
                "name": _decode_bytes(getattr(symbol, "name", None)),
                "ordinal": int(getattr(symbol, "ordinal", 0)),
                "rva": int(getattr(symbol, "address", 0)),
                "forwarder": _decode_bytes(getattr(symbol, "forwarder", None)),
            }
        )
    return {
        "dll_name": dll_name,
        "ordinal_base": ordinal_base,
        "functions": functions,
        "total": len(symbols),
        "truncated": len(symbols) > max_exports,
    }


def _parse_tls_callbacks(
    pe: pefile.PE, image_base: int, bits: int | None, warnings: list[str]
) -> list[dict[str, int]]:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None or getattr(tls, "struct", None) is None:
        return []
    callbacks_va = int(getattr(tls.struct, "AddressOfCallBacks", 0))
    if callbacks_va == 0:
        return []
    if callbacks_va < image_base:
        warnings.append(f"TLS AddressOfCallBacks ({callbacks_va:#x}) < ImageBase ({image_base:#x})")
        return []

    ptr_size = 8 if bits == 64 else 4
    fmt = "<Q" if ptr_size == 8 else "<I"
    table_rva = callbacks_va - image_base
    callbacks: list[dict[str, int]] = []
    for index in range(_MAX_TLS_CALLBACKS):
        try:
            raw = pe.get_data(table_rva + index * ptr_size, ptr_size)
        except pefile.PEFormatError:
            warnings.append(f"TLS callback table unreadable at RVA {table_rva:#x}")
            break
        if len(raw) < ptr_size:
            break
        (va,) = struct.unpack(fmt, raw)
        if va == 0:
            break
        callbacks.append({"va": va, "rva": va - image_base})
    return callbacks


def _parse_debug(pe: pefile.PE) -> list[dict[str, object]]:
    entries = getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []
    result: list[dict[str, object]] = []
    for item in entries:
        dbg_struct = getattr(item, "struct", None)
        type_id = int(getattr(dbg_struct, "Type", 0)) if dbg_struct is not None else 0
        type_name = _DEBUG_TYPES.get(type_id, f"type_{type_id}")
        detail = getattr(item, "entry", None)
        pdb_path: str | None = None
        guid: str | None = None
        age: int | None = None
        signature: str | None = None

        if detail is not None:
            cv_sig = getattr(detail, "CvSignature", None)
            if cv_sig == b"RSDS":
                signature = "RSDS"
                d6_raw = getattr(detail, "Signature_Data6", b"")
                if isinstance(d6_raw, bytes) and len(d6_raw) == 6:
                    d6_val = struct.unpack(">Q", b"\x00\x00" + d6_raw)[0]
                    guid = str(
                        uuid.UUID(
                            fields=(
                                int(detail.Signature_Data1),
                                int(detail.Signature_Data2),
                                int(detail.Signature_Data3),
                                int(detail.Signature_Data4),
                                int(detail.Signature_Data5),
                                d6_val,
                            )
                        )
                    )
                age = int(getattr(detail, "Age", 0))
                pdb_path = _decode_bytes(getattr(detail, "PdbFileName", None))
            elif getattr(detail, "CvHeaderSignature", None) == 0x3031424E:
                # 'NB10' little-endian uint32
                signature = "NB10"
                age = int(getattr(detail, "Age", 0))
                pdb_path = _decode_bytes(getattr(detail, "PdbFileName", None))

        result.append(
            {
                "type": type_name,
                "pdb_path": pdb_path,
                "guid": guid,
                "age": age,
                "signature": signature,
            }
        )
    return result


def _parse_dotnet(pe: pefile.PE, warnings: list[str]) -> dict[str, object]:
    empty: dict[str, object] = {
        "is_dotnet": False,
        "runtime_version": None,
        "flags": 0,
        "metadata_rva": 0,
        "metadata_size": 0,
        "entry_point_token": 0,
    }
    rva, size = _directory_entry(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"])
    if rva == 0 or size == 0:
        return empty
    if size < _CLR_HEADER_STRUCT.size:
        warnings.append(f"CLR header size ({size}) too small")
        return empty
    try:
        raw = pe.get_data(rva, _CLR_HEADER_STRUCT.size)
    except pefile.PEFormatError as error:
        warnings.append(f"CLR header unreadable at RVA {rva:#x}: {error}")
        return empty
    if len(raw) < _CLR_HEADER_STRUCT.size:
        warnings.append("CLR header truncated")
        return empty
    _cb, major, minor, md_rva, md_size, flags, entry_token = _CLR_HEADER_STRUCT.unpack(raw)
    return {
        "is_dotnet": True,
        "runtime_version": f"{major}.{minor}",
        "flags": flags,
        "metadata_rva": md_rva,
        "metadata_size": md_size,
        "entry_point_token": entry_token,
    }


def _detect_go_hint(pe: pefile.PE, data: bytes) -> dict[str, object]:
    pclntab_section: str | None = None
    go_version: str | None = None
    found_buildinfo = False

    for section in getattr(pe, "sections", []) or []:
        name = _decode_bytes(section.Name) or ""
        raw_offset = int(section.PointerToRawData)
        raw_size = int(section.SizeOfRawData)
        if raw_offset < 0 or raw_offset >= len(data) or raw_size <= 0:
            continue
        chunk = data[raw_offset : min(len(data), raw_offset + min(raw_size, _GO_SCAN_BYTES))]
        if name == ".gopclntab":
            pclntab_section = name
        elif pclntab_section is None:
            for magic in _GO_PCLNTAB_MAGICS:
                pos = chunk.find(magic)
                if pos != -1 and pos + 8 <= len(chunk):
                    min_lc, ptr_size = chunk[pos + 6], chunk[pos + 7]
                    if min_lc in (1, 2, 4) and ptr_size in (4, 8):
                        pclntab_section = name
                        break

        if not found_buildinfo:
            bi_pos = chunk.find(_GO_BUILDINFO_MAGIC)
            if bi_pos != -1:
                found_buildinfo = True
                match = _GO_VERSION_RE.search(chunk[bi_pos : bi_pos + 256])
                if match is not None:
                    go_version = match.group(0).decode("ascii", errors="replace")
        if go_version is None and (pclntab_section is not None or found_buildinfo):
            match = _GO_VERSION_RE.search(chunk)
            if match is not None:
                go_version = match.group(0).decode("ascii", errors="replace")

    if go_version is None and (pclntab_section is not None or found_buildinfo):
        match = _GO_VERSION_RE.search(data[:_GO_SCAN_BYTES])
        if match is not None:
            go_version = match.group(0).decode("ascii", errors="replace")

    return {
        "is_go": bool(pclntab_section is not None or found_buildinfo),
        "go_version": go_version,
        "pclntab_section": pclntab_section,
    }


def parse_pe_bytes(
    data: bytes,
    *,
    max_sections: int = 100,
    max_imports: int = 500,
    max_exports: int = 500,
) -> dict[str, object]:
    """解析 PE 字节流，返回结构化元数据字典；非 PE 或头部不可解析时抛出 PeError。"""

    if not data or len(data) < 0x40 or not data.startswith(b"MZ"):
        raise PeError("输入不是有效的 PE 文件（缺少 MZ 头或长度不足）")
    if max_sections < 1:
        raise PeError("max_sections 必须大于 0")
    if max_imports < 1:
        raise PeError("max_imports 必须大于 0")
    if max_exports < 1:
        raise PeError("max_exports 必须大于 0")

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as error:
        raise PeError(f"PE 头解析失败：{error}") from error

    warnings: list[str] = []
    try:
        _safe_parse_directories(pe, warnings)
        header = _parse_header(pe)
        authenticode = _parse_authenticode(pe, len(data))
        overlay = _parse_overlay(pe, len(data), authenticode)
        sections, sections_truncated, packer_hints = _parse_sections_and_packers(
            pe, data, max_sections, overlay
        )
        imports, hijack_risks = _parse_imports_and_hijacks(pe, max_imports)
        exports = _parse_exports(pe, max_exports)
        tls_callbacks = _parse_tls_callbacks(
            pe, int(header["image_base"]), header["bits"], warnings
        )
        debug = _parse_debug(pe)
        dotnet = _parse_dotnet(pe, warnings)
        go_hint = _detect_go_hint(pe, data)

        for item in pe.get_warnings() or []:
            if item not in warnings:
                warnings.append(str(item))
    finally:
        pe.close()

    return {
        "format": "pe",
        "header": header,
        "sections": sections,
        "sections_truncated": sections_truncated,
        "packer_hints": packer_hints,
        "imports": imports,
        "exports": exports,
        "tls_callbacks": tls_callbacks,
        "debug": debug,
        "authenticode": authenticode,
        "overlay": overlay,
        "dotnet": dotnet,
        "hijack_risks": hijack_risks,
        "go_hint": go_hint,
        "warnings": warnings[:_MAX_WARNINGS],
    }


def inspect_pe_path(
    path: Path,
    *,
    max_sections: int = 100,
    max_imports: int = 500,
    max_exports: int = 500,
) -> dict[str, object]:
    """从磁盘路径读取 PE 文件并解析。"""

    try:
        size = path.stat().st_size
    except OSError as error:
        raise PeError(f"无法读取 PE 文件 {path}：{error}") from error
    if size > _MAX_FILE_BYTES:
        raise PeError(f"PE 文件过大（{size} 字节，超过上限 {_MAX_FILE_BYTES} 字节）")
    try:
        data = path.read_bytes()
    except OSError as error:
        raise PeError(f"无法读取 PE 文件 {path}：{error}") from error
    return parse_pe_bytes(
        data,
        max_sections=max_sections,
        max_imports=max_imports,
        max_exports=max_exports,
    )
