"""Windows PE（PE32 / PE32+ / DLL / SYS）结构化解析与零 JVM 只读种子提取。"""
from __future__ import annotations
from collections import Counter
from collections.abc import Callable
from dataclasses import make_dataclass
from datetime import datetime, timezone
import math
from pathlib import Path
import re
import struct
import uuid
import pefile
from .formats import _PE_MACHINES

_MAX_FILE_BYTES, _MAX_ENTROPY_BYTES, _HIGH_ENTROPY, _LARGE_OVERLAY_BYTES = 512 * 1024 * 1024, 8 * 1024 * 1024, 7.2, 64 * 1024
_MAX_TLS_CALLBACKS, _MAX_HIJACK_RISKS, _MAX_WARNINGS, _GO_SCAN_BYTES = 64, 50, 64, 4 * 1024 * 1024
_IMAGE_FILE_RELOCS_STRIPPED, _IMAGE_FILE_SYSTEM, _IMAGE_FILE_DLL = 0x0001, 0x1000, 0x2000
_DLL_HIGH_ENTROPY_VA, _DLL_DYNAMIC_BASE, _DLL_FORCE_INTEGRITY = 0x0020, 0x0040, 0x0080
_DLL_NX_COMPAT, _DLL_NO_SEH, _DLL_APPCONTAINER, _DLL_GUARD_CF = 0x0100, 0x0400, 0x1000, 0x4000
_IMAGE_GUARD_CF_INSTRUMENTED, _IMAGE_SUBSYSTEM_NATIVE = 0x00000100, 1
_SCN_EXEC, _SCN_READ, _SCN_WRITE = 0x20000000, 0x40000000, 0x80000000
_PE32_PLUS_MAGIC, _IMAGE_FILE_MACHINE_AMD64, _IMAGE_FILE_MACHINE_ARM64, _IMAGE_FILE_MACHINE_ARM64EC = 0x20B, 0x8664, 0xAA64, 0xA641
_MAX_SEED_SECTIONS, _MAX_PDATA_BYTES, _MAX_EXPORT_ENTRIES = 256, 64 * 1024 * 1024, 500_000
_CLR_HEADER_STRUCT = struct.Struct("<IHHIIII")

_SUBSYSTEM_NAMES = {
    0: "unknown", 1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui",
    8: "native_windows", 9: "windows_ce_gui", 10: "efi_application", 11: "efi_boot_service_driver",
    12: "efi_runtime_driver", 13: "efi_rom", 14: "xbox", 16: "windows_boot_application",
}
_DEBUG_TYPES = {
    0: "unknown", 1: "coff", 2: "codeview", 3: "fpo", 4: "misc", 5: "exception", 6: "fixup",
    7: "omap_to_src", 8: "omap_from_src", 9: "borland", 10: "reserved10", 11: "clsid",
    12: "vc_feature", 13: "pogo", 14: "iltcg", 15: "mpx", 16: "repro", 20: "ex_dllcharacteristics",
}
_KNOWN_PACKER_SECTIONS = (
    ("upx", "UPX"), (".vmp", "VMProtect"), ("vmp0", "VMProtect"), ("vmp1", "VMProtect"),
    (".themida", "Themida"), ("themida", "Themida"), (".aspack", "ASPack"), ("aspack", "ASPack"),
    (".adata", "ASPack"), (".nsp", "NsPack"), (".petite", "Petite"), ("mpress", "MPRESS"), (".enigma", "Enigma"),
)
_KNOWN_SYSTEM_DLLS = frozenset(
    "advapi32.dll bcrypt.dll bcryptprimitives.dll clbcatq.dll combase.dll comctl32.dll comdlg32.dll "
    "crypt32.dll cryptbase.dll difxapi.dll fltmgr.sys gdi32.dll gdi32full.dll hal.dll imagehlp.dll "
    "imm32.dll kernel32.dll kernelbase.dll lpk.dll mscoree.dll msctf.dll msvcp140.dll msvcrt.dll "
    "ndis.sys normaliz.dll nsi.dll ntdll.dll ntoskrnl.exe ole32.dll oleaut32.dll psapi.dll "
    "rpcrt4.dll sechost.dll setupapi.dll shcore.dll shell32.dll shlwapi.dll ucrtbase.dll user32.dll "
    "usp10.dll vcruntime140.dll vcruntime140_1.dll wdfldr.sys win32u.dll winhttp.dll wininet.dll "
    "wldap32.dll wow64.dll wow64cpu.dll wow64win.dll ws2_32.dll".split()
)
_GO_PCLNTAB_MAGICS = (b"\xfb\xff\xff\xff\x00\x00", b"\xfa\xff\xff\xff\x00\x00", b"\xf0\xff\xff\xff\x00\x00", b"\xf1\xff\xff\xff\x00\x00")
_GO_BUILDINFO_MAGIC, _GO_VERSION_RE = b"\xff Go buildinf:", re.compile(rb"go1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?")

class PeError(ValueError):
    """输入不是可解析的 PE 文件，或读取失败。"""

def _shannon_entropy(chunk: bytes) -> float:
    n = len(chunk)
    return 0.0 if n == 0 else round(-sum((c / n) * math.log2(c / n) for c in Counter(chunk).values()), 4)

def _decode_bytes(v: bytes | str | None) -> str | None:
    if v is None:
        return None
    return v.rstrip("\x00") if isinstance(v, str) else v.rstrip(b"\x00").decode("utf-8", errors="replace")

def _timestamp_iso(ts: int) -> str | None:
    if ts <= 0:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None

def _directory_entry(pe: pefile.PE, index: int) -> tuple[int, int]:
    dirs = getattr(getattr(pe, "OPTIONAL_HEADER", None), "DATA_DIRECTORY", None)
    return (int(dirs[index].VirtualAddress), int(dirs[index].Size)) if dirs and index < len(dirs) else (0, 0)

def _parse_header(pe: pefile.PE) -> dict[str, object]:
    fh, opt = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    mach, chars, ts, magic = int(fh.Machine), int(fh.Characteristics), int(fh.TimeDateStamp), int(opt.Magic)
    variant, bits = ("PE32", 32) if magic == pefile.OPTIONAL_HEADER_MAGIC_PE else (("PE32+", 64) if magic == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else (None, None))
    subsys, dll_ch = int(getattr(opt, "Subsystem", 0)), int(getattr(opt, "DllCharacteristics", 0))
    is_drv = bool(chars & _IMAGE_FILE_SYSTEM) or subsys == _IMAGE_SUBSYSTEM_NATIVE
    ftype = "sys" if is_drv else ("dll" if chars & _IMAGE_FILE_DLL else "exe")
    lc = getattr(getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None), "struct", None)
    gflags = int(getattr(lc, "GuardFlags", 0)) if lc else 0
    seh_off = bool(dll_ch & _DLL_NO_SEH)
    safe_seh = bits == 32 and not seh_off and bool(lc and int(getattr(lc, "SEHandlerTable", 0)) and int(getattr(lc, "SEHandlerCount", 0)) > 0)
    return {
        "machine": _PE_MACHINES.get(mach, f"machine_{mach:#x}"), "bits": bits, "variant": variant, "file_type": ftype,
        "timestamp": ts, "timestamp_iso": _timestamp_iso(ts),
        "entry_rva": int(getattr(opt, "AddressOfEntryPoint", 0)), "image_base": int(getattr(opt, "ImageBase", 0)),
        "subsystem": _SUBSYSTEM_NAMES.get(subsys, f"subsystem_{subsys}"), "subsystem_id": subsys,
        "is_driver": is_drv, "characteristics": chars, "dll_characteristics": dll_ch,
        "security_mitigations": {
            "aslr": bool(dll_ch & _DLL_DYNAMIC_BASE) and not bool(chars & _IMAGE_FILE_RELOCS_STRIPPED),
            "high_entropy_va": bool(dll_ch & _DLL_HIGH_ENTROPY_VA), "dep_nx": bool(dll_ch & _DLL_NX_COMPAT),
            "cfg": bool(dll_ch & _DLL_GUARD_CF) and bool(gflags & _IMAGE_GUARD_CF_INSTRUMENTED),
            "safe_seh": safe_seh, "seh_disabled": seh_off,
            "force_integrity": bool(dll_ch & _DLL_FORCE_INTEGRITY), "appcontainer": bool(dll_ch & _DLL_APPCONTAINER),
        },
    }

def _parse_sections_and_packers(pe: pefile.PE, data: bytes, max_sections: int, overlay: dict[str, object]):
    all_secs = list(getattr(pe, "sections", []) or [])
    secs, reasons, packers = [], [], []
    for i, s in enumerate(all_secs):
        name, chars = _decode_bytes(s.Name) or "", int(s.Characteristics)
        ex, wr, roff, rsz = bool(chars & _SCN_EXEC), bool(chars & _SCN_WRITE), int(s.PointerToRawData), int(s.SizeOfRawData)
        chunk = data[roff : min(len(data), roff + min(rsz, _MAX_ENTROPY_BYTES))] if 0 <= roff < len(data) and rsz > 0 else b""
        ent = _shannon_entropy(chunk)
        high_ent = ex and ent > _HIGH_ENTROPY
        if high_ent:
            reasons.append(f"high_entropy_code_section:{name}({ent:.2f})")
        if ex and wr:
            reasons.append(f"rwx_section:{name}")
        low = name.lower()
        if (packer := next((p for tok, p in _KNOWN_PACKER_SECTIONS if low.startswith(tok) or tok in low), None)):
            reasons.append(f"known_packer_section:{name}({packer})")
            if packer not in packers:
                packers.append(packer)
        if i < max_sections:
            secs.append({
                "name": name, "virtual_address": int(s.VirtualAddress), "virtual_size": int(s.Misc_VirtualSize),
                "raw_offset": roff, "raw_size": rsz,
                "flags": "".join(ch for b, ch in ((_SCN_READ, "R"), (_SCN_WRITE, "W"), (_SCN_EXEC, "X")) if chars & b),
                "executable": ex, "entropy": ent, "high_entropy": high_ent,
            })
    if overlay.get("present") and (osz := int(overlay.get("size", 0))) >= _LARGE_OVERLAY_BYTES:
        reasons.append(f"large_overlay:{osz}")
    return secs, len(all_secs) > max_sections, {"likely_packed": bool(reasons), "reasons": reasons, "known_packers": packers}

def _parse_overlay(pe: pefile.PE, file_len: int, auth: dict[str, object]) -> dict[str, object]:
    raw_end = max((int(s.PointerToRawData) + int(s.SizeOfRawData) for s in (getattr(pe, "sections", []) or []) if int(s.SizeOfRawData) > 0), default=0)
    raw_end = raw_end or int(getattr(pe.OPTIONAL_HEADER, "SizeOfHeaders", 0))
    if not 0 < raw_end < file_len:
        return {"present": False, "offset": 0, "size": 0}
    cert_ov = 0
    if auth.get("present"):
        c0 = int(auth["file_offset"])
        cert_ov = max(0, min(file_len, c0 + int(auth["size"])) - max(raw_end, c0))
    eff = file_len - raw_end - cert_ov
    return {"present": True, "offset": raw_end, "size": eff} if eff > 0 else {"present": False, "offset": 0, "size": 0}

def _is_standard_windows_dll(dll_name: str) -> bool:
    if not (low := dll_name.strip().lower()):
        return True
    base = low.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return base.startswith(("api-ms-win-", "ext-ms-")) or base in _KNOWN_SYSTEM_DLLS

def _parse_imports_and_hijacks(pe: pefile.PE, max_imports: int) -> tuple[dict[str, object], list[str]]:
    dlls, hijacks, seen_h = [], [], set()
    total_dlls = total_fns = emitted = 0
    trunc = False
    for entries, delay in ((getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or [], False), (getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) or [], True)):
        for entry in entries:
            dname = _decode_bytes(getattr(entry, "dll", None)) or ""
            total_dlls += 1
            if dname and not _is_standard_windows_dll(dname) and dname.lower() not in seen_h and len(hijacks) < _MAX_HIJACK_RISKS:
                seen_h.add(dname.lower())
                hijacks.append(dname)
            raw = getattr(entry, "imports", None) or []
            total_fns += len(raw)
            if emitted >= max_imports:
                trunc = trunc or bool(raw)
                continue
            fns = []
            for imp in raw:
                if emitted >= max_imports:
                    trunc = True
                    break
                by_ord = bool(getattr(imp, "import_by_ordinal", False))
                ord_v, hint_v = getattr(imp, "ordinal", None), None if by_ord else getattr(imp, "hint", None)
                fns.append({"name": None if by_ord else _decode_bytes(getattr(imp, "name", None)), "ordinal": None if ord_v is None else int(ord_v), "hint": None if hint_v is None else int(hint_v)})
                emitted += 1
            dlls.append({"name": dname, "delay_load": delay, "functions": fns})
    return {"dlls": dlls, "total_dlls": total_dlls, "total_functions": total_fns, "truncated": trunc}, hijacks

def _parse_exports(pe: pefile.PE, max_exports: int) -> dict[str, object]:
    if (ed := getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)) is None:
        return {"dll_name": None, "ordinal_base": 0, "functions": [], "total": 0, "truncated": False}
    st, syms = getattr(ed, "struct", None), list(getattr(ed, "symbols", None) or [])
    fns = [{"name": _decode_bytes(getattr(s, "name", None)), "ordinal": int(getattr(s, "ordinal", 0)), "rva": int(getattr(s, "address", 0)), "forwarder": _decode_bytes(getattr(s, "forwarder", None))} for s in syms[:max_exports]]
    return {"dll_name": _decode_bytes(getattr(ed, "name", None)), "ordinal_base": int(getattr(st, "Base", 0)) if st else 0, "functions": fns, "total": len(syms), "truncated": len(syms) > max_exports}

def _parse_tls_callbacks(pe: pefile.PE, image_base: int, bits: int | None, warnings: list[str]) -> list[dict[str, int]]:
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None or getattr(tls, "struct", None) is None or not (cb_va := int(getattr(tls.struct, "AddressOfCallBacks", 0))):
        return []
    if cb_va < image_base:
        warnings.append(f"TLS AddressOfCallBacks ({cb_va:#x}) < ImageBase ({image_base:#x})")
        return []
    psz, fmt, rva, out = (8, "<Q") if bits == 64 else (4, "<I"), "<Q" if bits == 64 else "<I", cb_va - image_base, []
    psz = 8 if bits == 64 else 4
    for i in range(_MAX_TLS_CALLBACKS):
        try:
            raw = pe.get_data(rva + i * psz, psz)
        except pefile.PEFormatError:
            warnings.append(f"TLS callback table unreadable at RVA {rva:#x}")
            break
        if len(raw) < psz or not (va := struct.unpack(fmt, raw)[0]):
            break
        out.append({"va": va, "rva": va - image_base})
    return out

def _parse_debug(pe: pefile.PE) -> list[dict[str, object]]:
    out = []
    for item in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
        tid = int(getattr(getattr(item, "struct", None), "Type", 0))
        det, pdb, guid, age, sig = getattr(item, "entry", None), None, None, None, None
        if det is not None:
            if getattr(det, "CvSignature", None) == b"RSDS":
                sig, d6 = "RSDS", getattr(det, "Signature_Data6", b"")
                if isinstance(d6, bytes) and len(d6) == 6:
                    guid = str(uuid.UUID(fields=(int(det.Signature_Data1), int(det.Signature_Data2), int(det.Signature_Data3), int(det.Signature_Data4), int(det.Signature_Data5), struct.unpack(">Q", b"\x00\x00" + d6)[0])))
            elif getattr(det, "CvHeaderSignature", None) == 0x3031424E:
                sig = "NB10"
            if sig is not None:
                age, pdb = int(getattr(det, "Age", 0)), _decode_bytes(getattr(det, "PdbFileName", None))
        out.append({"type": _DEBUG_TYPES.get(tid, f"type_{tid}"), "pdb_path": pdb, "guid": guid, "age": age, "signature": sig})
    return out

def _parse_dotnet(pe: pefile.PE, warnings: list[str]) -> dict[str, object]:
    empty: dict[str, object] = {"is_dotnet": False, "runtime_version": None, "flags": 0, "metadata_rva": 0, "metadata_size": 0, "entry_point_token": 0}
    rva, sz = _directory_entry(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"])
    if rva == 0 or sz == 0:
        return empty
    if sz < _CLR_HEADER_STRUCT.size:
        warnings.append(f"CLR header size ({sz}) too small")
        return empty
    try:
        raw = pe.get_data(rva, _CLR_HEADER_STRUCT.size)
    except pefile.PEFormatError as err:
        warnings.append(f"CLR header unreadable at RVA {rva:#x}: {err}")
        return empty
    if len(raw) < _CLR_HEADER_STRUCT.size:
        warnings.append("CLR header truncated")
        return empty
    _, maj, min_, md_rva, md_sz, flags, entry = _CLR_HEADER_STRUCT.unpack(raw)
    return {"is_dotnet": True, "runtime_version": f"{maj}.{min_}", "flags": flags, "metadata_rva": md_rva, "metadata_size": md_sz, "entry_point_token": entry}

def _detect_go_hint(pe: pefile.PE, data: bytes) -> dict[str, object]:
    pclntab, go_ver, found_bi = None, None, False
    for s in getattr(pe, "sections", []) or []:
        name, roff, rsz = _decode_bytes(s.Name) or "", int(s.PointerToRawData), int(s.SizeOfRawData)
        if not 0 <= roff < len(data) or rsz <= 0:
            continue
        chunk = data[roff : min(len(data), roff + min(rsz, _GO_SCAN_BYTES))]
        if name == ".gopclntab":
            pclntab = name
        elif pclntab is None:
            for magic in _GO_PCLNTAB_MAGICS:
                pos = chunk.find(magic)
                if pos != -1 and pos + 8 <= len(chunk) and chunk[pos + 6] in (1, 2, 4) and chunk[pos + 7] in (4, 8):
                    pclntab = name
                    break
        if not found_bi and (bi := chunk.find(_GO_BUILDINFO_MAGIC)) != -1:
            found_bi = True
            if (m := _GO_VERSION_RE.search(chunk[bi : bi + 256])):
                go_ver = m.group(0).decode("ascii", errors="replace")
        if go_ver is None and (pclntab is not None or found_bi) and (m := _GO_VERSION_RE.search(chunk)):
            go_ver = m.group(0).decode("ascii", errors="replace")
    if go_ver is None and (pclntab is not None or found_bi) and (m := _GO_VERSION_RE.search(data[:_GO_SCAN_BYTES])):
        go_ver = m.group(0).decode("ascii", errors="replace")
    return {"is_go": bool(pclntab is not None or found_bi), "go_version": go_ver, "pclntab_section": pclntab}

def parse_pe_bytes(data: bytes, *, max_sections: int = 100, max_imports: int = 500, max_exports: int = 500) -> dict[str, object]:
    if not data or len(data) < 0x40 or not data.startswith(b"MZ"):
        raise PeError("输入不是有效的 PE 文件（缺少 MZ 头或长度不足）")
    for k, v in (("max_sections", max_sections), ("max_imports", max_imports), ("max_exports", max_exports)):
        if v < 1:
            raise PeError(f"{k} 必须大于 0")
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as err:
        raise PeError(f"PE 头解析失败：{err}") from err
    warnings: list[str] = []
    try:
        for d in ("EXPORT", "IMPORT", "DEBUG", "TLS", "LOAD_CONFIG", "DELAY_IMPORT"):
            idx = pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{d}"]
            try:
                pe.parse_data_directories(directories=[idx])
            except Exception as err:
                warnings.append(f"directory[{idx}] parse failed: {err}")
        header = _parse_header(pe)
        foff, fsz = _directory_entry(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"])
        auth = {"present": True, "file_offset": foff, "size": fsz} if 0 < foff < len(data) and fsz > 0 else {"present": False, "file_offset": 0, "size": 0}
        overlay = _parse_overlay(pe, len(data), auth)
        sections, secs_trunc, packer_hints = _parse_sections_and_packers(pe, data, max_sections, overlay)
        imports, hijack_risks = _parse_imports_and_hijacks(pe, max_imports)
        exports = _parse_exports(pe, max_exports)
        tls = _parse_tls_callbacks(pe, int(header["image_base"]), header["bits"], warnings)
        debug, dotnet, go_hint = _parse_debug(pe), _parse_dotnet(pe, warnings), _detect_go_hint(pe, data)
        for item in pe.get_warnings() or []:
            if item not in warnings:
                warnings.append(str(item))
    finally:
        pe.close()
    return {
        "format": "pe", "header": header, "sections": sections, "sections_truncated": secs_trunc,
        "packer_hints": packer_hints, "imports": imports, "exports": exports, "tls_callbacks": tls,
        "debug": debug, "authenticode": auth, "overlay": overlay, "dotnet": dotnet,
        "hijack_risks": hijack_risks, "go_hint": go_hint, "warnings": warnings[:_MAX_WARNINGS],
    }

def inspect_pe_path(path: Path, *, max_sections: int = 100, max_imports: int = 500, max_exports: int = 500) -> dict[str, object]:
    try:
        size = path.stat().st_size
    except OSError as err:
        raise PeError(f"无法读取 PE 文件 {path}：{err}") from err
    if size > _MAX_FILE_BYTES:
        raise PeError(f"PE 文件过大（{size} 字节，超过上限 {_MAX_FILE_BYTES} 字节）")
    try:
        data = path.read_bytes()
    except OSError as err:
        raise PeError(f"无法读取 PE 文件 {path}：{err}") from err
    return parse_pe_bytes(data, max_sections=max_sections, max_imports=max_imports, max_exports=max_exports)

Reader = Callable[[int, int], bytes]

_PeSection = make_dataclass("_PeSection", [("vaddr", int), ("vsize", int), ("raw_offset", int), ("raw_size", int)], frozen=True, slots=True)
PeSeedData = make_dataclass("PeSeedData", [("arch", str), ("image_base", int), ("functions", tuple[tuple[int, int | None, str, str], ...])], frozen=True, slots=True)

def _read_rva(read: Reader, size: int, sections: list[_PeSection], rva: int, length: int) -> bytes:
    if rva <= 0 or length <= 0:
        return b""
    for s in sections:
        if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
            delta = rva - s.vaddr
            if delta >= s.raw_size:
                return b""
            foff, avail = s.raw_offset + delta, s.raw_size - delta
            if not 0 <= foff < size or (wanted := min(length, avail, size - foff)) <= 0:
                return b""
            return read(foff, wanted)
    return b""

def extract_pe_seeds(read: Reader, size: int) -> PeSeedData | None:
    if size < 0x40 or len(dos := read(0, 0x40)) < 0x40 or dos[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if lfanew < 0x40 or lfanew + 24 > size or len(nt := read(lfanew, 24)) < 24 or nt[:4] != b"PE\x00\x00":
        return None
    mach, nsecs, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", nt, 4)
    if opt_sz < 112 or lfanew + 24 + opt_sz > size or len(opt := read(lfanew + 24, min(opt_sz, 4096))) < 112:
        return None
    if struct.unpack_from("<H", opt, 0)[0] != _PE32_PLUS_MAGIC:
        return None
    image_base, ndirs = struct.unpack_from("<Q", opt, 24)[0], struct.unpack_from("<I", opt, 108)[0]
    def dentry(idx: int) -> tuple[int, int]:
        return struct.unpack_from("<II", opt, 112 + idx * 8) if idx < ndirs and 120 + idx * 8 <= len(opt) else (0, 0)
    exp_rva, exp_sz = dentry(0)
    exc_rva, exc_sz = dentry(3)
    sec_blob = read(lfanew + 24 + opt_sz, min(nsecs, _MAX_SEED_SECTIONS) * 40)
    secs = [_PeSection(vaddr=va, vsize=vs, raw_offset=ro, raw_size=rs) for vs, va, rs, ro in (struct.unpack_from("<IIII", sec_blob, i * 40 + 8) for i in range(len(sec_blob) // 40))]
    merged: dict[int, list[object]] = {}
    if exc_rva > 0 and exc_sz > 0:
        pdata = _read_rva(read, size, secs, exc_rva, min(exc_sz, _MAX_PDATA_BYTES))
        if mach in (_IMAGE_FILE_MACHINE_ARM64, _IMAGE_FILE_MACHINE_ARM64EC):
            for brva, udata in struct.iter_unpack("<II", pdata[: len(pdata) // 8 * 8]):
                if not brva:
                    continue
                flag, end_va = udata & 3, None
                if flag in (1, 2) and (flen := ((udata >> 2) & 0x7FF) * 4) > 0:
                    end_va = image_base + brva + flen
                elif flag == 0 and udata > 0 and len(xh := _read_rva(read, size, secs, udata, 4)) == 4:
                    if (flen := (struct.unpack_from("<I", xh, 0)[0] & 0x3FFFF) * 4) > 0:
                        end_va = image_base + brva + flen
                merged.setdefault(image_base + brva, [end_va, "", "pe_pdata"])
        else:
            for brva, erva, _ in struct.iter_unpack("<III", pdata[: len(pdata) // 12 * 12]):
                if brva and erva > brva:
                    merged.setdefault(image_base + brva, [image_base + erva, "", "pe_pdata"])
    if exp_rva > 0 and exp_sz >= 40 and len(edir := _read_rva(read, size, secs, exp_rva, 40)) == 40:
        _, _, _, _, _, _, nfuncs, nnames, af_rva, an_rva, ao_rva = struct.unpack("<IIHHIIIIIII", edir)
        cf, cn = min(nfuncs, _MAX_EXPORT_ENTRIES), min(nnames, _MAX_EXPORT_ENTRIES)
        if cf > 0 and cn > 0:
            fb, nb, ob = _read_rva(read, size, secs, af_rva, cf * 4), _read_rva(read, size, secs, an_rva, cn * 4), _read_rva(read, size, secs, ao_rva, cn * 2)
            af, an = len(fb) // 4, min(len(nb) // 4, len(ob) // 2)
            if af > 0 and an > 0:
                frvas, nrvas, oidxs = struct.unpack_from(f"<{af}I", fb), struct.unpack_from(f"<{an}I", nb), struct.unpack_from(f"<{an}H", ob)
                for i in range(an):
                    if (oi := oidxs[i]) >= af or not (frva := frvas[oi]) or exp_rva <= frva < exp_rva + exp_sz:
                        continue
                    chunk = _read_rva(read, size, secs, nrvas[i], 512)
                    raw_name = chunk[: chunk.find(b"\x00")] if b"\x00" in chunk else chunk
                    if not raw_name or not (name := raw_name.decode("utf-8", errors="replace")):
                        continue
                    eva = image_base + frva
                    if (ex := merged.get(eva)) is None:
                        merged[eva] = [None, name, "pe_export"]
                    elif not ex[1]:
                        ex[1] = name
    return PeSeedData(
        arch=_PE_MACHINES.get(mach, f"machine_{mach:#x}"), image_base=image_base,
        functions=tuple((e, info[0], str(info[1]) or f"FUN_{e:x}", str(info[2])) for e, info in sorted(merged.items())),
    )
