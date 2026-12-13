"""Mach-O 纯 Python 辅助：胖二进制切片、版本与平台名、代码签名与 entitlements、零 JVM 种子提取。"""
from __future__ import annotations
from collections.abc import Callable
from dataclasses import dataclass, make_dataclass
from datetime import date, datetime
from pathlib import Path
import plistlib
import struct
from typing import Any
import uuid

_FAT_MAGIC, _FAT_MAGIC_64, _MAX_FAT_ARCHS, _MAX_SIGNATURE_BLOBS = 0xCAFEBABE, 0xCAFEBABF, 64, 64
_MAX_BLOB_READ_BYTES, _MAX_ENTITLEMENT_XML_BYTES, _MAX_LOAD_COMMAND_BYTES = 1024 * 1024, 64 * 1024, 1024 * 1024
_MH_MAGIC, _MH_MAGIC_64, _MH_CIGAM, _MH_CIGAM_64 = 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE
_MAGIC_INFO = {_MH_MAGIC: ("<", False, 28), _MH_MAGIC_64: ("<", True, 32), _MH_CIGAM: (">", False, 28), _MH_CIGAM_64: (">", True, 32)}
_MAX_FUNC_STARTS_BYTES, _MAX_DATA_IN_CODE_BYTES, _MAX_SEED_SYMS, _MAX_SEED_STRTAB_BYTES = 64 * 1024 * 1024, 32 * 1024 * 1024, 500_000, 32 * 1024 * 1024
_N_STAB, _N_TYPE, _N_SECT = 0xE0, 0x0E, 0x0E

CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0C02, 0xFADE7171, 0xFADE7172, 0xFADE0CC0
CS_ADHOC, CS_KILL, CS_LIBRARY_VALIDATION, CS_RUNTIME = 0x0002, 0x0200, 0x2000, 0x10000
_CPU_ARCH_ABI64, _CPU_ARCH_ABI64_32 = 0x01000000, 0x02000000

_ARCH_BY_CPU: dict[int, dict[int, str]] = {
    7: {3: "i386", 4: "i486", 5: "i586", 6: "i686"}, 7 | _CPU_ARCH_ABI64: {3: "x86_64", 8: "x86_64h"},
    12: {5: "armv4t", 6: "armv6", 7: "armv5tej", 8: "xscale", 9: "armv7", 10: "armv7f", 11: "armv7s", 12: "armv7k", 13: "armv8", 14: "armv6m", 15: "armv7m", 16: "armv7em"},
    12 | _CPU_ARCH_ABI64: {0: "arm64", 1: "arm64v8", 2: "arm64e"},
    12 | _CPU_ARCH_ABI64_32: {0: "arm64_32", 1: "arm64_32"},
}
_CPU_NAMES = {7: "x86", 7 | _CPU_ARCH_ABI64: "x86_64", 12: "arm", 12 | _CPU_ARCH_ABI64: "arm64", 12 | _CPU_ARCH_ABI64_32: "arm64_32", 18: "ppc", 18 | _CPU_ARCH_ABI64: "ppc64"}
_PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "Mac Catalyst", 7: "iOS Simulator", 8: "tvOS Simulator", 9: "watchOS Simulator", 10: "DriverKit", 11: "visionOS", 12: "visionOS Simulator"}
_FILE_TYPES = {1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload", 6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle", 12: "fileset"}
_FLAGS = (
    (0x1, "NOUNDEFS"), (0x2, "INCRLINK"), (0x4, "DYLDLINK"), (0x8, "BINDATLOAD"), (0x10, "PREBOUND"),
    (0x80, "TWOLEVEL"), (0x8000, "WEAK_DEFINES"), (0x10000, "BINDS_TO_WEAK"), (0x20000, "ALLOW_STACK_EXECUTION"),
    (0x40000, "ROOT_SAFE"), (0x80000, "SETUID_SAFE"), (0x100000, "NO_REEXPORTED_DYLIBS"), (0x200000, "PIE"),
    (0x400000, "DEAD_STRIPPABLE_DYLIB"), (0x800000, "HAS_TLV_DESCRIPTORS"), (0x1000000, "NO_HEAP_EXECUTION"),
    (0x2000000, "APP_EXTENSION_SAFE"), (0x8000000, "SIM_SUPPORT"),
)

LC_SEGMENT, LC_SYMTAB, LC_UNIXTHREAD, LC_DYSYMTAB = 0x1, 0x2, 0x5, 0xB
LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_DYLINKER, LC_SEGMENT_64 = 0xC, 0xD, 0xE, 0x19
LC_UUID, LC_CODE_SIGNATURE, LC_LAZY_LOAD_DYLIB, LC_ENCRYPTION_INFO = 0x1B, 0x1D, 0x20, 0x21
LC_DYLD_INFO, LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS = 0x22, 0x24, 0x25
LC_FUNCTION_STARTS, LC_MAIN_UNSIGNED, LC_DATA_IN_CODE, LC_SOURCE_VERSION = 0x26, 0x28, 0x29, 0x2A
LC_ENCRYPTION_INFO_64, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS, LC_BUILD_VERSION = 0x2C, 0x2F, 0x30, 0x32
LC_REQ_DYLD = 0x80000000
LC_LOAD_WEAK_DYLIB, LC_RPATH, LC_REEXPORT_DYLIB = 0x18 | LC_REQ_DYLD, 0x1C | LC_REQ_DYLD, 0x1F | LC_REQ_DYLD
LC_DYLD_INFO_ONLY, LC_LOAD_UPWARD_DYLIB, LC_MAIN = 0x22 | LC_REQ_DYLD, 0x23 | LC_REQ_DYLD, 0x28 | LC_REQ_DYLD
LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS = 0x33 | LC_REQ_DYLD, 0x34 | LC_REQ_DYLD
DYLIB_KINDS = {LC_LOAD_DYLIB: "load", LC_LOAD_WEAK_DYLIB: "weak", LC_REEXPORT_DYLIB: "reexport", LC_LAZY_LOAD_DYLIB: "lazy", LC_LOAD_UPWARD_DYLIB: "upward"}
_LOAD_COMMAND_NAMES = {v: k for k, v in list(globals().items()) if k.startswith("LC_") and k not in {"LC_REQ_DYLD", "LC_MAIN_UNSIGNED"}}

class MachoError(ValueError):
    """Mach-O 输入或结构不满足契约。"""

def arch_name(cpu_type: int, cpu_subtype: int) -> str:
    return _ARCH_BY_CPU.get(cpu_type & 0xFFFFFFFF, {}).get(cpu_subtype & 0x00FFFFFF, f"cpu{cpu_type}_{cpu_subtype & 0x00FFFFFF}")

def cpu_type_name(cpu_type: int) -> str:
    return _CPU_NAMES.get(cpu_type & 0xFFFFFFFF, f"cpu{cpu_type}")

def file_type_name(file_type: int) -> str:
    return _FILE_TYPES.get(file_type, f"unknown({file_type})")

def flag_names(flags: int) -> list[str]:
    return [name for bit, name in _FLAGS if flags & bit]

def load_command_name(command_type: int) -> str:
    return _LOAD_COMMAND_NAMES.get(command_type & 0xFFFFFFFF, f"0x{command_type & 0xFFFFFFFF:x}")

def format_version(value: int) -> str:
    v = value & 0xFFFFFFFF
    major, minor, patch = v >> 16, (v >> 8) & 0xFF, v & 0xFF
    return f"{major}.{minor}.{patch}" if patch else f"{major}.{minor}"

def platform_name(platform: int) -> str:
    return _PLATFORMS.get(platform, f"unknown({platform})")

@dataclass(frozen=True, slots=True)
class FatSlice:
    cpu_type: int
    cpu_subtype: int
    offset: int
    size: int
    @property
    def arch(self) -> str:
        return arch_name(self.cpu_type, self.cpu_subtype)

Reader = Callable[[int, int], bytes]

def parse_fat_table(read: Reader, size: int) -> list[FatSlice] | None:
    if len(head := read(0, 8)) < 8:
        return None
    magic, count = struct.unpack(">II", head)
    if magic not in {_FAT_MAGIC, _FAT_MAGIC_64} or not 1 <= count <= _MAX_FAT_ARCHS:
        return None
    layout = struct.Struct(">iiQQII" if magic == _FAT_MAGIC_64 else ">iiIII")
    if len(table := read(8, layout.size * count)) < layout.size * count:
        return None
    slices: list[FatSlice] = []
    for index in range(count):
        cpu, sub, off, length = layout.unpack_from(table, index * layout.size)[:4]
        if length <= 0 or off < 8 or off + length > size:
            raise MachoError(f"胖二进制第 {index} 个切片超出文件范围")
        slices.append(FatSlice(cpu, sub, off, length))
    return slices

def read_fat_slices(path: Path) -> list[FatSlice] | None:
    with path.open("rb") as s:
        size = s.seek(0, 2)
        def read(off: int, n: int) -> bytes:
            s.seek(off)
            return s.read(n)
        return parse_fat_table(read, size)

def select_slice(slices: list[FatSlice], requested: str) -> FatSlice:
    wanted = requested.strip().lower()
    for c in slices:
        if c.arch.lower() == wanted:
            return c
    available = ", ".join(c.arch for c in slices)
    raise MachoError(f"胖二进制没有 {requested!r} 切片；可用切片：{available}")

def _read_cstr(blob: bytes, offset: int, *, max_len: int = 1024) -> str | None:
    if offset <= 0 or offset >= len(blob):
        return None
    lim = min(len(blob), offset + max_len)
    end = blob.find(b"\x00", offset, lim)
    raw = blob[offset : end if end >= 0 else lim]
    return raw.decode("utf-8", errors="replace") if raw else None

def _json_safe_plist(value: Any, *, depth: int = 0) -> Any:
    if depth > 32:
        return "<truncated>"
    if isinstance(value, dict):
        return {str(k): _json_safe_plist(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe_plist(x, depth=depth + 1) for x in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return f"<{len(value)} bytes>" if isinstance(value, (bytes, bytearray)) else value

def _parse_entitlements_xml(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return None
    return _json_safe_plist(parsed) if isinstance(parsed, dict) else None

def _cs_flags(raw: int = 0) -> dict[str, bool]:
    return {"hardened_runtime": bool(raw & CS_RUNTIME), "library_validation": bool(raw & CS_LIBRARY_VALIDATION), "adhoc": bool(raw & CS_ADHOC), "kill": bool(raw & CS_KILL)}

def read_code_signature(read: Reader, offset: int, size: int, *, max_entitlement_chars: int) -> dict[str, object]:
    res: dict[str, object] = {
        "present": size > 0, "size": size, "identifier": None, "team_id": None, "flags_raw": 0,
        "flags": _cs_flags(), "blobs": [], "entitlements": None, "entitlements_parsed": None,
        "entitlements_truncated": False, "der_entitlements_present": False,
    }
    if size < 12 or len(hdr := read(offset, 12)) < 12:
        return res
    magic, length, count = struct.unpack(">III", hdr)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or length > size or not 0 < count <= _MAX_SIGNATURE_BLOBS:
        return res
    if len(index := read(offset + 12, 8 * count)) < 8 * count:
        return res
    blobs, cd_done = [], False
    for pos in range(count):
        slot, boff = struct.unpack_from(">II", index, pos * 8)
        if boff + 8 > length or len(bhdr := read(offset + boff, 8)) < 8:
            continue
        bmagic, blen = struct.unpack(">II", bhdr)
        blobs.append({"slot": slot, "magic": f"0x{bmagic:08x}", "length": blen})
        if bmagic == CSMAGIC_CODEDIRECTORY and not cd_done and 40 <= blen <= length - boff:
            cd = read(offset + boff, min(blen, _MAX_BLOB_READ_BYTES))
            if len(cd) >= 40 and struct.unpack_from(">I", cd, 0)[0] == CSMAGIC_CODEDIRECTORY:
                _, _, ver, fraw, _, idoff = struct.unpack_from(">IIIIII", cd, 0)
                res.update({
                    "identifier": _read_cstr(cd, idoff, max_len=1024),
                    "team_id": _read_cstr(cd, struct.unpack_from(">I", cd, 48)[0], max_len=256) if ver >= 0x20200 and len(cd) >= 52 else None,
                    "flags_raw": fraw, "flags": _cs_flags(fraw),
                })
            cd_done = True
        if bmagic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
            res["der_entitlements_present"] = True
        if bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS and res["entitlements"] is None and 8 <= blen <= length - boff:
            wanted = min(blen - 8, max_entitlement_chars * 4, _MAX_BLOB_READ_BYTES)
            payload = read(offset + boff + 8, wanted)
            text = payload.decode("utf-8", errors="replace")
            res["entitlements"] = text[:max_entitlement_chars]
            res["entitlements_truncated"] = len(text) > max_entitlement_chars or wanted < blen - 8
            if not res["entitlements_truncated"]:
                res["entitlements_parsed"] = _parse_entitlements_xml(payload)
    res["blobs"] = blobs
    return res

def parse_code_signature(data: bytes, offset: int, size: int) -> dict[str, object]:
    total = len(data)
    if offset < 0 or size <= 0 or offset >= total:
        return {
            "present": False, "size": max(size, 0), "identifier": None, "team_id": None, "flags_raw": 0,
            "flags": _cs_flags(), "blobs": [], "entitlements_xml": None, "entitlements": None,
            "entitlements_truncated": False, "der_entitlements_present": False,
        }
    raw = read_code_signature(
        lambda p, n: b"" if p < 0 or n <= 0 or p >= total else data[p : min(p + n, total)],
        offset, min(size, total - offset), max_entitlement_chars=_MAX_ENTITLEMENT_XML_BYTES,
    )
    xml_text, ents_xml, ents_dict, trunc = raw["entitlements"], None, None, bool(raw["entitlements_truncated"])
    if isinstance(xml_text, str):
        xb = xml_text.encode("utf-8", errors="replace")
        if len(xb) > _MAX_ENTITLEMENT_XML_BYTES:
            xb, trunc = xb[:_MAX_ENTITLEMENT_XML_BYTES], True
        ents_xml = xb.decode("utf-8", errors="replace")
        if not trunc:
            ents_dict = raw["entitlements_parsed"] if isinstance(raw["entitlements_parsed"], dict) else _parse_entitlements_xml(xb)
    return {
        "present": bool(raw["present"]), "size": int(raw["size"]),  # type: ignore[arg-type]
        "identifier": raw["identifier"], "team_id": raw["team_id"], "flags_raw": raw["flags_raw"],
        "flags": raw["flags"], "blobs": raw["blobs"], "entitlements_xml": ents_xml,
        "entitlements": ents_dict, "entitlements_truncated": trunc,
        "der_entitlements_present": bool(raw["der_entitlements_present"]),
    }

def dylib_hijack_risks(dylibs: list[dict[str, Any]], rpaths: list[str], code_signature: dict[str, Any] | None = None) -> list[str]:
    cs = code_signature or {}
    flags = cs.get("flags") if isinstance(cs.get("flags"), dict) else {}
    ents = cs.get("entitlements") if isinstance(cs.get("entitlements"), dict) else cs.get("entitlements_parsed")
    disable_lv = bool(isinstance(ents, dict) and ents.get("com.apple.security.cs.disable-library-validation"))
    has_lv = (bool(flags.get("library_validation")) or bool(flags.get("hardened_runtime"))) and not disable_lv
    weak = [str(x.get("name", "")) for x in dylibs if x.get("name") and x.get("kind") == "weak"]
    rp_imps = [str(x.get("name", "")) for x in dylibs if str(x.get("name", "")).startswith("@rpath/")]
    risks: list[str] = []
    def add(msg: str) -> None:
        if msg not in risks:
            risks.append(msg)
    if not has_lv:
        if disable_lv and (weak or rp_imps or rpaths):
            add("com.apple.security.cs.disable-library-validation disables library validation")
        for n in weak:
            add(f"weak dylib without library validation: {n}")
        for n in rp_imps:
            add(f"@rpath import without library validation: {n}")
        if rpaths and not rp_imps:
            for rp in rpaths:
                add(f"LC_RPATH without library validation: {rp}")
    for rp in rpaths:
        if rp in {"/tmp", "/var/tmp"} or rp.startswith(("/tmp/", "/var/tmp/")):
            add(f"world-writable temp path in LC_RPATH: {rp}")
        elif rp and not rp.startswith(("/", "@")):
            add(f"relative path in LC_RPATH: {rp}")
    return risks

@dataclass(frozen=True, slots=True)
class MachoImage:
    base: int
    arch: str
    file_type: int
    cryptid: int | None
    signature: tuple[int, int] | None
    @property
    def encrypted(self) -> bool:
        return bool(self.cryptid)

def _iter_load_commands(commands: bytes, ncmds: int, order: str = "<"):
    pos, end = 0, len(commands)
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, sz = struct.unpack_from(f"{order}II", commands, pos)
        if sz < 8 or pos + sz > end:
            break
        yield pos, cmd, sz
        pos += sz

def read_macho_image(read: Reader, base: int, limit: int) -> MachoImage | None:
    if len(hdr := read(base, 32)) < 28:
        return None
    magic, cpu, sub, ftype, count, cmd_bytes = struct.unpack_from("<IiiIII", hdr)
    if magic not in {_MH_MAGIC, _MH_MAGIC_64}:
        return None
    start = 32 if magic == _MH_MAGIC_64 else 28
    if not 0 <= cmd_bytes <= min(limit - start, _MAX_LOAD_COMMAND_BYTES) or len(cmds := read(base + start, cmd_bytes)) < cmd_bytes:
        return None
    cryptid, sig = None, None
    for pos, cmd, length in _iter_load_commands(cmds, count):
        if cmd in {LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64} and length >= 20:
            cryptid = struct.unpack_from("<I", cmds, pos + 16)[0]
        elif cmd == LC_CODE_SIGNATURE and length >= 16:
            sig = struct.unpack_from("<II", cmds, pos + 8)
    return MachoImage(base, arch_name(cpu, sub), ftype, cryptid, sig)

def _lc_string(cmds: bytes, pos: int, length: int, str_off: int) -> str | None:
    if not 8 <= str_off < length:
        return None
    start, lim = pos + str_off, pos + length
    nul = cmds.find(b"\x00", start, lim)
    raw = cmds[start : nul if nul >= 0 else lim]
    return raw.decode("utf-8", errors="replace") if raw else None

def parse(source: bytes | bytearray | memoryview | Path, *, slice_offset: int = 0, slice_size: int | None = None) -> dict[str, object]:
    data = source.read_bytes() if isinstance(source, Path) else bytes(source)
    total, is_fat, fat_out, base = len(data), False, [], slice_offset
    limit = total - base if slice_size is None else min(slice_size, total - base)
    if base == 0:
        try:
            fat = parse_fat_table(lambda off, n: data[off : off + n], total)
        except MachoError:
            fat = None
        if fat:
            is_fat, fat_out = True, [{"arch": x.arch, "offset": x.offset, "size": x.size} for x in fat]
            base, limit = fat[0].offset, fat[0].size
    if base < 0 or limit < 28 or base + 28 > total:
        raise MachoError("不是有效的 Mach-O 文件")
    if (minfo := _MAGIC_INFO.get(struct.unpack_from("<I", data, base)[0])) is None:
        raise MachoError("不支持的 Mach-O 魔数")
    order, is_64, hdr_sz = minfo
    if base + hdr_sz > total:
        raise MachoError("Mach-O 头部被截断")
    magic, cpu, sub, ftype, ncmds, sizeofcmds, flags = struct.unpack_from(f"{order}IiiIIII", data, base)
    if not 0 <= sizeofcmds <= min(limit - hdr_sz, _MAX_LOAD_COMMAND_BYTES):
        raise MachoError("Mach-O 加载命令区越界")
    cmds = data[base + hdr_sz : base + hdr_sz + sizeofcmds]
    if len(cmds) < sizeofcmds:
        raise MachoError("Mach-O 加载命令被截断")
    dylibs, rpaths, install_name, uuid_text, encrypted, sig_off, sig_sz = [], [], None, None, False, None, 0
    for pos, cmd, sz in _iter_load_commands(cmds, ncmds, order):
        if cmd in DYLIB_KINDS and sz >= 24:
            soff, _, cver, kver = struct.unpack_from(f"{order}IIII", cmds, pos + 8)
            if (name := _lc_string(cmds, pos, sz, soff)):
                dylibs.append({"kind": DYLIB_KINDS[cmd], "name": name, "current_version": format_version(cver), "compatibility_version": format_version(kver)})
        elif cmd == LC_ID_DYLIB and sz >= 24:
            install_name = _lc_string(cmds, pos, sz, struct.unpack_from(f"{order}I", cmds, pos + 8)[0])
        elif cmd == LC_RPATH and sz >= 12 and (rp := _lc_string(cmds, pos, sz, struct.unpack_from(f"{order}I", cmds, pos + 8)[0])):
            rpaths.append(rp)
        elif cmd == LC_UUID and sz >= 24:
            uuid_text = str(uuid.UUID(bytes=cmds[pos + 8 : pos + 24]))
        elif cmd in {LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64} and sz >= 20 and struct.unpack_from(f"{order}I", cmds, pos + 16)[0]:
            encrypted = True
        elif cmd == LC_CODE_SIGNATURE and sz >= 16:
            sig_off, sig_sz = struct.unpack_from(f"{order}II", cmds, pos + 8)
    code_sig = parse_code_signature(data, base + sig_off, sig_sz) if sig_off is not None and sig_sz > 0 else parse_code_signature(b"", 0, 0)
    return {
        "is_fat": is_fat, "fat_slices": fat_out,
        "header": {
            "magic": f"0x{magic:08x}", "cpu_type": cpu_type_name(cpu), "cpu_subtype": arch_name(cpu, sub),
            "arch": arch_name(cpu, sub), "file_type": file_type_name(ftype), "flags": flag_names(flags),
            "flags_raw": f"0x{flags:08x}", "is_64bit": is_64, "load_command_count": ncmds, "load_commands_size": sizeofcmds,
        },
        "uuid": uuid_text, "install_name": install_name, "dylibs": dylibs, "rpaths": rpaths,
        "encrypted": encrypted, "code_signature": code_sig, "dylib_hijack_risks": dylib_hijack_risks(dylibs, rpaths, code_sig),
    }

MachoSeedData = make_dataclass("MachoSeedData", [("arch", str), ("image_base", int), ("functions", tuple[tuple[int, int | None, str, str], ...]), ("data_in_code", tuple[tuple[int, int], ...])], frozen=True, slots=True)

def _decode_uleb128_func_starts(blob: bytes, base_vmaddr: int) -> list[int]:
    entries, pos, length, offset = [], 0, len(blob), 0
    while pos < length:
        delta, shift, done = 0, 0, False
        while pos < length:
            b = blob[pos]
            pos += 1
            delta |= (b & 0x7F) << shift
            if not (b & 0x80):
                done = True
                break
            shift += 7
            if shift > 63:
                return entries
        if not done or delta == 0:
            break
        offset += delta
        entries.append(base_vmaddr + offset)
    return entries

def _parse_macho_symtab_names(read: Reader, *, base: int, limit: int, order: str, symoff: int, nsyms: int, stroff: int, strsize: int) -> dict[int, str]:
    if nsyms <= 0 or strsize <= 0 or symoff <= 0 or stroff <= 0 or symoff >= limit or stroff >= limit or strsize > _MAX_SEED_STRTAB_BYTES:
        return {}
    sym_len = min(min(nsyms, _MAX_SEED_SYMS) * 16, limit - symoff)
    if sym_len < 16 or len(sym_blob := read(base + symoff, sym_len)) < 16 or not (str_blob := read(base + stroff, min(strsize, limit - stroff))):
        return {}
    names: dict[int, str] = {}
    for strx, ntype, _, _, val in struct.Struct(f"{order}IBBHQ").iter_unpack(sym_blob[: len(sym_blob) // 16 * 16]):
        if val and 0 < strx < len(str_blob) and not (ntype & _N_STAB) and (ntype & _N_TYPE) == _N_SECT and val not in names:
            lim = min(len(str_blob), strx + 1024)
            end = str_blob.find(b"\x00", strx, lim)
            if (raw := str_blob[strx : end if end >= 0 else lim]):
                names[val] = raw.decode("utf-8", errors="replace")
    return names

def extract_macho_seeds(read: Reader, size: int) -> MachoSeedData | None:
    if size < 32:
        return None
    base, limit = 0, size
    try:
        fat = parse_fat_table(read, size)
    except MachoError:
        fat = None
    if fat is not None:
        chosen = next((s for pref in ("arm64", "arm64e", "arm64v8") for s in fat if s.arch == pref), None) or next((s for s in fat if s.cpu_type & _CPU_ARCH_ABI64), None)
        if chosen is None:
            return None
        base, limit = chosen.offset, chosen.size
    if limit < 32 or base + 32 > size or len(hdr := read(base, 32)) < 32:
        return None
    raw_magic = struct.unpack_from("<I", hdr, 0)[0]
    if raw_magic not in {_MH_MAGIC_64, _MH_CIGAM_64}:
        return None
    order = "<" if raw_magic == _MH_MAGIC_64 else ">"
    _, cpu, sub, _, ncmds, sizeofcmds, _ = struct.unpack_from(f"{order}IiiIIII", hdr, 0)
    if not 0 <= sizeofcmds <= min(limit - 32, _MAX_LOAD_COMMAND_BYTES) or len(cmds := read(base + 32, sizeofcmds)) < sizeofcmds:
        return None
    text_vmaddr, text_vmsize, fs_cmd, dic_cmd, sym_cmd = None, 0, None, None, None
    for pos, cmd, sz in _iter_load_commands(cmds, ncmds, order):
        if cmd == LC_SEGMENT_64 and sz >= 72 and cmds[pos + 8 : pos + 24].split(b"\x00", 1)[0] == b"__TEXT":
            text_vmaddr, text_vmsize, _, _ = struct.unpack_from(f"{order}QQQQ", cmds, pos + 24)
        elif cmd == LC_FUNCTION_STARTS and sz >= 16:
            fs_cmd = struct.unpack_from(f"{order}II", cmds, pos + 8)
        elif cmd == LC_DATA_IN_CODE and sz >= 16:
            dic_cmd = struct.unpack_from(f"{order}II", cmds, pos + 8)
        elif cmd == LC_SYMTAB and sz >= 24:
            sym_cmd = struct.unpack_from(f"{order}IIII", cmds, pos + 8)
    image_base = text_vmaddr or 0
    sym_names = _parse_macho_symtab_names(read, base=base, limit=limit, order=order, symoff=sym_cmd[0], nsyms=sym_cmd[1], stroff=sym_cmd[2], strsize=sym_cmd[3]) if sym_cmd else {}
    functions: list[tuple[int, int | None, str, str]] = []
    if fs_cmd and 0 < fs_cmd[0] < limit and fs_cmd[1] > 0:
        blob = read(base + fs_cmd[0], min(fs_cmd[1], _MAX_FUNC_STARTS_BYTES, limit - fs_cmd[0]))
        functions = [(a, None, sym_names.get(a) or f"FUN_{a:x}", "macho_func_starts") for a in _decode_uleb128_func_starts(blob, image_base)]
    elif sym_names and text_vmaddr is not None and text_vmsize > 0:
        functions = [(a, None, n, "macho_symtab") for a, n in sym_names.items() if text_vmaddr <= a < text_vmaddr + text_vmsize]
    dic: list[tuple[int, int]] = []
    if dic_cmd and 0 < dic_cmd[0] < limit and dic_cmd[1] >= 8:
        blob = read(base + dic_cmd[0], min(dic_cmd[1], _MAX_DATA_IN_CODE_BYTES, limit - dic_cmd[0]))
        dic = [(image_base + o, image_base + o + ln) for o, ln, _ in struct.Struct(f"{order}IHH").iter_unpack(blob[: len(blob) // 8 * 8]) if ln > 0]
    return MachoSeedData(arch=arch_name(cpu, sub), image_base=image_base, functions=tuple(functions), data_in_code=tuple(dic))
