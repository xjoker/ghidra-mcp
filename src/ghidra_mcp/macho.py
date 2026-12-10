"""Mach-O 纯 Python 辅助：胖二进制切片、版本与平台名、代码签名与 entitlements。

不依赖 JVM，便于在没有 Ghidra 的环境里单元测试；Java 对象访问留在工具层的薄函数中。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
import plistlib
import struct
from typing import Any
import uuid

_FAT_MAGIC = 0xCAFEBABE
_FAT_MAGIC_64 = 0xCAFEBABF
_MAX_FAT_ARCHS = 64
_MAX_SIGNATURE_BLOBS = 64
_MAX_BLOB_READ_BYTES = 1024 * 1024
_MAX_ENTITLEMENT_XML_BYTES = 64 * 1024

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0

CS_ADHOC = 0x0002
CS_KILL = 0x0200
CS_LIBRARY_VALIDATION = 0x2000
CS_RUNTIME = 0x10000

_CPU_ARCH_ABI64 = 0x01000000
_CPU_ARCH_ABI64_32 = 0x02000000

_ARCH_BY_CPU: dict[int, dict[int, str]] = {
    7: {3: "i386", 4: "i486", 5: "i586", 6: "i686"},
    7 | _CPU_ARCH_ABI64: {3: "x86_64", 8: "x86_64h"},
    12: {
        5: "armv4t",
        6: "armv6",
        7: "armv5tej",
        8: "xscale",
        9: "armv7",
        10: "armv7f",
        11: "armv7s",
        12: "armv7k",
        13: "armv8",
        14: "armv6m",
        15: "armv7m",
        16: "armv7em",
    },
    12 | _CPU_ARCH_ABI64: {0: "arm64", 1: "arm64v8", 2: "arm64e"},
    12 | _CPU_ARCH_ABI64_32: {0: "arm64_32", 1: "arm64_32"},
}

_PLATFORMS = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "Mac Catalyst",
    7: "iOS Simulator",
    8: "tvOS Simulator",
    9: "watchOS Simulator",
    10: "DriverKit",
    11: "visionOS",
    12: "visionOS Simulator",
}

_FILE_TYPES = {
    1: "object",
    2: "execute",
    3: "fvmlib",
    4: "core",
    5: "preload",
    6: "dylib",
    7: "dylinker",
    8: "bundle",
    9: "dylib_stub",
    10: "dsym",
    11: "kext_bundle",
    12: "fileset",
}

_FLAGS = (
    (0x1, "NOUNDEFS"),
    (0x2, "INCRLINK"),
    (0x4, "DYLDLINK"),
    (0x8, "BINDATLOAD"),
    (0x10, "PREBOUND"),
    (0x80, "TWOLEVEL"),
    (0x8000, "WEAK_DEFINES"),
    (0x10000, "BINDS_TO_WEAK"),
    (0x20000, "ALLOW_STACK_EXECUTION"),
    (0x40000, "ROOT_SAFE"),
    (0x80000, "SETUID_SAFE"),
    (0x100000, "NO_REEXPORTED_DYLIBS"),
    (0x200000, "PIE"),
    (0x400000, "DEAD_STRIPPABLE_DYLIB"),
    (0x800000, "HAS_TLV_DESCRIPTORS"),
    (0x1000000, "NO_HEAP_EXECUTION"),
    (0x2000000, "APP_EXTENSION_SAFE"),
    (0x8000000, "SIM_SUPPORT"),
)

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_MAIN_UNSIGNED = 0x28
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_ENCRYPTION_INFO_64 = 0x2C
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32
LC_REQ_DYLD = 0x80000000
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD

DYLIB_KINDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LAZY_LOAD_DYLIB: "lazy",
    LC_LOAD_UPWARD_DYLIB: "upward",
}

_LOAD_COMMAND_NAMES = {
    LC_SEGMENT: "LC_SEGMENT",
    LC_SYMTAB: "LC_SYMTAB",
    LC_UNIXTHREAD: "LC_UNIXTHREAD",
    LC_DYSYMTAB: "LC_DYSYMTAB",
    LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    LC_ID_DYLIB: "LC_ID_DYLIB",
    LC_LOAD_DYLINKER: "LC_LOAD_DYLINKER",
    LC_SEGMENT_64: "LC_SEGMENT_64",
    LC_UUID: "LC_UUID",
    LC_CODE_SIGNATURE: "LC_CODE_SIGNATURE",
    LC_LAZY_LOAD_DYLIB: "LC_LAZY_LOAD_DYLIB",
    LC_ENCRYPTION_INFO: "LC_ENCRYPTION_INFO",
    LC_DYLD_INFO: "LC_DYLD_INFO",
    LC_VERSION_MIN_MACOSX: "LC_VERSION_MIN_MACOSX",
    LC_VERSION_MIN_IPHONEOS: "LC_VERSION_MIN_IPHONEOS",
    LC_FUNCTION_STARTS: "LC_FUNCTION_STARTS",
    LC_DATA_IN_CODE: "LC_DATA_IN_CODE",
    LC_SOURCE_VERSION: "LC_SOURCE_VERSION",
    LC_ENCRYPTION_INFO_64: "LC_ENCRYPTION_INFO_64",
    LC_VERSION_MIN_TVOS: "LC_VERSION_MIN_TVOS",
    LC_VERSION_MIN_WATCHOS: "LC_VERSION_MIN_WATCHOS",
    LC_BUILD_VERSION: "LC_BUILD_VERSION",
    LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    LC_RPATH: "LC_RPATH",
    LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
    LC_DYLD_INFO_ONLY: "LC_DYLD_INFO_ONLY",
    LC_LOAD_UPWARD_DYLIB: "LC_LOAD_UPWARD_DYLIB",
    LC_MAIN: "LC_MAIN",
    LC_DYLD_EXPORTS_TRIE: "LC_DYLD_EXPORTS_TRIE",
    LC_DYLD_CHAINED_FIXUPS: "LC_DYLD_CHAINED_FIXUPS",
}


class MachoError(ValueError):
    """Mach-O 输入或结构不满足契约。"""


def arch_name(cpu_type: int, cpu_subtype: int) -> str:
    cpu = cpu_type & 0xFFFFFFFF
    sub = cpu_subtype & 0x00FFFFFF
    return _ARCH_BY_CPU.get(cpu, {}).get(sub, f"cpu{cpu_type}_{sub}")


_CPU_NAMES = {
    7: "x86",
    7 | _CPU_ARCH_ABI64: "x86_64",
    12: "arm",
    12 | _CPU_ARCH_ABI64: "arm64",
    12 | _CPU_ARCH_ABI64_32: "arm64_32",
    18: "ppc",
    18 | _CPU_ARCH_ABI64: "ppc64",
}


def cpu_type_name(cpu_type: int) -> str:
    return _CPU_NAMES.get(cpu_type & 0xFFFFFFFF, f"cpu{cpu_type}")


def file_type_name(file_type: int) -> str:
    return _FILE_TYPES.get(file_type, f"unknown({file_type})")


def flag_names(flags: int) -> list[str]:
    return [name for bit, name in _FLAGS if flags & bit]


def load_command_name(command_type: int) -> str:
    unsigned = command_type & 0xFFFFFFFF
    return _LOAD_COMMAND_NAMES.get(unsigned, f"0x{unsigned:x}")


def format_version(value: int) -> str:
    """xxxx.yy.zz 打包版本；补丁为 0 时省略。"""

    value &= 0xFFFFFFFF
    major, minor, patch = value >> 16, (value >> 8) & 0xFF, value & 0xFF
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
    """胖二进制的切片表；`read(offset, n)` 读取文件字节，`size` 为文件总长。非胖二进制返回 None。"""

    head = read(0, 8)
    if len(head) < 8:
        return None
    magic, count = struct.unpack(">II", head)
    if magic not in {_FAT_MAGIC, _FAT_MAGIC_64} or not 1 <= count <= _MAX_FAT_ARCHS:
        return None
    wide = magic == _FAT_MAGIC_64
    layout = struct.Struct(">iiQQII" if wide else ">iiIII")
    table = read(8, layout.size * count)
    if len(table) < layout.size * count:
        return None
    slices: list[FatSlice] = []
    for index in range(count):
        fields = layout.unpack_from(table, index * layout.size)
        cpu, sub, offset, length = fields[:4]
        if length <= 0 or offset < 8 or offset + length > size:
            raise MachoError(f"胖二进制第 {index} 个切片超出文件范围")
        slices.append(FatSlice(cpu, sub, offset, length))
    return slices


def read_fat_slices(path: Path) -> list[FatSlice] | None:
    """胖二进制的切片表；不是胖二进制（含 Java class 文件）返回 None。"""

    with path.open("rb") as stream:
        size = stream.seek(0, 2)

        def read(offset: int, length: int) -> bytes:
            stream.seek(offset)
            return stream.read(length)

        return parse_fat_table(read, size)


def select_slice(slices: list[FatSlice], requested: str) -> FatSlice:
    wanted = requested.strip().lower()
    for candidate in slices:
        if candidate.arch.lower() == wanted:
            return candidate
    available = ", ".join(candidate.arch for candidate in slices)
    raise MachoError(f"胖二进制没有 {requested!r} 切片；可用切片：{available}")


def _read_cstr(blob: bytes, offset: int, *, max_len: int = 1024) -> str | None:
    if offset <= 0 or offset >= len(blob):
        return None
    end = blob.find(b"\x00", offset, min(len(blob), offset + max_len))
    raw = blob[offset : end if end >= 0 else min(len(blob), offset + max_len)]
    if not raw:
        return None
    return raw.decode("utf-8", errors="replace")


def _json_safe_plist(value: Any, *, depth: int = 0) -> Any:
    if depth > 32:
        return "<truncated>"
    if isinstance(value, dict):
        return {str(k): _json_safe_plist(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe_plist(item, depth=depth + 1) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    return value


def _parse_entitlements_xml(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None
    return _json_safe_plist(parsed)


def _empty_cs_flags() -> dict[str, bool]:
    return {
        "hardened_runtime": False,
        "library_validation": False,
        "adhoc": False,
        "kill": False,
    }


def _parse_code_directory(blob: bytes) -> dict[str, object]:
    if len(blob) < 40:
        return {
            "identifier": None,
            "team_id": None,
            "flags_raw": 0,
            "flags": _empty_cs_flags(),
        }
    magic, _length, version, flags_raw, _hash_offset, ident_offset = struct.unpack_from(
        ">IIIIII", blob, 0
    )
    if magic != CSMAGIC_CODEDIRECTORY:
        return {
            "identifier": None,
            "team_id": None,
            "flags_raw": 0,
            "flags": _empty_cs_flags(),
        }
    identifier = _read_cstr(blob, ident_offset, max_len=1024)
    team_id: str | None = None
    if version >= 0x20200 and len(blob) >= 52:
        team_offset = struct.unpack_from(">I", blob, 48)[0]
        team_id = _read_cstr(blob, team_offset, max_len=256)
    return {
        "identifier": identifier,
        "team_id": team_id,
        "flags_raw": flags_raw,
        "flags": {
            "hardened_runtime": bool(flags_raw & CS_RUNTIME),
            "library_validation": bool(flags_raw & CS_LIBRARY_VALIDATION),
            "adhoc": bool(flags_raw & CS_ADHOC),
            "kill": bool(flags_raw & CS_KILL),
        },
    }


def read_code_signature(
    read: Reader, offset: int, size: int, *, max_entitlement_chars: int
) -> dict[str, object]:
    """解析 LC_CODE_SIGNATURE 指向的 SuperBlob；`read(offset, size)` 读取 Mach-O 文件字节。

    畸形输入只让对应字段为空，绝不抛出；读取量按 blob 头部声明与上限共同约束。
    """

    result: dict[str, object] = {
        "present": size > 0,
        "size": size,
        "identifier": None,
        "team_id": None,
        "flags_raw": 0,
        "flags": _empty_cs_flags(),
        "blobs": [],
        "entitlements": None,
        "entitlements_parsed": None,
        "entitlements_truncated": False,
        "der_entitlements_present": False,
    }
    if size < 12:
        return result
    header = read(offset, 12)
    if len(header) < 12:
        return result
    magic, length, count = struct.unpack(">III", header)
    if (
        magic != CSMAGIC_EMBEDDED_SIGNATURE
        or length > size
        or not 0 < count <= _MAX_SIGNATURE_BLOBS
    ):
        return result
    index = read(offset + 12, 8 * count)
    if len(index) < 8 * count:
        return result
    blobs: list[dict[str, object]] = []
    cd_parsed = False
    for position in range(count):
        slot, blob_offset = struct.unpack_from(">II", index, position * 8)
        if blob_offset + 8 > length:
            continue
        blob_header = read(offset + blob_offset, 8)
        if len(blob_header) < 8:
            continue
        blob_magic, blob_length = struct.unpack(">II", blob_header)
        blobs.append(
            {
                "slot": slot,
                "magic": f"0x{blob_magic:08x}",
                "length": blob_length,
            }
        )
        if (
            blob_magic == CSMAGIC_CODEDIRECTORY
            and not cd_parsed
            and 40 <= blob_length <= length - blob_offset
        ):
            cd_len = min(blob_length, _MAX_BLOB_READ_BYTES)
            cd_blob = read(offset + blob_offset, cd_len)
            cd_info = _parse_code_directory(cd_blob)
            result["identifier"] = cd_info["identifier"]
            result["team_id"] = cd_info["team_id"]
            result["flags_raw"] = cd_info["flags_raw"]
            result["flags"] = cd_info["flags"]
            cd_parsed = True
        if blob_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
            result["der_entitlements_present"] = True
        if (
            blob_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            and result["entitlements"] is None
            and 8 <= blob_length <= length - blob_offset
        ):
            wanted = min(blob_length - 8, max_entitlement_chars * 4, _MAX_BLOB_READ_BYTES)
            payload = read(offset + blob_offset + 8, wanted)
            text = payload.decode("utf-8", errors="replace")
            result["entitlements"] = text[:max_entitlement_chars]
            result["entitlements_truncated"] = (
                len(text) > max_entitlement_chars or wanted < blob_length - 8
            )
            if not result["entitlements_truncated"]:
                result["entitlements_parsed"] = _parse_entitlements_xml(payload)
    result["blobs"] = blobs
    return result


def parse_code_signature(data: bytes, offset: int, size: int) -> dict[str, object]:
    """纯 Python 解析 ``LC_CODE_SIGNATURE`` SuperBlob：CodeDirectory 与 XML Entitlements。"""

    total_len = len(data)
    if offset < 0 or size <= 0 or offset >= total_len:
        return {
            "present": False,
            "size": max(size, 0),
            "identifier": None,
            "team_id": None,
            "flags_raw": 0,
            "flags": _empty_cs_flags(),
            "blobs": [],
            "entitlements_xml": None,
            "entitlements": None,
            "entitlements_truncated": False,
            "der_entitlements_present": False,
        }
    bounded_size = min(size, total_len - offset)

    def _read(pos: int, length: int) -> bytes:
        if pos < 0 or length <= 0 or pos >= total_len:
            return b""
        return data[pos : min(pos + length, total_len)]

    raw = read_code_signature(
        _read, offset, bounded_size, max_entitlement_chars=_MAX_ENTITLEMENT_XML_BYTES
    )
    xml_text = raw["entitlements"]
    entitlements_xml: str | None = None
    entitlements_dict: dict[str, Any] | None = None
    truncated = bool(raw["entitlements_truncated"])
    if isinstance(xml_text, str):
        xml_bytes = xml_text.encode("utf-8", errors="replace")
        if len(xml_bytes) > _MAX_ENTITLEMENT_XML_BYTES:
            xml_bytes = xml_bytes[:_MAX_ENTITLEMENT_XML_BYTES]
            truncated = True
        entitlements_xml = xml_bytes.decode("utf-8", errors="replace")
        if not truncated:
            entitlements_dict = (
                raw["entitlements_parsed"]
                if isinstance(raw["entitlements_parsed"], dict)
                else _parse_entitlements_xml(xml_bytes)
            )
    return {
        "present": bool(raw["present"]),
        "size": int(raw["size"]),  # type: ignore[arg-type]
        "identifier": raw["identifier"],
        "team_id": raw["team_id"],
        "flags_raw": raw["flags_raw"],
        "flags": raw["flags"],
        "blobs": raw["blobs"],
        "entitlements_xml": entitlements_xml,
        "entitlements": entitlements_dict,
        "entitlements_truncated": truncated,
        "der_entitlements_present": bool(raw["der_entitlements_present"]),
    }


def dylib_hijack_risks(
    dylibs: list[dict[str, Any]],
    rpaths: list[str],
    code_signature: dict[str, Any] | None = None,
) -> list[str]:
    """检查 Mach-O 的 dylib 劫持风险（对称于 ELF ``rpath_risks``）。

    综合 ``LC_LOAD_WEAK_DYLIB``、``LC_RPATH``、``@rpath/`` 导入与代码签名中的
    ``hardened_runtime`` / ``library_validation`` 及 ``disable-library-validation`` 权限。
    """

    flags = (code_signature or {}).get("flags")
    if not isinstance(flags, dict):
        flags = {}
    hardened_runtime = bool(flags.get("hardened_runtime", False))
    library_validation = bool(flags.get("library_validation", False))

    entitlements = (code_signature or {}).get("entitlements")
    if not isinstance(entitlements, dict):
        entitlements = (code_signature or {}).get("entitlements_parsed")
    disable_lv = bool(
        isinstance(entitlements, dict)
        and entitlements.get("com.apple.security.cs.disable-library-validation")
    )
    has_lv = (library_validation or hardened_runtime) and not disable_lv

    weak_dylibs: list[str] = []
    rpath_imports: list[str] = []
    for item in dylibs:
        name = str(item.get("name", ""))
        if not name:
            continue
        if item.get("kind") == "weak":
            weak_dylibs.append(name)
        if name.startswith("@rpath/"):
            rpath_imports.append(name)

    risks: list[str] = []
    seen: set[str] = set()

    def _add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            risks.append(msg)

    if not has_lv:
        if disable_lv and (weak_dylibs or rpath_imports or rpaths):
            _add("com.apple.security.cs.disable-library-validation disables library validation")
        for name in weak_dylibs:
            _add(f"weak dylib without library validation: {name}")
        for name in rpath_imports:
            _add(f"@rpath import without library validation: {name}")
        if rpaths and not rpath_imports:
            for rp in rpaths:
                _add(f"LC_RPATH without library validation: {rp}")

    for rp in rpaths:
        if rp in {"/tmp", "/var/tmp"} or rp.startswith(("/tmp/", "/var/tmp/")):
            _add(f"world-writable temp path in LC_RPATH: {rp}")
        elif rp and not rp.startswith(("/", "@")):
            _add(f"relative path in LC_RPATH: {rp}")

    return risks


_MH_MAGIC = 0xFEEDFACE
_MH_MAGIC_64 = 0xFEEDFACF
_MAX_LOAD_COMMAND_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class MachoImage:
    """一个小端 Mach-O 切片的头部摘要；`base` 是切片在文件内的起点。"""

    base: int
    arch: str
    file_type: int
    cryptid: int | None
    signature: tuple[int, int] | None

    @property
    def encrypted(self) -> bool:
        return bool(self.cryptid)


def read_macho_image(read: Reader, base: int, limit: int) -> MachoImage | None:
    """解析 `base` 处的小端 Mach-O 头与加载命令；不是 Mach-O 或结构畸形返回 None，绝不抛出。

    `signature` 的偏移相对切片起点。
    """

    header = read(base, 32)
    if len(header) < 28:
        return None
    magic, cpu, sub, file_type, count, command_bytes = struct.unpack_from("<IiiIII", header)
    if magic not in {_MH_MAGIC, _MH_MAGIC_64}:
        return None
    start = 32 if magic == _MH_MAGIC_64 else 28
    if not 0 <= command_bytes <= min(limit - start, _MAX_LOAD_COMMAND_BYTES):
        return None
    commands = read(base + start, command_bytes)
    if len(commands) < command_bytes:
        return None
    cryptid: int | None = None
    signature: tuple[int, int] | None = None
    position = 0
    for _ in range(count):
        if position + 8 > len(commands):
            break
        command, length = struct.unpack_from("<II", commands, position)
        if length < 8 or position + length > len(commands):
            break
        if command in {LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64} and length >= 20:
            cryptid = struct.unpack_from("<I", commands, position + 16)[0]
        elif command == LC_CODE_SIGNATURE and length >= 16:
            signature = struct.unpack_from("<II", commands, position + 8)
        position += length
    return MachoImage(base, arch_name(cpu, sub), file_type, cryptid, signature)


_MH_CIGAM = 0xCEFAEDFE
_MH_CIGAM_64 = 0xCFFAEDFE


def _lc_string(commands: bytes, position: int, length: int, str_offset: int) -> str | None:
    if str_offset < 8 or str_offset >= length:
        return None
    start = position + str_offset
    end_limit = position + length
    nul = commands.find(b"\x00", start, end_limit)
    raw = commands[start : nul if nul >= 0 else end_limit]
    return raw.decode("utf-8", errors="replace") if raw else None


def parse(
    source: bytes | bytearray | memoryview | Path,
    *,
    slice_offset: int = 0,
    slice_size: int | None = None,
) -> dict[str, object]:
    """纯 Python 解析 Mach-O（支持瘦二进制与胖二进制），含 ``code_signature`` 与 ``dylib_hijack_risks``。"""

    data = source.read_bytes() if isinstance(source, Path) else bytes(source)
    total_len = len(data)
    fat_slices_out: list[dict[str, object]] = []
    is_fat = False
    base = slice_offset
    limit = total_len - base if slice_size is None else min(slice_size, total_len - base)

    if base == 0:
        try:
            fat = parse_fat_table(lambda off, n: data[off : off + n], total_len)
        except MachoError:
            fat = None
        if fat:
            is_fat = True
            fat_slices_out = [
                {"arch": item.arch, "offset": item.offset, "size": item.size} for item in fat
            ]
            chosen = fat[0]
            base = chosen.offset
            limit = chosen.size

    if base < 0 or limit < 28 or base + 28 > total_len:
        raise MachoError("不是有效的 Mach-O 文件")

    raw_magic = struct.unpack_from("<I", data, base)[0]
    if raw_magic == _MH_MAGIC:
        order, is_64bit, hdr_size = "<", False, 28
    elif raw_magic == _MH_MAGIC_64:
        order, is_64bit, hdr_size = "<", True, 32
    elif raw_magic == _MH_CIGAM:
        order, is_64bit, hdr_size = ">", False, 28
    elif raw_magic == _MH_CIGAM_64:
        order, is_64bit, hdr_size = ">", True, 32
    else:
        raise MachoError("不支持的 Mach-O 魔数")

    if base + hdr_size > total_len:
        raise MachoError("Mach-O 头部被截断")

    magic, cpu, sub, file_type, ncmds, sizeofcmds, flags = struct.unpack_from(
        f"{order}IiiIIII", data, base
    )
    if not 0 <= sizeofcmds <= min(limit - hdr_size, _MAX_LOAD_COMMAND_BYTES):
        raise MachoError("Mach-O 加载命令区越界")

    commands = data[base + hdr_size : base + hdr_size + sizeofcmds]
    if len(commands) < sizeofcmds:
        raise MachoError("Mach-O 加载命令被截断")

    dylibs: list[dict[str, object]] = []
    rpaths: list[str] = []
    install_name: str | None = None
    uuid_text: str | None = None
    encrypted = False
    sig_offset: int | None = None
    sig_size: int = 0

    position = 0
    for _ in range(ncmds):
        if position + 8 > len(commands):
            break
        cmd, cmdsize = struct.unpack_from(f"{order}II", commands, position)
        if cmdsize < 8 or position + cmdsize > len(commands):
            break
        if cmd in DYLIB_KINDS and cmdsize >= 24:
            str_off, _ts, cur_ver, compat_ver = struct.unpack_from(
                f"{order}IIII", commands, position + 8
            )
            name = _lc_string(commands, position, cmdsize, str_off)
            if name:
                dylibs.append(
                    {
                        "kind": DYLIB_KINDS[cmd],
                        "name": name,
                        "current_version": format_version(cur_ver),
                        "compatibility_version": format_version(compat_ver),
                    }
                )
        elif cmd == LC_ID_DYLIB and cmdsize >= 24:
            str_off = struct.unpack_from(f"{order}I", commands, position + 8)[0]
            install_name = _lc_string(commands, position, cmdsize, str_off)
        elif cmd == LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from(f"{order}I", commands, position + 8)[0]
            rp = _lc_string(commands, position, cmdsize, str_off)
            if rp:
                rpaths.append(rp)
        elif cmd == LC_UUID and cmdsize >= 24:
            uuid_text = str(uuid.UUID(bytes=commands[position + 8 : position + 24]))
        elif cmd in {LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64} and cmdsize >= 20:
            cryptid = struct.unpack_from(f"{order}I", commands, position + 16)[0]
            if cryptid != 0:
                encrypted = True
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sig_offset, sig_size = struct.unpack_from(f"{order}II", commands, position + 8)
        position += cmdsize

    if sig_offset is not None and sig_size > 0:
        code_sig = parse_code_signature(data, base + sig_offset, sig_size)
    else:
        code_sig = parse_code_signature(b"", 0, 0)

    risks = dylib_hijack_risks(dylibs, rpaths, code_sig)
    return {
        "is_fat": is_fat,
        "fat_slices": fat_slices_out,
        "header": {
            "magic": f"0x{magic:08x}",
            "cpu_type": cpu_type_name(cpu),
            "cpu_subtype": arch_name(cpu, sub),
            "arch": arch_name(cpu, sub),
            "file_type": file_type_name(file_type),
            "flags": flag_names(flags),
            "flags_raw": f"0x{flags:08x}",
            "is_64bit": is_64bit,
            "load_command_count": ncmds,
            "load_commands_size": sizeofcmds,
        },
        "uuid": uuid_text,
        "install_name": install_name,
        "dylibs": dylibs,
        "rpaths": rpaths,
        "encrypted": encrypted,
        "code_signature": code_sig,
        "dylib_hijack_risks": risks,
    }


_MAX_FUNC_STARTS_BYTES = 64 * 1024 * 1024
_MAX_DATA_IN_CODE_BYTES = 32 * 1024 * 1024
_MAX_SEED_SYMS = 500_000
_MAX_SEED_STRTAB_BYTES = 32 * 1024 * 1024
_N_STAB = 0xE0
_N_TYPE = 0x0E
_N_SECT = 0x0E


@dataclass(frozen=True, slots=True)
class MachoSeedData:
    """Mach-O 零 JVM 只读种子提取结果（纯按需 seek 读取）。"""

    arch: str
    image_base: int
    functions: tuple[tuple[int, int | None, str, str], ...]
    data_in_code: tuple[tuple[int, int], ...]


def _select_seed_slice(slices: list[FatSlice]) -> FatSlice | None:
    """胖二进制优先选 arm64/arm64e 切片，否则回退到首个 64 位切片。"""

    for preferred in ("arm64", "arm64e", "arm64v8"):
        for item in slices:
            if item.arch == preferred:
                return item
    for item in slices:
        if (item.cpu_type & _CPU_ARCH_ABI64) != 0:
            return item
    return None


def _decode_uleb128_func_starts(blob: bytes, base_vmaddr: int) -> list[int]:
    """解码 LC_FUNCTION_STARTS 的 ULEB128 增量偏移表。"""

    entries: list[int] = []
    pos = 0
    length = len(blob)
    offset = 0
    while pos < length:
        delta = 0
        shift = 0
        terminated = False
        while pos < length:
            byte = blob[pos]
            pos += 1
            delta |= (byte & 0x7F) << shift
            if (byte & 0x80) == 0:
                terminated = True
                break
            shift += 7
            if shift > 63:
                return entries
        if not terminated or delta == 0:
            break
        offset += delta
        entries.append(base_vmaddr + offset)
    return entries


def _parse_macho_symtab_names(
    read: Reader,
    *,
    base: int,
    limit: int,
    order: str,
    symoff: int,
    nsyms: int,
    stroff: int,
    strsize: int,
) -> dict[int, str]:
    """有界读取 LC_SYMTAB，返回定义在节内的符号地址 -> 名称映射。"""

    if nsyms <= 0 or strsize <= 0 or symoff <= 0 or stroff <= 0:
        return {}
    if symoff >= limit or stroff >= limit:
        return {}
    if strsize > _MAX_SEED_STRTAB_BYTES:
        return {}
    capped_syms = min(nsyms, _MAX_SEED_SYMS)
    sym_bytes_len = min(capped_syms * 16, limit - symoff)
    if sym_bytes_len < 16:
        return {}
    str_bytes_len = min(strsize, limit - stroff)
    sym_blob = read(base + symoff, sym_bytes_len)
    str_blob = read(base + stroff, str_bytes_len)
    if len(sym_blob) < 16 or not str_blob:
        return {}

    nlist_struct = struct.Struct(f"{order}IBBHQ")
    usable = (len(sym_blob) // 16) * 16
    names: dict[int, str] = {}
    for n_strx, n_type, _n_sect, _n_desc, n_value in nlist_struct.iter_unpack(sym_blob[:usable]):
        if n_value == 0 or n_strx == 0 or n_strx >= len(str_blob):
            continue
        if (n_type & _N_STAB) != 0:
            continue
        if (n_type & _N_TYPE) != _N_SECT:
            continue
        if n_value in names:
            continue
        end = str_blob.find(b"\x00", n_strx, min(len(str_blob), n_strx + 1024))
        raw = str_blob[n_strx : end if end >= 0 else min(len(str_blob), n_strx + 1024)]
        if raw:
            names[n_value] = raw.decode("utf-8", errors="replace")
    return names


def extract_macho_seeds(read: Reader, size: int) -> MachoSeedData | None:
    """按需 seek 提取 64 位 Mach-O（瘦/胖）的函数起点、数据内嵌区与符号名。

    非 Mach-O、非 64 位或结构畸形时返回 None，绝不整文件读取。
    """

    if size < 32:
        return None

    base = 0
    limit = size
    try:
        fat = parse_fat_table(read, size)
    except MachoError:
        fat = None
    if fat is not None:
        chosen = _select_seed_slice(fat)
        if chosen is None:
            return None
        base = chosen.offset
        limit = chosen.size

    if limit < 32 or base + 32 > size:
        return None
    header = read(base, 32)
    if len(header) < 32:
        return None

    raw_magic = struct.unpack_from("<I", header, 0)[0]
    if raw_magic == _MH_MAGIC_64:
        order = "<"
    elif raw_magic == _MH_CIGAM_64:
        order = ">"
    else:
        return None

    _magic, cpu, sub, _file_type, ncmds, sizeofcmds, _flags = struct.unpack_from(
        f"{order}IiiIIII", header, 0
    )
    if not 0 <= sizeofcmds <= min(limit - 32, _MAX_LOAD_COMMAND_BYTES):
        return None

    commands = read(base + 32, sizeofcmds)
    if len(commands) < sizeofcmds:
        return None

    text_vmaddr: int | None = None
    text_vmsize: int = 0
    func_starts_cmd: tuple[int, int] | None = None
    data_in_code_cmd: tuple[int, int] | None = None
    symtab_cmd: tuple[int, int, int, int] | None = None

    position = 0
    for _ in range(ncmds):
        if position + 8 > len(commands):
            break
        cmd, cmdsize = struct.unpack_from(f"{order}II", commands, position)
        if cmdsize < 8 or position + cmdsize > len(commands):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname_raw = commands[position + 8 : position + 24]
            segname = segname_raw.split(b"\x00", 1)[0]
            if segname == b"__TEXT":
                vmaddr, vmsize, _fileoff, _filesize = struct.unpack_from(
                    f"{order}QQQQ", commands, position + 24
                )
                text_vmaddr = vmaddr
                text_vmsize = vmsize
        elif cmd == LC_FUNCTION_STARTS and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(f"{order}II", commands, position + 8)
            func_starts_cmd = (dataoff, datasize)
        elif cmd == LC_DATA_IN_CODE and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(f"{order}II", commands, position + 8)
            data_in_code_cmd = (dataoff, datasize)
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                f"{order}IIII", commands, position + 8
            )
            symtab_cmd = (symoff, nsyms, stroff, strsize)
        position += cmdsize

    image_base = text_vmaddr if text_vmaddr is not None else 0

    sym_names: dict[int, str] = {}
    if symtab_cmd is not None:
        symoff, nsyms, stroff, strsize = symtab_cmd
        sym_names = _parse_macho_symtab_names(
            read,
            base=base,
            limit=limit,
            order=order,
            symoff=symoff,
            nsyms=nsyms,
            stroff=stroff,
            strsize=strsize,
        )

    functions: list[tuple[int, int | None, str, str]] = []
    if func_starts_cmd is not None:
        dataoff, datasize = func_starts_cmd
        if 0 < dataoff < limit and datasize > 0:
            read_len = min(datasize, _MAX_FUNC_STARTS_BYTES, limit - dataoff)
            blob = read(base + dataoff, read_len)
            for addr in _decode_uleb128_func_starts(blob, image_base):
                name = sym_names.get(addr) or f"FUN_{addr:x}"
                functions.append((addr, None, name, "macho_func_starts"))
    elif sym_names and text_vmaddr is not None and text_vmsize > 0:
        text_end = text_vmaddr + text_vmsize
        for addr, name in sym_names.items():
            if text_vmaddr <= addr < text_end:
                functions.append((addr, None, name, "macho_symtab"))

    data_in_code: list[tuple[int, int]] = []
    if data_in_code_cmd is not None:
        dataoff, datasize = data_in_code_cmd
        if 0 < dataoff < limit and datasize >= 8:
            read_len = min(datasize, _MAX_DATA_IN_CODE_BYTES, limit - dataoff)
            blob = read(base + dataoff, read_len)
            usable = (len(blob) // 8) * 8
            dic_struct = struct.Struct(f"{order}IHH")
            for offset, length, _kind in dic_struct.iter_unpack(blob[:usable]):
                if length > 0:
                    start = image_base + offset
                    data_in_code.append((start, start + length))

    return MachoSeedData(
        arch=arch_name(cpu, sub),
        image_base=image_base,
        functions=tuple(functions),
        data_in_code=tuple(data_in_code),
    )
