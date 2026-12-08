"""Mach-O 纯 Python 辅助：胖二进制切片、版本与平台名、代码签名与 entitlements。

不依赖 JVM，便于在没有 Ghidra 的环境里单元测试；Java 对象访问留在工具层的薄函数中。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import struct

_FAT_MAGIC = 0xCAFEBABE
_FAT_MAGIC_64 = 0xCAFEBABF
_MAX_FAT_ARCHS = 64
_MAX_SIGNATURE_BLOBS = 64
_MAX_BLOB_READ_BYTES = 1024 * 1024

CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0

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


def read_code_signature(
    read: Reader, offset: int, size: int, *, max_entitlement_chars: int
) -> dict[str, object]:
    """解析 LC_CODE_SIGNATURE 指向的 SuperBlob；`read(offset, size)` 读取 Mach-O 文件字节。

    畸形输入只让对应字段为空，绝不抛出；读取量按 blob 头部声明与上限共同约束。
    """

    result: dict[str, object] = {
        "present": size > 0,
        "size": size,
        "blobs": [],
        "entitlements": None,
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
    result["blobs"] = blobs
    return result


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
