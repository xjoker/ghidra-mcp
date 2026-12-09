"""按字节识别文件格式：纯 Python，只做有界读取，不依赖 JVM，任何输入都不抛出。"""

from __future__ import annotations

import bz2
from dataclasses import dataclass
import gzip
import io
import logging
import lzma
from pathlib import Path
import re
import struct
from typing import Any, Literal, get_args
import zipfile

from . import macho

_LOGGER = logging.getLogger(__name__)

FormatName = Literal[
    "macho",
    "macho_fat",
    "elf",
    "pe",
    "dex",
    "dyld_cache",
    "gzf",
    "apk",
    "apk_set",
    "aab",
    "ipa",
    "aar",
    "jar",
    "zip",
    "tar",
    "deb",
    "rpm",
    "pkg",
    "asar",
    "pyinstaller",
    "7z",
    "cab",
    "msi",
    "dmg",
    "unknown",
]
FORMAT_NAMES: frozenset[str] = frozenset(get_args(FormatName))

# 能交给 Ghidra 加载器的单个二进制；压缩包要先取出成员。
LOADABLE: frozenset[str] = frozenset(
    {"macho", "macho_fat", "elf", "pe", "dex", "dyld_cache", "gzf"}
)
ZIP_ARCHIVES: frozenset[str] = frozenset({"apk", "apk_set", "aab", "ipa", "aar", "jar", "zip"})
EXTENDED_ARCHIVES: frozenset[str] = frozenset(
    {"tar", "deb", "rpm", "pkg", "asar", "pyinstaller", "7z", "cab", "msi", "dmg"}
)
ARCHIVES: frozenset[str] = ZIP_ARCHIVES | EXTENDED_ARCHIVES
# .xapk、.apks、.apkm 把 base.apk 与拆分 APK 装在一个 zip 里，bundletool 的 .apks 放在 splits/ 下。
_NESTED_APK = re.compile(r"(?:[^/]+/)?[^/]+\.apk")

# 整个文件读开头 64 KiB（PE 头可在 DOS 桩之后）；zip 成员只读 4 KiB，成员可能有几十万个。
FILE_HEAD_BYTES = 64 * 1024
MEMBER_HEAD_BYTES = 4096

# zipfile 打开压缩包时把整个中央目录读进内存并为每个成员建 ZipInfo（约 500 字节/个）。
# 上传的压缩包由客户端控制：交给 zipfile 之前先看目录规模，超限的不打开。
MAX_ZIP_MEMBERS = 200_000
MAX_ZIP_DIRECTORY_BYTES = 64 * 1024 * 1024
_CENTRAL_HEADER = struct.Struct("<4s24xHHH12x")  # 46 字节：签名 … 名称/扩展/注释长度 …

_APP_DIR = re.compile(r"Payload/[^/]+\.app/")
_MACHO_THIN = {
    b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xcf\xfa\xed\xfe": ("<", 64),
    b"\xfe\xed\xfa\xce": (">", 32),
    b"\xfe\xed\xfa\xcf": (">", 64),
}
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")

_ELF_MACHINES = {
    2: "sparc",
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    22: "s390",
    40: "arm",
    42: "superh",
    43: "sparcv9",
    50: "ia64",
    62: "x86_64",
    83: "avr",
    105: "msp430",
    164: "hexagon",
    183: "aarch64",
    243: "riscv",
    247: "bpf",
    258: "loongarch",
}
_ELF_TYPES = {0: "none", 1: "rel", 2: "exec", 3: "dyn", 4: "core"}
_ELF_OS_ABIS = {
    0: "sysv",
    1: "hpux",
    2: "netbsd",
    3: "linux",
    6: "solaris",
    9: "freebsd",
    12: "openbsd",
    64: "arm_eabi",
    97: "arm",
    255: "standalone",
}
_PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0xA641: "arm64ec",
    0x01C0: "arm",
    0x01C4: "armnt",
    0x0200: "ia64",
    0x5064: "riscv64",
}
_PE_MAGICS = {0x10B: ("PE32", 32), 0x20B: ("PE32+", 64)}
_IMAGE_FILE_SYSTEM = 0x1000
_IMAGE_FILE_DLL = 0x2000
_IMAGE_SUBSYSTEM_NATIVE = 1


@dataclass(frozen=True, slots=True)
class FatArch:
    arch: str
    offset: int
    size: int


@dataclass(frozen=True, slots=True)
class DetectedFormat:
    """一次识别的结果；字段只在对应格式有意义时填写，JSON 中省略空字段。

    macho：arch、bits、endian、file_type；macho_fat：slices；elf：arch（机器名）、bits、endian、
    file_type（e_type）、os_abi；pe：arch、bits、variant（PE32/PE32+）、file_type（exe/dll）；
    dex：version；dyld_cache：arch；压缩包与 unknown 只有 format。
    """

    format: FormatName
    arch: str | None = None
    bits: int | None = None
    endian: Literal["little", "big"] | None = None
    file_type: str | None = None
    os_abi: str | None = None
    variant: str | None = None
    version: str | None = None
    slices: tuple[FatArch, ...] = ()

    @property
    def loadable(self) -> bool:
        return self.format in LOADABLE

    @property
    def archive(self) -> bool:
        return self.format in ARCHIVES

    @property
    def archs(self) -> tuple[str, ...]:
        if self.slices:
            return tuple(item.arch for item in self.slices)
        return () if self.arch is None else (self.arch,)

    def to_json(self) -> dict[str, object]:
        raw: dict[str, object] = {"format": self.format}
        for key in ("arch", "bits", "endian", "file_type", "os_abi", "variant", "version"):
            value = getattr(self, key)
            if value is not None:
                raw[key] = value
        if self.slices:
            raw["slices"] = [
                {"arch": item.arch, "offset": item.offset, "size": item.size}
                for item in self.slices
            ]
        return raw

    @classmethod
    def from_json(cls, raw: Any) -> DetectedFormat | None:
        """读回 meta.json 中记录的结果；形状不符时返回 None，由调用方重新识别。"""

        if not isinstance(raw, dict) or raw.get("format") not in FORMAT_NAMES:
            return None
        try:
            slices = tuple(FatArch(**item) for item in raw.get("slices", ()))
            fields = {key: value for key, value in raw.items() if key not in {"slices"}}
            return cls(**fields, slices=slices)
        except TypeError:
            return None


UNKNOWN = DetectedFormat("unknown")
# Ghidra 打包文件（.gzf，ItemSerializer）：Java 序列化流头，第 6 字节起是 8 字节魔数。
_JAVA_STREAM = b"\xac\xed\x00\x05"
_GZF_MAGIC = bytes.fromhex("2e30212634e92c20")
_AR_MAGIC = b"!<arch>\n"
_RPM_MAGIC = b"\xed\xab\xee\xdb"
_XAR_MAGIC = b"xar!"
_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_CAB_MAGIC = b"MSCF\x00\x00\x00\x00"
_MSI_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_DMG_KOLY_SIZE = 512
_PYINSTALLER_TAIL_BYTES = 128 * 1024


def _is_tar_header(buf: bytes) -> bool:
    return len(buf) >= 265 and buf[257:263] in (b"ustar\x00", b"ustar ")


def _detect_compressed_tar(head: bytes) -> DetectedFormat | None:
    variant: str | None = None
    sample = b""
    try:
        if head.startswith(b"\x1f\x8b\x08"):
            variant = "gzip"
            with gzip.GzipFile(fileobj=io.BytesIO(head)) as stream:
                sample = stream.read(512)
        elif head.startswith(b"\xfd7zXZ\x00"):
            variant = "xz"
            with lzma.LZMAFile(io.BytesIO(head)) as stream:
                sample = stream.read(512)
        elif len(head) >= 10 and head[:3] == b"BZh" and head[3:4] in b"123456789":
            variant = "bzip2"
            with bz2.BZ2File(io.BytesIO(head)) as stream:
                sample = stream.read(512)
    except Exception:
        return None
    if variant is not None and _is_tar_header(sample):
        return DetectedFormat("tar", variant=variant)
    return None


def _is_asar(head: bytes, size: int) -> bool:
    if len(head) < 26:
        return False
    p0, header_size, header_pickle_size, json_len = struct.unpack_from("<4I", head, 0)
    if p0 != 4 or header_size < 12 or header_pickle_size < 4 or json_len < 10:
        return False
    if 16 + json_len > size or 8 + header_size > size:
        return False
    snippet = head[16 : min(len(head), 16 + json_len)]
    return snippet.startswith(b"{") and b'"files"' in snippet


def _has_pyinstaller_cookie(tail: bytes, total_size: int) -> bool:
    pos = tail.rfind(_PYINSTALLER_COOKIE)
    if pos < 0:
        return False
    remaining = len(tail) - pos
    if remaining < 24:
        return False
    _, pkg_len, toc_pos, toc_len, _pyvers = struct.unpack_from(">8siiii", tail, pos)
    if pkg_len <= 0 or pkg_len > total_size:
        return False
    if toc_pos < 0 or toc_len <= 0 or toc_pos + toc_len > pkg_len:
        return False
    return True


def detect_bytes(head: bytes, size: int) -> DetectedFormat:
    """按开头字节识别单个文件；`size` 是完整长度（胖二进制切片按它校验）。zip 只报告为 zip。"""

    if len(head) == size and _has_pyinstaller_cookie(head, size):
        return DetectedFormat("pyinstaller")
    if head.startswith(b"dyld_v1"):
        magic = head[:16].split(b"\0")[0].decode("ascii", errors="replace")
        arch = magic.split()[-1] if len(magic.split()) > 1 else None
        return DetectedFormat("dyld_cache", arch=arch)
    magic4 = head[:4]
    if magic4 in _MACHO_THIN:
        return _macho(head, *_MACHO_THIN[magic4])
    if magic4 in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return _fat(head, size)
    if magic4 == b"\x7fELF":
        return _elf(head)
    if head.startswith(b"MZ"):
        return _pe(head)
    if magic4 == b"dex\n" and head[7:8] == b"\0":
        return DetectedFormat("dex", version=head[4:7].decode("ascii", errors="replace"))
    if head.startswith(_ZIP_MAGICS):
        return DetectedFormat("zip")
    if head.startswith(_JAVA_STREAM) and head[6:14] == _GZF_MAGIC:
        return DetectedFormat("gzf")
    if head.startswith(_AR_MAGIC) and head[8:21] == b"debian-binary":
        return DetectedFormat("deb")
    if magic4 == _RPM_MAGIC and len(head) >= 96:
        return DetectedFormat("rpm")
    if magic4 == _XAR_MAGIC and len(head) >= 28:
        (hdr_size,) = struct.unpack_from(">H", head, 4)
        if hdr_size >= 28:
            return DetectedFormat("pkg")
    if head.startswith(_7Z_MAGIC):
        return DetectedFormat("7z")
    if head.startswith(_CAB_MAGIC):
        return DetectedFormat("cab")
    if head.startswith(_MSI_MAGIC):
        return DetectedFormat("msi")
    if _is_tar_header(head):
        return DetectedFormat("tar")
    compressed_tar = _detect_compressed_tar(head)
    if compressed_tar is not None:
        return compressed_tar
    if _is_asar(head, size):
        return DetectedFormat("asar")
    if len(head) == size and size >= _DMG_KOLY_SIZE and head[-_DMG_KOLY_SIZE : -_DMG_KOLY_SIZE + 4] == b"koly":
        return DetectedFormat("dmg")
    return UNKNOWN


def classify_zip(names: list[str]) -> DetectedFormat:
    """按成员名区分 zip 家族：IPA、AAR、APK、AAB、APK 合集、JAR，其余为普通 zip。"""

    present = set(names)
    if any(_APP_DIR.match(name) for name in names):
        return DetectedFormat("ipa")
    if "AndroidManifest.xml" in present:
        return DetectedFormat("aar" if "classes.jar" in present else "apk")
    if "BundleConfig.pb" in present or "base/manifest/AndroidManifest.xml" in present:
        return DetectedFormat("aab")
    if any(_NESTED_APK.fullmatch(name) for name in names):
        return DetectedFormat("apk_set")
    if "META-INF/MANIFEST.MF" in present or any(name.endswith(".class") for name in names):
        return DetectedFormat("jar")
    return DetectedFormat("zip")


def detect_path(path: Path) -> DetectedFormat:
    """识别磁盘上的文件；读不了时记日志（含路径）并返回 unknown，不向调用方抛出。"""

    try:
        with path.open("rb") as stream:
            head = stream.read(FILE_HEAD_BYTES)
            size = stream.seek(0, 2)
            tail = b""
            if size > len(head):
                tail_start = max(0, size - _PYINSTALLER_TAIL_BYTES)
                stream.seek(tail_start)
                tail = stream.read(size - tail_start)
    except OSError as error:
        _LOGGER.warning("无法读取文件以识别格式 %s：%s", path, error)
        return UNKNOWN
    found = detect_bytes(head, size)
    if tail:
        if found.format in {"pe", "elf", "macho", "unknown"} and _has_pyinstaller_cookie(
            tail, size
        ):
            return DetectedFormat("pyinstaller")
        if (
            found.format == "unknown"
            and len(tail) >= _DMG_KOLY_SIZE
            and tail[-_DMG_KOLY_SIZE : -_DMG_KOLY_SIZE + 4] == b"koly"
        ):
            return DetectedFormat("dmg")
    if found.format != "zip" or zip_directory_too_large(path):
        return found
    try:
        with zipfile.ZipFile(path) as archive:
            return classify_zip(archive.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return UNKNOWN


_END_RECORD = struct.Struct(
    "<4s4H2LH"
)  # 22 字节：签名、盘号×2、成员数×2、目录字节数、目录偏移、注释长度
_ZIP64_LOCATOR = struct.Struct("<4sLQL")  # 20 字节：签名、盘号、zip64 记录偏移、盘数
_ZIP64_RECORD = struct.Struct("<4sQ2H2L4Q")  # 56 字节：…、成员数×2、目录字节数、目录偏移
_MAX_ZIP_COMMENT = 0xFFFF


def _directory_candidates(stream: Any) -> list[tuple[int, int, int]]:
    """zipfile 可能采用的中央目录：(声明的成员数, 目录字节数, 目录起点) 的列表。

    EOCD 的找法与 zipfile 一致：先看文件尾 22 字节，再在最后 64 KiB 里找最后一个签名。
    zip64 记录的位置随 CPython 版本不同：3.12.3 只看 locator 前 56 字节，后来的版本按
    locator 里的偏移找。两处都读，调用方取最坏的一个，所以不依赖 zipfile 的私有实现。
    """

    filesize = stream.seek(0, 2)
    if filesize < _END_RECORD.size:
        return []
    stream.seek(filesize - _END_RECORD.size)
    record = stream.read(_END_RECORD.size)
    end = filesize - _END_RECORD.size
    if record[:4] != b"PK\x05\x06" or record[-2:] != b"\x00\x00":
        base = max(end - _MAX_ZIP_COMMENT, 0)
        stream.seek(base)
        window = stream.read(filesize - base)
        found = window.rfind(b"PK\x05\x06")
        if found < 0 or found + _END_RECORD.size > len(window):
            return []
        end, record = base + found, window[found : found + _END_RECORD.size]
    entries, size = _END_RECORD.unpack(record)[4:6]
    classic = (entries, size, end - size)
    locator_at = end - _ZIP64_LOCATOR.size
    if locator_at < 0:
        return [classic]
    stream.seek(locator_at)
    signature, _, relative, _ = _ZIP64_LOCATOR.unpack(stream.read(_ZIP64_LOCATOR.size))
    if signature != b"PK\x06\x07":
        return [classic]
    adjacent = locator_at - _ZIP64_RECORD.size
    found: dict[int, tuple[int, int, int]] = {}
    for position in {relative, adjacent}:
        if not 0 <= position <= adjacent:
            continue
        stream.seek(position)
        fields = _ZIP64_RECORD.unpack(stream.read(_ZIP64_RECORD.size))
        if fields[0] == b"PK\x06\x06":
            found[position] = (fields[7], fields[8], position - fields[8])
    # 紧挨 locator 的位置有 zip64 记录时，各版本都不再用 EOCD 里的值（那里是 0xFFFF 之类的占位）；
    # 没有时 3.12.3 退回 EOCD 的值。
    return list(found.values()) if adjacent in found else [classic, *found.values()]


def zip_directory_too_large(path: Path) -> bool:
    """中央目录的成员数或字节数是否超过上限；在 zipfile 解析目录之前调用。

    声明的成员数可以造假：zipfile 按目录字节数逐项解析，所以目录大到可能超限时按 zipfile
    的方式逐项数一遍。任何一个候选目录超限都算超限。读不了或不是 zip 时返回 False，让
    zipfile 自己报错。
    """

    try:
        with path.open("rb") as stream:
            candidates = _directory_candidates(stream)
            if any(
                declared > MAX_ZIP_MEMBERS or size > MAX_ZIP_DIRECTORY_BYTES
                for declared, size, _ in candidates
            ):
                return True
            for _, size, start in candidates:
                # 每项至少 46 字节，目录更小时装不下超限的成员数
                if size >= _CENTRAL_HEADER.size * (MAX_ZIP_MEMBERS + 1) and start >= 0:
                    stream.seek(start)
                    if _count_entries(stream.read(size)) > MAX_ZIP_MEMBERS:
                        return True
    except OSError:
        return False
    return False


def _count_entries(directory: bytes) -> int:
    """按 zipfile 的方式逐项走中央目录，数到超过上限为止。"""

    count = position = 0
    while position < len(directory) and count <= MAX_ZIP_MEMBERS:
        if position + _CENTRAL_HEADER.size > len(directory):
            break
        signature, name, extra, comment = _CENTRAL_HEADER.unpack_from(directory, position)
        if signature != b"PK\x01\x02":
            break
        position += _CENTRAL_HEADER.size + name + extra + comment
        count += 1
    return count


def _macho(head: bytes, order: str, bits: int) -> DetectedFormat:
    if len(head) < 16:
        return UNKNOWN
    cpu, sub, file_type = struct.unpack_from(f"{order}iiI", head, 4)
    return DetectedFormat(
        "macho",
        arch=macho.arch_name(cpu, sub),
        bits=bits,
        endian="little" if order == "<" else "big",
        file_type=macho.file_type_name(file_type),
    )


def _fat(head: bytes, size: int) -> DetectedFormat:
    def read(offset: int, length: int) -> bytes:
        return head[offset : offset + length]

    try:
        slices = macho.parse_fat_table(read, size)
    except macho.MachoError:
        return UNKNOWN
    if not slices:
        return UNKNOWN  # Java class 文件与截断的表也以 CAFEBABE 开头
    return DetectedFormat(
        "macho_fat",
        slices=tuple(FatArch(item.arch, item.offset, item.size) for item in slices),
    )


def _elf(head: bytes) -> DetectedFormat:
    if len(head) < 20 or head[4] not in (1, 2) or head[5] not in (1, 2):
        return UNKNOWN
    order = "<" if head[5] == 1 else ">"
    file_type, machine = struct.unpack_from(f"{order}HH", head, 16)
    return DetectedFormat(
        "elf",
        arch=_ELF_MACHINES.get(machine, f"em_{machine}"),
        bits=32 if head[4] == 1 else 64,
        endian="little" if order == "<" else "big",
        file_type=_ELF_TYPES.get(file_type, f"type_{file_type:#x}"),
        os_abi=_ELF_OS_ABIS.get(head[7], f"abi_{head[7]}"),
    )


def _pe(head: bytes) -> DetectedFormat:
    if len(head) < 0x40:
        return UNKNOWN
    (offset,) = struct.unpack_from("<I", head, 0x3C)
    if offset + 26 > len(head) or head[offset : offset + 4] != b"PE\0\0":
        return UNKNOWN
    machine, size_of_opt, characteristics, optional = struct.unpack_from(
        "<H14xHHH", head, offset + 4
    )
    variant, bits = _PE_MAGICS.get(optional, (None, None))
    subsystem: int | None = None
    if variant is not None and size_of_opt >= 70 and offset + 24 + 70 <= len(head):
        (subsystem,) = struct.unpack_from("<H", head, offset + 24 + 68)
    if (characteristics & _IMAGE_FILE_SYSTEM) or subsystem == _IMAGE_SUBSYSTEM_NATIVE:
        file_type = "sys"
    elif characteristics & _IMAGE_FILE_DLL:
        file_type = "dll"
    else:
        file_type = "exe"
    return DetectedFormat(
        "pe",
        arch=_PE_MACHINES.get(machine, f"machine_{machine:#x}"),
        bits=bits,
        endian="little",
        file_type=file_type,
        variant=variant,
    )
