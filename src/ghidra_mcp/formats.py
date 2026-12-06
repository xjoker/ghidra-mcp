"""按字节识别文件格式：纯 Python，只做有界读取，不依赖 JVM，任何输入都不抛出。"""

from __future__ import annotations

from dataclasses import dataclass
import logging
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
    "apk",
    "ipa",
    "aar",
    "jar",
    "zip",
    "unknown",
]
FORMAT_NAMES: frozenset[str] = frozenset(get_args(FormatName))

# 能交给 Ghidra 加载器的单个二进制；压缩包要先取出成员。
LOADABLE: frozenset[str] = frozenset({"macho", "macho_fat", "elf", "pe", "dex", "dyld_cache"})
ARCHIVES: frozenset[str] = frozenset({"apk", "ipa", "aar", "jar", "zip"})

# 整个文件读开头 64 KiB（PE 头可在 DOS 桩之后）；zip 成员只读 4 KiB，成员可能有几十万个。
FILE_HEAD_BYTES = 64 * 1024
MEMBER_HEAD_BYTES = 4096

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
_IMAGE_FILE_DLL = 0x2000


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


def detect_bytes(head: bytes, size: int) -> DetectedFormat:
    """按开头字节识别单个文件；`size` 是完整长度（胖二进制切片按它校验）。zip 只报告为 zip。"""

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
    return UNKNOWN


def classify_zip(names: list[str]) -> DetectedFormat:
    """按成员名区分 zip 家族：IPA、AAR、APK、JAR，其余为普通 zip。"""

    present = set(names)
    if any(_APP_DIR.match(name) for name in names):
        return DetectedFormat("ipa")
    if "AndroidManifest.xml" in present:
        return DetectedFormat("aar" if "classes.jar" in present else "apk")
    if "META-INF/MANIFEST.MF" in present or any(name.endswith(".class") for name in names):
        return DetectedFormat("jar")
    return DetectedFormat("zip")


def detect_path(path: Path) -> DetectedFormat:
    """识别磁盘上的文件；读不了时记日志（含路径）并返回 unknown，不向调用方抛出。"""

    try:
        with path.open("rb") as stream:
            head = stream.read(FILE_HEAD_BYTES)
            size = stream.seek(0, 2)
    except OSError as error:
        _LOGGER.warning("无法读取文件以识别格式 %s：%s", path, error)
        return UNKNOWN
    found = detect_bytes(head, size)
    if found.format != "zip":
        return found
    try:
        with zipfile.ZipFile(path) as archive:
            return classify_zip(archive.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return UNKNOWN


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
    machine, characteristics, optional = struct.unpack_from("<H16xHH", head, offset + 4)
    variant, bits = _PE_MAGICS.get(optional, (None, None))
    return DetectedFormat(
        "pe",
        arch=_PE_MACHINES.get(machine, f"machine_{machine:#x}"),
        bits=bits,
        endian="little",
        file_type="dll" if characteristics & _IMAGE_FILE_DLL else "exe",
        variant=variant,
    )
