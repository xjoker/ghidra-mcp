"""按字节识别文件格式：纯 Python，只做有界读取，不依赖 JVM，任何输入都不抛出。"""
from __future__ import annotations
import bz2
from dataclasses import dataclass, make_dataclass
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
    "macho", "macho_fat", "elf", "pe", "dex", "dyld_cache", "gzf",
    "apk", "apk_set", "aab", "ipa", "aar", "jar", "zip",
    "tar", "deb", "rpm", "pkg", "asar", "pyinstaller", "7z", "cab", "msi", "dmg", "unknown",
]
FORMAT_NAMES: frozenset[str] = frozenset(get_args(FormatName))
LOADABLE: frozenset[str] = frozenset({"macho", "macho_fat", "elf", "pe", "dex", "dyld_cache", "gzf"})
ZIP_ARCHIVES: frozenset[str] = frozenset({"apk", "apk_set", "aab", "ipa", "aar", "jar", "zip"})
EXTENDED_ARCHIVES: frozenset[str] = frozenset({"tar", "deb", "rpm", "pkg", "asar", "pyinstaller", "7z", "cab", "msi", "dmg"})
ARCHIVES: frozenset[str] = ZIP_ARCHIVES | EXTENDED_ARCHIVES

FILE_HEAD_BYTES, MEMBER_HEAD_BYTES = 64 * 1024, 4096
MAX_ZIP_MEMBERS, MAX_ZIP_DIRECTORY_BYTES, _MAX_ZIP_COMMENT = 200_000, 64 * 1024 * 1024, 0xFFFF
_CENTRAL_HEADER, _END_RECORD = struct.Struct("<4s24xHHH12x"), struct.Struct("<4s4H2LH")
_ZIP64_LOCATOR, _ZIP64_RECORD = struct.Struct("<4sLQL"), struct.Struct("<4sQ2H2L4Q")
_NESTED_APK, _APP_DIR = re.compile(r"(?:[^/]+/)?[^/]+\.apk"), re.compile(r"Payload/[^/]+\.app/")
_MACHO_THIN = {b"\xce\xfa\xed\xfe": ("<", 32), b"\xcf\xfa\xed\xfe": ("<", 64), b"\xfe\xed\xfa\xce": (">", 32), b"\xfe\xed\xfa\xcf": (">", 64)}
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
_ELF_MACHINES = {
    2: "sparc", 3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390", 40: "arm", 42: "superh",
    43: "sparcv9", 50: "ia64", 62: "x86_64", 83: "avr", 105: "msp430", 164: "hexagon",
    183: "aarch64", 243: "riscv", 247: "bpf", 258: "loongarch",
}
_ELF_TYPES = {0: "none", 1: "rel", 2: "exec", 3: "dyn", 4: "core"}
_ELF_OS_ABIS = {0: "sysv", 1: "hpux", 2: "netbsd", 3: "linux", 6: "solaris", 9: "freebsd", 12: "openbsd", 64: "arm_eabi", 97: "arm", 255: "standalone"}
_PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0xA641: "arm64ec", 0x01C0: "arm", 0x01C4: "armnt", 0x0200: "ia64", 0x5064: "riscv64"}
_PE_MAGICS = {0x10B: ("PE32", 32), 0x20B: ("PE32+", 64)}
_IMAGE_FILE_SYSTEM, _IMAGE_FILE_DLL, _IMAGE_SUBSYSTEM_NATIVE = 0x1000, 0x2000, 1
_JAVA_STREAM, _GZF_MAGIC = b"\xac\xed\x00\x05", bytes.fromhex("2e30212634e92c20")
_AR_MAGIC, _RPM_MAGIC, _XAR_MAGIC = b"!<arch>\n", b"\xed\xab\xee\xdb", b"xar!"
_7Z_MAGIC, _CAB_MAGIC, _MSI_MAGIC = b"7z\xbc\xaf\x27\x1c", b"MSCF\x00\x00\x00\x00", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PYINSTALLER_COOKIE, _DMG_KOLY_SIZE, _PYINSTALLER_TAIL_BYTES = b"MEI\x0c\x0b\x0a\x0b\x0e", 512, 128 * 1024

FatArch = make_dataclass("FatArch", [("arch", str), ("offset", int), ("size", int)], frozen=True, slots=True)

@dataclass(frozen=True, slots=True)
class DetectedFormat:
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
        return tuple(s.arch for s in self.slices) if self.slices else (() if self.arch is None else (self.arch,))
    def to_json(self) -> dict[str, object]:
        raw: dict[str, object] = {"format": self.format}
        for k in ("arch", "bits", "endian", "file_type", "os_abi", "variant", "version"):
            if (v := getattr(self, k)) is not None:
                raw[k] = v
        if self.slices:
            raw["slices"] = [{"arch": s.arch, "offset": s.offset, "size": s.size} for s in self.slices]
        return raw
    @classmethod
    def from_json(cls, raw: Any) -> DetectedFormat | None:
        if not isinstance(raw, dict) or raw.get("format") not in FORMAT_NAMES:
            return None
        try:
            return cls(**{k: v for k, v in raw.items() if k != "slices"}, slices=tuple(FatArch(**x) for x in raw.get("slices", ())))
        except TypeError:
            return None

UNKNOWN = DetectedFormat("unknown")

def _is_tar(buf: bytes) -> bool:
    return len(buf) >= 265 and buf[257:263] in (b"ustar\x00", b"ustar ")

def _detect_compressed_tar(head: bytes) -> DetectedFormat | None:
    try:
        if head.startswith(b"\x1f\x8b\x08"):
            variant, stream = "gzip", gzip.GzipFile(fileobj=io.BytesIO(head))
        elif head.startswith(b"\xfd7zXZ\x00"):
            variant, stream = "xz", lzma.LZMAFile(io.BytesIO(head))
        elif len(head) >= 10 and head[:3] == b"BZh" and head[3:4] in b"123456789":
            variant, stream = "bzip2", bz2.BZ2File(io.BytesIO(head))
        else:
            return None
        with stream:
            sample = stream.read(512)
    except Exception:
        return None
    return DetectedFormat("tar", variant=variant) if _is_tar(sample) else None

def _is_asar(head: bytes, size: int) -> bool:
    if len(head) < 26:
        return False
    p0, hdr_sz, pickle_sz, json_len = struct.unpack_from("<4I", head, 0)
    if p0 != 4 or hdr_sz < 12 or pickle_sz < 4 or json_len < 10 or 16 + json_len > size or 8 + hdr_sz > size:
        return False
    snip = head[16 : min(len(head), 16 + json_len)]
    return snip.startswith(b"{") and b'"files"' in snip

def _has_pyinstaller_cookie(tail: bytes, total_size: int) -> bool:
    pos = tail.rfind(_PYINSTALLER_COOKIE)
    if pos < 0 or len(tail) - pos < 24:
        return False
    _, pkg_len, toc_pos, toc_len, _ = struct.unpack_from(">8siiii", tail, pos)
    return 0 < pkg_len <= total_size and toc_pos >= 0 and toc_len > 0 and toc_pos + toc_len <= pkg_len

def detect_bytes(head: bytes, size: int) -> DetectedFormat:
    if len(head) == size and _has_pyinstaller_cookie(head, size):
        return DetectedFormat("pyinstaller")
    if head.startswith(b"dyld_v1"):
        parts = head[:16].split(b"\0")[0].decode("ascii", errors="replace").split()
        return DetectedFormat("dyld_cache", arch=parts[-1] if len(parts) > 1 else None)
    m4 = head[:4]
    if m4 in _MACHO_THIN:
        if len(head) < 16:
            return UNKNOWN
        order, bits = _MACHO_THIN[m4]
        cpu, sub, ft = struct.unpack_from(f"{order}iiI", head, 4)
        return DetectedFormat("macho", arch=macho.arch_name(cpu, sub), bits=bits, endian="little" if order == "<" else "big", file_type=macho.file_type_name(ft))
    if m4 in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        try:
            slices = macho.parse_fat_table(lambda off, n: head[off : off + n], size)
        except macho.MachoError:
            return UNKNOWN
        return DetectedFormat("macho_fat", slices=tuple(FatArch(s.arch, s.offset, s.size) for s in slices)) if slices else UNKNOWN
    if m4 == b"\x7fELF":
        if len(head) < 20 or head[4] not in (1, 2) or head[5] not in (1, 2):
            return UNKNOWN
        order = "<" if head[5] == 1 else ">"
        ft, mach = struct.unpack_from(f"{order}HH", head, 16)
        return DetectedFormat("elf", arch=_ELF_MACHINES.get(mach, f"em_{mach}"), bits=32 if head[4] == 1 else 64, endian="little" if order == "<" else "big", file_type=_ELF_TYPES.get(ft, f"type_{ft:#x}"), os_abi=_ELF_OS_ABIS.get(head[7], f"abi_{head[7]}"))
    if head.startswith(b"MZ"):
        if len(head) < 0x40:
            return UNKNOWN
        (off,) = struct.unpack_from("<I", head, 0x3C)
        if off + 26 > len(head) or head[off : off + 4] != b"PE\0\0":
            return UNKNOWN
        mach, sz_opt, ch, opt = struct.unpack_from("<H14xHHH", head, off + 4)
        var, bits = _PE_MAGICS.get(opt, (None, None))
        sub = struct.unpack_from("<H", head, off + 92)[0] if var and sz_opt >= 70 and off + 94 <= len(head) else None
        ft = "sys" if (ch & _IMAGE_FILE_SYSTEM) or sub == _IMAGE_SUBSYSTEM_NATIVE else ("dll" if ch & _IMAGE_FILE_DLL else "exe")
        return DetectedFormat("pe", arch=_PE_MACHINES.get(mach, f"machine_{mach:#x}"), bits=bits, endian="little", file_type=ft, variant=var)
    if m4 == b"dex\n" and head[7:8] == b"\0":
        return DetectedFormat("dex", version=head[4:7].decode("ascii", errors="replace"))
    if head.startswith(_ZIP_MAGICS):
        return DetectedFormat("zip")
    if head.startswith(_JAVA_STREAM) and head[6:14] == _GZF_MAGIC:
        return DetectedFormat("gzf")
    if head.startswith(_AR_MAGIC) and head[8:21] == b"debian-binary":
        return DetectedFormat("deb")
    if m4 == _RPM_MAGIC and len(head) >= 96:
        return DetectedFormat("rpm")
    if m4 == _XAR_MAGIC and len(head) >= 28 and struct.unpack_from(">H", head, 4)[0] >= 28:
        return DetectedFormat("pkg")
    for magic, name in ((_7Z_MAGIC, "7z"), (_CAB_MAGIC, "cab"), (_MSI_MAGIC, "msi")):
        if head.startswith(magic):
            return DetectedFormat(name)  # type: ignore[arg-type]
    if _is_tar(head):
        return DetectedFormat("tar")
    if (ctar := _detect_compressed_tar(head)) is not None:
        return ctar
    if _is_asar(head, size):
        return DetectedFormat("asar")
    if len(head) == size and size >= _DMG_KOLY_SIZE and head[-_DMG_KOLY_SIZE : -_DMG_KOLY_SIZE + 4] == b"koly":
        return DetectedFormat("dmg")
    return UNKNOWN

def classify_zip(names: list[str]) -> DetectedFormat:
    present = set(names)
    if any(_APP_DIR.match(n) for n in names):
        return DetectedFormat("ipa")
    if "AndroidManifest.xml" in present:
        return DetectedFormat("aar" if "classes.jar" in present else "apk")
    if "BundleConfig.pb" in present or "base/manifest/AndroidManifest.xml" in present:
        return DetectedFormat("aab")
    if any(_NESTED_APK.fullmatch(n) for n in names):
        return DetectedFormat("apk_set")
    if "META-INF/MANIFEST.MF" in present or any(n.endswith(".class") for n in names):
        return DetectedFormat("jar")
    return DetectedFormat("zip")

def detect_path(path: Path) -> DetectedFormat:
    try:
        with path.open("rb") as s:
            head, size, tail = s.read(FILE_HEAD_BYTES), s.seek(0, 2), b""
            if size > len(head):
                start = max(0, size - _PYINSTALLER_TAIL_BYTES)
                s.seek(start)
                tail = s.read(size - start)
    except OSError as err:
        _LOGGER.warning("无法读取文件以识别格式 %s：%s", path, err)
        return UNKNOWN
    found = detect_bytes(head, size)
    if tail:
        if found.format in {"pe", "elf", "macho", "unknown"} and _has_pyinstaller_cookie(tail, size):
            return DetectedFormat("pyinstaller")
        if found.format == "unknown" and len(tail) >= _DMG_KOLY_SIZE and tail[-_DMG_KOLY_SIZE : -_DMG_KOLY_SIZE + 4] == b"koly":
            return DetectedFormat("dmg")
    if found.format != "zip" or zip_directory_too_large(path):
        return found
    try:
        with zipfile.ZipFile(path) as archive:
            return classify_zip(archive.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError, RuntimeError, struct.error):
        return UNKNOWN

def _directory_candidates(stream: Any) -> list[tuple[int, int, int]]:
    fsize = stream.seek(0, 2)
    if fsize < _END_RECORD.size:
        return []
    end = fsize - _END_RECORD.size
    stream.seek(end)
    rec = stream.read(_END_RECORD.size)
    if rec[:4] != b"PK\x05\x06" or rec[-2:] != b"\x00\x00":
        base = max(end - _MAX_ZIP_COMMENT, 0)
        stream.seek(base)
        win = stream.read(fsize - base)
        found = win.rfind(b"PK\x05\x06")
        if found < 0 or found + _END_RECORD.size > len(win):
            return []
        end, rec = base + found, win[found : found + _END_RECORD.size]
    entries, sz = _END_RECORD.unpack(rec)[4:6]
    classic, loc_at = (entries, sz, end - sz), end - _ZIP64_LOCATOR.size
    if loc_at < 0:
        return [classic]
    stream.seek(loc_at)
    sig, _, rel, _ = _ZIP64_LOCATOR.unpack(stream.read(_ZIP64_LOCATOR.size))
    if sig != b"PK\x06\x07":
        return [classic]
    adj, found_map = loc_at - _ZIP64_RECORD.size, {}
    for pos in {rel, adj}:
        if 0 <= pos <= adj:
            stream.seek(pos)
            f = _ZIP64_RECORD.unpack(stream.read(_ZIP64_RECORD.size))
            if f[0] == b"PK\x06\x06":
                found_map[pos] = (f[7], f[8], pos - f[8])
    return list(found_map.values()) if adj in found_map else [classic, *found_map.values()]

def zip_directory_too_large(path: Path) -> bool:
    try:
        with path.open("rb") as s:
            cands = _directory_candidates(s)
            if any(n > MAX_ZIP_MEMBERS or sz > MAX_ZIP_DIRECTORY_BYTES for n, sz, _ in cands):
                return True
            for _, sz, start in cands:
                if sz >= _CENTRAL_HEADER.size * (MAX_ZIP_MEMBERS + 1) and start >= 0:
                    s.seek(start)
                    directory, count, pos = s.read(sz), 0, 0
                    while pos + _CENTRAL_HEADER.size <= len(directory) and count <= MAX_ZIP_MEMBERS:
                        sig, n, ex, cm = _CENTRAL_HEADER.unpack_from(directory, pos)
                        if sig != b"PK\x01\x02":
                            break
                        pos += _CENTRAL_HEADER.size + n + ex + cm
                        count += 1
                    if count > MAX_ZIP_MEMBERS:
                        return True
    except OSError:
        return False
    return False
