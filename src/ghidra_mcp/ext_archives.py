"""跨平台扩展压缩包与安装包解析：tar.*、deb、rpm(zstd)、pkg、asar(+.jsc)、PyInstaller、7zz。"""
from __future__ import annotations
import bz2
from dataclasses import dataclass, make_dataclass
import gzip
import io
import json
import logging
import lzma
import os
from pathlib import Path, PurePosixPath
import resource
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
from typing import Any, BinaryIO
import xml.etree.ElementTree as ET
import zlib
import zstandard
from . import formats
from .archives import MAX_EXTRACT_PATHS, ArchiveError, ArchiveMember, Extracted, extracted_name
from .files import FileStore, StoredFile

_LOGGER = logging.getLogger(__name__)
DEFAULT_MAX_BYTES, MAX_ARCHIVE_MEMBERS, MAX_HEADER_BYTES = 256 * 1024 * 1024, 50_000, 32 * 1024 * 1024
MAX_IN_MEMORY_BYTES = DEFAULT_MAX_BYTES
_CHUNK_SIZE, _SNIFF_BYTES, _LISTED = 64 * 1024, formats.MEMBER_HEAD_BYTES, formats.LOADABLE | formats.ARCHIVES
_MAX_AR_EXT_NAME_BYTES, _MAX_PKG_PAYLOADS, _MAX_WARNINGS = 4096, 256, 64
_7ZZ_MAX_PREFLIGHT_BYTES = 16 * 1024 * 1024
_ORIG_SUBPROCESS_RUN = subprocess.run
_HEX8_BYTES = frozenset(b"0123456789abcdefABCDEF")
_AR_MAGIC, _RPM_MAGIC, _RPM_HDR_MAGIC = b"!<arch>\n", b"\xed\xab\xee\xdb", b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
_XAR_MAGIC, _PBZX_MAGIC, _PYINSTALLER_COOKIE, _PYINSTALLER_TAIL_BYTES = b"xar!", b"pbzx", b"MEI\x0c\x0b\x0a\x0b\x0e", 128 * 1024
_7ZZ_FORMATS, _7ZZ_PREFLIGHT_TIMEOUT, _7ZZ_EXTRACT_TIMEOUT = frozenset({"7z", "cab", "msi", "dmg"}), 30, 60
_V8_BYTECODE_NOTE = "检测到 Electron/bytenode V8 字节码（.jsc）文件：Ghidra 无法直接反编译 .jsc V8 字节码，请使用对应版本的 V8/Node 反汇编工具分析"
_PYI_TYPE_NAMES = {b"z": "pyz", b"Z": "pyz", b"s": "script", b"b": "binary", b"x": "data", b"m": "module", b"M": "package", b"o": "option", b"d": "dependency"}

ExtEntry = make_dataclass("ExtEntry", [("path", str), ("size_bytes", int), ("detected", formats.DetectedFormat), ("kind", str, "file")], frozen=True, slots=True)

@dataclass(slots=True)
class ArchiveInspection:
    format: str
    entries: list[ExtEntry]
    warnings: list[str]
    skipped_symlinks: int = 0
    skipped_unsafe_paths: int = 0
    has_v8_bytecode: bool = False
    v8_bytecode_files: list[str] | None = None
    notes: list[str] | None = None
    def to_json(self) -> dict[str, object]:
        res: dict[str, object] = {
            "format": self.format,
            "members": [{"path": x.path, "size_bytes": x.size_bytes, "format": x.detected.to_json(), "kind": x.kind} for x in self.entries],
            "total_members": len(self.entries), "skipped_symlinks": self.skipped_symlinks,
            "skipped_unsafe_paths": self.skipped_unsafe_paths, "warnings": self.warnings,
        }
        if self.has_v8_bytecode or self.format == "asar":
            res["has_v8_bytecode"], res["v8_bytecode_files"] = self.has_v8_bytecode, list(self.v8_bytecode_files or ())
        if self.notes:
            res["notes"] = list(self.notes)
        return res

def _io_guard(label: str):
    def wrap(fn):
        def inner(path: Path, *args: Any, **kw: Any):
            try:
                return fn(path, *args, **kw)
            except ArchiveError:
                raise
            except OSError as err:
                _LOGGER.warning("无法读取 %s 文件 %s：%s", label, path, err)
                raise ArchiveError("无法读取文件") from err
        return inner
    return wrap

def _finish(fmt: str, entries: list[ExtEntry], warnings: list[str], symlinks: int = 0, unsafe: int = 0, sym_lbl: str = "符号链接", unsafe_lbl: str = "不安全路径成员", **kw: Any) -> ArchiveInspection:
    if symlinks:
        warnings.append(f"已跳过 {symlinks} 个{sym_lbl}成员")
    if unsafe:
        warnings.append(f"已跳过 {unsafe} 个{unsafe_lbl}")
    return ArchiveInspection(format=fmt, entries=entries, warnings=warnings, skipped_symlinks=symlinks, skipped_unsafe_paths=unsafe, **kw)

def sanitize_member_path(raw: str) -> str | None:
    if not raw or "\x00" in raw or (norm := raw.replace("\\", "/")).startswith("/"):
        return None
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.rstrip("/")
    if not norm or norm == "." or not (parts := PurePosixPath(norm).parts):
        return None
    if (len(parts[0]) >= 2 and parts[0][1] == ":") or any(p in ("..", "", "/") for p in parts):
        return None
    return "/".join(parts)

def validate_requested_path(raw: str) -> str:
    if (safe := sanitize_member_path(raw)) is None:
        raise ArchiveError("非法的归档成员路径（禁止路径穿越或绝对路径）")
    return safe

def _cap_in_memory_limit(limit: int) -> int:
    if limit < 0:
        raise ArchiveError("解压大小上限不能为负数")
    return min(int(limit), MAX_IN_MEMORY_BYTES)

def _read_bounded(stream: BinaryIO, limit: int, *, label: str) -> bytes:
    cap = _cap_in_memory_limit(limit)
    chunks: list[bytes] = []
    total = 0
    while chunk := stream.read(min(_CHUNK_SIZE, cap - total + 1)):
        total += len(chunk)
        if total > cap:
            chunks.clear()
            raise ArchiveError("解压后超过大小上限")
        chunks.append(chunk)
    if not chunks:
        return b""
    if len(chunks) == 1:
        return chunks[0]
    data = b"".join(chunks)
    chunks.clear()
    return data

def _decompress_zlib_bounded(data: bytes, limit: int, *, label: str) -> bytes:
    cap = _cap_in_memory_limit(limit)
    dec = zlib.decompressobj()
    chunks: list[bytes] = []
    total = 0
    for pos in range(0, len(data), _CHUNK_SIZE):
        piece = dec.decompress(data[pos : pos + _CHUNK_SIZE], max_length=cap - total + 1)
        total += len(piece)
        if total > cap or dec.unconsumed_tail:
            chunks.clear()
            raise ArchiveError("解压后超过大小上限")
        if piece:
            chunks.append(piece)
    tail = dec.flush()
    if total + len(tail) > cap:
        chunks.clear()
        raise ArchiveError("解压后超过大小上限")
    if tail:
        chunks.append(tail)
    return b"".join(chunks) if chunks else b""

def _decompress_zstd_bounded(stream: BinaryIO, limit: int, *, label: str) -> bytes:
    cap = _cap_in_memory_limit(limit)
    with zstandard.ZstdDecompressor().stream_reader(stream) as reader:
        return _read_bounded(reader, cap, label=label)

def _sniff_bytes(data: bytes, total_size: int | None = None) -> formats.DetectedFormat:
    sz = len(data) if total_size is None else total_size
    return formats.UNKNOWN if sz < 4 or len(data) < 4 else formats.detect_bytes(data[:_SNIFF_BYTES], sz)


class _BoundedDecompressStream:
    """Bounds total decompressed bytes consumed by tarfile header/skip/member seeks."""

    def __init__(self, inner: Any, limit: int) -> None:
        self._inner = inner
        self._limit = limit
        self._pos = 0

    def read(self, size: int = -1) -> bytes:
        rem = self._limit - self._pos
        req = (rem + 1) if size is None or size < 0 else min(size, rem + 1)
        data = self._inner.read(req)
        self._pos += len(data)
        if self._pos > self._limit:
            raise ArchiveError("归档总解压大小超过上限（疑似解压炸弹）")
        return data

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_SET:
            target = offset
        else:
            raise ArchiveError("压缩流不支持从末尾定位")
        if target < 0:
            raise ArchiveError("非法的 tar 流偏移")
        if target < self._pos:
            self._inner.seek(target, os.SEEK_SET)
            self._pos = target
            return self._pos
        while self._pos < target:
            step = min(_CHUNK_SIZE, target - self._pos)
            chunk = self.read(step)
            if not chunk:
                break
        return self._pos

    def close(self) -> None:
        if callable(close_fn := getattr(self._inner, "close", None)):
            close_fn()

    def __enter__(self) -> _BoundedDecompressStream:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _open_bounded_tar_source(fileobj: BinaryIO, stream_budget: int) -> tuple[Any, str, Any | None]:
    pos0 = fileobj.tell()
    magic = fileobj.read(6)
    fileobj.seek(pos0)
    inner_decomp: Any | None = None
    if magic.startswith(b"\x1f\x8b"):
        inner_decomp = gzip.GzipFile(fileobj=fileobj, mode="rb")
    elif magic.startswith(b"\xfd7zXZ\x00"):
        inner_decomp = lzma.LZMAFile(fileobj, mode="rb")
    elif magic.startswith(b"BZh"):
        inner_decomp = bz2.BZ2File(fileobj, mode="rb")
    if inner_decomp is not None:
        bounded = _BoundedDecompressStream(inner_decomp, stream_budget)
        return bounded, "r:", bounded
    return _BoundedDecompressStream(fileobj, stream_budget), "r:*", None


def _inspect_tar_stream(fileobj: BinaryIO, *, fmt_name: str, max_bytes: int, want_data: set[str] | None = None) -> tuple[ArchiveInspection, dict[str, bytes]]:
    eff_max = _cap_in_memory_limit(max_bytes)
    stream_budget = eff_max + MAX_HEADER_BYTES
    entries, warnings, extracted = [], [], {}
    symlinks = unsafe = cum_decl = cum_read = 0
    tar_src, tar_mode, owned_stream = _open_bounded_tar_source(fileobj, stream_budget)
    try:
        with tarfile.open(fileobj=tar_src, mode=tar_mode) as tf:
            for idx, m in enumerate(tf):
                if idx >= MAX_ARCHIVE_MEMBERS:
                    warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
                    break
                if m.size < 0 or m.size > eff_max:
                    raise ArchiveError("成员声明大小超过上限")
                cum_decl += m.size
                if cum_decl > eff_max:
                    raise ArchiveError("归档总解压大小超过上限（疑似解压炸弹）")
                if m.issym() or m.islnk():
                    symlinks += 1
                    continue
                if m.isdir() or not m.isfile():
                    continue
                if (safe := sanitize_member_path(m.name)) is None:
                    unsafe += 1
                    continue
                if (stream := tf.extractfile(m)) is None:
                    continue
                with stream:
                    if want_data is not None and safe in want_data:
                        data = _read_bounded(stream, eff_max - cum_read, label=safe)
                        cum_read += len(data)
                        extracted[safe], det, sz = data, _sniff_bytes(data, len(data)), len(data)
                    else:
                        head = stream.read(min(_SNIFF_BYTES, eff_max + 1))
                        if len(head) > eff_max:
                            raise ArchiveError("成员超过大小上限")
                        det, sz = _sniff_bytes(head, m.size), m.size
                entries.append(ExtEntry(safe, sz, det))
    except ArchiveError:
        raise
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError, zlib.error) as err:
        raise ArchiveError("无法解析 tar 归档") from err
    finally:
        if owned_stream is not None:
            owned_stream.close()
    return _finish(fmt_name, entries, warnings, symlinks, unsafe, "符号链接/硬链接", "不安全路径成员（路径穿越或绝对路径）"), extracted

@_io_guard("tar")
def _inspect_tar_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    with path.open("rb") as s:
        return _inspect_tar_stream(s, fmt_name="tar", max_bytes=max_bytes, want_data=want_data)

def _parse_ar_entries(stream: BinaryIO) -> list[tuple[str, int, int]]:
    if stream.read(len(_AR_MAGIC)) != _AR_MAGIC:
        raise ArchiveError("文件不是有效的 ar/deb 归档")
    out: list[tuple[str, int, int]] = []
    while hdr := stream.read(60):
        if len(out) >= MAX_ARCHIVE_MEMBERS:
            raise ArchiveError(f"deb/ar 成员数量超过上限 {MAX_ARCHIVE_MEMBERS}")
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            raise ArchiveError("deb/ar 成员头损坏")
        try:
            size = int(hdr[48:58].decode("ascii", errors="replace").strip())
        except ValueError as err:
            raise ArchiveError("deb/ar 成员大小字段无效") from err
        if size < 0:
            raise ArchiveError("deb/ar 成员大小为负")
        offset, name = stream.tell(), hdr[0:16].decode("ascii", errors="replace").rstrip(" ").rstrip("/")
        if name.startswith("#1/"):
            try:
                elen = int(name[3:])
            except ValueError as err:
                raise ArchiveError("deb/ar BSD 扩展文件名无效") from err
            if not 0 <= elen <= min(size, _MAX_AR_EXT_NAME_BYTES):
                raise ArchiveError("deb/ar BSD 扩展文件名长度越界")
            name = stream.read(elen).rstrip(b"\x00").decode("utf-8", errors="replace")
            offset, size = offset + elen, size - elen
        out.append((name, offset, size))
        stream.seek(offset + size + ((offset + size) % 2))
    return out

@_io_guard("deb")
def _inspect_deb_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    with path.open("rb") as s:
        if (dm := next((x for x in _parse_ar_entries(s) if x[0].startswith("data.tar")), None)) is None:
            raise ArchiveError("deb 包内未找到 data.tar.* 成员")
        name, off, sz = dm
        if sz > max_bytes:
            raise ArchiveError("大小  字节超过上限  字节")
        s.seek(off)
        payload = s.read(sz)
    if name.endswith(".zst") or payload.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            payload = _decompress_zstd_bounded(io.BytesIO(payload), max_bytes, label=name)
        except zstandard.ZstdError as err:
            raise ArchiveError("deb data.tar.zst 解压失败") from err
    return _inspect_tar_stream(io.BytesIO(payload), fmt_name="deb", max_bytes=max_bytes, want_data=want_data)

def _parse_cpio_newc(data: bytes, *, fmt_name: str, max_bytes: int, want_data: set[str] | None = None):
    entries, warnings, extracted = [], [], {}
    symlinks = unsafe = cum = pos = count = 0
    total = len(data)
    while pos + 110 <= total:
        if data[pos : pos + 6] not in (b"070701", b"070702"):
            if count == 0:
                raise ArchiveError("负载不是有效的 newc CPIO 归档")
            break
        mode_b, fsz_b, nsz_b = data[pos + 14 : pos + 22], data[pos + 54 : pos + 62], data[pos + 94 : pos + 102]
        if any(len(f) != 8 or not all(b in _HEX8_BYTES for b in f) for f in (mode_b, fsz_b, nsz_b)):
            raise ArchiveError("CPIO 头字段损坏")
        mode, fsz, nsz = int(mode_b, 16), int(fsz_b, 16), int(nsz_b, 16)
        nend = pos + 110 + nsz
        if nend > total:
            raise ArchiveError("CPIO 文件名截断")
        raw_name = data[pos + 110 : nend].rstrip(b"\x00").decode("utf-8", errors="replace")
        dstart, dend = (nend + 3) & ~3, ((nend + 3) & ~3) + fsz
        if dend > total:
            raise ArchiveError("CPIO 成员内容截断")
        pos = (dend + 3) & ~3
        if raw_name == "TRAILER!!!":
            break
        count += 1
        if count > MAX_ARCHIVE_MEMBERS:
            warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
            break
        ft = stat.S_IFMT(mode)
        if ft == stat.S_IFLNK:
            symlinks += 1
            continue
        if ft not in (stat.S_IFREG, 0):
            continue
        if (safe := sanitize_member_path(raw_name)) is None:
            unsafe += 1
            continue
        if fsz > max_bytes:
            raise ArchiveError("成员  大小  字节超过上限  字节")
        cum += fsz
        if cum > max_bytes:
            raise ArchiveError("CPIO 归档总解压大小超过上限")
        mbytes = data[dstart:dend]
        entries.append(ExtEntry(safe, fsz, _sniff_bytes(mbytes, fsz)))
        if want_data is not None and safe in want_data:
            extracted[safe] = mbytes
    return _finish(fmt_name, entries, warnings, symlinks, unsafe), extracted

@_io_guard("RPM")
def _inspect_rpm_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    with path.open("rb") as s:
        if len(lead := s.read(96)) < 96 or lead[:4] != _RPM_MAGIC:
            raise ArchiveError("文件不是有效的 RPM 归档")
        for align8 in (True, False):
            if len(hdr := s.read(16)) < 16 or hdr[:8] != _RPM_HDR_MAGIC:
                raise ArchiveError("RPM 头结构无效")
            nidx, hsz = struct.unpack(">II", hdr[8:16])
            if (body := nidx * 16 + hsz) > MAX_HEADER_BYTES:
                raise ArchiveError("RPM 头大小超过安全上限")
            s.seek(body + ((8 - ((16 + body) % 8)) % 8 if align8 else 0), os.SEEK_CUR)
        head = s.read(16)
        s.seek(-len(head), os.SEEK_CUR)
        try:
            if head.startswith(b"\x28\xb5\x2f\xfd"):
                cpio = _decompress_zstd_bounded(s, max_bytes, label="rpm payload")
            elif head.startswith(b"\x1f\x8b"):
                with gzip.GzipFile(fileobj=s) as gz:
                    cpio = _read_bounded(gz, max_bytes, label="rpm payload")
            elif head.startswith(b"\xfd7zXZ\x00"):
                with lzma.LZMAFile(s) as xz:
                    cpio = _read_bounded(xz, max_bytes, label="rpm payload")
            elif head.startswith(b"BZh"):
                with bz2.BZ2File(s) as bz:
                    cpio = _read_bounded(bz, max_bytes, label="rpm payload")
            elif head.startswith((b"070701", b"070702")):
                cpio = _read_bounded(s, max_bytes, label="rpm payload")
            else:
                raise ArchiveError("不支持的 RPM 负载压缩格式")
        except ArchiveError:
            raise
        except (OSError, EOFError, lzma.LZMAError, zlib.error, zstandard.ZstdError) as err:
            raise ArchiveError("RPM 负载解压失败") from err
    return _parse_cpio_newc(cpio, fmt_name="rpm", max_bytes=max_bytes, want_data=want_data)

def _decompress_pbzx(data: bytes, *, max_bytes: int) -> bytes:
    if len(data) < 12 or data[:4] != _PBZX_MAGIC:
        raise ArchiveError("无效的 pbzx 数据流")
    pos, out = 12, bytearray()
    while pos + 16 <= len(data):
        usz, csz = struct.unpack_from(">QQ", data, pos)
        pos += 16
        if pos + csz > len(data):
            raise ArchiveError("pbzx 数据块截断")
        chunk = data[pos : pos + csz]
        pos += csz
        if chunk.startswith(b"\xfd7zXZ\x00"):
            try:
                with lzma.LZMAFile(io.BytesIO(chunk)) as xz:
                    piece = _read_bounded(xz, max_bytes - len(out), label="pkg pbzx")
            except (lzma.LZMAError, EOFError, OSError) as err:
                raise ArchiveError("pkg pbzx LZMA 解压失败") from err
        else:
            if len(out) + len(chunk) > max_bytes:
                raise ArchiveError("pkg pbzx 解压后超过上限  字节")
            piece = chunk
        out.extend(piece)
        if len(out) > max_bytes:
            raise ArchiveError("pkg pbzx 解压后超过上限  字节")
        if usz == 0 and csz == 0:
            break
    return bytes(out)

@_io_guard("PKG")
def _inspect_pkg_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    fsize = path.stat().st_size
    with path.open("rb") as s:
        if len(hdr := s.read(28)) < 28 or hdr[:4] != _XAR_MAGIC:
            raise ArchiveError("文件不是有效的 XAR/PKG 安装包")
        hsz, _, tcomp, tuncomp, _ = struct.unpack(">HHQQI", hdr[4:28])
        if hsz < 28 or tuncomp > MAX_HEADER_BYTES or tcomp > MAX_HEADER_BYTES:
            raise ArchiveError("XAR/PKG 目录头大小非法或超过上限")
        s.seek(hsz)
        if len(toc_raw := s.read(tcomp)) != tcomp:
            raise ArchiveError("XAR/PKG 目录头截断")
        toc_xml = _decompress_zlib_bounded(toc_raw, MAX_HEADER_BYTES, label="xar toc")
        if b"<!DOCTYPE" in toc_xml or b"<!ENTITY" in toc_xml:
            raise ArchiveError("XAR/PKG 目录 XML 含禁止的实体声明")
        try:
            root = ET.fromstring(toc_xml)
        except ET.ParseError as err:
            raise ArchiveError("XAR/PKG 目录 XML 解析失败") from err
        payloads: list[tuple[str, int, int, str]] = []
        if (toc := root.find("toc")) is not None:
            stack: list[tuple[ET.Element, str]] = [(toc, "")]
            visited = 0
            while stack:
                node, prefix = stack.pop()
                visited += 1
                if visited > MAX_ARCHIVE_MEMBERS * 4:
                    raise ArchiveError("XAR/PKG 目录节点数量超过上限")
                children = node.findall("file")
                for ch in reversed(children):
                    name = (ch.findtext("name") or "").strip()
                    full = f"{prefix}/{name}" if prefix else name
                    if (ch.findtext("type") or "").strip() == "file" and name == "Payload" and (de := ch.find("data")) is not None:
                        if (oe := de.find("offset")) is not None and (le := de.find("length")) is not None:
                            try:
                                ee = de.find("encoding")
                                payloads.append((full, int((oe.text or "0").strip()), int((le.text or "0").strip()), (ee.attrib.get("style", "") if ee is not None else "").lower()))
                            except ValueError:
                                pass
                            if len(payloads) > _MAX_PKG_PAYLOADS:
                                raise ArchiveError("PKG Payload 数量超过安全上限")
                    stack.append((ch, full))
        if not payloads:
            raise ArchiveError("PKG 安装包内未找到 Payload")
        heap, all_e, all_w, extracted, syms, uns, rem = hsz + tcomp, [], [], {}, 0, 0, max_bytes
        for pname, off, ln, enc in payloads:
            if off < 0 or ln <= 0 or heap + off > fsize or ln > fsize - (heap + off):
                raise ArchiveError("PKG Payload 偏移或长度越界")
            if ln > rem:
                raise ArchiveError("PKG  超过大小上限  字节")
            s.seek(heap + off)
            if len(raw := s.read(ln)) != ln:
                raise ArchiveError("PKG  数据截断")
            if raw.startswith(_PBZX_MAGIC):
                cpio = _decompress_pbzx(raw, max_bytes=rem)
            elif raw.startswith(b"\x1f\x8b") or "gzip" in enc:
                try:
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                        cpio = _read_bounded(gz, rem, label=pname)
                except (OSError, EOFError, zlib.error) as err:
                    raise ArchiveError("PKG gzip 解压失败") from err
            elif raw.startswith((b"070701", b"070702")):
                cpio = raw
            else:
                raise ArchiveError("不支持的 PKG Payload 格式")
            rem = max(0, rem - max(ln, len(cpio)))
            si, se = _parse_cpio_newc(cpio, fmt_name="pkg", max_bytes=max_bytes, want_data=want_data)
            all_e.extend(si.entries)
            all_w.extend(si.warnings)
            extracted.update(se)
            syms, uns = syms + si.skipped_symlinks, uns + si.skipped_unsafe_paths
    return ArchiveInspection("pkg", all_e, list(dict.fromkeys(all_w)), syms, uns), extracted

def _parse_asar_int(val: Any) -> int:
    if isinstance(val, bool):
        raise ArchiveError("ASAR 成员偏移或大小字段无效")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and s.isascii() and s.isdigit() and len(s) <= 20:
            return int(s)
    raise ArchiveError("ASAR 成员偏移或大小字段无效")

@_io_guard("ASAR")
def _inspect_asar_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    entries, warnings, notes, v8_files, extracted, syms, uns = [], [], [], [], {}, 0, 0
    fsize = path.stat().st_size
    with path.open("rb") as s:
        if len(hdr := s.read(16)) < 16:
            raise ArchiveError("ASAR 头部截断")
        p0, hsz, _, jlen = struct.unpack("<4I", hdr)
        if p0 != 4 or hsz < 12 or jlen > MAX_HEADER_BYTES:
            raise ArchiveError("ASAR Pickle 头无效或超过上限")
        dbase = 8 + hsz
        if 16 + jlen > fsize or dbase > fsize:
            raise ArchiveError("ASAR 头偏移越界")
        try:
            meta = json.loads(s.read(jlen).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as err:
            raise ArchiveError("ASAR JSON 头解析失败") from err
        if not isinstance(meta, dict) or not isinstance(meta.get("files"), dict):
            raise ArchiveError("ASAR JSON 缺少 files 目录结构")
        rem = max_bytes
        visited = 0
        stack: list[tuple[dict[str, Any], str]] = [(meta["files"], "")]
        while stack and len(entries) < MAX_ARCHIVE_MEMBERS:
            node, prefix = stack.pop()
            for rname, info in reversed(list(node.items())):
                visited += 1
                if visited > MAX_ARCHIVE_MEMBERS * 4:
                    raise ArchiveError("ASAR 目录节点数量超过上限")
                if len(entries) >= MAX_ARCHIVE_MEMBERS:
                    break
                if not isinstance(info, dict):
                    continue
                rel = f"{prefix}/{rname}" if prefix else str(rname)
                if "link" in info:
                    syms += 1
                    continue
                if isinstance(info.get("files"), dict):
                    stack.append((info["files"], rel))
                    continue
                if info.get("unpacked"):
                    continue
                if (safe := sanitize_member_path(rel)) is None:
                    uns += 1
                    continue
                if (off_s := info.get("offset")) is None:
                    continue
                sz_v, off_v = _parse_asar_int(info.get("size", 0)), _parse_asar_int(off_s)
                if sz_v < 0 or off_v < 0 or dbase + off_v + sz_v > fsize:
                    if len(warnings) < _MAX_WARNINGS:
                        warnings.append(f"ASAR 成员 {safe} 偏移越界，已跳过")
                    continue
                if sz_v > max_bytes:
                    raise ArchiveError("ASAR 成员  大小超过上限  字节")
                if safe.lower().endswith(".jsc"):
                    v8_files.append(safe)
                s.seek(dbase + off_v)
                if want_data is not None and safe in want_data:
                    if safe not in extracted:
                        if sz_v > rem:
                            raise ArchiveError("ASAR 提取总大小超过上限")
                        data = s.read(sz_v)
                        rem -= len(data)
                        extracted[safe] = data
                    det = _sniff_bytes(extracted[safe], sz_v)
                else:
                    det = _sniff_bytes(s.read(min(_SNIFF_BYTES, sz_v)), sz_v)
                entries.append(ExtEntry(safe, sz_v, det))
    if v8_files:
        notes.append(_V8_BYTECODE_NOTE)
        warnings.append(f"发现 {len(v8_files)} 个 .jsc V8 字节码文件，Ghidra 无法反编译")
    return _finish("asar", entries, warnings, syms, uns, has_v8_bytecode=bool(v8_files), v8_bytecode_files=v8_files, notes=notes), extracted

def _locate_pyinstaller_cookie(stream: BinaryIO, file_size: int) -> tuple[int, int, int, int]:
    tstart = max(0, file_size - _PYINSTALLER_TAIL_BYTES)
    stream.seek(tstart)
    tail = stream.read(file_size - tstart)
    if (rel := tail.rfind(_PYINSTALLER_COOKIE)) < 0:
        raise ArchiveError("未找到 PyInstaller MEI cookie")
    coff = tstart + rel
    if (rem := file_size - coff) < 24:
        raise ArchiveError("PyInstaller cookie 截断")
    _, pkg_len, toc_pos, toc_len, pyvers = struct.unpack_from(">8siiii", tail, rel)
    pkg_start = coff + (88 if rem >= 88 and (coff + 88) - pkg_len >= 0 else 24) - pkg_len
    if pkg_start < 0 or pkg_len <= 0 or toc_pos < 0 or toc_len <= 0:
        raise ArchiveError("PyInstaller CArchive cookie 参数非法")
    if toc_pos + toc_len > pkg_len or toc_len > MAX_HEADER_BYTES:
        raise ArchiveError("PyInstaller TOC 偏移越界或超过上限")
    return pkg_start, toc_pos, toc_len, pyvers

@_io_guard("PyInstaller")
def _inspect_pyinstaller_path(path: Path, *, max_bytes: int, want_data: set[str] | None = None):
    entries, warnings, extracted, uns = [], [], {}, 0
    fsize = path.stat().st_size
    with path.open("rb") as s:
        pkg_start, toc_pos, toc_len, _ = _locate_pyinstaller_cookie(s, fsize)
        s.seek(pkg_start + toc_pos)
        if len(toc := s.read(toc_len)) != toc_len:
            raise ArchiveError("PyInstaller TOC 数据截断")
        pos = 0
        rem = max_bytes
        while pos + 18 <= len(toc):
            if len(entries) >= MAX_ARCHIVE_MEMBERS:
                warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
                break
            elen, dpos, dlen, ulen, cflag, typecd = struct.unpack_from(">iiiiBc", toc, pos)
            if elen < 18 or pos + elen > len(toc):
                raise ArchiveError("PyInstaller TOC 项长度非法")
            raw_name = toc[pos + 18 : pos + elen].rstrip(b"\x00").decode("utf-8", errors="replace")
            pos += elen
            if typecd == b"o":
                continue
            if (safe := sanitize_member_path(raw_name)) is None:
                uns += 1
                continue
            if dpos < 0 or dlen < 0 or ulen < 0 or pkg_start + dpos + dlen > fsize:
                if len(warnings) < _MAX_WARNINGS:
                    warnings.append(f"PyInstaller 成员 {safe} 数据偏移越界，已跳过")
                continue
            if ulen > max_bytes or dlen > max_bytes:
                raise ArchiveError("PyInstaller 成员  解压后大小  字节超过上限  字节")
            need_full = want_data is not None and safe in want_data and safe not in extracted
            s.seek(pkg_start + dpos)
            if cflag == 1 and need_full:
                if ulen > rem:
                    raise ArchiveError("PyInstaller 提取总大小超过上限")
                try:
                    data = _decompress_zlib_bounded(s.read(dlen), rem, label=safe)
                except zlib.error as err:
                    raise ArchiveError("PyInstaller 成员  解压失败") from err
                rem -= len(data)
                extracted[safe], det = data, _sniff_bytes(data, len(data))
            elif cflag == 1:
                try:
                    head = zlib.decompressobj().decompress(s.read(min(dlen, _SNIFF_BYTES * 2)), _SNIFF_BYTES)
                except zlib.error:
                    head = b""
                det = _sniff_bytes(head, ulen)
            elif need_full:
                if dlen > rem:
                    raise ArchiveError("PyInstaller 提取总大小超过上限")
                data = s.read(dlen)
                rem -= len(data)
                extracted[safe], det = data, _sniff_bytes(data, len(data))
            else:
                det = _sniff_bytes(s.read(min(dlen, _SNIFF_BYTES)), ulen or dlen)
            entries.append(ExtEntry(safe, ulen or dlen, det, _PYI_TYPE_NAMES.get(typecd, "file")))
    return _finish("pyinstaller", entries, warnings, 0, uns), extracted

def _run_7zz_bounded(cmd: list[str], *, timeout: int, max_output_bytes: int) -> tuple[int, str, str]:
    if subprocess.run is not _ORIG_SUBPROCESS_RUN:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as err:
            raise ArchiveError("7zz 预检超时") from err
        except OSError as err:
            raise ArchiveError("无法执行 7zz") from err
        out, err_s = proc.stdout or "", proc.stderr or ""
        if len(out.encode("utf-8", errors="ignore")) > max_output_bytes or len(err_s.encode("utf-8", errors="ignore")) > max_output_bytes:
            raise ArchiveError("7zz 预检输出超过安全上限")
        return proc.returncode, out, err_s
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as err:
        raise ArchiveError("无法执行 7zz") from err
    assert proc.stdout is not None and proc.stderr is not None
    import threading

    out_chunks, err_chunks = [], []
    overflow = False

    def _drain(pipe: BinaryIO, dest: list[bytes]) -> None:
        nonlocal overflow
        total = 0
        try:
            while chunk := pipe.read(_CHUNK_SIZE):
                total += len(chunk)
                if total > max_output_bytes:
                    overflow = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    return
                dest.append(chunk)
        finally:
            pipe.close()

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as err:
        proc.kill()
        proc.wait()
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raise ArchiveError("7zz 预检超时") from err
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    if overflow:
        raise ArchiveError("7zz 预检输出超过安全上限")
    return rc, b"".join(out_chunks).decode("utf-8", errors="replace"), b"".join(err_chunks).decode("utf-8", errors="replace")


def _7zz_preflight(binary: str, path: Path, fmt: str, *, max_bytes: int) -> tuple[ArchiveInspection, dict[str, str]]:
    rc, stdout, stderr = _run_7zz_bounded(
        [binary, "l", "-slt", "-p", "--", str(path)],
        timeout=_7ZZ_PREFLIGHT_TIMEOUT,
        max_output_bytes=_7ZZ_MAX_PREFLIGHT_BYTES,
    )
    low = f"{stdout}\n{stderr}".lower()
    if "apfs" in low:
        raise ArchiveError("不支持的 APFS DMG 镜像，请先在 macOS 挂载或转换为 HFS+ 后再分析")
    if "wrong password" in low or "can not open encrypted archive" in low:
        raise ArchiveError("压缩包已加密，无法自动解包")
    header, raw_entries, in_e, cur = {}, [], False, {}
    for raw in stdout.splitlines():
        line = raw.strip()
        if line == "----------":
            in_e, cur = True, {}
        elif not line:
            if in_e and cur:
                raw_entries.append(cur)
                cur = {}
        elif " = " in line:
            k, v = line.split(" = ", 1)
            (cur if in_e else header)[k.strip()] = v.strip()
    if in_e and cur:
        raw_entries.append(cur)
    if "APFS" in header.get("Type", "").upper():
        raise ArchiveError("不支持的 APFS DMG 镜像，请先在 macOS 挂载或转换为 HFS+ 后再分析")
    if rc != 0 and not raw_entries:
        raise ArchiveError("7zz 无法读取该  压缩包（退出码 ）")
    entries, warnings, raw_map, syms, uns, total = [], [], {}, 0, 0, 0
    for item in raw_entries:
        if len(entries) >= MAX_ARCHIVE_MEMBERS:
            warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
            break
        if item.get("Encrypted") == "+":
            raise ArchiveError("压缩包包含加密成员，无法自动解包")
        if item.get("Folder") == "+":
            continue
        if "Symbolic Link" in item or "Hard Link" in item or item.get("Mode", "").startswith("l") or "L" in item.get("Attributes", "").upper():
            syms += 1
            continue
        if (safe := sanitize_member_path(rpath := item.get("Path", ""))) is None:
            uns += 1
            continue
        try:
            sz_v = max(0, int(item.get("Size") or 0))
        except ValueError:
            sz_v = 0
        total += sz_v
        if total > max_bytes:
            raise ArchiveError("压缩包解压后总大小  字节超过上限  字节")
        raw_map[safe] = rpath
        entries.append(ExtEntry(safe, sz_v, formats.UNKNOWN))
    return _finish(fmt, entries, warnings, syms, uns, "符号链接/硬链接"), raw_map

def _inspect_7zz_path(path: Path, fmt: str, *, max_bytes: int, want_data: set[str] | None = None):
    if not (binary := shutil.which("7zz")):
        raise ArchiveError("容器未安装 7zz，无法解包该格式")
    insp, raw_map = _7zz_preflight(binary, path, fmt, max_bytes=max_bytes)
    if not (targets := [(s, raw_map[s]) for s in (want_data or ()) if s in raw_map]):
        return insp, {}
    def set_limits() -> None:
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            tgt = max_bytes if hard == resource.RLIM_INFINITY else min(max_bytes, hard)
            if soft == resource.RLIM_INFINITY or tgt < soft:
                resource.setrlimit(resource.RLIMIT_FSIZE, (tgt, hard))
        except (OSError, ValueError):
            pass
    extracted: dict[str, bytes] = {}
    with tempfile.TemporaryDirectory(prefix="ghidra_mcp_7zz_") as tmp:
        root = Path(tmp).resolve()
        try:
            proc = subprocess.run([binary, "x", "-y", "-p", "-spd", f"-o{root}", "--", str(path), *(rn for _, rn in targets)], capture_output=True, text=True, timeout=_7ZZ_EXTRACT_TIMEOUT, check=False, preexec_fn=set_limits)
        except subprocess.TimeoutExpired as err:
            raise ArchiveError("7zz 解包超时") from err
        except OSError as err:
            raise ArchiveError("无法执行 7zz 解包") from err
        if proc.returncode != 0:
            raise ArchiveError("7zz 解包失败（退出码 ）")
        total_read = 0
        for safe, rn in targets:
            cand = root / rn
            if not cand.exists() and not cand.is_symlink():
                cand = root / safe
            if cand.is_symlink():
                raise ArchiveError("拒绝提取符号链接成员")
            if not cand.exists():
                raise ArchiveError("7zz 未能提取目标成员")
            if not (res := cand.resolve()).is_relative_to(root):
                raise ArchiveError("检测到路径穿越，已拒绝成员")
            st = res.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ArchiveError("成员不是普通文件，已拒绝")
            if st.st_nlink > 1:
                raise ArchiveError("拒绝提取硬链接成员")
            if total_read + st.st_size > max_bytes:
                raise ArchiveError("提取内容总大小超过上限  字节")
            data = res.read_bytes()
            total_read += len(data)
            extracted[safe] = data
    return insp, extracted

_HANDLERS = {"tar": _inspect_tar_path, "deb": _inspect_deb_path, "rpm": _inspect_rpm_path, "pkg": _inspect_pkg_path, "asar": _inspect_asar_path, "pyinstaller": _inspect_pyinstaller_path}

def _dispatch(path: Path, fmt: str | None, *, max_bytes: int, want_data: set[str] | None = None):
    rfmt = fmt or formats.detect_path(path).format
    eff_max = _cap_in_memory_limit(max_bytes)
    if rfmt in _HANDLERS:
        return _HANDLERS[rfmt](path, max_bytes=eff_max, want_data=want_data)
    if rfmt in _7ZZ_FORMATS:
        return _inspect_7zz_path(path, rfmt, max_bytes=eff_max, want_data=want_data)
    raise ArchiveError("不支持的扩展归档格式")

def inspect_archive(path: Path, fmt: str | None = None, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, object]:
    return _dispatch(path, fmt, max_bytes=max_bytes)[0].to_json()

def list_entries(path: Path, fmt: str | None = None, *, max_bytes: int = DEFAULT_MAX_BYTES) -> list[ExtEntry]:
    return _dispatch(path, fmt, max_bytes=max_bytes)[0].entries

def read_entry_bytes(path: Path, member: str, fmt: str | None = None, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    safe = validate_requested_path(member)
    _, ext = _dispatch(path, fmt, max_bytes=max_bytes, want_data={safe})
    if safe not in ext:
        raise ArchiveError("归档内没有该成员；用 files(action='inspect') 列出可加载成员")
    return ext[safe]

def loadable_members(path: Path, fmt: str, *, contains: str | None = None, max_bytes: int = DEFAULT_MAX_BYTES) -> list[ArchiveMember]:
    needle = None if contains is None else contains.lower()
    return [ArchiveMember(e.path, e.size_bytes, e.detected) for e in list_entries(path, fmt, max_bytes=max_bytes) if (needle is None or needle in e.path.lower()) and (fmt in _7ZZ_FORMATS or e.detected.format in _LISTED)]

def extract(store: FileStore, parent: StoredFile, members: list[str], *, max_bytes: int) -> list[Extracted]:
    if not 1 <= len(members) <= MAX_EXTRACT_PATHS:
        raise ArchiveError("paths 必须包含 1 到  个路径")
    wanted = [validate_requested_path(x) for x in dict.fromkeys(members)]
    blob, fmt, created = store.blob_path(parent.file_id), parent.format.format, []
    with store.extract_lock:
        try:
            plan = [(m, store.find_extracted(parent.file_id, m)) for m in wanted]
            fresh = {m for m, done in plan if done is None}
            ext_data: dict[str, bytes] = {}
            if fresh:
                _, ext_data = _dispatch(blob, fmt, max_bytes=max_bytes, want_data=fresh)
                if any(m not in ext_data for m in fresh):
                    raise ArchiveError("压缩包内没有该成员；用 files(action='inspect') 列出可加载成员")
                if sum(len(ext_data[m]) for m in fresh) > max_bytes:
                    raise ArchiveError("所选成员解压后总大小超过上限  字节")
            results: list[Extracted] = []
            for m, done in plan:
                if done is not None:
                    results.append(Extracted(done, True))
                    continue
                payload = ext_data[m]
                stored = store.add_export(extracted_name(m), lambda st, d=payload: st.write(d), kind="extracted", parent_file_id=parent.file_id, member=m)
                created.append(stored)
                results.append(Extracted(stored, False))
        except BaseException:
            for stored in created:
                store.delete(stored.file_id)
            raise
    return results
