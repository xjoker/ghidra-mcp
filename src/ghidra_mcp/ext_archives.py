"""跨平台扩展压缩包与安装包解析：tar.*、deb、rpm(zstd)、pkg、asar(+.jsc)、PyInstaller、7zz。

安全边界：
- 严格拒绝路径穿越（`..`、前导 `/`、驱动器前缀、NUL 字节）
- 严格跳过/拒绝符号链接与硬链接
- 分块解压并强制总解压字节上限，防止解压炸弹
- `7zz` 外部解包前先执行 `7zz l -slt -p""` 预检，并限制超时与 `RLIMIT_FSIZE`
"""

from __future__ import annotations

import bz2
from dataclasses import dataclass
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
from .archives import (
    MAX_EXTRACT_PATHS,
    ArchiveError,
    ArchiveMember,
    Extracted,
    close_members,
    extracted_name,
)
from .files import FileStore, StoredFile

_LOGGER = logging.getLogger(__name__)

DEFAULT_MAX_BYTES = 256 * 1024 * 1024  # 256 MiB
MAX_ARCHIVE_MEMBERS = 50_000
MAX_HEADER_BYTES = 32 * 1024 * 1024  # 32 MiB for TOC / ASAR JSON
_CHUNK_SIZE = 64 * 1024
_SNIFF_BYTES = formats.MEMBER_HEAD_BYTES
_LISTED = formats.LOADABLE | formats.ARCHIVES

_AR_MAGIC = b"!<arch>\n"
_RPM_MAGIC = b"\xed\xab\xee\xdb"
_RPM_HDR_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
_XAR_MAGIC = b"xar!"
_PBZX_MAGIC = b"pbzx"
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_PYINSTALLER_TAIL_BYTES = 128 * 1024

_7ZZ_FORMATS: frozenset[str] = frozenset({"7z", "cab", "msi", "dmg"})
_7ZZ_PREFLIGHT_TIMEOUT = 30
_7ZZ_EXTRACT_TIMEOUT = 60

_V8_BYTECODE_NOTE = (
    "检测到 Electron/bytenode V8 字节码（.jsc）文件："
    "Ghidra 无法直接反编译 .jsc V8 字节码，请使用对应版本的 V8/Node 反汇编工具分析"
)


@dataclass(frozen=True, slots=True)
class ExtEntry:
    path: str
    size_bytes: int
    detected: formats.DetectedFormat
    kind: str = "file"  # e.g. file, pyz, script, binary, data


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
        result: dict[str, object] = {
            "format": self.format,
            "members": [
                {
                    "path": item.path,
                    "size_bytes": item.size_bytes,
                    "format": item.detected.to_json(),
                    "kind": item.kind,
                }
                for item in self.entries
            ],
            "total_members": len(self.entries),
            "skipped_symlinks": self.skipped_symlinks,
            "skipped_unsafe_paths": self.skipped_unsafe_paths,
            "warnings": self.warnings,
        }
        if self.has_v8_bytecode or self.format == "asar":
            result["has_v8_bytecode"] = self.has_v8_bytecode
            result["v8_bytecode_files"] = list(self.v8_bytecode_files or ())
        if self.notes:
            result["notes"] = list(self.notes)
        return result


# ---------------------------------------------------------------------------
# Path safety & bounded streaming helpers
# ---------------------------------------------------------------------------


def sanitize_member_path(raw: str) -> str | None:
    """校验并规范化归档成员路径；含路径穿越、绝对路径或非法字符时返回 None。"""

    if not raw or "\x00" in raw:
        return None
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/"):
        return None
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.rstrip("/")
    if not normalized or normalized == ".":
        return None
    parts = PurePosixPath(normalized).parts
    if not parts:
        return None
    # Reject Windows drive letters like "C:" or "C:/..."
    if ":" in parts[0] and len(parts[0]) >= 2 and parts[0][1] == ":":
        return None
    for part in parts:
        if part in ("..", "", "/"):
            return None
    return "/".join(parts)


def validate_requested_path(raw: str) -> str:
    safe = sanitize_member_path(raw)
    if safe is None:
        raise ArchiveError(f"非法的归档成员路径（禁止路径穿越或绝对路径）：{raw}")
    return safe


def _read_bounded(stream: BinaryIO, limit: int, *, label: str) -> bytes:
    """分块读取流，超过 limit 字节立即中止并抛 ArchiveError（防解压炸弹）。"""

    out = bytearray()
    while True:
        remaining = limit - len(out) + 1
        chunk = stream.read(min(_CHUNK_SIZE, remaining))
        if not chunk:
            break
        out.extend(chunk)
        if len(out) > limit:
            raise ArchiveError(f"{label} 解压后超过大小上限 {limit} 字节")
    return bytes(out)


def _decompress_zlib_bounded(data: bytes, limit: int, *, label: str) -> bytes:
    decompressor = zlib.decompressobj()
    out = bytearray()
    pos = 0
    while pos < len(data):
        piece = data[pos : pos + _CHUNK_SIZE]
        pos += _CHUNK_SIZE
        chunk = decompressor.decompress(piece, max_length=limit - len(out) + 1)
        out.extend(chunk)
        if len(out) > limit or decompressor.unconsumed_tail:
            raise ArchiveError(f"{label} 解压后超过大小上限 {limit} 字节")
    tail = decompressor.flush()
    if len(out) + len(tail) > limit:
        raise ArchiveError(f"{label} 解压后超过大小上限 {limit} 字节")
    out.extend(tail)
    return bytes(out)


def _decompress_zstd_bounded(stream: BinaryIO, limit: int, *, label: str) -> bytes:
    dctx = zstandard.ZstdDecompressor()
    with dctx.stream_reader(stream) as reader:
        return _read_bounded(reader, limit, label=label)


def _sniff_bytes(data: bytes, total_size: int | None = None) -> formats.DetectedFormat:
    size = len(data) if total_size is None else total_size
    if size < 4 or len(data) < 4:
        return formats.UNKNOWN
    return formats.detect_bytes(data[:_SNIFF_BYTES], size)


# ---------------------------------------------------------------------------
# TAR / TAR.GZ / TAR.XZ / TAR.BZ2
# ---------------------------------------------------------------------------


def _inspect_tar_stream(
    fileobj: BinaryIO,
    *,
    fmt_name: str,
    max_bytes: int,
    want_data: set[str] | None = None,
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    entries: list[ExtEntry] = []
    warnings: list[str] = []
    extracted: dict[str, bytes] = {}
    skipped_symlinks = 0
    skipped_unsafe = 0
    cumulative_declared = 0
    cumulative_read = 0

    try:
        with tarfile.open(fileobj=fileobj, mode="r:*") as tf:
            for index, member in enumerate(tf):
                if index >= MAX_ARCHIVE_MEMBERS:
                    warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
                    break
                if member.issym() or member.islnk():
                    skipped_symlinks += 1
                    continue
                if member.isdir():
                    continue
                if not member.isfile():
                    continue
                safe = sanitize_member_path(member.name)
                if safe is None:
                    skipped_unsafe += 1
                    continue
                if member.size < 0 or member.size > max_bytes:
                    raise ArchiveError(
                        f"成员 {safe} 声明大小 {member.size} 字节超过上限 {max_bytes} 字节"
                    )
                cumulative_declared += member.size
                if cumulative_declared > max_bytes:
                    raise ArchiveError(
                        f"归档总解压大小超过上限 {max_bytes} 字节（疑似解压炸弹）"
                    )

                stream = tf.extractfile(member)
                if stream is None:
                    continue
                with stream:
                    if want_data is not None and safe in want_data:
                        remaining = max_bytes - cumulative_read
                        data = _read_bounded(stream, remaining, label=safe)
                        cumulative_read += len(data)
                        extracted[safe] = data
                        detected = _sniff_bytes(data, len(data))
                        size_bytes = len(data)
                    else:
                        head = stream.read(min(_SNIFF_BYTES, max_bytes + 1))
                        if len(head) > max_bytes:
                            raise ArchiveError(f"成员 {safe} 超过大小上限 {max_bytes} 字节")
                        detected = _sniff_bytes(head, member.size)
                        size_bytes = member.size
                entries.append(ExtEntry(path=safe, size_bytes=size_bytes, detected=detected))
    except ArchiveError:
        raise
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError, zlib.error) as err:
        raise ArchiveError(f"无法解析 tar 归档：{type(err).__name__}") from err

    if skipped_symlinks:
        warnings.append(f"已跳过 {skipped_symlinks} 个符号链接/硬链接成员")
    if skipped_unsafe:
        warnings.append(f"已跳过 {skipped_unsafe} 个不安全路径成员（路径穿越或绝对路径）")

    return (
        ArchiveInspection(
            format=fmt_name,
            entries=entries,
            warnings=warnings,
            skipped_symlinks=skipped_symlinks,
            skipped_unsafe_paths=skipped_unsafe,
        ),
        extracted,
    )


def _inspect_tar_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    try:
        with path.open("rb") as stream:
            return _inspect_tar_stream(
                stream, fmt_name="tar", max_bytes=max_bytes, want_data=want_data
            )
    except OSError as err:
        _LOGGER.warning("无法读取 tar 归档 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err


# ---------------------------------------------------------------------------
# DEB (ar -> data.tar.*)
# ---------------------------------------------------------------------------


def _parse_ar_entries(stream: BinaryIO) -> list[tuple[str, int, int]]:
    """解析 Unix ar 归档，返回 [(name, data_offset, data_size), ...]。"""

    magic = stream.read(len(_AR_MAGIC))
    if magic != _AR_MAGIC:
        raise ArchiveError("文件不是有效的 ar/deb 归档")

    results: list[tuple[str, int, int]] = []
    while True:
        hdr = stream.read(60)
        if not hdr:
            break
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            raise ArchiveError("deb/ar 成员头损坏")
        raw_name = hdr[0:16].decode("ascii", errors="replace").rstrip(" ")
        raw_size = hdr[48:58].decode("ascii", errors="replace").strip()
        try:
            size = int(raw_size)
        except ValueError as err:
            raise ArchiveError("deb/ar 成员大小字段无效") from err
        if size < 0:
            raise ArchiveError("deb/ar 成员大小为负")
        offset = stream.tell()
        name = raw_name.rstrip("/")
        # BSD extended name: #1/<len>
        if name.startswith("#1/"):
            try:
                ext_len = int(name[3:])
            except ValueError as err:
                raise ArchiveError("deb/ar BSD 扩展文件名无效") from err
            if ext_len < 0 or ext_len > size:
                raise ArchiveError("deb/ar BSD 扩展文件名长度越界")
            name = stream.read(ext_len).rstrip(b"\x00").decode("utf-8", errors="replace")
            offset += ext_len
            size -= ext_len
        results.append((name, offset, size))
        # Advance to next 2-byte aligned header
        next_pos = offset + size + ((offset + size) % 2)
        stream.seek(next_pos)
    return results


def _inspect_deb_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    try:
        with path.open("rb") as stream:
            ar_members = _parse_ar_entries(stream)
            data_member = next(
                (item for item in ar_members if item[0].startswith("data.tar")),
                None,
            )
            if data_member is None:
                raise ArchiveError("deb 包内未找到 data.tar.* 成员")
            name, offset, size = data_member
            if size > max_bytes:
                raise ArchiveError(f"{name} 大小 {size} 字节超过上限 {max_bytes} 字节")
            stream.seek(offset)
            payload = stream.read(size)
    except ArchiveError:
        raise
    except OSError as err:
        _LOGGER.warning("无法读取 deb 文件 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err

    if name.endswith(".zst") or payload.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            tar_bytes = _decompress_zstd_bounded(io.BytesIO(payload), max_bytes, label=name)
        except zstandard.ZstdError as err:
            raise ArchiveError(f"deb data.tar.zst 解压失败：{type(err).__name__}") from err
        tar_stream: BinaryIO = io.BytesIO(tar_bytes)
    else:
        tar_stream = io.BytesIO(payload)

    return _inspect_tar_stream(
        tar_stream, fmt_name="deb", max_bytes=max_bytes, want_data=want_data
    )


# ---------------------------------------------------------------------------
# CPIO newc parser (shared by RPM and PKG)
# ---------------------------------------------------------------------------


def _parse_cpio_newc(
    data: bytes,
    *,
    fmt_name: str,
    max_bytes: int,
    want_data: set[str] | None = None,
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    entries: list[ExtEntry] = []
    warnings: list[str] = []
    extracted: dict[str, bytes] = {}
    skipped_symlinks = 0
    skipped_unsafe = 0
    pos = 0
    total = len(data)
    count = 0

    while pos + 110 <= total:
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            if count == 0:
                raise ArchiveError(f"{fmt_name} 负载不是有效的 newc CPIO 归档")
            break
        try:
            mode = int(data[pos + 14 : pos + 22], 16)
            filesize = int(data[pos + 54 : pos + 62], 16)
            namesize = int(data[pos + 94 : pos + 102], 16)
        except ValueError as err:
            raise ArchiveError(f"{fmt_name} CPIO 头字段损坏") from err

        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > total:
            raise ArchiveError(f"{fmt_name} CPIO 文件名截断")
        raw_name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > total:
            raise ArchiveError(f"{fmt_name} CPIO 成员内容截断")
        pos = (data_end + 3) & ~3

        if raw_name == "TRAILER!!!":
            break
        count += 1
        if count > MAX_ARCHIVE_MEMBERS:
            warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
            break

        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            skipped_symlinks += 1
            continue
        if file_type == stat.S_IFDIR:
            continue
        if file_type not in (stat.S_IFREG, 0):
            continue

        safe = sanitize_member_path(raw_name)
        if safe is None:
            skipped_unsafe += 1
            continue
        if filesize > max_bytes:
            raise ArchiveError(f"成员 {safe} 大小 {filesize} 字节超过上限 {max_bytes} 字节")

        member_bytes = data[data_start:data_end]
        detected = _sniff_bytes(member_bytes, filesize)
        entries.append(ExtEntry(path=safe, size_bytes=filesize, detected=detected))
        if want_data is not None and safe in want_data:
            extracted[safe] = member_bytes

    if skipped_symlinks:
        warnings.append(f"已跳过 {skipped_symlinks} 个符号链接成员")
    if skipped_unsafe:
        warnings.append(f"已跳过 {skipped_unsafe} 个不安全路径成员")

    return (
        ArchiveInspection(
            format=fmt_name,
            entries=entries,
            warnings=warnings,
            skipped_symlinks=skipped_symlinks,
            skipped_unsafe_paths=skipped_unsafe,
        ),
        extracted,
    )


# ---------------------------------------------------------------------------
# RPM (lead + 8-byte aligned signature + header + zstd/gzip/xz/bz2 + newc CPIO)
# ---------------------------------------------------------------------------


def _read_rpm_header_size(stream: BinaryIO, *, align8: bool) -> int:
    hdr = stream.read(16)
    if len(hdr) < 16 or hdr[:8] != _RPM_HDR_MAGIC:
        raise ArchiveError("RPM 头结构无效")
    nindex, hsize = struct.unpack(">II", hdr[8:16])
    body_size = nindex * 16 + hsize
    if body_size > MAX_HEADER_BYTES:
        raise ArchiveError("RPM 头大小超过安全上限")
    total = 16 + body_size
    skip = body_size
    if align8:
        pad = (8 - (total % 8)) % 8
        skip += pad
        total += pad
    stream.seek(skip, os.SEEK_CUR)
    return total


def _decompress_rpm_payload(stream: BinaryIO, *, max_bytes: int) -> bytes:
    head = stream.read(16)
    stream.seek(-len(head), os.SEEK_CUR)
    try:
        if head.startswith(b"\x28\xb5\x2f\xfd"):
            return _decompress_zstd_bounded(stream, max_bytes, label="rpm payload")
        if head.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=stream) as gz:
                return _read_bounded(gz, max_bytes, label="rpm payload")
        if head.startswith(b"\xfd7zXZ\x00"):
            with lzma.LZMAFile(stream) as xz:
                return _read_bounded(xz, max_bytes, label="rpm payload")
        if head.startswith(b"BZh"):
            with bz2.BZ2File(stream) as bz:
                return _read_bounded(bz, max_bytes, label="rpm payload")
        if head.startswith((b"070701", b"070702")):
            return _read_bounded(stream, max_bytes, label="rpm payload")
    except ArchiveError:
        raise
    except (OSError, EOFError, lzma.LZMAError, zlib.error, zstandard.ZstdError) as err:
        raise ArchiveError(f"RPM 负载解压失败：{type(err).__name__}") from err
    raise ArchiveError("不支持的 RPM 负载压缩格式")


def _inspect_rpm_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    try:
        with path.open("rb") as stream:
            lead = stream.read(96)
            if len(lead) < 96 or lead[:4] != _RPM_MAGIC:
                raise ArchiveError("文件不是有效的 RPM 归档")
            _read_rpm_header_size(stream, align8=True)
            _read_rpm_header_size(stream, align8=False)
            cpio_data = _decompress_rpm_payload(stream, max_bytes=max_bytes)
    except ArchiveError:
        raise
    except OSError as err:
        _LOGGER.warning("无法读取 RPM 文件 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err

    return _parse_cpio_newc(cpio_data, fmt_name="rpm", max_bytes=max_bytes, want_data=want_data)


# ---------------------------------------------------------------------------
# PKG (macOS XAR -> TOC XML -> Payload pbzx / gzip -> CPIO)
# ---------------------------------------------------------------------------


def _decompress_pbzx(data: bytes, *, max_bytes: int) -> bytes:
    if len(data) < 12 or data[:4] != _PBZX_MAGIC:
        raise ArchiveError("无效的 pbzx 数据流")
    pos = 12  # 4-byte magic + 8-byte flags
    out = bytearray()
    while pos + 16 <= len(data):
        uncompressed_size, compressed_size = struct.unpack_from(">QQ", data, pos)
        pos += 16
        if pos + compressed_size > len(data):
            raise ArchiveError("pbzx 数据块截断")
        chunk = data[pos : pos + compressed_size]
        pos += compressed_size
        if chunk.startswith(b"\xfd7zXZ\x00"):
            try:
                with lzma.LZMAFile(io.BytesIO(chunk)) as xz:
                    piece = _read_bounded(xz, max_bytes - len(out), label="pkg pbzx")
            except (lzma.LZMAError, EOFError, OSError) as err:
                raise ArchiveError(f"pkg pbzx LZMA 解压失败：{type(err).__name__}") from err
        else:
            if len(out) + len(chunk) > max_bytes:
                raise ArchiveError(f"pkg pbzx 解压后超过上限 {max_bytes} 字节")
            piece = chunk
        out.extend(piece)
        if len(out) > max_bytes:
            raise ArchiveError(f"pkg pbzx 解压后超过上限 {max_bytes} 字节")
        if uncompressed_size == 0 and compressed_size == 0:
            break
    return bytes(out)


def _find_xar_payloads(root: ET.Element) -> list[tuple[str, int, int, str]]:
    payloads: list[tuple[str, int, int, str]] = []

    def walk(node: ET.Element, prefix: str) -> None:
        for child in node.findall("file"):
            name_el = child.find("name")
            name = (name_el.text or "").strip() if name_el is not None else ""
            full = f"{prefix}/{name}" if prefix else name
            ftype_el = child.find("type")
            ftype = (ftype_el.text or "").strip() if ftype_el is not None else ""
            if ftype == "file" and name == "Payload":
                data_el = child.find("data")
                if data_el is not None:
                    off_el = data_el.find("offset")
                    len_el = data_el.find("length")
                    enc_el = data_el.find("encoding")
                    if off_el is not None and len_el is not None:
                        try:
                            off = int((off_el.text or "0").strip())
                            length = int((len_el.text or "0").strip())
                        except ValueError:
                            continue
                        style = (enc_el.attrib.get("style", "") if enc_el is not None else "").lower()
                        payloads.append((full, off, length, style))
            walk(child, full)

    toc = root.find("toc")
    if toc is not None:
        walk(toc, "")
    return payloads


def _inspect_pkg_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    try:
        with path.open("rb") as stream:
            hdr = stream.read(28)
            if len(hdr) < 28 or hdr[:4] != _XAR_MAGIC:
                raise ArchiveError("文件不是有效的 XAR/PKG 安装包")
            hdr_size, _version, toc_comp_len, toc_uncomp_len, _cksum = struct.unpack(
                ">HHQQI", hdr[4:28]
            )
            if hdr_size < 28 or toc_uncomp_len > MAX_HEADER_BYTES or toc_comp_len > MAX_HEADER_BYTES:
                raise ArchiveError("XAR/PKG 目录头大小非法或超过上限")
            stream.seek(hdr_size)
            toc_raw = stream.read(toc_comp_len)
            if len(toc_raw) != toc_comp_len:
                raise ArchiveError("XAR/PKG 目录头截断")
            toc_xml = _decompress_zlib_bounded(toc_raw, MAX_HEADER_BYTES, label="xar toc")
            if b"<!DOCTYPE" in toc_xml or b"<!ENTITY" in toc_xml:
                raise ArchiveError("XAR/PKG 目录 XML 含禁止的实体声明")
            try:
                root = ET.fromstring(toc_xml)
            except ET.ParseError as err:
                raise ArchiveError(f"XAR/PKG 目录 XML 解析失败：{type(err).__name__}") from err

            heap_start = hdr_size + toc_comp_len
            payload_specs = _find_xar_payloads(root)
            if not payload_specs:
                raise ArchiveError("PKG 安装包内未找到 Payload")

            all_entries: list[ExtEntry] = []
            all_warnings: list[str] = []
            extracted: dict[str, bytes] = {}
            skipped_symlinks = 0
            skipped_unsafe = 0
            remaining_budget = max_bytes

            for payload_name, offset, length, encoding in payload_specs:
                if length > remaining_budget:
                    raise ArchiveError(f"PKG {payload_name} 超过大小上限 {max_bytes} 字节")
                stream.seek(heap_start + offset)
                raw = stream.read(length)
                if len(raw) != length:
                    raise ArchiveError(f"PKG {payload_name} 数据截断")

                if raw.startswith(_PBZX_MAGIC):
                    cpio_data = _decompress_pbzx(raw, max_bytes=remaining_budget)
                elif raw.startswith(b"\x1f\x8b") or "gzip" in encoding:
                    try:
                        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                            cpio_data = _read_bounded(gz, remaining_budget, label=payload_name)
                    except (OSError, EOFError, zlib.error) as err:
                        raise ArchiveError(f"PKG gzip 解压失败：{type(err).__name__}") from err
                elif raw.startswith((b"070701", b"070702")):
                    cpio_data = raw
                else:
                    raise ArchiveError(f"不支持的 PKG Payload 格式：{payload_name}")

                remaining_budget = max(0, remaining_budget - len(cpio_data))
                sub_insp, sub_ext = _parse_cpio_newc(
                    cpio_data, fmt_name="pkg", max_bytes=max_bytes, want_data=want_data
                )
                all_entries.extend(sub_insp.entries)
                all_warnings.extend(sub_insp.warnings)
                extracted.update(sub_ext)
                skipped_symlinks += sub_insp.skipped_symlinks
                skipped_unsafe += sub_insp.skipped_unsafe_paths
    except ArchiveError:
        raise
    except OSError as err:
        _LOGGER.warning("无法读取 PKG 文件 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err

    return (
        ArchiveInspection(
            format="pkg",
            entries=all_entries,
            warnings=list(dict.fromkeys(all_warnings)),
            skipped_symlinks=skipped_symlinks,
            skipped_unsafe_paths=skipped_unsafe,
        ),
        extracted,
    )


# ---------------------------------------------------------------------------
# ASAR (Electron pickle + JSON header + raw slices + .jsc V8 bytecode detection)
# ---------------------------------------------------------------------------


def _inspect_asar_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    entries: list[ExtEntry] = []
    warnings: list[str] = []
    notes: list[str] = []
    v8_bytecode_files: list[str] = []
    extracted: dict[str, bytes] = {}
    skipped_symlinks = 0
    skipped_unsafe = 0

    try:
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            hdr = stream.read(16)
            if len(hdr) < 16:
                raise ArchiveError("ASAR 头部截断")
            p0, header_size, _pickle_size, json_len = struct.unpack("<4I", hdr)
            if p0 != 4 or header_size < 12 or json_len > MAX_HEADER_BYTES:
                raise ArchiveError("ASAR Pickle 头无效或超过上限")
            data_base = 8 + header_size
            if 16 + json_len > file_size or data_base > file_size:
                raise ArchiveError("ASAR 头偏移越界")
            raw_json = stream.read(json_len)
            try:
                meta = json.loads(raw_json.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as err:
                raise ArchiveError(f"ASAR JSON 头解析失败：{type(err).__name__}") from err
            if not isinstance(meta, dict) or not isinstance(meta.get("files"), dict):
                raise ArchiveError("ASAR JSON 缺少 files 目录结构")

            def walk(node: dict[str, Any], prefix: str) -> None:
                nonlocal skipped_symlinks, skipped_unsafe
                for raw_name, info in node.items():
                    if len(entries) >= MAX_ARCHIVE_MEMBERS:
                        return
                    if not isinstance(info, dict):
                        continue
                    rel = f"{prefix}/{raw_name}" if prefix else str(raw_name)
                    if "link" in info:
                        skipped_symlinks += 1
                        continue
                    if "files" in info and isinstance(info["files"], dict):
                        walk(info["files"], rel)
                        continue
                    if info.get("unpacked"):
                        continue
                    safe = sanitize_member_path(rel)
                    if safe is None:
                        skipped_unsafe += 1
                        continue
                    size_val = int(info.get("size", 0))
                    offset_str = info.get("offset")
                    if offset_str is None:
                        continue
                    offset_val = int(offset_str)
                    if size_val < 0 or offset_val < 0 or data_base + offset_val + size_val > file_size:
                        warnings.append(f"ASAR 成员 {safe} 偏移越界，已跳过")
                        continue
                    if size_val > max_bytes:
                        raise ArchiveError(f"ASAR 成员 {safe} 大小超过上限 {max_bytes} 字节")

                    if safe.lower().endswith(".jsc"):
                        v8_bytecode_files.append(safe)

                    stream.seek(data_base + offset_val)
                    if want_data is not None and safe in want_data:
                        data = stream.read(size_val)
                        extracted[safe] = data
                        detected = _sniff_bytes(data, size_val)
                    else:
                        head = stream.read(min(_SNIFF_BYTES, size_val))
                        detected = _sniff_bytes(head, size_val)
                    entries.append(ExtEntry(path=safe, size_bytes=size_val, detected=detected))

            walk(meta["files"], "")
    except ArchiveError:
        raise
    except OSError as err:
        _LOGGER.warning("无法读取 ASAR 文件 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err

    has_v8 = bool(v8_bytecode_files)
    if has_v8:
        notes.append(_V8_BYTECODE_NOTE)
        warnings.append(f"发现 {len(v8_bytecode_files)} 个 .jsc V8 字节码文件，Ghidra 无法反编译")
    if skipped_symlinks:
        warnings.append(f"已跳过 {skipped_symlinks} 个符号链接成员")
    if skipped_unsafe:
        warnings.append(f"已跳过 {skipped_unsafe} 个不安全路径成员")

    return (
        ArchiveInspection(
            format="asar",
            entries=entries,
            warnings=warnings,
            skipped_symlinks=skipped_symlinks,
            skipped_unsafe_paths=skipped_unsafe,
            has_v8_bytecode=has_v8,
            v8_bytecode_files=v8_bytecode_files,
            notes=notes,
        ),
        extracted,
    )


# ---------------------------------------------------------------------------
# PyInstaller CArchive (MEI\x0c\x0b\x0a\x0b\x0e cookie + TOC)
# ---------------------------------------------------------------------------

_PYI_TYPE_NAMES: dict[bytes, str] = {
    b"z": "pyz",
    b"Z": "pyz",
    b"s": "script",
    b"b": "binary",
    b"x": "data",
    b"m": "module",
    b"M": "package",
    b"o": "option",
    b"d": "dependency",
}


def _locate_pyinstaller_cookie(stream: BinaryIO, file_size: int) -> tuple[int, int, int, int]:
    """返回 (pkg_start, toc_pos, toc_len, pyvers)。"""

    tail_start = max(0, file_size - _PYINSTALLER_TAIL_BYTES)
    stream.seek(tail_start)
    tail = stream.read(file_size - tail_start)
    rel = tail.rfind(_PYINSTALLER_COOKIE)
    if rel < 0:
        raise ArchiveError("未找到 PyInstaller MEI cookie")
    cookie_offset = tail_start + rel
    remaining = file_size - cookie_offset
    if remaining < 24:
        raise ArchiveError("PyInstaller cookie 截断")

    _, pkg_len, toc_pos, toc_len, pyvers = struct.unpack_from(">8siiii", tail, rel)
    cookie_size = 88 if remaining >= 88 else 24
    # If remaining is exactly 24, v2.0; if >= 88, check if pkg_start fits
    if cookie_size == 88 and (cookie_offset + 88) - pkg_len < 0:
        cookie_size = 24
    pkg_start = (cookie_offset + cookie_size) - pkg_len
    if pkg_start < 0 or pkg_len <= 0 or toc_pos < 0 or toc_len <= 0:
        raise ArchiveError("PyInstaller CArchive cookie 参数非法")
    if toc_pos + toc_len > pkg_len or toc_len > MAX_HEADER_BYTES:
        raise ArchiveError("PyInstaller TOC 偏移越界或超过上限")
    return pkg_start, toc_pos, toc_len, pyvers


def _inspect_pyinstaller_path(
    path: Path, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    entries: list[ExtEntry] = []
    warnings: list[str] = []
    extracted: dict[str, bytes] = {}
    skipped_unsafe = 0

    try:
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            pkg_start, toc_pos, toc_len, _pyvers = _locate_pyinstaller_cookie(stream, file_size)
            stream.seek(pkg_start + toc_pos)
            toc_bytes = stream.read(toc_len)
            if len(toc_bytes) != toc_len:
                raise ArchiveError("PyInstaller TOC 数据截断")

            pos = 0
            while pos + 18 <= len(toc_bytes):
                if len(entries) >= MAX_ARCHIVE_MEMBERS:
                    warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
                    break
                entry_len, dpos, dlen, ulen, cflag, typecd = struct.unpack_from(
                    ">iiiiBc", toc_bytes, pos
                )
                if entry_len < 18 or pos + entry_len > len(toc_bytes):
                    raise ArchiveError("PyInstaller TOC 项长度非法")
                raw_name = (
                    toc_bytes[pos + 18 : pos + entry_len]
                    .rstrip(b"\x00")
                    .decode("utf-8", errors="replace")
                )
                pos += entry_len

                if typecd == b"o":  # runtime option, not a file
                    continue
                safe = sanitize_member_path(raw_name)
                if safe is None:
                    skipped_unsafe += 1
                    continue
                if dpos < 0 or dlen < 0 or ulen < 0 or pkg_start + dpos + dlen > file_size:
                    warnings.append(f"PyInstaller 成员 {safe} 数据偏移越界，已跳过")
                    continue
                if ulen > max_bytes:
                    raise ArchiveError(
                        f"PyInstaller 成员 {safe} 解压后大小 {ulen} 字节超过上限 {max_bytes} 字节"
                    )

                kind = _PYI_TYPE_NAMES.get(typecd, "file")
                need_full = want_data is not None and safe in want_data
                stream.seek(pkg_start + dpos)
                if cflag == 1:
                    if need_full:
                        comp = stream.read(dlen)
                        try:
                            data = _decompress_zlib_bounded(comp, max_bytes, label=safe)
                        except zlib.error as err:
                            raise ArchiveError(f"PyInstaller 成员 {safe} 解压失败") from err
                        extracted[safe] = data
                        detected = _sniff_bytes(data, len(data))
                    else:
                        comp_head = stream.read(min(dlen, _SNIFF_BYTES * 2))
                        try:
                            head = zlib.decompressobj().decompress(comp_head, _SNIFF_BYTES)
                        except zlib.error:
                            head = b""
                        detected = _sniff_bytes(head, ulen)
                else:
                    if need_full:
                        data = stream.read(dlen)
                        extracted[safe] = data
                        detected = _sniff_bytes(data, len(data))
                    else:
                        head = stream.read(min(dlen, _SNIFF_BYTES))
                        detected = _sniff_bytes(head, ulen or dlen)

                entries.append(
                    ExtEntry(path=safe, size_bytes=ulen or dlen, detected=detected, kind=kind)
                )
    except ArchiveError:
        raise
    except OSError as err:
        _LOGGER.warning("无法读取 PyInstaller 文件 %s：%s", path, err)
        raise ArchiveError(f"无法读取文件：{err.strerror or type(err).__name__}") from err

    if skipped_unsafe:
        warnings.append(f"已跳过 {skipped_unsafe} 个不安全路径成员")

    return (
        ArchiveInspection(
            format="pyinstaller",
            entries=entries,
            warnings=warnings,
            skipped_unsafe_paths=skipped_unsafe,
        ),
        extracted,
    )


# ---------------------------------------------------------------------------
# 7zz CLI wrapper (7z / cab / msi / dmg)
# ---------------------------------------------------------------------------


def _require_7zz() -> str:
    binary = shutil.which("7zz")
    if not binary:
        raise ArchiveError("容器未安装 7zz，无法解包该格式")
    return binary


def _parse_7zz_slt(stdout: str) -> tuple[dict[str, str], list[dict[str, str]]]:
    """解析 `7zz l -slt` 输出为 (archive_header_kv, [entry_kv, ...])。"""

    header: dict[str, str] = {}
    entries: list[dict[str, str]] = []
    in_entries = False
    current: dict[str, str] = {}

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line == "----------":
            in_entries = True
            current = {}
            continue
        if not line:
            if in_entries and current:
                entries.append(current)
                current = {}
            continue
        if " = " in line:
            key, value = line.split(" = ", 1)
            if in_entries:
                current[key.strip()] = value.strip()
            else:
                header[key.strip()] = value.strip()
    if in_entries and current:
        entries.append(current)
    return header, entries


def _7zz_preflight(
    binary: str, path: Path, fmt: str, *, max_bytes: int
) -> tuple[ArchiveInspection, dict[str, str]]:
    """执行 `7zz l -slt -p""` 预检：校验加密、APFS DMG、符号链接、路径穿越与总解压大小。"""

    cmd = [binary, "l", "-slt", '-p""', "--", str(path)]
    # Pass empty password cleanly without literal quotes in argv
    cmd[3] = "-p"
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_7ZZ_PREFLIGHT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise ArchiveError("7zz 预检超时") from err
    except OSError as err:
        raise ArchiveError(f"无法执行 7zz：{type(err).__name__}") from err

    combined = f"{proc.stdout}\n{proc.stderr}"
    lower_combined = combined.lower()
    if "apfs" in lower_combined:
        raise ArchiveError("不支持的 APFS DMG 镜像，请先在 macOS 挂载或转换为 HFS+ 后再分析")
    if "wrong password" in lower_combined or "can not open encrypted archive" in lower_combined:
        raise ArchiveError("压缩包已加密，无法自动解包")

    header, raw_entries = _parse_7zz_slt(proc.stdout)
    archive_type = header.get("Type", "").upper()
    if "APFS" in archive_type:
        raise ArchiveError("不支持的 APFS DMG 镜像，请先在 macOS 挂载或转换为 HFS+ 后再分析")
    if proc.returncode != 0 and not raw_entries:
        raise ArchiveError(f"7zz 无法读取该 {fmt} 压缩包（退出码 {proc.returncode}）")

    entries: list[ExtEntry] = []
    warnings: list[str] = []
    raw_name_map: dict[str, str] = {}
    skipped_symlinks = 0
    skipped_unsafe = 0
    total_uncompressed = 0

    for item in raw_entries:
        if len(entries) >= MAX_ARCHIVE_MEMBERS:
            warnings.append(f"成员数量超过上限 {MAX_ARCHIVE_MEMBERS}，已截断")
            break
        if item.get("Encrypted") == "+":
            raise ArchiveError("压缩包包含加密成员，无法自动解包")
        if item.get("Folder") == "+":
            continue
        mode = item.get("Mode", "")
        attrs = item.get("Attributes", "")
        if (
            "Symbolic Link" in item
            or "Hard Link" in item
            or mode.startswith("l")
            or "L" in attrs.upper()
        ):
            skipped_symlinks += 1
            continue
        raw_path = item.get("Path", "")
        safe = sanitize_member_path(raw_path)
        if safe is None:
            skipped_unsafe += 1
            continue
        try:
            size_val = int(item.get("Size") or 0)
        except ValueError:
            size_val = 0
        if size_val < 0:
            size_val = 0
        total_uncompressed += size_val
        if total_uncompressed > max_bytes:
            raise ArchiveError(
                f"压缩包解压后总大小 {total_uncompressed} 字节超过上限 {max_bytes} 字节"
            )
        raw_name_map[safe] = raw_path
        entries.append(ExtEntry(path=safe, size_bytes=size_val, detected=formats.UNKNOWN))

    if skipped_symlinks:
        warnings.append(f"已跳过 {skipped_symlinks} 个符号链接/硬链接成员")
    if skipped_unsafe:
        warnings.append(f"已跳过 {skipped_unsafe} 个不安全路径成员")

    return (
        ArchiveInspection(
            format=fmt,
            entries=entries,
            warnings=warnings,
            skipped_symlinks=skipped_symlinks,
            skipped_unsafe_paths=skipped_unsafe,
        ),
        raw_name_map,
    )


def _make_fsize_preexec(limit_bytes: int):
    def _set_limits() -> None:
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            target = limit_bytes if hard == resource.RLIM_INFINITY else min(limit_bytes, hard)
            if soft == resource.RLIM_INFINITY or target < soft:
                resource.setrlimit(resource.RLIMIT_FSIZE, (target, hard))
        except (OSError, ValueError):
            pass

    return _set_limits


def _7zz_extract_members(
    binary: str,
    path: Path,
    raw_targets: list[tuple[str, str]],
    *,
    max_bytes: int,
) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    with tempfile.TemporaryDirectory(prefix="ghidra_mcp_7zz_") as tmp:
        tmp_root = Path(tmp).resolve()
        cmd = [
            binary,
            "x",
            "-y",
            "-p",
            f"-o{tmp_root}",
            "--",
            str(path),
            *(raw_name for _, raw_name in raw_targets),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=_7ZZ_EXTRACT_TIMEOUT,
                check=False,
                preexec_fn=_make_fsize_preexec(max_bytes),
            )
        except subprocess.TimeoutExpired as err:
            raise ArchiveError("7zz 解包超时") from err
        except OSError as err:
            raise ArchiveError(f"无法执行 7zz 解包：{type(err).__name__}") from err

        if proc.returncode != 0:
            raise ArchiveError(f"7zz 解包失败（退出码 {proc.returncode}）")

        total_read = 0
        for safe, raw_name in raw_targets:
            candidate = tmp_root / raw_name
            if not candidate.exists() and not candidate.is_symlink():
                candidate = tmp_root / safe
            if candidate.is_symlink():
                raise ArchiveError(f"拒绝提取符号链接成员：{safe}")
            if not candidate.exists():
                raise ArchiveError(f"7zz 未能提取目标成员：{safe}")
            resolved = candidate.resolve()
            if not resolved.is_relative_to(tmp_root):
                raise ArchiveError(f"检测到路径穿越，已拒绝成员：{safe}")
            st = resolved.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ArchiveError(f"成员不是普通文件，已拒绝：{safe}")
            if st.st_nlink > 1:
                raise ArchiveError(f"拒绝提取硬链接成员：{safe}")
            if total_read + st.st_size > max_bytes:
                raise ArchiveError(f"提取内容总大小超过上限 {max_bytes} 字节")
            data = resolved.read_bytes()
            total_read += len(data)
            extracted[safe] = data
    return extracted


def _inspect_7zz_path(
    path: Path, fmt: str, *, max_bytes: int, want_data: set[str] | None = None
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    binary = _require_7zz()
    inspection, raw_map = _7zz_preflight(binary, path, fmt, max_bytes=max_bytes)
    if not want_data:
        return inspection, {}
    targets: list[tuple[str, str]] = []
    for safe in want_data:
        if safe in raw_map:
            targets.append((safe, raw_map[safe]))
    if not targets:
        return inspection, {}
    extracted = _7zz_extract_members(binary, path, targets, max_bytes=max_bytes)
    return inspection, extracted


# ---------------------------------------------------------------------------
# Public dispatch & FileStore integration
# ---------------------------------------------------------------------------


def _dispatch(
    path: Path,
    fmt: str | None,
    *,
    max_bytes: int,
    want_data: set[str] | None = None,
) -> tuple[ArchiveInspection, dict[str, bytes]]:
    resolved_fmt = fmt or formats.detect_path(path).format
    if resolved_fmt == "tar":
        return _inspect_tar_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt == "deb":
        return _inspect_deb_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt == "rpm":
        return _inspect_rpm_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt == "pkg":
        return _inspect_pkg_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt == "asar":
        return _inspect_asar_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt == "pyinstaller":
        return _inspect_pyinstaller_path(path, max_bytes=max_bytes, want_data=want_data)
    if resolved_fmt in _7ZZ_FORMATS:
        return _inspect_7zz_path(path, resolved_fmt, max_bytes=max_bytes, want_data=want_data)
    raise ArchiveError(f"不支持的扩展归档格式：{resolved_fmt}")


def inspect_archive(
    path: Path,
    fmt: str | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, object]:
    """检查扩展归档并返回结构化摘要（含成员列表、警告、ASAR `.jsc` 提示等）。"""

    inspection, _ = _dispatch(path, fmt, max_bytes=max_bytes, want_data=None)
    return inspection.to_json()


def list_entries(
    path: Path,
    fmt: str | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[ExtEntry]:
    inspection, _ = _dispatch(path, fmt, max_bytes=max_bytes, want_data=None)
    return inspection.entries


def read_entry_bytes(
    path: Path,
    member: str,
    fmt: str | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    safe = validate_requested_path(member)
    inspection, extracted = _dispatch(path, fmt, max_bytes=max_bytes, want_data={safe})
    if safe not in extracted:
        names = [item.path for item in inspection.entries]
        close = close_members(safe, names)
        raise ArchiveError(
            f"归档内没有该成员：{safe}；相近的成员：{', '.join(close) or '无'}"
        )
    return extracted[safe]


def loadable_members(
    path: Path,
    fmt: str,
    *,
    contains: str | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[ArchiveMember]:
    needle = None if contains is None else contains.lower()
    entries = list_entries(path, fmt, max_bytes=max_bytes)
    found: list[ArchiveMember] = []
    for entry in entries:
        if needle is not None and needle not in entry.path.lower():
            continue
        if fmt in _7ZZ_FORMATS or entry.detected.format in _LISTED:
            found.append(ArchiveMember(entry.path, entry.size_bytes, entry.detected))
    return found


def extract(
    store: FileStore,
    parent: StoredFile,
    members: list[str],
    *,
    max_bytes: int,
) -> list[Extracted]:
    """提取扩展归档中的指定成员到 FileStore；具备幂等性与失败回滚。"""

    if not 1 <= len(members) <= MAX_EXTRACT_PATHS:
        raise ArchiveError(f"paths 必须包含 1 到 {MAX_EXTRACT_PATHS} 个路径")

    wanted = [validate_requested_path(item) for item in dict.fromkeys(members)]
    blob = store.blob_path(parent.file_id)
    fmt = parent.format.format
    created: list[StoredFile] = []

    with store.extract_lock:
        try:
            plan: list[tuple[str, StoredFile | None]] = [
                (member, store.find_extracted(parent.file_id, member)) for member in wanted
            ]
            fresh_names = {member for member, done in plan if done is None}
            extracted_data: dict[str, bytes] = {}
            if fresh_names:
                inspection, extracted_data = _dispatch(
                    blob, fmt, max_bytes=max_bytes, want_data=fresh_names
                )
                all_names = [entry.path for entry in inspection.entries]
                for member in fresh_names:
                    if member not in extracted_data:
                        close = close_members(member, all_names)
                        raise ArchiveError(
                            f"压缩包内没有该成员：{member}；相近的成员：{', '.join(close) or '无'}；"
                            "用 file_inspect 列出可加载成员"
                        )
                if sum(len(extracted_data[m]) for m in fresh_names) > max_bytes:
                    raise ArchiveError(f"所选成员解压后总大小超过上限 {max_bytes} 字节")

            results: list[Extracted] = []
            for member, done in plan:
                if done is not None:
                    results.append(Extracted(done, True))
                    continue
                payload = extracted_data[member]
                stored = store.add_export(
                    extracted_name(member),
                    lambda stream, data=payload: stream.write(data),
                    kind="extracted",
                    parent_file_id=parent.file_id,
                    member=member,
                )
                created.append(stored)
                results.append(Extracted(stored, False))
        except BaseException:
            for stored in created:
                store.delete(stored.file_id)
            raise
    return results
