"""zip 家族压缩包（IPA、APK、AAR、JAR、普通 zip）：列出可加载成员，并把成员提取为存储文件。

纯 Python，不依赖 JVM；成员只按需流式读取开头若干字节。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import difflib
import logging
import lzma
from pathlib import Path, PurePosixPath
import re
import struct
from typing import Any
import zipfile
import zlib

from . import formats
from .files import FileStore, StoredFile, sanitize_name

_LOGGER = logging.getLogger(__name__)

MAX_ZIP_MEMBERS = formats.MAX_ZIP_MEMBERS
MAX_ZIP_DIRECTORY_BYTES = formats.MAX_ZIP_DIRECTORY_BYTES

# 读一个成员时 zipfile 可能抛出的全部异常：本地头损坏、解压流损坏（zlib/lzma）、流提前结束、
# 加密或不支持的压缩方式、本地头里的文件名不是合法 UTF-8。一个坏成员不能让整个调用失败。
MEMBER_READ_ERRORS: tuple[type[Exception], ...] = (
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
    EOFError,
    NotImplementedError,
    RuntimeError,
    OSError,
    UnicodeDecodeError,
)
MAX_EXTRACT_PATHS = 32
_COPY_CHUNK = 1024 * 1024
_ALLOWED_COMPRESS_TYPES = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_MIN_SNIFF_BYTES = 4
_BUNDLE_SUFFIXES = (".app", ".appex", ".framework")
_NATIVE_LIBRARY = re.compile(r"lib/([^/]+)/[^/]+\.so")
_BUNDLE_LIBRARY = re.compile(r"[^/]+/lib/([^/]+)/[^/]+\.so")  # AAB：<模块>/lib/<abi>/*.so
_NESTED_APK = re.compile(r"(?:[^/]+/)?[^/]+\.apk")
# 拆分 APK 的文件名里带 ABI：config.arm64_v8a.apk、split_config.x86_64.apk、splits/base-armeabi_v7a.apk
_ABI_IN_NAME = re.compile(
    r"(?<![a-z0-9])(arm64_v8a|armeabi_v7a|x86_64|x86|armeabi|mips64|mips)(?![a-z0-9])"
)
_ABI_NAMES = {"arm64_v8a": "arm64-v8a", "armeabi_v7a": "armeabi-v7a"}  # 其余与 Android 的写法相同
MAX_NESTED_APKS = 256
# 列表里除了可直接加载的二进制，也给出嵌套压缩包（AAR 里的 classes.jar、拆分 APK），先提取再查看。
_LISTED = formats.LOADABLE | {"zip"}


class ArchiveError(ValueError):
    """输入不是可解析的 zip 压缩包、成员不存在，或超出资源上限。"""


@dataclass(frozen=True, slots=True)
class ArchiveMember:
    path: str
    size_bytes: int
    format: formats.DetectedFormat

    def to_json(self) -> dict[str, object]:
        return {"path": self.path, "size_bytes": self.size_bytes, "format": self.format.to_json()}


def open_zip(path: Path) -> zipfile.ZipFile:
    if formats.zip_directory_too_large(path):
        raise ArchiveError(
            f"压缩包成员数超过上限 {MAX_ZIP_MEMBERS}，或中央目录超过 {MAX_ZIP_DIRECTORY_BYTES} 字节"
        )
    try:
        archive = zipfile.ZipFile(path)
    except OSError as error:
        # The OSError text names the stored file's host path: log it, return only the reason.
        _LOGGER.warning("无法读取压缩包 %s：%s", path, error)
        raise ArchiveError(f"无法读取文件：{error.strerror or type(error).__name__}") from error
    except (
        zipfile.BadZipFile,
        ValueError,
        EOFError,
        NotImplementedError,
        RuntimeError,
        struct.error,
    ) as error:
        raise ArchiveError("文件不是有效的 zip 压缩包（IPA、APK、AAR、JAR 都是 zip）") from error
    return archive


def open_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo | str) -> Any:
    """只允许打开 STORED / DEFLATED 成员，防止非 deflate 解压器绕过读取上限。"""

    member = archive.getinfo(info) if isinstance(info, str) else info
    if member.compress_type not in _ALLOWED_COMPRESS_TYPES:
        raise ArchiveError(
            f"不支持的压缩方式（{member.compress_type}）：{member.filename}"
        )
    return archive.open(member)


def read_member(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """读取成员的全部内容；声明大小或实际内容超过 `limit`、或无法解压时抛 ArchiveError。"""

    info = archive.getinfo(name)
    if info.file_size > limit:
        raise ArchiveError(f"{name} 解压后 {info.file_size} 字节，超过读取上限 {limit}")
    try:
        with open_member(archive, info) as stream:
            data = stream.read(limit + 1)
    except MEMBER_READ_ERRORS as error:
        raise ArchiveError(f"无法读取 {name}：{type(error).__name__}") from error
    if len(data) > limit:
        raise ArchiveError(f"{name} 实际内容超过读取上限 {limit}")
    return data


def enclosing_bundle(path: str) -> tuple[str, str] | None:
    """文件所在的最近 .app/.appex/.framework 目录及其后缀；`(目录, 后缀)`。"""

    parts = PurePosixPath(path).parts[:-1]
    for index in range(len(parts) - 1, 0, -1):
        if parts[index].endswith(_BUNDLE_SUFFIXES):
            return "/".join(parts[: index + 1]), PurePosixPath(parts[index]).suffix
    return None


def sniff(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> formats.DetectedFormat:
    """按成员开头的魔数识别；读不了的成员视为 unknown。"""

    if info.is_dir() or info.file_size < _MIN_SNIFF_BYTES:
        return formats.UNKNOWN
    try:
        with open_member(archive, info) as stream:
            head = stream.read(formats.MEMBER_HEAD_BYTES)
    except (ArchiveError, *MEMBER_READ_ERRORS):
        return formats.UNKNOWN
    return formats.detect_bytes(head, info.file_size)


def loadable_members(path: Path, contains: str | None) -> list[ArchiveMember]:
    """成员名含 `contains`（不区分大小写）且看起来可加载的成员，按压缩包内顺序。"""

    detected_archive = formats.detect_path(path)
    if detected_archive.format in formats.EXTENDED_ARCHIVES:
        from . import ext_archives

        return ext_archives.loadable_members(path, detected_archive.format, contains=contains)

    needle = None if contains is None else contains.lower()
    found: list[ArchiveMember] = []
    with open_zip(path) as archive:
        for info in archive.infolist():
            if needle is not None and needle not in info.filename.lower():
                continue
            detected = sniff(archive, info)
            if detected.format in _LISTED:
                found.append(ArchiveMember(info.filename, info.file_size, detected))
    return found


def copy_member(archive: zipfile.ZipFile, name: str, destination: Path, limit: int) -> None:
    """把成员解压到 destination；声明大小或实际内容超过 limit、或无法解压时抛 ArchiveError。"""

    info = archive.getinfo(name)
    if info.file_size > limit:
        raise ArchiveError(f"{name} 解压后 {info.file_size} 字节，超过上限 {limit}")
    written = 0
    try:
        with open_member(archive, info) as source, destination.open("wb") as target:
            while chunk := source.read(1024 * 1024):
                written += len(chunk)
                if written > limit:
                    raise ArchiveError(f"{name} 实际内容超过上限 {limit}")
                target.write(chunk)
    except MEMBER_READ_ERRORS as error:
        raise ArchiveError(f"无法读取 {name}：{type(error).__name__}") from error


def nested_apks(path: Path) -> dict[str, object]:
    """APK 合集里的 .apk 成员：路径、大小与文件名里的 ABI（base 与语言、密度拆分为 None）。"""

    found: list[dict[str, object]] = []
    total = 0
    with open_zip(path) as archive:
        for info in archive.infolist():
            if info.is_dir() or not _NESTED_APK.fullmatch(info.filename):
                continue
            total += 1
            if len(found) < MAX_NESTED_APKS:
                abi = _ABI_IN_NAME.search(info.filename.lower().replace("-", "_"))
                found.append(
                    {
                        "member": info.filename,
                        "size_bytes": info.file_size,
                        "abi": None if abi is None else _ABI_NAMES.get(abi.group(1), abi.group(1)),
                    }
                )
    return {"apks": found, "total": total, "truncated": total > len(found)}


def native_libraries(path: Path, bundle: bool = False) -> dict[str, list[str]]:
    """APK/AAR 的 `lib/<abi>/*.so`，或 AAB 各模块的 `<模块>/lib/<abi>/*.so`，按 ABI 分组。"""

    pattern = _BUNDLE_LIBRARY if bundle else _NATIVE_LIBRARY
    grouped: dict[str, list[str]] = {}
    with open_zip(path) as archive:
        for name in archive.namelist():
            match = pattern.fullmatch(name)
            if match is not None:
                grouped.setdefault(match.group(1), []).append(name)
    return grouped


def close_members(member: str, names: list[str]) -> list[str]:
    """与 member 同名或相近的成员路径，最多 5 个。"""

    basename = PurePosixPath(member).name
    same_name = [name for name in names if PurePosixPath(name).name == basename][:5]
    return same_name or difflib.get_close_matches(member, names, n=5, cutoff=0.5)


def extracted_name(member: str) -> str:
    """提取文件的名称：所在 bundle 或上级目录名加成员文件名，如 `Kit.framework_Kit`、`arm64-v8a_libx.so`。"""

    enclosing = enclosing_bundle(member)
    path = PurePosixPath(member)
    owner = PurePosixPath(enclosing[0]).name if enclosing else path.parent.name
    return sanitize_name(f"{owner}_{path.name}" if owner else path.name)


@dataclass(frozen=True, slots=True)
class Extracted:
    stored: StoredFile
    reused: bool

    def to_json(self) -> dict[str, object]:
        return {
            "path": self.stored.member,
            "file_id": self.stored.file_id,
            "name": self.stored.name,
            "size_bytes": self.stored.size_bytes,
            "sha256": self.stored.sha256,
            "format": self.stored.format.to_json(),
            "reused": self.reused,
        }


def extract(
    store: FileStore, parent: StoredFile, members: list[str], *, max_bytes: int
) -> list[Extracted]:
    """把成员复制为 extracted 存储文件，记录 parent_file_id 与 member；幂等。

    同一压缩包的同一成员已提取过时返回那个文件（reused=True）。本次新写入的文件在任何成员失败时回收。
    """

    if not 1 <= len(members) <= MAX_EXTRACT_PATHS:
        raise ArchiveError(f"paths 必须包含 1 到 {MAX_EXTRACT_PATHS} 个路径")
    if not parent.format.archive:
        kind = parent.format.format
        raise ArchiveError(f"该文件不是 zip 压缩包（识别为 {kind}），没有可提取的成员")
    if parent.format.format in formats.EXTENDED_ARCHIVES:
        from . import ext_archives

        return ext_archives.extract(store, parent, members, max_bytes=max_bytes)
    blob = store.blob_path(parent.file_id)
    wanted = list(dict.fromkeys(members))
    created: list[StoredFile] = []
    with store.extract_lock:
        try:
            with open_zip(blob) as archive:
                names = archive.namelist()
                present = set(names)
                plan: list[tuple[str, StoredFile | None]] = []
                for member in wanted:
                    if member not in present or member.endswith("/"):
                        close = close_members(member, names)
                        raise ArchiveError(
                            f"压缩包内没有该成员：{member}；相近的成员：{', '.join(close) or '无'}；"
                            "用 files(action='inspect') 列出可加载成员"
                        )
                    plan.append((member, store.find_extracted(parent.file_id, member)))
                fresh = [archive.getinfo(member) for member, done in plan if done is None]
                if sum(info.file_size for info in fresh) > max_bytes:
                    raise ArchiveError(f"所选成员解压后总大小超过上限 {max_bytes} 字节")
                results: list[Extracted] = []
                for member, done in plan:
                    if done is not None:
                        results.append(Extracted(done, True))
                        continue
                    stored = store.add_export(
                        extracted_name(member),
                        _copier(archive, archive.getinfo(member)),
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


def _copier(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> Callable[[Any], None]:
    def copy(stream: Any) -> None:
        written = 0
        try:
            with open_member(archive, info) as source:
                while chunk := source.read(_COPY_CHUNK):
                    written += len(chunk)
                    if written > info.file_size:
                        raise ArchiveError(
                            f"{info.filename} 的实际内容超过声明大小 {info.file_size}"
                        )
                    stream.write(chunk)
        except MEMBER_READ_ERRORS as error:
            raise ArchiveError(f"无法读取 {info.filename}：{type(error).__name__}") from error
        if written != info.file_size:
            raise ArchiveError(f"{info.filename} 的实际内容短于声明大小")

    return copy
