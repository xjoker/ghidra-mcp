"""dyld_shared_cache 解析：纯 Python，不依赖 JVM；只读头部、子缓存条目与镜像表。"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import mmap
from pathlib import Path
import struct
from uuid import UUID

from . import macho

_LOGGER = logging.getLogger(__name__)

_MAGIC_PREFIX = b"dyld_v1"
_HEADER_READ = 0x400
_MAX_SUBCACHES = 4096
_MAX_IMAGES = 200_000
_IMAGE_INFO = struct.Struct("<QQQII")
_SUBCACHE_V1 = 24
_SUBCACHE_V2 = 56
_SYMBOLS_SUFFIX = ".symbols"

# dyld_cache_header 字段偏移（不同系统版本的头部长度不同，缺失字段按未提供处理）。
_OFF_MAPPING = 0x10
_OFF_IMAGES_OLD = 0x18
_OFF_UUID = 0x58
_OFF_PLATFORM = 0xD8
_OFF_OS_VERSION = 0x16C
_OFF_SUBCACHE_ARRAY = 0x188
_OFF_SYMBOL_UUID = 0x190
_OFF_IMAGES = 0x1C0


class DyldError(ValueError):
    """输入不是可解析的 dyld_shared_cache。"""


@dataclass(frozen=True, slots=True)
class Subcache:
    suffix: str
    uuid: str


@dataclass(frozen=True, slots=True)
class DyldCacheInfo:
    magic: str
    arch: str
    uuid: str
    platform: str | None
    os_version: str | None
    subcaches: tuple[Subcache, ...]
    images_offset: int
    image_count: int

    def to_json(self, *, base_name: str, missing: list[str]) -> dict[str, object]:
        return {
            "magic": self.magic,
            "arch": self.arch,
            "uuid": self.uuid,
            "platform": self.platform,
            "os_version": self.os_version,
            "image_count": self.image_count,
            "expected_subcaches": [
                {"suffix": item.suffix, "file_name": base_name + item.suffix, "uuid": item.uuid}
                for item in self.subcaches
            ],
            "missing_subcaches": missing,
        }


def _uuid(raw: bytes) -> str:
    return str(UUID(bytes=raw)).upper()


def _read_prefix(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as stream:
            return stream.read(size)
    except OSError as error:
        # The OSError text names the stored file's host path: log it, return only the reason.
        _LOGGER.warning("无法读取 dyld_shared_cache 文件 %s：%s", path, error)
        raise DyldError(f"无法读取文件：{error.strerror or type(error).__name__}") from error


def is_dyld_cache(path: Path) -> bool:
    return _read_prefix(path, len(_MAGIC_PREFIX)) == _MAGIC_PREFIX


def parse_cache(path: Path) -> DyldCacheInfo:
    head = _read_prefix(path, _HEADER_READ)
    if len(head) < _OFF_UUID + 16 or not head.startswith(_MAGIC_PREFIX):
        raise DyldError("文件不是 dyld_shared_cache（缺少 dyld_v1 魔数）")
    magic = head[:16].split(b"\0")[0].decode("ascii", errors="replace").rstrip()
    (header_size,) = struct.unpack_from("<I", head, _OFF_MAPPING)
    header_size = min(header_size, len(head))

    def read(fmt: str, offset: int) -> int | None:
        size = struct.calcsize(fmt)
        return struct.unpack_from(fmt, head, offset)[0] if offset + size <= header_size else None

    if read("<I", _OFF_IMAGES):
        images_offset, image_count = read("<I", _OFF_IMAGES), read("<I", _OFF_IMAGES + 4) or 0
    else:
        images_offset, image_count = (
            read("<I", _OFF_IMAGES_OLD) or 0,
            read("<I", _OFF_IMAGES_OLD + 4) or 0,
        )
    if image_count > _MAX_IMAGES:
        raise DyldError("dyld_shared_cache 头部的镜像数量异常")
    platform = read("<I", _OFF_PLATFORM)
    os_version = read("<I", _OFF_OS_VERSION)
    subcaches = _read_subcaches(path, head, header_size)
    return DyldCacheInfo(
        magic=magic,
        arch=magic.removeprefix("dyld_v1").strip(),
        uuid=_uuid(head[_OFF_UUID : _OFF_UUID + 16]),
        platform=None if not platform else macho.platform_name(platform),
        os_version=None if not os_version else macho.format_version(os_version),
        subcaches=subcaches,
        images_offset=images_offset,
        image_count=image_count,
    )


def _read_subcaches(path: Path, head: bytes, header_size: int) -> tuple[Subcache, ...]:
    entries: list[Subcache] = []
    if _OFF_SUBCACHE_ARRAY + 8 <= header_size:
        offset, count = struct.unpack_from("<II", head, _OFF_SUBCACHE_ARRAY)
        if count > _MAX_SUBCACHES:
            raise DyldError("dyld_shared_cache 头部的子缓存数量异常")
        if count and offset:
            with path.open("rb") as stream:
                stream.seek(offset)
                first = stream.read(_SUBCACHE_V2)
                stride = _SUBCACHE_V2 if len(first) == _SUBCACHE_V2 and first[24:25] == b"." else 0
                stride = stride or _SUBCACHE_V1
                stream.seek(offset)
                raw = stream.read(stride * count)
            if len(raw) != stride * count:
                raise DyldError("子缓存条目表超出文件末尾")
            for index in range(count):
                entry = raw[index * stride : (index + 1) * stride]
                suffix = (
                    entry[24:56].split(b"\0")[0].decode("ascii", errors="replace")
                    if stride == _SUBCACHE_V2
                    else f".{index + 1}"
                )
                entries.append(Subcache(suffix=suffix, uuid=_uuid(entry[:16])))
    if _OFF_SYMBOL_UUID + 16 <= header_size:
        symbols = head[_OFF_SYMBOL_UUID : _OFF_SYMBOL_UUID + 16]
        if any(symbols):
            entries.append(Subcache(suffix=_SYMBOLS_SUFFIX, uuid=_uuid(symbols)))
    return tuple(entries)


def header_uuid(path: Path) -> str | None:
    """文件头部的 UUID；不是 dyld 缓存时返回 None。"""

    head = _read_prefix(path, _OFF_UUID + 16)
    if len(head) < _OFF_UUID + 16 or not head.startswith(_MAGIC_PREFIX):
        return None
    return _uuid(head[_OFF_UUID : _OFF_UUID + 16])


def images(
    path: Path,
    info: DyldCacheInfo,
    offset: int = 0,
    limit: int | None = None,
) -> list[tuple[str, int]]:
    """镜像表：(安装路径, 地址)，保持缓存内顺序；支持 offset/limit 懒分页。"""

    if offset < 0:
        raise ValueError("offset must be non-negative")
    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    if not info.image_count or offset >= info.image_count or limit == 0:
        return []
    size = info.image_count * _IMAGE_INFO.size
    end_index = info.image_count if limit is None else min(info.image_count, offset + limit)
    result: list[tuple[str, int]] = []
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        if info.images_offset + size > len(view):
            raise DyldError("镜像表超出文件末尾")
        for index in range(offset, end_index):
            address, _, _, path_offset, _ = _IMAGE_INFO.unpack_from(
                view, info.images_offset + index * _IMAGE_INFO.size
            )
            end = view.find(b"\0", path_offset, min(len(view), path_offset + 4096))
            if path_offset >= len(view) or end < 0:
                raise DyldError("镜像路径超出文件末尾")
            result.append((view[path_offset:end].decode("utf-8", errors="replace"), address))
    return result


def missing_subcaches(directory: Path, base_name: str, info: DyldCacheInfo) -> list[str]:
    """base 文件旁缺失（含悬空链接）的子缓存文件名。"""

    return [
        base_name + item.suffix
        for item in info.subcaches
        if not (directory / (base_name + item.suffix)).exists()
    ]


def subcache_suffix(base_name: str, base: DyldCacheInfo, name: str, candidate: Path) -> str:
    """校验 candidate 是 base 的子缓存并返回其后缀；否则抛 DyldError。"""

    suffix = name.removeprefix(base_name) if name.startswith(base_name) else None
    entry = next((item for item in base.subcaches if item.suffix == suffix), None)
    if entry is None:
        expected = ", ".join(item.suffix for item in base.subcaches[:3]) or "无"
        raise DyldError(
            f"{name} 不是 {base_name} 的子缓存：文件名必须是基础文件名加头部列出的后缀（如 {expected}）"
        )
    if header_uuid(candidate) != entry.uuid:
        raise DyldError(f"{name} 的 UUID 与基础缓存头部为后缀 {entry.suffix} 登记的不一致")
    return entry.suffix
