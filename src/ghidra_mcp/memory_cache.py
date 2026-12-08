"""零堆内存 mmap 内存块镜像缓存引擎。

将程序已初始化内存块持久化到 ``<project>.mcp_mem.bin`` 并通过只读 ``mmap`` 映射，
Python 匿名堆占用近似 0 MB，由 Linux OS Page Cache 自动管理热点与换出，彻底杜绝
超大型二进制下的 cgroup OOM，同时支持重启零重建复用与 ``memory_patch`` 原地 ``pwrite`` 更新。
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import mmap
import os
from pathlib import Path
import threading
from time import monotonic
from typing import Any

_LOGGER = logging.getLogger(__name__)
_SCHEMA_VERSION = 1
_READ_CHUNK_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class MappedBlockMeta:
    start_text: str
    size: int
    file_offset: int


class MemoryMirror:
    """单个程序的只读 mmap 内存镜像句柄。"""

    def __init__(
        self,
        bin_path: Path,
        meta_path: Path,
        blocks: tuple[MappedBlockMeta, ...],
        total_bytes: int,
    ) -> None:
        self.bin_path = bin_path
        self.meta_path = meta_path
        self.blocks = blocks
        self.total_bytes = total_bytes
        self._lock = threading.Lock()
        self._file = bin_path.open("rb")
        self._mmap: mmap.mmap | None = (
            mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ) if total_bytes > 0 else None
        )
        self._closed = False

    @property
    def mapping(self) -> mmap.mmap | None:
        return self._mmap

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._mmap is not None:
                try:
                    self._mmap.close()
                except Exception:
                    pass
                self._mmap = None
            try:
                self._file.close()
            except Exception:
                pass


def _meta_path_for(bin_path: Path) -> Path:
    return Path(str(bin_path).removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")


def _load_valid_meta(
    bin_path: Path, expected_blocks: list[tuple[str, int]]
) -> tuple[tuple[MappedBlockMeta, ...], int] | None:
    meta_path = _meta_path_for(bin_path)
    if not bin_path.is_file() or not meta_path.is_file():
        return None
    try:
        payload = json.loads(meta_path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != _SCHEMA_VERSION:
            return None
        raw_blocks = payload.get("blocks", [])
        if len(raw_blocks) != len(expected_blocks):
            return None
        parsed: list[MappedBlockMeta] = []
        for item, (exp_start, exp_size) in zip(raw_blocks, expected_blocks, strict=True):
            if item.get("start") != exp_start or int(item.get("size", -1)) != exp_size:
                return None
            parsed.append(
                MappedBlockMeta(
                    start_text=exp_start,
                    size=exp_size,
                    file_offset=int(item["file_offset"]),
                )
            )
        total_bytes = int(payload["total_bytes"])
        if bin_path.stat().st_size != total_bytes:
            return None
        return tuple(parsed), total_bytes
    except Exception:
        return None


def build_or_open_memory_mirror(
    bin_path: Path,
    api: Any,
    blocks: list[Any],
    unsigned_bytes_fn: Any,
    *,
    disk_budget: Any | None = None,
) -> MemoryMirror:
    """打开已有持久化 mmap 镜像，或流式构建后原子落盘并打开。"""

    expected = [(str(blk.getStart()), int(blk.getSize())) for blk in blocks]
    meta_path = _meta_path_for(bin_path)

    existing = _load_valid_meta(bin_path, expected)
    if existing is not None:
        parsed_blocks, total_bytes = existing
        if disk_budget is not None:
            disk_budget.touch(bin_path)
        return MemoryMirror(bin_path, meta_path, parsed_blocks, total_bytes)

    t0 = monotonic()
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_bin = bin_path.with_name(f"{bin_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    tmp_meta = meta_path.with_name(f"{meta_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    meta_records: list[dict[str, object]] = []
    parsed_blocks_list: list[MappedBlockMeta] = []
    file_offset = 0
    try:
        with tmp_bin.open("wb") as handle:
            for blk in blocks:
                blk_start = blk.getStart()
                blk_size = int(blk.getSize())
                start_text = str(blk_start)
                meta_records.append(
                    {"start": start_text, "size": blk_size, "file_offset": file_offset}
                )
                parsed_blocks_list.append(
                    MappedBlockMeta(start_text=start_text, size=blk_size, file_offset=file_offset)
                )
                pos = 0
                while pos < blk_size:
                    step = min(_READ_CHUNK_BYTES, blk_size - pos)
                    chunk = unsigned_bytes_fn(api.getBytes(blk_start.add(pos), step))
                    handle.write(chunk)
                    pos += step
                file_offset += blk_size
        tmp_meta.write_text(
            json.dumps(
                {
                    "schema_version": _SCHEMA_VERSION,
                    "total_bytes": file_offset,
                    "blocks": meta_records,
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        os.replace(tmp_bin, bin_path)
        os.replace(tmp_meta, meta_path)
        if disk_budget is not None:
            disk_budget.touch(bin_path)
            disk_budget.enforce(protected=(bin_path,))
        _LOGGER.info(
            "构建持久化 mmap 内存镜像完成：%s (%.1f MB, %.2fs)",
            bin_path.name,
            file_offset / (1024 * 1024),
            monotonic() - t0,
        )
        return MemoryMirror(bin_path, meta_path, tuple(parsed_blocks_list), file_offset)
    finally:
        for leftover in (tmp_bin, tmp_meta):
            if leftover.exists():
                try:
                    leftover.unlink()
                except OSError:
                    pass


def patch_memory_mirror(
    bin_path: Path,
    block_start_text: str,
    offset_in_block: int,
    data: bytes,
) -> bool:
    """在持久化 mmap 镜像上原地 pwrite 补丁字节，避免因单次补丁重建整份数 GB 镜像。"""

    meta_path = _meta_path_for(bin_path)
    if not bin_path.is_file() or not meta_path.is_file():
        return False
    try:
        payload = json.loads(meta_path.read_text(encoding="utf-8"))
        for item in payload.get("blocks", []):
            if item.get("start") == block_start_text:
                blk_size = int(item["size"])
                if offset_in_block < 0 or offset_in_block + len(data) > blk_size:
                    return False
                target_offset = int(item["file_offset"]) + offset_in_block
                fd = os.open(bin_path, os.O_RDWR)
                try:
                    written = os.pwrite(fd, data, target_offset)
                finally:
                    os.close(fd)
                return written == len(data)
    except Exception:
        _LOGGER.warning("原地更新 mmap 内存镜像失败，将退回重建", exc_info=True)
    return False


def remove_memory_mirror_files(bin_path: Path) -> None:
    for candidate in (bin_path, _meta_path_for(bin_path)):
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
