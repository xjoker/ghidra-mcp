"""零堆内存 mmap 内存块镜像缓存引擎。

将程序已初始化内存块持久化到 ``<project>.mcp_mem.bin`` 并通过只读 ``mmap`` 映射，
Python 匿名堆占用近似 0 MB，由 Linux OS Page Cache 自动管理热点与换出，彻底杜绝
超大型二进制下的 cgroup OOM，同时支持重启零重建复用与 ``memory_patch`` 原地 ``pwrite`` 更新。
"""

from __future__ import annotations

from array import array
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
import json
import logging
import mmap
import os
from pathlib import Path
import re
import struct
import sys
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
    space_name: str = ""


@dataclass(frozen=True, slots=True)
class BytePattern:
    """编译后的字节搜索模式，支持精确字节与 ``??`` 通配符。"""

    length: int
    exact: bytes | None
    anchor: bytes
    anchor_offset: int
    checks: tuple[tuple[int, int], ...]


def compile_hex_pattern(hex_pattern: str) -> BytePattern:
    """将十六进制模式串编译为 ``BytePattern``（支持 ``??`` 字节通配符）。"""

    if "?" not in hex_pattern:
        exact = bytes.fromhex(hex_pattern)
        if not exact or len(exact) > 4096:
            raise ValueError("pattern_length")
        return BytePattern(
            length=len(exact),
            exact=exact,
            anchor=exact,
            anchor_offset=0,
            checks=(),
        )

    tokens: list[int | None] = []
    for chunk in hex_pattern.split():
        if len(chunk) % 2 != 0:
            raise ValueError("odd_hex")
        for i in range(0, len(chunk), 2):
            pair = chunk[i : i + 2]
            if pair == "??":
                tokens.append(None)
            elif "?" in pair:
                raise ValueError("partial_wildcard")
            else:
                tokens.append(bytes.fromhex(pair)[0])

    if not tokens or len(tokens) > 4096:
        raise ValueError("pattern_length")

    best_start = 0
    best_len = 0
    run_start = -1
    for idx, val in enumerate(tokens):
        if val is not None:
            if run_start < 0:
                run_start = idx
            run_len = idx - run_start + 1
            if run_len > best_len:
                best_start = run_start
                best_len = run_len
        else:
            run_start = -1

    if best_len == 0:
        raise ValueError("all_wildcards")

    anchor = bytes(tokens[best_start : best_start + best_len])  # type: ignore[arg-type]
    checks = tuple(
        (idx, val)
        for idx, val in enumerate(tokens)
        if val is not None and not (best_start <= idx < best_start + best_len)
    )
    return BytePattern(
        length=len(tokens),
        exact=None,
        anchor=anchor,
        anchor_offset=best_start,
        checks=checks,
    )


def find_byte_pattern(
    buf: bytes | mmap.mmap,
    compiled: BytePattern,
    start: int,
    end: int,
) -> int:
    """在 ``buf[start:end]`` 内查找 ``compiled`` 的首次出现位置，未找到返回 -1。"""

    if compiled.exact is not None:
        return buf.find(compiled.exact, start, end)

    pat_len = compiled.length
    if end - start < pat_len:
        return -1
    anchor = compiled.anchor
    anchor_off = compiled.anchor_offset
    checks = compiled.checks
    search_start = start + anchor_off
    search_end = end - pat_len + anchor_off + len(anchor)
    while (anchor_pos := buf.find(anchor, search_start, search_end)) >= 0:
        pos = anchor_pos - anchor_off
        matched = True
        for off, expected in checks:
            if buf[pos + off] != expected:
                matched = False
                break
        if matched:
            return pos
        search_start = anchor_pos + 1
    return -1


class MemoryMirror:
    """单个程序的只读 mmap 内存镜像句柄（带读者租约引用计数，防止并发 close 导致 SIGSEGV/ValueError）。"""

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
        self._closing = False
        self._active_readers = 0

    @property
    def mapping(self) -> mmap.mmap | None:
        with self._lock:
            if self._closing or self._closed:
                return None
            return self._mmap

    def _finalize_close_locked(self) -> None:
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

    @contextmanager
    def lease(self) -> Iterator[mmap.mmap | None]:
        """获取只读 mmap 租约；租约活跃期间 ``close()`` 将延迟释放底层 mmap 与文件句柄。"""

        with self._lock:
            if self._closing or self._closed or self._mmap is None:
                mm = None
                acquired = False
            else:
                self._active_readers += 1
                mm = self._mmap
                acquired = True
        try:
            yield mm
        finally:
            if acquired:
                with self._lock:
                    self._active_readers -= 1
                    if self._closing and self._active_readers == 0:
                        self._finalize_close_locked()

    def read_bytes(self, address_text: str, length: int) -> tuple[str, bytes] | None:
        """从当前只读 mmap 镜像按地址读取字节（支持显式地址空间前缀与非 overlay 优先匹配）。"""

        return read_bytes_from_mirror(self, address_text, length)

    def close(self) -> None:
        with self._lock:
            if self._closed or self._closing:
                return
            self._closing = True
            if self._active_readers == 0:
                self._finalize_close_locked()


def _meta_path_for(bin_path: Path) -> Path:
    return Path(str(bin_path).removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")


def _load_valid_meta(
    bin_path: Path,
    expected_blocks: list[tuple[str, int]],
    expected_spaces: list[str] | None = None,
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
        spaces = (
            expected_spaces
            if expected_spaces is not None and len(expected_spaces) == len(expected_blocks)
            else [""] * len(expected_blocks)
        )
        parsed: list[MappedBlockMeta] = []
        for item, (exp_start, exp_size), exp_space in zip(
            raw_blocks, expected_blocks, spaces, strict=True
        ):
            if item.get("start") != exp_start or int(item.get("size", -1)) != exp_size:
                return None
            raw_space = str(item.get("space_name", "") or "")
            if raw_space and exp_space and raw_space != exp_space:
                return None
            resolved_space = raw_space or exp_space or _extract_space_from_text(exp_start)
            parsed.append(
                MappedBlockMeta(
                    start_text=exp_start,
                    size=exp_size,
                    file_offset=int(item["file_offset"]),
                    space_name=resolved_space,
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

    expected: list[tuple[str, int]] = []
    expected_spaces: list[str] = []
    for blk in blocks:
        blk_start = blk.getStart()
        start_text = str(blk_start)
        expected.append((start_text, int(blk.getSize())))
        expected_spaces.append(_extract_space_name(blk_start, start_text))
    meta_path = _meta_path_for(bin_path)

    existing = _load_valid_meta(bin_path, expected, expected_spaces)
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
            for blk, space_name in zip(blocks, expected_spaces, strict=True):
                blk_start = blk.getStart()
                blk_size = int(blk.getSize())
                start_text = str(blk_start)
                record: dict[str, object] = {
                    "start": start_text,
                    "size": blk_size,
                    "file_offset": file_offset,
                }
                if space_name:
                    record["space_name"] = space_name
                meta_records.append(record)
                parsed_blocks_list.append(
                    MappedBlockMeta(
                        start_text=start_text,
                        size=blk_size,
                        file_offset=file_offset,
                        space_name=space_name,
                    )
                )
                pos = 0
                while pos < blk_size:
                    step = min(_READ_CHUNK_BYTES, blk_size - pos)
                    chunk = unsigned_bytes_fn(api.getBytes(blk_start.add(pos), step))
                    if len(chunk) != step:
                        raise OSError(
                            f"Short read while materializing memory mirror block {start_text} "
                            f"at +{pos}: expected {step} bytes, got {len(chunk)}"
                        )
                    handle.write(chunk)
                    pos += step
                file_offset += blk_size
            handle.flush()
        if tmp_bin.stat().st_size != file_offset:
            raise OSError(
                f"Materialized memory mirror size mismatch: expected {file_offset}, "
                f"got {tmp_bin.stat().st_size}"
            )
        meta_json = json.dumps(
            {
                "schema_version": _SCHEMA_VERSION,
                "total_bytes": file_offset,
                "blocks": meta_records,
            },
            separators=(",", ":"),
        )
        with tmp_meta.open("w", encoding="utf-8") as meta_handle:
            meta_handle.write(meta_json)
            meta_handle.flush()
        os.replace(tmp_bin, bin_path)
        try:
            os.replace(tmp_meta, meta_path)
        except BaseException:
            try:
                meta_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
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


def _parse_address_with_space(text: str) -> tuple[str, int] | None:
    cleaned = text.strip()
    if not cleaned:
        return None
    space = ""
    if "::" in cleaned:
        space, _, cleaned = cleaned.rpartition("::")
    elif ":" in cleaned:
        space, _, cleaned = cleaned.rpartition(":")
    try:
        value = int(cleaned.strip(), 16)
    except ValueError:
        return None
    return (space.strip(), value) if value >= 0 else None


def _extract_space_from_text(text: str) -> str:
    parsed = _parse_address_with_space(text)
    return parsed[0] if parsed is not None else ""


def _extract_space_name(blk_start: Any, start_text: str) -> str:
    get_space = getattr(blk_start, "getAddressSpace", None)
    if callable(get_space):
        try:
            space = get_space()
            if space is not None:
                get_name = getattr(space, "getName", None)
                if callable(get_name):
                    name = str(get_name()).strip()
                    if name:
                        return name
        except Exception:
            pass
    return _extract_space_from_text(start_text)


def _effective_block_space(blk: MappedBlockMeta) -> str:
    if blk.space_name:
        return blk.space_name
    return _extract_space_from_text(blk.start_text)


def _is_overlay_block(blk: MappedBlockMeta) -> bool:
    if "::" in blk.start_text:
        return True
    eff_space = _effective_block_space(blk)
    return bool(eff_space) and "overlay" in eff_space.lower()


def _block_priority_for_unqualified(blk: MappedBlockMeta) -> int:
    if _is_overlay_block(blk):
        return 2
    eff_space = _effective_block_space(blk)
    if (
        not eff_space
        or eff_space.lower() in {"ram", "default", "mem", "flat"}
        or ":" not in blk.start_text
    ):
        return 0
    return 1


def _parse_hex_address(text: str) -> int | None:
    parsed = _parse_address_with_space(text)
    return None if parsed is None else parsed[1]


def _format_hex_address(value: int, template: str) -> str:
    prefix = ""
    offset_template = template
    if "::" in template:
        space, sep, offset_template = template.rpartition("::")
        prefix = f"{space}{sep}"
    elif ":" in template:
        space, sep, offset_template = template.rpartition(":")
        prefix = f"{space}{sep}"
    width = len(offset_template.removeprefix("0x").removeprefix("0X"))
    return f"{prefix}{value:0{max(width, 1)}x}"


def open_existing_memory_mirror(
    bin_path: Path, *, disk_budget: Any | None = None
) -> MemoryMirror | None:
    """不触碰 Ghidra API，直接打开磁盘上已存在的只读 mmap 镜像（供后台分析期豁免使用）。"""

    meta_path = _meta_path_for(bin_path)
    if not bin_path.is_file() or not meta_path.is_file():
        return None
    try:
        payload = json.loads(meta_path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != _SCHEMA_VERSION:
            return None
        parsed: list[MappedBlockMeta] = []
        for item in payload.get("blocks", []):
            raw_start = str(item["start"])
            raw_space = str(item.get("space_name", "") or "") or _extract_space_from_text(raw_start)
            parsed.append(
                MappedBlockMeta(
                    start_text=raw_start,
                    size=int(item["size"]),
                    file_offset=int(item["file_offset"]),
                    space_name=raw_space,
                )
            )
        total_bytes = int(payload["total_bytes"])
        if bin_path.stat().st_size != total_bytes:
            return None
        if disk_budget is not None:
            disk_budget.touch(bin_path)
        return MemoryMirror(bin_path, meta_path, tuple(parsed), total_bytes)
    except Exception:
        return None


def _lease_mapping(mirror: Any) -> AbstractContextManager[mmap.mmap | None]:
    lease_fn = getattr(mirror, "lease", None)
    if callable(lease_fn):
        return lease_fn()
    return nullcontext(getattr(mirror, "mapping", None))


def read_bytes_from_mirror(
    mirror: MemoryMirror, address_text: str, length: int
) -> tuple[str, bytes] | None:
    """从只读 mmap 镜像按地址读取字节（零 Ghidra API 调用）；跨块或越界返回 None。"""

    if length < 0:
        return None
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        parsed_query = _parse_address_with_space(address_text)
        if parsed_query is None:
            return None
        query_space, target = parsed_query
        candidates: list[tuple[int, MappedBlockMeta, int]] = []
        for blk in mirror.blocks:
            start_val = _parse_hex_address(blk.start_text)
            if start_val is None:
                continue
            if not (start_val <= target < start_val + blk.size):
                continue
            if query_space:
                if _effective_block_space(blk) != query_space:
                    continue
                candidates.append((0, blk, start_val))
            else:
                candidates.append((_block_priority_for_unqualified(blk), blk, start_val))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0])
        _, blk, start_val = candidates[0]
        offset = target - start_val
        if offset + length > blk.size:
            return None
        file_pos = blk.file_offset + offset
        return _format_hex_address(target, blk.start_text), mm[file_pos : file_pos + length]


def search_bytes_in_mirror(
    mirror: MemoryMirror,
    pattern: bytes | BytePattern,
    *,
    start_address: str | None,
    max_results: int,
    scan_limit: int,
) -> dict[str, object] | None:
    """在只读 mmap 镜像上执行字节模式搜索（零 Ghidra API 调用，兼容分析期只读豁免）。"""

    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        return _search_bytes_in_mm(
            mirror,
            mm,
            pattern,
            start_address=start_address,
            max_results=max_results,
            scan_limit=scan_limit,
        )


def _search_bytes_in_mm(
    mirror: MemoryMirror,
    mm: mmap.mmap,
    pattern: bytes | BytePattern,
    *,
    start_address: str | None,
    max_results: int,
    scan_limit: int,
) -> dict[str, object] | None:
    if isinstance(pattern, bytes):
        exact_pattern: bytes | None = pattern
        compiled_pattern: BytePattern | None = None
        pat_len = len(pattern)
    else:
        exact_pattern = pattern.exact
        compiled_pattern = pattern
        pat_len = pattern.length
    start_val: int | None = None
    start_space = ""
    if start_address is not None:
        parsed_start = _parse_address_with_space(start_address)
        if parsed_start is None:
            return None
        start_space, start_val = parsed_start

    parsed_blocks: list[tuple[int, int, MappedBlockMeta]] = []
    for blk in mirror.blocks:
        if start_space and _effective_block_space(blk) != start_space:
            continue
        s_val = _parse_hex_address(blk.start_text)
        if s_val is None:
            return None
        parsed_blocks.append((s_val, s_val + blk.size - 1, blk))

    results: list[str] = []
    scanned = 0
    total_bytes = mirror.total_bytes
    for index, (blk_start, blk_end, meta) in enumerate(parsed_blocks):
        size = meta.size
        if start_val is not None:
            if start_val > blk_end:
                continue
            offset = start_val - blk_start if start_val > blk_start else 0
        else:
            offset = 0
        remaining_budget = scan_limit - scanned
        if remaining_budget <= 0:
            return {
                "matches": results,
                "bytes_scanned": scanned,
                "truncated": True,
                "truncated_reason": "scan_limit",
                "scan_limit_bytes": scan_limit,
                "total_bytes": total_bytes,
                "next_address": _format_hex_address(blk_start + offset, meta.start_text),
            }
        window_len = min(size - offset, remaining_budget)
        window_end = offset + window_len
        base_off = meta.file_offset
        cursor = offset
        while (
            found_file := (
                mm.find(exact_pattern, base_off + cursor, base_off + window_end)
                if exact_pattern is not None
                else find_byte_pattern(
                    mm,
                    compiled_pattern,  # type: ignore[arg-type]
                    base_off + cursor,
                    base_off + window_end,
                )
            )
        ) >= 0:
            found = found_file - base_off
            results.append(_format_hex_address(blk_start + found, meta.start_text))
            if len(results) >= max_results:
                next_addr: str | None
                if found + 1 < size:
                    next_addr = _format_hex_address(blk_start + found + 1, meta.start_text)
                elif index + 1 < len(parsed_blocks):
                    next_addr = parsed_blocks[index + 1][2].start_text
                else:
                    next_addr = None
                scanned_so_far = scanned + min(window_len, max(0, found + 1 - offset))
                truncated = next_addr is not None
                return {
                    "matches": results,
                    "bytes_scanned": scanned_so_far,
                    "truncated": truncated,
                    "truncated_reason": "max_results" if truncated else None,
                    "scan_limit_bytes": scan_limit,
                    "total_bytes": total_bytes,
                    "next_address": next_addr,
                }
            cursor = found + 1
        scanned += window_len
        if window_end < size:
            resume = (
                max(offset + 1, window_end - (pat_len - 1))
                if window_end > offset
                else window_end
            )
            return {
                "matches": results,
                "bytes_scanned": scanned,
                "truncated": True,
                "truncated_reason": "scan_limit",
                "scan_limit_bytes": scan_limit,
                "total_bytes": total_bytes,
                "next_address": _format_hex_address(blk_start + resume, meta.start_text),
            }
        if scanned >= scan_limit and index + 1 < len(parsed_blocks):
            return {
                "matches": results,
                "bytes_scanned": scanned,
                "truncated": True,
                "truncated_reason": "scan_limit",
                "scan_limit_bytes": scan_limit,
                "total_bytes": total_bytes,
                "next_address": parsed_blocks[index + 1][2].start_text,
            }
    return {
        "matches": results,
        "bytes_scanned": scanned,
        "truncated": False,
        "truncated_reason": None,
        "scan_limit_bytes": scan_limit,
        "total_bytes": total_bytes,
        "next_address": None,
    }


_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,4096}")


def search_strings_in_mirror(
    mirror: MemoryMirror,
    *,
    contains: str | None = None,
    match_mode: str = "contains",
    case_sensitive: bool = True,
    matcher: Any | None = None,
    offset: int = 0,
    limit: int = 100,
) -> list[dict[str, object]]:
    """在只读 mmap 镜像的非代码段中免锁搜索可打印 ASCII 字符串（分析期只读兜底）。"""

    if limit <= 0:
        return []
    with _lease_mapping(mirror) as mm:
        if mm is None:
            return []
        return _search_strings_in_mm(
            mirror,
            mm,
            contains=contains,
            match_mode=match_mode,
            case_sensitive=case_sensitive,
            matcher=matcher,
            offset=offset,
            limit=limit,
        )


def _search_strings_in_mm(
    mirror: MemoryMirror,
    mm: mmap.mmap,
    *,
    contains: str | None = None,
    match_mode: str = "contains",
    case_sensitive: bool = True,
    matcher: Any | None = None,
    offset: int = 0,
    limit: int = 100,
) -> list[dict[str, object]]:
    blocks = [b for b in mirror.blocks if b.size > 0]

    results: list[dict[str, object]] = []
    seen_matches = 0
    target_count = offset + limit

    use_fast_anchor = (
        isinstance(contains, str)
        and len(contains) > 0
        and case_sensitive
        and match_mode in {"contains", "exact", "prefix", "suffix"}
        and contains.isascii()
    )

    if use_fast_anchor:
        needle = contains.encode("ascii")  # type: ignore[union-attr]
        nlen = len(needle)
        for meta in blocks:
            blk_start = _parse_hex_address(meta.start_text)
            if blk_start is None:
                continue
            base = meta.file_offset
            end = base + meta.size
            pos = mm.find(needle, base, end)
            while pos != -1:
                s = pos
                lim_l = max(base, pos - 4096)
                while s > lim_l and 0x20 <= mm[s - 1] <= 0x7E:
                    s -= 1
                e = pos + nlen
                lim_r = min(end, s + 4096)
                while e < lim_r and 0x20 <= mm[e] <= 0x7E:
                    e += 1
                if e - s >= 4:
                    text = mm[s:e].decode("ascii")
                    if matcher is None or matcher(text):
                        if seen_matches >= offset:
                            results.append(
                                {
                                    "address": _format_hex_address(blk_start + (s - base), meta.start_text),
                                    "length": e - s,
                                    "data_type": "string",
                                    "value": text,
                                    "source": "mmap_during_analysis",
                                }
                            )
                            if len(results) >= limit:
                                return results
                        seen_matches += 1
                pos = mm.find(needle, e, end)
        return results

    chunk_bytes = 16 * 1024 * 1024
    for meta in blocks:
        blk_start = _parse_hex_address(meta.start_text)
        if blk_start is None:
            continue
        base = meta.file_offset
        end = base + meta.size
        cursor = base
        while cursor < end:
            c_end = min(end, cursor + chunk_bytes)
            buf = mm[cursor:c_end]
            for m in _PRINTABLE_ASCII_RE.finditer(buf):
                text = m.group().decode("ascii")
                if matcher is not None and not matcher(text):
                    continue
                if seen_matches >= offset:
                    results.append(
                        {
                            "address": _format_hex_address(
                                blk_start + (cursor - base) + m.start(), meta.start_text
                            ),
                            "length": m.end() - m.start(),
                            "data_type": "string",
                            "value": text,
                            "source": "mmap_during_analysis",
                        }
                    )
                    if len(results) >= limit:
                        return results
                seen_matches += 1
                if seen_matches >= target_count:
                    return results
            cursor = c_end
    return results


def scan_arm64_adrp_refs(
    mirror: MemoryMirror,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    """在只读 mmap 镜像上零拷贝解码 ARM64 ADRP+ADD/LDR 与 ADR 引用。

    ``[scan_start, scan_end]`` 为闭区间指令起始地址（4 字节对齐）；若区间未被镜像块完整覆盖返回 None。
    """

    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        return _scan_arm64_adrp_refs_in_mm(
            mirror, mm, target_addr, scan_start, scan_end, limit=limit
        )


def _scan_arm64_adrp_refs_in_mm(
    mirror: MemoryMirror,
    mm: mmap.mmap,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    if scan_start < 0 or scan_end < scan_start or (scan_start & 3) != 0 or (scan_end & 3) != 0:
        return None

    parsed_blocks: list[tuple[int, int, MappedBlockMeta]] = []
    has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
    for blk in mirror.blocks:
        if has_non_overlay and _is_overlay_block(blk):
            continue
        s_val = _parse_hex_address(blk.start_text)
        if s_val is None:
            continue
        if blk.size > 0:
            parsed_blocks.append((s_val, s_val + blk.size, blk))
    if not parsed_blocks:
        return None
    parsed_blocks.sort(key=lambda item: item[0])

    end_exclusive = scan_end + 4
    cur = scan_start
    segments: list[tuple[int, int, int, str]] = []
    for b_start, b_end, blk in parsed_blocks:
        if b_end <= cur:
            continue
        if b_start > cur:
            return None
        seg_end = min(b_end, end_exclusive)
        file_start = blk.file_offset + (cur - b_start)
        file_end = blk.file_offset + (seg_end - b_start)
        segments.append((cur, file_start, file_end, blk.start_text))
        cur = seg_end
        if cur >= end_exclusive:
            break
    if cur < end_exclusive or not segments:
        return None
    if limit <= 0:
        return []

    addr_template = segments[0][3]
    target_text = _format_hex_address(target_addr, addr_template)
    matches: list[dict[str, object]] = []
    adrp_regs: dict[int, tuple[int, int]] = {}
    idx = 0
    is_little = sys.byteorder == "little"

    for seg_pc_start, file_start, file_end, _ in segments:
        pad = (-seg_pc_start) & 3
        if pad:
            seg_pc_start += pad
            file_start += pad
        seg_len = file_end - file_start
        if seg_len < 4:
            continue
        aligned_file_end = file_start + (seg_len - (seg_len % 4))
        mv: memoryview | None = None
        words_mv: memoryview | None = None
        try:
            if is_little:
                mv = memoryview(mm)[file_start:aligned_file_end]
                words_mv = mv.cast("I")
                words_seq: Any = words_mv
            else:
                buf = array("I")
                buf.frombytes(mm[file_start:aligned_file_end])
                buf.byteswap()
                words_seq = buf

            pc = seg_pc_start
            for word in words_seq:
                op_adr = word & 0x9F000000
                if op_adr == 0x90000000:  # ADRP Xd, imm
                    rd = word & 0x1F
                    if rd != 31:
                        imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
                        if imm21 & 0x100000:
                            imm21 -= 0x200000
                        adrp_regs[rd] = ((pc & ~0xFFF) + (imm21 << 12), idx)
                elif op_adr == 0x10000000:  # ADR Xd, imm
                    rd = word & 0x1F
                    if rd in adrp_regs:
                        del adrp_regs[rd]
                    imm21 = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
                    if imm21 & 0x100000:
                        imm21 -= 0x200000
                    if pc + imm21 == target_addr:
                        matches.append(
                            {
                                "from": _format_hex_address(pc, addr_template),
                                "to": target_text,
                                "type": "DATA",
                                "operand_index": -1,
                                "primary": False,
                                "direction": "to",
                                "provenance": "mmap_arm64_scan",
                                "source": "mmap_arm64_scan",
                                "confidence": "inferred",
                            }
                        )
                        if len(matches) >= limit:
                            return matches
                elif adrp_regs:
                    if (word & 0xFF800000) == 0x91000000:  # ADD Xd, Xn, #imm12{, LSL #12}
                        rn = (word >> 5) & 0x1F
                        entry = adrp_regs.get(rn)
                        if entry is not None:
                            page, adrp_i = entry
                            if idx - adrp_i <= 16:
                                imm = (word >> 10) & 0xFFF
                                if word & 0x00400000:
                                    imm <<= 12
                                if page + imm == target_addr:
                                    matches.append(
                                        {
                                            "from": _format_hex_address(pc, addr_template),
                                            "to": target_text,
                                            "type": "DATA",
                                            "operand_index": -1,
                                            "primary": False,
                                            "direction": "to",
                                            "provenance": "mmap_arm64_scan",
                                            "source": "mmap_arm64_scan",
                                            "confidence": "inferred",
                                        }
                                    )
                                    if len(matches) >= limit:
                                        return matches
                            else:
                                del adrp_regs[rn]
                        rd = word & 0x1F
                        if rd in adrp_regs:
                            del adrp_regs[rd]
                    elif (word & 0x3B000000) == 0x39000000:  # LDR/STR unsigned offset
                        rn = (word >> 5) & 0x1F
                        entry = adrp_regs.get(rn)
                        if entry is not None:
                            page, adrp_i = entry
                            if idx - adrp_i <= 16:
                                size = (word >> 30) & 3
                                v_bit = (word >> 26) & 1
                                opc = (word >> 22) & 3
                                scale = 4 if (v_bit and opc >= 2) else size
                                offset = ((word >> 10) & 0xFFF) << scale
                                if page + offset == target_addr:
                                    matches.append(
                                        {
                                            "from": _format_hex_address(pc, addr_template),
                                            "to": target_text,
                                            "type": "DATA",
                                            "operand_index": -1,
                                            "primary": False,
                                            "direction": "to",
                                            "provenance": "mmap_arm64_scan",
                                            "source": "mmap_arm64_scan",
                                            "confidence": "inferred",
                                        }
                                    )
                                    if len(matches) >= limit:
                                        return matches
                            else:
                                del adrp_regs[rn]
                        if ((word >> 26) & 1) == 0 and ((word >> 22) & 3) != 0:
                            rt = word & 0x1F
                            if rt in adrp_regs:
                                del adrp_regs[rt]
                    elif (
                        (word & 0xFC000000) == 0x14000000
                        or (word & 0xFFFFFC1F) == 0xD61F0000
                        or (word & 0xFFFFFC1F) == 0xD65F0000
                        or (word & 0xFFFFFBFF) == 0xD65F0BFF
                    ):
                        adrp_regs.clear()

                pc += 4
                idx += 1
        finally:
            if words_mv is not None:
                words_mv.release()
            if mv is not None:
                mv.release()

    return matches


_X86_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})
_X86_1BYTE_IMM0_OPS = frozenset(
    {
        0x00, 0x01, 0x02, 0x03,  # ADD
        0x08, 0x09, 0x0A, 0x0B,  # OR
        0x10, 0x11, 0x12, 0x13,  # ADC
        0x18, 0x19, 0x1A, 0x1B,  # SBB
        0x20, 0x21, 0x22, 0x23,  # AND
        0x28, 0x29, 0x2A, 0x2B,  # SUB
        0x30, 0x31, 0x32, 0x33,  # XOR
        0x38, 0x39, 0x3A, 0x3B,  # CMP
        0x63,  # MOVSXD
        0x84, 0x85,  # TEST
        0x86, 0x87,  # XCHG
        0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E,  # MOV / LEA
        0xD0, 0xD1, 0xD2, 0xD3,  # SHIFT/ROTATE
    }
)
_X86_2BYTE_IMM1_OPS = frozenset({0x70, 0xA4, 0xAC, 0xC2, 0xC4, 0xC5, 0xC6})
_X86_2BYTE_IMM0_OPS = frozenset(
    {
        *range(0x10, 0x18),  # SSE MOVUPS/MOVSS/MOVSD/MOVLPS/UNPCK...
        *range(0x28, 0x30),  # SSE MOVAPS/CVT/UCOMISS/COMISS...
        *range(0x40, 0x50),  # CMOVcc
        *range(0x51, 0x60),  # SSE arithmetic
        *range(0x60, 0x70),  # SSE packed
        0x74, 0x75, 0x76, 0x7E, 0x7F,  # PCMPEQ / MOVD / MOVQ / MOVDQA / MOVDQU
        *range(0x90, 0xA0),  # SETcc
        0xA3, 0xA5, 0xAB, 0xAD, 0xAF,  # BT/SHLD/BTS/SHRD/IMUL
        0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,  # CMPXCHG/MOVZX/MOVSX/BSF/BSR
        0xC0, 0xC1, 0xC7,  # XADD / CMPXCHG8B
        *range(0xD0, 0x100),  # SSE2 packed ops
    }
)
_X86_VEX_0F_IMM0_OPS = frozenset(
    {
        *range(0x10, 0x18),
        *range(0x28, 0x30),
        *range(0x51, 0x60),
        *range(0x60, 0x70),
        0x74, 0x75, 0x76, 0x7E, 0x7F,
        *range(0xD0, 0x100),
    }
)
_X86_CHUNK_SIZE = 65_536


def _resolve_contiguous_segments(
    mirror: MemoryMirror,
    scan_start: int,
    end_exclusive: int,
    *,
    extra_tail: int = 0,
) -> list[tuple[int, int, int, int, str]] | None:
    """解析覆盖 ``[scan_start, end_exclusive)`` 的镜像分段。

    返回 ``(seg_pc_start, file_start, file_end, read_end, addr_template)`` 列表；
    若区间存在未覆盖空洞返回 None。
    """

    parsed_blocks: list[tuple[int, int, MappedBlockMeta]] = []
    has_non_overlay = any(not _is_overlay_block(blk) and blk.size > 0 for blk in mirror.blocks)
    for blk in mirror.blocks:
        if has_non_overlay and _is_overlay_block(blk):
            continue
        s_val = _parse_hex_address(blk.start_text)
        if s_val is None or blk.size <= 0:
            continue
        parsed_blocks.append((s_val, s_val + blk.size, blk))
    if not parsed_blocks:
        return None
    parsed_blocks.sort(key=lambda item: item[0])

    cur = scan_start
    segments: list[tuple[int, int, int, int, str]] = []
    for b_start, b_end, blk in parsed_blocks:
        if b_end <= cur:
            continue
        if b_start > cur:
            return None
        seg_end = min(b_end, end_exclusive)
        file_start = blk.file_offset + (cur - b_start)
        file_end = blk.file_offset + (seg_end - b_start)
        block_file_end = blk.file_offset + blk.size
        read_end = min(block_file_end, file_end + extra_tail)
        segments.append((cur, file_start, file_end, read_end, blk.start_text))
        cur = seg_end
        if cur >= end_exclusive:
            break
    if cur < end_exclusive or not segments:
        return None
    return segments


def _walk_x86_prefixes(buf: bytes | memoryview, op_start: int) -> tuple[int, bool, bool]:
    """从操作码起点向左扫描可选 REX 与最多 4 字节传统前缀。"""

    pos = op_start
    rex_w = False
    if pos > 0 and 0x40 <= buf[pos - 1] <= 0x4F:
        rex_w = bool(buf[pos - 1] & 0x08)
        pos -= 1
    has_66 = False
    legacy_count = 0
    while pos > 0 and legacy_count < 4 and buf[pos - 1] in _X86_LEGACY_PREFIXES:
        if buf[pos - 1] == 0x66:
            has_66 = True
        pos -= 1
        legacy_count += 1
    return pos, has_66, rex_w


def _decode_x86_64_ref_start(
    buf: bytes | memoryview, disp_pos: int, needed_imm: int
) -> tuple[int, str] | None:
    """给定 disp32 起点与所需立即数长度，反推匹配的 x86_64 指令起点与引用类型。"""

    if disp_pos < 1:
        return None
    prev = buf[disp_pos - 1]
    if needed_imm == 0:
        if prev == 0xE8:
            return disp_pos - 1, "UNCONDITIONAL_CALL"
        if prev == 0xE9:
            return disp_pos - 1, "UNCONDITIONAL_JUMP"
        if disp_pos >= 2 and buf[disp_pos - 2] == 0x0F and 0x80 <= prev <= 0x8F:
            return disp_pos - 2, "CONDITIONAL_JUMP"

    m_pos = disp_pos - 1
    if (prev & 0xC7) != 0x05:
        return None
    reg = (prev >> 3) & 0x07

    # 3-byte 0F 3A / 0F 38
    if m_pos >= 3 and buf[m_pos - 3] == 0x0F:
        esc = buf[m_pos - 2]
        if esc == 0x3A and needed_imm == 1:
            ins_start, _, _ = _walk_x86_prefixes(buf, m_pos - 3)
            return ins_start, "DATA"
        if esc == 0x38 and needed_imm == 0:
            ins_start, _, _ = _walk_x86_prefixes(buf, m_pos - 3)
            return ins_start, "DATA"

    # 3-byte VEX: C4 <b1> <b2> <op> <ModRM>
    if m_pos >= 4 and buf[m_pos - 4] == 0xC4:
        mmmmm = buf[m_pos - 3] & 0x1F
        op = buf[m_pos - 1]
        if mmmmm == 3 and needed_imm == 1:
            return m_pos - 4, "DATA"
        if mmmmm == 2 and needed_imm == 0:
            return m_pos - 4, "DATA"
        if mmmmm == 1:
            if op in _X86_2BYTE_IMM1_OPS and needed_imm == 1:
                return m_pos - 4, "DATA"
            if op in _X86_VEX_0F_IMM0_OPS and needed_imm == 0:
                return m_pos - 4, "DATA"

    # 2-byte VEX: C5 <b1> <op> <ModRM>
    if m_pos >= 3 and buf[m_pos - 3] == 0xC5:
        op = buf[m_pos - 1]
        if op in _X86_2BYTE_IMM1_OPS and needed_imm == 1:
            return m_pos - 3, "DATA"
        if op in _X86_VEX_0F_IMM0_OPS and needed_imm == 0:
            return m_pos - 3, "DATA"

    # 2-byte 0F <op2>
    if m_pos >= 2 and buf[m_pos - 2] == 0x0F:
        op2 = buf[m_pos - 1]
        if op2 == 0xBA and reg >= 4 and needed_imm == 1:
            ins_start, _, _ = _walk_x86_prefixes(buf, m_pos - 2)
            return ins_start, "DATA"
        if op2 in _X86_2BYTE_IMM1_OPS and needed_imm == 1:
            ins_start, _, _ = _walk_x86_prefixes(buf, m_pos - 2)
            return ins_start, "DATA"
        if op2 in _X86_2BYTE_IMM0_OPS and needed_imm == 0:
            ins_start, _, _ = _walk_x86_prefixes(buf, m_pos - 2)
            return ins_start, "DATA"

    # 1-byte <op>
    if m_pos >= 1:
        op = buf[m_pos - 1]
        ins_start, has_66, rex_w = _walk_x86_prefixes(buf, m_pos - 1)
        if needed_imm == 0:
            if op == 0xFF:
                if reg in (2, 3):
                    return ins_start, "COMPUTED_CALL"
                if reg in (4, 5):
                    return ins_start, "COMPUTED_JUMP"
                if reg in (0, 1, 6):
                    return ins_start, "DATA"
            elif op in _X86_1BYTE_IMM0_OPS:
                return ins_start, "DATA"
            elif op in (0xF6, 0xF7) and reg >= 2:
                return ins_start, "DATA"
            elif op == 0xFE and reg in (0, 1):
                return ins_start, "DATA"
            elif op == 0x8F and reg == 0:
                return ins_start, "DATA"
        elif needed_imm == 1:
            if op in (0x80, 0x83, 0xC0, 0xC1, 0x6B):
                return ins_start, "DATA"
            if op == 0xC6 and reg == 0:
                return ins_start, "DATA"
            if op == 0xF6 and reg in (0, 1):
                return ins_start, "DATA"
        elif needed_imm in (2, 4):
            expected_imm = 2 if (has_66 and not rex_w) else 4
            if needed_imm == expected_imm:
                if op in (0x81, 0x69):
                    return ins_start, "DATA"
                if op == 0xC7 and reg == 0:
                    return ins_start, "DATA"
                if op == 0xF7 and reg in (0, 1):
                    return ins_start, "DATA"

    return None


def scan_x86_64_rip_refs(
    mirror: MemoryMirror,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    """在只读 mmap 镜像上扫描 x86_64 direct rel32 与 RIP-relative ModRM 引用。

    ``[scan_start, scan_end]`` 为闭区间指令起始地址；未覆盖返回 None，超出 ±2 GiB 直接 O(1) 返回 ``[]``。
    """

    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        return _scan_x86_64_rip_refs_in_mm(
            mirror, mm, target_addr, scan_start, scan_end, limit=limit
        )


def _scan_x86_64_rip_refs_in_mm(
    mirror: MemoryMirror,
    mm: mmap.mmap,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    if scan_start < 0 or scan_end < scan_start:
        return None
    if limit <= 0:
        return []
    # O(1) ±2 GiB range pre-filter
    if target_addr < scan_start - 0x80000000 or target_addr > scan_end + 0x80000000 + 16:
        return []

    segments = _resolve_contiguous_segments(mirror, scan_start, scan_end + 1, extra_tail=15)
    if segments is None:
        return None

    addr_template = segments[0][4]
    target_text = _format_hex_address(target_addr, addr_template)
    matches: list[dict[str, object]] = []
    seen_starts: set[int] = set()

    for seg_pc_start, file_start, file_end, read_end, _ in segments:
        buf = mm[file_start:read_end]
        buf_len = len(buf)
        if buf_len < 5:
            continue
        max_disp_pos = min(buf_len - 4, (file_end - file_start) + 11)
        for chunk_lo in range(1, max_disp_pos + 1, _X86_CHUNK_SIZE):
            chunk_hi = min(chunk_lo + _X86_CHUNK_SIZE, max_disp_pos + 1)
            d_pc_lo = seg_pc_start + chunk_lo
            d_pc_hi = seg_pc_start + chunk_hi - 1
            disp_min = max(target_addr - (d_pc_hi + 8), -0x80000000)
            disp_max = min(target_addr - (d_pc_lo + 4), 0x7FFFFFFF)
            if disp_min > disp_max:
                continue
            hi_lo = disp_min >> 16
            hi_hi = disp_max >> 16
            candidate_offsets: list[int] = []
            search_start = chunk_lo + 2
            search_end = chunk_hi + 3
            for hi16 in range(hi_lo, hi_hi + 1):
                needle = struct.pack("<H", hi16 & 0xFFFF)
                pos = search_start
                while (found := buf.find(needle, pos, search_end)) >= 0:
                    candidate_offsets.append(found - 2)
                    pos = found + 1
            if not candidate_offsets:
                continue
            candidate_offsets.sort()
            for d in candidate_offsets:
                disp32 = struct.unpack_from("<i", buf, d)[0]
                needed_imm = target_addr - disp32 - (seg_pc_start + d + 4)
                if needed_imm not in (0, 1, 2, 4):
                    continue
                if d + 4 + needed_imm > buf_len:
                    continue
                decoded = _decode_x86_64_ref_start(buf, d, needed_imm)
                if decoded is None:
                    continue
                ins_off, ref_type = decoded
                ins_pc = seg_pc_start + ins_off
                if ins_pc < scan_start or ins_pc > scan_end or ins_pc in seen_starts:
                    continue
                seen_starts.add(ins_pc)
                matches.append(
                    {
                        "from": _format_hex_address(ins_pc, addr_template),
                        "to": target_text,
                        "type": ref_type,
                        "operand_index": -1,
                        "primary": False,
                        "direction": "to",
                        "provenance": "mmap_x86_64_scan",
                        "source": "mmap_x86_64_scan",
                        "confidence": "inferred",
                    }
                )
                if len(matches) >= limit:
                    return matches

    return matches


def scan_x86_32_abs_refs(
    mirror: MemoryMirror,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    """在只读 mmap 镜像上用 bytes.find 扫描 x86-32 4 字节小端绝对地址引用。"""

    with _lease_mapping(mirror) as mm:
        if mm is None:
            return None
        return _scan_x86_32_abs_refs_in_mm(
            mirror, mm, target_addr, scan_start, scan_end, limit=limit
        )


def _scan_x86_32_abs_refs_in_mm(
    mirror: MemoryMirror,
    mm: mmap.mmap,
    target_addr: int,
    scan_start: int,
    scan_end: int,
    *,
    limit: int = 100,
) -> list[dict[str, object]] | None:
    if scan_start < 0 or scan_end < scan_start:
        return None
    if limit <= 0:
        return []
    if target_addr < 0 or target_addr > 0xFFFFFFFF:
        return []

    segments = _resolve_contiguous_segments(mirror, scan_start, scan_end + 1, extra_tail=3)
    if segments is None:
        return None

    addr_template = segments[0][4]
    target_text = _format_hex_address(target_addr, addr_template)
    needle = struct.pack("<I", target_addr)
    matches: list[dict[str, object]] = []

    for seg_pc_start, file_start, file_end, read_end, _ in segments:
        cursor = file_start
        while (found := mm.find(needle, cursor, read_end)) >= 0:
            if found >= file_end:
                break
            hit_pc = seg_pc_start + (found - file_start)
            matches.append(
                {
                    "from": _format_hex_address(hit_pc, addr_template),
                    "to": target_text,
                    "type": "DATA",
                    "operand_index": -1,
                    "primary": False,
                    "direction": "to",
                    "provenance": "mmap_x86_32_scan",
                    "source": "mmap_x86_32_scan",
                    "confidence": "inferred",
                }
            )
            if len(matches) >= limit:
                return matches
            cursor = found + 1

    return matches
