"""Zero-copy mmap reader/writer for the ``GMCPXRF1`` bidirectional CSR xref cache."""
from __future__ import annotations

import bisect
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass
import logging
import mmap
import os
from pathlib import Path
import struct
import sys
import threading

_LOGGER = logging.getLogger(__name__)
MAGIC, VERSION, HEADER_SIZE, ADDR_MASK = b"GMCPXRF1", 1, 128, 0x00FFFFFFFFFFFFFF
_SIGN_BIT_55, _SIGN_EXTEND_56 = 1 << 55, 0xFF00000000000000


def _unpack_addr56(raw: int) -> int:
    """Restore canonical 64-bit kernel addresses (bit 55 set) from 56-bit packed storage."""
    v = raw & ADDR_MASK
    return (v | _SIGN_EXTEND_56) if (v & _SIGN_BIT_55) else v
HEADER_STRUCT = struct.Struct("<8sIIQQQQQQQQQ")
FLAG_AARCH64_COMPLETE, FLAG_HAS_INDIRECT_SLOTS = 1 << 0, 1 << 1
KIND_DATA, KIND_READ, KIND_WRITE, KIND_CALL = 1, 2, 3, 4
KIND_NAMES: dict[int, str] = {KIND_DATA: "DATA", KIND_READ: "READ", KIND_WRITE: "WRITE", KIND_CALL: "CALL"}
KIND_FROM_NAME: dict[str, int] = {name: code for code, name in KIND_NAMES.items()}

@dataclass(frozen=True, slots=True)
class XrefEdge:
    from_addr: int
    to_addr: int
    kind: int = KIND_DATA
    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, "DATA")

class _StructArrayView(Sequence[int]):
    def __init__(self, buf: memoryview, offset: int, count: int, fmt: str, itemsize: int) -> None:
        self._buf, self._offset, self._count = buf, offset, count
        self._struct, self._itemsize = struct.Struct(fmt), itemsize
    def __len__(self) -> int:
        return self._count
    def __getitem__(self, index: int) -> int:  # type: ignore[override]
        if index < 0:
            index += self._count
        if not 0 <= index < self._count:
            raise IndexError(index)
        return int(self._struct.unpack_from(self._buf, self._offset + index * self._itemsize)[0])

def _normalize_kind(kind: int | str) -> int:
    if isinstance(kind, str):
        if (code := KIND_FROM_NAME.get(kind.upper())) is None:
            raise ValueError(f"Unknown xref kind: {kind!r}")
        return code
    if not 0 <= (code := int(kind)) <= 0xFF:
        raise ValueError(f"xref kind out of uint8 range: {code}")
    return code

def _build_csr(pairs: list[tuple[int, int]]) -> tuple[list[int], list[int], list[int]]:
    if not pairs:
        return [], [0], []
    pairs.sort()
    keys: list[int] = []
    rowptr: list[int] = []
    edges: list[int] = []
    prev_key = prev_val = None
    for key, val in pairs:
        if key != prev_key:
            keys.append(key)
            rowptr.append(len(edges))
            edges.append(val)
            prev_key, prev_val = key, val
        elif val != prev_val:
            edges.append(val)
            prev_val = val
    rowptr.append(len(edges))
    return keys, rowptr, edges

def write_xref_cache(
    path: Path | str, edges: Iterable[tuple[int, int, int | str] | XrefEdge], *, flags: int = FLAG_AARCH64_COMPLETE,
) -> tuple[int, int]:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    to_pairs: list[tuple[int, int]] = []
    from_pairs: list[tuple[int, int]] = []
    for item in edges:
        raw_src, raw_dst, raw_kind = (item.from_addr, item.to_addr, item.kind) if isinstance(item, XrefEdge) else item
        src, dst, kind = int(raw_src) & ADDR_MASK, int(raw_dst) & ADDR_MASK, _normalize_kind(raw_kind)
        to_pairs.append((dst, ((kind & 0xFF) << 56) | src))
        from_pairs.append((src, ((kind & 0xFF) << 56) | dst))
    to_keys, to_rowptr, to_edges = _build_csr(to_pairs)
    from_keys, from_rowptr, from_edges = _build_csr(from_pairs)
    n_to, edge_count, n_from = len(to_keys), len(to_edges), len(from_keys)
    sections = (
        ("Q", 8, to_keys), ("I", 4, to_rowptr), ("Q", 8, to_edges),
        ("Q", 8, from_keys), ("I", 4, from_rowptr), ("Q", 8, from_edges),
    )
    offsets: list[int] = []
    cursor = HEADER_SIZE
    for _, itemsize, vals in sections:
        offsets.append(cursor)
        cursor = (cursor + len(vals) * itemsize + 63) & ~63
    header = bytearray(HEADER_SIZE)
    HEADER_STRUCT.pack_into(header, 0, MAGIC, VERSION, int(flags) & 0xFFFFFFFF, n_to, edge_count, n_from, *offsets)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    moved = False
    try:
        with tmp_path.open("wb") as fh:
            fh.write(header)
            for off, (code, _, vals) in zip(offsets, sections, strict=True):
                fh.seek(off)
                if vals:
                    fh.write(struct.pack(f"<{len(vals)}{code}", *vals))
            expected_end = offsets[-1] + len(from_edges) * 8
            fh.seek(0, os.SEEK_END)
            if fh.tell() < expected_end:
                fh.seek(expected_end - 1)
                fh.write(b"\x00")
            fh.flush()
        os.replace(tmp_path, out_path)
        moved = True
    finally:
        if not moved and tmp_path.exists():
            with suppress(OSError):
                tmp_path.unlink()
    return n_to, edge_count

class XrefCache:
    """Zero-copy read-only ``mmap`` reader for a ``GMCPXRF1`` CSR xref cache."""
    def __init__(self, path: Path | str) -> None:
        self.path, self._lock, self._closed = Path(path), threading.Lock(), False
        self._views: list[memoryview] = []
        self._file, self._mmap = self.path.open("rb"), None
        try:
            file_size = os.fstat(self._file.fileno()).st_size
            if file_size < HEADER_SIZE:
                raise ValueError(f"Invalid xref cache {self.path}: size {file_size} < header {HEADER_SIZE}")
            mm = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            self._mmap = mm
            magic, version, flags, n_to, edge_count, n_from, *offs = HEADER_STRUCT.unpack_from(mm, 0)
            if magic != MAGIC:
                raise ValueError(f"Invalid xref cache magic: {magic!r} (expected {MAGIC!r})")
            if version != VERSION:
                raise ValueError(f"Unsupported xref cache version: {version} (expected {VERSION})")
            self.version, self.flags = version, flags
            self.unique_target_count, self.edge_count, self.unique_source_count = n_to, edge_count, n_from
            specs = (
                ("to_keys", offs[0], n_to, "Q", 8), ("to_rowptr", offs[1], n_to + 1, "I", 4),
                ("to_edges", offs[2], edge_count, "Q", 8), ("from_keys", offs[3], n_from, "Q", 8),
                ("from_rowptr", offs[4], n_from + 1, "I", 4), ("from_edges", offs[5], edge_count, "Q", 8),
            )
            root_view = memoryview(mm)
            self._views.append(root_view)
            for name, off, count, fmt, itemsize in specs:
                length = count * itemsize
                if off < HEADER_SIZE or length < 0 or off + length > file_size:
                    raise ValueError(f"Section {name} out of bounds: offset={off}, length={length}, file_size={file_size}")
                setattr(self, f"_{name}", self._make_view(root_view, off, count, fmt, itemsize))
            if self._to_rowptr[0] != 0 or self._to_rowptr[n_to] != edge_count:
                raise ValueError("Corrupt to_rowptr bounds in xref cache")
            if self._from_rowptr[0] != 0 or self._from_rowptr[n_from] != edge_count:
                raise ValueError("Corrupt from_rowptr bounds in xref cache")
        except Exception:
            self.close()
            raise

    def _make_view(self, root: memoryview, offset: int, count: int, fmt_char: str, itemsize: int) -> Sequence[int]:
        if sys.byteorder == "little":
            sl = root[offset : offset + count * itemsize]
            casted = sl.cast(fmt_char)
            self._views.extend((sl, casted))
            return casted
        return _StructArrayView(root, offset, count, f"<{fmt_char}", itemsize)

    def _query(
        self, addr: int, keys: Sequence[int], rowptr: Sequence[int], edges: Sequence[int],
        count: int, *, incoming: bool, limit: int | None,
    ) -> list[XrefEdge]:
        if self._closed:
            raise ValueError("XrefCache is closed")
        if count == 0 or (limit is not None and limit <= 0):
            return []
        key = int(addr) & ADDR_MASK
        idx = bisect.bisect_left(keys, key)
        if idx >= count or keys[idx] != key:
            return []
        start, end = int(rowptr[idx]), int(rowptr[idx + 1])
        if limit is not None:
            end = min(end, start + limit)
        key_unpacked = _unpack_addr56(key)
        return [
            XrefEdge(_unpack_addr56(p), key_unpacked, (p >> 56) & 0xFF)
            if incoming
            else XrefEdge(key_unpacked, _unpack_addr56(p), (p >> 56) & 0xFF)
            for p in (int(edges[pos]) for pos in range(start, end))
        ]

    def query_to(self, target_addr: int, limit: int | None = None) -> list[XrefEdge]:
        return self._query(target_addr, self._to_keys, self._to_rowptr, self._to_edges, self.unique_target_count, incoming=True, limit=limit)

    def query_from(self, source_addr: int, limit: int | None = None) -> list[XrefEdge]:
        return self._query(source_addr, self._from_keys, self._from_rowptr, self._from_edges, self.unique_source_count, incoming=False, limit=limit)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for view in reversed(self._views):
                with suppress(Exception):
                    view.release()
            self._views.clear()
            for obj in (self._mmap, self._file):
                if obj is not None:
                    with suppress(Exception):
                        obj.close()
            self._mmap = None

    def __enter__(self) -> XrefCache:
        return self
    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

def open_existing_xref_cache(path: Path | str) -> XrefCache | None:
    if not (cache_path := Path(path)).is_file():
        return None
    try:
        return XrefCache(cache_path)
    except Exception:
        _LOGGER.warning("Failed to open existing xref cache: %s", cache_path, exc_info=True)
        return None

def remove_xref_cache_file(path: Path | str) -> bool:
    cache_path = Path(path)
    try:
        cache_path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        _LOGGER.warning("Failed to remove stale xref cache: %s", cache_path, exc_info=True)
        return False
