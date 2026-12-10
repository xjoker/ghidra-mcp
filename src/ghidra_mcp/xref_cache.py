"""Zero-copy mmap reader/writer for the ``GMCPXRF1`` bidirectional CSR xref cache.

Layout (little-endian, 64-byte aligned sections, byte-compatible with
``ghidra.mcp.Arm64ParallelConstRefEngine``)::

    0x00  8B   Magic: b"GMCPXRF1"
    0x08  4B   Version: uint32 = 1
    0x0C  4B   Flags: uint32 (bit0: aarch64_complete, bit1: has_indirect_slots)
    0x10  8B   UniqueTargetCount (N_to): uint64
    0x18  8B   TotalEdgeCount (M): uint64
    0x20  8B   UniqueSourceCount (N_from): uint64
    0x28  8B   to_keys_off: uint64
    0x30  8B   to_rowptr_off: uint64
    0x38  8B   to_edges_off: uint64
    0x40  8B   from_keys_off: uint64
    0x48  8B   from_rowptr_off: uint64
    0x50  8B   from_edges_off: uint64
    0x58  40B  Reserved (zero)
    --------------------------------------------------------------------------
    [to_keys]     uint64[N_to]      -- ascending target addresses
    [to_rowptr]   uint32[N_to + 1]  -- CSR row pointers into to_edges
    [to_edges]    uint64[M]         -- ((kind & 0xFF) << 56) | (from_addr & 0x00FFFFFFFFFFFFFF)
    [from_keys]   uint64[N_from]    -- ascending source addresses
    [from_rowptr] uint32[N_from + 1]
    [from_edges]  uint64[M]         -- ((kind & 0xFF) << 56) | (to_addr & 0x00FFFFFFFFFFFFFF)
"""

from __future__ import annotations

import bisect
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import logging
import mmap
import os
from pathlib import Path
import struct
import sys
import threading

_LOGGER = logging.getLogger(__name__)

MAGIC = b"GMCPXRF1"
VERSION = 1
HEADER_SIZE = 128
HEADER_STRUCT = struct.Struct("<8sIIQQQQQQQQQ")

ADDR_MASK = 0x00FFFFFFFFFFFFFF

FLAG_AARCH64_COMPLETE = 1 << 0
FLAG_HAS_INDIRECT_SLOTS = 1 << 1

KIND_DATA = 1
KIND_READ = 2
KIND_WRITE = 3
KIND_CALL = 4

KIND_NAMES: dict[int, str] = {
    KIND_DATA: "DATA",
    KIND_READ: "READ",
    KIND_WRITE: "WRITE",
    KIND_CALL: "CALL",
}
KIND_FROM_NAME: dict[str, int] = {name: code for code, name in KIND_NAMES.items()}


@dataclass(frozen=True, slots=True)
class XrefEdge:
    """Single directed cross-reference edge decoded from a CSR cache."""

    from_addr: int
    to_addr: int
    kind: int = KIND_DATA

    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, "DATA")


class _StructArrayView(Sequence[int]):
    """Little-endian fallback Sequence wrapper for non-little-endian hosts."""

    def __init__(self, buf: memoryview, offset: int, count: int, fmt: str, itemsize: int) -> None:
        self._buf = buf
        self._offset = offset
        self._count = count
        self._struct = struct.Struct(fmt)
        self._itemsize = itemsize

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, index: int) -> int:  # type: ignore[override]
        if index < 0:
            index += self._count
        if index < 0 or index >= self._count:
            raise IndexError(index)
        return int(self._struct.unpack_from(self._buf, self._offset + index * self._itemsize)[0])


def _align64(offset: int) -> int:
    return (offset + 63) & ~63


def _normalize_kind(kind: int | str) -> int:
    if isinstance(kind, str):
        code = KIND_FROM_NAME.get(kind.upper())
        if code is None:
            raise ValueError(f"Unknown xref kind: {kind!r}")
        return code
    code = int(kind)
    if code < 0 or code > 0xFF:
        raise ValueError(f"xref kind out of uint8 range: {code}")
    return code


def _pack_edge(addr: int, kind: int) -> int:
    return ((kind & 0xFF) << 56) | (addr & ADDR_MASK)


def _build_csr(pairs: list[tuple[int, int]]) -> tuple[list[int], list[int], list[int]]:
    """Builds ``(keys, rowptr, edges)`` from a list of ``(key, packed_edge)`` pairs."""
    if not pairs:
        return [], [0], []
    pairs.sort()
    keys: list[int] = []
    rowptr: list[int] = []
    edges: list[int] = []

    prev_key: int | None = None
    prev_val: int | None = None
    for key, val in pairs:
        if key != prev_key:
            keys.append(key)
            rowptr.append(len(edges))
            edges.append(val)
            prev_key = key
            prev_val = val
        elif val != prev_val:
            edges.append(val)
            prev_val = val
    rowptr.append(len(edges))
    return keys, rowptr, edges


def write_xref_cache(
    path: Path | str,
    edges: Iterable[tuple[int, int, int | str] | XrefEdge],
    *,
    flags: int = FLAG_AARCH64_COMPLETE,
) -> tuple[int, int]:
    """Atomically writes a ``GMCPXRF1`` bidirectional CSR cache file.

    Returns ``(unique_target_count, total_edge_count)``.
    """
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    to_pairs: list[tuple[int, int]] = []
    from_pairs: list[tuple[int, int]] = []
    for item in edges:
        if isinstance(item, XrefEdge):
            src = int(item.from_addr) & ADDR_MASK
            dst = int(item.to_addr) & ADDR_MASK
            kind = _normalize_kind(item.kind)
        else:
            raw_src, raw_dst, raw_kind = item
            src = int(raw_src) & ADDR_MASK
            dst = int(raw_dst) & ADDR_MASK
            kind = _normalize_kind(raw_kind)
        to_pairs.append((dst, _pack_edge(src, kind)))
        from_pairs.append((src, _pack_edge(dst, kind)))

    to_keys, to_rowptr, to_edges = _build_csr(to_pairs)
    from_keys, from_rowptr, from_edges = _build_csr(from_pairs)

    n_to = len(to_keys)
    edge_count = len(to_edges)
    n_from = len(from_keys)

    to_keys_off = HEADER_SIZE
    to_rowptr_off = _align64(to_keys_off + n_to * 8)
    to_edges_off = _align64(to_rowptr_off + len(to_rowptr) * 4)
    from_keys_off = _align64(to_edges_off + edge_count * 8)
    from_rowptr_off = _align64(from_keys_off + n_from * 8)
    from_edges_off = _align64(from_rowptr_off + len(from_rowptr) * 4)

    header = bytearray(HEADER_SIZE)
    HEADER_STRUCT.pack_into(
        header,
        0,
        MAGIC,
        VERSION,
        int(flags) & 0xFFFFFFFF,
        n_to,
        edge_count,
        n_from,
        to_keys_off,
        to_rowptr_off,
        to_edges_off,
        from_keys_off,
        from_rowptr_off,
        from_edges_off,
    )

    tmp_path = out_path.with_name(f"{out_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    moved = False
    try:
        with tmp_path.open("wb") as fh:
            fh.write(header)

            def _write_u64_section(offset: int, values: list[int]) -> None:
                fh.seek(offset)
                if values:
                    fh.write(struct.pack(f"<{len(values)}Q", *values))

            def _write_u32_section(offset: int, values: list[int]) -> None:
                fh.seek(offset)
                if values:
                    fh.write(struct.pack(f"<{len(values)}I", *values))

            _write_u64_section(to_keys_off, to_keys)
            _write_u32_section(to_rowptr_off, to_rowptr)
            _write_u64_section(to_edges_off, to_edges)
            _write_u64_section(from_keys_off, from_keys)
            _write_u32_section(from_rowptr_off, from_rowptr)
            _write_u64_section(from_edges_off, from_edges)

            expected_end = from_edges_off + len(from_edges) * 8
            fh.seek(0, os.SEEK_END)
            if fh.tell() < expected_end:
                fh.seek(expected_end - 1)
                fh.write(b"\x00")
            fh.flush()

        os.replace(tmp_path, out_path)
        moved = True
    finally:
        if not moved and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    return n_to, edge_count


class XrefCache:
    """Zero-copy read-only ``mmap`` reader for a ``GMCPXRF1`` CSR xref cache."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._closed = False
        self._views: list[memoryview] = []
        self._file = self.path.open("rb")
        self._mmap: mmap.mmap | None = None
        try:
            file_size = os.fstat(self._file.fileno()).st_size
            if file_size < HEADER_SIZE:
                raise ValueError(
                    f"Invalid xref cache {self.path}: size {file_size} < header {HEADER_SIZE}"
                )
            mm = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            self._mmap = mm
            (
                magic,
                version,
                flags,
                n_to,
                edge_count,
                n_from,
                to_keys_off,
                to_rowptr_off,
                to_edges_off,
                from_keys_off,
                from_rowptr_off,
                from_edges_off,
            ) = HEADER_STRUCT.unpack_from(mm, 0)

            if magic != MAGIC:
                raise ValueError(f"Invalid xref cache magic: {magic!r} (expected {MAGIC!r})")
            if version != VERSION:
                raise ValueError(f"Unsupported xref cache version: {version} (expected {VERSION})")

            self.version = version
            self.flags = flags
            self.unique_target_count = n_to
            self.edge_count = edge_count
            self.unique_source_count = n_from

            self._validate_bounds(file_size, to_keys_off, n_to * 8, "to_keys")
            self._validate_bounds(file_size, to_rowptr_off, (n_to + 1) * 4, "to_rowptr")
            self._validate_bounds(file_size, to_edges_off, edge_count * 8, "to_edges")
            self._validate_bounds(file_size, from_keys_off, n_from * 8, "from_keys")
            self._validate_bounds(file_size, from_rowptr_off, (n_from + 1) * 4, "from_rowptr")
            self._validate_bounds(file_size, from_edges_off, edge_count * 8, "from_edges")

            root_view = memoryview(mm)
            self._views.append(root_view)

            self._to_keys = self._make_u64_view(root_view, to_keys_off, n_to)
            self._to_rowptr = self._make_u32_view(root_view, to_rowptr_off, n_to + 1)
            self._to_edges = self._make_u64_view(root_view, to_edges_off, edge_count)
            self._from_keys = self._make_u64_view(root_view, from_keys_off, n_from)
            self._from_rowptr = self._make_u32_view(root_view, from_rowptr_off, n_from + 1)
            self._from_edges = self._make_u64_view(root_view, from_edges_off, edge_count)

            if self._to_rowptr[0] != 0 or self._to_rowptr[n_to] != edge_count:
                raise ValueError("Corrupt to_rowptr bounds in xref cache")
            if self._from_rowptr[0] != 0 or self._from_rowptr[n_from] != edge_count:
                raise ValueError("Corrupt from_rowptr bounds in xref cache")
        except Exception:
            self.close()
            raise

    @staticmethod
    def _validate_bounds(file_size: int, offset: int, length: int, name: str) -> None:
        if offset < HEADER_SIZE or length < 0 or offset + length > file_size:
            raise ValueError(
                f"Section {name} out of bounds: offset={offset}, length={length}, file_size={file_size}"
            )

    def _make_u64_view(self, root: memoryview, offset: int, count: int) -> Sequence[int]:
        if sys.byteorder == "little":
            sl = root[offset : offset + count * 8]
            self._views.append(sl)
            casted = sl.cast("Q")
            self._views.append(casted)
            return casted
        return _StructArrayView(root, offset, count, "<Q", 8)

    def _make_u32_view(self, root: memoryview, offset: int, count: int) -> Sequence[int]:
        if sys.byteorder == "little":
            sl = root[offset : offset + count * 4]
            self._views.append(sl)
            casted = sl.cast("I")
            self._views.append(casted)
            return casted
        return _StructArrayView(root, offset, count, "<I", 4)

    def query_to(self, target_addr: int, limit: int | None = None) -> list[XrefEdge]:
        """Returns incoming edges targeting ``target_addr`` in O(log N) time."""
        if self._closed:
            raise ValueError("XrefCache is closed")
        if self.unique_target_count == 0:
            return []
        if limit is not None and limit <= 0:
            return []

        key = int(target_addr) & ADDR_MASK
        idx = bisect.bisect_left(self._to_keys, key)
        if idx >= self.unique_target_count or self._to_keys[idx] != key:
            return []

        start = int(self._to_rowptr[idx])
        end = int(self._to_rowptr[idx + 1])
        if limit is not None:
            end = min(end, start + limit)

        edges = self._to_edges
        result: list[XrefEdge] = []
        for pos in range(start, end):
            packed = int(edges[pos])
            kind = (packed >> 56) & 0xFF
            src = packed & ADDR_MASK
            result.append(XrefEdge(from_addr=src, to_addr=key, kind=kind))
        return result

    def query_from(self, source_addr: int, limit: int | None = None) -> list[XrefEdge]:
        """Returns outgoing edges originating at ``source_addr`` in O(log N) time."""
        if self._closed:
            raise ValueError("XrefCache is closed")
        if self.unique_source_count == 0:
            return []
        if limit is not None and limit <= 0:
            return []

        key = int(source_addr) & ADDR_MASK
        idx = bisect.bisect_left(self._from_keys, key)
        if idx >= self.unique_source_count or self._from_keys[idx] != key:
            return []

        start = int(self._from_rowptr[idx])
        end = int(self._from_rowptr[idx + 1])
        if limit is not None:
            end = min(end, start + limit)

        edges = self._from_edges
        result: list[XrefEdge] = []
        for pos in range(start, end):
            packed = int(edges[pos])
            kind = (packed >> 56) & 0xFF
            dst = packed & ADDR_MASK
            result.append(XrefEdge(from_addr=key, to_addr=dst, kind=kind))
        return result

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for view in reversed(self._views):
                try:
                    view.release()
                except Exception:
                    pass
            self._views.clear()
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

    def __enter__(self) -> XrefCache:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def open_existing_xref_cache(path: Path | str) -> XrefCache | None:
    """Opens an existing ``GMCPXRF1`` cache file, returning ``None`` if absent or invalid."""
    cache_path = Path(path)
    if not cache_path.is_file():
        return None
    try:
        return XrefCache(cache_path)
    except Exception:
        _LOGGER.warning("Failed to open existing xref cache: %s", cache_path, exc_info=True)
        return None


def remove_xref_cache_file(path: Path | str) -> bool:
    """Removes a stale ``.mcp_xrefs.bin`` CSR cache file if present.

    Returns ``True`` if a file existed and was removed, ``False`` otherwise.
    """
    cache_path = Path(path)
    try:
        cache_path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        _LOGGER.warning("Failed to remove stale xref cache: %s", cache_path, exc_info=True)
        return False
