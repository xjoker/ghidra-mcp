"""零 JVM 只读二进制种子目录（Mach-O / ELF64 / PE32+）。

通过定向 seek（绝不整文件读取）从 Mach-O LC_FUNCTION_STARTS / LC_DATA_IN_CODE、
ELF64 .eh_frame / .symtab / .dynsym 与 PE32+ .pdata / Export Directory 提取函数目录，
支持 O(log N) 归属查询、分页/模式检索以及原子 JSON 持久化。
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from . import elf, macho, pe

_SCHEMA_VERSION = 1
_MAX_UNBOUNDED_FUNCTION_SPAN = 4 * 1024 * 1024  # 4 MiB 上限，防止越界垃圾地址误命中

_MACHO_SEED_MAGICS = frozenset(
    {
        b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64 (LE)
        b"\xfe\xed\xfa\xcf",  # MH_CIGAM_64 (BE)
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC
        b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
    }
)


@dataclass(frozen=True, slots=True)
class SeedFunction:
    entry: int
    end: int | None
    name: str
    source: str  # e.g. "macho_func_starts", "elf_eh_frame", "elf_symtab", "pe_pdata", "pe_export"


def _func_entry(fn: SeedFunction) -> int:
    return fn.entry


def _range_start(span: tuple[int, int]) -> int:
    return span[0]


def _normalize_arch(raw: str) -> str:
    low = raw.strip().lower()
    if low in {"arm64", "arm64e", "arm64v8", "arm64ec", "aarch64"}:
        return "aarch64"
    if low in {"x86_64", "x86_64h", "amd64"}:
        return "x86_64"
    if low in {"i386", "i486", "i586", "i686", "x86"}:
        return "x86"
    if low in {"arm", "armnt"} or low.startswith("armv"):
        return "arm"
    return low


def _is_synthetic_name(name: str) -> bool:
    return not name or name.startswith("FUN_")


def _normalize_functions(
    raw: tuple[tuple[int, int | None, str, str], ...] | list[SeedFunction],
) -> tuple[SeedFunction, ...]:
    by_entry: dict[int, SeedFunction] = {}
    for item in raw:
        if isinstance(item, SeedFunction):
            fn = item
        else:
            entry, end, name, source = item
            fn = SeedFunction(
                entry=int(entry),
                end=int(end) if end is not None else None,
                name=str(name) or f"FUN_{int(entry):x}",
                source=str(source),
            )
        if fn.end is not None and fn.end <= fn.entry:
            fn = SeedFunction(entry=fn.entry, end=None, name=fn.name, source=fn.source)
        existing = by_entry.get(fn.entry)
        if existing is None:
            by_entry[fn.entry] = fn
            continue
        merged_name = existing.name
        if _is_synthetic_name(existing.name) and not _is_synthetic_name(fn.name):
            merged_name = fn.name
        merged_end = existing.end if existing.end is not None else fn.end
        by_entry[fn.entry] = SeedFunction(
            entry=existing.entry,
            end=merged_end,
            name=merged_name,
            source=existing.source,
        )
    return tuple(by_entry[k] for k in sorted(by_entry))


def _normalize_ranges(
    raw: tuple[tuple[int, int], ...] | list[tuple[int, int]],
) -> tuple[tuple[int, int], ...]:
    valid = sorted((int(start), int(end)) for start, end in raw if int(end) > int(start))
    if not valid:
        return ()
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return tuple(merged)


@dataclass(frozen=True, slots=True)
class SeedCatalog:
    format: str  # "macho" | "elf" | "pe"
    arch: str  # e.g. "aarch64" | "x86_64" | "x86" | "arm"
    image_base: int
    functions: tuple[SeedFunction, ...]  # sorted ascending by entry, deduplicated
    data_in_code: tuple[tuple[int, int], ...]  # sorted (start, end) ranges to exclude
    file_size: int
    file_mtime_ns: int

    def lookup_enclosing(self, addr: int) -> SeedFunction | None:
        if self.data_in_code:
            dic_idx = bisect_right(self.data_in_code, addr, key=_range_start) - 1
            if dic_idx >= 0:
                start, end = self.data_in_code[dic_idx]
                if start <= addr < end:
                    return None

        if not self.functions:
            return None

        idx = bisect_right(self.functions, addr, key=_func_entry) - 1
        if idx < 0:
            return None

        fn = self.functions[idx]
        if fn.end is not None:
            return fn if fn.entry <= addr < fn.end else None

        upper = fn.entry + _MAX_UNBOUNDED_FUNCTION_SPAN
        if idx + 1 < len(self.functions):
            next_entry = self.functions[idx + 1].entry
            if next_entry < upper:
                upper = next_entry
        return fn if fn.entry <= addr < upper else None

    def query(
        self, pattern: str | None = None, *, offset: int = 0, limit: int = 100
    ) -> tuple[list[SeedFunction], int]:
        start = max(0, offset)
        count = max(0, limit)
        if pattern:
            needle = pattern.lower()
            matched = [fn for fn in self.functions if needle in fn.name.lower()]
            return matched[start : start + count], len(matched)
        return list(self.functions[start : start + count]), len(self.functions)


def seed_catalog_path(program_dir: Path) -> Path:
    return program_dir / ".mcp_seeds.json"


def extract_seed_catalog(binary_path: Path) -> SeedCatalog | None:
    """从磁盘二进制路径提取零 JVM 只读种子目录；不支持或损坏的格式返回 None。"""

    try:
        st = binary_path.stat()
    except OSError:
        return None
    if not binary_path.is_file() or st.st_size < 4:
        return None

    file_size = st.st_size
    file_mtime_ns = st.st_mtime_ns

    try:
        with binary_path.open("rb") as stream:

            def _read(offset: int, length: int) -> bytes:
                if offset < 0 or length <= 0 or offset >= file_size:
                    return b""
                stream.seek(offset)
                return stream.read(min(length, file_size - offset))

            magic = _read(0, 4)
            if len(magic) < 4:
                return None

            if magic in _MACHO_SEED_MAGICS:
                m_data = macho.extract_macho_seeds(_read, file_size)
                if m_data is None:
                    return None
                return SeedCatalog(
                    format="macho",
                    arch=_normalize_arch(m_data.arch),
                    image_base=m_data.image_base,
                    functions=_normalize_functions(m_data.functions),
                    data_in_code=_normalize_ranges(m_data.data_in_code),
                    file_size=file_size,
                    file_mtime_ns=file_mtime_ns,
                )

            if magic == b"\x7fELF":
                e_data = elf.extract_elf_seeds(_read, file_size)
                if e_data is None:
                    return None
                return SeedCatalog(
                    format="elf",
                    arch=_normalize_arch(e_data.arch),
                    image_base=e_data.image_base,
                    functions=_normalize_functions(e_data.functions),
                    data_in_code=(),
                    file_size=file_size,
                    file_mtime_ns=file_mtime_ns,
                )

            if magic[:2] == b"MZ":
                p_data = pe.extract_pe_seeds(_read, file_size)
                if p_data is None:
                    return None
                return SeedCatalog(
                    format="pe",
                    arch=_normalize_arch(p_data.arch),
                    image_base=p_data.image_base,
                    functions=_normalize_functions(p_data.functions),
                    data_in_code=(),
                    file_size=file_size,
                    file_mtime_ns=file_mtime_ns,
                )
    except OSError:
        return None

    return None


def save_seed_catalog(catalog: SeedCatalog, path: Path) -> None:
    """将 SeedCatalog 原子写入 JSON 文件（同目录临时文件 + os.replace）。"""

    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "format": catalog.format,
        "arch": catalog.arch,
        "image_base": catalog.image_base,
        "file_size": catalog.file_size,
        "file_mtime_ns": catalog.file_mtime_ns,
        "functions": [
            [fn.entry, fn.end, fn.name, fn.source] for fn in catalog.functions
        ],
        "data_in_code": [[start, end] for start, end in catalog.data_in_code],
    }

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            json.dump(payload, handle, separators=(",", ":"), ensure_ascii=False)
            handle.flush()
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def load_seed_catalog(path: Path) -> SeedCatalog | None:
    """从 JSON 文件加载 SeedCatalog；不存在、损坏或版本不匹配时返回 None。"""

    if not path.is_file():
        return None
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None

    if not isinstance(data, dict) or data.get("schema_version") != _SCHEMA_VERSION:
        return None

    try:
        fmt = str(data["format"])
        if fmt not in {"macho", "elf", "pe"}:
            return None
        arch = str(data["arch"])
        image_base = int(data["image_base"])
        file_size = int(data["file_size"])
        file_mtime_ns = int(data["file_mtime_ns"])

        raw_funcs = data.get("functions")
        raw_dic = data.get("data_in_code")
        if not isinstance(raw_funcs, list) or not isinstance(raw_dic, list):
            return None

        parsed_funcs: list[SeedFunction] = []
        for item in raw_funcs:
            if not isinstance(item, list) or len(item) != 4:
                return None
            entry, end, name, source = item
            parsed_funcs.append(
                SeedFunction(
                    entry=int(entry),
                    end=int(end) if end is not None else None,
                    name=str(name),
                    source=str(source),
                )
            )

        parsed_dic: list[tuple[int, int]] = []
        for span in raw_dic:
            if not isinstance(span, list) or len(span) != 2:
                return None
            parsed_dic.append((int(span[0]), int(span[1])))

        return SeedCatalog(
            format=fmt,
            arch=arch,
            image_base=image_base,
            functions=_normalize_functions(parsed_funcs),
            data_in_code=_normalize_ranges(parsed_dic),
            file_size=file_size,
            file_mtime_ns=file_mtime_ns,
        )
    except (KeyError, TypeError, ValueError):
        return None
