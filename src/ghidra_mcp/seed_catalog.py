"""零 JVM 只读二进制种子目录（Mach-O / ELF64 / PE32+）。"""
from __future__ import annotations

from bisect import bisect_right
from contextlib import suppress
from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from . import elf, macho, pe

_SCHEMA_VERSION, _MAX_UNBOUNDED_FUNCTION_SPAN = 1, 4 * 1024 * 1024
_MACHO_SEED_MAGICS = frozenset({b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"})
_ARCH_ALIASES = {
    **dict.fromkeys(("arm64", "arm64e", "arm64v8", "arm64ec", "aarch64"), "aarch64"),
    **dict.fromkeys(("x86_64", "x86_64h", "amd64"), "x86_64"),
    **dict.fromkeys(("i386", "i486", "i586", "i686", "x86"), "x86"),
    **dict.fromkeys(("arm", "armnt"), "arm"),
}

@dataclass(frozen=True, slots=True)
class SeedFunction:
    entry: int
    end: int | None
    name: str
    source: str

def _normalize_arch(raw: str) -> str:
    low = raw.strip().lower()
    return _ARCH_ALIASES.get(low, "arm" if low.startswith("armv") else low)

def _normalize_functions(
    raw: tuple[tuple[int, int | None, str, str], ...] | list[SeedFunction],
) -> tuple[SeedFunction, ...]:
    by_entry: dict[int, SeedFunction] = {}
    for item in raw:
        if isinstance(item, SeedFunction):
            fn = item
        else:
            e_int = int(item[0])
            fn = SeedFunction(e_int, int(item[1]) if item[1] is not None else None, str(item[2]) or f"FUN_{e_int:x}", str(item[3]))
        if fn.end is not None and fn.end <= fn.entry:
            fn = SeedFunction(fn.entry, None, fn.name, fn.source)
        if (ex := by_entry.get(fn.entry)) is None:
            by_entry[fn.entry] = fn
        else:
            use_new = (not ex.name or ex.name.startswith("FUN_")) and bool(fn.name) and not fn.name.startswith("FUN_")
            by_entry[fn.entry] = SeedFunction(ex.entry, ex.end if ex.end is not None else fn.end, fn.name if use_new else ex.name, ex.source)
    return tuple(by_entry[k] for k in sorted(by_entry))

def _normalize_ranges(raw: tuple[tuple[int, int], ...] | list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    valid = sorted((int(s), int(e)) for s, e in raw if int(e) > int(s))
    if not valid:
        return ()
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        ps, pe_ = merged[-1]
        if start <= pe_:
            if end > pe_:
                merged[-1] = (ps, end)
        else:
            merged.append((start, end))
    return tuple(merged)

@dataclass(frozen=True, slots=True)
class SeedCatalog:
    format: str
    arch: str
    image_base: int
    functions: tuple[SeedFunction, ...]
    data_in_code: tuple[tuple[int, int], ...]
    file_size: int
    file_mtime_ns: int

    def lookup_enclosing(self, addr: int) -> SeedFunction | None:
        if self.data_in_code:
            di = bisect_right(self.data_in_code, addr, key=lambda sp: sp[0]) - 1
            if di >= 0 and self.data_in_code[di][0] <= addr < self.data_in_code[di][1]:
                return None
        if not self.functions or (idx := bisect_right(self.functions, addr, key=lambda fn: fn.entry) - 1) < 0:
            return None
        fn = self.functions[idx]
        if fn.end is not None:
            return fn if fn.entry <= addr < fn.end else None
        upper = fn.entry + _MAX_UNBOUNDED_FUNCTION_SPAN
        if idx + 1 < len(self.functions):
            upper = min(upper, self.functions[idx + 1].entry)
        return fn if fn.entry <= addr < upper else None

    def query(self, pattern: str | None = None, *, offset: int = 0, limit: int = 100) -> tuple[list[SeedFunction], int]:
        start, count = max(0, offset), max(0, limit)
        if pattern:
            needle = pattern.lower()
            matched = [fn for fn in self.functions if needle in fn.name.lower()]
            return matched[start : start + count], len(matched)
        return list(self.functions[start : start + count]), len(self.functions)

def seed_catalog_path(program_dir: Path) -> Path:
    return program_dir / ".mcp_seeds.json"

def extract_seed_catalog(binary_path: Path) -> SeedCatalog | None:
    try:
        st = binary_path.stat()
    except OSError:
        return None
    if not binary_path.is_file() or st.st_size < 4:
        return None
    file_size, file_mtime_ns = st.st_size, st.st_mtime_ns
    try:
        with binary_path.open("rb") as stream:
            def _read(offset: int, length: int) -> bytes:
                if offset < 0 or length <= 0 or offset >= file_size:
                    return b""
                stream.seek(offset)
                return stream.read(min(length, file_size - offset))

            if len(magic := _read(0, 4)) < 4:
                return None
            if magic in _MACHO_SEED_MAGICS:
                fmt, ex = "macho", macho.extract_macho_seeds(_read, file_size)
            elif magic == b"\x7fELF":
                fmt, ex = "elf", elf.extract_elf_seeds(_read, file_size)
            elif magic[:2] == b"MZ":
                fmt, ex = "pe", pe.extract_pe_seeds(_read, file_size)
            else:
                return None
            if ex is None:
                return None
            raw_dic = getattr(ex, "data_in_code", ()) if fmt == "macho" else ()
            return SeedCatalog(
                fmt, _normalize_arch(ex.arch), ex.image_base, _normalize_functions(ex.functions),
                _normalize_ranges(raw_dic) if raw_dic else (), file_size, file_mtime_ns,
            )
    except OSError:
        return None

def save_seed_catalog(catalog: SeedCatalog, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION, "format": catalog.format, "arch": catalog.arch,
        "image_base": catalog.image_base, "file_size": catalog.file_size, "file_mtime_ns": catalog.file_mtime_ns,
        "functions": [[fn.entry, fn.end, fn.name, fn.source] for fn in catalog.functions],
        "data_in_code": [[s, e] for s, e in catalog.data_in_code],
    }
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as handle:
            tmp_path = handle.name
            json.dump(payload, handle, separators=(",", ":"), ensure_ascii=False)
            handle.flush()
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            with suppress(OSError):
                os.unlink(tmp_path)
        raise

def load_seed_catalog(path: Path) -> SeedCatalog | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != _SCHEMA_VERSION:
        return None
    try:
        if (fmt := str(data["format"])) not in {"macho", "elf", "pe"}:
            return None
        raw_funcs, raw_dic = data.get("functions"), data.get("data_in_code")
        if not isinstance(raw_funcs, list) or not isinstance(raw_dic, list):
            return None
        if any(not isinstance(it, list) or len(it) != 4 for it in raw_funcs) or any(not isinstance(sp, list) or len(sp) != 2 for sp in raw_dic):
            return None
        return SeedCatalog(
            fmt, str(data["arch"]), int(data["image_base"]),
            _normalize_functions([SeedFunction(int(e), int(end) if end is not None else None, str(n), str(s)) for e, end, n, s in raw_funcs]),
            _normalize_ranges([(int(s), int(e)) for s, e in raw_dic]),
            int(data["file_size"]), int(data["file_mtime_ns"]),
        )
    except (KeyError, TypeError, ValueError):
        return None
