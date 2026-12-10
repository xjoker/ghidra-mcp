"""ELF 头、动态段、注释段与保护措施：纯 Python，只按需读取文件字节，不依赖 JVM。

输入是 `read(offset, length) -> bytes` 与文件总长；任何畸形输入只会抛 ElfError，读取量有界。
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
import math
import re
import struct
from typing import Any

from .formats import _ELF_MACHINES, _ELF_OS_ABIS, _ELF_TYPES

Reader = Callable[[int, int], bytes]

_MAX_TABLE_BYTES = 4 * 1024 * 1024
_MAX_STRING_TABLE_BYTES = 32 * 1024 * 1024
_MAX_SYMBOLS = 1_000_000
_CHAIN_WORDS_PER_READ = 64 * 1024
_MAX_NEEDED = 1024
_MAX_NOTE_BYTES = 64 * 1024
_MAX_ENTROPY_BYTES = 8 * 1024 * 1024
_ENTROPY_CHUNK = 1024 * 1024
_MAX_COMMENT_BYTES = 8192
_MAX_INTERP_BYTES = 4096
_MAX_MODINFO_BYTES = 64 * 1024
_MAX_SYMTAB_BYTES = 8 * 1024 * 1024
_MAX_DEBUGLINK_BYTES = 4096
_HIGH_ENTROPY = 7.2
_PACKED_MIN_BYTES = 4096
_FEW_IMPORTS = 5
_FEW_IMPORTS_MIN_CODE = 32 * 1024
_UPX_SCAN_BYTES = 8192

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 1, 2, 3, 4
PT_GNU_STACK, PT_GNU_RELRO, PT_GNU_PROPERTY = 0x6474E551, 0x6474E552, 0x6474E553
PF_X, PF_W = 1, 2
SHT_SYMTAB, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 7, 8, 11
SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PREINIT_ARRAY = 14, 15, 16
SHN_UNDEF = 0
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
STT_GNU_IFUNC = 10
STV_HIDDEN = 2
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_INIT, DT_FINI = (
    0,
    1,
    4,
    5,
    6,
    10,
    12,
    13,
)
DT_SONAME, DT_RPATH, DT_BIND_NOW, DT_INIT_ARRAY, DT_FINI_ARRAY = 14, 15, 24, 25, 26
DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ, DT_RUNPATH, DT_FLAGS, DT_PREINIT_ARRAY = 27, 28, 29, 30, 32
DT_PREINIT_ARRAYSZ, DT_TEXTREL, DT_GNU_HASH, DT_FLAGS_1 = 33, 22, 0x6FFFFEF5, 0x6FFFFFFB
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 4, 8, 1, 0x08000000
NT_GNU_BUILD_ID, NT_GNU_PROPERTY_TYPE_0, NT_ANDROID_IDENT, NT_GO_BUILDID = 3, 5, 1, 4
GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000000, 0xC0000002
GNU_PROPERTY_X86_FEATURE_1_IBT, GNU_PROPERTY_X86_FEATURE_1_SHSTK = 0x1, 0x2
GNU_PROPERTY_AARCH64_FEATURE_1_BTI, GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 0x1, 0x2

_SECTION_FLAGS = ((0x1, "W"), (0x2, "A"), (0x4, "X"))
_FORTIFIED = re.compile(r"__\w+_chk")
_CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_guard"})
_GO_SECTIONS = frozenset({".gopclntab", ".go.buildinfo", ".note.go.buildid"})
_CLANG_VERSION = re.compile(r"clang\s+version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)
_GCC_VERSION = re.compile(r"GCC:\s*(?:\([^)]*\)\s*)?([0-9]+(?:\.[0-9]+)+)")
_RUSTC_VERSION = re.compile(r"rustc\s+version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)


class ElfError(ValueError):
    """输入不是可解析的 ELF，或结构越界。"""


@dataclass(frozen=True, slots=True)
class Segment:
    kind: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int = 4


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    entsize: int
    align: int = 4


@dataclass(slots=True)
class Layout:
    """逐步解析时共用的头部信息。"""

    read: Reader
    size: int
    bits: int
    endian: str  # "<" 或 ">"
    machine: int
    file_type: int
    entry: int
    flags: int
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    section_table_ok: bool = True
    dynamic: dict[int, int] = field(default_factory=dict)
    dynamic_entries: list[tuple[int, int]] = field(default_factory=list)

    def unpack(self, fmt: str, offset: int, length: int) -> tuple[Any, ...]:
        data = self.read(offset, length)
        if len(data) != length:
            raise ElfError("文件在结构中途结束")
        return struct.unpack(self.endian + fmt, data)

    def offset_of(self, vaddr: int) -> int | None:
        for segment in self.segments:
            if (
                segment.kind == PT_LOAD
                and segment.vaddr <= vaddr < segment.vaddr + segment.filesz
                and segment.offset + (vaddr - segment.vaddr) < self.size
            ):
                return segment.offset + (vaddr - segment.vaddr)
        return None

    def read_vaddr(self, vaddr: int, length: int) -> bytes:
        offset = self.offset_of(vaddr)
        if offset is None:
            return b""
        return self.read(offset, min(length, self.size - offset))


def _check_table(layout: Layout, offset: int, count: int, entry_size: int, what: str) -> None:
    if count * entry_size > _MAX_TABLE_BYTES:
        raise ElfError(f"{what}过大")
    if offset + count * entry_size > layout.size:
        raise ElfError(f"{what}超出文件范围")


def _read_header(read: Reader, size: int) -> Layout:
    ident = read(0, 16)
    if len(ident) < 16 or ident[:4] != b"\x7fELF":
        raise ElfError("不是 ELF 文件")
    if ident[4] not in (1, 2) or ident[5] not in (1, 2):
        raise ElfError("ELF 的位数或字节序标记非法")
    bits = 32 if ident[4] == 1 else 64
    endian = "<" if ident[5] == 1 else ">"
    fmt, length = ("HHIIIIIHHHHHH", 52 - 16) if bits == 32 else ("HHIQQQIHHHHHH", 64 - 16)
    data = read(16, length)
    if len(data) != length:
        raise ElfError("ELF 头被截断")
    values = struct.unpack(endian + fmt, data)
    file_type, machine, _version, entry, phoff, shoff, flags = values[:7]
    _ehsize, phentsize, phnum, shentsize, shnum, shstrndx = values[7:]
    layout = Layout(read, size, bits, endian, machine, file_type, entry, flags)
    layout.segments = _read_segments(layout, phoff, phentsize, phnum)
    layout.sections, layout.section_table_ok = _read_sections(
        layout, shoff, shentsize, shnum, shstrndx
    )
    return layout


def _read_segments(layout: Layout, offset: int, entry_size: int, count: int) -> list[Segment]:
    expected = 32 if layout.bits == 32 else 56
    if count == 0:
        return []
    if entry_size < expected:
        raise ElfError("程序头表项大小非法")
    _check_table(layout, offset, count, entry_size, "程序头表")
    fmt = "IIIIIIII" if layout.bits == 32 else "IIQQQQQQ"
    segments = []
    for index in range(count):
        row = layout.unpack(fmt, offset + index * entry_size, expected)
        if layout.bits == 32:
            kind, p_offset, vaddr, _paddr, filesz, memsz, flags, align = row
        else:
            kind, flags, p_offset, vaddr, _paddr, filesz, memsz, align = row
        segments.append(Segment(kind, flags, p_offset, vaddr, filesz, memsz, align))
    return segments


def _read_sections(
    layout: Layout, offset: int, entry_size: int, count: int, names_index: int
) -> tuple[list[Section], bool]:
    """节头表；缺失或越界时返回空表与 False（常见于加壳或被刻意破坏的库）。"""

    if offset == 0:
        return [], False
    expected = 40 if layout.bits == 32 else 64
    fmt = "IIIIIIIIII" if layout.bits == 32 else "IIQQQQIIQQ"
    try:
        if entry_size < expected or offset + expected > layout.size:
            return [], False
        if count == 0:  # 扩展编号：真实数量在第 0 项的 sh_size
            count = int(layout.unpack(fmt, offset, expected)[5])
        if count == 0:
            return [], False
        if names_index == 0xFFFF:
            names_index = int(layout.unpack(fmt, offset, expected)[6])
        _check_table(layout, offset, count, entry_size, "节头表")
        rows = [layout.unpack(fmt, offset + index * entry_size, expected) for index in range(count)]
    except ElfError:
        return [], False
    # 两种位宽的字段顺序相同：name, type, flags, addr, offset, size, link, info, addralign, entsize。
    raw = [(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[9], r[8]) for r in rows]
    names = b""
    if 0 <= names_index < len(raw):
        _name, _kind, _flags, _addr, strings_offset, strings_size, _link, _ent, _align = raw[
            names_index
        ]
        if strings_offset + strings_size <= layout.size and strings_size <= _MAX_TABLE_BYTES:
            names = layout.read(strings_offset, strings_size)
    sections = [
        Section(_cstring(names, name), kind, flags, addr, off, sz, link, ent, align)
        for name, kind, flags, addr, off, sz, link, ent, align in raw
    ]
    return sections, True


def _cstring(blob: bytes, offset: int, limit: int = 1024) -> str:
    if not 0 <= offset < len(blob):
        return ""
    end = blob.find(b"\0", offset, offset + limit)
    return blob[offset : len(blob) if end < 0 else end].decode("utf-8", errors="replace")


# ---- 动态段 -------------------------------------------------------------------------------------


def _read_dynamic(layout: Layout) -> None:
    segment = next((item for item in layout.segments if item.kind == PT_DYNAMIC), None)
    if segment is None:
        return
    entry = 8 if layout.bits == 32 else 16
    length = min(segment.filesz, _MAX_TABLE_BYTES, max(0, layout.size - segment.offset))
    data = layout.read(segment.offset, length)
    fmt = "iI" if layout.bits == 32 else "qQ"
    for tag, value in struct.iter_unpack(layout.endian + fmt, data[: len(data) // entry * entry]):
        if tag == DT_NULL:
            break
        layout.dynamic_entries.append((tag, value))
        layout.dynamic.setdefault(tag, value)


def _string_table(layout: Layout) -> bytes:
    start, length = layout.dynamic.get(DT_STRTAB), layout.dynamic.get(DT_STRSZ)
    if start is None or not length:
        return b""
    return layout.read_vaddr(start, min(length, _MAX_STRING_TABLE_BYTES))


def _dynamic_strings(layout: Layout, tag: int, strings: bytes) -> list[str]:
    found = [_cstring(strings, value) for key, value in layout.dynamic_entries if key == tag]
    return found[:_MAX_NEEDED]


def _split_paths(values: list[str]) -> list[str]:
    return [part for value in values for part in value.split(":") if part]


# ---- 符号 ---------------------------------------------------------------------------------------


def _symbol_count(layout: Layout) -> tuple[int, bool]:
    """动态符号数与是否触达上限：优先节头里 .dynsym 的大小，其次 DT_HASH 的 nchain，最后遍历 DT_GNU_HASH。"""

    entry = 16 if layout.bits == 32 else 24
    for section in layout.sections:
        if section.kind == SHT_DYNSYM and section.size:
            raw = section.size // entry
            return min(raw, _MAX_SYMBOLS), raw > _MAX_SYMBOLS
    hash_address = layout.dynamic.get(DT_HASH)
    if hash_address is not None:
        head = layout.read_vaddr(hash_address, 8)
        if len(head) == 8:
            raw = struct.unpack(layout.endian + "II", head)[1]
            return min(raw, _MAX_SYMBOLS), raw > _MAX_SYMBOLS
    gnu = layout.dynamic.get(DT_GNU_HASH)
    return (0, False) if gnu is None else _gnu_hash_symbol_count(layout, gnu)


def _gnu_hash_symbol_count(layout: Layout, address: int) -> tuple[int, bool]:
    head = layout.read_vaddr(address, 16)
    if len(head) < 16:
        return 0, False
    buckets, symoffset, bloom_size, _shift = struct.unpack(layout.endian + "IIII", head)
    word = layout.bits // 8
    if buckets > _MAX_SYMBOLS or bloom_size > _MAX_SYMBOLS:
        return 0, False
    bucket_bytes = layout.read_vaddr(address + 16 + bloom_size * word, buckets * 4)
    if len(bucket_bytes) != buckets * 4:
        return 0, False
    highest = max(struct.unpack(layout.endian + f"{buckets}I", bucket_bytes), default=0)
    if highest < symoffset:
        return min(symoffset, _MAX_SYMBOLS), symoffset > _MAX_SYMBOLS
    if highest >= _MAX_SYMBOLS:
        return _MAX_SYMBOLS, True
    chain = address + 16 + bloom_size * word + buckets * 4
    index = highest
    # 链按块读：逐个 4 字节读时，每次都要在全部程序头里找所在段。
    while index < _MAX_SYMBOLS:
        words = min(_CHAIN_WORDS_PER_READ, _MAX_SYMBOLS - index)
        data = layout.read_vaddr(chain + (index - symoffset) * 4, words * 4)
        values = struct.unpack(layout.endian + f"{len(data) // 4}I", data[: len(data) // 4 * 4])
        for value in values:
            index += 1
            if value & 1:
                return index, False
        if len(values) < words:
            return 0, False
    return _MAX_SYMBOLS, True


@dataclass(frozen=True, slots=True)
class DynamicSymbols:
    imported: tuple[str, ...]
    exported: int
    total: int
    truncated: bool = False
    ifunc_count: int = 0


def _dynamic_symbols(layout: Layout, strings: bytes) -> DynamicSymbols:
    address = layout.dynamic.get(DT_SYMTAB)
    count, truncated = _symbol_count(layout) if address is not None else (0, False)
    if address is None or count == 0:
        return DynamicSymbols((), 0, 0, truncated, 0)
    entry = 16 if layout.bits == 32 else 24
    data = layout.read_vaddr(address, count * entry)
    count = len(data) // entry
    imported: list[str] = []
    exported = 0
    ifunc_count = 0
    for index in range(1, count):  # 第 0 项是保留的空符号
        row = data[index * entry : (index + 1) * entry]
        if layout.bits == 32:
            name, _value, _size, info, other, shndx = struct.unpack(layout.endian + "IIIBBH", row)
        else:
            name, info, other, shndx, _value, _size = struct.unpack(layout.endian + "IBBHQQ", row)
        binding = info >> 4
        sym_type = info & 0xF
        if sym_type == STT_GNU_IFUNC:
            ifunc_count += 1
        if shndx == SHN_UNDEF:
            text = _cstring(strings, name)
            if text:
                imported.append(text)
        elif binding in (STB_GLOBAL, STB_WEAK) and (other & 3) != STV_HIDDEN:
            exported += 1
    return DynamicSymbols(tuple(imported), exported, max(count - 1, 0), truncated, ifunc_count)


@dataclass(frozen=True, slots=True)
class SymtabScan:
    present: bool
    has_canary: bool = False
    fortified: tuple[str, ...] = ()
    ifunc_count: int = 0


def _scan_symtab(layout: Layout) -> SymtabScan:
    """有界扫描 SHT_SYMTAB：静态 ELF 没有 .dynsym 时作为 canary/fortify/IFUNC 的回退。"""

    section = next((s for s in layout.sections if s.kind == SHT_SYMTAB), None)
    if section is None or section.kind == SHT_NOBITS:
        return SymtabScan(False)
    entry = 16 if layout.bits == 32 else 24
    if section.size < entry or section.offset >= layout.size:
        return SymtabScan(True)
    str_data = b""
    if 0 <= section.link < len(layout.sections):
        str_sec = layout.sections[section.link]
        if str_sec.kind != SHT_NOBITS and str_sec.offset < layout.size:
            str_len = min(str_sec.size, _MAX_STRING_TABLE_BYTES, layout.size - str_sec.offset)
            str_data = layout.read(str_sec.offset, str_len)
    sym_len = min(section.size, _MAX_SYMTAB_BYTES, layout.size - section.offset)
    data = layout.read(section.offset, sym_len)
    count = min(len(data) // entry, _MAX_SYMBOLS)
    has_canary = False
    fortified: set[str] = set()
    ifunc_count = 0
    for index in range(1, count):
        row = data[index * entry : (index + 1) * entry]
        if layout.bits == 32:
            name, _value, _size, info, _other, _shndx = struct.unpack(layout.endian + "IIIBBH", row)
        else:
            name, info, _other, _shndx, _value, _size = struct.unpack(layout.endian + "IBBHQQ", row)
        if (info & 0xF) == STT_GNU_IFUNC:
            ifunc_count += 1
        if str_data:
            text = _cstring(str_data, name)
            if text in _CANARY_SYMBOLS:
                has_canary = True
            elif text.startswith("__") and text.endswith("_chk") and _FORTIFIED.fullmatch(text):
                fortified.add(text)
    return SymtabScan(True, has_canary, tuple(sorted(fortified)), ifunc_count)


# ---- 注释段 -------------------------------------------------------------------------------------


def _notes(layout: Layout) -> list[tuple[str, int, bytes]]:
    """PT_NOTE / PT_GNU_PROPERTY（没有程序头时用 SHT_NOTE 节）里的 (名称, 类型, 描述)。"""

    spans: list[tuple[int, int, int]] = []
    seen: set[tuple[int, int]] = set()

    def _add_span(offset: int, length: int, align: int) -> None:
        key = (offset, length)
        if length > 0 and key not in seen:
            seen.add(key)
            spans.append((offset, length, align))

    has_pt_note = False
    has_pt_prop = False
    for s in layout.segments:
        if s.kind == PT_NOTE:
            has_pt_note = True
            _add_span(s.offset, s.filesz, s.align)
        elif s.kind == PT_GNU_PROPERTY:
            has_pt_prop = True
            _add_span(s.offset, s.filesz, s.align if s.align in (4, 8) else (8 if layout.bits == 64 else 4))
    if not has_pt_note:
        for s in layout.sections:
            if s.kind == SHT_NOTE:
                _add_span(s.offset, s.size, s.align)
    elif not has_pt_prop:
        for s in layout.sections:
            if s.kind == SHT_NOTE and s.name == ".note.gnu.property":
                _add_span(s.offset, s.size, s.align)

    found: list[tuple[str, int, bytes]] = []
    for offset, length, span_align in spans:
        data = layout.read(offset, min(length, _MAX_NOTE_BYTES, max(0, layout.size - offset)))
        align = 8 if (layout.bits == 64 and span_align == 8) else 4
        position = 0
        while position + 12 <= len(data):
            namesz, descsz, kind = struct.unpack_from(layout.endian + "III", data, position)
            body = position + 12
            desc = position + ((12 + namesz + align - 1) // align) * align
            end = desc + ((descsz + align - 1) // align) * align
            if namesz > len(data) or descsz > len(data) or desc + descsz > len(data):
                break
            found.append(
                (
                    data[body : body + namesz].split(b"\0")[0].decode("ascii", errors="replace"),
                    kind,
                    data[desc : desc + descsz],
                )
            )
            position = end
    return found


def _gnu_properties(notes: list[tuple[str, int, bytes]], layout: Layout) -> dict[str, bool]:
    """解析 NT_GNU_PROPERTY_TYPE_0（64 位 ELF 按 8 字节对齐，32 位按 4 字节对齐）。"""

    props = {
        "cet_ibt": False,
        "cet_shstk": False,
        "aarch64_bti": False,
        "aarch64_pac": False,
    }
    prop_align = 8 if layout.bits == 64 else 4
    for name, kind, desc in notes:
        if name != "GNU" or kind != NT_GNU_PROPERTY_TYPE_0:
            continue
        pos = 0
        while pos + 8 <= len(desc):
            pr_type, pr_datasz = struct.unpack_from(layout.endian + "II", desc, pos)
            data_start = pos + 8
            data_end = data_start + pr_datasz
            if data_end > len(desc):
                break
            if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND and pr_datasz >= 4:
                mask = struct.unpack_from(layout.endian + "I", desc, data_start)[0]
                if mask & GNU_PROPERTY_X86_FEATURE_1_IBT:
                    props["cet_ibt"] = True
                if mask & GNU_PROPERTY_X86_FEATURE_1_SHSTK:
                    props["cet_shstk"] = True
            elif pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and pr_datasz >= 4:
                mask = struct.unpack_from(layout.endian + "I", desc, data_start)[0]
                if mask & GNU_PROPERTY_AARCH64_FEATURE_1_BTI:
                    props["aarch64_bti"] = True
                if mask & GNU_PROPERTY_AARCH64_FEATURE_1_PAC:
                    props["aarch64_pac"] = True
            pos = data_start + ((pr_datasz + prop_align - 1) // prop_align) * prop_align
    return props


def _interpreter(layout: Layout) -> str | None:
    segment = next((s for s in layout.segments if s.kind == PT_INTERP), None)
    if segment is None or segment.filesz <= 0 or segment.offset >= layout.size:
        return None
    length = min(segment.filesz, _MAX_INTERP_BYTES, layout.size - segment.offset)
    value = _cstring(layout.read(segment.offset, length), 0, limit=_MAX_INTERP_BYTES)
    return value or None


def _linkage(layout: Layout, interpreter: str | None, needed: list[str]) -> str:
    if layout.file_type == ET_REL:
        return "relocatable"
    has_dynamic = any(s.kind == PT_DYNAMIC for s in layout.segments)
    if not has_dynamic:
        return "static"
    flags_1 = layout.dynamic.get(DT_FLAGS_1, 0)
    if interpreter is None and not needed and bool(flags_1 & DF_1_PIE):
        return "static-pie"
    return "dynamic"


def _toolchain(
    layout: Layout,
    comments: list[str],
    interpreter: str | None,
    needed: list[str],
    notes: list[tuple[str, int, bytes]],
    android: dict[str, Any] | None,
) -> dict[str, str | None]:
    go_build_id = next(
        (
            d.rstrip(b"\0").decode("utf-8", errors="replace")
            for n, k, d in notes
            if n == "Go" and k == NT_GO_BUILDID
        ),
        None,
    )
    compiler: str | None = None
    version: str | None = None
    for text in comments:
        match = _CLANG_VERSION.search(text)
        if match:
            compiler, version = "clang", match.group(1)
            break
        match = _GCC_VERSION.search(text)
        if match:
            compiler, version = "gcc", match.group(1)
            break
        match = _RUSTC_VERSION.search(text)
        if match:
            compiler, version = "rustc", match.group(1)
            break
    if compiler is None and (
        go_build_id is not None or any(s.name in _GO_SECTIONS for s in layout.sections)
    ):
        compiler = "go"

    libc_hint: str | None = None
    if interpreter is not None:
        low = interpreter.lower()
        if "musl" in low:
            libc_hint = "musl"
        elif "/system/bin/linker" in low or "/apex/" in low or low.endswith(("/linker", "/linker64")):
            libc_hint = "bionic"
        elif "ld-linux" in low or "ld64.so" in low or "/ld.so" in low:
            libc_hint = "glibc"
    if libc_hint is None:
        if any("musl" in item.lower() for item in needed):
            libc_hint = "musl"
        elif any(item.startswith("libc.so.") or "ld-linux" in item for item in needed):
            libc_hint = "glibc"
        elif android is not None or "libc.so" in needed:
            libc_hint = "bionic"

    return {
        "compiler": compiler,
        "version": version,
        "libc_hint": libc_hint,
        "go_build_id": go_build_id,
    }


def _gnu_debuglink(layout: Layout) -> dict[str, Any] | None:
    section = next(
        (s for s in layout.sections if s.name == ".gnu_debuglink" and s.kind != SHT_NOBITS),
        None,
    )
    if section is None or section.size <= 4 or section.offset >= layout.size:
        return None
    data = layout.read(section.offset, min(section.size, _MAX_DEBUGLINK_BYTES, layout.size - section.offset))
    nul = data.find(b"\0")
    if nul <= 0:
        return None
    filename = data[:nul].decode("utf-8", errors="replace")
    crc_offset = (nul + 4) // 4 * 4
    if crc_offset + 4 > len(data):
        return None
    crc32 = struct.unpack_from(layout.endian + "I", data, crc_offset)[0]
    return {"filename": filename, "crc32": f"0x{crc32:08x}"}


def _kernel_module(layout: Layout) -> dict[str, Any] | None:
    """有界（64 KiB）解析内核模块的 .modinfo 节。"""

    section = next(
        (s for s in layout.sections if s.name == ".modinfo" and s.kind != SHT_NOBITS and s.size > 0),
        None,
    )
    if section is None or section.offset >= layout.size:
        return None
    length = min(section.size, _MAX_MODINFO_BYTES, layout.size - section.offset)
    data = layout.read(section.offset, length)
    vermagic: str | None = None
    license_val: str | None = None
    author: str | None = None
    description: str | None = None
    srcversion: str | None = None
    depends: list[str] = []
    alias: list[str] = []
    parm: list[str] = []
    for raw in data.split(b"\0"):
        if not raw:
            continue
        entry = raw.decode("utf-8", errors="replace")
        key, sep, value = entry.partition("=")
        if not sep:
            continue
        if key == "vermagic":
            vermagic = value
        elif key == "license":
            license_val = value
        elif key == "author":
            author = value if author is None else f"{author}, {value}"
        elif key == "description":
            description = value
        elif key == "srcversion":
            srcversion = value
        elif key == "depends":
            depends.extend(part.strip() for part in value.split(",") if part.strip())
        elif key == "alias":
            alias.append(value)
        elif key == "parm":
            parm.append(value)
    return {
        "is_lkm": True,
        "vermagic": vermagic,
        "license": license_val,
        "author": author,
        "description": description,
        "depends": depends,
        "srcversion": srcversion,
        "alias": alias,
        "parm": parm,
    }


def _rpath_risks(rpath: list[str], runpath: list[str]) -> list[str]:
    risks: list[str] = []
    seen: set[str] = set()
    for path in (*rpath, *runpath):
        if path in seen:
            continue
        seen.add(path)
        if "$ORIGIN" in path or "${ORIGIN}" in path:
            risks.append(f"$ORIGIN in rpath/runpath: {path}")
        elif path == "/tmp" or path.startswith("/tmp/") or path == "/var/tmp" or path.startswith("/var/tmp/"):
            risks.append(f"world-writable temp path in rpath/runpath: {path}")
        elif not path.startswith("/"):
            risks.append(f"relative path in rpath/runpath: {path}")
    return risks


def _android_ident(notes: list[tuple[str, int, bytes]], endian: str) -> dict[str, Any] | None:
    for name, kind, desc in notes:
        if name == "Android" and kind == NT_ANDROID_IDENT and len(desc) >= 4:
            ident: dict[str, Any] = {"api_level": struct.unpack(endian + "I", desc[:4])[0]}
            if len(desc) >= 132:
                ident["ndk_version"] = _cstring(desc[4:68], 0, 64)
                ident["ndk_build"] = _cstring(desc[68:132], 0, 64)
            return ident
    return None


def _comment(layout: Layout) -> list[str]:
    for section in layout.sections:
        if section.name == ".comment" and section.kind != SHT_NOBITS:
            data = layout.read(section.offset, min(section.size, _MAX_COMMENT_BYTES))
            texts = (item.decode("utf-8", errors="replace") for item in data.split(b"\0"))
            return list(dict.fromkeys(text for text in texts if text))
    return []


# ---- 熵 -----------------------------------------------------------------------------------------


def _entropy(layout: Layout, offset: int, length: int) -> tuple[float | None, bool]:
    """Shannon 熵（比特每字节）与是否只采样了前 8 MiB；范围越界或为空时为 None。"""

    if length <= 0 or offset < 0 or offset >= layout.size:
        return None, False
    length = min(length, layout.size - offset)
    sampled = length > _MAX_ENTROPY_BYTES
    remaining = min(length, _MAX_ENTROPY_BYTES)
    counts: Counter[int] = Counter()
    position = offset
    while remaining > 0:
        chunk = layout.read(position, min(_ENTROPY_CHUNK, remaining))
        if not chunk:
            break
        counts.update(chunk)
        position += len(chunk)
        remaining -= len(chunk)
    total = sum(counts.values())
    if total == 0:
        return None, sampled
    return max(0.0, -sum(n / total * math.log2(n / total) for n in counts.values())), sampled


def _flag_letters(flags: int) -> str:
    return "".join(letter for bit, letter in _SECTION_FLAGS if flags & bit)


# ---- 汇总 ---------------------------------------------------------------------------------------


def _pie_status(
    layout: Layout,
    *,
    interpreter: str | None,
    soname: str | None,
) -> str:
    if layout.file_type != ET_DYN:
        return "no"
    flags_1 = layout.dynamic.get(DT_FLAGS_1, 0)
    if flags_1 & DF_1_PIE:
        return "pie"
    if soname is not None:
        return "dso"
    if interpreter is not None:
        return "pie"
    if layout.entry == 0:
        return "dso"
    return "dso"


def _protections(
    layout: Layout,
    symbols: DynamicSymbols,
    *,
    symtab: SymtabScan,
    notes: list[tuple[str, int, bytes]],
    interpreter: str | None,
    soname: str | None,
    rpath: list[str],
    runpath: list[str],
    is_go: bool,
) -> dict[str, Any]:
    stack = next((s for s in layout.segments if s.kind == PT_GNU_STACK), None)
    flags = layout.dynamic.get(DT_FLAGS, 0)
    flags_1 = layout.dynamic.get(DT_FLAGS_1, 0)
    bind_now = bool(flags & DF_BIND_NOW or flags_1 & DF_1_NOW or DT_BIND_NOW in layout.dynamic)
    has_relro = any(s.kind == PT_GNU_RELRO for s in layout.segments)
    relro = "none" if not has_relro else ("full" if bind_now else "partial")

    has_dynsym = DT_SYMTAB in layout.dynamic and symbols.total > 0
    if has_dynsym:
        canary_bool = any(name in _CANARY_SYMBOLS for name in symbols.imported)
        fortified = sorted({name for name in symbols.imported if _FORTIFIED.fullmatch(name)})
        canary_status = "yes" if canary_bool else "no"
        fortify_status = "yes" if fortified else "no"
    elif symtab.present:
        canary_bool = symtab.has_canary
        fortified = list(symtab.fortified)
        canary_status = "yes" if canary_bool else "no"
        fortify_status = "yes" if fortified else "no"
    else:
        canary_bool = False
        fortified = []
        canary_status = "unknown"
        fortify_status = "unknown"

    if is_go:
        canary_status = "n/a(go)"
        fortify_status = "n/a(go)"

    has_debug = any(s.name.startswith((".debug_", ".zdebug_")) for s in layout.sections)
    return {
        "position_independent": _file_type_name(layout) == "dyn",
        "pie": _pie_status(layout, interpreter=interpreter, soname=soname),
        "nx": None if stack is None else not stack.flags & PF_X,
        "relro": relro,
        "bind_now": bind_now,
        "stack_canary": canary_bool,
        "stack_canary_status": canary_status,
        "fortify": {"enabled": bool(fortified), "functions": fortified[:100]},
        "fortify_status": fortify_status,
        "textrel": bool(flags & DF_TEXTREL or DT_TEXTREL in layout.dynamic),
        "rwx_segments": sum(
            1 for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X and s.flags & PF_W
        ),
        "rpath_risks": _rpath_risks(rpath, runpath),
        "gnu_properties": _gnu_properties(notes, layout),
        "stripped": not symtab.present,
        "stripped_detail": {
            "symtab": symtab.present,
            "debug_info": has_debug,
            "gnu_debuglink": _gnu_debuglink(layout),
        },
    }


def _file_type_name(layout: Layout) -> str:
    return _ELF_TYPES.get(layout.file_type, f"0x{layout.file_type:x}")


def _packer_hints(
    layout: Layout, executable_entropy: float | None, symbols: DynamicSymbols
) -> list[str]:
    hints = []
    if not layout.sections:
        hints.append("没有可用的节头表（缺失、越界或被破坏），常见于加壳或被处理过的库")
    if executable_entropy is not None and executable_entropy > _HIGH_ENTROPY:
        hints.append(
            f"可执行段的熵 {executable_entropy:.2f} 偏高（超过 {_HIGH_ENTROPY}），可能加壳或加密"
        )
    code = sum(s.filesz for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X)
    if len(symbols.imported) < _FEW_IMPORTS and code >= _FEW_IMPORTS_MIN_CODE:
        hints.append(f"导入符号只有 {len(symbols.imported)} 个，而可执行代码有 {code} 字节")
    if any(s.kind == PT_LOAD and s.flags & PF_X and s.flags & PF_W for s in layout.segments):
        hints.append("存在可写可执行（RWX）的加载段")
    head = layout.read(0, min(_UPX_SCAN_BYTES, layout.size))
    if b"UPX!" in head:
        hints.append("文件开头含 UPX! 标记")
    executable = [s for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X]
    if (
        layout.entry
        and executable
        and not any(s.vaddr <= layout.entry < s.vaddr + s.memsz for s in executable)
    ):
        hints.append("入口点不在任何可执行加载段内")
    return hints


def _executable_entropy(layout: Layout) -> float | None:
    best: float | None = None
    for segment in layout.segments:
        if segment.kind != PT_LOAD or not segment.flags & PF_X:
            continue
        if segment.filesz < _PACKED_MIN_BYTES:
            continue
        value, _sampled = _entropy(layout, segment.offset, segment.filesz)
        if value is not None and (best is None or value > best):
            best = value
    return best


def _section_json(layout: Layout, section: Section) -> dict[str, Any]:
    entropy, sampled = (
        (None, False)
        if section.kind == SHT_NOBITS
        else _entropy(layout, section.offset, section.size)
    )
    row: dict[str, Any] = {
        "name": section.name,
        "type": section.kind,
        "address": f"0x{section.address:x}",
        "offset": section.offset,
        "size": section.size,
        "flags": _flag_letters(section.flags),
        "entropy": None if entropy is None else round(entropy, 3),
    }
    if sampled:
        row["entropy_sampled"] = True
    return row


@dataclass(frozen=True, slots=True)
class InitTables:
    """`DT_INIT_ARRAY` 等表在文件里的虚拟地址与项数；项的取值由调用方按加载后的内存读。"""

    address: int
    count: int


@dataclass(slots=True)
class ElfReport:
    layout: Layout
    info: dict[str, Any]
    init_tables: dict[str, InitTables]
    init: int | None
    fini: int | None


def parse_elf(read: Reader, size: int, *, max_sections: int = 200) -> ElfReport:
    """解析 ELF 并给出报告；init/fini 数组的项留给调用方按加载后的内存读取。"""

    layout = _read_header(read, size)
    _read_dynamic(layout)
    strings = _string_table(layout)
    symbols = _dynamic_symbols(layout, strings)
    symtab = _scan_symtab(layout)
    notes = _notes(layout)
    build_id = next((d.hex() for n, k, d in notes if n == "GNU" and k == NT_GNU_BUILD_ID), None)
    android = _android_ident(notes, layout.endian)
    comments = _comment(layout)
    interpreter = _interpreter(layout)
    soname = next(iter(_dynamic_strings(layout, DT_SONAME, strings)), None)
    needed = _dynamic_strings(layout, DT_NEEDED, strings)
    rpath = _split_paths(_dynamic_strings(layout, DT_RPATH, strings))
    runpath = _split_paths(_dynamic_strings(layout, DT_RUNPATH, strings))
    toolchain = _toolchain(layout, comments, interpreter, needed, notes, android)
    is_go = toolchain["go_build_id"] is not None or any(
        s.name in _GO_SECTIONS for s in layout.sections
    )
    executable_entropy = _executable_entropy(layout)
    word = layout.bits // 8
    tables = {
        name: InitTables(layout.dynamic[array_tag], layout.dynamic[size_tag] // word)
        for name, array_tag, size_tag in (
            ("preinit_array", DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
            ("init_array", DT_INIT_ARRAY, DT_INIT_ARRAYSZ),
            ("fini_array", DT_FINI_ARRAY, DT_FINI_ARRAYSZ),
        )
        if array_tag in layout.dynamic and layout.dynamic.get(size_tag)
    }
    # 静态 ELF 无 PT_DYNAMIC 时，从 SHT_PREINIT_ARRAY / SHT_INIT_ARRAY / SHT_FINI_ARRAY 节回退。
    if not any(s.kind == PT_DYNAMIC for s in layout.segments):
        for name, sht_kind in (
            ("preinit_array", SHT_PREINIT_ARRAY),
            ("init_array", SHT_INIT_ARRAY),
            ("fini_array", SHT_FINI_ARRAY),
        ):
            if name in tables:
                continue
            section = next((s for s in layout.sections if s.kind == sht_kind and s.size >= word), None)
            if section is not None:
                tables[name] = InitTables(section.address, section.size // word)

    ifunc_count = symbols.ifunc_count if symbols.ifunc_count > 0 else symtab.ifunc_count
    info: dict[str, Any] = {
        "header": {
            "class": f"ELF{layout.bits}",
            "bits": layout.bits,
            "endian": "little" if layout.endian == "<" else "big",
            "machine": _ELF_MACHINES.get(layout.machine, f"0x{layout.machine:x}"),
            "machine_id": layout.machine,
            "file_type": _file_type_name(layout),
            "os_abi": _ELF_OS_ABIS.get(read(7, 1)[0], f"0x{read(7, 1)[0]:x}"),
            "abi_version": read(8, 1)[0],
            "entry": f"0x{layout.entry:x}",
            "flags": f"0x{layout.flags:x}",
            "program_header_count": len(layout.segments),
            "section_header_count": len(layout.sections),
        },
        "linkage": _linkage(layout, interpreter, needed),
        "interpreter": interpreter,
        "toolchain": toolchain,
        "soname": soname,
        "needed": needed,
        "rpath": rpath,
        "runpath": runpath,
        "build_id": build_id,
        "android": android,
        "compiler": comments,
        "kernel_module": _kernel_module(layout),
        "has_plt_sec": any(s.name == ".plt.sec" for s in layout.sections),
        "ifunc_count": ifunc_count,
        "protections": _protections(
            layout,
            symbols,
            symtab=symtab,
            notes=notes,
            interpreter=interpreter,
            soname=soname,
            rpath=rpath,
            runpath=runpath,
            is_go=is_go,
        ),
        "symbols": {
            "imported": len(symbols.imported),
            "exported": symbols.exported,
            "dynamic_total": symbols.total,
        },
        "symbols_truncated": symbols.truncated,
        "segments": [
            {
                "type": _segment_name(s.kind),
                "flags": ("R" if s.flags & 4 else "-")
                + ("W" if s.flags & PF_W else "-")
                + ("X" if s.flags & PF_X else "-"),
                "offset": s.offset,
                "address": f"0x{s.vaddr:x}",
                "file_size": s.filesz,
                "memory_size": s.memsz,
            }
            for s in layout.segments
        ],
        "sections": [_section_json(layout, s) for s in layout.sections[:max_sections]],
        "sections_truncated": len(layout.sections) > max_sections,
        "packer_hints": _packer_hints(layout, executable_entropy, symbols),
        "executable_entropy": None if executable_entropy is None else round(executable_entropy, 3),
    }
    return ElfReport(layout, info, tables, layout.dynamic.get(DT_INIT), layout.dynamic.get(DT_FINI))


_SEGMENT_NAMES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    5: "SHLIB",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}


def _segment_name(kind: int) -> str:
    return _SEGMENT_NAMES.get(kind, f"0x{kind:x}")


# ---- 零 JVM 只读种子提取（.eh_frame + .symtab/.dynsym）------------------------------------------

_MAX_EH_FRAME_BYTES = 64 * 1024 * 1024
_MAX_SEED_SYMTAB_BYTES = 32 * 1024 * 1024
STT_FUNC = 2

_DW_EH_PE_OMIT = 0xFF
_DW_EH_PE_ABSPTR = 0x00
_DW_EH_PE_ULEB128 = 0x01
_DW_EH_PE_UDATA2 = 0x02
_DW_EH_PE_UDATA4 = 0x03
_DW_EH_PE_UDATA8 = 0x04
_DW_EH_PE_SLEB128 = 0x09
_DW_EH_PE_SDATA2 = 0x0A
_DW_EH_PE_SDATA4 = 0x0B
_DW_EH_PE_SDATA8 = 0x0C

_DW_EH_PE_PCREL = 0x10
_DW_EH_PE_TEXTREL = 0x20
_DW_EH_PE_DATAREL = 0x30
_DW_EH_PE_FUNCREL = 0x40
_DW_EH_PE_ALIGNED = 0x50
_DW_EH_PE_INDIRECT = 0x80


@dataclass(frozen=True, slots=True)
class ElfSeedData:
    """ELF64 零 JVM 只读种子提取结果（纯按需 seek 读取）。"""

    arch: str
    image_base: int
    functions: tuple[tuple[int, int | None, str, str], ...]


def _read_uleb128(data: bytes, pos: int, limit: int) -> tuple[int | None, int]:
    result = 0
    shift = 0
    while pos < limit:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 63:
            return None, pos
    return None, pos


def _read_sleb128(data: bytes, pos: int, limit: int) -> tuple[int | None, int]:
    result = 0
    shift = 0
    while pos < limit:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if shift < 64 and (byte & 0x40):
                result |= -(1 << shift)
            return result, pos
        if shift > 64:
            return None, pos
    return None, pos


def _read_eh_pointer(
    data: bytes,
    pos: int,
    limit: int,
    encoding: int,
    *,
    endian: str,
    ptr_size: int,
    section_vaddr: int,
    text_vaddr: int,
    datarel_vaddr: int,
) -> tuple[int | None, int]:
    if encoding == _DW_EH_PE_OMIT:
        return None, pos
    app = encoding & 0x70
    if app == _DW_EH_PE_ALIGNED:
        rem = pos % ptr_size
        if rem:
            pos += ptr_size - rem
    field_pos = pos
    fmt_code = encoding & 0x0F

    raw_val: int | None
    if fmt_code == _DW_EH_PE_ABSPTR:
        if pos + ptr_size > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + ("Q" if ptr_size == 8 else "I"), data, pos)[0]
        pos += ptr_size
    elif fmt_code == _DW_EH_PE_ULEB128:
        raw_val, pos = _read_uleb128(data, pos, limit)
    elif fmt_code == _DW_EH_PE_UDATA2:
        if pos + 2 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "H", data, pos)[0]
        pos += 2
    elif fmt_code == _DW_EH_PE_UDATA4:
        if pos + 4 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "I", data, pos)[0]
        pos += 4
    elif fmt_code == _DW_EH_PE_UDATA8:
        if pos + 8 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "Q", data, pos)[0]
        pos += 8
    elif fmt_code == _DW_EH_PE_SLEB128:
        raw_val, pos = _read_sleb128(data, pos, limit)
    elif fmt_code == _DW_EH_PE_SDATA2:
        if pos + 2 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "h", data, pos)[0]
        pos += 2
    elif fmt_code == _DW_EH_PE_SDATA4:
        if pos + 4 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "i", data, pos)[0]
        pos += 4
    elif fmt_code == _DW_EH_PE_SDATA8:
        if pos + 8 > limit:
            return None, limit
        raw_val = struct.unpack_from(endian + "q", data, pos)[0]
        pos += 8
    else:
        return None, limit

    if raw_val is None:
        return None, pos
    if encoding & _DW_EH_PE_INDIRECT:
        return None, pos
    if app == 0x00 or app == _DW_EH_PE_ALIGNED:
        return raw_val, pos
    if app == _DW_EH_PE_PCREL:
        return section_vaddr + field_pos + raw_val, pos
    if app == _DW_EH_PE_TEXTREL:
        return text_vaddr + raw_val, pos
    if app == _DW_EH_PE_DATAREL:
        return datarel_vaddr + raw_val, pos
    if app == _DW_EH_PE_FUNCREL:
        return raw_val, pos
    return None, pos


def _parse_eh_frame(
    data: bytes,
    *,
    endian: str,
    ptr_size: int,
    section_vaddr: int,
    text_vaddr: int,
    datarel_vaddr: int,
) -> list[tuple[int, int]]:
    """解析 .eh_frame 中的 CIE/FDE，返回 (initial_location, end) 列表。"""

    results: list[tuple[int, int]] = []
    cies: dict[int, int] = {}
    pos = 0
    total = len(data)
    u32_fmt = endian + "I"
    u64_fmt = endian + "Q"

    while pos + 4 <= total:
        length = struct.unpack_from(u32_fmt, data, pos)[0]
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            if pos + 12 > total:
                break
            ext_len = struct.unpack_from(u64_fmt, data, pos + 4)[0]
            body = pos + 12
            next_pos = body + ext_len
        else:
            body = pos + 4
            next_pos = body + length

        if next_pos > total or body + 4 > next_pos:
            break

        cie_id = struct.unpack_from(u32_fmt, data, body)[0]
        if cie_id == 0:
            # CIE
            fde_enc = _DW_EH_PE_ABSPTR
            cur = body + 4
            if cur < next_pos:
                version = data[cur]
                cur += 1
                nul = data.find(b"\x00", cur, next_pos)
                if nul >= 0:
                    aug = data[cur:nul]
                    cur = nul + 1
                    if version >= 4:
                        cur += 2
                    _, cur = _read_uleb128(data, cur, next_pos)
                    _, cur = _read_sleb128(data, cur, next_pos)
                    if version == 1:
                        cur += 1
                    else:
                        _, cur = _read_uleb128(data, cur, next_pos)
                    if aug.startswith(b"z") and cur < next_pos:
                        aug_len, cur = _read_uleb128(data, cur, next_pos)
                        if aug_len is not None:
                            aug_end = min(next_pos, cur + aug_len)
                            for ch in aug[1:]:
                                if cur >= aug_end:
                                    break
                                if ch == ord("L"):
                                    cur += 1
                                elif ch == ord("P"):
                                    p_enc = data[cur]
                                    cur += 1
                                    _, cur = _read_eh_pointer(
                                        data,
                                        cur,
                                        aug_end,
                                        p_enc,
                                        endian=endian,
                                        ptr_size=ptr_size,
                                        section_vaddr=section_vaddr,
                                        text_vaddr=text_vaddr,
                                        datarel_vaddr=datarel_vaddr,
                                    )
                                elif ch == ord("R"):
                                    fde_enc = data[cur]
                                    cur += 1
                                elif ch in (ord("S"), ord("B")):
                                    continue
                                else:
                                    break
            cies[pos] = fde_enc
        else:
            # FDE: cie_id 是相对 body 的向后偏移
            cie_offset = body - cie_id
            fde_enc = cies.get(cie_offset, _DW_EH_PE_ABSPTR)
            cur = body + 4
            init_loc, cur = _read_eh_pointer(
                data,
                cur,
                next_pos,
                fde_enc,
                endian=endian,
                ptr_size=ptr_size,
                section_vaddr=section_vaddr,
                text_vaddr=text_vaddr,
                datarel_vaddr=datarel_vaddr,
            )
            addr_range, cur = _read_eh_pointer(
                data,
                cur,
                next_pos,
                fde_enc & 0x0F,
                endian=endian,
                ptr_size=ptr_size,
                section_vaddr=section_vaddr,
                text_vaddr=text_vaddr,
                datarel_vaddr=datarel_vaddr,
            )
            if (
                init_loc is not None
                and addr_range is not None
                and init_loc > 0
                and addr_range > 0
            ):
                results.append((init_loc, init_loc + addr_range))

        pos = next_pos

    return results


def _read_elf64_func_symbols(layout: Layout, section: Section) -> list[tuple[int, int | None, str]]:
    """有界读取 64 位 ELF 符号表节中的 STT_FUNC / STT_GNU_IFUNC 定义。"""

    if section.kind == SHT_NOBITS or section.size < 24 or section.offset >= layout.size:
        return []
    str_data = b""
    if 0 <= section.link < len(layout.sections):
        str_sec = layout.sections[section.link]
        if str_sec.kind != SHT_NOBITS and str_sec.offset < layout.size and str_sec.size > 0:
            str_len = min(str_sec.size, _MAX_STRING_TABLE_BYTES, layout.size - str_sec.offset)
            str_data = layout.read(str_sec.offset, str_len)
    sym_len = min(section.size, _MAX_SEED_SYMTAB_BYTES, layout.size - section.offset)
    sym_blob = layout.read(section.offset, sym_len)
    usable = (len(sym_blob) // 24) * 24
    if usable < 24:
        return []

    sym_struct = struct.Struct(layout.endian + "IBBHQQ")
    out: list[tuple[int, int | None, str]] = []
    for st_name, st_info, _st_other, st_shndx, st_value, st_size in sym_struct.iter_unpack(
        sym_blob[:usable]
    ):
        if st_shndx == SHN_UNDEF or st_value == 0:
            continue
        sym_type = st_info & 0xF
        if sym_type not in (STT_FUNC, STT_GNU_IFUNC):
            continue
        name = _cstring(str_data, st_name) if str_data else ""
        end = st_value + st_size if st_size > 0 else None
        out.append((st_value, end, name))
    return out


def extract_elf_seeds(read: Reader, size: int) -> ElfSeedData | None:
    """按需 seek 提取 64 位 ELF 的 .eh_frame 函数边界与 .symtab/.dynsym 符号。

    非 ELF64 或结构畸形返回 None，绝不整文件读取。
    """

    try:
        layout = _read_header(read, size)
    except ElfError:
        return None
    if layout.bits != 64:
        return None

    load_vaddrs = [s.vaddr for s in layout.segments if s.kind == PT_LOAD]
    image_base = min(load_vaddrs) if load_vaddrs else 0

    text_sec = next((s for s in layout.sections if s.name == ".text"), None)
    if text_sec is not None:
        text_vaddr = text_sec.address
    else:
        exec_loads = [s.vaddr for s in layout.segments if s.kind == PT_LOAD and (s.flags & PF_X)]
        text_vaddr = min(exec_loads) if exec_loads else image_base

    got_sec = next((s for s in layout.sections if s.name in (".got", ".got.plt")), None)

    # entry -> [end, name, source]
    merged: dict[int, list[Any]] = {}

    eh_sec = next(
        (s for s in layout.sections if s.name == ".eh_frame" and s.kind != SHT_NOBITS and s.size > 0),
        None,
    )
    if eh_sec is not None and eh_sec.offset < layout.size:
        eh_len = min(eh_sec.size, _MAX_EH_FRAME_BYTES, layout.size - eh_sec.offset)
        eh_blob = layout.read(eh_sec.offset, eh_len)
        datarel_vaddr = got_sec.address if got_sec is not None else eh_sec.address
        for start, end in _parse_eh_frame(
            eh_blob,
            endian=layout.endian,
            ptr_size=8,
            section_vaddr=eh_sec.address,
            text_vaddr=text_vaddr,
            datarel_vaddr=datarel_vaddr,
        ):
            existing = merged.get(start)
            if existing is None or (existing[0] is None and end is not None):
                merged[start] = [end, "", "elf_eh_frame"]

    for kind, source in ((SHT_DYNSYM, "elf_dynsym"), (SHT_SYMTAB, "elf_symtab")):
        for sec in layout.sections:
            if sec.kind != kind:
                continue
            for entry, end, name in _read_elf64_func_symbols(layout, sec):
                existing = merged.get(entry)
                if existing is None:
                    merged[entry] = [end, name, source]
                else:
                    if name and (not existing[1] or source == "elf_symtab"):
                        existing[1] = name
                    if existing[0] is None and end is not None:
                        existing[0] = end

    functions = tuple(
        (entry, info[0], info[1] or f"FUN_{entry:x}", info[2])
        for entry, info in sorted(merged.items())
    )
    arch = _ELF_MACHINES.get(layout.machine, f"machine_{layout.machine:#x}")
    return ElfSeedData(arch=arch, image_base=image_base, functions=functions)
