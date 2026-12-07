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
_HIGH_ENTROPY = 7.2
_PACKED_MIN_BYTES = 4096
_FEW_IMPORTS = 5
_FEW_IMPORTS_MIN_CODE = 32 * 1024
_UPX_SCAN_BYTES = 8192

PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 4, 0x6474E551, 0x6474E552
PF_X, PF_W = 1, 2
SHT_SYMTAB, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 7, 8, 11
SHN_UNDEF = 0
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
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
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW = 4, 8, 1
NT_GNU_BUILD_ID, NT_ANDROID_IDENT = 3, 1

_SECTION_FLAGS = ((0x1, "W"), (0x2, "A"), (0x4, "X"))
_FORTIFIED = re.compile(r"__\w+_chk")
_CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_guard"})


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
            kind, p_offset, vaddr, _paddr, filesz, memsz, flags, _align = row
        else:
            kind, flags, p_offset, vaddr, _paddr, filesz, memsz, _align = row
        segments.append(Segment(kind, flags, p_offset, vaddr, filesz, memsz))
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
    raw = [(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[9]) for r in rows]
    names = b""
    if 0 <= names_index < len(raw):
        _name, _kind, _flags, _addr, strings_offset, strings_size, _link, _ent = raw[names_index]
        if strings_offset + strings_size <= layout.size and strings_size <= _MAX_TABLE_BYTES:
            names = layout.read(strings_offset, strings_size)
    sections = [
        Section(_cstring(names, name), kind, flags, addr, off, sz, link, ent)
        for name, kind, flags, addr, off, sz, link, ent in raw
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


def _dynamic_symbols(layout: Layout, strings: bytes) -> DynamicSymbols:
    address = layout.dynamic.get(DT_SYMTAB)
    count, truncated = _symbol_count(layout) if address is not None else (0, False)
    if address is None or count == 0:
        return DynamicSymbols((), 0, 0, truncated)
    entry = 16 if layout.bits == 32 else 24
    data = layout.read_vaddr(address, count * entry)
    count = len(data) // entry
    imported: list[str] = []
    exported = 0
    for index in range(1, count):  # 第 0 项是保留的空符号
        row = data[index * entry : (index + 1) * entry]
        if layout.bits == 32:
            name, _value, _size, info, other, shndx = struct.unpack(layout.endian + "IIIBBH", row)
        else:
            name, info, other, shndx, _value, _size = struct.unpack(layout.endian + "IBBHQQ", row)
        binding = info >> 4
        if shndx == SHN_UNDEF:
            text = _cstring(strings, name)
            if text:
                imported.append(text)
        elif binding in (STB_GLOBAL, STB_WEAK) and (other & 3) != STV_HIDDEN:
            exported += 1
    return DynamicSymbols(tuple(imported), exported, max(count - 1, 0), truncated)


# ---- 注释段 -------------------------------------------------------------------------------------


def _notes(layout: Layout) -> list[tuple[str, int, bytes]]:
    """PT_NOTE（没有程序头时用 SHT_NOTE 节）里的 (名称, 类型, 描述)。"""

    spans = [(s.offset, s.filesz) for s in layout.segments if s.kind == PT_NOTE]
    if not spans:
        spans = [(s.offset, s.size) for s in layout.sections if s.kind == SHT_NOTE]
    found: list[tuple[str, int, bytes]] = []
    for offset, length in spans:
        data = layout.read(offset, min(length, _MAX_NOTE_BYTES, max(0, layout.size - offset)))
        position = 0
        while position + 12 <= len(data):
            namesz, descsz, kind = struct.unpack_from(layout.endian + "III", data, position)
            body = position + 12
            desc = body + (namesz + 3) // 4 * 4
            end = desc + (descsz + 3) // 4 * 4
            if end > len(data) or namesz > len(data) or descsz > len(data):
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


def _protections(layout: Layout, imports: tuple[str, ...]) -> dict[str, Any]:
    stack = next((s for s in layout.segments if s.kind == PT_GNU_STACK), None)
    flags = layout.dynamic.get(DT_FLAGS, 0)
    flags_1 = layout.dynamic.get(DT_FLAGS_1, 0)
    bind_now = bool(flags & DF_BIND_NOW or flags_1 & DF_1_NOW or DT_BIND_NOW in layout.dynamic)
    has_relro = any(s.kind == PT_GNU_RELRO for s in layout.segments)
    relro = "none" if not has_relro else ("full" if bind_now else "partial")
    fortified = sorted({name for name in imports if _FORTIFIED.fullmatch(name)})
    return {
        "position_independent": _file_type_name(layout) == "dyn",
        "nx": None if stack is None else not stack.flags & PF_X,
        "relro": relro,
        "bind_now": bind_now,
        "stack_canary": any(name in _CANARY_SYMBOLS for name in imports),
        "fortify": {"enabled": bool(fortified), "functions": fortified[:100]},
        "textrel": bool(flags & DF_TEXTREL or DT_TEXTREL in layout.dynamic),
        "rwx_segments": sum(
            1 for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X and s.flags & PF_W
        ),
        "stripped": not any(s.kind == SHT_SYMTAB for s in layout.sections),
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
    notes = _notes(layout)
    build_id = next((d.hex() for n, k, d in notes if n == "GNU" and k == NT_GNU_BUILD_ID), None)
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
        "soname": next(iter(_dynamic_strings(layout, DT_SONAME, strings)), None),
        "needed": _dynamic_strings(layout, DT_NEEDED, strings),
        "rpath": _split_paths(_dynamic_strings(layout, DT_RPATH, strings)),
        "runpath": _split_paths(_dynamic_strings(layout, DT_RUNPATH, strings)),
        "build_id": build_id,
        "android": _android_ident(notes, layout.endian),
        "compiler": _comment(layout),
        "protections": _protections(layout, symbols.imported),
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
