"""ELF 头、动态段、注释段、保护措施与零 JVM 种子提取：纯 Python，按需读取，不依赖 JVM。"""
from __future__ import annotations
from collections.abc import Callable
from dataclasses import dataclass, field, make_dataclass
import math
import re
import struct
from time import monotonic
from typing import Any
from .formats import _ELF_MACHINES, _ELF_OS_ABIS, _ELF_TYPES

Reader = Callable[[int, int], bytes]
_MAX_TABLE_BYTES, _MAX_STRING_TABLE_BYTES, _MAX_SYMBOLS, _CHAIN_WORDS_PER_READ = 4 * 1024 * 1024, 32 * 1024 * 1024, 1_000_000, 64 * 1024
_MAX_NEEDED, _MAX_NOTE_BYTES, _MAX_ENTROPY_BYTES, _ENTROPY_CHUNK = 1024, 64 * 1024, 8 * 1024 * 1024, 1024 * 1024
_MAX_NOTE_SPANS, _MAX_TOTAL_NOTE_BYTES, _MAX_TOTAL_NOTES = 128, 512 * 1024, 8192
_MAX_TOTAL_ENTROPY_BYTES = 32 * 1024 * 1024
_MAX_COMMENT_BYTES, _MAX_INTERP_BYTES, _MAX_MODINFO_BYTES, _MAX_SYMTAB_BYTES, _MAX_DEBUGLINK_BYTES = 8192, 4096, 64 * 1024, 8 * 1024 * 1024, 4096
_HIGH_ENTROPY, _PACKED_MIN_BYTES, _FEW_IMPORTS, _FEW_IMPORTS_MIN_CODE, _UPX_SCAN_BYTES = 7.2, 4096, 5, 32 * 1024, 8192
_MAX_EH_FRAME_BYTES, _MAX_SEED_SYMTAB_BYTES = 64 * 1024 * 1024, 32 * 1024 * 1024
_MAX_EH_FRAME_ENTRIES, _MAX_SEED_SYMBOLS, _DEFAULT_SEED_BUDGET_SECONDS = 500_000, 500_000, 10.0

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_GNU_STACK, PT_GNU_RELRO, PT_GNU_PROPERTY = 1, 2, 3, 4, 0x6474E551, 0x6474E552, 0x6474E553
PF_X, PF_W = 1, 2
SHT_SYMTAB, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM, SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PREINIT_ARRAY = 2, 7, 8, 11, 14, 15, 16
SHN_UNDEF, STB_LOCAL, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STV_HIDDEN = 0, 0, 1, 2, 2, 10, 2
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_INIT, DT_FINI = 0, 1, 4, 5, 6, 10, 12, 13
DT_SONAME, DT_RPATH, DT_BIND_NOW, DT_INIT_ARRAY, DT_FINI_ARRAY = 14, 15, 24, 25, 26
DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ, DT_RUNPATH, DT_FLAGS, DT_PREINIT_ARRAY = 27, 28, 29, 30, 32
DT_PREINIT_ARRAYSZ, DT_TEXTREL, DT_GNU_HASH, DT_FLAGS_1 = 33, 22, 0x6FFFFEF5, 0x6FFFFFFB
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 4, 8, 1, 0x08000000
NT_GNU_BUILD_ID, NT_GNU_PROPERTY_TYPE_0, NT_ANDROID_IDENT, NT_GO_BUILDID = 3, 5, 1, 4
GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000000, 0xC0000002
GNU_PROPERTY_X86_FEATURE_1_IBT, GNU_PROPERTY_X86_FEATURE_1_SHSTK, GNU_PROPERTY_AARCH64_FEATURE_1_BTI, GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 1, 2, 1, 2

_SECTION_FLAGS = ((0x1, "W"), (0x2, "A"), (0x4, "X"))
_SEGMENT_NAMES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB", 6: "PHDR", 7: "TLS", 0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY"}
_FORTIFIED, _CANARY_SYMBOLS, _GO_SECTIONS = re.compile(r"__\w+_chk"), frozenset({"__stack_chk_fail", "__stack_chk_guard"}), frozenset({".gopclntab", ".go.buildinfo", ".note.go.buildid"})
_CLANG_VERSION, _GCC_VERSION, _RUSTC_VERSION = re.compile(r"clang\s+version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE), re.compile(r"GCC:\s*(?:\([^)]*\)\s*)?([0-9]+(?:\.[0-9]+)+)"), re.compile(r"rustc\s+version\s+([0-9][0-9A-Za-z._-]*)", re.IGNORECASE)
_DW_EH_PE_OMIT, _DW_EH_PE_ABSPTR, _DW_EH_PE_ULEB128, _DW_EH_PE_SLEB128 = 0xFF, 0x00, 0x01, 0x09
_DW_EH_PE_PCREL, _DW_EH_PE_TEXTREL, _DW_EH_PE_DATAREL, _DW_EH_PE_FUNCREL, _DW_EH_PE_ALIGNED, _DW_EH_PE_INDIRECT = 0x10, 0x20, 0x30, 0x40, 0x50, 0x80
_EH_FIXED_FMTS = {0x02: ("H", 2), 0x03: ("I", 4), 0x04: ("Q", 8), 0x0A: ("h", 2), 0x0B: ("i", 4), 0x0C: ("q", 8)}

class ElfError(ValueError):
    """输入不是可解析的 ELF，或结构越界。"""

Segment = make_dataclass("Segment", [("kind", int), ("flags", int), ("offset", int), ("vaddr", int), ("filesz", int), ("memsz", int), ("align", int, 4)], frozen=True, slots=True)
Section = make_dataclass("Section", [("name", str), ("kind", int), ("flags", int), ("address", int), ("offset", int), ("size", int), ("link", int), ("entsize", int), ("align", int, 4)], frozen=True, slots=True)
DynamicSymbols = make_dataclass("DynamicSymbols", [("imported", tuple[str, ...]), ("exported", int), ("total", int), ("truncated", bool, False), ("ifunc_count", int, 0)], frozen=True, slots=True)
SymtabScan = make_dataclass("SymtabScan", [("present", bool), ("has_canary", bool, False), ("fortified", tuple[str, ...], ()), ("ifunc_count", int, 0)], frozen=True, slots=True)
InitTables = make_dataclass("InitTables", [("address", int), ("count", int)], frozen=True, slots=True)
ElfSeedData = make_dataclass("ElfSeedData", [("arch", str), ("image_base", int), ("functions", tuple[tuple[int, int | None, str, str], ...])], frozen=True, slots=True)

@dataclass(slots=True)
class Layout:
    read: Reader
    size: int
    bits: int
    endian: str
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
        if len(data := self.read(offset, length)) != length:
            raise ElfError("文件在结构中途结束")
        return struct.unpack(self.endian + fmt, data)
    def offset_of(self, vaddr: int) -> int | None:
        return next((s.offset + (vaddr - s.vaddr) for s in self.segments if s.kind == PT_LOAD and s.vaddr <= vaddr < s.vaddr + s.filesz and s.offset + (vaddr - s.vaddr) < self.size), None)
    def read_vaddr(self, vaddr: int, length: int) -> bytes:
        return b"" if (off := self.offset_of(vaddr)) is None else self.read(off, min(length, self.size - off))

ElfReport = make_dataclass("ElfReport", [("layout", Layout), ("info", dict[str, Any]), ("init_tables", dict[str, InitTables]), ("init", int | None), ("fini", int | None)], slots=True)

def _check_table(layout: Layout, offset: int, count: int, entry_size: int, what: str) -> None:
    if count * entry_size > _MAX_TABLE_BYTES:
        raise ElfError(f"{what}过大")
    if offset + count * entry_size > layout.size:
        raise ElfError(f"{what}超出文件范围")

def _cstring(blob: bytes, offset: int, limit: int = 1024) -> str:
    if not 0 <= offset < len(blob):
        return ""
    stop = min(len(blob), offset + limit)
    end = blob.find(b"\0", offset, stop)
    return blob[offset : stop if end < 0 else end].decode("utf-8", errors="replace")

def _read_header(read: Reader, size: int) -> Layout:
    if len(ident := read(0, 16)) < 16 or ident[:4] != b"\x7fELF":
        raise ElfError("不是 ELF 文件")
    if ident[4] not in (1, 2) or ident[5] not in (1, 2):
        raise ElfError("ELF 的位数或字节序标记非法")
    bits, endian = (32 if ident[4] == 1 else 64), ("<" if ident[5] == 1 else ">")
    fmt, length = ("HHIIIIIHHHHHH", 36) if bits == 32 else ("HHIQQQIHHHHHH", 48)
    if len(data := read(16, length)) != length:
        raise ElfError("ELF 头被截断")
    ft, mach, _, entry, phoff, shoff, flags, _, phent, phnum, shent, shnum, shstrndx = struct.unpack(endian + fmt, data)
    layout = Layout(read, size, bits, endian, mach, ft, entry, flags)
    layout.segments = _read_segments(layout, phoff, phent, phnum)
    layout.sections, layout.section_table_ok = _read_sections(layout, shoff, shent, shnum, shstrndx)
    return layout

def _read_segments(layout: Layout, offset: int, entry_size: int, count: int) -> list[Segment]:
    if count == 0:
        return []
    exp, fmt = (32, "IIIIIIII") if layout.bits == 32 else (56, "IIQQQQQQ")
    if entry_size < exp:
        raise ElfError("程序头表项大小非法")
    _check_table(layout, offset, count, entry_size, "程序头表")
    rows = [layout.unpack(fmt, offset + i * entry_size, exp) for i in range(count)]
    return [Segment(r[0], r[6], r[1], r[2], r[4], r[5], r[7]) if layout.bits == 32 else Segment(r[0], r[1], r[2], r[3], r[5], r[6], r[7]) for r in rows]

def _read_sections(layout: Layout, offset: int, entry_size: int, count: int, names_idx: int) -> tuple[list[Section], bool]:
    if offset == 0:
        return [], False
    exp, fmt = (40, "IIIIIIIIII") if layout.bits == 32 else (64, "IIQQQQIIQQ")
    try:
        if entry_size < exp or offset + exp > layout.size:
            return [], False
        if count == 0 and not (count := int(layout.unpack(fmt, offset, exp)[5])):
            return [], False
        if names_idx == 0xFFFF:
            names_idx = int(layout.unpack(fmt, offset, exp)[6])
        _check_table(layout, offset, count, entry_size, "节头表")
        rows = [layout.unpack(fmt, offset + i * entry_size, exp) for i in range(count)]
    except ElfError:
        return [], False
    names = b""
    if 0 <= names_idx < len(rows) and rows[names_idx][4] + rows[names_idx][5] <= layout.size and rows[names_idx][5] <= _MAX_TABLE_BYTES:
        names = layout.read(rows[names_idx][4], rows[names_idx][5])
    return [Section(_cstring(names, r[0]), r[1], r[2], r[3], r[4], r[5], r[6], r[9], r[8]) for r in rows], True

def _read_dynamic(layout: Layout) -> None:
    if (seg := next((s for s in layout.segments if s.kind == PT_DYNAMIC), None)) is None:
        return
    entry, fmt = (8, "iI") if layout.bits == 32 else (16, "qQ")
    data = layout.read(seg.offset, min(seg.filesz, _MAX_TABLE_BYTES, max(0, layout.size - seg.offset)))
    for tag, val in struct.iter_unpack(layout.endian + fmt, data[: len(data) // entry * entry]):
        if tag == DT_NULL:
            break
        layout.dynamic_entries.append((tag, val))
        layout.dynamic.setdefault(tag, val)

def _dynamic_strings(layout: Layout, tag: int, strings: bytes) -> list[str]:
    offsets = [v for k, v in layout.dynamic_entries if k == tag][:_MAX_NEEDED]
    return [_cstring(strings, v) for v in offsets]

def _symbol_count(layout: Layout) -> tuple[int, bool]:
    entry = 16 if layout.bits == 32 else 24
    for s in layout.sections:
        if s.kind == SHT_DYNSYM and s.size:
            return min(raw := s.size // entry, _MAX_SYMBOLS), raw > _MAX_SYMBOLS
    if (haddr := layout.dynamic.get(DT_HASH)) is not None and len(head := layout.read_vaddr(haddr, 8)) == 8:
        return min(raw := struct.unpack(layout.endian + "II", head)[1], _MAX_SYMBOLS), raw > _MAX_SYMBOLS
    if (gnu := layout.dynamic.get(DT_GNU_HASH)) is None or len(head := layout.read_vaddr(gnu, 16)) < 16:
        return 0, False
    buckets, symoff, bloom, _ = struct.unpack(layout.endian + "IIII", head)
    word = layout.bits // 8
    if buckets > _MAX_SYMBOLS or bloom > _MAX_SYMBOLS or len(bb := layout.read_vaddr(gnu + 16 + bloom * word, buckets * 4)) != buckets * 4:
        return 0, False
    hi = max(struct.unpack(layout.endian + f"{buckets}I", bb), default=0)
    if hi < symoff:
        return min(symoff, _MAX_SYMBOLS), symoff > _MAX_SYMBOLS
    if hi >= _MAX_SYMBOLS:
        return _MAX_SYMBOLS, True
    chain, idx = gnu + 16 + bloom * word + buckets * 4, hi
    while idx < _MAX_SYMBOLS:
        words = min(_CHAIN_WORDS_PER_READ, _MAX_SYMBOLS - idx)
        data = layout.read_vaddr(chain + (idx - symoff) * 4, words * 4)
        vals = struct.unpack(layout.endian + f"{len(data) // 4}I", data[: len(data) // 4 * 4])
        for v in vals:
            idx += 1
            if v & 1:
                return idx, False
        if len(vals) < words:
            return 0, False
    return _MAX_SYMBOLS, True

def _read_linked_strtab(layout: Layout, sec: Section) -> bytes:
    if 0 <= sec.link < len(layout.sections) and (ss := layout.sections[sec.link]).kind != SHT_NOBITS and ss.offset < layout.size and ss.size > 0:
        return layout.read(ss.offset, min(ss.size, _MAX_STRING_TABLE_BYTES, layout.size - ss.offset))
    return b""

def _iter_sym_rows(layout: Layout, data: bytes, count: int):
    entry = 16 if layout.bits == 32 else 24
    st = struct.Struct(layout.endian + ("IIIBBH" if layout.bits == 32 else "IBBHQQ"))
    for r in st.iter_unpack(data[entry : count * entry]):
        yield (r[0], r[3], r[4], r[5]) if layout.bits == 32 else (r[0], r[1], r[2], r[3])

def _dynamic_symbols(layout: Layout, strings: bytes) -> DynamicSymbols:
    addr = layout.dynamic.get(DT_SYMTAB)
    cnt, trunc = _symbol_count(layout) if addr is not None else (0, False)
    if addr is None or cnt == 0:
        return DynamicSymbols((), 0, 0, trunc, 0)
    entry = 16 if layout.bits == 32 else 24
    data = layout.read_vaddr(addr, cnt * entry)
    cnt, imported, exported, ifuncs = len(data) // entry, [], 0, 0
    for name, info, other, shndx in _iter_sym_rows(layout, data, cnt):
        ifuncs += (info & 0xF) == STT_GNU_IFUNC
        if shndx == SHN_UNDEF:
            if (text := _cstring(strings, name)):
                imported.append(text)
        elif (info >> 4) in (STB_GLOBAL, STB_WEAK) and (other & 3) != STV_HIDDEN:
            exported += 1
    return DynamicSymbols(tuple(imported), exported, max(cnt - 1, 0), trunc, ifuncs)

def _scan_symtab(layout: Layout) -> SymtabScan:
    sec = next((s for s in layout.sections if s.kind == SHT_SYMTAB), None)
    if sec is None or sec.kind == SHT_NOBITS:
        return SymtabScan(False)
    entry = 16 if layout.bits == 32 else 24
    if sec.size < entry or sec.offset >= layout.size:
        return SymtabScan(True)
    str_data, data = _read_linked_strtab(layout, sec), layout.read(sec.offset, min(sec.size, _MAX_SYMTAB_BYTES, layout.size - sec.offset))
    canary, fort, ifuncs = False, set(), 0
    for name, info, _, _ in _iter_sym_rows(layout, data, min(len(data) // entry, _MAX_SYMBOLS)):
        ifuncs += (info & 0xF) == STT_GNU_IFUNC
        if str_data:
            text = _cstring(str_data, name)
            if text in _CANARY_SYMBOLS:
                canary = True
            elif text.startswith("__") and text.endswith("_chk") and _FORTIFIED.fullmatch(text):
                fort.add(text)
    return SymtabScan(True, canary, tuple(sorted(fort)), ifuncs)

def _notes(layout: Layout) -> list[tuple[str, int, bytes]]:
    spans: list[tuple[int, int, int]] = []
    seen: set[tuple[int, int]] = set()
    def add(off: int, ln: int, al: int) -> None:
        if ln > 0 and 0 <= off < layout.size and (off, ln) not in seen:
            if len(spans) >= _MAX_NOTE_SPANS:
                raise ElfError("ELF note 段数量超过安全上限")
            seen.add((off, ln))
            spans.append((off, ln, al))
    has_note = has_prop = False
    for s in layout.segments:
        if s.kind == PT_NOTE:
            has_note = True
            add(s.offset, s.filesz, s.align)
        elif s.kind == PT_GNU_PROPERTY:
            has_prop = True
            add(s.offset, s.filesz, s.align if s.align in (4, 8) else (8 if layout.bits == 64 else 4))
    for s in layout.sections:
        if s.kind == SHT_NOTE and (not has_note or (not has_prop and s.name == ".note.gnu.property")):
            add(s.offset, s.size, s.align)
    found: list[tuple[str, int, bytes]] = []
    total_read = 0
    for off, ln, sal in spans:
        to_read = min(ln, _MAX_NOTE_BYTES, max(0, layout.size - off))
        if total_read + to_read > _MAX_TOTAL_NOTE_BYTES:
            raise ElfError("ELF note 段累计大小超过安全上限")
        data = layout.read(off, to_read)
        total_read += len(data)
        al, pos = (8 if layout.bits == 64 and sal == 8 else 4), 0
        while pos + 12 <= len(data):
            nsz, dsz, kind = struct.unpack_from(layout.endian + "III", data, pos)
            desc = pos + ((12 + nsz + al - 1) // al) * al
            if nsz > len(data) or dsz > len(data) or desc + dsz > len(data):
                break
            if len(found) >= _MAX_TOTAL_NOTES:
                raise ElfError("ELF note 条目总数超过安全上限")
            found.append((data[pos + 12 : pos + 12 + nsz].split(b"\0")[0].decode("ascii", errors="replace"), kind, data[desc : desc + dsz]))
            pos = desc + ((dsz + al - 1) // al) * al
    return found

def _gnu_properties(notes: list[tuple[str, int, bytes]], layout: Layout) -> dict[str, bool]:
    props, align = {"cet_ibt": False, "cet_shstk": False, "aarch64_bti": False, "aarch64_pac": False}, (8 if layout.bits == 64 else 4)
    for name, kind, desc in notes:
        if name != "GNU" or kind != NT_GNU_PROPERTY_TYPE_0:
            continue
        pos = 0
        while pos + 8 <= len(desc):
            pt, psz = struct.unpack_from(layout.endian + "II", desc, pos)
            if (ds := pos + 8) + psz > len(desc):
                break
            if psz >= 4 and pt in (GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_AND):
                mask = struct.unpack_from(layout.endian + "I", desc, ds)[0]
                if pt == GNU_PROPERTY_X86_FEATURE_1_AND:
                    props["cet_ibt"], props["cet_shstk"] = props["cet_ibt"] or bool(mask & 1), props["cet_shstk"] or bool(mask & 2)
                else:
                    props["aarch64_bti"], props["aarch64_pac"] = props["aarch64_bti"] or bool(mask & 1), props["aarch64_pac"] or bool(mask & 2)
            pos = ds + ((psz + align - 1) // align) * align
    return props

def _toolchain(layout: Layout, comments: list[str], interp: str | None, needed: list[str], notes: list[tuple[str, int, bytes]], android: dict[str, Any] | None) -> dict[str, str | None]:
    go_bid = next((d.rstrip(b"\0").decode("utf-8", errors="replace") for n, k, d in notes if n == "Go" and k == NT_GO_BUILDID), None)
    comp, ver = next(((n, m.group(1)) for t in comments for n, p in (("clang", _CLANG_VERSION), ("gcc", _GCC_VERSION), ("rustc", _RUSTC_VERSION)) if (m := p.search(t))), (None, None))
    if comp is None and (go_bid is not None or any(s.name in _GO_SECTIONS for s in layout.sections)):
        comp = "go"
    libc = None
    if interp is not None:
        low = interp.lower()
        libc = "musl" if "musl" in low else ("bionic" if "/system/bin/linker" in low or "/apex/" in low or low.endswith(("/linker", "/linker64")) else ("glibc" if "ld-linux" in low or "ld64.so" in low or "/ld.so" in low else None))
    if libc is None:
        libc = "musl" if any("musl" in x.lower() for x in needed) else ("glibc" if any(x.startswith("libc.so.") or "ld-linux" in x for x in needed) else ("bionic" if android is not None or "libc.so" in needed else None))
    return {"compiler": comp, "version": ver, "libc_hint": libc, "go_build_id": go_bid}

def _gnu_debuglink(layout: Layout) -> dict[str, Any] | None:
    sec = next((s for s in layout.sections if s.name == ".gnu_debuglink" and s.kind != SHT_NOBITS), None)
    if sec is None or sec.size <= 4 or sec.offset >= layout.size:
        return None
    data = layout.read(sec.offset, min(sec.size, _MAX_DEBUGLINK_BYTES, layout.size - sec.offset))
    if (nul := data.find(b"\0")) <= 0 or (off := (nul + 4) // 4 * 4) + 4 > len(data):
        return None
    return {"filename": data[:nul].decode("utf-8", errors="replace"), "crc32": f"0x{struct.unpack_from(layout.endian + 'I', data, off)[0]:08x}"}

def _kernel_module(layout: Layout) -> dict[str, Any] | None:
    sec = next((s for s in layout.sections if s.name == ".modinfo" and s.kind != SHT_NOBITS and s.size > 0), None)
    if sec is None or sec.offset >= layout.size:
        return None
    out: dict[str, Any] = {"is_lkm": True, "vermagic": None, "license": None, "author": None, "description": None, "depends": [], "srcversion": None, "alias": [], "parm": []}
    for raw in layout.read(sec.offset, min(sec.size, _MAX_MODINFO_BYTES, layout.size - sec.offset)).split(b"\0"):
        key, sep, val = raw.decode("utf-8", errors="replace").partition("=")
        if not sep:
            continue
        if key in ("vermagic", "license", "description", "srcversion"):
            out[key] = val
        elif key == "author":
            out["author"] = val if out["author"] is None else f"{out['author']}, {val}"
        elif key == "depends":
            out["depends"].extend(p.strip() for p in val.split(",") if p.strip())
        elif key in ("alias", "parm"):
            out[key].append(val)
    return out

def _entropy(
    layout: Layout,
    offset: int,
    length: int,
    *,
    budget: list[int] | None = None,
    cache: dict[tuple[int, int], tuple[float | None, bool]] | None = None,
) -> tuple[float | None, bool]:
    if length <= 0 or not 0 <= offset < layout.size:
        return None, False
    length = min(length, layout.size - offset)
    key = (offset, length)
    if cache is not None and key in cache:
        return cache[key]
    per_cap = _MAX_ENTROPY_BYTES if budget is None else min(_MAX_ENTROPY_BYTES, max(0, budget[0]))
    if per_cap <= 0:
        return None, True
    sampled, rem, counts, pos = length > per_cap, min(length, per_cap), [0] * 256, offset
    total = 0
    while rem > 0 and (chunk := layout.read(pos, min(_ENTROPY_CHUNK, rem))):
        clen = len(chunk)
        for bval in range(256):
            if c := chunk.count(bval):
                counts[bval] += c
        total += clen
        if budget is not None:
            budget[0] = max(0, budget[0] - clen)
        pos, rem = pos + clen, rem - clen
    res = (None, sampled) if total == 0 else (max(0.0, -sum(n / total * math.log2(n / total) for n in counts if n)), sampled)
    if cache is not None:
        cache[key] = res
    return res

def _protections(layout: Layout, syms: DynamicSymbols, *, symtab: SymtabScan, notes: list[tuple[str, int, bytes]], interp: str | None, soname: str | None, rpath: list[str], runpath: list[str], is_go: bool) -> dict[str, Any]:
    stack = next((s for s in layout.segments if s.kind == PT_GNU_STACK), None)
    flags, flags_1 = layout.dynamic.get(DT_FLAGS, 0), layout.dynamic.get(DT_FLAGS_1, 0)
    bind_now, has_relro = bool(flags & DF_BIND_NOW or flags_1 & DF_1_NOW or DT_BIND_NOW in layout.dynamic), any(s.kind == PT_GNU_RELRO for s in layout.segments)
    if DT_SYMTAB in layout.dynamic and syms.total > 0:
        canary_b, fort = any(n in _CANARY_SYMBOLS for n in syms.imported), sorted({n for n in syms.imported if _FORTIFIED.fullmatch(n)})
        c_stat, f_stat = ("yes" if canary_b else "no"), ("yes" if fort else "no")
    elif symtab.present:
        canary_b, fort = symtab.has_canary, list(symtab.fortified)
        c_stat, f_stat = ("yes" if canary_b else "no"), ("yes" if fort else "no")
    else:
        canary_b, fort, c_stat, f_stat = False, [], "unknown", "unknown"
    if is_go:
        c_stat = f_stat = "n/a(go)"
    risks = [
        f"$ORIGIN in rpath/runpath: {p}" if "$ORIGIN" in p or "${ORIGIN}" in p else (
            f"world-writable temp path in rpath/runpath: {p}" if p in ("/tmp", "/var/tmp") or p.startswith(("/tmp/", "/var/tmp/")) else f"relative path in rpath/runpath: {p}"
        )
        for p in dict.fromkeys((*rpath, *runpath))
        if "$ORIGIN" in p or "${ORIGIN}" in p or p in ("/tmp", "/var/tmp") or p.startswith(("/tmp/", "/var/tmp/")) or not p.startswith("/")
    ]
    pie = "no" if layout.file_type != ET_DYN else ("pie" if (flags_1 & DF_1_PIE) else ("dso" if soname is not None else ("pie" if interp is not None else "dso")))
    return {
        "position_independent": _ELF_TYPES.get(layout.file_type) == "dyn", "pie": pie,
        "nx": None if stack is None else not stack.flags & PF_X,
        "relro": "none" if not has_relro else ("full" if bind_now else "partial"), "bind_now": bind_now,
        "stack_canary": canary_b, "stack_canary_status": c_stat,
        "fortify": {"enabled": bool(fort), "functions": fort[:100]}, "fortify_status": f_stat,
        "textrel": bool(flags & DF_TEXTREL or DT_TEXTREL in layout.dynamic),
        "rwx_segments": sum(1 for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X and s.flags & PF_W),
        "rpath_risks": risks, "gnu_properties": _gnu_properties(notes, layout), "stripped": not symtab.present,
        "stripped_detail": {"symtab": symtab.present, "debug_info": any(s.name.startswith((".debug_", ".zdebug_")) for s in layout.sections), "gnu_debuglink": _gnu_debuglink(layout)},
    }

def _packer_hints(layout: Layout, exec_ent: float | None, syms: DynamicSymbols) -> list[str]:
    hints = []
    if not layout.sections:
        hints.append("没有可用的节头表（缺失、越界或被破坏），常见于加壳或被处理过的库")
    if exec_ent is not None and exec_ent > _HIGH_ENTROPY:
        hints.append(f"可执行段的熵 {exec_ent:.2f} 偏高（超过 {_HIGH_ENTROPY}），可能加壳或加密")
    exec_segs = [s for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X]
    if len(syms.imported) < _FEW_IMPORTS and (code := sum(s.filesz for s in exec_segs)) >= _FEW_IMPORTS_MIN_CODE:
        hints.append(f"导入符号只有 {len(syms.imported)} 个，而可执行代码有 {code} 字节")
    if any(s.flags & PF_W for s in exec_segs):
        hints.append("存在可写可执行（RWX）的加载段")
    if b"UPX!" in layout.read(0, min(_UPX_SCAN_BYTES, layout.size)):
        hints.append("文件开头含 UPX! 标记")
    if layout.entry and exec_segs and not any(s.vaddr <= layout.entry < s.vaddr + s.memsz for s in exec_segs):
        hints.append("入口点不在任何可执行加载段内")
    return hints

def parse_elf(read: Reader, size: int, *, max_sections: int = 200) -> ElfReport:
    layout = _read_header(read, size)
    _read_dynamic(layout)
    str_start, str_sz = layout.dynamic.get(DT_STRTAB), layout.dynamic.get(DT_STRSZ)
    strings = layout.read_vaddr(str_start, min(str_sz, _MAX_STRING_TABLE_BYTES)) if str_start is not None and str_sz else b""
    syms, symtab, notes = _dynamic_symbols(layout, strings), _scan_symtab(layout), _notes(layout)
    build_id = next((d.hex() for n, k, d in notes if n == "GNU" and k == NT_GNU_BUILD_ID), None)
    android = next(({"api_level": struct.unpack(layout.endian + "I", d[:4])[0], **({"ndk_version": _cstring(d[4:68], 0, 64), "ndk_build": _cstring(d[68:132], 0, 64)} if len(d) >= 132 else {})} for n, k, d in notes if n == "Android" and k == NT_ANDROID_IDENT and len(d) >= 4), None)
    csec = next((s for s in layout.sections if s.name == ".comment" and s.kind != SHT_NOBITS), None)
    comments = list(dict.fromkeys(t for x in layout.read(csec.offset, min(csec.size, _MAX_COMMENT_BYTES)).split(b"\0") if (t := x.decode("utf-8", errors="replace")))) if csec else []
    iseg = next((s for s in layout.segments if s.kind == PT_INTERP and 0 < s.filesz and s.offset < layout.size), None)
    interp = (_cstring(layout.read(iseg.offset, min(iseg.filesz, _MAX_INTERP_BYTES, layout.size - iseg.offset)), 0, _MAX_INTERP_BYTES) or None) if iseg else None
    soname, needed = next(iter(_dynamic_strings(layout, DT_SONAME, strings)), None), _dynamic_strings(layout, DT_NEEDED, strings)
    rpath = [p for v in _dynamic_strings(layout, DT_RPATH, strings) for p in v.split(":") if p]
    runpath = [p for v in _dynamic_strings(layout, DT_RUNPATH, strings) for p in v.split(":") if p]
    toolchain = _toolchain(layout, comments, interp, needed, notes, android)
    is_go = toolchain["go_build_id"] is not None or any(s.name in _GO_SECTIONS for s in layout.sections)
    entropy_budget = [_MAX_TOTAL_ENTROPY_BYTES]
    entropy_cache: dict[tuple[int, int], tuple[float | None, bool]] = {}
    exec_candidates: list[tuple[int, int]] = []
    seen_exec_spans: set[tuple[int, int]] = set()
    for s in layout.segments:
        if s.kind == PT_LOAD and (s.flags & PF_X) and s.filesz >= _PACKED_MIN_BYTES and 0 <= s.offset < layout.size:
            clamped = min(s.filesz, layout.size - s.offset)
            if clamped >= _PACKED_MIN_BYTES and (s.offset, clamped) not in seen_exec_spans:
                seen_exec_spans.add((s.offset, clamped))
                exec_candidates.append((s.offset, clamped))
    exec_candidates.sort(key=lambda sp: (sp[0], -sp[1]))
    exec_ent_vals: list[float] = []
    covered_end = -1
    for off, clamped in exec_candidates:
        sample_end = off + min(clamped, _MAX_ENTROPY_BYTES)
        unseen_start = max(off, covered_end)
        if sample_end - unseen_start < _PACKED_MIN_BYTES:
            continue
        if entropy_budget[0] <= 0:
            break
        ev, _ = _entropy(layout, unseen_start, sample_end - unseen_start, budget=entropy_budget, cache=entropy_cache)
        if ev is not None:
            exec_ent_vals.append(ev)
        if sample_end > covered_end:
            covered_end = sample_end
    exec_ent = max(exec_ent_vals, default=None)
    word = layout.bits // 8
    tables = {n: InitTables(layout.dynamic[at], layout.dynamic[st] // word) for n, at, st in (("preinit_array", DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ), ("init_array", DT_INIT_ARRAY, DT_INIT_ARRAYSZ), ("fini_array", DT_FINI_ARRAY, DT_FINI_ARRAYSZ)) if at in layout.dynamic and layout.dynamic.get(st)}
    has_dyn = any(s.kind == PT_DYNAMIC for s in layout.segments)
    if not has_dyn:
        for n, sk in (("preinit_array", SHT_PREINIT_ARRAY), ("init_array", SHT_INIT_ARRAY), ("fini_array", SHT_FINI_ARRAY)):
            if n not in tables and (sec := next((s for s in layout.sections if s.kind == sk and s.size >= word), None)):
                tables[n] = InitTables(sec.address, sec.size // word)
    linkage = "relocatable" if layout.file_type == ET_REL else ("static" if not has_dyn else ("static-pie" if interp is None and not needed and bool(layout.dynamic.get(DT_FLAGS_1, 0) & DF_1_PIE) else "dynamic"))
    sec_rows = []
    for s in layout.sections[:max_sections]:
        ev, sampled = (None, False) if s.kind == SHT_NOBITS else _entropy(layout, s.offset, s.size, budget=entropy_budget, cache=entropy_cache)
        row: dict[str, Any] = {"name": s.name, "type": s.kind, "address": f"0x{s.address:x}", "offset": s.offset, "size": s.size, "flags": "".join(ch for b, ch in _SECTION_FLAGS if s.flags & b), "entropy": None if ev is None else round(ev, 3)}
        if sampled:
            row["entropy_sampled"] = True
        sec_rows.append(row)
    os_abi = read(7, 1)[0]
    info: dict[str, Any] = {
        "header": {
            "class": f"ELF{layout.bits}", "bits": layout.bits, "endian": "little" if layout.endian == "<" else "big",
            "machine": _ELF_MACHINES.get(layout.machine, f"0x{layout.machine:x}"), "machine_id": layout.machine,
            "file_type": _ELF_TYPES.get(layout.file_type, f"0x{layout.file_type:x}"),
            "os_abi": _ELF_OS_ABIS.get(os_abi, f"0x{os_abi:x}"), "abi_version": read(8, 1)[0],
            "entry": f"0x{layout.entry:x}", "flags": f"0x{layout.flags:x}",
            "program_header_count": len(layout.segments), "section_header_count": len(layout.sections),
        },
        "linkage": linkage, "interpreter": interp, "toolchain": toolchain, "soname": soname, "needed": needed,
        "rpath": rpath, "runpath": runpath, "build_id": build_id, "android": android, "compiler": comments,
        "kernel_module": _kernel_module(layout), "has_plt_sec": any(s.name == ".plt.sec" for s in layout.sections),
        "ifunc_count": syms.ifunc_count if syms.ifunc_count > 0 else symtab.ifunc_count,
        "protections": _protections(layout, syms, symtab=symtab, notes=notes, interp=interp, soname=soname, rpath=rpath, runpath=runpath, is_go=is_go),
        "symbols": {"imported": len(syms.imported), "exported": syms.exported, "dynamic_total": syms.total},
        "symbols_truncated": syms.truncated,
        "segments": [{"type": _SEGMENT_NAMES.get(s.kind, f"0x{s.kind:x}"), "flags": ("R" if s.flags & 4 else "-") + ("W" if s.flags & PF_W else "-") + ("X" if s.flags & PF_X else "-"), "offset": s.offset, "address": f"0x{s.vaddr:x}", "file_size": s.filesz, "memory_size": s.memsz} for s in layout.segments],
        "sections": sec_rows, "sections_truncated": len(layout.sections) > max_sections,
        "packer_hints": _packer_hints(layout, exec_ent, syms), "executable_entropy": None if exec_ent is None else round(exec_ent, 3),
    }
    return ElfReport(layout, info, tables, layout.dynamic.get(DT_INIT), layout.dynamic.get(DT_FINI))

def _read_leb128(data: bytes, pos: int, limit: int, signed: bool = False) -> tuple[int | None, int]:
    res = shift = 0
    while pos < limit:
        b = data[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            return (res | -(1 << shift) if signed and shift < 64 and (b & 0x40) else res), pos
        if shift > (64 if signed else 63):
            return None, pos
    return None, pos

def _read_eh_pointer(data: bytes, pos: int, limit: int, enc: int, *, endian: str, ptr_size: int, sec_va: int, txt_va: int, dat_va: int) -> tuple[int | None, int]:
    if enc == _DW_EH_PE_OMIT:
        return None, pos
    app = enc & 0x70
    if app == _DW_EH_PE_ALIGNED and (rem := pos % ptr_size):
        pos += ptr_size - rem
    fpos, fc = pos, enc & 0x0F
    if fc in (_DW_EH_PE_ULEB128, _DW_EH_PE_SLEB128):
        val, pos = _read_leb128(data, pos, limit, signed=(fc == _DW_EH_PE_SLEB128))
    else:
        spec = (("Q" if ptr_size == 8 else "I"), ptr_size) if fc == _DW_EH_PE_ABSPTR else _EH_FIXED_FMTS.get(fc)
        if spec is None or pos + spec[1] > limit:
            return None, limit
        val, pos = struct.unpack_from(endian + spec[0], data, pos)[0], pos + spec[1]
    if val is None or (enc & _DW_EH_PE_INDIRECT):
        return None, pos
    base = {0: 0, _DW_EH_PE_ALIGNED: 0, _DW_EH_PE_FUNCREL: 0, _DW_EH_PE_PCREL: sec_va + fpos, _DW_EH_PE_TEXTREL: txt_va, _DW_EH_PE_DATAREL: dat_va}.get(app)
    return (None, pos) if base is None else (base + val, pos)

def _parse_eh_frame(
    data: bytes, *, endian: str, ptr_size: int, sec_va: int, txt_va: int, dat_va: int,
    max_entries: int = _MAX_EH_FRAME_ENTRIES, deadline: float | None = None,
) -> list[tuple[int, int]]:
    out, cies, pos, total, u32, u64, records = [], {}, 0, len(data), endian + "I", endian + "Q", 0
    def ptr(cur: int, lim: int, enc: int):
        return _read_eh_pointer(data, cur, lim, enc, endian=endian, ptr_size=ptr_size, sec_va=sec_va, txt_va=txt_va, dat_va=dat_va)
    while pos + 4 <= total and (length := struct.unpack_from(u32, data, pos)[0]):
        records += 1
        if records > max_entries or (deadline is not None and (records & 0x3FFF) == 0 and monotonic() > deadline):
            break
        if length == 0xFFFFFFFF:
            if pos + 12 > total:
                break
            body, nxt = pos + 12, pos + 12 + struct.unpack_from(u64, data, pos + 4)[0]
        else:
            body, nxt = pos + 4, pos + 4 + length
        if nxt > total or body + 4 > nxt:
            break
        if (cie_id := struct.unpack_from(u32, data, body)[0]) == 0:
            fde_enc, cur = _DW_EH_PE_ABSPTR, body + 4
            if cur < nxt and (nul := data.find(b"\x00", cur + 1, nxt)) >= 0:
                ver, aug, cur = data[cur], data[cur + 1 : nul], nul + 1 + (2 if data[cur] >= 4 else 0)
                _, cur = _read_leb128(data, _read_leb128(data, cur, nxt)[1], nxt, True)
                cur = cur + 1 if ver == 1 else _read_leb128(data, cur, nxt)[1]
                if aug.startswith(b"z") and cur < nxt and (alen := _read_leb128(data, cur, nxt))[0] is not None:
                    cur, aend = alen[1], min(nxt, alen[1] + alen[0])
                    for ch in aug[1:]:
                        if cur >= aend:
                            break
                        if ch == ord("L"):
                            cur += 1
                        elif ch == ord("P"):
                            _, cur = ptr(cur + 1, aend, data[cur])
                        elif ch == ord("R"):
                            fde_enc, cur = data[cur], cur + 1
                        elif ch not in (ord("S"), ord("B")):
                            break
            cies[pos] = fde_enc
        else:
            enc = cies.get(body - cie_id, _DW_EH_PE_ABSPTR)
            loc, cur = ptr(body + 4, nxt, enc)
            rng, _ = ptr(cur, nxt, enc & 0x0F)
            if loc and rng and loc > 0 and rng > 0:
                out.append((loc, loc + rng))
        pos = nxt
    return out

def rebase_elf_seeds(data: ElfSeedData, target_image_base: int) -> ElfSeedData:
    if target_image_base <= 0 or data.image_base == target_image_base:
        return data
    delta = target_image_base - data.image_base
    if any(entry + delta < 0 for entry, _, _, _ in data.functions):
        return data
    rebased: list[tuple[int, int | None, str, str]] = []
    for entry, end, name, src in data.functions:
        new_entry = entry + delta
        new_end = None if end is None else end + delta
        new_name = f"FUN_{new_entry:x}" if name == f"FUN_{entry:x}" else name
        rebased.append((new_entry, new_end, new_name, src))
    return ElfSeedData(arch=data.arch, image_base=target_image_base, functions=tuple(rebased))


def extract_elf_seeds(
    read: Reader,
    size: int,
    *,
    image_base: int | None = None,
    max_symbols: int = _MAX_SEED_SYMBOLS,
    budget_seconds: float = _DEFAULT_SEED_BUDGET_SECONDS,
) -> ElfSeedData | None:
    try:
        layout = _read_header(read, size)
    except ElfError:
        return None
    if layout.bits != 64:
        return None
    deadline = monotonic() + max(0.05, float(budget_seconds))
    raw_image_base = min((s.vaddr for s in layout.segments if s.kind == PT_LOAD), default=0)
    tsec = next((s for s in layout.sections if s.name == ".text"), None)
    txt_va = tsec.address if tsec else min((s.vaddr for s in layout.segments if s.kind == PT_LOAD and s.flags & PF_X), default=raw_image_base)
    gsec = next((s for s in layout.sections if s.name in (".got", ".got.plt")), None)
    merged: dict[int, list[Any]] = {}
    if (eh := next((s for s in layout.sections if s.name == ".eh_frame" and s.kind != SHT_NOBITS and s.size > 0), None)) and eh.offset < layout.size:
        blob = layout.read(eh.offset, min(eh.size, _MAX_EH_FRAME_BYTES, layout.size - eh.offset))
        for s0, s1 in _parse_eh_frame(
            blob, endian=layout.endian, ptr_size=8, sec_va=eh.address, txt_va=txt_va,
            dat_va=gsec.address if gsec else eh.address, deadline=deadline,
        ):
            if (ex := merged.get(s0)) is None or (ex[0] is None and s1 is not None):
                merged[s0] = [s1, "", "elf_eh_frame"]
    sym_st = struct.Struct(layout.endian + "IBBHQQ")
    strtab_cache: dict[int, bytes] = {}
    name_cache: dict[tuple[int, int], str] = {}
    rem_sym_bytes = _MAX_SEED_SYMTAB_BYTES
    scanned_syms = 0
    seen_sym_spans: set[tuple[int, int]] = set()
    for kind, src in ((SHT_DYNSYM, "elf_dynsym"), (SHT_SYMTAB, "elf_symtab")):
        accepted_for_kind = False
        for sec in layout.sections:
            if accepted_for_kind or scanned_syms >= max_symbols or rem_sym_bytes < 24 or monotonic() > deadline:
                break
            if sec.kind != kind or sec.size < 24 or sec.offset >= layout.size:
                continue
            read_len = min(sec.size, rem_sym_bytes, layout.size - sec.offset) // 24 * 24
            if read_len < 24:
                continue
            accepted_for_kind = True
            span_key = (sec.offset, read_len)
            if span_key in seen_sym_spans:
                continue
            seen_sym_spans.add(span_key)
            if sec.link not in strtab_cache:
                strtab_cache[sec.link] = _read_linked_strtab(layout, sec) if len(strtab_cache) < 4 else b""
            sdata = strtab_cache[sec.link]
            sblob = layout.read(sec.offset, read_len)
            rem_sym_bytes -= len(sblob)
            max_rows = min(len(sblob) // 24, max_symbols - scanned_syms)
            for row_idx, (st_name, st_info, _, st_shndx, st_val, st_sz) in enumerate(sym_st.iter_unpack(sblob[: max_rows * 24])):
                scanned_syms += 1
                if (row_idx & 0x3FFF) == 0 and row_idx > 0 and monotonic() > deadline:
                    break
                if st_shndx == SHN_UNDEF or st_val == 0 or (st_info & 0xF) not in (STT_FUNC, STT_GNU_IFUNC):
                    continue
                if sdata and st_name:
                    ckey = (sec.link, st_name)
                    if (name := name_cache.get(ckey)) is None:
                        name = _cstring(sdata, st_name)
                        if len(name_cache) < 131_072:
                            name_cache[ckey] = name
                else:
                    name = ""
                end = st_val + st_sz if st_sz > 0 else None
                if (ex := merged.get(st_val)) is None:
                    merged[st_val] = [end, name, src]
                else:
                    if name and (not ex[1] or src == "elf_symtab"):
                        ex[1] = name
                    if ex[0] is None and end is not None:
                        ex[0] = end
    seed_data = ElfSeedData(
        arch=_ELF_MACHINES.get(layout.machine, f"machine_{layout.machine:#x}"),
        image_base=raw_image_base,
        functions=tuple((e, inf[0], inf[1] or f"FUN_{e:x}", inf[2]) for e, inf in sorted(merged.items())),
    )
    if image_base is not None and image_base > 0 and raw_image_base != image_base and (layout.file_type == ET_DYN or raw_image_base == 0):
        return rebase_elf_seeds(seed_data, image_base)
    return seed_data
