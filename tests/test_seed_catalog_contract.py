"""契约测试：零 JVM 只读二进制种子目录（Mach-O / ELF64 / PE32+）。"""

from __future__ import annotations

import json
from pathlib import Path
import struct

from ghidra_mcp import macho
from ghidra_mcp.seed_catalog import (
    SeedCatalog,
    SeedFunction,
    extract_seed_catalog,
    load_seed_catalog,
    save_seed_catalog,
    seed_catalog_path,
)


# ---- Synthetic binary builders ------------------------------------------------------------------


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _build_macho64(
    *,
    cpu_type: int = 12 | 0x01000000,  # CPU_TYPE_ARM64
    cpu_subtype: int = 0,
    order: str = "<",
    text_vmaddr: int = 0x100000000,
    func_offsets: list[int] = (0x400, 0x520, 0x900),  # type: ignore[assignment]
    data_in_code: list[tuple[int, int, int]] = ((0x480, 0x20, 1),),  # type: ignore[assignment]
    symbols: list[tuple[str, int]] = (("_main", 0x100000400), ("_helper", 0x100000900)),  # type: ignore[assignment]
) -> bytes:
    magic = 0xFEEDFACF if order == "<" else 0xFEEDFACF
    # Note: in file, MH_MAGIC_64 LE is 0xFEEDFACF unpacked as <I;
    # MH_CIGAM_64 BE is 0xFEEDFACF unpacked as >I (which is 0xCFFAEDFE as <I).

    # Encode LC_FUNCTION_STARTS payload (ULEB128 deltas + 0 terminator)
    fs_blob = bytearray()
    prev = 0
    for off in func_offsets:
        fs_blob.extend(_encode_uleb128(off - prev))
        prev = off
    fs_blob.append(0)

    # Encode LC_DATA_IN_CODE payload
    dic_blob = bytearray()
    for off, length, kind in data_in_code:
        dic_blob.extend(struct.pack(f"{order}IHH", off, length, kind))

    # Encode LC_SYMTAB payload (nlist_64 + strtab)
    strtab = bytearray(b"\x00")
    nlists = bytearray()
    for name, addr in symbols:
        strx = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        # n_strx(I), n_type(B)=0x0F (N_SECT|N_EXT), n_sect(B)=1, n_desc(H)=0, n_value(Q)
        nlists.extend(struct.pack(f"{order}IBBHQ", strx, 0x0F, 1, 0, addr))

    # Build load commands: LC_SEGMENT_64(__TEXT), LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SYMTAB
    # Header = 32 bytes; cmds = 72 + 16 + 16 + 24 = 128 bytes -> payload starts at 0x200
    payload_base = 0x200
    fs_off = payload_base
    dic_off = fs_off + len(fs_blob)
    sym_off = dic_off + len(dic_blob)
    str_off = sym_off + len(nlists)
    total_size = max(0x1000, str_off + len(strtab))

    lc_seg = struct.pack(
        f"{order}II16sQQQQiiII",
        macho.LC_SEGMENT_64,
        72,
        b"__TEXT".ljust(16, b"\x00"),
        text_vmaddr,
        0x4000,
        0,
        total_size,
        5,
        5,
        0,
        0,
    )
    lc_fs = struct.pack(f"{order}IIII", macho.LC_FUNCTION_STARTS, 16, fs_off, len(fs_blob))
    lc_dic = struct.pack(f"{order}IIII", macho.LC_DATA_IN_CODE, 16, dic_off, len(dic_blob))
    lc_sym = struct.pack(
        f"{order}IIIIII",
        macho.LC_SYMTAB,
        24,
        sym_off,
        len(symbols),
        str_off,
        len(strtab),
    )
    cmds = lc_seg + lc_fs + lc_dic + lc_sym

    header = struct.pack(
        f"{order}IiiIIIII",
        magic,
        cpu_type,
        cpu_subtype,
        2,  # MH_EXECUTE
        4,
        len(cmds),
        0,
        0,
    )

    buf = bytearray(total_size)
    buf[0 : len(header)] = header
    buf[len(header) : len(header) + len(cmds)] = cmds
    buf[fs_off : fs_off + len(fs_blob)] = fs_blob
    buf[dic_off : dic_off + len(dic_blob)] = dic_blob
    buf[sym_off : sym_off + len(nlists)] = nlists
    buf[str_off : str_off + len(strtab)] = strtab
    return bytes(buf)


def _build_fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    """Construct a FAT_MAGIC universal binary from (cpu_type, cpu_subtype, slice_bytes)."""

    header_size = 8 + 20 * len(slices)
    offset = (header_size + 0xFFF) & ~0xFFF
    entries = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    body = bytearray(offset)
    for cpu, sub, blob in slices:
        entries.extend(struct.pack(">iiIII", cpu, sub, offset, len(blob), 12))
        if len(body) < offset:
            body.extend(b"\x00" * (offset - len(body)))
        body.extend(blob)
        offset = (len(body) + 0xFFF) & ~0xFFF
    body[0 : len(entries)] = entries
    return bytes(body)


def _build_elf64_with_eh_frame_and_symtab() -> bytes:
    """Construct a minimal ELF64 little-endian binary with .eh_frame, .symtab, .strtab, .shstrtab."""

    base_vaddr = 0x400000
    eh_vaddr = 0x402000

    # Build .eh_frame:
    # CIE 0 at offset 0: version=1, aug="zR", code_align=1, data_align=-8, ra=16, aug_len=1, fde_enc=0x1b (pcrel|sdata4)
    cie_body = bytearray()
    cie_body.extend(struct.pack("<I", 0))  # cie_id = 0
    cie_body.append(1)  # version
    cie_body.extend(b"zR\x00")  # augmentation
    cie_body.append(1)  # code_align (uleb128)
    cie_body.append(0x78)  # data_align = -8 (sleb128)
    cie_body.append(16)  # return_address_register
    cie_body.append(1)  # aug_data_len = 1
    cie_body.append(0x1B)  # DW_EH_PE_pcrel | DW_EH_PE_sdata4
    while len(cie_body) % 4 != 0:
        cie_body.append(0)
    cie_rec = struct.pack("<I", len(cie_body)) + bytes(cie_body)

    # FDE 1 at offset len(cie_rec): targets 0x401000..0x401060
    fde1_pos = len(cie_rec)
    fde1_body_start = fde1_pos + 4
    fde1_init_field_pos = fde1_body_start + 4
    fde1_pcrel = 0x401000 - (eh_vaddr + fde1_init_field_pos)
    fde1_body = struct.pack("<Iii", fde1_body_start - 0, fde1_pcrel, 0x60)
    fde1_rec = struct.pack("<I", len(fde1_body)) + fde1_body

    # FDE 2 at offset len(cie_rec) + len(fde1_rec): targets 0x401100..0x401180
    fde2_pos = fde1_pos + len(fde1_rec)
    fde2_body_start = fde2_pos + 4
    fde2_init_field_pos = fde2_body_start + 4
    fde2_pcrel = 0x401100 - (eh_vaddr + fde2_init_field_pos)
    fde2_body = struct.pack("<Iii", fde2_body_start - 0, fde2_pcrel, 0x80)
    fde2_rec = struct.pack("<I", len(fde2_body)) + fde2_body

    # CIE 2 with DW_EH_PE_absptr (0x00) and FDE 3 targeting 0x401200..0x401240
    cie2_pos = fde2_pos + len(fde2_rec)
    cie2_body = bytearray()
    cie2_body.extend(struct.pack("<I", 0))  # cie_id = 0
    cie2_body.append(1)  # version
    cie2_body.extend(b"\x00")  # no augmentation -> DW_EH_PE_absptr
    cie2_body.append(1)
    cie2_body.append(0x78)
    cie2_body.append(16)
    while len(cie2_body) % 4 != 0:
        cie2_body.append(0)
    cie2_rec = struct.pack("<I", len(cie2_body)) + bytes(cie2_body)

    fde3_pos = cie2_pos + len(cie2_rec)
    fde3_body_start = fde3_pos + 4
    fde3_body = struct.pack("<IQQ", fde3_body_start - cie2_pos, 0x401200, 0x40)
    fde3_rec = struct.pack("<I", len(fde3_body)) + fde3_body

    eh_frame = cie_rec + fde1_rec + fde2_rec + cie2_rec + fde3_rec + struct.pack("<I", 0)

    # Build .strtab and .symtab
    strtab = bytearray(b"\x00")

    def _add_str(s: str) -> int:
        idx = len(strtab)
        strtab.extend(s.encode("utf-8") + b"\x00")
        return idx

    name_main = _add_str("main")
    name_sym_only = _add_str("sym_only_func")
    name_global_var = _add_str("global_var")
    name_undef = _add_str("printf")

    symtab = bytearray()
    # index 0: null symbol
    symtab.extend(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    # main at 0x401000 (matches FDE 1, st_size=0 -> should keep FDE 1 end 0x401060)
    symtab.extend(struct.pack("<IBBHQQ", name_main, (1 << 4) | 2, 0, 1, 0x401000, 0))
    # sym_only_func at 0x401300, size=0x50 (not in .eh_frame)
    symtab.extend(struct.pack("<IBBHQQ", name_sym_only, (1 << 4) | 2, 0, 1, 0x401300, 0x50))
    # global_var (STT_OBJECT=1) -> must be excluded
    symtab.extend(struct.pack("<IBBHQQ", name_global_var, (1 << 4) | 1, 0, 1, 0x401400, 8))
    # printf (SHN_UNDEF=0) -> must be excluded
    symtab.extend(struct.pack("<IBBHQQ", name_undef, (1 << 4) | 2, 0, 0, 0, 0))

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")

    def _add_shstr(s: str) -> int:
        idx = len(shstrtab)
        shstrtab.extend(s.encode("ascii") + b"\x00")
        return idx

    sh_text = _add_shstr(".text")
    sh_eh = _add_shstr(".eh_frame")
    sh_sym = _add_shstr(".symtab")
    sh_str = _add_shstr(".strtab")
    sh_shstr = _add_shstr(".shstrtab")

    # File layout
    phoff = 64
    phentsize = 56
    phnum = 1
    eh_off = 0x200
    sym_off = eh_off + len(eh_frame)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = (shstr_off + len(shstrtab) + 7) & ~7

    # Section headers (6 sections: NULL, .text, .eh_frame, .symtab, .strtab, .shstrtab)
    def _shdr(
        name: int,
        kind: int,
        flags: int,
        addr: int,
        off: int,
        sz: int,
        link: int = 0,
        info: int = 0,
        align: int = 8,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, kind, flags, addr, off, sz, link, info, align, entsize)

    shdrs = b"".join(
        [
            _shdr(0, 0, 0, 0, 0, 0, align=0),
            _shdr(sh_text, 1, 0x6, 0x401000, 0x100, 0x100, align=16),
            _shdr(sh_eh, 1, 0x2, eh_vaddr, eh_off, len(eh_frame), align=8),
            _shdr(sh_sym, 2, 0, 0, sym_off, len(symtab), link=4, entsize=24),
            _shdr(sh_str, 3, 0, 0, str_off, len(strtab), align=1),
            _shdr(sh_shstr, 3, 0, 0, shstr_off, len(shstrtab), align=1),
        ]
    )

    total_len = shoff + len(shdrs)
    buf = bytearray(total_len)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        0x401000,
        phoff,
        shoff,
        0,
        64,
        phentsize,
        phnum,
        64,
        6,
        5,  # shstrndx = 5
    )
    buf[0:64] = ehdr

    # Single PT_LOAD segment
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base_vaddr, base_vaddr, total_len, total_len, 0x1000)
    buf[phoff : phoff + 56] = phdr

    buf[eh_off : eh_off + len(eh_frame)] = eh_frame
    buf[sym_off : sym_off + len(symtab)] = symtab
    buf[str_off : str_off + len(strtab)] = strtab
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    return bytes(buf)


def _build_pe32plus(
    *,
    machine: int = 0x8664,
    image_base: int = 0x140000000,
    pdata_bytes: bytes,
    exports: list[tuple[str, int]] = (),  # type: ignore[assignment]
    forwarder: tuple[str, str] | None = None,
    xdata_rva: int = 0,
    xdata_bytes: bytes = b"",
) -> bytes:
    """Construct a minimal PE32+ binary with .text, .pdata, and optional .edata/.xdata."""

    e_lfanew = 0x80
    opt_size = 240  # PE32+ optional header with 16 data directories
    num_sections = 3  # .text, .pdata, .edata

    text_rva, text_off, text_sz = 0x1000, 0x400, 0x200
    pdata_rva, pdata_off, pdata_sz = 0x2000, 0x600, max(0x200, len(pdata_bytes))
    edata_rva, edata_off = 0x3000, 0x800

    # Build export directory in .edata
    edata_blob = bytearray()
    exp_dir_rva = 0
    exp_dir_size = 0
    all_exports: list[tuple[str, int | str]] = [(n, rva) for n, rva in exports]
    if forwarder is not None:
        all_exports.append(forwarder)
    if all_exports:
        exp_dir_rva = edata_rva
        num = len(all_exports)
        funcs_off = 40
        names_off = funcs_off + num * 4
        ords_off = names_off + num * 4
        strs_off = ords_off + num * 2

        str_table = bytearray(b"sample.dll\x00")
        dll_name_rva = edata_rva + strs_off
        func_rvas: list[int] = []
        name_rvas: list[int] = []
        ords: list[int] = []

        for idx, (ename, target) in enumerate(all_exports):
            name_rvas.append(edata_rva + strs_off + len(str_table))
            str_table.extend(ename.encode("ascii") + b"\x00")
            ords.append(idx)
            if isinstance(target, int):
                func_rvas.append(target)
            else:
                fwd_rva = edata_rva + strs_off + len(str_table)
                str_table.extend(target.encode("ascii") + b"\x00")
                func_rvas.append(fwd_rva)

        header = struct.pack(
            "<IIHHIIIIIII",
            0,
            0,
            0,
            0,
            dll_name_rva,
            1,
            num,
            num,
            edata_rva + funcs_off,
            edata_rva + names_off,
            edata_rva + ords_off,
        )
        edata_blob.extend(header)
        for rva in func_rvas:
            edata_blob.extend(struct.pack("<I", rva))
        for rva in name_rvas:
            edata_blob.extend(struct.pack("<I", rva))
        for o in ords:
            edata_blob.extend(struct.pack("<H", o))
        edata_blob.extend(str_table)
        exp_dir_size = len(edata_blob)

    edata_sz = max(0x200, len(edata_blob))
    total_size = edata_off + edata_sz
    buf = bytearray(total_size)

    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # NT signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        num_sections,
        0,
        0,
        0,
        opt_size,
        0x2022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )

    # PE32+ Optional Header
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<Q", buf, opt_off + 24, image_base)
    struct.pack_into("<I", buf, opt_off + 108, 16)  # NumberOfRvaAndSizes
    # Data Directory[0]: Export
    struct.pack_into("<II", buf, opt_off + 112 + 0 * 8, exp_dir_rva, exp_dir_size)
    # Data Directory[3]: Exception (.pdata)
    struct.pack_into("<II", buf, opt_off + 112 + 3 * 8, pdata_rva, len(pdata_bytes))

    # Section Headers
    sec_off = opt_off + opt_size

    def _write_sec(idx: int, name: bytes, vsize: int, vaddr: int, raw_sz: int, raw_off: int, chars: int) -> None:
        pos = sec_off + idx * 40
        buf[pos : pos + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIIIIIHHI", buf, pos + 8, vsize, vaddr, raw_sz, raw_off, 0, 0, 0, 0, chars)

    _write_sec(0, b".text", text_sz, text_rva, text_sz, text_off, 0x60000020)
    _write_sec(1, b".pdata", pdata_sz, pdata_rva, pdata_sz, pdata_off, 0x40000040)
    _write_sec(2, b".edata", edata_sz, edata_rva, edata_sz, edata_off, 0x40000040)

    if xdata_bytes and xdata_rva >= text_rva:
        x_off = text_off + (xdata_rva - text_rva)
        buf[x_off : x_off + len(xdata_bytes)] = xdata_bytes

    buf[pdata_off : pdata_off + len(pdata_bytes)] = pdata_bytes
    buf[edata_off : edata_off + len(edata_blob)] = edata_blob
    return bytes(buf)


# ---- Tests --------------------------------------------------------------------------------------


def test_macho_thin_and_fat_seed_extraction(tmp_path: Path) -> None:
    thin_path = tmp_path / "app_arm64"
    thin_path.write_bytes(
        _build_macho64(
            cpu_type=12 | 0x01000000,
            cpu_subtype=2,  # arm64e
            text_vmaddr=0x100000000,
            func_offsets=[0x400, 0x520, 0x900],
            data_in_code=[(0x480, 0x20, 1)],
            symbols=[("_main", 0x100000400), ("_helper", 0x100000900)],
        )
    )

    cat = extract_seed_catalog(thin_path)
    assert cat is not None
    assert cat.format == "macho"
    assert cat.arch == "aarch64"
    assert cat.image_base == 0x100000000
    assert cat.file_size == thin_path.stat().st_size
    assert cat.file_mtime_ns == thin_path.stat().st_mtime_ns
    assert [(f.entry, f.end, f.name, f.source) for f in cat.functions] == [
        (0x100000400, None, "_main", "macho_func_starts"),
        (0x100000520, None, "FUN_100000520", "macho_func_starts"),
        (0x100000900, None, "_helper", "macho_func_starts"),
    ]
    assert cat.data_in_code == ((0x100000480, 0x1000004A0),)

    # Lookup semantics on Mach-O catalog
    assert cat.lookup_enclosing(0x1000003FF) is None
    assert cat.lookup_enclosing(0x100000400) == cat.functions[0]
    assert cat.lookup_enclosing(0x10000047F) == cat.functions[0]
    # Inside data_in_code -> must return None
    assert cat.lookup_enclosing(0x100000480) is None
    assert cat.lookup_enclosing(0x10000049F) is None
    # Right after data_in_code still inside _main
    assert cat.lookup_enclosing(0x1000004A0) == cat.functions[0]
    # Next function boundary
    assert cat.lookup_enclosing(0x100000520) == cat.functions[1]
    # Unbounded last function capped at 4 MiB
    assert cat.lookup_enclosing(0x100000900 + 0x1000) == cat.functions[2]
    assert cat.lookup_enclosing(0x100000900 + 4 * 1024 * 1024) is None

    # Fat binary: x86_64 first, arm64 second -> should prefer arm64
    x86_slice = _build_macho64(
        cpu_type=7 | 0x01000000,
        cpu_subtype=3,
        text_vmaddr=0x100000000,
        func_offsets=[0x1000],
        data_in_code=[],
        symbols=[("_x86_entry", 0x100001000)],
    )
    arm_slice = _build_macho64(
        cpu_type=12 | 0x01000000,
        cpu_subtype=0,
        text_vmaddr=0x100000000,
        func_offsets=[0x2000],
        data_in_code=[],
        symbols=[("_arm_entry", 0x100002000)],
    )
    fat_path = tmp_path / "app_fat"
    fat_path.write_bytes(
        _build_fat_macho(
            [
                (7 | 0x01000000, 3, x86_slice),
                (12 | 0x01000000, 0, arm_slice),
            ]
        )
    )
    fat_cat = extract_seed_catalog(fat_path)
    assert fat_cat is not None
    assert fat_cat.arch == "aarch64"
    assert [f.name for f in fat_cat.functions] == ["_arm_entry"]

    # Big-endian 64-bit Mach-O
    be_path = tmp_path / "app_be"
    be_path.write_bytes(
        _build_macho64(
            cpu_type=7 | 0x01000000,
            cpu_subtype=3,
            order=">",
            text_vmaddr=0x100000000,
            func_offsets=[0x300],
            data_in_code=[],
            symbols=[("_be_fn", 0x100000300)],
        )
    )
    be_cat = extract_seed_catalog(be_path)
    assert be_cat is not None
    assert be_cat.arch == "x86_64"
    assert [f.name for f in be_cat.functions] == ["_be_fn"]


def test_elf64_eh_frame_and_symtab_seed_extraction(tmp_path: Path) -> None:
    elf_path = tmp_path / "sample.elf"
    elf_path.write_bytes(_build_elf64_with_eh_frame_and_symtab())

    cat = extract_seed_catalog(elf_path)
    assert cat is not None
    assert cat.format == "elf"
    assert cat.arch == "x86_64"
    assert cat.image_base == 0x400000
    assert cat.data_in_code == ()

    assert [(f.entry, f.end, f.name, f.source) for f in cat.functions] == [
        (0x401000, 0x401060, "main", "elf_eh_frame"),
        (0x401100, 0x401180, "FUN_401100", "elf_eh_frame"),
        (0x401200, 0x401240, "FUN_401200", "elf_eh_frame"),
        (0x401300, 0x401350, "sym_only_func", "elf_symtab"),
    ]

    # Exact entry, mid-function, gap after explicit end, out-of-bounds
    assert cat.lookup_enclosing(0x401000) == cat.functions[0]
    assert cat.lookup_enclosing(0x40105F) == cat.functions[0]
    assert cat.lookup_enclosing(0x401060) is None
    assert cat.lookup_enclosing(0x4010FF) is None
    assert cat.lookup_enclosing(0x401140) == cat.functions[1]
    assert cat.lookup_enclosing(0x401320) == cat.functions[3]
    assert cat.lookup_enclosing(0x401350) is None


def test_pe32plus_x64_and_arm64_seed_extraction(tmp_path: Path) -> None:
    # x64 PE32+ with 12-byte RUNTIME_FUNCTION records + Export Directory (including forwarder)
    pdata_x64 = b"".join(
        [
            struct.pack("<III", 0x1000, 0x1080, 0x2100),
            struct.pack("<III", 0x1100, 0x1150, 0x2120),
        ]
    )
    pe_path = tmp_path / "sample_x64.dll"
    pe_path.write_bytes(
        _build_pe32plus(
            machine=0x8664,
            image_base=0x140000000,
            pdata_bytes=pdata_x64,
            exports=[("DllEntry", 0x1000), ("ExportOnly", 0x1200)],
            forwarder=("ForwardedApi", "KERNEL32.Sleep"),
        )
    )

    cat = extract_seed_catalog(pe_path)
    assert cat is not None
    assert cat.format == "pe"
    assert cat.arch == "x86_64"
    assert cat.image_base == 0x140000000
    assert [(f.entry, f.end, f.name, f.source) for f in cat.functions] == [
        (0x140001000, 0x140001080, "DllEntry", "pe_pdata"),
        (0x140001100, 0x140001150, "FUN_140001100", "pe_pdata"),
        (0x140001200, None, "ExportOnly", "pe_export"),
    ]
    assert cat.lookup_enclosing(0x140001040) == cat.functions[0]
    assert cat.lookup_enclosing(0x140001080) is None
    assert cat.lookup_enclosing(0x140001210) == cat.functions[2]

    # ARM64 PE32+ with 8-byte RUNTIME_FUNCTION records (packed unwind flag=1 + .xdata flag=0)
    # Packed: flag=1, func_len_words=16 (64 bytes) -> unwind_data = (16 << 2) | 1
    packed_unwind = (16 << 2) | 1
    xdata_rva = 0x1180
    xdata_header = struct.pack("<I", 32)  # 32 * 4 = 128 bytes
    pdata_arm64 = b"".join(
        [
            struct.pack("<II", 0x1000, packed_unwind),
            struct.pack("<II", 0x1080, xdata_rva),
        ]
    )
    arm64_path = tmp_path / "sample_arm64.dll"
    arm64_path.write_bytes(
        _build_pe32plus(
            machine=0xAA64,
            image_base=0x180000000,
            pdata_bytes=pdata_arm64,
            exports=[("ArmInit", 0x1000)],
            xdata_rva=xdata_rva,
            xdata_bytes=xdata_header,
        )
    )
    arm_cat = extract_seed_catalog(arm64_path)
    assert arm_cat is not None
    assert arm_cat.format == "pe"
    assert arm_cat.arch == "aarch64"
    assert [(f.entry, f.end, f.name, f.source) for f in arm_cat.functions] == [
        (0x180001000, 0x180001040, "ArmInit", "pe_pdata"),
        (0x180001080, 0x180001100, "FUN_180001080", "pe_pdata"),
    ]


def test_query_pagination_and_pattern() -> None:
    cat = SeedCatalog(
        format="elf",
        arch="x86_64",
        image_base=0x400000,
        functions=(
            SeedFunction(0x401000, 0x401020, "init_crypto", "elf_symtab"),
            SeedFunction(0x401020, 0x401040, "AES_Decrypt", "elf_symtab"),
            SeedFunction(0x401040, 0x401060, "aes_encrypt", "elf_symtab"),
            SeedFunction(0x401060, 0x401080, "main", "elf_symtab"),
        ),
        data_in_code=(),
        file_size=4096,
        file_mtime_ns=123456789,
    )

    page1, total = cat.query(offset=0, limit=2)
    assert total == 4
    assert [f.name for f in page1] == ["init_crypto", "AES_Decrypt"]

    page2, total2 = cat.query(offset=2, limit=2)
    assert total2 == 4
    assert [f.name for f in page2] == ["aes_encrypt", "main"]

    matched, match_total = cat.query("aes", offset=0, limit=1)
    assert match_total == 2
    assert [f.name for f in matched] == ["AES_Decrypt"]

    matched2, match_total2 = cat.query("aes", offset=1, limit=5)
    assert match_total2 == 2
    assert [f.name for f in matched2] == ["aes_encrypt"]


def test_save_and_load_seed_catalog_atomic(tmp_path: Path) -> None:
    path = seed_catalog_path(tmp_path / "prog_dir")
    assert path == tmp_path / "prog_dir" / ".mcp_seeds.json"

    original = SeedCatalog(
        format="macho",
        arch="aarch64",
        image_base=0x100000000,
        functions=(
            SeedFunction(0x100000400, None, "_main", "macho_func_starts"),
            SeedFunction(0x100000500, 0x100000540, "_work", "macho_func_starts"),
        ),
        data_in_code=((0x100000440, 0x100000460),),
        file_size=8192,
        file_mtime_ns=9876543210,
    )

    save_seed_catalog(original, path)
    assert path.is_file()
    # Ensure no leftover temporary files in directory
    assert [p.name for p in path.parent.iterdir()] == [".mcp_seeds.json"]

    loaded = load_seed_catalog(path)
    assert loaded == original

    # Corrupt / wrong schema returns None
    path.write_text("{not-json", encoding="utf-8")
    assert load_seed_catalog(path) is None

    path.write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
    assert load_seed_catalog(path) is None

    assert load_seed_catalog(tmp_path / "missing.json") is None


def test_non_binary_and_missing_files_return_none(tmp_path: Path) -> None:
    txt = tmp_path / "readme.txt"
    txt.write_text("hello world", encoding="utf-8")
    assert extract_seed_catalog(txt) is None
    assert extract_seed_catalog(tmp_path / "does_not_exist") is None
