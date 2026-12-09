"""Phase 1 (P0) ELF checksec 升级与元数据解析测试。"""

from __future__ import annotations

import struct
from typing import Any

from android_samples import build_elf
from ghidra_mcp import elf


def _parse(data: bytes, **kwargs: Any) -> elf.ElfReport:
    return elf.parse_elf(lambda offset, length: data[offset : offset + length], len(data), **kwargs)


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) // align * align


def _build_note(name: bytes, kind: int, desc: bytes, *, align: int = 4, endian: str = "<") -> bytes:
    name_z = name + b"\0"
    hdr = struct.pack(endian + "III", len(name_z), len(desc), kind)
    body = hdr + name_z
    body += b"\0" * (_align_up(len(body), align) - len(body))
    body += desc
    body += b"\0" * (_align_up(len(body), align) - len(body))
    return body


def _build_gnu_property_item(
    pr_type: int, pr_data: bytes, *, bits: int = 64, endian: str = "<"
) -> bytes:
    align = 8 if bits == 64 else 4
    raw = struct.pack(endian + "II", pr_type, len(pr_data)) + pr_data
    return raw + b"\0" * (_align_up(len(raw), align) - len(raw))


def _build_custom_elf(
    *,
    bits: int = 64,
    endian: str = "<",
    file_type: int = elf.ET_EXEC,
    machine: int = 62,
    entry: int = 0x401000,
    segments: list[tuple[int, int, int, bytes, int]] | None = None,
    # (p_type, p_flags, p_vaddr, payload, p_align)
    sections: list[tuple[str, int, int, int, bytes, int, int, int]] | None = None,
    # (name, sh_type, sh_flags, sh_addr, payload, sh_link, sh_entsize, sh_addralign)
) -> bytes:
    """灵活构造自定义 ELF（用于测试静态/可重定位/LKM/GNU Property/Go 等场景）。"""

    ehdr_size = 52 if bits == 32 else 64
    phentsize = 32 if bits == 32 else 56
    shentsize = 40 if bits == 32 else 64

    segs = list(segments or [])
    secs = list(sections or [])

    blob = bytearray(ehdr_size)
    phoff = len(blob) if segs else 0
    blob.extend(b"\0" * (len(segs) * phentsize))

    # 写入段载荷
    seg_records: list[tuple[int, int, int, int, int, int, int]] = []
    for p_type, p_flags, p_vaddr, payload, p_align in segs:
        pad = _align_up(len(blob), max(p_align, 1)) - len(blob)
        blob.extend(b"\0" * pad)
        off = len(blob)
        blob.extend(payload)
        seg_records.append((p_type, p_flags, off, p_vaddr, len(payload), len(payload), p_align))

    # 写入节载荷 + .shstrtab
    shstrtab = bytearray(b"\0")
    sec_records: list[tuple[int, int, int, int, int, int, int, int, int]] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0)
    ]
    for name, sh_type, sh_flags, sh_addr, payload, sh_link, sh_entsize, sh_align in secs:
        name_off = len(shstrtab)
        shstrtab.extend(name.encode("utf-8") + b"\0")
        if sh_type == elf.SHT_NOBITS:
            off = len(blob)
            size = len(payload)
        else:
            pad = _align_up(len(blob), max(sh_align, 1)) - len(blob)
            blob.extend(b"\0" * pad)
            off = len(blob)
            blob.extend(payload)
            size = len(payload)
        sec_records.append(
            (name_off, sh_type, sh_flags, sh_addr, off, size, sh_link, sh_align, sh_entsize)
        )

    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\0")
    shstr_off = len(blob)
    blob.extend(shstrtab)
    shstrndx = len(sec_records)
    sec_records.append((shstr_name_off, 3, 0, 0, shstr_off, len(shstrtab), 0, 1, 0))

    blob.extend(b"\0" * (_align_up(len(blob), 8) - len(blob)))
    shoff = len(blob)
    for name_off, sh_type, sh_flags, sh_addr, off, size, sh_link, sh_align, sh_entsize in sec_records:
        if bits == 32:
            blob.extend(
                struct.pack(
                    endian + "IIIIIIIIII",
                    name_off,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    off,
                    size,
                    sh_link,
                    0,
                    sh_align,
                    sh_entsize,
                )
            )
        else:
            blob.extend(
                struct.pack(
                    endian + "IIQQQQIIQQ",
                    name_off,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    off,
                    size,
                    sh_link,
                    0,
                    sh_align,
                    sh_entsize,
                )
            )

    # 回填程序头
    for idx, (p_type, p_flags, off, vaddr, filesz, memsz, align) in enumerate(seg_records):
        pos = phoff + idx * phentsize
        if bits == 32:
            row = struct.pack(endian + "IIIIIIII", p_type, off, vaddr, vaddr, filesz, memsz, p_flags, align)
        else:
            row = struct.pack(endian + "IIQQQQQQ", p_type, p_flags, off, vaddr, vaddr, filesz, memsz, align)
        blob[pos : pos + phentsize] = row

    # 回填 ELF 头
    ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 1 if bits == 32 else 2, 1 if endian == "<" else 2, 1, 0]) + bytes(8)
    if bits == 32:
        ehdr = ident + struct.pack(
            endian + "HHIIIIIHHHHHH",
            file_type,
            machine,
            1,
            entry,
            phoff,
            shoff,
            0,
            ehdr_size,
            phentsize,
            len(seg_records),
            shentsize,
            len(sec_records),
            shstrndx,
        )
    else:
        ehdr = ident + struct.pack(
            endian + "HHIQQQIHHHHHH",
            file_type,
            machine,
            1,
            entry,
            phoff,
            shoff,
            0,
            ehdr_size,
            phentsize,
            len(seg_records),
            shentsize,
            len(sec_records),
            shstrndx,
        )
    blob[:ehdr_size] = ehdr
    return bytes(blob)


def _pack_symtab(
    symbols: list[tuple[str, int]], *, bits: int = 64, endian: str = "<"
) -> tuple[bytes, bytes]:
    """构建 (symtab_bytes, strtab_bytes)；symbols 为 (name, st_info) 列表。"""

    strtab = bytearray(b"\0")
    entry_size = 16 if bits == 32 else 24
    symtab = bytearray(entry_size)  # 第 0 项空符号
    for name, info in symbols:
        off = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\0")
        if bits == 32:
            symtab.extend(struct.pack(endian + "IIIBBH", off, 0x1000, 16, info, 0, 1))
        else:
            symtab.extend(struct.pack(endian + "IBBHQQ", off, info, 0, 1, 0x1000, 16))
    return bytes(symtab), bytes(strtab)


# ---- linkage / interpreter / pie ----------------------------------------------------------------


def test_linkage_and_pie_variants() -> None:
    # 1. relocatable (ET_REL)
    rel = _parse(_build_custom_elf(file_type=elf.ET_REL, entry=0))
    assert rel.info["linkage"] == "relocatable"
    assert rel.info["protections"]["pie"] == "no"
    assert rel.info["protections"]["position_independent"] is False

    # 2. static (no PT_DYNAMIC)
    static_bin = _parse(
        _build_custom_elf(
            file_type=elf.ET_EXEC,
            segments=[(elf.PT_LOAD, 5, 0x400000, b"\x90" * 64, 0x1000)],
        )
    )
    assert static_bin.info["linkage"] == "static"
    assert static_bin.info["interpreter"] is None
    assert static_bin.info["protections"]["pie"] == "no"

    # 3. static-pie (ET_DYN + PT_DYNAMIC + no PT_INTERP + empty DT_NEEDED + DF_1_PIE)
    static_pie = _parse(
        build_elf(e_type=elf.ET_DYN, needed=(), dt_flags_1=elf.DF_1_PIE, soname=None)
    )
    assert static_pie.info["linkage"] == "static-pie"
    assert static_pie.info["protections"]["pie"] == "pie"
    assert static_pie.info["protections"]["position_independent"] is True

    # 4. dynamic DSO with soname
    dso = _parse(build_elf(e_type=elf.ET_DYN, soname="libfoo.so"))
    assert dso.info["linkage"] == "dynamic"
    assert dso.info["protections"]["pie"] == "dso"
    assert dso.info["protections"]["position_independent"] is True

    # 5. dynamic PIE with PT_INTERP (without DF_1_PIE)
    dyn_payload = struct.pack("<qQqQ", elf.DT_FLAGS, 0, elf.DT_NULL, 0)
    pie_interp = _parse(
        _build_custom_elf(
            file_type=elf.ET_DYN,
            entry=0x1000,
            segments=[
                (elf.PT_INTERP, 4, 0x200, b"/lib64/ld-linux-x86-64.so.2\0", 1),
                (elf.PT_DYNAMIC, 6, 0x300, dyn_payload, 8),
            ],
        )
    )
    assert pie_interp.info["linkage"] == "dynamic"
    assert pie_interp.info["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    assert pie_interp.info["protections"]["pie"] == "pie"


# ---- toolchain ----------------------------------------------------------------------------------


def test_toolchain_detection_gcc_musl_bionic_go() -> None:
    # GCC + glibc
    gcc_elf = _parse(
        _build_custom_elf(
            segments=[(elf.PT_INTERP, 4, 0x200, b"/lib64/ld-linux-x86-64.so.2\0", 1)],
            sections=[(".comment", 1, 0, 0, b"GCC: (Ubuntu 11.4.0-1ubuntu1) 11.4.0\0", 0, 0, 1)],
        )
    )
    assert gcc_elf.info["toolchain"] == {
        "compiler": "gcc",
        "version": "11.4.0",
        "libc_hint": "glibc",
        "go_build_id": None,
    }

    # Clang + musl
    musl_elf = _parse(
        _build_custom_elf(
            segments=[(elf.PT_INTERP, 4, 0x200, b"/lib/ld-musl-x86_64.so.1\0", 1)],
            sections=[(".comment", 1, 0, 0, b"Alpine clang version 17.0.6\0", 0, 0, 1)],
        )
    )
    assert musl_elf.info["toolchain"] == {
        "compiler": "clang",
        "version": "17.0.6",
        "libc_hint": "musl",
        "go_build_id": None,
    }

    # Go binary via NT_GO_BUILDID=4
    go_note = _build_note(b"Go", elf.NT_GO_BUILDID, b"abc123/def456/ghi789")
    go_elf = _parse(
        _build_custom_elf(
            segments=[(elf.PT_NOTE, 4, 0x200, go_note, 4)],
        )
    )
    assert go_elf.info["toolchain"]["compiler"] == "go"
    assert go_elf.info["toolchain"]["go_build_id"] == "abc123/def456/ghi789"
    assert go_elf.info["protections"]["stack_canary_status"] == "n/a(go)"
    assert go_elf.info["protections"]["fortify_status"] == "n/a(go)"

    # Android bionic fallback
    android_so = _parse(build_elf(android_api=30, needed=("libc.so", "liblog.so")))
    assert android_so.info["toolchain"]["libc_hint"] == "bionic"
    assert android_so.info["toolchain"]["compiler"] == "clang"


# ---- canary / fortify status fallback -----------------------------------------------------------


def test_static_elf_symtab_canary_fortify_and_stripped_unknown() -> None:
    # Static + unstripped (.symtab has __stack_chk_fail and __memcpy_chk + 2 IFUNCs)
    symtab_bytes, strtab_bytes = _pack_symtab(
        [
            ("main", (elf.STB_GLOBAL << 4) | 2),
            ("__stack_chk_fail", (elf.STB_GLOBAL << 4) | 2),
            ("__memcpy_chk", (elf.STB_GLOBAL << 4) | 2),
            ("memcpy_ifunc", (elf.STB_GLOBAL << 4) | elf.STT_GNU_IFUNC),
            ("strlen_ifunc", (elf.STB_LOCAL << 4) | elf.STT_GNU_IFUNC),
        ]
    )
    # Section 1 = .strtab, Section 2 = .symtab (link=1)
    static_unstripped = _parse(
        _build_custom_elf(
            sections=[
                (".strtab", 3, 0, 0, strtab_bytes, 0, 0, 1),
                (".symtab", elf.SHT_SYMTAB, 0, 0, symtab_bytes, 1, 24, 8),
                (".plt.sec", 1, 6, 0x402000, b"\xf3\x0f\x1e\xfa" * 4, 0, 16, 16),
            ]
        )
    )
    prot = static_unstripped.info["protections"]
    assert prot["stack_canary"] is True
    assert prot["stack_canary_status"] == "yes"
    assert prot["fortify"] == {"enabled": True, "functions": ["__memcpy_chk"]}
    assert prot["fortify_status"] == "yes"
    assert static_unstripped.info["has_plt_sec"] is True
    assert static_unstripped.info["ifunc_count"] == 2

    # Static + stripped (no PT_DYNAMIC, no SHT_SYMTAB) -> MUST be "unknown", never "no"
    static_stripped = _parse(
        _build_custom_elf(
            segments=[(elf.PT_LOAD, 5, 0x400000, b"\x90" * 64, 0x1000)],
        )
    )
    prot_s = static_stripped.info["protections"]
    assert prot_s["stack_canary_status"] == "unknown"
    assert prot_s["fortify_status"] == "unknown"
    assert static_stripped.info["has_plt_sec"] is False
    assert static_stripped.info["ifunc_count"] == 0


# ---- GNU properties (8-byte alignment on 64-bit!) -----------------------------------------------


def test_gnu_properties_64bit_8byte_alignment_and_32bit_4byte() -> None:
    # 64-bit ELF: two consecutive properties with 4-byte data each -> each padded to 8-byte alignment!
    # Put a dummy property first, then X86 IBT|SHSTK, then AARCH64 BTI|PAC.
    # If a parser wrongly used 4-byte alignment, it would desync after the first item!
    desc64 = (
        _build_gnu_property_item(0x1, struct.pack("<I", 0x12345678), bits=64)
        + _build_gnu_property_item(
            elf.GNU_PROPERTY_X86_FEATURE_1_AND,
            struct.pack("<I", elf.GNU_PROPERTY_X86_FEATURE_1_IBT | elf.GNU_PROPERTY_X86_FEATURE_1_SHSTK),
            bits=64,
        )
        + _build_gnu_property_item(
            elf.GNU_PROPERTY_AARCH64_FEATURE_1_AND,
            struct.pack("<I", elf.GNU_PROPERTY_AARCH64_FEATURE_1_BTI | elf.GNU_PROPERTY_AARCH64_FEATURE_1_PAC),
            bits=64,
        )
    )
    note64 = _build_note(b"GNU", elf.NT_GNU_PROPERTY_TYPE_0, desc64, align=8)
    report64 = _parse(
        _build_custom_elf(
            bits=64,
            segments=[(elf.PT_GNU_PROPERTY, 4, 0x300, note64, 8)],
        )
    )
    assert report64.info["protections"]["gnu_properties"] == {
        "cet_ibt": True,
        "cet_shstk": True,
        "aarch64_bti": True,
        "aarch64_pac": True,
    }

    # 32-bit ELF: 4-byte aligned GNU properties
    desc32 = _build_gnu_property_item(0x1, struct.pack("<I", 0x1), bits=32) + _build_gnu_property_item(
        elf.GNU_PROPERTY_X86_FEATURE_1_AND,
        struct.pack("<I", elf.GNU_PROPERTY_X86_FEATURE_1_IBT),
        bits=32,
    )
    note32 = _build_note(b"GNU", elf.NT_GNU_PROPERTY_TYPE_0, desc32, align=4)
    report32 = _parse(
        _build_custom_elf(
            bits=32,
            machine=3,
            segments=[(elf.PT_GNU_PROPERTY, 4, 0x300, note32, 4)],
        )
    )
    assert report32.info["protections"]["gnu_properties"] == {
        "cet_ibt": True,
        "cet_shstk": False,
        "aarch64_bti": False,
        "aarch64_pac": False,
    }


# ---- rpath_risks & stripped_detail --------------------------------------------------------------


def test_rpath_risks_and_stripped_detail() -> None:
    risky = _parse(build_elf(runpath="$ORIGIN/../lib:/tmp/evil:/var/tmp:./rel:/usr/lib/safe"))
    risks = risky.info["protections"]["rpath_risks"]
    assert any("$ORIGIN" in r for r in risks)
    assert any("/tmp/evil" in r for r in risks)
    assert any("/var/tmp" in r for r in risks)
    assert any("./rel" in r for r in risks)
    assert not any("/usr/lib/safe" in r for r in risks)

    clean = _parse(build_elf(rpath="/usr/lib/app", runpath="/opt/vendor/lib"))
    assert clean.info["protections"]["rpath_risks"] == []

    # .gnu_debuglink + .debug_info
    debuglink_name = b"app.debug\0"
    debuglink_pad = b"\0" * (_align_up(len(debuglink_name), 4) - len(debuglink_name))
    debuglink_payload = debuglink_name + debuglink_pad + struct.pack("<I", 0xDEADBEEF)
    dbg = _parse(
        _build_custom_elf(
            sections=[
                (".debug_info", 1, 0, 0, b"\x00" * 16, 0, 0, 1),
                (".gnu_debuglink", 1, 0, 0, debuglink_payload, 0, 0, 4),
            ]
        )
    )
    assert dbg.info["protections"]["stripped_detail"] == {
        "symtab": False,
        "debug_info": True,
        "gnu_debuglink": {"filename": "app.debug", "crc32": "0xdeadbeef"},
    }


# ---- kernel_module (.modinfo) & static init_array fallback --------------------------------------


def test_kernel_module_modinfo_and_static_init_arrays() -> None:
    modinfo_blob = b"\0".join(
        [
            b"vermagic=6.6.0-generic SMP preempt mod_unload",
            b"license=GPL",
            b"author=Alice",
            b"description=Test LKM driver",
            b"depends=usbcore,hid",
            b"srcversion=0123456789ABCDEF",
            b"alias=usb:v1234p5678*",
            b"alias=pci:v00001234*",
            b"parm=debug:Enable debug logging (bool)",
        ]
    ) + b"\0"
    lkm = _parse(
        _build_custom_elf(
            file_type=elf.ET_REL,
            entry=0,
            sections=[
                (".modinfo", 1, 0, 0, modinfo_blob, 0, 0, 1),
                (".preinit_array", elf.SHT_PREINIT_ARRAY, 3, 0x600000, struct.pack("<Q", 0x401100), 0, 8, 8),
                (".init_array", elf.SHT_INIT_ARRAY, 3, 0x600010, struct.pack("<QQ", 0x401200, 0x401300), 0, 8, 8),
                (".fini_array", elf.SHT_FINI_ARRAY, 3, 0x600020, struct.pack("<Q", 0x401400), 0, 8, 8),
            ],
        )
    )
    assert lkm.info["kernel_module"] == {
        "is_lkm": True,
        "vermagic": "6.6.0-generic SMP preempt mod_unload",
        "license": "GPL",
        "author": "Alice",
        "description": "Test LKM driver",
        "depends": ["usbcore", "hid"],
        "srcversion": "0123456789ABCDEF",
        "alias": ["usb:v1234p5678*", "pci:v00001234*"],
        "parm": ["debug:Enable debug logging (bool)"],
    }
    assert lkm.init_tables["preinit_array"] == elf.InitTables(0x600000, 1)
    assert lkm.init_tables["init_array"] == elf.InitTables(0x600010, 2)
    assert lkm.init_tables["fini_array"] == elf.InitTables(0x600020, 1)

    # Regular ELF without .modinfo -> kernel_module is None
    assert _parse(build_elf()).info["kernel_module"] is None
