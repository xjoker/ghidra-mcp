"""Windows PE 结构化解析与 pe_info 工具测试（纯 Python 合成 PE32/PE32+/DLL/SYS 夹具）。"""

from __future__ import annotations

from pathlib import Path
import random
import struct
from typing import Any
import uuid

import pytest

from ghidra_mcp import formats, pe
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.windows import register_windows_tools

_FILE_ALIGN = 0x200
_SECT_ALIGN = 0x1000


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _build_pe(
    *,
    pe64: bool = True,
    machine: int | None = None,
    characteristics: int = 0x0022,
    dll_characteristics: int = 0x8160,
    subsystem: int = 3,
    timestamp: int = 1_700_000_000,
    image_base: int | None = None,
    entry_rva: int = 0x1000,
    sections: list[tuple[str, bytes, int]] | None = None,
    data_dirs: dict[int, tuple[int, int]] | None = None,
    trailing_bytes: bytes = b"",
) -> bytes:
    """构造最小合法 PE32 / PE32+ 二进制。

    sections: [(name, payload_bytes, characteristics), ...]
    data_dirs: {dir_index: (rva_or_file_offset, size)}
    """

    if machine is None:
        machine = 0x8664 if pe64 else 0x014C
    if image_base is None:
        image_base = 0x140000000 if pe64 else 0x00400000
    if sections is None:
        sections = [(".text", b"\x90" * 64 + b"\xc3", 0x60000020)]

    lfanew = 0x80
    dos = bytearray(lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, lfanew)

    num_dirs = 16
    opt_size = (112 if pe64 else 96) + num_dirs * 8
    size_of_headers = _align(lfanew + 4 + 20 + opt_size + len(sections) * 40, _FILE_ALIGN)

    # 计算各节虚拟地址与文件偏移
    sec_records: list[tuple[str, bytes, int, int, int, int]] = []
    cur_rva = _SECT_ALIGN
    cur_raw = size_of_headers
    for name, payload, chars in sections:
        vsize = max(len(payload), 1)
        rsize = _align(len(payload), _FILE_ALIGN) if payload else 0
        padded = payload.ljust(rsize, b"\x00")
        sec_records.append((name, padded, chars, cur_rva, vsize, cur_raw))
        cur_rva += _align(vsize, _SECT_ALIGN)
        cur_raw += rsize
    size_of_image = max(cur_rva, _SECT_ALIGN * 2)

    coff = struct.pack(
        "<HHIIIHH",
        machine,
        len(sec_records),
        timestamp,
        0,
        0,
        opt_size,
        characteristics,
    )

    dirs = bytearray(num_dirs * 8)
    for idx, (va_or_off, sz) in (data_dirs or {}).items():
        struct.pack_into("<II", dirs, idx * 8, va_or_off, sz)

    if pe64:
        opt_head = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B,  # Magic PE32+
            14,
            0,  # Linker version
            0x200,  # SizeOfCode
            0,  # SizeOfInitializedData
            0,  # SizeOfUninitializedData
            entry_rva,
            0x1000,  # BaseOfCode
            image_base,
            _SECT_ALIGN,
            _FILE_ALIGN,
            6,
            0,  # OS version
            0,
            0,  # Image version
            6,
            0,  # Subsystem version
            0,  # Win32VersionValue
            size_of_image,
            size_of_headers,
            0,  # CheckSum
            subsystem,
            dll_characteristics,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,  # LoaderFlags
            num_dirs,
        )
    else:
        opt_head = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B,  # Magic PE32
            14,
            0,
            0x200,
            0,
            0,
            entry_rva,
            0x1000,
            0x2000,  # BaseOfData
            image_base,
            _SECT_ALIGN,
            _FILE_ALIGN,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_characteristics,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            num_dirs,
        )

    sec_table = bytearray()
    for name, padded, chars, rva, vsize, raw_off in sec_records:
        sec_table += struct.pack(
            "<8sIIIIIIHHI",
            name.encode("ascii")[:8].ljust(8, b"\x00"),
            vsize,
            rva,
            len(padded),
            raw_off if padded else 0,
            0,
            0,
            0,
            0,
            chars,
        )

    header_blob = bytes(dos) + b"PE\0\0" + coff + opt_head + bytes(dirs) + bytes(sec_table)
    out = bytearray(header_blob.ljust(size_of_headers, b"\x00"))
    for _name, padded, _chars, _rva, _vsize, _raw_off in sec_records:
        out += padded
    out += trailing_bytes
    return bytes(out)


def _make_import_section(
    base_rva: int,
    dll_imports: list[tuple[str, list[str | int]]],
    *,
    pe64: bool,
) -> tuple[bytes, int]:
    """在 base_rva 处构造标准 Dir[1] 导入表，返回 (section_bytes, import_dir_size)。"""

    ptr_size = 8 if pe64 else 4
    ptr_fmt = "<Q" if pe64 else "<I"
    ord_flag = (1 << 63) if pe64 else (1 << 31)

    num_dlls = len(dll_imports)
    desc_table_size = (num_dlls + 1) * 20
    buf = bytearray(desc_table_size)

    def append_bytes(blob: bytes, align: int = 2) -> int:
        while len(buf) % align:
            buf.append(0)
        off = len(buf)
        buf.extend(blob)
        return base_rva + off

    for idx, (dll_name, funcs) in enumerate(dll_imports):
        name_rva = append_bytes(dll_name.encode("ascii") + b"\x00", align=1)
        thunks: list[int] = []
        for fn in funcs:
            if isinstance(fn, int):
                thunks.append(ord_flag | fn)
            else:
                hint_name_rva = append_bytes(struct.pack("<H", 7) + fn.encode("ascii") + b"\x00")
                thunks.append(hint_name_rva)
        thunks.append(0)
        thunk_blob = b"".join(struct.pack(ptr_fmt, t) for t in thunks)
        ilt_rva = append_bytes(thunk_blob, align=ptr_size)
        iat_rva = append_bytes(thunk_blob, align=ptr_size)
        struct.pack_into("<IIIII", buf, idx * 20, ilt_rva, 0, 0, name_rva, iat_rva)

    return bytes(buf), desc_table_size


def _make_delay_import_section(
    base_rva: int,
    image_base: int,
    dll_name: str,
    func_name: str,
    *,
    pe64: bool,
    v1_va: bool = False,
) -> tuple[bytes, int]:
    """构造 Dir[13] 延迟加载导入表，支持 v2 RVA (grAttrs=1) 与 PE32 v1 VA (grAttrs=0)。"""

    ptr_size = 8 if pe64 else 4
    ptr_fmt = "<Q" if pe64 else "<I"
    base_add = image_base if v1_va else 0

    desc_size = 32
    buf = bytearray(desc_size * 2)  # 1 descriptor + null terminator

    def append_bytes(blob: bytes, align: int = 2) -> int:
        while len(buf) % align:
            buf.append(0)
        off = len(buf)
        buf.extend(blob)
        return base_rva + off

    name_rva = append_bytes(dll_name.encode("ascii") + b"\x00", align=1)
    hint_name_rva = append_bytes(struct.pack("<H", 3) + func_name.encode("ascii") + b"\x00")
    int_blob = struct.pack(ptr_fmt, hint_name_rva + base_add) + struct.pack(ptr_fmt, 0)
    int_rva = append_bytes(int_blob, align=ptr_size)
    iat_rva = append_bytes(int_blob, align=ptr_size)
    hmod_rva = append_bytes(b"\x00" * ptr_size, align=ptr_size)

    gr_attrs = 0 if v1_va else 1
    struct.pack_into(
        "<IIIIIIII",
        buf,
        0,
        gr_attrs,
        name_rva + base_add,
        hmod_rva + base_add,
        iat_rva + base_add,
        int_rva + base_add,
        0,
        0,
        0,
    )
    return bytes(buf), desc_size * 2


def _make_export_section(
    base_rva: int,
    dll_name: str,
    entries: list[tuple[str, int | str]],
    *,
    ordinal_base: int = 1,
) -> tuple[bytes, int]:
    """构造 Dir[0] 导出表；entry 值为 int 表示函数 RVA，为 str 表示 forwarder。"""

    buf = bytearray(40)  # IMAGE_EXPORT_DIRECTORY

    def append_bytes(blob: bytes, align: int = 1) -> int:
        while len(buf) % align:
            buf.append(0)
        off = len(buf)
        buf.extend(blob)
        return base_rva + off

    dll_name_rva = append_bytes(dll_name.encode("ascii") + b"\x00")
    func_rvas: list[int] = []
    name_rvas: list[int] = []
    ordinals: list[int] = []
    for idx, (sym_name, target) in enumerate(entries):
        if isinstance(target, str):
            fwd_rva = append_bytes(target.encode("ascii") + b"\x00")
            func_rvas.append(fwd_rva)
        else:
            func_rvas.append(target)
        name_rvas.append(append_bytes(sym_name.encode("ascii") + b"\x00"))
        ordinals.append(idx)

    eat_rva = append_bytes(b"".join(struct.pack("<I", r) for r in func_rvas), align=4)
    ent_rva = append_bytes(b"".join(struct.pack("<I", r) for r in name_rvas), align=4)
    eot_rva = append_bytes(b"".join(struct.pack("<H", o) for o in ordinals), align=2)

    struct.pack_into(
        "<IIHHIIIIIII",
        buf,
        0,
        0,  # Characteristics
        0,  # TimeDateStamp
        0,
        0,  # Major/Minor
        dll_name_rva,
        ordinal_base,
        len(entries),
        len(entries),
        eat_rva,
        ent_rva,
        eot_rva,
    )
    return bytes(buf), len(buf)


def _make_load_config(
    *,
    pe64: bool,
    guard_flags: int = 0,
    se_handler_table: int = 0,
    se_handler_count: int = 0,
) -> bytes:
    """构造 IMAGE_LOAD_CONFIG_DIRECTORY(32/64) 直到 GuardFlags 字段。"""

    if pe64:
        # 64-bit IMAGE_LOAD_CONFIG_DIRECTORY64: GuardFlags 在 offset 0x90，大小到 0x94 (148 bytes)
        size = 0x94
        buf = bytearray(size)
        struct.pack_into("<I", buf, 0, size)
        struct.pack_into("<Q", buf, 0x60, se_handler_table)
        struct.pack_into("<Q", buf, 0x68, se_handler_count)
        struct.pack_into("<I", buf, 0x90, guard_flags)
        return bytes(buf)

    # 32-bit IMAGE_LOAD_CONFIG_DIRECTORY:
    # SEHandlerTable @ 0x40, SEHandlerCount @ 0x44, GuardFlags @ 0x58, size = 0x5C (92 bytes)
    size = 0x5C
    buf = bytearray(size)
    struct.pack_into("<I", buf, 0, size)
    struct.pack_into("<I", buf, 0x40, se_handler_table)
    struct.pack_into("<I", buf, 0x44, se_handler_count)
    struct.pack_into("<I", buf, 0x58, guard_flags)
    return bytes(buf)


# ---- formats.py SYS 分类测试 ------------------------------------------------------------------


def test_formats_classifies_sys_by_native_subsystem_and_system_flag() -> None:
    native_sys = _build_pe(pe64=True, subsystem=1, characteristics=0x0022)
    detected_native = formats.detect_bytes(native_sys, len(native_sys))
    assert detected_native.format == "pe"
    assert detected_native.file_type == "sys"
    assert detected_native.variant == "PE32+"

    flag_sys = _build_pe(pe64=False, subsystem=3, characteristics=0x1022)
    detected_flag = formats.detect_bytes(flag_sys, len(flag_sys))
    assert detected_flag.format == "pe"
    assert detected_flag.file_type == "sys"
    assert detected_flag.variant == "PE32"

    dll = _build_pe(pe64=True, subsystem=3, characteristics=0x2022)
    assert formats.detect_bytes(dll, len(dll)).file_type == "dll"


# ---- Header & Load Config CFG / SafeSEH -------------------------------------------------------


def test_pe32_and_pe64_headers_cfg_and_safeseh() -> None:
    # 1) PE64: DllCharacteristics 有 GUARD_CF (0x4000)，但没有 Load Config -> cfg 必须为 False
    no_lc = _build_pe(pe64=True, dll_characteristics=0x4160)
    res_no_lc = pe.parse_pe_bytes(no_lc)
    assert res_no_lc["format"] == "pe"
    assert res_no_lc["header"]["variant"] == "PE32+"
    assert res_no_lc["header"]["bits"] == 64
    assert res_no_lc["header"]["security_mitigations"]["aslr"] is True
    assert res_no_lc["header"]["security_mitigations"]["dep_nx"] is True
    assert res_no_lc["header"]["security_mitigations"]["cfg"] is False
    assert res_no_lc["header"]["security_mitigations"]["safe_seh"] is False

    # 2) PE64: DllCharacteristics 有 GUARD_CF 且 Load Config GuardFlags 含 0x100 -> cfg 为 True
    lc64 = _make_load_config(pe64=True, guard_flags=0x00000100)
    with_cfg = _build_pe(
        pe64=True,
        dll_characteristics=0x4160,
        sections=[
            (".text", b"\x90" * 32, 0x60000020),
            (".rdata", lc64, 0x40000040),
        ],
        data_dirs={10: (0x2000, len(lc64))},
    )
    res_cfg = pe.parse_pe_bytes(with_cfg)
    assert res_cfg["header"]["security_mitigations"]["cfg"] is True

    # 3) PE32: Load Config 有 SEHandlerTable & SEHandlerCount -> safe_seh 为 True
    lc32 = _make_load_config(
        pe64=False,
        guard_flags=0x00000100,
        se_handler_table=0x00402080,
        se_handler_count=3,
    )
    pe32_safe = _build_pe(
        pe64=False,
        dll_characteristics=0x4140,  # DYNAMIC_BASE | NX_COMPAT | GUARD_CF (no NO_SEH)
        sections=[
            (".text", b"\x90" * 32, 0x60000020),
            (".rdata", lc32, 0x40000040),
        ],
        data_dirs={10: (0x2000, len(lc32))},
    )
    res_safe = pe.parse_pe_bytes(pe32_safe)
    assert res_safe["header"]["variant"] == "PE32"
    assert res_safe["header"]["bits"] == 32
    assert res_safe["header"]["security_mitigations"]["cfg"] is True
    assert res_safe["header"]["security_mitigations"]["safe_seh"] is True
    assert res_safe["header"]["security_mitigations"]["seh_disabled"] is False

    # 4) PE32: NO_SEH (0x0400) 置位 -> seh_disabled=True, safe_seh=False
    pe32_noseh = _build_pe(
        pe64=False,
        dll_characteristics=0x0540,
        sections=[
            (".text", b"\x90" * 32, 0x60000020),
            (".rdata", lc32, 0x40000040),
        ],
        data_dirs={10: (0x2000, len(lc32))},
    )
    res_noseh = pe.parse_pe_bytes(pe32_noseh)
    assert res_noseh["header"]["security_mitigations"]["seh_disabled"] is True
    assert res_noseh["header"]["security_mitigations"]["safe_seh"] is False


def test_sys_driver_classification() -> None:
    driver = _build_pe(pe64=True, subsystem=1, characteristics=0x0022)
    res = pe.parse_pe_bytes(driver)
    assert res["header"]["file_type"] == "sys"
    assert res["header"]["is_driver"] is True
    assert res["header"]["subsystem"] == "native"
    assert res["header"]["subsystem_id"] == 1


# ---- Entropy & Packer Hints -------------------------------------------------------------------


def test_entropy_only_flags_executable_sections_not_rsrc() -> None:
    rng = random.Random(42)
    high_entropy_blob = bytes(rng.getrandbits(8) for _ in range(8192))

    # .rsrc 放高熵伪 PNG，.text 放低熵代码 -> 不应误报加壳
    clean_pe = _build_pe(
        pe64=True,
        sections=[
            (".text", b"\x90" * 1024, 0x60000020),
            (".rsrc", high_entropy_blob, 0x40000040),
        ],
    )
    clean_res = pe.parse_pe_bytes(clean_pe)
    rsrc = next(s for s in clean_res["sections"] if s["name"] == ".rsrc")
    text = next(s for s in clean_res["sections"] if s["name"] == ".text")
    assert rsrc["executable"] is False
    assert rsrc["entropy"] > 7.5
    assert rsrc["high_entropy"] is False
    assert text["high_entropy"] is False
    assert clean_res["packer_hints"]["likely_packed"] is False

    # .text 放高熵密文 -> 必须标记 high_entropy 与 likely_packed
    packed_pe = _build_pe(
        pe64=True,
        sections=[
            (".text", high_entropy_blob, 0x60000020),
            ("UPX1", b"\x00" * 512, 0xE0000020),  # RWX + known packer name
        ],
    )
    packed_res = pe.parse_pe_bytes(packed_pe)
    assert packed_res["sections"][0]["high_entropy"] is True
    assert packed_res["packer_hints"]["likely_packed"] is True
    assert "UPX" in packed_res["packer_hints"]["known_packers"]
    assert any("rwx_section:UPX1" in r for r in packed_res["packer_hints"]["reasons"])
    assert any("high_entropy_code_section:.text" in r for r in packed_res["packer_hints"]["reasons"])


# ---- Authenticode & Overlay -------------------------------------------------------------------


def test_authenticode_subtracted_from_overlay() -> None:
    cert_blob = b"\x30\x82" + b"\xaa" * (96 * 1024 - 2)
    base_pe = _build_pe(pe64=True)
    cert_offset = len(base_pe)

    # 1) 已签名 PE：末尾 96 KiB 全是 Authenticode 证书 -> overlay 必须为 0 且不报加壳
    signed_pe = _build_pe(
        pe64=True,
        data_dirs={4: (cert_offset, len(cert_blob))},
        trailing_bytes=cert_blob,
    )
    signed_res = pe.parse_pe_bytes(signed_pe)
    assert signed_res["authenticode"] == {
        "present": True,
        "file_offset": cert_offset,
        "size": len(cert_blob),
    }
    assert signed_res["overlay"] == {"present": False, "offset": 0, "size": 0}
    assert signed_res["packer_hints"]["likely_packed"] is False

    # 2) 证书前有 8 KiB 真实 overlay -> overlay.size 应精确等于 8192
    real_overlay = b"OVL!" * 2048
    signed_with_ovl = _build_pe(
        pe64=True,
        data_dirs={4: (cert_offset + len(real_overlay), len(cert_blob))},
        trailing_bytes=real_overlay + cert_blob,
    )
    ovl_res = pe.parse_pe_bytes(signed_with_ovl)
    assert ovl_res["overlay"] == {
        "present": True,
        "offset": cert_offset,
        "size": len(real_overlay),
    }

    # 3) 未签名 PE 末尾有 80 KiB overlay -> 触发 large_overlay
    big_ovl = b"X" * (80 * 1024)
    unsigned_big = _build_pe(pe64=True, trailing_bytes=big_ovl)
    big_res = pe.parse_pe_bytes(unsigned_big)
    assert big_res["overlay"]["present"] is True
    assert big_res["overlay"]["size"] == len(big_ovl)
    assert big_res["packer_hints"]["likely_packed"] is True
    assert any("large_overlay:" in r for r in big_res["packer_hints"]["reasons"])


# ---- TLS VA -> RVA ----------------------------------------------------------------------------


def test_tls_callbacks_va_to_rva_pe64_and_pe32() -> None:
    # PE64: ImageBase=0x140000000, TLS dir at 0x2000, callback table at 0x2040
    image_base_64 = 0x140000000
    cb_table_va_64 = image_base_64 + 0x2040
    tls_dir_64 = struct.pack(
        "<QQQQII",
        0,
        0,
        image_base_64 + 0x2038,
        cb_table_va_64,
        0,
        0,
    )
    rdata_64 = bytearray(0x80)
    rdata_64[0 : len(tls_dir_64)] = tls_dir_64
    struct.pack_into("<QQQ", rdata_64, 0x40, image_base_64 + 0x1010, image_base_64 + 0x1020, 0)

    pe64_bytes = _build_pe(
        pe64=True,
        image_base=image_base_64,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".rdata", bytes(rdata_64), 0x40000040),
        ],
        data_dirs={9: (0x2000, len(tls_dir_64))},
    )
    res64 = pe.parse_pe_bytes(pe64_bytes)
    assert res64["tls_callbacks"] == [
        {"va": image_base_64 + 0x1010, "rva": 0x1010},
        {"va": image_base_64 + 0x1020, "rva": 0x1020},
    ]

    # PE32: ImageBase=0x00400000, TLS dir at 0x2000, callback table at 0x2040
    image_base_32 = 0x00400000
    tls_dir_32 = struct.pack("<IIIIII", 0, 0, image_base_32 + 0x2038, image_base_32 + 0x2040, 0, 0)
    rdata_32 = bytearray(0x80)
    rdata_32[0 : len(tls_dir_32)] = tls_dir_32
    struct.pack_into("<II", rdata_32, 0x40, image_base_32 + 0x1008, 0)

    pe32_bytes = _build_pe(
        pe64=False,
        image_base=image_base_32,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".rdata", bytes(rdata_32), 0x40000040),
        ],
        data_dirs={9: (0x2000, len(tls_dir_32))},
    )
    res32 = pe.parse_pe_bytes(pe32_bytes)
    assert res32["tls_callbacks"] == [{"va": image_base_32 + 0x1008, "rva": 0x1008}]


# ---- Imports (IAT + Delay-Load v1 VA / v2 RVA) & Hijack Risks ---------------------------------


def test_imports_delay_load_and_hijack_risks() -> None:
    imp_sec, imp_sz = _make_import_section(
        0x2000,
        [
            ("KERNEL32.dll", ["CreateFileW", 42]),
            ("api-ms-win-crt-runtime-l1-1-0.dll", ["_initterm"]),
            ("custom_plugin.dll", ["InitPlugin"]),
        ],
        pe64=True,
    )
    delay_sec, delay_sz = _make_delay_import_section(
        0x3000, 0x140000000, "side_loader.dll", "RunPayload", pe64=True, v1_va=False
    )
    sample = _build_pe(
        pe64=True,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".idata", imp_sec, 0xC0000040),
            (".didata", delay_sec, 0xC0000040),
        ],
        data_dirs={1: (0x2000, imp_sz), 13: (0x3000, delay_sz)},
    )
    res = pe.parse_pe_bytes(sample)
    assert res["imports"]["total_dlls"] == 4
    assert res["imports"]["total_functions"] == 5
    assert res["imports"]["truncated"] is False
    delay_entries = [d for d in res["imports"]["dlls"] if d["delay_load"]]
    assert len(delay_entries) == 1
    assert delay_entries[0]["name"] == "side_loader.dll"
    assert delay_entries[0]["functions"][0]["name"] == "RunPayload"
    # KERNEL32.dll 和 api-ms-win-* 被排除，非系统 DLL 被识别为劫持风险
    assert res["hijack_risks"] == ["custom_plugin.dll", "side_loader.dll"]

    # PE32 v1 VA delay-load (grAttrs=0)
    delay_v1, delay_v1_sz = _make_delay_import_section(
        0x2000, 0x00400000, "legacy_helper.dll", "LegacyFn", pe64=False, v1_va=True
    )
    sample_v1 = _build_pe(
        pe64=False,
        image_base=0x00400000,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".didata", delay_v1, 0xC0000040),
        ],
        data_dirs={13: (0x2000, delay_v1_sz)},
    )
    res_v1 = pe.parse_pe_bytes(sample_v1)
    assert res_v1["imports"]["total_dlls"] == 1
    assert res_v1["imports"]["dlls"][0]["delay_load"] is True
    assert res_v1["imports"]["dlls"][0]["name"] == "legacy_helper.dll"
    assert res_v1["imports"]["dlls"][0]["functions"][0]["name"] == "LegacyFn"


# ---- Exports & Forwarders ---------------------------------------------------------------------


def test_exports_and_forwarders() -> None:
    exp_sec, exp_sz = _make_export_section(
        0x2000,
        "myshim.dll",
        [
            ("DoWork", 0x1010),
            ("HeapAlloc", "NTDLL.RtlAllocateHeap"),
        ],
        ordinal_base=10,
    )
    dll_bytes = _build_pe(
        pe64=True,
        characteristics=0x2022,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".edata", exp_sec, 0x40000040),
        ],
        data_dirs={0: (0x2000, exp_sz)},
    )
    res = pe.parse_pe_bytes(dll_bytes)
    assert res["header"]["file_type"] == "dll"
    assert res["exports"]["dll_name"] == "myshim.dll"
    assert res["exports"]["ordinal_base"] == 10
    assert res["exports"]["total"] == 2
    assert res["exports"]["truncated"] is False
    by_name = {f["name"]: f for f in res["exports"]["functions"]}
    assert by_name["DoWork"]["rva"] == 0x1010
    assert by_name["DoWork"]["forwarder"] is None
    assert by_name["HeapAlloc"]["forwarder"] == "NTDLL.RtlAllocateHeap"


# ---- Debug RSDS / NB10 ------------------------------------------------------------------------


def test_debug_rsds_and_nb10() -> None:
    target_guid = uuid.UUID("12345678-1234-5678-9abc-def012345678")
    d1, d2, d3, d4, d5, d6 = target_guid.fields
    rsds_blob = (
        struct.pack("<4sIHHBB", b"RSDS", d1, d2, d3, d4, d5)
        + d6.to_bytes(6, "big")
        + struct.pack("<I", 5)
        + b"C:\\build\\sample.pdb\x00"
    )
    nb10_blob = struct.pack("<4sIII", b"NB10", 0, 0x65432100, 2) + b"legacy.pdb\x00"

    # Debug directory entries sit at section 2 (.rdata), RVA 0x2000, raw offset 0x400
    raw_base = 0x400  # size_of_headers(0x200) + .text(0x200)
    rsds_off = 0x40
    nb10_off = 0x80
    dbg_dir = bytearray(0xC0)
    # Entry 0: RSDS
    struct.pack_into(
        "<IIHHIIII",
        dbg_dir,
        0,
        0,
        0,
        0,
        0,
        2,  # IMAGE_DEBUG_TYPE_CODEVIEW
        len(rsds_blob),
        0x2000 + rsds_off,
        raw_base + rsds_off,
    )
    # Entry 1: NB10
    struct.pack_into(
        "<IIHHIIII",
        dbg_dir,
        28,
        0,
        0,
        0,
        0,
        2,
        len(nb10_blob),
        0x2000 + nb10_off,
        raw_base + nb10_off,
    )
    dbg_dir[rsds_off : rsds_off + len(rsds_blob)] = rsds_blob
    dbg_dir[nb10_off : nb10_off + len(nb10_blob)] = nb10_blob

    sample = _build_pe(
        pe64=True,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".rdata", bytes(dbg_dir), 0x40000040),
        ],
        data_dirs={6: (0x2000, 56)},
    )
    res = pe.parse_pe_bytes(sample)
    assert len(res["debug"]) == 2
    assert res["debug"][0] == {
        "type": "codeview",
        "pdb_path": "C:\\build\\sample.pdb",
        "guid": str(target_guid),
        "age": 5,
        "signature": "RSDS",
    }
    assert res["debug"][1]["signature"] == "NB10"
    assert res["debug"][1]["pdb_path"] == "legacy.pdb"
    assert res["debug"][1]["age"] == 2


# ---- .NET CLR Detection -----------------------------------------------------------------------


def test_dotnet_clr_header_detection() -> None:
    clr_header = struct.pack("<IHHIIII", 72, 2, 5, 0x2050, 0x400, 0x00000001, 0x06000001).ljust(
        72, b"\x00"
    )
    dotnet_pe = _build_pe(
        pe64=True,
        sections=[(".text", clr_header, 0x60000020)],
        data_dirs={14: (0x1000, 72)},
    )
    res = pe.parse_pe_bytes(dotnet_pe)
    assert res["dotnet"] == {
        "is_dotnet": True,
        "runtime_version": "2.5",
        "flags": 1,
        "metadata_rva": 0x2050,
        "metadata_size": 0x400,
        "entry_point_token": 0x06000001,
    }


# ---- Go Hint Detection ------------------------------------------------------------------------


def test_go_hint_detection() -> None:
    # Go 1.20+ pclntab magic 0xFFFFFFF1 + pad 00 00 + minLC=1 + ptrSize=8
    pclntab = b"\xf1\xff\xff\xff\x00\x00\x01\x08" + b"\x00" * 32
    buildinfo = b"\xff Go buildinf:\x08\x02" + b"go1.22.5\x00"
    go_pe = _build_pe(
        pe64=True,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".rdata", pclntab + buildinfo, 0x40000040),
        ],
    )
    res = pe.parse_pe_bytes(go_pe)
    assert res["go_hint"] == {
        "is_go": True,
        "go_version": "go1.22.5",
        "pclntab_section": ".rdata",
    }


# ---- Malformed / Truncated Inputs -------------------------------------------------------------


def test_malformed_and_truncated_inputs() -> None:
    with pytest.raises(pe.PeError):
        pe.parse_pe_bytes(b"not a pe at all")

    with pytest.raises(pe.PeError):
        pe.parse_pe_bytes(b"MZ" + b"\x00" * 20)

    # 合法 PE 头但指向越界的数据目录 -> 不崩溃，记录 warnings
    corrupted_dirs = _build_pe(
        pe64=True,
        data_dirs={
            0: (0xDEAD0000, 0x100),
            1: (0xDEAD0000, 0x100),
            9: (0xDEAD0000, 0x40),
            14: (0xDEAD0000, 72),
        },
    )
    res = pe.parse_pe_bytes(corrupted_dirs)
    assert res["format"] == "pe"
    assert res["dotnet"]["is_dotnet"] is False
    assert res["tls_callbacks"] == []
    assert len(res["warnings"]) > 0


# ---- tools/windows.py pe_info -----------------------------------------------------------------


class _FakeAddress:
    def __init__(self, value: int) -> None:
        self.value = value

    def add(self, offset: int) -> _FakeAddress:
        return _FakeAddress(self.value + offset)

    def __str__(self) -> str:
        return f"{self.value:016x}"


class _FakeNamed:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:  # noqa: N802
        return self._name


class _FakeProgram:
    def __init__(
        self,
        *,
        exec_format: str = "Portable Executable (PE)",
        exec_path: str | None = None,
        image_base: int = 0x140000000,
        functions: dict[int, str] | None = None,
        raw_bytes: bytes | None = None,
    ) -> None:
        self._format = exec_format
        self._path = exec_path
        self._base = _FakeAddress(image_base)
        self._functions = functions or {}
        self._raw = raw_bytes

    def getExecutableFormat(self) -> str:  # noqa: N802
        return self._format

    def getExecutablePath(self) -> str | None:  # noqa: N802
        return self._path

    def getImageBase(self) -> _FakeAddress:  # noqa: N802
        return self._base

    def getFunctionManager(self) -> Any:  # noqa: N802
        funcs = self._functions

        class _FM:
            def getFunctionAt(self, addr: _FakeAddress) -> _FakeNamed | None:  # noqa: N802
                name = funcs.get(addr.value)
                return None if name is None else _FakeNamed(name)

        return _FM()

    def getSymbolTable(self) -> Any:  # noqa: N802
        class _ST:
            def getPrimarySymbol(self, _addr: _FakeAddress) -> None:  # noqa: N802
                return None

        return _ST()

    def getMemory(self) -> Any:  # noqa: N802
        raw = self._raw

        class _FileBytes:
            def getSize(self) -> int:  # noqa: N802
                return len(raw or b"")

        class _Mem:
            def getAllFileBytes(self) -> list[Any]:  # noqa: N802
                return [_FileBytes()] if raw is not None else []

        return _Mem()


class _FakeWorkspace:
    def __init__(self, program: _FakeProgram, source: dict[str, Any] | None = None) -> None:
        self._program = program
        self._source = source

    def get(self, _program_id: str) -> Any:
        program = self._program

        class _Api:
            def getCurrentProgram(self) -> _FakeProgram:  # noqa: N802
                return program

        return _Api()

    def source_of(self, _program_id: str) -> dict[str, Any] | None:
        return self._source


def test_windows_tool_pe_info_resolves_tls_and_source_path(tmp_path: Path) -> None:
    image_base = 0x140000000
    tls_dir = struct.pack("<QQQQII", 0, 0, image_base + 0x2038, image_base + 0x2040, 0, 0)
    rdata = bytearray(0x80)
    rdata[0 : len(tls_dir)] = tls_dir
    struct.pack_into("<QQ", rdata, 0x40, image_base + 0x1010, 0)
    sample = _build_pe(
        pe64=True,
        image_base=image_base,
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".rdata", bytes(rdata), 0x40000040),
        ],
        data_dirs={9: (0x2000, len(tls_dir))},
    )
    pe_path = tmp_path / "sample.exe"
    pe_path.write_bytes(sample)

    program = _FakeProgram(
        exec_path=str(pe_path),
        image_base=image_base,
        functions={image_base + 0x1010: "TlsCallback_0"},
    )
    registry = ToolRegistry()
    register_windows_tools(registry, _FakeWorkspace(program))  # type: ignore[arg-type]

    tool = registry.get("pe_info")
    assert tool is not None
    result = tool.handler(program_id="prog1")
    assert result["format"] == "pe"
    assert result["tls_callbacks"] == [
        {
            "va": image_base + 0x1010,
            "rva": 0x1010,
            "address": f"{image_base + 0x1010:016x}",
            "function": "TlsCallback_0",
        }
    ]


def test_windows_tool_pe_info_fallback_and_non_pe_error(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _build_pe(pe64=True)
    program = _FakeProgram(exec_path=None, raw_bytes=sample)
    monkeypatch.setattr("ghidra_mcp.tools.windows._read_file_bytes", lambda _p, _o, _s: sample)

    registry = ToolRegistry()
    register_windows_tools(registry, _FakeWorkspace(program))  # type: ignore[arg-type]
    tool = registry.get("pe_info")
    assert tool is not None
    result = tool.handler(program_id="prog1")
    assert result["header"]["variant"] == "PE32+"

    elf_program = _FakeProgram(exec_format="Executable and Linking Format (ELF)")
    elf_registry = ToolRegistry()
    register_windows_tools(elf_registry, _FakeWorkspace(elf_program))  # type: ignore[arg-type]
    elf_tool = elf_registry.get("pe_info")
    assert elf_tool is not None
    with pytest.raises(ToolInputError):
        elf_tool.handler(program_id="prog2")
