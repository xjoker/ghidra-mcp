from __future__ import annotations

from pathlib import Path
import struct

import pytest

ARM64 = 0x0100000C
X86_64 = 0x01000007
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172


def fat_file(path: Path, slices: list[tuple[int, int, int, int]], *, wide: bool = False) -> Path:
    """slices: (cputype, cpusubtype, offset, size)；按需补零使文件覆盖所有切片。"""

    magic = 0xCAFEBABF if wide else 0xCAFEBABE
    blob = struct.pack(">II", magic, len(slices))
    for cpu, sub, offset, size in slices:
        blob += (
            struct.pack(">iiQQII", cpu, sub, offset, size, 14, 0)
            if wide
            else struct.pack(">iiIII", cpu, sub, offset, size, 14)
        )
    end = max(offset + size for _, _, offset, size in slices)
    path.write_bytes(blob.ljust(end, b"\0"))
    return path


def test_arch_names_distinguish_arm64_from_arm64e_by_subtype() -> None:
    from ghidra_mcp.macho import arch_name

    assert arch_name(ARM64, 0) == "arm64"
    assert arch_name(ARM64, 2) == "arm64e"
    assert arch_name(ARM64, 0x80000002) == "arm64e"
    assert arch_name(X86_64, 3) == "x86_64"
    assert arch_name(12, 9) == "armv7"
    assert arch_name(0x0200000C, 0) == "arm64_32"
    assert arch_name(99, 5) == "cpu99_5"


def test_read_fat_slices_parses_32_and_64_bit_headers(tmp_path: Path) -> None:
    from ghidra_mcp.macho import read_fat_slices

    layout = [(ARM64, 2, 0x4000, 100), (X86_64, 3, 0x8000, 50)]
    for wide in (False, True):
        slices = read_fat_slices(fat_file(tmp_path / f"fat{wide}", layout, wide=wide))
        assert slices is not None
        assert [(s.arch, s.offset, s.size) for s in slices] == [
            ("arm64e", 0x4000, 100),
            ("x86_64", 0x8000, 50),
        ]


def test_read_fat_slices_ignores_thin_files_and_java_class_files(tmp_path: Path) -> None:
    from ghidra_mcp.macho import read_fat_slices

    thin = tmp_path / "thin"
    thin.write_bytes(struct.pack("<I", 0xFEEDFACF) + bytes(64))
    java = tmp_path / "Hello.class"
    java.write_bytes(bytes.fromhex("cafebabe0000003d") + bytes(64))
    tiny = tmp_path / "tiny"
    tiny.write_bytes(b"ab")

    assert read_fat_slices(thin) is None
    assert read_fat_slices(java) is None
    assert read_fat_slices(tiny) is None


def test_read_fat_slices_rejects_slices_that_escape_the_file(tmp_path: Path) -> None:
    from ghidra_mcp.macho import MachoError, read_fat_slices

    path = fat_file(tmp_path / "fat", [(ARM64, 0, 0x100, 16)])
    path.write_bytes(path.read_bytes()[:0x100])

    with pytest.raises(MachoError, match="超出文件"):
        read_fat_slices(path)


def test_select_slice_matches_arch_name_and_lists_choices_on_failure(tmp_path: Path) -> None:
    from ghidra_mcp.macho import MachoError, read_fat_slices, select_slice

    slices = read_fat_slices(
        fat_file(tmp_path / "fat", [(ARM64, 0, 0x100, 8), (ARM64, 2, 0x200, 8)])
    )
    assert slices is not None

    assert select_slice(slices, "arm64e").offset == 0x200
    assert select_slice(slices, " ARM64 ").offset == 0x100
    with pytest.raises(MachoError, match="arm64.*arm64e"):
        select_slice(slices, "x86_64")


def test_version_and_platform_formatting() -> None:
    from ghidra_mcp.macho import format_version, platform_name

    assert format_version(0x000F0203) == "15.2.3"
    assert format_version(0x00110000) == "17.0"
    assert format_version(0xFFFFFFFF + 1) == "0.0"
    assert platform_name(2) == "iOS"
    assert platform_name(7) == "iOS Simulator"
    assert platform_name(99) == "unknown(99)"


def test_flag_names_decode_known_header_flags() -> None:
    from ghidra_mcp.macho import flag_names

    assert flag_names(0x00200085) == ["NOUNDEFS", "DYLDLINK", "TWOLEVEL", "PIE"]


def build_signature(blobs: list[tuple[int, int, bytes]]) -> bytes:
    """blobs: (slot type, magic, payload)；返回 SuperBlob 字节。"""

    header = 12 + 8 * len(blobs)
    index = b""
    body = b""
    for slot, magic, payload in blobs:
        blob = struct.pack(">II", magic, 8 + len(payload)) + payload
        index += struct.pack(">II", slot, header + len(body))
        body += blob
    return (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, header + len(body), len(blobs))
        + index
        + body
    )


def reader_for(data: bytes, base: int = 0):
    def read(offset: int, size: int) -> bytes:
        start = offset - base
        return data[start : start + size]

    return read


def test_code_signature_extracts_xml_entitlements_and_reports_der(tmp_path: Path) -> None:
    from ghidra_mcp.macho import read_code_signature

    xml = b"<?xml version='1.0'?><plist><dict><key>get-task-allow</key><true/></dict></plist>"
    blob = build_signature(
        [
            (0, 0xFADE0C02, b"cd"),
            (5, CSMAGIC_ENTITLEMENTS, xml),
            (7, CSMAGIC_DER_ENTITLEMENTS, b"der"),
        ]
    )

    info = read_code_signature(
        reader_for(blob, 0x1000), 0x1000, len(blob), max_entitlement_chars=1000
    )

    assert info["present"] is True
    assert info["entitlements"] == xml.decode()
    assert info["entitlements_truncated"] is False
    assert info["der_entitlements_present"] is True
    assert [item["magic"] for item in info["blobs"]] == ["0xfade0c02", "0xfade7171", "0xfade7172"]


def test_code_signature_bounds_entitlements_and_survives_malformed_blobs() -> None:
    from ghidra_mcp.macho import read_code_signature

    blob = build_signature([(5, CSMAGIC_ENTITLEMENTS, b"x" * 500)])
    info = read_code_signature(reader_for(blob), 0, len(blob), max_entitlement_chars=100)
    assert len(info["entitlements"]) == 100 and info["entitlements_truncated"] is True

    for bad in (
        b"",
        b"\x00" * 12,
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, 12, 9999) + b"\0" * 8,
    ):
        parsed = read_code_signature(reader_for(bad), 0, len(bad), max_entitlement_chars=100)
        assert parsed["entitlements"] is None
        assert parsed["present"] is True or parsed["blobs"] == []

    absent = read_code_signature(reader_for(b""), 0, 0, max_entitlement_chars=100)
    assert absent["present"] is False
