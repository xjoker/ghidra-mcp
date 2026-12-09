"""Tests for API hash constant resolver (ROR13/DJB2/CRC32) and FLOSS-style stack string extractor."""

from __future__ import annotations

import struct
import zlib

from ghidra_mcp.apihash_floss import (
    API_HASH_TABLE,
    CURATED_WINAPI_NAMES,
    crc32_hash,
    djb2_hash,
    extract_stack_strings,
    resolve_api_hash,
    ror13_hash,
    scan_api_hashes,
)
from ghidra_mcp.jni import Block
from ghidra_mcp.security import scan_api_hashes_in_image, scan_stack_strings_in_image


# ---- Hash functions & curated lookup table ------------------------------------------------------


def test_known_hash_values() -> None:
    # Classic shellcode ROR13 hashes
    assert ror13_hash("LoadLibraryA") == 0xEC0E4E8E
    assert ror13_hash("GetProcAddress") == 0x7C0DFCAA
    assert ror13_hash("VirtualAlloc") == 0x91AFCA54
    assert ror13_hash("WinExec") == 0x0E8AFE98

    # Standard Bernstein DJB2 hashes
    assert djb2_hash("LoadLibraryA") == 0x5FBFF0FB
    assert djb2_hash("VirtualAlloc") == 0x382C0F97
    assert djb2_hash("GetProcAddress") == 0xCF31BB1F

    # Standard IEEE CRC32 hashes
    assert crc32_hash("VirtualAlloc") == (zlib.crc32(b"VirtualAlloc") & 0xFFFFFFFF)
    assert crc32_hash("LoadLibraryA") == 0x3FC1BD8D
    assert crc32_hash("GetProcAddress") == 0xC97C1FFF


def test_curated_api_table_integrity() -> None:
    assert len(CURATED_WINAPI_NAMES) >= 80
    # Ensure zero collisions across all 3 algorithms in the curated table
    assert len(API_HASH_TABLE) == 3 * len(CURATED_WINAPI_NAMES)
    assert resolve_api_hash(0xEC0E4E8E) == ("ror13", "LoadLibraryA")
    assert resolve_api_hash(0x5FBFF0FB) == ("djb2", "LoadLibraryA")
    assert resolve_api_hash(0x3FC1BD8D) == ("crc32", "LoadLibraryA")
    assert resolve_api_hash(0xDEADBEEF) is None


# ---- API hash scanning --------------------------------------------------------------------------


def test_scan_api_hashes_finds_push_and_mov_and_ignores_non_executable() -> None:
    h_valloc = ror13_hash("VirtualAlloc")
    h_loadlib = djb2_hash("LoadLibraryA")
    h_getproc = crc32_hash("GetProcAddress")
    h_winexec = ror13_hash("WinExec")

    # Executable .text containing:
    #   +0x00: 90 90                           nop; nop
    #   +0x02: 68 <ror13("VirtualAlloc")>      push imm32
    #   +0x07: B8 <djb2("LoadLibraryA")>       mov eax, imm32
    #   +0x0C: 3D <crc32("GetProcAddress")>    cmp eax, imm32
    #   +0x11: 81 FF <ror13("WinExec")>        cmp edi, imm32
    #   +0x17: C7 45 FC <ror13("VirtualAlloc")> mov dword ptr [rbp-4], imm32
    exec_code = (
        b"\x90\x90"
        + b"\x68"
        + struct.pack("<I", h_valloc)
        + b"\xb8"
        + struct.pack("<I", h_loadlib)
        + b"\x3d"
        + struct.pack("<I", h_getproc)
        + b"\x81\xff"
        + struct.pack("<I", h_winexec)
        + b"\xc7\x45\xfc"
        + struct.pack("<I", h_valloc)
    )

    # Non-executable .rdata containing identical push/mov patterns — must be ignored!
    rdata = b"\x68" + struct.pack("<I", h_valloc) + b"\xb8" + struct.pack("<I", h_loadlib)

    # Executable block with raw hash bytes NOT preceded by a valid immediate opcode
    noise_exec = b"\x00\x00" + struct.pack("<I", h_valloc) + b"\x90\x90"

    hits = scan_api_hashes(
        [
            (0x1000, exec_code, True),
            (0x2000, rdata, False),
            (0x3000, noise_exec, True),
        ]
    )

    assert len(hits) == 5

    assert hits[0] == {
        "address": 0x1002,
        "hash_hex": f"0x{h_valloc:08x}",
        "algorithm": "ror13",
        "api_name": "VirtualAlloc",
        "confidence": "high",
    }
    assert hits[1] == {
        "address": 0x1007,
        "hash_hex": f"0x{h_loadlib:08x}",
        "algorithm": "djb2",
        "api_name": "LoadLibraryA",
        "confidence": "high",
    }
    assert hits[2] == {
        "address": 0x100C,
        "hash_hex": f"0x{h_getproc:08x}",
        "algorithm": "crc32",
        "api_name": "GetProcAddress",
        "confidence": "high",
    }
    assert hits[3] == {
        "address": 0x1011,
        "hash_hex": f"0x{h_winexec:08x}",
        "algorithm": "ror13",
        "api_name": "WinExec",
        "confidence": "high",
    }
    assert hits[4] == {
        "address": 0x1017,
        "hash_hex": f"0x{h_valloc:08x}",
        "algorithm": "ror13",
        "api_name": "VirtualAlloc",
        "confidence": "medium",
    }

    # Respects limit
    limited = scan_api_hashes([(0x1000, exec_code, True)], limit=2)
    assert len(limited) == 2
    assert scan_api_hashes([(0x1000, exec_code, True)], limit=0) == []


# ---- FLOSS-style stack string extraction --------------------------------------------------------


def _mov_byte_rbp_disp8(disp: int, byte: int) -> bytes:
    return b"\xc6\x45" + struct.pack("<bB", disp, byte)


def _mov_dword_rbp_disp8(disp: int, chunk4: bytes) -> bytes:
    assert len(chunk4) == 4
    return b"\xc7\x45" + struct.pack("<b", disp) + chunk4


def _mov_byte_rsp_disp8(disp: int, byte: int) -> bytes:
    return b"\xc6\x44\x24" + struct.pack("<bB", disp, byte)


def _mov_dword_rbp_disp32(disp: int, chunk4: bytes) -> bytes:
    assert len(chunk4) == 4
    return b"\xc7\x85" + struct.pack("<i", disp) + chunk4


def test_extract_stack_strings_cmd_exe_and_http() -> None:
    # Build "cmd.exe\x00" via mov byte ptr [rbp-8..rbp-1], imm8
    cmd_bytes = b"".join(
        _mov_byte_rbp_disp8(-8 + idx, b) for idx, b in enumerate(b"cmd.exe\x00")
    )

    # Build "http://\x00" via mov dword ptr [rbp-16], "http" + mov dword ptr [rbp-12], "://\x00"
    http_bytes = _mov_dword_rbp_disp8(-16, b"http") + _mov_dword_rbp_disp8(-12, b"://\x00")

    # Build "powershell" via [rsp+disp8] byte stores
    ps_bytes = b"".join(
        _mov_byte_rsp_disp8(0x10 + idx, b) for idx, b in enumerate(b"powershell\x00")
    )

    # Build "kernel32" via [rbp-0x100] disp32 dword stores
    k32_bytes = _mov_dword_rbp_disp32(-0x100, b"kern") + _mov_dword_rbp_disp32(-0xFC, b"el32")

    code = (
        b"\x55\x48\x89\xe5"  # push rbp; mov rbp, rsp (4 bytes)
        + cmd_bytes
        + b"\x90\x90"
        + http_bytes
        + b"\x90\x90"
        + ps_bytes
        + b"\x90\x90"
        + k32_bytes
        + b"\xc3"
    )

    # Non-executable block with identical bytes must be skipped
    results = extract_stack_strings(
        [
            (0x401000, code, True),
            (0x405000, cmd_bytes, False),
        ],
        min_len=5,
    )

    by_value = {entry["value"]: entry for entry in results}
    assert set(by_value) == {"cmd.exe", "http://", "powershell", "kernel32"}

    assert by_value["cmd.exe"] == {
        "address": 0x401004,
        "value": "cmd.exe",
        "length": 7,
        "encoding": "ascii",
    }
    assert by_value["http://"] == {
        "address": 0x401004 + len(cmd_bytes) + 2,
        "value": "http://",
        "length": 7,
        "encoding": "ascii",
    }
    assert by_value["powershell"]["length"] == 10
    assert by_value["powershell"]["encoding"] == "ascii"
    assert by_value["kernel32"]["length"] == 8

    # Respects min_len and limit
    assert len(extract_stack_strings([(0x401000, code, True)], min_len=9)) == 1
    assert len(extract_stack_strings([(0x401000, code, True)], min_len=5, limit=2)) == 2


# ---- security.py integration helpers ------------------------------------------------------------


def test_security_image_helpers_delegate_cleanly() -> None:
    h_valloc = ror13_hash("VirtualAlloc")
    cmd_bytes = b"".join(
        _mov_byte_rbp_disp8(-8 + idx, b) for idx, b in enumerate(b"cmd.exe\x00")
    )
    text_block = Block(
        name=".text",
        start=0x140001000,
        data=b"\x68" + struct.pack("<I", h_valloc) + b"\x90" + cmd_bytes,
        executable=True,
    )
    rdata_block = Block(
        name=".rdata",
        start=0x140005000,
        data=b"\x68" + struct.pack("<I", h_valloc) + cmd_bytes,
        executable=False,
    )

    api_hits = scan_api_hashes_in_image([text_block, rdata_block])
    assert len(api_hits) == 1
    assert api_hits[0]["api_name"] == "VirtualAlloc"
    assert api_hits[0]["address"] == 0x140001000

    stack_hits = scan_stack_strings_in_image([text_block, rdata_block])
    assert len(stack_hits) == 1
    assert stack_hits[0]["value"] == "cmd.exe"
    assert stack_hits[0]["address"] == 0x140001006
