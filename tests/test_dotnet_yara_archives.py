"""Phase 2 (P1) 测试：.NET 元数据（dnfile）、YARA-X 引擎、扩展跨平台归档与 7zz 预检契约。"""

from __future__ import annotations

import gzip
import io
import json
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
from types import SimpleNamespace
import zlib

import pytest
import yara_x
import zstandard

from ghidra_mcp import archives, dotnet, ext_archives, formats, yara_engine
from ghidra_mcp.files import FileStore


# ---------------------------------------------------------------------------
# Synthetic binary & archive builders
# ---------------------------------------------------------------------------


def _elf64_bytes() -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    return ident + struct.pack("<HH", 3, 183) + bytes(44)


def _pe64_bytes(*, extra_payload: bytes = b"") -> bytes:
    lfanew = 0x80
    dos = bytearray(lfanew)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, lfanew)
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0xF0, 0x0022)
    opt = struct.pack("<H", 0x20B) + bytes(0xF0 - 2)
    return bytes(dos) + b"PE\0\0" + coff + opt + extra_payload


def _cpio_newc_entry(name: str, data: bytes, *, mode: int = 0o100755) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{1:08x}"
        f"{mode:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{1:08x}"
        f"{0:08x}"
        f"{len(data):08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{0:08x}"
        f"{len(name_bytes):08x}"
        f"{0:08x}"
    ).encode("ascii")
    raw = header + name_bytes
    pad1 = (4 - (len(raw) % 4)) % 4
    body = raw + (b"\x00" * pad1) + data
    pad2 = (4 - (len(body) % 4)) % 4
    return body + (b"\x00" * pad2)


def _build_cpio_newc(entries: list[tuple[str, bytes, int]]) -> bytes:
    chunks = [_cpio_newc_entry(name, data, mode=mode) for name, data, mode in entries]
    chunks.append(_cpio_newc_entry("TRAILER!!!", b"", mode=0))
    return b"".join(chunks)


def _build_tar_gz(path: Path) -> Path:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        elf = _elf64_bytes()
        info = tarfile.TarInfo("usr/bin/app")
        info.size = len(elf)
        tf.addfile(info, io.BytesIO(elf))

        evil = tarfile.TarInfo("../evil.so")
        evil.size = len(elf)
        tf.addfile(evil, io.BytesIO(elf))

        abs_info = tarfile.TarInfo("/etc/passwd")
        abs_info.size = 4
        tf.addfile(abs_info, io.BytesIO(b"root"))

        sym = tarfile.TarInfo("usr/bin/link_app")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/shadow"
        tf.addfile(sym)

        hlnk = tarfile.TarInfo("usr/bin/hard_app")
        hlnk.type = tarfile.LNKTYPE
        hlnk.linkname = "usr/bin/app"
        tf.addfile(hlnk)
    path.write_bytes(buf.getvalue())
    return path


def _ar_entry(name: str, data: bytes) -> bytes:
    hdr = (
        f"{name:<16}"
        f"{0:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    pad = b"\n" if len(data) % 2 == 1 else b""
    return hdr + data + pad


def _build_deb(path: Path, *, use_zstd: bool = False) -> Path:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w" if use_zstd else "w:xz") as tf:
        elf = _elf64_bytes()
        info = tarfile.TarInfo("./usr/lib/libdemo.so")
        info.size = len(elf)
        tf.addfile(info, io.BytesIO(elf))
    raw_tar = tar_buf.getvalue()
    if use_zstd:
        data_name = "data.tar.zst"
        data_blob = zstandard.ZstdCompressor().compress(raw_tar)
    else:
        data_name = "data.tar.xz"
        data_blob = raw_tar
    deb_bytes = b"!<arch>\n" + _ar_entry("debian-binary", b"2.0\n") + _ar_entry(data_name, data_blob)
    path.write_bytes(deb_bytes)
    return path


def _rpm_header(nindex: int = 0, hsize: int = 3, *, pad8: bool = False) -> bytes:
    raw = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", nindex, hsize) + (b"\x00" * (nindex * 16 + hsize))
    if pad8:
        raw += b"\x00" * ((8 - (len(raw) % 8)) % 8)
    return raw


def _build_rpm_zstd(path: Path) -> Path:
    lead = b"\xed\xab\xee\xdb" + bytes(92)
    sig = _rpm_header(nindex=0, hsize=3, pad8=True)
    hdr = _rpm_header(nindex=0, hsize=5, pad8=False)
    cpio = _build_cpio_newc(
        [
            ("./usr/bin/hello", _elf64_bytes(), 0o100755),
            ("./usr/bin/bad_sym", b"/etc/passwd", 0o120777),
            ("../escape.bin", _elf64_bytes(), 0o100755),
        ]
    )
    payload = zstandard.ZstdCompressor().compress(cpio)
    path.write_bytes(lead + sig + hdr + payload)
    return path


def _build_pkg(path: Path, *, use_pbzx: bool = True) -> Path:
    cpio = _build_cpio_newc([("Applications/Demo.app/demo", _elf64_bytes(), 0o100755)])
    if use_pbzx:
        xz_chunk = lzma.compress(cpio)
        payload = b"pbzx" + struct.pack(">Q", 0x1000000) + struct.pack(">QQ", len(cpio), len(xz_chunk)) + xz_chunk
        enc = "application/octet-stream"
    else:
        payload = gzip.compress(cpio)
        enc = "application/x-gzip"
    toc_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f"<xar><toc><file id='1'><name>Payload</name><type>file</type>"
        f"<data><offset>0</offset><length>{len(payload)}</length>"
        f"<size>{len(payload)}</size><encoding style='{enc}'/></data>"
        f"</file></toc></xar>"
    ).encode("utf-8")
    toc_comp = zlib.compress(toc_xml)
    header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(toc_comp), len(toc_xml), 1)
    path.write_bytes(header + toc_comp + payload)
    return path


def _build_asar(path: Path) -> Path:
    elf = _elf64_bytes()
    jsc = b"\x01\x02\x03\x04V8_BYTECODE_BLOB"
    meta = {
        "files": {
            "native": {
                "files": {
                    "addon.node": {"size": len(elf), "offset": "0"},
                }
            },
            "dist": {
                "files": {
                    "main.jsc": {"size": len(jsc), "offset": str(len(elf))},
                }
            },
            "evil_link": {"link": "/etc/passwd"},
        }
    }
    json_bytes = json.dumps(meta).encode("utf-8")
    pad = (4 - (len(json_bytes) % 4)) % 4
    header_pickle_payload = struct.pack("<I", len(json_bytes)) + json_bytes + (b"\x00" * pad)
    header_pickle = struct.pack("<I", len(header_pickle_payload)) + header_pickle_payload
    prefix = struct.pack("<II", 4, len(header_pickle))
    path.write_bytes(prefix + header_pickle + elf + jsc)
    return path


def _build_pyinstaller(path: Path) -> Path:
    stub = _pe64_bytes()
    script_raw = b"print('hello from pyinstaller')\n"
    script_comp = zlib.compress(script_raw)
    elf = _elf64_bytes()

    pkg_body = bytearray()
    dpos_script = len(pkg_body)
    pkg_body.extend(script_comp)
    dpos_elf = len(pkg_body)
    pkg_body.extend(elf)

    toc = bytearray()
    for name, dpos, dlen, ulen, cflag, typecd in (
        ("main.py", dpos_script, len(script_comp), len(script_raw), 1, b"s"),
        ("libhelper.so", dpos_elf, len(elf), len(elf), 0, b"b"),
        ("PYZ-00.pyz", dpos_script, len(script_comp), len(script_raw), 1, b"z"),
    ):
        name_b = name.encode("utf-8") + b"\x00"
        entry_len = 18 + len(name_b)
        toc.extend(struct.pack(">iiiiBc", entry_len, dpos, dlen, ulen, cflag, typecd) + name_b)

    toc_pos = len(pkg_body)
    toc_len = len(toc)
    cookie_size = 88
    pkg_len = len(pkg_body) + toc_len + cookie_size
    cookie = struct.pack(
        ">8siiii64s",
        b"MEI\x0c\x0b\x0a\x0b\x0e",
        pkg_len,
        toc_pos,
        toc_len,
        312,
        b"libpython3.12.so\x00".ljust(64, b"\x00"),
    )
    path.write_bytes(stub + bytes(pkg_body) + bytes(toc) + cookie)
    return path


# ---------------------------------------------------------------------------
# YARA-X engine tests
# ---------------------------------------------------------------------------


def test_yara_real_scan_matches_offsets_tags_and_truncation() -> None:
    rules = """
    rule detect_marker : malware test_tag {
        strings:
            $a = "SECRET_C2"
            $b = { DE AD BE EF }
        condition:
            $a and $b
    }
    rule second_rule {
        strings:
            $x = "SECRET"
        condition:
            $x
    }
    """
    payload = b"0000SECRET_C2____\xde\xad\xbe\xef____SECRET_C2"

    result = yara_engine.scan_bytes_with_yara(payload, rules, max_matches=1, timeout_seconds=5)

    assert result["engine"] == "yara-x"
    assert result["total_matches"] == 2
    assert result["truncated"] is True
    matched = result["matched_rules"]
    assert isinstance(matched, list) and len(matched) == 1
    first = matched[0]
    assert first["identifier"] in {"detect_marker", "second_rule"}
    assert first["namespace"] == "default"

    full = yara_engine.scan_bytes_with_yara(payload, rules, max_matches=10, timeout_seconds=5)
    assert full["truncated"] is False
    by_id = {item["identifier"]: item for item in full["matched_rules"]}
    assert set(by_id) == {"detect_marker", "second_rule"}
    assert by_id["detect_marker"]["tags"] == ["malware", "test_tag"]
    pats = {p["identifier"]: p["offsets"] for p in by_id["detect_marker"]["patterns"]}
    assert pats["$a"] == [4, 25]
    assert pats["$b"] == [17]


def test_yara_invalid_rule_and_oversized_source_and_missing_path(tmp_path: Path) -> None:
    with pytest.raises(yara_engine.YaraError, match="编译失败"):
        yara_engine.scan_bytes_with_yara(b"abc", "rule broken { condition: ??? }")

    oversized = "rule a { condition: true }\n" + (" " * (yara_engine.MAX_RULE_SOURCE_BYTES + 16))
    with pytest.raises(yara_engine.YaraError, match="超过上限"):
        yara_engine.scan_bytes_with_yara(b"abc", oversized)

    secret_missing = tmp_path / "host_secret_dir" / "missing.bin"
    with pytest.raises(yara_engine.YaraError) as exc_info:
        yara_engine.scan_path_with_yara(secret_missing, "rule ok { condition: true }")
    assert "host_secret_dir" not in str(exc_info.value)


def test_yara_timeout_raises_clean_yara_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class _SlowScanner:
        def __init__(self, _rules: object) -> None:
            self.timeout_set: int | None = None

        def set_timeout(self, seconds: int) -> None:
            self.timeout_set = seconds

        def max_matches_per_pattern(self, _limit: int) -> None:
            return None

        def scan(self, _data: bytes) -> object:
            raise yara_x.TimeoutError("scan timed out")

    monkeypatch.setattr(yara_x, "Scanner", _SlowScanner)
    with pytest.raises(yara_engine.YaraError, match="超时"):
        yara_engine.scan_bytes_with_yara(b"abc", "rule ok { condition: true }", timeout_seconds=2)


# ---------------------------------------------------------------------------
# .NET metadata (dnfile) tests
# ---------------------------------------------------------------------------


def test_dotnet_graceful_non_dotnet_and_native_aot_hint(tmp_path: Path) -> None:
    plain = dotnet.inspect_dotnet_bytes(b"not a pe at all")
    assert plain["is_dotnet"] is False
    assert plain["is_native_aot"] is False
    assert plain["types"] == []

    native_pe = dotnet.inspect_dotnet_bytes(_pe64_bytes())
    assert native_pe["is_dotnet"] is False
    assert native_pe["is_native_aot"] is False

    aot_pe = dotnet.inspect_dotnet_bytes(
        _pe64_bytes(extra_payload=b"Microsoft.DotNet.ILCompiler\x00RhpThrowEx\x00")
    )
    assert aot_pe["is_dotnet"] is False
    assert aot_pe["is_native_aot"] is True
    assert any("NativeAOT" in w for w in aot_pe["warnings"])

    missing = dotnet.inspect_dotnet_path(tmp_path / "does_not_exist.exe")
    assert missing["is_dotnet"] is False
    assert missing["warnings"]


def test_dotnet_synthetic_metadata_extraction(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeUserStrings:
        def __init__(self) -> None:
            self._items = {
                1: ("http://example.invalid/c2".encode("utf-16-le"), 52),
                53: ("SecretPassword".encode("utf-16-le"), 30),
            }

        def sizeof(self) -> int:
            return 83

        def get_with_size(self, index: int):
            return self._items.get(index)

    class _FakeDnPE:
        def __init__(self, data: bytes, fast_load: bool = True) -> None:
            self._data = data
            self.sections = []
            self.net = SimpleNamespace(
                struct=SimpleNamespace(
                    MajorRuntimeVersion=2,
                    MinorRuntimeVersion=5,
                    ManagedNativeHeaderRva=0x2000,
                    ManagedNativeHeaderSize=16,
                ),
                metadata=SimpleNamespace(struct=SimpleNamespace(Version=b"v4.0.30319\x00")),
                mdtables=SimpleNamespace(
                    Assembly=SimpleNamespace(
                        rows=[
                            SimpleNamespace(
                                Name="DemoPayload",
                                Culture="neutral",
                                struct=SimpleNamespace(
                                    MajorVersion=1,
                                    MinorVersion=2,
                                    BuildNumber=3,
                                    RevisionNumber=4,
                                ),
                            )
                        ]
                    ),
                    ImplMap=SimpleNamespace(
                        rows=[
                            SimpleNamespace(
                                ImportName="VirtualAlloc",
                                ImportScope=SimpleNamespace(
                                    row=SimpleNamespace(Name="kernel32.dll")
                                ),
                                MemberForwarded=SimpleNamespace(
                                    row=SimpleNamespace(Name="AllocMem")
                                ),
                            )
                        ]
                    ),
                    TypeDef=SimpleNamespace(
                        rows=[
                            SimpleNamespace(
                                TypeNamespace="Demo.Loader",
                                TypeName="Runner",
                                MethodList=[
                                    SimpleNamespace(row=SimpleNamespace(Name="Main")),
                                    SimpleNamespace(row=SimpleNamespace(Name="Decrypt")),
                                ],
                            )
                        ]
                    ),
                    ManifestResource=SimpleNamespace(rows=[]),
                ),
                user_strings=_FakeUserStrings(),
                resources=[SimpleNamespace(name="Demo.payload.bin", data=b"\x90" * 16)],
            )

        def parse_data_directories(self, directories=None) -> None:
            return None

        def get_data(self, rva: int, length: int) -> bytes:
            return b"RTR\x00" + bytes(max(0, length - 4))

        def close(self) -> None:
            return None

    monkeypatch.setattr(dotnet.dnfile, "dnPE", _FakeDnPE)
    result = dotnet.inspect_dotnet_bytes(_pe64_bytes(), max_types=10, max_strings=1)

    assert result["is_dotnet"] is True
    assert result["is_ready_to_run"] is True
    assert result["runtime_version"] == "v4.0.30319"
    assert result["assembly"] == {"name": "DemoPayload", "version": "1.2.3.4", "culture": "neutral"}
    assert result["pinvokes"] == [
        {"dll": "kernel32.dll", "function": "VirtualAlloc", "member": "AllocMem"}
    ]
    assert result["types"] == [
        {"namespace": "Demo.Loader", "name": "Runner", "methods": ["Main", "Decrypt"]}
    ]
    assert result["user_strings"] == ["http://example.invalid/c2"]
    assert result["resources"] == [{"name": "Demo.payload.bin", "size_bytes": 16}]
    assert any("ReadyToRun" in w for w in result["warnings"])
    assert any("#US" in w for w in result["warnings"])


# ---------------------------------------------------------------------------
# Pure-Python extended archives tests (tar.gz, deb, rpm, pkg, asar, pyinstaller)
# ---------------------------------------------------------------------------


def test_tar_gz_rejects_traversal_symlinks_and_bomb_and_extracts_clean_member(
    tmp_path: Path,
) -> None:
    tgz = _build_tar_gz(tmp_path / "sample.tar.gz")
    detected = formats.detect_path(tgz)
    assert detected.format == "tar" and detected.archive is True

    insp = ext_archives.inspect_archive(tgz)
    assert [m["path"] for m in insp["members"]] == ["usr/bin/app"]
    assert insp["skipped_symlinks"] == 2
    assert insp["skipped_unsafe_paths"] == 2

    with pytest.raises(archives.ArchiveError, match="路径穿越"):
        ext_archives.read_entry_bytes(tgz, "../evil.so")

    # Decompression bomb cap rejection
    bomb = tmp_path / "bomb.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("big.bin")
        payload = b"A" * 8192
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    bomb.write_bytes(buf.getvalue())
    with pytest.raises(archives.ArchiveError, match="超过上限"):
        ext_archives.inspect_archive(bomb, max_bytes=1024)

    # Full FileStore + archives.py dispatch
    store = FileStore(tmp_path / "store")
    stored_tgz = store.add_export("sample.tar.gz", lambda s: s.write(tgz.read_bytes()))
    loadable = archives.loadable_members(store.blob_path(stored_tgz.file_id), None)
    assert [m.path for m in loadable] == ["usr/bin/app"]
    (extracted,) = archives.extract(store, stored_tgz, ["usr/bin/app"], max_bytes=1 << 20)
    assert extracted.stored.format.format == "elf"
    assert extracted.reused is False
    (reused,) = archives.extract(store, stored_tgz, ["usr/bin/app"], max_bytes=1 << 20)
    assert reused.reused is True


@pytest.mark.parametrize("use_zstd", [False, True], ids=["xz", "zstd"])
def test_deb_detection_and_extraction(tmp_path: Path, use_zstd: bool) -> None:
    deb = _build_deb(tmp_path / "demo.deb", use_zstd=use_zstd)
    assert formats.detect_path(deb).format == "deb"

    loadable = archives.loadable_members(deb, None)
    assert [m.path for m in loadable] == ["usr/lib/libdemo.so"]
    data = ext_archives.read_entry_bytes(deb, "usr/lib/libdemo.so")
    assert data == _elf64_bytes()


def test_rpm_zstd_detection_symlink_skip_and_extraction(tmp_path: Path) -> None:
    rpm = _build_rpm_zstd(tmp_path / "demo.rpm")
    assert formats.detect_path(rpm).format == "rpm"

    insp = ext_archives.inspect_archive(rpm)
    assert [m["path"] for m in insp["members"]] == ["usr/bin/hello"]
    assert insp["skipped_symlinks"] == 1
    assert insp["skipped_unsafe_paths"] == 1

    data = ext_archives.read_entry_bytes(rpm, "usr/bin/hello")
    assert data == _elf64_bytes()


@pytest.mark.parametrize("use_pbzx", [True, False], ids=["pbzx-lzma", "gzip"])
def test_pkg_xar_payload_detection_and_extraction(tmp_path: Path, use_pbzx: bool) -> None:
    pkg = _build_pkg(tmp_path / "demo.pkg", use_pbzx=use_pbzx)
    assert formats.detect_path(pkg).format == "pkg"

    loadable = archives.loadable_members(pkg, None)
    assert [m.path for m in loadable] == ["Applications/Demo.app/demo"]
    assert ext_archives.read_entry_bytes(pkg, "Applications/Demo.app/demo") == _elf64_bytes()


def test_asar_detects_v8_jsc_bytecode_and_extracts_native_addon(tmp_path: Path) -> None:
    asar = _build_asar(tmp_path / "app.asar")
    assert formats.detect_path(asar).format == "asar"

    insp = ext_archives.inspect_archive(asar)
    assert insp["has_v8_bytecode"] is True
    assert insp["v8_bytecode_files"] == ["dist/main.jsc"]
    assert any("Ghidra" in note and ".jsc" in note for note in insp["notes"])
    assert insp["skipped_symlinks"] == 1

    loadable = archives.loadable_members(asar, None)
    assert [m.path for m in loadable] == ["native/addon.node"]
    assert ext_archives.read_entry_bytes(asar, "native/addon.node") == _elf64_bytes()


def test_pyinstaller_cookie_toc_detection_and_extraction(tmp_path: Path) -> None:
    pyi = _build_pyinstaller(tmp_path / "bundle.exe")
    assert formats.detect_path(pyi).format == "pyinstaller"

    insp = ext_archives.inspect_archive(pyi)
    by_path = {m["path"]: m for m in insp["members"]}
    assert set(by_path) == {"main.py", "libhelper.so", "PYZ-00.pyz"}
    assert by_path["main.py"]["kind"] == "script"
    assert by_path["libhelper.so"]["kind"] == "binary"
    assert by_path["PYZ-00.pyz"]["kind"] == "pyz"

    assert ext_archives.read_entry_bytes(pyi, "main.py") == b"print('hello from pyinstaller')\n"
    assert ext_archives.read_entry_bytes(pyi, "libhelper.so") == _elf64_bytes()


# ---------------------------------------------------------------------------
# 7zz format detection & mocked preflight / bomb / APFS / extraction tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("blob", "expected"),
    [
        (b"7z\xbc\xaf\x27\x1c" + bytes(64), "7z"),
        (b"MSCF\x00\x00\x00\x00" + bytes(64), "cab"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(64), "msi"),
        (bytes(100) + b"koly" + bytes(508), "dmg"),
    ],
)
def test_7zz_archive_magic_detection(blob: bytes, expected: str) -> None:
    detected = formats.detect_bytes(blob, len(blob))
    assert detected.format == expected
    assert detected.archive is True


def test_7zz_missing_binary_raises_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "a.7z"
    sample.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(32))
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    with pytest.raises(archives.ArchiveError, match="容器未安装 7zz"):
        ext_archives.inspect_archive(sample, "7z")


def test_7zz_preflight_rejects_bomb_encrypted_and_apfs_dmg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "a.7z"
    sample.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(32))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/7zz")

    # 1. Decompression bomb rejected during preflight before any extraction
    bomb_stdout = (
        "Type = 7z\n"
        "----------\n"
        "Path = huge.bin\n"
        "Size = 999999999\n"
        "Folder = -\n"
        "Encrypted = -\n"
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout=bomb_stdout, stderr=""),
    )
    with pytest.raises(archives.ArchiveError, match="超过上限"):
        ext_archives.inspect_archive(sample, "7z", max_bytes=1024)

    # 2. Encrypted archive rejected
    enc_stdout = (
        "Type = 7z\n"
        "----------\n"
        "Path = secret.exe\n"
        "Size = 100\n"
        "Encrypted = +\n"
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout=enc_stdout, stderr=""),
    )
    with pytest.raises(archives.ArchiveError, match="加密"):
        ext_archives.inspect_archive(sample, "7z")

    # 3. APFS DMG rejected fast
    apfs_stdout = "Type = APFS\n----------\n"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, stdout=apfs_stdout, stderr=""),
    )
    with pytest.raises(archives.ArchiveError, match="APFS DMG"):
        ext_archives.inspect_archive(sample, "dmg")


def test_7zz_preflight_skips_symlinks_and_extracts_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = tmp_path / "good.7z"
    sample.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(32))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/7zz")

    slt_stdout = (
        "Type = 7z\n"
        "----------\n"
        "Path = bin/app.elf\n"
        f"Size = {len(_elf64_bytes())}\n"
        "Folder = -\n"
        "Mode = -rwxr-xr-x\n"
        "Encrypted = -\n"
        "\n"
        "Path = bin/bad_link\n"
        "Size = 12\n"
        "Mode = lrwxrwxrwx\n"
        "Symbolic Link = /etc/passwd\n"
        "\n"
        "Path = ../escape.bin\n"
        "Size = 10\n"
    )

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "l":
            return subprocess.CompletedProcess(cmd, 0, stdout=slt_stdout, stderr="")
        assert cmd[1] == "x"
        out_arg = next(arg for arg in cmd if arg.startswith("-o"))
        out_dir = Path(out_arg[2:])
        target = out_dir / "bin" / "app.elf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_elf64_bytes())
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    insp = ext_archives.inspect_archive(sample, "7z")
    assert [m["path"] for m in insp["members"]] == ["bin/app.elf"]
    assert insp["skipped_symlinks"] == 1
    assert insp["skipped_unsafe_paths"] == 1

    extracted = ext_archives.read_entry_bytes(sample, "bin/app.elf", "7z")
    assert extracted == _elf64_bytes()
