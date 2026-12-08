import json
from pathlib import Path
import random
import struct
import zipfile

import pytest

from ghidra_mcp import formats
from ghidra_mcp.formats import DetectedFormat, detect_bytes, detect_path

from test_ipa_contract import ARM64E_SUB, build_ipa, fat, macho


def elf(*, bits: int = 64, little: bool = True, e_type: int = 3, machine: int = 183, abi: int = 0):
    order = "<" if little else ">"
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1, abi]) + bytes(8)
    return ident + struct.pack(f"{order}HH", e_type, machine) + bytes(44)


def pe(*, machine: int = 0x8664, optional: int = 0x20B, dll: bool = False, lfanew: int = 0x80):
    dos = bytearray(lfanew)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, lfanew)
    characteristics = 0x0022 | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0xF0, characteristics)
    return bytes(dos) + b"PE\0\0" + coff + struct.pack("<H", optional) + bytes(64)


def zip_bytes(tmp_path: Path, name: str, members: dict[str, bytes]) -> Path:
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        for member, data in members.items():
            archive.writestr(member, data)
    return path


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            macho(),
            {"format": "macho", "arch": "arm64", "bits": 64, "endian": "little"},
        ),
        (
            elf(),
            {
                "format": "elf",
                "arch": "aarch64",
                "bits": 64,
                "endian": "little",
                "file_type": "dyn",
                "os_abi": "sysv",
            },
        ),
        (
            elf(bits=32, little=False, e_type=2, machine=8, abi=3),
            {
                "format": "elf",
                "arch": "mips",
                "bits": 32,
                "endian": "big",
                "file_type": "exec",
                "os_abi": "linux",
            },
        ),
        (
            elf(bits=32, machine=40),
            {"format": "elf", "arch": "arm", "bits": 32, "endian": "little", "file_type": "dyn"},
        ),
        (
            pe(dll=True),
            {
                "format": "pe",
                "arch": "x86_64",
                "bits": 64,
                "variant": "PE32+",
                "file_type": "dll",
            },
        ),
        (
            pe(machine=0x14C, optional=0x10B),
            {"format": "pe", "arch": "x86", "bits": 32, "variant": "PE32", "file_type": "exe"},
        ),
        (b"dex\n039\0" + bytes(100), {"format": "dex", "version": "039"}),
        (b"dyld_v1  arm64e\0" + bytes(64), {"format": "dyld_cache", "arch": "arm64e"}),
        (
            b"\xac\xed\x00\x05\x77\x0c" + bytes.fromhex("2e30212634e92c20") + bytes(64),
            {"format": "gzf"},
        ),
        (b"\xac\xed\x00\x05\x77\x0c" + bytes(72), {"format": "unknown"}),
    ],
)
def test_detect_bytes_reports_each_single_file_format(data: bytes, expected: dict) -> None:
    detected = detect_bytes(data, len(data)).to_json()

    assert {key: detected.get(key) for key in expected} == expected


def test_gzf_is_loadable_so_program_open_takes_it_whole() -> None:
    packed = b"\xac\xed\x00\x05\x77\x0c" + bytes.fromhex("2e30212634e92c20") + bytes(64)

    assert detect_bytes(packed, len(packed)).loadable


def fat_table(*subtypes: int) -> bytes:
    """A fat header whose table names arm64 slices with the given CPU subtypes."""

    head = struct.pack(">II", 0xCAFEBABE, len(subtypes))
    for index, sub in enumerate(subtypes):
        head += struct.pack(">iiIII", 0x0100000C, sub, 0x100 * (index + 1), 0x40, 4)
    return head.ljust(0x100 * (len(subtypes) + 1), b"\0")


def test_fat_macho_reports_every_slice_with_its_range() -> None:
    data = fat_table(0, ARM64E_SUB)

    detected = detect_bytes(data, len(data))

    assert detected.format == "macho_fat"
    assert detected.archs == ("arm64", "arm64e")
    assert all(item.offset + item.size <= len(data) for item in detected.slices)
    assert detected.loadable and not detected.archive


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x7fELF",
        b"\x7fELF" + bytes([9, 9]) + bytes(20),  # invalid class and data encoding
        b"MZ",
        b"MZ" + bytes(0x3A) + struct.pack("<I", 0x10000),  # e_lfanew past the head
        b"\xcf\xfa\xed\xfe\x0c",  # Mach-O magic, header cut short
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(60),  # Java class file, not a fat table
        b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(4),  # fat table cut short
        b"dex\n03",
        b"just some text",
    ],
)
def test_truncated_or_foreign_bytes_are_unknown(data: bytes) -> None:
    assert detect_bytes(data, len(data)) == formats.UNKNOWN


def test_fat_slices_past_the_file_end_are_unknown() -> None:
    data = fat(macho())

    assert detect_bytes(data, len(data) - 1) == formats.UNKNOWN


def test_garbage_never_raises() -> None:
    rng = random.Random(1234)
    prefixes = [b"", b"\x7fELF", b"MZ", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"dex\n", b"PK"]
    for _ in range(2000):
        data = rng.choice(prefixes) + rng.randbytes(rng.randrange(0, 300))
        result = detect_bytes(data, rng.randrange(0, 400))
        assert result.format in formats.FORMAT_NAMES


@pytest.mark.parametrize(
    ("members", "expected"),
    [
        ({"Payload/X.app/Info.plist": b"", "Payload/X.app/X": b"x"}, "ipa"),
        ({"AndroidManifest.xml": b"", "classes.dex": b"dex\n035\0"}, "apk"),
        ({"AndroidManifest.xml": b"", "classes.jar": b"PK"}, "aar"),
        ({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}, "jar"),
        ({"com/example/A.class": b"\xca\xfe\xba\xbe"}, "jar"),
        ({"readme.txt": b"hi"}, "zip"),
        ({"BundleConfig.pb": b"", "base/manifest/AndroidManifest.xml": b""}, "aab"),
        ({"base/manifest/AndroidManifest.xml": b"", "base/dex/classes.dex": b""}, "aab"),
        ({"manifest.json": b"{}", "base.apk": b"PK", "config.arm64_v8a.apk": b"PK"}, "apk_set"),
        ({"toc.pb": b"", "splits/base-master.apk": b"PK"}, "apk_set"),
        ({"deep/er/x.apk": b"PK"}, "zip"),  # 只认根目录或一层子目录里的 .apk
    ],
)
def test_detect_path_tells_the_zip_family_apart(
    tmp_path: Path, members: dict[str, bytes], expected: str
) -> None:
    assert detect_path(zip_bytes(tmp_path, "a.bin", members)).format == expected


def test_detect_path_handles_a_broken_zip_and_an_unreadable_file(tmp_path: Path) -> None:
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"PK\x03\x04" + bytes(40))

    assert detect_path(broken) == formats.UNKNOWN
    assert detect_path(tmp_path / "missing") == formats.UNKNOWN
    assert detect_path(build_ipa(tmp_path / "x.ipa")).format == "ipa"


def test_detected_format_round_trips_through_json() -> None:
    data = fat(macho(), macho(sub=ARM64E_SUB))
    for detected in (detect_bytes(data, len(data)), detect_bytes(elf(), 64), formats.UNKNOWN):
        assert DetectedFormat.from_json(json.loads(json.dumps(detected.to_json()))) == detected
    assert DetectedFormat.from_json({"format": "nope"}) is None
    assert DetectedFormat.from_json({"format": "elf", "surprise": 1}) is None
    assert DetectedFormat.from_json(None) is None


def test_store_records_the_format_and_detects_old_files_lazily(tmp_path: Path) -> None:
    from ghidra_mcp.files import FileStore

    store = FileStore(tmp_path / "files")
    stored = store.add_export("lib.so", lambda stream: stream.write(elf()))
    meta = tmp_path / "files" / stored.file_id / "meta.json"

    assert json.loads(meta.read_text())["format"]["arch"] == "aarch64"
    # A file stored before formats were recorded has no "format" key in meta.json.
    legacy = json.loads(meta.read_text())
    del legacy["format"], legacy["parent_file_id"], legacy["member"]
    meta.write_text(json.dumps(legacy))
    before = meta.read_bytes()

    reloaded = FileStore(tmp_path / "files").get(stored.file_id)

    assert reloaded.format.format == "elf" and reloaded.format.arch == "aarch64"
    assert reloaded.parent_file_id is None and reloaded.member is None
    assert meta.read_bytes() == before


def central_directory_zip(path: Path, entries: int, declared: int) -> Path:
    """A zip of empty stored members whose end record claims `declared` members."""

    local = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"a"
    directory = b"".join(
        struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0)
        + b"%08d" % index
        for index in range(entries)
    )
    end = struct.pack(
        "<4s4H2IH", b"PK\x05\x06", 0, 0, declared, declared, len(directory), len(local), 0
    )
    path.write_bytes(local + directory + end)
    return path


@pytest.mark.parametrize(
    ("entries", "declared"),
    [(11, 1), (3, 11)],
    ids=["end-record-understates-the-count", "end-record-declares-too-many"],
)
def test_oversized_zip_directories_are_refused_before_zipfile_parses_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entries: int, declared: int
) -> None:
    from ghidra_mcp import archives

    monkeypatch.setattr(formats, "MAX_ZIP_MEMBERS", 10)
    path = central_directory_zip(tmp_path / "many.zip", entries, declared)

    def never(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("zipfile parsed a directory over the limit")

    monkeypatch.setattr(zipfile, "ZipFile", never)
    assert detect_path(path) == DetectedFormat("zip")  # 不按成员名细分
    with pytest.raises(archives.ArchiveError, match="成员数超过上限"):
        archives.open_zip(path)


def zip64_directory_zip(
    path: Path, entries: int, declared: int, *, decoy: int | None = None, prefix: bytes = b""
) -> Path:
    """Members whose count and directory size live only in a zip64 end record.

    `decoy` puts a second zip64 record, claiming that many members, where the locator points;
    the real record stays right before the locator, where older CPython looks for it.
    """

    local = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"a"
    directory = b"".join(
        struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 45, 45, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0)
        + b"%08d" % index
        for index in range(entries)
    )

    def record(count: int) -> bytes:
        return struct.pack(
            "<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, len(directory), len(local)
        )

    body = prefix + local + directory
    decoy_bytes = b"" if decoy is None else record(decoy)
    real_at = len(body) + len(decoy_bytes)
    pointed = len(body) if decoy is not None else real_at
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, pointed - len(prefix), 1)  # 偏移不含前缀
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    path.write_bytes(body + decoy_bytes + record(declared) + locator + end)
    return path


def commented_zip(path: Path, comment: bytes) -> Path:
    path.write_bytes(path.read_bytes()[:-2] + struct.pack("<H", len(comment)) + comment)
    return path


@pytest.mark.parametrize(
    "build",
    [
        lambda p: central_directory_zip(p, 3, 3),
        lambda p: zip64_directory_zip(p, 4, 4),
        lambda p: zip64_directory_zip(p, 2, 2, prefix=b"#!/bin/sh\n"),
        lambda p: commented_zip(central_directory_zip(p, 2, 2), b"hello"),
    ],
    ids=["plain", "zip64", "zip64-prepended", "comment"],
)
def test_the_size_check_reads_the_directory_record_zipfile_uses(tmp_path: Path, build) -> None:
    """zipfile 找目录的规则随 CPython 版本变；升级 Python 后这个测试失败就要重看 formats。"""

    path = build(tmp_path / "a.zip")
    with path.open("rb") as stream:
        oracle = zipfile._EndRecData(stream)  # noqa: SLF001 - 只在测试里拿私有实现当对照
        candidates = formats._directory_candidates(stream)  # noqa: SLF001
    with zipfile.ZipFile(path) as archive:
        start, members = archive.start_dir, len(archive.infolist())

    expected = (oracle[zipfile._ECD_ENTRIES_TOTAL], oracle[zipfile._ECD_SIZE], start)  # noqa: SLF001
    assert expected in candidates and expected[0] == members


@pytest.mark.parametrize(
    ("entries", "declared", "decoy"),
    [(3, 11, None), (11, 1, None), (3, 3, 11)],
    ids=["zip64-declares-too-many", "zip64-understates", "locator-points-at-a-bigger-record"],
)
def test_oversized_zip64_directories_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entries: int, declared: int, decoy: int | None
) -> None:
    monkeypatch.setattr(formats, "MAX_ZIP_MEMBERS", 10)
    path = zip64_directory_zip(tmp_path / "z64.zip", entries, declared, decoy=decoy)

    assert formats.zip_directory_too_large(path)


def test_zip64_directories_at_the_limit_are_not_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(formats, "MAX_ZIP_MEMBERS", 10)

    assert not formats.zip_directory_too_large(zip64_directory_zip(tmp_path / "ok.zip", 10, 10))


@pytest.mark.parametrize("data", [b"", b"PK\x05\x06", b"x" * 100, b"PK\x05\x06" + b"\x00" * 17])
def test_truncated_or_foreign_files_are_not_called_oversized(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "junk.zip"
    path.write_bytes(data)

    assert not formats.zip_directory_too_large(path)


def test_zip_directories_at_the_limit_still_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import archives

    monkeypatch.setattr(formats, "MAX_ZIP_MEMBERS", 10)
    with archives.open_zip(central_directory_zip(tmp_path / "ten.zip", 10, 10)) as archive:
        assert len(archive.infolist()) == 10

    monkeypatch.setattr(formats, "MAX_ZIP_DIRECTORY_BYTES", 100)
    with pytest.raises(archives.ArchiveError, match="中央目录超过"):
        archives.open_zip(central_directory_zip(tmp_path / "big.zip", 3, 3))
