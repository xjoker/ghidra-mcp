from __future__ import annotations

import errno
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import types
import zipfile
import zlib

import pytest

from ghidra_mcp import apk, archives, elf, ext_archives, formats, ipa, objc_chained
from ghidra_mcp.archives import ArchiveError
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    execute_sandbox_script,
)

MIB = 1024 * 1024


# =============================================================================
# Sandbox (S1-S7, LOW-1/2/3)
# =============================================================================

_LISTS = "a = [1]\nb = [1]\nfor _ in range(60):\n    a = [a, a]\n    b = [b, b]\n"
_TUPLE = "t = (1,)\nfor _ in range(60):\n    t = (t, t)\n"


@pytest.mark.parametrize(
    "code",
    [
        _LISTS + "a == b",
        _LISTS + "a < b",
        _LISTS + "a in [b]",
        _LISTS + "[b].index(a)",
        _TUPLE + "{t: 1}",
        _TUPLE + "{t}",
        _TUPLE + "set([t])",
        _TUPLE + "s = set()\ns.update([t])",
        _TUPLE + "dict([(t, 1)])",
        _TUPLE + "{}.get(t)",
        _TUPLE + "{}.pop(t, None)",
        _TUPLE + "{}.setdefault(t, 1)",
        _LISTS + "sorted([a, b])",
        _LISTS + "min(a, b)",
        _LISTS + "max([a, b])",
    ],
)
def test_s1_shared_structure_compare_and_hash_are_budgeted(code: str) -> None:
    t0 = time.monotonic()
    with pytest.raises(SandboxError):
        execute_sandbox_script(code, ghidra_api={}, limits=SandboxLimits(timeout_seconds=2.0))
    assert time.monotonic() - t0 < 2.0


@pytest.mark.parametrize(
    "code",
    [
        "a = []\nb = [0] * 50000\nfor _ in range(3):\n    a[0:0] += b",
        "a = bytearray()\nb = b'x' * 100000\nfor _ in range(3):\n    a[0:0] += b",
    ],
)
def test_s2_augmented_slice_assignment_enforces_size(code: str) -> None:
    with pytest.raises(SandboxError):
        execute_sandbox_script(code, ghidra_api={})


@pytest.mark.parametrize(
    "code",
    [
        "import math\nx = math.prod([10**6], start='A')",
        "x = round(1, -10**5)",
        "import itertools\nx = itertools.combinations([1], 10**6)",
        "import itertools\nx = itertools.combinations_with_replacement([1], 10**6)",
        "import itertools\nx = itertools.permutations([1], 10**6)",
        "import math\nx = math.lcm(*[(1 << 1000) ** 60 - k for k in range(1, 6)])",
    ],
)
def test_s3_s4_c_builtins_have_argument_and_result_caps(code: str) -> None:
    with pytest.raises(SandboxError):
        execute_sandbox_script(code, ghidra_api={})


@pytest.mark.parametrize("pattern", [r"(a+)\1b", r"(a*)\1\1b", r"(?P<x>\w+)(?P=x)!"])
def test_s5_backreference_to_variable_group_is_rejected(pattern: str) -> None:
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script(f"import re\nre.compile({pattern!r})", ghidra_api={})


def test_s5_fixed_width_backreference_still_allowed() -> None:
    out = execute_sandbox_script(
        r"import re" + "\n" + r"result = bool(re.search(r'(\d\d)-\1', '42-42'))",
        ghidra_api={},
    )
    assert out["result"] is True


def test_s6_partial_accumulate_uses_checked_add() -> None:
    code = "import itertools\ns = 'A' * 100000\nresult = list(itertools.accumulate([s, s, s]))"
    with pytest.raises(SandboxError):
        execute_sandbox_script(code, ghidra_api={})


def test_s7_oversized_source_and_literal_rejected() -> None:
    with pytest.raises(SandboxError):
        execute_sandbox_script("x = 0x" + "f" * 300_000, ghidra_api={})
    with pytest.raises(SandboxError):
        execute_sandbox_script("x = 0x" + "f" * 20_000, ghidra_api={})


def test_low1_finally_return_does_not_swallow_sandbox_error() -> None:
    code = (
        "def f():\n"
        "    try:\n"
        "        x = 'A' * 1000000\n"
        "    finally:\n"
        "        return 42\n"
        "result = f()\n"
    )
    with pytest.raises(SandboxError):
        execute_sandbox_script(code, ghidra_api={})


def test_low2_script_cannot_override_deadline_or_cancel_event() -> None:
    seen: dict[str, object] = {}

    def fake_tool(x: int, deadline: float | None = None, cancel_event: object = None) -> int:
        seen["deadline"] = deadline
        seen["cancel_event"] = cancel_event
        return x

    out = execute_sandbox_script(
        "result = ghidra.fake_tool(7, deadline=9999999999.0, cancel_event=None)",
        ghidra_api={"fake_tool": fake_tool},
    )
    assert out["result"] == 7
    assert seen["deadline"] != 9999999999.0
    assert seen["cancel_event"] is not None


def test_low3_large_int_result_serializes_without_value_error() -> None:
    code = "result = (10 ** 1000) * (10 ** 1000) * (10 ** 1000) * (10 ** 1000) * (10 ** 1000)"
    out = execute_sandbox_script(code, ghidra_api={})
    assert isinstance(out["result"], str)
    assert out["result"].startswith("0x")


def test_ordinary_sandbox_scripts_still_work() -> None:
    code = (
        "import math, itertools\n"
        "a = [1, 2]\n"
        "a[0:1] += [9]\n"
        "result = [a, [1, [2]] == [1, [2]], (1, 2) in {(1, 2): 0},"
        " math.prod([2, 3]), round(1.234, 2), math.lcm(12, 18),"
        " list(itertools.accumulate([1, 2, 3]))]"
    )
    out = execute_sandbox_script(code, ghidra_api={})
    assert out["result"] == [[1, 9, 2], True, True, 6, 1.23, 36, [1, 3, 6]]


# =============================================================================
# ZIP / Formats (Z1, F1)
# =============================================================================


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_z1_non_deflate_member_rejected_by_open_member(tmp_path: Path, method: int) -> None:
    path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(path, "w", compression=method) as zf:
        zf.writestr("lib/arm64-v8a/libx.so", b"\x7fELF" + b"\x00" * 1024)
    with archives.open_zip(path) as zf:
        info = zf.infolist()[0]
        assert archives.sniff(zf, info) == formats.UNKNOWN
        with pytest.raises(ArchiveError):
            archives.open_member(zf, info)
        with pytest.raises(ArchiveError):
            archives.read_member(zf, info.filename, 1024 * 1024)


def test_f1_unsupported_zip_version_is_a_controlled_error(tmp_path: Path) -> None:
    path = tmp_path / "v99.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("a", b"abcd")
    raw = bytearray(path.read_bytes())
    raw[raw.find(b"PK\x01\x02") + 6] = 99
    path.write_bytes(raw)
    assert formats.detect_path(path) == formats.UNKNOWN
    with pytest.raises(ArchiveError):
        archives.open_zip(path)


# =============================================================================
# ELF (E1)
# =============================================================================


def test_e1_cstring_honours_limit_without_nul() -> None:
    assert elf._cstring(b"A" * 5000, 0) == "A" * 1024
    assert elf._cstring(b"abc\0def", 0) == "abc"
    assert elf._cstring(b"abc", 1) == "bc"


def test_e1_section_names_are_bounded() -> None:
    names, count = b"A" * 65536, 200
    shoff = 64 + len(names)
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, count, 0
    )
    section = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, 64, len(names), 0, 0, 1, 0)
    blob = header + names + section * count
    layout = elf._read_header(lambda off, n: blob[off : off + n], len(blob))
    assert len(layout.sections) == count
    assert max(len(s.name) for s in layout.sections) <= 1024


# =============================================================================
# Extended Archives (A1-A5, Z7)
# =============================================================================


def _pyinstaller(blob: bytes, names: list[str], cflag: int, ulen: int) -> bytes:
    toc = b""
    for name in names:
        raw = name.encode() + b"\0"
        toc += struct.pack(">iiiiBc", 18 + len(raw), 0, len(blob), ulen, cflag, b"x") + raw
    cookie = struct.pack(
        ">8siiii",
        b"MEI\x0c\x0b\x0a\x0b\x0e",
        len(blob) + len(toc) + 24,
        len(blob),
        len(toc),
        312,
    )
    return blob + toc + cookie


def test_a1_pyinstaller_budget_is_cumulative(tmp_path: Path) -> None:
    names = [f"m{i}" for i in range(8)]
    path = tmp_path / "bomb"
    path.write_bytes(_pyinstaller(zlib.compress(bytes(4 * MIB)), names, 1, 4 * MIB))
    with pytest.raises(ArchiveError):
        ext_archives._inspect_pyinstaller_path(path, max_bytes=8 * MIB, want_data=set(names))


def test_a1_pyinstaller_checks_stored_length(tmp_path: Path) -> None:
    path = tmp_path / "stored"
    path.write_bytes(_pyinstaller(bytes(2 * MIB), ["m"], 0, 0))
    with pytest.raises(ArchiveError):
        ext_archives._inspect_pyinstaller_path(path, max_bytes=MIB, want_data={"m"})


def _ar_header(name: str, size: int) -> bytes:
    return f"{name:<16}{0:<12}{0:<6}{0:<6}{0:<8}{size:<10}".encode() + b"`\n"


def test_a2_ar_member_count_is_capped() -> None:
    data = b"!<arch>\n" + _ar_header("x", 0) * (ext_archives.MAX_ARCHIVE_MEMBERS + 1)
    with pytest.raises(ArchiveError):
        ext_archives._parse_ar_entries(io.BytesIO(data))


def test_a2_ar_extended_name_is_capped() -> None:
    data = b"!<arch>\n" + _ar_header(f"#1/{MIB}", MIB) + b"A" * MIB
    with pytest.raises(ArchiveError):
        ext_archives._parse_ar_entries(io.BytesIO(data))


@pytest.mark.parametrize("offset,length", [(0, -1), (0, -2), (10**30, 4), (0, 10**30)])
def test_a3_pkg_rejects_bad_ranges(tmp_path: Path, offset: int, length: int) -> None:
    toc = zlib.compress(
        (
            "<xar><toc><file><name>Payload</name><type>file</type><data>"
            f"<offset>{offset}</offset><length>{length}</length>"
            "</data></file></toc></xar>"
        ).encode()
    )
    path = tmp_path / "x.pkg"
    path.write_bytes(b"xar!" + struct.pack(">HHQQI", 28, 1, len(toc), 4096, 0) + toc + bytes(64))
    with pytest.raises(ArchiveError):
        ext_archives._inspect_pkg_path(path, max_bytes=MIB)


@pytest.mark.parametrize("field", [6, 11])
def test_a4_cpio_rejects_signed_hex(field: int) -> None:
    fields = [b"00000000"] * 13
    fields[1], fields[11] = b"000081a4", b"00000002"
    fields[field] = b"-000006e"
    data = b"070701" + b"".join(fields) + b"a\0" + bytes(512)
    with pytest.raises(ArchiveError):
        ext_archives._parse_cpio_newc(data, fmt_name="cpio", max_bytes=MIB)


def _asar(path: Path, meta: bytes) -> Path:
    path.write_bytes(struct.pack("<4I", 4, 8 + len(meta), 4 + len(meta), len(meta)) + meta + bytes(16))
    return path


@pytest.mark.parametrize("size", ["abc", None, [], float("inf"), True])
def test_a5_asar_bad_size_is_archive_error(tmp_path: Path, size: object) -> None:
    meta = json.dumps({"files": {"a": {"offset": "0", "size": size}}}).encode()
    with pytest.raises(ArchiveError):
        ext_archives._inspect_asar_path(_asar(tmp_path / "x.asar", meta), max_bytes=MIB)


def test_a5_asar_deep_json_is_archive_error(tmp_path: Path) -> None:
    depth = 10_000
    meta = b'{"files":' + b'{"a":' * depth + b"1" + b"}" * depth + b"}"
    with pytest.raises(ArchiveError):
        ext_archives._inspect_asar_path(_asar(tmp_path / "d.asar", meta), max_bytes=MIB)


def test_z7_7zz_bounded_output_rejects_overflow() -> None:
    cmd = [sys.executable, "-c", "import sys; sys.stdout.write('A' * 200000)"]
    with pytest.raises(ArchiveError, match="安全上限"):
        ext_archives._run_7zz_bounded(cmd, timeout=10, max_output_bytes=65536)


def test_z7_7zz_extract_passes_spd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen_cmds: list[list[str]] = []
    monkeypatch.setattr(ext_archives.shutil, "which", lambda _name: "/usr/bin/7zz")
    monkeypatch.setattr(
        ext_archives,
        "_7zz_preflight",
        lambda *_a, **_kw: (
            ext_archives.ArchiveInspection("7z", [], []),
            {"a*b.so": "a*b.so"},
        ),
    )

    def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        out_flag = next(arg for arg in cmd if arg.startswith("-o"))
        out_file = Path(out_flag[2:]) / "a*b.so"
        out_file.write_bytes(b"ELFDATA")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ext_archives.subprocess, "run", fake_run)
    _, ext = ext_archives._inspect_7zz_path(tmp_path / "x.7z", "7z", max_bytes=MIB, want_data={"a*b.so"})
    assert ext == {"a*b.so": b"ELFDATA"}
    assert seen_cmds and "-spd" in seen_cmds[0]


# =============================================================================
# IPA / APK (I1, I2, I3, P1)
# =============================================================================


@pytest.mark.parametrize(
    "blob",
    [
        b'<?xml version="1.0"?><plist><dict>',
        b'<?xml version="1.0"?><plist><date>nope</date></plist>',
    ],
)
def test_i1_malformed_plist_returns_none(blob: bytes) -> None:
    assert ipa._load_plist(blob) is None


def test_i2_app_dir_scan_is_not_quadratic() -> None:
    names = [f"Payload/x{i}.app/a" for i in range(30_000)]
    start = time.perf_counter()
    with pytest.raises(ipa.IpaError):
        ipa._app_dir(names)
    assert time.perf_counter() - start < 1.0


def test_i3_ipa_read_budget_enforces_byte_limit() -> None:
    budget = ipa._IpaReadBudget(max_bytes=16, budget_seconds=10.0)
    reader = ipa._ForwardReader(io.BytesIO(b"A" * 64), budget=budget)
    assert reader.read(0, 10) == b"A" * 10
    with pytest.raises(ipa.IpaError):
        reader.read(10, 10)


@pytest.mark.parametrize("value", ["²", "٣", "9" * 5000])
def test_p1_apk_int_rejects_hostile_digits(value: str) -> None:
    assert apk._int(value) is None
    assert apk._int("34") == 34


# =============================================================================
# Transfer Routes (T1-partial: ENOSPC -> 507)
# =============================================================================


def test_t1_enospc_maps_to_http_507(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from starlette.applications import Starlette
    from starlette.testclient import TestClient

    from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
    from ghidra_mcp.transfer_routes import register_transfer_routes

    store = FileStore(tmp_path / "files")
    tickets = TransferTickets(ttl_seconds=60)
    transfer = FileTransfer(store=store, tickets=tickets, public_url="http://test", max_upload_bytes=MIB)

    class _MiniApp:
        def __init__(self) -> None:
            self.starlette = Starlette()

        def custom_route(self, path: str, *, methods: list[str], include_in_schema: bool = False):
            del include_in_schema

            def deco(fn):
                self.starlette.add_route(path, fn, methods=methods)
                return fn

            return deco

    mini = _MiniApp()
    register_transfer_routes(mini, transfer)

    file_id = store.reserve_upload("sample.bin")
    token, _ = tickets.issue("upload", file_id)

    async def boom(*_a: object, **_kw: object) -> object:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(store, "write_upload", boom)

    client = TestClient(mini.starlette)
    resp = client.put(
        f"/files/{file_id}",
        content=b"hello",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 507
    assert resp.json()["error"] == "insufficient_storage"


# =============================================================================
# ObjC Chained Fixups (O1 deadline in method loop, H5 JPype JArray)
# =============================================================================


def test_o1_parse_method_list_respects_budget_expired() -> None:
    # Build a synthetic classic method list of 512 entries; expire after 1st check
    cnt = 512
    list_va = 0x1000
    body = struct.pack("<II", 24, cnt) + b"\x00" * (cnt * 24)
    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda va, n: body[va - list_va : va - list_va + n] if va >= list_va else None,
        mapped_ranges=((list_va, list_va + len(body)),),
        exec_ranges=((list_va, list_va + len(body)),),
        image_base=0,
        slide=0,
        big_endian=False,
    )
    checks = 0

    def expired() -> bool:
        nonlocal checks
        checks += 1
        return True

    res = objc_chained._parse_method_list_at_va(ctx, list_va, budget_expired=expired)
    assert res is None
    assert checks == 1


def test_h5_objc_chained_read_mem_uses_jarray_for_jpype_jobject(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeJObject:
        pass

    class _FakeBlock:
        def isInitialized(self) -> bool:
            return True

        def isOverlay(self) -> bool:
            return False

        def isExecute(self) -> bool:
            return True

        def getSize(self) -> int:
            return 0x1000

        def getStart(self) -> object:
            return types.SimpleNamespace(getOffset=lambda: 0x1000)

    class _FakeMemory(_FakeJObject):
        def getBlocks(self) -> list[object]:
            return [_FakeBlock()]

        def isBigEndian(self) -> bool:
            return False

        def getBytes(self, _addr: object, buf: object) -> int:
            assert isinstance(buf, _FakeJByteArray), "must pass JArray(JByte), not raw bytearray"
            for i in range(len(buf)):
                buf[i] = (0x80 + i) - 256  # signed Java byte
            return len(buf)

    class _FakeJByteArray(list):
        pass

    fake_jpype = types.SimpleNamespace(
        JObject=_FakeJObject,
        JByte=object(),
        isJVMStarted=lambda: True,
        JArray=lambda _t: (lambda n: _FakeJByteArray([0] * n)),
    )
    monkeypatch.setitem(sys.modules, "jpype", fake_jpype)

    class _FakeSpace:
        def getAddress(self, va: int) -> int:
            return va

    class _FakeAddrFactory:
        def getDefaultAddressSpace(self) -> _FakeSpace:
            return _FakeSpace()

    class _FakeProgram:
        def __init__(self, mem: _FakeMemory) -> None:
            self._mem = mem

        def getMemory(self) -> _FakeMemory:
            return self._mem

        def getAddressFactory(self) -> _FakeAddrFactory:
            return _FakeAddrFactory()

        def getImageBase(self) -> None:
            return None

    ctx = objc_chained.build_context_from_program(
        _FakeProgram(_FakeMemory()),
        api=None,
        image_base=0x1000,
    )
    assert ctx is not None
    assert ctx.read_bytes(0x1000, 4) == bytes([0x80, 0x81, 0x82, 0x83])
