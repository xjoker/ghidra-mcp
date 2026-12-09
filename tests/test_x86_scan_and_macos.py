from __future__ import annotations

import json
from pathlib import Path
import plistlib
import struct
from types import SimpleNamespace
import zipfile

import pytest

from ghidra_mcp import macho, macos_app
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.memory_cache import (
    MappedBlockMeta,
    MemoryMirror,
    scan_x86_32_abs_refs,
    scan_x86_64_rip_refs,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.files import register_file_tools
from ghidra_mcp.tools.listing import register_listing_tools
from ghidra_mcp.tools.navigation import ToolInputError

# ---- helpers ----------------------------------------------------------------


def _make_mirror(tmp_path: Path, base: int, payload: bytes, name: str = "prog") -> MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    meta_path = tmp_path / f"{name}.mcp_mem.meta.json"
    bin_path.write_bytes(payload)
    start_text = f"{base:08x}"
    meta_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "total_bytes": len(payload),
                "blocks": [{"start": start_text, "size": len(payload), "file_offset": 0}],
            }
        ),
        encoding="utf-8",
    )
    return MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta(start_text=start_text, size=len(payload), file_offset=0),),
        len(payload),
    )


def _rel32(ins_end: int, target: int) -> bytes:
    return struct.pack("<i", target - ins_end)


def _build_codedirectory(
    identifier: str,
    *,
    team_id: str | None = None,
    flags: int = 0,
    version: int = 0x20400,
) -> bytes:
    ident_bytes = identifier.encode("utf-8") + b"\x00"
    team_bytes = (team_id.encode("utf-8") + b"\x00") if team_id is not None else b""
    header_size = 52
    ident_offset = header_size
    team_offset = (ident_offset + len(ident_bytes)) if team_id is not None else 0
    total_len = header_size + len(ident_bytes) + len(team_bytes)
    header = struct.pack(
        ">IIIIIIIII4BIII",
        macho.CSMAGIC_CODEDIRECTORY,
        total_len,
        version,
        flags,
        total_len,  # hashOffset
        ident_offset,
        0,  # nSpecialSlots
        0,  # nCodeSlots
        0,  # codeLimit
        32,  # hashSize
        2,  # hashType (SHA256)
        0,  # platform
        12,  # pageSize
        0,  # spare2
        0,  # scatterOffset
        team_offset,
    )
    return header + ident_bytes + team_bytes


def _build_superblob(blobs: list[tuple[int, int, bytes]]) -> bytes:
    """blobs: (slot, magic, raw_or_payload).

    For CSMAGIC_CODEDIRECTORY, pass full CodeDirectory blob (already includes magic+length);
    for other magics, pass payload bytes and magic+length are prepended.
    """

    header_len = 12 + 8 * len(blobs)
    index = b""
    body = b""
    for slot, magic, data in blobs:
        if magic == macho.CSMAGIC_CODEDIRECTORY:
            entry = data
        else:
            entry = struct.pack(">II", magic, 8 + len(data)) + data
        index += struct.pack(">II", slot, header_len + len(body))
        body += entry
    return (
        struct.pack(">III", macho.CSMAGIC_EMBEDDED_SIGNATURE, header_len + len(body), len(blobs))
        + index
        + body
    )


def _build_lc_dylib(cmd: int, name: str) -> bytes:
    raw = name.encode("utf-8") + b"\x00"
    size = (24 + len(raw) + 7) & ~7
    return struct.pack("<IIIIII", cmd, size, 24, 0, 0x00010000, 0x00010000) + raw.ljust(
        size - 24, b"\x00"
    )


def _build_lc_rpath(path: str) -> bytes:
    raw = path.encode("utf-8") + b"\x00"
    size = (12 + len(raw) + 7) & ~7
    return struct.pack("<III", macho.LC_RPATH, size, 12) + raw.ljust(size - 12, b"\x00")


def _build_thin_macho64(
    *,
    cpu_type: int = 0x0100000C,
    cpu_subtype: int = 0,
    dylibs: list[tuple[int, str]] | None = None,
    rpaths: list[str] | None = None,
    code_sig: bytes | None = None,
) -> bytes:
    cmds: list[bytes] = []
    for cmd, name in dylibs or []:
        cmds.append(_build_lc_dylib(cmd, name))
    for rp in rpaths or []:
        cmds.append(_build_lc_rpath(rp))

    sig_cmd_size = 16 if code_sig is not None else 0
    cmds_bytes_pre = b"".join(cmds)
    sig_offset = 32 + len(cmds_bytes_pre) + sig_cmd_size
    if code_sig is not None:
        cmds.append(struct.pack("<IIII", macho.LC_CODE_SIGNATURE, 16, sig_offset, len(code_sig)))
    all_cmds = b"".join(cmds)
    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        cpu_type,
        cpu_subtype,
        2,  # MH_EXECUTE
        len(cmds),
        len(all_cmds),
        0x00200085,  # PIE | TWOLEVEL | DYLDLINK | NOUNDEFS
        0,  # reserved
    )
    return header + all_cmds + (code_sig or b"")


def _build_fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    header_size = 8 + 20 * len(slices)
    offset = (header_size + 0xFFF) & ~0xFFF
    table = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    body = bytearray(b"\x00" * (offset - header_size))
    for cpu, sub, data in slices:
        table += struct.pack(">iiIII", cpu, sub, offset, len(data), 12)
        body += data
        pad = (-len(data)) & 0xFFF
        body += b"\x00" * pad
        offset += len(data) + pad
    return bytes(table) + bytes(body)


# ---- x86_64 RIP-relative & direct rel32 scanner tests -----------------------


def test_scan_x86_64_rip_refs_all_encodings_and_negative_disp(tmp_path: Path) -> None:
    base = 0x100000
    target = 0x105000
    buf = bytearray()
    expected_starts: list[int] = []

    def emit(prefix_and_op: bytes, *, imm: bytes = b"") -> None:
        start = base + len(buf)
        ins_end = start + len(prefix_and_op) + 4 + len(imm)
        buf.extend(prefix_and_op)
        buf.extend(_rel32(ins_end, target))
        buf.extend(imm)
        expected_starts.append(start)

    # lea rax, [rip + disp32]
    emit(bytes.fromhex("48 8d 05"))
    # mov rcx, [rip + disp32]
    emit(bytes.fromhex("48 8b 0d"))
    # cmp byte ptr [rip + disp32], 0x01  (80 3D + imm8)
    emit(bytes.fromhex("80 3d"), imm=b"\x01")
    # test dword ptr [rip + disp32], 0x12345678  (F7 05 + imm32)
    emit(bytes.fromhex("f7 05"), imm=struct.pack("<I", 0x12345678))
    # imul eax, dword ptr [rip + disp32], 0x11223344  (69 05 + imm32)
    emit(bytes.fromhex("69 05"), imm=struct.pack("<I", 0x11223344))
    # 66 69 05 + imm16 (operand-size override)
    emit(bytes.fromhex("66 69 05"), imm=struct.pack("<H", 0x1234))
    # call qword ptr [rip + disp32]  (FF 15)
    emit(bytes.fromhex("ff 15"))
    # call rel32  (E8)
    emit(bytes.fromhex("e8"))
    # jmp rel32   (E9)
    emit(bytes.fromhex("e9"))
    # je rel32    (0F 84)
    emit(bytes.fromhex("0f 84"))
    # VEX 2-byte: vmovups xmm0, [rip + disp32]  (C5 F8 10 05)
    emit(bytes.fromhex("c5 f8 10 05"))
    # VEX 3-byte: vpalignr xmm0, xmm0, [rip + disp32], 4  (C4 E3 79 0F 05 + imm8)
    emit(bytes.fromhex("c4 e3 79 0f 05"), imm=b"\x04")

    mirror = _make_mirror(tmp_path, base, bytes(buf), name="x86_64_pos")
    try:
        matches = scan_x86_64_rip_refs(mirror, target, base, base + len(buf) - 1, limit=100)
        assert matches is not None
        got = [int(item["from"], 16) for item in matches]
        assert got == expected_starts
        assert all(item["source"] == "mmap_x86_64_scan" for item in matches)
    finally:
        mirror.close()

    # Negative displacement (target < base)
    neg_target = 0x0FC000
    neg_buf = bytearray()
    neg_start = base
    # 48 8d 05 <neg disp32>
    neg_buf.extend(bytes.fromhex("48 8d 05"))
    neg_buf.extend(_rel32(neg_start + 7, neg_target))
    # e8 <neg rel32>
    call_start = base + len(neg_buf)
    neg_buf.extend(b"\xe8")
    neg_buf.extend(_rel32(call_start + 5, neg_target))

    neg_mirror = _make_mirror(tmp_path, base, bytes(neg_buf), name="x86_64_neg")
    try:
        matches = scan_x86_64_rip_refs(
            neg_mirror, neg_target, base, base + len(neg_buf) - 1, limit=10
        )
        assert matches is not None
        assert [int(item["from"], 16) for item in matches] == [neg_start, call_start]
    finally:
        neg_mirror.close()


def test_scan_x86_64_rip_refs_2gib_o1_prune(tmp_path: Path) -> None:
    base = 0x100000000
    mirror = _make_mirror(tmp_path, base, b"\x90" * 64, name="prune")
    try:
        assert scan_x86_64_rip_refs(mirror, base + 0x90000000, base, base + 63) == []
        assert scan_x86_64_rip_refs(mirror, base - 0x90000000, base, base + 63) == []
    finally:
        mirror.close()


# ---- x86-32 absolute scanner tests ------------------------------------------


def test_scan_x86_32_abs_refs_finds_le32_occurrences(tmp_path: Path) -> None:
    base = 0x00401000
    target = 0x00409020
    packed = struct.pack("<I", target)
    # push imm32 (68 <addr>), mov eax, [addr] (A1 <addr>), padding, mov ebx, imm32 (BB <addr>)
    code = b"\x68" + packed + b"\xa1" + packed + b"\x90\x90" + b"\xbb" + packed
    mirror = _make_mirror(tmp_path, base, code, name="x86_32")
    try:
        matches = scan_x86_32_abs_refs(mirror, target, base, base + len(code) - 1, limit=10)
        assert matches is not None
        assert [int(item["from"], 16) for item in matches] == [
            base + 1,
            base + 6,
            base + 13,
        ]
        assert all(item["source"] == "mmap_x86_32_scan" for item in matches)
        # Out of 32-bit range returns []
        assert scan_x86_32_abs_refs(mirror, 0x1_0000_0000, base, base + len(code) - 1) == []
    finally:
        mirror.close()


# ---- listing.py x86_64 / x86_32 auto-dispatch + listing verification --------


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def getAddressSpace(self) -> str:
        return "ram"

    def subtract(self, other: _FakeAddr) -> int:
        return self._offset - other._offset

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self._offset + delta)

    def __str__(self) -> str:
        return f"{self._offset:08x}"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddr) and self._offset == other._offset

    def __hash__(self) -> int:
        return hash(self._offset)


def test_references_list_x86_64_listing_validation_exact_unverified_and_skip_mid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = 0x00400000
    target = 0x00402000

    # Construct 3 instructions:
    # 0x400000: verified lea rax, [rip+disp] (7 bytes) -> confidence="exact"
    # 0x400007: mid-instruction false hit inside an instruction starting at 0x400006 -> SKIPPED
    # 0x400010: unanalyzed lea rcx, [rip+disp] (7 bytes) -> confidence="unverified"
    buf = bytearray(b"\x90" * 0x20)
    buf[0:3] = bytes.fromhex("48 8d 05")
    buf[3:7] = _rel32(base + 7, target)
    buf[7:10] = bytes.fromhex("48 8b 0d")
    buf[10:14] = _rel32(base + 14, target)
    buf[0x10:0x13] = bytes.fromhex("48 8d 0d")
    buf[0x13:0x17] = _rel32(base + 0x17, target)

    mirror = _make_mirror(tmp_path, base, bytes(buf), name="x86_64_listing")

    class _FakeIns:
        def __init__(self, start: int) -> None:
            self._start = start

        def getAddress(self) -> _FakeAddr:
            return _FakeAddr(self._start)

    class _FakeListing:
        def getInstructionAt(self, addr: _FakeAddr):
            if addr.getOffset() == base:
                return _FakeIns(base)
            return None

        def getInstructionContaining(self, addr: _FakeAddr):
            off = addr.getOffset()
            if base <= off < base + 7:
                return _FakeIns(base)
            if base + 6 <= off < base + 14:
                # 0x400007 lies inside an instruction starting at 0x400006
                return _FakeIns(base + 6)
            return None

    class _FakeRefMgr:
        def getReferencesFrom(self, _addr):
            return []

        def getReferencesTo(self, _addr):
            return []

    class _FakeLang:
        def getInstructionAlignment(self) -> int:
            return 1

    class _FakeProgram:
        def getLanguageID(self) -> str:
            return "x86:LE:64:default"

        def getLanguage(self) -> _FakeLang:
            return _FakeLang()

        def getReferenceManager(self) -> _FakeRefMgr:
            return _FakeRefMgr()

        def getListing(self) -> _FakeListing:
            return _FakeListing()

    class _FakeAPI:
        def toAddr(self, text: str) -> _FakeAddr:
            return _FakeAddr(int(text, 16))

        def getCurrentProgram(self) -> _FakeProgram:
            return _FakeProgram()

    class _FakeWorkspace:
        def get(self, _program_id: str) -> _FakeAPI:
            return _FakeAPI()

        def get_memory_mirror(self, _program_id: str) -> MemoryMirror:
            return mirror

    try:
        registry = ToolRegistry()
        register_listing_tools(registry, _FakeWorkspace())  # type: ignore[arg-type]
        ref_list = {t.name: t.handler for t in registry.enabled_tools()}["references_list"]

        res = ref_list(
            "p1",
            f"{target:08x}",
            direction="to",
            scan_start=f"{base:08x}",
            scan_end=f"{base + len(buf) - 1:08x}",
        )
        refs = res["references"]
        assert [(r["from"], r["confidence"]) for r in refs] == [
            (f"{base:08x}", "exact"),
            (f"{base + 0x10:08x}", "unverified"),
        ]
        assert res["coverage"]["scan"]["source"] == "mmap_x86_64_scan"
    finally:
        mirror.close()


# ---- Mach-O parse_code_signature, dylib_hijack_risks, macho.parse -----------


def test_macho_parse_code_signature_and_dylib_hijack_risks() -> None:
    entitlements_dict = {
        "com.apple.security.app-sandbox": True,
        "com.apple.security.network.client": True,
    }
    ent_xml = plistlib.dumps(entitlements_dict, fmt=plistlib.FMT_XML)
    flags = macho.CS_RUNTIME | macho.CS_LIBRARY_VALIDATION | macho.CS_KILL
    cd = _build_codedirectory("com.example.demo", team_id="ABCDE12345", flags=flags)
    superblob = _build_superblob(
        [
            (0, macho.CSMAGIC_CODEDIRECTORY, cd),
            (5, macho.CSMAGIC_EMBEDDED_ENTITLEMENTS, ent_xml),
        ]
    )

    parsed = macho.parse_code_signature(b"\x00" * 16 + superblob, 16, len(superblob))
    assert parsed["present"] is True
    assert parsed["identifier"] == "com.example.demo"
    assert parsed["team_id"] == "ABCDE12345"
    assert parsed["flags"] == {
        "hardened_runtime": True,
        "library_validation": True,
        "adhoc": False,
        "kill": True,
    }
    assert parsed["entitlements"] == entitlements_dict
    assert "com.apple.security.app-sandbox" in str(parsed["entitlements_xml"])

    # Hardened + library validation protects weak dylib & normal @rpath
    dylibs = [
        {"kind": "weak", "name": "/usr/lib/liboptional.dylib"},
        {"kind": "load", "name": "@rpath/libfoo.dylib"},
    ]
    assert macho.dylib_hijack_risks(dylibs, ["@executable_path/../Frameworks"], parsed) == []

    # Without hardened_runtime / library_validation: flags weak dylib + @rpath + /tmp rpath
    adhoc_cd = _build_codedirectory("com.example.adhoc", flags=macho.CS_ADHOC)
    adhoc_sig = macho.parse_code_signature(
        _build_superblob([(0, macho.CSMAGIC_CODEDIRECTORY, adhoc_cd)]),
        0,
        len(_build_superblob([(0, macho.CSMAGIC_CODEDIRECTORY, adhoc_cd)])),
    )
    risks = macho.dylib_hijack_risks(dylibs, ["@executable_path/../Frameworks", "/tmp/evil"], adhoc_sig)
    assert any("weak dylib" in r for r in risks)
    assert any("@rpath import" in r for r in risks)
    assert any("/tmp/evil" in r for r in risks)

    # macho.parse integrates code_signature and dylib_hijack_risks
    thin = _build_thin_macho64(
        dylibs=[
            (macho.LC_LOAD_WEAK_DYLIB, "/usr/local/lib/libweak.dylib"),
            (macho.LC_LOAD_DYLIB, "@rpath/libbar.dylib"),
        ],
        rpaths=["@executable_path/../Frameworks"],
        code_sig=_build_superblob([(0, macho.CSMAGIC_CODEDIRECTORY, adhoc_cd)]),
    )
    full = macho.parse(thin)
    assert full["code_signature"]["identifier"] == "com.example.adhoc"
    assert full["code_signature"]["flags"]["adhoc"] is True
    assert len(full["dylib_hijack_risks"]) >= 2


# ---- macOS .app inspect + bundle_inspect + file_inspect fat_slices ----------


def test_inspect_macos_app_and_bundle_inspect_and_fat_slices(tmp_path: Path) -> None:
    ent_xml = plistlib.dumps({"com.apple.security.app-sandbox": True}, fmt=plistlib.FMT_XML)
    cd = _build_codedirectory(
        "com.example.macapp",
        team_id="TEAM987654",
        flags=macho.CS_RUNTIME | macho.CS_LIBRARY_VALIDATION,
    )
    sig = _build_superblob(
        [
            (0, macho.CSMAGIC_CODEDIRECTORY, cd),
            (5, macho.CSMAGIC_EMBEDDED_ENTITLEMENTS, ent_xml),
        ]
    )
    arm64_slice = _build_thin_macho64(cpu_type=0x0100000C, cpu_subtype=0, code_sig=sig)
    x64_slice = _build_thin_macho64(cpu_type=0x01000007, cpu_subtype=3, code_sig=sig)
    fat_exec = _build_fat_macho([(0x0100000C, 0, arm64_slice), (0x01000007, 3, x64_slice)])

    info_plist = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.macapp",
            "CFBundleExecutable": "MacDemo",
            "CFBundleShortVersionString": "2.3.1",
            "CFBundleVersion": "42",
            "LSMinimumSystemVersion": "13.0",
        },
        fmt=plistlib.FMT_XML,
    )
    app_zip = tmp_path / "MacDemo.app.zip"
    with zipfile.ZipFile(app_zip, "w") as zf:
        zf.writestr("MacDemo.app/Contents/Info.plist", info_plist)
        zf.writestr("MacDemo.app/Contents/MacOS/MacDemo", fat_exec)
        zf.writestr("MacDemo.app/Contents/XPCServices/Helper.xpc/Contents/Info.plist", b"{}")
        zf.writestr("MacDemo.app/Contents/Library/LoginItems/Launcher.app/Contents/Info.plist", b"{}")
        zf.writestr(
            "MacDemo.app/Contents/Library/LaunchDaemons/com.example.daemon.plist", b"<plist/>"
        )
        zf.writestr("MacDemo.app/Contents/PlugIns/Share.appex/Contents/Info.plist", b"{}")
        zf.writestr("MacDemo.app/Contents/Frameworks/CoreKit.framework/CoreKit", b"stub")

    report = macos_app.inspect_macos_app(app_zip)
    assert report["bundle_type"] == "macos_app"
    assert report["app"]["bundle_id"] == "com.example.macapp"
    assert report["app"]["executable"] == "MacDemo"
    assert report["app"]["version"] == "2.3.1"
    assert report["app"]["min_system_version"] == "13.0"
    assert report["code_signature"]["team_id"] == "TEAM987654"
    assert report["entitlements"] == {"com.apple.security.app-sandbox": True}
    assert [s["arch"] for s in report["fat_slices"]] == ["arm64", "x86_64"]
    assert report["XPCServices"] == ["Helper.xpc"]
    assert report["LoginItems"] == ["Launcher.app"]
    assert report["LaunchDaemons"] == ["com.example.daemon.plist"]
    assert report["PlugIns"] == ["Share.appex"]
    assert report["Frameworks"] == ["CoreKit.framework"]

    # Test tools/files.py: bundle_inspect & file_inspect(macho_fat)
    store = FileStore(tmp_path / "store")
    transfer = FileTransfer(
        store=store,
        tickets=TransferTickets(ttl_seconds=900),
        public_url="http://127.0.0.1:8080",
        max_upload_bytes=100 * 1024 * 1024,
    )
    registry = ToolRegistry(enabled_groups=("internal",))
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: set()), transfer)
    tools = {t.name: t.handler for t in registry.all_tools()}

    def _put(filename: str, data: bytes) -> str:
        return store.add_export(filename, lambda stream: stream.write(data), kind="upload").file_id

    app_fid = _put("MacDemo.app.zip", app_zip.read_bytes())
    dispatched = tools["bundle_inspect"](app_fid)
    assert dispatched["bundle_type"] == "macos_app"
    assert dispatched["app"]["bundle_id"] == "com.example.macapp"

    # Synthetic ASAR archive
    asar_manifest = json.dumps(
        {"files": {"index.js": {"size": 12, "offset": "0"}, "lib": {"files": {"a.js": {"size": 4, "offset": "12"}}}}}
    ).encode("utf-8")
    padded_len = (len(asar_manifest) + 3) & ~3
    asar_header = struct.pack("<IIII", 4, padded_len + 8, padded_len + 4, len(asar_manifest))
    asar_bytes = asar_header + asar_manifest.ljust(padded_len, b"\x00") + b"0123456789abcdef"
    asar_fid = _put("app.asar", asar_bytes)
    asar_report = tools["bundle_inspect"](asar_fid)
    assert asar_report["bundle_type"] == "asar"
    assert [m["path"] for m in asar_report["members"]] == ["index.js", "lib/a.js"]

    # Fat Mach-O file_inspect exposes fat_slices summary
    fat_fid = _put("universal_bin", fat_exec)
    fat_report = tools["file_inspect"](fat_fid)
    assert fat_report["format"]["format"] == "macho_fat"
    assert [s["arch"] for s in fat_report["fat_slices"]] == ["arm64", "x86_64"]

    # Unsupported file produces clean audited ToolInputError
    plain_fid = _put("notes.txt", b"hello world")
    with pytest.raises(ToolInputError, match="bundle_inspect"):
        tools["bundle_inspect"](plain_fid)
