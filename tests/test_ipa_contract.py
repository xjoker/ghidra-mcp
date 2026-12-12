from hashlib import sha256
import io
import json
from pathlib import Path
import plistlib
import struct
from types import SimpleNamespace
import zipfile

import pytest

from ghidra_mcp.registry import ToolRegistry

from test_file_transfer_contract import make_transfer, program_tools

ARM64 = 0x0100000C
ARM64E_SUB = 2
ENTITLEMENTS = {
    "get-task-allow": False,
    "com.apple.developer.associated-domains": ["applinks:example.com"],
}


def macho(*, cryptid: int | None = None, entitlements: dict | None = None, sub: int = 0) -> bytes:
    commands = b""
    count = 0
    if cryptid is not None:
        commands += struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x1000, cryptid, 0)
        count += 1
    payload = b""
    if entitlements is not None:
        xml = plistlib.dumps(entitlements)
        blob = struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml
        payload = struct.pack(">III", 0xFADE0CC0, 20 + len(blob), 1)
        payload += struct.pack(">II", 5, 20) + blob
        count += 1
    start = 32 + len(commands) + (16 if payload else 0)
    offset = start + 64
    if payload:
        commands += struct.pack("<IIII", 0x1D, 16, offset, len(payload))
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, sub, 2, count, len(commands), 0, 0)
    return header + commands + bytes(64) + payload


def fat(*slices: bytes) -> bytes:
    offset = 8 + 20 * len(slices)
    table, data = b"", b""
    for item in slices:
        offset += -offset % 16
        table += struct.pack(">iiIII", ARM64, 0, offset, len(item), 4)
        data += bytes(offset - 8 - 20 * len(slices) - len(data)) + item
        offset += len(item)
    return struct.pack(">II", 0xCAFEBABE, len(slices)) + table + data


def provision() -> bytes:
    profile = {
        "Name": "iOS Team Provisioning Profile",
        "TeamIdentifier": ["ABCDE12345"],
        "ExpirationDate": __import__("datetime").datetime(2030, 1, 2, 3, 4, 5),
        "ProvisionedDevices": ["a", "b"],
        "Entitlements": {"get-task-allow": True, "application-identifier": "ABCDE12345.x"},
    }
    return b"\x30\x82\xff\xff binary cms " + plistlib.dumps(profile) + b"\x00sig\x01"


def build_ipa(
    path: Path, *, encrypted: bool = False, extra: dict[str, bytes] | None = None
) -> Path:
    app = "Payload/Probe.app"
    info = {
        "CFBundleIdentifier": "com.example.probe",
        "CFBundleName": "Probe",
        "CFBundleShortVersionString": "1.2",
        "CFBundleVersion": "34",
        "CFBundleExecutable": "Probe",
        "MinimumOSVersion": "15.0",
        "UIDeviceFamily": [1, 2],
        "CFBundleURLTypes": [{"CFBundleURLName": "x", "CFBundleURLSchemes": ["probe"]}],
        "LSApplicationQueriesSchemes": ["tel"],
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "UIBackgroundModes": ["fetch"],
        "NSCameraUsageDescription": "scan",
    }
    members = {
        f"{app}/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_BINARY),
        f"{app}/Probe": fat(
            macho(cryptid=1 if encrypted else 0, entitlements=ENTITLEMENTS),
            macho(sub=ARM64E_SUB, cryptid=0),
        ),
        f"{app}/embedded.mobileprovision": provision(),
        f"{app}/Frameworks/Kit.framework/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.example.kit", "CFBundleExecutable": "KitBin"}
        ),
        f"{app}/Frameworks/Kit.framework/KitBin": macho(),
        f"{app}/Frameworks/libswift.dylib": macho(),
        f"{app}/PlugIns/Ext.appex/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.example.probe.ext", "CFBundleExecutable": "Ext"}
        ),
        f"{app}/PlugIns/Ext.appex/Ext": macho(),
        f"{app}/Watch/W.app/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.example.probe.watch", "CFBundleExecutable": "W"}
        ),
        f"{app}/Watch/W.app/W": macho(),
        f"{app}/readme.txt": b"not a macho at all, just text" * 4,
        f"{app}/fakeclass.dylib": b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x01" * 100,
        **(extra or {}),
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def tools_for(tmp_path: Path, *, max_upload: int = 10_000_000):
    from ghidra_mcp.tools.files import register_file_tools

    transfer, _ = make_transfer(tmp_path / "xfer", max_upload_bytes=max_upload)
    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(list_open=lambda: []), transfer)
    return {t.name: t.handler for t in registry.enabled_tools()}, transfer


def store_ipa(transfer, path: Path):
    return transfer.store.add_export(path.name, lambda s: s.write(path.read_bytes()), kind="upload")


def test_inspect_reports_app_security_and_components(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    stored = store_ipa(transfer, build_ipa(tmp_path / "a.ipa"))

    report = tools["ipa_inspect"](stored.file_id)

    assert report["app"]["bundle_id"] == "com.example.probe"
    assert report["app"]["version"] == "1.2" and report["app"]["build"] == "34"
    assert report["app"]["app_path"] == "Payload/Probe.app"
    assert report["app"]["device_family"] == ["iPhone", "iPad"]
    security = report["security"]
    assert security["url_schemes"][0]["schemes"] == ["probe"]
    assert security["queried_schemes"] == ["tel"]
    assert security["ats"]["allows_arbitrary_loads"] is True
    assert security["background_modes"] == ["fetch"]
    assert security["usage_descriptions"] == {"NSCameraUsageDescription": "scan"}
    assert security["associated_domains"] == ["applinks:example.com"]
    assert security["entitlements"]["get-task-allow"] is False
    profile = security["provisioning"]
    assert profile["team_id"] == "ABCDE12345" and profile["get_task_allow"] is True
    assert (
        profile["expiration_date"].startswith("2030-01-02") and profile["provisioned_devices"] == 2
    )
    kinds = {c["path"].rsplit("/", 1)[-1]: c for c in report["components"]}
    assert kinds["Probe"]["kind"] == "main" and kinds["Probe"]["archs"] == ["arm64", "arm64e"]
    assert (
        kinds["KitBin"]["kind"] == "framework" and kinds["KitBin"]["bundle_id"] == "com.example.kit"
    )
    assert kinds["Ext"]["kind"] == "app_extension"
    assert kinds["Ext"]["bundle_id"] == "com.example.probe.ext"
    assert kinds["W"]["kind"] == "watch_app"
    assert kinds["libswift.dylib"]["kind"] == "dylib"
    assert "readme.txt" not in kinds and "fakeclass.dylib" not in kinds
    assert report["encrypted"] is False and report["warning"] is None


def test_inspect_flags_fairplay_encryption_per_arch(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    stored = store_ipa(transfer, build_ipa(tmp_path / "e.ipa", encrypted=True))

    report = tools["ipa_inspect"](stored.file_id)

    main = next(c for c in report["components"] if c["kind"] == "main")
    assert main["encrypted"] is True and main["encrypted_archs"] == ["arm64"]
    assert report["encrypted"] is True and "FairPlay" in report["warning"]


def test_inspect_rejects_non_zip_and_missing_payload(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    plain = transfer.store.add_export("x.bin", lambda s: s.write(b"not a zip"))
    with pytest.raises(ValueError, match="zip"):
        tools["ipa_inspect"](plain.file_id)
    other = tmp_path / "o.zip"
    with zipfile.ZipFile(other, "w") as archive:
        archive.writestr("hello.txt", "hi")
    with pytest.raises(ValueError, match="Payload"):
        tools["ipa_inspect"](store_ipa(transfer, other).file_id)


def test_extract_round_trips_bytes_and_files_open_like_uploads(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    stored = store_ipa(transfer, build_ipa(tmp_path / "a.ipa"))
    main, kit = "Payload/Probe.app/Probe", "Payload/Probe.app/Frameworks/Kit.framework/KitBin"

    results = tools["archive_extract"](stored.file_id, [main, kit])

    assert [r["path"] for r in results] == [main, kit]
    with zipfile.ZipFile(tmp_path / "a.ipa") as archive:
        for result in results:
            original = archive.read(result["path"])
            assert result["sha256"] == sha256(original).hexdigest()
            assert result["size_bytes"] == len(original)
            record = transfer.store.get(result["file_id"])
            assert record.kind == "extracted"
            assert record.parent_file_id == stored.file_id and record.member == result["path"]
            assert result["reused"] is False
            assert transfer.store.blob_path(result["file_id"]).read_bytes() == original
    assert results[0]["name"] == "Probe.app_Probe" and results[1]["name"] == "Kit.framework_KitBin"
    assert results[0]["format"]["format"] == "macho_fat"
    assert results[1]["format"] == {
        "format": "macho",
        "arch": "arm64",
        "bits": 64,
        "endian": "little",
        "file_type": "execute",
    }
    assert {r["file_id"] for r in results}.isdisjoint({stored.file_id})


def test_extract_validates_paths_and_cleans_up(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    stored = store_ipa(transfer, build_ipa(tmp_path / "a.ipa"))
    before = {f.file_id for f in transfer.store.list()}

    with pytest.raises(ValueError, match="没有该成员"):
        tools["archive_extract"](stored.file_id, ["Payload/Probe.app/Probe", "Payload/Nope"])
    with pytest.raises(ValueError, match="1 到 32"):
        tools["archive_extract"](stored.file_id, [])
    with pytest.raises(ValueError, match="1 到 32"):
        tools["archive_extract"](stored.file_id, [f"p{i}" for i in range(33)])
    assert {f.file_id for f in transfer.store.list()} == before


def test_extract_refuses_members_larger_than_the_upload_limit(tmp_path: Path) -> None:
    big = {"Payload/Probe.app/big.bin": bytes(300_000)}
    ipa_path = build_ipa(tmp_path / "b.ipa", extra=big)
    tools, transfer = tools_for(tmp_path, max_upload=100_000)
    stored = store_ipa(transfer, ipa_path)
    before = {f.file_id for f in transfer.store.list()}

    with pytest.raises(ValueError, match="上限"):
        tools["archive_extract"](stored.file_id, ["Payload/Probe.app/big.bin"])
    assert {f.file_id for f in transfer.store.list()} == before


def test_extract_aborts_when_a_member_streams_past_its_declared_size(tmp_path: Path) -> None:
    from ghidra_mcp import archives

    path = build_ipa(tmp_path / "c.ipa")
    transfer, _ = make_transfer(tmp_path / "x2", max_upload_bytes=10_000_000)
    member = "Payload/Probe.app/readme.txt"
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo(member)
        info.file_size = 5
        with pytest.raises(archives.ArchiveError):
            archives._copier(archive, info)(io.BytesIO())
    assert transfer.store.list() == []


def test_program_open_on_an_ipa_names_the_main_executable(tmp_path: Path) -> None:
    tools, transfer, fake = program_tools(tmp_path, input_root=None)
    stored = store_ipa(transfer, build_ipa(tmp_path / "a.ipa"))

    with pytest.raises(
        ValueError,
        match=r"files\(action='inspect'\).*program\(action='open', args=\{'member': \.\.\.\}\).*Payload/Probe\.app/Probe",
    ):
        tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    assert fake.opened == []


def info_only_ipa(path: Path, info: bytes, extra: dict[str, bytes] | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/App.app/Info.plist", info)
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    return path


def retype_key(blob: bytes, key: bytes, replacement: bytes) -> bytes:
    """Overwrite a short ASCII key object in a binary plist with another object of the same size."""

    marker = bytes([0x50 | len(key)]) + key
    assert blob.count(marker) == 1
    return blob.replace(marker, replacement.ljust(len(marker), b"\0"))


def test_shared_objects_in_a_binary_plist_are_walked_with_a_budget(tmp_path: Path) -> None:
    from ghidra_mcp import ipa

    shared: list = ["leaf"]
    for _ in range(60):  # 2^60 个节点，二进制 plist 里只占几百字节
        shared = [shared, shared]
    info = {"CFBundleExecutable": "App", "NSAppTransportSecurity": {"NSExceptionDomains": {
        "a.com": {"NSExceptionAllowsInsecureHTTPLoads": True, "k": shared}}}}  # fmt: skip
    blob = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    assert len(blob) < 1024

    report = ipa.inspect_ipa(info_only_ipa(tmp_path / "dag.ipa", blob))

    ats = report["security"]["ats"]
    assert ats["exception_domains"][0]["allows_insecure_http"] is True
    assert "<truncated>" in json.dumps(ats["config"])
    assert len(json.dumps(report)) < 4_000_000


def test_info_plist_values_of_the_wrong_type_are_skipped(tmp_path: Path) -> None:
    from ghidra_mcp import ipa

    base = {"CFBundleExecutable": "App", "CFBundleIdentifier": "com.x", "zz": 1}
    base["NSAppTransportSecurity"] = {"NSExceptionDomains": {"a.com": {}, "yy": {}}}
    blob = plistlib.dumps(base, fmt=plistlib.FMT_BINARY)
    blob = retype_key(retype_key(blob, b"zz", b"\x10\x05"), b"yy", b"\x10\x05")  # 两个整数键
    kit = plistlib.dumps({"CFBundleExecutable": "Kit", "CFBundleIdentifier": 7})
    report = ipa.inspect_ipa(info_only_ipa(tmp_path / "types.ipa", blob, {
        "Payload/App.app/Frameworks/Kit.framework/Info.plist": kit}))  # fmt: skip

    assert [row["domain"] for row in report["security"]["ats"]["exception_domains"]] == [
        "5",
        "a.com",
    ]
    assert next(row for row in report["bundles"] if row["kind"] == "framework")["bundle_id"] is None

    depth = 5000
    deep = (
        b'<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key>'
        b"<string>App</string><key>NSAppTransportSecurity</key><dict><key>x</key>"
        + b"<array>" * depth + b"</array>" * depth + b"</dict></dict></plist>"
    )  # fmt: skip
    report = ipa.inspect_ipa(info_only_ipa(tmp_path / "deep.ipa", deep))
    assert "<truncated>" in json.dumps(report["security"]["ats"]["config"])


def test_inspect_ipa_has_zero_backward_seeks_on_compressed_thin_and_fat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile
    from ghidra_mcp import ipa

    # Build a compressed IPA with a fat main executable (2 slices + entitlements) and a thin framework
    path = build_ipa(tmp_path / "compressed.ipa")
    backward_seeks = 0
    orig_open = zipfile.ZipFile.open

    class TrackedStream:
        def __init__(self, inner) -> None:
            self._inner = inner
            self._pos = 0

        def read(self, n: int = -1) -> bytes:
            data = self._inner.read(n)
            self._pos += len(data)
            return data

        def seek(self, offset: int, whence: int = 0) -> int:
            nonlocal backward_seeks
            if whence == 0 and offset < self._pos:
                backward_seeks += 1
            result = self._inner.seek(offset, whence)
            self._pos = result
            return result

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    monkeypatch.setattr(
        zipfile.ZipFile, "open", lambda self, *a, **kw: TrackedStream(orig_open(self, *a, **kw))
    )

    report = ipa.inspect_ipa(path)

    assert backward_seeks == 0
    assert report["security"]["entitlements"] == ENTITLEMENTS
    main = next(c for c in report["components"] if c["kind"] == "main")
    assert main["format"] == "macho_fat" and main["archs"] == ["arm64", "arm64e"]


def test_inspect_ipa_reports_encrypted_component_beyond_display_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import ipa

    monkeypatch.setattr(ipa, "_MAX_COMPONENTS", 1)
    path = build_ipa(
        tmp_path / "capped_enc.ipa",
        extra={"Payload/Probe.app/Frameworks/Enc.dylib": macho(cryptid=1)},
    )

    report = ipa.inspect_ipa(path)

    assert report["components_truncated"] is True
    assert len(report["components"]) == 1
    assert report["encrypted"] is True
    assert report["warning"] is not None and "Enc.dylib" in report["warning"]
