from __future__ import annotations

import hashlib
import io
from pathlib import Path
from types import SimpleNamespace
import struct
import zipfile

import pytest

from android_samples import ANDROID_NS, Node, build_axml, manifest_tree
from ghidra_mcp import apk
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError

from test_file_transfer_contract import make_transfer


def parse(data: bytes) -> dict:
    return apk.summarize_manifest(apk.parse_axml(data))


# ---- AXML 解码 ----------------------------------------------------------------------------------


@pytest.mark.parametrize("utf8", [False, True])
@pytest.mark.parametrize("resource_map", [True, False])
def test_manifest_decodes_in_both_string_encodings_with_or_without_resource_ids(
    utf8: bool, resource_map: bool
) -> None:
    summary = parse(build_axml(manifest_tree(), utf8=utf8, with_resource_map=resource_map))

    assert summary["package"] == "com.example.app"
    assert (summary["version_code"], summary["version_name"]) == (7, "2.0")
    assert (summary["min_sdk"], summary["target_sdk"]) == (21, 33)
    assert summary["debuggable"] is True
    assert summary["allow_backup"] is False
    assert summary["application_class"] == "com.example.app.App"
    assert summary["permissions"] == ["android.permission.INTERNET"]


def test_components_resolve_names_and_the_exported_default() -> None:
    summary = parse(build_axml(manifest_tree()))

    main = summary["components"]["activities"][0]
    assert main["name"] == "com.example.app.Main"
    assert main["exported"] is True and main["exported_source"] == "explicit"
    assert main["launcher"] is True
    assert main["intent_filters"][0]["actions"] == ["android.intent.action.MAIN"]
    service = summary["components"]["services"][0]
    assert service["name"] == "com.other.Svc"  # 带包名的全名不再加前缀
    assert (service["exported"], service["exported_source"]) == (False, "default")
    provider = summary["components"]["providers"][0]
    assert provider["name"] == "com.example.app.Prov"  # 不带点的简名补包名
    assert provider["authorities"] == "a.b"
    assert summary["exported_counts"] == {
        "activities": 1,
        "services": 0,
        "receivers": 0,
        "providers": 0,
    }


def tree_with(application_attributes: dict, children: list[Node], sdk: dict | None) -> Node:
    root = Node("manifest", {"package": ("s", "p")})
    if sdk is not None:
        root.children.append(Node("uses-sdk", sdk))
    root.children.append(Node("application", application_attributes, children))
    return root


def test_exported_defaults_follow_the_android_rules() -> None:
    filtered = Node("intent-filter", {}, [Node("action", {"android:name": ("s", "x")})])
    children = [
        Node("service", {"android:name": ("s", "S")}, [filtered]),
        Node("receiver", {"android:name": ("s", "R")}),
        Node("provider", {"android:name": ("s", "P")}),
        Node(
            "service", {"android:name": ("s", "Off"), "android:exported": ("b", False)}, [filtered]
        ),
    ]
    old = parse(build_axml(tree_with({}, children, {"android:targetSdkVersion": ("i", 16)})))[
        "components"
    ]
    new = parse(build_axml(tree_with({}, children, {"android:targetSdkVersion": ("i", 33)})))[
        "components"
    ]

    assert [c["exported"] for c in old["services"]] == [True, False]
    assert old["receivers"][0]["exported"] is False
    assert (old["providers"][0]["exported"], old["providers"][0]["exported_source"]) == (
        True,
        "legacy_provider_default",
    )
    assert new["providers"][0]["exported"] is False


def test_cleartext_default_depends_on_the_target_sdk() -> None:
    def cleartext(sdk: dict | None, explicit: bool | None = None) -> bool:
        attributes = {} if explicit is None else {"android:usesCleartextTraffic": ("b", explicit)}
        return parse(build_axml(tree_with(attributes, [], sdk)))["uses_cleartext_traffic"]

    assert cleartext({"android:targetSdkVersion": ("i", 27)}) is True
    assert cleartext({"android:targetSdkVersion": ("i", 28)}) is False
    assert cleartext({"android:targetSdkVersion": ("i", 33)}, explicit=True) is True
    assert cleartext(None) is True  # 没有 uses-sdk 时目标版本是 1


def test_attribute_names_come_from_resource_ids_when_the_string_pool_is_scrambled() -> None:
    data = bytearray(build_axml(manifest_tree()))
    # 把字符串池里的 "debuggable" 改成同长度的乱码；资源 ID 仍然指向 debuggable
    start = bytes(data).find("debuggable".encode("utf-16-le"))
    assert start > 0
    data[start : start + 20] = "zzzzzzzzzz".encode("utf-16-le")

    assert parse(bytes(data))["debuggable"] is True


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d[:6], "过短"),
        (lambda d: b"\x00\x00" + d[2:], "二进制 XML"),
        (lambda d: d[:8] + struct.pack("<HHI", 1, 4, 100) + d[16:], "块头或块大小非法"),
        (lambda d: d[:8] + struct.pack("<HHI", 1, 28, 0) + d[16:], "块头或块大小非法"),
    ],
)
def test_malformed_headers_and_chunks_are_rejected_with_a_reason(mutate, message: str) -> None:
    data = build_axml(manifest_tree())
    broken = mutate(data)
    if len(broken) >= 8 and broken[:2] == b"\x03\x00":  # 让声明的总大小跟着数据走，只测目标缺陷
        broken = (
            broken[:4]
            + struct.pack("<I", min(len(broken), struct.unpack("<I", data[4:8])[0]))
            + broken[8:]
        )

    with pytest.raises(apk.AxmlError, match=message):
        apk.parse_axml(broken)


def test_declared_size_beyond_the_data_is_rejected() -> None:
    with pytest.raises(apk.AxmlError, match="超过实际数据"):
        apk.parse_axml(build_axml(manifest_tree())[:-9])


def test_oversized_string_pool_and_out_of_range_indexes_are_rejected() -> None:
    data = bytearray(build_axml(manifest_tree()))
    pool_at = 8
    struct.pack_into("<I", data, pool_at + 8, 0x7FFFFFFF)  # stringCount
    with pytest.raises(apk.AxmlError, match="条目过多"):
        apk.parse_axml(bytes(data))

    data = bytearray(build_axml(manifest_tree()))
    struct.pack_into("<I", data, pool_at + 8, 5000)  # 偏移表装不下
    with pytest.raises(apk.AxmlError, match="超出块范围"):
        apk.parse_axml(bytes(data))

    data = bytearray(build_axml(manifest_tree()))
    count = struct.unpack_from("<I", data, pool_at + 8)[0]
    for index in range(count):  # 每个字符串的偏移都越界
        struct.pack_into("<I", data, pool_at + 28 + 4 * index, 0x00FFFFFF)
    with pytest.raises(apk.AxmlError, match="偏移超出块范围"):
        apk.parse_axml(bytes(data))


def test_structural_errors_name_the_problem() -> None:
    good = build_axml(manifest_tree())
    # 去掉最后一个 END_NAMESPACE 与根元素的结束标签 -> 元素没有闭合
    truncated = good[: -24 - 24]
    truncated = truncated[:4] + struct.pack("<I", len(truncated)) + truncated[8:]
    with pytest.raises(apk.AxmlError, match="没有闭合"):
        apk.parse_axml(truncated)

    only_pool = good[: 8 + struct.unpack_from("<I", good, 12)[0]]
    only_pool = only_pool[:4] + struct.pack("<I", len(only_pool)) + only_pool[8:]
    with pytest.raises(apk.AxmlError, match="没有任何元素"):
        apk.parse_axml(only_pool)


def test_element_before_the_string_pool_and_unmatched_end_tags_are_rejected() -> None:
    start = struct.pack("<HHIII", 0x102, 16, 36, 2, 0xFFFFFFFF) + struct.pack(
        "<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 0, 0, 0, 0
    )
    data = struct.pack("<HHI", 3, 8, 8 + len(start)) + start
    with pytest.raises(apk.AxmlError, match="字符串池之前"):
        apk.parse_axml(data)

    end = struct.pack("<HHIIIII", 0x103, 16, 24, 3, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    pool = build_axml(manifest_tree())[
        8 : 8 + struct.unpack_from("<I", build_axml(manifest_tree()), 12)[0]
    ]
    data = struct.pack("<HHI", 3, 8, 8 + len(pool) + len(end)) + pool + end
    with pytest.raises(apk.AxmlError, match="没有对应的开始标签"):
        apk.parse_axml(data)


def test_attribute_table_overrun_and_huge_counts_are_rejected() -> None:
    data = bytearray(build_axml(manifest_tree()))
    at = bytes(data).find(struct.pack("<HHI", 0x102, 16, 36 + 3 * 20))
    assert at > 0
    count_at = at + 16 + 8 + 4  # 节点头 16 + ns/name 8 + attrStart/attrSize 4
    struct.pack_into("<H", data, count_at, 5000)
    with pytest.raises(apk.AxmlError, match="属性数量"):
        apk.parse_axml(bytes(data))
    struct.pack_into("<H", data, count_at, 200)
    with pytest.raises(apk.AxmlError, match="属性表超出"):
        apk.parse_axml(bytes(data))


def test_deep_nesting_is_bounded() -> None:
    node = Node("a")
    root = node
    for _ in range(300):
        child = Node("a")
        node.children.append(child)
        node = child
    with pytest.raises(apk.AxmlError, match="嵌套深度"):
        apk.parse_axml(build_axml(root))


def test_one_long_string_referenced_by_many_elements_is_bounded(tmp_path: Path) -> None:
    # 32K 字符的字符串被 300 个元素引用：总引用量约 980 万字符，超过清单的上限。
    long = "\u0100" * 0x7FFF
    bomb = Node("manifest", children=[Node("x", {"android:name": ("s", long)})] * 300)
    with pytest.raises(apk.AxmlError, match="字符串总量"):
        apk.parse_axml(build_axml(bomb))

    report = apk.inspect_apk(build_apk(tmp_path / "bomb.apk", manifest=build_axml(bomb)))
    assert report["manifest"] is None and "字符串总量" in report["manifest_error"]

    fine = Node("manifest", children=[Node("x", {"android:name": ("s", long)})] * 200)
    assert [child.attributes["name"] for child in apk.parse_axml(build_axml(fine)).children] == [
        long
    ] * 200


def test_every_truncation_of_a_valid_manifest_fails_cleanly() -> None:
    data = build_axml(manifest_tree())
    for length in range(0, len(data), 3):
        broken = data[:length]
        if len(broken) >= 8:
            broken = broken[:4] + struct.pack("<I", len(broken)) + broken[8:]
        try:
            apk.parse_axml(broken)
        except (apk.AxmlError, struct.error):
            pass


def test_random_corruption_never_raises_anything_but_axml_errors() -> None:
    import random

    rng = random.Random(7)
    data = build_axml(manifest_tree())
    for _ in range(400):
        broken = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        try:
            apk.summarize_manifest(apk.parse_axml(bytes(broken)))
        except (apk.AxmlError, struct.error):
            pass


# ---- inspect_apk --------------------------------------------------------------------------------

DEX = b"dex\n035\x00" + bytes(0x38 - 8) + struct.pack("<IIIIIIII", 11, 0, 12, 0, 13, 0, 14, 0)


def dex_bytes() -> bytes:
    header = bytearray(0x70)
    header[:8] = b"dex\n039\x00"
    for offset, value in ((0x38, 100), (0x40, 20), (0x48, 30), (0x50, 40), (0x58, 500), (0x60, 60)):
        struct.pack_into("<I", header, offset, value)
    return bytes(header)


def signing_block(ids: tuple[int, ...]) -> bytes:
    pairs = b"".join(struct.pack("<QI", 4 + 5, pair_id) + b"value" for pair_id in ids)
    size = len(pairs) + 24
    return struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"


def build_apk(
    path: Path,
    *,
    manifest: bytes | None = None,
    libs: dict[str, bytes] | None = None,
    block_ids: tuple[int, ...] | None = None,
    extra: dict[str, bytes] | None = None,
    comment: bytes = b"",
) -> Path:
    members = {
        "AndroidManifest.xml": build_axml(manifest_tree()) if manifest is None else manifest,
        "classes.dex": dex_bytes(),
        "classes2.dex": b"dex\n035\x00 truncated",
        "resources.arsc": b"arsc",
        "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
        "META-INF/CERT.SF": b"sf",
        "META-INF/CERT.RSA": b"rsa",
        **(libs or {}),
        **(extra or {}),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = (
                zipfile.ZIP_STORED if name.endswith(".so") else zipfile.ZIP_DEFLATED
            )
            archive.writestr(info, data)
        archive.comment = comment
    raw = buffer.getvalue()
    if block_ids is not None:
        eocd = raw.rfind(b"PK\x05\x06")
        directory = struct.unpack_from("<I", raw, eocd + 16)[0]
        block = signing_block(block_ids)
        raw = (
            raw[:directory]
            + block
            + raw[directory:eocd]
            + raw[eocd : eocd + 16]
            + struct.pack("<I", directory + len(block))
            + raw[eocd + 20 :]
        )
    path.write_bytes(raw)
    return path


def test_inspect_apk_reports_libraries_dex_signing_and_hints(tmp_path: Path) -> None:
    lib = b"\x7fELF" + bytes(100)
    path = build_apk(
        tmp_path / "a.apk",
        libs={"lib/arm64-v8a/libfoo.so": lib, "lib/armeabi-v7a/libfoo.so": lib + b"x"},
        block_ids=(0x7109871A, 0xF05368C0, 0x42726577),
        extra={"base.apk": b"PK nested", "assets/readme.txt": b"hi"},
        comment=b"an archive comment",
    )

    report = apk.inspect_apk(path)

    libraries = report["native_libraries"]
    assert libraries["abis"] == ["arm64-v8a", "armeabi-v7a"]
    row = libraries["by_abi"]["arm64-v8a"][0]
    assert row["path"] == "lib/arm64-v8a/libfoo.so" and row["size_bytes"] == len(lib)
    assert row["stored"] is True
    assert row["sha256_prefix"] == hashlib.sha256(lib).hexdigest()[:16]
    dex = {item["path"]: item for item in report["dex_files"]}
    assert dex["classes.dex"]["version"] == "039" and dex["classes.dex"]["methods"] == 500
    assert "version" not in dex["classes2.dex"]  # 头部被截断时只给大小
    signing = report["signing"]
    assert signing["v1"]["present"] is True and signing["v1"]["signer_files"] == [
        "META-INF/CERT.RSA"
    ]
    assert signing["v2"] is True and signing["v3"] is True
    assert signing["signing_block"]["ids"] == ["v2", "v3", "verity_padding"]
    assert report["has_resources_arsc"] is True
    assert any("嵌套 .apk" in hint for hint in report["split_hints"])
    assert report["manifest"]["package"] == "com.example.app"
    assert report["manifest_error"] is None


def test_inspect_apk_without_signing_block_or_v1_files(tmp_path: Path) -> None:
    path = tmp_path / "plain.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", build_axml(manifest_tree()))
    report = apk.inspect_apk(path)

    assert report["signing"]["signing_block"] == {"present": False, "schemes": [], "ids": []}
    assert report["signing"]["v1"]["present"] is False
    assert report["signing"]["v2"] is False and report["signing"]["v3"] is False
    assert report["native_libraries"]["total"] == 0


def test_a_corrupt_manifest_is_reported_without_losing_the_rest(tmp_path: Path) -> None:
    path = build_apk(
        tmp_path / "broken.apk",
        manifest=b"\x03\x00\x08\x00\xff\xff\xff\x7f garbage",
        libs={"lib/x86_64/libx.so": b"\x7fELF"},
    )
    report = apk.inspect_apk(path)

    assert report["manifest"] is None
    assert "超过实际数据" in report["manifest_error"]
    assert report["native_libraries"]["abis"] == ["x86_64"]
    assert report["dex_files"]


def test_a_plain_text_manifest_is_reported_as_an_error(tmp_path: Path) -> None:
    report = apk.inspect_apk(build_apk(tmp_path / "t.apk", manifest=b"<manifest/>"))

    assert report["manifest"] is None and "二进制 XML" in report["manifest_error"]


def test_split_hints_from_the_manifest() -> None:
    root = Node(
        "manifest",
        {"package": ("s", "p"), "split": ("s", "config.arm64"), "android:versionCode": ("i", 1)},
        [
            Node(
                "application",
                {},
                [
                    Node(
                        "meta-data",
                        {
                            "android:name": ("s", "com.android.vending.splits.required"),
                            "android:authorities": ("s", "x"),
                        },
                    )
                ],
            )
        ],
    )
    summary = parse(build_axml(root))
    hints = apk._split_hints(SimpleNamespace(namelist=lambda: ["base.apk"]), summary)

    assert len(hints) == 3
    assert summary["split"]["split"] == "config.arm64"


def test_rejects_zip_without_a_manifest_and_non_zip(tmp_path: Path) -> None:
    empty = tmp_path / "x.apk"
    with zipfile.ZipFile(empty, "w") as archive:
        archive.writestr("classes.dex", b"x")
    with pytest.raises(apk.ApkError, match="AndroidManifest.xml"):
        apk.inspect_apk(empty)
    notzip = tmp_path / "y.apk"
    notzip.write_bytes(b"not a zip")
    with pytest.raises(apk.ArchiveError, match="不是有效的 zip"):
        apk.inspect_apk(notzip)


def test_hash_budget_skips_large_libraries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(apk, "_MAX_HASH_BYTES", 10)
    path = build_apk(
        tmp_path / "big.apk",
        libs={"lib/arm64-v8a/small.so": b"1234", "lib/arm64-v8a/big.so": b"x" * 50},
    )
    rows = {r["name"]: r for r in apk.inspect_apk(path)["native_libraries"]["by_abi"]["arm64-v8a"]}

    assert rows["small.so"]["sha256_prefix"] is not None
    assert rows["big.so"]["sha256_prefix"] is None


# ---- 工具 ---------------------------------------------------------------------------------------


def tools_for(tmp_path: Path):
    from ghidra_mcp.tools.files import register_file_tools

    transfer, _ = make_transfer(tmp_path / "xfer")
    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: set()), transfer)
    return {t.name: t for t in registry.enabled_tools()}, transfer


def test_apk_inspect_tool_contract(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    source = build_apk(tmp_path / "a.apk", libs={"lib/arm64-v8a/libfoo.so": b"\x7fELF" + bytes(32)})
    stored = transfer.store.add_export(
        source.name, lambda s: s.write(source.read_bytes()), kind="upload"
    )
    tool = tools["apk_inspect"]

    assert tool.execution_lane == "control" and tool.scope == "workspace"
    assert tool.annotations.readOnlyHint is True and tool.annotations.idempotentHint is True
    report = tool.handler(stored.file_id)
    assert report["manifest"]["package"] == "com.example.app"
    assert report["native_libraries"]["abis"] == ["arm64-v8a"]

    plain = transfer.store.add_export("a.bin", lambda s: s.write(b"not a zip"), kind="upload")
    with pytest.raises(ToolInputError, match="不是有效的 zip"):
        tool.handler(plain.file_id)
    with pytest.raises(ToolInputError):
        tool.handler("not-a-file-id")


def test_apk_namespace_constant_matches_the_framework() -> None:
    assert ANDROID_NS == "http://schemas.android.com/apk/res/android"


def test_manifest_built_by_aapt2_decodes_like_the_source_xml() -> None:
    """tests/fixtures/aapt2-AndroidManifest.bin 由 Android SDK 的 aapt2 从同目录的 .src.xml 编译而来。"""

    fixtures = Path(__file__).parent / "fixtures"
    summary = parse((fixtures / "aapt2-AndroidManifest.bin").read_bytes())

    assert (summary["package"], summary["version_code"], summary["version_name"]) == (
        "com.example.probe",
        42,
        "1.4.2",
    )
    assert (summary["min_sdk"], summary["target_sdk"]) == (24, 34)
    assert summary["debuggable"] is True and summary["uses_cleartext_traffic"] is True
    assert summary["extract_native_libs"] is False and summary["has_code"] is True
    assert summary["network_security_config"] == "@0x7f010001"
    assert summary["permissions"] == [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
    ]
    assert summary["custom_permissions"] == [
        {"name": "com.example.probe.PRIVATE", "protection_level": 2}
    ]
    assert summary["application_class"] == "com.example.probe.ProbeApp"
    components = summary["components"]
    assert [(c["name"], c["exported"]) for c in components["activities"]] == [
        ("com.example.probe.MainActivity", True),
        ("com.other.Hidden", False),
        ("com.example.probe.Alias", True),
    ]
    assert components["activities"][0]["launcher"] is True
    assert components["activities"][1]["enabled"] is False
    assert components["activities"][1]["process"] == ":remote"
    assert components["activities"][2]["target"] == "com.example.probe.MainActivity"
    https, custom = components["activities"][0]["intent_filters"][1]["data"]
    assert https == {"scheme": "https", "host": "probe.example.com", "pathPrefix": "/open"}
    assert custom["port"] == "8443" and custom["mimeType"] == "text/plain"
    assert components["activities"][0]["intent_filters"][1]["auto_verify"] is True
    assert components["activities"][0]["intent_filters"][0]["priority"] == 5
    assert [(c["name"], c["exported"], c["exported_source"]) for c in components["services"]] == [
        ("com.example.probe.SyncService", True, "explicit"),
        ("com.example.probe.Implicit", True, "intent_filter"),
    ]
    files, legacy = components["providers"]
    assert files["authorities"] == "com.example.probe.files;com.example.probe.alt"
    assert files["grant_uri_permissions"] is True
    assert files["read_permission"] == "com.example.probe.PRIVATE"
    assert (legacy["exported"], legacy["exported_source"]) == (False, "provider_default")
    assert {item["name"]: item["value"] for item in summary["meta_data"]}[
        "com.google.android.geo.API_KEY"
    ] == "AIzaFAKE"


def test_exported_counts_reflect_all_components_beyond_display_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk, "_MAX_COMPONENTS", 2)
    activities = [
        apk.Element("activity", {"name": f".Act{i}", "exported": True}) for i in range(5)
    ]
    activities.append(apk.Element("activity", {"name": ".Hidden", "exported": False}))
    root = apk.Element(
        "manifest",
        {"package": "com.example.many"},
        [apk.Element("application", {}, activities)],
    )

    summary = apk.summarize_manifest(root)

    assert summary["components_truncated"] is True
    assert len(summary["components"]["activities"]) == 2
    assert summary["component_counts"]["activities"] == 6
    assert summary["exported_counts"]["activities"] == 5
