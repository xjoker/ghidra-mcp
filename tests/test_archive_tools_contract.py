"""file_inspect, archive_extract, program_open(member/base_address), program_loaders, file_list
filters and file_delete semantics, driven through the registered tools with a fake PyGhidra."""

from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import zipfile

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import ImportOptions

from test_file_transfer_contract import make_transfer
from test_formats_contract import elf, fat_table, pe
from test_ipa_contract import build_ipa as build_plain_ipa

ARM64_SO = elf(machine=183)
ARM_SO = elf(bits=32, machine=40)
APK_MEMBERS = {
    "AndroidManifest.xml": b"<manifest placeholder/>",
    "classes.dex": b"dex\n035\0" + bytes(120),
    "lib/arm64-v8a/libprobe.so": ARM64_SO,
    "lib/armeabi-v7a/libprobe.so": ARM_SO,
    "res/raw/blob.bin": b"\x00\x01 not a binary at all " * 8,
    "assets/inner.zip": b"PK\x05\x06" + bytes(18),
}


def build_ipa(path: Path) -> Path:
    """The IPA fixture with a main executable whose fat table names arm64 and arm64e."""

    return build_plain_ipa(path, extra={"Payload/Probe.app/Probe": fat_table(0, 2)})


class FakeProgram:
    def save(self, *_args: object) -> None:
        return None


class FakeAPI:
    def __init__(self, binary: Path) -> None:
        self.binary = binary

    def getCurrentProgram(self) -> FakeProgram:
        return FakeProgram()


class FakePyGhidra:
    def __init__(self) -> None:
        self.opened: list[dict[str, object]] = []
        self.load_spec_calls: list[tuple[Path, object]] = []

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self) -> object:
        return object()

    @contextmanager
    def _program_context_factory(self, binary_path: Path, **options: object):
        self.opened.append({"binary": binary_path, **options})
        yield FakeAPI(binary_path)

    def _load_specs_factory(self, binary: Path, fat_slice: object) -> list[dict[str, object]]:
        self.load_spec_calls.append((binary, fat_slice))
        raw = [
            ("BinaryLoader", "Raw Binary", f"LANG{index}:LE:32:default", "default", False)
            for index in range(5)
        ]
        raw.insert(0, ("ElfLoader", "Executable and Linking Format (ELF)", "AARCH64:LE:64:v8A",
                       "default", True))  # fmt: skip
        return [
            {
                "loader": loader,
                "loader_name": name,
                "language_id": language,
                "compiler_spec_id": compiler,
                "preferred": preferred,
                "image_base": "0x0",
            }
            for loader, name, language, compiler, preferred in raw
        ]


def make_tools(tmp_path: Path, *, max_upload: int = 10_000_000):
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
    from ghidra_mcp.tools.files import register_file_tools
    from ghidra_mcp.tools.programs import register_program_tools

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )
    fake = FakePyGhidra()
    workspace = ProgramWorkspace(
        GhidraRuntime(install, pyghidra_module=fake), project_location=tmp_path / "projects"
    )
    transfer, _ = make_transfer(tmp_path / "xfer", max_upload_bytes=max_upload)
    registry = ToolRegistry(max_default_tools=None)
    register_program_tools(registry, workspace, object(), lambda _job: None, transfer)
    register_file_tools(registry, workspace, transfer)
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}
    return SimpleNamespace(tools=tools, transfer=transfer, fake=fake, workspace=workspace)


def upload(env, name: str, data: bytes):
    return env.transfer.store.add_export(name, lambda stream: stream.write(data), kind="upload")


def upload_zip(env, tmp_path: Path, name: str, members: dict[str, bytes]):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for member, data in members.items():
            archive.writestr(member, data)
    return upload(env, name, path.read_bytes())


def extracted(env) -> list:
    return [item for item in env.transfer.store.list() if item.kind == "extracted"]


# ---- file_inspect ---------------------------------------------------------------------------


def test_inspect_apk_lists_loadable_members_and_native_libraries_by_abi(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)

    report = env.tools["file_inspect"](apk.file_id)

    assert report["format"] == {"format": "apk"}
    assert report["source"] == {"file_id": apk.file_id, "member": None}
    assert report["native_libraries"] == {
        "arm64-v8a": ["lib/arm64-v8a/libprobe.so"],
        "armeabi-v7a": ["lib/armeabi-v7a/libprobe.so"],
    }
    members = report["members"]
    assert members["total"] == 4 and members["next_offset"] is None
    by_path = {item["path"]: item for item in members["items"]}
    assert set(by_path) == {
        "classes.dex",
        "lib/arm64-v8a/libprobe.so",
        "lib/armeabi-v7a/libprobe.so",
        "assets/inner.zip",
    }
    assert by_path["lib/arm64-v8a/libprobe.so"]["format"]["arch"] == "aarch64"
    assert by_path["lib/armeabi-v7a/libprobe.so"]["format"]["bits"] == 32
    assert by_path["lib/arm64-v8a/libprobe.so"]["size_bytes"] == len(ARM64_SO)
    assert by_path["classes.dex"]["format"] == {"format": "dex", "version": "035"}


def test_inspect_aab_groups_every_modules_native_libraries_by_abi(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    aab = upload_zip(
        env,
        tmp_path,
        "app.aab",
        {
            "BundleConfig.pb": b"",
            "base/manifest/AndroidManifest.xml": b"",
            "base/lib/arm64-v8a/libprobe.so": ARM64_SO,
            "feature/lib/arm64-v8a/libfeat.so": ARM64_SO,
            "lib/arm64-v8a/not-in-a-module.so": ARM64_SO,
        },
    )

    report = env.tools["file_inspect"](aab.file_id)

    assert report["format"] == {"format": "aab"}
    assert report["native_libraries"] == {
        "arm64-v8a": ["base/lib/arm64-v8a/libprobe.so", "feature/lib/arm64-v8a/libfeat.so"]
    }
    assert "protobuf" in report["hint"]
    with pytest.raises(ValueError, match="这是 aab，不是单个 APK"):
        env.tools["apk_inspect"](aab.file_id)


def test_inspect_apk_set_lists_the_nested_apks_with_their_abi(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    bundle = upload_zip(
        env,
        tmp_path,
        "app.apks",
        {
            "toc.pb": b"",
            "splits/base-master.apk": b"PK",
            "splits/base-arm64_v8a.apk": b"PK",
            "splits/base-x86_64.apk": b"PK",
            "splits/base-xxhdpi.apk": b"PK",
        },
    )

    report = env.tools["file_inspect"](bundle.file_id)

    assert report["format"] == {"format": "apk_set"}
    abis = {item["member"]: item["abi"] for item in report["apk_set"]["apks"]}
    assert abis == {
        "splits/base-master.apk": None,
        "splits/base-arm64_v8a.apk": "arm64-v8a",
        "splits/base-x86_64.apk": "x86_64",
        "splits/base-xxhdpi.apk": None,
    }
    assert report["apk_set"]["total"] == 4 and not report["apk_set"]["truncated"]
    assert "archive_extract" in report["hint"]
    with pytest.raises(ValueError, match="这是 apk_set"):
        env.tools["apk_inspect"](bundle.file_id)


def test_inspect_pages_and_filters_members(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    inspect = env.tools["file_inspect"]

    everything = inspect(apk.file_id)["members"]["items"]
    first = inspect(apk.file_id, offset=0, limit=3)["members"]
    last = inspect(apk.file_id, offset=3, limit=3)["members"]
    filtered = inspect(apk.file_id, contains="ARM64")["members"]

    assert first["total"] == 4 and first["next_offset"] == 3
    assert last["items"] == everything[3:] and last["next_offset"] is None
    assert [item["path"] for item in filtered["items"]] == ["lib/arm64-v8a/libprobe.so"]
    for bad in ({"offset": -1}, {"limit": 0}, {"limit": 1001}):
        with pytest.raises(ValueError):
            inspect(apk.file_id, **bad)


def test_inspect_ipa_names_the_main_executable_and_plain_files_have_no_members(
    tmp_path: Path,
) -> None:
    env = make_tools(tmp_path)
    ipa_file = upload(env, "a.ipa", build_ipa(tmp_path / "a.ipa").read_bytes())
    so = upload(env, "libx.so", ARM64_SO)

    ipa_report = env.tools["file_inspect"](ipa_file.file_id)
    so_report = env.tools["file_inspect"](so.file_id)

    assert ipa_report["ipa"] == {"main_executable": "Payload/Probe.app/Probe"}
    paths = {item["path"] for item in ipa_report["members"]["items"]}
    assert "Payload/Probe.app/Probe" in paths and "Payload/Probe.app/readme.txt" not in paths
    assert so_report["format"]["format"] == "elf" and "members" not in so_report
    assert "program_open" in so_report["hint"]


# ---- archive_extract and program_open(member=...) -----------------------------------------


def test_member_open_extracts_once_and_records_parent_and_member(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    member = "lib/arm64-v8a/libprobe.so"

    first = env.tools["program_open"](file_id=apk.file_id, member=member, analyze=False)
    again = env.tools["program_open"](file_id=apk.file_id, member=member, analyze=False)

    (child,) = extracted(env)
    assert child.parent_file_id == apk.file_id and child.member == member
    assert child.name == "arm64-v8a_libprobe.so" and child.sha256 == sha256(ARM64_SO).hexdigest()
    assert first["file_id"] == again["file_id"] == child.file_id
    assert first["source"] == {"file_id": apk.file_id, "member": member}
    assert again["reused"] is True and again["program_id"] == first["program_id"]
    assert [call["binary"] for call in env.fake.opened] == [
        env.transfer.store.blob_path(child.file_id).resolve()
    ]
    listed = env.tools["program_list"]()
    assert listed[0]["source"] == {"file_id": apk.file_id, "member": member}


def test_archive_extract_is_idempotent_and_shares_files_with_member_open(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    paths = ["lib/arm64-v8a/libprobe.so", "classes.dex"]

    opened = env.tools["program_open"](file_id=apk.file_id, member=paths[0], analyze=False)
    results = env.tools["archive_extract"](apk.file_id, paths)
    repeated = env.tools["archive_extract"](apk.file_id, list(reversed(paths)))

    assert [item["reused"] for item in results] == [True, False]
    assert results[0]["file_id"] == opened["file_id"]
    assert {item["file_id"] for item in repeated} == {item["file_id"] for item in results}
    assert all(item["reused"] for item in repeated)
    assert len(extracted(env)) == 2


def test_unknown_member_lists_close_matches_and_writes_nothing(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)

    with pytest.raises(ValueError, match=r"没有该成员.*lib/arm64-v8a/libprobe\.so"):
        env.tools["program_open"](
            file_id=apk.file_id, member="lib/arm64-v8a/libprob.so", analyze=False
        )
    with pytest.raises(ValueError, match=r"相近的成员：.*lib/armeabi-v7a/libprobe\.so"):
        env.tools["archive_extract"](apk.file_id, ["lib/x86/libprobe.so"])
    assert extracted(env) == [] and env.fake.opened == []


def test_member_of_an_ipa_is_a_fat_binary_and_takes_fat_arch(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    ipa_file = upload(env, "a.ipa", build_ipa(tmp_path / "a.ipa").read_bytes())
    main = "Payload/Probe.app/Probe"

    with pytest.raises(ValueError, match="fat_arch.*arm64, arm64e"):
        env.tools["program_open"](file_id=ipa_file.file_id, member=main, analyze=False)
    opened = env.tools["program_open"](
        file_id=ipa_file.file_id, member=main, fat_arch="arm64e", analyze=False
    )

    assert opened["fat_arch"] == "arm64e"
    options = env.fake.opened[-1]["import_options"]
    assert options.fat_slice.arch == "arm64e"
    assert len(extracted(env)) == 1


def test_whole_archives_are_refused_except_apk(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    ipa_file = upload(env, "a.ipa", build_ipa(tmp_path / "a.ipa").read_bytes())
    plain = upload_zip(env, tmp_path, "bundle.zip", {"bin/libx.so": ARM64_SO})
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    so = upload(env, "libx.so", ARM64_SO)

    with pytest.raises(ValueError, match=r"ipa 压缩包.*member.*Payload/Probe\.app/Probe"):
        env.tools["program_open"](file_id=ipa_file.file_id, analyze=False)
    with pytest.raises(ValueError, match=r"zip 压缩包.*files\(action='inspect'\)"):
        env.tools["program_open"](file_id=plain.file_id, analyze=False)
    with pytest.raises(ValueError, match="不是 zip 压缩包（识别为 elf）"):
        env.tools["program_open"](file_id=so.file_id, member="x", analyze=False)
    with pytest.raises(ValueError, match="member 只能与 file_id"):
        env.tools["program_open"]("/x", member="x", analyze=False)
    assert env.fake.opened == []

    env.tools["program_open"](file_id=apk.file_id, analyze=False)
    assert env.fake.opened[-1]["binary"] == env.transfer.store.blob_path(apk.file_id).resolve()


def test_gzf_upload_opens_whole_and_is_refused_without_the_gzf_suffix(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    packed = b"\xac\xed\x00\x05\x77\x0c" + bytes.fromhex("2e30212634e92c20") + bytes(64)
    good = upload(env, "libx.so.gzf", packed)
    renamed = upload(env, "backup.bin", packed + b"\0")

    assert env.tools["file_inspect"](good.file_id)["hint"].startswith("Ghidra 打包文件")
    with pytest.raises(ValueError, match=r"\.gzf 结尾"):
        env.tools["program_open"](file_id=renamed.file_id, analyze=False)
    assert env.fake.opened == []

    env.tools["program_open"](file_id=good.file_id, analyze=False)
    assert env.fake.opened[-1]["binary"] == env.transfer.store.blob_path(good.file_id).resolve()


# ---- program_loaders -----------------------------------------------------------------------


def test_program_loaders_returns_load_specs_preferred_first_with_paging(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)

    first = env.tools["program_loaders"](apk.file_id, member="lib/arm64-v8a/libprobe.so", limit=2)
    raw = env.tools["program_loaders"](
        apk.file_id, member="lib/arm64-v8a/libprobe.so", contains="raw binary", offset=4
    )

    (child,) = extracted(env)
    assert first["file_id"] == child.file_id
    assert first["source"] == {"file_id": apk.file_id, "member": "lib/arm64-v8a/libprobe.so"}
    assert first["format"]["arch"] == "aarch64" and first["fat_arch"] is None
    assert first["total"] == 6 and first["next_offset"] == 2
    assert first["specs"][0] == {
        "loader": "ElfLoader",
        "loader_name": "Executable and Linking Format (ELF)",
        "language_id": "AARCH64:LE:64:v8A",
        "compiler_spec_id": "default",
        "preferred": True,
        "image_base": "0x0",
    }
    assert raw["total"] == 5 and len(raw["specs"]) == 1 and raw["next_offset"] is None
    assert env.fake.load_spec_calls[0] == (env.transfer.store.blob_path(child.file_id), None)


def test_program_loaders_needs_a_slice_for_fat_binaries(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    ipa_file = upload(env, "a.ipa", build_ipa(tmp_path / "a.ipa").read_bytes())
    so = upload(env, "libx.so", ARM64_SO)
    main = "Payload/Probe.app/Probe"

    with pytest.raises(ValueError, match="arm64, arm64e"):
        env.tools["program_loaders"](ipa_file.file_id, member=main)
    with pytest.raises(ValueError, match="不是胖二进制"):
        env.tools["program_loaders"](so.file_id, fat_arch="arm64")
    chosen = env.tools["program_loaders"](ipa_file.file_id, member=main, fat_arch="arm64e")

    assert chosen["fat_arch"] == "arm64e"
    assert env.fake.load_spec_calls[-1][1].arch == "arm64e"


# ---- raw images: base_address ------------------------------------------------------------


def test_base_address_selects_the_raw_loader_and_is_part_of_the_identity(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    raw = upload(env, "text.bin", bytes(range(256)) * 4)
    open_ = env.tools["program_open"]

    first = open_(
        file_id=raw.file_id,
        language_id="AARCH64:LE:64:v8A",
        base_address="0x100004000",
        analyze=False,
    )
    same = open_(
        file_id=raw.file_id, language_id="AARCH64:LE:64:v8A", base_address="100004000",
        analyze=False,
    )  # fmt: skip
    other = open_(
        file_id=raw.file_id, language_id="AARCH64:LE:64:v8A", base_address="0X2000",
        analyze=False,
    )  # fmt: skip

    assert same["program_id"] == first["program_id"] and same["reused"] is True
    assert other["program_id"] != first["program_id"]
    names = [call["project_name"] for call in env.fake.opened]
    assert len(names) == 2 and names[0] != names[1]
    options = env.fake.opened[0]["import_options"]
    assert options.loader == "BinaryLoader" and options.base_address == "0x100004000"
    assert env.fake.opened[1]["import_options"].base_address == "0x2000"


def test_base_address_is_validated_at_the_boundary(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    raw = upload(env, "text.bin", bytes(64))
    open_ = env.tools["program_open"]

    with pytest.raises(ValueError, match="language_id"):
        open_(file_id=raw.file_id, base_address="0x1000", analyze=False)
    with pytest.raises(ValueError, match="十六进制"):
        open_(file_id=raw.file_id, language_id="x86:LE:32:default", base_address="zz")
    with pytest.raises(ValueError, match="十六进制"):
        open_(file_id=raw.file_id, language_id="x86:LE:32:default", base_address="0x" + "1" * 17)
    with pytest.raises(ValueError, match="BinaryLoader"):
        open_(
            file_id=raw.file_id,
            language_id="x86:LE:32:default",
            loader="ElfLoader",
            base_address="0x1000",
        )
    assert env.fake.opened == []


def test_import_identity_without_a_base_address_is_unchanged() -> None:
    options = ImportOptions(language_id="L", compiler_spec_id="C", loader="X")

    assert options.identity() == "L|C|X||"
    assert ImportOptions(base_address="0x10").identity() == "||||" + "|base=0x10"
    assert ImportOptions(base_address="0x10").is_default is False


# ---- file_list filters and file_delete semantics -------------------------------------------


def test_file_list_filters_by_kind_format_parent_and_name(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    exe = upload(env, "probe.exe", pe())
    env.tools["archive_extract"](apk.file_id, ["lib/arm64-v8a/libprobe.so", "classes.dex"])
    listing = env.tools["file_list"]

    def ids(**filters) -> set[str]:
        return {row["file_id"] for row in listing(**filters)["files"]}

    children = ids(parent_file_id=apk.file_id)
    assert len(children) == 2 and ids(kind="extracted") == children
    assert ids(kind="upload") == {apk.file_id, exe.file_id}
    assert ids(format="pe") == {exe.file_id} and ids(format="apk") == {apk.file_id}
    assert len(ids(contains="LIBPROBE")) == 1
    row = next(r for r in listing(format="elf")["files"])
    assert row["parent_file_id"] == apk.file_id and row["member"] == "lib/arm64-v8a/libprobe.so"
    assert row["format"]["arch"] == "aarch64"
    assert listing(format="dex", kind="upload")["total"] == 0
    for bad in ({"kind": "nope"}, {"format": "nope"}, {"parent_file_id": "../x"}):
        with pytest.raises(ValueError):
            listing(**bad)


def test_deleting_an_archive_keeps_children_unless_asked(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    results = env.tools["archive_extract"](apk.file_id, ["classes.dex"])
    child = results[0]["file_id"]

    outcome = env.tools["file_delete"](apk.file_id)

    assert outcome == {"deleted": [apk.file_id], "children_kept": [child]}
    kept = env.transfer.store.get(child)
    assert kept.parent_file_id == apk.file_id and kept.source["member"] == "classes.dex"
    assert env.tools["file_download_create"](child)["sha256"] == results[0]["sha256"]


def test_delete_with_children_is_all_or_nothing_while_a_child_is_open(tmp_path: Path) -> None:
    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    opened = env.tools["program_open"](
        file_id=apk.file_id, member="lib/arm64-v8a/libprobe.so", analyze=False
    )
    env.tools["archive_extract"](apk.file_id, ["classes.dex"])
    before = {item.file_id for item in env.transfer.store.list()}

    with pytest.raises(ValueError, match=f"{opened['file_id']}.*program_close.*未删除任何文件"):
        env.tools["file_delete"](apk.file_id, include_children=True)
    assert {item.file_id for item in env.transfer.store.list()} == before

    env.workspace.close(opened["program_id"])
    outcome = env.tools["file_delete"](apk.file_id, include_children=True)

    assert set(outcome["deleted"]) == before and outcome["children_kept"] == []
    assert env.transfer.store.list() == []


def corrupt_member(path: Path, members: dict[str, bytes], target: str) -> Path:
    """Deflate every member, then overwrite the start of `target`'s compressed stream."""

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    raw = bytearray(path.read_bytes())
    start = raw.find(target.encode()) + len(target)  # 第一次出现是本地文件头里的名字
    raw[start : start + 8] = b"\xff" * 8
    path.write_bytes(bytes(raw))
    return path


def test_a_corrupt_member_never_escapes_the_archive_error_contract(tmp_path: Path) -> None:
    from ghidra_mcp import apk, archives, ipa

    env = make_tools(tmp_path)
    library = "lib/arm64-v8a/libprobe.so"
    broken_so = corrupt_member(tmp_path / "so.apk", APK_MEMBERS, library)
    assert library not in {item.path for item in archives.loadable_members(broken_so, None)}
    with archives.open_zip(broken_so) as archive, pytest.raises(archives.ArchiveError):
        archives.read_member(archive, library, 1 << 20)
    stored = upload(env, "so.apk", broken_so.read_bytes())
    with pytest.raises(ValueError, match=f"无法读取 {library}"):
        env.tools["archive_extract"](stored.file_id, [library])
    assert extracted(env) == []
    report = apk.inspect_apk(broken_so)
    assert report["native_libraries"]["by_abi"]["arm64-v8a"][0]["sha256_prefix"] is None

    manifest = corrupt_member(tmp_path / "manifest.apk", APK_MEMBERS, "AndroidManifest.xml")
    report = apk.inspect_apk(manifest)
    assert report["manifest"] is None and "AndroidManifest.xml" in report["manifest_error"]

    framework = "Payload/Probe.app/Frameworks/Kit.framework/KitBin"
    ipa_path = build_plain_ipa(tmp_path / "plain.ipa")
    with zipfile.ZipFile(ipa_path) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    broken_ipa = corrupt_member(tmp_path / "kit.ipa", members, framework)
    assert framework not in {item["path"] for item in ipa.inspect_ipa(broken_ipa)["components"]}
    assert framework not in {item.path for item in archives.loadable_members(broken_ipa, None)}


def test_delete_waits_for_a_running_extract_so_no_child_is_orphaned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    from ghidra_mcp import archives

    env = make_tools(tmp_path)
    apk = upload_zip(env, tmp_path, "probe.apk", APK_MEMBERS)
    copying, release = threading.Event(), threading.Event()
    real_copier = archives._copier

    def slow_copier(archive, info):
        copy = real_copier(archive, info)

        def blocked(stream):
            copying.set()
            assert release.wait(5)
            copy(stream)

        return blocked

    monkeypatch.setattr(archives, "_copier", slow_copier)
    extract = threading.Thread(
        target=env.tools["archive_extract"], args=(apk.file_id, ["classes.dex"])
    )
    extract.start()
    assert copying.wait(5)
    outcome: dict = {}
    delete = threading.Thread(
        target=lambda: outcome.update(env.tools["file_delete"](apk.file_id, include_children=True))
    )
    delete.start()
    delete.join(0.2)
    assert delete.is_alive()  # 提取还没写完，删除在等

    release.set()
    extract.join(5)
    delete.join(5)

    assert len(outcome["deleted"]) == 2 and outcome["children_kept"] == []
    assert env.transfer.store.list() == []
