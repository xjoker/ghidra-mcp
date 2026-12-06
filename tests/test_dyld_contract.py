"""dyld_shared_cache：头部解析、子缓存链接、镜像分页与 program_open 参数契约。"""

from __future__ import annotations

from pathlib import Path
import struct
from types import SimpleNamespace
from uuid import UUID

import pytest

from ghidra_mcp.files import FileTransfer
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError

from test_import_options_contract import make_tools as make_program_tools

BASE = "dyld_shared_cache_arm64e"
BASE_UUID = UUID(int=1)
SUBCACHES = {".01": UUID(int=2), ".02.dyldreadonly": UUID(int=3), ".symbols": UUID(int=4)}
IMAGES = [
    ("/usr/lib/libobjc.A.dylib", 0x180000000),
    ("/System/Library/Frameworks/Security.framework/Security", 0x181000000),
    ("/System/Library/Frameworks/UIKit.framework/UIKit", 0x182000000),
    ("/usr/lib/system/libsystem_c.dylib", 0x183000000),
]
HEADER_SIZE = 0x200


def cache_bytes(
    uuid: UUID,
    *,
    subcaches: dict[str, UUID] | None = None,
    images: list[tuple[str, int]] = (),
    symbols: UUID | None = None,
) -> bytes:
    head = bytearray(HEADER_SIZE)
    head[:16] = b"dyld_v1   arm64e\0"[:16]
    entries = b"".join(
        bytes(sub.bytes) + struct.pack("<Q", 0) + suffix.encode().ljust(32, b"\0")
        for suffix, sub in (subcaches or {}).items()
        if suffix != ".symbols"
    )
    array_offset = HEADER_SIZE
    table_offset = array_offset + len(entries)
    pool_offset = table_offset + 32 * len(images)
    table, pool = b"", b""
    for path, address in images:
        table += struct.pack("<QQQII", address, 0, 0, pool_offset + len(pool), 0)
        pool += path.encode() + b"\0"
    struct.pack_into("<I", head, 0x10, HEADER_SIZE)
    head[0x58:0x68] = uuid.bytes
    struct.pack_into("<I", head, 0xD8, 2)
    struct.pack_into("<I", head, 0x16C, (18 << 16) | (4 << 8) | 1)
    struct.pack_into("<II", head, 0x188, array_offset, len(entries) // 56)
    head[0x190:0x1A0] = (symbols or UUID(int=0)).bytes
    struct.pack_into("<II", head, 0x1C0, table_offset, len(images))
    return bytes(head) + entries + table + pool


def store(transfer: FileTransfer, name: str, data: bytes):
    return transfer.store.add_export(name, lambda stream: stream.write(data), kind="upload")


def upload_cache(transfer: FileTransfer, *, images=IMAGES):
    subcaches = {suffix: uuid for suffix, uuid in SUBCACHES.items()}
    base = store(
        transfer,
        BASE,
        cache_bytes(
            BASE_UUID, subcaches=subcaches, images=list(images), symbols=SUBCACHES[".symbols"]
        ),
    )
    subs = {
        suffix: store(transfer, BASE + suffix, cache_bytes(uuid))
        for suffix, uuid in subcaches.items()
    }
    return base, subs


def file_tools(transfer: FileTransfer):
    from ghidra_mcp.tools.files import register_file_tools

    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: set()), transfer)
    return {tool.name: tool.handler for tool in registry.enabled_tools()}


def test_base_alone_reports_header_and_missing_subcaches(transfer: FileTransfer) -> None:
    base, _ = upload_cache(transfer)

    report = file_tools(transfer)["dyld_cache_images"](base.file_id)

    cache = report["cache"]
    assert (cache["arch"], cache["platform"], cache["os_version"]) == ("arm64e", "iOS", "18.4.1")
    assert cache["uuid"] == str(BASE_UUID).upper()
    assert [item["suffix"] for item in cache["expected_subcaches"]] == list(SUBCACHES)
    assert cache["missing_subcaches"] == [BASE + suffix for suffix in SUBCACHES]
    assert report["ready"] is False and report["linked"] == []
    assert report["total"] == len(IMAGES)
    assert report["images"][0] == {"path": IMAGES[0][0], "address": "0x180000000"}


def test_linking_is_idempotent_and_completes_the_set(transfer: FileTransfer) -> None:
    base, subs = upload_cache(transfer)
    ids = [item.file_id for item in subs.values()]
    tool = file_tools(transfer)["dyld_cache_images"]

    first = tool(base.file_id, subcache_file_ids=ids)
    second = tool(base.file_id, subcache_file_ids=ids + ids[:1])

    assert first["ready"] is True and first["cache"]["missing_subcaches"] == []
    assert [item["file_name"] for item in first["linked"]] == [
        BASE + suffix for suffix in SUBCACHES
    ]
    assert second["linked"] == first["linked"]
    blob = transfer.store.blob_path(base.file_id)
    assert sorted(path.name for path in blob.parent.iterdir()) == sorted(
        [BASE] + [BASE + s for s in SUBCACHES]
    )
    assert (blob.parent / (BASE + ".01")).read_bytes() == cache_bytes(SUBCACHES[".01"])


def test_deleted_subcache_leaves_a_dangling_link_reported_missing(transfer: FileTransfer) -> None:
    base, subs = upload_cache(transfer)
    tool = file_tools(transfer)["dyld_cache_images"]
    tool(base.file_id, subcache_file_ids=[item.file_id for item in subs.values()])

    transfer.store.delete(subs[".01"].file_id)

    report = tool(base.file_id)
    assert report["cache"]["missing_subcaches"] == [BASE + ".01"] and report["ready"] is False


def test_foreign_or_misnamed_subcache_is_rejected(transfer: FileTransfer) -> None:
    base, _ = upload_cache(transfer)
    foreign_uuid = store(transfer, BASE + ".01", cache_bytes(UUID(int=99)))
    misnamed = store(transfer, BASE + ".77", cache_bytes(UUID(int=2)))
    other_base = store(transfer, "dyld_shared_cache_x86_64.01", cache_bytes(UUID(int=2)))
    not_cache = store(transfer, BASE + ".02.dyldreadonly", b"hello")
    tool = file_tools(transfer)["dyld_cache_images"]

    with pytest.raises(ToolInputError, match="UUID"):
        tool(base.file_id, subcache_file_ids=[foreign_uuid.file_id])
    for stray in (misnamed, other_base):
        with pytest.raises(ToolInputError, match="不是 .* 的子缓存"):
            tool(base.file_id, subcache_file_ids=[stray.file_id])
    with pytest.raises(ToolInputError, match="UUID"):
        tool(base.file_id, subcache_file_ids=[not_cache.file_id])
    assert [p.name for p in transfer.store.blob_path(base.file_id).parent.iterdir()] == [BASE]


def test_images_page_and_filter_case_insensitively(transfer: FileTransfer) -> None:
    base, _ = upload_cache(transfer)
    tool = file_tools(transfer)["dyld_cache_images"]

    paged = tool(base.file_id, offset=1, limit=2)
    filtered = tool(base.file_id, contains="FRAMEWORKS/sec")

    assert [item["path"] for item in paged["images"]] == [IMAGES[1][0], IMAGES[2][0]]
    assert paged["total"] == 4 and paged["offset"] == 1
    assert [item["path"] for item in filtered["images"]] == [IMAGES[1][0]] and filtered[
        "total"
    ] == 1
    assert tool(base.file_id, contains="nothing-like-this")["images"] == []
    with pytest.raises(ToolInputError, match="limit"):
        tool(base.file_id, limit=0)
    with pytest.raises(ToolInputError, match="offset"):
        tool(base.file_id, offset=-1)


def test_not_a_cache_and_unknown_ids_are_clear_errors(transfer: FileTransfer) -> None:
    plain = store(transfer, "app", b"\xcf\xfa\xed\xfe" + bytes(64))
    tool = file_tools(transfer)["dyld_cache_images"]

    with pytest.raises(ToolInputError, match="dyld_shared_cache"):
        tool(plain.file_id)
    with pytest.raises(ToolInputError):
        tool("0" * 32)
    with pytest.raises(ToolInputError):
        tool("not-an-id")


def test_older_header_without_optional_fields_still_parses(transfer: FileTransfer) -> None:
    head = bytearray(0x1C8)
    head[:16] = b"dyld_v1  arm64\0\0"
    struct.pack_into("<I", head, 0x10, 0x1C8)
    struct.pack_into("<II", head, 0x18, 0x1C8, 1)  # imagesOffsetOld/Count
    head[0x58:0x68] = BASE_UUID.bytes
    data = (
        bytes(head) + struct.pack("<QQQII", 0x1000, 0, 0, 0x1C8 + 32, 0) + b"/usr/lib/old.dylib\0"
    )
    stored = store(transfer, "dyld_shared_cache_arm64", data)

    report = file_tools(transfer)["dyld_cache_images"](stored.file_id)

    assert report["cache"]["os_version"] is None and report["cache"]["platform"] is None
    assert report["images"] == [{"path": "/usr/lib/old.dylib", "address": "0x1000"}]
    assert report["ready"] is True


def open_tool(tmp_path: Path, transfer: FileTransfer):
    tools, workspace, fake = make_program_tools(tmp_path, transfer)
    return tools["program_open"].handler, workspace, fake


def test_program_open_validates_dyld_arguments(tmp_path: Path, transfer: FileTransfer) -> None:
    open_, workspace, fake = open_tool(tmp_path, transfer)
    base, subs = upload_cache(transfer)
    link = file_tools(transfer)["dyld_cache_images"]
    image = IMAGES[1][0]

    with pytest.raises(ToolInputError, match="互斥"):
        open_(file_id=base.file_id, dyld_image=image, fat_arch="arm64e")
    with pytest.raises(ToolInputError, match="dyld_image"):
        open_(file_id=base.file_id, dyld_image=" ")
    with pytest.raises(ToolInputError, match="dyld_cache_images.*dyld_image"):
        open_(file_id=base.file_id)
    with pytest.raises(ToolInputError) as missing:
        open_(file_id=base.file_id, dyld_image=image)
    for suffix in SUBCACHES:
        assert BASE + suffix in str(missing.value)
    assert "subcache_file_ids" in str(missing.value)

    link(base.file_id, subcache_file_ids=[item.file_id for item in subs.values()])
    with pytest.raises(
        ToolInputError, match="contains.*dyld_cache_images|dyld_cache_images.*contains"
    ):
        open_(file_id=base.file_id, dyld_image="/System/Library/Frameworks/Nope.framework/Nope")
    plain = store(transfer, "thin", b"\xcf\xfa\xed\xfe" + bytes(64))
    with pytest.raises(ToolInputError, match="不是 dyld_shared_cache"):
        open_(file_id=plain.file_id, dyld_image=image)
    assert workspace.list_open() == [] and fake.calls == []


def test_program_open_imports_the_image_with_its_own_project(
    tmp_path: Path, transfer: FileTransfer
) -> None:
    open_, workspace, fake = open_tool(tmp_path, transfer)
    base, subs = upload_cache(transfer)
    file_tools(transfer)["dyld_cache_images"](
        base.file_id, subcache_file_ids=[item.file_id for item in subs.values()]
    )

    first = open_(file_id=base.file_id, dyld_image=IMAGES[1][0], analyze=False)
    second = open_(file_id=base.file_id, dyld_image=IMAGES[0][0], analyze=False)

    options = [call["import_options"] for call in fake.calls]
    assert [o.dyld_image for o in options] == [IMAGES[1][0], IMAGES[0][0]]
    assert [o.program_name_suffix for o in options] == ["@Security", "@libobjc.A.dylib"]
    assert fake.calls[0]["project_name"] != fake.calls[1]["project_name"]
    assert first["file_id"] == base.file_id and "fat_arch" not in first
    assert {item["program_id"] for item in workspace.list_open()} == {
        first["program_id"],
        second["program_id"],
    }


def test_program_open_binary_path_finds_siblings_next_to_the_cache(
    tmp_path: Path, transfer: FileTransfer
) -> None:
    open_, _, fake = open_tool(tmp_path, transfer)
    root = tmp_path / "in"
    (root / BASE).write_bytes(
        cache_bytes(BASE_UUID, subcaches={".01": SUBCACHES[".01"]}, images=IMAGES)
    )

    with pytest.raises(ToolInputError, match=BASE + r"\.01"):
        open_(binary_path=str(root / BASE), dyld_image=IMAGES[0][0], analyze=False)
    (root / (BASE + ".01")).write_bytes(cache_bytes(SUBCACHES[".01"]))
    opened = open_(binary_path=str(root / BASE), dyld_image=IMAGES[0][0], analyze=False)

    assert "path" not in opened and opened["source"] == {"binary_path": str(root / BASE)}
    assert fake.calls[0]["import_options"].dyld_image == IMAGES[0][0]
