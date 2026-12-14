from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from ghidra_mcp.registry import ToolRegistry

MCP_TOKEN = "private-test-token-0123456789012345"
PUBLIC_URL = "https://mcp.example"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def make_transfer(tmp_path: Path, *, max_upload_bytes: int = 1024, ttl: int = 900):
    from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets

    clock = Clock()
    transfer = FileTransfer(
        store=FileStore(tmp_path / "files"),
        tickets=TransferTickets(ttl_seconds=ttl, clock=clock),
        public_url=PUBLIC_URL,
        max_upload_bytes=max_upload_bytes,
    )
    return transfer, clock


def make_client(transfer) -> TestClient:
    from ghidra_mcp.server import create_mcp_app

    app = create_mcp_app(
        ToolRegistry(),
        host="127.0.0.1",
        port=8765,
        auth_token=MCP_TOKEN,
        public_url=PUBLIC_URL,
        transfer=transfer,
    )
    return TestClient(app.streamable_http_app())


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def issue_upload(transfer, *, name="a.bin", size=None, digest=None):
    file_id = transfer.store.reserve_upload(name)
    token, _ = transfer.tickets.issue(
        "upload",
        file_id,
        max_bytes=size if size is not None else transfer.max_upload_bytes,
        expected_size=size,
        expected_sha256=digest,
    )
    return file_id, token


def stored_download(transfer, data: bytes, name: str = "tool.bin"):
    from ghidra_mcp.files import StoredFile

    stored: StoredFile = transfer.store.add_export(name, lambda stream: stream.write(data))
    token, _ = transfer.tickets.issue("download", stored.file_id)
    return stored, token


def test_upload_happy_path_verifies_sha256_and_publishes_atomically(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    data = b"\x7fELF" + bytes(range(200))
    file_id, token = issue_upload(transfer, digest=sha256(data).hexdigest())

    with make_client(transfer) as client:
        response = client.put(f"/files/{file_id}", content=data, headers=bearer(token))

    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["file_id"] == file_id
    assert body["size_bytes"] == len(data)
    assert body["sha256"] == sha256(data).hexdigest()
    assert body["kind"] == "upload"
    assert transfer.store.blob_path(file_id).read_bytes() == data
    assert transfer.store.get(file_id).name == "a.bin"
    assert transfer.store.blob_path(file_id) == (
        (tmp_path / "files").resolve() / file_id / "data" / "a.bin"
    )
    assert (tmp_path / "files" / file_id / "meta.json").is_file()
    assert not (tmp_path / "files" / file_id / "pending.json").exists()
    assert not (tmp_path / "files" / file_id / "blob.partial").exists()


def test_upload_over_max_is_413_and_leaves_slot_retryable(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path, max_upload_bytes=16)
    file_id, token = issue_upload(transfer)

    with make_client(transfer) as client:
        too_big = client.put(f"/files/{file_id}", content=b"x" * 17, headers=bearer(token))
        retry = client.put(f"/files/{file_id}", content=b"x" * 16, headers=bearer(token))

    assert too_big.status_code == 413
    assert not (tmp_path / "files" / file_id / "blob.partial").exists()
    assert retry.status_code == 201


def test_upload_sha256_mismatch_is_400_and_publishes_nothing(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    file_id, token = issue_upload(transfer, digest=sha256(b"other").hexdigest())

    with make_client(transfer) as client:
        response = client.put(f"/files/{file_id}", content=b"actual", headers=bearer(token))

    assert response.status_code == 400
    assert not (tmp_path / "files" / file_id / "meta.json").exists()
    assert not (tmp_path / "files" / file_id / "data" / "a.bin").exists()


def test_upload_declared_size_mismatch_is_400(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    file_id, token = issue_upload(transfer, size=10)

    with make_client(transfer) as client:
        response = client.put(f"/files/{file_id}", content=b"short", headers=bearer(token))

    assert response.status_code == 400


def test_second_upload_to_a_filled_slot_is_409_and_keeps_first_bytes(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    file_id, token = issue_upload(transfer)

    with make_client(transfer) as client:
        first = client.put(f"/files/{file_id}", content=b"first", headers=bearer(token))
        second = client.put(f"/files/{file_id}", content=b"second", headers=bearer(token))

    assert first.status_code == 201
    assert second.status_code == 409
    assert transfer.store.blob_path(file_id).read_bytes() == b"first"


def test_unknown_expired_and_mcp_tokens_are_rejected_with_identical_401(tmp_path: Path) -> None:
    transfer, clock = make_transfer(tmp_path, ttl=60)
    file_id, token = issue_upload(transfer)

    with make_client(transfer) as client:
        wrong = client.put(f"/files/{file_id}", content=b"x", headers=bearer("nope"))
        missing = client.put(f"/files/{file_id}", content=b"x")
        mcp = client.put(f"/files/{file_id}", content=b"x", headers=bearer(MCP_TOKEN))
        clock.now += 61
        expired = client.put(f"/files/{file_id}", content=b"x", headers=bearer(token))

    for response in (wrong, missing, mcp, expired):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert response.headers["cache-control"] == "no-store"
    assert wrong.content == expired.content == mcp.content
    assert not (tmp_path / "files" / file_id / "data" / "a.bin").exists()


def test_mcp_token_is_not_accepted_for_download(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    stored, _token = stored_download(transfer, b"data")

    with make_client(transfer) as client:
        response = client.get(f"/files/{stored.file_id}", headers=bearer(MCP_TOKEN))

    assert response.status_code == 401


def test_ticket_scope_and_file_binding_are_enforced(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    file_id, upload_token = issue_upload(transfer)
    other_id, other_upload_token = issue_upload(transfer, name="b.bin")
    stored, download_token = stored_download(transfer, b"data")

    with make_client(transfer) as client:
        upload_with_download_ticket = client.put(
            f"/files/{file_id}", content=b"x", headers=bearer(download_token)
        )
        download_with_upload_ticket = client.get(
            f"/files/{stored.file_id}", headers=bearer(upload_token)
        )
        upload_to_other_file = client.put(
            f"/files/{other_id}", content=b"x", headers=bearer(upload_token)
        )

    assert upload_with_download_ticket.status_code == 401
    assert download_with_upload_ticket.status_code == 401
    assert upload_to_other_file.status_code == 401
    assert other_upload_token != upload_token


def test_download_returns_bytes_headers_and_supports_range(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    data = bytes(range(256))
    stored, token = stored_download(transfer, data, name="r\u00e9sum\u00e9 x.bin")

    with make_client(transfer) as client:
        full = client.get(f"/files/{stored.file_id}", headers=bearer(token))
        part = client.get(
            f"/files/{stored.file_id}", headers={**bearer(token), "Range": "bytes=10-19"}
        )
        retry = client.get(f"/files/{stored.file_id}", headers=bearer(token))

    assert full.status_code == 200
    assert full.content == data
    assert full.headers["x-content-sha256"] == sha256(data).hexdigest()
    assert full.headers["cache-control"] == "no-store"
    disposition = full.headers["content-disposition"]
    assert disposition.startswith("attachment;")
    assert "filename*=UTF-8''r%C3%A9sum%C3%A9%20x.bin" in disposition
    assert part.status_code == 206
    assert part.content == data[10:20]
    assert part.headers["content-range"] == "bytes 10-19/256"
    assert retry.status_code == 200


def test_download_of_missing_file_is_404_after_ticket_check(tmp_path: Path) -> None:
    transfer, _ = make_transfer(tmp_path)
    stored, token = stored_download(transfer, b"data")
    transfer.store.delete(stored.file_id)

    with make_client(transfer) as client:
        response = client.get(f"/files/{stored.file_id}", headers=bearer(token))

    assert response.status_code == 404


@pytest.mark.parametrize(
    "file_id",
    ["..", "not-a-uuid", "A" * 32, "0" * 31, "0" * 33, "..%2F..%2Fetc%2Fpasswd", "%2e%2e"],
)
def test_invalid_file_ids_are_rejected_before_any_filesystem_access(
    tmp_path: Path, file_id: str
) -> None:
    transfer, _ = make_transfer(tmp_path)

    class Forbidden:
        def __getattr__(self, name: str):
            raise AssertionError(f"store touched: {name}")

    transfer = SimpleNamespace(
        store=Forbidden(),
        tickets=transfer.tickets,
        public_url=PUBLIC_URL,
        max_upload_bytes=1,
    )
    with make_client(transfer) as client:
        put = client.put(f"/files/{file_id}", content=b"x", headers=bearer("t"))
        get = client.get(f"/files/{file_id}", headers=bearer("t"))

    assert put.status_code in {400, 404}
    assert get.status_code in {400, 404}


def test_parse_file_id_accepts_only_lowercase_uuid_hex() -> None:
    from ghidra_mcp.files import InvalidFileIdError, parse_file_id

    assert parse_file_id("a" * 32) == "a" * 32
    for bad in ("", "../x", "A" * 32, "a" * 31, "a" * 32 + "\n", "a/" + "b" * 30):
        with pytest.raises(InvalidFileIdError):
            parse_file_id(bad)


def test_name_sanitizer_keeps_only_a_safe_basename() -> None:
    from ghidra_mcp.files import sanitize_name

    assert sanitize_name("../../etc/passwd") == "passwd"
    assert sanitize_name("C:\\dir\\app.ipa") == "app.ipa"
    assert sanitize_name(".hidden") == "hidden"
    assert sanitize_name("a\x00b\nc.bin") == "abc.bin"
    assert sanitize_name("") == "file"
    assert sanitize_name("..") == "file"
    assert len(sanitize_name("x" * 400 + ".bin").encode()) <= 255


def test_tickets_store_only_hashes_and_prune_expired(tmp_path: Path) -> None:
    from ghidra_mcp.files import TicketError, TransferTickets

    clock = Clock()
    tickets = TransferTickets(ttl_seconds=60, clock=clock)
    file_id = "a" * 32
    token, ticket = tickets.issue("download", file_id)

    assert token not in tickets._entries
    assert ticket.expires_at == clock.now + 60
    assert tickets.resolve(token, "download", file_id) == ticket
    clock.now += 61
    with pytest.raises(TicketError):
        tickets.resolve(token, "download", file_id)
    assert tickets._entries == {}


def test_store_survives_crashed_upload_and_never_shows_partial_state(tmp_path: Path) -> None:
    from ghidra_mcp.files import FileNotFoundInStoreError, FileStore

    store = FileStore(tmp_path / "files")
    file_id = store.reserve_upload("a.bin")
    (tmp_path / "files" / file_id / "blob.partial").write_bytes(b"half")

    with pytest.raises(FileNotFoundInStoreError):
        store.get(file_id)


def test_upload_tool_issues_ticket_with_curl_example(tmp_path: Path) -> None:
    from ghidra_mcp.tools.files import register_file_tools

    transfer, clock = make_transfer(tmp_path, max_upload_bytes=100)
    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: set()), transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}

    assert list(tools) == [
        "file_upload_create",
        "file_download_create",
        "file_list",
        "file_inspect",
        "file_delete",
        "archive_extract",
        "ipa_inspect",
        "apk_inspect",
        "dyld_cache_images",
    ]
    assert all(tool.execution_lane == "control" for tool in tools.values())
    assert tools["file_delete"].annotations.destructiveHint is True
    assert tools["file_upload_create"].annotations.readOnlyHint is False
    assert tools["file_list"].annotations.readOnlyHint is True
    assert tools["file_inspect"].annotations.readOnlyHint is True
    assert tools["archive_extract"].annotations.idempotentHint is True

    issued = tools["file_upload_create"].handler(
        "../app.ipa", size_bytes=50, sha256=sha256(b"x" * 50).hexdigest().upper()
    )

    file_id = issued["file_id"]
    assert issued["method"] == "PUT"
    assert issued["url"] == f"{PUBLIC_URL}/files/{file_id}"
    assert issued["max_bytes"] == 50
    token = issued["headers"]["Authorization"].removeprefix("Bearer ")
    assert token in issued["example"] and issued["url"] in issued["example"]
    ticket = transfer.tickets.resolve(token, "upload", file_id)
    assert ticket.expected_sha256 == sha256(b"x" * 50).hexdigest()
    assert ticket.max_bytes == 50 and ticket.expected_size == 50
    assert issued["expires_at"].endswith("Z") or "+00:00" in issued["expires_at"]
    assert clock.now == ticket.expires_at - 900

    with make_client(transfer) as client:
        uploaded = client.put(f"/files/{file_id}", content=b"x" * 50, headers=bearer(token))
    assert uploaded.status_code == 201
    assert transfer.store.get(file_id).name == "app.ipa"

    default = tools["file_upload_create"].handler("x.bin")
    assert default["max_bytes"] == 100

    for bad in ({"size_bytes": 0}, {"size_bytes": 101}, {"sha256": "zz"}):
        with pytest.raises(ValueError):
            tools["file_upload_create"].handler("x.bin", **bad)


def test_download_tool_and_delete_tool_respect_open_sessions(tmp_path: Path) -> None:
    from ghidra_mcp.tools.files import register_file_tools

    transfer, _ = make_transfer(tmp_path)
    stored = transfer.store.add_export("out.bin", lambda stream: stream.write(b"abc"))
    open_programs: set[str] = set()
    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: open_programs), transfer)
    tools = {tool.name: tool.handler for tool in registry.enabled_tools()}

    issued = tools["file_download_create"](stored.file_id)
    assert issued["name"] == "out.bin" and issued["size_bytes"] == 3
    assert issued["kind"] == "export"
    assert issued["sha256"] == sha256(b"abc").hexdigest()
    assert issued["method"] == "GET"
    token = issued["headers"]["Authorization"].removeprefix("Bearer ")
    assert transfer.tickets.resolve(token, "download", stored.file_id).scope == "download"

    open_programs.add(str(transfer.store.blob_path(stored.file_id).resolve()))
    with pytest.raises(ValueError, match="program_close"):
        tools["file_delete"](stored.file_id)
    open_programs.clear()
    assert tools["file_delete"](stored.file_id) == {
        "deleted": [stored.file_id],
        "children_kept": [],
    }
    with pytest.raises(ValueError):
        tools["file_download_create"](stored.file_id)
    with pytest.raises(ValueError):
        tools["file_download_create"]("../../etc")


class FakeAPI:
    def __init__(self, binary: Path) -> None:
        self.binary = binary


class FakePyGhidra:
    def __init__(self) -> None:
        self.opened: list[Path] = []

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self) -> object:
        return object()

    @contextmanager
    def _program_context_factory(self, binary_path: Path, **_options: object):
        self.opened.append(binary_path)
        yield FakeAPI(binary_path)


def program_tools(tmp_path: Path, *, input_root: Path | None):
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
    from ghidra_mcp.tools.programs import register_program_tools

    install_dir = tmp_path / "ghidra"
    (install_dir / "Ghidra").mkdir(parents=True)
    (install_dir / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )
    fake = FakePyGhidra()
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=fake),
        project_location=tmp_path / "projects",
        input_root=input_root,
    )
    transfer, _ = make_transfer(tmp_path / "projects")
    registry = ToolRegistry()
    register_program_tools(registry, workspace, object(), lambda _job: None, transfer)
    return {tool.name: tool for tool in registry.enabled_tools()}, transfer, fake


def test_program_open_resolves_file_id_to_the_stored_blob(tmp_path: Path) -> None:
    tools, transfer, fake = program_tools(tmp_path, input_root=None)
    file_id, token = issue_upload(transfer)
    with make_client(transfer) as client:
        assert client.put(f"/files/{file_id}", content=b"bin", headers=bearer(token)).is_success

    opened = tools["program_open"].handler(file_id=file_id, analyze=False)

    assert fake.opened == [transfer.store.blob_path(file_id).resolve()]
    assert opened["file_id"] == file_id
    assert opened["source"] == {"file_id": file_id, "member": None}
    assert tools["program_open"].contract_version == 6


def test_program_open_file_id_is_allowed_even_when_input_root_is_set(tmp_path: Path) -> None:
    input_root = tmp_path / "input"
    input_root.mkdir()
    tools, transfer, fake = program_tools(tmp_path, input_root=input_root)
    stored = transfer.store.add_export("x.bin", lambda stream: stream.write(b"abc"))

    tools["program_open"].handler(file_id=stored.file_id, analyze=False)

    assert len(fake.opened) == 1


def test_program_open_requires_exactly_one_source(tmp_path: Path) -> None:
    tools, transfer, _ = program_tools(tmp_path, input_root=tmp_path)
    stored = transfer.store.add_export("x.bin", lambda stream: stream.write(b"abc"))
    handler = tools["program_open"].handler

    with pytest.raises(ValueError, match="binary_path.*file_id"):
        handler(analyze=False)
    with pytest.raises(ValueError, match="binary_path.*file_id"):
        handler("/x", file_id=stored.file_id, analyze=False)
    with pytest.raises(ValueError):
        handler(file_id="../../etc/passwd", analyze=False)
    with pytest.raises(ValueError):
        handler(file_id="a" * 32, analyze=False)


def test_binary_path_is_rejected_without_an_input_root_when_transfer_is_enabled(
    tmp_path: Path,
) -> None:
    tools, _, fake = program_tools(tmp_path, input_root=None)
    binary = tmp_path / "x.bin"
    binary.write_bytes(b"x")

    with pytest.raises(ValueError, match="GHIDRA_MCP_INPUT_ROOT"):
        tools["program_open"].handler(str(binary), analyze=False)
    assert fake.opened == []


def test_service_wires_transfer_routes_and_tools(tmp_path: Path) -> None:
    import asyncio

    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = Settings(
        install_dir=install_dir,
        storage_root=tmp_path / "projects",
        public_url=PUBLIC_URL,
        auth_token=MCP_TOKEN,
        transfer_ttl_seconds=120,
        max_upload_bytes=64,
    )
    service = create_service(settings, pyghidra_module=FakePyGhidra())
    try:
        names = {tool.name for tool in asyncio.run(service.app.list_tools())}
        assert {"workspace"} <= names
        with TestClient(service.app.streamable_http_app()) as client:
            assert client.put("/files/" + "a" * 32, content=b"x").status_code == 401
        assert (tmp_path / "projects" / "files").is_dir()
    finally:
        service.shutdown()


def test_blob_keeps_the_sanitized_original_name_for_pending_and_exports(tmp_path: Path) -> None:
    from ghidra_mcp.files import FileNotFoundInStoreError, FileStore

    store = FileStore(tmp_path / "files")
    pending = store.reserve_upload("../dir/Payload.app")
    export = store.add_export("out.json", lambda stream: stream.write(b"{}"))

    assert store.blob_path(pending).parts[-2:] == ("data", "Payload.app")
    assert store.blob_path(export.file_id).parts[-2:] == ("data", "out.json")
    assert store.blob_path(export.file_id).read_bytes() == b"{}"
    with pytest.raises(FileNotFoundInStoreError):
        store.blob_path("f" * 32)


def test_store_list_returns_only_completed_files_newest_first(tmp_path: Path) -> None:
    from ghidra_mcp.files import FileStore

    store = FileStore(tmp_path / "files")
    store.reserve_upload("pending.bin")
    (tmp_path / "files" / "not-an-id").mkdir()
    first = store.add_export("a.bin", lambda stream: stream.write(b"a"))
    second = store.add_export("b.bin", lambda stream: stream.write(b"bb"))

    listed = store.list()

    assert {item.file_id for item in listed} == {first.file_id, second.file_id}
    assert [item.created_at for item in listed] == sorted(
        (item.created_at for item in listed), reverse=True
    )


def test_file_list_tool_is_paginated_and_read_only(tmp_path: Path) -> None:
    from ghidra_mcp.tools.files import register_file_tools

    transfer, _ = make_transfer(tmp_path)
    for index in range(3):
        transfer.store.add_export(f"f{index}.bin", lambda stream: stream.write(b"abc"))
    registry = ToolRegistry()
    register_file_tools(registry, SimpleNamespace(open_paths=lambda: set()), transfer)
    definition = {tool.name: tool for tool in registry.enabled_tools()}["file_list"]

    assert definition.execution_lane == "control"
    everything = definition.handler()
    page = definition.handler(offset=1, limit=1)

    assert everything["total"] == 3 and len(everything["files"]) == 3
    assert everything["next_offset"] is None
    assert page["files"] == [everything["files"][1]] and page["next_offset"] == 2
    assert set(everything["files"][0]) == {
        "file_id",
        "name",
        "kind",
        "size_bytes",
        "sha256",
        "created_at",
        "format",
        "parent_file_id",
        "member",
    }
    with pytest.raises(ValueError):
        definition.handler(limit=0)
    with pytest.raises(ValueError):
        definition.handler(offset=-1)


def test_sanitize_name_is_idempotent_after_truncation() -> None:
    from ghidra_mcp.files import sanitize_name

    for name in ("x" * 254 + " é", "a" * 300, " ..hidden ", "dir/  name  "):
        once = sanitize_name(name)
        assert sanitize_name(once) == once


def test_stale_upload_slots_are_swept_and_pending_slots_are_capped(tmp_path: Path) -> None:
    import os

    from ghidra_mcp.files import FileStore, FileStoreError

    root = tmp_path / "files"
    first = FileStore(root, pending_ttl_seconds=60, max_pending=2)
    stale = first.reserve_upload("old.bin")
    old = (root / stale / "pending.json").stat().st_mtime - 3600
    os.utime(root / stale / "pending.json", (old, old))

    restarted = FileStore(root, pending_ttl_seconds=60, max_pending=2)
    assert not (root / stale).exists()

    restarted.reserve_upload("a.bin")
    restarted.reserve_upload("b.bin")
    with pytest.raises(FileStoreError, match="待上传"):
        restarted.reserve_upload("c.bin")


def test_upload_is_aborted_when_its_ticket_expires_mid_stream(tmp_path: Path) -> None:
    import anyio

    from ghidra_mcp.files import FileNotFoundInStoreError, TicketError

    transfer, clock = make_transfer(tmp_path)
    file_id = transfer.store.reserve_upload("slow.bin")

    async def chunks():
        yield b"a" * 10
        clock.now += 1000
        yield b"b" * 10

    async def upload() -> None:
        await transfer.store.write_upload(
            file_id, chunks(), max_bytes=1024, deadline=clock.now + 900, clock=clock
        )

    with pytest.raises(TicketError):
        anyio.run(upload)
    with pytest.raises(FileNotFoundInStoreError):
        transfer.store.get(file_id)
    assert not (tmp_path / "files" / file_id / "blob.partial").exists()


def test_delete_removes_the_slot_atomically_so_a_later_upload_sees_it_gone(
    tmp_path: Path,
) -> None:
    import anyio

    from ghidra_mcp.files import FileNotFoundInStoreError

    transfer, _ = make_transfer(tmp_path)
    file_id = transfer.store.reserve_upload("a.bin")
    transfer.store.delete(file_id)

    async def chunks():
        yield b"x"

    async def upload() -> None:
        await transfer.store.write_upload(file_id, chunks(), max_bytes=1024)

    with pytest.raises(FileNotFoundInStoreError):
        anyio.run(upload)
    assert [p for p in (tmp_path / "files").iterdir() if p.name != ".store_id"] == []


def test_file_store_extract_lock_parallelizes_unrelated_keys_and_serializes_same_key(
    tmp_path: Path,
) -> None:
    import threading
    import time

    from ghidra_mcp.files import FileStore, KeyedLock

    store = FileStore(tmp_path / "files")
    assert isinstance(store.extract_lock, KeyedLock)

    # 1. Unrelated (file_id, member) keys run truly in parallel (Barrier(2) would deadlock if serialized).
    barrier = threading.Barrier(2, timeout=2.0)
    errors: list[BaseException] = []

    def _hold_key(file_id: str, member: str) -> None:
        try:
            with store.extract_lock_for(file_id, member):
                barrier.wait()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=_hold_key, args=("file_a", "Payload/App.app/App"))
    t2 = threading.Thread(target=_hold_key, args=("file_b", "lib/arm64-v8a/libfoo.so"))
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)
    assert not errors

    # 2. Same key is strictly serialized.
    events: list[str] = []
    first_entered = threading.Event()
    release_first = threading.Event()

    def _first() -> None:
        with store.extract_lock(("file_a", "classes.dex")):
            events.append("first_enter")
            first_entered.set()
            release_first.wait(2.0)
            events.append("first_exit")

    def _second() -> None:
        assert first_entered.wait(2.0)
        with store.extract_lock(("file_a", "classes.dex")):
            events.append("second_enter")

    ta = threading.Thread(target=_first)
    tb = threading.Thread(target=_second)
    ta.start()
    tb.start()
    assert first_entered.wait(2.0)
    time.sleep(0.03)
    assert events == ["first_enter"]
    release_first.set()
    ta.join(timeout=2.0)
    tb.join(timeout=2.0)
    assert events == ["first_enter", "first_exit", "second_enter"]

    # 3. Multi-key locking in opposite orders does not deadlock.
    def _multi(keys: list[tuple[str, str]]) -> None:
        for _ in range(20):
            with store.extract_lock.for_keys(keys):
                pass

    tm1 = threading.Thread(target=_multi, args=([("f1", "a"), ("f1", "b")],))
    tm2 = threading.Thread(target=_multi, args=([("f1", "b"), ("f1", "a")],))
    tm1.start()
    tm2.start()
    tm1.join(timeout=2.0)
    tm2.join(timeout=2.0)
    assert not tm1.is_alive() and not tm2.is_alive()

    # 4. Backward-compatible global context manager still works and entries are garbage-collected.
    with store.extract_lock:
        pass
    assert store.extract_lock._entries == {}

