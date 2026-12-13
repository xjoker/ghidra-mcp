"""Unit tests for unambiguous >=8-char hex prefix resolution on file_id and program_id."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
import inspect
import json
from pathlib import Path
from typing import Any
import zipfile

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.files import (
    FileId,
    FileNotFoundInStoreError,
    FileStore,
    FileStoreError,
    FileTransfer,
    InvalidFileIdError,
    StoredFile,
    TransferTickets,
    parse_file_id,
)
from ghidra_mcp.formats import DetectedFormat
from ghidra_mcp.runtime import ProgramWorkspace, WorkspaceError, _ProgramRecord
from ghidra_mcp.tools.navigation import ToolInputError


def _call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def _seed_stored_file(
    store: FileStore,
    file_id: str,
    name: str = "sample.bin",
    content: bytes = b"hello world",
    *,
    kind: str = "upload",
    parent_file_id: str | None = None,
    member: str | None = None,
) -> StoredFile:
    """Create a stored file with a deterministic 32-char hex file_id for prefix tests."""
    assert len(file_id) == 32
    directory = store.root / file_id
    data_dir = directory / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    blob = data_dir / name
    blob.write_bytes(content)
    stored = StoredFile(
        file_id=FileId(file_id),
        name=name,
        kind=kind,  # type: ignore[arg-type]
        size_bytes=len(content),
        sha256="0" * 64,
        created_at="2026-12-10T00:00:00Z",
        format=DetectedFormat("raw", None, False),
        parent_file_id=FileId(parent_file_id) if parent_file_id else None,
        member=member,
    )
    (directory / "meta.json").write_text(json.dumps(stored.to_json()), encoding="utf-8")
    return stored


# ---------------------------------------------------------------------------
# 1. FileStore file_id prefix resolution
# ---------------------------------------------------------------------------


def test_file_store_resolves_unique_8_char_prefix(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    full_id = "deadbeef111122223333444455556666"
    _seed_stored_file(store, full_id, name="target.bin", content=b"payload")

    assert store.resolve_file_id(full_id[:8]) == full_id
    assert store.resolve_file_id(full_id[:12]) == full_id
    assert store.resolve_file_id(full_id) == full_id

    stored = store.get(full_id[:8])
    assert stored.file_id == full_id
    assert stored.name == "target.bin"

    blob = store.blob_path(full_id[:8])
    assert blob.read_bytes() == b"payload"

    child_id = "cafe0000111122223333444455556666"
    _seed_stored_file(
        store,
        child_id,
        name="inner.bin",
        kind="extracted",
        parent_file_id=full_id,
        member="Payload/inner.bin",
    )
    found_child = store.find_extracted(full_id[:8], "Payload/inner.bin")
    assert found_child is not None
    assert found_child.file_id == child_id

    store.delete(child_id[:8])
    with pytest.raises(FileNotFoundInStoreError):
        store.get(child_id[:8])


def test_file_store_rejects_ambiguous_prefix_and_short_or_unknown(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    id_a = "abcdef12000000000000000000000001"
    id_b = "abcdef12999999999999999999999992"
    _seed_stored_file(store, id_a, name="a.bin")
    _seed_stored_file(store, id_b, name="b.bin")

    # 8-char prefix matches both -> ambiguous FileStoreError naming both prefixes
    with pytest.raises(FileStoreError) as exc_info:
        store.get("abcdef12")
    msg = str(exc_info.value)
    assert "歧义" in msg
    assert "abcdef120000" in msg
    assert "abcdef129999" in msg

    # Longer prefix disambiguates cleanly
    assert store.get("abcdef120").file_id == id_a
    assert store.get("abcdef129").file_id == id_b

    # Non-matching 8-char prefix -> FileNotFoundInStoreError
    with pytest.raises(FileNotFoundInStoreError):
        store.get("12345678")

    # Too short (<8 chars), uppercase, or non-hex -> InvalidFileIdError
    for bad in ("abcdef1", "ABCDEF12", "zzzzzzzz", "not-a-hex-id"):
        with pytest.raises(InvalidFileIdError):
            store.get(bad)

    # parse_file_id remains strict 32-char lowercase hex
    with pytest.raises(InvalidFileIdError):
        parse_file_id("abcdef12")


# ---------------------------------------------------------------------------
# 2. ProgramWorkspace program_id prefix resolution
# ---------------------------------------------------------------------------


class _DummyProgram:
    def __init__(self, name: str = "demo") -> None:
        self._name = name

    def getName(self) -> str:
        return self._name

    def getLanguageID(self) -> str:
        return "AARCH64:LE:64:AppleSilicon"

    def getCompilerSpec(self) -> Any:
        class _CS:
            def getCompilerSpecID(self) -> str:
                return "default"

        return _CS()

    def getImageBase(self) -> str:
        return "0x100000000"

    def getExecutableFormat(self) -> str:
        return "Mac OS X Mach-O"

    def getMinAddress(self) -> str:
        return "0x100000000"

    def getMaxAddress(self) -> str:
        return "0x100001000"

    def getSourceLanguageIDs(self) -> list[Any]:
        return []

    def getOptions(self, _name: str) -> Any:
        class _Opts:
            def contains(self, _k: str) -> bool:
                return False

            def getString(self, _k: str, default: Any = None) -> Any:
                return default

        return _Opts()

    def isChanged(self) -> bool:
        return False


class _DummyApi:
    def __init__(self, name: str = "demo") -> None:
        self._program = _DummyProgram(name)

    def getCurrentProgram(self) -> _DummyProgram:
        return self._program


class _DummyRuntime:
    def __init__(self) -> None:
        self.saved: list[Any] = []
        self.reopened: list[str] = []

    def ensure_started(self) -> None:
        return None

    def set_program_cache_paths_resolver(self, _fn: Any) -> None:
        return None

    def set_memory_mirror_materializer(self, _fn: Any) -> None:
        return None

    def heap_max_mb(self) -> int:
        return 1024

    def save(self, api: Any) -> None:
        self.saved.append(api)

    @contextmanager
    def existing_project_context(self, *, project_location: Path, project_name: str):
        self.reopened.append(project_name)
        yield _DummyApi(project_name)


def _make_workspace(tmp_path: Path) -> tuple[ProgramWorkspace, _DummyRuntime]:
    runtime = _DummyRuntime()
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir(parents=True, exist_ok=True)
    ws = ProgramWorkspace(runtime, project_location=proj_dir)  # type: ignore[arg-type]
    return ws, runtime


def _register_open_program(ws: ProgramWorkspace, program_id: str, name: str = "demo") -> _DummyApi:
    api = _DummyApi(name)

    class _NoopCtx:
        def __exit__(self, *_a: Any) -> None:
            return None

    ws._programs[program_id] = _ProgramRecord(
        path=None,
        context=_NoopCtx(),
        api=api,
        project_key=(str(ws.project_location), f"proj_{program_id[:8]}"),
        fat_arch=None,
        source={"file_id": "1" * 32, "member": None},
    )
    return api


def _write_restorable(ws: ProgramWorkspace, program_id: str, project_name: str) -> None:
    assert ws.project_location is not None
    (ws.project_location / f"{project_name}.gpr").write_text("gpr", encoding="utf-8")
    ProgramWorkspace._write_session_manifest(
        ws.project_location,
        project_name,
        program_id=program_id,
        source={"file_id": "2" * 32, "member": None},
        fat_arch=None,
    )


def test_workspace_resolves_unique_8_char_prefix_for_open_program(tmp_path: Path) -> None:
    ws, _ = _make_workspace(tmp_path)
    full_id = "11223344556677889900aabbccddeeff"
    api = _register_open_program(ws, full_id, name="target_app")

    assert ws.resolve_program_id(full_id[:8]) == full_id
    assert ws.contains(full_id[:8]) is True
    assert ws.get(full_id[:8]) is api
    assert ws.source_of(full_id[:8]) == {"file_id": "1" * 32, "member": None}

    info = ws.describe(full_id[:8])
    assert info["program_id"] == full_id
    assert info["name"] == "target_app"

    ws.close(full_id[:8])
    assert ws.contains(full_id) is False
    assert ws.contains(full_id[:8]) is False


def test_workspace_resolves_unique_8_char_prefix_for_restorable_and_auto_reopen(
    tmp_path: Path,
) -> None:
    ws, runtime = _make_workspace(tmp_path)
    full_id = "feedface00112233445566778899aabb"
    _write_restorable(ws, full_id, "persisted_demo")

    # Auto-reopen via get(8-char prefix)
    api = ws.get(full_id[:8])
    assert api.getCurrentProgram().getName() == "persisted_demo"
    assert full_id in ws._programs
    assert runtime.reopened == ["persisted_demo"]

    # Explicit close, then restore_program via 8-char prefix
    ws.close(full_id[:8])
    assert full_id not in ws._programs
    opened = ws.restore_program(full_id[:8])
    assert opened.program_id == full_id
    assert opened.reused is False
    assert full_id in ws._programs


def test_workspace_rejects_ambiguous_prefix_across_open_and_restorable(tmp_path: Path) -> None:
    ws, _ = _make_workspace(tmp_path)
    open_id = "aabbccdd000000000000000000000001"
    restorable_id = "aabbccdd999999999999999999999992"
    _register_open_program(ws, open_id, name="open_app")
    _write_restorable(ws, restorable_id, "restorable_app")

    with pytest.raises(WorkspaceError) as exc_info:
        ws.get("aabbccdd")
    msg = str(exc_info.value)
    assert "歧义" in msg
    assert "aabbccdd0000" in msg
    assert "aabbccdd9999" in msg

    # Longer prefix disambiguates cleanly
    assert ws.resolve_program_id("aabbccdd0") == open_id
    assert ws.resolve_program_id("aabbccdd9") == restorable_id

    # Unknown 8-char prefix keeps existing not-found error
    with pytest.raises(WorkspaceError, match="程序会话不存在"):
        ws.get("ffffffff")

    # <8-char prefix does NOT trigger prefix resolution
    with pytest.raises(WorkspaceError, match="程序会话不存在"):
        ws.get("aabbccd")


# ---------------------------------------------------------------------------
# 3. End-to-end facade resolution (files, program, analysis_status)
# ---------------------------------------------------------------------------


def test_facade_resolves_8_char_file_and_program_prefixes(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "transfer-files")
    transfer = FileTransfer(
        store=store,
        tickets=TransferTickets(ttl_seconds=900),
        public_url="https://mcp.example",
        max_upload_bytes=1024 * 1024,
    )
    # Create a real zip archive with a deterministic file_id so archive_extract works end-to-end
    zip_id = "c0ffee00112233445566778899aabbcc"
    zip_path = tmp_path / "sample.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("inner.txt", b"zip-member-data")
    stored_zip = _seed_stored_file(
        store,
        zip_id,
        name="sample.zip",
        content=zip_path.read_bytes(),
    )
    # Replace format in meta.json so archive tools recognize zip
    meta_path = store.root / zip_id / "meta.json"
    meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
    meta_data["format"] = {"format": "zip", "architecture": None, "archive": True}
    meta_path.write_text(json.dumps(meta_data), encoding="utf-8")

    ws, _ = _make_workspace(tmp_path)
    full_pid = "9876543210fedcba0123456789abcdef"
    _register_open_program(ws, full_pid, name="status_demo")

    seen_status_pids: list[str | None] = []

    class _FakeAnalysisJobs:
        def list_status(self, *, program_id: str | None = None) -> list[dict[str, Any]]:
            seen_status_pids.append(program_id)
            return [{"analysis_job_id": "job-1", "program_id": program_id, "status": "running"}]

    reg = build_default_registry(
        ws,
        _FakeAnalysisJobs(),
        lambda _jid: None,
        transfer,
    )
    handlers = {t.name: t.handler for t in reg.enabled_tools()}

    # workspace(action="file_inspect", file_id=<8-char>) resolves to full 32-char ID
    inspect_res = _call(handlers["workspace"], action="file_inspect", file_id=stored_zip.file_id[:8])
    assert inspect_res["file_id"] == zip_id

    # workspace(action="extract", file_id=<8-char>, args={"paths": [...]}) resolves prefix
    extracted = _call(
        handlers["workspace"],
        action="extract",
        file_id=zip_id[:8],
        args={"paths": ["inner.txt"]},
    )
    assert len(extracted) == 1
    assert extracted[0]["name"] == "inner.txt"

    # workspace(action="analysis_status", program_id=<8-char>) passes resolved 32-char ID to analysis_jobs
    status_res = _call(handlers["workspace"], action="analysis_status", program_id=full_pid[:8])
    assert seen_status_pids == [full_pid]
    assert status_res["active_job"]["program_id"] == full_pid

    # Ambiguous file_id prefix surfaces ToolInputError cleanly in facade
    _seed_stored_file(store, "c0ffee00ffffffffffffffffffffffff", name="dup.bin")
    with pytest.raises(ToolInputError, match="歧义"):
        _call(handlers["workspace"], action="file_inspect", file_id="c0ffee00")
