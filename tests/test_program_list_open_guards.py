"""Tests for B1 (program_list name & source metadata), B6 (plain-text sniff guard), and B7 (program_delete force=True docs)."""

from __future__ import annotations

from contextlib import contextmanager
import io
import json
from pathlib import Path
from typing import Any, Iterator
import zipfile

import pytest

from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.programs import register_program_tools


class _FakeProgram:
    def __init__(self, name: str) -> None:
        self._name = name
        self.get_name_calls = 0

    def getName(self) -> str:
        self.get_name_calls += 1
        return self._name

    def isChanged(self) -> bool:
        return False

    def save(self, _comment: str, _monitor: Any) -> None:
        return None

    def getOptions(self, _name: str) -> Any:
        class _Opts:
            def getString(self, _k: str, default: str | None) -> str | None:
                return default

        return _Opts()


class _FakeApi:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program


class _FakePyGhidra:
    def __init__(self) -> None:
        self.programs: dict[str, _FakeProgram] = {}
        self.opened_binaries: list[Path] = []

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self, _timeout: int = 0) -> object:
        return object()

    @contextmanager
    def _program_context_factory(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        **_extra: Any,
    ) -> Iterator[_FakeApi]:
        self.opened_binaries.append(binary)
        prog = _FakeProgram(binary.name)
        if project_location is not None and project_name is not None:
            (project_location / f"{project_name}.gpr").write_bytes(b"gpr")
            self.programs[project_name] = prog
        yield _FakeApi(prog)


class _FakeJobs:
    def active_job_for(self, _program_id: str) -> None:
        return None

    def has_active_for(self, _program_id: str) -> bool:
        return False

    @contextmanager
    def reserve_close(self, _program_id: str) -> Iterator[None]:
        yield


def _make_install_dir(tmp_path: Path) -> Path:
    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2.0\n", encoding="utf-8")
    return install_dir


def _make_env(tmp_path: Path) -> tuple[dict[str, Any], ProgramWorkspace, FileTransfer, _FakePyGhidra]:
    fake = _FakePyGhidra()
    projects = tmp_path / "projects"
    inputs = tmp_path / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    workspace = ProgramWorkspace(
        GhidraRuntime(_make_install_dir(tmp_path), pyghidra_module=fake),
        project_location=projects,
        input_root=inputs,
        max_open_programs=0,
        program_idle_seconds=0,
    )
    store = FileStore(tmp_path / "files")
    transfer = FileTransfer(
        store=store,
        tickets=TransferTickets(ttl_seconds=900),
        max_upload_bytes=16 * 1024 * 1024,
        public_url="http://127.0.0.1:8765",
    )
    registry = ToolRegistry()
    register_program_tools(registry, workspace, _FakeJobs(), lambda _jid: None, transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}
    return tools, workspace, transfer, fake


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for member_name, data in members.items():
            archive.writestr(member_name, data)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# B1: program_list name & source metadata (active, restorable, legacy, member)
# ---------------------------------------------------------------------------


def test_list_open_includes_cached_name_on_active_and_restorable_and_persists_manifest(
    tmp_path: Path,
) -> None:
    tools, workspace, transfer, fake = _make_env(tmp_path)
    elf = b"\x7fELF" + b"\x00" * 60
    stored = transfer.store.add_export("demo_service.so", lambda s: s.write(elf), kind="upload")

    opened = tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    pid = opened["program_id"]
    proj_name = workspace._programs[pid].project_key[1]
    prog = fake.programs[proj_name]
    calls_after_open = prog.get_name_calls

    active_list = tools["program_list"].handler()
    assert active_list == [
        {
            "program_id": pid,
            "name": "demo_service.so",
            "source": {"file_id": stored.file_id, "member": None},
        }
    ]
    # list_open must use cached name without invoking JNI getName() again under lock.
    assert prog.get_name_calls == calls_after_open

    # Manifest persisted on disk must include "name" and no host paths.
    manifest_path = workspace.project_location / f"{proj_name}.mcp_session.json"
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["name"] == "demo_service.so"
    assert str(tmp_path) not in json.dumps(manifest_data)

    # Close session -> restorable entry still carries "name" and state="restorable".
    workspace.close(pid)
    assert tools["program_list"].handler() == []
    restorable_list = tools["program_list"].handler(include_restorable=True)
    assert restorable_list == [
        {
            "program_id": pid,
            "name": "demo_service.so",
            "source": {"file_id": stored.file_id, "member": None},
            "state": "restorable",
        }
    ]


def test_list_open_legacy_manifests_derive_clean_fallback_names(tmp_path: Path) -> None:
    tools, workspace, transfer, _fake = _make_env(tmp_path)
    projects = workspace.project_location
    assert projects is not None

    stored_only_id = transfer.store.add_export(
        "uploaded_driver.dylib",
        lambda s: s.write(b"\xcf\xfa\xed\xfe" + b"\x00" * 60),
        kind="upload",
    )

    legacy_cases = [
        (
            "proj_member",
            "1" * 32,
            {"file_id": "a" * 32, "member": "Payload/Demo.app/Frameworks/CoreKit"},
            "CoreKit",
        ),
        (
            "proj_binary_path",
            "2" * 32,
            {"binary_path": "/some/path/libfoo.so"},
            "libfoo.so",
        ),
        (
            "proj_file_store",
            "3" * 32,
            {"file_id": stored_only_id.file_id, "member": None},
            "uploaded_driver.dylib",
        ),
        (
            "proj_fallback",
            "4" * 32,
            None,
            "proj_fallback",
        ),
    ]
    for proj_name, pid, source, _expected in legacy_cases:
        (projects / f"{proj_name}.gpr").write_bytes(b"gpr")
        (projects / f"{proj_name}.mcp_session.json").write_text(
            json.dumps({"program_id": pid, "project_name": proj_name, "source": source}),
            encoding="utf-8",
        )

    listed = {item["program_id"]: item for item in tools["program_list"].handler(include_restorable=True)}
    for _proj_name, pid, _source, expected_name in legacy_cases:
        assert listed[pid]["name"] == expected_name
        assert listed[pid]["state"] == "restorable"


def test_archive_member_preserves_source_member_and_name_across_close_and_restore(
    tmp_path: Path,
) -> None:
    tools, workspace, transfer, fake = _make_env(tmp_path)
    macho = b"\xcf\xfa\xed\xfe" + b"\x00" * 60
    ipa_bytes = _zip_bytes(
        {
            "Payload/MyApp.app/Info.plist": b"bplist00" + b"\x00" * 16,
            "Payload/MyApp.app/MyApp": macho,
        }
    )
    archive = transfer.store.add_export("MyApp.ipa", lambda s: s.write(ipa_bytes), kind="upload")

    opened = tools["program_open"].handler(
        file_id=archive.file_id, member="Payload/MyApp.app/MyApp", analyze=False
    )
    pid = opened["program_id"]
    expected_source = {"file_id": archive.file_id, "member": "Payload/MyApp.app/MyApp"}
    assert opened["source"] == expected_source

    active = tools["program_list"].handler(parent_file_id=archive.file_id)
    assert active == [{"program_id": pid, "name": "MyApp.app_MyApp", "source": expected_source}]

    workspace.close(pid)
    restorable = tools["program_list"].handler(
        parent_file_id=archive.file_id, include_restorable=True
    )
    assert restorable == [
        {
            "program_id": pid,
            "name": "MyApp.app_MyApp",
            "source": expected_source,
            "state": "restorable",
        }
    ]

    # Restore from manifest without needing original binary; mock existing_project_context.
    @contextmanager
    def _existing_ctx(*, project_location: Path, project_name: str) -> Iterator[_FakeApi]:
        yield _FakeApi(_FakeProgram("MyApp.app_MyApp"))

    workspace.runtime.existing_project_context = _existing_ctx  # type: ignore[method-assign]
    restored = tools["program_open"].handler(program_id=pid, analyze=False)
    assert restored["source"] == expected_source
    after_restore = tools["program_list"].handler(parent_file_id=archive.file_id)
    assert after_restore == [
        {"program_id": pid, "name": "MyApp.app_MyApp", "source": expected_source}
    ]


# ---------------------------------------------------------------------------
# B6: program_open plain-text sniffing guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "payload"),
    [
        ("config.json", b'{"api": "https://example.com", "debug": true}\n'),
        ("bundle.js", b"export function init(x) { return x + 1; }\n"),
        ("notes.md", b"# Reverse Engineering Notes\n\nSome markdown content.\n"),
        ("Info.plist", b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>'),
        ("no_ext_json", b'{"secret": "value", "count": 42}'),
        ("misnamed.bin", b"function decrypt(buf) { return buf.slice(0, 16); }"),
        ("script.dat", b"#!/usr/bin/env bash\necho hello world\n"),
    ],
)
def test_program_open_rejects_plain_text_in_auto_mode(
    tmp_path: Path, filename: str, payload: bytes
) -> None:
    tools, workspace, transfer, fake = _make_env(tmp_path)
    stored = transfer.store.add_export(filename, lambda s: s.write(payload), kind="upload")

    with pytest.raises(ToolInputError) as exc_info:
        tools["program_open"].handler(file_id=stored.file_id, analyze=False)

    message = str(exc_info.value)
    assert "BinaryLoader" in message
    assert "language_id" in message
    assert str(tmp_path) not in message
    assert fake.opened_binaries == []
    assert workspace.list_open() == []


def test_program_open_rejects_plain_text_via_binary_path_and_archive_member(tmp_path: Path) -> None:
    tools, workspace, transfer, fake = _make_env(tmp_path)
    assert workspace.input_root is not None
    txt = workspace.input_root / "app.json"
    txt.write_text('{"key": "value"}\n', encoding="utf-8")

    with pytest.raises(ToolInputError, match="BinaryLoader"):
        tools["program_open"].handler(binary_path=str(txt), analyze=False)
    assert fake.opened_binaries == []

    # Archive member that is plain-text JSON must also be rejected in auto mode.
    zip_data = _zip_bytes(
        {
            "Payload/App.app/config.json": b'{"env": "prod"}',
            "Payload/App.app/App": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
        }
    )
    archive = transfer.store.add_export("App.ipa", lambda s: s.write(zip_data), kind="upload")
    with pytest.raises(ToolInputError, match="BinaryLoader"):
        tools["program_open"].handler(
            file_id=archive.file_id, member="Payload/App.app/config.json", analyze=False
        )
    assert fake.opened_binaries == []


def test_program_open_allows_plain_text_when_explicit_binary_loader_or_base_address(
    tmp_path: Path,
) -> None:
    tools, _workspace, transfer, fake = _make_env(tmp_path)
    stored = transfer.store.add_export(
        "shellcode.json",
        lambda s: s.write(b'{"raw": "bytes"}\n'),
        kind="upload",
    )

    opened_loader = tools["program_open"].handler(
        file_id=stored.file_id,
        analyze=False,
        loader="BinaryLoader",
        language_id="x86:LE:64:default",
    )
    assert opened_loader["program_id"]
    assert len(fake.opened_binaries) == 1

    opened_base = tools["program_open"].handler(
        file_id=stored.file_id,
        analyze=False,
        base_address="0x1000",
        language_id="AARCH64:LE:64:v8A",
    )
    assert opened_base["program_id"]
    assert len(fake.opened_binaries) == 2


@pytest.mark.parametrize(
    ("filename", "payload"),
    [
        ("prog.elf", b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 40),
        ("prog.macho", b"\xcf\xfa\xed\xfe" + b"\x00" * 40),
        ("prog.exe", b"MZ" + b"\x90\x00" * 20),
        ("classes.dex", b"dex\n035\x00" + b"\x00" * 40),
        ("mod.wasm", b"\x00asm\x01\x00\x00\x00"),
        ("libfoo.a", b"!<arch>\n" + b"a" * 40),
        ("Info.plist", b"bplist00" + b"\x00" * 32),
    ],
)
def test_program_open_allows_known_binary_formats(
    tmp_path: Path, filename: str, payload: bytes
) -> None:
    tools, _workspace, transfer, fake = _make_env(tmp_path)
    stored = transfer.store.add_export(filename, lambda s: s.write(payload), kind="upload")

    opened = tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    assert opened["program_id"]
    assert len(fake.opened_binaries) == 1


# ---------------------------------------------------------------------------
# B7: program_delete force=True documentation example
# ---------------------------------------------------------------------------


def test_program_delete_description_includes_force_true_example(tmp_path: Path) -> None:
    tools, _workspace, _transfer, _fake = _make_env(tmp_path)
    desc = tools["program_delete"].description
    assert "force=True" in desc
    assert "program_delete(" in desc
