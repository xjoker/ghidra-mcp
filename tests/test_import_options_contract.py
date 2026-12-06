from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import types
import struct

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.tools.navigation import ToolInputError

ARM64 = 0x0100000C
X86_64 = 0x01000007


class FakeAPI:
    def __init__(self, binary: Path) -> None:
        self.binary = binary


class FakePyGhidra:
    def __init__(self) -> None:
        self.started = False
        self.calls: list[dict[str, object]] = []

    def start(self, *, install_dir: Path) -> object:
        self.started = True
        return install_dir

    def task_monitor(self) -> object:
        return object()

    @contextmanager
    def _program_context_factory(self, binary_path: Path, **options: object):
        self.calls.append(options)
        yield FakeAPI(binary_path)


class FakeJobs:
    def create_and_submit(self, program_id: str, submit):
        return {"analysis_job_id": "job", "status": "queued"}


def fat_file(path: Path) -> Path:
    slices = [(ARM64, 0, 0x100, 16), (ARM64, 2, 0x200, 16), (X86_64, 3, 0x300, 16)]
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    for cpu, sub, offset, size in slices:
        head += struct.pack(">iiIII", cpu, sub, offset, size, 8)
    path.write_bytes(head.ljust(0x310, b"\0"))
    return path


def make_tools(tmp_path: Path, transfer):
    from ghidra_mcp.tools.programs import register_program_tools

    install = tmp_path / "ghidra"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text(
        "application.version=12.2\n", encoding="utf-8"
    )
    fake = FakePyGhidra()
    workspace = ProgramWorkspace(
        GhidraRuntime(install, pyghidra_module=fake), input_root=tmp_path / "in"
    )
    (tmp_path / "in").mkdir()
    registry = ToolRegistry()
    register_program_tools(registry, workspace, FakeJobs(), lambda _job: None, transfer)
    tools = {tool.name: tool for tool in registry.enabled_tools()}
    return tools, workspace, fake


def test_program_open_forwards_language_compiler_and_loader(tmp_path: Path, transfer) -> None:
    tools, _, fake = make_tools(tmp_path, transfer)
    binary = tmp_path / "in" / "app"
    binary.write_bytes(b"\xcf\xfa\xed\xfe" + bytes(32))

    plain = tools["program_open"].handler(str(binary), analyze=False)
    custom = tools["program_open"].handler(
        str(binary),
        analyze=False,
        language_id="AARCH64:LE:64:AppleSilicon",
        compiler_spec_id="default",
        loader="Mac OS X Mach-O",
    )

    assert plain["program_id"] != custom["program_id"]
    assert "import_options" not in fake.calls[0]
    options = fake.calls[1]["import_options"]
    assert (options.language_id, options.compiler_spec_id, options.loader) == (
        "AARCH64:LE:64:AppleSilicon",
        "default",
        "Mac OS X Mach-O",
    )
    assert fake.calls[0]["project_name"] != fake.calls[1]["project_name"]


def test_fat_binary_without_fat_arch_lists_slices_and_opens_nothing(
    tmp_path: Path, transfer
) -> None:
    tools, workspace, fake = make_tools(tmp_path, transfer)
    binary = fat_file(tmp_path / "in" / "fat")

    with pytest.raises(ToolInputError, match="fat_arch.*arm64.*arm64e.*x86_64"):
        tools["program_open"].handler(str(binary), analyze=False)

    assert workspace.list_open() == [] and fake.calls == [] and fake.started is False


def test_fat_arch_selects_a_slice_by_subtype_with_distinct_projects(
    tmp_path: Path, transfer
) -> None:
    tools, _, fake = make_tools(tmp_path, transfer)
    binary = fat_file(tmp_path / "in" / "fat")

    plain = tools["program_open"].handler(str(binary), analyze=False, fat_arch="arm64")
    enhanced = tools["program_open"].handler(str(binary), analyze=False, fat_arch="arm64e")

    assert plain["fat_arch"] == "arm64" and enhanced["fat_arch"] == "arm64e"
    first, second = (call["import_options"].fat_slice for call in fake.calls)
    assert (first.offset, second.offset) == (0x100, 0x200)
    assert fake.calls[0]["project_name"] != fake.calls[1]["project_name"]


def test_fat_arch_on_a_thin_binary_and_unknown_arch_are_rejected(tmp_path: Path, transfer) -> None:
    tools, _, fake = make_tools(tmp_path, transfer)
    thin = tmp_path / "in" / "thin"
    thin.write_bytes(b"\xcf\xfa\xed\xfe" + bytes(32))
    fat = fat_file(tmp_path / "in" / "fat")

    with pytest.raises(ToolInputError, match="不是胖二进制"):
        tools["program_open"].handler(str(thin), analyze=False, fat_arch="arm64")
    with pytest.raises(ToolInputError, match="armv7"):
        tools["program_open"].handler(str(fat), analyze=False, fat_arch="armv7")
    assert fake.calls == []


def test_uploaded_fat_binary_needs_a_slice_too(tmp_path: Path, transfer) -> None:
    tools, _, fake = make_tools(tmp_path, transfer)
    stored = transfer.store.add_export(
        "Universal", lambda stream: stream.write(fat_file(tmp_path / "src").read_bytes())
    )

    with pytest.raises(ToolInputError, match="fat_arch"):
        tools["program_open"].handler(file_id=stored.file_id, analyze=False)
    opened = tools["program_open"].handler(file_id=stored.file_id, analyze=False, fat_arch="x86_64")

    assert opened["fat_arch"] == "x86_64"
    assert fake.calls[0]["import_options"].fat_slice.arch == "x86_64"


def test_modern_context_wires_loader_language_compiler_and_slice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.macho import FatSlice
    from ghidra_mcp.runtime import ImportOptions

    class Builder:
        def __init__(self) -> None:
            self.calls: list[tuple[str, object]] = []

        def __getattr__(self, name: str):
            def record(*args: object):
                self.calls.append((name, args[0] if args else None))
                return self

            return record

        def load(self):
            self.calls.append(("load", None))
            return Results()

    class Results:
        def getPrimaryDomainObject(self, _consumer):
            return Program()

        def save(self, _monitor):
            pass

        def close(self):
            pass

    class Program:
        def release(self, _consumer):
            pass

    class Project:
        def close(self):
            pass

        def getProjectData(self):
            return types.SimpleNamespace(
                getRootFolder=lambda: types.SimpleNamespace(getFiles=lambda: [])
            )

    builder = Builder()

    class ModernPyGhidra:
        def open_project(self, *_args, **_kwargs):
            return Project()

        @contextmanager
        def program_context(self, *_args):
            raise FileNotFoundError("new program")
            yield  # pragma: no cover

        def program_loader(self):
            return builder

        def task_monitor(self, *_args):
            return object()

    runtime = GhidraRuntime(tmp_path, pyghidra_module=ModernPyGhidra())
    provider = object()
    closed: list[object] = []
    monkeypatch.setattr(runtime, "_flat_api", lambda program: program)
    monkeypatch.setattr(runtime, "_new_consumer", lambda: object())
    monkeypatch.setattr(
        runtime,
        "_open_slice_provider",
        lambda binary, offset, size: (provider, lambda: closed.append(provider)),
    )
    options = ImportOptions(
        language_id="AARCH64:LE:64:AppleSilicon",
        compiler_spec_id="default",
        loader="Mac OS X Mach-O",
        fat_arch="arm64e",
        fat_slice=FatSlice(ARM64, 2, 0x200, 16),
    )

    with runtime._modern_program_context(
        tmp_path / "fat",
        project_location=tmp_path,
        project_name="p",
        analyze=False,
        import_options=options,
    ):
        pass

    assert builder.calls == [
        ("source", provider),
        ("project", builder.calls[1][1]),
        ("name", "fat@arm64e"),
        ("loaders", "Mac OS X Mach-O"),
        ("language", "AARCH64:LE:64:AppleSilicon"),
        ("compiler", "default"),
        ("load", None),
    ]
    assert closed == [provider]
