"""Errors that reach an MCP client must not show absolute host paths (SAF-48).

FastMCP returns ``str(error)`` of any exception raised by a tool as the tool result text
over Streamable HTTP. Each test below drives one client-reachable error
path and checks that the client text holds no install, input, project or tmp_path fragment
and no absolute-path-looking fragment, while the server log still names the path.

Inventory (IDs are used in the PR description and in evidence/saf-48):
  P1  install dir missing                         runtime.GhidraRuntime.ensure_started
  P2  application.properties unreadable/undecodable runtime._read_ghidra_version
  P3  application.properties without a valid version runtime._read_ghidra_version
  P4  Ghidra older than the minimum (fixed in #16)  runtime.GhidraRuntime.ensure_started
  P5  input path outside GHIDRA_MCP_INPUT_ROOT      runtime.ProgramWorkspace.open_program
  P6  input binary does not exist                  runtime.ProgramWorkspace.open_program
  P7  input binary unreadable (OSError)            dyld._read_prefix, runtime.file_sha256
  P8  PyGhidra / JVM start-up failure              runtime.GhidraRuntime.ensure_started
  P9  Ghidra project open / import failure         runtime.ProgramWorkspace.open
  P10 Ghidra save failure (program_close, writes)   runtime.GhidraRuntime.save
  P11 foreign error inside a tool (decompiler message, Java exception, OSError)
  P12 Path.resolve symlink loop with several tool workers
  P13 Streamable HTTP transport carries the same path-free text
  P14 stored file whose content is gone (file_id)   runtime.ProgramWorkspace.open_program
  P15 unreadable or invalid IPA / dyld cache        ipa, dyld
  P16 swift-demangle missing or not runnable        swift_demangler
Every tool lane (workspace, program, control) goes through the same guard.
Unchanged and path-free (kept verbatim): session not found, ToolInputError, timeouts,
transaction errors, executor shutdown, FastMCP argument validation.
"""

from __future__ import annotations

import ast
import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any

import pytest

from ghidra_mcp.registry import ToolDefinition, ToolRegistry


# Deliberately independent of the production regex in ghidra_mcp.server: an absolute POSIX
# path (a "/" that does not continue an ASCII word or a "./" segment), a Windows drive, or
# a UNC prefix. Relative fragments such as "a/b" are allowed.
ABSOLUTE_PATH_FRAGMENT = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\"
)

DESCRIPTION = """触发错误。

输入输出与副作用：无输入；总是抛出错误；只读。

何时使用：验证错误文本如何返回 MCP 客户端；真实分析不要调用。
"""

TOKEN = "saf48-test-token-0123456789abcdef"


def assert_path_free(text: str, *fragments: object) -> None:
    for fragment in fragments:
        assert str(fragment) not in text, (fragment, text)
    assert ABSOLUTE_PATH_FRAGMENT.search(text) is None, text


def logged(caplog: pytest.LogCaptureFixture, logger: str) -> list[str]:
    lines = []
    for record in caplog.records:
        if record.name != logger:
            continue
        lines.append(record.getMessage())
        if record.exc_info:
            lines.append(str(record.exc_info[1]))
    return lines


def write_ghidra_version(install_dir: Path, version: str = "12.2") -> None:
    properties = install_dir / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True, exist_ok=True)
    properties.write_text(f"application.version={version}\n", encoding="utf-8")


class FakeProgram:
    def __init__(self, save_error: Exception | None = None) -> None:
        self.save_error = save_error

    def save(self, _: str, __: object) -> None:
        if self.save_error is not None:
            raise self.save_error


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self.program


class FakePyGhidra:
    def __init__(
        self,
        *,
        start_error: Exception | None = None,
        open_error: Exception | None = None,
        save_error: Exception | None = None,
    ) -> None:
        self.start_error = start_error
        self.open_error = open_error
        self.save_error = save_error
        self.start_calls: list[Path] = []

    def start(self, *, install_dir: Path) -> object:
        self.start_calls.append(install_dir)
        if self.start_error is not None:
            raise self.start_error
        return object()

    def task_monitor(self, timeout: int | None = None) -> object:
        return type("Monitor", (), {"isCancelled": lambda monitor: False})()

    def analyze(self, program: object, *, monitor: object) -> None:
        return None

    @contextmanager
    def _program_context_factory(self, binary_path: Path, **options: object):
        if self.open_error is not None:
            raise self.open_error
        yield FakeAPI(FakeProgram(self.save_error))


def make_service(
    tmp_path: Path,
    fake: FakePyGhidra,
    *,
    install_dir: Path | None = None,
    input_root: Path | None = None,
    tool_workers: int = 1,
) -> Any:
    """A service whose input root is tmp_path unless given (binary_path needs one)."""

    if install_dir is None:
        install_dir = tmp_path / "private-host-location" / "ghidra"
        write_ghidra_version(install_dir)
    return create_service_for(
        install_dir=install_dir,
        storage_root=tmp_path / "private-projects",
        input_root=input_root if input_root is not None else tmp_path,
        tool_workers=tool_workers,
        pyghidra_module=fake,
    )


def create_service_for(*, pyghidra_module: Any, **settings: Any) -> Any:
    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    return create_service(
        Settings(public_url="http://127.0.0.1:8765", auth_token=TOKEN, **settings),
        pyghidra_module=pyghidra_module,
    )


def call_tools(service: Any, *calls: tuple[str, dict[str, Any]]) -> list[Any]:
    """Run tool calls through an in-memory MCP client session; shuts the service down after."""

    from mcp.shared.memory import create_connected_server_and_client_session

    async def run() -> list[Any]:
        async with create_connected_server_and_client_session(service.app._mcp_server) as client:
            return [await client.call_tool(name, arguments) for name, arguments in calls]

    try:
        return asyncio.run(run())
    finally:
        service.shutdown()


def text_of(result: Any) -> str:
    return "\n".join(getattr(item, "text", "") for item in result.content)


# ---------------------------------------------------------------- P1-P4: install checks


def broken_install(tmp_path: Path, case: str) -> Path:
    install_dir = tmp_path / "private-host-location" / "ghidra_install"
    properties = install_dir / "Ghidra" / "application.properties"
    if case == "missing-install-dir":
        return install_dir
    properties.parent.mkdir(parents=True)
    if case == "properties-is-directory":
        properties.mkdir()
    elif case == "properties-not-utf8":
        properties.write_bytes(b"application.version=12.1.4\xff\xfe\n")
    elif case == "properties-missing":
        pass
    elif case == "version-missing":
        properties.write_text("application.name=Ghidra\n", encoding="utf-8")
    elif case == "version-unparsable":
        properties.write_text("application.version=banana\n", encoding="utf-8")
    elif case == "version-too-old":
        properties.write_text("application.version=12.1.4\n", encoding="utf-8")
    else:  # pragma: no cover - test table typo
        raise AssertionError(case)
    return install_dir


INSTALL_CASES = {
    # case id: (inventory id, expected client text, path fragment expected in the log)
    "missing-install-dir": (
        "P1",
        "Ghidra 安装目录不存在：请将 GHIDRA_INSTALL_DIR 指向有效的 Ghidra 安装目录",
        "install",
    ),
    "properties-is-directory": (
        "P2",
        "无法确认 Ghidra 版本：未能读取安装目录中的 application.properties",
        "properties",
    ),
    "properties-not-utf8": (
        "P2",
        "无法确认 Ghidra 版本：未能读取安装目录中的 application.properties",
        "properties",
    ),
    "properties-missing": (
        "P2",
        "无法确认 Ghidra 版本：未能读取安装目录中的 application.properties",
        "properties",
    ),
    "version-missing": (
        "P3",
        "无法确认 Ghidra 版本：安装目录中的 application.properties 缺少有效的 application.version",
        "properties",
    ),
    "version-unparsable": (
        "P3",
        "无法确认 Ghidra 版本：安装目录中的 application.properties 缺少有效的 application.version",
        "properties",
    ),
    "version-too-old": ("P4", "Ghidra 12.1.4 低于最低支持版本 12.2.0：", "install"),
}


@pytest.mark.parametrize("case", sorted(INSTALL_CASES))
def test_install_check_errors_keep_paths_in_the_server_log(
    tmp_path: Path, case: str, caplog: pytest.LogCaptureFixture
) -> None:
    from ghidra_mcp.runtime import GhidraRuntime, WorkspaceError

    _, expected, log_fragment = INSTALL_CASES[case]
    install_dir = broken_install(tmp_path, case)
    properties = install_dir.resolve() / "Ghidra" / "application.properties"
    fake = FakePyGhidra()

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.runtime"):
        with pytest.raises(WorkspaceError) as raised:
            GhidraRuntime(install_dir, pyghidra_module=fake).ensure_started()

    message = str(raised.value)
    assert message.startswith(expected), message
    assert_path_free(message, install_dir.resolve(), tmp_path, "private-host-location")
    expected_in_log = str(properties if log_fragment == "properties" else install_dir.resolve())
    assert any(expected_in_log in line for line in logged(caplog, "ghidra_mcp.runtime"))
    assert fake.start_calls == []


@pytest.mark.parametrize("case", sorted(INSTALL_CASES))
def test_install_check_errors_reach_the_mcp_client_without_paths(
    tmp_path: Path, case: str, caplog: pytest.LogCaptureFixture
) -> None:
    _, expected, _ = INSTALL_CASES[case]
    install_dir = broken_install(tmp_path, case)
    binary = tmp_path / "inputs" / "sample.so"
    binary.parent.mkdir()
    binary.write_bytes(b"\x7fELF")
    fake = FakePyGhidra()
    service = make_service(tmp_path, fake, install_dir=install_dir)

    with caplog.at_level(logging.ERROR):
        (result,) = call_tools(
            service,
            ("workspace", {"action": "open", "args": {"binary_path": str(binary), "analyze": False}}),
        )

    assert result.isError is True
    client_text = text_of(result)
    assert expected in client_text
    # The user-supplied binary path is the only path the client sent; strip it before the
    # generic check so the assertion is about host paths the server added.
    assert str(binary) not in client_text
    assert_path_free(client_text, install_dir.resolve(), "private-host-location")
    assert any(str(install_dir.resolve()) in line for line in logged(caplog, "ghidra_mcp.runtime"))
    assert fake.start_calls == []


# ---------------------------------------------------------------- P5: input root


def test_input_root_escape_does_not_reveal_the_input_root(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    input_root = tmp_path / "private-input-root"
    input_root.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    (input_root / "escape.bin").symlink_to(outside)
    fake = FakePyGhidra()
    service = make_service(tmp_path, fake, input_root=input_root)

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.runtime"):
        results = call_tools(
            service,
            ("workspace", {"action": "open", "args": {"binary_path": "../outside.bin", "analyze": False}}),
            (
                "workspace",
                {
                    "action": "open",
                    "args": {"binary_path": str(input_root / "escape.bin"), "analyze": False},
                },
            ),
        )

    relative, symlink = (text_of(result) for result in results)
    assert all(result.isError for result in results)
    for client_text in (relative, symlink):
        assert "输入路径超出允许的输入根目录（GHIDRA_MCP_INPUT_ROOT）" in client_text
    assert_path_free(relative, input_root.resolve(), outside.resolve(), tmp_path)
    # The second call sent an absolute path inside the input root itself; the server must
    # not add the root or the symlink target to it.
    assert str(outside.resolve()) not in symlink
    assert symlink.count(str(input_root.resolve())) == 0
    log = logged(caplog, "ghidra_mcp.runtime")
    assert any(str(input_root.resolve()) in line and str(outside.resolve()) in line for line in log)
    assert fake.start_calls == []


# ---------------------------------------------------------------- P6: missing binary


def test_missing_binary_echoes_only_the_path_the_client_supplied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError

    install_dir = tmp_path / "ghidra"
    write_ghidra_version(install_dir)
    monkeypatch.chdir(tmp_path)
    fake = FakePyGhidra()
    workspace = ProgramWorkspace(GhidraRuntime(install_dir, pyghidra_module=fake))

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.runtime"):
        with pytest.raises(WorkspaceError) as relative:
            workspace.open(Path("inputs/missing.bin"))
        with pytest.raises(WorkspaceError) as absolute:
            workspace.open(tmp_path / "elsewhere" / "missing.bin")

    assert str(relative.value) == "输入二进制不存在：inputs/missing.bin"
    assert_path_free(str(relative.value), tmp_path)
    # Product decision kept: an absolute path the client sent is echoed back as sent.
    assert str(absolute.value) == f"输入二进制不存在：{tmp_path / 'elsewhere' / 'missing.bin'}"
    assert any(
        str(tmp_path.resolve() / "inputs" / "missing.bin") in line
        for line in logged(caplog, "ghidra_mcp.runtime")
    )
    assert fake.start_calls == []


def test_missing_relative_binary_reaches_the_mcp_client_without_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    service = make_service(tmp_path, FakePyGhidra())

    (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "missing.bin"}}))

    assert result.isError is True
    assert "输入二进制不存在：missing.bin" in text_of(result)
    assert_path_free(text_of(result), tmp_path)


# ---------------------------------------------------------------- P7: unreadable binary


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can read mode 000 files"
)
def test_unreadable_binary_reports_the_reason_without_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    binary = tmp_path / "locked.bin"
    binary.write_bytes(b"locked")
    binary.chmod(0)
    fake = FakePyGhidra()
    service = make_service(tmp_path, fake)

    try:
        with caplog.at_level(logging.WARNING, logger="ghidra_mcp.dyld"):
            (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "locked.bin"}}))
    finally:
        binary.chmod(0o600)

    # The first read is the dyld_shared_cache magic check, which reports only the OS reason.
    assert result.isError is True
    client_text = text_of(result)
    assert "无法读取文件：Permission denied" in client_text
    assert_path_free(client_text, tmp_path)
    assert any(str(binary.resolve()) in line for line in logged(caplog, "ghidra_mcp.dyld"))
    assert fake.start_calls == []


# ---------------------------------------------------------------- P8-P10: Ghidra failures


def test_jvm_start_failure_reaches_the_mcp_client_without_the_install_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    install_dir = tmp_path / "private-host-location" / "ghidra"
    write_ghidra_version(install_dir)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    failure = RuntimeError(
        f"Unable to start JVM: {install_dir.resolve()}/support/launch.properties is missing"
    )
    fake = FakePyGhidra(start_error=failure)
    service = make_service(tmp_path, fake, install_dir=install_dir)

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "sample.bin"}}))

    assert result.isError is True
    client_text = text_of(result)
    assert (
        "RuntimeError：错误详情包含服务端路径，已对客户端隐去，完整信息见服务端日志" in client_text
    )
    assert_path_free(client_text, install_dir.resolve(), "private-host-location", "launch")
    assert any(str(install_dir.resolve()) in line for line in logged(caplog, "ghidra_mcp.server"))


def test_project_open_failure_reaches_the_mcp_client_without_project_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    projects = tmp_path / "private-projects"

    class LockException(Exception):
        pass

    fake = FakePyGhidra(open_error=LockException(f"Unable to lock project! {projects}/x.gpr"))
    service = make_service(tmp_path, fake)

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "sample.bin"}}))

    assert result.isError is True
    client_text = text_of(result)
    assert "LockException：错误详情包含服务端路径" in client_text
    assert_path_free(client_text, projects, "private-projects")
    assert any(str(projects) in line for line in logged(caplog, "ghidra_mcp.server"))


def test_save_failure_on_close_reaches_the_mcp_client_without_project_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"sample")
    projects = tmp_path / "private-projects"
    fake = FakePyGhidra(save_error=OSError(f"Unable to write {projects}/sample.rep/db.1.gbf"))
    service = make_service(tmp_path, fake)
    from mcp.shared.memory import create_connected_server_and_client_session

    async def run() -> tuple[Any, Any]:
        async with create_connected_server_and_client_session(service.app._mcp_server) as client:
            opened = await client.call_tool(
                "workspace",
                {"action": "open", "args": {"binary_path": "sample.bin", "analyze": False}},
            )
            program_id = json.loads(text_of(opened))["program_id"]
            return opened, await client.call_tool(
                "workspace", {"action": "close", "program_id": program_id}
            )

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        try:
            opened, closed = asyncio.run(run())
        finally:
            # The fake keeps failing to save; drop the session instead of closing it.
            service.workspace._programs.clear()
            service.shutdown()

    assert opened.isError is False
    assert closed.isError is True
    client_text = text_of(closed)
    assert "OSError：错误详情包含服务端路径" in client_text
    assert_path_free(client_text, projects, "private-projects")
    assert any(str(projects) in line for line in logged(caplog, "ghidra_mcp.server"))


# ---------------------------------------------------------------- P11-P12: generic guard


LANES = ("workspace", "program", "control")


def failing_app(error: Exception, *, lane: str = "workspace") -> Any:
    """An app with one tool ``fail`` that raises ``error`` on the given execution lane."""

    from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
    from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app
    import tempfile

    def fail() -> str:
        raise error

    def fail_on_program(program_id: str) -> str:
        raise error

    handler = fail_on_program if lane == "program" else fail
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            "fail",
            DESCRIPTION,
            handler,
            execution_lane="control" if lane == "control" else "ghidra",
        )
    )
    executor = GhidraToolExecutor(max_workers=2)
    transfer = FileTransfer(
        store=FileStore(Path(tempfile.mkdtemp())),
        tickets=TransferTickets(ttl_seconds=900),
        public_url="https://mcp.example",
        max_upload_bytes=1024,
    )
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        tool_executor=executor,
        transfer=transfer,
    )
    return app, executor


def call_failing(app: Any, executor: Any, lane: str = "workspace") -> Any:
    from mcp.shared.memory import create_connected_server_and_client_session

    async def run() -> Any:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            arguments = {"program_id": "p1"} if lane == "program" else {}
            return await client.call_tool("fail", arguments)

    try:
        return asyncio.run(run())
    finally:
        executor.close()


HOST_PATH_ERRORS = {
    "decompiler-message": (
        RuntimeError("反编译器无法打开程序：Could not find /opt/private/ghidra/decompile"),
        "RuntimeError：错误详情包含服务端路径",
        "/opt/private/ghidra/decompile",
    ),
    "oserror-with-filename": (
        PermissionError(13, "Permission denied", "/srv/private/projects/x.gpr"),
        "PermissionError：Permission denied；错误详情包含服务端路径",
        "/srv/private/projects/x.gpr",
    ),
    "file-url": (
        RuntimeError("cannot load file:///home/private/.ghidra/prefs"),
        "RuntimeError：错误详情包含服务端路径",
        "/home/private/.ghidra/prefs",
    ),
    "windows-drive": (
        RuntimeError(r"Unable to open C:\Users\private\ghidra\x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"C:\Users\private",
    ),
    "unc-share": (
        RuntimeError(r"Unable to open \\fileserver\ghidra-share\x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"\\fileserver\ghidra-share",
    ),
    "oserror-strerror-with-path": (
        OSError(5, "I/O error on /srv/private/projects/x.gpr"),
        "OSError：错误详情包含服务端路径",
        "/srv/private/projects",
    ),
    "windows-drive-root-only": (
        RuntimeError("cannot write to C:\\"),
        "RuntimeError：错误详情包含服务端路径",
        "C:\\",
    ),
    "windows-drive-unknown-root": (
        RuntimeError(r"Unable to open D:\ghidra-projects\x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"D:\ghidra-projects",
    ),
    "path-after-cjk": (
        TimeoutError("等待锁超时：/var/private/lock"),
        "TimeoutError：错误详情包含服务端路径",
        "/var/private/lock",
    ),
    "path-directly-after-cjk": (
        RuntimeError("无法写入项目目录/srv/private/projects"),
        "RuntimeError：错误详情包含服务端路径",
        "/srv/private/projects",
    ),
    # PR #22 review L1: a well-known root right after an ASCII letter, digit, "_" or ".".
    "path-after-ascii-letter": (
        RuntimeError("cannot open projectdir/srv/private/projects/x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        "/srv/private/projects",
    ),
    "path-after-dot": (
        RuntimeError("see.../home/private/.ghidra/prefs"),
        "RuntimeError：错误详情包含服务端路径",
        "/home/private",
    ),
    "path-after-digit": (
        RuntimeError("v12/opt/private/ghidra"),
        "RuntimeError：错误详情包含服务端路径",
        "/opt/private",
    ),
    "path-after-underscore": (
        RuntimeError("tmp_dir_/tmp/private/lock"),
        "RuntimeError：错误详情包含服务端路径",
        "/tmp/private",
    ),
    "windows-users-after-letter": (
        RuntimeError(r"profile\Users\private\ghidra"),
        "RuntimeError：错误详情包含服务端路径",
        r"\Users\private",
    ),
    # PR #22 review L2: Windows root-relative paths and ~user home directories.
    "windows-root-relative": (
        RuntimeError(r"Unable to open \Users\private\x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"\Users\private",
    ),
    "windows-root-relative-unknown-root": (
        RuntimeError(r"Unable to open \ghidra-projects\alice\x.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"\ghidra-projects\alice",
    ),
    "tilde-user": (
        RuntimeError("cannot read ~alice/ghidra-notes/prefs"),
        "RuntimeError：错误详情包含服务端路径",
        "~alice/ghidra-notes",
    ),
    "tilde-user-windows-separator": (
        RuntimeError(r"cannot read ~alice\ghidra-notes\prefs"),
        "RuntimeError：错误详情包含服务端路径",
        r"~alice\ghidra-notes",
    ),
    # PR #22 review L3: deliberately conservative, URLs and Ghidra category paths in
    # foreign errors are hidden too (see CHANGELOG).
    "http-url-is-hidden-too": (
        RuntimeError("fetch failed: https://example.invalid/private/x"),
        "RuntimeError：错误详情包含服务端路径",
        "example.invalid/private",
    ),
    "ghidra-category-path-is-hidden-too": (
        RuntimeError("data type conflict in /Demangler/private_type"),
        "RuntimeError：错误详情包含服务端路径",
        "/Demangler/private_type",
    ),
    # PR #22 review r2 N2: narrowing the escape and root-name branches keeps these.
    "windows-root-relative-users-only": (
        RuntimeError(r"cannot list \Users"),
        "RuntimeError：错误详情包含服务端路径",
        r"\Users",
    ),
    "windows-root-relative-single-segment": (
        RuntimeError(r"cannot read \private.ini"),
        "RuntimeError：错误详情包含服务端路径",
        r"\private.ini",
    ),
    "windows-root-relative-single-letter-segments": (
        RuntimeError(r"cannot read \p\r\private"),
        "RuntimeError：错误详情包含服务端路径",
        r"\p\r\private",
    ),
    "windows-root-relative-escape-like-name": (
        RuntimeError(r"cannot read \x41.private"),
        "RuntimeError：错误详情包含服务端路径",
        r"\x41.private",
    ),
    "windows-root-relative-hidden-directory": (
        RuntimeError(r"cannot read \.private\prefs"),
        "RuntimeError：错误详情包含服务端路径",
        r"\.private",
    ),
    # PR #25 review M1: non-ASCII segment names are path characters, not escapes.
    "windows-root-relative-cjk": (
        RuntimeError(r"无法打开 \数据\项目\private.gpr"),
        "RuntimeError：错误详情包含服务端路径",
        r"\数据\项目",
    ),
    "windows-root-relative-cjk-single-file": (
        RuntimeError(r"cannot read \工作\项目.txt"),
        "RuntimeError：错误详情包含服务端路径",
        r"\工作\项目.txt",
    ),
    "windows-root-relative-cyrillic": (
        RuntimeError(r"Не удалось открыть \Документы\файл"),
        "RuntimeError：错误详情包含服务端路径",
        r"\Документы\файл",
    ),
    "windows-root-relative-single-cjk-character": (
        RuntimeError(r"cannot open \数 (private)"),
        "RuntimeError：错误详情包含服务端路径",
        r"\数",
    ),
    "windows-root-relative-ascii-letter-then-cjk": (
        RuntimeError(r"cannot open \n项目 (private)"),
        "RuntimeError：错误详情包含服务端路径",
        r"\n项目",
    ),
    "path-after-punctuation-is-hidden-too": (
        RuntimeError("sizeof(int)/private width mismatch"),
        "RuntimeError：错误详情包含服务端路径",
        "/private",
    ),
}


@pytest.mark.parametrize("case", sorted(HOST_PATH_ERRORS))
def test_foreign_errors_with_host_paths_are_replaced_for_the_client(
    case: str, caplog: pytest.LogCaptureFixture
) -> None:
    error, expected, fragment = HOST_PATH_ERRORS[case]
    app, executor = failing_app(error)

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        result = call_failing(app, executor)

    assert result.isError is True
    client_text = text_of(result)
    assert client_text.startswith("Error executing tool fail: "), client_text
    assert expected in client_text
    assert_path_free(client_text, fragment, "private")
    assert any(fragment in line for line in logged(caplog, "ghidra_mcp.server"))


@pytest.mark.parametrize("lane", LANES)
def test_every_tool_lane_replaces_foreign_errors_with_host_paths(
    lane: str, caplog: pytest.LogCaptureFixture
) -> None:
    # Workspace tools, program tools (which first take the program's turn) and control tools
    # (which skip the Ghidra pool) all go through the same guard.
    error = RuntimeError("Symlink loop from '/srv/private/inputs/loop'")
    app, executor = failing_app(error, lane=lane)

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        result = call_failing(app, executor, lane)

    assert result.isError is True
    assert "RuntimeError：错误详情包含服务端路径" in text_of(result)
    assert_path_free(text_of(result), "/srv/private")
    assert any("/srv/private/inputs/loop" in line for line in logged(caplog, "ghidra_mcp.server"))


def test_real_symlink_loop_with_several_workers_reaches_the_client_without_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    service = make_service(tmp_path, FakePyGhidra(), tool_workers=2)

    (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "loop"}}))

    # Python 3.11/3.12 raise from Path.resolve (replaced by the guard); 3.13 resolves the
    # loop and the workspace reports the binary as missing, echoing the relative name.
    assert result.isError is True
    assert_path_free(text_of(result), tmp_path)


# ---------------------------------------------------------------- unchanged, path-free


PASS_THROUGH_ERRORS = {
    "path-free-runtime-error": RuntimeError("反编译失败：bad instruction at ram:00401000"),
    "timeout": TimeoutError("Ghidra 自动分析超过 300 秒"),
    "relative-path": RuntimeError("missing Ghidra/application.properties"),
    # Relative paths that merely contain a well-known root name as a word are kept.
    "relative-path-with-root-word": RuntimeError("missing data_files/homework/variables.txt"),
    "plain-slash-words": RuntimeError("read/write and input/output failed"),
    # PR #22 review r2 N2: lone backslash escapes and root names that only end a word.
    "escaped-newline": RuntimeError(r"Unexpected character '\n' in string"),
    "regex-escape": RuntimeError(r"regex \d+ failed"),
    "hex-escape": RuntimeError(r"escape \x41 invalid"),
    "unicode-escape": RuntimeError(r"cannot parse \u00e9"),
    "escaped-quote": RuntimeError(r"unexpected \' at offset 3"),
    "root-name-ends-a-word": RuntimeError("Ghidra: missing processor spec x86/data"),
    "root-name-ends-a-list": RuntimeError("options: a/b/tmp"),
    "root-name-ends-a-word-list": RuntimeError("expected one of: and/or/etc"),
    "root-name-ends-a-language-id": RuntimeError("language id ARM:LE:32:v8/var"),
}


@pytest.mark.parametrize("case", sorted(PASS_THROUGH_ERRORS))
def test_path_free_foreign_errors_reach_the_client_unchanged(
    case: str, caplog: pytest.LogCaptureFixture
) -> None:
    error = PASS_THROUGH_ERRORS[case]
    app, executor = failing_app(error)

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        result = call_failing(app, executor)

    assert result.isError is True
    assert text_of(result) == f"Error executing tool fail: {error}"
    assert logged(caplog, "ghidra_mcp.server") == []


def test_own_errors_may_echo_values_the_client_supplied() -> None:
    from ghidra_mcp.runtime import WorkspaceError
    from ghidra_mcp.tools.navigation import ToolInputError

    for error in (
        ToolInputError("数据类型不存在：/int"),
        WorkspaceError("输入二进制不存在：/data/inputs/sample.bin"),
    ):
        app, executor = failing_app(error)
        result = call_failing(app, executor)
        assert text_of(result) == f"Error executing tool fail: {error}"


def test_unknown_session_and_bad_arguments_stay_path_free(tmp_path: Path) -> None:
    service = make_service(tmp_path, FakePyGhidra())

    unknown, invalid = call_tools(
        service,
        ("workspace", {"action": "info", "program_id": "no-such-session"}),
        ("workspace", {"action": "open", "args": ["not", "a", "dict"]}),
    )

    assert unknown.isError is True and invalid.isError is True
    assert "程序会话不存在：no-such-session" in text_of(unknown)
    # FastMCP's argument validation text links to the pydantic docs; that URL is not a
    # host path, so drop it before the generic absolute-path check.
    invalid_text = re.sub(r"https://errors\.pydantic\.dev/\S+", "<url>", text_of(invalid))
    assert "args" in invalid_text
    for client_text in (text_of(unknown), invalid_text):
        assert_path_free(client_text, tmp_path, "private-host-location")


# ---------------------------------------------------------------- P13: Streamable HTTP


def test_streamable_http_client_sees_the_same_path_free_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from starlette.testclient import TestClient

    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "private-host-location" / "missing-ghidra"
    input_root = tmp_path / "private-input-root"
    input_root.mkdir()
    (input_root / "sample.bin").write_bytes(b"sample")
    service = create_service(
        Settings(
            install_dir=install_dir,
            host="127.0.0.1",
            public_url="http://127.0.0.1:8765",
            auth_token=TOKEN,
            storage_root=tmp_path / "private-projects",
            input_root=input_root,
        ),
        pyghidra_module=FakePyGhidra(),
    )
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/json, text/event-stream",
        "Host": "127.0.0.1:8765",
    }

    def rpc(client: TestClient, payload: dict[str, Any], session: str | None = None) -> Any:
        extra = {"mcp-session-id": session} if session else {}
        response = client.post("/mcp", headers={**headers, **extra}, json=payload)
        assert response.status_code in (200, 202), response.text
        return response

    def body(response: Any) -> dict[str, Any]:
        if response.headers["content-type"].startswith("text/event-stream"):
            data = [
                line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")
            ]
            return json.loads(data[-1])
        return response.json()

    try:
        with caplog.at_level(logging.ERROR, logger="ghidra_mcp.runtime"):
            with TestClient(
                service.app.streamable_http_app(), base_url="http://127.0.0.1:8765"
            ) as client:
                initialized = rpc(
                    client,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "saf48-test", "version": "0"},
                        },
                    },
                )
                session = initialized.headers.get("mcp-session-id")
                rpc(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
                called = body(
                    rpc(
                        client,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "workspace",
                                "arguments": {
                                    "action": "open",
                                    "args": {
                                        "binary_path": str(input_root / "sample.bin"),
                                        "analyze": False,
                                    },
                                },
                            },
                        },
                        session,
                    )
                )
    finally:
        service.shutdown()

    result = called["result"]
    assert result["isError"] is True
    client_text = "\n".join(item.get("text", "") for item in result["content"])
    assert (
        "Ghidra 安装目录不存在：请将 GHIDRA_INSTALL_DIR 指向有效的 Ghidra 安装目录" in client_text
    )
    assert_path_free(client_text, install_dir.resolve(), input_root.resolve(), tmp_path)
    assert any(str(install_dir.resolve()) in line for line in logged(caplog, "ghidra_mcp.runtime"))


# ---------------------------------------------------------------- configured roots (review L1)


def test_host_path_forms_cover_configured_absolute_and_resolved_spellings(tmp_path: Path) -> None:
    from ghidra_mcp.server import _host_path_forms

    real = tmp_path / "real-root"
    real.mkdir()
    link = tmp_path / "link-root"
    link.symlink_to(real)

    # A symlinked root: as configured (absolute) and resolved through the link.
    assert set(_host_path_forms([link])) == {str(link), str(real)}
    forms = _host_path_forms([Path("/"), None, f"{tmp_path}/a/../real-root/"])
    # The spelling as configured is kept even when it is not normalised, next to the
    # normalised one.
    assert f"{tmp_path}/a/../real-root" in forms
    assert str(real) in forms
    assert "/" not in forms and "" not in forms


def test_host_path_forms_skip_relative_spellings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.server import _host_path_forms

    monkeypatch.chdir(tmp_path)
    forms = _host_path_forms([Path("data/projects")])

    assert "data/projects" not in forms
    assert forms == (str(tmp_path / "data" / "projects"),)


@pytest.mark.parametrize("spelling", ["configured", "resolved"])
def test_foreign_error_naming_a_configured_root_is_hidden_without_the_pattern(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # The configured-root check stands on its own: with the pattern disabled, an error that
    # names the storage root (as configured, through a symlink, or resolved) is still hidden.
    import ghidra_mcp.server as server

    monkeypatch.setattr(server, "_ABSOLUTE_PATH", re.compile(r"(?!x)x"))
    real = tmp_path / "zz-real-projects"
    real.mkdir()
    link = tmp_path / "zz-link-projects"
    link.symlink_to(real)
    named = link if spelling == "configured" else real
    error = RuntimeError(f"Unable to lock project!project{named}/x.rep")

    install_dir = tmp_path / "private-host-location" / "ghidra"
    write_ghidra_version(install_dir)
    (tmp_path / "sample.bin").write_bytes(b"sample")
    monkeypatch.chdir(tmp_path)
    service = create_service_for(
        install_dir=install_dir,
        storage_root=link,
        input_root=tmp_path,
        pyghidra_module=FakePyGhidra(open_error=error),
    )

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        (result,) = call_tools(service, ("workspace", {"action": "open", "args": {"binary_path": "sample.bin"}}))

    assert result.isError is True
    client_text = text_of(result)
    assert "RuntimeError：错误详情包含服务端路径" in client_text
    assert str(named) not in client_text and "zz-" not in client_text
    assert any(str(named) in line for line in logged(caplog, "ghidra_mcp.server"))


@pytest.mark.parametrize("root", ["install", "storage", "input"])
def test_create_service_passes_every_configured_root_to_the_guard(
    root: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ghidra_mcp.server as server

    monkeypatch.setattr(server, "_ABSOLUTE_PATH", re.compile(r"(?!x)x"))
    install_dir = tmp_path / "zz-install"
    write_ghidra_version(install_dir)
    storage = tmp_path / "zz-storage"
    input_root = tmp_path / "zz-input"
    input_root.mkdir()
    (input_root / "sample.bin").write_bytes(b"sample")
    named = {"install": install_dir, "storage": storage, "input": input_root}[root]
    error = RuntimeError(f"failed near x{named}/x")

    service = create_service_for(
        install_dir=install_dir,
        storage_root=storage,
        input_root=input_root,
        pyghidra_module=FakePyGhidra(open_error=error),
    )
    (result,) = call_tools(
        service,
        ("workspace", {"action": "open", "args": {"binary_path": str(input_root / "sample.bin")}}),
    )

    assert result.isError is True
    assert "错误详情包含服务端路径" in text_of(result)
    assert str(named) not in text_of(result)


# ------------------------------------------- pass-through error types (review L4, no regression)

SRC = Path(__file__).resolve().parents[1] / "src" / "ghidra_mcp"
# The types the server passes through unchanged (server._CLIENT_SAFE_ERRORS).
TRUSTED_TYPES = {"WorkspaceError", "ToolInputError"}
# ghidra-mcp's own error types whose text tools hand to the client as
# `ToolInputError(str(error))`. Their construction sites are scanned like the trusted ones.
WRAPPED_TYPES = {
    "FileStoreError",
    "InvalidFileIdError",
    "FileNotFoundInStoreError",
    "FileConflictError",
    "UploadTooLargeError",
    "UploadIntegrityError",
    "MachoError",
    "DyldError",
    "IpaError",
    "ApkError",
    "AxmlError",
    "ElfError",
    "ArchiveError",
    "AnalyzerSelectionError",
    "SwiftDemanglerError",
}
PASS_THROUGH_TYPES = TRUSTED_TYPES | WRAPPED_TYPES

# Every value interpolated into a WorkspaceError / ToolInputError message, with why it may
# reach the client. A new interpolation fails the test below until it is reviewed and added.
AUDITED_INTERPOLATIONS = {
    "address": "Ghidra address or the client's address argument",
    "next_address": "Ghidra address",
    "entry_point": "Ghidra address",
    "value": "the client's argument value",
    "path": "the client's data type path argument",
    "program_id": "the client's program_id argument",
    "binary_path": "the client's binary_path, normalised by pathlib, never resolved",
    "detected": "detected Ghidra version string",
    "minimum": "minimum Ghidra version string",
    "_MINIMUM_GHIDRA_VERSION_REASON": "constant text",
    # Added for the HTTP-only branch's tools (file transfer, IPA, dyld, Mach-O, Swift, writes).
    "shown": "the client's binary_path or file_id, or subcache names from the cache header",
    "text": "the client's type expression or address argument",
    "tool": "a tool name constant",
    "label": "an argument name constant",
    "name": "the client's name argument, or an archive member / file name (not a host path)",
    "member": "an archive member path the client asked for",
    "image": "the client's dyld_image install path (inside the cache, not on the host)",
    "line": "one line of the client's assembly",
    "reason": "Ghidra parser or assembler message about the client's in-memory text",
    "executable": "the IPA's main executable member path (inside the archive)",
    "known": "decompiler variable names",
    "equate_name": "the client's equate name",
    "operand_index": "the client's operand index",
    "requested": "the client's fat_arch argument",
    "available": "fat slice architecture names",
    "index": "a fat slice index",
    "expected": "subcache suffixes from the cache header",
    "base_name": "the stored base file's original name",
    "limit": "a size limit",
    "max_bytes": "a size limit",
    "candidates[0]": "an .app directory inside the archive",
    "info.filename": "an archive member path",
    "info.file_size": "an archive member size",
    "link.name": "a stored subcache file's original name",
    "entry.suffix": "a subcache suffix from the cache header",
    "len(scalars)": "a count",
    "len(output)": "a count",
    "len(lines)": "a count",
    "len(names)": "a count",
    "completed.returncode": "a process exit status",
    "int(existing.getValue())": "an equate value",
    "instruction.getNumOperands() - 1": "an operand count",
    "parser.getParseMessages()": "Ghidra C parser messages about the client's in-memory text",
    "_suggest(name, known)": "close analyzer names",
    "' 或 '.join(sorted(PROFILES))": "profile name constants",
    "type(error).__name__": "an exception class name",
    "error.strerror or type(error).__name__": "an OS error reason without its file name",
    "transfer.max_upload_bytes": "a configured size limit",
    "self._max_pending": "a configured limit",
    "TIMEOUT_SECONDS": "a constant",
    "ENVIRONMENT_VARIABLE": "an environment variable name constant",
    "MAX_ZIP_MEMBERS": "a constant",
    "MAX_ZIP_DIRECTORY_BYTES": "a constant",
    "MAX_EXTRACT_PATHS": "a constant",
    "_MAX_LISTED": "a constant",
    "what": "a constant name of an ELF table",
    "_MAX_SELECTOR_CHARS": "a constant",
    "_MAX_DEMANGLE_NAMES": "a constant",
    "_MAX_PATCH_BYTES": "a constant",
    "_MAX_ASSEMBLY_LINES": "a constant",
    # Added for file inspection, archive members and loaders.
    "maximum": "a page size limit constant",
    "kind": "a detected format name",
    "', '.join(sorted(_KINDS))": "file kind constants",
    "', '.join(sorted(formats.FORMAT_NAMES))": "format name constants",
    "', '.join(busy)": "file_ids of stored files",
    "', '.join(close) or '无'": "archive member paths close to the client's member argument",
    "active['analysis_job_id']": "analysis job identifier from the job journal",
    # Added for strict facade arg rejection, Swift symbol cap, and escaped symbol hint.
    "', '.join(hints)": "unknown client parameter names with _did_you_mean schema suggestions",
    "', '.join(accepted) if accepted else '(无)'": "accepted parameter names from the tool signature",
    "MAX_IN_PROCESS_SYMBOL_BYTES": "a constant",
    "safe_name": "repr-escaped binary symbol name (untrusted data, not a host path)",
    "active['status']": "analysis job status enum from the job journal",
    "active_profile": "analysis profile label from the job journal",
    "analysis_profile": "the client's analysis_profile argument",
}

# Names that hold host paths. They may never appear in a pass-through message, audited or not.
HOST_PATH_NAMES = re.compile(
    r"install_dir|project_location|storage_root|input_root|location|properties|binary\b"
    r"|resolve|cwd|home|abspath|realpath|__file__|launcher|record|settings"
)


# Where a value interpolated by name may come from: it must not read a host path either
# (PR #22 review r2 N1, `value = str(Path.home())` before an audited `{value}`).
HOST_PATH_SOURCES = re.compile(
    rf"{HOST_PATH_NAMES.pattern}|\bPath\b|pathlib|\bos\.|tempfile|\bsys\.|\bopen\("
)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


@dataclass
class _Module:
    path: Path
    tree: ast.Module
    parents: dict[ast.AST, ast.AST]

    @property
    def where(self) -> str:
        return str(self.path.relative_to(SRC))


def _modules() -> list[_Module]:
    modules = []
    for source in sorted(SRC.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        modules.append(_Module(source, tree, parents))
    return modules


def _names_a_type(node: ast.AST, names: set[str]) -> bool:
    return (isinstance(node, ast.Name) and node.id in names) or (
        isinstance(node, ast.Attribute) and node.attr in names
    )


def _pass_through_names(modules: list[_Module]) -> set[str]:
    """PASS_THROUGH_TYPES plus every alias of them: `import ... as X` and `X = ToolInputError`."""

    names = set(PASS_THROUGH_TYPES)
    while True:
        found = set()
        for module in modules:
            for node in ast.walk(module.tree):
                if isinstance(node, ast.ImportFrom):
                    found |= {a.asname for a in node.names if a.asname and a.name in names}
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    if _names_a_type(node.value, names):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        found |= {t.id for t in targets if isinstance(t, ast.Name)}
        if found <= names:
            return names
        names |= found


def _pass_through_sites() -> list[tuple[str, int, ast.expr, _Module, ast.Call]]:
    modules = _modules()
    names = _pass_through_names(modules)
    sites = []
    for module in modules:
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call) or not _names_a_type(node.func, names):
                continue
            where = f"{module.where}:{node.lineno}"
            arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
            assert arguments, f"{where}: {ast.unparse(node.func)}() without a message"
            sites.extend((where, node.lineno, argument, module, node) for argument in arguments)
    return sites


def _wraps_a_pass_through_error(module: _Module, argument: ast.expr, names: set[str]) -> bool:
    """`str(error)` where `error` is bound only by `except <pass-through types> as error`.

    The wrapped error's own message was built at a construction site this scan checks, so
    re-wording it as a ToolInputError adds nothing unscanned. Any other binding of the name in
    the handler (or catching a type outside the set) makes it fail as a non-literal message.
    """

    if not (
        isinstance(argument, ast.Call)
        and isinstance(argument.func, ast.Name)
        and argument.func.id == "str"
        and len(argument.args) == 1
        and not argument.keywords
        and isinstance(argument.args[0], ast.Name)
    ):
        return False
    name = argument.args[0].id
    node: ast.AST = argument
    while node in module.parents:
        node = module.parents[node]
        if isinstance(node, _SCOPES):
            return False
        if isinstance(node, ast.ExceptHandler) and node.name == name:
            caught = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
            if not caught or not all(_names_a_type(item, names) for item in caught):
                return False
            rebound = [
                child
                for statement in node.body
                for child in ast.walk(statement)
                if (
                    isinstance(child, ast.Name)
                    and child.id == name
                    and not isinstance(child.ctx, ast.Load)
                )
                or (isinstance(child, ast.ExceptHandler) and child.name == name)
            ]
            return not rebound
    return False


def _parameters(scope: ast.AST) -> set[str]:
    arguments = scope.args  # type: ignore[attr-defined]
    every = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    every += [arg for arg in (arguments.vararg, arguments.kwarg) if arg is not None]
    return {arg.arg for arg in every}


def _bound_value(module: _Module, target: ast.Name) -> ast.AST | None:
    """The expression a `name = ...` / `for name in ...` / `with ... as name` binding reads."""

    node: ast.AST = target
    while node in module.parents:
        parent = module.parents[node]
        if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            return parent.value
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
            return parent.iter
        if isinstance(parent, ast.withitem):
            return parent.context_expr
        if not isinstance(parent, (ast.Tuple, ast.List, ast.Starred)):
            return None
        node = parent
    return None


def _helper_reads_host_path(module: _Module, helper: ast.AST, depth: int) -> bool:
    """Whether any expression in a module-level helper's body reads a host path (review L2).

    The whole body counts, not only its ``return`` values, so `x = os.getcwd(); return x`
    taints the helper too. Its docstring is left out.
    """

    body = list(helper.body)  # type: ignore[attr-defined]
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    return any(_reads_host_path(module, statement, depth + 1) for statement in body)


def _reads_host_path(module: _Module, value: ast.AST, depth: int = 0) -> bool:
    """Whether ``value`` names a host path source, following module-level helpers it calls."""

    if HOST_PATH_SOURCES.search(ast.unparse(value)):
        return True
    if depth >= 3:
        return False
    helpers = {
        node.name: node
        for node in module.tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for call in ast.walk(value):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
            helper = helpers.get(call.func.id)
            if helper is not None and _helper_reads_host_path(module, helper, depth):
                return True
    return False


def _opaque_bindings(nodes: list[ast.AST], name: str, scope: ast.AST) -> list[str]:
    """Bindings of ``name`` that are not a plain `name = value` (review L1, default-deny).

    `except ... as name`, match captures, `import ... as name`, a nested def or class, and a
    `global` / `nonlocal` declaration all rebind the name without a value the scan can check.
    """

    found = []
    for node in nodes:
        if node is scope:
            continue
        if isinstance(node, ast.ExceptHandler) and node.name == name:
            found.append("except ... as")
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == name:
            found.append("a match capture")
        elif isinstance(node, ast.MatchMapping) and node.rest == name:
            found.append("a match capture")
        elif isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == name:
            found.append("an import")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                found.append("a def or class")
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            found.append("a global or nonlocal declaration")
    return found


def _provenance_problems(module: _Module, site: ast.Call, name: str) -> list[str]:
    """Check where an interpolated name comes from: a parameter or a host-path-free binding.

    Any binding of the name in the scope that resolves it makes it a local, even when it is
    also a parameter: a plain assignment, walrus, for / with / comprehension target is checked
    by value, every other kind of binding fails (see ``_opaque_bindings``). At module level a
    `global` rewrite from any function in the module fails too.
    """

    scope: ast.AST = site
    while scope in module.parents:
        scope = module.parents[scope]
        if isinstance(scope, _SCOPES) or isinstance(scope, ast.Module):
            if isinstance(scope, ast.Module):
                statements = [s for s in scope.body if not isinstance(s, _SCOPES)]
                nodes = [node for statement in statements for node in ast.walk(statement)]
                nodes += [s for s in scope.body if isinstance(s, _SCOPES)]
                nodes += [
                    node
                    for node in ast.walk(scope)
                    if isinstance(node, ast.Global) and name in node.names
                ]
            else:
                nodes = list(ast.walk(scope))
            stores = [
                node
                for node in nodes
                if isinstance(node, ast.Name)
                and node.id == name
                and isinstance(node.ctx, ast.Store)
            ]
            opaque = _opaque_bindings(nodes, name, scope)
            problems = [
                f"{{{name}}} is bound by {kind}, which the scan does not follow" for kind in opaque
            ]
            for store in stores:
                value = _bound_value(module, store)
                if value is None:
                    problems.append(f"{{{name}}} is bound in a way the scan does not follow")
                elif _reads_host_path(module, value):
                    problems.append(f"{{{name}}} is bound to a host path: {ast.unparse(value)}")
            if (
                stores
                or opaque
                or (not isinstance(scope, ast.Module) and name in _parameters(scope))
            ):
                return problems
    return [f"{{{name}}} is neither a parameter nor assigned"]


# What the scans below do NOT see (review L4, design limits; the runtime sentinel test and
# code review cover these):
# - where a parameter's value comes from at the call sites: a parameter named like an audited
#   value is trusted as the client's argument, so `_fail(os.getcwd())` into `def _fail(path)`
#   passes, and so does a parameter default (`def f(value=os.getcwd())`);
# - a lambda that builds the error (`lambda value: ToolInputError(f"{value}")`);
# - dynamic construction: `type(e)(...)`, `getattr(module, "ToolInputError")`, and changing
#   `err.args` after the error was built;
# - helpers in another module, and helper chains deeper than 3 calls.
def test_pass_through_error_messages_only_interpolate_audited_client_values() -> None:
    sites = _pass_through_sites()
    assert len(sites) >= 50, len(sites)
    names = _pass_through_names(_modules())
    problems = []
    for where, _, argument, module, call in sites:
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            if HOST_PATH_NAMES.search(argument.value) and "/" in argument.value:
                problems.append(f"{where}: constant message looks like it names a host path")
            continue
        if _wraps_a_pass_through_error(module, argument, names):
            continue
        if not isinstance(argument, ast.JoinedStr):
            problems.append(
                f"{where}: message is not a literal or f-string: {ast.unparse(argument)}"
            )
            continue
        # ast.walk also reaches values nested in a format spec, `{path:{os.getcwd()}}` (L3).
        for part in ast.walk(argument):
            if not isinstance(part, ast.FormattedValue):
                continue
            expression = ast.unparse(part.value)
            if HOST_PATH_NAMES.search(expression):
                problems.append(f"{where}: interpolates a host path: {{{expression}}}")
            elif expression not in AUDITED_INTERPOLATIONS:
                problems.append(f"{where}: unaudited interpolation {{{expression}}}")
            elif isinstance(part.value, ast.Name):
                problems += [
                    f"{where}: {p}" for p in _provenance_problems(module, call, expression)
                ]
    assert problems == []


def test_pass_through_error_types_have_no_subclasses_and_stay_the_only_trusted_ones() -> None:
    from ghidra_mcp import server

    assert {error.__name__ for error in server._CLIENT_SAFE_ERRORS} == TRUSTED_TYPES
    modules = _modules()
    names = _pass_through_names(modules)
    for module in modules:
        for node in ast.walk(module.tree):
            if isinstance(node, ast.ClassDef) and node.name not in PASS_THROUGH_TYPES:
                bases = {ast.unparse(base).rsplit(".", 1)[-1] for base in node.bases}
                assert not bases & names, f"{module.path.name}: {node.name}"


def test_pass_through_error_types_are_only_raised_or_caught_where_the_scan_sees_them() -> None:
    # A pass-through type handed to a factory (`partial(ToolInputError, ...)`, a dict of error
    # types, ...) would build messages the scan above never sees (PR #22 review r2 N1).
    modules = _modules()
    names = _pass_through_names(modules)
    problems = []
    for module in modules:
        for node in ast.walk(module.tree):
            if not _names_a_type(node, names) or not isinstance(node.ctx, ast.Load):
                continue
            parent = module.parents[node]
            if isinstance(parent, ast.Tuple):
                parent = module.parents[parent]
            if isinstance(parent, ast.Call) and parent.func is node:
                continue  # a construction site, scanned above
            if isinstance(parent, (ast.ExceptHandler, ast.Raise, ast.ClassDef)):
                continue  # caught, raised without a message, or a base (checked above)
            if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is not None:
                targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                if all(isinstance(t, ast.Name) for t in targets):
                    if all(t.id in names for t in targets):
                        continue  # an alias, scanned above
                    if module.where == "server.py" and targets[0].id == "_CLIENT_SAFE_ERRORS":
                        continue
            if (
                isinstance(parent, ast.Call)
                and isinstance(parent.func, ast.Name)
                and parent.func.id in {"isinstance", "issubclass"}
            ):
                continue
            problems.append(f"{module.where}:{node.lineno}: {ast.unparse(parent)}")
    assert problems == []


# The scan must catch these rewrites of a real construction site (PR #22 review r2 N1).
# M2 and M3 are Elliot's mutants verbatim; the others close the next obvious bypasses.
DATA_TYPE_SITE = (
    "tools/operations.py",
    '        raise ToolInputError(f"数据类型不存在：{path}")',
)
SCAN_BYPASS_MUTANTS = {
    "M2-host-path-rebound-to-audited-name": (
        "        import pathlib\n"
        "        value = str(pathlib.Path.home())\n"
        '        raise ToolInputError(f"数据类型不存在：{path}（{value}）")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound to a host path",
    ),
    "M3-aliased-import": (
        "        from .navigation import ToolInputError as _BadInput\n"
        "        import os\n"
        '        raise _BadInput(f"数据类型不存在：{path}（{os.getcwd()}）")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "interpolates a host path",
    ),
    "alias-by-assignment": (
        "        import os\n"
        "        _Bad = ToolInputError\n"
        '        raise _Bad(f"数据类型不存在：{path}（{os.getcwd()}）")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "interpolates a host path",
    ),
    "parameter-rebound-to-a-host-path": (
        "        import os\n"
        "        path = os.getcwd()\n"
        '        raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound to a host path",
    ),
    "host-path-through-a-module-helper": (
        "        value = _format_version_hint()\n"
        '        raise ToolInputError(f"数据类型不存在：{path}（{value}）")\n\n\n'
        "def _format_version_hint():\n"
        "    import pathlib\n"
        "    return str(pathlib.Path.cwd())",
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound to a host path",
    ),
    "unbound-audited-name": (
        '        raise ToolInputError(f"数据类型不存在：{path}（{minimum}）")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is neither a parameter nor assigned",
    ),
    "type-handed-to-a-factory": (
        "        from functools import partial\n"
        "        import os\n"
        "        raise partial(ToolInputError)(os.getcwd())",
        test_pass_through_error_types_are_only_raised_or_caught_where_the_scan_sees_them,
        "partial(ToolInputError)",
    ),
    # PR #25 review L1-L3: Elliot's variants that the r0 scan missed, verbatim.
    "except-as-shadows-a-parameter": (
        "        try:\n"
        "            open(path)\n"
        "        except OSError as path:\n"
        '            raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by except ... as",
    ),
    "match-as-shadows-a-parameter": (
        "        import os\n"
        "        match os.getcwd():\n"
        "            case str() as path:\n"
        '                raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by a match capture",
    ),
    "import-as-shadows-a-parameter": (
        "        from os import environ as path\n"
        '        raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by an import",
    ),
    "nested-def-shadows-a-parameter": (
        "        def path():\n"
        "            pass\n"
        '        raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by a def or class",
    ),
    "nested-class-shadows-a-parameter": (
        "        class path:\n"
        "            pass\n"
        '        raise ToolInputError(f"数据类型不存在：{path}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by a def or class",
    ),
    # Elliot's variant interpolated `{value}`, which is a local of `_data_type` (so the global
    # was never read there); this one uses an audited name that the function does not bind.
    "global-rewritten-by-another-function": (
        '        raise ToolInputError(f"数据类型不存在：{path}（{minimum}）")\n\n\n'
        'minimum = "12.1.3"\n\n\n'
        "def _set():\n"
        "    global minimum\n"
        "    import os\n"
        "    minimum = os.getcwd()",
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound by a global or nonlocal declaration",
    ),
    "host-path-through-a-helper-local": (
        "        value = _h1()\n"
        '        raise ToolInputError(f"数据类型不存在：{path}（{value}）")\n\n\n'
        "def _h1():\n"
        "    import os\n"
        "    x = os.getcwd()\n"
        "    return x",
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "is bound to a host path",
    ),
    "host-path-in-a-format-spec": (
        '        import os\n        raise ToolInputError(f"数据类型不存在：{path:{os.getcwd()}}")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "interpolates a host path: {os.getcwd()}",
    ),
    # The HTTP-only branch's wrapped types: a foreign error re-worded as a ToolInputError, and a
    # host path in a wrapped type's own message.
    "str-of-a-foreign-error": (
        "        try:\n"
        "            open(path)\n"
        "        except OSError as error:\n"
        "            raise ToolInputError(str(error)) from error",
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "message is not a literal or f-string: str(error)",
    ),
    "host-path-in-a-wrapped-type": (
        "        from ..dyld import DyldError\n"
        "        import os\n"
        '        raise DyldError(f"数据类型不存在：{path}（{os.getcwd()}）")',
        test_pass_through_error_messages_only_interpolate_audited_client_values,
        "interpolates a host path",
    ),
    "subclass-of-an-alias": (
        DATA_TYPE_SITE[1] + "\n\n\n"
        "from .navigation import ToolInputError as _Base\n\n\n"
        "class _Leaky(_Base):\n"
        "    pass",
        test_pass_through_error_types_have_no_subclasses_and_stay_the_only_trusted_ones,
        "_Leaky",
    ),
}


def _scan_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, new: str | None) -> None:
    import shutil

    copy = tmp_path / "ghidra_mcp"
    shutil.copytree(SRC, copy, ignore=shutil.ignore_patterns("__pycache__"))
    if new is not None:
        target = copy / DATA_TYPE_SITE[0]
        text = target.read_text(encoding="utf-8")
        assert text.count(DATA_TYPE_SITE[1]) == 1
        target.write_text(text.replace(DATA_TYPE_SITE[1], new), encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "SRC", copy)


def test_pass_through_scans_pass_on_an_unchanged_copy_of_the_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scan_copy(tmp_path, monkeypatch, None)
    test_pass_through_error_messages_only_interpolate_audited_client_values()
    test_pass_through_error_types_have_no_subclasses_and_stay_the_only_trusted_ones()
    test_pass_through_error_types_are_only_raised_or_caught_where_the_scan_sees_them()


@pytest.mark.parametrize("mutant", sorted(SCAN_BYPASS_MUTANTS))
def test_pass_through_scans_catch_bypasses(
    mutant: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    new, scan, expected = SCAN_BYPASS_MUTANTS[mutant]
    _scan_copy(tmp_path, monkeypatch, new)
    with pytest.raises(AssertionError, match=re.escape(expected)):
        scan()


def test_pass_through_errors_never_show_configured_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Sentinel roots: every pass-through error a client can trigger before Ghidra runs must
    # leave them out (the client's own relative input is all that may be echoed).
    install_dir = tmp_path / "sentinel-install"
    write_ghidra_version(install_dir)
    storage = tmp_path / "sentinel-storage"
    input_root = tmp_path / "sentinel-input"
    (input_root / "dir").mkdir(parents=True)
    monkeypatch.chdir(input_root)

    service = create_service_for(
        install_dir=install_dir,
        storage_root=storage,
        input_root=input_root,
        pyghidra_module=FakePyGhidra(),
    )
    results = call_tools(
        service,
        ("workspace", {"action": "open", "args": {"binary_path": "missing.bin"}}),
        ("workspace", {"action": "open", "args": {"binary_path": "dir"}}),
        ("workspace", {"action": "open", "args": {"binary_path": "../outside.bin"}}),
        ("workspace", {"action": "open", "args": {"binary_path": str(tmp_path / "outside.bin")}}),
        ("workspace", {"action": "info", "program_id": "no-such-session"}),
        ("workspace", {"action": "close", "program_id": "no-such-session"}),
    )

    for result in results:
        assert result.isError is True
        client_text = text_of(result)
        for root in (install_dir, storage, input_root, tmp_path, Path.cwd()):
            assert str(root) not in client_text, (root, client_text)
        assert "sentinel" not in client_text, client_text


# ------------------------------------------- P14-P16: the HTTP-only branch's own surfaces


def store_file(storage: Path, name: str, data: bytes) -> str:
    """Put a completed file into the service's file store, as an upload would."""

    from ghidra_mcp.files import FileStore

    return FileStore(storage / "files").add_export(name, lambda stream: stream.write(data)).file_id


def test_missing_stored_content_echoes_the_file_id_not_the_storage_path(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError

    install_dir = tmp_path / "ghidra"
    write_ghidra_version(install_dir)
    storage = tmp_path / "private-projects"
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir, pyghidra_module=FakePyGhidra()), project_location=storage
    )
    blob = storage / "files" / ("0" * 32) / "data" / "gone.bin"

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.runtime"):
        with pytest.raises(WorkspaceError) as raised:
            workspace.open_program(blob, analyze=False, client_name=f"file_id {'0' * 32}")

    assert str(raised.value) == f"输入二进制不存在：file_id {'0' * 32}"
    assert_path_free(str(raised.value), storage, "private-projects")
    assert any(str(blob) in line for line in logged(caplog, "ghidra_mcp.runtime"))


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can read mode 000 files"
)
def test_file_tools_report_bad_ipa_and_dyld_inputs_without_paths(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    storage = tmp_path / "private-projects"
    not_a_zip = store_file(storage, "app.ipa", b"not a zip archive")
    locked = store_file(storage, "dyld_shared_cache_arm64e", b"dyld_v1  arm64e\0")
    locked_blob = next((storage / "files" / locked / "data").iterdir())
    locked_blob.chmod(0)
    service = make_service(tmp_path, FakePyGhidra())

    try:
        with caplog.at_level(logging.WARNING, logger="ghidra_mcp.dyld"):
            results = call_tools(
                service,
                ("workspace", {"action": "ipa_inspect", "file_id": not_a_zip}),
                ("workspace", {"action": "extract", "file_id": not_a_zip, "args": {"paths": ["Payload/A.app/A"]}}),
                ("workspace", {"action": "dyld_cache_images", "file_id": locked}),
                (
                    "workspace",
                    {
                        "action": "open",
                        "args": {"file_id": locked, "dyld_image": "/usr/lib/libobjc.A.dylib"},
                    },
                ),
                ("workspace", {"action": "download_create", "file_id": "f" * 32}),
                ("workspace", {"action": "ipa_inspect", "file_id": "not-a-file-id"}),
            )
    finally:
        locked_blob.chmod(0o600)

    texts = [text_of(result) for result in results]
    assert all(result.isError for result in results), texts
    assert "文件不是有效的 zip 压缩包" in texts[0]
    assert "不是 zip 压缩包（识别为 unknown）" in texts[1]
    assert (
        "无法读取文件：Permission denied" in texts[2]
        and "无法读取文件：Permission denied" in texts[3]
    )
    assert "文件不存在" in texts[4]
    assert "file_id" in texts[5]
    for text in texts:
        assert_path_free(text, storage, tmp_path, "private-projects")
    assert any(str(locked_blob) in line for line in logged(caplog, "ghidra_mcp.dyld"))


def zip_of(members: dict[str, bytes]) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can read mode 000 files"
)
def test_archive_member_and_loader_errors_reach_the_client_without_paths(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    storage = tmp_path / "private-projects"
    apk = store_file(
        storage,
        "probe.apk",
        zip_of(
            {"AndroidManifest.xml": b"<m/>", "lib/arm64-v8a/libprobe.so": b"\x7fELF" + bytes(60)}
        ),
    )
    locked = store_file(storage, "locked.apk", zip_of({"AndroidManifest.xml": b"<m/>"}))
    locked_blob = next((storage / "files" / locked / "data").iterdir())
    plain = store_file(storage, "text.bin", b"plain bytes, no header")
    locked_blob.chmod(0)
    service = make_service(tmp_path, FakePyGhidra())

    try:
        with caplog.at_level(logging.WARNING, logger="ghidra_mcp.archives"):
            results = call_tools(
                service,
                ("workspace", {"action": "file_inspect", "file_id": locked}),
                ("workspace", {"action": "extract", "file_id": locked, "args": {"paths": ["AndroidManifest.xml"]}}),
                ("workspace", {"action": "open", "args": {"file_id": locked, "member": "AndroidManifest.xml"}}),
                ("workspace", {"action": "open", "args": {"file_id": apk, "member": "lib/arm64-v8a/libprob.so"}}),
                ("workspace", {"action": "loaders", "args": {"file_id": apk, "member": "lib/x86/libprobe.so"}}),
                ("workspace", {"action": "open", "args": {"file_id": plain, "member": "anything"}}),
                ("workspace", {"action": "open", "args": {"file_id": plain, "base_address": "0x1000"}}),
                ("workspace", {"action": "file_list", "args": {"format": "nonsense"}}),
                ("workspace", {"action": "file_delete", "file_id": "e" * 32}),
                ("workspace", {"action": "file_inspect", "file_id": "../../etc/passwd"}),
            )
    finally:
        locked_blob.chmod(0o600)

    texts = [text_of(result) for result in results]
    assert all(result.isError for result in results), texts
    assert all("无法读取文件：Permission denied" in text for text in texts[:3]), texts[:3]
    assert "相近的成员：lib/arm64-v8a/libprobe.so" in texts[3]
    assert "相近的成员：lib/arm64-v8a/libprobe.so" in texts[4]
    assert "不是 zip 压缩包（识别为 unknown）" in texts[5]
    assert "language_id" in texts[6]
    assert "format 必须是" in texts[7]
    assert "文件不存在" in texts[8]
    assert "file_id" in texts[9]
    for text in texts:
        assert_path_free(text, storage, tmp_path, "private-projects")
    assert any(str(locked_blob) in line for line in logged(caplog, "ghidra_mcp.archives"))


def test_swift_demangler_failures_reach_the_client_without_the_demangler_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Executable, but not a program the OS can run: subprocess raises OSError naming the path.
    demangler = tmp_path / "private-toolchain" / "swift-demangle"
    demangler.parent.mkdir()
    demangler.write_bytes(b"\0not an executable format\0")
    demangler.chmod(0o700)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(demangler))
    service = make_service(tmp_path, FakePyGhidra())

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.swift_demangler"):
        (broken,) = call_tools(
            service,
            ("inspect", {"program_id": "", "kind": "swift_demangle", "args": {"names": ["$s4main3FooV"]}}),
        )
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "private-toolchain" / "missing"))
    (missing,) = call_tools(
        make_service(tmp_path / "second", FakePyGhidra()),
        ("inspect", {"program_id": "", "kind": "swift_demangle", "args": {"names": ["$s4main3FooV"]}}),
    )

    assert broken.isError is True and missing.isError is True
    assert "无法运行 swift-demangle：" in text_of(broken)
    assert "未找到 Swift demangler" in text_of(missing)
    for text in (text_of(broken), text_of(missing)):
        assert_path_free(text, demangler.parent, "private-toolchain")
    assert any(str(demangler) in line for line in logged(caplog, "ghidra_mcp.swift_demangler"))
