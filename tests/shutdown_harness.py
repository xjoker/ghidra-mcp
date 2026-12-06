"""Subprocess harness for the shutdown tests: runs ``MCPService.run`` as a real process.

Used by tests/test_shutdown_contract.py (fake PyGhidra) and
tests/integration/test_real_ghidra_shutdown.py (real Ghidra). The child process owns its
main thread, so SIGTERM handling is exercised exactly as in the ``ghidra-mcp`` CLI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

# Every child configures logging itself before FastMCP is imported, so the log lines the
# tests look for are plain "%(message)s" lines on stderr. FastMCP's own configure_logging()
# is then a no-op (basicConfig skips a configured root logger), even when rich is installed
# and would otherwise install a RichHandler that reformats and wraps lines.
LOGGING_PRELUDE = r"""
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
    force=True,
)
"""

# Child script for the fake-PyGhidra variant. Programs whose file name starts with "slow"
# take SLOW_SECONDS to open, so a call can be in flight when the process is stopped.
# HARNESS_FAIL_SAVE=1 makes every save fail, so close_all raises at shutdown.
_FAKE_SERVICE_SETUP = (
    LOGGING_PRELUDE
    + r"""
import os
import time
from contextlib import contextmanager
from pathlib import Path

from ghidra_mcp.config import Settings
from ghidra_mcp.service import create_service


def mark(message):
    print(message, file=sys.stderr, flush=True)


class Program:
    def save(self, *_):
        if os.environ.get("HARNESS_FAIL_SAVE") == "1":
            raise RuntimeError("HARNESS_FAIL_SAVE: save failed")


class Api:
    def __init__(self):
        self.program = Program()

    def getCurrentProgram(self):
        return self.program


class FakePyGhidra:
    def start(self, *, install_dir):
        return object()

    def task_monitor(self, timeout=None):
        return None

    @contextmanager
    def _program_context_factory(self, binary, **_):
        if binary.name.startswith("slow"):
            mark("SLOW_OPEN_STARTED")
            time.sleep(float(os.environ["SLOW_SECONDS"]))
            mark("SLOW_OPEN_FINISHED")
        try:
            yield Api()
        finally:
            mark(f"PROGRAM_CLOSED {binary.name}")


env = os.environ
settings = Settings(
    install_dir=Path(env["HARNESS_INSTALL_DIR"]),
    storage_root=Path(env["HARNESS_STORAGE"]),
    tool_workers=int(env["HARNESS_WORKERS"]),
    host="127.0.0.1",
    port=int(env["HARNESS_PORT"]),
    input_root=Path(env["HARNESS_INPUT_ROOT"]),
    public_url=env["HARNESS_PUBLIC_URL"],
    auth_token=env["HARNESS_TOKEN"],
)
service = create_service(settings, pyghidra_module=FakePyGhidra())
"""
)

FAKE_SERVICE_SCRIPT = _FAKE_SERVICE_SETUP + "service.run()\n"

# Lets a child keep running after MCPService.run() returns or fails, to check what run()
# leaves behind. HARNESS_UNKNOWN_SIGTERM_HANDLER=1 makes the SIGTERM handler that run()
# replaces look like one installed outside Python (signal.signal() returns None, as it does
# under an embedding application).
_AFTER_RUN_TAIL = r"""
import signal

if env.get("HARNESS_UNKNOWN_SIGTERM_HANDLER") == "1":
    _real_signal = signal.signal
    _reported = []

    def _signal(signum, handler):
        previous = _real_signal(signum, handler)
        if signum == signal.SIGTERM and not _reported:
            _reported.append(previous)
            return None
        return previous

    signal.signal = _signal

try:
    service.run()
    mark("RUN_RETURNED")
except BaseException as error:
    mark(f"RUN_FAILED {type(error).__name__}")
mark("WAITING_FOR_SIGNAL")
time.sleep(60)
mark("STILL_ALIVE_AFTER_WAIT")
"""

AFTER_RUN_SCRIPT = _FAKE_SERVICE_SETUP + _AFTER_RUN_TAIL

# Child script for the real-Ghidra variant: the same entry point as the ghidra-mcp CLI.
CLI_SCRIPT = LOGGING_PRELUDE + "from ghidra_mcp.cli import main\nmain()\n"

# AFTER_RUN_SCRIPT with the real CLI settings (environment variables) and real PyGhidra.
CLI_AFTER_RUN_SCRIPT = (
    LOGGING_PRELUDE
    + r"""
import os
import time

from ghidra_mcp.config import load_settings
from ghidra_mcp.service import create_service

env = os.environ


def mark(message):
    print(message, file=sys.stderr, flush=True)


service = create_service(load_settings())
"""
    + _AFTER_RUN_TAIL
)

TEST_TOKEN = "shutdown-test-token-0123456789abcdef"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class ServerProcess:
    process: subprocess.Popen[bytes]
    stderr_lines: list[str] = field(default_factory=list)
    _changed: threading.Condition = field(default_factory=threading.Condition)

    def __post_init__(self) -> None:
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stderr(self) -> None:
        assert self.process.stderr is not None
        for raw in self.process.stderr:
            with self._changed:
                self.stderr_lines.append(raw.decode("utf-8", "replace").rstrip())
                self._changed.notify_all()

    @property
    def stderr(self) -> str:
        with self._changed:
            return "\n".join(self.stderr_lines)

    def line_index(self, needle: str) -> int:
        """Index of the first stderr line containing needle; fails with the full stderr."""

        with self._changed:
            index = next((i for i, line in enumerate(self.stderr_lines) if needle in line), None)
        assert index is not None, f"{needle!r} never logged:\n{self.stderr}"
        return index

    def wait_stderr(self, needle: str, timeout: float) -> None:
        with self._changed:
            if not self._changed.wait_for(
                lambda: any(needle in line for line in self.stderr_lines), timeout
            ):
                raise AssertionError(f"{needle!r} never logged:\n{chr(10).join(self.stderr_lines)}")

    def terminate(self) -> float:
        self.process.send_signal(signal.SIGTERM)
        return time.monotonic()

    def wait_exit(self, timeout: float) -> int | None:
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def kill(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def start_server(script: str, *, env: dict[str, str], cwd: Path) -> ServerProcess:
    process = subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env={**os.environ, **env},
        cwd=cwd,
    )
    return ServerProcess(process)


def wait_http_ready(port: int, timeout: float) -> None:
    import httpx

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError("HTTP server never became ready")
