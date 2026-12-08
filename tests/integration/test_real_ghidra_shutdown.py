"""Real-JVM shutdown regression tests (SAF-19).

Before the fix, SIGTERM to a ``ghidra-mcp`` process that had started the JVM was handled by
the JVM itself (exit 143 without the drain or ``close_all``), and the process could hang at
exit because DestroyJavaVM waited for the worker thread that created the JVM.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import signal
import sys
import time
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))

from shutdown_harness import (  # noqa: E402
    CLI_AFTER_RUN_SCRIPT,
    CLI_SCRIPT,
    TEST_TOKEN,
    ServerProcess,
    free_port,
    start_server,
    wait_http_ready,
)

FIXTURE = Path(__file__).parents[1] / "fixtures" / "generated" / "libsymbolic.so"
OPEN_DEADLINE = 300.0
# The process must be gone within this many seconds of SIGTERM.
EXIT_BUDGET = 20.0


def _start_with_open_program(
    tmp_path: Path, *, script: str = CLI_SCRIPT, extra_env: dict[str, str] | None = None
) -> tuple[ServerProcess, int]:
    install_value = os.environ.get("GHIDRA_INSTALL_DIR")
    if not install_value:
        pytest.skip("GHIDRA_INSTALL_DIR 未配置")
    if not FIXTURE.is_file():
        pytest.skip("先运行 scripts/build_fixtures.py")
    port = free_port()
    server = start_server(
        script,
        env={
            "GHIDRA_INSTALL_DIR": install_value,
            "GHIDRA_MCP_HOST": "127.0.0.1",
            "GHIDRA_MCP_PORT": str(port),
            "GHIDRA_MCP_PUBLIC_URL": f"http://127.0.0.1:{port}",
            "GHIDRA_MCP_AUTH_TOKEN": TEST_TOKEN,
            "GHIDRA_MCP_INPUT_ROOT": str(FIXTURE.parent),
            "GHIDRA_MCP_STORAGE_ROOT": str(tmp_path / "projects"),
            **(extra_env or {}),
        },
        cwd=tmp_path,
    )
    try:
        wait_http_ready(port, 120)
    except BaseException:
        server.kill()
        raise
    return server, port


async def _open_program_then_sigterm(server: ServerProcess, port: int) -> float:
    """Open (and analyze) the fixture over a live session, then SIGTERM; return send time."""

    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    headers = {"Authorization": f"Bearer {TEST_TOKEN}"}
    started = 0.0
    try:
        async with httpx.AsyncClient(headers=headers, timeout=OPEN_DEADLINE) as http:
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http) as (
                read,
                write,
                _,
            ):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    opened = await session.call_tool(
                        "program_open", {"binary_path": str(FIXTURE), "analyze": True}
                    )
                    assert not opened.isError, opened
                    started = server.terminate()
                    await asyncio.to_thread(server.wait_exit, EXIT_BUDGET)
    except Exception:
        # The client raises when the server leaves under a live session.
        pass
    return started


@pytest.mark.integration
def test_real_jvm_streamable_http_sigterm_runs_close_all(tmp_path: Path) -> None:
    server, port = _start_with_open_program(tmp_path)
    try:
        started = asyncio.run(_open_program_then_sigterm(server, port))
        status = server.wait_exit(EXIT_BUDGET)
        elapsed = time.monotonic() - started
    finally:
        server.kill()
    assert started > 0, server.stderr
    assert status == 128 + signal.SIGTERM, server.stderr
    assert elapsed < EXIT_BUDGET
    assert "SIGTERM received; stopping the transport" in server.stderr
    assert "close_all: finished, 1 closed, 0 failed" in server.stderr


@pytest.mark.integration
def test_real_jvm_sigterm_after_run_returned_takes_the_default_action(tmp_path: Path) -> None:
    """P5: the replaced handler looks foreign (None); SIGTERM after run() must still kill."""

    server, port = _start_with_open_program(
        tmp_path,
        script=CLI_AFTER_RUN_SCRIPT,
        extra_env={"HARNESS_UNKNOWN_SIGTERM_HANDLER": "1"},
    )
    status: Any = None
    try:
        asyncio.run(_open_program_then_sigterm(server, port))
        server.wait_stderr("WAITING_FOR_SIGNAL", EXIT_BUDGET)
        server.terminate()
        status = server.wait_exit(EXIT_BUDGET)
    finally:
        server.kill()
    assert "close_all: finished, 1 closed, 0 failed" in server.stderr
    assert "RUN_FAILED SystemExit" in server.stderr
    assert status is not None, f"SIGTERM after run() was ignored:\n{server.stderr}"
    assert "SIGTERM received again" not in server.stderr
    assert "STILL_ALIVE_AFTER_WAIT" not in server.stderr
