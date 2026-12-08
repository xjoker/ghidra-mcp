"""Library create_mcp_app worker wiring: shared program turns and no work on the event loop."""

from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

import pytest

from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry


DESCRIPTION = """create_mcp_app worker 契约测试工具。

输入输出与副作用：输入程序会话；返回线程标识；只读。

何时使用：仅用于验证库入口的工作线程接线；真实分析请使用任务工具。
"""


def _transfer(root: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(root),
        tickets=TransferTickets(ttl_seconds=900),
        public_url="https://mcp.example",
        max_upload_bytes=1024,
    )


def _registry_with(*definitions: ToolDefinition) -> ToolRegistry:
    registry = ToolRegistry()
    for definition in definitions:
        registry.register(definition)
    return registry


def test_create_mcp_app_rejects_a_program_guard_without_shared_program_locks(
    tmp_path: Path,
) -> None:
    """A guard (analysis jobs) with private locks would let analysis and tools overlap."""

    from ghidra_mcp.server import create_mcp_app

    registry = _registry_with(ToolDefinition("probe", DESCRIPTION, lambda program_id: program_id))

    with pytest.raises(ValueError, match="program_guard 时必须同时传入 program_locks"):
        create_mcp_app(
            registry,
            host="127.0.0.1",
            port=8765,
            program_guard=lambda program_id: None,
            transfer=_transfer(tmp_path),
        )


def test_program_tools_wait_for_a_turn_held_through_the_shared_locks(tmp_path: Path) -> None:
    """The locks handed to create_mcp_app are the ones analysis jobs hold from their thread."""

    from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app

    locks = ProgramLocks()
    entered = threading.Event()
    registry = _registry_with(
        ToolDefinition("probe", DESCRIPTION, lambda program_id: entered.set() or program_id)
    )
    executor = GhidraToolExecutor(max_workers=2)
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        tool_executor=executor,
        program_locks=locks,
        program_guard=lambda program_id: None,
        transfer=_transfer(tmp_path),
    )
    released = threading.Event()

    def analysis_holds_the_turn() -> None:
        with locks.hold("p1"):
            time.sleep(0.2)
            assert not entered.is_set()
            released.set()

    holder = threading.Thread(target=analysis_holds_the_turn)
    holder.start()
    while not locks.is_held("p1"):
        time.sleep(0.001)
    try:
        asyncio.run(app.call_tool("probe", {"program_id": "p1"}))
    finally:
        holder.join(10)
        executor.shutdown()

    assert released.is_set() and entered.is_set()


@pytest.mark.parametrize("lane", ["workspace", "program", "control"])
def test_tool_handlers_run_off_the_event_loop(lane: str, tmp_path: Path) -> None:
    from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app

    def on_program(program_id: str) -> int:
        return threading.get_ident()

    def on_workspace() -> int:
        return threading.get_ident()

    handler = on_program if lane == "program" else on_workspace
    registry = _registry_with(
        ToolDefinition(
            "probe",
            DESCRIPTION,
            handler,
            execution_lane="control" if lane == "control" else "ghidra",
        )
    )
    executor = GhidraToolExecutor(max_workers=2)
    app = create_mcp_app(
        registry, host="127.0.0.1", port=8765, tool_executor=executor, transfer=_transfer(tmp_path)
    )
    tool = app._tool_manager._tools["probe"]

    async def exercise() -> tuple[int, int]:
        arguments = {"program_id": "p1"} if lane == "program" else {}
        return threading.get_ident(), await tool.run(arguments)

    try:
        loop_thread, handler_thread = asyncio.run(exercise())
    finally:
        executor.shutdown()

    assert handler_thread != loop_thread
