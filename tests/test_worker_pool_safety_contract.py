"""worker 池并发安全的回归测试：关机排空、取消后的回合归属、已关闭事件循环上的等待者。

时序全部由 threading.Event 控制。唯一带超时的等待是“断言某事件没有发生”，
修复后的实现在任何调度下都不会触发该事件，因此通过方向是确定的；
超时只决定原有缺陷暴露得多快。

队头阻塞与等待者取消见 tests/test_concurrency_contract.py。
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
import threading
from typing import Any

import pytest

from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.config import Settings
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor, create_mcp_app
from ghidra_mcp.service import MCPService


# 断言“没有发生”时的观察窗口；正确实现与窗口长短无关。
QUIET_WINDOW = 0.5
# 等待“应该发生”的事件的上限，只在出错时才会真正等满。
DEADLINE = 10.0

DESCRIPTION = """池安全测试工具。

输入输出与副作用：输入程序会话；返回标签；写入。

何时使用：仅用于验证关机排空与回合归属；真实分析请使用任务工具。
"""


class Recorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[str] = []

    def add(self, event: str) -> None:
        with self._lock:
            self.events.append(event)


async def _wait_thread_event(event: threading.Event) -> None:
    assert await asyncio.to_thread(event.wait, DEADLINE), "期望的事件没有发生"


class _ProgramTool:
    """一个程序级工具：按 tag 参数记录开始/结束，`hold` 为 True 时阻塞到被放行。"""

    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder
        self.started: dict[str, threading.Event] = {}
        self.release = threading.Event()

    def started_event(self, tag: str) -> threading.Event:
        return self.started.setdefault(tag, threading.Event())

    def __call__(self, program_id: str, tag: str, hold: bool = False) -> str:
        self.recorder.add(f"{tag}-start")
        self.started_event(tag).set()
        if hold:
            assert self.release.wait(DEADLINE), f"{tag} 未在期限内被放行"
        self.recorder.add(f"{tag}-end")
        return tag


def _app(tool: _ProgramTool, *, workers: int = 2) -> tuple[Any, GhidraToolExecutor, ProgramLocks]:
    def work(program_id: str, tag: str, hold: bool = False) -> str:
        return tool(program_id, tag, hold)

    registry = ToolRegistry()
    registry.register(ToolDefinition("work", DESCRIPTION, work))
    executor = GhidraToolExecutor(max_workers=workers)
    locks = ProgramLocks()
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
        program_locks=locks,
        transfer=transfer,
    )
    return app, executor, locks


def _call(app: Any, program_id: str, tag: str, hold: bool = False) -> Any:
    tool = app._tool_manager._tools["work"]
    return tool.run({"program_id": program_id, "tag": tag, "hold": hold})


# ---------------------------------------------------------------- 1. 关机排空


class _FakeApp:
    """模拟传输层：run() 返回即代表事件循环已经退出。"""

    def __init__(self, on_run: Any) -> None:
        self._on_run = on_run

    def run(self, transport: str) -> None:
        assert transport == "streamable-http"
        self._on_run()


class _FakeWorkspace:
    def __init__(self, recorder: Recorder, entered: threading.Event | None = None) -> None:
        self._recorder = recorder
        self._entered = entered
        self.threads: list[str] = []

    def close_all(self) -> None:
        self.threads.append(threading.current_thread().name)
        self._recorder.add("close_all")
        if self._entered is not None:
            self._entered.set()


class _FakeJobs:
    def __init__(self, recorder: Recorder) -> None:
        self._recorder = recorder

    def request_shutdown(self) -> None:
        self._recorder.add("jobs-shutdown")


class _FakeLock:
    def __init__(self, recorder: Recorder) -> None:
        self._recorder = recorder

    def release(self) -> None:
        self._recorder.add("storage-lock-released")


def _service(app: Any, workspace: Any, executor: GhidraToolExecutor, recorder: Recorder):
    return MCPService(
        settings=Settings(),
        app=app,
        workspace=workspace,
        analysis_jobs=_FakeJobs(recorder),  # type: ignore[arg-type]
        tool_executor=executor,
        analysis_executor=GhidraToolExecutor(max_workers=1, name="ghidra-mcp-analysis"),
        control_executor=ControlToolExecutor(max_workers=1),
        storage_lock=_FakeLock(recorder),  # type: ignore[arg-type]
    )


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_shutdown_waits_for_in_flight_tool_calls_before_closing_programs(workers: int) -> None:
    recorder = Recorder()
    tool = _ProgramTool(recorder)
    mcp, executor, locks = _app(tool, workers=workers)
    close_entered = threading.Event()
    in_flight: dict[str, Any] = {}

    def transport() -> None:
        # 在独立事件循环里发起一个仍在 worker 上运行的调用，然后让传输层“退出”，
        # 就像客户端断开时还有工具调用没跑完。
        loop = asyncio.new_event_loop()
        try:
            task = loop.create_task(_call(mcp, "program-a", "read", hold=True))
            loop.run_until_complete(_wait_thread_event(tool.started_event("read")))
            task.cancel()
            loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        finally:
            loop.close()
        in_flight["cancelled"] = True

    service = _service(
        _FakeApp(transport), _FakeWorkspace(recorder, close_entered), executor, recorder
    )
    runner = threading.Thread(target=service.run)
    runner.start()
    try:
        assert tool.started_event("read").wait(DEADLINE)
        # 调用仍在 worker 上：关闭程序不能在此时开始。
        assert close_entered.wait(QUIET_WINDOW) is False, recorder.events
    finally:
        tool.release.set()
        runner.join(DEADLINE)
    assert not runner.is_alive()
    assert in_flight.get("cancelled") is True
    assert recorder.events == [
        "read-start",
        "jobs-shutdown",
        "read-end",
        "close_all",
        "storage-lock-released",
    ]
    assert not locks.is_held("program-a")


def test_shutdown_runs_close_all_on_a_tool_worker_thread() -> None:
    recorder = Recorder()
    executor = GhidraToolExecutor(max_workers=2, name="ghidra-mcp-tool")
    workspace = _FakeWorkspace(recorder)

    _service(_FakeApp(lambda: None), workspace, executor, recorder).run()

    assert workspace.threads and workspace.threads[0].startswith("ghidra-mcp-tool")
    assert recorder.events == ["jobs-shutdown", "close_all", "storage-lock-released"]


def test_shutdown_is_idempotent_and_runs_every_step_when_one_fails() -> None:
    recorder = Recorder()
    executor = GhidraToolExecutor(max_workers=1)

    class FailingJobs:
        def request_shutdown(self) -> None:
            recorder.add("jobs-shutdown")
            raise RuntimeError("journal unavailable")

    service = MCPService(
        settings=Settings(),
        app=_FakeApp(lambda: None),  # type: ignore[arg-type]
        workspace=_FakeWorkspace(recorder),  # type: ignore[arg-type]
        analysis_jobs=FailingJobs(),  # type: ignore[arg-type]
        tool_executor=executor,
        analysis_executor=GhidraToolExecutor(max_workers=1),
        control_executor=ControlToolExecutor(max_workers=1),
        storage_lock=_FakeLock(recorder),  # type: ignore[arg-type]
    )

    with pytest.raises(RuntimeError, match="journal unavailable"):
        service.shutdown()
    service.shutdown()

    assert recorder.events == ["jobs-shutdown", "close_all", "storage-lock-released"]


# ---------------------------------------------------------------- 2. 取消后的回合归属


def test_cancelled_call_keeps_the_turn_until_its_worker_finishes() -> None:
    """asyncio 取消不能停止 worker 上的调用，所以回合必须等调用真正结束才释放。"""

    recorder = Recorder()
    tool = _ProgramTool(recorder)
    mcp, executor, locks = _app(tool)

    async def exercise() -> None:
        first = asyncio.create_task(_call(mcp, "program-a", "write-1", hold=True))
        await _wait_thread_event(tool.started_event("write-1"))
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        second = asyncio.create_task(_call(mcp, "program-a", "write-2"))
        entered = await asyncio.to_thread(tool.started_event("write-2").wait, QUIET_WINDOW)
        assert entered is False, recorder.events
        tool.release.set()
        assert await second == "write-2"

    try:
        asyncio.run(exercise())
    finally:
        executor.shutdown()

    assert recorder.events == ["write-1-start", "write-1-end", "write-2-start", "write-2-end"]
    assert not locks.is_held("program-a")


def test_closed_executor_rejects_new_calls_and_releases_their_turn() -> None:
    from ghidra_mcp.server import ExecutorClosedError

    recorder = Recorder()
    mcp, executor, locks = _app(_ProgramTool(recorder))
    executor.shutdown()

    with pytest.raises(Exception) as raised:
        asyncio.run(_call(mcp, "program-a", "late"))

    assert isinstance(raised.value.__cause__ or raised.value, ExecutorClosedError) or (
        "服务正在关闭" in str(raised.value)
    )
    assert not locks.is_held("program-a")
    assert recorder.events == []


@pytest.mark.parametrize("workers", [2, 4])
@pytest.mark.parametrize("cancel_queued", [True, False])
def test_shutdown_lets_a_running_call_finish_and_drops_calls_queued_behind_it(
    workers: int, cancel_queued: bool
) -> None:
    """退出时仍在运行的调用必须先结束，之后才关闭程序；排在它后面的调用不再执行。"""

    recorder = Recorder()
    tool = _ProgramTool(recorder)
    mcp, executor, locks = _app(tool, workers=workers)
    close_entered = threading.Event()

    def transport() -> None:
        loop = asyncio.new_event_loop()
        try:
            running = loop.create_task(_call(mcp, "program-a", "export", hold=True))
            loop.run_until_complete(_wait_thread_event(tool.started_event("export")))
            queued = [loop.create_task(_call(mcp, "program-a", tag)) for tag in ("q1", "q2")]
            # 让排队的调用真正进入回合队列。
            loop.run_until_complete(asyncio.sleep(0.05))
            assert not any(task.done() for task in queued)
            running.cancel()
            loop.run_until_complete(asyncio.gather(running, return_exceptions=True))
            if cancel_queued:
                for task in queued:
                    task.cancel()
                loop.run_until_complete(asyncio.gather(*queued, return_exceptions=True))
            # cancel_queued=False 时排队的调用随事件循环一起被丢弃，从未被取消；
            # 回合移交到已关闭的事件循环时必须继续传给下一位，而不是卡住。
        finally:
            loop.close()

    service = _service(
        _FakeApp(transport), _FakeWorkspace(recorder, close_entered), executor, recorder
    )
    runner = threading.Thread(target=service.run)
    runner.start()
    try:
        assert tool.started_event("export").wait(DEADLINE)
        # 调用仍在 worker 上：关闭程序不能在此时开始。
        assert close_entered.wait(QUIET_WINDOW) is False, recorder.events
    finally:
        tool.release.set()
        runner.join(DEADLINE)
    assert not runner.is_alive()
    assert recorder.events == [
        "export-start",
        "jobs-shutdown",
        "export-end",
        "close_all",
        "storage-lock-released",
    ]
    assert not locks.is_held("program-a")


# ---------------------------------------------------------------- 3. 已关闭事件循环上的等待者


def test_waiter_abandoned_with_its_event_loop_passes_the_turn_on_once() -> None:
    """等待者的事件循环关闭后，回合由释放方转交下一位；协程被销毁时不得再释放一次。"""

    import gc
    import sys

    locks = ProgramLocks()
    unraisable: list[BaseException | None] = []
    previous_hook = sys.unraisablehook
    sys.unraisablehook = lambda record: unraisable.append(record.exc_value)
    try:
        abandoned_loop = asyncio.new_event_loop()
        abandoned_loop.set_exception_handler(lambda _loop, _context: None)
        try:
            abandoned_loop.run_until_complete(locks.acquire_async("p"))
            waiter = abandoned_loop.create_task(locks.acquire_async("p"))
            abandoned_loop.run_until_complete(asyncio.sleep(0))
            assert not waiter.done()
        finally:
            abandoned_loop.close()

        # 持有者结束：回合交给已经无法运行的等待者，由释放方继续转交，表项随之回收。
        locks.release("p")
        assert not locks.is_held("p")

        async def exercise() -> None:
            await locks.acquire_async("p")
            # 销毁被遗弃的等待者协程：它不能释放当前持有者的回合。
            nonlocal waiter
            del waiter
            gc.collect()
            second = asyncio.create_task(locks.acquire_async("p"))
            for _ in range(5):
                await asyncio.sleep(0)
            assert not second.done(), "被遗弃的等待者重复释放了回合，第二个调用被放行"
            locks.release("p")
            await second
            locks.release("p")

        asyncio.run(exercise())
        gc.collect()
    finally:
        sys.unraisablehook = previous_hook
    assert unraisable == []
    assert not locks.is_held("p")
