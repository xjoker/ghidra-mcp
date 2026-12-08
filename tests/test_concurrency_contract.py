"""按程序划分的并发：不同程序并行，同一程序串行，被分析的程序快速失败。"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
import time

import pytest

from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app

DESCRIPTION = """测试工具。

输入输出与副作用：回显；只读。

何时使用：并发契约测试。
"""


class Probe:
    """记录每个程序同时在跑的调用数与全局同时在跑的调用数。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.per_program: dict[str, int] = {}
        self.max_per_program: dict[str, int] = {}
        self.total = 0
        self.max_total = 0

    def enter(self, program_id: str) -> None:
        with self._lock:
            self.per_program[program_id] = self.per_program.get(program_id, 0) + 1
            self.max_per_program[program_id] = max(
                self.max_per_program.get(program_id, 0), self.per_program[program_id]
            )
            self.total += 1
            self.max_total = max(self.max_total, self.total)

    def leave(self, program_id: str) -> None:
        with self._lock:
            self.per_program[program_id] -= 1
            self.total -= 1


def _app(transfer, handler, *, workers=4, locks=None, guard=None):
    registry = ToolRegistry()
    registry.register(ToolDefinition("work", DESCRIPTION, handler))
    executor = GhidraToolExecutor(max_workers=workers)
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        program_locks=locks,
        program_guard=guard,
    )
    return app._tool_manager._tools["work"], executor


def test_tool_scope_is_inferred_from_program_id_and_validated() -> None:
    from ghidra_mcp.registry import RegistryError

    assert ToolDefinition("a", DESCRIPTION, lambda program_id: 1).scope == "program"
    assert ToolDefinition("b", DESCRIPTION, lambda: 1).scope == "workspace"
    with pytest.raises(RegistryError):
        ToolDefinition("c", DESCRIPTION, lambda: 1, scope="program")
    with pytest.raises(RegistryError):
        ToolDefinition("d", DESCRIPTION, lambda program_id: 1, scope="global")


def test_different_programs_run_in_parallel_and_the_same_program_is_serialized(transfer) -> None:
    probe = Probe()
    both_started = threading.Barrier(2, timeout=2)

    def handler(program_id: str, rendezvous: bool = False) -> str:
        probe.enter(program_id)
        try:
            if rendezvous:
                both_started.wait()  # 只有两个程序真的同时在跑才能通过
            time.sleep(0.05)
            return program_id
        finally:
            probe.leave(program_id)

    tool, executor = _app(transfer, handler)

    async def exercise() -> None:
        parallel = await asyncio.gather(
            tool.run({"program_id": "a", "rendezvous": True}),
            tool.run({"program_id": "b", "rendezvous": True}),
        )
        assert sorted(parallel) == ["a", "b"]
        await asyncio.gather(*(tool.run({"program_id": "a"}) for _ in range(6)))

    try:
        asyncio.run(exercise())
    finally:
        executor.shutdown()

    assert probe.max_per_program == {"a": 1, "b": 1}
    assert probe.max_total == 2


def test_calls_queued_on_one_program_do_not_starve_other_programs(transfer) -> None:
    release = threading.Event()
    started: list[str] = []

    def handler(program_id: str) -> str:
        started.append(program_id)
        if program_id == "slow":
            release.wait(5)
        return program_id

    tool, executor = _app(transfer, handler, workers=2)

    async def exercise() -> None:
        slow = [asyncio.create_task(tool.run({"program_id": "slow"})) for _ in range(6)]
        await asyncio.sleep(0.05)
        # 6 个调用排队在 slow 上，工作线程池只有 2 个线程：排队不占线程，other 仍然立刻完成。
        assert await asyncio.wait_for(tool.run({"program_id": "other"}), 1) == "other"
        release.set()
        await asyncio.gather(*slow)

    try:
        asyncio.run(exercise())
    finally:
        release.set()
        executor.shutdown()

    assert started.count("slow") == 6


def test_cancelled_waiter_hands_the_turn_to_the_next_caller() -> None:
    locks = ProgramLocks()

    async def exercise() -> None:
        async with locks.hold_async("p"):
            waiting = asyncio.create_task(_hold_briefly(locks))
            behind = asyncio.create_task(_hold_briefly(locks))
            await asyncio.sleep(0.02)
            waiting.cancel()
        assert await asyncio.wait_for(behind, 1) == "p"
        with pytest.raises(asyncio.CancelledError):
            await waiting

    asyncio.run(exercise())
    assert not locks.is_held("p")


async def _hold_briefly(locks: ProgramLocks) -> str:
    async with locks.hold_async("p"):
        return "p"


def test_thread_and_async_waiters_share_one_fifo_turn_per_program() -> None:
    locks = ProgramLocks()
    order: list[str] = []
    holding = threading.Event()
    release = threading.Event()

    def analysis_thread() -> None:
        with locks.hold("p"):
            holding.set()
            release.wait(2)
            order.append("analysis")

    thread = threading.Thread(target=analysis_thread)
    thread.start()
    assert holding.wait(1)

    async def tool_call() -> None:
        async with locks.hold_async("p"):
            order.append("tool")

    async def exercise() -> None:
        task = asyncio.create_task(tool_call())
        await asyncio.sleep(0.02)
        assert not task.done()
        release.set()
        await asyncio.wait_for(task, 1)

    asyncio.run(exercise())
    thread.join()
    assert order == ["analysis", "tool"]
    assert not locks.is_held("p")


class PerProgramWorkspace:
    """每个程序一个假程序；分析按 program_id 单独阻塞。"""

    def __init__(self, ids: tuple[str, ...]) -> None:
        self.ids = set(ids)
        self.started = {i: threading.Event() for i in ids}
        self.release = {i: threading.Event() for i in ids}
        self.runtime = self
        self.saved: list[str] = []

    def contains(self, program_id: str) -> bool:
        return program_id in self.ids

    def get(self, program_id: str):
        program = _Program(program_id)
        return type("API", (), {"getCurrentProgram": lambda self_: program})()

    def save(self, program_id: str) -> None:
        self.saved.append(program_id)

    def analyze(self, program, *, publish_monitor, cancel_requested, plan=None) -> str:
        self.started[program.id].set()
        self.release[program.id].wait(5)
        return ""


class _Program:
    def __init__(self, program_id: str) -> None:
        self.id = program_id
        self.undo_name = None

    def startTransaction(self, _description: str) -> int:
        return 1

    def endTransaction(self, _id: int, commit: bool) -> None:
        pass

    def canUndo(self) -> bool:
        return False


def _jobs(tmp_path: Path, ids: tuple[str, ...], workers: int):
    workspace = PerProgramWorkspace(ids)
    manager = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs.sqlite3"), workspace)
    pool = GhidraToolExecutor(max_workers=workers, name="analysis-test")
    return workspace, manager, pool


def test_analysis_pool_runs_jobs_in_parallel_and_queues_the_rest(tmp_path: Path) -> None:
    workspace, manager, pool = _jobs(tmp_path, ("a", "b", "c"), workers=2)
    try:
        jobs = {
            i: manager.create_and_submit(i, lambda job, p=pool: p.submit(manager.run, job))
            for i in "abc"
        }
        assert workspace.started["a"].wait(2) and workspace.started["b"].wait(2)
        statuses = {
            i: manager.status(str(job["analysis_job_id"]))["status"] for i, job in jobs.items()
        }
        assert statuses == {"a": "running", "b": "running", "c": "queued"}
        assert not workspace.started["c"].is_set()
        workspace.release["a"].set()
        assert workspace.started["c"].wait(2)  # 空出线程后排队的任务开始
        for event in workspace.release.values():
            event.set()
    finally:
        for event in workspace.release.values():
            event.set()
        pool.shutdown()
    assert {manager.get(str(j["analysis_job_id"]))["status"] for j in jobs.values()} == {
        "completed"
    }


def test_analysis_blocks_only_its_own_program_while_another_program_decompiles(
    tmp_path: Path, transfer
) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    workspace, manager, pool = _jobs(tmp_path, ("a", "b"), workers=2)
    tool, executor = _app(
        transfer,
        lambda program_id: f"decompiled {program_id}",
        locks=manager.program_locks,
        guard=manager.ensure_idle,
    )
    job = manager.create_and_submit("a", lambda j: pool.submit(manager.run, j))
    assert workspace.started["a"].wait(2)

    async def exercise() -> None:
        started = time.monotonic()
        assert await tool.run({"program_id": "b"}) == "decompiled b"
        assert time.monotonic() - started < 0.5
        with pytest.raises(
            ToolError, match=f"program_busy.*{job['analysis_job_id']}.*analysis_cancel"
        ):
            await tool.run({"program_id": "a"})

    try:
        asyncio.run(exercise())
    finally:
        workspace.release["a"].set()
        pool.shutdown()
        executor.shutdown()
    assert manager.get(str(job["analysis_job_id"]))["status"] == "completed"


def test_analysis_waits_for_an_in_flight_tool_on_its_program(tmp_path: Path, transfer) -> None:
    workspace, manager, pool = _jobs(tmp_path, ("a",), workers=1)
    inside = threading.Event()
    leave = threading.Event()

    def handler(program_id: str) -> str:
        inside.set()
        leave.wait(2)
        return program_id

    tool, executor = _app(transfer, handler, locks=manager.program_locks, guard=manager.ensure_idle)

    async def exercise() -> None:
        call = asyncio.create_task(tool.run({"program_id": "a"}))
        await asyncio.to_thread(inside.wait, 2)
        job = manager.create_and_submit("a", lambda j: pool.submit(manager.run, j))
        await asyncio.sleep(0.1)
        # 工具还在跑：分析排队等它，而不是同时触碰程序。
        assert not workspace.started["a"].is_set()
        assert manager.get(str(job["analysis_job_id"]))["status"] == "queued"
        leave.set()
        await call
        assert await asyncio.to_thread(workspace.started["a"].wait, 2)
        workspace.release["a"].set()

    try:
        asyncio.run(exercise())
    finally:
        leave.set()
        workspace.release["a"].set()
        pool.shutdown()
        executor.shutdown()


def test_many_threads_on_many_programs_never_overlap_within_a_program() -> None:
    locks = ProgramLocks()
    probe = Probe()

    def work(index: int) -> None:
        program = f"p{index % 3}"
        with locks.hold(program):
            probe.enter(program)
            time.sleep(0.002)
            probe.leave(program)

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(work, range(120)))

    assert set(probe.max_per_program.values()) == {1}
    assert probe.max_total >= 2
    assert not any(locks.is_held(f"p{i}") for i in range(3))


def test_read_only_tools_run_in_parallel_on_same_program_while_writes_stay_exclusive() -> None:
    from threading import Barrier, Thread

    locks = ProgramLocks()
    read_barrier = Barrier(3)
    events: list[str] = []

    def reader(label: str) -> None:
        with locks.hold_read("p1"):
            read_barrier.wait(timeout=2)
            events.append(f"read:{label}")

    threads = [Thread(target=reader, args=(str(i),)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3)
        assert not t.is_alive()

    assert len(events) == 3
    assert not locks.is_held("p1")


def test_fair_rwlock_queues_writer_and_blocks_later_readers_until_write_completes() -> None:
    async def run() -> list[str]:
        locks = ProgramLocks()
        order: list[str] = []
        r1_in = asyncio.Event()
        release_r1 = asyncio.Event()

        async def first_reader() -> None:
            async with locks.hold_read_async("p1"):
                order.append("r1:start")
                r1_in.set()
                await release_r1.wait()
                order.append("r1:end")

        async def writer() -> None:
            await r1_in.wait()
            async with locks.hold_async("p1"):
                order.append("w:start")
                await asyncio.sleep(0.01)
                order.append("w:end")

        async def later_reader(name: str) -> None:
            async with locks.hold_read_async("p1"):
                order.append(f"{name}:start")

        t_r1 = asyncio.create_task(first_reader())
        await r1_in.wait()
        t_w = asyncio.create_task(writer())
        await asyncio.sleep(0.01)
        t_r2 = asyncio.create_task(later_reader("r2"))
        t_r3 = asyncio.create_task(later_reader("r3"))
        await asyncio.sleep(0.01)
        release_r1.set()
        await asyncio.gather(t_r1, t_w, t_r2, t_r3)
        assert not locks.is_held("p1")
        return order

    order = asyncio.run(run())
    assert order[:4] == ["r1:start", "r1:end", "w:start", "w:end"]
    assert set(order[4:]) == {"r2:start", "r3:start"}


def test_decompile_function_uses_write_lock_only_when_objc_resolve_is_needed(
    transfer, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.tools import analysis

    probe = Probe()
    parallel_barrier: threading.Barrier | None = None

    class FakeFunction:
        def getName(self) -> str:
            return "f"

        def getEntryPoint(self) -> str:
            return "00400010"

    class FakeAPI:
        def getCurrentProgram(self) -> object:
            return object()

        def toAddr(self, address: str) -> str:
            return address

        def getFunctionContaining(self, _addr: str) -> FakeFunction:
            return FakeFunction()

    class FakeWorkspace:
        def __init__(self) -> None:
            self.pending = True
            self.resolved_addrs: set[str] = set()

        def get(self, _program_id: str) -> FakeAPI:
            return FakeAPI()

        def needs_objc_resolve(self, _program_id: str, address: str | None = None) -> bool:
            if not self.pending:
                return False
            if address is not None and address in self.resolved_addrs:
                return False
            return True

        def resolve_objc_messages(
            self, _program_id: str, _function: object, *, timeout_seconds: int
        ) -> bool:
            return False

    class FakeDecompiledFunction:
        def getC(self) -> str:
            return "void f(void) {}"

    class FakeResults:
        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> FakeDecompiledFunction:
            return FakeDecompiledFunction()

    class ProbeDecompiler:
        def openProgram(self, _program: object) -> bool:
            return True

        def decompileFunction(
            self, _function: object, _timeout: int, _monitor: object
        ) -> FakeResults:
            probe.enter("p1")
            try:
                if parallel_barrier is not None:
                    parallel_barrier.wait(timeout=2)
                else:
                    time.sleep(0.05)
                return FakeResults()
            finally:
                probe.leave("p1")

        def getLastMessage(self) -> str:
            return ""

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis, "_new_decompiler", ProbeDecompiler)
    workspace = FakeWorkspace()
    registry = ToolRegistry()
    analysis.register_analysis_tools(registry, workspace)
    executor = GhidraToolExecutor(max_workers=4)
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
    )
    tool = app._tool_manager._tools["decompile_function"]

    async def exercise() -> None:
        nonlocal parallel_barrier
        # 1. pending=True + resolve_objc=True -> exclusive write lock (never overlaps).
        parallel_barrier = None
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400010"}),
            tool.run({"program_id": "p1", "address": "00400010"}),
        )
        assert probe.max_per_program["p1"] == 1

        # 2. pending=True + resolve_objc=False -> shared read lock (runs in parallel).
        parallel_barrier = threading.Barrier(2)
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400010", "resolve_objc": False}),
            tool.run({"program_id": "p1", "address": "00400010", "resolve_objc": False}),
        )
        assert probe.max_per_program["p1"] == 2

        # 3. Per-function resolved address runs in parallel under read lock while unresolved stays exclusive.
        workspace.resolved_addrs.add("00400010")
        parallel_barrier = threading.Barrier(2)
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400010"}),
            tool.run({"program_id": "p1", "address": "00400010"}),
        )
        assert probe.max_per_program["p1"] == 2

        # Unresolved address still takes exclusive write lock.
        probe.max_per_program["p1"] = 0
        parallel_barrier = None
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400020"}),
            tool.run({"program_id": "p1", "address": "00400020"}),
        )
        assert probe.max_per_program["p1"] == 1

        # 4. Once resolved / circuit-broken (pending=False) -> default resolve_objc=True runs in parallel.
        workspace.pending = False
        parallel_barrier = threading.Barrier(2)
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400020"}),
            tool.run({"program_id": "p1", "address": "00400020"}),
        )
        assert probe.max_per_program["p1"] == 2

    try:
        asyncio.run(exercise())
    finally:
        executor.shutdown()
