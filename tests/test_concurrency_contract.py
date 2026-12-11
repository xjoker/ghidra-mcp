"""按程序划分的并发：不同程序并行，同一程序串行，被分析的程序快速失败。"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
import time

import pytest

from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.concurrency import ProgramLocks, WeightedAnalysisSemaphore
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
        # 1. pending=True + resolve_objc=True -> still shared read lock (no write-lock convoy).
        parallel_barrier = threading.Barrier(2)
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400010"}),
            tool.run({"program_id": "p1", "address": "00400010"}),
        )
        assert probe.max_per_program["p1"] == 2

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

        # Unresolved address also stays on shared read lock (no write-lock convoy).
        probe.max_per_program["p1"] = 0
        parallel_barrier = threading.Barrier(2)
        await asyncio.gather(
            tool.run({"program_id": "p1", "address": "00400020"}),
            tool.run({"program_id": "p1", "address": "00400020"}),
        )
        assert probe.max_per_program["p1"] == 2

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


def test_phase_fair_rwlock_wakes_queued_readers_between_back_to_back_writers() -> None:
    async def run() -> list[str]:
        locks = ProgramLocks()
        order: list[str] = []
        w1_in = asyncio.Event()
        release_w1 = asyncio.Event()
        r_phase_in = asyncio.Event()
        release_r_phase = asyncio.Event()
        r_entered = 0

        async def first_writer() -> None:
            async with locks.hold_async("p1"):
                order.append("w1:start")
                w1_in.set()
                await release_w1.wait()
                order.append("w1:end")

        async def second_writer() -> None:
            async with locks.hold_async("p1"):
                order.append("w2:start")
                await asyncio.sleep(0.01)
                order.append("w2:end")

        async def queued_reader(name: str) -> None:
            nonlocal r_entered
            async with locks.hold_read_async("p1"):
                order.append(f"{name}:start")
                r_entered += 1
                if r_entered == 2:
                    r_phase_in.set()
                await release_r_phase.wait()
                order.append(f"{name}:end")

        async def late_reader() -> None:
            async with locks.hold_read_async("p1"):
                order.append("r3:start")

        t_w1 = asyncio.create_task(first_writer())
        await w1_in.wait()
        # w2 queues before r1/r2; phase-fairness must still grant r1/r2 a bounded read phase
        # as soon as w1 releases so back-to-back writers cannot starve readers.
        t_w2 = asyncio.create_task(second_writer())
        await asyncio.sleep(0.01)
        t_r1 = asyncio.create_task(queued_reader("r1"))
        t_r2 = asyncio.create_task(queued_reader("r2"))
        await asyncio.sleep(0.01)
        release_w1.set()

        await asyncio.wait_for(r_phase_in.wait(), 1.0)
        # A reader arriving during the bounded read phase while w2 is still queued must wait
        # until after w2 completes.
        t_r3 = asyncio.create_task(late_reader())
        await asyncio.sleep(0.01)
        release_r_phase.set()

        await asyncio.gather(t_w1, t_w2, t_r1, t_r2, t_r3)
        assert not locks.is_held("p1")
        return order

    order = asyncio.run(run())
    assert order[:2] == ["w1:start", "w1:end"]
    assert set(order[2:4]) == {"r1:start", "r2:start"}
    assert set(order[4:6]) == {"r1:end", "r2:end"}
    assert order[6:] == ["w2:start", "w2:end", "r3:start"]


def test_weighted_analysis_semaphore_weights_and_small_budget_clamp() -> None:
    mib = 1024 * 1024
    assert WeightedAnalysisSemaphore.weight_for_size(0) == 1
    assert WeightedAnalysisSemaphore.weight_for_size(19 * mib) == 1
    assert WeightedAnalysisSemaphore.weight_for_size(20 * mib) == 3
    assert WeightedAnalysisSemaphore.weight_for_size(79 * mib) == 3
    assert WeightedAnalysisSemaphore.weight_for_size(80 * mib) == 8
    assert WeightedAnalysisSemaphore.weight_for_size(179 * mib) == 8
    assert WeightedAnalysisSemaphore.weight_for_size(180 * mib) == 20
    assert WeightedAnalysisSemaphore.weight_for_size(382 * mib) == 20

    # Small machine budget (3): giant binary (weight=20) clamps to 3 (exclusive 1-slot, no deadlock).
    sem = WeightedAnalysisSemaphore(budget=3)
    giant_entered = threading.Event()
    release_giant = threading.Event()
    small_entered = threading.Event()

    def run_giant() -> None:
        with sem.acquire(WeightedAnalysisSemaphore.weight_for_size(382 * mib)) as effective:
            assert effective == 3
            assert sem.available == 0
            giant_entered.set()
            release_giant.wait(2.0)

    def run_small() -> None:
        with sem.acquire(1) as effective:
            assert effective == 1
            small_entered.set()

    t_giant = threading.Thread(target=run_giant)
    t_giant.start()
    assert giant_entered.wait(1.0)

    t_small = threading.Thread(target=run_small)
    t_small.start()
    time.sleep(0.05)
    assert not small_entered.is_set()

    release_giant.set()
    t_giant.join(timeout=2.0)
    t_small.join(timeout=2.0)
    assert small_entered.is_set()
    assert sem.available == 3


def test_analysis_job_manager_enforces_weighted_semaphore(tmp_path: Path) -> None:
    mib = 1024 * 1024

    class SizedWorkspace(PerProgramWorkspace):
        def __init__(self, sizes: dict[str, int]) -> None:
            super().__init__(tuple(sizes))
            self._sizes = sizes

        def binary_size_bytes(self, program_id: str) -> int | None:
            return self._sizes.get(program_id)

    workspace = SizedWorkspace({"giant": 300 * mib, "small": 5 * mib})
    sem = WeightedAnalysisSemaphore(budget=3)
    manager = AnalysisJobManager(
        AnalysisJobJournal(tmp_path / "weighted.sqlite3"),
        workspace,
        weight_semaphore=sem,
    )
    pool = GhidraToolExecutor(max_workers=2, name="weighted-analysis-test")
    try:
        j_giant = manager.create_and_submit("giant", lambda j: pool.submit(manager.run, j))
        assert workspace.started["giant"].wait(2.0)
        j_small = manager.create_and_submit("small", lambda j: pool.submit(manager.run, j))
        time.sleep(0.08)
        # Giant binary clamped to full budget=3: small job stays queued until giant finishes.
        assert not workspace.started["small"].is_set()
        assert manager.get(str(j_small["analysis_job_id"]))["status"] == "queued"

        workspace.release["giant"].set()
        assert workspace.started["small"].wait(2.0)
        workspace.release["small"].set()
    finally:
        for ev in workspace.release.values():
            ev.set()
        pool.shutdown()

    assert manager.get(str(j_giant["analysis_job_id"]))["status"] == "completed"
    assert manager.get(str(j_small["analysis_job_id"]))["status"] == "completed"
    assert sem.available == 3


def test_mvcc_bypass_read_does_not_block_on_busy_program_lock_writer(transfer) -> None:
    writer_in = threading.Event()
    release_writer = threading.Event()

    def slow_write(program_id: str) -> str:
        writer_in.set()
        release_writer.wait(2.0)
        return f"wrote:{program_id}"

    def symbols_list(program_id: str) -> list[str]:
        return [f"sym:{program_id}"]

    symbols_list._can_bypass_program_busy = lambda args: args.get("program_id") == "p1"  # type: ignore[attr-defined]

    registry = ToolRegistry()
    registry.register(ToolDefinition("slow_write", DESCRIPTION, slow_write))
    registry.register(ToolDefinition("symbols_list", DESCRIPTION, symbols_list))
    executor = GhidraToolExecutor(max_workers=2)
    locks = ProgramLocks()
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        program_locks=locks,
    )
    write_tool = app._tool_manager._tools["slow_write"]
    read_tool = app._tool_manager._tools["symbols_list"]

    async def exercise() -> None:
        w_task = asyncio.create_task(write_tool.run({"program_id": "p1"}))
        await asyncio.to_thread(writer_in.wait, 2.0)
        assert locks.is_held("p1")
        # Ready SQLite domain bypasses the busy ProgramLocks writer immediately.
        started = time.monotonic()
        assert await asyncio.wait_for(read_tool.run({"program_id": "p1"}), 0.5) == ["sym:p1"]
        assert time.monotonic() - started < 0.5
        release_writer.set()
        assert await asyncio.wait_for(w_task, 2.0) == "wrote:p1"

    try:
        asyncio.run(exercise())
    finally:
        release_writer.set()
        executor.shutdown()


def test_program_locks_sync_timeout_withdraws_cleanly_and_wakes_queued_readers() -> None:
    locks = ProgramLocks()
    r1_in = threading.Event()
    release_r1 = threading.Event()
    r2_in = threading.Event()

    def _first_reader() -> None:
        with locks.hold_read("p"):
            r1_in.set()
            release_r1.wait(2.0)

    def _second_reader() -> None:
        with locks.hold_read("p"):
            r2_in.set()

    t_r1 = threading.Thread(target=_first_reader)
    t_r1.start()
    assert r1_in.wait(1.0)

    # Queue a writer that will time out, plus a reader behind it.
    writer_timed_out = threading.Event()

    def _timeout_writer() -> None:
        with pytest.raises(TimeoutError):
            with locks.hold("p", timeout=0.05):
                pass
        writer_timed_out.set()

    t_w = threading.Thread(target=_timeout_writer)
    t_w.start()
    time.sleep(0.01)

    t_r2 = threading.Thread(target=_second_reader)
    t_r2.start()
    assert writer_timed_out.wait(1.0)
    # Once the queued writer withdraws on timeout, the waiting reader enters immediately
    # even before r1 releases.
    assert r2_in.wait(1.0)
    release_r1.set()
    t_r1.join(timeout=2.0)
    t_w.join(timeout=2.0)
    t_r2.join(timeout=2.0)
    assert not locks.is_held("p")

    # Also verify hold_read times out cleanly when a writer holds the lock.
    with locks.hold("p"):
        with pytest.raises(TimeoutError):
            with locks.hold_read("p", timeout=0.02):
                pass
    assert not locks.is_held("p")


@pytest.mark.parametrize("is_read", [False, True])
def test_program_locks_timeout_grant_race_never_leaks_lock(
    monkeypatch: pytest.MonkeyPatch, is_read: bool
) -> None:
    import ghidra_mcp.concurrency as concurrency_mod

    locks = ProgramLocks()
    real_event_cls = threading.Event
    holder_entered = threading.Event()
    allow_holder_release = threading.Event()
    holder_released = threading.Event()
    next_waiter_entered = threading.Event()

    # Holder holds exclusive write lock so the racing waiter (read or write) must queue.
    def _holder() -> None:
        with locks.hold("p"):
            holder_entered.set()
            allow_holder_release.wait(2.0)
        holder_released.set()

    t_holder = threading.Thread(target=_holder)
    t_holder.start()
    assert holder_entered.wait(1.0)

    class _RacingEvent(real_event_cls):
        def wait(self, timeout: float | None = None) -> bool:
            if timeout is not None:
                # Trigger holder release so ownership is granted right as wait() returns False.
                allow_holder_release.set()
                holder_released.wait(2.0)
                return False
            return super().wait(timeout)

    monkeypatch.setattr(concurrency_mod, "Event", _RacingEvent)

    # Queue a real waiter behind the racing waiter to prove ownership transfers cleanly.
    def _next_waiter() -> None:
        # Use real Event for the next waiter.
        with locks.hold("p"):
            next_waiter_entered.set()

    racing_done = threading.Event()

    def _racing_waiter() -> None:
        with pytest.raises(TimeoutError):
            ctx = locks.hold_read("p", timeout=0.05) if is_read else locks.hold("p", timeout=0.05)
            with ctx:
                raise AssertionError("timed-out waiter must not enter critical section")
        racing_done.set()

    t_race = threading.Thread(target=_racing_waiter)
    t_race.start()
    assert racing_done.wait(2.0)

    monkeypatch.setattr(concurrency_mod, "Event", real_event_cls)
    t_next = threading.Thread(target=_next_waiter)
    t_next.start()
    assert next_waiter_entered.wait(2.0)

    t_holder.join(timeout=2.0)
    t_race.join(timeout=2.0)
    t_next.join(timeout=2.0)
    assert not locks.is_held("p")


def test_program_locks_timeout_stress_never_leaks() -> None:
    locks = ProgramLocks()

    def _hammer(idx: int) -> None:
        for step in range(40):
            try:
                if (idx + step) % 2 == 0:
                    with locks.hold("p", timeout=0.001):
                        time.sleep(0.0005)
                else:
                    with locks.hold_read("p", timeout=0.001):
                        time.sleep(0.0005)
            except TimeoutError:
                pass

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_hammer, range(8)))

    assert not locks.is_held("p")


def test_program_locks_is_write_held_distinguishes_read_write_and_waiting_writer() -> None:
    locks = ProgramLocks()
    assert not locks.is_held("p")
    assert not locks.is_write_held("p")

    with locks.hold_read("p"):
        assert locks.is_held("p")
        assert not locks.is_write_held("p")

        writer_entered = threading.Event()
        writer_release = threading.Event()

        def _writer() -> None:
            with locks.hold("p"):
                writer_entered.set()
                writer_release.wait(2.0)

        t = threading.Thread(target=_writer)
        t.start()
        deadline = time.monotonic() + 2.0
        while not locks.is_write_held("p") and time.monotonic() < deadline:
            time.sleep(0.005)
        assert locks.is_write_held("p")
        assert not writer_entered.is_set()

    assert writer_entered.wait(2.0)
    assert locks.is_held("p")
    assert locks.is_write_held("p")
    writer_release.set()
    t.join(timeout=2.0)
    assert not locks.is_held("p")
    assert not locks.is_write_held("p")


def test_mvcc_bypass_routes_to_main_executor_under_read_lock_and_control_under_write_lock() -> None:
    import asyncio
    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.server import InternalToolRunner, _async_handler

    class RecordingExecutor:
        def __init__(self, label: str) -> None:
            self.label = label
            self.calls: list[str] = []

        async def run(self, fn: object, *args: object, **kwargs: object) -> object:
            self.calls.append(self.label)
            assert callable(fn)
            return fn(*args, **kwargs)

    def read_snapshot(program_id: str) -> dict[str, str]:
        return {"program_id": program_id}

    read_snapshot._can_bypass_program_busy = lambda _args: True  # type: ignore[attr-defined]
    tool = ToolDefinition(
        name="snapshot_read",
        description="输入输出与副作用：只读快照测试。何时使用：测试 MVCC 绕过路由。",
        handler=read_snapshot,
        scope="program",
    )

    locks = ProgramLocks()
    main_exec = RecordingExecutor("main")
    ctrl_exec = RecordingExecutor("control")

    wrapped = _async_handler(
        tool,
        main_exec,  # type: ignore[arg-type]
        ctrl_exec,  # type: ignore[arg-type]
        locks,
        program_guard=None,
    )

    registry = ToolRegistry()
    registry.register(tool)
    runner = InternalToolRunner(
        registry,
        executor=main_exec,  # type: ignore[arg-type]
        control_executor=ctrl_exec,  # type: ignore[arg-type]
        program_locks=locks,
    )

    async def _exercise() -> None:
        # Shared read lock held -> MUST stay on main executor, NOT control executor.
        with locks.hold_read("p1"):
            assert await wrapped(program_id="p1") == {"program_id": "p1"}
            assert await runner.run_async("snapshot_read", {"program_id": "p1"}) == {
                "program_id": "p1"
            }
        assert len(main_exec.calls) == 2
        assert len(ctrl_exec.calls) == 0

        # Exclusive write lock held -> MUST route to control executor.
        with locks.hold("p1"):
            assert await wrapped(program_id="p1") == {"program_id": "p1"}
            assert await runner.run_async("snapshot_read", {"program_id": "p1"}) == {
                "program_id": "p1"
            }
        assert len(main_exec.calls) == 2
        assert len(ctrl_exec.calls) == 2

    asyncio.run(_exercise())


def test_control_executor_and_circuit_breaker_adaptive_worker_scaling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    import ghidra_mcp.server as server_mod

    assert server_mod._default_control_workers(4) == (8, 4)
    assert server_mod._default_control_workers(32) == (16, 8)
    assert server_mod._default_control_workers(64) == (24, 12)
    assert server_mod._default_control_workers(128) == (24, 12)

    assert server_mod._default_enricher_workers(4) == 4
    assert server_mod._default_enricher_workers(24) == 12
    assert server_mod._default_enricher_workers(64) == 16

    monkeypatch.setattr(
        server_mod,
        "current_hardware_profile",
        lambda: SimpleNamespace(effective_cpus=32),
    )
    ctrl_auto = server_mod.ControlToolExecutor()
    breaker_auto = server_mod.PostUnlockCircuitBreaker()
    try:
        assert ctrl_auto.max_workers == 16
        assert ctrl_auto.fast_workers == 8
        assert breaker_auto.max_workers == 16
    finally:
        ctrl_auto.shutdown()
        breaker_auto.shutdown()

    ctrl_explicit = server_mod.ControlToolExecutor(max_workers=3, fast_workers=2)
    breaker_explicit = server_mod.PostUnlockCircuitBreaker(max_workers=2)
    try:
        assert ctrl_explicit.max_workers == 3
        assert ctrl_explicit.fast_workers == 2
        assert breaker_explicit.max_workers == 2
    finally:
        ctrl_explicit.shutdown()
        breaker_explicit.shutdown()


def test_run_holding_turn_runs_requires_write_lock_inline_without_executor_hop() -> None:
    import asyncio
    from concurrent.futures import Future
    from ghidra_mcp.registry import ToolDefinition
    from ghidra_mcp.server import _run_holding_turn

    class SpyExecutor:
        def __init__(self) -> None:
            self.run_calls = 0

        async def run(self, fn: object, *args: object, **kwargs: object) -> object:
            self.run_calls += 1
            raise AssertionError("_requires_write_lock must run inline without executor.run hop")

        def submit(self, fn: object, *args: object, **kwargs: object) -> Future[object]:
            fut: Future[object] = Future()
            assert callable(fn)
            fut.set_result(fn(*args, **kwargs))
            return fut

    checker_threads: list[int] = []
    need_write = False

    def decompile_like(program_id: str) -> str:
        return f"ok:{program_id}"

    def _checker(bound: dict[str, object]) -> bool:
        checker_threads.append(threading.get_ident())
        return need_write

    decompile_like._requires_write_lock = _checker  # type: ignore[attr-defined]
    tool = ToolDefinition(
        name="decompile_function",
        description="输入输出与副作用：只读反编译测试。何时使用：测试内联写锁判定。",
        handler=decompile_like,
        scope="program",
    )

    locks = ProgramLocks()
    executor = SpyExecutor()
    caller_tid = threading.get_ident()

    async def _exercise() -> None:
        nonlocal need_write
        need_write = False
        res, mode, _, _ = await _run_holding_turn(
            executor,  # type: ignore[arg-type]
            locks,
            "p1",
            None,
            tool,
            (),
            {"program_id": "p1"},
        )
        assert res == "ok:p1"
        assert mode == "read"

        need_write = True
        res2, mode2, _, _ = await _run_holding_turn(
            executor,  # type: ignore[arg-type]
            locks,
            "p1",
            None,
            tool,
            (),
            {"program_id": "p1"},
        )
        assert res2 == "ok:p1"
        assert mode2 == "write"

    asyncio.run(_exercise())
    assert executor.run_calls == 0
    assert checker_threads == [caller_tid, caller_tid]
    assert not locks.is_held("p1")


