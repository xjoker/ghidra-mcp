"""Ghidra 通道的并发所有权规则，全部集中在这里。

共享状态与归属：

- 每个已打开程序（program_id）拥有独立的 Ghidra 项目与 Program 对象。对它的任何访问——
  程序级工具调用、分析任务——必须先持有该程序的“回合”（``ProgramLocks``）。不同程序的回合互不
  影响，所以不同程序的工具与分析可以并行。
- 工作区表（``ProgramWorkspace`` 的会话表、``AnalysisJobManager`` 的任务内存状态）各自用一把
  短临界区互斥锁保护；持有它们时绝不调用 Ghidra、绝不等待程序回合。
- 加锁次序固定为：程序回合 → 管理器/工作区互斥锁。任何代码最多同时持有一个程序回合。
- 等待回合的调用方不占用线程：异步工具在事件循环里排队，分析任务线程阻塞在自己的线程里；
  回合按 FIFO 直接移交，不存在插队。
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from threading import Event, Lock


class _Slot:
    """一个程序的相位公平读写回合状态；仅在被持有或有等待者时存在于表中。"""

    __slots__ = ("readers", "writer", "read_waiters", "write_waiters")

    def __init__(self, *, readers: int = 0, writer: bool = False) -> None:
        self.readers = readers
        self.writer = writer
        # 分离读/写等待队列实现相位公平（Phase-Fair RWLock）：
        # 写者释放时优先批量唤醒当前排队的读者形成有界读相位；
        # 读相位结束时优先唤醒下一位写者，读写双向零饥饿。
        self.read_waiters: deque[Callable[[], None]] = deque()
        self.write_waiters: deque[Callable[[], None]] = deque()


class ProgramLocks:
    """按 program_id 划分的相位公平读写锁，同时服务线程与 asyncio 等待者。

    - 多个只读工具（``acquire_read_async`` / ``hold_read``）在同一程序上可真正并行；
    - 写工具、关闭、分析任务（``acquire_async`` / ``hold``）独占程序回合；
    - 一旦有写者排队，新到的读者进入下一读相位队列，防止写饥饿；
    - 写者释放时优先批量唤醒当前排队的读者，防止背靠背写者造成读饥饿。
    """

    def __init__(self) -> None:
        self._mutex = Lock()
        self._slots: dict[str, _Slot] = {}

    def _try_acquire(self, program_id: str, waiter: Callable[[], None]) -> bool:
        """独占写锁：空闲则立即占有并返回 True；否则登记写等待者并返回 False。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot(writer=True)
                return True
            slot.write_waiters.append(waiter)
            return False

    def _try_acquire_read(self, program_id: str, waiter: Callable[[], None]) -> bool:
        """共享读锁：空闲或仅有活跃读者且无排队写者时立即进入并返回 True。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot(readers=1)
                return True
            if not slot.writer and not slot.write_waiters:
                slot.readers += 1
                return True
            slot.read_waiters.append(waiter)
            return False

    def _dispatch_after_write_locked(
        self, program_id: str, slot: _Slot
    ) -> list[Callable[[], None]]:
        """写相位结束：优先唤醒当前已排队的全部读者（有界读相位），无读者再唤醒下一位写者。"""

        if slot.read_waiters:
            wakes = list(slot.read_waiters)
            slot.read_waiters.clear()
            slot.readers += len(wakes)
            return wakes
        if slot.write_waiters:
            slot.writer = True
            return [slot.write_waiters.popleft()]
        del self._slots[program_id]
        return []

    def _dispatch_after_read_locked(
        self, program_id: str, slot: _Slot
    ) -> list[Callable[[], None]]:
        """读相位结束：优先唤醒一位排队写者，无写者再唤醒排队读者。"""

        if slot.write_waiters:
            slot.writer = True
            return [slot.write_waiters.popleft()]
        if slot.read_waiters:
            wakes = list(slot.read_waiters)
            slot.read_waiters.clear()
            slot.readers += len(wakes)
            return wakes
        del self._slots[program_id]
        return []

    def release(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.writer = False
            wakes = self._dispatch_after_write_locked(program_id, slot)
        for wake in wakes:
            wake()

    def release_read(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.readers -= 1
            if slot.readers > 0:
                return
            wakes = self._dispatch_after_read_locked(program_id, slot)
        for wake in wakes:
            wake()

    def is_held(self, program_id: str) -> bool:
        with self._mutex:
            return program_id in self._slots

    def is_write_held(self, program_id: str) -> bool:
        """仅当存在活跃写者或排队写者时返回 True；纯共享读锁活跃时返回 False。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            return slot is not None and (slot.writer or bool(slot.write_waiters))

    def _acquire_sync(
        self,
        program_id: str,
        *,
        is_read: bool,
        timeout: float | None = None,
    ) -> None:
        arrived = Event()
        waiter = arrived.set
        acquired = (
            self._try_acquire_read(program_id, waiter)
            if is_read
            else self._try_acquire(program_id, waiter)
        )
        if acquired:
            return
        if timeout is None:
            arrived.wait()
            return
        if arrived.wait(timeout):
            return
        granted = False
        wakes: list[Callable[[], None]] = []
        with self._mutex:
            slot = self._slots.get(program_id)
            queue = (
                None
                if slot is None
                else (slot.read_waiters if is_read else slot.write_waiters)
            )
            if queue is not None and waiter in queue:
                queue.remove(waiter)
                if (
                    not is_read
                    and slot is not None
                    and not slot.writer
                    and not slot.write_waiters
                    and slot.read_waiters
                ):
                    wakes = list(slot.read_waiters)
                    slot.read_waiters.clear()
                    slot.readers += len(wakes)
            else:
                # 释放者已在超时瞬间把回合移交给本等待者：必须立刻释放转交下一位，绝不泄漏。
                granted = True
        for wake in wakes:
            wake()
        if granted:
            if is_read:
                self.release_read(program_id)
            else:
                self.release(program_id)
        raise TimeoutError(
            f"Timed out waiting for {'read' if is_read else 'write'} lock on program {program_id!r}"
        )

    @contextmanager
    def hold(self, program_id: str, timeout: float | None = None) -> Iterator[None]:
        """线程侧获取独占写回合；回合由释放者直接移交，醒来即拥有。"""

        self._acquire_sync(program_id, is_read=False, timeout=timeout)
        try:
            yield
        finally:
            self.release(program_id)

    @contextmanager
    def hold_read(self, program_id: str, timeout: float | None = None) -> Iterator[None]:
        """线程侧获取共享读回合。"""

        self._acquire_sync(program_id, is_read=True, timeout=timeout)
        try:
            yield
        finally:
            self.release_read(program_id)

    async def acquire_async(self, program_id: str) -> None:
        """事件循环侧获取独占写回合；返回时调用方持有回合，必须调用 ``release``（可在任意线程）。

        排队期间不占用任何线程；等待中被取消时回合不会泄漏。
        """

        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()

        def hand_over() -> None:
            try:
                loop.call_soon_threadsafe(self._complete, program_id, future, False)
            except RuntimeError:
                # 事件循环已关闭，这个等待者永远不会运行：回合直接转交下一位，不能卡在这里。
                self.release(program_id)

        if self._try_acquire(program_id, hand_over):
            return
        try:
            await future
        except asyncio.CancelledError:
            if future.done() and not future.cancelled():
                # 移交已到达，随后任务才被取消：回合已归本调用方，必须转交下一位。
                self.release(program_id)
            raise

    async def acquire_read_async(self, program_id: str) -> None:
        """事件循环侧获取共享读回合；返回时调用方持有读回合，必须调用 ``release_read``。"""

        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()

        def hand_over() -> None:
            try:
                loop.call_soon_threadsafe(self._complete, program_id, future, True)
            except RuntimeError:
                self.release_read(program_id)

        if self._try_acquire_read(program_id, hand_over):
            return
        try:
            await future
        except asyncio.CancelledError:
            if future.done() and not future.cancelled():
                self.release_read(program_id)
            raise

    @asynccontextmanager
    async def hold_async(self, program_id: str) -> AsyncIterator[None]:
        """``acquire_async`` 的上下文管理器形式；退出时释放独占回合。"""

        await self.acquire_async(program_id)
        try:
            yield
        finally:
            self.release(program_id)

    @asynccontextmanager
    async def hold_read_async(self, program_id: str) -> AsyncIterator[None]:
        """``acquire_read_async`` 的上下文管理器形式；退出时释放共享读回合。"""

        await self.acquire_read_async(program_id)
        try:
            yield
        finally:
            self.release_read(program_id)

    def _complete(
        self, program_id: str, future: asyncio.Future[None], is_read: bool = False
    ) -> None:
        if future.cancelled():
            # 等待者在移交到达前被取消：回合已归它，必须转交下一位。
            if is_read:
                self.release_read(program_id)
            else:
                self.release(program_id)
        else:
            future.set_result(None)


_MIB = 1024 * 1024


class WeightedAnalysisSemaphore:
    """按二进制体积加权的全局分析并发预算信号量。

    - 小型库（<20 MiB）权重 1，可高并发并行分析；
    - 中型库（20..80 MiB）权重 3；大型库（80..180 MiB）权重 8；
    - 巨型库（>=180 MiB）权重 20；
    - 实际申请权重钳制在 ``min(max(1, weight), budget)``，小内存机器上巨型目标自动退化为
      独占 1 路分析，绝不死锁。
    """

    def __init__(self, budget: int) -> None:
        if budget < 1:
            raise ValueError("budget 必须大于或等于 1")
        self.budget = int(budget)
        self._available = self.budget
        self._mutex = Lock()
        self._waiters: deque[tuple[int, Event]] = deque()
        self._backfill_count = 0
        self._max_backfills_per_head = 8

    @staticmethod
    def weight_for_size(size_bytes: int) -> int:
        if size_bytes < 20 * _MIB:
            return 1
        if size_bytes < 80 * _MIB:
            return 3
        if size_bytes < 180 * _MIB:
            return 8
        return 20

    @property
    def available(self) -> int:
        with self._mutex:
            return self._available

    @contextmanager
    def acquire(self, weight: int) -> Iterator[int]:
        effective = min(max(1, int(weight)), self.budget)
        ready: Event | None = None
        with self._mutex:
            if not self._waiters and self._available >= effective:
                self._available -= effective
            elif (
                self._waiters
                and effective < self._waiters[0][0]
                and self._available >= effective
                and self._backfill_count < self._max_backfills_per_head
            ):
                # 小/中型任务回填：当剩余预算充足且未触发防饿死上限时，不被队头巨型任务阻塞。
                self._available -= effective
                self._backfill_count += 1
            else:
                ready = Event()
                self._waiters.append((effective, ready))
        if ready is not None:
            ready.wait()
        try:
            yield effective
        finally:
            to_wake: list[Event] = []
            with self._mutex:
                self._available += effective
                while self._waiters and self._waiters[0][0] <= self._available:
                    needed, waiter = self._waiters.popleft()
                    self._available -= needed
                    self._backfill_count = 0
                    to_wake.append(waiter)
                if self._waiters and self._available > 0:
                    head_need = self._waiters[0][0]
                    remaining: deque[tuple[int, Event]] = deque()
                    for idx, (needed, waiter) in enumerate(self._waiters):
                        if (
                            idx > 0
                            and needed < head_need
                            and needed <= self._available
                            and self._backfill_count < self._max_backfills_per_head
                        ):
                            self._available -= needed
                            self._backfill_count += 1
                            to_wake.append(waiter)
                        else:
                            remaining.append((needed, waiter))
                    self._waiters = remaining
            for waiter in to_wake:
                waiter.set()
