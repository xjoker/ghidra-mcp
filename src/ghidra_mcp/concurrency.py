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
    """一个程序的公平读写回合状态；仅在被持有或有等待者时存在于表中。"""

    __slots__ = ("readers", "writer", "waiters")

    def __init__(self, *, readers: int = 0, writer: bool = False) -> None:
        self.readers = readers
        self.writer = writer
        # 队列项为 ("read" | "write", wake_callback)，严格 FIFO 避免写饥饿。
        self.waiters: deque[tuple[str, Callable[[], None]]] = deque()


class ProgramLocks:
    """按 program_id 划分的公平 FIFO 读写锁，同时服务线程与 asyncio 等待者。

    - 多个只读工具（``acquire_read_async`` / ``hold_read``）在同一程序上可真正并行；
    - 写工具、关闭、分析任务（``acquire_async`` / ``hold``）独占程序回合；
    - 一旦有写者排队，新到的读者排在写者后面，防止写饥饿。
    """

    def __init__(self) -> None:
        self._mutex = Lock()
        self._slots: dict[str, _Slot] = {}

    def _try_acquire(self, program_id: str, waiter: Callable[[], None]) -> bool:
        """独占写锁：空闲则立即占有并返回 True；否则登记等待者并返回 False。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot(writer=True)
                return True
            slot.waiters.append(("write", waiter))
            return False

    def _try_acquire_read(self, program_id: str, waiter: Callable[[], None]) -> bool:
        """共享读锁：空闲或仅有活跃读者且无排队等待者时立即进入并返回 True。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot(readers=1)
                return True
            if not slot.writer and not slot.waiters:
                slot.readers += 1
                return True
            slot.waiters.append(("read", waiter))
            return False

    def _dispatch_next_locked(self, program_id: str, slot: _Slot) -> list[Callable[[], None]]:
        if not slot.waiters:
            del self._slots[program_id]
            return []
        kind, wake = slot.waiters.popleft()
        if kind == "write":
            slot.writer = True
            return [wake]
        wakes = [wake]
        slot.readers += 1
        while slot.waiters and slot.waiters[0][0] == "read":
            _, next_wake = slot.waiters.popleft()
            slot.readers += 1
            wakes.append(next_wake)
        return wakes

    def release(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.writer = False
            wakes = self._dispatch_next_locked(program_id, slot)
        for wake in wakes:
            wake()

    def release_read(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.readers -= 1
            if slot.readers > 0:
                return
            wakes = self._dispatch_next_locked(program_id, slot)
        for wake in wakes:
            wake()

    def is_held(self, program_id: str) -> bool:
        with self._mutex:
            return program_id in self._slots

    @contextmanager
    def hold(self, program_id: str) -> Iterator[None]:
        """线程侧获取独占写回合；回合由释放者直接移交，醒来即拥有。"""

        arrived = Event()
        if not self._try_acquire(program_id, arrived.set):
            arrived.wait()
        try:
            yield
        finally:
            self.release(program_id)

    @contextmanager
    def hold_read(self, program_id: str) -> Iterator[None]:
        """线程侧获取共享读回合。"""

        arrived = Event()
        if not self._try_acquire_read(program_id, arrived.set):
            arrived.wait()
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
