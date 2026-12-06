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
    """一个程序的回合状态；仅在被持有或有等待者时存在于表中。"""

    __slots__ = ("waiters",)

    def __init__(self) -> None:
        self.waiters: deque[Callable[[], None]] = deque()


class ProgramLocks:
    """按 program_id 划分的 FIFO 回合锁，同时服务线程与 asyncio 等待者。"""

    def __init__(self) -> None:
        self._mutex = Lock()
        self._slots: dict[str, _Slot] = {}

    def _try_acquire(self, program_id: str, waiter: Callable[[], None]) -> bool:
        """空闲则立即占有并返回 True；否则登记等待者并返回 False。"""

        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot()
                return True
            slot.waiters.append(waiter)
            return False

    def release(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            if not slot.waiters:
                del self._slots[program_id]
                return
            wake = slot.waiters.popleft()
        wake()

    def is_held(self, program_id: str) -> bool:
        with self._mutex:
            return program_id in self._slots

    @contextmanager
    def hold(self, program_id: str) -> Iterator[None]:
        """线程侧获取回合；回合由释放者直接移交，醒来即拥有。"""

        arrived = Event()
        if not self._try_acquire(program_id, arrived.set):
            arrived.wait()
        try:
            yield
        finally:
            self.release(program_id)

    async def acquire_async(self, program_id: str) -> None:
        """事件循环侧获取回合；返回时调用方持有回合，必须调用 ``release``（可在任意线程）。

        排队期间不占用任何线程；等待中被取消时回合不会泄漏。
        """

        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()

        def hand_over() -> None:
            try:
                loop.call_soon_threadsafe(self._complete, program_id, future)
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

    @asynccontextmanager
    async def hold_async(self, program_id: str) -> AsyncIterator[None]:
        """``acquire_async`` 的上下文管理器形式；退出时释放回合。"""

        await self.acquire_async(program_id)
        try:
            yield
        finally:
            self.release(program_id)

    def _complete(self, program_id: str, future: asyncio.Future[None]) -> None:
        if future.cancelled():
            # 等待者在移交到达前被取消：回合已归它，必须转交下一位。
            self.release(program_id)
        else:
            future.set_result(None)
