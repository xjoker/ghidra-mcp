"""Ghidra 通道的并发所有权规则（相位公平读写锁 + 按体积加权分析信号量）。"""
from __future__ import annotations
import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
import math
import os
import threading
from threading import Event, Lock

_MIB = 1024 * 1024
DEFAULT_SYNC_LOCK_TIMEOUT_SECONDS = 300.0


class LockDeadlockError(TimeoutError):
    """同步锁重入升级死锁（例如同一线程持读锁时请求写锁）。"""


def _resolve_default_sync_timeout() -> float | None:
    raw = os.environ.get("GHIDRA_MCP_SYNC_LOCK_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return DEFAULT_SYNC_LOCK_TIMEOUT_SECONDS
    if raw.lower() in {"none", "off", "false", "inf"}:
        return None
    try:
        val = float(raw)
    except ValueError:
        return DEFAULT_SYNC_LOCK_TIMEOUT_SECONDS
    return val if (math.isfinite(val) and val >= 0.0) else DEFAULT_SYNC_LOCK_TIMEOUT_SECONDS


class _Slot:
    __slots__ = ("readers", "writer", "read_waiters", "write_waiters")
    def __init__(self, *, readers: int = 0, writer: bool = False) -> None:
        self.readers, self.writer = readers, writer
        self.read_waiters: deque[Callable[[], None]] = deque()
        self.write_waiters: deque[Callable[[], None]] = deque()

class ProgramLocks:
    """按 program_id 划分的相位公平读写锁，同时服务线程与 asyncio 等待者。"""
    def __init__(self, *, default_sync_timeout: float | None = -1.0) -> None:
        self._mutex, self._slots = Lock(), {}
        self._default_sync_timeout = (
            _resolve_default_sync_timeout() if default_sync_timeout == -1.0 else default_sync_timeout
        )
        self._tls = threading.local()

    def _thread_lock_state(self) -> tuple[dict[str, int], dict[str, int], dict[str, str]]:
        reads: dict[str, int] | None = getattr(self._tls, "reads", None)
        writes: dict[str, int] | None = getattr(self._tls, "writes", None)
        delegated: dict[str, str] | None = getattr(self._tls, "delegated", None)
        if reads is None:
            reads = {}
            self._tls.reads = reads
        if writes is None:
            writes = {}
            self._tls.writes = writes
        if delegated is None:
            delegated = {}
            self._tls.delegated = delegated
        return reads, writes, delegated
    def _try_acquire(self, program_id: str, waiter: Callable[[], None], *, is_read: bool = False) -> bool:
        with self._mutex:
            slot = self._slots.get(program_id)
            if slot is None:
                self._slots[program_id] = _Slot(readers=1) if is_read else _Slot(writer=True)
                return True
            if is_read and not slot.writer and not slot.write_waiters:
                slot.readers += 1
                return True
            (slot.read_waiters if is_read else slot.write_waiters).append(waiter)
            return False
    def _wake_all_readers(self, slot: _Slot) -> list[Callable[[], None]]:
        wakes = list(slot.read_waiters)
        slot.read_waiters.clear()
        slot.readers += len(wakes)
        return wakes
    def _dispatch_locked(self, program_id: str, slot: _Slot, *, prefer_readers: bool) -> list[Callable[[], None]]:
        if prefer_readers and slot.read_waiters:
            return self._wake_all_readers(slot)
        if slot.write_waiters:
            slot.writer = True
            return [slot.write_waiters.popleft()]
        if slot.read_waiters:
            return self._wake_all_readers(slot)
        del self._slots[program_id]
        return []
    def release(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.writer = False
            wakes = self._dispatch_locked(program_id, slot, prefer_readers=True)
        for wake in wakes:
            wake()
    def release_read(self, program_id: str) -> None:
        with self._mutex:
            slot = self._slots[program_id]
            slot.readers -= 1
            if slot.readers > 0:
                return
            wakes = self._dispatch_locked(program_id, slot, prefer_readers=False)
        for wake in wakes:
            wake()
    def is_held(self, program_id: str) -> bool:
        with self._mutex:
            return program_id in self._slots
    def is_write_held(self, program_id: str) -> bool:
        with self._mutex:
            slot = self._slots.get(program_id)
            return slot is not None and (slot.writer or bool(slot.write_waiters))
    def _acquire_sync(self, program_id: str, *, is_read: bool, timeout: float | None = None) -> None:
        eff_timeout = self._default_sync_timeout if timeout is None else timeout
        arrived = Event()
        if self._try_acquire(program_id, arrived.set, is_read=is_read):
            return
        if eff_timeout is None:
            arrived.wait()
            return
        if arrived.wait(max(0.0, float(eff_timeout))):
            return
        granted, wakes = False, []
        with self._mutex:
            slot = self._slots.get(program_id)
            q = None if slot is None else (slot.read_waiters if is_read else slot.write_waiters)
            if q is not None and arrived.set in q:
                q.remove(arrived.set)
                if not is_read and slot is not None and not slot.writer and not slot.write_waiters and slot.read_waiters:
                    wakes = self._wake_all_readers(slot)
            else:
                granted = True
        for wake in wakes:
            wake()
        if granted:
            (self.release_read if is_read else self.release)(program_id)
        raise TimeoutError(f"Timed out waiting for {'read' if is_read else 'write'} lock on program {program_id!r}")
    @contextmanager
    def hold(self, program_id: str, timeout: float | None = None) -> Iterator[None]:
        reads, writes, _ = self._thread_lock_state()
        if writes.get(program_id, 0) > 0:
            raise LockDeadlockError(
                f"Deadlock prevented: current thread already holds write lock on program {program_id!r}"
            )
        if reads.get(program_id, 0) > 0:
            raise LockDeadlockError(
                f"Deadlock prevented: current thread already holds read lock on program {program_id!r} and cannot upgrade to write lock"
            )
        self._acquire_sync(program_id, is_read=False, timeout=timeout)
        writes[program_id] = 1
        try:
            yield
        finally:
            writes.pop(program_id, None)
            self.release(program_id)
    @contextmanager
    def hold_read(self, program_id: str, timeout: float | None = None) -> Iterator[None]:
        reads, writes, _ = self._thread_lock_state()
        if writes.get(program_id, 0) > 0:
            raise LockDeadlockError(
                f"Deadlock prevented: current thread already holds write lock on program {program_id!r}"
            )
        if reads.get(program_id, 0) > 0:
            reads[program_id] = reads.get(program_id, 0) + 1
            try:
                yield
            finally:
                rem = reads.get(program_id, 1) - 1
                if rem > 0:
                    reads[program_id] = rem
                else:
                    reads.pop(program_id, None)
            return
        self._acquire_sync(program_id, is_read=True, timeout=timeout)
        reads[program_id] = 1
        try:
            yield
        finally:
            reads.pop(program_id, None)
            self.release_read(program_id)

    def can_reuse_delegated_turn(self, program_id: str, *, is_read: bool) -> bool:
        _, _, delegated = self._thread_lock_state()
        held_mode = delegated.get(program_id)
        if held_mode is None:
            return False
        if held_mode == "write":
            return True
        if is_read:
            return True
        raise LockDeadlockError(
            f"Deadlock prevented: worker thread holds delegated read lock on program {program_id!r} and cannot upgrade to write lock"
        )

    def has_current_thread_turn(self, program_id: str, *, is_read: bool) -> bool:
        reads, writes, delegated = self._thread_lock_state()
        if writes.get(program_id, 0) > 0 or delegated.get(program_id) == "write":
            return True
        if reads.get(program_id, 0) > 0 or delegated.get(program_id) == "read":
            if is_read:
                return True
            raise LockDeadlockError(
                f"Deadlock prevented: current thread holds read lock on program {program_id!r} and cannot upgrade to write lock"
            )
        return False

    @contextmanager
    def delegated_turn(self, program_id: str, *, is_read: bool) -> Iterator[None]:
        """在已持有跨线程锁回合的工作线程上标记当前线程所有权，防止重入自死锁并拦截读升写。"""
        _, _, delegated = self._thread_lock_state()
        prev = delegated.get(program_id)
        if prev == "read" and not is_read:
            raise LockDeadlockError(
                f"Deadlock prevented: worker thread holds delegated read lock on program {program_id!r} and cannot upgrade to write lock"
            )
        eff_mode = "write" if (prev == "write" or not is_read) else "read"
        delegated[program_id] = eff_mode
        try:
            yield
        finally:
            if prev is None:
                delegated.pop(program_id, None)
            else:
                delegated[program_id] = prev
    async def _acquire_async(self, program_id: str, *, is_read: bool) -> None:
        loop, rel = asyncio.get_running_loop(), (self.release_read if is_read else self.release)
        future: asyncio.Future[None] = loop.create_future()
        def hand_over() -> None:
            try:
                loop.call_soon_threadsafe(self._complete, program_id, future, is_read)
            except RuntimeError:
                rel(program_id)
        if self._try_acquire(program_id, hand_over, is_read=is_read):
            return
        try:
            await future
        except asyncio.CancelledError:
            wakes: list[Callable[[], None]] = []
            removed = False
            with self._mutex:
                slot = self._slots.get(program_id)
                q = None if slot is None else (slot.read_waiters if is_read else slot.write_waiters)
                if q is not None and hand_over in q:
                    q.remove(hand_over)
                    removed = True
                    if not is_read and slot is not None and not slot.writer and not slot.write_waiters and slot.read_waiters:
                        wakes = self._wake_all_readers(slot)
                    elif slot is not None and not slot.writer and slot.readers == 0 and not slot.read_waiters and not slot.write_waiters:
                        del self._slots[program_id]
            for wake in wakes:
                wake()
            if not removed and future.done() and not future.cancelled():
                rel(program_id)
            raise
    async def acquire_async(self, program_id: str) -> None: await self._acquire_async(program_id, is_read=False)
    async def acquire_read_async(self, program_id: str) -> None: await self._acquire_async(program_id, is_read=True)
    @asynccontextmanager
    async def hold_async(self, program_id: str) -> AsyncIterator[None]:
        await self.acquire_async(program_id)
        try:
            yield
        finally:
            self.release(program_id)
    @asynccontextmanager
    async def hold_read_async(self, program_id: str) -> AsyncIterator[None]:
        await self.acquire_read_async(program_id)
        try:
            yield
        finally:
            self.release_read(program_id)
    def _complete(self, program_id: str, future: asyncio.Future[None], is_read: bool = False) -> None:
        if future.cancelled():
            (self.release_read if is_read else self.release)(program_id)
        else:
            future.set_result(None)

class WeightedAnalysisSemaphore:
    """按二进制体积加权的全局分析并发预算信号量。"""
    def __init__(self, budget: int) -> None:
        if budget < 1:
            raise ValueError("budget 必须大于或等于 1")
        self.budget = self._available = int(budget)
        self._mutex, self._waiters, self._backfill_count, self._max_backfills_per_head = Lock(), deque(), 0, 8
    @staticmethod
    def weight_for_size(size_bytes: int) -> int:
        return 1 if size_bytes < 20 * _MIB else (3 if size_bytes < 80 * _MIB else (8 if size_bytes < 180 * _MIB else 20))
    @property
    def available(self) -> int:
        with self._mutex:
            return self._available
    @contextmanager
    def acquire(self, weight: int) -> Iterator[int]:
        eff, ready = min(max(1, int(weight)), self.budget), None
        with self._mutex:
            if not self._waiters and self._available >= eff:
                self._available -= eff
            elif self._waiters and eff < self._waiters[0][0] and self._available >= eff and self._backfill_count < self._max_backfills_per_head:
                self._available, self._backfill_count = self._available - eff, self._backfill_count + 1
            else:
                ready = Event()
                self._waiters.append((eff, ready))
        if ready is not None:
            ready.wait()
        try:
            yield eff
        finally:
            to_wake: list[Event] = []
            with self._mutex:
                self._available += eff
                while self._waiters and self._waiters[0][0] <= self._available:
                    needed, waiter = self._waiters.popleft()
                    self._available, self._backfill_count = self._available - needed, 0
                    to_wake.append(waiter)
                if self._waiters and self._available > 0:
                    head_need, remaining = self._waiters[0][0], deque()
                    for idx, (needed, waiter) in enumerate(self._waiters):
                        if idx > 0 and needed < head_need and needed <= self._available and self._backfill_count < self._max_backfills_per_head:
                            self._available, self._backfill_count = self._available - needed, self._backfill_count + 1
                            to_wake.append(waiter)
                        else:
                            remaining.append((needed, waiter))
                    self._waiters = remaining
            for waiter in to_wake:
                waiter.set()
