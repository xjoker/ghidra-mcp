"""多核后台预热协调器：分析完成或打开已分析程序后异步预热只读缓存与索引。"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
import inspect
import logging
import sys
import threading
from time import monotonic
from typing import Any

_LOGGER = logging.getLogger(__name__)


def _accepts_cancel_event(fn: Callable[..., object]) -> bool:
    """判断预热回调是否接受一个位置参数（``cancel_event``）。"""

    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        ):
            return True
    return False


def _ensure_jvm_context_class_loader() -> None:
    """在已启动 JVM 时为后台预热线程补齐系统类加载器；无 JVM 时为空操作。"""

    jpype = sys.modules.get("jpype")
    if jpype is None or not jpype.isJVMStarted():
        return
    try:
        thread = jpype.JClass("java.lang.Thread").currentThread()
        if thread.getContextClassLoader() is None:
            thread.setContextClassLoader(
                jpype.JClass("java.lang.ClassLoader").getSystemClassLoader()
            )
    except Exception:
        pass


class PreWarmCoordinator:
    """按 ``(program_id, task_name)`` 去重的有界多核后台预热协调器。

    - 同一 ``(program_id, task_name)`` 已有在途任务时直接去重跳过；
    - 通过 ``program_locks.hold_read(program_id)``（如提供）与写操作互斥、与只读查询并行；
    - 异常完全隔离，绝不向调用线程抛出；
    - 支持按程序取消（``program_close``）与全局优雅停机（``MCPService.shutdown``）。
    """

    def __init__(self, max_workers: int, program_locks: Any | None = None) -> None:
        self._max_workers = max(1, int(max_workers))
        self._program_locks = program_locks
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="ghidra-prewarm",
        )
        self._lock = threading.Lock()
        self._active: dict[tuple[str, str], tuple[Future[Any], threading.Event]] = {}
        self._scheduled = 0
        self._completed = 0
        self._failed = 0
        self._cancelled = 0
        self._deduplicated = 0
        self._last_durations_ms: dict[str, float] = {}
        self._shutdown = False

    def schedule(
        self,
        program_id: str,
        tasks: Sequence[tuple[str, Callable[..., object]]],
        *,
        hold_read_lock: bool = True,
    ) -> bool:
        """异步提交一组预热任务；至少新调度一个任务时返回 True。

        当 ``hold_read_lock=False`` 时，协调器不在外层包裹 ``program_locks.hold_read``，
        由任务自身按阶段细粒度加解锁（例如仅在 JVM 导出阶段持读锁，SQLite 建库前立即释放）。
        """

        if not tasks:
            return False
        scheduled_any = False
        with self._lock:
            if self._shutdown:
                return False
            for task_name, fn in tasks:
                key = (program_id, task_name)
                existing = self._active.get(key)
                if existing is not None and not existing[1].is_set():
                    self._deduplicated += 1
                    continue
                cancel_event = threading.Event()
                accepts_cancel = _accepts_cancel_event(fn)
                try:
                    future = self._executor.submit(
                        self._run_task,
                        program_id,
                        task_name,
                        fn,
                        cancel_event,
                        hold_read_lock,
                        accepts_cancel,
                    )
                except RuntimeError:
                    return scheduled_any
                self._active[key] = (future, cancel_event)
                self._scheduled += 1
                scheduled_any = True
        return scheduled_any

    def _finish_cancelled(
        self,
        key: tuple[str, str],
        cancel_event: threading.Event,
    ) -> None:
        with self._lock:
            entry = self._active.get(key)
            if entry is not None and entry[1] is cancel_event:
                self._active.pop(key, None)
            self._cancelled += 1

    def _run_task(
        self,
        program_id: str,
        task_name: str,
        fn: Callable[..., object],
        cancel_event: threading.Event,
        hold_read_lock: bool = True,
        accepts_cancel: bool = False,
    ) -> None:
        key = (program_id, task_name)
        if cancel_event.is_set() or self._shutdown:
            self._finish_cancelled(key, cancel_event)
            return

        hold_read = (
            getattr(self._program_locks, "hold_read", None)
            if hold_read_lock and self._program_locks is not None
            else None
        )
        lock_ctx = hold_read(program_id) if callable(hold_read) else nullcontext()
        started: float | None = None
        succeeded = False
        cancelled_before_run = False
        try:
            with lock_ctx:
                if cancel_event.is_set() or self._shutdown:
                    cancelled_before_run = True
                    return
                _ensure_jvm_context_class_loader()
                started = monotonic()
                if accepts_cancel:
                    fn(cancel_event)
                else:
                    fn()
                succeeded = True
        except Exception:
            _LOGGER.warning(
                "后台预热任务失败：program_id=%s task=%s",
                program_id,
                task_name,
                exc_info=True,
            )
        finally:
            elapsed_ms = round((monotonic() - started) * 1000.0, 2) if started is not None else None
            with self._lock:
                entry = self._active.get(key)
                if entry is not None and entry[1] is cancel_event:
                    self._active.pop(key, None)
                if cancelled_before_run:
                    self._cancelled += 1
                elif succeeded:
                    if cancel_event.is_set() or self._shutdown:
                        self._cancelled += 1
                    else:
                        self._completed += 1
                else:
                    self._failed += 1
                if elapsed_ms is not None:
                    self._last_durations_ms[task_name] = elapsed_ms

    def cancel(self, program_id: str) -> None:
        """取消指定程序的全部待执行预热任务（在途任务安全收尾）。"""

        with self._lock:
            keys = [key for key in self._active if key[0] == program_id]
            for key in keys:
                future, cancel_event = self._active[key]
                cancel_event.set()
                if future.cancel():
                    self._active.pop(key, None)
                    self._cancelled += 1

    def shutdown(self) -> None:
        """停止接受新预热任务，取消队列中任务并等待在途任务退出。"""

        with self._lock:
            if self._shutdown:
                return
            self._shutdown = True
            for key, (future, cancel_event) in list(self._active.items()):
                cancel_event.set()
                if future.cancel():
                    self._active.pop(key, None)
                    self._cancelled += 1
        self._executor.shutdown(wait=True, cancel_futures=True)

    def stats(self) -> dict[str, object]:
        """返回用于 /health?verbose=1 的预热统计快照。"""

        with self._lock:
            return {
                "max_workers": self._max_workers,
                "in_flight": len(self._active),
                "scheduled": self._scheduled,
                "completed": self._completed,
                "failed": self._failed,
                "cancelled": self._cancelled,
                "deduplicated": self._deduplicated,
                "last_durations_ms": dict(self._last_durations_ms),
                "shutdown": self._shutdown,
            }
