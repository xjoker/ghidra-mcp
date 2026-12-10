"""面向超大型目标的全局缓存过期与超量治理策略。

提供三类通用设施：
1. ``GlobalDecompilerPool``：跨程序全局实例上限 + LRU 驱逐 + 空闲 TTL 自动回收（防 C++ 子进程撑爆 cgroup）。
2. ``BoundedArtifactCache``：全局字节预算 LRU + 空闲 TTL 的 Python 只读对象缓存（防 Python 堆 OOM）。
3. ``DiskCacheBudget``：持久化索引（``*.mcp_index.sqlite3``）、内存镜像（``*.mcp_mem.bin``）、
   常量引用缓存（``*.mcp_xrefs.bin``）与种子函数目录（``*.mcp_seeds.json``）的总量上限 + 最小剩余磁盘空间双阈值 LRU 淘汰。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import sys
import threading
from time import monotonic
from typing import Any

from .hardware import detect_hardware_profile

_LOGGER = logging.getLogger(__name__)


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        _LOGGER.warning("环境变量 %s=%r 不是合法整数，使用默认值 %d", name, raw, default)
        return default
    if value < minimum or value > maximum:
        _LOGGER.warning(
            "环境变量 %s=%d 超出范围 [%d, %d]，已钳制", name, value, minimum, maximum
        )
        return max(minimum, min(maximum, value))
    return value


@dataclass(frozen=True, slots=True)
class CacheLimits:
    decompiler_pool_max: int = 24
    decompiler_idle_seconds: int = 300
    artifact_cache_max_mb: int = 4096
    artifact_idle_seconds: int = 1800
    disk_index_max_gb: int = 50
    disk_min_free_gb: int = 10

    @classmethod
    def from_env(cls) -> "CacheLimits":
        profile = detect_hardware_profile()
        return cls(
            decompiler_pool_max=_env_int(
                "GHIDRA_MCP_DECOMPILER_POOL_MAX",
                profile.decompiler_live_limit,
                minimum=1,
                maximum=64,
            ),
            decompiler_idle_seconds=_env_int(
                "GHIDRA_MCP_DECOMPILER_IDLE_SECONDS", 300, minimum=10, maximum=86400
            ),
            artifact_cache_max_mb=_env_int(
                "GHIDRA_MCP_CACHE_MAX_MB",
                profile.artifact_cache_max_mb,
                minimum=64,
                maximum=65536,
            ),
            artifact_idle_seconds=_env_int(
                "GHIDRA_MCP_CACHE_IDLE_SECONDS", 1800, minimum=30, maximum=86400
            ),
            disk_index_max_gb=_env_int(
                "GHIDRA_MCP_INDEX_MAX_GB",
                profile.disk_index_max_gb,
                minimum=1,
                maximum=10000,
            ),
            disk_min_free_gb=_env_int(
                "GHIDRA_MCP_DISK_MIN_FREE_GB",
                profile.disk_min_free_gb,
                minimum=1,
                maximum=1000,
            ),
        )


def estimate_bytes(obj: Any, *, _depth: int = 0) -> int:
    """快速估算只读缓存对象的内存占用（采样估算大容器，避免遍历百万对象耗时）。"""

    if obj is None:
        return 16
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return len(obj) + 64
    if isinstance(obj, str):
        return sys.getsizeof(obj)
    if isinstance(obj, (int, float, bool)):
        return 32
    if _depth >= 3:
        return sys.getsizeof(obj)
    if isinstance(obj, (list, tuple)):
        n = len(obj)
        base = sys.getsizeof(obj)
        if n == 0:
            return base
        sample_count = min(n, 16)
        step = max(1, n // sample_count)
        sampled = [estimate_bytes(obj[i], _depth=_depth + 1) for i in range(0, n, step)][:sample_count]
        avg = sum(sampled) / len(sampled)
        return int(base + avg * n)
    if isinstance(obj, dict):
        n = len(obj)
        base = sys.getsizeof(obj)
        if n == 0:
            return base
        sample_count = min(n, 16)
        total = 0
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= sample_count:
                break
            total += estimate_bytes(k, _depth=_depth + 1) + estimate_bytes(v, _depth=_depth + 1)
        avg = total / sample_count
        return int(base + avg * n)
    return max(256, sys.getsizeof(obj))


@dataclass(slots=True)
class _PooledDecompiler:
    key: tuple[str, int | None]
    decompiler: Any
    last_used: float


class GlobalDecompilerPool:
    """跨程序全局有界 DecompInterface 池：总存活上限（创建中+借出+空闲）+ LRU 驱逐 + 空闲 TTL 回收。"""

    def __init__(
        self, *, max_total: int | None = None, idle_seconds: float = 300.0
    ) -> None:
        resolved_max = (
            detect_hardware_profile().decompiler_live_limit
            if max_total is None
            else int(max_total)
        )
        self._max_total = max(1, resolved_max)
        self._idle_seconds = max(1.0, float(idle_seconds))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        # 当前已借出或正在创建的活跃实例槽位（总存活 = _in_use + len(_idle) <= _max_total）
        self._in_use = 0
        # 按最近使用顺序保存全部空闲实例（队尾最新，队首最旧）
        self._idle: OrderedDict[int, _PooledDecompiler] = OrderedDict()
        self._by_key: dict[tuple[str, int | None], list[int]] = {}
        self._next_id = 1
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._stop_event = threading.Event()
        self._reaper: threading.Thread | None = None

    def start_reaper(self, *, interval_seconds: float = 60.0) -> None:
        with self._lock:
            if self._reaper is not None and self._reaper.is_alive():
                return
            self._stop_event.clear()

            def _loop() -> None:
                while not self._stop_event.wait(interval_seconds):
                    self.reap_expired()

            thread = threading.Thread(
                target=_loop, name="ghidra-mcp-decompiler-reaper", daemon=True
            )
            self._reaper = thread
            thread.start()

    def stop_reaper(self) -> None:
        self._stop_event.set()

    def _safe_dispose(self, instances: Iterable[Any]) -> None:
        for decompiler in instances:
            try:
                decompiler.dispose()
            except Exception:
                _LOGGER.warning("释放池化 DecompInterface 失败", exc_info=True)

    def _pop_expired_locked(self, now: float) -> list[Any]:
        expired: list[Any] = []
        cutoff = now - self._idle_seconds
        while self._idle:
            entry_id, entry = next(iter(self._idle.items()))
            if entry.last_used > cutoff:
                break
            self._idle.pop(entry_id)
            bucket = self._by_key.get(entry.key)
            if bucket is not None:
                try:
                    bucket.remove(entry_id)
                except ValueError:
                    pass
                if not bucket:
                    self._by_key.pop(entry.key, None)
            expired.append(entry.decompiler)
            self._evictions += 1
        return expired

    def _evict_oldest_idle_locked(self) -> Any | None:
        if not self._idle:
            return None
        oldest_id, oldest = self._idle.popitem(last=False)
        bucket = self._by_key.get(oldest.key)
        if bucket is not None:
            try:
                bucket.remove(oldest_id)
            except ValueError:
                pass
            if not bucket:
                self._by_key.pop(oldest.key, None)
        self._evictions += 1
        return oldest.decompiler

    def reap_expired(self, *, now: float | None = None) -> int:
        ts = monotonic() if now is None else now
        with self._cond:
            expired = self._pop_expired_locked(ts)
            if expired:
                self._cond.notify_all()
        if expired:
            self._safe_dispose(expired)
            _LOGGER.info("空闲 TTL 回收 %d 个 DecompInterface 子进程", len(expired))
        return len(expired)

    def checkout(
        self,
        program_id: str,
        max_instructions: int | None = None,
        *,
        now: float | None = None,
        timeout: float | None = None,
    ) -> Any | None:
        key = (program_id, max_instructions)
        deadline = None if timeout is None else (monotonic() + max(0.0, float(timeout)))
        to_dispose: list[Any] = []
        chosen: Any | None = None
        with self._cond:
            while True:
                ts = monotonic() if now is None else now
                expired = self._pop_expired_locked(ts)
                if expired:
                    to_dispose.extend(expired)

                bucket = self._by_key.get(key)
                while bucket:
                    entry_id = bucket.pop()  # LIFO：优先复用最热实例
                    entry = self._idle.pop(entry_id, None)
                    if entry is not None:
                        chosen = entry.decompiler
                        break
                if bucket is not None and not bucket:
                    self._by_key.pop(key, None)
                if chosen is not None:
                    self._in_use += 1
                    self._hits += 1
                    break

                # 未命中同键空闲实例：先驱逐其他空闲实例腾出存活槽位，再允许新建
                while self._idle and (self._in_use + len(self._idle)) >= self._max_total:
                    evicted = self._evict_oldest_idle_locked()
                    if evicted is not None:
                        to_dispose.append(evicted)

                if (self._in_use + len(self._idle)) < self._max_total:
                    self._in_use += 1
                    self._misses += 1
                    break

                if deadline is not None:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        if to_dispose:
                            self._cond.notify_all()
                        raise TimeoutError(
                            f"Decompiler pool exhausted (max_total={self._max_total}, in_use={self._in_use})"
                        )
                    self._cond.wait(timeout=remaining)
                else:
                    self._cond.wait()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return chosen

    def checkin(
        self,
        program_id: str,
        max_instructions: int | None,
        decompiler: Any,
        *,
        now: float | None = None,
    ) -> bool:
        ts = monotonic() if now is None else now
        key = (program_id, max_instructions)
        to_dispose: list[Any] = []
        accepted = False
        with self._cond:
            to_dispose.extend(self._pop_expired_locked(ts))
            if self._in_use > 0:
                self._in_use -= 1
            while self._idle and (self._in_use + len(self._idle)) >= self._max_total:
                evicted = self._evict_oldest_idle_locked()
                if evicted is not None:
                    to_dispose.append(evicted)
            if (self._in_use + len(self._idle)) < self._max_total:
                entry_id = self._next_id
                self._next_id += 1
                self._idle[entry_id] = _PooledDecompiler(
                    key=key, decompiler=decompiler, last_used=ts
                )
                self._by_key.setdefault(key, []).append(entry_id)
                accepted = True
            else:
                to_dispose.append(decompiler)
                self._evictions += 1
            self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return accepted

    def return_idle(
        self,
        program_id: str,
        max_instructions: int | None,
        decompiler: Any,
        *,
        now: float | None = None,
    ) -> bool:
        """将未借出的空闲实例（如 flushCache 后）放回空闲池，不扣减 _in_use 计数。"""

        ts = monotonic() if now is None else now
        key = (program_id, max_instructions)
        to_dispose: list[Any] = []
        accepted = False
        with self._cond:
            to_dispose.extend(self._pop_expired_locked(ts))
            while self._idle and (self._in_use + len(self._idle)) >= self._max_total:
                evicted = self._evict_oldest_idle_locked()
                if evicted is not None:
                    to_dispose.append(evicted)
            if (self._in_use + len(self._idle)) < self._max_total:
                entry_id = self._next_id
                self._next_id += 1
                self._idle[entry_id] = _PooledDecompiler(
                    key=key, decompiler=decompiler, last_used=ts
                )
                self._by_key.setdefault(key, []).append(entry_id)
                accepted = True
            else:
                to_dispose.append(decompiler)
                self._evictions += 1
            self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return accepted

    def release_slot(self, decompiler: Any | None = None) -> None:
        """归还一个未入池（创建失败、反编译异常或程序已关闭）的活跃槽位。"""

        with self._cond:
            if self._in_use > 0:
                self._in_use -= 1
            self._cond.notify_all()
        if decompiler is not None:
            self._safe_dispose((decompiler,))

    def dispose_program(self, program_id: str) -> int:
        to_dispose: list[Any] = []
        with self._cond:
            keys = [k for k in self._by_key if k[0] == program_id]
            for key in keys:
                ids = self._by_key.pop(key, [])
                for entry_id in ids:
                    entry = self._idle.pop(entry_id, None)
                    if entry is not None:
                        to_dispose.append(entry.decompiler)
            if to_dispose:
                self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return len(to_dispose)

    def dispose_all(self) -> int:
        self.stop_reaper()
        with self._cond:
            to_dispose = [entry.decompiler for entry in self._idle.values()]
            self._idle.clear()
            self._by_key.clear()
            self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return len(to_dispose)

    def stats(self) -> dict[str, int]:
        with self._lock:
            idle_count = len(self._idle)
            return {
                "idle": idle_count,
                "in_use": self._in_use,
                "live": self._in_use + idle_count,
                "max_total": self._max_total,
                "idle_seconds": int(self._idle_seconds),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }


@dataclass(slots=True)
class _ArtifactEntry:
    value: Any
    size_bytes: int
    last_used: float


class BoundedArtifactCache:
    """带全局字节预算 LRU + 空闲 TTL 的只读对象缓存。"""

    def __init__(self, *, max_bytes: int, idle_seconds: float = 1800.0) -> None:
        self._max_bytes = max(1024 * 1024, int(max_bytes))
        self._idle_seconds = max(1.0, float(idle_seconds))
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _ArtifactEntry] = OrderedDict()
        self._used_bytes = 0
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - self._idle_seconds
        while self._entries:
            key, entry = next(iter(self._entries.items()))
            if entry.last_used > cutoff:
                break
            self._entries.pop(key)
            self._used_bytes -= entry.size_bytes
            self._evictions += 1

    def get(self, key: tuple[str, str], *, now: float | None = None) -> tuple[bool, Any]:
        ts = monotonic() if now is None else now
        with self._lock:
            self._evict_expired_locked(ts)
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return False, None
            entry.last_used = ts
            self._entries.move_to_end(key)
            self._hits += 1
            return True, entry.value

    def put(
        self,
        key: tuple[str, str],
        value: Any,
        *,
        size_bytes: int | None = None,
        now: float | None = None,
    ) -> bool:
        ts = monotonic() if now is None else now
        size = estimate_bytes(value) if size_bytes is None else max(0, int(size_bytes))
        if size > self._max_bytes:
            return False
        with self._lock:
            self._evict_expired_locked(ts)
            existing = self._entries.pop(key, None)
            if existing is not None:
                self._used_bytes -= existing.size_bytes
            while self._entries and self._used_bytes + size > self._max_bytes:
                _, evicted = self._entries.popitem(last=False)
                self._used_bytes -= evicted.size_bytes
                self._evictions += 1
            self._entries[key] = _ArtifactEntry(value=value, size_bytes=size, last_used=ts)
            self._used_bytes += size
        return True

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._entries

    def pop_key(self, key: tuple[str, str]) -> None:
        with self._lock:
            existing = self._entries.pop(key, None)
            if existing is not None:
                self._used_bytes -= existing.size_bytes

    def clear_prefix(self, program_id: str, prefix: str) -> None:
        with self._lock:
            for key in [
                k for k in self._entries if k[0] == program_id and k[1].startswith(prefix)
            ]:
                existing = self._entries.pop(key, None)
                if existing is not None:
                    self._used_bytes -= existing.size_bytes

    def clear_program(self, program_id: str) -> None:
        with self._lock:
            for key in [k for k in self._entries if k[0] == program_id]:
                existing = self._entries.pop(key, None)
                if existing is not None:
                    self._used_bytes -= existing.size_bytes

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "used_mb": round(self._used_bytes / (1024 * 1024), 2),
                "max_mb": round(self._max_bytes / (1024 * 1024), 2),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }


class DiskCacheBudget:
    """管理持久化 SQLite 索引与 mmap 内存镜像的磁盘总量上限 + 最小剩余空间双阈值 LRU。"""

    _TOUCH_THROTTLE_SECONDS = 60.0

    def __init__(
        self,
        root_dir: Path | None,
        *,
        max_bytes: int = 50 * 1024 * 1024 * 1024,
        min_free_bytes: int = 10 * 1024 * 1024 * 1024,
    ) -> None:
        self._root_dir = root_dir
        self._max_bytes = max(64 * 1024 * 1024, int(max_bytes))
        self._min_free_bytes = max(0, int(min_free_bytes))
        self._lock = threading.Lock()
        self._last_touch: dict[str, float] = {}
        self._evictions = 0

    def touch(self, path: Path) -> None:
        now = monotonic()
        key = str(path)
        with self._lock:
            last = self._last_touch.get(key, 0.0)
            if now - last < self._TOUCH_THROTTLE_SECONDS:
                return
            self._last_touch[key] = now
        try:
            os.utime(path, None)
        except OSError:
            pass

    @staticmethod
    def _group_files(primary: Path) -> list[Path]:
        text = str(primary)
        if text.endswith(".mcp_index.sqlite3"):
            return [primary, Path(f"{text}-wal"), Path(f"{text}-shm")]
        if text.endswith(".mcp_mem.bin"):
            meta = Path(text.removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")
            return [primary, meta]
        return [primary]

    def _scan_groups(self) -> list[tuple[float, int, Path, list[Path]]]:
        if self._root_dir is None or not self._root_dir.is_dir():
            return []
        groups: list[tuple[float, int, Path, list[Path]]] = []
        for pattern in (
            "*.mcp_index.sqlite3",
            "*.mcp_mem.bin",
            "*.mcp_xrefs.bin",
            "*.mcp_seeds.json",
        ):
            for primary in self._root_dir.glob(pattern):
                if not primary.is_file():
                    continue
                files = [p for p in self._group_files(primary) if p.is_file()]
                try:
                    stat = primary.stat()
                    total_size = sum(p.stat().st_size for p in files)
                except OSError:
                    continue
                groups.append((stat.st_mtime, total_size, primary, files))
        groups.sort(key=lambda item: item[0])  # 最久未访问在前
        return groups

    def enforce(self, *, protected: Iterable[Path] = ()) -> int:
        if self._root_dir is None or not self._root_dir.is_dir():
            return 0
        protected_resolved = {p.resolve() for p in protected}
        evicted_groups = 0
        with self._lock:
            groups = self._scan_groups()
            total_used = sum(size for _, size, _, _ in groups)
            try:
                free_bytes = shutil.disk_usage(self._root_dir).free
            except OSError:
                free_bytes = self._min_free_bytes + 1

            for _, size, primary, files in groups:
                over_budget = total_used > self._max_bytes
                low_disk = free_bytes < self._min_free_bytes
                if not over_budget and not low_disk:
                    break
                if primary.resolve() in protected_resolved:
                    continue
                removed_any = False
                for candidate in files:
                    try:
                        candidate.unlink(missing_ok=True)
                        removed_any = True
                    except OSError:
                        pass
                if removed_any:
                    total_used = max(0, total_used - size)
                    free_bytes += size
                    evicted_groups += 1
                    self._evictions += 1
                    _LOGGER.info(
                        "磁盘缓存配额 LRU 淘汰 %s（释放 %.1f MB）",
                        primary.name,
                        size / (1024 * 1024),
                    )
        return evicted_groups

    def stats(self) -> dict[str, Any]:
        if self._root_dir is None or not self._root_dir.is_dir():
            return {
                "enabled": False,
                "used_gb": 0.0,
                "max_gb": round(self._max_bytes / (1024**3), 2),
                "free_gb": 0.0,
                "min_free_gb": round(self._min_free_bytes / (1024**3), 2),
                "evictions": self._evictions,
            }
        groups = self._scan_groups()
        total_used = sum(size for _, size, _, _ in groups)
        try:
            free_bytes = shutil.disk_usage(self._root_dir).free
        except OSError:
            free_bytes = 0
        return {
            "enabled": True,
            "files": len(groups),
            "used_gb": round(total_used / (1024**3), 3),
            "max_gb": round(self._max_bytes / (1024**3), 2),
            "free_gb": round(free_bytes / (1024**3), 2),
            "min_free_gb": round(self._min_free_bytes / (1024**3), 2),
            "evictions": self._evictions,
        }
