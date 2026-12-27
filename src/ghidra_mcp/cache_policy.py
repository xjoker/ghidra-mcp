"""面向超大型目标的全局缓存过期与超量治理策略。"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import shutil
import sys
import threading
import time
from time import monotonic
from typing import Any

from .hardware import detect_hardware_profile

_LOGGER = logging.getLogger(__name__)

def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    if (raw := os.environ.get(name)) is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        _LOGGER.warning("环境变量 %s=%r 不是合法整数，使用默认值 %d", name, raw, default)
        return default
    if not minimum <= value <= maximum:
        _LOGGER.warning("环境变量 %s=%d 超出范围 [%d, %d]，已钳制", name, value, minimum, maximum)
        return max(minimum, min(maximum, value))
    return value

@dataclass(frozen=True, slots=True)
class CacheLimits:
    decompiler_pool_max: int = 24
    decompiler_idle_seconds: int = 120
    decompiler_max_uses: int = 200
    artifact_cache_max_mb: int = 4096
    artifact_idle_seconds: int = 1800
    disk_index_max_gb: int = 50
    disk_min_free_gb: int = 10
    max_open_programs: int = 8
    program_idle_seconds: int = 1800
    @classmethod
    def from_env(cls) -> CacheLimits:
        p = detect_hardware_profile()
        specs = (
            ("decompiler_pool_max", "GHIDRA_MCP_DECOMPILER_POOL_MAX", p.decompiler_live_limit, 1, 64),
            ("decompiler_idle_seconds", "GHIDRA_MCP_DECOMPILER_IDLE_SECONDS", 120, 10, 86400),
            ("decompiler_max_uses", "GHIDRA_MCP_DECOMPILER_MAX_USES", 200, 0, 100000),
            ("artifact_cache_max_mb", "GHIDRA_MCP_CACHE_MAX_MB", p.artifact_cache_max_mb, 64, 65536),
            ("artifact_idle_seconds", "GHIDRA_MCP_CACHE_IDLE_SECONDS", 1800, 30, 86400),
            ("disk_index_max_gb", "GHIDRA_MCP_INDEX_MAX_GB", p.disk_index_max_gb, 1, 10000),
            ("disk_min_free_gb", "GHIDRA_MCP_DISK_MIN_FREE_GB", p.disk_min_free_gb, 1, 1000),
            ("max_open_programs", "GHIDRA_MCP_MAX_OPEN_PROGRAMS", max(4, min(16, int(p.memory_gib // 4))), 0, 256),
            ("program_idle_seconds", "GHIDRA_MCP_PROGRAM_IDLE_SECONDS", 1800, 0, 86400),
        )
        return cls(**{f: _env_int(env, d, minimum=lo, maximum=hi) for f, env, d, lo, hi in specs})

def estimate_bytes(obj: Any, *, _depth: int = 0) -> int:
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
        if not (n := len(obj)):
            return sys.getsizeof(obj)
        sc = min(n, 16)
        sampled = [estimate_bytes(obj[i], _depth=_depth + 1) for i in range(0, n, max(1, n // sc))][:sc]
        return int(sys.getsizeof(obj) + (sum(sampled) / len(sampled)) * n)
    if isinstance(obj, dict):
        if not (n := len(obj)):
            return sys.getsizeof(obj)
        sc = min(n, 16)
        total = sum(estimate_bytes(k, _depth=_depth + 1) + estimate_bytes(v, _depth=_depth + 1) for _, (k, v) in zip(range(sc), obj.items(), strict=False))
        return int(sys.getsizeof(obj) + (total / sc) * n)
    return max(256, sys.getsizeof(obj))

@dataclass(slots=True)
class _PooledDecompiler:
    key: tuple[str, int | None]
    decompiler: Any
    last_used: float

class GlobalDecompilerPool:
    """跨程序全局有界 DecompInterface 池：总存活上限 + LRU 驱逐 + 空闲 TTL 回收。"""
    def __init__(self, *, max_total: int | None = None, idle_seconds: float = 120.0, max_uses: int = 200) -> None:
        self._max_total = max(1, detect_hardware_profile().decompiler_live_limit if max_total is None else int(max_total))
        self._idle_seconds, self._max_uses = max(1.0, float(idle_seconds)), max(0, int(max_uses))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._in_use, self._next_id = 0, 1
        self._idle: OrderedDict[int, _PooledDecompiler] = OrderedDict()
        self._by_key: dict[tuple[str, int | None], list[int]] = {}
        self._use_counts: dict[int, int] = {}
        self._hits = self._misses = self._evictions = self._recycled = 0
        self._lifecycle_lock = threading.Lock()
        self._stop_event: threading.Event = threading.Event()
        self._reaper: threading.Thread | None = None
        self._reap_hooks: list[Any] = []
    def start_reaper(self, *, interval_seconds: float = 30.0) -> None:
        eff_interval = max(0.005, float(interval_seconds))
        with self._lifecycle_lock:
            with self._lock:
                existing = self._reaper
                existing_stop = self._stop_event
            if existing is not None and existing.is_alive():
                if existing_stop.is_set() and existing is not threading.current_thread():
                    existing.join(timeout=1.0)
                if existing.is_alive():
                    return
            stop_event = threading.Event()
            def _loop(local_stop: threading.Event = stop_event) -> None:
                try:
                    from .runtime import ensure_context_class_loader
                    ensure_context_class_loader()
                except Exception:
                    pass
                try:
                    while not local_stop.wait(eff_interval):
                        if local_stop.is_set():
                            break
                        self.reap_expired()
                        for hook in tuple(self._reap_hooks):
                            with suppress(Exception):
                                hook()
                        if local_stop.is_set():
                            break
                finally:
                    with suppress(Exception):
                        from .runtime import _detach_current_thread_from_jvm
                        _detach_current_thread_from_jvm()
            reaper = threading.Thread(target=_loop, name="ghidra-mcp-decompiler-reaper", daemon=True)
            with self._lock:
                self._stop_event = stop_event
                self._reaper = reaper
            reaper.start()
    def stop_reaper(self, *, timeout: float = 5.0) -> None:
        with self._lifecycle_lock:
            with self._lock:
                reaper = self._reaper
                stop_event = self._stop_event
            stop_event.set()
            if reaper is not None and reaper.is_alive() and reaper is not threading.current_thread():
                reaper.join(timeout=max(0.0, float(timeout)))
            with self._lock:
                if self._reaper is reaper and (reaper is None or not reaper.is_alive()):
                    self._reaper = None
    def _safe_dispose(self, instances: Iterable[Any]) -> None:
        for decompiler in instances:
            try:
                decompiler.dispose()
            except Exception:
                _LOGGER.warning("释放池化 DecompInterface 失败", exc_info=True)
    def _unlink_idle_locked(self, entry_id: int, entry: _PooledDecompiler) -> Any:
        if (bucket := self._by_key.get(entry.key)) is not None:
            with suppress(ValueError):
                bucket.remove(entry_id)
            if not bucket:
                self._by_key.pop(entry.key, None)
        self._use_counts.pop(id(entry.decompiler), None)
        self._evictions += 1
        return entry.decompiler
    def _pop_expired_locked(self, now: float) -> list[Any]:
        expired, cutoff = [], now - self._idle_seconds
        while self._idle:
            entry_id, entry = next(iter(self._idle.items()))
            if entry.last_used > cutoff:
                break
            self._idle.pop(entry_id)
            expired.append(self._unlink_idle_locked(entry_id, entry))
        return expired
    def _evict_for_capacity_locked(self, to_dispose: list[Any]) -> None:
        while self._idle and (self._in_use + len(self._idle)) >= self._max_total:
            to_dispose.append(self._unlink_idle_locked(*self._idle.popitem(last=False)))
    def reap_expired(self, *, now: float | None = None) -> int:
        with self._cond:
            if expired := self._pop_expired_locked(monotonic() if now is None else now):
                self._cond.notify_all()
        if expired:
            self._safe_dispose(expired)
            _LOGGER.info("空闲 TTL 回收 %d 个 DecompInterface 子进程", len(expired))
        return len(expired)
    def checkout(self, program_id: str, max_instructions: int | None = None, *, now: float | None = None, timeout: float | None = None) -> Any | None:
        key, deadline, to_dispose, chosen = (program_id, max_instructions), (None if timeout is None else monotonic() + max(0.0, float(timeout))), [], None
        with self._cond:
            while True:
                to_dispose.extend(self._pop_expired_locked(monotonic() if now is None else now))
                bucket = self._by_key.get(key)
                while bucket:
                    if (entry := self._idle.pop(bucket.pop(), None)) is not None:
                        chosen = entry.decompiler
                        break
                if bucket is not None and not bucket:
                    self._by_key.pop(key, None)
                if chosen is not None:
                    self._in_use, self._hits = self._in_use + 1, self._hits + 1
                    break
                self._evict_for_capacity_locked(to_dispose)
                if (self._in_use + len(self._idle)) < self._max_total:
                    self._in_use, self._misses = self._in_use + 1, self._misses + 1
                    break
                if deadline is not None:
                    if (rem := deadline - monotonic()) <= 0:
                        if to_dispose:
                            self._cond.notify_all()
                        raise TimeoutError(f"Decompiler pool exhausted (max_total={self._max_total}, in_use={self._in_use})")
                    self._cond.wait(timeout=rem)
                else:
                    self._cond.wait()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return chosen
    def _put_idle(self, program_id: str, max_instructions: int | None, decompiler: Any, *, decrement_in_use: bool, now: float | None = None) -> bool:
        ts, key, to_dispose, accepted = (monotonic() if now is None else now), (program_id, max_instructions), [], False
        with self._cond:
            to_dispose.extend(self._pop_expired_locked(ts))
            if decrement_in_use and self._in_use > 0:
                self._in_use -= 1
            uses = (self._use_counts.get(id(decompiler), 0) + 1) if decrement_in_use else 0
            if decrement_in_use and self._max_uses > 0 and uses >= self._max_uses:
                self._use_counts.pop(id(decompiler), None)
                self._recycled += 1
                to_dispose.append(decompiler)
            else:
                self._evict_for_capacity_locked(to_dispose)
                if (self._in_use + len(self._idle)) < self._max_total:
                    entry_id, self._next_id = self._next_id, self._next_id + 1
                    self._idle[entry_id] = _PooledDecompiler(key, decompiler, ts)
                    self._by_key.setdefault(key, []).append(entry_id)
                    if decrement_in_use:
                        self._use_counts[id(decompiler)] = uses
                    accepted = True
                else:
                    self._use_counts.pop(id(decompiler), None)
                    to_dispose.append(decompiler)
                    self._evictions += 1
            self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return accepted
    def checkin(self, program_id: str, max_instructions: int | None, decompiler: Any, *, now: float | None = None) -> bool:
        return self._put_idle(program_id, max_instructions, decompiler, decrement_in_use=True, now=now)
    def return_idle(self, program_id: str, max_instructions: int | None, decompiler: Any, *, now: float | None = None) -> bool:
        return self._put_idle(program_id, max_instructions, decompiler, decrement_in_use=False, now=now)
    def release_slot(self, decompiler: Any | None = None) -> None:
        with self._cond:
            if decompiler is not None:
                self._use_counts.pop(id(decompiler), None)
            if self._in_use > 0:
                self._in_use -= 1
            self._cond.notify_all()
        if decompiler is not None:
            self._safe_dispose((decompiler,))
    def dispose_program(self, program_id: str) -> int:
        to_dispose: list[Any] = []
        with self._cond:
            for key in [k for k in self._by_key if k[0] == program_id]:
                for eid in self._by_key.pop(key, []):
                    if (entry := self._idle.pop(eid, None)) is not None:
                        self._use_counts.pop(id(entry.decompiler), None)
                        to_dispose.append(entry.decompiler)
            if to_dispose:
                self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return len(to_dispose)
    def dispose_all(self) -> int:
        self.stop_reaper()
        with self._cond:
            to_dispose = [e.decompiler for e in self._idle.values()]
            self._idle.clear()
            self._by_key.clear()
            self._use_counts.clear()
            self._cond.notify_all()
        if to_dispose:
            self._safe_dispose(to_dispose)
        return len(to_dispose)
    def stats(self) -> dict[str, int]:
        with self._lock:
            idle = len(self._idle)
            return {"idle": idle, "in_use": self._in_use, "live": self._in_use + idle, "max_total": self._max_total, "idle_seconds": int(self._idle_seconds), "max_uses": self._max_uses, "hits": self._hits, "misses": self._misses, "evictions": self._evictions, "recycled": self._recycled}

@dataclass(slots=True)
class _ArtifactEntry:
    value: Any
    size_bytes: int
    last_used: float

class BoundedArtifactCache:
    """带全局字节预算 LRU + 空闲 TTL 的只读对象缓存。"""
    def __init__(self, *, max_bytes: int, idle_seconds: float = 1800.0) -> None:
        self._max_bytes, self._idle_seconds, self._lock = max(1024 * 1024, int(max_bytes)), max(1.0, float(idle_seconds)), threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _ArtifactEntry] = OrderedDict()
        self._used_bytes = self._hits = self._misses = self._evictions = 0
    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - self._idle_seconds
        while self._entries:
            key, entry = next(iter(self._entries.items()))
            if entry.last_used > cutoff:
                break
            self._entries.pop(key)
            self._used_bytes -= entry.size_bytes
            self._evictions += 1
    def _drop_keys_locked(self, keys: Iterable[tuple[str, str]]) -> None:
        for key in keys:
            if (ex := self._entries.pop(key, None)) is not None:
                self._used_bytes -= ex.size_bytes
    def get(self, key: tuple[str, str], *, now: float | None = None) -> tuple[bool, Any]:
        ts = monotonic() if now is None else now
        with self._lock:
            self._evict_expired_locked(ts)
            if (entry := self._entries.get(key)) is None:
                self._misses += 1
                return False, None
            entry.last_used = ts
            self._entries.move_to_end(key)
            self._hits += 1
            return True, entry.value
    def put(self, key: tuple[str, str], value: Any, *, size_bytes: int | None = None, now: float | None = None) -> bool:
        ts, size = (monotonic() if now is None else now), (estimate_bytes(value) if size_bytes is None else max(0, int(size_bytes)))
        if size > self._max_bytes:
            self.pop_key(key)
            return False
        with self._lock:
            self._evict_expired_locked(ts)
            self._drop_keys_locked((key,))
            while self._entries and self._used_bytes + size > self._max_bytes:
                self._used_bytes -= self._entries.popitem(last=False)[1].size_bytes
                self._evictions += 1
            self._entries[key] = _ArtifactEntry(value, size, ts)
            self._used_bytes += size
        return True
    def reap_expired(self, *, now: float | None = None) -> int:
        with self._lock:
            before = self._evictions
            self._evict_expired_locked(monotonic() if now is None else now)
            return self._evictions - before
    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._entries
    def pop_key(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._drop_keys_locked((key,))
    def clear_prefix(self, program_id: str, prefix: str) -> None:
        with self._lock:
            self._drop_keys_locked([k for k in self._entries if k[0] == program_id and k[1].startswith(prefix)])
    def clear_program(self, program_id: str) -> None:
        with self._lock:
            self._drop_keys_locked([k for k in self._entries if k[0] == program_id])
    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"entries": len(self._entries), "used_mb": round(self._used_bytes / (1024 * 1024), 2), "max_mb": round(self._max_bytes / (1024 * 1024), 2), "hits": self._hits, "misses": self._misses, "evictions": self._evictions}

def _parse_tmp_pid(name: str) -> int | None:
    marker = ".tmp."
    idx = name.rfind(marker)
    if idx < 0:
        return None
    parts = name[idx + len(marker) :].split(".")
    if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
        return None
    try:
        pid = int(parts[0])
        return pid if pid > 0 else None
    except ValueError:
        return None


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def cleanup_dead_pid_temp_files(root_dir: Path | None, *, patterns: Iterable[str] | None = None) -> int:
    """Remove orphaned ``*.tmp.<pid>.<tid>`` cache temp files whose owner PID is no longer alive."""
    if root_dir is None or not root_dir.is_dir():
        return 0
    removed = 0
    pats = tuple(patterns) if patterns is not None else tuple(f"{p}.tmp.*" for p in DiskCacheBudget._PATTERNS)
    for pat in pats:
        for candidate in root_dir.glob(pat):
            if not candidate.is_file():
                continue
            pid = _parse_tmp_pid(candidate.name)
            if pid is not None and not is_pid_alive(pid):
                with suppress(OSError):
                    candidate.unlink(missing_ok=True)
                    removed += 1
    return removed


class DiskCacheBudget:
    """管理持久化 SQLite 索引与 mmap 内存镜像的磁盘总量上限 + 最小剩余空间双阈值 LRU。"""
    _TOUCH_THROTTLE_SECONDS = 60.0
    _PATTERNS = ("*.mcp_index.sqlite3", "*.mcp_decomp.sqlite3", "*.mcp_mem.bin", "*.mcp_xrefs.bin", "*.mcp_seeds.json")
    def __init__(self, root_dir: Path | None, *, max_bytes: int = 50 * 1024 * 1024 * 1024, min_free_bytes: int = 10 * 1024 * 1024 * 1024) -> None:
        self._root_dir, self._max_bytes, self._min_free_bytes = root_dir, max(64 * 1024 * 1024, int(max_bytes)), max(0, int(min_free_bytes))
        self._lock, self._last_touch, self._evictions = threading.Lock(), {}, 0
        self._touch_lock = threading.Lock()
        cleanup_dead_pid_temp_files(self._root_dir)
    def touch(self, path: Path) -> None:
        now, key = monotonic(), str(path)
        with self._touch_lock:
            if now - self._last_touch.get(key, 0.0) < self._TOUCH_THROTTLE_SECONDS:
                return
            self._last_touch[key] = now
        with suppress(OSError):
            st = path.stat()
            os.utime(path, ns=(time.time_ns(), st.st_mtime_ns))
    @staticmethod
    def _group_files(primary: Path) -> list[Path]:
        text = str(primary)
        if text.endswith((".mcp_index.sqlite3", ".mcp_decomp.sqlite3")):
            return [primary, Path(f"{text}-wal"), Path(f"{text}-shm")]
        return [primary, Path(text.removesuffix(".mcp_mem.bin") + ".mcp_mem.meta.json")] if text.endswith(".mcp_mem.bin") else [primary]
    def _free_bytes(self, fallback: int) -> int:
        try:
            assert self._root_dir is not None
            return shutil.disk_usage(self._root_dir).free
        except OSError:
            return fallback
    def _scan_groups(self) -> list[tuple[float, int, Path, list[Path]]]:
        if self._root_dir is None or not self._root_dir.is_dir():
            return []
        groups: list[tuple[float, int, Path, list[Path]]] = []
        for pattern in self._PATTERNS:
            for primary in self._root_dir.glob(pattern):
                if primary.is_file():
                    files = [p for p in self._group_files(primary) if p.is_file()]
                    with suppress(OSError):
                        st = primary.stat()
                        groups.append((max(st.st_atime, st.st_mtime), sum(p.stat().st_size for p in files), primary, files))
        return sorted(groups, key=lambda item: item[0])
    def enforce(self, *, protected: Iterable[Path] = ()) -> int:
        if self._root_dir is None or not self._root_dir.is_dir():
            return 0
        protected_resolved, evicted_groups = {p.resolve() for p in protected}, 0
        with self._lock:
            cleanup_dead_pid_temp_files(self._root_dir)
            groups = self._scan_groups()
            total_used, free_bytes = sum(s for _, s, _, _ in groups), self._free_bytes(self._min_free_bytes + 1)
            for _, size, primary, files in groups:
                if total_used <= self._max_bytes and free_bytes >= self._min_free_bytes:
                    break
                if primary.resolve() in protected_resolved:
                    continue
                removed_any = False
                for candidate in files:
                    with suppress(OSError):
                        candidate.unlink(missing_ok=True)
                        removed_any = True
                if removed_any:
                    total_used, free_bytes, evicted_groups, self._evictions = max(0, total_used - size), free_bytes + size, evicted_groups + 1, self._evictions + 1
                    _LOGGER.info("磁盘缓存配额 LRU 淘汰 %s（释放 %.1f MB）", primary.name, size / (1024 * 1024))
        return evicted_groups
    def stats(self) -> dict[str, Any]:
        base = {"max_gb": round(self._max_bytes / (1024**3), 2), "min_free_gb": round(self._min_free_bytes / (1024**3), 2), "evictions": self._evictions}
        if self._root_dir is None or not self._root_dir.is_dir():
            return {"enabled": False, "used_gb": 0.0, "free_gb": 0.0, **base}
        groups = self._scan_groups()
        return {"enabled": True, "files": len(groups), "used_gb": round(sum(s for _, s, _, _ in groups) / (1024**3), 3), "free_gb": round(self._free_bytes(0) / (1024**3), 2), **base}
