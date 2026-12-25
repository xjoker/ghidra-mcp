"""持久化 Zstd/zlib 磁盘反编译缓存（SQLite WAL）。

按程序持久化存储 `decompile_function` 生成的 C 文本，避免进程或容器重启后重复调用
原生反编译器。所有 SQLite 与 IO 错误均按尽力而为策略吞掉，绝不影响正常反编译流程。
"""

from __future__ import annotations

from collections import OrderedDict
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
import weakref
import zlib

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover
    _zstd = None

_LOGGER = logging.getLogger(__name__)

_MAX_THREAD_CONNS = 4
_MAX_INITIALIZED_DBS = 4096
_NONE_MAX_INSTRUCTIONS = -1

_ENTRIES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS entries (
    entry_point TEXT NOT NULL,
    max_instructions INT NOT NULL,
    objc_resolved INT NOT NULL,
    generation INT NOT NULL,
    payload BLOB NOT NULL,
    codec TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (entry_point, max_instructions, objc_resolved)
)
"""

_META_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    int_value INT NOT NULL
)
"""

_THREAD_LOCAL = threading.local()
_WRITE_LOCKS_GUARD = threading.Lock()
_WRITE_LOCKS: dict[str, threading.Lock] = {}
_INITIALIZED_DBS_LOCK = threading.Lock()
_INITIALIZED_DBS: set[tuple[int, int]] = set()
_DISK_BUDGETS_LOCK = threading.Lock()
_DISK_BUDGETS: dict[str, weakref.ReferenceType[Any]] = {}


def register_disk_cache_budget(root_dir: Path | None, budget: Any | None) -> None:
    """将工作区目录关联到 DiskCacheBudget，使磁盘反编译缓存读写自动更新 LRU 访问时间。"""

    if root_dir is None:
        return
    try:
        key = str(root_dir.resolve())
    except OSError:
        key = str(root_dir)
    with _DISK_BUDGETS_LOCK:
        if budget is None:
            _DISK_BUDGETS.pop(key, None)
            return
        try:
            _DISK_BUDGETS[key] = weakref.ref(budget)
        except TypeError:
            pass
        if len(_DISK_BUDGETS) > 256:
            dead = [k for k, ref in _DISK_BUDGETS.items() if ref() is None]
            for k in dead:
                _DISK_BUDGETS.pop(k, None)


def _touch_disk_budget(db_path: Path, disk_budget: Any | None = None) -> None:
    budget = disk_budget
    if budget is None:
        try:
            parent_key = str(db_path.parent.resolve())
        except OSError:
            parent_key = str(db_path.parent)
        with _DISK_BUDGETS_LOCK:
            ref = _DISK_BUDGETS.get(parent_key)
            budget = ref() if ref is not None else None
    if budget is not None and callable(touch := getattr(budget, "touch", None)):
        try:
            touch(db_path)
        except Exception:
            pass


def decompile_cache_path(index_path: Path) -> Path:
    """根据 `workspace.search_index_path(program_id)` 推导磁盘反编译缓存路径。"""

    name = index_path.name
    if name.endswith(".mcp_index.sqlite3"):
        prefix = name.removesuffix(".mcp_index.sqlite3")
    else:
        prefix = index_path.stem
    return index_path.with_name(f"{prefix}.mcp_decomp.sqlite3")


def _normalize_max_instructions(max_instructions: int | None) -> int:
    return _NONE_MAX_INSTRUCTIONS if max_instructions is None else int(max_instructions)


def _is_valid_generation(generation: object) -> bool:
    return isinstance(generation, int) and not isinstance(generation, bool) and generation >= 0


def _write_lock_for(path_key: str) -> threading.Lock:
    with _WRITE_LOCKS_GUARD:
        lock = _WRITE_LOCKS.get(path_key)
        if lock is None:
            lock = threading.Lock()
            _WRITE_LOCKS[path_key] = lock
        return lock


def _close_quietly(conn: sqlite3.Connection) -> None:
    try:
        conn.close()
    except Exception:
        pass


def close_thread_connections() -> None:
    """关闭当前线程缓存的全部 SQLite 连接（供测试模拟重启或资源清理使用）。"""

    conns: OrderedDict[str, tuple[tuple[int, int], sqlite3.Connection]] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if not conns:
        return
    while conns:
        _, (_, conn) = conns.popitem()
        _close_quietly(conn)


def _ensure_schema(conn: sqlite3.Connection, st: os.stat_result) -> None:
    file_id = (st.st_dev, st.st_ino)
    if st.st_size > 0:
        with _INITIALIZED_DBS_LOCK:
            if file_id in _INITIALIZED_DBS:
                return
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute(_ENTRIES_SCHEMA_SQL)
    conn.execute(_META_SCHEMA_SQL)
    conn.commit()
    with _INITIALIZED_DBS_LOCK:
        if len(_INITIALIZED_DBS) >= _MAX_INITIALIZED_DBS:
            _INITIALIZED_DBS.clear()
        _INITIALIZED_DBS.add(file_id)


def _get_connection(db_path: Path, *, create: bool) -> sqlite3.Connection | None:
    path_key = str(db_path)
    conns: OrderedDict[str, tuple[tuple[int, int], sqlite3.Connection]] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if conns is None:
        conns = OrderedDict()
        _THREAD_LOCAL.conns = conns

    cached = conns.get(path_key)
    if cached is not None:
        cached_id, conn = cached
        try:
            st = db_path.stat()
            if (st.st_dev, st.st_ino) == cached_id:
                conns.move_to_end(path_key)
                if create:
                    _ensure_schema(conn, st)
                return conn
        except OSError:
            pass
        conns.pop(path_key, None)
        _close_quietly(conn)

    if not create and not db_path.is_file():
        return None

    if create:
        db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(path_key, timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA synchronous = NORMAL")
        st = db_path.stat()
        if create:
            _ensure_schema(conn, st)
            st = db_path.stat()
    except Exception:
        _close_quietly(conn)
        raise

    while len(conns) >= _MAX_THREAD_CONNS:
        _, (_, old_conn) = conns.popitem(last=False)
        _close_quietly(old_conn)
    conns[path_key] = ((st.st_dev, st.st_ino), conn)
    return conn


def _read_meta_state(conn: sqlite3.Connection) -> tuple[int | None, int, int]:
    """返回 `(last_generation, epoch, invalidated)`；旧版无 `meta` 表时安全返回默认值。"""

    try:
        rows = conn.execute(
            "SELECT key, int_value FROM meta WHERE key IN ('last_generation', 'epoch', 'invalidated')"
        ).fetchall()
    except sqlite3.OperationalError:
        return None, 0, 0
    mapping: dict[str, int] = {}
    for k, val in rows:
        if isinstance(k, str) and isinstance(val, int) and not isinstance(val, bool):
            mapping[k] = val
    return mapping.get("last_generation"), mapping.get("epoch", 0), mapping.get("invalidated", 0)


def _compress(c_text: str) -> tuple[bytes, str]:
    raw = c_text.encode("utf-8")
    if _zstd is not None:
        compressor = getattr(_THREAD_LOCAL, "zstd_compressor", None)
        if compressor is None:
            compressor = _zstd.ZstdCompressor(level=3)
            _THREAD_LOCAL.zstd_compressor = compressor
        return compressor.compress(raw), "zstd"
    return zlib.compress(raw, level=6), "zlib"


def _decompress(payload: bytes, codec: str) -> str | None:
    if codec == "zstd":
        if _zstd is None:
            return None
        decompressor = getattr(_THREAD_LOCAL, "zstd_decompressor", None)
        if decompressor is None:
            decompressor = _zstd.ZstdDecompressor()
            _THREAD_LOCAL.zstd_decompressor = decompressor
        return decompressor.decompress(payload).decode("utf-8")
    if codec == "zlib":
        return zlib.decompress(payload).decode("utf-8")
    if codec == "none":
        return payload.decode("utf-8")
    return None


def invalidate_decompile_cache(db_path: Path | None) -> bool:
    """清空指定程序的磁盘反编译缓存并递进持久化 epoch（防止跨进程重启返回陈旧伪代码）。"""

    if db_path is None:
        return False
    try:
        if not db_path.is_file():
            return False
        path_key = str(db_path)
        with _write_lock_for(path_key):
            conn = _get_connection(db_path, create=True)
            if conn is None:
                return False
            _, epoch, _ = _read_meta_state(conn)
            conn.execute("DELETE FROM entries")
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)",
                (("epoch", epoch + 1), ("invalidated", 1)),
            )
            conn.commit()
        return True
    except Exception:
        _LOGGER.debug("失效磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
        return False


def _purge_on_generation_regression(db_path: Path, incoming_gen: int) -> None:
    """当进程重启导致内存中 `generation` 回退（小于磁盘记录代次）或存在未清理失效标记时清空陈旧缓存。"""

    path_key = str(db_path)
    with _write_lock_for(path_key):
        conn = _get_connection(db_path, create=True)
        if conn is None:
            return
        last_gen, epoch, invalidated = _read_meta_state(conn)
        if invalidated or (last_gen is not None and incoming_gen < last_gen):
            conn.execute("DELETE FROM entries")
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)",
                (
                    ("epoch", epoch + 1),
                    ("last_generation", incoming_gen),
                    ("invalidated", 0),
                ),
            )
            conn.commit()


def get_cached_decompile(
    db_path: Path,
    *,
    entry_point: str,
    max_instructions: int | None,
    objc_resolved: bool,
    generation: int,
    disk_budget: Any | None = None,
) -> str | None:
    """从磁盘缓存读取反编译 C 文本；不存在、代次不匹配或发生任何错误时返回 None。"""

    if not _is_valid_generation(generation):
        return None
    req_gen = int(generation)
    try:
        conn = _get_connection(db_path, create=False)
        if conn is None:
            return None
        last_gen, _, invalidated = _read_meta_state(conn)
        if invalidated or (last_gen is not None and req_gen < last_gen):
            _purge_on_generation_regression(db_path, req_gen)
            return None
        row = conn.execute(
            """
            SELECT generation, payload, codec
            FROM entries
            WHERE entry_point = ? AND max_instructions = ? AND objc_resolved = ?
            """,
            (
                str(entry_point),
                _normalize_max_instructions(max_instructions),
                1 if objc_resolved else 0,
            ),
        ).fetchone()
        if row is None:
            return None
        stored_gen, payload, codec = row
        if not (isinstance(stored_gen, int) and not isinstance(stored_gen, bool)):
            return None
        if stored_gen > req_gen:
            _purge_on_generation_regression(db_path, req_gen)
            return None
        if stored_gen != req_gen:
            return None
        if not isinstance(payload, (bytes, bytearray, memoryview)) or not isinstance(codec, str):
            return None
        text = _decompress(bytes(payload), codec)
        if text is not None:
            _touch_disk_budget(db_path, disk_budget)
        return text
    except Exception:
        _LOGGER.debug("读取磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
        return None


def put_cached_decompile(
    db_path: Path,
    *,
    entry_point: str,
    max_instructions: int | None,
    objc_resolved: bool,
    generation: int,
    c_text: str,
    disk_budget: Any | None = None,
) -> None:
    """将反编译 C 文本压缩写入磁盘缓存；任何 SQLite/IO 错误均静默忽略。"""

    if not _is_valid_generation(generation):
        return
    req_gen = int(generation)
    try:
        payload, codec = _compress(c_text)
        path_key = str(db_path)
        with _write_lock_for(path_key):
            conn = _get_connection(db_path, create=True)
            if conn is None:
                return
            last_gen, epoch, invalidated = _read_meta_state(conn)
            if invalidated or (last_gen is not None and req_gen < last_gen):
                conn.execute("DELETE FROM entries")
                epoch += 1
            elif last_gen is None or req_gen > last_gen:
                conn.execute("DELETE FROM entries WHERE generation < ?", (req_gen,))
            conn.execute(
                """
                INSERT OR REPLACE INTO entries (
                    entry_point,
                    max_instructions,
                    objc_resolved,
                    generation,
                    payload,
                    codec,
                    updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry_point),
                    _normalize_max_instructions(max_instructions),
                    1 if objc_resolved else 0,
                    req_gen,
                    sqlite3.Binary(payload),
                    codec,
                    time.time(),
                ),
            )
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)",
                (
                    ("epoch", epoch),
                    ("last_generation", req_gen),
                    ("invalidated", 0),
                ),
            )
            conn.commit()
        _touch_disk_budget(db_path, disk_budget)
    except Exception:
        _LOGGER.debug("写入磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
