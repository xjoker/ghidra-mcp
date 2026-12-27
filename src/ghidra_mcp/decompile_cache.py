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
_CACHE_SCHEMA_VERSION = 2

_ENTRIES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS entries (
    entry_point TEXT NOT NULL,
    max_instructions INT NOT NULL,
    objc_resolved INT NOT NULL,
    generation INT NOT NULL,
    payload BLOB NOT NULL,
    codec TEXT NOT NULL,
    updated_at REAL NOT NULL,
    epoch INT NOT NULL DEFAULT 0,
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
_EPOCH_STATE_LOCK = threading.Lock()
_UNTRUSTED_PATHS: set[str] = set()
_MIN_TRUSTED_EPOCHS: dict[str, int] = {}


def _canonical_path_key(db_path: Path) -> str:
    try:
        return str(db_path.resolve())
    except OSError:
        return os.path.abspath(str(db_path))


def _untrusted_marker_path(db_path: Path) -> Path:
    return Path(f"{db_path}.untrusted")


def _has_persistent_untrusted_marker(db_path: Path) -> bool:
    marker = _untrusted_marker_path(db_path)
    try:
        return marker.exists() or marker.is_symlink()
    except OSError:
        return True


def _persist_untrusted_marker(db_path: Path) -> bool:
    marker = _untrusted_marker_path(db_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(marker), flags, 0o600)
        try:
            os.write(fd, f"untrusted:{time.time_ns()}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            dfd = os.open(str(marker.parent), dir_flags)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
        return _has_persistent_untrusted_marker(db_path)
    except OSError:
        return False


def _remove_untrusted_marker(db_path: Path) -> bool:
    marker = _untrusted_marker_path(db_path)
    try:
        if not marker.exists() and not marker.is_symlink():
            return True
        marker.unlink(missing_ok=True)
        return not (marker.exists() or marker.is_symlink())
    except OSError:
        return False


def _is_marked_untrusted(canon_key: str) -> bool:
    with _EPOCH_STATE_LOCK:
        return canon_key in _UNTRUSTED_PATHS


def _get_min_trusted_epoch(canon_key: str) -> int:
    with _EPOCH_STATE_LOCK:
        return _MIN_TRUSTED_EPOCHS.get(canon_key, 0)


def _observe_trusted_epoch(canon_key: str, epoch: int) -> None:
    if epoch <= 0:
        return
    with _EPOCH_STATE_LOCK:
        prev = _MIN_TRUSTED_EPOCHS.get(canon_key, 0)
        if epoch > prev:
            _MIN_TRUSTED_EPOCHS[canon_key] = epoch


def _bump_min_trusted_epoch(canon_key: str, floor: int = 0) -> int:
    with _EPOCH_STATE_LOCK:
        nxt = max(1, _MIN_TRUSTED_EPOCHS.get(canon_key, 0) + 1, floor)
        _MIN_TRUSTED_EPOCHS[canon_key] = nxt
        return nxt


def _mark_untrusted(canon_key: str) -> None:
    with _EPOCH_STATE_LOCK:
        _UNTRUSTED_PATHS.add(canon_key)
        _MIN_TRUSTED_EPOCHS[canon_key] = max(1, _MIN_TRUSTED_EPOCHS.get(canon_key, 0) + 1)


def _clear_untrusted(canon_key: str, committed_epoch: int) -> None:
    with _EPOCH_STATE_LOCK:
        _UNTRUSTED_PATHS.discard(canon_key)
        if committed_epoch > _MIN_TRUSTED_EPOCHS.get(canon_key, 0):
            _MIN_TRUSTED_EPOCHS[canon_key] = committed_epoch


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


def _evict_thread_connection(db_path: Path) -> None:
    conns: OrderedDict[str, tuple[tuple[int, int], sqlite3.Connection]] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if not conns:
        return
    cached = conns.pop(str(db_path), None)
    if cached is not None:
        with _INITIALIZED_DBS_LOCK:
            _INITIALIZED_DBS.discard(cached[0])
        _close_quietly(cached[1])


def _entries_has_epoch_column(conn: sqlite3.Connection) -> bool:
    try:
        cols = conn.execute("PRAGMA table_info(entries)").fetchall()
    except sqlite3.OperationalError:
        return False
    return any(len(c) >= 2 and str(c[1]) == "epoch" for c in cols)


def _read_full_meta_state(conn: sqlite3.Connection) -> tuple[int | None, int | None, int, int]:
    """返回 `(schema_version, last_generation, epoch, invalidated)`；旧版无 `meta` 表时安全返回默认值。"""

    try:
        rows = conn.execute(
            "SELECT key, int_value FROM meta WHERE key IN ('schema_version', 'last_generation', 'epoch', 'invalidated')"
        ).fetchall()
    except sqlite3.OperationalError:
        return None, None, 0, 0
    mapping: dict[str, int] = {}
    for k, val in rows:
        if isinstance(k, str) and isinstance(val, int) and not isinstance(val, bool):
            mapping[k] = val
    return (
        mapping.get("schema_version"),
        mapping.get("last_generation"),
        mapping.get("epoch", 0),
        mapping.get("invalidated", 0),
    )


def _read_meta_state(conn: sqlite3.Connection) -> tuple[int | None, int, int]:
    """返回 `(last_generation, epoch, invalidated)`；旧版无 `meta` 表时安全返回默认值。"""

    _, last_gen, epoch, invalidated = _read_full_meta_state(conn)
    return last_gen, epoch, invalidated


def _is_trusted_meta(
    schema_version: int | None,
    last_gen: int | None,
    epoch: int,
    *,
    min_trusted_epoch: int = 0,
) -> bool:
    return (
        schema_version == _CACHE_SCHEMA_VERSION
        and last_gen is not None
        and last_gen >= 0
        and epoch >= max(1, min_trusted_epoch)
    )


def _sealable_generation(conn: sqlite3.Connection, canon_key: str) -> tuple[int, int] | None:
    schema_ver, last_gen, epoch, invalidated = _read_full_meta_state(conn)
    if invalidated:
        return None
    if not _is_trusted_meta(
        schema_ver,
        last_gen,
        epoch,
        min_trusted_epoch=_get_min_trusted_epoch(canon_key),
    ):
        return None
    assert last_gen is not None
    return last_gen, epoch


def seal_decompile_cache(db_path: Path | None, generation: int) -> bool:
    """在干净关闭程序后为当前代次的磁盘反编译缓存写入一次性 clean_generation 封签。"""

    if db_path is None or not _is_valid_generation(generation):
        return False
    req_gen = int(generation)
    canon_key = _canonical_path_key(db_path)
    if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
        return False
    try:
        if not db_path.is_file():
            return False
    except OSError:
        return False
    conn: sqlite3.Connection | None = None
    try:
        path_key = str(db_path)
        with _write_lock_for(path_key):
            if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
                return False
            conn = _get_connection(db_path, create=False)
            if conn is None:
                return False
            sealable = _sealable_generation(conn, canon_key)
            if sealable is None or sealable[0] != req_gen:
                return False
            _, epoch = sealable
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, int_value) VALUES ('clean_generation', ?)",
                (req_gen,),
            )
            conn.commit()
            _evict_thread_connection(db_path)
            _observe_trusted_epoch(canon_key, epoch)
            return True
    except Exception:
        try:
            if conn is not None and conn.in_transaction:
                conn.rollback()
        except Exception:
            pass
        _evict_thread_connection(db_path)
        _LOGGER.debug("封签磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
        return False


def consume_decompile_seal(db_path: Path | None) -> int | None:
    """消费并持久化删除一次性 clean_generation 封签；有效时返回可信代次下限，否则返回 None。"""

    if db_path is None:
        return None
    canon_key = _canonical_path_key(db_path)
    if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
        return None
    try:
        if not db_path.is_file():
            return None
    except OSError:
        return None
    conn: sqlite3.Connection | None = None
    try:
        path_key = str(db_path)
        with _write_lock_for(path_key):
            if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
                return None
            conn = _get_connection(db_path, create=False)
            if conn is None:
                return None
            try:
                row = conn.execute(
                    "SELECT int_value FROM meta WHERE key = 'clean_generation'"
                ).fetchone()
            except sqlite3.OperationalError:
                return None
            if row is None or len(row) != 1:
                return None
            row_val = row[0]
            sealable = _sealable_generation(conn, canon_key)
            try:
                conn.execute("PRAGMA synchronous = FULL")
                conn.execute("DELETE FROM meta WHERE key = 'clean_generation'")
                conn.commit()
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.rollback()
                except Exception:
                    pass
                _evict_thread_connection(db_path)
                quarantine_decompile_cache(db_path)
                _LOGGER.debug("持久化删除磁盘反编译缓存封签失败，已隔离 (%s)", db_path, exc_info=True)
                return None
            try:
                conn.execute("PRAGMA synchronous = NORMAL")
            except Exception:
                pass
            _evict_thread_connection(db_path)
            if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
                return None
            if sealable is None:
                return None
            last_gen, epoch = sealable
            if isinstance(row_val, int) and not isinstance(row_val, bool) and row_val == last_gen:
                _observe_trusted_epoch(canon_key, epoch)
                return last_gen
            return None
    except Exception:
        _evict_thread_connection(db_path)
        _LOGGER.debug("消费磁盘反编译缓存封签失败 (%s)", db_path, exc_info=True)
        return None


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


def quarantine_decompile_cache(db_path: Path | None) -> bool:
    """将失效失败或不可信的磁盘反编译缓存标记为不可信并尝试隔离/删除底层 SQLite 文件（或持久化 .untrusted 标记）。"""

    if db_path is None:
        return False
    canon_key = _canonical_path_key(db_path)
    _mark_untrusted(canon_key)
    _evict_thread_connection(db_path)
    try:
        st = db_path.stat()
        with _INITIALIZED_DBS_LOCK:
            _INITIALIZED_DBS.discard((st.st_dev, st.st_ino))
    except OSError:
        pass
    unlinked_all = True
    for sfx in ("", "-wal", "-shm"):
        cand = Path(f"{db_path}{sfx}")
        try:
            if not cand.exists() and not cand.is_symlink():
                continue
            cand.unlink(missing_ok=True)
        except OSError:
            try:
                quarantined = cand.with_name(f".{cand.name}.quarantine.{os.getpid()}.{time.time_ns()}")
                os.replace(cand, quarantined)
                try:
                    quarantined.unlink(missing_ok=True)
                except OSError:
                    pass
            except OSError:
                unlinked_all = False
    if unlinked_all:
        _remove_untrusted_marker(db_path)
        return True
    return _persist_untrusted_marker(db_path)


def invalidate_decompile_cache(db_path: Path | None) -> bool:
    """清空指定程序的磁盘反编译缓存并递进持久化 epoch（防止跨进程重启返回陈旧伪代码）。"""

    if db_path is None:
        return False
    canon_key = _canonical_path_key(db_path)
    try:
        file_exists = db_path.is_file()
    except OSError:
        _mark_untrusted(canon_key)
        _persist_untrusted_marker(db_path)
        return False
    if not file_exists:
        try:
            has_wal_or_shm = Path(f"{db_path}-wal").exists() or Path(f"{db_path}-shm").exists()
        except OSError:
            has_wal_or_shm = True
        if has_wal_or_shm:
            quarantine_decompile_cache(db_path)
        else:
            _remove_untrusted_marker(db_path)
            _bump_min_trusted_epoch(canon_key)
        return False
    target_epoch = _bump_min_trusted_epoch(canon_key)
    try:
        path_key = str(db_path)
        with _write_lock_for(path_key):
            conn = _get_connection(db_path, create=True)
            if conn is None:
                _mark_untrusted(canon_key)
                _persist_untrusted_marker(db_path)
                return False
            schema_ver, _, epoch, _ = _read_full_meta_state(conn)
            new_epoch = max(1, epoch + 1, target_epoch)
            if schema_ver != _CACHE_SCHEMA_VERSION or not _entries_has_epoch_column(conn):
                conn.execute("DROP TABLE IF EXISTS entries")
                conn.execute(_ENTRIES_SCHEMA_SQL)
            else:
                conn.execute("DELETE FROM entries")
            conn.execute(_META_SCHEMA_SQL)
            conn.execute("DELETE FROM meta WHERE key = 'clean_generation'")
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)",
                (
                    ("schema_version", _CACHE_SCHEMA_VERSION),
                    ("epoch", new_epoch),
                    ("invalidated", 1),
                ),
            )
            conn.commit()
        if not _remove_untrusted_marker(db_path):
            _mark_untrusted(canon_key)
            return False
        _clear_untrusted(canon_key, new_epoch)
        return True
    except Exception:
        _mark_untrusted(canon_key)
        _evict_thread_connection(db_path)
        _persist_untrusted_marker(db_path)
        _LOGGER.debug("失效磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
        return False


def _purge_stale_or_untrusted_db(db_path: Path, incoming_gen: int | None) -> None:
    """清空旧版无可信元数据、已标记失效或代次回退的陈旧反编译缓存。"""

    path_key = str(db_path)
    canon_key = _canonical_path_key(db_path)
    with _write_lock_for(path_key):
        conn = _get_connection(db_path, create=True)
        if conn is None:
            return
        try:
            schema_ver, last_gen, epoch, invalidated = _read_full_meta_state(conn)
            min_epoch = _get_min_trusted_epoch(canon_key)
            trusted = _is_trusted_meta(schema_ver, last_gen, epoch, min_trusted_epoch=min_epoch)
            needs_purge = (
                (not trusted)
                or bool(invalidated)
                or (incoming_gen is None)
                or (last_gen is not None and incoming_gen < last_gen)
            )
            if not needs_purge:
                return
            new_epoch = max(1, epoch + 1, min_epoch)
            if schema_ver != _CACHE_SCHEMA_VERSION or not _entries_has_epoch_column(conn):
                conn.execute("DROP TABLE IF EXISTS entries")
                conn.execute(_ENTRIES_SCHEMA_SQL)
            else:
                conn.execute("DELETE FROM entries")
            conn.execute(_META_SCHEMA_SQL)
            conn.execute("DELETE FROM meta WHERE key = 'clean_generation'")
            if incoming_gen is not None and trusted:
                meta_rows: tuple[tuple[str, int], ...] = (
                    ("schema_version", _CACHE_SCHEMA_VERSION),
                    ("epoch", new_epoch),
                    ("last_generation", incoming_gen),
                    ("invalidated", 0),
                )
            else:
                conn.execute("DELETE FROM meta WHERE key = 'last_generation'")
                meta_rows = (
                    ("schema_version", _CACHE_SCHEMA_VERSION),
                    ("epoch", new_epoch),
                    ("invalidated", 1),
                )
            conn.executemany("INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)", meta_rows)
            conn.commit()
            _observe_trusted_epoch(canon_key, new_epoch)
        except Exception:
            try:
                if conn.in_transaction:
                    conn.rollback()
            except Exception:
                pass
            _evict_thread_connection(db_path)
            raise


def get_cached_decompile(
    db_path: Path,
    *,
    entry_point: str,
    max_instructions: int | None,
    objc_resolved: bool,
    generation: int,
    disk_budget: Any | None = None,
) -> str | None:
    """从磁盘缓存读取反编译 C 文本；不存在、无受信元数据、epoch/代次不匹配或出错时返回 None。"""

    if not _is_valid_generation(generation):
        return None
    req_gen = int(generation)
    canon_key = _canonical_path_key(db_path)
    if _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path):
        _mark_untrusted(canon_key)
        return None
    try:
        conn = _get_connection(db_path, create=False)
        if conn is None:
            return None
        schema_ver, last_gen, meta_epoch, invalidated = _read_full_meta_state(conn)
        min_epoch = _get_min_trusted_epoch(canon_key)
        trusted = _is_trusted_meta(schema_ver, last_gen, meta_epoch, min_trusted_epoch=min_epoch)
        if not trusted or invalidated or (last_gen is not None and req_gen < last_gen):
            try:
                _purge_stale_or_untrusted_db(db_path, req_gen if trusted else None)
            except Exception:
                _mark_untrusted(canon_key)
            return None
        _observe_trusted_epoch(canon_key, meta_epoch)
        row = conn.execute(
            """
            SELECT generation, epoch, payload, codec
            FROM entries
            WHERE entry_point = ? AND max_instructions = ? AND objc_resolved = ?
            """,
            (
                str(entry_point),
                _normalize_max_instructions(max_instructions),
                1 if objc_resolved else 0,
            ),
        ).fetchone()
        if row is None or len(row) != 4:
            return None
        stored_gen, stored_epoch, payload, codec = row
        if not (isinstance(stored_gen, int) and not isinstance(stored_gen, bool)):
            return None
        if not (isinstance(stored_epoch, int) and not isinstance(stored_epoch, bool)):
            return None
        if stored_gen > req_gen:
            try:
                _purge_stale_or_untrusted_db(db_path, req_gen)
            except Exception:
                _mark_untrusted(canon_key)
            return None
        if stored_gen != req_gen or stored_epoch != meta_epoch or stored_epoch < max(1, min_epoch):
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
    canon_key = _canonical_path_key(db_path)
    try:
        payload, codec = _compress(c_text)
        path_key = str(db_path)
        with _write_lock_for(path_key):
            conn = _get_connection(db_path, create=True)
            if conn is None:
                return
            schema_ver, last_gen, meta_epoch, invalidated = _read_full_meta_state(conn)
            was_untrusted = _is_marked_untrusted(canon_key) or _has_persistent_untrusted_marker(db_path)
            min_epoch = _get_min_trusted_epoch(canon_key)
            has_epoch_col = _entries_has_epoch_column(conn)
            trusted = (
                (not was_untrusted)
                and has_epoch_col
                and _is_trusted_meta(schema_ver, last_gen, meta_epoch, min_trusted_epoch=min_epoch)
            )
            if schema_ver != _CACHE_SCHEMA_VERSION or not has_epoch_col:
                conn.execute("DROP TABLE IF EXISTS entries")
                conn.execute(_ENTRIES_SCHEMA_SQL)
                write_epoch = max(1, meta_epoch + 1, min_epoch)
            elif (not trusted) or invalidated or (last_gen is not None and req_gen < last_gen):
                conn.execute("DELETE FROM entries")
                write_epoch = max(1, meta_epoch + 1, min_epoch)
            else:
                write_epoch = max(1, meta_epoch, min_epoch)
                if last_gen is None or req_gen > last_gen:
                    conn.execute(
                        "DELETE FROM entries WHERE generation < ? OR epoch != ?",
                        (req_gen, write_epoch),
                    )
            conn.execute(
                """
                INSERT OR REPLACE INTO entries (
                    entry_point,
                    max_instructions,
                    objc_resolved,
                    generation,
                    payload,
                    codec,
                    updated_at,
                    epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry_point),
                    _normalize_max_instructions(max_instructions),
                    1 if objc_resolved else 0,
                    req_gen,
                    sqlite3.Binary(payload),
                    codec,
                    time.time(),
                    write_epoch,
                ),
            )
            conn.execute("DELETE FROM meta WHERE key = 'clean_generation'")
            if not (trusted and not invalidated and last_gen == req_gen and meta_epoch == write_epoch):
                conn.executemany(
                    "INSERT OR REPLACE INTO meta (key, int_value) VALUES (?, ?)",
                    (
                        ("schema_version", _CACHE_SCHEMA_VERSION),
                        ("epoch", write_epoch),
                        ("last_generation", req_gen),
                        ("invalidated", 0),
                    ),
                )
            conn.commit()
        if _remove_untrusted_marker(db_path):
            _clear_untrusted(canon_key, write_epoch)
        _touch_disk_budget(db_path, disk_budget)
    except Exception:
        try:
            conn_ref = locals().get("conn")
            if conn_ref is not None and conn_ref.in_transaction:
                conn_ref.rollback()
        except Exception:
            pass
        _evict_thread_connection(db_path)
        _LOGGER.debug("写入磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
