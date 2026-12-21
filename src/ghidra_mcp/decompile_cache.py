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
import zlib

try:
    import zstandard as _zstd
except ImportError:  # pragma: no cover
    _zstd = None

_LOGGER = logging.getLogger(__name__)

_MAX_THREAD_CONNS = 4
_MAX_INITIALIZED_DBS = 4096
_NONE_MAX_INSTRUCTIONS = -1

_SCHEMA_SQL = """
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

_THREAD_LOCAL = threading.local()
_WRITE_LOCKS_GUARD = threading.Lock()
_WRITE_LOCKS: dict[str, threading.Lock] = {}
_INITIALIZED_DBS_LOCK = threading.Lock()
_INITIALIZED_DBS: set[tuple[int, int]] = set()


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
    conn.execute(_SCHEMA_SQL)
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


def get_cached_decompile(
    db_path: Path,
    *,
    entry_point: str,
    max_instructions: int | None,
    objc_resolved: bool,
    generation: int,
) -> str | None:
    """从磁盘缓存读取反编译 C 文本；不存在、代次不匹配或发生任何错误时返回 None。"""

    try:
        conn = _get_connection(db_path, create=False)
        if conn is None:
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
        if not (isinstance(stored_gen, int) and not isinstance(stored_gen, bool) and stored_gen == int(generation)):
            return None
        if not isinstance(payload, (bytes, bytearray, memoryview)) or not isinstance(codec, str):
            return None
        return _decompress(bytes(payload), codec)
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
) -> None:
    """将反编译 C 文本压缩写入磁盘缓存；任何 SQLite/IO 错误均静默忽略。"""

    try:
        payload, codec = _compress(c_text)
        path_key = str(db_path)
        with _write_lock_for(path_key):
            conn = _get_connection(db_path, create=True)
            if conn is None:
                return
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
                    int(generation),
                    sqlite3.Binary(payload),
                    codec,
                    time.time(),
                ),
            )
            conn.commit()
    except Exception:
        _LOGGER.debug("写入磁盘反编译缓存失败 (%s)", db_path, exc_info=True)
