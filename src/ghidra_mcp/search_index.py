"""持久化 SQLite（B-Tree + FTS5 trigram）只读搜索索引。

面向超大型目标设计：
1. **按域懒构建**：``functions``、``symbols``、``strings`` 各自独立按需从 JVM 导出与建表，
   避免只查函数列表时被迫等待数千万符号建库；向下兼容旧版 ``built=1`` 全量索引。
2. **磁盘双阈值 LRU 配额**：每次查询刷新活跃时间，新建索引时自动按配额与最小剩余空间淘汰
   最久未使用的非活跃程序索引。
3. **单点写操作增量同步**：重命名函数/符号时直接原地更新对应行与 FTS5 索引（<1 ms），
   不再因改一个名字而整库删除重建。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
import logging
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
from time import monotonic
from typing import Any, Literal

_LOGGER = logging.getLogger(__name__)
_SCHEMA_VERSION = "2"
_BATCH_SIZE = 20_000
_DEFAULT_MMAP_MB = 4096
_BUILD_CACHE_KIB = 524_288  # 512 MiB build page cache
_THREAD_LOCAL = threading.local()
_CONN_GENERATION_LOCK = threading.Lock()
_CONN_GENERATION = 0
_MAX_RO_CONNS_PER_THREAD = 4
_PROGRAM_GEN_LOCK = threading.Lock()
_PROGRAM_GENERATIONS: dict[str, int] = {}

_AUTO_HEX_PREFIXES = ("FUN_", "LAB_", "DAT_", "PTR_", "SUB_", "switchD_")
_AUTO_HEX_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]+$")
_AUTO_HEX_PREFIX_QUERY_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]*$")
_AUTO_HEX_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

IndexDomain = Literal["functions", "symbols", "strings"]
_VALID_DOMAINS = frozenset({"functions", "symbols", "strings"})
_SQLITE_PROGRESS_STEP = 2000


class IndexBuildCancelled(Exception):
    """搜索索引构建被 cancel_event 协作取消时抛出。"""


def _is_sqlite_interrupted(exc: sqlite3.OperationalError) -> bool:
    return "interrupted" in str(exc).lower()


def _make_java_atomic_boolean(initial: bool = False) -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("java.util.concurrent.atomic.AtomicBoolean")(bool(initial))
    except Exception:
        return None


@contextmanager
def _bridge_cancel_event(
    cancel_event: threading.Event | None,
    java_cancelled: Any | None,
) -> Iterator[None]:
    """在 JVM 导出期间将 Python ``cancel_event`` 实时桥接到 Java ``AtomicBoolean``。"""

    if cancel_event is None or java_cancelled is None:
        yield
        return
    if cancel_event.is_set():
        try:
            java_cancelled.set(True)
        except Exception:
            pass
        yield
        return

    stop = threading.Event()

    def _watch() -> None:
        while not stop.is_set():
            if cancel_event.wait(timeout=0.02):
                try:
                    java_cancelled.set(True)
                except Exception:
                    pass
                return

    watcher = threading.Thread(
        target=_watch,
        name="ghidra-idx-cancel-bridge",
        daemon=True,
    )
    watcher.start()
    try:
        yield
    finally:
        stop.set()
        watcher.join(timeout=0.1)


def _run_exporter(
    exporter: Any,
    domain: IndexDomain,
    program: Any,
    tsv_path: Path,
    java_cancelled: Any | None,
) -> int:
    method_name = {
        "functions": "exportFunctions",
        "symbols": "exportSymbols",
        "strings": "exportStrings",
    }[domain]
    method = getattr(exporter, method_name)
    if java_cancelled is not None:
        try:
            result = method(program, str(tsv_path), java_cancelled)
            return int(result) if result is not None else 0
        except TypeError:
            pass
    result = method(program, str(tsv_path))
    return int(result) if result is not None else 0


def is_auto_hex_name(name: str) -> bool:
    return bool(_AUTO_HEX_RE.match(name))


def _could_match_auto_hex(contains: str) -> bool:
    if not contains:
        return True
    if _AUTO_HEX_PURE_HEX_RE.match(contains):
        return True
    for prefix in _AUTO_HEX_PREFIXES:
        if contains in prefix:
            return True
        for cut in range(len(prefix)):
            tail = prefix[cut:]
            if contains.startswith(tail) and _AUTO_HEX_PURE_HEX_RE.match(contains[len(tail) :]):
                return True
    return False


def _prefix_upper_bound(prefix: str) -> str:
    return prefix[:-1] + chr(ord(prefix[-1]) + 1)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sqlite_mmap_bytes() -> int:
    raw = os.environ.get("GHIDRA_MCP_SQLITE_MMAP_MB")
    if raw is not None:
        try:
            mb = max(0, int(raw.strip()))
            return mb * 1024 * 1024
        except ValueError:
            pass
    return _DEFAULT_MMAP_MB * 1024 * 1024


def _sqlite_build_threads() -> int:
    from .hardware import current_hardware_profile

    prof = current_hardware_profile()
    return int(getattr(prof, "sqlite_threads", max(1, min(prof.effective_cpus, 8))))


def _sqlite_build_cache_kib() -> int:
    from .hardware import current_hardware_profile

    prof = current_hardware_profile()
    cache_mb = getattr(
        prof,
        "sqlite_cache_mb",
        min(512, max(32, int(prof.memory_bytes // (1024**2) * 0.02))),
    )
    return max(32, int(cache_mb)) * 1024


def _apply_build_pragmas(conn: sqlite3.Connection, *, exclusive: bool) -> None:
    threads = _sqlite_build_threads()
    cache_kib = _sqlite_build_cache_kib()
    if exclusive:
        conn.execute("PRAGMA page_size=16384")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
    else:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute(f"PRAGMA cache_size=-{cache_kib}")
    conn.execute(f"PRAGMA threads={threads}")


def unescape_tsv_field(value: str) -> str:
    if "\\" not in value:
        return value
    out: list[str] = []
    index = 0
    length = len(value)
    while index < length:
        ch = value[index]
        if ch == "\\" and index + 1 < length:
            nxt = value[index + 1]
            if nxt == "t":
                out.append("\t")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append(ch)
                out.append(nxt)
            index += 2
            continue
        out.append(ch)
        index += 1
    return "".join(out)


def _unquote_string_value(value: str) -> str:
    for prefix in ('u8"', 'u"', 'U"', 'L"', '"'):
        if value.startswith(prefix) and value.endswith('"') and len(value) >= len(prefix) + 1:
            return value[len(prefix) : -1]
    return value


def _fts_phrase(needle: str) -> str:
    return '"' + needle.replace('"', '""') + '"'


def _load_exporter_class() -> Any | None:
    try:
        import jpype

        if not jpype.isJVMStarted():
            return None
        return jpype.JClass("ghidra.mcp.FastIndexExporter")
    except Exception:
        return None


def _close_conn_quietly(conn: sqlite3.Connection) -> None:
    try:
        conn.close()
    except Exception:
        pass


def invalidate_index() -> int:
    """递增全局只读连接代次，促使各线程下次访问时关闭陈旧 SQLite RO 连接。"""

    global _CONN_GENERATION
    with _CONN_GENERATION_LOCK:
        _CONN_GENERATION += 1
        return _CONN_GENERATION


def bump_program_generation(program_id: str) -> int:
    """递增指定程序的变更代次，使并发导出中的陈旧 TSV 在发布前自动丢弃。"""

    with _PROGRAM_GEN_LOCK:
        nxt = _PROGRAM_GENERATIONS.get(program_id, 0) + 1
        _PROGRAM_GENERATIONS[program_id] = nxt
        return nxt


def get_program_generation(program_id: str) -> int:
    """获取指定程序当前的变更代次（尚未变更时返回 0）。"""

    with _PROGRAM_GEN_LOCK:
        return _PROGRAM_GENERATIONS.get(program_id, 0)


def _get_ro_connection(db_path: Path) -> sqlite3.Connection:
    stat = db_path.stat()
    path_str = str(db_path)
    with _CONN_GENERATION_LOCK:
        current_gen = _CONN_GENERATION
    cache_key = (path_str, stat.st_ino, stat.st_mtime_ns, current_gen)
    conns: OrderedDict[str, tuple[tuple[str, int, int, int], sqlite3.Connection]] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if conns is None:
        conns = OrderedDict()
        _THREAD_LOCAL.conns = conns

    stale_keys = [key for key, (meta, _conn) in conns.items() if meta[3] != current_gen]
    for stale_key in stale_keys:
        _, stale_conn = conns.pop(stale_key)
        _close_conn_quietly(stale_conn)

    cached = conns.get(path_str)
    if cached is not None:
        if cached[0] == cache_key:
            conns.move_to_end(path_str)
            return cached[1]
        conns.pop(path_str, None)
        _close_conn_quietly(cached[1])

    while len(conns) >= _MAX_RO_CONNS_PER_THREAD:
        _, (_, evicted) = conns.popitem(last=False)
        _close_conn_quietly(evicted)

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute(f"PRAGMA mmap_size={_sqlite_mmap_bytes()}")
        conn.execute("PRAGMA cache_size=-32768")
        conn.execute("PRAGMA temp_store=MEMORY")
    except Exception:
        _close_conn_quietly(conn)
        raise
    conns[path_str] = (cache_key, conn)
    return conn


def _expected_function_count(program: Any) -> int | None:
    getter = getattr(program, "getFunctionManager", None)
    if not callable(getter):
        return None
    manager = getter()
    count_fn = getattr(manager, "getFunctionCount", None)
    return int(count_fn()) if callable(count_fn) else None


def _read_meta(db_path: Path) -> dict[str, str] | None:
    if not db_path.is_file():
        return None
    try:
        conn = _get_ro_connection(db_path)
        return dict(conn.execute("SELECT key, value FROM _meta").fetchall())
    except Exception:
        return None


def _is_program_analyzed(workspace: Any, program_id: str, program: Any) -> bool | None:
    state_fn = getattr(workspace, "analysis_state", None)
    if callable(state_fn):
        try:
            state = state_fn(program_id)
            if isinstance(state, dict) and "analysis_profile" in state:
                return state.get("analysis_profile") is not None
        except Exception:
            pass
    if program is not None and hasattr(program, "getOptions"):
        try:
            from . import analyzers

            state = analyzers.read_state(program)
            if isinstance(state, dict) and "analysis_profile" in state:
                return state.get("analysis_profile") is not None
        except Exception:
            pass
    return None


def _is_domain_ready(
    db_path: Path, domain: IndexDomain, expected_fn_count: int | None
) -> bool:
    meta = _read_meta(db_path)
    if meta is None or meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    domain_flag = meta.get(f"{domain}_built")
    if domain_flag is not None:
        built_flag = domain_flag == "1"
    else:
        built_flag = meta.get("built") == "1"
    if not built_flag:
        return False
    if domain == "functions" and expected_fn_count is not None:
        recorded = meta.get("function_count")
        if recorded is not None and recorded != str(expected_fn_count):
            return False
    return True


def _ensure_meta_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    conn.execute(
        "INSERT OR REPLACE INTO _meta(key, value) VALUES ('schema_version', ?)",
        (_SCHEMA_VERSION,),
    )


def _build_domain_on_conn(
    conn: sqlite3.Connection,
    domain: IndexDomain,
    tsv_path: Path,
    *,
    expected_fn_count: int | None = None,
    cancel_event: threading.Event | None = None,
    program_analyzed: bool = True,
) -> int:
    _ensure_meta_table(conn)
    if domain == "functions":
        conn.execute("DROP TABLE IF EXISTS functions_fts")
        conn.execute("DROP TABLE IF EXISTS functions")
        conn.execute(
            """
            CREATE TABLE functions (
                id INTEGER PRIMARY KEY,
                entry_point TEXT NOT NULL,
                name TEXT NOT NULL,
                external INTEGER NOT NULL,
                thunk INTEGER NOT NULL,
                signature TEXT NOT NULL DEFAULT '',
                is_auto_hex INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        count = _import_functions(conn, tsv_path, cancel_event=cancel_event)
        conn.execute("CREATE INDEX idx_functions_entry ON functions(entry_point)")
        conn.execute(
            "CREATE INDEX idx_functions_auto_hex_name ON functions(name) WHERE is_auto_hex = 1"
        )
        conn.execute(
            """
            CREATE VIRTUAL TABLE functions_fts USING fts5(
                name, content='functions', content_rowid='id', tokenize='trigram'
            )
            """
        )
        conn.execute("INSERT INTO functions_fts(functions_fts, rank) VALUES('automerge', 0)")
        conn.execute("INSERT INTO functions_fts(functions_fts, rank) VALUES('crisismerge', 2000)")
        conn.execute("INSERT INTO functions_fts(functions_fts, rank) VALUES('pgsz', 16384)")
        conn.execute(
            "INSERT INTO functions_fts(rowid, name) "
            "SELECT id, name FROM functions WHERE is_auto_hex = 0"
        )
        recorded_fn_count = expected_fn_count if expected_fn_count is not None else count
        conn.executemany(
            "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
            (
                ("functions_built", "1"),
                ("function_count", str(recorded_fn_count)),
            ),
        )
        return count

    if domain == "symbols":
        conn.execute("DROP TABLE IF EXISTS symbols_fts")
        conn.execute("DROP TABLE IF EXISTS symbols")
        conn.execute(
            """
            CREATE TABLE symbols (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                address TEXT NOT NULL,
                type TEXT NOT NULL,
                source TEXT NOT NULL,
                is_primary INTEGER NOT NULL,
                is_auto_hex INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        count = _import_symbols(conn, tsv_path, cancel_event=cancel_event)
        conn.execute("CREATE INDEX idx_symbols_addr ON symbols(address)")
        conn.execute(
            "CREATE INDEX idx_symbols_auto_hex_name ON symbols(name) WHERE is_auto_hex = 1"
        )
        conn.execute(
            """
            CREATE VIRTUAL TABLE symbols_fts USING fts5(
                name, content='symbols', content_rowid='id', tokenize='trigram'
            )
            """
        )
        conn.execute("INSERT INTO symbols_fts(symbols_fts, rank) VALUES('automerge', 0)")
        conn.execute("INSERT INTO symbols_fts(symbols_fts, rank) VALUES('crisismerge', 2000)")
        conn.execute("INSERT INTO symbols_fts(symbols_fts, rank) VALUES('pgsz', 16384)")
        conn.execute(
            "INSERT INTO symbols_fts(rowid, name) "
            "SELECT id, name FROM symbols WHERE is_auto_hex = 0"
        )
        conn.executemany(
            "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
            (
                ("symbols_built", "1"),
                ("symbol_count", str(count)),
            ),
        )
        return count

    if domain == "strings":
        conn.execute("DROP TABLE IF EXISTS strings_fts")
        conn.execute("DROP TABLE IF EXISTS strings")
        conn.execute(
            """
            CREATE TABLE strings (
                id INTEGER PRIMARY KEY,
                address TEXT NOT NULL,
                length INTEGER NOT NULL,
                data_type TEXT NOT NULL,
                value TEXT NOT NULL,
                unquoted TEXT NOT NULL
            )
            """
        )
        count = _import_strings(conn, tsv_path, cancel_event=cancel_event)
        conn.execute(
            """
            CREATE VIRTUAL TABLE strings_fts USING fts5(
                value, unquoted, content='strings', content_rowid='id', tokenize='trigram'
            )
            """
        )
        conn.execute("INSERT INTO strings_fts(strings_fts, rank) VALUES('automerge', 0)")
        conn.execute("INSERT INTO strings_fts(strings_fts, rank) VALUES('crisismerge', 2000)")
        conn.execute("INSERT INTO strings_fts(strings_fts, rank) VALUES('pgsz', 16384)")
        conn.execute("INSERT INTO strings_fts(strings_fts) VALUES('rebuild')")
        if count == 0 and not program_analyzed:
            conn.executemany(
                "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
                (
                    ("strings_built", "0"),
                    ("string_count", "0"),
                    ("strings_unanalyzed", "1"),
                ),
            )
        else:
            conn.executemany(
                "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
                (
                    ("strings_built", "1"),
                    ("string_count", str(count)),
                    ("strings_unanalyzed", "0"),
                ),
            )
        return count

    raise ValueError(f"未知索引域：{domain}")


def build_domain_from_tsv(
    db_path: Path,
    *,
    domain: IndexDomain,
    tsv_path: Path,
    expected_fn_count: int | None = None,
    cancel_event: threading.Event | None = None,
    program_analyzed: bool = True,
    generation_check: Callable[[], bool] | None = None,
) -> int:
    """按域增量构建 SQLite 表与 FTS5 索引；首次创建时走临时文件原子替换。"""

    if domain not in _VALID_DOMAINS:
        raise ValueError(f"未知索引域：{domain}")
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled("search index build cancelled before start")
    if generation_check is not None and not generation_check():
        raise IndexBuildCancelled("search index build aborted: program mutated concurrently")
    db_path.parent.mkdir(parents=True, exist_ok=True)

    if not db_path.is_file():
        tmp_path = db_path.with_name(f"{db_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        try:
            conn = sqlite3.connect(str(tmp_path), isolation_level=None)
            try:
                _apply_build_pragmas(conn, exclusive=True)
                if cancel_event is not None:
                    conn.set_progress_handler(
                        lambda: 1 if cancel_event.is_set() else 0,
                        _SQLITE_PROGRESS_STEP,
                    )
                conn.execute("BEGIN")
                count = _build_domain_on_conn(
                    conn,
                    domain,
                    tsv_path,
                    expected_fn_count=expected_fn_count,
                    cancel_event=cancel_event,
                    program_analyzed=program_analyzed,
                )
                if generation_check is not None and not generation_check():
                    raise IndexBuildCancelled(
                        "search index build aborted before commit: program mutated concurrently"
                    )
                conn.execute("COMMIT")
                conn.set_progress_handler(None, 0)
                conn.execute("PRAGMA locking_mode=NORMAL")
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.OperationalError as exc:
                conn.set_progress_handler(None, 0)
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                if _is_sqlite_interrupted(exc):
                    raise IndexBuildCancelled("search index build interrupted") from exc
                raise
            except IndexBuildCancelled:
                conn.set_progress_handler(None, 0)
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            if generation_check is not None and not generation_check():
                raise IndexBuildCancelled(
                    "search index build aborted before publish: program mutated concurrently"
                )
            os.replace(tmp_path, db_path)
            invalidate_index()
            return count
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    conn = sqlite3.connect(str(db_path), timeout=60.0, isolation_level=None)
    try:
        _apply_build_pragmas(conn, exclusive=False)
        if cancel_event is not None:
            conn.set_progress_handler(
                lambda: 1 if cancel_event.is_set() else 0,
                _SQLITE_PROGRESS_STEP,
            )
        conn.execute("BEGIN IMMEDIATE")
        count = _build_domain_on_conn(
            conn,
            domain,
            tsv_path,
            expected_fn_count=expected_fn_count,
            cancel_event=cancel_event,
            program_analyzed=program_analyzed,
        )
        if generation_check is not None and not generation_check():
            raise IndexBuildCancelled(
                "search index build aborted before commit: program mutated concurrently"
            )
        conn.execute("COMMIT")
        conn.set_progress_handler(None, 0)
        invalidate_index()
        return count
    except sqlite3.OperationalError as exc:
        conn.set_progress_handler(None, 0)
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if _is_sqlite_interrupted(exc):
            raise IndexBuildCancelled("search index build interrupted") from exc
        raise
    except IndexBuildCancelled:
        conn.set_progress_handler(None, 0)
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


_REAL_BUILD_DOMAIN_FROM_TSV = build_domain_from_tsv


def build_sqlite_from_tsvs(
    db_path: Path,
    *,
    functions_tsv: Path,
    symbols_tsv: Path,
    strings_tsv: Path,
    expected_fn_count: int | None = None,
) -> dict[str, int]:
    """一次性从三份 TSV 批量构建完整 SQLite 索引（用于测试或批量预热）。"""

    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = db_path.with_name(f"{db_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        conn = sqlite3.connect(str(tmp_path))
        try:
            _apply_build_pragmas(conn, exclusive=True)
            fn_count = _build_domain_on_conn(
                conn, "functions", functions_tsv, expected_fn_count=expected_fn_count
            )
            sym_count = _build_domain_on_conn(conn, "symbols", symbols_tsv)
            str_count = _build_domain_on_conn(conn, "strings", strings_tsv)
            conn.execute("INSERT OR REPLACE INTO _meta(key, value) VALUES ('built', '1')")
            conn.commit()
            conn.execute("PRAGMA locking_mode=NORMAL")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.commit()
        finally:
            conn.close()
        os.replace(tmp_path, db_path)
        invalidate_index()
        return {"functions": fn_count, "symbols": sym_count, "strings": str_count}
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _import_functions(
    conn: sqlite3.Connection,
    path: Path,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    count = 0
    batch: list[tuple[str, str, int, int, str, int]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_idx, line in enumerate(handle):
            if cancel_event is not None and (line_idx & 2047) == 0 and cancel_event.is_set():
                raise IndexBuildCancelled("functions TSV import cancelled")
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            name = unescape_tsv_field(parts[1])
            signature = unescape_tsv_field(parts[4]) if len(parts) >= 5 else ""
            batch.append(
                (
                    unescape_tsv_field(parts[0]),
                    name,
                    1 if parts[2] == "1" else 0,
                    1 if parts[3] == "1" else 0,
                    signature,
                    1 if is_auto_hex_name(name) else 0,
                )
            )
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled("functions TSV import cancelled")
    if batch:
        conn.executemany(
            "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    return count


def _import_symbols(
    conn: sqlite3.Connection,
    path: Path,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    count = 0
    batch: list[tuple[str, str, str, str, int, int]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_idx, line in enumerate(handle):
            if cancel_event is not None and (line_idx & 2047) == 0 and cancel_event.is_set():
                raise IndexBuildCancelled("symbols TSV import cancelled")
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            name = unescape_tsv_field(parts[0])
            batch.append(
                (
                    name,
                    unescape_tsv_field(parts[1]),
                    unescape_tsv_field(parts[2]),
                    unescape_tsv_field(parts[3]),
                    1 if parts[4] == "1" else 0,
                    1 if is_auto_hex_name(name) else 0,
                )
            )
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO symbols(name, address, type, source, is_primary, is_auto_hex) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled("symbols TSV import cancelled")
    if batch:
        conn.executemany(
            "INSERT INTO symbols(name, address, type, source, is_primary, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    return count


def _import_strings(
    conn: sqlite3.Connection,
    path: Path,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    count = 0
    batch: list[tuple[str, int, str, str, str]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_idx, line in enumerate(handle):
            if cancel_event is not None and (line_idx & 2047) == 0 and cancel_event.is_set():
                raise IndexBuildCancelled("strings TSV import cancelled")
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            value = unescape_tsv_field(parts[3])
            batch.append(
                (
                    unescape_tsv_field(parts[0]),
                    int(parts[1]),
                    unescape_tsv_field(parts[2]),
                    value,
                    _unquote_string_value(value),
                )
            )
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO strings(address, length, data_type, value, unquoted) "
                    "VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled("strings TSV import cancelled")
    if batch:
        conn.executemany(
            "INSERT INTO strings(address, length, data_type, value, unquoted) "
            "VALUES (?, ?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    return count


def existing_ready_index(
    workspace: Any, program_id: str, domain: IndexDomain
) -> Path | None:
    """无锁检查目标域的持久化 SQLite 索引是否已就绪（零 ProgramDB 访问，供分析期 bypass 使用）。"""

    path_getter = getattr(workspace, "search_index_path", None)
    if not callable(path_getter):
        return None
    try:
        db_path = path_getter(program_id)
    except Exception:
        return None
    if db_path is None or not db_path.is_file():
        return None
    return db_path if _is_domain_ready(db_path, domain, expected_fn_count=None) else None


def ensure_search_index(
    workspace: Any,
    program_id: str,
    domain: IndexDomain = "functions",
    *,
    cancel_event: threading.Event | None = None,
    read_lock_factory: Callable[[], AbstractContextManager[None]] | None = None,
) -> Path | None:
    """按域懒构建持久化 SQLite 索引；不可用或被取消时返回 None（由调用方回退）。

    当传入 ``read_lock_factory`` 时，读锁仅在 Phase A（JVM TSV 导出）期间持有，
    导出完成后立即释放，Phase B（SQLite 导入与 FTS5 重建）仅持 ``search_index_lock``，
    绝不阻塞并发写者或程序关闭。
    """

    if domain not in _VALID_DOMAINS:
        raise ValueError(f"未知索引域：{domain}")
    if cancel_event is not None and cancel_event.is_set():
        return None
    path_fn = getattr(workspace, "search_index_path", None)
    lock_fn = getattr(workspace, "search_index_lock", None)
    if not callable(path_fn) or not callable(lock_fn):
        return None
    db_path = path_fn(program_id)
    if db_path is None:
        return None

    disk_budget = getattr(workspace, "disk_cache_budget", None)
    program_analyzed = True
    if read_lock_factory is None:
        program = workspace.get(program_id).getCurrentProgram()
        expected_fn_count = _expected_function_count(program) if domain == "functions" else None
        if domain == "strings":
            analyzed_flag = _is_program_analyzed(workspace, program_id, program)
            if analyzed_flag is not None:
                program_analyzed = analyzed_flag
        if _is_domain_ready(db_path, domain, expected_fn_count):
            if disk_budget is not None:
                disk_budget.touch(db_path)
            return db_path
    elif domain != "functions" and _is_domain_ready(db_path, domain, expected_fn_count=None):
        if disk_budget is not None:
            disk_budget.touch(db_path)
        return db_path

    exporter = _load_exporter_class()
    if exporter is None:
        return None

    t0 = monotonic()
    with tempfile.TemporaryDirectory(prefix="ghidra-mcp-idx-") as tmp_dir:
        tsv_path = Path(tmp_dir) / f"{domain}.tsv"

        if read_lock_factory is not None:
            # Phase A (decoupled): hold ProgramLocks read lock ONLY during Ghidra/JVM TSV export.
            # Never hold search_index_lock while acquiring read_lock_factory() to avoid lock-order
            # inversion with foreground readers (ProgramLocks.hold_read -> search_index_lock).
            with read_lock_factory():
                if cancel_event is not None and cancel_event.is_set():
                    return None
                contains_fn = getattr(workspace, "contains", None)
                if callable(contains_fn) and not contains_fn(program_id):
                    return None
                program = workspace.get(program_id).getCurrentProgram()
                expected_fn_count = (
                    _expected_function_count(program) if domain == "functions" else None
                )
                if domain == "strings":
                    analyzed_flag = _is_program_analyzed(workspace, program_id, program)
                    if analyzed_flag is not None:
                        program_analyzed = analyzed_flag
                if _is_domain_ready(db_path, domain, expected_fn_count):
                    if disk_budget is not None:
                        disk_budget.touch(db_path)
                    return db_path
                java_cancelled = (
                    _make_java_atomic_boolean(cancel_event.is_set())
                    if cancel_event is not None
                    else None
                )
                gen_before = get_program_generation(program_id)
                with _bridge_cancel_event(cancel_event, java_cancelled):
                    exported = _run_exporter(exporter, domain, program, tsv_path, java_cancelled)

            # Phase A exited: ProgramLocks read lock is released immediately before SQLite/FTS5.
            t_export = monotonic() - t0
            if exported < 0 or (cancel_event is not None and cancel_event.is_set()):
                _LOGGER.info(
                    "按域导出搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs",
                    program_id,
                    domain,
                    t_export,
                )
                return None
            if get_program_generation(program_id) != gen_before:
                _LOGGER.info(
                    "丢弃并发变更导致的陈旧搜索索引导出：program_id=%s domain=%s gen_before=%d gen_now=%d",
                    program_id,
                    domain,
                    gen_before,
                    get_program_generation(program_id),
                )
                return None
            if domain == "strings" and exported == 0 and not program_analyzed:
                _LOGGER.info(
                    "跳过未分析程序的空 strings 索引写入：program_id=%s",
                    program_id,
                )
                return None

            # Phase B: SQLite import + FTS5 build under search_index_lock only.
            with lock_fn(program_id):
                if cancel_event is not None and cancel_event.is_set():
                    return None
                if get_program_generation(program_id) != gen_before:
                    _LOGGER.info(
                        "丢弃并发变更导致的陈旧搜索索引发布：program_id=%s domain=%s gen_before=%d gen_now=%d",
                        program_id,
                        domain,
                        gen_before,
                        get_program_generation(program_id),
                    )
                    return None
                if _is_domain_ready(db_path, domain, expected_fn_count):
                    if disk_budget is not None:
                        disk_budget.touch(db_path)
                    return db_path
                try:
                    build_kwargs: dict[str, Any] = {
                        "domain": domain,
                        "tsv_path": tsv_path,
                        "expected_fn_count": expected_fn_count,
                        "cancel_event": cancel_event,
                    }
                    if not program_analyzed:
                        build_kwargs["program_analyzed"] = False
                    if build_domain_from_tsv is _REAL_BUILD_DOMAIN_FROM_TSV:
                        build_kwargs["generation_check"] = (
                            lambda: get_program_generation(program_id) == gen_before
                        )
                    count = build_domain_from_tsv(db_path, **build_kwargs)
                except IndexBuildCancelled:
                    _LOGGER.info(
                        "按域构建持久化搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs",
                        program_id,
                        domain,
                        monotonic() - t0,
                    )
                    return None
                t_total = monotonic() - t0
                if disk_budget is not None:
                    disk_budget.touch(db_path)
                    protected_paths = (
                        workspace.active_disk_cache_paths()
                        if callable(getattr(workspace, "active_disk_cache_paths", None))
                        else (db_path,)
                    )
                    disk_budget.enforce(protected=protected_paths)
                _LOGGER.info(
                    "按域构建持久化搜索索引完成：program_id=%s domain=%s rows=%d export=%.2fs total=%.2fs",
                    program_id,
                    domain,
                    count,
                    t_export,
                    t_total,
                )
            return db_path

        with lock_fn(program_id):
            if cancel_event is not None and cancel_event.is_set():
                return None
            if _is_domain_ready(db_path, domain, expected_fn_count):
                if disk_budget is not None:
                    disk_budget.touch(db_path)
                return db_path
            java_cancelled = (
                _make_java_atomic_boolean(cancel_event.is_set())
                if cancel_event is not None
                else None
            )
            gen_before = get_program_generation(program_id)
            with _bridge_cancel_event(cancel_event, java_cancelled):
                exported = _run_exporter(exporter, domain, program, tsv_path, java_cancelled)
            t_export = monotonic() - t0
            if exported < 0 or (cancel_event is not None and cancel_event.is_set()):
                _LOGGER.info(
                    "按域导出搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs",
                    program_id,
                    domain,
                    t_export,
                )
                return None
            if get_program_generation(program_id) != gen_before:
                _LOGGER.info(
                    "丢弃并发变更导致的陈旧搜索索引导出：program_id=%s domain=%s gen_before=%d gen_now=%d",
                    program_id,
                    domain,
                    gen_before,
                    get_program_generation(program_id),
                )
                return None
            if domain == "strings" and exported == 0 and not program_analyzed:
                _LOGGER.info(
                    "跳过未分析程序的空 strings 索引写入：program_id=%s",
                    program_id,
                )
                return None
            try:
                build_kwargs = {
                    "domain": domain,
                    "tsv_path": tsv_path,
                    "expected_fn_count": expected_fn_count,
                    "cancel_event": cancel_event,
                }
                if not program_analyzed:
                    build_kwargs["program_analyzed"] = False
                if build_domain_from_tsv is _REAL_BUILD_DOMAIN_FROM_TSV:
                    build_kwargs["generation_check"] = (
                        lambda: get_program_generation(program_id) == gen_before
                    )
                count = build_domain_from_tsv(db_path, **build_kwargs)
            except IndexBuildCancelled:
                _LOGGER.info(
                    "按域构建持久化搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs",
                    program_id,
                    domain,
                    monotonic() - t0,
                )
                return None
            t_total = monotonic() - t0
            if disk_budget is not None:
                disk_budget.touch(db_path)
                protected_paths = (
                    workspace.active_disk_cache_paths()
                    if callable(getattr(workspace, "active_disk_cache_paths", None))
                    else (db_path,)
                )
                disk_budget.enforce(protected=protected_paths)
            _LOGGER.info(
                "按域构建持久化搜索索引完成：program_id=%s domain=%s rows=%d export=%.2fs total=%.2fs",
                program_id,
                domain,
                count,
                t_export,
                t_total,
            )
    return db_path


def update_function_name(db_path: Path, entry_point: str, new_name: str) -> bool:
    """原地增量更新 SQLite 中的函数名与 FTS5 索引（<1 ms），避免整库重建。"""

    meta = _read_meta(db_path)
    if meta is None:
        return True
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    has_functions = meta.get("functions_built") == "1" or meta.get("built") == "1"
    has_symbols = meta.get("symbols_built") == "1" or meta.get("built") == "1"
    if not has_functions and not has_symbols:
        return True
    new_auto_hex = 1 if is_auto_hex_name(new_name) else 0
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        old_names: set[str] = set()
        if has_functions:
            rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?",
                (entry_point,),
            ).fetchall()
            for row_id, old_name, old_auto_hex in rows:
                old_names.add(old_name)
                if not old_auto_hex:
                    conn.execute(
                        "INSERT INTO functions_fts(functions_fts, rowid, name) "
                        "VALUES('delete', ?, ?)",
                        (row_id, old_name),
                    )
                conn.execute(
                    "UPDATE functions SET name = ?, is_auto_hex = ? WHERE id = ?",
                    (new_name, new_auto_hex, row_id),
                )
                if not new_auto_hex:
                    conn.execute(
                        "INSERT INTO functions_fts(rowid, name) VALUES(?, ?)",
                        (row_id, new_name),
                    )
        if has_symbols:
            sym_rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM symbols "
                "WHERE address = ? AND type = 'Function'",
                (entry_point,),
            ).fetchall()
            for row_id, old_name, old_auto_hex in sym_rows:
                if not old_names or old_name in old_names:
                    if not old_auto_hex:
                        conn.execute(
                            "INSERT INTO symbols_fts(symbols_fts, rowid, name) "
                            "VALUES('delete', ?, ?)",
                            (row_id, old_name),
                        )
                    conn.execute(
                        "UPDATE symbols SET name = ?, is_auto_hex = ? WHERE id = ?",
                        (new_name, new_auto_hex, row_id),
                    )
                    if not new_auto_hex:
                        conn.execute(
                            "INSERT INTO symbols_fts(rowid, name) VALUES(?, ?)",
                            (row_id, new_name),
                        )
        conn.commit()
        invalidate_index()
        return True
    except Exception:
        _LOGGER.warning("增量更新函数名索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def update_symbol_name(
    db_path: Path, address: str, old_name: str, new_name: str
) -> bool:
    """原地增量更新 SQLite 中的符号名与 FTS5 索引（<1 ms）。"""

    meta = _read_meta(db_path)
    if meta is None:
        return True
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    has_symbols = meta.get("symbols_built") == "1" or meta.get("built") == "1"
    has_functions = meta.get("functions_built") == "1" or meta.get("built") == "1"
    if not has_symbols and not has_functions:
        return True
    new_auto_hex = 1 if is_auto_hex_name(new_name) else 0
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        if has_symbols:
            rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM symbols WHERE address = ? AND name = ?",
                (address, old_name),
            ).fetchall()
            for row_id, cur_name, old_auto_hex in rows:
                if not old_auto_hex:
                    conn.execute(
                        "INSERT INTO symbols_fts(symbols_fts, rowid, name) "
                        "VALUES('delete', ?, ?)",
                        (row_id, cur_name),
                    )
                conn.execute(
                    "UPDATE symbols SET name = ?, is_auto_hex = ? WHERE id = ?",
                    (new_name, new_auto_hex, row_id),
                )
                if not new_auto_hex:
                    conn.execute(
                        "INSERT INTO symbols_fts(rowid, name) VALUES(?, ?)",
                        (row_id, new_name),
                    )
        if has_functions:
            fn_rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ? AND name = ?",
                (address, old_name),
            ).fetchall()
            for row_id, cur_name, old_auto_hex in fn_rows:
                if not old_auto_hex:
                    conn.execute(
                        "INSERT INTO functions_fts(functions_fts, rowid, name) "
                        "VALUES('delete', ?, ?)",
                        (row_id, cur_name),
                    )
                conn.execute(
                    "UPDATE functions SET name = ?, is_auto_hex = ? WHERE id = ?",
                    (new_name, new_auto_hex, row_id),
                )
                if not new_auto_hex:
                    conn.execute(
                        "INSERT INTO functions_fts(rowid, name) VALUES(?, ?)",
                        (row_id, new_name),
                    )
        conn.commit()
        invalidate_index()
        return True
    except Exception:
        _LOGGER.warning("增量更新符号名索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def insert_function(
    db_path: Path,
    entry_point: str,
    name: str,
    signature: str = "",
    external: bool = False,
    thunk: bool = False,
) -> bool:
    """原地增量向 SQLite 插入单个函数及其 FTS5 记录（<1 ms），避免删库重建。"""

    meta = _read_meta(db_path)
    if meta is None:
        return True
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    has_functions = meta.get("functions_built") == "1" or meta.get("built") == "1"
    if not has_functions:
        return True
    auto_hex = 1 if is_auto_hex_name(name) else 0
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        existing = conn.execute(
            "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?",
            (entry_point,),
        ).fetchall()
        for row_id, old_name, old_auto_hex in existing:
            if not old_auto_hex:
                conn.execute(
                    "INSERT INTO functions_fts(functions_fts, rowid, name) "
                    "VALUES('delete', ?, ?)",
                    (row_id, old_name),
                )
            conn.execute("DELETE FROM functions WHERE id = ?", (row_id,))

        cursor = conn.execute(
            "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (entry_point, name, 1 if external else 0, 1 if thunk else 0, signature, auto_hex),
        )
        new_row_id = cursor.lastrowid
        if not auto_hex and new_row_id is not None:
            conn.execute(
                "INSERT INTO functions_fts(rowid, name) VALUES(?, ?)",
                (new_row_id, name),
            )
        delta = 1 - len(existing)
        if delta != 0:
            row = conn.execute(
                "SELECT value FROM _meta WHERE key = 'function_count'"
            ).fetchone()
            if row is not None:
                try:
                    updated_count = max(0, int(row[0]) + delta)
                    conn.execute(
                        "INSERT OR REPLACE INTO _meta(key, value) VALUES ('function_count', ?)",
                        (str(updated_count),),
                    )
                except ValueError:
                    pass
        conn.commit()
        invalidate_index()
        return True
    except Exception:
        _LOGGER.warning("增量插入函数索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def delete_function(db_path: Path, entry_point: str) -> bool:
    """原地增量从 SQLite 删除单个函数及其 FTS5 记录（<1 ms），避免删库重建。"""

    meta = _read_meta(db_path)
    if meta is None:
        return True
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    has_functions = meta.get("functions_built") == "1" or meta.get("built") == "1"
    if not has_functions:
        return True
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        rows = conn.execute(
            "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?",
            (entry_point,),
        ).fetchall()
        for row_id, old_name, old_auto_hex in rows:
            if not old_auto_hex:
                conn.execute(
                    "INSERT INTO functions_fts(functions_fts, rowid, name) "
                    "VALUES('delete', ?, ?)",
                    (row_id, old_name),
                )
            conn.execute("DELETE FROM functions WHERE id = ?", (row_id,))
        if rows:
            meta_row = conn.execute(
                "SELECT value FROM _meta WHERE key = 'function_count'"
            ).fetchone()
            if meta_row is not None:
                try:
                    updated_count = max(0, int(meta_row[0]) - len(rows))
                    conn.execute(
                        "INSERT OR REPLACE INTO _meta(key, value) VALUES ('function_count', ?)",
                        (str(updated_count),),
                    )
                except ValueError:
                    pass
        conn.commit()
        invalidate_index()
        return True
    except Exception:
        _LOGGER.warning("增量删除函数索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def query_functions(
    db_path: Path,
    *,
    offset: int,
    limit: int,
    contains: str | None,
) -> list[dict[str, object]]:
    conn = _get_ro_connection(db_path)
    if contains is None or contains == "":
        rows = conn.execute(
            "SELECT entry_point, name, external, thunk, signature FROM functions "
            "ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    elif len(contains) >= 3:
        if _could_match_auto_hex(contains):
            like_pattern = f"%{_escape_like(contains)}%"
            rows = conn.execute(
                "SELECT entry_point, name, external, thunk, signature FROM ("
                "  SELECT f.id, f.entry_point, f.name, f.external, f.thunk, f.signature "
                "  FROM functions f "
                "  JOIN functions_fts ON f.id = functions_fts.rowid "
                "  WHERE f.is_auto_hex = 0 AND functions_fts MATCH ? AND instr(f.name, ?) > 0 "
                "  UNION ALL "
                "  SELECT id, entry_point, name, external, thunk, signature "
                "  FROM functions "
                "  WHERE is_auto_hex = 1 AND name LIKE ? ESCAPE '\\' AND instr(name, ?) > 0"
                ") ORDER BY id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, like_pattern, contains, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT f.entry_point, f.name, f.external, f.thunk, f.signature "
                "FROM functions f "
                "JOIN functions_fts ON f.id = functions_fts.rowid "
                "WHERE f.is_auto_hex = 0 AND functions_fts MATCH ? AND instr(f.name, ?) > 0 "
                "ORDER BY f.id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, limit, offset),
            ).fetchall()
    else:
        rows = conn.execute(
            "SELECT entry_point, name, external, thunk, signature FROM functions "
            "WHERE instr(name, ?) > 0 ORDER BY id LIMIT ? OFFSET ?",
            (contains, limit, offset),
        ).fetchall()
    return [
        {
            "name": name,
            "entry_point": entry_point,
            "signature": signature,
            "external": bool(external),
            "thunk": bool(thunk),
        }
        for entry_point, name, external, thunk, signature in rows
    ]


def query_symbols(
    db_path: Path,
    *,
    offset: int,
    limit: int,
    contains: str | None,
) -> list[dict[str, object]]:
    conn = _get_ro_connection(db_path)
    if contains is None or contains == "":
        rows = conn.execute(
            "SELECT name, address, type, source, is_primary FROM symbols "
            "ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    elif len(contains) >= 3:
        if _could_match_auto_hex(contains):
            if _AUTO_HEX_PREFIX_QUERY_RE.match(contains):
                upper = _prefix_upper_bound(contains)
                rows = conn.execute(
                    "SELECT name, address, type, source, is_primary FROM ("
                    "  SELECT s.id, s.name, s.address, s.type, s.source, s.is_primary "
                    "  FROM symbols s "
                    "  JOIN symbols_fts ON s.id = symbols_fts.rowid "
                    "  WHERE s.is_auto_hex = 0 AND symbols_fts MATCH ? AND instr(s.name, ?) > 0 "
                    "  UNION ALL "
                    "  SELECT id, name, address, type, source, is_primary "
                    "  FROM symbols "
                    "  WHERE is_auto_hex = 1 AND name >= ? AND name < ?"
                    ") ORDER BY id LIMIT ? OFFSET ?",
                    (_fts_phrase(contains), contains, contains, upper, limit, offset),
                ).fetchall()
            else:
                like_pattern = f"%{_escape_like(contains)}%"
                rows = conn.execute(
                    "SELECT name, address, type, source, is_primary FROM ("
                    "  SELECT s.id, s.name, s.address, s.type, s.source, s.is_primary "
                    "  FROM symbols s "
                    "  JOIN symbols_fts ON s.id = symbols_fts.rowid "
                    "  WHERE s.is_auto_hex = 0 AND symbols_fts MATCH ? AND instr(s.name, ?) > 0 "
                    "  UNION ALL "
                    "  SELECT id, name, address, type, source, is_primary "
                    "  FROM symbols "
                    "  WHERE is_auto_hex = 1 AND name LIKE ? ESCAPE '\\' AND instr(name, ?) > 0"
                    ") ORDER BY id LIMIT ? OFFSET ?",
                    (_fts_phrase(contains), contains, like_pattern, contains, limit, offset),
                ).fetchall()
        else:
            rows = conn.execute(
                "SELECT s.name, s.address, s.type, s.source, s.is_primary "
                "FROM symbols s "
                "JOIN symbols_fts ON s.id = symbols_fts.rowid "
                "WHERE s.is_auto_hex = 0 AND symbols_fts MATCH ? AND instr(s.name, ?) > 0 "
                "ORDER BY s.id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, limit, offset),
            ).fetchall()
    else:
        rows = conn.execute(
            "SELECT name, address, type, source, is_primary FROM symbols "
            "WHERE instr(name, ?) > 0 ORDER BY id LIMIT ? OFFSET ?",
            (contains, limit, offset),
        ).fetchall()
    return [
        {
            "name": name,
            "address": address,
            "type": sym_type,
            "source": source,
            "primary": bool(is_primary),
        }
        for name, address, sym_type, source, is_primary in rows
    ]


def query_strings(
    db_path: Path,
    *,
    offset: int,
    limit: int,
    contains: str | None,
    match_mode: str,
    case_sensitive: bool,
    matcher: Callable[[str], bool] | None,
) -> list[dict[str, object]]:
    conn = _get_ro_connection(db_path)
    if contains is None:
        rows = conn.execute(
            "SELECT address, length, data_type, value FROM strings "
            "ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return [
            {
                "address": address,
                "length": int(length),
                "data_type": data_type,
                "value": value,
            }
            for address, length, data_type, value in rows
        ]

    if match_mode in {"contains", "exact", "prefix", "suffix"} and len(contains) >= 3:
        col = "value" if match_mode == "contains" else "unquoted"
        cursor = conn.execute(
            "SELECT s.address, s.length, s.data_type, s.value "
            "FROM strings s "
            "JOIN strings_fts ON s.id = strings_fts.rowid "
            "WHERE strings_fts MATCH ? "
            "ORDER BY s.id",
            (f"{col} : {_fts_phrase(contains)}",),
        )
    else:
        cursor = conn.execute(
            "SELECT address, length, data_type, value FROM strings ORDER BY id"
        )

    matched: list[dict[str, object]] = []
    skipped = 0
    for address, length, data_type, value in cursor:
        if matcher is not None and not matcher(value):
            continue
        if skipped < offset:
            skipped += 1
            continue
        matched.append(
            {
                "address": address,
                "length": int(length),
                "data_type": data_type,
                "value": value,
            }
        )
        if len(matched) >= limit:
            break
    return matched


def has_objc_selector_impls(db_path: Path) -> bool:
    meta = _read_meta(db_path)
    return (
        meta is not None
        and meta.get("schema_version") == _SCHEMA_VERSION
        and meta.get("objc_impls_built") == "1"
    )


def save_objc_selector_impls(
    db_path: Path,
    grouped: dict[str, tuple[dict[str, object], ...]],
) -> int:
    """将 objc_xrefs 的 selector -> 实现倒排索引持久化写入 SQLite，重启后零重建。"""

    db_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[tuple[str, str, str, str, str | None]] = []
    for selector, items in grouped.items():
        for item in items:
            rows.append(
                (
                    selector,
                    str(item.get("class", "")),
                    str(item.get("kind", "")),
                    str(item.get("address", "")),
                    None if "category" not in item else str(item["category"]),
                )
            )
    conn = sqlite3.connect(str(db_path), timeout=60.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        _ensure_meta_table(conn)
        conn.executescript(
            """
            DROP TABLE IF EXISTS objc_selector_impls;
            CREATE TABLE objc_selector_impls (
                id INTEGER PRIMARY KEY,
                selector TEXT NOT NULL,
                class_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                address TEXT NOT NULL,
                category TEXT
            );
            """
        )
        for i in range(0, len(rows), _BATCH_SIZE):
            conn.executemany(
                "INSERT INTO objc_selector_impls(selector, class_name, kind, address, category) "
                "VALUES (?, ?, ?, ?, ?)",
                rows[i : i + _BATCH_SIZE],
            )
        conn.execute(
            "CREATE INDEX idx_objc_impls_sel ON objc_selector_impls(selector)"
        )
        conn.executemany(
            "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
            (
                ("objc_impls_built", "1"),
                ("objc_impls_count", str(len(rows))),
            ),
        )
        conn.commit()
        invalidate_index()
        return len(rows)
    finally:
        conn.close()


def query_objc_selector_impls(
    db_path: Path, selector: str, *, limit: int
) -> tuple[list[dict[str, object]], bool]:
    conn = _get_ro_connection(db_path)
    rows = conn.execute(
        "SELECT class_name, kind, address, category FROM objc_selector_impls "
        "WHERE selector = ? ORDER BY id LIMIT ?",
        (selector, limit + 1),
    ).fetchall()
    truncated = len(rows) > limit
    out: list[dict[str, object]] = []
    for class_name, kind, address, category in rows[:limit]:
        entry: dict[str, object] = {
            "class": class_name,
            "kind": kind,
            "address": address,
        }
        if category is not None:
            entry["category"] = category
        out.append(entry)
    return out, truncated
