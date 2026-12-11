"""持久化 SQLite（B-Tree + FTS5 trigram）只读搜索索引。"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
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
_DEFAULT_MMAP_MB = 256
_MAX_RO_MMAP_BYTES = 512 * 1024 * 1024
_DEFAULT_RO_CACHE_KIB = 8192
_MIN_RO_CACHE_KIB = 1024
_MAX_RO_CACHE_KIB = 16384
_THREAD_LOCAL = threading.local()
_CONN_GENERATION_LOCK = threading.Lock()
_GLOBAL_CONN_GENERATION = 0
_CONN_GENERATIONS: dict[str, int] = {}
_MAX_RO_CONNS_PER_THREAD = 4
_PROGRAM_GEN_LOCK = threading.Lock()
_PROGRAM_GENERATIONS: dict[str, int] = {}

_AUTO_HEX_PREFIXES = ("FUN_", "LAB_", "DAT_", "PTR_", "SUB_", "switchD_")
_AUTO_HEX_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]+$")
_AUTO_HEX_PREFIX_QUERY_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]*$")
_AUTO_HEX_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_TSV_UNESCAPE_RE = re.compile(r"\\([tnr\\])")
_TSV_UNESCAPE_MAP = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}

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

    watcher = threading.Thread(target=_watch, name="ghidra-idx-cancel-bridge", daemon=True)
    watcher.start()
    try:
        yield
    finally:
        stop.set()
        watcher.join(timeout=0.1)


def is_auto_hex_name(name: str) -> bool:
    return bool(_AUTO_HEX_RE.match(name))


def _could_match_auto_hex(contains: str) -> bool:
    if not contains or _AUTO_HEX_PURE_HEX_RE.match(contains):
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
            return max(0, int(raw.strip())) * 1024 * 1024
        except ValueError:
            pass
    try:
        from .hardware import current_hardware_profile

        prof = current_hardware_profile()
        raw_mmap = getattr(prof, "sqlite_mmap_bytes", None)
        if raw_mmap is not None:
            return min(_MAX_RO_MMAP_BYTES, max(0, int(raw_mmap)))
    except Exception:
        pass
    return _DEFAULT_MMAP_MB * 1024 * 1024


def _sqlite_ro_cache_kib() -> int:
    try:
        from .hardware import current_hardware_profile

        prof = current_hardware_profile()
        raw_kb = getattr(prof, "sqlite_ro_cache_kb", None)
        if raw_kb is not None:
            return max(_MIN_RO_CACHE_KIB, min(_MAX_RO_CACHE_KIB, int(raw_kb)))
    except Exception:
        pass
    return _DEFAULT_RO_CACHE_KIB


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
    if exclusive:
        conn.execute("PRAGMA page_size=16384")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
    else:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute(f"PRAGMA cache_size=-{_sqlite_build_cache_kib()}")
    conn.execute(f"PRAGMA threads={_sqlite_build_threads()}")


def unescape_tsv_field(value: str) -> str:
    if "\\" not in value:
        return value
    return _TSV_UNESCAPE_RE.sub(lambda m: _TSV_UNESCAPE_MAP[m.group(1)], value)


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


def _conn_path_key(db_path: Path | str) -> str:
    return str(Path(db_path))


def invalidate_index(db_path: Path | str | None = None) -> int:
    """递增只读连接代次，促使各线程下次访问时关闭陈旧 SQLite RO 连接。

    传入 ``db_path`` 时仅递增该索引文件的代次，避免跨程序连接抖动；
    传入 ``None`` 时递增全局代次，重置所有只读连接。
    """

    global _GLOBAL_CONN_GENERATION
    with _CONN_GENERATION_LOCK:
        if db_path is None:
            _GLOBAL_CONN_GENERATION += 1
            return _GLOBAL_CONN_GENERATION
        key = _conn_path_key(db_path)
        nxt = _CONN_GENERATIONS.get(key, 0) + 1
        _CONN_GENERATIONS[key] = nxt
        return nxt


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
    path_str = _conn_path_key(db_path)
    conns: (
        OrderedDict[str, tuple[tuple[str, int, int, int, int], sqlite3.Connection]] | None
    ) = getattr(_THREAD_LOCAL, "conns", None)
    if conns is None:
        conns = OrderedDict()
        _THREAD_LOCAL.conns = conns

    with _CONN_GENERATION_LOCK:
        global_gen = _GLOBAL_CONN_GENERATION
        path_gen = _CONN_GENERATIONS.get(path_str, 0)
        stale_keys = [
            k
            for k, (meta, _) in conns.items()
            if meta[3] != global_gen or meta[4] != _CONN_GENERATIONS.get(k, 0)
        ]

    for stale_key in stale_keys:
        popped = conns.pop(stale_key, None)
        if popped is not None:
            _close_conn_quietly(popped[1])

    cache_key = (path_str, stat.st_ino, stat.st_mtime_ns, global_gen, path_gen)
    cached = conns.get(path_str)
    if cached is not None:
        if cached[0] == cache_key:
            conns.move_to_end(path_str)
            return cached[1]
        conns.pop(path_str, None)
        _close_conn_quietly(cached[1])

    while len(conns) >= _MAX_RO_CONNS_PER_THREAD:
        _close_conn_quietly(conns.popitem(last=False)[1][1])

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute(f"PRAGMA mmap_size={_sqlite_mmap_bytes()}")
        conn.execute(f"PRAGMA cache_size=-{_sqlite_ro_cache_kib()}")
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
    count_fn = getattr(getter(), "getFunctionCount", None)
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
    built_flag = (domain_flag == "1") if domain_flag is not None else (meta.get("built") == "1")
    if not built_flag:
        return False
    if domain == "functions" and expected_fn_count is not None:
        recorded = meta.get("function_count")
        if recorded is not None and recorded != str(expected_fn_count):
            return False
    return True


def _ensure_meta_table(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute(
        "INSERT OR REPLACE INTO _meta(key, value) VALUES ('schema_version', ?)",
        (_SCHEMA_VERSION,),
    )


@dataclass(frozen=True, slots=True)
class _DomainSpec:
    name: IndexDomain
    exporter_method: str
    create_sql: str
    insert_sql: str
    min_cols: int
    parse_row: Callable[[list[str]], tuple[Any, ...]]
    indexes: tuple[str, ...]
    fts_columns: str
    fts_populate_sql: str
    count_meta_key: str
    select_columns: tuple[str, ...] = ()
    format_row: Callable[[tuple[Any, ...]], dict[str, object]] | None = None
    use_prefix_range: bool = False


def _parse_function_row(parts: list[str]) -> tuple[str, str, int, int, str, int]:
    name = unescape_tsv_field(parts[1])
    return (
        unescape_tsv_field(parts[0]),
        name,
        1 if parts[2] == "1" else 0,
        1 if parts[3] == "1" else 0,
        unescape_tsv_field(parts[4]) if len(parts) >= 5 else "",
        1 if is_auto_hex_name(name) else 0,
    )


def _parse_symbol_row(parts: list[str]) -> tuple[str, str, str, str, int, int]:
    name = unescape_tsv_field(parts[0])
    return (
        name,
        unescape_tsv_field(parts[1]),
        unescape_tsv_field(parts[2]),
        unescape_tsv_field(parts[3]),
        1 if parts[4] == "1" else 0,
        1 if is_auto_hex_name(name) else 0,
    )


def _parse_string_row(parts: list[str]) -> tuple[str, int, str, str, str]:
    value = unescape_tsv_field(parts[3])
    return (
        unescape_tsv_field(parts[0]),
        int(parts[1]),
        unescape_tsv_field(parts[2]),
        value,
        _unquote_string_value(value),
    )


_DOMAIN_SPECS: dict[IndexDomain, _DomainSpec] = {
    "functions": _DomainSpec(
        name="functions",
        exporter_method="exportFunctions",
        create_sql=(
            "CREATE TABLE functions ("
            "id INTEGER PRIMARY KEY, entry_point TEXT NOT NULL, name TEXT NOT NULL, "
            "external INTEGER NOT NULL, thunk INTEGER NOT NULL, "
            "signature TEXT NOT NULL DEFAULT '', is_auto_hex INTEGER NOT NULL DEFAULT 0)"
        ),
        insert_sql=(
            "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)"
        ),
        min_cols=4,
        parse_row=_parse_function_row,
        indexes=(
            "CREATE INDEX idx_functions_entry ON functions(entry_point)",
            "CREATE INDEX idx_functions_auto_hex_name ON functions(name) WHERE is_auto_hex = 1",
        ),
        fts_columns="name",
        fts_populate_sql=(
            "INSERT INTO functions_fts(rowid, name) "
            "SELECT id, name FROM functions WHERE is_auto_hex = 0"
        ),
        count_meta_key="function_count",
        select_columns=("entry_point", "name", "external", "thunk", "signature"),
        format_row=lambda r: {
            "name": r[1],
            "entry_point": r[0],
            "signature": r[4],
            "external": bool(r[2]),
            "thunk": bool(r[3]),
        },
        use_prefix_range=False,
    ),
    "symbols": _DomainSpec(
        name="symbols",
        exporter_method="exportSymbols",
        create_sql=(
            "CREATE TABLE symbols ("
            "id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL, "
            "type TEXT NOT NULL, source TEXT NOT NULL, is_primary INTEGER NOT NULL, "
            "is_auto_hex INTEGER NOT NULL DEFAULT 0)"
        ),
        insert_sql=(
            "INSERT INTO symbols(name, address, type, source, is_primary, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)"
        ),
        min_cols=5,
        parse_row=_parse_symbol_row,
        indexes=(
            "CREATE INDEX idx_symbols_addr ON symbols(address)",
            "CREATE INDEX idx_symbols_auto_hex_name ON symbols(name) WHERE is_auto_hex = 1",
        ),
        fts_columns="name",
        fts_populate_sql=(
            "INSERT INTO symbols_fts(rowid, name) "
            "SELECT id, name FROM symbols WHERE is_auto_hex = 0"
        ),
        count_meta_key="symbol_count",
        select_columns=("name", "address", "type", "source", "is_primary"),
        format_row=lambda r: {
            "name": r[0],
            "address": r[1],
            "type": r[2],
            "source": r[3],
            "primary": bool(r[4]),
        },
        use_prefix_range=True,
    ),
    "strings": _DomainSpec(
        name="strings",
        exporter_method="exportStrings",
        create_sql=(
            "CREATE TABLE strings ("
            "id INTEGER PRIMARY KEY, address TEXT NOT NULL, length INTEGER NOT NULL, "
            "data_type TEXT NOT NULL, value TEXT NOT NULL, unquoted TEXT NOT NULL)"
        ),
        insert_sql=(
            "INSERT INTO strings(address, length, data_type, value, unquoted) "
            "VALUES (?, ?, ?, ?, ?)"
        ),
        min_cols=4,
        parse_row=_parse_string_row,
        indexes=(),
        fts_columns="value, unquoted",
        fts_populate_sql="INSERT INTO strings_fts(strings_fts) VALUES('rebuild')",
        count_meta_key="string_count",
    ),
}


def _get_spec(domain: IndexDomain) -> _DomainSpec:
    spec = _DOMAIN_SPECS.get(domain)
    if spec is None:
        raise ValueError(f"未知索引域：{domain}")
    return spec


def _run_exporter(
    exporter: Any,
    domain: IndexDomain,
    program: Any,
    tsv_path: Path,
    java_cancelled: Any | None,
) -> int:
    method = getattr(exporter, _get_spec(domain).exporter_method)
    if java_cancelled is not None:
        try:
            result = method(program, str(tsv_path), java_cancelled)
            return int(result) if result is not None else 0
        except TypeError:
            pass
    result = method(program, str(tsv_path))
    return int(result) if result is not None else 0


def _import_tsv(
    conn: sqlite3.Connection,
    path: Path,
    spec: _DomainSpec,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    count = 0
    batch: list[tuple[Any, ...]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_idx, line in enumerate(handle):
            if cancel_event is not None and (line_idx & 2047) == 0 and cancel_event.is_set():
                raise IndexBuildCancelled(f"{spec.name} TSV import cancelled")
            parts = line.rstrip("\n").split("\t")
            if len(parts) < spec.min_cols:
                continue
            batch.append(spec.parse_row(parts))
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(spec.insert_sql, batch)
                count += len(batch)
                batch.clear()
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled(f"{spec.name} TSV import cancelled")
    if batch:
        conn.executemany(spec.insert_sql, batch)
        count += len(batch)
    return count


def _import_symbols(
    conn: sqlite3.Connection,
    path: Path,
    *,
    cancel_event: threading.Event | None = None,
) -> int:
    return _import_tsv(conn, path, _DOMAIN_SPECS["symbols"], cancel_event=cancel_event)


def _build_domain_on_conn(
    conn: sqlite3.Connection,
    domain: IndexDomain,
    tsv_path: Path,
    *,
    expected_fn_count: int | None = None,
    cancel_event: threading.Event | None = None,
    program_analyzed: bool = True,
) -> int:
    spec = _get_spec(domain)
    _ensure_meta_table(conn)
    fts = f"{domain}_fts"
    conn.execute(f"DROP TABLE IF EXISTS {fts}")
    conn.execute(f"DROP TABLE IF EXISTS {domain}")
    conn.execute(spec.create_sql)
    if domain == "symbols":
        count = _import_symbols(conn, tsv_path, cancel_event=cancel_event)
    else:
        count = _import_tsv(conn, tsv_path, spec, cancel_event=cancel_event)
    for idx_sql in spec.indexes:
        conn.execute(idx_sql)
    conn.execute(
        f"CREATE VIRTUAL TABLE {fts} USING fts5("
        f"{spec.fts_columns}, content='{domain}', content_rowid='id', tokenize='trigram')"
    )
    conn.execute(f"INSERT INTO {fts}({fts}, rank) VALUES('automerge', 0)")
    conn.execute(f"INSERT INTO {fts}({fts}, rank) VALUES('crisismerge', 2000)")
    conn.execute(f"INSERT INTO {fts}({fts}, rank) VALUES('pgsz', 16384)")
    conn.execute(spec.fts_populate_sql)

    if domain == "functions":
        recorded = expected_fn_count if expected_fn_count is not None else count
        meta_rows = (("functions_built", "1"), (spec.count_meta_key, str(recorded)))
    elif domain == "strings":
        if count == 0 and not program_analyzed:
            meta_rows = (("strings_built", "0"), ("string_count", "0"), ("strings_unanalyzed", "1"))
        else:
            meta_rows = (
                ("strings_built", "1"),
                ("string_count", str(count)),
                ("strings_unanalyzed", "0"),
            )
    else:
        meta_rows = ((f"{domain}_built", "1"), (spec.count_meta_key, str(count)))
    conn.executemany("INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)", meta_rows)
    return count


def _run_domain_build_tx(
    target_path: Path,
    *,
    exclusive: bool,
    domain: IndexDomain,
    tsv_path: Path,
    expected_fn_count: int | None,
    cancel_event: threading.Event | None,
    program_analyzed: bool,
    generation_check: Callable[[], bool] | None,
) -> int:
    conn = sqlite3.connect(
        str(target_path),
        timeout=5.0 if exclusive else 60.0,
        isolation_level=None,
    )
    try:
        _apply_build_pragmas(conn, exclusive=exclusive)
        if cancel_event is not None:
            conn.set_progress_handler(
                lambda: 1 if cancel_event.is_set() else 0,
                _SQLITE_PROGRESS_STEP,
            )
        conn.execute("BEGIN" if exclusive else "BEGIN IMMEDIATE")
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
        if exclusive:
            conn.execute("PRAGMA locking_mode=NORMAL")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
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
            count = _run_domain_build_tx(
                tmp_path,
                exclusive=True,
                domain=domain,
                tsv_path=tsv_path,
                expected_fn_count=expected_fn_count,
                cancel_event=cancel_event,
                program_analyzed=program_analyzed,
                generation_check=generation_check,
            )
            if generation_check is not None and not generation_check():
                raise IndexBuildCancelled(
                    "search index build aborted before publish: program mutated concurrently"
                )
            os.replace(tmp_path, db_path)
            invalidate_index(db_path)
            return count
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    count = _run_domain_build_tx(
        db_path,
        exclusive=False,
        domain=domain,
        tsv_path=tsv_path,
        expected_fn_count=expected_fn_count,
        cancel_event=cancel_event,
        program_analyzed=program_analyzed,
        generation_check=generation_check,
    )
    invalidate_index(db_path)
    return count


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
        invalidate_index(db_path)
        return {"functions": fn_count, "symbols": sym_count, "strings": str_count}
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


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


def _touch_if_ready(
    db_path: Path,
    domain: IndexDomain,
    expected_fn_count: int | None,
    disk_budget: Any | None,
) -> Path | None:
    if not _is_domain_ready(db_path, domain, expected_fn_count):
        return None
    if disk_budget is not None:
        disk_budget.touch(db_path)
    return db_path


def _export_and_validate(
    exporter: Any,
    domain: IndexDomain,
    program: Any,
    program_id: str,
    tsv_path: Path,
    cancel_event: threading.Event | None,
) -> tuple[int, int]:
    java_cancelled = (
        _make_java_atomic_boolean(cancel_event.is_set()) if cancel_event is not None else None
    )
    gen_before = get_program_generation(program_id)
    with _bridge_cancel_event(cancel_event, java_cancelled):
        exported = _run_exporter(exporter, domain, program, tsv_path, java_cancelled)
    return exported, gen_before


def _post_export_ok(
    program_id: str,
    domain: IndexDomain,
    exported: int,
    gen_before: int,
    program_analyzed: bool,
    cancel_event: threading.Event | None,
    t_export: float,
) -> bool:
    if exported < 0 or (cancel_event is not None and cancel_event.is_set()):
        _LOGGER.info(
            "按域导出搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs",
            program_id,
            domain,
            t_export,
        )
        return False
    if get_program_generation(program_id) != gen_before:
        _LOGGER.info(
            "丢弃并发变更导致的陈旧搜索索引导出：program_id=%s domain=%s gen_before=%d gen_now=%d",
            program_id,
            domain,
            gen_before,
            get_program_generation(program_id),
        )
        return False
    if domain == "strings" and exported == 0 and not program_analyzed:
        _LOGGER.info("跳过未分析程序的空 strings 索引写入：program_id=%s", program_id)
        return False
    return True


def _publish_tsv(
    workspace: Any,
    db_path: Path,
    program_id: str,
    domain: IndexDomain,
    tsv_path: Path,
    *,
    expected_fn_count: int | None,
    cancel_event: threading.Event | None,
    program_analyzed: bool,
    gen_before: int,
    disk_budget: Any | None,
    t0: float,
    t_export: float,
) -> Path | None:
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
        monotonic() - t0,
    )
    return db_path


def ensure_search_index(
    workspace: Any,
    program_id: str,
    domain: IndexDomain = "functions",
    *,
    cancel_event: threading.Event | None = None,
    read_lock_factory: Callable[[], AbstractContextManager[None]] | None = None,
) -> Path | None:
    """按域懒构建持久化 SQLite 索引；不可用或被取消时返回 None（由调用方回退）。"""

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
    program: Any = None
    expected_fn_count: int | None = None
    if read_lock_factory is None:
        program = workspace.get(program_id).getCurrentProgram()
        expected_fn_count = _expected_function_count(program) if domain == "functions" else None
        if domain == "strings":
            analyzed_flag = _is_program_analyzed(workspace, program_id, program)
            if analyzed_flag is not None:
                program_analyzed = analyzed_flag
        if _touch_if_ready(db_path, domain, expected_fn_count, disk_budget) is not None:
            return db_path
    elif domain != "functions" and _touch_if_ready(db_path, domain, None, disk_budget) is not None:
        return db_path

    exporter = _load_exporter_class()
    if exporter is None:
        return None

    t0 = monotonic()
    with tempfile.TemporaryDirectory(prefix="ghidra-mcp-idx-") as tmp_dir:
        tsv_path = Path(tmp_dir) / f"{domain}.tsv"

        if read_lock_factory is not None:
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
                if _touch_if_ready(db_path, domain, expected_fn_count, disk_budget) is not None:
                    return db_path
                exported, gen_before = _export_and_validate(
                    exporter, domain, program, program_id, tsv_path, cancel_event
                )
            t_export = monotonic() - t0
            if not _post_export_ok(
                program_id, domain, exported, gen_before, program_analyzed, cancel_event, t_export
            ):
                return None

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
                if _touch_if_ready(db_path, domain, expected_fn_count, disk_budget) is not None:
                    return db_path
                return _publish_tsv(
                    workspace,
                    db_path,
                    program_id,
                    domain,
                    tsv_path,
                    expected_fn_count=expected_fn_count,
                    cancel_event=cancel_event,
                    program_analyzed=program_analyzed,
                    gen_before=gen_before,
                    disk_budget=disk_budget,
                    t0=t0,
                    t_export=t_export,
                )

        with lock_fn(program_id):
            if cancel_event is not None and cancel_event.is_set():
                return None
            if _touch_if_ready(db_path, domain, expected_fn_count, disk_budget) is not None:
                return db_path
            exported, gen_before = _export_and_validate(
                exporter, domain, program, program_id, tsv_path, cancel_event
            )
            t_export = monotonic() - t0
            if not _post_export_ok(
                program_id, domain, exported, gen_before, program_analyzed, cancel_event, t_export
            ):
                return None
            return _publish_tsv(
                workspace,
                db_path,
                program_id,
                domain,
                tsv_path,
                expected_fn_count=expected_fn_count,
                cancel_event=cancel_event,
                program_analyzed=program_analyzed,
                gen_before=gen_before,
                disk_budget=disk_budget,
                t0=t0,
                t_export=t_export,
            )


def _check_incremental_meta(db_path: Path) -> tuple[bool | None, bool, bool]:
    meta = _read_meta(db_path)
    if meta is None:
        return True, False, False
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False, False, False
    built_all = meta.get("built") == "1"
    return None, (meta.get("functions_built") == "1" or built_all), (
        meta.get("symbols_built") == "1" or built_all
    )


def _rename_fts_rows(
    conn: sqlite3.Connection,
    table: str,
    rows: list[tuple[int, str, int]],
    new_name: str,
    new_auto_hex: int,
    *,
    allowed_old_names: set[str] | None = None,
) -> set[str]:
    fts = f"{table}_fts"
    old_names: set[str] = set()
    for row_id, old_name, old_auto_hex in rows:
        if allowed_old_names is not None and allowed_old_names and old_name not in allowed_old_names:
            continue
        old_names.add(old_name)
        if not old_auto_hex:
            conn.execute(
                f"INSERT INTO {fts}({fts}, rowid, name) VALUES('delete', ?, ?)",
                (row_id, old_name),
            )
        conn.execute(
            f"UPDATE {table} SET name = ?, is_auto_hex = ? WHERE id = ?",
            (new_name, new_auto_hex, row_id),
        )
        if not new_auto_hex:
            conn.execute(f"INSERT INTO {fts}(rowid, name) VALUES(?, ?)", (row_id, new_name))
    return old_names


def _delete_function_rows(conn: sqlite3.Connection, entry_point: str) -> int:
    rows = conn.execute(
        "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?",
        (entry_point,),
    ).fetchall()
    for row_id, old_name, old_auto_hex in rows:
        if not old_auto_hex:
            conn.execute(
                "INSERT INTO functions_fts(functions_fts, rowid, name) VALUES('delete', ?, ?)",
                (row_id, old_name),
            )
        conn.execute("DELETE FROM functions WHERE id = ?", (row_id,))
    return len(rows)


def _adjust_function_count(conn: sqlite3.Connection, delta: int) -> None:
    if delta == 0:
        return
    row = conn.execute("SELECT value FROM _meta WHERE key = 'function_count'").fetchone()
    if row is not None:
        try:
            updated = max(0, int(row[0]) + delta)
            conn.execute(
                "INSERT OR REPLACE INTO _meta(key, value) VALUES ('function_count', ?)",
                (str(updated),),
            )
        except ValueError:
            pass


def update_function_name(db_path: Path, entry_point: str, new_name: str) -> bool:
    """原地增量更新 SQLite 中的函数名与 FTS5 索引（<1 ms），避免整库重建。"""

    early, has_functions, has_symbols = _check_incremental_meta(db_path)
    if early is not None:
        return early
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
            old_names = _rename_fts_rows(conn, "functions", rows, new_name, new_auto_hex)
        if has_symbols:
            sym_rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM symbols WHERE address = ? AND type = 'Function'",
                (entry_point,),
            ).fetchall()
            _rename_fts_rows(
                conn, "symbols", sym_rows, new_name, new_auto_hex, allowed_old_names=old_names
            )
        conn.commit()
        invalidate_index(db_path)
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

    early, has_functions, has_symbols = _check_incremental_meta(db_path)
    if early is not None:
        return early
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
            _rename_fts_rows(conn, "symbols", rows, new_name, new_auto_hex)
        if has_functions:
            fn_rows = conn.execute(
                "SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ? AND name = ?",
                (address, old_name),
            ).fetchall()
            _rename_fts_rows(conn, "functions", fn_rows, new_name, new_auto_hex)
        conn.commit()
        invalidate_index(db_path)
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

    early, has_functions, _ = _check_incremental_meta(db_path)
    if early is not None:
        return early
    if not has_functions:
        return True
    auto_hex = 1 if is_auto_hex_name(name) else 0
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        removed = _delete_function_rows(conn, entry_point)
        cursor = conn.execute(
            "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (entry_point, name, 1 if external else 0, 1 if thunk else 0, signature, auto_hex),
        )
        if not auto_hex and cursor.lastrowid is not None:
            conn.execute(
                "INSERT INTO functions_fts(rowid, name) VALUES(?, ?)",
                (cursor.lastrowid, name),
            )
        _adjust_function_count(conn, 1 - removed)
        conn.commit()
        invalidate_index(db_path)
        return True
    except Exception:
        _LOGGER.warning("增量插入函数索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def delete_function(db_path: Path, entry_point: str) -> bool:
    """原地增量从 SQLite 删除单个函数及其 FTS5 记录（<1 ms），避免删库重建。"""

    early, has_functions, _ = _check_incremental_meta(db_path)
    if early is not None:
        return early
    if not has_functions:
        return True
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        removed = _delete_function_rows(conn, entry_point)
        _adjust_function_count(conn, -removed)
        conn.commit()
        invalidate_index(db_path)
        return True
    except Exception:
        _LOGGER.warning("增量删除函数索引失败，将退回重建", exc_info=True)
        return False
    finally:
        conn.close()


def _query_named_domain(
    db_path: Path,
    domain: IndexDomain,
    *,
    offset: int,
    limit: int,
    contains: str | None,
) -> list[dict[str, object]]:
    spec = _get_spec(domain)
    assert spec.format_row is not None
    cols = ", ".join(spec.select_columns)
    t_cols = ", ".join(f"t.{col}" for col in spec.select_columns)
    fts = f"{domain}_fts"
    conn = _get_ro_connection(db_path)

    if contains is None or contains == "":
        rows = conn.execute(
            f"SELECT {cols} FROM {domain} ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    elif len(contains) >= 3:
        if _could_match_auto_hex(contains):
            if spec.use_prefix_range and _AUTO_HEX_PREFIX_QUERY_RE.match(contains):
                auto_where = "is_auto_hex = 1 AND name >= ? AND name < ?"
                auto_params: tuple[object, ...] = (contains, _prefix_upper_bound(contains))
            else:
                auto_where = "is_auto_hex = 1 AND name LIKE ? ESCAPE '\\' AND instr(name, ?) > 0"
                auto_params = (f"%{_escape_like(contains)}%", contains)
            rows = conn.execute(
                f"SELECT {cols} FROM ("
                f"  SELECT t.id, {t_cols} FROM {domain} t "
                f"  JOIN {fts} ON t.id = {fts}.rowid "
                f"  WHERE t.is_auto_hex = 0 AND {fts} MATCH ? AND instr(t.name, ?) > 0 "
                f"  UNION ALL "
                f"  SELECT id, {cols} FROM {domain} WHERE {auto_where}"
                f") ORDER BY id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, *auto_params, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                f"SELECT {t_cols} FROM {domain} t "
                f"JOIN {fts} ON t.id = {fts}.rowid "
                f"WHERE t.is_auto_hex = 0 AND {fts} MATCH ? AND instr(t.name, ?) > 0 "
                f"ORDER BY t.id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, limit, offset),
            ).fetchall()
    else:
        rows = conn.execute(
            f"SELECT {cols} FROM {domain} WHERE instr(name, ?) > 0 ORDER BY id LIMIT ? OFFSET ?",
            (contains, limit, offset),
        ).fetchall()
    return [spec.format_row(row) for row in rows]


def query_functions(
    db_path: Path,
    *,
    offset: int,
    limit: int,
    contains: str | None,
) -> list[dict[str, object]]:
    return _query_named_domain(db_path, "functions", offset=offset, limit=limit, contains=contains)


_DEFAULT_MAX_FUNCTION_DISTANCE = 0x100000


def _parse_entry_address(text: str) -> tuple[str, int] | None:
    cleaned = text.strip()
    if not cleaned:
        return None
    space = ""
    offset_part = cleaned
    for sep in ("::", ":"):
        if sep in cleaned:
            raw_space, _, offset_part = cleaned.rpartition(sep)
            space = f"{raw_space}{sep}"
            break
    offset_part = offset_part.strip()
    if not offset_part:
        return None
    if offset_part.lower().startswith("0x"):
        offset_part = offset_part[2:]
    try:
        return space, int(offset_part, 16)
    except ValueError:
        return None


def _candidate_entry_keys(
    addr_text: str,
    address_offset: int | None,
) -> tuple[str, int, tuple[str, ...]] | None:
    parsed = _parse_entry_address(addr_text) if addr_text else None
    if parsed is not None:
        space, parsed_off = parsed
        offset = parsed_off if address_offset is None else address_offset
    elif address_offset is not None:
        space, offset = "", address_offset
    else:
        return None
    if offset < 0:
        return None
    raw_hex = f"{offset:x}"
    padded_8 = f"{offset:08x}" if len(raw_hex) < 8 else raw_hex
    padded_16 = f"{offset:016x}"
    candidates: list[str] = []
    for key in (
        addr_text.strip().lower() if addr_text else "",
        f"{space}{padded_8}",
        f"{space}{padded_16}",
    ):
        if key and key not in candidates:
            candidates.append(key)
    return space, offset, tuple(candidates)


def _lookup_nearest_function_on_conn(
    conn: sqlite3.Connection,
    addr_text: str,
    address_offset: int | None,
    *,
    max_distance: int,
) -> str | None:
    key_info = _candidate_entry_keys(addr_text, address_offset)
    if key_info is None:
        return None
    space, target_off, candidates = key_info
    space_lower = space.lower()
    best_name: str | None = None
    best_dist: int | None = None

    for cand in candidates:
        if space:
            row = conn.execute(
                "SELECT entry_point, name FROM functions "
                "WHERE external = 0 AND entry_point >= ? AND entry_point <= ? "
                "ORDER BY entry_point DESC LIMIT 1",
                (space, cand),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT entry_point, name FROM functions "
                "WHERE external = 0 AND entry_point <= ? "
                "ORDER BY entry_point DESC LIMIT 1",
                (cand,),
            ).fetchone()
        if row is None:
            continue
        parsed_row = _parse_entry_address(str(row[0]))
        if parsed_row is None:
            continue
        row_space, row_off = parsed_row
        if row_space.lower() != space_lower:
            continue
        dist = target_off - row_off
        if dist < 0 or dist > max_distance:
            continue
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best_name = str(row[1])
            if dist == 0:
                break
    return best_name


def resolve_functions_for_addresses(
    db_path: Path,
    targets: list[tuple[str, int | None]] | tuple[tuple[str, int | None], ...],
    *,
    max_distance: int = _DEFAULT_MAX_FUNCTION_DISTANCE,
) -> list[str | None]:
    """只读批量按地址解析所属/最近前驱函数名（利用 idx_functions_entry B-Tree 索引）。"""

    if not targets:
        return []
    try:
        conn = _get_ro_connection(db_path)
        return [
            _lookup_nearest_function_on_conn(
                conn, addr_text, addr_offset, max_distance=max_distance
            )
            for addr_text, addr_offset in targets
        ]
    except Exception:
        return [None] * len(targets)


def resolve_function_for_address(
    db_path: Path,
    address: str,
    *,
    address_offset: int | None = None,
    max_distance: int = _DEFAULT_MAX_FUNCTION_DISTANCE,
) -> str | None:
    """只读按地址解析所属/最近前驱函数名。"""

    return resolve_functions_for_addresses(
        db_path, ((address, address_offset),), max_distance=max_distance
    )[0]


def query_symbols(
    db_path: Path,
    *,
    offset: int,
    limit: int,
    contains: str | None,
) -> list[dict[str, object]]:
    return _query_named_domain(db_path, "symbols", offset=offset, limit=limit, contains=contains)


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
            "SELECT address, length, data_type, value FROM strings ORDER BY id LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return [
            {"address": a, "length": int(ln), "data_type": dt, "value": v}
            for a, ln, dt, v in rows
        ]

    if match_mode in {"contains", "exact", "prefix", "suffix"} and len(contains) >= 3:
        col = "value" if match_mode == "contains" else "unquoted"
        cursor = conn.execute(
            "SELECT s.address, s.length, s.data_type, s.value "
            "FROM strings s JOIN strings_fts ON s.id = strings_fts.rowid "
            "WHERE strings_fts MATCH ? ORDER BY s.id",
            (f"{col} : {_fts_phrase(contains)}",),
        )
    else:
        cursor = conn.execute("SELECT address, length, data_type, value FROM strings ORDER BY id")

    matched: list[dict[str, object]] = []
    skipped = 0
    for address, length, data_type, value in cursor:
        if matcher is not None and not matcher(value):
            continue
        if skipped < offset:
            skipped += 1
            continue
        matched.append(
            {"address": address, "length": int(length), "data_type": data_type, "value": value}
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
    rows = [
        (
            selector,
            str(item.get("class", "")),
            str(item.get("kind", "")),
            str(item.get("address", "")),
            None if "category" not in item else str(item["category"]),
        )
        for selector, items in grouped.items()
        for item in items
    ]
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
        conn.execute("CREATE INDEX idx_objc_impls_sel ON objc_selector_impls(selector)")
        conn.executemany(
            "INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)",
            (("objc_impls_built", "1"), ("objc_impls_count", str(len(rows)))),
        )
        conn.commit()
        invalidate_index(db_path)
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
        entry: dict[str, object] = {"class": class_name, "kind": kind, "address": address}
        if category is not None:
            entry["category"] = category
        out.append(entry)
    return out, truncated
