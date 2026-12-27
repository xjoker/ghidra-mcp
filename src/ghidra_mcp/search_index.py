"""持久化 SQLite（B-Tree + FTS5 trigram）只读搜索索引。"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, suppress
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
_SCHEMA_VERSION, _BATCH_SIZE, _SQLITE_PROGRESS_STEP = "3", 20_000, 2000
_ALL_DOMAIN_TABLES = (
    "functions_fts",
    "functions",
    "symbols_fts",
    "symbols",
    "strings_fts",
    "strings",
    "objc_selector_impls",
)
_DEFAULT_MMAP_MB, _MAX_RO_MMAP_BYTES = 256, 512 * 1024 * 1024
_DEFAULT_RO_CACHE_KIB, _MIN_RO_CACHE_KIB, _MAX_RO_CACHE_KIB = 8192, 1024, 16384
_THREAD_LOCAL, _MAX_RO_CONNS_PER_THREAD = threading.local(), 4
_CONN_GENERATION_LOCK, _GLOBAL_CONN_GENERATION = threading.Lock(), 0
_CONN_GENERATIONS: dict[str, int] = {}
_PROGRAM_GEN_LOCK = threading.Lock()
_PROGRAM_GENERATIONS: dict[str, int] = {}
_AUTO_HEX_PREFIXES = ("FUN_", "LAB_", "DAT_", "PTR_", "SUB_", "switchD_")
_AUTO_HEX_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]+$")
_AUTO_HEX_PREFIX_QUERY_RE = re.compile(r"^(?:FUN_|LAB_|DAT_|PTR_|SUB_|switchD_)[0-9a-fA-F]*$")
_AUTO_HEX_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_TSV_UNESCAPE_RE, _TSV_UNESCAPE_MAP = re.compile(r"\\([tnr\\])"), {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}
IndexDomain = Literal["functions", "symbols", "strings"]
_VALID_DOMAINS, _DEFAULT_MAX_FUNCTION_DISTANCE = frozenset({"functions", "symbols", "strings"}), 0x100000

class IndexBuildCancelled(Exception): ...

def _make_java_atomic_boolean(initial: bool = False) -> Any | None:
    try:
        import jpype
        return jpype.JClass("java.util.concurrent.atomic.AtomicBoolean")(bool(initial)) if jpype.isJVMStarted() else None
    except Exception:
        return None

@contextmanager
def _bridge_cancel_event(cancel_event: threading.Event | None, java_cancelled: Any | None) -> Iterator[None]:
    if cancel_event is None or java_cancelled is None:
        yield
        return
    if cancel_event.is_set():
        with suppress(Exception):
            java_cancelled.set(True)
        yield
        return
    stop = threading.Event()
    def _watch() -> None:
        while not stop.is_set():
            if cancel_event.wait(timeout=0.02):
                with suppress(Exception):
                    java_cancelled.set(True)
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
    return not contains or bool(_AUTO_HEX_PURE_HEX_RE.match(contains)) or any(contains in p or any(contains.startswith(p[c:]) and _AUTO_HEX_PURE_HEX_RE.match(contains[len(p) - c :]) for c in range(len(p))) for p in _AUTO_HEX_PREFIXES)
def _hw_profile() -> Any | None:
    try:
        from .hardware import current_hardware_profile
        return current_hardware_profile()
    except Exception:
        return None
def _sqlite_mmap_bytes() -> int:
    if (raw := os.environ.get("GHIDRA_MCP_SQLITE_MMAP_MB")) is not None:
        with suppress(ValueError):
            return max(0, int(raw.strip())) * 1024 * 1024
    if (prof := _hw_profile()) is not None and (raw_mmap := getattr(prof, "sqlite_mmap_bytes", None)) is not None:
        with suppress(Exception):
            return min(_MAX_RO_MMAP_BYTES, max(0, int(raw_mmap)))
    return _DEFAULT_MMAP_MB * 1024 * 1024
def _sqlite_ro_cache_kib() -> int:
    if (prof := _hw_profile()) is not None and (raw_kb := getattr(prof, "sqlite_ro_cache_kb", None)) is not None:
        with suppress(Exception):
            return max(_MIN_RO_CACHE_KIB, min(_MAX_RO_CACHE_KIB, int(raw_kb)))
    return _DEFAULT_RO_CACHE_KIB
def _sqlite_build_threads() -> int:
    from .hardware import current_hardware_profile
    prof = current_hardware_profile()
    return int(getattr(prof, "sqlite_threads", max(1, min(prof.effective_cpus, 8))))
def _sqlite_build_cache_kib() -> int:
    from .hardware import current_hardware_profile
    prof = current_hardware_profile()
    return max(32, int(getattr(prof, "sqlite_cache_mb", min(512, max(32, int(prof.memory_bytes // (1024**2) * 0.02)))))) * 1024
def _apply_build_pragmas(conn: sqlite3.Connection, *, exclusive: bool) -> None:
    pragmas = ("page_size=16384", "synchronous=OFF", "journal_mode=OFF", "locking_mode=EXCLUSIVE") if exclusive else ("journal_mode=WAL", "synchronous=NORMAL")
    for p in (*pragmas, "temp_store=MEMORY", f"cache_size=-{_sqlite_build_cache_kib()}", f"threads={_sqlite_build_threads()}"):
        conn.execute(f"PRAGMA {p}")
def _finalize_exclusive_wal(conn: sqlite3.Connection) -> None:
    for p in ("locking_mode=NORMAL", "journal_mode=WAL", "wal_checkpoint(TRUNCATE)"):
        conn.execute(f"PRAGMA {p}")
def unescape_tsv_field(value: str) -> str:
    return _TSV_UNESCAPE_RE.sub(lambda m: _TSV_UNESCAPE_MAP[m.group(1)], value) if "\\" in value else value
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
        return jpype.JClass("ghidra.mcp.FastIndexExporter") if jpype.isJVMStarted() else None
    except Exception:
        return None
def _close_conn_quietly(conn: sqlite3.Connection) -> None:
    with suppress(Exception):
        conn.close()
def invalidate_index(db_path: Path | str | None = None) -> int:
    global _GLOBAL_CONN_GENERATION
    with _CONN_GENERATION_LOCK:
        if db_path is None:
            _GLOBAL_CONN_GENERATION += 1
            return _GLOBAL_CONN_GENERATION
        key = str(Path(db_path))
        _CONN_GENERATIONS[key] = _CONN_GENERATIONS.get(key, 0) + 1
        return _CONN_GENERATIONS[key]
def bump_program_generation(program_id: str) -> int:
    with _PROGRAM_GEN_LOCK:
        _PROGRAM_GENERATIONS[program_id] = _PROGRAM_GENERATIONS.get(program_id, 0) + 1
        return _PROGRAM_GENERATIONS[program_id]
def get_program_generation(program_id: str) -> int:
    with _PROGRAM_GEN_LOCK:
        return _PROGRAM_GENERATIONS.get(program_id, 0)
def seed_program_generation(program_id: str, floor: int) -> int:
    with _PROGRAM_GEN_LOCK:
        next_gen = max(_PROGRAM_GENERATIONS.get(program_id, 0), int(floor))
        _PROGRAM_GENERATIONS[program_id] = next_gen
        return next_gen

def _get_ro_connection(db_path: Path) -> sqlite3.Connection:
    stat, path_str = db_path.stat(), str(Path(db_path))
    if (conns := getattr(_THREAD_LOCAL, "conns", None)) is None:
        conns = _THREAD_LOCAL.conns = OrderedDict()
    with _CONN_GENERATION_LOCK:
        global_gen, path_gen = _GLOBAL_CONN_GENERATION, _CONN_GENERATIONS.get(path_str, 0)
        stale = [k for k, (meta, _) in conns.items() if meta[-2] != global_gen or meta[-1] != _CONN_GENERATIONS.get(k, 0)]
    for k in stale:
        if popped := conns.pop(k, None):
            _close_conn_quietly(popped[1])
    cache_key = (path_str, stat.st_dev, stat.st_ino, stat.st_mtime_ns, global_gen, path_gen)
    if (cached := conns.get(path_str)) is not None:
        if cached[0] == cache_key:
            conns.move_to_end(path_str)
            return cached[1]
        conns.pop(path_str, None)
        _close_conn_quietly(cached[1])
    while len(conns) >= _MAX_RO_CONNS_PER_THREAD:
        _close_conn_quietly(conns.popitem(last=False)[1][1])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    try:
        for p in ("query_only=ON", f"mmap_size={_sqlite_mmap_bytes()}", f"cache_size=-{_sqlite_ro_cache_kib()}", "temp_store=MEMORY"):
            conn.execute(f"PRAGMA {p}")
    except Exception:
        _close_conn_quietly(conn)
        raise
    conns[path_str] = (cache_key, conn)
    return conn

def _read_meta(db_path: Path) -> dict[str, str] | None:
    if not db_path.is_file():
        return None
    try:
        return dict(_get_ro_connection(db_path).execute("SELECT key, value FROM _meta").fetchall())
    except Exception:
        return None

def _is_program_analyzed(workspace: Any, program_id: str, program: Any) -> bool | None:
    if callable(state_fn := getattr(workspace, "analysis_state", None)):
        with suppress(Exception):
            if isinstance(st := state_fn(program_id), dict) and "analysis_profile" in st:
                return st.get("analysis_profile") is not None
    if program is not None and hasattr(program, "getOptions"):
        with suppress(Exception):
            from . import analyzers
            if isinstance(st := analyzers.read_state(program), dict) and "analysis_profile" in st:
                return st.get("analysis_profile") is not None
    return None

def _is_domain_ready(db_path: Path, domain: IndexDomain, expected_fn_count: int | None) -> bool:
    if (meta := _read_meta(db_path)) is None or meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    df = meta.get(f"{domain}_built")
    if not ((df == "1") if df is not None else (meta.get("built") == "1")):
        return False
    return not (domain == "functions" and expected_fn_count is not None and (rec := meta.get("function_count")) is not None and rec != str(expected_fn_count))

def _ensure_meta_table(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    ver_row = conn.execute("SELECT value FROM _meta WHERE key = 'schema_version'").fetchone()
    if ver_row is not None and ver_row[0] == _SCHEMA_VERSION:
        return
    has_old_state = ver_row is not None
    if not has_old_state:
        has_old_state = conn.execute("SELECT 1 FROM _meta LIMIT 1").fetchone() is not None
    if not has_old_state:
        placeholders = ", ".join("?" for _ in _ALL_DOMAIN_TABLES)
        has_old_state = (
            conn.execute(
                f"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name IN ({placeholders}) LIMIT 1",
                _ALL_DOMAIN_TABLES,
            ).fetchone()
            is not None
        )
    if has_old_state:
        for tbl in _ALL_DOMAIN_TABLES:
            conn.execute(f"DROP TABLE IF EXISTS {tbl}")
        conn.execute("DELETE FROM _meta")
        conn.executemany(
            "INSERT INTO _meta(key, value) VALUES (?, ?)",
            (
                ("built", "0"),
                ("functions_built", "0"),
                ("symbols_built", "0"),
                ("strings_built", "0"),
                ("objc_impls_built", "0"),
                ("schema_version", _SCHEMA_VERSION),
            ),
        )
    else:
        conn.execute("INSERT OR REPLACE INTO _meta(key, value) VALUES ('schema_version', ?)", (_SCHEMA_VERSION,))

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

def _parse_fn_row(p: list[str]) -> tuple[str, str, int, int, str, int]:
    name = unescape_tsv_field(p[1])
    return unescape_tsv_field(p[0]), name, int(p[2] == "1"), int(p[3] == "1"), unescape_tsv_field(p[4]) if len(p) >= 5 else "", int(is_auto_hex_name(name))
def _parse_sym_row(p: list[str]) -> tuple[str, str, str, str, int, int]:
    name = unescape_tsv_field(p[0])
    return name, unescape_tsv_field(p[1]), unescape_tsv_field(p[2]), unescape_tsv_field(p[3]), int(p[4] == "1"), int(is_auto_hex_name(name))
def _parse_str_row(p: list[str]) -> tuple[str, int, str, str, str]:
    val = unescape_tsv_field(p[3])
    return unescape_tsv_field(p[0]), int(p[1]), unescape_tsv_field(p[2]), val, _unquote_string_value(val)

_DOMAIN_SPECS: dict[IndexDomain, _DomainSpec] = {
    "functions": _DomainSpec(
        "functions", "exportFunctions",
        "CREATE TABLE functions (id INTEGER PRIMARY KEY, entry_point TEXT NOT NULL, name TEXT NOT NULL, external INTEGER NOT NULL, thunk INTEGER NOT NULL, signature TEXT NOT NULL DEFAULT '', is_auto_hex INTEGER NOT NULL DEFAULT 0)",
        "INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) VALUES (?, ?, ?, ?, ?, ?)", 4, _parse_fn_row,
        ("CREATE INDEX idx_functions_entry ON functions(entry_point)", "CREATE INDEX idx_functions_auto_hex_name ON functions(name) WHERE is_auto_hex = 1"),
        "name", "INSERT INTO functions_fts(rowid, name) SELECT id, name FROM functions WHERE is_auto_hex = 0", "function_count",
        ("entry_point", "name", "external", "thunk", "signature"),
        lambda r: {"name": r[1], "entry_point": r[0], "signature": r[4], "external": bool(r[2]), "thunk": bool(r[3])}, True,
    ),
    "symbols": _DomainSpec(
        "symbols", "exportSymbols",
        "CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL, type TEXT NOT NULL, source TEXT NOT NULL, is_primary INTEGER NOT NULL, is_auto_hex INTEGER NOT NULL DEFAULT 0)",
        "INSERT INTO symbols(name, address, type, source, is_primary, is_auto_hex) VALUES (?, ?, ?, ?, ?, ?)", 5, _parse_sym_row,
        ("CREATE INDEX idx_symbols_addr ON symbols(address)", "CREATE INDEX idx_symbols_auto_hex_name ON symbols(name) WHERE is_auto_hex = 1"),
        "name", "INSERT INTO symbols_fts(rowid, name) SELECT id, name FROM symbols WHERE is_auto_hex = 0", "symbol_count",
        ("name", "address", "type", "source", "is_primary"),
        lambda r: {"name": r[0], "address": r[1], "type": r[2], "source": r[3], "primary": bool(r[4])}, True,
    ),
    "strings": _DomainSpec(
        "strings", "exportStrings",
        "CREATE TABLE strings (id INTEGER PRIMARY KEY, address TEXT NOT NULL, length INTEGER NOT NULL, data_type TEXT NOT NULL, value TEXT NOT NULL, unquoted TEXT NOT NULL)",
        "INSERT INTO strings(address, length, data_type, value, unquoted) VALUES (?, ?, ?, ?, ?)", 4, _parse_str_row, (),
        "value, unquoted", "INSERT INTO strings_fts(strings_fts) VALUES('rebuild')", "string_count",
    ),
}

def _get_spec(domain: IndexDomain) -> _DomainSpec:
    if (spec := _DOMAIN_SPECS.get(domain)) is None:
        raise ValueError(f"未知索引域：{domain}")
    return spec

def _import_tsv(conn: sqlite3.Connection, path: Path, spec: _DomainSpec, *, cancel_event: threading.Event | None = None) -> int:
    count, batch = 0, []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_idx, line in enumerate(handle):
            if cancel_event is not None and (line_idx & 2047) == 0 and cancel_event.is_set():
                raise IndexBuildCancelled(f"{spec.name} TSV import cancelled")
            if len(parts := line.rstrip("\n").split("\t")) < spec.min_cols:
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

def _import_symbols(conn: sqlite3.Connection, path: Path, *, cancel_event: threading.Event | None = None) -> int:
    return _import_tsv(conn, path, _DOMAIN_SPECS["symbols"], cancel_event=cancel_event)

def _build_domain_on_conn(
    conn: sqlite3.Connection, domain: IndexDomain, tsv_path: Path, *,
    expected_fn_count: int | None = None, cancel_event: threading.Event | None = None, program_analyzed: bool = True,
) -> int:
    spec, fts = _get_spec(domain), f"{domain}_fts"
    _ensure_meta_table(conn)
    conn.execute(f"DROP TABLE IF EXISTS {fts}")
    conn.execute(f"DROP TABLE IF EXISTS {domain}")
    conn.execute(spec.create_sql)
    count = _import_symbols(conn, tsv_path, cancel_event=cancel_event) if domain == "symbols" else _import_tsv(conn, tsv_path, spec, cancel_event=cancel_event)
    for idx_sql in spec.indexes:
        conn.execute(idx_sql)
    conn.execute(f"CREATE VIRTUAL TABLE {fts} USING fts5({spec.fts_columns}, content='{domain}', content_rowid='id', tokenize='trigram')")
    for k, v in (("automerge", 0), ("crisismerge", 2000), ("pgsz", 16384)):
        conn.execute(f"INSERT INTO {fts}({fts}, rank) VALUES('{k}', {v})")
    conn.execute(spec.fts_populate_sql)
    if domain == "functions":
        meta_rows: tuple[tuple[str, str], ...] = (("functions_built", "1"), (spec.count_meta_key, str(count if expected_fn_count is None else expected_fn_count)))
    elif domain == "strings":
        meta_rows = (("strings_built", "0"), ("string_count", "0"), ("strings_unanalyzed", "1")) if (count == 0 and not program_analyzed) else (("strings_built", "1"), ("string_count", str(count)), ("strings_unanalyzed", "0"))
    else:
        meta_rows = ((f"{domain}_built", "1"), (spec.count_meta_key, str(count)))
    conn.executemany("INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)", meta_rows)
    return count

def _run_domain_build_tx(
    target_path: Path, *, exclusive: bool, domain: IndexDomain, tsv_path: Path,
    expected_fn_count: int | None, cancel_event: threading.Event | None,
    program_analyzed: bool, generation_check: Callable[[], bool] | None,
) -> int:
    conn = sqlite3.connect(str(target_path), timeout=5.0 if exclusive else 60.0, isolation_level=None)
    try:
        _apply_build_pragmas(conn, exclusive=exclusive)
        if cancel_event is not None:
            conn.set_progress_handler(lambda: 1 if cancel_event.is_set() else 0, _SQLITE_PROGRESS_STEP)
        conn.execute("BEGIN" if exclusive else "BEGIN IMMEDIATE")
        count = _build_domain_on_conn(conn, domain, tsv_path, expected_fn_count=expected_fn_count, cancel_event=cancel_event, program_analyzed=program_analyzed)
        if generation_check is not None and not generation_check():
            raise IndexBuildCancelled("search index build aborted before commit: program mutated concurrently")
        conn.execute("COMMIT")
        conn.set_progress_handler(None, 0)
        if exclusive:
            _finalize_exclusive_wal(conn)
        else:
            with suppress(sqlite3.Error):
                conn.execute("PRAGMA journal_size_limit=67108864")
                conn.execute("PRAGMA busy_timeout=0")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return count
    except (sqlite3.OperationalError, IndexBuildCancelled) as exc:
        conn.set_progress_handler(None, 0)
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if isinstance(exc, sqlite3.OperationalError) and "interrupted" in str(exc).lower():
            raise IndexBuildCancelled("search index build interrupted") from exc
        raise
    finally:
        conn.close()

def _remove_sqlite_sidecars(db_path: Path, *, include_main: bool = False) -> None:
    suffixes = ("-wal", "-shm", "") if include_main else ("-wal", "-shm")
    for sfx in suffixes:
        with suppress(OSError):
            Path(f"{db_path}{sfx}").unlink(missing_ok=True)


def _atomic_build(db_path: Path, build_fn: Callable[[Path], Any], *, check_before_publish: Callable[[], bool] | None = None) -> Any:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = db_path.with_name(f"{db_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        result = build_fn(tmp_path)
        if check_before_publish is not None and not check_before_publish():
            raise IndexBuildCancelled("search index build aborted before publish: program mutated concurrently")
        _remove_sqlite_sidecars(db_path, include_main=False)
        os.replace(tmp_path, db_path)
        invalidate_index(db_path)
        return result
    finally:
        for sfx in ("-wal", "-shm", ""):
            cand = Path(f"{tmp_path}{sfx}")
            if cand.exists():
                with suppress(OSError):
                    cand.unlink()

def build_domain_from_tsv(
    db_path: Path, *, domain: IndexDomain, tsv_path: Path, expected_fn_count: int | None = None,
    cancel_event: threading.Event | None = None, program_analyzed: bool = True, generation_check: Callable[[], bool] | None = None,
) -> int:
    if domain not in _VALID_DOMAINS:
        raise ValueError(f"未知索引域：{domain}")
    if cancel_event is not None and cancel_event.is_set():
        raise IndexBuildCancelled("search index build cancelled before start")
    if generation_check is not None and not generation_check():
        raise IndexBuildCancelled("search index build aborted: program mutated concurrently")
    kw: dict[str, Any] = dict(domain=domain, tsv_path=tsv_path, expected_fn_count=expected_fn_count, cancel_event=cancel_event, program_analyzed=program_analyzed, generation_check=generation_check)
    if not db_path.is_file():
        return int(_atomic_build(db_path, lambda tmp: _run_domain_build_tx(tmp, exclusive=True, **kw), check_before_publish=generation_check))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        count = _run_domain_build_tx(db_path, exclusive=False, **kw)
    except sqlite3.DatabaseError:
        _LOGGER.warning("搜索索引数据库损坏，删除后重建：%s", db_path, exc_info=True)
        invalidate_index(db_path)
        _remove_sqlite_sidecars(db_path, include_main=True)
        return int(_atomic_build(db_path, lambda tmp: _run_domain_build_tx(tmp, exclusive=True, **kw), check_before_publish=generation_check))
    invalidate_index(db_path)
    return count

_REAL_BUILD_DOMAIN_FROM_TSV = build_domain_from_tsv

def build_sqlite_from_tsvs(
    db_path: Path, *, functions_tsv: Path, symbols_tsv: Path, strings_tsv: Path, expected_fn_count: int | None = None,
) -> dict[str, int]:
    def _build(tmp_path: Path) -> dict[str, int]:
        conn = sqlite3.connect(str(tmp_path))
        try:
            _apply_build_pragmas(conn, exclusive=True)
            counts = {
                "functions": _build_domain_on_conn(conn, "functions", functions_tsv, expected_fn_count=expected_fn_count),
                "symbols": _build_domain_on_conn(conn, "symbols", symbols_tsv),
                "strings": _build_domain_on_conn(conn, "strings", strings_tsv),
            }
            conn.execute("INSERT OR REPLACE INTO _meta(key, value) VALUES ('built', '1')")
            conn.commit()
            _finalize_exclusive_wal(conn)
            conn.commit()
            return counts
        finally:
            conn.close()
    return _atomic_build(db_path, _build)

def existing_ready_index(workspace: Any, program_id: str, domain: IndexDomain) -> Path | None:
    if not callable(pg := getattr(workspace, "search_index_path", None)):
        return None
    try:
        db_path = pg(program_id)
    except Exception:
        return None
    return db_path if (db_path is not None and db_path.is_file() and _is_domain_ready(db_path, domain, None)) else None

def _touch_if_ready(db_path: Path, domain: IndexDomain, expected_fn_count: int | None, disk_budget: Any | None) -> Path | None:
    if not _is_domain_ready(db_path, domain, expected_fn_count):
        return None
    if disk_budget is not None:
        disk_budget.touch(db_path)
    return db_path

def _program_domain_meta(workspace: Any, program_id: str, domain: IndexDomain) -> tuple[Any, int | None, bool]:
    program = workspace.get(program_id).getCurrentProgram()
    expected_fn = None
    if domain == "functions" and callable(gf := getattr(program, "getFunctionManager", None)) and callable(cf := getattr(gf(), "getFunctionCount", None)):
        expected_fn = int(cf())
    analyzed = flag if (domain == "strings" and (flag := _is_program_analyzed(workspace, program_id, program)) is not None) else True
    return program, expected_fn, analyzed

def ensure_search_index(
    workspace: Any, program_id: str, domain: IndexDomain = "functions", *,
    cancel_event: threading.Event | None = None, read_lock_factory: Callable[[], AbstractContextManager[None]] | None = None,
) -> Path | None:
    if domain not in _VALID_DOMAINS:
        raise ValueError(f"未知索引域：{domain}")
    if cancel_event is not None and cancel_event.is_set():
        return None
    path_fn, lock_fn = getattr(workspace, "search_index_path", None), getattr(workspace, "search_index_lock", None)
    if not callable(path_fn) or not callable(lock_fn) or (db_path := path_fn(program_id)) is None:
        return None
    disk_budget, program, expected_fn, program_analyzed = getattr(workspace, "disk_cache_budget", None), None, None, True
    if read_lock_factory is None:
        program, expected_fn, program_analyzed = _program_domain_meta(workspace, program_id, domain)
        if _touch_if_ready(db_path, domain, expected_fn, disk_budget) is not None:
            return db_path
    elif domain != "functions" and _touch_if_ready(db_path, domain, None, disk_budget) is not None:
        return db_path
    if (exporter := _load_exporter_class()) is None:
        return None

    t0 = monotonic()
    def _export(prog: Any, tsv_path: Path) -> tuple[int, int]:
        jc = _make_java_atomic_boolean(cancel_event.is_set()) if cancel_event is not None else None
        gen, method = get_program_generation(program_id), getattr(exporter, _get_spec(domain).exporter_method)
        with _bridge_cancel_event(cancel_event, jc):
            if jc is not None:
                try:
                    res = method(prog, str(tsv_path), jc)
                except TypeError:
                    res = method(prog, str(tsv_path))
            else:
                res = method(prog, str(tsv_path))
        return (int(res) if res is not None else 0), gen

    def _export_ok(exported: int, gen: int, t_exp: float) -> bool:
        if exported < 0 or (cancel_event is not None and cancel_event.is_set()):
            _LOGGER.info("按域导出搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs", program_id, domain, t_exp)
            return False
        if get_program_generation(program_id) != gen:
            _LOGGER.info("丢弃并发变更导致的陈旧搜索索引导出：program_id=%s domain=%s gen_before=%d gen_now=%d", program_id, domain, gen, get_program_generation(program_id))
            return False
        if domain == "strings" and exported == 0 and not program_analyzed:
            _LOGGER.info("跳过未分析程序的空 strings 索引写入：program_id=%s", program_id)
            return False
        return True

    def _publish(tsv_path: Path, gen: int, t_exp: float) -> Path | None:
        kw: dict[str, Any] = {"domain": domain, "tsv_path": tsv_path, "expected_fn_count": expected_fn, "cancel_event": cancel_event}
        if not program_analyzed:
            kw["program_analyzed"] = False
        if build_domain_from_tsv is _REAL_BUILD_DOMAIN_FROM_TSV:
            kw["generation_check"] = lambda: get_program_generation(program_id) == gen
        try:
            count = build_domain_from_tsv(db_path, **kw)
        except IndexBuildCancelled:
            _LOGGER.info("按域构建持久化搜索索引已取消：program_id=%s domain=%s elapsed=%.2fs", program_id, domain, monotonic() - t0)
            return None
        if disk_budget is not None:
            disk_budget.touch(db_path)
            disk_budget.enforce(protected=workspace.active_disk_cache_paths() if callable(getattr(workspace, "active_disk_cache_paths", None)) else (db_path,))
        _LOGGER.info("按域构建持久化搜索索引完成：program_id=%s domain=%s rows=%d export=%.2fs total=%.2fs", program_id, domain, count, t_exp, monotonic() - t0)
        return db_path

    with tempfile.TemporaryDirectory(prefix="ghidra-mcp-idx-") as tmp_dir:
        tsv_path = Path(tmp_dir) / f"{domain}.tsv"
        if read_lock_factory is not None:
            with read_lock_factory():
                if (cancel_event is not None and cancel_event.is_set()) or (callable(cf := getattr(workspace, "contains", None)) and not cf(program_id)):
                    return None
                program, expected_fn, program_analyzed = _program_domain_meta(workspace, program_id, domain)
                if _touch_if_ready(db_path, domain, expected_fn, disk_budget) is not None:
                    return db_path
                exported, gen_before = _export(program, tsv_path)
            if not _export_ok(exported, gen_before, t_exp := monotonic() - t0):
                return None
            with lock_fn(program_id):
                if cancel_event is not None and cancel_event.is_set():
                    return None
                if get_program_generation(program_id) != gen_before:
                    _LOGGER.info("丢弃并发变更导致的陈旧搜索索引发布：program_id=%s domain=%s gen_before=%d gen_now=%d", program_id, domain, gen_before, get_program_generation(program_id))
                    return None
                return db_path if _touch_if_ready(db_path, domain, expected_fn, disk_budget) is not None else _publish(tsv_path, gen_before, t_exp)
        with lock_fn(program_id):
            if cancel_event is not None and cancel_event.is_set():
                return None
            if _touch_if_ready(db_path, domain, expected_fn, disk_budget) is not None:
                return db_path
            exported, gen_before = _export(program, tsv_path)
            return _publish(tsv_path, gen_before, t_exp) if _export_ok(exported, gen_before, t_exp := monotonic() - t0) else None

def _rename_fts_rows(
    conn: sqlite3.Connection, table: str, rows: list[tuple[int, str, int]],
    new_name: str, new_auto_hex: int, *, allowed_old_names: set[str] | None = None,
) -> set[str]:
    fts, old_names = f"{table}_fts", set()
    for row_id, old_name, old_auto_hex in rows:
        if allowed_old_names and old_name not in allowed_old_names:
            continue
        old_names.add(old_name)
        if not old_auto_hex:
            conn.execute(f"INSERT INTO {fts}({fts}, rowid, name) VALUES('delete', ?, ?)", (row_id, old_name))
        conn.execute(f"UPDATE {table} SET name = ?, is_auto_hex = ? WHERE id = ?", (new_name, new_auto_hex, row_id))
        if not new_auto_hex:
            conn.execute(f"INSERT INTO {fts}(rowid, name) VALUES(?, ?)", (row_id, new_name))
    return old_names

def _delete_function_rows(conn: sqlite3.Connection, entry_point: str) -> int:
    rows = conn.execute("SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?", (entry_point,)).fetchall()
    for row_id, old_name, old_auto_hex in rows:
        if not old_auto_hex:
            conn.execute("INSERT INTO functions_fts(functions_fts, rowid, name) VALUES('delete', ?, ?)", (row_id, old_name))
        conn.execute("DELETE FROM functions WHERE id = ?", (row_id,))
    return len(rows)

def _adjust_function_count(conn: sqlite3.Connection, delta: int) -> None:
    if delta and (row := conn.execute("SELECT value FROM _meta WHERE key = 'function_count'").fetchone()) is not None:
        with suppress(ValueError):
            conn.execute("INSERT OR REPLACE INTO _meta(key, value) VALUES ('function_count', ?)", (str(max(0, int(row[0]) + delta)),))

def _run_incremental_update(db_path: Path, label: str, *, require_functions_only: bool, apply_fn: Callable[[sqlite3.Connection, bool, bool], None]) -> bool:
    if not db_path.is_file():
        return True
    if (meta := _read_meta(db_path)) is None:
        return False
    if meta.get("schema_version") != _SCHEMA_VERSION:
        return False
    built_all = meta.get("built") == "1"
    has_fn, has_sym = (meta.get("functions_built") == "1" or built_all), (meta.get("symbols_built") == "1" or built_all)
    if (not has_fn) if require_functions_only else (not has_fn and not has_sym):
        return True
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        apply_fn(conn, has_fn, has_sym)
        conn.commit()
        invalidate_index(db_path)
        return True
    except Exception:
        _LOGGER.warning("增量%s索引失败，将退回重建", label, exc_info=True)
        return False
    finally:
        conn.close()

def update_function_name(db_path: Path, entry_point: str, new_name: str, *, signature: str | None = None) -> bool:
    new_auto = int(is_auto_hex_name(new_name))
    def _apply(conn: sqlite3.Connection, has_fn: bool, has_sym: bool) -> None:
        old_names = _rename_fts_rows(conn, "functions", conn.execute("SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ?", (entry_point,)).fetchall(), new_name, new_auto) if has_fn else set()
        if has_fn and signature is not None:
            conn.execute("UPDATE functions SET signature = ? WHERE entry_point = ?", (signature, entry_point))
        if has_sym:
            _rename_fts_rows(conn, "symbols", conn.execute("SELECT id, name, is_auto_hex FROM symbols WHERE address = ? AND type = 'Function'", (entry_point,)).fetchall(), new_name, new_auto, allowed_old_names=old_names)
    return _run_incremental_update(db_path, "更新函数名", require_functions_only=False, apply_fn=_apply)
def update_function_signature(db_path: Path, entry_point: str, signature: str) -> bool:
    return _run_incremental_update(
        db_path,
        "更新函数签名",
        require_functions_only=True,
        apply_fn=lambda c, _f, _s: c.execute("UPDATE functions SET signature = ? WHERE entry_point = ?", (signature, entry_point)),
    )
def update_symbol_name(db_path: Path, address: str, old_name: str, new_name: str) -> bool:
    new_auto = int(is_auto_hex_name(new_name))
    def _apply(conn: sqlite3.Connection, has_fn: bool, has_sym: bool) -> None:
        if has_sym:
            _rename_fts_rows(conn, "symbols", conn.execute("SELECT id, name, is_auto_hex FROM symbols WHERE address = ? AND name = ?", (address, old_name)).fetchall(), new_name, new_auto)
        if has_fn:
            _rename_fts_rows(conn, "functions", conn.execute("SELECT id, name, is_auto_hex FROM functions WHERE entry_point = ? AND name = ?", (address, old_name)).fetchall(), new_name, new_auto)
    return _run_incremental_update(db_path, "更新符号名", require_functions_only=False, apply_fn=_apply)
def insert_function(db_path: Path, entry_point: str, name: str, signature: str = "", external: bool = False, thunk: bool = False) -> bool:
    auto_hex = int(is_auto_hex_name(name))
    def _apply(conn: sqlite3.Connection, _f: bool, _s: bool) -> None:
        removed = _delete_function_rows(conn, entry_point)
        cur = conn.execute("INSERT INTO functions(entry_point, name, external, thunk, signature, is_auto_hex) VALUES (?, ?, ?, ?, ?, ?)", (entry_point, name, int(external), int(thunk), signature, auto_hex))
        if not auto_hex and cur.lastrowid is not None:
            conn.execute("INSERT INTO functions_fts(rowid, name) VALUES(?, ?)", (cur.lastrowid, name))
        _adjust_function_count(conn, 1 - removed)
    return _run_incremental_update(db_path, "插入函数", require_functions_only=True, apply_fn=_apply)
def delete_function(db_path: Path, entry_point: str) -> bool:
    return _run_incremental_update(db_path, "删除函数", require_functions_only=True, apply_fn=lambda c, _f, _s: _adjust_function_count(c, -_delete_function_rows(c, entry_point)))

def _query_named_domain(db_path: Path, domain: IndexDomain, *, offset: int, limit: int, contains: str | None) -> list[dict[str, object]]:
    spec = _get_spec(domain)
    assert spec.format_row is not None
    cols, t_cols, fts, conn = ", ".join(spec.select_columns), ", ".join(f"t.{c}" for c in spec.select_columns), f"{domain}_fts", _get_ro_connection(db_path)
    if not contains:
        rows = conn.execute(f"SELECT {cols} FROM {domain} ORDER BY id LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    elif len(contains) >= 3:
        if _could_match_auto_hex(contains):
            if spec.use_prefix_range and _AUTO_HEX_PREFIX_QUERY_RE.match(contains):
                auto_w, auto_p = "is_auto_hex = 1 AND name >= ? AND name < ?", (contains, contains[:-1] + chr(ord(contains[-1]) + 1))
            else:
                esc = contains.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                auto_w, auto_p = "is_auto_hex = 1 AND name LIKE ? ESCAPE '\\' AND instr(name, ?) > 0", (f"%{esc}%", contains)
            rows = conn.execute(
                f"SELECT {cols} FROM (SELECT t.id, {t_cols} FROM {domain} t JOIN {fts} ON t.id = {fts}.rowid WHERE t.is_auto_hex = 0 AND {fts} MATCH ? AND instr(t.name, ?) > 0 UNION ALL SELECT id, {cols} FROM {domain} WHERE {auto_w}) ORDER BY id LIMIT ? OFFSET ?",
                (_fts_phrase(contains), contains, *auto_p, limit, offset),
            ).fetchall()
        else:
            rows = conn.execute(f"SELECT {t_cols} FROM {domain} t JOIN {fts} ON t.id = {fts}.rowid WHERE t.is_auto_hex = 0 AND {fts} MATCH ? AND instr(t.name, ?) > 0 ORDER BY t.id LIMIT ? OFFSET ?", (_fts_phrase(contains), contains, limit, offset)).fetchall()
    else:
        rows = conn.execute(f"SELECT {cols} FROM {domain} WHERE instr(name, ?) > 0 ORDER BY id LIMIT ? OFFSET ?", (contains, limit, offset)).fetchall()
    return [spec.format_row(r) for r in rows]

def query_functions(db_path: Path, *, offset: int, limit: int, contains: str | None) -> list[dict[str, object]]:
    return _query_named_domain(db_path, "functions", offset=offset, limit=limit, contains=contains)

def _parse_entry_address(text: str) -> tuple[str, int] | None:
    if not (cleaned := text.strip()):
        return None
    space, off_part = "", cleaned
    for sep in ("::", ":"):
        if sep in cleaned:
            raw_space, _, off_part = cleaned.rpartition(sep)
            space = f"{raw_space}{sep}"
            break
    if not (off_part := off_part.strip()):
        return None
    try:
        return space, int(off_part[2:] if off_part.lower().startswith("0x") else off_part, 16)
    except ValueError:
        return None

def _candidate_entry_keys(addr_text: str, address_offset: int | None) -> tuple[str, int, tuple[str, ...]] | None:
    if (parsed := _parse_entry_address(addr_text) if addr_text else None) is not None:
        space, offset = parsed[0], (parsed[1] if address_offset is None else address_offset)
    elif address_offset is not None:
        space, offset = "", address_offset
    else:
        return None
    if offset < 0:
        return None
    raw_hex = f"{offset:x}"
    padded_8 = f"{offset:08x}" if len(raw_hex) < 8 else raw_hex
    return space, offset, tuple(dict.fromkeys(k for k in (addr_text.strip().lower() if addr_text else "", f"{space}{padded_8}", f"{space}{offset:016x}") if k))

def resolve_functions_for_addresses(
    db_path: Path, targets: list[tuple[str, int | None]] | tuple[tuple[str, int | None], ...], *, max_distance: int = _DEFAULT_MAX_FUNCTION_DISTANCE,
) -> list[str | None]:
    if not targets:
        return []
    try:
        conn = _get_ro_connection(db_path)
    except Exception:
        return [None] * len(targets)
    out: list[str | None] = []
    for addr_text, addr_offset in targets:
        if (key_info := _candidate_entry_keys(addr_text, addr_offset)) is None:
            out.append(None)
            continue
        space, target_off, candidates = key_info
        space_lower, best_name, best_dist = space.lower(), None, None
        for cand in candidates:
            row = conn.execute(
                "SELECT entry_point, name FROM functions WHERE external = 0 AND entry_point >= ? AND entry_point <= ? ORDER BY entry_point DESC LIMIT 1" if space
                else "SELECT entry_point, name FROM functions WHERE external = 0 AND entry_point <= ? ORDER BY entry_point DESC LIMIT 1",
                (space, cand) if space else (cand,),
            ).fetchone()
            if row is None or (pr := _parse_entry_address(str(row[0]))) is None or pr[0].lower() != space_lower:
                continue
            if 0 <= (dist := target_off - pr[1]) <= max_distance and (best_dist is None or dist < best_dist):
                best_dist, best_name = dist, str(row[1])
                if dist == 0:
                    break
        out.append(best_name)
    return out

def resolve_function_for_address(db_path: Path, address: str, *, address_offset: int | None = None, max_distance: int = _DEFAULT_MAX_FUNCTION_DISTANCE) -> str | None:
    return resolve_functions_for_addresses(db_path, ((address, address_offset),), max_distance=max_distance)[0]

def query_symbols(db_path: Path, *, offset: int, limit: int, contains: str | None) -> list[dict[str, object]]:
    return _query_named_domain(db_path, "symbols", offset=offset, limit=limit, contains=contains)

def query_strings(db_path: Path, *, offset: int, limit: int, contains: str | None, match_mode: str, case_sensitive: bool, matcher: Callable[[str], bool] | None) -> list[dict[str, object]]:
    conn = _get_ro_connection(db_path)
    if contains is None:
        return [{"address": a, "length": int(ln), "data_type": dt, "value": v} for a, ln, dt, v in conn.execute("SELECT address, length, data_type, value FROM strings ORDER BY id LIMIT ? OFFSET ?", (limit, offset)).fetchall()]
    if match_mode in {"contains", "exact", "prefix", "suffix"} and len(contains) >= 3:
        col = "value" if match_mode == "contains" else "unquoted"
        cursor = conn.execute("SELECT s.address, s.length, s.data_type, s.value FROM strings s JOIN strings_fts ON s.id = strings_fts.rowid WHERE strings_fts MATCH ? ORDER BY s.id", (f"{col} : {_fts_phrase(contains)}",))
    else:
        cursor = conn.execute("SELECT address, length, data_type, value FROM strings ORDER BY id")
    matched, skipped = [], 0
    for address, length, data_type, value in cursor:
        if matcher is not None and not matcher(value):
            continue
        if skipped < offset:
            skipped += 1
            continue
        matched.append({"address": address, "length": int(length), "data_type": data_type, "value": value})
        if len(matched) >= limit:
            break
    return matched

def has_objc_selector_impls(db_path: Path) -> bool:
    return (m := _read_meta(db_path)) is not None and m.get("schema_version") == _SCHEMA_VERSION and m.get("objc_impls_built") == "1"

def save_objc_selector_impls(db_path: Path, grouped: dict[str, tuple[dict[str, object], ...]]) -> int:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [(sel, str(it.get("class", "")), str(it.get("kind", "")), str(it.get("address", "")), None if "category" not in it else str(it["category"])) for sel, items in grouped.items() for it in items]
    conn = sqlite3.connect(str(db_path), timeout=60.0, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("BEGIN IMMEDIATE")
        _ensure_meta_table(conn)
        conn.execute("DROP TABLE IF EXISTS objc_selector_impls")
        conn.execute(
            "CREATE TABLE objc_selector_impls ("
            "id INTEGER PRIMARY KEY, selector TEXT NOT NULL, class_name TEXT NOT NULL, "
            "kind TEXT NOT NULL, address TEXT NOT NULL, category TEXT)"
        )
        for i in range(0, len(rows), _BATCH_SIZE):
            conn.executemany("INSERT INTO objc_selector_impls(selector, class_name, kind, address, category) VALUES (?, ?, ?, ?, ?)", rows[i : i + _BATCH_SIZE])
        conn.execute("CREATE INDEX idx_objc_impls_sel ON objc_selector_impls(selector)")
        conn.executemany("INSERT OR REPLACE INTO _meta(key, value) VALUES (?, ?)", (("objc_impls_built", "1"), ("objc_impls_count", str(len(rows)))))
        conn.execute("COMMIT")
        invalidate_index(db_path)
        return len(rows)
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

def query_objc_selector_impls(db_path: Path, selector: str, *, limit: int) -> tuple[list[dict[str, object]], bool]:
    rows = _get_ro_connection(db_path).execute("SELECT class_name, kind, address, category FROM objc_selector_impls WHERE selector = ? ORDER BY id LIMIT ?", (selector, limit + 1)).fetchall()
    return [{"class": c, "kind": k, "address": a, **({} if cat is None else {"category": cat})} for c, k, a, cat in rows[:limit]], len(rows) > limit
