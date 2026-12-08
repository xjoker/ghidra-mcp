"""持久化 SQLite（B-Tree + FTS5 trigram）只读搜索索引。

在 JVM 内通过 ``ghidra.mcp.FastIndexExporter`` 一次批量导出函数、符号、字符串 TSV，
写入程序项目目录旁的 ``<project>.mcp_index.sqlite3``，重启容器后无需重新扫描即可直接复用。
"""

from __future__ import annotations

from collections.abc import Callable
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
from time import monotonic
from typing import Any

_LOGGER = logging.getLogger(__name__)
_SCHEMA_VERSION = "1"
_BATCH_SIZE = 20_000
_THREAD_LOCAL = threading.local()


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
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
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


def _get_ro_connection(db_path: Path) -> sqlite3.Connection:
    stat = db_path.stat()
    cache_key = (str(db_path), stat.st_ino, stat.st_mtime_ns)
    conns: dict[str, tuple[tuple[str, int, int], sqlite3.Connection]] = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if conns is None:
        conns = {}
        _THREAD_LOCAL.conns = conns
    cached = conns.get(str(db_path))
    if cached is not None:
        if cached[0] == cache_key:
            return cached[1]
        try:
            cached[1].close()
        except Exception:
            pass
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    conn.execute("PRAGMA cache_size=-32768")
    conn.execute("PRAGMA temp_store=MEMORY")
    conns[str(db_path)] = (cache_key, conn)
    return conn


def _expected_function_count(program: Any) -> int | None:
    getter = getattr(program, "getFunctionManager", None)
    if not callable(getter):
        return None
    manager = getter()
    count_fn = getattr(manager, "getFunctionCount", None)
    return int(count_fn()) if callable(count_fn) else None


def _is_valid_index(db_path: Path, expected_fn_count: int | None) -> bool:
    if not db_path.is_file():
        return False
    try:
        conn = _get_ro_connection(db_path)
        meta = dict(conn.execute("SELECT key, value FROM _meta").fetchall())
    except Exception:
        return False
    if meta.get("schema_version") != _SCHEMA_VERSION or meta.get("built") != "1":
        return False
    if expected_fn_count is not None and meta.get("function_count") != str(expected_fn_count):
        return False
    return True


def build_sqlite_from_tsvs(
    db_path: Path,
    *,
    functions_tsv: Path,
    symbols_tsv: Path,
    strings_tsv: Path,
    expected_fn_count: int | None = None,
) -> dict[str, int]:
    """从 TSV 批量导入并原子替换 SQLite（含 B-Tree 与 FTS5 trigram 索引）。"""

    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = db_path.with_name(f"{db_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        conn = sqlite3.connect(str(tmp_path))
        try:
            conn.execute("PRAGMA synchronous=OFF")
            conn.execute("PRAGMA journal_mode=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-131072")
            conn.executescript(
                """
                CREATE TABLE _meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE functions (
                    id INTEGER PRIMARY KEY,
                    entry_point TEXT NOT NULL,
                    name TEXT NOT NULL,
                    external INTEGER NOT NULL,
                    thunk INTEGER NOT NULL
                );
                CREATE TABLE symbols (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    address TEXT NOT NULL,
                    type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    is_primary INTEGER NOT NULL
                );
                CREATE TABLE strings (
                    id INTEGER PRIMARY KEY,
                    address TEXT NOT NULL,
                    length INTEGER NOT NULL,
                    data_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    unquoted TEXT NOT NULL
                );
                """
            )

            fn_count = _import_functions(conn, functions_tsv)
            sym_count = _import_symbols(conn, symbols_tsv)
            str_count = _import_strings(conn, strings_tsv)

            conn.executescript(
                """
                CREATE VIRTUAL TABLE functions_fts USING fts5(
                    name, content='functions', content_rowid='id', tokenize='trigram'
                );
                INSERT INTO functions_fts(functions_fts) VALUES('rebuild');

                CREATE VIRTUAL TABLE symbols_fts USING fts5(
                    name, content='symbols', content_rowid='id', tokenize='trigram'
                );
                INSERT INTO symbols_fts(symbols_fts) VALUES('rebuild');

                CREATE VIRTUAL TABLE strings_fts USING fts5(
                    value, unquoted, content='strings', content_rowid='id', tokenize='trigram'
                );
                INSERT INTO strings_fts(strings_fts) VALUES('rebuild');
                """
            )
            recorded_fn_count = (
                expected_fn_count if expected_fn_count is not None else fn_count
            )
            conn.executemany(
                "INSERT INTO _meta(key, value) VALUES (?, ?)",
                (
                    ("schema_version", _SCHEMA_VERSION),
                    ("built", "1"),
                    ("function_count", str(recorded_fn_count)),
                    ("symbol_count", str(sym_count)),
                    ("string_count", str(str_count)),
                ),
            )
            conn.commit()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.commit()
        finally:
            conn.close()
        os.replace(tmp_path, db_path)
        return {"functions": fn_count, "symbols": sym_count, "strings": str_count}
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _import_functions(conn: sqlite3.Connection, path: Path) -> int:
    count = 0
    batch: list[tuple[str, str, int, int]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            batch.append(
                (
                    unescape_tsv_field(parts[0]),
                    unescape_tsv_field(parts[1]),
                    1 if parts[2] == "1" else 0,
                    1 if parts[3] == "1" else 0,
                )
            )
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO functions(entry_point, name, external, thunk) VALUES (?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
    if batch:
        conn.executemany(
            "INSERT INTO functions(entry_point, name, external, thunk) VALUES (?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    conn.commit()
    return count


def _import_symbols(conn: sqlite3.Connection, path: Path) -> int:
    count = 0
    batch: list[tuple[str, str, str, str, int]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            batch.append(
                (
                    unescape_tsv_field(parts[0]),
                    unescape_tsv_field(parts[1]),
                    unescape_tsv_field(parts[2]),
                    unescape_tsv_field(parts[3]),
                    1 if parts[4] == "1" else 0,
                )
            )
            if len(batch) >= _BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO symbols(name, address, type, source, is_primary) "
                    "VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
    if batch:
        conn.executemany(
            "INSERT INTO symbols(name, address, type, source, is_primary) VALUES (?, ?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    conn.commit()
    return count


def _import_strings(conn: sqlite3.Connection, path: Path) -> int:
    count = 0
    batch: list[tuple[str, int, str, str, str]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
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
    if batch:
        conn.executemany(
            "INSERT INTO strings(address, length, data_type, value, unquoted) "
            "VALUES (?, ?, ?, ?, ?)",
            batch,
        )
        count += len(batch)
    conn.commit()
    return count


def ensure_search_index(workspace: Any, program_id: str) -> Path | None:
    """确保该程序拥有最新持久化 SQLite 索引；不可用时返回 None（由调用方回退）。"""

    path_fn = getattr(workspace, "search_index_path", None)
    lock_fn = getattr(workspace, "search_index_lock", None)
    if not callable(path_fn) or not callable(lock_fn):
        return None
    db_path = path_fn(program_id)
    if db_path is None:
        return None

    program = workspace.get(program_id).getCurrentProgram()
    expected_fn_count = _expected_function_count(program)
    if _is_valid_index(db_path, expected_fn_count):
        return db_path

    exporter = _load_exporter_class()
    if exporter is None:
        return None

    with lock_fn(program_id):
        if _is_valid_index(db_path, expected_fn_count):
            return db_path
        t0 = monotonic()
        with tempfile.TemporaryDirectory(prefix="ghidra-mcp-idx-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            fn_tsv = tmp_root / "functions.tsv"
            sym_tsv = tmp_root / "symbols.tsv"
            str_tsv = tmp_root / "strings.tsv"
            exporter.exportAll(program, str(fn_tsv), str(sym_tsv), str(str_tsv))
            t_export = monotonic() - t0
            counts = build_sqlite_from_tsvs(
                db_path,
                functions_tsv=fn_tsv,
                symbols_tsv=sym_tsv,
                strings_tsv=str_tsv,
                expected_fn_count=expected_fn_count,
            )
            t_total = monotonic() - t0
            _LOGGER.info(
                "构建持久化搜索索引完成：program_id=%s functions=%d symbols=%d strings=%d "
                "export=%.2fs total=%.2fs",
                program_id,
                counts["functions"],
                counts["symbols"],
                counts["strings"],
                t_export,
                t_total,
            )
    return db_path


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
            "SELECT entry_point, name, external, thunk FROM functions "
            "WHERE id > ? ORDER BY id LIMIT ?",
            (offset, limit),
        ).fetchall()
    elif len(contains) >= 3:
        rows = conn.execute(
            "SELECT f.entry_point, f.name, f.external, f.thunk "
            "FROM functions f "
            "JOIN functions_fts ON f.id = functions_fts.rowid "
            "WHERE functions_fts MATCH ? AND instr(f.name, ?) > 0 "
            "ORDER BY f.id LIMIT ? OFFSET ?",
            (_fts_phrase(contains), contains, limit, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT entry_point, name, external, thunk FROM functions "
            "WHERE instr(name, ?) > 0 ORDER BY id LIMIT ? OFFSET ?",
            (contains, limit, offset),
        ).fetchall()
    return [
        {
            "name": name,
            "entry_point": entry_point,
            "external": bool(external),
            "thunk": bool(thunk),
        }
        for entry_point, name, external, thunk in rows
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
            "WHERE id > ? ORDER BY id LIMIT ?",
            (offset, limit),
        ).fetchall()
    elif len(contains) >= 3:
        rows = conn.execute(
            "SELECT s.name, s.address, s.type, s.source, s.is_primary "
            "FROM symbols s "
            "JOIN symbols_fts ON s.id = symbols_fts.rowid "
            "WHERE symbols_fts MATCH ? AND instr(s.name, ?) > 0 "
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
            "WHERE id > ? ORDER BY id LIMIT ?",
            (offset, limit),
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
