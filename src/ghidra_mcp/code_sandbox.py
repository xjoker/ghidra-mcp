"""Zero-escape Python AST whitelist sandbox for ``ghidra_exec`` Code Mode.

Evaluates short multi-step reverse-engineering scripts exclusively via a custom
AST tree-walking interpreter — never calling ``eval()``, ``exec()``,
``compile()``, ``getattr()`` on arbitrary objects, or Python ``builtins``.
"""

from __future__ import annotations

import ast
import atexit
import base64
import binascii
import bisect
import collections
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait as futures_wait
import contextvars
from dataclasses import dataclass
import difflib
import functools
import hashlib
import heapq
import inspect
import itertools
import json
import math
import operator
import os
import re
import string
import struct
import threading
import time
from typing import Any
import zlib

from .tools._address import ToolInputError


def audit_sandbox_execution() -> Any:
    """Lazy parent-only wrapper for ``audit_log.audit_sandbox_execution``."""
    from .audit_log import audit_sandbox_execution as _fn

    return _fn()


def record_sandbox_step_audit(**kwargs: Any) -> None:
    """Lazy parent-only wrapper for ``audit_log.record_sandbox_step_audit``."""
    from .audit_log import record_sandbox_step_audit as _fn

    _fn(**kwargs)


def record_sandbox_stats(steps: int, sub_calls: int) -> None:
    """Lazy parent-only wrapper for ``observability.record_sandbox_stats``."""
    from .observability import record_sandbox_stats as _fn

    _fn(steps, sub_calls)


def obs_span(name: str, *args: Any, **kwargs: Any) -> Any:
    """Lazy parent-only wrapper for ``observability.span``."""
    from .observability import span as _fn

    return _fn(name, *args, **kwargs)

try:
    from re import _parser as _re_parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    max_steps: int = 250_000
    timeout_seconds: float = 30.0
    max_output_chars: int = 32_000
    max_collection_items: int = 50_000
    max_result_bytes: int = 128_000
    max_memory_bytes: int = 512 * 1024 * 1024
    max_parallel_workers: int = 8


_STRUCTURED_ERROR_STATUSES: frozenset[str] = frozenset({
    "timeout", "error", "fault", "infra_fault", "sample_fault", "warming",
})
_INCOMPLETE_ANALYSIS_STATUSES: frozenset[str] = frozenset({"partial", "failed", "degraded"})
_FAILED_STOP_REASONS: frozenset[str] = frozenset({
    "decode_failed", "timeout", "timed_out", "error", "cancelled",
})
_ROUTINE_INCOMPLETE_REASONS: frozenset[str] = frozenset({
    "ghidra_reference_manager_depends_on_defined_listing",
})
_NESTED_SUB_ERROR_MAX_DEPTH = 4
_NESTED_SUB_ERROR_MAX_NODES = 64

_SANDBOX_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "ghidra_mcp_sandbox_deadline", default=None
)
_SANDBOX_CANCEL_EVENTS: contextvars.ContextVar[tuple[threading.Event, ...]] = contextvars.ContextVar(
    "ghidra_mcp_sandbox_cancel_events", default=()
)


def current_sandbox_deadline() -> float | None:
    """Return the active sandbox monotonic deadline, or None outside ``execute_sandbox_script``."""
    return _SANDBOX_DEADLINE.get()


def current_sandbox_cancel_event() -> threading.Event | None:
    """Return the innermost active sandbox cancel ``threading.Event``, or None outside sandbox."""
    events = _SANDBOX_CANCEL_EVENTS.get()
    return events[-1] if events else None


def sandbox_remaining_seconds() -> float | None:
    """Return remaining wall-clock seconds before the active sandbox deadline, or None."""
    deadline = _SANDBOX_DEADLINE.get()
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def is_sandbox_cancelled() -> bool:
    """Return True if the active sandbox execution has been cancelled or exceeded its deadline."""
    for ev in _SANDBOX_CANCEL_EVENTS.get():
        if ev.is_set():
            return True
    deadline = _SANDBOX_DEADLINE.get()
    return deadline is not None and time.monotonic() > deadline


def check_sandbox_cancelled() -> None:
    """Raise ``SandboxTimeoutError`` or ``_ParallelCancelledError`` if sandbox execution is cancelled."""
    deadline = _SANDBOX_DEADLINE.get()
    if deadline is not None and time.monotonic() > deadline:
        raise SandboxTimeoutError("Sandbox execution deadline exceeded")
    for ev in _SANDBOX_CANCEL_EVENTS.get():
        if ev.is_set():
            raise _ParallelCancelledError("Sandbox execution cancelled")


def _is_routine_only_incomplete(result: Mapping[str, Any]) -> bool:
    """Return True when incomplete=True reflects ONLY routine static caveats (no timeout/truncation/cancellation)."""
    reasons = result.get("incomplete_reasons")
    if not isinstance(reasons, (list, tuple)) or not reasons:
        return False
    norm_reasons = [str(r).strip().lower() for r in reasons if isinstance(r, str) and r.strip()]
    if not norm_reasons or len(norm_reasons) != len(reasons):
        return False
    if not all(r in _ROUTINE_INCOMPLETE_REASONS for r in norm_reasons):
        return False
    return (
        result.get("timed_out") is not True
        and result.get("decompile_timed_out") is not True
        and result.get("cancelled") is not True
        and result.get("truncated") is not True
        and result.get("scan_truncated") is not True
        and result.get("complete") is not False
        and result.get("partial") is not True
        and result.get("partial_results") is not True
        and result.get("content_scan_skipped") is not True
    )


def _extract_mapping_sub_error(result: Mapping[str, Any]) -> tuple[str, str, str] | None:
    """Inspect a single mapping for explicit failures, timeouts, or incomplete/partial outcomes."""
    raw_status = result.get("status")
    norm_status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
    raw_analysis = result.get("analysis_status")
    norm_analysis = raw_analysis.strip().lower() if isinstance(raw_analysis, str) else ""
    raw_stopped = result.get("stopped_reason")
    norm_stopped = raw_stopped.strip().lower() if isinstance(raw_stopped, str) else ""
    err_count = result.get("error_count")
    has_batch_errors = isinstance(err_count, int) and not isinstance(err_count, bool) and err_count > 0

    is_explicit_err = result.get("ok") is False or norm_status in _STRUCTURED_ERROR_STATUSES
    is_timed_out = result.get("timed_out") is True or result.get("decompile_timed_out") is True
    is_scan_truncated = (
        result.get("scan_truncated") is True
        or (
            result.get("truncated") is True
            and str(result.get("truncated_reason") or "").strip().lower() == "scan_limit"
        )
    )
    effective_incomplete = result.get("incomplete") is True and not _is_routine_only_incomplete(result)
    is_incomplete = (
        result.get("complete") is False
        or effective_incomplete
        or is_scan_truncated
        or result.get("partial") is True
        or result.get("partial_results") is True
        or result.get("content_scan_skipped") is True
        or norm_analysis in _INCOMPLETE_ANALYSIS_STATUSES
        or norm_stopped in _FAILED_STOP_REASONS
        or has_batch_errors
    )
    if not (is_explicit_err or is_timed_out or is_incomplete):
        return None

    reason_raw = result.get("reason")
    reason_s = reason_raw.strip() if isinstance(reason_raw, str) and reason_raw.strip() else ""
    if norm_status == "timeout" or is_timed_out or "timeout" in reason_s.lower() or norm_stopped in {"timeout", "timed_out"}:
        step_status = "timeout"
    elif is_explicit_err or norm_analysis == "failed" or norm_stopped in {"decode_failed", "error", "cancelled"} or has_batch_errors:
        step_status = "error"
    else:
        step_status = "partial"

    err_type_raw = result.get("error_type")
    if isinstance(err_type_raw, str) and err_type_raw.strip():
        err_type = err_type_raw.strip()
    elif norm_status in _STRUCTURED_ERROR_STATUSES:
        err_type = norm_status
    elif is_timed_out:
        err_type = "timeout"
    elif norm_stopped in _FAILED_STOP_REASONS:
        err_type = norm_stopped
    elif reason_s:
        err_type = reason_s
    elif is_explicit_err:
        err_type = "StructuredError"
    elif has_batch_errors:
        err_type = "partial_batch_error"
    elif is_scan_truncated:
        err_type = "scan_truncated"
    elif norm_analysis in _INCOMPLETE_ANALYSIS_STATUSES:
        err_type = norm_analysis
    else:
        err_type = "incomplete"

    err_msg = ""
    for cand in (
        result.get("error"),
        result.get("error_message"),
        result.get("message"),
        reason_s,
        result.get("detail"),
        result.get("coverage_note"),
        norm_status if is_explicit_err else "",
    ):
        if isinstance(cand, str) and cand.strip():
            err_msg = cand.strip()
            break
    if not err_msg:
        if is_timed_out:
            t_s = result.get("timeout_seconds")
            err_msg = f"timed_out=True (timeout_seconds={t_s})" if t_s is not None else "timed_out=True"
        elif is_scan_truncated:
            resume = result.get("resume_start_address") or result.get("next_address")
            err_msg = f"scan_truncated=True (resume_start_address={resume})" if resume else "scan_truncated=True"
        elif result.get("content_scan_skipped") is True:
            err_msg = "content_scan_skipped=True"
        elif norm_stopped in _FAILED_STOP_REASONS:
            err_msg = f"stopped_reason={norm_stopped}"
        elif has_batch_errors:
            err_msg = f"error_count={err_count}"
        elif result.get("complete") is False:
            err_msg = "complete=False"
        elif effective_incomplete:
            err_msg = "incomplete=True"
        elif result.get("partial_results") is True:
            err_msg = "partial_results=True"
        elif result.get("partial") is True:
            err_msg = "partial=True"
        elif norm_analysis in _INCOMPLETE_ANALYSIS_STATUSES:
            err_msg = f"analysis_status={norm_analysis}"
        else:
            err_msg = "returned ok=False"
    return step_status, err_type, err_msg


def _extract_structured_sub_error(result: Any) -> tuple[str, str, str] | None:
    """Detect structured failures, timeouts, or incomplete outcomes (top-level or nested)."""
    if isinstance(result, Mapping):
        if (top := _extract_mapping_sub_error(result)) is not None:
            return top
    elif not isinstance(result, (list, tuple)):
        return None

    # Bounded BFS over nested mappings/sequences so nested search_info / coverage / batch items
    # cannot hide incomplete or timed-out child scans inside a "complete" parent.
    queue: collections.deque[tuple[Any, int]] = collections.deque()
    if isinstance(result, Mapping):
        for v in result.values():
            if isinstance(v, (Mapping, list, tuple)):
                queue.append((v, 1))
    else:
        for item in result:
            if isinstance(item, (Mapping, list, tuple)):
                queue.append((item, 1))

    visited = 0
    while queue and visited < _NESTED_SUB_ERROR_MAX_NODES:
        cur, depth = queue.popleft()
        visited += 1
        if isinstance(cur, Mapping):
            if (nested := _extract_mapping_sub_error(cur)) is not None:
                return nested
            if depth < _NESTED_SUB_ERROR_MAX_DEPTH:
                for v in cur.values():
                    if isinstance(v, (Mapping, list, tuple)):
                        queue.append((v, depth + 1))
        elif isinstance(cur, (list, tuple)) and depth < _NESTED_SUB_ERROR_MAX_DEPTH:
            for item in cur[:32]:
                if isinstance(item, (Mapping, list, tuple)):
                    queue.append((item, depth + 1))
    return None


class SandboxError(RuntimeError):
    """Base error for sandbox parsing, runtime, or resource-limit failures."""
class SandboxSecurityError(SandboxError):
    """Raised when a script attempts a disallowed AST construct or escape."""
class SandboxTimeoutError(SandboxError):
    """Raised when a script exceeds its wall-clock ``timeout_seconds`` limit."""

    def __init__(
        self,
        message: str,
        *,
        committed_operations: list[dict[str, Any]] | None = None,
        partial_side_effects: bool = False,
        retry_safe: bool = True,
        active_workers: int = 0,
    ) -> None:
        super().__init__(message)
        self.committed_operations: list[dict[str, Any]] = list(committed_operations or [])
        self.partial_side_effects: bool = bool(partial_side_effects)
        self.retry_safe: bool = bool(retry_safe)
        self.active_workers: int = max(0, int(active_workers))
        self.detail: dict[str, Any] = {
            "committed_operations": list(self.committed_operations),
            "partial_side_effects": self.partial_side_effects,
            "retry_safe": self.retry_safe,
            **({"active_workers": self.active_workers} if self.active_workers > 0 else {}),
        }


class _ParallelCancelledError(SandboxError):
    """Internal signal raised in sibling ``parallel()`` workers after batch cancellation."""


_STDLIB_EXC_QUALNAMES: tuple[tuple[type[BaseException], str], ...] = (
    (struct.error, "struct.error"),
    (zlib.error, "zlib.error"),
    (binascii.Error, "binascii.Error"),
    (re.error, "re.error"),
    (json.JSONDecodeError, "json.JSONDecodeError"),
)
_LINENO_ANNOTATE_TYPES: frozenset[type[BaseException]] = frozenset({
    TypeError, ValueError, KeyError, IndexError, AttributeError, ZeroDivisionError,
    NameError, UnboundLocalError, OverflowError, LookupError, ArithmeticError, UnicodeError,
    struct.error, zlib.error, binascii.Error, re.error, json.JSONDecodeError,
})
_LINENO_ANNOTATE_TUPLE: tuple[type[BaseException], ...] = tuple(_LINENO_ANNOTATE_TYPES)
_LINENO_ATTR, _LINENO_DONE_ATTR, _SNIPPET_MAX_CHARS = "_sandbox_script_lineno", "_sandbox_script_lineno_done", 120
_MAX_STEPS_HINT = (
    "Hint: avoid iterating thousands of instructions in Python; use "
    "ghidra.disassemble_range(..., filter_pattern=...) or "
    "ghidra.inspect(program_id, kind='call_sites', target=...) to filter natively."
)
_MAX_CALL_DEPTH, _MAX_AST_DEPTH, _MAX_COPY_DEPTH = 32, 128, 64
_MAX_SOURCE_CHARS = 256 * 1024
_MAX_REGEX_PATTERN_LEN, _MAX_REGEX_INPUT_LEN, _MAX_REGEX_BOUNDED_REPEAT = 2_000, 65_536, 256
_MAX_FORMAT_SPEC_LEN, _MAX_FORMAT_WIDTH = 32, 10_000
_MAX_POW_EXPONENT, _MAX_LSHIFT_BITS, _MAX_INT_BITS, _TIMEOUT_CHECK_STRIDE = 1_000, 1_024, 65_536, 256
_MAX_JSON_SAFE_NODES, _MAX_JSON_SAFE_BYTES = 200_000, 4 * 1_048_576
_MAX_HASH_INPUT_BYTES = _MAX_MEMORY_READ_BYTES = 1_048_576
_MAX_MEMORY_BATCH_ITEMS, _MAX_MEMORY_BATCH_TOTAL_BYTES = 2_000, 4 * 1_048_576

_SANDBOX_POOL_LOCK = threading.Lock()
_SANDBOX_POOL: ThreadPoolExecutor | None = None
_SANDBOX_POOL_MAX_WORKERS: int = max(8, min(32, os.cpu_count() or 8))

_ALLOWED_HASH_ALGORITHMS = frozenset({
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha3_224", "sha3_256", "sha3_384", "sha3_512", "blake2b", "blake2s",
})
_ALLOWED_EXCEPT_TYPES: dict[str, type[Exception]] = {
    c.__name__: c for c in (
        Exception, ValueError, KeyError, TypeError, NameError,
        IndexError, RuntimeError, ZeroDivisionError, AttributeError,
    )
}
_ALLOWED_TEXT_ENCODINGS = frozenset({
    "utf-8", "utf8", "ascii", "latin-1", "latin1",
    "utf-16", "utf-16-le", "utf-16le", "utf-16-be", "utf-16be",
})
_ALLOWED_TEXT_ERRORS = frozenset({"strict", "replace", "ignore"})
_CONCURRENCY_BLOCKED_MODULES = frozenset({
    "concurrent", "concurrent.futures", "threading", "multiprocessing", "asyncio",
})
_PARALLEL_HINT = " Use built-in parallel(lambda x: ..., items, max_workers=8, ignore_errors=True)."
_SANDBOX_COOKBOOK_LINES = (
    "# Cookbook 0: pid = program_id  # pass program_id='...' to ghidra_exec to pre-bind pid/program_id/PID (or pid = ghidra.program_list()[0]['program_id'])",
    "# Cookbook 1: res = parallel(lambda a: ghidra.decompile(pid, a), addrs[:16], max_workers=8, ignore_errors=True)",
    "# Cookbook 2: raw = ghidra.memory_read_bytes(pid, addr, 64)  # returns bytes",
    "# Cookbook 3: hits = ghidra.search(pid, 'strings', query='key', limit=50)",
    "# Cookbook 4: chunks = ghidra.memory_read_batch(pid, [(addr1, 64), (addr2, 64)], ignore_errors=True)  # batch reads in 1 step",
)
_FACADE_ONLY_KWARGS = frozenset({"focus", "triage"})
_ALLOWED_IMPORT_MODULES = frozenset({
    "json", "re", "math", "struct", "base64", "zlib", "collections", "itertools",
    "functools", "hashlib", "binascii", "string", "typing", "heapq", "bisect", "copy", "ghidra", "triage",
})
_GHIDRA_KWARG_ALIASES: dict[str, tuple[str, ...]] = {
    "query": ("contains", "hex_pattern", "selector"), "pattern": ("hex_pattern", "contains"),
    "pattern_hex": ("hex_pattern",), "hex": ("hex_pattern",), "bytes_hex": ("hex_pattern",),
    "filter": ("contains",), "search": ("contains",),
    "text": ("text", "contains"), "comment": ("text",),
    "start": ("start_address", "offset"), "end": ("end_address",),
    "target": ("address", "start_address"), "addr": ("address", "start_address"),
    "start_address": ("address",), "address": ("start_address",),
    "count": ("limit", "max_results", "max_sites", "length"), "max_results": ("limit", "max_sites"),
    "limit": ("max_results", "max_sites"), "size": ("length",), "num_bytes": ("length",),
}
_GHIDRA_DIRECT_ALIASES = (
    ("search_memory", "memory_search"), ("decompile", "decompile_function"),
    ("read_memory", "memory_read"), ("function_at", "function_get"),
    ("function_containing", "function_get"), ("symbols_get", "symbols_list"),
)
_GHIDRA_SEARCH_ROUTES: dict[str, tuple[tuple[str, ...], str | None, dict[str, Any]]] = {
    **{k: ((t,) if isinstance(t, str) else t, "contains", {}) for k, t in (
        ("functions", ("functions_list", "list_functions")), ("funcs", ("functions_list", "list_functions")),
        ("strings", "strings_list"), ("string", "strings_list"), ("symbols", "symbols_list"), ("symbol", "symbols_list"),
        ("objc_classes", "objc_classes"), ("objc", "objc_classes"),
        ("swift_types", "swift_types"), ("imports_exports", "imports_exports_list"),
        ("rtti", "rtti_classes"), ("syscalls", "linux_syscalls_list"), ("data_types", "data_types_list"),
    )},
    "objc_protocols": (("objc_classes",), "contains", {"kind": "protocols"}),
    "objc_categories": (("objc_classes",), "contains", {"kind": "categories"}),
    "imports": (("imports_exports_list", "imports_list"), "contains", {"kind": "imports"}),
    "exports": (("imports_exports_list", "exports_list"), "contains", {"kind": "exports"}),
    "memory": (("memory_search",), "hex_pattern", {}), "bytes": (("memory_search",), "hex_pattern", {}),
    "immediate": (("memory_search_immediate",), "value", {}), "data": (("data_list",), "contains_type", {}),
    "constant": (("memory_search_constant", "memory_search_immediate"), "value", {}),
    "constants": (("memory_search_constant", "memory_search_immediate"), "value", {}),
    "tags": (("function_tags",), "address", {}),
    "ollvm": (("ollvm_scan",), "obf_type", {}),
    "magic_tables": (("magic_tables_scan",), None, {}),
    "computed_const": (("const_prop_search",), "value", {}),
    **{k: ((t,), None, {}) for k, t in (
        ("jni_natives", "jni_natives"), ("blocks", "memory_blocks_list"),
        ("comments", "comments_list"), ("bookmarks", "bookmarks_list"),
    )},
}
_GHIDRA_XREFS_ROUTES: dict[str, tuple[str, str | None, bool, str | None]] = {
    **{k: ("references_list", "address", True, d) for k, d in (
        ("references", None), ("refs", None), ("xrefs", None), ("data_refs", None),
        ("to", "to"), ("refs_to", "to"), ("xrefs_to", "to"),
        ("from", "from"), ("refs_from", "from"), ("xrefs_from", "from"),
    )},
    **{k: ("call_graph", "address", True, None) for k in ("call_graph", "callgraph", "callers", "callees")},
    "objc_xrefs": ("objc_xrefs", "selector", True, None), "cfg": ("control_flow_graph", "address", False, None),
    "imports_resolve": ("imports_resolve", "names", True, None),
}
_GHIDRA_INSPECT_ROUTES: dict[str, tuple[tuple[str, ...], str | None, bool]] = {
    **{k: ((t,) if isinstance(t, str) else t, "address", True) for k, t in (
        ("function", "function_get"), ("function_at", "function_get"), ("function_containing", "function_get"),
        ("instructions", "instructions_list"),
        ("disassemble", ("disassemble_range", "disassemble")),
        ("disassembly", ("disassemble_range", "disassemble")),
        ("disassemble_range", ("disassemble_range", "disassemble")),
        ("disasm", ("disassemble_range", "disassemble")),
        ("pcode", "pcode_list"), ("memory", "memory_read"), ("data", "data_get"), ("variables", "variables_list"),
        ("deobfuscate", "ollvm_deobfuscate"), ("call_sites", "inspect_call_sites"),
    )},
    "macho": (("macho_info",), None, True), "elf": (("elf_info",), None, True), "pe": (("pe_info",), None, True),
    "binary": (("elf_info", "macho_info", "pe_info"), None, True),
    "security_scan": (("security_scan",), "categories", True),
    "security": (("security_scan",), "categories", True),
    "demangle": (("demangle_symbols",), "names", False), "swift_demangle": (("swift_demangle",), "names", False),
    "data_type": (("data_type_get",), "path", True), "falsify": (("artifact_falsify",), "target", True),
    "symbols": (("symbols_list",), "contains", True),
    **{k: ((t,), t_param, True) for k, (t, t_param, _, _) in _GHIDRA_XREFS_ROUTES.items()},
}
_GHIDRA_EDIT_ROUTES: dict[str, str] = {
    **{k: k for k in (
        "function_rename", "symbol_rename", "variable_update", "comment_set", "function_create",
        "function_delete", "function_body_add", "data_type_define", "data_type_apply",
        "jni_apply_types", "equate_set", "bookmark_set", "memory_patch", "apply_recovered",
        "apply_deobfuscation", "apply_unpack", "revert_patch",
    )},
    "function_signature": "function_signature_set", "create_function": "function_create", "tag_update": "function_tag_update",
}
_WRITE_SUB_TOOLS: frozenset[str] = frozenset({
    *_GHIDRA_EDIT_ROUTES.values(),
    "data_type_set", "memory_write", "patch_bytes",
    "reference_add", "reference_delete", "program_delete", "program_close", "file_delete",
})
_HEX_0X_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_PROGRAM_ID_32HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_BUILTIN_ALIAS_DOCS: dict[str, str] = {
    "ghidra.memory_read_bytes": "ghidra.memory_read_bytes(program_id, address, length=64, resolve_fixups=False, file_fallback=True) -> bytes — read raw memory (up to 1 MiB) and decode hex into bytes.",
    "ghidra.memory_read_batch": "ghidra.memory_read_batch(program_id, items, *, resolve_fixups=False, file_fallback=True, ignore_errors=False) -> list[bytes] — read up to 2000 (address, length) slots (max 4 MiB total) in one sandbox step.",
    "ghidra.read_memory": "ghidra.read_memory(program_id, address, length=64) — alias for ghidra.memory_read.",
    "ghidra.search": "ghidra.search(program_id, kind, query=None, limit=None, offset=None, **extra) — facade-isomorphic search across functions/strings/symbols/memory/bytes/...",
    "ghidra.xrefs": "ghidra.xrefs(program_id, kind='references', target=None, limit=50, depth=1, **extra) — facade-isomorphic xrefs/call_graph/cfg/objc_xrefs/imports_resolve.",
    "ghidra.inspect": "ghidra.inspect(program_id, kind, target=None, **extra) — facade-isomorphic inspect (function/instructions/disassemble/memory/data/pcode/...).",
    "ghidra.edit": "ghidra.edit(program_id, action, **extra) — facade-isomorphic write action (function_rename/comment_set/memory_patch/...).",
    "ghidra.function_at": "ghidra.function_at(program_id, address) — alias for ghidra.function_get.",
    "ghidra.function_containing": "ghidra.function_containing(program_id, address) — alias for ghidra.function_get.",
    "ghidra.symbols_get": "ghidra.symbols_get(program_id, ...) — alias for ghidra.symbols_list.",
    "ghidra.decompile": "ghidra.decompile(program_id, address, ...) — alias for ghidra.decompile_function.",
    "ghidra.search_memory": "ghidra.search_memory(program_id, hex_pattern, ...) — alias for ghidra.memory_search.",
}
_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module, ast.Expr, ast.Import, ast.ImportFrom, ast.alias, ast.Assign, ast.AugAssign,
    ast.AnnAssign, ast.NamedExpr, ast.If, ast.For, ast.While, ast.Break, ast.Continue, ast.Pass,
    ast.FunctionDef, ast.Return, ast.Try, ast.ExceptHandler, ast.Constant, ast.Name,
    ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Subscript, ast.Slice, ast.BinOp, ast.UnaryOp,
    ast.BoolOp, ast.Compare, ast.IfExp, ast.Call, ast.JoinedStr, ast.FormattedValue,
    ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp, ast.comprehension, ast.Starred,
    ast.Lambda, ast.Attribute, ast.arguments, ast.arg, ast.keyword, ast.Load, ast.Store,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow, ast.BitOr, ast.BitXor,
    ast.BitAnd, ast.LShift, ast.RShift, ast.UAdd, ast.USub, ast.Not, ast.Invert, ast.And, ast.Or,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Is, ast.IsNot, ast.In, ast.NotIn,
)
_UNARY_OPS: dict[type[ast.unaryop], Callable[[Any], Any]] = {
    ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Not: operator.not_, ast.Invert: operator.invert,
}
_SIMPLE_BINOPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
    ast.BitXor: operator.xor, ast.BitAnd: operator.and_, ast.RShift: operator.rshift,
}
_COMPARE_OPS: dict[type[ast.cmpop], Callable[[Any, Any], Any]] = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
}
_PRINTF_STR_SPEC_RE = re.compile(
    r"%%|%(\([^)]*\))?([#0\- +]*)(\*|\d+)?(?:\.(\*|\d+))?[hlL]?([diouxXeEfFgGcrsa])"
)
_PRINTF_BYTES_SPEC_RE = re.compile(
    rb"%%|%(\([^)]*\))?([#0\- +]*)(\*|\d+)?(?:\.(\*|\d+))?[hlL]?([diouxXeEfFgGcrsab])"
)


def _range_len(r: range) -> int:
    lo, hi, st = r.start, r.stop, r.step
    if st > 0:
        return 0 if lo >= hi else (hi - lo - 1) // st + 1
    return 0 if lo <= hi else (lo - hi - 1) // (-st) + 1
_REGEX_REPEAT_OPS = tuple(
    op for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if (op := getattr(_re_parser, n, None)) is not None
)
_REGEX_ATOMIC_GROUP = getattr(_re_parser, "ATOMIC_GROUP", None)
_MISSING_DEFAULT = object()


def _exc_display_name(exc: BaseException) -> str:
    for exc_cls, qname in _STDLIB_EXC_QUALNAMES:
        if isinstance(exc, exc_cls):
            return qname
    return type(exc).__name__


def _mark_exc_lineno(exc: BaseException, node: ast.AST) -> None:
    if isinstance(exc, _LINENO_ANNOTATE_TUPLE) and getattr(exc, _LINENO_ATTR, None) is None:
        if isinstance(lineno := getattr(node, "lineno", None), int):
            try:
                setattr(exc, _LINENO_ATTR, (lineno, node))
            except (AttributeError, TypeError):
                pass


def _script_snippet(lineno: int, node: ast.AST, source_lines: list[str] | None) -> str:
    text = source_lines[lineno - 1].strip() if source_lines and 1 <= lineno <= len(source_lines) else ""
    if not text:
        try:
            unparsed = ast.unparse(node).strip()
        except Exception:  # pragma: no cover - defensive
            unparsed = ""
        text = unparsed.splitlines()[0].strip() if unparsed else ""
    text = " ".join(text.split())
    return text[: _SNIPPET_MAX_CHARS - 3] + "..." if len(text) > _SNIPPET_MAX_CHARS else text


def _annotate_exc_lineno(exc: BaseException, source_lines: list[str] | None) -> None:
    if (marker := getattr(exc, _LINENO_ATTR, None)) is None or getattr(exc, _LINENO_DONE_ATTR, False):
        return
    lineno, node = marker
    snippet = _script_snippet(lineno, node, source_lines)
    original = repr(exc.args[0]) if isinstance(exc, KeyError) and len(exc.args) == 1 else str(exc)
    where = f"line {lineno}" + (f" (`{snippet}`)" if snippet else "")
    try:
        exc.args = (f"{_exc_display_name(exc)} at {where}: {original}",)
        setattr(exc, _LINENO_DONE_ATTR, True)
    except (AttributeError, TypeError):  # pragma: no cover - defensive
        pass


def _shutdown_sandbox_pool() -> None:
    global _SANDBOX_POOL
    with _SANDBOX_POOL_LOCK:
        pool, _SANDBOX_POOL = _SANDBOX_POOL, None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


atexit.register(_shutdown_sandbox_pool)


def _get_sandbox_pool() -> ThreadPoolExecutor:
    global _SANDBOX_POOL
    if _SANDBOX_POOL is not None:
        return _SANDBOX_POOL
    with _SANDBOX_POOL_LOCK:
        if _SANDBOX_POOL is None:
            _SANDBOX_POOL = ThreadPoolExecutor(
                max_workers=_SANDBOX_POOL_MAX_WORKERS, thread_name_prefix="ghidra-sandbox"
            )
        return _SANDBOX_POOL


def _forbidden_import_message(module_name: Any, *, from_import: bool = False) -> str:
    base = f"Importing {'from ' if from_import else ''}module '{module_name}' is forbidden in sandbox"
    if isinstance(module_name, str) and (
        module_name in _CONCURRENCY_BLOCKED_MODULES or module_name.split(".", 1)[0] in _CONCURRENCY_BLOCKED_MODULES
    ):
        return base + _PARALLEL_HINT
    return base


def _check_text_codec(encoding: Any, errors: Any, caller: str) -> str:
    if not isinstance(encoding, str):
        raise TypeError(f"{caller}() encoding must be a str")
    if not isinstance(errors, str):
        raise TypeError(f"{caller}() errors must be a str")
    if (enc := encoding.lower()) not in _ALLOWED_TEXT_ENCODINGS:
        raise SandboxSecurityError(f"Encoding '{encoding}' is not allowed in sandbox")
    if errors not in _ALLOWED_TEXT_ERRORS:
        raise SandboxSecurityError(f"Error handler '{errors}' is not allowed in sandbox")
    return enc


def _direct_methods(cls: type, names: tuple[str, ...]) -> dict[str, Callable[..., Any]]:
    return {n: getattr(cls, n) for n in names}


def _ns_builtins(prefix: str, entries: Mapping[str, Callable[..., Any]]) -> dict[str, Any]:
    return {k: _SafeBuiltin(f"{prefix}.{k}", v) for k, v in entries.items()}


def _make_ns(name: str, fns: Mapping[str, Callable[..., Any]], extra: Mapping[str, Any] | None = None) -> _Namespace:
    return _Namespace(name, {**_ns_builtins(name, fns), **(extra or {})})


def _unpack_args_kw(call_kwargs: dict[str, Any], accepted: frozenset[str]) -> None:
    if "args" in call_kwargs and isinstance(call_kwargs["args"], Mapping) and "args" not in accepted:
        for k, v in dict(call_kwargs.pop("args")).items():
            if isinstance(k, str):
                call_kwargs.setdefault(k, v)


class _BreakSignal(BaseException):
    pass


class _ContinueSignal(BaseException):
    pass


@dataclass(slots=True)
class _ReturnSignal(BaseException):
    value: Any


@dataclass(slots=True)
class _Scope:
    values: dict[str, Any]
    parent: _Scope | None = None
    is_comprehension: bool = False

    def get(self, name: str) -> tuple[bool, Any]:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.values:
                return True, scope.values[name]
            scope = scope.parent
        return False, None

    def set_local(self, name: str, value: Any) -> None:
        self.values[name] = value


@dataclass(slots=True)
class _SafeBuiltin:
    name: str
    fn: Callable[..., Any]
    type_obj: type | None = None

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.fn(*args, **kwargs)

    def __repr__(self) -> str:
        return f"<sandbox builtin {self.name}>"


def _extract_callable_params(fn: Callable[..., Any], doc: str | None = None) -> tuple[frozenset[str], tuple[str, ...]]:
    try:
        params = [
            p for p in inspect.signature(fn).parameters.values()
            if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        ]
        if params:
            pos = tuple(p.name for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD))
            return frozenset(p.name for p in params), pos
    except (TypeError, ValueError):
        pass
    if isinstance(doc, str) and "(" in doc and ")" in doc:
        start, depth = doc.find("("), 0
        for idx in range(start, len(doc)):
            depth += (doc[idx] == "(") - (doc[idx] == ")")
            if depth == 0:
                try:
                    fd = ast.parse(f"def _f{doc[start : idx + 1]}: pass").body[0]
                    if isinstance(fd, ast.FunctionDef):
                        pos = [a.arg for a in (*fd.args.posonlyargs, *fd.args.args)]
                        if all_names := [*pos, *(a.arg for a in fd.args.kwonlyargs)]:
                            return frozenset(all_names), tuple(pos)
                except SyntaxError:
                    pass
                break
    return frozenset(), ()


def _looks_like_address_not_program_id(val: Any) -> bool:
    if isinstance(val, int) and not isinstance(val, bool):
        return True
    if isinstance(val, str):
        s = val.strip()
        if _HEX_0X_RE.fullmatch(s) and not _PROGRAM_ID_32HEX_RE.fullmatch(s):
            return True
    return False


class _ApiCallable:
    __slots__ = (
        "name", "fn", "_evaluator", "_doc", "_accepted_params",
        "_positional_params", "_kwarg_aliases", "_accepts_var_kw",
    )

    def __init__(
        self, name: str, fn: Callable[..., Any], evaluator: _SandboxEvaluator, *,
        doc: str | None = None, kwarg_aliases: Mapping[str, str | tuple[str, ...]] | None = None,
    ) -> None:
        self.name, self.fn, self._evaluator, self._doc = name, fn, evaluator, doc
        self._accepted_params, self._positional_params = _extract_callable_params(fn, doc)
        self._kwarg_aliases = {k: (v,) if isinstance(v, str) else tuple(v) for k, v in (kwarg_aliases or {}).items()}
        accepts_var_kw = False
        try:
            accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in inspect.signature(fn).parameters.values()
            )
        except (TypeError, ValueError):
            pass
        self._accepts_var_kw = accepts_var_kw

    def _signature_hint(self) -> str:
        if isinstance(self._doc, str) and self._doc.strip():
            first = self._doc.strip().splitlines()[0].strip()
            if "(" in first and ")" in first:
                return first
        try:
            sig = inspect.signature(self.fn)
            if sig.parameters and not all(
                p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD) for p in sig.parameters.values()
            ):
                return f"{self.name}{sig}"
        except (TypeError, ValueError):
            pass
        params = self._positional_params or tuple(sorted(self._accepted_params))
        return f"{self.name}({', '.join(params) if params else '...'})"

    def _translate_kwargs(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        if not kwargs or not self._accepted_params:
            return kwargs
        pos_bound, translated = set(self._positional_params[: len(args)]), dict(kwargs)
        _unpack_args_kw(translated, self._accepted_params)
        for key in _FACADE_ONLY_KWARGS:
            if key not in self._accepted_params:
                translated.pop(key, None)
        for alias_key, canonical_keys in self._kwarg_aliases.items():
            if alias_key in translated and alias_key not in self._accepted_params:
                for ck in canonical_keys:
                    if ck in self._accepted_params and ck not in translated and ck not in pos_bound:
                        translated[ck] = translated.pop(alias_key)
                        break
        return translated

    def doc_summary(self) -> str:
        sig_line, short = self._signature_hint(), self.name.rsplit(".", 1)[-1]
        if not sig_line.startswith(self.name) and sig_line.startswith(short + "("):
            sig_line = f"{self.name.rsplit('.', 1)[0]}.{sig_line}"
        doc_src = self._doc if isinstance(self._doc, str) and self._doc.strip() else None
        if doc_src is None and isinstance(raw := getattr(self.fn, "__doc__", None), str) and raw.strip():
            doc_src = raw
        summary = ""
        if doc_src is not None:
            for line in (s for ln in doc_src.strip().splitlines() if (s := ln.strip())):
                if line == sig_line or ("(" in line and line.split("(", 1)[0].endswith(short)):
                    if summary := next((line.split(sep, 1)[1].strip() for sep in (" — ", " - ", " -- ") if sep in line), ""):
                        break
                    continue
                summary = line
                break
        summary = " ".join(summary.split())
        if len(summary) > 200:
            summary = summary[:197] + "..."
        return f"{sig_line} — {summary}" if summary else sig_line

    def _would_fail_arity(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> bool:
        try:
            sig = inspect.signature(self.fn)
            if any(
                p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
                for p in sig.parameters.values()
            ):
                return False
            sig.bind(*args, **kwargs)
            return False
        except TypeError:
            return True
        except ValueError:
            return False

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._evaluator.check_cancelled()
        self._evaluator.check_timeout()
        short_name = self.name.rsplit(".", 1)[-1]
        bad_first_err: Exception | None = None
        if self._positional_params and self._positional_params[0] == "program_id":
            if "program_id" in kwargs and args:
                kwargs = dict(kwargs)
                pid_kw = kwargs.pop("program_id")
                args = (pid_kw, *args)
            elif "program_id" not in kwargs:
                if not args:
                    if (default_pid := self._evaluator.resolve_default_program_id()) is not None:
                        args = (default_pid,)
                elif _looks_like_address_not_program_id(args[0]):
                    default_pid = self._evaluator.resolve_default_program_id()
                    if default_pid is not None:
                        args = (default_pid, *args)
                    elif isinstance(args[0], int) and not isinstance(args[0], bool):
                        tool, address, expected = self.name, hex(args[0]), self._signature_hint()
                        bad_first_err = ToolInputError(
                            f"{tool}() first argument must be a 32-hex program_id, not an integer address ({address}). "
                            f"Pass program_id first or bind program_id=... in ghidra_exec. | Signature: {expected}"
                        )
                    else:
                        probe_kw = self._translate_kwargs(args, kwargs)
                        if not self._would_fail_arity(args, probe_kw):
                            tool, value, expected = self.name, args[0], self._signature_hint()
                            bad_first_err = ToolInputError(
                                f"{tool}() first argument must be a 32-hex program_id, not an address ({value!r}). "
                                f"Pass program_id first or bind program_id=... in ghidra_exec. | Signature: {expected}"
                            )
                elif (default_pid := self._evaluator.resolve_default_program_id()) is not None and args[0] != default_pid:
                    should_prepend = False
                    if not isinstance(args[0], str):
                        should_prepend = True
                    else:
                        probe_kw = self._translate_kwargs(args, kwargs)
                        cand_args = (default_pid, *args)
                        cand_kw = self._translate_kwargs(cand_args, kwargs)
                        if not self._would_fail_arity(cand_args, cand_kw):
                            if self._would_fail_arity(args, probe_kw):
                                should_prepend = True
                            elif _PROGRAM_ID_32HEX_RE.fullmatch(default_pid) and not re.fullmatch(
                                r"[0-9a-fA-F]{8,32}", args[0].strip()
                            ):
                                should_prepend = True
                    if should_prepend:
                        args = (default_pid, *args)
        effective_kwargs = self._translate_kwargs(args, kwargs)
        if not self._evaluator._is_worker and self._accepted_params:
            pos_bound = set(self._positional_params[: len(args)])
            if "cancel_event" in self._accepted_params and "cancel_event" not in pos_bound:
                effective_kwargs = {**effective_kwargs, "cancel_event": current_sandbox_cancel_event() or self._evaluator._cancel_event}
            if "deadline" in self._accepted_params and "deadline" not in pos_bound:
                effective_kwargs = {**effective_kwargs, "deadline": self._evaluator._deadline}
        self._evaluator.mark_sub_tool_start(self.name)
        t0, wall_start, step_idx = time.monotonic(), time.time(), int(getattr(self._evaluator, "steps", 0))
        result: Any = None
        out_exc: BaseException | None = None
        step_status = "ok"
        step_error_type: str | None = None
        step_error_message: str | None = None
        try:
            if bad_first_err is not None:
                raise bad_first_err
            result = self.fn(*args, **effective_kwargs)
            if (struct_err := _extract_structured_sub_error(result)) is not None:
                step_status, step_error_type, step_error_message = struct_err
                self._evaluator.record_sub_error(self.name, step_error_type, step_error_message)
        except BaseException as exc:
            out_exc = exc
            if isinstance(exc, TypeError):
                hints = [f"Signature: {self._signature_hint()}"]
                if (
                    args and isinstance(args[0], str) and args[0].strip().lower().startswith("0x")
                    and self._positional_params and self._positional_params[0] == "program_id"
                ):
                    hints.append("Hint: first argument is program_id")
                out_exc = TypeError(f"{exc} | {'; '.join(hints)}")
            step_status = "error"
            step_error_type = type(out_exc).__name__
            step_error_message = str(out_exc)
            self._evaluator.record_sub_error(self.name, step_error_type, step_error_message)
            if out_exc is not exc:
                raise out_exc from exc
            raise
        finally:
            self._evaluator.record_api_call(self.name, (time.monotonic() - t0) * 1000.0)
            if not self._evaluator._is_worker:
                record_sandbox_step_audit(
                    step_index=step_idx, tool=self.name, started_at=wall_start, ended_at=time.time(),
                    args=args, kwargs=effective_kwargs,
                    output=None if out_exc is not None else result,
                    status=step_status,
                    error_type=step_error_type,
                    error_message=step_error_message,
                )
        if short_name in _WRITE_SUB_TOOLS and effective_kwargs.get("dry_run") is not True:
            if not (isinstance(result, Mapping) and result.get("ok") is False):
                self._evaluator.record_committed_write(self.name, args, effective_kwargs)
        return result

    def __repr__(self) -> str:
        return f"<sandbox api {self.name}>"


@dataclass(slots=True)
class _BoundSafeMethod:
    target: Any
    name: str
    handler: Callable[..., Any]
    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.handler(self.target, *args, **kwargs)
    def __repr__(self) -> str:
        return f"<sandbox method {type(self.target).__name__}.{self.name}>"


class _Namespace:
    __slots__ = ("_ns_name", "_entries", "_aliases")
    def __init__(self, ns_name: str, entries: Mapping[str, Any], *, aliases: Mapping[str, Any] | None = None) -> None:
        self._ns_name, self._entries, self._aliases = ns_name, dict(entries), dict(aliases) if aliases else {}
    def _public_names(self) -> list[str]:
        return sorted(k for k in {*self._entries, *self._aliases} if not k.startswith("_"))
    def _lookup(self, attr: str) -> Any:
        if attr.startswith("_"):
            raise SandboxSecurityError(f"Access to private attribute '{attr}' is forbidden")
        if attr in self._entries:
            return self._entries[attr]
        if attr in self._aliases:
            return self._aliases[attr]
        sugg = difflib.get_close_matches(attr, self._public_names(), n=3, cutoff=0.45)
        hint = f" Did you mean: {', '.join(f'{self._ns_name}.{m}' for m in sugg)}?" if sugg else ""
        raise SandboxError(f"Unknown API '{self._ns_name}.{attr}'.{hint} Call help() to list available APIs.")
    def __repr__(self) -> str:
        return f"<sandbox namespace {self._ns_name}>"


@dataclass(slots=True)
class _SafeMatch:
    _match: re.Match[str]
    def __getitem__(self, key: int | str) -> Any:
        return self._match[key]
    def __bool__(self) -> bool:
        return True
    def _to_dict(self) -> dict[str, Any]:
        return {"match": self._match.group(0), "groups": list(self._match.groups()), "groupdict": self._match.groupdict(), "span": [self._match.start(), self._match.end()]}
    def __repr__(self) -> str:
        return f"<sandbox match span={self._match.span()!r} match={self._match.group(0)!r}>"


@dataclass(slots=True)
class _SafeRegex:
    _pattern: re.Pattern[str]
    _evaluator: _SandboxEvaluator
    def __repr__(self) -> str:
        return f"<sandbox regex {self._pattern.pattern!r}>"


@dataclass(slots=True)
class _SafeHash:
    _hasher: Any
    _name: str
    _evaluator: _SandboxEvaluator
    _bytes_fed: int = 0
    _max_bytes: int = _MAX_HASH_INPUT_BYTES
    def __repr__(self) -> str:
        return f"<sandbox hash {self._name}>"


@dataclass(slots=True)
class _SafeTypingForm:
    _name: str
    def __getitem__(self, item: Any) -> _SafeTypingForm:
        return _SafeTypingForm(f"{self._name}[...]")
    def __or__(self, other: Any) -> _SafeTypingForm:
        return _SafeTypingForm("Union[...]")
    __ror__ = __or__
    def __repr__(self) -> str:
        return f"<sandbox typing.{self._name}>"


@dataclass(frozen=True, slots=True)
class _SafeType:
    _name: str
    def __repr__(self) -> str:
        return f"<class '{self._name}'>"


@dataclass(slots=True)
class _SandboxGenerator:
    _gen: Iterator[Any]
    def __iter__(self) -> Iterator[Any]:
        return self
    def __next__(self) -> Any:
        return next(self._gen)
    def __repr__(self) -> str:
        return "<sandbox generator>"


@dataclass(slots=True)
class _SandboxFunction:
    name: str
    args_spec: ast.arguments
    body: list[ast.stmt] | ast.expr
    defaults: list[Any]
    kw_defaults: list[Any]
    closure_scope: _Scope
    evaluator: _SandboxEvaluator
    is_lambda: bool
    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.evaluator.call_sandbox_function(self, args, kwargs)
    def __repr__(self) -> str:
        return f"<sandbox function {self.name}>"


_SANDBOX_CALLABLE_TYPES = (_SafeBuiltin, _ApiCallable, _BoundSafeMethod, _SandboxFunction)


def _require_callable(fn: Any, label: str, *, allow_none: bool = False, or_none_msg: bool = False) -> None:
    if (not allow_none or fn is not None) and not isinstance(fn, _SANDBOX_CALLABLE_TYPES):
        raise SandboxSecurityError(f"{label} must be a sandbox callable{' or None' if or_none_msg else ''}")


def _validate_ast(tree: ast.AST) -> None:
    """Static whitelist validation pass before any node is evaluated."""
    def _forbid_dunder(name: str | None, label: str) -> None:
        if name is not None and name.startswith("__"):
            raise SandboxSecurityError(f"{label} '{name}' starting with '__' is forbidden")

    def _check_target(target: ast.AST) -> None:
        if isinstance(target, ast.Attribute):
            loc = f" (line {ln})" if isinstance(ln := getattr(target, "lineno", None), int) else ""
            raise SandboxSecurityError(
                f"Attribute assignment is forbidden in sandbox{loc}. Hint: for dict keys in Python, use d['key'] = val"
            )
        if isinstance(target, ast.Name):
            if target.id.startswith("__"):
                raise SandboxSecurityError(f"Access to dunder name '{target.id}' is forbidden")
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                _check_target(elt)
        elif isinstance(target, ast.Starred):
            _check_target(target.value)
        elif not isinstance(target, ast.Subscript):
            raise SandboxSecurityError(f"Disallowed assignment target: {type(target).__name__}")

    def _visit(node: ast.AST, depth: int) -> None:
        if depth > _MAX_AST_DEPTH:
            raise SandboxSecurityError(f"AST nesting depth exceeds maximum allowed ({_MAX_AST_DEPTH})")
        if not isinstance(node, _ALLOWED_AST_NODES):
            raise SandboxSecurityError(f"Disallowed syntax in sandbox: {type(node).__name__}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _ALLOWED_IMPORT_MODULES:
                    raise SandboxSecurityError(_forbidden_import_message(alias.name))
                _forbid_dunder(alias.asname, "Import alias")
            return
        if isinstance(node, ast.ImportFrom):
            if node.level != 0 or node.module is None:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            if node.module not in _ALLOWED_IMPORT_MODULES:
                raise SandboxSecurityError(_forbidden_import_message(node.module, from_import=True))
            for alias in node.names:
                if alias.name == "*":
                    raise SandboxSecurityError("Wildcard imports are forbidden in sandbox")
                if alias.name.startswith("_"):
                    raise SandboxSecurityError(f"Importing private name '{alias.name}' is forbidden in sandbox")
                _forbid_dunder(alias.asname, "Import alias")
            return
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_") and node.attr != "__name__" and not (node.attr == "__doc__" and isinstance(node.ctx, ast.Load)):
                raise SandboxSecurityError(f"Access to private attribute '{node.attr}' is forbidden")
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") and not (node.id == "__import__" and isinstance(node.ctx, ast.Load)):
                raise SandboxSecurityError(f"Access to dunder name '{node.id}' is forbidden")
        elif isinstance(node, ast.FunctionDef):
            _forbid_dunder(node.name, "Function name")
            if node.decorator_list:
                raise SandboxSecurityError("Function decorators are forbidden in sandbox")
            _visit(node.args, depth + 1)
            for stmt in node.body:
                _visit(stmt, depth + 1)
            return
        elif isinstance(node, ast.Constant):
            val = node.value
            if isinstance(val, int) and not isinstance(val, bool) and val.bit_length() > _MAX_INT_BITS:
                raise SandboxError(f"Integer literal bit length {val.bit_length()} exceeds maximum allowed ({_MAX_INT_BITS})")
            if isinstance(val, (str, bytes)) and len(val) > _MAX_MEMORY_READ_BYTES:
                raise SandboxError(f"Literal length {len(val)} exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES})")
            return
        elif isinstance(node, ast.arg):
            _forbid_dunder(node.arg, "Parameter name")
            return
        elif isinstance(node, ast.AnnAssign):
            _check_target(node.target)
            _visit(node.target, depth + 1)
            if node.value is not None:
                _visit(node.value, depth + 1)
            return
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                _check_target(t)
        elif isinstance(node, (ast.AugAssign, ast.For, ast.NamedExpr)):
            _check_target(node.target)
        elif isinstance(node, ast.comprehension):
            if node.is_async:
                raise SandboxSecurityError("Async comprehensions are forbidden in sandbox")
            _check_target(node.target)
        elif isinstance(node, ast.ExceptHandler):
            if isinstance(node.type, ast.Name):
                if node.type.id not in _ALLOWED_EXCEPT_TYPES:
                    raise SandboxSecurityError(f"Catching exception type '{node.type.id}' is forbidden in sandbox")
            elif node.type is not None and (
                not isinstance(node.type, ast.Tuple)
                or any(not isinstance(e, ast.Name) or e.id not in _ALLOWED_EXCEPT_TYPES for e in node.type.elts)
            ):
                raise SandboxSecurityError("Only allowlisted exception names may be caught in sandbox")
            _forbid_dunder(node.name, "Exception binding name")
            for stmt in node.body:
                _visit(stmt, depth + 1)
            return
        elif isinstance(node, ast.Constant) and not isinstance(node.value, (type(None), bool, int, float, str, bytes)):
            raise SandboxSecurityError(f"Disallowed constant type: {type(node.value).__name__}")
        for child in ast.iter_child_nodes(node):
            _visit(child, depth + 1)

    _visit(tree, 0)


def _bytes_to_json_safe(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "0x" + raw.hex()
    if all(ch.isprintable() or ch in "\t\n\r" for ch in decoded):
        return decoded
    return "0x" + raw.hex()


@dataclass(slots=True)
class _JsonSafeBudget:
    max_nodes: int
    max_bytes: int
    deadline: float | None
    on_timeout: Callable[[], SandboxTimeoutError] | None = None
    nodes: int = 0
    approx_bytes: int = 0

    def charge(self, byte_cost: int = 4) -> None:
        self.nodes += 1
        if self.nodes > self.max_nodes:
            raise SandboxError(
                f"Serialized object graph exceeds maximum node budget ({self.max_nodes})"
            )
        self.approx_bytes += max(1, byte_cost)
        if self.approx_bytes > self.max_bytes:
            raise SandboxError(
                f"Serialized object graph exceeds maximum byte budget ({self.max_bytes})"
            )
        if self.deadline is not None and (self.nodes & 0xFF) == 0 and time.monotonic() > self.deadline:
            if self.on_timeout is not None:
                raise self.on_timeout()
            raise SandboxTimeoutError("Sandbox serialization exceeded timeout_seconds limit")


def _to_json_safe(
    value: Any,
    *,
    _seen: set[int] | None = None,
    _depth: int = 0,
    _budget: _JsonSafeBudget | None = None,
    max_nodes: int = _MAX_JSON_SAFE_NODES,
    max_bytes: int = _MAX_JSON_SAFE_BYTES,
    deadline: float | None = None,
    on_timeout: Callable[[], SandboxTimeoutError] | None = None,
) -> Any:
    budget = _budget
    if budget is None:
        eff_dl = deadline if deadline is not None else current_sandbox_deadline()
        budget = _JsonSafeBudget(max_nodes=max_nodes, max_bytes=max_bytes, deadline=eff_dl, on_timeout=on_timeout)
    if _depth > 64:
        budget.charge(24)
        return "<max depth exceeded>"
    if value is None or isinstance(value, (bool, float)):
        budget.charge(8)
        return value
    if isinstance(value, int):
        budget.charge(max(8, (value.bit_length() // 3) + 4))
        if value.bit_length() > 14_000:
            return hex(value)
        return value
    if isinstance(value, str):
        budget.charge(len(value) + 4)
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        budget.charge(len(value) * 2 + 4)
        return _bytes_to_json_safe(bytes(value))
    if isinstance(value, _SafeMatch):
        budget.charge(32)
        return value._to_dict()
    if isinstance(value, (list, tuple, set, frozenset, Mapping, collections.deque)):
        budget.charge(8)
        seen, obj_id = (set() if _seen is None else _seen), id(value)
        if obj_id in seen:
            return "<circular reference>"
        seen.add(obj_id)
        try:
            if isinstance(value, Mapping):
                out: dict[str, Any] = {}
                for k, v in value.items():
                    key_str = _bytes_to_json_safe(bytes(k)) if isinstance(k, (bytes, bytearray, memoryview)) else str(k)
                    budget.charge(len(key_str) + 4)
                    out[key_str] = _to_json_safe(v, _seen=seen, _depth=_depth + 1, _budget=budget)
                return out
            items = [_to_json_safe(item, _seen=seen, _depth=_depth + 1, _budget=budget) for item in value]
            if isinstance(value, (set, frozenset)):
                try:
                    return sorted(items)
                except TypeError:
                    return sorted(items, key=lambda item: (type(item).__name__, str(item)))
            return items
        finally:
            seen.discard(obj_id)
    rendered = str(value)
    budget.charge(len(rendered) + 4)
    return rendered


def _utf8_prefix(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _json_byte_len(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _truncate_result_payload(safe_result: Any, max_bytes: int) -> tuple[Any, bool, int]:
    """Structurally truncate oversized JSON-safe results so execution never fails on payload caps."""
    serialized = json.dumps(safe_result, ensure_ascii=False, separators=(",", ":"))
    total_bytes = len(serialized.encode("utf-8"))
    cap = max(512, int(max_bytes))
    if total_bytes <= cap:
        return safe_result, False, total_bytes

    preview_budget = max(256, cap - 1024)
    truncated_obj: dict[str, Any]
    if isinstance(safe_result, str):
        truncated_obj = {
            "truncated": True,
            "total_bytes": total_bytes,
            "total_chars": len(safe_result),
            "preview": _utf8_prefix(safe_result, preview_budget),
        }
    elif isinstance(safe_result, list):
        kept: list[Any] = []
        used = 2
        for item in safe_result:
            item_size = _json_byte_len(item) + (1 if kept else 0)
            if used + item_size > preview_budget:
                break
            kept.append(item)
            used += item_size
        truncated_obj = {
            "truncated": True,
            "total_bytes": total_bytes,
            "total_items": len(safe_result),
            "kept_items": len(kept),
            "preview": kept if kept else _utf8_prefix(serialized, preview_budget),
        }
    elif isinstance(safe_result, dict):
        all_keys = list(safe_result.keys())
        keys_sample = all_keys[:200]
        dict_budget = max(128, preview_budget - _json_byte_len(keys_sample) - 128)
        preview_dict: dict[str, Any] = {}
        used = 2
        for k, v in safe_result.items():
            key_overhead = _json_byte_len(k) + 2 + (1 if preview_dict else 0)
            rem = dict_budget - used - key_overhead
            if rem <= 64:
                break
            val_size = _json_byte_len(v)
            if val_size <= rem:
                preview_dict[k] = v
                used += key_overhead + val_size
            elif isinstance(v, str):
                clipped = _utf8_prefix(v, max(32, rem - 16))
                preview_dict[k] = clipped
                used += key_overhead + _json_byte_len(clipped)
                break
            else:
                v_ser = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
                clipped = _utf8_prefix(v_ser, max(32, rem - 16))
                preview_dict[k] = clipped
                used += key_overhead + _json_byte_len(clipped)
                break
        truncated_obj = {
            "truncated": True,
            "total_bytes": total_bytes,
            "total_keys": len(all_keys),
            "keys": keys_sample,
            "preview": preview_dict if preview_dict else _utf8_prefix(serialized, dict_budget),
        }
    else:
        truncated_obj = {
            "truncated": True,
            "total_bytes": total_bytes,
            "preview": _utf8_prefix(serialized, preview_budget),
        }

    if _json_byte_len(truncated_obj) > cap:
        fallback_budget = max(128, cap - 256)
        truncated_obj = {
            "truncated": True,
            "total_bytes": total_bytes,
            "preview": _utf8_prefix(serialized, fallback_budget),
        }
    return truncated_obj, True, total_bytes


def _validate_format_spec(spec: str) -> None:
    if len(spec) > _MAX_FORMAT_SPEC_LEN:
        raise SandboxError(f"Format specifier too long (max {_MAX_FORMAT_SPEC_LEN} chars)")
    for num_str in re.findall(r"\d+", spec):
        if int(num_str) > _MAX_FORMAT_WIDTH:
            raise SandboxError(f"Format specifier width {num_str} exceeds limit ({_MAX_FORMAT_WIDTH})")


_REGEX_NON_ASCII_BIT = 1 << 256
_REGEX_ALL_CHARS_MASK = (1 << 257) - 1
_REGEX_DIGIT_MASK = sum(1 << c for c in range(ord("0"), ord("9") + 1))
_REGEX_SPACE_MASK = sum(1 << ord(ch) for ch in " \t\n\r\f\v")
_REGEX_WORD_ASCII_MASK = (
    _REGEX_DIGIT_MASK
    | sum(1 << c for c in range(ord("A"), ord("Z") + 1))
    | sum(1 << c for c in range(ord("a"), ord("z") + 1))
    | (1 << ord("_"))
)


def _regex_char_bit(code: int, *, ignorecase: bool) -> int:
    if code >= 256:
        return _REGEX_NON_ASCII_BIT
    if not ignorecase:
        return 1 << code
    ch = chr(code)
    mask = 1 << code
    for alt in (ch.lower(), ch.upper()):
        if len(alt) == 1 and ord(alt) < 256:
            mask |= 1 << ord(alt)
    return mask


def _regex_category_mask(cat: Any, *, ascii_only: bool) -> int:
    uni_bit = 0 if ascii_only else _REGEX_NON_ASCII_BIT
    cat_digit = getattr(_re_parser, "CATEGORY_DIGIT", None)
    cat_uni_digit = getattr(_re_parser, "CATEGORY_UNI_DIGIT", None)
    cat_not_digit = getattr(_re_parser, "CATEGORY_NOT_DIGIT", None)
    cat_uni_not_digit = getattr(_re_parser, "CATEGORY_UNI_NOT_DIGIT", None)
    cat_space = getattr(_re_parser, "CATEGORY_SPACE", None)
    cat_uni_space = getattr(_re_parser, "CATEGORY_UNI_SPACE", None)
    cat_not_space = getattr(_re_parser, "CATEGORY_NOT_SPACE", None)
    cat_uni_not_space = getattr(_re_parser, "CATEGORY_UNI_NOT_SPACE", None)
    cat_word = getattr(_re_parser, "CATEGORY_WORD", None)
    cat_uni_word = getattr(_re_parser, "CATEGORY_UNI_WORD", None)
    cat_not_word = getattr(_re_parser, "CATEGORY_NOT_WORD", None)
    cat_uni_not_word = getattr(_re_parser, "CATEGORY_UNI_NOT_WORD", None)
    if cat == cat_digit:
        return _REGEX_DIGIT_MASK
    if cat == cat_uni_digit:
        return _REGEX_DIGIT_MASK | uni_bit
    if cat in (cat_not_digit, cat_uni_not_digit):
        return _REGEX_ALL_CHARS_MASK & ~_REGEX_DIGIT_MASK
    if cat == cat_space:
        return _REGEX_SPACE_MASK
    if cat == cat_uni_space:
        return _REGEX_SPACE_MASK | uni_bit
    if cat in (cat_not_space, cat_uni_not_space):
        return _REGEX_ALL_CHARS_MASK & ~_REGEX_SPACE_MASK
    if cat == cat_word:
        return _REGEX_WORD_ASCII_MASK
    if cat == cat_uni_word:
        return _REGEX_WORD_ASCII_MASK | uni_bit
    if cat in (cat_not_word, cat_uni_not_word):
        return _REGEX_ALL_CHARS_MASK & ~_REGEX_WORD_ASCII_MASK
    return _REGEX_ALL_CHARS_MASK


def _regex_in_mask(items: Any, *, ignorecase: bool, ascii_only: bool) -> int:
    items_list = list(items)
    negate = bool(items_list and items_list[0][0] == _re_parser.NEGATE)
    if negate:
        items_list = items_list[1:]
    mask = 0
    for iop, iav in items_list:
        if iop == _re_parser.LITERAL:
            mask |= _regex_char_bit(int(iav), ignorecase=ignorecase)
        elif iop == _re_parser.RANGE:
            lo, hi = int(iav[0]), int(iav[1])
            for code in range(max(0, lo), min(hi, 255) + 1):
                mask |= _regex_char_bit(code, ignorecase=ignorecase)
            if hi >= 256:
                mask |= _REGEX_NON_ASCII_BIT
        elif iop == _re_parser.CATEGORY:
            mask |= _regex_category_mask(iav, ascii_only=ascii_only)
        else:
            mask |= _REGEX_ALL_CHARS_MASK
    return (_REGEX_ALL_CHARS_MASK & ~mask) if negate else mask


def _compile_safe_regex(pattern: str, flags: int = 0) -> re.Pattern[str]:
    if len(pattern) > _MAX_REGEX_PATTERN_LEN:
        raise SandboxError("Regex pattern exceeds maximum allowed length")
    parsed = _re_parser.parse(pattern, flags)
    overlap_msg = "Potentially catastrophic regex pattern: overlapping alternation inside repetition is forbidden"
    seq_overlap_msg = "Potentially catastrophic regex pattern: overlapping sequential quantifiers are forbidden"
    eff_flags = int(flags | parsed.state.flags)
    has_var_quant = False
    has_groupref = False

    def _analyze_seq(
        subpattern: Any,
        *,
        inside_repeat: bool,
        ignorecase: bool,
        dotall: bool,
        ascii_only: bool,
        incoming_quants: tuple[int, ...] = (),
        incoming_opt_mask: int = 0,
        incoming_opt_streak: int = 0,
    ) -> tuple[bool, int, int, tuple[int, ...], int, int]:
        """Return (nullable, first_mask, all_mask, outgoing_quants, opt_mask, opt_streak)."""
        nonlocal has_var_quant, has_groupref
        seq_nullable = True
        first_mask = 0
        all_mask = 0
        active_quants: list[int] = list(incoming_quants)
        opt_mask = incoming_opt_mask
        opt_streak = incoming_opt_streak

        def _consume_fixed_token(tmask: int) -> None:
            nonlocal seq_nullable, first_mask, all_mask, active_quants, opt_mask, opt_streak
            if seq_nullable:
                first_mask |= tmask
            seq_nullable = False
            all_mask |= tmask
            active_quants = [qm for qm in active_quants if (qm & tmask) != 0]
            if (opt_mask & tmask) == 0:
                opt_mask, opt_streak = 0, 0

        for op, av in subpattern:
            if op == _re_parser.LITERAL:
                _consume_fixed_token(_regex_char_bit(int(av), ignorecase=ignorecase))
            elif op == _re_parser.NOT_LITERAL:
                lit = _regex_char_bit(int(av), ignorecase=ignorecase)
                tmask = (_REGEX_ALL_CHARS_MASK & ~lit) | (_REGEX_NON_ASCII_BIT if int(av) < 256 else _REGEX_ALL_CHARS_MASK)
                _consume_fixed_token(tmask)
            elif op == _re_parser.ANY:
                _consume_fixed_token(_REGEX_ALL_CHARS_MASK if dotall else (_REGEX_ALL_CHARS_MASK & ~(1 << 10)))
            elif op == _re_parser.IN:
                _consume_fixed_token(_regex_in_mask(av, ignorecase=ignorecase, ascii_only=ascii_only))
            elif op == _re_parser.CATEGORY:
                _consume_fixed_token(_regex_category_mask(av, ascii_only=ascii_only))
            elif op == _re_parser.AT:
                continue
            elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
                _analyze_seq(
                    av[1], inside_repeat=inside_repeat, ignorecase=ignorecase, dotall=dotall, ascii_only=ascii_only,
                )
            elif op in _REGEX_REPEAT_OPS:
                min_c, max_c, inner = av
                if min_c != max_c:
                    has_var_quant = True
                is_unbounded = max_c == _re_parser.MAXREPEAT
                if not is_unbounded and int(max_c) > _MAX_REGEX_BOUNDED_REPEAT:
                    raise SandboxSecurityError(
                        f"Potentially catastrophic regex pattern: bounded repetition {max_c} exceeds safe limit ({_MAX_REGEX_BOUNDED_REPEAT})"
                    )
                if inside_repeat and (max_c > 1 or min_c != max_c):
                    raise SandboxSecurityError("Potentially catastrophic regex pattern: nested quantifiers are forbidden")
                in_null, in_first, in_all, in_quants, _, _ = _analyze_seq(
                    inner,
                    inside_repeat=inside_repeat or max_c > 1,
                    ignorecase=ignorecase,
                    dotall=dotall,
                    ascii_only=ascii_only,
                )
                if max_c > 1 and in_null:
                    raise SandboxSecurityError("Potentially catastrophic regex pattern: nullable subpattern inside repetition is forbidden")
                rep_mask = in_all if in_all != 0 else _REGEX_ALL_CHARS_MASK
                is_var_multi = max_c > 1 and min_c != max_c
                if is_var_multi:
                    if any((qm & rep_mask) != 0 for qm in active_quants):
                        raise SandboxSecurityError(seq_overlap_msg)
                if min_c != max_c:
                    if (opt_mask & rep_mask) != 0:
                        opt_streak += 1
                        if opt_streak > 4:
                            raise SandboxSecurityError(seq_overlap_msg)
                        opt_mask |= rep_mask
                    else:
                        opt_mask = rep_mask
                        opt_streak = 1
                if min_c >= 1:
                    if seq_nullable:
                        first_mask |= in_first
                    seq_nullable = False
                    active_quants = [qm for qm in active_quants if (qm & rep_mask) != 0]
                else:
                    if seq_nullable:
                        first_mask |= in_first
                all_mask |= in_all
                if is_var_multi:
                    active_quants.append(rep_mask)
                for qm in in_quants:
                    if qm not in active_quants:
                        active_quants.append(qm)
            elif op == _re_parser.SUBPATTERN:
                _, add_f, del_f, inner = av
                sub_ic = (ignorecase or bool(add_f & re.IGNORECASE)) and not bool(del_f & re.IGNORECASE)
                sub_dot = (dotall or bool(add_f & re.DOTALL)) and not bool(del_f & re.DOTALL)
                sub_asc = (ascii_only or bool(add_f & re.ASCII)) and not bool(del_f & re.ASCII)
                sub_null, sub_first, sub_all, active_quants_t, opt_mask, opt_streak = _analyze_seq(
                    inner,
                    inside_repeat=inside_repeat,
                    ignorecase=sub_ic,
                    dotall=sub_dot,
                    ascii_only=sub_asc,
                    incoming_quants=tuple(active_quants),
                    incoming_opt_mask=opt_mask,
                    incoming_opt_streak=opt_streak,
                )
                active_quants = list(active_quants_t)
                if seq_nullable:
                    first_mask |= sub_first
                if not sub_null:
                    seq_nullable = False
                all_mask |= sub_all
            elif _REGEX_ATOMIC_GROUP is not None and op == _REGEX_ATOMIC_GROUP:
                sub_null, sub_first, sub_all, _, _, _ = _analyze_seq(
                    av,
                    inside_repeat=inside_repeat,
                    ignorecase=ignorecase,
                    dotall=dotall,
                    ascii_only=ascii_only,
                )
                if seq_nullable:
                    first_mask |= sub_first
                if not sub_null:
                    seq_nullable = False
                    active_quants = [qm for qm in active_quants if (qm & sub_all) != 0]
                all_mask |= sub_all
            elif op == _re_parser.GROUPREF_EXISTS:
                branches = [av[1], *([av[2]] if av[2] is not None else [])]
                br_null = av[2] is None
                br_first = 0
                br_all = 0
                merged_q: list[int] = []
                max_opt_s, merged_opt_m = 0, 0
                for br in branches:
                    bn, bf, ba, bq, bom, bos = _analyze_seq(
                        br,
                        inside_repeat=inside_repeat,
                        ignorecase=ignorecase,
                        dotall=dotall,
                        ascii_only=ascii_only,
                        incoming_quants=tuple(active_quants),
                        incoming_opt_mask=opt_mask,
                        incoming_opt_streak=opt_streak,
                    )
                    br_null = br_null or bn
                    br_first |= bf
                    br_all |= ba
                    for qm in bq:
                        if qm not in merged_q:
                            merged_q.append(qm)
                    merged_opt_m |= bom
                    max_opt_s = max(max_opt_s, bos)
                if seq_nullable:
                    first_mask |= br_first
                if not br_null:
                    seq_nullable = False
                all_mask |= br_all
                active_quants = merged_q if not br_null else list(dict.fromkeys([*active_quants, *merged_q]))
                opt_mask, opt_streak = merged_opt_m, max_opt_s
            elif op == _re_parser.BRANCH:
                seen_branch_first = 0
                any_branch_null = False
                br_first = 0
                br_all = 0
                merged_q = []
                max_opt_s, merged_opt_m = 0, 0
                for br in av[1]:
                    bn, bf, ba, bq, bom, bos = _analyze_seq(
                        br,
                        inside_repeat=inside_repeat,
                        ignorecase=ignorecase,
                        dotall=dotall,
                        ascii_only=ascii_only,
                        incoming_quants=tuple(active_quants),
                        incoming_opt_mask=opt_mask,
                        incoming_opt_streak=opt_streak,
                    )
                    if inside_repeat:
                        if bn or bf == 0 or (seen_branch_first & bf) != 0:
                            raise SandboxSecurityError(overlap_msg)
                        seen_branch_first |= bf
                    any_branch_null = any_branch_null or bn
                    br_first |= bf
                    br_all |= ba
                    for qm in bq:
                        if qm not in merged_q:
                            merged_q.append(qm)
                    merged_opt_m |= bom
                    max_opt_s = max(max_opt_s, bos)
                if seq_nullable:
                    first_mask |= br_first
                if not any_branch_null:
                    seq_nullable = False
                all_mask |= br_all
                active_quants = merged_q if not any_branch_null else list(dict.fromkeys([*active_quants, *merged_q]))
                opt_mask, opt_streak = merged_opt_m, max_opt_s
            else:
                # GROUPREF or exotic op: treat conservatively as arbitrary non-empty/nullable token
                if op == _re_parser.GROUPREF:
                    has_groupref = True
                _consume_fixed_token(_REGEX_ALL_CHARS_MASK)
                seq_nullable = True

        return seq_nullable, first_mask, all_mask, tuple(active_quants), opt_mask, opt_streak

    _analyze_seq(
        parsed,
        inside_repeat=False,
        ignorecase=bool(eff_flags & re.IGNORECASE),
        dotall=bool(eff_flags & re.DOTALL),
        ascii_only=bool(eff_flags & re.ASCII),
    )
    if has_groupref and has_var_quant:
        raise SandboxSecurityError(
            "Potentially catastrophic regex pattern: backreference combined with variable quantifier is forbidden"
        )
    return re.compile(pattern, flags)


class _SandboxEvaluator:
    def __init__(
        self, *, ghidra_api: Mapping[str, Callable[..., Any]],
        triage_api: Mapping[str, Callable[..., Any]] | None, api_docs: Mapping[str, str] | None,
        parallel_workers: int, limits: SandboxLimits,
        extra_namespaces: Mapping[str, Mapping[str, Callable[..., Any]]] | None = None,
        program_id: str | None = None,
        is_worker: bool = False,
        baseline_rss: int = 0,
        rss_probe: Callable[[], int] | None = None,
        batch_cancel_callback: Callable[[int], None] | None = None,
        audit_step_callback: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> None:
        self.limits = limits
        self.parallel_workers = max(1, min(int(parallel_workers), int(limits.max_parallel_workers), 16))
        self._is_worker = bool(is_worker)
        self._baseline_rss = int(baseline_rss)
        self._rss_probe = rss_probe
        self._batch_cancel_callback = batch_cancel_callback
        self._audit_step_callback = audit_step_callback
        self._alloc_bytes_charged = 0
        self._rss_check_stride = min(8 * 1024 * 1024, max(1024 * 1024, int(limits.max_memory_bytes) // 4))
        self._alloc_next_rss_check = self._rss_check_stride
        self._batch_id_seq = 0
        self._max_str_chars = max(limits.max_output_chars * 4, limits.max_collection_items, 65_536)
        self._lock, self._thread_local = threading.Lock(), threading.local()
        self._source_lines: list[str] | None = None
        self._steps = self._log_chars = self._sub_error_count = 0
        self._truncated = False
        self._start_time = time.monotonic()
        self._deadline = self._start_time + limits.timeout_seconds
        self._cancel_event = threading.Event()
        self._used_parallel = False
        self._logs: list[str] = []
        self._sub_tool_counts: dict[str, int] = {}
        self._sub_tool_ms: dict[str, float] = {}
        self._sub_tool_max_ms: dict[str, float] = {}
        self._last_sub_tool: str | None = None
        self._sub_errors: list[dict[str, Any]] = []
        self._committed_writes: list[dict[str, Any]] = []
        self._committed_write_count = 0
        self._default_program_id: str | None = program_id.strip() if isinstance(program_id, str) and program_id.strip() else None
        self._program_list_fn: Callable[..., Any] | None = (
            ghidra_api.get("program_list") if callable(ghidra_api.get("program_list")) else None
        )
        self._ghidra_names = sorted(k for k in ghidra_api if not k.startswith("_"))
        self._triage_names = sorted(k for k in (triage_api or {}) if not k.startswith("_"))
        self._api_docs = dict(api_docs) if api_docs else {}
        ghidra_entries = {
            k: _ApiCallable(
                f"ghidra.{k}", fn, self,
                doc=self._api_docs.get(k) or self._api_docs.get(f"ghidra.{k}"), kwarg_aliases=_GHIDRA_KWARG_ALIASES,
            )
            for k, fn in ghidra_api.items() if not k.startswith("_")
        }
        self._ghidra_ns = _Namespace("ghidra", ghidra_entries, aliases=self._build_ghidra_aliases(ghidra_entries))
        self._triage_ns = _Namespace(
            "triage", {k: _ApiCallable(f"triage.{k}", fn, self) for k, fn in (triage_api or {}).items() if not k.startswith("_")}
        )
        self._extra_namespaces = {
            ns: _Namespace(ns, {
                k: _ApiCallable(f"{ns}.{k}", fn, self, doc=self._api_docs.get(f"{ns}.{k}"))
                for k, fn in api.items() if not k.startswith("_")
            })
            for ns, api in (extra_namespaces or {}).items()
        }
        self._safe_methods = self._build_safe_methods()
        self._safe_type_methods: dict[type, dict[str, Callable[..., Any]]] = {}
        self._importable_modules: dict[str, _Namespace] = {}
        bound_globals: dict[str, Any] = {}
        if self._default_program_id is not None:
            bound_globals = {
                "program_id": self._default_program_id,
                "pid": self._default_program_id,
                "PID": self._default_program_id,
            }
        self._builtins_scope = _Scope({**self._build_builtins(), **self._extra_namespaces, **bound_globals})

    def _decode_bytes_mapping(
        self, mapping: Mapping[str, Any], *, hex_err: str, payload_err: str,
        list_uses_str_limit: bool = False, strict_bytes_field: bool = False,
    ) -> bytes | None:
        if "hex" in mapping and isinstance(mapping["hex"], str):
            if len(mapping["hex"]) > _MAX_MEMORY_READ_BYTES * 2:
                raise SandboxError(hex_err)
            raw = bytes.fromhex(mapping["hex"])
            if len(raw) > _MAX_MEMORY_READ_BYTES:
                raise SandboxError(payload_err)
            return raw
        if "bytes" in mapping:
            bval = mapping["bytes"]
            if isinstance(bval, (bytes, bytearray)):
                if len(bval) > _MAX_MEMORY_READ_BYTES:
                    raise SandboxError(payload_err)
                return bytes(bval)
            if isinstance(bval, str):
                if len(bval) > _MAX_MEMORY_READ_BYTES * 2:
                    raise SandboxError(hex_err)
                return bytes.fromhex(bval)
            if isinstance(bval, (list, tuple)):
                if list_uses_str_limit:
                    items = self._bounded_materialize(bval)
                    self._check_str_size(len(items))
                    return bytes(items)
                if len(bval) > _MAX_MEMORY_READ_BYTES:
                    raise SandboxError(payload_err)
                return bytes(bval)
            if strict_bytes_field:
                raise SandboxError("memory_read() returned unsupported 'bytes' payload")
        return None

    def _build_ghidra_aliases(self, ghidra_entries: Mapping[str, _ApiCallable]) -> dict[str, Any]:
        aliases: dict[str, Any] = {
            a: ghidra_entries[t] for a, t in _GHIDRA_DIRECT_ALIASES if t in ghidra_entries and a not in ghidra_entries
        }
        if "memory_read" in ghidra_entries and ("memory_read_bytes" not in ghidra_entries or "memory_read_batch" not in ghidra_entries):
            mr_call = ghidra_entries["memory_read"]
            mr_acc, mr_var_kw = mr_call._accepted_params, False
            if mr_call._doc is None:
                try:
                    mr_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in inspect.signature(mr_call.fn).parameters.values())
                except (TypeError, ValueError):
                    pass

            def _mr_kw(resolve_fixups: bool, file_fallback: bool) -> dict[str, Any]:
                return {k: bool(v) for k, v in (("resolve_fixups", resolve_fixups), ("file_fallback", file_fallback)) if not mr_acc or mr_var_kw or k in mr_acc}

            def _decode_mr(res: Any, *, resolve_fixups: bool, caller: str) -> bytes:
                err = f"{caller} returned data exceeding {_MAX_MEMORY_READ_BYTES} bytes"
                if isinstance(res, (bytes, bytearray)):
                    raw = bytes(res)
                elif isinstance(res, Mapping):
                    if (decoded := self._decode_bytes_mapping(res, hex_err=err, payload_err=err, strict_bytes_field=True)) is None:
                        raise SandboxError("memory_read() did not return 'hex' or 'bytes' data")
                    raw = decoded
                    if resolve_fixups and isinstance(res.get("resolved_fixups"), list) and res["resolved_fixups"]:
                        order = "big" if res.get("big_endian") is True or res.get("byte_order") == "big" else "little"
                        buf, mutated = bytearray(raw), False
                        for fx in res["resolved_fixups"]:
                            if not isinstance(fx, Mapping):
                                continue
                            off, t_str = fx.get("offset"), fx.get("target")
                            if isinstance(off, int) and not isinstance(off, bool) and isinstance(t_str, str) and 0 <= off and off + 8 <= len(buf):
                                try:
                                    t_va = int(t_str, 16)
                                except ValueError:
                                    continue
                                if 0 <= t_va < (1 << 64):
                                    buf[off : off + 8], mutated = t_va.to_bytes(8, order), True
                        if mutated:
                            raw = bytes(buf)
                else:
                    raise SandboxError(f"memory_read() returned unsupported type '{type(res).__name__}'")
                if len(raw) > _MAX_MEMORY_READ_BYTES:
                    raise SandboxError(f"{caller} returned {len(raw)} bytes, exceeding maximum allowed ({_MAX_MEMORY_READ_BYTES})")
                return raw

            if "memory_read_bytes" not in ghidra_entries:
                def _ghidra_memory_read_bytes(
                    program_id: Any = None, address: str | int | None = None, length: int = 64,
                    resolve_fixups: bool = False, file_fallback: bool = True, **extra: Any,
                ) -> bytes:
                    if program_id is None:
                        if (default_pid := self.resolve_default_program_id()) is not None:
                            program_id = default_pid
                        else:
                            raise TypeError("memory_read_bytes() missing required argument: 'program_id'")
                    elif _looks_like_address_not_program_id(program_id):
                        if (default_pid := self.resolve_default_program_id()) is not None:
                            if address is not None and isinstance(address, int) and not isinstance(address, bool):
                                length = address
                            address, program_id = program_id, default_pid
                        elif isinstance(program_id, int) and not isinstance(program_id, bool):
                            value = hex(program_id)
                            expected = _BUILTIN_ALIAS_DOCS["ghidra.memory_read_bytes"]
                            raise ToolInputError(
                                f"ghidra.memory_read_bytes() first argument must be a 32-hex program_id, not an integer address ({value}). "
                                f"Pass program_id first or bind program_id=... in ghidra_exec. | Signature: {expected}"
                            )
                    if address is None:
                        address = next((extra.pop(k) for k in ("start_address", "target", "addr") if k in extra), None)
                    if address is None:
                        raise TypeError("memory_read_bytes() missing required argument: 'address'")
                    for k in ("size", "count", "num_bytes"):
                        if k in extra:
                            length = extra.pop(k)
                            break
                    if extra:
                        raise TypeError(f"memory_read_bytes() got an unexpected keyword argument '{next(iter(extra))}'")
                    if isinstance(address, int) and not isinstance(address, bool):
                        address = hex(address)
                    if not isinstance(length, int) or isinstance(length, bool):
                        raise TypeError("memory_read_bytes() length must be an int")
                    if not 1 <= length <= _MAX_MEMORY_READ_BYTES:
                        raise SandboxError(f"memory_read_bytes() length {length} outside allowed range (1..{_MAX_MEMORY_READ_BYTES})")
                    return _decode_mr(
                        mr_call(program_id, address, length, **_mr_kw(resolve_fixups, file_fallback)),
                        resolve_fixups=bool(resolve_fixups), caller="memory_read_bytes()",
                    )
                aliases["memory_read_bytes"] = _SafeBuiltin("ghidra.memory_read_bytes", _ghidra_memory_read_bytes)

            if "memory_read_batch" not in ghidra_entries:
                def _ghidra_memory_read_batch(
                    program_id: Any = None, items: Iterable[Any] | None = None, *,
                    resolve_fixups: bool = False, file_fallback: bool = True, ignore_errors: bool = False,
                ) -> list[bytes | None]:
                    if (
                        items is None
                        and program_id is not None
                        and not isinstance(program_id, (str, bytes, bytearray, Mapping))
                        and isinstance(program_id, Iterable)
                    ):
                        if (default_pid := self.resolve_default_program_id()) is not None:
                            items, program_id = program_id, default_pid
                    if program_id is None:
                        if (default_pid := self.resolve_default_program_id()) is not None:
                            program_id = default_pid
                        else:
                            raise TypeError("memory_read_batch() missing required argument: 'program_id'")
                    if isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(items, Iterable):
                        raise TypeError("memory_read_batch() items must be an iterable of (address, length) pairs")
                    slots: list[tuple[str, int]] = []
                    total_req = 0
                    for idx, item in enumerate(items):
                        if idx >= _MAX_MEMORY_BATCH_ITEMS:
                            raise SandboxError(f"memory_read_batch() item count exceeds maximum allowed ({_MAX_MEMORY_BATCH_ITEMS})")
                        if isinstance(item, (tuple, list)) and len(item) == 2:
                            addr, length = item
                        elif isinstance(item, Mapping):
                            addr = next((item[k] for k in ("address", "addr", "target") if k in item), None)
                            length = next((item[k] for k in ("length", "size", "count") if k in item), None)
                            if addr is None or length is None:
                                raise ValueError(f"memory_read_batch() item {idx} mapping must contain 'address' and 'length'")
                        else:
                            raise TypeError(f"memory_read_batch() item {idx} must be an (address, length) pair or dict")
                        if isinstance(addr, bool) or not isinstance(addr, (int, str)):
                            raise TypeError(f"memory_read_batch() item {idx} address must be str or int")
                        if isinstance(length, bool) or not isinstance(length, int):
                            raise TypeError(f"memory_read_batch() item {idx} length must be an int")
                        if not 1 <= length <= _MAX_MEMORY_READ_BYTES:
                            raise SandboxError(f"memory_read_batch() item {idx} length {length} outside allowed range (1..{_MAX_MEMORY_READ_BYTES})")
                        total_req += length
                        if total_req > _MAX_MEMORY_BATCH_TOTAL_BYTES:
                            raise SandboxError(
                                f"memory_read_batch() total requested bytes ({total_req}) exceeds maximum allowed ({_MAX_MEMORY_BATCH_TOTAL_BYTES})"
                            )
                        slots.append((hex(addr) if isinstance(addr, int) else addr, length))
                    if not slots:
                        return []
                    self.check_cancelled()
                    self.check_timeout()
                    self.mark_sub_tool_start("ghidra.memory_read_batch")
                    mr_kw = _mr_kw(resolve_fixups, file_fallback)
                    audit_kw = {"count": len(slots), "total_bytes": total_req, "resolve_fixups": bool(resolve_fixups), "file_fallback": bool(file_fallback)}
                    t0, wall_start, step_idx = time.monotonic(), time.time(), self.steps
                    out: list[bytes | None] = []
                    total_read, err_exc = 0, None
                    prev_suppress = getattr(self._thread_local, "suppress_rpc_audit", False)
                    if self._is_worker:
                        self._thread_local.suppress_rpc_audit = True
                    try:
                        for addr_str, length in slots:
                            self.check_cancelled()
                            self.check_timeout()
                            try:
                                chunk = _decode_mr(
                                    mr_call.fn(program_id, addr_str, length, **mr_kw),
                                    resolve_fixups=bool(resolve_fixups), caller="memory_read_batch()",
                                )
                            except SandboxError:
                                raise
                            except Exception:
                                if ignore_errors:
                                    out.append(None)
                                    continue
                                raise
                            total_read += len(chunk)
                            if total_read > _MAX_MEMORY_BATCH_TOTAL_BYTES:
                                raise SandboxError(
                                    f"memory_read_batch() total returned bytes ({total_read}) exceeds maximum allowed ({_MAX_MEMORY_BATCH_TOTAL_BYTES})"
                                )
                            out.append(chunk)
                    except BaseException as exc:
                        err_exc = exc
                        self.record_sub_error("ghidra.memory_read_batch", type(exc).__name__, str(exc))
                        raise
                    finally:
                        if self._is_worker:
                            self._thread_local.suppress_rpc_audit = prev_suppress
                        elapsed_ms = (time.monotonic() - t0) * 1000.0
                        self.record_api_call("ghidra.memory_read_batch", elapsed_ms)
                        ended_at = time.time()
                        if self._is_worker:
                            if self._audit_step_callback is not None:
                                self._audit_step_callback({
                                    "step_index": step_idx,
                                    "tool": "ghidra.memory_read_batch",
                                    "started_at": wall_start,
                                    "ended_at": ended_at,
                                    "elapsed_ms": elapsed_ms,
                                    "args": [program_id],
                                    "kwargs": audit_kw,
                                    "output": None if err_exc else {"count": len(out), "total_bytes": total_read},
                                    "status": "error" if err_exc else "ok",
                                    "error_type": type(err_exc).__name__ if err_exc else None,
                                    "error_message": str(err_exc) if err_exc else None,
                                })
                        else:
                            record_sandbox_step_audit(
                                step_index=step_idx, tool="ghidra.memory_read_batch",
                                started_at=wall_start, ended_at=ended_at, args=(program_id,), kwargs=audit_kw,
                                output=None if err_exc else {"count": len(out), "total_bytes": total_read},
                                status="error" if err_exc else "ok",
                                error_type=type(err_exc).__name__ if err_exc else None,
                                error_message=str(err_exc) if err_exc else None,
                            )
                    return out
                aliases["memory_read_batch"] = _SafeBuiltin("ghidra.memory_read_batch", _ghidra_memory_read_batch)

        def _resolve_route(routes: Mapping[str, Any], op: str, arg_name: str, key: Any, get_cands: Callable[[Any], tuple[str, ...]]) -> tuple[Any, str, _ApiCallable]:
            if (route := routes.get(key) if isinstance(key, str) else None) is None:
                sugg = difflib.get_close_matches(str(key).strip().lower(), sorted(routes), n=3, cutoff=0.45) if isinstance(key, str) else []
                hint = f" Did you mean: {', '.join(sugg)}?" if sugg else ""
                if not hint and isinstance(key, str) and op == "search" and key in _GHIDRA_INSPECT_ROUTES:
                    hint = f" Try ghidra.inspect(..., kind={key!r})."
                elif not hint and isinstance(key, str) and op == "inspect" and key in _GHIDRA_SEARCH_ROUTES:
                    hint = f" Try ghidra.search(..., kind={key!r})."
                raise SandboxError(f"Unknown ghidra.{op} {arg_name} '{key}'.{hint} Supported {arg_name}s: {', '.join(sorted(routes))}")
            for cand in get_cands(route):
                if cand in ghidra_entries:
                    return route, cand, ghidra_entries[cand]
            raise SandboxError(f"No backing tool available for ghidra.{op}({arg_name}='{key}')")

        def _prep_kw(extra: dict[str, Any], acc: frozenset[str], program_id: str, *, needs_pid: bool = True) -> dict[str, Any]:
            kw = dict(extra)
            _unpack_args_kw(kw, acc)
            if needs_pid and (not acc or "program_id" in acc):
                kw.setdefault("program_id", program_id)
            return kw

        if "search" not in ghidra_entries and any(c in ghidra_entries for cs, _, _ in _GHIDRA_SEARCH_ROUTES.values() for c in cs):
            def _ghidra_search(*args: Any, **kwargs: Any) -> Any:
                kw_in = dict(kwargs)
                has_pid_kw = "program_id" in kw_in
                has_kind_kw = "kind" in kw_in
                has_query_kw = "query" in kw_in
                program_id: Any = kw_in.pop("program_id", None)
                kind: Any = kw_in.pop("kind", None)
                query: Any = kw_in.pop("query", None)
                limit: Any = kw_in.pop("limit", None)
                offset: Any = kw_in.pop("offset", None)

                pos = list(args)
                if pos:
                    if has_kind_kw and not has_pid_kw:
                        if (
                            len(pos) == 1
                            and not has_query_kw
                            and (default_pid := self.resolve_default_program_id()) is not None
                            and pos[0] != default_pid
                            and not (isinstance(pos[0], str) and _PROGRAM_ID_32HEX_RE.fullmatch(pos[0].strip()))
                        ):
                            program_id, query = default_pid, pos[0]
                        else:
                            program_id = pos[0]
                            rem = pos[1:]
                            if rem:
                                if has_query_kw:
                                    raise TypeError("search() got multiple values for argument 'query'")
                                query = rem[0]
                                if len(rem) >= 2:
                                    if limit is not None:
                                        raise TypeError("search() got multiple values for argument 'limit'")
                                    limit = rem[1]
                                if len(rem) >= 3:
                                    if offset is not None:
                                        raise TypeError("search() got multiple values for argument 'offset'")
                                    offset = rem[2]
                                if len(rem) > 3:
                                    raise TypeError(f"search() takes at most 5 positional arguments ({len(pos)} given)")
                    elif has_kind_kw and has_pid_kw:
                        if has_query_kw:
                            raise TypeError("search() got multiple values for argument 'query'")
                        query = pos[0]
                        if len(pos) >= 2:
                            if limit is not None:
                                raise TypeError("search() got multiple values for argument 'limit'")
                            limit = pos[1]
                        if len(pos) >= 3:
                            if offset is not None:
                                raise TypeError("search() got multiple values for argument 'offset'")
                            offset = pos[2]
                        if len(pos) > 3:
                            raise TypeError("search() got too many positional arguments")
                    elif has_pid_kw:
                        if (
                            len(pos) >= 2
                            and isinstance(pos[1], str)
                            and pos[1] in _GHIDRA_SEARCH_ROUTES
                            and not (isinstance(pos[0], str) and pos[0] in _GHIDRA_SEARCH_ROUTES)
                        ):
                            if has_query_kw:
                                raise TypeError("search() got multiple values for argument 'query'")
                            kind, query, rem = pos[1], pos[0], pos[2:]
                        else:
                            kind = pos[0]
                            rem = pos[1:]
                            if rem:
                                if has_query_kw:
                                    raise TypeError("search() got multiple values for argument 'query'")
                                query, rem = rem[0], rem[1:]
                        if rem:
                            if limit is not None:
                                raise TypeError("search() got multiple values for argument 'limit'")
                            limit = rem[0]
                        if len(rem) >= 2:
                            if offset is not None:
                                raise TypeError("search() got multiple values for argument 'offset'")
                            offset = rem[1]
                        if len(rem) > 2:
                            raise TypeError("search() got too many positional arguments")
                    else:
                        if len(pos) > 5:
                            raise TypeError(f"search() takes at most 5 positional arguments ({len(pos)} given)")
                        program_id = pos[0]
                        if len(pos) >= 2:
                            kind = pos[1]
                        if len(pos) >= 3:
                            if has_query_kw:
                                raise TypeError("search() got multiple values for argument 'query'")
                            query = pos[2]
                        if len(pos) >= 4:
                            if limit is not None:
                                raise TypeError("search() got multiple values for argument 'limit'")
                            limit = pos[3]
                        if len(pos) >= 5:
                            if offset is not None:
                                raise TypeError("search() got multiple values for argument 'offset'")
                            offset = pos[4]

                if (
                    not has_kind_kw
                    and isinstance(query, str)
                    and query in _GHIDRA_SEARCH_ROUTES
                    and not (isinstance(kind, str) and kind in _GHIDRA_SEARCH_ROUTES)
                    and not (isinstance(program_id, str) and program_id in _GHIDRA_SEARCH_ROUTES)
                ):
                    kind, query = query, kind

                if (
                    isinstance(program_id, str)
                    and program_id in _GHIDRA_SEARCH_ROUTES
                    and (kind is None or not (isinstance(kind, str) and kind in _GHIDRA_SEARCH_ROUTES))
                    and (default_pid := self.resolve_default_program_id()) is not None
                ):
                    old_kind = kind
                    if isinstance(query, int) and not isinstance(query, bool) and limit is None:
                        limit, query = query, None
                    if old_kind is not None and query is None:
                        query = old_kind
                    kind, program_id = program_id, default_pid
                if program_id is None:
                    if (default_pid := self.resolve_default_program_id()) is not None:
                        program_id = default_pid
                    else:
                        raise TypeError("search() missing required argument: 'program_id'")
                (_, q_param, def_extra), tname, tcall = _resolve_route(_GHIDRA_SEARCH_ROUTES, "search", "kind", kind, lambda r: r[0])
                acc, var_kw = tcall._accepted_params, tcall._accepts_var_kw
                kw = _prep_kw(kw_in, acc, program_id)
                for k, v in def_extra.items():
                    if not acc or var_kw or k in acc or tname in {"imports_exports_list", "objc_classes"}:
                        kw.setdefault(k, v)
                if query is not None and q_param and (not acc or var_kw or q_param in acc) and q_param not in kw:
                    kw[q_param] = query
                if limit is not None:
                    if "max_results" in acc and "limit" not in acc:
                        kw.setdefault("max_results", limit)
                    elif not acc or var_kw or "limit" in acc:
                        kw.setdefault("limit", limit)
                if offset is not None and (not acc or var_kw or "offset" in acc):
                    kw.setdefault("offset", offset)
                if kind in {"constant", "constants"} and tname == "memory_search_immediate" and "include_literal_loads" in acc:
                    kw.setdefault("include_literal_loads", True)
                return tcall(**kw)
            aliases["search"] = _SafeBuiltin("ghidra.search", _ghidra_search)

        if "xrefs" not in ghidra_entries and any(t in ghidra_entries for t, _, _, _ in _GHIDRA_XREFS_ROUTES.values()):
            def _looks_like_addr(val: Any) -> bool:
                if isinstance(val, int) and not isinstance(val, bool):
                    return True
                if not isinstance(val, str) or not (s := val.strip()) or s in _GHIDRA_XREFS_ROUTES:
                    return False
                if s.lower().startswith("0x") and len(s) > 2:
                    return all(c in "0123456789abcdefABCDEF_" for c in s[2:])
                return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*:(?:0[xX])?[0-9a-fA-F]+", s) or (re.fullmatch(r"[0-9a-fA-F]{4,16}", s) and any(c.isdigit() for c in s)))

            def _ghidra_xrefs(
                program_id: Any = None, kind: Any = "references", target: Any = None,
                limit: int | None = None, depth: int | None = None, **extra: Any,
            ) -> Any:
                if (
                    ((isinstance(program_id, str) and program_id in _GHIDRA_XREFS_ROUTES) or _looks_like_addr(program_id))
                    and (default_pid := self.resolve_default_program_id()) is not None
                ):
                    old_pid, old_kind, old_target = program_id, kind, target
                    program_id, kind = default_pid, old_pid
                    if old_kind != "references" or old_target is not None:
                        if isinstance(old_target, int) and not isinstance(old_target, bool) and limit is None:
                            limit = old_target
                        target = old_kind
                if program_id is None:
                    if (default_pid := self.resolve_default_program_id()) is not None:
                        program_id = default_pid
                    else:
                        raise TypeError("xrefs() missing required argument: 'program_id'")
                if not (isinstance(kind, str) and kind in _GHIDRA_XREFS_ROUTES) and _looks_like_addr(kind):
                    addr_val = hex(kind) if isinstance(kind, int) else kind
                    if target is None:
                        kind, target = "references", addr_val
                    elif isinstance(target, str) and target in _GHIDRA_XREFS_ROUTES:
                        kind, target = target, addr_val
                    elif isinstance(target, int) and not isinstance(target, bool) and limit is None:
                        kind, target, limit = "references", addr_val, target
                (tname, t_param, has_lim, def_dir), _, tcall = _resolve_route(_GHIDRA_XREFS_ROUTES, "xrefs", "kind", kind, lambda r: (r[0],))
                acc = tcall._accepted_params
                kw = _prep_kw(extra, acc, program_id)
                if def_dir is not None:
                    kw.setdefault("direction", def_dir)
                if target is not None and t_param and t_param not in kw:
                    if tname == "imports_resolve" and isinstance(target, str):
                        if (stripped := target.strip()) and stripped not in {"*", "all"}:
                            kw["names"] = [stripped]
                    else:
                        kw[t_param] = target
                if limit is not None and has_lim and (not acc or tcall._accepts_var_kw or "limit" in acc):
                    kw.setdefault("limit", limit)
                if depth is not None and (not acc or tcall._accepts_var_kw or "depth" in acc):
                    kw.setdefault("depth", depth)
                return tcall(**kw)
            aliases["xrefs"] = _SafeBuiltin("ghidra.xrefs", _ghidra_xrefs)

        if "inspect" not in ghidra_entries and any(c in ghidra_entries for cs, _, _ in _GHIDRA_INSPECT_ROUTES.values() for c in cs):
            def _ghidra_inspect(program_id: Any = None, kind: Any = None, target: Any = None, **extra: Any) -> Any:
                if (
                    isinstance(program_id, str)
                    and program_id in _GHIDRA_INSPECT_ROUTES
                    and (kind is None or not (isinstance(kind, str) and kind in _GHIDRA_INSPECT_ROUTES))
                    and (default_pid := self.resolve_default_program_id()) is not None
                ):
                    if kind is not None and target is None:
                        target = kind
                    kind, program_id = program_id, default_pid
                if program_id is None and (default_pid := self.resolve_default_program_id()) is not None:
                    program_id = default_pid
                if kind == "binary":
                    if program_id is None:
                        raise TypeError("inspect(kind='binary') missing required argument: 'program_id'")
                    fmt = ""
                    if "program_info" in ghidra_entries:
                        try:
                            pinfo = ghidra_entries["program_info"](program_id)
                            if isinstance(pinfo, Mapping):
                                fmt = str(pinfo.get("executable_format") or pinfo.get("format") or "").lower()
                        except Exception:
                            fmt = ""
                    selected: tuple[str, str] | None = None
                    if "portable executable" in fmt or fmt == "pe":
                        selected = ("pe_info", "pe")
                    elif "elf" in fmt:
                        selected = ("elf_info", "elf")
                    elif "mach-o" in fmt or "macho" in fmt:
                        selected = ("macho_info", "macho")
                    if selected is not None and selected[0] in ghidra_entries:
                        tcall = ghidra_entries[selected[0]]
                        res = tcall(**_prep_kw(extra, tcall._accepted_params, program_id))
                        return {"format": selected[1], **res} if isinstance(res, dict) and "format" not in res else res
                    avail_fmt = [(tname, fkey) for tname, fkey in (("elf_info", "elf"), ("macho_info", "macho"), ("pe_info", "pe")) if tname in ghidra_entries]
                    if len(avail_fmt) == 1:
                        tname, fkey = avail_fmt[0]
                        tcall = ghidra_entries[tname]
                        res = tcall(**_prep_kw(extra, tcall._accepted_params, program_id))
                        return {"format": fkey, **res} if isinstance(res, dict) and "format" not in res else res
                    for tname, fkey in avail_fmt:
                        tcall = ghidra_entries[tname]
                        try:
                            res = tcall(**_prep_kw(extra, tcall._accepted_params, program_id))
                        except Exception:
                            continue
                        if not (isinstance(res, Mapping) and res.get("ok") is False):
                            return {"format": fkey, **res} if isinstance(res, dict) and "format" not in res else res
                    raise SandboxError("Unable to detect binary format for ghidra.inspect(kind='binary'); specify kind='elf', 'macho', or 'pe'.")
                if isinstance(kind, str) and kind in _GHIDRA_XREFS_ROUTES:
                    if program_id is None:
                        raise TypeError(f"inspect(kind={kind!r}) missing required argument: 'program_id'")
                    (tname, t_param, has_lim, def_dir), _, tcall = _resolve_route(_GHIDRA_XREFS_ROUTES, "inspect", "kind", kind, lambda r: (r[0],))
                    acc = tcall._accepted_params
                    kw = _prep_kw(extra, acc, program_id)
                    if def_dir is not None:
                        kw.setdefault("direction", def_dir)
                    if target is not None and t_param and t_param not in kw:
                        if tname == "imports_resolve" and isinstance(target, str):
                            if (stripped := target.strip()) and stripped not in {"*", "all"}:
                                kw["names"] = [stripped]
                        else:
                            kw[t_param] = target
                    if not has_lim:
                        kw.pop("limit", None)
                    return tcall(**kw)
                (_, t_param, needs_pid), _, tcall = _resolve_route(_GHIDRA_INSPECT_ROUTES, "inspect", "kind", kind, lambda r: r[0])
                if needs_pid and program_id is None:
                    raise TypeError(f"inspect(kind={kind!r}) missing required argument: 'program_id'")
                acc = tcall._accepted_params
                if kind == "call_sites" and t_param and acc and t_param not in acc and "target" in acc:
                    t_param = "target"
                kw = _prep_kw(extra, acc, program_id, needs_pid=needs_pid)
                if target is not None and t_param and t_param not in kw:
                    if kind in {"security_scan", "security"}:
                        kw["categories"] = [p.strip() for p in target.split(",") if p.strip()] if isinstance(target, str) else target
                    elif kind in {"demangle", "swift_demangle"} and isinstance(target, str):
                        kw["names"] = [target]
                    else:
                        kw[t_param] = target
                if kind == "memory" and "length" not in kw and "size" not in kw:
                    kw["length"] = 64
                return tcall(**kw)
            aliases["inspect"] = _SafeBuiltin("ghidra.inspect", _ghidra_inspect)

        if "edit" not in ghidra_entries and any(t in ghidra_entries for t in _GHIDRA_EDIT_ROUTES.values()):
            def _ghidra_edit(program_id: Any = None, action: Any = None, **extra: Any) -> Any:
                if (
                    isinstance(program_id, str)
                    and program_id in _GHIDRA_EDIT_ROUTES
                    and (action is None or not (isinstance(action, str) and action in _GHIDRA_EDIT_ROUTES))
                    and (default_pid := self.resolve_default_program_id()) is not None
                ):
                    action, program_id = program_id, default_pid
                if program_id is None:
                    if (default_pid := self.resolve_default_program_id()) is not None:
                        program_id = default_pid
                    else:
                        raise TypeError("edit() missing required argument: 'program_id'")
                _, _, tcall = _resolve_route(_GHIDRA_EDIT_ROUTES, "edit", "action", action, lambda r: (r,))
                acc = tcall._accepted_params
                kw = _prep_kw(extra, acc, program_id)
                if "target" in kw and "target" not in acc and (t_val := kw.pop("target")) is not None:
                    kw.setdefault("function_address" if "function_address" in acc and "address" not in acc else "address", t_val)
                if action == "comment_set":
                    if "text" not in kw and "comment" in kw:
                        kw["text"] = kw.pop("comment")
                    if kw.get("kind") is None:
                        kw["kind"] = "plate"
                return tcall(**kw)
            aliases["edit"] = _SafeBuiltin("ghidra.edit", _ghidra_edit)

        return aliases

    @property
    def steps(self) -> int:
        with self._lock:
            return self._steps
    @property
    def logs(self) -> list[str]:
        with self._lock:
            return list(self._logs)
    @property
    def truncated(self) -> bool:
        with self._lock:
            return self._truncated
    @property
    def last_sub_tool(self) -> str | None:
        with self._lock:
            return self._last_sub_tool
    @property
    def total_sub_calls(self) -> int:
        with self._lock:
            return sum(self._sub_tool_counts.values())
    def mark_sub_tool_start(self, name: str) -> None:
        with self._lock:
            self._last_sub_tool = name
    def record_api_call(self, name: str, elapsed_ms: float) -> None:
        ms = max(0.0, float(elapsed_ms))
        with self._lock:
            self._last_sub_tool = name
            self._sub_tool_counts[name] = self._sub_tool_counts.get(name, 0) + 1
            self._sub_tool_ms[name] = self._sub_tool_ms.get(name, 0.0) + ms
            if ms > self._sub_tool_max_ms.get(name, 0.0):
                self._sub_tool_max_ms[name] = ms
    def record_sub_error(self, tool: str, error_type: str, error_message: str) -> None:
        with self._lock:
            self._sub_error_count += 1
            if len(self._sub_errors) < 3:
                self._sub_errors.append({"tool": tool, "error_type": error_type, "error": str(error_message)[:300]})
    def sub_errors_summary(self) -> dict[str, Any] | None:
        with self._lock:
            return None if self._sub_error_count == 0 else {"count": self._sub_error_count, "samples": list(self._sub_errors)}
    def top_sub_tools(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            ranked = sorted(self._sub_tool_ms.items(), key=lambda x: x[1], reverse=True)[: max(1, int(limit))]
            return [{"tool": n, "count": self._sub_tool_counts.get(n, 0), "ms": round(ms, 2)} for n, ms in ranked]
    def resolve_default_program_id(self) -> str | None:
        if self._default_program_id is not None:
            return self._default_program_id
        if self._program_list_fn is None:
            return None
        try:
            raw = self._program_list_fn()
        except Exception:
            return None
        items = raw if isinstance(raw, list) else (
            raw.get("programs") or raw.get("items") or [] if isinstance(raw, Mapping) else []
        )
        if not isinstance(items, list):
            return None
        open_ids: list[str] = []
        for item in items:
            if not isinstance(item, Mapping):
                continue
            if item.get("open") is False or item.get("state") in {"closed", "restorable"}:
                continue
            pid = item.get("program_id")
            if isinstance(pid, str) and pid.strip():
                open_ids.append(pid.strip())
        return open_ids[0] if len(open_ids) == 1 else None

    def record_committed_write(self, tool: str, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> None:
        entry: dict[str, Any] = {"tool": tool}
        addr = kwargs.get("address") or kwargs.get("function_address") or kwargs.get("target")
        if addr is None and len(args) >= 2 and isinstance(args[1], (str, int)) and not isinstance(args[1], bool):
            addr = hex(args[1]) if isinstance(args[1], int) else args[1]
        if isinstance(addr, (str, int)) and not isinstance(addr, bool):
            addr_s = hex(addr) if isinstance(addr, int) else str(addr)
            if len(addr_s) <= 64 and "/" not in addr_s and "\\" not in addr_s:
                entry["address"] = addr_s
        name = kwargs.get("new_name") or kwargs.get("name")
        if isinstance(name, str) and name.strip() and len(name) <= 80 and "/" not in name and "\\" not in name:
            entry["name"] = name.strip()
        with self._lock:
            self._committed_write_count += 1
            if len(self._committed_writes) < 50:
                self._committed_writes.append(entry)

    def committed_writes_snapshot(self) -> tuple[list[dict[str, Any]], int]:
        with self._lock:
            return list(self._committed_writes), self._committed_write_count

    def check_cancelled(self) -> None:
        if cancels := getattr(self._thread_local, "parallel_cancel_events", None):
            for ev in cancels:
                if ev.is_set():
                    raise _ParallelCancelledError("parallel() batch cancelled after sibling task error")
        if self._cancel_event.is_set():
            if time.monotonic() > self._deadline:
                raise self._make_timeout_error()
            raise _ParallelCancelledError("sandbox execution cancelled")

    def _step(self) -> None:
        self.check_cancelled()
        with self._lock:
            self._steps += 1
            current = self._steps
        if current > self.limits.max_steps:
            raise SandboxError(f"Execution exceeded max_steps limit (steps={current}, max_steps={self.limits.max_steps}). {_MAX_STEPS_HINT}")
        if current % _TIMEOUT_CHECK_STRIDE == 0:
            self.check_timeout()

    def _timeout_message(self) -> str:
        with self._lock:
            steps = self._steps
            last_tool = self._last_sub_tool
            used_parallel = self._used_parallel
            total_sub_ms = sum(self._sub_tool_ms.values())
            slowest_tool: str | None = None
            slowest_total_ms = 0.0
            slowest_max_ms = 0.0
            slowest_count = 0
            if self._sub_tool_ms:
                slowest_tool, slowest_total_ms = max(self._sub_tool_ms.items(), key=lambda kv: kv[1])
                slowest_max_ms = self._sub_tool_max_ms.get(slowest_tool, slowest_total_ms)
                slowest_count = self._sub_tool_counts.get(slowest_tool, 0)

        prefix = (
            f"Execution exceeded timeout_seconds limit ({self.limits.timeout_seconds}s) "
            f"after {steps} steps{f' (last sub-tool: {last_tool})' if last_tool else ''}. "
        )
        budget_ms = self.limits.timeout_seconds * 1000.0
        sub_tool_dominated = bool(slowest_tool) and (
            steps <= 20 or total_sub_ms >= budget_ms * 0.5 or slowest_max_ms >= 1000.0
        )
        if sub_tool_dominated and slowest_tool:
            stats = f"calls={slowest_count}, max={slowest_max_ms:.0f}ms, total={slowest_total_ms:.0f}ms"
            if used_parallel:
                return (
                    prefix
                    + f"Hint: slowest sub-tool {slowest_tool!r} ({stats}) exceeded the time budget even with parallel(); "
                    + "narrow the scan range/query, combine filters into a single pass, reduce batch size, or increase timeout_seconds (up to 120s)."
                )
            return (
                prefix
                + f"Hint: {slowest_tool!r} ({stats}) exceeded the time budget; "
                + "increase timeout_seconds (up to 120s) or narrow query/filter parameters."
            )
        if steps <= 20:
            return prefix + f"Hint: {f'{last_tool!r}' if last_tool else 'a blocking sub-tool call'} exceeded the time budget; increase timeout_seconds (up to 120s) or narrow query/filter parameters."
        if used_parallel:
            return prefix + "Hint: script already used parallel(); reduce per-item work, narrow queries/ranges, or increase timeout_seconds (up to 120s)."
        return prefix + "Hint: prefer native search(kind='memory') or chunked parallel() instead of large single-script loops."

    def _make_timeout_error(self) -> SandboxTimeoutError:
        msg = self._timeout_message()
        committed, total = self.committed_writes_snapshot()
        if committed:
            ops_json = json.dumps(committed, ensure_ascii=False, separators=(",", ":"))
            extra = f" (total={total})" if total > len(committed) else ""
            msg += (
                f" WARNING: partial_side_effects=True retry_safe=False; "
                f"committed_operations={ops_json}{extra}. Do not blindly retry already-committed writes."
            )
            return SandboxTimeoutError(
                msg,
                committed_operations=committed,
                partial_side_effects=True,
                retry_safe=False,
            )
        return SandboxTimeoutError(msg)

    def check_timeout(self) -> None:
        if time.monotonic() > self._deadline:
            self._cancel_event.set()
            raise self._make_timeout_error()

    def _charge_memory(self, approx_bytes: int) -> None:
        if approx_bytes <= 0:
            return
        self._alloc_bytes_charged += approx_bytes
        if self._alloc_bytes_charged >= self._alloc_next_rss_check:
            self._alloc_next_rss_check = self._alloc_bytes_charged + self._rss_check_stride
            if self._rss_probe is not None:
                rss = self._rss_probe()
                if rss > 0 and (rss - self._baseline_rss) > self.limits.max_memory_bytes:
                    raise SandboxError(
                        f"Sandbox memory limit exceeded (rss_delta={rss - self._baseline_rss} bytes > max_memory_bytes={self.limits.max_memory_bytes})"
                    )

    def _check_collection_size(self, count: int) -> None:
        if count > self.limits.max_collection_items:
            raise SandboxError(f"Collection size {count} exceeds max_collection_items ({self.limits.max_collection_items})")
        self._charge_memory(count * 8)

    def _check_str_size(self, length: int) -> None:
        if length > self._max_str_chars:
            raise SandboxError(
                f"String length {length} exceeds maximum allowed ({self._max_str_chars}). "
                "Hint: for binary/hex buffers >64 KB, use ghidra.memory_read_bytes(program_id, addr, length) "
                "or bytes(ghidra.memory_read(...)) / bytes.fromhex(res['hex']) to work with raw bytes (up to 1 MiB)."
            )
        self._charge_memory(length)

    def _checked_str(self, val: Any) -> Any:
        self._check_str_size(len(val))
        return val

    def _check_bytes_size(self, length: int) -> None:
        if length > _MAX_MEMORY_READ_BYTES:
            raise SandboxError(f"Bytes length {length} exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES})")
        self._charge_memory(length)
    def _check_regex_input(self, text: Any, *, check_type: bool = False) -> None:
        if check_type and not isinstance(text, str):
            raise TypeError("regex method expects a string")
        if len(text) > _MAX_REGEX_INPUT_LEN:
            raise SandboxError(f"Regex input length {len(text)} exceeds maximum allowed ({_MAX_REGEX_INPUT_LEN})")

    def _check_nested_collection_size(self, obj: Any) -> None:
        total, stack = 0, [obj]
        while stack:
            if isinstance(item := stack.pop(), (list, tuple, set, dict)):
                total += len(item)
                self._check_collection_size(total)
                stack.extend(item.values() if isinstance(item, dict) else item)

    def _append_log(self, text: str) -> None:
        with self._lock:
            if (rem := self.limits.max_output_chars - self._log_chars) <= 0:
                self._truncated = True
                return
            if len(text) > rem:
                self._logs.append(text[:rem])
                self._log_chars, self._truncated = self.limits.max_output_chars, True
            else:
                self._logs.append(text)
                self._log_chars += len(text)

    def _json_safe_for_eval(self, obj: Any) -> Any:
        max_nodes = max(1_000, self.limits.max_collection_items * 4)
        max_bytes = max(65_536, self.limits.max_result_bytes * 16, self._max_str_chars * 4)
        return _to_json_safe(
            obj,
            max_nodes=max_nodes,
            max_bytes=max_bytes,
            deadline=self._deadline,
            on_timeout=self._make_timeout_error,
        )

    def _estimate_render_chars(
        self, obj: Any, *, for_repr: bool = False, limit: int | None = None
    ) -> int:
        budget = self._max_str_chars if limit is None else limit
        check_fn = self._check_str_size if limit is None else self._check_bytes_size
        total = 0
        stack: list[tuple[Any, int]] = [(obj, 0)]
        in_path: set[int] = set()
        steps = 0
        while stack:
            cur, depth = stack.pop()
            if depth == -1:
                in_path.discard(cur)
                continue
            steps += 1
            if (steps & 0xFF) == 0:
                self.check_cancelled()
                self.check_timeout()
            if cur is None or isinstance(cur, (bool, float)):
                total += 8
            elif isinstance(cur, int):
                total += max(2, (cur.bit_length() // 3) + 2)
            elif isinstance(cur, str):
                total += len(cur) + (2 if for_repr else 0)
            elif isinstance(cur, (bytes, bytearray, memoryview)):
                total += len(cur) * 4 + 3
            elif isinstance(cur, (list, tuple, set, frozenset, Mapping, collections.deque)):
                oid = id(cur)
                if oid in in_path or depth > 64:
                    total += 6
                else:
                    total += 2 + max(0, len(cur) - 1) * 2
                    if total > budget:
                        check_fn(total)
                    in_path.add(oid)
                    stack.append((oid, -1))
                    if isinstance(cur, Mapping):
                        for k, v in cur.items():
                            total += 2
                            stack.append((v, depth + 1))
                            stack.append((k, depth + 1))
                    else:
                        for item in cur:
                            stack.append((item, depth + 1))
            else:
                total += 32
            if total > budget:
                check_fn(total)
        return total

    def _safe_str(self, obj: Any = "") -> str:
        if isinstance(obj, str):
            self._check_str_size(len(obj))
            return obj
        self._estimate_render_chars(obj, for_repr=False)
        return self._checked_str(str(obj))

    def _safe_repr(self, obj: Any) -> str:
        self._estimate_render_chars(obj, for_repr=True)
        return self._checked_str(repr(obj))

    def _wrap_callable_step(self, fn: Any) -> Callable[..., Any] | None:
        if fn is None:
            return None
        if isinstance(fn, _SandboxFunction):
            return fn
        return lambda *a, **kw: (self._step(), fn(*a, **kw))[1]

    def _step_iter(self, iterable: Iterable[Any]) -> Iterator[Any]:
        self.check_cancelled()
        self.check_timeout()
        if isinstance(iterable, _SandboxGenerator):
            yield from iterable
            return
        for item in iterable:
            self._step()
            yield item

    def _check_container_graph(self, *objs: Any, budget: int | None = None) -> None:
        """Bound recursive traversal cost of nested/shared-reference containers before native C ops."""
        stack: list[Any] = [o for o in objs if isinstance(o, (list, tuple, set, frozenset, dict, collections.deque))]
        if not stack:
            return
        max_nodes = max(200_000, self.limits.max_collection_items * 4) if budget is None else budget
        visited = 0
        while stack:
            cur = stack.pop()
            visited += 1
            if visited > max_nodes:
                raise SandboxError(
                    f"Container comparison/hashing complexity exceeds safe budget ({max_nodes} nodes)"
                )
            if (visited & 0xFF) == 0:
                self.check_cancelled()
                self.check_timeout()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    visited += 1
                    if visited > max_nodes:
                        raise SandboxError(
                            f"Container comparison/hashing complexity exceeds safe budget ({max_nodes} nodes)"
                        )
                    if isinstance(k, (list, tuple, set, frozenset, dict, collections.deque)):
                        stack.append(k)
                    if isinstance(v, (list, tuple, set, frozenset, dict, collections.deque)):
                        stack.append(v)
            elif isinstance(cur, (list, tuple, set, frozenset, collections.deque)):
                for item in cur:
                    visited += 1
                    if visited > max_nodes:
                        raise SandboxError(
                            f"Container comparison/hashing complexity exceeds safe budget ({max_nodes} nodes)"
                        )
                    if isinstance(item, (list, tuple, set, frozenset, dict, collections.deque)):
                        stack.append(item)

    def _safe_contains(self, needle: Any, container: Any) -> bool:
        if isinstance(container, range):
            if isinstance(needle, int):
                return needle in container
            return any(needle == x for x in self._step_iter(container))
        if isinstance(container, _SandboxGenerator) or (
            isinstance(container, Iterator)
            and not isinstance(container, (list, tuple, set, frozenset, dict, str, bytes, bytearray, collections.deque))
        ):
            return any(needle == x for x in self._step_iter(container))
        self._check_container_graph(needle, container)
        return needle in container

    def _safe_percent_format(self, fmt: str | bytes | bytearray, args: Any) -> str | bytes | bytearray:
        is_bytes = isinstance(fmt, (bytes, bytearray))
        is_ba = isinstance(fmt, bytearray)
        raw_fmt: Any = bytes(fmt) if is_ba else fmt
        check_fn = self._check_bytes_size if is_bytes else self._check_str_size
        check_fn(len(raw_fmt))
        rx = _PRINTF_BYTES_SPEC_RE if is_bytes else _PRINTF_STR_SPEC_RE
        is_map = isinstance(args, Mapping) and not isinstance(args, (list, tuple, str, bytes, bytearray))
        is_tup = isinstance(args, tuple)
        seq_args: tuple[Any, ...] = args if is_tup else (args,)
        seq_idx = 0
        out_parts: list[Any] = []
        total_len = 0
        last_end = 0
        used_mapping = False

        def _next_seq() -> Any:
            nonlocal seq_idx
            if is_map and used_mapping:
                raise TypeError("format requires a mapping")
            if seq_idx >= len(seq_args):
                raise TypeError("not enough arguments for format string")
            val = seq_args[seq_idx]
            seq_idx += 1
            return val

        for m in rx.finditer(raw_fmt):
            start, end = m.span()
            if start > last_end:
                lit = raw_fmt[last_end:start]
                total_len += len(lit)
                check_fn(total_len)
                out_parts.append(lit)
            last_end = end
            full = m.group(0)
            if full in ("%%", b"%%"):
                piece: Any = b"%" if is_bytes else "%"
                total_len += 1
                check_fn(total_len)
                out_parts.append(piece)
                continue
            key_grp, _flags_grp, width_grp, prec_grp, conv_grp = m.groups()
            for num_grp in (width_grp, prec_grp):
                if num_grp is not None and num_grp not in ("*", b"*"):
                    num_val = int(num_grp)
                    if num_val > _MAX_FORMAT_WIDTH:
                        raise SandboxError(f"Format specifier width {num_val} exceeds limit ({_MAX_FORMAT_WIDTH})")
            if key_grp is not None:
                if not isinstance(args, Mapping):
                    raise TypeError("format requires a mapping")
                if width_grp in ("*", b"*") or prec_grp in ("*", b"*"):
                    raise TypeError("* wants int")
                used_mapping = True
                k_inner = key_grp[1:-1]
                k_lookup = k_inner.decode("latin-1") if is_bytes else k_inner
                val = args[k_lookup]
                if not is_bytes and conv_grp in ("s", "r", "a"):
                    self._estimate_render_chars(val, for_repr=(conv_grp != "s"))
                elif is_bytes and conv_grp in (b"r", b"a"):
                    self._estimate_render_chars(val, for_repr=True, limit=_MAX_MEMORY_READ_BYTES)
                piece = full % {k_lookup: val} if not is_bytes else full % {k_inner: val}
            else:
                consumed: list[Any] = []
                if width_grp in ("*", b"*"):
                    w_val = _next_seq()
                    if not isinstance(w_val, int) or isinstance(w_val, bool):
                        raise TypeError("* wants int")
                    if abs(w_val) > _MAX_FORMAT_WIDTH:
                        raise SandboxError(f"Format specifier width {w_val} exceeds limit ({_MAX_FORMAT_WIDTH})")
                    consumed.append(w_val)
                if prec_grp in ("*", b"*"):
                    p_val = _next_seq()
                    if not isinstance(p_val, int) or isinstance(p_val, bool):
                        raise TypeError("* wants int")
                    if p_val > _MAX_FORMAT_WIDTH:
                        raise SandboxError(f"Format specifier precision {p_val} exceeds limit ({_MAX_FORMAT_WIDTH})")
                    consumed.append(p_val)
                val = _next_seq()
                if not is_bytes and conv_grp in ("s", "r", "a"):
                    self._estimate_render_chars(val, for_repr=(conv_grp != "s"))
                elif is_bytes and conv_grp in (b"r", b"a"):
                    self._estimate_render_chars(val, for_repr=True, limit=_MAX_MEMORY_READ_BYTES)
                consumed.append(val)
                piece = full % tuple(consumed)
            total_len += len(piece)
            check_fn(total_len)
            out_parts.append(piece)

        if last_end < len(raw_fmt):
            tail = raw_fmt[last_end:]
            if (b"%" if is_bytes else "%") in tail:
                # Let Python raise the exact ValueError/TypeError on malformed trailing '%'
                _ = raw_fmt[:last_end] + tail
                return raw_fmt % args
            total_len += len(tail)
            check_fn(total_len)
            out_parts.append(tail)

        if not used_mapping and not is_map and seq_idx < len(seq_args):
            raise TypeError("not all arguments converted during string formatting")

        if is_bytes:
            joined_b = b"".join(out_parts)
            return bytearray(joined_b) if is_ba else joined_b
        return "".join(out_parts)

    def _bounded_materialize(self, iterable: Iterable[Any]) -> list[Any]:
        if isinstance(iterable, range):
            self._check_collection_size(_range_len(iterable))
        elif isinstance(iterable, (list, tuple, set, frozenset, dict, collections.deque)):
            self._check_collection_size(len(iterable))
        items, limit = [], self.limits.max_collection_items
        is_sb_gen = isinstance(iterable, _SandboxGenerator)
        for idx, item in enumerate(iterable):
            if not is_sb_gen and (idx & 0xFF) == 0:
                self.check_cancelled()
                self.check_timeout()
            if len(items) >= limit:
                raise SandboxError(f"Collection size exceeds max_collection_items ({limit})")
            items.append(item)
        return items

    def _populate_mapping(self, target: Any, method_name: str, args: tuple[Any, ...], kwargs: dict[str, Any], *, label: str) -> None:
        if len(args) > 1:
            raise TypeError(f"{label} expected at most 1 argument, got {len(args)}")
        mutator = getattr(target, method_name)
        if args:
            data = args[0] if isinstance(args[0], Mapping) else self._bounded_materialize(args[0])
            self._check_collection_size(len(target) + len(data))
            self._check_container_graph(data)
            mutator(data)
        if kwargs:
            self._check_collection_size(len(target) + len(kwargs))
            mutator(kwargs)

    def _compile_re_call(self, label: str, pattern: Any, text: Any, flags: int = 0) -> re.Pattern[str]:
        if not isinstance(pattern, str) or not isinstance(text, str):
            raise TypeError(f"{label}() expects string pattern and string")
        self.check_timeout()
        self._check_regex_input(text)
        return _compile_safe_regex(pattern, flags)

    def _run_re_match(
        self, attr: str, compiled: re.Pattern[str], text: Any, pos: int = 0, endpos: int | None = None, *, check_type: bool = False
    ) -> _SafeMatch | None:
        self.check_timeout()
        self._check_regex_input(text, check_type=check_type)
        op = getattr(compiled, attr)
        m = op(text, pos) if endpos is None else op(text, pos, endpos)
        self.check_timeout()
        return _SafeMatch(m) if m is not None else None

    def _run_re_findall(self, compiled: re.Pattern[str], text: Any, pos: int = 0, endpos: int | None = None, *, check_type: bool = False) -> list[Any]:
        self.check_timeout()
        self._check_regex_input(text, check_type=check_type)
        matches = compiled.findall(text, pos) if endpos is None else compiled.findall(text, pos, endpos)
        self.check_timeout()
        self._check_collection_size(len(matches))
        return matches

    def _run_re_finditer(self, compiled: re.Pattern[str], text: Any, *, check_type: bool = False) -> _SandboxGenerator:
        self.check_timeout()
        self._check_regex_input(text, check_type=check_type)
        return _SandboxGenerator((self.check_timeout(), _SafeMatch(m))[1] for m in compiled.finditer(text))

    def _run_re_split(self, compiled: re.Pattern[str], text: Any, maxsplit: int = 0, *, check_type: bool = False) -> list[str]:
        self.check_timeout()
        self._check_regex_input(text, check_type=check_type)
        parts = compiled.split(text, maxsplit=maxsplit)
        self.check_timeout()
        self._check_collection_size(len(parts))
        return parts

    def _run_re_sub(
        self, compiled: re.Pattern[str], repl: Any, text: Any, count: int = 0, *, label: str = "sub", check_type: bool = False
    ) -> str:
        if not isinstance(repl, str):
            raise TypeError(f"{label}() replacement must be a string")
        if not isinstance(count, int):
            raise TypeError(f"{label}() count must be an int")
        self.check_timeout()
        self._check_regex_input(text, check_type=check_type)
        self._check_str_size(len(repl))
        if count < 0:
            self._check_str_size(len(text))
            self.check_timeout()
            return text
        chunks, total_len, last_end, reps, has_bs = [], 0, 0, 0, "\\" in repl
        for match in compiled.finditer(text):
            self.check_timeout()
            start, end = match.span()
            if start > last_end:
                total_len += start - last_end
                self._check_str_size(total_len)
                chunks.append(text[last_end:start])
            rep = match.expand(repl) if has_bs else repl
            total_len += len(rep)
            self._check_str_size(total_len)
            chunks.append(rep)
            last_end, reps = end, reps + 1
            if count > 0 and reps >= count:
                break
        if last_end < len(text):
            self._check_str_size(total_len + len(text) - last_end)
            chunks.append(text[last_end:])
        self.check_timeout()
        return "".join(chunks)

    def _build_safe_methods(self) -> dict[type, dict[str, Callable[..., Any]]]:
        def _bounded_replace(expected_types: type | tuple[type, ...], check_fn: Callable[[int], None]) -> Callable[..., Any]:
            def _fn(obj: Any, old: Any, new: Any, count: int = -1) -> Any:
                if not isinstance(old, expected_types) or not isinstance(new, expected_types):
                    raise TypeError("replace() arguments must match target sequence type")
                if isinstance(count, bool) or not isinstance(count, int):
                    raise TypeError("replace() count must be an integer")
                check_fn(len(obj))
                check_fn(len(new))
                if count == 0:
                    return obj.replace(old, new, 0)
                occurrences = (len(obj) + 1) if len(old) == 0 else obj.count(old)
                if count > 0:
                    occurrences = min(occurrences, count)
                projected = len(obj) + occurrences * (len(new) - len(old))
                if projected > len(obj):
                    check_fn(projected)
                self.check_timeout()
                res = obj.replace(old, new, count)
                check_fn(len(res))
                return res
            return _fn
        def _bounded_join(item_types: type | tuple[type, ...], check_fn: Callable[[int], None]) -> Callable[..., Any]:
            def _fn(sep: Any, iterable: Iterable[Any]) -> Any:
                check_fn(len(sep))
                parts: list[Any] = []
                total_len = 0
                limit = self.limits.max_collection_items
                is_sb_gen = isinstance(iterable, _SandboxGenerator)
                if isinstance(iterable, range):
                    self._check_collection_size(_range_len(iterable))
                elif isinstance(iterable, (list, tuple, set, frozenset, dict, collections.deque)):
                    self._check_collection_size(len(iterable))
                for idx, part in enumerate(iterable):
                    if not is_sb_gen and (idx & 0xFF) == 0:
                        self.check_cancelled()
                        self.check_timeout()
                    if len(parts) >= limit:
                        raise SandboxError(f"Collection size exceeds max_collection_items ({limit})")
                    if not isinstance(part, item_types):
                        raise TypeError(f"sequence item {idx}: expected {item_types}, {type(part).__name__} found")
                    total_len += len(part) + (len(sep) if parts else 0)
                    check_fn(total_len)
                    parts.append(part)
                return sep.join(parts)
            return _fn
        def _str_expandtabs(s: str, tabsize: int = 8) -> str:
            if isinstance(tabsize, bool) or not isinstance(tabsize, int):
                raise TypeError("expandtabs() tabsize must be an integer")
            if tabsize > 0 and (tabs := s.count("\t")):
                self._check_str_size(len(s) - tabs + tabs * tabsize)
            return self._checked_str(s.expandtabs(tabsize))
        def _codec_op(op: str) -> Callable[..., Any]:
            def _fn(obj: Any, encoding: str = "utf-8", errors: str = "strict") -> Any:
                enc = _check_text_codec(encoding, errors, op)
                self._check_str_size(len(obj))
                return self._checked_str(getattr(obj, op)(enc, errors=errors))
            return _fn
        def _seq_mutators(check_fn: Callable[[int], None], *, raw_bytes: bool = False) -> dict[str, Callable[..., Any]]:
            def _extend(seq: Any, it: Iterable[Any]) -> None:
                extra = it if raw_bytes and isinstance(it, (bytes, bytearray)) else self._bounded_materialize(it)
                check_fn(len(seq) + len(extra))
                seq.extend(extra)
            return {
                "append": lambda seq, item: (check_fn(len(seq) + 1), seq.append(item))[1],
                "insert": lambda seq, idx, item: (check_fn(len(seq) + 1), seq.insert(idx, item))[1],
                "extend": _extend,
            }
        def _set_update(s: set[Any], *others: Iterable[Any]) -> None:
            for other in others:
                items = self._bounded_materialize(other)
                self._check_collection_size(len(s) + len(items))
                self._check_container_graph(items)
                s.update(items)
        def _set_union(s: set[Any], *others: Iterable[Any]) -> set[Any]:
            res = set(s)
            _set_update(res, *others)
            return res
        def _hash_update(h: _SafeHash, data: Any) -> None:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("hash update() expects bytes or bytearray")
            if (new_total := h._bytes_fed + len(data)) > h._max_bytes:
                raise SandboxError(f"Hash input size {new_total} exceeds maximum allowed ({h._max_bytes} bytes)")
            self.check_timeout()
            h._hasher.update(data)
            h._bytes_fed = new_total
        def _int_to_bytes(n: int, length: int = 1, byteorder: str = "big", *, signed: bool = False) -> bytes:
            if not isinstance(length, int) or isinstance(length, bool):
                raise TypeError("to_bytes() length must be an int")
            if not 0 <= length <= 32:
                raise SandboxError(f"int.to_bytes() length {length} exceeds maximum allowed (32)")
            if byteorder not in ("big", "little"):
                raise ValueError("byteorder must be either 'little' or 'big'")
            return n.to_bytes(length, byteorder, signed=bool(signed))
        def _dq_append(attr: str) -> Callable[[collections.deque[Any], Any], None]:
            return lambda dq, item: (self._check_collection_size(len(dq) + 1) if dq.maxlen is None or len(dq) < dq.maxlen else None, getattr(dq, attr)(item))[1]
        def _dq_extend(attr: str) -> Callable[[collections.deque[Any], Iterable[Any]], None]:
            def _fn(dq: collections.deque[Any], it: Iterable[Any]) -> None:
                extra = self._bounded_materialize(it)
                if dq.maxlen is None:
                    self._check_collection_size(len(dq) + len(extra))
                getattr(dq, attr)(extra)
            return _fn
        dict_methods: dict[str, Callable[..., Any]] = {
            **_direct_methods(dict, ("items", "keys", "values", "clear", "copy")),
            "get": lambda d, k, default=None: (self._check_container_graph(k), d.get(k, default))[1],
            "pop": lambda d, k, *a: (self._check_container_graph(k), d.pop(k, *a))[1],
            "setdefault": lambda d, k, default=None: (
                self._check_container_graph(k),
                self._check_collection_size(len(d) + 1) if k not in d else None,
                d.setdefault(k, default),
            )[2],
            "update": lambda d, *a, **kw: self._populate_mapping(d, "update", a, kw, label="update"),
        }
        bytes_shared = (
            "find", "rfind", "index", "rindex", "count", "startswith", "endswith", "split",
            "rsplit", "strip", "lstrip", "rstrip", "lower", "upper", "removeprefix", "removesuffix",
        )
        bytes_common = {
            "hex": lambda b, *a: (self._check_str_size(len(b) * 2), self._checked_str(b.hex(*a)))[1],
            "decode": _codec_op("decode"),
            "replace": _bounded_replace((bytes, bytearray, memoryview), self._check_bytes_size),
            "join": _bounded_join((bytes, bytearray, memoryview), self._check_bytes_size),
        }
        def _pad_str(method: Callable[..., str]) -> Callable[..., str]:
            def _fn(s: str, width: Any, *args: Any) -> str:
                if isinstance(width, bool) or not isinstance(width, int):
                    raise TypeError("pad width must be an integer")
                self._check_str_size(max(len(s), width))
                return self._checked_str(method(s, width, *args))
            return _fn
        def _set_iter_op(method: Callable[..., Any]) -> Callable[..., Any]:
            def _fn(s: set[Any], *others: Iterable[Any]) -> Any:
                safe_others = tuple(
                    o if isinstance(o, (set, frozenset, dict)) else self._bounded_materialize(o)
                    for o in others
                )
                self._check_container_graph(s, *safe_others)
                return method(s, *safe_others)
            return _fn
        return {
            str: {
                **_direct_methods(str, (
                    "lower", "upper", "title", "capitalize", "casefold", "swapcase", "strip", "lstrip", "rstrip",
                    "split", "rsplit", "splitlines", "partition", "rpartition", "startswith", "endswith",
                    "find", "rfind", "index", "rindex", "count", "isalpha", "isalnum", "isdigit", "isnumeric",
                    "isdecimal", "isspace", "islower", "isupper", "istitle", "isascii", "isprintable",
                    "isidentifier", "removeprefix", "removesuffix",
                )),
                "replace": _bounded_replace(str, self._check_str_size), "join": _bounded_join(str, self._check_str_size),
                "expandtabs": _str_expandtabs, "encode": _codec_op("encode"),
                **{p: _pad_str(getattr(str, p)) for p in ("zfill", "center", "ljust", "rjust")},
            },
            list: {
                **_direct_methods(list, ("pop", "clear", "reverse", "copy")),
                "remove": lambda lst, x: (self._check_container_graph(lst, x), lst.remove(x))[1],
                "index": lambda lst, x, *a: (self._check_container_graph(lst, x), lst.index(x, *a))[1],
                "count": lambda lst, x: (self._check_container_graph(lst, x), lst.count(x))[1],
                **_seq_mutators(self._check_collection_size),
                "sort": lambda lst, *, key=None, reverse=False: (
                    _require_callable(key, "sort key", allow_none=True),
                    self._check_container_graph(lst),
                    self.check_timeout(),
                    lst.sort(key=self._wrap_callable_step(key), reverse=reverse),
                    self.check_timeout(),
                )[3],
            },
            dict: dict_methods,
            collections.Counter: {
                **dict_methods, **_direct_methods(collections.Counter, ("most_common", "total")),
                "elements": lambda c: self._bounded_materialize(c.elements()),
                "update": lambda c, *a, **kw: self._populate_mapping(c, "update", a, kw, label="update"),
                "subtract": lambda c, *a, **kw: self._populate_mapping(c, "subtract", a, kw, label="subtract"),
            },
            collections.defaultdict: dict_methods,
            collections.OrderedDict: {**dict_methods, **_direct_methods(collections.OrderedDict, ("move_to_end", "popitem"))},
            collections.deque: {
                **_direct_methods(collections.deque, ("pop", "popleft", "rotate", "reverse", "clear", "copy")),
                "count": lambda d, x: (self._check_container_graph(d, x), d.count(x))[1],
                "index": lambda d, x, *a: (self._check_container_graph(d, x), d.index(x, *a))[1],
                "remove": lambda d, x: (self._check_container_graph(d, x), d.remove(x))[1],
                "append": _dq_append("append"), "appendleft": _dq_append("appendleft"),
                "extend": _dq_extend("extend"), "extendleft": _dq_extend("extendleft"),
            },
            _SafeMatch: {n: (lambda m, *a, _n=n: getattr(m._match, _n)(*a)) for n in ("group", "groups", "groupdict", "span", "start", "end")},
            _SafeRegex: {
                **{n: (lambda rx, text, pos=0, endpos=None, _n=n: self._run_re_match(_n, rx._pattern, text, pos, endpos, check_type=True)) for n in ("search", "match", "fullmatch")},
                "findall": lambda rx, text, pos=0, endpos=None: self._run_re_findall(rx._pattern, text, pos, endpos, check_type=True),
                "finditer": lambda rx, text: self._run_re_finditer(rx._pattern, text, check_type=True),
                "sub": lambda rx, repl, text, count=0: self._run_re_sub(rx._pattern, repl, text, count, check_type=True),
                "split": lambda rx, text, maxsplit=0: self._run_re_split(rx._pattern, text, maxsplit, check_type=True),
            },
            _SafeHash: {
                "update": _hash_update,
                "digest": lambda h: (self.check_timeout(), h._hasher.digest())[1],
                "hexdigest": lambda h: (self.check_timeout(), h._hasher.hexdigest())[1],
                "copy": lambda h: _SafeHash(h._hasher.copy(), h._name, self, h._bytes_fed, h._max_bytes),
            },
            set: {
                **_direct_methods(set, ("pop", "clear", "copy")),
                "remove": lambda s, x: (self._check_container_graph(x), s.remove(x))[1],
                "discard": lambda s, x: (self._check_container_graph(x), s.discard(x))[1],
                **{n: _set_iter_op(getattr(set, n)) for n in ("intersection", "difference", "symmetric_difference", "issubset", "issuperset", "isdisjoint")},
                "add": lambda s, x: (self._check_container_graph(x), self._check_collection_size(len(s) + 1) if x not in s else None, s.add(x))[2],
                "update": _set_update,
                "union": _set_union,
            },
            tuple: {
                "count": lambda t, x: (self._check_container_graph(t, x), t.count(x))[1],
                "index": lambda t, x, *a: (self._check_container_graph(t, x), t.index(x, *a))[1],
            },
            bytes: {**_direct_methods(bytes, bytes_shared), **bytes_common},
            bytearray: {
                **_direct_methods(bytearray, (*bytes_shared, "pop", "remove", "clear", "reverse", "copy")),
                **_seq_mutators(self._check_bytes_size, raw_bytes=True), **bytes_common,
            },
            int: {"to_bytes": _int_to_bytes},
        }

    def _build_builtins(self) -> dict[str, Any]:
        def _safe_print(*args: Any, sep: str = " ") -> None:
            if not isinstance(sep, str):
                raise TypeError("sep must be a str")
            self._append_log(sep.join(self._safe_str(a) for a in args))

        def _safe_help(name: Any = None) -> list[str] | str:
            if name is None:
                names = (
                    [f"ghidra.{k}" for k in self._ghidra_ns._public_names()]
                    + [f"triage.{k}" for k in self._triage_names]
                    + [f"{ns}.{k}" for ns, api in self._extra_namespaces.items() for k in api._entries]
                    + ["parallel"]
                )
                return [*sorted(names), *_SANDBOX_COOKBOOK_LINES]
            if isinstance(name, _Namespace):
                return [f"{name._ns_name}.{k}" for k in name._public_names()]
            if isinstance(name, _ApiCallable):
                if name.name in self._api_docs:
                    return self._api_docs[name.name]
                if name.name.startswith("ghidra.") and (short := name.name.split(".", 1)[-1]) in self._api_docs:
                    return self._api_docs[short]
                return name.doc_summary()
            if isinstance(name, (_SafeBuiltin, str)):
                lookup = name.name if isinstance(name, _SafeBuiltin) else name
            else:
                raise TypeError("help() expects a string, namespace, API callable, or None")
            if lookup in self._extra_namespaces:
                ns = self._extra_namespaces[lookup]
                return [f"{ns._ns_name}.{k}" for k in ns._public_names()]
            if lookup == "parallel":
                return "parallel(fn, items, max_workers=8, ignore_errors=False) — concurrently apply sandbox callable fn to items.\n" + "\n".join(_SANDBOX_COOKBOOK_LINES)
            if lookup == "cookbook":
                return "\n".join(_SANDBOX_COOKBOOK_LINES)
            cands = [lookup, lookup.split(".", 1)[1]] if lookup.startswith(("ghidra.", "triage.")) else [lookup, f"ghidra.{lookup}", f"triage.{lookup}"]
            for key in cands:
                if (doc := self._api_docs.get(key) or _BUILTIN_ALIAS_DOCS.get(key)) is not None:
                    return doc
            return f"No documentation found for '{lookup}'. Call help() to list available APIs."

        def _safe_dir(obj: Any = None) -> list[str]:
            if obj is None:
                return sorted(k for k in self._builtins_scope.values if not k.startswith("_"))
            if isinstance(obj, _Namespace):
                return obj._public_names()
            if isinstance(obj, dict):
                return sorted(k for k in obj if isinstance(k, str) and not k.startswith("_"))
            if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
                return sorted(k for k in (set(self._safe_methods.get(obj.type_obj, ())) | set(self._safe_type_methods.get(obj.type_obj, ()))) if not k.startswith("_"))
            if isinstance(obj, _SafeHash):
                return sorted(k for k in (set(self._safe_methods.get(_SafeHash, ())) | {"name", "digest_size", "block_size"}) if not k.startswith("_"))
            return sorted(k for k in self._safe_methods.get(type(obj), ()) if not k.startswith("_"))

        def _safe_parallel(fn: Any, items: Iterable[Any], max_workers: int = 8, ignore_errors: bool = False) -> list[Any]:
            _require_callable(fn, "parallel() fn")
            item_list = self._bounded_materialize(items)
            if not item_list:
                return []
            with self._lock:
                self._used_parallel = True
                self._batch_id_seq += 1
                batch_id = self._batch_id_seq
            workers = max(
                1,
                min(
                    int(max_workers),
                    self.parallel_workers,
                    int(self.limits.max_parallel_workers),
                    16,
                    _SANDBOX_POOL_MAX_WORKERS,
                    len(item_list),
                ),
            )
            results: list[Any] = [None] * len(item_list)
            cancel_event = threading.Event()
            trigger_exc: list[BaseException] = []

            def _notify_batch_cancel() -> None:
                cancel_event.set()
                if self._batch_cancel_callback is not None:
                    self._batch_cancel_callback(batch_id)

            def _run_one(item: Any) -> Any:
                if cancel_event.is_set() or self._cancel_event.is_set():
                    raise _ParallelCancelledError("parallel() batch cancelled after sibling task error")
                self.check_cancelled()
                self.check_timeout()
                prev = getattr(self._thread_local, "in_parallel_worker", False)
                prev_cancels = getattr(self._thread_local, "parallel_cancel_events", ())
                prev_batches = getattr(self._thread_local, "parallel_batch_ids", ())
                self._thread_local.in_parallel_worker = True
                self._thread_local.parallel_cancel_events = (*prev_cancels, cancel_event)
                self._thread_local.parallel_batch_ids = (*prev_batches, batch_id)
                prev_ctx_events = _SANDBOX_CANCEL_EVENTS.get()
                ctx_tok = _SANDBOX_CANCEL_EVENTS.set((*prev_ctx_events, cancel_event))
                try:
                    self._step()
                    return fn(item)
                except _ParallelCancelledError:
                    raise
                except SandboxError as exc:
                    with self._lock:
                        if not trigger_exc:
                            trigger_exc.append(exc)
                    _notify_batch_cancel()
                    raise
                except Exception as exc:
                    if ignore_errors:
                        return {"__error__": True, "error": str(exc), "error_type": type(exc).__name__}
                    with self._lock:
                        if not trigger_exc:
                            trigger_exc.append(exc)
                    _notify_batch_cancel()
                    raise
                finally:
                    _SANDBOX_CANCEL_EVENTS.reset(ctx_tok)
                    self._thread_local.in_parallel_worker = prev
                    self._thread_local.parallel_cancel_events = prev_cancels
                    self._thread_local.parallel_batch_ids = prev_batches

            if workers == 1 or getattr(self._thread_local, "in_parallel_worker", False):
                return [_run_one(item) for item in item_list]
            self.check_timeout()
            local_pool: ThreadPoolExecutor | None = (
                ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ghidra-sandbox-w")
                if self._is_worker
                else None
            )
            pool = local_pool if local_pool is not None else _get_sandbox_pool()
            in_flight: dict[Any, int] = {}
            next_idx, total = 0, len(item_list)
            had_error = False

            def _fill() -> None:
                nonlocal next_idx
                while not cancel_event.is_set() and not self._cancel_event.is_set() and next_idx < total and len(in_flight) < workers:
                    in_flight[pool.submit(contextvars.copy_context().run, _run_one, item_list[next_idx])] = next_idx
                    next_idx += 1

            try:
                _fill()
                while in_flight:
                    if (rem := self._deadline - time.monotonic()) <= 0.0:
                        self._cancel_event.set()
                        _notify_batch_cancel()
                        raise self._make_timeout_error()
                    done, _ = futures_wait(in_flight, timeout=rem, return_when=FIRST_COMPLETED)
                    if not done:
                        self._cancel_event.set()
                        _notify_batch_cancel()
                        raise self._make_timeout_error()
                    saw_cancel: _ParallelCancelledError | None = None
                    for fut in done:
                        idx = in_flight.pop(fut)
                        try:
                            results[idx] = fut.result()
                        except _ParallelCancelledError as cexc:
                            if saw_cancel is None:
                                saw_cancel = cexc
                        except BaseException:
                            _notify_batch_cancel()
                            raise
                    if saw_cancel is not None:
                        with self._lock:
                            real_exc = trigger_exc[0] if trigger_exc else None
                        raise real_exc if real_exc is not None else saw_cancel
                    _fill()
            except BaseException as exc:
                had_error = True
                _notify_batch_cancel()
                if isinstance(exc, SandboxTimeoutError):
                    self._cancel_event.set()
                still_running = []
                for fut in list(in_flight):
                    if not fut.cancel() and not fut.done():
                        still_running.append(fut)
                if still_running:
                    grace = min(0.05, max(0.01, self.limits.timeout_seconds * 0.1))
                    _, not_done = futures_wait(still_running, timeout=grace)
                    if not_done and isinstance(exc, SandboxTimeoutError):
                        exc.active_workers = len(not_done)
                        exc.detail["active_workers"] = len(not_done)
                raise
            finally:
                if local_pool is not None:
                    local_pool.shutdown(wait=not had_error, cancel_futures=had_error)
            return results

        def _safe_bytes_fromhex(hex_str: str) -> bytes:
            if not isinstance(hex_str, str):
                raise TypeError("bytes_fromhex() expects a string")
            if len(hex_str) > _MAX_MEMORY_READ_BYTES * 2:
                raise SandboxError(
                    f"Hex string length {len(hex_str)} exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES * 2} chars / {_MAX_MEMORY_READ_BYTES} bytes)"
                )
            raw = bytes.fromhex(hex_str)
            self._check_bytes_size(len(raw))
            return raw

        def _safe_hex_to_ascii(hex_str: str) -> str:
            if not isinstance(hex_str, str):
                raise TypeError("hex_to_ascii() expects a hex string")
            self._check_str_size(len(hex_str))
            cleaned = hex_str.strip()
            raw = bytes.fromhex(cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned)
            self._check_str_size(len(raw))
            return raw.decode("utf-8", errors="replace")

        def _safe_bytes(source: Any = b"", encoding: str | None = None, errors: str = "strict") -> bytes:
            if encoding is not None:
                if not isinstance(source, str):
                    raise TypeError("encoding without a string argument")
                enc = _check_text_codec(encoding, errors, "bytes")
                self._check_str_size(len(source))
                res = source.encode(enc, errors=errors)
                self._check_str_size(len(res))
                return res
            if isinstance(source, str):
                raise TypeError("string argument without an encoding")
            if isinstance(source, int):
                if source < 0:
                    raise ValueError("negative count")
                self._check_str_size(source)
                return bytes(source)
            if isinstance(source, (bytes, bytearray)):
                self._check_bytes_size(len(source))
                return bytes(source)
            if isinstance(source, Mapping) and (decoded := self._decode_bytes_mapping(
                source, hex_err=f"bytes() hex payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)",
                payload_err=f"bytes() payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)", list_uses_str_limit=True,
            )) is not None:
                return decoded
            items = self._bounded_materialize(source)
            self._check_str_size(len(items))
            return bytes(items)

        def _safe_int_from_bytes(data: Any, byteorder: str = "big", *, signed: bool = False) -> int:
            raw = bytes(data) if isinstance(data, (bytes, bytearray)) else bytes(self._bounded_materialize(data))
            if len(raw) > 32:
                raise SandboxError(f"int.from_bytes() input length {len(raw)} exceeds maximum allowed (32)")
            if byteorder not in ("big", "little"):
                raise ValueError("byteorder must be either 'little' or 'big'")
            return int.from_bytes(raw, byteorder, signed=bool(signed))

        self._safe_type_methods = {
            bytes: {"fromhex": _safe_bytes_fromhex},
            bytearray: {"fromhex": lambda s: bytearray(_safe_bytes_fromhex(s))},
            int: {"from_bytes": _safe_int_from_bytes},
        }
        allowed_isinst = (bool, int, float, str, bytes, bytearray, list, dict, set, tuple, *_ALLOWED_EXCEPT_TYPES.values())

        def _safe_isinstance(obj: Any, classinfo: Any) -> bool:
            if isinstance(classinfo, _SafeBuiltin) and classinfo.type_obj in allowed_isinst:
                return isinstance(obj, classinfo.type_obj)
            if isinstance(classinfo, tuple) and all(isinstance(e, _SafeBuiltin) and e.type_obj in allowed_isinst for e in classinfo):
                return isinstance(obj, tuple(e.type_obj for e in classinfo))
            raise SandboxSecurityError("isinstance() only permits basic built-in types")

        def _safe_re_findall(pattern: str, text: str, flags: int = 0) -> list[Any]:
            return self._run_re_findall(self._compile_re_call("re_findall", pattern, text, flags), text)

        def _safe_re_sub(pattern: str, repl: Any, text: str, count: int = 0, flags: int = 0) -> str:
            return self._run_re_sub(self._compile_re_call("re_sub", pattern, text, flags), repl, text, count, label="re_sub")

        def _safe_json_loads(raw: str | bytes | bytearray) -> Any:
            if not isinstance(raw, (str, bytes, bytearray)):
                raise TypeError("json_loads() expects a string or bytes")
            self._check_str_size(len(raw))
            parsed = json.loads(raw)
            self._check_nested_collection_size(parsed)
            return parsed

        def _safe_json_dumps(
            obj: Any, *, indent: int | str | None = None, sort_keys: bool = False,
            ensure_ascii: bool = True, separators: tuple[str, str] | list[str] | None = None,
            default: Any = None, max_chars: int | None = None,
        ) -> str:
            if indent is not None:
                if isinstance(indent, bool) or not isinstance(indent, (int, str)):
                    raise TypeError("json.dumps() indent must be an int, str, or None")
                if (indent > 16) if isinstance(indent, int) else (len(indent) > 16):
                    raise SandboxError(f"json.dumps() indent{' string' if isinstance(indent, str) else ''} exceeds maximum allowed (16)")
            sep_tuple: tuple[str, str] | None = None
            if separators is not None:
                if not isinstance(separators, (tuple, list)) or len(separators) != 2 or not all(isinstance(s, str) for s in separators):
                    raise TypeError("json.dumps() separators must be a 2-tuple of strings")
                if any(len(s) > 16 for s in separators):
                    raise SandboxError("json.dumps() separator exceeds maximum allowed length (16)")
                sep_tuple = (separators[0], separators[1])
            if max_chars is not None:
                if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars <= 0:
                    raise TypeError("json.dumps() max_chars must be a positive int or None")
            _require_callable(default, "json.dumps() default", allow_none=True)
            dumped = json.dumps(self._json_safe_for_eval(obj), indent=indent, sort_keys=bool(sort_keys), ensure_ascii=bool(ensure_ascii), separators=sep_tuple)
            cap = min(max_chars, self._max_str_chars) if max_chars is not None else self._max_str_chars
            if len(dumped) > cap:
                if max_chars is None:
                    with self._lock:
                        self._truncated = True
                return dumped[:cap]
            return dumped

        def _safe_getattr(obj: Any, name: Any, *default: Any) -> Any:
            if len(default) > 1:
                raise TypeError(f"getattr expected at most 3 arguments, got {2 + len(default)}")
            if not isinstance(name, str):
                raise TypeError("attribute name must be string")
            if name.startswith("_"):
                raise SandboxSecurityError(f"Access to private attribute '{name}' is forbidden")
            if (found := self._lookup_safe_attr(obj, name)) is not _MISSING_DEFAULT:
                return found
            if default:
                return default[0]
            raise AttributeError(f"'{type(obj).__name__}' object has no attribute '{name}'")

        def _safe_dict(*args: Any, **kwargs: Any) -> dict[Any, Any]:
            out: dict[Any, Any] = {}
            self._populate_mapping(out, "update", args, kwargs, label="dict")
            return out

        def _make_exc_ctor(cls: type[Exception]) -> Callable[..., Exception]:
            def _ctor(*args: Any) -> Exception:
                self._check_collection_size(len(args))
                return cls(*args)
            return _ctor

        def _safe_int(*args: Any, **kwargs: Any) -> int:
            if args and isinstance(args[0], (str, bytes, bytearray)):
                self._check_str_size(len(args[0]))
            res = int(*args, **kwargs)
            if res.bit_length() > _MAX_INT_BITS:
                raise SandboxError(f"Integer result exceeds safe bit limit ({_MAX_INT_BITS} bits)")
            return res

        def _safe_set(it: Iterable[Any] = ()) -> set[Any]:
            items = self._bounded_materialize(it)
            self._check_container_graph(items)
            return set(items)

        type_builtins: dict[type, _SafeBuiltin] = {
            list: _SafeBuiltin("list", lambda it=(): self._bounded_materialize(it), list),
            dict: _SafeBuiltin("dict", _safe_dict, dict),
            set: _SafeBuiltin("set", _safe_set, set),
            tuple: _SafeBuiltin("tuple", lambda it=(): tuple(self._bounded_materialize(it)), tuple),
            str: _SafeBuiltin("str", self._safe_str, str),
            bytes: _SafeBuiltin("bytes", _safe_bytes, bytes),
            bytearray: _SafeBuiltin("bytearray", lambda *a, **kw: bytearray(_safe_bytes(*a, **kw)), bytearray),
            int: _SafeBuiltin("int", _safe_int, int), float: _SafeBuiltin("float", float, float), bool: _SafeBuiltin("bool", bool, bool),
            **{cls: _SafeBuiltin(name, _make_exc_ctor(cls), cls) for name, cls in _ALLOWED_EXCEPT_TYPES.items()},
        }
        other_types: dict[str, _SafeType] = {}

        def _safe_type(*args: Any, **kwargs: Any) -> Any:
            if len(args) >= 3:
                raise SandboxSecurityError("Dynamic class creation via 3-argument type() is forbidden in sandbox")
            if len(args) != 1 or kwargs:
                raise TypeError(f"type() takes 1 argument in sandbox, got {len(args)}")
            actual = type(args[0])
            return type_builtins[actual] if actual in type_builtins else other_types.setdefault(actual.__name__, _SafeType(actual.__name__))

        json_loads_b, json_dumps_b = _SafeBuiltin("json_loads", _safe_json_loads), _SafeBuiltin("json_dumps", _safe_json_dumps)
        json_ns = _Namespace("json", {"loads": json_loads_b, "dumps": json_dumps_b})
        self._importable_modules = self._build_importable_modules(json_ns=json_ns, re_findall=_safe_re_findall, re_sub=_safe_re_sub)

        def _safe_import(name: Any, globals: Any = None, locals: Any = None, fromlist: Any = (), level: int = 0) -> _Namespace:
            del globals, locals, fromlist
            if not isinstance(level, int) or level != 0:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            return self._import_module(name)

        def _safe_next(iterator: Any, *default: Any) -> Any:
            if len(default) > 1:
                raise TypeError(f"next expected at most 2 arguments, got {1 + len(default)}")
            if not isinstance(iterator, (_SandboxGenerator, Iterator)):
                raise TypeError(f"'{type(iterator).__name__}' object is not an iterator")
            try:
                return next(iterator)
            except StopIteration:
                if default:
                    return default[0]
                raise

        def _safe_filter(fn: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            _require_callable(fn, "filter() fn", allow_none=True, or_none_msg=True)
            return _SandboxGenerator(item for item in self._step_iter(iterable) if (bool(item) if fn is None else bool(fn(item))))

        def _safe_map(fn: Any, *iterables: Iterable[Any]) -> _SandboxGenerator:
            _require_callable(fn, "map() fn")
            if not iterables:
                raise TypeError("map() must have at least two arguments")
            return _SandboxGenerator((self._step(), fn(*a))[1] for a in zip(*iterables))

        def _safe_format(value: Any, format_spec: Any = "") -> str:
            if not isinstance(format_spec, str):
                raise TypeError("format() argument 2 must be str")
            if format_spec:
                _validate_format_spec(format_spec)
                rendered_val: Any = value if isinstance(value, (int, float, str, bool)) else self._safe_str(value)
                if isinstance(rendered_val, int) and not isinstance(rendered_val, bool):
                    self._check_str_size(max(2, rendered_val.bit_length() + 4))
                elif isinstance(rendered_val, str):
                    self._check_str_size(len(rendered_val))
                res = format(rendered_val, format_spec)
            else:
                res = self._safe_str(value)
            return self._checked_str(res)

        def _safe_sum(iterable: Iterable[Any], start: Any = 0) -> Any:
            if isinstance(start, (str, bytes, bytearray)):
                raise TypeError("sum() can't sum strings or bytes [use ''.join(seq) instead]")
            acc = start
            for item in self._step_iter(iterable):
                acc = self._apply_binop(ast.Add(), acc, item)
            return acc

        def _safe_min_max(fn: Callable[..., Any], label: str) -> Callable[..., Any]:
            def _wrapped(*a: Any, **kw: Any) -> Any:
                key = kw.get("key")
                _require_callable(key, f"{label}() key", allow_none=True)
                call_kw = dict(kw)
                if key is not None:
                    call_kw["key"] = self._wrap_callable_step(key)
                if len(a) == 1:
                    return fn(
                        ((self._check_container_graph(item), item)[1] for item in self._step_iter(a[0])),
                        **call_kw,
                    )
                for _ in a:
                    self._step()
                self._check_container_graph(*a)
                return fn(*a, **call_kw)
            return _wrapped

        def _safe_sorted(it: Iterable[Any], *, key: Any = None, reverse: bool = False) -> list[Any]:
            _require_callable(key, "sorted() key", allow_none=True)
            items = self._bounded_materialize(it)
            self._check_container_graph(items)
            return sorted(items, key=self._wrap_callable_step(key), reverse=reverse)

        def _safe_round(number: Any, ndigits: Any = None) -> Any:
            if ndigits is None:
                return round(number)
            if isinstance(ndigits, int) and not isinstance(ndigits, bool) and abs(ndigits) > 1000:
                raise SandboxError(f"round() ndigits ({ndigits}) outside allowed range (-1000..1000)")
            return round(number, ndigits)

        def _safe_re_search(pattern: str, text: str, flags: int = 0) -> dict[str, Any] | None:
            m = self._run_re_match("search", self._compile_re_call("re_search", pattern, text, flags), text)
            return m._to_dict() if m is not None else None
        direct = (len, range, chr, ord, divmod, hex, oct, bin, abs)
        extra_builtins: dict[str, Callable[..., Any]] = {
            "__import__": _safe_import, "parallel": _safe_parallel, "help": _safe_help, "dir": _safe_dir,
            "print": _safe_print, "format": _safe_format, "round": _safe_round,
            "sum": _safe_sum,
            "any": lambda it: any(self._step_iter(it)),
            "all": lambda it: all(self._step_iter(it)),
            "enumerate": lambda it, start=0: _SandboxGenerator(enumerate(self._step_iter(it), start=start)),
            "zip": lambda *its, strict=False: _SandboxGenerator((self._step(), item)[1] for item in zip(*its, strict=bool(strict))),
            "emit": lambda v: self._append_log(v if isinstance(v, str) else json.dumps(self._json_safe_for_eval(v), ensure_ascii=False)),
            "min": _safe_min_max(min, "min"),
            "max": _safe_min_max(max, "max"),
            "sorted": _safe_sorted,
            "iter": lambda it: it if isinstance(it, _SandboxGenerator) else _SandboxGenerator(self._step_iter(it)),
            "next": _safe_next, "reversed": lambda seq: _SandboxGenerator(reversed(self._bounded_materialize(seq))),
            "map": _safe_map, "filter": _safe_filter, "type": _safe_type, "getattr": _safe_getattr,
            "hasattr": lambda obj, name: (False if name.startswith("_") else self._lookup_safe_attr(obj, name) is not _MISSING_DEFAULT) if isinstance(name, str) else (_ for _ in ()).throw(TypeError("attribute name must be string")),
            "repr": self._safe_repr,
            "isinstance": _safe_isinstance, "bytes_fromhex": _safe_bytes_fromhex, "hex_to_ascii": _safe_hex_to_ascii,
            "re_search": _safe_re_search, "re_findall": _safe_re_findall, "re_sub": _safe_re_sub,
        }
        return {
            **{fn.__name__: _SafeBuiltin(fn.__name__, fn) for fn in direct},
            **{b.name: b for b in type_builtins.values()},
            "ghidra": self._ghidra_ns, "triage": self._triage_ns, "json": json_ns,
            "json_loads": json_loads_b, "json_dumps": json_dumps_b,
            **{k: _SafeBuiltin(k, v) for k, v in extra_builtins.items()},
        }

    def _import_module(self, name: Any) -> _Namespace:
        if not isinstance(name, str) or name not in self._importable_modules:
            raise SandboxSecurityError(_forbidden_import_message(name))
        return self._importable_modules[name]

    def _build_importable_modules(
        self, *, json_ns: _Namespace, re_findall: Callable[..., list[Any]], re_sub: Callable[..., str]
    ) -> dict[str, _Namespace]:
        def _wrap_iter(it: Iterator[Any]) -> _SandboxGenerator:
            return _SandboxGenerator((self._step(), item)[1] for item in it)

        def _re_escape(pattern: str) -> str:
            if not isinstance(pattern, str):
                raise TypeError("re.escape() expects a string")
            self._check_str_size(len(pattern) * 2)
            res = re.escape(pattern)
            self._check_str_size(len(res))
            return res

        re_ns = _make_ns("re", {
            **{n: (lambda p, s, flags=0, _n=n: self._run_re_match(_n, self._compile_re_call(f"re.{_n}", p, s, flags), s)) for n in ("search", "match", "fullmatch")},
            "findall": re_findall, "sub": re_sub,
            "finditer": lambda p, s, flags=0: self._run_re_finditer(self._compile_re_call("re.finditer", p, s, flags), s),
            "split": lambda p, s, maxsplit=0, flags=0: self._run_re_split(self._compile_re_call("re.split", p, s, flags), s, maxsplit),
            "compile": lambda p, flags=0: _SafeRegex(_compile_safe_regex(p, flags), self) if isinstance(p, str) else (_ for _ in ()).throw(TypeError("re.compile() expects a string pattern")),
            "escape": _re_escape,
        }, {k: getattr(re, k) for k in ("IGNORECASE", "I", "MULTILINE", "M", "DOTALL", "S", "ASCII", "A", "VERBOSE", "X")})

        def _safe_factorial(n: int) -> int:
            if not isinstance(n, int) or isinstance(n, bool):
                raise TypeError("factorial() only accepts integral values")
            if not 0 <= n <= 1000:
                raise SandboxError(f"math.factorial({n}) outside allowed range (0..1000)")
            return math.factorial(n)

        def _safe_comb_perm(fn: Callable[..., int], name: str) -> Callable[..., int]:
            def _wrapped(n: int, k: int | None = None) -> int:
                if n > 1000 or (k is not None and k > 1000):
                    raise SandboxError(f"math.{name}() arguments exceed maximum allowed (1000)")
                return fn(n, k) if k is not None else fn(n)
            return _wrapped

        def _safe_prod(iterable: Iterable[Any], *, start: Any = 1) -> Any:
            acc = start
            for item in self._bounded_materialize(iterable):
                acc = self._apply_binop(ast.Mult(), acc, item)
            return acc

        def _safe_lcm(*integers: Any) -> int:
            acc = 1
            for val in integers:
                self._step()
                if not isinstance(val, int) or isinstance(val, bool):
                    acc = math.lcm(acc, val)
                    continue
                if val == 0:
                    return 0
                acc = math.lcm(acc, val)
                if acc.bit_length() > _MAX_INT_BITS:
                    raise SandboxError("math.lcm() integer result exceeds safe bit limit")
            return acc

        math_direct = (
            "ceil", "floor", "trunc", "fabs", "sqrt", "isqrt", "pow", "exp", "log", "log2", "log10",
            "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "hypot", "degrees", "radians",
            "gcd", "isnan", "isinf", "isfinite", "isclose", "copysign", "fmod", "modf", "frexp", "ldexp",
        )
        math_ns = _make_ns("math", {
            **{k: getattr(math, k) for k in math_direct},
            "lcm": _safe_lcm,
            "comb": _safe_comb_perm(math.comb, "comb"), "perm": _safe_comb_perm(math.perm, "perm"),
            "factorial": _safe_factorial, "prod": _safe_prod, "fsum": lambda it: math.fsum(self._bounded_materialize(it)),
        }, {k: getattr(math, k) for k in ("pi", "e", "tau", "inf", "nan")})

        def _struct_unpack(fn: Callable[..., tuple[Any, ...]]) -> Callable[..., tuple[Any, ...]]:
            def _wrapped(fmt: str | bytes, *args: Any) -> tuple[Any, ...]:
                self._check_str_size(struct.calcsize(fmt))
                res = fn(fmt, *args)
                self._check_collection_size(len(res))
                return res
            return _wrapped
        struct_ns = _make_ns("struct", {
            "pack": lambda fmt, *vals: (self._check_str_size(struct.calcsize(fmt)), struct.pack(fmt, *vals))[1],
            "unpack": _struct_unpack(struct.unpack), "unpack_from": _struct_unpack(struct.unpack_from),
            "iter_unpack": lambda fmt, buf: (self._check_str_size(struct.calcsize(fmt)), _wrap_iter(struct.iter_unpack(fmt, buf)))[1],
            "calcsize": struct.calcsize,
        })
        def _wrap_b64(fn: Callable[..., bytes]) -> Callable[..., bytes]:
            def _wrapped(data: Any, *args: Any, **kwargs: Any) -> bytes:
                if isinstance(data, (bytes, bytearray, str)):
                    self._check_str_size(len(data))
                return self._checked_str(fn(data, *args, **kwargs))
            return _wrapped
        base64_ns = _make_ns("base64", {n: _wrap_b64(getattr(base64, n)) for n in (
            "b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode", "b32encode", "b32decode",
            "b16encode", "b16decode", "b85encode", "b85decode", "a85encode", "a85decode",
        )})
        def _zlib_decompress(data: bytes | bytearray, wbits: int = zlib.MAX_WBITS) -> bytes:
            self._check_str_size(len(data))
            decomp = zlib.decompressobj(wbits)
            out = decomp.decompress(data, self._max_str_chars + 1)
            err = f"Decompressed zlib output exceeds maximum allowed ({self._max_str_chars} bytes)"
            if len(out) > self._max_str_chars or decomp.unconsumed_tail:
                raise SandboxError(err)
            tail = decomp.flush()
            if len(out) + len(tail) > self._max_str_chars:
                raise SandboxError(err)
            return out + tail
        zlib_ns = _make_ns("zlib", {
            "compress": lambda d, level=-1: (self._check_str_size(len(d)), self._checked_str(zlib.compress(d, level)))[1],
            "decompress": _zlib_decompress,
            "crc32": lambda d, *a: (self._check_str_size(len(d)), zlib.crc32(d, *a))[1],
            "adler32": lambda d, *a: (self._check_str_size(len(d)), zlib.adler32(d, *a))[1],
        }, {"MAX_WBITS": zlib.MAX_WBITS, "DEFLATED": zlib.DEFLATED})
        def _mapping_ctor(cls: type, label: str) -> Callable[..., Any]:
            def _wrapped(*a: Any, **kw: Any) -> Any:
                out = cls()
                self._populate_mapping(out, "update", a, kw, label=label)
                return out
            return _wrapped

        def _safe_defaultdict(default_factory: Any = None, *args: Any, **kwargs: Any) -> collections.defaultdict[Any, Any]:
            _require_callable(default_factory, "defaultdict() default_factory", allow_none=True, or_none_msg=True)
            if len(args) > 1:
                raise TypeError(f"defaultdict expected at most 2 arguments, got {len(args) + 1}")
            out: collections.defaultdict[Any, Any] = collections.defaultdict(default_factory)
            self._populate_mapping(out, "update", args, kwargs, label="defaultdict")
            return out

        def _safe_deque(iterable: Iterable[Any] = (), maxlen: int | None = None) -> collections.deque[Any]:
            if maxlen is not None:
                if not isinstance(maxlen, int) or isinstance(maxlen, bool):
                    raise TypeError("deque() maxlen must be an int or None")
                if maxlen < 0:
                    raise ValueError("maxlen must be non-negative")
                self._check_collection_size(maxlen)
            return collections.deque(self._bounded_materialize(iterable), maxlen=maxlen)

        collections_ns = _make_ns("collections", {
            "Counter": _mapping_ctor(collections.Counter, "Counter"), "defaultdict": _safe_defaultdict,
            "OrderedDict": _mapping_ctor(collections.OrderedDict, "OrderedDict"), "deque": _safe_deque,
        })

        def _it_checked(fn: Callable[..., Iterator[Any]], label: str, *, allow_none: bool = False) -> Callable[..., _SandboxGenerator]:
            return lambda pred, it: (
                _require_callable(pred, label, allow_none=allow_none),
                _wrap_iter(fn(self._wrap_callable_step(pred), self._step_iter(it))),
            )[1]

        def _it_product(*iterables: Iterable[Any], repeat: int = 1) -> _SandboxGenerator:
            if not isinstance(repeat, int) or isinstance(repeat, bool) or not 0 <= repeat <= 32:
                raise SandboxError("itertools.product() repeat outside allowed range (0..32)")
            return _wrap_iter(itertools.product(*(self._bounded_materialize(it) for it in iterables), repeat=repeat))

        def _it_comb_perm(fn: Callable[..., Iterator[Any]], name: str) -> Callable[..., _SandboxGenerator]:
            def _wrapped(it: Iterable[Any], *a: Any) -> _SandboxGenerator:
                if a:
                    r = a[0]
                    if r is not None and isinstance(r, int) and not isinstance(r, bool) and r > 1000:
                        raise SandboxError(f"itertools.{name}() r={r} exceeds maximum allowed (1000)")
                return _wrap_iter(fn(self._bounded_materialize(it), *a))
            return _wrapped

        it_fns: dict[str, Callable[..., Any]] = {
            "islice": lambda it, *a: _wrap_iter(itertools.islice(self._step_iter(it), *a)),
            "chain": lambda *its: _wrap_iter(itertools.chain(*(self._step_iter(it) for it in its))),
            "zip_longest": lambda *its, **kw: _wrap_iter(itertools.zip_longest(*(self._step_iter(it) for it in its), **kw)),
            "compress": lambda data, sel: _wrap_iter(itertools.compress(self._step_iter(data), self._step_iter(sel))),
            "pairwise": lambda it: _wrap_iter(itertools.pairwise(self._step_iter(it))),
            "count": lambda *a, **kw: _wrap_iter(itertools.count(*a, **kw)),
            "repeat": lambda obj, times=None: _wrap_iter(itertools.repeat(obj) if times is None else itertools.repeat(obj, times)),
            "cycle": lambda it: _wrap_iter(itertools.cycle(self._bounded_materialize(it))),
            **{n: _it_comb_perm(getattr(itertools, n), n) for n in ("permutations", "combinations", "combinations_with_replacement")},
            "takewhile": _it_checked(itertools.takewhile, "takewhile() predicate"),
            "dropwhile": _it_checked(itertools.dropwhile, "dropwhile() predicate"),
            "filterfalse": _it_checked(itertools.filterfalse, "filterfalse() predicate", allow_none=True),
            "starmap": _it_checked(itertools.starmap, "starmap() func"),
            "groupby": lambda it, key=None: (
                _require_callable(key, "groupby() key", allow_none=True),
                _SandboxGenerator((self._step(), (k, _wrap_iter(g)))[1] for k, g in itertools.groupby(self._step_iter(it), key=self._wrap_callable_step(key))),
            )[1],
            "accumulate": lambda it, func=None, *, initial=None: (
                _require_callable(func, "accumulate() func", allow_none=True),
                _wrap_iter(
                    itertools.accumulate(
                        self._step_iter(it),
                        (lambda a, b: self._apply_binop(ast.Add(), a, b)) if func is None else self._wrap_callable_step(func),
                        initial=initial,
                    )
                ),
            )[1],
            "product": _it_product,
        }
        if hasattr(itertools, "batched"):
            def _it_batched(it: Iterable[Any], n: int) -> _SandboxGenerator:
                if isinstance(n, bool) or not isinstance(n, int) or n < 1:
                    raise ValueError("batched() n must be an int >= 1")
                self._check_collection_size(n)
                return _wrap_iter(itertools.batched(self._step_iter(it), n))
            it_fns["batched"] = _it_batched
        itertools_ns = _make_ns("itertools", it_fns)

        def _safe_reduce(func: Any, iterable: Iterable[Any], *initial: Any) -> Any:
            _require_callable(func, "reduce() func")
            if len(initial) > 1:
                raise TypeError(f"reduce expected at most 3 arguments, got {2 + len(initial)}")
            it = self._step_iter(iterable)
            try:
                acc = initial[0] if initial else next(it)
            except StopIteration as exc:
                raise TypeError("reduce() of empty iterable with no initial value") from exc
            for item in it:
                acc = func(acc, item)
            return acc

        functools_ns = _make_ns("functools", {
            "reduce": _safe_reduce,
            "partial": lambda fn, *pa, **pkw: (_require_callable(fn, "partial() func"), _SafeBuiltin("functools.partial", lambda *a, **kw: (self._step(), fn(*pa, *a, **{**pkw, **kw}))[1]))[1],
            "cmp_to_key": lambda cmp: (_require_callable(cmp, "cmp_to_key() mycmp"), _SafeBuiltin("functools.cmp_to_key", functools.cmp_to_key(self._wrap_callable_step(cmp))))[1],
        })

        def _make_hash(alg: str, data: Any = b"", *, digest_size: int | None = None, key: bytes | None = None) -> _SafeHash:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError(f"{alg}() expects bytes or bytearray")
            if len(data) > _MAX_HASH_INPUT_BYTES:
                raise SandboxError(f"Hash input size {len(data)} exceeds maximum allowed ({_MAX_HASH_INPUT_BYTES} bytes)")
            self.check_timeout()
            if alg in ("blake2b", "blake2s"):
                max_d, kw = (64 if alg == "blake2b" else 32), {}
                if digest_size is not None:
                    if not isinstance(digest_size, int) or isinstance(digest_size, bool) or not 1 <= digest_size <= max_d:
                        raise ValueError(f"{alg}() digest_size must be an int between 1 and {max_d}")
                    kw["digest_size"] = digest_size
                if key is not None:
                    if not isinstance(key, (bytes, bytearray)) or len(key) > max_d:
                        raise ValueError(f"{alg}() key must be bytes with length <= {max_d}")
                    kw["key"] = bytes(key)
                hasher = getattr(hashlib, alg)(data, **kw)
            else:
                hasher = hashlib.new(alg, data)
            return _SafeHash(hasher, alg, self, len(data))

        def _safe_hashlib_new(name: Any, data: Any = b"") -> _SafeHash:
            if not isinstance(name, str):
                raise TypeError("hashlib.new() algorithm name must be a string")
            if (alg := name.lower().replace("-", "_")) not in _ALLOWED_HASH_ALGORITHMS:
                raise SandboxSecurityError(f"Hash algorithm '{name}' is not allowed in sandbox")
            return _make_hash(alg, data)

        hashlib_ns = _make_ns("hashlib", {
            **{
                alg: (lambda data=b"", *, digest_size=None, key=None, _a=alg: _make_hash(_a, data, digest_size=digest_size, key=key))
                if alg in ("blake2b", "blake2s") else (lambda data=b"", _a=alg: _make_hash(_a, data))
                for alg in sorted(_ALLOWED_HASH_ALGORITHMS)
            },
            "new": _safe_hashlib_new,
        }, {"algorithms_guaranteed": set(_ALLOWED_HASH_ALGORITHMS)})

        def _wrap_binascii(fn: Callable[..., Any], label: str, in_types: tuple[type, ...], *, in_mult: int = 1, check_out: bool = True) -> Callable[..., Any]:
            desc = "str, bytes, or bytearray" if str in in_types else "bytes or bytearray"

            def _wrapped(data: Any, *args: Any, **kwargs: Any) -> Any:
                if not isinstance(data, in_types):
                    raise TypeError(f"{label}() expects {desc}")
                self._check_str_size(len(data) * in_mult)
                out = fn(data, *args, **kwargs)
                if check_out:
                    self._check_str_size(len(out))
                return out
            return _wrapped

        def _safe_unhexlify(data: Any) -> bytes:
            if not isinstance(data, (str, bytes, bytearray)):
                raise TypeError("unhexlify() expects str, bytes, or bytearray")
            if len(data) > _MAX_MEMORY_READ_BYTES * 2:
                raise SandboxError(
                    f"Hex input length {len(data)} exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES * 2} chars / {_MAX_MEMORY_READ_BYTES} bytes)"
                )
            out = binascii.unhexlify(data)
            self._check_bytes_size(len(out))
            return out

        _hexlify = _wrap_binascii(binascii.hexlify, "hexlify", (bytes, bytearray), in_mult=2)
        _unhexlify = _safe_unhexlify
        binascii_ns = _make_ns("binascii", {
            "hexlify": _hexlify, "b2a_hex": _hexlify, "unhexlify": _unhexlify, "a2b_hex": _unhexlify,
            "b2a_base64": _wrap_binascii(lambda d, *, newline=True: binascii.b2a_base64(d, newline=bool(newline)), "b2a_base64", (bytes, bytearray)),
            "a2b_base64": _wrap_binascii(lambda d, *, strict_mode=False: binascii.a2b_base64(d, strict_mode=bool(strict_mode)), "a2b_base64", (str, bytes, bytearray)),
            "crc32": _wrap_binascii(binascii.crc32, "crc32", (bytes, bytearray), check_out=False),
            "crc_hqx": _wrap_binascii(binascii.crc_hqx, "crc_hqx", (bytes, bytearray), check_out=False),
        })

        def _safe_capwords(s: Any, sep: str | None = None) -> str:
            if not isinstance(s, str):
                raise TypeError("string.capwords() expects a string")
            self._check_str_size(len(s))
            return self._checked_str(string.capwords(s, sep=sep))
        string_ns = _make_ns("string", {"capwords": _safe_capwords}, {
            k: getattr(string, k) for k in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits", "punctuation", "printable", "whitespace")
        })

        typing_ns = _make_ns("typing", {"cast": lambda _typ, val: val}, {t: _SafeTypingForm(t) for t in (
            "Any", "Optional", "Union", "List", "Dict", "Set", "FrozenSet", "Tuple", "Callable",
            "Iterable", "Iterator", "Sequence", "Mapping", "MutableMapping", "MutableSequence",
            "MutableSet", "Final", "Literal", "NamedTuple", "TypeAlias", "TypeVar", "ClassVar",
            "Annotated", "Self", "Never", "NoReturn", "Protocol", "TypedDict", "Generic",
        )})

        def _heap_op(fn: Callable[..., Any], *, grow: int = -1) -> Callable[..., Any]:
            def _wrapped(heap: list[Any], *args: Any) -> Any:
                if not isinstance(heap, list):
                    raise TypeError("heap argument must be a list")
                if grow >= 0:
                    self._check_collection_size(len(heap) + grow)
                return fn(heap, *args)
            return _wrapped

        heapq_ns = _make_ns("heapq", {
            "heappush": _heap_op(heapq.heappush, grow=1), "heappop": _heap_op(heapq.heappop),
            "heappushpop": _heap_op(heapq.heappushpop), "heapreplace": _heap_op(heapq.heapreplace),
            "heapify": _heap_op(heapq.heapify, grow=0),
            "nlargest": lambda n, it, key=None: (_require_callable(key, "nlargest() key", allow_none=True), heapq.nlargest(n, self._bounded_materialize(it), key=self._wrap_callable_step(key)))[1],
            "nsmallest": lambda n, it, key=None: (_require_callable(key, "nsmallest() key", allow_none=True), heapq.nsmallest(n, self._bounded_materialize(it), key=self._wrap_callable_step(key)))[1],
            "merge": lambda *its, key=None, reverse=False: (_require_callable(key, "heapq.merge() key", allow_none=True), _wrap_iter(heapq.merge(*(self._step_iter(it) for it in its), key=self._wrap_callable_step(key), reverse=reverse)))[1],
        })

        def _bisect_op(fn: Callable[..., Any], label: str, *, mutating: bool = False) -> Callable[..., Any]:
            def _wrapped(a: Any, x: Any, lo: int = 0, hi: int | None = None, *, key: Any = None) -> Any:
                if mutating and not isinstance(a, list):
                    raise TypeError(f"{label}() expects a list")
                _require_callable(key, f"{label}() key", allow_none=True)
                if mutating:
                    self._check_collection_size(len(a) + 1)
                return fn(a, x, lo, hi, key=self._wrap_callable_step(key))
            return _wrapped

        _br, _ir = _bisect_op(bisect.bisect_right, "bisect_right"), _bisect_op(bisect.insort_right, "insort_right", mutating=True)
        bisect_ns = _make_ns("bisect", {
            "bisect_left": _bisect_op(bisect.bisect_left, "bisect_left"), "bisect_right": _br, "bisect": _br,
            "insort_left": _bisect_op(bisect.insort_left, "insort_left", mutating=True), "insort_right": _ir, "insort": _ir,
        })

        def _safe_shallow_copy(obj: Any) -> Any:
            if obj is None or isinstance(obj, (bool, int, float, str, bytes, tuple)):
                return obj
            if isinstance(obj, (list, dict, set, collections.deque)):
                self._check_collection_size(len(obj))
                if isinstance(obj, collections.defaultdict):
                    return collections.defaultdict(obj.default_factory, obj)
                return collections.deque(obj, maxlen=obj.maxlen) if isinstance(obj, collections.deque) else type(obj)(obj)
            raise SandboxSecurityError(f"copy.copy() is not allowed on object of type '{type(obj).__name__}'")

        def _safe_deep_copy(obj: Any) -> Any:
            memo: dict[int, Any] = {}
            total_items = 0

            def _clone(val: Any, depth: int) -> Any:
                nonlocal total_items
                if depth > _MAX_COPY_DEPTH:
                    raise SandboxError(f"copy.deepcopy() exceeded maximum nesting depth ({_MAX_COPY_DEPTH})")
                if val is None or isinstance(val, (bool, int, float, str, bytes)):
                    return val
                if (oid := id(val)) in memo:
                    return memo[oid]
                self._step()
                if not isinstance(val, (list, tuple, set, dict, collections.deque)):
                    raise SandboxSecurityError(f"copy.deepcopy() is not allowed on object of type '{type(val).__name__}'")
                total_items += len(val)
                self._check_collection_size(total_items)
                if isinstance(val, tuple):
                    memo[oid] = out = tuple(_clone(x, depth + 1) for x in val)
                elif isinstance(val, dict):
                    memo[oid] = out = collections.defaultdict(val.default_factory) if isinstance(val, collections.defaultdict) else type(val)()
                    for k, v in val.items():
                        out[_clone(k, depth + 1)] = _clone(v, depth + 1)
                else:
                    memo[oid] = out = collections.deque(maxlen=val.maxlen) if isinstance(val, collections.deque) else type(val)()
                    add = out.add if isinstance(out, set) else out.append
                    for x in val:
                        add(_clone(x, depth + 1))
                return out

            return _clone(obj, 0)

        return {
            "json": json_ns, "re": re_ns, "math": math_ns, "struct": struct_ns,
            "base64": base64_ns, "zlib": zlib_ns, "collections": collections_ns,
            "itertools": itertools_ns, "functools": functools_ns, "hashlib": hashlib_ns,
            "binascii": binascii_ns, "string": string_ns, "typing": typing_ns,
            "heapq": heapq_ns, "bisect": bisect_ns,
            "copy": _make_ns("copy", {"copy": _safe_shallow_copy, "deepcopy": _safe_deep_copy}),
            "ghidra": self._ghidra_ns, "triage": self._triage_ns,
        }

    def execute(self, tree: ast.Module) -> Any:
        module_scope, last_expr_value = _Scope({}, parent=self._builtins_scope), None
        try:
            for stmt in tree.body:
                if isinstance(stmt, ast.Expr):
                    self._step()
                    try:
                        last_expr_value = self._eval_expr(stmt.value, module_scope)
                    except Exception as exc:
                        _mark_exc_lineno(exc, stmt)
                        raise
                else:
                    last_expr_value = None
                    self._exec_stmt(stmt, module_scope)
        except _ReturnSignal as sig:
            return sig.value
        except _BreakSignal as exc:
            raise SandboxError("'break' outside loop") from exc
        except _ContinueSignal as exc:
            raise SandboxError("'continue' outside loop") from exc
        except Exception as exc:
            _annotate_exc_lineno(exc, self._source_lines)
            raise
        return module_scope.values.get("result", last_expr_value)

    def call_sandbox_function(self, func: _SandboxFunction, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        self._step()
        if (depth := getattr(self._thread_local, "call_depth", 0)) >= _MAX_CALL_DEPTH:
            raise SandboxError(f"Maximum recursion depth ({_MAX_CALL_DEPTH}) exceeded")
        self._thread_local.call_depth = depth + 1
        try:
            call_scope = _Scope(self._bind_arguments(func, args, kwargs), parent=func.closure_scope)
            if func.is_lambda:
                assert isinstance(func.body, ast.expr)
                return self._eval_expr(func.body, call_scope)
            assert isinstance(func.body, list)
            try:
                self._exec_block(func.body, call_scope)
            except _ReturnSignal as sig:
                return sig.value
            return None
        finally:
            self._thread_local.call_depth = depth

    def _bind_arguments(self, func: _SandboxFunction, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        spec = func.args_spec
        pos_params = [*spec.posonlyargs, *spec.args]
        posonly_names, pos_names, kwonly_names = ({a.arg for a in g} for g in (spec.posonlyargs, spec.args, spec.kwonlyargs))
        if len(args) > (num_pos := len(pos_params)) and spec.vararg is None:
            raise TypeError(f"{func.name}() takes {num_pos} positional arguments but {len(args)} were given")
        bound: dict[str, Any] = {p.arg: v for p, v in zip(pos_params, args, strict=False)}
        if spec.vararg is not None:
            bound[spec.vararg.arg] = args[num_pos:]
        rem_kw: dict[str, Any] = {}
        for k, v in kwargs.items():
            if k in pos_names:
                if k in bound:
                    raise TypeError(f"{func.name}() got multiple values for argument '{k}'")
                bound[k] = v
            elif k in kwonly_names:
                bound[k] = v
            elif k in posonly_names and spec.kwarg is None:
                raise TypeError(f"{func.name}() got positional-only argument '{k}' passed as keyword")
            elif spec.kwarg is not None:
                rem_kw[k] = v
            else:
                raise TypeError(f"{func.name}() got an unexpected keyword argument '{k}'")
        if spec.kwarg is not None:
            bound[spec.kwarg.arg] = rem_kw
        first_default = num_pos - len(func.defaults)
        for idx, p in enumerate(pos_params):
            if p.arg not in bound:
                if idx < first_default:
                    raise TypeError(f"{func.name}() missing required positional argument: '{p.arg}'")
                bound[p.arg] = func.defaults[idx - first_default]
        for p, dval in zip(spec.kwonlyargs, func.kw_defaults, strict=True):
            if p.arg not in bound:
                if dval is _MISSING_DEFAULT:
                    raise TypeError(f"{func.name}() missing required keyword-only argument: '{p.arg}'")
                bound[p.arg] = dval
        return bound

    def _make_sandbox_fn(self, name: str, args_spec: ast.arguments, body: list[ast.stmt] | ast.expr, scope: _Scope, *, is_lambda: bool) -> _SandboxFunction:
        return _SandboxFunction(
            name, args_spec, body, [self._eval_expr(d, scope) for d in args_spec.defaults],
            [self._eval_expr(d, scope) if d is not None else _MISSING_DEFAULT for d in args_spec.kw_defaults],
            scope, self, is_lambda,
        )

    def _exec_stmt(self, stmt: ast.stmt, scope: _Scope) -> None:
        try:
            self._exec_stmt_inner(stmt, scope)
        except Exception as exc:
            _mark_exc_lineno(exc, stmt)
            raise

    def _exec_block(self, stmts: list[ast.stmt], scope: _Scope) -> None:
        for child in stmts:
            self._exec_stmt(child, scope)

    def _exec_stmt_inner(self, stmt: ast.stmt, scope: _Scope) -> None:
        self._step()
        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, scope)
        elif isinstance(stmt, ast.Pass):
            return
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                scope.set_local(alias.asname or alias.name, self._import_module(alias.name))
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level != 0 or stmt.module is None:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            mod = self._import_module(stmt.module)
            for alias in stmt.names:
                if alias.name == "*":
                    raise SandboxSecurityError("Wildcard imports are forbidden in sandbox")
                if alias.name.startswith("_"):
                    raise SandboxSecurityError(f"Importing private name '{alias.name}' is forbidden in sandbox")
                if (val := mod._entries.get(alias.name, mod._aliases.get(alias.name, _MISSING_DEFAULT))) is _MISSING_DEFAULT:
                    raise ImportError(f"cannot import name '{alias.name}' from '{stmt.module}'")
                scope.set_local(alias.asname or alias.name, val)
        elif isinstance(stmt, ast.Break):
            raise _BreakSignal()
        elif isinstance(stmt, ast.Continue):
            raise _ContinueSignal()
        elif isinstance(stmt, ast.Return):
            raise _ReturnSignal(self._eval_expr(stmt.value, scope) if stmt.value is not None else None)
        elif isinstance(stmt, ast.Assign):
            val = self._eval_expr(stmt.value, scope)
            for target in stmt.targets:
                self._assign_target(target, val, scope)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._assign_target(stmt.target, self._eval_expr(stmt.value, scope), scope)
        elif isinstance(stmt, ast.AugAssign):
            self._exec_aug_assign(stmt, scope)
        elif isinstance(stmt, ast.If):
            self._exec_block(stmt.body if self._eval_expr(stmt.test, scope) else stmt.orelse, scope)
        elif isinstance(stmt, ast.For):
            for item in self._eval_expr(stmt.iter, scope):
                self._step()
                self._assign_target(stmt.target, item, scope)
                try:
                    self._exec_block(stmt.body, scope)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    break
            else:
                self._exec_block(stmt.orelse, scope)
        elif isinstance(stmt, ast.While):
            while self._eval_expr(stmt.test, scope):
                self._step()
                try:
                    self._exec_block(stmt.body, scope)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    break
            else:
                self._exec_block(stmt.orelse, scope)
        elif isinstance(stmt, ast.FunctionDef):
            scope.set_local(stmt.name, self._make_sandbox_fn(stmt.name, stmt.args, stmt.body, scope, is_lambda=False))
        elif isinstance(stmt, ast.Try):
            self._exec_try(stmt, scope)
        else:
            raise SandboxSecurityError(f"Disallowed statement: {type(stmt).__name__}")

    def _exec_try(self, stmt: ast.Try, scope: _Scope) -> None:
        sandbox_exc: SandboxError | None = None
        try:
            self._exec_block(stmt.body, scope)
        except SandboxError as exc:
            sandbox_exc = exc
            raise
        except (_BreakSignal, _ContinueSignal, _ReturnSignal):
            raise
        except Exception as exc:
            for h in stmt.handlers:
                if self._except_matches(h.type, exc):
                    if h.name is not None:
                        scope.set_local(h.name, str(exc))
                    try:
                        self._exec_block(h.body, scope)
                    except SandboxError as hexc:
                        sandbox_exc = hexc
                        raise
                    break
            else:
                raise
        else:
            try:
                self._exec_block(stmt.orelse, scope)
            except SandboxError as oexc:
                sandbox_exc = oexc
                raise
        finally:
            try:
                self._exec_block(stmt.finalbody, scope)
            except (_BreakSignal, _ContinueSignal, _ReturnSignal):
                if sandbox_exc is not None:
                    raise sandbox_exc
                raise

    def _except_matches(self, node: ast.expr | None, exc: Exception) -> bool:
        if node is None:
            return True
        if isinstance(node, ast.Name):
            return (cls := _ALLOWED_EXCEPT_TYPES.get(node.id)) is not None and isinstance(exc, cls)
        if isinstance(node, ast.Tuple):
            return isinstance(exc, tuple(_ALLOWED_EXCEPT_TYPES[e.id] for e in node.elts if isinstance(e, ast.Name) and e.id in _ALLOWED_EXCEPT_TYPES))
        return False

    def _assign_subscript(self, container: Any, key: Any, value: Any) -> None:
        if isinstance(container, dict):
            self._check_container_graph(key)
            if key not in container:
                self._check_collection_size(len(container) + 1)
            container[key] = value
        elif isinstance(key, slice):
            if isinstance(container, bytearray):
                rep: Any = value if isinstance(value, (bytes, bytearray)) else bytes(self._bounded_materialize(value))
                self._check_str_size(len(container) + len(rep))
            else:
                rep = self._bounded_materialize(value)
                self._check_collection_size(len(container) + len(rep))
            container[key] = rep
        else:
            container[key] = value

    def _assign_target(self, target: ast.expr, value: Any, scope: _Scope) -> None:
        if isinstance(target, ast.Name):
            if target.id.startswith("__"):
                raise SandboxSecurityError(f"Assignment to '{target.id}' is forbidden")
            scope.set_local(target.id, value)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            items = self._bounded_materialize(value)
            stars = [i for i, e in enumerate(target.elts) if isinstance(e, ast.Starred)]
            if len(stars) > 1:
                raise SandboxError("Multiple starred expressions in assignment")
            if not stars:
                if len(items) != len(target.elts):
                    raise ValueError(f"not enough or too many values to unpack (expected {len(target.elts)}, got {len(items)})")
                for elt, item in zip(target.elts, items, strict=True):
                    self._assign_target(elt, item, scope)
            else:
                si, after = stars[0], len(target.elts) - stars[0] - 1
                if len(items) < si + after:
                    raise ValueError(f"not enough values to unpack (expected at least {si + after}, got {len(items)})")
                end_star = len(items) - after
                starred_node = target.elts[si]
                assert isinstance(starred_node, ast.Starred)
                for idx in range(si):
                    self._assign_target(target.elts[idx], items[idx], scope)
                self._assign_target(starred_node.value, items[si:end_star], scope)
                for off in range(after):
                    self._assign_target(target.elts[si + 1 + off], items[end_star + off], scope)
            return
        if isinstance(target, ast.Subscript):
            container = self._eval_expr(target.value, scope)
            if not isinstance(container, (list, dict, bytearray)):
                raise SandboxSecurityError(f"Subscript assignment not allowed on {type(container).__name__}")
            key = self._eval_slice_or_expr(target.slice, scope)
            self._assign_subscript(container, key, value)
            return
        raise SandboxSecurityError(f"Disallowed assignment target: {type(target).__name__}")

    def _exec_aug_assign(self, stmt: ast.AugAssign, scope: _Scope) -> None:
        right = self._eval_expr(stmt.value, scope)
        if isinstance(stmt.target, ast.Name):
            found, left = scope.get(stmt.target.id)
            if not found:
                raise NameError(f"name '{stmt.target.id}' is not defined")
            scope.set_local(stmt.target.id, self._apply_binop(stmt.op, left, right))
            return
        if isinstance(stmt.target, ast.Subscript):
            container = self._eval_expr(stmt.target.value, scope)
            if not isinstance(container, (list, dict, bytearray)):
                raise SandboxSecurityError(f"Augmented subscript assignment not allowed on {type(container).__name__}")
            key = self._eval_slice_or_expr(stmt.target.slice, scope)
            if isinstance(container, dict):
                self._check_container_graph(key)
            updated = self._apply_binop(stmt.op, container[key], right)
            self._assign_subscript(container, key, updated)
            return
        raise SandboxSecurityError(f"Disallowed augmented assignment target: {type(stmt.target).__name__}")

    def _eval_slice_or_expr(self, node: ast.expr, scope: _Scope) -> Any:
        if isinstance(node, ast.Slice):
            return slice(*(self._eval_expr(p, scope) if p is not None else None for p in (node.lower, node.upper, node.step)))
        return self._eval_expr(node, scope)

    def _eval_expr(self, expr: ast.expr, scope: _Scope) -> Any:
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            if expr.id.startswith("__") and expr.id != "__import__":
                raise SandboxSecurityError(f"Access to dunder name '{expr.id}' is forbidden")
            found, val = scope.get(expr.id)
            if not found:
                if expr.id == "currentProgram":
                    raise NameError("name 'currentProgram' is not defined. ghidra_exec uses ghidra.*(program_id, ...) rather than Jython currentProgram; call help().")
                raise NameError(f"name '{expr.id}' is not defined")
            return val
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            items = self._eval_sequence_elts(expr.elts, scope)
            if isinstance(expr, ast.Set):
                self._check_container_graph(items)
                return set(items)
            return tuple(items) if isinstance(expr, ast.Tuple) else items
        if isinstance(expr, ast.Dict):
            out: dict[Any, Any] = {}
            for k_node, v_node in zip(expr.keys, expr.values, strict=True):
                if k_node is None:
                    mapping = self._eval_expr(v_node, scope)
                    if not isinstance(mapping, Mapping):
                        raise TypeError("dict unpacking requires a mapping")
                    self._check_collection_size(len(out) + len(mapping))
                    out.update(mapping)
                else:
                    k, v = self._eval_expr(k_node, scope), self._eval_expr(v_node, scope)
                    self._check_container_graph(k)
                    if k not in out:
                        self._check_collection_size(len(out) + 1)
                    out[k] = v
            return out
        if isinstance(expr, ast.Subscript):
            target_obj = self._eval_expr(expr.value, scope)
            key_obj = self._eval_slice_or_expr(expr.slice, scope)
            if isinstance(target_obj, Mapping):
                self._check_container_graph(key_obj)
            return target_obj[key_obj]
        if isinstance(expr, ast.Slice):
            return self._eval_slice_or_expr(expr, scope)
        if isinstance(expr, ast.BinOp):
            return self._apply_binop(expr.op, self._eval_expr(expr.left, scope), self._eval_expr(expr.right, scope))
        if isinstance(expr, ast.UnaryOp):
            if (fn := _UNARY_OPS.get(type(expr.op))) is None:
                raise SandboxSecurityError(f"Disallowed unary operator: {type(expr.op).__name__}")
            return fn(self._eval_expr(expr.operand, scope))
        if isinstance(expr, ast.BoolOp):
            if not isinstance(expr.op, (ast.And, ast.Or)):
                raise SandboxSecurityError(f"Disallowed BoolOp: {type(expr.op).__name__}")
            is_and = isinstance(expr.op, ast.And)
            val: Any = is_and
            for sub in expr.values:
                val = self._eval_expr(sub, scope)
                if (not val) if is_and else bool(val):
                    return val
            return val
        if isinstance(expr, ast.Compare):
            left = self._eval_expr(expr.left, scope)
            for op, comp_node in zip(expr.ops, expr.comparators, strict=True):
                right = self._eval_expr(comp_node, scope)
                if isinstance(op, ast.In):
                    ok = self._safe_contains(left, right)
                elif isinstance(op, ast.NotIn):
                    ok = not self._safe_contains(left, right)
                elif (fn := _COMPARE_OPS.get(type(op))) is not None:
                    if not isinstance(op, (ast.Is, ast.IsNot)):
                        self._check_container_graph(left, right)
                    ok = fn(left, right)
                else:
                    raise SandboxSecurityError(f"Disallowed comparison operator: {type(op).__name__}")
                if not ok:
                    return False
                left = right
            return True
        if isinstance(expr, ast.IfExp):
            return self._eval_expr(expr.body if self._eval_expr(expr.test, scope) else expr.orelse, scope)
        if isinstance(expr, ast.NamedExpr):
            if not isinstance(expr.target, ast.Name):
                raise SandboxSecurityError(f"Disallowed walrus target: {type(expr.target).__name__}")
            if expr.target.id.startswith("__"):
                raise SandboxSecurityError(f"Access to dunder name '{expr.target.id}' is forbidden")
            val = self._eval_expr(expr.value, scope)
            target_scope = scope
            while target_scope.is_comprehension and target_scope.parent is not None:
                target_scope = target_scope.parent
            target_scope.set_local(expr.target.id, val)
            return val
        if isinstance(expr, ast.Attribute):
            return self._eval_attribute(expr, scope)
        if isinstance(expr, ast.Call):
            return self._eval_call(expr, scope)
        if isinstance(expr, ast.JoinedStr):
            parts, total_len = [], 0
            for vn in expr.values:
                if isinstance(vn, ast.Constant) and isinstance(vn.value, str):
                    part = vn.value
                elif isinstance(vn, ast.FormattedValue):
                    part = self._eval_formatted_value(vn, scope)
                else:
                    raise SandboxSecurityError("Unsupported JoinedStr component")
                total_len += len(part)
                self._check_str_size(total_len)
                parts.append(part)
            return "".join(parts)
        if isinstance(expr, ast.FormattedValue):
            return self._eval_formatted_value(expr, scope)
        if isinstance(expr, ast.Lambda):
            return self._make_sandbox_fn("<lambda>", expr.args, expr.body, scope, is_lambda=True)
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            gen = self._iter_comprehension(expr.generators, scope, lambda s: self._eval_expr(expr.elt, s))
            if isinstance(expr, ast.GeneratorExp):
                return _SandboxGenerator(gen)
            if isinstance(expr, ast.ListComp):
                return self._bounded_materialize(gen)
            out_set: set[Any] = set()
            for item in gen:
                self._check_collection_size(len(out_set) + 1)
                out_set.add(item)
            return out_set
        if isinstance(expr, ast.DictComp):
            out_dict: dict[Any, Any] = {}
            for k, v in self._iter_comprehension(expr.generators, scope, lambda s: (self._eval_expr(expr.key, s), self._eval_expr(expr.value, s))):
                if k not in out_dict:
                    self._check_collection_size(len(out_dict) + 1)
                out_dict[k] = v
            return out_dict
        raise SandboxSecurityError(f"Disallowed expression: {type(expr).__name__}")

    def _eval_attribute(self, expr: ast.Attribute, scope: _Scope) -> Any:
        attr = expr.attr
        if attr in ("__doc__", "__name__"):
            obj = self._eval_expr(expr.value, scope)
            if attr == "__doc__" and isinstance(obj, _ApiCallable):
                return obj.doc_summary()
            if attr == "__name__":
                if isinstance(obj, _SafeType):
                    return obj._name
                if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
                    return obj.type_obj.__name__
                if isinstance(obj, type):
                    return obj.__name__
            raise SandboxSecurityError(f"Access to private attribute '{attr}' is forbidden")
        if attr.startswith("_"):
            raise SandboxSecurityError(f"Access to private attribute '{attr}' is forbidden")
        obj = self._eval_expr(expr.value, scope)
        if isinstance(obj, _Namespace):
            return obj._lookup(attr)
        if (found := self._lookup_safe_attr(obj, attr)) is not _MISSING_DEFAULT:
            return found
        basic = (str, bytes, bytearray, list, dict, tuple, set, frozenset, int, float, bool, type(None))
        if isinstance(obj, basic) and not hasattr(type(obj), attr):
            raise AttributeError(f"'{type(obj).__name__}' object has no attribute '{attr}'")
        if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None and not hasattr(obj.type_obj, attr):
            raise AttributeError(f"type object '{obj.type_obj.__name__}' has no attribute '{attr}'")
        raise SandboxSecurityError(f"Attribute access '{type(obj).__name__}.{attr}' is forbidden in sandbox")

    def _eval_call(self, expr: ast.Call, scope: _Scope) -> Any:
        self._step()
        callee = self._eval_expr(expr.func, scope)
        if not isinstance(callee, _SANDBOX_CALLABLE_TYPES):
            raise SandboxSecurityError(f"Calling object of type '{type(callee).__name__}' is forbidden in sandbox")
        call_args = self._eval_sequence_elts(expr.args, scope)
        call_kwargs: dict[str, Any] = {}
        for kw in expr.keywords:
            if kw.arg is None:
                mapping = self._eval_expr(kw.value, scope)
                if not isinstance(mapping, Mapping):
                    raise TypeError("keyword unpacking requires a mapping")
                for k, v in mapping.items():
                    if not isinstance(k, str):
                        raise TypeError("keywords must be strings")
                    call_kwargs[k] = v
            else:
                call_kwargs[kw.arg] = self._eval_expr(kw.value, scope)
        return callee(*call_args, **call_kwargs)

    def _eval_sequence_elts(self, elts: list[ast.expr], scope: _Scope) -> list[Any]:
        out: list[Any] = []
        for elt in elts:
            if isinstance(elt, ast.Starred):
                unpacked = self._bounded_materialize(self._eval_expr(elt.value, scope))
                self._check_collection_size(len(out) + len(unpacked))
                out.extend(unpacked)
            else:
                self._check_collection_size(len(out) + 1)
                out.append(self._eval_expr(elt, scope))
        return out

    def _eval_formatted_value(self, node: ast.FormattedValue, scope: _Scope) -> str:
        val = self._eval_expr(node.value, scope)
        if node.conversion == 115:
            val = self._safe_str(val)
        elif node.conversion == 114:
            val = self._safe_repr(val)
        elif node.conversion == 97:
            self._estimate_render_chars(val, for_repr=True)
            val = self._checked_str(ascii(val))
        if node.format_spec is not None:
            spec = self._eval_expr(node.format_spec, scope)
            if not isinstance(spec, str):
                raise TypeError("format_spec must be a str")
            _validate_format_spec(spec)
            rendered_val: Any = val if isinstance(val, (int, float, str, bool)) else self._safe_str(val)
            if isinstance(rendered_val, int) and not isinstance(rendered_val, bool):
                self._check_str_size(max(2, rendered_val.bit_length() + 4))
            elif isinstance(rendered_val, str):
                self._check_str_size(len(rendered_val))
            res = format(rendered_val, spec)
        else:
            res = self._safe_str(val)
        self._check_str_size(len(res))
        return res

    def _iter_comprehension(self, generators: list[ast.comprehension], outer_scope: _Scope, produce: Callable[[_Scope], Any]) -> Iterator[Any]:
        first_iter, comp_scope = self._eval_expr(generators[0].iter, outer_scope), _Scope({}, parent=outer_scope, is_comprehension=True)

        def _recurse(gen_idx: int, current_iter: Any) -> Iterator[Any]:
            gen = generators[gen_idx]
            for item in current_iter:
                self._step()
                self._assign_target(gen.target, item, comp_scope)
                if not all(self._eval_expr(cond, comp_scope) for cond in gen.ifs):
                    continue
                if gen_idx + 1 < len(generators):
                    yield from _recurse(gen_idx + 1, self._eval_expr(generators[gen_idx + 1].iter, comp_scope))
                else:
                    yield produce(comp_scope)

        return _recurse(0, first_iter)

    def _lookup_safe_attr(self, obj: Any, attr: str) -> Any:
        if isinstance(obj, _Namespace):
            return obj._entries.get(attr, obj._aliases.get(attr, _MISSING_DEFAULT))
        if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None and attr in (cm := self._safe_type_methods.get(obj.type_obj, {})):
            return _SafeBuiltin(f"{obj.name}.{attr}", cm[attr])
        if isinstance(obj, _SafeHash):
            if attr == "name":
                return obj._name
            if attr in ("digest_size", "block_size"):
                return getattr(obj._hasher, attr)
        if attr in (tm := self._safe_methods.get(type(obj), {})):
            return _BoundSafeMethod(obj, attr, tm[attr])
        return _MISSING_DEFAULT

    def _apply_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if (simple := _SIMPLE_BINOPS.get(type(op))) is not None:
            return simple(left, right)
        if isinstance(op, ast.Sub):
            if isinstance(left, int) and isinstance(right, int):
                res = left - right
                if res.bit_length() > _MAX_INT_BITS:
                    raise SandboxError(f"Integer subtraction result exceeds safe bit limit ({_MAX_INT_BITS} bits)")
                return res
            return left - right
        if isinstance(op, ast.Add):
            if isinstance(left, int) and isinstance(right, int):
                res = left + right
                if res.bit_length() > _MAX_INT_BITS:
                    raise SandboxError(f"Integer addition result exceeds safe bit limit ({_MAX_INT_BITS} bits)")
                return res
            if isinstance(left, (list, tuple, collections.deque)) and isinstance(right, (list, tuple, collections.deque)):
                self._check_collection_size(len(left) + len(right))
            elif isinstance(left, (bytes, bytearray)) and isinstance(right, (bytes, bytearray)):
                self._check_bytes_size(len(left) + len(right))
            elif isinstance(left, (str, bytes, bytearray)) and isinstance(right, (str, bytes, bytearray)):
                self._check_str_size(len(left) + len(right))
            return left + right
        if isinstance(op, ast.Mult):
            if isinstance(left, int) and isinstance(right, int):
                if left != 0 and right != 0 and (left.bit_length() + right.bit_length() - 1) > _MAX_INT_BITS:
                    raise SandboxError(f"Integer multiplication result exceeds safe bit limit ({_MAX_INT_BITS} bits)")
                res = left * right
                if res.bit_length() > _MAX_INT_BITS:
                    raise SandboxError(f"Integer multiplication result exceeds safe bit limit ({_MAX_INT_BITS} bits)")
                return res
            seq, n = (left, right) if isinstance(right, int) else ((right, left) if isinstance(left, int) else (None, 0))
            if seq is not None and n > 0:
                if isinstance(seq, (list, tuple, collections.deque)):
                    self._check_collection_size(len(seq) * n)
                elif isinstance(seq, str):
                    self._check_str_size(len(seq) * n)
                elif isinstance(seq, (bytes, bytearray)):
                    self._check_str_size(len(seq) * n)
                    self._check_bytes_size(len(seq) * n)
            return left * right
        if isinstance(op, ast.Mod):
            if isinstance(left, (str, bytes, bytearray)):
                return self._safe_percent_format(left, right)
            return left % right
        if isinstance(op, ast.Pow):
            if isinstance(right, (int, float)) and abs(right) > _MAX_POW_EXPONENT:
                raise SandboxError(f"Exponent {right} exceeds maximum allowed ({_MAX_POW_EXPONENT})")
            if isinstance(left, int) and isinstance(right, int) and right > 0:
                if abs(left) > 1 and (max(1, abs(left).bit_length() - 1) * right) > _MAX_INT_BITS:
                    raise SandboxError("Integer exponentiation result exceeds safe bit limit")
                res = left**right
                if res.bit_length() > _MAX_INT_BITS:
                    raise SandboxError("Integer exponentiation result exceeds safe bit limit")
                return res
            return left**right
        if isinstance(op, ast.BitOr):
            if (isinstance(left, dict) and isinstance(right, dict)) or (isinstance(left, set) and isinstance(right, set)):
                self._check_collection_size(len(left) + len(right))
            return left | right
        if isinstance(op, ast.LShift):
            if isinstance(right, int) and not 0 <= right <= _MAX_LSHIFT_BITS:
                raise SandboxError(f"Shift count {right} outside allowed range (0..{_MAX_LSHIFT_BITS})")
            if isinstance(left, int) and isinstance(right, int):
                if left != 0 and left.bit_length() + right > _MAX_INT_BITS:
                    raise SandboxError("Integer shift result exceeds safe bit limit")
                res = left << right
                if res.bit_length() > _MAX_INT_BITS:
                    raise SandboxError("Integer shift result exceeds safe bit limit")
                return res
            return left << right
        raise SandboxSecurityError(f"Disallowed binary operator: {type(op).__name__}")


def execute_sandbox_script(
    code: str, *, ghidra_api: Mapping[str, Callable[..., Any]],
    triage_api: Mapping[str, Callable[..., Any]] | None = None,
    wasm_api: Mapping[str, Callable[..., Any]] | None = None,
    js_api: Mapping[str, Callable[..., Any]] | None = None,
    api_docs: Mapping[str, str] | None = None, parallel_workers: int = 8,
    limits: SandboxLimits | None = None,
    extra_namespaces: Mapping[str, Mapping[str, Callable[..., Any]]] | None = None,
    program_id: str | None = None,
    isolate_process: bool | None = None,
) -> dict[str, Any]:
    """Parse, statically validate, and execute ``code`` inside the AST sandbox."""
    if not isinstance(code, str):
        raise SandboxError("code must be a string")
    if len(code) > _MAX_SOURCE_CHARS:
        raise SandboxError(f"Sandbox script length {len(code)} exceeds maximum allowed ({_MAX_SOURCE_CHARS})")
    if program_id is not None and not isinstance(program_id, str):
        raise ToolInputError("program_id must be a string or None")
    effective_limits, start = limits or SandboxLimits(), time.monotonic()
    try:
        tree = ast.parse(code, mode="exec")
    except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
        raise SandboxError(f"Syntax error in sandbox script: {exc}") from exc
    _validate_ast(tree)

    effective_extra: dict[str, Mapping[str, Callable[..., Any]]] | None = dict(extra_namespaces) if extra_namespaces else None
    for ns_name, ns_api in (("wasm", wasm_api), ("js", js_api)):
        if ns_api:
            effective_extra = {ns_name: ns_api} if effective_extra is None else {ns_name: ns_api, **effective_extra}

    if isolate_process is not None:
        use_isolate = bool(isolate_process)
    else:
        raw_iso = os.environ.get("GHIDRA_MCP_SANDBOX_ISOLATE", "1").strip().lower()
        use_isolate = raw_iso not in {"0", "false", "no", "off"}

    if use_isolate:
        from .sandbox_worker import execute_isolated_sandbox_script

        return execute_isolated_sandbox_script(
            code,
            ghidra_api=ghidra_api,
            triage_api=triage_api,
            api_docs=api_docs,
            parallel_workers=parallel_workers,
            limits=effective_limits,
            extra_namespaces=effective_extra,
            program_id=program_id,
        )

    evaluator = _SandboxEvaluator(
        ghidra_api=ghidra_api, triage_api=triage_api, api_docs=api_docs,
        parallel_workers=parallel_workers, limits=effective_limits, extra_namespaces=effective_extra,
        program_id=program_id,
    )
    evaluator._source_lines = code.splitlines()
    with audit_sandbox_execution(), obs_span("sandbox.exec") as sandbox_span:
        dl_tok = _SANDBOX_DEADLINE.set(evaluator._deadline)
        ev_tok = _SANDBOX_CANCEL_EVENTS.set((evaluator._cancel_event,))
        try:
            raw_result = evaluator.execute(tree)
            evaluator.check_timeout()
            safe_raw = evaluator._json_safe_for_eval(raw_result)
            evaluator.check_timeout()
            safe_result, result_truncated, result_total_bytes = _truncate_result_payload(
                safe_raw, effective_limits.max_result_bytes
            )
            evaluator.check_timeout()
        finally:
            evaluator._cancel_event.set()
            _SANDBOX_CANCEL_EVENTS.reset(ev_tok)
            _SANDBOX_DEADLINE.reset(dl_tok)
            steps, total_sub_calls = evaluator.steps, evaluator.total_sub_calls
            record_sandbox_stats(steps, total_sub_calls)
            if sandbox_span is not None:
                try:
                    sandbox_span.set_attribute("sandbox.steps", steps)
                    sandbox_span.set_attribute("sandbox.sub_calls", total_sub_calls)
                    if top_tools := evaluator.top_sub_tools(10):
                        sandbox_span.set_attribute(
                            "sandbox.top_sub_tools", json.dumps(top_tools, ensure_ascii=False, separators=(",", ":"))
                        )
                except Exception:
                    pass
    is_truncated = evaluator.truncated or result_truncated
    payload: dict[str, Any] = {
        "ok": True,
        "result": safe_result,
        "logs": evaluator.logs,
        "steps": evaluator.steps,
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 3),
        "truncated": is_truncated,
    }
    if result_truncated:
        payload["total_bytes"] = result_total_bytes
    if (sub_errors := evaluator.sub_errors_summary()) is not None:
        payload["sub_errors"] = sub_errors
        payload["has_sub_errors"] = True
        payload["analysis_status"] = "partial"
    elif is_truncated:
        payload["analysis_status"] = "partial"
    else:
        payload["analysis_status"] = "complete"
    return payload
