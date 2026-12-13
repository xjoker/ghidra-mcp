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
from concurrent.futures import (
    FIRST_COMPLETED,
    Future,
    ThreadPoolExecutor,
    TimeoutError as FutureTimeoutError,
    wait as futures_wait,
)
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
import os
import re
from .audit_log import audit_sandbox_execution, record_sandbox_step_audit
try:
    from re import _parser as _re_parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]
import string
import struct
import threading
import time
from typing import Any
import zlib

from .observability import record_sandbox_stats, span as obs_span


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    max_steps: int = 250_000
    timeout_seconds: float = 30.0
    max_output_chars: int = 32_000
    max_collection_items: int = 50_000


class SandboxError(RuntimeError):
    """Base error for sandbox parsing, runtime, or resource-limit failures."""


class SandboxSecurityError(SandboxError):
    """Raised when a script attempts a disallowed AST construct or escape."""


class SandboxTimeoutError(SandboxError):
    """Raised when a script exceeds its wall-clock ``timeout_seconds`` limit."""


# Built-in runtime exception types raised by user-script code whose message is
# annotated with the offending script line number and source snippet.  Only
# exact types are annotated (subclasses such as ``ToolInputError`` keep their
# original message contract untouched).
_LINENO_ANNOTATE_TYPES: frozenset[type[BaseException]] = frozenset(
    {
        TypeError,
        ValueError,
        KeyError,
        IndexError,
        AttributeError,
        ZeroDivisionError,
        NameError,
        UnboundLocalError,
        OverflowError,
        LookupError,
        ArithmeticError,
        UnicodeError,
    }
)
_LINENO_ATTR = "_sandbox_script_lineno"
_LINENO_DONE_ATTR = "_sandbox_script_lineno_done"
_SNIPPET_MAX_CHARS = 120
_MAX_STEPS_HINT = (
    "Hint: avoid iterating thousands of instructions in Python; use "
    "ghidra.disassemble_range(..., filter_pattern=...) or "
    "ghidra.inspect(program_id, kind='call_sites', target=...) to filter natively."
)


def _mark_exc_lineno(exc: BaseException, node: ast.AST) -> None:
    """Record the innermost script statement that raised ``exc`` (first wins)."""
    if type(exc) not in _LINENO_ANNOTATE_TYPES:
        return
    if getattr(exc, _LINENO_ATTR, None) is not None:
        return
    lineno = getattr(node, "lineno", None)
    if not isinstance(lineno, int):
        return
    try:
        setattr(exc, _LINENO_ATTR, (lineno, node))
    except (AttributeError, TypeError):
        pass


def _script_snippet(lineno: int, node: ast.AST, source_lines: list[str] | None) -> str:
    text = ""
    if source_lines is not None and 1 <= lineno <= len(source_lines):
        text = source_lines[lineno - 1].strip()
    if not text:
        try:
            unparsed = ast.unparse(node)
        except Exception:  # pragma: no cover - defensive
            unparsed = ""
        text = unparsed.strip().splitlines()[0].strip() if unparsed.strip() else ""
    text = " ".join(text.split())
    if len(text) > _SNIPPET_MAX_CHARS:
        text = text[: _SNIPPET_MAX_CHARS - 3] + "..."
    return text


def _annotate_exc_lineno(exc: BaseException, source_lines: list[str] | None) -> None:
    """Rewrite ``exc`` message in place to include script line + snippet."""
    marker = getattr(exc, _LINENO_ATTR, None)
    if marker is None or getattr(exc, _LINENO_DONE_ATTR, False):
        return
    lineno, node = marker
    snippet = _script_snippet(lineno, node, source_lines)
    if isinstance(exc, KeyError) and len(exc.args) == 1:
        original = repr(exc.args[0])
    else:
        original = str(exc)
    where = f"line {lineno}" + (f" (`{snippet}`)" if snippet else "")
    message = f"{type(exc).__name__} at {where}: {original}"
    try:
        exc.args = (message,)
        setattr(exc, _LINENO_DONE_ATTR, True)
    except (AttributeError, TypeError):  # pragma: no cover - defensive
        pass


_MAX_CALL_DEPTH = 32
_MAX_AST_DEPTH = 128
_MAX_REGEX_PATTERN_LEN = 2_000
_MAX_REGEX_INPUT_LEN = 65_536
_MAX_FORMAT_SPEC_LEN = 32
_MAX_FORMAT_WIDTH = 10_000
_MAX_POW_EXPONENT = 1_000
_MAX_LSHIFT_BITS = 1_024
_TIMEOUT_CHECK_STRIDE = 256
_MAX_HASH_INPUT_BYTES = 1_048_576
_MAX_MEMORY_READ_BYTES = 1_048_576
_MAX_MEMORY_BATCH_ITEMS = 2_000
_MAX_MEMORY_BATCH_TOTAL_BYTES = 4 * 1_048_576
_MAX_COPY_DEPTH = 64

_SANDBOX_POOL_LOCK = threading.Lock()
_SANDBOX_POOL: ThreadPoolExecutor | None = None
_SANDBOX_POOL_MAX_WORKERS: int = max(8, min(32, os.cpu_count() or 8))


def _shutdown_sandbox_pool() -> None:
    global _SANDBOX_POOL
    with _SANDBOX_POOL_LOCK:
        pool = _SANDBOX_POOL
        _SANDBOX_POOL = None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


atexit.register(_shutdown_sandbox_pool)


def _get_sandbox_pool() -> ThreadPoolExecutor:
    global _SANDBOX_POOL
    pool = _SANDBOX_POOL
    if pool is not None:
        return pool
    with _SANDBOX_POOL_LOCK:
        pool = _SANDBOX_POOL
        if pool is None:
            pool = ThreadPoolExecutor(
                max_workers=_SANDBOX_POOL_MAX_WORKERS,
                thread_name_prefix="ghidra-sandbox",
            )
            _SANDBOX_POOL = pool
        return pool

_ALLOWED_HASH_ALGORITHMS: frozenset[str] = frozenset(
    {
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha3_224",
        "sha3_256",
        "sha3_384",
        "sha3_512",
        "blake2b",
        "blake2s",
    }
)

_ALLOWED_EXCEPT_TYPES: dict[str, type[Exception]] = {
    "Exception": Exception,
    "ValueError": ValueError,
    "KeyError": KeyError,
    "TypeError": TypeError,
    "NameError": NameError,
    "IndexError": IndexError,
    "RuntimeError": RuntimeError,
    "ZeroDivisionError": ZeroDivisionError,
    "AttributeError": AttributeError,
}

_ALLOWED_TEXT_ENCODINGS: frozenset[str] = frozenset(
    {"utf-8", "utf8", "ascii", "latin-1", "latin1"}
)
_ALLOWED_TEXT_ERRORS: frozenset[str] = frozenset({"strict", "replace", "ignore"})

_CONCURRENCY_BLOCKED_MODULES: frozenset[str] = frozenset(
    {
        "concurrent",
        "concurrent.futures",
        "threading",
        "multiprocessing",
        "asyncio",
    }
)

_PARALLEL_HINT = (
    " Use built-in parallel(lambda x: ..., items, max_workers=8, ignore_errors=True)."
)

_SANDBOX_COOKBOOK_LINES: tuple[str, ...] = (
    "# Cookbook 1: res = parallel(lambda a: ghidra.decompile(pid, a), addrs[:16], max_workers=8, ignore_errors=True)",
    "# Cookbook 2: raw = ghidra.memory_read_bytes(pid, addr, 64)  # returns bytes",
    "# Cookbook 3: hits = ghidra.search(pid, 'strings', query='key', limit=50)",
)

_FACADE_ONLY_KWARGS: frozenset[str] = frozenset({"focus", "triage"})


def _forbidden_import_message(module_name: Any, *, from_import: bool = False) -> str:
    base = (
        f"Importing from module '{module_name}' is forbidden in sandbox"
        if from_import
        else f"Importing module '{module_name}' is forbidden in sandbox"
    )
    if isinstance(module_name, str):
        top = module_name.split(".", 1)[0]
        if module_name in _CONCURRENCY_BLOCKED_MODULES or top in _CONCURRENCY_BLOCKED_MODULES:
            return base + _PARALLEL_HINT
    return base


_ALLOWED_IMPORT_MODULES: frozenset[str] = frozenset(
    {
        "json",
        "re",
        "math",
        "struct",
        "base64",
        "zlib",
        "collections",
        "itertools",
        "functools",
        "hashlib",
        "binascii",
        "string",
        "typing",
        "heapq",
        "bisect",
        "copy",
        "ghidra",
        "triage",
    }
)

_GHIDRA_KWARG_ALIASES: dict[str, tuple[str, ...]] = {
    "query": ("contains", "hex_pattern"),
    "pattern": ("hex_pattern", "contains"),
    "hex": ("hex_pattern",),
    "bytes_hex": ("hex_pattern",),
    "filter": ("contains",),
    "search": ("contains",),
    "target": ("address", "start_address"),
    "addr": ("address", "start_address"),
    "start_address": ("address",),
    "address": ("start_address",),
    "count": ("limit", "max_results", "length"),
    "max_results": ("limit",),
    "limit": ("max_results",),
    "size": ("length",),
    "num_bytes": ("length",),
}

# kind -> (candidate_tool_names, query_param_name, default_extra_kwargs)
_GHIDRA_SEARCH_ROUTES: dict[str, tuple[tuple[str, ...], str | None, dict[str, Any]]] = {
    "functions": (("functions_list", "list_functions"), "contains", {}),
    "funcs": (("functions_list", "list_functions"), "contains", {}),
    "strings": (("strings_list",), "contains", {}),
    "string": (("strings_list",), "contains", {}),
    "symbols": (("symbols_list",), "contains", {}),
    "symbol": (("symbols_list",), "contains", {}),
    "objc_classes": (("objc_classes",), "contains", {}),
    "swift_types": (("swift_types",), "contains", {}),
    "imports": (("imports_exports_list", "imports_list"), "contains", {"kind": "imports"}),
    "exports": (("imports_exports_list", "exports_list"), "contains", {"kind": "exports"}),
    "imports_exports": (("imports_exports_list",), "contains", {}),
    "memory": (("memory_search",), "hex_pattern", {}),
    "bytes": (("memory_search",), "hex_pattern", {}),
    "immediate": (("memory_search_immediate",), "value", {}),
    "constant": (("memory_search_constant", "memory_search_immediate"), "value", {}),
    "constants": (("memory_search_constant", "memory_search_immediate"), "value", {}),
    "rtti": (("rtti_classes",), "contains", {}),
    "syscalls": (("linux_syscalls_list",), "contains", {}),
    "jni_natives": (("jni_natives",), None, {}),
    "data": (("data_list",), "contains_type", {}),
    "blocks": (("memory_blocks_list",), None, {}),
    "data_types": (("data_types_list",), "contains", {}),
    "comments": (("comments_list",), None, {}),
    "bookmarks": (("bookmarks_list",), None, {}),
}

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.Expr,
    ast.Import,
    ast.ImportFrom,
    ast.alias,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.If,
    ast.For,
    ast.While,
    ast.Break,
    ast.Continue,
    ast.Pass,
    ast.FunctionDef,
    ast.Return,
    ast.Try,
    ast.ExceptHandler,
    ast.Constant,
    ast.Name,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.Subscript,
    ast.Slice,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.Call,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.Starred,
    ast.Lambda,
    ast.Attribute,
    ast.arguments,
    ast.arg,
    ast.keyword,
    ast.Load,
    ast.Store,
    # Operators
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.BitOr,
    ast.BitXor,
    ast.BitAnd,
    ast.LShift,
    ast.RShift,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.Invert,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
)


class _BreakSignal(BaseException):
    pass


class _ContinueSignal(BaseException):
    pass


class _ReturnSignal(BaseException):
    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value


class _Scope:
    __slots__ = ("values", "parent")

    def __init__(self, values: dict[str, Any], parent: _Scope | None = None) -> None:
        self.values = values
        self.parent = parent

    def get(self, name: str) -> tuple[bool, Any]:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.values:
                return True, scope.values[name]
            scope = scope.parent
        return False, None

    def set_local(self, name: str, value: Any) -> None:
        self.values[name] = value


class _SafeBuiltin:
    __slots__ = ("name", "fn", "type_obj")

    def __init__(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        type_obj: type | None = None,
    ) -> None:
        self.name = name
        self.fn = fn
        self.type_obj = type_obj

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.fn(*args, **kwargs)

    def __repr__(self) -> str:
        return f"<sandbox builtin {self.name}>"


def _extract_callable_params(
    fn: Callable[..., Any],
    doc: str | None = None,
) -> tuple[frozenset[str], tuple[str, ...]]:
    """Return ``(accepted_param_names, positional_param_names)`` for a callable.

    Falls back to parsing the signature from ``doc`` when ``fn`` is a generic
    ``(*args, **kwargs)`` proxy wrapper (as constructed by ``facade.py``).
    """
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        sig = None

    if sig is not None:
        explicit: list[str] = []
        positional: list[str] = []
        for param in sig.parameters.values():
            if param.kind in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            ):
                continue
            explicit.append(param.name)
            if param.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            ):
                positional.append(param.name)
        if explicit:
            return frozenset(explicit), tuple(positional)

    if isinstance(doc, str) and "(" in doc and ")" in doc:
        start = doc.find("(")
        depth = 0
        end = -1
        for idx in range(start, len(doc)):
            ch = doc[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end > start:
            sig_fragment = doc[start : end + 1]
            try:
                parsed = ast.parse(f"def _f{sig_fragment}: pass")
                func_def = parsed.body[0]
                if isinstance(func_def, ast.FunctionDef):
                    args_node = func_def.args
                    pos_names = [a.arg for a in args_node.posonlyargs] + [
                        a.arg for a in args_node.args
                    ]
                    kwonly_names = [a.arg for a in args_node.kwonlyargs]
                    all_names = pos_names + kwonly_names
                    if all_names:
                        return frozenset(all_names), tuple(pos_names)
            except SyntaxError:
                pass

    return frozenset(), ()


class _ApiCallable:
    __slots__ = (
        "name",
        "fn",
        "_evaluator",
        "_doc",
        "_accepted_params",
        "_positional_params",
        "_kwarg_aliases",
    )

    def __init__(
        self,
        name: str,
        fn: Callable[..., Any],
        evaluator: _SandboxEvaluator,
        *,
        doc: str | None = None,
        kwarg_aliases: Mapping[str, str | tuple[str, ...]] | None = None,
    ) -> None:
        self.name = name
        self.fn = fn
        self._evaluator = evaluator
        self._doc = doc
        self._accepted_params, self._positional_params = _extract_callable_params(fn, doc)
        self._kwarg_aliases: dict[str, tuple[str, ...]] = {}
        if kwarg_aliases:
            for k, v in kwarg_aliases.items():
                self._kwarg_aliases[k] = (v,) if isinstance(v, str) else tuple(v)

    def _signature_hint(self) -> str:
        if isinstance(self._doc, str) and self._doc.strip():
            first_line = self._doc.strip().splitlines()[0].strip()
            if "(" in first_line and ")" in first_line:
                return first_line
        try:
            sig = inspect.signature(self.fn)
            if sig.parameters and not all(
                p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
                for p in sig.parameters.values()
            ):
                return f"{self.name}{sig}"
        except (TypeError, ValueError):
            pass
        if self._positional_params:
            return f"{self.name}({', '.join(self._positional_params)})"
        if self._accepted_params:
            return f"{self.name}({', '.join(sorted(self._accepted_params))})"
        return f"{self.name}(...)"

    def _translate_kwargs(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> dict[str, Any]:
        if not kwargs:
            return kwargs
        if not self._accepted_params:
            return kwargs
        positional_bound = set(self._positional_params[: len(args)])
        translated = dict(kwargs)
        # Auto-unpack args={...} when target callable does not accept an `args` param.
        if (
            "args" in translated
            and isinstance(translated["args"], Mapping)
            and "args" not in self._accepted_params
        ):
            nested = dict(translated.pop("args"))
            for k, v in nested.items():
                if isinstance(k, str):
                    translated.setdefault(k, v)
        # Strip facade-only kwargs (`focus`, `triage`) if target does not accept them.
        for facade_key in _FACADE_ONLY_KWARGS:
            if facade_key in translated and facade_key not in self._accepted_params:
                translated.pop(facade_key, None)
        if self._kwarg_aliases:
            for alias_key, canonical_keys in self._kwarg_aliases.items():
                if alias_key in translated and alias_key not in self._accepted_params:
                    for canonical_key in canonical_keys:
                        if (
                            canonical_key in self._accepted_params
                            and canonical_key not in translated
                            and canonical_key not in positional_bound
                        ):
                            translated[canonical_key] = translated.pop(alias_key)
                            break
        return translated

    def doc_summary(self) -> str:
        """Sanitized read-only ``signature — summary`` string for introspection."""
        sig_line = self._signature_hint()
        if not sig_line.startswith(self.name):
            short = self.name.rsplit(".", 1)[-1]
            if sig_line.startswith(short + "("):
                sig_line = self.name.rsplit(".", 1)[0] + "." + sig_line
        summary = ""
        doc_src = self._doc if isinstance(self._doc, str) and self._doc.strip() else None
        if doc_src is None:
            raw = getattr(self.fn, "__doc__", None)
            doc_src = raw if isinstance(raw, str) and raw.strip() else None
        if doc_src is not None:
            for line in doc_src.strip().splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped == sig_line or (
                    "(" in stripped and stripped.split("(", 1)[0].endswith(self.name.rsplit(".", 1)[-1])
                ):
                    # Signature-like line; strip it but keep any trailing summary.
                    for sep in (" — ", " - ", " -- "):
                        if sep in stripped:
                            summary = stripped.split(sep, 1)[1].strip()
                            break
                    if summary:
                        break
                    continue
                summary = stripped
                break
        summary = " ".join(summary.split())
        if len(summary) > 200:
            summary = summary[:197] + "..."
        return f"{sig_line} — {summary}" if summary else sig_line

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._evaluator.check_timeout()
        effective_kwargs = self._translate_kwargs(args, kwargs)
        self._evaluator.mark_sub_tool_start(self.name)
        t0 = time.monotonic()
        wall_start = time.time()
        step_idx = int(getattr(self._evaluator, "steps", 0))
        try:
            result = self.fn(*args, **effective_kwargs)
        except BaseException as exc:
            wall_end = time.time()
            self._evaluator.record_api_call(self.name, (time.monotonic() - t0) * 1000.0)
            out_exc: BaseException = exc
            if isinstance(exc, TypeError):
                sig_line = self._signature_hint()
                hints = [f"Signature: {sig_line}"]
                if (
                    args
                    and isinstance(args[0], str)
                    and args[0].strip().lower().startswith("0x")
                    and self._positional_params
                    and self._positional_params[0] == "program_id"
                ):
                    hints.append("Hint: first argument is program_id")
                out_exc = TypeError(f"{exc} | {'; '.join(hints)}")
            self._evaluator.record_sub_error(
                self.name, type(out_exc).__name__, str(out_exc)
            )
            record_sandbox_step_audit(
                step_index=step_idx,
                tool=self.name,
                started_at=wall_start,
                ended_at=wall_end,
                args=args,
                kwargs=effective_kwargs,
                status="error",
                error_type=type(out_exc).__name__,
                error_message=str(out_exc),
            )
            if out_exc is not exc:
                raise out_exc from exc
            raise
        wall_end = time.time()
        self._evaluator.record_api_call(self.name, (time.monotonic() - t0) * 1000.0)
        record_sandbox_step_audit(
            step_index=step_idx,
            tool=self.name,
            started_at=wall_start,
            ended_at=wall_end,
            args=args,
            kwargs=effective_kwargs,
            output=result,
            status="ok",
        )
        return result

    def __repr__(self) -> str:
        return f"<sandbox api {self.name}>"


class _BoundSafeMethod:
    __slots__ = ("target", "name", "handler")

    def __init__(self, target: Any, name: str, handler: Callable[..., Any]) -> None:
        self.target = target
        self.name = name
        self.handler = handler

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.handler(self.target, *args, **kwargs)

    def __repr__(self) -> str:
        return f"<sandbox method {type(self.target).__name__}.{self.name}>"


class _Namespace:
    __slots__ = ("_ns_name", "_entries", "_aliases")

    def __init__(
        self,
        ns_name: str,
        entries: Mapping[str, Any],
        *,
        aliases: Mapping[str, Any] | None = None,
    ) -> None:
        self._ns_name = ns_name
        self._entries = dict(entries)
        self._aliases = dict(aliases) if aliases else {}

    def _lookup(self, attr: str) -> Any:
        if attr.startswith("_"):
            raise SandboxSecurityError(f"Access to private attribute '{attr}' is forbidden")
        if attr in self._entries:
            return self._entries[attr]
        if attr in self._aliases:
            return self._aliases[attr]
        available = sorted(
            k for k in {*self._entries, *self._aliases} if not k.startswith("_")
        )
        suggestions = difflib.get_close_matches(attr, available, n=3, cutoff=0.45)
        hint = (
            f" Did you mean: {', '.join(f'{self._ns_name}.{m}' for m in suggestions)}?"
            if suggestions
            else ""
        )
        raise SandboxError(
            f"Unknown API '{self._ns_name}.{attr}'.{hint} Call help() to list available APIs."
        )

    def __repr__(self) -> str:
        return f"<sandbox namespace {self._ns_name}>"


class _SafeMatch:
    """Safe wrapper around ``re.Match`` exposing only pure match accessors."""

    __slots__ = ("_match",)

    def __init__(self, match: re.Match[str]) -> None:
        self._match = match

    def __getitem__(self, key: int | str) -> Any:
        return self._match[key]

    def __bool__(self) -> bool:
        return True

    def _to_dict(self) -> dict[str, Any]:
        return {
            "match": self._match.group(0),
            "groups": list(self._match.groups()),
            "groupdict": self._match.groupdict(),
            "span": [self._match.start(), self._match.end()],
        }

    def __repr__(self) -> str:
        return f"<sandbox match span={self._match.span()!r} match={self._match.group(0)!r}>"


class _SafeRegex:
    """Safe wrapper around a ReDoS-validated compiled ``re.Pattern``."""

    __slots__ = ("_pattern", "_evaluator")

    def __init__(self, pattern: re.Pattern[str], evaluator: _SandboxEvaluator) -> None:
        self._pattern = pattern
        self._evaluator = evaluator

    def __repr__(self) -> str:
        return f"<sandbox regex {self._pattern.pattern!r}>"


class _SafeHash:
    """Safe wrapper around a hashlib hash object with cumulative input size cap."""

    __slots__ = ("_hasher", "_name", "_bytes_fed", "_max_bytes", "_evaluator")

    def __init__(
        self,
        hasher: Any,
        name: str,
        evaluator: _SandboxEvaluator,
        *,
        bytes_fed: int = 0,
        max_bytes: int = _MAX_HASH_INPUT_BYTES,
    ) -> None:
        self._hasher = hasher
        self._name = name
        self._bytes_fed = bytes_fed
        self._max_bytes = max_bytes
        self._evaluator = evaluator

    def __repr__(self) -> str:
        return f"<sandbox hash {self._name}>"


class _SafeTypingForm:
    """Opaque typing annotation placeholder supporting subscript and union syntax."""

    __slots__ = ("_name",)

    def __init__(self, name: str) -> None:
        self._name = name

    def __getitem__(self, item: Any) -> _SafeTypingForm:
        del item
        return _SafeTypingForm(f"{self._name}[...]")

    def __or__(self, other: Any) -> _SafeTypingForm:
        del other
        return _SafeTypingForm("Union[...]")

    def __ror__(self, other: Any) -> _SafeTypingForm:
        del other
        return _SafeTypingForm("Union[...]")

    def __repr__(self) -> str:
        return f"<sandbox typing.{self._name}>"


class _SafeType:
    """Read-only type descriptor for non-builtin sandbox values."""

    __slots__ = ("_name",)

    def __init__(self, name: str) -> None:
        self._name = name

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _SafeType) and self._name == other._name

    def __hash__(self) -> int:
        return hash(self._name)

    def __repr__(self) -> str:
        return f"<class '{self._name}'>"


class _SandboxGenerator:
    """Safe wrapper around a generator expression with no exposed attributes."""

    __slots__ = ("_gen",)

    def __init__(self, gen: Iterator[Any]) -> None:
        self._gen = gen

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        return next(self._gen)

    def __repr__(self) -> str:
        return "<sandbox generator>"


class _SandboxFunction:
    __slots__ = (
        "name",
        "args_spec",
        "body",
        "defaults",
        "kw_defaults",
        "closure_scope",
        "evaluator",
        "is_lambda",
    )

    def __init__(
        self,
        *,
        name: str,
        args_spec: ast.arguments,
        body: list[ast.stmt] | ast.expr,
        defaults: list[Any],
        kw_defaults: list[Any],
        closure_scope: _Scope,
        evaluator: _SandboxEvaluator,
        is_lambda: bool,
    ) -> None:
        self.name = name
        self.args_spec = args_spec
        self.body = body
        self.defaults = defaults
        self.kw_defaults = kw_defaults
        self.closure_scope = closure_scope
        self.evaluator = evaluator
        self.is_lambda = is_lambda

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.evaluator.call_sandbox_function(self, args, kwargs)

    def __repr__(self) -> str:
        return f"<sandbox function {self.name}>"


_SANDBOX_CALLABLE_TYPES = (_SafeBuiltin, _ApiCallable, _BoundSafeMethod, _SandboxFunction)


def _validate_ast(tree: ast.AST) -> None:
    """Static whitelist validation pass before any node is evaluated."""

    def _check_target(target: ast.AST) -> None:
        if isinstance(target, ast.Attribute):
            lineno = getattr(target, "lineno", None)
            loc = f" (line {lineno})" if isinstance(lineno, int) else ""
            raise SandboxSecurityError(
                f"Attribute assignment is forbidden in sandbox{loc}. "
                "Hint: for dict keys in Python, use d['key'] = val"
            )
        if isinstance(target, ast.Name):
            if target.id.startswith("__"):
                raise SandboxSecurityError(f"Access to dunder name '{target.id}' is forbidden")
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                _check_target(elt)
            return
        if isinstance(target, ast.Starred):
            _check_target(target.value)
            return
        if isinstance(target, ast.Subscript):
            return
        raise SandboxSecurityError(
            f"Disallowed assignment target: {type(target).__name__}"
        )

    def _check_except_type(node: ast.expr | None) -> None:
        if node is None:
            return
        if isinstance(node, ast.Name):
            if node.id not in _ALLOWED_EXCEPT_TYPES:
                raise SandboxSecurityError(
                    f"Catching exception type '{node.id}' is forbidden in sandbox"
                )
            return
        if isinstance(node, ast.Tuple):
            for elt in node.elts:
                if not isinstance(elt, ast.Name) or elt.id not in _ALLOWED_EXCEPT_TYPES:
                    raise SandboxSecurityError(
                        "Only allowlisted exception names may be caught in sandbox"
                    )
            return
        raise SandboxSecurityError("Only allowlisted exception names may be caught in sandbox")

    def _visit(node: ast.AST, depth: int) -> None:
        if depth > _MAX_AST_DEPTH:
            raise SandboxSecurityError(
                f"AST nesting depth exceeds maximum allowed ({_MAX_AST_DEPTH})"
            )
        if not isinstance(node, _ALLOWED_AST_NODES):
            raise SandboxSecurityError(
                f"Disallowed syntax in sandbox: {type(node).__name__}"
            )

        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _ALLOWED_IMPORT_MODULES:
                    raise SandboxSecurityError(_forbidden_import_message(alias.name))
                if alias.asname is not None and alias.asname.startswith("__"):
                    raise SandboxSecurityError(
                        f"Import alias '{alias.asname}' starting with '__' is forbidden"
                    )
            return
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or node.module is None:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            if node.module not in _ALLOWED_IMPORT_MODULES:
                raise SandboxSecurityError(
                    _forbidden_import_message(node.module, from_import=True)
                )
            for alias in node.names:
                if alias.name == "*":
                    raise SandboxSecurityError("Wildcard imports are forbidden in sandbox")
                if alias.name.startswith("_"):
                    raise SandboxSecurityError(
                        f"Importing private name '{alias.name}' is forbidden in sandbox"
                    )
                if alias.asname is not None and alias.asname.startswith("__"):
                    raise SandboxSecurityError(
                        f"Import alias '{alias.asname}' starting with '__' is forbidden"
                    )
            return
        elif isinstance(node, ast.Attribute):
            # ``__doc__`` is only statically permitted for reads; the runtime
            # evaluator restricts it to sandbox API callables.
            if (
                node.attr.startswith("_")
                and node.attr != "__name__"
                and not (node.attr == "__doc__" and isinstance(node.ctx, ast.Load))
            ):
                raise SandboxSecurityError(
                    f"Access to private attribute '{node.attr}' is forbidden"
                )
        elif isinstance(node, ast.Name):
            if node.id.startswith("__"):
                if not (node.id == "__import__" and isinstance(node.ctx, ast.Load)):
                    raise SandboxSecurityError(
                        f"Access to dunder name '{node.id}' is forbidden"
                    )
        elif isinstance(node, ast.FunctionDef):
            if node.name.startswith("__"):
                raise SandboxSecurityError(
                    f"Function name '{node.name}' starting with '__' is forbidden"
                )
            if node.decorator_list:
                raise SandboxSecurityError("Function decorators are forbidden in sandbox")
            # Validate args and body; skip annotations/returns (never evaluated).
            _visit(node.args, depth + 1)
            for stmt in node.body:
                _visit(stmt, depth + 1)
            return
        elif isinstance(node, ast.arg):
            if node.arg.startswith("__"):
                raise SandboxSecurityError(
                    f"Parameter name '{node.arg}' starting with '__' is forbidden"
                )
            # Skip arg.annotation (never evaluated).
            return
        elif isinstance(node, ast.AnnAssign):
            _check_target(node.target)
            _visit(node.target, depth + 1)
            # Skip node.annotation (never evaluated).
            if node.value is not None:
                _visit(node.value, depth + 1)
            return
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                _check_target(target)
        elif isinstance(node, ast.AugAssign):
            _check_target(node.target)
        elif isinstance(node, ast.For):
            _check_target(node.target)
        elif isinstance(node, ast.comprehension):
            if node.is_async:
                raise SandboxSecurityError("Async comprehensions are forbidden in sandbox")
            _check_target(node.target)
        elif isinstance(node, ast.ExceptHandler):
            _check_except_type(node.type)
            if node.name is not None and node.name.startswith("__"):
                raise SandboxSecurityError(
                    f"Exception binding name '{node.name}' starting with '__' is forbidden"
                )
            for stmt in node.body:
                _visit(stmt, depth + 1)
            return
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, (type(None), bool, int, float, str, bytes)):
                raise SandboxSecurityError(
                    f"Disallowed constant type: {type(node.value).__name__}"
                )

        for child in ast.iter_child_nodes(node):
            _visit(child, depth + 1)

    _visit(tree, 0)


def _to_json_safe(value: Any, *, _seen: set[int] | None = None, _depth: int = 0) -> Any:
    """Convert a sandbox value to a strictly JSON-safe representation."""
    if _depth > 64:
        return "<max depth exceeded>"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, _SafeMatch):
        return value._to_dict()

    if _seen is None:
        _seen = set()

    obj_id = id(value)
    if isinstance(value, (list, tuple, set, dict, collections.deque)):
        if obj_id in _seen:
            return "<circular reference>"
        _seen.add(obj_id)
        try:
            if isinstance(value, (list, tuple, collections.deque)):
                return [_to_json_safe(item, _seen=_seen, _depth=_depth + 1) for item in value]
            if isinstance(value, set):
                items = [_to_json_safe(item, _seen=_seen, _depth=_depth + 1) for item in value]
                try:
                    return sorted(items)
                except TypeError:
                    return items
            return {
                str(k): _to_json_safe(v, _seen=_seen, _depth=_depth + 1)
                for k, v in value.items()
            }
        finally:
            _seen.discard(obj_id)

    return str(value)


def _validate_format_spec(spec: str) -> None:
    if len(spec) > _MAX_FORMAT_SPEC_LEN:
        raise SandboxError(f"Format specifier too long (max {_MAX_FORMAT_SPEC_LEN} chars)")
    for num_str in re.findall(r"\d+", spec):
        if int(num_str) > _MAX_FORMAT_WIDTH:
            raise SandboxError(
                f"Format specifier width {num_str} exceeds limit ({_MAX_FORMAT_WIDTH})"
            )


_REGEX_REPEAT_OPS = tuple(
    op
    for op in (
        getattr(_re_parser, "MAX_REPEAT", None),
        getattr(_re_parser, "MIN_REPEAT", None),
        getattr(_re_parser, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_REGEX_ATOMIC_GROUP = getattr(_re_parser, "ATOMIC_GROUP", None)


def _compile_safe_regex(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """Validate a regex pattern against catastrophic backtracking and compile it."""
    if len(pattern) > _MAX_REGEX_PATTERN_LEN:
        raise SandboxError("Regex pattern exceeds maximum allowed length")

    parsed = _re_parser.parse(pattern, flags)
    initial_ignorecase = bool((flags | parsed.state.flags) & re.IGNORECASE)

    def _walk(subpattern: Any, *, inside_repeat: bool, ignorecase: bool) -> None:
        for op, av in subpattern:
            if op in _REGEX_REPEAT_OPS:
                min_count, max_count, inner = av
                is_variable = min_count != max_count
                is_multi = max_count > 1
                if inside_repeat and (is_multi or is_variable):
                    raise SandboxSecurityError(
                        "Potentially catastrophic regex pattern: nested quantifiers are forbidden"
                    )
                _walk(inner, inside_repeat=inside_repeat or is_multi, ignorecase=ignorecase)
            elif op == _re_parser.SUBPATTERN:
                _, add_flags, del_flags, inner = av
                sub_ic = (ignorecase or bool(add_flags & re.IGNORECASE)) and not bool(
                    del_flags & re.IGNORECASE
                )
                _walk(inner, inside_repeat=inside_repeat, ignorecase=sub_ic)
            elif _REGEX_ATOMIC_GROUP is not None and op == _REGEX_ATOMIC_GROUP:
                _walk(av, inside_repeat=inside_repeat, ignorecase=ignorecase)
            elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
                _, inner = av
                _walk(inner, inside_repeat=inside_repeat, ignorecase=ignorecase)
            elif op == _re_parser.GROUPREF_EXISTS:
                _, item_yes, item_no = av
                _walk(item_yes, inside_repeat=inside_repeat, ignorecase=ignorecase)
                if item_no is not None:
                    _walk(item_no, inside_repeat=inside_repeat, ignorecase=ignorecase)
            elif op == _re_parser.BRANCH:
                _, branches = av
                if inside_repeat:
                    seen_first_chars: set[int] = set()
                    for branch in branches:
                        if not branch:
                            raise SandboxSecurityError(
                                "Potentially catastrophic regex pattern: "
                                "overlapping alternation inside repetition is forbidden"
                            )
                        first_op, first_av = branch[0]
                        if first_op != _re_parser.LITERAL:
                            raise SandboxSecurityError(
                                "Potentially catastrophic regex pattern: "
                                "overlapping alternation inside repetition is forbidden"
                            )
                        char_code = (
                            ord(chr(first_av).lower()) if ignorecase else int(first_av)
                        )
                        if char_code in seen_first_chars:
                            raise SandboxSecurityError(
                                "Potentially catastrophic regex pattern: "
                                "overlapping alternation inside repetition is forbidden"
                            )
                        seen_first_chars.add(char_code)
                for branch in branches:
                    _walk(branch, inside_repeat=inside_repeat, ignorecase=ignorecase)

    _walk(parsed, inside_repeat=False, ignorecase=initial_ignorecase)
    return re.compile(pattern, flags)


class _SandboxEvaluator:
    def __init__(
        self,
        *,
        ghidra_api: Mapping[str, Callable[..., Any]],
        triage_api: Mapping[str, Callable[..., Any]] | None,
        api_docs: Mapping[str, str] | None,
        parallel_workers: int,
        limits: SandboxLimits,
        extra_namespaces: Mapping[str, Mapping[str, Callable[..., Any]]] | None = None,
    ) -> None:
        self.limits = limits
        self.parallel_workers = max(1, min(int(parallel_workers), 16))
        self._max_str_chars = max(limits.max_output_chars * 4, limits.max_collection_items, 65_536)
        self._lock = threading.Lock()
        self._thread_local = threading.local()
        self._source_lines: list[str] | None = None
        self._steps = 0
        self._start_time = time.monotonic()
        self._deadline = self._start_time + limits.timeout_seconds
        self._logs: list[str] = []
        self._log_chars = 0
        self._truncated = False
        self._sub_tool_counts: dict[str, int] = {}
        self._sub_tool_ms: dict[str, float] = {}
        self._last_sub_tool: str | None = None
        self._sub_error_count = 0
        self._sub_errors: list[dict[str, Any]] = []

        self._ghidra_names = sorted(k for k in ghidra_api if not k.startswith("_"))
        self._triage_names = sorted(k for k in (triage_api or {}) if not k.startswith("_"))
        self._api_docs = dict(api_docs) if api_docs else {}

        ghidra_entries = {
            name: _ApiCallable(
                f"ghidra.{name}",
                fn,
                self,
                doc=self._api_docs.get(name) or self._api_docs.get(f"ghidra.{name}"),
                kwarg_aliases=_GHIDRA_KWARG_ALIASES,
            )
            for name, fn in ghidra_api.items()
            if not name.startswith("_")
        }
        ghidra_aliases = self._build_ghidra_aliases(ghidra_entries)
        triage_entries = {
            name: _ApiCallable(f"triage.{name}", fn, self)
            for name, fn in (triage_api or {}).items()
            if not name.startswith("_")
        }
        self._ghidra_ns = _Namespace("ghidra", ghidra_entries, aliases=ghidra_aliases)
        self._triage_ns = _Namespace("triage", triage_entries)

        self._extra_namespaces = {
            namespace: _Namespace(
                namespace,
                {
                    name: _ApiCallable(
                        f"{namespace}.{name}", fn, self, doc=self._api_docs.get(f"{namespace}.{name}")
                    )
                    for name, fn in api.items()
                    if not name.startswith("_")
                },
            )
            for namespace, api in (extra_namespaces or {}).items()
        }
        self._safe_methods = self._build_safe_methods()
        self._safe_type_methods: dict[type, dict[str, Callable[..., Any]]] = {}
        self._importable_modules: dict[str, _Namespace] = {}
        self._builtins_scope = _Scope({**self._build_builtins(), **self._extra_namespaces})

    def _build_ghidra_aliases(
        self, ghidra_entries: Mapping[str, _ApiCallable]
    ) -> dict[str, Any]:
        aliases: dict[str, Any] = {}
        if "memory_search" in ghidra_entries and "search_memory" not in ghidra_entries:
            aliases["search_memory"] = ghidra_entries["memory_search"]
        if "decompile_function" in ghidra_entries and "decompile" not in ghidra_entries:
            aliases["decompile"] = ghidra_entries["decompile_function"]
        if "memory_read" in ghidra_entries and (
            "memory_read_bytes" not in ghidra_entries
            or "memory_read_batch" not in ghidra_entries
        ):
            memory_read_callable = ghidra_entries["memory_read"]
            mr_accepted = memory_read_callable._accepted_params
            mr_has_var_kw = False
            if memory_read_callable._doc is None:
                try:
                    mr_has_var_kw = any(
                        p.kind == inspect.Parameter.VAR_KEYWORD
                        for p in inspect.signature(memory_read_callable.fn).parameters.values()
                    )
                except (TypeError, ValueError):
                    mr_has_var_kw = False

            def _build_memory_read_kwargs(
                *, resolve_fixups: bool, file_fallback: bool
            ) -> dict[str, Any]:
                kw: dict[str, Any] = {}
                if not mr_accepted or mr_has_var_kw or "resolve_fixups" in mr_accepted:
                    kw["resolve_fixups"] = bool(resolve_fixups)
                if not mr_accepted or mr_has_var_kw or "file_fallback" in mr_accepted:
                    kw["file_fallback"] = bool(file_fallback)
                return kw

            def _decode_memory_read_payload(
                res: Any,
                *,
                resolve_fixups: bool,
                caller: str,
            ) -> bytes:
                if isinstance(res, (bytes, bytearray)):
                    raw = bytes(res)
                elif isinstance(res, Mapping):
                    if "hex" in res and isinstance(res["hex"], str):
                        hex_str = res["hex"]
                        if len(hex_str) > _MAX_MEMORY_READ_BYTES * 2:
                            raise SandboxError(
                                f"{caller} returned data exceeding "
                                f"{_MAX_MEMORY_READ_BYTES} bytes"
                            )
                        raw = bytes.fromhex(hex_str)
                    elif "bytes" in res:
                        bval = res["bytes"]
                        if isinstance(bval, (bytes, bytearray)):
                            raw = bytes(bval)
                        elif isinstance(bval, str):
                            if len(bval) > _MAX_MEMORY_READ_BYTES * 2:
                                raise SandboxError(
                                    f"{caller} returned data exceeding "
                                    f"{_MAX_MEMORY_READ_BYTES} bytes"
                                )
                            raw = bytes.fromhex(bval)
                        elif isinstance(bval, (list, tuple)):
                            if len(bval) > _MAX_MEMORY_READ_BYTES:
                                raise SandboxError(
                                    f"{caller} returned data exceeding "
                                    f"{_MAX_MEMORY_READ_BYTES} bytes"
                                )
                            raw = bytes(bval)
                        else:
                            raise SandboxError("memory_read() returned unsupported 'bytes' payload")
                    else:
                        raise SandboxError("memory_read() did not return 'hex' or 'bytes' data")
                    if (
                        resolve_fixups
                        and isinstance(res.get("resolved_fixups"), list)
                        and res["resolved_fixups"]
                    ):
                        byte_order = (
                            "big"
                            if res.get("big_endian") is True or res.get("byte_order") == "big"
                            else "little"
                        )
                        buf = bytearray(raw)
                        mutated = False
                        for fx in res["resolved_fixups"]:
                            if not isinstance(fx, Mapping):
                                continue
                            off = fx.get("offset")
                            target_str = fx.get("target")
                            if (
                                isinstance(off, int)
                                and not isinstance(off, bool)
                                and isinstance(target_str, str)
                                and 0 <= off
                                and off + 8 <= len(buf)
                            ):
                                try:
                                    target_va = int(target_str, 16)
                                except ValueError:
                                    continue
                                if 0 <= target_va < (1 << 64):
                                    buf[off : off + 8] = target_va.to_bytes(8, byte_order)
                                    mutated = True
                        if mutated:
                            raw = bytes(buf)
                else:
                    raise SandboxError(
                        f"memory_read() returned unsupported type '{type(res).__name__}'"
                    )
                if len(raw) > _MAX_MEMORY_READ_BYTES:
                    raise SandboxError(
                        f"{caller} returned {len(raw)} bytes, exceeding maximum allowed "
                        f"({_MAX_MEMORY_READ_BYTES})"
                    )
                return raw

            if "memory_read_bytes" not in ghidra_entries:

                def _ghidra_memory_read_bytes(
                    program_id: str,
                    address: str | int | None = None,
                    length: int = 64,
                    resolve_fixups: bool = False,
                    file_fallback: bool = True,
                    **extra: Any,
                ) -> bytes:
                    if address is None:
                        for key in ("start_address", "target", "addr"):
                            if key in extra:
                                address = extra.pop(key)
                                break
                    if address is None:
                        raise TypeError("memory_read_bytes() missing required argument: 'address'")
                    for key in ("size", "count", "num_bytes"):
                        if key in extra:
                            length = extra.pop(key)
                            break
                    if extra:
                        unexpected = next(iter(extra))
                        raise TypeError(
                            f"memory_read_bytes() got an unexpected keyword argument '{unexpected}'"
                        )
                    if isinstance(address, int) and not isinstance(address, bool):
                        address = hex(address)
                    if not isinstance(length, int) or isinstance(length, bool):
                        raise TypeError("memory_read_bytes() length must be an int")
                    if not 1 <= length <= _MAX_MEMORY_READ_BYTES:
                        raise SandboxError(
                            f"memory_read_bytes() length {length} outside allowed range "
                            f"(1..{_MAX_MEMORY_READ_BYTES})"
                        )
                    mr_kw = _build_memory_read_kwargs(
                        resolve_fixups=bool(resolve_fixups),
                        file_fallback=bool(file_fallback),
                    )
                    res = memory_read_callable(program_id, address, length, **mr_kw)
                    return _decode_memory_read_payload(
                        res,
                        resolve_fixups=bool(resolve_fixups),
                        caller="memory_read_bytes()",
                    )

                aliases["memory_read_bytes"] = _SafeBuiltin(
                    "ghidra.memory_read_bytes", _ghidra_memory_read_bytes
                )

            if "memory_read_batch" not in ghidra_entries:

                def _ghidra_memory_read_batch(
                    program_id: str,
                    items: Iterable[Any],
                    *,
                    resolve_fixups: bool = False,
                    file_fallback: bool = True,
                    ignore_errors: bool = False,
                ) -> list[bytes | None]:
                    if isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(
                        items, Iterable
                    ):
                        raise TypeError(
                            "memory_read_batch() items must be an iterable of (address, length) pairs"
                        )
                    parsed_slots: list[tuple[str, int]] = []
                    total_requested = 0
                    for idx, item in enumerate(items):
                        if idx >= _MAX_MEMORY_BATCH_ITEMS:
                            raise SandboxError(
                                f"memory_read_batch() item count exceeds maximum allowed "
                                f"({_MAX_MEMORY_BATCH_ITEMS})"
                            )
                        if isinstance(item, (tuple, list)) and len(item) == 2:
                            addr, length = item[0], item[1]
                        elif isinstance(item, Mapping):
                            addr = (
                                item["address"]
                                if "address" in item
                                else (item["addr"] if "addr" in item else item.get("target"))
                            )
                            length = (
                                item["length"]
                                if "length" in item
                                else (item["size"] if "size" in item else item.get("count"))
                            )
                            if addr is None or length is None:
                                raise ValueError(
                                    f"memory_read_batch() item {idx} mapping must contain 'address' and 'length'"
                                )
                        else:
                            raise TypeError(
                                f"memory_read_batch() item {idx} must be an (address, length) pair or dict"
                            )
                        if isinstance(addr, bool) or not isinstance(addr, (int, str)):
                            raise TypeError(
                                f"memory_read_batch() item {idx} address must be str or int"
                            )
                        addr_str = hex(addr) if isinstance(addr, int) else addr
                        if isinstance(length, bool) or not isinstance(length, int):
                            raise TypeError(
                                f"memory_read_batch() item {idx} length must be an int"
                            )
                        if not 1 <= length <= _MAX_MEMORY_READ_BYTES:
                            raise SandboxError(
                                f"memory_read_batch() item {idx} length {length} outside allowed range "
                                f"(1..{_MAX_MEMORY_READ_BYTES})"
                            )
                        total_requested += length
                        if total_requested > _MAX_MEMORY_BATCH_TOTAL_BYTES:
                            raise SandboxError(
                                f"memory_read_batch() total requested bytes ({total_requested}) "
                                f"exceeds maximum allowed ({_MAX_MEMORY_BATCH_TOTAL_BYTES})"
                            )
                        parsed_slots.append((addr_str, length))

                    if not parsed_slots:
                        return []

                    self.check_timeout()
                    self.mark_sub_tool_start("ghidra.memory_read_batch")
                    mr_kw = _build_memory_read_kwargs(
                        resolve_fixups=bool(resolve_fixups),
                        file_fallback=bool(file_fallback),
                    )
                    raw_fn = memory_read_callable.fn
                    t0 = time.monotonic()
                    wall_start = time.time()
                    step_idx = self.steps
                    out: list[bytes | None] = []
                    total_read = 0
                    try:
                        for addr_str, length in parsed_slots:
                            self.check_timeout()
                            try:
                                res = raw_fn(program_id, addr_str, length, **mr_kw)
                                chunk = _decode_memory_read_payload(
                                    res,
                                    resolve_fixups=bool(resolve_fixups),
                                    caller="memory_read_batch()",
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
                                    f"memory_read_batch() total returned bytes ({total_read}) "
                                    f"exceeds maximum allowed ({_MAX_MEMORY_BATCH_TOTAL_BYTES})"
                                )
                            out.append(chunk)
                    except BaseException as exc:
                        wall_end = time.time()
                        self.record_api_call(
                            "ghidra.memory_read_batch", (time.monotonic() - t0) * 1000.0
                        )
                        self.record_sub_error(
                            "ghidra.memory_read_batch", type(exc).__name__, str(exc)
                        )
                        record_sandbox_step_audit(
                            step_index=step_idx,
                            tool="ghidra.memory_read_batch",
                            started_at=wall_start,
                            ended_at=wall_end,
                            args=(program_id,),
                            kwargs={
                                "count": len(parsed_slots),
                                "total_bytes": total_requested,
                                "resolve_fixups": bool(resolve_fixups),
                                "file_fallback": bool(file_fallback),
                            },
                            status="error",
                            error_type=type(exc).__name__,
                            error_message=str(exc),
                        )
                        raise
                    wall_end = time.time()
                    self.record_api_call(
                        "ghidra.memory_read_batch", (time.monotonic() - t0) * 1000.0
                    )
                    record_sandbox_step_audit(
                        step_index=step_idx,
                        tool="ghidra.memory_read_batch",
                        started_at=wall_start,
                        ended_at=wall_end,
                        args=(program_id,),
                        kwargs={
                            "count": len(parsed_slots),
                            "total_bytes": total_requested,
                            "resolve_fixups": bool(resolve_fixups),
                            "file_fallback": bool(file_fallback),
                        },
                        output={"count": len(out), "total_bytes": total_read},
                        status="ok",
                    )
                    return out

                aliases["memory_read_batch"] = _SafeBuiltin(
                    "ghidra.memory_read_batch", _ghidra_memory_read_batch
                )

        has_searchable = any(
            candidate in ghidra_entries
            for candidates, _, _ in _GHIDRA_SEARCH_ROUTES.values()
            for candidate in candidates
        )
        if "search" not in ghidra_entries and has_searchable:

            def _ghidra_search(
                program_id: str,
                kind: str,
                query: str | None = None,
                limit: int | None = None,
                offset: int | None = None,
                **extra: Any,
            ) -> Any:
                route = _GHIDRA_SEARCH_ROUTES.get(kind)
                if route is None:
                    supported = ", ".join(sorted(_GHIDRA_SEARCH_ROUTES))
                    raise SandboxError(
                        f"Unknown ghidra.search kind '{kind}'. Supported kinds: {supported}"
                    )
                candidates, query_param, default_extra = route
                target_name: str | None = None
                target_callable: _ApiCallable | None = None
                for cand in candidates:
                    if cand in ghidra_entries:
                        target_name = cand
                        target_callable = ghidra_entries[cand]
                        break
                if target_callable is None or target_name is None:
                    raise SandboxError(
                        f"No backing tool available for ghidra.search(kind='{kind}')"
                    )

                accepted = target_callable._accepted_params
                call_kwargs = dict(extra)
                if (
                    "args" in call_kwargs
                    and isinstance(call_kwargs["args"], Mapping)
                    and "args" not in accepted
                ):
                    nested = dict(call_kwargs.pop("args"))
                    for k, v in nested.items():
                        call_kwargs.setdefault(k, v)

                for k, v in default_extra.items():
                    if not accepted or k in accepted or target_name == "imports_exports_list":
                        call_kwargs.setdefault(k, v)

                if not accepted or "program_id" in accepted:
                    call_kwargs.setdefault("program_id", program_id)

                if query is not None and query_param is not None:
                    if (not accepted or query_param in accepted) and query_param not in call_kwargs:
                        call_kwargs[query_param] = query

                if limit is not None:
                    if "max_results" in accepted and "limit" not in accepted:
                        call_kwargs.setdefault("max_results", limit)
                    elif not accepted or "limit" in accepted:
                        call_kwargs.setdefault("limit", limit)

                if offset is not None and (not accepted or "offset" in accepted):
                    call_kwargs.setdefault("offset", offset)

                if (
                    kind in {"constant", "constants"}
                    and target_name == "memory_search_immediate"
                    and "include_literal_loads" in accepted
                ):
                    call_kwargs.setdefault("include_literal_loads", True)

                return target_callable(**call_kwargs)

            aliases["search"] = _SafeBuiltin("ghidra.search", _ghidra_search)

        if "memory_read" in ghidra_entries and "read_memory" not in ghidra_entries:
            aliases["read_memory"] = ghidra_entries["memory_read"]
        if "function_get" in ghidra_entries:
            if "function_at" not in ghidra_entries:
                aliases["function_at"] = ghidra_entries["function_get"]
            if "function_containing" not in ghidra_entries:
                aliases["function_containing"] = ghidra_entries["function_get"]
        if "symbols_list" in ghidra_entries and "symbols_get" not in ghidra_entries:
            aliases["symbols_get"] = ghidra_entries["symbols_list"]

        _xrefs_routes: dict[str, tuple[str, str | None, bool, str | None]] = {
            "references": ("references_list", "address", True, None),
            "refs": ("references_list", "address", True, None),
            "to": ("references_list", "address", True, "to"),
            "refs_to": ("references_list", "address", True, "to"),
            "from": ("references_list", "address", True, "from"),
            "refs_from": ("references_list", "address", True, "from"),
            "objc_xrefs": ("objc_xrefs", "selector", True, None),
            "call_graph": ("call_graph", "address", True, None),
            "callgraph": ("call_graph", "address", True, None),
            "callers": ("call_graph", "address", True, None),
            "callees": ("call_graph", "address", True, None),
            "cfg": ("control_flow_graph", "address", False, None),
            "imports_resolve": ("imports_resolve", "names", True, None),
        }
        if "xrefs" not in ghidra_entries and any(
            tool_name in ghidra_entries for tool_name, _, _, _ in _xrefs_routes.values()
        ):

            def _looks_like_xrefs_address(val: Any) -> bool:
                if isinstance(val, int) and not isinstance(val, bool):
                    return True
                if not isinstance(val, str):
                    return False
                s = val.strip()
                if not s or s in _xrefs_routes:
                    return False
                if s.lower().startswith("0x") and len(s) > 2:
                    return all(c in "0123456789abcdefABCDEF_" for c in s[2:])
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*:(?:0[xX])?[0-9a-fA-F]+", s):
                    return True
                if re.fullmatch(r"[0-9a-fA-F]{4,16}", s) and any(c.isdigit() for c in s):
                    return True
                return False

            def _ghidra_xrefs(
                program_id: str,
                kind: Any = "references",
                target: Any = None,
                limit: int | None = None,
                depth: int | None = None,
                **extra: Any,
            ) -> Any:
                if not (isinstance(kind, str) and kind in _xrefs_routes) and _looks_like_xrefs_address(
                    kind
                ):
                    addr_val = hex(kind) if isinstance(kind, int) else kind
                    if target is None:
                        target = addr_val
                        kind = "references"
                    elif isinstance(target, str) and target in _xrefs_routes:
                        kind, target = target, addr_val
                    elif isinstance(target, int) and not isinstance(target, bool) and limit is None:
                        limit = target
                        target = addr_val
                        kind = "references"
                route = _xrefs_routes.get(kind) if isinstance(kind, str) else None
                if route is None:
                    supported = ", ".join(sorted(_xrefs_routes))
                    raise SandboxError(
                        f"Unknown ghidra.xrefs kind '{kind}'. Supported kinds: {supported}"
                    )
                tool_name, target_param, supports_limit, default_direction = route
                target_callable = ghidra_entries.get(tool_name)
                if target_callable is None:
                    raise SandboxError(
                        f"No backing tool available for ghidra.xrefs(kind='{kind}')"
                    )
                accepted = target_callable._accepted_params
                call_kwargs = dict(extra)
                if (
                    "args" in call_kwargs
                    and isinstance(call_kwargs["args"], Mapping)
                    and "args" not in accepted
                ):
                    for k, v in dict(call_kwargs.pop("args")).items():
                        call_kwargs.setdefault(k, v)
                if default_direction is not None and "direction" not in call_kwargs:
                    call_kwargs["direction"] = default_direction
                if not accepted or "program_id" in accepted:
                    call_kwargs.setdefault("program_id", program_id)
                if target is not None and target_param is not None and target_param not in call_kwargs:
                    if tool_name == "imports_resolve" and isinstance(target, str):
                        stripped = target.strip()
                        if stripped and stripped not in {"*", "all"}:
                            call_kwargs["names"] = [stripped]
                    else:
                        call_kwargs[target_param] = target
                if limit is not None and supports_limit and (not accepted or "limit" in accepted):
                    call_kwargs.setdefault("limit", limit)
                if depth is not None and (not accepted or "depth" in accepted):
                    call_kwargs.setdefault("depth", depth)
                return target_callable(**call_kwargs)

            aliases["xrefs"] = _SafeBuiltin("ghidra.xrefs", _ghidra_xrefs)

        _inspect_routes: dict[str, tuple[tuple[str, ...], str | None, bool]] = {
            "function": (("function_get",), "address", True),
            "function_at": (("function_get",), "address", True),
            "function_containing": (("function_get",), "address", True),
            "instructions": (("instructions_list",), "address", True),
            "disassemble": (("disassemble_range", "disassemble"), "address", True),
            "pcode": (("pcode_list",), "address", True),
            "memory": (("memory_read",), "address", True),
            "data": (("data_get",), "address", True),
            "variables": (("variables_list",), "address", True),
            "macho": (("macho_info",), None, True),
            "elf": (("elf_info",), None, True),
            "pe": (("pe_info",), None, True),
            "demangle": (("demangle_symbols",), "names", False),
            "swift_demangle": (("swift_demangle",), "names", False),
            "data_type": (("data_type_get",), "path", True),
            "falsify": (("artifact_falsify",), "target", True),
            "deobfuscate": (("ollvm_deobfuscate",), "address", True),
            "symbols": (("symbols_list",), "contains", True),
            "call_sites": (("inspect_call_sites",), "address", True),
        }
        if "inspect" not in ghidra_entries and any(
            cand in ghidra_entries
            for cands, _, _ in _inspect_routes.values()
            for cand in cands
        ):

            def _ghidra_inspect(
                program_id: str,
                kind: str,
                target: Any = None,
                **extra: Any,
            ) -> Any:
                route = _inspect_routes.get(kind)
                if route is None:
                    supported = ", ".join(sorted(_inspect_routes))
                    raise SandboxError(
                        f"Unknown ghidra.inspect kind '{kind}'. Supported kinds: {supported}"
                    )
                cands, target_param, needs_pid = route
                target_callable = None
                for cand in cands:
                    if cand in ghidra_entries:
                        target_callable = ghidra_entries[cand]
                        break
                if target_callable is None:
                    raise SandboxError(
                        f"No backing tool available for ghidra.inspect(kind='{kind}')"
                    )
                accepted = target_callable._accepted_params
                if (
                    kind == "call_sites"
                    and target_param is not None
                    and accepted
                    and target_param not in accepted
                    and "target" in accepted
                ):
                    target_param = "target"
                call_kwargs = dict(extra)
                if (
                    "args" in call_kwargs
                    and isinstance(call_kwargs["args"], Mapping)
                    and "args" not in accepted
                ):
                    for k, v in dict(call_kwargs.pop("args")).items():
                        call_kwargs.setdefault(k, v)
                if needs_pid and (not accepted or "program_id" in accepted):
                    call_kwargs.setdefault("program_id", program_id)
                if target is not None and target_param is not None and target_param not in call_kwargs:
                    if kind in {"demangle", "swift_demangle"} and isinstance(target, str):
                        call_kwargs["names"] = [target]
                    else:
                        call_kwargs[target_param] = target
                if kind == "memory" and "length" not in call_kwargs and "size" not in call_kwargs:
                    call_kwargs["length"] = 64
                return target_callable(**call_kwargs)

            aliases["inspect"] = _SafeBuiltin("ghidra.inspect", _ghidra_inspect)

        _edit_routes: dict[str, str] = {
            "function_rename": "function_rename",
            "symbol_rename": "symbol_rename",
            "function_signature": "function_signature_set",
            "variable_update": "variable_update",
            "comment_set": "comment_set",
            "function_create": "function_create",
            "create_function": "function_create",
            "function_delete": "function_delete",
            "function_body_add": "function_body_add",
            "data_type_define": "data_type_define",
            "data_type_apply": "data_type_apply",
            "jni_apply_types": "jni_apply_types",
            "equate_set": "equate_set",
            "tag_update": "function_tag_update",
            "bookmark_set": "bookmark_set",
            "memory_patch": "memory_patch",
            "apply_recovered": "apply_recovered",
            "apply_deobfuscation": "apply_deobfuscation",
            "apply_unpack": "apply_unpack",
            "revert_patch": "revert_patch",
        }
        if "edit" not in ghidra_entries and any(
            tool_name in ghidra_entries for tool_name in _edit_routes.values()
        ):

            def _ghidra_edit(
                program_id: str,
                action: str,
                **extra: Any,
            ) -> Any:
                tool_name = _edit_routes.get(action)
                if tool_name is None:
                    supported = ", ".join(sorted(_edit_routes))
                    raise SandboxError(
                        f"Unknown ghidra.edit action '{action}'. Supported actions: {supported}"
                    )
                target_callable = ghidra_entries.get(tool_name)
                if target_callable is None:
                    raise SandboxError(
                        f"No backing tool available for ghidra.edit(action='{action}')"
                    )
                accepted = target_callable._accepted_params
                call_kwargs = dict(extra)
                if (
                    "args" in call_kwargs
                    and isinstance(call_kwargs["args"], Mapping)
                    and "args" not in accepted
                ):
                    for k, v in dict(call_kwargs.pop("args")).items():
                        call_kwargs.setdefault(k, v)
                if "target" in call_kwargs and "target" not in accepted:
                    t_val = call_kwargs.pop("target")
                    if t_val is not None:
                        if "function_address" in accepted and "address" not in accepted:
                            call_kwargs.setdefault("function_address", t_val)
                        else:
                            call_kwargs.setdefault("address", t_val)
                if action == "comment_set":
                    if "text" not in call_kwargs and "comment" in call_kwargs:
                        call_kwargs["text"] = call_kwargs.pop("comment")
                    if "kind" not in call_kwargs or call_kwargs["kind"] is None:
                        call_kwargs["kind"] = "plate"
                if not accepted or "program_id" in accepted:
                    call_kwargs.setdefault("program_id", program_id)
                return target_callable(**call_kwargs)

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

    def mark_sub_tool_start(self, name: str) -> None:
        with self._lock:
            self._last_sub_tool = name

    def record_api_call(self, name: str, elapsed_ms: float) -> None:
        with self._lock:
            self._last_sub_tool = name
            self._sub_tool_counts[name] = self._sub_tool_counts.get(name, 0) + 1
            self._sub_tool_ms[name] = self._sub_tool_ms.get(name, 0.0) + max(0.0, float(elapsed_ms))

    def record_sub_error(self, tool: str, error_type: str, error_message: str) -> None:
        with self._lock:
            self._sub_error_count += 1
            if len(self._sub_errors) < 3:
                self._sub_errors.append(
                    {
                        "tool": tool,
                        "error_type": error_type,
                        "error": str(error_message)[:300],
                    }
                )

    def sub_errors_summary(self) -> dict[str, Any] | None:
        with self._lock:
            if self._sub_error_count == 0:
                return None
            return {
                "count": self._sub_error_count,
                "samples": list(self._sub_errors),
            }

    @property
    def total_sub_calls(self) -> int:
        with self._lock:
            return sum(self._sub_tool_counts.values())

    def top_sub_tools(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            ranked = sorted(
                self._sub_tool_ms.items(),
                key=lambda item: item[1],
                reverse=True,
            )[: max(1, int(limit))]
            return [
                {
                    "tool": tool_name,
                    "count": self._sub_tool_counts.get(tool_name, 0),
                    "ms": round(total_ms, 2),
                }
                for tool_name, total_ms in ranked
            ]

    def _step(self) -> None:
        with self._lock:
            self._steps += 1
            current = self._steps
        if current > self.limits.max_steps:
            raise SandboxError(
                f"Execution exceeded max_steps limit "
                f"(steps={current}, max_steps={self.limits.max_steps}). "
                f"{_MAX_STEPS_HINT}"
            )
        if current % _TIMEOUT_CHECK_STRIDE == 0:
            self.check_timeout()

    def _timeout_message(self) -> str:
        steps = self.steps
        last_tool = self.last_sub_tool
        last_clause = f" (last sub-tool: {last_tool})" if last_tool else ""
        if steps <= 20:
            tool_desc = f"'{last_tool}'" if last_tool else "a blocking sub-tool call"
            return (
                f"Execution exceeded timeout_seconds limit ({self.limits.timeout_seconds}s) "
                f"after {steps} steps{last_clause}. "
                f"Hint: {tool_desc} exceeded the time budget; increase timeout_seconds "
                "(up to 120s) or narrow query/filter parameters."
            )
        return (
            f"Execution exceeded timeout_seconds limit ({self.limits.timeout_seconds}s) "
            f"after {steps} steps{last_clause}. "
            "Hint: prefer native search(kind='memory') or chunked parallel() "
            "instead of large single-script loops."
        )

    def check_timeout(self) -> None:
        if time.monotonic() > self._deadline:
            raise SandboxTimeoutError(self._timeout_message())

    def _check_collection_size(self, count: int) -> None:
        if count > self.limits.max_collection_items:
            raise SandboxError(
                f"Collection size {count} exceeds max_collection_items "
                f"({self.limits.max_collection_items})"
            )

    def _check_str_size(self, length: int) -> None:
        if length > self._max_str_chars:
            raise SandboxError(
                f"String length {length} exceeds maximum allowed ({self._max_str_chars})"
            )

    def _check_bytes_size(self, length: int) -> None:
        if length > _MAX_MEMORY_READ_BYTES:
            raise SandboxError(
                f"Bytes length {length} exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES})"
            )

    def _check_nested_collection_size(self, obj: Any) -> None:
        total = 0
        stack: list[Any] = [obj]
        while stack:
            item = stack.pop()
            if isinstance(item, (list, tuple, set)):
                total += len(item)
                self._check_collection_size(total)
                stack.extend(item)
            elif isinstance(item, dict):
                total += len(item)
                self._check_collection_size(total)
                stack.extend(item.values())

    def _append_log(self, text: str) -> None:
        with self._lock:
            if self._log_chars >= self.limits.max_output_chars:
                self._truncated = True
                return
            remaining = self.limits.max_output_chars - self._log_chars
            if len(text) > remaining:
                self._logs.append(text[:remaining])
                self._log_chars = self.limits.max_output_chars
                self._truncated = True
            else:
                self._logs.append(text)
                self._log_chars += len(text)

    def _bounded_materialize(self, iterable: Iterable[Any]) -> list[Any]:
        if isinstance(iterable, (list, tuple, set, dict, range)):
            self._check_collection_size(len(iterable))
        items: list[Any] = []
        limit = self.limits.max_collection_items
        for item in iterable:
            if len(items) >= limit:
                raise SandboxError(
                    f"Collection size exceeds max_collection_items ({limit})"
                )
            items.append(item)
        return items

    def _exec_safe_re_sub(
        self,
        compiled: re.Pattern[str],
        repl: str,
        string: str,
        count: int,
    ) -> str:
        if count < 0:
            self._check_str_size(len(string))
            self.check_timeout()
            return string

        chunks: list[str] = []
        total_len = 0
        last_end = 0
        replacements = 0
        has_backslash = "\\" in repl

        for match in compiled.finditer(string):
            self.check_timeout()
            start, end = match.span()
            prefix_len = start - last_end
            if prefix_len > 0:
                total_len += prefix_len
                self._check_str_size(total_len)
                chunks.append(string[last_end:start])

            replacement = match.expand(repl) if has_backslash else repl
            total_len += len(replacement)
            self._check_str_size(total_len)
            chunks.append(replacement)

            last_end = end
            replacements += 1
            if count > 0 and replacements >= count:
                break

        if last_end < len(string):
            tail_len = len(string) - last_end
            total_len += tail_len
            self._check_str_size(total_len)
            chunks.append(string[last_end:])

        self.check_timeout()
        return "".join(chunks)

    def _build_safe_methods(self) -> dict[type, dict[str, Callable[..., Any]]]:
        def _str_replace(s: str, old: str, new: str, count: int = -1) -> str:
            res = s.replace(old, new, count)
            self._check_str_size(len(res))
            return res

        def _str_join(s: str, iterable: Iterable[str]) -> str:
            parts = self._bounded_materialize(iterable)
            est = sum(len(p) for p in parts if isinstance(p, str)) + len(s) * max(len(parts) - 1, 0)
            self._check_str_size(est)
            return s.join(parts)

        def _str_expandtabs(s: str, tabsize: int = 8) -> str:
            if isinstance(tabsize, bool) or not isinstance(tabsize, int):
                raise TypeError("expandtabs() tabsize must be an integer")
            if tabsize > 0:
                tab_count = s.count("\t")
                if tab_count:
                    self._check_str_size(len(s) - tab_count + tab_count * tabsize)
            res = s.expandtabs(tabsize)
            self._check_str_size(len(res))
            return res

        def _str_pad(method_name: str) -> Callable[..., str]:
            def _fn(s: str, width: int, *args: Any) -> str:
                self._check_str_size(max(len(s), int(width)))
                if method_name == "zfill":
                    return s.zfill(width)
                if method_name == "center":
                    return s.center(width, *args)
                if method_name == "ljust":
                    return s.ljust(width, *args)
                return s.rjust(width, *args)

            return _fn

        def _list_append(lst: list[Any], item: Any) -> None:
            self._check_collection_size(len(lst) + 1)
            lst.append(item)

        def _list_extend(lst: list[Any], iterable: Iterable[Any]) -> None:
            extra = self._bounded_materialize(iterable)
            self._check_collection_size(len(lst) + len(extra))
            lst.extend(extra)

        def _list_insert(lst: list[Any], index: int, item: Any) -> None:
            self._check_collection_size(len(lst) + 1)
            lst.insert(index, item)

        def _list_sort(
            lst: list[Any], *, key: Any = None, reverse: bool = False
        ) -> None:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("sort key must be a sandbox callable")
            lst.sort(key=key, reverse=reverse)

        def _dict_update(d: dict[Any, Any], *args: Any, **kwargs: Any) -> None:
            if len(args) > 1:
                raise TypeError(f"update expected at most 1 argument, got {len(args)}")
            if args:
                other = args[0]
                if isinstance(other, Mapping):
                    self._check_collection_size(len(d) + len(other))
                    d.update(other)
                else:
                    pairs = self._bounded_materialize(other)
                    self._check_collection_size(len(d) + len(pairs))
                    d.update(pairs)
            if kwargs:
                self._check_collection_size(len(d) + len(kwargs))
                d.update(kwargs)

        def _dict_setdefault(d: dict[Any, Any], key: Any, default: Any = None) -> Any:
            if key not in d:
                self._check_collection_size(len(d) + 1)
            return d.setdefault(key, default)

        def _set_add(s: set[Any], item: Any) -> None:
            if item not in s:
                self._check_collection_size(len(s) + 1)
            s.add(item)

        def _set_update(s: set[Any], *others: Iterable[Any]) -> None:
            for other in others:
                items = self._bounded_materialize(other)
                self._check_collection_size(len(s) + len(items))
                s.update(items)

        def _set_union(s: set[Any], *others: Iterable[Any]) -> set[Any]:
            result = set(s)
            for other in others:
                items = self._bounded_materialize(other)
                self._check_collection_size(len(result) + len(items))
                result.update(items)
            return result

        def _str_encode(
            s: str, encoding: str = "utf-8", errors: str = "strict"
        ) -> bytes:
            if not isinstance(encoding, str):
                raise TypeError("encode() encoding must be a str")
            if not isinstance(errors, str):
                raise TypeError("encode() errors must be a str")
            enc_norm = encoding.lower()
            if enc_norm not in _ALLOWED_TEXT_ENCODINGS:
                raise SandboxSecurityError(
                    f"Encoding '{encoding}' is not allowed in sandbox"
                )
            if errors not in _ALLOWED_TEXT_ERRORS:
                raise SandboxSecurityError(
                    f"Error handler '{errors}' is not allowed in sandbox"
                )
            self._check_str_size(len(s))
            res = s.encode(enc_norm, errors=errors)
            self._check_str_size(len(res))
            return res

        def _bytearray_append(ba: bytearray, item: int) -> None:
            self._check_bytes_size(len(ba) + 1)
            ba.append(item)

        def _bytearray_extend(ba: bytearray, iterable: Iterable[int]) -> None:
            if isinstance(iterable, (bytes, bytearray)):
                self._check_bytes_size(len(ba) + len(iterable))
                ba.extend(iterable)
            else:
                extra = self._bounded_materialize(iterable)
                self._check_bytes_size(len(ba) + len(extra))
                ba.extend(extra)

        def _bytearray_insert(ba: bytearray, index: int, item: int) -> None:
            self._check_bytes_size(len(ba) + 1)
            ba.insert(index, item)

        def _bytearray_replace(
            ba: bytearray,
            old: bytes | bytearray,
            new: bytes | bytearray,
            count: int = -1,
        ) -> bytearray:
            res = ba.replace(old, new, count)
            self._check_bytes_size(len(res))
            return res

        def _bytearray_join(ba: bytearray, iterable: Iterable[bytes | bytearray]) -> bytearray:
            parts = self._bounded_materialize(iterable)
            est = sum(len(p) for p in parts if isinstance(p, (bytes, bytearray))) + len(ba) * max(
                len(parts) - 1, 0
            )
            self._check_bytes_size(est)
            return ba.join(parts)

        def _bytes_replace(b: bytes, old: bytes, new: bytes, count: int = -1) -> bytes:
            res = b.replace(old, new, count)
            self._check_bytes_size(len(res))
            return res

        def _bytes_join(b: bytes, iterable: Iterable[bytes]) -> bytes:
            parts = self._bounded_materialize(iterable)
            est = sum(len(p) for p in parts if isinstance(p, (bytes, bytearray))) + len(b) * max(
                len(parts) - 1, 0
            )
            self._check_bytes_size(est)
            return b.join(parts)

        def _hash_update(h: _SafeHash, data: Any) -> None:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("hash update() expects bytes or bytearray")
            new_total = h._bytes_fed + len(data)
            if new_total > h._max_bytes:
                raise SandboxError(
                    f"Hash input size {new_total} exceeds maximum allowed ({h._max_bytes} bytes)"
                )
            self.check_timeout()
            h._hasher.update(data)
            h._bytes_fed = new_total

        def _hash_digest(h: _SafeHash) -> bytes:
            self.check_timeout()
            return h._hasher.digest()

        def _hash_hexdigest(h: _SafeHash) -> str:
            self.check_timeout()
            return h._hasher.hexdigest()

        def _hash_copy(h: _SafeHash) -> _SafeHash:
            return _SafeHash(
                h._hasher.copy(),
                h._name,
                self,
                bytes_fed=h._bytes_fed,
                max_bytes=h._max_bytes,
            )

        def _bytes_hex(b: bytes, *args: Any) -> str:
            self._check_str_size(len(b) * 2)
            res = b.hex(*args)
            self._check_str_size(len(res))
            return res

        def _bytes_decode(
            b: bytes, encoding: str = "utf-8", errors: str = "strict"
        ) -> str:
            if not isinstance(encoding, str):
                raise TypeError("decode() encoding must be a str")
            if not isinstance(errors, str):
                raise TypeError("decode() errors must be a str")
            enc_norm = encoding.lower()
            if enc_norm not in _ALLOWED_TEXT_ENCODINGS:
                raise SandboxSecurityError(
                    f"Encoding '{encoding}' is not allowed in sandbox"
                )
            if errors not in _ALLOWED_TEXT_ERRORS:
                raise SandboxSecurityError(
                    f"Error handler '{errors}' is not allowed in sandbox"
                )
            self._check_str_size(len(b))
            res = b.decode(enc_norm, errors=errors)
            self._check_str_size(len(res))
            return res

        def _int_to_bytes(
            n: int,
            length: int = 1,
            byteorder: str = "big",
            *,
            signed: bool = False,
        ) -> bytes:
            if not isinstance(length, int) or isinstance(length, bool):
                raise TypeError("to_bytes() length must be an int")
            if length < 0 or length > 32:
                raise SandboxError(
                    f"int.to_bytes() length {length} exceeds maximum allowed (32)"
                )
            if byteorder not in ("big", "little"):
                raise ValueError("byteorder must be either 'little' or 'big'")
            return n.to_bytes(length, byteorder, signed=bool(signed))

        def _counter_update(c: collections.Counter[Any], *args: Any, **kwargs: Any) -> None:
            if len(args) > 1:
                raise TypeError(f"update expected at most 1 argument, got {len(args)}")
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(c) + len(src))
                    c.update(src)
                else:
                    items = self._bounded_materialize(src)
                    self._check_collection_size(len(c) + len(items))
                    c.update(items)
            if kwargs:
                self._check_collection_size(len(c) + len(kwargs))
                c.update(kwargs)

        def _counter_subtract(c: collections.Counter[Any], *args: Any, **kwargs: Any) -> None:
            if len(args) > 1:
                raise TypeError(f"subtract expected at most 1 argument, got {len(args)}")
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(c) + len(src))
                    c.subtract(src)
                else:
                    items = self._bounded_materialize(src)
                    self._check_collection_size(len(c) + len(items))
                    c.subtract(items)
            if kwargs:
                self._check_collection_size(len(c) + len(kwargs))
                c.subtract(kwargs)

        def _counter_elements(c: collections.Counter[Any]) -> list[Any]:
            return self._bounded_materialize(c.elements())

        def _deque_append(dq: collections.deque[Any], item: Any) -> None:
            if dq.maxlen is None or len(dq) < dq.maxlen:
                self._check_collection_size(len(dq) + 1)
            dq.append(item)

        def _deque_appendleft(dq: collections.deque[Any], item: Any) -> None:
            if dq.maxlen is None or len(dq) < dq.maxlen:
                self._check_collection_size(len(dq) + 1)
            dq.appendleft(item)

        def _deque_extend(dq: collections.deque[Any], iterable: Iterable[Any]) -> None:
            extra = self._bounded_materialize(iterable)
            if dq.maxlen is None:
                self._check_collection_size(len(dq) + len(extra))
            dq.extend(extra)

        def _deque_extendleft(dq: collections.deque[Any], iterable: Iterable[Any]) -> None:
            extra = self._bounded_materialize(iterable)
            if dq.maxlen is None:
                self._check_collection_size(len(dq) + len(extra))
            dq.extendleft(extra)

        def _match_group(m: _SafeMatch, *args: Any) -> Any:
            return m._match.group(*args)

        def _match_groups(m: _SafeMatch, default: Any = None) -> tuple[Any, ...]:
            return m._match.groups(default)

        def _match_groupdict(m: _SafeMatch, default: Any = None) -> dict[str, Any]:
            return m._match.groupdict(default)

        def _match_span(m: _SafeMatch, group: int | str = 0) -> tuple[int, int]:
            return m._match.span(group)

        def _match_start(m: _SafeMatch, group: int | str = 0) -> int:
            return m._match.start(group)

        def _match_end(m: _SafeMatch, group: int | str = 0) -> int:
            return m._match.end(group)

        def _regex_check_input(string: str) -> None:
            if not isinstance(string, str):
                raise TypeError("regex method expects a string")
            if len(string) > _MAX_REGEX_INPUT_LEN:
                raise SandboxError(
                    f"Regex input length {len(string)} exceeds maximum allowed "
                    f"({_MAX_REGEX_INPUT_LEN})"
                )

        def _regex_search(
            rx: _SafeRegex, string: str, pos: int = 0, endpos: int | None = None
        ) -> _SafeMatch | None:
            self.check_timeout()
            _regex_check_input(string)
            m = (
                rx._pattern.search(string, pos)
                if endpos is None
                else rx._pattern.search(string, pos, endpos)
            )
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _regex_match(
            rx: _SafeRegex, string: str, pos: int = 0, endpos: int | None = None
        ) -> _SafeMatch | None:
            self.check_timeout()
            _regex_check_input(string)
            m = (
                rx._pattern.match(string, pos)
                if endpos is None
                else rx._pattern.match(string, pos, endpos)
            )
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _regex_fullmatch(
            rx: _SafeRegex, string: str, pos: int = 0, endpos: int | None = None
        ) -> _SafeMatch | None:
            self.check_timeout()
            _regex_check_input(string)
            m = (
                rx._pattern.fullmatch(string, pos)
                if endpos is None
                else rx._pattern.fullmatch(string, pos, endpos)
            )
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _regex_findall(
            rx: _SafeRegex, string: str, pos: int = 0, endpos: int | None = None
        ) -> list[Any]:
            self.check_timeout()
            _regex_check_input(string)
            matches = (
                rx._pattern.findall(string, pos)
                if endpos is None
                else rx._pattern.findall(string, pos, endpos)
            )
            self.check_timeout()
            self._check_collection_size(len(matches))
            return matches

        def _regex_finditer(rx: _SafeRegex, string: str) -> _SandboxGenerator:
            self.check_timeout()
            _regex_check_input(string)

            def _gen() -> Iterator[_SafeMatch]:
                for m in rx._pattern.finditer(string):
                    self.check_timeout()
                    yield _SafeMatch(m)

            return _SandboxGenerator(_gen())

        def _regex_sub(rx: _SafeRegex, repl: Any, string: str, count: int = 0) -> str:
            if not isinstance(repl, str):
                raise TypeError("sub() replacement must be a string")
            if not isinstance(count, int):
                raise TypeError("sub() count must be an int")
            self.check_timeout()
            _regex_check_input(string)
            self._check_str_size(len(repl))
            return self._exec_safe_re_sub(rx._pattern, repl, string, count)

        def _regex_split(rx: _SafeRegex, string: str, maxsplit: int = 0) -> list[str]:
            self.check_timeout()
            _regex_check_input(string)
            parts = rx._pattern.split(string, maxsplit=maxsplit)
            self.check_timeout()
            self._check_collection_size(len(parts))
            return parts

        dict_methods: dict[str, Callable[..., Any]] = {
            "get": dict.get,
            "items": dict.items,
            "keys": dict.keys,
            "values": dict.values,
            "pop": dict.pop,
            "setdefault": _dict_setdefault,
            "update": _dict_update,
            "clear": dict.clear,
            "copy": dict.copy,
        }

        return {
            str: {
                "lower": str.lower,
                "upper": str.upper,
                "title": str.title,
                "capitalize": str.capitalize,
                "casefold": str.casefold,
                "swapcase": str.swapcase,
                "strip": str.strip,
                "lstrip": str.lstrip,
                "rstrip": str.rstrip,
                "split": str.split,
                "rsplit": str.rsplit,
                "splitlines": str.splitlines,
                "partition": str.partition,
                "rpartition": str.rpartition,
                "startswith": str.startswith,
                "endswith": str.endswith,
                "replace": _str_replace,
                "join": _str_join,
                "find": str.find,
                "rfind": str.rfind,
                "index": str.index,
                "rindex": str.rindex,
                "count": str.count,
                "isalpha": str.isalpha,
                "isalnum": str.isalnum,
                "isdigit": str.isdigit,
                "isnumeric": str.isnumeric,
                "isdecimal": str.isdecimal,
                "isspace": str.isspace,
                "islower": str.islower,
                "isupper": str.isupper,
                "istitle": str.istitle,
                "isascii": str.isascii,
                "isprintable": str.isprintable,
                "isidentifier": str.isidentifier,
                "expandtabs": _str_expandtabs,
                "zfill": _str_pad("zfill"),
                "center": _str_pad("center"),
                "ljust": _str_pad("ljust"),
                "rjust": _str_pad("rjust"),
                "removeprefix": str.removeprefix,
                "removesuffix": str.removesuffix,
                "encode": _str_encode,
            },
            list: {
                "append": _list_append,
                "extend": _list_extend,
                "insert": _list_insert,
                "pop": list.pop,
                "remove": list.remove,
                "clear": list.clear,
                "index": list.index,
                "count": list.count,
                "sort": _list_sort,
                "reverse": list.reverse,
                "copy": list.copy,
            },
            dict: dict_methods,
            collections.Counter: {
                **dict_methods,
                "most_common": collections.Counter.most_common,
                "elements": _counter_elements,
                "total": collections.Counter.total,
                "update": _counter_update,
                "subtract": _counter_subtract,
            },
            collections.defaultdict: dict_methods,
            collections.OrderedDict: {
                **dict_methods,
                "move_to_end": collections.OrderedDict.move_to_end,
                "popitem": collections.OrderedDict.popitem,
            },
            collections.deque: {
                "append": _deque_append,
                "appendleft": _deque_appendleft,
                "pop": collections.deque.pop,
                "popleft": collections.deque.popleft,
                "extend": _deque_extend,
                "extendleft": _deque_extendleft,
                "rotate": collections.deque.rotate,
                "reverse": collections.deque.reverse,
                "clear": collections.deque.clear,
                "copy": collections.deque.copy,
                "count": collections.deque.count,
                "index": collections.deque.index,
                "remove": collections.deque.remove,
            },
            _SafeMatch: {
                "group": _match_group,
                "groups": _match_groups,
                "groupdict": _match_groupdict,
                "span": _match_span,
                "start": _match_start,
                "end": _match_end,
            },
            _SafeRegex: {
                "search": _regex_search,
                "match": _regex_match,
                "fullmatch": _regex_fullmatch,
                "findall": _regex_findall,
                "finditer": _regex_finditer,
                "sub": _regex_sub,
                "split": _regex_split,
            },
            _SafeHash: {
                "update": _hash_update,
                "digest": _hash_digest,
                "hexdigest": _hash_hexdigest,
                "copy": _hash_copy,
            },
            set: {
                "add": _set_add,
                "update": _set_update,
                "remove": set.remove,
                "discard": set.discard,
                "pop": set.pop,
                "clear": set.clear,
                "copy": set.copy,
                "union": _set_union,
                "intersection": set.intersection,
                "difference": set.difference,
                "symmetric_difference": set.symmetric_difference,
                "issubset": set.issubset,
                "issuperset": set.issuperset,
                "isdisjoint": set.isdisjoint,
            },
            tuple: {
                "count": tuple.count,
                "index": tuple.index,
            },
            bytes: {
                "hex": _bytes_hex,
                "decode": _bytes_decode,
                "find": bytes.find,
                "rfind": bytes.rfind,
                "index": bytes.index,
                "rindex": bytes.rindex,
                "count": bytes.count,
                "startswith": bytes.startswith,
                "endswith": bytes.endswith,
                "split": bytes.split,
                "rsplit": bytes.rsplit,
                "strip": bytes.strip,
                "lstrip": bytes.lstrip,
                "rstrip": bytes.rstrip,
                "replace": _bytes_replace,
                "join": _bytes_join,
                "lower": bytes.lower,
                "upper": bytes.upper,
                "removeprefix": bytes.removeprefix,
                "removesuffix": bytes.removesuffix,
            },
            bytearray: {
                "append": _bytearray_append,
                "extend": _bytearray_extend,
                "insert": _bytearray_insert,
                "pop": bytearray.pop,
                "remove": bytearray.remove,
                "clear": bytearray.clear,
                "reverse": bytearray.reverse,
                "copy": bytearray.copy,
                "hex": _bytes_hex,
                "decode": _bytes_decode,
                "find": bytearray.find,
                "rfind": bytearray.rfind,
                "index": bytearray.index,
                "rindex": bytearray.rindex,
                "count": bytearray.count,
                "startswith": bytearray.startswith,
                "endswith": bytearray.endswith,
                "split": bytearray.split,
                "rsplit": bytearray.rsplit,
                "strip": bytearray.strip,
                "lstrip": bytearray.lstrip,
                "rstrip": bytearray.rstrip,
                "replace": _bytearray_replace,
                "join": _bytearray_join,
                "lower": bytearray.lower,
                "upper": bytearray.upper,
                "removeprefix": bytearray.removeprefix,
                "removesuffix": bytearray.removesuffix,
            },
            int: {
                "to_bytes": _int_to_bytes,
            },
        }

    def _build_builtins(self) -> dict[str, Any]:
        def _safe_print(*args: Any, sep: str = " ") -> None:
            if not isinstance(sep, str):
                raise TypeError("sep must be a str")
            line = sep.join(str(a) for a in args)
            self._append_log(line)

        def _safe_emit(value: Any) -> None:
            if isinstance(value, str):
                text = value
            else:
                text = json.dumps(_to_json_safe(value), ensure_ascii=False)
            self._append_log(text)

        def _safe_help(name: Any = None) -> list[str] | str:
            if name is None:
                ghidra_all = sorted(
                    k
                    for k in {*self._ghidra_ns._entries, *self._ghidra_ns._aliases}
                    if not k.startswith("_")
                )
                names = (
                    [f"ghidra.{k}" for k in ghidra_all]
                    + [f"triage.{k}" for k in self._triage_names]
                    + [
                        f"{namespace}.{name}"
                        for namespace, api in self._extra_namespaces.items()
                        for name in api._entries
                    ]
                    + ["parallel"]
                )
                return [*sorted(names), *_SANDBOX_COOKBOOK_LINES]
            if isinstance(name, _Namespace):
                return sorted(
                    f"{name._ns_name}.{k}"
                    for k in {*name._entries, *name._aliases}
                    if not k.startswith("_")
                )
            if isinstance(name, _ApiCallable):
                if name.name in self._api_docs:
                    return self._api_docs[name.name]
                if name.name.startswith("ghidra."):
                    short = name.name.split(".", 1)[-1]
                    if short in self._api_docs:
                        return self._api_docs[short]
                return name.doc_summary()
            if isinstance(name, _SafeBuiltin):
                lookup_name = name.name
            elif isinstance(name, str):
                lookup_name = name
            else:
                raise TypeError(
                    "help() expects a string, namespace, API callable, or None"
                )
            if lookup_name in self._extra_namespaces:
                ns = self._extra_namespaces[lookup_name]
                return sorted(
                    f"{ns._ns_name}.{k}"
                    for k in {*ns._entries, *ns._aliases}
                    if not k.startswith("_")
                )
            if lookup_name == "parallel":
                return (
                    "parallel(fn, items, max_workers=8, ignore_errors=False) — "
                    "concurrently apply sandbox callable fn to items.\n"
                    + "\n".join(_SANDBOX_COOKBOOK_LINES)
                )
            if lookup_name == "cookbook":
                return "\n".join(_SANDBOX_COOKBOOK_LINES)
            builtin_alias_docs = {
                "ghidra.memory_read_bytes": (
                    "ghidra.memory_read_bytes(program_id, address, length=64, "
                    "resolve_fixups=False, file_fallback=True) -> bytes — "
                    "read raw memory (up to 1 MiB) and decode hex into bytes."
                ),
                "ghidra.memory_read_batch": (
                    "ghidra.memory_read_batch(program_id, items, *, "
                    "resolve_fixups=False, file_fallback=True, ignore_errors=False) -> list[bytes] — "
                    "read up to 2000 (address, length) slots (max 4 MiB total) in one sandbox step."
                ),
                "ghidra.read_memory": (
                    "ghidra.read_memory(program_id, address, length=64) — alias for ghidra.memory_read."
                ),
                "ghidra.search": (
                    "ghidra.search(program_id, kind, query=None, limit=None, offset=None, **extra) — "
                    "facade-isomorphic search across functions/strings/symbols/memory/bytes/..."
                ),
                "ghidra.xrefs": (
                    "ghidra.xrefs(program_id, kind='references', target=None, limit=50, depth=1, **extra) — "
                    "facade-isomorphic xrefs/call_graph/cfg/objc_xrefs/imports_resolve."
                ),
                "ghidra.inspect": (
                    "ghidra.inspect(program_id, kind, target=None, **extra) — "
                    "facade-isomorphic inspect (function/instructions/disassemble/memory/data/pcode/...)."
                ),
                "ghidra.edit": (
                    "ghidra.edit(program_id, action, **extra) — "
                    "facade-isomorphic write action (function_rename/comment_set/memory_patch/...)."
                ),
                "ghidra.function_at": (
                    "ghidra.function_at(program_id, address) — alias for ghidra.function_get."
                ),
                "ghidra.function_containing": (
                    "ghidra.function_containing(program_id, address) — alias for ghidra.function_get."
                ),
                "ghidra.symbols_get": (
                    "ghidra.symbols_get(program_id, ...) — alias for ghidra.symbols_list."
                ),
                "ghidra.decompile": (
                    "ghidra.decompile(program_id, address, ...) — alias for ghidra.decompile_function."
                ),
                "ghidra.search_memory": (
                    "ghidra.search_memory(program_id, hex_pattern, ...) — alias for ghidra.memory_search."
                ),
            }
            candidates = [lookup_name]
            if lookup_name.startswith("ghidra."):
                candidates.append(lookup_name.removeprefix("ghidra."))
            elif lookup_name.startswith("triage."):
                candidates.append(lookup_name.removeprefix("triage."))
            else:
                candidates.append(f"ghidra.{lookup_name}")
                candidates.append(f"triage.{lookup_name}")
            for key in candidates:
                if key in self._api_docs:
                    return self._api_docs[key]
                if key in builtin_alias_docs:
                    return builtin_alias_docs[key]
            return f"No documentation found for '{lookup_name}'. Call help() to list available APIs."

        def _safe_dir(obj: Any = None) -> list[str]:
            if obj is None:
                return sorted(
                    k for k in self._builtins_scope.values if not k.startswith("_")
                )
            if isinstance(obj, _Namespace):
                return sorted(
                    k for k in {*obj._entries, *obj._aliases} if not k.startswith("_")
                )
            if isinstance(obj, dict):
                return sorted(
                    k
                    for k in obj
                    if isinstance(k, str) and not k.startswith("_")
                )
            if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
                methods = set(self._safe_methods.get(obj.type_obj, ()))
                methods.update(self._safe_type_methods.get(obj.type_obj, ()))
                return sorted(k for k in methods if not k.startswith("_"))
            if isinstance(obj, _SafeHash):
                attrs = set(self._safe_methods.get(_SafeHash, ()))
                attrs.update({"name", "digest_size", "block_size"})
                return sorted(k for k in attrs if not k.startswith("_"))
            type_methods = self._safe_methods.get(type(obj))
            if type_methods is not None:
                return sorted(k for k in type_methods if not k.startswith("_"))
            return []

        def _safe_parallel(
            fn: Any,
            items: Iterable[Any],
            max_workers: int = 8,
            ignore_errors: bool = False,
        ) -> list[Any]:
            if not isinstance(fn, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("parallel() fn must be a sandbox callable")
            item_list = self._bounded_materialize(items)
            if not item_list:
                return []
            workers = max(
                1,
                min(
                    int(max_workers),
                    self.parallel_workers,
                    16,
                    _SANDBOX_POOL_MAX_WORKERS,
                    len(item_list),
                ),
            )
            results: list[Any] = [None] * len(item_list)

            def _run_one(item: Any) -> Any:
                self.check_timeout()
                prev_in_worker = getattr(self._thread_local, "in_parallel_worker", False)
                self._thread_local.in_parallel_worker = True
                try:
                    return fn(item)
                except SandboxError:
                    raise
                except Exception as exc:
                    if ignore_errors:
                        return {"error": str(exc)}
                    raise
                finally:
                    self._thread_local.in_parallel_worker = prev_in_worker

            if workers == 1 or getattr(self._thread_local, "in_parallel_worker", False):
                for idx, item in enumerate(item_list):
                    results[idx] = _run_one(item)
                return results

            self.check_timeout()
            pool = _get_sandbox_pool()
            in_flight: dict[Future[Any], int] = {}
            next_idx = 0
            total = len(item_list)

            def _submit_up_to_limit() -> None:
                nonlocal next_idx
                while next_idx < total and len(in_flight) < workers:
                    fut = pool.submit(
                        contextvars.copy_context().run, _run_one, item_list[next_idx]
                    )
                    in_flight[fut] = next_idx
                    next_idx += 1

            try:
                _submit_up_to_limit()
                while in_flight:
                    remaining = self._deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise SandboxTimeoutError(self._timeout_message())
                    done, _ = futures_wait(
                        in_flight,
                        timeout=remaining,
                        return_when=FIRST_COMPLETED,
                    )
                    if not done:
                        raise SandboxTimeoutError(self._timeout_message())
                    for fut in done:
                        idx = in_flight.pop(fut)
                        results[idx] = fut.result()
                    _submit_up_to_limit()
            except BaseException:
                for fut in in_flight:
                    fut.cancel()
                raise
            return results

        def _safe_list(iterable: Iterable[Any] = ()) -> list[Any]:
            return self._bounded_materialize(iterable)

        def _safe_tuple(iterable: Iterable[Any] = ()) -> tuple[Any, ...]:
            return tuple(self._bounded_materialize(iterable))

        def _safe_set(iterable: Iterable[Any] = ()) -> set[Any]:
            return set(self._bounded_materialize(iterable))

        def _safe_dict(*args: Any, **kwargs: Any) -> dict[Any, Any]:
            if len(args) > 1:
                raise TypeError(f"dict expected at most 1 argument, got {len(args)}")
            out: dict[Any, Any] = {}
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(src))
                    out.update(src)
                else:
                    pairs = self._bounded_materialize(src)
                    out.update(pairs)
            if kwargs:
                self._check_collection_size(len(out) + len(kwargs))
                out.update(kwargs)
            return out

        def _safe_sorted(
            iterable: Iterable[Any], *, key: Any = None, reverse: bool = False
        ) -> list[Any]:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("sorted() key must be a sandbox callable")
            items = self._bounded_materialize(iterable)
            return sorted(items, key=key, reverse=reverse)

        def _safe_min(*args: Any, **kwargs: Any) -> Any:
            key = kwargs.get("key")
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("min() key must be a sandbox callable")
            return min(*args, **kwargs)

        def _safe_max(*args: Any, **kwargs: Any) -> Any:
            key = kwargs.get("key")
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("max() key must be a sandbox callable")
            return max(*args, **kwargs)

        def _safe_str(obj: Any = "") -> str:
            res = str(obj)
            self._check_str_size(len(res))
            return res

        def _safe_repr(obj: Any) -> str:
            res = repr(obj)
            self._check_str_size(len(res))
            return res

        def _safe_bytes_fromhex(hex_str: str) -> bytes:
            if not isinstance(hex_str, str):
                raise TypeError("bytes_fromhex() expects a string")
            self._check_str_size(len(hex_str))
            raw = bytes.fromhex(hex_str)
            self._check_str_size(len(raw))
            return raw

        def _safe_hex_to_ascii(hex_str: str) -> str:
            if not isinstance(hex_str, str):
                raise TypeError("hex_to_ascii() expects a hex string")
            self._check_str_size(len(hex_str))
            cleaned = hex_str.strip()
            if cleaned.startswith(("0x", "0X")):
                cleaned = cleaned[2:]
            raw = bytes.fromhex(cleaned)
            self._check_str_size(len(raw))
            return raw.decode("utf-8", errors="replace")

        def _safe_bytes(
            source: Any = b"",
            encoding: str | None = None,
            errors: str = "strict",
        ) -> bytes:
            if encoding is not None:
                if not isinstance(source, str):
                    raise TypeError("encoding without a string argument")
                if not isinstance(encoding, str):
                    raise TypeError("bytes() encoding must be a str")
                if not isinstance(errors, str):
                    raise TypeError("bytes() errors must be a str")
                enc_norm = encoding.lower()
                if enc_norm not in _ALLOWED_TEXT_ENCODINGS:
                    raise SandboxSecurityError(
                        f"Encoding '{encoding}' is not allowed in sandbox"
                    )
                if errors not in _ALLOWED_TEXT_ERRORS:
                    raise SandboxSecurityError(
                        f"Error handler '{errors}' is not allowed in sandbox"
                    )
                self._check_str_size(len(source))
                res = source.encode(enc_norm, errors=errors)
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
            if isinstance(source, Mapping):
                if "hex" in source and isinstance(source["hex"], str):
                    hex_str = source["hex"]
                    if len(hex_str) > _MAX_MEMORY_READ_BYTES * 2:
                        raise SandboxError(
                            f"bytes() hex payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)"
                        )
                    raw = bytes.fromhex(hex_str)
                    if len(raw) > _MAX_MEMORY_READ_BYTES:
                        raise SandboxError(
                            f"bytes() payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)"
                        )
                    return raw
                if "bytes" in source:
                    bval = source["bytes"]
                    if isinstance(bval, (bytes, bytearray)):
                        if len(bval) > _MAX_MEMORY_READ_BYTES:
                            raise SandboxError(
                                f"bytes() payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)"
                            )
                        return bytes(bval)
                    if isinstance(bval, str):
                        if len(bval) > _MAX_MEMORY_READ_BYTES * 2:
                            raise SandboxError(
                                f"bytes() hex payload exceeds maximum allowed ({_MAX_MEMORY_READ_BYTES} bytes)"
                            )
                        return bytes.fromhex(bval)
                    if isinstance(bval, (list, tuple)):
                        items = self._bounded_materialize(bval)
                        self._check_str_size(len(items))
                        return bytes(items)
            items = self._bounded_materialize(source)
            self._check_str_size(len(items))
            return bytes(items)

        def _safe_int_from_bytes(
            data: Any,
            byteorder: str = "big",
            *,
            signed: bool = False,
        ) -> int:
            if isinstance(data, (bytes, bytearray)):
                raw = bytes(data)
            else:
                raw = bytes(self._bounded_materialize(data))
            if len(raw) > 32:
                raise SandboxError(
                    f"int.from_bytes() input length {len(raw)} exceeds maximum allowed (32)"
                )
            if byteorder not in ("big", "little"):
                raise ValueError("byteorder must be either 'little' or 'big'")
            return int.from_bytes(raw, byteorder, signed=bool(signed))

        def _safe_bytearray(*args: Any, **kwargs: Any) -> bytearray:
            return bytearray(_safe_bytes(*args, **kwargs))

        def _safe_bytearray_fromhex(hex_str: str) -> bytearray:
            return bytearray(_safe_bytes_fromhex(hex_str))

        self._safe_type_methods = {
            bytes: {
                "fromhex": _safe_bytes_fromhex,
            },
            bytearray: {
                "fromhex": _safe_bytearray_fromhex,
            },
            int: {
                "from_bytes": _safe_int_from_bytes,
            },
        }

        def _safe_isinstance(obj: Any, classinfo: Any) -> bool:
            allowed_types = (bool, int, float, str, bytes, bytearray, list, dict, set, tuple)

            def _resolve(spec: Any) -> type | tuple[type, ...]:
                if isinstance(spec, _SafeBuiltin) and spec.type_obj in allowed_types:
                    return spec.type_obj
                if isinstance(spec, tuple):
                    resolved: list[type] = []
                    for elt in spec:
                        if isinstance(elt, _SafeBuiltin) and elt.type_obj in allowed_types:
                            resolved.append(elt.type_obj)
                        else:
                            raise SandboxSecurityError(
                                "isinstance() only permits basic built-in types"
                            )
                    return tuple(resolved)
                raise SandboxSecurityError("isinstance() only permits basic built-in types")

            return isinstance(obj, _resolve(classinfo))

        def _check_regex_input(string: str) -> None:
            if len(string) > _MAX_REGEX_INPUT_LEN:
                raise SandboxError(
                    f"Regex input length {len(string)} exceeds maximum allowed "
                    f"({_MAX_REGEX_INPUT_LEN})"
                )

        def _safe_re_search(pattern: str, string: str, flags: int = 0) -> dict[str, Any] | None:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re_search() expects string pattern and string")
            self.check_timeout()
            _check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            match = compiled.search(string)
            self.check_timeout()
            if match is None:
                return None
            return {
                "match": match.group(0),
                "groups": list(match.groups()),
                "groupdict": match.groupdict(),
                "span": [match.start(), match.end()],
            }

        def _safe_re_findall(pattern: str, string: str, flags: int = 0) -> list[Any]:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re_findall() expects string pattern and string")
            self.check_timeout()
            _check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            matches = compiled.findall(string)
            self.check_timeout()
            self._check_collection_size(len(matches))
            return matches

        def _safe_re_sub(
            pattern: str, repl: Any, string: str, count: int = 0, flags: int = 0
        ) -> str:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re_sub() expects string pattern and string")
            if not isinstance(repl, str):
                raise TypeError("re_sub() replacement must be a string")
            if not isinstance(count, int):
                raise TypeError("re_sub() count must be an int")
            self.check_timeout()
            _check_regex_input(string)
            self._check_str_size(len(repl))
            compiled = _compile_safe_regex(pattern, flags)
            return self._exec_safe_re_sub(compiled, repl, string, count)

        def _safe_json_loads(raw: str | bytes | bytearray) -> Any:
            if not isinstance(raw, (str, bytes, bytearray)):
                raise TypeError("json_loads() expects a string or bytes")
            self._check_str_size(len(raw))
            parsed = json.loads(raw)
            self._check_nested_collection_size(parsed)
            return parsed

        def _safe_json_dumps(
            obj: Any,
            *,
            indent: int | str | None = None,
            sort_keys: bool = False,
            ensure_ascii: bool = True,
            separators: tuple[str, str] | list[str] | None = None,
            default: Any = None,
        ) -> str:
            if indent is not None:
                if isinstance(indent, bool):
                    raise TypeError("json.dumps() indent must be an int, str, or None")
                if isinstance(indent, int):
                    if indent > 16:
                        raise SandboxError("json.dumps() indent exceeds maximum allowed (16)")
                elif isinstance(indent, str):
                    if len(indent) > 16:
                        raise SandboxError("json.dumps() indent string exceeds maximum allowed (16)")
                else:
                    raise TypeError("json.dumps() indent must be an int, str, or None")
            sep_tuple: tuple[str, str] | None = None
            if separators is not None:
                if (
                    not isinstance(separators, (tuple, list))
                    or len(separators) != 2
                    or not all(isinstance(s, str) for s in separators)
                ):
                    raise TypeError("json.dumps() separators must be a 2-tuple of strings")
                if any(len(s) > 16 for s in separators):
                    raise SandboxError("json.dumps() separator exceeds maximum allowed length (16)")
                sep_tuple = (separators[0], separators[1])
            if default is not None and not isinstance(default, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("json.dumps() default must be a sandbox callable")
            dumped = json.dumps(
                _to_json_safe(obj),
                indent=indent,
                sort_keys=bool(sort_keys),
                ensure_ascii=bool(ensure_ascii),
                separators=sep_tuple,
            )
            self._check_str_size(len(dumped))
            return dumped

        def _safe_getattr(obj: Any, name: Any, *default: Any) -> Any:
            if len(default) > 1:
                raise TypeError(f"getattr expected at most 3 arguments, got {2 + len(default)}")
            if not isinstance(name, str):
                raise TypeError("attribute name must be string")
            if name.startswith("_"):
                raise SandboxSecurityError(f"Access to private attribute '{name}' is forbidden")
            found = self._lookup_safe_attr(obj, name)
            if found is not _MISSING_DEFAULT:
                return found
            if default:
                return default[0]
            raise AttributeError(f"'{type(obj).__name__}' object has no attribute '{name}'")

        def _safe_hasattr(obj: Any, name: Any) -> bool:
            if not isinstance(name, str):
                raise TypeError("attribute name must be string")
            if name.startswith("_"):
                return False
            return self._lookup_safe_attr(obj, name) is not _MISSING_DEFAULT

        type_builtins: dict[type, _SafeBuiltin] = {
            list: _SafeBuiltin("list", _safe_list, type_obj=list),
            dict: _SafeBuiltin("dict", _safe_dict, type_obj=dict),
            set: _SafeBuiltin("set", _safe_set, type_obj=set),
            tuple: _SafeBuiltin("tuple", _safe_tuple, type_obj=tuple),
            str: _SafeBuiltin("str", _safe_str, type_obj=str),
            bytes: _SafeBuiltin("bytes", _safe_bytes, type_obj=bytes),
            bytearray: _SafeBuiltin("bytearray", _safe_bytearray, type_obj=bytearray),
            int: _SafeBuiltin("int", int, type_obj=int),
            float: _SafeBuiltin("float", float, type_obj=float),
            bool: _SafeBuiltin("bool", bool, type_obj=bool),
        }
        other_types: dict[str, _SafeType] = {}

        def _safe_type(*args: Any, **kwargs: Any) -> Any:
            if len(args) >= 3:
                raise SandboxSecurityError(
                    "Dynamic class creation via 3-argument type() is forbidden in sandbox"
                )
            if len(args) != 1 or kwargs:
                raise TypeError(f"type() takes 1 argument in sandbox, got {len(args)}")
            obj = args[0]
            actual_type = type(obj)
            builtin_type = type_builtins.get(actual_type)
            if builtin_type is not None:
                return builtin_type
            type_name = actual_type.__name__
            cached = other_types.get(type_name)
            if cached is None:
                cached = _SafeType(type_name)
                other_types[type_name] = cached
            return cached

        json_loads_builtin = _SafeBuiltin("json_loads", _safe_json_loads)
        json_dumps_builtin = _SafeBuiltin("json_dumps", _safe_json_dumps)
        json_ns = _Namespace(
            "json",
            {
                "loads": json_loads_builtin,
                "dumps": json_dumps_builtin,
            },
        )

        self._importable_modules = self._build_importable_modules(
            json_ns=json_ns,
            check_regex_input=_check_regex_input,
            re_findall=_safe_re_findall,
            re_sub=_safe_re_sub,
        )

        def _safe_import(
            name: Any,
            globals: Any = None,
            locals: Any = None,
            fromlist: Any = (),
            level: int = 0,
        ) -> _Namespace:
            del globals, locals, fromlist
            if not isinstance(level, int) or level != 0:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            return self._import_module(name)

        def _safe_iter(iterable: Any) -> _SandboxGenerator:
            if isinstance(iterable, _SandboxGenerator):
                return iterable
            return _SandboxGenerator(iter(iterable))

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

        def _safe_reversed(seq: Any) -> _SandboxGenerator:
            items = self._bounded_materialize(seq)
            return _SandboxGenerator(reversed(items))

        def _safe_map(fn: Any, *iterables: Iterable[Any]) -> _SandboxGenerator:
            if not isinstance(fn, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("map() fn must be a sandbox callable")
            if not iterables:
                raise TypeError("map() must have at least two arguments")

            def _gen() -> Iterator[Any]:
                for args_tuple in zip(*iterables):
                    self._step()
                    yield fn(*args_tuple)

            return _SandboxGenerator(_gen())

        def _safe_filter(fn: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            if fn is not None and not isinstance(fn, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("filter() fn must be a sandbox callable or None")

            def _gen() -> Iterator[Any]:
                for item in iterable:
                    self._step()
                    keep = bool(item) if fn is None else bool(fn(item))
                    if keep:
                        yield item

            return _SandboxGenerator(_gen())

        return {
            "__import__": _SafeBuiltin("__import__", _safe_import),
            "ghidra": self._ghidra_ns,
            "triage": self._triage_ns,
            "json": json_ns,
            "parallel": _SafeBuiltin("parallel", _safe_parallel),
            "help": _SafeBuiltin("help", _safe_help),
            "dir": _SafeBuiltin("dir", _safe_dir),
            "print": _SafeBuiltin("print", _safe_print),
            "emit": _SafeBuiltin("emit", _safe_emit),
            "len": _SafeBuiltin("len", len),
            "min": _SafeBuiltin("min", _safe_min),
            "max": _SafeBuiltin("max", _safe_max),
            "sorted": _SafeBuiltin("sorted", _safe_sorted),
            "sum": _SafeBuiltin("sum", sum),
            "enumerate": _SafeBuiltin("enumerate", enumerate),
            "zip": _SafeBuiltin("zip", zip),
            "range": _SafeBuiltin("range", range),
            "iter": _SafeBuiltin("iter", _safe_iter),
            "next": _SafeBuiltin("next", _safe_next),
            "reversed": _SafeBuiltin("reversed", _safe_reversed),
            "map": _SafeBuiltin("map", _safe_map),
            "filter": _SafeBuiltin("filter", _safe_filter),
            "list": type_builtins[list],
            "dict": type_builtins[dict],
            "set": type_builtins[set],
            "tuple": type_builtins[tuple],
            "str": type_builtins[str],
            "bytes": type_builtins[bytes],
            "bytearray": type_builtins[bytearray],
            "int": type_builtins[int],
            "float": type_builtins[float],
            "bool": type_builtins[bool],
            "type": _SafeBuiltin("type", _safe_type),
            "getattr": _SafeBuiltin("getattr", _safe_getattr),
            "hasattr": _SafeBuiltin("hasattr", _safe_hasattr),
            "chr": _SafeBuiltin("chr", chr),
            "ord": _SafeBuiltin("ord", ord),
            "divmod": _SafeBuiltin("divmod", divmod),
            "repr": _SafeBuiltin("repr", _safe_repr),
            "hex": _SafeBuiltin("hex", hex),
            "oct": _SafeBuiltin("oct", oct),
            "bin": _SafeBuiltin("bin", bin),
            "abs": _SafeBuiltin("abs", abs),
            "round": _SafeBuiltin("round", round),
            "any": _SafeBuiltin("any", any),
            "all": _SafeBuiltin("all", all),
            "isinstance": _SafeBuiltin("isinstance", _safe_isinstance),
            "bytes_fromhex": _SafeBuiltin("bytes_fromhex", _safe_bytes_fromhex),
            "hex_to_ascii": _SafeBuiltin("hex_to_ascii", _safe_hex_to_ascii),
            "re_search": _SafeBuiltin("re_search", _safe_re_search),
            "re_findall": _SafeBuiltin("re_findall", _safe_re_findall),
            "re_sub": _SafeBuiltin("re_sub", _safe_re_sub),
            "json_loads": json_loads_builtin,
            "json_dumps": json_dumps_builtin,
        }

    def _import_module(self, name: Any) -> _Namespace:
        if not isinstance(name, str) or name not in self._importable_modules:
            raise SandboxSecurityError(_forbidden_import_message(name))
        return self._importable_modules[name]

    def _build_importable_modules(
        self,
        *,
        json_ns: _Namespace,
        check_regex_input: Callable[[str], None],
        re_findall: Callable[..., list[Any]],
        re_sub: Callable[..., str],
    ) -> dict[str, _Namespace]:
        # ---- re --------------------------------------------------------
        def _re_mod_search(pattern: str, string: str, flags: int = 0) -> _SafeMatch | None:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re.search() expects string pattern and string")
            self.check_timeout()
            check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            m = compiled.search(string)
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _re_mod_match(pattern: str, string: str, flags: int = 0) -> _SafeMatch | None:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re.match() expects string pattern and string")
            self.check_timeout()
            check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            m = compiled.match(string)
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _re_mod_fullmatch(pattern: str, string: str, flags: int = 0) -> _SafeMatch | None:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re.fullmatch() expects string pattern and string")
            self.check_timeout()
            check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            m = compiled.fullmatch(string)
            self.check_timeout()
            return _SafeMatch(m) if m is not None else None

        def _re_mod_finditer(pattern: str, string: str, flags: int = 0) -> _SandboxGenerator:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re.finditer() expects string pattern and string")
            self.check_timeout()
            check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)

            def _gen() -> Iterator[_SafeMatch]:
                for m in compiled.finditer(string):
                    self.check_timeout()
                    yield _SafeMatch(m)

            return _SandboxGenerator(_gen())

        def _re_mod_split(
            pattern: str, string: str, maxsplit: int = 0, flags: int = 0
        ) -> list[str]:
            if not isinstance(pattern, str) or not isinstance(string, str):
                raise TypeError("re.split() expects string pattern and string")
            self.check_timeout()
            check_regex_input(string)
            compiled = _compile_safe_regex(pattern, flags)
            parts = compiled.split(string, maxsplit=maxsplit)
            self.check_timeout()
            self._check_collection_size(len(parts))
            return parts

        def _re_mod_compile(pattern: str, flags: int = 0) -> _SafeRegex:
            if not isinstance(pattern, str):
                raise TypeError("re.compile() expects a string pattern")
            return _SafeRegex(_compile_safe_regex(pattern, flags), self)

        def _re_mod_escape(pattern: str) -> str:
            if not isinstance(pattern, str):
                raise TypeError("re.escape() expects a string")
            self._check_str_size(len(pattern) * 2)
            res = re.escape(pattern)
            self._check_str_size(len(res))
            return res

        re_ns = _Namespace(
            "re",
            {
                "search": _SafeBuiltin("re.search", _re_mod_search),
                "match": _SafeBuiltin("re.match", _re_mod_match),
                "fullmatch": _SafeBuiltin("re.fullmatch", _re_mod_fullmatch),
                "findall": _SafeBuiltin("re.findall", re_findall),
                "finditer": _SafeBuiltin("re.finditer", _re_mod_finditer),
                "sub": _SafeBuiltin("re.sub", re_sub),
                "split": _SafeBuiltin("re.split", _re_mod_split),
                "compile": _SafeBuiltin("re.compile", _re_mod_compile),
                "escape": _SafeBuiltin("re.escape", _re_mod_escape),
                "IGNORECASE": re.IGNORECASE,
                "I": re.I,
                "MULTILINE": re.MULTILINE,
                "M": re.M,
                "DOTALL": re.DOTALL,
                "S": re.S,
                "ASCII": re.ASCII,
                "A": re.A,
                "VERBOSE": re.VERBOSE,
                "X": re.X,
            },
        )

        # ---- math ------------------------------------------------------
        def _safe_factorial(n: int) -> int:
            if not isinstance(n, int) or isinstance(n, bool):
                raise TypeError("factorial() only accepts integral values")
            if n < 0 or n > 1000:
                raise SandboxError(f"math.factorial({n}) outside allowed range (0..1000)")
            return math.factorial(n)

        def _safe_comb(n: int, k: int) -> int:
            if n > 1000 or k > 1000:
                raise SandboxError("math.comb() arguments exceed maximum allowed (1000)")
            return math.comb(n, k)

        def _safe_perm(n: int, k: int | None = None) -> int:
            if n > 1000 or (k is not None and k > 1000):
                raise SandboxError("math.perm() arguments exceed maximum allowed (1000)")
            return math.perm(n, k)

        def _safe_prod(iterable: Iterable[Any], *, start: Any = 1) -> Any:
            items = self._bounded_materialize(iterable)
            acc = start
            for item in items:
                acc = acc * item
                if isinstance(acc, int) and acc.bit_length() > 65_536:
                    raise SandboxError("math.prod() integer result exceeds safe bit limit")
            return acc

        def _safe_fsum(iterable: Iterable[Any]) -> float:
            return math.fsum(self._bounded_materialize(iterable))

        math_ns = _Namespace(
            "math",
            {
                "pi": math.pi,
                "e": math.e,
                "tau": math.tau,
                "inf": math.inf,
                "nan": math.nan,
                "ceil": _SafeBuiltin("math.ceil", math.ceil),
                "floor": _SafeBuiltin("math.floor", math.floor),
                "trunc": _SafeBuiltin("math.trunc", math.trunc),
                "fabs": _SafeBuiltin("math.fabs", math.fabs),
                "sqrt": _SafeBuiltin("math.sqrt", math.sqrt),
                "isqrt": _SafeBuiltin("math.isqrt", math.isqrt),
                "pow": _SafeBuiltin("math.pow", math.pow),
                "exp": _SafeBuiltin("math.exp", math.exp),
                "log": _SafeBuiltin("math.log", math.log),
                "log2": _SafeBuiltin("math.log2", math.log2),
                "log10": _SafeBuiltin("math.log10", math.log10),
                "sin": _SafeBuiltin("math.sin", math.sin),
                "cos": _SafeBuiltin("math.cos", math.cos),
                "tan": _SafeBuiltin("math.tan", math.tan),
                "asin": _SafeBuiltin("math.asin", math.asin),
                "acos": _SafeBuiltin("math.acos", math.acos),
                "atan": _SafeBuiltin("math.atan", math.atan),
                "atan2": _SafeBuiltin("math.atan2", math.atan2),
                "hypot": _SafeBuiltin("math.hypot", math.hypot),
                "degrees": _SafeBuiltin("math.degrees", math.degrees),
                "radians": _SafeBuiltin("math.radians", math.radians),
                "gcd": _SafeBuiltin("math.gcd", math.gcd),
                "lcm": _SafeBuiltin("math.lcm", math.lcm),
                "comb": _SafeBuiltin("math.comb", _safe_comb),
                "perm": _SafeBuiltin("math.perm", _safe_perm),
                "factorial": _SafeBuiltin("math.factorial", _safe_factorial),
                "isnan": _SafeBuiltin("math.isnan", math.isnan),
                "isinf": _SafeBuiltin("math.isinf", math.isinf),
                "isfinite": _SafeBuiltin("math.isfinite", math.isfinite),
                "isclose": _SafeBuiltin("math.isclose", math.isclose),
                "copysign": _SafeBuiltin("math.copysign", math.copysign),
                "fmod": _SafeBuiltin("math.fmod", math.fmod),
                "modf": _SafeBuiltin("math.modf", math.modf),
                "frexp": _SafeBuiltin("math.frexp", math.frexp),
                "ldexp": _SafeBuiltin("math.ldexp", math.ldexp),
                "prod": _SafeBuiltin("math.prod", _safe_prod),
                "fsum": _SafeBuiltin("math.fsum", _safe_fsum),
            },
        )

        # ---- struct ----------------------------------------------------
        def _safe_struct_pack(fmt: str | bytes, *values: Any) -> bytes:
            size = struct.calcsize(fmt)
            self._check_str_size(size)
            return struct.pack(fmt, *values)

        def _safe_struct_unpack(fmt: str | bytes, buffer: bytes | bytearray) -> tuple[Any, ...]:
            size = struct.calcsize(fmt)
            self._check_str_size(size)
            res = struct.unpack(fmt, buffer)
            self._check_collection_size(len(res))
            return res

        def _safe_struct_unpack_from(
            fmt: str | bytes, buffer: bytes | bytearray, offset: int = 0
        ) -> tuple[Any, ...]:
            size = struct.calcsize(fmt)
            self._check_str_size(size)
            res = struct.unpack_from(fmt, buffer, offset)
            self._check_collection_size(len(res))
            return res

        def _safe_struct_iter_unpack(
            fmt: str | bytes, buffer: bytes | bytearray
        ) -> _SandboxGenerator:
            size = struct.calcsize(fmt)
            self._check_str_size(size)
            it = struct.iter_unpack(fmt, buffer)

            def _gen() -> Iterator[tuple[Any, ...]]:
                for item in it:
                    self._step()
                    yield item

            return _SandboxGenerator(_gen())

        struct_ns = _Namespace(
            "struct",
            {
                "pack": _SafeBuiltin("struct.pack", _safe_struct_pack),
                "unpack": _SafeBuiltin("struct.unpack", _safe_struct_unpack),
                "unpack_from": _SafeBuiltin("struct.unpack_from", _safe_struct_unpack_from),
                "iter_unpack": _SafeBuiltin("struct.iter_unpack", _safe_struct_iter_unpack),
                "calcsize": _SafeBuiltin("struct.calcsize", struct.calcsize),
            },
        )

        # ---- base64 ----------------------------------------------------
        def _wrap_b64(name: str, fn: Callable[..., bytes]) -> _SafeBuiltin:
            def _wrapped(data: Any, *args: Any, **kwargs: Any) -> bytes:
                if isinstance(data, (bytes, bytearray, str)):
                    self._check_str_size(len(data))
                out = fn(data, *args, **kwargs)
                self._check_str_size(len(out))
                return out

            return _SafeBuiltin(f"base64.{name}", _wrapped)

        base64_ns = _Namespace(
            "base64",
            {
                "b64encode": _wrap_b64("b64encode", base64.b64encode),
                "b64decode": _wrap_b64("b64decode", base64.b64decode),
                "urlsafe_b64encode": _wrap_b64("urlsafe_b64encode", base64.urlsafe_b64encode),
                "urlsafe_b64decode": _wrap_b64("urlsafe_b64decode", base64.urlsafe_b64decode),
                "b32encode": _wrap_b64("b32encode", base64.b32encode),
                "b32decode": _wrap_b64("b32decode", base64.b32decode),
                "b16encode": _wrap_b64("b16encode", base64.b16encode),
                "b16decode": _wrap_b64("b16decode", base64.b16decode),
                "b85encode": _wrap_b64("b85encode", base64.b85encode),
                "b85decode": _wrap_b64("b85decode", base64.b85decode),
                "a85encode": _wrap_b64("a85encode", base64.a85encode),
                "a85decode": _wrap_b64("a85decode", base64.a85decode),
            },
        )

        # ---- zlib ------------------------------------------------------
        def _safe_zlib_compress(data: bytes | bytearray, level: int = -1) -> bytes:
            self._check_str_size(len(data))
            out = zlib.compress(data, level)
            self._check_str_size(len(out))
            return out

        def _safe_zlib_decompress(
            data: bytes | bytearray, wbits: int = zlib.MAX_WBITS
        ) -> bytes:
            self._check_str_size(len(data))
            decomp = zlib.decompressobj(wbits)
            out = decomp.decompress(data, self._max_str_chars + 1)
            if len(out) > self._max_str_chars or decomp.unconsumed_tail:
                raise SandboxError(
                    f"Decompressed zlib output exceeds maximum allowed ({self._max_str_chars} bytes)"
                )
            tail = decomp.flush()
            if len(out) + len(tail) > self._max_str_chars:
                raise SandboxError(
                    f"Decompressed zlib output exceeds maximum allowed ({self._max_str_chars} bytes)"
                )
            return out + tail

        def _safe_zlib_crc32(data: bytes | bytearray, value: int = 0) -> int:
            self._check_str_size(len(data))
            return zlib.crc32(data, value)

        def _safe_zlib_adler32(data: bytes | bytearray, value: int = 1) -> int:
            self._check_str_size(len(data))
            return zlib.adler32(data, value)

        zlib_ns = _Namespace(
            "zlib",
            {
                "compress": _SafeBuiltin("zlib.compress", _safe_zlib_compress),
                "decompress": _SafeBuiltin("zlib.decompress", _safe_zlib_decompress),
                "crc32": _SafeBuiltin("zlib.crc32", _safe_zlib_crc32),
                "adler32": _SafeBuiltin("zlib.adler32", _safe_zlib_adler32),
                "MAX_WBITS": zlib.MAX_WBITS,
                "DEFLATED": zlib.DEFLATED,
            },
        )

        # ---- collections -----------------------------------------------
        def _safe_counter(*args: Any, **kwargs: Any) -> collections.Counter[Any]:
            if len(args) > 1:
                raise TypeError(f"Counter expected at most 1 argument, got {len(args)}")
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(src) + len(kwargs))
                    return collections.Counter(src, **kwargs)
                items = self._bounded_materialize(src)
                self._check_collection_size(len(items) + len(kwargs))
                return collections.Counter(items, **kwargs)
            self._check_collection_size(len(kwargs))
            return collections.Counter(**kwargs)

        def _safe_defaultdict(
            default_factory: Any = None, *args: Any, **kwargs: Any
        ) -> collections.defaultdict[Any, Any]:
            if default_factory is not None and not isinstance(
                default_factory, _SANDBOX_CALLABLE_TYPES
            ):
                raise SandboxSecurityError(
                    "defaultdict() default_factory must be a sandbox callable or None"
                )
            if len(args) > 1:
                raise TypeError(f"defaultdict expected at most 2 arguments, got {len(args) + 1}")
            out: collections.defaultdict[Any, Any] = collections.defaultdict(default_factory)
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(src))
                    out.update(src)
                else:
                    pairs = self._bounded_materialize(src)
                    out.update(pairs)
            if kwargs:
                self._check_collection_size(len(out) + len(kwargs))
                out.update(kwargs)
            return out

        def _safe_ordered_dict(*args: Any, **kwargs: Any) -> collections.OrderedDict[Any, Any]:
            if len(args) > 1:
                raise TypeError(f"OrderedDict expected at most 1 argument, got {len(args)}")
            out: collections.OrderedDict[Any, Any] = collections.OrderedDict()
            if args:
                src = args[0]
                if isinstance(src, Mapping):
                    self._check_collection_size(len(src))
                    out.update(src)
                else:
                    pairs = self._bounded_materialize(src)
                    out.update(pairs)
            if kwargs:
                self._check_collection_size(len(out) + len(kwargs))
                out.update(kwargs)
            return out

        def _safe_deque(
            iterable: Iterable[Any] = (), maxlen: int | None = None
        ) -> collections.deque[Any]:
            if maxlen is not None:
                if not isinstance(maxlen, int) or isinstance(maxlen, bool):
                    raise TypeError("deque() maxlen must be an int or None")
                if maxlen < 0:
                    raise ValueError("maxlen must be non-negative")
                self._check_collection_size(maxlen)
            items = self._bounded_materialize(iterable)
            return collections.deque(items, maxlen=maxlen)

        collections_ns = _Namespace(
            "collections",
            {
                "Counter": _SafeBuiltin("collections.Counter", _safe_counter),
                "defaultdict": _SafeBuiltin("collections.defaultdict", _safe_defaultdict),
                "OrderedDict": _SafeBuiltin("collections.OrderedDict", _safe_ordered_dict),
                "deque": _SafeBuiltin("collections.deque", _safe_deque),
            },
        )

        # ---- itertools -------------------------------------------------
        def _wrap_iter(it: Iterator[Any]) -> _SandboxGenerator:
            def _gen() -> Iterator[Any]:
                for item in it:
                    self._step()
                    yield item

            return _SandboxGenerator(_gen())

        def _safe_islice(*args: Any) -> _SandboxGenerator:
            return _wrap_iter(itertools.islice(*args))

        def _safe_chain(*iterables: Iterable[Any]) -> _SandboxGenerator:
            return _wrap_iter(itertools.chain(*iterables))

        def _safe_zip_longest(*iterables: Iterable[Any], fillvalue: Any = None) -> _SandboxGenerator:
            return _wrap_iter(itertools.zip_longest(*iterables, fillvalue=fillvalue))

        def _safe_takewhile(predicate: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            if not isinstance(predicate, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("takewhile() predicate must be a sandbox callable")
            return _wrap_iter(itertools.takewhile(predicate, iterable))

        def _safe_dropwhile(predicate: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            if not isinstance(predicate, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("dropwhile() predicate must be a sandbox callable")
            return _wrap_iter(itertools.dropwhile(predicate, iterable))

        def _safe_filterfalse(predicate: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            if predicate is not None and not isinstance(predicate, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("filterfalse() predicate must be a sandbox callable")
            return _wrap_iter(itertools.filterfalse(predicate, iterable))

        def _safe_groupby(iterable: Iterable[Any], key: Any = None) -> _SandboxGenerator:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("groupby() key must be a sandbox callable")

            def _gen() -> Iterator[tuple[Any, _SandboxGenerator]]:
                for k, grp in itertools.groupby(iterable, key=key):
                    self._step()
                    yield k, _wrap_iter(grp)

            return _SandboxGenerator(_gen())

        def _safe_accumulate(
            iterable: Iterable[Any], func: Any = None, *, initial: Any = None
        ) -> _SandboxGenerator:
            if func is not None and not isinstance(func, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("accumulate() func must be a sandbox callable")
            if func is None:
                return _wrap_iter(itertools.accumulate(iterable, initial=initial))
            return _wrap_iter(itertools.accumulate(iterable, func, initial=initial))

        def _safe_starmap(func: Any, iterable: Iterable[Any]) -> _SandboxGenerator:
            if not isinstance(func, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("starmap() func must be a sandbox callable")
            return _wrap_iter(itertools.starmap(func, iterable))

        def _safe_compress(data: Iterable[Any], selectors: Iterable[Any]) -> _SandboxGenerator:
            return _wrap_iter(itertools.compress(data, selectors))

        def _safe_pairwise(iterable: Iterable[Any]) -> _SandboxGenerator:
            return _wrap_iter(itertools.pairwise(iterable))

        def _safe_repeat(obj: Any, times: int | None = None) -> _SandboxGenerator:
            if times is None:
                return _wrap_iter(itertools.repeat(obj))
            return _wrap_iter(itertools.repeat(obj, times))

        def _safe_count(start: int | float = 0, step: int | float = 1) -> _SandboxGenerator:
            return _wrap_iter(itertools.count(start, step))

        def _safe_cycle(iterable: Iterable[Any]) -> _SandboxGenerator:
            items = self._bounded_materialize(iterable)
            return _wrap_iter(itertools.cycle(items))

        def _safe_product(*iterables: Iterable[Any], repeat: int = 1) -> _SandboxGenerator:
            if not isinstance(repeat, int) or repeat < 0 or repeat > 32:
                raise SandboxError("itertools.product() repeat outside allowed range (0..32)")
            mats = [self._bounded_materialize(it) for it in iterables]
            return _wrap_iter(itertools.product(*mats, repeat=repeat))

        def _safe_permutations(iterable: Iterable[Any], r: int | None = None) -> _SandboxGenerator:
            items = self._bounded_materialize(iterable)
            return _wrap_iter(itertools.permutations(items, r))

        def _safe_combinations(iterable: Iterable[Any], r: int) -> _SandboxGenerator:
            items = self._bounded_materialize(iterable)
            return _wrap_iter(itertools.combinations(items, r))

        def _safe_combinations_with_replacement(
            iterable: Iterable[Any], r: int
        ) -> _SandboxGenerator:
            items = self._bounded_materialize(iterable)
            return _wrap_iter(itertools.combinations_with_replacement(items, r))

        itertools_entries: dict[str, Any] = {
            "islice": _SafeBuiltin("itertools.islice", _safe_islice),
            "chain": _SafeBuiltin("itertools.chain", _safe_chain),
            "zip_longest": _SafeBuiltin("itertools.zip_longest", _safe_zip_longest),
            "takewhile": _SafeBuiltin("itertools.takewhile", _safe_takewhile),
            "dropwhile": _SafeBuiltin("itertools.dropwhile", _safe_dropwhile),
            "filterfalse": _SafeBuiltin("itertools.filterfalse", _safe_filterfalse),
            "groupby": _SafeBuiltin("itertools.groupby", _safe_groupby),
            "accumulate": _SafeBuiltin("itertools.accumulate", _safe_accumulate),
            "starmap": _SafeBuiltin("itertools.starmap", _safe_starmap),
            "compress": _SafeBuiltin("itertools.compress", _safe_compress),
            "pairwise": _SafeBuiltin("itertools.pairwise", _safe_pairwise),
            "repeat": _SafeBuiltin("itertools.repeat", _safe_repeat),
            "count": _SafeBuiltin("itertools.count", _safe_count),
            "cycle": _SafeBuiltin("itertools.cycle", _safe_cycle),
            "product": _SafeBuiltin("itertools.product", _safe_product),
            "permutations": _SafeBuiltin("itertools.permutations", _safe_permutations),
            "combinations": _SafeBuiltin("itertools.combinations", _safe_combinations),
            "combinations_with_replacement": _SafeBuiltin(
                "itertools.combinations_with_replacement", _safe_combinations_with_replacement
            ),
        }
        if hasattr(itertools, "batched"):
            def _safe_batched(iterable: Iterable[Any], n: int) -> _SandboxGenerator:
                return _wrap_iter(itertools.batched(iterable, n))

            itertools_entries["batched"] = _SafeBuiltin("itertools.batched", _safe_batched)
        itertools_ns = _Namespace("itertools", itertools_entries)

        # ---- functools -------------------------------------------------
        def _safe_reduce(func: Any, iterable: Iterable[Any], *initial: Any) -> Any:
            if not isinstance(func, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("reduce() func must be a sandbox callable")
            if len(initial) > 1:
                raise TypeError(f"reduce expected at most 3 arguments, got {2 + len(initial)}")
            it = iter(iterable)
            if initial:
                acc = initial[0]
            else:
                try:
                    acc = next(it)
                except StopIteration as exc:
                    raise TypeError("reduce() of empty iterable with no initial value") from exc
            for item in it:
                self._step()
                acc = func(acc, item)
            return acc

        def _safe_partial(func: Any, *p_args: Any, **p_kwargs: Any) -> _SafeBuiltin:
            if not isinstance(func, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("partial() func must be a sandbox callable")

            def _bound(*args: Any, **kwargs: Any) -> Any:
                merged_kw = dict(p_kwargs)
                merged_kw.update(kwargs)
                return func(*p_args, *args, **merged_kw)

            return _SafeBuiltin("functools.partial", _bound)

        def _safe_cmp_to_key(mycmp: Any) -> _SafeBuiltin:
            if not isinstance(mycmp, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("cmp_to_key() mycmp must be a sandbox callable")
            return _SafeBuiltin("functools.cmp_to_key", functools.cmp_to_key(mycmp))

        functools_ns = _Namespace(
            "functools",
            {
                "reduce": _SafeBuiltin("functools.reduce", _safe_reduce),
                "partial": _SafeBuiltin("functools.partial", _safe_partial),
                "cmp_to_key": _SafeBuiltin("functools.cmp_to_key", _safe_cmp_to_key),
            },
        )

        # ---- hashlib ---------------------------------------------------
        def _make_hash(
            alg: str,
            data: Any = b"",
            *,
            digest_size: int | None = None,
            key: bytes | None = None,
        ) -> _SafeHash:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError(f"{alg}() expects bytes or bytearray")
            if len(data) > _MAX_HASH_INPUT_BYTES:
                raise SandboxError(
                    f"Hash input size {len(data)} exceeds maximum allowed "
                    f"({_MAX_HASH_INPUT_BYTES} bytes)"
                )
            self.check_timeout()
            if alg in ("blake2b", "blake2s"):
                max_digest = 64 if alg == "blake2b" else 32
                kwargs: dict[str, Any] = {}
                if digest_size is not None:
                    if (
                        not isinstance(digest_size, int)
                        or isinstance(digest_size, bool)
                        or not 1 <= digest_size <= max_digest
                    ):
                        raise ValueError(
                            f"{alg}() digest_size must be an int between 1 and {max_digest}"
                        )
                    kwargs["digest_size"] = digest_size
                if key is not None:
                    if not isinstance(key, (bytes, bytearray)) or len(key) > max_digest:
                        raise ValueError(
                            f"{alg}() key must be bytes with length <= {max_digest}"
                        )
                    kwargs["key"] = bytes(key)
                ctor = hashlib.blake2b if alg == "blake2b" else hashlib.blake2s
                hasher = ctor(data, **kwargs)
            else:
                hasher = hashlib.new(alg, data)
            return _SafeHash(hasher, alg, self, bytes_fed=len(data))

        def _wrap_hash_ctor(alg: str) -> _SafeBuiltin:
            if alg in ("blake2b", "blake2s"):

                def _blake(
                    data: Any = b"",
                    *,
                    digest_size: int | None = None,
                    key: bytes | None = None,
                ) -> _SafeHash:
                    return _make_hash(alg, data, digest_size=digest_size, key=key)

                return _SafeBuiltin(f"hashlib.{alg}", _blake)

            def _ctor(data: Any = b"") -> _SafeHash:
                return _make_hash(alg, data)

            return _SafeBuiltin(f"hashlib.{alg}", _ctor)

        def _safe_hashlib_new(name: Any, data: Any = b"") -> _SafeHash:
            if not isinstance(name, str):
                raise TypeError("hashlib.new() algorithm name must be a string")
            alg = name.lower().replace("-", "_")
            if alg not in _ALLOWED_HASH_ALGORITHMS:
                raise SandboxSecurityError(
                    f"Hash algorithm '{name}' is not allowed in sandbox"
                )
            return _make_hash(alg, data)

        hashlib_entries: dict[str, Any] = {
            alg: _wrap_hash_ctor(alg) for alg in sorted(_ALLOWED_HASH_ALGORITHMS)
        }
        hashlib_entries["new"] = _SafeBuiltin("hashlib.new", _safe_hashlib_new)
        hashlib_entries["algorithms_guaranteed"] = set(_ALLOWED_HASH_ALGORITHMS)
        hashlib_ns = _Namespace("hashlib", hashlib_entries)

        # ---- binascii --------------------------------------------------
        def _safe_hexlify(data: Any, *args: Any) -> bytes:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("hexlify() expects bytes or bytearray")
            self._check_str_size(len(data) * 2)
            out = binascii.hexlify(data, *args)
            self._check_str_size(len(out))
            return out

        def _safe_unhexlify(hexstr: Any) -> bytes:
            if not isinstance(hexstr, (str, bytes, bytearray)):
                raise TypeError("unhexlify() expects str, bytes, or bytearray")
            self._check_str_size(len(hexstr))
            out = binascii.unhexlify(hexstr)
            self._check_str_size(len(out))
            return out

        def _safe_b2a_base64(data: Any, *, newline: bool = True) -> bytes:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("b2a_base64() expects bytes or bytearray")
            self._check_str_size(len(data))
            out = binascii.b2a_base64(data, newline=bool(newline))
            self._check_str_size(len(out))
            return out

        def _safe_a2b_base64(data: Any, *, strict_mode: bool = False) -> bytes:
            if not isinstance(data, (str, bytes, bytearray)):
                raise TypeError("a2b_base64() expects str, bytes, or bytearray")
            self._check_str_size(len(data))
            out = binascii.a2b_base64(data, strict_mode=bool(strict_mode))
            self._check_str_size(len(out))
            return out

        def _safe_binascii_crc32(data: Any, value: int = 0) -> int:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("crc32() expects bytes or bytearray")
            self._check_str_size(len(data))
            return binascii.crc32(data, value)

        def _safe_binascii_crc_hqx(data: Any, value: int) -> int:
            if not isinstance(data, (bytes, bytearray)):
                raise TypeError("crc_hqx() expects bytes or bytearray")
            self._check_str_size(len(data))
            return binascii.crc_hqx(data, value)

        binascii_ns = _Namespace(
            "binascii",
            {
                "hexlify": _SafeBuiltin("binascii.hexlify", _safe_hexlify),
                "b2a_hex": _SafeBuiltin("binascii.b2a_hex", _safe_hexlify),
                "unhexlify": _SafeBuiltin("binascii.unhexlify", _safe_unhexlify),
                "a2b_hex": _SafeBuiltin("binascii.a2b_hex", _safe_unhexlify),
                "b2a_base64": _SafeBuiltin("binascii.b2a_base64", _safe_b2a_base64),
                "a2b_base64": _SafeBuiltin("binascii.a2b_base64", _safe_a2b_base64),
                "crc32": _SafeBuiltin("binascii.crc32", _safe_binascii_crc32),
                "crc_hqx": _SafeBuiltin("binascii.crc_hqx", _safe_binascii_crc_hqx),
            },
        )

        # ---- string ----------------------------------------------------
        def _safe_capwords(s: str, sep: str | None = None) -> str:
            if not isinstance(s, str):
                raise TypeError("string.capwords() expects a string")
            self._check_str_size(len(s))
            res = string.capwords(s, sep=sep)
            self._check_str_size(len(res))
            return res

        string_ns = _Namespace(
            "string",
            {
                "ascii_letters": string.ascii_letters,
                "ascii_lowercase": string.ascii_lowercase,
                "ascii_uppercase": string.ascii_uppercase,
                "digits": string.digits,
                "hexdigits": string.hexdigits,
                "octdigits": string.octdigits,
                "punctuation": string.punctuation,
                "printable": string.printable,
                "whitespace": string.whitespace,
                "capwords": _SafeBuiltin("string.capwords", _safe_capwords),
            },
        )

        # ---- typing ----------------------------------------------------
        typing_names = (
            "Any",
            "Optional",
            "Union",
            "List",
            "Dict",
            "Set",
            "FrozenSet",
            "Tuple",
            "Callable",
            "Iterable",
            "Iterator",
            "Sequence",
            "Mapping",
            "MutableMapping",
            "MutableSequence",
            "MutableSet",
            "Final",
            "Literal",
            "NamedTuple",
            "TypeAlias",
            "TypeVar",
            "ClassVar",
            "Annotated",
            "Self",
            "Never",
            "NoReturn",
            "Protocol",
            "TypedDict",
            "Generic",
        )
        typing_entries: dict[str, Any] = {
            tname: _SafeTypingForm(tname) for tname in typing_names
        }
        typing_entries["cast"] = _SafeBuiltin("typing.cast", lambda _typ, val: val)
        typing_ns = _Namespace("typing", typing_entries)

        # ---- heapq -----------------------------------------------------
        def _safe_heappush(heap: list[Any], item: Any) -> None:
            if not isinstance(heap, list):
                raise TypeError("heap argument must be a list")
            self._check_collection_size(len(heap) + 1)
            heapq.heappush(heap, item)

        def _safe_heappop(heap: list[Any]) -> Any:
            if not isinstance(heap, list):
                raise TypeError("heap argument must be a list")
            return heapq.heappop(heap)

        def _safe_heappushpop(heap: list[Any], item: Any) -> Any:
            if not isinstance(heap, list):
                raise TypeError("heap argument must be a list")
            return heapq.heappushpop(heap, item)

        def _safe_heapreplace(heap: list[Any], item: Any) -> Any:
            if not isinstance(heap, list):
                raise TypeError("heap argument must be a list")
            return heapq.heapreplace(heap, item)

        def _safe_heapify(x: list[Any]) -> None:
            if not isinstance(x, list):
                raise TypeError("heap argument must be a list")
            self._check_collection_size(len(x))
            heapq.heapify(x)

        def _safe_nlargest(n: int, iterable: Iterable[Any], key: Any = None) -> list[Any]:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("nlargest() key must be a sandbox callable")
            items = self._bounded_materialize(iterable)
            return heapq.nlargest(n, items, key=key)

        def _safe_nsmallest(n: int, iterable: Iterable[Any], key: Any = None) -> list[Any]:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("nsmallest() key must be a sandbox callable")
            items = self._bounded_materialize(iterable)
            return heapq.nsmallest(n, items, key=key)

        def _safe_heap_merge(
            *iterables: Iterable[Any], key: Any = None, reverse: bool = False
        ) -> _SandboxGenerator:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("heapq.merge() key must be a sandbox callable")
            return _wrap_iter(heapq.merge(*iterables, key=key, reverse=reverse))

        heapq_ns = _Namespace(
            "heapq",
            {
                "heappush": _SafeBuiltin("heapq.heappush", _safe_heappush),
                "heappop": _SafeBuiltin("heapq.heappop", _safe_heappop),
                "heappushpop": _SafeBuiltin("heapq.heappushpop", _safe_heappushpop),
                "heapreplace": _SafeBuiltin("heapq.heapreplace", _safe_heapreplace),
                "heapify": _SafeBuiltin("heapq.heapify", _safe_heapify),
                "nlargest": _SafeBuiltin("heapq.nlargest", _safe_nlargest),
                "nsmallest": _SafeBuiltin("heapq.nsmallest", _safe_nsmallest),
                "merge": _SafeBuiltin("heapq.merge", _safe_heap_merge),
            },
        )

        # ---- bisect ----------------------------------------------------
        def _safe_bisect_left(
            a: Any, x: Any, lo: int = 0, hi: int | None = None, *, key: Any = None
        ) -> int:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("bisect_left() key must be a sandbox callable")
            return bisect.bisect_left(a, x, lo, hi, key=key)

        def _safe_bisect_right(
            a: Any, x: Any, lo: int = 0, hi: int | None = None, *, key: Any = None
        ) -> int:
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("bisect_right() key must be a sandbox callable")
            return bisect.bisect_right(a, x, lo, hi, key=key)

        def _safe_insort_left(
            a: list[Any], x: Any, lo: int = 0, hi: int | None = None, *, key: Any = None
        ) -> None:
            if not isinstance(a, list):
                raise TypeError("insort_left() expects a list")
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("insort_left() key must be a sandbox callable")
            self._check_collection_size(len(a) + 1)
            bisect.insort_left(a, x, lo, hi, key=key)

        def _safe_insort_right(
            a: list[Any], x: Any, lo: int = 0, hi: int | None = None, *, key: Any = None
        ) -> None:
            if not isinstance(a, list):
                raise TypeError("insort_right() expects a list")
            if key is not None and not isinstance(key, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError("insort_right() key must be a sandbox callable")
            self._check_collection_size(len(a) + 1)
            bisect.insort_right(a, x, lo, hi, key=key)

        bisect_ns = _Namespace(
            "bisect",
            {
                "bisect_left": _SafeBuiltin("bisect.bisect_left", _safe_bisect_left),
                "bisect_right": _SafeBuiltin("bisect.bisect_right", _safe_bisect_right),
                "bisect": _SafeBuiltin("bisect.bisect", _safe_bisect_right),
                "insort_left": _SafeBuiltin("bisect.insort_left", _safe_insort_left),
                "insort_right": _SafeBuiltin("bisect.insort_right", _safe_insort_right),
                "insort": _SafeBuiltin("bisect.insort", _safe_insort_right),
            },
        )

        # ---- copy ------------------------------------------------------
        def _safe_shallow_copy(obj: Any) -> Any:
            if obj is None or isinstance(obj, (bool, int, float, str, bytes, tuple)):
                return obj
            if isinstance(obj, list):
                self._check_collection_size(len(obj))
                return list(obj)
            if isinstance(obj, collections.Counter):
                self._check_collection_size(len(obj))
                return collections.Counter(obj)
            if isinstance(obj, collections.defaultdict):
                self._check_collection_size(len(obj))
                return collections.defaultdict(obj.default_factory, obj)
            if isinstance(obj, collections.OrderedDict):
                self._check_collection_size(len(obj))
                return collections.OrderedDict(obj)
            if isinstance(obj, dict):
                self._check_collection_size(len(obj))
                return dict(obj)
            if isinstance(obj, set):
                self._check_collection_size(len(obj))
                return set(obj)
            if isinstance(obj, collections.deque):
                self._check_collection_size(len(obj))
                return collections.deque(obj, maxlen=obj.maxlen)
            raise SandboxSecurityError(
                f"copy.copy() is not allowed on object of type '{type(obj).__name__}'"
            )

        def _safe_deep_copy(obj: Any) -> Any:
            memo: dict[int, Any] = {}
            total_items = 0

            def _clone(val: Any, depth: int) -> Any:
                nonlocal total_items
                if depth > _MAX_COPY_DEPTH:
                    raise SandboxError(
                        f"copy.deepcopy() exceeded maximum nesting depth ({_MAX_COPY_DEPTH})"
                    )
                if val is None or isinstance(val, (bool, int, float, str, bytes)):
                    return val
                obj_id = id(val)
                if obj_id in memo:
                    return memo[obj_id]
                self._step()
                if isinstance(val, list):
                    total_items += len(val)
                    self._check_collection_size(total_items)
                    out_list: list[Any] = []
                    memo[obj_id] = out_list
                    for item in val:
                        out_list.append(_clone(item, depth + 1))
                    return out_list
                if isinstance(val, tuple):
                    total_items += len(val)
                    self._check_collection_size(total_items)
                    out_tuple = tuple(_clone(item, depth + 1) for item in val)
                    memo[obj_id] = out_tuple
                    return out_tuple
                if isinstance(val, set):
                    total_items += len(val)
                    self._check_collection_size(total_items)
                    out_set: set[Any] = set()
                    memo[obj_id] = out_set
                    for item in val:
                        out_set.add(_clone(item, depth + 1))
                    return out_set
                if isinstance(val, collections.deque):
                    total_items += len(val)
                    self._check_collection_size(total_items)
                    out_dq: collections.deque[Any] = collections.deque(maxlen=val.maxlen)
                    memo[obj_id] = out_dq
                    for item in val:
                        out_dq.append(_clone(item, depth + 1))
                    return out_dq
                if isinstance(val, dict):
                    total_items += len(val)
                    self._check_collection_size(total_items)
                    if isinstance(val, collections.Counter):
                        out_dict: dict[Any, Any] = collections.Counter()
                    elif isinstance(val, collections.defaultdict):
                        out_dict = collections.defaultdict(val.default_factory)
                    elif isinstance(val, collections.OrderedDict):
                        out_dict = collections.OrderedDict()
                    else:
                        out_dict = {}
                    memo[obj_id] = out_dict
                    for k, v in val.items():
                        out_dict[_clone(k, depth + 1)] = _clone(v, depth + 1)
                    return out_dict
                raise SandboxSecurityError(
                    f"copy.deepcopy() is not allowed on object of type '{type(val).__name__}'"
                )

            return _clone(obj, 0)

        copy_ns = _Namespace(
            "copy",
            {
                "copy": _SafeBuiltin("copy.copy", _safe_shallow_copy),
                "deepcopy": _SafeBuiltin("copy.deepcopy", _safe_deep_copy),
            },
        )

        return {
            "json": json_ns,
            "re": re_ns,
            "math": math_ns,
            "struct": struct_ns,
            "base64": base64_ns,
            "zlib": zlib_ns,
            "collections": collections_ns,
            "itertools": itertools_ns,
            "functools": functools_ns,
            "hashlib": hashlib_ns,
            "binascii": binascii_ns,
            "string": string_ns,
            "typing": typing_ns,
            "heapq": heapq_ns,
            "bisect": bisect_ns,
            "copy": copy_ns,
            "ghidra": self._ghidra_ns,
            "triage": self._triage_ns,
        }

    def execute(self, tree: ast.Module) -> Any:
        module_scope = _Scope({}, parent=self._builtins_scope)
        last_expr_value: Any = None
        try:
            for stmt in tree.body:
                if isinstance(stmt, ast.Expr):
                    self._step()
                    try:
                        last_expr_value = self._eval_expr(stmt.value, module_scope)
                    except Exception as exc:
                        if type(exc) in _LINENO_ANNOTATE_TYPES:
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
            if type(exc) in _LINENO_ANNOTATE_TYPES:
                _annotate_exc_lineno(exc, self._source_lines)
            raise

        if "result" in module_scope.values:
            return module_scope.values["result"]
        return last_expr_value

    def call_sandbox_function(
        self,
        func: _SandboxFunction,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> Any:
        depth = getattr(self._thread_local, "call_depth", 0)
        if depth >= _MAX_CALL_DEPTH:
            raise SandboxError(f"Maximum recursion depth ({_MAX_CALL_DEPTH}) exceeded")
        self._thread_local.call_depth = depth + 1
        try:
            local_values = self._bind_arguments(func, args, kwargs)
            call_scope = _Scope(local_values, parent=func.closure_scope)
            if func.is_lambda:
                assert isinstance(func.body, ast.expr)
                return self._eval_expr(func.body, call_scope)
            assert isinstance(func.body, list)
            try:
                for stmt in func.body:
                    self._exec_stmt(stmt, call_scope)
            except _ReturnSignal as sig:
                return sig.value
            return None
        finally:
            self._thread_local.call_depth = depth

    def _bind_arguments(
        self,
        func: _SandboxFunction,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        spec = func.args_spec
        bound: dict[str, Any] = {}
        pos_params = list(spec.posonlyargs) + list(spec.args)
        posonly_names = {a.arg for a in spec.posonlyargs}
        num_pos = len(pos_params)
        num_defaults = len(func.defaults)
        first_default_idx = num_pos - num_defaults

        # Positional arguments
        if len(args) > num_pos:
            if spec.vararg is None:
                raise TypeError(
                    f"{func.name}() takes {num_pos} positional arguments but {len(args)} were given"
                )
            for param, val in zip(pos_params, args[:num_pos], strict=True):
                bound[param.arg] = val
            bound[spec.vararg.arg] = args[num_pos:]
        else:
            for param, val in zip(pos_params, args, strict=False):
                bound[param.arg] = val
            if spec.vararg is not None:
                bound[spec.vararg.arg] = ()

        # Keyword arguments
        remaining_kwargs: dict[str, Any] = {}
        kwonly_names = {a.arg for a in spec.kwonlyargs}
        pos_names = {a.arg for a in spec.args}

        for k, v in kwargs.items():
            if k in pos_names:
                if k in bound:
                    raise TypeError(f"{func.name}() got multiple values for argument '{k}'")
                bound[k] = v
            elif k in kwonly_names:
                bound[k] = v
            elif k in posonly_names and spec.kwarg is None:
                raise TypeError(
                    f"{func.name}() got positional-only argument '{k}' passed as keyword"
                )
            elif spec.kwarg is not None:
                remaining_kwargs[k] = v
            else:
                raise TypeError(f"{func.name}() got an unexpected keyword argument '{k}'")

        if spec.kwarg is not None:
            bound[spec.kwarg.arg] = remaining_kwargs

        # Fill positional defaults
        for idx, param in enumerate(pos_params):
            if param.arg not in bound:
                if idx >= first_default_idx:
                    bound[param.arg] = func.defaults[idx - first_default_idx]
                else:
                    raise TypeError(
                        f"{func.name}() missing required positional argument: '{param.arg}'"
                    )

        # Fill keyword-only defaults
        for param, default_val in zip(spec.kwonlyargs, func.kw_defaults, strict=True):
            if param.arg not in bound:
                if default_val is _MISSING_DEFAULT:
                    raise TypeError(
                        f"{func.name}() missing required keyword-only argument: '{param.arg}'"
                    )
                bound[param.arg] = default_val

        return bound

    # ------------------------------------------------------------------
    # Statement execution
    # ------------------------------------------------------------------

    def _exec_stmt(self, stmt: ast.stmt, scope: _Scope) -> None:
        try:
            self._exec_stmt_inner(stmt, scope)
        except Exception as exc:
            if type(exc) in _LINENO_ANNOTATE_TYPES:
                _mark_exc_lineno(exc, stmt)
            raise

    def _exec_stmt_inner(self, stmt: ast.stmt, scope: _Scope) -> None:
        self._step()

        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, scope)
            return

        if isinstance(stmt, ast.Pass):
            return

        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                mod = self._import_module(alias.name)
                bind_name = alias.asname or alias.name
                scope.set_local(bind_name, mod)
            return

        if isinstance(stmt, ast.ImportFrom):
            if stmt.level != 0 or stmt.module is None:
                raise SandboxSecurityError("Relative imports are forbidden in sandbox")
            mod = self._import_module(stmt.module)
            for alias in stmt.names:
                if alias.name == "*":
                    raise SandboxSecurityError("Wildcard imports are forbidden in sandbox")
                if alias.name.startswith("_"):
                    raise SandboxSecurityError(
                        f"Importing private name '{alias.name}' is forbidden in sandbox"
                    )
                if alias.name in mod._entries:
                    val = mod._entries[alias.name]
                elif alias.name in mod._aliases:
                    val = mod._aliases[alias.name]
                else:
                    raise ImportError(
                        f"cannot import name '{alias.name}' from '{stmt.module}'"
                    )
                bind_name = alias.asname or alias.name
                scope.set_local(bind_name, val)
            return

        if isinstance(stmt, ast.Break):
            raise _BreakSignal()

        if isinstance(stmt, ast.Continue):
            raise _ContinueSignal()

        if isinstance(stmt, ast.Return):
            val = self._eval_expr(stmt.value, scope) if stmt.value is not None else None
            raise _ReturnSignal(val)

        if isinstance(stmt, ast.Assign):
            val = self._eval_expr(stmt.value, scope)
            for target in stmt.targets:
                self._assign_target(target, val, scope)
            return

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                val = self._eval_expr(stmt.value, scope)
                self._assign_target(stmt.target, val, scope)
            return

        if isinstance(stmt, ast.AugAssign):
            self._exec_aug_assign(stmt, scope)
            return

        if isinstance(stmt, ast.If):
            branch = stmt.body if self._eval_expr(stmt.test, scope) else stmt.orelse
            for child in branch:
                self._exec_stmt(child, scope)
            return

        if isinstance(stmt, ast.For):
            iterable = self._eval_expr(stmt.iter, scope)
            broke = False
            for item in iterable:
                self._step()
                self._assign_target(stmt.target, item, scope)
                try:
                    for child in stmt.body:
                        self._exec_stmt(child, scope)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke:
                for child in stmt.orelse:
                    self._exec_stmt(child, scope)
            return

        if isinstance(stmt, ast.While):
            broke = False
            while self._eval_expr(stmt.test, scope):
                self._step()
                try:
                    for child in stmt.body:
                        self._exec_stmt(child, scope)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke:
                for child in stmt.orelse:
                    self._exec_stmt(child, scope)
            return

        if isinstance(stmt, ast.FunctionDef):
            defaults = [self._eval_expr(d, scope) for d in stmt.args.defaults]
            kw_defaults = [
                self._eval_expr(d, scope) if d is not None else _MISSING_DEFAULT
                for d in stmt.args.kw_defaults
            ]
            fn = _SandboxFunction(
                name=stmt.name,
                args_spec=stmt.args,
                body=stmt.body,
                defaults=defaults,
                kw_defaults=kw_defaults,
                closure_scope=scope,
                evaluator=self,
                is_lambda=False,
            )
            scope.set_local(stmt.name, fn)
            return

        if isinstance(stmt, ast.Try):
            self._exec_try(stmt, scope)
            return

        raise SandboxSecurityError(f"Disallowed statement: {type(stmt).__name__}")

    def _exec_try(self, stmt: ast.Try, scope: _Scope) -> None:
        try:
            for child in stmt.body:
                self._exec_stmt(child, scope)
        except (
            SandboxError,
            _BreakSignal,
            _ContinueSignal,
            _ReturnSignal,
        ):
            raise
        except Exception as exc:
            handled = False
            for handler in stmt.handlers:
                if self._except_matches(handler.type, exc):
                    handled = True
                    if handler.name is not None:
                        scope.set_local(handler.name, str(exc))
                    for child in handler.body:
                        self._exec_stmt(child, scope)
                    break
            if not handled:
                raise
        else:
            for child in stmt.orelse:
                self._exec_stmt(child, scope)
        finally:
            for child in stmt.finalbody:
                self._exec_stmt(child, scope)

    def _except_matches(self, exc_type_node: ast.expr | None, exc: Exception) -> bool:
        if exc_type_node is None:
            return True
        if isinstance(exc_type_node, ast.Name):
            cls = _ALLOWED_EXCEPT_TYPES.get(exc_type_node.id)
            return cls is not None and isinstance(exc, cls)
        if isinstance(exc_type_node, ast.Tuple):
            classes = tuple(
                _ALLOWED_EXCEPT_TYPES[elt.id]
                for elt in exc_type_node.elts
                if isinstance(elt, ast.Name) and elt.id in _ALLOWED_EXCEPT_TYPES
            )
            return isinstance(exc, classes)
        return False

    def _assign_target(self, target: ast.expr, value: Any, scope: _Scope) -> None:
        if isinstance(target, ast.Name):
            if target.id.startswith("__"):
                raise SandboxSecurityError(f"Assignment to '{target.id}' is forbidden")
            scope.set_local(target.id, value)
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            items = self._bounded_materialize(value)
            starred_idx = -1
            for idx, elt in enumerate(target.elts):
                if isinstance(elt, ast.Starred):
                    if starred_idx != -1:
                        raise SandboxError("Multiple starred expressions in assignment")
                    starred_idx = idx
            if starred_idx == -1:
                if len(items) != len(target.elts):
                    raise ValueError(
                        f"not enough or too many values to unpack "
                        f"(expected {len(target.elts)}, got {len(items)})"
                    )
                for elt, item in zip(target.elts, items, strict=True):
                    self._assign_target(elt, item, scope)
            else:
                before = starred_idx
                after = len(target.elts) - starred_idx - 1
                if len(items) < before + after:
                    raise ValueError(
                        f"not enough values to unpack (expected at least {before + after}, "
                        f"got {len(items)})"
                    )
                for idx in range(before):
                    self._assign_target(target.elts[idx], items[idx], scope)
                end_star = len(items) - after
                starred_node = target.elts[starred_idx]
                assert isinstance(starred_node, ast.Starred)
                self._assign_target(starred_node.value, items[before:end_star], scope)
                for offset in range(after):
                    self._assign_target(
                        target.elts[starred_idx + 1 + offset],
                        items[end_star + offset],
                        scope,
                    )
            return

        if isinstance(target, ast.Subscript):
            container = self._eval_expr(target.value, scope)
            if not isinstance(container, (list, dict, bytearray)):
                raise SandboxSecurityError(
                    f"Subscript assignment not allowed on {type(container).__name__}"
                )
            key = self._eval_slice_or_expr(target.slice, scope)
            if isinstance(container, dict):
                if key not in container:
                    self._check_collection_size(len(container) + 1)
                container[key] = value
            elif isinstance(container, bytearray):
                if isinstance(key, slice):
                    if isinstance(value, (bytes, bytearray)):
                        replacement_bytes: bytes | bytearray = value
                    else:
                        replacement_bytes = bytes(self._bounded_materialize(value))
                    self._check_str_size(len(container) + len(replacement_bytes))
                    container[key] = replacement_bytes
                else:
                    container[key] = value
            else:
                if isinstance(key, slice):
                    replacement = self._bounded_materialize(value)
                    self._check_collection_size(len(container) + len(replacement))
                    container[key] = replacement
                else:
                    container[key] = value
            return

        raise SandboxSecurityError(
            f"Disallowed assignment target: {type(target).__name__}"
        )

    def _exec_aug_assign(self, stmt: ast.AugAssign, scope: _Scope) -> None:
        right = self._eval_expr(stmt.value, scope)
        if isinstance(stmt.target, ast.Name):
            found, left = scope.get(stmt.target.id)
            if not found:
                raise NameError(f"name '{stmt.target.id}' is not defined")
            result = self._apply_binop(stmt.op, left, right)
            scope.set_local(stmt.target.id, result)
            return

        if isinstance(stmt.target, ast.Subscript):
            container = self._eval_expr(stmt.target.value, scope)
            if not isinstance(container, (list, dict, bytearray)):
                raise SandboxSecurityError(
                    f"Augmented subscript assignment not allowed on {type(container).__name__}"
                )
            key = self._eval_slice_or_expr(stmt.target.slice, scope)
            left = container[key]
            result = self._apply_binop(stmt.op, left, right)
            container[key] = result
            return

        raise SandboxSecurityError(
            f"Disallowed augmented assignment target: {type(stmt.target).__name__}"
        )

    # ------------------------------------------------------------------
    # Expression evaluation
    # ------------------------------------------------------------------

    def _eval_slice_or_expr(self, node: ast.expr, scope: _Scope) -> Any:
        if isinstance(node, ast.Slice):
            lower = self._eval_expr(node.lower, scope) if node.lower is not None else None
            upper = self._eval_expr(node.upper, scope) if node.upper is not None else None
            step = self._eval_expr(node.step, scope) if node.step is not None else None
            return slice(lower, upper, step)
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
                    raise NameError(
                        "name 'currentProgram' is not defined. "
                        "ghidra_exec uses ghidra.*(program_id, ...) rather than Jython currentProgram; call help()."
                    )
                raise NameError(f"name '{expr.id}' is not defined")
            return val

        if isinstance(expr, ast.List):
            return self._eval_sequence_elts(expr.elts, scope)

        if isinstance(expr, ast.Tuple):
            return tuple(self._eval_sequence_elts(expr.elts, scope))

        if isinstance(expr, ast.Set):
            return set(self._eval_sequence_elts(expr.elts, scope))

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
                    k = self._eval_expr(k_node, scope)
                    v = self._eval_expr(v_node, scope)
                    if k not in out:
                        self._check_collection_size(len(out) + 1)
                    out[k] = v
            return out

        if isinstance(expr, ast.Subscript):
            container = self._eval_expr(expr.value, scope)
            key = self._eval_slice_or_expr(expr.slice, scope)
            return container[key]

        if isinstance(expr, ast.Slice):
            return self._eval_slice_or_expr(expr, scope)

        if isinstance(expr, ast.BinOp):
            left = self._eval_expr(expr.left, scope)
            right = self._eval_expr(expr.right, scope)
            return self._apply_binop(expr.op, left, right)

        if isinstance(expr, ast.UnaryOp):
            operand = self._eval_expr(expr.operand, scope)
            return self._apply_unaryop(expr.op, operand)

        if isinstance(expr, ast.BoolOp):
            if isinstance(expr.op, ast.And):
                val: Any = True
                for sub in expr.values:
                    val = self._eval_expr(sub, scope)
                    if not val:
                        return val
                return val
            if isinstance(expr.op, ast.Or):
                val = False
                for sub in expr.values:
                    val = self._eval_expr(sub, scope)
                    if val:
                        return val
                return val
            raise SandboxSecurityError(f"Disallowed BoolOp: {type(expr.op).__name__}")

        if isinstance(expr, ast.Compare):
            left = self._eval_expr(expr.left, scope)
            for op, comp_node in zip(expr.ops, expr.comparators, strict=True):
                right = self._eval_expr(comp_node, scope)
                if not self._apply_compare(op, left, right):
                    return False
                left = right
            return True

        if isinstance(expr, ast.IfExp):
            if self._eval_expr(expr.test, scope):
                return self._eval_expr(expr.body, scope)
            return self._eval_expr(expr.orelse, scope)

        if isinstance(expr, ast.Attribute):
            if expr.attr == "__doc__":
                obj = self._eval_expr(expr.value, scope)
                if isinstance(obj, _ApiCallable):
                    return obj.doc_summary()
                raise SandboxSecurityError(
                    f"Access to private attribute '{expr.attr}' is forbidden"
                )
            if expr.attr == "__name__":
                obj = self._eval_expr(expr.value, scope)
                if isinstance(obj, _SafeType):
                    return obj._name
                if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
                    return obj.type_obj.__name__
                if isinstance(obj, type):
                    return obj.__name__
                raise SandboxSecurityError(
                    f"Access to private attribute '{expr.attr}' is forbidden"
                )
            if expr.attr.startswith("_"):
                raise SandboxSecurityError(
                    f"Access to private attribute '{expr.attr}' is forbidden"
                )
            obj = self._eval_expr(expr.value, scope)
            if isinstance(obj, _Namespace):
                return obj._lookup(expr.attr)
            found = self._lookup_safe_attr(obj, expr.attr)
            if found is not _MISSING_DEFAULT:
                return found
            if isinstance(
                obj,
                (str, bytes, bytearray, list, dict, tuple, set, frozenset, int, float, bool, type(None)),
            ) and not hasattr(type(obj), expr.attr):
                raise AttributeError(
                    f"'{type(obj).__name__}' object has no attribute '{expr.attr}'"
                )
            if (
                isinstance(obj, _SafeBuiltin)
                and obj.type_obj is not None
                and not hasattr(obj.type_obj, expr.attr)
            ):
                raise AttributeError(
                    f"type object '{obj.type_obj.__name__}' has no attribute '{expr.attr}'"
                )
            raise SandboxSecurityError(
                f"Attribute access '{type(obj).__name__}.{expr.attr}' is forbidden in sandbox"
            )

        if isinstance(expr, ast.Call):
            self._step()
            callee = self._eval_expr(expr.func, scope)
            if not isinstance(callee, _SANDBOX_CALLABLE_TYPES):
                raise SandboxSecurityError(
                    f"Calling object of type '{type(callee).__name__}' is forbidden in sandbox"
                )
            call_args: list[Any] = []
            for arg_node in expr.args:
                if isinstance(arg_node, ast.Starred):
                    unpacked = self._bounded_materialize(self._eval_expr(arg_node.value, scope))
                    self._check_collection_size(len(call_args) + len(unpacked))
                    call_args.extend(unpacked)
                else:
                    call_args.append(self._eval_expr(arg_node, scope))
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

        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            total_len = 0
            for value_node in expr.values:
                if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                    part = value_node.value
                elif isinstance(value_node, ast.FormattedValue):
                    part = self._eval_formatted_value(value_node, scope)
                else:
                    raise SandboxSecurityError("Unsupported JoinedStr component")
                total_len += len(part)
                self._check_str_size(total_len)
                parts.append(part)
            return "".join(parts)

        if isinstance(expr, ast.FormattedValue):
            return self._eval_formatted_value(expr, scope)

        if isinstance(expr, ast.Lambda):
            defaults = [self._eval_expr(d, scope) for d in expr.args.defaults]
            kw_defaults = [
                self._eval_expr(d, scope) if d is not None else _MISSING_DEFAULT
                for d in expr.args.kw_defaults
            ]
            return _SandboxFunction(
                name="<lambda>",
                args_spec=expr.args,
                body=expr.body,
                defaults=defaults,
                kw_defaults=kw_defaults,
                closure_scope=scope,
                evaluator=self,
                is_lambda=True,
            )

        if isinstance(expr, ast.ListComp):
            out_list: list[Any] = []
            for item in self._iter_comprehension(expr.generators, scope, lambda s: self._eval_expr(expr.elt, s)):
                self._check_collection_size(len(out_list) + 1)
                out_list.append(item)
            return out_list

        if isinstance(expr, ast.SetComp):
            out_set: set[Any] = set()
            for item in self._iter_comprehension(expr.generators, scope, lambda s: self._eval_expr(expr.elt, s)):
                self._check_collection_size(len(out_set) + 1)
                out_set.add(item)
            return out_set

        if isinstance(expr, ast.DictComp):
            out_dict: dict[Any, Any] = {}
            for k, v in self._iter_comprehension(
                expr.generators,
                scope,
                lambda s: (self._eval_expr(expr.key, s), self._eval_expr(expr.value, s)),
            ):
                if k not in out_dict:
                    self._check_collection_size(len(out_dict) + 1)
                out_dict[k] = v
            return out_dict

        if isinstance(expr, ast.GeneratorExp):
            return _SandboxGenerator(
                self._iter_comprehension(expr.generators, scope, lambda s: self._eval_expr(expr.elt, s))
            )

        raise SandboxSecurityError(f"Disallowed expression: {type(expr).__name__}")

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
        if node.conversion == 115:  # !s
            val = str(val)
        elif node.conversion == 114:  # !r
            val = repr(val)
        elif node.conversion == 97:  # !a
            val = ascii(val)
        if node.format_spec is not None:
            spec = self._eval_expr(node.format_spec, scope)
            if not isinstance(spec, str):
                raise TypeError("format_spec must be a str")
            _validate_format_spec(spec)
            if not isinstance(val, (int, float, str, bool)):
                val = str(val)
            res = format(val, spec)
        else:
            res = str(val)
        self._check_str_size(len(res))
        return res

    def _iter_comprehension(
        self,
        generators: list[ast.comprehension],
        outer_scope: _Scope,
        produce: Callable[[_Scope], Any],
    ) -> Iterator[Any]:
        first_iter = self._eval_expr(generators[0].iter, outer_scope)
        comp_scope = _Scope({}, parent=outer_scope)

        def _recurse(gen_idx: int, current_iter: Any) -> Iterator[Any]:
            gen = generators[gen_idx]
            for item in current_iter:
                self._step()
                self._assign_target(gen.target, item, comp_scope)
                passed = True
                for cond in gen.ifs:
                    if not self._eval_expr(cond, comp_scope):
                        passed = False
                        break
                if not passed:
                    continue
                if gen_idx + 1 < len(generators):
                    next_iter = self._eval_expr(generators[gen_idx + 1].iter, comp_scope)
                    yield from _recurse(gen_idx + 1, next_iter)
                else:
                    yield produce(comp_scope)

        return _recurse(0, first_iter)

    def _lookup_safe_attr(self, obj: Any, attr: str) -> Any:
        if isinstance(obj, _Namespace):
            if attr in obj._entries:
                return obj._entries[attr]
            if attr in obj._aliases:
                return obj._aliases[attr]
            return _MISSING_DEFAULT
        if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
            cls_methods = self._safe_type_methods.get(obj.type_obj)
            if cls_methods is not None and attr in cls_methods:
                return _SafeBuiltin(f"{obj.name}.{attr}", cls_methods[attr])
        if isinstance(obj, _SafeHash):
            if attr == "name":
                return obj._name
            if attr == "digest_size":
                return obj._hasher.digest_size
            if attr == "block_size":
                return obj._hasher.block_size
        type_methods = self._safe_methods.get(type(obj))
        if type_methods is not None and attr in type_methods:
            return _BoundSafeMethod(obj, attr, type_methods[attr])
        return _MISSING_DEFAULT

    def _apply_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Add):
            if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
                self._check_collection_size(len(left) + len(right))
            elif isinstance(left, (bytes, bytearray)) and isinstance(
                right, (bytes, bytearray)
            ):
                self._check_bytes_size(len(left) + len(right))
            elif isinstance(left, (str, bytes, bytearray)) and isinstance(
                right, (str, bytes, bytearray)
            ):
                self._check_str_size(len(left) + len(right))
            return left + right
        if isinstance(op, ast.Sub):
            return left - right
        if isinstance(op, ast.Mult):
            if isinstance(left, (list, tuple)) and isinstance(right, int):
                if right > 0:
                    self._check_collection_size(len(left) * right)
            elif isinstance(right, (list, tuple)) and isinstance(left, int):
                if left > 0:
                    self._check_collection_size(len(right) * left)
            elif isinstance(left, (str, bytes, bytearray)) and isinstance(right, int):
                if right > 0:
                    self._check_str_size(len(left) * right)
            elif isinstance(right, (str, bytes, bytearray)) and isinstance(left, int):
                if left > 0:
                    self._check_str_size(len(right) * left)
            return left * right
        if isinstance(op, ast.Div):
            return left / right
        if isinstance(op, ast.FloorDiv):
            return left // right
        if isinstance(op, ast.Mod):
            res = left % right
            if isinstance(res, str):
                self._check_str_size(len(res))
            return res
        if isinstance(op, ast.Pow):
            if isinstance(right, (int, float)) and abs(right) > _MAX_POW_EXPONENT:
                raise SandboxError(
                    f"Exponent {right} exceeds maximum allowed ({_MAX_POW_EXPONENT})"
                )
            if (
                isinstance(left, int)
                and isinstance(right, int)
                and right > 0
                and left.bit_length() * right > 65_536
            ):
                raise SandboxError("Integer exponentiation result exceeds safe bit limit")
            return left**right
        if isinstance(op, ast.BitOr):
            if isinstance(left, dict) and isinstance(right, dict):
                self._check_collection_size(len(left) + len(right))
            elif isinstance(left, set) and isinstance(right, set):
                self._check_collection_size(len(left) + len(right))
            return left | right
        if isinstance(op, ast.BitXor):
            return left ^ right
        if isinstance(op, ast.BitAnd):
            return left & right
        if isinstance(op, ast.LShift):
            if isinstance(right, int) and (right < 0 or right > _MAX_LSHIFT_BITS):
                raise SandboxError(
                    f"Shift count {right} outside allowed range (0..{_MAX_LSHIFT_BITS})"
                )
            if (
                isinstance(left, int)
                and isinstance(right, int)
                and left.bit_length() + right > 65_536
            ):
                raise SandboxError("Integer shift result exceeds safe bit limit")
            return left << right
        if isinstance(op, ast.RShift):
            return left >> right
        raise SandboxSecurityError(f"Disallowed binary operator: {type(op).__name__}")

    def _apply_unaryop(self, op: ast.unaryop, operand: Any) -> Any:
        if isinstance(op, ast.UAdd):
            return +operand
        if isinstance(op, ast.USub):
            return -operand
        if isinstance(op, ast.Not):
            return not operand
        if isinstance(op, ast.Invert):
            return ~operand
        raise SandboxSecurityError(f"Disallowed unary operator: {type(op).__name__}")

    def _apply_compare(self, op: ast.cmpop, left: Any, right: Any) -> bool:
        if isinstance(op, ast.Eq):
            return bool(left == right)
        if isinstance(op, ast.NotEq):
            return bool(left != right)
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, ast.In):
            return bool(left in right)
        if isinstance(op, ast.NotIn):
            return bool(left not in right)
        raise SandboxSecurityError(f"Disallowed comparison operator: {type(op).__name__}")


_MISSING_DEFAULT = object()


def execute_sandbox_script(
    code: str,
    *,
    ghidra_api: Mapping[str, Callable[..., Any]],
    triage_api: Mapping[str, Callable[..., Any]] | None = None,
    wasm_api: Mapping[str, Callable[..., Any]] | None = None,
    js_api: Mapping[str, Callable[..., Any]] | None = None,
    api_docs: Mapping[str, str] | None = None,
    parallel_workers: int = 8,
    limits: SandboxLimits | None = None,
    extra_namespaces: Mapping[str, Mapping[str, Callable[..., Any]]] | None = None,
) -> dict[str, Any]:
    """Parse, statically validate, and execute ``code`` inside the AST sandbox."""
    if not isinstance(code, str):
        raise SandboxError("code must be a string")

    effective_limits = limits or SandboxLimits()
    start = time.monotonic()

    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        raise SandboxError(f"Syntax error in sandbox script: {exc}") from exc

    _validate_ast(tree)

    effective_extra: dict[str, Mapping[str, Callable[..., Any]]] | None = (
        dict(extra_namespaces) if extra_namespaces else None
    )
    if wasm_api:
        if effective_extra is None:
            effective_extra = {"wasm": wasm_api}
        else:
            effective_extra.setdefault("wasm", wasm_api)
    if js_api:
        if effective_extra is None:
            effective_extra = {"js": js_api}
        else:
            effective_extra.setdefault("js", js_api)

    evaluator = _SandboxEvaluator(
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
        parallel_workers=parallel_workers,
        limits=effective_limits,
        extra_namespaces=effective_extra,
    )
    evaluator._source_lines = code.splitlines()
    with audit_sandbox_execution(), obs_span("sandbox.exec") as sandbox_span:
        try:
            raw_result = evaluator.execute(tree)
            evaluator.check_timeout()
        finally:
            steps = evaluator.steps
            total_sub_calls = evaluator.total_sub_calls
            record_sandbox_stats(steps, total_sub_calls)
            if sandbox_span is not None:
                try:
                    sandbox_span.set_attribute("sandbox.steps", steps)
                    sandbox_span.set_attribute("sandbox.sub_calls", total_sub_calls)
                    top_tools = evaluator.top_sub_tools(10)
                    if top_tools:
                        sandbox_span.set_attribute(
                            "sandbox.top_sub_tools",
                            json.dumps(top_tools, ensure_ascii=False, separators=(",", ":")),
                        )
                except Exception:
                    pass
    elapsed_ms = round((time.monotonic() - start) * 1000.0, 3)

    payload: dict[str, Any] = {
        "ok": True,
        "result": _to_json_safe(raw_result),
        "logs": evaluator.logs,
        "steps": evaluator.steps,
        "elapsed_ms": elapsed_ms,
        "truncated": evaluator.truncated,
    }
    sub_errors = evaluator.sub_errors_summary()
    if sub_errors is not None:
        payload["sub_errors"] = sub_errors
    return payload
