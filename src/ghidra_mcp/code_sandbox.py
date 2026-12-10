"""Zero-escape Python AST whitelist sandbox for ``ghidra_exec`` Code Mode.

Evaluates short multi-step reverse-engineering scripts exclusively via a custom
AST tree-walking interpreter — never calling ``eval()``, ``exec()``,
``compile()``, ``getattr()`` on arbitrary objects, or Python ``builtins``.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
import contextvars
from dataclasses import dataclass
import json
import re
try:
    from re import _parser as _re_parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]
import threading
import time
from typing import Any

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


_MAX_CALL_DEPTH = 32
_MAX_AST_DEPTH = 128
_MAX_REGEX_PATTERN_LEN = 2_000
_MAX_REGEX_INPUT_LEN = 65_536
_MAX_FORMAT_SPEC_LEN = 32
_MAX_FORMAT_WIDTH = 10_000
_MAX_POW_EXPONENT = 1_000
_MAX_LSHIFT_BITS = 1_024
_TIMEOUT_CHECK_STRIDE = 256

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

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.Expr,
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


class _ApiCallable:
    __slots__ = ("name", "fn", "_evaluator")

    def __init__(self, name: str, fn: Callable[..., Any], evaluator: _SandboxEvaluator) -> None:
        self.name = name
        self.fn = fn
        self._evaluator = evaluator

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._evaluator.check_timeout()
        t0 = time.monotonic()
        try:
            return self.fn(*args, **kwargs)
        finally:
            self._evaluator.record_api_call(self.name, (time.monotonic() - t0) * 1000.0)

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
    __slots__ = ("_ns_name", "_entries")

    def __init__(self, ns_name: str, entries: Mapping[str, _ApiCallable | _SafeBuiltin]) -> None:
        self._ns_name = ns_name
        self._entries = dict(entries)

    def _lookup(self, attr: str) -> _ApiCallable | _SafeBuiltin:
        if attr.startswith("_"):
            raise SandboxSecurityError(f"Access to private attribute '{attr}' is forbidden")
        if attr not in self._entries:
            raise SandboxError(
                f"Unknown API '{self._ns_name}.{attr}'. Call help() to list available APIs."
            )
        return self._entries[attr]

    def __repr__(self) -> str:
        return f"<sandbox namespace {self._ns_name}>"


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
            raise SandboxSecurityError("Attribute assignment is forbidden in sandbox")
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

        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise SandboxSecurityError(
                    f"Access to private attribute '{node.attr}' is forbidden"
                )
        elif isinstance(node, ast.Name):
            if node.id.startswith("__"):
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
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if _seen is None:
        _seen = set()

    obj_id = id(value)
    if isinstance(value, (list, tuple, set, dict)):
        if obj_id in _seen:
            return "<circular reference>"
        _seen.add(obj_id)
        try:
            if isinstance(value, (list, tuple)):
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
    ) -> None:
        self.limits = limits
        self.parallel_workers = max(1, min(int(parallel_workers), 16))
        self._max_str_chars = max(limits.max_output_chars * 4, limits.max_collection_items, 65_536)
        self._lock = threading.Lock()
        self._thread_local = threading.local()
        self._steps = 0
        self._start_time = time.monotonic()
        self._deadline = self._start_time + limits.timeout_seconds
        self._logs: list[str] = []
        self._log_chars = 0
        self._truncated = False
        self._sub_tool_counts: dict[str, int] = {}
        self._sub_tool_ms: dict[str, float] = {}

        self._ghidra_names = sorted(k for k in ghidra_api if not k.startswith("_"))
        self._triage_names = sorted(k for k in (triage_api or {}) if not k.startswith("_"))
        self._api_docs = dict(api_docs) if api_docs else {}

        ghidra_entries = {
            name: _ApiCallable(f"ghidra.{name}", fn, self)
            for name, fn in ghidra_api.items()
            if not name.startswith("_")
        }
        triage_entries = {
            name: _ApiCallable(f"triage.{name}", fn, self)
            for name, fn in (triage_api or {}).items()
            if not name.startswith("_")
        }
        self._ghidra_ns = _Namespace("ghidra", ghidra_entries)
        self._triage_ns = _Namespace("triage", triage_entries)

        self._safe_methods = self._build_safe_methods()
        self._safe_type_methods: dict[type, dict[str, Callable[..., Any]]] = {}
        self._builtins_scope = _Scope(self._build_builtins())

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

    def record_api_call(self, name: str, elapsed_ms: float) -> None:
        with self._lock:
            self._sub_tool_counts[name] = self._sub_tool_counts.get(name, 0) + 1
            self._sub_tool_ms[name] = self._sub_tool_ms.get(name, 0.0) + max(0.0, float(elapsed_ms))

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
                f"(steps={current}, max_steps={self.limits.max_steps})"
            )
        if current % _TIMEOUT_CHECK_STRIDE == 0:
            self.check_timeout()

    def check_timeout(self) -> None:
        if time.monotonic() > self._deadline:
            raise SandboxTimeoutError(
                f"Execution exceeded timeout_seconds limit ({self.limits.timeout_seconds}s)"
            )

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
                "zfill": _str_pad("zfill"),
                "center": _str_pad("center"),
                "ljust": _str_pad("ljust"),
                "rjust": _str_pad("rjust"),
                "removeprefix": str.removeprefix,
                "removesuffix": str.removesuffix,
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
            dict: {
                "get": dict.get,
                "items": dict.items,
                "keys": dict.keys,
                "values": dict.values,
                "pop": dict.pop,
                "setdefault": _dict_setdefault,
                "update": _dict_update,
                "clear": dict.clear,
                "copy": dict.copy,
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
                "count": bytes.count,
                "startswith": bytes.startswith,
                "endswith": bytes.endswith,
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
                names = [f"ghidra.{k}" for k in self._ghidra_names] + [
                    f"triage.{k}" for k in self._triage_names
                ]
                return sorted(names)
            if isinstance(name, _Namespace):
                return sorted(
                    f"{name._ns_name}.{k}"
                    for k in name._entries
                    if not k.startswith("_")
                )
            if isinstance(name, _ApiCallable):
                lookup_name = name.name
            elif isinstance(name, _SafeBuiltin):
                lookup_name = name.name
            elif isinstance(name, str):
                lookup_name = name
            else:
                raise TypeError(
                    "help() expects a string, namespace, API callable, or None"
                )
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
            return f"No documentation found for '{lookup_name}'. Call help() to list available APIs."

        def _safe_dir(obj: Any = None) -> list[str]:
            if obj is None:
                return sorted(
                    k for k in self._builtins_scope.values if not k.startswith("_")
                )
            if isinstance(obj, _Namespace):
                return sorted(k for k in obj._entries if not k.startswith("_"))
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
            workers = max(1, min(int(max_workers), self.parallel_workers, 16, len(item_list)))
            results: list[Any] = [None] * len(item_list)

            def _run_one(item: Any) -> Any:
                self.check_timeout()
                try:
                    return fn(item)
                except SandboxError:
                    raise
                except Exception as exc:
                    if ignore_errors:
                        return {"error": str(exc)}
                    raise

            self.check_timeout()
            pool = ThreadPoolExecutor(max_workers=workers)
            futures = [
                pool.submit(contextvars.copy_context().run, _run_one, item)
                for item in item_list
            ]
            try:
                for idx, future in enumerate(futures):
                    remaining = self._deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise SandboxTimeoutError(
                            f"Execution exceeded timeout_seconds limit "
                            f"({self.limits.timeout_seconds}s)"
                        )
                    try:
                        results[idx] = future.result(timeout=remaining)
                    except (FutureTimeoutError, TimeoutError) as exc:
                        raise SandboxTimeoutError(
                            f"Execution exceeded timeout_seconds limit "
                            f"({self.limits.timeout_seconds}s)"
                        ) from exc
            except BaseException:
                for future in futures:
                    future.cancel()
                pool.shutdown(wait=False, cancel_futures=True)
                raise
            else:
                pool.shutdown(wait=True)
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
                self._check_str_size(len(source))
                return bytes(source)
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

        self._safe_type_methods = {
            bytes: {
                "fromhex": _safe_bytes_fromhex,
            },
            int: {
                "from_bytes": _safe_int_from_bytes,
            },
        }

        def _safe_isinstance(obj: Any, classinfo: Any) -> bool:
            allowed_types = (bool, int, float, str, bytes, list, dict, set, tuple)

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

        def _safe_json_loads(raw: str) -> Any:
            if not isinstance(raw, str):
                raise TypeError("json_loads() expects a string")
            self._check_str_size(len(raw))
            parsed = json.loads(raw)
            self._check_nested_collection_size(parsed)
            return parsed

        def _safe_json_dumps(
            obj: Any, *, indent: int | None = None, sort_keys: bool = False
        ) -> str:
            dumped = json.dumps(_to_json_safe(obj), indent=indent, sort_keys=sort_keys)
            self._check_str_size(len(dumped))
            return dumped

        type_builtins: dict[type, _SafeBuiltin] = {
            list: _SafeBuiltin("list", _safe_list, type_obj=list),
            dict: _SafeBuiltin("dict", _safe_dict, type_obj=dict),
            set: _SafeBuiltin("set", _safe_set, type_obj=set),
            tuple: _SafeBuiltin("tuple", _safe_tuple, type_obj=tuple),
            str: _SafeBuiltin("str", _safe_str, type_obj=str),
            bytes: _SafeBuiltin("bytes", _safe_bytes, type_obj=bytes),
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

        return {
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
            "list": type_builtins[list],
            "dict": type_builtins[dict],
            "set": type_builtins[set],
            "tuple": type_builtins[tuple],
            "str": type_builtins[str],
            "bytes": type_builtins[bytes],
            "int": type_builtins[int],
            "float": type_builtins[float],
            "bool": type_builtins[bool],
            "type": _SafeBuiltin("type", _safe_type),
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

    def execute(self, tree: ast.Module) -> Any:
        module_scope = _Scope({}, parent=self._builtins_scope)
        last_expr_value: Any = None
        try:
            for stmt in tree.body:
                if isinstance(stmt, ast.Expr):
                    self._step()
                    last_expr_value = self._eval_expr(stmt.value, module_scope)
                else:
                    last_expr_value = None
                    self._exec_stmt(stmt, module_scope)
        except _ReturnSignal as sig:
            return sig.value
        except _BreakSignal as exc:
            raise SandboxError("'break' outside loop") from exc
        except _ContinueSignal as exc:
            raise SandboxError("'continue' outside loop") from exc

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
        self._step()

        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, scope)
            return

        if isinstance(stmt, ast.Pass):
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
            if not isinstance(container, (list, dict)):
                raise SandboxSecurityError(
                    f"Subscript assignment not allowed on {type(container).__name__}"
                )
            key = self._eval_slice_or_expr(target.slice, scope)
            if isinstance(container, dict):
                if key not in container:
                    self._check_collection_size(len(container) + 1)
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
            if not isinstance(container, (list, dict)):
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
        self._step()

        if isinstance(expr, ast.Constant):
            return expr.value

        if isinstance(expr, ast.Name):
            if expr.id.startswith("__"):
                raise SandboxSecurityError(f"Access to dunder name '{expr.id}' is forbidden")
            found, val = scope.get(expr.id)
            if not found:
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
            if expr.attr.startswith("_"):
                raise SandboxSecurityError(
                    f"Access to private attribute '{expr.attr}' is forbidden"
                )
            obj = self._eval_expr(expr.value, scope)
            if isinstance(obj, _Namespace):
                return obj._lookup(expr.attr)
            if isinstance(obj, _SafeBuiltin) and obj.type_obj is not None:
                cls_methods = self._safe_type_methods.get(obj.type_obj)
                if cls_methods is not None and expr.attr in cls_methods:
                    return _SafeBuiltin(f"{obj.name}.{expr.attr}", cls_methods[expr.attr])
            type_methods = self._safe_methods.get(type(obj))
            if type_methods is not None and expr.attr in type_methods:
                return _BoundSafeMethod(obj, expr.attr, type_methods[expr.attr])
            raise SandboxSecurityError(
                f"Attribute access '{type(obj).__name__}.{expr.attr}' is forbidden in sandbox"
            )

        if isinstance(expr, ast.Call):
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

    def _apply_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Add):
            if isinstance(left, (list, tuple)) and isinstance(right, (list, tuple)):
                self._check_collection_size(len(left) + len(right))
            elif isinstance(left, (str, bytes)) and isinstance(right, (str, bytes)):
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
            elif isinstance(left, (str, bytes)) and isinstance(right, int):
                if right > 0:
                    self._check_str_size(len(left) * right)
            elif isinstance(right, (str, bytes)) and isinstance(left, int):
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
    api_docs: Mapping[str, str] | None = None,
    parallel_workers: int = 8,
    limits: SandboxLimits | None = None,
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

    evaluator = _SandboxEvaluator(
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
        parallel_workers=parallel_workers,
        limits=effective_limits,
    )
    with obs_span("sandbox.exec") as sandbox_span:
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

    return {
        "ok": True,
        "result": _to_json_safe(raw_result),
        "logs": evaluator.logs,
        "steps": evaluator.steps,
        "elapsed_ms": elapsed_ms,
        "truncated": evaluator.truncated,
    }
