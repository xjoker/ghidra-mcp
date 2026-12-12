"""opt59: sandbox UX & parity fixes (line numbers, inspect call_sites, __doc__, hints)."""

from __future__ import annotations

import ast
from typing import Any

import pytest

from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    _SandboxEvaluator,
    _validate_ast,
    execute_sandbox_script,
)


def _memory_read(program_id: str, address: str, length: int = 64) -> dict[str, Any]:
    """Read raw bytes from program memory as hex."""
    return {"program_id": program_id, "address": address, "length": length, "hex": "00" * length}


def _inspect_call_sites(
    program_id: str,
    target: str | None = None,
    callee_filter: str | None = None,
    max_sites: int = 100,
    address: str | None = None,
) -> dict[str, Any]:
    return {
        "program_id": program_id,
        "target": target if target is not None else address,
        "callee_filter": callee_filter,
        "max_sites": max_sites,
    }


def _call_sites_target_only(program_id: str, target: str) -> dict[str, Any]:
    return {"program_id": program_id, "target": target}


# --- P0: line numbers on runtime exceptions ------------------------------


def test_int_none_reports_line_and_snippet() -> None:
    code = "a = 1\nv = None\nx = int(v)\nresult = x\n"
    with pytest.raises(TypeError) as excinfo:
        execute_sandbox_script(code, ghidra_api={})
    msg = str(excinfo.value)
    assert msg.startswith("TypeError at line 3 (`x = int(v)`): ")
    assert "NoneType" in msg


def test_nested_function_reports_innermost_line() -> None:
    code = "def f(d):\n    return d['missing']\n\nresult = f({})\n"
    with pytest.raises(KeyError) as excinfo:
        execute_sandbox_script(code, ghidra_api={})
    msg = str(excinfo.value)
    assert "line 2" in msg
    assert "return d['missing']" in msg
    assert "'missing'" in msg


@pytest.mark.parametrize(
    ("code", "exc_type", "line"),
    [
        ("x = [1]\ny = x[5]\n", IndexError, 2),
        ("x = 1\n\nx = int('zz')\n", ValueError, 3),
        ("x = 1\nfor i in range(3):\n    y = 1 / 0\n", ZeroDivisionError, 3),
        ("x = 'a'\nx.nope_attr\n", AttributeError, 2),
    ],
)
def test_runtime_errors_keep_type_and_get_line(code: str, exc_type: type, line: int) -> None:
    with pytest.raises(exc_type) as excinfo:
        execute_sandbox_script(code, ghidra_api={})
    assert type(excinfo.value) is exc_type
    assert f"line {line}" in str(excinfo.value)


def test_long_snippet_is_capped() -> None:
    long_name = "v" * 300
    code = f"{long_name} = None\nx = int({long_name})\n"
    with pytest.raises(TypeError) as excinfo:
        execute_sandbox_script(code, ghidra_api={})
    msg = str(excinfo.value)
    snippet = msg.split("(`", 1)[1].split("`)", 1)[0]
    assert len(snippet) <= 120
    assert snippet.endswith("...")


def test_user_caught_exception_message_is_unchanged() -> None:
    code = "try:\n    int(None)\nexcept TypeError as e:\n    result = str(e)\n"
    out = execute_sandbox_script(code, ghidra_api={})
    assert "line" not in out["result"]


def test_evaluator_without_source_uses_unparse_fallback() -> None:
    tree = ast.parse("a = 1\nb = int(None)\n")
    _validate_ast(tree)
    ev = _SandboxEvaluator(
        ghidra_api={}, triage_api=None, api_docs=None, parallel_workers=1, limits=SandboxLimits()
    )
    with pytest.raises(TypeError) as excinfo:
        ev.execute(tree)
    assert "line 2 (`b = int(None)`)" in str(excinfo.value)


def test_sandbox_errors_not_rewritten() -> None:
    with pytest.raises(SandboxSecurityError) as excinfo:
        execute_sandbox_script("x = 1\ny = x.__class__\n", ghidra_api={})
    assert "at line" not in str(excinfo.value)


# --- P0: inspect(kind='call_sites') parity -------------------------------


def test_inspect_call_sites_route() -> None:
    out = execute_sandbox_script(
        "result = ghidra.inspect('p1', kind='call_sites', target='0x1000', callee_filter='memcpy')",
        ghidra_api={"inspect_call_sites": _inspect_call_sites},
    )
    assert out["result"]["program_id"] == "p1"
    assert out["result"]["target"] == "0x1000"
    assert out["result"]["callee_filter"] == "memcpy"


def test_inspect_call_sites_maps_to_target_param() -> None:
    out = execute_sandbox_script(
        "result = ghidra.inspect('p1', 'call_sites', '0x2000')",
        ghidra_api={"inspect_call_sites": _call_sites_target_only},
    )
    assert out["result"] == {"program_id": "p1", "target": "0x2000"}


def test_inspect_unknown_kind_lists_call_sites() -> None:
    with pytest.raises(SandboxError, match="call_sites"):
        execute_sandbox_script(
            "ghidra.inspect('p1', kind='nope')",
            ghidra_api={"inspect_call_sites": _inspect_call_sites},
        )


# --- P0: safe read-only API introspection --------------------------------


def test_api_doc_and_help_return_signature() -> None:
    out = execute_sandbox_script(
        "result = {'doc': ghidra.memory_read.__doc__, 'help': help(ghidra.memory_read)}",
        ghidra_api={"memory_read": _memory_read},
    )
    doc = out["result"]["doc"]
    assert isinstance(doc, str)
    assert "memory_read(" in doc
    assert "program_id" in doc and "address" in doc
    assert "Read raw bytes" in doc
    assert out["result"]["help"] == doc


def test_api_doc_uses_api_docs_when_available() -> None:
    out = execute_sandbox_script(
        "result = ghidra.memory_read.__doc__",
        ghidra_api={"memory_read": _memory_read},
        api_docs={"memory_read": "memory_read(program_id, address, length=64)\nRead memory bytes."},
    )
    assert out["result"] == "ghidra.memory_read(program_id, address, length=64) — Read memory bytes."


@pytest.mark.parametrize(
    "code",
    [
        "result = ().__class__",
        "result = object.__doc__",
        "x = 1\nresult = x.__doc__",
        "x = 'a'\nresult = x.__globals__",
        "def f():\n    return 1\nresult = f.__doc__",
        "def f():\n    return 1\nresult = f.__globals__",
        "result = ghidra.memory_read.__class__",
        "result = ghidra.memory_read.__globals__",
        "result = ghidra.memory_read._doc",
        "result = ghidra.__doc__",
        "result = print.__doc__",
        "result = getattr(ghidra.memory_read, '__doc__')",
    ],
)
def test_dunders_remain_blocked(code: str) -> None:
    with pytest.raises((SandboxSecurityError, SandboxError, NameError)):
        execute_sandbox_script(code, ghidra_api={"memory_read": _memory_read})


def test_doc_assignment_blocked() -> None:
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script(
            "ghidra.memory_read.__doc__ = 'x'", ghidra_api={"memory_read": _memory_read}
        )


# --- P0: actionable boundary guidance ------------------------------------


def test_max_steps_error_has_hint() -> None:
    with pytest.raises(SandboxError) as excinfo:
        execute_sandbox_script(
            "n = 0\nwhile True:\n    n += 1\n",
            ghidra_api={},
            limits=SandboxLimits(max_steps=1_000),
        )
    msg = str(excinfo.value)
    assert "max_steps" in msg
    assert "filter_pattern" in msg
    assert "call_sites" in msg
