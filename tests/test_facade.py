"""Unit tests for facade top-level ergonomics, aliases, schema clarity, and triage choices."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.triage_plugin_tools import register_triage_plugin_tools
from ghidra_mcp.triage_plugin import DecisionResult, TriagePlugin, TriagePluginConfig


def _call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def _build_recording_facade() -> tuple[dict[str, Any], dict[str, str], list[tuple[str, dict[str, Any]]]]:
    """Build a facade registry backed by stub internal tools that record every call."""
    calls: list[tuple[str, dict[str, Any]]] = []
    internal = ToolRegistry()

    def _record(name: str, **kw: Any) -> dict[str, Any]:
        calls.append((name, dict(kw)))
        return {"tool": name, "kwargs": dict(kw)}

    def archive_extract(file_id: str, paths: list[str]) -> dict[str, Any]:
        return _record("archive_extract", file_id=file_id, paths=paths)

    def program_open(
        binary_path: str | None = None,
        file_id: str | None = None,
        program_id: str | None = None,
        analyze: bool = True,
    ) -> dict[str, Any]:
        return _record(
            "program_open",
            binary_path=binary_path,
            file_id=file_id,
            program_id=program_id,
            analyze=analyze,
        )

    def functions_list(
        program_id: str,
        contains: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return _record(
            "functions_list",
            program_id=program_id,
            contains=contains,
            limit=limit,
            offset=offset,
        )

    def objc_classes(
        program_id: str,
        kind: str = "classes",
        contains: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return _record(
            "objc_classes",
            program_id=program_id,
            kind=kind,
            contains=contains,
            limit=limit,
            offset=offset,
        )

    def instructions_list(
        program_id: str,
        address: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        return _record(
            "instructions_list",
            program_id=program_id,
            address=address,
            offset=offset,
            limit=limit,
        )

    def pcode_list(
        program_id: str,
        address: str,
        limit: int = 1000,
    ) -> dict[str, Any]:
        return _record("pcode_list", program_id=program_id, address=address, limit=limit)

    def symbols_list(
        program_id: str,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        return _record(
            "symbols_list",
            program_id=program_id,
            contains=contains,
            offset=offset,
            limit=limit,
        )

    for fn in (
        archive_extract,
        program_open,
        functions_list,
        objc_classes,
        instructions_list,
        pcode_list,
        symbols_list,
    ):
        internal.register(
            ToolDefinition(
                name=fn.__name__,
                description=f"输入输出与副作用：stub {fn.__name__}。何时使用：测试用。",
                handler=fn,
                scope="workspace" if fn.__name__ in {"archive_extract", "program_open"} else "program",
            )
        )

    runner = InternalToolRunner(internal)
    public = build_facade_registry(internal, runner)
    handlers = {t.name: t.handler for t in public.enabled_tools()}
    descriptions = {t.name: t.description for t in public.enabled_tools()}
    return handlers, descriptions, calls


# ---------------------------------------------------------------------------
# 1. files(action="extract", file_id=..., paths=[...]) + docstring
# ---------------------------------------------------------------------------


def test_files_accepts_top_level_paths_and_preserves_args_compat() -> None:
    handlers, descriptions, calls = _build_recording_facade()

    # New top-level paths ergonomic form
    res1 = _call(
        handlers["files"],
        action="extract",
        file_id="a" * 32,
        paths=["Payload/App.app/App"],
    )
    assert res1["kwargs"] == {"file_id": "a" * 32, "paths": ["Payload/App.app/App"]}

    # Existing args={...} form still works unchanged
    res2 = _call(
        handlers["files"],
        action="extract",
        file_id="a" * 32,
        args={"paths": ["Payload/App.app/Other"]},
    )
    assert res2["kwargs"] == {"file_id": "a" * 32, "paths": ["Payload/App.app/Other"]}

    # Explicit args["paths"] wins when both are supplied
    res3 = _call(
        handlers["files"],
        action="extract",
        file_id="a" * 32,
        paths=["ignored"],
        args={"paths": ["from_args"]},
    )
    assert res3["kwargs"]["paths"] == ["from_args"]
    assert len(calls) == 3

    # Description includes concise examples for list and extract
    assert "action='list'" in descriptions["files"]
    assert "action='extract'" in descriptions["files"]
    assert "paths=" in descriptions["files"]


# ---------------------------------------------------------------------------
# 2. program(action="open", file_id=...) + docstring
# ---------------------------------------------------------------------------


def test_program_accepts_top_level_file_id_and_preserves_args_compat() -> None:
    handlers, descriptions, calls = _build_recording_facade()

    # New top-level file_id ergonomic form
    res1 = _call(handlers["program"], action="open", file_id="b" * 32)
    assert res1["kwargs"]["file_id"] == "b" * 32

    # Merging top-level file_id with additional args (e.g. analyze=False)
    res2 = _call(handlers["program"], action="open", file_id="b" * 32, args={"analyze": False})
    assert res2["kwargs"]["file_id"] == "b" * 32
    assert res2["kwargs"]["analyze"] is False

    # Existing args={"file_id": ...} form still works unchanged
    res3 = _call(handlers["program"], action="open", args={"file_id": "c" * 32})
    assert res3["kwargs"]["file_id"] == "c" * 32
    assert len(calls) == 3

    # Description includes concise examples for open and analysis_start
    assert "action='open'" in descriptions["program"]
    assert "action='analysis_start'" in descriptions["program"]


# ---------------------------------------------------------------------------
# 3. search kind aliases ("funcs", "objc", "objc_classes", "objc_protocols")
# ---------------------------------------------------------------------------


def test_search_routes_funcs_and_objc_aliases_cleanly() -> None:
    handlers, _, _ = _build_recording_facade()

    res_funcs = _call(handlers["search"], program_id="p1", kind="funcs", query="aes", limit=25)
    assert res_funcs["tool"] == "functions_list"
    assert res_funcs["kwargs"] == {
        "program_id": "p1",
        "contains": "aes",
        "limit": 25,
        "offset": 0,
    }

    res_objc = _call(handlers["search"], program_id="p1", kind="objc", query="Auth")
    assert res_objc["tool"] == "objc_classes"
    assert res_objc["kwargs"]["contains"] == "Auth"
    assert res_objc["kwargs"]["kind"] == "classes"

    res_objc_classes = _call(
        handlers["search"],
        program_id="p1",
        kind="objc_classes",
        query="Token",
        args={"kind": "objc_classes"},
    )
    assert res_objc_classes["tool"] == "objc_classes"
    assert res_objc_classes["kwargs"]["kind"] == "classes"
    assert res_objc_classes["kwargs"]["contains"] == "Token"

    res_objc_protocols = _call(
        handlers["search"],
        program_id="p1",
        kind="objc_protocols",
        query="Delegate",
    )
    assert res_objc_protocols["tool"] == "objc_classes"
    assert res_objc_protocols["kwargs"]["kind"] == "protocols"


# ---------------------------------------------------------------------------
# 4. inspect count -> limit alias in args
# ---------------------------------------------------------------------------


def test_inspect_translates_count_alias_to_limit() -> None:
    handlers, _, _ = _build_recording_facade()

    res_ins = _call(
        handlers["inspect"],
        program_id="p1",
        kind="instructions",
        target="0x1000",
        args={"count": 15},
    )
    assert res_ins["tool"] == "instructions_list"
    assert res_ins["kwargs"]["limit"] == 15
    assert "count" not in res_ins["kwargs"]

    res_pcode = _call(
        handlers["inspect"],
        program_id="p1",
        kind="pcode",
        target="0x1000",
        args={"count": 25},
    )
    assert res_pcode["tool"] == "pcode_list"
    assert res_pcode["kwargs"]["limit"] == 25

    res_sym = _call(
        handlers["inspect"],
        program_id="p1",
        kind="symbols",
        target="aes",
        args={"count": 10},
    )
    assert res_sym["tool"] == "symbols_list"
    assert res_sym["kwargs"]["limit"] == 10
    assert res_sym["kwargs"]["contains"] == "aes"

    # Explicit limit wins when both count and limit are passed
    res_both = _call(
        handlers["inspect"],
        program_id="p1",
        kind="instructions",
        target="0x1000",
        args={"limit": 5, "count": 99},
    )
    assert res_both["kwargs"]["limit"] == 5


# ---------------------------------------------------------------------------
# 5. triage classify choices normalization & docstring clarity
# ---------------------------------------------------------------------------


class _StubDecisionClient:
    def __init__(self) -> None:
        self.last_questions: dict[str, Any] = {}

    def evaluate(
        self,
        shared_input: str,
        questions: dict[str, Any],
        **_kwargs: Any,
    ) -> DecisionResult:
        _ = shared_input
        self.last_questions = dict(questions)
        answers: dict[str, Any] = {}
        for k, q in questions.items():
            first = next(iter(q.get("criteria", {"other": ""})), "other")
            answers[k] = {"type": "choice", "choice": first, "confidence": 0.9}
        return DecisionResult(answers=answers, input_tokens=40, output_tokens=0, requests_made=1)

    def close(self) -> None:
        return None


def test_triage_classify_normalizes_list_of_strings_and_documents_choices() -> None:
    client = _StubDecisionClient()
    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="test-key"),
        client=client,  # type: ignore[arg-type]
    )
    reg = ToolRegistry(enabled_groups=("triage",))
    register_triage_plugin_tools(reg, workspace=None, triage_plugin=plugin)
    triage_def = reg.get("triage")
    assert triage_def is not None

    # Docstring & help document exact choices format
    assert "choices" in triage_def.description
    assert "{" in triage_def.description
    help_payload = _call(triage_def.handler, action="help")
    assert "choices_format" in help_payload["actions"]["classify"]

    # List of strings is normalized to {label: label}
    res_list = _call(
        triage_def.handler,
        action="classify",
        items=[{"name": "aes_encrypt"}],
        args={"choices": ["crypto", "network", "ui"]},
    )
    assert res_list["results"][0]["choice"] == "crypto"
    q_criteria = next(iter(client.last_questions.values()))["criteria"]
    assert q_criteria == {"crypto": "crypto", "network": "network", "ui": "ui"}

    # Standard dict form still works unchanged
    res_dict = _call(
        triage_def.handler,
        action="classify",
        items=[{"name": "ssl_connect"}],
        args={"choices": {"net": "Network I/O", "crypto": "Cryptography"}},
    )
    assert res_dict["results"][0]["choice"] == "net"
    q_criteria_dict = next(iter(client.last_questions.values()))["criteria"]
    assert q_criteria_dict == {"net": "Network I/O", "crypto": "Cryptography"}

    # Invalid choices raise ToolInputError
    for bad_choices in (None, ["only_one"], ["ok", ""], ["dup", "dup"], 123):
        with pytest.raises(ToolInputError):
            _call(
                triage_def.handler,
                action="classify",
                items=[{"name": "f"}],
                args={"choices": bad_choices},
            )
