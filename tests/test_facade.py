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
    internal = ToolRegistry(max_default_tools=None)

    def _record(name: str, **kw: Any) -> dict[str, Any]:
        calls.append((name, dict(kw)))
        return {"tool": name, "kwargs": dict(kw)}

    def archive_extract(file_id: str, paths: list[str]) -> dict[str, Any]:
        return _record("archive_extract", file_id=file_id, paths=paths)

    def file_upload_create(
        filename: str,
        size_bytes: int | None = None,
        sha256: str | None = None,
    ) -> dict[str, Any]:
        return _record(
            "file_upload_create",
            filename=filename,
            size_bytes=size_bytes,
            sha256=sha256,
        )

    def file_download_create(file_id: str) -> dict[str, Any]:
        return _record("file_download_create", file_id=file_id)

    def memory_read(
        program_id: str,
        address: str,
        length: int,
        interpret: bool = False,
    ) -> dict[str, Any]:
        return _record(
            "memory_read",
            program_id=program_id,
            address=address,
            length=length,
            interpret=interpret,
        )

    def data_type_get(program_id: str, path: str) -> dict[str, Any]:
        return _record("data_type_get", program_id=program_id, path=path)

    def references_list(
        program_id: str,
        address: str,
        direction: str = "both",
        limit: int = 100,
    ) -> dict[str, Any]:
        return _record(
            "references_list",
            program_id=program_id,
            address=address,
            direction=direction,
            limit=limit,
        )

    def objc_xrefs(program_id: str, selector: str, limit: int = 100) -> dict[str, Any]:
        return _record("objc_xrefs", program_id=program_id, selector=selector, limit=limit)

    def security_scan(
        program_id: str,
        categories: list[str] | None = None,
        limit: int = 200,
        triage: bool | None = None,
    ) -> dict[str, Any]:
        return _record(
            "security_scan",
            program_id=program_id,
            categories=categories,
            limit=limit,
            triage=triage,
        )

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

    def memory_search(
        program_id: str,
        hex_pattern: str,
        max_results: int = 50,
    ) -> dict[str, Any]:
        return _record(
            "memory_search",
            program_id=program_id,
            hex_pattern=hex_pattern,
            max_results=max_results,
        )

    def memory_search_immediate(
        program_id: str,
        value: str | int,
        limit: int = 50,
        offset: int = 0,
        window: int = 8,
    ) -> dict[str, Any]:
        return _record(
            "memory_search_immediate",
            program_id=program_id,
            value=value,
            limit=limit,
            offset=offset,
            window=window,
        )

    def program_delete(
        program_id: str,
        force: bool = False,
    ) -> dict[str, Any]:
        return _record(
            "program_delete",
            program_id=program_id,
            force=force,
        )

    for fn in (
        archive_extract,
        file_upload_create,
        file_download_create,
        memory_read,
        data_type_get,
        references_list,
        objc_xrefs,
        security_scan,
        program_open,
        functions_list,
        objc_classes,
        instructions_list,
        pcode_list,
        symbols_list,
        memory_search,
        memory_search_immediate,
        program_delete,
    ):
        internal.register(
            ToolDefinition(
                name=fn.__name__,
                description=f"输入输出与副作用：stub {fn.__name__}。何时使用：测试用。",
                handler=fn,
                scope=(
                    "workspace"
                    if fn.__name__
                    in {
                        "archive_extract",
                        "file_upload_create",
                        "file_download_create",
                        "program_open",
                    }
                    else "program"
                ),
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

    # Top-level path ergonomic form
    res1 = _call(
        handlers["workspace"],
        action="extract",
        file_id="a" * 32,
        path="Payload/App.app/App",
    )
    assert res1["kwargs"] == {"file_id": "a" * 32, "paths": ["Payload/App.app/App"]}

    # Existing args={...} form still works unchanged
    res2 = _call(
        handlers["workspace"],
        action="extract",
        file_id="a" * 32,
        args={"paths": ["Payload/App.app/Other"]},
    )
    assert res2["kwargs"] == {"file_id": "a" * 32, "paths": ["Payload/App.app/Other"]}

    # Explicit args["paths"] wins when both are supplied
    res3 = _call(
        handlers["workspace"],
        action="extract",
        file_id="a" * 32,
        path="ignored",
        args={"paths": ["from_args"]},
    )
    assert res3["kwargs"]["paths"] == ["from_args"]
    assert len(calls) == 3

    # Description documents file_list and extract actions
    assert "file_list" in descriptions["workspace"]
    assert "extract" in descriptions["workspace"]


# ---------------------------------------------------------------------------
# 2. program(action="open", file_id=...) + docstring
# ---------------------------------------------------------------------------


def test_program_accepts_top_level_file_id_and_preserves_args_compat() -> None:
    handlers, descriptions, calls = _build_recording_facade()

    # Top-level file_id ergonomic form
    res1 = _call(handlers["workspace"], action="open", file_id="b" * 32)
    assert res1["kwargs"]["file_id"] == "b" * 32

    # Merging top-level file_id with additional args (e.g. analyze=False)
    res2 = _call(handlers["workspace"], action="open", file_id="b" * 32, args={"analyze": False})
    assert res2["kwargs"]["file_id"] == "b" * 32
    assert res2["kwargs"]["analyze"] is False

    # Existing args={"file_id": ...} form still works unchanged
    res3 = _call(handlers["workspace"], action="open", args={"file_id": "c" * 32})
    assert res3["kwargs"]["file_id"] == "c" * 32
    assert len(calls) == 3

    # Description documents open and analysis_start
    assert "open" in descriptions["workspace"]
    assert "analysis_start" in descriptions["workspace"]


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


# ---------------------------------------------------------------------------
# 6. inspect & xrefs target normalization from args (address / target / symbol)
# ---------------------------------------------------------------------------


def test_inspect_normalizes_target_from_args_address_target_and_symbol() -> None:
    handlers, _, _ = _build_recording_facade()

    # Live prod pattern: target=None, args={"address": "0x1000", "length": 8}
    res_addr = _call(
        handlers["inspect"],
        program_id="p1",
        kind="memory",
        target=None,
        args={"address": "0x1000", "length": 8},
    )
    assert res_addr["tool"] == "memory_read"
    assert res_addr["kwargs"]["address"] == "0x1000"
    assert res_addr["kwargs"]["length"] == 8

    # args={"target": ...} and args={"symbol": ...} normalize cleanly and strip alias keys
    res_target = _call(
        handlers["inspect"],
        program_id="p1",
        kind="memory",
        target=None,
        args={"target": "0x2000", "size": 16},
    )
    assert res_target["kwargs"]["address"] == "0x2000"
    assert res_target["kwargs"]["length"] == 16
    assert "target" not in res_target["kwargs"]
    assert "size" not in res_target["kwargs"]

    res_symbol = _call(
        handlers["inspect"],
        program_id="p1",
        kind="memory",
        target=None,
        args={"symbol": "_aes_sbox", "length": 16},
    )
    assert res_symbol["kwargs"]["address"] == "_aes_sbox"
    assert "symbol" not in res_symbol["kwargs"]

    # Top-level target + redundant args={"target": ...} does not leak unexpected kwarg
    res_both = _call(
        handlers["inspect"],
        program_id="p1",
        kind="memory",
        target="0x3000",
        args={"target": "0x9999", "length": 4},
    )
    assert res_both["kwargs"]["address"] == "0x3000"
    assert "target" not in res_both["kwargs"]

    # Non-address target_param (data_type -> path, symbols -> contains)
    res_dt = _call(
        handlers["inspect"],
        program_id="p1",
        kind="data_type",
        target=None,
        args={"symbol": "/MyStruct"},
    )
    assert res_dt["kwargs"] == {"program_id": "p1", "path": "/MyStruct"}

    res_sym = _call(
        handlers["inspect"],
        program_id="p1",
        kind="symbols",
        target=None,
        args={"symbol": "aes"},
    )
    assert res_sym["kwargs"]["contains"] == "aes"
    assert "symbol" not in res_sym["kwargs"]


def test_xrefs_normalizes_target_from_args() -> None:
    handlers, _, _ = _build_recording_facade()

    res_addr = _call(
        handlers["inspect"],
        program_id="p1",
        kind="references",
        target=None,
        args={"address": "0x1000"},
    )
    assert res_addr["kwargs"]["address"] == "0x1000"

    res_sym = _call(
        handlers["inspect"],
        program_id="p1",
        kind="references",
        target=None,
        args={"symbol": "main"},
    )
    assert res_sym["kwargs"]["address"] == "main"
    assert "symbol" not in res_sym["kwargs"]

    res_objc = _call(
        handlers["inspect"],
        program_id="p1",
        kind="objc_xrefs",
        target=None,
        args={"target": "encryptData:"},
    )
    assert res_objc["kwargs"]["selector"] == "encryptData:"
    assert "target" not in res_objc["kwargs"]


# ---------------------------------------------------------------------------
# 7. security_scan category alias normalization & crisp error
# ---------------------------------------------------------------------------


def test_security_scan_normalizes_intuitive_category_aliases_and_deduplicates() -> None:
    handlers, _, _ = _build_recording_facade()

    # Exact live prod patterns
    res1 = _call(
        handlers["inspect"],
        program_id="p1",
        kind="security_scan",
        categories=["crypto", "keys", "weak_crypto"],
    )
    assert res1["kwargs"]["categories"] == ["crypto_constants", "weak_crypto", "secrets"]

    res2 = _call(
        handlers["inspect"],
        program_id="p1",
        kind="security_scan",
        categories=["crypto_constants", "weak_algorithms", "keys"],
    )
    assert res2["kwargs"]["categories"] == ["crypto_constants", "weak_crypto", "secrets"]

    res3 = _call(
        handlers["inspect"],
        program_id="p1",
        kind="security_scan",
        categories=["anti_debug", "crypto", "tls"],
    )
    assert res3["kwargs"]["categories"] == [
        "anti_debug",
        "crypto_constants",
        "weak_crypto",
        "tls_trust",
    ]

    res4 = _call(
        handlers["inspect"],
        program_id="p1",
        kind="security_scan",
        categories=["keys", "urls", "crypto"],
    )
    assert res4["kwargs"]["categories"] == [
        "secrets",
        "network_endpoints",
        "crypto_constants",
        "weak_crypto",
    ]

    # Case & hyphen normalization
    res5 = _call(
        handlers["inspect"],
        program_id="p1",
        kind="security_scan",
        categories=["Anti-Debug", "SSL", "Jailbreak"],
    )
    assert res5["kwargs"]["categories"] == [
        "anti_debug",
        "tls_trust",
        "environment_detection",
    ]

    # Unknown category raises crisp ToolInputError listing valid categories
    with pytest.raises(ToolInputError) as exc_info:
        _call(
            handlers["inspect"],
            program_id="p1",
            kind="security_scan",
            categories=["crypto", "totally_unknown_cat"],
        )
    msg = str(exc_info.value)
    assert "totally_unknown_cat" in msg
    assert "crypto_constants" in msg
    assert "secrets" in msg

    # Empty list raises ToolInputError
    with pytest.raises(ToolInputError, match="categories"):
        _call(handlers["inspect"], program_id="p1", kind="security_scan", categories=[])


# ---------------------------------------------------------------------------
# 8. workspace file action aliases & upload_create args.path handling
# ---------------------------------------------------------------------------


def test_files_upload_aliases_and_local_path_handling() -> None:
    handlers, _, _ = _build_recording_facade()

    # action="upload" and action="upload_ticket" route to file_upload_create
    res_upload = _call(handlers["workspace"], action="upload", args={"filename": "libfoo.so"})
    assert res_upload["tool"] == "file_upload_create"
    assert res_upload["kwargs"]["filename"] == "libfoo.so"
    assert "warning" not in res_upload

    res_ticket = _call(handlers["workspace"], action="upload_ticket", args={"filename": "app.ipa"})
    assert res_ticket["tool"] == "file_upload_create"
    assert res_ticket["kwargs"]["filename"] == "app.ipa"

    # action="download" routes to file_download_create
    res_dl = _call(handlers["workspace"], action="download", file_id="d" * 32)
    assert res_dl["tool"] == "file_download_create"
    assert res_dl["kwargs"]["file_id"] == "d" * 32

    # args={"path": "/Users/.../foo.so"} extracts basename safely and attaches HTTP PUT warning
    res_path = _call(
        handlers["workspace"],
        action="upload",
        args={"path": "/Users/alice/work/libcrypto.so"},
    )
    assert res_path["tool"] == "file_upload_create"
    assert res_path["kwargs"]["filename"] == "libcrypto.so"
    assert "path" not in res_path["kwargs"]
    assert "warning" in res_path
    assert "HTTP PUT" in res_path["warning"]
    assert "/Users/alice" not in res_path["warning"]

    # Windows-style client path also extracts basename cleanly
    res_win = _call(
        handlers["workspace"],
        action="upload_create",
        args={"path": r"C:\Users\alice\target.dll"},
    )
    assert res_win["kwargs"]["filename"] == "target.dll"
    assert "warning" in res_win

    # Explicit filename wins over path and strips path without warning
    res_explicit = _call(
        handlers["workspace"],
        action="upload_create",
        args={"filename": "chosen.so", "path": "/Users/alice/ignored.so"},
    )
    assert res_explicit["kwargs"]["filename"] == "chosen.so"
    assert "path" not in res_explicit["kwargs"]
    assert "warning" not in res_explicit

    # Invalid / empty path without filename raises clear actionable ToolInputError
    for bad_path in ("/", "", "   ", ".."):
        with pytest.raises(ToolInputError, match="HTTP PUT"):
            _call(handlers["workspace"], action="upload_create", args={"path": bad_path})


# ---------------------------------------------------------------------------
# 9. search(kind="immediate") / split_immediate, program(action="delete"),
#    lock classifications, and edit concurrency semantics docs
# ---------------------------------------------------------------------------


def test_search_immediate_and_memory_split_immediate_routing() -> None:
    handlers, descriptions, _ = _build_recording_facade()

    # Direct kind="immediate" maps query -> value, limit, offset, and forwards window
    res_imm = _call(
        handlers["search"],
        program_id="p1",
        kind="immediate",
        query="0x9e3779b9",
        limit=20,
        offset=5,
        args={"window": 12},
    )
    assert res_imm["tool"] == "memory_search_immediate"
    assert res_imm["kwargs"] == {
        "program_id": "p1",
        "value": "0x9e3779b9",
        "limit": 20,
        "offset": 5,
        "window": 12,
    }

    # Explicit int value in args works when query is omitted
    res_imm_int = _call(
        handlers["search"],
        program_id="p1",
        kind="immediate",
        args={"value": 0x67452301},
    )
    assert res_imm_int["tool"] == "memory_search_immediate"
    assert res_imm_int["kwargs"]["value"] == 0x67452301
    assert res_imm_int["kwargs"]["limit"] == 50
    assert res_imm_int["kwargs"]["offset"] == 0

    # kind="memory" + args={"split_immediate": True} with query routes to memory_search_immediate
    res_split_q = _call(
        handlers["search"],
        program_id="p1",
        kind="memory",
        query="0x9e3779b9",
        limit=15,
        offset=2,
        args={"split_immediate": True, "window": 10},
    )
    assert res_split_q["tool"] == "memory_search_immediate"
    assert res_split_q["kwargs"] == {
        "program_id": "p1",
        "value": "0x9e3779b9",
        "limit": 15,
        "offset": 2,
        "window": 10,
    }
    assert "split_immediate" not in res_split_q["kwargs"]

    # kind="memory" + args={"split_immediate": True, "value": ...} routes to memory_search_immediate
    res_split_val = _call(
        handlers["search"],
        program_id="p1",
        kind="memory",
        args={"split_immediate": True, "value": "0x12345678"},
    )
    assert res_split_val["tool"] == "memory_search_immediate"
    assert res_split_val["kwargs"]["value"] == "0x12345678"

    # kind="memory" with split_immediate=False stays on memory_search and strips split_immediate
    res_mem_false = _call(
        handlers["search"],
        program_id="p1",
        kind="memory",
        query="de ad be ef",
        limit=10,
        args={"split_immediate": False},
    )
    assert res_mem_false["tool"] == "memory_search"
    assert res_mem_false["kwargs"] == {
        "program_id": "p1",
        "hex_pattern": "de ad be ef",
        "max_results": 10,
    }

    # kind="memory" with split_immediate=True but neither query nor args.value stays on memory_search
    res_mem_no_val = _call(
        handlers["search"],
        program_id="p1",
        kind="memory",
        args={"split_immediate": True, "hex_pattern": "de ad be ef"},
    )
    assert res_mem_no_val["tool"] == "memory_search"
    assert res_mem_no_val["kwargs"]["hex_pattern"] == "de ad be ef"
    assert "split_immediate" not in res_mem_no_val["kwargs"]

    # Help and description document immediate + ARM64 MOVZ/MOVN+MOVK
    help_payload = _call(handlers["search"], program_id="p1", kind="help")
    assert "immediate" in help_payload["supported"]
    assert "immediate" in descriptions["search"]
    assert "MOVZ/MOVN+MOVK" in descriptions["search"]


def test_program_delete_route_and_help() -> None:
    handlers, descriptions, _ = _build_recording_facade()

    res = _call(
        handlers["workspace"],
        action="delete",
        program_id="p1",
        args={"force": True},
    )
    assert res["tool"] == "program_delete"
    assert res["kwargs"] == {"program_id": "p1", "force": True}

    help_payload = _call(handlers["workspace"], action="help")
    assert "delete" in help_payload["supported"]
    assert "delete" in descriptions["workspace"]


def test_lock_classifications_for_immediate_search_and_program_delete() -> None:
    from mcp.types import ToolAnnotations

    from ghidra_mcp.server import _PARALLEL_READ_TOOLS, _uses_read_lock

    assert "memory_search_immediate" in _PARALLEL_READ_TOOLS
    assert "program_delete" not in _PARALLEL_READ_TOOLS

    imm_tool = ToolDefinition(
        name="memory_search_immediate",
        description="输入输出与副作用：只读。何时使用：测试。",
        handler=lambda program_id, value: {},
    )
    del_tool = ToolDefinition(
        name="program_delete",
        description="输入输出与副作用：删除。何时使用：测试。",
        handler=lambda program_id, force=False: {},
        annotations=ToolAnnotations(readOnlyHint=True),  # Even if mis-annotated, must stay write-locked
    )
    assert _uses_read_lock(imm_tool) is True
    assert _uses_read_lock(del_tool) is False


def test_edit_description_documents_phase_fair_rwlock_concurrency() -> None:
    handlers, descriptions, _ = _build_recording_facade()

    edit_desc = descriptions["edit"]
    assert "Phase-Fair RWLock" in edit_desc
    assert "ProgramLocks" in edit_desc
    assert "FIFO" in edit_desc
    assert "15+" in edit_desc
    assert "MVCC" in edit_desc

    edit_doc = inspect.getdoc(handlers["edit"]) or ""
    assert "ProgramLocks" in edit_doc
    assert "FIFO" in edit_doc


def test_search_kind_immediate_pops_redundant_split_immediate_arg() -> None:
    handlers, _, recorded = _build_recording_facade()

    asyncio.run(
        handlers["search"](
            program_id="p1",
            kind="immediate",
            query="0x01affaec",
            limit=10,
            args={"split_immediate": True},
        )
    )
    assert recorded[-1] == (
        "memory_search_immediate",
        {"program_id": "p1", "value": "0x01affaec", "limit": 10, "offset": 0, "window": 8},
    )


def test_search_and_program_docs_and_help_expose_args_and_lifecycle_defaults() -> None:
    handlers, descriptions, _ = _build_recording_facade()

    # B5: search description and help clearly document per-kind args (immediate.window, memory.*)
    search_desc = descriptions["search"]
    assert "window" in search_desc
    assert "hex_pattern" in search_desc
    assert "split_immediate" in search_desc

    search_help = _call(handlers["search"], program_id="p1", kind="help")
    imm_detail = search_help["details"]["immediate"]
    assert "window" in imm_detail["args"]
    assert "value" in imm_detail["args"]
    assert imm_detail["query_param"] == "value"

    mem_detail = search_help["details"]["memory"]
    assert "hex_pattern" in mem_detail["args"]
    assert "split_immediate" in mem_detail["args"]
    assert mem_detail["query_param"] == "hex_pattern"

    # B7: workspace description clarifies list defaults to open sessions only + delete force=True
    prog_desc = descriptions["workspace"]
    assert "include_restorable" in prog_desc
    assert "已打开会话" in prog_desc
    assert "'force': True" in prog_desc
