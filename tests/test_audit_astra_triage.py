"""Regression tests for Astra audit findings on ghidra-triage-mcp and triage_plugin.

Covers:
1. H11: Built-in YAML rules bundled inside wheel and loaded via importlib.resources
   even after non-editable install and outside the repository tree (cwd=/tmp).
2. Medium: Spec-compliant WHATWG SSE multi-line `data:` event stream parsing in
   ghidra_triage_mcp.ghidra_client._parse_rpc_payload and GhidraMCPClient.
3. Low: Strict 1x json.dumps per item across character-budget chunk boundaries in
   ghidra_mcp.triage_plugin._pack_item_chunks / _format_chunk_lines / evaluate_batch.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
from typing import Any

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TRIAGE_PKG_ROOT = _REPO_ROOT / "packages" / "ghidra-triage-mcp"
_TRIAGE_PKG_SRC = str(_TRIAGE_PKG_ROOT / "src")
if _TRIAGE_PKG_SRC not in sys.path:
    sys.path.insert(0, _TRIAGE_PKG_SRC)

from ghidra_mcp.triage_plugin import (  # noqa: E402
    DecisionResult as MainDecisionResult,
    TriagePlugin,
    TriagePluginConfig,
    _format_chunk_lines,
    _pack_item_chunks,
)
from ghidra_triage_mcp.ghidra_client import (  # noqa: E402
    GhidraMCPClient,
    GhidraMCPClientError,
    _parse_rpc_payload,
    _parse_sse_events,
)


def _build_triage_wheel(out_dir: Path) -> Path:
    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "uv is required to build the ghidra-triage-mcp wheel"
    proc = subprocess.run(
        [uv_bin, "build", "--wheel", "--offline", "--out-dir", str(out_dir), str(_TRIAGE_PKG_ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"uv build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    wheels = sorted(out_dir.glob("ghidra_triage_mcp-*.whl"))
    assert len(wheels) == 1, f"expected 1 wheel in {out_dir}, got {wheels}"
    return wheels[0]


def _isolated_env(extra_pythonpath: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(extra_pythonpath)
    return env


# ---------------------------------------------------------------------------
# 1. H11: Non-editable wheel packaging + importlib.resources loading from /tmp
# ---------------------------------------------------------------------------


def test_h11_wheel_bundles_rules_and_runs_triage_behavior_matrix_from_tmp(tmp_path: Path) -> None:
    wheel_dir = tmp_path / "dist"
    wheel_path = _build_triage_wheel(wheel_dir)

    with zipfile.ZipFile(wheel_path) as zf:
        names = set(zf.namelist())
    assert "ghidra_triage_mcp/rules/mobile_security.yaml" in names

    # Simulate a real non-editable `pip install` into an isolated site-packages directory
    site_packages = tmp_path / "isolated_site_packages"
    site_packages.mkdir()
    with zipfile.ZipFile(wheel_path) as zf:
        zf.extractall(site_packages)

    # Custom rules_dir for verifying explicit override still works alongside built-ins
    custom_rules_dir = tmp_path / "custom_rules"
    custom_rules_dir.mkdir()
    (custom_rules_dir / "custom_audit.yaml").write_text(
        "name: custom_audit\n"
        "description: Custom override test\n"
        "rules:\n"
        "  - id: custom_rule_1\n"
        "    category: custom\n"
        "    instructions: Does the binary reference custom_audit_marker?\n",
        encoding="utf-8",
    )

    script = f"""
import asyncio
import json
from pathlib import Path
import sys

import ghidra_triage_mcp
from ghidra_triage_mcp.decision_client import DecisionResult
from ghidra_triage_mcp.rules import list_rulesets, load_ruleset
from ghidra_triage_mcp.triage import TriageEngine

pkg_file = Path(ghidra_triage_mcp.__file__).resolve()
assert str(pkg_file).startswith({str(site_packages.resolve())!r}), f"imported from wrong path: {{pkg_file}}"
assert not str(pkg_file).startswith({str(_REPO_ROOT.resolve())!r}), "must not import from repo tree"
assert not (pkg_file.parents[2] / "rules").exists(), "legacy parents[2]/rules path must not exist"
assert Path.cwd().resolve() == Path("/tmp").resolve()

available_default = sorted(list_rulesets())
assert "mobile_security" in available_default
default_ruleset = load_ruleset("mobile_security")
assert default_ruleset.name == "mobile_security"
assert len(default_ruleset.rules) == 20

class _FakeGhidra:
    async def list_tools(self):
        return frozenset({{"workspace", "inspect", "search", "decompile"}})

    async def call_tool(self, name, arguments=None):
        args = arguments or {{}}
        if name == "workspace":
            return {{"program_id": args.get("program_id"), "format": "Mach-O"}}
        if name == "inspect" and args.get("kind") == "security_scan":
            return {{"findings": [{{"rule": "anti_debug", "severity": "high", "symbol": "ptrace"}}]}}
        if name == "search" and args.get("kind") == "imports":
            return {{"items": [{{"name": "ptrace"}}]}}
        if name == "search" and args.get("kind") == "exports":
            return {{"items": []}}
        if name == "search" and args.get("kind") == "strings":
            return {{"items": [{{"value": "PT_DENY_ATTACH"}}]}}
        return {{}}

class _FakeDecisions:
    async def evaluate(self, shared_input, questions):
        return DecisionResult(
            answers={{
                qid: {{"type": "noul", "noul": 0.9 if qid == "anti_debug_active" else 0.1, "confidence": 0.95}}
                for qid in questions
            }},
            input_tokens=100,
            output_tokens=10,
            requests_made=1,
        )

async def main():
    # Default rules_dir=None loads built-in mobile_security via importlib.resources
    engine = TriageEngine(ghidra=_FakeGhidra(), decisions=_FakeDecisions(), rules_dir=None)
    res = await engine.behavior_matrix(program_id="p1")
    assert res["ruleset"] == "mobile_security"
    assert res["rules_evaluated"] == 20
    assert res["triggered_count"] == 1
    assert res["triggered"][0]["id"] == "anti_debug_active"

    # Explicit rules_dir override still adds/loads custom rulesets while preserving built-ins
    custom_dir = Path({str(custom_rules_dir)!r})
    assert sorted(list_rulesets(custom_dir)) == ["custom_audit", "mobile_security"]
    engine_custom = TriageEngine(ghidra=_FakeGhidra(), decisions=_FakeDecisions(), rules_dir=custom_dir)
    res_custom = await engine_custom.behavior_matrix(program_id="p1", ruleset="custom_audit")
    assert res_custom["ruleset"] == "custom_audit"
    assert res_custom["rules_evaluated"] == 1
    print(json.dumps({{"ok": True, "rules": res["rules_evaluated"], "custom": res_custom["rules_evaluated"]}}))

asyncio.run(main())
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd="/tmp",
        env=_isolated_env(site_packages),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"isolated run failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload == {"ok": True, "rules": 20, "custom": 1}


def test_h11_zipimport_wheel_importlib_resources_loads_builtin_rules(tmp_path: Path) -> None:
    """Verify importlib.resources Traversable loading works directly from an unextracted .whl."""

    wheel_path = _build_triage_wheel(tmp_path / "dist")
    script = f"""
import json
from pathlib import Path
import ghidra_triage_mcp
from ghidra_triage_mcp.rules import list_rulesets, load_ruleset

assert {str(wheel_path.resolve())!r} in str(Path(ghidra_triage_mcp.__file__).resolve())
assert "mobile_security" in list_rulesets()
rs = load_ruleset("mobile_security")
print(json.dumps({{"name": rs.name, "count": len(rs.rules)}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd="/tmp",
        env=_isolated_env(wheel_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"zipimport run failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert json.loads(proc.stdout.strip()) == {"name": "mobile_security", "count": 20}


def test_h11_dockerfile_and_package_layout_clean() -> None:
    assert (_TRIAGE_PKG_ROOT / "src" / "ghidra_triage_mcp" / "rules" / "mobile_security.yaml").is_file()
    assert not (_TRIAGE_PKG_ROOT / "rules").exists()
    dockerfile = (_TRIAGE_PKG_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY rules" not in dockerfile
    assert "pip install --no-cache-dir ." in dockerfile


# ---------------------------------------------------------------------------
# 2. Medium: WHATWG multi-line SSE `data:` event stream parsing
# ---------------------------------------------------------------------------


def test_medium_sse_whatwg_event_stream_multiline_data_and_spacing() -> None:
    # Verify exact WHATWG space-stripping (strip at most ONE leading U+0020 space) & line joining
    raw_events = _parse_sse_events(
        ": comment line\r\n"
        "event: custom\r\n"
        "data: ignored\r\n"
        "\r\n"
        "data: line1\r\n"
        "data:  leading_one_space_kept\r\n"
        "data:\tleading_tab_kept\r\n"
        "data:no_space_after_colon\r\n"
        "\r\n"
    )
    assert raw_events == [
        ("custom", "ignored"),
        ("message", "line1\n leading_one_space_kept\n\tleading_tab_kept\nno_space_after_colon"),
    ]

    # Multi-line JSON-RPC payload with BOM, CRLF, non-message ping, notifications/*, and wrong id
    sse_stream = (
        "\ufeff"
        ": keepalive comment\r\n\r\n"
        "event: ping\r\n"
        "data: not-json-ping-frame\r\n"
        "\r\n"
        "event: message\r\n"
        "data: {\r\n"
        'data:   "jsonrpc": "2.0",\r\n'
        'data:   "method": "notifications/progress",\r\n'
        'data:   "params": {"progress": 1, "total": 2}\r\n'
        "data: }\r\n"
        "\r\n"
        "data:{\r\n"
        'data:  "jsonrpc": "2.0",\r\n'
        'data:  "id": 999,\r\n'
        'data:  "result": {"structuredContent": {"result": "wrong-id"}}\r\n'
        "data:}\r\n"
        "\r\n"
        "event: message\r\n"
        "id: evt-42\r\n"
        "data: {\r\n"
        'data:   "jsonrpc": "2.0",\r\n'
        'data:   "id": 7,\r\n'
        'data:   "result": {\r\n'
        'data:     "structuredContent": {\r\n'
        'data:       "result": {"status": "ok", "items": [1, 2, 3]}\r\n'
        "data:     }\r\n"
        "data:   }\r\n"
        "data: }\r\n"
        "\r\n"
    )
    parsed = _parse_rpc_payload(sse_stream, expected_id=7)
    assert parsed["id"] == 7
    assert parsed["result"]["structuredContent"]["result"] == {"status": "ok", "items": [1, 2, 3]}

    # Multi-line JSON-RPC error frame matching expected_id
    err_stream = (
        "data: {\n"
        'data:   "jsonrpc": "2.0",\n'
        'data:   "id": 7,\n'
        'data:   "error": {"code": -32602, "message": "invalid params"}\n'
        "data: }\n\n"
    )
    err_parsed = _parse_rpc_payload(err_stream, expected_id=7)
    assert err_parsed["id"] == 7
    assert err_parsed["error"]["code"] == -32602

    # Comment-only SSE stream raises GhidraMCPClientError cleanly (not JSONDecodeError)
    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload(": keepalive only\r\n\r\n", expected_id=7)


def test_medium_ghidra_client_multiline_sse_end_to_end_no_session_reset() -> None:
    async def _run() -> None:
        rpc_methods: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            rpc_methods.append(body["method"])
            if body["method"] == "initialize":
                init_sse = (
                    "event: message\r\n"
                    "data: {\r\n"
                    'data:   "jsonrpc": "2.0",\r\n'
                    f'data:   "id": {body["id"]},\r\n'
                    'data:   "result": {"capabilities": {}}\r\n'
                    "data: }\r\n\r\n"
                )
                return httpx.Response(
                    200,
                    headers={
                        "Content-Type": "text/event-stream",
                        "Mcp-Session-Id": "multiline-sid-1",
                    },
                    text=init_sse,
                )
            if body["method"] == "notifications/initialized":
                return httpx.Response(202, text="")
            req_id = body["id"]
            call_sse = (
                ": keepalive\r\n\r\n"
                "event: message\r\n"
                "data: {\r\n"
                'data:   "jsonrpc": "2.0",\r\n'
                'data:   "method": "notifications/message",\r\n'
                'data:   "params": {"level": "info", "data": "working"}\r\n'
                "data: }\r\n\r\n"
                "event: message\r\n"
                "data: {\r\n"
                'data:   "jsonrpc": "2.0",\r\n'
                f'data:   "id": {req_id},\r\n'
                'data:   "result": {\r\n'
                'data:     "structuredContent": {\r\n'
                'data:       "result": ["fn_multiline_1", "fn_multiline_2"]\r\n'
                "data:     }\r\n"
                "data:   }\r\n"
                "data: }\r\n\r\n"
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text=call_sse,
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = GhidraMCPClient(
                base_url="http://ghidra.local/mcp", auth_token="tok", http_client=http
            )
            out = await client.call_tool("search", {"program_id": "p1", "kind": "functions"})

        assert out == ["fn_multiline_1", "fn_multiline_2"]
        assert rpc_methods == ["initialize", "notifications/initialized", "tools/call"]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Low: Strict 1x json.dumps across character-budget chunk boundaries
# ---------------------------------------------------------------------------


def test_low_pack_item_chunks_serializes_strictly_once_across_char_budget_overflows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ghidra_mcp.triage_plugin as tp_mod

    dumps_count = 0
    real_dumps = json.dumps

    def counting_dumps(*args: Any, **kwargs: Any) -> str:
        nonlocal dumps_count
        dumps_count += 1
        return real_dumps(*args, **kwargs)

    # 100 items (~1,900 chars each -> ~190,000 chars total > default _BATCH_CHUNK_MAX_CHARS=120,000)
    items = [
        {
            "address": f"0x40{i:04x}",
            "name": f"func_{i}",
            "summary": f"item_{i}_" + ("x" * 1820),
        }
        for i in range(100)
    ]

    class _NoopDecisionClient:
        def evaluate(self, _inp: str, questions: dict[str, Any], **_kw: Any) -> MainDecisionResult:
            return MainDecisionResult(
                answers={k: {"type": "noul", "noul": 0.6, "confidence": 0.85} for k in questions},
                input_tokens=len(questions),
                output_tokens=0,
                requests_made=1,
            )

        def close(self) -> None:
            pass

    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="k"),
        client=_NoopDecisionClient(),  # type: ignore[arg-type]
    )

    monkeypatch.setattr(tp_mod.json, "dumps", counting_dumps)

    # 1) End-to-end through evaluate_batch spanning multiple character-budget chunks
    res = plugin.evaluate_batch(items=items, question="Is crypto?", mode="noul")
    assert res["evaluated"] == 100
    assert res["chunks_executed"] >= 2
    assert dumps_count == 100, f"expected strictly 100 json.dumps calls, got {dumps_count}"

    # 2) Direct _pack_item_chunks + _format_chunk_lines with tight character budget (~35+ overflows)
    dumps_count = 0
    chunks = _pack_item_chunks(items, max_items_per_chunk=500, max_chars_per_chunk=5_000)
    assert len(chunks) >= 25
    rendered_lines: list[str] = []
    seen_indices: list[int] = []
    for start_i, batch in chunks:
        lines = _format_chunk_lines(batch, start_i, "Items:")
        rendered_lines.extend(lines)
        for offset, (item, rendered) in enumerate(batch):
            idx = start_i + offset
            seen_indices.append(idx)
            assert item["name"] == f"func_{idx}"
            assert rendered == real_dumps(item, ensure_ascii=False)[:2000]
    assert seen_indices == list(range(100))
    assert dumps_count == 100, f"expected strictly 100 json.dumps calls, got {dumps_count}"
    assert any(ln.startswith("[0] ") for ln in rendered_lines)
    assert any(ln.startswith("[99] ") for ln in rendered_lines)

    # 3) Edge cases: empty input & single item larger than max_chars_per_chunk
    dumps_count = 0
    assert _pack_item_chunks([], max_items_per_chunk=10, max_chars_per_chunk=100) == []
    assert dumps_count == 0

    oversized_chunks = _pack_item_chunks(
        [items[0]], max_items_per_chunk=10, max_chars_per_chunk=100
    )
    assert len(oversized_chunks) == 1
    assert len(oversized_chunks[0][1]) == 1
    assert dumps_count == 1
