"""Strict conditional plugin exposure (triage/unidbg), live telemetry ring buffer, and WebUI tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.dashboard import collect_dashboard_snapshot
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.telemetry import ToolTelemetry
from ghidra_mcp.triage_plugin import TriagePlugin, TriagePluginConfig
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_BASE_NINE_TOOLS = [
    "files",
    "program",
    "search",
    "xrefs",
    "decompile",
    "inspect",
    "edit",
    "security_scan",
    "ghidra_exec",
]


def _make_triage(enabled: bool) -> TriagePlugin:
    if not enabled:
        return TriagePlugin(TriagePluginConfig(enabled=False))
    return TriagePlugin(
        TriagePluginConfig(
            enabled=True,
            api_key="test-triage-key",
            model="test-triage-model",
        )
    )


def _make_unidbg(enabled: bool, tmp_path: Path) -> UnidbgPlugin:
    if not enabled:
        return UnidbgPlugin(UnidbgPluginConfig(enabled=False))
    sock_dir = tmp_path / "unidbg_socks"
    sock_dir.mkdir(parents=True, exist_ok=True)
    return UnidbgPlugin(
        UnidbgPluginConfig(
            enabled=True,
            socket_dir=sock_dir,
        )
    )


@pytest.mark.parametrize(
    ("triage_enabled", "unidbg_enabled", "expected_count", "expected_extras"),
    [
        (False, False, 9, []),
        (True, False, 10, ["triage"]),
        (False, True, 10, ["emulate"]),
        (True, True, 11, ["emulate", "triage"]),
    ],
)
def test_strict_conditional_plugin_exposure_all_four_combinations(
    transfer: Any,
    tmp_path: Path,
    triage_enabled: bool,
    unidbg_enabled: bool,
    expected_count: int,
    expected_extras: list[str],
) -> None:
    triage_plugin = _make_triage(triage_enabled)
    unidbg_plugin = _make_unidbg(unidbg_enabled, tmp_path)

    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=triage_plugin,
        unidbg_plugin=unidbg_plugin,
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert len(enabled_names) == expected_count
    assert enabled_names[:9] == _BASE_NINE_TOOLS
    assert sorted(enabled_names[9:]) == sorted(expected_extras)

    # Disabled plugins must leave internal tool count at exact 81.
    internal_tools = registry.internal_registry.all_tools()
    if unidbg_enabled:
        assert len(internal_tools) == 82
        assert registry.internal_registry.get("unidbg_emulate") is not None
    else:
        assert len(internal_tools) == 81
        assert registry.internal_registry.get("unidbg_emulate") is None

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert len(mcp_tools) == expected_count
    assert mcp_tools == enabled_names

    if not triage_enabled:
        assert "triage" not in mcp_tools
    if not unidbg_enabled:
        assert "emulate" not in mcp_tools
        assert "unidbg_emulate" not in mcp_tools

    # Server instructions mention `emulate` ONLY when unidbg_enabled=True.
    instructions = build_server_instructions(
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
    )
    if unidbg_enabled:
        assert "emulate" in instructions
        assert "emu." in instructions
    else:
        assert "emulate" not in instructions
        assert "emu." not in instructions


def test_emulate_tool_and_ghidra_exec_emu_isolation(transfer: Any, tmp_path: Path) -> None:
    # 1. Both disabled: neither emu nor triage APIs exist in ghidra_exec.
    reg_disabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(False, tmp_path),
    )
    handlers_disabled = {t.name: t.handler for t in reg_disabled.enabled_tools()}
    assert "emulate" not in handlers_disabled
    assert "triage" not in handlers_disabled

    help_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = help()"))
    assert not any(name.startswith("emu.") for name in help_disabled["result"])
    assert not any(name.startswith("triage.") for name in help_disabled["result"])

    dir_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = dir()"))
    assert "emu" not in dir_disabled["result"]

    triage_dir_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = dir(triage)"))
    assert triage_dir_disabled["result"] == []

    with pytest.raises(Exception, match="emu"):
        asyncio.run(handlers_disabled["ghidra_exec"](code="result = emu.help()"))

    # 2. Unidbg enabled: top-level emulate works and ghidra_exec exposes emu.*.
    reg_enabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(True, tmp_path),
    )
    handlers_enabled = {t.name: t.handler for t in reg_enabled.enabled_tools()}
    assert "emulate" in handlers_enabled
    assert "triage" not in handlers_enabled

    emulate_help = asyncio.run(handlers_enabled["emulate"](action="help"))
    assert emulate_help["tool"] == "unidbg_emulate"
    assert "unpack" in emulate_help["actions"]

    sandbox_res = asyncio.run(
        handlers_enabled["ghidra_exec"](
            code="result = {'dir': dir(emu), 'help_tool': emu.help()['tool'], 'has_emu_doc': any(x.startswith('emu.') for x in help())}"
        )
    )
    assert sandbox_res["ok"] is True
    assert "unpack" in sandbox_res["result"]["dir"]
    assert sandbox_res["result"]["help_tool"] == "unidbg_emulate"
    assert sandbox_res["result"]["has_emu_doc"] is True


def test_telemetry_live_snapshot_ring_buffer_and_dashboard_compat() -> None:
    telemetry = ToolTelemetry(None)

    class _CustomError(RuntimeError):
        error_code = "DECOMPILE_TIMEOUT"

    for i in range(10):
        telemetry.record(
            tool="decompile",
            mode="read",
            wait_ms=1.0,
            run_ms=float((i + 1) * 10),
            args={"program_id": "p1"},
            result={"c": "int main() { return 0; }"},
        )
    telemetry.record(
        tool="decompile",
        mode="read",
        wait_ms=0.5,
        run_ms=250.0,
        args={"program_id": "p1"},
        error=_CustomError("timed out\nwith Bearer secret-tok-999 and api_key=sk-abc12345"),
    )

    snap = telemetry.snapshot()
    assert snap["total_calls"] == 11
    assert snap["total_errors"] == 1
    assert snap["dropped"] == 0
    assert "decompile" in snap["tools"]
    dec = snap["tools"]["decompile"]
    assert dec["calls"] == 11
    assert dec["errors"] == 1
    assert dec["p50_ms"] == 60.0
    assert dec["max_ms"] == 250.0
    assert dec["p95_ms"] >= 100.0

    assert len(snap["recent_errors"]) == 1
    err_entry = snap["recent_errors"][0]
    assert err_entry["tool"] == "decompile"
    assert err_entry["error_code"] == "DECOMPILE_TIMEOUT"
    assert err_entry["run_ms"] == 250.0
    assert "\n" not in err_entry["error"]
    assert "secret-tok-999" not in err_entry["error"]
    assert "sk-abc12345" not in err_entry["error"]

    # Ring buffer stays bounded at 50 errors.
    for idx in range(60):
        telemetry.record(
            tool="search",
            mode="read",
            wait_ms=0.0,
            run_ms=5.0,
            args={},
            error=ValueError(f"err-{idx}"),
        )
    snap2 = telemetry.snapshot()
    assert len(snap2["recent_errors"]) == 50
    assert snap2["recent_errors"][0]["error"] == "err-59"

    # Compatible with collect_dashboard_snapshot
    dashboard_snap = collect_dashboard_snapshot(telemetry_snapshot=snap2)
    assert dashboard_snap["kpi"]["total_calls"] == 71
    assert dashboard_snap["kpi"]["total_errors"] == 61
    assert len(dashboard_snap["tools"]) == 2
    assert len(dashboard_snap["recent_errors"]) == 40


def test_webui_routes_and_bearer_auth_on_api_dashboard(transfer: Any) -> None:
    secret_token = "ghidra-mcp-test-bearer-token-32bytes-ok"
    telemetry = ToolTelemetry(None)
    telemetry.record(
        tool="search",
        mode="read",
        wait_ms=0.2,
        run_ms=12.5,
        args={"kind": "strings"},
        result={"matches": ["a", "b"]},
    )
    telemetry.record(
        tool="inspect",
        mode="read",
        wait_ms=0.1,
        run_ms=44.0,
        args={"kind": "memory"},
        error=RuntimeError(f"failed with Bearer {secret_token}"),
    )

    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
    )
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        auth_token=secret_token,
        public_url="http://127.0.0.1:8765",
        transfer=transfer,
        telemetry=telemetry,
    )
    starlette_app = app.streamable_http_app()

    with TestClient(starlette_app) as client:
        # GET /ui and /ui/ serve HTML shell without requiring Bearer auth.
        for path in ("/ui", "/ui/"):
            ui_resp = client.get(path)
            assert ui_resp.status_code == 200
            assert "text/html" in ui_resp.headers["content-type"]
            assert "GHIDRA-MCP // ENGINE MONITOR" in ui_resp.text
            assert "/api/dashboard" in ui_resp.text

        # GET /api/dashboard enforces Bearer auth when auth_token is configured.
        no_auth = client.get("/api/dashboard")
        assert no_auth.status_code == 401
        assert "bearer" in no_auth.headers.get("www-authenticate", "").lower()

        wrong_auth = client.get(
            "/api/dashboard",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert wrong_auth.status_code == 401

        wrong_scheme = client.get(
            "/api/dashboard",
            headers={"Authorization": f"Basic {secret_token}"},
        )
        assert wrong_scheme.status_code == 401

        # Valid Bearer token returns 200 JSON with live telemetry and Cache-Control: no-store.
        ok_resp = client.get(
            "/api/dashboard",
            headers={"Authorization": f"Bearer {secret_token}"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.headers.get("cache-control") == "no-store"
        body = ok_resp.json()
        assert body["kpi"]["total_calls"] == 2
        assert body["kpi"]["total_errors"] == 1
        tool_names = {t["tool"] for t in body["tools"]}
        assert tool_names == {"search", "inspect"}
        assert len(body["recent_errors"]) == 1
        assert body["recent_errors"][0]["tool"] == "inspect"
        assert secret_token not in json.dumps(body)


def test_api_dashboard_works_without_auth_when_unconfigured(transfer: Any) -> None:
    telemetry = ToolTelemetry(None)
    telemetry.record(
        tool="files",
        mode="control",
        wait_ms=0.0,
        run_ms=3.5,
        args={"action": "list"},
        result={"files": []},
    )
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
    )
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        auth_token=None,
        transfer=transfer,
        telemetry=telemetry,
    )
    with TestClient(app.streamable_http_app()) as client:
        resp = client.get("/api/dashboard")
        assert resp.status_code == 200
        assert resp.headers.get("cache-control") == "no-store"
        payload = resp.json()
        assert payload["kpi"]["total_calls"] == 1
        assert payload["tools"][0]["tool"] == "files"
