"""Strict conditional plugin exposure (triage/unidbg), live telemetry ring buffer, and WebUI tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.dashboard import collect_dashboard_snapshot, render_dashboard_html
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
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


def _make_jadx(enabled: bool) -> JadxPlugin:
    if not enabled:
        return JadxPlugin(JadxPluginConfig(enabled=False))
    return JadxPlugin(
        JadxPluginConfig(
            enabled=True,
            urls=("http://delamain-1:8650", "http://delamain-2:8650"),
            token="test-jadx-token",
        )
    )


def _make_symexec(enabled: bool, tmp_path: Path) -> SymExecPlugin:
    if not enabled:
        return SymExecPlugin(SymExecPluginConfig(enabled=False))
    sock_dir = tmp_path / "symexec_socks"
    sock_dir.mkdir(parents=True, exist_ok=True)
    return SymExecPlugin(
        SymExecPluginConfig(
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

    # Disabled plugins must leave internal tool count at exact 85 (includes disassemble_range).
    internal_tools = registry.internal_registry.all_tools()
    if unidbg_enabled:
        assert len(internal_tools) == 86
        assert registry.internal_registry.get("unidbg_emulate") is not None
    else:
        assert len(internal_tools) == 85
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


@pytest.mark.parametrize(
    ("triage_enabled", "unidbg_enabled", "jadx_enabled", "expected_count", "expected_internal", "expected_extras"),
    [
        (False, False, False, 9, 85, []),
        (False, False, True, 10, 86, ["jadx_analyze"]),
        (True, False, True, 11, 86, ["jadx_analyze", "triage"]),
        (False, True, True, 11, 87, ["emulate", "jadx_analyze"]),
        (True, True, True, 12, 87, ["emulate", "jadx_analyze", "triage"]),
    ],
)
def test_strict_conditional_jadx_plugin_exposure(
    transfer: Any,
    tmp_path: Path,
    triage_enabled: bool,
    unidbg_enabled: bool,
    jadx_enabled: bool,
    expected_count: int,
    expected_internal: int,
    expected_extras: list[str],
) -> None:
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(triage_enabled),
        unidbg_plugin=_make_unidbg(unidbg_enabled, tmp_path),
        jadx_plugin=_make_jadx(jadx_enabled),
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert len(enabled_names) == expected_count
    assert enabled_names[:9] == _BASE_NINE_TOOLS
    assert sorted(enabled_names[9:]) == sorted(expected_extras)

    internal_tools = registry.internal_registry.all_tools()
    assert len(internal_tools) == expected_internal
    if jadx_enabled:
        assert registry.internal_registry.get("jadx_analyze") is not None
    else:
        assert registry.internal_registry.get("jadx_analyze") is None

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
        jadx_enabled=jadx_enabled,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert len(mcp_tools) == expected_count
    assert mcp_tools == enabled_names

    if not jadx_enabled:
        assert "jadx_analyze" not in mcp_tools

    instructions = build_server_instructions(
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
        jadx_enabled=jadx_enabled,
    )
    if jadx_enabled:
        assert "jadx_analyze" in instructions
        assert "jadx." in instructions
    else:
        assert "jadx_analyze" not in instructions
        assert "jadx." not in instructions


def test_jadx_tool_and_ghidra_exec_jadx_isolation(transfer: Any, tmp_path: Path) -> None:
    # 1. Disabled: zero jadx tool and zero jadx sandbox symbols.
    reg_disabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(False, tmp_path),
        jadx_plugin=_make_jadx(False),
    )
    handlers_disabled = {t.name: t.handler for t in reg_disabled.enabled_tools()}
    assert "jadx_analyze" not in handlers_disabled

    help_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = help()"))
    assert not any(name.startswith("jadx.") for name in help_disabled["result"])

    dir_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = dir()"))
    assert "jadx" not in dir_disabled["result"]

    with pytest.raises(Exception, match="jadx"):
        asyncio.run(handlers_disabled["ghidra_exec"](code="result = jadx.help()"))

    # 2. Enabled (alongside unidbg): jadx_analyze works and ghidra_exec exposes both jadx.* and emu.*.
    reg_enabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(True, tmp_path),
        jadx_plugin=_make_jadx(True),
    )
    handlers_enabled = {t.name: t.handler for t in reg_enabled.enabled_tools()}
    assert "jadx_analyze" in handlers_enabled
    assert "emulate" in handlers_enabled

    jadx_help = asyncio.run(handlers_enabled["jadx_analyze"](action="help"))
    assert jadx_help["tool"] == "jadx_analyze"
    assert "native_surface" in jadx_help["actions"]
    assert "attack_surface" in jadx_help["actions"]

    sandbox_res = asyncio.run(
        handlers_enabled["ghidra_exec"](
            code=(
                "result = {"
                "'jadx_dir': dir(jadx), "
                "'jadx_help_tool': jadx.help()['tool'], "
                "'has_jadx_doc': any(x.startswith('jadx.') for x in help()), "
                "'has_emu_doc': any(x.startswith('emu.') for x in help())"
                "}"
            )
        )
    )
    assert sandbox_res["ok"] is True
    assert "native_surface" in sandbox_res["result"]["jadx_dir"]
    assert "source" in sandbox_res["result"]["jadx_dir"]
    assert sandbox_res["result"]["jadx_help_tool"] == "jadx_analyze"
    assert sandbox_res["result"]["has_jadx_doc"] is True
    assert sandbox_res["result"]["has_emu_doc"] is True


def test_dashboard_jadx_plugin_card_and_snapshot_states() -> None:
    from types import SimpleNamespace

    class _MockJadxPlugin:
        def __init__(self, stats_payload: dict[str, Any]) -> None:
            self._payload = stats_payload
            self.enabled = bool(stats_payload.get("enabled", False))
            self.config = SimpleNamespace(enabled=self.enabled, token="secret-jadx-tok-999")

        def stats(self) -> dict[str, Any]:
            return dict(self._payload)

    # 1. CONNECTED (all instances healthy)
    connected_plugin = _MockJadxPlugin(
        {
            "enabled": True,
            "instances_total": 2,
            "instances_healthy": 2,
            "instances_busy": 1,
            "loaded_apks": 2,
            "total_calls": 20,
            "failed_calls": 1,
            "avg_latency_ms": 38.4,
            "instance_slots": [
                {
                    "id": "delamain-1",
                    "url": "http://delamain-1:8650",
                    "state": "closed",
                    "loaded_sha256": "aaaa1111bbbb2222cccc3333dddd4444",
                    "package_name": "com.example.alpha",
                    "warmup_status": "done",
                },
                {
                    "id": "delamain-2",
                    "url": "http://delamain-2:8650",
                    "state": "closed",
                    "loaded_sha256": "eeee5555ffff66667777888899990000",
                    "package_name": "com.example.beta",
                    "warmup_status": "indexing",
                },
            ],
        }
    )
    snap_ok = collect_dashboard_snapshot(service=SimpleNamespace(jadx_plugin=connected_plugin))
    jadx_ok = snap_ok["plugins"]["jadx"]
    assert jadx_ok["enabled"] is True
    assert jadx_ok["status"] == "CONNECTED"
    assert jadx_ok["instances_total"] == 2
    assert jadx_ok["instances_healthy"] == 2
    assert jadx_ok["instances_busy"] == 1
    assert len(jadx_ok["instance_slots"]) == 2
    assert len(jadx_ok["loaded_apks"]) == 2
    assert jadx_ok["calls"] == 20
    assert jadx_ok["errors"] == 1
    assert jadx_ok["success_rate"] == 95.0
    assert jadx_ok["avg_latency_ms"] == 38.4
    assert "secret-jadx-tok-999" not in json.dumps(snap_ok)

    # 2. DEGRADED (1 of 2 healthy)
    degraded_plugin = _MockJadxPlugin(
        {
            "enabled": True,
            "instances_total": 2,
            "instances_healthy": 1,
            "instances_busy": 0,
            "loaded_apks": 1,
            "total_calls": 5,
            "failed_calls": 2,
            "avg_latency_ms": 95.0,
            "instance_slots": [
                {"id": "delamain-1", "state": "closed", "package_name": "com.example.alpha"},
                {"id": "delamain-2", "state": "open", "package_name": None},
            ],
        }
    )
    snap_deg = collect_dashboard_snapshot(service=SimpleNamespace(jadx_plugin=degraded_plugin))
    assert snap_deg["plugins"]["jadx"]["status"] == "DEGRADED"
    assert snap_deg["engine"]["status"] == "degraded"

    # 3. DISCONNECTED (0 healthy)
    disconnected_plugin = _MockJadxPlugin(
        {
            "enabled": True,
            "instances_total": 2,
            "instances_healthy": 0,
            "instances_busy": 0,
            "loaded_apks": 0,
            "total_calls": 2,
            "failed_calls": 2,
            "avg_latency_ms": 120.0,
            "instance_slots": [
                {"id": "delamain-1", "state": "open"},
                {"id": "delamain-2", "state": "open"},
            ],
        }
    )
    snap_disc = collect_dashboard_snapshot(service=SimpleNamespace(jadx_plugin=disconnected_plugin))
    assert snap_disc["plugins"]["jadx"]["status"] == "DISCONNECTED"
    assert snap_disc["engine"]["status"] == "degraded"

    # 4. HTML renders 3rd plugin card and adaptive grid
    html = render_dashboard_html()
    assert "repeat(auto-fit, minmax(280px, 1fr))" in html
    assert "Delamain (JADX) Pool" in html
    assert "Loaded APKs" in html
    assert "DEGRADED" in html
    assert "DISCONNECTED" in html

    # 5. OOM / misconfigured slot states and p95_latency_ms
    oom_plugin = _MockJadxPlugin(
        {
            "enabled": True,
            "instances_total": 3,
            "instances_healthy": 1,
            "instances_busy": 1,
            "loaded_apks": 1,
            "total_calls": 10,
            "failed_calls": 3,
            "avg_latency_ms": 42.0,
            "p95_latency_ms": 188.5,
            "instance_slots": [
                {"id": "delamain-1", "state": "busy", "package_name": "com.example.alpha"},
                {"id": "delamain-2", "state": "oom"},
                {"id": "delamain-3", "state": "misconfigured"},
            ],
        }
    )
    snap_oom = collect_dashboard_snapshot(service=SimpleNamespace(jadx_plugin=oom_plugin))
    jadx_oom = snap_oom["plugins"]["jadx"]
    assert jadx_oom["status"] == "DEGRADED"
    assert jadx_oom["p95_latency_ms"] == 188.5
    assert [s["state"] for s in jadx_oom["instance_slots"]] == ["busy", "oom", "misconfigured"]


def test_jadx_wave2_program_id_by_sha_actions_and_jni_bridge(tmp_path: Path) -> None:
    from types import SimpleNamespace
    from ghidra_mcp.files import FileStore
    from ghidra_mcp.tools.jadx_plugin_tools import (
        _dispatch_jadx_action,
        _get_jadx_loop,
        _resolve_file_target,
        build_jadx_sandbox_api,
    )

    store = FileStore(tmp_path / "files")
    apk_id = store.reserve_upload("sample.apk")
    apk_bytes = b"PK\x03\x04fake-apk-content-for-by-sha-test"
    apk_path = store.root / apk_id / "data" / "sample.apk"
    apk_path.parent.mkdir(parents=True, exist_ok=True)
    apk_path.write_bytes(apk_bytes)
    import hashlib
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    (store.root / apk_id / "meta.json").write_text(
        json.dumps(
            {
                "file_id": apk_id,
                "name": "sample.apk",
                "kind": "upload",
                "size_bytes": len(apk_bytes),
                "sha256": apk_sha,
                "created_at": "2026-01-01T00:00:00Z",
                "format": {"kind": "apk"},
            }
        ),
        encoding="utf-8",
    )

    so_id = store.reserve_upload("libnative.so")
    so_bytes = b"\x7fELFfake-so"
    so_path = store.root / so_id / "data" / "libnative.so"
    so_path.parent.mkdir(parents=True, exist_ok=True)
    so_path.write_bytes(so_bytes)
    so_sha = hashlib.sha256(so_bytes).hexdigest()
    (store.root / so_id / "meta.json").write_text(
        json.dumps(
            {
                "file_id": so_id,
                "name": "libnative.so",
                "kind": "extracted",
                "size_bytes": len(so_bytes),
                "sha256": so_sha,
                "created_at": "2026-01-01T00:00:00Z",
                "format": {"kind": "elf"},
                "parent_file_id": apk_id,
                "member": "lib/arm64-v8a/libnative.so",
            }
        ),
        encoding="utf-8",
    )

    class _FakeFunc:
        def __init__(self, name: str, addr: str, comment: str | None = None) -> None:
            self._name = name
            self._addr = addr
            self._comment = comment

        def getName(self) -> str:
            return self._name

        def getEntryPoint(self) -> str:
            return self._addr

        def getComment(self) -> str | None:
            return self._comment

    class _FakeWorkspace:
        def resolve_program_id(self, pid: str) -> str:
            return pid

        def contains(self, pid: str) -> bool:
            return pid == "prog_so_1"

        def source_of(self, pid: str) -> dict[str, Any] | None:
            if pid == "prog_so_1":
                return {"file_id": so_id}
            return None

        def get(self, pid: str) -> Any:
            funcs = [
                _FakeFunc("Java_com_demo_Crypto_encrypt", "0x101000"),
                _FakeFunc(
                    "FUN_00102000",
                    "0x102000",
                    "JNI RegisterNatives: com/demo/Crypto->sign(Ljava/lang/String;)Ljava/lang/String;",
                ),
            ]
            prog = SimpleNamespace(
                getFunctionManager=lambda: SimpleNamespace(getFunctions=lambda _fwd: iter(funcs)),
                getListing=lambda: SimpleNamespace(getComment=lambda _t, _a: None),
            )
            return SimpleNamespace(getCurrentProgram=lambda: prog)

    calls: list[tuple[str, str, dict[str, Any]]] = []
    poll_count = {"n": 0}

    class _StubJadxPlugin:
        def __init__(self) -> None:
            self.config = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files")
            self.enabled = True

        def stats(self) -> dict[str, Any]:
            return {"enabled": True, "instances_total": 1, "instances_healthy": 1}

        async def ensure_loaded(self, mount_path: str, *, sha256: str | None = None, timeout_seconds: float | None = None) -> dict[str, Any]:
            calls.append(("ENSURE", mount_path, {"sha256": sha256}))
            return {"ok": True, "loaded_path": mount_path, "sha256": sha256}

        async def request(
            self,
            method: str,
            endpoint: str,
            *,
            params: Any = None,
            json_body: Any = None,
            sha256: str | None = None,
            instance_id: str | None = None,
            timeout_seconds: float | None = None,
            auto_load_path: str | None = None,
        ) -> dict[str, Any]:
            calls.append(
                (
                    method,
                    endpoint,
                    {"params": params, "json_body": json_body, "sha256": sha256, "auto_load_path": auto_load_path},
                )
            )
            if endpoint == "/submit-code-search":
                return {"ok": True, "ticket": "tkt-1", "status": "running", "instance_id": "delamain-1"}
            if endpoint == "/code-search-status":
                poll_count["n"] += 1
                return {"ok": True, "ticket": "tkt-1", "status": "done", "matches": ["com.demo.Crypto"]}
            if endpoint == "/search-string-literals":
                return {"ok": True, "matches": [{"value": "aes_key"}]}
            if endpoint == "/strings":
                return {"ok": True, "strings": [{"name": "api_host", "value": "https://example.com"}]}
            if endpoint == "/class-source":
                return {"ok": False, "decompile_quality": "failed", "error": "obfuscated"}
            if endpoint == "/smali-of-class":
                return {"ok": True, "smali": ".class public Lcom/demo/Obf;"}
            if endpoint == "/native-surface":
                return {
                    "ok": True,
                    "load_libraries": ["native"],
                    "native_methods": [
                        {"class_name": "com.demo.Crypto", "method_name": "encrypt", "signature": "([B)[B"},
                        {"class_name": "com.demo.Crypto", "method_name": "sign", "signature": "(Ljava/lang/String;)Ljava/lang/String;"},
                        {"class_name": "com.demo.Crypto", "method_name": "secretInit", "signature": "()V"},
                    ],
                }
            if endpoint == "/callers-chain":
                return {"ok": True, "callers": ["com.demo.MainActivity.onCreate"]}
            return {"ok": True, "endpoint": endpoint, "params": params}

    plugin = _StubJadxPlugin()
    ws = _FakeWorkspace()

    # 1. program_id auto-resolves extracted .so -> parent APK + by-sha symlink
    target = _resolve_file_target(plugin=plugin, file_store=store, workspace=ws, program_id="prog_so_1")
    assert target.file_id == apk_id
    assert target.sha256 == apk_sha
    assert target.mount_path == f"/files/by-sha/{apk_sha}.apk"
    assert (store.root / "by-sha" / f"{apk_sha}.apk").is_symlink()

    # 2. Async code search polls /code-search-status and passes auto_load_path
    code_res = asyncio.run(
        _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="search", kind="code", query="encrypt", program_id="prog_so_1")
    )
    assert code_res["status"] == "done"
    assert code_res["matches"] == ["com.demo.Crypto"]
    assert poll_count["n"] >= 1
    assert any(ep == "/submit-code-search" and meta["auto_load_path"] == f"/files/by-sha/{apk_sha}.apk" for _, ep, meta in calls)

    # 3. Strings search merges literals + strings.xml
    str_res = asyncio.run(
        _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="search", kind="strings", query="aes", program_id="prog_so_1")
    )
    assert str_res["matches"][0]["value"] == "aes_key"
    assert str_res["resource_strings"][0]["name"] == "api_host"

    # 4. Source automatic fallback to Smali on decompile failure
    src_res = asyncio.run(
        _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="source", class_name="com.demo.Obf", program_id="prog_so_1")
    )
    assert src_res["fallback_to_smali"] is True
    assert ".class public" in src_res["smali"]

    # 5. jni_bridge fuses Delamain native_surface + Ghidra static export + Unidbg plate comment + next_hint
    bridge = asyncio.run(
        _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="jni_bridge", program_id="prog_so_1")
    )
    assert bridge["summary"]["resolved_count"] == 2
    assert bridge["summary"]["unresolved_count"] == 1
    assert "emulate(action='unpack'" in bridge["next_hint"]
    assert any(b["source"] == "unidbg_apply_unpack_comment" for b in bridge["resolved_bridges"])

    # 6. route allowlist works & blocks non-allowlisted paths
    ok_route = asyncio.run(
        _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="route", args={"route": "/package-tree", "params": {"depth": 2}})
    )
    assert ok_route["endpoint"] == "/package-tree"
    with pytest.raises(Exception, match="白名单"):
        asyncio.run(
            _dispatch_jadx_action(plugin=plugin, file_store=store, workspace=ws, action="route", args={"route": "/load-file"})
        )

    # 7. Sandbox API uses single dedicated background loop and exposes new methods
    api = build_jadx_sandbox_api(plugin, file_store=store, workspace=ws)
    assert _get_jadx_loop() is _get_jadx_loop()
    for method_name in ("ensure", "info", "call_graph", "batch_source", "batch_methods", "resources", "jni_bridge", "route"):
        assert method_name in api
    ensured = api["ensure"](program_id="prog_so_1")
    assert ensured["loaded_path"] == f"/files/by-sha/{apk_sha}.apk"


def test_feedback_rows_40_41_42_46_and_prompts_jadx_enabled(transfer: Any) -> None:
    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.facade import build_facade_registry

    recorded: list[tuple[str, dict[str, Any]]] = []

    class _DummyRunner:
        def __init__(self) -> None:
            self._locks = None

        async def run_async(self, name: str, kwargs: dict[str, Any], **_extra: Any) -> dict[str, Any]:
            recorded.append((name, dict(kwargs)))
            return {"ok": True, "tool": name, "kwargs": dict(kwargs)}

        def run_sync(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
            recorded.append((name, dict(kwargs)))
            return {"ok": True, "tool": name, "kwargs": dict(kwargs)}

    _desc = "输入输出与副作用：测试桩。\n何时使用：单元测试。"
    internal = ToolRegistry(enabled_groups=(), max_default_tools=None)
    internal.register(
        ToolDefinition("decompile_function", _desc, lambda program_id, address, max_chars=24000, force=False: {})
    )
    internal.register(
        ToolDefinition("call_graph", _desc, lambda program_id, address, limit=100: {})
    )
    internal.register(
        ToolDefinition("comment_set", _desc, lambda program_id, address, kind, text: {})
    )
    internal.register(
        ToolDefinition("disassemble_range", _desc, lambda program_id, address, length=64, max_instructions=64: {})
    )

    public = build_facade_registry(internal, _DummyRunner(), jadx_plugin=_make_jadx(True))
    handlers = {t.name: t.handler for t in public.enabled_tools()}

    # Row 40: decompile accepts entry_point alias
    dec = asyncio.run(handlers["decompile"](program_id="p1", entry_point="0x401000"))
    assert dec["kwargs"]["address"] == "0x401000"

    # Row 41: xrefs accepts callers & callees aliases
    xr1 = asyncio.run(handlers["xrefs"](program_id="p1", kind="callers", target="0x401000"))
    xr2 = asyncio.run(handlers["xrefs"](program_id="p1", kind="callees", target="0x401000"))
    assert xr1["tool"] == "call_graph" and xr1["kwargs"]["address"] == "0x401000"
    assert xr2["tool"] == "call_graph" and xr2["kwargs"]["address"] == "0x401000"

    # Row 42: ghidra.disassemble works & currentProgram gives clear hint
    dis = asyncio.run(handlers["ghidra_exec"](code="result = ghidra.disassemble('p1', '0x401000', length=32)"))
    assert dis["ok"] is True
    assert dis["result"]["tool"] == "disassemble_range"
    assert dis["result"]["kwargs"]["length"] == 32
    with pytest.raises(Exception, match="currentProgram"):
        asyncio.run(handlers["ghidra_exec"](code="result = currentProgram.getName()"))

    # Row 46: edit(action='comment_set') accepts args.comment and defaults kind='plate'
    ed = asyncio.run(handlers["edit"](program_id="p1", action="comment_set", args={"address": "0x401000", "comment": "hello"}))
    assert ed["kwargs"]["text"] == "hello"
    assert ed["kwargs"]["kind"] == "plate"
    ed_help = asyncio.run(handlers["edit"](program_id="p1", action="help"))
    assert "args_hint" in ed_help["details"]["comment_set"]

    # Prompts wire jadx_enabled=True and register android_jni_audit
    app = create_mcp_app(
        public,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        jadx_enabled=True,
    )
    prompt_names = [p.name for p in asyncio.run(app.list_prompts())]
    assert "android_jni_audit" in prompt_names


def test_jadx_audit_p0_p1_protocol_jni_bridge_http300_and_by_sha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import os
    from types import SimpleNamespace
    from ghidra_mcp.files import FileStore
    from ghidra_mcp.tools import android as android_mod
    from ghidra_mcp.tools.jadx_plugin_tools import (
        _dispatch_jadx_action,
        _resolve_file_target,
        build_jadx_sandbox_api,
    )
    from ghidra_mcp.tools.navigation import ToolInputError

    store = FileStore(tmp_path / "files")
    apk_bytes = b"PK\x03\x04audit-test-apk"
    stored_apk = store.add_export("audit.apk", lambda s: s.write(apk_bytes))
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()

    recorded: list[tuple[str, str, dict[str, Any]]] = []
    status_polls: dict[str, int] = {}

    class _AuditStubPlugin:
        def __init__(self) -> None:
            self.config = JadxPluginConfig(
                enabled=True, urls=("http://delamain-1:8650",), files_mount="/files"
            )
            self.enabled = True
            self.native_surface_fail = False

        def stats(self) -> dict[str, Any]:
            return {"enabled": True, "instances_total": 1, "instances_healthy": 1}

        async def request(
            self,
            method: str,
            endpoint: str,
            *,
            params: Any = None,
            json_body: Any = None,
            sha256: str | None = None,
            instance_id: str | None = None,
            timeout_seconds: float | None = None,
            auto_load_path: str | None = None,
        ) -> dict[str, Any]:
            recorded.append(
                (method, endpoint, {"params": params, "json_body": json_body, "sha256": sha256})
            )
            if endpoint == "/submit-code-search":
                term = (params or {}).get("search_term")
                if term == "cache_hit":
                    return {"ok": True, "ticket": "tkt-cache", "status": "done", "instance_id": "delamain-1"}
                return {"ok": True, "ticket": "tkt-live", "status": "running", "instance_id": "delamain-1"}
            if endpoint == "/code-search-status":
                tkt = (params or {}).get("ticket", "")
                status_polls[tkt] = status_polls.get(tkt, 0) + 1
                if status_polls[tkt] > 1:
                    return {"ok": False, "http_status": 404, "error": "one-time ticket consumed"}
                # Delamain omits status on class-list response!
                return {"ok": True, "type": "class-list", "classes": ["com.audit.Target"]}
            if endpoint == "/method-source":
                return {
                    "ok": False,
                    "http_status": 300,
                    "status": "ambiguous_overload",
                    "available_descriptors": ["(I)V", "(Ljava/lang/String;)V"],
                }
            if endpoint == "/smali-of-method":
                raise AssertionError("Smali fallback must NOT run on HTTP 300 ambiguous_overload")
            if endpoint == "/native-surface":
                if self.native_surface_fail:
                    return {"ok": False, "http_status": 503, "error": "delamain warming up"}
                return {
                    "ok": True,
                    "loaded_libraries": ["sec_core"],
                    "native_methods": [
                        {
                            "class_name": "com.audit.Native",
                            "method_name": "foo",
                            "signature": "(I)V",
                            "jni_short_name": "Java_com_audit_Native_foo",
                            "jni_long_name": "Java_com_audit_Native_foo__I",
                        },
                        {
                            "class_name": "com.audit.Native",
                            "method_name": "foo",
                            "signature": "(Ljava/lang/String;)V",
                            "jni_short_name": "Java_com_audit_Native_foo",
                            "jni_long_name": "Java_com_audit_Native_foo__Ljava_lang_String_2",
                        },
                        {
                            "class_name": "com.audit.Native",
                            "method_name": "dynBar",
                            "signature": "([B)[B",
                        },
                    ],
                }
            if endpoint == "/callers-chain":
                return {"ok": True, "layers": [[{"class": "com.audit.Entry", "method": "run"}]]}
            return {"ok": True, "endpoint": endpoint, "params": params}

    plugin = _AuditStubPlugin()

    # P0-1a: code search uses query params (not json_body), puts offset/count on poll, stops on class-list
    r_live = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="search",
            kind="code",
            query="secret",
            package="com.audit",
            offset=10,
            count=25,
            file_id=stored_apk.file_id,
        )
    )
    assert r_live["classes"] == ["com.audit.Target"]
    assert status_polls["tkt-live"] == 1
    submit_call = next(m for meth, ep, m in recorded if ep == "/submit-code-search")
    assert submit_call["json_body"] is None
    assert submit_call["params"]["search_term"] == "secret"
    assert submit_call["params"]["search_in"] == "code"
    assert submit_call["params"]["package"] == "com.audit"
    assert "offset" not in submit_call["params"]
    assert "count" not in submit_call["params"]
    poll_call = next(m for meth, ep, m in recorded if ep == "/code-search-status")
    assert poll_call["params"] == {"ticket": "tkt-live", "offset": 10, "count": 25}

    # P0-1b: cache hit (status=="done" on submit) still fetches /code-search-status once
    r_cache = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="search",
            kind="code",
            query="cache_hit",
            file_id=stored_apk.file_id,
        )
    )
    assert r_cache["classes"] == ["com.audit.Target"]
    assert status_polls["tkt-cache"] == 1

    # P0-2: 5 exact REST parameter fixes
    r_batch = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="batch",
            kind="classes",
            args={"classes": ["com.a.A", "com.a.B"]},
        )
    )
    assert r_batch["params"]["class_names"] == "com.a.A,com.a.B"
    assert "classes" not in r_batch["params"]

    sb = build_jadx_sandbox_api(plugin, file_store=store)
    r_sb_batch = sb["batch_source"](["com.a.C"])
    assert r_sb_batch["params"]["class_names"] == "com.a.C"

    r_xml = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="resources",
            kind="xml",
            args={"resource": "res/xml/network_security_config.xml"},
        )
    )
    assert r_xml["params"]["file_name"] == "res/xml/network_security_config.xml"
    assert "resource" not in r_xml["params"]

    r_str_get = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="resources",
            kind="strings",
            mode="get",
            args={"name": "app_name"},
        )
    )
    assert r_str_get["params"]["key"] == "app_name"
    assert "name" not in r_str_get["params"]

    r_cg_exp = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="call_graph",
            kind="export",
            class_name="com.audit.Native",
            method_name="foo",
            args={"max_depth": 3},
        )
    )
    assert r_cg_exp["params"]["class"] == "com.audit.Native"
    assert r_cg_exp["params"]["method"] == "foo"
    assert r_cg_exp["params"]["depth"] == 3
    assert "class_name" not in r_cg_exp["params"]
    assert "method_name" not in r_cg_exp["params"]
    assert "max_depth" not in r_cg_exp["params"]

    asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="call_graph",
            kind="callers_chain",
            class_name="com.audit.Native",
            args={"max_depth": 5},
        )
    )
    cg_chain_params = recorded[-1][2]["params"]
    assert cg_chain_params["depth"] == 5
    assert "max_depth" not in cg_chain_params

    # P1: source HTTP 300 preserves available_descriptors without Smali fallback
    r_300 = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            action="source",
            class_name="com.audit.Native",
            method_name="foo",
        )
    )
    assert r_300["status"] == "ambiguous_overload"
    assert r_300["available_descriptors"] == ["(I)V", "(Ljava/lang/String;)V"]
    assert "fallback_to_smali" not in r_300

    # P1: by-sha mismatch rejection & symlink verification/atomic replace
    with pytest.raises(ToolInputError, match="sha256"):
        _resolve_file_target(
            plugin=plugin,
            file_store=store,
            file_id=stored_apk.file_id,
            sha256="0" * 64,
        )

    by_sha_dir = store.root / "by-sha"
    by_sha_dir.mkdir(parents=True, exist_ok=True)
    alias_path = by_sha_dir / f"{apk_sha}.apk"
    other_file = store.add_export("other.apk", lambda s: s.write(b"PK\x03\x04other"))
    alias_path.unlink(missing_ok=True)
    os.symlink(f"../{other_file.file_id}/data/other.apk", alias_path)
    resolved_target = _resolve_file_target(
        plugin=plugin,
        file_store=store,
        file_id=stored_apk.file_id,
    )
    assert resolved_target.mount_path == f"/files/by-sha/{apk_sha}.apk"
    assert os.readlink(alias_path) == f"../{stored_apk.file_id}/data/{stored_apk.name}"

    # P1: jni_bridge reads static_exports + registered_tables, matches jni_long_name first,
    # reads loaded_libraries + layers, sends depth, and propagates /native-surface ok=False
    monkeypatch.setattr(android_mod, "_run_scan_jni", lambda *_a, **_kw: object())
    monkeypatch.setattr(
        android_mod,
        "_natives_report",
        lambda *_a, **_kw: {
            "static_exports": [
                {
                    "symbol": "Java_com_audit_Native_foo__I",
                    "address": "0x200100",
                    "function": "Java_com_audit_Native_foo__I",
                    "java_class": "com.audit.Native",
                    "method": "foo",
                },
                {
                    "symbol": "Java_com_audit_Native_foo__Ljava_lang_String_2",
                    "address": "0x200200",
                    "function": "Java_com_audit_Native_foo__Ljava_lang_String_2",
                    "java_class": "com.audit.Native",
                    "method": "foo",
                },
            ],
            "registered_tables": [
                {
                    "table_address": "0x300000",
                    "methods": [
                        {
                            "name": "dynBar",
                            "signature": "([B)[B",
                            "implementation": "0x200300",
                            "function": "sub_200300",
                        }
                    ],
                }
            ],
        },
    )

    class _FakeWs:
        def resolve_program_id(self, pid: str) -> str:
            return pid

        def contains(self, pid: str) -> bool:
            return True

        def source_of(self, pid: str) -> dict[str, Any]:
            return {"file_id": stored_apk.file_id}

        def get(self, pid: str) -> Any:
            prog = SimpleNamespace(
                getFunctionManager=lambda: SimpleNamespace(getFunctions=lambda _f: iter(())),
                getListing=lambda: SimpleNamespace(getComment=lambda _t, _a: None),
            )
            return SimpleNamespace(getCurrentProgram=lambda: prog)

    bridge = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            workspace=_FakeWs(),
            action="jni_bridge",
            program_id="p_audit",
        )
    )
    assert bridge["ok"] is True
    assert bridge["loaded_libraries"] == ["sec_core"]
    assert bridge["summary"]["resolved_count"] == 3
    addrs_by_sig = {b["signature"]: b["native_address"] for b in bridge["resolved_bridges"]}
    assert addrs_by_sig["(I)V"] == "0x200100"
    assert addrs_by_sig["(Ljava/lang/String;)V"] == "0x200200"
    assert addrs_by_sig["([B)[B"] == "0x200300"
    assert bridge["resolved_bridges"][0]["java_callers"] == [[{"class": "com.audit.Entry", "method": "run"}]]
    chain_calls = [m["params"] for _, ep, m in recorded if ep == "/callers-chain" and "max_nodes" in (m["params"] or {})]
    assert chain_calls and chain_calls[-1]["depth"] == 4 and "max_depth" not in chain_calls[-1]

    plugin.native_surface_fail = True
    failed_bridge = asyncio.run(
        _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            workspace=_FakeWs(),
            action="jni_bridge",
            program_id="p_audit",
        )
    )
    assert failed_bridge["ok"] is False
    assert failed_bridge["http_status"] == 503


def test_disassemble_range_read_lock_and_rb141_rows_49_54_56(tmp_path: Path) -> None:
    from ghidra_mcp.facade import build_facade_registry
    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.server import _PARALLEL_READ_TOOLS, _uses_read_lock
    from ghidra_mcp.tools.navigation import ToolInputError, register_navigation_tools

    # P1: disassemble_range has readOnlyHint=True and uses shared read lock
    nav_reg = ToolRegistry(enabled_groups=(), max_default_tools=None)
    register_navigation_tools(nav_reg, workspace=object())  # type: ignore[arg-type]
    dr_tool = nav_reg.get("disassemble_range")
    assert dr_tool is not None
    assert dr_tool.annotations is not None and dr_tool.annotations.readOnlyHint is True
    assert "disassemble_range" in _PARALLEL_READ_TOOLS
    assert _uses_read_lock(dr_tool) is True

    # RB141 rows 49, 54, 56
    recorded: list[tuple[str, dict[str, Any]]] = []

    class _Runner:
        def __init__(self) -> None:
            self._locks = None

        async def run_async(self, name: str, kwargs: dict[str, Any], **_extra: Any) -> dict[str, Any]:
            recorded.append((name, dict(kwargs)))
            if name == "decompile_function" and kwargs.get("address") == "0xdead":
                raise ToolInputError("地址未包含在函数中：0xdead")
            return {"ok": True, "tool": name, "kwargs": dict(kwargs)}

        def run_sync(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
            recorded.append((name, dict(kwargs)))
            return {"ok": True, "tool": name, "kwargs": dict(kwargs)}

    _desc = "输入输出与副作用：测试桩。\n何时使用：单元测试。"
    internal = ToolRegistry(enabled_groups=(), max_default_tools=None)
    internal.register(
        ToolDefinition("decompile_function", _desc, lambda program_id, address, max_chars=24000, force=False: {})
    )
    internal.register(
        ToolDefinition("references_list", _desc, lambda program_id, address, limit=50: {})
    )
    internal.register(
        ToolDefinition("unidbg_emulate", _desc, lambda action, args=None, **kw: {})
    )

    public = build_facade_registry(
        internal,
        _Runner(),
        unidbg_plugin=_make_unidbg(True, tmp_path),
        enabled_groups=("unidbg",),
    )
    handlers = {t.name: t.handler for t in public.enabled_tools()}

    # Row 56: xrefs(kind="help") works without program_id; kind="refs" aliases "references"
    xr_help = asyncio.run(handlers["xrefs"](kind="help"))
    assert xr_help["tool"] == "xrefs"
    assert "references" in xr_help["supported"]

    xr_refs = asyncio.run(handlers["xrefs"](program_id="p1", kind="refs", target="0x401000"))
    assert xr_refs["tool"] == "references_list"
    assert xr_refs["kwargs"]["address"] == "0x401000"

    with pytest.raises(ToolInputError, match="program_id"):
        asyncio.run(handlers["xrefs"](kind="refs", target="0x401000"))

    # Row 54: decompile(force=True) on unassigned address gives actionable hint
    with pytest.raises(ToolInputError) as exc_info:
        asyncio.run(handlers["decompile"](program_id="p1", address="0xdead", force=True))
    msg = str(exc_info.value)
    assert "function_create" in msg
    assert "ghidra.disassemble" in msg

    # Row 49: emulate accepts top-level dump_address/dump_size/read_memory/capture_dirty
    emu_res = asyncio.run(
        handlers["emulate"](
            action="dump",
            target="/files/a.so",
            dump_address="0x1000",
            dump_size=256,
            read_memory=[{"address": "0x2000", "size": 16}],
            capture_dirty=True,
        )
    )
    passed_args = emu_res["kwargs"]["args"]
    assert passed_args["dump_address"] == "0x1000"
    assert passed_args["dump_size"] == 256
    assert passed_args["read_memory"] == [{"address": "0x2000", "size": 16}]
    assert passed_args["capture_dirty"] is True

    # RB142 Row 58: emulate accepts top-level br_offsets/br_regs/max_hits_per_site/setup_calls
    emu_indirect = asyncio.run(
        handlers["emulate"](
            action="resolve_indirect",
            target="/files/a.so",
            entry="0x1234",
            br_offsets=["0x1400", "0x1500"],
            br_regs=["x14", "x8"],
            max_hits_per_site=16,
            setup_calls=[{"entry": "0x1000", "call_args": [1, 2]}],
        )
    )
    ind_args = emu_indirect["kwargs"]["args"]
    assert ind_args["br_offsets"] == ["0x1400", "0x1500"]
    assert ind_args["br_regs"] == ["x14", "x8"]
    assert ind_args["max_hits_per_site"] == 16
    assert ind_args["setup_calls"] == [{"entry": "0x1000", "call_args": [1, 2]}]

    # Explicit args keys take precedence over top-level defaults
    emu_override = asyncio.run(
        handlers["emulate"](
            action="resolve_indirect",
            target="/files/a.so",
            br_offsets=["0x9999"],
            args={"br_offsets": ["0x1400"]},
        )
    )
    assert emu_override["kwargs"]["args"]["br_offsets"] == ["0x1400"]


@pytest.mark.parametrize(
    (
        "triage_enabled",
        "unidbg_enabled",
        "jadx_enabled",
        "symexec_enabled",
        "expected_count",
        "expected_internal",
        "expected_extras",
    ),
    [
        (False, False, False, False, 9, 85, []),
        (False, False, False, True, 10, 86, ["sym_analyze"]),
        (True, True, True, True, 13, 88, ["emulate", "jadx_analyze", "sym_analyze", "triage"]),
    ],
)
def test_strict_conditional_symexec_plugin_exposure(
    transfer: Any,
    tmp_path: Path,
    triage_enabled: bool,
    unidbg_enabled: bool,
    jadx_enabled: bool,
    symexec_enabled: bool,
    expected_count: int,
    expected_internal: int,
    expected_extras: list[str],
) -> None:
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(triage_enabled),
        unidbg_plugin=_make_unidbg(unidbg_enabled, tmp_path),
        jadx_plugin=_make_jadx(jadx_enabled),
        symexec_plugin=_make_symexec(symexec_enabled, tmp_path),
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert len(enabled_names) == expected_count
    assert enabled_names[:9] == _BASE_NINE_TOOLS
    assert sorted(enabled_names[9:]) == sorted(expected_extras)

    internal_tools = registry.internal_registry.all_tools()
    assert len(internal_tools) == expected_internal
    if symexec_enabled:
        assert registry.internal_registry.get("sym_analyze") is not None
    else:
        assert registry.internal_registry.get("sym_analyze") is None

    ghidra_exec_tool = registry.get("ghidra_exec")
    assert ghidra_exec_tool is not None
    if symexec_enabled:
        assert "sym（" in ghidra_exec_tool.description
    else:
        assert "sym（" not in ghidra_exec_tool.description

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
        jadx_enabled=jadx_enabled,
        symexec_enabled=symexec_enabled,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert len(mcp_tools) == expected_count
    assert mcp_tools == enabled_names
    if not symexec_enabled:
        assert "sym_analyze" not in mcp_tools

    instructions = build_server_instructions(
        triage_enabled=triage_enabled,
        unidbg_enabled=unidbg_enabled,
        jadx_enabled=jadx_enabled,
        symexec_enabled=symexec_enabled,
    )
    if symexec_enabled:
        assert "sym_analyze" in instructions
        assert "sym." in instructions
    else:
        assert "sym_analyze" not in instructions
        assert "sym." not in instructions

    prompt_res = asyncio.run(app.get_prompt("deobfuscate_and_analyze", {"program_id": "p1"}))
    prompt_text = "\n".join(str(m.content.text) for m in prompt_res.messages)
    if symexec_enabled:
        assert "sym_analyze" in prompt_text
        assert "sym." in prompt_text
    else:
        assert "sym_analyze" not in prompt_text
        assert "sym." not in prompt_text


def test_symexec_tool_and_ghidra_exec_sym_isolation_and_coexistence(
    transfer: Any, tmp_path: Path
) -> None:
    # 1. Disabled: zero sym_analyze tool and zero sym.* sandbox symbols.
    reg_disabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(False, tmp_path),
        jadx_plugin=_make_jadx(False),
        symexec_plugin=_make_symexec(False, tmp_path),
    )
    handlers_disabled = {t.name: t.handler for t in reg_disabled.enabled_tools()}
    assert "sym_analyze" not in handlers_disabled

    help_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = help()"))
    assert not any(name.startswith("sym.") for name in help_disabled["result"])

    dir_disabled = asyncio.run(handlers_disabled["ghidra_exec"](code="result = dir()"))
    assert "sym" not in dir_disabled["result"]

    with pytest.raises(Exception, match="sym"):
        asyncio.run(handlers_disabled["ghidra_exec"](code="result = sym.status()"))

    # 2. Enabled alongside unidbg & jadx: sym_analyze works and ghidra_exec exposes sym.*, emu.*, jadx.*.
    reg_enabled = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(True, tmp_path),
        jadx_plugin=_make_jadx(True),
        symexec_plugin=_make_symexec(True, tmp_path),
    )
    handlers_enabled = {t.name: t.handler for t in reg_enabled.enabled_tools()}
    assert "sym_analyze" in handlers_enabled
    assert "emulate" in handlers_enabled
    assert "jadx_analyze" in handlers_enabled

    sym_help = asyncio.run(handlers_enabled["sym_analyze"](action="help"))
    assert sym_help.get("tool") == "sym_analyze" or "actions" in sym_help

    sandbox_res = asyncio.run(
        handlers_enabled["ghidra_exec"](
            code=(
                "result = {"
                "'sym_dir': dir(sym), "
                "'has_sym_doc': any(x.startswith('sym.') for x in help()), "
                "'has_emu_doc': any(x.startswith('emu.') for x in help()), "
                "'has_jadx_doc': any(x.startswith('jadx.') for x in help())"
                "}"
            )
        )
    )
    assert sandbox_res["ok"] is True
    assert "simplify_mba" in sandbox_res["result"]["sym_dir"]
    assert "prove_opaque" in sandbox_res["result"]["sym_dir"]
    assert "solve_indirect" in sandbox_res["result"]["sym_dir"]
    assert sandbox_res["result"]["has_sym_doc"] is True
    assert sandbox_res["result"]["has_emu_doc"] is True
    assert sandbox_res["result"]["has_jadx_doc"] is True


def test_dashboard_symexec_plugin_card_and_snapshot_states() -> None:
    from types import SimpleNamespace

    class _MockSymExecPlugin:
        def __init__(self, stats_payload: dict[str, Any]) -> None:
            self._payload = stats_payload
            self.enabled = bool(stats_payload.get("enabled", False))
            self.config = SimpleNamespace(enabled=self.enabled)

        def stats(self) -> dict[str, Any]:
            return dict(self._payload)

    # 0. DISABLED
    snap_dis = collect_dashboard_snapshot(service=SimpleNamespace(symexec_plugin=None))
    assert snap_dis["plugins"]["symexec"]["enabled"] is False
    assert snap_dis["plugins"]["symexec"]["status"] == "DISABLED"

    # 1. CONNECTED
    connected_plugin = _MockSymExecPlugin(
        {
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 2,
            "workers_busy": 1,
            "total_jobs": 20,
            "failed_jobs": 1,
            "avg_latency_ms": 45.2,
            "p95_latency_ms": 140.5,
            "worker_slots": [
                {"id": "worker-1", "state": "busy"},
                {"id": "worker-2", "state": "idle"},
            ],
        }
    )
    snap_ok = collect_dashboard_snapshot(service=SimpleNamespace(symexec_plugin=connected_plugin))
    sym_ok = snap_ok["plugins"]["symexec"]
    assert sym_ok["enabled"] is True
    assert sym_ok["status"] == "CONNECTED"
    assert sym_ok["workers_total"] == 2
    assert sym_ok["workers_healthy"] == 2
    assert sym_ok["workers_busy"] == 1
    assert len(sym_ok["worker_slots"]) == 2
    assert sym_ok["calls"] == 20
    assert sym_ok["errors"] == 1
    assert sym_ok["success_rate"] == 95.0
    assert sym_ok["avg_latency_ms"] == 45.2
    assert sym_ok["p95_latency_ms"] == 140.5

    # 2. DEGRADED (1 of 2 healthy)
    degraded_plugin = _MockSymExecPlugin(
        {
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 1,
            "workers_busy": 0,
            "total_jobs": 5,
            "failed_jobs": 2,
            "avg_latency_ms": 80.0,
            "worker_slots": [
                {"id": "worker-1", "state": "idle"},
                {"id": "worker-2", "state": "down"},
            ],
        }
    )
    snap_deg = collect_dashboard_snapshot(service=SimpleNamespace(symexec_plugin=degraded_plugin))
    assert snap_deg["plugins"]["symexec"]["status"] == "DEGRADED"
    assert snap_deg["engine"]["status"] == "degraded"

    # 3. DISCONNECTED (0 healthy)
    disconnected_plugin = _MockSymExecPlugin(
        {
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 0,
            "workers_busy": 0,
            "total_jobs": 2,
            "failed_jobs": 2,
            "avg_latency_ms": 110.0,
            "worker_slots": [
                {"id": "worker-1", "state": "down"},
                {"id": "worker-2", "state": "down"},
            ],
        }
    )
    snap_disc = collect_dashboard_snapshot(service=SimpleNamespace(symexec_plugin=disconnected_plugin))
    assert snap_disc["plugins"]["symexec"]["status"] == "DISCONNECTED"
    assert snap_disc["engine"]["status"] == "degraded"

    # 4. HTML renders 4th plugin card
    html = render_dashboard_html()
    assert "SymExec (Z3+Capstone) Pool" in html
    assert "/4 enabled" in html


