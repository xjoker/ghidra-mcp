"""Tests for opt61 WebUI dashboard plugin task visibility, redaction, and tabbed feed."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from ghidra_mcp.dashboard import collect_dashboard_snapshot, render_dashboard_html


class _FakeActivityTracker:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.calls: list[int | None] = []

    def snapshot(self, *, limit_recent: int = 50) -> dict[str, Any]:
        self.calls.append(limit_recent)
        return dict(self._payload)


class _BrokenActivityTracker:
    def snapshot(self, *, limit_recent: int = 50) -> dict[str, Any]:
        raise RuntimeError("tracker unavailable")


class _MockTriage:
    def __init__(self, enabled: bool = True, api_key: str = "sk-triage-secret-key-42") -> None:
        self.enabled = enabled
        self.config = SimpleNamespace(api_key=api_key, model="qwen3-32b")

    def status_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "model": "qwen3-32b" if self.enabled else None,
            "circuit_breaker": {"state": "closed", "consecutive_failures": 0},
        }


class _MockUnidbg:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "workers": [
                {"id": "w1", "state": "busy"},
                {"id": "w2", "state": "idle"},
            ],
            "workers_total": 2,
            "workers_healthy": 2,
            "workers_busy": 1,
        }


class _MockSymExec:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "workers_total": 2,
            "workers_healthy": 2,
            "workers_busy": 1,
            "worker_slots": [
                {"id": "s1", "state": "busy"},
                {"id": "s2", "state": "idle"},
            ],
        }


class _MockJadx:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self.config = SimpleNamespace(enabled=enabled, token="jadx-secret-tok-777")

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "instances_total": 2,
            "instances_healthy": 2,
            "instances_busy": 1,
            "instance_slots": [
                {"id": "delamain-1", "state": "busy", "package_name": "com.demo.app"},
                {"id": "delamain-2", "state": "idle", "package_name": None},
            ],
        }


class _MockDotNet:
    def __init__(
        self,
        enabled: bool = True,
        assembly_names: list[str] | None = None,
    ) -> None:
        self.enabled = enabled
        self.config = SimpleNamespace(enabled=enabled, token="dotnet-secret-tok-888")
        self._assembly_names = assembly_names

    def status_summary(self) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "enabled": self.enabled,
            "status": "CONNECTED" if self.enabled else "DISABLED",
            "instances_total": 2,
            "instances_healthy": 2,
            "instances_busy": 1,
            "loaded_assemblies": 2,
            "calls": 10,
            "errors": 0,
            "busy_retries": 0,
            "failovers": 0,
            "avg_latency_ms": 22.4,
            "instance_slots": [
                {
                    "instance_id": "dotnet-1",
                    "status": "BUSY",
                    "heap_mb": 2.2399,
                    "max_heap_mb": 2457.6001,
                },
                {
                    "instance_id": "dotnet-2",
                    "status": "ONLINE",
                    "heap_mb": 14.04,
                    "max_heap_mb": 2457.58,
                },
            ],
        }
        if self._assembly_names is not None:
            summary["loaded_assembly_names"] = list(self._assembly_names)
        return summary


def test_collect_snapshot_plugin_tasks_enrichment_and_dotnet_formatting() -> None:
    tracker = _FakeActivityTracker(
        {
            "active": [
                {
                    "task_id": "t-u1",
                    "plugin": "unidbg",
                    "worker": "w1",
                    "action": "trace",
                    "target": "libfoo.so@0x1234",
                    "client_name": "claude-code",
                    "started_at": "2026-12-13T05:45:00Z",
                    "elapsed_ms": 2410.556,
                },
                {
                    "task_id": "t-s1",
                    "plugin": "symexec",
                    "worker": "s1",
                    "action": "simplify_mba",
                    "target": "0x401000 (18 insns)",
                    "client_name": "agent-a",
                    "started_at": "2026-12-13T05:45:01Z",
                    "elapsed_ms": 380.2,
                },
                {
                    "task_id": "t-j1",
                    "plugin": "jadx",
                    "worker": "delamain-1",
                    "action": "search",
                    "target": "com.demo.Crypto",
                    "client_name": "agent-a",
                    "started_at": "2026-12-13T05:45:02Z",
                    "elapsed_ms": 150.0,
                },
                {
                    "task_id": "t-d1",
                    "plugin": "dotnet",
                    "worker": "dotnet-1",
                    "action": "decompile",
                    "target": "Payload.dll::Decrypt",
                    "client_name": "agent-b",
                    "started_at": "2026-12-13T05:45:03Z",
                    "elapsed_ms": 95.4,
                },
                {
                    "task_id": "t-tr1",
                    "plugin": "triage",
                    "worker": "qwen3-32b",
                    "action": "decisions_evaluate",
                    "target": "libfoo.so",
                    "client_name": "agent-b",
                    "started_at": "2026-12-13T05:45:04Z",
                    "elapsed_ms": 1200.0,
                },
            ],
            "recent": [
                {
                    "task_id": "r-u1",
                    "plugin": "unidbg",
                    "worker": "w2",
                    "action": "call",
                    "target": "libfoo.so@0x2000",
                    "client_name": "claude-code",
                    "status": "ok",
                    "summary": "ret=0x1 · 420 insns",
                    "error": "",
                    "duration_ms": 145.67,
                    "finished_at": "2026-12-13T05:44:50Z",
                },
                {
                    "task_id": "r-u2",
                    "plugin": "unidbg",
                    "worker": "w1",
                    "action": "unpack",
                    "target": "libbar.so",
                    "client_name": "claude-code",
                    "status": "JNI_FAULT",
                    "summary": "",
                    "error": "missing JNI env method",
                    "duration_ms": 820.1,
                    "finished_at": "2026-12-13T05:44:40Z",
                },
            ],
            "active_count": 5,
            "recent_count": 2,
        }
    )

    service = SimpleNamespace(
        triage_plugin=_MockTriage(enabled=True),
        unidbg_plugin=_MockUnidbg(enabled=True),
        symexec_plugin=_MockSymExec(enabled=True),
        jadx_plugin=_MockJadx(enabled=True),
        dotnet_plugin=_MockDotNet(
            enabled=True,
            assembly_names=["Payload.dll", "CoreLib.dll"],
        ),
    )

    snap = collect_dashboard_snapshot(service=service, plugin_activity=tracker)
    assert tracker.calls == [50]

    # Top-level plugin_tasks contract
    pt = snap["plugin_tasks"]
    assert pt["active_count"] == 5
    assert pt["recent_count"] == 2
    assert len(pt["active"]) == 5
    assert len(pt["recent"]) == 2
    assert pt["active"][0]["elapsed_ms"] == 2410.56
    assert pt["recent"][0]["status"] == "ok"
    assert pt["recent"][1]["status"] == "JNI_FAULT"

    # Active plugin tasks mark engine as busy when not degraded
    assert snap["engine"]["status"] == "busy"

    # Per-plugin active_tasks and slot current_task enrichment
    plugins = snap["plugins"]
    assert len(plugins["triage"]["active_tasks"]) == 1
    assert plugins["triage"]["active_tasks"][0]["action"] == "decisions_evaluate"

    assert len(plugins["unidbg"]["active_tasks"]) == 1
    u_slots = {s["id"]: s for s in plugins["unidbg"]["worker_slots"]}
    assert u_slots["w1"]["current_task"]["action"] == "trace"
    assert u_slots["w1"]["current_task"]["target"] == "libfoo.so@0x1234"
    assert u_slots["w2"]["current_task"] is None

    s_slots = {s["id"]: s for s in plugins["symexec"]["worker_slots"]}
    assert s_slots["s1"]["current_task"]["action"] == "simplify_mba"
    assert s_slots["s2"]["current_task"] is None

    j_slots = {s["id"]: s for s in plugins["jadx"]["instance_slots"]}
    assert j_slots["delamain-1"]["current_task"]["action"] == "search"
    assert j_slots["delamain-2"]["current_task"] is None

    d_slots = {s["instance_id"]: s for s in plugins["dotnet"]["instance_slots"]}
    assert d_slots["dotnet-1"]["current_task"]["action"] == "decompile"
    assert d_slots["dotnet-2"]["current_task"] is None

    # DotNet loaded_assembly_names preserved & heap MB rounded cleanly
    assert plugins["dotnet"]["loaded_assembly_names"] == ["Payload.dll", "CoreLib.dll"]
    assert d_slots["dotnet-1"]["heap_mb"] == 2.2
    assert d_slots["dotnet-1"]["max_heap_mb"] == 2457.6
    assert d_slots["dotnet-2"]["heap_mb"] == 14.0
    assert d_slots["dotnet-2"]["max_heap_mb"] == 2457.6

    # Fully JSON serializable
    json.dumps(snap)


def test_collect_snapshot_filters_disabled_plugins_and_supports_test_mode() -> None:
    payload = {
        "active": [
            {
                "task_id": "a1",
                "plugin": "unidbg",
                "worker": "w1",
                "action": "trace",
                "target": "libok.so",
                "client_name": "c1",
                "started_at": "2026-12-13T05:45:00Z",
                "elapsed_ms": 100.0,
            },
            {
                "task_id": "a2",
                "plugin": "jadx",
                "worker": "delamain-1",
                "action": "source",
                "target": "com.hidden.Secret",
                "client_name": "c1",
                "started_at": "2026-12-13T05:45:01Z",
                "elapsed_ms": 200.0,
            },
        ],
        "recent": [
            {
                "task_id": "r1",
                "plugin": "unidbg",
                "worker": "w1",
                "action": "call",
                "target": "libok.so",
                "client_name": "c1",
                "status": "ok",
                "summary": "done",
                "error": "",
                "duration_ms": 12.0,
                "finished_at": "2026-12-13T05:44:00Z",
            },
            {
                "task_id": "r2",
                "plugin": "dotnet",
                "worker": "dotnet-1",
                "action": "load",
                "target": "Hidden.dll",
                "client_name": "c1",
                "status": "ok",
                "summary": "loaded",
                "error": "",
                "duration_ms": 50.0,
                "finished_at": "2026-12-13T05:43:00Z",
            },
        ],
    }

    # 1. With service: ONLY enabled plugins (unidbg) are exposed; disabled jadx & dotnet filtered out.
    service = SimpleNamespace(
        unidbg_plugin=_MockUnidbg(enabled=True),
        jadx_plugin=_MockJadx(enabled=False),
        dotnet_plugin=_MockDotNet(enabled=False),
        plugin_activity=_FakeActivityTracker(payload),
    )
    snap = collect_dashboard_snapshot(service=service)
    pt = snap["plugin_tasks"]
    assert pt["active_count"] == 1
    assert pt["recent_count"] == 1
    assert [t["plugin"] for t in pt["active"]] == ["unidbg"]
    assert [t["plugin"] for t in pt["recent"]] == ["unidbg"]
    assert snap["plugins"]["jadx"]["active_tasks"] == []
    assert snap["plugins"]["dotnet"]["active_tasks"] == []

    # 2. With service=None (test mode): all present plugins in tracker are exposed.
    snap_test_mode = collect_dashboard_snapshot(
        service=None,
        plugin_activity=_FakeActivityTracker(payload),
    )
    assert snap_test_mode["plugin_tasks"]["active_count"] == 2
    assert snap_test_mode["plugin_tasks"]["recent_count"] == 2
    assert {t["plugin"] for t in snap_test_mode["plugin_tasks"]["active"]} == {"unidbg", "jadx"}

    # 3. Broken tracker degrades gracefully to empty plugin_tasks.
    snap_broken = collect_dashboard_snapshot(
        service=None,
        plugin_activity=_BrokenActivityTracker(),
    )
    assert snap_broken["plugin_tasks"] == {
        "active": [],
        "recent": [],
        "active_count": 0,
        "recent_count": 0,
    }


def test_collect_snapshot_plugin_tasks_redacts_secrets_and_host_paths(monkeypatch: Any) -> None:
    auth_tok = "ghidra-super-secret-auth-token-999"
    triage_key = "sk-live-triage-secret-key-777"
    monkeypatch.setenv("GHIDRA_MCP_AUTH_TOKEN", auth_tok)

    storage_root = Path("/var/lib/ghidra_private_store")
    input_root = Path("/Users/alice/confidential_samples")

    tracker = _FakeActivityTracker(
        {
            "active": [
                {
                    "task_id": "a-sec",
                    "plugin": "unidbg",
                    "worker": f"w1 Bearer {auth_tok}",
                    "action": "trace",
                    "target": f"{input_root}/malware.so api_key={triage_key}",
                    "client_name": f"cli token={auth_tok}",
                    "started_at": "2026-12-13T05:45:00Z",
                    "elapsed_ms": 500.0,
                }
            ],
            "recent": [
                {
                    "task_id": "r-sec",
                    "plugin": "dotnet",
                    "worker": "dotnet-1",
                    "action": "decompile",
                    "target": r"C:\Users\bob\secret\Agent.dll",
                    "client_name": "/home/ops/client",
                    "status": "error",
                    "summary": f"loaded from file://{storage_root}/a.dll",
                    "error": f"Authorization: Bearer {triage_key} at {storage_root}/fail.bin",
                    "duration_ms": 88.5,
                    "finished_at": "2026-12-13T05:44:00Z",
                }
            ],
        }
    )

    service = SimpleNamespace(
        unidbg_plugin=_MockUnidbg(enabled=True),
        dotnet_plugin=_MockDotNet(
            enabled=True,
            assembly_names=[f"{input_root}/SecretAsm.dll", f"token={auth_tok}"],
        ),
        triage_plugin=_MockTriage(enabled=True, api_key=triage_key),
        settings=SimpleNamespace(
            auth_token=auth_tok,
            storage_root=storage_root,
            input_root=input_root,
        ),
    )

    snap = collect_dashboard_snapshot(service=service, plugin_activity=tracker)
    serialized = json.dumps(snap)

    for forbidden in (
        auth_tok,
        triage_key,
        "/var/lib/ghidra_private_store",
        "/Users/alice",
        "/home/ops",
        "C:\\\\Users\\\\bob",
        "file://",
    ):
        assert forbidden not in serialized

    assert "<redacted>" in snap["plugin_tasks"]["active"][0]["worker"]
    assert "<path>" in snap["plugin_tasks"]["active"][0]["target"]
    assert "<redacted>" in snap["plugin_tasks"]["active"][0]["client_name"]
    assert "<path>" in snap["plugin_tasks"]["recent"][0]["summary"]
    assert "<redacted>" in snap["plugin_tasks"]["recent"][0]["error"]


def test_render_dashboard_html_plugin_tasks_tab_and_inline_activity() -> None:
    html = render_dashboard_html()

    # 1. Tabbed right-bottom panel: Plugin Tasks (default) + Error Feed
    assert 'data-feed-tab="tasks"' in html
    assert 'data-feed-tab="errors"' in html
    assert 'id="tab-feed-tasks"' in html
    assert 'id="tab-feed-errors"' in html
    assert 'id="feed-tasks-badge"' in html
    assert 'id="feed-errors-badge"' in html
    assert 'feedTab: "tasks"' in html
    assert 'id="tasks-container"' in html
    assert "No plugin tasks recorded yet." in html

    # 2. Compact plugin filter pills
    for key, label in (
        ("all", "All"),
        ("unidbg", "Unidbg"),
        ("symexec", "SymExec"),
        ("jadx", "JADX"),
        ("dotnet", "DotNet"),
        ("triage", "Triage"),
    ):
        assert f'data-task-plugin="{key}"' in html
        assert f">{label}</button>" in html

    # 3. Inline card live activity strip, slot tooltip enrichment, and DotNet heap formatter
    assert "plugin-live-bar" in html
    assert "task-pulse-dot" in html
    assert "renderPluginLiveBar" in html
    assert "fmtSlotTask" in html
    assert "fmtMb" in html
    assert "renderPluginTasksSection" in html
    assert "data.plugin_tasks" in html

    # 4. Preserves all existing Error Feed DOM IDs, filters, and styling constraints
    assert 'id="error-filters"' in html
    assert 'data-err-filter="all"' in html
    assert 'data-err-filter="server"' in html
    assert 'data-err-filter="client"' in html
    assert 'id="err-pill-all"' in html
    assert 'id="err-pill-server"' in html
    assert 'id="err-pill-client"' in html
    assert 'id="errors-container"' in html
    assert "min-height: 280px" in html
    assert "max-height: 280px" not in html
    assert "severity-client" in html
    assert "badge-client" in html

    # 5. Zero external URLs
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
