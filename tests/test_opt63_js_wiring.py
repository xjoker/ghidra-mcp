"""Tests for opt63 JS/JSVMP plugin wiring, strict zero-exposure invariant, sandbox, and WebUI."""

from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.code_sandbox import execute_sandbox_script
from ghidra_mcp.dashboard import (
    _collect_js_plugin,
    collect_dashboard_snapshot,
    render_dashboard_html,
)
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError

_BASE_SIX_TOOLS = [
    "workspace",
    "decompile",
    "inspect",
    "search",
    "edit",
    "ghidra_exec",
]

_JS_ACTIONS = (
    "inspect",
    "simplify",
    "deobfuscate",
    "detect_vmp",
    "env_probe",
    "trace",
    "batch_oracle",
    "status",
    "help",
)


class _DuckJsPlugin:
    def __init__(
        self,
        *,
        enabled: bool = True,
        stats_payload: dict[str, Any] | None = None,
    ) -> None:
        self.enabled = enabled
        self.config = SimpleNamespace(enabled=enabled)
        self.closed = False
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._stats_payload = stats_payload or {
            "enabled": enabled,
            "workers_total": 2,
            "workers_healthy": 2,
            "workers_busy": 0,
            "worker_slots": [
                {"id": "js-1", "state": "idle"},
                {"id": "js-2", "state": "idle"},
            ],
            "calls": 4,
            "errors": 0,
            "avg_latency_ms": 14.2,
            "p95_latency_ms": 31.5,
        }

    async def run_job(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        del timeout_seconds
        self.calls.append((action, dict(payload)))
        return {"ok": True, "action": action, "echo": payload}

    def stats(self) -> dict[str, Any]:
        return dict(self._stats_payload)

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    "js_plugin",
    [
        None,
        _DuckJsPlugin(enabled=False),
        SimpleNamespace(config=SimpleNamespace(enabled=False)),
    ],
    ids=["none", "enabled-false", "config-enabled-false"],
)
def test_js_strict_zero_exposure_when_disabled(
    transfer: Any,
    js_plugin: Any,
) -> None:
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        js_plugin=js_plugin,
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert enabled_names == _BASE_SIX_TOOLS
    assert "analyze" not in enabled_names
    assert "js_analyze" not in enabled_names
    assert len(registry.internal_registry.all_tools()) == 87
    assert registry.internal_registry.get("js_analyze") is None

    ghidra_exec_tool = registry.get("ghidra_exec")
    assert ghidra_exec_tool is not None
    assert "js（" not in ghidra_exec_tool.description
    assert "js_analyze" not in ghidra_exec_tool.description
    assert "js." not in ghidra_exec_tool.description
    assert "jsvmp" not in ghidra_exec_tool.description.lower()

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        js_plugin=js_plugin,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert mcp_tools == _BASE_SIX_TOOLS
    assert "analyze" not in mcp_tools
    assert "js_analyze" not in mcp_tools

    for instr in (
        build_server_instructions(),
        build_server_instructions(js_enabled=False),
        build_server_instructions(js_plugin=js_plugin),
        app.instructions or "",
    ):
        assert "js_analyze" not in instr
        assert "engine='js'" not in instr
        assert "js." not in instr

    handlers = {t.name: t.handler for t in registry.enabled_tools()}
    dir_res = asyncio.run(handlers["ghidra_exec"](code="result = dir()"))
    assert "js" not in dir_res["result"]

    help_res = asyncio.run(handlers["ghidra_exec"](code="result = help()"))
    assert not any(str(entry).startswith("js.") for entry in help_res["result"])
    assert not any("js_analyze" in str(entry) for entry in help_res["result"])

    help_ns_res = asyncio.run(handlers["ghidra_exec"](code="result = help('js')"))
    assert "No documentation found" in str(help_ns_res["result"])

    help_fn_res = asyncio.run(handlers["ghidra_exec"](code="result = help('js.inspect')"))
    assert "No documentation found" in str(help_fn_res["result"])

    with pytest.raises(NameError, match="js"):
        asyncio.run(handlers["ghidra_exec"](code="result = js.inspect()"))

    with pytest.raises(NameError, match="js"):
        asyncio.run(handlers["ghidra_exec"](code="result = js"))

    # Direct code_sandbox call without js_api also enforces strict zero-exposure.
    with pytest.raises(NameError, match="js"):
        execute_sandbox_script("result = js", ghidra_api={}, js_api=None)


def test_js_enabled_exposure_facade_sandbox_and_instructions(transfer: Any) -> None:
    plugin = _DuckJsPlugin(enabled=True)
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        js_plugin=plugin,
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert enabled_names == [*_BASE_SIX_TOOLS, "analyze"]
    assert len(registry.internal_registry.all_tools()) == 88
    assert registry.internal_registry.get("js_analyze") is not None

    analyze_tool = registry.get("analyze")
    assert analyze_tool is not None
    assert analyze_tool.group == "analyze"
    assert analyze_tool.annotations is not None and analyze_tool.annotations.readOnlyHint is True
    assert list(inspect.signature(analyze_tool.handler).parameters) == [
        "engine",
        "action",
        "program_id",
        "file_id",
        "target",
        "address",
        "code",
        "timeout_seconds",
        "args",
    ]
    desc = analyze_tool.description
    for required_token in ("js", "JSVMP", "detect_vmp", "env_probe", "help"):
        assert required_token in desc, f"missing {required_token!r} in analyze description"

    ghidra_exec_tool = registry.get("ghidra_exec")
    assert ghidra_exec_tool is not None
    assert "js（" in ghidra_exec_tool.description

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        js_plugin=plugin,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert mcp_tools == [*_BASE_SIX_TOOLS, "analyze"]

    for instr in (
        build_server_instructions(js_enabled=True),
        build_server_instructions(js_plugin=plugin),
        app.instructions or "",
    ):
        assert "engine='js'" in instr
        assert "js." in instr

    handlers = {t.name: t.handler for t in registry.enabled_tools()}

    # Top-level analyze(engine="js") invocations
    help_payload = asyncio.run(handlers["analyze"](engine="js", action="help"))
    assert help_payload["ok"] is True
    assert help_payload["tool"] == "js_analyze"
    assert set(_JS_ACTIONS).issubset(set(help_payload["actions"]))

    status_payload = asyncio.run(handlers["analyze"](engine="js", action="status"))
    assert status_payload["ok"] is True
    assert status_payload["workers_total"] == 2

    probe_payload = asyncio.run(
        handlers["analyze"](
            engine="js",
            action="env_probe",
            code="window.navigator.userAgent",
            args={"deterministic_env": True, "call_expr": "probe()"},
        )
    )
    assert probe_payload["ok"] is True
    assert probe_payload["action"] == "env_probe"
    assert probe_payload["echo"]["code"] == "window.navigator.userAgent"
    assert probe_payload["echo"]["deterministic_env"] is True
    assert probe_payload["echo"]["call_expr"] == "probe()"

    trace_payload = asyncio.run(
        handlers["analyze"](
            engine="js",
            action="trace",
            args={"js_base64": "Y29uc3QgeCA9IDEgKyAyOw==", "fold_trace": True},
        )
    )
    assert trace_payload["ok"] is True
    assert trace_payload["action"] == "trace"
    assert trace_payload["echo"]["fold_trace"] is True

    with pytest.raises(ToolInputError):
        asyncio.run(handlers["analyze"](engine="js", action="unknown_action"))

    # Sandbox js.* exposure, help(), dir(), and dispatch
    sandbox_res = asyncio.run(
        handlers["ghidra_exec"](
            code=(
                "result = {"
                "'in_dir': 'js' in dir(), "
                "'js_dir': dir(js), "
                "'has_js_help': any(x.startswith('js.') for x in help()), "
                "'ns_help': help(js), "
                "'ns_str_help': help('js'), "
                "'inspect_doc': help(js.inspect), "
                "'inspect_str_doc': help('js.inspect'), "
                "'probe_res': js.env_probe(code='document.cookie')"
                "}"
            )
        )
    )
    assert sandbox_res["ok"] is True
    r = sandbox_res["result"]
    assert r["in_dir"] is True
    for action_name in _JS_ACTIONS:
        assert action_name in r["js_dir"]
    assert r["has_js_help"] is True
    assert r["ns_help"] == r["ns_str_help"]
    assert "js.inspect" in r["ns_help"]
    assert "js.inspect" in r["inspect_doc"]
    assert "ghidra.inspect" not in r["inspect_doc"]
    assert r["inspect_doc"] == r["inspect_str_doc"]
    assert r["probe_res"]["ok"] is True
    assert r["probe_res"]["action"] == "env_probe"

    # Direct code_sandbox call with js_api exposes js namespace cleanly.
    direct_res = execute_sandbox_script(
        "result = js.ping(x=7)",
        ghidra_api={},
        js_api={"ping": lambda x=0: {"pong": x}},
    )
    assert direct_res["result"] == {"pong": 7}


def test_js_lazy_tools_module_integration(
    transfer: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When ghidra_mcp.tools.js_plugin_tools exists, wiring delegates to it directly."""
    plugin = _DuckJsPlugin(enabled=True)
    registered_calls: list[dict[str, Any]] = []

    fake_mod = ModuleType("ghidra_mcp.tools.js_plugin_tools")

    def _register_js_tools(
        registry: ToolRegistry,
        *,
        js_plugin: Any,
        file_store: Any = None,
    ) -> None:
        registered_calls.append({"plugin": js_plugin, "file_store": file_store})

        async def _js_analyze(
            action: str,
            file_id: str | None = None,
            code: str | None = None,
            js_base64: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            return {
                "ok": True,
                "source": "real_js_plugin_tools",
                "action": action,
                "file_id": file_id,
                "code": code,
                "js_base64": js_base64,
                "args": args,
            }

        registry.register(
            ToolDefinition(
                name="js_analyze",
                group="js",
                scope="workspace",
                execution_lane="control",
                description="输入输出与副作用：mock js tool。\n何时使用：测试用。",
                handler=_js_analyze,
            )
        )

    def _build_js_sandbox_api(
        js_plugin: Any,
        *,
        file_store: Any = None,
    ) -> dict[str, Any]:
        del js_plugin, file_store
        return {
            "inspect": lambda **kw: {"ok": True, "from": "real_sandbox", "kw": kw},
            "detect_vmp": lambda **kw: {"ok": True, "from": "real_sandbox", "kw": kw},
        }

    fake_mod.register_js_tools = _register_js_tools  # type: ignore[attr-defined]
    fake_mod.build_js_sandbox_api = _build_js_sandbox_api  # type: ignore[attr-defined]
    fake_mod.JS_SANDBOX_DOCS = {  # type: ignore[attr-defined]
        "js.inspect": "js.inspect(...) — CUSTOM DOC FROM JS_SANDBOX_DOCS",
        "detect_vmp": "js.detect_vmp(...) — CUSTOM DETECT_VMP DOC",
    }

    monkeypatch.setitem(sys.modules, "ghidra_mcp.tools.js_plugin_tools", fake_mod)

    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        js_plugin=plugin,
    )
    assert len(registered_calls) == 1
    assert registered_calls[0]["plugin"] is plugin
    assert registered_calls[0]["file_store"] is transfer.store

    handlers = {t.name: t.handler for t in registry.enabled_tools()}
    out = asyncio.run(
        handlers["analyze"](
            engine="js",
            action="detect_vmp",
            code="while(1){switch(op){}}",
            args={"min_cases": 8},
        )
    )
    assert out["source"] == "real_js_plugin_tools"
    assert out["action"] == "detect_vmp"
    assert out["code"] == "while(1){switch(op){}}"
    assert out["args"] == {"min_cases": 8}

    sb = asyncio.run(
        handlers["ghidra_exec"](
            code=(
                "result = {"
                "'inspect': js.inspect(file_id='f1'), "
                "'doc_inspect': help(js.inspect), "
                "'doc_detect_vmp': help(js.detect_vmp)"
                "}"
            )
        )
    )
    assert sb["ok"] is True
    assert sb["result"]["inspect"]["from"] == "real_sandbox"
    assert sb["result"]["doc_inspect"] == "js.inspect(...) — CUSTOM DOC FROM JS_SANDBOX_DOCS"
    assert sb["result"]["doc_detect_vmp"] == "js.detect_vmp(...) — CUSTOM DETECT_VMP DOC"


def test_service_wires_js_plugin_and_closes_on_shutdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")

    # 1. Explicit enabled js_plugin injected into create_service
    plugin = _DuckJsPlugin(enabled=True)
    test_token = "js-wiring-test-token-0123456789abcdef"
    service = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "store1",
            public_url="http://127.0.0.1:8765",
            auth_token=test_token,
        ),
        js_plugin=plugin,
    )
    try:
        assert service.js_plugin is plugin
        tools = [t.name for t in asyncio.run(service.app.list_tools())]
        assert "analyze" in tools
        assert "engine='js'" in (service.app.instructions or "")
    finally:
        service.shutdown()
    assert plugin.closed is True

    # 2. Lazy JsPlugin.from_env() loader when ghidra_mcp.js_plugin exists
    env_plugin = _DuckJsPlugin(enabled=False)
    fake_js_mod = ModuleType("ghidra_mcp.js_plugin")

    class _FakeJsPlugin:
        @classmethod
        def from_env(cls) -> _DuckJsPlugin:
            return env_plugin

    fake_js_mod.JsPlugin = _FakeJsPlugin  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.js_plugin", fake_js_mod)

    service2 = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "store2",
            public_url="http://127.0.0.1:8765",
            auth_token=test_token,
        )
    )
    try:
        assert service2.js_plugin is env_plugin
        tools2 = [t.name for t in asyncio.run(service2.app.list_tools())]
        assert "analyze" not in tools2
        assert "engine='js'" not in (service2.app.instructions or "")
    finally:
        service2.shutdown()
    assert env_plugin.closed is True


def test_dashboard_js_collector_snapshot_states_and_html() -> None:
    # 0. DISABLED (js_plugin=None)
    direct_disabled = _collect_js_plugin(SimpleNamespace(js_plugin=None))
    assert direct_disabled["name"] == "js"
    assert direct_disabled["label"] == "JS/JSVMP Sidecar Pool"
    assert direct_disabled["enabled"] is False
    assert direct_disabled["status"] == "DISABLED"
    assert direct_disabled["workers_total"] == 0
    assert direct_disabled["workers_healthy"] == 0
    assert direct_disabled["workers_busy"] == 0
    assert direct_disabled["worker_slots"] == []
    assert direct_disabled["active_tasks"] == []

    # 1. CONNECTED + active task enrichment
    connected_plugin = _DuckJsPlugin(
        enabled=True,
        stats_payload={
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 2,
            "workers_busy": 1,
            "calls": 20,
            "errors": 1,
            "avg_latency_ms": 18.4,
            "p95_latency_ms": 62.5,
            "worker_slots": [
                {"id": "worker-1", "state": "busy"},
                {"id": "worker-2", "state": "idle"},
            ],
        },
    )
    tracker = {
        "active": [
            {
                "task_id": "t-js-1",
                "plugin": "js",
                "worker": "worker-1",
                "action": "env_probe",
                "target": "vm_bundle.js",
                "client_name": "claude-code",
                "started_at": "2026-12-13T06:00:00Z",
                "elapsed_ms": 42.3,
            }
        ],
        "recent": [
            {
                "task_id": "r-js-1",
                "plugin": "js",
                "worker": "worker-2",
                "action": "detect_vmp",
                "target": "vm_bundle.js",
                "client_name": "claude-code",
                "status": "ok",
                "summary": "2 candidates",
                "error": "",
                "duration_ms": 19.2,
                "finished_at": "2026-12-13T05:59:58Z",
            }
        ],
    }
    snap_ok = collect_dashboard_snapshot(
        service=SimpleNamespace(js_plugin=connected_plugin),
        plugin_activity=tracker,
    )
    js_ok = snap_ok["plugins"]["js"]
    assert js_ok["name"] == "js"
    assert js_ok["label"] == "JS/JSVMP Sidecar Pool"
    assert js_ok["enabled"] is True
    assert js_ok["status"] == "CONNECTED"
    assert js_ok["workers_total"] == 2
    assert js_ok["workers_healthy"] == 2
    assert js_ok["workers_busy"] == 1
    assert js_ok["calls"] == 20
    assert js_ok["errors"] == 1
    assert js_ok["success_rate"] == 95.0
    assert js_ok["avg_latency_ms"] == 18.4
    assert js_ok["p95_latency_ms"] == 62.5
    assert len(js_ok["active_tasks"]) == 1
    assert js_ok["active_tasks"][0]["action"] == "env_probe"
    slots_by_id = {s["id"]: s for s in js_ok["worker_slots"]}
    assert slots_by_id["worker-1"]["current_task"]["action"] == "env_probe"
    assert slots_by_id["worker-2"]["current_task"] is None
    assert snap_ok["engine"]["status"] == "busy"
    assert snap_ok["plugin_tasks"]["active_count"] == 1
    assert snap_ok["plugin_tasks"]["recent_count"] == 1
    json.dumps(snap_ok)

    # 2. Disabled plugin filters out js tasks
    snap_filtered = collect_dashboard_snapshot(
        service=SimpleNamespace(js_plugin=_DuckJsPlugin(enabled=False)),
        plugin_activity=tracker,
    )
    assert snap_filtered["plugins"]["js"]["status"] == "DISABLED"
    assert snap_filtered["plugins"]["js"]["active_tasks"] == []
    assert snap_filtered["plugin_tasks"]["active_count"] == 0
    assert snap_filtered["plugin_tasks"]["recent_count"] == 0

    # 3. DEGRADED (1 of 2 healthy) -> engine degraded
    degraded_plugin = _DuckJsPlugin(
        enabled=True,
        stats_payload={
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 1,
            "workers_busy": 0,
            "worker_slots": [
                {"id": "worker-1", "state": "idle"},
                {"id": "worker-2", "state": "down"},
            ],
        },
    )
    snap_deg = collect_dashboard_snapshot(service=SimpleNamespace(js_plugin=degraded_plugin))
    assert snap_deg["plugins"]["js"]["status"] == "DEGRADED"
    assert snap_deg["engine"]["status"] == "degraded"

    # 4. DISCONNECTED (0 healthy) -> engine degraded
    disconnected_plugin = _DuckJsPlugin(
        enabled=True,
        stats_payload={
            "enabled": True,
            "workers_total": 2,
            "workers_healthy": 0,
            "workers_busy": 0,
            "worker_slots": [
                {"id": "worker-1", "state": "down"},
                {"id": "worker-2", "state": "down"},
            ],
        },
    )
    snap_disc = collect_dashboard_snapshot(
        service=SimpleNamespace(js_plugin=disconnected_plugin)
    )
    assert snap_disc["plugins"]["js"]["status"] == "DISCONNECTED"
    assert snap_disc["engine"]["status"] == "degraded"

    # 5. Dashboard HTML compact row + JS filter pill + zero external URLs
    html = render_dashboard_html()
    assert "JS/JSVMP Sidecar Pool" in html
    assert 'data-task-plugin="js"' in html
    assert 'id="task-pill-js"' in html
    assert ">JS</button>" in html
    assert 'js: "JS"' in html
    assert 'renderPluginRow(\n        "js",\n        "JS/JSVMP",' in html
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
