"""Tests for opt62 WASM plugin wiring, strict zero-exposure invariant, sandbox, and WebUI."""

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
    _collect_wasm_plugin,
    collect_dashboard_snapshot,
    render_dashboard_html,
)
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError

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

_WASM_ACTIONS = (
    "inspect",
    "decompile",
    "disasm",
    "strings",
    "search",
    "call",
    "batch_oracle",
    "memory_dump",
    "status",
    "help",
)


class _DuckWasmPlugin:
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
                {"id": "wasm-1", "state": "idle"},
                {"id": "wasm-2", "state": "idle"},
            ],
            "calls": 4,
            "errors": 0,
            "avg_latency_ms": 12.5,
            "p95_latency_ms": 28.0,
        }

    async def run_job(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        self.calls.append((action, dict(payload)))
        return {"ok": True, "action": action, "echo": payload}

    def stats(self) -> dict[str, Any]:
        return dict(self._stats_payload)

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    "wasm_plugin",
    [
        None,
        _DuckWasmPlugin(enabled=False),
        SimpleNamespace(config=SimpleNamespace(enabled=False)),
    ],
    ids=["none", "enabled-false", "config-enabled-false"],
)
def test_wasm_strict_zero_exposure_when_disabled(
    transfer: Any,
    wasm_plugin: Any,
) -> None:
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        wasm_plugin=wasm_plugin,
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert enabled_names == _BASE_NINE_TOOLS
    assert "wasm_analyze" not in enabled_names
    assert len(registry.internal_registry.all_tools()) == 87
    assert registry.internal_registry.get("wasm_analyze") is None

    ghidra_exec_tool = registry.get("ghidra_exec")
    assert ghidra_exec_tool is not None
    assert "wasm" not in ghidra_exec_tool.description.lower()

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        wasm_plugin=wasm_plugin,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert mcp_tools == _BASE_NINE_TOOLS
    assert "wasm_analyze" not in mcp_tools

    for instr in (
        build_server_instructions(),
        build_server_instructions(wasm_enabled=False),
        build_server_instructions(wasm_plugin=wasm_plugin),
        app.instructions or "",
    ):
        assert "wasm_analyze" not in instr
        assert "wasm." not in instr

    handlers = {t.name: t.handler for t in registry.enabled_tools()}
    dir_res = asyncio.run(handlers["ghidra_exec"](code="result = dir()"))
    assert "wasm" not in dir_res["result"]

    help_res = asyncio.run(handlers["ghidra_exec"](code="result = help()"))
    assert not any(str(entry).startswith("wasm.") for entry in help_res["result"])
    assert not any("wasm_analyze" in str(entry) for entry in help_res["result"])

    help_ns_res = asyncio.run(handlers["ghidra_exec"](code="result = help('wasm')"))
    assert "No documentation found" in str(help_ns_res["result"])

    help_fn_res = asyncio.run(handlers["ghidra_exec"](code="result = help('wasm.inspect')"))
    assert "No documentation found" in str(help_fn_res["result"])

    with pytest.raises(NameError, match="wasm"):
        asyncio.run(handlers["ghidra_exec"](code="result = wasm.inspect()"))

    with pytest.raises(NameError, match="wasm"):
        asyncio.run(handlers["ghidra_exec"](code="result = wasm"))

    # Direct code_sandbox call without wasm_api also enforces strict zero-exposure.
    with pytest.raises(NameError, match="wasm"):
        execute_sandbox_script("result = wasm", ghidra_api={}, wasm_api=None)


def test_wasm_enabled_exposure_facade_sandbox_and_instructions(transfer: Any) -> None:
    plugin = _DuckWasmPlugin(enabled=True)
    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        wasm_plugin=plugin,
    )

    enabled_names = [tool.name for tool in registry.enabled_tools()]
    assert enabled_names == [*_BASE_NINE_TOOLS, "wasm_analyze"]
    assert len(registry.internal_registry.all_tools()) == 88
    assert registry.internal_registry.get("wasm_analyze") is not None

    wasm_tool = registry.get("wasm_analyze")
    assert wasm_tool is not None
    assert wasm_tool.group == "wasm"
    assert wasm_tool.annotations is not None and wasm_tool.annotations.readOnlyHint is True
    assert list(inspect.signature(wasm_tool.handler).parameters) == [
        "action",
        "file_id",
        "program_id",
        "wasm_base64",
        "export",
        "function",
        "timeout_seconds",
        "args",
    ]
    desc = wasm_tool.description
    for required_token in (
        "inspect",
        "decompile",
        "optimize=True",
        "disasm",
        "strings",
        "search",
        "call",
        "auto_stub",
        "max_fuel",
        "batch_oracle",
        "memory_dump",
        "status",
        "help",
    ):
        assert required_token in desc, f"missing {required_token!r} in wasm_analyze description"

    ghidra_exec_tool = registry.get("ghidra_exec")
    assert ghidra_exec_tool is not None
    assert "wasm（" in ghidra_exec_tool.description

    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        wasm_plugin=plugin,
    )
    mcp_tools = [tool.name for tool in asyncio.run(app.list_tools())]
    assert mcp_tools == [*_BASE_NINE_TOOLS, "wasm_analyze"]

    for instr in (
        build_server_instructions(wasm_enabled=True),
        build_server_instructions(wasm_plugin=plugin),
        app.instructions or "",
    ):
        assert "wasm_analyze" in instr
        assert "wasm." in instr

    handlers = {t.name: t.handler for t in registry.enabled_tools()}

    # Top-level wasm_analyze invocations
    help_payload = asyncio.run(handlers["wasm_analyze"](action="help"))
    assert help_payload["ok"] is True
    assert help_payload["tool"] == "wasm_analyze"
    assert set(_WASM_ACTIONS).issubset(set(help_payload["actions"]))

    status_payload = asyncio.run(handlers["wasm_analyze"](action="status"))
    assert status_payload["ok"] is True
    assert status_payload["workers_total"] == 2

    call_payload = asyncio.run(
        handlers["wasm_analyze"](
            action="call",
            wasm_base64="AGFzbQEAAAA=",
            export="add",
            args={"auto_stub": True, "max_fuel": 50000, "call_args": [1, 2]},
        )
    )
    assert call_payload["ok"] is True
    assert call_payload["action"] == "call"
    assert call_payload["echo"]["export"] == "add"
    assert call_payload["echo"]["auto_stub"] is True
    assert call_payload["echo"]["max_fuel"] == 50000

    with pytest.raises(ToolInputError):
        asyncio.run(handlers["wasm_analyze"](action="unknown_action"))

    # Sandbox wasm.* exposure, help(), dir(), and dispatch
    sandbox_res = asyncio.run(
        handlers["ghidra_exec"](
            code=(
                "result = {"
                "'in_dir': 'wasm' in dir(), "
                "'wasm_dir': dir(wasm), "
                "'has_wasm_help': any(x.startswith('wasm.') for x in help()), "
                "'ns_help': help(wasm), "
                "'ns_str_help': help('wasm'), "
                "'inspect_doc': help(wasm.inspect), "
                "'inspect_str_doc': help('wasm.inspect'), "
                "'call_res': wasm.call(export='mul', wasm_base64='AGFzbQEAAAA=', max_fuel=1000)"
                "}"
            )
        )
    )
    assert sandbox_res["ok"] is True
    r = sandbox_res["result"]
    assert r["in_dir"] is True
    for action_name in _WASM_ACTIONS:
        assert action_name in r["wasm_dir"]
    assert r["has_wasm_help"] is True
    assert r["ns_help"] == r["ns_str_help"]
    assert "wasm.inspect" in r["ns_help"]
    assert "wasm.inspect" in r["inspect_doc"]
    assert "ghidra.inspect" not in r["inspect_doc"]
    assert r["inspect_doc"] == r["inspect_str_doc"]
    assert r["call_res"]["ok"] is True
    assert r["call_res"]["action"] == "call"


def test_wasm_lazy_tools_module_integration(
    transfer: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When ghidra_mcp.tools.wasm_plugin_tools exists, wiring delegates to it directly."""
    plugin = _DuckWasmPlugin(enabled=True)
    registered_calls: list[dict[str, Any]] = []

    fake_mod = ModuleType("ghidra_mcp.tools.wasm_plugin_tools")

    def _register_wasm_tools(
        registry: ToolRegistry,
        *,
        wasm_plugin: Any,
        file_store: Any = None,
        workspace: Any = None,
    ) -> None:
        registered_calls.append(
            {"plugin": wasm_plugin, "file_store": file_store, "workspace": workspace}
        )

        async def _wasm_analyze(
            action: str,
            file_id: str | None = None,
            program_id: str | None = None,
            wasm_base64: str | None = None,
            export: str | None = None,
            function: str | None = None,
            args: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            return {
                "ok": True,
                "source": "real_wasm_plugin_tools",
                "action": action,
                "export": export,
                "function": function,
                "file_id": file_id,
                "program_id": program_id,
                "wasm_base64": wasm_base64,
                "args": args,
            }

        registry.register(
            ToolDefinition(
                name="wasm_analyze",
                group="wasm",
                scope="workspace",
                execution_lane="control",
                description="输入输出与副作用：mock wasm tool。\n何时使用：测试用。",
                handler=_wasm_analyze,
            )
        )

    def _build_wasm_sandbox_api(
        wasm_plugin: Any,
        *,
        file_store: Any = None,
        workspace: Any = None,
    ) -> dict[str, Any]:
        del wasm_plugin, file_store, workspace
        return {
            "inspect": lambda **kw: {"ok": True, "from": "real_sandbox", "kw": kw},
            "decompile": lambda **kw: {"ok": True, "from": "real_sandbox", "kw": kw},
        }

    fake_mod.register_wasm_tools = _register_wasm_tools  # type: ignore[attr-defined]
    fake_mod.build_wasm_sandbox_api = _build_wasm_sandbox_api  # type: ignore[attr-defined]
    fake_mod.WASM_SANDBOX_DOCS = {  # type: ignore[attr-defined]
        "wasm.inspect": "wasm.inspect(...) — CUSTOM DOC FROM WASM_SANDBOX_DOCS",
        "decompile": "wasm.decompile(...) — CUSTOM DECOMPILE DOC",
    }

    monkeypatch.setitem(sys.modules, "ghidra_mcp.tools.wasm_plugin_tools", fake_mod)

    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
        wasm_plugin=plugin,
    )
    assert len(registered_calls) == 1
    assert registered_calls[0]["plugin"] is plugin
    assert registered_calls[0]["file_store"] is transfer.store

    handlers = {t.name: t.handler for t in registry.enabled_tools()}
    out = asyncio.run(
        handlers["wasm_analyze"](action="decompile", function="f0", args={"optimize": True})
    )
    assert out["source"] == "real_wasm_plugin_tools"
    assert out["function"] == "f0"
    assert out["args"] == {"optimize": True}

    sb = asyncio.run(
        handlers["ghidra_exec"](
            code=(
                "result = {"
                "'inspect': wasm.inspect(file_id='f1'), "
                "'doc_inspect': help(wasm.inspect), "
                "'doc_decompile': help(wasm.decompile)"
                "}"
            )
        )
    )
    assert sb["ok"] is True
    assert sb["result"]["inspect"]["from"] == "real_sandbox"
    assert sb["result"]["doc_inspect"] == "wasm.inspect(...) — CUSTOM DOC FROM WASM_SANDBOX_DOCS"
    assert sb["result"]["doc_decompile"] == "wasm.decompile(...) — CUSTOM DECOMPILE DOC"


def test_service_wires_wasm_plugin_and_closes_on_shutdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp.config import Settings
    from ghidra_mcp.service import create_service

    install_dir = tmp_path / "ghidra"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")

    # 1. Explicit enabled wasm_plugin injected into create_service
    plugin = _DuckWasmPlugin(enabled=True)
    test_token = "wasm-wiring-test-token-0123456789abcdef"
    service = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "store1",
            public_url="http://127.0.0.1:8765",
            auth_token=test_token,
        ),
        wasm_plugin=plugin,
    )
    try:
        assert service.wasm_plugin is plugin
        tools = [t.name for t in asyncio.run(service.app.list_tools())]
        assert "wasm_analyze" in tools
        assert "wasm_analyze" in (service.app.instructions or "")
    finally:
        service.shutdown()
    assert plugin.closed is True

    # 2. Lazy WasmPlugin.from_env() loader when ghidra_mcp.wasm_plugin exists
    env_plugin = _DuckWasmPlugin(enabled=False)
    fake_wasm_mod = ModuleType("ghidra_mcp.wasm_plugin")

    class _FakeWasmPlugin:
        @classmethod
        def from_env(cls) -> _DuckWasmPlugin:
            return env_plugin

    fake_wasm_mod.WasmPlugin = _FakeWasmPlugin  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ghidra_mcp.wasm_plugin", fake_wasm_mod)

    service2 = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "store2",
            public_url="http://127.0.0.1:8765",
            auth_token=test_token,
        )
    )
    try:
        assert service2.wasm_plugin is env_plugin
        tools2 = [t.name for t in asyncio.run(service2.app.list_tools())]
        assert "wasm_analyze" not in tools2
        assert "wasm_analyze" not in (service2.app.instructions or "")
    finally:
        service2.shutdown()
    assert env_plugin.closed is True


def test_dashboard_wasm_collector_snapshot_states_and_html() -> None:
    # 0. DISABLED (service=None and wasm_plugin=None)
    direct_disabled = _collect_wasm_plugin(SimpleNamespace(wasm_plugin=None))
    assert direct_disabled["name"] == "wasm"
    assert direct_disabled["label"] == "WASM Sidecar Pool"
    assert direct_disabled["enabled"] is False
    assert direct_disabled["status"] == "DISABLED"
    assert direct_disabled["workers_total"] == 0
    assert direct_disabled["workers_healthy"] == 0
    assert direct_disabled["workers_busy"] == 0
    assert direct_disabled["worker_slots"] == []
    assert direct_disabled["active_tasks"] == []

    # 1. CONNECTED + active task enrichment
    connected_plugin = _DuckWasmPlugin(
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
                "task_id": "t-wasm-1",
                "plugin": "wasm",
                "worker": "worker-1",
                "action": "call",
                "target": "crypto.wasm::decrypt",
                "client_name": "claude-code",
                "started_at": "2026-12-13T06:00:00Z",
                "elapsed_ms": 42.3,
            }
        ],
        "recent": [
            {
                "task_id": "r-wasm-1",
                "plugin": "wasm",
                "worker": "worker-2",
                "action": "decompile",
                "target": "crypto.wasm",
                "client_name": "claude-code",
                "status": "ok",
                "summary": "14 funcs",
                "error": "",
                "duration_ms": 19.2,
                "finished_at": "2026-12-13T05:59:58Z",
            }
        ],
    }
    snap_ok = collect_dashboard_snapshot(
        service=SimpleNamespace(wasm_plugin=connected_plugin),
        plugin_activity=tracker,
    )
    wasm_ok = snap_ok["plugins"]["wasm"]
    assert wasm_ok["name"] == "wasm"
    assert wasm_ok["label"] == "WASM Sidecar Pool"
    assert wasm_ok["enabled"] is True
    assert wasm_ok["status"] == "CONNECTED"
    assert wasm_ok["workers_total"] == 2
    assert wasm_ok["workers_healthy"] == 2
    assert wasm_ok["workers_busy"] == 1
    assert wasm_ok["calls"] == 20
    assert wasm_ok["errors"] == 1
    assert wasm_ok["success_rate"] == 95.0
    assert wasm_ok["avg_latency_ms"] == 18.4
    assert wasm_ok["p95_latency_ms"] == 62.5
    assert len(wasm_ok["active_tasks"]) == 1
    assert wasm_ok["active_tasks"][0]["action"] == "call"
    slots_by_id = {s["id"]: s for s in wasm_ok["worker_slots"]}
    assert slots_by_id["worker-1"]["current_task"]["action"] == "call"
    assert slots_by_id["worker-2"]["current_task"] is None
    assert snap_ok["engine"]["status"] == "busy"
    assert snap_ok["plugin_tasks"]["active_count"] == 1
    assert snap_ok["plugin_tasks"]["recent_count"] == 1
    json.dumps(snap_ok)

    # 2. Disabled plugin filters out wasm tasks
    snap_filtered = collect_dashboard_snapshot(
        service=SimpleNamespace(wasm_plugin=_DuckWasmPlugin(enabled=False)),
        plugin_activity=tracker,
    )
    assert snap_filtered["plugins"]["wasm"]["status"] == "DISABLED"
    assert snap_filtered["plugins"]["wasm"]["active_tasks"] == []
    assert snap_filtered["plugin_tasks"]["active_count"] == 0
    assert snap_filtered["plugin_tasks"]["recent_count"] == 0

    # 3. DEGRADED (1 of 2 healthy) -> engine degraded
    degraded_plugin = _DuckWasmPlugin(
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
    snap_deg = collect_dashboard_snapshot(service=SimpleNamespace(wasm_plugin=degraded_plugin))
    assert snap_deg["plugins"]["wasm"]["status"] == "DEGRADED"
    assert snap_deg["engine"]["status"] == "degraded"

    # 4. DISCONNECTED (0 healthy) -> engine degraded
    disconnected_plugin = _DuckWasmPlugin(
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
        service=SimpleNamespace(wasm_plugin=disconnected_plugin)
    )
    assert snap_disc["plugins"]["wasm"]["status"] == "DISCONNECTED"
    assert snap_disc["engine"]["status"] == "degraded"

    # 5. Dashboard HTML compact row + WASM filter pill + zero external URLs
    html = render_dashboard_html()
    assert "WASM Sidecar Pool" in html
    assert 'data-task-plugin="wasm"' in html
    assert 'id="task-pill-wasm"' in html
    assert ">WASM</button>" in html
    assert 'wasm: "WASM"' in html
    assert 'renderPluginRow(\n        "wasm",\n        "WASM",' in html
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
