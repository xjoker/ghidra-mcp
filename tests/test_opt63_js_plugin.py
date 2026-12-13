"""Tests for optional JS/JSVMP UDS sidecar plugin and MCP/sandbox tools (OPT-63)."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import shutil
import socketserver
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    audit_call_context,
    get_active_audit_logger,
    set_active_audit_logger,
)
from ghidra_mcp.files import FileStore
from ghidra_mcp.js_plugin import (
    DEFAULT_FILES_MOUNT,
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_SOCKET_DIR,
    DEFAULT_TIMEOUT_SECONDS,
    JsPlugin,
    JsPluginConfig,
    JsUnavailableError,
)
from ghidra_mcp.plugin_activity import (
    get_plugin_activity_tracker,
    reset_plugin_activity_tracker,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.js_plugin_tools import (
    JS_SANDBOX_DOCS,
    build_js_sandbox_api,
    register_js_tools,
)
from ghidra_mcp.tools.navigation import ToolInputError

SAMPLE_JS_CODE = "function runVm(a, b) { const x = 1 + 2; return (a ^ b) + x; }"
SAMPLE_JS_B64 = base64.b64encode(SAMPLE_JS_CODE.encode("utf-8")).decode("ascii")


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class _MockUdsJsWorker:
    """Real HTTP/1.1-over-Unix-Domain-Socket mock JS sidecar worker."""

    def __init__(
        self,
        sock_path: Path,
        *,
        worker_name: str,
        run_handler: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
        health_handler: Callable[[], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.sock_path = sock_path
        self.worker_name = worker_name
        self.requests: list[tuple[str, dict[str, Any] | None]] = []
        self._lock = threading.Lock()
        self._run_handler = run_handler or self._default_run
        self._health_handler = health_handler or self._default_health
        self._server: _UnixHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _default_health(self) -> tuple[int, dict[str, Any]]:
        return 200, {
            "ok": True,
            "worker": self.worker_name,
            "node_version": "v22.14.0",
            "babel_available": True,
            "webcrack_available": True,
            "pid": 12345,
        }

    def _default_run(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = body.get("action")
        if action == "inspect":
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "sha256": "a" * 64,
                "functions": [{"name": "runVm", "loc": {"line": 1}}],
                "classes": [],
                "eval_count": 0,
                "proxy_count": 0,
                "wasm_count": 0,
                "algorithm_certified": False,
                "echo_js_path": body.get("js_path"),
                "echo_has_code": bool(body.get("code")),
                "echo_has_b64": bool(body.get("js_base64")),
            }
        if action == "simplify":
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "sha256": "b" * 64,
                "code": "function runVm(a, b) { const x = 3; return (a ^ b) + 3; }",
                "transforms_count": 2,
                "truncated": False,
                "algorithm_certified": False,
            }
        if action == "deobfuscate":
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "engine": "webcrack",
                "code": "function runVm(a, b) { return (a ^ b) + 3; }",
                "bundle_modules_count": 3 if body.get("unpack") else 0,
                "truncated": False,
                "algorithm_certified": False,
            }
        if action == "detect_vmp":
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "candidates": [
                    {
                        "kind": "while_switch",
                        "loc": {"line": 10},
                        "switch_cases": 18,
                        "pc_var": "pc",
                        "handler_count": 18,
                        "score": 92,
                        "snippet": "while (pc < ops.length) { switch (ops[pc++]) { ... } }",
                    },
                    {
                        "kind": "mapped_handlers",
                        "loc": {"line": 88},
                        "switch_cases": 0,
                        "pc_var": "ip",
                        "handler_count": 12,
                        "score": 78,
                        "snippet": "handlers[op](stack);",
                    },
                ],
            }
        if action == "env_probe":
            if body.get("call_expr") == "throwWall()":
                return 200, {
                    "ok": False,
                    "status": "vm_timeout",
                    "error": "script execution timed out",
                    "missing_env": [{"path": "window.chrome", "kind": "get", "count": 2}],
                    "sinks": [],
                    "console_logs": [],
                    "fap_recommended": True,
                    "fap_reason": "vm_timeout_under_antibot",
                }
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "ret": "sig_1234",
                "missing_env": [
                    {"path": "navigator.webdriver", "kind": "get", "count": 1},
                    {"path": "document.cookie", "kind": "get", "count": 2},
                ],
                "sinks": [{"kind": "fetch", "detail": "/api/sign"}],
                "console_logs": ["probe ok"],
                "fap_recommended": False,
                "fap_reason": None,
                "echo_env_stubs": body.get("env_stubs"),
            }
        if action == "trace":
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "ret": 42,
                "events_count": 128,
                "opcode_histogram": {"1": 40, "2": 88},
                "hot_sites": [{"loc": "1:20", "count": 88}],
                "property_accesses": ["navigator.userAgent"],
                "folded_lines": ["op=1 x40", "op=2 x88"],
                "echo_fold_trace": body.get("fold_trace"),
            }
        if action == "batch_oracle":
            rows = body.get("rows") or []
            return 200, {
                "ok": True,
                "status": "ok",
                "error": None,
                "diff_from_row0": bool(body.get("diff_from_row0", False)),
                "rows": [
                    {
                        "index": idx,
                        "tag": r.get("tag"),
                        "ok": True,
                        "ret": idx + 10,
                        "error": None,
                        "missing_env_count": 0,
                    }
                    for idx, r in enumerate(rows)
                ],
            }
        return 400, {"ok": False, "status": "invalid_request", "error": f"unknown action {action}"}

    def start(self) -> _MockUdsJsWorker:
        parent = self
        if self.sock_path.exists():
            self.sock_path.unlink()

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                with parent._lock:
                    parent.requests.append((f"GET {self.path}", None))
                if self.path == "/health":
                    code, payload = parent._health_handler()
                    self._send_json(code, payload)
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                body = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.requests.append((f"POST {self.path}", body))
                if self.path == "/run":
                    code, payload = parent._run_handler(body)
                    self._send_json(code, payload)
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

        self._server = _UnixHTTPServer(str(self.sock_path), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass


@pytest.fixture
def sock_dir(tmp_path: Path) -> Any:
    """Provide a short socket directory safe against macOS 104-byte AF_UNIX path limits."""

    candidate = tmp_path / "socks"
    if len(str(candidate / "worker-99.sock")) < 95:
        candidate.mkdir(parents=True, exist_ok=True)
        yield candidate
        return

    short_dir = Path(tempfile.mkdtemp(prefix="w63-", dir="/tmp"))
    try:
        yield short_dir
    finally:
        shutil.rmtree(short_dir, ignore_errors=True)


def test_js_config_from_env_defaults_and_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GHIDRA_MCP_JS_ENABLED",
        "GHIDRA_MCP_JS_SOCKET_DIR",
        "GHIDRA_MCP_JS_FILES_MOUNT",
        "GHIDRA_MCP_JS_TIMEOUT_SECONDS",
        "GHIDRA_MCP_JS_MAX_INPUT_BYTES",
        "GHIDRA_MCP_JS_WORKERS",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg = JsPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.mode == "disabled"
    assert cfg.socket_dir == Path(DEFAULT_SOCKET_DIR)
    assert cfg.workers == ()
    assert cfg.files_mount == DEFAULT_FILES_MOUNT
    assert cfg.timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert cfg.max_input_bytes == DEFAULT_MAX_INPUT_BYTES

    plugin = JsPlugin.from_env()
    assert plugin.enabled is False
    st = plugin.stats()
    assert st["enabled"] is False
    assert st["status"] == "DISABLED"
    assert st["workers_total"] == 0
    assert st["success_rate"] is None

    monkeypatch.setenv("GHIDRA_MCP_JS_ENABLED", "true")
    monkeypatch.setenv("GHIDRA_MCP_JS_SOCKET_DIR", "/tmp/custom-js")
    monkeypatch.setenv("GHIDRA_MCP_JS_WORKERS", "/tmp/a.sock, /tmp/b.sock")
    monkeypatch.setenv("GHIDRA_MCP_JS_FILES_MOUNT", "/mnt/files")
    monkeypatch.setenv("GHIDRA_MCP_JS_TIMEOUT_SECONDS", "15.5")
    monkeypatch.setenv("GHIDRA_MCP_JS_MAX_INPUT_BYTES", "2097152")

    cfg2 = JsPluginConfig.from_env()
    assert cfg2.enabled is True
    assert cfg2.mode == "uds"
    assert cfg2.socket_dir == Path("/tmp/custom-js")
    assert cfg2.workers == ("/tmp/a.sock", "/tmp/b.sock")
    assert cfg2.files_mount == "/mnt/files"
    assert cfg2.timeout_seconds == 15.5
    assert cfg2.max_input_bytes == 2097152


def test_uds_worker_discovery_health_and_stats(sock_dir: Path) -> None:
    w1 = _MockUdsJsWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    w2 = _MockUdsJsWorker(sock_dir / "worker-2.sock", worker_name="worker-2").start()
    plugin = JsPlugin(JsPluginConfig(enabled=True, socket_dir=sock_dir))
    try:
        discovered = plugin.discover_workers()
        assert [s.worker_id for s in discovered] == ["worker-1", "worker-2"]

        health = asyncio.run(plugin.health_check())
        assert health["stats"]["enabled"] is True
        assert health["stats"]["status"] == "CONNECTED"
        assert health["stats"]["workers_total"] == 2
        assert health["stats"]["workers_healthy"] == 2
        assert health["stats"]["workers_busy"] == 0
        assert len(health["workers"]) == 2
        assert all(w["healthy"] is True and w["status"] == "healthy" for w in health["workers"])
        assert health["workers"][0]["detail"]["babel_available"] is True
        assert health["workers"][0]["detail"]["webcrack_available"] is True

        st = plugin.stats()
        assert st["status"] == "CONNECTED"
        assert [slot["id"] for slot in st["worker_slots"]] == ["worker-1", "worker-2"]
        assert all(slot["state"] == "idle" for slot in st["worker_slots"])
        assert st == plugin.status_summary()

        # Also verify explicit workers list discovery
        explicit_plugin = JsPlugin(
            JsPluginConfig(
                enabled=True,
                workers=(str(sock_dir / "worker-2.sock"),),
            )
        )
        try:
            assert [s.worker_id for s in explicit_plugin.discover_workers()] == ["worker-2"]
            asyncio.run(explicit_plugin.aclose())
        finally:
            explicit_plugin.close()
    finally:
        plugin.close()
        w1.stop()
        w2.stop()


def test_uds_slot_concurrency_busy_health_and_activity_tracker(sock_dir: Path) -> None:
    reset_plugin_activity_tracker()
    both_entered = threading.Barrier(2, timeout=5.0)
    release_workers = threading.Event()
    entered_count = 0
    entered_lock = threading.Lock()
    two_running = threading.Event()

    def _slow_run(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        nonlocal entered_count
        with entered_lock:
            entered_count += 1
            if entered_count == 2:
                two_running.set()
        both_entered.wait()
        release_workers.wait(timeout=5.0)
        return 200, {
            "ok": True,
            "status": "ok",
            "error": None,
            "ret": "ok",
            "missing_env": [{"path": "navigator.plugins", "kind": "get", "count": 1}],
            "call_expr": body.get("call_expr"),
        }

    w1 = _MockUdsJsWorker(sock_dir / "worker-1.sock", worker_name="worker-1", run_handler=_slow_run).start()
    w2 = _MockUdsJsWorker(sock_dir / "worker-2.sock", worker_name="worker-2", run_handler=_slow_run).start()
    plugin = JsPlugin(JsPluginConfig(enabled=True, socket_dir=sock_dir, queue_wait_seconds=2.0))

    async def _scenario() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
        t1 = asyncio.create_task(
            plugin.run_job("env_probe", {"js_path": "/files/abc/data/app1.js", "call_expr": "f1()"})
        )
        t2 = asyncio.create_task(
            plugin.run_job("env_probe", {"js_path": "/files/def/data/app2.js", "call_expr": "f2()"})
        )
        deadline = time.monotonic() + 4.0
        while not two_running.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        assert two_running.is_set(), "Expected both UDS workers to run concurrently"

        live_stats = plugin.stats()
        live_health = await plugin.health_check()
        live_activity = get_plugin_activity_tracker().snapshot()

        release_workers.set()
        results = await asyncio.gather(t1, t2)
        return results, live_stats, live_health, live_activity

    try:
        results, live_stats, live_health, live_activity = asyncio.run(_scenario())

        assert live_stats["workers_busy"] == 2
        assert {slot["state"] for slot in live_stats["worker_slots"]} == {"busy"}
        assert live_health["stats"]["workers_healthy"] == 2
        assert live_health["stats"]["workers_busy"] == 2
        assert all(w["healthy"] is True and w["status"] == "busy" for w in live_health["workers"])

        assert live_activity["active_count"] == 2
        assert {t["plugin"] for t in live_activity["active"]} == {"js"}
        assert {t["worker"] for t in live_activity["active"]} == {"worker-1", "worker-2"}
        assert {t["target"] for t in live_activity["active"]} == {"app1.js@f1()", "app2.js@f2()"}

        assert {r["worker_id"] for r in results} == {"worker-1", "worker-2"}
        final_stats = plugin.stats()
        assert final_stats["workers_busy"] == 0
        assert final_stats["calls"] == 2
        assert final_stats["errors"] == 0
        assert final_stats["success_rate"] == 100.0
        assert final_stats["avg_latency_ms"] >= 0.0
        assert final_stats["p95_latency_ms"] >= 0.0

        final_activity = get_plugin_activity_tracker().snapshot()
        assert final_activity["active_count"] == 0
        assert final_activity["recent_count"] == 2
        assert all(item["status"] == "ok" for item in final_activity["recent"])
        assert all(item["summary"] == "1 missing_env" for item in final_activity["recent"])
    finally:
        release_workers.set()
        plugin.close()
        w1.stop()
        w2.stop()


def test_audit_log_and_activity_summaries_for_ok_error_and_exception(
    sock_dir: Path, tmp_path: Path
) -> None:
    reset_plugin_activity_tracker()
    w1 = _MockUdsJsWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = JsPlugin(JsPluginConfig(enabled=True, socket_dir=sock_dir))
    empty_plugin = JsPlugin(
        JsPluginConfig(enabled=True, socket_dir=tmp_path / "empty_socks", queue_wait_seconds=0.1)
    )

    audit_dir = tmp_path / "audit"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    prev_logger = get_active_audit_logger()
    set_active_audit_logger(audit_logger)

    try:
        async def _run_calls() -> None:
            with audit_call_context(tool="js_analyze", client_name="mcp-tester"):
                r_vmp = await plugin.run_job(
                    "detect_vmp", {"js_path": "/files/111/data/vmp.js"}
                )
                assert r_vmp["ok"] is True

                r_probe_err = await plugin.run_job(
                    "env_probe", {"code": SAMPLE_JS_CODE, "call_expr": "throwWall()"}
                )
                assert r_probe_err["ok"] is False and r_probe_err["status"] == "vm_timeout"

                r_trace = await plugin.run_job(
                    "trace", {"code": SAMPLE_JS_CODE, "call_expr": "runVm(1,2)"}
                )
                assert r_trace["ok"] is True

                r_batch = await plugin.run_job(
                    "batch_oracle",
                    {"code": SAMPLE_JS_CODE, "rows": [{"tag": "r0"}, {"tag": "r1"}]},
                )
                assert r_batch["ok"] is True

                r_deob = await plugin.run_job(
                    "deobfuscate", {"code": SAMPLE_JS_CODE, "unpack": False}
                )
                assert r_deob["ok"] is True

                with pytest.raises(JsUnavailableError):
                    await empty_plugin.run_job("inspect", {"code": SAMPLE_JS_CODE})

        asyncio.run(_run_calls())

        st = plugin.stats()
        assert st["calls"] == 5
        assert st["errors"] == 1
        assert st["success_rate"] == 80.0

        snap = get_plugin_activity_tracker().snapshot()
        assert snap["active_count"] == 0
        # Most recent first: empty_plugin exception -> deobfuscate -> batch_oracle -> trace -> env_probe -> detect_vmp
        recent_tuples = [
            (item["action"], item["status"], item["summary"], item["target"], item["client_name"])
            for item in snap["recent"]
        ]
        assert recent_tuples[0][0] == "inspect" and recent_tuples[0][1] == "error"
        assert recent_tuples[1] == ("deobfuscate", "ok", "deobfuscated", "inline", "mcp-tester")
        assert recent_tuples[2] == ("batch_oracle", "ok", "2 rows", "inline", "mcp-tester")
        assert recent_tuples[3] == ("trace", "ok", "128 events", "runVm(1,2)", "mcp-tester")
        assert recent_tuples[4] == (
            "env_probe",
            "vm_timeout",
            "vm_timeout · 1 missing_env · fap_recommended",
            "throwWall()",
            "mcp-tester",
        )
        assert recent_tuples[5] == ("detect_vmp", "ok", "2 candidates", "vmp.js", "mcp-tester")

        audit_logger.flush()
        active_file = audit_dir / "active.jsonl"
        assert active_file.exists()
        records = [
            json.loads(line)
            for line in active_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        sidecar_records = [
            r for r in records if r.get("event_type") == "sidecar_call" and r.get("engine") == "js"
        ]
        assert len(sidecar_records) == 6

        ok_rec = sidecar_records[0]
        assert ok_rec["status"] == "ok"
        assert ok_rec["operation"] == "detect_vmp"
        assert ok_rec["target"] == "worker-1"
        assert ok_rec["client_name"] == "mcp-tester"
        assert "error_type" not in ok_rec

        err_rec = sidecar_records[1]
        assert err_rec["status"] == "error"
        assert err_rec["error_type"] == "vm_timeout"
        assert err_rec["error_message"] == "script execution timed out"

        exc_rec = sidecar_records[5]
        assert exc_rec["status"] == "error"
        assert exc_rec["error_type"] == "JsUnavailableError"
        assert exc_rec["error_message"]
    finally:
        set_active_audit_logger(prev_logger)
        audit_logger.close()
        plugin.close()
        empty_plugin.close()
        w1.stop()


def test_failover_circuit_breaker_and_4xx_handling(sock_dir: Path) -> None:
    w1 = _MockUdsJsWorker(
        sock_dir / "worker-1.sock",
        worker_name="worker-1",
        run_handler=lambda body: (500, {"ok": False, "error": "worker crash"}),
    ).start()
    w2 = _MockUdsJsWorker(
        sock_dir / "worker-2.sock",
        worker_name="worker-2",
        run_handler=lambda body: (
            (400, {"ok": False, "error": "syntax error"})
            if body.get("code") == "bad{"
            else (200, {"ok": True, "status": "ok", "code": "const a = 3;", "transforms_count": 1})
        ),
    ).start()

    plugin = JsPlugin(
        JsPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=1,
        breaker_cooldown_seconds=30.0,
    )
    try:
        res = asyncio.run(plugin.run_job("simplify", {"code": "const a = 1 + 2;"}))
        assert res["ok"] is True
        assert res["worker_id"] == "worker-2"

        st = plugin.stats()
        assert st["workers_open_breaker"] == 1
        assert st["status"] == "DEGRADED"
        slot_map = {s["id"]: s for s in st["worker_slots"]}
        assert slot_map["worker-1"]["state"] == "open"
        assert slot_map["worker-2"]["state"] == "idle"

        res_400 = asyncio.run(plugin.run_job("simplify", {"code": "bad{"}))
        assert res_400["ok"] is False
        assert res_400["status"] == "client_error"
        assert res_400["http_status"] == 400
        assert res_400["error"] == "syntax error"
        assert plugin.stats()["workers_open_breaker"] == 1
    finally:
        plugin.close()
        w1.stop()
        w2.stop()


def test_mcp_tool_all_nine_actions_and_input_resolution(sock_dir: Path, tmp_path: Path) -> None:
    w1 = _MockUdsJsWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = JsPlugin(
        JsPluginConfig(enabled=True, socket_dir=sock_dir, files_mount="/files")
    )
    store = FileStore(tmp_path / "files")
    stored_js = store.add_export("bundle.js", lambda s: s.write(SAMPLE_JS_CODE.encode("utf-8")))
    expected_sidecar_path = f"/files/{stored_js.file_id}/data/{stored_js.name}"

    registry = ToolRegistry(enabled_groups=("js",), max_default_tools=None)
    register_js_tools(registry, js_plugin=plugin, file_store=store)
    tool = registry.get("js_analyze")
    assert tool is not None
    assert tool.group == "js"
    assert tool.execution_lane == "control"

    async def _exercise_all() -> None:
        # 1. help
        r_help = await tool.handler(action="help")
        assert r_help["ok"] is True
        assert r_help["tool"] == "js_analyze"
        assert set(r_help["actions"].keys()) == {
            "help",
            "status",
            "inspect",
            "simplify",
            "deobfuscate",
            "detect_vmp",
            "env_probe",
            "trace",
            "batch_oracle",
        }

        # 2. status
        r_status = await tool.handler(action="status")
        assert r_status["ok"] is True
        assert r_status["stats"]["workers_healthy"] == 1

        # 3. inspect via file_id, code, js_base64, and mount-scoped js_path
        r_insp_fid = await tool.handler(action="inspect", file_id=stored_js.file_id)
        assert r_insp_fid["ok"] is True
        assert r_insp_fid["echo_js_path"] == expected_sidecar_path

        r_insp_code = await tool.handler(action="inspect", code=SAMPLE_JS_CODE)
        assert r_insp_code["ok"] is True
        assert r_insp_code["echo_has_code"] is True

        r_insp_b64 = await tool.handler(action="inspect", js_base64=SAMPLE_JS_B64)
        assert r_insp_b64["ok"] is True
        assert r_insp_b64["echo_has_b64"] is True

        r_insp_path = await tool.handler(
            action="inspect", args={"js_path": "/files/custom/data/app.js"}
        )
        assert r_insp_path["ok"] is True
        assert r_insp_path["echo_js_path"] == "/files/custom/data/app.js"

        # 4. simplify
        r_simp = await tool.handler(
            action="simplify",
            code=SAMPLE_JS_CODE,
            args={"max_chars": 4096, "max_passes": 4, "source_type": "script"},
        )
        assert r_simp["ok"] is True
        assert r_simp["transforms_count"] == 2

        # 5. deobfuscate
        r_deob = await tool.handler(
            action="deobfuscate",
            file_id=stored_js.file_id,
            args={"unpack": True, "max_chars": 8192, "fallback_simplify": True},
        )
        assert r_deob["ok"] is True
        assert r_deob["bundle_modules_count"] == 3

        # 6. detect_vmp
        r_vmp = await tool.handler(
            action="detect_vmp",
            code=SAMPLE_JS_CODE,
            args={"max_candidates": 10, "min_switch_cases": 4, "min_score": 50},
        )
        assert r_vmp["ok"] is True
        assert len(r_vmp["candidates"]) == 2

        # 7. env_probe
        r_env = await tool.handler(
            action="env_probe",
            code=SAMPLE_JS_CODE,
            args={
                "call_expr": "runVm(1, 2)",
                "env_stubs": {"navigator.userAgent": "TestUA"},
                "deterministic_env": True,
                "vm_timeout_ms": 3000,
            },
        )
        assert r_env["ok"] is True
        assert r_env["ret"] == "sig_1234"
        assert r_env["echo_env_stubs"] == {"navigator.userAgent": "TestUA"}

        # 8. trace
        r_trace = await tool.handler(
            action="trace",
            code=SAMPLE_JS_CODE,
            args={
                "call_expr": "runVm(1, 2)",
                "max_events": 10000,
                "fold_trace": True,
                "fold_max_lines": 100,
            },
        )
        assert r_trace["ok"] is True
        assert r_trace["events_count"] == 128
        assert r_trace["echo_fold_trace"] is True

        # 9. batch_oracle
        r_batch = await tool.handler(
            action="batch_oracle",
            code=SAMPLE_JS_CODE,
            args={
                "call_expr": "runVm",
                "rows": [
                    {"tag": "base", "args": [1, 2]},
                    {"tag": "alt", "args": [3, 4], "env_stubs": {"location.href": "https://a.test"}},
                ],
                "diff_from_row0": True,
                "deterministic_env": True,
            },
        )
        assert r_batch["ok"] is True
        assert r_batch["diff_from_row0"] is True
        assert len(r_batch["rows"]) == 2

    try:
        asyncio.run(_exercise_all())
    finally:
        plugin.close()
        w1.stop()


def test_duck_typed_plugin_resilience() -> None:
    """Duck-typed minimal plugin without config.max_input_bytes or health_check works cleanly."""

    calls: list[tuple[str, dict[str, Any]]] = []

    class _MinimalDuckJsPlugin:
        enabled = True
        config = SimpleNamespace(enabled=True)

        async def run_job(
            self,
            action: str,
            payload: dict[str, Any],
            *,
            timeout_seconds: float | None = None,
        ) -> dict[str, Any]:
            del timeout_seconds
            calls.append((action, dict(payload)))
            return {"ok": True, "action": action, "echo": payload}

        def stats(self) -> dict[str, Any]:
            return {
                "enabled": True,
                "workers_total": 1,
                "workers_healthy": 1,
                "worker_slots": [{"id": "js-1", "state": "idle"}],
            }

    duck = _MinimalDuckJsPlugin()
    registry = ToolRegistry(enabled_groups=("js",), max_default_tools=None)
    register_js_tools(registry, js_plugin=duck)
    handler = registry.get("js_analyze").handler

    async def _run() -> None:
        st = await handler(action="status")
        assert st["ok"] is True
        assert st["workers_healthy"] == 1
        assert st["workers"] == [{"id": "js-1", "state": "idle"}]

        res = await handler(action="inspect", code="const x = 1;")
        assert res["ok"] is True
        assert calls == [("inspect", {"code": "const x = 1;"})]

    asyncio.run(_run())


def test_sandbox_api_and_docs(sock_dir: Path, tmp_path: Path) -> None:
    w1 = _MockUdsJsWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = JsPlugin(JsPluginConfig(enabled=True, socket_dir=sock_dir))
    store = FileStore(tmp_path / "files")
    stored = store.add_export("prog.js", lambda s: s.write(SAMPLE_JS_CODE.encode("utf-8")))

    api = build_js_sandbox_api(plugin, file_store=store)
    expected_methods = {
        "inspect",
        "simplify",
        "deobfuscate",
        "detect_vmp",
        "env_probe",
        "trace",
        "batch_oracle",
        "status",
        "help",
    }
    assert set(api.keys()) == expected_methods
    assert set(JS_SANDBOX_DOCS.keys()) == {f"js.{m}" for m in expected_methods}
    for name, fn in api.items():
        assert fn.__doc__ == JS_SANDBOX_DOCS[f"js.{name}"]

    try:
        assert api["status"]()["stats"]["workers_healthy"] == 1
        assert api["help"]()["tool"] == "js_analyze"
        assert api["inspect"](stored.file_id)["ok"] is True
        assert api["simplify"](code=SAMPLE_JS_CODE, max_chars=2048)["transforms_count"] == 2
        assert api["deobfuscate"](stored.file_id, unpack=True)["bundle_modules_count"] == 3
        assert len(api["detect_vmp"](js_base64=SAMPLE_JS_B64)["candidates"]) == 2
        assert api["env_probe"](code=SAMPLE_JS_CODE, call_expr="runVm(1,2)")["ret"] == "sig_1234"
        assert api["trace"](code=SAMPLE_JS_CODE, call_expr="runVm(1,2)", fold_trace=True)["events_count"] == 128
        assert len(api["batch_oracle"](stored.file_id, [{"tag": "a", "args": [1]}])["rows"]) == 1
    finally:
        plugin.close()
        w1.stop()


def test_input_validation_errors_are_strict_and_path_free(sock_dir: Path, tmp_path: Path) -> None:
    plugin = JsPlugin(
        JsPluginConfig(enabled=True, socket_dir=sock_dir, max_input_bytes=128)
    )
    store = FileStore(tmp_path / "files")
    registry = ToolRegistry(enabled_groups=("js",), max_default_tools=None)
    register_js_tools(registry, js_plugin=plugin, file_store=store)
    handler = registry.get("js_analyze").handler

    async def _check() -> None:
        bad_cases = [
            {"action": ""},
            {"action": "unknown_action"},
            {"action": "inspect"},
            {"action": "inspect", "code": "   "},
            {"action": "inspect", "file_id": "a" * 32, "code": SAMPLE_JS_CODE},
            {"action": "inspect", "code": "x" * 200},
            {"action": "inspect", "js_base64": "!!!not-base64!!!"},
            {"action": "inspect", "js_base64": base64.b64encode(b"\xff\xfe\x00\x01").decode()},
            {"action": "inspect", "js_base64": base64.b64encode(b"a" * 200).decode()},
            {"action": "inspect", "args": {"js_path": "/etc/passwd"}},
            {"action": "inspect", "args": {"js_path": "/files/../etc/passwd"}},
            {"action": "inspect", "args": {"js_path": "/files"}},
            {"action": "inspect", "file_id": "b" * 32},
            {"action": "inspect", "code": SAMPLE_JS_CODE, "args": {"source_type": "invalid"}},
            {"action": "simplify", "code": SAMPLE_JS_CODE, "args": {"max_passes": 0}},
            {"action": "deobfuscate", "code": SAMPLE_JS_CODE, "args": {"unpack": "yes"}},
            {"action": "detect_vmp", "code": SAMPLE_JS_CODE, "args": {"min_score": -1}},
            {"action": "env_probe", "code": SAMPLE_JS_CODE, "args": {"env_stubs": ["bad"]}},
            {"action": "env_probe", "code": SAMPLE_JS_CODE, "args": {"vm_timeout_ms": 999_999}},
            {"action": "trace", "code": SAMPLE_JS_CODE, "args": {"max_events": 0}},
            {"action": "batch_oracle", "code": SAMPLE_JS_CODE, "args": {"rows": []}},
            {"action": "batch_oracle", "code": SAMPLE_JS_CODE, "args": {"rows": [{"tag": 123}]}},
            {"action": "status", "timeout_seconds": -5},
        ]
        for kwargs in bad_cases:
            with pytest.raises(ToolInputError) as exc_info:
                await handler(**kwargs)
            msg = str(exc_info.value)
            assert str(tmp_path) not in msg
            assert str(sock_dir) not in msg

    try:
        asyncio.run(_check())
    finally:
        plugin.close()
