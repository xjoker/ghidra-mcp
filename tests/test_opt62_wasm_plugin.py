"""Tests for optional WASM UDS sidecar plugin and MCP/sandbox tools (OPT-62)."""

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
from ghidra_mcp.plugin_activity import (
    get_plugin_activity_tracker,
    reset_plugin_activity_tracker,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import WorkspaceError
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.wasm_plugin_tools import (
    WASM_SANDBOX_DOCS,
    build_wasm_sandbox_api,
    register_wasm_tools,
)
from ghidra_mcp.wasm_plugin import (
    DEFAULT_FILES_MOUNT,
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_SOCKET_DIR,
    DEFAULT_TIMEOUT_SECONDS,
    WasmPlugin,
    WasmPluginConfig,
)

# Minimal valid WASM binary header: magic (\x00asm) + version 1 (\x01\x00\x00\x00)
MINIMAL_WASM_BYTES = b"\x00asm\x01\x00\x00\x00"
MINIMAL_WASM_B64 = base64.b64encode(MINIMAL_WASM_BYTES).decode("ascii")


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class _MockUdsWasmWorker:
    """Real HTTP/1.1-over-Unix-Domain-Socket mock WASM sidecar worker."""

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
            "wasmtime_available": True,
            "wabt_available": True,
            "binaryen_available": True,
        }

    def _default_run(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = body.get("action")
        if action == "inspect":
            return 200, {
                "ok": True,
                "status": "ok",
                "version": 1,
                "sections": [{"id": 1, "name": "type"}],
                "functions": [{"index": 0, "name": "add"}, {"index": 1, "name": "mul"}],
                "exports": [{"name": "add", "kind": "func", "index": 0}],
                "algorithm_certified": False,
                "echo_wasm_path": body.get("wasm_path"),
                "echo_has_b64": bool(body.get("wasm_base64")),
            }
        if action == "decompile":
            return 200, {
                "ok": True,
                "status": "ok",
                "format": body.get("format", "decompile"),
                "optimized": bool(body.get("optimize", False)),
                "function": body.get("function"),
                "code": "export function add(a:int, b:int):int { return a + b; }",
            }
        if action == "disasm":
            return 200, {
                "ok": True,
                "status": "ok",
                "function": body.get("function"),
                "disasm": "000000 func[0] <add>:\n 000001: 20 00 | local.get 0\n 000003: 6a | i32.add",
            }
        if action == "strings":
            return 200, {
                "ok": True,
                "status": "ok",
                "strings": [
                    {"offset": 1024, "offset_hex": "0x400", "segment_index": 0, "value": "flag{ok}", "length": 8}
                ],
            }
        if action == "search":
            return 200, {
                "ok": True,
                "status": "ok",
                "hits": [{"kind": "data", "offset": 1024, "hex_pattern": body.get("hex_pattern")}],
            }
        if action == "call":
            if body.get("export") == "spin":
                return 200, {
                    "ok": False,
                    "status": "fuel_exhausted",
                    "error": "fuel exhausted during call",
                    "fuel_consumed": body.get("max_fuel", 5_000_000),
                }
            return 200, {
                "ok": True,
                "status": "ok",
                "export": body.get("export"),
                "ret": 42,
                "ret_hex": "0x2a",
                "fuel_consumed": 123,
                "init_fuel_consumed": 10,
                "missing_imports": [],
                "read_memory": body.get("read_memory", []),
                "echo_args": body.get("args"),
            }
        if action == "batch_oracle":
            rows = body.get("rows") or []
            return 200, {
                "ok": True,
                "status": "ok",
                "export": body.get("export"),
                "diff_from_row0": bool(body.get("diff_from_row0", False)),
                "rows": [
                    {"index": idx, "tag": r.get("tag"), "ok": True, "ret": idx + 1, "ret_hex": hex(idx + 1)}
                    for idx, r in enumerate(rows)
                ],
            }
        if action == "memory_dump":
            return 200, {
                "ok": True,
                "status": "ok",
                "offset": body.get("offset", 0),
                "size": body.get("size", 16),
                "pages": 1,
                "hex": "00" * int(body.get("size", 16)),
                "sha256": "0" * 64,
            }
        return 400, {"ok": False, "status": "invalid_request", "error": f"unknown action {action}"}

    def start(self) -> _MockUdsWasmWorker:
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

    short_dir = Path(tempfile.mkdtemp(prefix="w62-", dir="/tmp"))
    try:
        yield short_dir
    finally:
        shutil.rmtree(short_dir, ignore_errors=True)


class _FakeWorkspace:
    def __init__(self, sources: dict[str, dict[str, Any] | None]) -> None:
        self._sources = sources

    def source_of(self, program_id: str) -> dict[str, Any] | None:
        if program_id not in self._sources:
            raise WorkspaceError("程序会话不存在")
        return self._sources[program_id]


def test_wasm_config_from_env_defaults_and_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GHIDRA_MCP_WASM_ENABLED",
        "GHIDRA_MCP_WASM_SOCKET_DIR",
        "GHIDRA_MCP_WASM_FILES_MOUNT",
        "GHIDRA_MCP_WASM_TIMEOUT_SECONDS",
        "GHIDRA_MCP_WASM_MAX_INPUT_BYTES",
        "GHIDRA_MCP_WASM_WORKERS",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg = WasmPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.mode == "disabled"
    assert cfg.socket_dir == Path(DEFAULT_SOCKET_DIR)
    assert cfg.files_mount == DEFAULT_FILES_MOUNT
    assert cfg.timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert cfg.max_input_bytes == DEFAULT_MAX_INPUT_BYTES

    plugin = WasmPlugin.from_env()
    assert plugin.enabled is False
    st = plugin.stats()
    assert st["enabled"] is False
    assert st["status"] == "DISABLED"
    assert st["workers_total"] == 0
    assert st["success_rate"] is None

    monkeypatch.setenv("GHIDRA_MCP_WASM_ENABLED", "true")
    monkeypatch.setenv("GHIDRA_MCP_WASM_SOCKET_DIR", "/tmp/custom-wasm")
    monkeypatch.setenv("GHIDRA_MCP_WASM_FILES_MOUNT", "/mnt/files")
    monkeypatch.setenv("GHIDRA_MCP_WASM_TIMEOUT_SECONDS", "12.5")
    monkeypatch.setenv("GHIDRA_MCP_WASM_MAX_INPUT_BYTES", "1048576")

    cfg2 = WasmPluginConfig.from_env()
    assert cfg2.enabled is True
    assert cfg2.mode == "uds"
    assert cfg2.socket_dir == Path("/tmp/custom-wasm")
    assert cfg2.files_mount == "/mnt/files"
    assert cfg2.timeout_seconds == 12.5
    assert cfg2.max_input_bytes == 1048576


def test_uds_worker_discovery_health_and_stats(sock_dir: Path) -> None:
    w1 = _MockUdsWasmWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    w2 = _MockUdsWasmWorker(sock_dir / "worker-2.sock", worker_name="worker-2").start()
    plugin = WasmPlugin(WasmPluginConfig(enabled=True, socket_dir=sock_dir))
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
        assert health["workers"][0]["detail"]["wasmtime_available"] is True

        st = plugin.stats()
        assert st["status"] == "CONNECTED"
        assert [slot["id"] for slot in st["worker_slots"]] == ["worker-1", "worker-2"]
        assert all(slot["state"] == "idle" for slot in st["worker_slots"])
        assert st == plugin.status_summary()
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
            "ret": 0x1337,
            "ret_hex": "0x1337",
            "fuel_consumed": 77,
            "export": body.get("export"),
        }

    w1 = _MockUdsWasmWorker(sock_dir / "worker-1.sock", worker_name="worker-1", run_handler=_slow_run).start()
    w2 = _MockUdsWasmWorker(sock_dir / "worker-2.sock", worker_name="worker-2", run_handler=_slow_run).start()
    plugin = WasmPlugin(WasmPluginConfig(enabled=True, socket_dir=sock_dir, queue_wait_seconds=2.0))

    async def _scenario() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
        t1 = asyncio.create_task(
            plugin.run_job("call", {"wasm_path": "/files/abc/data/mod1.wasm", "export": "f1"})
        )
        t2 = asyncio.create_task(
            plugin.run_job("call", {"wasm_path": "/files/def/data/mod2.wasm", "export": "f2"})
        )
        # Wait until both workers are concurrently inside /run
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

        # Both workers were concurrently busy
        assert live_stats["workers_busy"] == 2
        assert {slot["state"] for slot in live_stats["worker_slots"]} == {"busy"}
        # Busy-aware health check reports healthy=True, status="busy" without false unhealthy
        assert live_health["stats"]["workers_healthy"] == 2
        assert live_health["stats"]["workers_busy"] == 2
        assert all(w["healthy"] is True and w["status"] == "busy" for w in live_health["workers"])
        # PluginActivityTracker captured both active tasks with assigned workers
        assert live_activity["active_count"] == 2
        assert {t["plugin"] for t in live_activity["active"]} == {"wasm"}
        assert {t["worker"] for t in live_activity["active"]} == {"worker-1", "worker-2"}
        assert {t["target"] for t in live_activity["active"]} == {"mod1.wasm@f1", "mod2.wasm@f2"}

        # After completion: slots released, metrics recorded, activity moved to recent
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
        assert all(item["summary"] == "ret=0x1337 · 77 fuel" for item in final_activity["recent"])
    finally:
        release_workers.set()
        plugin.close()
        w1.stop()
        w2.stop()


def test_audit_log_and_activity_summaries_for_ok_and_error(sock_dir: Path, tmp_path: Path) -> None:
    reset_plugin_activity_tracker()
    w1 = _MockUdsWasmWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = WasmPlugin(WasmPluginConfig(enabled=True, socket_dir=sock_dir))

    audit_dir = tmp_path / "audit"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    prev_logger = get_active_audit_logger()
    set_active_audit_logger(audit_logger)

    try:
        async def _run_calls() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
            with audit_call_context(tool="wasm_analyze", client_name="mcp-tester"):
                r_ok = await plugin.run_job(
                    "call", {"wasm_path": "/files/111/data/target.wasm", "export": "add", "args": [19, 23]}
                )
                r_err = await plugin.run_job(
                    "call", {"wasm_base64": MINIMAL_WASM_B64, "export": "spin", "max_fuel": 100}
                )
                r_insp = await plugin.run_job("inspect", {"wasm_base64": MINIMAL_WASM_B64})
                r_batch = await plugin.run_job(
                    "batch_oracle",
                    {"wasm_base64": MINIMAL_WASM_B64, "export": "add", "rows": [{"args": [1]}, {"args": [2]}]},
                )
            return r_ok, r_err, r_insp, r_batch

        r_ok, r_err, r_insp, r_batch = asyncio.run(_run_calls())
        assert r_ok["ok"] is True and r_ok["ret_hex"] == "0x2a"
        assert r_err["ok"] is False and r_err["status"] == "fuel_exhausted"
        assert r_insp["ok"] is True
        assert r_batch["ok"] is True

        st = plugin.stats()
        assert st["calls"] == 4
        assert st["errors"] == 1
        assert st["success_rate"] == 75.0

        snap = get_plugin_activity_tracker().snapshot()
        assert snap["active_count"] == 0
        recent_by_action = [(item["action"], item["status"], item["summary"], item["target"], item["client_name"]) for item in snap["recent"]]
        # Most recent first
        assert recent_by_action[0] == ("batch_oracle", "ok", "2 rows", "add", "mcp-tester")
        assert recent_by_action[1] == ("inspect", "ok", "2 funcs", "inline", "mcp-tester")
        assert recent_by_action[2] == ("call", "fuel_exhausted", "fuel_exhausted · 100 fuel", "spin", "mcp-tester")
        assert recent_by_action[3] == ("call", "ok", "ret=0x2a · 123 fuel", "target.wasm@add", "mcp-tester")

        audit_logger.flush()
        active_file = audit_dir / "active.jsonl"
        assert active_file.exists()
        records = [json.loads(line) for line in active_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        sidecar_records = [r for r in records if r.get("event_type") == "sidecar_call" and r.get("engine") == "wasm"]
        assert len(sidecar_records) == 4

        ok_rec = sidecar_records[0]
        assert ok_rec["status"] == "ok"
        assert ok_rec["operation"] == "call"
        assert ok_rec["target"] == "worker-1"
        assert ok_rec["client_name"] == "mcp-tester"
        assert "error_type" not in ok_rec

        err_rec = sidecar_records[1]
        assert err_rec["status"] == "error"
        assert err_rec["error_type"] == "fuel_exhausted"
        assert err_rec["error_message"] == "fuel exhausted during call"
    finally:
        set_active_audit_logger(prev_logger)
        audit_logger.close()
        plugin.close()
        w1.stop()


def test_failover_circuit_breaker_and_4xx_handling(sock_dir: Path) -> None:
    w1 = _MockUdsWasmWorker(
        sock_dir / "worker-1.sock",
        worker_name="worker-1",
        run_handler=lambda body: (500, {"ok": False, "error": "internal crash"}),
    ).start()
    w2 = _MockUdsWasmWorker(
        sock_dir / "worker-2.sock",
        worker_name="worker-2",
        run_handler=lambda body: (
            (400, {"ok": False, "error": "bad export"})
            if body.get("export") == "bad"
            else (200, {"ok": True, "status": "ok", "ret": 7, "ret_hex": "0x7"})
        ),
    ).start()

    plugin = WasmPlugin(
        WasmPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=1,
        breaker_cooldown_seconds=30.0,
    )
    try:
        # First job hits worker-1 (500), trips worker-1 breaker, fails over to worker-2 (200)
        res = asyncio.run(plugin.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "ok_fn"}))
        assert res["ok"] is True
        assert res["worker_id"] == "worker-2"

        st = plugin.stats()
        assert st["workers_open_breaker"] == 1
        assert st["status"] == "DEGRADED"
        slot_map = {s["id"]: s for s in st["worker_slots"]}
        assert slot_map["worker-1"]["state"] == "open"
        assert slot_map["worker-2"]["state"] == "idle"

        # 400 on worker-2 returns client_error without tripping worker-2 breaker
        res_400 = asyncio.run(plugin.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "bad"}))
        assert res_400["ok"] is False
        assert res_400["status"] == "client_error"
        assert res_400["http_status"] == 400
        assert res_400["error"] == "bad export"
        assert plugin.stats()["workers_open_breaker"] == 1
    finally:
        plugin.close()
        w1.stop()
        w2.stop()


def test_mcp_tool_all_ten_actions_and_input_resolution(sock_dir: Path, tmp_path: Path) -> None:
    w1 = _MockUdsWasmWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = WasmPlugin(
        WasmPluginConfig(enabled=True, socket_dir=sock_dir, files_mount="/files")
    )
    store = FileStore(tmp_path / "files")
    stored_wasm = store.add_export("sample.wasm", lambda s: s.write(MINIMAL_WASM_BYTES))
    expected_sidecar_path = f"/files/{stored_wasm.file_id}/data/{stored_wasm.name}"

    ws = _FakeWorkspace(
        {
            "prog_wasm": {"file_id": stored_wasm.file_id, "member": None},
            "prog_no_file": None,
        }
    )

    registry = ToolRegistry(enabled_groups=("wasm",), max_default_tools=None)
    register_wasm_tools(registry, wasm_plugin=plugin, file_store=store, workspace=ws)
    tool = registry.get("wasm_analyze")
    assert tool.group == "wasm"
    assert tool.execution_lane == "control"

    async def _exercise_all() -> None:
        # 1. help
        r_help = await tool.handler(action="help")
        assert r_help["ok"] is True
        assert set(r_help["actions"].keys()) == {
            "help",
            "status",
            "inspect",
            "decompile",
            "disasm",
            "strings",
            "search",
            "call",
            "batch_oracle",
            "memory_dump",
        }

        # 2. status
        r_status = await tool.handler(action="status")
        assert r_status["ok"] is True
        assert r_status["stats"]["workers_healthy"] == 1

        # 3. inspect via file_id
        r_inspect_fid = await tool.handler(action="inspect", file_id=stored_wasm.file_id)
        assert r_inspect_fid["ok"] is True
        assert r_inspect_fid["echo_wasm_path"] == expected_sidecar_path

        # inspect via program_id
        r_inspect_pid = await tool.handler(action="inspect", program_id="prog_wasm")
        assert r_inspect_pid["ok"] is True
        assert r_inspect_pid["echo_wasm_path"] == expected_sidecar_path

        # inspect via wasm_base64
        r_inspect_b64 = await tool.handler(action="inspect", wasm_base64=MINIMAL_WASM_B64)
        assert r_inspect_b64["ok"] is True
        assert r_inspect_b64["echo_has_b64"] is True

        # 4. decompile
        r_dec = await tool.handler(
            action="decompile",
            file_id=stored_wasm.file_id,
            function="add",
            args={"optimize": True, "format": "wat", "max_chars": 8192},
        )
        assert r_dec["ok"] is True
        assert r_dec["optimized"] is True
        assert r_dec["format"] == "wat"
        assert r_dec["function"] == "add"

        # 5. disasm
        r_dis = await tool.handler(
            action="disasm",
            file_id=stored_wasm.file_id,
            function="add",
            args={"max_lines": 100, "max_insns": 200},
        )
        assert r_dis["ok"] is True
        assert "i32.add" in r_dis["disasm"]

        # 6. strings
        r_str = await tool.handler(
            action="strings",
            file_id=stored_wasm.file_id,
            args={"min_length": 4, "contains": "flag", "limit": 50},
        )
        assert r_str["ok"] is True
        assert r_str["strings"][0]["value"] == "flag{ok}"

        # 7. search
        r_search = await tool.handler(
            action="search",
            file_id=stored_wasm.file_id,
            args={"hex_pattern": "DE AD BE EF", "limit": 20},
        )
        assert r_search["ok"] is True
        assert r_search["hits"][0]["hex_pattern"] == "deadbeef"

        # 8. call
        r_call = await tool.handler(
            action="call",
            file_id=stored_wasm.file_id,
            export="add",
            args={
                "args": [19, {"type": "i32", "value": 23}],
                "memory_writes": [{"offset": "0x100", "hex": "01020304"}],
                "read_memory": [{"offset": 256, "size": 4}],
                "max_fuel": 500_000,
                "init_max_fuel": 1_000_000,
                "auto_stub": True,
                "import_stubs": {"env.rand": 42},
            },
        )
        assert r_call["ok"] is True
        assert r_call["ret"] == 42
        assert r_call["echo_args"] == [19, {"type": "i32", "value": 23}]

        # 9. batch_oracle
        r_batch = await tool.handler(
            action="batch_oracle",
            file_id=stored_wasm.file_id,
            export="add",
            args={
                "rows": [
                    {"tag": "base", "args": [1, 2]},
                    {"tag": "alt", "args": [3, 4]},
                ],
                "diff_from_row0": True,
            },
        )
        assert r_batch["ok"] is True
        assert r_batch["diff_from_row0"] is True
        assert len(r_batch["rows"]) == 2

        # 10. memory_dump
        r_mem = await tool.handler(
            action="memory_dump",
            file_id=stored_wasm.file_id,
            args={"offset": "0x0", "size": 32},
        )
        assert r_mem["ok"] is True
        assert r_mem["size"] == 32
        assert len(r_mem["hex"]) == 64

    try:
        asyncio.run(_exercise_all())
    finally:
        plugin.close()
        w1.stop()


def test_sandbox_api_and_docs(sock_dir: Path, tmp_path: Path) -> None:
    w1 = _MockUdsWasmWorker(sock_dir / "worker-1.sock", worker_name="worker-1").start()
    plugin = WasmPlugin(WasmPluginConfig(enabled=True, socket_dir=sock_dir))
    store = FileStore(tmp_path / "files")
    stored = store.add_export("prog.wasm", lambda s: s.write(MINIMAL_WASM_BYTES))

    api = build_wasm_sandbox_api(plugin, file_store=store)
    expected_methods = {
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
    }
    assert set(api.keys()) == expected_methods
    assert set(WASM_SANDBOX_DOCS.keys()) == {f"wasm.{m}" for m in expected_methods}
    for name, fn in api.items():
        assert fn.__doc__ == WASM_SANDBOX_DOCS[f"wasm.{name}"]

    try:
        assert api["status"]()["stats"]["workers_healthy"] == 1
        assert api["help"]()["tool"] == "wasm_analyze"
        assert api["inspect"](stored.file_id)["ok"] is True
        assert api["decompile"](stored.file_id, function="add", optimize=True)["optimized"] is True
        assert api["disasm"](stored.file_id, function="add")["ok"] is True
        assert api["strings"](stored.file_id, min_length=4)["ok"] is True
        assert api["search"](stored.file_id, hex_pattern="deadbeef")["ok"] is True
        assert api["call"](stored.file_id, "add", args=[1, 2])["ret"] == 42
        assert api["batch_oracle"](stored.file_id, "add", [{"args": [1, 2]}])["ok"] is True
        assert api["memory_dump"](wasm_base64=MINIMAL_WASM_B64, offset=0, size=16)["size"] == 16
    finally:
        plugin.close()
        w1.stop()


def test_input_validation_errors_are_strict_and_path_free(sock_dir: Path, tmp_path: Path) -> None:
    plugin = WasmPlugin(
        WasmPluginConfig(enabled=True, socket_dir=sock_dir, max_input_bytes=128)
    )
    store = FileStore(tmp_path / "files")
    ws = _FakeWorkspace({"no_file": None})
    registry = ToolRegistry(enabled_groups=("wasm",), max_default_tools=None)
    register_wasm_tools(registry, wasm_plugin=plugin, file_store=store, workspace=ws)
    handler = registry.get("wasm_analyze").handler

    async def _check() -> None:
        bad_cases = [
            {"action": ""},
            {"action": "unknown_action"},
            {"action": "inspect"},
            {"action": "inspect", "file_id": "a" * 32, "wasm_base64": MINIMAL_WASM_B64},
            {"action": "inspect", "wasm_base64": "!!!not-base64!!!"},
            {"action": "inspect", "wasm_base64": base64.b64encode(b"\x7fELF\x00\x00\x00\x00").decode()},
            {"action": "inspect", "wasm_base64": base64.b64encode(MINIMAL_WASM_BYTES + b"\x00" * 200).decode()},
            {"action": "inspect", "args": {"wasm_path": "/etc/passwd"}},
            {"action": "inspect", "args": {"wasm_path": "/files/../etc/passwd"}},
            {"action": "inspect", "program_id": "missing_prog"},
            {"action": "inspect", "program_id": "no_file"},
            {"action": "search", "wasm_base64": MINIMAL_WASM_B64},
            {"action": "search", "wasm_base64": MINIMAL_WASM_B64, "args": {"hex_pattern": "zz"}},
            {"action": "call", "wasm_base64": MINIMAL_WASM_B64},
            {"action": "call", "wasm_base64": MINIMAL_WASM_B64, "export": "add", "args": {"args": [True]}},
            {"action": "batch_oracle", "wasm_base64": MINIMAL_WASM_B64, "export": "add", "args": {"rows": []}},
            {"action": "decompile", "wasm_base64": MINIMAL_WASM_B64, "args": {"format": "invalid"}},
            {"action": "memory_dump", "wasm_base64": MINIMAL_WASM_B64, "args": {"offset": -1}},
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
