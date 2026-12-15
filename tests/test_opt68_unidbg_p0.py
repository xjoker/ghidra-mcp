"""OPT-68 Unidbg P0-1 & P0-5 root-cause regression tests.

Covers:
1. Dual-track timeout sync between outer ``timeout_seconds`` and ``limits.timeout_ms``.
2. Zombie worker isolation on ``ReadTimeout`` / transport failure & ``/health`` busy gating.
3. Sidecar audit crash telemetry logging real ``worker_id`` instead of ``target="call"``.
4. Top-level / ``pre_state`` ``auto_map`` propagation into ``memory_writes`` + SAF-48 errors.
5. Unidbg Docker/Compose memory headroom & RSS recycle configuration.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from http import HTTPStatus
import json
from pathlib import Path
import tempfile
from typing import Any

import httpx
import pytest

from ghidra_mcp import unidbg_plugin as unidbg_plugin_mod
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _dispatch_unidbg_action,
    build_emu_sandbox_api,
    register_unidbg_plugin_tools,
)
from ghidra_mcp.unidbg_plugin import (
    MAX_TIMEOUT_SECONDS,
    UnidbgPlugin,
    UnidbgPluginConfig,
    UnidbgUnavailableError,
    UnidbgWorkerError,
)


class AsyncMockUdsWorker:
    """Minimal asyncio UDS HTTP/1.1 mock worker supporting async handlers & delayed responses."""

    def __init__(
        self,
        sock_path: Path,
        handler: Callable[[str, str, dict[str, Any] | None], Any],
    ) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        self.sock_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.sock_path))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.sock_path.unlink(missing_ok=True)

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return

        lines = raw_head.decode("utf-8", errors="replace").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0]
        path = parts[1] if len(parts) > 1 else "/"
        content_length = 0
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
        body_data: dict[str, Any] | None = None
        if content_length > 0:
            raw_body = await reader.readexactly(content_length)
            body_data = json.loads(raw_body.decode("utf-8"))

        self.requests.append((method, path, body_data))
        outcome = self.handler(method, path, body_data)
        if asyncio.iscoroutine(outcome):
            outcome = await outcome
        status_code, resp_body = outcome

        if status_code == 0:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
            return

        payload = json.dumps(resp_body or {}, ensure_ascii=False).encode("utf-8")
        header = (
            f"HTTP/1.1 {status_code} {HTTPStatus(status_code).phrase}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        try:
            writer.write(header + payload)
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass


@pytest.fixture()
def uds_dir(tmp_path: Path) -> Iterator[Path]:
    candidate = tmp_path / "ipc"
    if len(str(candidate)) <= 80:
        candidate.mkdir(parents=True, exist_ok=True)
        yield candidate
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="u68_") as short_dir:
        yield Path(short_dir)


# ------------------------------------------------------------------ 1. Dual-track timeout sync


def test_dual_track_timeout_sync_derives_and_clamps(uds_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured_timeouts: list[float] = []
    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "busy": False}
        assert isinstance(body, dict)
        captured_specs.append(body)
        return 200, {"ok": True, "status": "ok", "result": {"int_value": 1}}

    async def _run() -> None:
        w1 = AsyncMockUdsWorker(uds_dir / "worker-1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=30.0, queue_wait_seconds=1.0)
            )
            orig_build = plugin._build_client

            def _spy_build(slot: Any, timeout_seconds: float, *, read_margin: float = 0.0) -> httpx.AsyncClient:
                captured_timeouts.append(timeout_seconds)
                return orig_build(slot, timeout_seconds, read_margin=read_margin)

            monkeypatch.setattr(plugin, "_build_client", _spy_build)

            # Case 1: timeout_seconds omitted, limits.timeout_ms=110000 -> derive outer=110.0s, keep 110000ms
            await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"max_insns": 60_000_000, "timeout_ms": 110_000},
                timeout_seconds=None,
            )
            assert captured_timeouts[-1] == pytest.approx(110.0)
            assert captured_specs[-1]["limits"]["timeout_ms"] == 110_000

            # Case 2: timeout_seconds omitted, limits.timeout_ms exceeds MAX_TIMEOUT_SECONDS -> clamp both
            await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"timeout_ms": 500_000},
                timeout_seconds=None,
            )
            assert captured_timeouts[-1] == pytest.approx(MAX_TIMEOUT_SECONDS)
            assert captured_specs[-1]["limits"]["timeout_ms"] == int(MAX_TIMEOUT_SECONDS * 1000)

            # Case 3: outer timeout_seconds=15.0 smaller than limits.timeout_ms=110000 -> clamp limits.timeout_ms to 15000
            await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"timeout_ms": 110_000},
                timeout_seconds=15.0,
            )
            assert captured_timeouts[-1] == pytest.approx(15.0)
            assert captured_specs[-1]["limits"]["timeout_ms"] == 15_000

            # Case 4: outer timeout_seconds=30.0 larger than limits.timeout_ms=5000 -> preserve smaller 5000ms
            await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"timeout_ms": 5_000},
                timeout_seconds=30.0,
            )
            assert captured_timeouts[-1] == pytest.approx(30.0)
            assert captured_specs[-1]["limits"]["timeout_ms"] == 5_000

            # Case 5: direct UnidbgPlugin.execute_job enforces same invariant
            await plugin.execute_job(
                {"action": "call", "target": "/files/a.so", "entry": "0x1000", "limits": {"timeout_ms": 95_000}},
                timeout_seconds=None,
            )
            assert captured_timeouts[-1] == pytest.approx(95.0)
            assert captured_specs[-1]["limits"]["timeout_ms"] == 95_000

            await plugin.execute_job(
                {"action": "call", "target": "/files/a.so", "entry": "0x1000", "limits": {"timeout_ms": 95_000}},
                timeout_seconds=12.0,
            )
            assert captured_timeouts[-1] == pytest.approx(12.0)
            assert captured_specs[-1]["limits"]["timeout_ms"] == 12_000
        finally:
            await w1.stop()

    asyncio.run(_run())


def test_timeout_validation_saf48_literal_errors(uds_dir: Path) -> None:
    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))
    bad_token = "/secret/host/path/bad_timeout"
    for kwargs in (
        {"timeout_seconds": -5.0},
        {"timeout_seconds": True},
        {"timeout_seconds": float("nan")},
        {"limits": {"timeout_ms": -100}},
        {"limits": {"timeout_ms": True}},
        {"limits": {"timeout_ms": bad_token}},
    ):
        with pytest.raises(ToolInputError) as ei:
            asyncio.run(
                _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="call", target="/files/a.so", entry="0x1000", **kwargs,
                )
            )
        assert bad_token not in str(ei.value)
        assert "/secret" not in str(ei.value)


# ------------------------------------------------------------------ 2. Zombie worker prevention


def test_read_timeout_isolates_zombie_worker_until_health_idle(uds_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = {"t": 100.0}
    w1_state = {"hang": True, "remote_busy": True}

    def _clock() -> float:
        return now["t"]

    async def _w1_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "busy": w1_state["remote_busy"]}
        if w1_state["hang"]:
            await asyncio.sleep(0.5)
        return 200, {"ok": True, "status": "ok", "worker": "w1"}

    def _w2_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "busy": False}
        return 200, {"ok": True, "status": "ok", "worker": "w2"}

    async def _run() -> None:
        w1 = AsyncMockUdsWorker(uds_dir / "worker-1.sock", _w1_handler)
        w2 = AsyncMockUdsWorker(uds_dir / "worker-2.sock", _w2_handler)
        await w1.start()
        await w2.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=1.0, queue_wait_seconds=0.15),
                breaker_threshold=3,
                timeout_cooldown_seconds=5.0,
                clock=_clock,
            )
            # Tighten read timeout to trigger httpx.ReadTimeout deterministically without waiting 5+ seconds
            monkeypatch.setattr(unidbg_plugin_mod, "CLIENT_TIMEOUT_MARGIN_SECONDS", 0.0)
            orig_build = plugin._build_client

            def _fast_timeout_client(slot: Any, timeout_seconds: float, *, read_margin: float = 0.0) -> httpx.AsyncClient:
                if slot.worker_id == "worker-1" and w1_state["hang"] and read_margin == 0.0:
                    return httpx.AsyncClient(
                        transport=httpx.AsyncHTTPTransport(uds=str(slot.sock_path)),
                        base_url=slot.base_url,
                        timeout=httpx.Timeout(connect=1.0, read=0.08, write=1.0, pool=1.0),
                    )
                return orig_build(slot, timeout_seconds, read_margin=read_margin)

            monkeypatch.setattr(plugin, "_build_client", _fast_timeout_client)

            # 1. First request hits worker-1 and triggers httpx.ReadTimeout
            res1 = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
            assert res1["ok"] is False
            assert res1["status"] == "timeout"
            assert res1["worker_id"] == "worker-1"

            # worker-1 must NOT be considered healthy idle immediately after ReadTimeout
            stats = plugin.stats()
            assert stats["workers_healthy"] == 1
            assert stats["workers_unhealthy"] == 1

            # 2. Next requests route strictly to healthy worker-2, never hammering zombie worker-1
            for _ in range(3):
                r_ok = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
                assert r_ok["ok"] is True
                assert r_ok["worker_id"] == "worker-2"

            # 3. Stop worker-2 so only zombie worker-1 remains; during cooldown & while remote_busy=True, must NOT reuse!
            await w2.stop()
            w1_state["hang"] = False
            with pytest.raises(UnidbgUnavailableError):
                await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})

            # Advance past cooldown: /health probe runs, sees busy=True -> STILL refuses reuse!
            now["t"] += 6.0
            with pytest.raises(UnidbgUnavailableError):
                await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})

            # health_check must honestly report remote busy worker as unhealthy/busy
            hc = await plugin.health_check()
            by_id = {w["worker_id"]: w for w in hc["workers"]}
            assert by_id["worker-1"]["busy"] is True
            assert by_id["worker-1"]["healthy"] is False
            assert by_id["worker-1"]["reason"] == "worker_busy_remote_job"

            # 4. Zombie job completes -> /health reports busy=False -> worker-1 recovers cleanly!
            w1_state["remote_busy"] = False
            now["t"] += 1.0
            recovered = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
            assert recovered["ok"] is True
            assert recovered["worker_id"] == "worker-1"
            assert plugin.stats()["workers_healthy"] == 1
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ 3. Crash audit target logging


def test_crash_audit_logs_actual_worker_id_not_action_name(
    uds_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_records: list[dict[str, Any]] = []

    def _capture_audit(**kwargs: Any) -> None:
        audit_records.append(kwargs)

    monkeypatch.setattr(unidbg_plugin_mod, "record_sidecar_audit", _capture_audit)

    def _drop_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        return 0, None

    async def _run() -> None:
        w1 = AsyncMockUdsWorker(uds_dir / "worker-1.sock", _drop_handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=0.1),
                breaker_threshold=5,
                quarantine_crash_threshold=5,
            )
            with pytest.raises(UnidbgWorkerError) as ei:
                await plugin.execute_job(
                    {"action": "call", "target": "/files/big.bin", "entry": "0x1000", "backend": "unicorn2"}
                )
            assert ei.value.worker_id == "worker-1"
            assert len(audit_records) == 1
            rec = audit_records[0]
            assert rec["engine"] == "unidbg"
            assert rec["operation"] == "call"
            assert rec["target"] == "worker-1"
            assert rec["target"] != "call"
            assert rec["status"] == "error"
            assert rec["error_type"] == "UnidbgWorkerError"
        finally:
            await w1.stop()

        # When no workers exist at all, audit target falls back to "pool", never the action name
        audit_records.clear()
        empty_plugin = UnidbgPlugin(
            UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=0.06)
        )
        with pytest.raises(UnidbgUnavailableError):
            await empty_plugin.execute_job({"action": "call", "target": "/files/big.bin", "entry": "0x1000"})
        assert len(audit_records) == 1
        assert audit_records[0]["target"] == "pool"
        assert audit_records[0]["operation"] == "call"

    asyncio.run(_run())


# ------------------------------------------------------------------ 4. auto_map schema alignment & SAF-48


def test_top_level_and_pre_state_auto_map_propagation(uds_dir: Path) -> None:
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "busy": False}
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok", "result": {"int_value": 42}}

    async def _run() -> None:
        w1 = AsyncMockUdsWorker(uds_dir / "worker-1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry()
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin)
            tool = registry.get("unidbg_emulate")

            # 1. args={"auto_map": True, "memory_writes": [...]} propagates to entries without explicit auto_map
            #    while preserving explicit per-entry auto_map=False
            r1 = await tool.handler(
                action="call", target="/files/ios_bin", platform="ios", arch="arm64", entry="0x1000",
                args={
                    "auto_map": True,
                    "memory_writes": [
                        {"address": "0x11a854000", "value": "hello"},
                        {"address": "0x11a858000", "value_hex": "deadbeef", "auto_map": False},
                    ],
                    "pre_state": {
                        "memory_writes": [{"address": "0x11a85c000", "value_hex": "cafebabe"}],
                    },
                },
            )
            assert r1["ok"] is True
            s1 = seen_specs[-1]
            assert s1["auto_map"] is True
            assert s1["memory_writes"][0]["auto_map"] is True
            assert s1["memory_writes"][1]["auto_map"] is False
            assert s1["pre_state"]["memory_writes"][0]["auto_map"] is True

            # 2. Top-level kwarg auto_map=True works directly on unidbg_emulate
            r2 = await tool.handler(
                action="call", target="/files/ios_bin", platform="ios", arch="arm64", entry="0x1000",
                auto_map=True,
                args={"memory_writes": [{"address": "0x11a860000", "value_hex": "01020304"}]},
            )
            assert r2["ok"] is True
            assert seen_specs[-1]["memory_writes"][0]["auto_map"] is True

            # 3. pre_state.auto_map overrides top-level auto_map=False
            r3 = await tool.handler(
                action="call", target="/files/ios_bin", platform="ios", arch="arm64", entry="0x1000",
                auto_map=False,
                args={
                    "pre_state": {
                        "auto_map": True,
                        "memory_writes": [{"address": "0x11a864000", "value_hex": "aabbccdd"}],
                    }
                },
            )
            assert r3["ok"] is True
            assert seen_specs[-1]["pre_state"]["auto_map"] is True
            assert seen_specs[-1]["pre_state"]["memory_writes"][0]["auto_map"] is True

            # 4. Sandbox emu.call(..., auto_map=True) works too
            emu_api = build_emu_sandbox_api(plugin, workspace=None)
            r4 = await asyncio.to_thread(
                emu_api["call"],
                target="/files/ios_bin", platform="ios", arch="arm64", entry="0x1000",
                auto_map=True,
                args={"memory_writes": [{"address": "0x11a868000", "value_hex": "11223344"}]},
            )
            assert r4["ok"] is True
            assert seen_specs[-1]["memory_writes"][0]["auto_map"] is True

            # 5. Non-boolean auto_map / pre_state.auto_map raises SAF-48 literal-only ToolInputError
            secret_path = "/Users/secret/bad_bool"
            with pytest.raises(ToolInputError) as ei1:
                await tool.handler(
                    action="call", target="/files/ios_bin", entry="0x1000",
                    args={"auto_map": secret_path},
                )
            assert secret_path not in str(ei1.value)
            assert "auto_map 必须为布尔值" in str(ei1.value)

            with pytest.raises(ToolInputError) as ei2:
                await tool.handler(
                    action="call", target="/files/ios_bin", entry="0x1000",
                    args={"pre_state": {"auto_map": secret_path}},
                )
            assert secret_path not in str(ei2.value)
            assert "pre_state.auto_map 必须为布尔值" in str(ei2.value)
        finally:
            await w1.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ 5. Docker / Compose memory headroom


def test_unidbg_docker_memory_headroom_and_rss_recycle_config() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    compose_text = (repo_root / "docker-compose.unidbg.yml").read_text(encoding="utf-8")
    dockerfile_text = (repo_root / "sidecar" / "unidbg" / "Dockerfile").read_text(encoding="utf-8")

    assert "mem_limit: 2g" not in compose_text
    assert "4g" in compose_text
    assert "UNIDBG_MAX_RSS_MB" in compose_text
    assert "-Xmx768m" in dockerfile_text
    assert "-XX:MaxDirectMemorySize=256m" in dockerfile_text
    assert "UNIDBG_MAX_RSS_MB=2560" in dockerfile_text
