"""unidbg-sidecar Python 插件与工具契约测试（含真实本地 UDS asyncio HTTP mock worker）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from http import HTTPStatus
import json
from pathlib import Path
import tempfile
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    build_emu_sandbox_api,
    register_unidbg_plugin_tools,
)
from ghidra_mcp.unidbg_plugin import (
    UnidbgPlugin,
    UnidbgPluginConfig,
    UnidbgUnavailableError,
    UnidbgWorkerError,
)


class MockUdsWorkerServer:
    """最小真实 asyncio Unix Domain Socket HTTP/1.1 mock worker。"""

    def __init__(
        self,
        sock_path: Path,
        handler: Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any] | None]],
    ) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            self.sock_path.unlink()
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

        head_text = raw_head.decode("utf-8", errors="replace")
        lines = head_text.split("\r\n")
        request_line = lines[0].split(" ")
        method = request_line[0]
        path = request_line[1] if len(request_line) > 1 else "/"

        content_length = 0
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())

        body_data: dict[str, Any] | None = None
        if content_length > 0:
            raw_body = await reader.readexactly(content_length)
            body_data = json.loads(raw_body.decode("utf-8"))

        self.requests.append((method, path, body_data))
        status_code, resp_body = self.handler(method, path, body_data)

        if status_code == 0:
            # 模拟 worker SIGSEGV 立即断连
            writer.close()
            await writer.wait_closed()
            return

        payload = json.dumps(resp_body or {}, ensure_ascii=False).encode("utf-8")
        reason = HTTPStatus(status_code).phrase
        header = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        writer.write(header + payload)
        await writer.drain()
        writer.close()
        await writer.wait_closed()


@pytest.fixture()
def uds_dir(tmp_path: Path) -> Iterator[Path]:
    """返回长度受控的 UDS 目录（规避 macOS AF_UNIX 104 字节路径上限）。"""

    candidate = tmp_path / "ipc"
    if len(str(candidate)) <= 80:
        candidate.mkdir(parents=True, exist_ok=True)
        yield candidate
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="u_") as short_dir:
        yield Path(short_dir)


# ------------------------------------------------------------------ config tests


def test_config_disabled_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for var in (
        "GHIDRA_MCP_UNIDBG_ENABLED",
        "GHIDRA_MCP_UNIDBG_SOCKET_DIR",
        "GHIDRA_MCP_UNIDBG_URL",
        "GHIDRA_MCP_UNIDBG_FILES_MOUNT",
        "GHIDRA_MCP_UNIDBG_OUTBOX",
        "GHIDRA_MCP_UNIDBG_RULES_DIR",
        "GHIDRA_MCP_UNIDBG_TIMEOUT_SECONDS",
        "GHIDRA_MCP_UNIDBG_QUEUE_WAIT_SECONDS",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = UnidbgPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.mode == "disabled"
    assert cfg.files_mount == "/files"
    assert cfg.timeout_seconds == 30.0
    assert cfg.queue_wait_seconds == 10.0

    # 仅设置 SOCKET_DIR 但未显式开启 ENABLED -> 仍保持禁用
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_SOCKET_DIR", str(tmp_path))
    assert UnidbgPluginConfig.from_env().enabled is False

    # 仅开启 ENABLED 但未设置 SOCKET_DIR 或 URL -> 仍保持禁用
    monkeypatch.delenv("GHIDRA_MCP_UNIDBG_SOCKET_DIR")
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_ENABLED", "true")
    assert UnidbgPluginConfig.from_env().enabled is False

    # 同时开启 ENABLED 与 SOCKET_DIR + 超时上限截断 120s
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_SOCKET_DIR", str(tmp_path))
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_TIMEOUT_SECONDS", "999")
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_QUEUE_WAIT_SECONDS", "7.5")
    enabled_cfg = UnidbgPluginConfig.from_env()
    assert enabled_cfg.enabled is True
    assert enabled_cfg.mode == "uds"
    assert enabled_cfg.timeout_seconds == 120.0
    assert enabled_cfg.queue_wait_seconds == 7.5

    # HTTP URL 回退模式
    monkeypatch.delenv("GHIDRA_MCP_UNIDBG_SOCKET_DIR")
    monkeypatch.setenv("GHIDRA_MCP_UNIDBG_URL", "http://127.0.0.1:18080/")
    http_cfg = UnidbgPluginConfig.from_env()
    assert http_cfg.enabled is True
    assert http_cfg.mode == "http"
    assert http_cfg.url == "http://127.0.0.1:18080"


def test_disabled_plugin_rejects_execution() -> None:
    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=False))
    stats = plugin.stats()
    assert stats["enabled"] is False
    assert stats["mode"] == "disabled"
    assert stats["workers_total"] == 0

    with pytest.raises(ToolInputError, match="unidbg 插件未启用"):
        asyncio.run(plugin.execute_job({"action": "unpack", "target": "/files/a.so"}))


# ------------------------------------------------------------------ UDS round-trip tests


def test_uds_discovery_and_roundtrips(tmp_path: Path, uds_dir: Path) -> None:
    sock_dir = uds_dir
    outbox_dir = tmp_path / "outbox"
    rules_dir = tmp_path / "rules"
    files_dir = tmp_path / "store"
    outbox_dir.mkdir()

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "jobs_completed": 1}
        assert method == "POST" and path == "/v1/jobs"
        assert isinstance(body, dict)
        action = body["action"]
        if action == "unpack":
            (outbox_dir / "unpacked.so").write_bytes(b"\x7fELF\x02\x01\x01\x00unpacked_payload")
            return 200, {
                "ok": True,
                "status": "ok",
                "strings": ["https://api.example.invalid/v1/sign"],
                "dump_files": ["unpacked.so"],
                "received_rules": body.get("rules", {}),
            }
        if action == "call":
            return 200, {
                "ok": True,
                "status": "ok",
                "return_value": "deadbeef",
                "entry": body["entry"],
                "args": body.get("args", []),
            }
        if action == "batch_oracle":
            batch = body.get("batch_args", [])
            return 200, {
                "ok": True,
                "status": "ok",
                "outputs": [f"sig_{idx}" for idx in range(len(batch))],
            }
        if action == "dump":
            (outbox_dir / "uuid123_mem_0x1000.dump.bin").write_bytes(b"DECRYPTED_DEX_BYTES")
            return 200, {
                "ok": True,
                "status": "ok",
                "dump_path": "/outbox/uuid123_mem_0x1000.dump.bin",
            }
        return 400, {"ok": False, "error": "unknown action"}

    async def _run() -> None:
        w1 = MockUdsWorkerServer(sock_dir / "w1.sock", _handler)
        w2 = MockUdsWorkerServer(sock_dir / "w2.sock", _handler)
        await w1.start()
        await w2.start()
        try:
            cfg = UnidbgPluginConfig(
                enabled=True,
                socket_dir=sock_dir,
                outbox_dir=outbox_dir,
                rules_dir=rules_dir,
                timeout_seconds=10.0,
                queue_wait_seconds=2.0,
            )
            plugin = UnidbgPlugin(cfg)
            store = FileStore(files_dir)
            opened_calls: list[str] = []

            def _fake_open(*, file_id: str) -> dict[str, Any]:
                opened_calls.append(file_id)
                return {"program_id": f"prog_{file_id[:8]}", "file_id": file_id}

            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(
                registry,
                workspace=None,
                unidbg_plugin=plugin,
                file_store=store,
                program_open=_fake_open,
            )
            tool = registry.get("unidbg_emulate")
            assert tool is not None
            assert tool.group == "unidbg"
            assert tool.scope == "workspace"
            assert tool.execution_lane == "control"

            # 1. rules 持久化与合并验证
            saved = await tool.handler(
                action="rules",
                package_name="com.example.app",
                rules={"jni": {"android/os/Build->MODEL:Ljava/lang/String;": {"const": "Pixel 7"}}},
                args={"op": "save"},
            )
            assert saved["ok"] is True
            loaded = await tool.handler(
                action="rules",
                package_name="com.example.app",
                args={"op": "get"},
            )
            assert loaded["rules"]["jni"]["android/os/Build->MODEL:Ljava/lang/String;"]["const"] == "Pixel 7"

            # 2. unpack + 自动合并持久化规则 + outbox 入库 + open=True
            unpacked = await tool.handler(
                action="unpack",
                target="/files/libtarget.so",
                package_name="com.example.app",
                open=True,
            )
            assert unpacked["ok"] is True
            assert unpacked["received_rules"]["jni"]["android/os/Build->MODEL:Ljava/lang/String;"]["const"] == "Pixel 7"
            assert "file_id" in unpacked
            assert unpacked["program_id"] == f"prog_{unpacked['file_id'][:8]}"
            assert opened_calls == [unpacked["file_id"]]
            assert store.get(unpacked["file_id"]).name == "unpacked.so"

            # 3. call round-trip
            called = await tool.handler(
                action="call",
                target="/files/libtarget.so",
                entry="Java_com_example_Sign_sign",
                call_args=["hello", 42],
            )
            assert called["ok"] is True
            assert called["return_value"] == "deadbeef"

            # 4. batch_oracle round-trip
            oracle = await tool.handler(
                action="batch_oracle",
                target="/files/libtarget.so",
                entry="0x1234",
                batch_args=[["a"], ["b"], ["c"]],
            )
            assert oracle["ok"] is True
            assert oracle["outputs"] == ["sig_0", "sig_1", "sig_2"]

            # 5. dump (Java sidecar dump_path 格式) + outbox ingest (open=False 不调 program_open，但返回 file_id)
            dumped = await tool.handler(
                action="dump",
                target="/files/libtarget.so",
                open=False,
            )
            assert dumped["ok"] is True
            assert "file_id" in dumped
            assert store.get(dumped["file_id"]).name == "uuid123_mem_0x1000.dump.bin"
            assert len(opened_calls) == 1

            # 6. status & stats() 字段完整性
            health = await tool.handler(action="status")
            assert len(health["workers"]) == 2
            assert all(w["healthy"] for w in health["workers"])
            stats = plugin.stats()
            assert stats["enabled"] is True
            assert stats["mode"] == "uds"
            assert stats["workers_total"] == 2
            assert stats["workers_healthy"] == 2
            assert stats["workers_busy"] == 0
            assert stats["workers_open_breaker"] == 0
            assert stats["quarantined_samples"] == 0
            assert stats["total_jobs"] == 4
            assert stats["failed_jobs"] == 0
            assert stats["avg_latency_ms"] >= 0.0

            # 7. help + sandbox API
            help_res = await tool.handler(action="help")
            assert "unpack" in help_res["actions"]
            emu_api = build_emu_sandbox_api(plugin, workspace=None, file_store=store)
            assert set(emu_api.keys()) == {
                "unpack",
                "call",
                "batch_oracle",
                "dump",
                "trace",
                "rules",
                "status",
                "help",
            }
            assert emu_api["help"]()["tool"] == "unidbg_emulate"
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ circuit breaker tests


def test_sample_fault_never_trips_breaker_but_transport_5xx_does(uds_dir: Path) -> None:
    sock_dir = uds_dir
    mode = {"behavior": "sample_fault"}
    now = {"t": 1000.0}

    def _clock() -> float:
        return now["t"]

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if mode["behavior"] == "sample_fault":
            return 200, {
                "ok": False,
                "status": "missing_jni",
                "missing_jni": ["android/content/Context->getPackageName()Ljava/lang/String;"],
            }
        if mode["behavior"] == "http_500":
            return 500, {"error": "internal jvm error"}
        return 200, {"ok": True, "status": "ok", "return_value": "recovered"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(sock_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=sock_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=0.1,
                ),
                breaker_threshold=2,
                breaker_cooldown_seconds=60.0,
                clock=_clock,
            )

            # 连续 5 次样本级 missing_jni 故障绝不触发断路器！
            for _ in range(5):
                res = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
                assert res["ok"] is False
                assert res["status"] == "missing_jni"
            assert plugin.stats()["workers_open_breaker"] == 0
            assert plugin.stats()["workers_healthy"] == 1

            # 切换为 HTTP 500：连续 2 次失败后断路器打开
            mode["behavior"] = "http_500"
            for _ in range(2):
                with pytest.raises(UnidbgWorkerError):
                    await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})

            assert plugin.stats()["workers_open_breaker"] == 1
            assert plugin.stats()["workers_healthy"] == 0

            # 熔断期间直接报不可用（不触碰 worker）
            before_count = len(worker.requests)
            with pytest.raises(UnidbgUnavailableError):
                await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
            assert len(worker.requests) == before_count

            # 推进时钟 61s -> half-open 试探成功后恢复 closed
            now["t"] += 61.0
            mode["behavior"] = "ok"
            recovered = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"})
            assert recovered["ok"] is True
            assert recovered["return_value"] == "recovered"
            assert plugin.stats()["workers_open_breaker"] == 0
            assert plugin.stats()["workers_healthy"] == 1
        finally:
            await worker.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ poison-sample quarantine tests


def test_poison_sample_quarantined_after_two_crashes(uds_dir: Path) -> None:
    sock_dir = uds_dir
    now = {"t": 5000.0}

    def _clock() -> float:
        return now["t"]

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {"ok": False, "status": "segfault", "message": "SIGSEGV in native code"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(sock_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=sock_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=0.2,
                ),
                quarantine_crash_threshold=2,
                quarantine_seconds=3600.0,
                clock=_clock,
            )
            bad_sha = "a" * 64

            # 第 1 次崩溃：记录但尚未隔离
            r1 = await plugin.execute_job(
                {"action": "unpack", "target": "/files/bad.so"},
                sha256=bad_sha,
            )
            assert r1["status"] == "segfault"
            assert plugin.stats()["quarantined_samples"] == 0

            # 第 2 次崩溃：触发 1 小时隔离
            r2 = await plugin.execute_job(
                {"action": "unpack", "target": "/files/bad.so"},
                sha256=bad_sha,
            )
            assert r2["quarantine_status"]["quarantined"] is True
            assert plugin.stats()["quarantined_samples"] == 1

            # 第 3 次调用：直接返回结构化隔离裁决，零 worker 请求
            req_before = len(worker.requests)
            r3 = await plugin.execute_job(
                {"action": "unpack", "target": "/files/bad.so"},
                sha256=bad_sha,
            )
            assert r3["ok"] is False
            assert r3["status"] == "quarantined"
            assert r3["quarantined"] is True
            assert r3["sha256"] == bad_sha
            assert r3["quarantine_remaining_seconds"] > 3500.0
            assert len(worker.requests) == req_before

            # 1 小时后自动解除隔离
            now["t"] += 3601.0
            assert plugin.stats()["quarantined_samples"] == 0
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_abrupt_socket_drop_quarantines_poison_sample(uds_dir: Path) -> None:
    sock_dir = uds_dir

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        return 0, None  # 立即断连模拟 worker SIGSEGV 猝死

    async def _run() -> None:
        w1 = MockUdsWorkerServer(sock_dir / "w1.sock", _handler)
        w2 = MockUdsWorkerServer(sock_dir / "w2.sock", _handler)
        await w1.start()
        await w2.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=sock_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=0.1,
                ),
                breaker_threshold=5,
                quarantine_crash_threshold=2,
                quarantine_seconds=3600.0,
            )
            # 1 次 execute_job 内 max_attempts=2 触发两次断连 -> 第 2 次直接返回 quarantined 裁决
            verdict = await plugin.execute_job(
                {"action": "unpack", "target": "/files/sigsegv.so"},
                sha256="b" * 64,
            )
            assert verdict["ok"] is False
            assert verdict["status"] == "quarantined"
            assert verdict["quarantined"] is True
            assert plugin.stats()["quarantined_samples"] == 1
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())
