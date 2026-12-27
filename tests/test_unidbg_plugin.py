"""unidbg-sidecar Python 插件与工具契约测试（含真实本地 UDS asyncio HTTP mock worker）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from http import HTTPStatus
import json
from pathlib import Path
import struct
import tempfile
from typing import Any
import zipfile

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _sniff_binary_target,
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
                "resolve_indirect",
                "coverage_probe",
                "snippet",
                "rules",
                "unquarantine",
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
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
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
            # 第 1 次逻辑作业：dynarmic 与 unicorn2 均断连 -> 记 1 次确认崩溃，尚未隔离，且 total_jobs 仅计 1 次
            with pytest.raises(UnidbgWorkerError):
                await plugin.execute_job(
                    {"action": "unpack", "target": "/files/sigsegv.so"},
                    sha256="b" * 64,
                )
            assert plugin.stats()["quarantined_samples"] == 0
            assert plugin.stats()["total_jobs"] == 1

            # 第 2 次逻辑作业：再次双后端崩溃 -> 达到阈值 2，返回 quarantined 裁决，且 total_jobs 计为 2
            verdict = await plugin.execute_job(
                {"action": "unpack", "target": "/files/sigsegv.so"},
                sha256="b" * 64,
            )
            assert verdict["ok"] is False
            assert verdict["status"] == "quarantined"
            assert verdict["quarantined"] is True
            assert plugin.stats()["quarantined_samples"] == 1
            assert plugin.stats()["total_jobs"] == 2
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ binary header sniffing & arch auto-correction


def _make_elf_header(*, bits: int, machine: int, endian: str = "<") -> bytes:
    ei_class = 1 if bits == 32 else 2
    ei_data = 1 if endian == "<" else 2
    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
    return e_ident + struct.pack(f"{endian}HH", 3, machine) + b"\x00" * 32


def _make_macho64_header(*, cputype: int, endian: str = "<") -> bytes:
    magic = b"\xcf\xfa\xed\xfe" if endian == "<" else b"\xfe\xed\xfa\xcf"
    return magic + struct.pack(f"{endian}I", cputype) + b"\x00" * 24


def _make_fat_macho_header(*, cputypes: list[int], fat64: bool = False, endian: str = ">") -> bytes:
    if fat64:
        magic = b"\xca\xfe\xba\xbf" if endian == ">" else b"\xbf\xba\xfe\xca"
        stride = 32
    else:
        magic = b"\xca\xfe\xba\xbe" if endian == ">" else b"\xbe\xba\xfe\xca"
        stride = 20
    header = bytearray(magic + struct.pack(f"{endian}I", len(cputypes)))
    for cputype in cputypes:
        header.extend(struct.pack(f"{endian}I", cputype))
        header.extend(b"\x00" * (stride - 4))
    return bytes(header)


def test_sniff_binary_target_elf_and_macho(tmp_path: Path) -> None:
    arm32_le = tmp_path / "arm32_le.so"
    arm32_le.write_bytes(_make_elf_header(bits=32, machine=40, endian="<"))
    assert _sniff_binary_target(arm32_le) == ("arm32", "android")

    arm32_be = tmp_path / "arm32_be.so"
    arm32_be.write_bytes(_make_elf_header(bits=32, machine=40, endian=">"))
    assert _sniff_binary_target(arm32_be) == ("arm32", "android")

    arm64_le = tmp_path / "arm64_le.so"
    arm64_le.write_bytes(_make_elf_header(bits=64, machine=183, endian="<"))
    assert _sniff_binary_target(arm64_le) == ("arm64", "android")

    x86_64_elf = tmp_path / "x86_64.so"
    x86_64_elf.write_bytes(_make_elf_header(bits=64, machine=62, endian="<"))
    assert _sniff_binary_target(x86_64_elf) == (None, None)

    # 真实 ARM64 Mach-O（LE / BE）与 Fat ARM64 Mach-O（32-bit & 64-bit）应正确识别
    cpu_arm64 = 0x0100000C
    cpu_x86_64 = 0x01000007
    for name, payload in (
        ("thin_le.macho", _make_macho64_header(cputype=cpu_arm64, endian="<")),
        ("thin_be.macho", _make_macho64_header(cputype=cpu_arm64, endian=">")),
        ("fat32_be.macho", _make_fat_macho_header(cputypes=[cpu_x86_64, cpu_arm64], fat64=False, endian=">")),
        ("fat32_le.macho", _make_fat_macho_header(cputypes=[cpu_arm64], fat64=False, endian="<")),
        ("fat64_be.macho", _make_fat_macho_header(cputypes=[cpu_x86_64, cpu_arm64], fat64=True, endian=">")),
    ):
        macho = tmp_path / name
        macho.write_bytes(payload)
        assert _sniff_binary_target(macho) == ("arm64", "ios"), name

    # Thin x86_64 Mach-O、无 ARM64 切片的 Fat Mach-O、以及 Java .class (0xCAFEBABE + version 52) 绝不误判为 arm64/ios
    thin_x86_64 = tmp_path / "thin_x86_64.macho"
    thin_x86_64.write_bytes(_make_macho64_header(cputype=cpu_x86_64, endian="<"))
    assert _sniff_binary_target(thin_x86_64) == (None, None)

    fat_x86_only = tmp_path / "fat_x86_only.macho"
    fat_x86_only.write_bytes(_make_fat_macho_header(cputypes=[cpu_x86_64], fat64=False, endian=">"))
    assert _sniff_binary_target(fat_x86_only) == (None, None)

    java_class = tmp_path / "Sample.class"
    java_class.write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52) + b"\x00" * 32)
    assert _sniff_binary_target(java_class) == (None, None)

    tiny = tmp_path / "tiny.bin"
    tiny.write_bytes(b"\x7fE")
    assert _sniff_binary_target(tiny) == (None, None)
    assert _sniff_binary_target(tmp_path / "missing.bin") == (None, None)


def test_arch_and_platform_auto_detection_and_correction(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    arm32_bytes = _make_elf_header(bits=32, machine=40)
    arm64_bytes = _make_elf_header(bits=64, machine=183)
    macho_bytes = _make_macho64_header(cputype=0x0100000C, endian="<")

    stored_arm32 = store.add_export("v9530_libtiny.so", lambda s: s.write(arm32_bytes))
    stored_arm64 = store.add_export("libtiny64.so", lambda s: s.write(arm64_bytes))
    stored_macho = store.add_export("AppBinary", lambda s: s.write(macho_bytes))

    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok", "echo_arch": body["arch"], "echo_platform": body["platform"]}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            # 1. 省略 arch（默认 auto）在 32-bit ELF 上自动识别为 arm32，无纠偏字段
            r_auto = await tool.handler(action="unpack", file_id=stored_arm32.file_id)
            assert r_auto["ok"] is True
            assert seen_specs[-1]["arch"] == "arm32"
            assert seen_specs[-1]["platform"] == "android"
            assert "arch_auto_corrected" not in r_auto

            # 2. 显式传 arch="arm64" 但目标是 32-bit ELF -> 自动纠偏为 arm32 并记录 arch_auto_corrected
            r_corr32 = await tool.handler(
                action="unpack",
                file_id=stored_arm32.file_id,
                arch="arm64",
                platform="android",
            )
            assert r_corr32["ok"] is True
            assert seen_specs[-1]["arch"] == "arm32"
            assert r_corr32["arch_auto_corrected"] == {"requested": "arm64", "detected": "arm32"}
            assert "platform_auto_corrected" not in r_corr32

            # 3. 显式传 arch="arm32" 但目标是 64-bit ELF -> 自动纠偏为 arm64
            r_corr64 = await tool.handler(
                action="unpack",
                file_id=stored_arm64.file_id,
                arch="arm32",
            )
            assert r_corr64["ok"] is True
            assert seen_specs[-1]["arch"] == "arm64"
            assert r_corr64["arch_auto_corrected"] == {"requested": "arm32", "detected": "arm64"}

            # 4. 64-bit Mach-O：自动嗅探 ios + profile=ios_default；显式传 platform="android" 自动纠偏为 ios
            r_macho_auto = await tool.handler(action="unpack", file_id=stored_macho.file_id, arch=None, platform="auto")
            assert r_macho_auto["ok"] is True
            assert seen_specs[-1]["arch"] == "arm64"
            assert seen_specs[-1]["platform"] == "ios"
            assert seen_specs[-1]["profile"] == "ios_default"
            assert "platform_auto_corrected" not in r_macho_auto

            r_macho_corr = await tool.handler(
                action="unpack",
                file_id=stored_macho.file_id,
                arch="arm64",
                platform="android",
            )
            assert r_macho_corr["ok"] is True
            assert seen_specs[-1]["platform"] == "ios"
            assert r_macho_corr["platform_auto_corrected"] == {"requested": "android", "detected": "ios"}

            # 5. 非法 arch 仍拒绝
            with pytest.raises(ToolInputError, match="不支持的 arch"):
                await tool.handler(action="unpack", file_id=stored_arm64.file_id, arch="x86_64")
        finally:
            await worker.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ archive-member program_id resolution tests


class _MockProgramWorkspace:
    """模拟 ProgramWorkspace：同时包含已打开会话与磁盘可恢复（restorable）会话。"""

    def __init__(
        self,
        *,
        open_sources: dict[str, dict[str, Any]],
        restorable_entries: list[dict[str, Any]],
    ) -> None:
        self._open_sources = open_sources
        self._restorable_entries = restorable_entries

    def resolve_program_id(self, program_id: str, *, include_restorable: bool = True) -> str:
        all_ids = list(self._open_sources.keys())
        if include_restorable:
            all_ids.extend(e["program_id"] for e in self._restorable_entries)
        if program_id in all_ids:
            return program_id
        matches = [pid for pid in all_ids if pid.startswith(program_id)]
        if len(matches) == 1:
            return matches[0]
        raise KeyError(program_id)

    def source_of(self, program_id: str) -> dict[str, Any]:
        if program_id not in self._open_sources:
            raise RuntimeError(f"程序会话未打开：{program_id}")
        return self._open_sources[program_id]

    def list_open(
        self, parent_file_id: str | None = None, *, include_restorable: bool = False
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = [
            {"program_id": pid, "name": pid, "source": src, "state": "active"}
            for pid, src in self._open_sources.items()
        ]
        if include_restorable:
            items.extend(self._restorable_entries)
        return items


def test_archive_member_program_id_open_and_restorable(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    arm64_so = _make_elf_header(bits=64, machine=183) + b"ARM64_TINY_PAYLOAD"
    arm32_so = _make_elf_header(bits=32, machine=40) + b"ARM32_TINY_PAYLOAD"

    # 构造真实 APK（ZIP）并写入 FileStore
    apk_tmp = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("lib/arm64-v8a/libtiny.so", arm64_so)
        zf.writestr("lib/armeabi-v7a/libtiny.so", arm32_so)
    apk_bytes = apk_tmp.read_bytes()
    apk_stored = store.add_export("sample.apk", lambda s: s.write(apk_bytes))

    open_pid = "7b0cf5ba111122223333444455556666"
    restorable_pid = "9f1ae3cd7777888899990000aaaabbbb"
    workspace = _MockProgramWorkspace(
        open_sources={
            open_pid: {"file_id": apk_stored.file_id, "member": "lib/arm64-v8a/libtiny.so"},
        },
        restorable_entries=[
            {
                "program_id": restorable_pid,
                "name": "libtiny.so",
                "source": {"file_id": apk_stored.file_id, "member": "lib/armeabi-v7a/libtiny.so"},
                "state": "restorable",
            }
        ],
    )

    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok", "target": body["target"]}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(
                registry,
                workspace=workspace,
                unidbg_plugin=plugin,
                file_store=store,
            )
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            expected_apk_mount = f"/files/{apk_stored.file_id}/data/{apk_stored.name}"

            # 1. 已打开的归档成员 program_id（64-bit）：自动提取到 FileStore，target 指向 /files/...，自动填 apk_path
            r_open = await tool.handler(action="unpack", program_id=open_pid[:10])
            assert r_open["ok"] is True
            spec1 = seen_specs[-1]
            assert spec1["arch"] == "arm64"
            assert spec1["platform"] == "android"
            assert spec1["apk_path"] == expected_apk_mount
            assert spec1["target"].startswith("/files/")
            assert spec1["target"].endswith("libtiny.so")
            # 确认提取文件确实存在于 FileStore root 下，可被容器 /files 挂载读取
            rel_extracted_1 = spec1["target"].removeprefix("/files/")
            assert (store.root / rel_extracted_1).read_bytes() == arm64_so

            # 2. 再次调用同一 open program_id：幂等复用已提取文件且显式 apk_path 不被覆盖
            r_open_again = await tool.handler(
                action="unpack",
                program_id=open_pid,
                apk_path="/files/custom/override.apk",
            )
            assert r_open_again["ok"] is True
            spec2 = seen_specs[-1]
            assert spec2["target"] == spec1["target"]
            assert spec2["apk_path"] == "/files/custom/override.apk"

            # 3. 未打开的 restorable 归档成员 program_id（32-bit + 前缀匹配 + 显式 arch="arm64" 自动纠偏为 arm32）
            r_restorable = await tool.handler(
                action="unpack",
                program_id=restorable_pid[:12],
                arch="arm64",
            )
            assert r_restorable["ok"] is True
            spec3 = seen_specs[-1]
            assert spec3["arch"] == "arm32"
            assert spec3["platform"] == "android"
            assert spec3["apk_path"] == expected_apk_mount
            assert spec3["target"].startswith("/files/")
            assert spec3["target"] != spec1["target"]
            rel_extracted_3 = spec3["target"].removeprefix("/files/")
            assert (store.root / rel_extracted_3).read_bytes() == arm32_so
            assert r_restorable["arch_auto_corrected"] == {"requested": "arm64", "detected": "arm32"}
        finally:
            await worker.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ Phase A3 resilience, anti-stampede & hardening tests


def test_dynarmic_crash_fallback_to_unicorn2_without_quarantine_or_double_count(uds_dir: Path) -> None:
    seen_backends: list[str | None] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        backend = body.get("backend")
        seen_backends.append(backend)
        if backend != "unicorn2":
            # 模拟 dynarmic 后端 SIGSEGV 猝死断连
            return 0, None
        return 200, {
            "ok": False,
            "status": "sample_fault",
            "fault_vaddr": "0x0",
            "pc_offset": "0x1234",
            "actual_backend": "unicorn2",
        }

    async def _run() -> None:
        w1 = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        w2 = MockUdsWorkerServer(uds_dir / "w2.sock", _handler)
        await w1.start()
        await w2.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                ),
                breaker_threshold=1,
                quarantine_crash_threshold=1,
            )
            res = await plugin.execute_job(
                {"action": "call", "target": "/files/libcrash.so", "entry": "0x1000"},
                sha256="c" * 64,
            )
            assert res["ok"] is False
            assert res["status"] == "sample_fault"
            assert res["fault_vaddr"] == "0x0"
            assert res["pc_offset"] == "0x1234"
            assert res["backend_fallback"] == {
                "from": "dynarmic",
                "to": "unicorn2",
                "reason": "worker_crash",
            }
            assert seen_backends == [None, "unicorn2"]
            # OPT-69 P0-1: dynarmic 崩溃不再隐藏，必须计入 quarantine（threshold=1 -> quarantined_samples==1），
            # 同时仍完成 unicorn2 降级重试，且单次逻辑请求只计 1 个 job、不误触发断路器
            stats = plugin.stats()
            assert stats["quarantined_samples"] == 1
            assert stats["workers_open_breaker"] == 0
            assert stats["workers_healthy"] == 1
            assert stats["total_jobs"] == 1
            assert stats["failed_jobs"] == 1
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())


def test_unquarantine_action_and_subthreshold_reset(uds_dir: Path) -> None:
    mode = {"behavior": "crash"}

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if mode["behavior"] == "crash":
            return 200, {"ok": False, "status": "segfault"}
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=0.5,
                ),
                quarantine_crash_threshold=2,
                quarantine_seconds=3600.0,
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            sha1 = "d" * 64
            sha2 = "e" * 64

            # sha1：1 次崩溃后成功 1 次 -> 重置未达阈值计数，再崩溃 1 次不会触发隔离
            await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256=sha1)
            assert plugin.stats()["quarantined_samples"] == 0
            mode["behavior"] = "ok"
            ok_res = await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256=sha1)
            assert ok_res["ok"] is True
            mode["behavior"] = "crash"
            await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256=sha1)
            assert plugin.stats()["quarantined_samples"] == 0

            # 再崩溃 1 次 -> sha1 进入隔离；同时让 sha2 也进入隔离
            await plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "f"}, sha256=sha1)
            await plugin.execute_job({"action": "call", "target": "/files/b.so", "entry": "f"}, sha256=sha2)
            await plugin.execute_job({"action": "call", "target": "/files/b.so", "entry": "f"}, sha256=sha2)
            assert plugin.stats()["quarantined_samples"] == 2

            # 缺参报错
            with pytest.raises(ToolInputError, match="unquarantine"):
                await tool.handler(action="unquarantine")

            # 按 sha256 解封 sha1
            u1 = await tool.handler(action="unquarantine", sha256=sha1)
            assert u1["ok"] is True
            assert u1["cleared"] == 1
            assert u1["remaining_quarantined"] == 1

            # all=True 清除剩余全部
            u_all = await tool.handler(action="unquarantine", args={"all": True})
            assert u_all["ok"] is True
            assert u_all["cleared"] == 1
            assert u_all["remaining_quarantined"] == 0
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_singleflight_and_ttl_cache_coalesces_16_concurrent_unpacks(uds_dir: Path) -> None:
    now = {"t": 100.0}

    def _clock() -> float:
        return now["t"]

    post_count = {"n": 0}

    class _SlowMockUdsWorkerServer(MockUdsWorkerServer):
        async def _handle_client(
            self,
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            await asyncio.sleep(0.05)
            await super()._handle_client(reader, writer)

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        post_count["n"] += 1
        return 200, {"ok": True, "status": "ok", "seq": post_count["n"], "strings": ["decrypted"]}

    async def _run() -> None:
        worker = _SlowMockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=2.0,
                ),
                cache_ttl_seconds=60.0,
                cache_max_entries=128,
                clock=_clock,
            )
            spec = {"action": "unpack", "target": "/files/libfoo.so", "arch": "arm64", "platform": "android"}
            sha = "f" * 64

            # 16 个并发相同 unpack 请求 -> singleflight 合并为 1 次 worker POST
            results = await asyncio.gather(
                *(plugin.execute_job(spec, sha256=sha) for _ in range(16))
            )
            assert len(results) == 16
            assert all(r["ok"] is True and r["seq"] == 1 for r in results)
            assert post_count["n"] == 1

            # 返回值彼此独立（修改单个结果不污染缓存）
            results[0]["strings"].append("mutated")

            # TTL 内再次调用 -> 命中缓存，0 次新 worker POST
            cached = await plugin.execute_job(spec, sha256=sha)
            assert cached["seq"] == 1
            assert cached["strings"] == ["decrypted"]
            assert post_count["n"] == 1

            # 推进时钟超过 60s TTL -> 缓存失效，重新发 1 次 POST
            now["t"] += 61.0
            fresh = await plugin.execute_job(spec, sha256=sha)
            assert fresh["seq"] == 2
            assert post_count["n"] == 2
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_outbox_file_deleted_after_ingest_and_failed_job_not_ingested(tmp_path: Path, uds_dir: Path) -> None:
    outbox_dir = tmp_path / "outbox"
    outbox_dir.mkdir()
    store = FileStore(tmp_path / "store")
    mode = {"ok": True}

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if mode["ok"]:
            (outbox_dir / "dump_ok.bin").write_bytes(b"VALID_DUMP_PAYLOAD")
            return 200, {"ok": True, "status": "ok", "dump_path": "/outbox/dump_ok.bin"}
        (outbox_dir / "dump_partial.bin").write_bytes(b"PARTIAL_TIMEOUT_PAYLOAD")
        return 200, {"ok": False, "status": "timeout", "dump_path": "/outbox/dump_partial.bin"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    outbox_dir=outbox_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            # 成功作业：入库后自动删除 /outbox 临时文件
            res_ok = await tool.handler(action="dump", target="/files/liba.so")
            assert res_ok["ok"] is True
            assert "file_id" in res_ok
            assert store.blob_path(res_ok["file_id"]).read_bytes() == b"VALID_DUMP_PAYLOAD"
            assert not (outbox_dir / "dump_ok.bin").exists()

            # 超时/失败作业：默认不入库
            mode["ok"] = False
            res_fail = await tool.handler(action="dump", target="/files/liba.so")
            assert res_fail["ok"] is False
            assert "file_id" not in res_fail
            assert "ingested_files" not in res_fail
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_target_and_mismatched_file_id_rejected_and_backend_forwarded(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    stored_a = store.add_export("liba.so", lambda s: s.write(_make_elf_header(bits=64, machine=183)))
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            # target 与 file_id 指向不同文件 -> 拒绝
            with pytest.raises(ToolInputError, match="target 与 file_id"):
                await tool.handler(
                    action="unpack",
                    target="/files/other_id/data/libother.so",
                    file_id=stored_a.file_id,
                )

            # target 与 file_id 一致 + 显式转发 args.backend="unicorn2"
            exact_target = f"/files/{stored_a.file_id}/data/{stored_a.name}"
            res = await tool.handler(
                action="call",
                target=exact_target,
                file_id=stored_a.file_id,
                entry="0x1000",
                args={"backend": "unicorn2"},
            )
            assert res["ok"] is True
            assert seen_specs[-1]["backend"] == "unicorn2"

            # 非法 backend 拒绝
            with pytest.raises(ToolInputError, match="不支持的 backend"):
                await tool.handler(
                    action="call",
                    file_id=stored_a.file_id,
                    entry="0x1000",
                    args={"backend": "qemu"},
                )
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_facade_decompile_force_and_emulate_auto_defaults(uds_dir: Path) -> None:
    import inspect
    from ghidra_mcp.facade import build_facade_registry

    captured_decompile: list[dict[str, Any]] = []

    def _fake_decompile(
        program_id: str,
        address: str,
        max_chars: int = 24000,
        force: bool = False,
    ) -> dict[str, Any]:
        captured_decompile.append({"program_id": program_id, "address": address, "force": force})
        return {"code": "int main() { return 0; }", "force": force}

    class _FakeRunner:
        async def run_async(self, name: str, kwargs: dict[str, Any], post_unlock_enricher: Any = None) -> Any:
            if name == "decompile_function":
                return _fake_decompile(**kwargs)
            raise AssertionError(f"unexpected tool {name}")

    internal = ToolRegistry()
    from ghidra_mcp.registry import ToolDefinition

    internal.register(
        ToolDefinition(
            name="decompile_function",
            description="输入输出与副作用：测试反编译。\n何时使用：仅单元测试。",
            handler=_fake_decompile,
            scope="program",
        )
    )
    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))
    public = build_facade_registry(
        internal,
        _FakeRunner(),  # type: ignore[arg-type]
        unidbg_plugin=plugin,
    )

    decompile_tool = public.get("decompile")
    assert decompile_tool is not None
    decompile_sig = inspect.signature(decompile_tool.handler)
    assert "force" in decompile_sig.parameters
    assert decompile_sig.parameters["force"].default is False

    res = asyncio.run(decompile_tool.handler(program_id="p1", address="0x1000", force=True))
    assert res["force"] is True
    assert captured_decompile[-1]["force"] is True

    emulate_tool = public.get("emulate")
    assert emulate_tool is not None
    emulate_sig = inspect.signature(emulate_tool.handler)
    assert emulate_sig.parameters["arch"].default == "auto"
    assert emulate_sig.parameters["platform"].default == "auto"
    assert "unquarantine" in emulate_tool.description


# ------------------------------------------------------------------ Phase B2/B3 resolve_indirect & DT_NEEDED tests


def _make_elf64_with_dt_needed(needed_libs: list[str], *, machine: int = 183) -> bytes:
    """构造最小合法 64-bit LE ELF（含 PT_LOAD + PT_DYNAMIC + .dynstr DT_NEEDED）。"""

    # Layout:
    # 0x000..0x040: ELF64 header (64 bytes)
    # 0x040..0x0B0: 2 Program Headers (PT_LOAD + PT_DYNAMIC, 2 * 56 = 112 bytes)
    # 0x100..:      .dynstr
    # aligned:      .dynamic (DT_STRTAB, DT_STRSZ, DT_NEEDED..., DT_NULL)
    dynstr = bytearray(b"\x00")
    needed_offsets: list[int] = []
    for lib in needed_libs:
        needed_offsets.append(len(dynstr))
        dynstr.extend(lib.encode("utf-8") + b"\x00")

    dynstr_off = 0x100
    dyn_off = (dynstr_off + len(dynstr) + 15) & ~15

    dyn_entries = bytearray()
    dyn_entries.extend(struct.pack("<qQ", 5, dynstr_off))  # DT_STRTAB
    dyn_entries.extend(struct.pack("<qQ", 10, len(dynstr)))  # DT_STRSZ
    for str_off in needed_offsets:
        dyn_entries.extend(struct.pack("<qQ", 1, str_off))  # DT_NEEDED
    dyn_entries.extend(struct.pack("<qQ", 0, 0))  # DT_NULL

    total_size = dyn_off + len(dyn_entries)
    buf = bytearray(total_size)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # e_type = ET_DYN
        machine,  # e_machine
        1,  # e_version
        0,  # e_entry
        64,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        2,  # e_phnum
        64,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    buf[0:64] = ehdr

    # PHDR 0: PT_LOAD covering the whole file at vaddr 0
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_size, total_size, 0x1000)
    # PHDR 1: PT_DYNAMIC
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_entries), len(dyn_entries), 8)
    buf[64 : 64 + 56] = ph_load
    buf[64 + 56 : 64 + 112] = ph_dyn

    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dyn_off : dyn_off + len(dyn_entries)] = dyn_entries
    return bytes(buf)


def test_resolve_indirect_validation_forwarding_and_trace_mode(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    stored_so = store.add_export("libind.so", lambda s: s.write(_make_elf_header(bits=64, machine=183)))
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        if body["action"] == "resolve_indirect":
            return 200, {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
                "sites_hooked": 2,
                "observed_edges": [
                    {"br_offset": "0x1040", "target_offset": "0x1080", "hit_count": 3},
                    {"br_offset": "0x1040", "target_offset": "0x10c0", "hit_count": 1},
                ],
            }
        return 200, {"ok": True, "status": "ok", "trace_mode": body.get("trace_mode")}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            # 1. help 应包含 resolve_indirect
            help_res = await tool.handler(action="help")
            assert "resolve_indirect" in help_res["actions"]

            # 2. 参数校验：缺失 / 空 / 超限 (>256) / 非法元素 / 非法 br_regs / 非法 max_hits_per_site
            with pytest.raises(ToolInputError, match="br_offsets"):
                await tool.handler(action="resolve_indirect", file_id=stored_so.file_id)
            with pytest.raises(ToolInputError, match="br_offsets"):
                await tool.handler(action="resolve_indirect", file_id=stored_so.file_id, args={"br_offsets": []})
            with pytest.raises(ToolInputError, match="256"):
                await tool.handler(
                    action="resolve_indirect",
                    file_id=stored_so.file_id,
                    args={"br_offsets": [i * 4 for i in range(257)]},
                )
            with pytest.raises(ToolInputError, match="br_offsets"):
                await tool.handler(
                    action="resolve_indirect",
                    file_id=stored_so.file_id,
                    args={"br_offsets": ["not_hex"]},
                )
            with pytest.raises(ToolInputError, match="br_regs"):
                await tool.handler(
                    action="resolve_indirect",
                    file_id=stored_so.file_id,
                    args={"br_offsets": ["0x1040"], "br_regs": 123},
                )
            with pytest.raises(ToolInputError, match="max_hits_per_site"):
                await tool.handler(
                    action="resolve_indirect",
                    file_id=stored_so.file_id,
                    args={"br_offsets": ["0x1040"], "max_hits_per_site": 0},
                )

            # 3. 合法 resolve_indirect：强制 backend="unicorn2"，规范化去重 br_offsets，返回 observed_edges + hint
            res = await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                entry="0x1000",
                call_args=[1, 2],
                limits={"max_insns": 50000},
                args={
                    "br_offsets": ["0x1040", 0x1040, "0x1100"],
                    "br_regs": {"0x1040": "X8"},
                    "max_hits_per_site": 32,
                },
            )
            assert res["ok"] is True
            assert res["sites_hooked"] == 2
            assert res["sites_hit"] == 1
            assert len(res["observed_edges"]) == 2
            assert "apply_deobfuscation" in res["next_step_hint"]

            spec = seen_specs[-1]
            assert spec["action"] == "resolve_indirect"
            assert spec["backend"] == "unicorn2"
            assert spec["br_offsets"] == ["0x1040", "0x1100"]
            assert spec["br_regs"] == {"0x1040": "x8"}
            assert spec["max_hits_per_site"] == 32
            assert spec["entry"] == "0x1000"
            assert spec["args"] == [1, 2]
            assert spec["limits"]["max_insns"] == 50000

            # 4. trace 转发 trace_mode 与 br_offsets
            tr = await tool.handler(
                action="trace",
                file_id=stored_so.file_id,
                entry="0x1000",
                args={"trace_mode": "indirect_branches", "br_offsets": [0x2000]},
            )
            assert tr["ok"] is True
            tr_spec = seen_specs[-1]
            assert tr_spec["action"] == "trace"
            assert tr_spec["trace_mode"] == "indirect_branches"
            assert tr_spec["br_offsets"] == ["0x2000"]
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_apk_dt_needed_sibling_extraction(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    main_so = _make_elf64_with_dt_needed(
        ["libc.so", "liblog.so", "libGLESv2.so", "libc++_shared.so", "libhelper.so", "libabsent.so"]
    )
    cpp_so = _make_elf_header(bits=64, machine=183) + b"CPP_SHARED_STUB"
    helper_so = _make_elf_header(bits=64, machine=183) + b"HELPER_LIB_STUB"

    apk_path = tmp_path / "bundle.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("lib/arm64-v8a/libmain.so", main_so)
        zf.writestr("lib/arm64-v8a/libc++_shared.so", cpp_so)
        zf.writestr("lib/arm64-v8a/libhelper.so", helper_so)
        # 不同 ABI 目录的同名库不应被提取
        zf.writestr("lib/armeabi-v7a/libhelper.so", _make_elf_header(bits=32, machine=40))

    apk_stored = store.add_export("bundle.apk", lambda s: s.write(apk_path.read_bytes()))
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            r1 = await tool.handler(
                action="unpack",
                file_id=apk_stored.file_id,
                args={"member": "lib/arm64-v8a/libmain.so"},
            )
            assert r1["ok"] is True
            spec1 = seen_specs[-1]
            siblings = spec1.get("sibling_libs")
            assert isinstance(siblings, list)
            assert len(siblings) == 2
            assert siblings[0].startswith("/files/") and siblings[0].endswith("libc++_shared.so")
            assert siblings[1].startswith("/files/") and siblings[1].endswith("libhelper.so")
            # 确认磁盘上确实提取了正确字节
            assert (store.root / siblings[0].removeprefix("/files/")).read_bytes() == cpp_so
            assert (store.root / siblings[1].removeprefix("/files/")).read_bytes() == helper_so

            # 幂等复用：再次调用同一 member，sibling_libs 路径完全一致
            r2 = await tool.handler(
                action="call",
                file_id=apk_stored.file_id,
                entry="0x100",
                args={"member": "lib/arm64-v8a/libmain.so"},
            )
            assert r2["ok"] is True
            assert seen_specs[-1]["sibling_libs"] == siblings
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_health_check_parallel_bounded_timeout_with_slow_and_unreachable_workers(uds_dir: Path) -> None:
    import time

    async def _slow_handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.sleep(5.0)
        except Exception:
            pass
        finally:
            writer.close()

    def _fast_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {"status": "ok", "worker": "fast"}

    async def _run() -> None:
        fast_worker = MockUdsWorkerServer(uds_dir / "w_fast.sock", _fast_handler)
        await fast_worker.start()
        slow_srv_1 = await asyncio.start_unix_server(_slow_handle, path=str(uds_dir / "w_slow1.sock"))
        slow_srv_2 = await asyncio.start_unix_server(_slow_handle, path=str(uds_dir / "w_slow2.sock"))
        # 未监听的死 socket 文件（模拟崩溃残留）
        dead_sock = uds_dir / "w_dead.sock"
        dead_sock.write_bytes(b"")
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            t0 = time.monotonic()
            health = await plugin.health_check()
            elapsed = time.monotonic() - t0

            # 2 个 5s 慢节点 + 1 个死节点 + 1 个健康节点并发探测，应在 3.5s 内完成（默认单节点超时 2.5s）
            assert elapsed < 3.5, f"parallel health_check took too long: {elapsed:.2f}s"
            by_id = {w["worker_id"]: w for w in health["workers"]}
            assert set(by_id.keys()) == {"w_fast", "w_slow1", "w_slow2", "w_dead"}
            assert by_id["w_fast"]["healthy"] is True
            assert by_id["w_fast"]["status"] == "healthy"
            assert by_id["w_slow1"]["healthy"] is False
            assert by_id["w_slow1"]["status"] == "unhealthy"
            assert by_id["w_slow2"]["healthy"] is False
            assert by_id["w_dead"]["healthy"] is False
            assert by_id["w_slow1"].get("reason")
            assert by_id["w_dead"].get("reason")
            # stats.workers_healthy 必须与逐 worker healthy 计数严格一致
            assert health["stats"]["workers_total"] == 4
            assert health["stats"]["workers_healthy"] == 1
            assert health["stats"]["workers_unhealthy"] == 3
        finally:
            slow_srv_1.close()
            slow_srv_2.close()
            await slow_srv_1.wait_closed()
            await slow_srv_2.wait_closed()
            (uds_dir / "w_slow1.sock").unlink(missing_ok=True)
            (uds_dir / "w_slow2.sock").unlink(missing_ok=True)
            dead_sock.unlink(missing_ok=True)
            await fast_worker.stop()

    asyncio.run(_run())


def test_setup_calls_validation_forwarding_and_help_docs(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "store")
    stored_so = store.add_export("libsign.so", lambda s: s.write(_make_elf_header(bits=64, machine=183)))
    seen_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok", "setup_results": []}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            setup_chain = [
                {"entry": "com/example/Init->init(Ljava/lang/String;)V", "call_args": ["cfg"], "is_static": True},
                {"entry": "0x1200", "args": [1, 2]},
            ]
            expected_forwarded = [
                {"entry": "com/example/Init->init(Ljava/lang/String;)V", "call_args": ["cfg"], "is_static": True},
                {"entry": "0x1200", "call_args": [1, 2]},
            ]

            # 1. call / batch_oracle / trace / resolve_indirect 均转发 setup_calls 与 stop_on_setup_error
            await tool.handler(
                action="call",
                file_id=stored_so.file_id,
                entry="Java_com_example_Sign_sign",
                call_args=[["POST", "api.example.com", "/v1"]],
                args={"setup_calls": setup_chain},
            )
            assert seen_specs[-1]["setup_calls"] == expected_forwarded
            assert seen_specs[-1]["stop_on_setup_error"] is True

            await tool.handler(
                action="batch_oracle",
                file_id=stored_so.file_id,
                entry="0x2000",
                batch_args=[["a"], ["b"]],
                args={"setup_calls": setup_chain, "stop_on_setup_error": False},
            )
            assert seen_specs[-1]["setup_calls"] == expected_forwarded
            assert seen_specs[-1]["stop_on_setup_error"] is False

            await tool.handler(
                action="trace",
                file_id=stored_so.file_id,
                entry="0x2000",
                args={"setup_calls": setup_chain},
            )
            assert seen_specs[-1]["setup_calls"] == expected_forwarded
            assert seen_specs[-1]["stop_on_setup_error"] is True

            await tool.handler(
                action="resolve_indirect",
                file_id=stored_so.file_id,
                br_offsets=["0x3000"],
                args={"setup_calls": setup_chain, "stop_on_setup_error": False},
            )
            assert seen_specs[-1]["setup_calls"] == expected_forwarded
            assert seen_specs[-1]["stop_on_setup_error"] is False

            # 2. 参数校验拒绝非法输入
            with pytest.raises(ToolInputError, match="setup_calls 必须为调用配置列表"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": "not-a-list"},
                )
            with pytest.raises(ToolInputError, match="最多支持 64"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": [{"entry": f"0x{i:x}"} for i in range(65)]},
                )
            with pytest.raises(ToolInputError, match="必须提供非空字符串 entry"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": [{"entry": "   "}]},
                )
            with pytest.raises(ToolInputError, match="call_args 必须为参数列表"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": [{"entry": "0x100", "call_args": "bad"}]},
                )
            with pytest.raises(ToolInputError, match="is_static 必须为布尔值"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": [{"entry": "0x100", "is_static": "yes"}]},
                )
            with pytest.raises(ToolInputError, match="stop_on_setup_error 必须为布尔值"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x2000",
                    args={"setup_calls": [{"entry": "0x100"}], "stop_on_setup_error": "no"},
                )

            # 3. help 文档包含 setup_calls 与 jobjectArray 自动装箱说明
            help_res = await tool.handler(action="help")
            for act_name in ("call", "batch_oracle", "trace", "resolve_indirect"):
                assert "args.setup_calls" in help_res["actions"][act_name]["optional"]
                assert "args.stop_on_setup_error" in help_res["actions"][act_name]["optional"]
            conventions = help_res.get("argument_conventions", {})
            assert "setup_calls" in conventions
            assert "jobjectArray" in conventions.get("jobjectArray_autoboxing", "")
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_triage_tool_args_fallback_for_goal_and_top_level_fields() -> None:
    from ghidra_mcp.tools.triage_plugin_tools import register_triage_plugin_tools

    captured: list[dict[str, Any]] = []

    class _FakeTriagePlugin:
        enabled = True

        def evaluate_batch(self, **kwargs: Any) -> dict[str, Any]:
            captured.append(dict(kwargs))
            items = kwargs.get("items") or []
            return {
                "model": "fake-decision-1",
                "results": [
                    {"id": item.get("id", "0"), "probability": 0.9, "confidence": 0.95}
                    for item in items
                ],
                "usage": {"input_tokens": 10},
            }

        def stats(self) -> dict[str, Any]:
            return {"enabled": True}

    def _fake_runner(tool_name: str, **kwargs: Any) -> dict[str, Any]:
        assert tool_name == "decompile_function"
        return {
            "address": kwargs["address"],
            "name": f"FUN_{kwargs['address']}",
            "code": "int f() { return 1; }",
        }

    reg = ToolRegistry(enabled_groups=("triage",))
    register_triage_plugin_tools(reg, workspace=None, triage_plugin=_FakeTriagePlugin(), runner=_fake_runner)
    triage_tool = reg.get("triage")
    assert triage_tool is not None

    # 1. filter: 通过 args 传入 goal、program_id、decompile_addresses、shared_context
    res_filter = asyncio.run(
        triage_tool.handler(
            action="filter",
            args={
                "goal": "find AES encryption routine",
                "program_id": "prog_1234",
                "decompile_addresses": ["0x1000", "0x2000"],
                "shared_context": "Android JNI native library",
            },
        )
    )
    assert res_filter["goal"] == "find AES encryption routine"
    assert res_filter["matched_count"] == 2
    assert captured[-1]["program_id"] == "prog_1234"
    assert captured[-1]["shared_context"] == "Android JNI native library"

    # 2. evaluate: 通过 args 传入 preset、items、questions、focus
    res_eval = asyncio.run(
        triage_tool.handler(
            action="evaluate",
            args={
                "program_id": "prog_5678",
                "preset": "algo_protocol_id",
                "items": [{"id": "fn1", "content": "void fn1() {}"}],
                "questions": {"q1": {"prompt": "is crypto?"}},
                "focus": "signing key derivation",
            },
        )
    )
    assert res_eval["model"] == "fake-decision-1"
    assert captured[-1]["program_id"] == "prog_5678"
    assert captured[-1]["preset"] == "algo_protocol_id"
    assert captured[-1]["questions"] == {"q1": {"prompt": "is crypto?"}}
    assert captured[-1]["focus"] == "signing key derivation"


# ------------------------------------------------------------------ RB129/RB130/RB131 fixes tests


def test_arch_aliases_mapping() -> None:
    from ghidra_mcp.tools.unidbg_plugin_tools import _parse_requested_arch_platform

    for alias in ("arm", "armv7", "armv7a", "armeabi", "armeabi-v7a", "thumb", "thumb2", "ARMv7"):
        req_arch, req_plat = _parse_requested_arch_platform(alias, "android")
        assert req_arch == "arm32", alias
        assert req_plat == "android"

    for alias in ("aarch64", "arm64-v8a", "arm64e", "AARCH64"):
        req_arch, req_plat = _parse_requested_arch_platform(alias, "auto")
        assert req_arch == "arm64", alias
        assert req_plat is None

    with pytest.raises(ToolInputError, match="不支持的 arch"):
        _parse_requested_arch_platform("mips64", "android")


def test_backend_fallback_sets_top_level_degraded_true(uds_dir: Path) -> None:
    calls: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        calls.append(body)
        backend = str(body.get("backend") or "dynarmic")
        if body.get("entry") == "drop_once" and backend != "unicorn2":
            return 0, None
        if body.get("entry") == "crash_once" and backend != "unicorn2":
            return 200, {"ok": False, "status": "segfault", "message": "dynarmic segfault"}
        return 200, {"ok": True, "status": "ok", "backend_used": backend}

    async def _run() -> None:
        w1 = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            # 1. Socket drop on dynarmic -> fallback to unicorn2 -> degraded=True + backend_fallback
            r_drop = await plugin.execute_job(
                {"action": "call", "target": "/files/libfoo.so", "entry": "drop_once"}
            )
            assert r_drop["ok"] is True
            assert r_drop["degraded"] is True
            assert r_drop["backend_fallback"] == {
                "from": "dynarmic",
                "to": "unicorn2",
                "reason": "worker_crash",
            }
            assert r_drop["backend_used"] == "unicorn2"

            # 2. Structured crash response on dynarmic -> fallback to unicorn2 -> degraded=True
            r_crash = await plugin.execute_job(
                {"action": "call", "target": "/files/libfoo.so", "entry": "crash_once"}
            )
            assert r_crash["ok"] is True
            assert r_crash["degraded"] is True
            assert r_crash["backend_fallback"] == {
                "from": "dynarmic",
                "to": "unicorn2",
                "reason": "worker_crash",
            }

            # 3. Clean dynarmic run -> no degraded flag
            r_clean = await plugin.execute_job(
                {"action": "call", "target": "/files/libfoo.so", "entry": "clean_fn"}
            )
            assert r_clean["ok"] is True
            assert "degraded" not in r_clean
            assert "backend_fallback" not in r_clean
        finally:
            await w1.stop()

    asyncio.run(_run())


def test_observation_dump_options_forwarding_rebase_and_help_descriptors(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "store")
    stored_so = store.add_export("libobs.so", lambda s: s.write(_make_elf_header(bits=64, machine=183)))
    seen_specs: list[dict[str, Any]] = []

    class _FakeAddr:
        def __init__(self, offset: int) -> None:
            self._offset = offset

        def getOffset(self) -> int:
            return self._offset

    class _FakeProg:
        def getImageBase(self) -> _FakeAddr:
            return _FakeAddr(0x100000)

    class _OpenProgramWorkspace(_MockProgramWorkspace):
        def contains(self, program_id: str) -> bool:
            return program_id in self._open_sources

        def get(self, program_id: str) -> _FakeProg:
            assert program_id in self._open_sources
            return _FakeProg()

    pid = "prog_obs_1234"
    workspace = _OpenProgramWorkspace(
        open_sources={pid: {"file_id": stored_so.file_id}},
        restorable_entries=[],
    )

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen_specs.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(
                registry,
                workspace=workspace,
                unidbg_plugin=plugin,
                file_store=store,
            )
            tool = registry.get("unidbg_emulate")
            assert tool is not None

            # 1. capture_dirty + read_memory (single-point resolution: forward raw addresses + ghidra_image_base)
            r_call = await tool.handler(
                action="call",
                program_id=pid,
                entry="0x1000",
                arch="aarch64",
                capture_dirty=True,
                read_memory=[
                    {"address": "0x104560", "size": 32},
                    {"address": 0x200, "size": 16},
                ],
            )
            assert r_call["ok"] is True
            spec_call = seen_specs[-1]
            assert spec_call["arch"] == "arm64"
            assert spec_call["capture_dirty"] is True
            assert spec_call["ghidra_image_base"] == "0x100000"
            assert spec_call["read_memory"] == [
                {"address": "0x104560", "size": 32},
                {"address": "0x200", "size": 16},
            ]

            # 2. trace_include_init + max_trace_entries (forwarded inside limits)
            r_trace = await tool.handler(
                action="trace",
                file_id=stored_so.file_id,
                entry="0x1000",
                trace_include_init=True,
                max_trace_entries=4096,
                limits={"max_insns": 50000},
            )
            assert r_trace["ok"] is True
            spec_trace = seen_specs[-1]
            assert spec_trace["trace_include_init"] is True
            assert spec_trace["limits"]["max_trace_entries"] == 4096
            assert spec_trace["limits"]["max_insns"] == 50000

            # 3. dump_address / dump_size aliases mapped to address / size on dump action
            r_dump = await tool.handler(
                action="dump",
                file_id=stored_so.file_id,
                dump_address="0x40001000",
                dump_size=2048,
            )
            assert r_dump["ok"] is True
            spec_dump = seen_specs[-1]
            assert spec_dump["address"] == "0x40001000"
            assert spec_dump["size"] == 2048

            # Also works via args dict
            r_dump_args = await tool.handler(
                action="dump",
                file_id=stored_so.file_id,
                args={"dump_address": "0x5000", "dump_size": 512},
            )
            assert r_dump_args["ok"] is True
            assert seen_specs[-1]["address"] == "0x5000"
            assert seen_specs[-1]["size"] == 512

            # 4. Validation errors
            with pytest.raises(ToolInputError, match="capture_dirty 必须为布尔值"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x1000",
                    args={"capture_dirty": "yes"},
                )
            with pytest.raises(ToolInputError, match="最多支持 16"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x1000",
                    read_memory=[{"address": f"0x{i:x}", "size": 4} for i in range(17)],
                )
            with pytest.raises(ToolInputError, match="1 到 65536"):
                await tool.handler(
                    action="call",
                    file_id=stored_so.file_id,
                    entry="0x1000",
                    read_memory=[{"address": "0x100", "size": 65537}],
                )
            with pytest.raises(ToolInputError, match="trace_include_init 必须为布尔值"):
                await tool.handler(
                    action="trace",
                    file_id=stored_so.file_id,
                    entry="0x1000",
                    args={"trace_include_init": 1},
                )
            with pytest.raises(ToolInputError, match="1 到 16384"):
                await tool.handler(
                    action="trace",
                    file_id=stored_so.file_id,
                    entry="0x1000",
                    max_trace_entries=16385,
                )

            # 5. help descriptor table completeness
            help_res = await tool.handler(action="help")
            descriptors = help_res.get("call_args_descriptors")
            assert isinstance(descriptors, dict)
            for key in (
                "jni_env",
                "jstring",
                "jbytearray",
                "jintarray",
                "jobjectarray",
                "jstringarray",
                "out_buf",
                "nested_array_autoboxing",
            ):
                assert key in descriptors, f"missing descriptor: {key}"
            conventions = help_res.get("argument_conventions", {})
            assert "capture_dirty" in conventions
            assert "read_memory" in conventions
            assert "dump_address" in help_res["actions"]["dump"]["optional"]
            assert "dump_size" in help_res["actions"]["dump"]["optional"]
            assert "trace_include_init" in help_res["actions"]["trace"]["optional"]
            assert "max_trace_entries" in help_res["actions"]["trace"]["optional"]
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_b9_health_check_busy_worker_not_unhealthy_and_stats_consistent(uds_dir: Path) -> None:
    """Row 48 (B9): 正在执行作业的 busy worker 不得被误判为 unhealthy，且 stats.workers_healthy 与 per-worker 严格一致。"""

    def _ok_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {"status": "ok"}

    async def _run() -> None:
        w1 = MockUdsWorkerServer(uds_dir / "w1.sock", _ok_handler)
        w2 = MockUdsWorkerServer(uds_dir / "w2.sock", _ok_handler)
        await w1.start()
        await w2.start()
        dead_sock = uds_dir / "w_dead.sock"
        dead_sock.write_bytes(b"")
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            plugin._workers["w1"].busy = True
            health = await plugin.health_check(timeout_seconds=0.5)
            by_id = {w["worker_id"]: w for w in health["workers"]}

            assert by_id["w1"]["healthy"] is True
            assert by_id["w1"]["busy"] is True
            assert by_id["w1"]["status"] == "busy"
            assert by_id["w2"]["healthy"] is True
            assert by_id["w2"]["busy"] is False
            assert by_id["w2"]["status"] == "healthy"
            assert by_id["w_dead"]["healthy"] is False
            assert by_id["w_dead"]["status"] == "unhealthy"

            stats = health["stats"]
            assert stats["workers_total"] == 3
            assert stats["workers_healthy"] == 2
            assert stats["workers_unhealthy"] == 1
            assert stats["workers_busy"] == 1
            assert stats["workers_healthy"] == sum(1 for w in health["workers"] if w["healthy"])
            standalone = plugin.stats()
            assert standalone["workers_healthy"] == 2
            assert standalone["workers_unhealthy"] == 1
        finally:
            await w1.stop()
            await w2.stop()
            dead_sock.unlink(missing_ok=True)

    asyncio.run(_run())


def test_row43_disassemble_range_pseudo_disassembler_and_row45_hex_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Row 43 + Row 45: disassemble_range 支持未定义孤立块只读反汇编，memory_read 规范化非补零十六进制地址。"""

    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools import navigation

    class _FakeAddr:
        def __init__(self, offset: int) -> None:
            self.offset = offset

        def add(self, delta: int) -> _FakeAddr:
            return _FakeAddr(self.offset + delta)

        def __str__(self) -> str:
            return f"{self.offset:08x}"

    class _FakeSpace:
        def getAddress(self, offset: int) -> _FakeAddr:
            return _FakeAddr(int(offset))

    class _FakeFactory:
        def getDefaultAddressSpace(self) -> _FakeSpace:
            return _FakeSpace()

        def getAddressSpace(self, name: str) -> _FakeSpace | None:
            return _FakeSpace() if name == "ram" else None

    class _FakeIns:
        def __init__(self, addr: _FakeAddr, text: str, mnemonic: str, raw: bytes) -> None:
            self._addr = addr
            self._text = text
            self._mnemonic = mnemonic
            self._raw = raw

        def getAddress(self) -> _FakeAddr:
            return self._addr

        def getLength(self) -> int:
            return len(self._raw)

        def getMnemonicString(self) -> str:
            return self._mnemonic

        def getBytes(self) -> bytes:
            return self._raw

        def getFlowType(self) -> str:
            return "FALL_THROUGH"

        def __str__(self) -> str:
            return self._text

    class _FakeListing:
        def getInstructionAt(self, addr: _FakeAddr) -> Any:
            return None

    class _FakeProgram:
        def getAddressFactory(self) -> _FakeFactory:
            return _FakeFactory()

        def getListing(self) -> _FakeListing:
            return _FakeListing()

    class _FakeApi:
        def __init__(self) -> None:
            self._program = _FakeProgram()

        def getCurrentProgram(self) -> _FakeProgram:
            return self._program

        def toAddr(self, value: Any) -> Any:
            return None

        def getBytes(self, addr: _FakeAddr, length: int) -> bytes:
            assert addr.offset == 0x18BA14
            return bytes(range(length))

    class _FakeWorkspace:
        def __init__(self) -> None:
            self._api = _FakeApi()

        def get(self, program_id: str) -> _FakeApi:
            return self._api

    class _FakePseudo:
        def disassemble(self, addr: _FakeAddr) -> _FakeIns:
            return _FakeIns(addr, f"nop /* {addr} */", "nop", b"\x1f\x20\x03\xd5")

    monkeypatch.setattr(navigation, "_new_pseudo_disassembler", lambda _prog: _FakePseudo())

    reg = ToolRegistry()
    navigation.register_navigation_tools(reg, _FakeWorkspace())  # type: ignore[arg-type]
    by_name = {t.name: t.handler for t in reg.all_tools()}

    for raw_addr in ("0x18ba14", "18ba14", "0x0018ba14", "ram:0x18ba14"):
        mem = by_name["memory_read"]("p1", raw_addr, 4)
        assert mem["address"] == "0018ba14"
        assert mem["hex"] == "00010203"

    dis = by_name["disassemble_range"]("p1", "0x18ba14", length=12, max_instructions=10)
    assert dis["requested_address"] == "0018ba14"
    assert dis["bytes_disassembled"] == 12
    assert dis["count"] == 3
    assert all(ins["source"] == "pseudo_disassembly" for ins in dis["instructions"])
    assert dis["instructions"][0]["address"] == "0018ba14"
    assert dis["instructions"][1]["address"] == "0018ba18"

    with pytest.raises(ToolInputError, match="1 到 65536"):
        by_name["disassemble_range"]("p1", "0x18ba14", length=65537)


def test_row44_ollvm_deobfuscate_unassigned_block_actionable_error() -> None:
    """Row 44: ollvm_deobfuscate 遇到孤立块时返回含最近前置函数与 function_body_add/function_create 的可操作提示。"""

    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools import inspection

    class _FakeFn:
        def getEntryPoint(self) -> str:
            return "0018b900"

        def getName(self) -> str:
            return "FUN_0018b900"

    class _FakeFM:
        def getFunctionBefore(self, _addr: Any) -> _FakeFn:
            return _FakeFn()

    class _FakeProgram:
        def getFunctionManager(self) -> _FakeFM:
            return _FakeFM()

    class _FakeApi:
        def getCurrentProgram(self) -> _FakeProgram:
            return _FakeProgram()

        def toAddr(self, value: str) -> str:
            return value

        def getFunctionContaining(self, _addr: Any) -> None:
            return None

    class _FakeWorkspace:
        def get(self, _pid: str) -> _FakeApi:
            return _FakeApi()

    reg = ToolRegistry()
    inspection.register_inspection_tools(reg, _FakeWorkspace())  # type: ignore[arg-type]
    deob = {t.name: t.handler for t in reg.all_tools()}["ollvm_deobfuscate"]

    with pytest.raises(ToolInputError) as exc_info:
        deob("p1", address="0x18ba14", mode="cfg")
    msg = str(exc_info.value)
    assert "FUN_0018b900" in msg
    assert "0018b900" in msg
    assert "function_body_add" in msg
    assert "function_create" in msg


def test_wave2_unidbg_auto_package_name_and_missing_jni_hint(
    uds_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import zipfile

    from ghidra_mcp.files import FileStore
    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools

    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        if path == "/v1/jobs" and body is not None:
            captured_specs.append(body)
            return 200, {
                "ok": False,
                "status": "missing_jni",
                "missing_jni": ["com/demo/App->getToken()Ljava/lang/String;"],
            }
        return 404, {}

    store = FileStore(tmp_path / "files")
    apk_bytes_path = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk_bytes_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"FAKE_AXML")
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF\x02\x01\x01" + bytes(11) + b"\xb7\x00" + bytes(44))
    stored_apk = store.add_export("demo.apk", lambda s: s.write(apk_bytes_path.read_bytes()))

    from ghidra_mcp import apk as apk_mod

    monkeypatch.setattr(
        apk_mod,
        "parse_axml",
        lambda _raw: apk_mod.Element(name="manifest", attributes={"package": "com.demo.autodetect"}),
    )

    class _FakeWorkspace:
        def source_of(self, program_id: str) -> dict[str, Any] | None:
            if program_id == "p_apk":
                return {"file_id": stored_apk.file_id, "member": "lib/arm64-v8a/libdemo.so"}
            return None

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, _FakeWorkspace(), plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            res = await tool.handler(
                action="call",
                program_id="p_apk",
                entry="Java_com_demo_App_sign",
            )
            assert len(captured_specs) == 1
            assert captured_specs[0].get("package_name") == "com.demo.autodetect"
            assert "next_step_hint" in res
            assert "analyze(engine='jadx'" in res["next_step_hint"]
            assert "rules" in res["next_step_hint"]
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_jni_natives_hint_follows_registered_jadx_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghidra_mcp.registry import ToolRegistry
    from ghidra_mcp.tools import android

    class _FakeProgram:
        def getExecutableFormat(self) -> str:
            return "Executable and Linking Format (ELF)"

    class _FakeApi:
        def getCurrentProgram(self) -> _FakeProgram:
            return _FakeProgram()

    class _FakeAndroidWorkspace:
        def get(self, _pid: str) -> _FakeApi:
            return _FakeApi()

        def source_of(self, _pid: str) -> None:
            return None

    monkeypatch.setattr(
        android,
        "_scan_jni",
        lambda _prog, **_kw: android.JniScan(statics=(), on_load=None, on_unload=None, tables=()),
    )

    areg = ToolRegistry()
    android.register_android_tools(areg, _FakeAndroidWorkspace())  # type: ignore[arg-type]
    jni_natives = {t.name: t.handler for t in areg.all_tools()}["jni_natives"]

    monkeypatch.setenv("GHIDRA_MCP_JADX_ENABLED", "true")
    res_off = jni_natives("p1")
    assert "jadx_hint" not in res_off

    monkeypatch.delenv("GHIDRA_MCP_JADX_ENABLED", raising=False)
    enabled_registry = ToolRegistry()
    android.register_android_tools(enabled_registry, _FakeAndroidWorkspace(), jadx_enabled=True)
    enabled_tool = enabled_registry.get("jni_natives")
    assert enabled_tool is not None
    res_on = enabled_tool.handler("p1")
    assert "jadx_hint" in res_on
    assert "jni_bridge" in res_on["jadx_hint"]


def test_explicit_apk_path_does_not_infer_package_name_from_different_parent_apk(
    uds_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1: 调用方显式指定不同的 apk_path 时，不得从原 program_id/file_id 的父 APK 推导 package_name。"""

    from ghidra_mcp import apk as apk_mod

    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        if path == "/v1/jobs" and body is not None:
            captured_specs.append(body)
            return 200, {"ok": True, "status": "ok"}
        return 404, {}

    store = FileStore(tmp_path / "files")
    apk_bytes_path = tmp_path / "parent.apk"
    with zipfile.ZipFile(apk_bytes_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"PARENT_AXML")
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF\x02\x01\x01" + bytes(11) + b"\xb7\x00" + bytes(44))
    stored_apk = store.add_export("parent.apk", lambda s: s.write(apk_bytes_path.read_bytes()))

    monkeypatch.setattr(
        apk_mod,
        "parse_axml",
        lambda _raw: apk_mod.Element(name="manifest", attributes={"package": "com.parent.wrong"}),
    )

    class _FakeWorkspace:
        def source_of(self, program_id: str) -> dict[str, Any] | None:
            if program_id == "p_apk":
                return {"file_id": stored_apk.file_id, "member": "lib/arm64-v8a/libdemo.so"}
            return None

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, _FakeWorkspace(), plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            res = await tool.handler(
                action="call",
                program_id="p_apk",
                apk_path="/files/custom_override.apk",
                entry="Java_com_demo_App_sign",
            )
            assert res["ok"] is True
            assert len(captured_specs) == 1
            assert captured_specs[0]["apk_path"] == "/files/custom_override.apk"
            assert "package_name" not in captured_specs[0]
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_rb142_row58_top_level_secondary_args_and_br_offsets_dict_normalization(
    uds_dir: Path,
    tmp_path: Path,
) -> None:
    """RB142 Row 58: 顶层二级参数归并至 args，且 br_offsets 支持对象元素规范化与清晰报错。"""

    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        if path == "/v1/jobs" and body is not None:
            captured_specs.append(body)
            return 200, {"ok": True, "status": "ok", "observed_edges": []}
        return 404, {}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    files_mount="/files",
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg, None, plugin)
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            # 1. Top-level setup_calls / stop_on_setup_error / br_offsets (with dict) / br_regs / max_hits_per_site / capture_dirty / read_memory
            res = await tool.handler(
                action="resolve_indirect",
                target="/files/libdemo.so",
                br_offsets=[
                    {"offset": "0x1040", "reg": "X8"},
                    {"address": 0x1100},
                    "0x1040",
                ],
                br_regs={"0x1100": "x9"},
                max_hits_per_site=64,
                setup_calls=[{"entry": "0x200", "call_args": [1]}],
                stop_on_setup_error=False,
                capture_dirty=True,
                read_memory=[{"address": "0x300", "size": 16}],
            )
            assert res["ok"] is True
            spec = captured_specs[-1]
            assert spec["br_offsets"] == ["0x1040", "0x1100"]
            assert spec["br_regs"] == {"0x1040": "x8", "0x1100": "x9"}
            assert spec["max_hits_per_site"] == 64
            assert spec["setup_calls"] == [{"entry": "0x200", "call_args": [1]}]
            assert spec["stop_on_setup_error"] is False
            assert spec["capture_dirty"] is True
            assert spec["read_memory"] == [{"address": "0x300", "size": 16}]

            # 2. Existing args key is preserved when both top-level and args specify it
            res2 = await tool.handler(
                action="resolve_indirect",
                target="/files/libdemo.so",
                br_offsets=["0x9999"],
                max_hits_per_site=10,
                args={"br_offsets": ["0x2000"], "max_hits_per_site": 20},
            )
            assert res2["ok"] is True
            assert captured_specs[-1]["br_offsets"] == ["0x2000"]
            assert captured_specs[-1]["max_hits_per_site"] == 20

            # 3. Invalid dict in br_offsets raises clear ToolInputError
            with pytest.raises(ToolInputError, match="offset"):
                await tool.handler(
                    action="resolve_indirect",
                    target="/files/libdemo.so",
                    br_offsets=[{"foo": "bar"}],
                )
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_rb142_row59_rules_schema_self_description_and_help_topics(tmp_path: Path) -> None:
    """RB142 Row 59: rules 空库 list 返回 schema_hint，支持 op='help' 与 help(topic='rules')。"""

    plugin = UnidbgPlugin(
        UnidbgPluginConfig(
            enabled=True,
            rules_dir=tmp_path / "rules",
            timeout_seconds=10.0,
            queue_wait_seconds=1.0,
        )
    )
    reg = ToolRegistry(enabled_groups=("unidbg",))
    register_unidbg_plugin_tools(reg, None, plugin)
    tool = reg.get("unidbg_emulate")
    assert tool is not None

    async def _run() -> None:
        # 1. Empty rules list includes schema_hint with copy-pasteable example
        empty_list = await tool.handler(action="rules", args={"op": "list"})
        assert empty_list["ok"] is True
        assert empty_list["count"] == 0
        assert empty_list["keys"] == []
        assert "schema_hint" in empty_list
        hint = empty_list["schema_hint"]
        assert {"list", "get", "save", "delete", "help"}.issubset(set(hint["ops"].keys()))
        assert "match_keys" in hint
        assert "return_types_and_value_formats" in hint
        assert "bytes_hex" in hint["return_types_and_value_formats"]
        example = hint["example_save_call"]
        assert example["action"] == "rules"
        assert example["args"]["op"] == "save"

        # 2. Copy-pasteable example works directly with rules save
        saved = await tool.handler(**example)
        assert saved["ok"] is True
        assert saved["op"] == "save"
        assert saved["rules"]["t/b->a(I[B)[B"]["hex"] == "deadbeef01020304"

        # 3. Non-empty list omits schema_hint
        non_empty_list = await tool.handler(action="rules", args={"op": "list"})
        assert non_empty_list["count"] == 1
        assert "schema_hint" not in non_empty_list

        # 4. rules op='help'
        rules_help = await tool.handler(action="rules", args={"op": "help"})
        assert rules_help["ok"] is True
        assert rules_help["op"] == "help"
        assert "schema" in rules_help
        assert "example_save_call" in rules_help["schema"]

        # 5. action='help' & action='help' with topic='rules' / 'batch_oracle'
        full_help = await tool.handler(action="help")
        assert "rules_schema" in full_help
        assert "batch_oracle_output_schema" in full_help

        topic_rules = await tool.handler(action="help", args={"topic": "rules"})
        assert topic_rules["topic"] == "rules"
        assert "rules_schema" in topic_rules
        assert "action_spec" in topic_rules

        topic_oracle = await tool.handler(action="help", args={"topic": "batch_oracle"})
        assert topic_oracle["topic"] == "batch_oracle"
        assert "batch_oracle_output_schema" in topic_oracle

    asyncio.run(_run())

    # Sandbox emu.help(topic="rules") also works
    emu = build_emu_sandbox_api(plugin, workspace=None)
    sandbox_rules_help = emu["help"](topic="rules")
    assert sandbox_rules_help["topic"] == "rules"
    assert "rules_schema" in sandbox_rules_help


def test_rb142_row60_batch_oracle_result_normalization(uds_dir: Path) -> None:
    """RB142 Row 60: batch_oracle 返回统一 results schema（ok/index/return_type/result/value_hex/error）。"""

    from ghidra_mcp.tools.unidbg_plugin_tools import _normalize_batch_oracle_result

    # 1. Direct unit tests across UniversalHarness + variant hex field shapes
    raw_resp = {
        "ok": True,
        "status": "ok",
        "batch_results": [
            {"ok": True, "result": {"type": "[B", "hex": "DEADBEEF", "base64": "3q2+7w==", "utf8": "..."}},
            {"ok": True, "result": {"type": "int", "value": 42, "hex_value": "0x2a"}},
            {"ok": True, "result": {"type": "long", "value": 4096}},
            {"ok": True, "result": {"int_value": 255, "hex_value": "0xff"}},
            {"ok": True, "result": {"type": "java/lang/String", "value": "hello"}},
            {"ok": True, "result": {"type": "boolean", "value": True}},
            {"ok": True, "bytes_hex": "CAFEBABE"},
            {"ok": True, "data_hex": "01020304"},
            {"ok": True, "result_hex": "aabbccdd"},
            {"ok": True, "result": {"type": "[B", "base64": "AQID"}},
            {"ok": False, "error": "NullPointerException"},
        ],
    }
    norm = _normalize_batch_oracle_result(raw_resp)
    rows = norm["results"]
    assert len(rows) == 11

    expected_keys = {"ok", "index", "return_type", "result", "value_hex", "error"}
    for idx, row in enumerate(rows):
        assert expected_keys.issubset(set(row.keys()))
        assert row["index"] == idx

    assert rows[0] == {"ok": True, "index": 0, "return_type": "bytes", "result": "deadbeef", "value_hex": "deadbeef", "error": None}
    assert rows[1] == {"ok": True, "index": 1, "return_type": "int", "result": 42, "value_hex": "0x2a", "error": None}
    assert rows[2] == {"ok": True, "index": 2, "return_type": "long", "result": 4096, "value_hex": "0x1000", "error": None}
    assert rows[3] == {"ok": True, "index": 3, "return_type": "int", "result": 255, "value_hex": "0xff", "error": None}
    assert rows[4] == {"ok": True, "index": 4, "return_type": "string", "result": "hello", "value_hex": None, "error": None}
    assert rows[5] == {"ok": True, "index": 5, "return_type": "bool", "result": True, "value_hex": None, "error": None}
    assert rows[6] == {"ok": True, "index": 6, "return_type": "bytes", "result": "cafebabe", "value_hex": "cafebabe", "error": None}
    assert rows[7] == {"ok": True, "index": 7, "return_type": "bytes", "result": "01020304", "value_hex": "01020304", "error": None}
    assert rows[8] == {"ok": True, "index": 8, "return_type": "bytes", "result": "aabbccdd", "value_hex": "aabbccdd", "error": None}
    assert rows[9] == {"ok": True, "index": 9, "return_type": "bytes", "result": "010203", "value_hex": "010203", "error": None}
    assert rows[10] == {"ok": False, "index": 10, "return_type": None, "result": None, "value_hex": None, "error": "NullPointerException"}

    # 2. End-to-end UDS round-trip verifies dispatch calls _normalize_batch_oracle_result
    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        if path == "/v1/jobs" and body is not None:
            return 200, {
                "ok": True,
                "status": "ok",
                "batch_results": [
                    {"ok": True, "result": {"type": "[B", "hex": "00112233"}},
                    {"ok": False, "error": "bad input"},
                ],
            }
        return 404, {}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=10.0,
                    queue_wait_seconds=1.0,
                )
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg, None, plugin)
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            res = await tool.handler(
                action="batch_oracle",
                target="/files/libdemo.so",
                entry="0x1234",
                batch_args=[["a"], ["b"]],
            )
            assert res["ok"] is True
            assert res["results"] == [
                {"ok": True, "index": 0, "return_type": "bytes", "result": "00112233", "value_hex": "00112233", "error": None},
                {"ok": False, "index": 1, "return_type": None, "result": None, "value_hex": None, "error": "bad input"},
            ]
        finally:
            await worker.stop()

    asyncio.run(_run())





