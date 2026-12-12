"""Regression tests for opt53 P2 unidbg improvements.

Covers:
1. Explicit top-level ``degraded: True`` and
   ``degraded_reason: "backend_fallback_dynarmic_to_unicorn2"`` whenever a
   dynarmic (or auto-selected dynarmic) job falls back to unicorn2 — via either
   Python crash-retry fallback or sidecar-internal fallback — while keeping
   ``actual_backend`` / ``backend_fallback`` intact and NOT setting ``degraded``
   when unicorn2 was intentionally requested or required.
2. ``emulate(action="call")`` post-call ``capture_dirty`` and
   ``dump_address`` / ``dump_size`` forwarding (top-level and ``args={...}``),
   outbox ``dump_file`` ingestion into ``file_store``, and ``UniversalHarness.java``
   writable-region diffing + post-call dump contract & syntax balance.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import struct
import tempfile
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import (
    DEGRADED_REASON_BACKEND_FALLBACK,
    UnidbgPlugin,
    UnidbgPluginConfig,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
UNIVERSAL_HARNESS_JAVA = (
    REPO_ROOT
    / "sidecar"
    / "unidbg"
    / "src"
    / "main"
    / "java"
    / "com"
    / "ghidramcp"
    / "unidbg"
    / "UniversalHarness.java"
)


def _make_elf64_arm64() -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 3)  # ET_DYN
    struct.pack_into("<H", buf, 18, 183)  # EM_AARCH64
    return bytes(buf)


class _MockUdsServer:
    """Minimal asyncio UDS HTTP/1.1 mock server (supports status=0 to drop socket)."""

    def __init__(self, socket_path: Path, handler: Any) -> None:
        self.socket_path = socket_path
        self.handler = handler
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.socket_path))

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self.socket_path.exists():
            self.socket_path.unlink()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            writer.close()
            return
        lines = raw_head.decode("latin-1").split("\r\n")
        req_line = lines[0].split(" ")
        method, path = req_line[0], req_line[1]
        content_len = 0
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "content-length":
                    content_len = int(v.strip())
        body_bytes = await reader.readexactly(content_len) if content_len > 0 else b""
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else None
        status, payload = self.handler(method, path, body)
        if status == 0:
            writer.close()
            return
        resp_bytes = json.dumps(payload).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(resp_bytes)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        writer.write(head + resp_bytes)
        await writer.drain()
        writer.close()


@pytest.fixture
def uds_dir() -> Path:
    with tempfile.TemporaryDirectory(prefix="opt53_p2_uds_", dir="/tmp") as td:
        yield Path(td)


# ------------------------------------------------ 1. Backend fallback degraded


def test_dynarmic_to_unicorn2_fallback_sets_degraded_and_reason(tmp_path: Path, uds_dir: Path) -> None:
    """Both Python-side and sidecar-side dynarmic->unicorn2 fallbacks set degraded + degraded_reason."""
    store = FileStore(tmp_path / "store")
    stored_elf = store.add_export("libsample.so", lambda s: s.write(_make_elf64_arm64()))

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        if path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        entry = body.get("entry")
        backend = str(body.get("backend") or "auto")

        # 1. Socket drop on dynarmic -> Python retries on unicorn2
        if entry == "drop_once" and backend != "unicorn2":
            return 0, None
        if entry == "drop_once":
            return 200, {"ok": True, "status": "ok", "actual_backend": "unicorn2"}

        # 2. Sidecar internal fallback returning backend_fallback metadata
        if entry == "sidecar_fb_explicit":
            return 200, {
                "ok": True,
                "status": "ok",
                "backend": "unicorn2",
                "actual_backend": "unicorn2",
                "backend_fallback": {
                    "from": "dynarmic",
                    "to": "unicorn2",
                    "reason": "BackendException",
                },
            }

        # 3. Sidecar internal fallback returning only actual_backend="unicorn2"
        if entry == "sidecar_fb_implicit":
            return 200, {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
            }

        # 4. Intentional unicorn2 run (explicit backend, trace, resolve_indirect, or max_insns > 0)
        if entry == "intentional_unicorn":
            return 200, {
                "ok": True,
                "status": "ok",
                "backend": "unicorn2",
                "actual_backend": "unicorn2",
            }

        # 5. Clean dynarmic run
        return 200, {"ok": True, "status": "ok", "backend": "dynarmic", "actual_backend": "dynarmic"}

    async def _run() -> None:
        srv = _MockUdsServer(uds_dir / "w1.sock", _handler)
        await srv.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(reg, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            # Case 1: Python crash-retry fallback (auto-selected dynarmic -> unicorn2)
            r_drop = await tool.handler(action="call", file_id=stored_elf.file_id, entry="drop_once")
            assert r_drop["ok"] is True
            assert r_drop["degraded"] is True
            assert r_drop["degraded_reason"] == DEGRADED_REASON_BACKEND_FALLBACK
            assert r_drop["actual_backend"] == "unicorn2"
            assert r_drop["backend_fallback"] == {
                "from": "dynarmic",
                "to": "unicorn2",
                "reason": "worker_crash",
            }

            # Case 2: Sidecar-internal fallback with existing backend_fallback preserved
            r_sc_exp = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="sidecar_fb_explicit",
                args={"backend": "dynarmic"},
            )
            assert r_sc_exp["ok"] is True
            assert r_sc_exp["degraded"] is True
            assert r_sc_exp["degraded_reason"] == "backend_fallback_dynarmic_to_unicorn2"
            assert r_sc_exp["actual_backend"] == "unicorn2"
            assert r_sc_exp["backend_fallback"] == {
                "from": "dynarmic",
                "to": "unicorn2",
                "reason": "BackendException",
            }

            # Case 3: Sidecar-internal fallback detected via actual_backend="unicorn2" on auto-dynarmic
            r_sc_imp = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="sidecar_fb_implicit",
            )
            assert r_sc_imp["ok"] is True
            assert r_sc_imp["degraded"] is True
            assert r_sc_imp["degraded_reason"] == "backend_fallback_dynarmic_to_unicorn2"
            assert r_sc_imp["actual_backend"] == "unicorn2"
            assert r_sc_imp["backend_fallback"]["from"] == "dynarmic"
            assert r_sc_imp["backend_fallback"]["to"] == "unicorn2"

            # Case 4a: Explicit backend="unicorn2" must NOT be marked degraded
            r_u2 = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="intentional_unicorn",
                args={"backend": "unicorn2"},
            )
            assert r_u2["ok"] is True
            assert "degraded" not in r_u2
            assert "degraded_reason" not in r_u2

            # Case 4b: trace action requires unicorn2 -> NOT degraded
            r_trace = await tool.handler(
                action="trace",
                file_id=stored_elf.file_id,
                entry="intentional_unicorn",
            )
            assert r_trace["ok"] is True
            assert "degraded" not in r_trace
            assert "degraded_reason" not in r_trace

            # Case 4c: call with limits.max_insns > 0 intentionally selects unicorn2 -> NOT degraded
            r_limit = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="intentional_unicorn",
                limits={"max_insns": 5000},
            )
            assert r_limit["ok"] is True
            assert "degraded" not in r_limit
            assert "degraded_reason" not in r_limit

            # Case 5: Clean dynarmic run -> NOT degraded
            r_clean = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="clean_fn",
            )
            assert r_clean["ok"] is True
            assert "degraded" not in r_clean
            assert "degraded_reason" not in r_clean
        finally:
            await srv.close()

    asyncio.run(_run())


# ------------------------------------ 2. call capture_dirty + post-call dump


def test_call_forwards_capture_dirty_and_dump_and_ingests_outbox(tmp_path: Path, uds_dir: Path) -> None:
    """action='call' forwards capture_dirty/dump_address/dump_size and ingests dump_file into file_store."""
    store = FileStore(tmp_path / "store")
    outbox = tmp_path / "outbox"
    outbox.mkdir()
    stored_elf = store.add_export("libsample.so", lambda s: s.write(_make_elf64_arm64()))

    seen_specs: list[dict[str, Any]] = []
    opened_file_ids: list[str] = []

    def _fake_open(*, file_id: str) -> dict[str, Any]:
        opened_file_ids.append(file_id)
        return {"program_id": f"prog_{file_id}"}

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        seen_specs.append(body)
        resp: dict[str, Any] = {
            "ok": True,
            "status": "ok",
            "actual_backend": "dynarmic",
            "result": {"type": "int", "value": 0},
        }
        if body.get("capture_dirty"):
            resp["dirty_regions"] = [
                {"offset": "0x2000", "vaddr": "0x40002000", "size": 4096},
            ]
            resp["dirty_regions_truncated"] = False
        if body.get("dump_address") is not None:
            dump_name = f"call_dump_{len(seen_specs)}.bin"
            dump_bytes = b"\xde\xad\xbe\xef" * 16
            (outbox / dump_name).write_bytes(dump_bytes)
            resp["dump_file"] = dump_name
            resp["dump_path"] = f"/outbox/{dump_name}"
            resp["dump_address"] = str(body["dump_address"])
            resp["dump_size"] = len(dump_bytes)
            resp["dump_hex"] = dump_bytes.hex()
            resp["dump_status"] = "ok"
        return 200, resp

    async def _run() -> None:
        srv = _MockUdsServer(uds_dir / "w1.sock", _handler)
        await srv.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    outbox_dir=outbox,
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            reg = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(
                reg,
                workspace=None,
                unidbg_plugin=plugin,
                file_store=store,
                program_open=_fake_open,
            )
            tool = reg.get("unidbg_emulate")
            assert tool is not None

            # 1. Top-level capture_dirty + dump_address + dump_size + open=True
            res_top = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="0x1234",
                capture_dirty=True,
                dump_address="0x40002000",
                dump_size=64,
                open=True,
            )
            assert res_top["ok"] is True
            assert seen_specs[-1]["capture_dirty"] is True
            assert seen_specs[-1]["dump_address"] == "0x40002000"
            assert seen_specs[-1]["dump_size"] == 64
            assert res_top["dirty_regions"] == [
                {"offset": "0x2000", "vaddr": "0x40002000", "size": 4096}
            ]
            assert res_top["dump_status"] == "ok"
            assert res_top["dump_hex"] == (b"\xde\xad\xbe\xef" * 16).hex()
            assert res_top["file_id"]
            assert len(res_top["ingested_files"]) == 1
            assert res_top["ingested_files"][0]["size_bytes"] == 64
            assert res_top["program_id"] == f"prog_{res_top['file_id']}"
            assert opened_file_ids == [res_top["file_id"]]
            assert not (outbox / "call_dump_1.bin").exists()

            # 2. Nested inside args={...}
            res_args = await tool.handler(
                action="call",
                file_id=stored_elf.file_id,
                entry="0x1234",
                args={
                    "capture_dirty": True,
                    "dump_address": "0x2000",
                    "dump_size": 128,
                },
            )
            assert res_args["ok"] is True
            assert seen_specs[-1]["capture_dirty"] is True
            assert seen_specs[-1]["dump_address"] == "0x2000"
            assert seen_specs[-1]["dump_size"] == 128
            assert res_args["file_id"]
            assert len(res_args["ingested_files"]) == 1

            # 3. Invalid dump_size rejected with ToolInputError
            for bad_size in (0, -16, True):
                with pytest.raises(ToolInputError, match="dump_size"):
                    await tool.handler(
                        action="call",
                        file_id=stored_elf.file_id,
                        entry="0x1234",
                        dump_address="0x2000",
                        dump_size=bad_size,
                    )

            # 4. Help payload documents dump_address & dump_size on call
            help_res = await tool.handler(action="help")
            assert "dump_address" in help_res["actions"]["call"]["optional"]
            assert "dump_size" in help_res["actions"]["call"]["optional"]
        finally:
            await srv.close()

    asyncio.run(_run())


# ------------------------------------ 3. UniversalHarness.java contract & syntax


def _strip_java_comments_and_strings(src: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def test_universal_harness_java_p2_contract_and_balance() -> None:
    """UniversalHarness.java has balanced delimiters and implements P2 fallback + call dirty/dump."""
    src = UNIVERSAL_HARNESS_JAVA.read_text(encoding="utf-8")
    stripped = _strip_java_comments_and_strings(src)

    # Brace / paren / bracket balance check
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    stack: list[str] = []
    for ch in stripped:
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in closing:
            assert stack and stack[-1] == ch, f"Unbalanced delimiter '{ch}' in UniversalHarness.java"
            stack.pop()
    assert not stack, f"Unclosed delimiters in UniversalHarness.java: {stack}"

    # 1. Dynarmic -> unicorn2 auto-fallback marks degraded + degraded_reason + backend_fallback
    assert 'fallbackResp.addProperty("degraded", true);' in src
    assert 'fallbackResp.addProperty("degraded_reason", "backend_fallback_dynarmic_to_unicorn2");' in src
    assert 'fallbackResp.add("backend_fallback", fb);' in src

    # 2. Writable loaded module regions snapshotting & diffing for capture_dirty
    assert "snapshotWritableModuleRegions(" in src
    assert "diffWritableRegionSnapshots(" in src
    assert "UnicornConst.UC_PROT_WRITE" in src

    # 3. Post-call dump_address / dump_size using single-point resolveDumpAddress -> resolveTargetAddress
    assert 'if ("call".equals(action)' in src
    assert 'response.addProperty("dump_file", fileName);' in src
    assert 'response.addProperty("dump_hex", bytesToHex(hexSlice));' in src
    assert 'response.addProperty("dump_status", "ok");' in src
    assert 'response.addProperty("dump_status", "empty_or_unmapped");' in src
