"""Opt66 P0-1 regression tests: FileStore .store_id mount sentinel, worker /health verification,
infra_fault reclassification, Case A bare-name target resolution, and stale hint cleanup.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
import stat
import tempfile
import zipfile
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import (
    _CRASH_STATUSES,
    _SAMPLE_FAULT_STATUSES,
    UnidbgPlugin,
    UnidbgPluginConfig,
    _is_sample_fault_response,
)

_ELF64_ARM64_MIN = (
    b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x03\x00" + b"\xb7\x00" + b"\x00" * 44
)


class _MockUdsWorker:
    """Minimal HTTP/1.1-over-UDS mock worker."""

    def __init__(
        self,
        sock_path: Path,
        handler: Callable[[str, str, dict[str, Any]], tuple[int, dict[str, Any]]],
    ) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        self.sock_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle, path=str(self.sock_path))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        self.sock_path.unlink(missing_ok=True)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("latin1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            clen = int(headers.get("content-length", "0"))
            raw_body = await reader.readexactly(clen) if clen > 0 else b""
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            status_code, resp = self.handler(method, path, body)
            payload = json.dumps(resp).encode("utf-8")
            reason = HTTPStatus(status_code).phrase
            head = (
                f"HTTP/1.1 {status_code} {reason}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("latin1")
            writer.write(head + payload)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


@pytest.fixture
def uds_dir() -> Path:
    with tempfile.TemporaryDirectory(prefix="u66_") as td:
        yield Path(td)


def _make_apk_bytes(member_name: str, member_bytes: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 16)
        zf.writestr(member_name, member_bytes)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. FileStore .store_id sentinel & cross-UID read-only permissions
# ---------------------------------------------------------------------------


def test_filestore_persists_store_id_sentinel_and_permissions(tmp_path: Path) -> None:
    root = tmp_path / "files"
    store1 = FileStore(root)

    sentinel = root / ".store_id"
    assert sentinel.is_file()
    assert re.fullmatch(r"[0-9a-f]{32}", store1.store_id)
    assert sentinel.read_text(encoding="utf-8").strip() == store1.store_id
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o644
    assert stat.S_IMODE(root.stat().st_mode) == 0o755

    # Re-opening the same root preserves store_id
    store2 = FileStore(root)
    assert store2.store_id == store1.store_id
    assert store2.list() == []

    # Exported file & directories remain cross-UID readable
    stored = store2.add_export("libtiny.so", lambda s: s.write(_ELF64_ARM64_MIN))
    blob = store2.blob_path(stored.file_id)
    assert stat.S_IMODE(blob.stat().st_mode) == 0o644
    assert stat.S_IMODE(blob.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(blob.parent.parent.stat().st_mode) == 0o755
    assert [f.file_id for f in store2.list()] == [stored.file_id]


def test_filestore_heals_empty_store_id_sentinel(tmp_path: Path) -> None:
    root = tmp_path / "files"
    root.mkdir(parents=True)
    (root / ".store_id").write_text("   \n", encoding="utf-8")

    store = FileStore(root)
    assert re.fullmatch(r"[0-9a-f]{32}", store.store_id)
    assert (root / ".store_id").read_text(encoding="utf-8").strip() == store.store_id


# ---------------------------------------------------------------------------
# 2. UnidbgPlugin.health_check mount verification
# ---------------------------------------------------------------------------


def test_health_check_detects_files_mount_mismatch_and_matches_valid_store_id(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")

    def _ok_handler(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {
            "status": "ok",
            "files_root_exists": True,
            "files_store_id": store.store_id,
        }

    def _missing_root_handler(
        method: str, path: str, body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        return 200, {
            "status": "ok",
            "files_root_exists": False,
            "files_store_id": None,
        }

    def _null_sid_handler(
        method: str, path: str, body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        return 200, {
            "status": "ok",
            "files_root_exists": True,
            "files_store_id": None,
        }

    def _wrong_sid_handler(
        method: str, path: str, body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        return 200, {
            "status": "ok",
            "files_root_exists": True,
            "files_store_id": "deadbeef" * 4,
        }

    def _legacy_handler(
        method: str, path: str, body: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        return 200, {"status": "ok"}

    async def _run() -> None:
        workers = [
            _MockUdsWorker(uds_dir / "w_match.sock", _ok_handler),
            _MockUdsWorker(uds_dir / "w_no_root.sock", _missing_root_handler),
            _MockUdsWorker(uds_dir / "w_null_sid.sock", _null_sid_handler),
            _MockUdsWorker(uds_dir / "w_wrong_sid.sock", _wrong_sid_handler),
            _MockUdsWorker(uds_dir / "w_legacy.sock", _legacy_handler),
        ]
        for w in workers:
            await w.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files")
            )

            # Without file_store: backwards compatible, all 5 healthy
            h_compat = await plugin.health_check()
            assert h_compat["stats"]["workers_healthy"] == 5

            # With file_store: 3 mismatched workers marked unhealthy with files_mount_mismatch
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, None, plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")
            h = await tool.handler(action="status")

            by_id = {w["worker_id"]: w for w in h["workers"]}
            assert by_id["w_match"]["healthy"] is True
            assert by_id["w_match"]["status"] == "healthy"
            assert by_id["w_legacy"]["healthy"] is True
            assert by_id["w_legacy"]["status"] == "healthy"

            for bad_id in ("w_no_root", "w_null_sid", "w_wrong_sid"):
                assert by_id[bad_id]["healthy"] is False
                assert by_id[bad_id]["status"] == "files_mount_mismatch"
                assert by_id[bad_id]["error"] == "files_mount_mismatch"

            assert h["stats"]["workers_total"] == 5
            assert h["stats"]["workers_healthy"] == 2
            assert h["stats"]["workers_unhealthy"] == 3
        finally:
            for w in workers:
                await w.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. infra_fault / files_mount_mismatch never treated as sample fault / quarantined
# ---------------------------------------------------------------------------


def test_infra_fault_and_mount_mismatch_excluded_from_sample_faults() -> None:
    assert "infra_fault" not in _SAMPLE_FAULT_STATUSES
    assert "files_mount_mismatch" not in _SAMPLE_FAULT_STATUSES
    assert "infra_fault" not in _CRASH_STATUSES
    assert "files_mount_mismatch" not in _CRASH_STATUSES
    assert _is_sample_fault_response({"ok": False, "status": "files_mount_mismatch"}) is False
    assert _is_sample_fault_response({"ok": False, "status": "infra_fault"}) is False
    assert _is_sample_fault_response({"ok": False, "infra_fault": True, "status": "error"}) is False


# ---------------------------------------------------------------------------
# 4. Reclassify "Target binary not found or unreadable" when host lpath exists
# ---------------------------------------------------------------------------


def test_worker_unreadable_reclassified_to_files_mount_mismatch_without_quarantine(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("libtiny.so", lambda s: s.write(_ELF64_ARM64_MIN))

    def _handler(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok", "files_root_exists": True, "files_store_id": None}
        return 200, {
            "ok": False,
            "status": "invalid_request",
            "error": f"Target binary not found or unreadable: {body.get('target')}",
        }

    async def _run() -> None:
        worker = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files"),
                quarantine_crash_threshold=1,
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, None, plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            # Host file exists -> reclassified to files_mount_mismatch + infra_fault=True
            for _ in range(3):
                res = await tool.handler(action="call", file_id=stored.file_id, entry="0x100")
                assert res["ok"] is False
                assert res["status"] == "files_mount_mismatch"
                assert res["infra_fault"] is True
                assert "next_step_hint" in res
                assert "/files" in res["next_step_hint"]
                assert "FileStore" in res["next_step_hint"]

            # Never quarantined on infra mount mismatch
            assert plugin.quarantine.active_count() == 0
            assert plugin.quarantine.check(stored.sha256) is None

            # Genuine nonexistent target (host lpath missing) -> stays invalid_request
            missing_res = await tool.handler(
                action="call", target="/files/nonexistent/data/nope.so", entry="0x100"
            )
            assert missing_res["ok"] is False
            assert missing_res["status"] == "invalid_request"
            assert not missing_res.get("infra_fault")
        finally:
            await worker.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. Case A bare-name target resolution (workspace + file_store)
# ---------------------------------------------------------------------------


def test_bare_name_target_resolves_via_workspace_list_programs(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")
    apk_bytes = _make_apk_bytes("lib/arm64-v8a/libtiny.so", _ELF64_ARM64_MIN)
    apk_stored = store.add_export("demo.apk", lambda s: s.write(apk_bytes))

    class _FakeWorkspace:
        def list_programs(self) -> list[dict[str, Any]]:
            return [
                {
                    "program_id": "prog-tiny",
                    "name": "arm64-v8a_libtiny.so",
                    "source": {
                        "file_id": apk_stored.file_id,
                        "member": "lib/arm64-v8a/libtiny.so",
                    },
                }
            ]

    captured: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok", "files_root_exists": True, "files_store_id": store.store_id}
        captured.append(body)
        return 200, {"ok": True, "status": "ok", "result": {"int_value": 42}}

    async def _run() -> None:
        worker = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files")
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, _FakeWorkspace(), plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            res = await tool.handler(
                action="call",
                target="arm64-v8a_libtiny.so",
                entry="Java_demo_calc",
            )
            assert res["ok"] is True
            assert len(captured) == 1
            spec = captured[0]
            assert spec["target"].startswith("/files/")
            assert spec["target"].endswith("/data/arm64-v8a_libtiny.so")
            assert spec["apk_path"] == f"/files/{apk_stored.file_id}/data/demo.apk"
            assert spec["arch"] == "arm64"
            assert spec["platform"] == "android"
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_bare_name_target_resolves_via_file_store_list_and_list_files(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("arm64-v8a_libtiny.so", lambda s: s.write(_ELF64_ARM64_MIN))
    captured: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok", "files_root_exists": True, "files_store_id": store.store_id}
        captured.append(body)
        return 200, {"ok": True, "status": "ok", "result": {"int_value": 7}}

    async def _run() -> None:
        worker = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files")
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, None, plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            res = await tool.handler(
                action="call", target="arm64-v8a_libtiny.so", entry="0x100"
            )
            assert res["ok"] is True
            assert captured[0]["target"] == f"/files/{stored.file_id}/data/arm64-v8a_libtiny.so"

            # Also verify a mock file_store exposing list_files() works
            class _ListFilesStore:
                store_id = "mock-sid"

                def list_files(self) -> list[dict[str, Any]]:
                    return [
                        {
                            "file_id": "a" * 32,
                            "name": "libmock.so",
                            "sha256": "b" * 64,
                        }
                    ]

            reg2 = ToolRegistry()
            register_unidbg_plugin_tools(reg2, None, plugin, file_store=_ListFilesStore())
            tool2 = next(t for t in reg2.all_tools() if t.name == "unidbg_emulate")
            res2 = await tool2.handler(action="call", target="libmock.so", entry="0x200")
            assert res2["ok"] is True
            assert captured[1]["target"] == f"/files/{'a' * 32}/data/libmock.so"
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_bare_name_target_ambiguous_raises_saf48_tool_input_error(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")
    store.add_export("libdup.so", lambda s: s.write(_ELF64_ARM64_MIN + b"\x01"))
    store.add_export("libdup.so", lambda s: s.write(_ELF64_ARM64_MIN + b"\x02"))

    plugin = UnidbgPlugin(
        UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files")
    )
    reg = ToolRegistry()
    register_unidbg_plugin_tools(reg, None, plugin, file_store=store)
    tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

    with pytest.raises(ToolInputError) as exc_info:
        asyncio.run(tool.handler(action="call", target="libdup.so", entry="0x100"))
    msg = str(exc_info.value)
    assert "libdup.so" in msg
    assert str(tmp_path) not in msg


# ---------------------------------------------------------------------------
# 6. Stale tool name cleanup in hints
# ---------------------------------------------------------------------------


def test_missing_jni_hint_uses_analyze_engine_jadx_instead_of_legacy_name(
    tmp_path: Path, uds_dir: Path
) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("libtiny.so", lambda s: s.write(_ELF64_ARM64_MIN))

    def _handler(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/health":
            return 200, {"status": "ok", "files_root_exists": True, "files_store_id": store.store_id}
        return 200, {
            "ok": False,
            "status": "missing_jni",
            "missing_jni": ["com/demo/App->getToken()Ljava/lang/String;"],
        }

    async def _run() -> None:
        worker = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, files_mount="/files")
            )
            reg = ToolRegistry()
            register_unidbg_plugin_tools(reg, None, plugin, file_store=store)
            tool = next(t for t in reg.all_tools() if t.name == "unidbg_emulate")

            res = await tool.handler(action="call", file_id=stored.file_id, entry="Java_demo_sign")
            hint = res["next_step_hint"]
            assert "analyze(engine='jadx'" in hint
            assert "jadx_analyze" not in hint
            assert "sym_analyze" not in hint
        finally:
            await worker.stop()

    asyncio.run(_run())
