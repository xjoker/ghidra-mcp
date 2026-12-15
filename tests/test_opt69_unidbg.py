"""OPT-69 Unidbg P0 & P1 root-cause regression tests.

Covers:
1. P0-1: limits.max_instructions / max_insns & init_max_instructions / init_max_insns normalization,
         backend="auto" decision, conflict rejection (SAF-48 literal-only), and audit_io + quarantine
         recording of worker crashes BEFORE fallback retry on another worker.
2. P0-4: batch_oracle honest outcomes (all-failed -> ok=False, analysis_status="failed";
         partial -> ok=True, analysis_status="partial", ok_rows/failed_rows; all-ok -> complete)
         and alignment with classify_audit_statuses.
3. P1:   apk_path FileStore resolution (file:<id>, bare file_id, 8+ hex prefix, bare filename,
         host FileStore path, relative files/<id>/... and /files/... passthrough) + SAF-48 errors.
4. P1:   _parse_nonneg_int bare hex strings with [a-f] and explicit address fields (no silent
         base-10 misparsing of digit-only Ghidra virtual addresses like "103650290").
5. P1:   jni_env validation alignment with UniversalHarness (rejected on JNI method entries 'Class->method',
         allowed on native symbol/address entries).
"""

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

from ghidra_mcp import unidbg_plugin as unidbg_plugin_mod
from ghidra_mcp.audit_log import classify_audit_statuses
from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _dispatch_unidbg_action,
    _normalize_batch_oracle_result,
    _parse_nonneg_int,
    register_unidbg_plugin_tools,
)
from ghidra_mcp.unidbg_plugin import (
    UnidbgPlugin,
    UnidbgPluginConfig,
    requested_or_auto_dynarmic,
)


class _MockUdsWorker:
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
        self.sock_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.sock_path))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.sock_path.unlink(missing_ok=True)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
        status_code, resp_body = self.handler(method, path, body_data)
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
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="u69_") as short_dir:
        yield Path(short_dir)


def _make_minimal_arm64_elf() -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", header, 16, 3, 183, 1)  # ET_DYN, EM_AARCH64
    return bytes(header)


def _make_minimal_apk(dst: Path) -> bytes:
    with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("lib/arm64-v8a/libdemo.so", _make_minimal_arm64_elf())
    return dst.read_bytes()


# ------------------------------------------------------------------ 1. P0-1: limits normalization & crash audit


def test_p0_1_limits_max_instructions_normalized_and_backend_auto(uds_dir: Path) -> None:
    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok", "busy": False}
        assert isinstance(body, dict)
        captured_specs.append(body)
        return 200, {"ok": True, "status": "ok", "actual_backend": "unicorn2", "result": {"int_value": 1}}

    async def _run() -> None:
        w1 = _MockUdsWorker(uds_dir / "worker-1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))
            # 1. limits.max_instructions normalized to limits.max_insns
            res = await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"max_instructions": 500_000, "init_max_instructions": 100_000},
            )
            assert res["ok"] is True
            lim = captured_specs[-1]["limits"]
            assert lim["max_insns"] == 500_000
            assert lim["init_max_insns"] == 100_000
            assert "max_instructions" not in lim
            assert "init_max_instructions" not in lim
            # requested_or_auto_dynarmic MUST return False for both spellings so no false degraded/dynarmic fallback
            assert requested_or_auto_dynarmic({"action": "call", "limits": {"max_instructions": 500_000}}) is False
            assert requested_or_auto_dynarmic({"action": "call", "limits": {"max_insns": 500_000}}) is False
            assert requested_or_auto_dynarmic({"action": "call", "limits": {"init_max_instructions": 100_000}}) is False
            assert "degraded" not in res

            # 2. Matching max_instructions and max_insns accepted cleanly
            await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1000",
                limits={"max_instructions": 1234, "max_insns": 1234},
            )
            assert captured_specs[-1]["limits"]["max_insns"] == 1234

            # 3. Direct execute_job also normalizes max_instructions -> max_insns
            await plugin.execute_job(
                {"action": "call", "target": "/files/a.so", "entry": "0x1000", "limits": {"max_instructions": 9999}},
            )
            assert captured_specs[-1]["limits"]["max_insns"] == 9999
            assert "max_instructions" not in captured_specs[-1]["limits"]

            # 4. Conflicting or unknown limits keys raise SAF-48 literal-only ToolInputError
            secret_token = "/secret/user/path/bad_key"
            with pytest.raises(ToolInputError) as ei_conf:
                await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="call", target="/files/a.so", entry="0x1000",
                    limits={"max_instructions": 100, "max_insns": 200},
                )
            assert "冲突" in str(ei_conf.value)

            with pytest.raises(ToolInputError) as ei_unk:
                await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="call", target="/files/a.so", entry="0x1000",
                    limits={secret_token: 123},
                )
            assert secret_token not in str(ei_unk.value)
            assert "/secret" not in str(ei_unk.value)
        finally:
            await w1.stop()

    asyncio.run(_run())


def test_p0_1_worker_crash_before_fallback_always_audited_and_quarantined(
    uds_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_events: list[dict[str, Any]] = []

    def _capture_audit(**kwargs: Any) -> None:
        audit_events.append(kwargs)

    monkeypatch.setattr(unidbg_plugin_mod, "record_sidecar_audit", _capture_audit)

    def _w1_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        return 0, None  # Simulate SIGABRT / abrupt EOF on dynarmic

    def _w2_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        assert body.get("backend") == "unicorn2"
        return 200, {"ok": True, "status": "ok", "actual_backend": "unicorn2", "result": {"int_value": 7}}

    async def _run() -> None:
        w1 = _MockUdsWorker(uds_dir / "worker-1.sock", _w1_handler)
        w2 = _MockUdsWorker(uds_dir / "worker-2.sock", _w2_handler)
        await w1.start()
        await w2.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0),
                quarantine_crash_threshold=2,
                quarantine_seconds=3600.0,
            )
            sample_sha = "f" * 64

            # Attempt 1 crashes on worker-1 (dynarmic) -> fallback succeeds on worker-2 (unicorn2)
            res1 = await plugin.execute_job(
                {"action": "call", "target": "/files/crash.so", "entry": "0x1000"},
                sha256=sample_sha,
            )
            assert res1["ok"] is True
            assert res1["worker_id"] == "worker-2"
            assert res1["degraded"] is True
            assert res1["backend_fallback"]["from"] == "dynarmic"

            # BOTH the crashed attempt (worker-1, status="error") AND the fallback attempt (worker-2, status="ok")
            # MUST appear in audit_io!
            assert len(audit_events) == 2
            crash_ev, ok_ev = audit_events[0], audit_events[1]
            assert crash_ev["engine"] == "unidbg"
            assert crash_ev["target"] == "worker-1"
            assert crash_ev["status"] == "error"
            assert crash_ev["error_type"] is not None
            assert ok_ev["target"] == "worker-2"
            assert ok_ev["status"] == "ok"

            # Quarantine MUST have recorded crash #1 and NOT erased it on fallback success!
            assert plugin.quarantine.active_count() == 0
            # A second dynarmic crash on the same sample reaches threshold=2 -> quarantined!
            audit_events.clear()
            res2 = await plugin.execute_job(
                {"action": "call", "target": "/files/crash.so", "entry": "0x1000"},
                sha256=sample_sha,
            )
            assert res2["ok"] is True
            assert len(audit_events) == 2
            assert audit_events[0]["status"] == "error"
            assert plugin.quarantine.active_count() == 1

            # Subsequent call is blocked by quarantine (zero worker dispatch)
            res3 = await plugin.execute_job(
                {"action": "call", "target": "/files/crash.so", "entry": "0x1000"},
                sha256=sample_sha,
            )
            assert res3["ok"] is False
            assert res3["status"] == "quarantined"
            assert res3["quarantined"] is True
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ 2. P0-4: batch_oracle honest outcomes


def test_p0_4_batch_oracle_honest_outcomes_and_audit_classification(uds_dir: Path) -> None:
    # 1. All 6/6 rows failed -> MUST flip ok=False, analysis_status="failed", status="batch_failed"
    raw_all_failed = {
        "ok": True,
        "status": "ok",
        "batch_results": [{"ok": False, "error": f"NativeFaultException row {i}"} for i in range(6)],
    }
    norm_fail = _normalize_batch_oracle_result(raw_all_failed)
    assert norm_fail["ok"] is False
    assert norm_fail["status"] == "batch_failed"
    assert norm_fail["analysis_status"] == "failed"
    assert norm_fail["total_rows"] == 6
    assert norm_fail["ok_rows"] == 0
    assert norm_fail["failed_rows"] == 6
    assert norm_fail["ok_count"] == 0
    assert norm_fail["error_count"] == 6
    assert "6/6" in norm_fail["error"]
    assert classify_audit_statuses(outputs=norm_fail) == ("ok", "error", "failed")

    # 2. Partial batch (4 ok, 2 failed) -> ok=True, analysis_status="partial", partial=True
    raw_partial = {
        "ok": True,
        "status": "ok",
        "batch_results": [
            *[{"ok": True, "result": {"int_value": i}} for i in range(4)],
            *[{"ok": False, "error": "unmapped_read"} for _ in range(2)],
        ],
    }
    norm_part = _normalize_batch_oracle_result(raw_partial)
    assert norm_part["ok"] is True
    assert norm_part["status"] == "partial"
    assert norm_part["analysis_status"] == "partial"
    assert norm_part["partial"] is True
    assert norm_part["total_rows"] == 6
    assert norm_part["ok_rows"] == 4
    assert norm_part["failed_rows"] == 2
    assert classify_audit_statuses(outputs=norm_part) == ("ok", "ok", "partial")

    # 3. All ok (3/3) -> ok=True, status="ok", analysis_status="complete"
    raw_ok = {
        "ok": True,
        "status": "ok",
        "batch_results": [{"ok": True, "result": {"int_value": i}} for i in range(3)],
    }
    norm_ok = _normalize_batch_oracle_result(raw_ok)
    assert norm_ok["ok"] is True
    assert norm_ok["status"] == "ok"
    assert norm_ok["analysis_status"] == "complete"
    assert norm_ok["ok_rows"] == 3
    assert norm_ok["failed_rows"] == 0
    assert classify_audit_statuses(outputs=norm_ok) == ("ok", "ok", "complete")


# ------------------------------------------------------------------ 3. P1: apk_path FileStore resolution


def test_p1_apk_path_filestore_resolution_all_forms(tmp_path: Path, uds_dir: Path) -> None:
    store = FileStore(tmp_path / "files")
    apk_bytes = _make_minimal_apk(tmp_path / "sample.apk")
    stored_apk = store.add_export("demo_app.apk", lambda s: s.write(apk_bytes))
    stored_so = store.add_export("libdemo.so", lambda s: s.write(_make_minimal_arm64_elf()))
    expected_apk_mount = f"/files/{stored_apk.file_id}/data/{stored_apk.name}"

    captured_specs: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        captured_specs.append(body)
        return 200, {"ok": True, "status": "ok", "result": {"int_value": 0}}

    async def _run() -> None:
        w1 = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))
            apk_forms = [
                f"file:{stored_apk.file_id}",
                stored_apk.file_id,
                stored_apk.file_id[:12],
                "demo_app.apk",
                str(store.blob_path(stored_apk.file_id)),
                f"files/{stored_apk.file_id}/data/{stored_apk.name}",
                f"{stored_apk.file_id}/data/{stored_apk.name}",
                expected_apk_mount,
            ]
            for raw_apk in apk_forms:
                res = await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=store, program_open=None,
                    action="call", file_id=stored_so.file_id, entry="0x1000", apk_path=raw_apk,
                )
                assert res["ok"] is True
                assert captured_specs[-1]["apk_path"] == expected_apk_mount, f"failed for apk_path={raw_apk!r}"

            # Unresolvable apk_path fails fast in Python with SAF-48 literal-only ToolInputError
            secret_path = "/Users/secret/private/nonexistent.apk"
            for bad_apk in (f"file:{'0' * 32}", secret_path):
                with pytest.raises(ToolInputError) as ei:
                    await _dispatch_unidbg_action(
                        plugin=plugin, workspace=None, file_store=store, program_open=None,
                        action="call", file_id=stored_so.file_id, entry="0x1000", apk_path=bad_apk,
                    )
                assert secret_path not in str(ei.value)
                assert "/Users/secret" not in str(ei.value)
        finally:
            await w1.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ 4. P1: _parse_nonneg_int bare hex & address fields


def test_p1_parse_nonneg_int_bare_hex_and_address_fields(uds_dir: Path) -> None:
    # Explicit address fields treat bare hex strings (both with [a-f] and digit-only Ghidra addresses) as hex
    assert _parse_nonneg_int("114bcf2e4", label="read_memory.address", is_address=True) == 0x114BCF2E4
    assert _parse_nonneg_int("0x114bcf2e4", label="read_memory.address", is_address=True) == 0x114BCF2E4
    assert _parse_nonneg_int("103650290", label="read_memory.address", is_address=True) == 0x103650290
    assert _parse_nonneg_int("00100000", label="read_memory.address", is_address=True) == 0x100000
    assert _parse_nonneg_int("ram:114bcf2e4", label="read_memory.address", is_address=True) == 0x114BCF2E4
    assert _parse_nonneg_int(0x1000, label="read_memory.address", is_address=True) == 0x1000

    # Non-address fields parse decimal digits as base-10, 0x as hex, and bare [a-f] strings as hex
    assert _parse_nonneg_int("500000", label="limits.max_insns", is_address=False) == 500_000
    assert _parse_nonneg_int("0x10", label="registers 值", is_address=False) == 16
    assert _parse_nonneg_int("deadbeef", label="registers 值", is_address=False) == 0xDEADBEEF

    # Invalid / negative / bool rejected cleanly (SAF-48: no raw input leaked)
    bad = "/secret/not_a_number"
    for raw in (True, False, -1, "-0x10", "", "   ", bad):
        with pytest.raises(ToolInputError) as ei:
            _parse_nonneg_int(raw, label="read_memory.address", is_address=True)
        assert bad not in str(ei.value)

    # End-to-end read_memory with bare hex & digit-only Ghidra addresses
    captured: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        captured.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        w1 = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))
            res = await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="unpack", target="/files/a.so",
                read_memory=[
                    {"address": "114bcf2e4", "size": 96},
                    {"address": "103650290", "size": 16},
                ],
            )
            assert res["ok"] is True
            assert captured[-1]["read_memory"] == [
                {"address": "0x114bcf2e4", "size": 96},
                {"address": "0x103650290", "size": 16},
            ]
        finally:
            await w1.stop()

    asyncio.run(_run())


# ------------------------------------------------------------------ 5. P1: jni_env validation alignment


def test_p1_jni_env_validation_aligned_with_universal_harness(uds_dir: Path) -> None:
    captured: list[dict[str, Any]] = []

    def _handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        captured.append(body)
        return 200, {"ok": True, "status": "ok"}

    async def _run() -> None:
        w1 = _MockUdsWorker(uds_dir / "w1.sock", _handler)
        await w1.start()
        try:
            plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=uds_dir))

            # 1. Native address / symbol entry ALLOWS {"type": "jni_env"}
            res_native = await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="0x1234",
                call_args=[{"type": "jni_env"}, {"type": "null"}, {"type": "jstring", "value": "hi"}],
            )
            assert res_native["ok"] is True
            assert captured[-1]["args"][0] == {"type": "jni_env"}

            # 2. JNI method entry ('Class->method') REJECTS {"type": "jni_env"} upfront with clear ToolInputError
            with pytest.raises(ToolInputError, match="jni_env"):
                await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="call", target="/files/a.so", entry="com/example/Foo->bar(Ljava/lang/String;)I",
                    call_args=[{"type": "jni_env"}, {"type": "jstring", "value": "hi"}],
                )

            # 3. Also rejected in batch_oracle & setup_calls for JNI method entries
            with pytest.raises(ToolInputError, match="jni_env"):
                await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="batch_oracle", target="/files/a.so", entry="com/example/Foo->bar(I)I",
                    batch_args=[[{"type": "jni_env"}, 1]],
                )
            with pytest.raises(ToolInputError, match="jni_env"):
                await _dispatch_unidbg_action(
                    plugin=plugin, workspace=None, file_store=None, program_open=None,
                    action="call", target="/files/a.so", entry="0x1234",
                    setup_calls=[{"entry": "com/example/Foo->init()V", "call_args": [{"type": "jni_env"}]}],
                )

            # 4. bool / boolean descriptors accepted in call_args (matching UniversalHarness)
            res_bool = await _dispatch_unidbg_action(
                plugin=plugin, workspace=None, file_store=None, program_open=None,
                action="call", target="/files/a.so", entry="com/example/Foo->bar([Ljava/lang/Object;)I",
                call_args=[[{"type": "long", "value": 12345678}, {"type": "boolean", "value": True}]],
            )
            assert res_bool["ok"] is True
        finally:
            await w1.stop()

    asyncio.run(_run())


def test_public_tools_count_preserved() -> None:
    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=False))
    reg = ToolRegistry(enabled_groups=("unidbg",))
    register_unidbg_plugin_tools(reg, None, plugin)
    assert [t.name for t in reg.enabled_tools()] == ["unidbg_emulate"]
