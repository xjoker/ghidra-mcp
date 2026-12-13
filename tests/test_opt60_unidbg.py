"""opt60 Unidbg sidecar & Python plugin regression tests.

Covers:
1. Uncached (`cache_key is None`) and cached `record_sidecar_audit` coverage + `error_type`/`error_message` propagation when `not result.get("ok")`.
2. `jni_fault` & `init_insn_limit` sample-fault handling (never trips worker circuit breaker) and `limits.init_max_insns` intentional Unicorn2 selection.
3. `read_memory` item `length` alias for `size` (including validation bounds).
4. Non-fatal warning `"fold_trace is only active when action='trace'"` when `fold_trace=True` on `action != "trace"`.
5. `call_args` / `batch_args` / `setup_calls` `buffer` & `bytes` bare even-length hex (>= 8 chars, no `0x` prefix, no explicit `encoding`) warning without breaking ASCII UTF-8 callers.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.audit_log import AuditLogConfig, FullAuditLogger, set_active_audit_logger
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import (
    UnidbgPlugin,
    UnidbgPluginConfig,
    UnidbgWorkerError,
    requested_or_auto_dynarmic,
)

from test_unidbg_plugin import MockUdsWorkerServer, uds_dir  # noqa: F401


def _tool(plugin: UnidbgPlugin) -> Any:
    registry = ToolRegistry(enabled_groups=("unidbg",))
    register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=None)
    tool = registry.get("unidbg_emulate")
    assert tool is not None
    return tool


def _plugin(sock_dir: Path, **kw: Any) -> UnidbgPlugin:
    return UnidbgPlugin(
        UnidbgPluginConfig(
            enabled=True,
            socket_dir=sock_dir,
            timeout_seconds=5.0,
            queue_wait_seconds=1.0,
        ),
        **kw,
    )


def _run_with_worker(sock_dir: Path, handler: Any, body: Any, **plugin_kw: Any) -> list[Any]:
    async def _run() -> list[Any]:
        worker = MockUdsWorkerServer(sock_dir / "w1.sock", handler)
        await worker.start()
        try:
            await body(_plugin(sock_dir, **plugin_kw))
        finally:
            await worker.stop()
        return worker.requests

    return asyncio.run(_run())


def _ok_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
    if method == "GET" and path == "/health":
        return 200, {"status": "ok"}
    return 200, {"ok": True, "status": "ok", "result": {"int_value": 1}}


CALL = {"action": "call", "target": "/files/libprobe.so", "entry": "0x1000"}


def test_uncached_and_cached_sidecar_audit_records_ok_and_error_details(
    tmp_path: Path,
    uds_dir: Path,  # noqa: F811
) -> None:
    audit_dir = tmp_path / "audit"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(logger)

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        act = body.get("action")
        entry = body.get("entry")
        if act == "call" and entry == "ok_fn":
            return 200, {"ok": True, "status": "ok", "result": {"int_value": 7}}
        if act == "call" and entry == "jni_npe":
            return 200, {
                "ok": False,
                "status": "jni_fault",
                "error": 'JNI fault: NullPointerException: "jmethodID" is null',
                "fault_detail": {"pc": "0x7ffff0110", "lr": "0x12000450", "reason": '"jmethodID" is null'},
            }
        if act == "trace":
            return 200, {
                "ok": False,
                "status": "init_insn_limit",
                "error": "Init instruction limit reached (15000000); target entry 'sub_1000' was not reached",
            }
        if act == "dump":
            return 200, {"ok": True, "status": "ok", "dump_size": 64}
        if act == "unpack" and body.get("target") == "/files/bad_init.so":
            return 200, {
                "ok": False,
                "status": "jni_fault",
                "error": "JNI fault during JNI_OnLoad: jfieldID is null",
            }
        return 500, {"error": "boom"}

    try:
        async def body(plugin: UnidbgPlugin) -> None:
            tool = _tool(plugin)
            # 1. Uncached call (ok=True)
            r_ok = await tool.handler(action="call", target="/files/libprobe.so", entry="ok_fn")
            assert r_ok["ok"] is True

            # 2. Uncached call (ok=False, jni_fault)
            r_jni = await tool.handler(action="call", target="/files/libprobe.so", entry="jni_npe")
            assert r_jni["ok"] is False
            assert r_jni["status"] == "jni_fault"

            # 3. Uncached trace (ok=False, init_insn_limit)
            r_lim = await tool.handler(action="trace", target="/files/libprobe.so", entry="sub_1000")
            assert r_lim["ok"] is False
            assert r_lim["status"] == "init_insn_limit"

            # 4. Uncached dump (ok=True)
            r_dump = await tool.handler(action="dump", target="/files/libprobe.so")
            assert r_dump["ok"] is True

            # 5. Cached-path leader unpack returning ok=False (must pass error_type + error_message)
            r_unpack = await tool.handler(action="unpack", target="/files/bad_init.so")
            assert r_unpack["ok"] is False

            # 6. Uncached call raising UnidbgWorkerError (HTTP 500)
            with pytest.raises(UnidbgWorkerError):
                await tool.handler(action="call", target="/files/libprobe.so", entry="server_500")

        _run_with_worker(uds_dir, handler, body)
    finally:
        set_active_audit_logger(None)
        logger.flush()
        logger.close()

    records: list[dict[str, Any]] = []
    for jsonl_file in sorted(audit_dir.glob("*.jsonl")):
        for line in jsonl_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("event_type") == "sidecar_call":
                    records.append(rec)
    by_op: list[tuple[str, str, Any, Any]] = [
        (r["operation"], r["status"], r.get("error_type"), r.get("error_message"))
        for r in records
    ]
    assert ("call", "ok", None, None) in by_op
    assert ("call", "error", "jni_fault", 'JNI fault: NullPointerException: "jmethodID" is null') in by_op
    assert (
        "trace",
        "error",
        "init_insn_limit",
        "Init instruction limit reached (15000000); target entry 'sub_1000' was not reached",
    ) in by_op
    assert ("dump", "ok", None, None) in by_op
    assert ("unpack", "error", "jni_fault", "JNI fault during JNI_OnLoad: jfieldID is null") in by_op
    assert any(op == "call" and st == "error" and et == "UnidbgWorkerError" for op, st, et, _ in by_op)


def test_jni_fault_and_init_insn_limit_do_not_trip_circuit_breaker_and_init_budget_selects_unicorn2(
    uds_dir: Path,  # noqa: F811
) -> None:
    assert requested_or_auto_dynarmic({"action": "call", "limits": {"init_max_insns": 250000}}) is False
    assert requested_or_auto_dynarmic({"action": "call", "limits": {"timeout_ms": 5000}}) is True

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        if body.get("entry") == "heavy_init":
            return 200, {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
                "result": {"int_value": 99},
            }
        return 200, {
            "ok": False,
            "status": "jni_fault",
            "error": 'NullPointerException: "jmethodID" is null',
        }

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        for _ in range(4):
            res = await tool.handler(**CALL)
            assert res["ok"] is False
            assert res["status"] == "jni_fault"
        assert plugin.stats()["workers_open_breaker"] == 0

        res_u2 = await tool.handler(
            action="call",
            target="/files/libprobe.so",
            entry="heavy_init",
            limits={"init_max_insns": 250000},
        )
        assert res_u2["ok"] is True
        assert not res_u2.get("degraded")

    _run_with_worker(uds_dir, handler, body)


def test_read_memory_accepts_length_alias_and_validates_bounds(uds_dir: Path) -> None:  # noqa: F811
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        await tool.handler(
            **CALL,
            read_memory=[
                {"address": "0x2000", "length": 32},
                {"address": 0x3000, "size": 16, "length": 64},
            ],
        )
        for invalid_item in (
            {"address": "0x2000", "length": 0},
            {"address": "0x2000", "length": 65537},
            {"address": "0x2000", "length": True},
            {"address": "0x2000"},
        ):
            with pytest.raises(ToolInputError, match="1 到 65536"):
                await tool.handler(**CALL, read_memory=[invalid_item])

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    jobs = [r[2] for r in reqs if r[1] == "/v1/jobs"]
    assert jobs[0]["read_memory"] == [
        {"address": "0x2000", "size": 32},
        {"address": "0x3000", "size": 16},
    ]


def test_fold_trace_warning_attached_when_action_is_not_trace(uds_dir: Path) -> None:  # noqa: F811
    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        if body.get("action") == "trace":
            return 200, {
                "ok": True,
                "status": "ok",
                "trace": [
                    {"address": "0x1000", "bytes_hex": "001c0091", "mnemonic": "add", "op_str": "x0, x0, #7"},
                    {"address": "0x1004", "bytes_hex": "c0035fd6", "mnemonic": "ret", "op_str": ""},
                ],
            }
        return 200, {"ok": True, "status": "ok", "ret_hex": "0x7"}

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        expected_warn = "fold_trace is only active when action='trace'"

        res_call = await tool.handler(**CALL, args={"fold_trace": True})
        assert expected_warn in res_call["warnings"]

        res_snippet = await tool.handler(
            action="snippet",
            arch="arm64",
            args={"code_hex": "001c0091c0035fd6", "fold_trace": True},
        )
        assert expected_warn in res_snippet["warnings"]

        res_call_clean = await tool.handler(**CALL)
        assert "warnings" not in res_call_clean

        res_trace = await tool.handler(
            action="trace",
            target="/files/libprobe.so",
            entry="0x1000",
            args={"fold_trace": True},
        )
        assert "folded_trace" in res_trace
        assert "warnings" not in res_trace

    _run_with_worker(uds_dir, handler, body)


def test_call_args_buffer_bytes_bare_hex_warns_without_breaking_ascii_or_explicit_encoding(
    uds_dir: Path,  # noqa: F811
) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        # 1. Bare even-length hex (>= 8 chars, no 0x, no encoding) warns but preserves UTF-8 string value
        res_warn = await tool.handler(
            **CALL,
            call_args=[
                {"type": "buffer", "value": "deadbeef01020304"},
                {"type": "bytes", "value": "CAFEBABE"},
            ],
        )
        assert "warnings" in res_warn
        assert len(res_warn["warnings"]) == 2
        assert "call_args[0]" in res_warn["warnings"][0]
        assert "UTF-8" in res_warn["warnings"][0]
        assert "call_args[1]" in res_warn["warnings"][1]

        # 2. Normal ASCII string, short <8 hex-looking word ("cafe"), 0x-prefixed hex, value_hex,
        #    and explicit encoding="utf-8" / encoding="hex" emit NO bare-hex warning
        res_clean = await tool.handler(
            **CALL,
            call_args=[
                {"type": "buffer", "value": "hello unidbg harness"},
                {"type": "buffer", "value": "cafe"},
                {"type": "buffer", "value": "0xdeadbeef01020304"},
                {"type": "buffer", "value_hex": "deadbeef01020304"},
                {"type": "buffer", "value": "aaaaaaaaaaaa", "encoding": "utf-8"},
                {"type": "bytes", "value": "deadbeef01020304", "encoding": "hex"},
            ],
        )
        assert "warnings" not in res_clean

        # 3. batch_oracle bare hex in row args also attaches warning
        res_batch = await tool.handler(
            action="batch_oracle",
            target="/files/libprobe.so",
            entry="0x1000",
            batch_args=[[{"type": "buffer", "value": "0011223344556677"}]],
        )
        assert "warnings" in res_batch
        assert "batch_args[0][0]" in res_batch["warnings"][0]

        # 4. Unsupported explicit encoding raises path-free ToolInputError
        with pytest.raises(ToolInputError, match="encoding"):
            await tool.handler(
                **CALL,
                call_args=[{"type": "buffer", "value": "deadbeef", "encoding": "rot13"}],
            )

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    jobs = [r[2] for r in reqs if r[1] == "/v1/jobs"]
    # Bare value preserved verbatim for ASCII backwards-compatibility
    assert jobs[0]["args"][0] == {"type": "buffer", "value": "deadbeef01020304"}
    # Explicit encoding="hex" normalized to value_hex for worker
    assert jobs[1]["args"][5] == {"type": "bytes", "value_hex": "deadbeef01020304"}
