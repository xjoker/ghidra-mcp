"""OPT-60 P0+P1 regression tests for audit_log, telemetry, observability, server client_name, and service /health git_sha."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.testclient import TestClient

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    audit_call_context,
    classify_audit_statuses,
    record_sidecar_audit,
    set_active_audit_logger,
)
from ghidra_mcp.code_sandbox import SandboxLimits, execute_sandbox_script
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.config import Settings
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.observability import (
    record_sub_tool,
    record_sub_tool_ms,
    start_timing_scope,
)
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _async_handler,
    _extract_context_client_name,
    create_mcp_app,
)
from ghidra_mcp.service import create_service
from ghidra_mcp.telemetry import ToolTelemetry


_DESC = "OPT-60 test tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class _FakePyGhidra:
    def start(self, *, install_dir: Path) -> object:
        return install_dir


# ---- 1. audit_log.py: zero `?` tool records, payload error bubbling, batch status, NameError ----


def test_sandbox_step_summary_and_sidecar_call_always_populate_tool_and_status(
    tmp_path: Path,
) -> None:
    audit_dir = tmp_path / "audit_tools"
    logger = FullAuditLogger(
        AuditLogConfig(enabled=True, audit_dir=audit_dir, max_sandbox_steps_per_exec=5)
    )
    set_active_audit_logger(logger)
    try:
        t0 = time.time()
        # 1) Inside ghidra_exec context: ok summary + sidecar call
        with audit_call_context(call_id="exec-ok", tool="ghidra_exec"):
            res = execute_sandbox_script(
                "s = 0\nfor i in range(12):\n    s += ghidra.ping(i)\nresult = s\n",
                ghidra_api={"ping": lambda x: 1},
                limits=SandboxLimits(max_steps=1_000, timeout_seconds=5.0),
            )
            assert res["ok"] is True
            record_sidecar_audit(
                engine="unidbg",
                target="worker-0",
                operation="call",
                started_at=t0,
                ended_at=t0 + 0.01,
                request_payload={"entry": "0x1000"},
                response_payload={"ok": True},
                http_status=200,
            )

        # 2) Without active tool context (or '?' context): fallback tool="ghidra_exec", error_steps > 0 -> status="error"
        logger.record_sandbox_step_summary(
            total_steps=60,
            logged_steps=50,
            suppressed_steps=10,
            error_steps=3,
            started_at=t0,
            ended_at=t0 + 0.05,
        )
        record_sidecar_audit(
            engine="jadx",
            target="jadx-0",
            operation="source",
            started_at=t0,
            ended_at=t0 + 0.02,
            request_payload={"class_name": "com.example.Main"},
            response_payload={"ok": True},
        )
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)

    rows = _read_jsonl(audit_dir / "active.jsonl")
    assert rows
    # Zero records may have missing, empty, or '?' tool name
    for row in rows:
        assert isinstance(row.get("tool"), str) and row["tool"].strip()
        assert row["tool"] != "?"
        assert row.get("status") in {"ok", "error"}

    summaries = [r for r in rows if r["event_type"] == "sandbox_step_summary"]
    assert len(summaries) == 2
    assert summaries[0]["tool"] == "ghidra_exec"
    assert summaries[0]["status"] == "ok"
    assert summaries[1]["tool"] == "ghidra_exec"
    assert summaries[1]["status"] == "error"

    sidecars = [r for r in rows if r["event_type"] == "sidecar_call"]
    assert len(sidecars) == 2
    assert sidecars[0]["tool"] == "sidecar:unidbg.call"
    assert sidecars[0]["parent_tool"] == "ghidra_exec"
    assert sidecars[1]["tool"] == "sidecar:jadx.source"
    assert sidecars[1]["parent_tool"] is None


def test_audit_bubbles_payload_ok_false_and_batch_counts(tmp_path: Path) -> None:
    # 1) Direct classify_audit_statuses checks
    assert classify_audit_statuses(
        outputs={"ok": False, "status": "insn_limit", "error": "budget exhausted"},
        status="ok",
    ) == ("ok", "error", "failed")

    assert classify_audit_statuses(
        outputs={
            "ok_count": 0,
            "error_count": 2,
            "results": [{"address": "0x1000", "ok": False, "error": "no function at 0x1000"}],
        },
        status="ok",
    ) == ("ok", "error", "failed")

    assert classify_audit_statuses(
        outputs={
            "ok_count": 1,
            "error_count": 1,
            "results": [
                {"address": "0x1000", "ok": True, "c": "void f() {}"},
                {"address": "0x2000", "ok": False, "error": "unmapped"},
            ],
        },
        status="ok",
    ) == ("ok", "ok", "partial")

    assert classify_audit_statuses(
        outputs={"ok_count": 2, "error_count": 0, "results": []},
        status="ok",
    ) == ("ok", "ok", "complete")

    # 2) FullAuditLogger.record_mcp_tool payload error extraction
    audit_dir = tmp_path / "audit_payloads"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    try:
        now = time.time()
        logger.record_mcp_tool(
            call_id="emulate-limit",
            tool="emulate",
            mode="control",
            started_at=now,
            ended_at=now + 0.05,
            inputs={"action": "call", "entry": "0x1000"},
            outputs={
                "ok": False,
                "status": "insn_limit",
                "error": "Instruction limit (500000) reached with Bearer secret-xyz",
            },
            status="ok",
        )
        logger.record_mcp_tool(
            call_id="ok-false-minimal",
            tool="sym_analyze",
            mode="control",
            started_at=now,
            ended_at=now + 0.01,
            inputs={"action": "solve_path"},
            outputs={"ok": False},
            status="ok",
        )
        logger.record_mcp_tool(
            call_id="batch-all-failed-results",
            tool="decompile",
            mode="read",
            started_at=now,
            ended_at=now + 0.02,
            inputs={"address": ["0xdead", "0xbeef"]},
            outputs={
                "count": 2,
                "ok_count": 0,
                "error_count": 2,
                "results": [
                    {"address": "0xdead", "ok": False, "error": "Function not found at 0xdead"},
                    {"address": "0xbeef", "ok": False, "error": "Function not found at 0xbeef"},
                ],
            },
            status="ok",
        )
        logger.record_mcp_tool(
            call_id="batch-all-failed-sub-errors",
            tool="ghidra_exec",
            mode="workspace",
            started_at=now,
            ended_at=now + 0.03,
            inputs={"code": "..."},
            outputs={
                "ok_count": 0,
                "error_count": 1,
                "sub_errors": {
                    "count": 1,
                    "samples": [{"tool": "decompile_function", "error": "Decompiler timed out"}],
                },
            },
            status="ok",
        )
        logger.record_mcp_tool(
            call_id="batch-partial",
            tool="decompile",
            mode="read",
            started_at=now,
            ended_at=now + 0.02,
            inputs={"address": ["0x1000", "0xdead"]},
            outputs={
                "count": 2,
                "ok_count": 1,
                "error_count": 1,
                "results": [
                    {"address": "0x1000", "ok": True, "c": "int f() { return 1; }"},
                    {"address": "0xdead", "ok": False, "error": "Function not found"},
                ],
            },
            status="ok",
        )
        logger.flush()
    finally:
        logger.close()

    by_id = {r["call_id"]: r for r in _read_jsonl(audit_dir / "active.jsonl")}

    r_emu = by_id["emulate-limit"]
    assert r_emu["transport_status"] == "ok"
    assert r_emu["execution_status"] == "error"
    assert r_emu["analysis_status"] == "failed"
    assert r_emu["status"] == "error"
    assert r_emu["error_type"] == "insn_limit"
    assert "Instruction limit (500000) reached" in r_emu["error_message"]
    assert "secret-xyz" not in r_emu["error_message"]

    r_min = by_id["ok-false-minimal"]
    assert r_min["error_type"] == "tool_error"
    assert r_min["error_message"] == "tool_error"

    r_batch = by_id["batch-all-failed-results"]
    assert r_batch["transport_status"] == "ok"
    assert r_batch["execution_status"] == "error"
    assert r_batch["analysis_status"] == "failed"
    assert r_batch["status"] == "error"
    assert r_batch["error_type"] == "batch_failed"
    assert r_batch["error_message"] == "Function not found at 0xdead"

    r_sub = by_id["batch-all-failed-sub-errors"]
    assert r_sub["execution_status"] == "error"
    assert r_sub["analysis_status"] == "failed"
    assert r_sub["error_type"] == "batch_failed"
    assert r_sub["error_message"] == "Decompiler timed out"

    r_part = by_id["batch-partial"]
    assert r_part["transport_status"] == "ok"
    assert r_part["execution_status"] == "ok"
    assert r_part["analysis_status"] == "partial"
    assert r_part["status"] == "ok"
    assert "error_type" not in r_part


@pytest.mark.parametrize(
    "err_type",
    ["NameError", "KeyError", "IndexError", "AttributeError", "ZeroDivisionError"],
)
def test_python_script_errors_are_application_errors_not_transport_errors(err_type: str) -> None:
    transport, execution, analysis = classify_audit_statuses(
        outputs=None,
        status="error",
        error_type=err_type,
        error_message=f"simulated {err_type}",
    )
    assert transport == "ok"
    assert execution == "error"
    assert analysis == "failed"


# ---- 2. telemetry.py: payload `ok: False` counted as failed execution ---------------------------


def test_telemetry_records_ok_false_payload_as_error_in_metrics_recent_errors_and_jsonl(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    telemetry_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    telemetry = ToolTelemetry(telemetry_path)
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()

    def fake_emulate(action: str) -> dict[str, Any]:
        if action == "fail":
            return {
                "ok": False,
                "status": "insn_limit",
                "error": "Stopped at 500000 insns; token=super-secret-val",
            }
        return {"ok": True, "status": "ok"}

    tool = ToolDefinition(
        name="emulate",
        description=_DESC,
        handler=fake_emulate,
        execution_lane="control",
        scope="workspace",
    )
    wrapped = _async_handler(tool, executor, controls, locks, None, telemetry=telemetry)

    try:
        with caplog.at_level(logging.INFO, logger="ghidra_mcp.server"):
            ok_res = asyncio.run(wrapped(action="ok"))
            fail_res = asyncio.run(wrapped(action="fail"))
        assert ok_res["ok"] is True
        assert fail_res["ok"] is False
        assert telemetry.flush(timeout=2.0) is True
        snap = telemetry.snapshot()
    finally:
        telemetry.close()
        executor.close()
        controls.shutdown()

    assert snap["total_calls"] == 2
    assert snap["total_errors"] == 1
    assert snap["tools"]["emulate"]["calls"] == 2
    assert snap["tools"]["emulate"]["errors"] == 1
    assert len(snap["recent_errors"]) == 1
    recent = snap["recent_errors"][0]
    assert recent["tool"] == "emulate"
    assert recent["error_code"] == "insn_limit"
    assert "Stopped at 500000 insns" in recent["error"]
    assert "super-secret-val" not in recent["error"]

    rows = _read_jsonl(telemetry_path)
    assert len(rows) == 2
    assert rows[0]["status"] == "ok"
    assert "error_type" not in rows[0]

    assert rows[1]["status"] == "error"
    assert rows[1]["error_type"] == "insn_limit"
    assert "Stopped at 500000 insns" in rows[1]["error"]
    assert rows[1]["result"]["status"] == "insn_limit"

    log_msgs = [r.getMessage() for r in caplog.records if r.name == "ghidra_mcp.server"]
    assert any("status=error" in m and "error_code=insn_limit" in m for m in log_msgs)
    assert all("super-secret-val" not in m for m in log_msgs)


# ---- 3. observability.py: cap/aggregate `timing.sub_tool` once entries exceed 20 ----------------


def test_timing_sub_tool_inline_up_to_20_and_aggregates_over_20() -> None:
    # Single sub-tool -> scalar string
    with start_timing_scope() as scope1:
        record_sub_tool("decompile_function", duration_ms=12.3)
        assert scope1.to_timings_dict()["sub_tool"] == "decompile_function"

    # Exactly 20 sub-tools -> preserved as list
    with start_timing_scope() as scope20:
        for i in range(20):
            record_sub_tool(f"t_{i % 3}", duration_ms=1.0)
        sub20 = scope20.to_timings_dict()["sub_tool"]
        assert isinstance(sub20, list)
        assert len(sub20) == 20

    # 2,643 sub-tool calls -> compact per-tool {count, total_ms, max_ms} summary
    with start_timing_scope() as scope_many:
        for i in range(2600):
            record_sub_tool("memory_read")
            record_sub_tool_ms("memory_read", 0.25 if i != 100 else 4.5)
        for _ in range(43):
            record_sub_tool("decompile_function", duration_ms=10.0)
        timings = scope_many.to_timings_dict()

    sub_summary = timings["sub_tool"]
    assert isinstance(sub_summary, dict)
    assert set(sub_summary.keys()) == {"memory_read", "decompile_function"}
    assert sub_summary["memory_read"]["count"] == 2600
    assert sub_summary["memory_read"]["max_ms"] == 4.5
    assert sub_summary["memory_read"]["total_ms"] == pytest.approx(2599 * 0.25 + 4.5, rel=1e-3)
    assert sub_summary["decompile_function"] == {
        "count": 43,
        "total_ms": 430.0,
        "max_ms": 10.0,
    }


def test_internal_tool_runner_populates_aggregated_sub_tool_timings() -> None:
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="fast_sub",
            description=_DESC,
            handler=lambda x=0: {"x": x},
            execution_lane="control",
            scope="workspace",
        )
    )
    runner = InternalToolRunner(registry)

    with start_timing_scope() as scope:
        for i in range(25):
            runner.run_sync("fast_sub", {"x": i})
        timings = scope.to_timings_dict()

    sub = timings["sub_tool"]
    assert isinstance(sub, dict)
    assert sub["fast_sub"]["count"] == 25
    assert sub["fast_sub"]["total_ms"] >= 0.0
    assert sub["fast_sub"]["max_ms"] >= 0.0


# ---- 4. server.py: propagate `client_name` from MCP session / HTTP headers / fallback "" --------


def test_extract_context_client_name_from_session_and_headers() -> None:
    fake_ctx = SimpleNamespace(
        request_context=SimpleNamespace(
            request=SimpleNamespace(headers={"user-agent": "python-httpx/0.28"}),
            session=SimpleNamespace(
                client_params=SimpleNamespace(
                    clientInfo=SimpleNamespace(name="claude-code", version="1.0.0")
                )
            ),
        )
    )
    # MCP session clientInfo.name wins over generic HTTP User-Agent
    assert _extract_context_client_name(fake_ctx) == "claude-code"

    # Explicit X-MCP-Client-Name header overrides when supplied
    header_ctx = SimpleNamespace(
        request_context=SimpleNamespace(
            request=SimpleNamespace(
                headers={"x-mcp-client-name": "bench-runner-60", "user-agent": "httpx"}
            ),
            session=None,
        ),
        session=None,
        client_id=None,
    )
    assert _extract_context_client_name(header_ctx) == "bench-runner-60"


def test_server_propagates_mcp_client_info_name_and_graceful_empty_fallback(
    tmp_path: Path,
) -> None:
    audit_dir = tmp_path / "audit_client"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(logger)

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="ping_tool",
            description=_DESC,
            handler=lambda msg="hi": {"echo": msg},
            execution_lane="control",
            scope="workspace",
        )
    )
    transfer = FileTransfer(
        store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024 * 1024,
    )
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()
    app = create_mcp_app(
        registry,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
    )

    try:
        # 1) Direct handler invocation without MCP session or HTTP request -> graceful fallback ""
        direct_wrapped = _async_handler(
            registry.get("ping_tool"), executor, controls, locks, None
        )
        asyncio.run(direct_wrapped(msg="direct"))

        # 2) Full Streamable HTTP MCP initialize + tools/call -> clientInfo.name propagated
        mcp_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        with TestClient(
            app.streamable_http_app(), base_url="http://127.0.0.1:8765"
        ) as client:
            init_resp = client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "opencode-opt60", "version": "2.1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            sid = init_resp.headers.get("mcp-session-id")
            call_headers = {**mcp_headers, **({"mcp-session-id": sid} if sid else {})}
            client.post(
                "/mcp",
                headers=call_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            call_resp = client.post(
                "/mcp",
                headers=call_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "ping_tool", "arguments": {"msg": "via-mcp"}},
                },
            )
            assert call_resp.status_code == 200

        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)
        executor.close()
        controls.shutdown()

    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r["event_type"] == "mcp_tool"]
    assert len(rows) == 2
    direct_row = next(r for r in rows if r["inputs"].get("msg") == "direct")
    mcp_row = next(r for r in rows if r["inputs"].get("msg") == "via-mcp")

    assert direct_row["client_name"] == ""
    assert mcp_row["client_name"] == "opencode-opt60"


# ---- 5. service.py: `/health` includes `git_sha` from `GHIDRA_MCP_GIT_SHA` (fallback "unknown") -


def test_service_health_exposes_git_sha_from_env_and_default_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()

    # 1) Unset GHIDRA_MCP_GIT_SHA -> omitted from /health to preserve SAF-50 4-key contract
    monkeypatch.delenv("GHIDRA_MCP_GIT_SHA", raising=False)
    svc_default = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "proj_default",
            public_url="https://mcp.example",
            auth_token="test-token-0123456789012345678901",
        ),
        pyghidra_module=_FakePyGhidra(),
    )
    try:
        with TestClient(svc_default.app.streamable_http_app()) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "ok"
            assert "git_sha" not in body
    finally:
        svc_default.shutdown()

    # 2) Configured GHIDRA_MCP_GIT_SHA -> reflected in /health (and ?verbose=1)
    monkeypatch.setenv("GHIDRA_MCP_GIT_SHA", "d9c8c21abcdef")
    svc_sha = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "proj_sha",
            public_url="https://mcp.example",
            auth_token="test-token-0123456789012345678901",
        ),
        pyghidra_module=_FakePyGhidra(),
    )
    try:
        with TestClient(svc_sha.app.streamable_http_app()) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["git_sha"] == "d9c8c21abcdef"

            assert client.get("/health?verbose=1").status_code == 401
            verbose_resp = client.get(
                "/health?verbose=1",
                headers={"Authorization": "Bearer test-token-0123456789012345678901"},
            )
            assert verbose_resp.status_code == 200
            assert verbose_resp.json()["git_sha"] == "d9c8c21abcdef"
            assert "caches" in verbose_resp.json()
    finally:
        svc_sha.shutdown()
