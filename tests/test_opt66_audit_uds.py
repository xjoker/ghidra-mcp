"""OPT-66 regression tests for P0-2, P0-6, P1-1, and P1-2 (audit_log, _uds_pool, server)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any

import httpx
import pytest

from ghidra_mcp._uds_pool import BaseUdsWorkerPool, OwnerEventLoop
from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    SandboxStepAuditScope,
    audit_call_context,
    audit_http_context,
    audit_sandbox_execution,
    classify_audit_statuses,
    current_audit_context,
    record_sandbox_step_audit,
    record_sidecar_audit,
    set_active_audit_logger,
)
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _HealthAccessLogFilter,
    _async_handler,
    create_mcp_app,
)
from ghidra_mcp.tools.navigation import ToolInputError

_DESC = "OPT-66 test tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024 * 1024,
    )


# ---------------------------------------------------------------------------
# 1. P0-2: audit_log.py sandbox_step 8 KiB cap, 512 KiB exec cap, error reserve
# ---------------------------------------------------------------------------


def test_audit_log_config_sandbox_step_defaults_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GHIDRA_MCP_AUDIT_MAX_STEP_PAYLOAD_BYTES", raising=False)
    monkeypatch.delenv("GHIDRA_MCP_AUDIT_MAX_EXEC_TOTAL_BYTES", raising=False)
    default_cfg = AuditLogConfig.from_env(storage_root=tmp_path)
    assert default_cfg.max_sandbox_step_payload_bytes == 8192
    assert default_cfg.max_sandbox_exec_total_bytes == 512 * 1024

    monkeypatch.setenv("GHIDRA_MCP_AUDIT_MAX_STEP_PAYLOAD_BYTES", "4096")
    monkeypatch.setenv("GHIDRA_MCP_AUDIT_MAX_EXEC_TOTAL_BYTES", "131072")
    custom_cfg = AuditLogConfig.from_env(storage_root=tmp_path)
    assert custom_cfg.max_sandbox_step_payload_bytes == 4096
    assert custom_cfg.max_sandbox_exec_total_bytes == 131072


def test_sandbox_step_uses_8kib_payload_cap_and_512kib_cumulative_exec_cap(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_step_caps"
    logger = FullAuditLogger(
        AuditLogConfig(
            enabled=True,
            audit_dir=audit_dir,
            max_sandbox_steps_per_exec=100,
            max_sandbox_step_payload_bytes=8192,
            max_sandbox_exec_total_bytes=32 * 1024,
        )
    )
    set_active_audit_logger(logger)
    try:
        big_chunk = "X" * 40_000
        now = time.time()
        with audit_call_context(call_id="exec-big", tool="ghidra_exec"):
            with audit_sandbox_execution():
                for i in range(40):
                    record_sandbox_step_audit(
                        step_index=i,
                        tool="ghidra.decompile_function",
                        started_at=now,
                        ended_at=now + 0.001,
                        kwargs={"blob": big_chunk},
                        output={"c": big_chunk},
                        status="ok",
                    )
            # Parent mcp_tool still uses 1 MiB max_payload_bytes (not 8 KiB)
            logger.record_mcp_tool(
                call_id="exec-big",
                tool="ghidra_exec",
                mode="workspace",
                started_at=now,
                ended_at=now + 0.1,
                inputs={"code": "x = 1"},
                outputs={"payload": big_chunk},
                status="ok",
            )
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)

    raw_lines = [
        line
        for line in (audit_dir / "active.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    step_lines = [line for line in raw_lines if '"event_type":"sandbox_step"' in line]
    step_records = [json.loads(line) for line in step_lines]
    summaries = [json.loads(line) for line in raw_lines if '"event_type":"sandbox_step_summary"' in line]
    mcp_records = [json.loads(line) for line in raw_lines if '"event_type":"mcp_tool"' in line]

    # Each sandbox_step truncated at 8 KiB
    assert len(step_records) >= 1
    assert len(step_records) < 40
    for rec in step_records:
        assert rec["input_truncated"] is True
        assert rec["output_truncated"] is True
        assert rec["inputs"]["__truncated__"] is True
        assert rec["outputs"]["__truncated__"] is True

    # Cumulative sandbox_step bytes strictly bounded by max_sandbox_exec_total_bytes (32 KiB)
    total_step_bytes = sum(len(line.encode("utf-8")) for line in step_lines)
    assert total_step_bytes <= 32 * 1024

    # Summary emitted when byte cap suppresses steps
    assert len(summaries) == 1
    assert summaries[0]["total_steps"] == 40
    assert summaries[0]["logged_steps"] == len(step_records)
    assert summaries[0]["suppressed_steps"] == 40 - len(step_records)
    assert summaries[0]["logged_bytes"] == total_step_bytes
    assert summaries[0]["byte_cap"] == 32 * 1024

    # Parent mcp_tool was NOT truncated at 8 KiB
    assert len(mcp_records) == 1
    assert mcp_records[0]["output_truncated"] is False
    assert mcp_records[0]["outputs"]["payload"] == big_chunk


def test_sandbox_step_scope_reserves_10_extra_slots_for_error_steps(tmp_path: Path) -> None:
    scope = SandboxStepAuditScope(max_steps=50)
    for _ in range(50):
        assert scope.allow_step(tool="ghidra.memory_read", status="ok") is True
    # Subsequent ok steps are suppressed
    assert scope.allow_step(tool="ghidra.memory_read", status="ok") is False
    assert scope.allow_step(tool="ghidra.memory_read", status="ok") is False
    # Up to 10 error steps after cap are allowed via error reserve
    for _ in range(10):
        assert scope.allow_step(tool="ghidra.decompile_function", status="error") is True
    # 11th error step is suppressed
    assert scope.allow_step(tool="ghidra.decompile_function", status="error") is False

    summary = scope.snapshot_for_summary()
    assert summary is not None
    assert summary["total_steps"] == 63
    assert summary["logged_steps"] == 60
    assert summary["suppressed_steps"] == 3
    assert summary["error_steps"] == 11

    # End-to-end check with FullAuditLogger
    audit_dir = tmp_path / "audit_err_reserve"
    logger = FullAuditLogger(
        AuditLogConfig(enabled=True, audit_dir=audit_dir, max_sandbox_steps_per_exec=5)
    )
    set_active_audit_logger(logger)
    try:
        now = time.time()
        with audit_call_context(call_id="exec-err-quota", tool="ghidra_exec"):
            with audit_sandbox_execution():
                for i in range(8):
                    record_sandbox_step_audit(
                        step_index=i, tool="ghidra.ping", started_at=now, ended_at=now + 0.001,
                        output={"i": i}, status="ok",
                    )
                for i in range(12):
                    record_sandbox_step_audit(
                        step_index=100 + i, tool="ghidra.fail", started_at=now, ended_at=now + 0.001,
                        status="error", error_type="ToolInputError", error_message=f"err-{i}",
                    )
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)

    rows = _read_jsonl(audit_dir / "active.jsonl")
    steps = [r for r in rows if r["event_type"] == "sandbox_step"]
    ok_steps = [r for r in steps if r["status"] == "ok"]
    err_steps = [r for r in steps if r["status"] == "error"]
    summaries = [r for r in rows if r["event_type"] == "sandbox_step_summary"]

    assert len(ok_steps) == 5
    assert len(err_steps) == 10
    assert [r["step_index"] for r in err_steps] == list(range(100, 110))
    assert len(summaries) == 1
    assert summaries[0]["status"] == "error"
    assert summaries[0]["error_steps"] == 12
    assert summaries[0]["suppressed_steps"] == 5


# ---------------------------------------------------------------------------
# 2. P0-6: audit_log.py analysis_status inference for truncated / complete=False
# ---------------------------------------------------------------------------


def test_audit_analysis_status_marks_truncated_or_complete_false_as_partial(tmp_path: Path) -> None:
    assert classify_audit_statuses(outputs={"ok": True, "truncated": True}, status="ok") == ("ok", "ok", "partial")
    assert classify_audit_statuses(outputs={"ok": True, "complete": False}, status="ok") == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "truncated": False, "complete": True}, status="ok"
    ) == ("ok", "ok", "complete")
    # Error still dominates over truncated/complete=False
    assert classify_audit_statuses(
        outputs={"ok": False, "truncated": True, "complete": False}, status="ok"
    ) == ("ok", "error", "failed")

    audit_dir = tmp_path / "audit_p06"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    try:
        now = time.time()
        logger.record_mcp_tool(
            call_id="c-trunc", tool="search", mode="read", started_at=now, ended_at=now + 0.01,
            inputs={"query": "aes"}, outputs={"items": ["a"], "truncated": True}, status="ok",
        )
        logger.record_mcp_tool(
            call_id="c-incomp", tool="analyze", mode="control", started_at=now, ended_at=now + 0.01,
            inputs={"engine": "jadx"}, outputs={"ok": True, "complete": False, "matches": []}, status="ok",
        )
        logger.flush()
    finally:
        logger.close()

    by_id = {r["call_id"]: r for r in _read_jsonl(audit_dir / "active.jsonl")}
    assert by_id["c-trunc"]["analysis_status"] == "partial"
    assert by_id["c-incomp"]["analysis_status"] == "partial"


# ---------------------------------------------------------------------------
# 3. P1-2: _uds_pool.py OwnerEventLoop ContextVar propagation
# ---------------------------------------------------------------------------


def test_owner_event_loop_hop_and_run_sync_propagate_audit_context(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_uds_ctx"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(logger)
    owner = OwnerEventLoop(thread_name="opt66-test-owner", label="Opt66Test")

    async def _inside_owner(op: str) -> tuple[dict[str, Any], str]:
        ctx = current_audit_context()
        now = time.time()
        record_sidecar_audit(
            engine="test_sidecar",
            target="worker-0",
            operation=op,
            started_at=now,
            ended_at=now + 0.005,
            request_payload={"op": op},
            response_payload={"ok": True},
            http_status=200,
        )
        return ctx, threading.current_thread().name

    try:
        with audit_http_context(mcp_session_id="sess-uds-99", client_name="agent-uds"):
            with audit_call_context(call_id="call-hop-1", trace_id="a" * 32, tool="analyze"):
                hop_ctx, hop_thread = asyncio.run(owner.hop(_inside_owner("via_hop")))
            with audit_call_context(call_id="call-sync-2", trace_id="b" * 32, tool="ghidra_exec"):
                sync_ctx, sync_thread = owner.run_sync(_inside_owner("via_run_sync"), timeout=5.0)

        # Exception and cancellation propagation across hop
        async def _boom() -> None:
            raise ValueError("owner boom")

        with pytest.raises(ValueError, match="owner boom"):
            asyncio.run(owner.hop(_boom()))

        cancelled_flag = threading.Event()

        async def _slow() -> None:
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                cancelled_flag.set()
                raise

        async def _cancel_test() -> None:
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(owner.hop(_slow()), timeout=0.05)

        asyncio.run(_cancel_test())
        assert cancelled_flag.wait(timeout=2.0)

        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)
        if owner.current_loop is not None and owner.current_loop.is_running():
            owner.current_loop.call_soon_threadsafe(owner.current_loop.stop)

    assert hop_thread == "opt66-test-owner"
    assert sync_thread == "opt66-test-owner"
    assert hop_ctx["call_id"] == "call-hop-1"
    assert hop_ctx["mcp_session_id"] == "sess-uds-99"
    assert hop_ctx["client_name"] == "agent-uds"
    assert sync_ctx["call_id"] == "call-sync-2"
    assert sync_ctx["mcp_session_id"] == "sess-uds-99"
    assert sync_ctx["client_name"] == "agent-uds"

    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r["event_type"] == "sidecar_call"]
    by_op = {r["operation"]: r for r in rows}
    assert by_op["via_hop"]["parent_call_id"] == "call-hop-1"
    assert by_op["via_hop"]["mcp_session_id"] == "sess-uds-99"
    assert by_op["via_hop"]["client_name"] == "agent-uds"
    assert by_op["via_run_sync"]["parent_call_id"] == "call-sync-2"
    assert by_op["via_run_sync"]["mcp_session_id"] == "sess-uds-99"
    assert by_op["via_run_sync"]["client_name"] == "agent-uds"


def test_base_uds_worker_pool_propagates_context_into_owner_loop(tmp_path: Path) -> None:
    @dataclass
    class _Cfg:
        enabled: bool
        socket_dir: Path
        workers: tuple[str, ...]
        timeout_seconds: float = 5.0
        queue_wait_seconds: float = 2.0
        mode: str = "uds_pool"

    seen_ctx: dict[str, Any] = {}
    pool_owner = OwnerEventLoop(thread_name="opt66-pool-owner", label="Opt66Pool")

    class _DummyPool(BaseUdsWorkerPool):
        plugin_name = "dummy"
        display_name = "Dummy"
        config_cls = _Cfg
        unavailable_error_cls = RuntimeError
        worker_error_cls = RuntimeError
        owner_loop = pool_owner

    def _handler(_request: httpx.Request) -> httpx.Response:
        seen_ctx.update(current_audit_context())
        return httpx.Response(200, json={"ok": True, "answer": 42})

    sock = tmp_path / "worker-0.sock"
    sock.write_text("", encoding="utf-8")
    pool = _DummyPool(
        _Cfg(enabled=True, socket_dir=tmp_path, workers=(str(sock),)),
        transport_factory=lambda _slot: httpx.MockTransport(_handler),
    )
    try:
        with audit_http_context(mcp_session_id="sess-pool-7", client_name="agent-pool"):
            with audit_call_context(call_id="call-pool-7", tool="analyze"):
                res = asyncio.run(pool.run_job("ping", {"x": 1}))
        assert res["ok"] is True and res["answer"] == 42
        assert seen_ctx["call_id"] == "call-pool-7"
        assert seen_ctx["mcp_session_id"] == "sess-pool-7"
        assert seen_ctx["client_name"] == "agent-pool"
    finally:
        pool.close()
        if pool_owner.current_loop is not None and pool_owner.current_loop.is_running():
            pool_owner.current_loop.call_soon_threadsafe(pool_owner.current_loop.stop)


# ---------------------------------------------------------------------------
# 4. P1-1: server.py InternalToolRunner kwargs pre-check (ToolInputError vs TypeError)
# ---------------------------------------------------------------------------


def test_internal_tool_runner_prevalidates_kwargs_and_raises_saf48_tool_input_error() -> None:
    reg = ToolRegistry()

    def strict_ctrl(action: str, limit: int = 10) -> dict[str, Any]:
        return {"action": action, "limit": limit}

    async def strict_async(action: str) -> dict[str, Any]:
        return {"action": action}

    def strict_prog(program_id: str, address: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    def flex_kwargs(action: str, **extra: Any) -> dict[str, Any]:
        return {"action": action, "extra": extra}

    reg.register(ToolDefinition("strict_ctrl", _DESC, strict_ctrl, execution_lane="control"))
    reg.register(ToolDefinition("strict_async", _DESC, strict_async, execution_lane="control"))
    reg.register(ToolDefinition("strict_prog", _DESC, strict_prog, execution_lane="ghidra", scope="program"))
    reg.register(ToolDefinition("flex_kwargs", _DESC, flex_kwargs, execution_lane="control"))

    runner = InternalToolRunner(reg)

    # Valid calls succeed
    assert runner.run_sync("strict_ctrl", {"action": "list", "limit": 5}) == {"action": "list", "limit": 5}
    assert asyncio.run(runner.run_async("strict_async", {"action": "go"})) == {"action": "go"}
    assert runner.run_sync("strict_prog", {"program_id": "p1", "address": "0x1000"}) == {
        "program_id": "p1", "address": "0x1000",
    }

    # **kwargs handlers still accept arbitrary kwargs
    assert runner.run_sync("flex_kwargs", {"action": "go", "anything": 123}) == {
        "action": "go", "extra": {"anything": 123},
    }
    assert asyncio.run(runner.run_async("flex_kwargs", {"action": "go", "anything": 456})) == {
        "action": "go", "extra": {"anything": 456},
    }

    # Unknown kwargs raise ToolInputError (NOT raw TypeError) on both run_sync & run_async,
    # listing the allowed parameter names clearly while staying SAF-48 compliant.
    for name, bad_kw, expected_allowed in (
        ("strict_ctrl", {"action": "list", "bogus_flag": True}, ("action", "limit")),
        ("strict_prog", {"program_id": "p1", "address": "0x1000", "bad_param": 1}, ("address", "program_id")),
    ):
        with pytest.raises(ToolInputError) as exc_sync:
            runner.run_sync(name, bad_kw)
        msg_sync = str(exc_sync.value)
        assert "调用包含工具不支持的参数" in msg_sync
        assert "允许的参数：" in msg_sync
        for param in expected_allowed:
            assert param in msg_sync

        with pytest.raises(ToolInputError) as exc_async:
            asyncio.run(runner.run_async(name, bad_kw))
        assert str(exc_async.value) == msg_sync

    with pytest.raises(ToolInputError) as exc_coro:
        asyncio.run(runner.run_async("strict_async", {"action": "go", "nope": 1}))
    msg_coro = str(exc_coro.value)
    assert "调用包含工具不支持的参数" in msg_coro
    assert "允许的参数：action" in msg_coro


# ---------------------------------------------------------------------------
# 5. P1-2: server.py /health access log filter + error-dict host-path redaction
# ---------------------------------------------------------------------------


def test_health_access_log_filter_suppresses_200_only_and_installs_idempotently(tmp_path: Path) -> None:
    flt = _HealthAccessLogFilter()

    def _rec_args(method: str, path: str, status: int) -> logging.LogRecord:
        return logging.LogRecord(
            name="uvicorn.access", level=logging.INFO, pathname="", lineno=0,
            msg='%s - "%s %s HTTP/%s" %d',
            args=("127.0.0.1:50000", method, path, "1.1", status),
            exc_info=None,
        )

    def _rec_msg(msg: str) -> logging.LogRecord:
        return logging.LogRecord(
            name="uvicorn.access", level=logging.INFO, pathname="", lineno=0,
            msg=msg, args=(), exc_info=None,
        )

    # Suppressed
    assert flt.filter(_rec_args("GET", "/health", 200)) is False
    assert flt.filter(_rec_args("GET", "/health?verbose=1", 200)) is False
    assert flt.filter(_rec_msg('127.0.0.1:50000 - "GET /health HTTP/1.1" 200')) is False
    assert flt.filter(_rec_msg('127.0.0.1:50000 - "GET /health?verbose=1 HTTP/1.1" 200')) is False

    # Preserved
    assert flt.filter(_rec_args("GET", "/health", 500)) is True
    assert flt.filter(_rec_args("POST", "/health", 200)) is True
    assert flt.filter(_rec_args("GET", "/healthz", 200)) is True
    assert flt.filter(_rec_args("POST", "/mcp", 200)) is True
    assert flt.filter(_rec_msg('127.0.0.1:50000 - "GET /health HTTP/1.1" 503')) is True
    assert flt.filter(_rec_msg('127.0.0.1:50000 - "POST /mcp HTTP/1.1" 200')) is True

    # Installed on uvicorn.access when creating app / building streamable_http_app (idempotent)
    access_logger = logging.getLogger("uvicorn.access")
    orig_filters = list(access_logger.filters)
    access_logger.filters = [f for f in access_logger.filters if not isinstance(f, _HealthAccessLogFilter)]
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    try:
        reg = ToolRegistry()
        reg.register(ToolDefinition("ping", _DESC, lambda: {"ok": True}, execution_lane="control"))
        app = create_mcp_app(
            reg, host="127.0.0.1", port=8765, transfer=_make_transfer(tmp_path),
            tool_executor=executor, control_executor=controls,
        )
        _ = app.streamable_http_app()
        _ = app.streamable_http_app()
        installed = [f for f in access_logger.filters if isinstance(f, _HealthAccessLogFilter)]
        assert len(installed) == 1
    finally:
        access_logger.filters = orig_filters
        executor.close()
        controls.shutdown()


def test_error_dict_host_path_redaction_defense_in_depth_preserves_ok_true_results() -> None:
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()

    orig_err_payload = {
        "ok": False,
        "status": "load_failed",
        "error": "file_not_found: /srv/private/storage/files/abc/sample.apk",
        "message": "failed to open C:\\Users\\alice\\secret.bin",
        "detail": {"path_info": "cannot read /opt/ghidra/bin/ghidraRun"},
        "errors": ["missing /home/bob/data.so", "plain relative/path.txt"],
    }

    def return_error() -> dict[str, Any]:
        return orig_err_payload

    def return_ok() -> dict[str, Any]:
        return {
            "ok": True,
            "strings": ["/etc/passwd", "/usr/lib/libSystem.B.dylib"],
            "category": "/Demangler/std",
        }

    err_wrapped = _async_handler(
        ToolDefinition("err_tool", _DESC, return_error, execution_lane="control"),
        executor, controls, locks, None, host_paths=("/srv/private/storage",),
    )
    ok_wrapped = _async_handler(
        ToolDefinition("ok_tool", _DESC, return_ok, execution_lane="control"),
        executor, controls, locks, None, host_paths=("/srv/private/storage",),
    )
    try:
        res_err = asyncio.run(err_wrapped())
        res_ok = asyncio.run(ok_wrapped())
    finally:
        executor.close()
        controls.shutdown()

    # ok=False dict has host paths redacted across error/message/detail/nested lists
    assert res_err["ok"] is False
    assert res_err["status"] == "load_failed"
    assert "/srv/private" not in res_err["error"] and "<path>" in res_err["error"]
    assert "alice" not in res_err["message"] and "<path>" in res_err["message"]
    assert "/opt/ghidra" not in res_err["detail"]["path_info"] and "<path>" in res_err["detail"]["path_info"]
    assert "/home/bob" not in res_err["errors"][0] and "<path>" in res_err["errors"][0]
    assert res_err["errors"][1] == "plain relative/path.txt"
    # Original dict not mutated in place
    assert "/srv/private/storage" in orig_err_payload["error"]

    # ok=True dict is NOT redacted (legitimate binary strings & Ghidra categories preserved)
    assert res_ok == {
        "ok": True,
        "strings": ["/etc/passwd", "/usr/lib/libSystem.B.dylib"],
        "category": "/Demangler/std",
    }
