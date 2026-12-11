"""Tests for FullAuditLogger (full ON/OFF toggle, untruncated I/O, ContextVar correlation, gzip rotation)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import time

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    audit_call_context,
    audit_http_context,
    record_sandbox_step_audit,
    record_sidecar_audit,
    set_active_audit_logger,
)


def test_audit_logger_disabled_is_noop_and_creates_no_files(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_io"
    logger = FullAuditLogger(AuditLogConfig(enabled=False, audit_dir=audit_dir))
    try:
        assert logger.enabled is False
        logger.record_mcp_tool(
            call_id="c1",
            tool="decompile",
            mode="read",
            started_at=100.0,
            ended_at=100.5,
            inputs={"address": "0x1000"},
            outputs={"c": "int main() { return 0; }"},
        )
        assert not audit_dir.exists()
        st = logger.stats()
        assert st["enabled"] is False
        assert st["events_written"] == 0
    finally:
        logger.close()


def test_audit_logger_full_untruncated_io_redaction_and_correlation(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_io"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(logger)
    try:
        long_script = "x = 1\n" * 200  # 1200 chars (> 256 old telemetry limit)
        long_list = [f"0x{i:x}" for i in range(50)]  # 50 items (> 10 old limit)
        long_output = {"c": "int f() {\n" + "  a += 1;\n" * 100 + "}\n", "items": long_list}

        with audit_http_context(mcp_session_id="sess-42", client_name="agent-rb99"):
            with audit_call_context(call_id="call-abc", trace_id="0" * 32, tool="ghidra_exec"):
                t0 = time.time()
                record_sandbox_step_audit(
                    step_index=1,
                    tool="ghidra.decompile_function",
                    started_at=t0,
                    ended_at=t0 + 0.02,
                    args=("pid1", "0x1000"),
                    kwargs={"api_key": "super-secret-key"},
                    output={"c": "void foo() {}"},
                )
                record_sidecar_audit(
                    engine="symexec",
                    target="worker-1",
                    operation="simplify_mba",
                    started_at=t0 + 0.02,
                    ended_at=t0 + 0.05,
                    request_payload={"expr": "(x ^ y) + 2*(x & y)", "auth_token": "tok-xyz"},
                    response_payload={"ok": True, "simplified": "x + y"},
                    http_status=200,
                )
                logger.record_mcp_tool(
                    call_id="call-abc",
                    tool="ghidra_exec",
                    mode="workspace",
                    started_at=t0,
                    ended_at=t0 + 0.1,
                    inputs={"code": long_script, "addresses": long_list, "token": "Bearer secret123"},
                    outputs=long_output,
                    status="ok",
                )

        logger.flush()
        logger.close()

        lines = (audit_dir / "active.jsonl").read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 3
        records = [json.loads(line) for line in lines]

        step_rec = next(r for r in records if r["event_type"] == "sandbox_step")
        sidecar_rec = next(r for r in records if r["event_type"] == "sidecar_call")
        mcp_rec = next(r for r in records if r["event_type"] == "mcp_tool")

        # Correlation IDs propagated across all 3 layers
        assert mcp_rec["call_id"] == "call-abc"
        assert step_rec["parent_call_id"] == "call-abc"
        assert sidecar_rec["parent_call_id"] == "call-abc"
        assert step_rec["mcp_session_id"] == "sess-42"
        assert sidecar_rec["client_name"] == "agent-rb99"

        # Full untruncated inputs and outputs preserved
        assert mcp_rec["inputs"]["code"] == long_script
        assert len(mcp_rec["inputs"]["addresses"]) == 50
        assert mcp_rec["outputs"]["c"] == long_output["c"]
        assert mcp_rec["input_truncated"] is False
        assert mcp_rec["output_truncated"] is False

        # Sensitive keys redacted
        assert mcp_rec["inputs"]["token"] == "<redacted>"
        assert step_rec["inputs"]["kwargs"]["api_key"] == "<redacted>"
        assert sidecar_rec["inputs"]["auth_token"] == "<redacted>"
    finally:
        set_active_audit_logger(None)
        logger.close()


def test_audit_logger_gzip_rotation_and_payload_capping(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_rot"
    logger = FullAuditLogger(
        AuditLogConfig(
            enabled=True,
            audit_dir=audit_dir,
            max_payload_bytes=4096,
            rotate_bytes=2048,
            max_total_gb=0.05,
        )
    )
    try:
        big_text = "A" * 10000
        for i in range(6):
            logger.record_mcp_tool(
                call_id=f"c-{i}",
                tool="decompile",
                mode="read",
                started_at=100.0 + i,
                ended_at=100.5 + i,
                inputs={"i": i},
                outputs={"c": big_text},
            )
        logger.flush()
        st = logger.stats()
        assert st["events_written"] == 6
        assert st["rotations"] >= 1

        gz_files = list(audit_dir.glob("calls-*.jsonl.gz"))
        assert len(gz_files) >= 1
        with gzip.open(gz_files[0], "rt", encoding="utf-8") as fh:
            rec = json.loads(fh.readline())
        assert rec["output_truncated"] is True
        assert rec["outputs"]["__truncated__"] is True
        assert "sha256" in rec["outputs"]
    finally:
        logger.close()
