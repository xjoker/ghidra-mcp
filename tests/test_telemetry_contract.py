"""结构化 JSONL 工具遥测与脱敏有界摘要契约测试。"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import pytest

from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.registry import ToolDefinition
from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor, _async_handler
from ghidra_mcp.telemetry import ToolTelemetry, sanitize_args, summarize_result


def test_sanitize_args_redacts_secrets_and_clips_long_values() -> None:
    sanitized = sanitize_args(
        {
            "program_id": "p1",
            "auth_token": "super-secret-value",
            "nested": {"api_key": "k-123", "ok": "x" * 400},
            "items": list(range(20)),
        }
    )
    assert sanitized["program_id"] == "p1"
    assert sanitized["auth_token"] == "<redacted>"
    assert sanitized["nested"]["api_key"] == "<redacted>"
    assert sanitized["nested"]["ok"].endswith("(len=400)")
    assert len(sanitized["items"]) == 11
    assert sanitized["items"][-1] == "...(+10)"


def test_summarize_result_keeps_decompiled_code_bounded() -> None:
    summary = summarize_result(
        {
            "name": "foo",
            "entry_point": "0x1000",
            "c": "int x = 1;\n" * 5000,
            "truncated": False,
            "objc_messages_resolved": True,
        }
    )
    assert summary["type"] == "dict"
    assert summary["c_chars"] == len("int x = 1;\n" * 5000)
    assert summary["objc_messages_resolved"] is True
    assert "c" not in summary


def test_async_handler_writes_jsonl_for_control_read_and_errors(tmp_path: Path) -> None:
    log_path = tmp_path / "telemetry" / "tool_calls.jsonl"
    telemetry = ToolTelemetry(log_path)
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor()
    locks = ProgramLocks()

    def ping(note: str) -> dict[str, object]:
        return {"status": "ok", "note": note}

    def read_fn(program_id: str, address: str) -> dict[str, object]:
        return {"c": "return 0;", "truncated": False}

    def boom(program_id: str) -> dict[str, object]:
        raise ValueError("bad address")

    desc = "测试工具。\n输入输出与副作用：只读。\n何时使用：单测。"
    t_control = ToolDefinition("file_list", desc, ping, execution_lane="control", scope="workspace")
    t_read = ToolDefinition("decompile_function", desc, read_fn, scope="program")
    t_err = ToolDefinition("memory_read", desc, boom, scope="program")

    h_control = _async_handler(t_control, executor, controls, locks, None, telemetry=telemetry)
    h_read = _async_handler(t_read, executor, controls, locks, None, telemetry=telemetry)
    h_err = _async_handler(t_err, executor, controls, locks, None, telemetry=telemetry)

    async def run() -> None:
        await h_control(note="hello")
        await h_read(program_id="p1", address="0x1000")
        with pytest.raises(ValueError, match="bad address"):
            await h_err(program_id="p1")

    try:
        asyncio.run(run())
    finally:
        telemetry.close()
        executor.close()
        controls.shutdown()

    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 3
    assert lines[0]["tool"] == "file_list" and lines[0]["mode"] == "control"
    assert lines[0]["status"] == "ok" and lines[0]["args"] == {"note": "hello"}
    assert lines[1]["tool"] == "decompile_function" and lines[1]["mode"] == "read"
    assert lines[1]["result"]["c_chars"] == len("return 0;")
    assert lines[2]["tool"] == "memory_read" and lines[2]["status"] == "error"
    assert lines[2]["error_type"] == "ValueError" and "bad address" in lines[2]["error"]


def test_tool_call_log_appends_safe_error_code_and_truncated_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    telemetry = ToolTelemetry(None)

    class _CodedError(RuntimeError):
        error_code = "INVALID_CATEGORY"

    with caplog.at_level(logging.INFO, logger="ghidra_mcp.server"):
        telemetry.record(
            tool="inspect",
            mode="workspace",
            wait_ms=0.0,
            run_ms=1.2,
            args={"kind": "memory"},
            result={"ok": True},
        )
        telemetry.record(
            tool="security_scan",
            mode="workspace",
            wait_ms=0.5,
            run_ms=2.3,
            args={"categories": ["bogus"]},
            error=_CodedError("bad\ncategory\twith Bearer super-secret-tok and api_key=sk-123456"),
        )
        telemetry.record(
            tool="files",
            mode="control",
            wait_ms=0.0,
            run_ms=0.4,
            args={"action": "upload"},
            error=ValueError("x" * 240),
        )

    messages = [r.getMessage() for r in caplog.records if r.name == "ghidra_mcp.server"]
    assert len(messages) == 3

    # status=ok keeps compact format without error fields
    assert "status=ok" in messages[0]
    assert "error_code=" not in messages[0]
    assert "error=" not in messages[0]

    # status=error appends error_code and single-line redacted error
    assert "status=error" in messages[1]
    assert "error_code=INVALID_CATEGORY" in messages[1]
    assert "\n" not in messages[1] and "\t" not in messages[1]
    assert "super-secret-tok" not in messages[1]
    assert "sk-123456" not in messages[1]
    assert "Bearer <redacted>" in messages[1]
    assert "api_key=<redacted>" in messages[1]

    # long error message is truncated to <= 160 chars
    assert "error_code=ValueError" in messages[2]
    error_part = messages[2].split("error=", 1)[1]
    assert len(error_part) == 160
    assert error_part.endswith("...")
