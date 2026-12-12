"""Regression tests for OPT-58 facade parameter preservation, audit layered status, and sandbox flood cap."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
from typing import Any

import pytest

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    audit_call_context,
    audit_http_context,
    classify_audit_statuses,
    set_active_audit_logger,
)
from ghidra_mcp.code_sandbox import SandboxLimits, SandboxTimeoutError, execute_sandbox_script
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _async_handler,
)
from ghidra_mcp.tools.navigation import ToolInputError


_MOCK_DESC = "Mock tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"


class _FakeUnidbgPlugin:
    enabled = True


def _make_registry_with_tools(*tools: ToolDefinition) -> tuple[ToolRegistry, InternalToolRunner]:
    internal = ToolRegistry()
    for tool in tools:
        internal.register(tool)
    runner = InternalToolRunner(internal)
    return internal, runner


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---- 1. Facade top-level parameter preservation -------------------------------------------------


def test_facade_emulate_forwards_top_level_params_into_args() -> None:
    captured: list[dict[str, Any]] = []

    async def unidbg_emulate(**kwargs: Any) -> dict[str, Any]:
        captured.append(dict(kwargs))
        return {"ok": True}

    internal, runner = _make_registry_with_tools(
        ToolDefinition(
            name="unidbg_emulate",
            description=_MOCK_DESC,
            handler=unidbg_emulate,
            execution_lane="control",
            scope="workspace",
        )
    )
    public = build_facade_registry(
        internal,
        runner,
        unidbg_plugin=_FakeUnidbgPlugin(),
        enabled_groups=("unidbg",),
    )
    emulate_tool = public.get("emulate")
    assert emulate_tool is not None

    res = asyncio.run(
        emulate_tool.handler(
            action="call",
            program_id="prog1",
            entry="0x1000",
            pre_state={"registers": {"x0": 1}},
            memory_writes=[{"address": "0x2000", "hex": "deadbeef"}],
            native_hooks={"skip": [{"address": "0x1010"}]},
            address="0x3000",
            size=64,
            batch_args=[[1], [2]],
            backend="unicorn2",
            thumb=True,
            deterministic_env=True,
            fold_trace=True,
            dump_relocated_data=True,
            inline_overlay={"0x1000": "9090"},
            code_hex="c0035fd6",
        )
    )
    assert res == {"ok": True}
    assert len(captured) == 1
    sent = captured[0]
    args_dict = sent["args"]
    assert args_dict["pre_state"] == {"registers": {"x0": 1}}
    assert args_dict["memory_writes"] == [{"address": "0x2000", "hex": "deadbeef"}]
    assert args_dict["native_hooks"] == {"skip": [{"address": "0x1010"}]}
    assert args_dict["address"] == "0x3000"
    assert args_dict["size"] == 64
    assert args_dict["batch_args"] == [[1], [2]]
    assert sent["batch_args"] == [[1], [2]]
    assert args_dict["backend"] == "unicorn2"
    assert args_dict["thumb"] is True
    assert args_dict["deterministic_env"] is True
    assert args_dict["fold_trace"] is True
    assert args_dict["dump_relocated_data"] is True
    assert args_dict["inline_overlay"] == {"0x1000": "9090"}
    assert args_dict["code_hex"] == "c0035fd6"


def test_facade_emulate_conflict_raises_tool_input_error() -> None:
    async def unidbg_emulate(**kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "kwargs": kwargs}

    internal, runner = _make_registry_with_tools(
        ToolDefinition(
            name="unidbg_emulate",
            description=_MOCK_DESC,
            handler=unidbg_emulate,
            execution_lane="control",
            scope="workspace",
        )
    )
    public = build_facade_registry(
        internal,
        runner,
        unidbg_plugin=_FakeUnidbgPlugin(),
        enabled_groups=("unidbg",),
    )
    emulate_tool = public.get("emulate")
    assert emulate_tool is not None

    # Conflicting value between top-level and args raises ToolInputError
    with pytest.raises(ToolInputError, match="pre_state"):
        asyncio.run(
            emulate_tool.handler(
                action="call",
                pre_state={"registers": {"x0": 1}},
                args={"pre_state": {"registers": {"x0": 2}}},
            )
        )

    # Identical value in both top-level and args is accepted cleanly
    ok_res = asyncio.run(
        emulate_tool.handler(
            action="call",
            address="0x1000",
            size=32,
            args={"address": "0x1000", "size": 32},
        )
    )
    assert ok_res["ok"] is True


def test_facade_decompile_targets_alias_and_description() -> None:
    seen: list[str] = []

    def decompile_function(program_id: str, address: str, max_chars: int = 24000) -> dict[str, Any]:
        seen.append(address)
        return {"program_id": program_id, "address": address, "code": f"/* {address} */"}

    internal, runner = _make_registry_with_tools(
        ToolDefinition(
            name="decompile_function",
            description=_MOCK_DESC,
            handler=decompile_function,
            execution_lane="control",
            scope="workspace",
        )
    )
    public = build_facade_registry(internal, runner)
    dec_tool = public.get("decompile")
    assert dec_tool is not None
    assert "slice_addresses" in dec_tool.description
    assert "hot_path_pcs" in dec_tool.description

    res = asyncio.run(dec_tool.handler(program_id="p1", targets=["0x1000", "0x2000"]))
    assert res["count"] == 2
    assert res["ok_count"] == 2
    assert sorted(seen) == ["0x1000", "0x2000"]


def test_facade_search_hex_pattern_alias() -> None:
    captured: list[dict[str, Any]] = []

    def memory_search(
        program_id: str,
        hex_pattern: str,
        max_results: int = 50,
    ) -> dict[str, Any]:
        captured.append(
            {"program_id": program_id, "hex_pattern": hex_pattern, "max_results": max_results}
        )
        return {"matches": ["0x401000"]}

    internal, runner = _make_registry_with_tools(
        ToolDefinition(
            name="memory_search",
            description=_MOCK_DESC,
            handler=memory_search,
            execution_lane="control",
            scope="workspace",
        )
    )
    public = build_facade_registry(internal, runner)
    search_tool = public.get("search")
    assert search_tool is not None

    res = asyncio.run(
        search_tool.handler(program_id="p1", kind="memory", hex_pattern="48 89 e5", limit=10)
    )
    assert res == {"matches": ["0x401000"]}
    assert captured[-1] == {"program_id": "p1", "hex_pattern": "48 89 e5", "max_results": 10}

    with pytest.raises(ToolInputError, match="hex_pattern"):
        asyncio.run(
            search_tool.handler(
                program_id="p1",
                kind="memory",
                hex_pattern="48 89 e5",
                args={"hex_pattern": "90 90"},
            )
        )


def test_facade_inspect_call_sites_and_disassemble_params() -> None:
    call_sites_calls: list[dict[str, Any]] = []
    disasm_calls: list[dict[str, Any]] = []

    def inspect_call_sites(program_id: str, address: str, limit: int = 50) -> dict[str, Any]:
        call_sites_calls.append({"program_id": program_id, "address": address, "limit": limit})
        return {"sites": [{"from": "0x5000"}]}

    def disassemble_range(
        program_id: str,
        address: str,
        length: int | None = None,
        filter_pattern: str | None = None,
        context_lines: int | None = None,
    ) -> dict[str, Any]:
        disasm_calls.append(
            {
                "program_id": program_id,
                "address": address,
                "length": length,
                "filter_pattern": filter_pattern,
                "context_lines": context_lines,
            }
        )
        return {"instructions": []}

    internal, runner = _make_registry_with_tools(
        ToolDefinition(
            name="inspect_call_sites",
            description=_MOCK_DESC,
            handler=inspect_call_sites,
            execution_lane="control",
            scope="workspace",
        ),
        ToolDefinition(
            name="disassemble_range",
            description=_MOCK_DESC,
            handler=disassemble_range,
            execution_lane="control",
            scope="workspace",
        ),
    )
    public = build_facade_registry(internal, runner)
    inspect_tool = public.get("inspect")
    assert inspect_tool is not None

    cs_res = asyncio.run(inspect_tool.handler(program_id="p1", kind="call_sites", target="0x1234"))
    assert cs_res == {"sites": [{"from": "0x5000"}]}
    assert call_sites_calls == [{"program_id": "p1", "address": "0x1234", "limit": 50}]

    da_res = asyncio.run(
        inspect_tool.handler(
            program_id="p1",
            kind="disassemble",
            target="0x2000",
            filter_pattern="bl",
            context_lines=3,
            length_bytes=128,
        )
    )
    assert da_res == {"instructions": []}
    assert disasm_calls == [
        {
            "program_id": "p1",
            "address": "0x2000",
            "length": 128,
            "filter_pattern": "bl",
            "context_lines": 3,
        }
    ]


# ---- 2. Audit layered status & tool name attribution -------------------------------------------


def test_audit_layered_status_classification_and_tool_name(tmp_path: Path) -> None:
    assert classify_audit_statuses(outputs={"ok": True}, status="ok") == ("ok", "ok", "complete")
    assert classify_audit_statuses(outputs={"ok": False}, status="ok") == ("ok", "error", "failed")
    assert classify_audit_statuses(outputs={"status": "sample_fault"}, status="ok") == (
        "ok",
        "error",
        "failed",
    )
    assert classify_audit_statuses(outputs={"degraded": True}, status="ok") == (
        "ok",
        "ok",
        "degraded",
    )
    assert classify_audit_statuses(outputs={"decompile_timed_out": True}, status="ok") == (
        "ok",
        "ok",
        "degraded",
    )
    assert classify_audit_statuses(
        outputs=None, status="error", error_type="TimeoutError"
    ) == ("error", "timeout", "failed")

    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=tmp_path / "audit"))
    set_active_audit_logger(logger)
    try:
        now = time.time()
        with audit_http_context(tool="fallback_from_http"):
            logger.record_mcp_tool(
                call_id="c1",
                tool="?",
                mode="control",
                started_at=now,
                ended_at=now + 0.01,
                inputs={"a": 1},
                outputs={"ok": False, "error": "boom"},
                status="ok",
            )
            logger.record_mcp_tool(
                call_id="c2",
                tool="decompile",
                mode="read",
                started_at=now,
                ended_at=now + 0.02,
                inputs={"address": "0x1000"},
                outputs={"degraded": True, "degraded_skeleton": {}},
                status="ok",
            )
        logger.record_mcp_tool(
            call_id="c3",
            tool="",
            mode="control",
            started_at=now,
            ended_at=now + 0.01,
            inputs={},
            outputs={"ok": True},
            status="ok",
        )
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)

    rows = _read_jsonl(tmp_path / "audit" / "active.jsonl")
    assert len(rows) == 3
    by_id = {r["call_id"]: r for r in rows}

    assert by_id["c1"]["tool"] == "fallback_from_http"
    assert by_id["c1"]["transport_status"] == "ok"
    assert by_id["c1"]["execution_status"] == "error"
    assert by_id["c1"]["analysis_status"] == "failed"

    assert by_id["c2"]["tool"] == "decompile"
    assert by_id["c2"]["transport_status"] == "ok"
    assert by_id["c2"]["execution_status"] == "ok"
    assert by_id["c2"]["analysis_status"] == "degraded"

    assert by_id["c3"]["tool"] != "?"
    assert by_id["c3"]["tool"] != ""
    assert by_id["c3"]["analysis_status"] == "complete"


def test_async_handler_middleware_resolves_tool_name_and_layered_status(tmp_path: Path) -> None:
    def sample_handler() -> dict[str, Any]:
        return {"ok": False, "status": "sample_fault"}

    tool = ToolDefinition(
        name="?",
        description=_MOCK_DESC,
        handler=sample_handler,
        execution_lane="control",
        scope="workspace",
    )
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=tmp_path / "mw_audit"))
    set_active_audit_logger(logger)
    try:
        wrapped = _async_handler(tool, executor, controls, locks, program_guard=None)
        res = asyncio.run(wrapped())
        assert res["ok"] is False
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)
        executor.close()
        controls.shutdown()

    rows = _read_jsonl(tmp_path / "mw_audit" / "active.jsonl")
    assert len(rows) == 1
    assert rows[0]["tool"] == "sample_handler"
    assert rows[0]["tool"] != "?"
    assert rows[0]["transport_status"] == "ok"
    assert rows[0]["execution_status"] == "error"
    assert rows[0]["analysis_status"] == "failed"


# ---- 3. sandbox_step flood cap & timeout guidance ----------------------------------------------


def test_sandbox_step_audit_flood_cap(tmp_path: Path) -> None:
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=tmp_path / "sandbox_audit"))
    set_active_audit_logger(logger)
    try:
        with audit_call_context(call_id="exec-1000", tool="ghidra_exec"):
            result = execute_sandbox_script(
                "total = 0\nfor i in range(1000):\n    total += ghidra.ping(i)\nresult = total\n",
                ghidra_api={"ping": lambda x: 1},
                limits=SandboxLimits(max_steps=50_000, timeout_seconds=15.0),
            )
        assert result["ok"] is True
        assert result["result"] == 1000
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)

    rows = _read_jsonl(tmp_path / "sandbox_audit" / "active.jsonl")
    assert len(rows) <= 52
    step_rows = [r for r in rows if r["event_type"] == "sandbox_step"]
    summary_rows = [r for r in rows if r["event_type"] == "sandbox_step_summary"]
    assert len(step_rows) == 50
    assert len(summary_rows) == 1
    summary = summary_rows[0]
    assert summary["total_steps"] == 1000
    assert summary["logged_steps"] == 50
    assert summary["suppressed_steps"] == 950
    assert summary["parent_call_id"] == "exec-1000"


def test_sandbox_timeout_includes_step_count_and_guidance() -> None:
    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            "x = 0\nwhile True:\n    x += 1\n",
            ghidra_api={},
            limits=SandboxLimits(max_steps=500_000, timeout_seconds=0.05),
        )
    msg = str(exc_info.value)
    assert "timeout_seconds" in msg
    assert "steps" in msg
    assert "search(kind='memory')" in msg
    assert "parallel()" in msg
