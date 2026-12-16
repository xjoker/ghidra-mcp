"""OPT-70 comprehensive regression tests for P0-2, P1-3, P1-4, P1-5, P2-1, P2-7, and P2-9."""

from __future__ import annotations

import asyncio
import binascii
import json
import logging
from pathlib import Path
import re
import struct
import threading
from types import SimpleNamespace
from typing import Any
import zlib

from mcp.shared.memory import create_connected_server_and_client_session
import pytest
from starlette.testclient import TestClient

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    audit_http_context,
    classify_audit_statuses,
    set_active_audit_logger,
)
from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxSecurityError,
    execute_sandbox_script,
)
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.config import Settings
from ghidra_mcp.facade import _INSPECT_BATCH_KINDS, _XREFS_ALIASES
from ghidra_mcp.feedback import (
    FEEDBACK_CATEGORIES,
    FEEDBACK_SEVERITIES,
    FeedbackConfig,
    FeedbackStore,
    has_partial_friction,
)
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    _PARALLEL_READ_TOOLS,
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _async_handler,
    _client_safe_error,
    _redact_host_paths,
    _shows_host_path,
    create_mcp_app,
)
from ghidra_mcp.service import create_service
from ghidra_mcp.tools.navigation import ToolInputError

_PID32 = "0123456789abcdef0123456789abcdef"
_DESC = "Opt70 test tool.\n\n输入输出与副作用：测试。\n\n何时使用：仅单元测试。"


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        FileStore(tmp_path / "files"),
        TransferTickets(ttl_seconds=600),
        "http://127.0.0.1:8765",
        1024 * 1024,
    )


def _make_store(tmp_path: Path, **overrides: Any) -> FeedbackStore:
    cfg = FeedbackConfig(
        enabled=overrides.pop("enabled", True),
        feedback_dir=tmp_path / "feedback",
        rate_limit_per_min=overrides.pop("rate_limit_per_min", 20),
        dedup_window_seconds=overrides.pop("dedup_window_seconds", 300.0),
        hint_cooldown_seconds=overrides.pop("hint_cooldown_seconds", 0.0),
    )
    return FeedbackStore(cfg, git_commit="abc1234", git_sha="abc123456789", version="0.1.0")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class _FakePyGhidra:
    def started(self) -> bool:
        return True

    def start(self, **_kwargs: Any) -> None:
        return None


# ---------------------------------------------------------------------------
# 1. P0-2: Routine static caveats ignored; scan_truncated treated as partial
# ---------------------------------------------------------------------------


def test_routine_caveat_incomplete_does_not_bubble_sub_error_or_friction(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_p02"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(audit_logger)

    routine_xref_payload = {
        "references": [{"from": "1000", "to": "2000", "type": "UNCONDITIONAL_CALL"}],
        "coverage": {"mode": "listing_only", "scan": None},
        "incomplete": True,
        "incomplete_reasons": ["ghidra_reference_manager_depends_on_defined_listing"],
        "truncated": False,
    }

    try:
        out = execute_sandbox_script(
            'r = ghidra.references_list(pid, "0x2000")\nresult = len(r["references"])',
            ghidra_api={"references_list": lambda program_id, address: dict(routine_xref_payload)},
            program_id=_PID32,
        )
        audit_logger.flush()
    finally:
        audit_logger.close()
        set_active_audit_logger(None)

    assert out["ok"] is True
    assert out["result"] == 1
    assert out["analysis_status"] == "complete"
    assert "has_sub_errors" not in out
    assert "sub_errors" not in out

    # Audit step & top-level classifier both treat routine caveat as ok/complete
    steps = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r.get("event_type") == "sandbox_step"]
    assert len(steps) == 1
    assert steps[0]["status"] == "ok"
    assert classify_audit_statuses(outputs=routine_xref_payload, status="ok") == ("ok", "ok", "complete")

    # feedback.has_partial_friction ignores routine caveat sub_errors
    assert has_partial_friction(routine_xref_payload) is False
    assert (
        has_partial_friction(
            {
                "ok": True,
                "has_sub_errors": True,
                "sub_error_count": 1,
                "sub_errors": {
                    "count": 1,
                    "samples": [
                        {
                            "tool": "ghidra.references_list",
                            "error_type": "incomplete",
                            "error": "ghidra_reference_manager_depends_on_defined_listing",
                        }
                    ],
                },
            }
        )
        is False
    )
    assert (
        has_partial_friction(
            {
                "ok": True,
                "has_sub_errors": True,
                "sub_errors": [
                    {"incomplete_reasons": ["ghidra_reference_manager_depends_on_defined_listing"]}
                ],
            }
        )
        is False
    )


def test_nested_real_timeout_and_scan_truncated_still_mark_partial() -> None:
    # Nested scan timeout inside routine-incomplete outer payload MUST still bubble up as timeout!
    nested_timeout_payload = {
        "references": [],
        "incomplete": True,
        "incomplete_reasons": ["ghidra_reference_manager_depends_on_defined_listing"],
        "truncated": False,
        "coverage": {"mode": "mmap_arm64", "scan": {"timed_out": True, "complete": False}},
    }
    out_to = execute_sandbox_script(
        '_ = ghidra.references_list(pid, "0x2000")\nresult = []',
        ghidra_api={"references_list": lambda program_id, address: dict(nested_timeout_payload)},
        program_id=_PID32,
    )
    assert out_to["analysis_status"] == "partial"
    assert out_to["has_sub_errors"] is True
    assert out_to["sub_errors"]["samples"][0]["error_type"] == "timeout"

    # scan_truncated=True (and truncated=True + truncated_reason='scan_limit') MUST mark partial!
    for payload in (
        {"matches": [], "scan_truncated": True, "resume_start_address": "104000000"},
        {"matches": [], "truncated": True, "truncated_reason": "scan_limit", "next_address": "103fffff7"},
    ):
        out_st = execute_sandbox_script(
            '_ = ghidra.memory_search(pid, "deadbeef")\nresult = []',
            ghidra_api={"memory_search": lambda program_id, hex_pattern: dict(payload)},
            program_id=_PID32,
        )
        assert out_st["analysis_status"] == "partial"
        assert out_st["has_sub_errors"] is True
        assert out_st["sub_errors"]["samples"][0]["error_type"] == "scan_truncated"
        assert classify_audit_statuses(outputs=payload, status="ok") == ("ok", "ok", "partial")

    assert has_partial_friction({"ok": True, "scan_truncated": True}) is True
    assert (
        has_partial_friction(
            {
                "ok": True,
                "has_sub_errors": True,
                "sub_errors": {
                    "count": 1,
                    "samples": [{"tool": "ghidra.memory_search", "error_type": "scan_truncated", "error": "scan_truncated=True"}],
                },
            }
        )
        is True
    )


# ---------------------------------------------------------------------------
# 2. P1-3: _ghidra_search flexible args, start/end aliases, format(), NamedExpr
# ---------------------------------------------------------------------------


def test_sandbox_ghidra_search_flexible_args_and_start_end_aliases() -> None:
    def functions_list(program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        return {"tool": "functions_list", "program_id": program_id, "contains": contains, "limit": limit, "offset": offset}

    def symbols_list(program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        return {"tool": "symbols_list", "program_id": program_id, "contains": contains, "limit": limit, "offset": offset}

    def memory_search(
        program_id: str, hex_pattern: str, start_address: str | None = None, end_address: str | None = None, max_results: int = 50
    ) -> dict[str, Any]:
        return {
            "tool": "memory_search",
            "program_id": program_id,
            "hex_pattern": hex_pattern,
            "start_address": start_address,
            "end_address": end_address,
            "max_results": max_results,
        }

    api = {
        "functions_list": functions_list,
        "symbols_list": symbols_list,
        "memory_search": memory_search,
    }

    script = """
result = {
    "kw_kind": ghidra.search(pid, "FUN_1035f6", kind="functions"),
    "kw_kind_omitted_pid": ghidra.search("FUN_999", kind="functions"),
    "swapped_pos": ghidra.search(pid, "MethodCrash", "symbols"),
    "normal_pos": ghidra.search(pid, "symbols", "MethodCrash"),
    "mem_start_end": ghidra.memory_search(pid, "deadbeef", start="0x1000", end="0x2000"),
    "fn_start_offset": ghidra.functions_list(pid, contains="foo", start=10),
}
"""
    out = execute_sandbox_script(script, ghidra_api=api, program_id=_PID32)
    assert out["ok"] is True
    r = out["result"]
    assert r["kw_kind"] == {"tool": "functions_list", "program_id": _PID32, "contains": "FUN_1035f6", "limit": 50, "offset": 0}
    assert r["kw_kind_omitted_pid"] == {"tool": "functions_list", "program_id": _PID32, "contains": "FUN_999", "limit": 50, "offset": 0}
    assert r["swapped_pos"] == {"tool": "symbols_list", "program_id": _PID32, "contains": "MethodCrash", "limit": 50, "offset": 0}
    assert r["normal_pos"] == {"tool": "symbols_list", "program_id": _PID32, "contains": "MethodCrash", "limit": 50, "offset": 0}
    assert r["mem_start_end"]["start_address"] == "0x1000"
    assert r["mem_start_end"]["end_address"] == "0x2000"
    assert r["fn_start_offset"]["offset"] == 10


def test_sandbox_safe_format_and_named_expr_walrus() -> None:
    script = """
out = []
for i in range(0, 6, 2):
    if (addr := 0x13c0 + i // 2) >= 0x13c1:
        out.append("0022" + format(addr, "04x"))
evens = [y for x in range(6) if (y := x * 2) > 4]
result = {
    "out": out,
    "evens": evens,
    "last_y": y,
    "plain": format(42),
    "flt": format(3.14159, ".2f"),
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["ok"] is True
    assert out["result"] == {
        "out": ["002213c1", "002213c2"],
        "evens": [6, 8, 10],
        "last_y": 10,
        "plain": "42",
        "flt": "3.14",
    }

    # Abusive format width blocked by _validate_format_spec
    with pytest.raises(SandboxError):
        execute_sandbox_script("result = format(1, '99999999d')", ghidra_api={})

    # Dunder walrus target blocked by AST validator
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("if (__secret := 1): pass", ghidra_api={})


# ---------------------------------------------------------------------------
# 3. P1-3: Stdlib C-extension exception classification & // path redaction bug
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected_exc_cls", "expected_prefix"),
    [
        ("import struct\nx = struct.unpack('<II', b'\\x00' * 16)", struct.error, "struct.error at line 2"),
        ("import zlib\nx = zlib.decompress(b'not-zlib')", zlib.error, "zlib.error at line 2"),
        ("import binascii\nx = binascii.unhexlify('zz')", binascii.Error, "binascii.Error at line 2"),
        ("import re\nx = re.compile('[unclosed')", re.error, "re.error at line 2"),
        ("import json\nx = json.loads('{bad')", json.JSONDecodeError, "json.JSONDecodeError at line 2"),
    ],
)
def test_stdlib_exceptions_annotate_lineno_and_record_transport_ok(
    tmp_path: Path,
    code: str,
    expected_exc_cls: type[BaseException],
    expected_prefix: str,
) -> None:
    # 1) Direct sandbox execution annotates line number + qualified exception name
    with pytest.raises(expected_exc_cls) as exc_info:
        execute_sandbox_script(code, ghidra_api={})
    assert expected_prefix in str(exc_info.value)

    # 2) Through _async_handler + FullAuditLogger -> transport_status="ok" (NEVER "error")
    audit_dir = tmp_path / f"audit_{expected_exc_cls.__name__}"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(audit_logger)

    def run_exec(script: str) -> dict[str, Any]:
        return execute_sandbox_script(script, ghidra_api={})

    tool = ToolDefinition("ghidra_exec", _DESC, run_exec, execution_lane="control", scope="workspace")
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()
    wrapped = _async_handler(tool, executor, controls, locks, None)
    try:
        with pytest.raises(expected_exc_cls):
            asyncio.run(wrapped(script=code))
        audit_logger.flush()
    finally:
        audit_logger.close()
        set_active_audit_logger(None)
        controls.shutdown()
        executor.close()

    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r.get("event_type") == "mcp_tool"]
    assert len(rows) == 1
    assert rows[0]["transport_status"] == "ok"
    assert rows[0]["execution_status"] == "error"
    assert rows[0]["analysis_status"] == "failed"


def test_floor_division_double_slash_never_triggers_host_path_redaction(
    caplog: pytest.LogCaptureFixture,
) -> None:
    snippet_err = NameError(
        "NameError at line 7 (`print('0022'+format(0x13c0+i//2,'04x'), h[i:i+32])`): name 'format' is not defined"
    )
    assert _shows_host_path(str(snippet_err), ()) is False
    assert _shows_host_path("result = (a + b)//2 + c//4", ()) is False
    assert _shows_host_path("x = val // 2", ()) is False

    with caplog.at_level(logging.ERROR, logger="ghidra_mcp.server"):
        assert _client_safe_error("ghidra_exec", snippet_err, ()) is None
    assert not caplog.records

    # Genuine host paths MUST still be detected and redacted while preserving i//2
    mixed = "failed on i//2 reading /Users/alice/private/secret.db"
    assert _shows_host_path(mixed, ()) is True
    redacted = _redact_host_paths(mixed, ())
    assert "i//2" in redacted
    assert "/Users/alice" not in redacted
    assert "<path>" in redacted

    # Known single-segment roots and multi-segment POSIX paths still detected
    assert _shows_host_path("sizeof(int)/private width mismatch", ()) is True
    assert _shows_host_path("conflict in /Demangler/private_type", ()) is True
    assert _shows_host_path("fetch https://example.invalid/private/x", ()) is True


# ---------------------------------------------------------------------------
# 4. P1-4: Feedback enum schema, unknown category normalization, provenance,
#          honest persisted flag, and HTTP clear API
# ---------------------------------------------------------------------------


def test_feedback_enum_schema_hint_normalization_provenance_and_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _make_store(tmp_path)
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    reg = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=store)  # type: ignore[arg-type]

    # 1) MCP tool schema exposes valid category & severity enums
    app = create_mcp_app(reg, host="127.0.0.1", port=8765, transfer=transfer, feedback_store=store)
    mcp_tools = {t.name: t for t in asyncio.run(app.list_tools())}
    assert len(mcp_tools) <= 9
    fb_schema = mcp_tools["feedback"].inputSchema
    assert fb_schema["properties"]["category"]["enum"] == list(FEEDBACK_CATEGORIES)
    assert fb_schema["properties"]["severity"]["enum"] == list(FEEDBACK_SEVERITIES)

    # 2) feedback_hint exposes valid category & severity enums and remains path-free
    assert store.observe_tool_call(tool="inspect", is_error=True, call_id="c1", session_id="s-enum", error_type="ToolInputError") is None
    hint = store.observe_tool_call(tool="inspect", is_error=True, call_id="c2", session_id="s-enum", error_type="ToolInputError")
    assert hint is not None
    for cat in FEEDBACK_CATEGORIES:
        assert cat in hint
    for sev in FEEDBACK_SEVERITIES:
        assert sev in hint
    assert "/" not in hint and "\\" not in hint

    # 3) Unknown category normalizes to "other" + raw_category (both direct & via MCP tool call)
    async def _call_unknown_via_mcp() -> Any:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            return await client.call_tool(
                "feedback",
                {"category": "xref_misattribution", "summary": "GOT slot walked backward"},
            )

    mcp_res = asyncio.run(_call_unknown_via_mcp())
    assert mcp_res.isError is False
    mcp_body = json.loads("\n".join(getattr(x, "text", "") for x in mcp_res.content))
    assert mcp_body["ok"] is True
    assert mcp_body["category"] == "other"
    assert mcp_body["raw_category"] == "xref_misattribution"
    assert mcp_body["persisted"] is True

    # Valid category stays exact without raw_category
    exact_res = store.submit(category="bad_result", summary="Exact category check")
    assert exact_res["category"] == "bad_result"
    assert "raw_category" not in exact_res

    # 4) Explicit vs session_recent provenance + program_id auto-inference
    with audit_http_context(mcp_session_id="sess-prov", client_name="opencode"):
        store.observe_tool_call(tool="security_scan", status="ok", call_id="call_sec", session_id="sess-prov", program_id="prog_A")
        store.observe_tool_call(tool="ghidra_exec", status="ok", call_id="call_exec", session_id="sess-prov", program_id="prog_B")

        # Explicit related_request_ids stays separate from auto_recent_calls & infers program_id from matching call!
        res_exp = store.submit(
            category="bug",
            summary="Explicit call attribution",
            related_request_ids=["call_sec"],
        )
        assert res_exp["related_request_ids"] == ["call_sec"]
        assert res_exp["request_ids_source"] == "explicit"
        assert res_exp["program_id"] == "prog_A"

        # Omitted related_request_ids uses session_recent & infers most recent non-null program_id
        res_auto = store.submit(category="ux_friction", summary="Auto attribution")
        assert res_auto["request_ids_source"] == "session_recent"
        assert res_auto["related_request_ids"] == ["call_sec", "call_exec"]
        assert res_auto["program_id"] == "prog_B"

    items_by_id = {x["feedback_id"]: x for x in store.list_feedback()["items"]}
    exp_rec = items_by_id[res_exp["feedback_id"]]
    assert exp_rec["related_request_ids"] == ["call_sec"]
    assert exp_rec["request_ids_source"] == "explicit"
    assert exp_rec["program_id"] == "prog_A"
    assert exp_rec["program_id_source"] == "inferred"
    assert exp_rec["related_tool"] == "security_scan"
    assert len(exp_rec["auto_recent_calls"]) == 2

    # 5) Honest persisted=False when _append_jsonl hits OSError
    orig_open = Path.open

    def _boom_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name.startswith("feedback-") and args and "a" in str(args[0]):
            raise OSError("disk full")
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _boom_open)
    fail_res = store.submit(category="bug", summary="Disk full durability test")
    assert fail_res["ok"] is True
    assert fail_res["persisted"] is False


def test_http_feedback_clear_and_delete_endpoints(tmp_path: Path) -> None:
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    store = _make_store(tmp_path)
    reg = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=store)  # type: ignore[arg-type]

    store.submit(category="bug", summary="issue 1", severity="high")
    store.submit(category="ux_friction", summary="issue 2", severity="low")
    assert list(store.config.feedback_dir.glob("feedback-*.jsonl"))

    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        auth_token="tok-clear-test",
        public_url="http://127.0.0.1:8765",
        transfer=transfer,
        feedback_store=store,
    )
    client = TestClient(app.streamable_http_app())
    headers = {"Authorization": "Bearer tok-clear-test"}

    # Unauthenticated calls rejected with 401
    assert client.post("/api/feedback/clear").status_code == 401
    assert client.delete("/api/feedback").status_code == 401

    # Authenticated POST /api/feedback/clear archives files & resets in-memory state immediately
    r_clear = client.post("/api/feedback/clear", headers=headers)
    assert r_clear.status_code == 200
    body = r_clear.json()
    assert body["ok"] is True
    assert body["cleared"] == 2
    assert body["archived_files"] == 1
    assert body["remaining"] == 0
    assert list(store.config.feedback_dir.glob("feedback-*.jsonl")) == []
    assert len(list((store.config.feedback_dir / "archived").glob("feedback-*.jsonl"))) == 1

    # Immediate GET /api/feedback reflects cleared state with zero restart
    r_after = client.get("/api/feedback", headers=headers).json()
    assert r_after["total"] == 0
    assert r_after["count"] == 0
    assert r_after["by_category"] == {}
    assert r_after["by_severity"] == {}
    assert r_after["items"] == []

    # Re-submit and clear via DELETE /api/feedback?archive=false (removes files)
    store.submit(category="bug", summary="issue 3", severity="medium")
    assert client.get("/api/feedback", headers=headers).json()["total"] == 1
    r_del = client.delete("/api/feedback?archive=false", headers=headers)
    assert r_del.status_code == 200
    del_body = r_del.json()
    assert del_body["ok"] is True
    assert del_body["cleared"] == 1
    assert del_body["removed_files"] == 1
    assert del_body["remaining"] == 0
    assert client.get("/api/feedback", headers=headers).json()["total"] == 0


# ---------------------------------------------------------------------------
# 5. P1-5: Idle SSE keepalive comment frames on GET /mcp
# ---------------------------------------------------------------------------


def test_mcp_get_sse_stream_injects_periodic_keepalive_and_cancels_cleanly(tmp_path: Path) -> None:
    reg = ToolRegistry()
    reg.register(ToolDefinition("ping", _DESC, lambda: {"ok": True}, execution_lane="control"))
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        sse_keepalive_interval_seconds=0.03,
    )

    # Replace underlying starlette app with a synthetic idle SSE responder to verify middleware framing
    disconnect_ev = asyncio.Event()

    async def _fake_starlette_app(scope: Any, receive: Any, send: Any) -> None:
        if scope.get("path") == "/mcp" and scope.get("method") == "GET":
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream; charset=utf-8")],
            })
            # Wait for client disconnect
            msg = await receive()
            assert msg["type"] == "http.disconnect"
            return
        await send({"type": "http.response.start", "status": 409, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"error":"conflict"}', "more_body": False})

    # Re-wrap using the same streamable_http_app hook
    orig_factory = app.streamable_http_app
    # Patch the closure's starlette app by monkeypatching FastMCP.streamable_http_app on this instance
    from mcp.server.fastmcp import FastMCP

    saved = FastMCP.streamable_http_app
    FastMCP.streamable_http_app = lambda self, *a, **kw: _fake_starlette_app  # type: ignore[method-assign,assignment]
    try:
        app_wrapped = create_mcp_app(
            reg,
            host="127.0.0.1",
            port=8765,
            transfer=_make_transfer(tmp_path),
            sse_keepalive_interval_seconds=0.03,
        )
        asgi = app_wrapped.streamable_http_app()
    finally:
        FastMCP.streamable_http_app = saved  # type: ignore[method-assign]
    del orig_factory, app

    sent: list[dict[str, Any]] = []

    async def _run_sse() -> None:
        async def _receive() -> dict[str, Any]:
            await disconnect_ev.wait()
            return {"type": "http.disconnect"}

        async def _send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        scope = {"type": "http", "method": "GET", "path": "/mcp", "headers": [(b"mcp-session-id", b"sid-sse-1")]}
        task = asyncio.create_task(asgi(scope, _receive, _send))
        await asyncio.sleep(0.11)
        disconnect_ev.set()
        await asyncio.wait_for(task, timeout=1.0)

    asyncio.run(_run_sse())

    keepalives = [m for m in sent if m.get("type") == "http.response.body" and m.get("body") == b": keepalive\n\n"]
    assert len(keepalives) >= 2, sent
    assert all(m.get("more_body") is True for m in keepalives)


# ---------------------------------------------------------------------------
# 6. P2-7: Cancelled MCP tool calls write terminal audit_io records
# ---------------------------------------------------------------------------


def test_cancelled_mcp_tool_records_terminal_audit_entry(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_cancel"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(audit_logger)

    started_ev = asyncio.Event()

    async def slow_cancellable(target: str) -> dict[str, Any]:
        del target
        started_ev.set()
        await asyncio.sleep(10.0)
        return {"ok": True}

    reg = ToolRegistry()
    reg.register(ToolDefinition("slow_cancellable", _DESC, slow_cancellable, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
    )

    async def _run_cancel() -> None:
        task = asyncio.create_task(app.call_tool("slow_cancellable", {"target": "0x1000"}))
        await asyncio.wait_for(started_ev.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    try:
        asyncio.run(_run_cancel())
        audit_logger.flush()
    finally:
        audit_logger.close()
        set_active_audit_logger(None)
        controls.shutdown()
        executor.close()

    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r.get("event_type") == "mcp_tool"]
    assert len(rows) == 1
    row = rows[0]
    assert row["tool"] == "slow_cancellable"
    assert row["status"] == "cancelled"
    assert row["transport_status"] == "ok"
    assert row["execution_status"] == "cancelled"
    assert row["analysis_status"] == "cancelled"
    assert row["error_type"] == "CancelledError"


# ---------------------------------------------------------------------------
# 7. P2-9: inspect_call_sites uses shared read lock (parallel execution)
# ---------------------------------------------------------------------------


def test_inspect_call_sites_uses_shared_read_lock_for_parallel_reads() -> None:
    assert "inspect_call_sites" in _PARALLEL_READ_TOOLS

    barrier = threading.Barrier(2, timeout=2.0)

    def fake_call_sites(program_id: str, address: str) -> dict[str, Any]:
        # Both concurrent readers must arrive simultaneously; an exclusive write lock would deadlock here!
        barrier.wait()
        return {"program_id": program_id, "address": address, "call_sites": []}

    tool = ToolDefinition("inspect_call_sites", _DESC, fake_call_sites, scope="program", execution_lane="ghidra")
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()
    wrapped = _async_handler(tool, executor, controls, locks, None)

    async def _run_both() -> list[Any]:
        return list(
            await asyncio.gather(
                wrapped(program_id=_PID32, address="0x1000"),
                wrapped(program_id=_PID32, address="0x2000"),
            )
        )

    try:
        results = asyncio.run(_run_both())
    finally:
        executor.close()
        controls.shutdown()

    assert len(results) == 2
    assert {r["address"] for r in results} == {"0x1000", "0x2000"}


# ---------------------------------------------------------------------------
# 8. P2-1: Facade call_sites batching, xrefs_to/from, objc_xrefs query alias,
#          and cross-tool redirect hints + SAF-50 4-key /health invariant
# ---------------------------------------------------------------------------


def test_facade_p21_batching_aliases_and_redirect_hints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "call_sites" in _INSPECT_BATCH_KINDS
    assert _XREFS_ALIASES["xrefs_to"] == ("references", "to")
    assert _XREFS_ALIASES["xrefs_from"] == ("references", "from")

    internal = ToolRegistry(max_default_tools=None)
    seen: list[tuple[str, dict[str, Any]]] = []

    def inspect_call_sites(program_id: str, target: str, max_sites: int = 200) -> dict[str, Any]:
        seen.append(("inspect_call_sites", {"program_id": program_id, "target": target, "max_sites": max_sites}))
        return {"target": target, "call_sites": []}

    def references_list(program_id: str, address: str, direction: str = "both", limit: int = 50) -> dict[str, Any]:
        seen.append(("references_list", {"program_id": program_id, "address": address, "direction": direction, "limit": limit}))
        return {"address": address, "direction": direction, "references": []}

    def objc_xrefs(program_id: str, selector: str, limit: int = 50) -> dict[str, Any]:
        seen.append(("objc_xrefs", {"program_id": program_id, "selector": selector, "limit": limit}))
        return {"selector": selector, "call_sites": []}

    internal.register(ToolDefinition("inspect_call_sites", _DESC, inspect_call_sites, execution_lane="control"))
    internal.register(ToolDefinition("references_list", _DESC, references_list, execution_lane="control"))
    internal.register(ToolDefinition("objc_xrefs", _DESC, objc_xrefs, execution_lane="control"))

    from ghidra_mcp.facade import build_facade_registry

    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    public = build_facade_registry(internal, InternalToolRunner(internal), workspace=ws)
    assert len(public.enabled_tools()) <= 9
    inspect_fn = public.get("inspect").handler  # type: ignore[union-attr]
    search_fn = public.get("search").handler  # type: ignore[union-attr]

    # 1) Batch inspect(kind='call_sites', target=[...])
    batch = asyncio.run(inspect_fn(program_id=_PID32, kind="call_sites", target=["0x1000", "0x2000"]))
    assert batch["ok_count"] == 2
    assert batch["error_count"] == 0

    # 2) xrefs_to and xrefs_from default direction
    r_to = asyncio.run(inspect_fn(program_id=_PID32, kind="xrefs_to", target="0x1000"))
    r_from = asyncio.run(inspect_fn(program_id=_PID32, kind="xrefs_from", target="0x1000"))
    assert r_to["direction"] == "to"
    assert r_from["direction"] == "from"

    # 3) objc_xrefs query -> selector alias
    r_objc = asyncio.run(inspect_fn(program_id=_PID32, kind="objc_xrefs", args={"query": "initWithFrame:"}))
    assert r_objc["selector"] == "initWithFrame:"

    # 4) Cross-tool redirect hints
    with pytest.raises(ToolInputError) as exc_objc:
        asyncio.run(inspect_fn(program_id=_PID32, kind="objc_classes"))
    assert "search(" in str(exc_objc.value) and "objc_classes" in str(exc_objc.value)

    for bad_search_kind in ("instructions", "mnemonic"):
        with pytest.raises(ToolInputError) as exc_ins:
            asyncio.run(search_fn(program_id=_PID32, kind=bad_search_kind))
        assert "inspect(" in str(exc_ins.value) and "disassemble" in str(exc_ins.value)

    # 5) SAF-50 4-key /health invariant when GHIDRA_MCP_GIT_SHA is unset
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    monkeypatch.delenv("GHIDRA_MCP_GIT_SHA", raising=False)
    monkeypatch.setenv("GHIDRA_MCP_GIT_COMMIT", "deadbeef")
    svc = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "proj",
            public_url="https://mcp.example",
            auth_token="test-token-0123456789012345678901",
        ),
        pyghidra_module=_FakePyGhidra(),
    )
    try:
        with TestClient(svc.app.streamable_http_app()) as client:
            health = client.get("/health").json()
            assert set(health.keys()) == {"status", "version", "git_commit", "schema_version"}
    finally:
        svc.shutdown()
