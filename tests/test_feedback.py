"""Tests for AI-reported platform feedback loop (store, tool, friction hints, /api/feedback, WebUI)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.testclient import TestClient

from ghidra_mcp.audit_log import audit_http_context
from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.dashboard import collect_dashboard_snapshot, render_dashboard_html
from ghidra_mcp.feedback import FeedbackConfig, FeedbackStore, is_empty_decompile_result
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.server import build_server_instructions, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        FileStore(tmp_path / "files"),
        TransferTickets(ttl_seconds=60),
        "http://127.0.0.1:8765",
        1024 * 1024,
    )


def _make_store(tmp_path: Path, **overrides: Any) -> FeedbackStore:
    cfg = FeedbackConfig(
        enabled=overrides.pop("enabled", True),
        feedback_dir=tmp_path / "feedback",
        rate_limit_per_min=overrides.pop("rate_limit_per_min", 5),
        dedup_window_seconds=overrides.pop("dedup_window_seconds", 300.0),
        hint_cooldown_seconds=overrides.pop("hint_cooldown_seconds", 60.0),
    )
    return FeedbackStore(cfg, git_commit="abc1234", git_sha="abc123456789", version="0.1.0")


def test_feedback_store_submit_redacts_persists_and_hydrates(tmp_path: Path) -> None:
    store = _make_store(tmp_path)
    with audit_http_context(mcp_session_id="sess-1", client_name="opencode"):
        store.observe_tool_call(
            tool="decompile",
            status="ok",
            call_id="call_001",
            session_id="sess-1",
            client_name="opencode",
            analysis_status="partial",
            latency_ms=42.5,
            program_id="prog_1",
        )
        res = store.submit(
            category="bad_result",
            summary="decompile returned empty on /Users/alice/secret/bin with Bearer supersecret",
            detail="Expected C pseudocode, got empty body. token=xyz123",
            severity="high",
            program_id="prog_1",
            related_request_ids=["call_manual"],
        )

    assert res["ok"] is True
    assert res["feedback_id"].startswith("fb_")
    assert res["deduplicated"] is False
    assert res["persisted"] is True
    assert res["attached_calls"] == 1
    assert res["related_request_ids"] == ["call_manual"]
    assert res["request_ids_source"] == "explicit"

    listed = store.list_feedback()
    assert listed["enabled"] is True
    assert listed["total"] == 1
    item = listed["items"][0]
    assert "/Users/alice" not in item["summary"]
    assert "supersecret" not in item["summary"]
    assert "xyz123" not in item["detail"]
    assert item["related_tool"] == "decompile"
    assert item["client_name"] == "opencode"
    assert item["mcp_session_id"] == "sess-1"
    assert len(item["recent_calls"]) == 1
    assert item["recent_calls"][0]["call_id"] == "call_001"

    # Rehydrate from JSONL on restart
    reloaded = _make_store(tmp_path)
    reloaded_list = reloaded.list_feedback()
    assert reloaded_list["total"] == 1
    assert reloaded_list["items"][0]["feedback_id"] == res["feedback_id"]


def test_feedback_store_dedup_and_rate_limit(tmp_path: Path) -> None:
    store = _make_store(tmp_path, rate_limit_per_min=2, dedup_window_seconds=300.0)
    with audit_http_context(mcp_session_id="sess-rl", client_name="agent"):
        r1 = store.submit(category="bug", summary="same issue")
        # Duplicate within window increments occurrences and does NOT burn rate limit
        r2 = store.submit(category="bug", summary="  SAME ISSUE  ")
        assert r2["ok"] is True
        assert r2["deduplicated"] is True
        assert r2["feedback_id"] == r1["feedback_id"]
        assert r2["occurrences"] == 2

        # Second distinct feedback consumes slot 2/2
        r3 = store.submit(category="ux_friction", summary="second distinct issue")
        assert r3["ok"] is True
        assert r3["deduplicated"] is False

        # Third distinct feedback within 60s is rate-limited
        r4 = store.submit(category="missing_capability", summary="third distinct issue")
        assert r4["ok"] is False
        assert r4["status"] == "rate_limited"

    # Hydrated reload preserves merged occurrences=2
    reloaded = _make_store(tmp_path)
    by_id = {x["feedback_id"]: x for x in reloaded.list_feedback()["items"]}
    assert by_id[r1["feedback_id"]]["occurrences"] == 2


def test_feedback_friction_hint_only_on_real_friction_with_cooldown(tmp_path: Path) -> None:
    store = _make_store(tmp_path, hint_cooldown_seconds=60.0)
    # Normal success -> zero hint
    assert store.observe_tool_call(tool="search", status="ok", call_id="c1", session_id="s1", analysis_status="ok") is None
    # Single client error -> zero hint
    assert store.observe_tool_call(tool="search", status="error", call_id="c2", session_id="s1", error_type="ToolInputError") is None
    # Second consecutive error on same tool -> emits hint with call_id
    hint = store.observe_tool_call(tool="search", status="error", call_id="c3", session_id="s1", error_type="ToolInputError")
    assert hint is not None and "c3" in hint and "feedback(" in hint
    # Immediate 3rd error suppressed by cooldown
    assert store.observe_tool_call(tool="search", status="error", call_id="c4", session_id="s1", error_type="ToolInputError") is None
    # Routine ok + partial (e.g. paginated/bounded query with no error/timeout) -> zero noisy hint
    assert store.observe_tool_call(tool="decompile", status="ok", call_id="c5a", session_id="s1", analysis_status="partial") is None
    # Partial analysis with actual friction (e.g. timeout/sub_errors) -> emits hint
    hint_partial = store.observe_tool_call(
        tool="decompile", status="ok", call_id="c5", session_id="s1", analysis_status="partial", partial_friction=True,
    )
    assert hint_partial is not None and "c5" in hint_partial
    # Empty decompile on a fresh session -> emits hint
    hint_empty = store.observe_tool_call(tool="decompile", status="ok", call_id="c6", session_id="s2", empty_decompile=True)
    assert hint_empty is not None and "c6" in hint_empty


def test_facade_registers_feedback_only_when_enabled_and_validates_inputs(tmp_path: Path) -> None:
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)

    # Disabled store -> hidden from tools/list
    disabled = _make_store(tmp_path, enabled=False)
    reg_off = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=disabled)  # type: ignore[arg-type]
    assert "feedback" not in [t.name for t in reg_off.enabled_tools()]

    # Enabled store -> registered as top-level tool (6 core + feedback = 7)
    enabled = _make_store(tmp_path, enabled=True)
    reg_on = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=enabled)  # type: ignore[arg-type]
    names = [t.name for t in reg_on.enabled_tools()]
    assert "feedback" in names
    assert len(names) == 7

    handler = reg_on.get("feedback").handler  # type: ignore[union-attr]
    # Unknown non-empty category normalizes to 'other' preserving raw_category (opt70 P1-4)
    norm_out = handler(category="invalid_cat", summary="x")
    assert norm_out["ok"] is True
    assert norm_out["category"] == "other"
    assert norm_out["raw_category"] == "invalid_cat"
    with pytest.raises(ToolInputError):
        handler(category="   ", summary="x")
    with pytest.raises(ToolInputError):
        handler(category="bug", summary="x", severity="extreme")
    with pytest.raises(ToolInputError):
        handler(category="bug", summary="   ")

    out = handler(category="missing_capability", summary="Need batch disassembly export")
    assert out["ok"] is True


def test_api_feedback_auth_filtering_and_dashboard_integration(tmp_path: Path) -> None:
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    store = _make_store(tmp_path, enabled=True)
    reg = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=store)  # type: ignore[arg-type]

    store.submit(category="bug", summary="OLLVM shift parse failed", severity="high", related_tool="inspect")
    store.submit(category="ux_friction", summary="Hard to find symbol search", severity="low", related_tool="search")

    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        auth_token="secret-tok",
        public_url="http://127.0.0.1:8765",
        transfer=transfer,
        feedback_store=store,
    )
    mcp_tools = asyncio.run(app.list_tools())
    assert "feedback" in [t.name for t in mcp_tools]

    client = TestClient(app.streamable_http_app())
    # Unauthorized without Bearer token
    r_unauth = client.get("/api/feedback")
    assert r_unauth.status_code == 401

    headers = {"Authorization": "Bearer secret-tok"}
    r_all = client.get("/api/feedback", headers=headers)
    assert r_all.status_code == 200
    body = r_all.json()
    assert body["enabled"] is True
    assert body["total"] == 2
    assert body["count"] == 2

    r_cat = client.get("/api/feedback?category=bug&severity=high", headers=headers)
    assert r_cat.status_code == 200
    assert r_cat.json()["count"] == 1
    assert r_cat.json()["items"][0]["related_tool"] == "inspect"

    # Dashboard snapshot + HTML include read-only AI Feedback tab
    snap = collect_dashboard_snapshot(service=SimpleNamespace(feedback_store=store))
    assert snap["feedback"]["enabled"] is True
    assert snap["feedback"]["total"] == 2
    assert len(snap["feedback"]["items"]) == 2

    html = render_dashboard_html()
    assert 'data-feed-tab="feedback"' in html
    assert 'id="feedback-container"' in html
    assert "renderFeedbackSection" in html


def test_feedback_undeliverable_hint_does_not_consume_cooldown_and_empty_decomp_accuracy(tmp_path: Path) -> None:
    store = _make_store(tmp_path, hint_cooldown_seconds=60.0)

    # First error builds streak=1 (no hint yet)
    assert store.observe_tool_call(tool="inspect", is_error=True, call_id="c1", session_id="s-cd", error_type="ToolInputError") is None
    # Second error would trigger hint, but can_deliver_hint=False must NOT consume cooldown
    assert store.observe_tool_call(
        tool="inspect", is_error=True, call_id="c2", session_id="s-cd", error_type="ToolInputError", can_deliver_hint=False,
    ) is None
    # Next deliverable error on same tool+session receives hint immediately
    hint = store.observe_tool_call(
        tool="inspect", is_error=True, call_id="/Users/secret/c3", session_id="s-cd", error_type="ToolInputError", can_deliver_hint=True,
    )
    assert hint is not None and "feedback(" in hint
    assert "/" not in hint and "\\" not in hint

    # Accurate empty_decomp detection
    assert is_empty_decompile_result({"c": "int main(void) { return 0; }"}) is False
    assert is_empty_decompile_result({"decompiled": "void foo(void) {}"}) is False
    assert is_empty_decompile_result({"code": "void bar(void) {}"}) is False
    assert is_empty_decompile_result({"c": ""}) is True
    assert is_empty_decompile_result({"c": "   \n"}) is True
    assert is_empty_decompile_result({"c": "int f() {}", "decompile_failed": True}) is True
    assert is_empty_decompile_result({"results": [{"ok": True, "result": {"c": "int a() {}"}}]}) is False
    assert is_empty_decompile_result({"results": [{"ok": True, "result": {"c": ""}}]}) is True

    # Discoverability keywords in description & instructions
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    reg = build_default_registry(ws, object(), lambda _j: None, transfer, feedback_store=store)  # type: ignore[arg-type]
    fb_tool = reg.get("feedback")
    assert fb_tool is not None
    desc = fb_tool.description
    desc_low = desc.lower()
    for kw in ("ghidra", "bug", "report", "feedback"):
        assert kw in desc_low
    assert "输入输出与副作用：" in desc
    assert "何时使用：" in desc

    instr = build_server_instructions()
    assert "feedback(" in instr
    assert "feedback(" not in build_server_instructions(feedback_enabled=False)
