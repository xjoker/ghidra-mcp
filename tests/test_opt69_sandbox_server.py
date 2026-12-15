"""OPT-69 regression tests for Sandbox, Server, Feedback, and Transfer P1/P2 root-cause fixes."""

from __future__ import annotations

import asyncio
from hashlib import sha256
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session
import pytest
from starlette.testclient import TestClient

from ghidra_mcp import facade as facade_mod
from ghidra_mcp.audit_log import AuditLogConfig, FullAuditLogger, set_active_audit_logger
from ghidra_mcp.code_sandbox import (
    _GHIDRA_INSPECT_ROUTES,
    _GHIDRA_SEARCH_ROUTES,
    SandboxError,
    SandboxLimits,
    SandboxTimeoutError,
    current_sandbox_cancel_event,
    current_sandbox_deadline,
    execute_sandbox_script,
    is_sandbox_cancelled,
    sandbox_remaining_seconds,
)
from ghidra_mcp.config import Settings
from ghidra_mcp.feedback import FeedbackConfig, FeedbackStore, has_partial_friction
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    create_mcp_app,
)
from ghidra_mcp.service import create_service
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.transfer_routes import register_transfer_routes

_PID32 = "0123456789abcdef0123456789abcdef"
_DESC = "Opt69 test tool.\n\n输入输出与副作用：测试。\n\n何时使用：仅单元测试。"


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        FileStore(tmp_path / "files"),
        TransferTickets(ttl_seconds=600),
        "http://127.0.0.1:8765",
        1024 * 1024,
    )


def _text_of(result: Any) -> str:
    return "\n".join(getattr(item, "text", "") for item in result.content)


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
# 1. Sandbox timeout deadline/cancel propagation + smart timeout hint
# ---------------------------------------------------------------------------


def test_sandbox_timeout_propagates_cancel_and_deadline_to_parallel_workers() -> None:
    observed: dict[str, Any] = {"deadlines": [], "injected_events": 0, "cancelled_exits": 0, "finished_late": 0}
    lock = threading.Lock()

    def cooperative_scan(
        program_id: str,
        addr: str,
        cancel_event: threading.Event | None = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        del program_id, addr
        ctx_dl = current_sandbox_deadline()
        ctx_ev = current_sandbox_cancel_event()
        rem = sandbox_remaining_seconds()
        with lock:
            observed["deadlines"].append((ctx_dl, deadline, rem))
            if cancel_event is not None and ctx_ev is not None:
                observed["injected_events"] += 1
        # Simulate chunked scan checking cancel/deadline cooperatively
        for _ in range(200):
            if is_sandbox_cancelled() or (cancel_event is not None and cancel_event.is_set()):
                with lock:
                    observed["cancelled_exits"] += 1
                return {"stopped_reason": "cancelled"}
            time.sleep(0.005)
        with lock:
            observed["finished_late"] += 1
        return {"ok": True}

    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            'result = parallel(lambda a: ghidra.cooperative_scan(pid, a), ["0x1", "0x2", "0x3", "0x4"], max_workers=4)',
            ghidra_api={"cooperative_scan": cooperative_scan},
            limits=SandboxLimits(timeout_seconds=0.06),
            program_id=_PID32,
        )

    exc = exc_info.value
    assert exc.active_workers == 0
    assert observed["injected_events"] >= 1
    assert observed["cancelled_exits"] >= 1
    assert observed["finished_late"] == 0
    for ctx_dl, inj_dl, rem in observed["deadlines"]:
        assert isinstance(ctx_dl, float) and isinstance(inj_dl, float)
        assert ctx_dl == pytest.approx(inj_dl, rel=0.0, abs=1e-6)
        assert rem is not None and rem >= 0.0
    # Outside sandbox execution, helpers return None/False cleanly
    assert current_sandbox_deadline() is None
    assert current_sandbox_cancel_event() is None
    assert sandbox_remaining_seconds() is None
    assert is_sandbox_cancelled() is False


def test_sandbox_timeout_reports_non_cooperative_active_workers() -> None:
    gate = threading.Event()

    def stubborn_scan(addr: str) -> dict[str, Any]:
        del addr
        gate.wait(timeout=0.5)
        return {"ok": True}

    try:
        with pytest.raises(SandboxTimeoutError) as exc_info:
            execute_sandbox_script(
                'result = parallel(ghidra.stubborn_scan, ["a", "b"], max_workers=2)',
                ghidra_api={"stubborn_scan": stubborn_scan},
                limits=SandboxLimits(timeout_seconds=0.04),
            )
        exc = exc_info.value
        assert exc.active_workers >= 1
        assert exc.detail.get("active_workers") == exc.active_workers
    finally:
        gate.set()


def test_sandbox_timeout_hint_names_slowest_sub_tool_and_respects_parallel() -> None:
    def disassemble_range(program_id: str, start: str) -> dict[str, Any]:
        del program_id, start
        time.sleep(0.03)
        return {"instructions": []}

    script = """
items = [hex(0x1000 + i * 0x100) for i in range(40)]
# Burn >20 steps before parallel() so steps > 20 triggers the old buggy hint path
acc = 0
for j in range(30):
    acc += j
result = parallel(lambda a: ghidra.disassemble_range(pid, a), items, max_workers=2)
"""
    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            script,
            ghidra_api={"disassemble_range": disassemble_range},
            limits=SandboxLimits(timeout_seconds=0.08),
            program_id=_PID32,
        )

    msg = str(exc_info.value)
    assert "ghidra.disassemble_range" in msg
    assert "even with parallel()" in msg
    assert "large single-script loops" not in msg


# ---------------------------------------------------------------------------
# 2. Nested incomplete / timed-out child results bubble up into sub_errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool_name", "payload", "expected_type"),
    [
        (
            "objc_classes",
            {"count": 0, "next_offset": 0, "timed_out": True, "partial": True, "timeout_seconds": 20.0},
            "timeout",
        ),
        (
            "references_list",
            {"complete": False, "references": []},
            "incomplete",
        ),
        (
            "disassemble_range",
            {"instructions": [], "stopped_reason": "decode_failed", "bytes_disassembled": 0},
            "decode_failed",
        ),
        (
            "search_nested",
            {"results": [], "search_info": {"partial_results": True, "content_scan_skipped": True}},
            "incomplete",
        ),
        (
            "child_partial",
            {"ok": True, "analysis_status": "partial", "items": []},
            "partial",
        ),
        (
            "child_failed",
            {"ok": True, "analysis_status": "failed", "items": []},
            "failed",
        ),
        (
            "batch_nested",
            {"ok": True, "results": [{"ok": True}, {"ok": False, "error": "row boom"}]},
            "StructuredError",
        ),
    ],
)
def test_sandbox_bubbles_up_incomplete_and_timed_out_child_results(
    tool_name: str,
    payload: dict[str, Any],
    expected_type: str,
) -> None:
    def _fn() -> dict[str, Any]:
        return dict(payload)

    # Script discards child error/incomplete fields and returns a benign empty list
    out = execute_sandbox_script(
        f"_ = ghidra.{tool_name}()\nresult = []",
        ghidra_api={tool_name: _fn},
    )

    assert out["ok"] is True
    assert out["result"] == []
    assert out["analysis_status"] == "partial"
    assert out["has_sub_errors"] is True
    assert out["sub_errors"]["count"] == 1
    assert out["sub_errors"]["samples"][0]["tool"] == f"ghidra.{tool_name}"
    assert out["sub_errors"]["samples"][0]["error_type"] == expected_type


def test_sandbox_clean_child_stays_complete() -> None:
    out = execute_sandbox_script(
        "r = ghidra.functions_list()\nresult = len(r['items'])",
        ghidra_api={"functions_list": lambda: {"ok": True, "complete": True, "items": [{"name": "f1"}]}},
    )
    assert out["ok"] is True
    assert out["result"] == 1
    assert out["analysis_status"] == "complete"
    assert "sub_errors" not in out


# ---------------------------------------------------------------------------
# 3. Facade route parity + symmetric program_id auto-binding
# ---------------------------------------------------------------------------


def test_sandbox_inspect_and_search_facade_parity() -> None:
    # Structural parity with facade.py canonical kind maps
    for sk in facade_mod._SEARCH_KINDS:
        assert sk in _GHIDRA_SEARCH_ROUTES, f"missing search kind in sandbox: {sk}"
    for ik in (*facade_mod._INSPECT_KINDS, *facade_mod._XREFS_KINDS, "binary", "symbols", "security_scan"):
        assert ik in _GHIDRA_INSPECT_ROUTES, f"missing inspect kind in sandbox: {ik}"

    calls: list[tuple[str, dict[str, Any]]] = []

    def _rec(name: str, ret: Any = None):
        def _fn(program_id: str, **kw: Any) -> Any:
            calls.append((name, {"program_id": program_id, **kw}))
            return ret if ret is not None else {"tool": name, "program_id": program_id, **kw}

        return _fn

    ghidra_api = {
        "program_info": lambda program_id: {"program_id": program_id, "executable_format": "ELF 64-bit"},
        "elf_info": _rec("elf_info", {"machine": "AArch64"}),
        "macho_info": _rec("macho_info", {"cputype": "ARM64"}),
        "pe_info": _rec("pe_info", {"machine": "AMD64"}),
        "security_scan": _rec("security_scan"),
        "call_graph": _rec("call_graph"),
        "ollvm_scan": _rec("ollvm_scan"),
        "magic_tables_scan": _rec("magic_tables_scan"),
        "const_prop_search": _rec("const_prop_search"),
        "function_tags": _rec("function_tags"),
        "objc_classes": _rec("objc_classes"),
    }

    script = """
result = {
    "sec": ghidra.inspect(pid, kind="security_scan", target="crypto,anti_debug"),
    "sec_alias": ghidra.inspect(pid, kind="security"),
    "bin": ghidra.inspect(pid, kind="binary"),
    "cg": ghidra.inspect(pid, kind="call_graph", target="0x1000"),
    "ollvm": ghidra.search(pid, kind="ollvm", query="cff"),
    "magic": ghidra.search(pid, kind="magic_tables"),
    "cprop": ghidra.search(pid, kind="computed_const", query="0xdeadbeef"),
    "tags": ghidra.search(pid, kind="tags", query="0x1000"),
    "proto": ghidra.search(pid, kind="objc_protocols", query="Delegate"),
}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api, program_id=_PID32)
    assert out["ok"] is True
    res = out["result"]
    assert res["sec"]["tool"] == "security_scan"
    assert res["sec"]["categories"] == ["crypto", "anti_debug"]
    assert res["sec_alias"]["tool"] == "security_scan"
    assert res["bin"] == {"format": "elf", "machine": "AArch64"}
    assert res["cg"]["tool"] == "call_graph"
    assert res["cg"]["address"] == "0x1000"
    assert res["ollvm"]["obf_type"] == "cff"
    assert res["magic"]["tool"] == "magic_tables_scan"
    assert res["cprop"]["value"] == "0xdeadbeef"
    assert res["tags"]["address"] == "0x1000"
    assert res["proto"]["kind"] == "protocols"
    assert res["proto"]["contains"] == "Delegate"


def test_sandbox_symmetric_program_id_auto_binding() -> None:
    def imports_resolve(program_id: str, names: list[str] | None = None) -> dict[str, Any]:
        return {"program_id": program_id, "names": names}

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    def strings_list(program_id: str, contains: str | None = None) -> dict[str, Any]:
        return {"program_id": program_id, "contains": contains}

    def security_scan(program_id: str, categories: list[str] | None = None) -> dict[str, Any]:
        return {"program_id": program_id, "categories": categories}

    def references_list(program_id: str, address: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    def comment_set(program_id: str, address: str, text: str, kind: str = "plate") -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "text": text, "kind": kind}

    def memory_read(program_id: str, address: str, length: int = 64) -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "hex": "aa" * length}

    ghidra_api = {
        "imports_resolve": imports_resolve,
        "function_get": function_get,
        "strings_list": strings_list,
        "security_scan": security_scan,
        "references_list": references_list,
        "comment_set": comment_set,
        "memory_read": memory_read,
    }

    script = """
result = {
    "zero_arg": ghidra.imports_resolve(),
    "list_first_arg": ghidra.imports_resolve(["open", "read"]),
    "kwarg_pid_pos_addr": ghidra.function_at("0x1b3794", program_id=pid),
    "search_shifted": ghidra.search("strings", "secret"),
    "search_kw": ghidra.search(kind="strings", query="token"),
    "inspect_shifted": ghidra.inspect("security_scan"),
    "inspect_kw": ghidra.inspect(kind="function", target="0x2000"),
    "xrefs_shifted": ghidra.xrefs("0x3000"),
    "edit_shifted": ghidra.edit("comment_set", address="0x4000", text="ok"),
    "mrb_kw": len(ghidra.memory_read_bytes(address="0x1000", length=8)),
    "mrb_batch_shifted": [len(c) for c in ghidra.memory_read_batch([("0x1000", 4), ("0x2000", 6)])],
}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api, program_id=_PID32)
    assert out["ok"] is True
    r = out["result"]
    assert r["zero_arg"] == {"program_id": _PID32, "names": None}
    assert r["list_first_arg"] == {"program_id": _PID32, "names": ["open", "read"]}
    assert r["kwarg_pid_pos_addr"] == {"program_id": _PID32, "address": "0x1b3794"}
    assert r["search_shifted"] == {"program_id": _PID32, "contains": "secret"}
    assert r["search_kw"] == {"program_id": _PID32, "contains": "token"}
    assert r["inspect_shifted"] == {"program_id": _PID32, "categories": None}
    assert r["inspect_kw"] == {"program_id": _PID32, "address": "0x2000"}
    assert r["xrefs_shifted"] == {"program_id": _PID32, "address": "0x3000"}
    assert r["edit_shifted"] == {"program_id": _PID32, "address": "0x4000", "text": "ok", "kind": "plate"}
    assert r["mrb_kw"] == 8
    assert r["mrb_batch_shifted"] == [4, 6]


# ---------------------------------------------------------------------------
# 4. read_memory / large hex buffers (>64 KB up to 1 MiB)
# ---------------------------------------------------------------------------


def test_sandbox_large_read_memory_hex_buffers_above_64kb() -> None:
    def memory_read(program_id: str, address: str, length: int = 64) -> dict[str, Any]:
        del program_id, address
        return {"hex": "41" * length, "length": length}

    # 512 KB (524,288 bytes -> 1,048,576 hex chars > 128,000-char string cap)
    script = """
import binascii
res = ghidra.read_memory(pid, "0x100000", 0x80000)
b1 = bytes.fromhex(res["hex"])
b2 = bytearray.fromhex(res["hex"])
b3 = binascii.unhexlify(res["hex"])
b4 = bytes(res)
result = {
    "len_fromhex": len(b1),
    "len_ba": len(b2),
    "len_unhexlify": len(b3),
    "len_bytes": len(b4),
    "match": b1 == bytes(b2) == b3 == b4,
}
"""
    out = execute_sandbox_script(script, ghidra_api={"memory_read": memory_read}, program_id=_PID32)
    assert out["ok"] is True
    assert out["result"] == {
        "len_fromhex": 524_288,
        "len_ba": 524_288,
        "len_unhexlify": 524_288,
        "len_bytes": 524_288,
        "match": True,
    }

    # Returning the raw >128KB dict structurally truncates without crashing
    out_trunc = execute_sandbox_script(
        'result = ghidra.read_memory(pid, "0x100000", 0x80000)',
        ghidra_api={"memory_read": memory_read},
        program_id=_PID32,
    )
    assert out_trunc["ok"] is True
    assert out_trunc["truncated"] is True
    assert out_trunc["total_bytes"] > 128_000

    # String-expansion operations exceeding 128,000 chars fail with an actionable bytes hint
    with pytest.raises(SandboxError) as exc_info:
        execute_sandbox_script(
            'raw = ghidra.memory_read_bytes(pid, "0x100000", 0x20000)\nresult = raw.hex()',
            ghidra_api={"memory_read": memory_read},
            program_id=_PID32,
        )
    assert "String length" in str(exc_info.value)
    assert "ghidra.memory_read_bytes" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 5. Feedback loop observability in audit_io + hint hygiene
# ---------------------------------------------------------------------------


def test_feedback_hint_recorded_in_audit_io_and_suppressed_on_routine_partial(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit_io"
    audit_logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(audit_logger)

    fb_store = FeedbackStore(
        FeedbackConfig(enabled=True, feedback_dir=tmp_path / "feedback", hint_cooldown_seconds=0.0),
        git_commit="abc1234",
        git_sha="abc1234",
        version="0.1.0",
    )

    reg = ToolRegistry()
    reg.register(
        ToolDefinition(
            "routine_partial",
            _DESC,
            lambda: {"ok": True, "partial": True, "truncated": True, "items": [{"name": "a"}]},
            execution_lane="control",
        )
    )
    reg.register(
        ToolDefinition(
            "timeout_partial",
            _DESC,
            lambda: {"ok": True, "partial": True, "timed_out": True, "items": []},
            execution_lane="control",
        )
    )
    reg.register(
        ToolDefinition(
            "flaky_a",
            _DESC,
            lambda: (_ for _ in ()).throw(ToolInputError("bad a")),
            execution_lane="control",
        )
    )
    reg.register(
        ToolDefinition(
            "flaky_b",
            _DESC,
            lambda: (_ for _ in ()).throw(ToolInputError("bad b")),
            execution_lane="control",
        )
    )
    reg.register(
        ToolDefinition(
            "flaky_c",
            _DESC,
            lambda: (_ for _ in ()).throw(ToolInputError("bad c")),
            execution_lane="control",
        )
    )

    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        feedback_store=fb_store,
    )

    async def _run() -> tuple[Any, Any, Any, Any, Any]:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            r_routine = await client.call_tool("routine_partial", {})
            r_timeout = await client.call_tool("timeout_partial", {})
            r_a = await client.call_tool("flaky_a", {})
            r_b = await client.call_tool("flaky_b", {})
            r_c = await client.call_tool("flaky_c", {})
            return r_routine, r_timeout, r_a, r_b, r_c

    try:
        r_routine, r_timeout, r_a, r_b, r_c = asyncio.run(_run())
        audit_logger.flush()
    finally:
        audit_logger.close()
        set_active_audit_logger(None)
        controls.shutdown()
        executor.close()

    # Routine ok + partial -> NO noisy feedback_hint
    routine_payload = json.loads(_text_of(r_routine))
    assert "feedback_hint" not in routine_payload
    assert has_partial_friction(routine_payload) is False

    # Friction-bearing partial (timed_out=True) -> feedback_hint delivered
    timeout_payload = json.loads(_text_of(r_timeout))
    assert "feedback_hint" in timeout_payload
    assert has_partial_friction({"ok": True, "partial": True, "timed_out": True}) is True

    # Cross-tool 3-error cascade -> 1st & 2nd no hint, 3rd emits hint
    assert "[feedback_hint]" not in _text_of(r_a)
    assert "[feedback_hint]" not in _text_of(r_b)
    assert "[feedback_hint]" in _text_of(r_c)

    # Audit log captures feedback_hint attachment on BOTH ok+friction and error paths
    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r.get("event_type") == "mcp_tool"]
    by_tool = {r["tool"]: r for r in rows}

    assert "feedback_hint" not in (by_tool["routine_partial"].get("outputs") or {})
    assert not (by_tool["routine_partial"].get("timing") or {}).get("feedback_hint_emitted")

    assert "feedback_hint" in (by_tool["timeout_partial"].get("outputs") or {})
    assert (by_tool["timeout_partial"].get("timing") or {}).get("feedback_hint_emitted") is True

    assert "[feedback_hint]" not in str(by_tool["flaky_a"].get("error_message") or "")
    assert "[feedback_hint]" in str(by_tool["flaky_c"].get("error_message") or "")
    assert (by_tool["flaky_c"].get("timing") or {}).get("feedback_hint_emitted") is True


# ---------------------------------------------------------------------------
# 6. /health git_commit vs git_sha reconciliation + 4-key CI contract
# ---------------------------------------------------------------------------


def test_health_reconciles_git_commit_and_git_sha_and_preserves_4key_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()

    # 1) CI build env: GHIDRA_MCP_GIT_COMMIT set, GHIDRA_MCP_GIT_SHA unset -> exact 4 keys!
    monkeypatch.setenv("GHIDRA_MCP_GIT_COMMIT", "abc123456789")
    monkeypatch.delenv("GHIDRA_MCP_GIT_SHA", raising=False)
    svc_ci = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "proj_ci",
            public_url="https://mcp.example",
            auth_token="test-token-0123456789012345678901",
        ),
        pyghidra_module=_FakePyGhidra(),
    )
    try:
        with TestClient(svc_ci.app.streamable_http_app()) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert set(body.keys()) == {"status", "version", "git_commit", "schema_version"}
            assert body["git_commit"] == "abc123456789"
            assert "git_sha" not in body
    finally:
        svc_ci.shutdown()

    # 2) Deploy env with stale baked GHIDRA_MCP_GIT_COMMIT + runtime GHIDRA_MCP_GIT_SHA -> unified!
    monkeypatch.setenv("GHIDRA_MCP_GIT_COMMIT", "56f06d6")
    monkeypatch.setenv("GHIDRA_MCP_GIT_SHA", "e508012")
    svc_deploy = create_service(
        Settings(
            install_dir=install_dir,
            storage_root=tmp_path / "proj_deploy",
            public_url="https://mcp.example",
            auth_token="test-token-0123456789012345678901",
        ),
        pyghidra_module=_FakePyGhidra(),
    )
    try:
        with TestClient(svc_deploy.app.streamable_http_app()) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert body["git_commit"] == "e508012"
            assert body["git_sha"] == "e508012"
    finally:
        svc_deploy.shutdown()


# ---------------------------------------------------------------------------
# 7. PUT /files/{id} HTTP 400 size/sha256 mismatch diagnostics
# ---------------------------------------------------------------------------


def test_upload_integrity_mismatch_returns_structured_400_diagnostics(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    transfer = _make_transfer(tmp_path)
    app = FastMCP("test-opt69-transfer", stateless_http=True, json_response=True)
    register_transfer_routes(app, transfer)
    client = TestClient(app.streamable_http_app())

    # 1) Size mismatch preserves expected_size, received_size, reason, detail
    fid_size = transfer.store.reserve_upload("size_bad.bin")
    tok_size, _ = transfer.tickets.issue("upload", fid_size, max_bytes=1024, expected_size=16)
    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.transfer_routes"):
        r_size = client.put(
            f"/files/{fid_size}",
            content=b"short",
            headers={"Authorization": f"Bearer {tok_size}"},
        )
    assert r_size.status_code == 400
    body_size = r_size.json()
    assert body_size["error"] == "integrity_mismatch"
    assert body_size["reason"] == "size_mismatch"
    assert body_size["expected_size"] == 16
    assert body_size["received_size"] == 5
    assert body_size.get("detail")
    assert any("size_mismatch" in rec.getMessage() for rec in caplog.records)

    # 2) SHA-256 mismatch preserves expected_sha256, received_sha256, reason, detail
    caplog.clear()
    fid_sha = transfer.store.reserve_upload("sha_bad.bin")
    wrong_sha = "0" * 64
    payload = b"hello-world"
    tok_sha, _ = transfer.tickets.issue(
        "upload", fid_sha, max_bytes=1024, expected_size=len(payload), expected_sha256=wrong_sha,
    )
    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.transfer_routes"):
        r_sha = client.put(
            f"/files/{fid_sha}",
            content=payload,
            headers={"Authorization": f"Bearer {tok_sha}"},
        )
    assert r_sha.status_code == 400
    body_sha = r_sha.json()
    assert body_sha["error"] == "integrity_mismatch"
    assert body_sha["reason"] == "sha256_mismatch"
    assert body_sha["expected_sha256"] == wrong_sha
    assert body_sha["received_sha256"] == sha256(payload).hexdigest()
    assert body_sha["received_size"] == len(payload)
    assert body_sha.get("detail")
    assert any("sha256_mismatch" in rec.getMessage() for rec in caplog.records)
