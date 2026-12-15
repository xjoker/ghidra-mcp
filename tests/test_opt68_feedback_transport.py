"""OPT-68 regression tests for P0-2 (feedback loop delivery/accuracy/discoverability),
P0-3 (MCP Streamable HTTP transport resilience: session idle protection, long-call keepalive,
non-blocking event loop), and P1 ergonomics (_validate_handler_kwargs & program_id-free help).
"""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import anyio
from mcp.shared.memory import create_connected_server_and_client_session
import pytest
from starlette.testclient import TestClient

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from ghidra_mcp.facade import MAX_PUBLIC_CORE_TOOLS
from ghidra_mcp.feedback import FeedbackConfig, FeedbackStore, is_empty_decompile_result
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    build_server_instructions,
    create_mcp_app,
)
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.triage_plugin import TriagePlugin, TriagePluginConfig
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_DESC = "Test tool.\n\n输入输出与副作用：测试。\n\n何时使用：仅单元测试。"


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "files"),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024 * 1024,
    )


def _make_store(tmp_path: Path, *, cooldown: float = 60.0) -> FeedbackStore:
    cfg = FeedbackConfig(
        enabled=True,
        feedback_dir=tmp_path / "feedback",
        hint_cooldown_seconds=cooldown,
    )
    return FeedbackStore(cfg, git_commit="deadbeef", git_sha="deadbeef1234", version="0.1.0")


def _text_of(result: Any) -> str:
    return "\n".join(getattr(item, "text", "") for item in result.content)


# ---------------------------------------------------------------------------
# 1. P0-2: Feedback hint delivery on exception paths, cooldown & empty_decomp
# ---------------------------------------------------------------------------


def test_exception_path_delivers_saf48_safe_feedback_hint_on_streak_and_infra_errors(tmp_path: Path) -> None:
    store = _make_store(tmp_path, cooldown=60.0)
    reg = ToolRegistry()

    def bad_input(program_id: str) -> dict[str, Any]:
        del program_id
        raise ToolInputError("无效地址格式")

    def infra_boom() -> dict[str, Any]:
        raise RuntimeError("backend failed at /Users/alice/private/secret.db")

    reg.register(ToolDefinition("bad_input", _DESC, bad_input, execution_lane="control"))
    reg.register(ToolDefinition("infra_boom", _DESC, infra_boom, execution_lane="control"))

    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        feedback_store=store,
        host_paths=(tmp_path,),
    )

    async def _run() -> tuple[Any, Any, Any, Any]:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            r1 = await client.call_tool("bad_input", {"program_id": "p1"})
            r2 = await client.call_tool("bad_input", {"program_id": "p1"})
            r3 = await client.call_tool("bad_input", {"program_id": "p1"})
            r_infra = await client.call_tool("infra_boom", {})
            return r1, r2, r3, r_infra

    try:
        r1, r2, r3, r_infra = asyncio.run(_run())
    finally:
        controls.shutdown()
        executor.close()

    # 1st ToolInputError: no hint yet (streak=1)
    assert r1.isError is True
    assert "无效地址格式" in _text_of(r1)
    assert "[feedback_hint]" not in _text_of(r1)

    # 2nd consecutive ToolInputError: hint IS delivered in error response
    assert r2.isError is True
    t2 = _text_of(r2)
    assert "无效地址格式" in t2
    assert "[feedback_hint]" in t2
    assert "feedback(category, summary" in t2
    assert "/Users/" not in t2

    # 3rd immediate ToolInputError: cooldown suppresses duplicate hint
    assert r3.isError is True
    assert "[feedback_hint]" not in _text_of(r3)

    # Single infra RuntimeError with host path: path redacted AND SAF-48-safe hint delivered
    assert r_infra.isError is True
    t_infra = _text_of(r_infra)
    assert "错误详情包含服务端路径" in t_infra
    assert "/Users/alice" not in t_infra
    assert "secret.db" not in t_infra
    assert "[feedback_hint]" in t_infra
    assert "feedback(category, summary" in t_infra


def test_undeliverable_non_dict_result_does_not_burn_hint_cooldown(tmp_path: Path) -> None:
    store = _make_store(tmp_path, cooldown=60.0)
    reg = ToolRegistry()
    mode = {"kind": "list_partial"}

    def flappy() -> Any:
        if mode["kind"] == "list_partial":
            # Non-dict result cannot carry feedback_hint
            return [{"partial": True}]
        if mode["kind"] == "err":
            raise ToolInputError("fail once")
        return {"ok": True, "partial": True, "timed_out": True, "items": []}

    reg.register(ToolDefinition("flappy", _DESC, flappy, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        feedback_store=store,
    )

    async def _run() -> tuple[Any, Any]:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            # First call returns a non-dict (list); cannot carry feedback_hint
            first = await client.call_tool("flappy", {})
            # Second call returns a dict with partial=True -> MUST receive feedback_hint
            # (cooldown was NOT burned by the undeliverable first call)
            mode["kind"] = "dict_partial"
            second = await client.call_tool("flappy", {})
            return first, second

    try:
        first, second = asyncio.run(_run())
    finally:
        controls.shutdown()
        executor.close()

    assert first.isError is False
    assert second.isError is False
    payload = json.loads(_text_of(second))
    assert "feedback_hint" in payload
    assert "feedback(" in payload["feedback_hint"]


def test_decompile_c_field_does_not_false_trigger_empty_decomp_and_burns_no_cooldown(tmp_path: Path) -> None:
    store = _make_store(tmp_path, cooldown=60.0)
    reg = ToolRegistry()
    responses: list[dict[str, Any]] = [
        {"c": "int main(void) { return 42; }", "truncated": False},
        {"decompiled": "void helper(void) {}", "truncated": False},
        {"code": "void alt(void) {}", "truncated": False},
        {"c": "", "decompile_status": "decompile_failed"},
    ]

    def decompile(program_id: str, address: str) -> dict[str, Any]:
        del program_id, address
        return responses.pop(0)

    reg.register(ToolDefinition("decompile", _DESC, decompile, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        feedback_store=store,
    )

    async def _run() -> list[dict[str, Any]]:
        async with create_connected_server_and_client_session(app._mcp_server) as client:
            out = []
            for _ in range(4):
                res = await client.call_tool("decompile", {"program_id": "p1", "address": "0x1000"})
                assert res.isError is False
                out.append(json.loads(_text_of(res)))
            return out

    try:
        r_c, r_decompiled, r_code, r_empty = asyncio.run(_run())
    finally:
        controls.shutdown()
        executor.close()

    # Valid decompile outputs ("c", "decompiled", "code") MUST NOT emit feedback_hint
    assert "feedback_hint" not in r_c
    assert "feedback_hint" not in r_decompiled
    assert "feedback_hint" not in r_code
    # Real empty / failed decompile immediately receives feedback_hint (cooldown was NOT burned!)
    assert "feedback_hint" in r_empty
    assert "feedback(" in r_empty["feedback_hint"]

    # Direct unit checks for decompile_failed and whitespace-only strings
    assert is_empty_decompile_result({"c": "int f() {}", "decompile_failed": True}) is True
    assert is_empty_decompile_result({"c": "   "}) is True
    assert is_empty_decompile_result({"c": "int f() {}"}) is False


def test_feedback_discoverability_and_public_tool_budget(tmp_path: Path) -> None:
    assert MAX_PUBLIC_CORE_TOOLS == 6
    store = _make_store(tmp_path)
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)

    sock_u = tmp_path / "unidbg_socks"
    sock_u.mkdir()
    sock_s = tmp_path / "sym_socks"
    sock_s.mkdir()

    def _sidecar(name: str) -> Any:
        return SimpleNamespace(
            enabled=True,
            config=SimpleNamespace(enabled=True, max_input_bytes=1024, files_mount="/files"),
            stats=lambda: {"enabled": True, "engine": name},
        )

    reg = build_default_registry(
        ws,  # type: ignore[arg-type]
        object(),
        lambda _j: None,
        transfer,
        triage_plugin=TriagePlugin(TriagePluginConfig(enabled=True, api_key="k", model="m")),
        unidbg_plugin=UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=sock_u)),
        jadx_plugin=JadxPlugin(JadxPluginConfig(enabled=True, urls=("http://delamain:8650",), token="tok")),
        symexec_plugin=SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=sock_s)),
        dotnet_plugin=DotNetPlugin(DotNetPluginConfig(enabled=True, urls=("http://dotnet:8660",), token="tok")),
        wasm_plugin=_sidecar("wasm"),
        js_plugin=_sidecar("js"),
        feedback_store=store,
    )
    names = [t.name for t in reg.enabled_tools()]
    assert len(names) <= 9
    assert "feedback" in names

    fb = reg.get("feedback")
    assert fb is not None
    desc = fb.description
    for kw in ("ghidra", "bug", "report", "feedback"):
        assert kw in desc.lower(), f"missing keyword {kw!r}"
    assert "输入输出与副作用：" in desc
    assert "何时使用：" in desc

    instr = build_server_instructions()
    assert "feedback" in instr and "bug" in instr


# ---------------------------------------------------------------------------
# 2. P0-3: MCP Streamable HTTP transport resilience
# ---------------------------------------------------------------------------


def test_long_running_tool_emits_periodic_progress_and_log_keepalive(tmp_path: Path) -> None:
    reg = ToolRegistry()

    async def slow_tool(delay: float = 0.16) -> dict[str, Any]:
        await asyncio.sleep(delay)
        return {"ok": True, "slept": delay}

    reg.register(ToolDefinition("slow_tool", _DESC, slow_tool, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        keepalive_interval_seconds=0.04,
    )

    progress_events: list[tuple[float, float | None, str | None]] = []
    log_events: list[Any] = []

    async def _on_progress(progress: float, total: float | None, message: str | None) -> None:
        progress_events.append((progress, total, message))

    async def _on_log(params: Any) -> None:
        log_events.append(params)

    async def _run() -> tuple[Any, Any, Any]:
        async with create_connected_server_and_client_session(
            app._mcp_server,
            logging_callback=_on_log,
        ) as client:
            # 1. With progress callback (sends _meta.progressToken) -> receives progress notifications
            r_prog = await client.call_tool("slow_tool", {"delay": 0.14}, progress_callback=_on_progress)
            # 2. Without progressToken -> receives lightweight debug log keepalive notifications
            r_log = await client.call_tool("slow_tool", {"delay": 0.14})
            # 3. Fast call (< interval) -> emits 0 extra notifications
            prog_before, log_before = len(progress_events), len(log_events)
            r_fast = await client.call_tool("slow_tool", {"delay": 0.005}, progress_callback=_on_progress)
            assert len(progress_events) == prog_before
            assert len(log_events) == log_before
            return r_prog, r_log, r_fast

    try:
        r_prog, r_log, r_fast = asyncio.run(_run())
    finally:
        controls.shutdown()
        executor.close()

    assert r_prog.isError is False
    assert r_log.isError is False
    assert r_fast.isError is False
    assert len(progress_events) >= 2
    assert any("slow_tool running" in (m or "") for _, _, m in progress_events)
    assert len(log_events) >= 2
    assert any("slow_tool running" in str(getattr(ev, "data", "")) for ev in log_events)


def test_streamable_http_session_never_evicted_during_active_long_call(tmp_path: Path) -> None:
    reg = ToolRegistry()

    async def slow_stream_tool(delay: float = 0.25) -> dict[str, Any]:
        await asyncio.sleep(delay)
        return {"ok": True, "done": True}

    reg.register(ToolDefinition("slow_stream_tool", _DESC, slow_stream_tool, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    # Aggressive session_idle_timeout (0.12s) < tool runtime (0.28s):
    # Active in-flight call must keep session alive and emit SSE keepalive frames!
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        session_idle_timeout=0.12,
        keepalive_interval_seconds=0.05,
    )

    headers = {
        "Accept": "application/json, text/event-stream",
        "Host": "127.0.0.1:8765",
    }

    def _post(client: TestClient, payload: dict[str, Any], sid: str | None = None) -> Any:
        extra = {"mcp-session-id": sid} if sid else {}
        resp = client.post("/mcp", headers={**headers, **extra}, json=payload)
        assert resp.status_code in (200, 202), (resp.status_code, resp.text)
        return resp

    try:
        with TestClient(app.streamable_http_app(), base_url="http://127.0.0.1:8765") as client:
            init = _post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "opt68-test", "version": "1"},
                    },
                },
            )
            sid = init.headers.get("mcp-session-id")
            assert sid
            _post(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)

            # Long call exceeding session_idle_timeout with progressToken
            r_long = _post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "slow_stream_tool",
                        "arguments": {"delay": 0.28},
                        "_meta": {"progressToken": "tok-1"},
                    },
                },
                sid,
            )
            sse_lines = [ln[5:].strip() for ln in r_long.text.splitlines() if ln.startswith("data:")]
            frames = [json.loads(ln) for ln in sse_lines if ln]
            assert any(f.get("method") == "notifications/progress" for f in frames), frames
            final = frames[-1]
            assert final["id"] == 2 and final["result"]["isError"] is False

            # Immediate follow-up call on the SAME session must succeed (not 404 evicted)
            r_next = _post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "slow_stream_tool", "arguments": {"delay": 0.01}},
                },
                sid,
            )
            next_frames = [json.loads(ln[5:].strip()) for ln in r_next.text.splitlines() if ln.startswith("data:") and ln[5:].strip()]
            assert next_frames[-1]["id"] == 3 and next_frames[-1]["result"]["isError"] is False
    finally:
        controls.shutdown()
        executor.close()


def test_session_activity_tracker_pins_idle_deadline_while_in_flight() -> None:
    from ghidra_mcp.server import _SessionActivityTracker

    async def _run() -> None:
        fake_scope = anyio.CancelScope(deadline=100.0)
        fake_transport = SimpleNamespace(idle_scope=fake_scope, _idle_timeout=30.0, _requests_in_flight=0)
        fake_app = SimpleNamespace(_session_manager=SimpleNamespace(_server_instances={"sid-1": fake_transport}))
        tracker = _SessionActivityTracker(fake_app)  # type: ignore[arg-type]

        tracker.enter("sid-1")
        assert tracker.active_count("sid-1") == 1
        assert math.isinf(fake_scope.deadline)

        # Even if an outer layer tries to re-arm a short deadline while active, touch_active pins back to inf
        fake_scope.deadline = 105.0
        assert tracker.touch_active("sid-1") is True
        assert math.isinf(fake_scope.deadline)

        now = anyio.current_time()
        tracker.exit("sid-1")
        assert tracker.active_count("sid-1") == 0
        assert fake_scope.deadline >= now + 29.0

    asyncio.run(_run())


def test_blocking_guard_health_metrics_and_telemetry_run_off_event_loop(tmp_path: Path) -> None:
    main_tid = threading.get_ident()
    observed_threads: dict[str, int] = {}

    def blocking_guard(program_id: str) -> None:
        del program_id
        observed_threads["guard"] = threading.get_ident()
        time.sleep(0.06)

    def blocking_caches() -> dict[str, Any]:
        observed_threads["caches"] = threading.get_ident()
        time.sleep(0.05)
        return {"ok": True}

    class _FakeObs:
        enabled = True

        def span(self, _name: str, _attrs: Any = None) -> Any:
            from contextlib import nullcontext

            return nullcontext(None)

        def record_tool_call(self, **_kw: Any) -> None:
            observed_threads["outcome"] = threading.get_ident()
            time.sleep(0.05)

        def render_metrics(self) -> tuple[bytes, str]:
            observed_threads["metrics"] = threading.get_ident()
            time.sleep(0.05)
            return b"# ok\n", "text/plain"

    def prog_tool(program_id: str) -> dict[str, Any]:
        return {"program_id": program_id}

    reg = ToolRegistry()
    reg.register(ToolDefinition("prog_tool", _DESC, prog_tool, scope="program", execution_lane="ghidra"))
    from ghidra_mcp.concurrency import ProgramLocks

    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    locks = ProgramLocks()
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
        program_guard=blocking_guard,
        cache_stats_provider=blocking_caches,
        observability=_FakeObs(),  # type: ignore[arg-type]
    )

    async def _run_and_measure_loop_responsiveness() -> int:
        ticks = 0
        stop = asyncio.Event()

        async def _ticker() -> None:
            nonlocal ticks
            while not stop.is_set():
                ticks += 1
                await asyncio.sleep(0.01)

        ticker_task = asyncio.create_task(_ticker())
        try:
            async with create_connected_server_and_client_session(app._mcp_server) as client:
                res = await client.call_tool("prog_tool", {"program_id": "p1"})
                assert res.isError is False
        finally:
            stop.set()
            await ticker_task
        return ticks

    try:
        ticks = asyncio.run(_run_and_measure_loop_responsiveness())
        with TestClient(app.streamable_http_app()) as client:
            assert client.get("/health?verbose=1").status_code == 200
            assert client.get("/metrics").status_code == 200
    finally:
        controls.shutdown()
        executor.close()

    # Event loop kept ticking freely while blocking guard & outcome ran on worker threads
    assert ticks >= 5
    assert observed_threads["guard"] != main_tid
    assert observed_threads["outcome"] != main_tid
    assert observed_threads["caches"] != main_tid
    assert observed_threads["metrics"] != main_tid


# ---------------------------------------------------------------------------
# 3. P1 ergonomics (#687): _validate_handler_kwargs & help without program_id
# ---------------------------------------------------------------------------


def test_validate_handler_kwargs_lists_allowed_params_safely() -> None:
    reg = ToolRegistry(max_default_tools=None)

    def sample_tool(program_id: str, address: str, limit: int = 50) -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "limit": limit}

    reg.register(ToolDefinition("sample_tool", _DESC, sample_tool, execution_lane="control"))
    runner = InternalToolRunner(reg)

    # Typo kwarg name -> error names the typo AND lists allowed parameters, never echoes values
    with pytest.raises(ToolInputError) as exc1:
        runner.run_sync("sample_tool", {"program_id": "p1", "address": "0x1000", "max_limit": "/Users/secret/val"})
    msg1 = str(exc1.value)
    assert "max_limit" in msg1
    assert "address, limit, program_id" in msg1
    assert "/Users/secret" not in msg1

    # Path-like bogus kwarg key -> key itself is suppressed (SAF-48 safe), allowed params still listed
    with pytest.raises(ToolInputError) as exc2:
        runner.run_sync("sample_tool", {"program_id": "p1", "address": "0x1000", "/etc/passwd": 1})
    msg2 = str(exc2.value)
    assert "/etc/passwd" not in msg2
    assert "address, limit, program_id" in msg2


def test_facade_help_queries_work_without_program_id(tmp_path: Path) -> None:
    transfer = _make_transfer(tmp_path)
    ws = SimpleNamespace(resolve_program_id=lambda p: p)
    reg = build_default_registry(ws, object(), lambda _j: None, transfer)  # type: ignore[arg-type]
    handlers = {t.name: t.handler for t in reg.enabled_tools()}

    # decompile(action="help") without program_id
    d_help = asyncio.run(handlers["decompile"](action="help"))
    assert d_help["tool"] == "decompile"
    assert "parameters" in d_help and "address" in d_help["parameters"]

    # search(kind="help") and search() without program_id
    s_help1 = asyncio.run(handlers["search"](kind="help"))
    s_help2 = asyncio.run(handlers["search"]())
    assert s_help1["tool"] == "search" and "supported" in s_help1
    assert s_help2["tool"] == "search"

    # edit(action="help") and edit() without program_id
    e_help1 = asyncio.run(handlers["edit"](action="help"))
    e_help2 = asyncio.run(handlers["edit"]())
    assert e_help1["tool"] == "edit" and "supported" in e_help1
    assert e_help2["tool"] == "edit"

    # inspect(kind="help") without program_id
    i_help = asyncio.run(handlers["inspect"](kind="help"))
    assert i_help["tool"] == "inspect" and "supported" in i_help

    # Non-help calls without program_id raise clear ToolInputError
    with pytest.raises(ToolInputError, match="program_id"):
        asyncio.run(handlers["decompile"](address="0x1000"))
    with pytest.raises(ToolInputError, match="program_id"):
        asyncio.run(handlers["search"](kind="strings", query="abc"))
    with pytest.raises(ToolInputError, match="program_id"):
        asyncio.run(handlers["edit"](action="function_rename", address="0x1000", name="foo"))
