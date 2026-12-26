"""Round-3 Astra remediation behavioral regression tests (N1, N4, H2, H10, M13).

Covers every Round-2 Astra counterexample for the sidecars / coverage_frontier /
unidbg read-lock / wasmtime dependency / WHATWG SSE client slice:
1. N1: Subprocess crash HTTP 500 tagging in wasm/js workers + immediate single-strike
   quarantine in _uds_pool without replaying onto a second worker or tripping circuit breakers,
   while preserving failover on transient 503/429/non-crash 500 errors.
2. N4: Bounded lazy-BFS reachability truncation propagation in coverage_frontier so an
   unhit target reachable via a truncated unknown 4,097-function path + short unsat path
   is NEVER misclassified as unsat_opaque (frontier_branch_proved_unsat).
3. H2: Future add_done_callback read-lock release in unidbg_plugin_tools._resolve_program_image_base
   so cancelling the outer coroutine while JVM getImageBase() is blocked in GhidraToolExecutor
   keeps the read lock held until the executor task finishes.
4. H10: sidecar/wasm/requirements.txt pins wasmtime away from broken 51.0.0 SharedMemory FFI.
5. M13: Strict WHATWG §9.2.6 SSE parsing in ghidra_triage_mcp.ghidra_client (extension-field-first
   detection, Content-Type: text/event-stream handling, and no dispatch of unterminated EOF events).
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import email.message
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from types import SimpleNamespace
from typing import Any

import httpx
from packaging.requirements import Requirement
from packaging.version import Version
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TRIAGE_PKG_SRC = str(_REPO_ROOT / "packages" / "ghidra-triage-mcp" / "src")
if _TRIAGE_PKG_SRC not in sys.path:
    sys.path.insert(0, _TRIAGE_PKG_SRC)

from ghidra_mcp._uds_pool import (  # noqa: E402
    TieredCrashQuarantine,
    UdsWorkerSlot,
    _is_worker_crash_payload,
)
from ghidra_mcp.concurrency import ProgramLocks  # noqa: E402
from ghidra_mcp.coverage_frontier import (  # noqa: E402
    DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER,
    CoverageProbeConfig,
    EnvBlockEvent,
    FunctionCoverageState,
    StaticBlock,
    StaticFunction,
    StaticProgramMap,
    SymExecSolveAttempt,
    classify_functions,
    extract_frontiers,
    run_coverage_frontier_probe,
)
from ghidra_mcp.js_plugin import JsPlugin, JsPluginConfig, JsWorkerError  # noqa: E402
from ghidra_mcp.server import GhidraToolExecutor  # noqa: E402
from ghidra_mcp.tools.unidbg_plugin_tools import _resolve_program_image_base_async  # noqa: E402
from ghidra_mcp.wasm_plugin import WasmPlugin, WasmPluginConfig, WasmWorkerError  # noqa: E402
from ghidra_triage_mcp.ghidra_client import (  # noqa: E402
    GhidraMCPClient,
    GhidraMCPClientError,
    _is_sse_stream,
    _parse_rpc_payload,
    _parse_sse_events,
)

MINIMAL_WASM_B64 = base64.b64encode(b"\x00asm\x01\x00\x00\x00").decode("ascii")
OTHER_WASM_B64 = base64.b64encode(b"\x00asm\x01\x00\x00\x00\x00\x01a").decode("ascii")


def _load_module_from_path(name: str, path: Path) -> Any:
    parent = str(path.parent)
    added = parent not in sys.path
    saved_engine = sys.modules.pop("engine", None)
    if added:
        sys.path.insert(0, parent)
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if saved_engine is not None:
            sys.modules["engine"] = saved_engine
        else:
            sys.modules.pop("engine", None)
        if added and parent in sys.path:
            sys.path.remove(parent)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------------------
# 1. N1: Subprocess crash HTTP 500 tagging & _uds_pool quarantine/no-replay
# ---------------------------------------------------------------------------


def test_n1_wasm_worker_real_subprocess_crash_tags_http_500() -> None:
    """Real WasmRequestHandler + forked child exit tags HTTP 500 as worker_crash + sample_crash."""
    wasm_worker = _load_module_from_path("r3_wasm_worker_crash_test", _REPO_ROOT / "sidecar/wasm/worker.py")

    def _crash_child(_action: str, _payload: dict[str, Any], _conn: Any) -> None:
        os._exit(139)

    orig_run_child = wasm_worker._run_action_in_child
    orig_select_ctx = wasm_worker._select_mp_context
    wasm_worker._run_action_in_child = _crash_child
    wasm_worker._select_mp_context = lambda: wasm_worker.multiprocessing.get_context("fork")
    try:
        # 1. Direct _execute_with_hard_timeout returns ("worker_crash", ...) on real child os._exit(139)
        kind, data = wasm_worker._execute_with_hard_timeout(
            "inspect", {"wasm_base64": MINIMAL_WASM_B64, "timeout_ms": 5000}
        )
        assert kind == "worker_crash"
        assert "exitcode=139" in str(data)

        # 2. Drive real WasmRequestHandler.do_POST over in-memory HTTP streams (sandbox-safe)
        raw_req = json.dumps(
            {"action": "inspect", "wasm_base64": MINIMAL_WASM_B64, "timeout_ms": 5000}
        ).encode("utf-8")
        handler = object.__new__(wasm_worker.WasmRequestHandler)
        handler.path = "/run"
        handler.command = "POST"
        handler.request_version = "HTTP/1.1"
        handler.requestline = "POST /run HTTP/1.1"
        headers = email.message.Message()
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(raw_req))
        handler.headers = headers
        handler.rfile = io.BytesIO(raw_req)
        handler.wfile = io.BytesIO()
        handler.do_POST()

        raw_resp = handler.wfile.getvalue()
        head_bytes, body_bytes = raw_resp.split(b"\r\n\r\n", 1)
        status_line = head_bytes.split(b"\r\n", 1)[0].decode("ascii")
        assert " 500 " in status_line
        body = json.loads(body_bytes.decode("utf-8"))
        assert body["ok"] is False
        assert body["status"] == "worker_crash"
        assert body["worker_crashed"] is True
        assert body["sample_crash"] is True
        assert "exitcode=139" in body["error"]
        assert _is_worker_crash_payload(body) is True
    finally:
        wasm_worker._run_action_in_child = orig_run_child
        wasm_worker._select_mp_context = orig_select_ctx


def test_n1_js_worker_real_subprocess_crash_tags_http_500() -> None:
    """Real sidecar/js/worker.mjs createWorkerServer tags abnormal child exit HTTP 500 as worker_crash + sample_crash."""
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node binary unavailable")

    worker_mjs = (_REPO_ROOT / "sidecar/js/worker.mjs").resolve()
    script = f"""
import {{ Readable }} from "node:stream";
import {{ createWorkerServer }} from {str(worker_mjs)!r};

const srv = createWorkerServer({{ useChildProcess: true }});
const raw = Buffer.from(
  JSON.stringify({{
    action: "trace",
    code: "let x = 0; while (true) {{ x = (x + 1) | 0; }}",
    timeout_ms: 10000,
  }}),
  "utf8"
);
const req = Readable.from([raw]);
req.method = "POST";
req.url = "/run";
req.headers = {{
  "content-type": "application/json",
  "content-length": String(raw.length),
}};

const resPromise = new Promise((resolve) => {{
  let statusCode = 0;
  const res = {{
    headersSent: false,
    writeHead(code) {{ statusCode = code; this.headersSent = true; }},
    end(buf) {{ resolve({{ statusCode, body: JSON.parse(Buffer.from(buf).toString("utf8")) }}); }},
  }};
  srv.emit("request", req, res);
}});

// If child survives startup, SIGKILL it via active handle (no external `ps` spawn needed)
const killer = setInterval(() => {{
  for (const h of process._getActiveHandles()) {{
    if (h && typeof h.kill === "function" && h.pid && h.pid !== process.pid) {{
      h.kill("SIGKILL");
      clearInterval(killer);
      break;
    }}
  }}
}}, 40);

const out = await resPromise;
clearInterval(killer);
console.log(JSON.stringify(out));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"node failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result["statusCode"] == 500
    body = result["body"]
    assert body["ok"] is False
    assert body["status"] == "worker_crash"
    assert body["worker_crashed"] is True
    assert body["sample_crash"] is True
    assert "worker child exited unexpectedly" in body["error"]
    assert _is_worker_crash_payload(body) is True


def test_n1_uds_pool_subprocess_crash_500_quarantines_without_replay_or_breaker_trip(tmp_path: Path) -> None:
    """Reproduces both Astra N1 dual-worker counterexamples and proves no replay + no breaker DoS."""
    sock_dir = tmp_path / "wasm"
    sock_dir.mkdir()
    (sock_dir / "worker-1.sock").write_bytes(b"")
    (sock_dir / "worker-2.sock").write_bytes(b"")
    clock = _FakeClock()

    # Counterexample A: worker-1 returns subprocess crash HTTP 500, worker-2 would return 200.
    # Confirmed sample crash MUST record 1 strike immediately and MUST NOT replay onto worker-2.
    calls_a: list[str] = []

    def tf_a(slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(_req: httpx.Request) -> httpx.Response:
            calls_a.append(slot.worker_id)
            if slot.worker_id == "worker-1":
                return httpx.Response(
                    500,
                    json={
                        "ok": False,
                        "status": "worker_crash",
                        "worker_crashed": True,
                        "sample_crash": True,
                        "error": "wasm worker child crashed: worker child exited unexpectedly (exitcode=-11)",
                    },
                )
            return httpx.Response(200, json={"ok": True, "status": "ok"})

        return httpx.MockTransport(handler)

    plugin_a = WasmPlugin(
        WasmPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=2,
        breaker_cooldown_seconds=60.0,
        clock=clock,
        transport_factory=tf_a,
        crash_quarantine=TieredCrashQuarantine(clock=clock),
    )
    try:
        with pytest.raises(WasmWorkerError):
            asyncio.run(plugin_a.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))
        # Must NOT have replayed onto worker-2!
        assert calls_a == ["worker-1"]
        # Second request hits worker-2 (RR) -> 200, third hits worker-1 -> 2nd strike -> exact quarantine!
        ok_res = asyncio.run(plugin_a.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))
        assert ok_res["ok"] is True and ok_res["worker_id"] == "worker-2"
        with pytest.raises(WasmWorkerError):
            asyncio.run(plugin_a.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))
        assert calls_a == ["worker-1", "worker-2", "worker-1"]
        assert plugin_a.crash_quarantine is not None
        assert plugin_a.crash_quarantine.status()["quarantined_exact"] == 1
        # Next request is quarantined immediately without calling any worker
        q_res = asyncio.run(plugin_a.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))
        assert q_res["ok"] is False
        assert q_res["status"] == "quarantined"
        assert q_res["scope"] == "exact"
        assert calls_a == ["worker-1", "worker-2", "worker-1"]
    finally:
        plugin_a.close()

    # Counterexample B: BOTH workers return subprocess crash HTTP 500 for poison sample.
    # Two requests -> 2 total executions (not 4), quarantined_exact == 1, NEITHER circuit breaker opens,
    # and clean samples continue succeeding immediately!
    calls_b: list[tuple[str, str]] = []

    def tf_b(slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            b64 = body.get("wasm_base64", "")
            calls_b.append((slot.worker_id, b64))
            if b64 == MINIMAL_WASM_B64:
                return httpx.Response(
                    500,
                    json={
                        "ok": False,
                        "status": "worker_crash",
                        "worker_crashed": True,
                        "sample_crash": True,
                        "error": "wasm worker child crashed: worker child exited unexpectedly (exitcode=-11)",
                    },
                )
            return httpx.Response(200, json={"ok": True, "status": "ok", "clean": True})

        return httpx.MockTransport(handler)

    plugin_b = WasmPlugin(
        WasmPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=2,
        breaker_cooldown_seconds=60.0,
        clock=clock,
        transport_factory=tf_b,
        crash_quarantine=TieredCrashQuarantine(clock=clock),
    )
    try:
        for _ in range(2):
            with pytest.raises(WasmWorkerError):
                asyncio.run(plugin_b.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))

        # Strictly 1 worker execution per crashing request (no replay to second worker)
        assert len(calls_b) == 2
        assert [wid for wid, _ in calls_b] == ["worker-1", "worker-2"]
        assert plugin_b.crash_quarantine is not None
        assert plugin_b.crash_quarantine.status()["quarantined_exact"] == 1

        # Neither circuit breaker was tripped to open!
        slots = {s.worker_id: s for s in plugin_b.discover_workers()}
        assert slots["worker-1"].breaker.state == "closed"
        assert slots["worker-2"].breaker.state == "closed"

        # 3rd call for the poison sample short-circuits via exact quarantine
        q_res = asyncio.run(plugin_b.run_job("call", {"wasm_base64": MINIMAL_WASM_B64, "export": "boom"}))
        assert q_res["ok"] is False
        assert q_res["status"] == "quarantined"
        assert q_res["scope"] == "exact"
        assert q_res["retryable"] is False
        assert len(calls_b) == 2

        # Clean sample succeeds immediately because both workers remain healthy!
        clean_res = asyncio.run(plugin_b.run_job("call", {"wasm_base64": OTHER_WASM_B64, "export": "ok"}))
        assert clean_res["ok"] is True
        assert clean_res["clean"] is True
    finally:
        plugin_b.close()


def test_n1_uds_pool_preserves_failover_on_transient_503_429_and_non_crash_500(tmp_path: Path) -> None:
    """Pure transient 503, 429, and non-crash infra 500 still fail over cleanly onto worker-2."""
    sock_dir = tmp_path / "js"
    sock_dir.mkdir()
    (sock_dir / "worker-1.sock").write_bytes(b"")
    (sock_dir / "worker-2.sock").write_bytes(b"")
    clock = _FakeClock()

    for status_code, err_payload in (
        (503, {"ok": False, "status": "unavailable", "error": "starting_up"}),
        (429, {"ok": False, "status": "busy", "error": "too_many_requests"}),
        (500, {"ok": False, "status": "internal_error", "error": "transient_io_glitch"}),
    ):
        seen: list[str] = []

        def make_tf(code: int, payload: dict[str, Any]) -> Any:
            def tf(slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
                def handler(_req: httpx.Request) -> httpx.Response:
                    seen.append(slot.worker_id)
                    if slot.worker_id == "worker-1":
                        return httpx.Response(code, json=payload)
                    return httpx.Response(200, json={"ok": True, "status": "ok", "recovered": True})

                return httpx.MockTransport(handler)

            return tf

        plugin = JsPlugin(
            JsPluginConfig(enabled=True, socket_dir=sock_dir),
            breaker_threshold=2,
            breaker_cooldown_seconds=60.0,
            clock=clock,
            transport_factory=make_tf(status_code, err_payload),
            crash_quarantine=TieredCrashQuarantine(clock=clock),
        )
        try:
            res = asyncio.run(plugin.run_job("simplify", {"code": "const x = 1 + 2;"}))
            assert res["ok"] is True
            assert res["recovered"] is True
            assert res["worker_id"] == "worker-2"
            assert seen == ["worker-1", "worker-2"]
            assert plugin.crash_quarantine is not None
            assert plugin.crash_quarantine.status()["quarantined_exact"] == 0
        finally:
            plugin.close()

    # Also verify legacy subprocess exit message text without explicit boolean flags is still caught
    seen_legacy: list[str] = []

    def tf_legacy(slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(_req: httpx.Request) -> httpx.Response:
            seen_legacy.append(slot.worker_id)
            return httpx.Response(
                500,
                json={"ok": False, "error": "internal solver error: worker child exited unexpectedly (exitcode=-6)"},
            )

        return httpx.MockTransport(handler)

    plugin_legacy = JsPlugin(
        JsPluginConfig(enabled=True, socket_dir=sock_dir),
        clock=clock,
        transport_factory=tf_legacy,
        crash_quarantine=TieredCrashQuarantine(clock=clock),
    )
    try:
        with pytest.raises(JsWorkerError):
            asyncio.run(plugin_legacy.run_job("simplify", {"code": "crash()"}))
        assert seen_legacy == ["worker-1"]
    finally:
        plugin_legacy.close()


# ---------------------------------------------------------------------------
# 2. N4: Coverage frontier bounded-BFS reachability truncation propagation
# ---------------------------------------------------------------------------


def _build_astra_n4_graph(chain_len: int = 4_097) -> tuple[StaticProgramMap, int, int, int, int]:
    """Build exact Astra N4 counterexample:
    Entry (hit) -> long_head (chain of 4,097 unhit functions) -> target T
    Entry (hit) -> short_gate -> target T (direct short path proved unsat).
    """
    entry_off = 0x10000
    short_gate_off = 0x10040
    long_base = 0x20000
    target_off = long_base + chain_len * 0x40

    functions: dict[int, StaticFunction] = {}
    blocks: dict[int, StaticBlock] = {}

    entry_blk = StaticBlock(
        offset=entry_off,
        function_offset=entry_off,
        end_offset=entry_off + 0x20,
        successors=(),
        callees=(long_base, short_gate_off),
        code_hex="1f2003d5",
    )
    blocks[entry_off] = entry_blk
    functions[entry_off] = StaticFunction(
        offset=entry_off,
        name="entry",
        end_offset=entry_off + 0x40,
        blocks=(entry_blk,),
        callees=(long_base, short_gate_off),
        is_entry=True,
    )

    short_blk = StaticBlock(
        offset=short_gate_off,
        function_offset=short_gate_off,
        end_offset=short_gate_off + 0x20,
        successors=(),
        callees=(target_off,),
    )
    blocks[short_gate_off] = short_blk
    functions[short_gate_off] = StaticFunction(
        offset=short_gate_off,
        name="short_gate",
        end_offset=short_gate_off + 0x40,
        blocks=(short_blk,),
        callees=(target_off,),
    )

    for i in range(chain_len):
        fn_off = long_base + i * 0x40
        nxt = (long_base + (i + 1) * 0x40) if (i + 1) < chain_len else target_off
        blk = StaticBlock(
            offset=fn_off,
            function_offset=fn_off,
            end_offset=fn_off + 0x20,
            successors=(),
            callees=(nxt,),
        )
        blocks[fn_off] = blk
        functions[fn_off] = StaticFunction(
            offset=fn_off,
            name=f"long_{i}",
            end_offset=fn_off + 0x40,
            blocks=(blk,),
            callees=(nxt,),
        )

    target_blk = StaticBlock(
        offset=target_off,
        function_offset=target_off,
        end_offset=target_off + 0x20,
        successors=(),
        callees=(),
    )
    blocks[target_off] = target_blk
    functions[target_off] = StaticFunction(
        offset=target_off,
        name="target_T",
        end_offset=target_off + 0x40,
        blocks=(target_blk,),
        callees=(),
    )

    smap = StaticProgramMap(functions=functions, blocks=blocks, entry_offsets=(entry_off,))
    return smap, entry_off, long_base, short_gate_off, target_off


def test_n4_exact_astra_counterexample_4097_unknown_path_plus_short_unsat_path() -> None:
    """4,097-function unknown path + short unsat path to T -> T must NOT be unsat_opaque."""
    smap, entry_off, long_base, short_gate_off, target_off = _build_astra_n4_graph(chain_len=4_097)

    def fake_unidbg(_spec: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True,
            "status": "ok",
            "hit_block_offsets": [f"0x{entry_off:x}"],
            "env_blocks": [],
        }

    def fake_symexec(_method: str, payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        target = int(str(payload["target_address"]), 16)
        if target == short_gate_off:
            return {"ok": True, "verdict": "UNSAT"}
        return {"ok": True, "verdict": "UNKNOWN"}

    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=fake_unidbg,
            base_spec={"arch": "arm64", "entry": f"0x{entry_off:x}"},
            static_map=smap,
            symexec_runner=fake_symexec,
            config=CoverageProbeConfig(max_frontier_solves=8, solve_timeout_ms=1000, total_budget_ms=10000),
        )
    )

    by_target = {f.target_function: f for f in report.frontiers}
    assert by_target[long_base].reachability_truncated is True
    assert len(by_target[long_base].downstream_functions) == DEFAULT_MAX_DOWNSTREAM_PER_FRONTIER
    assert target_off not in by_target[long_base].downstream_functions
    assert by_target[short_gate_off].reachability_truncated is False
    assert target_off in by_target[short_gate_off].downstream_functions

    assert report.reachability_truncated is True
    report_dict = report.to_dict()
    assert report_dict["summary"]["reachability_truncated"] is True
    assert any(f["reachability_truncated"] is True for f in report_dict["frontiers"])

    target_cls = report.classifications[target_off]
    assert target_cls.state != FunctionCoverageState.UNSAT_OPAQUE
    assert target_cls.reason != "frontier_branch_proved_unsat"
    assert target_cls.state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert target_cls.reason == "reachability_truncated"
    assert report.summary_counts[FunctionCoverageState.UNSAT_OPAQUE.value] == 0

    # Also verify direct classify_functions() with extracted frontiers does not misclassify T
    frontiers = extract_frontiers(smap, [entry_off])
    attempts = [
        SymExecSolveAttempt(
            frontier_id=by_target[short_gate_off].frontier_id,
            source_block=entry_off,
            branch_offset=entry_off,
            target_offset=short_gate_off,
            target_function=short_gate_off,
            method="solve_path",
            solver_status="unsat",
            elapsed_ms=5.0,
        ),
        SymExecSolveAttempt(
            frontier_id=by_target[long_base].frontier_id,
            source_block=entry_off,
            branch_offset=entry_off,
            target_offset=long_base,
            target_function=long_base,
            method="solve_path",
            solver_status="unknown",
            elapsed_ms=5.0,
        ),
    ]
    cls_direct, counts_direct = classify_functions(
        smap,
        initial_hit_blocks=[entry_off],
        frontiers=frontiers,
        solve_attempts=attempts,
    )
    assert cls_direct[target_off].state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert cls_direct[target_off].reason == "reachability_truncated"
    assert counts_direct[FunctionCoverageState.UNSAT_OPAQUE.value] == 0

    # Control: small non-truncated graph where ALL frontiers to T are proved unsat still yields unsat_opaque
    small_map, s_entry, s_long, s_short, s_target = _build_astra_n4_graph(chain_len=4)
    small_frontiers = extract_frontiers(small_map, [s_entry])
    assert all(not f.reachability_truncated for f in small_frontiers)
    small_attempts = [
        SymExecSolveAttempt(
            frontier_id=f.frontier_id,
            source_block=f.source_block,
            branch_offset=f.branch_offset,
            target_offset=f.target_offset,
            target_function=f.target_function,
            method="solve_path",
            solver_status="unsat",
            elapsed_ms=1.0,
        )
        for f in small_frontiers
    ]
    small_cls, _ = classify_functions(
        small_map,
        initial_hit_blocks=[s_entry],
        frontiers=small_frontiers,
        solve_attempts=small_attempts,
    )
    assert small_cls[s_target].state == FunctionCoverageState.UNSAT_OPAQUE
    assert small_cls[s_target].reason == "frontier_branch_proved_unsat"

    # Also verify truncated normal unknown frontier prevents false ENV_BLOCKED proof on T
    env_ev = EnvBlockEvent(kind="jni", signature_or_path="getDeviceId", caller_offset=short_gate_off)
    cls_env, _ = classify_functions(
        smap,
        initial_hit_blocks=[entry_off],
        frontiers=frontiers,
        solve_attempts=attempts,
        env_blocks=[env_ev],
    )
    assert cls_env[target_off].state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert cls_env[target_off].reason == "reachability_truncated"


def test_n4_direct_classify_functions_consistent_when_all_frontiers_unsat_and_truncated() -> None:
    """Direct classify_functions() must match run_coverage_frontier_probe() even when all frontiers are unsat."""
    smap, entry_off, long_base, short_gate_off, target_off = _build_astra_n4_graph(chain_len=4_097)
    frontiers = extract_frontiers(smap, [entry_off])
    by_target = {f.target_function: f for f in frontiers}
    assert by_target[long_base].reachability_truncated is True
    assert by_target[short_gate_off].reachability_truncated is False

    both_unsat = [
        SymExecSolveAttempt(
            frontier_id=f.frontier_id,
            source_block=f.source_block,
            branch_offset=f.branch_offset,
            target_offset=f.target_offset,
            target_function=f.target_function,
            method="solve_path",
            solver_status="unsat",
            elapsed_ms=2.0,
        )
        for f in frontiers
    ]

    cls_direct, counts_direct = classify_functions(
        smap,
        initial_hit_blocks=[entry_off],
        frontiers=frontiers,
        solve_attempts=both_unsat,
    )
    cls_explicit, counts_explicit = classify_functions(
        smap,
        initial_hit_blocks=[entry_off],
        frontiers=frontiers,
        solve_attempts=both_unsat,
        reachability_truncated=True,
    )

    assert counts_direct == counts_explicit
    assert counts_direct[FunctionCoverageState.UNSAT_OPAQUE.value] == 0
    assert cls_direct[target_off].state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert cls_direct[target_off].reason == "reachability_truncated"
    assert cls_direct[target_off].state == cls_explicit[target_off].state
    assert cls_direct[target_off].reason == cls_explicit[target_off].reason

    # Confirm end-to-end probe agrees identically when both frontiers return UNSAT
    def fake_unidbg(_spec: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "status": "ok", "hit_block_offsets": [f"0x{entry_off:x}"], "env_blocks": []}

    def fake_symexec(_method: str, _payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        return {"ok": True, "verdict": "UNSAT"}

    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=fake_unidbg,
            base_spec={"arch": "arm64", "entry": f"0x{entry_off:x}"},
            static_map=smap,
            symexec_runner=fake_symexec,
            config=CoverageProbeConfig(max_frontier_solves=8, solve_timeout_ms=1000, total_budget_ms=10000),
        )
    )
    assert report.reachability_truncated is True
    assert report.summary_counts == counts_direct
    assert report.summary_counts[FunctionCoverageState.UNSAT_OPAQUE.value] == 0
    assert report.classifications[target_off].state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert report.classifications[target_off].reason == "reachability_truncated"


# ---------------------------------------------------------------------------
# 3. H2: unidbg_plugin_tools Future add_done_callback read-lock release
# ---------------------------------------------------------------------------


def test_h2_unidbg_resolve_image_base_cancel_holds_read_lock_until_jvm_read_finishes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancelling outer coroutine while JVM getImageBase() is blocked MUST NOT release read lock early."""
    import ghidra_mcp.server as server_mod

    executor = GhidraToolExecutor(max_workers=1, name="r3-h2-unidbg-test")
    locks = ProgramLocks()
    entered_jvm = threading.Event()
    release_jvm = threading.Event()
    jvm_finished = threading.Event()

    class _BlockingProgram:
        def getImageBase(self) -> Any:
            entered_jvm.set()
            assert release_jvm.wait(timeout=5.0), "test timed out waiting to release JVM read"
            jvm_finished.set()
            return SimpleNamespace(getOffset=lambda: 0x400000)

    class _BlockingWorkspace:
        runtime = object()

        def contains(self, program_id: str) -> bool:
            return program_id == "prog_h2_cancel"

        def source_of(self, _program_id: str) -> dict[str, Any]:
            return {}

        def get(self, _program_id: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: _BlockingProgram())

    monkeypatch.setattr(server_mod, "current_ghidra_executor", lambda: executor)

    async def _run() -> None:
        ws = _BlockingWorkspace()
        task = asyncio.create_task(_resolve_program_image_base_async(ws, "prog_h2_cancel", program_locks=locks))
        # Wait until the worker thread is actively blocked inside JVM getImageBase()
        assert await asyncio.to_thread(entered_jvm.wait, 5.0)
        assert locks.is_held("prog_h2_cancel") is True

        # Cancel the outer coroutine while the JVM read is still running
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Read lock MUST STILL BE HELD because the JVM thread has not exited yet!
        writer = asyncio.create_task(locks.acquire_async("prog_h2_cancel"))
        await asyncio.sleep(0.08)
        assert not writer.done(), "Write lock was acquired while JVM getImageBase() was still running!"
        assert locks.is_held("prog_h2_cancel") is True
        assert not jvm_finished.is_set()

        # Unblock the JVM read -> Future done callback releases the read lock -> writer acquires cleanly
        release_jvm.set()
        await asyncio.wait_for(writer, timeout=3.0)
        assert jvm_finished.is_set()
        locks.release("prog_h2_cancel")
        assert locks.is_held("prog_h2_cancel") is False

        # Bonus: cancelling while queued BEFORE the worker runs must still release via done callback (no leak)
        blocker_entered = threading.Event()
        blocker_release = threading.Event()

        def _hold_worker() -> None:
            blocker_entered.set()
            blocker_release.wait(timeout=5.0)

        hold_fut = executor.submit(_hold_worker)
        assert await asyncio.to_thread(blocker_entered.wait, 5.0)
        queued_task = asyncio.create_task(_resolve_program_image_base_async(ws, "prog_h2_queued", program_locks=locks))
        await asyncio.sleep(0.05)
        assert locks.is_held("prog_h2_queued") is True
        queued_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await queued_task
        # Queued Future was cancelled immediately -> done callback released lock with no leak!
        await asyncio.sleep(0.02)
        assert locks.is_held("prog_h2_queued") is False
        blocker_release.set()
        await asyncio.to_thread(hold_fut.result, 5.0)

    try:
        asyncio.run(_run())
    finally:
        executor.close()


# ---------------------------------------------------------------------------
# 4. H10: sidecar/wasm/requirements.txt pins away from buggy wasmtime 50/51
#         and sidecar/wasm/engine.py works around SharedMemory double-pointer FFI
# ---------------------------------------------------------------------------


def test_h10_wasm_requirements_pins_away_from_broken_wasmtime_51() -> None:
    req_path = _REPO_ROOT / "sidecar/wasm/requirements.txt"
    raw = req_path.read_text(encoding="utf-8")
    assert raw.endswith("\n") and not raw.endswith("\n\n"), "requirements.txt must not have a trailing blank line"
    req_lines = [
        ln.strip()
        for ln in raw.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(req_lines) == 1
    req = Requirement(req_lines[0])
    assert req.name.lower() == "wasmtime"
    assert Version("50.0.0") not in req.specifier
    assert Version("50.1.0") not in req.specifier
    assert Version("51.0.0") not in req.specifier
    assert Version("51.1.0") not in req.specifier
    assert Version("28.0.0") in req.specifier
    assert "50.0.0" in raw and "51.0.0" in raw


def test_h10_wasm_engine_works_around_double_pointer_shared_memory_ffi_bug() -> None:
    """Reproduce exact wasmtime-py 50/51 SharedMemory double-pointer ctypes FFI bug and verify engine.py handles it."""
    engine_mod = _load_module_from_path("r4_wasm_engine_sharedmem", _REPO_ROOT / "sidecar/wasm/engine.py")

    class _WasmtimeSharedMemoryT(ctypes.Structure):
        _fields_ = [("pages", ctypes.c_uint64)]

    _SharedMemPtr = ctypes.POINTER(_WasmtimeSharedMemoryT)
    _WASMTIME_EXTERN_SHAREDMEMORY = 4

    class _WasmtimeExternUnion(ctypes.Union):
        _fields_ = [("sharedmemory", _SharedMemPtr)]

    class _WasmtimeExternT(ctypes.Structure):
        _fields_ = [("kind", ctypes.c_uint8), ("of", _WasmtimeExternUnion)]

    def _ffi_sharedmemory_size(ptr_arg: Any) -> int:
        # Enforce strict single-pointer ctypes argument check just like wasmtime/_bindings.py
        if not isinstance(ptr_arg, _SharedMemPtr):
            raise ctypes.ArgumentError(f"expected {_SharedMemPtr}, got {type(ptr_arg)}")
        return int(ptr_arg.contents.pages)

    fake_ffi = SimpleNamespace(
        wasmtime_sharedmemory_t=_WasmtimeSharedMemoryT,
        wasmtime_extern_union=_WasmtimeExternUnion,
        wasmtime_extern_t=_WasmtimeExternT,
        WASMTIME_EXTERN_SHAREDMEMORY=_WASMTIME_EXTERN_SHAREDMEMORY,
        wasmtime_sharedmemory_size=_ffi_sharedmemory_size,
    )

    class _Buggy50And51SharedMemory:
        """Exact replica of upstream wasmtime 50.0.0/51.0.0 SharedMemory double-pointer bug."""

        def __init__(self, _engine: Any, _ty: Any) -> None:
            self._pages = 1
            self._struct = _WasmtimeSharedMemoryT(pages=1)
            self._ptr = ctypes.pointer(self._struct)
            self._buf = (ctypes.c_ubyte * (self._pages * 65_536))()

        def ptr(self) -> Any:
            return self._ptr

        def size(self) -> int:
            # Upstream bug: ctypes.byref(self.ptr()) passes LP_LP_... -> ArgumentError
            return fake_ffi.wasmtime_sharedmemory_size(ctypes.byref(self.ptr()))

        def _as_extern(self) -> Any:
            # Upstream bug: ctypes.pointer(self.ptr()) passes LP_LP_... -> TypeError
            union = fake_ffi.wasmtime_extern_union(sharedmemory=ctypes.pointer(self.ptr()))
            return fake_ffi.wasmtime_extern_t(fake_ffi.WASMTIME_EXTERN_SHAREDMEMORY, union)

        def data_len(self) -> int:
            return self._pages * 65_536

        def grow(self, delta: int) -> int:
            prev = self._pages
            new_pages = prev + delta
            new_buf = (ctypes.c_ubyte * (new_pages * 65_536))()
            ctypes.memmove(new_buf, self._buf, prev * 65_536)
            self._buf = new_buf
            self._pages = new_pages
            self._struct.pages = new_pages
            return prev

        def data_ptr(self) -> Any:
            return ctypes.cast(self._buf, ctypes.POINTER(ctypes.c_ubyte))

    # Sanity-check our replica genuinely reproduces BOTH upstream errors!
    probe = _Buggy50And51SharedMemory(None, None)
    with pytest.raises(ctypes.ArgumentError):
        probe.size()
    with pytest.raises(TypeError):
        probe._as_extern()

    class _FakeFuncType:
        def __init__(self, params: list[str], results: list[str]) -> None:
            self.params = params
            self.results = results

    class _FakeFunc:
        def __init__(self, fn: Any, params: list[str], results: list[str]) -> None:
            self._fn = fn
            self._type = _FakeFuncType(params, results)

        def type(self, _store: Any) -> _FakeFuncType:
            return self._type

        def __call__(self, store: Any, *args: Any) -> Any:
            return self._fn(store, *args)

    class _FakeStore:
        def __init__(self, _engine: Any) -> None:
            self._fuel = 0

        def set_fuel(self, fuel: int) -> None:
            self._fuel = fuel

        def get_fuel(self) -> int:
            return self._fuel

    class _FakeMemoryType:
        is_shared = True

    class _FakeImport:
        module = "env"
        name = "memory"
        type = _FakeMemoryType()

    class _FakeModule:
        def __init__(self, _engine: Any, _data: bytes) -> None:
            self.imports = [_FakeImport()]

    class _FakeInstance:
        def __init__(self, shared_mem: _Buggy50And51SharedMemory) -> None:
            def _write_tag(_store: Any, ptr: int) -> int:
                ctypes.memmove(ctypes.cast(shared_mem.data_ptr(), ctypes.c_void_p).value + ptr, b"\xde\xad\xbe\xef", 4)
                return 4

            self._exports = {"memory": shared_mem, "write_tag": _FakeFunc(_write_tag, ["i32"], ["i32"])}

        def exports(self, _store: Any) -> dict[str, Any]:
            return self._exports

    class _FakeLinker:
        def __init__(self, _engine: Any) -> None:
            self._defined: dict[tuple[str, str], Any] = {}

        def define(self, _store: Any, mod: str, name: str, item: Any) -> None:
            # Real wasmtime.Linker.define invokes item._as_extern()
            extern = item._as_extern()
            assert isinstance(extern, _WasmtimeExternT)
            assert extern.kind == _WASMTIME_EXTERN_SHAREDMEMORY
            assert ctypes.cast(extern.of.sharedmemory, ctypes.c_void_p).value == ctypes.cast(
                item.ptr(), ctypes.c_void_p
            ).value
            self._defined[(mod, name)] = item

        def instantiate(self, _store: Any, _module: Any) -> _FakeInstance:
            return _FakeInstance(self._defined[("env", "memory")])

    fake_wt = SimpleNamespace(
        _ffi=fake_ffi,
        Config=lambda: SimpleNamespace(consume_fuel=False),
        Engine=lambda cfg: ("engine", cfg),
        Module=_FakeModule,
        Store=_FakeStore,
        Linker=_FakeLinker,
        Memory=type("RegularMemory", (), {}),
        SharedMemory=_Buggy50And51SharedMemory,
        MemoryType=_FakeMemoryType,
        FuncType=_FakeFuncType,
        Func=_FakeFunc,
        GlobalType=type("GlobalType", (), {}),
        TableType=type("TableType", (), {}),
        Trap=type("FakeTrap", (Exception,), {}),
    )

    orig_wt = engine_mod.wasmtime
    try:
        engine_mod.wasmtime = fake_wt

        # 1. action_call succeeds despite buggy SharedMemory._as_extern()
        call_res = engine_mod.action_call(
            {
                "wasm_base64": MINIMAL_WASM_B64,
                "export": "write_tag",
                "memory_writes": [{"offset": 65_536 + 8, "hex": "aabbccdd"}],
                "args": [{"type": "out_buf", "size": 4}],
                "read_memory": [{"offset": 65_536 + 8, "size": 4}],
            }
        )
        assert call_res["ok"] is True, call_res
        assert call_res["ret"] == 4
        assert call_res["read_memory"][0]["hex"] == "aabbccdd"
        assert call_res["out_buffers"][0]["hex"] == "deadbeef"

        # 2. action_memory_dump succeeds despite buggy SharedMemory.size() (via single-pointer FFI)
        dump_res = engine_mod.action_memory_dump({"wasm_base64": MINIMAL_WASM_B64, "offset": 0, "size": 8})
        assert dump_res["ok"] is True, dump_res
        assert dump_res["memory_pages"] == 1
        assert dump_res["memory_bytes"] == 65_536
        assert dump_res["hex"] == "00" * 8

        # 3. action_memory_dump ALSO falls back to data_len() // WASM_PAGE_SIZE when FFI size fn is absent
        fake_ffi_no_size = SimpleNamespace(
            wasmtime_extern_union=_WasmtimeExternUnion,
            wasmtime_extern_t=_WasmtimeExternT,
            WASMTIME_EXTERN_SHAREDMEMORY=_WASMTIME_EXTERN_SHAREDMEMORY,
        )
        fake_wt._ffi = fake_ffi_no_size
        dump_fallback = engine_mod.action_memory_dump({"wasm_base64": MINIMAL_WASM_B64, "offset": 0, "size": 4})
        assert dump_fallback["ok"] is True, dump_fallback
        assert dump_fallback["memory_pages"] == 1
        assert dump_fallback["memory_bytes"] == 65_536
    finally:
        engine_mod.wasmtime = orig_wt


# ---------------------------------------------------------------------------
# 5. M13: Strict WHATWG §9.2.6 SSE parsing in ghidra_triage_mcp.ghidra_client
# ---------------------------------------------------------------------------


def test_m13_whatwg_sse_extension_field_first_and_no_eof_dispatch() -> None:
    # 1. Unknown extension field first MUST be detected as SSE (never misclassified as JSON)
    ext_first = (
        "x-custom: foo\r\n"
        'data: {"jsonrpc":"2.0","id":7,"result":{"structuredContent":{"result":"ok-ext"}}}\r\n'
        "\r\n"
    )
    assert _is_sse_stream(ext_first) is True
    parsed_ext = _parse_rpc_payload(ext_first, expected_id=7)
    assert parsed_ext["id"] == 7
    assert parsed_ext["result"]["structuredContent"]["result"] == "ok-ext"

    # Bare unknown extension field (no colon) followed by data line
    bare_ext_first = (
        "x-flag\n"
        'data: {"jsonrpc":"2.0","id":8,"result":{"structuredContent":{"result":"ok-bare"}}}\n'
        "\n"
    )
    assert _is_sse_stream(bare_ext_first) is True
    assert _parse_rpc_payload(bare_ext_first, expected_id=8)["id"] == 8

    # Extension-field-only SSE stream raises GhidraMCPClientError (not JSONDecodeError)
    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload("x-custom: only-extension\r\n\r\n", expected_id=7)

    # 2. WHATWG §9.2.6: Unterminated trailing event at EOF MUST NOT be dispatched
    assert _parse_sse_events('data: {"a":1}') == []
    assert _parse_sse_events('data: {"a":1}\n') == []
    assert _parse_sse_events('data: {"a":1}\r\n') == []
    assert _parse_sse_events('data: {"a":1}\r') == []
    assert _parse_sse_events('data: {"a":1}\n\ndata: {"b":2}\n') == [("message", '{"a":1}')]
    assert _parse_sse_events('data: {"a":1}\r\n\r\ndata: {"b":2}') == [("message", '{"a":1}')]
    assert _parse_sse_events('data: {"a":1}\r\r') == [("message", '{"a":1}')]

    unterminated_rpc = 'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n'
    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload(unterminated_rpc, expected_id=7)

    unterminated_no_nl = 'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}'
    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload(unterminated_no_nl, expected_id=7)

    # Terminated with blank line DOES dispatch
    terminated_rpc = 'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'
    assert _parse_rpc_payload(terminated_rpc, expected_id=7)["result"] == {"ok": True}

    # 3. WHATWG §9.2.6: Valid empty-string `data:` event MUST be dispatched by _parse_sse_events
    #    while _parse_rpc_payload skips empty/whitespace event payloads cleanly.
    assert _parse_sse_events("data:\n\n") == [("message", "")]
    assert _parse_sse_events("data: \n\n") == [("message", "")]
    assert _parse_sse_events("data\n\n") == [("message", "")]
    assert _parse_sse_events("data:\r\n\r\n") == [("message", "")]
    assert _parse_sse_events("data:\r\r") == [("message", "")]
    assert _parse_sse_events("event: empty\ndata:\n\n") == [("empty", "")]
    assert _parse_sse_events("data:\ndata:\n\n") == [("message", "\n")]
    assert _parse_sse_events("event: only-type\n\n") == []
    assert _parse_sse_events(": comment\n\n") == []
    assert _parse_sse_events("data:\n") == []  # Unterminated at EOF still discarded

    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload("data:\n\n", expected_id=7)
    empty_then_valid = 'data:\n\ndata:\ndata:\n\ndata: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'
    assert _parse_rpc_payload(empty_then_valid, expected_id=7)["result"] == {"ok": True}

    # Regular JSON & non-object JSON remain unaffected
    assert _is_sse_stream('{"jsonrpc":"2.0","id":1,"result":{}}') is False
    assert _parse_rpc_payload('{"jsonrpc":"2.0","id":1,"result":{"v":1}}', expected_id=1)["result"] == {"v": 1}
    with pytest.raises(GhidraMCPClientError, match="非对象 JSON-RPC 响应"):
        _parse_rpc_payload("[1, 2, 3]", expected_id=1)


def test_m13_ghidra_client_content_type_sse_extension_field_and_eof_rejection() -> None:
    async def _run() -> None:
        # Part A: Content-Type: text/event-stream with unknown extension field first succeeds end-to-end
        def ext_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body["method"] == "initialize":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream; charset=utf-8", "Mcp-Session-Id": "sid-m13"},
                    text=(
                        "x-trace-id: init-1\r\n"
                        f'data: {{"jsonrpc":"2.0","id":{body["id"]},"result":{{"capabilities":{{}}}}}}\r\n\r\n'
                    ),
                )
            if body["method"] == "notifications/initialized":
                return httpx.Response(202, text="")
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream; charset=utf-8"},
                text=(
                    "x-custom: preamble\r\n"
                    ": keepalive\r\n"
                    f'data: {{"jsonrpc":"2.0","id":{body["id"]},"result":{{"structuredContent":{{"result":["ok_m13"]}}}}}}\r\n\r\n'
                    'data: {"jsonrpc":"2.0","id":999,"result":{"truncated":true}}\r\n'
                ),
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(ext_handler)) as http:
            client = GhidraMCPClient(base_url="http://ghidra.local/mcp", auth_token="tok", http_client=http)
            out = await client.call_tool("search", {"program_id": "p1"})
        assert out == ["ok_m13"]

        # Part B: Content-Type: text/event-stream with ONLY an unterminated event at EOF MUST fail
        def eof_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body["method"] == "initialize":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json", "Mcp-Session-Id": "sid-eof"},
                    json={"jsonrpc": "2.0", "id": body["id"], "result": {"capabilities": {}}},
                )
            if body["method"] == "notifications/initialized":
                return httpx.Response(202, text="")
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text=f'data: {{"jsonrpc":"2.0","id":{body["id"]},"result":{{"structuredContent":{{"result":"unterminated"}}}}}}\n',
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(eof_handler)) as http:
            client = GhidraMCPClient(base_url="http://ghidra.local/mcp", auth_token="tok", http_client=http)
            with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
                await client.call_tool("search", {"program_id": "p1"})

    asyncio.run(_run())
