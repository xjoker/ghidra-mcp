"""Tests for opt61 in-memory PluginActivityTracker and 5-plugin instrumentation."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from ghidra_mcp.audit_log import audit_call_context, audit_http_context
from ghidra_mcp.dotnet_plugin import (
    DotNetBusyError,
    DotNetError,
    DotNetNotFoundError,
    DotNetPlugin,
    DotNetPluginConfig,
)
from ghidra_mcp.jadx_plugin import JadxInstanceError, JadxPlugin, JadxPluginConfig
from ghidra_mcp.plugin_activity import (
    PluginActivityTracker,
    compact_basename,
    get_plugin_activity_tracker,
    reset_plugin_activity_tracker,
)
from ghidra_mcp.symexec_plugin import (
    SymExecPlugin,
    SymExecPluginConfig,
    SymExecWorkerError,
)
from ghidra_mcp.triage_plugin import (
    DecisionAPIError,
    DecisionClient,
    TriagePlugin,
    TriagePluginConfig,
    make_noul_question,
)
from ghidra_mcp.unidbg_plugin import (
    UnidbgPlugin,
    UnidbgPluginConfig,
    UnidbgWorkerError,
)

from test_unidbg_plugin import MockUdsWorkerServer, uds_dir  # noqa: F401


@pytest.fixture(autouse=True)
def _clean_activity_tracker() -> Any:
    reset_plugin_activity_tracker()
    yield
    reset_plugin_activity_tracker()


# ---------------------------------------------------------------------------
# 1. PluginActivityTracker unit & concurrency tests
# ---------------------------------------------------------------------------


def test_tracker_lifecycle_active_to_recent_and_context_autofill() -> None:
    tracker = PluginActivityTracker(max_recent=10)
    with audit_http_context(client_name="claude-desktop", mcp_session_id="sess-1"):
        with audit_call_context(tool="unidbg_emulate"):
            t1 = tracker.start("unidbg", "trace", target="/files/abc/libfoo.so@0x1000")
            t2 = tracker.start("symexec", "simplify_mba", target="x ^ y", client_name="explicit-ui")

    assert len(t1) == 12
    assert len(t2) == 12
    assert t1 != t2

    tracker.update_worker(t1, "w2")
    tracker.update_target(t1, "libfoo.so@0x1000")
    # Updating unknown task_id is a safe no-op
    tracker.update_worker("nonexistent", "w9")
    tracker.update_target("nonexistent", "ignored")

    snap = tracker.snapshot()
    assert snap["active_count"] == 2
    assert snap["recent_count"] == 0
    # Newest first
    assert [row["task_id"] for row in snap["active"]] == [t2, t1]
    assert snap["active"][0]["client_name"] == "explicit-ui"
    assert snap["active"][1]["client_name"] == "claude-desktop"
    assert snap["active"][1]["worker"] == "w2"
    assert snap["active"][1]["target"] == "libfoo.so@0x1000"
    assert snap["active"][1]["started_at"].endswith("Z")
    assert snap["active"][1]["elapsed_ms"] >= 0.0

    tracker.finish(t1, status="ok", summary="ret=0x1 · 42 insns")
    # Second finish on same task_id is idempotent no-op
    tracker.finish(t1, status="error", error="duplicate")
    tracker.finish(t2, status="error", error="solver\nfailed\tbadly")

    snap2 = tracker.snapshot()
    assert snap2["active_count"] == 0
    assert snap2["recent_count"] == 2
    # Newest finished first
    assert [row["task_id"] for row in snap2["recent"]] == [t2, t1]
    assert snap2["recent"][0]["status"] == "error"
    assert snap2["recent"][0]["error"] == "solver failed badly"
    assert snap2["recent"][0]["finished_at"].endswith("Z")
    assert snap2["recent"][0]["duration_ms"] >= 0.0
    assert snap2["recent"][1]["status"] == "ok"
    assert snap2["recent"][1]["summary"] == "ret=0x1 · 42 insns"


def test_tracker_caps_truncation_and_snapshot_limit() -> None:
    tracker = PluginActivityTracker(max_recent=3, max_active=4)
    ids = [tracker.start("unidbg", f"act-{i}", target="x" * 240) for i in range(6)]
    snap = tracker.snapshot()
    # Active capped at 4, oldest 2 evicted gracefully
    assert snap["active_count"] == 4
    assert {row["task_id"] for row in snap["active"]} == set(ids[2:])
    assert all(len(row["target"]) <= 160 for row in snap["active"])
    assert all(row["target"].endswith("...") for row in snap["active"])

    long_summary = "line1\nline2\t" + ("a" * 250)
    long_error = "err\r\n" + ("e" * 250)
    for tid in ids[2:]:
        tracker.finish(tid, status="error", summary=long_summary, error=long_error)

    snap_all = tracker.snapshot(limit_recent=50)
    assert snap_all["active_count"] == 0
    assert snap_all["recent_count"] == 3
    for row in snap_all["recent"]:
        assert len(row["summary"]) <= 160
        assert len(row["error"]) <= 160
        assert "\n" not in row["summary"]
        assert "\n" not in row["error"]

    snap_limited = tracker.snapshot(limit_recent=2)
    assert snap_limited["recent_count"] == 2
    assert len(snap_limited["recent"]) == 2


def test_tracker_context_manager_normal_exception_and_cancelled() -> None:
    tracker = PluginActivityTracker()
    with tracker.track("triage", "module_clustering", target="prog-1", worker="gemini-decision-1") as h:
        assert tracker.snapshot()["active_count"] == 1
        h.update_target("prog-1 (20 items)")
        h.set_outcome(status="ok", summary="20 items · 1 chunks")

    with pytest.raises(RuntimeError, match="boom"):
        with tracker.track("symexec", "flip_branch", target="0x401000") as h:
            h.update_worker("worker-1")
            raise RuntimeError("boom")

    with pytest.raises(asyncio.CancelledError):
        with tracker.track("jadx", "search", target="MainActivity", worker="delamain-1"):
            raise asyncio.CancelledError()

    snap = tracker.snapshot()
    assert snap["active_count"] == 0
    assert snap["recent_count"] == 3
    assert snap["recent"][0]["status"] == "cancelled"
    assert snap["recent"][0]["plugin"] == "jadx"
    assert snap["recent"][1]["status"] == "error"
    assert snap["recent"][1]["worker"] == "worker-1"
    assert "RuntimeError: boom" in snap["recent"][1]["error"]
    assert snap["recent"][2]["status"] == "ok"
    assert snap["recent"][2]["target"] == "prog-1 (20 items)"
    assert snap["recent"][2]["summary"] == "20 items · 1 chunks"


def test_tracker_singleton_and_reset() -> None:
    t1 = get_plugin_activity_tracker()
    t1.start("unidbg", "call", target="liba.so")
    assert get_plugin_activity_tracker() is t1
    assert t1.snapshot()["active_count"] == 1

    reset_plugin_activity_tracker()
    t2 = get_plugin_activity_tracker()
    assert t2.snapshot()["active_count"] == 0
    assert t1.snapshot()["active_count"] == 0


def test_tracker_thread_safety_under_concurrent_load() -> None:
    tracker = PluginActivityTracker(max_recent=60)
    errors: list[BaseException] = []

    def _worker(tid: int) -> None:
        try:
            for i in range(40):
                task_id = tracker.start(
                    "unidbg",
                    "call",
                    target=f"lib{tid}.so@0x{i:x}",
                    client_name=f"client-{tid}",
                )
                tracker.update_worker(task_id, f"w{(tid % 4) + 1}")
                if i % 5 == 0:
                    snap = tracker.snapshot(limit_recent=20)
                    assert snap["active_count"] == len(snap["active"])
                    assert snap["recent_count"] == len(snap["recent"])
                tracker.finish(
                    task_id,
                    status="ok" if i % 7 else "jni_fault",
                    summary=f"{i} insns",
                    error="" if i % 7 else "fault",
                )
        except BaseException as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(_worker, idx) for idx in range(12)]
        for f in futs:
            f.result()

    assert not errors
    final_snap = tracker.snapshot(limit_recent=100)
    assert final_snap["active_count"] == 0
    assert final_snap["recent_count"] == 60


def test_compact_basename_helper() -> None:
    assert compact_basename("/files/abc/data/libfoo.so") == "libfoo.so"
    assert compact_basename(r"C:\Users\dev\MyApp.dll") == "MyApp.dll"
    assert compact_basename("") == ""
    assert compact_basename(None) == ""


# ---------------------------------------------------------------------------
# 2. UnidbgPlugin instrumentation
# ---------------------------------------------------------------------------


def test_unidbg_plugin_tracks_live_active_ok_fault_and_exception(uds_dir: Path) -> None:  # noqa: F811
    seen_active: list[dict[str, Any]] = []

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert isinstance(body, dict)
        action = body.get("action")
        if action == "call" and body.get("entry") == "0x1000":
            # Observe live active task while worker handles request
            seen_active.extend(get_plugin_activity_tracker().snapshot()["active"])
            return 200, {
                "ok": True,
                "status": "ok",
                "result": {"hex": "0x2a"},
                "insns": 128,
            }
        if action == "batch_oracle":
            return 200, {"ok": True, "status": "ok", "rows": [{"out": 1}, {"out": 2}]}
        if action == "unpack":
            return 200, {"ok": True, "status": "ok", "registered_natives": [{"name": "a"}]}
        if action == "snippet":
            return 200, {"ok": False, "status": "jni_fault", "error": "NullPointerException"}
        return 500, {"error": "worker_boom"}

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(
                    enabled=True,
                    socket_dir=uds_dir,
                    timeout_seconds=5.0,
                    queue_wait_seconds=1.0,
                )
            )
            with audit_http_context(client_name="opencode"):
                res_call = await plugin.execute_job(
                    {"action": "call", "target": "/files/123/libsign.so", "entry": "0x1000"}
                )
                assert res_call["ok"] is True

                res_batch = await plugin.execute_job(
                    {"action": "batch_oracle", "so_path": "/files/123/libsign.so"}
                )
                assert res_batch["ok"] is True

                res_unpack = await plugin.execute_job(
                    {"action": "unpack", "binary_path": "/files/123/libguard.so"}
                )
                assert res_unpack["ok"] is True

                res_snip = await plugin.execute_job({"action": "snippet", "arch": "arm64"})
                assert res_snip["ok"] is False

                with pytest.raises(UnidbgWorkerError):
                    await plugin.execute_job(
                        {"action": "trace", "target": "/files/123/libcrash.so", "entry": "bad"}
                    )
        finally:
            await worker.stop()

    asyncio.run(_run())

    # Active snapshot captured while in-flight
    assert len(seen_active) == 1
    assert seen_active[0]["plugin"] == "unidbg"
    assert seen_active[0]["worker"] == "w1"
    assert seen_active[0]["action"] == "call"
    assert seen_active[0]["target"] == "libsign.so@0x1000"
    assert seen_active[0]["client_name"] == "opencode"

    snap = get_plugin_activity_tracker().snapshot()
    assert snap["active_count"] == 0
    assert snap["recent_count"] == 5
    by_action = {row["action"]: row for row in snap["recent"]}
    assert by_action["call"]["status"] == "ok"
    assert "ret=0x2a" in by_action["call"]["summary"]
    assert "128 insns" in by_action["call"]["summary"]
    assert by_action["batch_oracle"]["summary"] == "2 rows"
    assert by_action["unpack"]["summary"] == "1 natives"
    assert by_action["unpack"]["target"] == "libguard.so"
    assert by_action["snippet"]["status"] == "jni_fault"
    assert by_action["snippet"]["target"] == "arm64"
    assert "NullPointerException" in by_action["snippet"]["error"]
    assert by_action["trace"]["status"] == "error"
    assert "UnidbgWorkerError" in by_action["trace"]["error"]


# ---------------------------------------------------------------------------
# 3. SymExecPlugin instrumentation
# ---------------------------------------------------------------------------


def test_symexec_plugin_tracks_jobs_client_name_and_exceptions(tmp_path: Path) -> None:
    sock = tmp_path / "worker-1.sock"
    sock.write_text("", encoding="utf-8")
    seen_active: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        body = json.loads(request.content.decode("utf-8"))
        action = body.get("action")
        if action == "simplify_mba":
            seen_active.extend(get_plugin_activity_tracker().snapshot()["active"])
            return httpx.Response(200, json={"ok": True, "simplified": "x + y"})
        if action == "flip_branch":
            return httpx.Response(200, json={"ok": True, "sat": True, "solutions": [{"r0": 1}]})
        if action == "solve_indirect":
            return httpx.Response(
                200, json={"ok": True, "resolved_targets": ["0x401010", "0x401020"]}
            )
        if action == "prove_opaque":
            return httpx.Response(200, json={"ok": True, "sat": False, "is_opaque": True})
        return httpx.Response(500, json={"error": "z3_crash"})

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, workers=(str(sock),), timeout_seconds=5.0),
        transport_factory=lambda _slot: httpx.MockTransport(_handler),
    )

    async def _run() -> None:
        try:
            with audit_http_context(client_name="cursor-ide"):
                r1 = await plugin.run_job("simplify_mba", {"expression": "(x ^ y) + 2*(x & y)"})
                assert r1["ok"] is True
                r2 = await plugin.run_job("flip_branch", {"arch": "arm64", "branch_address": "0x401200"})
                assert r2["ok"] is True
                r3 = await plugin.run_job("solve_indirect", {"address": "0x402000"})
                assert r3["ok"] is True
                r4 = await plugin.run_job("prove_opaque", {"address": "0x403000"})
                assert r4["ok"] is True
                with pytest.raises(SymExecWorkerError):
                    await plugin.run_job("solve_path", {"address": "0x404000"})
        finally:
            await plugin.aclose()

    asyncio.run(_run())

    assert len(seen_active) == 1
    assert seen_active[0]["plugin"] == "symexec"
    assert seen_active[0]["worker"] == "worker-1"
    assert seen_active[0]["action"] == "simplify_mba"
    assert seen_active[0]["client_name"] == "cursor-ide"

    snap = get_plugin_activity_tracker().snapshot()
    assert snap["active_count"] == 0
    assert snap["recent_count"] == 5
    by_action = {row["action"]: row for row in snap["recent"]}
    assert by_action["simplify_mba"]["status"] == "ok"
    assert "simplified" in by_action["simplify_mba"]["summary"]
    assert by_action["simplify_mba"]["client_name"] == "cursor-ide"
    assert "SAT" in by_action["flip_branch"]["summary"]
    assert "1 solutions" in by_action["flip_branch"]["summary"]
    assert by_action["flip_branch"]["target"] == "arm64@0x401200"
    assert by_action["solve_indirect"]["summary"] == "2 targets"
    assert "UNSAT" in by_action["prove_opaque"]["summary"]
    assert "opaque" in by_action["prove_opaque"]["summary"]
    assert by_action["solve_path"]["status"] == "error"
    assert "SymExecWorkerError" in by_action["solve_path"]["error"]


# ---------------------------------------------------------------------------
# 4. JadxPlugin instrumentation
# ---------------------------------------------------------------------------


def test_jadx_plugin_tracks_requests_load_and_errors_without_health_noise() -> None:
    apk_sha = "a" * 64
    seen_active: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/health":
            return httpx.Response(200, json={"status": "ok", "apk_loaded": True, "load_state": "loaded"})
        if path == "/index-stats":
            return httpx.Response(200, json={"classes": 120})
        if path == "/load-file":
            return httpx.Response(
                200,
                json={"ok": True, "ready": True, "package_name": "com.example.demo"},
            )
        if path == "/search":
            seen_active.extend(get_plugin_activity_tracker().snapshot()["active"])
            return httpx.Response(200, json={"ok": True, "matches": [{"cls": "A"}, {"cls": "B"}]})
        if path == "/native-surface":
            return httpx.Response(200, json={"ok": True, "native_methods": [{"name": "sign"}]})
        if path == "/class-source":
            return httpx.Response(500, json={"error": "jadx_oom"})
        return httpx.Response(200, json={"ok": True})

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8080",), timeout_seconds=5.0),
        transport_factory=lambda _slot: httpx.MockTransport(_handler),
        transient_503_delays=(),
    )

    async def _run() -> None:
        try:
            # health_check must NOT emit activity tasks
            await plugin.health_check()
            assert get_plugin_activity_tracker().snapshot()["recent_count"] == 0

            with audit_http_context(client_name="claude-code"):
                load_res = await plugin.load_file("/files/f1/data/demo.apk", sha256=apk_sha)
                assert load_res["ok"] is True

                search_res = await plugin.request(
                    "GET",
                    "/search",
                    params={"query": "encrypt"},
                    sha256=apk_sha,
                )
                assert search_res["ok"] is True

                nat_res = await plugin.request("GET", "/native-surface", sha256=apk_sha)
                assert nat_res["ok"] is True

                with pytest.raises(JadxInstanceError):
                    await plugin.request(
                        "GET",
                        "/class-source",
                        params={"class_name": "com.example.Sign"},
                        sha256=apk_sha,
                    )
        finally:
            await plugin.aclose()

    asyncio.run(_run())

    assert len(seen_active) == 1
    assert seen_active[0]["plugin"] == "jadx"
    assert seen_active[0]["worker"] == "delamain-1"
    assert seen_active[0]["action"] == "search"
    assert seen_active[0]["target"] == "encrypt"
    assert seen_active[0]["client_name"] == "claude-code"

    snap = get_plugin_activity_tracker().snapshot()
    assert snap["active_count"] == 0
    assert snap["recent_count"] == 4
    by_action = {row["action"]: row for row in snap["recent"]}
    assert by_action["load-file"]["target"] == "demo.apk"
    assert by_action["load-file"]["summary"] == "com.example.demo"
    assert by_action["search"]["summary"] == "2 matches"
    assert by_action["native-surface"]["target"] == "com.example.demo"
    assert by_action["native-surface"]["summary"] == "1 native_methods"
    assert by_action["class-source"]["status"] == "error"
    assert by_action["class-source"]["target"] == "com.example.Sign"
    assert "JadxInstanceError" in by_action["class-source"]["error"]


# ---------------------------------------------------------------------------
# 5. DotNetPlugin instrumentation & loaded_assembly_names
# ---------------------------------------------------------------------------


def test_dotnet_plugin_tracks_calls_errors_and_reports_loaded_assembly_names() -> None:
    asm_sha = sha256(b"dotnet-sample").hexdigest()
    seen_active: list[dict[str, Any]] = []
    state: dict[str, Any] = {"busy": False, "offline": False, "health_names": None, "loaded_count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if state["offline"]:
            raise httpx.ConnectError("down", request=request)
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        if path == "/health":
            payload: dict[str, Any] = {
                "status": "ok",
                "readonly": True,
                "loaded_assemblies": state["loaded_count"],
                "heap_mb": 12.4,
                "max_heap_mb": 512,
            }
            if state["health_names"] is not None:
                payload["loaded_assembly_names"] = state["health_names"]
            return httpx.Response(200, json=payload)
        if state["busy"]:
            return httpx.Response(503, json={"ok": False, "status": "busy", "error": "memory_pressure"})
        if path == "/api/v1/assemblies/load":
            state["loaded_count"] = 1
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "id": asm_sha,
                    "sha256": asm_sha,
                    "name": "GameAssembly.dll",
                    "type_count": 12,
                    "method_count": 48,
                },
            )
        if path.endswith("/decompile"):
            seen_active.extend(get_plugin_activity_tracker().snapshot()["active"])
            return httpx.Response(
                200,
                json={"ok": True, "code": "public void Run() {}", "language": body.get("language", "csharp")},
            )
        if path.endswith("/search"):
            return httpx.Response(200, json={"ok": True, "items": ["Decrypt", "Sign"]})
        if path.endswith("/pinvoke"):
            return httpx.Response(200, json={"ok": True, "imports": [{"dll": "native.dll"}], "exports": []})
        if path.endswith("/xrefs"):
            return httpx.Response(404, json={"ok": False, "error": "member missing"})
        return httpx.Response(200, json={"ok": True})

    plugin = DotNetPlugin(
        DotNetPluginConfig(
            enabled=True,
            urls=("http://dotnet-a:5000",),
            token="secret-token",
        ),
        transport=httpx.MockTransport(_handler),
    )
    try:
        # health_check must NOT emit activity tasks
        plugin.health_check()
        assert get_plugin_activity_tracker().snapshot()["recent_count"] == 0
        assert plugin.status_summary()["loaded_assembly_names"] == []

        with audit_http_context(client_name="windsurf"):
            load_res = plugin.load("/files/1/data/GameAssembly.dll", asm_sha)
            assert load_res["ok"] is True
            assert plugin.status_summary()["loaded_assembly_names"] == ["GameAssembly.dll"]

            dec_res = plugin.analyze(
                "decompile",
                asm_sha,
                {"member_id": "M:Game.Crypto.Run", "language": "csharp"},
            )
            assert dec_res["ok"] is True

            search_res = plugin.analyze("search", asm_sha, {"query": "Decrypt"})
            assert search_res["ok"] is True

            pinvoke_res = plugin.analyze("pinvoke", asm_sha, {})
            assert pinvoke_res["ok"] is True

            with pytest.raises(DotNetNotFoundError):
                plugin.analyze("xrefs", asm_sha, {"method_name": "Missing"})

        # Health-reported loaded_assembly_names override/enrich summary
        state["health_names"] = ["GameAssembly.dll", "UnityEngine.CoreModule.dll"]
        summary_health = plugin.health_check()
        assert summary_health["loaded_assembly_names"] == [
            "GameAssembly.dll",
            "UnityEngine.CoreModule.dll",
        ]

        # Busy error records status='busy'
        state["busy"] = True
        with pytest.raises(DotNetBusyError):
            plugin.analyze("triage", asm_sha, {})
        state["busy"] = False

        # Offline clears loaded_assembly_names and records error
        state["offline"] = True
        with pytest.raises(DotNetError):
            plugin.analyze("triage", asm_sha, {})
        assert plugin.status_summary()["loaded_assembly_names"] == []
    finally:
        plugin.close()

    assert len(seen_active) == 1
    assert seen_active[0]["plugin"] == "dotnet"
    assert seen_active[0]["worker"] == "dotnet-1"
    assert seen_active[0]["action"] == "decompile"
    assert "GameAssembly.dll" in seen_active[0]["target"]
    assert "M:Game.Crypto.Run" in seen_active[0]["target"]
    assert seen_active[0]["client_name"] == "windsurf"

    snap = get_plugin_activity_tracker().snapshot()
    assert snap["active_count"] == 0
    assert snap["recent_count"] == 7
    assert snap["recent"][0]["status"] == "error"
    assert snap["recent"][1]["status"] == "busy"
    by_action = {row["action"]: row for row in snap["recent"] if row["action"] != "triage"}
    assert by_action["load"]["summary"] == "GameAssembly.dll · 12 types · 48 methods"
    assert "csharp" in by_action["decompile"]["summary"]
    assert "chars" in by_action["decompile"]["summary"]
    assert by_action["search"]["summary"] == "2 items"
    assert by_action["pinvoke"]["summary"] == "1 imports · 0 exports"
    assert by_action["xrefs"]["status"] == "not_found"


# ---------------------------------------------------------------------------
# 6. TriagePlugin & DecisionClient instrumentation
# ---------------------------------------------------------------------------


def test_triage_plugin_and_decision_client_tracking_no_duplicates_and_error_cleanup() -> None:
    seen_active: list[dict[str, Any]] = []
    fail_mode = {"fail": False}

    def _handler(request: httpx.Request) -> httpx.Response:
        if fail_mode["fail"]:
            return httpx.Response(500, json={"error": "upstream_error"})
        body = json.loads(request.content.decode("utf-8"))
        qs = body.get("questions", {})
        if any(k.startswith("q_live") for k in qs):
            seen_active.extend(get_plugin_activity_tracker().snapshot()["active"])
        answers: dict[str, dict[str, Any]] = {}
        for qk, qspec in qs.items():
            qtype = qspec.get("type")
            if qtype == "choice":
                first_choice = next(iter(qspec["criteria"]))
                answers[qk] = {"choice": first_choice, "confidence": 0.9}
            elif qtype == "score":
                answers[qk] = {"score": 3, "confidence": 0.85}
            else:
                answers[qk] = {"noul": 0.85, "confidence": 0.9}
        return httpx.Response(
            200,
            json={
                "answers": answers,
                "usage": {"total_input_tokens": 120, "total_output_tokens": 0},
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(_handler))
    client = DecisionClient(
        api_key="fake-key",
        model="gemini-decision-test",
        http_client=http_client,
    )
    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="fake-key", model="gemini-decision-test"),
        client=client,
    )

    try:
        # 1. Direct DecisionClient.evaluate call
        with audit_http_context(client_name="direct-caller"):
            direct = client.evaluate("ctx", {"q_live_1": make_noul_question("Is crypto?")})
        assert len(direct.answers) == 1

        # 2. TriagePlugin.evaluate_batch with preset (should emit ONLY 1 task, not duplicate from client.evaluate)
        preset_res = plugin.evaluate_batch(
            items=[
                {"entry_point": "0x1000", "name": "aes_encrypt"},
                {"entry_point": "0x2000", "name": "http_post"},
            ],
            preset="module_clustering",
            program_id="prog-demo",
        )
        assert preset_res["evaluated"] == 2

        # 3. TriagePlugin.behavior_matrix
        bm_res = plugin.behavior_matrix(
            program_id="prog-demo",
            evidence="ptrace PT_DENY_ATTACH AES encrypt",
            sources=["strings"],
            skipped=[],
        )
        assert bm_res["rules_evaluated"] > 0

        # 4. TriagePlugin.filter_findings
        ff_res = plugin.filter_findings(
            program_id="prog-demo",
            findings=[{"category": "secrets", "detail": "key"}],
        )
        assert ff_res["evaluated"] == 1

        # 5. TriagePlugin.evaluate_fast success & handled failure
        fast_ok = plugin.evaluate_fast("snippet", {"k1": make_noul_question("Risk?")})
        assert fast_ok is not None

        fail_mode["fail"] = True
        fast_err = plugin.evaluate_fast("snippet", {"k1": make_noul_question("Risk?")})
        assert fast_err is None

        # 6. Unhandled DecisionAPIError in evaluate_batch
        with pytest.raises(DecisionAPIError):
            plugin.evaluate_batch(
                shared_context="some code",
                questions={"q1": "Is this packed?"},
                program_id="prog-err",
            )
    finally:
        plugin.close()
        http_client.close()

    assert len(seen_active) == 1
    assert seen_active[0]["plugin"] == "triage"
    assert seen_active[0]["worker"] == "gemini-decision-test"
    assert seen_active[0]["action"] == "decisions_evaluate"
    assert seen_active[0]["client_name"] == "direct-caller"

    snap = get_plugin_activity_tracker().snapshot()
    assert snap["active_count"] == 0
    # Exactly 7 tasks (zero double-counting from inner client.evaluate calls!)
    assert snap["recent_count"] == 7
    actions_newest_first = [row["action"] for row in snap["recent"]]
    assert actions_newest_first == [
        "decisions_evaluate",  # #6 failed evaluate_batch(questions=...)
        "evaluate_fast",       # #5b failed evaluate_fast
        "evaluate_fast",       # #5a ok evaluate_fast
        "filter_findings",     # #4
        "behavior_matrix",     # #3
        "module_clustering",   # #2
        "decisions_evaluate",  # #1 direct client.evaluate
    ]
    assert snap["recent"][0]["status"] == "error"
    assert snap["recent"][0]["target"] == "prog-err"
    assert "DecisionAPIError" in snap["recent"][0]["error"]
    assert snap["recent"][1]["status"] == "error"
    assert snap["recent"][2]["status"] == "ok"
    assert "kept" in snap["recent"][3]["summary"]
    assert "triggered" in snap["recent"][4]["summary"]
    assert snap["recent"][5]["target"] == "prog-demo"
    assert "2 items" in snap["recent"][5]["summary"]
    assert snap["recent"][6]["summary"] == "1 answers · 120 in_tok"
    assert all(row["worker"] == "gemini-decision-test" for row in snap["recent"])
