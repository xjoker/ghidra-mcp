"""Hostile isolation tests for Design 1: Isolated Killable Sandbox Worker Process (S6-full + S8)."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from ghidra_mcp import code_sandbox, sandbox_worker
from ghidra_mcp.audit_log import _AUDIT_CALL_CTX
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    SandboxTimeoutError,
    current_sandbox_cancel_event,
    current_sandbox_deadline,
    execute_sandbox_script,
    is_sandbox_cancelled,
)
from ghidra_mcp.runtime import WorkspaceError
from ghidra_mcp.tools._address import ToolInputError

_PID32 = "a1b2c3d4e5f60718293a4b5c6d7e8f90"


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# ---------------------------------------------------------------------------
# 1. Cold worker startup: stdlib-only & env secret stripping
# ---------------------------------------------------------------------------


def test_worker_env_strips_host_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHIDRA_MCP_AUTH_TOKEN", "top-secret-auth-token-12345")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-xyz")
    env = sandbox_worker._sanitized_worker_env()
    assert "GHIDRA_MCP_AUTH_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "PYTHONPATH" in env


def test_cold_worker_does_not_import_telemetry_stacks() -> None:
    """Importing code_sandbox + sandbox_worker in a fresh child must not load OTel/Prometheus."""
    env = sandbox_worker._sanitized_worker_env()
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, ghidra_mcp.sandbox_worker, ghidra_mcp.code_sandbox; "
                "bad = [m for m in sys.modules if m.startswith(('opentelemetry', 'prometheus_client', 'ghidra_mcp.observability', 'ghidra_mcp.audit_log'))]; "
                "assert not bad, bad; print('OK')"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "OK"


# ---------------------------------------------------------------------------
# 2. S6: Memory bomb enforcement & worker isolation (macOS + Linux)
# ---------------------------------------------------------------------------


def test_s6_memory_bomb_is_terminated_and_pool_recovers() -> None:
    """A script that allocates > max_memory_bytes is aborted/killed and never harms the parent."""
    # Allocate ~64 MiB across 80 bytearrays of 800 KiB each (each under 1 MiB single-bytes cap),
    # while capping worker memory delta at 16 MiB.
    bomb_script = """
chunks = []
for i in range(120):
    chunks.append(bytes(700000))
result = len(chunks)
"""
    with pytest.raises(SandboxError, match="memory"):
        execute_sandbox_script(
            bomb_script,
            ghidra_api={},
            limits=SandboxLimits(
                max_steps=50_000,
                timeout_seconds=10.0,
                max_memory_bytes=16 * 1024 * 1024,
            ),
        )

    # Subsequent execution must spawn a clean worker and succeed immediately.
    out = execute_sandbox_script("result = 21 * 2", ghidra_api={})
    assert out["ok"] is True
    assert out["result"] == 42


def test_s6_parent_rss_watchdog_kills_worker_and_reaps_zombie(monkeypatch: pytest.MonkeyPatch) -> None:
    """When child RSS exceeds max_memory_bytes, parent SIGKILLs and reaps it with zero zombies."""
    sandbox_worker.shutdown_sandbox_workers()
    spawned_pids: list[int] = []
    orig_acquire = sandbox_worker._WORKER_POOL.acquire

    def _tracking_acquire() -> sandbox_worker._WorkerHandle:
        w = orig_acquire()
        spawned_pids.append(w.proc.pid)
        return w

    monkeypatch.setattr(sandbox_worker._WORKER_POOL, "acquire", _tracking_acquire)

    # Simulate RSS spike reported by parent watchdog on child PID after first RPC call.
    spike_ready = threading.Event()
    orig_rss = sandbox_worker.get_process_rss_bytes

    def _fake_rss(pid: int | None = None) -> int:
        if pid is not None and spawned_pids and pid == spawned_pids[-1] and spike_ready.is_set():
            return 2 * 1024 * 1024 * 1024  # 2 GiB simulated spike
        return orig_rss(pid)

    monkeypatch.setattr(sandbox_worker, "get_process_rss_bytes", _fake_rss)

    def trigger_and_wait() -> dict[str, Any]:
        spike_ready.set()
        time.sleep(0.3)
        return {"ok": True}

    with pytest.raises(SandboxError, match="max_memory_bytes"):
        execute_sandbox_script(
            "result = ghidra.trigger_and_wait()",
            ghidra_api={"trigger_and_wait": trigger_and_wait},
            limits=SandboxLimits(timeout_seconds=5.0, max_memory_bytes=32 * 1024 * 1024),
        )

    assert spawned_pids
    killed_pid = spawned_pids[-1]
    assert not _pid_exists(killed_pid), f"Worker PID {killed_pid} was not killed/reaped"


# ---------------------------------------------------------------------------
# 3. Uninterruptible C-call / hang SIGKILL, zero zombies & committed_operations
# ---------------------------------------------------------------------------


def test_sigkill_on_uninterruptible_hang_reaps_child_and_preserves_committed_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hard SIGKILL after timeout must reap child AND preserve parent-tracked committed writes."""
    sandbox_worker.shutdown_sandbox_workers()
    spawned_pids: list[int] = []
    orig_acquire = sandbox_worker._WORKER_POOL.acquire

    def _tracking_acquire() -> sandbox_worker._WorkerHandle:
        w = orig_acquire()
        spawned_pids.append(w.proc.pid)
        return w

    monkeypatch.setattr(sandbox_worker._WORKER_POOL, "acquire", _tracking_acquire)

    release_hang = threading.Event()

    def function_rename(program_id: str, address: str, new_name: str) -> dict[str, Any]:
        return {"ok": True, "address": address, "new_name": new_name}

    def comment_set(program_id: str, address: str, kind: str, text: str) -> dict[str, Any]:
        return {"ok": True, "address": address}

    def uninterruptible_hang(program_id: str) -> dict[str, Any]:
        # Intentionally ignores cancel_event and deadline, simulating a stuck native/JVM call.
        release_hang.wait(timeout=3.0)
        return {"ok": True}

    script = """
ghidra.function_rename(pid, "0x1000", new_name="decrypt_payload")
ghidra.comment_set(pid, "0x1000", "plate", "verified")
ghidra.uninterruptible_hang(pid)
"""
    t0 = time.monotonic()
    try:
        with pytest.raises(SandboxTimeoutError) as exc_info:
            execute_sandbox_script(
                script,
                ghidra_api={
                    "function_rename": function_rename,
                    "comment_set": comment_set,
                    "uninterruptible_hang": uninterruptible_hang,
                },
                limits=SandboxLimits(timeout_seconds=0.12),
                program_id=_PID32,
            )
    finally:
        release_hang.set()

    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"SIGKILL took too long: {elapsed:.3f}s"

    exc = exc_info.value
    assert exc.partial_side_effects is True
    assert exc.retry_safe is False
    assert [op["tool"] for op in exc.committed_operations] == [
        "ghidra.function_rename",
        "ghidra.comment_set",
    ]
    assert exc.committed_operations[0]["address"] == "0x1000"
    assert exc.committed_operations[0]["name"] == "decrypt_payload"

    assert spawned_pids
    assert not _pid_exists(spawned_pids[-1]), "Killed worker must be reaped immediately"

    # Pool recovers cleanly for subsequent scripts.
    out = execute_sandbox_script("result = 'recovered'", ghidra_api={})
    assert out["ok"] is True
    assert out["result"] == "recovered"


# ---------------------------------------------------------------------------
# 4. S8: Per-session parallel() concurrency quota isolation
# ---------------------------------------------------------------------------


def test_s8_per_session_parallel_quota_isolates_noisy_neighbor() -> None:
    """A timed-out session with leaked blocking RPC threads must NOT starve another MCP session."""
    release_hostile = threading.Event()
    hostile_entered = threading.Event()
    hostile_count = 0
    hostile_lock = threading.Lock()

    def hostile_hang(x: int) -> int:
        nonlocal hostile_count
        with hostile_lock:
            hostile_count += 1
            if hostile_count >= 2:
                hostile_entered.set()
        release_hostile.wait(timeout=3.0)
        return x

    def fast_work(x: int) -> int:
        time.sleep(0.01)
        return x * 10

    def run_in_session(sid: str, fn: Any) -> Any:
        tok = _AUDIT_CALL_CTX.set({"mcp_session_id": sid, "call_id": f"call-{sid}"})
        try:
            return fn()
        finally:
            _AUDIT_CALL_CTX.reset(tok)

    try:
        # Session A saturates its own quota (2 workers) and times out with lingering threads.
        with pytest.raises(SandboxTimeoutError):
            run_in_session(
                "session-hostile-A",
                lambda: execute_sandbox_script(
                    "result = parallel(ghidra.hang, [1, 2, 3, 4], max_workers=4)",
                    ghidra_api={"hang": hostile_hang},
                    parallel_workers=2,
                    limits=SandboxLimits(timeout_seconds=0.15, max_parallel_workers=2),
                ),
            )

        assert hostile_entered.wait(timeout=0.5)

        # Session B must still execute parallel() promptly without being blocked by Session A.
        t0 = time.monotonic()
        out_b = run_in_session(
            "session-clean-B",
            lambda: execute_sandbox_script(
                "result = parallel(ghidra.fast, [1, 2, 3, 4], max_workers=4)",
                ghidra_api={"fast": fast_work},
                parallel_workers=4,
                limits=SandboxLimits(timeout_seconds=2.0, max_parallel_workers=4),
            ),
        )
        elapsed_b = time.monotonic() - t0
        assert out_b["ok"] is True
        assert out_b["result"] == [10, 20, 30, 40]
        assert elapsed_b < 1.0
    finally:
        release_hostile.set()


def test_s8_max_parallel_workers_cap_enforced() -> None:
    """SandboxLimits.max_parallel_workers caps concurrent RPCs even if script asks for more."""
    active = 0
    peak = 0
    lock = threading.Lock()

    def track(x: int) -> int:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.03)
        with lock:
            active -= 1
        return x

    out = execute_sandbox_script(
        "result = parallel(ghidra.track, [1, 2, 3, 4, 5, 6], max_workers=8)",
        ghidra_api={"track": track},
        parallel_workers=8,
        limits=SandboxLimits(timeout_seconds=5.0, max_parallel_workers=2),
    )
    assert out["ok"] is True
    assert out["result"] == [1, 2, 3, 4, 5, 6]
    assert peak <= 2


# ---------------------------------------------------------------------------
# 5. Handshake-anchored deadline, ContextVars, Exceptions, Audit & Opaque objects
# ---------------------------------------------------------------------------


def test_handshake_anchored_deadline_does_not_burn_script_budget_on_cold_spawn() -> None:
    """Cold worker startup must happen BEFORE script deadline starts ticking."""
    sandbox_worker.shutdown_sandbox_workers()
    out = execute_sandbox_script(
        "result = sum(range(100))",
        ghidra_api={},
        limits=SandboxLimits(timeout_seconds=0.06),
    )
    assert out["ok"] is True
    assert out["result"] == 4950


def test_parent_contextvars_and_deadline_injection_preserved_over_ipc() -> None:
    """Parent ghidra_api calls observe real ContextVars and injected deadline/cancel_event."""
    observed: dict[str, Any] = {}

    def probe(x: int, *, deadline: float | None = None, cancel_event: threading.Event | None = None) -> dict[str, Any]:
        observed["ctx_deadline"] = current_sandbox_deadline()
        observed["ctx_cancel"] = current_sandbox_cancel_event()
        observed["ctx_is_cancelled"] = is_sandbox_cancelled()
        observed["arg_deadline"] = deadline
        observed["arg_cancel"] = cancel_event
        return {"x": x, "has_deadline": deadline is not None, "has_cancel": cancel_event is not None}

    # Script tries to spoof deadline and cancel_event — both must be stripped & replaced by parent.
    out = execute_sandbox_script(
        "result = ghidra.probe(7, deadline=9999999999.0, cancel_event='fake')",
        ghidra_api={"probe": probe},
        limits=SandboxLimits(timeout_seconds=5.0),
    )
    assert out["ok"] is True
    assert out["result"] == {"x": 7, "has_deadline": True, "has_cancel": True}
    assert isinstance(observed["ctx_deadline"], float)
    assert isinstance(observed["ctx_cancel"], threading.Event)
    assert observed["ctx_is_cancelled"] is False
    assert observed["arg_deadline"] == observed["ctx_deadline"]
    assert observed["arg_cancel"] is observed["ctx_cancel"]
    assert observed["arg_deadline"] < 9999999999.0


def test_exception_fidelity_across_ipc() -> None:
    """Exact exception types & messages survive IPC round-trips without distortion."""
    class CustomDomainError(Exception):
        pass

    def raise_workspace() -> None:
        raise WorkspaceError("workspace-not-found")

    def raise_tool_input() -> None:
        raise ToolInputError("bad-tool-input")

    def raise_custom() -> None:
        raise CustomDomainError("custom-boom")

    with pytest.raises(WorkspaceError, match="workspace-not-found"):
        execute_sandbox_script("ghidra.rw()", ghidra_api={"rw": raise_workspace})

    with pytest.raises(ToolInputError, match="bad-tool-input"):
        execute_sandbox_script("ghidra.rt()", ghidra_api={"rt": raise_tool_input})

    with pytest.raises(CustomDomainError, match="custom-boom"):
        execute_sandbox_script("ghidra.rc()", ghidra_api={"rc": raise_custom})

    # Child-raised KeyError must not double-quote key
    with pytest.raises(KeyError) as ke:
        execute_sandbox_script("d = {}\nresult = d['missing_k']", ghidra_api={})
    assert "missing_k" in str(ke.value)
    assert "''missing_k''" not in str(ke.value)

    # Child-raised json.JSONDecodeError preserves class & line annotation
    import json

    with pytest.raises(json.JSONDecodeError) as je:
        execute_sandbox_script("result = json_loads('{bad')", ghidra_api={})
    assert "line 1" in str(je.value)


def test_opaque_parent_return_cannot_be_called_in_isolated_worker() -> None:
    """Non-JSON-serializable parent objects (like eval) become non-callable opaque proxies."""
    with pytest.raises(SandboxSecurityError, match="forbidden"):
        execute_sandbox_script(
            "fn = ghidra.get_eval()\nresult = fn('1+1')",
            ghidra_api={"get_eval": lambda: eval},
        )


def test_audit_step_hook_receives_parent_records_and_memory_read_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Monkeypatching code_sandbox.record_sandbox_step_audit still captures isolated RPC steps."""
    steps: list[dict[str, Any]] = []
    monkeypatch.setattr(code_sandbox, "record_sandbox_step_audit", lambda **kw: steps.append(kw))

    def memory_read(program_id: str, address: str, length: int = 4) -> dict[str, Any]:
        return {"hex": "deadbeef"[: length * 2]}

    out = execute_sandbox_script(
        "chunks = ghidra.memory_read_batch(pid, [('0x1000', 4), ('0x2000', 4)])\nresult = [c.hex() for c in chunks]",
        ghidra_api={"memory_read": memory_read},
        program_id=_PID32,
    )
    assert out["ok"] is True
    assert out["result"] == ["deadbeef", "deadbeef"]
    tools = [s["tool"] for s in steps]
    assert tools == ["ghidra.memory_read_batch"]


def test_in_process_fallback_switch_and_clean_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    out1 = execute_sandbox_script("result = 1 + 2", ghidra_api={}, isolate_process=False)
    assert out1["ok"] is True and out1["result"] == 3

    monkeypatch.setenv("GHIDRA_MCP_SANDBOX_ISOLATE", "0")
    out2 = execute_sandbox_script("result = 3 + 4", ghidra_api={})
    assert out2["ok"] is True and out2["result"] == 7

    sandbox_worker.shutdown_sandbox_workers()
    assert len(sandbox_worker._WORKER_POOL._idle) == 0
