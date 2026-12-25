"""Unit tests for TieredCrashQuarantine (3-tier sliding-window crash isolation)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

import httpx

from ghidra_mcp._uds_pool import (
    DEFAULT_QUARANTINE_EXACT_THRESHOLD,
    DEFAULT_QUARANTINE_INPUT_THRESHOLD,
    DEFAULT_QUARANTINE_TOOL_THRESHOLD,
    DEFAULT_QUARANTINE_WINDOW_SECONDS,
    BaseUdsWorkerPool,
    OwnerEventLoop,
    TieredCrashQuarantine,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class _StubConfig:
    enabled: bool
    socket_dir: Path
    workers: tuple[str, ...]
    timeout_seconds: float = 2.0
    queue_wait_seconds: float = 0.2
    mode: str = "uds"


class _StubUnavailableError(RuntimeError):
    pass


class _StubWorkerError(RuntimeError):
    pass


class _StubPool(BaseUdsWorkerPool):
    plugin_name = "stub_quarantine"
    display_name = "Stub"
    config_cls = _StubConfig
    unavailable_error_cls = _StubUnavailableError
    worker_error_cls = _StubWorkerError
    owner_loop = OwnerEventLoop(thread_name="stub-quarantine-loop", label="Stub")


def test_defaults_match_contract() -> None:
    q = TieredCrashQuarantine()
    assert q.window_seconds == DEFAULT_QUARANTINE_WINDOW_SECONDS == 600.0
    assert q.exact_threshold == DEFAULT_QUARANTINE_EXACT_THRESHOLD == 2
    assert q.tool_threshold == DEFAULT_QUARANTINE_TOOL_THRESHOLD == 3
    assert q.input_threshold == DEFAULT_QUARANTINE_INPUT_THRESHOLD == 5
    assert q.status() == {
        "window_seconds": 600.0,
        "thresholds": {"exact": 2, "tool": 3, "input": 5},
        "quarantined_exact": 0,
        "quarantined_tool": 0,
        "quarantined_input": 0,
    }


def test_exact_scope_quarantines_after_two_crashes_without_interfering() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    assert q.check("analyze", "sha-a") is None
    assert q.record_crash("analyze", "sha-a") is None
    assert q.check("analyze", "sha-a") is None

    refusal = q.record_crash("analyze", "sha-a")
    assert refusal is not None
    assert refusal["retryable"] is False
    assert refusal["scope"] == "exact"
    assert refusal["retry_after_ms"] == 600_000
    assert refusal["reason"] == "quarantined_exact_crash_threshold"
    assert refusal["crash_count"] == 2
    assert refusal["threshold"] == 2

    # Same tool with different input, and different tool with same input, are unaffected.
    assert q.check("analyze", "sha-b") is None
    assert q.check("strings", "sha-a") is None
    assert q.status()["quarantined_exact"] == 1
    assert q.status()["quarantined_tool"] == 0
    assert q.status()["quarantined_input"] == 0


def test_tool_scope_quarantines_after_three_crashes_across_inputs() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    assert q.record_crash("decompile", "sha-1") is None
    clock.advance(10.0)
    assert q.record_crash("decompile", "sha-2") is None
    clock.advance(10.0)
    refusal = q.record_crash("decompile", "sha-3")

    assert refusal is not None
    assert refusal["retryable"] is False
    assert refusal["scope"] == "tool"
    assert refusal["reason"] == "quarantined_tool_crash_threshold"
    assert refusal["retry_after_ms"] == 580_000

    # New input on same tool is blocked; other tool on same input is still allowed.
    check_new = q.check("decompile", "sha-new")
    assert check_new is not None
    assert check_new["scope"] == "tool"
    assert q.check("strings", "sha-new") is None


def test_input_scope_quarantines_after_five_crashes_across_tools() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    for idx in range(4):
        assert q.record_crash(f"tool-{idx}", "poison-sha") is None
        clock.advance(5.0)

    refusal = q.record_crash("tool-4", "poison-sha")
    assert refusal is not None
    assert refusal["retryable"] is False
    assert refusal["scope"] == "input"
    assert refusal["reason"] == "quarantined_input_crash_threshold"
    assert refusal["retry_after_ms"] == 580_000

    # Brand new tool with poisoned input is blocked; same tool with clean input is allowed.
    blocked = q.check("tool-fresh", "poison-sha")
    assert blocked is not None
    assert blocked["scope"] == "input"
    assert q.check("tool-fresh", "clean-sha") is None


def test_expiry_clears_quarantine_and_shrinks_retry_after() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    assert q.record_crash("analyze", "sha-exp") is None
    clock.advance(100.0)
    refusal = q.record_crash("analyze", "sha-exp")
    assert refusal is not None
    assert refusal["retry_after_ms"] == 500_000

    # Advance past the first crash timestamp (t=1000) so only the second (t=1100) remains.
    clock.advance(500.0)
    assert q.check("analyze", "sha-exp") is None
    assert q.status()["quarantined_exact"] == 0

    # Advance well past the second timestamp too.
    clock.advance(200.0)
    assert q.record_crash("analyze", "sha-exp") is None


def test_empty_input_key_tracks_only_tool_scope() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    assert q.record_crash("ping", None) is None
    assert q.record_crash("ping", "") is None
    assert q.check("ping", None) is None

    refusal = q.record_crash("ping", "")
    assert refusal is not None
    assert refusal["scope"] == "tool"
    assert refusal["input_key"] is None
    assert q.check("other", "") is None


def test_clear_scopes() -> None:
    clock = _FakeClock()
    q = TieredCrashQuarantine(clock=clock)

    q.record_crash("t1", "s1")
    q.record_crash("t1", "s1")
    q.record_crash("t2", "s2")
    q.record_crash("t2", "s2")
    assert q.check("t1", "s1") is not None
    assert q.check("t2", "s2") is not None

    q.clear("t1", "s1")
    assert q.check("t1", "s1") is None
    assert q.check("t2", "s2") is not None

    q.clear()
    assert q.check("t2", "s2") is None


def test_pool_opt_in_quarantine_short_circuits_after_crashes(tmp_path: Path) -> None:
    sock = tmp_path / "worker-1.sock"
    clock = _FakeClock()
    quarantine = TieredCrashQuarantine(clock=clock)
    calls = 0

    def transport_factory(_slot: object) -> httpx.MockTransport:
        def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(500, json={"error": "boom"})

        return httpx.MockTransport(handler)

    pool_default = _StubPool(
        _StubConfig(enabled=False, socket_dir=tmp_path, workers=()),
        clock=clock,
    )
    assert isinstance(pool_default.crash_quarantine, TieredCrashQuarantine)

    pool_opt_out = _StubPool(
        _StubConfig(enabled=False, socket_dir=tmp_path, workers=()),
        clock=clock,
        crash_quarantine=None,
    )
    assert pool_opt_out.crash_quarantine is None

    pool = _StubPool(
        _StubConfig(enabled=True, socket_dir=tmp_path, workers=(str(sock),)),
        clock=clock,
        breaker_threshold=10,
        transport_factory=transport_factory,
        crash_quarantine=quarantine,
    )

    async def _run() -> None:
        try:
            for _ in range(2):
                try:
                    await pool.run_job("scan", {"sha256": "deadbeef"})
                    raise AssertionError("expected worker error")
                except _StubWorkerError:
                    pass
            calls_after_two = calls
            assert calls_after_two >= 2

            res = await pool.run_job("scan", {"sha256": "deadbeef"})
            assert res["ok"] is False
            assert res["status"] == "quarantined"
            assert res["retryable"] is False
            assert res["scope"] == "exact"
            assert res["retry_after_ms"] > 0
            assert calls == calls_after_two
        finally:
            await pool.aclose()

    asyncio.run(_run())
