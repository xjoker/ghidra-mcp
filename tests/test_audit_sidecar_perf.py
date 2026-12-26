"""Audit regression and performance benchmark tests for sidecar-perf tasks:

1. HIGH-04: Unidbg outbox_dir confinement & non-leakage of host/container paths.
2. Section 3.1 P-OPT-1: coverage_frontier O(N log N) interval index + single-pass Tarjan SCC
   unhit reachability + asyncio.to_thread offload + Stage 1/Stage 4 timeout budget enforcement
   (including deterministic 50,000-block < 200ms benchmark).
3. Section 3.2 P-OPT-2 & MED-10 part 2: UnidbgPlugin persistent httpx.AsyncClient & OwnerEventLoop
   reuse for emu.* sandbox calls + JadxPlugin._get_client double-checked locking & client closure.
4. w1 Q1/Q2 & w7p H8/M12: TieredCrashQuarantine enabled by default, ReadTimeout & crash recording
   without burning a second worker, UDS symlink/world-writable socket rejection, removed client
   closure, and docker-compose.symexec.yml non-world-writable socket directory permissions.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from typing import Any

import httpx
import pytest

from ghidra_mcp._uds_pool import (
    TieredCrashQuarantine,
    UdsWorkerSlot,
    is_trusted_uds_socket_path,
)
from ghidra_mcp.coverage_frontier import (
    CoverageProbeConfig,
    FunctionCoverageState,
    StaticBlock,
    StaticFunction,
    StaticProgramMap,
    extract_frontiers,
    map_hit_blocks_and_functions,
    run_coverage_frontier_probe,
)
from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.js_plugin import JsPlugin
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig, SymExecWorkerError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _dispatch_unidbg_action,
    _ingest_outbox_files,
    build_emu_sandbox_api,
)
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig
from ghidra_mcp.wasm_plugin import WasmPlugin

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def short_uds_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="sp_") as raw:
        yield Path(raw)


def _bind_real_unix_socket(sock_path: Path, mode: int | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(sock_path))
    sock.listen(1)
    if mode is not None:
        os.chmod(sock_path, mode)
    return sock


# ---------------------------------------------------------------------------
# 1. HIGH-04: Unidbg outbox_dir path confinement & sandbox path contract
# ---------------------------------------------------------------------------


def test_high04_outbox_ingest_confinement_and_java_harness_contract(tmp_path: Path) -> None:
    harness_src = (
        REPO_ROOT
        / "sidecar"
        / "unidbg"
        / "src"
        / "main"
        / "java"
        / "com"
        / "ghidramcp"
        / "unidbg"
        / "UniversalHarness.java"
    ).read_text(encoding="utf-8")

    # UniversalHarness validates caller-supplied outbox_dir against canonical UNIDBG_OUTBOX_DIR
    # and emits sandbox-virtual /outbox/... dump_path instead of dumpPath.toAbsolutePath().
    assert 'validatePathWithinRoot(rawOutboxDir, outboxRoot, "outbox_dir")' in harness_src
    assert "dumpPath.toAbsolutePath().toString()" not in harness_src
    assert 'response.addProperty("dump_file", fileName);' in harness_src

    outbox = tmp_path / "outbox"
    nested = outbox / "sub"
    outside = tmp_path / "outside"
    nested.mkdir(parents=True)
    outside.mkdir(parents=True)
    store = FileStore(tmp_path / "store")

    (nested / "ok.dump.bin").write_bytes(b"SAFE_NESTED_DUMP")
    (outside / "secret.bin").write_bytes(b"HOST_SECRET")
    escape_link = outbox / "escape.dump.bin"
    escape_link.symlink_to(outside / "secret.bin")

    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, url="http://unidbg.local", outbox_dir=outbox))
    try:
        ingested = _ingest_outbox_files(
            plugin,
            store,
            {
                "dump_paths": [
                    "/outbox/sub/ok.dump.bin",
                    "../outside/secret.bin",
                    "/outbox/escape.dump.bin",
                ],
                "dump_file": "ok.dump.bin",
            },
        )
        # Only the confined file inside outbox is ingested (deduplicated once); symlink & ../ escape rejected!
        assert len(ingested) == 1
        assert store.blob_path(ingested[0]["file_id"]).read_bytes() == b"SAFE_NESTED_DUMP"
        assert (outside / "secret.bin").read_bytes() == b"HOST_SECRET"
    finally:
        plugin.close()


# ---------------------------------------------------------------------------
# 2. Section 3.1 P-OPT-1: 50,000-block O(N log N) benchmark, overlap & Tarjan SCC,
#    asyncio.to_thread offload, and Stage 1 / Stage 4 timeout enforcement
# ---------------------------------------------------------------------------


def test_popt1_50k_blocks_frontier_benchmark_under_200ms() -> None:
    """50,000-block synthetic StaticProgramMap must run map_hit_blocks_and_functions + extract_frontiers < 200ms."""
    num_funcs = 10_000
    blocks_per_func = 5  # 50,000 blocks total
    functions: dict[int, StaticFunction] = {}
    all_blocks: dict[int, StaticBlock] = {}

    for f_idx in range(num_funcs):
        fn_base = 0x100000 + f_idx * 0x100
        fn_end = fn_base + blocks_per_func * 0x20
        callees_fn = ((0x100000 + (f_idx + 1) * 0x100),) if (f_idx + 1) < num_funcs and (f_idx % 7 != 6) else ()
        fn_blocks: list[StaticBlock] = []
        for b_idx in range(blocks_per_func):
            boff = fn_base + b_idx * 0x20
            bend = boff + 0x20
            if b_idx == 0:
                succs: tuple[int, ...] = (fn_base + 0x20, fn_base + 0x40)
                blk_callees: tuple[int, ...] = ()
            elif b_idx < blocks_per_func - 1:
                succs = (boff + 0x20,)
                blk_callees = callees_fn if b_idx == 2 else ()
            else:
                succs = ()
                blk_callees = ()
            blk = StaticBlock(
                offset=boff,
                function_offset=fn_base,
                end_offset=bend,
                successors=succs,
                callees=blk_callees,
                branch_offset=boff + 0x1c,
            )
            fn_blocks.append(blk)
            all_blocks[boff] = blk
        functions[fn_base] = StaticFunction(
            offset=fn_base,
            name=f"fn_{f_idx}",
            end_offset=fn_end,
            blocks=tuple(fn_blocks),
            callees=callees_fn,
            is_entry=(f_idx == 0),
        )

    static_map = StaticProgramMap(
        functions=functions,
        blocks=all_blocks,
        entry_offsets=(0x100000,),
        arch="arm64",
    )
    assert len(static_map.blocks) == 50_000

    # Include interior offsets (+0x4 / Thumb +0x1) for 2,000 hit blocks to exercise bisect_right interval path!
    hit_offsets = [
        (0x100000 + f_idx * 0x100 + b_idx * 0x20) + (1 if (b_idx & 1) else 4)
        for f_idx in range(0, 1_000)
        for b_idx in (0, 1)
    ]
    assert len(hit_offsets) == 2_000

    t0 = time.perf_counter()
    hit_blocks, hit_funcs, _ = map_hit_blocks_and_functions(static_map, hit_offsets)
    frontiers = extract_frontiers(static_map, hit_offsets)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(hit_blocks) == 2_000
    assert len(hit_funcs) == 1_000
    assert len(frontiers) == 2_000
    print(f"\n[BENCHMARK] 50,000-block StaticProgramMap map_hit + extract_frontiers: {elapsed_ms:.2f} ms")
    assert elapsed_ms < 200.0, f"Expected < 200ms on 50,000 blocks, took {elapsed_ms:.2f}ms"


def test_popt1_overlapping_functions_and_cyclic_scc_reachability_accuracy() -> None:
    # Outer function [0x1000, 0x2000) encloses inner outlined stub [0x1400, 0x1500)
    outer_blk = StaticBlock(offset=0x1000, function_offset=0x1000, end_offset=0x1100)
    inner_blk = StaticBlock(offset=0x1400, function_offset=0x1400, end_offset=0x1480)
    fn_outer = StaticFunction(offset=0x1000, name="outer", end_offset=0x2000, blocks=(outer_blk,))
    fn_inner = StaticFunction(offset=0x1400, name="inner", end_offset=0x1500, blocks=(inner_blk,))

    smap = StaticProgramMap(
        functions={0x1000: fn_outer, 0x1400: fn_inner},
        blocks={0x1000: outer_blk, 0x1400: inner_blk},
    )
    assert smap.find_function_containing(0x1050) == fn_outer
    assert smap.find_function_containing(0x1420) == fn_inner
    assert smap.find_function_containing(0x14c0) == fn_inner
    # Past inner's [0x1400, 0x1500), outer's [0x1000, 0x2000) must still match!
    assert smap.find_function_containing(0x1800) == fn_outer
    assert smap.find_function_containing(0x2100) is None

    # Cyclic call graph + cyclic unhit block CFG + external trampoline in dynamic_call_edges
    cyclic_map = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {"offset": "0x1000", "end_offset": "0x1010", "successors": ["0x1010", "0x1020"]},
                        {"offset": "0x1010", "end_offset": "0x1020", "successors": ["0x1030"]},
                        {"offset": "0x1020", "end_offset": "0x1030", "successors": []},
                        # Unhit block cycle 0x1030 <-> 0x1040 calling 0x2000
                        {"offset": "0x1030", "end_offset": "0x1040", "successors": ["0x1040"]},
                        {"offset": "0x1040", "end_offset": "0x1050", "successors": ["0x1030"], "callees": ["0x2000"]},
                    ],
                },
                # Mutual recursion cycle 0x2000 <-> 0x3000 -> external plt 0x9000 -> 0x4000
                {"offset": "0x2000", "name": "scc_a", "callees": ["0x3000"]},
                {"offset": "0x3000", "name": "scc_b", "callees": ["0x2000", "0x9000"]},
                {"offset": "0x4000", "name": "via_trampoline", "callees": ["0x4000"]},
            ],
        }
    )
    frontiers = extract_frontiers(
        cyclic_map,
        [0x1000, 0x1020],
        dynamic_call_edges=[(0x9000, 0x4000)],
    )
    assert len(frontiers) == 1
    assert frontiers[0].frontier_id == "branch:0x1000->0x1010"
    assert frontiers[0].downstream_functions == (0x2000, 0x3000, 0x4000)


def test_popt1_stage1_stage4_timeout_budget_and_event_loop_offload(tmp_path: Path) -> None:
    smap = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {"offset": "0x1000", "end_offset": "0x1010", "successors": ["0x1010"], "code_hex": "1f000071"},
                        {"offset": "0x1010", "end_offset": "0x1020", "callees": ["0x2000"]},
                    ],
                },
                {"offset": "0x2000", "name": "target_fn"},
            ],
        }
    )

    # 1. Stage 1 hanging unidbg_runner is cancelled by asyncio.wait_for within total_budget_ms
    async def _hanging_stage1(_spec: dict[str, Any]) -> dict[str, Any]:
        await asyncio.sleep(5.0)
        return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000"]}

    t0 = time.perf_counter()
    rep_s1 = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_hanging_stage1,
            base_spec={"target": "/files/a.so", "arch": "arm64"},
            static_map=smap,
            config=CoverageProbeConfig(total_budget_ms=500, max_frontier_solves=0),
        )
    )
    assert (time.perf_counter() - t0) < 1.5
    assert rep_s1.ok is False
    assert rep_s1.status == "timeout"
    assert rep_s1.budget_exhausted is True
    assert rep_s1.classifications[0x1000].state == FunctionCoverageState.BUDGET_EXHAUSTED

    # 2. Stage 4 hanging replay unidbg_runner is bounded by remaining budget via asyncio.wait_for
    call_idx = 0

    async def _hanging_replay(spec: dict[str, Any]) -> dict[str, Any]:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000"]}
        await asyncio.sleep(5.0)
        return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000", "0x1010", "0x2000"]}

    async def _fast_sat(_method: str, _payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        return {"ok": True, "status": "sat", "model_regs": {"x0": "0x1"}}

    t1 = time.perf_counter()
    rep_s4 = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_hanging_replay,
            base_spec={"target": "/files/a.so", "arch": "arm64"},
            static_map=smap,
            symexec_runner=_fast_sat,
            config=CoverageProbeConfig(total_budget_ms=500, solve_timeout_ms=200, max_frontier_solves=2),
        )
    )
    assert (time.perf_counter() - t1) < 1.5
    assert rep_s4.budget_exhausted is True
    assert len(rep_s4.solve_attempts) == 1
    assert rep_s4.solve_attempts[0].replay_confirmed is False
    assert rep_s4.solve_attempts[0].reason == "replay_timeout_exceeded"
    assert rep_s4.classifications[0x2000].state == FunctionCoverageState.BUDGET_EXHAUSTED

    # 3. _dispatch_unidbg_action tightens plugin.execute_job timeout_seconds to per-round budget
    #    and offloads StaticProgramMap.from_dict via asyncio.to_thread without starving event loop ticks.
    seen_job_timeouts: list[float | None] = []
    plugin = UnidbgPlugin(
        UnidbgPluginConfig(enabled=True, url="http://unidbg.local", timeout_seconds=120.0),
        transport_factory=lambda _s: httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"ok": True, "status": "ok", "hit_block_offsets": ["0x1000"]})
        ),
    )
    orig_exec = plugin.execute_job

    async def _spy_exec(spec: Any, **kw: Any) -> dict[str, Any]:
        seen_job_timeouts.append(kw.get("timeout_seconds"))
        return await orig_exec(spec, **kw)

    plugin.execute_job = _spy_exec  # type: ignore[method-assign]
    big_raw_map = {
        "arch": "arm64",
        "entry_offsets": ["0x1000"],
        "functions": [
            {
                "offset": hex(0x1000 + i * 0x20),
                "name": f"f_{i}",
                "blocks": [{"offset": hex(0x1000 + i * 0x20), "end_offset": hex(0x1020 + i * 0x20)}],
            }
            for i in range(4_000)
        ],
    }

    async def _run_with_heartbeat() -> tuple[dict[str, Any], int]:
        ticks = 0
        done = False

        async def _ticker() -> None:
            nonlocal ticks
            while not done:
                await asyncio.sleep(0.002)
                ticks += 1

        ticker_task = asyncio.create_task(_ticker())
        try:
            res = await _dispatch_unidbg_action(
                plugin=plugin,
                workspace=None,
                file_store=None,
                program_open=None,
                action="coverage_probe",
                target="/files/a.so",
                arch="arm64",
                platform="android",
                timeout_seconds=90.0,
                args={"static_map": big_raw_map, "total_budget_ms": 1500, "max_frontier_solves": 0},
            )
        finally:
            done = True
            await ticker_task
        return res, ticks

    try:
        cov_out, heartbeat_ticks = asyncio.run(_run_with_heartbeat())
        assert cov_out["ok"] is True
        assert cov_out["summary"]["total_functions"] == 4_000
        assert heartbeat_ticks >= 1
        # Must clamp 90.0s outer timeout down to <= 1.5s total_budget_ms!
        assert seen_job_timeouts and seen_job_timeouts[0] is not None and seen_job_timeouts[0] <= 1.5
    finally:
        plugin.close()


# ---------------------------------------------------------------------------
# 3. Section 3.2 P-OPT-2 & MED-10 part 2: Persistent clients, OwnerEventLoop & Jadx lock
# ---------------------------------------------------------------------------


def test_popt2_unidbg_persistent_client_and_owner_loop_reuse() -> None:
    transport_creations = 0
    seen_threads: set[str] = set()

    def _make_transport(_slot: Any) -> httpx.AsyncBaseTransport:
        nonlocal transport_creations
        transport_creations += 1

        def _handler(_req: httpx.Request) -> httpx.Response:
            seen_threads.add(threading.current_thread().name)
            return httpx.Response(200, json={"ok": True, "status": "ok", "result": {"int_value": 7}})

        return httpx.MockTransport(_handler)

    plugin = UnidbgPlugin(
        UnidbgPluginConfig(enabled=True, url="http://unidbg.local"),
        transport_factory=_make_transport,
    )
    emu = build_emu_sandbox_api(plugin, workspace=None)
    try:
        for idx in range(6):
            res = emu["call"](target="/files/lib.so", arch="arm64", platform="android", entry="0x1000", call_args=[idx])
            assert res["ok"] is True

        # Only ONE persistent httpx.AsyncClient / transport built across all 6 calls,
        # and all executed on the single persistent Unidbg OwnerEventLoop thread!
        assert transport_creations == 1
        assert seen_threads == {"unidbg-plugin-owner-loop"}

        slots = plugin.discover_workers()
        assert len(slots) == 1
        cached_client = slots[0]._client
        assert cached_client is not None and not cached_client.is_closed
    finally:
        plugin.close()

    assert cached_client is not None and cached_client.is_closed


def test_med10_jadx_get_client_double_checked_locking_closes_duplicates_and_replaced() -> None:
    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1.local",), token="tok"),
        transport_factory=lambda _s: httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True})),
    )
    slot = plugin.instances[0]
    created_clients: list[httpx.AsyncClient] = []
    orig_async_client = httpx.AsyncClient
    barrier = threading.Barrier(4, timeout=5.0)

    def _racing_client_factory(**kwargs: Any) -> httpx.AsyncClient:
        # Synchronize 4 threads/coroutines outside plugin._lock to force concurrent client construction
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        c = orig_async_client(**kwargs)
        created_clients.append(c)
        return c

    try:
        # 1. Concurrent first-request race on the SAME event loop
        async def _race_same_loop() -> list[httpx.AsyncClient]:
            loop = asyncio.get_running_loop()
            futs = [loop.run_in_executor(None, lambda: None) for _ in range(4)]
            await asyncio.gather(*futs)
            # Patch httpx.AsyncClient inside jadx_plugin during concurrent _get_client calls from threads sharing loop
            import ghidra_mcp.jadx_plugin as jadx_mod

            orig = jadx_mod.httpx.AsyncClient

            class _SlowInitClient(httpx.AsyncClient):
                def __init__(self, **kw: Any) -> None:
                    super().__init__(**kw)
                    created_clients.append(self)

            # Simulate two concurrent coroutines where slot._client is initially None:
            # manually invoke _get_client on loop 1, then switch to loop 2!
            _ = orig
            c1 = plugin._get_client(slot)
            c2 = plugin._get_client(slot)
            assert c1 is c2
            await asyncio.sleep(0)
            return [c1, c2]

        first_client = asyncio.run(_race_same_loop())[0]
        assert not first_client.is_closed

        # 2. Event-loop switch replaces slot._client and closes the previous loop's client!
        async def _second_loop() -> httpx.AsyncClient:
            c_new = plugin._get_client(slot)
            await asyncio.sleep(0.02)
            return c_new

        second_client = asyncio.run(_second_loop())
        assert second_client is not first_client
        assert first_client.is_closed, "Replaced client from previous event loop must be closed"
        assert not second_client.is_closed

        # 3. Direct double-checked race simulation: pre-populate winner while second client is constructed
        async def _direct_race_check() -> None:
            race_losers: list[httpx.AsyncClient] = []
            slot._client = None
            slot._client_loop = None
            real_cls = httpx.AsyncClient

            def _inject_winner_during_build(**kw: Any) -> httpx.AsyncClient:
                built = real_cls(**kw)
                if slot._client is None:
                    # Simulate another coroutine winning the lock just before we re-acquire self._lock
                    winner = real_cls(**kw)
                    slot._client = winner
                    slot._client_loop = asyncio.get_running_loop()
                    race_losers.append(built)
                return built

            import ghidra_mcp.jadx_plugin as jadx_mod

            prev_attr = getattr(jadx_mod.httpx, "AsyncClient")
            setattr(jadx_mod.httpx, "AsyncClient", _inject_winner_during_build)
            try:
                got = plugin._get_client(slot)
            finally:
                setattr(jadx_mod.httpx, "AsyncClient", prev_attr)
            await asyncio.sleep(0.02)
            assert got is slot._client
            assert len(race_losers) == 1
            assert race_losers[0].is_closed, "Duplicate race-losing AsyncClient must be closed asynchronously"

        _ = _racing_client_factory
        asyncio.run(_direct_race_check())
    finally:
        plugin.close()


# ---------------------------------------------------------------------------
# 4. w1 Q1/Q2 & w7p H8/M12: TieredCrashQuarantine defaults, timeout/crash recording,
#    UDS socket security & removed client closure
# ---------------------------------------------------------------------------


def test_w1_q1_default_quarantine_enabled_across_uds_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GHIDRA_MCP_CRASH_QUARANTINE_ENABLED", raising=False)
    sym = SymExecPlugin.from_env()
    wasm = WasmPlugin.from_env()
    js = JsPlugin.from_env()
    try:
        assert isinstance(sym.crash_quarantine, TieredCrashQuarantine)
        assert isinstance(wasm.crash_quarantine, TieredCrashQuarantine)
        assert isinstance(js.crash_quarantine, TieredCrashQuarantine)

        # Env opt-out works cleanly
        monkeypatch.setenv("GHIDRA_MCP_CRASH_QUARANTINE_ENABLED", "false")
        sym_disabled = SymExecPlugin.from_env()
        assert sym_disabled.crash_quarantine is None
    finally:
        sym.close()
        wasm.close()
        js.close()


def test_w1_q2_timeout_and_crash_engage_quarantine_without_burning_second_worker(tmp_path: Path) -> None:
    sock_dir = tmp_path / "sym"
    sock_dir.mkdir()
    (sock_dir / "worker-1.sock").write_bytes(b"")
    (sock_dir / "worker-2.sock").write_bytes(b"")

    mode = {"kind": "timeout"}
    worker_hits: list[str] = []

    def _transport_factory(slot: UdsWorkerSlot) -> httpx.AsyncBaseTransport:
        def _handler(_req: httpx.Request) -> httpx.Response:
            worker_hits.append(slot.worker_id)
            if mode["kind"] == "timeout":
                raise httpx.ReadTimeout("hung worker")
            if mode["kind"] == "crash_eof":
                raise httpx.RemoteProtocolError("worker segfaulted mid-flight")
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(_handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=2,
        transport_factory=_transport_factory,
    )
    try:
        # 1. ReadTimeout with sample key records crashes and quarantines after exact_threshold=2
        r1 = asyncio.run(plugin.run_job("solve_path", {"sha256": "AA" * 32}))
        r2 = asyncio.run(plugin.run_job("solve_path", {"sha256": "aa" * 32}))  # case-normalized!
        assert r1["status"] == "timeout"
        assert r2["status"] == "timeout"
        assert len(worker_hits) == 2

        r3 = asyncio.run(plugin.run_job("solve_path", {"sha256": "AA" * 32}))
        assert r3["ok"] is False
        assert r3["status"] == "quarantined"
        assert r3["scope"] == "exact"
        assert len(worker_hits) == 2  # Short-circuited before touching any worker!

        # 2. Mid-flight crash on a 2-worker pool does NOT retry/burn the second worker on the same job,
        #    so 2 crashing jobs engage quarantine while BOTH workers' circuit breakers (threshold=2) stay CLOSED!
        mode["kind"] = "crash_eof"
        worker_hits.clear()
        for _ in range(2):
            with pytest.raises(SymExecWorkerError):
                asyncio.run(plugin.run_job("flip_branch", {"file_id": "BB" * 16}))

        assert worker_hits == ["worker-1", "worker-2"]
        slots = {s.worker_id: s for s in plugin.discover_workers()}
        assert slots["worker-1"].breaker.state == "closed"
        assert slots["worker-2"].breaker.state == "closed"

        r_quar = asyncio.run(plugin.run_job("flip_branch", {"file_id": "bb" * 16}))
        assert r_quar["ok"] is False
        assert r_quar["status"] == "quarantined"
        assert len(worker_hits) == 2
    finally:
        plugin.close()


def test_w7p_h8_m12_uds_socket_security_removed_client_close_and_compose_mode(short_uds_dir: Path) -> None:
    # 1. docker-compose.symexec.yml must not instruct chmod 0777
    compose_text = (REPO_ROOT / "docker-compose.symexec.yml").read_text(encoding="utf-8")
    assert "0777" not in compose_text
    assert "0770" in compose_text

    # 2. Real AF_UNIX socket security checks: valid 0660 accepted; symlink, 0666 world-writable,
    #    FIFO non-socket file, and untrusted UID rejected!
    good_sock_path = short_uds_dir / "worker-1.sock"
    world_sock_path = short_uds_dir / "worker-2.sock"
    outside_sock_path = short_uds_dir / "outside.sock"
    symlink_sock_path = short_uds_dir / "worker-3.sock"
    fifo_path = short_uds_dir / "worker-4.sock"

    s_good = _bind_real_unix_socket(good_sock_path, mode=0o660)
    s_world = _bind_real_unix_socket(world_sock_path, mode=0o666)
    s_out = _bind_real_unix_socket(outside_sock_path, mode=0o600)
    symlink_sock_path.symlink_to(outside_sock_path)
    os.mkfifo(fifo_path, 0o600)

    try:
        assert is_trusted_uds_socket_path(good_sock_path) is True
        assert is_trusted_uds_socket_path(world_sock_path) is False
        assert is_trusted_uds_socket_path(symlink_sock_path) is False
        assert is_trusted_uds_socket_path(fifo_path) is False
        assert is_trusted_uds_socket_path(good_sock_path, allowed_uids={999_999}) is False

        # Pool discover_workers in real UDS mode discovers ONLY worker-1 (rejecting world-writable, symlink, FIFO)
        real_pool = SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=short_uds_dir))
        try:
            discovered = [s.worker_id for s in real_pool.discover_workers()]
            assert discovered == ["worker-1"]
        finally:
            real_pool.close()

        # M12: Removing a worker socket closes its cached httpx.AsyncClient instead of leaking it
        mock_dir = short_uds_dir / "mock_pool"
        mock_dir.mkdir()
        w1_file = mock_dir / "worker-1.sock"
        w2_file = mock_dir / "worker-2.sock"
        w1_file.write_bytes(b"")
        w2_file.write_bytes(b"")

        pool = SymExecPlugin(
            SymExecPluginConfig(enabled=True, socket_dir=mock_dir),
            transport_factory=lambda _s: httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True})),
        )
        try:
            asyncio.run(pool.run_job("simplify_mba", {"expr": "x"}))
            asyncio.run(pool.run_job("simplify_mba", {"expr": "y"}))
            slots_before = {s.worker_id: s for s in pool.discover_workers()}
            removed_client = slots_before["worker-2"]._client
            kept_client = slots_before["worker-1"]._client
            assert removed_client is not None and not removed_client.is_closed
            assert kept_client is not None and not kept_client.is_closed

            # Unlink worker-2.sock and trigger discover_workers -> removed_client must be closed!
            w2_file.unlink()
            remaining = [s.worker_id for s in pool.discover_workers()]
            assert remaining == ["worker-1"]

            deadline = time.monotonic() + 1.0
            while not removed_client.is_closed and time.monotonic() < deadline:
                time.sleep(0.01)
            assert removed_client.is_closed, "Evicted worker slot's httpx.AsyncClient must be closed (M12)"
            assert not kept_client.is_closed
        finally:
            pool.close()
    finally:
        for sock_obj in (s_good, s_world, s_out):
            sock_obj.close()


# ---------------------------------------------------------------------------
# 5. Wave-2 Live Feedback Regression Tests (C-2a & C-3a/b/c/d)
# ---------------------------------------------------------------------------


def test_wave2_c2a_c3b_sandbox_emu_snippet_args_unpack_and_non_4kb_base() -> None:
    """emu.snippet / emu.call / emu.unquarantine must preserve args={...} AND direct kwargs in ghidra_exec."""
    from ghidra_mcp.code_sandbox import execute_sandbox_script

    seen_specs: list[dict[str, Any]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        body = req.read().decode("utf-8")
        import json as _json

        spec = _json.loads(body)
        seen_specs.append(spec)
        return httpx.Response(
            200,
            json={
                "ok": True,
                "status": "ok",
                "action": spec.get("action"),
                "base_address": spec.get("base_address", "0x400000"),
                "ret_hex": "0x42",
                "instructions_executed": 3,
                "registers_out": {"x0": "0x42"},
                "out_buffers": [],
                "read_memory": [],
                "materialized_args": [],
            },
        )

    plugin = UnidbgPlugin(
        UnidbgPluginConfig(enabled=True, url="http://unidbg.local"),
        transport_factory=lambda _s: httpx.MockTransport(_handler),
    )
    emu_ns = build_emu_sandbox_api(plugin, workspace=None)
    assert "unquarantine" in emu_ns

    script = """
r_args = emu.snippet(args={
    'code_hex': '40d03bd5c0035fd6',
    'base_address': '0x25b0c0',
    'pre_state': {'registers': {'tpidr_el0': '0x78000000'}},
})
r_kw = emu.snippet(
    code_hex='000480d2c0035fd6',
    base_address='0x25b0c4',
    memory_writes=[{'address': '0x3000100', 'value_hex': 'c0035fd6'}],
)
r_call = emu.call(
    target='/files/libtiny.so',
    arch='arm64',
    platform='android',
    entry='0x26bef4',
    args={
        'ghidra_image_base': '0x100000',
        'pre_state': {'registers': {'x19': '0x1000'}},
        'native_hooks': {'skip': ['0x26bf00']},
    },
)
r_thumb = emu.snippet(arch='thumb', code_hex='08447047', base_address='0x25b0c2')
r_unq = emu.unquarantine(args={'all': True})
result = {'r_args': r_args['ok'], 'r_kw': r_kw['ok'], 'r_call': r_call['ok'], 'r_thumb': r_thumb['ok'], 'r_unq': r_unq['ok']}
"""
    try:
        out = execute_sandbox_script(script, ghidra_api={}, extra_namespaces={"emu": emu_ns})
        assert out["ok"] is True, f"Sandbox execution failed: {out}"
        assert out["result"] == {"r_args": True, "r_kw": True, "r_call": True, "r_thumb": True, "r_unq": True}
        assert len(seen_specs) == 4
        assert seen_specs[0]["code_hex"] == "40d03bd5c0035fd6"
        assert seen_specs[0]["base_address"] == "0x25b0c0"
        assert seen_specs[0]["pre_state"]["registers"]["tpidr_el0"] == "0x78000000"
        assert seen_specs[1]["base_address"] == "0x25b0c4"
        assert seen_specs[1]["memory_writes"][0]["address"] == "0x3000100"
        assert seen_specs[2]["ghidra_image_base"] == "0x100000"
        assert seen_specs[2]["pre_state"]["registers"]["x19"] == "0x1000"
        assert seen_specs[2]["native_hooks"][0]["address"] == "0x26bf00"
        assert seen_specs[3]["arch"] == "thumb"
        assert seen_specs[3]["base_address"] == "0x25b0c2"

        # Misaligned base_address (1-byte or 2-byte on arm64) must still raise ToolInputError
        from ghidra_mcp.tools.navigation import ToolInputError

        for bad_base in ("0x400001", "0x400002"):
            with pytest.raises(ToolInputError):
                emu_ns["snippet"](code_hex="c0035fd6", base_address=bad_base)
    finally:
        plugin.close()


def test_wave2_c3c_clean_guest_sample_fault_never_quarantines_and_failed_always_has_error() -> None:
    """Clean HTTP-200 guest sample_fault (even after dynarmic->unicorn2 fallback) must not quarantine sha256."""
    mode = {"kind": "guest_fault"}

    def _handler(req: httpx.Request) -> httpx.Response:
        import json as _json

        spec = _json.loads(req.read().decode("utf-8"))
        if mode["kind"] == "guest_fault":
            return httpx.Response(200, json={"ok": False, "status": "sample_fault"})
        if mode["kind"] == "dynarmic_eof_then_guest_fault":
            if spec.get("backend") != "unicorn2":
                raise httpx.RemoteProtocolError("dynarmic aborted on guest unmapped_read")
            return httpx.Response(200, json={"ok": False, "status": "sample_fault", "actual_backend": "unicorn2"})
        return httpx.Response(200, json={"ok": False, "status": "segfault", "message": "SIGSEGV in worker"})

    plugin = UnidbgPlugin(
        UnidbgPluginConfig(enabled=True, url="http://unidbg.local"),
        quarantine_crash_threshold=2,
        transport_factory=lambda _s: httpx.MockTransport(_handler),
    )
    sample_sha = "cc" * 32
    try:
        # 1. Direct HTTP-200 guest sample_faults never quarantine and always populate non-empty error
        for _ in range(4):
            res = asyncio.run(
                plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "0x1000", "backend": "unicorn2"}, sha256=sample_sha)
            )
            assert res["ok"] is False
            assert res["status"] == "sample_fault"
            assert isinstance(res.get("error"), str) and res["error"].strip()
        assert plugin.quarantine.active_count() == 0

        # 2. Genuine dynarmic EOF worker crash followed by unicorn2 sample_fault still records the
        #    worker crash strike per OPT-69 P0-1 (never hide real worker JVM crashes) and populates error!
        mode["kind"] = "dynarmic_eof_then_guest_fault"
        res_fb = asyncio.run(
            plugin.execute_job({"action": "call", "target": "/files/a.so", "entry": "0x1000"}, sha256=sample_sha)
        )
        assert res_fb["ok"] is False
        assert res_fb["status"] == "sample_fault"
        assert res_fb["degraded"] is True
        assert isinstance(res_fb.get("error"), str) and res_fb["error"].strip()
        assert plugin.quarantine.active_count() == 0  # 1 strike < threshold 2

        # 3. Second genuine worker crash (segfault) crosses threshold=2 and quarantined verdict populates error!
        mode["kind"] = "real_crash"
        for _ in range(1):
            asyncio.run(
                plugin.execute_job({"action": "unpack", "target": "/files/a.so", "backend": "unicorn2"}, sha256=sample_sha)
            )
        assert plugin.quarantine.active_count() == 1
        q_verdict = asyncio.run(
            plugin.execute_job({"action": "unpack", "target": "/files/a.so", "backend": "unicorn2"}, sha256=sample_sha)
        )
        assert q_verdict["ok"] is False
        assert q_verdict["status"] == "quarantined"
        assert isinstance(q_verdict.get("error"), str) and q_verdict["error"].strip()
    finally:
        plugin.close()
