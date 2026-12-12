"""SymExec (Z3+Capstone+SymPy) UDS Sidecar 插件与工具单元测试。"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.symexec_plugin import (
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_SOCKET_DIR,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    SymExecPlugin,
    SymExecPluginConfig,
    SymExecUnavailableError,
    SymExecWorkerError,
    _SymExecWorkerSlot,
    run_coro_on_symexec_loop,
)
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.symexec_plugin_tools import (
    _dispatch_symexec_action,
    build_sym_sandbox_api,
    register_symexec_plugin_tools,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeProgramContext:
    def __init__(self, tmode: int | None = None) -> None:
        self._tmode = tmode

    def getRegister(self, name: str) -> str | None:
        return "TMode" if name == "TMode" else None

    def getValue(self, reg: Any, addr: Any, signed: bool) -> int | None:
        if reg == "TMode":
            return self._tmode
        return None


class _FakeProgram:
    def __init__(self, language_id: str, *, tmode: int | None = None) -> None:
        self._language_id = language_id
        self._ctx = _FakeProgramContext(tmode=tmode)

    def getLanguageID(self) -> str:
        return self._language_id

    def getProgramContext(self) -> _FakeProgramContext:
        return self._ctx


class _FakeApi:
    def __init__(self, program: _FakeProgram, memory: dict[int, bytes]) -> None:
        self._program = program
        self._memory = memory

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, value: Any) -> str | None:
        if isinstance(value, int):
            return f"0x{value:x}"
        s = str(value).strip()
        if s.lower().startswith("0x"):
            return f"0x{int(s, 16):x}"
        return f"0x{int(s, 16):x}"

    def getBytes(self, addr: Any, length: int) -> bytes:
        offset = int(str(addr), 16)
        chunk = self._memory.get(offset)
        if chunk is None:
            raise RuntimeError("address not mapped")
        return chunk[:length]


class _FakeWorkspace:
    def __init__(
        self,
        programs: dict[str, tuple[str, dict[int, bytes], int | None]],
    ) -> None:
        self._apis = {
            pid: _FakeApi(_FakeProgram(lang_id, tmode=tmode), mem)
            for pid, (lang_id, mem, tmode) in programs.items()
        }

    def get(self, program_id: str) -> _FakeApi:
        return self._apis[program_id]


def _make_workers_dir(tmp_path: Path, count: int = 2) -> Path:
    sock_dir = tmp_path / "symexec"
    sock_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(1, count + 1):
        (sock_dir / f"worker-{idx}.sock").write_bytes(b"")
    # Non-matching file should be ignored by worker-*.sock discovery
    (sock_dir / "other.sock").write_bytes(b"")
    return sock_dir


# ------------------------------------------------------------------ Config tests


def test_config_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "GHIDRA_MCP_SYMEXEC_ENABLED",
        "GHIDRA_MCP_SYMEXEC_SOCKET_DIR",
        "GHIDRA_MCP_SYMEXEC_WORKERS",
        "GHIDRA_MCP_SYMEXEC_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = SymExecPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.mode == "disabled"
    assert cfg.socket_dir == Path(DEFAULT_SOCKET_DIR)
    assert cfg.workers == ()
    assert cfg.timeout_seconds == DEFAULT_TIMEOUT_SECONDS


def test_config_disabled_even_when_socket_dir_or_workers_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GHIDRA_MCP_SYMEXEC_ENABLED", raising=False)
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_SOCKET_DIR", "/tmp/custom-sym")
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_WORKERS", "/tmp/w1.sock,/tmp/w2.sock")

    cfg = SymExecPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.mode == "disabled"


def test_config_enabled_and_timeout_clamped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_ENABLED", "true")
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_SOCKET_DIR", "/tmp/sym-dir")
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_WORKERS", " /tmp/a.sock , /tmp/b.sock , /tmp/a.sock ")
    monkeypatch.setenv("GHIDRA_MCP_SYMEXEC_TIMEOUT_SECONDS", "999")

    cfg = SymExecPluginConfig.from_env()
    assert cfg.enabled is True
    assert cfg.mode == "uds"
    assert cfg.socket_dir == Path("/tmp/sym-dir")
    assert cfg.workers == ("/tmp/a.sock", "/tmp/b.sock")
    assert cfg.timeout_seconds == MAX_TIMEOUT_SECONDS
    assert DEFAULT_HEALTH_TIMEOUT_SECONDS == 2.5


# ------------------------------------------------------------------ Pool & routing tests


def test_discover_workers_and_round_robin_routing(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=2)
    seen_workers: list[str] = []
    seen_payloads: list[dict[str, Any]] = []

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/run"
            body = json.loads(request.content.decode("utf-8"))
            seen_workers.append(slot.worker_id)
            seen_payloads.append(body)
            return httpx.Response(
                200,
                json={"ok": True, "simplified": "x + y", "proved_equivalent": True},
            )

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        transport_factory=transport_factory,
    )
    try:
        discovered = [s.worker_id for s in plugin.discover_workers()]
        assert discovered == ["worker-1", "worker-2"]

        r1 = asyncio.run(plugin.run_job("simplify_mba", {"expr": "(x ^ y) + 2 * (x & y)", "bitwidth": 64}))
        r2 = asyncio.run(plugin.run_job("simplify_mba", {"expr": "(x ^ y) + 2 * (x & y)", "bitwidth": 64}))
        assert r1["ok"] is True and r1["worker_id"] == "worker-1"
        assert r2["ok"] is True and r2["worker_id"] == "worker-2"
        assert seen_workers == ["worker-1", "worker-2"]
        assert seen_payloads[0]["action"] == "simplify_mba"
        assert "timeout_ms" in seen_payloads[0]

        st = plugin.stats()
        assert st["enabled"] is True
        assert st["workers_total"] == 2
        assert st["workers_healthy"] == 2
        assert st["workers_busy"] == 0
        assert st["workers_unhealthy"] == 0
        assert st["total_jobs"] == 2
        assert st["failed_jobs"] == 0
        assert st["p95_latency_ms"] >= 0.0
        assert len(st["worker_slots"]) == 2
        assert plugin.status_summary() == st
    finally:
        plugin.close()


def test_disabled_plugin_rejects_run_job() -> None:
    plugin = SymExecPlugin(SymExecPluginConfig(enabled=False))
    with pytest.raises(ToolInputError):
        asyncio.run(plugin.run_job("simplify_mba", {"expr": "x + 0"}))


def test_circuit_breaker_failover_and_timeout_does_not_trip_breaker(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=2)
    clock = _FakeClock()

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body.get("force_timeout"):
                raise httpx.ReadTimeout("solver timed out")
            if slot.worker_id == "worker-1":
                return httpx.Response(500, json={"error": "internal_error"})
            return httpx.Response(200, json={"ok": True, "verdict": "SAT"})

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        breaker_threshold=2,
        breaker_cooldown_seconds=60.0,
        clock=clock,
        transport_factory=transport_factory,
    )
    try:
        # First call hits worker-1 (500) -> fails over to worker-2 (200)
        res1 = asyncio.run(plugin.run_job("solve_constraints", {"constraints": ["x == 1"]}))
        assert res1["ok"] is True
        assert res1["worker_id"] == "worker-2"

        # Second call hits worker-2 (rr_index advanced), third hits worker-1 (2nd 500 -> breaker opens!) and fails over
        res2 = asyncio.run(plugin.run_job("solve_constraints", {"constraints": ["x == 1"]}))
        assert res2["ok"] is True
        res3 = asyncio.run(plugin.run_job("solve_constraints", {"constraints": ["x == 1"]}))
        assert res3["ok"] is True and res3["worker_id"] == "worker-2"

        slots = {s.worker_id: s for s in plugin.discover_workers()}
        assert slots["worker-1"].breaker.state == "open"
        assert slots["worker-2"].breaker.state == "closed"

        # ReadTimeout on worker-2 returns structured timeout and does NOT open breaker
        to_res = asyncio.run(plugin.run_job("solve_constraints", {"constraints": ["x == 1"], "force_timeout": True}))
        assert to_res["ok"] is False
        assert to_res["status"] == "timeout"
        assert slots["worker-2"].breaker.state == "closed"

        # Health check reports worker-1 unhealthy (circuit_breaker_open)
        hc = asyncio.run(plugin.health_check())
        by_id = {w["worker_id"]: w for w in hc["workers"]}
        assert by_id["worker-1"]["healthy"] is False
        assert by_id["worker-1"]["reason"] == "circuit_breaker_open"
    finally:
        plugin.close()


def test_all_workers_down_raises_worker_error_and_unavailable(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=1)

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("uds refused")

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir, queue_wait_seconds=0.1),
        breaker_threshold=1,
        transport_factory=transport_factory,
    )
    try:
        with pytest.raises(SymExecWorkerError):
            asyncio.run(plugin.run_job("simplify_mba", {"expr": "x ^ x"}))
        # Breaker is now open on the sole worker -> SymExecUnavailableError
        with pytest.raises(SymExecUnavailableError):
            asyncio.run(plugin.run_job("simplify_mba", {"expr": "x ^ x"}))
    finally:
        plugin.close()


def test_busy_aware_health_check_zero_b9_contradiction(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=2)
    health_probed: list[str] = []

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/health"
            health_probed.append(slot.worker_id)
            return httpx.Response(200, json={"status": "ok", "engine": "z3+capstone+sympy"})

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        transport_factory=transport_factory,
    )
    try:
        slots = {s.worker_id: s for s in plugin.discover_workers()}
        # Mark worker-1 as busy executing a job
        slots["worker-1"].busy = True

        hc = asyncio.run(plugin.health_check(timeout_seconds=1.0))
        # worker-1 MUST NOT be probed over HTTP while busy
        assert health_probed == ["worker-2"]

        by_id = {w["worker_id"]: w for w in hc["workers"]}
        assert by_id["worker-1"]["busy"] is True
        assert by_id["worker-1"]["healthy"] is True
        assert by_id["worker-1"]["status"] == "busy"
        assert by_id["worker-2"]["busy"] is False
        assert by_id["worker-2"]["healthy"] is True
        assert by_id["worker-2"]["status"] == "healthy"

        # Strict reconciliation between stats and per-worker healthy flags
        assert hc["stats"]["workers_total"] == 2
        assert hc["stats"]["workers_healthy"] == 2
        assert hc["stats"]["workers_busy"] == 1
        assert hc["stats"]["workers_unhealthy"] == 0
    finally:
        plugin.close()


def test_cross_loop_concurrency_mcp_and_sandbox_threads(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=2)

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok"})
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"ok": True, "echo_expr": body.get("expr")})

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        transport_factory=transport_factory,
    )
    try:
        sym = build_sym_sandbox_api(plugin)

        def _sync_worker(i: int) -> dict[str, Any]:
            return sym["simplify_mba"](f"x + {i}")

        def _async_worker(i: int) -> dict[str, Any]:
            return asyncio.run(plugin.run_job("simplify_mba", {"expr": f"y + {i}"}))

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [
                pool.submit(_sync_worker if i % 2 == 0 else _async_worker, i)
                for i in range(12)
            ]
            results = [f.result(timeout=10.0) for f in futs]

        assert len(results) == 12
        assert all(r["ok"] is True for r in results)
        # Also verify run_coro_on_symexec_loop works directly
        direct = run_coro_on_symexec_loop(plugin.health_check())
        assert direct["stats"]["workers_healthy"] == 2
    finally:
        plugin.close()


# ------------------------------------------------------------------ Tool & action tests


def test_register_tool_metadata_and_all_actions_with_workspace_autoread(tmp_path: Path) -> None:
    sock_dir = _make_workers_dir(tmp_path, count=1)
    captured_requests: list[dict[str, Any]] = []

    def transport_factory(slot: _SymExecWorkerSlot) -> httpx.AsyncBaseTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(
                    200,
                    json={"status": "ok", "engine": "z3+capstone+sympy", "z3_version": "4.13.0"},
                )
            body = json.loads(request.content.decode("utf-8"))
            captured_requests.append(body)
            act = body["action"]
            if act == "simplify_mba":
                return httpx.Response(
                    200,
                    json={"ok": True, "original": body["expr"], "simplified": "x + y", "proved_equivalent": True},
                )
            if act == "prove_opaque":
                return httpx.Response(200, json={"ok": True, "verdict": "ALWAYS_TAKEN"})
            if act == "solve_path":
                return httpx.Response(200, json={"ok": True, "verdict": "SAT", "witness": {"x0": "0x1337"}})
            if act == "slice_trace":
                return httpx.Response(
                    200,
                    json={"ok": True, "target_reg": body["target_reg"], "simplified": "x0 + x1", "slice_length": 3},
                )
            if act == "solve_indirect":
                return httpx.Response(
                    200,
                    json={
                        "ok": True,
                        "resolved_targets": ["0x402100", "0x402140"],
                        "cases": [{"index": 0, "target": "0x402100"}, {"index": 1, "target": "0x402140"}],
                        "proved_complete": True,
                    },
                )
            if act == "solve_constraints":
                return httpx.Response(200, json={"ok": True, "verdict": "SAT", "solutions": [{"x": "0x10"}]})
            return httpx.Response(400, json={"error": "unknown_action"})

        return httpx.MockTransport(handler)

    plugin = SymExecPlugin(
        SymExecPluginConfig(enabled=True, socket_dir=sock_dir),
        transport_factory=transport_factory,
    )
    workspace = _FakeWorkspace(
        {
            "prog_arm64": (
                "AARCH64:LE:64:v8A",
                {
                    0x401000: bytes.fromhex("e00301aa" * 16),
                    0x410000: bytes.fromhex("0001000040010000"),
                },
                None,
            ),
            "prog_thumb": (
                "ARM:LE:32:v8",
                {0x1000: bytes.fromhex("00bf" * 8)},
                1,
            ),
            "prog_arm": (
                "ARM:LE:32:v8",
                {0x2000: bytes.fromhex("00f020e3" * 4)},
                0,
            ),
            "prog_x64": (
                "x86:LE:64:default",
                {0x5000: bytes.fromhex("4831c0c3")},
                None,
            ),
            "prog_x86": (
                "x86:LE:32:default",
                {0x6000: bytes.fromhex("31c0c3")},
                None,
            ),
        }
    )

    try:
        registry = ToolRegistry()
        register_symexec_plugin_tools(registry, plugin=plugin, workspace=workspace)
        defn = registry.get("sym_analyze")
        assert defn is not None
        assert defn.group == "symexec"
        assert defn.execution_lane == "control"
        assert defn.scope == "workspace"
        assert defn.annotations is not None
        assert defn.annotations.readOnlyHint is True

        # 1. help
        help_res = asyncio.run(defn.handler(action="help"))
        assert help_res["ok"] is True
        assert set(help_res["actions"].keys()) == {
            "simplify_mba",
            "prove_opaque",
            "solve_path",
            "slice_trace",
            "solve_indirect",
            "solve_constraints",
            "flip_branch",
            "status",
            "help",
        }

        # 2. status
        status_res = asyncio.run(defn.handler(action="status"))
        assert status_res["ok"] is True
        assert status_res["stats"]["workers_healthy"] == 1
        assert "p95_latency_ms" in status_res["stats"]

        # 3. simplify_mba
        mba_res = asyncio.run(
            defn.handler(
                action="simplify_mba",
                args={"expr": "(x ^ y) + 2 * (x & y)", "bitwidth": 64, "vars": ["x", "y"]},
            )
        )
        assert mba_res["simplified"] == "x + y"
        assert mba_res["proved_equivalent"] is True

        # 4. prove_opaque via Ghidra workspace auto-read across all 5 arches
        for pid, addr, length, expected_arch in (
            ("prog_arm64", "0x401000", 16, "arm64"),
            ("prog_thumb", "0x1000", 8, "thumb"),
            ("prog_arm", "0x2000", 8, "arm"),
            ("prog_x64", "0x5000", 4, "x86_64"),
            ("prog_x86", "0x6000", 3, "x86"),
        ):
            captured_requests.clear()
            op_res = asyncio.run(
                defn.handler(action="prove_opaque", program_id=pid, address=addr, length=length)
            )
            assert op_res["verdict"] == "ALWAYS_TAKEN"
            assert captured_requests[-1]["arch"] == expected_arch
            assert captured_requests[-1]["base_addr"] == addr
            assert len(bytes.fromhex(captured_requests[-1]["code_hex"])) == length

        # 5. solve_path via explicit code_hex + arch
        captured_requests.clear()
        sp_res = asyncio.run(
            defn.handler(
                action="solve_path",
                args={
                    "code_hex": "e00301aa",
                    "arch": "aarch64",
                    "symbolic_vars": ["x0"],
                    "target_constraints": ["x0 == 0x1337"],
                },
            )
        )
        assert sp_res["verdict"] == "SAT"
        assert captured_requests[-1]["arch"] == "arm64"
        assert captured_requests[-1]["symbolic_vars"] == ["x0"]

        # 6. slice_trace via trace list AND via program_id+address
        captured_requests.clear()
        st1 = asyncio.run(
            defn.handler(
                action="slice_trace",
                args={
                    "target_reg": "x0",
                    "trace": [{"address": "0x1000", "mnemonic": "add", "op_str": "x0, x0, x1"}],
                },
            )
        )
        assert st1["ok"] is True
        assert "trace" in captured_requests[-1]

        captured_requests.clear()
        st2 = asyncio.run(
            defn.handler(
                action="slice_trace",
                program_id="prog_arm64",
                address="0x401000",
                length=16,
                args={"target_reg": "x0"},
            )
        )
        assert st2["ok"] is True
        assert captured_requests[-1]["arch"] == "arm64"
        assert len(bytes.fromhex(captured_requests[-1]["code_hex"])) == 16

        # 7. solve_indirect with Ghidra auto-read of BOTH code and jump table
        captured_requests.clear()
        si_res = asyncio.run(
            defn.handler(
                action="solve_indirect",
                program_id="prog_arm64",
                address="0x401000",
                length=16,
                args={
                    "target_reg": "x14",
                    "index_reg": "w8",
                    "index_range": [0, 1],
                    "table_address": "0x410000",
                    "table_size": 8,
                    "entry_size": 4,
                    "signed": True,
                },
            )
        )
        assert si_res["proved_complete"] is True
        assert captured_requests[-1]["table_hex"] == "0001000040010000"
        assert captured_requests[-1]["table_base"] == "0x410000"
        assert captured_requests[-1]["index_range"] == [0, 1]

        # 8. solve_constraints
        captured_requests.clear()
        sc_res = asyncio.run(
            defn.handler(
                action="solve_constraints",
                args={"vars": {"x": 32}, "constraints": ["x == 16"], "bitwidth": 32, "max_solutions": 2},
            )
        )
        assert sc_res["verdict"] == "SAT"
        assert captured_requests[-1]["max_solutions"] == 2

        # 9. sym.* sandbox API covers all read-only methods synchronously
        sym = build_sym_sandbox_api(plugin, workspace=workspace)
        assert set(sym.keys()) >= {
            "simplify_mba",
            "prove_opaque",
            "solve_path",
            "slice_trace",
            "solve_indirect",
            "solve_constraints",
            "status",
        }
        assert sym["simplify_mba"]("(x ^ y) + 2 * (x & y)")["simplified"] == "x + y"
        assert sym["prove_opaque"]("prog_arm64", "0x401000", length=8)["verdict"] == "ALWAYS_TAKEN"
        assert sym["solve_path"]("prog_arm64", "0x401000", length=8, target_constraints=["x0 == 0x1337"])["verdict"] == "SAT"
        assert sym["slice_trace"]("x0", program_id="prog_arm64", address="0x401000", length=8)["ok"] is True
        assert sym["solve_indirect"]("prog_arm64", "0x401000", length=8, target_reg="x14", table_address="0x410000", table_size=8)["proved_complete"] is True
        assert sym["solve_constraints"](["x == 16"], vars={"x": 32}, bitwidth=32)["verdict"] == "SAT"
        assert sym["status"]()["stats"]["workers_healthy"] == 1
    finally:
        plugin.close()


def test_input_validation_errors(tmp_path: Path) -> None:
    plugin = SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=tmp_path))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="nonexistent"))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="simplify_mba", args={"expr": ""}))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="simplify_mba", args={"expr": "x", "bitwidth": 128}))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="prove_opaque", args={}))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="prove_opaque", args={"code_hex": "zz", "arch": "arm64"}))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="slice_trace", args={"target_reg": ""}))
    with pytest.raises(ToolInputError):
        asyncio.run(_dispatch_symexec_action(plugin=plugin, action="solve_constraints", args={"constraints": []}))
