"""Comprehensive ground-truth, soundness, budget, SAF-48, and E2E tests for coverage_frontier."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from http import HTTPStatus
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.coverage_frontier import (
    ALL_CLASSIFICATION_STATES,
    CoverageProbeConfig,
    EnvBlockEvent,
    FunctionCoverageState,
    StaticProgramMap,
    build_seed_inputs,
    compute_static_reachable_functions,
    extract_frontiers,
    normalize_hit_offsets,
    propagate_env_blocks,
    run_coverage_frontier_probe,
)
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import (
    _dispatch_unidbg_action,
    build_emu_sandbox_api,
    register_unidbg_plugin_tools,
)
from ghidra_mcp.unidbg_plugin import (
    UnidbgPlugin,
    UnidbgPluginConfig,
    requested_or_auto_dynarmic,
)


class _MockUdsHttpServer:
    """Minimal asyncio Unix Domain Socket HTTP/1.1 mock worker server."""

    def __init__(
        self,
        sock_path: Path,
        handler: Callable[[str, str, dict[str, Any] | None], tuple[int, dict[str, Any]]],
    ) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        self.sock_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.sock_path))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.sock_path.unlink(missing_ok=True)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        lines = raw_head.decode("utf-8", errors="replace").split("\r\n")
        parts = lines[0].split(" ")
        method, path = parts[0], (parts[1] if len(parts) > 1 else "/")
        content_length = 0
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
        body_data: dict[str, Any] | None = None
        if content_length > 0:
            raw_body = await reader.readexactly(content_length)
            body_data = json.loads(raw_body.decode("utf-8"))
        self.requests.append((method, path, body_data))
        status_code, resp_body = self.handler(method, path, body_data)
        payload = json.dumps(resp_body, ensure_ascii=False).encode("utf-8")
        reason = HTTPStatus(status_code).phrase
        header = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        writer.write(header + payload)
        await writer.drain()
        writer.close()
        await writer.wait_closed()


@pytest.fixture()
def uds_dir(tmp_path: Path) -> Iterator[Path]:
    candidate = tmp_path / "ipc"
    if len(str(candidate)) <= 80:
        candidate.mkdir(parents=True, exist_ok=True)
        yield candidate
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="cf_") as short_dir:
        yield Path(short_dir)


def _build_ground_truth_static_map() -> StaticProgramMap:
    """Synthetic binary CFG + call-graph covering all 6 function classification states.

    Functions (9 total):
    - 0x1000 entry_main        -> covered
    - 0x1100 helper_covered    -> covered
    - 0x1200 target_flip       -> triggered_by_flip (behind 0x1008 -> 0x1010)
    - 0x1300 env_gated         -> env_blocked (behind 0x1020 missing_jni)
    - 0x1380 env_gated_child   -> env_blocked (transitively via env_gated)
    - 0x1400 dead_orphan       -> unreachable_static
    - 0x1500 opaque_target     -> unsat_opaque (behind 0x1030 -> 0x1038)
    - 0x1580 opaque_child      -> unsat_opaque (transitively via opaque_target)
    - 0x1600 budget_target     -> budget_exhausted (behind 0x1040 -> 0x1048, beyond max_frontier_solves)
    """
    return StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry_main",
                    "is_entry": True,
                    "blocks": [
                        {
                            "offset": "0x1000",
                            "end_offset": "0x1008",
                            "successors": ["0x1008"],
                            "callees": ["0x1100"],
                        },
                        {
                            "offset": "0x1008",
                            "end_offset": "0x1010",
                            "branch_offset": "0x100c",
                            "successors": ["0x1010", "0x1020"],
                            "code_hex": "1f000071e0000054",
                        },
                        {
                            "offset": "0x1010",
                            "end_offset": "0x1020",
                            "successors": ["0x1020"],
                            "callees": ["0x1200"],
                        },
                        {
                            "offset": "0x1020",
                            "end_offset": "0x1030",
                            "branch_offset": "0x102c",
                            "successors": ["0x1028", "0x1030"],
                        },
                        {
                            "offset": "0x1028",
                            "end_offset": "0x1030",
                            "successors": ["0x1030"],
                            "callees": ["0x1300"],
                        },
                        {
                            "offset": "0x1030",
                            "end_offset": "0x1038",
                            "branch_offset": "0x1034",
                            "successors": ["0x1038", "0x1040"],
                            "code_hex": "0800805208000034",
                        },
                        {
                            "offset": "0x1038",
                            "end_offset": "0x1040",
                            "successors": ["0x1040"],
                            "callees": ["0x1500"],
                        },
                        {
                            "offset": "0x1040",
                            "end_offset": "0x1048",
                            "branch_offset": "0x1044",
                            "successors": ["0x1048", "0x1050"],
                            "code_hex": "1f04007140000054",
                        },
                        {
                            "offset": "0x1048",
                            "end_offset": "0x1050",
                            "successors": ["0x1050"],
                            "callees": ["0x1600"],
                        },
                        {
                            "offset": "0x1050",
                            "end_offset": "0x1058",
                            "successors": [],
                        },
                    ],
                },
                {"offset": "0x1100", "name": "helper_covered", "blocks": [{"offset": "0x1100", "end_offset": "0x1110"}]},
                {"offset": "0x1200", "name": "target_flip", "blocks": [{"offset": "0x1200", "end_offset": "0x1220"}]},
                {
                    "offset": "0x1300",
                    "name": "env_gated",
                    "callees": ["0x1380"],
                    "blocks": [{"offset": "0x1300", "end_offset": "0x1320", "callees": ["0x1380"]}],
                },
                {"offset": "0x1380", "name": "env_gated_child", "blocks": [{"offset": "0x1380", "end_offset": "0x1390"}]},
                {"offset": "0x1400", "name": "dead_orphan", "blocks": [{"offset": "0x1400", "end_offset": "0x1420"}]},
                {
                    "offset": "0x1500",
                    "name": "opaque_target",
                    "callees": ["0x1580"],
                    "blocks": [{"offset": "0x1500", "end_offset": "0x1520", "callees": ["0x1580"]}],
                },
                {"offset": "0x1580", "name": "opaque_child", "blocks": [{"offset": "0x1580", "end_offset": "0x1590"}]},
                {"offset": "0x1600", "name": "budget_target", "blocks": [{"offset": "0x1600", "end_offset": "0x1620"}]},
            ],
        }
    )


# ---------------------------------------------------------------------------
# 1. Ground-truth 6-category classification harness (100% accuracy)
# ---------------------------------------------------------------------------


def test_ground_truth_all_six_categories_100_percent_accuracy() -> None:
    static_map = _build_ground_truth_static_map()
    unidbg_calls: list[dict[str, Any]] = []
    sym_calls: list[tuple[str, dict[str, Any]]] = []

    async def _unidbg_runner(spec: dict[str, Any]) -> dict[str, Any]:
        unidbg_calls.append(spec)
        inputs = spec.get("inputs") or []
        # Stage 4 replay check: witness sets x0 == 0x1337
        if (
            len(inputs) == 1
            and isinstance(inputs[0], dict)
            and inputs[0].get("pre_state", {}).get("registers", {}).get("x0") == "0x1337"
        ):
            return {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
                "snapshot_mode": "full_mem_snapshot",
                "rounds_executed": 1,
                "hit_block_offsets": ["0x1000", "0x1008", "0x1010", "0x1200", "0x1020", "0x1050"],
                "hit_edge_count": 5,
                "env_blocks": [],
                "round_results": [{"round_index": 0, "ok": True, "new_blocks": 2}],
                "truncated": False,
            }
        # Stage 1 initial run: hits entry_main spine + helper_covered, encounters missing_jni at 0x1024 (inside block 0x1020)
        return {
            "ok": True,
            "status": "ok",
            "actual_backend": "unicorn2",
            "snapshot_mode": "full_mem_snapshot",
            "module_base": "0x40000000",
            "module_size": 0x10000,
            "init_ms": 42,
            "exec_ms": 18,
            "rounds_executed": 4,
            "execs_per_sec": 222.2,
            "hit_block_offsets": ["0x1000", "0x1008", "0x1020", "0x1030", "0x1040", "0x1050", "0x1100"],
            "hit_edge_count": 7,
            "new_coverage_inputs": [{"round_index": 0, "input_id": "seed_0", "new_blocks": 7}],
            "env_blocks": [
                {
                    "kind": "missing_jni",
                    "signature_or_path": "com/demo/Bridge->getDeviceSecret()Ljava/lang/String;",
                    "caller_offset": "0x1024",
                    "round_index": 0,
                }
            ],
            "round_results": [{"round_index": 0, "ok": True, "stop_reason": "completed", "new_blocks": 7}],
            "truncated": False,
        }

    async def _symexec_runner(method: str, payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        sym_calls.append((method, payload))
        br = payload.get("branch_address")
        # Frontier 0x1034 (opaque_target + opaque_child -> 2 downstream funcs, sorted before 1-downstream)
        if br == "0x1034":
            return {"ok": True, "status": "unsat"}
        # Frontier 0x100c (target_flip)
        if br == "0x100c":
            return {"ok": True, "status": "sat", "model_regs": {"x0": "0x1337"}}
        # Should never be reached due to max_frontier_solves=2
        return {"ok": True, "status": "unknown"}

    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_unidbg_runner,
            base_spec={"target": "/files/libdemo.so", "arch": "arm64", "entry": "0x1000"},
            static_map=static_map,
            symexec_runner=_symexec_runner,
            config=CoverageProbeConfig(max_frontier_solves=2, solve_timeout_ms=500, total_budget_ms=10_000),
            base_call_args=[{"type": "int", "value": 1}],
        )
    )

    assert report.ok is True
    assert report.budget_exhausted is True
    assert len(sym_calls) == 2  # Exactly capped at max_frontier_solves=2; env_blocked frontier skipped!

    expected_states = {
        0x1000: FunctionCoverageState.COVERED,
        0x1100: FunctionCoverageState.COVERED,
        0x1200: FunctionCoverageState.TRIGGERED_BY_FLIP,
        0x1300: FunctionCoverageState.ENV_BLOCKED,
        0x1380: FunctionCoverageState.ENV_BLOCKED,
        0x1400: FunctionCoverageState.UNREACHABLE_STATIC,
        0x1500: FunctionCoverageState.UNSAT_OPAQUE,
        0x1580: FunctionCoverageState.UNSAT_OPAQUE,
        0x1600: FunctionCoverageState.BUDGET_EXHAUSTED,
    }
    assert set(report.classifications) == set(expected_states)
    for off, expected in expected_states.items():
        actual = report.classifications[off].state
        assert actual == expected, f"Function 0x{off:x} expected {expected}, got {actual}"

    # Exhaustive 6-state count invariant
    assert set(report.summary_counts) == {s.value for s in ALL_CLASSIFICATION_STATES}
    assert sum(report.summary_counts.values()) == len(static_map.functions) == 9
    assert report.summary_counts == {
        "covered": 2,
        "triggered_by_flip": 1,
        "env_blocked": 2,
        "unreachable_static": 1,
        "unsat_opaque": 2,
        "budget_exhausted": 1,
    }

    # Verify exact env_block attribution attached to both env_gated and env_gated_child
    for off in (0x1300, 0x1380):
        evs = report.classifications[off].env_blocks
        assert len(evs) == 1
        assert evs[0].kind == "missing_jni"
        assert evs[0].signature_or_path == "com/demo/Bridge->getDeviceSecret()Ljava/lang/String;"
        assert evs[0].caller_offset == 0x1024

    # Verify witness provenance attached to target_flip
    flip_cls = report.classifications[0x1200]
    assert flip_cls.trigger_witness is not None
    assert flip_cls.trigger_witness["witness_input"]["pre_state"]["registers"]["x0"] == "0x1337"

    # Verify serialized dict shape
    as_dict = report.to_dict()
    assert as_dict["summary"]["confirmed_flips"] == 1
    assert as_dict["summary"]["total_functions"] == 9
    assert as_dict["snapshot_mode"] == "full_mem_snapshot"
    assert as_dict["actual_backend"] == "unicorn2"


# ---------------------------------------------------------------------------
# 2. Soundness: zero false positives when SAT fails replay confirmation
# ---------------------------------------------------------------------------


def test_soundness_sat_without_replay_hit_never_marked_triggered_by_flip() -> None:
    static_map = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {
                            "offset": "0x1000",
                            "end_offset": "0x1008",
                            "branch_offset": "0x1004",
                            "successors": ["0x1008", "0x1010"],
                            "code_hex": "1f000071e0000054",
                        },
                        {"offset": "0x1008", "end_offset": "0x1010", "callees": ["0x2000"]},
                        {"offset": "0x1010", "end_offset": "0x1018"},
                    ],
                },
                {"offset": "0x2000", "name": "secret_branch_fn", "blocks": [{"offset": "0x2000", "end_offset": "0x2010"}]},
            ],
        }
    )

    replay_count = 0

    async def _unidbg_runner(spec: dict[str, Any]) -> dict[str, Any]:
        nonlocal replay_count
        if spec.get("max_rounds") == 1:
            replay_count += 1
            # Replay runs with the SAT witness, but STILL takes the old path (0x1010), NEVER hitting 0x1008/0x2000!
            return {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
                "snapshot_mode": "register_stack_reset",
                "rounds_executed": 1,
                "hit_block_offsets": ["0x1000", "0x1010"],
                "env_blocks": [],
            }
        return {
            "ok": True,
            "status": "ok",
            "actual_backend": "unicorn2",
            "snapshot_mode": "register_stack_reset",
            "rounds_executed": 2,
            "hit_block_offsets": ["0x1000", "0x1010"],
            "env_blocks": [],
        }

    async def _symexec_runner(_method: str, _payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        return {"ok": True, "status": "sat", "suggested_pre_state": {"registers": {"x0": "0xdeadbeef"}}}

    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_unidbg_runner,
            base_spec={"target": "/files/lib.so", "arch": "arm64"},
            static_map=static_map,
            symexec_runner=_symexec_runner,
            config=CoverageProbeConfig(max_frontier_solves=4),
        )
    )

    assert replay_count == 1
    assert len(report.solve_attempts) == 1
    attempt = report.solve_attempts[0]
    assert attempt.solver_status == "sat"
    assert attempt.replay_attempted is True
    assert attempt.replay_confirmed is False
    assert attempt.reason == "replay_target_not_hit"

    # ZERO FALSE POSITIVES: must NOT be triggered_by_flip!
    fn_cls = report.classifications[0x2000]
    assert fn_cls.state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert fn_cls.reason == "sat_replay_unconfirmed"
    assert report.summary_counts["triggered_by_flip"] == 0
    assert report.replay_hit_block_offsets == ()


# ---------------------------------------------------------------------------
# 3. Pure graph functions & iterative multi-hop frontier unlocking
# ---------------------------------------------------------------------------


def test_pure_graph_frontier_extraction_env_propagation_and_dynamic_edges() -> None:
    static_map = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {"offset": "0x1000", "end_offset": "0x1010", "successors": ["0x1010", "0x1020"]},
                        {"offset": "0x1010", "end_offset": "0x1020", "callees": ["0x2000"]},
                        {"offset": "0x1020", "end_offset": "0x1030", "callees": ["0x3000"]},
                    ],
                },
                {"offset": "0x2000", "name": "fn_a", "blocks": [{"offset": "0x2000", "end_offset": "0x2010"}]},
                {"offset": "0x3000", "name": "fn_b", "callees": ["0x3100"], "blocks": [{"offset": "0x3000", "end_offset": "0x3010"}]},
                {"offset": "0x3100", "name": "fn_b_child", "blocks": [{"offset": "0x3100", "end_offset": "0x3110"}]},
                {"offset": "0x4000", "name": "indirect_target", "blocks": [{"offset": "0x4000", "end_offset": "0x4010"}]},
            ],
        }
    )

    # Without dynamic_call_edges, 0x4000 is unreachable
    assert 0x4000 not in compute_static_reachable_functions(static_map)
    # With dynamic indirect call edge 0x1000 -> 0x4000, 0x4000 becomes reachable
    assert 0x4000 in compute_static_reachable_functions(static_map, dynamic_call_edges=[(0x1000, 0x4000)])

    # Hit 0x1000 and 0x1020, where 0x1024 triggers failed_file_open
    env_events = [
        EnvBlockEvent(
            kind="failed_file_open",
            signature_or_path="/data/local/tmp/license.dat",
            caller_offset=0x1024,
            round_index=0,
        )
    ]
    frontiers = extract_frontiers(static_map, [0x1000, 0x1020], env_blocks=env_events)
    assert len(frontiers) == 2
    # Non-env-blocked branch frontier sorted first
    assert frontiers[0].frontier_id == "branch:0x1000->0x1010"
    assert frontiers[0].is_env_blocked is False
    assert frontiers[0].downstream_functions == (0x2000,)

    # Env-blocked callsite frontier sorted second
    assert frontiers[1].frontier_id == "callsite:0x1020->0x3000"
    assert frontiers[1].is_env_blocked is True
    assert frontiers[1].downstream_functions == (0x3000, 0x3100)

    env_map = propagate_env_blocks(static_map, [0x1000, 0x1020], frontiers, env_events)
    assert set(env_map) == {0x3000, 0x3100}
    assert env_map[0x3100][0].signature_or_path == "/data/local/tmp/license.dat"


def test_iterative_concolic_unlocks_nested_second_hop_frontier() -> None:
    static_map = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {"offset": "0x1000", "branch_offset": "0x1004", "successors": ["0x1010"], "code_hex": "1f000071"},
                        {"offset": "0x1010", "callees": ["0x2000"]},
                    ],
                },
                {
                    "offset": "0x2000",
                    "name": "hop1",
                    "blocks": [
                        {"offset": "0x2000", "branch_offset": "0x2004", "successors": ["0x2010"], "code_hex": "1f040071"},
                        {"offset": "0x2010", "callees": ["0x3000"]},
                    ],
                },
                {"offset": "0x3000", "name": "hop2", "blocks": [{"offset": "0x3000"}]},
            ],
        }
    )

    async def _unidbg_runner(spec: dict[str, Any]) -> dict[str, Any]:
        inputs = spec.get("inputs") or []
        reg_x0 = inputs[0].get("pre_state", {}).get("registers", {}).get("x0") if inputs and isinstance(inputs[0], dict) else None
        if reg_x0 == "0x11":
            return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000", "0x1010", "0x2000"]}
        if reg_x0 == "0x22":
            return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000", "0x1010", "0x2000", "0x2010", "0x3000"]}
        return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000"]}

    async def _symexec_runner(_method: str, payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        if payload["branch_address"] == "0x1004":
            return {"ok": True, "status": "sat", "model_regs": {"x0": "0x11"}}
        if payload["branch_address"] == "0x2004":
            return {"ok": True, "status": "sat", "model_regs": {"x0": "0x22"}}
        return {"ok": True, "status": "unsat"}

    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_unidbg_runner,
            base_spec={"target": "/files/lib.so", "arch": "arm64"},
            static_map=static_map,
            symexec_runner=_symexec_runner,
            config=CoverageProbeConfig(max_frontier_solves=4),
        )
    )

    assert report.classifications[0x1000].state == FunctionCoverageState.COVERED
    assert report.classifications[0x2000].state == FunctionCoverageState.TRIGGERED_BY_FLIP
    assert report.classifications[0x3000].state == FunctionCoverageState.TRIGGERED_BY_FLIP
    assert len(report.solve_attempts) == 2
    assert all(a.replay_confirmed for a in report.solve_attempts)


# ---------------------------------------------------------------------------
# 4. Budgets, timeouts, early stop, and seed mutation generation
# ---------------------------------------------------------------------------


def test_per_solve_timeout_and_total_time_budget_enforcement() -> None:
    static_map = StaticProgramMap.from_dict(
        {
            "arch": "arm64",
            "entry_offsets": ["0x1000"],
            "functions": [
                {
                    "offset": "0x1000",
                    "name": "entry",
                    "blocks": [
                        {"offset": "0x1000", "branch_offset": "0x1004", "successors": ["0x1010", "0x1020"]},
                        {"offset": "0x1010", "callees": ["0x2000"]},
                        {"offset": "0x1020", "callees": ["0x3000"]},
                    ],
                },
                {"offset": "0x2000", "name": "slow_fn", "blocks": [{"offset": "0x2000"}]},
                {"offset": "0x3000", "name": "budget_cut_fn", "blocks": [{"offset": "0x3000"}]},
            ],
        }
    )

    async def _unidbg_runner(_spec: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "status": "ok", "hit_block_offsets": ["0x1000"]}

    async def _slow_symexec(_method: str, _payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        await asyncio.sleep(0.5)
        return {"ok": True, "status": "sat", "model_regs": {"x0": "0x1"}}

    # Per-solve timeout = 50ms triggers TimeoutError cleanly
    report = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_unidbg_runner,
            base_spec={"target": "/files/lib.so", "arch": "arm64"},
            static_map=static_map,
            symexec_runner=_slow_symexec,
            config=CoverageProbeConfig(max_frontier_solves=4, solve_timeout_ms=60, total_budget_ms=500),
        )
    )
    assert len(report.solve_attempts) == 2
    assert all(a.solver_status == "timeout" for a in report.solve_attempts)
    assert report.classifications[0x2000].state == FunctionCoverageState.BUDGET_EXHAUSTED
    assert report.classifications[0x3000].state == FunctionCoverageState.BUDGET_EXHAUSTED

    # Synthetic clock exhausting total_budget_ms before solving second frontier
    now = [0.0]

    def _clock() -> float:
        return now[0]

    async def _budget_symexec(_method: str, _payload: dict[str, Any], _timeout: float) -> dict[str, Any]:
        now[0] += 0.6  # Exceeds 500ms total budget after first solve
        return {"ok": True, "status": "unsat"}

    report2 = asyncio.run(
        run_coverage_frontier_probe(
            unidbg_runner=_unidbg_runner,
            base_spec={"target": "/files/lib.so", "arch": "arm64"},
            static_map=static_map,
            symexec_runner=_budget_symexec,
            config=CoverageProbeConfig(max_frontier_solves=4, solve_timeout_ms=500, total_budget_ms=500),
            clock=_clock,
        )
    )
    assert len(report2.solve_attempts) == 1
    assert report2.budget_exhausted is True
    assert report2.classifications[0x2000].state == FunctionCoverageState.UNSAT_OPAQUE
    assert report2.classifications[0x3000].state == FunctionCoverageState.BUDGET_EXHAUSTED


def test_build_seed_inputs_and_normalize_hit_offsets() -> None:
    seeds = build_seed_inputs(
        explicit_inputs=[[{"type": "int", "value": 42}], {"tag": "custom", "args": ["hello"]}],
        base_call_args=[{"type": "int", "value": 7}, {"type": "jstring", "value": "abc"}],
        max_rounds=6,
        enable_seed_mutations=True,
    )
    assert len(seeds) == 6
    assert seeds[0] == {"id": "input_0", "args": [{"type": "int", "value": 42}]}
    assert seeds[1] == {"id": "custom", "args": ["hello"]}
    assert seeds[2]["id"].startswith("mut_")

    no_mut = build_seed_inputs(base_call_args=[1, "x"], max_rounds=8, enable_seed_mutations=False)
    assert no_mut == [{"id": "seed_0", "args": [1, "x"]}]

    assert normalize_hit_offsets(["0x20", 16, "0x10", "ram:00000030", True, None, "not_hex"]) == (16, 32, 48)


# ---------------------------------------------------------------------------
# 5. Malformed input validation & SAF-48 literal-only ToolInputError checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_rounds": 0},
        {"max_rounds": 129},
        {"max_rounds": True},
        {"stall_rounds": -1},
        {"stall_rounds": 200},
        {"max_blocks": 0},
        {"max_edges": 0},
        {"max_env_blocks": 0},
        {"snapshot_mb": 0},
        {"max_frontier_solves": -1},
        {"max_frontier_solves": 33},
        {"solve_timeout_ms": 10},
        {"solve_timeout_ms": 99999},
        {"total_budget_ms": 100},
        {"total_budget_ms": 999999},
        {"snapshot_mode": "invalid_mode"},
        {"symexec_mode": "invalid_mode"},
        {"coverage_include_init": "yes"},
        {"enable_seed_mutations": 1},
    ],
)
def test_config_rejects_invalid_bounds_saf48(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ToolInputError) as exc:
        CoverageProbeConfig(**kwargs)
    msg = str(exc.value)
    assert "/" not in msg and "\\" not in msg


def test_dispatch_rejects_dynarmic_and_malformed_coverage_probe_inputs(tmp_path: Path) -> None:
    sock = tmp_path / "socks"
    sock.mkdir()
    plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=sock))

    with pytest.raises(ToolInputError, match="dynarmic"):
        asyncio.run(
            _dispatch_unidbg_action(
                plugin=plugin,
                workspace=None,
                file_store=None,
                program_open=None,
                action="coverage_probe",
                target="/files/a.so",
                args={"backend": "dynarmic"},
            )
        )

    with pytest.raises(ToolInputError, match="static_map"):
        asyncio.run(
            _dispatch_unidbg_action(
                plugin=plugin,
                workspace=None,
                file_store=None,
                program_open=None,
                action="coverage_probe",
                target="/files/a.so",
                args={"static_map": "not-a-dict"},
            )
        )

    with pytest.raises(ToolInputError, match="inputs"):
        asyncio.run(
            _dispatch_unidbg_action(
                plugin=plugin,
                workspace=None,
                file_store=None,
                program_open=None,
                action="coverage_probe",
                target="/files/a.so",
                args={"inputs": "not-a-list"},
            )
        )


# ---------------------------------------------------------------------------
# 6. End-to-end emulate(action="coverage_probe") + UDS + Facade + Sandbox
# ---------------------------------------------------------------------------


def test_requested_or_auto_dynarmic_excludes_coverage_probe() -> None:
    assert requested_or_auto_dynarmic({"action": "coverage_probe"}) is False
    assert requested_or_auto_dynarmic({"action": "coverage_probe", "backend": "auto"}) is False
    assert requested_or_auto_dynarmic({"action": "call", "backend": "auto"}) is True


def test_e2e_emulate_coverage_probe_via_facade_and_uds_workers(tmp_path: Path, uds_dir: Path) -> None:
    unidbg_socks = uds_dir / "unidbg"
    sym_socks = uds_dir / "sym"
    static_map_dict = {
        "arch": "arm64",
        "entry_offsets": ["0x400"],
        "functions": [
            {
                "offset": "0x400",
                "name": "entry_fn",
                "blocks": [
                    {
                        "offset": "0x400",
                        "end_offset": "0x408",
                        "branch_offset": "0x404",
                        "successors": ["0x408", "0x410"],
                        "code_hex": "1f000071e0000054",
                    },
                    {"offset": "0x408", "end_offset": "0x410", "callees": ["0x500"]},
                    {"offset": "0x410", "end_offset": "0x418"},
                ],
            },
            {"offset": "0x500", "name": "flipped_fn", "blocks": [{"offset": "0x500", "end_offset": "0x510"}]},
            {"offset": "0x600", "name": "dead_fn", "blocks": [{"offset": "0x600", "end_offset": "0x610"}]},
        ],
    }

    def _unidbg_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert method == "POST" and path == "/v1/jobs" and isinstance(body, dict)
        assert body["action"] == "coverage_probe"
        assert body["backend"] == "unicorn2"
        inputs = body.get("inputs") or []
        is_flip = (
            len(inputs) == 1
            and isinstance(inputs[0], dict)
            and inputs[0].get("pre_state", {}).get("registers", {}).get("x0") == "0x2a"
        )
        if is_flip:
            return 200, {
                "ok": True,
                "status": "ok",
                "actual_backend": "unicorn2",
                "snapshot_mode": "full_mem_snapshot",
                "module_base": "0x40000000",
                "module_size": 0x4000,
                "init_ms": 10,
                "exec_ms": 5,
                "rounds_executed": 1,
                "execs_per_sec": 200.0,
                "hit_block_offsets": ["0x400", "0x408", "0x500"],
                "hit_block_count": 3,
                "init_block_count": 0,
                "hit_edge_count": 2,
                "new_coverage_inputs": [{"round_index": 0, "input_id": inputs[0]["id"], "new_blocks": 2}],
                "env_blocks": [],
                "round_results": [{"round_index": 0, "ok": True, "stop_reason": "completed", "new_blocks": 2}],
                "truncated": False,
            }
        return 200, {
            "ok": True,
            "status": "ok",
            "actual_backend": "unicorn2",
            "snapshot_mode": "full_mem_snapshot",
            "module_base": "0x40000000",
            "module_size": 0x4000,
            "init_ms": 12,
            "exec_ms": 8,
            "rounds_executed": len(inputs) or 1,
            "execs_per_sec": 125.0,
            "hit_block_offsets": ["0x400", "0x410"],
            "hit_block_count": 2,
            "init_block_count": 0,
            "hit_edge_count": 1,
            "new_coverage_inputs": [{"round_index": 0, "input_id": "seed_0", "new_blocks": 2}],
            "env_blocks": [],
            "round_results": [{"round_index": 0, "ok": True, "stop_reason": "completed", "new_blocks": 2}],
            "truncated": False,
        }

    def _sym_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        assert method == "POST" and path == "/run" and isinstance(body, dict)
        assert body["action"] == "solve_path"
        return 200, {"ok": True, "status": "sat", "model_regs": {"x0": "0x2a"}}

    async def _run() -> None:
        u_srv = _MockUdsHttpServer(unidbg_socks / "u1.sock", _unidbg_handler)
        s_srv = _MockUdsHttpServer(sym_socks / "worker-1.sock", _sym_handler)
        await u_srv.start()
        await s_srv.start()
        try:
            u_plugin = UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=unidbg_socks, timeout_seconds=10.0))
            s_plugin = SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=sym_socks, timeout_seconds=10.0))
            transfer = FileTransfer(
                store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
                tickets=TransferTickets(ttl_seconds=60),
                public_url="http://127.0.0.1:8765",
                max_upload_bytes=10 * 1024 * 1024,
            )
            public_reg = build_default_registry(
                workspace=SimpleNamespace(resolve_program_id=lambda p: p),  # type: ignore[arg-type]
                analysis_jobs=object(),
                submit_analysis=lambda _jid: None,
                transfer=transfer,
                unidbg_plugin=u_plugin,
                symexec_plugin=s_plugin,
            )
            # Public facade stays strictly <= 9 tools (exact 8: 6 core + analyze + emulate)
            tool_names = [t.name for t in public_reg.enabled_tools()]
            assert len(tool_names) == 8
            assert "emulate" in tool_names

            emulate_handler = public_reg.get("emulate").handler  # type: ignore[union-attr]

            # Help topic works
            help_res = await emulate_handler(action="help", args={"topic": "coverage_probe"})
            assert help_res["topic"] == "coverage_probe"
            assert "action_spec" in help_res

            # Full E2E coverage_probe dispatch via public `emulate` tool
            res = await emulate_handler(
                action="coverage_probe",
                target="/files/libtarget.so",
                entry="0x400",
                call_args=[{"type": "int", "value": 1}],
                args={
                    "static_map": static_map_dict,
                    "max_rounds": 4,
                    "stall_rounds": 2,
                    "max_frontier_solves": 4,
                    "solve_timeout_ms": 1500,
                },
            )
            assert res["ok"] is True
            assert res["action"] == "coverage_probe"
            assert res.get("degraded") is not True  # auto -> unicorn2 must NOT be flagged degraded
            assert res["actual_backend"] == "unicorn2"
            assert res["snapshot_mode"] == "full_mem_snapshot"
            assert res["summary"]["counts"] == {
                "covered": 1,
                "triggered_by_flip": 1,
                "env_blocked": 0,
                "unreachable_static": 1,
                "unsat_opaque": 0,
                "budget_exhausted": 0,
            }
            assert res["summary"]["confirmed_flips"] == 1
            assert set(res["hit_block_offsets"]) == {"0x400", "0x408", "0x410", "0x500"}

            # Also verify sandbox emu.coverage_probe works
            emu_api = build_emu_sandbox_api(u_plugin, None, symexec_plugin=s_plugin)
            assert "coverage_probe" in emu_api

            # And verify internal unidbg_emulate registration works directly too
            reg = ToolRegistry(enabled_groups=("unidbg",), max_default_tools=None)
            register_unidbg_plugin_tools(reg, None, u_plugin, symexec_plugin=s_plugin)
            direct_res = await reg.get("unidbg_emulate").handler(  # type: ignore[union-attr]
                action="coverage_probe",
                target="/files/libtarget.so",
                args={"max_rounds": 2, "stall_rounds": 1},
            )
            assert direct_res["ok"] is True
            assert direct_res["hit_block_offsets"] == ["0x400", "0x410"]
        finally:
            await u_srv.stop()
            await s_srv.stop()

    asyncio.run(_run())
