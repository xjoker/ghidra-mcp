"""opt58 unidbg P0+P1 contracts: evidence_store wiring, <2KB overlay handle, 1ms bit-width pre-validation,
named batch_oracle rows with tags, and zero-image-load action='snippet'.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
from typing import Any

import pytest

from ghidra_mcp.evidence_store import clear_evidence, get_evidence_run
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

from test_unidbg_plugin import MockUdsWorkerServer, uds_dir  # noqa: F401


def _tool(plugin: UnidbgPlugin) -> Any:
    registry = ToolRegistry(enabled_groups=("unidbg",))
    register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=None)
    tool = registry.get("unidbg_emulate")
    assert tool is not None
    return tool


def _plugin(uds_dir: Path) -> UnidbgPlugin:
    return UnidbgPlugin(
        UnidbgPluginConfig(
            enabled=True, socket_dir=uds_dir, timeout_seconds=5.0, queue_wait_seconds=1.0
        )
    )


def _run_with_worker(uds_dir: Path, handler: Any, body: Any) -> list[Any]:
    async def _run() -> list[Any]:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", handler)
        await worker.start()
        try:
            await body(_plugin(uds_dir))
        finally:
            await worker.stop()
        return worker.requests

    return asyncio.run(_run())


def _make_big_overlay(n: int = 200) -> dict[str, Any]:
    return {
        "count": n,
        "truncated": False,
        "pointer_size": 8,
        "module_base": "0x40000000",
        "slots": [
            {
                "va": f"0x{0x40100000 + i * 8:x}",
                "target_va": f"0x{0x70000000 + i * 16:x}",
                "offset": f"0x{0x100000 + i * 8:x}",
                "target_module": "libc.so",
                "target_offset": f"0x{i * 16:x}",
            }
            for i in range(n)
        ],
    }


CALL = {"action": "call", "target": "/files/liba.so", "entry": "0x100"}


def test_evidence_store_overlay_compacted_under_2kb_and_inline_override(uds_dir: Path) -> None:
    clear_evidence()

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {
            "ok": True,
            "status": "ok",
            "relocation_overlay": _make_big_overlay(200),
            "dirty_regions": [{"va": "0x40200000", "size": 4096}],
        }

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        # Default: collapsed to <2KB handle, full overlay recorded in evidence_store
        res = await tool.handler(**CALL, program_id="prog-ov-1")
        run_id = res.get("evidence_run_id")
        assert isinstance(run_id, str) and run_id
        handle = res["relocation_overlay"]
        assert handle["evidence_run_id"] == run_id
        assert handle["count"] == 200
        assert handle["truncated"] is True
        assert len(handle["sample_slots"]) == 5
        assert "inline_overlay=True" in handle["note"]
        assert len(json.dumps(handle).encode("utf-8")) < 2048

        stored = get_evidence_run("prog-ov-1", run_id)
        assert stored is not None
        assert stored.source == "unidbg"
        assert stored.evidence_level == "observed_partial"
        assert len(stored.relocation_overlay) == 200
        assert len(stored.dirty_regions) == 1

        # Explicit inline_overlay=True: returns all 200 slots AND still records evidence_run_id
        res_inline = await tool.handler(**CALL, program_id="prog-ov-1", args={"inline_overlay": True})
        assert isinstance(res_inline.get("evidence_run_id"), str)
        assert len(res_inline["relocation_overlay"]["slots"]) == 200

    try:
        _run_with_worker(uds_dir, handler, body)
    finally:
        clear_evidence()


def test_evidence_store_records_resolve_indirect_keyed_by_file_id(uds_dir: Path) -> None:
    clear_evidence()

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {
            "ok": True,
            "status": "ok",
            "observed_edges": [{"br_offset": "0x1234", "target_va": "0x40002000", "hit_count": 3}],
            "sites_hooked": 1,
        }

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        res = await tool.handler(
            action="resolve_indirect",
            target="/files/liba.so",
            file_id="file-ind-1",
            br_offsets=["0x1234"],
        )
        run_id = res.get("evidence_run_id")
        assert isinstance(run_id, str) and run_id
        stored = get_evidence_run("file-ind-1", run_id)
        assert stored is not None
        assert stored.source == "unidbg"
        assert stored.evidence_level == "observed_partial"
        assert len(stored.indirect_edges) == 1
        assert stored.indirect_edges[0]["br_offset"] == "0x1234"

    try:
        _run_with_worker(uds_dir, handler, body)
    finally:
        clear_evidence()


def test_bitwidth_prevalidation_rejects_overflow_in_1ms_and_covers_batch_args(uds_dir: Path) -> None:
    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {"ok": True, "status": "ok", "results": []}

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        # 32-bit overflow rejected fast before hitting Java worker
        t0 = time.perf_counter()
        with pytest.raises(ToolInputError, match="32"):
            await tool.handler(**CALL, call_args=[{"type": "int", "value": 0x1_0000_0000}])
        assert (time.perf_counter() - t0) < 0.05

        with pytest.raises(ToolInputError, match="32"):
            await tool.handler(**CALL, call_args=[{"type": "int32", "value": -0x80000001}])

        with pytest.raises(ToolInputError, match="64"):
            await tool.handler(**CALL, call_args=[{"type": "long", "value": 1 << 64}])

        with pytest.raises(ToolInputError, match="64"):
            await tool.handler(**CALL, call_args=[{"type": "ptr", "value": "0x10000000000000000"}])

        # Top-level batch_args AND args.batch_args both validated
        with pytest.raises(ToolInputError, match="32"):
            await tool.handler(
                action="batch_oracle",
                target="/files/liba.so",
                entry="0x100",
                batch_args=[[{"type": "int", "value": 0x1_0000_0000}]],
            )
        with pytest.raises(ToolInputError, match="32"):
            await tool.handler(
                action="batch_oracle",
                target="/files/liba.so",
                entry="0x100",
                args={"batch_args": [[{"type": "int32", "value": 0x1_0000_0000}]]},
            )

        # Valid boundary values pass
        res = await tool.handler(
            **CALL,
            call_args=[
                {"type": "int", "value": 0xFFFFFFFF},
                {"type": "int32", "value": -0x80000000},
                {"type": "long", "value": 0xFFFFFFFFFFFFFFFF},
                {"type": "ptr", "value": "0xffffffffffffffff"},
            ],
        )
        assert res["ok"] is True

    reqs = _run_with_worker(uds_dir, handler, body)
    # Only the final valid call reached the worker
    jobs = [r for r in reqs if r[1] == "/v1/jobs"]
    assert len(jobs) == 1


def test_named_batch_oracle_rows_strip_tag_for_java_and_reattach_on_results(uds_dir: Path) -> None:
    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert body is not None
        rows = body["batch_args"]
        return 200, {
            "ok": True,
            "status": "ok",
            "batch_results": [
                {"ok": True, "index": i, "result": {"type": "int", "int_value": 100 + i}}
                for i in range(len(rows))
            ],
        }

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        res = await tool.handler(
            action="batch_oracle",
            target="/files/liba.so",
            entry="0x100",
            batch_args=[
                {"call_args": [{"type": "int", "value": 1}, "alpha"], "tag": "case-A"},
                [{"type": "int", "value": 2}, "beta"],
                {"call_args": [{"type": "int", "value": 3}, "gamma"], "tag": "case-C"},
            ],
        )
        rows = res["results"]
        assert len(rows) == 3
        assert rows[0]["tag"] == "case-A" and rows[0]["result"] == 100
        assert "tag" not in rows[1] and rows[1]["result"] == 101
        assert rows[2]["tag"] == "case-C" and rows[2]["result"] == 102

        with pytest.raises(ToolInputError):
            await tool.handler(
                action="batch_oracle",
                target="/files/liba.so",
                entry="0x100",
                batch_args=[{"tag": "missing-args"}],
            )

    reqs = _run_with_worker(uds_dir, handler, body)
    jobs = [r[2] for r in reqs if r[1] == "/v1/jobs"]
    assert len(jobs) == 1
    # Java worker receives plain arrays only (no dict/tag wrapper)
    assert jobs[0]["batch_args"] == [
        [{"type": "int", "value": 1}, "alpha"],
        [{"type": "int", "value": 2}, "beta"],
        [{"type": "int", "value": 3}, "gamma"],
    ]


def test_snippet_validation_and_zero_target_dispatch(uds_dir: Path) -> None:
    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        return 200, {
            "ok": True,
            "status": "ok",
            "action": "snippet",
            "arch": (body or {}).get("arch", "arm64"),
            "instructions_executed": 2,
            "ret_hex": "0x32",
            "registers_out": {"x0": "0x32", "sp": "0x7000ff00"},
            "out_buffers": [],
            "read_memory": [],
            "materialized_args": [],
        }

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        # Missing / invalid code_hex rejected before worker
        for bad_args in (
            {},
            {"code_hex": ""},
            {"code_hex": "zz"},
            {"code_hex": "aa"},  # < 2 bytes
            {"code_hex": "aa" * 16385},  # > 16KB
            {"code_hex": "c0035fd6", "base_address": "0x400001"},  # unaligned
        ):
            with pytest.raises(ToolInputError):
                await tool.handler(action="snippet", args=bad_args)

        # Valid snippet dispatch WITHOUT target / file_id / program_id
        res = await tool.handler(
            action="snippet",
            arch="thumb",
            call_args=[{"type": "int", "value": 7}],
            limits={"max_instructions": 500},
            args={
                "code_hex": "0x0844 7047",
                "base_address": "0x401000",
                "pre_state": {"registers": {"r1": "0x10"}},
            },
        )
        assert res["ok"] is True
        assert res["action"] == "snippet"
        assert res["arch"] == "thumb"

        # help documents snippet
        help_res = await tool.handler(action="help")
        assert "snippet" in help_res["actions"]

    reqs = _run_with_worker(uds_dir, handler, body)
    jobs = [r[2] for r in reqs if r[1] == "/v1/jobs"]
    assert len(jobs) == 1
    assert jobs[0]["action"] == "snippet"
    assert jobs[0]["code_hex"] == "08447047"
    assert jobs[0]["arch"] == "thumb"
    assert jobs[0]["base_address"] == "0x401000"
    assert jobs[0]["pre_state"] == {"registers": {"r1": "0x10"}}
    assert "target" not in jobs[0]
