from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.trace_folder import fold_trace_to_pseudocode
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

from test_unidbg_plugin import MockUdsWorkerServer, _make_elf_header, uds_dir  # noqa: F401


def _t(rows: list[tuple[str, str]], base: int = 0x1000) -> list[dict[str, Any]]:
    return [{"address": hex(base + 4 * i), "mnemonic": m, "op_str": o} for i, (m, o) in enumerate(rows)]


def test_cff_dispatcher_and_prologue_stripped() -> None:
    trace = _t(
        [
            ("stp", "x29, x30, [sp, #-0x20]!"),
            ("stp", "x19, x20, [sp, #0x10]"),
            ("movz", "w8, #0x1234"),
            ("cmp", "w8, w9"),
            ("b.eq", "#0x2000"),
            ("csel", "w8, w10, w11, ne"),
            ("cmp", "w8, #5"),
            ("b", "#0x3000"),
            ("cbz", "x0, #0x4000"),
            ("br", "x8"),
            ("ldp", "x19, x20, [sp, #0x10]"),
            ("ldp", "x29, x30, [sp], #0x20"),
            ("ret", ""),
        ]
    )
    r = fold_trace_to_pseudocode(trace)
    assert r["stats"]["raw_insns"] == 13
    assert r["stats"]["dispatcher_insns_stripped"] >= 9
    assert r["lines"] == ["return x0"]
    assert r["truncated"] is False


def test_adrp_add_and_movz_movk_folding() -> None:
    trace = _t(
        [
            ("adrp", "x8, #0x11a850000"),
            ("add", "x8, x8, #0x10"),
            ("movz", "x1, #0xbeef"),
            ("movk", "x1, #0xdead, lsl #16"),
            ("orr", "x2, x1, #0xf0000000"),
            ("str", "x1, [x0, #8]"),
            ("str", "x8, [x0]"),
        ]
    )
    r = fold_trace_to_pseudocode(trace)
    assert "*(u64*)(x0 + 0x8) = 0xdeadbeef" in r["lines"]
    assert "*(u64*)(x0) = 0x11a850010" in r["lines"]
    assert r["stats"]["constants_folded"] >= 5


def test_stack_slot_tracking() -> None:
    trace = _t(
        [
            ("sub", "sp, sp, #0x30"),
            ("mov", "w8, #0x1234"),
            ("str", "w8, [sp, #0x20]"),
            ("ldr", "w9, [sp, #0x20]"),
            ("str", "w9, [x0, #0x10]"),
            ("ldr", "x10, [sp, #0x8]"),
            ("str", "x10, [x1]"),
        ]
    )
    r = fold_trace_to_pseudocode(trace)
    assert "*(u32*)(sp + 0x20) = 0x1234" in r["lines"]
    assert "*(u32*)(x0 + 0x10) = 0x1234" in r["lines"]
    assert "v1 = *(u64*)(sp + 0x8)" in r["lines"]
    assert "*(u64*)(x1) = v1" in r["lines"]


def test_tap_hook_inlined() -> None:
    trace = _t(
        [
            ("movz", "x0, #0x1"),
            ("mov", "w2, #5"),
            ("bl", "#0x10362c848"),
        ]
    )
    hooks = [
        {
            "address": "0x10362c848",
            "kind": "tap",
            "args": {"x0": 0x11A850000, "x2": 5},
            "ptr_previews": {"x0": {"hex": "2222"}},
        }
    ]
    r = fold_trace_to_pseudocode(trace, hook_events=hooks)
    assert r["stats"]["calls_inlined"] == 1
    assert "call 0x10362c848(x0=0x11a850000 /* hex:2222 */, x2=5)" in r["lines"][0]
    # no hook -> still a call line from register state
    r2 = fold_trace_to_pseudocode(trace)
    assert "call 0x10362c848(x0=0x1, x2=0x5)" in r2["lines"][0]
    assert r2["stats"]["calls_inlined"] == 0


def test_arm32_basic() -> None:
    trace = _t(
        [
            ("push", "{r4, r5, lr}"),
            ("movw", "r0, #0x5678"),
            ("movt", "r0, #0x1234"),
            ("str", "r0, [r1, #4]"),
            ("pop", "{r4, r5, pc}"),
        ]
    )
    r = fold_trace_to_pseudocode(trace, arch="arm32")
    assert r["lines"][0] == "*(u32*)(r1 + 0x4) = 0x12345678" or "0x12345678" in r["lines"][0]
    assert r["lines"][-1].startswith("return")


def test_max_lines_truncation() -> None:
    trace = _t([("str", "x1, [x0, #8]")] * 50)
    r = fold_trace_to_pseudocode(trace, max_lines=10)
    assert len(r["lines"]) == 10 and r["truncated"] is True
    assert len(fold_trace_to_pseudocode(trace, max_lines=9999)["lines"]) == 50


def _run_plugin(uds: Path, tmp_path: Path, handler: Any, calls: Any) -> None:
    store = FileStore(tmp_path / "store")
    stored = store.add_export("libf.so", lambda s: s.write(_make_elf_header(bits=64, machine=183)))

    async def _run() -> None:
        worker = MockUdsWorkerServer(uds / "w1.sock", handler)
        await worker.start()
        try:
            plugin = UnidbgPlugin(
                UnidbgPluginConfig(enabled=True, socket_dir=uds, timeout_seconds=5.0, queue_wait_seconds=1.0)
            )
            registry = ToolRegistry(enabled_groups=("unidbg",))
            register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
            tool = registry.get("unidbg_emulate")
            assert tool is not None
            await calls(tool, stored.file_id)
        finally:
            await worker.stop()

    asyncio.run(_run())


def test_plugin_fold_trace_and_dump_relocated_data(tmp_path: Path, uds_dir: Path) -> None:  # noqa: F811
    seen: list[dict[str, Any]] = []

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        assert isinstance(body, dict)
        seen.append(body)
        return 200, {
            "ok": True,
            "status": "ok",
            "deterministic_env_applied": True,
            "relocation_overlay": {"count": 1},
            "trace": _t([("movz", "x0, #0x7"), ("str", "x0, [x1]")]),
        }

    async def calls(tool: Any, fid: str) -> None:
        res = await tool.handler(
            action="trace",
            file_id=fid,
            entry="0x1000",
            args={"fold_trace": True, "fold_max_lines": 50, "dump_relocated_data": True},
        )
        assert res["folded_trace"]["lines"] == ["*(u64*)(x1) = 0x7"]
        assert res["deterministic_env_applied"] is True
        assert res["relocation_overlay"] == {"count": 1}
        assert seen[-1]["dump_relocated_data"] is True
        plain = await tool.handler(action="trace", file_id=fid, entry="0x1000")
        assert "folded_trace" not in plain
        for bad in ({"fold_trace": "yes"}, {"dump_relocated_data": 1}, {"fold_max_lines": 0}):
            with pytest.raises(ToolInputError):
                await tool.handler(action="trace", file_id=fid, entry="0x1000", args=bad)
        helped = await tool.handler(action="help")
        assert "fold_trace" in str(helped) and "dump_relocated_data" in str(helped)

    _run_plugin(uds_dir, tmp_path, handler, calls)


def test_batch_oracle_item_mapping_preserves_extra_keys() -> None:
    from ghidra_mcp.tools.unidbg_plugin_tools import _normalize_batch_oracle_item

    row = _normalize_batch_oracle_item(
        {"ok": True, "result": {"value": 5, "type": "int"}, "diff_from_row0": [1], "materialized_args": [{"i": 0}]}, 0
    )
    assert row["diff_from_row0"] == [1] and row["materialized_args"] == [{"i": 0}]
