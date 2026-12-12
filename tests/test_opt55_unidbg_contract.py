"""opt55 unidbg contract: parameter validation/pass-through, cache key, unpack ingestion, timeout margin."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.unidbg_plugin_tools import register_unidbg_plugin_tools
from ghidra_mcp.unidbg_plugin import (
    CLIENT_TIMEOUT_MARGIN_SECONDS,
    UnidbgPlugin,
    UnidbgPluginConfig,
    _build_httpx_timeout,
    _build_idempotent_cache_key,
)

from test_unidbg_plugin import MockUdsWorkerServer, uds_dir  # noqa: F401


def _tool(plugin: UnidbgPlugin, store: FileStore | None = None) -> Any:
    registry = ToolRegistry(enabled_groups=("unidbg",))
    register_unidbg_plugin_tools(registry, workspace=None, unidbg_plugin=plugin, file_store=store)
    tool = registry.get("unidbg_emulate")
    assert tool is not None
    return tool


def _plugin(uds_dir: Path, **kw: Any) -> UnidbgPlugin:
    outbox = kw.pop("outbox_dir", None)
    return UnidbgPlugin(
        UnidbgPluginConfig(
            enabled=True, socket_dir=uds_dir, outbox_dir=outbox, timeout_seconds=5.0, queue_wait_seconds=1.0
        ),
        **kw,
    )


def _run_with_worker(uds_dir: Path, handler: Any, body: Any, **plugin_kw: Any) -> list[Any]:
    async def _run() -> list[Any]:
        worker = MockUdsWorkerServer(uds_dir / "w1.sock", handler)
        await worker.start()
        try:
            await body(_plugin(uds_dir, **plugin_kw))
        finally:
            await worker.stop()
        return worker.requests

    return asyncio.run(_run())


def _ok_handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
    return 200, {"ok": True, "status": "ok", "materialized_args": [{"i": 0}], "hook_events": [{"a": "0x10"}]}


CALL = {"action": "call", "target": "/files/liba.so", "entry": "0x100"}


def test_unknown_call_arg_type_and_extra_key_rejected(uds_dir: Path) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        with pytest.raises(ToolInputError, match="type"):
            await tool.handler(**CALL, call_args=[{"type": "float128", "value": 1}])
        with pytest.raises(ToolInputError, match="未知键"):
            await tool.handler(**CALL, args={"bogus_key": 1})

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    assert not [r for r in reqs if r[1] == "/v1/jobs"]


def test_buffer_bytes_out_buf_prefill_accepted_and_normalized(uds_dir: Path) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        res = await tool.handler(
            **CALL,
            call_args=[
                {"type": "buffer", "hex": "0x0102"},
                {"type": "bytes", "base64": "AQID"},
                {"type": "out_buf", "value_b64": "AQID"},
                {"type": "out_buf", "size": 8},
                {"type": "null"},
                {"type": "jstringarray", "elements": ["a"]},
            ],
        )
        assert res["materialized_args"] == [{"i": 0}]
        assert res["hook_events"] == [{"a": "0x10"}]
        with pytest.raises(ToolInputError):
            await tool.handler(**CALL, call_args=[{"type": "buffer"}])
        with pytest.raises(ToolInputError):
            await tool.handler(**CALL, call_args=[{"type": "out_buf", "hex": "zz"}])

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    args = [r[2] for r in reqs if r[1] == "/v1/jobs"][0]["args"]
    assert args[2] == {"type": "out_buf", "value_hex": "010203", "size": 3}
    assert args[3] == {"type": "out_buf", "size": 8}


def test_dump_address_size_aliases_normalized(uds_dir: Path) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        await tool.handler(action="dump", target="/files/liba.so", args={"dump_address": "0x2000", "dump_size": 16})
        await tool.handler(action="dump", target="/files/liba.so", args={"address": 4096, "size": 32})
        with pytest.raises(ToolInputError):
            await tool.handler(action="dump", target="/files/liba.so", args={"address": "0x10", "size": 0})

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    jobs = [r[2] for r in reqs if r[1] == "/v1/jobs"]
    assert (jobs[0]["address"], jobs[0]["size"]) == ("0x2000", 16)
    assert (jobs[1]["address"], jobs[1]["size"]) == ("0x1000", 32)


def test_pre_state_memory_writes_native_hooks_validated_and_forwarded(uds_dir: Path) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin)
        await tool.handler(
            **CALL,
            args={
                "memory_writes": [{"address": "0x1000", "hex": "aabb"}],
                "pre_state": {"registers": {"X0": 5}, "memory_writes": [{"address": 8, "value_b64": "AQ=="}]},
                "native_hooks": {"skip": [{"address": "0x20"}, 0x24], "replace": [{"address": 1, "return_value": 7}]},
                "thumb": True,
                "deterministic_env": True,
            },
        )
        for bad in (
            {"memory_writes": [{"address": "0x1"}]},
            {"memory_writes": [{"address": "0x1", "hex": "aa", "junk": 1}]},
            {"pre_state": {"nope": 1}},
            {"native_hooks": {"nope": []}},
            {"native_hooks": {"tap": [{"x": 1}]}},
            {"thumb": "yes"},
        ):
            with pytest.raises(ToolInputError):
                await tool.handler(**CALL, args=bad)

    reqs = _run_with_worker(uds_dir, _ok_handler, body)
    job = [r[2] for r in reqs if r[1] == "/v1/jobs"][0]
    assert job["memory_writes"] == [{"address": "0x1000", "value_hex": "aabb"}]
    assert job["pre_state"]["registers"] == {"x0": "0x5"}
    assert job["pre_state"]["memory_writes"] == [{"address": "0x8", "value_hex": "01"}]
    assert job["native_hooks"] == [
        {"address": "0x1", "action": "replace", "ret_value": 7},
        {"address": "0x20", "action": "skip"},
        {"address": "0x24", "action": "skip"},
    ]
    assert job["thumb"] is True and job["deterministic_env"] is True


def test_help_lists_schema_constants(uds_dir: Path) -> None:
    async def body(plugin: UnidbgPlugin) -> None:
        res = await _tool(plugin).handler(action="help")
        schema = res["argument_conventions"]["schema"]
        assert "out_buf" in schema["call_args_types"] and "pre_state" in schema["args_keys"]
        assert schema["native_hooks_kinds"] == ["replace", "tap", "set", "skip"]

    _run_with_worker(uds_dir, _ok_handler, body)


def test_cache_key_differentiates_limits_and_pre_state() -> None:
    base = {"action": "unpack", "target": "t", "arch": "arm64", "platform": "android"}
    k = lambda **kw: _build_idempotent_cache_key({**base, **kw}, sha256="a" * 64)  # noqa: E731
    assert k(limits={"max_instructions": 10}) != k(limits={"max_instructions": 1000})
    assert k(limits={"timeout_ms": 1}) != k(limits={"timeout_ms": 2})
    assert k(pre_state={"registers": {"x0": "0x1"}}) != k(pre_state={"registers": {"x0": "0x2"}})
    assert k(backend="dynarmic") != k(backend="unicorn2")
    assert k(thumb=True) != k(thumb=False)
    assert k(memory_writes=[1]) != k(memory_writes=[2])
    assert k(native_hooks={"skip": [1]}) != k(native_hooks={})
    assert k(deterministic_env=True) != k()
    assert k(limits={"max_instructions": 10}) == k(limits={"max_instructions": 10})


def test_higher_limits_retry_not_served_from_truncated_cache(uds_dir: Path) -> None:
    n = {"c": 0}

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        n["c"] += 1
        return 200, {"ok": True, "status": "ok", "seq": n["c"]}

    async def body(plugin: UnidbgPlugin) -> None:
        spec = {"action": "unpack", "target": "/f/a.so", "arch": "arm64", "platform": "android"}
        sha = "e" * 64
        a = await plugin.execute_job({**spec, "limits": {"max_instructions": 10}}, sha256=sha)
        b = await plugin.execute_job({**spec, "limits": {"max_instructions": 10}}, sha256=sha)
        c = await plugin.execute_job({**spec, "limits": {"max_instructions": 10**6}}, sha256=sha)
        assert a["seq"] == b["seq"] == 1 and c["seq"] == 2

    _run_with_worker(uds_dir, handler, body, cache_ttl_seconds=60.0, cache_max_entries=16)


def test_unpack_outbox_ingested_before_cache_and_singleflight(tmp_path: Path, uds_dir: Path) -> None:
    outbox = tmp_path / "outbox"
    outbox.mkdir()
    store = FileStore(tmp_path / "store")
    posts = {"n": 0}

    def handler(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        posts["n"] += 1
        (outbox / "unpacked.bin").write_bytes(b"UNPACKED")
        return 200, {"ok": True, "status": "ok", "dump_path": "/outbox/unpacked.bin"}

    async def body(plugin: UnidbgPlugin) -> None:
        tool = _tool(plugin, store)
        results = await asyncio.gather(*(tool.handler(action="unpack", target="/files/liba.so") for _ in range(6)))
        later = await tool.handler(action="unpack", target="/files/liba.so")
        ids = {r["file_id"] for r in [*results, later]}
        assert len(ids) == 1 and all(r.get("ingested_files") for r in [*results, later])
        assert store.blob_path(ids.pop()).read_bytes() == b"UNPACKED"
        assert posts["n"] == 1
        assert not (outbox / "unpacked.bin").exists()

    _run_with_worker(uds_dir, handler, body, outbox_dir=outbox, cache_ttl_seconds=60.0, cache_max_entries=16)


def test_client_read_timeout_has_margin_and_worker_released(uds_dir: Path) -> None:
    t = _build_httpx_timeout(10.0, read_margin=CLIENT_TIMEOUT_MARGIN_SECONDS)
    assert t.read == 10.0 + CLIENT_TIMEOUT_MARGIN_SECONDS
    assert CLIENT_TIMEOUT_MARGIN_SECONDS > 0

    async def body(plugin: UnidbgPlugin) -> None:
        await plugin.execute_job({"action": "call", "target": "x"}, sha256=None)
        assert all(not s.busy for s in plugin.discover_workers())

    _run_with_worker(uds_dir, _ok_handler, body)
