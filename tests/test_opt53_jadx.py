"""opt53 regressions for JADX warmup decoupling, string search merge, compose mem, and routing skill."""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
import time

import httpx
import pytest

from ghidra_mcp.jadx_plugin import (
    DEFAULT_LOAD_WAIT_SECONDS,
    DEFAULT_WARMING_RETRY_AFTER_SECONDS,
    JadxInstanceError,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
)
from ghidra_mcp.tools.jadx_plugin_tools import _dispatch_jadx_action


def test_default_load_wait_well_below_30s() -> None:
    assert DEFAULT_LOAD_WAIT_SECONDS <= 10.0
    assert DEFAULT_LOAD_WAIT_SECONDS == 8.0
    assert DEFAULT_WARMING_RETRY_AFTER_SECONDS > 0.0


def test_warming_retry_returns_immediately_with_pollable_token_and_background_completes() -> None:
    ready = False
    load_posts = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal load_posts
            if request.url.path == "/load-file":
                load_posts += 1
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                if not ready:
                    return httpx.Response(
                        200,
                        json={"status": "healthy", "apk_loaded": False, "load_state": "loading", "busy": True},
                    )
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": True,
                        "load_state": "loaded",
                        "busy": False,
                        "apk_package": "com.example.bigapp",
                    },
                )
            if request.url.path == "/manifest":
                return httpx.Response(200, json={"content": "<manifest/>"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.01,
        poll_max_seconds=0.02,
    )

    async def run() -> None:
        nonlocal ready
        sha = "a" * 64
        path = "/files/f1/data/big.apk"

        # 1. Initial call waits up to wait_seconds then returns clean warming payload
        r1 = await plugin.load_file(path, sha256=sha, wait_ready=True, wait_seconds=0.06)
        assert r1["ok"] is False
        assert r1["status"] == "warming"
        assert isinstance(r1["load_token"], str) and r1["load_token"]
        assert r1["apk_sha256"] == sha
        assert r1["sha256"] == sha
        assert r1["instance"] == "delamain-1"
        assert r1["instance_id"] == "delamain-1"
        assert r1["retry_after_seconds"] == DEFAULT_WARMING_RETRY_AFTER_SECONDS
        assert r1["retry_after"] == DEFAULT_WARMING_RETRY_AFTER_SECONDS
        assert load_posts == 1

        # 2. Default retry (no explicit timeout_seconds/wait_seconds) while pending_sha256 is
        # still warming MUST return immediately instead of blocking DEFAULT_LOAD_WAIT_SECONDS (8.0s).
        t0 = time.monotonic()
        r2 = await plugin.load_file(path, sha256=sha, wait_ready=True)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"Retry blocked for {elapsed:.3f}s instead of immediate warming return"
        assert r2["ok"] is False
        assert r2["status"] == "warming"
        assert r2["load_token"] == r1["load_token"]
        assert r2["apk_sha256"] == sha
        assert r2["instance"] == "delamain-1"
        assert r2["retry_after_seconds"] == DEFAULT_WARMING_RETRY_AFTER_SECONDS
        assert load_posts == 1

        # 3. Poll status with load_token while warming
        st_warm = await _dispatch_jadx_action(
            plugin=plugin,
            action="status",
            args={"load_token": r1["load_token"]},
        )
        assert st_warm["load_status"]["state"] == "warming"
        assert st_warm["load_status"]["load_token"] == r1["load_token"]
        assert st_warm["load_status"]["apk_sha256"] == sha
        assert st_warm["load_status"]["instance"] == "delamain-1"

        # 4. Background poller promotes slot once Delamain finishes
        ready = True
        for _ in range(50):
            if plugin.instances[0].loaded_sha256 == sha:
                break
            await asyncio.sleep(0.01)

        assert plugin.instances[0].loaded_sha256 == sha
        assert plugin.instances[0].pending_sha256 is None
        assert plugin.instances[0].pending_load_token is None

        st_done = await _dispatch_jadx_action(
            plugin=plugin,
            action="status",
            sha256=sha,
        )
        assert st_done["load_status"]["state"] == "loaded"
        assert st_done["load_status"]["instance"] == "delamain-1"

        # 5. Subsequent load & request hit sticky cache without dispatching a 2nd /load-file
        r3 = await plugin.load_file(path, sha256=sha)
        assert r3["ok"] is True
        assert r3["already_loaded"] is True
        mf = await plugin.request("GET", "/manifest", sha256=sha)
        assert mf["ok"] is True
        assert mf["content"] == "<manifest/>"
        assert load_posts == 1

        await plugin.aclose()

    asyncio.run(run())


def test_background_load_survives_client_request_cancellation() -> None:
    ready = False
    load_dispatched = asyncio.Event()
    load_posts = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal load_posts
            if request.url.path == "/load-file":
                load_posts += 1
                load_dispatched.set()
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                if not ready:
                    return httpx.Response(
                        200,
                        json={"status": "healthy", "apk_loaded": False, "load_state": "loading", "busy": True},
                    )
                return httpx.Response(
                    200,
                    json={"status": "healthy", "apk_loaded": True, "load_state": "loaded", "busy": False},
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.01,
        poll_max_seconds=0.02,
    )

    async def run() -> None:
        nonlocal ready
        sha = "b" * 64
        path = "/files/f2/data/cancel.apk"

        # Start caller task, wait until /load-file is dispatched, then cancel caller
        caller_task = asyncio.create_task(
            plugin.load_file(path, sha256=sha, wait_ready=True, wait_seconds=5.0)
        )
        for _ in range(100):
            if load_posts > 0:
                break
            await asyncio.sleep(0.01)
        assert load_posts == 1

        caller_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller_task

        # Detached background load MUST still be tracking pending_sha256
        assert plugin.instances[0].pending_sha256 == sha

        # Complete warmup in Delamain -> detached task promotes loaded_sha256 cleanly
        ready = True
        for _ in range(50):
            if plugin.instances[0].loaded_sha256 == sha:
                break
            await asyncio.sleep(0.01)

        assert plugin.instances[0].loaded_sha256 == sha
        assert plugin.instances[0].pending_sha256 is None
        assert load_posts == 1

        await plugin.aclose()

    asyncio.run(run())


def test_search_strings_preserves_partial_results_and_reports_side_errors() -> None:
    mode = "res_fail_503"

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/search-string-literals":
                if mode == "lit_fail_503":
                    return httpx.Response(503, json={"error": "literal_index_busy"})
                if mode == "lit_fail_exc":
                    raise httpx.ConnectError("connection refused")
                if mode == "both_fail_503":
                    return httpx.Response(503, json={"error": "warming_up"})
                return httpx.Response(200, json={"matches": [{"value": "https://lit.example"}], "total": 1})
            if request.url.path == "/strings":
                if mode == "res_fail_503":
                    return httpx.Response(503, json={"error": "resources_unavailable"})
                if mode == "res_fail_exc":
                    raise httpx.ConnectError("connection refused")
                if mode == "both_fail_503":
                    return httpx.Response(503, json={"error": "warming_up"})
                return httpx.Response(200, json={"matches": [{"key": "host", "value": "https://res.example"}]})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        breaker_threshold=10,
        transport_factory=make_transport,
        transient_503_delays=(),
    )

    async def run() -> None:
        nonlocal mode
        sha = "c" * 64
        await plugin.load_file("/files/f3/data/app.apk", sha256=sha)

        # 1. Resource branch returns ok=False -> literal results preserved, side error & warning reported
        mode = "res_fail_503"
        r1 = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", sha256=sha)
        assert r1["ok"] is True
        assert r1["partial"] is True
        assert r1["matches"] == [{"value": "https://lit.example"}]
        assert r1["resource_strings"] == []
        assert "resource_strings" in r1["errors"]
        assert r1["errors"]["resource_strings"]["error"] == "resources_unavailable"
        assert "string_literals" not in r1["errors"]
        assert any("resource_strings" in w for w in r1["warnings"])

        # 2. Literal branch raises exception -> resource results preserved, side error & warning reported
        mode = "lit_fail_exc"
        r2 = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", sha256=sha)
        assert r2["ok"] is True
        assert r2["partial"] is True
        assert r2["matches"] == []
        assert r2["resource_strings"] == [{"key": "host", "value": "https://res.example"}]
        assert "string_literals" in r2["errors"]
        assert r2["errors"]["string_literals"]["type"] == JadxInstanceError.__name__
        assert "resource_strings" not in r2["errors"]
        assert any("string_literals" in w for w in r2["warnings"])

        # 3. Literal branch returns ok=False -> resource results preserved
        mode = "lit_fail_503"
        r3 = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", sha256=sha)
        assert r3["ok"] is True
        assert r3["partial"] is True
        assert r3["matches"] == []
        assert r3["resource_strings"] == [{"key": "host", "value": "https://res.example"}]
        assert r3["errors"]["string_literals"]["error"] == "literal_index_busy"

        # 4. Both branches return ok=False -> ok=False with both errors reported
        mode = "both_fail_503"
        r4 = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", sha256=sha)
        assert r4["ok"] is False
        assert "string_literals" in r4["errors"]
        assert "resource_strings" in r4["errors"]

        # 5. Both succeed -> clean response without partial/errors/warnings
        mode = "both_ok"
        r5 = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", sha256=sha)
        assert r5["ok"] is True
        assert "partial" not in r5
        assert "errors" not in r5
        assert "warnings" not in r5
        assert r5["matches"] == [{"value": "https://lit.example"}]
        assert r5["resource_strings"] == [{"key": "host", "value": "https://res.example"}]

        await plugin.aclose()

    asyncio.run(run())


def test_docker_compose_delamain_mem_limit_16g() -> None:
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.delamain.yml"
    text = compose_path.read_text(encoding="utf-8")
    assert "mem_limit: 16g" in text
    assert "mem_limit: 12g" not in text
    assert "delamain-1:" in text
    assert "delamain-2:" in text


def test_routing_skill_hard_caps_and_required_sections() -> None:
    skill_path = Path(__file__).resolve().parents[1] / "docs" / "skills" / "ghidra-mcp-routing" / "SKILL.md"
    assert skill_path.is_file()
    text = skill_path.read_text(encoding="utf-8")

    non_empty_lines = [line for line in text.splitlines() if line.strip()]
    assert len(non_empty_lines) <= 45, f"SKILL.md has {len(non_empty_lines)} non-empty lines (>45)"

    # Conservative token budget check (<= 500 tokens)
    approx_tokens_by_words = int(len(re.findall(r"\S+", text)) * 1.4)
    approx_tokens_by_chars = int(len(text) / 3.5)
    assert approx_tokens_by_words <= 500, f"Estimated tokens by words={approx_tokens_by_words} (>500)"
    assert approx_tokens_by_chars <= 500, f"Estimated tokens by chars={approx_tokens_by_chars} (>500)"

    # Required content
    assert "tools/list" in text
    assert "parallel(" in text
    assert "disassemble_range" in text
    assert "emulate" in text
    assert "program_id" in text
    assert "memory_read_bytes" in text
    assert "return " in text
    assert "help()" in text
