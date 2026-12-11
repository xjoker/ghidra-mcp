"""Tests for the multi-instance sha256-sticky Delamain (JADX) sidecar plugin."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
from typing import Any

import httpx
import pytest

from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import (
    DEFAULT_FILES_MOUNT,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    JadxInstanceError,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
    JadxUnavailableError,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.jadx_plugin_tools import (
    _dispatch_jadx_action,
    build_jadx_sandbox_api,
    register_jadx_plugin_tools,
)
from ghidra_mcp.tools.navigation import ToolInputError


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ------------------------------------------------------------------ Config tests


def test_config_from_env_defaults_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "GHIDRA_MCP_JADX_ENABLED",
        "GHIDRA_MCP_JADX_URLS",
        "GHIDRA_MCP_JADX_URL",
        "GHIDRA_MCP_JADX_TOKEN",
        "GHIDRA_MCP_JADX_FILES_MOUNT",
        "GHIDRA_MCP_JADX_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = JadxPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.urls == ()
    assert cfg.token is None
    assert cfg.files_mount == DEFAULT_FILES_MOUNT
    assert cfg.timeout_seconds == DEFAULT_TIMEOUT_SECONDS


def test_config_requires_both_enabled_and_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHIDRA_MCP_JADX_ENABLED", "true")
    monkeypatch.delenv("GHIDRA_MCP_JADX_URLS", raising=False)
    monkeypatch.delenv("GHIDRA_MCP_JADX_URL", raising=False)
    assert JadxPluginConfig.from_env().enabled is False

    monkeypatch.setenv("GHIDRA_MCP_JADX_ENABLED", "false")
    monkeypatch.setenv("GHIDRA_MCP_JADX_URLS", "http://delamain-1:8650,http://delamain-2:8650")
    cfg = JadxPluginConfig.from_env()
    assert cfg.enabled is False
    assert cfg.urls == ("http://delamain-1:8650", "http://delamain-2:8650")


def test_config_single_and_multi_urls_and_timeout_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GHIDRA_MCP_JADX_ENABLED", "true")
    monkeypatch.delenv("GHIDRA_MCP_JADX_URLS", raising=False)
    monkeypatch.setenv("GHIDRA_MCP_JADX_URL", "http://127.0.0.1:8650/")
    monkeypatch.setenv("GHIDRA_MCP_JADX_TOKEN", "secret-tok")
    monkeypatch.setenv("GHIDRA_MCP_JADX_FILES_MOUNT", "/mnt/files/")
    monkeypatch.setenv("GHIDRA_MCP_JADX_TIMEOUT_SECONDS", "999")

    cfg = JadxPluginConfig.from_env()
    assert cfg.enabled is True
    assert cfg.urls == ("http://127.0.0.1:8650",)
    assert cfg.token == "secret-tok"
    assert cfg.files_mount == "/mnt/files"
    assert cfg.timeout_seconds == MAX_TIMEOUT_SECONDS


# ------------------------------------------- Sticky routing & LRU eviction tests


def test_multi_instance_sha256_sticky_routing_and_no_reload() -> None:
    clock = _FakeClock(100.0)
    calls: list[tuple[str, str, str, Any]] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            calls.append((slot.instance_id, request.method, request.url.path, body))
            if request.url.path == "/load-file":
                return httpx.Response(
                    202,
                    json={
                        "dispatched": True,
                        "mode": body["mode"],
                        "path": body["path"],
                        "ready": False,
                        "warmup": {"phase": "WARMING"},
                    },
                )
            if request.url.path == "/health":
                return httpx.Response(
                    200,
                    json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"},
                )
            if request.url.path == "/native-surface":
                return httpx.Response(
                    200,
                    json={"native_methods": [], "native_method_count": 0, "loaded_libraries": []},
                )
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
        token="tok-123",
    )
    plugin = JadxPlugin(
        cfg,
        clock=clock,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        sha_a = "a" * 64
        sha_b = "b" * 64

        res_a = await plugin.load_file("/files/f1/data/a.apk", sha256=sha_a)
        assert res_a["ok"] is True
        assert res_a["already_loaded"] is False
        assert res_a["instance_id"] == "delamain-1"

        clock.advance(5.0)
        res_b = await plugin.load_file("/files/f2/data/b.apk", sha256=sha_b)
        assert res_b["ok"] is True
        assert res_b["already_loaded"] is False
        assert res_b["instance_id"] == "delamain-2"

        # Sticky hit: reloading sha_a must NOT issue a second POST /load-file!
        clock.advance(5.0)
        res_a_again = await plugin.load_file("/files/f1/data/a.apk", sha256=sha_a)
        assert res_a_again["ok"] is True
        assert res_a_again["already_loaded"] is True
        assert res_a_again["instance_id"] == "delamain-1"

        # Query for sha_a routes sticky to delamain-1, sha_b to delamain-2
        ns_a = await plugin.request("GET", "/native-surface", sha256=sha_a)
        ns_b = await plugin.request("GET", "/native-surface", sha256=sha_b)
        assert ns_a["instance_id"] == "delamain-1"
        assert ns_b["instance_id"] == "delamain-2"
        await plugin.aclose()

    asyncio.run(run())

    load_calls = [c for c in calls if c[2] == "/load-file"]
    assert len(load_calls) == 2
    assert load_calls[0][0] == "delamain-1"
    assert load_calls[1][0] == "delamain-2"


def test_lru_and_rendezvous_aware_eviction_across_two_instances() -> None:
    clock = _FakeClock(10.0)
    load_targets: list[tuple[str, str]] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                body = json.loads(request.content.decode("utf-8"))
                load_targets.append((slot.instance_id, body["path"]))
                return httpx.Response(202, json={"dispatched": True, "path": body["path"]})
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(
        cfg,
        clock=clock,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        sha_a = "a" * 64  # rendezvous home: delamain-1
        sha_b = "b" * 64  # rendezvous home: delamain-2
        sha_c = "c" * 64  # rendezvous home: delamain-2

        await plugin.load_file("/files/a/data/a.apk", sha256=sha_a)  # ts=10 on delamain-1
        clock.advance(10.0)
        await plugin.load_file("/files/b/data/b.apk", sha256=sha_b)  # ts=20 on delamain-2
        clock.advance(10.0)
        # Touch sha_a so delamain-1 is newer (ts=30), delamain-2 is LRU (ts=20)
        await plugin.request("GET", "/attack-surface", sha256=sha_a)
        clock.advance(10.0)
        # Load sha_c (home=delamain-2) -> evicts delamain-2, preserving sha_a on delamain-1
        res_c = await plugin.load_file("/files/c/data/c.apk", sha256=sha_c)
        assert res_c["instance_id"] == "delamain-2"

        # Now delamain-1 holds sha_a (ts=30, older) and delamain-2 holds sha_c (ts=40, newer).
        # Reloading sha_b (which is in delamain-2.cached_sha256s AND home=delamain-2)
        # MUST prefer delamain-2 for FAST_RESTORE cache affinity even though delamain-1 is older LRU!
        clock.advance(10.0)
        res_b_again = await plugin.load_file("/files/b/data/b.apk", sha256=sha_b)
        assert res_b_again["instance_id"] == "delamain-2"
        await plugin.aclose()

    asyncio.run(run())

    assert load_targets == [
        ("delamain-1", "/files/a/data/a.apk"),
        ("delamain-2", "/files/b/data/b.apk"),
        ("delamain-2", "/files/c/data/c.apk"),
        ("delamain-2", "/files/b/data/b.apk"),
    ]
    slots = {s["id"]: s for s in plugin.stats()["instance_slots"]}
    assert slots["delamain-1"]["loaded_sha256"] == "a" * 64
    assert slots["delamain-2"]["loaded_sha256"] == "b" * 64


# ----------------------------------------------------- P0-1 Opus Repro test


def test_p0_1_delamain_input_hash_never_clobbers_loaded_sha256() -> None:
    """Exact Opus repro: Delamain's input_hash / apk_hash must NEVER overwrite FileStore loaded_sha256."""

    sha_file = "a" * 64
    delamain_hash = "b" * 64
    load_calls: list[str] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                load_calls.append(slot.instance_id)
                # Stale warmup phase "DONE" from previous APK on 202 response
                return httpx.Response(
                    202,
                    json={
                        "dispatched": True,
                        "ready": False,
                        "warmup": {"phase": "DONE"},
                    },
                )
            if request.url.path == "/health":
                loaded = slot.instance_id in load_calls
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": loaded,
                        "load_state": "loaded" if loaded else "idle",
                        "apk_hash": delamain_hash if loaded else None,
                    },
                )
            if request.url.path == "/index-stats":
                return httpx.Response(
                    200,
                    json={
                        "apk_identity": {
                            "loaded": True,
                            "input_hash": delamain_hash,
                            "apk_package": "com.example.opus",
                        },
                        "xref_readiness": {"class_level": "ready"},
                    },
                )
            if request.url.path == "/apk-info":
                return httpx.Response(
                    200,
                    json={
                        "apk_identity": {"input_hash": delamain_hash, "apk_package": "com.example.opus"},
                    },
                )
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        r1 = await plugin.load_file("/files/f1/data/app.apk", sha256=sha_file)
        assert r1["ok"] is True
        assert r1["instance_id"] == "delamain-1"
        assert r1["sha256"] == sha_file

        # Run status (/health + /index-stats) AND an endpoint returning apk_identity.input_hash
        hc = await plugin.health_check()
        assert hc["stats"]["loaded_apks"] == 1
        info = await plugin.request("GET", "/apk-info", sha256=sha_file)
        assert info["ok"] is True

        slot1 = plugin.instances[0]
        assert slot1.loaded_sha256 == sha_file
        assert slot1.delamain_input_hash == delamain_hash
        assert slot1.package_name == "com.example.opus"

        # Second load of the SAME APK must hit sticky cache on delamain-1 (NO second load on delamain-2!)
        r2 = await plugin.load_file("/files/f1/data/app.apk", sha256=sha_file)
        assert r2["ok"] is True
        assert r2["already_loaded"] is True
        assert r2["instance_id"] == "delamain-1"
        assert plugin.stats()["loaded_apks"] == 1

        # Query for a never-loaded sha256 must REFUSE instead of serving delamain-1's APK!
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/apk-info", sha256="f" * 64)

        await plugin.aclose()

    asyncio.run(run())
    assert load_calls == ["delamain-1"]


# ----------------------------------------- P0-2 Cross-APK isolation & auto-load


def test_p0_2_read_routing_isolation_auto_load_and_unscoped_guards() -> None:
    loaded_by_slot: dict[str, str] = {}

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                body = json.loads(request.content.decode("utf-8"))
                loaded_by_slot[slot.instance_id] = body["path"]
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            if request.url.path == "/manifest":
                return httpx.Response(200, json={"content": f"manifest:{loaded_by_slot.get(slot.instance_id)}"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        sha_a = "a" * 64
        sha_b = "b" * 64

        # 0 loaded APKs: un-scoped read must raise JadxInstanceError
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/manifest")

        # Auto-load on read miss when auto_load_path is supplied
        res_a = await plugin.request(
            "GET",
            "/manifest",
            sha256=sha_a,
            auto_load_path="/files/f1/data/a.apk",
        )
        assert res_a["ok"] is True
        assert res_a["content"] == "manifest:/files/f1/data/a.apk"

        # Exactly 1 loaded APK: un-scoped read routes to that sole loaded slot
        res_unscoped = await plugin.request("GET", "/manifest")
        assert res_unscoped["ok"] is True
        assert res_unscoped["content"] == "manifest:/files/f1/data/a.apk"

        # Explicit sha_b without auto_load_path MUST raise JadxInstanceError (never read sha_a!)
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/manifest", sha256=sha_b)

        # Load sha_b onto second slot
        await plugin.ensure_loaded("/files/f2/data/b.apk", sha256=sha_b)

        # Now 2 APKs are loaded: un-scoped read MUST refuse and list loaded APKs
        with pytest.raises(JadxInstanceError) as exc_info:
            await plugin.request("GET", "/manifest")
        assert "delamain-1" in str(exc_info.value)
        assert "delamain-2" in str(exc_info.value)

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------ P0-4 Atomic inflight counter & pool_saturated


def test_p0_4_inflight_counter_prevents_mid_query_eviction_and_returns_pool_saturated() -> None:
    slow_started = threading.Event()
    release_slow = threading.Event()

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/slow":
                slow_started.set()
                while not release_slow.is_set():
                    await asyncio.sleep(0.005)
                return httpx.Response(200, json={"ok": True, "kind": "slow"})
            if request.url.path == "/fast":
                return httpx.Response(200, json={"ok": True, "kind": "fast"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650",),
    )
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

    async def run() -> None:
        sha_a = "a" * 64
        sha_b = "b" * 64
        await plugin.load_file("/files/a/data/a.apk", sha256=sha_a)

        slow_task = asyncio.create_task(plugin.request("GET", "/slow", sha256=sha_a))
        await asyncio.to_thread(slow_started.wait, 5.0)

        # Run a fast concurrent query on the same slot while slow_task is still in-flight
        fast_res = await plugin.request("GET", "/fast", sha256=sha_a)
        assert fast_res["ok"] is True

        # After fast query finishes, inflight MUST still be 1 (not reset to 0!)
        assert plugin.instances[0].inflight == 1
        assert plugin.instances[0].busy is True
        st = plugin.stats()
        assert st["instances_busy"] == 1
        assert st["instance_slots"][0]["state"] == "busy"
        assert st["instance_slots"][0]["inflight"] == 1

        # Loading a different APK while all slots are busy MUST return pool_saturated, NEVER evict!
        sat = await plugin.load_file("/files/b/data/b.apk", sha256=sha_b)
        assert sat["ok"] is False
        assert sat["status"] == "pool_saturated"
        assert sat["retry_after"] == 3.0
        assert len(sat["resident"]) == 1
        assert plugin.instances[0].loaded_sha256 == sha_a

        # Release slow query -> inflight drops to 0, eviction now succeeds
        release_slow.set()
        slow_res = await slow_task
        assert slow_res["ok"] is True
        assert plugin.instances[0].inflight == 0
        assert plugin.instances[0].busy is False

        loaded_b = await plugin.load_file("/files/b/data/b.apk", sha256=sha_b)
        assert loaded_b["ok"] is True
        assert plugin.instances[0].loaded_sha256 == sha_b

        await plugin.aclose()

    asyncio.run(run())


# ----------------------------- P0-4 202 poll-to-ready & rollback on load_failed


def test_p0_4_async_202_poll_to_ready_and_rollback_on_failure() -> None:
    health_sequence: list[dict[str, Any]] = [
        {"status": "healthy", "apk_loaded": False, "load_state": "loading"},
        {"status": "healthy", "apk_loaded": False, "load_state": "loading"},
        {"status": "healthy", "apk_loaded": True, "load_state": "loaded", "apk_package": "com.first.app"},
        # Second load fails asynchronously in Delamain -> rollback!
        {"status": "healthy", "apk_loaded": True, "load_state": "loading"},
        {"status": "healthy", "apk_loaded": True, "load_state": "failed", "last_reload_error": "corrupt dex"},
    ]
    poll_idx = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal poll_idx
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                payload = health_sequence[min(poll_idx, len(health_sequence) - 1)]
                poll_idx += 1
                return httpx.Response(200, json=payload)
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        sha_1 = "1" * 64
        sha_2 = "2" * 64
        sha_3 = "3" * 64

        r1 = await plugin.load_file("/files/f1/data/a.apk", sha256=sha_1, wait_ready=True, wait_seconds=5.0)
        assert r1["ok"] is True
        assert r1["generation"] == 1
        assert plugin.instances[0].loaded_sha256 == sha_1
        assert plugin.instances[0].pending_sha256 is None
        assert sha_1 in plugin.instances[0].cached_sha256s

        # Second load fails during async polling -> must NOT clobber loaded_sha256 (sha_1)
        r2 = await plugin.load_file("/files/f2/data/bad.apk", sha256=sha_2, wait_ready=True, wait_seconds=5.0)
        assert r2["ok"] is False
        assert r2["status"] == "load_failed"
        assert "corrupt dex" in r2["error"]
        assert plugin.instances[0].loaded_sha256 == sha_1
        assert plugin.instances[0].pending_sha256 is None
        assert plugin.instances[0].generation == 1

        # wait_ready=False returns warming immediately, tracks pending_sha256,
        # and clears old loaded_sha256 so reads for sha_1 never hit the reloading slot
        r3 = await plugin.load_file("/files/f3/data/c.apk", sha256=sha_3, wait_ready=False)
        assert r3["ok"] is True
        assert r3["status"] == "warming"
        assert plugin.instances[0].pending_sha256 == sha_3
        assert plugin.instances[0].loaded_sha256 is None

        await plugin.aclose()

    asyncio.run(run())


# ----------------------------------------------------- Singleflight reload dedup


def test_singleflight_reload_dedup_coalesces_concurrent_loads() -> None:
    load_count = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal load_count
            if request.url.path == "/load-file":
                load_count += 1
                await asyncio.sleep(0.05)
                return httpx.Response(
                    202,
                    json={"dispatched": True, "mode": "replace", "ready": False, "warmup": {"phase": "WARMING"}},
                )
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> list[dict[str, Any]]:
        sha = "c" * 64
        results = list(
            await asyncio.gather(
                *(
                    plugin.load_file("/files/f9/data/app.apk", sha256=sha)
                    for _ in range(5)
                )
            )
        )
        await plugin.aclose()
        return results

    results = asyncio.run(run())
    assert load_count == 1
    assert all(r["ok"] is True for r in results)
    assert len({r["instance_id"] for r in results}) == 1


def test_rendezvous_routing_preserves_persistent_cache_affinity_across_restarts() -> None:
    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin_before = JadxPlugin(cfg)
    plugin_after = JadxPlugin(cfg)

    for sample_sha in ("1" * 64, "2" * 64, "a" * 64, "b" * 64, "c" * 64):
        slot_before = plugin_before._select_instance_for_load(sample_sha)
        slot_after = plugin_after._select_instance_for_load(sample_sha)
        assert slot_before is not None and slot_after is not None
        assert slot_before.instance_id == slot_after.instance_id


# ----------------------------------------- P0-5 OOM, 401 misconfigured & breaker


def test_p0_5_oom_503_immediately_trips_breaker_and_clears_slot() -> None:
    oom_calls = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal oom_calls
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/native-surface":
                oom_calls += 1
                return httpx.Response(
                    503,
                    json={"error": "oom_detected", "restart_required": True},
                )
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        breaker_threshold=2,
        transport_factory=make_transport,
        transient_503_delays=(0.005, 0.005),
    )

    async def run() -> None:
        sha = "a" * 64
        await plugin.load_file("/files/a/data/a.apk", sha256=sha)
        assert plugin.instances[0].loaded_sha256 == sha

        res = await plugin.request("GET", "/native-surface", sha256=sha)
        assert res["ok"] is False
        assert res["status"] == "oom"
        assert res["restart_required"] is True
        # Must NOT retry on OOM 503
        assert oom_calls == 1
        # Immediately opens breaker, sets oom_detected, clears loaded_sha256
        assert plugin.instances[0].breaker.state == "open"
        assert plugin.instances[0].oom_detected is True
        assert plugin.instances[0].loaded_sha256 is None

        st = plugin.stats()
        assert st["instances_healthy"] == 0
        assert st["instance_slots"][0]["state"] == "oom"
        assert st["instance_slots"][0]["oom_detected"] is True
        await plugin.aclose()

    asyncio.run(run())


def test_p0_5_401_marks_misconfigured_and_does_not_record_success() -> None:
    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": "unauthorized"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, breaker_threshold=2, transport_factory=make_transport)

    async def run() -> None:
        # Simulate 1 prior failure so record_success() would have reset consecutive_failures to 0
        plugin.instances[0].breaker.record_failure()
        assert plugin.instances[0].breaker.status()["consecutive_failures"] == 1

        res = await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        assert res["ok"] is False
        assert res["status"] == "misconfigured"
        assert res["http_status"] == 401
        assert plugin.instances[0].misconfigured is True
        # record_success() must NOT have been called
        assert plugin.instances[0].breaker.status()["consecutive_failures"] == 1

        st = plugin.stats()
        assert st["instances_healthy"] == 0
        assert st["instance_slots"][0]["state"] == "misconfigured"
        await plugin.aclose()

    asyncio.run(run())


def test_p1_http_300_ambiguous_overload_preserves_descriptors_and_transient_503_retries() -> None:
    attempts = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            if request.url.path == "/method-source":
                return httpx.Response(
                    300,
                    json={
                        "error": "Method a has 2 overloads",
                        "available_descriptors": ["(Ljava/lang/String;)V", "(I)V"],
                    },
                )
            if request.url.path == "/search-classes-by-keyword":
                attempts += 1
                if attempts <= 2:
                    return httpx.Response(503, json={"error": "JadxSearchLock busy", "retry_after": 1})
                return httpx.Response(200, json={"classes": ["com.demo.A"], "total": 1})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        transient_503_delays=(0.005, 0.005),
    )

    async def run() -> None:
        r300 = await plugin.request("GET", "/method-source", instance_id="delamain-1")
        assert r300["ok"] is False
        assert r300["status"] == "ambiguous_overload"
        assert r300["http_status"] == 300
        assert r300["available_descriptors"] == ["(Ljava/lang/String;)V", "(I)V"]

        # Transient 503 auto-retries up to 2 times and succeeds on attempt 3
        r_ok = await plugin.request("GET", "/search-classes-by-keyword", instance_id="delamain-1")
        assert r_ok["ok"] is True
        assert r_ok["classes"] == ["com.demo.A"]
        assert attempts == 3

        await plugin.aclose()

    asyncio.run(run())


def test_breaker_never_trips_on_409_or_503_but_trips_on_500_and_transport() -> None:
    status_sequence: list[int | Exception] = [
        409,
        409,
        409,
        503,
        503,
        503,
        500,
        500,
    ]
    idx = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal idx
            if slot.instance_id == "delamain-2":
                return httpx.Response(200, json={"native_methods": [], "instance": "backup"})
            item = status_sequence[idx]
            idx += 1
            if isinstance(item, Exception):
                raise item
            if item == 409:
                return httpx.Response(409, json={"error": "load_in_progress"})
            if item == 503:
                return httpx.Response(503, json={"error": "Decompilation operation in progress", "retry_after": 5})
            return httpx.Response(item, json={"error": "boom"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(
        cfg,
        breaker_threshold=2,
        transport_factory=make_transport,
        transient_503_delays=(0.005, 0.005),
    )

    async def run() -> None:
        # 3x 409 + 1x (3 attempts of 503) on delamain-1 must NEVER trip its breaker
        for _ in range(3):
            r409 = await plugin.request("POST", "/load-file", json_body={"path": "/files/x"}, instance_id="delamain-1")
            assert r409["ok"] is False
            assert r409["status"] == "load_in_progress"
            assert r409["http_status"] == 409
            assert plugin.instances[0].breaker.state == "closed"

        r503 = await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        assert r503["ok"] is False
        assert r503["status"] == "busy"
        assert r503["http_status"] == 503
        assert r503["retry_after"] == 5
        assert plugin.instances[0].breaker.state == "closed"

        # 2 consecutive 500s DO trip delamain-1 breaker to open
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        assert plugin.instances[0].breaker.state == "closed"

        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        assert plugin.instances[0].breaker.state == "open"

        # Mark delamain-2 as holding a loaded APK so un-scoped read routes to healthy delamain-2
        plugin.instances[1].loaded_sha256 = "e" * 64
        res = await plugin.request("GET", "/native-surface")
        assert res["ok"] is True
        assert res["instance_id"] == "delamain-2"
        await plugin.aclose()

    asyncio.run(run())


def test_all_breakers_open_raises_unavailable() -> None:
    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, breaker_threshold=2, transport_factory=make_transport)

    async def run() -> None:
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/native-surface", instance_id="delamain-1")
        assert plugin.instances[0].breaker.state == "open"
        with pytest.raises(JadxUnavailableError):
            await plugin.request("GET", "/native-surface")
        await plugin.aclose()

    asyncio.run(run())


# ------------------------------ Persistent client reuse, close & p95 latency


def test_p1_persistent_client_reuse_aclose_and_p95_stats() -> None:
    clock = _FakeClock(1.0)
    transport_creations = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        nonlocal transport_creations
        transport_creations += 1

        async def handler(request: httpx.Request) -> httpx.Response:
            clock.advance(0.025)  # 25ms per request
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, clock=clock, transport_factory=make_transport)

    async def run() -> None:
        for _ in range(5):
            r = await plugin.request("GET", "/manifest", instance_id="delamain-1")
            assert r["ok"] is True
        # Same persistent AsyncClient reused across all 5 requests
        assert transport_creations == 1
        st = plugin.stats()
        assert st["avg_latency_ms"] == 25.0
        assert st["p95_latency_ms"] == 25.0
        await plugin.aclose()
        assert plugin.instances[0]._client is None

    asyncio.run(run())
    # Sync close() is safe to call even after aclose()
    plugin.close()


# ----------------------------------------- Health check & dashboard stats tests


def test_parallel_health_check_and_dashboard_stats() -> None:
    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                if slot.instance_id == "delamain-1":
                    return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "idle"})
            if request.url.path == "/index-stats":
                return httpx.Response(
                    200,
                    json={
                        "apk_identity": {
                            "loaded": True,
                            "input_hash": "d" * 64,
                            "apk_package": "com.example.demo",
                        },
                        "xref_readiness": {"class_level": "ready"},
                    },
                )
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(cfg, transport_factory=make_transport)
    plugin.instances[0].loaded_sha256 = "e" * 64

    async def run() -> dict[str, Any]:
        hc = await plugin.health_check(timeout_seconds=1.5)
        await plugin.aclose()
        return hc

    hc = asyncio.run(run())

    stats = hc["stats"]
    assert stats["enabled"] is True
    assert stats["instances_total"] == 2
    assert stats["instances_healthy"] == 2
    assert stats["instances_busy"] == 0
    assert stats["loaded_apks"] == 1
    assert "p95_latency_ms" in stats
    assert len(stats["instance_slots"]) == 2
    slot1 = stats["instance_slots"][0]
    assert slot1["id"] == "delamain-1"
    assert slot1["url"] == "http://delamain-1:8650"
    assert slot1["state"] == "idle"
    assert slot1["inflight"] == 0
    assert slot1["oom_detected"] is False
    # Authoritative loaded_sha256 preserved; Delamain input_hash kept separate
    assert slot1["loaded_sha256"] == "e" * 64
    assert slot1["delamain_input_hash"] == "d" * 64
    assert slot1["package_name"] == "com.example.demo"
    assert slot1["warmup_status"] == "ready"
    slot2 = stats["instance_slots"][1]
    assert slot2["loaded_sha256"] is None
    assert slot2["warmup_status"] == "idle"


def test_health_check_oom_trips_breaker_and_marks_slot_oom() -> None:
    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "oom_detected": True})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, transport_factory=make_transport)
    plugin.instances[0].loaded_sha256 = "a" * 64

    async def run() -> dict[str, Any]:
        hc = await plugin.health_check(timeout_seconds=1.5)
        await plugin.aclose()
        return hc

    hc = asyncio.run(run())
    assert hc["instances"][0]["healthy"] is False
    assert hc["instances"][0]["oom_detected"] is True
    assert plugin.instances[0].oom_detected is True
    assert plugin.instances[0].loaded_sha256 is None
    assert plugin.instances[0].breaker.state == "open"
    assert hc["stats"]["instances_healthy"] == 0
    assert hc["stats"]["instance_slots"][0]["state"] == "oom"


# --------------------------- Compose hardening contract test


def test_docker_compose_delamain_hardening() -> None:
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.delamain.yml"
    text = compose_path.read_text(encoding="utf-8")
    assert "${GHIDRA_MCP_JADX_TOKEN:?GHIDRA_MCP_JADX_TOKEN must be set}" in text
    assert 'DELAMAIN_HEAP_PERCENT: "75"' in text
    assert "oom_detected" in text
    assert "ghidra-sidecar-net" in text


# --------------------------- Tool dispatch, zero-copy file_id & sandbox API tests


def test_zero_copy_file_id_mapping_and_curated_dispatch(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    stored = store.add_export("sample.apk", lambda s: s.write(b"PK\x03\x04dummy-apk-bytes"))

    seen_requests: list[tuple[str, str, dict[str, str], Any, str | None]] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            seen_requests.append(
                (
                    request.method,
                    request.url.path,
                    dict(request.url.params),
                    body,
                    request.headers.get("authorization"),
                )
            )
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "path": body["path"]})
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            if request.url.path == "/native-surface":
                return httpx.Response(
                    200,
                    json={
                        "native_methods": [
                            {"class_name": "com.demo.Native", "method_name": "sign", "jni_name_candidate": "Java_com_demo_Native_sign"}
                        ],
                        "native_method_count": 1,
                        "loaded_libraries": [{"library": "native-lib"}],
                    },
                )
            if request.url.path == "/submit-code-search":
                return httpx.Response(202, json={"ticket": "t-1", "status": "running"})
            if request.url.path == "/code-search-status":
                return httpx.Response(200, json={"status": "completed", "classes": ["com.demo.Native"], "total": 1})
            if request.url.path == "/search-classes-by-keyword":
                return httpx.Response(200, json={"classes": ["com.demo.Native"], "total": 1})
            if request.url.path == "/search-string-literals":
                return httpx.Response(200, json={"matches": [{"value": "https://api.demo"}], "total": 1})
            if request.url.path == "/strings":
                return httpx.Response(200, json={"matches": [{"key": "api_url", "value": "https://api.demo"}], "total": 1})
            if request.url.path == "/class-source":
                return httpx.Response(200, json={"response": "class Native { native String sign(); }"})
            if request.url.path == "/method-source":
                return httpx.Response(200, json={"response": "native String sign();"})
            if request.url.path == "/xrefs-to-method":
                return httpx.Response(200, json={"references": ["com.demo.Main.run"]})
            if request.url.path == "/manifest":
                return httpx.Response(200, json={"content": "<manifest package='com.demo'/>"})
            if request.url.path == "/attack-surface":
                return httpx.Response(200, json={"total_exported": 1, "activities": [{"name": ".MainActivity"}]})
            return httpx.Response(404, json={"error": "unknown"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650",),
        token="internal-secret",
        files_mount="/files",
    )
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    # Verify tool registration metadata
    registry = ToolRegistry()
    register_jadx_plugin_tools(registry, plugin=plugin, file_store=store)
    tool_def = registry.get("jadx_analyze")
    assert tool_def is not None
    assert tool_def.group == "jadx"
    assert tool_def.execution_lane == "control"
    assert tool_def.scope == "workspace"

    async def run() -> None:
        # 1. Zero-copy load by file_id
        loaded = await _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="load",
            file_id=stored.file_id,
        )
        assert loaded["ok"] is True
        assert loaded["file_id"] == stored.file_id
        assert loaded["sha256"] == stored.sha256
        expected_path = f"/files/by-sha/{stored.sha256}.apk"
        assert loaded["loaded_path"] in {expected_path, f"/files/{stored.file_id}/data/sample.apk"}

        # 2. native_surface
        ns = await _dispatch_jadx_action(plugin=plugin, file_store=store, action="native_surface", file_id=stored.file_id)
        assert ns["native_method_count"] == 1

        # 3. search: code, classes, methods, strings
        s_code = await _dispatch_jadx_action(plugin=plugin, action="search", query="sign", kind="code", package="com.demo")
        assert s_code["ok"] is True
        s_cls = await _dispatch_jadx_action(plugin=plugin, action="search", query="Native", kind="classes")
        assert s_cls["ok"] is True
        s_meth = await _dispatch_jadx_action(plugin=plugin, action="search", query="sign", kind="methods")
        assert s_meth["ok"] is True
        s_str = await _dispatch_jadx_action(plugin=plugin, action="search", query="https://", kind="strings", limit=20)
        assert s_str["ok"] is True

        # 4. source: class & method
        src_cls = await _dispatch_jadx_action(plugin=plugin, action="source", class_name="com.demo.Native")
        assert "class Native" in src_cls["response"]
        src_m = await _dispatch_jadx_action(plugin=plugin, action="source", class_name="com.demo.Native", method_name="sign")
        assert "sign()" in src_m["response"]

        # 5. xrefs, manifest, attack_surface, help
        xr = await _dispatch_jadx_action(plugin=plugin, action="xrefs", class_name="com.demo.Native", method_name="sign")
        assert xr["references"] == ["com.demo.Main.run"]
        mf = await _dispatch_jadx_action(plugin=plugin, action="manifest")
        assert "<manifest" in mf["content"]
        atk = await _dispatch_jadx_action(plugin=plugin, action="attack_surface")
        assert atk["total_exported"] == 1
        hlp = await _dispatch_jadx_action(plugin=plugin, action="help")
        assert hlp["tool"] == "jadx_analyze"

        # Invalid action raises ToolInputError
        with pytest.raises(ToolInputError):
            await _dispatch_jadx_action(plugin=plugin, action="nonexistent")

        await plugin.aclose()

    asyncio.run(run())

    # Verify exact HTTP requests & Bearer token header
    assert seen_requests[0][0:2] == ("POST", "/load-file")
    assert seen_requests[0][3]["mode"] == "replace"
    assert seen_requests[0][3]["path"] in {
        f"/files/by-sha/{stored.sha256}.apk",
        f"/files/{stored.file_id}/data/sample.apk",
    }
    assert seen_requests[0][4] == "Bearer internal-secret"

    search_paths = [p for _, p, _, _, _ in seen_requests if "search" in p or p == "/strings"]
    assert "/submit-code-search" in search_paths
    assert "/code-search-status" in search_paths
    assert "/search-classes-by-keyword" in search_paths
    assert "/search-string-literals" in search_paths
    assert "/strings" in search_paths

    # Verify sandbox API works synchronously
    sandbox = build_jadx_sandbox_api(plugin, file_store=store)
    assert "load" not in sandbox
    for required_key in (
        "ensure",
        "status",
        "native_surface",
        "search",
        "source",
        "xrefs",
        "manifest",
        "attack_surface",
        "help",
    ):
        assert required_key in sandbox
    assert sandbox["native_surface"]()["native_method_count"] == 1
    assert "class Native" in sandbox["source"]("com.demo.Native")["response"]
    plugin.close()


# --------------------------- Post-audit P0/P1 regression tests


def test_p0_1_poll_load_ready_waits_for_busy_reload_pending_and_matching_input_paths() -> None:
    """_poll_load_ready must NOT commit while busy=True, reload_pending=True, or old input_paths is returned."""

    health_polls: list[dict[str, Any]] = [
        # 1. Old APK still serving with busy=True
        {
            "status": "healthy",
            "apk_loaded": True,
            "load_state": "loaded",
            "busy": True,
            "input_paths": ["/files/f1/data/app.apk"],
        },
        # 2. busy=False, but analysis_lock.reload_pending=True
        {
            "status": "healthy",
            "apk_loaded": True,
            "load_state": "loaded",
            "busy": False,
            "analysis_lock": {"reload_pending": True},
            "input_paths": ["/files/f1/data/app.apk"],
        },
        # 3. busy=False, reload_pending=False, but input_paths still reports old file_id f1 (same basename app.apk!)
        {
            "status": "healthy",
            "apk_loaded": True,
            "load_state": "loaded",
            "busy": False,
            "analysis_lock": {"reload_pending": False},
            "input_paths": ["/files/f1/data/app.apk"],
        },
        # 4. Finally swapped to new file_id f2!
        {
            "status": "healthy",
            "apk_loaded": True,
            "load_state": "loaded",
            "busy": False,
            "analysis_lock": {"reload_pending": False},
            "input_paths": ["/files/f2/data/app.apk"],
            "apk_package": "com.new.app",
        },
    ]
    poll_count = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal poll_count
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                payload = health_polls[min(poll_count, len(health_polls) - 1)]
                poll_count += 1
                return httpx.Response(200, json=payload)
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )

    async def run() -> None:
        sha_new = "2" * 64
        res = await plugin.load_file(
            "/files/f2/data/app.apk",
            sha256=sha_new,
            wait_ready=True,
            wait_seconds=5.0,
        )
        assert res["ok"] is True
        assert poll_count == 4
        assert plugin.instances[0].loaded_sha256 == sha_new
        assert plugin.instances[0].package_name == "com.new.app"
        await plugin.aclose()

    asyncio.run(run())


def test_p0_2_reload_timeout_clears_old_sha_protects_pending_slot_and_reconcile_self_heals(
    tmp_path: Path,
) -> None:
    """Reload timeout clears old loaded_sha256, pending_sha256 marks slot busy, and _reconcile_input_paths self-heals."""

    store = FileStore(tmp_path / "files")
    stored_a = store.add_export("a.apk", lambda s: s.write(b"apk-a-bytes"))
    stored_b = store.add_export("b.apk", lambda s: s.write(b"apk-b-bytes"))

    b_ready = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                body = json.loads(request.content.decode("utf-8"))
                if "a.apk" in body["path"]:
                    return httpx.Response(200, json={"ok": True, "ready": True, "apk_package": "com.old.a"})
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                if not b_ready:
                    return httpx.Response(
                        200,
                        json={
                            "status": "healthy",
                            "apk_loaded": True,
                            "load_state": "loading",
                            "busy": True,
                            "input_paths": [f"/files/{stored_a.file_id}/data/a.apk"],
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": True,
                        "load_state": "loaded",
                        "busy": False,
                        "analysis_lock": {"reload_pending": False},
                        "input_paths": [f"/files/{stored_b.file_id}/data/b.apk"],
                    },
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
        file_store=store,
    )

    async def run() -> None:
        nonlocal b_ready
        # Load APK A
        r_a = await plugin.load_file(f"/files/{stored_a.file_id}/data/a.apk", sha256=stored_a.sha256)
        assert r_a["ok"] is True
        assert plugin.instances[0].loaded_sha256 == stored_a.sha256
        assert plugin.instances[0].package_name == "com.old.a"

        # Start replacing with APK B, but timeout quickly while still loading
        r_b = await plugin.load_file(
            f"/files/{stored_b.file_id}/data/b.apk",
            sha256=stored_b.sha256,
            wait_ready=True,
            wait_seconds=0.05,
        )
        assert r_b["ok"] is False
        assert r_b["status"] == "warming"
        # Old loaded_sha256 and package_name MUST be cleared immediately!
        assert plugin.instances[0].loaded_sha256 is None
        assert plugin.instances[0].package_name is None
        assert plugin.instances[0].pending_sha256 == stored_b.sha256
        assert plugin.instances[0].busy is True

        # Reads for old APK A must NOT route to this slot
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/manifest", sha256=stored_a.sha256)

        # A 3rd APK C must NOT steal the pending slot -> pool_saturated
        sha_c = "c" * 64
        r_c = await plugin.load_file("/files/fc/data/c.apk", sha256=sha_c)
        assert r_c["ok"] is False
        assert r_c["status"] == "pool_saturated"
        assert plugin.instances[0].pending_sha256 == stored_b.sha256

        # Once B finishes, _reconcile_input_paths self-heals even if loaded_sha256 had a stale value
        b_ready = True
        plugin.instances[0].pending_sha256 = None
        plugin.instances[0].loaded_sha256 = stored_a.sha256
        plugin.instances[0].loaded_path = f"/files/{stored_a.file_id}/data/a.apk"
        hc = await plugin.health_check()
        assert hc["instances"][0]["healthy"] is True
        assert plugin.instances[0].loaded_sha256 == stored_b.sha256
        assert plugin.instances[0].loaded_path == f"/files/{stored_b.file_id}/data/b.apk"

        await plugin.aclose()

    asyncio.run(run())


def test_p1_3_cross_event_loop_concurrent_load_and_request_no_runtime_error() -> None:
    """Concurrent load_file/request calls from two distinct event loops must never raise RuntimeError."""

    transport_creations = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        nonlocal transport_creations
        transport_creations += 1

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                await asyncio.sleep(0.02)
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            if request.url.path == "/manifest":
                return httpx.Response(200, json={"content": "<manifest/>"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.005,
        poll_max_seconds=0.01,
    )
    sha = "d" * 64

    def worker(idx: int) -> dict[str, Any]:
        async def _inner() -> dict[str, Any]:
            res = await plugin.load_file("/files/fd/data/d.apk", sha256=sha)
            assert res["ok"] is True
            req = await plugin.request("GET", "/manifest", sha256=sha)
            assert req["ok"] is True
            return req

        return asyncio.run(_inner())

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(worker, i) for i in range(4)]
        results = [f.result(timeout=10.0) for f in futures]

    assert len(results) == 4
    assert all(r["content"] == "<manifest/>" for r in results)
    # Single persistent client created on the owner loop (zero client leaks across caller loops)
    assert transport_creations == 1
    plugin.close()


def test_p1_5_503_apk_not_ready_clears_stale_sha_health_503_not_oom_and_instance_sha_agreement() -> None:
    """503 apk_not_ready clears stale loaded_sha256; generic /health 503 != OOM; instance_id+sha256 validated."""

    restarted = True
    health_503_mode = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal restarted
            if request.url.path == "/load-file":
                restarted = False
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/health":
                if health_503_mode:
                    return httpx.Response(503, json={"error": "starting_up"})
                if restarted:
                    return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "idle"})
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            if request.url.path == "/manifest":
                if restarted:
                    return httpx.Response(503, json={"error": "apk_not_ready"})
                return httpx.Response(200, json={"content": "<manifest ok='true'/>"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        transient_503_delays=(0.005,),
    )

    async def run() -> None:
        nonlocal health_503_mode
        sha_a = "a" * 64
        sha_b = "b" * 64

        # Simulate stale loaded_sha256 after sidecar OOM restart (sidecar is now idle)
        plugin.instances[0].loaded_sha256 = sha_a

        # instance_id + mismatched sha256 MUST raise JadxInstanceError
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/manifest", instance_id="delamain-1", sha256=sha_b)

        # Request hits 503 apk_not_ready -> probes /health (idle) -> clears stale loaded_sha256
        r1 = await plugin.request("GET", "/manifest", sha256=sha_a)
        assert r1["ok"] is False
        assert r1["error"] == "apk_not_ready"
        assert plugin.instances[0].loaded_sha256 is None

        # Subsequent request with auto_load_path now auto-reloads cleanly!
        r2 = await plugin.request(
            "GET",
            "/manifest",
            sha256=sha_a,
            auto_load_path="/files/fa/data/a.apk",
        )
        assert r2["ok"] is True
        assert r2["content"] == "<manifest ok='true'/>"
        assert plugin.instances[0].loaded_sha256 == sha_a

        # Generic HTTP 503 on /health (without oom_detected/restart_required) MUST NOT mark slot as OOM
        health_503_mode = True
        hc = await plugin.health_check()
        assert hc["instances"][0]["healthy"] is False
        assert hc["instances"][0]["oom_detected"] is False
        assert plugin.instances[0].oom_detected is False
        assert plugin.instances[0].breaker.state == "closed"

        await plugin.aclose()

    asyncio.run(run())
