"""Tests for the multi-instance sha256-sticky Delamain (JADX) sidecar plugin."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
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
    plugin = JadxPlugin(cfg, clock=clock, transport_factory=make_transport)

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

    asyncio.run(run())

    load_calls = [c for c in calls if c[2] == "/load-file"]
    assert len(load_calls) == 2
    assert load_calls[0][0] == "delamain-1"
    assert load_calls[1][0] == "delamain-2"


def test_lru_eviction_across_two_instances() -> None:
    clock = _FakeClock(10.0)
    load_targets: list[tuple[str, str]] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                body = json.loads(request.content.decode("utf-8"))
                load_targets.append((slot.instance_id, body["path"]))
                return httpx.Response(202, json={"dispatched": True, "path": body["path"]})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(cfg, clock=clock, transport_factory=make_transport)

    async def run() -> None:
        sha_a = "1" * 64
        sha_b = "2" * 64
        sha_c = "3" * 64

        await plugin.load_file("/files/a/data/a.apk", sha256=sha_a)  # ts=10 on delamain-1
        clock.advance(10.0)
        await plugin.load_file("/files/b/data/b.apk", sha256=sha_b)  # ts=20 on delamain-2
        clock.advance(10.0)
        # Touch sha_a so delamain-1 becomes newer (ts=30), making delamain-2 the LRU (ts=20)
        await plugin.request("GET", "/attack-surface", sha256=sha_a)
        clock.advance(10.0)
        # Load sha_c -> must evict delamain-2, preserving sha_a on delamain-1!
        res_c = await plugin.load_file("/files/c/data/c.apk", sha256=sha_c)
        assert res_c["instance_id"] == "delamain-2"

    asyncio.run(run())

    assert load_targets == [
        ("delamain-1", "/files/a/data/a.apk"),
        ("delamain-2", "/files/b/data/b.apk"),
        ("delamain-2", "/files/c/data/c.apk"),
    ]
    slots = {s["id"]: s for s in plugin.stats()["instance_slots"]}
    assert slots["delamain-1"]["loaded_sha256"] == "1" * 64
    assert slots["delamain-2"]["loaded_sha256"] == "3" * 64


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
                    json={"dispatched": True, "mode": "replace", "warmup": {"phase": "WARMING"}},
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(
        enabled=True,
        urls=("http://delamain-1:8650", "http://delamain-2:8650"),
    )
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

    async def run() -> list[dict[str, Any]]:
        sha = "c" * 64
        return list(
            await asyncio.gather(
                *(
                    plugin.load_file("/files/f9/data/app.apk", sha256=sha)
                    for _ in range(5)
                )
            )
        )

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
        slot_before = plugin_before._select_instance(sample_sha).instance_id
        slot_after = plugin_after._select_instance(sample_sha).instance_id
        assert slot_before == slot_after


# ------------------------------------------------------- Circuit breaker rules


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
    plugin = JadxPlugin(cfg, breaker_threshold=2, transport_factory=make_transport)

    async def run() -> None:
        # 3x 409 + 3x 503 on delamain-1 must NEVER trip its breaker
        for _ in range(3):
            r409 = await plugin.request("POST", "/load-file", json_body={"path": "/files/x"}, instance_id="delamain-1")
            assert r409["ok"] is False
            assert r409["status"] == "load_in_progress"
            assert r409["http_status"] == 409
            assert plugin.instances[0].breaker.state == "closed"

        for _ in range(3):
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

        # Now routing automatically selects healthy delamain-2!
        res = await plugin.request("GET", "/native-surface")
        assert res["ok"] is True
        assert res["instance_id"] == "delamain-2"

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
            await plugin.request("GET", "/native-surface")
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/native-surface")
        assert plugin.instances[0].breaker.state == "open"
        with pytest.raises(JadxUnavailableError):
            await plugin.request("GET", "/native-surface")

    asyncio.run(run())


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
    hc = asyncio.run(plugin.health_check(timeout_seconds=1.5))

    stats = hc["stats"]
    assert stats["enabled"] is True
    assert stats["instances_total"] == 2
    assert stats["instances_healthy"] == 2
    assert stats["instances_busy"] == 0
    assert stats["loaded_apks"] == 1
    assert len(stats["instance_slots"]) == 2
    slot1 = stats["instance_slots"][0]
    assert slot1 == {
        "id": "delamain-1",
        "url": "http://delamain-1:8650",
        "state": "closed",
        "loaded_sha256": "d" * 64,
        "package_name": "com.example.demo",
        "warmup_status": "ready",
    }
    slot2 = stats["instance_slots"][1]
    assert slot2["loaded_sha256"] is None
    assert slot2["warmup_status"] == "idle"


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
            if request.url.path == "/search-classes-by-keyword":
                return httpx.Response(200, json={"classes": ["com.demo.Native"], "total": 1})
            if request.url.path == "/search-string-literals":
                return httpx.Response(200, json={"matches": [{"value": "https://api.demo"}], "total": 1})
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
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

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
        assert loaded["loaded_path"] == f"/files/{stored.file_id}/data/sample.apk"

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

    asyncio.run(run())

    # Verify exact HTTP requests & Bearer token header
    assert seen_requests[0][0:2] == ("POST", "/load-file")
    assert seen_requests[0][3] == {"path": f"/files/{stored.file_id}/data/sample.apk", "mode": "replace"}
    assert seen_requests[0][4] == "Bearer internal-secret"

    search_reqs = [(p, q) for _, p, q, _, _ in seen_requests if "search" in p]
    assert search_reqs == [
        ("/search-classes-by-keyword", {"search_term": "sign", "search_in": "code", "package": "com.demo"}),
        ("/search-classes-by-keyword", {"search_term": "Native", "search_in": "class"}),
        ("/search-classes-by-keyword", {"search_term": "sign", "search_in": "method"}),
        ("/search-string-literals", {"pattern": "https://", "limit": "20"}),
    ]

    # Verify read-only sandbox API works synchronously
    sandbox = build_jadx_sandbox_api(plugin, file_store=store)
    assert "load" not in sandbox
    assert set(sandbox.keys()) == {
        "status",
        "native_surface",
        "search",
        "source",
        "xrefs",
        "manifest",
        "attack_surface",
        "help",
    }
    assert sandbox["native_surface"]()["native_method_count"] == 1
    assert "class Native" in sandbox["source"]("com.demo.Native")["response"]
