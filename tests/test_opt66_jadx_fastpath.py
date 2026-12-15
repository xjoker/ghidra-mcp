"""opt66 tests: JADX warming 0-wait DEX fast-path, P0-5 path strip, P1-2 load-file audit, stale hints."""

from __future__ import annotations

import asyncio
from pathlib import Path
import struct
import time
from typing import Any
import zipfile

import httpx
import pytest

from ghidra_mcp import jadx_plugin as jadx_plugin_mod
from ghidra_mcp.dex_strings import search_apk_dex_symbols
from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import (
    DEFAULT_WARMING_RETRY_AFTER_SECONDS,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
    JadxUnavailableError,
)
from ghidra_mcp.tools.jadx_plugin_tools import _dispatch_jadx_action, _needs_dex_fallback
from ghidra_mcp.tools.navigation import ToolInputError


# ------------------------------------------------------------------ Synthetic DEX/APK builder


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _build_synthetic_dex(
    *,
    extra_strings: list[str],
    methods: list[tuple[str, str, list[int]]],
    external_method_refs: list[tuple[str, str]] | None = None,
) -> bytes:
    class_descs = sorted({c for c, _, _ in methods})
    ext_refs = list(external_method_refs or [])
    ext_classes = sorted({c for c, _ in ext_refs if c not in class_descs})
    method_names = sorted({m for _, m, _ in methods} | {m for _, m in ext_refs})
    all_strings = sorted(set(extra_strings + class_descs + ext_classes + method_names + ["V"]))
    str_to_idx = {s: i for i, s in enumerate(all_strings)}

    types = sorted(set(class_descs + ext_classes + ["V"]))
    type_to_idx = {t: i for i, t in enumerate(types)}

    proto_shorty_idx = str_to_idx["V"]
    proto_ret_type_idx = type_to_idx["V"]

    raw_method_specs: list[tuple[int, int, int, list[int] | None]] = [
        (type_to_idx[c], 0, str_to_idx[m], insns) for c, m, insns in methods
    ] + [
        (type_to_idx[c], 0, str_to_idx[m], None) for c, m in ext_refs
    ]
    method_specs = sorted(raw_method_specs, key=lambda x: (x[0], x[2], x[1]))
    method_id_by_key = {(c, p, n): i for i, (c, p, n, _) in enumerate(method_specs)}

    str_ids_off = 112
    type_ids_off = str_ids_off + len(all_strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    meth_ids_off = proto_ids_off + 12
    cls_defs_off = meth_ids_off + len(method_specs) * 8
    data_off = cls_defs_off + len(class_descs) * 32

    data_buf = bytearray()

    def _align4() -> None:
        while (data_off + len(data_buf)) % 4 != 0:
            data_buf.append(0)

    str_data_offs: list[int] = []
    for s in all_strings:
        str_data_offs.append(data_off + len(data_buf))
        raw = s.encode("utf-8")
        data_buf.extend(_encode_uleb128(len(s)))
        data_buf.extend(raw)
        data_buf.append(0)

    code_offs: dict[int, int] = {}
    for midx, (_c, _p, _n, insns) in enumerate(method_specs):
        if insns is None:
            continue
        _align4()
        code_offs[midx] = data_off + len(data_buf)
        data_buf.extend(struct.pack("<HHHHII", 4, 0, 0, 0, 0, len(insns)))
        for u in insns:
            data_buf.extend(struct.pack("<H", u & 0xFFFF))

    class_data_offs: dict[int, int] = {}
    for cdesc in class_descs:
        cidx = type_to_idx[cdesc]
        cmethods = sorted(
            midx for (mc, _mp, _mn), midx in method_id_by_key.items() if mc == cidx and midx in code_offs
        )
        class_data_offs[cidx] = data_off + len(data_buf)
        data_buf.extend(_encode_uleb128(0))
        data_buf.extend(_encode_uleb128(0))
        data_buf.extend(_encode_uleb128(len(cmethods)))
        data_buf.extend(_encode_uleb128(0))
        prev = 0
        for midx in cmethods:
            data_buf.extend(_encode_uleb128(midx - prev))
            prev = midx
            data_buf.extend(_encode_uleb128(0x0001))
            data_buf.extend(_encode_uleb128(code_offs[midx]))

    file_size = data_off + len(data_buf)
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, 112)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into(
        "<12I", header, 56,
        len(all_strings), str_ids_off,
        len(types), type_ids_off,
        1, proto_ids_off,
        0, 0,
        len(method_specs), meth_ids_off,
        len(class_descs), cls_defs_off,
    )

    out = bytearray(header)
    for off in str_data_offs:
        out.extend(struct.pack("<I", off))
    for t in types:
        out.extend(struct.pack("<I", str_to_idx[t]))
    out.extend(struct.pack("<III", proto_shorty_idx, proto_ret_type_idx, 0))
    for cidx, pidx, nidx, _ in method_specs:
        out.extend(struct.pack("<HHI", cidx, pidx, nidx))
    for cdesc in class_descs:
        cidx = type_to_idx[cdesc]
        out.extend(struct.pack("<8I", cidx, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, class_data_offs[cidx], 0))
    out.extend(data_buf)
    return bytes(out)


def _build_multidex_apk(dest: Path) -> Path:
    s1 = "https://gateway.example.invalid/v1/login"
    c1, m1 = "Lcom/demo/auth/LoginSigner;", "signPayload"
    c2, m2 = "Lcom/demo/crypto/VaultCipher;", "decryptToken"
    c_ads, m_ads = "Lcom/ads/sdk/AdSigner;", "signBanner"
    d1_strings = sorted({s1, c1, m1, c2, m2, c_ads, m_ads, "Ljava/lang/String;", "signExternal", "V"})
    d1_idx = {s: i for i, s in enumerate(d1_strings)}
    dex1 = _build_synthetic_dex(
        extra_strings=[s1],
        methods=[
            (c1, m1, [0x001A, d1_idx[s1], 0x000E]),
            (c2, m2, [0x000E]),
            (c_ads, m_ads, [0x000E]),
        ],
        external_method_refs=[("Ljava/lang/String;", "signExternal")],
    )

    s2 = "https://gateway.example.invalid/v2/refresh"
    c3, m3 = "Lcom/demo/net/SessionManager;", "refreshSigner"
    d2_strings = sorted({s2, c3, m3, "V"})
    d2_idx = {s: i for i, s in enumerate(d2_strings)}
    dex2 = _build_synthetic_dex(
        extra_strings=[s2],
        methods=[(c3, m3, [0x001A, d2_idx[s2], 0x000E])],
    )

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", dex1)
        zf.writestr("classes2.dex", dex2)
    return dest


# ------------------------------------------------------------------ 1. P0-5: Strip loaded_path


def test_p0_5_strip_loaded_path_from_all_external_load_and_warming_responses() -> None:
    ready = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(
                    202,
                    json={
                        "dispatched": True,
                        "ready": False,
                        "path": "/files/by-sha/secret-container-path.apk",
                        "loaded_path": "/files/f1/data/app.apk",
                    },
                )
            if request.url.path == "/health":
                if not ready:
                    return httpx.Response(
                        200,
                        json={
                            "status": "healthy",
                            "apk_loaded": False,
                            "load_state": "loading",
                            "busy": True,
                            "input_paths": ["/files/f1/data/app.apk"],
                            "warmup": {"phase": "PHASE1_DECOMPILE", "percent": 42},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": True,
                        "load_state": "loaded",
                        "busy": False,
                        "input_paths": ["/files/f1/data/app.apk"],
                    },
                )
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, transport_factory=make_transport, poll_initial_seconds=0.01, poll_max_seconds=0.02)

    async def run() -> None:
        nonlocal ready
        sha = "a" * 64
        container_path = "/files/f1/data/app.apk"

        # 1. Warming response (_build_warming_response)
        r_warm = await plugin.load_file(container_path, sha256=sha, wait_ready=True, wait_seconds=0.05)
        assert r_warm["ok"] is False
        assert r_warm["status"] == "warming"
        assert "loaded_path" not in r_warm
        assert "path" not in r_warm
        assert r_warm["loaded_name"] == "app.apk"
        assert r_warm["sha256"] == sha
        assert "/files/" not in str(r_warm)

        # 2. Finalize load response (_finalize_load_res)
        ready = True
        for _ in range(50):
            if plugin.instances[0].loaded_sha256 == sha:
                break
            await asyncio.sleep(0.01)
        assert plugin.instances[0].loaded_sha256 == sha

        # 3. Already loaded response (_already_loaded_resp)
        r_already = await plugin.load_file(container_path, sha256=sha)
        assert r_already["ok"] is True
        assert r_already["already_loaded"] is True
        assert "loaded_path" not in r_already
        assert "path" not in r_already
        assert r_already["loaded_name"] == "app.apk"
        assert r_already["sha256"] == sha
        assert "/files/" not in str(r_already)

        # 4. Direct sync 200 _finalize_load_res on a fresh sha
        sha2 = "b" * 64
        r_sync = plugin._finalize_load_res(
            plugin.instances[0],
            {"ok": True, "path": "/files/f2/data/sync.apk", "loaded_path": "/files/f2/data/sync.apk"},
            "/files/f2/data/sync.apk",
        )
        assert "loaded_path" not in r_sync
        assert "path" not in r_sync
        assert r_sync["loaded_name"] == "sync.apk"
        assert "/files/" not in str(r_sync)
        del sha2

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------------------------------------------ 2. P0-3: 0s fail-fast on in-flight load


def test_p0_3_inflight_load_read_requests_fail_fast_zero_wait_with_cached_progress() -> None:
    ready = False
    load_posts = 0
    manifest_calls = 0

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal load_posts, manifest_calls
            if request.url.path == "/load-file":
                load_posts += 1
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                if not ready:
                    return httpx.Response(
                        200,
                        json={
                            "status": "healthy",
                            "apk_loaded": False,
                            "load_state": "loading",
                            "busy": True,
                            "warmup": {"phase": "PHASE1_DECOMPILE", "percent": 60},
                            "classes_loaded": 600,
                            "classes_total": 1000,
                        },
                    )
                return httpx.Response(
                    200,
                    json={"status": "healthy", "apk_loaded": True, "load_state": "loaded", "busy": False},
                )
            if request.url.path == "/manifest":
                manifest_calls += 1
                return httpx.Response(200, json={"content": "<manifest/>"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.01,
        poll_max_seconds=0.02,
        warming_retry_max_seconds=15.0,
    )

    async def run() -> None:
        nonlocal ready
        sha = "c" * 64
        path = f"/files/by-sha/{sha}.apk"

        r_load = await plugin.load_file(path, sha256=sha, wait_ready=True, wait_seconds=0.06)
        assert r_load["ok"] is False
        assert r_load["status"] == "warming"
        assert load_posts == 1

        # Subsequent read WITH auto_load_path MUST fail fast (0s, NOT 15s!) with cached progress
        t0 = time.monotonic()
        r_read1 = await plugin.request("GET", "/manifest", sha256=sha, auto_load_path=path)
        elapsed1 = time.monotonic() - t0
        assert elapsed1 < 0.25, f"Read blocked for {elapsed1:.3f}s instead of 0s fail-fast"
        assert r_read1["ok"] is False
        assert r_read1["status"] == "warming"
        assert r_read1["retry_after"] == DEFAULT_WARMING_RETRY_AFTER_SECONDS
        assert r_read1["progress"]["phase"] == "PHASE1_DECOMPILE"
        assert r_read1["progress"]["classes_loaded"] == 600
        assert r_read1["progress"]["classes_total"] == 1000
        assert "loaded_path" not in r_read1
        assert load_posts == 1
        assert manifest_calls == 0

        # Subsequent read WITHOUT auto_load_path MUST also fail fast (0s) with cached progress
        t1 = time.monotonic()
        r_read2 = await plugin.request("GET", "/manifest", sha256=sha)
        elapsed2 = time.monotonic() - t1
        assert elapsed2 < 0.25, f"Read blocked for {elapsed2:.3f}s instead of 0s fail-fast"
        assert r_read2["ok"] is False
        assert r_read2["status"] == "warming"
        assert r_read2["progress"]["classes_loaded"] == 600

        # Once background load finishes, read succeeds normally
        ready = True
        for _ in range(50):
            if plugin.instances[0].loaded_sha256 == sha:
                break
            await asyncio.sleep(0.01)
        r_ok = await plugin.request("GET", "/manifest", sha256=sha)
        assert r_ok["ok"] is True
        assert r_ok["content"] == "<manifest/>"
        assert manifest_calls == 1

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------------------------------------------ 3. P1-2: record_sidecar_audit on /load-file


def test_p1_2_execute_load_file_records_sidecar_audit_on_success_async_and_pre_dispatch_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(jadx_plugin_mod, "record_sidecar_audit", lambda **kw: events.append(kw))

    mode = "sync200"

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                if mode == "sync200":
                    return httpx.Response(200, json={"ok": True, "ready": True})
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                if mode == "async_fail":
                    return httpx.Response(
                        200,
                        json={"status": "healthy", "apk_loaded": False, "load_state": "failed", "load_error": "bad dex"},
                    )
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, transport_factory=make_transport, poll_initial_seconds=0.005, poll_max_seconds=0.01)

    async def run() -> None:
        nonlocal mode
        # 1. Sync 200 load -> POST /load-file recorded once
        r1 = await plugin.load_file("/files/f1/data/a.apk", sha256="1" * 64)
        assert r1["ok"] is True
        post_events_1 = [e for e in events if e["operation"] == "POST /load-file"]
        assert len(post_events_1) == 1
        assert post_events_1[0]["engine"] == "jadx"
        assert post_events_1[0]["status"] == "ok"
        assert post_events_1[0]["http_status"] == 200

        # 2. Async 202 load failing during poll -> POST /load-file (202) + WAIT /load-file (error)
        events.clear()
        mode = "async_fail"
        r2 = await plugin.load_file("/files/f2/data/bad.apk", sha256="2" * 64)
        assert r2["ok"] is False
        assert r2["status"] == "load_failed"
        ops2 = {e["operation"]: e for e in events}
        assert "POST /load-file" in ops2 and ops2["POST /load-file"]["http_status"] == 202
        assert "WAIT /load-file" in ops2 and ops2["WAIT /load-file"]["status"] == "error"
        assert ops2["WAIT /load-file"]["error_type"] == "load_failed"

        # 3. Pool saturated before HTTP dispatch -> POST /load-file error recorded via try/finally
        events.clear()
        plugin.instances[0].inflight = 1
        r3 = await plugin.load_file("/files/f3/data/c.apk", sha256="3" * 64)
        plugin.instances[0].inflight = 0
        assert r3["ok"] is False
        assert r3["status"] == "pool_saturated"
        assert any(e["operation"] == "POST /load-file" and e["error_type"] == "pool_saturated" for e in events)

        # 4. All instances unavailable -> JadxUnavailableError still audited via try/finally
        events.clear()
        plugin.instances[0].oom_detected = True
        with pytest.raises(JadxUnavailableError):
            await plugin.load_file("/files/f4/data/d.apk", sha256="4" * 64)
        assert any(e["operation"] == "POST /load-file" and e["error_type"] == "JadxUnavailableError" for e in events)

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------------------------------------------ 4. Pure-Python DEX symbols search


def test_search_apk_dex_symbols_classes_methods_symbols_filters_and_speed(tmp_path: Path) -> None:
    apk = _build_multidex_apk(tmp_path / "app.apk")

    t0 = time.monotonic()
    res_cls = search_apk_dex_symbols(apk, "Signer", kind="classes", limit=100)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.2
    assert res_cls["ok"] is True
    assert res_cls["source_channel"] == "dex_fast_path"
    assert res_cls["complete"] is True
    assert res_cls["coverage_pct"] == 100.0
    assert res_cls["dex_files_scanned"] == 2
    assert set(res_cls["classes"]) == {"com.demo.auth.LoginSigner", "com.ads.sdk.AdSigner"}
    assert res_cls["methods"] == []

    # Exclude filter drops com.ads
    res_cls_ex = search_apk_dex_symbols(apk, "Signer", kind="classes", exclude="com.ads")
    assert res_cls_ex["classes"] == ["com.demo.auth.LoginSigner"]

    # Package filter + exact match on simple class name
    res_exact = search_apk_dex_symbols(
        apk, "VaultCipher", kind="classes", match_mode="exact", package_filter="com.demo.crypto"
    )
    assert res_exact["classes"] == ["com.demo.crypto.VaultCipher"]

    # Methods search across multidex (excludes external java.lang.String.signExternal!)
    res_meth = search_apk_dex_symbols(apk, "sign", kind="methods", package_filter="com.demo")
    assert res_meth["ok"] is True
    assert {m["method"] for m in res_meth["methods"]} == {
        "com.demo.auth.LoginSigner.signPayload",
        "com.demo.net.SessionManager.refreshSigner",
    }
    assert all(m["method_signature"] == "()V" for m in res_meth["methods"])
    assert not any("java.lang.String" in m["class_name"] for m in res_meth["methods"])

    # Qualified class.method search
    res_qual = search_apk_dex_symbols(apk, "LoginSigner.signPayload", kind="methods")
    assert [m["method"] for m in res_qual["methods"]] == ["com.demo.auth.LoginSigner.signPayload"]

    # Symbols search returns BOTH classes and methods
    res_sym = search_apk_dex_symbols(apk, "Signer", kind="symbols", package_filter="com.demo")
    assert res_sym["ok"] is True
    assert res_sym["classes"] == ["com.demo.auth.LoginSigner"]
    assert [m["method"] for m in res_sym["methods"]] == ["com.demo.net.SessionManager.refreshSigner"]
    assert res_sym["total"] == 2
    assert len(res_sym["matches"]) == 2

    # Pagination (offset + limit + truncated)
    res_page = search_apk_dex_symbols(apk, "Signer", kind="symbols", package_filter="com.demo", offset=1, limit=1)
    assert res_page["total"] == 2
    assert len(res_page["matches"]) == 1
    assert res_page["truncated"] is False

    # Missing file fails cleanly without leaking full path
    res_missing = search_apk_dex_symbols(tmp_path / "nope.apk", "Signer")
    assert res_missing["ok"] is False
    assert str(tmp_path) not in res_missing["error"]


# ------------------------------------------------------------------ 5. _dispatch_search fast-path & hints


def test_dispatch_search_zero_wait_dex_fastpath_warming_fallback_and_clean_hints(tmp_path: Path) -> None:
    assert _needs_dex_fallback({"ok": False, "status": "warming"}) == (True, False)
    assert _needs_dex_fallback({"ok": False, "status": "apk_not_ready"}) == (True, False)
    assert _needs_dex_fallback({"ok": False, "status": "busy", "error": "apk_not_ready"}) == (True, False)
    assert _needs_dex_fallback({"ok": False, "error": "warming"}) == (True, False)

    store = FileStore(tmp_path / "files")
    apk_path = _build_multidex_apk(tmp_path / "src.apk")
    stored = store.add_export("demo.apk", lambda s: s.write(apk_path.read_bytes()))

    seen_paths: list[str] = []
    delamain_503_mode = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.path)
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                return httpx.Response(
                    200,
                    json={"status": "healthy", "apk_loaded": False, "load_state": "loading", "busy": True},
                )
            if request.url.path == "/submit-code-search":
                return httpx.Response(202, json={"ticket": "tk-99", "status": "running"})
            if request.url.path == "/code-search-status":
                return httpx.Response(200, json={"ticket": "tk-99", "status": "running"})
            if delamain_503_mode:
                return httpx.Response(503, json={"error": "apk_not_ready", "retry_after": 3})
            return httpx.Response(404, json={"error": "unexpected"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files")
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        poll_initial_seconds=0.05,
        poll_max_seconds=0.1,
        transient_503_delays=(),
        warming_retry_max_seconds=0.05,
        warming_retry_initial_seconds=0.01,
    )

    async def run() -> None:
        nonlocal delamain_503_mode

        # 1. Pre-Delamain 0-wait fast-path when APK is not yet loaded / warming:
        #    strings, classes, methods, symbols ALL serve immediately with ok=True!
        t0 = time.monotonic()
        r_str = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="strings",
            query="gateway.example.invalid", file_id=stored.file_id,
        )
        r_cls = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="classes",
            query="LoginSigner", file_id=stored.file_id,
        )
        r_mth = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="methods",
            query="decryptToken", file_id=stored.file_id,
        )
        r_sym = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="symbols",
            query="Signer", package="com.demo", file_id=stored.file_id,
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"4 fast-path searches took {elapsed:.3f}s"

        # opt69 P0-3: DEX-only fast-path while JADX is warming omits
        # resource_strings / deobfuscated JADX symbols and honestly reports partial.
        for res in (r_str, r_cls, r_mth, r_sym):
            assert res["ok"] is True
            assert res["source_channel"] == "dex_fast_path"
            assert res["jadx_status"] == "warming"
            assert res["complete"] is False
            assert res["analysis_status"] == "partial"

        assert any(m["method"] == "com.demo.auth.LoginSigner.signPayload" for m in r_str["matches"])
        assert r_cls["classes"] == ["com.demo.auth.LoginSigner"]
        assert [m["method"] for m in r_mth["methods"]] == ["com.demo.crypto.VaultCipher.decryptToken"]
        assert r_sym["classes"] == ["com.demo.auth.LoginSigner"]
        assert [m["method"] for m in r_sym["methods"]] == ["com.demo.net.SessionManager.refreshSigner"]

        # Background load was triggered, zero Delamain search routes blocked!
        await asyncio.sleep(0.05)
        assert "/load-file" in seen_paths
        assert "/search-classes-by-keyword" not in seen_paths
        assert "/search-string-literals" not in seen_paths

        # 2. Post-Delamain fallback when slot thinks APK is loaded but Delamain returns 503 apk_not_ready
        delamain_503_mode = True
        plugin.instances[0].loaded_sha256 = stored.sha256
        plugin.instances[0].loaded_path = f"/files/by-sha/{stored.sha256}.apk"
        plugin.instances[0].pending_sha256 = None

        r_fb_cls = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="classes",
            query="VaultCipher", file_id=stored.file_id,
        )
        assert r_fb_cls["ok"] is True
        assert r_fb_cls["source_channel"] == "dex_fast_path"
        assert r_fb_cls["jadx_status"] == "warming"
        assert r_fb_cls["classes"] == ["com.demo.crypto.VaultCipher"]

        # Re-mark loaded for string fallback test (503 apk_not_ready cleared or marked warming)
        plugin.instances[0].loaded_sha256 = stored.sha256
        r_fb_str = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="strings", scope="source",
            query="gateway.example.invalid", file_id=stored.file_id,
        )
        assert r_fb_str["ok"] is True
        assert r_fb_str["source_channel"] == "dex_fast_path"
        assert r_fb_str["jadx_status"] == "warming"
        assert r_fb_str["complete"] is False
        assert r_fb_str["analysis_status"] == "partial"

        # 3. Clean stale old tool names (jadx_analyze -> analyze(engine='jadx', ...)) in hints & errors
        with pytest.raises(ToolInputError) as exc_route:
            await _dispatch_jadx_action(plugin=plugin, action="route", args={"route": "/load-file"})
        assert "analyze(engine='jadx', action='help')" in str(exc_route.value)
        assert "jadx_analyze" not in str(exc_route.value)

        with pytest.raises(ToolInputError) as exc_act:
            await _dispatch_jadx_action(plugin=plugin, action="bad_action")
        assert "analyze(engine='jadx')" in str(exc_act.value)
        assert "jadx_analyze" not in str(exc_act.value)

        hlp = await _dispatch_jadx_action(plugin=plugin, action="help")
        assert "analyze(engine='jadx'" in hlp["actions"]["help"]["summary"]
        assert "jadx_analyze" not in hlp["actions"]["help"]["summary"]

        # Code search timeout hint
        delamain_503_mode = False
        plugin.instances[0].loaded_sha256 = stored.sha256
        r_code = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="code",
            query="sign", file_id=stored.file_id, timeout_seconds=0.5,
        )
        assert "analyze(engine='jadx', action='route'" in r_code["hint"]
        assert "jadx_analyze" not in r_code["hint"]

        await plugin.aclose()

    asyncio.run(run())
