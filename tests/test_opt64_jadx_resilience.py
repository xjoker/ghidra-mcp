"""opt64 tests: JADX/Delamain resilience, unified sidecar audit, DEX fast-path, and tool fixes."""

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
from ghidra_mcp.dex_strings import search_apk_dex_strings
from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import (
    JadxInstanceError,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
)
from ghidra_mcp.tools.jadx_plugin_tools import _dispatch_jadx_action, _resolve_file_target
from ghidra_mcp.tools.navigation import ToolInputError


# ------------------------------------------------------------------ Synthetic DEX builder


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


def _encode_mutf8(text: str) -> bytes:
    utf16 = text.encode("utf-16-le")
    out = bytearray()
    for i in range(0, len(utf16), 2):
        cu = utf16[i] | (utf16[i + 1] << 8)
        if cu == 0:
            out.extend(b"\xc0\x80")
        elif cu < 0x80:
            out.append(cu)
        elif cu < 0x800:
            out.append(0xC0 | (cu >> 6))
            out.append(0x80 | (cu & 0x3F))
        else:
            out.append(0xE0 | (cu >> 12))
            out.append(0x80 | ((cu >> 6) & 0x3F))
            out.append(0x80 | (cu & 0x3F))
    return bytes(out)


def _build_synthetic_dex(
    *,
    extra_strings: list[str],
    methods: list[tuple[str, str, list[int]]],
) -> bytes:
    """Build a valid minimal DEX 035 binary with specified strings and method code_items.

    Each entry in `methods` is `(class_descriptor, method_name, code_units_uint16)`.
    """
    class_descs = sorted({c for c, _, _ in methods})
    method_names = sorted({m for _, m, _ in methods})
    all_strings = sorted(set(extra_strings + class_descs + method_names + ["V"]))
    str_to_idx = {s: i for i, s in enumerate(all_strings)}

    types = sorted(set(class_descs + ["V"]))
    type_to_idx = {t: i for i, t in enumerate(types)}

    # One proto: ()V
    proto_shorty_idx = str_to_idx["V"]
    proto_ret_type_idx = type_to_idx["V"]

    # Sort method_ids by (class_idx, name_idx, proto_idx)
    method_specs = sorted(
        ((type_to_idx[c], 0, str_to_idx[m], insns) for c, m, insns in methods),
        key=lambda x: (x[0], x[2], x[1]),
    )
    method_id_by_key = {(c, p, n): i for i, (c, p, n, _) in enumerate(method_specs)}

    # Layout offsets after 112-byte header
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

    # 1. string_data_items
    str_data_offs: list[int] = []
    for s in all_strings:
        str_data_offs.append(data_off + len(data_buf))
        mutf = _encode_mutf8(s)
        utf16_len = len(s.encode("utf-16-le")) // 2
        data_buf.extend(_encode_uleb128(utf16_len))
        data_buf.extend(mutf)
        data_buf.append(0)

    # 2. code_items per method
    code_offs: dict[int, int] = {}
    for midx, (_c, _p, _n, insns) in enumerate(method_specs):
        _align4()
        code_offs[midx] = data_off + len(data_buf)
        data_buf.extend(struct.pack("<HHHHII", 4, 0, 0, 0, 0, len(insns)))
        for u in insns:
            data_buf.extend(struct.pack("<H", u & 0xFFFF))

    # 3. class_data_items per class
    class_data_offs: dict[int, int] = {}
    for cdesc in class_descs:
        cidx = type_to_idx[cdesc]
        cmethods = sorted(
            midx for (mc, _mp, _mn), midx in method_id_by_key.items() if mc == cidx
        )
        class_data_offs[cidx] = data_off + len(data_buf)
        # static_fields=0, instance_fields=0, direct_methods=len, virtual_methods=0
        data_buf.extend(_encode_uleb128(0))
        data_buf.extend(_encode_uleb128(0))
        data_buf.extend(_encode_uleb128(len(cmethods)))
        data_buf.extend(_encode_uleb128(0))
        prev = 0
        for midx in cmethods:
            data_buf.extend(_encode_uleb128(midx - prev))
            prev = midx
            data_buf.extend(_encode_uleb128(0x0001))  # public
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


def _build_test_apk(dest: Path) -> Path:
    # Precompute string indices for dex1 and dex2
    s_url = "https://secret.api.example/v2/token"
    s_key = "AES_GCM_MASTER_KEY_9912"
    s_emoji = "vault\x00🔒key"
    s_pool_only = "https://pool-only.example/cfg"

    c1, m1 = "Lcom/example/auth/TokenClient;", "fetchToken"
    c2, m2 = "Lcom/example/crypto/AesBox;", "deriveKey"
    d1_strings = sorted({s_url, s_key, s_emoji, s_pool_only, c1, m1, c2, m2, "V"})
    d1_idx = {s: i for i, s in enumerate(d1_strings)}

    # Method 1: nop, const-string v0, s_url (0x1a), return-void, followed by fill-array-data-payload
    # containing 0x001a bytes that MUST NOT be misread as const-string!
    m1_insns = [
        0x0000,                  # nop
        0x001A, d1_idx[s_url],   # const-string v0, s_url
        0x000E,                  # return-void
        0x0300, 2, 2, 0,         # fill-array-data-payload: elem_width=2, size=2
        0x001A, d1_idx[s_key],   # raw payload data mimicking const-string s_key!
    ]
    # Method 2: const-string/jumbo v0, s_key (0x1b), const-string v1, s_emoji (0x1a), return-void
    s_key_id = d1_idx[s_key]
    m2_insns = [
        0x001B, s_key_id & 0xFFFF, (s_key_id >> 16) & 0xFFFF,  # const-string/jumbo v0, s_key
        0x011A, d1_idx[s_emoji],                                # const-string v1, s_emoji
        0x000E,                                                 # return-void
    ]
    dex1 = _build_synthetic_dex(
        extra_strings=[s_url, s_key, s_emoji, s_pool_only],
        methods=[(c1, m1, m1_insns), (c2, m2, m2_insns)],
    )

    s_dex2 = "https://secondary.api.example/ping"
    c3, m3 = "Lcom/example/net/PingWorker;", "sendPing"
    d2_strings = sorted({s_dex2, c3, m3, "V"})
    d2_idx = {s: i for i, s in enumerate(d2_strings)}
    dex2 = _build_synthetic_dex(
        extra_strings=[s_dex2],
        methods=[(c3, m3, [0x001A, d2_idx[s_dex2], 0x000E])],
    )

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", dex1)
        zf.writestr("classes2.dex", dex2)
    return dest


# ------------------------------------------------------------------ 1. Dual-replica dedup & SHA affinity


def test_same_sha256_dual_replica_dedup_in_select_instance_for_read() -> None:
    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"served_by": slot.instance_id})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650", "http://delamain-2:8650"))
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

    async def run() -> None:
        sha = "a" * 64
        # Both healthy slots hold the SAME APK
        plugin.instances[0].loaded_sha256 = sha
        plugin.instances[1].loaded_sha256 = sha
        plugin.instances[0].inflight = 3
        plugin.instances[1].inflight = 0

        # Un-scoped read MUST succeed and pick the less busy slot (delamain-2) instead of raising!
        res = await plugin.request("GET", "/manifest")
        assert res["ok"] is True
        assert res["instance_id"] == "delamain-2"

        # If delamain-2 is reloading, pick non-reloading delamain-1 even with higher inflight
        plugin.instances[1].reloading = True
        res2 = await plugin.request("GET", "/manifest")
        assert res2["ok"] is True
        assert res2["instance_id"] == "delamain-1"

        # Cleanup inflight and verify DIFFERENT APKs still raise ambiguity error
        plugin.instances[0].inflight = 0
        plugin.instances[1].reloading = False
        plugin.instances[1].loaded_sha256 = "b" * 64
        with pytest.raises(JadxInstanceError, match="跨 APK 误读"):
            await plugin.request("GET", "/manifest")

        await plugin.aclose()

    asyncio.run(run())


def test_sha_affinity_in_auto_load_prevents_duplicating_apk_onto_second_slot() -> None:
    load_slots: list[str] = []

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                load_slots.append(slot.instance_id)
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/manifest":
                return httpx.Response(200, json={"content": f"ok:{slot.instance_id}"})
            return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650", "http://delamain-2:8650"))
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

    async def run() -> None:
        sha = "c" * 64
        # Pre-place sha on delamain-2 (even though delamain-1 is empty and might be rendezvous home)
        plugin.instances[1].loaded_sha256 = sha
        plugin.instances[1].loaded_path = f"/files/by-sha/{sha}.apk"

        # Auto-load read with explicit sha or by-sha path MUST route to delamain-2, zero new /load-file!
        r1 = await plugin.request("GET", "/manifest", sha256=sha, auto_load_path=f"/files/by-sha/{sha}.apk")
        assert r1["ok"] is True
        assert r1["instance_id"] == "delamain-2"

        r2 = await plugin.request("GET", "/manifest", auto_load_path=f"/files/by-sha/{sha}.apk")
        assert r2["ok"] is True
        assert r2["instance_id"] == "delamain-2"

        # Even if delamain-2 has inflight > 0, load_file for same sha MUST NOT duplicate onto empty delamain-1
        plugin.instances[1].inflight = 1
        r3 = await plugin.load_file(f"/files/by-sha/{sha}.apk", sha256=sha)
        assert r3["ok"] is True
        assert r3["already_loaded"] is True
        assert r3["instance_id"] == "delamain-2"
        plugin.instances[1].inflight = 0

        # If delamain-2 has pending_sha256 == sha_new, _select_instance_for_load picks delamain-2, NOT empty delamain-1
        sha_new = "d" * 64
        plugin.instances[1].loaded_sha256 = None
        plugin.instances[1].pending_sha256 = sha_new
        chosen = plugin._select_instance_for_load(sha_new)
        assert chosen is not None and chosen.instance_id == "delamain-2"

        await plugin.aclose()

    asyncio.run(run())
    assert load_slots == []


# ------------------------------------------------------------------ 2. Unified sidecar audit on ALL paths


def test_unified_sidecar_audit_records_all_success_error_timeout_transport_and_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[dict[str, Any]] = []
    monkeypatch.setattr(jadx_plugin_mod, "record_sidecar_audit", lambda **kw: events.append(kw))

    cancel_started = asyncio.Event()

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            p = request.url.path
            if p == "/ok":
                return httpx.Response(200, json={"v": 1})
            if p == "/not-found":
                return httpx.Response(404, json={"error": "missing"})
            if p == "/server-err":
                return httpx.Response(500, json={"error": "boom"})
            if p == "/timeout":
                raise httpx.ReadTimeout("timed out")
            if p == "/read-err":
                raise httpx.ReadError("connection reset by peer")
            if p == "/conn-err":
                raise httpx.ConnectError("refused")
            if p == "/cancel":
                cancel_started.set()
                await asyncio.sleep(10.0)
                return httpx.Response(200, json={"ok": True})
            if p == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            return httpx.Response(404, json={"error": "unknown"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, breaker_threshold=10, transport_factory=make_transport, transient_503_delays=())

    async def run() -> None:
        assert (await plugin.request("GET", "/ok", instance_id="delamain-1"))["ok"] is True
        assert (await plugin.request("GET", "/not-found", instance_id="delamain-1"))["http_status"] == 404
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/server-err", instance_id="delamain-1")
        assert (await plugin.request("GET", "/timeout", instance_id="delamain-1"))["status"] == "timeout"
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/read-err", instance_id="delamain-1")
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/conn-err", instance_id="delamain-1")

        # Cancel an in-flight request inside owner loop by cancelling the caller coroutine?
        # Calling _send_to_slot directly on running loop tests task cancellation cleanly.
        task = asyncio.create_task(plugin._send_to_slot(plugin.instances[0], "GET", "/cancel"))
        await asyncio.wait_for(cancel_started.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        await plugin.aclose()

    asyncio.run(run())

    by_op = {e["operation"]: e for e in events}
    assert by_op["GET /ok"]["status"] == "ok" and by_op["GET /ok"]["http_status"] == 200
    assert by_op["GET /not-found"]["status"] == "error" and by_op["GET /not-found"]["http_status"] == 404
    assert by_op["GET /server-err"]["status"] == "error" and by_op["GET /server-err"]["http_status"] == 500
    assert by_op["GET /timeout"]["status"] == "timeout" and by_op["GET /timeout"]["error_type"] == "ReadTimeout"
    assert by_op["GET /read-err"]["status"] == "error" and by_op["GET /read-err"]["error_type"] == "ReadError"
    assert by_op["GET /conn-err"]["status"] == "error" and by_op["GET /conn-err"]["error_type"] == "ConnectError"
    assert by_op["GET /cancel"]["status"] == "cancelled" and by_op["GET /cancel"]["error_type"] == "CancelledError"


# ------------------------------------------------------------------ 3. Heavy-route concurrency cap & ReadError reconcile


def test_heavy_route_per_slot_concurrency_cap_and_read_error_health_reconciliation() -> None:
    active_heavy = 0
    max_active_heavy = 0
    health_calls = 0
    restarted_unloaded = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal active_heavy, max_active_heavy, health_calls
            p = request.url.path
            if p in {"/native-surface", "/search-string-literals", "/xrefs-to-class", "/callers-chain"}:
                active_heavy += 1
                max_active_heavy = max(max_active_heavy, active_heavy)
                try:
                    await asyncio.sleep(0.03)
                    return httpx.Response(200, json={"route": p})
                finally:
                    active_heavy -= 1
            if p == "/reset-me":
                raise httpx.ReadError("Connection reset by peer")
            if p == "/health":
                health_calls += 1
                if restarted_unloaded:
                    return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "idle"})
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": True, "load_state": "loaded"})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg, breaker_threshold=5, transport_factory=make_transport)

    async def run() -> None:
        nonlocal restarted_unloaded
        sha = "e" * 64
        plugin.instances[0].loaded_sha256 = sha

        # Fire 4 concurrent heavy requests on the same slot -> MUST serialize (max concurrency == 1)
        results = await asyncio.gather(
            plugin.request("GET", "/native-surface", sha256=sha),
            plugin.request("GET", "/search-string-literals", sha256=sha),
            plugin.request("GET", "/xrefs-to-class", sha256=sha),
            plugin.request("GET", "/callers-chain", sha256=sha),
        )
        assert all(r["ok"] is True for r in results)
        assert max_active_heavy == 1

        # Simulate JVM crash/restart unloaded on ReadError -> immediate /health reconciliation clears stale loaded_sha256
        restarted_unloaded = True
        with pytest.raises(JadxInstanceError):
            await plugin.request("GET", "/reset-me", sha256=sha)
        assert health_calls >= 1
        assert plugin.instances[0].loaded_sha256 is None
        assert plugin.instances[0].stale is False

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------------------------------------------ 4. Bounded warming retry


def test_bounded_warming_retry_recovers_on_ready_and_respects_budget() -> None:
    attempts = 0
    always_warming = False

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "warming", "busy": True})
            if request.url.path == "/manifest":
                attempts += 1
                if always_warming or attempts < 3:
                    return httpx.Response(503, json={"error": "apk_not_ready", "retry_after": 2})
                return httpx.Response(200, json={"content": "<manifest recovered='true'/>"})
            return httpx.Response(404, json={"error": "not found"})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(
        cfg,
        transport_factory=make_transport,
        transient_503_delays=(),
        warming_retry_max_seconds=0.35,
        warming_retry_initial_seconds=0.02,
    )

    async def run() -> None:
        nonlocal always_warming, attempts
        sha = "f" * 64
        plugin.instances[0].loaded_sha256 = sha

        # 1. Recovers on 3rd attempt within bounded backoff
        r_ok = await plugin.request("GET", "/manifest", sha256=sha, timeout_seconds=2.0)
        assert r_ok["ok"] is True
        assert r_ok["content"] == "<manifest recovered='true'/>"
        assert attempts == 3

        # 2. When persistently warming, exits inside warming budget with structured warming + retry_after
        always_warming = True
        attempts = 0
        t0 = time.monotonic()
        r_warm = await plugin.request("GET", "/manifest", sha256=sha, timeout_seconds=5.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0
        assert attempts >= 2
        assert r_warm["ok"] is False
        assert r_warm["status"] == "warming"
        assert r_warm["retry_after"] == 2
        assert r_warm["retry_after_seconds"] == 2

        await plugin.aclose()

    asyncio.run(run())


# ------------------------------------------------------------------ 5. Pure-Python DEX scanner


def test_dex_strings_fast_path_parses_multidex_const_string_jumbo_mutf8_and_skips_payloads(tmp_path: Path) -> None:
    apk = _build_test_apk(tmp_path / "app.apk")

    t0 = time.monotonic()
    res = search_apk_dex_strings(apk, "https://")
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0
    assert res["ok"] is True
    assert res["complete"] is True
    assert res["coverage_pct"] == 100.0
    assert res["dex_files_scanned"] == 2
    assert res["source_channel"] == "dex_fast_path"

    values = {m["value"] for m in res["matches"]}
    assert "https://secret.api.example/v2/token" in values
    assert "https://secondary.api.example/ping" in values
    assert "https://pool-only.example/cfg" in values

    by_val = {m["value"]: m for m in res["matches"]}
    assert by_val["https://secret.api.example/v2/token"]["method"] == "com.example.auth.TokenClient.fetchToken"
    assert by_val["https://secret.api.example/v2/token"]["opcode"] == "const-string"
    assert by_val["https://secondary.api.example/ping"]["method"] == "com.example.net.PingWorker.sendPing"
    assert by_val["https://secondary.api.example/ping"]["dex"] == "classes2.dex"
    assert by_val["https://pool-only.example/cfg"]["opcode"] == "string_pool"

    # const-string/jumbo match MUST come ONLY from AesBox.deriveKey (NOT false-positive from TokenClient payload!)
    res_key = search_apk_dex_strings(apk, "AES_GCM_MASTER_KEY")
    assert len(res_key["matches"]) == 1
    assert res_key["matches"][0]["method"] == "com.example.crypto.AesBox.deriveKey"
    assert res_key["matches"][0]["opcode"] == "const-string-jumbo"

    # MUTF-8 embedded NUL + CESU-8 surrogate emoji
    res_emoji = search_apk_dex_strings(apk, "🔒", regex=False)
    assert len(res_emoji["matches"]) == 1
    assert res_emoji["matches"][0]["value"] == "vault\x00🔒key"
    assert res_emoji["matches"][0]["class_name"] == "com.example.crypto.AesBox"

    # Package filter + regex
    res_pkg = search_apk_dex_strings(apk, r"https://.*example", regex=True, package_filter="com.example.net")
    assert [m["method"] for m in res_pkg["matches"]] == ["com.example.net.PingWorker.sendPing"]


# ------------------------------------------------------------------ 6. Tool fixes: source_of, scope, DEX fallback, jni_bridge package


def test_source_of_exception_not_swallowed_and_diagnostics_preserved(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",))
    plugin = JadxPlugin(cfg)

    class _ExplodingWorkspace:
        def resolve_program_id(self, pid: str) -> str:
            return pid

        def source_of(self, pid: str) -> dict[str, Any] | None:
            raise RuntimeError("sqlite metadata store locked")

    with pytest.raises(ToolInputError, match="sqlite metadata store locked"):
        _resolve_file_target(plugin=plugin, file_store=store, workspace=_ExplodingWorkspace(), program_id="prog_broken")

    class _EmptySourceWorkspace:
        def resolve_program_id(self, pid: str) -> str:
            return pid

        def source_of(self, pid: str) -> dict[str, Any] | None:
            return None

    with pytest.raises(ToolInputError, match="workspace.source_of"):
        asyncio.run(
            _dispatch_jadx_action(
                plugin=plugin, file_store=store, workspace=_EmptySourceWorkspace(),
                action="load", program_id="prog_unlinked",
            )
        )


def test_search_scope_dex_fallback_and_jni_bridge_package_filter(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    apk_path = _build_test_apk(tmp_path / "src.apk")
    stored = store.add_export("sample.apk", lambda s: s.write(apk_path.read_bytes()))

    seen_calls: list[tuple[str, dict[str, str]]] = []
    low_coverage = True

    def make_transport(slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            seen_calls.append((request.url.path, dict(request.url.params)))
            p = request.url.path
            if p == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if p == "/search-string-literals":
                if low_coverage:
                    return httpx.Response(
                        200,
                        json={"matches": [], "coverage_pct": 25.0, "partial": True, "timed_out": True},
                    )
                return httpx.Response(200, json={"matches": [{"value": "https://delamain.ok"}], "coverage_pct": 100.0})
            if p == "/strings":
                return httpx.Response(200, json={"matches": [{"key": "endpoint", "value": "https://res.example"}]})
            if p == "/native-surface":
                return httpx.Response(
                    200,
                    json={
                        "loaded_libraries": ["sec"],
                        "native_methods": [
                            {"class_name": "com.example.sec.Signer", "method_name": "sign", "signature": "()V"},
                            {"class_name": "com.thirdparty.ads.Tracker", "method_name": "track", "signature": "()V"},
                        ],
                    },
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    cfg = JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files")
    plugin = JadxPlugin(cfg, transport_factory=make_transport)

    async def run() -> None:
        # 1. scope="source" skips /strings AND low coverage triggers automatic DEX fast-path fallback!
        res_src = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="strings",
            scope="source", query="https://", file_id=stored.file_id,
        )
        assert res_src["ok"] is True
        assert res_src["scope"] == "source"
        assert res_src["source_channel"] == "dex_fast_path"
        assert res_src["complete"] is True
        assert res_src["coverage_pct"] == 100.0
        assert res_src["resource_strings"] == []
        assert any(m["method"] == "com.example.auth.TokenClient.fetchToken" for m in res_src["matches"])
        assert not any(path == "/strings" for path, _ in seen_calls)

        # 2. scope="resources" skips /search-string-literals
        seen_calls.clear()
        res_xml = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="search", kind="strings",
            scope="resources", query="https://", file_id=stored.file_id,
        )
        assert res_xml["ok"] is True
        assert res_xml["scope"] == "resources"
        assert res_xml["resource_strings"] == [{"key": "endpoint", "value": "https://res.example"}]
        assert not any(path == "/search-string-literals" for path, _ in seen_calls)

        # 3. Low coverage WITHOUT local APK fallback -> complete=False & truncated=True
        plugin_nolocal = JadxPlugin(cfg, transport_factory=make_transport)
        plugin_nolocal.instances[0].loaded_sha256 = "1" * 64
        res_incomplete = await _dispatch_jadx_action(
            plugin=plugin_nolocal, file_store=None, action="search", kind="strings",
            scope="source", query="https://", sha256="1" * 64,
        )
        assert res_incomplete["complete"] is False
        assert res_incomplete["truncated"] is True
        assert res_incomplete["coverage_pct"] == 25.0
        await plugin_nolocal.aclose()

        # 4. jni_bridge with optional package prefix filter forwards package & filters results
        seen_calls.clear()
        bridge = await _dispatch_jadx_action(
            plugin=plugin, file_store=store, action="jni_bridge",
            file_id=stored.file_id, package="com.example.sec",
        )
        assert bridge["ok"] is True
        assert bridge["package"] == "com.example.sec"
        assert bridge["summary"]["java_natives_total"] == 1
        assert [m["class_name"] for m in bridge["unresolved_java_natives"]] == ["com.example.sec.Signer"]
        assert ("/native-surface", {"package": "com.example.sec"}) in seen_calls

        await plugin.aclose()

    asyncio.run(run())
