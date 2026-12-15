"""opt69 regression tests for JADX P0-3 (prefix matching, honest completeness,
resource_strings list type, audit classification) and P1 (standalone .so rejection,
warming progress/ETA metadata).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
import struct
from typing import Any
import zipfile

import httpx
import pytest

from ghidra_mcp.audit_log import classify_audit_statuses
from ghidra_mcp.dex_strings import search_apk_dex_strings
from ghidra_mcp.files import FileStore
from ghidra_mcp.jadx_plugin import (
    DEFAULT_WARMING_RETRY_AFTER_SECONDS,
    DEFAULT_WARMING_RETRY_MAX_SECONDS,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
)
from ghidra_mcp.tools.jadx_plugin_tools import (
    _dispatch_jadx_action,
    _resolve_file_target,
    _walk_to_jadx_container,
)
from ghidra_mcp.tools.navigation import ToolInputError

_SAF48_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\"
)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_minimal_dex(strings: list[str]) -> bytes:
    """Build a valid minimal DEX file containing the given string pool."""
    ordered = sorted(strings)
    header_size = 112
    str_ids_off = header_size
    str_ids_size = len(ordered)
    data_off = str_ids_off + str_ids_size * 4
    str_data = bytearray()
    offsets: list[int] = []
    for s in ordered:
        offsets.append(data_off + len(str_data))
        raw = s.encode("utf-8")
        str_data.extend(_encode_uleb128(len(s)))
        str_data.extend(raw)
        str_data.append(0)
    total_size = data_off + len(str_data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, total_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<II", header, 56, str_ids_size, str_ids_off)
    buf = bytearray(header)
    for off in offsets:
        buf.extend(struct.pack("<I", off))
    buf.extend(str_data)
    return bytes(buf)


def _build_apk_with_strings(apk_path: Path, strings: list[str]) -> Path:
    dex = _build_minimal_dex(strings)
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", dex)
    return apk_path


# ---------------------------------------------------------------------------
# 1. P0-3: match_mode="prefix" & "exact" accuracy + truncated completeness
# ---------------------------------------------------------------------------


def test_dex_strings_enforces_prefix_and_exact_and_marks_truncated_partial(tmp_path: Path) -> None:
    apk = _build_apk_with_strings(
        tmp_path / "prefix.apk",
        [
            "pull_ramos",
            "pull_config_url",
            "PULL_UPPER_FLAG",
            "vesta_red_rtc_pull_sdk",
            "other_pull_item",
            "unrelated_string",
        ],
    )

    # Prefix mode must NEVER return internal substring matches like vesta_red_rtc_pull_sdk.
    res_prefix = search_apk_dex_strings(apk, "pull_", match_mode="prefix")
    assert res_prefix["ok"] is True
    assert res_prefix["match_mode"] == "prefix"
    vals = {m["value"] for m in res_prefix["matches"]}
    assert vals == {"pull_ramos", "pull_config_url", "PULL_UPPER_FLAG"}
    assert "vesta_red_rtc_pull_sdk" not in vals
    assert "other_pull_item" not in vals
    assert res_prefix["complete"] is True
    assert res_prefix["coverage_pct"] == 100.0
    assert res_prefix["analysis_status"] == "complete"

    # Exact mode must only match exact string.
    res_exact = search_apk_dex_strings(apk, "pull_ramos", match_mode="exact")
    assert [m["value"] for m in res_exact["matches"]] == ["pull_ramos"]
    assert res_exact["complete"] is True

    # Truncated / capped results MUST NEVER claim complete=True or coverage_pct=100.0.
    res_capped = search_apk_dex_strings(apk, "pull_", match_mode="prefix", limit=1)
    assert len(res_capped["matches"]) == 1
    assert res_capped["total"] == 3
    assert res_capped["truncated"] is True
    assert res_capped["complete"] is False
    assert res_capped["coverage_pct"] < 100.0
    assert res_capped["analysis_status"] == "partial"
    assert classify_audit_statuses(outputs=res_capped, status="ok") == ("ok", "ok", "partial")


def test_jadx_search_strings_prefix_and_partial_warmup_and_resource_list_type(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    apk_path = _build_apk_with_strings(
        tmp_path / "app.apk",
        ["pull_ramos", "pull_alpha", "vesta_red_rtc_pull_sdk"],
    )
    stored = store.add_export("app.apk", lambda s: s.write(apk_path.read_bytes()))

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/search-string-literals":
                # Simulate Delamain partial scan returning substring hits in `results` (not `matches`)
                # alongside partial_results + scan_limited + scanned_classes << total_classes.
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {"value": "pull_from_source", "class_name": "a.B"},
                            {"value": "vesta_red_rtc_pull_sdk", "class_name": "a.C"},
                        ],
                        "partial_results": True,
                        "scan_limited": True,
                        "scanned_classes": 3336,
                        "total_classes": 292304,
                        "coverage_note": "PARTIAL SCAN: only 3336/292304 classes materialized",
                    },
                )
            if request.url.path == "/strings":
                # Simulate Delamain returning empty matches list (previously flipped resource_strings to dict!).
                return httpx.Response(200, json={"ok": True, "matches": [], "total": 0})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files"),
        transport_factory=make_transport,
    )

    async def run() -> dict[str, Any]:
        # Load the APK first so the test exercises Delamain /search-string-literals + DEX fallback merge.
        await _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="load",
            file_id=stored.file_id,
        )
        res = await _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="search",
            kind="strings",
            query="pull_",
            match_mode="prefix",
            file_id=stored.file_id,
        )
        await plugin.aclose()
        return res

    res = asyncio.run(run())
    assert res["ok"] is True
    assert res["match_mode"] == "prefix"
    returned_values = {m["value"] for m in res["matches"]}
    assert "pull_ramos" in returned_values
    assert "pull_alpha" in returned_values
    assert "pull_from_source" in returned_values
    assert "vesta_red_rtc_pull_sdk" not in returned_values
    assert all(v.lower().startswith("pull_") for v in returned_values)
    # Contradictory raw `results` key must not survive alongside `matches`.
    assert "results" not in res
    # Partial upstream warmup scan MUST NOT be stamped complete=True, coverage_pct=100.0.
    assert res["complete"] is False
    assert res["partial"] is True
    assert res["analysis_status"] == "partial"
    assert res["coverage_pct"] < 100.0
    assert classify_audit_statuses(outputs=res, status="ok") == ("ok", "ok", "partial")
    # resource_strings MUST remain a list even when Delamain returned matches=[].
    assert isinstance(res["resource_strings"], list)
    assert res["resource_strings"] == []


def test_jadx_search_strings_warming_pre_dex_is_honestly_partial(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    apk_path = _build_apk_with_strings(tmp_path / "warm.apk", ["pull_one", "bad_pull_two"])
    stored = store.add_export("warm.apk", lambda s: s.write(apk_path.read_bytes()))

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "loading"})
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files"),
        transport_factory=make_transport,
        poll_initial_seconds=0.01,
        poll_max_seconds=0.02,
    )

    async def run() -> dict[str, Any]:
        res = await _dispatch_jadx_action(
            plugin=plugin,
            file_store=store,
            action="search",
            kind="strings",
            scope="both",
            query="pull_",
            match_mode="prefix",
            file_id=stored.file_id,
        )
        await plugin.aclose()
        return res

    res = asyncio.run(run())
    assert res["ok"] is True
    assert res["source_channel"] == "dex_fast_path"
    assert res["jadx_status"] == "warming"
    assert [m["value"] for m in res["matches"]] == ["pull_one"]
    assert res["resource_strings"] == []
    assert res["complete"] is False
    assert res["partial"] is True
    assert res["analysis_status"] == "partial"
    assert res["coverage_pct"] < 100.0
    assert classify_audit_statuses(outputs=res, status="ok") == ("ok", "ok", "partial")


def test_jadx_code_search_content_scan_skipped_marked_partial_and_classified_partial() -> None:
    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(200, json={"ok": True, "ready": True})
            if request.url.path == "/submit-code-search":
                return httpx.Response(200, json={"ticket": "t-1", "status": "running"})
            if request.url.path == "/code-search-status":
                return httpx.Response(
                    200,
                    json={
                        "ticket": "t-1",
                        "status": "done",
                        "classes": [],
                        "search_info": {
                            "total_found": 0,
                            "total_classes": 292259,
                            "content_scan_skipped": True,
                            "partial_results": True,
                            "warmup_phase": "CANCELLED",
                        },
                    },
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",)),
        transport_factory=make_transport,
    )

    async def run() -> dict[str, Any]:
        sha = "d" * 64
        await plugin.load_file("/files/f1/data/app.apk", sha256=sha)
        res = await _dispatch_jadx_action(
            plugin=plugin,
            action="search",
            kind="code",
            query="loadLibrary",
            sha256=sha,
        )
        await plugin.aclose()
        return res

    res = asyncio.run(run())
    assert res["content_scan_skipped"] is True
    assert res["complete"] is False
    assert res["partial"] is True
    assert res["analysis_status"] == "partial"
    assert res["coverage_pct"] == 0.0
    assert classify_audit_statuses(outputs=res, status="ok") == ("ok", "ok", "partial")


def test_audit_classifier_detects_nested_and_partial_scan_markers() -> None:
    assert classify_audit_statuses(
        outputs={"ok": True, "search_info": {"content_scan_skipped": True}},
        status="ok",
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "search_info": {"partial_results": True}},
        status="ok",
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "partial_results": True},
        status="ok",
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "scan_limited": True},
        status="ok",
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "coverage_note": "PARTIAL SCAN: only 3336/292304 classes"},
        status="ok",
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "coverage_pct": 1.14},
        status="ok",
    ) == ("ok", "ok", "partial")
    # Clean complete payloads remain "complete".
    assert classify_audit_statuses(
        outputs={"ok": True, "complete": True, "coverage_pct": 100.0, "search_info": {"timed_out": False}},
        status="ok",
    ) == ("ok", "ok", "complete")


# ---------------------------------------------------------------------------
# 2. P1: Reject standalone .so locally without forwarding to Delamain /load-file
# ---------------------------------------------------------------------------


def test_standalone_so_rejected_locally_with_saf48_tool_input_error(tmp_path: Path) -> None:
    store = FileStore(tmp_path / "files")
    so_stored = store.add_export("libtiny_9.58.1.so", lambda s: s.write(b"\x7fELF" + b"\x00" * 60))

    http_calls: list[str] = []

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            http_calls.append(request.url.path)
            return httpx.Response(400, json={"error": "extension not allowed"})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",), files_mount="/files"),
        transport_factory=make_transport,
    )

    with pytest.raises(ToolInputError) as exc_info:
        _walk_to_jadx_container(store, so_stored)
    msg = str(exc_info.value)
    assert _SAF48_ABS_PATH_RE.search(msg) is None, f"SAF-48 violation in error text: {msg}"
    assert "libtiny_9.58.1.so" not in msg

    # End-to-end dispatch must reject locally with 0 sidecar calls.
    with pytest.raises(ToolInputError) as exc_dispatch:
        asyncio.run(
            _dispatch_jadx_action(
                plugin=plugin,
                file_store=store,
                action="info",
                kind="file",
                file_id=so_stored.file_id,
            )
        )
    assert _SAF48_ABS_PATH_RE.search(str(exc_dispatch.value)) is None
    assert http_calls == []

    # Direct .so path must also be rejected locally.
    with pytest.raises(ToolInputError) as exc_path:
        _resolve_file_target(plugin=plugin, file_store=store, path="/files/by-sha/" + "a" * 64 + ".so")
    assert _SAF48_ABS_PATH_RE.search(str(exc_path.value)) is None

    # A .so whose parent_file_id IS an APK still walks up cleanly to the parent APK.
    apk_stored = store.add_export("parent.apk", lambda s: s.write(b"PK\x03\x04dummy"))
    child_so = store.add_export(
        "libchild.so",
        lambda s: s.write(b"\x7fELF" + b"\x00" * 60),
        parent_file_id=apk_stored.file_id,
    )
    resolved_parent = _walk_to_jadx_container(store, child_so)
    assert resolved_parent.file_id == apk_stored.file_id


# ---------------------------------------------------------------------------
# 3. P1: Warming status includes progress / ETA metadata alongside retry_after
# ---------------------------------------------------------------------------


def test_warming_response_includes_progress_and_eta_metadata_and_scales_retry_after() -> None:
    now = [100.0]

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(202, json={"dispatched": True, "ready": False})
            if request.url.path == "/health":
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": False,
                        "load_state": "loading",
                        "busy": True,
                        "warmup": {
                            "phase": "PHASE1_DECOMPILE",
                            "overall_progress_pct": 25,
                            "processed": 5000,
                            "total": 20000,
                            "eta_seconds": 48,
                            "eta_basis": "overall-progress-rate",
                        },
                    },
                )
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    plugin = JadxPlugin(
        JadxPluginConfig(enabled=True, urls=("http://delamain-1:8650",)),
        clock=lambda: now[0],
        transport_factory=make_transport,
        poll_initial_seconds=0.01,
        poll_max_seconds=0.02,
    )

    async def run() -> None:
        sha = "e" * 64
        path = "/files/f9/data/large.apk"
        r1 = await plugin.load_file(path, sha256=sha, wait_ready=True, wait_seconds=0.05)
        assert r1["ok"] is False
        assert r1["status"] == "warming"
        assert r1["eta_seconds"] == 48.0
        assert r1["eta_basis"] == "overall-progress-rate"
        assert "elapsed_seconds" in r1
        assert isinstance(r1["load_started_at"], str) and r1["load_started_at"].endswith("Z")
        assert r1["progress"]["eta_seconds"] == 48.0
        assert r1["warmup_progress"]["overall_progress_pct"] == 25
        # retry_after scales with ETA (48 / 4 = 12.0s), bounded by [3.0, 15.0].
        assert DEFAULT_WARMING_RETRY_AFTER_SECONDS < r1["retry_after_seconds"] <= DEFAULT_WARMING_RETRY_MAX_SECONDS
        assert r1["retry_after"] == r1["retry_after_seconds"] == 12.0

        # Advance clock and check get_load_status exposes elapsed + ETA metadata too.
        now[0] += 15.0
        st = plugin.get_load_status(sha256=sha)
        assert st["state"] == "warming"
        assert st["eta_seconds"] == 48.0
        assert st["elapsed_seconds"] >= 15.0
        assert isinstance(st["load_started_at"], str)
        assert st["warmup_progress"]["processed"] == 5000

        await plugin.aclose()

    asyncio.run(run())
