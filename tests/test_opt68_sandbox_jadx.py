"""Regression tests for P0-4a (ghidra_exec sidecar errors + serialization/128KB truncation)
and P0-4b (jadx_plugin load timeout handling).
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from ghidra_mcp import audit_log, jadx_plugin as jadx_mod
from ghidra_mcp.code_sandbox import SandboxLimits, execute_sandbox_script
from ghidra_mcp.jadx_plugin import (
    MAX_TIMEOUT_SECONDS,
    JadxInstanceSlot,
    JadxPlugin,
    JadxPluginConfig,
)


# ---------------------------------------------------------------------------
# P0-4a: Sidecar error propagation into sub_errors & analysis_status="partial"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("namespace", "helper_name", "response", "expected_error_type"),
    [
        ("jadx", "source", {"ok": False, "status": "timeout", "reason": "jadx_request_timeout"}, "timeout"),
        ("emu", "call", {"ok": False, "status": "sample_fault", "error": "unmapped read @ 0x0"}, "sample_fault"),
        ("emu", "call", {"status": "infra_fault", "message": "worker crashed"}, "infra_fault"),
        ("js", "deobfuscate", {"ok": False, "status": "error", "error": "syntax error"}, "error"),
        ("wasm", "call", {"status": "fault", "detail": "unreachable trap"}, "fault"),
        ("symexec", "solve_path", {"ok": False, "error": "solver failed"}, "StructuredError"),
        ("dotnet", "decompile", {"ok": True, "status": "warming", "message": "index warming"}, "warming"),
    ],
)
def test_sandbox_propagates_sidecar_structured_errors(
    namespace: str,
    helper_name: str,
    response: dict[str, Any],
    expected_error_type: str,
) -> None:
    def helper(**_kwargs: Any) -> dict[str, Any]:
        return dict(response)

    script = f"""
res = {namespace}.{helper_name}(target="foo")
return (res.get("source") or "")[:9000]
"""
    out = execute_sandbox_script(
        script,
        ghidra_api={},
        extra_namespaces={namespace: {helper_name: helper}},
    )

    assert out["ok"] is True
    assert out["result"] == ""
    assert out["has_sub_errors"] is True
    assert out["analysis_status"] == "partial"
    assert out["sub_errors"]["count"] == 1
    sample = out["sub_errors"]["samples"][0]
    assert sample["tool"] == f"{namespace}.{helper_name}"
    assert sample["error_type"] == expected_error_type
    assert audit_log.classify_audit_statuses(outputs=out, status="ok") == ("ok", "ok", "partial")


def test_sandbox_step_audit_records_structured_sidecar_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: list[dict[str, Any]] = []

    def fake_record_step(**kwargs: Any) -> None:
        recorded.append(kwargs)

    monkeypatch.setattr("ghidra_mcp.code_sandbox.record_sandbox_step_audit", fake_record_step)

    def jadx_source(**_kwargs: Any) -> dict[str, Any]:
        return {"ok": False, "status": "timeout", "reason": "jadx_request_timeout", "timeout_seconds": 60.0}

    out = execute_sandbox_script(
        'res = jadx.source(class_name="a.b")\nreturn (res.get("source") or "")',
        ghidra_api={},
        extra_namespaces={"jadx": {"source": jadx_source}},
    )

    assert out["analysis_status"] == "partial"
    assert out["has_sub_errors"] is True
    assert len(recorded) == 1
    assert recorded[0]["tool"] == "jadx.source"
    assert recorded[0]["status"] == "timeout"
    assert recorded[0]["error_type"] == "timeout"
    assert "jadx_request_timeout" in str(recorded[0]["error_message"])


def test_sandbox_clean_execution_sets_analysis_status_complete() -> None:
    out = execute_sandbox_script(
        'res = jadx.source(class_name="a.b")\nreturn res["source"]',
        ghidra_api={},
        extra_namespaces={"jadx": {"source": lambda **_kw: {"ok": True, "source": "class B {}"}}},
    )
    assert out["ok"] is True
    assert out["result"] == "class B {}"
    assert out["analysis_status"] == "complete"
    assert "sub_errors" not in out
    assert "has_sub_errors" not in out


# ---------------------------------------------------------------------------
# P0-4a: Safe serialization for bytes / bytearray / set / frozenset
# ---------------------------------------------------------------------------


def test_sandbox_serializes_bytes_bytearray_and_sets_without_typeerror() -> None:
    script = """
import json
raw_bin = bytes.fromhex("deadbeef00ff")
raw_txt = b"hello world"
ba = bytearray(b"\\x01\\x02\\xfe")
num_set = {3, 1, 2}
mixed_set = {2, "alpha", b"\\xaa"}
dumped = json.dumps({"bin": raw_bin, "ba": ba, "nums": num_set, "txt": raw_txt})
return {
    "bin": raw_bin,
    "txt": raw_txt,
    "ba": ba,
    "nums": num_set,
    "mixed": mixed_set,
    "dumped": dumped,
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["ok"] is True
    assert out["analysis_status"] == "complete"
    res = out["result"]
    assert res["bin"] == "0xdeadbeef00ff"
    assert res["txt"] == "hello world"
    assert res["ba"] == "0x0102fe"
    assert res["nums"] == [1, 2, 3]
    assert isinstance(res["mixed"], list)
    assert len(res["mixed"]) == 3
    # Must be strictly JSON-serializable without TypeError.
    encoded = json.dumps(out)
    assert "0xdeadbeef00ff" in encoded
    parsed_dumped = json.loads(res["dumped"])
    assert parsed_dumped == {
        "bin": "0xdeadbeef00ff",
        "ba": "0x0102fe",
        "nums": [1, 2, 3],
        "txt": "hello world",
    }


# ---------------------------------------------------------------------------
# P0-4a: Structural 128KB payload truncation (never fails and drops output)
# ---------------------------------------------------------------------------


def test_sandbox_truncates_oversized_dict_result_structurally() -> None:
    big_packages = {f"pkg_{i:04d}": {"classes": [f"ClassName_{j:02d}" for j in range(25)]} for i in range(600)}

    out = execute_sandbox_script(
        'info = jadx.info(kind="package_tree")\nreturn info',
        ghidra_api={},
        extra_namespaces={"jadx": {"info": lambda **_kw: big_packages}},
    )

    assert out["ok"] is True
    assert out["truncated"] is True
    assert out["analysis_status"] == "partial"
    assert out["total_bytes"] > 128_000
    assert out["result"]["truncated"] is True
    assert out["result"]["total_bytes"] == out["total_bytes"]
    assert out["result"]["total_keys"] == 600
    assert len(out["result"]["keys"]) <= 200
    assert out["result"]["preview"]
    final_size = len(json.dumps(out["result"], ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    assert final_size <= 128_000


def test_sandbox_truncates_oversized_list_and_str_results_and_json_dumps_slice() -> None:
    # 1. Oversized list
    big_list = [f"item_{i:05d}_" + ("x" * 120) for i in range(1500)]
    out_list = execute_sandbox_script(
        "return jadx.items()",
        ghidra_api={},
        extra_namespaces={"jadx": {"items": lambda: big_list}},
    )
    assert out_list["ok"] is True
    assert out_list["truncated"] is True
    assert out_list["total_bytes"] > 128_000
    assert out_list["result"]["total_items"] == 1500
    assert out_list["result"]["kept_items"] > 0
    assert isinstance(out_list["result"]["preview"], list)

    # 2. Oversized string via custom smaller limit
    out_str = execute_sandbox_script(
        'return "A" * 10000',
        ghidra_api={},
        limits=SandboxLimits(max_result_bytes=2048),
    )
    assert out_str["ok"] is True
    assert out_str["truncated"] is True
    assert out_str["total_bytes"] > 2048
    assert out_str["result"]["total_chars"] == 10000
    assert isinstance(out_str["result"]["preview"], str)
    assert len(out_str["result"]["preview"]) > 0

    # 3. Script calling json.dumps(huge_info)[:3000] must succeed instead of raising SandboxError!
    big_packages = {f"pkg_{i:04d}": {"classes": [f"ClassName_{j:02d}" for j in range(30)]} for i in range(600)}
    out_slice = execute_sandbox_script(
        'import json\ninfo = jadx.info(kind="package_tree")\nreturn json.dumps(info)[:3000]',
        ghidra_api={},
        extra_namespaces={"jadx": {"info": lambda **_kw: big_packages}},
    )
    assert out_slice["ok"] is True
    assert isinstance(out_slice["result"], str)
    assert len(out_slice["result"]) == 3000
    assert out_slice["result"].startswith('{"pkg_0000":')


# ---------------------------------------------------------------------------
# P0-4b: jadx_plugin.py load respects caller-supplied timeout_seconds
# ---------------------------------------------------------------------------


def test_jadx_load_file_respects_caller_timeout_seconds_beyond_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Shrink DEFAULT_LOAD_WAIT_SECONDS to 0.05s to prove timeout_seconds overrides it cleanly.
    monkeypatch.setattr(jadx_mod, "DEFAULT_LOAD_WAIT_SECONDS", 0.05)

    polls = 0

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal polls
            if request.url.path == "/load-file":
                return httpx.Response(
                    202,
                    json={"dispatched": True, "mode": "replace", "ready": False, "warmup": {"phase": "LOADING"}},
                )
            if request.url.path == "/health":
                polls += 1
                if polls < 6:
                    await asyncio.sleep(0.03)
                    return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "loading"})
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": True,
                        "load_state": "loaded",
                        "input_paths": ["/files/f1/data/app.apk"],
                    },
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

    async def run() -> dict[str, Any]:
        sha = "a" * 64
        # Without our fix, timeout_seconds=5.0 was ignored and clamped to DEFAULT_LOAD_WAIT_SECONDS (0.05s),
        # causing a premature status="warming" failure.
        res = await plugin.load_file("/files/f1/data/app.apk", sha256=sha, timeout_seconds=5.0)
        await plugin.aclose()
        return res

    res = asyncio.run(run())
    assert res["ok"] is True
    assert res.get("status") != "warming"
    assert polls >= 6


def test_jadx_load_file_default_still_uses_default_wait_and_explicit_timeout_waits_on_inflight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(jadx_mod, "DEFAULT_LOAD_WAIT_SECONDS", 0.05)

    ready = False

    def make_transport(_slot: JadxInstanceSlot) -> httpx.AsyncBaseTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/load-file":
                return httpx.Response(
                    202,
                    json={"dispatched": True, "mode": "replace", "ready": False},
                )
            if request.url.path == "/health":
                if not ready:
                    await asyncio.sleep(0.02)
                    return httpx.Response(200, json={"status": "healthy", "apk_loaded": False, "load_state": "loading"})
                return httpx.Response(
                    200,
                    json={
                        "status": "healthy",
                        "apk_loaded": True,
                        "load_state": "loaded",
                        "input_paths": ["/files/f2/data/app.apk"],
                    },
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

    async def run() -> tuple[dict[str, Any], dict[str, Any]]:
        nonlocal ready
        sha = "b" * 64
        # 1. Default load without timeout_seconds returns warming quickly after 0.05s.
        r1 = await plugin.load_file("/files/f2/data/app.apk", sha256=sha)

        async def mark_ready_soon() -> None:
            nonlocal ready
            await asyncio.sleep(0.12)
            ready = True

        # 2. Caller explicitly supplies timeout_seconds=999.0 (clamped to MAX_TIMEOUT_SECONDS) -> waits on inflight task!
        marker = asyncio.create_task(mark_ready_soon())
        r2 = await plugin.load_file(
            "/files/f2/data/app.apk",
            sha256=sha,
            timeout_seconds=MAX_TIMEOUT_SECONDS + 500.0,
        )
        await marker
        await plugin.aclose()
        return r1, r2

    r1, r2 = asyncio.run(run())
    assert r1["ok"] is False
    assert r1["status"] == "warming"
    assert r2["ok"] is True
    assert r2.get("status") != "warming"
