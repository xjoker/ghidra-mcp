"""End-to-end contract & audit regression tests for TriagePlugin and unified ghidra-triage-mcp."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import stat
import sys
from typing import Any

import httpx
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TRIAGE_PKG_SRC = str(_REPO_ROOT / "packages" / "ghidra-triage-mcp" / "src")
if _TRIAGE_PKG_SRC not in sys.path:
    sys.path.insert(0, _TRIAGE_PKG_SRC)

from ghidra_mcp import search_index  # noqa: E402
from ghidra_mcp.concurrency import ProgramLocks  # noqa: E402
from ghidra_mcp.facade import MAX_PUBLIC_CORE_TOOLS, build_facade_registry  # noqa: E402
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets  # noqa: E402
from ghidra_mcp.registry import ToolDefinition, ToolRegistry  # noqa: E402
from ghidra_mcp.server import (  # noqa: E402
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    create_mcp_app,
)
from ghidra_mcp.triage_plugin import (  # noqa: E402
    DecisionResult as MainDecisionResult,
    TriagePlugin,
    TriagePluginConfig,
    _format_chunk_lines,
    _pack_item_chunks,
    _safe_prob as main_safe_prob,
)

from ghidra_triage_mcp.config import (  # noqa: E402
    ConfigError,
    TriageConfig,
    parse_env_file,
    validate_http_binding_auth,
)
from ghidra_triage_mcp.decision_client import (  # noqa: E402
    GeminiDecisionClient,
)
from ghidra_triage_mcp.ghidra_client import (  # noqa: E402
    GhidraMCPClient,
    GhidraMCPClientError,
    _parse_rpc_payload,
)
from ghidra_triage_mcp.server import (  # noqa: E402
    _write_default_config,
    build_http_app,
    main as triage_cli_main,
    run_stdio,
)
from ghidra_triage_mcp.triage import (  # noqa: E402
    TriageEngine,
    _flatten_security_scan,
    _safe_prob as proxy_safe_prob,
    compact_evidence_section,
)

_DESC = "输入输出与副作用：审计契约测试桩（只读）。\n何时使用：仅在契约测试中调用。"
_UPSTREAM_TOKEN = "u" * 40
_PROXY_TOKEN = "p" * 40


def _make_transfer(tmp_path: Path) -> FileTransfer:
    root = tmp_path / "transfer"
    return FileTransfer(
        FileStore(root / "files"),
        TransferTickets(ttl_seconds=60),
        "http://127.0.0.1:8765",
        1024 * 1024,
    )


def _build_live_facade_internal_registry(decompile_calls: list[str]) -> ToolRegistry:
    """Build internal registry mirroring real internal tool signatures, wrapped by 6+3 facade."""

    internal = ToolRegistry(enabled_groups=(), max_default_tools=None)

    def program_info(program_id: str) -> dict[str, Any]:
        return {
            "program_id": program_id,
            "name": "SecurePay.arm64",
            "format": "Mac OS X Mach-O",
            "language": "AARCH64:LE:64:v8A",
            "image_base": "0x100000000",
            "offset": 0,
            "limit": 50,
            "empty_field": None,
        }

    def ipa_inspect(file_id: str) -> dict[str, Any]:
        return {
            "file_id": file_id,
            "bundle_id": "com.example.securepay",
            "main_executable": "Payload/SecurePay.app/SecurePay",
            "url_schemes": ["securepay"],
            "unused_null": None,
        }

    def functions_list(
        program_id: str,
        offset: int = 0,
        limit: int = 100,
        contains: str | None = None,
    ) -> list[dict[str, Any]]:
        del program_id
        rows = [
            {"entry_point": "0x100004000", "name": "verify_ptrace_and_pinning", "signature": "int(void)"},
            {"entry_point": "0x100004100", "name": "ui_render_button", "signature": "void(id)"},
            {"entry_point": "0x100004200", "name": "aes_gcm_sign_request", "signature": "int(void *, size_t)"},
        ]
        if contains:
            rows = [r for r in rows if contains in r["name"]]
        return rows[offset : offset + limit]

    def security_scan(
        program_id: str,
        categories: list[str] | str | None = None,
        limit: int = 100,
        offset: int = 0,
        triage: bool | None = None,
    ) -> dict[str, Any]:
        del program_id, categories, triage
        findings = [
            {
                "rule": "ios_ptrace_deny_attach",
                "category": "anti_debug",
                "severity": "high",
                "confidence": 0.92,
                "title": "PT_DENY_ATTACH anti-debugging",
                "evidence": "_ptrace(31, 0, 0, 0)",
                "address": "0x100004010",
                "function_address": "0x100004000",
                "referenced_from": [{"function": "verify_ptrace_and_pinning", "entry_point": "0x100004000"}],
            },
            {
                "rule": "cleartext_http_url",
                "category": "network_endpoints",
                "severity": "low",
                "confidence": 0.55,
                "title": "HTTP namespace URI in XML template",
                "evidence": "http://www.w3.org/2001/XMLSchema",
                "address": "0x100008100",
                "function_address": "0x100004100",
                "referenced_from": [{"function": "ui_render_button", "entry_point": "0x100004100"}],
            },
        ]
        return {
            "categories": ["anti_debug", "weak_crypto", "network_endpoints", "secrets"],
            "summary": {"total": 2, "by_category": {"anti_debug": 1, "network_endpoints": 1}},
            "findings": findings[offset : offset + limit],
        }

    def decompile_function(
        program_id: str,
        address: str,
        max_chars: int = 24000,
        force: bool = False,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        del program_id, max_chars, force, timeout_seconds
        decompile_calls.append(address)
        bodies = {
            "0x100004000": "int verify_ptrace_and_pinning(void) { return _ptrace(0x1f, 0, 0, 0); }",
            "0x100004100": "void ui_render_button(void) { draw_xml_ns(); }",
        }
        return {"address": address, "entry_point": address, "c": bodies.get(address, "void stub(void) {}")}

    def imports_exports_list(
        program_id: str,
        kind: str | None = "imports",
        library: str | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        del program_id, library, contains
        if kind == "libraries":
            return [
                {"name": "libSystem.B.dylib", "path": "/usr/lib/libSystem.B.dylib", "ordinal": 1},
                {"name": "Security.framework", "path": None, "ordinal": 2},
            ][offset : offset + limit]
        return [
            {"name": "_ptrace", "library": "libSystem.B.dylib", "address": "EXTERNAL:0001", "is_function": True},
            {"name": "_SecTrustEvaluateWithError", "library": "Security.framework", "address": "EXTERNAL:0002", "is_function": True},
        ][offset : offset + limit]

    def objc_classes(
        program_id: str,
        kind: str = "classes",
        contains: str | None = None,
        include_methods: bool = True,
        max_methods: int = 200,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        del program_id, kind, contains, include_methods, max_methods
        return [
            {
                "name": "SPPinningDelegate",
                "superclass": "NSObject",
                "address": "0x100010000",
                "instance_methods": [
                    {"name": "URLSession:didReceiveChallenge:completionHandler:", "implementation": "0x100004500"},
                ],
            }
        ][offset : offset + limit]

    def strings_list(
        program_id: str,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        del program_id
        all_strings = [
            {"address": "0x100009000", "value": "https://api.securepay.example/v2/sign", "length": 37, "block": "__cstring"},
            {"address": "0x100009100", "value": "/Applications/Cydia.app", "length": 23, "block": "__cstring"},
            {"address": "0x100009200", "value": "frida-agent", "length": 11, "block": "__cstring"},
        ]
        if contains:
            all_strings = [s for s in all_strings if contains in s["value"]]
        return all_strings[offset : offset + limit]

    for name, fn in (
        ("program_info", program_info),
        ("ipa_inspect", ipa_inspect),
        ("functions_list", functions_list),
        ("security_scan", security_scan),
        ("decompile_function", decompile_function),
        ("imports_exports_list", imports_exports_list),
        ("objc_classes", objc_classes),
        ("strings_list", strings_list),
    ):
        internal.register(ToolDefinition(name=name, description=_DESC, handler=fn))
    return internal


# ---------------------------------------------------------------------------
# 1. End-to-End Contract: ghidra-triage-mcp <-> live create_mcp_app (6+3 facade)
# ---------------------------------------------------------------------------


def test_e2e_ghidra_triage_mcp_against_live_create_mcp_app_facade(tmp_path: Path) -> None:
    asyncio.run(_run_e2e_facade_test(tmp_path))


async def _run_e2e_facade_test(tmp_path: Path) -> None:
    decompile_calls: list[str] = []
    rpc_tool_calls: list[str] = []
    internal_reg = _build_live_facade_internal_registry(decompile_calls)
    locks = ProgramLocks()
    runner = InternalToolRunner(internal_reg, program_locks=locks)
    public_reg = build_facade_registry(internal_reg, runner)
    public_reg.internal_registry = internal_reg  # type: ignore[attr-defined]
    public_reg.internal_runner = runner  # type: ignore[attr-defined]

    # Public registry strictly exposes <= 6 core facade tools (none of the 8 legacy tools)
    public_names = {t.name for t in public_reg.enabled_tools()}
    assert len(public_names) == MAX_PUBLIC_CORE_TOOLS
    assert public_names == {"workspace", "decompile", "inspect", "search", "edit", "ghidra_exec"}

    executor = GhidraToolExecutor(max_workers=2)
    controls = ControlToolExecutor(max_workers=2, fast_workers=1)
    ghidra_app = create_mcp_app(
        public_reg,
        host="127.0.0.1",
        port=8765,
        auth_token=_UPSTREAM_TOKEN,
        public_url="http://127.0.0.1:8765",
        transfer=_make_transfer(tmp_path),
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
    )
    asgi_app = ghidra_app.streamable_http_app()

    # Spy ASGI wrapper to record raw JSON-RPC tool names sent over HTTP /mcp
    async def spying_asgi(scope: Any, receive: Any, send: Any) -> Any:
        if scope.get("type") == "http" and scope.get("method") == "POST":
            chunks: list[bytes] = []
            more = True
            messages: list[dict[str, Any]] = []
            while more:
                msg = await receive()
                messages.append(msg)
                if msg.get("type") == "http.request":
                    chunks.append(msg.get("body", b""))
                    more = bool(msg.get("more_body", False))
                else:
                    more = False
            raw_body = b"".join(chunks)
            if raw_body:
                parsed_req = json.loads(raw_body.decode("utf-8"))
                if parsed_req.get("method") == "tools/call":
                    rpc_tool_calls.append(parsed_req["params"]["name"])
            msg_iter = iter(messages)

            async def replay_receive() -> dict[str, Any]:
                try:
                    return next(msg_iter)
                except StopIteration:
                    return await receive()

            return await asgi_app(scope, replay_receive, send)
        return await asgi_app(scope, receive, send)

    decision_inputs: list[str] = []

    def decision_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        decision_inputs.append(str(body["input"]))
        qs: dict[str, dict[str, Any]] = body["questions"]
        answers: dict[str, dict[str, Any]] = {}
        for qid, qspec in qs.items():
            if qspec["type"] == "score":
                is_crypto_or_pin = "verify_ptrace" in qspec["instructions"] or "aes_gcm" in qspec["instructions"]
                answers[qid] = {"type": "score", "score": 3.8 if is_crypto_or_pin else 0.2, "confidence": 0.92}
            else:
                hit = any(tok in qid for tok in ("tp_0", "anti_debug", "jailbreak", "frida", "tls_pinning"))
                answers[qid] = {"type": "noul", "noul": 0.91 if hit else 0.08, "confidence": 0.89}
        return httpx.Response(
            200,
            json={"answers": answers, "usage": {"total_input_tokens": 90, "total_output_tokens": 0}},
        )

    try:
        async with ghidra_app.session_manager.run():
            async with (
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=spying_asgi),
                    base_url="http://127.0.0.1:8765",
                ) as upstream_http,
                httpx.AsyncClient(transport=httpx.MockTransport(decision_handler)) as dec_http,
            ):
                ghidra_client = GhidraMCPClient(
                    base_url="http://127.0.0.1:8765/mcp",
                    auth_token=_UPSTREAM_TOKEN,
                    http_client=upstream_http,
                )
                decisions_client = GeminiDecisionClient(api_key="byok-key", http_client=dec_http)
                engine = TriageEngine(ghidra=ghidra_client, decisions=decisions_client)

                discovered = await ghidra_client.list_tools()
                assert discovered == {"workspace", "decompile", "inspect", "search", "edit", "ghidra_exec"}

                # 1) rank_functions -> search(kind="functions")
                ranked = await engine.rank_functions(
                    program_id="prog-1",
                    goal="find anti-debug and request signing",
                    top_k=2,
                )
                assert ranked["candidates_evaluated"] == 3
                assert len(ranked["ranked"]) == 2
                assert ranked["ranked"][0]["score"] == pytest.approx(4.8)

                # 2) filter_findings(include_decompile=True) -> inspect(kind="security_scan") + 1 batched decompile RPC!
                filtered = await engine.filter_findings(
                    program_id="prog-1",
                    include_decompile=True,
                )
                assert filtered["evaluated"] == 2
                assert len(filtered["kept"]) == 1
                assert filtered["kept"][0]["finding"]["rule"] == "ios_ptrace_deny_attach"
                assert len(filtered["filtered_out"]) == 1
                # Verify decompiled C snippet was actually injected into Decisions API prompt
                assert "_ptrace(0x1f" in decision_inputs[-1]
                # Verify ONLY ONE batched `decompile` RPC was sent for both addresses (no serial decompile_function!)
                assert rpc_tool_calls.count("decompile") == 1
                assert "decompile_function" not in rpc_tool_calls
                assert set(decompile_calls) == {"0x100004000", "0x100004100"}

                # 3) behavior_matrix -> workspace(info, ipa_inspect) + inspect(security_scan) + search(...)
                matrix = await engine.behavior_matrix(
                    program_id="prog-1",
                    ruleset="mobile_security",
                    file_id="ipa-file-1",
                )
                assert matrix["rules_evaluated"] == 20
                assert matrix["skipped_sources"] == []
                assert set(matrix["evidence_sources"]) == {
                    "program_info",
                    "security_scan",
                    "imports",
                    "libraries",
                    "objc_classes",
                    "strings",
                    "url_strings",
                    "ipa_inspect",
                }
                assert matrix["triggered_count"] >= 3
                # Every upstream RPC call used ONLY the 6+3 facade tools
                assert set(rpc_tool_calls) <= {"workspace", "decompile", "inspect", "search"}
    finally:
        executor.close()


def test_adaptive_legacy_fallback_when_upstream_only_exposes_legacy_tools() -> None:
    asyncio.run(_run_legacy_fallback_test())


async def _run_legacy_fallback_test() -> None:
    seen_tools: list[str] = []

    def legacy_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        req_id = body.get("id")
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "legacy-sid"},
                json={"jsonrpc": "2.0", "id": req_id, "result": {"capabilities": {}}},
            )
        if method == "notifications/initialized":
            return httpx.Response(202, text="")
        if method == "tools/list":
            legacy_names = [
                "functions_list",
                "security_scan",
                "decompile_function",
                "program_info",
                "imports_exports_list",
                "objc_classes",
                "strings_list",
                "ipa_inspect",
            ]
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": n} for n in legacy_names]}},
            )
        assert method == "tools/call"
        tname = body["params"]["name"]
        seen_tools.append(tname)
        payload_map: dict[str, Any] = {
            "functions_list": [{"entry_point": "0x1000", "name": "legacy_fn", "signature": "void()"}],
            "security_scan": {"findings": [{"rule": "r1", "category": "crypto", "address": "0x1000"}]},
            "decompile_function": {"c": "void legacy_fn(void) { aes(); }"},
            "program_info": {"name": "legacy.bin"},
            "imports_exports_list": [{"name": "AES_encrypt"}],
            "objc_classes": [],
            "strings_list": [{"value": "https://legacy.example"}],
            "ipa_inspect": {"bundle_id": "com.legacy"},
        }
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"structuredContent": {"result": payload_map[tname]}},
            },
        )

    def dec_handler(request: httpx.Request) -> httpx.Response:
        qs = json.loads(request.content.decode("utf-8"))["questions"]
        return httpx.Response(
            200,
            json={
                "answers": {
                    k: ({"type": "score", "score": 3.0, "confidence": 0.9} if v["type"] == "score" else {"type": "noul", "noul": 0.8, "confidence": 0.9})
                    for k, v in qs.items()
                },
                "usage": {},
            },
        )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(legacy_handler)) as up_http,
        httpx.AsyncClient(transport=httpx.MockTransport(dec_handler)) as dec_http,
    ):
        engine = TriageEngine(
            ghidra=GhidraMCPClient(base_url="http://legacy/mcp", auth_token="t", http_client=up_http),
            decisions=GeminiDecisionClient(api_key="k", http_client=dec_http),
        )
        r1 = await engine.rank_functions(program_id="p1", goal="crypto")
        r2 = await engine.filter_findings(program_id="p1", include_decompile=True)
        r3 = await engine.behavior_matrix(program_id="p1", file_id="f1")

    assert r1["candidates_evaluated"] == 1
    assert r2["evaluated"] == 1 and len(r2["kept"]) == 1
    assert r3["rules_evaluated"] == 20
    assert {"functions_list", "security_scan", "decompile_function", "program_info", "ipa_inspect"} <= set(seen_tools)


# ---------------------------------------------------------------------------
# 2. P-OPT-3: Evidence Bundle Compaction (>=60% savings + tail high-sev preserved)
# ---------------------------------------------------------------------------


def test_evidence_compaction_saves_over_60_percent_and_preserves_tail_critical_finding() -> None:
    noisy_findings = [
        {
            "rule": f"noisy_low_rule_{i}",
            "category": "info_leak",
            "severity": "low",
            "confidence": 0.41,
            "title": f"Benign format string literal #{i}",
            "kind": "string",
            "evidence": f"debug_log_tag_{i}",
            "address": f"0x1000{i:04x}",
            "detail": None,
            "offset": 0,
            "limit": 200,
            "referenced_from": [
                {
                    "from_address": f"0x1001{j:04x}",
                    "function": f"logger_helper_{i}",
                    "entry_point": f"0x1001{j:04x}",
                    "kind": "DATA",
                    "extra_null": None,
                }
                for j in range(6)
            ],
        }
        for i in range(160)
    ]
    # Place a critical anti-debug finding at the very tail (after >100k chars of raw JSON noise)
    tail_critical = {
        "rule": "tail_ptrace_deny_attach",
        "category": "anti_debug",
        "severity": "critical",
        "confidence": 0.99,
        "title": "Tail critical anti-debug syscall",
        "evidence": "svc #0x80 ; ptrace(PT_DENY_ATTACH)",
        "address": "0x10099999",
        "referenced_from": [{"function": "anti_debug_guard", "entry_point": "0x10099900"}],
    }
    raw_scan = {
        "program_id": "p1",
        "offset": 0,
        "limit": 200,
        "has_more": False,
        "bytes_scanned": 8_388_608,
        "skipped_blocks": 2,
        "skipped_bytes": 4096,
        "categories": ["anti_debug", "info_leak"],
        "summary": {"total": 161, "by_category": {"anti_debug": 1, "info_leak": 160, "weak_crypto": 0}},
        "findings": [*noisy_findings, tail_critical],
    }
    raw_json = json.dumps(raw_scan, ensure_ascii=False)
    assert len(raw_json) > 90_000
    # Naive 40k slice completely loses the tail critical finding:
    assert "tail_ptrace_deny_attach" not in raw_json[:40_000]

    compacted = compact_evidence_section("security_scan", raw_scan)
    assert compacted is not None
    assert "tail_ptrace_deny_attach" in compacted
    assert len(compacted) < len(raw_json) * 0.40  # > 60% size reduction

    raw_strings = {
        "program_id": "p1",
        "offset": 0,
        "limit": 200,
        "next_offset": None,
        "strings": [
            {
                "address": f"0x2000{i:04x}",
                "value": f"https://api.example.com/endpoint/{i}",
                "length": 36,
                "type": "TerminatedCString",
                "block": "__cstring",
                "section_null": None,
            }
            for i in range(120)
        ],
    }
    raw_str_len = len(json.dumps(raw_strings, ensure_ascii=False))
    compacted_str = compact_evidence_section("strings", raw_strings)
    assert compacted_str is not None
    assert len(compacted_str) <= raw_str_len * 0.35  # >= 65% savings


# ---------------------------------------------------------------------------
# 3. HIGH-06: SSE Keepalive Interleaving & Concurrent 404 Singleflight Recovery
# ---------------------------------------------------------------------------


def test_sse_keepalive_notifications_and_id_matching() -> None:
    asyncio.run(_run_sse_keepalive_test())


async def _run_sse_keepalive_test() -> None:
    sse_stream = "\n".join([
        ": keepalive comment frame",
        "event: message",
        'data: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"keepalive"}}',
        "",
        "event: message",
        'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":50,"total":100}}',
        "",
        "event: message",
        'data: {"jsonrpc":"2.0","id":999,"result":{"structuredContent":{"result":"wrong-id"}}}',
        "",
        "event: message",
        'data: {"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"result":{"ok":true,"items":[42]}}}}',
        "",
        "",
    ])
    parsed = _parse_rpc_payload(sse_stream, expected_id=2)
    assert parsed["id"] == 2
    assert parsed["result"]["structuredContent"]["result"] == {"ok": True, "items": [42]}

    # Stream containing ONLY notifications must raise GhidraMCPClientError cleanly
    only_notifs = (
        'data: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"ping"}}\n\n'
    )
    with pytest.raises(GhidraMCPClientError, match="未找到匹配的 JSON-RPC 响应帧"):
        _parse_rpc_payload(only_notifs, expected_id=2)

    # End-to-end through GhidraMCPClient.call_tool without resetting session
    rpc_methods: list[str] = []

    def sse_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        rpc_methods.append(body["method"])
        if body["method"] == "initialize":
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "sse-sid-1"},
                text=f'data: {{"jsonrpc":"2.0","id":{body["id"]},"result":{{"capabilities":{{}}}}}}\n\n',
            )
        if body["method"] == "notifications/initialized":
            return httpx.Response(202, text="")
        req_id = body["id"]
        interleaved = (
            ": keepalive\n"
            'data: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"heartbeat"}}\n\n'
            'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n'
            f'data: {{"jsonrpc":"2.0","id":{req_id},"result":{{"structuredContent":{{"result":["fn_a"]}}}}}}\n\n'
        )
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            text=interleaved,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(sse_handler)) as http:
        client = GhidraMCPClient(base_url="http://ghidra.local/mcp", auth_token="tok", http_client=http)
        out = await client.call_tool("search", {"program_id": "p1", "kind": "functions"})

    assert out == ["fn_a"]
    assert rpc_methods == ["initialize", "notifications/initialized", "tools/call"]


def test_concurrent_404_singleflight_session_recovery_avoids_initialize_storm() -> None:
    asyncio.run(_run_concurrent_404_test())


async def _run_concurrent_404_test() -> None:
    init_count = 0
    notif_sessions: list[str | None] = []
    barrier_404 = asyncio.Event()
    in_flight_404 = 0

    async def storm_handler(request: httpx.Request) -> httpx.Response:
        nonlocal init_count, in_flight_404
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        sid = request.headers.get("mcp-session-id")

        if method == "initialize":
            init_count += 1
            await asyncio.sleep(0.01)
            new_sid = f"sid-{init_count}"
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": new_sid},
                json={"jsonrpc": "2.0", "id": body["id"], "result": {"capabilities": {}}},
            )
        if method == "notifications/initialized":
            notif_sessions.append(sid)
            return httpx.Response(202, text="")

        # First session sid-1 expires when all 8 concurrent calls hit it together
        if sid == "sid-1":
            in_flight_404 += 1
            if in_flight_404 >= 8:
                barrier_404.set()
            await asyncio.wait_for(barrier_404.wait(), timeout=2.0)
            return httpx.Response(404, text="Session expired")

        assert sid == "sid-2"
        idx = body["params"]["arguments"]["idx"]
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": {"structuredContent": {"result": idx}}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(storm_handler)) as http:
        client = GhidraMCPClient(base_url="http://ghidra.local/mcp", auth_token="tok", http_client=http)
        # Seed initial session sid-1 via concurrent startup calls (also singleflight!)
        first_sid = await client._ensure_session()
        assert first_sid == "sid-1"
        assert init_count == 1
        assert notif_sessions == ["sid-1"]

        # Fire 8 concurrent tool calls that all hit 404 simultaneously on sid-1
        results = await asyncio.gather(
            *(client.call_tool("search", {"idx": i}) for i in range(8))
        )

    assert results == list(range(8))
    # Exactly 1 initial initialize + 1 singleflight recovery initialize = 2 total (NOT 9!)
    assert init_count == 2
    assert notif_sessions == ["sid-1", "sid-2"]


# ---------------------------------------------------------------------------
# 4. HIGH-03: --http 0.0.0.0 Fail-Closed Auth, Atomic 0600 Config, Quote Parsing
# ---------------------------------------------------------------------------


def test_http_non_loopback_fails_closed_without_32_byte_auth_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_kwargs: dict[str, Any] = {
        "ghidra_mcp_url": "http://127.0.0.1:8765/mcp",
        "ghidra_mcp_auth_token": _UPSTREAM_TOKEN,
        "gemini_api_key": "gemini-key",
    }

    # 0.0.0.0 without token -> ConfigError
    cfg_missing = TriageConfig(**base_kwargs, host="0.0.0.0", auth_token=None)
    with pytest.raises(ConfigError, match="TRIAGE_MCP_AUTH_TOKEN"):
        build_http_app(cfg_missing)

    # 0.0.0.0 with short (<32 bytes) token -> ConfigError
    cfg_short = TriageConfig(**base_kwargs, host="0.0.0.0", auth_token="short-token-31-bytes-xxxxxxxxxx")
    assert len((cfg_short.auth_token or "").encode("utf-8")) == 31
    with pytest.raises(ConfigError, match="32"):
        build_http_app(cfg_short)

    # CLI --http with TRIAGE_MCP_HOST=0.0.0.0 and missing token fails closed before uvicorn.run
    cfg_file = tmp_path / "bad.env"
    cfg_file.write_text(
        "GHIDRA_MCP_URL=http://127.0.0.1:8765/mcp\n"
        f"GHIDRA_MCP_AUTH_TOKEN={_UPSTREAM_TOKEN}\n"
        "GEMINI_API_KEY=test-key\n"
        "TRIAGE_MCP_HOST=0.0.0.0\n",
        encoding="utf-8",
    )
    for env_key in ("TRIAGE_MCP_AUTH_TOKEN", "TRIAGE_MCP_HOST", "TRIAGE_MCP_TRANSPORT"):
        monkeypatch.delenv(env_key, raising=False)
    with pytest.raises(ConfigError, match="TRIAGE_MCP_AUTH_TOKEN"):
        triage_cli_main(["--http", "--config-file", str(cfg_file)])

    # Loopback hosts allowed without TRIAGE_MCP_AUTH_TOKEN
    for loopback in ("127.0.0.1", "::1", "localhost"):
        validate_http_binding_auth(loopback, None)

    # 0.0.0.0 with >=32-byte token succeeds and protects /mcp while keeping /health open
    cfg_ok = TriageConfig(**base_kwargs, host="0.0.0.0", auth_token=_PROXY_TOKEN)
    app = build_http_app(cfg_ok)

    async def _probe_auth() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://triage.test",
            ) as client:
                h_resp = await client.get("/health")
                assert h_resp.status_code == 200
                assert h_resp.json()["status"] == "ok"

                unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
                assert unauth.status_code == 401

                wrong = await client.post(
                    "/mcp",
                    headers={"Authorization": "Bearer wrong"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                )
                assert wrong.status_code == 401

    asyncio.run(_probe_auth())


def test_atomic_0600_config_creation_and_symmetric_quote_stripping(tmp_path: Path) -> None:
    cfg_path = tmp_path / "nested" / "config.env"
    _write_default_config(cfg_path)
    assert cfg_path.is_file()
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600

    # Existing config must NOT be overwritten (O_EXCL)
    custom_body = (
        'GHIDRA_MCP_URL="http://127.0.0.1:8765/mcp"\n'
        "GHIDRA_MCP_AUTH_TOKEN='single-quoted-with-\"-inside'\n"
        'GEMINI_API_KEY="unmatched-inner-quote\'"\n'
        'RAW_UNMATCHED_TRAILING=secret_ending_with_quote"\n'
        "MISMATCHED_ENDS=\"starts_double_ends_single'\n"
        "SINGLE_CHAR_QUOTE=\"\n"
    )
    cfg_path.write_text(custom_body, encoding="utf-8")
    _write_default_config(cfg_path)
    assert cfg_path.read_text(encoding="utf-8") == custom_body

    parsed = parse_env_file(cfg_path)
    assert parsed["GHIDRA_MCP_URL"] == "http://127.0.0.1:8765/mcp"
    assert parsed["GHIDRA_MCP_AUTH_TOKEN"] == 'single-quoted-with-"-inside'
    assert parsed["GEMINI_API_KEY"] == "unmatched-inner-quote'"
    assert parsed["RAW_UNMATCHED_TRAILING"] == 'secret_ending_with_quote"'
    assert parsed["MISMATCHED_ENDS"] == "\"starts_double_ends_single'"
    assert parsed["SINGLE_CHAR_QUOTE"] == '"'


# ---------------------------------------------------------------------------
# 5. HIGH-06: _flatten_security_scan, _safe_prob, and stdio AsyncClient teardown
# ---------------------------------------------------------------------------


def test_flatten_security_scan_list_findings_never_pollutes_categories() -> None:
    scan_with_hits = {
        "categories": ["anti_debug", "weak_crypto", "secrets", "tls_trust"],
        "summary": {"total": 1, "by_category": {"anti_debug": 1}},
        "findings": [
            {"rule": "ptrace_check", "category": "anti_debug", "severity": "high", "title": "ptrace"}
        ],
    }
    flattened = _flatten_security_scan(scan_with_hits, max_items=50)
    assert len(flattened) == 1
    assert flattened[0]["rule"] == "ptrace_check"
    assert all(item.get("category") != "categories" for item in flattened)

    scan_empty = {
        "categories": ["anti_debug", "weak_crypto", "secrets"],
        "summary": {"total": 0, "by_category": {}},
        "findings": [],
    }
    assert _flatten_security_scan(scan_empty, max_items=50) == []


def test_null_bool_nan_inf_probability_safety_across_main_and_proxy() -> None:
    asyncio.run(_run_null_prob_safety_test())


async def _run_null_prob_safety_test() -> None:
    # Unit helper checks for both modules
    for fn in (main_safe_prob, proxy_safe_prob):
        assert fn({"noul": None}, "noul") == 0.0
        assert fn({"noul": True}, "noul") == 0.0
        assert fn({"noul": False}, "noul") == 0.0
        assert fn({"noul": "not-a-number"}, "noul") == 0.0
        assert fn({"noul": "nan"}, "noul") == 0.0
        assert fn({"noul": float("nan")}, "noul") == 0.0
        assert fn({"noul": float("inf")}, "noul") == 0.0
        assert fn({"noul": float("-inf")}, "noul") == 0.0
        assert fn(None, "noul", 0.25) == 0.25
        assert fn({"noul": 0.75}, "noul") == pytest.approx(0.75)

    malformed_cases = [
        {"noul": None, "confidence": None, "score": None},
        {"noul": True, "confidence": False, "score": True},
        {"noul": "invalid", "confidence": "nan", "score": "inf"},
        {"noul": float("nan"), "confidence": float("inf"), "score": float("-inf")},
    ]

    # 1) Main-repo TriagePlugin across rank_functions, filter_findings, behavior_matrix, evaluate_batch
    class _MainStubClient:
        def evaluate(self, _shared_input: str, questions: dict[str, Any], **_kw: Any) -> MainDecisionResult:
            out: dict[str, Any] = {}
            for idx, qid in enumerate(questions):
                out[qid] = None if idx == 4 else dict(malformed_cases[idx % len(malformed_cases)])  # type: ignore[assignment]
            return MainDecisionResult(answers=out, input_tokens=10, output_tokens=0, requests_made=1)

        def close(self) -> None:
            pass

    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="k"),
        client=_MainStubClient(),  # type: ignore[arg-type]
    )
    candidates = [{"entry_point": f"0x100{i}", "name": f"fn_{i}"} for i in range(5)]
    ranked_main = plugin.rank_functions(
        workspace=None,
        program_locks=None,
        program_id="p1",
        goal="test null safety",
        candidates=candidates,
        use_fingerprints=False,
    )
    assert all(r["score"] == 0.0 and r["confidence"] == 0.0 for r in ranked_main["ranked"])

    findings = [{"rule": f"r_{i}", "address": f"0x200{i}"} for i in range(5)]
    filt_main = plugin.filter_findings(program_id="p1", findings=findings)
    assert filt_main["evaluated"] == 5
    assert len(filt_main["needs_review"]) == 5

    mat_main = plugin.behavior_matrix(
        program_id="p1",
        evidence="=== strings ===\nptrace",
        sources=["strings"],
        skipped=[],
    )
    assert mat_main["triggered_count"] == 0
    assert all(r["probability"] == 0.0 and r["confidence"] == 0.0 for r in mat_main["all_rules"])

    eval_main = plugin.evaluate_batch(
        items=[{"name": f"item_{i}"} for i in range(5)],
        question="Is crypto?",
        mode="noul",
    )
    assert all(r["probability"] == 0.0 and r["confidence"] == 0.0 for r in eval_main["results"])

    # 2) Standalone ghidra_triage_mcp TriageEngine
    def bad_dec_handler(request: httpx.Request) -> httpx.Response:
        qs = json.loads(request.content.decode("utf-8"))["questions"]
        ans = {
            qid: (None if idx == 4 else malformed_cases[idx % len(malformed_cases)])
            for idx, qid in enumerate(qs)
        }
        raw_payload = json.dumps(
            {"answers": ans, "usage": {"total_input_tokens": 5}}, allow_nan=True
        ).encode("utf-8")
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            content=raw_payload,
        )

    def stub_up_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "initialize":
            return httpx.Response(200, headers={"Mcp-Session-Id": "s1"}, json={"jsonrpc": "2.0", "id": body["id"], "result": {}})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202, text="")
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body.get("id"), "result": {"structuredContent": {"result": {"name": "demo"}}}},
        )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(stub_up_handler)) as up_http,
        httpx.AsyncClient(transport=httpx.MockTransport(bad_dec_handler)) as dec_http,
    ):
        proxy_engine = TriageEngine(
            ghidra=GhidraMCPClient(base_url="http://g/mcp", auth_token="t", http_client=up_http),
            decisions=GeminiDecisionClient(api_key="k", http_client=dec_http),
        )
        ranked_proxy = await proxy_engine.rank_functions(program_id="p1", goal="g", candidates=candidates)
        assert all(r["score"] == 0.0 and r["confidence"] == 0.0 for r in ranked_proxy["ranked"])

        filt_proxy = await proxy_engine.filter_findings(program_id="p1", findings=findings)
        assert filt_proxy["evaluated"] == 5 and len(filt_proxy["needs_review"]) == 5

        mat_proxy = await proxy_engine.behavior_matrix(program_id="p1")
        assert mat_proxy["triggered_count"] == 0


def test_stdio_mode_cleanly_closes_both_async_clients_on_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asyncio.run(_run_stdio_close_test(monkeypatch))


async def _run_stdio_close_test(monkeypatch: pytest.MonkeyPatch) -> None:
    closed_events: list[str] = []
    orig_ghidra_aclose = GhidraMCPClient.aclose
    orig_dec_aclose = GeminiDecisionClient.aclose

    async def tracked_ghidra_aclose(self: GhidraMCPClient) -> None:
        closed_events.append("ghidra")
        await orig_ghidra_aclose(self)

    async def tracked_dec_aclose(self: GeminiDecisionClient) -> None:
        closed_events.append("decisions")
        await orig_dec_aclose(self)

    from mcp.server.fastmcp import FastMCP

    async def fake_run_stdio_async(self: FastMCP) -> None:
        del self
        await asyncio.sleep(0)

    monkeypatch.setattr(GhidraMCPClient, "aclose", tracked_ghidra_aclose)
    monkeypatch.setattr(GeminiDecisionClient, "aclose", tracked_dec_aclose)
    monkeypatch.setattr(FastMCP, "run_stdio_async", fake_run_stdio_async)

    cfg = TriageConfig(
        ghidra_mcp_url="http://127.0.0.1:8765/mcp",
        ghidra_mcp_auth_token=_UPSTREAM_TOKEN,
        gemini_api_key="k",
    )
    await run_stdio(cfg)
    assert closed_events == ["ghidra", "decisions"]


# ---------------------------------------------------------------------------
# 6. Main-Repo TriagePlugin: _matrix_cache generation invalidation, RLock, 1x json.dumps
# ---------------------------------------------------------------------------


def test_triage_plugin_matrix_cache_generation_invalidation_and_thread_safety() -> None:
    eval_calls = 0

    class _CountingClient:
        def evaluate(self, _shared_input: str, questions: dict[str, Any], **_kw: Any) -> MainDecisionResult:
            nonlocal eval_calls
            eval_calls += 1
            return MainDecisionResult(
                answers={qid: {"type": "noul", "noul": 0.92, "confidence": 0.95} for qid in questions},
                input_tokens=40,
                output_tokens=0,
                requests_made=1,
            )

        def close(self) -> None:
            pass

    pid = "prog-gen-invalidate-test"
    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="k"),
        client=_CountingClient(),  # type: ignore[arg-type]
    )
    evidence = "=== strings ===\nptrace PT_DENY_ATTACH"

    m1 = plugin.behavior_matrix(program_id=pid, evidence=evidence, sources=["strings"], skipped=[])
    assert m1["cached"] is False
    assert eval_calls == 1
    gen0 = search_index.get_program_generation(pid)
    assert (pid, "mobile_security", gen0) in plugin._matrix_cache

    # Same generation -> cache hit + program_info_extension shows cached_behavior_triggered
    m2 = plugin.behavior_matrix(program_id=pid, evidence="ignored", sources=["strings"], skipped=[])
    assert m2["cached"] is True
    assert eval_calls == 1
    ext_hit = plugin.program_info_extension(pid)
    assert ext_hit is not None and "cached_behavior_triggered" in ext_hit

    # Program mutation bumps program_generation -> automatically invalidates cached matrix!
    gen1 = search_index.bump_program_generation(pid)
    assert gen1 == gen0 + 1
    ext_after_bump = plugin.program_info_extension(pid)
    assert ext_after_bump is not None and "cached_behavior_triggered" not in ext_after_bump

    m3 = plugin.behavior_matrix(program_id=pid, evidence=evidence, sources=["strings"], skipped=[])
    assert m3["cached"] is False
    assert eval_calls == 2
    assert (pid, "mobile_security", gen1) in plugin._matrix_cache
    assert (pid, "mobile_security", gen0) not in plugin._matrix_cache

    # Concurrent multi-threaded read/write/evict/bump stress test under _matrix_lock
    def _worker(tid: int) -> None:
        target_pid = f"conc-pid-{tid % 3}"
        for step in range(25):
            plugin.behavior_matrix(
                program_id=target_pid,
                evidence=evidence,
                sources=["strings"],
                skipped=[],
            )
            plugin.program_info_extension(target_pid)
            if step % 5 == 0:
                search_index.bump_program_generation(target_pid)
            if step % 7 == 0:
                plugin.clear_program(target_pid)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, i) for i in range(8)]
        for fut in futures:
            fut.result()


def test_triage_plugin_pack_and_format_chunks_serializes_each_item_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ghidra_mcp.triage_plugin as tp_mod

    dumps_count = 0
    real_dumps = json.dumps

    def counting_dumps(*args: Any, **kwargs: Any) -> str:
        nonlocal dumps_count
        dumps_count += 1
        return real_dumps(*args, **kwargs)

    items = [{"address": f"0x40{i:02x}", "name": f"func_{i}", "size": 64 + i} for i in range(25)]

    class _NoopDecisionClient:
        def evaluate(self, _inp: str, questions: dict[str, Any], **_kw: Any) -> MainDecisionResult:
            return MainDecisionResult(
                answers={k: {"type": "noul", "noul": 0.7, "confidence": 0.8} for k in questions},
                input_tokens=25,
                output_tokens=0,
                requests_made=1,
            )

        def close(self) -> None:
            pass

    plugin = TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="k"),
        client=_NoopDecisionClient(),  # type: ignore[arg-type]
    )

    monkeypatch.setattr(tp_mod.json, "dumps", counting_dumps)
    res = plugin.evaluate_batch(items=items, question="Is crypto?", mode="noul")
    assert res["evaluated"] == 25
    # Every item is serialized strictly ONCE across _pack_item_chunks + _format_chunk_lines (25, NOT 50!)
    assert dumps_count == len(items)

    # Also verify direct _pack_item_chunks -> _format_chunk_lines call
    dumps_count = 0
    chunks = _pack_item_chunks(items, max_items_per_chunk=10)
    rendered_lines: list[str] = []
    for start_i, batch in chunks:
        rendered_lines.extend(_format_chunk_lines(batch, start_i, "Header:"))
    assert dumps_count == len(items)
    assert any("[0] " in ln for ln in rendered_lines)
    assert any("[24] " in ln for ln in rendered_lines)
