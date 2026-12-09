"""内置服务端 triage 插件（显式 3 工具 + security_scan 全自动增强 + 代理支持）契约测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.registry import MAX_DEFAULT_TOOLS
from ghidra_mcp.triage_plugin import (
    DecisionAPIError,
    DecisionClient,
    DecisionResult,
    TriagePlugin,
    TriagePluginConfig,
)


class _StubDecisionClient:
    def __init__(self, resolver) -> None:
        self.resolver = resolver
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False

    def evaluate(self, shared_input: str, questions: dict[str, Any]) -> DecisionResult:
        self.calls.append((shared_input, dict(questions)))
        answers = self.resolver(shared_input, questions)
        return DecisionResult(
            answers=answers,
            input_tokens=120,
            output_tokens=0,
            requests_made=1,
        )

    def close(self) -> None:
        self.closed = True


class _DummyWorkspace:
    def __init__(self, functions: list[tuple[str, str, str]] | None = None) -> None:
        self._functions = functions or []

    def get(self, program_id: str) -> Any:
        rows = self._functions

        class _Fn:
            def __init__(self, ep: str, name: str, sig: str) -> None:
                self._ep, self._name, self._sig = ep, name, sig

            def getEntryPoint(self) -> str:
                return self._ep

            def getName(self) -> str:
                return self._name

            def getSignature(self) -> str:
                return self._sig

        class _FM:
            def getFunctions(self, _forward: bool) -> list[_Fn]:
                return [_Fn(ep, name, sig) for ep, name, sig in rows]

        class _Prog:
            def getFunctionManager(self) -> _FM:
                return _FM()

        class _Api:
            def getCurrentProgram(self) -> _Prog:
                return _Prog()

        return _Api()

    def search_index_path(self, _program_id: str) -> None:
        return None


class _DummyTransfer:
    store = None
    tickets = None
    public_url = "http://localhost"
    max_upload_bytes = 1024


def test_triage_plugin_disabled_by_default_keeps_default_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "GHIDRA_MCP_TRIAGE_API_KEY",
        "GEMINI_API_KEY",
        "GHIDRA_MCP_TRIAGE_ENABLED",
        "GHIDRA_MCP_TRIAGE_PROXY",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg = TriagePluginConfig.from_env()
    assert cfg.enabled is False
    plugin = TriagePlugin(cfg)
    assert plugin.enabled is False

    reg = build_default_registry(
        _DummyWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        _DummyTransfer(),  # type: ignore[arg-type]
        triage_plugin=plugin,
    )
    enabled = reg.enabled_tools()
    assert len(enabled) == MAX_DEFAULT_TOOLS
    assert not any(t.name == "triage" or t.name.startswith("triage_") for t in enabled)


def test_triage_plugin_enabled_registers_three_workspace_tools_and_proxy_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GHIDRA_MCP_TRIAGE_API_KEY", "secret-key-xyz")
    monkeypatch.setenv("GHIDRA_MCP_TRIAGE_PROXY", "http://user:pass@127.0.0.1:7890")
    cfg = TriagePluginConfig.from_env()
    assert cfg.enabled is True
    assert cfg.proxy == "http://user:pass@127.0.0.1:7890"
    assert cfg.auto_security_scan is True

    client = _StubDecisionClient(lambda _inp, _qs: {})
    plugin = TriagePlugin(cfg, client=client)  # type: ignore[arg-type]
    summary = plugin.status_summary()
    assert summary["enabled"] is True
    assert summary["proxy_configured"] is True
    # 绝不泄露密钥或代理密码
    serialized = json.dumps(summary)
    assert "secret-key-xyz" not in serialized
    assert "user:pass" not in serialized

    reg = build_default_registry(
        _DummyWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        _DummyTransfer(),  # type: ignore[arg-type]
        triage_plugin=plugin,
    )
    enabled = reg.enabled_tools()
    assert len(enabled) == MAX_DEFAULT_TOOLS + 1
    triage_tools = {t.name: t for t in enabled if t.group == "triage"}
    assert set(triage_tools) == {"triage"}
    assert all(t.scope == "workspace" for t in triage_tools.values())


def test_decision_client_http_and_retry() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        assert request.headers["x-goog-api-key"] == "k1"
        if attempts == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(
            200,
            json={
                "answers": {"q1": {"type": "noul", "noul": 0.9, "confidence": 0.95}},
                "usage": {"total_input_tokens": 50, "total_output_tokens": 0},
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        client = DecisionClient(api_key="k1", http_client=http)
        res = client.evaluate("ctx", {"q1": {"type": "noul", "instructions": "hit?"}})
    assert attempts == 2
    assert res.answers["q1"]["noul"] == 0.9
    assert res.input_tokens == 50


def test_triage_plugin_rank_filter_matrix_and_security_scan_auto_enhance(
    tmp_path: Path,
) -> None:
    custom_ruleset = tmp_path / "custom_set.json"
    custom_ruleset.write_text(
        json.dumps(
            {
                "name": "custom_set",
                "rules": [{"id": "r1", "category": "net", "instructions": "Has custom RPC?"}],
            }
        ),
        encoding="utf-8",
    )

    def resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, q in qs.items():
            if q["type"] == "score":
                out[k] = {"type": "score", "score": 3.5, "confidence": 0.9}
            else:
                out[k] = {"type": "noul", "noul": 0.88, "confidence": 0.91}
        return out

    ws = _DummyWorkspace([(f"0x100{i}", f"FUN_100{i}", "void()") for i in range(6)])
    cfg = TriagePluginConfig(
        enabled=True,
        api_key="k",
        auto_security_scan=True,
        rules_dir=tmp_path,
    )
    plugin = TriagePlugin(cfg, client=_StubDecisionClient(resolver))  # type: ignore[arg-type]

    ranked = plugin.rank_functions(
        workspace=ws,
        program_locks=None,
        program_id="p1",
        goal="find crypto",
        use_fingerprints=False,
    )
    assert ranked["candidates_evaluated"] == 6
    assert "hint" in ranked

    matrix = plugin.behavior_matrix(
        program_id="p1",
        evidence="=== strings ===\nhttps://api.example.com",
        sources=["strings"],
        skipped=[],
        ruleset="custom_set",
    )
    assert matrix["triggered_count"] == 1
    assert matrix["cached"] is False
    assert matrix["triggered"][0]["id"] == "r1"

    # 第二次无 custom_rules 命中进程内缓存，零 API 调用且支持重算阈值
    matrix_cached = plugin.behavior_matrix(
        program_id="p1",
        evidence="ignored",
        sources=["strings"],
        skipped=[],
        ruleset="custom_set",
        min_probability=0.95,
    )
    assert matrix_cached["cached"] is True
    assert matrix_cached["triggered_count"] == 0
    assert matrix_cached["usage"]["requests_made"] == 0

    instructions = plugin.server_instructions()
    assert "behavior_matrix" in instructions
    assert "rank_functions" in instructions
    assert "evaluate" in instructions
    assert "triage(action=" in instructions
    ext = plugin.program_info_extension("p1")
    assert ext is not None and ext["enabled"] is True

    # 通用多分类研判（choice 模式）与多问题并行验证
    def choice_resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        return {k: {"type": "choice", "choice": "crypto", "confidence": 0.93} for k in qs}

    choice_plugin = TriagePlugin(cfg, client=_StubDecisionClient(choice_resolver))  # type: ignore[arg-type]
    ev = choice_plugin.evaluate_batch(
        items=[{"address": "0x2000", "decompiled_c": "AES_encrypt(...)"}],
        question="Classify this function's primary responsibility",
        mode="choice",
        choices={"crypto": "Encryption/signing", "ui": "UI layout"},
    )
    assert ev["mode"] == "choice"
    assert ev["results"][0]["choice"] == "crypto"

    # questions 模式容错归一化：兼容 claim/text/question 别名、缺省 type、字符串简写与中文 key
    captured_qs: dict[str, Any] = {}

    def q_resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        captured_qs.clear()
        captured_qs.update(qs)
        return {k: {"type": "noul", "noul": 0.9, "confidence": 0.95} for k in qs}

    norm_plugin = TriagePlugin(cfg, client=_StubDecisionClient(q_resolver))  # type: ignore[arg-type]
    norm_res = norm_plugin.evaluate_batch(
        shared_context="void fn() { DCAppAttestService_generateAssertion(); }",
        questions={
            "q1": {"claim": "Calls AppAttest?"},
            "q2": "Uses crypto?",
            "该函数调用了 DCAppAttestService 吗": {"hypothesis": "Verify attestation call"},
        },
    )
    assert norm_res["mode"] == "questions"
    assert norm_res["evaluated"] == 3
    # 发送给 API 的 key 全部合法 ASCII，且全部含标准 type & instructions
    assert all(k.isascii() for k in captured_qs)
    assert all(q["type"] == "noul" and q["instructions"] for q in captured_qs.values())
    # 返回的 answers 自动映射回原始中文 key
    assert "该函数调用了 DCAppAttestService 吗" in norm_res["answers"]
    assert norm_res["answers"]["q1"]["noul"] == 0.9

    report: dict[str, Any] = {
        "findings": [{"address": "0x10", "title": "ptrace", "severity": "high"}]
    }
    enhanced = plugin.enhance_security_scan("p1", report)
    assert enhanced["triage"]["kept_count"] == 1

    # 外部 API 失败时静默降级不破坏 security_scan 主结果
    def boom(_inp: str, _qs: dict[str, Any]) -> dict[str, Any]:
        raise DecisionAPIError("network down")

    failing_plugin = TriagePlugin(cfg, client=_StubDecisionClient(boom))  # type: ignore[arg-type]
    fallback = failing_plugin.enhance_security_scan(
        "p1", {"findings": [{"address": "0x10", "title": "ptrace"}]}
    )
    assert "triage_error" in fallback
    assert len(fallback["findings"]) == 1


@pytest.mark.parametrize(
    "exc_cls",
    [httpx.ConnectTimeout, httpx.ConnectError, httpx.ProxyError],
)
def test_decision_client_connect_and_proxy_errors_fail_fast_with_bounded_connect_timeout(
    exc_cls: type[httpx.HTTPError],
) -> None:
    attempts = 0
    seen_timeouts: list[Any] = []

    class _RecordingClient:
        def post(self, url: str, *, headers: dict[str, str], json: Any, timeout: Any) -> Any:
            nonlocal attempts
            attempts += 1
            seen_timeouts.append(timeout)
            raise exc_cls("unreachable proxy")

        def close(self) -> None:
            return None

    client = DecisionClient(
        api_key="k1",
        timeout_seconds=45.0,
        http_client=_RecordingClient(),  # type: ignore[arg-type]
    )
    with pytest.raises(DecisionAPIError, match="proxy/connect"):
        client.evaluate("ctx", {"q1": {"type": "noul", "instructions": "hit?"}})

    assert attempts == 1
    assert len(seen_timeouts) == 1
    req_timeout = seen_timeouts[0]
    assert isinstance(req_timeout, httpx.Timeout)
    assert req_timeout.connect is not None and req_timeout.connect <= 5.0
    assert req_timeout.read == 45.0

    # Fast-enricher calls with eff_timeout < 5.0 cap connect/write/pool to eff_timeout as well.
    seen_timeouts.clear()
    attempts = 0
    with pytest.raises(DecisionAPIError, match="proxy/connect"):
        client.evaluate(
            "ctx",
            {"q1": {"type": "noul", "instructions": "hit?"}},
            timeout_seconds=3.0,
            max_retries=1,
        )
    assert attempts == 1
    fast_timeout = seen_timeouts[0]
    assert isinstance(fast_timeout, httpx.Timeout)
    assert fast_timeout.connect == 3.0
    assert fast_timeout.read == 3.0


def test_decision_client_default_httpx_timeout_and_fast_breaker_default() -> None:
    from ghidra_mcp.triage_plugin import FastEnricherCircuitBreaker

    client = DecisionClient(api_key="k1", timeout_seconds=45.0)
    try:
        assert client._client.timeout.connect == 5.0
        assert client._client.timeout.read == 45.0
        assert client._client.timeout.write == 10.0
        assert client._client.timeout.pool == 5.0
    finally:
        client.close()

    breaker = FastEnricherCircuitBreaker()
    assert breaker.timeout_seconds == 4.5
