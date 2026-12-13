"""OPT-65 tests for the consolidated 8-tool public MCP facade (Option A).

Covers:
- 0 plugins enabled -> exact 6 core tools + strict zero-exposure of all disabled plugins
- All 7 plugins enabled -> exact 8 tools (`workspace`, `decompile`, `inspect`, `search`, `edit`, `ghidra_exec`, `analyze`, `emulate`)
- Partial plugin subsets (e.g., wasm-only, triage-only, unidbg-only, jadx-only, symexec+js)
- End-to-end routing of `workspace` (program + files + triage enricher hook), `inspect`
  (disassemble + xrefs + security_scan + conditional triage), `analyze` (all 5 engines +
  aliases + help + MCP kwargs normalization), `emulate`, and `ghidra_exec` 8 namespaces.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from ghidra_mcp.facade import MAX_PUBLIC_CORE_TOOLS, build_facade_registry
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner, build_server_instructions, create_mcp_app
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.triage_plugin import DecisionResult, TriagePlugin, TriagePluginConfig
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_DESC = "Test internal tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"
_CORE_SIX = ["workspace", "decompile", "inspect", "search", "edit", "ghidra_exec"]
_ALL_EIGHT = [*_CORE_SIX, "analyze", "emulate"]


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=10 * 1024 * 1024,
    )


def _make_triage(enabled: bool) -> TriagePlugin:
    if not enabled:
        return TriagePlugin(TriagePluginConfig(enabled=False))

    class _StubClient:
        def evaluate(self, shared_input: str, questions: dict[str, Any]) -> DecisionResult:
            return DecisionResult(
                answers={k: {"type": "noul", "noul": 0.9, "confidence": 0.95} for k in questions},
                input_tokens=10,
                output_tokens=0,
                requests_made=1,
            )

        def close(self) -> None:
            return None

    return TriagePlugin(
        TriagePluginConfig(enabled=True, api_key="test-key", model="test-model"),
        client=_StubClient(),  # type: ignore[arg-type]
    )


def _make_unidbg(enabled: bool, tmp_path: Path) -> UnidbgPlugin:
    if not enabled:
        return UnidbgPlugin(UnidbgPluginConfig(enabled=False))
    sock = tmp_path / "unidbg_socks"
    sock.mkdir(parents=True, exist_ok=True)
    return UnidbgPlugin(UnidbgPluginConfig(enabled=True, socket_dir=sock))


def _make_jadx(enabled: bool) -> JadxPlugin:
    if not enabled:
        return JadxPlugin(JadxPluginConfig(enabled=False))
    return JadxPlugin(JadxPluginConfig(enabled=True, urls=("http://delamain:8650",), token="tok"))


def _make_symexec(enabled: bool, tmp_path: Path) -> SymExecPlugin:
    if not enabled:
        return SymExecPlugin(SymExecPluginConfig(enabled=False))
    sock = tmp_path / "sym_socks"
    sock.mkdir(parents=True, exist_ok=True)
    return SymExecPlugin(SymExecPluginConfig(enabled=True, socket_dir=sock))


def _make_dotnet(enabled: bool) -> DotNetPlugin:
    if not enabled:
        return DotNetPlugin(DotNetPluginConfig(enabled=False))
    return DotNetPlugin(DotNetPluginConfig(enabled=True, urls=("http://dotnet:8660",), token="tok"))


def _make_sidecar(enabled: bool, name: str) -> Any:
    async def _run_job(action: str, payload: dict[str, Any], *, timeout_seconds: float | None = None) -> dict[str, Any]:
        return {"ok": True, "engine": name, "action": action, "payload": payload, "timeout_seconds": timeout_seconds}

    return SimpleNamespace(
        enabled=enabled,
        config=SimpleNamespace(enabled=enabled, max_input_bytes=1024 * 1024, files_mount="/files"),
        stats=lambda: {"enabled": enabled, "engine": name},
        run_job=_run_job,
    )


def _build_default(tmp_path: Path, **plugins: Any) -> tuple[ToolRegistry, FileTransfer]:
    transfer = _make_transfer(tmp_path)
    reg = build_default_registry(
        workspace=SimpleNamespace(resolve_program_id=lambda p: p),  # type: ignore[arg-type]
        analysis_jobs=object(),
        submit_analysis=lambda _jid: None,
        transfer=transfer,
        **plugins,
    )
    return reg, transfer


# ---------------------------------------------------------------------------
# 1. Surface size & strict zero-exposure across plugin combinations
# ---------------------------------------------------------------------------


def test_zero_plugins_enabled_exposes_exact_6_tools_and_zero_plugin_leakage(tmp_path: Path) -> None:
    assert MAX_PUBLIC_CORE_TOOLS == 6
    reg, transfer = _build_default(
        tmp_path,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(False, tmp_path),
        jadx_plugin=_make_jadx(False),
        symexec_plugin=_make_symexec(False, tmp_path),
        dotnet_plugin=_make_dotnet(False),
        wasm_plugin=_make_sidecar(False, "wasm"),
        js_plugin=_make_sidecar(False, "js"),
    )
    tools = reg.enabled_tools()
    names = [t.name for t in tools]
    assert names == _CORE_SIX
    assert len(names) == 6

    app = create_mcp_app(reg, host="127.0.0.1", port=8765, transfer=transfer)
    mcp_tools = asyncio.run(app.list_tools())
    assert [t.name for t in mcp_tools] == _CORE_SIX

    # Zero mention of disabled plugins in any tool description or server instructions
    all_descs = "\n".join(t.description for t in tools).lower()
    for forbidden in ("triage", "jadx", "wasm", "jsvmp", "dotnet", "symexec", "unidbg", "emulate", "analyze("):
        assert forbidden not in all_descs, f"disabled plugin keyword {forbidden!r} leaked into descriptions"

    instr = build_server_instructions().lower()
    for forbidden in ("triage", "jadx", "wasm", "jsvmp", "dotnet", "symexec", "unidbg", "emulate", "analyze("):
        assert forbidden not in instr, f"disabled plugin keyword {forbidden!r} leaked into server instructions"

    handlers = {t.name: t.handler for t in tools}
    # inspect(kind="help") never lists triage when disabled
    help_res = asyncio.run(handlers["inspect"](kind="help"))
    assert "triage" not in help_res["supported"]
    assert "triage" not in help_res["details"]
    assert "references" in help_res["supported"]
    assert "security_scan" in help_res["supported"]

    # inspect(kind="triage") rejected as unknown kind without mentioning triage in supported list
    with pytest.raises(ToolInputError) as exc:
        asyncio.run(handlers["inspect"](program_id="p1", kind="triage"))
    assert "支持：" in str(exc.value)
    assert "triage" not in str(exc.value).split("支持：", 1)[1]


def test_all_7_plugins_enabled_exposes_exact_8_tools_and_all_sandbox_namespaces(tmp_path: Path) -> None:
    reg, transfer = _build_default(
        tmp_path,
        triage_plugin=_make_triage(True),
        unidbg_plugin=_make_unidbg(True, tmp_path),
        jadx_plugin=_make_jadx(True),
        symexec_plugin=_make_symexec(True, tmp_path),
        dotnet_plugin=_make_dotnet(True),
        wasm_plugin=_make_sidecar(True, "wasm"),
        js_plugin=_make_sidecar(True, "js"),
    )
    tools = reg.enabled_tools()
    names = [t.name for t in tools]
    assert names == _ALL_EIGHT
    assert len(names) == 8

    app = create_mcp_app(
        reg, host="127.0.0.1", port=8765, transfer=transfer,
        triage_enabled=True, unidbg_enabled=True, jadx_enabled=True,
        symexec_enabled=True, dotnet_enabled=True, wasm_enabled=True, js_enabled=True,
    )
    mcp_tools = asyncio.run(app.list_tools())
    assert [t.name for t in mcp_tools] == _ALL_EIGHT

    # analyze has mutable annotations when jadx or dotnet is active
    analyze_tool = reg.get("analyze")
    assert analyze_tool is not None
    assert analyze_tool.annotations is not None and analyze_tool.annotations.readOnlyHint is False

    # inspect(kind="help") lists triage when enabled
    handlers = {t.name: t.handler for t in tools}
    help_res = asyncio.run(handlers["inspect"](kind="help"))
    assert "triage" in help_res["supported"]
    assert "triage" in help_res["details"]

    # analyze(engine="help") lists all 5 engines
    a_help = asyncio.run(handlers["analyze"](engine="help"))
    assert a_help["tool"] == "analyze"
    assert a_help["enabled_engines"] == ["jadx", "wasm", "js", "dotnet", "symexec"]

    # ghidra_exec exposes all 8 sandbox namespaces
    sb = asyncio.run(handlers["ghidra_exec"](code="result = sorted(dir())"))
    assert sb["ok"] is True
    for ns in ("ghidra", "triage", "emu", "jadx", "sym", "dotnet", "wasm", "js"):
        assert ns in sb["result"], f"sandbox namespace {ns!r} missing"


def test_partial_plugin_subset_wasm_only_strict_zero_exposure(tmp_path: Path) -> None:
    reg, _ = _build_default(
        tmp_path,
        triage_plugin=_make_triage(False),
        unidbg_plugin=_make_unidbg(False, tmp_path),
        jadx_plugin=_make_jadx(False),
        symexec_plugin=_make_symexec(False, tmp_path),
        dotnet_plugin=_make_dotnet(False),
        wasm_plugin=_make_sidecar(True, "wasm"),
        js_plugin=_make_sidecar(False, "js"),
    )
    names = [t.name for t in reg.enabled_tools()]
    assert names == [*_CORE_SIX, "analyze"]
    assert "emulate" not in names

    analyze_def = reg.get("analyze")
    assert analyze_def is not None
    assert analyze_def.annotations is not None and analyze_def.annotations.readOnlyHint is True
    desc_low = analyze_def.description.lower()
    assert "wasm" in desc_low
    for disabled in ("jadx", "apk", "dex", "jsvmp", "dotnet", "csharp", "symexec", "z3", "mba", "unidbg", "triage"):
        assert disabled not in desc_low, f"disabled engine {disabled!r} leaked into analyze description"

    analyze_fn = analyze_def.handler
    a_help = asyncio.run(analyze_fn(engine="help"))
    assert a_help["enabled_engines"] == ["wasm"]
    assert a_help["aliases"] == {}

    for rejected in ("js", "jsvmp", "jadx", "apk", "dex", "dotnet", "il", "csharp", "symexec", "sym", "z3", "mba"):
        with pytest.raises(ToolInputError) as exc:
            asyncio.run(analyze_fn(engine=rejected, action="status"))
        msg = str(exc.value)
        assert "wasm" in msg
        for other in ("jadx", "dotnet", "symexec", "jsvmp"):
            assert other not in msg.split("当前可用：", 1)[1]


def test_triage_only_stays_at_6_tools_and_unidbg_only_at_7_tools(tmp_path: Path) -> None:
    reg_triage, _ = _build_default(tmp_path, triage_plugin=_make_triage(True))
    assert [t.name for t in reg_triage.enabled_tools()] == _CORE_SIX

    reg_unidbg, _ = _build_default(tmp_path, unidbg_plugin=_make_unidbg(True, tmp_path))
    assert [t.name for t in reg_unidbg.enabled_tools()] == [*_CORE_SIX, "emulate"]

    reg_sym_js, _ = _build_default(
        tmp_path,
        symexec_plugin=_make_symexec(True, tmp_path),
        js_plugin=_make_sidecar(True, "js"),
    )
    assert [t.name for t in reg_sym_js.enabled_tools()] == [*_CORE_SIX, "analyze"]
    assert reg_sym_js.get("analyze").annotations.readOnlyHint is True  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# 2. End-to-end routing: workspace, inspect, analyze, emulate
# ---------------------------------------------------------------------------


def _build_recording_facade(
    *,
    triage_plugin: Any | None = None,
    jadx_plugin: Any | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
    dotnet_plugin: Any | None = None,
    symexec_plugin: Any | None = None,
    unidbg_plugin: Any | None = None,
    register_triage_internals: bool = False,
) -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]], ToolRegistry]:
    calls: list[tuple[str, dict[str, Any]]] = []
    internal = ToolRegistry(max_default_tools=None)

    def _reg(name: str, fn: Any, *, enricher: Any = None) -> None:
        internal.register(
            ToolDefinition(name, _DESC, fn, execution_lane="control", scope="workspace", post_unlock_enricher=enricher)
        )

    def _rec(name: str, **kw: Any) -> dict[str, Any]:
        calls.append((name, dict(kw)))
        return {"tool": name, "kwargs": dict(kw)}

    _reg("program_list", lambda include_restorable=False: _rec("program_list", include_restorable=include_restorable))
    _reg(
        "program_open",
        lambda binary_path=None, file_id=None, program_id=None, analyze=True: _rec(
            "program_open", binary_path=binary_path, file_id=file_id, program_id=program_id, analyze=analyze
        ),
        enricher=lambda res: {**res, "triage_enriched": True} if isinstance(res, dict) else res,
    )
    _reg("program_close", lambda program_id: _rec("program_close", program_id=program_id))
    _reg("program_delete", lambda program_id, force=False: _rec("program_delete", program_id=program_id, force=force))
    _reg(
        "program_info",
        lambda program_id: _rec("program_info", program_id=program_id),
        enricher=lambda res: {**res, "triage_info_hook": True} if isinstance(res, dict) else res,
    )
    _reg(
        "analysis_status",
        lambda program_id=None, analysis_job_id=None: _rec("analysis_status", program_id=program_id, analysis_job_id=analysis_job_id),
        enricher=lambda res: {**res, "triage_status_hook": True} if isinstance(res, dict) else res,
    )
    _reg("analysis_start", lambda program_id, profile="fast": _rec("analysis_start", program_id=program_id, profile=profile))
    _reg("analysis_cancel", lambda analysis_job_id: _rec("analysis_cancel", analysis_job_id=analysis_job_id))
    _reg("program_diff", lambda program_id, compare_program_id, limit=100, offset=0: _rec("program_diff", program_id=program_id, compare_program_id=compare_program_id, limit=limit, offset=offset))

    _reg("file_list", lambda limit=100, offset=0: _rec("file_list", limit=limit, offset=offset))
    _reg("file_inspect", lambda file_id, limit=200, offset=0: _rec("file_inspect", file_id=file_id, limit=limit, offset=offset))
    _reg("file_delete", lambda file_id, include_children=False: _rec("file_delete", file_id=file_id, include_children=include_children))
    _reg("file_upload_create", lambda filename, size_bytes=None: _rec("file_upload_create", filename=filename, size_bytes=size_bytes))
    _reg("file_download_create", lambda file_id: _rec("file_download_create", file_id=file_id))
    _reg("archive_extract", lambda file_id, paths: _rec("archive_extract", file_id=file_id, paths=paths))

    _reg("disassemble_range", lambda program_id, address, length=64, filter_pattern=None, context_lines=2, extract=None: _rec("disassemble_range", program_id=program_id, address=address, length=length, filter_pattern=filter_pattern))
    _reg("references_list", lambda program_id, address=None, direction="both", limit=100, addresses=None: _rec("references_list", program_id=program_id, address=address, direction=direction, limit=limit, addresses=addresses))
    _reg("call_graph", lambda program_id, address, limit=100, depth=1: _rec("call_graph", program_id=program_id, address=address, limit=limit, depth=depth))
    _reg("control_flow_graph", lambda program_id, address: _rec("control_flow_graph", program_id=program_id, address=address))
    _reg("objc_xrefs", lambda program_id, selector, limit=100: _rec("objc_xrefs", program_id=program_id, selector=selector, limit=limit))
    _reg("imports_resolve", lambda program_id, names=None, limit=200, offset=0: _rec("imports_resolve", program_id=program_id, names=names, limit=limit, offset=offset))
    _reg("security_scan", lambda program_id, categories=None, limit=100, offset=0, triage=None: _rec("security_scan", program_id=program_id, categories=categories, limit=limit, offset=offset, triage=triage))

    if register_triage_internals:
        for tname in ("triage_overview", "triage_report", "triage_focus", "triage_status", "triage_help"):
            _reg(tname, lambda program_id=None, _n=tname, **kw: _rec(_n, program_id=program_id, **kw))

    _reg("jadx_analyze", lambda **kw: _rec("jadx_analyze", **kw))
    _reg("wasm_analyze", lambda action, file_id=None, program_id=None, wasm_base64=None, export=None, function=None, timeout_seconds=None, args=None: _rec("wasm_analyze", action=action, file_id=file_id, program_id=program_id, wasm_base64=wasm_base64, export=export, function=function, timeout_seconds=timeout_seconds, args=args))
    _reg("js_analyze", lambda action, file_id=None, code=None, js_base64=None, timeout_seconds=None, args=None: _rec("js_analyze", action=action, file_id=file_id, code=code, js_base64=js_base64, timeout_seconds=timeout_seconds, args=args))
    _reg("sym_analyze", lambda action, program_id=None, address=None, length=None, timeout_seconds=None, args=None: _rec("sym_analyze", action=action, program_id=program_id, address=address, length=length, timeout_seconds=timeout_seconds, args=args))
    _reg("unidbg_emulate", lambda **kw: _rec("unidbg_emulate", **kw))

    def _is_on(p: Any | None) -> bool:
        if p is None:
            return False
        direct = getattr(p, "enabled", None)
        return direct if isinstance(direct, bool) else bool(getattr(getattr(p, "config", None), "enabled", False))

    groups = tuple(
        g for g, active in (
            ("triage", _is_on(triage_plugin)),
            ("jadx", _is_on(jadx_plugin)),
            ("wasm", _is_on(wasm_plugin)),
            ("js", _is_on(js_plugin)),
            ("dotnet", _is_on(dotnet_plugin)),
            ("symexec", _is_on(symexec_plugin)),
            ("unidbg", _is_on(unidbg_plugin)),
        ) if active
    )
    runner = InternalToolRunner(internal)
    public = build_facade_registry(
        internal, runner,
        triage_plugin=triage_plugin, jadx_plugin=jadx_plugin, wasm_plugin=wasm_plugin,
        js_plugin=js_plugin, dotnet_plugin=dotnet_plugin, symexec_plugin=symexec_plugin,
        unidbg_plugin=unidbg_plugin, enabled_groups=groups,
    )
    return {t.name: t.handler for t in public.enabled_tools()}, calls, public


def test_workspace_routes_program_and_file_actions_and_preserves_enricher_hooks() -> None:
    handlers, _calls, _ = _build_recording_facade()
    ws = handlers["workspace"]

    # Program actions & aliases
    assert asyncio.run(ws(action="programs"))["tool"] == "program_list"
    opened = asyncio.run(ws(action="program_open", file_id="f1"))
    assert opened["tool"] == "program_open" and opened["triage_enriched"] is True
    info = asyncio.run(ws(action="info", program_id="p1"))
    assert info["tool"] == "program_info" and info["triage_info_hook"] is True
    status = asyncio.run(ws(action="analysis_status", program_id="p1"))
    assert status["tool"] == "analysis_status" and status["triage_status_hook"] is True
    assert asyncio.run(ws(action="analysis_start", program_id="p1"))["tool"] == "analysis_start"
    assert asyncio.run(ws(action="analysis_cancel", args={"job_id": "j1"}))["kwargs"]["analysis_job_id"] == "j1"
    diff = asyncio.run(ws(action="diff", program_ids=["old_p", "new_p"], limit=20, offset=5))
    assert diff["kwargs"] == {"program_id": "old_p", "compare_program_id": "new_p", "limit": 20, "offset": 5}
    assert asyncio.run(ws(action="close", program_id="p1"))["tool"] == "program_close"
    assert asyncio.run(ws(action="delete", program_id="p1", args={"force": True}))["kwargs"]["force"] is True

    # File actions & aliases
    assert asyncio.run(ws(action="files", limit=10, offset=2))["kwargs"] == {"limit": 10, "offset": 2}
    assert asyncio.run(ws(action="file_info", file_id="f1"))["tool"] == "file_inspect"
    up = asyncio.run(ws(action="upload", path="/local/dir/demo.so"))
    assert up["kwargs"]["filename"] == "demo.so" and "warning" in up
    assert asyncio.run(ws(action="download", file_id="f1"))["tool"] == "file_download_create"
    assert asyncio.run(ws(action="extract", file_id="f1", path="lib/a.so"))["kwargs"]["paths"] == ["lib/a.so"]
    assert asyncio.run(ws(action="file_delete", file_id="f1"))["tool"] == "file_delete"

    # Help includes both program and file actions
    hp = asyncio.run(ws(action="help"))
    assert hp["tool"] == "workspace"
    assert {"open", "list", "diff", "file_list", "file_inspect", "upload_create", "download_create"}.issubset(set(hp["supported"]))


def test_inspect_routes_disassemble_xrefs_security_scan_and_conditional_triage() -> None:
    # 1. With triage enabled (real TriagePlugin)
    handlers, _, _ = _build_recording_facade(triage_plugin=_make_triage(True))
    ins = handlers["inspect"]

    assert asyncio.run(ins(program_id="p1", kind="disasm", address="0x1000", length=128))["kwargs"]["length"] == 128
    assert asyncio.run(ins(program_id="p1", kind="to", address="0x2000", limit=25))["kwargs"] == {
        "program_id": "p1", "address": "0x2000", "direction": "to", "limit": 25, "addresses": None,
    }
    assert asyncio.run(ins(program_id="p1", kind="from", target="0x2000"))["kwargs"]["direction"] == "from"
    assert asyncio.run(ins(program_id="p1", kind="data_refs", address="0x3000", direction="both"))["kwargs"]["direction"] == "both"
    assert asyncio.run(ins(program_id="p1", kind="xrefs", target=["0x1000", "0x2000"]))["kwargs"]["addresses"] == ["0x1000", "0x2000"]
    cg = asyncio.run(ins(program_id="p1", kind="callers", target="0x4000", depth=2, limit=30))
    assert cg["kwargs"] == {"program_id": "p1", "address": "0x4000", "limit": 30, "depth": 2}
    sec = asyncio.run(ins(program_id="p1", kind="security", categories=["crypto"], limit=50, offset=10))
    assert sec["tool"] == "security_scan"
    assert sec["kwargs"]["limit"] == 50 and sec["kwargs"]["offset"] == 10
    assert set(sec["kwargs"]["categories"]) == {"crypto_constants", "weak_crypto"}

    # Triage via real plugin
    th = asyncio.run(ins(kind="triage", args={"action": "help"}))
    assert th["tool"] == "triage"
    assert "filter" in th["actions"]
    tf = asyncio.run(ins(kind="triage", args={"action": "filter", "goal": "find crypto", "items": [{"name": "f1", "code": "aes()"}]}))
    assert tf["matched_count"] == 1

    # 2. With triage internal stub tools (triage_overview/report/focus/status/help)
    h_stub, _, _ = _build_recording_facade(triage_plugin=_make_triage(True), register_triage_internals=True)
    assert asyncio.run(h_stub["inspect"](program_id="p1", kind="triage"))["tool"] == "triage_overview"
    assert asyncio.run(h_stub["inspect"](program_id="p1", kind="triage", args={"action": "report"}))["tool"] == "triage_report"
    assert asyncio.run(h_stub["inspect"](program_id="p1", kind="triage", args={"action": "focus"}))["tool"] == "triage_focus"
    assert asyncio.run(h_stub["inspect"](program_id="p1", kind="triage", args={"action": "status"}))["tool"] == "triage_status"
    assert asyncio.run(h_stub["inspect"](program_id="p1", kind="triage", args={"action": "help"}))["tool"] == "triage_help"


def test_analyze_routes_all_5_engines_aliases_and_emulate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dotnet = _make_dotnet(True)
    monkeypatch.setattr(dotnet, "health_check", lambda: {"status": "ok", "engine": "dotnet"})

    handlers, _, public = _build_recording_facade(
        jadx_plugin=_make_jadx(True),
        wasm_plugin=_make_sidecar(True, "wasm"),
        js_plugin=_make_sidecar(True, "js"),
        dotnet_plugin=dotnet,
        symexec_plugin=_make_symexec(True, tmp_path),
        unidbg_plugin=_make_unidbg(True, tmp_path),
    )
    an = handlers["analyze"]

    # jadx + aliases apk/dex
    r_jadx = asyncio.run(an(engine="apk", action="source", program_id="p1", target="com.demo.Main", args={"smali": True}))
    assert r_jadx["tool"] == "jadx_analyze"
    assert r_jadx["kwargs"]["class_name"] == "com.demo.Main"
    assert r_jadx["kwargs"]["smali"] is True
    assert asyncio.run(an(engine="dex", action="status"))["tool"] == "jadx_analyze"

    # wasm
    r_wasm = asyncio.run(an(engine="wasm", action="call", file_id="f1", target="encrypt", timeout_seconds=12.5, args={"wasm_base64": "AGFzbQ=="}))
    assert r_wasm["tool"] == "wasm_analyze"
    assert r_wasm["kwargs"]["export"] == "encrypt"
    assert r_wasm["kwargs"]["timeout_seconds"] == 12.5

    # js + alias jsvmp
    r_js = asyncio.run(an(engine="jsvmp", action="detect_vmp", code="function f(){}", timeout_seconds=9.0))
    assert r_js["tool"] == "js_analyze"
    assert r_js["kwargs"]["code"] == "function f(){}"
    assert r_js["kwargs"]["timeout_seconds"] == 9.0

    # dotnet + aliases il/csharp
    r_dn = asyncio.run(an(engine="csharp", action="status"))
    assert r_dn["ok"] is True and r_dn["engine"] == "dotnet"
    r_dn_help = asyncio.run(an(engine="il", action="help"))
    assert r_dn_help["tool"] == "dotnet_analyze"

    # symexec + aliases sym/z3/mba
    r_sym = asyncio.run(an(engine="z3", action="prove_opaque", program_id="p1", address="0x1000", args={"length": 32}))
    assert r_sym["tool"] == "sym_analyze"
    assert r_sym["kwargs"]["address"] == "0x1000" and r_sym["kwargs"]["length"] == 32
    assert asyncio.run(an(engine="mba", action="status"))["tool"] == "sym_analyze"
    assert asyncio.run(an(engine="sym", action="status"))["tool"] == "sym_analyze"

    # emulate still routes identically
    r_emu = asyncio.run(handlers["emulate"](action="status", program_id="p1"))
    assert r_emu["tool"] == "unidbg_emulate"

    # MCP server automatically packs unknown top-level kwargs into `args` for `analyze`
    app = create_mcp_app(
        public, host="127.0.0.1", port=8765, transfer=_make_transfer(tmp_path),
        jadx_enabled=True, wasm_enabled=True, js_enabled=True, dotnet_enabled=True, symexec_enabled=True, unidbg_enabled=True,
    )
    _blocks, structured = asyncio.run(
        app.call_tool("analyze", {"engine": "jadx", "action": "search", "program_id": "p1", "query": "AES", "limit": 10})
    )
    assert structured["tool"] == "jadx_analyze"
    assert structured["kwargs"]["query"] == "AES" and structured["kwargs"]["limit"] == 10
