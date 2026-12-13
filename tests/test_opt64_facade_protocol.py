"""OPT-64 regression tests for P0-3 + P1-2 + P1-5 (Server / Audit / Facade / WASM & JS plugin protocol)."""

from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.audit_log import (
    AuditLogConfig,
    FullAuditLogger,
    classify_audit_statuses,
    set_active_audit_logger,
)
from ghidra_mcp.code_sandbox import SandboxError, SandboxSecurityError
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.jadx_plugin import JadxError, JadxInstanceError, JadxUnavailableError
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.runtime import WorkspaceError
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    _async_handler,
    _client_safe_error,
    create_mcp_app,
)
from ghidra_mcp.tools.js_plugin_tools import _dispatch_js_action
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.wasm_plugin_tools import _dispatch_wasm_action

_DESC = "OPT-64 test tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"
_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\")


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024 * 1024,
    )


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# 1. server.py: unknown top-level kwargs merge / reject + inline path redaction
# ---------------------------------------------------------------------------


def test_server_call_tool_merges_unknown_kwargs_into_args_and_rejects_without_args(tmp_path: Path) -> None:
    reg = ToolRegistry()

    def with_args(action: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"action": action, "args": args}

    def without_args(program_id: str, address: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    reg.register(ToolDefinition("flex", _DESC, with_args, execution_lane="control"))
    reg.register(ToolDefinition("strict", _DESC, without_args, execution_lane="control"))
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    app = create_mcp_app(
        reg, host="127.0.0.1", port=8765, transfer=_make_transfer(tmp_path),
        tool_executor=executor, control_executor=controls,
    )
    try:
        # Tool with `args`: unknown top-level keys merge into `args` without clobbering existing `args` keys.
        _blocks, structured = asyncio.run(
            app.call_tool("flex", {"action": "run", "foo": 1, "bar": "x", "args": {"bar": "keep", "baz": 2}})
        )
        assert structured == {"action": "run", "args": {"bar": "keep", "baz": 2, "foo": 1}}

        # Tool with `args=None`: creates `args` dict with unknown keys.
        _blocks2, structured2 = asyncio.run(app.call_tool("flex", {"action": "run", "extra": True}))
        assert structured2 == {"action": "run", "args": {"extra": True}}

        # Tool without `args`: raises ToolInputError listing unknown keys and allowed parameters.
        with pytest.raises(ToolInputError) as exc_info:
            asyncio.run(app.call_tool("strict", {"program_id": "p1", "address": "0x1000", "bogus": 9, "other": 2}))
        msg = str(exc_info.value)
        assert "bogus" in msg and "other" in msg
        assert "program_id" in msg and "address" in msg
    finally:
        executor.close()
        controls.shutdown()


def test_server_inline_path_redaction_preserves_python_and_sandbox_error_diagnostics() -> None:
    host_paths = ("/srv/private/storage", "/opt/ghidra_12.2")

    err_name = NameError("NameError at line 7 (`x = foo('/srv/private/storage/app.bin')`): name 'foo' is not defined")
    rep_name = _client_safe_error("ghidra_exec", err_name, host_paths)
    assert rep_name is not None
    txt_name = str(rep_name)
    assert "NameError" in txt_name and "line 7" in txt_name and "name 'foo' is not defined" in txt_name
    assert "<path>" in txt_name
    assert "/srv/private" not in txt_name and _ABS_PATH_RE.search(txt_name) is None
    assert getattr(rep_name, "original_error_type", None) == "NameError"

    err_type = TypeError("unsupported operand type(s) for /: 'str' and 'int' near /opt/ghidra_12.2/bin")
    rep_type = _client_safe_error("ghidra_exec", err_type, host_paths)
    assert rep_type is not None
    txt_type = str(rep_type)
    assert txt_type.startswith("TypeError:") and "'str' and 'int'" in txt_type
    assert "/opt/ghidra_12.2" not in txt_type and _ABS_PATH_RE.search(txt_type) is None

    err_sb = SandboxSecurityError("Disallowed call at line 2 referencing file:///Users/alice/secret.py")
    rep_sb = _client_safe_error("ghidra_exec", err_sb, host_paths)
    assert rep_sb is not None
    txt_sb = str(rep_sb)
    assert "SandboxSecurityError" in txt_sb and "line 2" in txt_sb and "<path>" in txt_sb
    assert "alice" not in txt_sb and _ABS_PATH_RE.search(txt_sb) is None

    err_sb_base = SandboxError("Syntax error at line 4 near C:\\Users\\bob\\file.py")
    rep_sb_base = _client_safe_error("ghidra_exec", err_sb_base, host_paths)
    assert rep_sb_base is not None
    assert "SandboxError" in str(rep_sb_base) and "line 4" in str(rep_sb_base)
    assert "bob" not in str(rep_sb_base) and _ABS_PATH_RE.search(str(rep_sb_base)) is None


@pytest.mark.parametrize(
    "exc",
    [
        WorkspaceError("程序会话不存在：p1"),
        JadxError("jadx class not found"),
        JadxInstanceError("jadx instance busy"),
        JadxUnavailableError("jadx warming"),
        NameError("NameError at line 1 (`open('/tmp/secret')`): name 'open' is not defined"),
    ],
)
def test_server_and_audit_classify_workspace_jadx_and_redacted_script_errors_as_app_errors(
    tmp_path: Path, exc: Exception
) -> None:
    audit_dir = tmp_path / "audit_app_errors"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    set_active_audit_logger(logger)
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    locks = ProgramLocks()

    def boom() -> dict[str, Any]:
        raise exc

    wrapped = _async_handler(
        ToolDefinition("boom", _DESC, boom, execution_lane="control"),
        executor, controls, locks, None,
    )
    try:
        with pytest.raises(Exception):
            asyncio.run(wrapped())
        logger.flush()
    finally:
        logger.close()
        set_active_audit_logger(None)
        executor.close()
        controls.shutdown()

    rows = [r for r in _read_jsonl(audit_dir / "active.jsonl") if r["event_type"] == "mcp_tool"]
    assert len(rows) == 1
    assert rows[0]["transport_status"] == "ok"
    assert rows[0]["execution_status"] == "error"
    assert rows[0]["error_type"] == type(exc).__name__


# ---------------------------------------------------------------------------
# 2. audit_log.py: partial / incomplete / sub_errors classification & recording
# ---------------------------------------------------------------------------


def test_audit_log_classifies_partial_incomplete_and_sub_errors(tmp_path: Path) -> None:
    assert classify_audit_statuses(outputs={"ok": True, "partial": True}, status="ok") == ("ok", "ok", "partial")
    assert classify_audit_statuses(outputs={"ok": True, "incomplete": True}, status="ok") == ("ok", "ok", "partial")
    assert classify_audit_statuses(outputs={"ok": True, "sub_error_count": 2}, status="ok") == ("ok", "ok", "partial")
    assert classify_audit_statuses(
        outputs={"ok": True, "sub_errors": {"count": 3, "samples": [{"error": "e"}]}}, status="ok"
    ) == ("ok", "ok", "partial")
    assert classify_audit_statuses(outputs={"ok": True, "sub_errors": ["err1", "err2"]}, status="ok") == (
        "ok", "ok", "partial"
    )
    assert classify_audit_statuses(status="error", error_type="WorkspaceError") == ("ok", "error", "failed")
    assert classify_audit_statuses(status="error", error_type="JadxCustomError") == ("ok", "error", "failed")

    audit_dir = tmp_path / "audit_partial"
    logger = FullAuditLogger(AuditLogConfig(enabled=True, audit_dir=audit_dir))
    try:
        logger.record_mcp_tool(
            call_id="c-partial", tool="ghidra_exec", mode="workspace", started_at=10.0, ended_at=10.5,
            inputs={"code": "result = 1"},
            outputs={"ok": True, "result": 1, "sub_errors": {"count": 4, "samples": [{"error": "x"}]}},
            status="ok",
        )
        logger.flush()
    finally:
        logger.close()

    rows = _read_jsonl(audit_dir / "active.jsonl")
    assert len(rows) == 1
    assert rows[0]["status"] == "ok"
    assert rows[0]["execution_status"] == "ok"
    assert rows[0]["analysis_status"] == "partial"
    assert rows[0]["sub_error_count"] == 4


# ---------------------------------------------------------------------------
# 3. facade.py: jadx_analyze, emulate, wasm/js timeout_seconds, inspect, xrefs,
#    files, ghidra_exec program_id, decompile auto_synthesize & stale error text
# ---------------------------------------------------------------------------


def _build_stub_facade(
    *,
    unidbg_plugin: Any | None = None,
    jadx_plugin: Any | None = None,
    wasm_plugin: Any | None = None,
    js_plugin: Any | None = None,
) -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    internal = ToolRegistry(max_default_tools=None)

    def _reg(name: str, fn: Any) -> None:
        internal.register(ToolDefinition(name, _DESC, fn, execution_lane="control"))

    _reg("file_upload_create", lambda filename, size_bytes=None, sha256=None: (calls.append(("file_upload_create", {"filename": filename})), {"filename": filename})[1])
    _reg("archive_extract", lambda file_id, paths: (calls.append(("archive_extract", {"file_id": file_id, "paths": paths})), {"paths": paths})[1])
    _reg("disassemble_range", lambda program_id, address, length=64, max_instructions=64, filter_pattern=None, context_lines=2, extract=None: (calls.append(("disassemble_range", {"program_id": program_id, "address": address, "length": length})), {"address": address, "length": length})[1])
    _reg("memory_read", lambda program_id, address, length=64: (calls.append(("memory_read", {"program_id": program_id, "address": address, "length": length})), {"address": address, "length": length})[1])
    _reg("references_list", lambda program_id, address, direction="to", limit=50: (calls.append(("references_list", {"program_id": program_id, "address": address, "direction": direction, "limit": limit})), {"address": address})[1])

    def _decompile_function(
        program_id: str, address: str, max_chars: int = 24000, force: bool = False,
        auto_synthesize: bool | None = None,
    ) -> dict[str, Any]:
        calls.append(("decompile_function", {"program_id": program_id, "address": address, "force": force, "auto_synthesize": auto_synthesize}))
        if address == "0xdead":
            raise ToolInputError("地址未包含在函数中：0xdead（请确认可执行段）")
        return {"ok": True, "address": address, "auto_synthesize": auto_synthesize}

    _reg("decompile_function", _decompile_function)
    _reg("unidbg_emulate", lambda **kw: (calls.append(("unidbg_emulate", dict(kw))), {"ok": True, "echo": kw})[1])
    _reg("jadx_analyze", lambda **kw: (calls.append(("jadx_analyze", dict(kw))), {"ok": True, "echo": kw})[1])
    _reg("wasm_analyze", lambda action, file_id=None, program_id=None, wasm_base64=None, export=None, function=None, timeout_seconds=None, args=None: (calls.append(("wasm_analyze", {"action": action, "timeout_seconds": timeout_seconds, "args": args})), {"ok": True, "timeout_seconds": timeout_seconds})[1])
    _reg("js_analyze", lambda action, file_id=None, code=None, js_base64=None, timeout_seconds=None, args=None: (calls.append(("js_analyze", {"action": action, "timeout_seconds": timeout_seconds, "args": args})), {"ok": True, "timeout_seconds": timeout_seconds})[1])

    runner = InternalToolRunner(internal)
    public = build_facade_registry(
        internal, runner,
        unidbg_plugin=unidbg_plugin, jadx_plugin=jadx_plugin,
        wasm_plugin=wasm_plugin, js_plugin=js_plugin,
        enabled_groups=("unidbg", "jadx", "wasm", "js"),
    )
    return {t.name: t.handler for t in public.enabled_tools()}, calls


def test_facade_protocol_alignment_signatures_aliases_and_hints() -> None:
    plug = SimpleNamespace(enabled=True)
    handlers, calls = _build_stub_facade(unidbg_plugin=plug, jadx_plugin=plug, wasm_plugin=plug, js_plugin=plug)

    # 3a. jadx_analyze must NOT have accidental target_reg param
    assert "target_reg" not in inspect.signature(handlers["jadx_analyze"]).parameters

    # 3b. emulate has the 5 missing top-level params and forwards them
    emu_params = inspect.signature(handlers["emulate"]).parameters
    for p in ("trace_mode", "trace_include_init", "max_trace_entries", "stop_on_setup_error", "address_space"):
        assert p in emu_params
    res_emu = asyncio.run(
        handlers["emulate"](
            action="trace", program_id="p1", entry="0x1000",
            trace_mode="insn", trace_include_init=True, max_trace_entries=512,
            stop_on_setup_error=False, address_space="ghidra_va",
        )
    )
    assert res_emu["echo"]["args"] == {
        "trace_mode": "insn", "trace_include_init": True, "max_trace_entries": 512,
        "stop_on_setup_error": False, "address_space": "ghidra_va",
    }

    # 3c. wasm_analyze and js_analyze expose & forward timeout_seconds
    assert "timeout_seconds" in inspect.signature(handlers["wasm_analyze"]).parameters
    assert "timeout_seconds" in inspect.signature(handlers["js_analyze"]).parameters
    assert asyncio.run(handlers["wasm_analyze"](action="status", timeout_seconds=12.5))["timeout_seconds"] == 12.5
    assert asyncio.run(handlers["js_analyze"](action="status", timeout_seconds=9.0))["timeout_seconds"] == 9.0

    # 3d. inspect top-level address, start, length + aliases disassembly/disassemble_range/disasm
    for alias, kw in (
        ("disassembly", {"address": "0x1000", "length": 128}),
        ("disassemble_range", {"start": "0x2000", "length": 256}),
        ("disasm", {"address": "0x3000", "length": 64}),
    ):
        out = asyncio.run(handlers["inspect"](program_id="p1", kind=alias, **kw))
        assert out["length"] == kw["length"]
    batch_out = asyncio.run(handlers["inspect"](program_id="p1", kind="disasm", address=["0x1000", "0x2000"], length=32))
    assert batch_out["ok_count"] == 2

    # 3d. xrefs alias data_refs -> references
    xref_out = asyncio.run(handlers["xrefs"](program_id="p1", kind="data_refs", address="0x4000"))
    assert xref_out["address"] == "0x4000"

    # 3d. did-you-mean hints on unknown kind/action
    with pytest.raises(ToolInputError, match=r"did you mean:.*disassemble"):
        asyncio.run(handlers["inspect"](program_id="p1", kind="disasemble"))
    with pytest.raises(ToolInputError, match=r"did you mean:.*references"):
        asyncio.run(handlers["xrefs"](program_id="p1", kind="refernces"))
    with pytest.raises(ToolInputError, match=r"did you mean:.*upload_create"):
        asyncio.run(handlers["files"](action="upload_creat"))

    # 3e. files top-level filename & path
    up_fn = asyncio.run(handlers["files"](action="upload_create", filename="demo.so"))
    assert up_fn["filename"] == "demo.so"
    up_path = asyncio.run(handlers["files"](action="upload_create", path="/local/dir/sample.apk"))
    assert up_path["filename"] == "sample.apk"
    assert "warning" in up_path
    ext_path = asyncio.run(handlers["files"](action="extract", file_id="a" * 32, path="Payload/App.app/App"))
    assert ext_path["paths"] == ["Payload/App.app/App"]

    # 3g. decompile exposes auto_synthesize and removes stale force=True unassigned error text
    assert "auto_synthesize" in inspect.signature(handlers["decompile"]).parameters
    dec_ok = asyncio.run(handlers["decompile"](program_id="p1", address="0x1000", auto_synthesize=True))
    assert dec_ok["auto_synthesize"] is True
    with pytest.raises(ToolInputError) as dec_err:
        asyncio.run(handlers["decompile"](program_id="p1", address="0xdead", force=True))
    assert "无法反编译未建函数的地址" not in str(dec_err.value)
    assert "0xdead" in str(dec_err.value)


def test_facade_ghidra_exec_accepts_and_safely_forwards_program_id(monkeypatch: pytest.MonkeyPatch) -> None:
    handlers, _ = _build_stub_facade()
    assert "program_id" in inspect.signature(handlers["ghidra_exec"]).parameters

    # 1) Works against current execute_sandbox_script even if it doesn't declare program_id yet
    res_compat = asyncio.run(handlers["ghidra_exec"](code="result = 2 + 3", program_id="abc12345"))
    assert res_compat["ok"] is True and res_compat["result"] == 5

    # 2) Forwards program_id when sandbox executor accepts it
    seen: dict[str, Any] = {}
    import ghidra_mcp.code_sandbox as sb_mod

    def _fake_exec(code: str, *, ghidra_api: Any, program_id: str | None = None, **kw: Any) -> dict[str, Any]:
        seen["code"] = code
        seen["program_id"] = program_id
        return {"ok": True, "result": program_id}

    monkeypatch.setattr(sb_mod, "execute_sandbox_script", _fake_exec)
    res_fwd = asyncio.run(handlers["ghidra_exec"](code="result = pid", program_id="deadbeef1234"))
    assert res_fwd == {"ok": True, "result": "deadbeef1234"}
    assert seen["program_id"] == "deadbeef1234"


# ---------------------------------------------------------------------------
# 4. wasm_plugin_tools.py & js_plugin_tools.py protocol normalization
# ---------------------------------------------------------------------------


class _CapturePlugin:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any], float | None]] = []
        self.config = SimpleNamespace(enabled=True, max_input_bytes=1024 * 1024, files_mount="/files")

    async def run_job(self, action: str, payload: dict[str, Any], *, timeout_seconds: float | None = None) -> dict[str, Any]:
        self.calls.append((action, dict(payload), timeout_seconds))
        return {"ok": True, "action": action, "payload": dict(payload)}


def test_wasm_plugin_tools_maps_search_contains_ascii_regex_and_disasm_max_insns() -> None:
    plugin = _CapturePlugin()
    b64_wasm = "AGFzbQEAAAA="

    # search: contains -> ascii + regex=True
    r1 = asyncio.run(
        _dispatch_wasm_action(
            plugin=plugin, action="search", wasm_base64=b64_wasm,
            args={"contains": "secret", "pattern": "i32\\..*", "regex": True},
        )
    )
    assert r1["payload"]["ascii"] == "secret"
    assert "contains" not in r1["payload"]
    assert r1["payload"]["regex"] is True

    # search: explicit ascii works directly
    r2 = asyncio.run(
        _dispatch_wasm_action(
            plugin=plugin, action="search", wasm_base64=b64_wasm,
            args={"ascii": "hello"},
        )
    )
    assert r2["payload"]["ascii"] == "hello"

    # disasm: max_insns -> max_instructions
    r3 = asyncio.run(
        _dispatch_wasm_action(
            plugin=plugin, action="disasm", wasm_base64=b64_wasm,
            args={"max_insns": 320},
        )
    )
    assert r3["payload"]["max_instructions"] == 320
    assert "max_insns" not in r3["payload"]


def test_js_plugin_tools_maps_timeouts_trace_ops_entry_fn_and_url_user_agent() -> None:
    plugin = _CapturePlugin()

    # deobfuscate: webcrack_timeout_ms -> timeout_ms
    r_deob = asyncio.run(
        _dispatch_js_action(
            plugin=plugin, action="deobfuscate", code="const x = 1;",
            args={"webcrack_timeout_ms": 4500},
        )
    )
    assert r_deob["payload"]["timeout_ms"] == 4500
    assert "webcrack_timeout_ms" not in r_deob["payload"]

    # env_probe: vm_timeout_ms -> timeout_ms; url & user_agent forwarded to payload & env_stubs without clobbering explicit stub
    r_env = asyncio.run(
        _dispatch_js_action(
            plugin=plugin, action="env_probe", code="window.location.href",
            args={
                "vm_timeout_ms": 2500,
                "url": "https://api.example.com:8443/v1/sign?a=1#frag",
                "user_agent": "CustomUA/1.0",
                "env_stubs": {"location.pathname": "/override"},
            },
        )
    )
    p_env = r_env["payload"]
    assert p_env["timeout_ms"] == 2500 and "vm_timeout_ms" not in p_env
    assert p_env["url"] == "https://api.example.com:8443/v1/sign?a=1#frag"
    assert p_env["user_agent"] == "CustomUA/1.0"
    assert p_env["env_stubs"]["navigator.userAgent"] == "CustomUA/1.0"
    assert p_env["env_stubs"]["location.href"] == "https://api.example.com:8443/v1/sign?a=1#frag"
    assert p_env["env_stubs"]["location.hostname"] == "api.example.com"
    assert p_env["env_stubs"]["location.port"] == "8443"
    assert p_env["env_stubs"]["location.pathname"] == "/override"

    # trace: trace_ops allowed & validated
    r_tr = asyncio.run(
        _dispatch_js_action(
            plugin=plugin, action="trace", code="function f(){ return 1+2; }",
            args={"trace_ops": ["switch", "call", "binary"], "vm_timeout_ms": 1800},
        )
    )
    assert r_tr["payload"]["trace_ops"] == ["switch", "call", "binary"]
    assert r_tr["payload"]["timeout_ms"] == 1800

    with pytest.raises(ToolInputError):
        asyncio.run(
            _dispatch_js_action(
                plugin=plugin, action="trace", code="const a = 1;",
                args={"trace_ops": ["invalid_op"]},
            )
        )

    # batch_oracle: entry_fn allowed & forwarded
    r_bo = asyncio.run(
        _dispatch_js_action(
            plugin=plugin, action="batch_oracle", code="function sign(x){ return x; }",
            args={"entry_fn": "sign", "rows": [{"args": ["a"]}], "vm_timeout_ms": 1500},
        )
    )
    assert r_bo["payload"]["entry_fn"] == "sign"
    assert r_bo["payload"]["timeout_ms"] == 1500
