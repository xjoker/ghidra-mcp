"""OPT-66 regression tests for P1-1 & P1-3 facade ergonomics in `ghidra_mcp.facade`."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError
import pytest

from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor, InternalToolRunner, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError

_DESC = "OPT-66 test tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"
_EXPECTED_SIBLING_HINT = {
    "decompile": "原生函数 C 伪代码反编译请直接调用顶层工具 decompile(program_id, address)",
}


def _make_facade(
    *tools: ToolDefinition,
    workspace: Any | None = None,
    jadx_plugin: Any | None = None,
) -> tuple[ToolRegistry, dict[str, Any]]:
    internal = ToolRegistry()
    for tool in tools:
        internal.register(tool)

    class _DirectRunner(InternalToolRunner):
        def __init__(self) -> None:
            pass

        def run_sync(self, name: str, kwargs: dict[str, Any], **_extra: Any) -> Any:
            tool = internal.get(name)
            assert tool is not None, f"unregistered internal tool: {name}"
            return tool.handler(**kwargs)

        async def run_async(self, name: str, kwargs: dict[str, Any], **_extra: Any) -> Any:
            return self.run_sync(name, kwargs)

    public = build_facade_registry(
        internal,
        _DirectRunner(),
        workspace=workspace,
        jadx_plugin=jadx_plugin,
        enabled_groups=("jadx",) if jadx_plugin is not None else (),
    )
    return public, {t.name: t.handler for t in public.enabled_tools()}


def _tool(name: str, fn: Any) -> ToolDefinition:
    return ToolDefinition(name=name, description=_DESC, handler=fn, execution_lane="control", scope="workspace")


def _make_transfer(tmp_path: Path) -> FileTransfer:
    return FileTransfer(
        store=FileStore(tmp_path / "files", pending_ttl_seconds=60),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024 * 1024,
    )


# ---------------------------------------------------------------------------
# 1. inspect: args.program_id lift without mutating caller dict
# ---------------------------------------------------------------------------


def test_inspect_lifts_program_id_from_args_without_mutating_caller_dict() -> None:
    seen: list[tuple[str, dict[str, Any]]] = []

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        seen.append(("function_get", {"program_id": program_id, "address": address}))
        return {"program_id": program_id, "address": address}

    def references_list(program_id: str, address: str, limit: int = 50, direction: str = "both") -> dict[str, Any]:
        seen.append(("references_list", {"program_id": program_id, "address": address, "limit": limit, "direction": direction}))
        return {"program_id": program_id, "address": address, "refs": []}

    def symbols_list(program_id: str, contains: str | None = None, limit: int = 50) -> dict[str, Any]:
        seen.append(("symbols_list", {"program_id": program_id, "contains": contains, "limit": limit}))
        return {"program_id": program_id, "contains": contains}

    def security_scan(program_id: str, categories: list[str] | None = None, limit: int = 200, triage: bool = False) -> dict[str, Any]:
        seen.append(("security_scan", {"program_id": program_id, "categories": categories, "limit": limit}))
        return {"program_id": program_id, "categories": categories}

    def elf_info(program_id: str) -> dict[str, Any]:
        seen.append(("elf_info", {"program_id": program_id}))
        return {"program_id": program_id, "arch": "aarch64"}

    ws = SimpleNamespace(
        resolve_program_id=lambda p: p,
        get=lambda _pid: SimpleNamespace(
            getCurrentProgram=lambda: SimpleNamespace(getExecutableFormat=lambda: "ELF"),
        ),
    )
    _, handlers = _make_facade(
        _tool("function_get", function_get),
        _tool("references_list", references_list),
        _tool("symbols_list", symbols_list),
        _tool("security_scan", security_scan),
        _tool("elf_info", elf_info),
        workspace=ws,
    )
    inspect_fn = handlers["inspect"]

    # function
    caller_args_fn = {"program_id": "p1", "address": "0x1000"}
    res_fn = asyncio.run(inspect_fn(kind="function", args=caller_args_fn))
    assert res_fn == {"program_id": "p1", "address": "0x1000"}
    assert caller_args_fn == {"program_id": "p1", "address": "0x1000"}

    # xrefs / references
    caller_args_ref = {"program_id": "p2"}
    res_ref = asyncio.run(inspect_fn(kind="refs", target="0x2000", args=caller_args_ref))
    assert res_ref["program_id"] == "p2" and res_ref["address"] == "0x2000"
    assert caller_args_ref == {"program_id": "p2"}

    # symbols
    caller_args_sym = {"program_id": "p3"}
    res_sym = asyncio.run(inspect_fn(kind="symbols", target="main", args=caller_args_sym))
    assert res_sym == {"program_id": "p3", "contains": "main"}
    assert caller_args_sym == {"program_id": "p3"}

    # security_scan
    caller_args_sec = {"program_id": "p4", "categories": "crypto,network"}
    res_sec = asyncio.run(inspect_fn(kind="security_scan", args=caller_args_sec))
    assert res_sec["program_id"] == "p4"
    assert res_sec["categories"] == ["crypto_constants", "weak_crypto", "network_endpoints"]
    assert caller_args_sec == {"program_id": "p4", "categories": "crypto,network"}

    # binary
    caller_args_bin = {"program_id": "p5"}
    res_bin = asyncio.run(inspect_fn(kind="binary", args=caller_args_bin))
    assert res_bin["program_id"] == "p5" and res_bin["format"] == "elf"
    assert caller_args_bin == {"program_id": "p5"}

    # batch target with args.program_id
    caller_args_batch = {"program_id": "p6"}
    res_batch = asyncio.run(inspect_fn(kind="function", target=["0x1000", "0x2000"], args=caller_args_batch))
    assert res_batch["program_id"] == "p6" and res_batch["ok_count"] == 2
    assert caller_args_batch == {"program_id": "p6"}

    # whitespace-only args.program_id is NOT lifted
    with pytest.raises(ToolInputError, match="program_id"):
        asyncio.run(inspect_fn(kind="function", target="0x1000", args={"program_id": "   "}))

    # top-level program_id takes precedence without mutating caller args
    caller_args_both = {"program_id": "p_from_args"}
    res_both = asyncio.run(inspect_fn(program_id="p_top", kind="function", target="0x3000", args=caller_args_both))
    assert res_both["program_id"] == "p_top"
    assert caller_args_both == {"program_id": "p_from_args"}


# ---------------------------------------------------------------------------
# 2. inspect: categories accepts list[str] | str | None (including comma-separated)
# ---------------------------------------------------------------------------


def test_inspect_security_scan_categories_accepts_str_and_list(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []

    def security_scan(program_id: str, categories: list[str] | None = None, limit: int = 200, triage: bool = False) -> dict[str, Any]:
        rec = {"program_id": program_id, "categories": categories, "limit": limit}
        calls.append(rec)
        return rec

    public, handlers = _make_facade(_tool("security_scan", security_scan))
    inspect_fn = handlers["inspect"]

    # Signature widens categories to list[str] | str | None
    sig = inspect.signature(inspect_fn)
    ann = str(sig.parameters["categories"].annotation)
    assert "str" in ann and "list[str]" in ann

    # Comma-separated string
    res_csv = asyncio.run(inspect_fn(program_id="p1", kind="security_scan", categories="crypto, network , "))
    assert res_csv["categories"] == ["crypto_constants", "weak_crypto", "network_endpoints"]

    # Single string
    res_single = asyncio.run(inspect_fn(program_id="p1", kind="security_scan", categories="crypto"))
    assert res_single["categories"] == ["crypto_constants", "weak_crypto"]

    # List still works
    res_list = asyncio.run(inspect_fn(program_id="p1", kind="security_scan", categories=["crypto", "network"]))
    assert res_list["categories"] == ["crypto_constants", "weak_crypto", "network_endpoints"]

    # Equivalent top-level str and args list do not falsely conflict
    res_same = asyncio.run(
        inspect_fn(program_id="p1", kind="security_scan", categories="crypto,network", args={"categories": ["crypto", "network"]})
    )
    assert res_same["categories"] == ["crypto_constants", "weak_crypto", "network_endpoints"]

    # Conflicting values still raise ToolInputError
    with pytest.raises(ToolInputError, match="参数冲突"):
        asyncio.run(inspect_fn(program_id="p1", kind="security_scan", categories="crypto", args={"categories": "network"}))

    # Empty string raises ToolInputError
    with pytest.raises(ToolInputError, match="categories 不能为空"):
        asyncio.run(inspect_fn(program_id="p1", kind="security_scan", categories="  "))

    # FastMCP schema validation accepts string categories end-to-end
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    app = create_mcp_app(
        public, host="127.0.0.1", port=8765, transfer=_make_transfer(tmp_path),
        tool_executor=executor, control_executor=controls,
    )
    try:
        _blocks, structured = asyncio.run(
            app.call_tool("inspect", {"program_id": "p1", "kind": "security_scan", "categories": "crypto,network"})
        )
        assert structured["categories"] == ["crypto_constants", "weak_crypto", "network_endpoints"]
    finally:
        executor.close()
        controls.shutdown()


# ---------------------------------------------------------------------------
# 3. inspect: kind='decompile' and args={'decompile': ...} SAF-48 guidance
# ---------------------------------------------------------------------------


def test_inspect_decompile_kind_and_arg_guidance(tmp_path: Path) -> None:
    def function_get(program_id: str, address: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    public, handlers = _make_facade(_tool("function_get", function_get))
    inspect_fn = handlers["inspect"]

    # kind="decompile" (with or without program_id)
    for kw in (
        {"program_id": "p1", "kind": "decompile", "target": "0x1000"},
        {"kind": "decompile"},
    ):
        with pytest.raises(ToolInputError) as exc_kind:
            asyncio.run(inspect_fn(**kw))
        assert str(exc_kind.value) == "反编译伪代码请直接调用顶层工具 decompile(program_id, address)，而非 inspect(kind='decompile')"

    # args={"decompile": True} on kind="function" and other non-decompile kinds
    for kind in ("function", "disassemble", "references", "symbols", "security_scan"):
        with pytest.raises(ToolInputError) as exc_arg:
            asyncio.run(inspect_fn(program_id="p1", kind=kind, target="0x1000", args={"decompile": True}))
        assert str(exc_arg.value) == "inspect 不接受 decompile 参数；如需函数 C 伪代码请直接调用顶层工具 decompile(program_id, address)"

    # Via MCP server top-level kwarg folding: inspect(..., kind="function", decompile=True)
    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    app = create_mcp_app(
        public, host="127.0.0.1", port=8765, transfer=_make_transfer(tmp_path),
        tool_executor=executor, control_executor=controls,
    )
    try:
        with pytest.raises(ToolError) as exc_mcp:
            asyncio.run(
                app.call_tool("inspect", {"program_id": "p1", "kind": "function", "target": "0x1000", "decompile": True})
            )
        assert "inspect 不接受 decompile 参数" in str(exc_mcp.value)
        assert "decompile(program_id, address)" in str(exc_mcp.value)
    finally:
        executor.close()
        controls.shutdown()


# ---------------------------------------------------------------------------
# 4. inspect(kind="help") and analyze(engine="help") include sibling_tools_hint
# ---------------------------------------------------------------------------


def test_help_responses_include_sibling_tools_hint() -> None:
    jadx = JadxPlugin(JadxPluginConfig(enabled=True, urls=("http://jadx:8650",), token="tok"))
    _, handlers = _make_facade(jadx_plugin=jadx)

    insp_help = asyncio.run(handlers["inspect"](kind="help"))
    assert insp_help["sibling_tools_hint"] == _EXPECTED_SIBLING_HINT
    # Mutating returned dict does not leak into future calls
    insp_help["sibling_tools_hint"]["extra"] = "mutated"
    insp_help2 = asyncio.run(handlers["inspect"](kind="help"))
    assert insp_help2["sibling_tools_hint"] == _EXPECTED_SIBLING_HINT

    an_help = asyncio.run(handlers["analyze"](engine="help"))
    assert an_help["sibling_tools_hint"] == _EXPECTED_SIBLING_HINT


# ---------------------------------------------------------------------------
# 5. _disassemble_proxy start/end parity in ghidra_exec
# ---------------------------------------------------------------------------


def test_disassemble_proxy_start_end_parity_with_modern_and_legacy_backends() -> None:
    # 5a. Modern disassemble_range (accepts start, end, filter_pattern, extract)
    modern_calls: list[dict[str, Any]] = []

    def modern_disassemble_range(
        program_id: str,
        address: str | None = None,
        length: int | None = None,
        max_instructions: int | None = None,
        start: str | None = None,
        end: str | None = None,
        length_bytes: int | None = None,
        filter_pattern: str | None = None,
        context_lines: int = 2,
        extract: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        target = address if address is not None else start
        assert target is not None
        eff_len = length if length is not None else (length_bytes if length_bytes is not None else (int(str(end), 16) - int(str(target), 16) if end is not None else 64))
        rec = {
            "program_id": program_id,
            "address": address,
            "start": start,
            "end": end,
            "length": length,
            "resolved_target": target,
            "resolved_len": eff_len,
            "filter_pattern": filter_pattern,
            "extract": extract,
        }
        modern_calls.append(rec)
        return {"requested_address": target, "length": eff_len, "instructions": [{"address": target, "length": 4}]}

    _, handlers = _make_facade(_tool("disassemble_range", modern_disassemble_range))
    exec_fn = handlers["ghidra_exec"]
    inspect_fn = handlers["inspect"]

    # Parity between inspect(kind='disassemble', start=..., end=...) and ghidra.disassemble(pid, start=..., end=...)
    insp_res = asyncio.run(inspect_fn(program_id="p1", kind="disassemble", start="0x1000", args={"end": "0x1080"}))
    sb_res = asyncio.run(exec_fn(code="result = ghidra.disassemble('p1', start='0x1000', end='0x1080')"))
    assert sb_res["ok"] is True
    assert sb_res["result"] == insp_res
    assert sb_res["result"]["length"] == 0x80
    # Must NOT have overridden end with default length=64
    assert modern_calls[-1]["start"] == "0x1000"
    assert modern_calls[-1]["end"] == "0x1080"
    assert modern_calls[-1]["length"] is None

    # address + end also works
    sb_addr_end = asyncio.run(exec_fn(code="result = ghidra.disassemble('p1', '0x2000', end='0x2100')"))
    assert sb_addr_end["result"]["length"] == 0x100
    assert modern_calls[-1]["address"] == "0x2000" and modern_calls[-1]["end"] == "0x2100"

    # Integer start/end also works
    sb_int = asyncio.run(exec_fn(code="result = ghidra.disassemble('p1', start=0x3000, end=0x3040)"))
    assert sb_int["result"]["requested_address"] == "0x3000" and sb_int["result"]["length"] == 0x40

    # Cap checks: >65536 unfiltered rejected, <=131072 with filter_pattern allowed
    with pytest.raises(ToolInputError, match="65536"):
        asyncio.run(exec_fn(code="ghidra.disassemble('p1', start='0x1000', end='0x11001')"))
    sb_filt = asyncio.run(
        exec_fn(code="result = ghidra.disassemble('p1', start='0x1000', end='0x21000', filter_pattern='bl')")
    )
    assert sb_filt["result"]["length"] == 0x20000 and modern_calls[-1]["filter_pattern"] == "bl"

    # end <= start rejected
    with pytest.raises(ToolInputError, match="end 必须大于 start"):
        asyncio.run(exec_fn(code="ghidra.disassemble('p1', start='0x2000', end='0x2000')"))
    with pytest.raises(ToolInputError, match="end 必须大于 start"):
        asyncio.run(exec_fn(code="ghidra.disassemble('p1', start='0x2000', end='0x1f00')"))

    # Missing both address and start rejected
    with pytest.raises(ToolInputError, match="必须提供 address 或 start"):
        asyncio.run(exec_fn(code="ghidra.disassemble('p1')"))

    # help(ghidra.disassemble) reflects start and end
    doc_res = asyncio.run(exec_fn(code="result = help(ghidra.disassemble)"))
    assert "start" in doc_res["result"] and "end" in doc_res["result"]

    # 5b. Legacy disassemble_range without start/end parameters computes length from end - start
    legacy_calls: list[dict[str, Any]] = []

    def legacy_disassemble_range(program_id: str, address: str, length: int = 64, max_instructions: int = 64) -> dict[str, Any]:
        legacy_calls.append({"program_id": program_id, "address": address, "length": length, "max_instructions": max_instructions})
        return {"requested_address": address, "length": length, "instructions": []}

    _, legacy_handlers = _make_facade(_tool("disassemble_range", legacy_disassemble_range))
    legacy_res = asyncio.run(
        legacy_handlers["ghidra_exec"](code="result = ghidra.disassemble('p1', start='0x4000', end='0x40c0')")
    )
    assert legacy_res["ok"] is True
    assert legacy_calls == [{"program_id": "p1", "address": "0x4000", "length": 0xC0, "max_instructions": 96}]


# ---------------------------------------------------------------------------
# 6. decompile: unassigned-address hint mentions force=True, function_create, ghidra.disassemble
# ---------------------------------------------------------------------------


def test_decompile_unassigned_address_hint_includes_force_true() -> None:
    def decompile_function(program_id: str, address: str, max_chars: int = 24000, force: bool = False) -> dict[str, Any]:
        raise ToolInputError(f"地址未包含在函数中：{address}")

    _, handlers = _make_facade(_tool("decompile_function", decompile_function))
    with pytest.raises(ToolInputError) as exc_info:
        asyncio.run(handlers["decompile"](program_id="p1", address="0xdead"))

    msg = str(exc_info.value)
    assert "0xdead" in msg
    assert "force=True" in msg
    assert "function_create" in msg
    assert "ghidra.disassemble" in msg
    assert "无法反编译未建函数的地址" not in msg
