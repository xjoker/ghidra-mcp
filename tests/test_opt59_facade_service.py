"""OPT-59: facade pass-through aliases, imports default, audit classification, keep-alive."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from ghidra_mcp import service
from ghidra_mcp.audit_log import classify_audit_statuses
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner
from ghidra_mcp.tools.navigation import ToolInputError

_DESC = "Mock tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"


def _build(*tools: ToolDefinition, **kwargs: Any):
    internal = ToolRegistry()
    for tool in tools:
        internal.register(tool)
    return build_facade_registry(internal, InternalToolRunner(internal), **kwargs)


def _tool(name: str, handler: Any) -> ToolDefinition:
    return ToolDefinition(
        name=name, description=_DESC, handler=handler, execution_lane="ghidra", scope="workspace"
    )


def test_inspect_memory_forwards_length_bytes() -> None:
    captured: list[dict[str, Any]] = []

    async def memory_read(program_id: str, address: str, length: int = 16) -> dict[str, Any]:
        captured.append({"address": address, "length": length})
        return {}

    public = _build(_tool("memory_read", memory_read))
    handler = public.get("inspect").handler
    asyncio.run(handler(program_id="p", kind="memory", target="0x10", length_bytes=256))
    assert captured[-1]["length"] == 256
    with pytest.raises(ToolInputError):
        asyncio.run(
            handler(program_id="p", kind="memory", target="0x10", length_bytes=8, args={"length": 4})
        )


def test_inspect_call_sites_max_sites_and_limit() -> None:
    captured: list[dict[str, Any]] = []

    async def inspect_call_sites(
        program_id: str, target: str | None = None, max_sites: int = 100
    ) -> dict[str, Any]:
        captured.append({"max_sites": max_sites})
        return {}

    handler = _build(_tool("inspect_call_sites", inspect_call_sites)).get("inspect").handler
    asyncio.run(handler(program_id="p", kind="call_sites", target="0x10", max_sites=60))
    assert captured[-1]["max_sites"] == 60
    asyncio.run(handler(program_id="p", kind="call_sites", target="0x10", limit=50))
    assert captured[-1]["max_sites"] == 50
    asyncio.run(handler(program_id="p", kind="call_sites", target="0x10", max_sites=60, limit=50))
    assert captured[-1]["max_sites"] == 60


def test_sym_analyze_target_reg_merged_into_args() -> None:
    captured: list[dict[str, Any]] = []

    async def sym_analyze(action: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        captured.append({"action": action, "args": args})
        return {}

    class _Plugin:
        enabled = True

    public = _build(_tool("sym_analyze", sym_analyze), symexec_plugin=_Plugin())
    handler = public.get("analyze").handler
    asyncio.run(handler(engine="symexec", action="solve", program_id="p", args={"target_reg": "x0"}))
    assert captured[-1]["args"]["target_reg"] == "x0"


def test_ghidra_exec_description_says_logs() -> None:
    public = _build()
    desc = public.get("ghidra_exec").description
    assert "{result, logs, steps" in desc
    assert "stdout, steps" not in desc


def test_imports_exports_list_kind_none_defaults_to_imports() -> None:
    from ghidra_mcp.tools.binary import register_binary_tools

    class _Manager:
        def getExternalLibraryNames(self) -> list[str]:
            return []

    class _Program:
        def getExternalManager(self) -> _Manager:
            return _Manager()

        def getSymbolTable(self) -> Any:
            raise RuntimeError("reached symbol table")

    class _Api:
        def getCurrentProgram(self) -> _Program:
            return _Program()

    class _Workspace:
        def get(self, program_id: str) -> _Api:
            return _Api()

    registry = ToolRegistry()
    register_binary_tools(registry, _Workspace())  # type: ignore[arg-type]
    handler = registry.get("imports_exports_list").handler
    for kind in (None, ""):
        try:
            handler(program_id="p", kind=kind)
        except ToolInputError:
            pytest.fail("kind=None/'' must default to 'imports', not raise ToolInputError")
        except Exception:
            pass  # got past kind validation into program access


@pytest.mark.parametrize(
    "err", ["ToolInputError", "SandboxError", "SandboxSecurityError", "ProgramBusyError", "ValueError", "TypeError"]
)
def test_audit_application_errors_are_transport_ok(err: str) -> None:
    transport, execution, _ = classify_audit_statuses(status="error", error_type=err)
    assert (transport, execution) == ("ok", "error")


def test_audit_timeout_and_internal_errors() -> None:
    assert classify_audit_statuses(status="error", error_type="SandboxTimeoutError")[:2] == ("ok", "timeout")
    assert classify_audit_statuses(status="error", error_type="ConnectionResetError")[:2] == ("error", "error")


def test_keep_alive_default_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GHIDRA_MCP_KEEP_ALIVE_SECONDS", raising=False)
    assert service.keep_alive_seconds() >= 60
    monkeypatch.setenv("GHIDRA_MCP_KEEP_ALIVE_SECONDS", "120")
    assert service.keep_alive_seconds() == 120
    monkeypatch.setenv("GHIDRA_MCP_KEEP_ALIVE_SECONDS", "junk")
    assert service.keep_alive_seconds() >= 60
