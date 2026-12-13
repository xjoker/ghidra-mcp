"""Unit tests for opt53 OpenCode polish items (xrefs aliases, sandbox ergonomics, unassigned force fallback, IPA error text, SKILL.md)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
import zipfile

import pytest

from ghidra_mcp import archives
from ghidra_mcp.code_sandbox import SandboxSecurityError, execute_sandbox_script
from ghidra_mcp.facade import InternalToolRunner, build_facade_registry
from ghidra_mcp.files import FileStore
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.tools import analysis
from ghidra_mcp.tools.navigation import ToolInputError


def _call(fn: Any, **kwargs: Any) -> Any:
    return asyncio.run(fn(**kwargs))


# ---------------------------------------------------------------------------
# Item 2: facade.py xrefs aliases & help without program_id
# ---------------------------------------------------------------------------


def _make_xrefs_facade() -> tuple[Any, list[tuple[str, dict[str, Any]]]]:
    recorded: list[tuple[str, dict[str, Any]]] = []

    def references_list(
        program_id: str,
        address: str,
        direction: str = "both",
        limit: int = 50,
    ) -> dict[str, Any]:
        recorded.append(
            ("references_list", {"program_id": program_id, "address": address, "direction": direction, "limit": limit})
        )
        return {"items": [{"address": address}]}

    def call_graph(
        program_id: str,
        address: str,
        depth: int = 1,
        limit: int = 50,
    ) -> dict[str, Any]:
        recorded.append(
            ("call_graph", {"program_id": program_id, "address": address, "depth": depth, "limit": limit})
        )
        return {"root": address, "callers": [], "callees": []}

    internal = ToolRegistry(max_default_tools=None)
    desc = "Stub.\n\n输入输出与副作用：只读。\n\n何时使用：测试。"
    internal.register(ToolDefinition("references_list", desc, references_list))
    internal.register(ToolDefinition("call_graph", desc, call_graph))
    runner = InternalToolRunner(internal)
    facade = build_facade_registry(internal, runner)
    xrefs_tool = {t.name: t.handler for t in facade.enabled_tools()}["inspect"]
    return xrefs_tool, recorded


def test_xrefs_accepts_address_top_level_and_in_args() -> None:
    xrefs_fn, recorded = _make_xrefs_facade()

    res_top = _call(xrefs_fn, program_id="p1", kind="refs", address="0x1000")
    assert res_top == {"items": [{"address": "0x1000"}]}
    assert recorded[-1] == (
        "references_list",
        {"program_id": "p1", "address": "0x1000", "direction": "both", "limit": 50},
    )

    res_args = _call(xrefs_fn, program_id="p1", kind="callers", args={"address": "0x2000"})
    assert res_args["root"] == "0x2000"
    assert recorded[-1] == (
        "call_graph",
        {"program_id": "p1", "address": "0x2000", "depth": 1, "limit": 50},
    )


def test_xrefs_help_does_not_require_program_id() -> None:
    xrefs_fn, _ = _make_xrefs_facade()
    res = _call(xrefs_fn, kind="help")
    assert res["tool"] == "inspect"
    assert "references" in res["supported"]


# ---------------------------------------------------------------------------
# Item 3: code_sandbox.py ergonomics
# ---------------------------------------------------------------------------


def test_sandbox_hasattr_public_only() -> None:
    out = execute_sandbox_script(
        "result = [hasattr('abc', 'upper'), hasattr('abc', 'get'), hasattr('abc', '__class__'), hasattr(ghidra, 'ping')]",
        ghidra_api={"ping": lambda: "pong"},
    )
    assert out["result"] == [True, False, False, True]


def test_sandbox_type_dunder_name_readonly_allowed_and_private_still_blocked() -> None:
    out = execute_sandbox_script(
        "result = [type('abc').__name__, type({'a': 1}).__name__, type(ghidra).__name__, str.__name__]",
        ghidra_api={"ping": lambda: "pong"},
    )
    assert out["result"] == ["str", "dict", "_Namespace", "str"]

    # Non-type __name__ and other dunders remain blocked
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("x = 'abc'.__name__", ghidra_api={})
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("x = type('abc').__class__", ghidra_api={})
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("type('abc').__name__ = 'hacked'", ghidra_api={})


def test_sandbox_currentProgram_name_error_has_hint() -> None:
    with pytest.raises(
        NameError,
        match=r"ghidra_exec uses ghidra\.\*\(program_id, \.\.\.\) rather than Jython currentProgram; call help\(\)",
    ):
        execute_sandbox_script("x = currentProgram", ghidra_api={})


def test_sandbox_builtin_missing_attr_raises_attribute_error() -> None:
    with pytest.raises(AttributeError, match=r"'str' object has no attribute 'get'"):
        execute_sandbox_script("x = 'hello'.get('a')", ghidra_api={})
    with pytest.raises(AttributeError, match=r"type object 'str' has no attribute 'get'"):
        execute_sandbox_script("x = str.get", ghidra_api={})


# ---------------------------------------------------------------------------
# Item 4: analysis.py decompile_function(..., force=True) on unassigned address
# ---------------------------------------------------------------------------


def test_decompile_unassigned_address_force_fallback_vs_strict(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeAddr:
        def __init__(self, off: int) -> None:
            self._off = off

        def getOffset(self) -> int:
            return self._off

        def add(self, delta: int) -> _FakeAddr:
            return _FakeAddr(self._off + delta)

        def __str__(self) -> str:
            return f"{self._off:08x}"

    class _FakeInsn:
        def __init__(self, off: int, text: str) -> None:
            self._off = off
            self._text = text

        def getLength(self) -> int:
            return 4

        def getAddress(self) -> _FakeAddr:
            return _FakeAddr(self._off)

        def getBytes(self) -> bytes:
            return b"\x1f\x20\x03\xd5"

        def __str__(self) -> str:
            return self._text

    class _FakePseudo:
        def disassemble(self, addr: _FakeAddr) -> _FakeInsn | None:
            if addr.getOffset() < 0x1008:
                return _FakeInsn(addr.getOffset(), "NOP")
            return None

    class _FakeAPI:
        def getCurrentProgram(self) -> object:
            return object()

        def toAddr(self, address: str) -> _FakeAddr:
            return _FakeAddr(int(address, 16))

        def getFunctionContaining(self, _addr: Any) -> None:
            return None

    class _FakeWS:
        def get(self, _pid: str) -> _FakeAPI:
            return _FakeAPI()

    monkeypatch.setattr(analysis, "_new_pseudo_disassembler", lambda _prog: _FakePseudo())

    registry = ToolRegistry(max_default_tools=None)
    analysis.register_analysis_tools(registry, _FakeWS())  # type: ignore[arg-type]
    decompile = {t.name: t.handler for t in registry.enabled_tools()}["decompile_function"]

    # force=False preserves existing hard ToolInputError
    with pytest.raises(ToolInputError, match="地址未包含在函数中"):
        decompile("prog-1", "0x1000", force=False)

    # force=True returns read-only unassigned_disassembly_fallback
    res = decompile("prog-1", "0x1000", force=True)
    assert res["decompile_status"] == "unassigned_disassembly_fallback"
    assert res["degraded"] is True
    assert res["disassembly_source"] == "disassemble_range"
    assert res["instruction_count"] == 2
    assert len(res["disassembly"]) == 2
    assert res["disassembly"][0]["text"] == "NOP"
    assert "next_step_hint" in res and res["next_step_hint"]


# ---------------------------------------------------------------------------
# Item 5: IPA/archive error messages use facade syntax
# ---------------------------------------------------------------------------


def test_archive_missing_member_error_uses_facade_syntax(tmp_path: Path) -> None:
    zip_path = tmp_path / "sample.ipa"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Payload/App.app/Info.plist", b"plist")
        zf.writestr("Payload/App.app/App", b"\xcf\xfa\xed\xfe" + b"\x00" * 32)
    store = FileStore(tmp_path / "store")
    stored = store.add_export(zip_path.name, lambda s: s.write(zip_path.read_bytes()), kind="upload")
    with pytest.raises(archives.ArchiveError, match=r"files\(action='inspect'\)"):
        archives.extract(store, stored, ["Payload/App.app/Missing"], max_bytes=10_000_000)


# ---------------------------------------------------------------------------
# Item 6: SKILL.md routing line budget & host REPL warning
# ---------------------------------------------------------------------------


def test_routing_skill_md_warns_host_repl_and_within_line_budget() -> None:
    skill_path = Path(__file__).resolve().parents[1] / "docs/skills/ghidra-mcp-routing/SKILL.md"
    content = skill_path.read_text(encoding="utf-8")
    non_empty = [line for line in content.splitlines() if line.strip()]
    assert len(non_empty) <= 45
    assert "ghidra_exec({code: ...})" in content
    assert "never call `ghidra.*` directly" in content
