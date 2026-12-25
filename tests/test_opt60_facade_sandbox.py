"""OPT-60 tests for facade symmetry/aliases/descriptions and code_sandbox limits/batch/UX."""

from __future__ import annotations

import asyncio
from pathlib import Path
import time
from typing import Any

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    SandboxTimeoutError,
    execute_sandbox_script,
)
from ghidra_mcp.dotnet_plugin import DotNetPlugin, DotNetPluginConfig
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.jadx_plugin import JadxPlugin, JadxPluginConfig
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner
from ghidra_mcp.symexec_plugin import SymExecPlugin, SymExecPluginConfig
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.triage_plugin import TriagePlugin, TriagePluginConfig
from ghidra_mcp.unidbg_plugin import UnidbgPlugin, UnidbgPluginConfig

_STUB_DESC = "Stub tool.\n\n输入输出与副作用：只读测试。\n\n何时使用：仅单元测试。"


def _tool(name: str, handler: Any, *, scope: str = "program") -> ToolDefinition:
    return ToolDefinition(
        name=name,
        description=_STUB_DESC,
        handler=handler,
        execution_lane="ghidra",
        scope=scope,
    )


def _build_facade(*tools: ToolDefinition, **kwargs: Any) -> ToolRegistry:
    internal = ToolRegistry(max_default_tools=None)
    for tool in tools:
        internal.register(tool)
    return build_facade_registry(internal, InternalToolRunner(internal), **kwargs)


# ---------------------------------------------------------------------------
# 1. Facade edit parameter symmetry & create_function alias
# ---------------------------------------------------------------------------


def test_facade_edit_parameter_symmetry_and_create_function_alias() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def function_create(program_id: str, address: str, name: str | None = None) -> dict[str, Any]:
        payload = {"program_id": program_id, "address": address, "name": name}
        calls.append(("function_create", payload))
        return payload

    def function_rename(program_id: str, address: str, name: str) -> dict[str, Any]:
        payload = {"program_id": program_id, "address": address, "name": name}
        calls.append(("function_rename", payload))
        return payload

    def variable_update(
        program_id: str,
        function_address: str,
        name: str,
        new_name: str | None = None,
        data_type: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "program_id": program_id,
            "function_address": function_address,
            "name": name,
            "new_name": new_name,
            "data_type": data_type,
        }
        calls.append(("variable_update", payload))
        return payload

    public = _build_facade(
        _tool("function_create", function_create),
        _tool("function_rename", function_rename),
        _tool("variable_update", variable_update),
    )
    edit_fn = public.get("edit").handler
    exec_fn = public.get("ghidra_exec").handler

    # Exact toxic-hint call pattern from historical logs: action='create_function', target=...
    r1 = asyncio.run(edit_fn(program_id="p1", action="create_function", target="0x1000"))
    assert r1 == {"program_id": "p1", "address": "0x1000", "name": None}

    # Top-level address + name
    r2 = asyncio.run(
        edit_fn(program_id="p1", action="function_create", address="0x2000", name="sub_2000")
    )
    assert r2 == {"program_id": "p1", "address": "0x2000", "name": "sub_2000"}

    # Top-level target + name on function_rename
    r3 = asyncio.run(
        edit_fn(program_id="p1", action="function_rename", target="0x3000", name="parse_header")
    )
    assert r3 == {"program_id": "p1", "address": "0x3000", "name": "parse_header"}

    # Conflicting top-level target/address/name vs args keys must raise ToolInputError (F1)
    with pytest.raises(ToolInputError, match="参数冲突"):
        asyncio.run(
            edit_fn(
                program_id="p1",
                action="function_rename",
                address="0x2222",
                name="ignored_top",
                args={"address": "0x4000", "name": "explicit_from_args"},
            )
        )
    r4 = asyncio.run(
        edit_fn(
            program_id="p1",
            action="function_rename",
            args={"address": "0x4000", "name": "explicit_from_args"},
        )
    )
    assert r4 == {"program_id": "p1", "address": "0x4000", "name": "explicit_from_args"}

    # args={"target": ...} also normalizes cleanly to address
    r5 = asyncio.run(
        edit_fn(program_id="p1", action="create_function", args={"target": "0x5000"})
    )
    assert r5 == {"program_id": "p1", "address": "0x5000", "name": None}

    # variable_update maps top-level target -> function_address
    r6 = asyncio.run(
        edit_fn(
            program_id="p1",
            action="variable_update",
            target="0x6000",
            name="local_8",
            args={"new_name": "ctx_ptr"},
        )
    )
    assert r6["function_address"] == "0x6000"
    assert r6["name"] == "local_8"
    assert r6["new_name"] == "ctx_ptr"

    # Sandbox ghidra.edit parity for create_function + target
    sb = asyncio.run(
        exec_fn(code='result = ghidra.edit("p1", "create_function", target="0x7000", name="fn_7000")')
    )
    assert sb["ok"] is True
    assert sb["result"] == {"program_id": "p1", "address": "0x7000", "name": "fn_7000"}


# ---------------------------------------------------------------------------
# 2. High-frequency search/inspect aliases & search(kind="constant") routing
# ---------------------------------------------------------------------------


def test_facade_and_sandbox_high_frequency_aliases() -> None:
    def strings_list(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "strings_list", "contains": contains, "limit": limit, "offset": offset}

    def symbols_list(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "symbols_list", "contains": contains, "limit": limit, "offset": offset}

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        return {"tool": "function_get", "program_id": program_id, "address": address}

    public = _build_facade(
        _tool("strings_list", strings_list),
        _tool("symbols_list", symbols_list),
        _tool("function_get", function_get),
    )
    search_fn = public.get("search").handler
    inspect_fn = public.get("inspect").handler
    exec_fn = public.get("ghidra_exec").handler

    assert asyncio.run(search_fn(program_id="p1", kind="string", query="http"))["tool"] == "strings_list"
    assert asyncio.run(search_fn(program_id="p1", kind="symbol", query="main"))["tool"] == "symbols_list"

    for alias_kind in ("function_at", "function_containing"):
        single = asyncio.run(inspect_fn(program_id="p1", kind=alias_kind, target="0x1004"))
        assert single == {"tool": "function_get", "program_id": "p1", "address": "0x1004"}
        batch = asyncio.run(
            inspect_fn(program_id="p1", kind=alias_kind, target=["0x1004", "0x2008"])
        )
        assert batch["ok_count"] == 2
        assert [r["address"] for r in batch["results"]] == ["0x1004", "0x2008"]

    sb = asyncio.run(
        exec_fn(
            code=(
                "result = [\n"
                "  ghidra.search('p1', 'string', 'http')['tool'],\n"
                "  ghidra.search('p1', 'symbol', 'main')['tool'],\n"
                "  ghidra.inspect('p1', 'function_containing', '0x1004')['address'],\n"
                "  ghidra.inspect('p1', 'function_at', '0x2008')['address'],\n"
                "]"
            )
        )
    )
    assert sb["result"] == ["strings_list", "symbols_list", "0x1004", "0x2008"]


def test_search_constant_prefers_memory_search_constant_and_falls_back_cleanly() -> None:
    # Case A: memory_search_constant is registered on server -> routes directly to it
    def memory_search_constant(
        program_id: str, value: str | int, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {
            "tool": "memory_search_constant",
            "program_id": program_id,
            "value": value,
            "limit": limit,
            "offset": offset,
        }

    def memory_search_immediate_with_lit(
        program_id: str,
        value: str | int,
        limit: int = 50,
        offset: int = 0,
        window: int = 8,
        include_literal_loads: bool = False,
    ) -> dict[str, Any]:
        return {
            "tool": "memory_search_immediate",
            "program_id": program_id,
            "value": value,
            "limit": limit,
            "offset": offset,
            "window": window,
            "include_literal_loads": include_literal_loads,
        }

    pub_both = _build_facade(
        _tool("memory_search_constant", memory_search_constant),
        _tool("memory_search_immediate", memory_search_immediate_with_lit),
    )
    res_const = asyncio.run(
        pub_both.get("search").handler(program_id="p1", kind="constant", query="0x9e3779b9", limit=12)
    )
    assert res_const == {
        "tool": "memory_search_constant",
        "program_id": "p1",
        "value": "0x9e3779b9",
        "limit": 12,
        "offset": 0,
    }
    help_both = asyncio.run(pub_both.get("search").handler(program_id="p1", kind="help"))
    assert help_both["details"]["constant"]["internal"] == "memory_search_constant"

    # Case B: fallback to memory_search_immediate with include_literal_loads=True when supported
    pub_fallback_lit = _build_facade(
        _tool("memory_search_immediate", memory_search_immediate_with_lit),
    )
    res_fb_lit = asyncio.run(
        pub_fallback_lit.get("search").handler(program_id="p1", kind="constant", query="0x67452301")
    )
    assert res_fb_lit["tool"] == "memory_search_immediate"
    assert res_fb_lit["value"] == "0x67452301"
    assert res_fb_lit["include_literal_loads"] is True

    # Sandbox ghidra.search(kind="constant") fallback sets include_literal_loads=True too
    sb_fb = asyncio.run(
        pub_fallback_lit.get("ghidra_exec").handler(
            code="result = ghidra.search('p1', 'constant', '0x67452301')"
        )
    )
    assert sb_fb["result"]["tool"] == "memory_search_immediate"
    assert sb_fb["result"]["include_literal_loads"] is True

    # Case C: fallback to older memory_search_immediate without include_literal_loads param
    def memory_search_immediate_legacy(
        program_id: str, value: str | int, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "memory_search_immediate_legacy", "value": value, "limit": limit}

    pub_fallback_legacy = _build_facade(
        _tool("memory_search_immediate", memory_search_immediate_legacy),
    )
    res_fb_leg = asyncio.run(
        pub_fallback_legacy.get("search").handler(program_id="p1", kind="constant", query="0xdeadbeef")
    )
    assert res_fb_leg == {"tool": "memory_search_immediate_legacy", "value": "0xdeadbeef", "limit": 50}
    help_fb = asyncio.run(pub_fallback_legacy.get("search").handler(program_id="p1", kind="help"))
    assert "constant" in help_fb["supported"]


# ---------------------------------------------------------------------------
# 3. Description drift & strict optional-plugin zero-exposure invariant
# ---------------------------------------------------------------------------


def test_description_drift_and_strict_optional_plugin_zero_exposure(
    transfer: Any, tmp_path: Path
) -> None:
    def _build_all(
        *,
        triage_on: bool = False,
        unidbg_on: bool = False,
        jadx_on: bool = False,
        symexec_on: bool = False,
        dotnet_on: bool = False,
    ) -> ToolRegistry:
        unidbg_dir = tmp_path / "unidbg_s"
        sym_dir = tmp_path / "sym_s"
        unidbg_dir.mkdir(exist_ok=True)
        sym_dir.mkdir(exist_ok=True)
        return build_default_registry(
            workspace=object(),
            analysis_jobs=object(),
            submit_analysis=lambda _jid: None,
            transfer=transfer,
            triage_plugin=TriagePlugin(
                TriagePluginConfig(
                    enabled=triage_on,
                    api_key="k" if triage_on else None,
                    model="m" if triage_on else "m",
                )
            ),
            unidbg_plugin=UnidbgPlugin(
                UnidbgPluginConfig(enabled=unidbg_on, socket_dir=unidbg_dir if unidbg_on else None)
            ),
            jadx_plugin=JadxPlugin(
                JadxPluginConfig(
                    enabled=jadx_on,
                    urls=("http://127.0.0.1:8650",) if jadx_on else (),
                )
            ),
            symexec_plugin=SymExecPlugin(
                SymExecPluginConfig(enabled=symexec_on, socket_dir=sym_dir if symexec_on else None)
            ),
            dotnet_plugin=DotNetPlugin(
                DotNetPluginConfig(
                    enabled=dotnet_on,
                    urls=("http://127.0.0.1:8660",) if dotnet_on else (),
                )
            ),
        )

    # 1) All optional plugins disabled: 0 leaks + inspect 64KB/128KB/extract/call_sites present
    reg_off = _build_all()
    tools_off = {t.name: t.description for t in reg_off.enabled_tools()}
    assert len(tools_off) == 6
    assert sum(len(d.encode("utf-8")) for d in tools_off.values()) <= 8649

    inspect_desc = tools_off["inspect"]
    for token in ("call_sites", "disassemble", "64KB", "128KB", "filter_pattern", "extract"):
        assert token in inspect_desc, f"inspect description missing {token!r}"

    all_off_blob = "\n".join(f"{name}: {desc}" for name, desc in tools_off.items())
    forbidden_when_off = (
        "emulate",
        "unidbg",
        "emu（",
        "emu.",
        "snippet",
        "fold_trace",
        "batch_oracle",
        "sym_analyze",
        "symexec",
        "sym（",
        "sym.",
        "flip_branch",
        "simplify_mba",
        "solve_indirect",
        "jadx",
        "Delamain",
        "dotnet",
        "DotNetMCP",
        "triage",
    )
    for leaked in forbidden_when_off:
        assert leaked not in all_off_blob, f"disabled plugin leaked {leaked!r} in public descriptions"

    # 2) Unidbg enabled (SymExec still disabled): emulate & ghidra_exec mention snippet/fold_trace/batch_oracle, 0 sym leaks
    reg_emu = _build_all(unidbg_on=True)
    tools_emu = {t.name: t.description for t in reg_emu.enabled_tools()}
    assert "emulate" in tools_emu
    for token in ("snippet", "fold_trace", "batch_oracle"):
        assert token in tools_emu["emulate"], f"emulate description missing {token!r}"
        assert token in tools_emu["ghidra_exec"], f"ghidra_exec description missing {token!r}"
    for sym_leak in ("sym_analyze", "sym（", "flip_branch", "simplify_mba"):
        assert sym_leak not in "\n".join(tools_emu.values())

    # 3) SymExec enabled (Unidbg disabled): analyze & ghidra_exec mention flip_branch/simplify_mba/solve_indirect, 0 emu leaks
    reg_sym = _build_all(symexec_on=True)
    tools_sym = {t.name: t.description for t in reg_sym.enabled_tools()}
    assert "analyze" in tools_sym
    for token in ("flip_branch", "simplify_mba", "solve_indirect"):
        assert token in tools_sym["analyze"], f"analyze description missing {token!r}"
        assert token in tools_sym["ghidra_exec"], f"ghidra_exec description missing {token!r}"
    for emu_leak in ("emulate", "unidbg", "emu（", "snippet", "fold_trace", "batch_oracle"):
        assert emu_leak not in "\n".join(tools_sym.values())


# ---------------------------------------------------------------------------
# 4. _disassemble_proxy 64KB / 128KB cap alignment & inspect extract forwarding
# ---------------------------------------------------------------------------


def test_disassemble_proxy_64k_128k_caps_and_inspect_extract() -> None:
    calls: list[dict[str, Any]] = []

    def disassemble_range(
        program_id: str,
        address: str,
        length: int | None = None,
        max_instructions: int | None = None,
        filter_pattern: str | None = None,
        context_lines: int = 2,
        extract: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        rec = {
            "program_id": program_id,
            "address": address,
            "length": length,
            "max_instructions": max_instructions,
            "filter_pattern": filter_pattern,
            "context_lines": context_lines,
            "extract": extract,
        }
        calls.append(rec)
        return {"requested_address": address, "length": length, "instructions": [], **rec}

    public = _build_facade(_tool("disassemble_range", disassemble_range))
    exec_fn = public.get("ghidra_exec").handler
    inspect_fn = public.get("inspect").handler

    # 65536 unfiltered succeeds in ghidra.disassemble (previously failed at 16384)
    ok_64k = asyncio.run(
        exec_fn(code="result = ghidra.disassemble('p1', '0x1000', length=65536)")
    )
    assert ok_64k["ok"] is True
    assert ok_64k["result"]["length"] == 65536

    # 65537 unfiltered is rejected cleanly with 65536 / 131072 guidance
    with pytest.raises(ToolInputError, match="65536"):
        asyncio.run(exec_fn(code="ghidra.disassemble('p1', '0x1000', length=65537)"))

    # 131072 with filter_pattern or extract succeeds
    ok_128k_filter = asyncio.run(
        exec_fn(
            code="result = ghidra.disassemble('p1', '0x1000', length=131072, filter_pattern='bl')"
        )
    )
    assert ok_128k_filter["result"]["length"] == 131072
    assert ok_128k_filter["result"]["filter_pattern"] == "bl"

    ok_128k_extract = asyncio.run(
        exec_fn(
            code="result = ghidra.disassemble('p1', '0x1000', length_bytes=131072, extract={'mnemonics': ['bl', 'blr']})"
        )
    )
    assert ok_128k_extract["result"]["length"] == 131072
    assert ok_128k_extract["result"]["extract"] == {"mnemonics": ["bl", "blr"]}

    with pytest.raises(ToolInputError, match="131072"):
        asyncio.run(
            exec_fn(
                code="ghidra.disassemble('p1', '0x1000', length=131073, extract={'mnemonics': ['bl']})"
            )
        )

    # Top-level inspect(..., kind='disassemble', extract=...) forwards extract & detects conflicts
    insp_res = asyncio.run(
        inspect_fn(
            program_id="p1",
            kind="disassemble",
            target="0x2000",
            length_bytes=131072,
            extract={"mnemonics": ["adrp"]},
        )
    )
    assert insp_res["length"] == 131072
    assert insp_res["extract"] == {"mnemonics": ["adrp"]}

    with pytest.raises(ToolInputError, match="extract"):
        asyncio.run(
            inspect_fn(
                program_id="p1",
                kind="disassemble",
                target="0x2000",
                extract={"mnemonics": ["bl"]},
                args={"extract": {"mnemonics": ["ret"]}},
            )
        )


# ---------------------------------------------------------------------------
# 5. Sandbox 1 MiB bytes decoupling, str safe methods, AST line+hint
# ---------------------------------------------------------------------------


def test_sandbox_1mib_bytes_decoupled_from_str_limit() -> None:
    one_mib_hex = "ab" * 1_048_576

    def memory_read(program_id: str, address: str, length: int = 64, **_: Any) -> dict[str, Any]:
        return {"address": address, "length": length, "hex": one_mib_hex[: length * 2]}

    script = """
raw = bytes(ghidra.memory_read_bytes("p1", "0x1000", 1_048_576))
ba = bytearray(raw)
half_a = ghidra.memory_read_bytes("p1", "0x1000", 524_288)
half_b = ghidra.memory_read_bytes("p1", "0x2000", 524_288)
concat = half_a + half_b
joined = b"".join([half_a, half_b])
result = {
    "raw_len": len(raw),
    "ba_len": len(ba),
    "concat_len": len(concat),
    "joined_len": len(joined),
    "first_byte": raw[0],
}
"""
    out = execute_sandbox_script(script, ghidra_api={"memory_read": memory_read})
    assert out["ok"] is True
    assert out["result"] == {
        "raw_len": 1_048_576,
        "ba_len": 1_048_576,
        "concat_len": 1_048_576,
        "joined_len": 1_048_576,
        "first_byte": 0xAB,
    }

    # Exceeding 1 MiB via bytes + bytes is still bounded cleanly
    with pytest.raises(SandboxError, match="Bytes length"):
        execute_sandbox_script(
            'a = ghidra.memory_read_bytes("p1", "0x1000", 524_288)\n'
            'b = ghidra.memory_read_bytes("p1", "0x2000", 524_289)\n'
            "c = a + b\n",
            ghidra_api={"memory_read": memory_read},
        )


def test_sandbox_str_safe_methods_isprintable_isidentifier_expandtabs() -> None:
    script = """
result = {
    "printable_ok": "Hello, world! 123".isprintable(),
    "printable_ctrl": "Hello\\x00world".isprintable(),
    "ident_ok": "sub_10018ba14".isidentifier(),
    "ident_bad": "0x1000".isidentifier(),
    "tabs_default": "a\\tb".expandtabs(),
    "tabs_4": "a\\tb".expandtabs(4),
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["result"] == {
        "printable_ok": True,
        "printable_ctrl": False,
        "ident_ok": True,
        "ident_bad": False,
        "tabs_default": "a       b",
        "tabs_4": "a   b",
    }

    # expandtabs expansion bomb is rejected before allocation
    with pytest.raises(SandboxError, match="String length"):
        execute_sandbox_script('result = "\\t".expandtabs(10_000_000)', ghidra_api={})


def test_sandbox_attribute_assignment_includes_lineno_and_dict_hint() -> None:
    code = "d = {}\nx = 1\nd.answer = 42\n"
    with pytest.raises(SandboxSecurityError) as exc_info:
        execute_sandbox_script(code, ghidra_api={})
    msg = str(exc_info.value)
    assert "line 3" in msg
    assert "Hint: for dict keys in Python, use d['key'] = val" in msg


# ---------------------------------------------------------------------------
# 6. Sandbox ghidra.xrefs positional address shorthand
# ---------------------------------------------------------------------------


def test_sandbox_ghidra_xrefs_second_positional_address_shorthand() -> None:
    def references_list(
        program_id: str,
        address: str,
        direction: str = "both",
        limit: int = 100,
    ) -> dict[str, Any]:
        return {
            "program_id": program_id,
            "address": address,
            "direction": direction,
            "limit": limit,
        }

    script = """
result = {
    "hex_str": ghidra.xrefs("p1", "0x101234"),
    "int_addr": ghidra.xrefs("p1", 0x101234),
    "space_addr": ghidra.xrefs("p1", "ram:0x101234"),
    "with_limit": ghidra.xrefs("p1", "0x101234", 25),
    "with_dir": ghidra.xrefs("p1", "0x101234", "to"),
}
"""
    out = execute_sandbox_script(script, ghidra_api={"references_list": references_list})
    res = out["result"]
    assert res["hex_str"] == {
        "program_id": "p1",
        "address": "0x101234",
        "direction": "both",
        "limit": 100,
    }
    assert res["int_addr"]["address"] == "0x101234"
    assert res["space_addr"]["address"] == "ram:0x101234"
    assert res["with_limit"] == {
        "program_id": "p1",
        "address": "0x101234",
        "direction": "both",
        "limit": 25,
    }
    assert res["with_dir"] == {
        "program_id": "p1",
        "address": "0x101234",
        "direction": "to",
        "limit": 100,
    }

    with pytest.raises(SandboxError, match="Unknown ghidra.xrefs kind"):
        execute_sandbox_script(
            'ghidra.xrefs("p1", "not_a_kind")',
            ghidra_api={"references_list": references_list},
        )


# ---------------------------------------------------------------------------
# 7. ghidra.memory_read_bytes kwargs/fixups & ghidra.memory_read_batch
# ---------------------------------------------------------------------------


def test_sandbox_memory_read_bytes_kwargs_and_memory_read_batch() -> None:
    recorded: list[dict[str, Any]] = []

    def memory_read(
        program_id: str,
        address: str,
        length: int = 64,
        file_fallback: bool = False,
        resolve_fixups: bool = False,
    ) -> dict[str, Any]:
        recorded.append(
            {
                "program_id": program_id,
                "address": address,
                "length": length,
                "file_fallback": file_fallback,
                "resolve_fixups": resolve_fixups,
            }
        )
        if address == "0xbad":
            raise RuntimeError("unmapped")
        raw = bytes([(int(address, 16) + i) & 0xFF for i in range(length)])
        payload: dict[str, Any] = {"address": address, "length": length, "hex": raw.hex()}
        if resolve_fixups and length >= 8:
            payload["resolved_fixups"] = [
                {"slot": address, "offset": 0, "kind": "rebase", "target": "0x100004321"}
            ]
        return payload

    script = """
import struct

default_bytes = ghidra.memory_read_bytes("p1", "0x1000", 8)
fixed_bytes = ghidra.memory_read_bytes("p1", "0x1000", 8, resolve_fixups=True, file_fallback=False)
fixed_ptr = struct.unpack("<Q", fixed_bytes)[0]

batch = ghidra.memory_read_batch(
    "p1",
    [(0x2000, 8), ("0x2008", 8), {"address": "0x2010", "length": 4}],
    resolve_fixups=True,
    file_fallback=True,
)
batch_tolerant = ghidra.memory_read_batch(
    "p1",
    [("0x2000", 4), ("0xbad", 4)],
    ignore_errors=True,
)
result = {
    "default_len": len(default_bytes),
    "fixed_ptr": hex(fixed_ptr),
    "batch_lens": [len(x) for x in batch],
    "batch_first_ptr": hex(struct.unpack("<Q", batch[0])[0]),
    "tolerant": [x is not None for x in batch_tolerant],
    "in_dir": "memory_read_batch" in dir(ghidra),
    "help_doc": "memory_read_batch" in help("ghidra.memory_read_batch"),
}
"""
    out = execute_sandbox_script(script, ghidra_api={"memory_read": memory_read})
    assert out["ok"] is True
    assert out["result"] == {
        "default_len": 8,
        "fixed_ptr": "0x100004321",
        "batch_lens": [8, 8, 4],
        "batch_first_ptr": "0x100004321",
        "tolerant": [True, False],
        "in_dir": True,
        "help_doc": True,
    }
    # Default call forwarded resolve_fixups=False, file_fallback=True
    assert recorded[0]["resolve_fixups"] is False
    assert recorded[0]["file_fallback"] is True
    # Explicit call forwarded resolve_fixups=True, file_fallback=False
    assert recorded[1]["resolve_fixups"] is True
    assert recorded[1]["file_fallback"] is False

    # Item cap (>2000 items) and total-byte cap (>4 MiB) are enforced
    with pytest.raises(SandboxError, match="item count exceeds"):
        execute_sandbox_script(
            'ghidra.memory_read_batch("p1", [(0x1000, 4)] * 2001)',
            ghidra_api={"memory_read": memory_read},
        )
    with pytest.raises(SandboxError, match="total requested bytes"):
        execute_sandbox_script(
            'ghidra.memory_read_batch("p1", [(0x1000, 1_048_576)] * 5)',
            ghidra_api={"memory_read": memory_read},
        )


# ---------------------------------------------------------------------------
# 8. Sandbox timeout hint: single slow sub-tool (steps <= 20) vs large loop
# ---------------------------------------------------------------------------


def test_sandbox_timeout_hint_names_last_sub_tool_when_few_steps() -> None:
    def objc_classes(program_id: str) -> list[Any]:
        time.sleep(0.08)
        return []

    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            'result = ghidra.objc_classes("p1")',
            ghidra_api={"objc_classes": objc_classes},
            limits=SandboxLimits(timeout_seconds=0.03),
        )
    msg = str(exc_info.value)
    assert "steps" in msg
    assert "ghidra.objc_classes" in msg
    assert "search(kind='memory')" not in msg
    assert "large single-script loops" not in msg
