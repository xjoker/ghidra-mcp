"""Tests for opt53 sandbox, facade batching/search/exposure, streak nudge, audit session, and cookbook prompt."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.audit_log import audit_call_context, current_audit_context
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    execute_sandbox_script,
)
from ghidra_mcp.facade import InternalToolRunner, build_facade_registry
from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.prompts import register_prompts
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import GhidraToolExecutor, create_mcp_app
from ghidra_mcp.tools.navigation import ToolInputError


def _call(fn: Any, **kwargs: Any) -> Any:
    return asyncio.run(fn(**kwargs))


# ---------------------------------------------------------------------------
# 1. code_sandbox.py tests
# ---------------------------------------------------------------------------


def _make_sandbox_apis() -> tuple[dict[str, Any], dict[str, str], list[tuple[str, dict[str, Any]]]]:
    recorded: list[tuple[str, dict[str, Any]]] = []

    def memory_read(program_id: str, address: str, length: int = 64) -> dict[str, Any]:
        recorded.append(("memory_read", {"program_id": program_id, "address": address, "length": length}))
        return {"hex": "deadbeef" * max(1, length // 4)}

    def decompile_function(program_id: str, address: str, max_chars: int = 24000) -> dict[str, Any]:
        recorded.append(("decompile_function", {"program_id": program_id, "address": address, "max_chars": max_chars}))
        if address == "0xbad":
            raise RuntimeError("decompile failed at 0xbad")
        return {"address": address, "code": f"void fn_{address}() {{}}"}

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        recorded.append(("function_get", {"program_id": program_id, "address": address}))
        return {"name": f"fn_{address}", "entry_point": address}

    def symbols_list(program_id: str, contains: str | None = None, limit: int = 50) -> dict[str, Any]:
        recorded.append(("symbols_list", {"program_id": program_id, "contains": contains, "limit": limit}))
        return {"items": [{"name": "sym_a"}]}

    def references_list(program_id: str, address: str, direction: str = "both", limit: int = 50) -> dict[str, Any]:
        recorded.append(("references_list", {"program_id": program_id, "address": address, "direction": direction, "limit": limit}))
        return {"items": []}

    def comment_set(program_id: str, address: str, text: str, kind: str = "plate") -> dict[str, Any]:
        recorded.append(("comment_set", {"program_id": program_id, "address": address, "text": text, "kind": kind}))
        return {"ok": True}

    def strings_list(program_id: str, contains: str | None = None, limit: int = 50) -> dict[str, Any]:
        recorded.append(("strings_list", {"program_id": program_id, "contains": contains, "limit": limit}))
        return {"items": []}

    apis = {
        "memory_read": memory_read,
        "decompile_function": decompile_function,
        "function_get": function_get,
        "symbols_list": symbols_list,
        "references_list": references_list,
        "comment_set": comment_set,
        "strings_list": strings_list,
    }
    docs = {
        "decompile_function": "ghidra.decompile_function(program_id: str, address: str, max_chars: int = 24000) — decompile",
        "memory_read": "ghidra.memory_read(program_id: str, address: str, length: int = 64) — read memory",
    }
    return apis, docs, recorded


def test_sandbox_help_and_dir_expose_aliases_parallel_and_cookbook() -> None:
    apis, docs, _ = _make_sandbox_apis()
    out = execute_sandbox_script(
        "result = {'help': help(), 'ghidra_help': help(ghidra), 'ghidra_dir': dir(ghidra), 'p_help': help('parallel')}",
        ghidra_api=apis,
        api_docs=docs,
    )
    res = out["result"]
    assert "parallel" in res["help"]
    assert "ghidra.memory_read_bytes" in res["help"]
    assert any(line.startswith("# Cookbook 1:") for line in res["help"])
    assert any(line.startswith("# Cookbook 2:") for line in res["help"])
    assert any(line.startswith("# Cookbook 3:") for line in res["help"])
    # Strict conditional exposure: no triage/emu/jadx/sym in cookbook when disabled
    assert not any("triage." in line or "emu." in line or "jadx." in line or "sym." in line for line in res["help"])
    for alias in (
        "memory_read_bytes",
        "read_memory",
        "xrefs",
        "inspect",
        "edit",
        "function_at",
        "function_containing",
        "symbols_get",
    ):
        assert alias in res["ghidra_dir"]
        assert f"ghidra.{alias}" in res["ghidra_help"]
    assert "parallel(fn, items" in res["p_help"]


def test_sandbox_facade_isomorphic_aliases() -> None:
    apis, docs, recorded = _make_sandbox_apis()
    script = """
r1 = ghidra.xrefs("p1", "to", target="0x1000", limit=10)
r2 = ghidra.inspect("p1", "function", target="0x1000")
r3 = ghidra.edit("p1", "comment_set", args={"address": "0x1000", "comment": "hello"})
r4 = ghidra.read_memory("p1", "0x1000", 8)
r5 = ghidra.function_at("p1", "0x2000")
r6 = ghidra.function_containing("p1", "0x3000")
r7 = ghidra.symbols_get("p1", contains="foo", limit=5)
result = {"r2": r2["name"], "r3": r3["ok"], "r5": r5["name"], "r6": r6["name"], "r7": len(r7["items"])}
"""
    out = execute_sandbox_script(script, ghidra_api=apis, api_docs=docs)
    assert out["result"] == {"r2": "fn_0x1000", "r3": True, "r5": "fn_0x2000", "r6": "fn_0x3000", "r7": 1}
    assert ("references_list", {"program_id": "p1", "address": "0x1000", "direction": "to", "limit": 10}) in recorded
    assert ("comment_set", {"program_id": "p1", "address": "0x1000", "text": "hello", "kind": "plate"}) in recorded


def test_sandbox_translate_kwargs_args_unpack_facade_strip_and_typeerror_hint() -> None:
    apis, docs, recorded = _make_sandbox_apis()
    # args={...} unpacked + focus/triage stripped
    out = execute_sandbox_script(
        'result = ghidra.decompile_function("p1", args={"address": "0x401000"}, focus="crypto", triage=True)',
        ghidra_api=apis,
        api_docs=docs,
    )
    assert out["result"]["address"] == "0x401000"
    assert recorded[-1] == (
        "decompile_function",
        {"program_id": "p1", "address": "0x401000", "max_chars": 24000},
    )

    # TypeError includes signature + Hint: first argument is program_id when 0x... passed first
    with pytest.raises(TypeError) as exc_info:
        execute_sandbox_script(
            'ghidra.decompile_function("0x401000")',
            ghidra_api=apis,
            api_docs=docs,
        )
    msg = str(exc_info.value)
    assert "Signature:" in msg
    assert "decompile_function(program_id" in msg
    assert "Hint: first argument is program_id" in msg


def test_sandbox_unknown_api_suggests_close_matches() -> None:
    apis, docs, _ = _make_sandbox_apis()
    with pytest.raises(SandboxError) as exc_info:
        execute_sandbox_script("ghidra.decompile_functon('p1', '0x1')", ghidra_api=apis, api_docs=docs)
    msg = str(exc_info.value)
    assert "Did you mean:" in msg
    assert "ghidra.decompile_function" in msg


@pytest.mark.parametrize(
    "code",
    [
        "import concurrent.futures",
        "from concurrent.futures import ThreadPoolExecutor",
        "import threading",
        "import multiprocessing",
        "import asyncio",
        '__import__("concurrent.futures")',
        '__import__("threading")',
    ],
)
def test_sandbox_blocked_concurrency_imports_suggest_parallel(code: str) -> None:
    apis, _, _ = _make_sandbox_apis()
    with pytest.raises(SandboxSecurityError) as exc_info:
        execute_sandbox_script(code, ghidra_api=apis)
    assert "Use built-in parallel(lambda x: ..., items, max_workers=8, ignore_errors=True)" in str(
        exc_info.value
    )


def test_sandbox_safe_builtins_iter_next_reversed_map_filter() -> None:
    apis, _, _ = _make_sandbox_apis()
    script = """
it = iter([10, 20, 30])
a = next(it)
b = next(it)
c = next(it)
d = next(it, -1)
rev = list(reversed([1, 2, 3]))
mapped = list(map(lambda x: x * 2, [1, 2, 3]))
filtered = list(filter(lambda x: x % 2 == 0, [1, 2, 3, 4]))
result = {"nexts": [a, b, c, d], "rev": rev, "mapped": mapped, "filtered": filtered}
"""
    out = execute_sandbox_script(script, ghidra_api=apis)
    assert out["result"] == {
        "nexts": [10, 20, 30, -1],
        "rev": [3, 2, 1],
        "mapped": [2, 4, 6],
        "filtered": [2, 4],
    }


def test_sandbox_step_counting_statement_level_and_infinite_loop_guard() -> None:
    apis, _, _ = _make_sandbox_apis()
    # Heavy expression-dense post-processing loop over 5000 items should stay well below 25_000 steps
    script = """
data = [{"a": i, "b": i * 2, "c": i + 3} for i in range(5000)]
total = 0
for row in data:
    total += (row["a"] + row["b"] + row["c"]) * 2 - row["a"]
result = total
"""
    out = execute_sandbox_script(
        script,
        ghidra_api=apis,
        limits=SandboxLimits(max_steps=25_000, timeout_seconds=5.0),
    )
    assert out["ok"] is True
    assert out["steps"] < 25_000

    # Infinite loop is still caught deterministically
    with pytest.raises(SandboxError, match="max_steps"):
        execute_sandbox_script(
            "while True:\n    pass",
            ghidra_api=apis,
            limits=SandboxLimits(max_steps=500, timeout_seconds=5.0),
        )


def test_sandbox_sub_errors_attached_when_caught_in_try_except() -> None:
    apis, docs, _ = _make_sandbox_apis()
    script = """
ok = []
for i in range(5):
    try:
        ok.append(ghidra.decompile_function("p1", "0xbad"))
    except Exception:
        pass
result = ok
"""
    out = execute_sandbox_script(script, ghidra_api=apis, api_docs=docs)
    assert out["ok"] is True
    assert out["result"] == []
    assert out["sub_errors"]["count"] == 5
    assert len(out["sub_errors"]["samples"]) == 3
    assert out["sub_errors"]["samples"][0]["tool"] == "ghidra.decompile_function"


# ---------------------------------------------------------------------------
# 2. facade.py tests
# ---------------------------------------------------------------------------


def _build_facade_for_opt53(*, triage_plugin: Any = None) -> tuple[dict[str, Any], dict[str, str], list[tuple[str, dict[str, Any]]]]:
    internal = ToolRegistry()
    calls: list[tuple[str, dict[str, Any]]] = []

    def _reg(name: str, fn: Any) -> None:
        internal.register(
            ToolDefinition(
                name=name,
                description=f"{name}。\n\n输入输出与副作用：只读测试。\n\n何时使用：测试。",
                handler=fn,
                execution_lane="ghidra",
                scope="program",
            )
        )

    def decompile_function(program_id: str, address: str, max_chars: int = 24000, force: bool = False) -> dict[str, Any]:
        calls.append(("decompile_function", {"program_id": program_id, "address": address}))
        if address == "0xbad":
            raise ToolInputError("地址未包含在函数中")
        return {"address": address, "code": f"int f_{address}() {{ return 0; }}"}

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        calls.append(("function_get", {"program_id": program_id, "address": address}))
        if address == "0xbad":
            raise ToolInputError("函数不存在")
        return {"name": f"fn_{address}", "entry_point": address}

    def memory_read(program_id: str, address: str, length: int = 64) -> dict[str, Any]:
        calls.append(("memory_read", {"program_id": program_id, "address": address, "length": length}))
        return {"address": address, "hex": "aa" * length}

    def instructions_list(program_id: str, address: str, limit: int = 50) -> dict[str, Any]:
        calls.append(("instructions_list", {"program_id": program_id, "address": address, "limit": limit}))
        return {"instructions": [{"address": address}]}

    def data_get(program_id: str, address: str) -> dict[str, Any]:
        calls.append(("data_get", {"program_id": program_id, "address": address}))
        return {"address": address, "type": "uint32"}

    def disassemble_range(program_id: str, address: str, length: int = 64, max_instructions: int = 64) -> dict[str, Any]:
        calls.append(("disassemble_range", {"program_id": program_id, "address": address, "length": length, "max_instructions": max_instructions}))
        if not 1 <= length <= 512:
            raise ToolInputError("length 必须在 1 到 512 之间")
        if not 1 <= max_instructions <= 256:
            raise ToolInputError("max_instructions 必须在 1 到 256 之间")
        base = int(address, 16)
        count = min(max_instructions, length // 4)
        ins = [{"address": hex(base + i * 4), "length": 4, "mnemonic": "nop"} for i in range(count)]
        return {
            "requested_address": address,
            "length": length,
            "bytes_disassembled": count * 4,
            "count": count,
            "truncated": False,
            "stopped_reason": None,
            "instructions": ins,
        }

    def memory_search(
        program_id: str,
        hex_pattern: str,
        max_results: int = 100,
        start_address: str | None = None,
    ) -> dict[str, Any]:
        calls.append(
            (
                "memory_search",
                {
                    "program_id": program_id,
                    "hex_pattern": hex_pattern,
                    "max_results": max_results,
                    "start_address": start_address,
                },
            )
        )
        matches = [hex(0x1000 + i * 0x10) for i in range(min(max_results, 20))]
        return {
            "matches": matches,
            "bytes_scanned": 4096,
            "truncated": max_results < 20,
            "next_address": hex(0x1000 + len(matches) * 0x10),
        }

    def strings_list(program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        calls.append(("strings_list", {"program_id": program_id, "contains": contains, "limit": limit, "offset": offset}))
        return {"items": []}

    for name, fn in (
        ("decompile_function", decompile_function),
        ("function_get", function_get),
        ("memory_read", memory_read),
        ("instructions_list", instructions_list),
        ("data_get", data_get),
        ("disassemble_range", disassemble_range),
        ("memory_search", memory_search),
        ("strings_list", strings_list),
    ):
        _reg(name, fn)

    runner = InternalToolRunner(internal)
    public = build_facade_registry(internal, runner, triage_plugin=triage_plugin)
    handlers = {t.name: t.handler for t in public.enabled_tools()}
    descriptions = {t.name: t.description for t in public.enabled_tools()}
    return handlers, descriptions, calls


def test_facade_ghidra_exec_conditional_exposure_and_schema_budget() -> None:
    _, descs_off, _ = _build_facade_for_opt53(triage_plugin=None)
    assert "triage" not in descs_off["ghidra_exec"]
    assert "triage.filter" not in descs_off["ghidra_exec"]
    total_bytes = sum(len(d.encode("utf-8")) for d in descs_off.values())
    assert total_bytes <= 8649

    fake_triage = SimpleNamespace(enabled=True, is_configured=lambda: True)
    _, descs_on, _ = _build_facade_for_opt53(triage_plugin=fake_triage)
    assert "triage.filter" in descs_on["ghidra_exec"]


def test_facade_disassemble_proxy_adaptive_and_large_length() -> None:
    handlers, _, calls = _build_facade_for_opt53()
    res = _call(
        handlers["ghidra_exec"],
        code='result = ghidra.disassemble("p1", "0x1000", length=1024)',
    )
    assert res["ok"] is True
    assert res["result"]["bytes_disassembled"] == 1024
    assert res["result"]["count"] == 256
    # Chunked into two 512-byte calls
    dr_calls = [c for c in calls if c[0] == "disassemble_range"]
    assert len(dr_calls) == 2

    # inspect(kind="disassemble") works directly
    insp = _call(handlers["inspect"], program_id="p1", kind="disassemble", target="0x1000")
    assert insp["count"] == 16


def test_facade_decompile_batch_isolation_and_cap() -> None:
    handlers, _, _ = _build_facade_for_opt53()
    res = _call(
        handlers["decompile"],
        program_id="p1",
        address=["0x1000", "0xbad", "0x2000"],
    )
    assert res["count"] == 3
    assert res["ok_count"] == 2
    assert res["error_count"] == 1
    assert res["results"][0]["ok"] is True
    assert res["results"][1]["ok"] is False
    assert "地址未包含在函数中" in res["results"][1]["error"]
    assert res["results"][2]["ok"] is True

    # target alias works
    res_alias = _call(handlers["decompile"], program_id="p1", target="0x1000")
    assert res_alias["address"] == "0x1000"

    # Cap at 16
    with pytest.raises(ToolInputError):
        _call(handlers["decompile"], program_id="p1", address=[hex(0x1000 + i) for i in range(17)])


def test_facade_inspect_batch_isolation_and_cap() -> None:
    handlers, _, _ = _build_facade_for_opt53()
    res = _call(
        handlers["inspect"],
        program_id="p1",
        kind="function",
        target=["0x1000", "0xbad", "0x2000"],
    )
    assert res["count"] == 3
    assert res["ok_count"] == 2
    assert res["error_count"] == 1
    assert res["results"][1]["ok"] is False

    # Cap at 32
    with pytest.raises(ToolInputError):
        _call(
            handlers["inspect"],
            program_id="p1",
            kind="memory",
            target=[hex(0x1000 + i) for i in range(33)],
        )


def test_facade_search_bytes_aliases_and_memory_offset() -> None:
    handlers, _, calls = _build_facade_for_opt53()
    # kind="bytes", args.pattern -> hex_pattern, args.limit -> max_results
    res = _call(
        handlers["search"],
        program_id="p1",
        kind="bytes",
        args={"pattern": "deadbeef", "limit": 5},
    )
    assert calls[-1][0] == "memory_search"
    assert calls[-1][1]["hex_pattern"] == "deadbeef"
    assert calls[-1][1]["max_results"] == 5

    # args.query -> query_param
    _call(handlers["search"], program_id="p1", kind="strings", args={"query": "token"})
    assert calls[-1][0] == "strings_list"
    assert calls[-1][1]["contains"] == "token"

    # memory offset slicing + next_start_address
    paged = _call(
        handlers["search"],
        program_id="p1",
        kind="memory",
        query="deadbeef",
        limit=5,
        offset=3,
    )
    assert calls[-1][1]["max_results"] == 8
    assert len(paged["matches"]) == 5
    assert paged["matches"][0] == hex(0x1030)
    assert paged["next_start_address"] is not None

    # offset + limit > 1000 raises ToolInputError pointing to start_address
    with pytest.raises(ToolInputError, match="start_address"):
        _call(
            handlers["search"],
            program_id="p1",
            kind="memory",
            query="deadbeef",
            limit=500,
            offset=600,
        )


# ---------------------------------------------------------------------------
# 3. server.py streak nudge + audit_log.py FastMCP session fallback
# ---------------------------------------------------------------------------


def test_server_streak_nudge_and_reset(tmp_path: Any) -> None:
    handlers, _, _ = _build_facade_for_opt53()
    reg = ToolRegistry()
    for name in ("decompile", "inspect", "search"):
        reg.register(
            ToolDefinition(
                name=name,
                description=f"{name}。\n\n输入输出与副作用：只读测试。\n\n何时使用：测试。",
                handler=handlers[name],
                execution_lane="ghidra",
                scope="workspace",
            )
        )
    executor = GhidraToolExecutor(max_workers=2)
    transfer = FileTransfer(
        store=FileStore(tmp_path / "files"),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024,
    )
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        tool_executor=executor,
        transfer=transfer,
        triage_enabled=False,
    )

    async def _run() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for idx in range(5):
            _, structured = await app.call_tool(
                "decompile", {"program_id": "p1", "address": hex(0x1000 + idx)}
            )
            out.append(structured)
        # Batch resets streak
        await app.call_tool("decompile", {"program_id": "p1", "address": ["0x1000", "0x2000"]})
        # 4 more single-shots should trigger again on the 4th
        for idx in range(4):
            _, structured = await app.call_tool(
                "decompile", {"program_id": "p1", "address": hex(0x3000 + idx)}
            )
            out.append(structured)
        return out

    try:
        results = asyncio.run(_run())
    finally:
        executor.close()

    # Calls 1-3: no _hint; Call 4: _hint injected (and no triage mention); Call 5: rate-limited (no _hint)
    assert "_hint" not in results[0]
    assert "_hint" not in results[2]
    assert "_hint" in results[3]
    assert "triage" not in results[3]["_hint"]
    assert "_hint" not in results[4]
    # After batch reset, 4th call triggers again
    assert "_hint" not in results[7]
    assert "_hint" in results[8]


def test_audit_log_reads_mcp_session_id_from_fastmcp_request_ctx() -> None:
    from mcp.server.lowlevel.server import request_ctx

    fake_req = SimpleNamespace(headers={"mcp-session-id": "sess-fastmcp-42"})
    fake_rc = SimpleNamespace(request=fake_req)
    token = request_ctx.set(fake_rc)  # type: ignore[arg-type]
    try:
        ctx = current_audit_context()
        assert ctx["mcp_session_id"] == "sess-fastmcp-42"
        with audit_call_context(tool="decompile"):
            assert current_audit_context()["mcp_session_id"] == "sess-fastmcp-42"
    finally:
        request_ctx.reset(token)


# ---------------------------------------------------------------------------
# 4. prompts.py code_mode_cookbook
# ---------------------------------------------------------------------------


def test_prompts_code_mode_cookbook_concise_and_plugin_gated() -> None:
    from mcp.server.fastmcp import FastMCP

    app_off = FastMCP("test-off")
    register_prompts(
        app_off,
        triage_enabled=False,
        unidbg_enabled=False,
        jadx_enabled=False,
        symexec_enabled=False,
    )
    prompt_off = asyncio.run(app_off.get_prompt("code_mode_cookbook", {"program_id": "p1"}))
    text_off = prompt_off.messages[0].content.text
    assert len(text_off.splitlines()) <= 40
    assert "parallel(" in text_off
    assert "`triage`" not in text_off
    assert "`emu`" not in text_off
    assert "`jadx`" not in text_off
    assert "`sym`" not in text_off

    app_on = FastMCP("test-on")
    register_prompts(
        app_on,
        triage_enabled=True,
        unidbg_enabled=True,
        jadx_enabled=True,
        symexec_enabled=True,
    )
    prompt_on = asyncio.run(app_on.get_prompt("code_mode_cookbook", {"program_id": "p1"}))
    text_on = prompt_on.messages[0].content.text
    assert len(text_on.splitlines()) <= 40
    assert "`triage`" in text_on
    assert "`emu`" in text_on
    assert "`jadx`" in text_on
    assert "`sym`" in text_on
