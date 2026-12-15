import hashlib
import json
import os
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult

from ghidra_mcp.facade import MAX_PUBLIC_CORE_TOOLS


def _payload(result: CallToolResult) -> Any:
    assert not result.isError, result.content
    if result.structuredContent is not None:
        if set(result.structuredContent) == {"result"}:
            return result.structuredContent["result"]
        return result.structuredContent
    assert result.content and result.content[0].type == "text"
    return json.loads(result.content[0].text)


async def _wait_analysis(session: ClientSession, job_id: str) -> dict[str, Any]:
    deadline = anyio.current_time() + 360
    while anyio.current_time() < deadline:
        status = _payload(
            await session.call_tool(
                "workspace",
                {"action": "analysis_status", "args": {"analysis_job_id": job_id}},
            )
        )
        if status["status"] in {"completed", "failed", "cancelled", "interrupted"}:
            return status
        await anyio.sleep(0.1)
    pytest.fail(f"异步分析未在期限内结束：{job_id}")


@pytest.mark.integration
def test_container_mcp_analyzes_and_persists_real_elf() -> None:
    url = os.environ.get("GHIDRA_MCP_CONTAINER_URL")
    token = os.environ.get("GHIDRA_MCP_CONTAINER_TOKEN")
    if not url or not token:
        pytest.skip("GHIDRA_MCP_CONTAINER_URL/TOKEN 未配置")

    expected_name = os.environ.get("GHIDRA_MCP_CONTAINER_EXPECT_NAME", "fixture_symbolic")
    rename_to = os.environ.get("GHIDRA_MCP_CONTAINER_RENAME_TO")
    binary_path = os.environ.get("GHIDRA_MCP_CONTAINER_FIXTURE", "/data/input/libsymbolic.so")

    async def exercise() -> None:
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {token}"}, timeout=120
        ) as client:
            async with streamable_http_client(url, http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    tool_names = {tool.name for tool in listed.tools}
                    expected_core = {
                        "workspace",
                        "decompile",
                        "inspect",
                        "search",
                        "edit",
                        "ghidra_exec",
                    }
                    assert len(listed.tools) == len(tool_names)
                    assert len(expected_core) == MAX_PUBLIC_CORE_TOOLS
                    assert expected_core <= tool_names, tool_names
                    assert tool_names - expected_core <= {"feedback"}, tool_names

                    opened = _payload(
                        await session.call_tool(
                            "workspace",
                            {
                                "action": "open",
                                "args": {"binary_path": binary_path, "analyze": True},
                            },
                        )
                    )
                    program_id = opened["program_id"]
                    assert (await _wait_analysis(session, opened["analysis_job_id"]))[
                        "status"
                    ] == "completed"
                    functions_resp = _payload(
                        await session.call_tool(
                            "search",
                            {
                                "program_id": program_id,
                                "kind": "functions",
                                "offset": 0,
                                "limit": 1000,
                            },
                        )
                    )
                    functions = (
                        functions_resp.get("functions", functions_resp.get("items", []))
                        if isinstance(functions_resp, dict)
                        else functions_resp
                    )
                    target = next(item for item in functions if item["name"] == expected_name)
                    entry = target["entry_point"]
                    decompiled = _payload(
                        await session.call_tool(
                            "decompile",
                            {"program_id": program_id, "address": entry, "timeout_seconds": 60},
                        )
                    )
                    assert expected_name in decompiled["c"]

                    if rename_to:
                        _payload(
                            await session.call_tool(
                                "edit",
                                {
                                    "program_id": program_id,
                                    "action": "function_rename",
                                    "address": entry,
                                    "args": {"name": rename_to},
                                },
                            )
                        )
                        _payload(
                            await session.call_tool(
                                "edit",
                                {
                                    "program_id": program_id,
                                    "action": "comment_set",
                                    "address": entry,
                                    "args": {
                                        "kind": "eol",
                                        "text": "container persistence verified",
                                    },
                                },
                            )
                        )
                    _payload(
                        await session.call_tool(
                            "workspace", {"action": "close", "program_id": program_id}
                        )
                    )

                    reopened = _payload(
                        await session.call_tool(
                            "workspace",
                            {
                                "action": "open",
                                "args": {"binary_path": binary_path, "analyze": False},
                            },
                        )
                    )
                    persisted = _payload(
                        await session.call_tool(
                            "inspect",
                            {
                                "program_id": reopened["program_id"],
                                "kind": "function",
                                "target": entry,
                            },
                        )
                    )
                    assert persisted["function"]["name"] == (rename_to or expected_name)
                    _payload(
                        await session.call_tool(
                            "workspace",
                            {"action": "close", "program_id": reopened["program_id"]},
                        )
                    )

    anyio.run(exercise)


@pytest.mark.integration
def test_container_transfers_files_over_ticketed_http_and_analyzes_upload() -> None:
    url = os.environ.get("GHIDRA_MCP_CONTAINER_URL")
    token = os.environ.get("GHIDRA_MCP_CONTAINER_TOKEN")
    if not url or not token:
        pytest.skip("GHIDRA_MCP_CONTAINER_URL/TOKEN 未配置")
    local = Path(
        os.environ.get(
            "GHIDRA_MCP_CONTAINER_UPLOAD_FIXTURE", "tests/fixtures/generated/libsymbolic.so"
        )
    )
    if not local.is_file():
        pytest.skip(f"上传夹具不存在：{local}")
    content = local.read_bytes()
    digest = hashlib.sha256(content).hexdigest()

    async def exercise() -> None:
        async with (
            httpx.AsyncClient(timeout=120) as raw,
            httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=120) as client,
            streamable_http_client(url, http_client=client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            ticket = _payload(
                await session.call_tool(
                    "workspace",
                    {
                        "action": "upload_create",
                        "args": {
                            "filename": local.name,
                            "size_bytes": len(content),
                            "sha256": digest,
                        },
                    },
                )
            )
            rejected = await raw.put(
                ticket["url"], content=content, headers={"Authorization": f"Bearer {token}"}
            )
            assert rejected.status_code == 401
            uploaded = await raw.put(ticket["url"], content=content, headers=ticket["headers"])
            assert uploaded.status_code == 201, uploaded.text
            assert uploaded.json()["sha256"] == digest
            repeat = await raw.put(ticket["url"], content=content, headers=ticket["headers"])
            assert repeat.status_code == 409

            file_id = ticket["file_id"]
            opened = _payload(
                await session.call_tool(
                    "workspace",
                    {"action": "open", "args": {"file_id": file_id, "analyze": True}},
                )
            )
            if opened["analysis_job_id"] is None:
                # The project is keyed by content: bytes analyzed before (the release job's
                # input-root test opens the same fixture first) are reused, not re-analyzed.
                assert opened["status"] == "already_analyzed", opened
            else:
                assert (await _wait_analysis(session, opened["analysis_job_id"]))[
                    "status"
                ] == "completed"
            functions_resp = _payload(
                await session.call_tool(
                    "search",
                    {
                        "program_id": opened["program_id"],
                        "kind": "functions",
                        "offset": 0,
                        "limit": 1000,
                    },
                )
            )
            functions = (
                functions_resp.get("functions", functions_resp.get("items", []))
                if isinstance(functions_resp, dict)
                else functions_resp
            )
            assert any(item["name"] == "fixture_symbolic" for item in functions)
            _payload(
                await session.call_tool(
                    "workspace", {"action": "close", "program_id": opened["program_id"]}
                )
            )

            download = _payload(
                await session.call_tool(
                    "workspace", {"action": "download_create", "file_id": file_id}
                )
            )
            fetched = await raw.get(download["url"], headers=download["headers"])
            assert fetched.status_code == 200
            assert hashlib.sha256(fetched.content).hexdigest() == digest
            assert (await raw.get(download["url"])).status_code == 401

    anyio.run(exercise)
