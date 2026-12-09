import asyncio


def test_default_catalog_has_one_registration_path_and_no_placeholders(transfer) -> None:
    from ghidra_mcp.catalog import build_default_registry
    from ghidra_mcp.server import create_mcp_app

    registry = build_default_registry(
        workspace=object(),
        analysis_jobs=object(),
        submit_analysis=lambda _job_id: None,
        transfer=transfer,
    )
    definitions = registry.enabled_tools()

    assert [tool.name for tool in definitions] == [
        "files",
        "program",
        "search",
        "xrefs",
        "decompile",
        "inspect",
        "edit",
        "security_scan",
        "ghidra_exec",
    ]
    assert all(callable(tool.handler) for tool in definitions)
    assert all("输入输出与副作用：" in tool.description for tool in definitions)
    assert all("何时使用：" in tool.description for tool in definitions)
    assert {
        tool.name: tool.execution_lane for tool in definitions if tool.execution_lane == "control"
    } == {
        "files": "control",
    }
    internal_definitions = registry.internal_registry.all_tools()
    assert len(internal_definitions) == 73
    assert {
        tool.name: tool.execution_lane
        for tool in internal_definitions
        if tool.execution_lane == "control"
    } == {
        "analysis_start": "control",
        "analysis_status": "control",
        "analysis_cancel": "control",
        "file_upload_create": "control",
        "file_download_create": "control",
        "file_list": "control",
        "file_inspect": "control",
        "file_delete": "control",
        "archive_extract": "control",
        "ipa_inspect": "control",
        "apk_inspect": "control",
        "bundle_inspect": "control",
        "dyld_cache_images": "control",
        "swift_demangle": "control",
        "demangle_symbols": "control",
    }
    app = create_mcp_app(registry, host="127.0.0.1", port=8765, transfer=transfer)
    exposed = asyncio.run(app.list_tools())
    assert [tool.name for tool in exposed] == [tool.name for tool in definitions]
