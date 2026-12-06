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
        "program_open",
        "program_loaders",
        "program_list",
        "program_info",
        "program_close",
        "memory_blocks_list",
        "memory_read",
        "functions_list",
        "function_get",
        "instructions_list",
        "symbols_list",
        "references_list",
        "strings_list",
        "function_rename",
        "symbol_rename",
        "comment_set",
        "function_create",
        "function_delete",
        "function_body_add",
        "decompile_function",
        "call_graph",
        "control_flow_graph",
        "data_list",
        "data_get",
        "comments_list",
        "variables_list",
        "pcode_list",
        "data_types_list",
        "function_tags",
        "bookmarks_list",
        "memory_search",
        "analysis_start",
        "analysis_status",
        "analysis_cancel",
        "data_type_get",
        "data_type_apply",
        "function_tag_update",
        "bookmark_set",
        "analyzers_list",
        "analyzer_run",
        "macho_info",
        "imports_exports_list",
        "objc_classes",
        "objc_xrefs",
        "swift_types",
        "swift_demangle",
        "function_signature_set",
        "variable_update",
        "data_type_define",
        "equate_set",
        "memory_patch",
        "program_export",
        "file_upload_create",
        "file_download_create",
        "file_list",
        "file_inspect",
        "file_delete",
        "archive_extract",
        "ipa_inspect",
        "apk_inspect",
        "dyld_cache_images",
        "elf_info",
        "jni_natives",
        "jni_apply_types",
        "imports_resolve",
        "security_scan",
    ]
    assert all(callable(tool.handler) for tool in definitions)
    assert all("输入输出与副作用：" in tool.description for tool in definitions)
    assert all("何时使用：" in tool.description for tool in definitions)
    assert {
        tool.name: tool.execution_lane for tool in definitions if tool.execution_lane == "control"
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
        "dyld_cache_images": "control",
        "swift_demangle": "control",
    }
    app = create_mcp_app(registry, host="127.0.0.1", port=8765, transfer=transfer)
    exposed = asyncio.run(app.list_tools())
    assert [tool.name for tool in exposed] == [tool.name for tool in definitions]
