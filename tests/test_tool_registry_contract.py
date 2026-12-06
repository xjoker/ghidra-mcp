import pytest


VALID_DESCRIPTION = """读取程序概要信息。

输入输出与副作用：输入当前程序标识；返回架构、映像基址和分析状态；只读。

何时使用：开始分析时建立上下文；需要枚举函数时改用 functions_list。
"""


def test_default_registry_never_exposes_more_than_64_tools() -> None:
    from ghidra_mcp.registry import ToolRegistry

    registry = ToolRegistry()

    assert len(registry.enabled_tools()) <= 64


def test_tool_description_requires_three_sections() -> None:
    from ghidra_mcp.registry import DescriptionError, ToolDefinition

    with pytest.raises(DescriptionError, match="输入输出与副作用"):
        ToolDefinition(name="program_info", description="读取程序概要信息。", handler=lambda: None)

    tool = ToolDefinition(name="program_info", description=VALID_DESCRIPTION, handler=lambda: None)
    assert tool.name == "program_info"


def test_duplicate_and_batch_alias_names_are_rejected() -> None:
    from ghidra_mcp.registry import RegistryError, ToolDefinition, ToolRegistry

    registry = ToolRegistry()
    registry.register(ToolDefinition("program_info", VALID_DESCRIPTION, lambda: None))

    with pytest.raises(RegistryError, match="already registered"):
        registry.register(ToolDefinition("program_info", VALID_DESCRIPTION, lambda: None))

    with pytest.raises(RegistryError, match="batch|bulk"):
        registry.register(ToolDefinition("program_info_batch", VALID_DESCRIPTION, lambda: None))


def test_execution_lane_defaults_to_ghidra_and_rejects_unknown_values() -> None:
    from ghidra_mcp.registry import RegistryError, ToolDefinition

    assert (
        ToolDefinition("program_info", VALID_DESCRIPTION, lambda: None).execution_lane == "ghidra"
    )
    assert (
        ToolDefinition(
            "analysis_status",
            VALID_DESCRIPTION,
            lambda: None,
            execution_lane="control",
        ).execution_lane
        == "control"
    )
    with pytest.raises(RegistryError, match="execution_lane"):
        ToolDefinition(
            "program_info",
            VALID_DESCRIPTION,
            lambda: None,
            execution_lane="background",
        )


def test_default_group_accepts_64_tools_and_rejects_the_65th() -> None:
    from ghidra_mcp.registry import RegistryError, ToolDefinition, ToolRegistry

    registry = ToolRegistry()
    for index in range(64):
        registry.register(ToolDefinition(f"tool_{index}", VALID_DESCRIPTION, lambda: None))

    with pytest.raises(RegistryError, match="64"):
        registry.register(ToolDefinition("tool_64", VALID_DESCRIPTION, lambda: None))
