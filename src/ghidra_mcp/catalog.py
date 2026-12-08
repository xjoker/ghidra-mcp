"""默认工具集的唯一装配入口。"""

from collections.abc import Callable
from typing import Any

from .files import FileTransfer
from .registry import ToolRegistry
from .runtime import ProgramWorkspace
from .tools.analysis import register_analysis_tools
from .tools.android import register_android_tools
from .tools.binary import register_binary_tools
from .tools.files import register_file_tools
from .tools.inspection import register_inspection_tools
from .tools.listing import register_listing_tools
from .tools.navigation import register_navigation_tools
from .tools.objc import register_objc_tools
from .tools.operations import register_operation_tools
from .tools.programs import register_program_tools
from .tools.reverse import register_reverse_tools
from .tools.swift import register_swift_tools
from .tools.triage import register_triage_tools
from .tools.triage_plugin_tools import register_triage_plugin_tools
from .tools.writes import register_write_tools


def build_default_registry(
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
    transfer: FileTransfer,
    *,
    triage_plugin: Any | None = None,
    program_locks: Any | None = None,
) -> ToolRegistry:
    enabled_groups = ("triage",) if (triage_plugin is not None and triage_plugin.enabled) else ()
    registry = ToolRegistry(enabled_groups=enabled_groups)
    register_program_tools(
        registry,
        workspace,
        analysis_jobs,
        submit_analysis,
        transfer,
        triage_plugin=triage_plugin,
    )
    register_navigation_tools(registry, workspace)
    register_listing_tools(registry, workspace)
    register_write_tools(registry, workspace)
    register_analysis_tools(registry, workspace)
    register_inspection_tools(registry, workspace)
    register_operation_tools(registry, workspace, analysis_jobs, submit_analysis)
    register_binary_tools(registry, workspace)
    register_objc_tools(registry, workspace)
    register_swift_tools(registry, workspace)
    register_reverse_tools(registry, workspace, transfer)
    register_file_tools(registry, workspace, transfer)
    register_android_tools(registry, workspace, transfer.store)
    register_triage_tools(registry, workspace, analysis_jobs, triage_plugin=triage_plugin)
    if triage_plugin is not None and triage_plugin.enabled:
        register_triage_plugin_tools(
            registry, workspace, triage_plugin, program_locks=program_locks
        )
    return registry
