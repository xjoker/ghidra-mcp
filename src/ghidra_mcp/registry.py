"""任务导向 MCP 工具的唯一注册入口。"""

from __future__ import annotations

from dataclasses import dataclass
import inspect
from typing import Callable

from mcp.types import ToolAnnotations


# ToolRegistry 单组默认工具上限（供内部工具子模块测试；公开门面由 facade.py 强制收紧到 6 核心 + 最多 2 可选 = 8 上限）。
MAX_DEFAULT_TOOLS = 9


class RegistryError(ValueError):
    """工具注册违反唯一性或命名契约。"""


class DescriptionError(ValueError):
    """工具说明缺少调用决策所需的信息。"""


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    handler: Callable[..., object]
    group: str = "default"
    contract_version: int = 1
    annotations: ToolAnnotations | None = None
    execution_lane: str = "ghidra"
    # program：只触碰 program_id 指定的那一个程序，调用期间持有该程序的回合；
    # workspace：不绑定单个程序（打开程序、列表、控制类），不持有任何程序回合。
    # 缺省按处理函数是否声明 program_id 参数推断，推断结果可被显式值覆盖。
    scope: str | None = None
    # 可选的锁外后置增强钩子：在释放 ProgramLocks 后执行，不得阻塞程序锁。
    post_unlock_enricher: Callable[..., object] | None = None

    def __post_init__(self) -> None:
        if self.contract_version < 1:
            raise RegistryError("contract_version 必须大于或等于 1")
        if self.execution_lane not in {"ghidra", "control"}:
            raise RegistryError("execution_lane 必须是 ghidra 或 control")
        if self.scope is None:
            takes_program = "program_id" in inspect.signature(self.handler).parameters
            object.__setattr__(self, "scope", "program" if takes_program else "workspace")
        if self.scope not in {"program", "workspace"}:
            raise RegistryError("scope 必须是 program 或 workspace")
        if (
            self.scope == "program"
            and "program_id" not in inspect.signature(self.handler).parameters
        ):
            raise RegistryError(
                f"工具 {self.name} 声明 scope=program 但处理函数没有 program_id 参数"
            )
        for required in ("输入输出与副作用：", "何时使用："):
            if required not in self.description:
                raise DescriptionError(f"工具 {self.name} 的说明缺少“{required.rstrip('：')}”段")


class ToolRegistry:
    def __init__(
        self,
        enabled_groups: tuple[str, ...] = (),
        *,
        max_default_tools: int | None = MAX_DEFAULT_TOOLS,
    ) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        self._enabled_groups = frozenset(("default", *enabled_groups))
        self._max_default_tools = max_default_tools

    def register(self, tool: ToolDefinition) -> None:
        lowered = tool.name.lower()
        if lowered.endswith("_batch") or lowered.endswith("_bulk"):
            raise RegistryError("batch/bulk 别名不允许注册；由任务工具直接接受数组")
        if tool.name in self._tools:
            raise RegistryError(f"tool {tool.name!r} already registered")
        self._tools[tool.name] = tool
        if self._max_default_tools is not None and tool.group == "default":
            default_count = sum(1 for item in self._tools.values() if item.group == "default")
            if default_count > self._max_default_tools:
                del self._tools[tool.name]
                raise RegistryError(f"默认工具不得超过 {self._max_default_tools} 个")

    def get(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(self._tools.keys())

    def all_tools(self) -> tuple[ToolDefinition, ...]:
        return tuple(self._tools.values())

    def enabled_tools(self) -> tuple[ToolDefinition, ...]:
        return tuple(tool for tool in self._tools.values() if tool.group in self._enabled_groups)
