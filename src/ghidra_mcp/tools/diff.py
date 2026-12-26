"""跨程序二进制差异分析工具注册（workspace scope，零双锁顺序快照）。"""

from __future__ import annotations

from typing import Any

from mcp.types import ToolAnnotations

from ..binary_diff import diff_programs
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)


def register_diff_tools(
    registry: ToolRegistry,
    workspace: Any,
    program_locks: Any | None = None,
) -> None:
    def program_diff(
        program_id: str,
        compare_program_id: str,
        include_unchanged: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not program_id or not program_id.strip():
            raise ToolInputError("program_id 不能为空")
        if not compare_program_id or not compare_program_id.strip():
            raise ToolInputError("compare_program_id 不能为空")
        if program_id.strip() == compare_program_id.strip():
            raise ToolInputError("program_id 与 compare_program_id 不能相同")
        if limit < 1 or limit > 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        if offset < 0:
            raise ToolInputError("offset 不能小于 0")

        return diff_programs(
            workspace,
            program_id.strip(),
            compare_program_id.strip(),
            program_locks=program_locks,
            include_unchanged=bool(include_unchanged),
            limit=int(limit),
            offset=int(offset),
        )

    program_diff._orchestrates_own_locks = True  # type: ignore[attr-defined]

    registry.register(
        ToolDefinition(
            name="program_diff",
            description=(
                "跨程序二进制函数差异分析（单 JNI 快照 + 零双锁四阶段匹配与确定性排序）。\n\n"
                "输入输出与副作用：输入旧版本 program_id、新版本 compare_program_id 以及分页参数"
                "（include_unchanged、limit、offset）；依次在单程序读锁内提取快照并立刻释放锁，"
                "按精确符号名 -> 全局唯一指令流哈希 -> 调用图传播（跳过 degree>64 枢纽）-> 有界模糊匹配"
                "四阶段对齐函数，返回 summary 与按 change_score 降序排列的 changes；纯只读无副作用。\n\n"
                "何时使用：需要对两个已打开版本的二进制进行补丁差异定位、stripped 函数跨版本对齐"
                "或安全改动初筛时调用。"
            ),
            handler=program_diff,
            annotations=_READ_ONLY,
            scope="workspace",
        )
    )
