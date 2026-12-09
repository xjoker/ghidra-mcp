"""操作系统级只读辅助工具：跨架构 Linux 系统调用解析等。"""

from __future__ import annotations

from typing import Any

from mcp.types import ToolAnnotations

from ..linux_syscalls import resolve_syscalls
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .navigation import ToolInputError

_MAX_LIMIT = 500
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


def register_os_helper_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
) -> None:
    def linux_syscalls_list(
        program_id: str,
        contains: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not program_id or not program_id.strip():
            raise ToolInputError("program_id 不能为空")
        if not 1 <= limit <= _MAX_LIMIT:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if offset < 0:
            raise ToolInputError("offset 不能小于 0")

        program = workspace.get(program_id.strip()).getCurrentProgram()
        return resolve_syscalls(
            program,
            contains=contains,
            limit=int(limit),
            offset=int(offset),
        )

    registry.register(
        ToolDefinition(
            name="linux_syscalls_list",
            description=(
                "扫描已解码指令中的 Linux 系统调用（支持 x86_64、x86、aarch64、arm）并解析系统调用号与名称。\n\n"
                "输入输出与副作用：输入程序会话标识 program_id、可选子串过滤 contains 与分页参数"
                "（limit 默认 50 最大 500，offset 默认 0）；仅扫描 Listing 中已解码指令"
                "（直接 syscall/int 0x80/svc #0 与 syscall/__syscall 包装调用），优先使用 Ghidra "
                "SymbolicPropogator 解析系统调用号寄存器并在不可用时回退至有界块内回溯，"
                "返回 arch、total、offset、next_offset 及 items（address、function、instruction、"
                "via_wrapper、number、name、category、confidence）；纯只读无副作用。\n\n"
                "何时使用：静态分析 Linux ELF 二进制中的直接系统调用、无 libc 壳代码或敏感行为"
                "（如 memfd_create、execve、ptrace、bpf、seccomp、io_uring）时调用。"
            ),
            handler=linux_syscalls_list,
            annotations=_READ_ONLY,
        )
    )
