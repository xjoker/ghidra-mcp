"""操作系统级只读辅助工具：跨架构 Linux 系统调用解析等。"""

from __future__ import annotations

from typing import Any

from mcp.types import ToolAnnotations

from .. import search_index
from ..linux_syscalls import collect_linux_syscalls, filter_and_paginate_syscalls
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .listing import _open_xref_cache
from .navigation import ToolInputError, unsigned_bytes

_MAX_LIMIT = 500
_SYSCALL_CACHE_KEY = "linux_syscalls"
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


class _PartialSyscallCatalog(Exception):
    def __init__(self, catalog: dict[str, Any]) -> None:
        super().__init__("partial_syscall_catalog")
        self.catalog = catalog


def _program_write_version(program: Any, program_id: str) -> tuple[int, int]:
    mod_num = 0
    if callable(get_mod := getattr(program, "getModificationNumber", None)):
        try:
            mod_num = int(get_mod())
        except Exception:
            mod_num = 0
    try:
        gen = int(search_index.get_program_generation(program_id))
    except Exception:
        gen = 0
    return (mod_num, gen)


def _try_get_mirror(workspace: Any, program_id: str, api: Any, program: Any) -> Any | None:
    if callable(get_existing := getattr(workspace, "get_existing_memory_mirror", None)):
        try:
            if (existing := get_existing(program_id)) is not None:
                return existing
        except Exception:
            pass
    if callable(get_mirror := getattr(workspace, "get_memory_mirror", None)):
        try:
            memory = program.getMemory() if callable(getattr(program, "getMemory", None)) else None
            if memory is not None and callable(getattr(memory, "getBlocks", None)):
                blocks = [
                    b
                    for b in memory.getBlocks()
                    if (not callable(getattr(b, "isInitialized", None)) or b.isInitialized())
                    and int(b.getSize()) > 0
                ]
                if blocks:
                    return get_mirror(program_id, api, blocks, unsigned_bytes)
        except Exception:
            pass
    return None


def _invalidate_cached_syscalls(workspace: Any, program_id: str) -> None:
    cache = getattr(workspace, "_artifact_cache", None)
    if cache is not None and callable(pop_key := getattr(cache, "pop_key", None)):
        resolved_id = program_id
        if callable(resolver := getattr(workspace, "_resolve_open_id", None)):
            try:
                resolved_id = resolver(program_id)
            except Exception:
                resolved_id = program_id
        try:
            pop_key((resolved_id, _SYSCALL_CACHE_KEY))
        except Exception:
            pass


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
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_LIMIT:
            raise ToolInputError("limit 必须在 1 到 500 之间")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ToolInputError("offset 不能小于 0")

        pid = program_id.strip()
        api = workspace.get(pid)
        program = api.getCurrentProgram()
        version = _program_write_version(program, pid)

        def _build_envelope() -> dict[str, Any]:
            mirror = _try_get_mirror(workspace, pid, api, program)
            xref_handle = _open_xref_cache(workspace, pid)
            try:
                catalog = collect_linux_syscalls(
                    program, mirror=mirror, xref_cache_handle=xref_handle
                )
            finally:
                if xref_handle is not None and callable(close_fn := getattr(xref_handle, "close", None)):
                    try:
                        close_fn()
                    except Exception:
                        pass
            if catalog.get("incomplete") or catalog.get("cancelled") or catalog.get("timed_out"):
                raise _PartialSyscallCatalog(catalog)
            return {"version": version, "catalog": catalog}

        cached_loader = getattr(workspace, "cached_artifact", None)
        try:
            if callable(cached_loader):
                envelope = cached_loader(pid, _SYSCALL_CACHE_KEY, _build_envelope)
                if not isinstance(envelope, dict) or envelope.get("version") != version:
                    _invalidate_cached_syscalls(workspace, pid)
                    fresh = _build_envelope()
                    if isinstance(envelope, dict):
                        envelope.clear()
                        envelope.update(fresh)
                    else:
                        envelope = fresh
                    cached_loader(pid, _SYSCALL_CACHE_KEY, lambda: fresh)
                catalog = envelope["catalog"]
            else:
                catalog = _build_envelope()["catalog"]
        except _PartialSyscallCatalog as partial:
            catalog = partial.catalog

        return filter_and_paginate_syscalls(
            catalog,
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
