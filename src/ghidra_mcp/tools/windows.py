"""Windows PE 只读检查工具：PE 头部、安全缓解、导入导出、TLS 回调、加壳与 .NET/Go 提示。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.types import ToolAnnotations

from .. import pe
from ..files import FileStore, FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .binary import _read_file_bytes
from .navigation import ToolInputError

_MAX_SECTIONS_LIMIT = 2000
_MAX_SYMBOLS_LIMIT = 10_000
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


def _require_pe(program: Any, tool: str) -> None:
    fmt = str(program.getExecutableFormat())
    if "PE" not in fmt and "Portable Executable" not in fmt:
        raise ToolInputError(f"{tool} 只支持 PE 程序；当前程序不是 PE（{fmt}）")


def _read_program_file_bytes(program: Any) -> bytes | None:
    all_file_bytes = program.getMemory().getAllFileBytes()
    if not all_file_bytes:
        return None
    size = int(all_file_bytes[0].getSize())
    if size <= 0 or size > pe._MAX_FILE_BYTES:
        return None
    return _read_file_bytes(program, 0, size)


def _function_name(program: Any, address: Any) -> str | None:
    function = program.getFunctionManager().getFunctionAt(address)
    if function is not None:
        return str(function.getName())
    symbol = program.getSymbolTable().getPrimarySymbol(address)
    return None if symbol is None else str(symbol.getName())


def _resolve_tls_callbacks(
    program: Any, callbacks: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not callbacks:
        return []
    image_base = program.getImageBase()
    resolved: list[dict[str, Any]] = []
    for item in callbacks:
        rva = int(item["rva"])
        va = int(item["va"])
        address_str: str | None = None
        fn_name: str | None = None
        try:
            address = image_base.add(rva)
            address_str = str(address)
            fn_name = _function_name(program, address)
        except Exception:  # noqa: BLE001 - 地址空间无法解析时降级为空
            pass
        resolved.append(
            {
                "va": va,
                "rva": rva,
                "address": address_str,
                "function": fn_name,
            }
        )
    return resolved


def _locate_source_path(
    workspace: ProgramWorkspace,
    program_id: str,
    program: Any,
    store: FileStore | None,
) -> Path | None:
    source_fn = getattr(workspace, "source_of", None)
    source = (source_fn(program_id) if callable(source_fn) else None) or {}
    if store is not None and source.get("file_id") and not source.get("member"):
        try:
            candidate = store.blob_path(str(source["file_id"]))
            if candidate.is_file():
                return candidate
        except (FileStoreError, OSError):
            pass
    if source.get("path"):
        candidate = Path(str(source["path"]))
        if candidate.is_file():
            return candidate
    get_exec_path = getattr(program, "getExecutablePath", None)
    if callable(get_exec_path):
        raw_path = get_exec_path()
        if raw_path:
            candidate = Path(str(raw_path))
            if candidate.is_file():
                return candidate
    return None


def register_windows_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, store: FileStore | None = None
) -> None:
    def pe_info(
        program_id: str,
        max_sections: int = 100,
        max_imports: int = 500,
        max_exports: int = 500,
    ) -> dict[str, Any]:
        if not 1 <= max_sections <= _MAX_SECTIONS_LIMIT:
            raise ToolInputError(f"max_sections 必须在 1 到 {_MAX_SECTIONS_LIMIT} 之间")
        if not 1 <= max_imports <= _MAX_SYMBOLS_LIMIT:
            raise ToolInputError(f"max_imports 必须在 1 到 {_MAX_SYMBOLS_LIMIT} 之间")
        if not 1 <= max_exports <= _MAX_SYMBOLS_LIMIT:
            raise ToolInputError(f"max_exports 必须在 1 到 {_MAX_SYMBOLS_LIMIT} 之间")

        program = workspace.get(program_id).getCurrentProgram()
        _require_pe(program, "pe_info")

        source_path = _locate_source_path(workspace, program_id, program, store)
        try:
            if source_path is not None:
                report = pe.inspect_pe_path(
                    source_path,
                    max_sections=max_sections,
                    max_imports=max_imports,
                    max_exports=max_exports,
                )
            else:
                raw = _read_program_file_bytes(program)
                if raw is None:
                    raise ToolInputError("程序没有保留原始文件字节或源文件，无法解析 PE")
                report = pe.parse_pe_bytes(
                    raw,
                    max_sections=max_sections,
                    max_imports=max_imports,
                    max_exports=max_exports,
                )
        except pe.PeError as error:
            raise ToolInputError(str(error)) from error

        callbacks = report.get("tls_callbacks")
        if isinstance(callbacks, list):
            report = {**report, "tls_callbacks": _resolve_tls_callbacks(program, callbacks)}
        return report

    registry.register(
        ToolDefinition(
            "pe_info",
            """读取 Windows PE 程序（EXE / DLL / SYS）的头部、安全缓解、节熵、导入导出、TLS 回调、调试信息、签名、Overlay、.NET 与 Go 提示。

输入输出与副作用：输入程序会话标识及 max_sections（默认 100）、max_imports（默认 500）、max_exports（默认 500）；返回 header（架构、位数、PE32/PE32+、file_type、子系统、驱动判定、ASLR/DEP/CFG/SafeSEH 等安全缓解）、sections 与节熵、packer_hints（仅对可执行节判高熵、已知壳节名、RWX 节与扣除签名后的大 Overlay）、常规与延迟加载 imports、exports（含转发器）、解析到 Ghidra 函数名的 tls_callbacks、CodeView 调试信息、authenticode、overlay、dotnet、hijack_risks、go_hint 与 warnings；只读，输出有界；程序不是 PE 时报错。

何时使用：分析 Windows 可执行文件、DLL 或内核驱动的第一步，先确认安全特性、是否加壳、是否为 .NET/Go、是否存在 TLS 回调或非系统 DLL 劫持风险。
""",
            pe_info,
            annotations=_READ_ONLY,
        )
    )
