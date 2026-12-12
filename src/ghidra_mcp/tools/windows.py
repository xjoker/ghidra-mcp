"""Windows PE 只读检查工具：PE 头部、安全缓解、导入导出、TLS 回调、加壳与 .NET/Go 提示。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.types import ToolAnnotations

from .. import delphi, dotnet, pe, win_driver
from ..files import FileStore, FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ProgramWorkspace
from .binary import _read_file_bytes
from .navigation import ToolInputError

_MAX_SECTIONS_LIMIT = 2000
_MAX_SYMBOLS_LIMIT = 10_000
_ALLOWED_PE_SECTIONS = frozenset({"win_driver", "delphi", "dotnet"})
_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


# ---- Java 访问：保持在薄函数里，便于在没有 JVM 的测试中替换 ------------------------------------


def _require_pe(program: Any, tool: str) -> None:
    fmt = str(program.getExecutableFormat())
    if "PE" not in fmt and "Portable Executable" not in fmt:
        raise ToolInputError("pe_info 只支持 Windows PE 程序；当前程序不是 PE")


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


def _load_raw_pe_bytes(
    source_path: Path | None, program: Any, cached: bytes | None
) -> bytes | None:
    if cached is not None:
        return cached
    if source_path is not None:
        try:
            if source_path.stat().st_size <= pe._MAX_FILE_BYTES:
                return source_path.read_bytes()
        except OSError:
            pass
    return _read_program_file_bytes(program)


def _merge_dotnet_report(
    base: dict[str, Any] | None, enriched: dict[str, Any]
) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base or {})
    merged.update(enriched)
    if base:
        if base.get("is_dotnet") and not merged.get("is_dotnet"):
            merged["is_dotnet"] = True
        if not merged.get("runtime_version") and base.get("runtime_version"):
            merged["runtime_version"] = base["runtime_version"]
    return merged


def register_windows_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    store: FileStore | None = None,
    *,
    dotnet_enabled: bool = False,
) -> None:
    def pe_info(
        program_id: str,
        max_sections: int = 100,
        max_imports: int = 500,
        max_exports: int = 500,
        sections: list[str] | None = None,
    ) -> dict[str, Any]:
        if not 1 <= max_sections <= _MAX_SECTIONS_LIMIT:
            raise ToolInputError("max_sections 必须在 1 到 2000 之间")
        if not 1 <= max_imports <= _MAX_SYMBOLS_LIMIT:
            raise ToolInputError("max_imports 必须在 1 到 10000 之间")
        if not 1 <= max_exports <= _MAX_SYMBOLS_LIMIT:
            raise ToolInputError("max_exports 必须在 1 到 10000 之间")

        requested_sections: set[str] = set()
        if sections is not None:
            if not isinstance(sections, list):
                raise ToolInputError("sections 必须是字符串列表，仅支持 win_driver、delphi、dotnet")
            for item in sections:
                if not isinstance(item, str) or item not in _ALLOWED_PE_SECTIONS:
                    raise ToolInputError("sections 仅支持 win_driver、delphi、dotnet")
                requested_sections.add(item)

        program = workspace.get(program_id).getCurrentProgram()
        _require_pe(program, "pe_info")

        source_path = _locate_source_path(workspace, program_id, program, store)
        raw_bytes: bytes | None = None
        try:
            if source_path is not None:
                report = pe.inspect_pe_path(
                    source_path,
                    max_sections=max_sections,
                    max_imports=max_imports,
                    max_exports=max_exports,
                )
            else:
                raw_bytes = _read_program_file_bytes(program)
                if raw_bytes is None:
                    raise ToolInputError("程序没有保留原始文件字节或源文件，无法解析 PE")
                report = pe.parse_pe_bytes(
                    raw_bytes,
                    max_sections=max_sections,
                    max_imports=max_imports,
                    max_exports=max_exports,
                )
        except pe.PeError as error:
            raise ToolInputError("PE 文件格式无效或已损坏，无法解析") from error

        callbacks = report.get("tls_callbacks")
        if isinstance(callbacks, list):
            report = {**report, "tls_callbacks": _resolve_tls_callbacks(program, callbacks)}
        else:
            report = dict(report)

        base_dotnet = report.get("dotnet") if isinstance(report.get("dotnet"), dict) else None
        has_clr_header = bool(base_dotnet and base_dotnet.get("is_dotnet"))
        need_dotnet = "dotnet" in requested_sections or has_clr_header
        need_delphi = "delphi" in requested_sections

        if need_dotnet or need_delphi:
            raw_bytes = _load_raw_pe_bytes(source_path, program, raw_bytes)

        if need_dotnet and raw_bytes is not None:
            report["dotnet"] = _merge_dotnet_report(
                base_dotnet, dotnet.inspect_dotnet_bytes(raw_bytes)
            )

        if dotnet_enabled and has_clr_header:
            report["dotnet_hint"] = "可用 dotnet_analyze(action='triage', program_id=...) 检查托管程序集。"

        if "win_driver" in requested_sections:
            report["win_driver"] = win_driver.inspect_win_driver(program, pe_report=report)

        if need_delphi:
            if raw_bytes is not None:
                report["delphi"] = delphi.detect_delphi_in_pe_bytes(raw_bytes)
            else:
                report["delphi"] = {
                    "is_delphi": False,
                    "compiler_markers": [],
                    "delphi_sections": [],
                    "forms": [],
                    "forms_truncated": False,
                    "event_handlers": [],
                    "warnings": ["缺少原始文件字节，无法扫描 Delphi DFM"],
                }

        return report

    registry.register(
        ToolDefinition(
            "pe_info",
            """读取 Windows PE 程序（EXE / DLL / SYS）的头部、安全缓解、节熵、导入导出、TLS 回调、调试信息、签名、Overlay、.NET、Go、内核驱动与 Delphi 信息。

输入输出与副作用：输入程序会话标识及 max_sections（默认 100）、max_imports（默认 500）、max_exports（默认 500）、可选 sections（列表，支持 "win_driver"、"delphi"、"dotnet"）；返回 header（架构、位数、PE32/PE32+、file_type、子系统、驱动判定、ASLR/DEP/CFG/SafeSEH 等安全缓解）、sections 与节熵、packer_hints、常规与延迟加载 imports、exports、解析到 Ghidra 函数名的 tls_callbacks、CodeView 调试信息、authenticode、overlay、dotnet（当 is_dotnet 为真或请求 "dotnet" 时自动补充详细 CLR 元数据）、hijack_risks、go_hint、可选 win_driver（驱动模型、DriverEntry/DriverUnload、设备/符号链接与 IOCTL 解码）、可选 delphi（TPF0 窗体与事件处理器）与 warnings；只读，输出有界；程序不是 PE 时报错。

何时使用：分析 Windows 可执行文件、DLL、.NET 程序、Delphi 程序或内核驱动的第一步，先确认安全特性、是否加壳、驱动 IOCTL 分发与窗体事件入口。
""",
            pe_info,
            annotations=_READ_ONLY,
        )
    )
