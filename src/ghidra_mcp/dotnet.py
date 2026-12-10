"""纯 Python .NET（CLR）元数据解析：基于 dnfile，不依赖 JVM。"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import dnfile
from dnfile import errors as dn_errors
import pefile

_LOGGER = logging.getLogger(__name__)

_MAX_FILE_BYTES = 256 * 1024 * 1024
_MAX_METHODS_PER_TYPE = 64
_MAX_PINVOKES = 500
_MAX_RESOURCES = 256
_MAX_STRING_CHARS = 512
_MAX_WARNINGS = 64
_AOT_SCAN_BYTES = 4 * 1024 * 1024

_NATIVE_AOT_MARKERS = (
    b"Microsoft.DotNet.ILCompiler",
    b"RhpThrowEx",
    b"RhpNewFast",
    b"RhpReversePInvoke",
    b"System.Private.CoreLib",
)
_RTR_SIGNATURE = b"RTR\x00"


def _add_warning(warnings: list[str], message: str) -> None:
    if len(warnings) < _MAX_WARNINGS and message not in warnings:
        warnings.append(message)


def _attr(obj: Any, *names: str, default: Any = None) -> Any:
    cur = obj
    for name in names:
        if cur is None:
            return default
        cur = getattr(cur, name, None)
    return default if cur is None else cur


def _table_rows(tables: Any, table_name: str) -> Any:
    return _attr(tables, table_name, "rows", default=()) or ()


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.rstrip(b"\x00").decode("utf-8", errors="replace")
    return str(value).rstrip("\x00")


def _detect_native_aot(data: bytes, pe: Any | None) -> bool:
    section_names = {
        raw.rstrip(b"\x00").decode("ascii", errors="ignore")
        for section in (_attr(pe, "sections", default=()) or ())
        if isinstance(raw := getattr(section, "Name", b""), bytes)
    }
    if ".managed" in section_names or "hydrated" in section_names:
        return True
    sample = data[:_AOT_SCAN_BYTES]
    return sum(1 for marker in _NATIVE_AOT_MARKERS if marker in sample) >= 2


def _detect_ready_to_run(pe: Any, net: Any) -> bool:
    native_rva = int(_attr(net, "struct", "ManagedNativeHeaderRva", default=0) or 0)
    native_size = int(_attr(net, "struct", "ManagedNativeHeaderSize", default=0) or 0)
    if native_rva <= 0 or native_size < 4:
        return False
    try:
        if pe.get_data(native_rva, min(native_size, 16)).startswith(_RTR_SIGNATURE):
            return True
    except Exception:
        pass
    return True


def _extract_runtime_version(net: Any) -> str | None:
    text = _clean_text(_attr(net, "metadata", "struct", "Version"))
    if text:
        return text
    major = _attr(net, "struct", "MajorRuntimeVersion")
    minor = _attr(net, "struct", "MinorRuntimeVersion")
    return f"{major}.{minor}" if major is not None and minor is not None else None


def _extract_assembly(tables: Any) -> dict[str, object] | None:
    rows = _table_rows(tables, "Assembly")
    if not rows:
        return None
    row = rows[0]
    st = getattr(row, "struct", None)
    version = (
        f"{getattr(st, 'MajorVersion', 0)}.{getattr(st, 'MinorVersion', 0)}."
        f"{getattr(st, 'BuildNumber', 0)}.{getattr(st, 'RevisionNumber', 0)}"
        if st is not None
        else None
    )
    return {
        "name": _clean_text(getattr(row, "Name", None)) or None,
        "version": version,
        "culture": _clean_text(getattr(row, "Culture", None)) or None,
    }


def _extract_pinvokes(tables: Any, warnings: list[str]) -> list[dict[str, object]]:
    pinvokes: list[dict[str, object]] = []
    for row in _table_rows(tables, "ImplMap"):
        if len(pinvokes) >= _MAX_PINVOKES:
            _add_warning(warnings, f"P/Invoke 列表已截断至 {_MAX_PINVOKES} 条")
            break
        dll_name = _clean_text(_attr(row, "ImportScope", "row", "Name"))
        member_name = _clean_text(_attr(row, "MemberForwarded", "row", "Name"))
        func_name = _clean_text(getattr(row, "ImportName", None)) or member_name
        entry: dict[str, object] = {"dll": dll_name, "function": func_name}
        if member_name and member_name != func_name:
            entry["member"] = member_name
        pinvokes.append(entry)
    return pinvokes


def _extract_types(tables: Any, *, max_types: int, warnings: list[str]) -> list[dict[str, object]]:
    types: list[dict[str, object]] = []
    for row in _table_rows(tables, "TypeDef"):
        if len(types) >= max_types:
            _add_warning(warnings, f"TypeDef 列表已截断至 {max_types} 条")
            break
        methods: list[str] = []
        for item in getattr(row, "MethodList", None) or ():
            if len(methods) >= _MAX_METHODS_PER_TYPE:
                break
            m_name = _clean_text(_attr(item, "row", "Name"))
            if m_name:
                methods.append(m_name)
        types.append({
            "namespace": _clean_text(getattr(row, "TypeNamespace", None)),
            "name": _clean_text(getattr(row, "TypeName", None)),
            "methods": methods,
        })
    return types


def _extract_user_strings(net: Any, *, max_strings: int, warnings: list[str]) -> list[str]:
    heap = getattr(net, "user_strings", None)
    heap_size = int(getattr(heap, "sizeof", lambda: 0)() or 0) if heap is not None else 0
    if heap is None or heap_size <= 1:
        return []
    strings: list[str] = []
    offset = 1
    while offset < heap_size:
        if len(strings) >= max_strings:
            _add_warning(warnings, f"#US 用户字符串已截断至 {max_strings} 条")
            break
        try:
            entry = heap.get_with_size(offset)
        except Exception:
            _add_warning(warnings, "解析 #US 用户字符串流时遇到损坏项，已提前停止")
            break
        if entry is None:
            offset += 1
            continue
        raw_bytes, raw_size = entry
        offset += max(1, int(raw_size))
        if not raw_bytes:
            continue
        try:
            text = raw_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:
            continue
        if text:
            strings.append(text[:_MAX_STRING_CHARS] + "..." if len(text) > _MAX_STRING_CHARS else text)
    return strings


def _extract_resources(net: Any, tables: Any, warnings: list[str]) -> list[dict[str, object]]:
    try:
        clr_resources = list(getattr(net, "resources", ()) or ())
    except Exception:
        clr_resources = []
    items = (
        [
            (_clean_text(getattr(r, "name", None)), len(d) if isinstance(d := getattr(r, "data", None), (bytes, bytearray)) else 0)
            for r in clr_resources
        ]
        if clr_resources
        else [(_clean_text(getattr(r, "Name", None)), 0) for r in _table_rows(tables, "ManifestResource")]
    )
    if len(items) > _MAX_RESOURCES:
        _add_warning(warnings, f"资源列表已截断至 {_MAX_RESOURCES} 条")
    return [{"name": name, "size_bytes": size} for name, size in items[:_MAX_RESOURCES]]


def _empty_result(
    *,
    is_dotnet: bool = False,
    is_native_aot: bool = False,
    is_ready_to_run: bool = False,
    warnings: list[str] | None = None,
) -> dict[str, object]:
    return {
        "is_dotnet": is_dotnet,
        "assembly": None,
        "runtime_version": None,
        "is_native_aot": is_native_aot,
        "is_ready_to_run": is_ready_to_run,
        "pinvokes": [],
        "types": [],
        "user_strings": [],
        "resources": [],
        "warnings": list(warnings or ()),
    }


def inspect_dotnet_bytes(
    data: bytes,
    *,
    max_types: int = 200,
    max_strings: int = 200,
) -> dict[str, object]:
    """解析内存中的 .NET PE 元数据；非 .NET 或损坏样本返回结构化结果而非抛异常。"""
    max_types = max(0, int(max_types))
    max_strings = max(0, int(max_strings))
    warnings: list[str] = []

    if len(data) < 64 or not data.startswith(b"MZ"):
        return _empty_result(warnings=warnings)

    pe: dnfile.dnPE | None = None
    try:
        pe = dnfile.dnPE(data=data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        )
    except (pefile.PEFormatError, dn_errors.dnFormatError, ValueError, KeyError, IndexError) as err:
        _add_warning(warnings, f"PE/CLR 解析失败：{type(err).__name__}")
        return _empty_result(is_native_aot=_detect_native_aot(data, None), warnings=warnings)
    except Exception as err:
        _add_warning(warnings, f"解析异常：{type(err).__name__}")
        return _empty_result(warnings=warnings)

    try:
        net = getattr(pe, "net", None)
        if net is None:
            is_aot = _detect_native_aot(data, pe)
            if is_aot:
                _add_warning(warnings, "未发现 CLR 元数据目录，但检测到 .NET NativeAOT 特征；请按原生 PE 分析")
            return _empty_result(is_dotnet=False, is_native_aot=is_aot, warnings=warnings)

        is_r2r = _detect_ready_to_run(pe, net)
        if is_r2r:
            _add_warning(warnings, "检测到 ReadyToRun（R2R）预编译原生代码头")

        tables = getattr(net, "mdtables", None)
        return {
            "is_dotnet": True,
            "assembly": _extract_assembly(tables) if tables is not None else None,
            "runtime_version": _extract_runtime_version(net),
            "is_native_aot": False,
            "is_ready_to_run": is_r2r,
            "pinvokes": _extract_pinvokes(tables, warnings) if tables is not None else [],
            "types": _extract_types(tables, max_types=max_types, warnings=warnings) if tables else [],
            "user_strings": _extract_user_strings(net, max_strings=max_strings, warnings=warnings),
            "resources": _extract_resources(net, tables, warnings),
            "warnings": warnings,
        }
    finally:
        try:
            pe.close()
        except Exception:
            pass


def inspect_dotnet_path(
    path: Path,
    *,
    max_types: int = 200,
    max_strings: int = 200,
) -> dict[str, object]:
    """读取磁盘文件并解析 .NET 元数据；读失败或超限时安全降级返回 warnings。"""
    try:
        size = path.stat().st_size
        if size > _MAX_FILE_BYTES:
            return _empty_result(warnings=[f"文件大小 {size} 字节超过 .NET 元数据解析上限 {_MAX_FILE_BYTES} 字节"])
        data = path.read_bytes()
    except OSError as err:
        _LOGGER.warning("无法读取 .NET 文件 %s：%s", path, err)
        return _empty_result(warnings=[f"无法读取文件：{err.strerror or type(err).__name__}"])
    return inspect_dotnet_bytes(data, max_types=max_types, max_strings=max_strings)
