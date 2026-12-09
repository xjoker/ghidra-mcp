"""纯 Python .NET（CLR）元数据解析：基于 dnfile，不依赖 JVM。

提取程序集信息、CLR 运行时版本、NativeAOT / ReadyToRun 提示、P/Invoke 声明、
类型与方法列表、用户字符串（#US 流）及嵌入资源；对非 .NET 或畸形样本降级返回而非崩溃。
"""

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


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.rstrip(b"\x00").decode("utf-8", errors="replace")
    return str(value).rstrip("\x00")


def _detect_native_aot(data: bytes, pe: Any | None) -> bool:
    section_names: set[str] = set()
    if pe is not None:
        for section in getattr(pe, "sections", ()) or ():
            raw_name = getattr(section, "Name", b"")
            if isinstance(raw_name, bytes):
                section_names.add(raw_name.rstrip(b"\x00").decode("ascii", errors="ignore"))
    if ".managed" in section_names or "hydrated" in section_names:
        return True
    sample = data[:_AOT_SCAN_BYTES]
    hits = sum(1 for marker in _NATIVE_AOT_MARKERS if marker in sample)
    return hits >= 2


def _detect_ready_to_run(pe: Any, net: Any) -> bool:
    clr_struct = getattr(net, "struct", None)
    if clr_struct is None:
        return False
    native_rva = int(getattr(clr_struct, "ManagedNativeHeaderRva", 0) or 0)
    native_size = int(getattr(clr_struct, "ManagedNativeHeaderSize", 0) or 0)
    if native_rva > 0 and native_size >= 4:
        try:
            header = pe.get_data(native_rva, min(native_size, 16))
            if header.startswith(_RTR_SIGNATURE):
                return True
        except Exception:
            pass
        return True
    return False


def _extract_runtime_version(net: Any) -> str | None:
    metadata = getattr(net, "metadata", None)
    if metadata is not None:
        meta_struct = getattr(metadata, "struct", None)
        version = getattr(meta_struct, "Version", None) if meta_struct is not None else None
        text = _clean_text(version)
        if text:
            return text
    clr_struct = getattr(net, "struct", None)
    if clr_struct is not None:
        major = getattr(clr_struct, "MajorRuntimeVersion", None)
        minor = getattr(clr_struct, "MinorRuntimeVersion", None)
        if major is not None and minor is not None:
            return f"{major}.{minor}"
    return None


def _extract_assembly(tables: Any) -> dict[str, object] | None:
    assembly_table = getattr(tables, "Assembly", None)
    if assembly_table is None:
        return None
    rows = getattr(assembly_table, "rows", None) or ()
    if not rows:
        return None
    row = rows[0]
    struct_obj = getattr(row, "struct", None)
    version = None
    if struct_obj is not None:
        major = getattr(struct_obj, "MajorVersion", 0)
        minor = getattr(struct_obj, "MinorVersion", 0)
        build = getattr(struct_obj, "BuildNumber", 0)
        revision = getattr(struct_obj, "RevisionNumber", 0)
        version = f"{major}.{minor}.{build}.{revision}"
    return {
        "name": _clean_text(getattr(row, "Name", None)) or None,
        "version": version,
        "culture": _clean_text(getattr(row, "Culture", None)) or None,
    }


def _extract_pinvokes(tables: Any, warnings: list[str]) -> list[dict[str, object]]:
    impl_map = getattr(tables, "ImplMap", None)
    if impl_map is None:
        return []
    rows = getattr(impl_map, "rows", None) or ()
    pinvokes: list[dict[str, object]] = []
    for row in rows:
        if len(pinvokes) >= _MAX_PINVOKES:
            _add_warning(warnings, f"P/Invoke 列表已截断至 {_MAX_PINVOKES} 条")
            break
        dll_name = ""
        scope = getattr(row, "ImportScope", None)
        if scope is not None:
            scope_row = getattr(scope, "row", None)
            if scope_row is not None:
                dll_name = _clean_text(getattr(scope_row, "Name", None))
        func_name = _clean_text(getattr(row, "ImportName", None))
        member_name = ""
        forwarded = getattr(row, "MemberForwarded", None)
        if forwarded is not None:
            fwd_row = getattr(forwarded, "row", None)
            if fwd_row is not None:
                member_name = _clean_text(getattr(fwd_row, "Name", None))
        if not func_name:
            func_name = member_name
        entry: dict[str, object] = {
            "dll": dll_name,
            "function": func_name,
        }
        if member_name and member_name != func_name:
            entry["member"] = member_name
        pinvokes.append(entry)
    return pinvokes


def _extract_types(
    tables: Any, *, max_types: int, warnings: list[str]
) -> list[dict[str, object]]:
    typedef_table = getattr(tables, "TypeDef", None)
    if typedef_table is None:
        return []
    rows = getattr(typedef_table, "rows", None) or ()
    types: list[dict[str, object]] = []
    for row in rows:
        if len(types) >= max_types:
            _add_warning(warnings, f"TypeDef 列表已截断至 {max_types} 条")
            break
        namespace = _clean_text(getattr(row, "TypeNamespace", None))
        name = _clean_text(getattr(row, "TypeName", None))
        methods: list[str] = []
        method_list = getattr(row, "MethodList", None) or ()
        for item in method_list:
            if len(methods) >= _MAX_METHODS_PER_TYPE:
                break
            m_row = getattr(item, "row", None)
            m_name = _clean_text(getattr(m_row, "Name", None)) if m_row is not None else ""
            if m_name:
                methods.append(m_name)
        types.append(
            {
                "namespace": namespace,
                "name": name,
                "methods": methods,
            }
        )
    return types


def _extract_user_strings(
    net: Any, *, max_strings: int, warnings: list[str]
) -> list[str]:
    heap = getattr(net, "user_strings", None)
    if heap is None:
        return []
    strings: list[str] = []
    heap_size = int(getattr(heap, "sizeof", lambda: 0)() or 0)
    if heap_size <= 1:
        return []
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
        step = max(1, int(raw_size))
        offset += step
        if not raw_bytes:
            continue
        try:
            text = raw_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:
            continue
        if not text:
            continue
        if len(text) > _MAX_STRING_CHARS:
            text = text[:_MAX_STRING_CHARS] + "..."
        strings.append(text)
    return strings


def _extract_resources(net: Any, tables: Any, warnings: list[str]) -> list[dict[str, object]]:
    resources: list[dict[str, object]] = []
    try:
        clr_resources = list(getattr(net, "resources", ()) or ())
    except Exception:
        clr_resources = []

    if clr_resources:
        for res in clr_resources:
            if len(resources) >= _MAX_RESOURCES:
                _add_warning(warnings, f"资源列表已截断至 {_MAX_RESOURCES} 条")
                break
            name = _clean_text(getattr(res, "name", None))
            data = getattr(res, "data", None)
            size_bytes = len(data) if isinstance(data, (bytes, bytearray)) else 0
            resources.append({"name": name, "size_bytes": size_bytes})
        return resources

    manifest_table = getattr(tables, "ManifestResource", None) if tables is not None else None
    rows = getattr(manifest_table, "rows", None) or () if manifest_table is not None else ()
    for row in rows:
        if len(resources) >= _MAX_RESOURCES:
            _add_warning(warnings, f"资源列表已截断至 {_MAX_RESOURCES} 条")
            break
        resources.append(
            {
                "name": _clean_text(getattr(row, "Name", None)),
                "size_bytes": 0,
            }
        )
    return resources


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
                _add_warning(
                    warnings,
                    "未发现 CLR 元数据目录，但检测到 .NET NativeAOT 特征；请按原生 PE 分析",
                )
            return _empty_result(is_dotnet=False, is_native_aot=is_aot, warnings=warnings)

        is_r2r = _detect_ready_to_run(pe, net)
        is_aot = False
        if is_r2r:
            _add_warning(warnings, "检测到 ReadyToRun（R2R）预编译原生代码头")

        runtime_version = _extract_runtime_version(net)
        tables = getattr(net, "mdtables", None)
        assembly = _extract_assembly(tables) if tables is not None else None
        pinvokes = _extract_pinvokes(tables, warnings) if tables is not None else []
        types = _extract_types(tables, max_types=max_types, warnings=warnings) if tables else []
        user_strings = _extract_user_strings(net, max_strings=max_strings, warnings=warnings)
        resources = _extract_resources(net, tables, warnings)

        return {
            "is_dotnet": True,
            "assembly": assembly,
            "runtime_version": runtime_version,
            "is_native_aot": is_aot,
            "is_ready_to_run": is_r2r,
            "pinvokes": pinvokes,
            "types": types,
            "user_strings": user_strings,
            "resources": resources,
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
    except OSError as err:
        _LOGGER.warning("无法读取 .NET 文件 %s：%s", path, err)
        return _empty_result(warnings=[f"无法读取文件：{err.strerror or type(err).__name__}"])

    if size > _MAX_FILE_BYTES:
        return _empty_result(
            warnings=[f"文件大小 {size} 字节超过 .NET 元数据解析上限 {_MAX_FILE_BYTES} 字节"]
        )

    try:
        data = path.read_bytes()
    except OSError as err:
        _LOGGER.warning("无法读取 .NET 文件 %s：%s", path, err)
        return _empty_result(warnings=[f"无法读取文件：{err.strerror or type(err).__name__}"])

    return inspect_dotnet_bytes(data, max_types=max_types, max_strings=max_strings)
