"""纯 Python Delphi 二进制 DFM（TPF0）解析与 PE 特征检测模块。"""

from __future__ import annotations

import re
import struct
from typing import Any

_DFM_MAGIC = b"TPF0"
_MAX_COMPONENTS = 512
_MAX_DEPTH = 64
_MAX_WARNINGS = 64
_MAX_COLLECTION_ITEMS = 4096
_MAX_LIST_ITEMS = 4096
_MAX_SET_ITEMS = 256
_MAX_PROPS_PER_COMPONENT = 512
_MARKER_SCAN_LIMIT = 8 * 1024 * 1024

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_EVENT_PROP_RE = re.compile(r"^On[A-Z][A-Za-z0-9_]*$")

_COMPILER_MARKERS: tuple[tuple[str, bytes], ...] = tuple(
    (name, name.encode("ascii"))
    for name in ("Borland", "Embarcadero", "CodeGear", "DVCLAL", "PACKAGEINFO", "TForm", "TApplication")
)
_STRONG_MARKERS = frozenset({"Borland", "Embarcadero", "CodeGear", "DVCLAL", "PACKAGEINFO"})
_DELPHI_SECTION_NAMES = frozenset({"CODE", "DATA", "BSS", ".itext"})

# Delphi TValueType 枚举值
(
    _VA_NULL, _VA_LIST, _VA_INT8, _VA_INT16, _VA_INT32, _VA_EXTENDED, _VA_STRING, _VA_IDENT,
    _VA_FALSE, _VA_TRUE, _VA_BINARY, _VA_SET, _VA_LSTRING, _VA_NIL, _VA_COLLECTION, _VA_SINGLE,
    _VA_CURRENCY, _VA_DATE, _VA_WSTRING, _VA_INT64, _VA_UTF8STRING, _VA_DOUBLE,
) = range(22)

_DFM_CONST_VALUES: dict[int, Any] = {_VA_NULL: None, _VA_NIL: None, _VA_FALSE: False, _VA_TRUE: True}
_DFM_SCALAR_STRUCTS: dict[int, tuple[struct.Struct, int]] = {
    code: (struct.Struct(fmt), size)
    for code, fmt, size in (
        (_VA_INT8, "<b", 1),
        (_VA_INT16, "<h", 2),
        (_VA_INT32, "<i", 4),
        (_VA_SINGLE, "<f", 4),
        (_VA_CURRENCY, "<q", 8),
        (_VA_DATE, "<d", 8),
        (_VA_INT64, "<q", 8),
        (_VA_DOUBLE, "<d", 8),
    )
}
_EVENT_VALUE_TYPES = frozenset({_VA_IDENT, _VA_STRING, _VA_LSTRING, _VA_UTF8STRING})


class _DfmParseError(ValueError):
    """内部解析异常，对外统一转为结构化 warnings。"""


def _add_warning(warnings: list[str], message: str) -> None:
    if len(warnings) < _MAX_WARNINGS and message not in warnings:
        warnings.append(message)


class _DfmReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._size = len(data)
        self.pos = 0

    def remaining(self) -> int:
        return self._size - self.pos

    def peek_u8(self) -> int:
        if self.pos >= self._size:
            raise _DfmParseError("DFM 数据意外截断")
        return self._data[self.pos]

    def read_u8(self) -> int:
        val = self.peek_u8()
        self.pos += 1
        return val

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self._size:
            raise _DfmParseError("DFM 读取越界")
        chunk = self._data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def read_u32(self) -> int:
        return int(struct.unpack("<I", self.read_bytes(4))[0])

    def read_short_str(self) -> str:
        return self.read_bytes(self.read_u8()).decode("utf-8", errors="replace")

    def read_value(self, depth: int = 0) -> tuple[int, Any]:
        if depth > _MAX_DEPTH:
            raise _DfmParseError("DFM 值嵌套层级过深")
        vtype = self.read_u8()

        if vtype in _DFM_CONST_VALUES:
            return vtype, _DFM_CONST_VALUES[vtype]
        if vtype in _DFM_SCALAR_STRUCTS:
            unpacker, size = _DFM_SCALAR_STRUCTS[vtype]
            return vtype, unpacker.unpack(self.read_bytes(size))[0]
        if vtype in (_VA_STRING, _VA_IDENT):
            return vtype, self.read_short_str()
        if vtype in (_VA_LSTRING, _VA_UTF8STRING):
            return vtype, self.read_bytes(self.read_u32()).decode("utf-8", errors="replace")
        if vtype == _VA_WSTRING:
            return vtype, self.read_bytes(self.read_u32() * 2).decode("utf-16-le", errors="replace")
        if vtype == _VA_EXTENDED:
            return vtype, self.read_bytes(10)
        if vtype == _VA_BINARY:
            length = self.read_u32()
            self.read_bytes(length)
            return vtype, f"<binary:{length}>"
        if vtype == _VA_SET:
            members: list[str] = []
            for _ in range(_MAX_SET_ITEMS):
                slen = self.read_u8()
                if slen == 0:
                    return vtype, members
                members.append(self.read_bytes(slen).decode("utf-8", errors="replace"))
            raise _DfmParseError("DFM vaSet 成员数超过上限")
        if vtype == _VA_LIST:
            items: list[Any] = []
            for _ in range(_MAX_LIST_ITEMS):
                if self.peek_u8() == _VA_NULL:
                    self.read_u8()
                    return vtype, items
                items.append(self.read_value(depth + 1)[1])
            raise _DfmParseError("DFM vaList 项数超过上限")
        if vtype == _VA_COLLECTION:
            items_coll: list[dict[str, Any]] = []
            for _ in range(_MAX_COLLECTION_ITEMS):
                tag = self.peek_u8()
                if tag == _VA_NULL:
                    self.read_u8()
                    return vtype, items_coll
                if tag in (_VA_INT8, _VA_INT16, _VA_INT32):
                    self.read_value(depth + 1)
                if self.read_u8() != _VA_LIST:
                    raise _DfmParseError("DFM vaCollection 项缺少 vaList 标记")
                props: dict[str, Any] = {}
                for _p in range(_MAX_PROPS_PER_COMPONENT):
                    if self.peek_u8() == 0:
                        self.read_u8()
                        break
                    props[self.read_short_str()] = self.read_value(depth + 1)[1]
                items_coll.append(props)
            raise _DfmParseError("DFM vaCollection 项数超过上限")
        raise _DfmParseError(f"未知的 DFM TValueType：{vtype}")


def parse_dfm_bytes(data: bytes) -> dict[str, object]:
    """解析二进制 Delphi DFM（``TPF0``）字节流。"""
    warnings: list[str] = []
    if len(data) < 6 or not data.startswith(_DFM_MAGIC):
        return {
            "valid": False, "root_class": None, "root_name": None,
            "component_count": 0, "components": [], "event_handlers": [],
            "truncated": False, "bytes_consumed": 0,
            "warnings": ["输入数据缺少 TPF0 二进制 DFM 魔数"],
        }

    reader = _DfmReader(data)
    reader.pos = 4
    components: list[dict[str, object]] = []
    event_handlers: list[dict[str, object]] = []
    truncated = False

    def _parse_component(parent_name: str | None, depth: int) -> None:
        nonlocal truncated
        if depth > _MAX_DEPTH:
            raise _DfmParseError("DFM 组件嵌套层级超过上限")
        if len(components) >= _MAX_COMPONENTS:
            truncated = True
            _add_warning(warnings, f"DFM 组件数量已截断至 {_MAX_COMPONENTS} 个")
            return

        if (reader.peek_u8() & 0xF0) == 0xF0:
            flags = reader.read_u8() & 0x0F
            if flags & 0x02:
                reader.read_value(0)

        class_name = reader.read_short_str()
        comp_name = reader.read_short_str()
        if not class_name or not _IDENT_RE.match(class_name):
            raise _DfmParseError("DFM 组件类名无效")

        events: dict[str, str] = {}
        for _ in range(_MAX_PROPS_PER_COMPONENT):
            if reader.peek_u8() == 0:
                reader.read_u8()
                break
            prop_name = reader.read_short_str()
            vtype, val = reader.read_value(0)
            if _EVENT_PROP_RE.match(prop_name) and vtype in _EVENT_VALUE_TYPES and isinstance(val, str) and val:
                events[prop_name] = val
                event_handlers.append({"component": comp_name, "class_name": class_name, "event": prop_name, "handler": val})
        else:
            raise _DfmParseError("DFM 单个组件属性数超过上限")

        components.append({"name": comp_name, "class_name": class_name, "parent": parent_name, "events": events})

        while reader.remaining() > 0:
            if reader.peek_u8() == 0:
                reader.read_u8()
                break
            if len(components) >= _MAX_COMPONENTS:
                truncated = True
                _add_warning(warnings, f"DFM 组件数量已截断至 {_MAX_COMPONENTS} 个")
                return
            _parse_component(comp_name or class_name, depth + 1)

    try:
        _parse_component(None, 0)
    except _DfmParseError as err:
        _add_warning(warnings, str(err))

    valid = bool(components)
    return {
        "valid": valid,
        "root_class": str(components[0]["class_name"]) if valid else None,
        "root_name": str(components[0]["name"]) if valid else None,
        "component_count": len(components),
        "components": components,
        "event_handlers": event_handlers,
        "truncated": truncated,
        "bytes_consumed": reader.pos if valid else 0,
        "warnings": warnings,
    }


def _extract_pe_section_names(data: bytes) -> list[str]:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return []
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        return []
    num_sections = struct.unpack_from("<H", data, lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, lfanew + 20)[0]
    sec_table_off = lfanew + 24 + opt_size
    names: list[str] = []
    for idx in range(min(num_sections, 96)):
        off = sec_table_off + idx * 40
        if off + 40 > len(data):
            break
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        if name:
            names.append(name)
    return names


def detect_delphi_in_pe_bytes(data: bytes, *, max_forms: int = 20) -> dict[str, object]:
    """扫描 PE 字节中的 ``TPF0`` 二进制 DFM 窗体、Delphi 编译器标记与特征节名。"""
    max_forms = max(0, int(max_forms))
    warnings: list[str] = []
    sample = data[:_MARKER_SCAN_LIMIT]
    compiler_markers = [label for label, needle in _COMPILER_MARKERS if needle in sample]
    delphi_sections = [name for name in _extract_pe_section_names(data) if name in _DELPHI_SECTION_NAMES]

    forms: list[dict[str, object]] = []
    all_events: list[dict[str, object]] = []
    forms_truncated = False
    search_pos = 0
    while (idx := data.find(_DFM_MAGIC, search_pos)) >= 0:
        parsed = parse_dfm_bytes(data[idx:])
        if parsed["valid"]:
            if len(forms) >= max_forms:
                forms_truncated = True
                _add_warning(warnings, f"Delphi DFM 窗体列表已截断至 {max_forms} 个")
                break
            forms.append({
                "offset": idx,
                "root_class": parsed["root_class"],
                "root_name": parsed["root_name"],
                "component_count": parsed["component_count"],
                "components": parsed["components"],
                "event_handlers": parsed["event_handlers"],
                "truncated": parsed["truncated"],
            })
            form_label = parsed["root_name"] or parsed["root_class"]
            for ev in parsed["event_handlers"]:
                if isinstance(ev, dict):
                    all_events.append({"form": form_label, **ev})
            search_pos = idx + max(int(parsed["bytes_consumed"] or 0), 4)
        else:
            search_pos = idx + 4

    has_strong_marker = bool(set(compiler_markers) & _STRONG_MARKERS)
    has_code_data = "CODE" in delphi_sections and "DATA" in delphi_sections
    return {
        "is_delphi": bool(forms) or has_strong_marker or (has_code_data and bool(compiler_markers)),
        "compiler_markers": compiler_markers,
        "delphi_sections": delphi_sections,
        "forms": forms,
        "forms_truncated": forms_truncated,
        "event_handlers": all_events,
        "warnings": warnings,
    }
