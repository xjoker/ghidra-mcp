"""纯 Python Delphi 二进制 DFM（TPF0）解析与 PE 特征检测模块。

提取二进制 DFM 窗体根类名、组件树（上限 512 个组件）与 ``OnClick``/``OnCreate`` 等事件处理函数，
并在 PE 原始字节中扫描 ``TPF0`` 窗体块、Delphi 编译器特征（``Borland`` / ``Embarcadero`` 等）
与经典节名（``CODE`` / ``DATA``）。
"""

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

_COMPILER_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("Borland", b"Borland"),
    ("Embarcadero", b"Embarcadero"),
    ("CodeGear", b"CodeGear"),
    ("DVCLAL", b"DVCLAL"),
    ("PACKAGEINFO", b"PACKAGEINFO"),
    ("TForm", b"TForm"),
    ("TApplication", b"TApplication"),
)
_STRONG_MARKERS = frozenset({"Borland", "Embarcadero", "CodeGear", "DVCLAL", "PACKAGEINFO"})
_DELPHI_SECTION_NAMES = frozenset({"CODE", "DATA", "BSS", ".itext"})

# Delphi TValueType 枚举值
_VA_NULL = 0
_VA_LIST = 1
_VA_INT8 = 2
_VA_INT16 = 3
_VA_INT32 = 4
_VA_EXTENDED = 5
_VA_STRING = 6
_VA_IDENT = 7
_VA_FALSE = 8
_VA_TRUE = 9
_VA_BINARY = 10
_VA_SET = 11
_VA_LSTRING = 12
_VA_NIL = 13
_VA_COLLECTION = 14
_VA_SINGLE = 15
_VA_CURRENCY = 16
_VA_DATE = 17
_VA_WSTRING = 18
_VA_INT64 = 19
_VA_UTF8STRING = 20
_VA_DOUBLE = 21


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
        if self.pos >= self._size:
            raise _DfmParseError("DFM 数据意外截断")
        val = self._data[self.pos]
        self.pos += 1
        return val

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self._size:
            raise _DfmParseError("DFM 读取越界")
        chunk = self._data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def read_short_str(self) -> str:
        length = self.read_u8()
        raw = self.read_bytes(length)
        return raw.decode("utf-8", errors="replace")

    def read_value(self, depth: int = 0) -> tuple[int, Any]:
        if depth > _MAX_DEPTH:
            raise _DfmParseError("DFM 值嵌套层级过深")
        vtype = self.read_u8()

        if vtype == _VA_NULL:
            return vtype, None
        if vtype == _VA_LIST:
            items: list[Any] = []
            for _ in range(_MAX_LIST_ITEMS):
                if self.peek_u8() == _VA_NULL:
                    self.read_u8()
                    return vtype, items
                _, item = self.read_value(depth + 1)
                items.append(item)
            raise _DfmParseError("DFM vaList 项数超过上限")
        if vtype == _VA_INT8:
            return vtype, struct.unpack("<b", self.read_bytes(1))[0]
        if vtype == _VA_INT16:
            return vtype, struct.unpack("<h", self.read_bytes(2))[0]
        if vtype == _VA_INT32:
            return vtype, struct.unpack("<i", self.read_bytes(4))[0]
        if vtype == _VA_EXTENDED:
            return vtype, self.read_bytes(10)
        if vtype == _VA_STRING:
            return vtype, self.read_short_str()
        if vtype == _VA_IDENT:
            return vtype, self.read_short_str()
        if vtype == _VA_FALSE:
            return vtype, False
        if vtype == _VA_TRUE:
            return vtype, True
        if vtype == _VA_BINARY:
            length = struct.unpack("<I", self.read_bytes(4))[0]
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
        if vtype == _VA_LSTRING:
            length = struct.unpack("<I", self.read_bytes(4))[0]
            return vtype, self.read_bytes(length).decode("utf-8", errors="replace")
        if vtype == _VA_NIL:
            return vtype, None
        if vtype == _VA_COLLECTION:
            items_coll: list[dict[str, Any]] = []
            for _ in range(_MAX_COLLECTION_ITEMS):
                tag = self.peek_u8()
                if tag == _VA_NULL:
                    self.read_u8()
                    return vtype, items_coll
                # 可选集合项序号（vaInt8 / vaInt16 / vaInt32）
                if tag in (_VA_INT8, _VA_INT16, _VA_INT32):
                    self.read_value(depth + 1)
                if self.read_u8() != _VA_LIST:
                    raise _DfmParseError("DFM vaCollection 项缺少 vaList 标记")
                props: dict[str, Any] = {}
                for _p in range(_MAX_PROPS_PER_COMPONENT):
                    if self.peek_u8() == 0:
                        self.read_u8()
                        break
                    p_name = self.read_short_str()
                    _, p_val = self.read_value(depth + 1)
                    props[p_name] = p_val
                items_coll.append(props)
            raise _DfmParseError("DFM vaCollection 项数超过上限")
        if vtype == _VA_SINGLE:
            return vtype, struct.unpack("<f", self.read_bytes(4))[0]
        if vtype == _VA_CURRENCY:
            return vtype, struct.unpack("<q", self.read_bytes(8))[0]
        if vtype == _VA_DATE:
            return vtype, struct.unpack("<d", self.read_bytes(8))[0]
        if vtype == _VA_WSTRING:
            char_count = struct.unpack("<I", self.read_bytes(4))[0]
            return vtype, self.read_bytes(char_count * 2).decode("utf-16-le", errors="replace")
        if vtype == _VA_INT64:
            return vtype, struct.unpack("<q", self.read_bytes(8))[0]
        if vtype == _VA_UTF8STRING:
            byte_len = struct.unpack("<I", self.read_bytes(4))[0]
            return vtype, self.read_bytes(byte_len).decode("utf-8", errors="replace")
        if vtype == _VA_DOUBLE:
            return vtype, struct.unpack("<d", self.read_bytes(8))[0]

        raise _DfmParseError(f"未知的 DFM TValueType：{vtype}")


def parse_dfm_bytes(data: bytes) -> dict[str, object]:
    """解析二进制 Delphi DFM（``TPF0``）字节流。

    提取根窗体类名、组件名称与类型（最多 512 个）及 ``OnClick``/``OnCreate`` 等事件处理器。
    """

    warnings: list[str] = []
    if len(data) < 6 or not data.startswith(_DFM_MAGIC):
        return {
            "valid": False,
            "root_class": None,
            "root_name": None,
            "component_count": 0,
            "components": [],
            "event_handlers": [],
            "truncated": False,
            "bytes_consumed": 0,
            "warnings": ["输入数据缺少 TPF0 二进制 DFM 魔数"],
        }

    reader = _DfmReader(data)
    reader.pos = 4  # 跳过 TPF0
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

        # 可选 TFilerFlags 前缀字节（0xF0..0xFF）
        prefix = reader.peek_u8()
        if (prefix & 0xF0) == 0xF0:
            flags = reader.read_u8() & 0x0F
            if flags & 0x02:  # ffChildPos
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
            if (
                _EVENT_PROP_RE.match(prop_name)
                and vtype in (_VA_IDENT, _VA_STRING, _VA_LSTRING, _VA_UTF8STRING)
                and isinstance(val, str)
                and val
            ):
                events[prop_name] = val
                event_handlers.append(
                    {
                        "component": comp_name,
                        "class_name": class_name,
                        "event": prop_name,
                        "handler": val,
                    }
                )
        else:
            raise _DfmParseError("DFM 单个组件属性数超过上限")

        components.append(
            {
                "name": comp_name,
                "class_name": class_name,
                "parent": parent_name,
                "events": events,
            }
        )

        # 子组件列表，以 0x00 终止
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

    valid = len(components) > 0
    root_class = str(components[0]["class_name"]) if valid else None
    root_name = str(components[0]["name"]) if valid else None
    return {
        "valid": valid,
        "root_class": root_class,
        "root_name": root_name,
        "component_count": len(components),
        "components": components,
        "event_handlers": event_handlers,
        "truncated": truncated,
        "bytes_consumed": reader.pos if valid else 0,
        "warnings": warnings,
    }


def _extract_pe_section_names(data: bytes) -> list[str]:
    """轻量读取 PE 节名列表，不依赖外部库，畸形文件返回空列表。"""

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
        raw_name = data[off : off + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", errors="ignore")
        if name:
            names.append(name)
    return names


def detect_delphi_in_pe_bytes(data: bytes, *, max_forms: int = 20) -> dict[str, object]:
    """扫描 PE 字节中的 ``TPF0`` 二进制 DFM 窗体、Delphi 编译器标记与特征节名。"""

    max_forms = max(0, int(max_forms))
    warnings: list[str] = []

    sample = data[:_MARKER_SCAN_LIMIT]
    compiler_markers = [label for label, needle in _COMPILER_MARKERS if needle in sample]

    section_names = _extract_pe_section_names(data)
    delphi_sections = [name for name in section_names if name in _DELPHI_SECTION_NAMES]

    forms: list[dict[str, object]] = []
    all_events: list[dict[str, object]] = []
    forms_truncated = False

    search_pos = 0
    while True:
        idx = data.find(_DFM_MAGIC, search_pos)
        if idx < 0:
            break
        parsed = parse_dfm_bytes(data[idx:])
        if parsed["valid"]:
            if len(forms) >= max_forms:
                forms_truncated = True
                _add_warning(warnings, f"Delphi DFM 窗体列表已截断至 {max_forms} 个")
                break
            form_entry: dict[str, object] = {
                "offset": idx,
                "root_class": parsed["root_class"],
                "root_name": parsed["root_name"],
                "component_count": parsed["component_count"],
                "components": parsed["components"],
                "event_handlers": parsed["event_handlers"],
                "truncated": parsed["truncated"],
            }
            forms.append(form_entry)
            for ev in parsed["event_handlers"]:
                if isinstance(ev, dict):
                    all_events.append(
                        {
                            "form": parsed["root_name"] or parsed["root_class"],
                            **ev,
                        }
                    )
            consumed = int(parsed["bytes_consumed"] or 0)
            search_pos = idx + max(consumed, 4)
        else:
            search_pos = idx + 4

    has_strong_marker = bool(set(compiler_markers) & _STRONG_MARKERS)
    has_code_data = "CODE" in delphi_sections and "DATA" in delphi_sections
    is_delphi = bool(forms) or has_strong_marker or (has_code_data and bool(compiler_markers))

    return {
        "is_delphi": is_delphi,
        "compiler_markers": compiler_markers,
        "delphi_sections": delphi_sections,
        "forms": forms,
        "forms_truncated": forms_truncated,
        "event_handlers": all_events,
        "warnings": warnings,
    }
