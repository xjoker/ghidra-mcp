from __future__ import annotations

import re
from typing import Any

class ToolInputError(ValueError):
    """客户端参数无效；作为结构化工具错误返回，而不是未预期异常。"""


_HEX_OFFSET_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _to_java_long(offset: int) -> Any:
    """在 JVM 已启动时显式转为 Java long，避免超过 32 位的 Python int 触发 JPype int 溢出。"""

    try:
        import jpype

        if jpype.isJVMStarted():
            return jpype.JLong(offset)
    except Exception:
        pass
    return offset


def address_from_space(api: Any, offset: int, space_name: str | None = None) -> Any | None:
    """通过 AddressFactory / AddressSpace.getAddress(long) 规范化解析地址偏移。"""

    get_program = getattr(api, "getCurrentProgram", None)
    program = get_program() if callable(get_program) else None
    get_factory = getattr(program, "getAddressFactory", None) if program is not None else None
    factory = get_factory() if callable(get_factory) else None
    if factory is None:
        return None
    space = None
    if space_name:
        get_space = getattr(factory, "getAddressSpace", None)
        if callable(get_space):
            try:
                space = get_space(space_name)
            except Exception:
                space = None
    else:
        get_default = getattr(factory, "getDefaultAddressSpace", None)
        if callable(get_default):
            try:
                space = get_default()
            except Exception:
                space = None
    if space is None:
        return None
    get_addr = getattr(space, "getAddress", None)
    if not callable(get_addr):
        return None
    try:
        return get_addr(_to_java_long(offset))
    except Exception:
        try:
            return get_addr(offset)
        except Exception:
            return None


def parse_address(api: Any, value: str | int) -> Any:
    """统一解析地址：同时支持 Python int（含 64 位大地址）与常见字符串格式（0x... / hex / space:hex / 符号）。"""

    if value is None or isinstance(value, bool):
        raise ToolInputError(f"无法解析地址：{value}")

    if isinstance(value, int):
        if value < 0:
            raise ToolInputError(f"无法解析地址：{value}")
        resolved = address_from_space(api, value)
        if resolved is not None:
            return resolved
        address = None
        try:
            address = api.toAddr(f"0x{value:x}")
        except Exception:
            address = None
        if address is None:
            try:
                address = api.toAddr(f"{value:x}")
            except Exception:
                address = None
        if address is None:
            try:
                address = api.toAddr(_to_java_long(value))
            except Exception:
                address = None
        if address is None:
            raise ToolInputError(f"无法解析地址：{value}")
        return address

    raw = str(value).strip()
    if not raw:
        raise ToolInputError(f"无法解析地址：{value}")

    # 规范化常见十六进制形式（0x18ba14 / 18ba14 / 0x0018ba14 / ram:0x18ba14）
    space_name: str | None = None
    hex_part = raw
    if "::" not in raw and ":" in raw:
        prefix, _, rest = raw.rpartition(":")
        if prefix.strip() and rest.strip():
            space_name = prefix.strip()
            hex_part = rest.strip()

    if _HEX_OFFSET_RE.fullmatch(hex_part):
        try:
            offset = int(hex_part, 16)
        except ValueError:
            offset = -1
        if offset >= 0:
            resolved = address_from_space(api, offset, space_name=space_name)
            if resolved is not None:
                return resolved

    try:
        address = api.toAddr(raw)
    except Exception:
        address = None
    if address is None and _HEX_OFFSET_RE.fullmatch(hex_part):
        try:
            offset = int(hex_part, 16)
        except ValueError:
            offset = -1
        if offset >= 0:
            if space_name:
                try:
                    address = api.toAddr(f"{space_name}:{offset:x}")
                except Exception:
                    address = None
            else:
                try:
                    address = api.toAddr(f"{offset:x}")
                except Exception:
                    address = None
                if address is None:
                    try:
                        address = api.toAddr(_to_java_long(offset))
                    except Exception:
                        address = None
    if address is None:
        raise ToolInputError(f"无法解析地址：{value}")
    return address
