from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools._address import parse_address
from ghidra_mcp.tools.listing import register_listing_tools
from ghidra_mcp.tools.navigation import ToolInputError, register_navigation_tools
from ghidra_mcp.tools.unidbg_plugin_tools import _resolve_target_and_sha


class _FakeAddr:
    def __init__(self, offset: int, space: str = "ram") -> None:
        self._offset = offset
        self._space = space

    def getOffset(self) -> int:
        return self._offset

    def getAddressSpace(self) -> str:
        return self._space

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self._offset + delta, self._space)

    def subtract(self, other: _FakeAddr) -> int:
        return self._offset - other._offset

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddr) and self._offset == other._offset and self._space == other._space

    def __str__(self) -> str:
        return f"{self._offset:x}"


class _FakeSpace:
    def __init__(self, name: str = "ram") -> None:
        self._name = name

    def getAddress(self, offset: int) -> _FakeAddr:
        return _FakeAddr(int(offset), self._name)


class _FakeFactory:
    def getDefaultAddressSpace(self) -> _FakeSpace:
        return _FakeSpace("ram")

    def getAddressSpace(self, name: str) -> _FakeSpace | None:
        return _FakeSpace(name) if name in ("ram", "code") else None


class _FakeIns:
    def __init__(self, offset: int, mnemonic: str = "ret") -> None:
        self._addr = _FakeAddr(offset)
        self._mnemonic = mnemonic

    def getAddress(self) -> _FakeAddr:
        return self._addr

    def getLength(self) -> int:
        return 4

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getNumOperands(self) -> int:
        return 0

    def getBytes(self) -> bytes:
        return b"\xc0\x03\x5f\xd6"

    def getFlowType(self) -> str:
        return "TERMINATOR"

    def __str__(self) -> str:
        return self._mnemonic


class _FakeListing:
    def __init__(self, ins_map: dict[int, _FakeIns]) -> None:
        self._ins_map = ins_map

    def getInstructionAt(self, addr: _FakeAddr) -> _FakeIns | None:
        return self._ins_map.get(addr.getOffset())

    def getInstructions(self, *args: Any) -> list[_FakeIns]:
        if len(args) == 2:
            start = args[0].getOffset()
            return [ins for off, ins in sorted(self._ins_map.items()) if off >= start]
        return [ins for _, ins in sorted(self._ins_map.items())]


class _FakeApi:
    def __init__(self, ins_map: dict[int, _FakeIns] | None = None, *, with_factory: bool = True) -> None:
        self._listing = _FakeListing(ins_map or {})
        self._with_factory = with_factory
        self._program = SimpleNamespace(
            getAddressFactory=(lambda: _FakeFactory()) if with_factory else (lambda: None),
            getListing=lambda: self._listing,
            getMemory=lambda: SimpleNamespace(getBlock=lambda _a: None),
        )

    def getCurrentProgram(self) -> Any:
        return self._program

    def toAddr(self, value: Any) -> _FakeAddr | None:
        # 模拟 JPype 对超过 32 位有符号整数的 Java int 溢出行为
        if isinstance(value, int) and value > 0x7FFFFFFF:
            raise OverflowError("Cannot convert value to Java int")
        if isinstance(value, str):
            raw = value.strip()
            if ":" in raw:
                space, _, rest = raw.rpartition(":")
                return _FakeAddr(int(rest, 16), space)
            return _FakeAddr(int(raw, 16))
        return _FakeAddr(int(value))


class _FakeWorkspace:
    def __init__(self, api: _FakeApi) -> None:
        self._api = api

    def get(self, program_id: str) -> _FakeApi:
        return self._api


def test_parse_address_64bit_int_does_not_misparsed_as_decimal_hex_or_overflow() -> None:
    api_with_factory = _FakeApi(with_factory=True)
    addr = parse_address(api_with_factory, 0x103668BFC)
    assert addr.getOffset() == 0x103668BFC

    # 无 AddressFactory 回退到 toAddr 时也不能把大 int 直接传给 32-bit Java int 重载
    api_no_factory = _FakeApi(with_factory=False)
    addr2 = parse_address(api_no_factory, 0x103668BFC)
    assert addr2.getOffset() == 0x103668BFC

    assert parse_address(api_with_factory, "0x103668bfc").getOffset() == 0x103668BFC
    assert parse_address(api_with_factory, "103668bfc").getOffset() == 0x103668BFC
    assert parse_address(api_with_factory, "ram:0x103668bfc").getOffset() == 0x103668BFC

    with pytest.raises(ToolInputError):
        parse_address(api_with_factory, True)
    with pytest.raises(ToolInputError):
        parse_address(api_with_factory, -1)
    with pytest.raises(ToolInputError):
        parse_address(api_with_factory, "")


def test_disassemble_range_accepts_64bit_int_address() -> None:
    ins_map = {
        0x103668BFC: _FakeIns(0x103668BFC, "stp"),
        0x103668C00: _FakeIns(0x103668C00, "ret"),
    }
    api = _FakeApi(ins_map)
    reg = ToolRegistry()
    register_navigation_tools(reg, _FakeWorkspace(api))

    res = reg.get("disassemble_range").handler(program_id="p1", address=0x103668BFC, length=8)
    assert res["bytes_disassembled"] == 8
    assert res["count"] == 2
    assert res["instructions"][0]["address"] == "103668bfc"
    assert res["instructions"][1]["address"] == "103668c00"


def test_instructions_list_accepts_64bit_int_and_rejects_end_addr_in_offset_cleanly() -> None:
    ins_map = {
        0x103668BFC: _FakeIns(0x103668BFC, "stp"),
        0x103668C00: _FakeIns(0x103668C00, "ret"),
    }
    api = _FakeApi(ins_map)
    reg = ToolRegistry()
    register_listing_tools(reg, _FakeWorkspace(api))
    fn = reg.get("instructions_list").handler

    # 64 位 int 地址不再触发 OverflowError
    ok = fn("p1", 0x103668BFC, 0, 10)
    assert len(ok["instructions"]) == 2
    assert ok["instructions"][0]["address"] == "103668bfc"

    # 把结束地址误传到第 3 参数 offset 时给出清晰的 ToolInputError，而非裸 TypeError
    with pytest.raises(ToolInputError) as exc_info:
        fn("p1", "0x103668bfc", "0x103668c30")
    assert "offset" in str(exc_info.value)
    assert "disassemble_range" in str(exc_info.value)


def test_unidbg_resolve_target_by_sha256(tmp_path: Path) -> None:
    blob = tmp_path / "discover.app_discover"
    blob.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    stored = SimpleNamespace(
        file_id="056f1d2ef30d422c8d26cb2d3937c11d",
        name="discover.app_discover",
        sha256="3f54f41aca90535c1380188c00000000000000000000000000000000000b1975",
        parent_file_id=None,
        member=None,
    )

    class _FakeStore:
        root = tmp_path

        def list(self) -> list[Any]:
            return [stored]

        def get(self, fid: str) -> Any:
            assert fid == stored.file_id
            return stored

        def blob_path(self, fid: str) -> Path:
            assert fid == stored.file_id
            return blob

    plugin = SimpleNamespace(config=SimpleNamespace(files_mount="/files"))
    resolved = _resolve_target_and_sha(
        plugin=plugin,
        workspace=None,
        file_store=_FakeStore(),
        target=None,
        file_id=None,
        program_id=None,
        sha256=stored.sha256,
    )
    assert resolved.target == f"/files/{stored.file_id}/data/{stored.name}"
    assert resolved.sha256 == stored.sha256
    assert resolved.local_path == blob
