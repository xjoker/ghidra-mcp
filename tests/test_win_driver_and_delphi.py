"""Windows 驱动 IOCTL 解码、Delphi DFM 解析及 pe_info sections 集成测试。"""

from __future__ import annotations

from pathlib import Path
import struct
from typing import Any

import pytest

from ghidra_mcp import delphi, win_driver
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.windows import register_windows_tools
from tests.test_pe import _build_pe, _make_import_section


# ---- CTL_CODE 构造辅助 ------------------------------------------------------------------------


def _ctl_code(device_type: int, function: int, method: int, access: int) -> int:
    return ((device_type & 0xFFFF) << 16) | ((access & 0x3) << 14) | ((function & 0xFFF) << 2) | (
        method & 0x3
    )


# ---- DFM 二进制构造辅助 -----------------------------------------------------------------------


def _short_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    assert len(raw) < 256
    return bytes([len(raw)]) + raw


def _dfm_prop_ident(name: str, ident: str) -> bytes:
    return _short_str(name) + bytes([7]) + _short_str(ident)


def _dfm_prop_str(name: str, value: str) -> bytes:
    return _short_str(name) + bytes([6]) + _short_str(value)


def _dfm_prop_int16(name: str, value: int) -> bytes:
    return _short_str(name) + bytes([3]) + struct.pack("<h", value)


def _dfm_prop_bool(name: str, value: bool) -> bytes:
    return _short_str(name) + bytes([9 if value else 8])


def _dfm_component(
    class_name: str,
    comp_name: str,
    props: list[bytes] | None = None,
    children: list[bytes] | None = None,
) -> bytes:
    buf = bytearray()
    buf += _short_str(class_name)
    buf += _short_str(comp_name)
    for prop in props or ():
        buf += prop
    buf.append(0)  # 属性结束
    for child in children or ():
        buf += child
    buf.append(0)  # 子组件结束
    return bytes(buf)


# ---- Ghidra Mock ------------------------------------------------------------------------------


class _Addr:
    def __init__(self, value: int) -> None:
        self.value = value

    def add(self, offset: int) -> _Addr:
        return _Addr(self.value + offset)

    def __str__(self) -> str:
        return f"{self.value:016x}"

    def __hash__(self) -> int:
        return hash(self.value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Addr) and self.value == other.value


class _Scalar:
    def __init__(self, value: int) -> None:
        self._value = value

    def getUnsignedValue(self) -> int:  # noqa: N802
        return self._value & 0xFFFFFFFF


class _Insn:
    def __init__(
        self,
        addr: int,
        mnemonic: str,
        text: str,
        *,
        scalars: list[int] | None = None,
    ) -> None:
        self._addr = _Addr(addr)
        self._mnemonic = mnemonic
        self._text = text
        self._scalars = [_Scalar(v) for v in (scalars or ())]

    def getAddress(self) -> _Addr:  # noqa: N802
        return self._addr

    def getMnemonicString(self) -> str:  # noqa: N802
        return self._mnemonic

    def getNumOperands(self) -> int:  # noqa: N802
        return len(self._scalars)

    def getOpObjects(self, idx: int) -> list[Any]:  # noqa: N802
        return [self._scalars[idx]] if 0 <= idx < len(self._scalars) else []

    def __str__(self) -> str:
        return self._text


class _Ref:
    def __init__(self, to_addr: int) -> None:
        self._to = _Addr(to_addr)

    def getToAddress(self) -> _Addr:  # noqa: N802
        return self._to


class _Data:
    def __init__(self, value: Any) -> None:
        self._value = value

    def getValue(self) -> Any:  # noqa: N802
        return self._value


class _Symbol:
    def __init__(self, name: str, namespace: str = "Global") -> None:
        self._name = name
        self._ns = namespace

    def getName(self) -> str:  # noqa: N802
        return self._name

    def getParentNamespace(self) -> Any:  # noqa: N802
        ns = self._ns

        class _NS:
            def getName(self) -> str:  # noqa: N802
                return ns

        return _NS()


class _Func:
    def __init__(
        self,
        name: str,
        entry: int,
        *,
        insns: list[_Insn] | None = None,
        called: list[_Func] | None = None,
    ) -> None:
        self._name = name
        self._entry = _Addr(entry)
        self.insns = insns or []
        self._called = called or []

    def getName(self) -> str:  # noqa: N802
        return self._name

    def getEntryPoint(self) -> _Addr:  # noqa: N802
        return self._entry

    def getBody(self) -> _Func:  # noqa: N802
        return self

    def getCalledFunctions(self, _monitor: Any = None) -> list[_Func]:  # noqa: N802
        return list(self._called)


class _MockDriverProgram:
    def __init__(
        self,
        *,
        bits: int = 64,
        exec_path: str | None = None,
        image_base: int = 0x140000000,
        functions: list[_Func] | None = None,
        ext_symbols: list[_Symbol] | None = None,
        refs_from: dict[int, list[_Ref]] | None = None,
        strings_at: dict[int, str] | None = None,
        symbols_at: dict[int, _Symbol] | None = None,
    ) -> None:
        self._bits = bits
        self._path = exec_path
        self._base = _Addr(image_base)
        self._funcs = functions or []
        self._func_by_addr = {fn.getEntryPoint().value: fn for fn in self._funcs}
        self._ext_symbols = ext_symbols or []
        self._refs_from = refs_from or {}
        self._strings_at = strings_at or {}
        self._symbols_at = symbols_at or {}

    def getExecutableFormat(self) -> str:  # noqa: N802
        return "Portable Executable (PE)"

    def getExecutablePath(self) -> str | None:  # noqa: N802
        return self._path

    def getImageBase(self) -> _Addr:  # noqa: N802
        return self._base

    def getDefaultPointerSize(self) -> int:  # noqa: N802
        return 8 if self._bits == 64 else 4

    def getFunctionManager(self) -> Any:  # noqa: N802
        funcs = self._funcs
        by_addr = self._func_by_addr

        class _FM:
            def getFunctions(self, _forward: bool = True) -> list[_Func]:  # noqa: N802
                return list(funcs)

            def getFunctionAt(self, addr: _Addr) -> _Func | None:  # noqa: N802
                return by_addr.get(addr.value)

            def getExternalFunctions(self) -> list[Any]:  # noqa: N802
                return []

        return _FM()

    def getSymbolTable(self) -> Any:  # noqa: N802
        ext_syms = self._ext_symbols
        sym_at = self._symbols_at

        class _ST:
            def getExternalSymbols(self) -> list[_Symbol]:  # noqa: N802
                return list(ext_syms)

            def getPrimarySymbol(self, addr: _Addr) -> _Symbol | None:  # noqa: N802
                return sym_at.get(addr.value)

        return _ST()

    def getListing(self) -> Any:  # noqa: N802
        strings_at = self._strings_at

        class _Listing:
            def getInstructions(self, body: _Func, _forward: bool = True) -> list[_Insn]:  # noqa: N802
                return list(body.insns)

            def getDataAt(self, addr: _Addr) -> _Data | None:  # noqa: N802
                val = strings_at.get(addr.value)
                return None if val is None else _Data(val)

            def getDefinedData(self, _forward: bool = True) -> list[_Data]:  # noqa: N802
                return [_Data(v) for v in strings_at.values()]

        return _Listing()

    def getReferenceManager(self) -> Any:  # noqa: N802
        refs_from = self._refs_from

        class _RM:
            def getReferencesFrom(self, addr: _Addr) -> list[_Ref]:  # noqa: N802
                return list(refs_from.get(addr.value, ()))

        return _RM()

    def getMemory(self) -> Any:  # noqa: N802
        class _Mem:
            def getAllFileBytes(self) -> list[Any]:  # noqa: N802
                return []

        return _Mem()


class _FakeWorkspace:
    def __init__(self, program: Any) -> None:
        self._program = program

    def get(self, _program_id: str) -> Any:
        program = self._program

        class _Api:
            def getCurrentProgram(self) -> Any:  # noqa: N802
                return program

        return _Api()

    def source_of(self, _program_id: str) -> dict[str, Any] | None:
        return None


# ---- 1. decode_ctl_code 测试 ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "expected_method"),
    [
        (0, "METHOD_BUFFERED"),
        (1, "METHOD_IN_DIRECT"),
        (2, "METHOD_OUT_DIRECT"),
        (3, "METHOD_NEITHER"),
    ],
)
def test_decode_ctl_code_all_methods(method: int, expected_method: str) -> None:
    code = _ctl_code(0x0022, 0x801, method, 0)
    decoded = win_driver.decode_ctl_code(code)
    assert decoded["ioctl_hex"] == f"0x{code:08x}"
    assert decoded["device_type"] == 0x0022
    assert decoded["device_type_name"] == "FILE_DEVICE_UNKNOWN"
    assert decoded["function_code"] == 0x801
    assert decoded["method"] == method
    assert decoded["method_name"] == expected_method
    assert decoded["access"] == 0
    assert decoded["access_name"] == "FILE_ANY_ACCESS"


@pytest.mark.parametrize(
    ("access", "expected_access"),
    [
        (0, "FILE_ANY_ACCESS"),
        (1, "FILE_READ_ACCESS"),
        (2, "FILE_WRITE_ACCESS"),
        (3, "FILE_READ_WRITE_ACCESS"),
    ],
)
def test_decode_ctl_code_access_and_device_types(access: int, expected_access: str) -> None:
    disk_code = _ctl_code(0x0007, 0x010, 0, access)
    res_disk = win_driver.decode_ctl_code(disk_code)
    assert res_disk["device_type_name"] == "FILE_DEVICE_DISK"
    assert res_disk["access"] == access
    assert res_disk["access_name"] == expected_access

    custom_code = _ctl_code(0x8000, 0x900, 3, access)
    res_custom = win_driver.decode_ctl_code(custom_code)
    assert res_custom["device_type_name"] == "FILE_DEVICE_CUSTOM"
    assert res_custom["function_code"] == 0x900
    assert res_custom["method_name"] == "METHOD_NEITHER"


# ---- 2. inspect_win_driver (WDM / WDF / Minifilter) ------------------------------------------


def test_inspect_win_driver_wdm_x64_gs_wrapper_and_ioctls() -> None:
    ioctl_read = _ctl_code(0x0022, 0x800, 0, 1)  # 0x00226000
    ioctl_write = _ctl_code(0x8000, 0x801, 3, 2)  # 0x8000A007

    cookie_fn = _Func("__security_init_cookie", 0x140001050)
    unload_fn = _Func("DriverUnload", 0x140001300)
    dispatch_fn = _Func(
        "DispatchDeviceControl",
        0x140001200,
        insns=[
            _Insn(0x140001210, "CMP", f"CMP EAX, 0x{ioctl_read:08x}", scalars=[ioctl_read]),
            _Insn(0x140001220, "CMP", f"CMP EAX, 0x{ioctl_write:08x}", scalars=[ioctl_write]),
            # NTSTATUS STATUS_INVALID_DEVICE_REQUEST 应被过滤
            _Insn(0x140001230, "MOV", "MOV EAX, 0xc0000010", scalars=[0xC0000010]),
        ],
    )
    real_entry_fn = _Func(
        "RealDriverEntry",
        0x140001100,
        insns=[
            _Insn(0x140001110, "LEA", "LEA RDX, [0x140003000]"),
            _Insn(0x140001118, "CALL", "CALL IoCreateDevice"),
            _Insn(0x140001120, "LEA", "LEA RDX, [0x140003040]"),
            _Insn(0x140001128, "CALL", "CALL IoCreateSymbolicLink"),
            _Insn(0x140001130, "MOV", "MOV qword ptr [RCX + 0xe0], RAX"),
            _Insn(0x140001138, "MOV", "MOV qword ptr [RCX + 0x70], RAX"),
        ],
    )
    gs_entry_fn = _Func(
        "GsDriverEntry",
        0x140001000,
        called=[cookie_fn, real_entry_fn],
    )

    program = _MockDriverProgram(
        bits=64,
        functions=[gs_entry_fn, cookie_fn, real_entry_fn, dispatch_fn, unload_fn],
        ext_symbols=[
            _Symbol("IoCreateDevice", "ntoskrnl.exe"),
            _Symbol("IoCreateSymbolicLink", "ntoskrnl.exe"),
        ],
        refs_from={
            0x140001110: [_Ref(0x140003000)],
            0x140001118: [_Ref(0x140004000)],
            0x140001120: [_Ref(0x140003040)],
            0x140001128: [_Ref(0x140004008)],
            0x140001130: [_Ref(0x140001200)],
            0x140001138: [_Ref(0x140001200)],
        },
        strings_at={
            0x140003000: r"\Device\VulnDrv",
            0x140003040: r"\DosDevices\VulnDrv",
        },
        symbols_at={
            0x140004000: _Symbol("IoCreateDevice", "ntoskrnl.exe"),
            0x140004008: _Symbol("IoCreateSymbolicLink", "ntoskrnl.exe"),
        },
    )

    res = win_driver.inspect_win_driver(program)
    assert res["is_driver"] is True
    assert res["driver_model"] == "WDM"
    assert res["bits"] == 64
    assert res["driver_entry"] == {
        "name": "RealDriverEntry",
        "address": "0000000140001100",
        "wrapper": "GsDriverEntry",
    }
    assert res["driver_unload"] == {"name": "DriverUnload", "address": "0000000140001300"}
    assert res["device_names"] == [r"\Device\VulnDrv"]
    assert res["symlink_names"] == [r"\DosDevices\VulnDrv"]
    assert {api["api"] for api in res["device_apis"]} == {
        "IoCreateDevice",
        "IoCreateSymbolicLink",
    }
    mj_names = {entry["irp_mj_name"] for entry in res["major_functions"]}
    assert "IRP_MJ_DEVICE_CONTROL" in mj_names
    assert "IRP_MJ_CREATE" in mj_names

    ioctl_hexes = [item["ioctl_hex"] for item in res["ioctls"]]
    assert f"0x{ioctl_read:08x}" in ioctl_hexes
    assert f"0x{ioctl_write:08x}" in ioctl_hexes
    assert "0xc0000010" not in ioctl_hexes


def test_inspect_win_driver_stripped_entry_rva_resolves_driver_entry() -> None:
    ioctl_code = _ctl_code(0x0022, 0x805, 0, 3)
    dispatch_fn = _Func(
        "FUN_140001200",
        0x140001200,
        insns=[_Insn(0x140001210, "CMP", f"CMP EAX, 0x{ioctl_code:08x}", scalars=[ioctl_code])],
    )
    stripped_entry = _Func(
        "FUN_140001000",
        0x140001000,
        insns=[
            _Insn(0x140001010, "MOV", "MOV qword ptr [RCX + 0xe0], RAX"),
        ],
    )
    program = _MockDriverProgram(
        bits=64,
        functions=[stripped_entry, dispatch_fn],
        ext_symbols=[_Symbol("IoCreateDevice", "ntoskrnl.exe")],
        refs_from={0x140001010: [_Ref(0x140001200)]},
    )
    res = win_driver.inspect_win_driver(program, pe_report={"header": {"entry_rva": 0x1000}})
    assert res["is_driver"] is True
    assert res["driver_entry"] == {
        "name": "FUN_140001000",
        "address": "0000000140001000",
        "wrapper": None,
    }
    assert any(item["ioctl_hex"] == f"0x{ioctl_code:08x}" for item in res["ioctls"])


def test_inspect_win_driver_wdf_and_minifilter_models() -> None:
    wdf_ioctl = _ctl_code(0x0022, 0x810, 1, 3)
    wdf_dispatch = _Func(
        "MyEvtIoDeviceControl",
        0x140002000,
        insns=[_Insn(0x140002010, "CMP", f"CMP EDX, 0x{wdf_ioctl:08x}", scalars=[wdf_ioctl])],
    )
    wdf_prog = _MockDriverProgram(
        bits=64,
        functions=[_Func("DriverEntry", 0x140001000), wdf_dispatch],
        ext_symbols=[
            _Symbol("ExAllocatePool", "ntoskrnl.exe"),
            _Symbol("WdfVersionBind", "WDFLDR.SYS"),
        ],
    )
    wdf_res = win_driver.inspect_win_driver(wdf_prog)
    assert wdf_res["driver_model"] == "WDF"
    assert len(wdf_res["ioctls"]) == 1
    assert wdf_res["ioctls"][0]["method_name"] == "METHOD_IN_DIRECT"
    assert wdf_res["ioctls"][0]["access_name"] == "FILE_READ_WRITE_ACCESS"

    # Minifilter 同时导入 ntoskrnl.exe 和 FltRegisterFilter，应识别为 Minifilter
    flt_prog = _MockDriverProgram(
        bits=32,
        functions=[_Func("DriverEntry", 0x00401000)],
        ext_symbols=[
            _Symbol("IoCreateDevice", "ntoskrnl.exe"),
            _Symbol("FltRegisterFilter", "FLTMGR.SYS"),
        ],
    )
    flt_res = win_driver.inspect_win_driver(flt_prog)
    assert flt_res["driver_model"] == "Minifilter"
    assert flt_res["bits"] == 32


# ---- 3. Delphi DFM 解析与 PE 检测测试 ---------------------------------------------------------


def test_parse_dfm_bytes_nested_components_and_events() -> None:
    btn = _dfm_component(
        "TButton",
        "Button1",
        props=[
            _dfm_prop_str("Caption", "Submit"),
            _dfm_prop_int16("Left", 24),
            _dfm_prop_bool("Enabled", True),
            _dfm_prop_ident("OnClick", "Button1Click"),
        ],
    )
    panel = _dfm_component("TPanel", "Panel1", children=[btn])
    form = _dfm_component(
        "TForm1",
        "Form1",
        props=[
            _dfm_prop_str("Caption", "Main Window"),
            _dfm_prop_ident("OnCreate", "FormCreate"),
        ],
        children=[panel],
    )
    dfm_blob = b"TPF0" + form

    parsed = delphi.parse_dfm_bytes(dfm_blob)
    assert parsed["valid"] is True
    assert parsed["root_class"] == "TForm1"
    assert parsed["root_name"] == "Form1"
    assert parsed["component_count"] == 3
    assert parsed["truncated"] is False
    assert parsed["bytes_consumed"] == len(dfm_blob)

    by_name = {c["name"]: c for c in parsed["components"]}
    assert by_name["Form1"]["class_name"] == "TForm1"
    assert by_name["Panel1"]["parent"] == "Form1"
    assert by_name["Button1"]["parent"] == "Panel1"
    assert by_name["Button1"]["events"] == {"OnClick": "Button1Click"}

    assert parsed["event_handlers"] == [
        {
            "component": "Form1",
            "class_name": "TForm1",
            "event": "OnCreate",
            "handler": "FormCreate",
        },
        {
            "component": "Button1",
            "class_name": "TButton",
            "event": "OnClick",
            "handler": "Button1Click",
        },
    ]


def test_parse_dfm_bytes_invalid_and_component_bound() -> None:
    bad = delphi.parse_dfm_bytes(b"NOT_A_DFM")
    assert bad["valid"] is False
    assert bad["component_count"] == 0

    # 超过 512 个组件时必须截断
    children = [_dfm_component("TLabel", f"Label{i}") for i in range(520)]
    big_dfm = b"TPF0" + _dfm_component("TBigForm", "BigForm", children=children)
    res = delphi.parse_dfm_bytes(big_dfm)
    assert res["valid"] is True
    assert res["component_count"] == 512
    assert res["truncated"] is True


def test_detect_delphi_in_pe_bytes() -> None:
    btn = _dfm_component("TButton", "OkBtn", props=[_dfm_prop_ident("OnClick", "OkBtnClick")])
    dfm_blob = b"TPF0" + _dfm_component("TLoginForm", "LoginForm", children=[btn])

    pe_bytes = _build_pe(
        pe64=False,
        sections=[
            ("CODE", b"\x90" * 64 + b"Embarcadero Delphi\x00", 0x60000020),
            ("DATA", b"\x00" * 64, 0xC0000040),
            (".rsrc", b"\x00" * 16 + dfm_blob + b"\x00" * 16, 0x40000040),
        ],
    )
    res = delphi.detect_delphi_in_pe_bytes(pe_bytes)
    assert res["is_delphi"] is True
    assert "Embarcadero" in res["compiler_markers"]
    assert "CODE" in res["delphi_sections"]
    assert "DATA" in res["delphi_sections"]
    assert len(res["forms"]) == 1
    assert res["forms"][0]["root_class"] == "TLoginForm"
    assert res["event_handlers"] == [
        {
            "form": "LoginForm",
            "component": "OkBtn",
            "class_name": "TButton",
            "event": "OnClick",
            "handler": "OkBtnClick",
        }
    ]


# ---- 4. tools/windows.py pe_info sections 集成测试 --------------------------------------------


def test_pe_info_sections_win_driver_delphi_and_dotnet(tmp_path: Path) -> None:
    ioctl_code = _ctl_code(0x0022, 0x802, 0, 0)
    imp_sec, imp_sz = _make_import_section(
        0x2000,
        [("ntoskrnl.exe", ["IoCreateDevice", "IoCreateSymbolicLink"])],
        pe64=True,
    )
    btn = _dfm_component("TButton", "RunBtn", props=[_dfm_prop_ident("OnClick", "RunBtnClick")])
    dfm_blob = b"TPF0" + _dfm_component("TMainForm", "MainForm", children=[btn])

    sample = _build_pe(
        pe64=True,
        subsystem=1,  # native driver
        sections=[
            (".text", b"\x90" * 64, 0x60000020),
            (".idata", imp_sec, 0xC0000040),
            (".rsrc", b"Borland\x00" + dfm_blob, 0x40000040),
        ],
        data_dirs={1: (0x2000, imp_sz)},
    )
    pe_path = tmp_path / "combo.sys"
    pe_path.write_bytes(sample)

    dispatch_fn = _Func(
        "IoctlDispatch",
        0x140001200,
        insns=[_Insn(0x140001204, "CMP", f"CMP ECX, 0x{ioctl_code:08x}", scalars=[ioctl_code])],
    )
    entry_fn = _Func(
        "DriverEntry",
        0x140001000,
        insns=[_Insn(0x140001010, "MOV", "MOV qword ptr [RCX + 0xe0], RAX")],
    )
    program = _MockDriverProgram(
        bits=64,
        exec_path=str(pe_path),
        functions=[entry_fn, dispatch_fn],
        refs_from={0x140001010: [_Ref(0x140001200)]},
    )

    registry = ToolRegistry()
    register_windows_tools(registry, _FakeWorkspace(program))  # type: ignore[arg-type]
    tool = registry.get("pe_info")
    assert tool is not None

    # 请求 win_driver + delphi
    result = tool.handler(program_id="drv1", sections=["win_driver", "delphi"])
    assert result["format"] == "pe"
    assert result["win_driver"]["driver_model"] == "WDM"
    assert result["win_driver"]["ioctls"][0]["ioctl_hex"] == f"0x{ioctl_code:08x}"
    assert result["delphi"]["is_delphi"] is True
    assert result["delphi"]["forms"][0]["root_class"] == "TMainForm"
    assert result["delphi"]["event_handlers"][0]["handler"] == "RunBtnClick"

    # 不请求 sections 时不附带 win_driver / delphi
    base_result = tool.handler(program_id="drv1")
    assert "win_driver" not in base_result
    assert "delphi" not in base_result

    # 非法 section 名应抛 ToolInputError
    with pytest.raises(ToolInputError):
        tool.handler(program_id="drv1", sections=["unknown_section"])


def test_pe_info_auto_enriches_dotnet_when_is_dotnet(tmp_path: Path) -> None:
    clr_header = struct.pack("<IHHIIII", 72, 2, 5, 0x2050, 0x400, 0x00000001, 0x06000001).ljust(
        72, b"\x00"
    )
    dotnet_pe = _build_pe(
        pe64=True,
        sections=[(".text", clr_header, 0x60000020)],
        data_dirs={14: (0x1000, 72)},
    )
    pe_path = tmp_path / "managed.exe"
    pe_path.write_bytes(dotnet_pe)

    program = _MockDriverProgram(bits=64, exec_path=str(pe_path))
    registry = ToolRegistry()
    register_windows_tools(registry, _FakeWorkspace(program))  # type: ignore[arg-type]
    tool = registry.get("pe_info")
    assert tool is not None

    result = tool.handler(program_id="dn1")
    assert result["dotnet"]["is_dotnet"] is True
    assert result["dotnet"]["runtime_version"] == "2.5"
    assert "pinvokes" in result["dotnet"]
    assert "types" in result["dotnet"]
    assert "user_strings" in result["dotnet"]
