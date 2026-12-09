"""Unit tests for cross-architecture Linux syscall resolution and os_helpers tool."""

from __future__ import annotations

import pytest

from ghidra_mcp.linux_syscalls import (
    SYSCALL_TABLES,
    detect_arch,
    lookup_syscall,
    resolve_syscalls,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.os_helpers import register_os_helper_tools


class FakeFunction:
    def __init__(self, name: str, entry: str) -> None:
        self._name = name
        self._entry = entry

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> str:
        return self._entry


class FakeSymbol:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class FakeInstruction:
    def __init__(
        self,
        address: str,
        mnemonic: str,
        operands: list[str] | None = None,
        *,
        flows: list[str] | None = None,
    ) -> None:
        self._address = address
        self._mnemonic = mnemonic
        self._operands = list(operands or [])
        self._flows = list(flows or [])
        self._prev: FakeInstruction | None = None

    def getAddress(self) -> str:
        return self._address

    def getMnemonicString(self) -> str:
        return self._mnemonic

    def getNumOperands(self) -> int:
        return len(self._operands)

    def getDefaultOperandRepresentation(self, index: int) -> str:
        return self._operands[index]

    def getFlows(self) -> list[str]:
        return list(self._flows)

    def getPrevious(self) -> FakeInstruction | None:
        return self._prev

    def __str__(self) -> str:
        if not self._operands:
            return self._mnemonic
        return f"{self._mnemonic} {', '.join(self._operands)}"


class FakeListing:
    def __init__(self, instructions: list[FakeInstruction]) -> None:
        self._instructions = instructions

    def getInstructions(self, forward: bool = True) -> list[FakeInstruction]:
        return list(self._instructions) if forward else list(reversed(self._instructions))


class FakeFunctionManager:
    def __init__(
        self,
        addr_to_func: dict[str, FakeFunction] | None = None,
        at_map: dict[str, FakeFunction] | None = None,
    ) -> None:
        self._addr_to_func = dict(addr_to_func or {})
        self._at_map = dict(at_map or {})

    def getFunctionContaining(self, addr: str) -> FakeFunction | None:
        return self._addr_to_func.get(str(addr))

    def getFunctionAt(self, addr: str) -> FakeFunction | None:
        return self._at_map.get(str(addr))


class FakeSymbolTable:
    def __init__(self, symbols: dict[str, FakeSymbol] | None = None) -> None:
        self._symbols = dict(symbols or {})

    def getPrimarySymbol(self, addr: str) -> FakeSymbol | None:
        return self._symbols.get(str(addr))


class FakeProgram:
    def __init__(
        self,
        language_id: str,
        instructions: list[FakeInstruction],
        *,
        addr_to_func: dict[str, FakeFunction] | None = None,
        at_map: dict[str, FakeFunction] | None = None,
        symbols: dict[str, FakeSymbol] | None = None,
    ) -> None:
        self._language_id = language_id
        for idx in range(1, len(instructions)):
            instructions[idx]._prev = instructions[idx - 1]
        self._listing = FakeListing(instructions)
        self._fm = FakeFunctionManager(addr_to_func=addr_to_func, at_map=at_map)
        self._st = FakeSymbolTable(symbols=symbols)

    def getLanguageID(self) -> str:
        return self._language_id

    def getListing(self) -> FakeListing:
        return self._listing

    def getFunctionManager(self) -> FakeFunctionManager:
        return self._fm

    def getSymbolTable(self) -> FakeSymbolTable:
        return self._st


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self._program


class FakeWorkspace:
    def __init__(self, programs: dict[str, FakeProgram]) -> None:
        self._programs = programs

    def get(self, program_id: str) -> FakeAPI:
        return FakeAPI(self._programs[program_id])


def test_syscall_tables_cover_all_four_architectures() -> None:
    assert set(SYSCALL_TABLES.keys()) == {"x86_64", "x86", "aarch64", "arm"}
    assert lookup_syscall("x86_64", 319) == {
        "number": 319,
        "name": "memfd_create",
        "category": "memory",
    }
    assert lookup_syscall("x86_64", 425)["name"] == "io_uring_setup"  # type: ignore[index]
    assert lookup_syscall("x86_64", 462)["name"] == "mseal"  # type: ignore[index]
    assert lookup_syscall("x86", 11)["name"] == "execve"  # type: ignore[index]
    assert lookup_syscall("aarch64", 279)["name"] == "memfd_create"  # type: ignore[index]
    assert lookup_syscall("arm", 11)["name"] == "execve"  # type: ignore[index]


def test_detect_arch_variants() -> None:
    assert detect_arch(FakeProgram("x86:LE:64:default", [])) == "x86_64"
    assert detect_arch(FakeProgram("x86:LE:32:default", [])) == "x86"
    assert detect_arch(FakeProgram("AARCH64:LE:64:v8A", [])) == "aarch64"
    assert detect_arch(FakeProgram("ARM:LE:32:v7", [])) == "arm"
    assert detect_arch(FakeProgram("MIPS:BE:32:default", [])) == "unknown"


def test_x86_64_mov_and_xor_syscalls() -> None:
    fn = FakeFunction("payload_run", "0x401000")
    insns = [
        FakeInstruction("0x401000", "MOV", ["EAX", "319"]),
        FakeInstruction("0x401005", "SYSCALL"),
        FakeInstruction("0x401007", "XOR", ["EAX", "EAX"]),
        FakeInstruction("0x401009", "SYSCALL"),
    ]
    prog = FakeProgram(
        "x86:LE:64:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    result = resolve_syscalls(prog)
    assert result["arch"] == "x86_64"
    assert result["total"] == 2
    assert result["next_offset"] is None
    items = result["items"]
    assert isinstance(items, list)
    assert items[0] == {
        "address": "0x401005",
        "function": "payload_run",
        "instruction": "SYSCALL",
        "via_wrapper": False,
        "number": 319,
        "name": "memfd_create",
        "category": "memory",
        "confidence": "exact",
    }
    assert items[1] == {
        "address": "0x401009",
        "function": "payload_run",
        "instruction": "SYSCALL",
        "via_wrapper": False,
        "number": 0,
        "name": "read",
        "category": "file",
        "confidence": "exact",
    }


def test_x86_32bit_int_0x80_execve() -> None:
    fn = FakeFunction("spawn_shell", "0x08048100")
    insns = [
        FakeInstruction("0x08048100", "MOV", ["EAX", "11"]),
        FakeInstruction("0x08048105", "INT", ["0x80"]),
        FakeInstruction("0x08048107", "INT", ["0x3"]),  # breakpoint, not syscall
    ]
    prog = FakeProgram(
        "x86:LE:32:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    result = resolve_syscalls(prog)
    assert result["arch"] == "x86"
    assert result["total"] == 1
    item = result["items"][0]  # type: ignore[index]
    assert item["number"] == 11
    assert item["name"] == "execve"
    assert item["category"] == "exec"
    assert item["confidence"] == "exact"
    assert item["via_wrapper"] is False


def test_aarch64_svc_memfd_create() -> None:
    fn = FakeFunction("loader", "0x400500")
    insns = [
        FakeInstruction("0x400500", "MOV", ["x8", "#279"]),
        FakeInstruction("0x400504", "SVC", ["#0"]),
    ]
    prog = FakeProgram(
        "AARCH64:LE:64:v8A",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    result = resolve_syscalls(prog)
    assert result["arch"] == "aarch64"
    assert result["total"] == 1
    item = result["items"][0]  # type: ignore[index]
    assert item["number"] == 279
    assert item["name"] == "memfd_create"
    assert item["category"] == "memory"
    assert item["confidence"] == "exact"
    assert item["via_wrapper"] is False


def test_arm_32bit_eabi_svc_execve() -> None:
    fn = FakeFunction("exec_stage", "0x00010400")
    insns = [
        FakeInstruction("0x00010400", "MOV", ["r7", "#11"]),
        FakeInstruction("0x00010404", "SVC", ["0"]),
    ]
    prog = FakeProgram(
        "ARM:LE:32:v7",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    result = resolve_syscalls(prog)
    assert result["arch"] == "arm"
    assert result["total"] == 1
    item = result["items"][0]  # type: ignore[index]
    assert item["number"] == 11
    assert item["name"] == "execve"
    assert item["category"] == "exec"
    assert item["confidence"] == "exact"
    assert item["via_wrapper"] is False


def test_x86_64_syscall_wrapper_call() -> None:
    fn = FakeFunction("stage2", "0x402000")
    wrapper_fn = FakeFunction("syscall", "0x400200")
    insns = [
        FakeInstruction("0x402000", "MOV", ["EDI", "319"]),
        FakeInstruction("0x402005", "CALL", ["syscall"], flows=["0x400200"]),
    ]
    prog = FakeProgram(
        "x86:LE:64:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
        at_map={"0x400200": wrapper_fn},
    )

    result = resolve_syscalls(prog)
    assert result["total"] == 1
    item = result["items"][0]  # type: ignore[index]
    assert item["via_wrapper"] is True
    assert item["number"] == 319
    assert item["name"] == "memfd_create"
    assert item["category"] == "memory"
    assert item["confidence"] == "exact"


def test_dynamic_unresolved_register_and_barrier() -> None:
    fn = FakeFunction("dispatcher", "0x403000")
    insns = [
        FakeInstruction("0x403000", "MOV", ["EAX", "319"]),
        FakeInstruction("0x403005", "MOV", ["EAX", "[RBP-0x4]"]),
        FakeInstruction("0x403008", "SYSCALL"),
        FakeInstruction("0x403010", "MOV", ["EAX", "59"]),
        FakeInstruction("0x403015", "CALL", ["helper"]),
        FakeInstruction("0x40301a", "SYSCALL"),
    ]
    prog = FakeProgram(
        "x86:LE:64:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    result = resolve_syscalls(prog)
    assert result["total"] == 2
    items = result["items"]
    assert isinstance(items, list)
    for item in items:
        assert item["confidence"] == "unresolved"
        assert item["number"] is None
        assert item["name"] is None
        assert item["category"] is None


def test_contains_filtering_and_pagination() -> None:
    fn = FakeFunction("multi_sys", "0x404000")
    insns = [
        FakeInstruction("0x404000", "MOV", ["EAX", "319"]),
        FakeInstruction("0x404005", "SYSCALL"),
        FakeInstruction("0x404007", "MOV", ["EAX", "59"]),
        FakeInstruction("0x40400c", "SYSCALL"),
        FakeInstruction("0x40400e", "MOV", ["EAX", "321"]),
        FakeInstruction("0x404013", "SYSCALL"),
    ]
    prog = FakeProgram(
        "x86:LE:64:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )

    filtered = resolve_syscalls(prog, contains="memfd")
    assert filtered["total"] == 1
    assert filtered["items"][0]["name"] == "memfd_create"  # type: ignore[index]

    by_category = resolve_syscalls(prog, contains="bpf")
    assert by_category["total"] == 1
    assert by_category["items"][0]["name"] == "bpf"  # type: ignore[index]

    page1 = resolve_syscalls(prog, limit=2, offset=0)
    assert page1["total"] == 3
    assert len(page1["items"]) == 2  # type: ignore[arg-type]
    assert page1["next_offset"] == 2

    page2 = resolve_syscalls(prog, limit=2, offset=2)
    assert page2["total"] == 3
    assert len(page2["items"]) == 1  # type: ignore[arg-type]
    assert page2["next_offset"] is None


def test_os_helpers_tool_registration_and_validation() -> None:
    fn = FakeFunction("entry", "0x405000")
    insns = [
        FakeInstruction("0x405000", "MOV", ["EAX", "319"]),
        FakeInstruction("0x405005", "SYSCALL"),
    ]
    prog = FakeProgram(
        "x86:LE:64:default",
        insns,
        addr_to_func={i.getAddress(): fn for i in insns},
    )
    workspace = FakeWorkspace({"prog-1": prog})
    registry = ToolRegistry()
    register_os_helper_tools(registry, workspace)  # type: ignore[arg-type]

    tool = registry.get("linux_syscalls_list")
    assert tool is not None
    res = tool.handler(program_id="prog-1", contains="memfd")
    assert res["arch"] == "x86_64"
    assert res["total"] == 1
    assert res["items"][0]["name"] == "memfd_create"

    with pytest.raises(ToolInputError):
        tool.handler(program_id="  ")
    with pytest.raises(ToolInputError):
        tool.handler(program_id="prog-1", limit=0)
    with pytest.raises(ToolInputError):
        tool.handler(program_id="prog-1", limit=501)
    with pytest.raises(ToolInputError):
        tool.handler(program_id="prog-1", offset=-1)
