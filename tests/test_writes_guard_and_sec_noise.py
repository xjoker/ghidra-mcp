"""function_create 段权限/指令对齐守卫与 security_scan 通用误报降噪测试。"""

from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from ghidra_mcp import security
from ghidra_mcp.jni import Block
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.security_rules import (
    default_confidence,
    denoise_finding,
    is_demangler_symbol,
    is_ptrace_enum_noise,
)
from ghidra_mcp.tools import triage, writes
from ghidra_mcp.tools.navigation import ToolInputError


# ---- function_create 守卫测试 --------------------------------------------------------------------


class _FakeOffsetAddress:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def __str__(self) -> str:
        return f"{self._offset:08x}"


@dataclass
class _FakeMemoryBlock:
    name: str
    initialized: bool = True
    read: bool = True
    write: bool = False
    execute: bool = True

    def getName(self) -> str:
        return self.name

    def isInitialized(self) -> bool:
        return self.initialized

    def isRead(self) -> bool:
        return self.read

    def isWrite(self) -> bool:
        return self.write

    def isExecute(self) -> bool:
        return self.execute


class _GuardedProgram:
    def __init__(
        self,
        *,
        blocks: dict[int, _FakeMemoryBlock | None] | None = None,
        alignment: int | None = None,
    ) -> None:
        self._blocks = blocks
        self._alignment = alignment
        self.events: list[tuple[object, ...]] = []
        self.undo_name: str | None = None

    def startTransaction(self, description: str) -> int:
        self.events.append(("start", description))
        return len(self.events)

    def endTransaction(self, transaction_id: int, commit: bool) -> None:
        self.events.append(("end", transaction_id, commit))
        if commit:
            self.undo_name = str(self.events[transaction_id - 1][1])

    def canUndo(self) -> bool:
        return self.undo_name is not None

    def getUndoName(self) -> str:
        return self.undo_name or ""

    def undo(self) -> None:
        self.events.append(("undo", self.undo_name))
        self.undo_name = None

    def getMemory(self) -> SimpleNamespace:
        blocks = self._blocks or {}
        return SimpleNamespace(getBlock=lambda addr: blocks.get(addr.getOffset()))

    def getLanguage(self) -> SimpleNamespace:
        if self._alignment is None:
            return SimpleNamespace()
        return SimpleNamespace(getInstructionAlignment=lambda: self._alignment)


class _GuardedAPI:
    def __init__(self, program: _GuardedProgram) -> None:
        self.program = program
        self.create_called = False
        self.disassemble_called = False

    def getCurrentProgram(self) -> _GuardedProgram:
        return self.program

    def toAddr(self, address: str) -> _FakeOffsetAddress:
        return _FakeOffsetAddress(int(address, 16))

    def getFunctionAt(self, _address: object) -> None:
        return None

    def getFunctionContaining(self, _address: object) -> None:
        return None

    def disassemble(self, _address: object) -> bool:
        self.disassemble_called = True
        return True

    def createFunction(self, address: _FakeOffsetAddress, name: str) -> SimpleNamespace:
        self.create_called = True
        return SimpleNamespace(
            getName=lambda: name,
            getEntryPoint=lambda: str(address),
        )


def _register_function_create(api: _GuardedAPI):
    workspace = SimpleNamespace(
        get=lambda _pid: api,
        save=lambda _pid, **_kwargs: None,
    )
    registry = ToolRegistry()
    writes.register_write_tools(registry, workspace)
    return {tool.name: tool.handler for tool in registry.enabled_tools()}["function_create"]


def test_function_create_rejects_unmapped_address() -> None:
    program = _GuardedProgram(blocks={}, alignment=4)
    api = _GuardedAPI(program)
    fn_create = _register_function_create(api)

    with pytest.raises(ToolInputError, match="未映射|已映射内存段"):
        fn_create("p", "0xdead0000", "bad_fn")

    assert not api.create_called
    assert not api.disassemble_called
    assert program.events == []


def test_function_create_rejects_non_executable_data_block() -> None:
    rodata = _FakeMemoryBlock(".rodata", initialized=True, read=True, write=False, execute=False)
    program = _GuardedProgram(blocks={0x10002000: rodata}, alignment=4)
    api = _GuardedAPI(program)
    fn_create = _register_function_create(api)

    with pytest.raises(ToolInputError, match=r"\.rodata.*rwx=r--"):
        fn_create("p", "0x10002000", "data_fn")

    assert not api.create_called
    assert not api.disassemble_called
    assert program.events == []


def test_function_create_rejects_uninitialized_block() -> None:
    bss = _FakeMemoryBlock(".bss", initialized=False, read=True, write=True, execute=True)
    program = _GuardedProgram(blocks={0x10004000: bss}, alignment=4)
    api = _GuardedAPI(program)
    fn_create = _register_function_create(api)

    with pytest.raises(ToolInputError, match=r"\.bss.*未初始化"):
        fn_create("p", "0x10004000", "bss_fn")

    assert not api.create_called
    assert program.events == []


def test_function_create_rejects_misaligned_arm64_address() -> None:
    text = _FakeMemoryBlock("__text", initialized=True, read=True, write=False, execute=True)
    program = _GuardedProgram(blocks={0x10001002: text}, alignment=4)
    api = _GuardedAPI(program)
    fn_create = _register_function_create(api)

    with pytest.raises(ToolInputError, match="4 字节对齐"):
        fn_create("p", "0x10001002", "unaligned_fn")

    assert not api.create_called
    assert program.events == []


def test_function_create_allows_aligned_exec_arm64_and_unaligned_x86() -> None:
    text = _FakeMemoryBlock("__text", initialized=True, read=True, write=False, execute=True)

    arm64_api = _GuardedAPI(_GuardedProgram(blocks={0x10001004: text}, alignment=4))
    arm64_create = _register_function_create(arm64_api)
    assert arm64_create("p", "0x10001004", "ok_arm64") == {
        "name": "ok_arm64",
        "entry_point": "10001004",
    }
    assert arm64_api.create_called

    x86_api = _GuardedAPI(_GuardedProgram(blocks={0x00401001: text}, alignment=1))
    x86_create = _register_function_create(x86_api)
    assert x86_create("p", "0x00401001", "ok_x86") == {
        "name": "ok_x86",
        "entry_point": "00401001",
    }
    assert x86_api.create_called


# ---- security_scan 通用误报降噪测试 --------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "PTRACE_EVENT_SECCOMP",
        "PTRACE_EVENT_FORK",
        "PTRACE_GETREGS",
        "PTRACE_GET_SYSCALL_INFO",
        "PTRACE_SETREGSET",
        "PTRACE_PEEKDATA",
        "PTRACE_POKEDATA",
        "PTRACE_O_TRACESYSGOOD",
    ],
)
def test_ptrace_enum_tables_downgraded_to_info_weak(text: str) -> None:
    assert is_ptrace_enum_noise(text) is True
    severity, confidence, detail = denoise_finding("anti_debug.ptrace", "medium", text)
    assert severity == "info"
    assert confidence == "WEAK"
    assert detail is not None and "ptrace" in detail


@pytest.mark.parametrize(
    "rule_id, severity, evidence",
    [
        ("anti_debug.ptrace", "medium", "_ptrace (libSystem)"),
        ("anti_debug.ptrace", "medium", "ptrace (libc.so.6)"),
        ("anti_debug.ptrace_deny_attach", "high", "_ptrace (libSystem)"),
        ("anti_debug.syscall", "low", "syscall(SYS_ptrace)"),
        ("anti_debug.ptrace", "medium", "PTRACE_TRACEME"),
    ],
)
def test_real_ptrace_and_anti_debug_keep_full_severity(
    rule_id: str, severity: str, evidence: str
) -> None:
    assert is_ptrace_enum_noise(evidence) is False
    new_sev, confidence, detail = denoise_finding(rule_id, severity, evidence)
    assert new_sev == severity
    assert confidence == default_confidence(severity)
    assert detail is None


@pytest.mark.parametrize(
    "symbol",
    [
        "__cxa_demangle",
        "___cxa_demangle",
        "itanium_demangle::AbstractNode",
        "_ZN16itanium_demangle12AbstractNodeE",
        "swift_demangle_getDemangledName",
        "cplus_demangle_v3",
    ],
)
def test_demangler_symbols_downgrade_findings_with_note(symbol: str) -> None:
    assert is_demangler_symbol(symbol) is True
    sev, conf, detail = denoise_finding(
        "secrets.high_entropy",
        "low",
        "AbCdEfGhIjKlMnOpQrStUvWx01234567",
        detail="块 .rodata",
        enclosing_symbols=(symbol,),
    )
    assert sev == "info"
    assert conf == "WEAK"
    assert detail is not None and "demangler" in detail and "块 .rodata" in detail


def test_shared_finding_referenced_by_demangler_and_app_code_is_not_downgraded() -> None:
    sev, conf, detail = denoise_finding(
        "weak_crypto.md5",
        "medium",
        "MD5",
        referenced_functions=("__cxa_demangle", "verify_license_signature"),
    )
    assert sev == "medium"
    assert conf == "LIKELY"
    assert detail is None


def test_generic_xor_or_high_entropy_blob_outside_demangler_not_suppressed() -> None:
    sev, conf, detail = denoise_finding(
        "secrets.high_entropy",
        "low",
        "x9K2mP7qR4tV8wZ1bN5cF3hJ6lS0dG",
        enclosing_symbols=("unpack_xor_payload",),
        referenced_functions=("unpack_xor_payload",),
    )
    assert sev == "low"
    assert conf == "SUSPECT"
    assert detail is None


def test_security_scan_end_to_end_downgrades_demangler_and_keeps_real_ptrace(monkeypatch) -> None:
    # 构造两个发现：
    # 1) .rodata 中仅被 itanium_demangle 引用的明文 URL（medium -> 降噪为 info/WEAK）
    # 2) 真实 ptrace 导入（保持 medium/LIKELY）
    rodata_bytes = b"\x00http://demangler-table.example.org/spec\x00"
    url_addr = 0x2000 + 1

    demangler_fn = SimpleNamespace(
        getName=lambda: "_ZN16itanium_demangle9parseTypeEv",
        getEntryPoint=lambda: "00001000",
        isThunk=lambda: False,
    )
    ptrace_caller = SimpleNamespace(
        getName=lambda: "check_debugger",
        getEntryPoint=lambda: "00001200",
        isThunk=lambda: False,
    )

    ptrace_sym = SimpleNamespace(
        getReferences=lambda: [SimpleNamespace(getFromAddress=lambda: "00001210")],
    )
    ptrace_loc = SimpleNamespace(
        getLabel=lambda: "_ptrace",
        getLibraryName=lambda: "libSystem.B.dylib",
        getAddress=lambda: "00003000",
        getExternalSpaceAddress=lambda: None,
        getSymbol=lambda: ptrace_sym,
    )

    def get_refs_to(target: object):
        if str(target) == f"{url_addr:08x}":
            return [SimpleNamespace(getFromAddress=lambda: "00001020")]
        return []

    def get_fn_containing(addr: object):
        if str(addr) == "00001020":
            return demangler_fn
        if str(addr) == "00001210":
            return ptrace_caller
        return None

    program = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getDefaultPointerSize=lambda: 8,
        getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=get_fn_containing),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=get_refs_to,
            hasReferencesTo=lambda _a: False,
        ),
        getListing=lambda: SimpleNamespace(
            getDataContaining=lambda _a: None,
            getInstructionAt=lambda _a: None,
        ),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}"),
            getAddress=lambda text: text,
        ),
    )

    workspace = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: program),
        analysis_state=lambda _pid: {"analysis_profile": "full"},
    )
    registry = ToolRegistry()
    triage.register_triage_tools(registry, workspace, SimpleNamespace(active_job_for=lambda _: None))
    scan = {tool.name: tool.handler for tool in registry.enabled_tools()}["security_scan"]

    monkeypatch.setattr(triage, "_imports", lambda _p: iter([ptrace_loc]))
    monkeypatch.setattr(
        triage,
        "_load_memory_image",
        lambda _p, **_kw: SimpleNamespace(
            blocks=[Block("__cstring", 0x2000, rodata_bytes, False)],
            skipped_blocks=0,
            skipped_bytes=0,
        ),
    )

    report = scan("p")
    by_rule = {item["rule"]: item for item in report["findings"]}

    assert by_rule["anti_debug.ptrace"]["severity"] == "medium"
    assert by_rule["anti_debug.ptrace"]["confidence"] == "LIKELY"

    assert by_rule["network.cleartext_url"]["severity"] == "info"
    assert by_rule["network.cleartext_url"]["confidence"] == "WEAK"
    assert "demangler" in (by_rule["network.cleartext_url"]["detail"] or "")

    # 降噪后排序：medium 应排在被降级的 info 之前，且 summary 同步更新
    assert [item["rule"] for item in report["findings"]] == [
        "anti_debug.ptrace",
        "network.cleartext_url",
    ]
    assert report["summary"]["by_severity"] == {"medium": 1, "info": 1}
