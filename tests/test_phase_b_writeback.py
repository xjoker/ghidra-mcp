"""Unit tests for Phase B1: CAS write-back, segment-wise unpack, and persistent PatchJournal."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import search_index
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.patch_journal import PatchJournal
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.writes import register_write_tools


# ---------------------------------------------------------------------------
# Generic synthetic Ghidra mocks (zero sample-specific fixtures)
# ---------------------------------------------------------------------------


class _FakeAddress:
    def __init__(self, offset: int) -> None:
        self._offset = int(offset)

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> _FakeAddress:
        return _FakeAddress(self._offset + int(delta))

    def subtract(self, other: Any) -> int | _FakeAddress:
        if isinstance(other, _FakeAddress):
            return self._offset - other._offset
        return _FakeAddress(self._offset - int(other))

    def getNewAddress(self, offset: int) -> _FakeAddress:
        return _FakeAddress(int(offset))

    def compareTo(self, other: _FakeAddress) -> int:
        return (self._offset > other._offset) - (self._offset < other._offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddress) and self._offset == other._offset

    def __hash__(self) -> int:
        return hash(self._offset)

    def __str__(self) -> str:
        return f"0x{self._offset:x}"


class _FakeSourceInfo:
    def __init__(self, file_offset: int) -> None:
        self._file_offset = file_offset

    def getFileBytesOffset(self) -> int:
        return self._file_offset


class _FakeMemoryBlock:
    def __init__(
        self,
        name: str,
        start: int,
        size: int,
        *,
        initialized: bool = True,
        execute: bool = False,
        read: bool = True,
        write: bool = False,
        file_offset: int | None = None,
        initial_bytes: bytes | None = None,
    ) -> None:
        self._name = name
        self._start = start
        self._size = size
        self._initialized = initialized
        self._execute = execute
        self._read = read
        self._write = write
        self.file_offset = file_offset
        if initialized:
            buf = bytearray(size)
            if initial_bytes:
                buf[: len(initial_bytes)] = initial_bytes[:size]
            self.data: bytearray | None = buf
        else:
            self.data = None

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddress:
        return _FakeAddress(self._start)

    def getEnd(self) -> _FakeAddress:
        return _FakeAddress(self._start + self._size - 1)

    def getSize(self) -> int:
        return self._size

    def isInitialized(self) -> bool:
        return self._initialized

    def isExecute(self) -> bool:
        return self._execute

    def isRead(self) -> bool:
        return self._read

    def isWrite(self) -> bool:
        return self._write

    def contains(self, addr: _FakeAddress) -> bool:
        off = addr.getOffset()
        return self._start <= off < self._start + self._size

    def getSourceInfos(self) -> list[_FakeSourceInfo]:
        if self.file_offset is None:
            return []
        return [_FakeSourceInfo(self.file_offset)]


class _FakeMemory:
    def __init__(self, blocks: list[_FakeMemoryBlock]) -> None:
        self._blocks = list(blocks)
        self.converted_blocks: list[str] = []

    def getBlocks(self) -> list[_FakeMemoryBlock]:
        return list(self._blocks)

    def getBlock(self, addr: _FakeAddress) -> _FakeMemoryBlock | None:
        for blk in self._blocks:
            if blk.contains(addr):
                return blk
        return None

    def convertToInitialized(self, block: _FakeMemoryBlock, init_byte: int = 0) -> _FakeMemoryBlock:
        block._initialized = True
        block.data = bytearray([init_byte & 0xFF] * block._size)
        self.converted_blocks.append(block.getName())
        return block

    def setBytes(self, start: _FakeAddress, data: bytes) -> None:
        blk = self.getBlock(start)
        if blk is None or not blk.isInitialized() or blk.data is None:
            raise RuntimeError("uninitialized or missing block")
        off = start.getOffset() - blk._start
        if off < 0 or off + len(data) > blk._size:
            raise RuntimeError("out of block bounds")
        blk.data[off : off + len(data)] = data

    def read_bytes(self, start: _FakeAddress, length: int) -> bytes:
        blk = self.getBlock(start)
        if blk is None or not blk.isInitialized() or blk.data is None:
            raise RuntimeError("uninitialized or missing block")
        off = start.getOffset() - blk._start
        return bytes(blk.data[off : off + length])


class _FakeCodeUnit:
    def __init__(self, start: int, end: int) -> None:
        self._start = _FakeAddress(start)
        self._end = _FakeAddress(end)

    def getMinAddress(self) -> _FakeAddress:
        return self._start

    def getMaxAddress(self) -> _FakeAddress:
        return self._end


class _FakeListing:
    def __init__(self) -> None:
        self.cleared_ranges: list[tuple[int, int]] = []
        self.comments: dict[tuple[int, str], str | None] = {}
        self.code_units: dict[int, _FakeCodeUnit] = {}

    def getCodeUnitContaining(self, addr: _FakeAddress) -> _FakeCodeUnit | None:
        return self.code_units.get(addr.getOffset())

    def clearCodeUnits(self, start: _FakeAddress, end: _FakeAddress, clear_ctx: bool) -> None:
        del clear_ctx
        self.cleared_ranges.append((start.getOffset(), end.getOffset()))

    def setComment(self, addr: _FakeAddress, comment_type: Any, text: str | None) -> None:
        self.comments[(addr.getOffset(), str(comment_type))] = text


@dataclass
class _FakeReference:
    from_addr: _FakeAddress
    to_addr: _FakeAddress
    ref_type: Any
    source: Any
    op_index: int

    def getFromAddress(self) -> _FakeAddress:
        return self.from_addr

    def getToAddress(self) -> _FakeAddress:
        return self.to_addr

    def getReferenceType(self) -> Any:
        return self.ref_type


class _FakeReferenceManager:
    def __init__(self) -> None:
        self.refs: list[_FakeReference] = []

    def getReferencesFrom(self, addr: _FakeAddress) -> list[_FakeReference]:
        return [r for r in self.refs if r.from_addr == addr]

    def addMemoryReference(
        self,
        from_addr: _FakeAddress,
        to_addr: _FakeAddress,
        ref_type: Any,
        source: Any,
        op_index: int,
    ) -> _FakeReference:
        ref = _FakeReference(from_addr, to_addr, ref_type, source, op_index)
        self.refs.append(ref)
        return ref

    def delete(self, ref: _FakeReference) -> None:
        self.refs.remove(ref)


class _FakeFunction:
    def __init__(self, entry: int, name: str) -> None:
        self._entry = _FakeAddress(entry)
        self._name = name

    def getEntryPoint(self) -> _FakeAddress:
        return self._entry

    def getName(self) -> str:
        return self._name

    def setName(self, new_name: str, source: Any) -> None:
        del source
        self._name = new_name


class _FakeProgram:
    def __init__(self, memory: _FakeMemory, *, image_base: int = 0x100000) -> None:
        self._memory = memory
        self._image_base = _FakeAddress(image_base)
        self._listing = _FakeListing()
        self._ref_mgr = _FakeReferenceManager()
        self.events_history: list[bool] = []
        self.tx_count = 0

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getListing(self) -> _FakeListing:
        return self._listing

    def getReferenceManager(self) -> _FakeReferenceManager:
        return self._ref_mgr

    def getImageBase(self) -> _FakeAddress:
        return self._image_base

    def setEventsEnabled(self, enabled: bool) -> None:
        self.events_history.append(bool(enabled))

    def startTransaction(self, description: str) -> int:
        del description
        self.tx_count += 1
        return self.tx_count

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        del tx_id, commit


class _FakeAPI:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program
        self.functions: dict[int, _FakeFunction] = {}

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, value: str) -> _FakeAddress | None:
        text = str(value).strip()
        if ":" in text:
            text = text.rsplit(":", 1)[-1].strip()
        try:
            return _FakeAddress(int(text, 16))
        except ValueError:
            return None

    def getBytes(self, start: _FakeAddress, length: int) -> bytes:
        return self._program.getMemory().read_bytes(start, length)

    def getFunctionAt(self, addr: _FakeAddress) -> _FakeFunction | None:
        return self.functions.get(addr.getOffset())

    def createFunction(self, addr: _FakeAddress, name: str) -> _FakeFunction:
        fn = _FakeFunction(addr.getOffset(), name)
        self.functions[addr.getOffset()] = fn
        return fn

    def removeFunction(self, fn: _FakeFunction) -> None:
        self.functions.pop(fn.getEntryPoint().getOffset(), None)


class _FakeWorkspace:
    def __init__(self, api: _FakeAPI, *, project_location: Path | None = None) -> None:
        self._api = api
        self.project_location = project_location
        self.save_calls = 0
        self.mirror_invalidations = 0
        self.xref_invalidations = 0

    def get(self, program_id: str) -> _FakeAPI:
        del program_id
        return self._api

    def save(self, program_id: str, **kwargs: Any) -> None:
        del program_id, kwargs
        self.save_calls += 1

    def invalidate_memory_mirror(self, program_id: str) -> None:
        del program_id
        self.mirror_invalidations += 1

    def invalidate_xref_cache(self, program_id: str) -> None:
        del program_id
        self.xref_invalidations += 1


def _build_fixture(tmp_path: Path | None = None) -> tuple[ToolRegistry, _FakeWorkspace, _FakeAPI, _FakeProgram]:
    text_block = _FakeMemoryBlock(
        ".text",
        0x101000,
        0x2000,
        initialized=True,
        execute=True,
        read=True,
        write=False,
        file_offset=0x1000,
        initial_bytes=b"\x1f\x20\x03\xd5" * 16,
    )
    data_block = _FakeMemoryBlock(
        ".data",
        0x110000,
        0x1000,
        initialized=True,
        execute=False,
        read=True,
        write=True,
        file_offset=0x4000,
        initial_bytes=b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44",
    )
    bss_block = _FakeMemoryBlock(
        ".bss",
        0x112000,
        0x1000,
        initialized=False,
        execute=False,
        read=True,
        write=True,
        file_offset=None,
    )
    mem = _FakeMemory([text_block, data_block, bss_block])
    program = _FakeProgram(mem, image_base=0x100000)
    api = _FakeAPI(program)
    ws = _FakeWorkspace(api, project_location=tmp_path)
    reg = ToolRegistry()
    register_write_tools(reg, ws)  # type: ignore[arg-type]
    return reg, ws, api, program


# ---------------------------------------------------------------------------
# PatchJournal tests
# ---------------------------------------------------------------------------


def test_patch_journal_atomic_disk_persistence_and_idempotency(tmp_path: Path) -> None:
    jdir = tmp_path / "patch_journals"
    journal = PatchJournal(jdir)
    plan_hash = PatchJournal.compute_plan_hash("apply_deobfuscation", [{"from_addr": "0x101000", "to_addr": "0x101040"}])
    rec = journal.record_operation(
        "prog_disk_1",
        action="apply_deobfuscation",
        plan_hash=plan_hash,
        generation_before=0,
        generation_after=1,
        added_refs=[{"from_addr": "0x101000", "to_addr": "0x101040", "ref_type": "COMPUTED_JUMP"}],
    )
    assert (jdir / "prog_disk_1.json").is_file()

    # Reload via a fresh PatchJournal instance
    reloaded = PatchJournal(jdir)
    found = reloaded.find_applied_by_plan_hash("prog_disk_1", plan_hash)
    assert found is not None
    assert found["op_id"] == rec["op_id"]
    assert reloaded.has_applied_deobfuscation("prog_disk_1") is True

    reloaded.mark_reverted("prog_disk_1", rec["op_id"])
    assert reloaded.find_applied_by_plan_hash("prog_disk_1", plan_hash) is None
    assert reloaded.has_applied_deobfuscation("prog_disk_1") is False


def test_patch_journal_in_memory_fallback() -> None:
    journal = PatchJournal(None)
    h = PatchJournal.compute_plan_hash("apply_unpack", {"a": 1})
    rec = journal.record_operation(
        "prog_mem_1",
        action="apply_unpack",
        plan_hash=h,
        generation_before=2,
        generation_after=3,
    )
    assert journal.get_operation("prog_mem_1", rec["op_id"]) is not None
    assert journal.find_applied_by_plan_hash("prog_mem_1", h) is not None


# ---------------------------------------------------------------------------
# apply_deobfuscation tests
# ---------------------------------------------------------------------------


def test_apply_deobfuscation_dry_run_cas_idempotency_and_revert(tmp_path: Path) -> None:
    reg, ws, _api, program = _build_fixture(tmp_path)
    pid = "prog_deobf_1"
    apply_deobf = reg.get("apply_deobfuscation").handler
    revert_patch = reg.get("revert_patch").handler

    gen0 = search_index.get_program_generation(pid)

    # 1. dry_run preview does not mutate program or bump generation
    preview = apply_deobf(
        program_id=pid,
        edges=[{"br_addr": "0x101010", "target_addr": "0x101040"}],
        indirect_branches=[{"br_addr": "0x101020", "resolved_targets": ["0x101080", "0x1010c0"]}],
        observed_edges=[{"src": "0x101010", "dst": "0x101040"}],  # duplicate
        expected_generation=gen0,
        dry_run=True,
    )
    assert preview["dry_run"] is True
    assert len(preview["planned_refs"]) == 3
    assert preview["current_generation"] == gen0
    assert program.getReferenceManager().refs == []
    assert ws.save_calls == 0

    # 2. CAS mismatch rejects before mutation
    with pytest.raises(ToolInputError, match="程序代际已变更"):
        apply_deobf(
            program_id=pid,
            edges=[{"br_addr": "0x101010", "target_addr": "0x101040"}],
            expected_generation=gen0 + 99,
        )

    # 3. Pre-existing identical ref is skipped rather than duplicated
    program.getReferenceManager().addMemoryReference(
        _FakeAddress(0x101010), _FakeAddress(0x101040), "COMPUTED_JUMP", "USER_DEFINED", -1
    )

    res = apply_deobf(
        program_id=pid,
        edges=[{"br_addr": "0x101010", "target_addr": "0x101040"}],
        indirect_branches=[{"br_addr": "0x101020", "resolved_targets": ["0x101080", "0x1010c0"]}],
        expected_generation=gen0,
    )
    assert res["ok"] is True
    assert res["applied_refs"] == 2
    assert res["skipped_refs"] == 1
    assert res["generation"] == gen0 + 1
    assert program.events_history == [False, True]
    assert ws.save_calls == 1
    assert len(program.getReferenceManager().refs) == 3

    # 4. Idempotent plan_hash no-op (simulating concurrent agent submitting same plan)
    tx_before = program.tx_count
    save_before = ws.save_calls
    noop = apply_deobf(
        program_id=pid,
        edges=[{"br_addr": "0x101010", "target_addr": "0x101040"}],
        indirect_branches=[{"br_addr": "0x101020", "resolved_targets": ["0x101080", "0x1010c0"]}],
    )
    assert noop["status"] == "noop_already_applied"
    assert noop["op_id"] == res["op_id"]
    assert program.tx_count == tx_before
    assert ws.save_calls == save_before

    # 5. revert_patch removes ONLY the newly added refs, leaving pre-existing ref intact
    rev = revert_patch(program_id=pid, op_id=res["op_id"])
    assert rev["ok"] is True
    assert rev["reverted_refs"] == 2
    assert len(program.getReferenceManager().refs) == 1
    assert program.getReferenceManager().refs[0].from_addr == _FakeAddress(0x101010)

    # 6. Double revert is rejected
    with pytest.raises(ToolInputError, match="已回滚"):
        revert_patch(program_id=pid, op_id=res["op_id"])


# ---------------------------------------------------------------------------
# apply_unpack tests (segment-wise VA translation, .bss init, RegisterNatives, revert)
# ---------------------------------------------------------------------------


def test_apply_unpack_segment_translation_bss_init_natives_and_revert(tmp_path: Path) -> None:
    reg, ws, api, program = _build_fixture(tmp_path)
    pid = "prog_unpack_1"
    apply_unpack = reg.get("apply_unpack").handler
    revert_patch = reg.get("revert_patch").handler

    # Pre-existing function at 0x101100 to test rename & restore
    api.createFunction(_FakeAddress(0x101100), "FUN_00101100")
    # Blocking code unit in .data to verify clearCodeUnits is called
    program.getListing().code_units[0x110000] = _FakeCodeUnit(0x110000, 0x110003)

    # Dynamic segments mapped at emulator base 0x40000000 with non-contiguous Ghidra VAs
    segments = [
        {"name": ".text", "vaddr": "0x40001000", "size": 0x2000, "file_offset": 0x1000},
        {"name": ".data", "vaddr": "0x40010000", "size": 0x1000, "file_offset": 0x4000},
        {"name": ".bss", "vaddr": "0x40020000", "size": 0x1000},  # matched by name
    ]

    gen0 = search_index.get_program_generation(pid)
    res = apply_unpack(
        program_id=pid,
        segments=segments,
        dirty_regions=[
            # .data patch: emu 0x40010000 -> ghidra 0x110000 (file_offset match)
            {"vaddr": "0x40010000", "data_hex": "deadbeef"},
            # .bss patch: emu 0x40020010 -> ghidra 0x112010 (name match, uninitialized -> initialized)
            {"vaddr": "0x40020010", "data_b64": base64.b64encode(b"DECRYPT!").decode("ascii")},
        ],
        registered_natives=[
            # Existing function at emu 0x40001100 -> ghidra 0x101100
            {
                "class": "com/example/Demo",
                "method": "nativeInit",
                "signature": "(I)V",
                "fn_addr": "0x40001100",
            },
            # Missing function in executable .text at emu 0x40001200 -> ghidra 0x101200
            {
                "class": "Lcom/example/Demo;",
                "method": "nativeCompute",
                "signature": "([B)[B",
                "fn_addr": "0x40001200",
            },
            # Non-executable .data address -> must be skipped by executable check
            {
                "class": "com/example/Demo",
                "method": "invalidDataFn",
                "signature": "()V",
                "fn_addr": "0x40010020",
            },
        ],
        module_base="0x40000000",
        expected_generation=gen0,
    )

    assert res["ok"] is True
    assert res["patched_regions"] == 2
    assert res["patched_bytes"] == 12
    assert res["renamed_natives"] == 2
    assert res["generation"] == gen0 + 1

    # Verify .bss was converted to initialized and bytes written at translated VAs
    mem = program.getMemory()
    assert ".bss" in mem.converted_blocks
    assert mem.read_bytes(_FakeAddress(0x110000), 4) == bytes.fromhex("deadbeef")
    assert mem.read_bytes(_FakeAddress(0x112010), 8) == b"DECRYPT!"
    assert (0x110000, 0x110003) in program.getListing().cleared_ranges

    # Verify RegisterNatives rename, create, plate comment, and non-exec skip
    assert api.getFunctionAt(_FakeAddress(0x101100)).getName() == "com_example_Demo_nativeInit"
    assert api.getFunctionAt(_FakeAddress(0x101200)).getName() == "com_example_Demo_nativeCompute"
    assert api.getFunctionAt(_FakeAddress(0x110020)) is None
    assert "JNI RegisterNatives: com/example/Demo.nativeInit(I)V" in (
        program.getListing().comments.get((0x101100, "PLATE")) or ""
    )

    # Verify idempotent no-op on identical resubmission
    noop = apply_unpack(
        program_id=pid,
        segments=segments,
        dirty_regions=[
            {"vaddr": "0x40010000", "data_hex": "deadbeef"},
            {"vaddr": "0x40020010", "data_b64": base64.b64encode(b"DECRYPT!").decode("ascii")},
        ],
        registered_natives=[
            {
                "class": "com/example/Demo",
                "method": "nativeInit",
                "signature": "(I)V",
                "fn_addr": "0x40001100",
            },
            {
                "class": "Lcom/example/Demo;",
                "method": "nativeCompute",
                "signature": "([B)[B",
                "fn_addr": "0x40001200",
            },
            {
                "class": "com/example/Demo",
                "method": "invalidDataFn",
                "signature": "()V",
                "fn_addr": "0x40010020",
            },
        ],
        module_base="0x40000000",
    )
    assert noop["status"] == "noop_already_applied"
    assert noop["op_id"] == res["op_id"]

    # Revert restores original bytes, restores renamed function, and deletes created function
    rev = revert_patch(program_id=pid, op_id=res["op_id"])
    assert rev["ok"] is True
    assert rev["restored_bytes"] == 12
    assert rev["reverted_symbols"] == 2
    assert mem.read_bytes(_FakeAddress(0x110000), 4) == b"\xaa\xbb\xcc\xdd"
    assert mem.read_bytes(_FakeAddress(0x112010), 8) == b"\x00" * 8
    assert api.getFunctionAt(_FakeAddress(0x101100)).getName() == "FUN_00101100"
    assert api.getFunctionAt(_FakeAddress(0x101200)) is None


def test_apply_unpack_rejects_out_of_bounds_target() -> None:
    reg, _ws, _api, _program = _build_fixture(None)
    apply_unpack = reg.get("apply_unpack").handler
    with pytest.raises(ToolInputError, match="未完整落在已映射内存段内"):
        apply_unpack(
            program_id="prog_oob_1",
            dirty_regions=[{"vaddr": "0x99990000", "data_hex": "deadbeef"}],
        )


def test_revert_patch_rejects_unknown_or_empty_op_id() -> None:
    reg, _ws, _api, _program = _build_fixture(None)
    revert_patch = reg.get("revert_patch").handler
    with pytest.raises(ToolInputError, match="op_id 不得为空"):
        revert_patch(program_id="prog_missing", op_id="   ")
    with pytest.raises(ToolInputError, match="未找到对应的补丁日志记录"):
        revert_patch(program_id="prog_missing", op_id="nonexistent-op-id")


# ---------------------------------------------------------------------------
# Facade wiring tests
# ---------------------------------------------------------------------------


def test_facade_wires_phase_b_edit_actions_and_emulate_resolve_indirect() -> None:
    reg, ws, _api, _program = _build_fixture(None)

    class _SyncRunner:
        async def run_async(self, tool_name: str, kwargs: dict[str, Any], **_: Any) -> Any:
            tool = reg.get(tool_name)
            assert tool is not None
            return tool.handler(**kwargs)

        def run_sync(self, tool_name: str, kwargs: dict[str, Any]) -> Any:
            tool = reg.get(tool_name)
            assert tool is not None
            return tool.handler(**kwargs)

    class _FakeUnidbgPlugin:
        enabled = True

    facade = build_facade_registry(
        reg,
        _SyncRunner(),  # type: ignore[arg-type]
        workspace=ws,
        unidbg_plugin=_FakeUnidbgPlugin(),
        enabled_groups=("unidbg",),
    )

    edit_tool = facade.get("edit")
    assert edit_tool is not None
    help_res = asyncio.run(edit_tool.handler(program_id="p1", action="help"))
    for action in ("apply_deobfuscation", "apply_unpack", "revert_patch"):
        assert action in help_res["supported"]
        assert action in edit_tool.description

    emulate_tool = facade.get("emulate")
    assert emulate_tool is not None
    assert "resolve_indirect" in emulate_tool.description

    # End-to-end dry_run through facade edit
    dry = asyncio.run(
        edit_tool.handler(
            program_id="p_facade",
            action="apply_deobfuscation",
            args={
                "edges": [{"br_addr": "0x101000", "target_addr": "0x101040"}],
                "dry_run": True,
            },
        )
    )
    assert dry["dry_run"] is True
    assert len(dry["planned_refs"]) == 1
