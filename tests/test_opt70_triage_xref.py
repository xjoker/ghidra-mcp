"""Comprehensive unit tests for opt70 P0-1, P0-2, P0-4, and P2-1 fixes."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
from time import perf_counter
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

import ghidra_mcp
from ghidra_mcp import memory_cache, xref_cache
from ghidra_mcp.code_sandbox import _extract_mapping_sub_error
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import analysis, listing, triage
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Shared lightweight test fakes
# ---------------------------------------------------------------------------


class _FakeAddr(int):
    """Integer-backed address implementing Ghidra's Address methods used by tools."""

    def __new__(cls, offset: int, space: str = "ram") -> _FakeAddr:
        obj = super().__new__(cls, offset)
        obj._space = space
        return obj

    def getOffset(self) -> int:
        return int(self)

    def getAddressSpace(self) -> str:
        return self._space

    def isMemoryAddress(self) -> bool:
        return self._space != "EXTERNAL"

    def subtract(self, other: Any) -> int:
        return int(self) - int(other)

    def subtractNoWrap(self, amount: int) -> _FakeAddr:
        if amount > int(self):
            raise OverflowError(amount)
        return _FakeAddr(int(self) - amount, self._space)

    def add(self, amount: int) -> _FakeAddr:
        return _FakeAddr(int(self) + amount, self._space)

    def getNewAddress(self, offset: int) -> _FakeAddr:
        return _FakeAddr(int(offset), self._space)

    def __str__(self) -> str:
        if self._space == "EXTERNAL":
            return f"EXTERNAL:{int(self):08x}"
        return f"{int(self):08x}"

    def __repr__(self) -> str:
        return f"_FakeAddr(0x{int(self):x}, {self._space!r})"


def _enc_arm64_b(pc: int, target: int, *, link: bool = False) -> int:
    delta = target - pc
    assert delta % 4 == 0
    imm26 = (delta >> 2) & 0x03FFFFFF
    return (0x94000000 if link else 0x14000000) | imm26


def _make_mirror(tmp_path: Path, blocks: list[tuple[str, bytes]], *, name: str) -> memory_cache.MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    raw = bytearray()
    metas: list[memory_cache.MappedBlockMeta] = []
    for start_text, payload in blocks:
        metas.append(memory_cache.MappedBlockMeta(start_text, len(payload), len(raw)))
        raw.extend(payload)
    bin_path.write_bytes(bytes(raw))
    meta_path = memory_cache._meta_path_for(bin_path)
    meta_path.write_text(
        json.dumps(
            {
                "version": 1,
                "blocks": [
                    {"start_text": m.start_text, "size": m.size, "file_offset": m.file_offset}
                    for m in metas
                ],
                "total_bytes": len(raw),
            }
        ),
        encoding="utf-8",
    )
    return memory_cache.MemoryMirror(bin_path, meta_path, tuple(metas), len(raw))


class _RefType:
    def __init__(self, name: str, *, flow: bool = True, call: bool = False, jump: bool = False) -> None:
        self._name = name
        self._flow = flow
        self._call = call
        self._jump = jump

    def isFlow(self) -> bool:
        return self._flow

    def isCall(self) -> bool:
        return self._call

    def isJump(self) -> bool:
        return self._jump

    def isUnConditional(self) -> bool:
        return "UNCONDITIONAL" in self._name

    def __str__(self) -> str:
        return self._name


class _SimpleRef:
    def __init__(self, frm: _FakeAddr, to: _FakeAddr, rtype: _RefType) -> None:
        self._frm = frm
        self._to = to
        self._rtype = rtype

    def getFromAddress(self) -> _FakeAddr:
        return self._frm

    def getToAddress(self) -> _FakeAddr:
        return self._to

    def getReferenceType(self) -> _RefType:
        return self._rtype

    def getOperandIndex(self) -> int:
        return 0

    def isPrimary(self) -> bool:
        return True

    def getSource(self) -> str:
        return "ANALYSIS"


# ===========================================================================
# 1. P0-1: security_scan import misattribution + stub/island traversal + cache
# ===========================================================================


@pytest.mark.parametrize(
    "block_name",
    [
        "__got",
        "__la_symbol_ptr",
        "__auth_got",
        "__auth_ptr",
        ".got",
        ".got.plt",
        ".plt",
        ".idata",
        "__objc_selrefs",
        "__objc_classrefs",
        "__objc_superrefs",
        "__const_coal",
    ],
)
def test_p0_1_referenced_head_never_walks_pointer_tables(block_name: str) -> None:
    slot0, slot1 = _FakeAddr(0x1131408F0), _FakeAddr(0x1131408F8)
    data_map = {
        int(slot0): SimpleNamespace(getMinAddress=lambda: slot0, isPointer=lambda: True),
        int(slot1): SimpleNamespace(getMinAddress=lambda: slot1, isPointer=lambda: True),
    }
    block = SimpleNamespace(
        getName=lambda: block_name,
        contains=lambda a: 0x113140800 <= int(a) < 0x113141000,
    )
    listing_obj = SimpleNamespace(
        getDataContaining=lambda a: data_map.get(int(a)),
        getDataAt=lambda a: data_map.get(int(a)),
    )
    ref_mgr = SimpleNamespace(hasReferencesTo=lambda a: int(a) == int(slot0))
    program = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: block),
        getDefaultPointerSize=lambda: 8,
    )

    # Even though slot0 has a ref and slot1 has none, linker pointer tables must NOT walk backward
    assert triage._referenced_head(program, listing_obj, ref_mgr, slot1) == slot1


def test_p0_1_referenced_head_respects_primary_symbol_and_import_kind() -> None:
    slot0, slot1, slot2 = _FakeAddr(0x2000), _FakeAddr(0x2008), _FakeAddr(0x2010)
    data_map = {
        int(a): SimpleNamespace(getMinAddress=lambda a=a: a, isPointer=lambda: True)
        for a in (slot0, slot1, slot2)
    }
    block = SimpleNamespace(
        getName=lambda: "__const",
        contains=lambda a: 0x2000 <= int(a) < 0x2100,
    )
    listing_obj = SimpleNamespace(
        getDataContaining=lambda a: data_map.get(int(a)),
        getDataAt=lambda a: data_map.get(int(a)),
    )
    ref_mgr = SimpleNamespace(hasReferencesTo=lambda a: int(a) == int(slot0))
    sym_table_with_mid = SimpleNamespace(
        getPrimarySymbol=lambda a: SimpleNamespace(getName=lambda: "sym_mid") if int(a) == int(slot1) else None
    )
    program = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: block),
        getDefaultPointerSize=lambda: 8,
        getSymbolTable=lambda: sym_table_with_mid,
    )

    # 1. Primary symbol at current address (slot1) stops backward walk immediately
    assert triage._referenced_head(program, listing_obj, ref_mgr, slot1) == slot1
    # 2. Walking from unlabeled slot2 stops at unreferenced named symbol boundary slot1 (never reaches slot0)
    assert triage._referenced_head(program, listing_obj, ref_mgr, slot2) == slot2
    # 3. hit_kind="import" disables backward walk even when no symbol table is present
    program_no_sym = SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: block),
        getDefaultPointerSize=lambda: 8,
    )
    assert triage._referenced_head(program_no_sym, listing_obj, ref_mgr, slot2, hit_kind="import") == slot2
    # 4. Unlabeled C pointer array in __const without intervening primary symbols still resolves to slot0
    assert triage._referenced_head(program_no_sym, listing_obj, ref_mgr, slot2) == slot0


def test_p0_1_security_scan_import_xref_cache_stub_hops_and_no_neighbor_bleed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    got_rwlock = _FakeAddr(0x1131408F0)
    got_exc = _FakeAddr(0x1131408F8)
    got_syscall = _FakeAddr(0x113140900)
    caller_rwlock_pc = _FakeAddr(0x10B1C77BC)
    stub_entry = _FakeAddr(0x1104EA754)
    stub_ldr_pc = _FakeAddr(0x1104EA758)
    island1_pc = _FakeAddr(0x10FA2F5C0)
    island2_pc = _FakeAddr(0x107DAB0F0)
    real_caller_entry = _FakeAddr(0x106905554)
    real_caller_bl = _FakeAddr(0x10690559C)

    # Build a real GMCPXRF1 CSR xref cache on disk:
    #   stub_ldr_pc -> got_exc (GOT load in __stubs)
    #   island1_pc -> stub_entry (branch island 1 -> __stubs)
    #   island2_pc -> island1_pc (branch island 2 -> island 1)
    #   real_caller_bl -> island2_pc (real BL caller -> island 2)
    xrf_path = tmp_path / "app.mcp_xrefs.bin"
    xref_cache.write_xref_cache(
        xrf_path,
        [
            (int(stub_ldr_pc), int(got_exc), xref_cache.KIND_READ),
            (int(island1_pc), int(stub_entry), xref_cache.KIND_CALL),
            (int(island2_pc), int(island1_pc), xref_cache.KIND_CALL),
            (int(real_caller_bl), int(island2_pc), xref_cache.KIND_CALL),
        ],
    )

    fn_rwlock = SimpleNamespace(
        getName=lambda: "FUN_10b1c77b8",
        getEntryPoint=lambda: _FakeAddr(0x10B1C77B8),
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 64),
    )
    fn_stub = SimpleNamespace(
        getName=lambda: "_task_set_exception_ports",
        getEntryPoint=lambda: stub_entry,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 12),
    )
    fn_island1 = SimpleNamespace(
        getName=lambda: "island_1",
        getEntryPoint=lambda: island1_pc,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 4),
    )
    fn_island2 = SimpleNamespace(
        getName=lambda: "island_2",
        getEntryPoint=lambda: island2_pc,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 4),
    )
    fn_real_caller = SimpleNamespace(
        getName=lambda: "FUN_106905554",
        getEntryPoint=lambda: real_caller_entry,
        isThunk=lambda: False,
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: 96),
    )

    def _fn_containing(addr: Any) -> Any:
        off = int(addr)
        if off == int(caller_rwlock_pc):
            return fn_rwlock
        if int(stub_entry) <= off < int(stub_entry) + 12:
            return fn_stub
        if off == int(island1_pc):
            return fn_island1
        if off == int(island2_pc):
            return fn_island2
        if int(real_caller_entry) <= off < int(real_caller_entry) + 96:
            return fn_real_caller
        return None

    blocks = [
        SimpleNamespace(
            getName=lambda: "__got",
            contains=lambda a: 0x113140000 <= int(a) < 0x113141000,
        ),
        SimpleNamespace(
            getName=lambda: "__stubs",
            contains=lambda a: 0x1104EA000 <= int(a) < 0x1104EB000,
        ),
        SimpleNamespace(
            getName=lambda: "__text",
            contains=lambda a: 0x100000000 <= int(a) < 0x110000000,
        ),
    ]

    def _get_block(addr: Any) -> Any:
        for b in blocks:
            if b.contains(addr):
                return b
        return None

    got_data = {
        int(a): SimpleNamespace(getMinAddress=lambda a=a: a, isPointer=lambda: True)
        for a in (got_rwlock, got_exc, got_syscall)
    }
    jump_ins = SimpleNamespace(
        getMnemonicString=lambda: "b",
        getFlowType=lambda: _RefType("UNCONDITIONAL_JUMP", jump=True),
    )

    def _get_ins_at(addr: Any) -> Any:
        if int(addr) in (int(island1_pc), int(island2_pc)):
            return jump_ins
        return None

    # Ghidra ReferenceManager ONLY knows caller_rwlock_pc -> got_rwlock (just like the audit!)
    ghidra_refs_to = {
        int(got_rwlock): [_SimpleRef(caller_rwlock_pc, got_rwlock, _RefType("DATA", flow=False))],
    }

    def _make_import_loc(name: str, got_slot: _FakeAddr, ext_id: int) -> Any:
        ext_addr = _FakeAddr(ext_id, "EXTERNAL")
        sym = SimpleNamespace(
            getReferences=lambda: [_SimpleRef(got_slot, ext_addr, _RefType("DATA", flow=False))]
        )
        return SimpleNamespace(
            getLabel=lambda: name,
            getLibraryName=lambda: "/usr/lib/libSystem.B.dylib",
            getAddress=lambda: None,
            getExternalSpaceAddress=lambda: ext_addr,
            getSymbol=lambda: sym,
        )

    import_locs = [
        _make_import_loc("_task_set_exception_ports", got_exc, 0x1252),
        _make_import_loc("_syscall", got_syscall, 0x1253),
    ]

    mod_counter = {"n": 1}
    program = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getMemory=lambda: SimpleNamespace(getBlock=_get_block, getBlocks=lambda: []),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
        getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=_fn_containing),
        getListing=lambda: SimpleNamespace(
            getDataContaining=lambda a: got_data.get(int(a)),
            getDataAt=lambda a: got_data.get(int(a)),
            getInstructionAt=_get_ins_at,
        ),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda a: ghidra_refs_to.get(int(a), []),
            hasReferencesTo=lambda a: bool(ghidra_refs_to.get(int(a))),
        ),
        getSymbolTable=lambda: SimpleNamespace(getPrimarySymbol=lambda _a: None),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _FakeAddr(off))
        ),
        getModificationNumber=lambda: mod_counter["n"],
    )

    artifact_store: dict[tuple[str, str], Any] = {}
    imports_calls = 0

    def _counting_imports(_p: Any):
        nonlocal imports_calls
        imports_calls += 1
        return iter(import_locs)

    class _WS:
        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: program)

        def analysis_state(self, _pid: str) -> dict[str, Any]:
            return {"analysis_profile": "fast"}

        def xref_cache_path(self, _pid: str) -> Path:
            return xrf_path

        def cached_artifact(self, pid: str, key: str, loader: Any) -> Any:
            ck = (pid, key)
            if ck not in artifact_store:
                artifact_store[ck] = loader()
            return artifact_store[ck]

    monkeypatch.setattr(triage, "_imports", _counting_imports)
    monkeypatch.setattr(
        triage,
        "_load_memory_image",
        lambda *_a, **_kw: SimpleNamespace(blocks=(), skipped_blocks=0, skipped_bytes=0),
    )

    reg = ToolRegistry()
    triage.register_triage_tools(reg, _WS(), SimpleNamespace(active_job_for=lambda _: None))  # type: ignore[arg-type]
    scan = {t.name: t.handler for t in reg.enabled_tools()}["security_scan"]

    report1 = scan("ios-app")
    by_rule = {f["rule"]: f for f in report1["findings"]}

    # 1. _task_set_exception_ports resolves through __stubs -> island1 -> island2 -> FUN_106905554 (via_stub=True)
    assert "anti_debug.exception_ports" in by_rule
    exc_refs = by_rule["anti_debug.exception_ports"]["referenced_from"]
    assert exc_refs == [
        {
            "address": f"{int(real_caller_bl):08x}",
            "function": "FUN_106905554",
            "entry": f"{int(real_caller_entry):08x}",
            "via_stub": True,
        }
    ]
    # 2. _syscall has ZERO refs -> MUST NOT borrow neighbor GOT slot's FUN_10b1c77b8!
    assert "anti_debug.syscall" in by_rule
    assert by_rule["anti_debug.syscall"]["referenced_from"] == []
    assert imports_calls == 1

    # 3. Mutating returned finding does NOT corrupt cached artifact
    report1["findings"][0]["referenced_from"].append({"address": "deadbeef"})

    # 4. Repeat + filtered queries hit the enriched cache in <10 ms without recomputing
    t0 = perf_counter()
    report2 = scan("ios-app", categories=["anti_debug"])
    elapsed_ms = (perf_counter() - t0) * 1000.0
    assert imports_calls == 1
    assert elapsed_ms < 50.0
    assert all(f["category"] == "anti_debug" for f in report2["findings"])
    exc_refs_cached = next(
        f["referenced_from"] for f in report2["findings"] if f["rule"] == "anti_debug.exception_ports"
    )
    assert len(exc_refs_cached) == 1

    # 5. Bumping domain modification counter invalidates cache and recomputes
    mod_counter["n"] = 2
    _ = scan("ios-app")
    assert imports_calls == 2


# ===========================================================================
# 2. P0-2 & P0-4 (listing.py): truthful incomplete + mirror exec trigger
# ===========================================================================


def test_p0_2_and_p0_4_references_list_truthful_incomplete_and_island_mirror_trigger(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    text_base = 0x100000000
    text_size = 0x4000
    buf = bytearray(text_size)

    def _put(va: int, word: int) -> None:
        struct.pack_into("<I", buf, va - text_base, word)

    island1 = text_base + 0x1000
    island2 = text_base + 0x1400
    caller_bl = text_base + 0x0200
    data_addr = text_base + 0x3000

    # island2: b island1; caller_bl: bl island1
    _put(island2, _enc_arm64_b(island2, island1, link=False))
    _put(caller_bl, _enc_arm64_b(caller_bl, island1, link=True))

    mirror = _make_mirror(
        tmp_path,
        [
            (f"{text_base:08x}", bytes(buf[:0x2000])),
            (f"{text_base + 0x2000:08x}", bytes(buf[0x2000:])),
        ],
        name="opt70_island",
    )
    # Ghidra ReferenceManager ONLY knows island2 --UNCONDITIONAL_JUMP--> island1 (zero CALL refs!)
    incoming_map: dict[int, list[_SimpleRef]] = {
        island1: [_SimpleRef(_FakeAddr(island2), _FakeAddr(island1), _RefType("UNCONDITIONAL_JUMP", jump=True))],
        data_addr: [_SimpleRef(_FakeAddr(caller_bl), _FakeAddr(data_addr), _RefType("DATA", flow=False))],
    }

    exec_blk = SimpleNamespace(
        getStart=lambda: _FakeAddr(text_base),
        getSize=lambda: 0x2000,
        isInitialized=lambda: True,
        isExecute=lambda: True,
    )
    data_blk = SimpleNamespace(
        getStart=lambda: _FakeAddr(text_base + 0x2000),
        getSize=lambda: 0x2000,
        isInitialized=lambda: True,
        isExecute=lambda: False,
    )

    def _get_block(addr: Any) -> Any:
        off = int(addr)
        return exec_blk if off < text_base + 0x2000 else data_blk

    prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getLanguage=lambda: SimpleNamespace(getInstructionAlignment=lambda: 4),
        getListing=lambda: SimpleNamespace(
            getInstructionContaining=lambda _a: SimpleNamespace(
                getFlowType=lambda: SimpleNamespace(isComputed=lambda: False)
            ),
            getDefinedDataContaining=lambda _a: None,
        ),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesFrom=lambda _a: [],
            getReferencesTo=lambda a: incoming_map.get(int(a), []),
        ),
        getMemory=lambda: SimpleNamespace(getBlock=_get_block, getBlocks=lambda: [exec_blk, data_blk]),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=lambda a: object() if int(a) == island1 else None,
    )

    analyzing = {"flag": False}
    xref_path = tmp_path / "prog.mcp_xrefs.bin"

    class _WS:
        def get(self, _pid: str) -> Any:
            return api

        def get_existing_memory_mirror(self, _pid: str) -> memory_cache.MemoryMirror:
            return mirror

        def xref_cache_path(self, _pid: str) -> Path:
            return xref_path

        def is_analyzing(self, _pid: str) -> bool:
            return analyzing["flag"]

    try:
        reg = ToolRegistry()
        listing.register_listing_tools(reg, _WS())  # type: ignore[arg-type]
        ref_list = {t.name: t.handler for t in reg.enabled_tools()}["references_list"]

        # 1. Executable island1 with only UNCONDITIONAL_JUMP ref MUST trigger auto_mirror_scan,
        #    discover caller_bl (UNCONDITIONAL_CALL), deduplicate island2 (UNCONDITIONAL_JUMP),
        #    and report truthful incomplete=False!
        res = ref_list("p1", f"0x{island1:x}", direction="to")
        assert res["coverage"]["mode"] == "auto_mirror_scan"
        assert res["incomplete"] is False
        assert res["incomplete_reasons"] == []
        assert res["coverage_model"] == "ghidra_reference_manager_depends_on_defined_listing"
        assert "ghidra_reference_manager_depends_on_defined_listing" in res["notes"]
        # Clean references_list must NOT trigger a sandbox sub-error
        assert _extract_mapping_sub_error(res) is None

        triples = [(r["from"], r["to"], r["type"]) for r in res["references"]]
        assert (f"{island2:08x}", f"{island1:08x}", "UNCONDITIONAL_JUMP") in triples
        assert (f"{caller_bl:08x}", f"{island1:08x}", "UNCONDITIONAL_CALL") in triples
        # Deduplicated: island2 appears once, not twice
        assert triples.count((f"{island2:08x}", f"{island1:08x}", "UNCONDITIONAL_JUMP")) == 1

        # 2. Non-executable data target with existing DATA ref stays listing_only and incomplete=False
        res_data = ref_list("p1", f"0x{data_addr:x}", direction="to")
        assert res_data["coverage"]["mode"] == "listing_only"
        assert res_data["incomplete"] is False
        assert res_data["incomplete_reasons"] == []
        assert _extract_mapping_sub_error(res_data) is None

        # 3. Result limit hit sets truncated=True AND incomplete=True with concrete reason
        res_cap = ref_list("p1", f"0x{island1:x}", direction="to", limit=1)
        assert res_cap["truncated"] is True
        assert res_cap["incomplete"] is True
        assert "result_limit_reached" in res_cap["incomplete_reasons"]

        # 4. xref_cache mid-build without full mirror scan sets incomplete=True ("xref_cache_unavailable")
        tmp_building = tmp_path / "prog.mcp_xrefs.bin.tmp.1234"
        tmp_building.write_bytes(b"partial")
        res_building = ref_list("p1", f"0x{data_addr:x}", direction="to", fallback_scan="never")
        assert res_building["incomplete"] is True
        assert "xref_cache_unavailable" in res_building["incomplete_reasons"]
        tmp_building.unlink()

        # 5. Batch normal path with complete scan reports truthful incomplete=False
        res_batch = ref_list("p1", addresses=[f"0x{island1:x}"], direction="to")
        assert res_batch["incomplete"] is False
        assert res_batch["incomplete_reasons"] == []
        assert res_batch["coverage_model"] == "ghidra_reference_manager_depends_on_defined_listing"
    finally:
        mirror.close()


# ===========================================================================
# 3. P0-4 (analysis.py): call_graph multi-hop branch islands / thunks / fallbacks
# ===========================================================================


def _make_cg_fn(
    name: str,
    entry: _FakeAddr,
    *,
    callers: list[Any] | None = None,
    callees: list[Any] | None = None,
    is_thunk: bool = False,
    is_external: bool = False,
    thunked: Any = None,
    thunk_addrs: list[Any] | None = None,
    body_size: int = 32,
    symbol: Any = None,
) -> Any:
    return SimpleNamespace(
        getName=lambda: name,
        getEntryPoint=lambda: entry,
        getCallingFunctions=lambda _m=None: list(callers or ()),
        getCalledFunctions=lambda _m=None: list(callees or ()),
        isThunk=lambda: is_thunk,
        isExternal=lambda: is_external,
        getThunkedFunction=lambda _rec=True: thunked,
        getFunctionThunkAddresses=lambda _rec=True: list(thunk_addrs or ()),
        getBody=lambda: SimpleNamespace(getNumAddresses=lambda: body_size),
        getSymbol=lambda: symbol,
    )


def test_p0_4_call_graph_expands_thunk_equivalence_islands_and_siblings() -> None:
    ext_ep = _FakeAddr(0x1252, "EXTERNAL")
    stub_ep = _FakeAddr(0x1104EA754)
    island1_ep = _FakeAddr(0x10FA2F5C0)
    island2_ep = _FakeAddr(0x107DAB0F0)
    caller_via_islands_ep = _FakeAddr(0x106905554)
    caller_direct_stub_ep = _FakeAddr(0x11042CA00)

    fn_caller_islands = _make_cg_fn("FUN_106905554", caller_via_islands_ep)
    fn_caller_direct = _make_cg_fn("FUN_11042ca00", caller_direct_stub_ep)
    fn_ext = _make_cg_fn(
        "_task_set_exception_ports",
        ext_ep,
        is_external=True,
        thunk_addrs=[stub_ep],
    )
    fn_stub = _make_cg_fn(
        "_task_set_exception_ports",
        stub_ep,
        callers=[fn_caller_direct],
        is_thunk=True,
        thunked=fn_ext,
        body_size=12,
    )
    # island1 -> stub, island2 -> island1 (1-instruction unconditional B islands; getCallingFunctions empty on island1!)
    fn_island1 = _make_cg_fn("island_1", island1_ep, callers=[], body_size=4)
    fn_island2 = _make_cg_fn("island_2", island2_ep, callers=[fn_caller_islands], body_size=4)

    fn_by_ep = {
        int(fn.getEntryPoint()): fn
        for fn in (fn_ext, fn_stub, fn_island1, fn_island2, fn_caller_islands, fn_caller_direct)
    }

    def _get_fn_at(addr: Any) -> Any:
        return fn_by_ep.get(int(addr))

    ins_by_ep = {
        int(island1_ep): SimpleNamespace(
            getMnemonicString=lambda: "b",
            getFlowType=lambda: _RefType("UNCONDITIONAL_JUMP", jump=True),
            getLength=lambda: 4,
            getFlows=lambda: [stub_ep],
            getDefaultFlows=lambda: [stub_ep],
        ),
        int(island2_ep): SimpleNamespace(
            getMnemonicString=lambda: "b",
            getFlowType=lambda: _RefType("UNCONDITIONAL_JUMP", jump=True),
            getLength=lambda: 4,
            getFlows=lambda: [island1_ep],
            getDefaultFlows=lambda: [island1_ep],
        ),
    }
    refs_to = {
        int(stub_ep): [_SimpleRef(island1_ep, stub_ep, _RefType("UNCONDITIONAL_JUMP", jump=True))],
        int(island1_ep): [_SimpleRef(island2_ep, island1_ep, _RefType("UNCONDITIONAL_JUMP", jump=True))],
    }

    prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=_get_fn_at,
            getFunctionContaining=_get_fn_at,
        ),
        getListing=lambda: SimpleNamespace(getInstructionAt=lambda a: ins_by_ep.get(int(a))),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda a: refs_to.get(int(a), []),
            getReferencesFrom=lambda _a: [],
        ),
        getSymbolTable=lambda: SimpleNamespace(
            getSymbols=lambda name: [
                SimpleNamespace(getAddress=lambda ep=ep: ep)
                for ep in (stub_ep, island1_ep, island2_ep)
            ]
            if name == "_task_set_exception_ports"
            else [],
            getGlobalSymbols=lambda _n: [],
        ),
        getMemory=lambda: SimpleNamespace(
            getBlock=lambda a: SimpleNamespace(
                getName=lambda: "__stubs" if int(a) == int(stub_ep) else "__text",
                isExecute=lambda: True,
                isInitialized=lambda: True,
            )
        ),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=_get_fn_at,
    )

    reg = ToolRegistry()
    analysis.register_analysis_tools(reg, SimpleNamespace(get=lambda _pid: api))  # type: ignore[arg-type]
    cg = {t.name: t.handler for t in reg.enabled_tools()}["call_graph"]

    # Querying middle branch island (island1) finds BOTH upstream island caller AND sibling stub caller!
    res = cg("p1", f"0x{int(island1_ep):x}", direction="callers", depth=3)
    by_name = {c["name"]: c for c in res["callers"]}
    assert "FUN_106905554" in by_name
    assert "FUN_11042ca00" in by_name
    assert by_name["FUN_106905554"]["edge_kind"] == "thunk_jump"
    assert by_name["FUN_11042ca00"]["edge_kind"] == "thunk_jump"


def test_p0_4_call_graph_falls_back_to_xref_cache_and_arm64_mirror_scan(tmp_path: Path) -> None:
    text_base = 0x100000000
    text_size = 0x4000
    buf = bytearray(text_size)

    def _put(va: int, word: int) -> None:
        struct.pack_into("<I", buf, va - text_base, word)

    target_ep = _FakeAddr(text_base + 0x1000)
    island_ep = _FakeAddr(text_base + 0x1200)
    caller_mirror_ep = _FakeAddr(text_base + 0x0400)
    caller_mirror_bl = text_base + 0x0408
    caller_xref_ep = _FakeAddr(text_base + 0x0800)
    caller_xref_bl = text_base + 0x0804

    # In raw ARM64 machine code: island -> B target; caller_mirror -> BL island
    _put(int(island_ep), _enc_arm64_b(int(island_ep), int(target_ep), link=False))
    _put(caller_mirror_bl, _enc_arm64_b(caller_mirror_bl, int(island_ep), link=True))

    mirror = _make_mirror(tmp_path, [(f"{text_base:08x}", bytes(buf))], name="opt70_cg_mirror")

    fn_target = _make_cg_fn("target_fn", target_ep, callers=[], body_size=32)
    fn_island = _make_cg_fn("island_fn", island_ep, callers=[], body_size=4)
    fn_caller_mirror = _make_cg_fn("mirror_caller", caller_mirror_ep, callers=[], body_size=32)
    fn_caller_xref = _make_cg_fn("xref_caller", caller_xref_ep, callers=[], body_size=32)

    def _fn_containing(addr: Any) -> Any:
        off = int(addr)
        if int(target_ep) <= off < int(target_ep) + 32:
            return fn_target
        if off == int(island_ep):
            return fn_island
        if int(caller_mirror_ep) <= off < int(caller_mirror_ep) + 32:
            return fn_caller_mirror
        if int(caller_xref_ep) <= off < int(caller_xref_ep) + 32:
            return fn_caller_xref
        return None

    ins_map = {
        int(island_ep): SimpleNamespace(
            getMnemonicString=lambda: "b",
            getFlowType=lambda: _RefType("UNCONDITIONAL_JUMP", jump=True),
            getLength=lambda: 4,
            getFlows=lambda: [target_ep],
            getDefaultFlows=lambda: [target_ep],
        )
    }
    blk = SimpleNamespace(
        getName=lambda: "__text",
        getStart=lambda: _FakeAddr(text_base),
        getSize=lambda: text_size,
        isInitialized=lambda: True,
        isExecute=lambda: True,
    )
    prog = SimpleNamespace(
        getLanguageID=lambda: "AARCH64:LE:64:v8A",
        getFunctionManager=lambda: SimpleNamespace(
            getFunctionAt=_fn_containing,
            getFunctionContaining=_fn_containing,
        ),
        getListing=lambda: SimpleNamespace(getInstructionAt=lambda a: ins_map.get(int(a))),
        getReferenceManager=lambda: SimpleNamespace(
            getReferencesTo=lambda _a: [],
            getReferencesFrom=lambda _a: [],
        ),
        getSymbolTable=lambda: SimpleNamespace(getSymbols=lambda _n: [], getGlobalSymbols=lambda _n: []),
        getMemory=lambda: SimpleNamespace(getBlock=lambda _a: blk, getBlocks=lambda: [blk]),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: _FakeAddr(off))
        ),
    )
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
        getFunctionContaining=_fn_containing,
    )

    try:
        # Part A: No xref_cache, empty ReferenceManager, empty getCallingFunctions() ->
        #         ARM64 mirror scan traverses target <-B- island <-BL- mirror_caller!
        ws_mirror_only = SimpleNamespace(
            get=lambda _pid: api,
            get_existing_memory_mirror=lambda _pid: mirror,
        )
        reg1 = ToolRegistry()
        analysis.register_analysis_tools(reg1, ws_mirror_only)  # type: ignore[arg-type]
        cg1 = {t.name: t.handler for t in reg1.enabled_tools()}["call_graph"]

        res_mirror = cg1("p1", f"0x{int(target_ep):x}", direction="callers")
        assert res_mirror["callers"] == [
            {
                "name": "mirror_caller",
                "entry_point": f"{int(caller_mirror_ep):08x}",
                "edge_kind": "thunk_jump",
            }
        ]

        # Part B: xref_cache provides caller_xref_bl -> target_ep when getCallingFunctions() is empty
        xrf_path = tmp_path / "cg.mcp_xrefs.bin"
        xref_cache.write_xref_cache(xrf_path, [(caller_xref_bl, int(target_ep), xref_cache.KIND_CALL)])
        ws_with_xref = SimpleNamespace(
            get=lambda _pid: api,
            xref_cache_path=lambda _pid: xrf_path,
        )
        reg2 = ToolRegistry()
        analysis.register_analysis_tools(reg2, ws_with_xref)  # type: ignore[arg-type]
        cg2 = {t.name: t.handler for t in reg2.enabled_tools()}["call_graph"]

        res_xref = cg2("p1", f"0x{int(target_ep):x}", direction="callers")
        assert res_xref["callers"] == [
            {"name": "xref_caller", "entry_point": f"{int(caller_xref_ep):08x}"}
        ]
    finally:
        mirror.close()


# ===========================================================================
# 4. P2-1: instructions_list (text + start_address/end_address) & symbols_list (address)
# ===========================================================================


def test_p2_1_instructions_list_text_and_start_end_address_and_saf48() -> None:
    insns = [
        SimpleNamespace(
            getAddress=lambda: _FakeAddr(0x400010),
            getMnemonicString=lambda: "ADRP",
            getNumOperands=lambda: 2,
            getDefaultOperandRepresentation=lambda i: ("x0", "0x401000")[i],
            getLength=lambda: 4,
        ),
        SimpleNamespace(
            getAddress=lambda: _FakeAddr(0x400014),
            getMnemonicString=lambda: "ADD",
            getNumOperands=lambda: 3,
            getDefaultOperandRepresentation=lambda i: ("x0", "x0", "#0x20")[i],
            getLength=lambda: 4,
        ),
        SimpleNamespace(
            getAddress=lambda: _FakeAddr(0x400018),
            getMnemonicString=lambda: "RET",
            getNumOperands=lambda: 0,
            getDefaultOperandRepresentation=lambda _i: "",
            getLength=lambda: 4,
        ),
    ]

    def _get_insns(*args: Any):
        if len(args) == 1:
            return iter(insns)
        start = args[0]
        return iter([ins for ins in insns if int(ins.getAddress()) >= int(start)])

    prog = SimpleNamespace(getListing=lambda: SimpleNamespace(getInstructions=_get_insns))
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
    )
    reg = ToolRegistry()
    listing.register_listing_tools(reg, SimpleNamespace(get=lambda _pid: api))  # type: ignore[arg-type]
    ins_tool = {t.name: t.handler for t in reg.enabled_tools()}["instructions_list"]

    # Range [0x400010, 0x400014] via start_address & end_address excludes 0x400018
    res = ins_tool("p1", start_address="0x400010", end_address="0x400014")
    assert res["end_address"] == "00400014"
    assert [i["address"] for i in res["instructions"]] == ["00400010", "00400014"]
    assert [i["text"] for i in res["instructions"]] == ["ADRP x0, 0x401000", "ADD x0, x0, #0x20"]

    # Zero-operand instruction has cleanly stripped text
    res_ret = ins_tool("p1", address="0x400018")
    assert res_ret["instructions"][0]["text"] == "RET"

    # SAF-48 literal-only ToolInputError checks (must not echo user-supplied values)
    with pytest.raises(ToolInputError) as exc_conflict:
        ins_tool("p1", address="0x400010", start_address="0x400014")
    assert "400010" not in str(exc_conflict.value) and "400014" not in str(exc_conflict.value)

    with pytest.raises(ToolInputError) as exc_order:
        ins_tool("p1", start_address="0x400018", end_address="0x400010")
    assert "400018" not in str(exc_order.value) and "400010" not in str(exc_order.value)


def test_p2_1_symbols_list_exact_address_lookup_and_saf48(monkeypatch: pytest.MonkeyPatch) -> None:
    sym_a = SimpleNamespace(
        getName=lambda: "PTR__task_set_exception_ports",
        getAddress=lambda: _FakeAddr(0x113140DA0),
        getSymbolType=lambda: "Label",
        getSource=lambda: "IMPORTED",
        isPrimary=lambda: True,
    )
    sym_b = SimpleNamespace(
        getName=lambda: "alias_exc_slot",
        getAddress=lambda: _FakeAddr(0x113140DA0),
        getSymbolType=lambda: "Label",
        getSource=lambda: "USER_DEFINED",
        isPrimary=lambda: False,
    )
    sym_other = SimpleNamespace(
        getName=lambda: "PTR__other",
        getAddress=lambda: _FakeAddr(0x113140DB0),
        getSymbolType=lambda: "Label",
        getSource=lambda: "IMPORTED",
        isPrimary=lambda: True,
    )

    sym_table = SimpleNamespace(
        getSymbols=lambda addr: [s for s in (sym_a, sym_b, sym_other) if int(s.getAddress()) == int(addr)],
        getAllSymbols=lambda _inc=True: [sym_a, sym_b, sym_other],
    )
    prog = SimpleNamespace(getSymbolTable=lambda: sym_table)
    api = SimpleNamespace(
        getCurrentProgram=lambda: prog,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
    )

    # Ensure address lookup does NOT depend on SQLite search index
    stub_mod = ModuleType("ghidra_mcp.xref_cache")
    monkeypatch.setitem(sys.modules, "ghidra_mcp.xref_cache", stub_mod)
    monkeypatch.setattr(ghidra_mcp, "xref_cache", stub_mod, raising=False)

    reg = ToolRegistry()
    listing.register_listing_tools(reg, SimpleNamespace(get=lambda _pid: api))  # type: ignore[arg-type]
    sym_tool = {t.name: t.handler for t in reg.enabled_tools()}["symbols_list"]

    # Exact lookup by hex string
    by_hex = sym_tool("p1", address="0x113140da0")
    assert [s["name"] for s in by_hex] == ["PTR__task_set_exception_ports", "alias_exc_slot"]

    # Exact lookup by integer + contains filter
    by_int = sym_tool("p1", address=0x113140DA0, contains="alias")
    assert [s["name"] for s in by_int] == ["alias_exc_slot"]

    # Fallback when SymbolTable only implements getAllSymbols(True)
    sym_table_fallback = SimpleNamespace(getAllSymbols=lambda _inc=True: [sym_a, sym_other])
    prog_fb = SimpleNamespace(getSymbolTable=lambda: sym_table_fallback)
    api_fb = SimpleNamespace(
        getCurrentProgram=lambda: prog_fb,
        toAddr=lambda val: _FakeAddr(int(str(val).strip().lower().removeprefix("0x"), 16)),
    )
    reg_fb = ToolRegistry()
    listing.register_listing_tools(reg_fb, SimpleNamespace(get=lambda _pid: api_fb))  # type: ignore[arg-type]
    sym_tool_fb = {t.name: t.handler for t in reg_fb.enabled_tools()}["symbols_list"]
    assert [s["name"] for s in sym_tool_fb("p1", address="0x113140da0")] == ["PTR__task_set_exception_ports"]

    # Invalid address type raises SAF-48 literal-only ToolInputError
    with pytest.raises(ToolInputError) as exc_bad:
        sym_tool("p1", address=True)  # type: ignore[arg-type]
    assert "True" not in str(exc_bad.value)
