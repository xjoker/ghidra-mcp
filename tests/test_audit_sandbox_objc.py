"""Audit regression tests for sandbox-objc:
- CRIT-02 part 1: synchronous foreground Objc2TypeMetadata build (zero detached ProgramDB thread)
- MED-07: tools/objc.py MemoryMirror.lease() guard & ARM64e Category chained-fixup IMP decoding
- w1 S1–S6: code_sandbox C-loop bounds, polynomial regex guard, _to_json_safe DAG/deadline budget,
  pre-allocation string/bytes formatting & replace checks, big-int bit limits, lambda step counting
- w1 F1: strict _merge_no_conflict in facade workspace & edit
- w1 P1, P2, P3, P6: global cumulative parser budgets in elf.py and objc_chained.py
- w1 T1, T3: FileStore stalled upload session deadline & atomic tombstone stale sweep
- w7p L1, H6, H7: bundle_inspect aab/apk_set loadable_members arg, _read_bounded memory cap,
  and tar decompression budget checked before skipping unsafe/non-regular tar members
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
import io
from pathlib import Path
import struct
import sys
import tarfile
import threading
import time
import tracemalloc
from types import SimpleNamespace
from typing import Any
import zipfile

import pytest

from ghidra_mcp import elf, ext_archives, files, memory_cache, objc_chained
from ghidra_mcp.archives import ArchiveError
from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    SandboxTimeoutError,
    execute_sandbox_script,
)
from ghidra_mcp.facade import build_facade_registry
from ghidra_mcp.files import FileStore, FileTransfer, TicketError, TransferTickets
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.server import InternalToolRunner
from ghidra_mcp.tools import binary, files as file_tools, objc
from ghidra_mcp.tools.navigation import ToolInputError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FakeAddr:
    offset: int

    def getOffset(self) -> int:
        return self.offset

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self.offset + int(delta))

    def subtract(self, other: _FakeAddr) -> int:
        return self.offset - other.offset

    def getNewAddress(self, offset: int) -> _FakeAddr:
        return _FakeAddr(int(offset))

    def equals(self, other: _FakeAddr) -> bool:
        return isinstance(other, _FakeAddr) and self.offset == other.offset

    def __str__(self) -> str:
        return f"{self.offset:016x}"


class _FakeBlock:
    def __init__(self, name: str, start: int, size: int, *, execute: bool = False) -> None:
        self._name = name
        self._start = start
        self._size = size
        self._execute = execute

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self._start)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self._start + self._size - 1)

    def getSize(self) -> int:
        return self._size

    def isExecute(self) -> bool:
        return self._execute

    def isInitialized(self) -> bool:
        return True

    def isOverlay(self) -> bool:
        return False


def _encode_arm64e_auth_rebase(va: int, image_base: int, *, diversity: int = 0x2468, key: int = 2, next_delta: int = 1) -> int:
    offset32 = (va - image_base) & 0xFFFFFFFF
    return (
        (1 << 63)
        | ((next_delta & 0x7FF) << 51)
        | ((key & 0x3) << 49)
        | (1 << 48)
        | ((diversity & 0xFFFF) << 32)
        | offset32
    )


# ---------------------------------------------------------------------------
# 1. Task 1: CRIT-02 part 1 & MED-07
# ---------------------------------------------------------------------------


def test_crit02_load_objc_metadata_runs_synchronously_with_foreground_timeout_no_detached_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller_tid = threading.get_ident()
    observed_tids: list[int] = []
    seen_timeouts: list[int | None] = []
    monitor_cancelled_on_exit: list[bool] = []

    class _FakeMonitor:
        def __init__(self) -> None:
            self.cancelled = False

        def isCancelled(self) -> bool:
            return self.cancelled

        def cancel(self) -> None:
            monitor_cancelled_on_exit.append(True)

    class _FakeRuntime:
        class pyghidra:
            @staticmethod
            def task_monitor(timeout: int | None = None) -> _FakeMonitor:
                seen_timeouts.append(timeout)
                return _FakeMonitor()

    class _CancellingObjc2:
        def __init__(self, _target: Any, monitor: _FakeMonitor, _log: Any) -> None:
            observed_tids.append(threading.get_ident())
            monitor.cancelled = True

    prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")
    cached: dict[str, Any] = {}

    class _WS:
        runtime = _FakeRuntime()

        def get(self, _pid: str) -> Any:
            return SimpleNamespace(getCurrentProgram=lambda: prog)

        def cached_objc_metadata(self, p: Any, loader: Any) -> Any:
            val = loader(p)
            cached["meta"] = val
            return val

    monkeypatch.setitem(sys.modules, "ghidra", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "ghidra.app.util.bin.format.objc", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "ghidra.app.util.bin.format.objc.objc2", SimpleNamespace(Objc2TypeMetadata=_CancellingObjc2)
    )
    monkeypatch.setitem(sys.modules, "ghidra.app.util.importer", SimpleNamespace(MessageLog=lambda: object()))

    reg = ToolRegistry()
    binary.register_binary_tools(reg, _WS())  # type: ignore[arg-type]
    objc_classes = {t.name: t.handler for t in reg.all_tools()}["objc_classes"]

    res = objc_classes("p1", include_methods=False, timeout_seconds=4.2)
    assert isinstance(res, dict)
    assert res["timed_out"] is True
    assert res["metadata_init_timed_out"] is True
    assert "background_build_in_progress" not in res
    assert observed_tids == [caller_tid]
    assert seen_timeouts == [5]  # ceil(4.2) == 5
    assert monitor_cancelled_on_exit == [True]
    assert cached == {}
    assert not any(t.name == "objc-meta-build" for t in threading.enumerate())


def test_med07_objc_mirror_access_uses_lease_never_bare_mapping(tmp_path: Path) -> None:
    base = 0x100000000
    meth_blk = _FakeBlock("__objc_methname", base + 0x4000, 64, execute=False)
    selref_blk = _FakeBlock("__objc_selrefs", base + 0x5000, 64, execute=False)

    raw_meth = b"leasedSelector:\x00other:\x00".ljust(64, b"\x00")
    raw_selref = struct.pack("<Q", base + 0x4000).ljust(64, b"\x00")
    bin_path = tmp_path / "lease_test.mcp_mem.bin"
    bin_path.write_bytes(raw_meth + raw_selref)
    metas = (
        memory_cache.MappedBlockMeta(f"{base + 0x4000:016x}", 64, 0),
        memory_cache.MappedBlockMeta(f"{base + 0x5000:016x}", 64, 64),
    )
    real_mirror = memory_cache.MemoryMirror(bin_path, memory_cache._meta_path_for(bin_path), metas, 128)

    lease_calls = {"entered": 0, "active_during_read": 0}

    class _StrictLeaseMirror:
        blocks = real_mirror.blocks

        @property
        def mapping(self) -> Any:
            raise AssertionError("bare mirror.mapping access is forbidden; must use mirror.lease()")

        @contextmanager
        def lease(self):
            lease_calls["entered"] += 1
            with real_mirror.lease() as mm:
                lease_calls["active_during_read"] = real_mirror._active_readers
                yield mm

    prog = SimpleNamespace(
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: [meth_blk, selref_blk]),
    )
    try:
        strict_mirror = _StrictLeaseMirror()
        strs = objc._selector_strings(SimpleNamespace(), prog, "leasedSelector:", mirror=strict_mirror)  # type: ignore[arg-type]
        assert [s.getOffset() for s in strs] == [base + 0x4000]
        slots = objc._selref_slots(SimpleNamespace(), prog, strs, mirror=strict_mirror)  # type: ignore[arg-type]
        assert [s.getOffset() for s in slots] == [base + 0x5000]
        assert lease_calls["entered"] >= 2
        assert lease_calls["active_during_read"] >= 1
        assert real_mirror._active_readers == 0
    finally:
        real_mirror.close()


def test_med07_category_arm64e_chained_fixups_decoded_in_objc_classes_and_objc_xrefs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = 0x100000000
    imp_cat_inst = base + 0x1240
    imp_cat_cls = base + 0x1280
    raw_chained_inst = _encode_arm64e_auth_rebase(imp_cat_inst, base)
    raw_chained_cls = _encode_arm64e_auth_rebase(imp_cat_cls, base)
    assert raw_chained_inst >= (1 << 63)

    # Also test memory-backed category_t with chained method_list_t pointer
    mem_buf = bytearray(0x10000)

    def _write(va: int, data: bytes) -> int:
        off = va - base
        mem_buf[off : off + len(data)] = data
        return va

    sel_inst_va = _write(base + 0x4000, b"catInstAuth:\x00")
    types_va = _write(base + 0x4040, b"v24@0:8@16\x00")
    ml_inst_va = base + 0x8100
    e0 = ml_inst_va + 8
    _write(
        ml_inst_va,
        struct.pack(
            "<II",
            objc_chained.METHOD_LIST_IS_SMALL_FLAG | objc_chained.METHOD_LIST_DIRECT_SELECTOR_FLAG | 12,
            1,
        )
        + struct.pack("<iii", sel_inst_va - e0, types_va - (e0 + 4), imp_cat_inst - (e0 + 8)),
    )
    cat_va = base + 0x8200
    _write(
        cat_va,
        struct.pack(
            "<QQQQQ",
            0,
            0,
            _encode_arm64e_auth_rebase(ml_inst_va, base),
            0,
            0,
        ),
    )

    ctx = objc_chained.ChainedFixupContext(
        read_bytes=lambda va, n: bytes(mem_buf[va - base : va - base + n]) if base <= va and va - base + n <= len(mem_buf) else None,
        mapped_ranges=((base, base + len(mem_buf)),),
        exec_ranges=((base + 0x1000, base + 0x2000),),
        image_base=base,
        pointer_format=objc_chained.DYLD_CHAINED_PTR_ARM64E_USERLAND,
    )

    class _FakeMethod:
        def __init__(self, name: str, imp: int, types: str = "v24@0:8@16") -> None:
            self._name, self._imp, self._types = name, imp, types

        def getName(self) -> str:
            return self._name

        def getImplementation(self) -> int:
            return self._imp

        def getTypes(self) -> str:
            return self._types

    class _FakeCategory:
        def getIndex(self) -> int:
            return cat_va

        def getName(self) -> str:
            return "SecurityAdditions"

        def getCls(self) -> Any:
            return SimpleNamespace(getData=lambda: SimpleNamespace(getName=lambda: "AuthManager"))

        def getProtocols(self) -> None:
            return None

        def getInstanceMethods(self) -> Any:
            # Simulates Ghidra returning raw unfixed 0x8010... ARM64e bitfield
            return SimpleNamespace(getMethods=lambda: [_FakeMethod("catInstAuth:", raw_chained_inst)])

        def getClassMethods(self) -> Any:
            # No memory list at cat_va + 0x18 (0), tests direct raw IMP chained decoding fallback too!
            return SimpleNamespace(getMethods=lambda: [_FakeMethod("catClassHook", raw_chained_cls)])

    fake_meta = SimpleNamespace(
        getClasses=lambda: [],
        getCategories=lambda: [_FakeCategory()],
        getProtocols=lambda: [],
        close=lambda: None,
    )

    prog = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getDefaultPointerSize=lambda: 8,
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: []),
    )
    ws = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: prog),
    )
    monkeypatch.setattr(binary, "_try_load_mmap_objc_index", lambda *_a, **_k: None)
    monkeypatch.setattr(binary, "_load_objc_metadata", lambda *_a, **_k: fake_meta)
    monkeypatch.setattr(binary, "_build_chained_fixup_context", lambda *_a, **_k: ctx)

    reg = ToolRegistry()
    binary.register_binary_tools(reg, ws)  # type: ignore[arg-type]
    objc_classes = {t.name: t.handler for t in reg.enabled_tools()}["objc_classes"]

    cats = objc_classes("p1", kind="categories")
    assert len(cats) == 1
    assert cats[0]["name"] == "SecurityAdditions"
    assert cats[0]["class"] == "AuthManager"
    assert cats[0]["instance_methods"] == [
        {"selector": "catInstAuth:", "implementation": hex(imp_cat_inst), "types": "v24@0:8@16"}
    ]
    assert cats[0]["class_methods"] == [
        {"selector": "catClassHook", "implementation": hex(imp_cat_cls), "types": "v24@0:8@16"}
    ]
    assert cats[0]["method_list_status"] == "chained_fallback"

    # Also verify objc._build_implementation_index decodes Category IMPs identically
    impl_idx = objc._build_implementation_index(fake_meta, chained_ctx=ctx)
    assert impl_idx["catInstAuth:"] == (
        {"class": "AuthManager", "kind": "instance", "address": hex(imp_cat_inst), "category": "SecurityAdditions"},
    )
    assert impl_idx["catClassHook"] == (
        {"class": "AuthManager", "kind": "class", "address": hex(imp_cat_cls), "category": "SecurityAdditions"},
    )


# ---------------------------------------------------------------------------
# 2. Task 2: Code Sandbox Hardening (w1 S1–S6)
# ---------------------------------------------------------------------------


def test_s1_cloop_builtins_and_range_containment_enforce_step_and_size_budgets() -> None:
    tight = SandboxLimits(max_steps=1_500, max_collection_items=1_000, timeout_seconds=2.0)

    for snippet in (
        "sum(range(10**12))",
        "min(range(10**12))",
        "max(range(10**12))",
        "all(range(1, 10**12))",
        "any(x < 0 for x in range(10**12))",
        "1.5 in range(10**12)",
        "'x' in range(10**12)",
        "list(range(10**25))",
        "sorted(range(10**12))",
        "set().isdisjoint(range(10**12))",
        "import itertools\nlist(itertools.islice(range(10**12), 10**9, 10**9 + 5))",
    ):
        t0 = time.monotonic()
        with pytest.raises(SandboxError):
            execute_sandbox_script(snippet, ghidra_api={}, limits=tight)
        assert (time.monotonic() - t0) < 0.5, f"snippet took too long: {snippet}"

    # O(1) integer membership on large address ranges remains fast and exact
    ok = execute_sandbox_script(
        "result = [0x401000 in range(0x400000, 0x90000000, 4), 0x401001 in range(0x400000, 0x90000000, 4)]",
        ghidra_api={},
        limits=tight,
    )
    assert ok["result"] == [True, False]


def test_s2_regex_blocks_polynomial_sequential_overlapping_and_bounded_repeat_blowups() -> None:
    hostile_patterns = [
        "a*a*a*a*b",
        r"\w+\d+!",
        r"[a-z]*a+b",
        r".*_.*_z",
        r"\w+_\w+!",
        "a?a?a?a?a?a?b",
        "a{1,5000}",
        "(a{10}){10}",
    ]
    for pat in hostile_patterns:
        with pytest.raises(SandboxSecurityError, match="catastrophic regex"):
            execute_sandbox_script(f"import re\nre.compile({pat!r})", ghidra_api={})

    # Legitimate reverse-engineering regexes with hard delimiters remain allowed
    safe_out = execute_sandbox_script(
        r"""
import re
m1 = re.search(r"MOV\s+X(\d+),\s*#(0x[0-9a-fA-F]+)", "MOV  X19, #0x104000")
m2 = re.findall(r"(\w+)=(\d+)", "a=10 b=20")
m3 = re.search(r"^sub_[0-9a-f]+$", "sub_401000")
m4 = re.search(r"(?:0x)?[0-9a-fA-F]+", "0xdeadbeef")
result = [m1.groups(), m2, m3.group(0), m4.group(0)]
""",
        ghidra_api={},
    )
    assert safe_out["result"] == [
        ["19", "0x104000"],
        [["a", "10"], ["b", "20"]],
        "sub_401000",
        "0xdeadbeef",
    ]


def test_s3_to_json_safe_blocks_shared_reference_dag_bomb_and_enforces_deadline() -> None:
    dag_script = """
a = [1] * 100
for _ in range(8):
    a = [a] * 10
result = a
"""
    tracemalloc.start()
    try:
        t0 = time.monotonic()
        with pytest.raises(SandboxError, match="node budget|byte budget"):
            execute_sandbox_script(
                dag_script,
                ghidra_api={},
                limits=SandboxLimits(max_collection_items=5_000, timeout_seconds=2.0),
            )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert (time.monotonic() - t0) < 0.5
    assert peak < 16 * 1024 * 1024

    # Expired deadline inside _to_json_safe raises SandboxTimeoutError deterministically
    from ghidra_mcp.code_sandbox import _to_json_safe

    with pytest.raises(SandboxTimeoutError):
        _to_json_safe([list(range(600))], deadline=time.monotonic() - 0.01)

    # json.dumps and emit on shared DAGs are equally bounded
    for call in ("import json\njson.dumps(a)", "emit(a)"):
        with pytest.raises(SandboxError, match="node budget|byte budget"):
            execute_sandbox_script(
                f"a = [1]*100\nfor _ in range(6):\n    a = [a]*10\n{call}",
                ghidra_api={},
                limits=SandboxLimits(max_collection_items=2_000),
            )


def test_s4_pre_allocation_size_checks_on_replace_percent_format_join_and_repetition() -> None:
    tight = SandboxLimits(max_output_chars=4_000, max_collection_items=2_000, timeout_seconds=2.0)
    bombs = [
        "('a' * 10000).replace('a', 'b' * 10000)",
        "(b'a' * 50000).replace(b'a', b'b' * 50000)",
        "'%999999999d' % 1",
        "b'%999999999d' % 1",
        "'%*d' % (999999999, 1)",
        "str(['a' * 10000] * 500)",
        "repr(['a' * 10000] * 500)",
        "f\"{['a' * 10000] * 500}\"",
        "format(['a' * 10000] * 500)",
        "''.join(['a' * 5000] * 100)",
        "from collections import deque\ndeque([1, 2]) * 1000000",
    ]
    for code in bombs:
        tracemalloc.start()
        try:
            with pytest.raises(SandboxError):
                execute_sandbox_script(code, ghidra_api={}, limits=tight)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < 8 * 1024 * 1024, f"pre-allocation cap leaked {peak} bytes on: {code}"

    # Normal % formatting on str and bytes continues to work identically
    ok = execute_sandbox_script(
        "result = ['%s=%04x %%' % ('addr', 0x2a), (b'magic=%04x' % 0xbeef).decode('ascii'), '%(k)s!' % {'k': 'hi'}]",
        ghidra_api={},
    )
    assert ok["result"] == ["addr=002a %", "magic=beef", "hi!"]


def test_s5_bigint_bit_length_caps_on_mult_pow_lshift_add_and_int_parse() -> None:
    for bomb in (
        "x = 1 << 1000\nfor _ in range(20):\n    x = x * x",
        "x = (1 << 500) ** 200",
        "x = 1 << 2000",
        "x = 1 << 1024\nfor _ in range(70):\n    x = x << 1024",
        "x = int('f' * 20000, 16)",
        "x = int('f' * 16380, 16)\nfor _ in range(100):\n    x = x + x",
    ):
        with pytest.raises(SandboxError, match="bit limit|Shift count|Exponent"):
            execute_sandbox_script(bomb, ghidra_api={})


def test_s6_lambdas_in_parallel_and_functional_builtins_enforce_steps_and_deadline() -> None:
    # 1. parallel() with pure-lambda CPU spin hits shared step / deadline limits fast
    t0 = time.monotonic()
    with pytest.raises(SandboxError):
        execute_sandbox_script(
            "parallel(lambda i: max(range(10**8), key=lambda x: 1), range(4), max_workers=4)",
            ghidra_api={},
            limits=SandboxLimits(max_steps=1_000, timeout_seconds=0.5),
        )
    assert (time.monotonic() - t0) < 0.8

    # 2. sorted(key=lambda ...) & list.sort(key=lambda ...) charge steps per key invocation
    with pytest.raises(SandboxError, match="max_steps"):
        execute_sandbox_script(
            "items = list(range(800))\nsorted(items, key=lambda x: -x)",
            ghidra_api={},
            limits=SandboxLimits(max_steps=300, timeout_seconds=2.0),
        )
    with pytest.raises(SandboxError, match="max_steps"):
        execute_sandbox_script(
            "items = list(range(800))\nitems.sort(key=lambda x: -x)",
            ghidra_api={},
            limits=SandboxLimits(max_steps=300, timeout_seconds=2.0),
        )


# ---------------------------------------------------------------------------
# 3. Task 3: Strict Facade Arg Merging (w1 F1)
# ---------------------------------------------------------------------------


def test_f1_facade_workspace_and_edit_reject_conflicting_args_keys() -> None:
    invoked: list[tuple[str, dict[str, Any]]] = []
    internal = ToolRegistry(max_default_tools=None)

    def _rec(_tool_name: str, **kw: Any) -> dict[str, Any]:
        invoked.append((_tool_name, dict(kw)))
        return {"tool": _tool_name, **kw}

    for name, fn in (
        ("program_delete", lambda program_id, force=False: _rec("program_delete", program_id=program_id, force=force)),
        ("file_delete", lambda file_id, include_children=False: _rec("file_delete", file_id=file_id, include_children=include_children)),
        ("program_diff", lambda program_id, compare_program_id: _rec("program_diff", program_id=program_id, compare_program_id=compare_program_id)),
        ("function_rename", lambda program_id, address, name: _rec("function_rename", program_id=program_id, address=address, name=name)),
        ("function_create", lambda program_id, address, name=None: _rec("function_create", program_id=program_id, address=address, name=name)),
        ("variable_update", lambda program_id, function_address, name, new_name=None: _rec("variable_update", program_id=program_id, function_address=function_address, name=name)),
        ("comment_set", lambda program_id, address, text, kind="plate": _rec("comment_set", program_id=program_id, address=address, text=text, kind=kind)),
    ):
        internal.register(
            ToolDefinition(
                name=name,
                description="test.\n\n输入输出与副作用：test。\n\n何时使用：test。",
                handler=fn,
                execution_lane="control",
                scope="workspace",
            )
        )

    public = build_facade_registry(internal, InternalToolRunner(internal))
    handlers = {t.name: t.handler for t in public.enabled_tools()}
    ws = handlers["workspace"]
    ed = handlers["edit"]

    # Conflicting workspace args MUST fail closed and invoke ZERO internal tools
    for bad_ws in (
        {"action": "delete", "program_id": "p_safe", "args": {"program_id": "p_victim", "force": True}},
        {"action": "file_delete", "file_id": "a" * 32, "args": {"file_id": "b" * 32}},
        {"action": "diff", "program_ids": ["p1", "p2"], "args": {"compare_program_id": "p3"}},
    ):
        with pytest.raises(ToolInputError, match="参数冲突"):
            asyncio.run(ws(**bad_ws))
    assert invoked == []

    # Conflicting edit args MUST fail closed and invoke ZERO internal tools
    for bad_edit in (
        {"program_id": "p_safe", "action": "function_rename", "address": "0x1000", "name": "f", "args": {"program_id": "p_victim"}},
        {"program_id": "p1", "action": "function_rename", "address": "0x1000", "name": "f", "args": {"address": "0x2000"}},
        {"program_id": "p1", "action": "function_rename", "address": "0x1000", "name": "f1", "args": {"name": "f2"}},
        {"program_id": "p1", "action": "create_function", "address": "0x1000", "args": {"target": "0x2000"}},
        {"program_id": "p1", "action": "variable_update", "address": "0x1000", "name": "v", "args": {"function_address": "0x2000"}},
        {"program_id": "p1", "action": "comment_set", "address": "0x1000", "args": {"text": "one", "comment": "two"}},
    ):
        with pytest.raises(ToolInputError, match="参数冲突"):
            asyncio.run(ed(**bad_edit))
    assert invoked == []

    # Non-conflicting identical values still succeed cleanly
    ok_res = asyncio.run(
        ed(program_id="p1", action="function_rename", address="0x1000", name="fn_ok", args={"address": "0x1000"})
    )
    assert ok_res["address"] == "0x1000" and ok_res["name"] == "fn_ok"


# ---------------------------------------------------------------------------
# 4. Task 4: ELF & ObjC Parser Global Budgets + FileStore/Archives (P1, P2, P3, P6, T1, T3, L1, H6, H7)
# ---------------------------------------------------------------------------


def _make_elf64_image(
    *,
    phdrs: list[tuple[int, int, int, int, int, int, int]] = (),
    shdrs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = (),
    payload_offset: int = 0x10000,
    payload: bytes = b"",
) -> bytearray:
    """Build a synthetic little-endian ELF64 image with arbitrary program & section headers."""
    phoff = 64 if phdrs else 0
    shoff = 64 + len(phdrs) * 56 if shdrs else 0
    total_size = max(payload_offset + len(payload), shoff + len(shdrs) * 64, phoff + len(phdrs) * 56, 64)
    buf = bytearray(total_size)
    buf[0:16] = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        elf.ET_DYN,
        0xB7,  # EM_AARCH64
        1,
        0x1000,
        phoff,
        shoff,
        0,
        64,
        56,
        len(phdrs),
        64,
        len(shdrs),
        0,
    )
    for idx, (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) in enumerate(phdrs):
        struct.pack_into(
            "<IIQQQQQQ",
            buf,
            phoff + idx * 56,
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_vaddr,
            p_filesz,
            p_memsz,
            p_align,
        )
    for idx, row in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + idx * 64, *row)
    if payload:
        buf[payload_offset : payload_offset + len(payload)] = payload
    return buf


def test_p1_elf_overlapping_pt_note_global_budget() -> None:
    # Single 16-byte note repeated across 64 KiB, referenced by 200 overlapping PT_NOTE headers
    one_note = struct.pack("<III", 4, 4, elf.NT_GNU_BUILD_ID) + b"GNU\x00" + b"\xaa\xbb\xcc\xdd"
    note_region = one_note * (65536 // len(one_note))
    phdrs = [
        (elf.PT_NOTE, 4, 0x20000 + i * 4, 0x20000 + i * 4, 65536 - i * 4, 65536 - i * 4, 4)
        for i in range(200)
    ]
    img = _make_elf64_image(phdrs=phdrs, payload_offset=0x20000, payload=note_region)

    with pytest.raises(elf.ElfError, match="note"):
        elf.parse_elf(lambda off, ln: bytes(img[off : off + ln]), len(img))


def test_p2_elf_overlapping_exec_pt_load_entropy_global_budget() -> None:
    code_size = 512 * 1024  # 512 KiB region
    code_blob = bytes((i * 73) & 0xFF for i in range(code_size))
    # 400 overlapping PT_LOAD | PF_X segments pointing into the same 512 KiB region
    phdrs = [
        (elf.PT_LOAD, elf.PF_X | 4, 0x30000 + (i % 64), 0x100000 + (i % 64), code_size - 64, code_size - 64, 0x1000)
        for i in range(400)
    ]
    img = _make_elf64_image(phdrs=phdrs, payload_offset=0x30000, payload=code_blob)

    bytes_read = {"total": 0}

    def _counting_reader(off: int, ln: int) -> bytes:
        chunk = bytes(img[off : off + ln])
        bytes_read["total"] += len(chunk)
        return chunk

    t0 = time.monotonic()
    report = elf.parse_elf(_counting_reader, len(img))
    elapsed = time.monotonic() - t0

    assert report.info["executable_entropy"] is not None
    assert elapsed < 0.5
    # Interval-union dedup + global budget reads the overlapping 512 KiB region ONCE (< 1 MiB) instead of 200 MiB!
    assert bytes_read["total"] < 1024 * 1024


def test_p3_extract_elf_seeds_overlapping_symtab_headers_global_budget() -> None:
    # Build strtab + symtab with 2,000 function symbols, then point 400 SHT_SYMTAB headers at it
    strtab = b"\x00func_alpha\x00func_beta\x00"
    syms = bytearray(24)  # STN_UNDEF
    for idx in range(2_000):
        name_off = 1 if idx % 2 == 0 else 12
        info = (elf.STB_GLOBAL << 4) | elf.STT_FUNC
        syms.extend(struct.pack("<IBBHQQ", name_off, info, 0, 1, 0x401000 + idx * 16, 16))
    payload = strtab + bytes(syms)
    str_off = 0x40000
    sym_off = str_off + len(strtab)

    shdrs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),  # SHT_STRTAB at index 1
    ]
    for _ in range(400):
        shdrs.append((0, elf.SHT_SYMTAB, 0, 0, sym_off, len(syms), 1, 0, 8, 24))
    img = _make_elf64_image(
        phdrs=[(elf.PT_LOAD, elf.PF_X | 4, 0, 0x400000, 0x1000, 0x1000, 0x1000)],
        shdrs=shdrs,
        payload_offset=str_off,
        payload=payload,
    )

    sym_reads = {"bytes": 0}

    def _reader(off: int, ln: int) -> bytes:
        chunk = bytes(img[off : off + ln])
        if off >= sym_off:
            sym_reads["bytes"] += len(chunk)
        return chunk

    t0 = time.monotonic()
    seeds = elf.extract_elf_seeds(_reader, len(img))
    elapsed = time.monotonic() - t0

    assert seeds is not None
    assert len(seeds.functions) == 2_000
    assert elapsed < 0.5
    # Reads the symtab region ONLY ONCE instead of 400 times!
    assert sym_reads["bytes"] == len(syms)


def test_p6_objc_chained_shared_method_and_protocol_lists_global_budget() -> None:
    base = 0x100000000
    buf = bytearray(0x80000)

    def _write(va: int, data: bytes) -> int:
        off = va - base
        buf[off : off + len(data)] = data
        return va

    # Shared 500-entry relative method list + shared protocol list referenced by 400 distinct classes
    sel_va = _write(base + 0x2000, b"sharedMethod:\x00")
    types_va = _write(base + 0x2020, b"v16@0:8\x00")
    proto_name_va = _write(base + 0x2040, b"SharedProto\x00")
    imp_base = base + 0x1000

    ml_va = base + 0x4000
    ml_count = 500
    ml_blob = bytearray(struct.pack("<II", objc_chained.METHOD_LIST_IS_SMALL_FLAG | objc_chained.METHOD_LIST_DIRECT_SELECTOR_FLAG | 12, ml_count))
    for i in range(ml_count):
        eva = ml_va + 8 + i * 12
        imp_va = imp_base + (i % 64) * 4
        ml_blob.extend(struct.pack("<iii", sel_va - eva, types_va - (eva + 4), imp_va - (eva + 8)))
    _write(ml_va, bytes(ml_blob))

    proto_va = base + 0x9000
    _write(proto_va, struct.pack("<QQQQQQQ", 0, proto_name_va, 0, 0, 0, 0, 0))
    proto_list_va = base + 0x9100
    _write(proto_list_va, struct.pack("<QQ", 1, proto_va))

    num_classes = 400
    classlist_va = base + 0xA000
    cursor = base + 0x10000
    for idx in range(num_classes):
        cname_va = _write(cursor, f"HostileCls_{idx}\x00".encode("ascii"))
        cursor += 32
        ro_va = cursor
        _write(ro_va, struct.pack("<IIIIQQQQ", 0, 8, 16, 0, 0, cname_va, ml_va, proto_list_va))
        cursor += 64
        cls_va = cursor
        _write(cls_va, struct.pack("<QQQQQ", 0, 0, 0, 0, ro_va))
        cursor += 48
        _write(classlist_va + idx * 8, struct.pack("<Q", cls_va))

    ml_header_reads = {"count": 0}

    def _read_bytes(va: int, n: int) -> bytes | None:
        if va == ml_va + 8:
            ml_header_reads["count"] += 1
        off = va - base
        if off < 0 or off + n > len(buf):
            return None
        return bytes(buf[off : off + n])

    ctx = objc_chained.ChainedFixupContext(
        read_bytes=_read_bytes,
        mapped_ranges=((base, base + len(buf)),),
        exec_ranges=((base + 0x1000, base + 0x2000),),
        image_base=base,
    )

    t0 = time.monotonic()
    parsed = objc_chained.parse_objc_metadata(
        ctx,
        section_ranges={"classes": [(classlist_va, num_classes * 8)], "categories": [], "protocols": []},
        max_total_records=100,
        max_total_methods=2_500,
        max_total_protocol_refs=50,
    )
    elapsed = time.monotonic() - t0

    assert parsed is not None
    assert elapsed < 0.5
    # Shared method list body at ml_va + 8 was read ONLY ONCE!
    assert ml_header_reads["count"] == 1
    assert len(parsed.classes) == 100
    total_methods_attached = sum(len(c["instance_methods"]) for c in parsed.classes)
    assert total_methods_attached == 2_500
    total_protos_attached = sum(len(c["protocols"]) for c in parsed.classes)
    assert total_protos_attached == 50


def test_t1_t3_filestore_stalled_upload_deadline_and_atomic_tombstone_sweep(tmp_path: Path) -> None:
    # 1. Wall-clock timeout when client stops sending chunks (0-byte stall)
    store = FileStore(tmp_path / "files", pending_ttl_seconds=60, max_pending=2)
    fid1 = store.reserve_upload("stalled1.bin")

    async def _stalled_stream() -> AsyncIterator[bytes]:
        yield b"part1"
        await asyncio.sleep(10.0)
        yield b"never"

    async def _run_wallclock_timeout() -> None:
        t0 = time.monotonic()
        with pytest.raises(TicketError, match="过期"):
            await store.write_upload(
                fid1,
                _stalled_stream(),
                max_bytes=1024,
                deadline=time.time() + 0.06,
            )
        assert (time.monotonic() - t0) < 1.0

    asyncio.run(_run_wallclock_timeout())
    assert fid1 not in store._inflight

    # 2. Fake-clock stalled sessions holding all max_pending=2 slots are reclaimed by _sweep_stale_pending
    now_box = [1_000_000.0]
    clock = lambda: now_box[0]  # noqa: E731
    fid_a = fid1  # slot directory still has pending.json and is retryable until expired
    fid_b = store.reserve_upload("stalled2.bin")

    async def _run_sweep_reclaim() -> None:
        hold = asyncio.Event()

        async def _hang() -> AsyncIterator[bytes]:
            await hold.wait()
            yield b""

        t_a = asyncio.create_task(store.write_upload(fid_a, _hang(), max_bytes=100, deadline=clock() + 30.0, clock=clock))
        t_b = asyncio.create_task(store.write_upload(fid_b, _hang(), max_bytes=100, deadline=clock() + 30.0, clock=clock))
        await asyncio.sleep(0.02)
        assert fid_a in store._inflight and fid_b in store._inflight

        # Before expiry, both slots are alive so max_pending=2 blocks a 3rd reservation
        with pytest.raises(files.FileStoreError, match="上限"):
            store.reserve_upload("third.bin")

        # Advance clock past upload session deadline -> reserve_upload sweeps both expired inflight sessions!
        now_box[0] += 35.0
        fid_c = store.reserve_upload("third.bin")
        assert len(fid_c) == 32
        assert fid_a not in store._inflight and fid_b not in store._inflight
        assert not (store.root / fid_a).exists()
        assert not (store.root / fid_b).exists()

        # Both stalled tasks wake immediately with TicketError via atomic cancel_cb
        with pytest.raises(TicketError):
            await t_a
        with pytest.raises(TicketError):
            await t_b

    asyncio.run(_run_sweep_reclaim())


def test_w7p_l1_bundle_inspect_aab_and_apk_set_passes_contains_none(tmp_path: Path) -> None:
    transfer = FileTransfer(
        store=FileStore(tmp_path / "store"),
        tickets=TransferTickets(ttl_seconds=60),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=10 * 1024 * 1024,
    )
    reg = ToolRegistry()
    file_tools.register_file_tools(reg, SimpleNamespace(open_paths=lambda: set()), transfer)
    bundle_inspect = {t.name: t.handler for t in reg.all_tools()}["bundle_inspect"]

    mini_elf = _make_elf64_image(
        phdrs=[(elf.PT_LOAD, elf.PF_X | 4, 0, 0x400000, 64, 64, 0x1000)],
        payload_offset=64,
        payload=b"\x90" * 64,
    )

    # 1. Android App Bundle (.aab)
    aab_buf = io.BytesIO()
    with zipfile.ZipFile(aab_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", b"\x0a\x00")
        zf.writestr("base/lib/arm64-v8a/libnative.so", bytes(mini_elf))
    stored_aab = transfer.store.add_export("app.aab", lambda s: s.write(aab_buf.getvalue()))
    assert stored_aab.format.format == "aab"

    aab_info = bundle_inspect(stored_aab.file_id)
    assert aab_info["bundle_type"] == "aab"
    assert aab_info["native_libraries"] == {"arm64-v8a": ["base/lib/arm64-v8a/libnative.so"]}
    assert [m["path"] for m in aab_info["members"]] == ["base/lib/arm64-v8a/libnative.so"]

    # 2. APK set (.apks)
    inner_apk = io.BytesIO()
    with zipfile.ZipFile(inner_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 16)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
    apks_buf = io.BytesIO()
    with zipfile.ZipFile(apks_buf, "w") as zf:
        zf.writestr("splits/base-master.apk", inner_apk.getvalue())
        zf.writestr("splits/base-arm64_v8a.apk", inner_apk.getvalue())
    stored_apks = transfer.store.add_export("bundle.apks", lambda s: s.write(apks_buf.getvalue()))
    assert stored_apks.format.format == "apk_set"

    apks_info = bundle_inspect(stored_apks.file_id)
    assert apks_info["bundle_type"] == "apk_set"
    assert apks_info["apk_set"]["total"] == 2
    assert len(apks_info["members"]) == 2


def test_w7p_h6_h7_ext_archives_read_bounded_cap_and_tar_skipped_member_bomb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # H6: even if caller passes 4 GiB max_upload_bytes, _read_bounded clamps strictly to MAX_IN_MEMORY_BYTES
    monkeypatch.setattr(ext_archives, "MAX_IN_MEMORY_BYTES", 32 * 1024)
    big_stream = io.BytesIO(b"Z" * (64 * 1024))
    with pytest.raises(ArchiveError, match="超过大小上限"):
        ext_archives._read_bounded(big_stream, 4 * 1024 * 1024 * 1024, label="huge.bin")

    # Small single-chunk read works cleanly
    small_data = b"hello-bounded"
    assert ext_archives._read_bounded(io.BytesIO(small_data), 4 * 1024 * 1024 * 1024, label="ok.bin") == small_data

    # H7a: tar.gz where an unsafe traversal member "../bomb" exceeds max_bytes MUST be rejected
    # BEFORE tarfile seeks/decompresses its body!
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        evil = tarfile.TarInfo("../bomb.bin")
        evil_payload = b"\x00" * (24 * 1024)
        evil.size = len(evil_payload)
        tf.addfile(evil, io.BytesIO(evil_payload))

        clean = tarfile.TarInfo("usr/bin/ok")
        clean_payload = b"\x7fELF" + b"\x00" * 60
        clean.size = len(clean_payload)
        tf.addfile(clean, io.BytesIO(clean_payload))

    tgz_traversal_bomb = tmp_path / "traversal_bomb.tar.gz"
    tgz_traversal_bomb.write_bytes(gzip.compress(raw_tar.getvalue()))

    with pytest.raises(ArchiveError, match="超过上限"):
        ext_archives.inspect_archive(tgz_traversal_bomb, max_bytes=4096)

    # H7b: cumulative skipped unsafe members exceeding max_bytes also rejected before decompression
    raw_cum = io.BytesIO()
    with tarfile.open(fileobj=raw_cum, mode="w") as tf:
        for idx in range(5):
            item = tarfile.TarInfo(f"../part_{idx}.bin")
            item.size = 1024
            tf.addfile(item, io.BytesIO(b"A" * 1024))
    tgz_cum_bomb = tmp_path / "cum_skipped_bomb.tar.gz"
    tgz_cum_bomb.write_bytes(gzip.compress(raw_cum.getvalue()))

    with pytest.raises(ArchiveError, match="超过上限"):
        ext_archives.inspect_archive(tgz_cum_bomb, max_bytes=3000)


# ---------------------------------------------------------------------------
# 5. Wave-2 Follow-ups (#27 edge cases + #28 live telemetry C-5a & C-10d)
# ---------------------------------------------------------------------------


def test_s4_cyclic_container_repr_str_and_bytes_percent_a_r_prealloc() -> None:
    # #27.1: cyclic containers render cleanly in O(1) without false-positive SandboxError
    out = execute_sandbox_script(
        "a = []\n"
        "a.extend([a, a])\n"
        "d = {}\n"
        "d['self'] = d\n"
        "result = [repr(a), str(a), repr(d), (b'%r' % (a,)).decode('ascii')]",
        ghidra_api={},
    )
    assert out["result"] == [
        "[[...], [...]]",
        "[[...], [...]]",
        "{'self': {...}}",
        "[[...], [...]]",
    ]

    # #27.2: bytes % with %a / %r (both positional and mapping) estimates output BEFORE C ascii() alloc
    dag_setup = (
        "x = ['a' * 1024] * 16\n"
        "for _ in range(4):\n"
        "    x = [x] * 10\n"
    )
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        with pytest.raises(SandboxError, match="exceeds maximum allowed"):
            execute_sandbox_script(
                dag_setup + "result = b'%a' % (x,)",
                ghidra_api={},
            )
        with pytest.raises(SandboxError, match="exceeds maximum allowed"):
            execute_sandbox_script(
                dag_setup + "result = b'%(payload)r' % {'payload': x}",
                ghidra_api={},
            )
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak_bytes < 8 * 1024 * 1024


def test_c5a_objc_xrefs_respects_timeout_and_sandbox_deadline_without_cache_poison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp.search_index import save_objc_selector_impls

    class _Ref:
        def __init__(self, origin: int) -> None:
            self._origin = _FakeAddr(origin)

        def getFromAddress(self) -> _FakeAddr:
            return self._origin

    class _MachOProgram:
        def getExecutableFormat(self) -> str:
            return "Mac OS X Mach-O"

        def getDefaultPointerSize(self) -> int:
            return 8

        def getMemory(self) -> Any:
            return self

        def getBlocks(self) -> list[Any]:
            return []

        def getBlock(self, _addr: Any) -> None:
            return None

        def getListing(self) -> Any:
            return self

        def getInstructionContaining(self, _addr: Any) -> Any:
            return object()

        def getReferenceManager(self) -> Any:
            return self

        def getReferencesTo(self, addr: _FakeAddr) -> list[_Ref]:
            return [_Ref(0x100002010)] if addr.offset == 0x100005000 else []

        def getFunctionManager(self) -> Any:
            return None

    prog = _MachOProgram()
    monkeypatch.setattr(objc, "_selector_strings", lambda _w, _p, _s: [_FakeAddr(0x100006000)])
    monkeypatch.setattr(objc, "_selref_slots", lambda _w, _p, _s: [_FakeAddr(0x100005000)])

    # 1) Warm SQLite objc_selector_impls skips cold mmap / Objc2TypeMetadata build completely
    db_path = tmp_path / "warm_objc.sqlite3"
    save_objc_selector_impls(
        db_path,
        {"updateLocation:": ({"class": "LocationTracker", "kind": "instance", "address": "0x100004000"},)},
    )
    monkeypatch.setattr(
        objc,
        "_try_load_mmap_objc_index",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not build cold mmap index when SQLite warm")),
    )
    monkeypatch.setattr(
        objc,
        "_load_objc_metadata",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not build Objc2TypeMetadata when SQLite warm")),
    )
    warm_ws = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: prog),
        search_index_path=lambda _pid: db_path,
        search_index_lock=lambda _pid: contextmanager(lambda: (yield))(),
    )
    warm_reg = ToolRegistry()
    objc.register_objc_tools(warm_reg, warm_ws)  # type: ignore[arg-type]
    warm_xrefs = {t.name: t.handler for t in warm_reg.enabled_tools()}["objc_xrefs"]

    for bad_timeout in (0, -1.0, 301.0, True):
        with pytest.raises(ToolInputError, match="timeout_seconds"):
            warm_xrefs("p1", "updateLocation:", timeout_seconds=bad_timeout)  # type: ignore[arg-type]

    warm_res = warm_xrefs("p1", "updateLocation:")
    assert warm_res["implementations"] == [
        {"class": "LocationTracker", "kind": "instance", "address": "0x100004000"}
    ]
    assert len(warm_res["call_sites"]) == 1

    # 2) Cold objc_xrefs inside sandbox deadline clamps timeout, returns call_sites fast, and never poisons cache
    monkeypatch.setattr(objc, "_try_load_mmap_objc_index", lambda *_a, **_k: None)
    observed_timeouts: list[float | None] = []
    should_timeout = {"value": True}

    class _FakeMeta:
        def getClasses(self) -> list[Any]:
            vault = SimpleNamespace(
                getData=lambda: SimpleNamespace(
                    getName=lambda: "LocationTracker",
                    getBaseMethods=lambda: SimpleNamespace(
                        getMethods=lambda: [
                            SimpleNamespace(getName=lambda: "updateLocation:", getImplementation=lambda: 0x100004000)
                        ]
                    ),
                ),
                getISA=lambda: None,
            )
            return [vault]

        def getCategories(self) -> list[Any]:
            return []

        def close(self) -> None:
            return None

    def _budgeted_meta(_w: Any, _p: Any, *, timeout_seconds: float | None = None, program_id: str | None = None) -> Any:
        observed_timeouts.append(timeout_seconds)
        if should_timeout["value"]:
            raise binary._ObjcMetadataCancelled(in_progress=False)
        return _FakeMeta()

    monkeypatch.setattr(objc, "_load_objc_metadata", _budgeted_meta)
    artifacts: dict[tuple[str, str], Any] = {}

    def _cached_artifact(pid: str, key: str, loader: Any) -> Any:
        if (pid, key) not in artifacts:
            artifacts[(pid, key)] = loader()
        return artifacts[(pid, key)]

    cold_ws = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: prog),
        cached_artifact=_cached_artifact,
    )
    cold_reg = ToolRegistry()
    objc.register_objc_tools(cold_reg, cold_ws)  # type: ignore[arg-type]
    cold_xrefs = {t.name: t.handler for t in cold_reg.enabled_tools()}["objc_xrefs"]

    sb_out = execute_sandbox_script(
        "result = ghidra.objc_xrefs('p1', 'updateLocation:', timeout_seconds=20.0)",
        ghidra_api={"objc_xrefs": cold_xrefs},
        limits=SandboxLimits(timeout_seconds=0.4),
    )
    assert observed_timeouts and observed_timeouts[0] is not None and observed_timeouts[0] <= 0.45
    assert sb_out["result"]["implementations_timed_out"] is True
    assert len(sb_out["result"]["call_sites"]) == 1
    assert ("p1", "objc_selector_impls") not in artifacts

    # Subsequent call when metadata completes gets full implementations (cache was NOT poisoned)
    should_timeout["value"] = False
    ok_res = cold_xrefs("p1", "updateLocation:", timeout_seconds=5.0)
    assert "implementations_timed_out" not in ok_res
    assert ok_res["implementations"] == [
        {"class": "LocationTracker", "kind": "instance", "address": "0x100004000"}
    ]

    # 3) _make_symbol_resolver short-circuits JNI calls once deadline expires, and _try_load_mmap_objc_index
    #    does not poison cached_artifact with a time-truncated ParsedObjcIndex
    jni_calls = {"count": 0}
    fake_sym_prog = SimpleNamespace(
        getSymbolTable=lambda: SimpleNamespace(
            getPrimarySymbol=lambda _a: (jni_calls.__setitem__("count", jni_calls["count"] + 1) or None)
        ),
        getReferenceManager=lambda: None,
        getAddressFactory=lambda: SimpleNamespace(getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda va: va)),
    )
    expired_resolver = binary._make_symbol_resolver(None, fake_sym_prog, deadline=time.monotonic() - 0.01)
    assert expired_resolver(0x100004000) is None
    assert jni_calls["count"] == 0


def test_c10d_facade_decompile_addresses_alias_and_inspect_call_sites_limit_alias() -> None:
    # 1) facade.decompile accepts `addresses` for batch & single-shot, and rejects conflicting address vs addresses
    decomp_calls: list[str] = []
    internal = ToolRegistry(max_default_tools=None)
    internal.register(
        ToolDefinition(
            name="decompile_function",
            description="test.\n\n输入输出与副作用：test。\n\n何时使用：test。",
            handler=lambda program_id, address, max_chars=24000, force=False: (
                decomp_calls.append(address) or {"program_id": program_id, "address": address, "code": "void f(void) {}"}
            ),
        )
    )
    public = build_facade_registry(internal, InternalToolRunner(internal))
    dec = {t.name: t.handler for t in public.enabled_tools()}["decompile"]

    batch = asyncio.run(dec(program_id="p1", addresses=["0x1000", "0x2000"]))
    assert batch["count"] == 2 and batch["ok_count"] == 2 and batch["error_count"] == 0
    assert decomp_calls == ["0x1000", "0x2000"]

    same = asyncio.run(dec(program_id="p1", address="0x3000", addresses="0x3000"))
    assert same["address"] == "0x3000"

    with pytest.raises(ToolInputError, match="参数冲突"):
        asyncio.run(dec(program_id="p1", address="0x1000", addresses=["0x2000"]))

    # 2) code_sandbox ghidra.inspect_call_sites translates limit / count / max_results -> max_sites
    captured_max_sites: list[int] = []

    def _inspect_call_sites(program_id: str, callee: str, max_sites: int = 32) -> dict[str, Any]:
        captured_max_sites.append(max_sites)
        return {"program_id": program_id, "callee": callee, "max_sites": max_sites}

    sb_res = execute_sandbox_script(
        "r1 = ghidra.inspect_call_sites('p1', '0x1000', limit=7)\n"
        "r2 = ghidra.inspect_call_sites('p1', '0x1000', count=5)\n"
        "r3 = ghidra.inspect_call_sites('p1', '0x1000', max_results=9)\n"
        "result = [r1['max_sites'], r2['max_sites'], r3['max_sites']]",
        ghidra_api={"inspect_call_sites": _inspect_call_sites},
    )
    assert sb_res["result"] == [7, 5, 9]
    assert captured_max_sites == [7, 5, 9]

