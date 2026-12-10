from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sys
from types import SimpleNamespace

from ghidra_mcp import memory_cache
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import WorkspaceError
from ghidra_mcp.tools import android, triage


class _FakeAddress(str):
    def isMemoryAddress(self) -> bool:
        return True


def _make_export_program(
    exports: dict[str, tuple[str, str | None]],
    *,
    executable_format: str = "Mac OS X Mach-O",
    processor: str = "AARCH64",
    pointer_size: int = 8,
    on_global_lookup: list[str] | None = None,
    on_entry_iter: list[int] | None = None,
) -> SimpleNamespace:
    addr_to_symbols: dict[_FakeAddress, list[SimpleNamespace]] = {}
    addr_to_func: dict[str, str | None] = {}
    for sym_name, (addr_text, func_name) in exports.items():
        addr = _FakeAddress(addr_text)
        addr_to_func[addr_text] = func_name
        symbol = SimpleNamespace(
            isExternal=lambda: False,
            isExternalEntryPoint=lambda: True,
            getName=lambda n=sym_name: n,
            getAddress=lambda a=addr: a,
        )
        addr_to_symbols.setdefault(addr, []).append(symbol)

    def entry_iter():
        if on_entry_iter is not None:
            on_entry_iter.append(1)
        return iter(addr_to_symbols.keys())

    def get_global(name: str):
        if on_global_lookup is not None:
            on_global_lookup.append(name)
        return []

    table = SimpleNamespace(
        getExternalEntryPointIterator=entry_iter,
        getSymbols=lambda addr: addr_to_symbols.get(addr, []),
        getGlobalSymbols=get_global,
    )
    functions = SimpleNamespace(
        getFunctionAt=lambda addr: (
            None
            if addr_to_func.get(str(addr)) is None
            else SimpleNamespace(getName=lambda n=addr_to_func[str(addr)]: n)
        )
    )
    return SimpleNamespace(
        getExecutableFormat=lambda: executable_format,
        getLanguage=lambda: SimpleNamespace(getProcessor=lambda: processor),
        getDefaultPointerSize=lambda: pointer_size,
        getSymbolTable=lambda: table,
        getFunctionManager=lambda: functions,
    )


def _make_import_location(name: str, library: str) -> SimpleNamespace:
    return SimpleNamespace(
        getLabel=lambda: name,
        getLibraryName=lambda: library,
        getAddress=lambda: None,
        getExternalSpaceAddress=lambda: None,
        getOriginalImportedName=lambda: None,
        isFunction=lambda: True,
    )


def test_imports_resolve_acquires_sibling_read_lock_and_caches_exports_map(monkeypatch) -> None:
    main = _make_export_program({})
    global_lookups: list[str] = []
    entry_iters: list[int] = []
    kit = _make_export_program(
        {
            "_ProbeAdd": ("100001000", "ProbeAdd"),
            "_ProbeSub": ("100001040", "ProbeSub"),
        },
        on_global_lookup=global_lookups,
        on_entry_iter=entry_iters,
    )
    programs = {
        "app": (main, {"file_id": "F", "member": "P.app/P"}),
        "kit": (kit, {"file_id": "F", "member": "P.app/Frameworks/ProbeKit.framework/ProbeKit"}),
    }

    real_locks = ProgramLocks()
    lock_events: list[tuple[str, str]] = []

    class TrackingLocks:
        @contextmanager
        def hold_read(self, program_id: str):
            lock_events.append(("enter", program_id))
            with real_locks.hold_read(program_id):
                yield
            lock_events.append(("exit", program_id))

    artifact_cache: dict[tuple[str, str], object] = {}

    class Workspace:
        def get(self, program_id: str):
            if program_id not in programs:
                raise WorkspaceError(f"missing {program_id}")
            return SimpleNamespace(getCurrentProgram=lambda: programs[program_id][0])

        def source_of(self, program_id: str):
            return programs[program_id][1]

        def list_open(self, parent=None):
            return [
                {"program_id": pid, "source": src}
                for pid, (_, src) in programs.items()
                if src.get("member") is not None and src.get("file_id") == parent
            ]

        def cached_artifact(self, program_id: str, key: str, loader):
            cache_key = (program_id, key)
            if cache_key not in artifact_cache:
                artifact_cache[cache_key] = loader()
            return artifact_cache[cache_key]

    jobs = SimpleNamespace(
        active_job_for=lambda _pid: None,
        program_locks=TrackingLocks(),
    )
    registry = ToolRegistry()
    triage.register_triage_tools(registry, Workspace(), jobs)
    handler = {t.name: t.handler for t in registry.enabled_tools()}["imports_resolve"]

    locations = [
        _make_import_location("_ProbeAdd", "@rpath/ProbeKit.framework/ProbeKit"),
        _make_import_location("ProbeSub", "@rpath/ProbeKit.framework/ProbeKit"),
        _make_import_location("_Missing", "@rpath/ProbeKit.framework/ProbeKit"),
    ]
    monkeypatch.setattr(triage, "_imports", lambda _p: iter(locations))
    monkeypatch.setattr(
        triage,
        "_linked_libraries",
        lambda _p, _fmt: ["@rpath/ProbeKit.framework/ProbeKit"],
    )
    monkeypatch.setattr(triage, "_soname", lambda _p: None)

    report1 = handler("app")
    assert report1["resolved_total"] == 2
    assert [row["name"] for row in report1["resolved"]] == ["_ProbeAdd", "ProbeSub"]
    assert report1["unresolved"] == ["_Missing"]
    # 绝不走 O(imports * 3 * siblings) 的 getGlobalSymbols JNI 风暴
    assert global_lookups == []
    # 只扫描一次入口点并写入 exports_map 缓存
    assert len(entry_iters) == 1
    assert ("kit", "exports_map") in artifact_cache
    # 先释放主会话读锁再按个获取兄弟会话读锁，绝不同时持有两把 ProgramLocks
    assert lock_events == [("enter", "app"), ("exit", "app"), ("enter", "kit"), ("exit", "kit")]
    assert not real_locks.is_held("kit")

    # 第二次调用复用缓存的 exports_map，不再遍历 Ghidra 符号表
    report2 = handler("app")
    assert report2["resolved_total"] == 2
    assert len(entry_iters) == 1
    assert lock_events == [
        ("enter", "app"),
        ("exit", "app"),
        ("enter", "kit"),
        ("exit", "kit"),
        ("enter", "app"),
        ("exit", "app"),
        ("enter", "kit"),
        ("exit", "kit"),
    ]


def test_imports_resolve_skips_sibling_closed_while_acquiring_lock(monkeypatch) -> None:
    main = _make_export_program({})
    programs = {
        "app": (main, {"file_id": "F", "member": "P.app/P"}),
    }

    class Workspace:
        def get(self, program_id: str):
            if program_id not in programs:
                raise WorkspaceError(f"closed {program_id}")
            return SimpleNamespace(getCurrentProgram=lambda: programs[program_id][0])

        def source_of(self, program_id: str):
            return programs[program_id][1]

        def list_open(self, parent=None):
            return [
                {"program_id": "app", "source": programs["app"][1]},
                {
                    "program_id": "gone",
                    "source": {"file_id": "F", "member": "P.app/Frameworks/Gone.framework/Gone"},
                },
            ]

    jobs = SimpleNamespace(
        active_job_for=lambda _pid: None,
        program_locks=ProgramLocks(),
    )
    registry = ToolRegistry()
    triage.register_triage_tools(registry, Workspace(), jobs)
    handler = {t.name: t.handler for t in registry.enabled_tools()}["imports_resolve"]

    monkeypatch.setattr(triage, "_imports", lambda _p: iter([]))
    monkeypatch.setattr(triage, "_linked_libraries", lambda _p, _fmt: [])

    report = handler("app")
    assert report["siblings"] == []
    assert report["resolved_total"] == 0


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def __str__(self) -> str:
        return f"{self._offset:08x}"


def test_security_scan_reads_data_segments_via_mirror_beyond_256mb_budget(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(android, "_MAX_IMAGE_BYTES", 64)
    text_payload = b"\x00" * 128
    cstring_payload = b"\x00http://insecure.example.com/api\x00/Applications/Cydia.app\x00"

    def make_block(name: str, start: int, payload: bytes, executable: bool):
        start_addr = _FakeAddr(start)
        return SimpleNamespace(
            getName=lambda: name,
            getStart=lambda: start_addr,
            getSize=lambda: len(payload),
            isInitialized=lambda: True,
            isOverlay=lambda: False,
            isExecute=lambda: executable,
            getBytes=lambda *_args: (_ for _ in ()).throw(AssertionError("should use mmap mirror")),
        )

    blocks = [
        make_block("__text", 0x1000, text_payload, True),
        make_block("__cstring", 0x2000, cstring_payload, False),
    ]
    program = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: blocks),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
        getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=lambda _a: None),
        getListing=lambda: SimpleNamespace(getDataContaining=lambda _a: None),
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=lambda _a: []),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}")
        ),
    )

    bin_path = tmp_path / "big.mcp_mem.bin"
    raw = text_payload + cstring_payload
    bin_path.write_bytes(raw)
    mirror = memory_cache.MemoryMirror(
        bin_path,
        memory_cache._meta_path_for(bin_path),
        (
            memory_cache.MappedBlockMeta("00001000", len(text_payload), 0),
            memory_cache.MappedBlockMeta("00002000", len(cstring_payload), len(text_payload)),
        ),
        len(raw),
    )
    try:
        workspace = SimpleNamespace(
            get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: program),
            get_memory_mirror=lambda _pid, _api, _blocks, _fn: mirror,
            analysis_state=lambda _pid: {"analysis_profile": "full"},
        )
        registry = ToolRegistry()
        triage.register_triage_tools(registry, workspace, SimpleNamespace(active_job_for=lambda _: None))
        handler = {t.name: t.handler for t in registry.enabled_tools()}["security_scan"]

        monkeypatch.setattr(triage, "_imports", lambda _p: iter([]))
        report = handler("big")

        rules = {finding["rule"] for finding in report["findings"]}
        assert {"network.cleartext_url", "environment.jailbreak_path"} <= rules
        assert report["memory_truncated"] is False
        assert report["memory_skipped_blocks"] == 0
        assert report["bytes_scanned"] == len(raw)
    finally:
        mirror.close()


def test_security_scan_fallback_finds_cstring_when_text_exceeds_budget(monkeypatch) -> None:
    class FakeJArray:
        def __init__(self, _kind):
            pass

        def __call__(self, size: int):
            return bytearray(size)

    monkeypatch.setitem(sys.modules, "jpype", SimpleNamespace(JArray=FakeJArray, JByte=object()))
    monkeypatch.setattr(android, "_MAX_IMAGE_BYTES", 80)

    text_payload = b"\x90" * 120
    cstring_payload = b"\x00http://fallback.example.com/a\x00"

    def make_block(name: str, start: int, payload: bytes, executable: bool):
        def get_bytes(_start, buf):
            buf[:] = payload

        return SimpleNamespace(
            getName=lambda: name,
            getStart=lambda: _FakeAddr(start),
            getSize=lambda: len(payload),
            isInitialized=lambda: True,
            isOverlay=lambda: False,
            isExecute=lambda: executable,
            getBytes=get_bytes,
        )

    blocks = [
        make_block("__text", 0x1000, text_payload, True),
        make_block("__cstring", 0x2000, cstring_payload, False),
    ]
    program = SimpleNamespace(
        getExecutableFormat=lambda: "Mac OS X Mach-O",
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: blocks),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(isBigEndian=lambda: False, getProcessor=lambda: "AARCH64"),
        getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=lambda _a: None),
        getListing=lambda: SimpleNamespace(getDataContaining=lambda _a: None),
        getReferenceManager=lambda: SimpleNamespace(getReferencesTo=lambda _a: []),
        getAddressFactory=lambda: SimpleNamespace(
            getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}")
        ),
    )
    workspace = SimpleNamespace(
        get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: program),
        analysis_state=lambda _pid: {"analysis_profile": "full"},
    )
    registry = ToolRegistry()
    triage.register_triage_tools(registry, workspace, SimpleNamespace(active_job_for=lambda _: None))
    handler = {t.name: t.handler for t in registry.enabled_tools()}["security_scan"]

    monkeypatch.setattr(triage, "_imports", lambda _p: iter([]))
    report = handler("big")

    rules = {finding["rule"] for finding in report["findings"]}
    assert "network.cleartext_url" in rules
    assert report["memory_truncated"] is True
    assert report["memory_skipped_blocks"] == 1
    assert report["memory_skipped_bytes"] == len(text_payload)
