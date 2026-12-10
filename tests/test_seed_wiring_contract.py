"""Seed catalog wiring contract tests (pre-analysis extraction, busy-bypass, safe lazy materialization, disk budget)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import runtime as runtime_mod
from ghidra_mcp import search_index
from ghidra_mcp.cache_policy import DiskCacheBudget
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.server import _IN_BUSY_BYPASS
from ghidra_mcp.tools import analysis as analysis_tools
from ghidra_mcp.tools import navigation as navigation_tools
from ghidra_mcp.tools import programs as program_tools


@dataclass(frozen=True)
class FakeSeedFunction:
    entry: int
    end: int | None
    name: str
    source: str


class FakeSeedCatalog:
    def __init__(
        self,
        functions: list[FakeSeedFunction],
        *,
        format: str = "macho",
        arch: str = "arm64",
        image_base: int = 0x100000000,
        data_in_code: tuple[tuple[int, int], ...] = (),
        file_size: int = 0,
        file_mtime_ns: int = 0,
    ) -> None:
        self.format = format
        self.arch = arch
        self.image_base = image_base
        self.functions = list(functions)
        self.data_in_code = data_in_code
        self.file_size = file_size
        self.file_mtime_ns = file_mtime_ns

    def lookup_enclosing(self, addr: int) -> FakeSeedFunction | None:
        for fn in self.functions:
            if fn.end is not None:
                if fn.entry <= addr < fn.end:
                    return fn
            elif fn.entry == addr:
                return fn
        return None

    def query(
        self, pattern: str | None = None, *, offset: int = 0, limit: int = 100
    ) -> tuple[list[FakeSeedFunction], int]:
        items = self.functions
        if pattern:
            needle = pattern.lower()
            items = [
                fn
                for fn in items
                if needle in (fn.name or f"sub_{fn.entry:x}").lower()
            ]
        return items[offset : offset + limit], len(items)


def _write_ghidra_version(install_dir: Path) -> None:
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")


@dataclass
class FakeFunctionObj:
    name: str
    entry: str
    signature: str = ""
    external: bool = False
    thunk: bool = False

    def getName(self) -> str:
        return self.name

    def getEntryPoint(self) -> str:
        return self.entry

    def getSignature(self) -> str:
        return self.signature or f"void {self.name}(void)"

    def isExternal(self) -> bool:
        return self.external

    def isThunk(self) -> bool:
        return self.thunk


class FakeListing:
    def __init__(self, defined_data_addrs: set[str] | None = None) -> None:
        self.defined_data_addrs = defined_data_addrs or set()

    def getDefinedDataContaining(self, addr: Any) -> object | None:
        return object() if str(addr) in self.defined_data_addrs else None


class FakeFunctionManager:
    def __init__(self, functions: dict[str, FakeFunctionObj] | None = None) -> None:
        self.functions: dict[str, FakeFunctionObj] = dict(functions or {})

    def getFunctionContaining(self, addr: Any) -> FakeFunctionObj | None:
        return self.functions.get(str(addr))

    def getFunctionAt(self, addr: Any) -> FakeFunctionObj | None:
        return self.functions.get(str(addr))


class FakeStateOptions:
    def __init__(self, profile: str | None = None) -> None:
        self.profile = profile

    def getString(self, name: str, default: str | None) -> str | None:
        if name == "analysis_profile":
            return self.profile
        return default


class FakeProgram:
    def __init__(
        self,
        *,
        functions: dict[str, FakeFunctionObj] | None = None,
        defined_data_addrs: set[str] | None = None,
        analysis_profile: str | None = None,
    ) -> None:
        self._func_mgr = FakeFunctionManager(functions)
        self._listing = FakeListing(defined_data_addrs)
        self._profile = analysis_profile
        self.transactions: list[tuple[str, bool]] = []

    def getFunctionManager(self) -> FakeFunctionManager:
        return self._func_mgr

    def getListing(self) -> FakeListing:
        return self._listing

    def getOptions(self, _name: str) -> FakeStateOptions:
        return FakeStateOptions(self._profile)

    def startTransaction(self, description: str) -> int:
        self.transactions.append((description, False))
        return len(self.transactions)

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        desc, _ = self.transactions[tx_id - 1]
        self.transactions[tx_id - 1] = (desc, commit)

    def save(self, _comment: str, _monitor: object) -> None:
        pass


class FakeAPI:
    def __init__(self, program: FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> FakeProgram:
        return self._program

    def toAddr(self, value: Any) -> str | None:
        if isinstance(value, int):
            return f"0x{value:x}"
        text = str(value).strip().lower()
        if text.startswith("0x"):
            try:
                return f"0x{int(text[2:], 16):x}"
            except ValueError:
                return None
        try:
            return f"0x{int(text, 16):x}"
        except ValueError:
            return None

    def getFunctionContaining(self, addr: Any) -> FakeFunctionObj | None:
        return self._program.getFunctionManager().getFunctionContaining(addr)


class FakePyGhidra:
    def __init__(self, program: FakeProgram) -> None:
        self.program = program

    def start(self, *, install_dir: Path) -> object:
        return install_dir

    def task_monitor(self) -> object:
        return object()

    @contextmanager
    def _program_context_factory(self, _binary_path: Path, **_options: object):
        yield FakeAPI(self.program)


def _make_fake_seed_module(
    extracted_catalog: FakeSeedCatalog | None,
    *,
    extract_calls: list[Path] | None = None,
) -> Any:
    def seed_catalog_path(program_dir: Path) -> Path:
        return program_dir / ".mcp_seeds.json"

    def extract_seed_catalog(binary_path: Path) -> FakeSeedCatalog | None:
        if extract_calls is not None:
            extract_calls.append(binary_path)
        if extracted_catalog is None:
            return None
        st = binary_path.stat()
        return FakeSeedCatalog(
            extracted_catalog.functions,
            format=extracted_catalog.format,
            arch=extracted_catalog.arch,
            image_base=extracted_catalog.image_base,
            file_size=st.st_size,
            file_mtime_ns=st.st_mtime_ns,
        )

    def save_seed_catalog(catalog: FakeSeedCatalog, path: Path) -> None:
        payload = {
            "format": catalog.format,
            "arch": catalog.arch,
            "image_base": catalog.image_base,
            "file_size": catalog.file_size,
            "file_mtime_ns": catalog.file_mtime_ns,
            "functions": [
                {
                    "entry": fn.entry,
                    "end": fn.end,
                    "name": fn.name,
                    "source": fn.source,
                }
                for fn in catalog.functions
            ],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    def load_seed_catalog(path: Path) -> FakeSeedCatalog | None:
        if not path.is_file():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        return FakeSeedCatalog(
            [
                FakeSeedFunction(
                    entry=int(item["entry"]),
                    end=None if item["end"] is None else int(item["end"]),
                    name=str(item["name"]),
                    source=str(item["source"]),
                )
                for item in raw["functions"]
            ],
            format=raw["format"],
            arch=raw["arch"],
            image_base=int(raw["image_base"]),
            file_size=int(raw["file_size"]),
            file_mtime_ns=int(raw["file_mtime_ns"]),
        )

    return SimpleNamespace(
        SeedFunction=FakeSeedFunction,
        SeedCatalog=FakeSeedCatalog,
        seed_catalog_path=seed_catalog_path,
        extract_seed_catalog=extract_seed_catalog,
        save_seed_catalog=save_seed_catalog,
        load_seed_catalog=load_seed_catalog,
    )


def test_functions_list_busy_bypass_serves_seed_catalog_without_touching_program_db() -> None:
    catalog = FakeSeedCatalog(
        [
            FakeSeedFunction(0x100004000, 0x100004040, "_main", "symtab"),
            FakeSeedFunction(0x100004040, 0x100004090, "", "function_starts"),
            FakeSeedFunction(0x100004100, None, "_helper_auth", "exports"),
        ]
    )

    class BusySeedWorkspace:
        def get(self, _program_id: str) -> Any:
            raise AssertionError("忙碌状态下禁止无锁访问 workspace.get() / ProgramDB")

        def load_seed_catalog(self, program_id: str) -> FakeSeedCatalog | None:
            return catalog if program_id == "prog-1" else None

    registry = ToolRegistry()
    navigation_tools.register_navigation_tools(registry, BusySeedWorkspace())
    tool = {item.name: item.handler for item in registry.enabled_tools()}["functions_list"]
    can_bypass = getattr(tool, "_can_bypass_program_busy")

    assert can_bypass({"program_id": "prog-1"}) is True
    assert can_bypass({"program_id": "prog-missing"}) is False

    token = _IN_BUSY_BYPASS.set(True)
    try:
        page = tool("prog-1", offset=0, limit=2)
        assert page == {
            "functions": [
                {
                    "name": "_main",
                    "address": "0x100004000",
                    "size": 0x40,
                    "signature": "",
                    "source": "symtab",
                },
                {
                    "name": "sub_100004040",
                    "address": "0x100004040",
                    "size": 0x50,
                    "signature": "",
                    "source": "function_starts",
                },
            ],
            "total": 3,
            "source": "seed_catalog",
            "approximate": True,
        }

        filtered = tool("prog-1", offset=0, limit=10, contains="helper")
        assert filtered == {
            "functions": [
                {
                    "name": "_helper_auth",
                    "address": "0x100004100",
                    "size": None,
                    "signature": "",
                    "source": "exports",
                }
            ],
            "total": 1,
            "source": "seed_catalog",
            "approximate": True,
        }
    finally:
        _IN_BUSY_BYPASS.reset(token)


def test_materialize_seed_function_boundaries_data_overlap_and_sqlite_upsert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    _write_ghidra_version(install_dir)
    project_dir = tmp_path / "projects"
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)

    seed_catalog = FakeSeedCatalog(
        [
            FakeSeedFunction(0x401000, 0x401040, "valid_fn", "function_starts"),
            FakeSeedFunction(0x402000, 0x402040, "data_overlap_fn", "function_starts"),
            FakeSeedFunction(0x403000, 0x403040, "existing_fn", "symtab"),
        ]
    )
    fake_seed_mod = _make_fake_seed_module(seed_catalog)
    monkeypatch.setattr(runtime_mod, "_import_seed_catalog", lambda: fake_seed_mod)

    existing_obj = FakeFunctionObj("existing_fn", "0x403000")
    program = FakeProgram(
        functions={"0x403000": existing_obj},
        defined_data_addrs={"0x402000"},
        analysis_profile=None,
    )
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra(program)),
        project_location=project_dir,
        input_root=tmp_path,
    )

    materialized_entries: list[str] = []

    def fake_run_materialize(prog: FakeProgram, entry_addr: str) -> FakeFunctionObj:
        materialized_entries.append(str(entry_addr))
        fn = FakeFunctionObj("FUN_00401000", str(entry_addr), "void FUN_00401000(void)")
        prog.getFunctionManager().functions[str(entry_addr)] = fn
        return fn

    monkeypatch.setattr(runtime_mod, "_run_materialize_commands", fake_run_materialize)

    try:
        opened = workspace.open_program(binary, analyze=False)
        pid = opened.program_id

        # Seed SQLite functions index so we verify incremental upsert without full rebuild
        db_path = workspace.search_index_path(pid)
        assert db_path is not None
        tsv = tmp_path / "initial.tsv"
        tsv.write_text("0x403000\texisting_fn\t0\t0\tvoid existing_fn(void)\n", encoding="utf-8")
        assert search_index.build_domain_from_tsv(db_path, domain="functions", tsv_path=tsv) == 1

        # 1. Mid-function / unseeded address -> refuses without running commands or transactions
        assert workspace.materialize_seed_function(pid, 0x409999) is None
        assert materialized_entries == []
        assert program.transactions == []

        # 2. Seed entry overlapping DefinedData -> refuses cleanly
        assert workspace.materialize_seed_function(pid, 0x402010) is None
        assert materialized_entries == []
        assert program.transactions == []

        # 3. Already existing function -> returns existing without re-running commands
        assert workspace.materialize_seed_function(pid, 0x403018) is existing_obj
        assert materialized_entries == []
        assert program.transactions == []

        # 4. Mid-function address inside valid seed -> maps to seed entry 0x401000 and materializes
        created = workspace.materialize_seed_function(pid, 0x401018)
        assert created is not None
        assert created.getEntryPoint() == "0x401000"
        assert materialized_entries == ["0x401000"]
        assert len(program.transactions) == 1
        assert program.transactions[0][1] is True

        # Verify SQLite FTS was incrementally updated with the newly materialized function
        rows = search_index.query_functions(db_path, offset=0, limit=10, contains=None)
        assert {row["entry_point"] for row in rows} == {"0x403000", "0x401000"}
    finally:
        workspace.close_all()


def test_preanalysis_seed_extraction_skips_fresh_and_exposes_count_in_program_open(
    tmp_path: Path, transfer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    _write_ghidra_version(install_dir)
    project_dir = tmp_path / "projects"
    binary = tmp_path / "app.bin"
    binary.write_bytes(b"binary-bytes-for-seed-test")

    extract_calls: list[Path] = []
    seed_catalog = FakeSeedCatalog(
        [
            FakeSeedFunction(0x1000, 0x1020, "f1", "symtab"),
            FakeSeedFunction(0x1020, 0x1040, "f2", "symtab"),
        ]
    )
    fake_seed_mod = _make_fake_seed_module(seed_catalog, extract_calls=extract_calls)
    monkeypatch.setattr(runtime_mod, "_import_seed_catalog", lambda: fake_seed_mod)

    program = FakeProgram()
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra(program)),
        project_location=project_dir,
        input_root=tmp_path,
    )
    registry = ToolRegistry()

    class DummyJobs:
        def active_job_for(self, _pid: str) -> None:
            return None

        @contextmanager
        def reserve_close(self, _pid: str):
            yield

    program_tools.register_program_tools(registry, workspace, DummyJobs(), lambda _id: None, transfer)
    tools = {t.name: t.handler for t in registry.enabled_tools()}

    try:
        res1 = tools["program_open"](binary_path=str(binary), analyze=False)
        assert res1["seed_functions_count"] == 2
        assert len(extract_calls) == 1
        seed_path = workspace.seed_catalog_path(str(res1["program_id"]))
        assert seed_path is not None and seed_path.is_file()

        # Close and re-open the same unmodified binary -> skips re-extraction because fresh
        tools["program_close"](str(res1["program_id"]))
        res2 = tools["program_open"](binary_path=str(binary), analyze=False)
        assert res2["seed_functions_count"] == 2
        assert len(extract_calls) == 1
    finally:
        workspace.close_all()


def test_decompile_write_lock_escalation_and_no_mutation_under_read_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = tmp_path / "ghidra"
    _write_ghidra_version(install_dir)
    project_dir = tmp_path / "projects"
    binary = tmp_path / "turbo.bin"
    binary.write_bytes(b"turbo-binary")

    seed_catalog = FakeSeedCatalog(
        [FakeSeedFunction(0x401000, 0x401040, "target_fn", "function_starts")]
    )
    fake_seed_mod = _make_fake_seed_module(seed_catalog)
    monkeypatch.setattr(runtime_mod, "_import_seed_catalog", lambda: fake_seed_mod)

    class FakeDecompiledFn:
        def getC(self) -> str:
            return "int target_fn(void) { return 42; }"

    class FakeDecompResult:
        def decompileCompleted(self) -> bool:
            return True

        def getDecompiledFunction(self) -> FakeDecompiledFn:
            return FakeDecompiledFn()

    class FakeDecompiler:
        def openProgram(self, _p: object) -> bool:
            return True

        def decompileFunction(self, _fn: object, _t: int, _m: object) -> FakeDecompResult:
            return FakeDecompResult()

        def getLastMessage(self) -> str:
            return ""

        def dispose(self) -> None:
            pass

    monkeypatch.setattr(analysis_tools, "_new_decompiler", FakeDecompiler)

    program = FakeProgram(analysis_profile="turbo")
    workspace = ProgramWorkspace(
        GhidraRuntime(install_dir=install_dir, pyghidra_module=FakePyGhidra(program)),
        project_location=project_dir,
        input_root=tmp_path,
    )

    def fake_run_materialize(prog: FakeProgram, entry_addr: str) -> FakeFunctionObj:
        fn = FakeFunctionObj("target_fn", str(entry_addr))
        prog.getFunctionManager().functions[str(entry_addr)] = fn
        return fn

    monkeypatch.setattr(runtime_mod, "_run_materialize_commands", fake_run_materialize)

    registry = ToolRegistry()
    analysis_tools.register_analysis_tools(registry, workspace)
    decompile = {t.name: t.handler for t in registry.enabled_tools()}["decompile_function"]
    requires_write = getattr(decompile, "_requires_write_lock")

    try:
        pid = workspace.open_program(binary, analyze=False).program_id

        # On turbo/unanalyzed program with a seed, write lock is requested (even with resolve_objc=False)
        assert requires_write({"program_id": pid, "address": "0x401010", "resolve_objc": False}) is True
        # Unseeded address does NOT require write lock
        assert requires_write({"program_id": pid, "address": "0x409999", "resolve_objc": False}) is False

        # Calling decompile materializes 0x401000 and returns C output
        out = decompile(pid, "0x401010", resolve_objc=False)
        assert out["entry_point"] == "0x401000"
        assert "return 42" in str(out["c"])

        # After materialization, subsequent calls drop back to concurrent read lock
        assert requires_write({"program_id": pid, "address": "0x401010", "resolve_objc": False}) is False

        # On a fully analyzed program where write lock is NOT escalated, never mutate under read lock
        program.getFunctionManager().functions.clear()
        workspace._materialized_seed_entries.clear()
        workspace._program_analysis_profiles[pid] = "full"
        assert requires_write({"program_id": pid, "address": "0x401010", "resolve_objc": False}) is False
        with pytest.raises(navigation_tools.ToolInputError, match="只读并发锁"):
            decompile(pid, "0x401010", resolve_objc=False)
        assert program.getFunctionManager().functions == {}
    finally:
        workspace.close_all()


def test_disk_cache_budget_includes_mcp_seeds_json(tmp_path: Path) -> None:
    old_seed = tmp_path / "progA.mcp_seeds.json"
    bare_seed = tmp_path / ".mcp_seeds.json"
    new_seed = tmp_path / "progB.mcp_seeds.json"

    old_seed.write_bytes(b"a" * 4096)
    bare_seed.write_bytes(b"b" * 4096)
    new_seed.write_bytes(b"c" * 4096)
    os.utime(old_seed, (1000, 1000))
    os.utime(bare_seed, (2000, 2000))
    os.utime(new_seed, (3000, 3000))

    budget = DiskCacheBudget(tmp_path, max_bytes=64 * 1024 * 1024, min_free_bytes=0)
    groups = budget._scan_groups()
    scanned_paths = [primary for _, _, primary, _ in groups]
    assert scanned_paths == [old_seed, bare_seed, new_seed]

    # Force over-budget eviction (protected new_seed must survive)
    budget._max_bytes = 5000
    evicted = budget.enforce(protected=[new_seed])
    assert evicted == 2
    assert not old_seed.exists()
    assert not bare_seed.exists()
    assert new_seed.exists()
