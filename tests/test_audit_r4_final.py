"""Round-4/5 surgical behavioral regression tests closing gpt-6.3-astra Round-3 & Round-4 findings:
- B2: scripts/projects_volume.sh refuses restore on ANY pre-existing .restore_old*,
  .restore_staging*, or .restore_state* entry (including .restore_old, .restore_old-backup,
  .restore_staging_tmp, and .restore_state-manual) and rejects reserved .restore_old* /
  .restore_staging* / .restore_state* archive entries.
- H3: ProgramWorkspace.close() / close_all() enforce decompile-cache invalidation + .untrusted
  quarantine protection before runtime.save() so a failed deferred save can NEVER bypass cache
  protection on shutdown/close, while keeping the program dirty and retryable once disk recovers.
- H4:
  * PatchJournal normalizes legacy unversioned records (omitting status) before saving into the
    v1 envelope so migrated journals reload cleanly on mark_applied / list / revert.
  * Legacy migrated records lacking BOTH program_instance_id and patched_b64 refuse blind automatic
    revert so replacing the ProgramDB cannot silently overwrite 1122 with aabb.
  * revert_patch enforces strict reverse-order rollback for overlapping byte patches (refusing
    out-of-order revert of an older patch while a newer overlapping patch is active) and verifies
    live bytes strictly match patched_b64 (never widening with reverted operations' bytes).
- H6: ARM64 MOVK/MOVT on an unknown register never substitutes 0 in _step_block_sym_state,
  preventing MOV X20, X9 from propagating a fabricated table base or false proved_complete.
- H7: find_zero_write_bss_guards, report.to_dict(), scan_program_ollvm(), and strip_ollvm_cfg
  preserve proof & width bounds across g.address, report.to_dict()["guards"][i]["address_int"],
  and scan_program_ollvm()["bss_guards"][i]["address_int"], never triggering bcf_pruned +
  proved_complete without a code-proving mirror.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import decompile_cache, ollvm_radar
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode, strip_ollvm_cfg
from ghidra_mcp.patch_journal import PatchJournal, PatchJournalError, get_patch_journal
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError
from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor, InternalToolRunner
from ghidra_mcp.tools import writes as writes_mod
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.writes import register_write_tools
from ghidra_mcp.xref_cache import KIND_READ, KIND_WRITE, XrefCache, write_xref_cache

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ABSOLUTE_PATH_FRAGMENT = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\"
)


# ---------------------------------------------------------------------------
# Lightweight in-memory Ghidra test doubles
# ---------------------------------------------------------------------------


def _make_fake_install_dir(root: Path) -> Path:
    install_dir = root / "ghidra_install"
    props = install_dir / "Ghidra" / "application.properties"
    props.parent.mkdir(parents=True, exist_ok=True)
    props.write_text("application.version=12.2\n", encoding="utf-8")
    return install_dir


class _FakeAddr:
    def __init__(self, offset: int) -> None:
        self._offset = int(offset)

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> _FakeAddr:
        return _FakeAddr(self._offset + int(delta))

    def subtract(self, other: _FakeAddr | int) -> int:
        if isinstance(other, _FakeAddr):
            return self._offset - other._offset
        return self._offset - int(other)

    def compareTo(self, other: _FakeAddr) -> int:
        return (self._offset > other._offset) - (self._offset < other._offset)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _FakeAddr) and self._offset == other._offset

    def __hash__(self) -> int:
        return hash(self._offset)

    def __str__(self) -> str:
        return f"0x{self._offset:x}"


class _FakeBlock:
    def __init__(self, name: str, start: int, data: bytes, *, execute: bool = False) -> None:
        self.name = name
        self.start = start
        self.buf = bytearray(data)
        self.execute = execute
        self.initialized = True

    def getName(self) -> str:
        return self.name

    def getStart(self) -> _FakeAddr:
        return _FakeAddr(self.start)

    def getEnd(self) -> _FakeAddr:
        return _FakeAddr(self.start + len(self.buf) - 1)

    def getSize(self) -> int:
        return len(self.buf)

    def isInitialized(self) -> bool:
        return self.initialized

    def isExecute(self) -> bool:
        return self.execute

    def isRead(self) -> bool:
        return True

    def isWrite(self) -> bool:
        return not self.execute

    def contains(self, addr: _FakeAddr) -> bool:
        return self.start <= addr.getOffset() < self.start + len(self.buf)

    def getSourceInfos(self) -> list[Any]:
        return []


class _FakeMemory:
    def __init__(self, blocks: list[_FakeBlock]) -> None:
        self._blocks = blocks

    def getBlocks(self) -> list[_FakeBlock]:
        return list(self._blocks)

    def getBlock(self, addr: _FakeAddr) -> _FakeBlock | None:
        return next((b for b in self._blocks if b.contains(addr)), None)

    def setBytes(self, addr: _FakeAddr, data: bytes) -> None:
        blk = self.getBlock(addr)
        assert blk is not None
        off = addr.getOffset() - blk.start
        blk.buf[off : off + len(data)] = data

    def getBytes(self, addr: _FakeAddr, out_buf: bytearray) -> int:
        blk = self.getBlock(addr)
        assert blk is not None
        off = addr.getOffset() - blk.start
        chunk = blk.buf[off : off + len(out_buf)]
        out_buf[: len(chunk)] = chunk
        return len(chunk)


class _FakeProgram:
    def __init__(self, name: str = "sample.bin") -> None:
        self._name = name
        self._memory = _FakeMemory(
            [
                _FakeBlock(".text", 0x1000, b"\x1f\x20\x03\xd5" * 32, execute=True),
                _FakeBlock(".data", 0x2000, b"\xaa\xbb\xcc\xdd" * 16, execute=False),
            ]
        )
        self._listing = SimpleNamespace(
            comments={},
            clearCodeUnits=lambda *_a: None,
            getCodeUnitContaining=lambda _a: None,
            getDefinedDataContaining=lambda _a: None,
            getInstructionContaining=lambda _a: None,
            setComment=lambda *_a: None,
        )
        self._ref_mgr = SimpleNamespace(
            refs=[],
            getReferencesFrom=lambda _a: [],
            addMemoryReference=lambda *_a: None,
            delete=lambda _r: None,
        )
        self._options: dict[str, dict[str, str]] = {}
        self._snapshots: dict[int, tuple[str, list[bytes]]] = {}
        self._next_tx = 1
        self._changed = False
        self.functions: dict[int, Any] = {}

    def getName(self) -> str:
        return self._name

    def getImageBase(self) -> _FakeAddr:
        return _FakeAddr(0x1000)

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getListing(self) -> Any:
        return self._listing

    def getReferenceManager(self) -> Any:
        return self._ref_mgr

    def getSymbolTable(self) -> Any:
        return SimpleNamespace(getPrimarySymbol=lambda _a: None)

    def getFunctionManager(self) -> Any:
        funcs = self.functions
        return SimpleNamespace(
            getFunctionCount=lambda: len(funcs),
            getFunctions=lambda _fwd=True: list(funcs.values()),
            getFunctionAt=lambda a: funcs.get(a.getOffset()),
            getFunctionContaining=lambda a: funcs.get(a.getOffset()),
        )

    def getAddressFactory(self) -> Any:
        space = SimpleNamespace(
            getAddress=lambda off: _FakeAddr(int(off, 16) if isinstance(off, str) else int(off))
        )
        return SimpleNamespace(getDefaultAddressSpace=lambda: space, getAddress=space.getAddress)

    def getOptions(self, group: str) -> Any:
        bucket = self._options.setdefault(group, {})
        return SimpleNamespace(
            contains=lambda k: k in bucket,
            getValueAsString=lambda k: bucket.get(k, ""),
            getString=lambda k, default=None: bucket.get(k, default),
            setString=lambda k, v: bucket.__setitem__(str(k), str(v)),
        )

    def getLanguageID(self) -> str:
        return "AARCH64:LE:64:v8A"

    def getLanguage(self) -> Any:
        return SimpleNamespace(getProcessor=lambda: "AARCH64", getInstructionAlignment=lambda: 4)

    def getDefaultPointerSize(self) -> int:
        return 8

    def getCompilerSpec(self) -> Any:
        return SimpleNamespace(getCompilerSpecID=lambda: "default")

    def getExecutableFormat(self) -> str:
        return "Executable and Linking Format (ELF)"

    def getMinAddress(self) -> _FakeAddr:
        return _FakeAddr(0x1000)

    def getMaxAddress(self) -> _FakeAddr:
        return _FakeAddr(0x203F)

    def getSourceLanguageIDs(self) -> list[Any]:
        return []

    def isChanged(self) -> bool:
        return self._changed

    def save(self, _comment: str, _monitor: Any) -> None:
        self._changed = False

    def startTransaction(self, desc: str) -> int:
        tx_id = self._next_tx
        self._next_tx += 1
        self._snapshots[tx_id] = (str(desc), [bytes(b.buf) for b in self._memory.getBlocks()])
        return tx_id

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        entry = self._snapshots.pop(tx_id, None)
        if commit:
            self._changed = True
        elif entry is not None:
            for blk, raw in zip(self._memory.getBlocks(), entry[1], strict=True):
                blk.buf[:] = raw


class _FakeFlatAPI:
    def __init__(self, program: _FakeProgram) -> None:
        self._program = program

    def getCurrentProgram(self) -> _FakeProgram:
        return self._program

    def toAddr(self, raw: str | int) -> _FakeAddr:
        if isinstance(raw, int):
            return _FakeAddr(raw)
        text = str(raw).strip().lower()
        if ":" in text:
            text = text.rsplit(":", 1)[-1].strip()
        return _FakeAddr(int(text, 16))

    def getBytes(self, addr: _FakeAddr, length: int) -> bytes:
        buf = bytearray(length)
        self._program.getMemory().getBytes(addr, buf)
        return bytes(buf)

    def getInstructionAt(self, _addr: _FakeAddr) -> object:
        return object()

    def getFunctionAt(self, addr: _FakeAddr) -> Any | None:
        return self._program.functions.get(addr.getOffset())

    def getFunctionContaining(self, addr: _FakeAddr) -> Any | None:
        return self._program.functions.get(addr.getOffset())

    def createFunction(self, addr: _FakeAddr, name: str) -> Any:
        box = {"name": name}
        fn = SimpleNamespace(
            getName=lambda: box["name"],
            setName=lambda new_n, _src=None: box.__setitem__("name", new_n),
            getEntryPoint=lambda: addr,
            getSignature=lambda: f"void {box['name']}(void)",
            isExternal=lambda: False,
            isThunk=lambda: False,
            getBody=lambda: SimpleNamespace(
                getNumAddresses=lambda: 4,
                getMinAddress=lambda: addr,
                getMaxAddress=lambda: addr.add(3),
            ),
        )
        self._program.functions[addr.getOffset()] = fn
        return fn

    def removeFunction(self, fn: Any) -> None:
        self._program.functions.pop(fn.getEntryPoint().getOffset(), None)


def _make_fake_pyghidra() -> tuple[Any, dict[tuple[str, str], _FakeProgram]]:
    programs_by_key: dict[tuple[str, str], _FakeProgram] = {}

    @contextmanager
    def _program_context_factory(
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        import_options: Any = None,
    ):
        del analyze, import_options
        loc = project_location or binary.parent
        pname = project_name or binary.name
        loc.mkdir(parents=True, exist_ok=True)
        gpr = loc / f"{pname}.gpr"
        rep = loc / f"{pname}.rep"
        key = (str(loc), pname)
        if not gpr.is_file():
            programs_by_key.pop(key, None)
        gpr.write_text("gpr", encoding="utf-8")
        rep.mkdir(exist_ok=True)
        (rep / "idata").write_bytes(b"rep")
        prog = programs_by_key.setdefault(key, _FakeProgram(binary.name))
        yield _FakeFlatAPI(prog)

    @contextmanager
    def _existing_project_context_factory(*, project_location: Path, project_name: str):
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        key = (str(project_location), project_name)
        prog = programs_by_key.setdefault(key, _FakeProgram(project_name))
        yield _FakeFlatAPI(prog)

    mod = SimpleNamespace(
        start=lambda **_kw: object(),
        task_monitor=lambda *_a, **_kw: SimpleNamespace(cancel=lambda: None, isCancelled=lambda: False),
        analyze=lambda *_a, **_kw: "",
        _program_context_factory=_program_context_factory,
        _existing_project_context_factory=_existing_project_context_factory,
    )
    return mod, programs_by_key


def _ins(addr: int, mnemonic: str, operands: str = "") -> InstructionNode:
    text = f"{mnemonic} {operands}".strip()
    return InstructionNode(address=addr, mnemonic=mnemonic, operands=operands, text=text)


def _ldr_uoff(rt: int, rn: int, byte_offset: int, *, size: int = 2) -> int:
    scale = 1 << size
    assert byte_offset % scale == 0
    imm12 = byte_offset // scale
    return (size << 30) | 0x39400000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _str_uoff(rt: int, rn: int, byte_offset: int, *, size: int = 2) -> int:
    scale = 1 << size
    assert byte_offset % scale == 0
    imm12 = byte_offset // scale
    return (size << 30) | 0x39000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _make_mirror(tmp_path: Path, name: str, blocks: list[tuple[int, bytes, str]]) -> MemoryMirror:
    bin_path = tmp_path / f"{name}.mcp_mem.bin"
    meta_path = tmp_path / f"{name}.mcp_mem.meta.json"
    blob = bytearray()
    metas: list[MappedBlockMeta] = []
    json_blocks: list[dict[str, Any]] = []
    for start_va, data, space in blocks:
        while len(blob) % 8 != 0:
            blob.append(0)
        fo = len(blob)
        blob.extend(data)
        st = f"{start_va:08x}"
        metas.append(MappedBlockMeta(start_text=st, size=len(data), file_offset=fo, space_name=space))
        json_blocks.append({"start": st, "size": len(data), "file_offset": fo, "space_name": space})
    bin_path.write_bytes(bytes(blob))
    meta_path.write_text(
        json.dumps({"schema_version": 1, "total_bytes": len(blob), "blocks": json_blocks}),
        encoding="utf-8",
    )
    return MemoryMirror(bin_path, meta_path, tuple(metas), len(blob))


# ---------------------------------------------------------------------------
# 1. B2: scripts/projects_volume.sh unified .restore_old* protection
# ---------------------------------------------------------------------------


def _build_volume_harness(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    bin_dir = tmp_path / "fake_docker_bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    vol_dir = tmp_path / "volume_mount"
    vol_dir.mkdir(parents=True, exist_ok=True)
    state_file = tmp_path / "docker_state.json"
    state_file.write_text(
        json.dumps({"running": True, "exit_code": 0, "vol_dir": str(vol_dir)}),
        encoding="utf-8",
    )
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, subprocess, sys\n"
        f"state_path = {str(state_file)!r}\n"
        "state = json.loads(open(state_path, encoding='utf-8').read())\n"
        "args = sys.argv[1:]\n"
        "cmd = args[0]\n"
        "if cmd == 'inspect':\n"
        "    fmt = args[2]\n"
        "    if 'Config.Image' in fmt:\n"
        "        print('ghidra-mcp:test')\n"
        "    elif 'Mounts' in fmt:\n"
        "        print('ghidra_projects_vol')\n"
        "    elif 'State.Running' in fmt:\n"
        "        print('true' if state['running'] else 'false')\n"
        "    elif 'State.ExitCode' in fmt:\n"
        "        print(str(state['exit_code']))\n"
        "    sys.exit(0)\n"
        "if cmd in ('stop', 'start'):\n"
        "    state['running'] = (cmd == 'start')\n"
        "    open(state_path, 'w', encoding='utf-8').write(json.dumps(state))\n"
        "    sys.exit(0)\n"
        "if cmd == 'run':\n"
        "    mounts = {}\n"
        "    i = 1\n"
        "    while i < len(args):\n"
        "        if args[i] == '-v':\n"
        "            parts = args[i + 1].split(':')\n"
        "            src, dst = parts[0], parts[1]\n"
        "            if src == 'ghidra_projects_vol':\n"
        "                src = state['vol_dir']\n"
        "            mounts[dst] = src\n"
        "            i += 2\n"
        "        elif args[i] == '-c':\n"
        "            script = args[i + 1].replace('/backup/', mounts['/backup'] + '/')\n"
        "            mapped = [mounts.get(a, a) for a in args[i + 2:]]\n"
        "            res = subprocess.run(['/bin/sh', '-c', script, *mapped])\n"
        "            sys.exit(res.returncode)\n"
        "        else:\n"
        "            i += 1\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
    return vol_dir, state_file, env


def _build_archive(tmp_path: Path, entries: dict[str, bytes], name: str = "restore.tar.gz") -> Path:
    src = tmp_path / f"src_{name}"
    src.mkdir(parents=True, exist_ok=True)
    arc = tmp_path / name
    with tarfile.open(arc, "w:gz") as tf:
        for idx, (arcname, payload) in enumerate(entries.items()):
            f = src / f"item_{idx}"
            f.write_bytes(payload)
            tf.add(str(f), arcname=arcname)
    return arc


@pytest.mark.parametrize(
    "legacy_backup_name",
    [
        ".restore_old",
        ".restore_old-backup",
        ".restore_old_1",
        ".restore_old.prevA1",
        ".restore_staging",
        ".restore_staging_tmp",
        ".restore_state",
        ".restore_state-manual",
    ],
)
def test_b2_refuses_all_restore_old_variants_without_deleting_preserved_backup(
    tmp_path: Path, legacy_backup_name: str
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    vol_dir, state_file, env = _build_volume_harness(tmp_path)
    preserved = vol_dir / legacy_backup_name
    preserved.mkdir()
    (preserved / "SOLE_BACKUP.gpr").write_text("irreplaceable-backup", encoding="utf-8")
    (vol_dir / "LIVE.gpr").write_text("live-project", encoding="utf-8")

    # Use a completely valid archive so a missed pre-check would reach Phase 2 rm -rf "$old"!
    valid_arc = _build_archive(tmp_path, {"NEW.gpr": b"new-project"})

    res = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(valid_arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "restore refused" in res.stderr
    assert (preserved / "SOLE_BACKUP.gpr").read_text(encoding="utf-8") == "irreplaceable-backup"
    assert (vol_dir / "LIVE.gpr").read_text(encoding="utf-8") == "live-project"
    assert not (vol_dir / "NEW.gpr").exists()
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is False


@pytest.mark.parametrize(
    "reserved_entry",
    [".restore_old", ".restore_old-backup", ".restore_staging", ".restore_state-manual"],
)
def test_b2_rejects_reserved_restore_names_in_archive_and_rolls_back_cleanly(
    tmp_path: Path, reserved_entry: str
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    vol_dir, _, env = _build_volume_harness(tmp_path)
    (vol_dir / "LIVE.gpr").write_text("original-live", encoding="utf-8")
    poison_arc = _build_archive(
        tmp_path,
        {"GOOD.gpr": b"good", reserved_entry: b"poison"},
    )

    res = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(poison_arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "reserved restore path" in res.stderr
    assert (vol_dir / "LIVE.gpr").read_text(encoding="utf-8") == "original-live"
    assert not (vol_dir / "GOOD.gpr").exists()
    assert not (vol_dir / reserved_entry).exists()


# ---------------------------------------------------------------------------
# 2. H3: Failed deferred save never bypasses decompile-cache protection on close
# ---------------------------------------------------------------------------


def test_h3_failed_deferred_save_blocks_close_save_and_stays_retryable_until_cache_invalidated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    locks = ProgramLocks(default_sync_timeout=2.0)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_h3_r4",
        input_root=tmp_path,
        program_idle_seconds=0,
        program_locks=locks,
    )
    binary = tmp_path / "h3_defer.elf"
    binary.write_bytes(b"\x7fELF" + b"H" * 64)

    reg = ToolRegistry(max_default_tools=None)
    register_write_tools(reg, workspace)
    executor = GhidraToolExecutor(max_workers=1, name="h3-r4-worker")
    controls = ControlToolExecutor(max_workers=1, fast_workers=1)
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        workspace=workspace,
    )

    real_runtime_save = runtime.save
    runtime_save_calls = 0

    def _counted_runtime_save(api: Any) -> None:
        nonlocal runtime_save_calls
        runtime_save_calls += 1
        real_runtime_save(api)

    monkeypatch.setattr(runtime, "save", _counted_runtime_save)

    pid = executor.run_sync(lambda: workspace.open(binary, analyze=False))
    decomp_path = workspace.decompile_cache_path(pid)
    assert decomp_path is not None
    decompile_cache.put_cached_decompile(
        decomp_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int stale_cached(void) { return 1; }",
    )

    inv_calls = 0
    quar_calls = 0
    fail_cache_guard = True
    real_inv = decompile_cache.invalidate_decompile_cache
    real_quar = decompile_cache.quarantine_decompile_cache

    def _faulty_inv(path: Path) -> bool:
        nonlocal inv_calls
        inv_calls += 1
        return False if fail_cache_guard else real_inv(path)

    def _faulty_quar(path: Path) -> bool:
        nonlocal quar_calls
        quar_calls += 1
        return False if fail_cache_guard else real_quar(path)

    monkeypatch.setattr(decompile_cache, "invalidate_decompile_cache", _faulty_inv)
    monkeypatch.setattr(decompile_cache, "quarantine_decompile_cache", _faulty_quar)
    monkeypatch.setattr("ghidra_mcp.tools.writes._DEFERRED_SAVE_DEBOUNCE_SECONDS", 0.02)

    try:
        res = runner.run_sync(
            "function_create",
            {"program_id": pid, "address": "0x1020", "name": "deferred_fn", "defer_save": True},
        )
        assert res["save_deferred"] is True
        prog = workspace.get(pid).getCurrentProgram()
        assert prog.isChanged() is True

        # Wait for the background Timer attempt to finish failing
        deadline = time.monotonic() + 2.0
        while inv_calls < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.05)

        assert runtime_save_calls == 0
        assert (inv_calls, quar_calls) == (1, 1)
        assert prog.isChanged() is True

        # Also verify a failed deferred save with preserve_search_index=False retains its pending requirement:
        idx_path = workspace.search_index_path(pid)
        assert idx_path is not None
        idx_path.write_bytes(b"stale-search-index")
        writes_mod._schedule_deferred_save(workspace, pid, preserve_search_index=False, delay=0.01)
        deadline2 = time.monotonic() + 2.0
        while inv_calls < 2 and time.monotonic() < deadline2:
            time.sleep(0.01)
        time.sleep(0.05)
        assert runtime_save_calls == 0
        assert (inv_calls, quar_calls) == (2, 2)
        assert idx_path.exists()

        # Exact Astra Round-3 repro: executor.close(workspace.close_all) MUST NOT bypass cache
        # protection and call runtime.save while invalidation + quarantine both fail!
        with pytest.raises(WorkspaceError) as exc_info:
            executor.close(finalizer=workspace.close_all)

        assert _ABSOLUTE_PATH_FRAGMENT.search(str(exc_info.value)) is None
        assert runtime_save_calls == 0
        assert (inv_calls, quar_calls) == (3, 3)
        assert workspace.contains(pid) is True
        assert prog.isChanged() is True
        assert idx_path.exists()

        # Also verify direct workspace.close(pid) enforces cache guard even without pending timers!
        with pytest.raises(WorkspaceError) as close_exc:
            workspace.close(pid)
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(close_exc.value)) is None
        assert runtime_save_calls == 0
        assert (inv_calls, quar_calls) == (4, 4)
        assert workspace.contains(pid) is True
        assert prog.isChanged() is True

        # Once disk recovers, retrying close_all flushes the preserved dirty state and invalidates both caches!
        fail_cache_guard = False
        workspace.close_all()
        assert runtime_save_calls == 1
        assert inv_calls == 5
        assert not idx_path.exists()
        assert prog.isChanged() is False
        assert workspace.contains(pid) is False
        assert (
            decompile_cache.get_cached_decompile(
                decomp_path,
                entry_point="0x1000",
                max_instructions=None,
                objc_resolved=False,
                generation=0,
            )
            is None
        )
    finally:
        fail_cache_guard = False
        controls.shutdown()
        decompile_cache.close_thread_connections()


# ---------------------------------------------------------------------------
# 3. H4: Legacy journal v1 migration reload + concrete ProgramDB instance binding
# ---------------------------------------------------------------------------


def test_h4_legacy_unversioned_journal_migrates_cleanly_and_reloads_after_append(
    tmp_path: Path,
) -> None:
    fake_pyghidra, programs_by_key = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_mig"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "legacy_mig.elf"
    binary.write_bytes(b"\x7fELF" + b"L" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        proj_key = workspace._programs[pid].project_key
        api = workspace.get(pid)
        # Simulate state after a legacy unversioned op_legacy already patched 0x2000: aabb -> ccdd
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("ccdd"))
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2004), bytes.fromhex("1122"))

        jdir = projects / "patch_journals"
        jdir.mkdir(parents=True, exist_ok=True)
        jfile = jdir / f"{pid}.json"
        # Legacy flat unversioned format: NO version, NO program_id envelope, NO status field,
        # NO program_instance_id, and NO patched_b64!
        legacy_payload = {
            "op_legacy_applied": {
                "op_id": "op_legacy_applied",
                "action": "apply_unpack",
                "plan_hash": "legacy_hash_1",
                "created_at": "2026-01-01T00:00:00Z",
                "generation_before": 0,
                "generation_after": 1,
                "memory_patches": [
                    {
                        "address": "0x2000",
                        "original_b64": base64.b64encode(bytes.fromhex("aabb")).decode("ascii"),
                        "size": 2,
                    }
                ],
                "reverted": False,
            },
            "op_legacy_reverted": {
                "op_id": "op_legacy_reverted",
                "action": "apply_deobfuscation",
                "plan_hash": "legacy_hash_0",
                "created_at": "2025-12-31T00:00:00Z",
                "generation_before": 0,
                "generation_after": 1,
                "reverted": True,
            },
        }
        jfile.write_text(json.dumps(legacy_payload), encoding="utf-8")

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]

        # Appending a new op saves v1 envelope AND immediately reloads in mark_applied!
        added = apply_unpack(
            program_id=pid,
            dirty_regions=[{"vaddr": "0x2004", "data_hex": "eeff"}],
        )
        assert added["ok"] is True
        new_op_id = added["op_id"]

        migrated_raw = json.loads(jfile.read_text(encoding="utf-8"))
        assert migrated_raw["version"] == 1
        assert migrated_raw["program_id"] == pid
        assert migrated_raw["operations"]["op_legacy_applied"]["status"] == "applied"
        assert migrated_raw["operations"]["op_legacy_reverted"]["status"] == "reverted"

        # Fresh PatchJournal instance reloads migrated v1 envelope cleanly without PatchJournalError!
        fresh_journal = PatchJournal(jdir)
        ops = fresh_journal.list_operations(pid, include_reverted=True)
        assert {o["op_id"] for o in ops} == {"op_legacy_reverted", "op_legacy_applied", new_op_id}

        # New v1 op (with program_instance_id + patched_b64) reverts cleanly!
        assert revert_patch(program_id=pid, op_id=new_op_id)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2004), 2) == bytes.fromhex("1122")

        # Legacy migrated record lacking BOTH program_instance_id and patched_b64 MUST refuse blind
        # automatic revert (both in-place and after replacing ProgramDB with 1122 at 0x2000)!
        with pytest.raises(PatchJournalError) as legacy_exc:
            revert_patch(program_id=pid, op_id="op_legacy_applied")
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(legacy_exc.value)) is None
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("ccdd")

        workspace.close(pid)
        replaced_prog = _FakeProgram(binary.name)
        replaced_prog.getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("1122"))
        programs_by_key[proj_key] = replaced_prog
        workspace.restore_program(pid)

        with pytest.raises(PatchJournalError) as replaced_exc:
            revert_patch(program_id=pid, op_id="op_legacy_applied")
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(replaced_exc.value)) is None
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        assert get_patch_journal(workspace).get_operation(pid, "op_legacy_applied")["reverted"] is False  # type: ignore[index]
    finally:
        workspace.close_all()


def test_h4_revert_patch_enforces_reverse_order_on_overlaps_and_strict_live_bytes(
    tmp_path: Path,
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_order"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "order_revert.elf"
    binary.write_bytes(b"\x7fELF" + b"O" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        api = workspace.get(pid)
        mem = api.getCurrentProgram().getMemory()
        mem.setBytes(_FakeAddr(0x2000), bytes.fromhex("aabb"))
        mem.setBytes(_FakeAddr(0x2008), bytes.fromhex("ccdd"))

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]
        journal = get_patch_journal(workspace)

        # --- Astra R4 Counterexample 1: Apply A (aabb -> deef), Apply B (deef -> 1122), try out-of-order revert A ---
        op_a = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "deef"}])["op_id"]
        op_b = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "1122"}])["op_id"]
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")

        with pytest.raises(ToolInputError) as ooo_exc:
            revert_patch(program_id=pid, op_id=op_a)
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(ooo_exc.value)) is None
        assert "重叠补丁" in str(ooo_exc.value)
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        assert journal.get_operation(pid, op_a)["reverted"] is False  # type: ignore[index]
        assert journal.get_operation(pid, op_b)["reverted"] is False  # type: ignore[index]

        # Non-overlapping patch C at 0x2008 does NOT block reverting B->A or vice versa
        op_c = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2008", "data_hex": "3344"}])["op_id"]

        # Proper reverse-order revert B (1122 -> deef), then revert A (deef -> aabb) succeeds cleanly!
        assert revert_patch(program_id=pid, op_id=op_b)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("deef")
        assert revert_patch(program_id=pid, op_id=op_a)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("aabb")
        assert revert_patch(program_id=pid, op_id=op_c)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2008), 2) == bytes.fromhex("ccdd")

        # --- Astra R4 Counterexample 2: Apply A2 (aabb -> deef), Apply B2 (deef -> 1122),
        #     revert B2 normally (1122 -> deef), manually modify to 1122, then try revert A2 -> REFUSED! ---
        op_a2 = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "deef"}])["op_id"]
        op_b2 = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "1122"}])["op_id"]
        assert revert_patch(program_id=pid, op_id=op_b2)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("deef")

        # Manual modification after B2 was reverted
        mem.setBytes(_FakeAddr(0x2000), bytes.fromhex("1122"))
        with pytest.raises(PatchJournalError) as manual_exc:
            revert_patch(program_id=pid, op_id=op_a2)
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(manual_exc.value)) is None
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        assert journal.get_operation(pid, op_a2)["reverted"] is False  # type: ignore[index]

        # Applying and reverting a later op C on top of the manual edit MUST NOT allow reverting A2 to overwrite 1122!
        op_c2 = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "3344"}])["op_id"]
        assert revert_patch(program_id=pid, op_id=op_c2)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        with pytest.raises(PatchJournalError):
            revert_patch(program_id=pid, op_id=op_a2)
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        assert journal.get_operation(pid, op_a2)["reverted"] is False  # type: ignore[index]

        # Also test partial 1-byte overlap out-of-order refusal (4-byte A3 at 0x2000..0x2004, 2-byte B3 at 0x2001..0x2003)
        mem.setBytes(_FakeAddr(0x2000), bytes.fromhex("aabbccdd"))
        op_a3 = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "10203040"}])["op_id"]
        op_b3 = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2001", "data_hex": "2030"}])["op_id"]
        # Even though live bytes (10203040) match A3's patched_b64, B3 is active and overlaps 0x2001..0x2003!
        with pytest.raises(ToolInputError):
            revert_patch(program_id=pid, op_id=op_a3)
        assert revert_patch(program_id=pid, op_id=op_b3)["ok"] is True
        assert revert_patch(program_id=pid, op_id=op_a3)["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 4) == bytes.fromhex("aabbccdd")
    finally:
        workspace.close_all()


def test_h4_revert_patch_refuses_cross_instance_rollback_and_preserves_new_db_bytes(
    tmp_path: Path,
) -> None:
    fake_pyghidra, programs_by_key = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_inst"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "cross_inst.elf"
    binary.write_bytes(b"\x7fELF" + b"I" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        proj_key = workspace._programs[pid].project_key
        orig_prog = workspace.get(pid).getCurrentProgram()
        orig_prog.getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("aabb"))

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]

        # Instance 1: patch aabb -> deef
        applied = apply_unpack(
            program_id=pid,
            dirty_regions=[{"vaddr": "0x2000", "data_hex": "deef"}],
        )
        op_id = applied["op_id"]
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("deef")

        # Legitimate close + restore of the SAME ProgramDB preserves instance identity
        workspace.close(pid)
        workspace.restore_program(pid)
        assert workspace.get(pid).getCurrentProgram() is orig_prog

        # Now replace the underlying ProgramDB with a different ProgramDB instance whose bytes are 1122!
        workspace.close(pid)
        replacement_prog = _FakeProgram(binary.name)
        replacement_prog.getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("1122"))
        programs_by_key[proj_key] = replacement_prog
        workspace.restore_program(pid)

        with pytest.raises(PatchJournalError) as exc_info:
            revert_patch(program_id=pid, op_id=op_id)

        assert _ABSOLUTE_PATH_FRAGMENT.search(str(exc_info.value)) is None
        # 1122 MUST NEVER be overwritten with aabb!
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        assert get_patch_journal(workspace).get_operation(pid, op_id)["reverted"] is False  # type: ignore[index]

        # Defense-in-depth: even if program_instance_id were absent in a v1 record, patched_b64 live-byte check
        # STILL refuses overwriting 1122 with aabb!
        jfile = projects / "patch_journals" / f"{pid}.json"
        raw_j = json.loads(jfile.read_text(encoding="utf-8"))
        saved_inst_id = raw_j["operations"][op_id].pop("program_instance_id")
        jfile.write_text(json.dumps(raw_j), encoding="utf-8")
        with pytest.raises(PatchJournalError) as live_exc:
            revert_patch(program_id=pid, op_id=op_id)
        assert _ABSOLUTE_PATH_FRAGMENT.search(str(live_exc.value)) is None
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("1122")
        raw_j["operations"][op_id]["program_instance_id"] = saved_inst_id
        jfile.write_text(json.dumps(raw_j), encoding="utf-8")

        # Restoring original ProgramDB instance still allows reverting op_id back to aabb!
        workspace.close(pid)
        programs_by_key[proj_key] = orig_prog
        workspace.restore_program(pid)
        rev = revert_patch(program_id=pid, op_id=op_id)
        assert rev["ok"] is True
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("aabb")
    finally:
        workspace.close_all()


# ---------------------------------------------------------------------------
# 4. H6: Unknown MOVK partial register write never synthesizes constant or proved_complete
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pass_through_count", [0, 5])
def test_h6_unknown_movk_copied_to_another_reg_never_fabricates_table_base_or_proved_complete(
    pass_through_count: int,
) -> None:
    fake_table = 0x400000
    dst_a = 0x100200
    dst_b = 0x100240
    mem = {
        fake_table + 0x0: dst_a.to_bytes(8, "little"),
        fake_table + 0x8: dst_b.to_bytes(8, "little"),
    }

    first_next = 0x100040
    br_blk_addr = first_next + pass_through_count * 0x10
    entry_target = br_blk_addr if pass_through_count == 0 else first_next

    blocks: list[BasicBlockNode] = [
        BasicBlockNode(
            address=0x100000,
            end_address=0x100010,
            successors=(entry_target,),
            instructions=(
                # X9 is an incoming unknown parameter/register: MOVK writes ONLY bits [31:16]!
                _ins(0x100000, "MOVK", "x9, #0x40, LSL #16"),
                _ins(0x100004, "MOV", "x20, x9"),
                _ins(0x100008, "B", f"0x{entry_target:x}"),
            ),
        )
    ]
    for i in range(pass_through_count):
        cur = first_next + i * 0x10
        nxt = br_blk_addr if i + 1 == pass_through_count else (cur + 0x10)
        blocks.append(
            BasicBlockNode(
                address=cur,
                end_address=cur + 4,
                successors=(nxt,),
                instructions=(_ins(cur, "B", f"0x{nxt:x}"),),
            )
        )
    blocks.extend(
        [
            BasicBlockNode(
                address=br_blk_addr,
                end_address=br_blk_addr + 0x18,
                successors=(),
                instructions=(
                    _ins(br_blk_addr + 0x00, "MOV", "w11, #0"),
                    _ins(br_blk_addr + 0x04, "MOV", "w12, #1"),
                    _ins(br_blk_addr + 0x08, "CSEL", "x8, x11, x12, eq"),
                    _ins(br_blk_addr + 0x0C, "LDR", "x8, [x20, x8, LSL #3]"),
                    _ins(br_blk_addr + 0x10, "BR", "x8"),
                ),
            ),
            BasicBlockNode(address=dst_a, end_address=dst_a + 4, successors=(), instructions=(_ins(dst_a, "RET"),)),
            BasicBlockNode(address=dst_b, end_address=dst_b + 4, successors=(), instructions=(_ins(dst_b, "RET"),)),
        ]
    )

    res = strip_ollvm_cfg(blocks, memory=mem)
    assert len(res.indirect_branches) == 1
    site = res.indirect_branches[0]
    assert site.resolved_targets == ()
    assert site.status == "unresolved"
    assert site.effective_status == "unresolved"
    assert not any(e.dst in (dst_a, dst_b) for e in res.recovered_edges if e.src == br_blk_addr)
    assert any(
        e.src == br_blk_addr and e.dst is None and e.status == "unknown" and e.evidence == "unresolved"
        for e in res.recovered_edges
    )
    assert "proved_complete" not in res.to_dict()["edge_summary"]["by_evidence"]

    # Control check: when X9 IS initialized via MOVZ first (0 pass-throughs), MOVZ+MOVK+MOV resolves cleanly!
    if pass_through_count == 0:
        known_blocks = [
            BasicBlockNode(
                address=0x100000,
                end_address=0x100014,
                successors=(br_blk_addr,),
                instructions=(
                    _ins(0x100000, "MOVZ", "x9, #0x0"),
                    _ins(0x100004, "MOVK", "x9, #0x40, LSL #16"),
                    _ins(0x100008, "MOV", "x20, x9"),
                    _ins(0x10000C, "B", f"0x{br_blk_addr:x}"),
                ),
            ),
            *blocks[1:],
        ]
        known_res = strip_ollvm_cfg(known_blocks, memory=mem)
        known_site = known_res.indirect_branches[0]
        assert set(known_site.resolved_targets) == {dst_a, dst_b}
        assert known_site.advisory is False


# ---------------------------------------------------------------------------
# 5. H7: Missing mirror, unmapped reader instructions & cross-range reads never prune
# ---------------------------------------------------------------------------


def test_h7_missing_partial_and_4byte_range_mirrors_never_prune_wide_reader_guard(
    tmp_path: Path,
) -> None:
    guard_va = 0x200000
    base_pc = 0x100000
    insns: list[int] = []
    edges: list[tuple[int, int, int]] = []

    def _emit(word: int, target: int, kind: int) -> None:
        pc = base_pc + len(insns) * 4
        insns.append(word & 0xFFFFFFFF)
        edges.append((pc, target, kind))

    # Exact Astra counterexample: 16x LDR W (+0), 17th LDR X (+0), STRB (+4)
    for _ in range(16):
        _emit(_ldr_uoff(0, 8, 0, size=2), guard_va, KIND_READ)
    _emit(_ldr_uoff(0, 8, 0, size=3), guard_va, KIND_READ)
    _emit(_str_uoff(1, 8, 4, size=0), guard_va + 4, KIND_WRITE)

    code_bytes = struct.pack(f"<{len(insns)}I", *insns)
    full_mirror = _make_mirror(
        tmp_path,
        "h7_full",
        [
            (base_pc, code_bytes, "ram"),
            (guard_va, b"\x00" * 0x1000, "ram"),
        ],
    )
    data_only_mirror = _make_mirror(
        tmp_path,
        "h7_data_only",
        [(guard_va, b"\x00" * 0x1000, "ram")],
    )
    xrf_path = tmp_path / "h7_r4.mcp_xrefs.bin"
    write_xref_cache(xrf_path, edges)

    bcf_blocks = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3014,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "LDR", "x8, [x8, #0x0]"),
                _ins(0x3008, "CMP", "x8, #0"),
                _ins(0x300C, "B.EQ", "0x3100"),
                _ins(0x3010, "B", "0x3200"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]

    bcf_blocks_32 = [
        BasicBlockNode(
            address=0x3000,
            end_address=0x3014,
            successors=(0x3100, 0x3200),
            instructions=(
                _ins(0x3000, "ADRP", "x8, #0x200000"),
                _ins(0x3004, "LDR", "w8, [x8, #0x0]"),
                _ins(0x3008, "CMP", "w8, #0"),
                _ins(0x300C, "B.EQ", "0x3100"),
                _ins(0x3010, "B", "0x3200"),
            ),
        ),
        BasicBlockNode(address=0x3100, end_address=0x3104, successors=(), instructions=(_ins(0x3100, "RET"),)),
        BasicBlockNode(address=0x3200, end_address=0x3204, successors=(), instructions=(_ins(0x3200, "RET"),)),
    ]
    fn_intervals = [(base_pc, base_pc + len(code_bytes), "reader_fn")]

    def _assert_not_pruned(blocks_cfg: list[BasicBlockNode], guards_arg: Any, ctx: str) -> None:
        stripped = strip_ollvm_cfg(blocks_cfg, zero_write_bss_guards=guards_arg)
        out_edges = [e for e in stripped.recovered_edges if e.src == 0x3000]
        assert {e.dst for e in out_edges} == {0x3100, 0x3200}, f"{ctx} dropped live branch!"
        assert not any(e.status == "bcf_pruned" for e in stripped.recovered_edges), ctx
        assert not any(e.evidence == "proved_complete" for e in stripped.recovered_edges), ctx

    try:
        with XrefCache(xrf_path) as cache:
            cases: list[tuple[str, MemoryMirror | None, list[tuple[int, int, str]]]] = [
                ("full_4096", full_mirror, [(guard_va, guard_va + 0x1000, ".bss")]),
                ("full_4byte_range", full_mirror, [(guard_va, guard_va + 4, ".bss")]),
                ("data_only_mirror", data_only_mirror, [(guard_va, guard_va + 0x1000, ".bss")]),
                ("no_mirror", None, [(guard_va, guard_va + 0x1000, ".bss")]),
            ]
            for label, mir, bss_ranges in cases:
                report = ollvm_radar.find_zero_write_bss_guards(
                    cache,
                    bss_ranges=bss_ranges,
                    functions=fn_intervals,
                    mirror=mir,
                    min_reads=5,
                )
                assert report.proved_guards == (), f"{label} falsely proved zero-write guard!"
                if mir is not None:
                    assert report.guards == (), f"{label} failed to reject unsafe candidate!"

                rep_dict = report.to_dict()
                rep_json = json.loads(json.dumps(rep_dict))
                scan_res = ollvm_radar.scan_program_ollvm(
                    mir if mir is not None else b"",
                    fn_intervals,
                    base_address=base_pc,
                    xref_cache=cache,
                    bss_ranges=bss_ranges,
                    min_bss_reads=5,
                    min_score=0,
                )
                scan_json = json.loads(json.dumps(scan_res))

                # ALL passing paths (g.address, report.to_dict()["address_int"], scan_program_ollvm()["address_int"],
                # and JSON-deserialized guard dicts) MUST preserve both branches on BOTH 64-bit and 32-bit loads!
                for blk_label, blk_cfg in (("ldr_x", bcf_blocks), ("ldr_w", bcf_blocks_32)):
                    _assert_not_pruned(blk_cfg, {g.address for g in report.guards}, f"{label}:{blk_label}:g.address")
                    _assert_not_pruned(blk_cfg, report.guards, f"{label}:{blk_label}:report.guards")
                    _assert_not_pruned(
                        blk_cfg,
                        {d["address_int"] for d in rep_dict["guards"]},
                        f"{label}:{blk_label}:report.to_dict().address_int",
                    )
                    _assert_not_pruned(blk_cfg, rep_json["guards"], f"{label}:{blk_label}:report.json.guards")
                    _assert_not_pruned(
                        blk_cfg,
                        {d["address_int"] for d in scan_res["bss_guards"]},
                        f"{label}:{blk_label}:scan_program_ollvm.address_int",
                    )
                    _assert_not_pruned(blk_cfg, scan_json["bss_guards"], f"{label}:{blk_label}:scan_json.bss_guards")
                # Even raw JSON-round-tripped plain ints never prune 64-bit LDR X,
                # AND on 32-bit LDR W a bare plain int that lost proof metadata NEVER produces proved_complete!
                bare_json_ints = {d["address_int"] for d in rep_json["guards"]}
                _assert_not_pruned(
                    bcf_blocks,
                    bare_json_ints,
                    f"{label}:ldr_x:rep_json.address_int",
                )
                stripped_bare_32 = strip_ollvm_cfg(bcf_blocks_32, zero_write_bss_guards=bare_json_ints)
                assert not any(
                    e.evidence == "proved_complete" for e in stripped_bare_32.recovered_edges
                ), f"{label}:ldr_w:bare_json_int emitted proved_complete!"

            # Raw code buffer passed directly to scan_program_ollvm decodes the 17th LDR X and rejects 0x200000 outright!
            raw_scan = ollvm_radar.scan_program_ollvm(
                code_bytes,
                fn_intervals,
                base_address=base_pc,
                xref_cache=cache,
                bss_ranges=[(guard_va, guard_va + 0x1000, ".bss")],
                min_bss_reads=5,
                min_score=0,
            )
            assert raw_scan["bss_guards"] == []

            # Also test verify_zero=True (.data memory_blocks) with data-only partial mirror:
            # unmapped reader instructions MUST NOT produce proved_guards or proved_complete pruning
            # across g.address, report.to_dict()["address_int"], OR scan_program_ollvm()["address_int"]!
            data_blocks = [_FakeBlock(".data", guard_va, b"\x00" * 0x1000, execute=False)]
            data_rep = ollvm_radar.find_zero_write_bss_guards(
                cache,
                memory_blocks=data_blocks,
                mirror=data_only_mirror,
                min_reads=5,
            )
            assert data_rep.proved_guards == ()
            data_dict = data_rep.to_dict()
            data_scan = ollvm_radar.scan_program_ollvm(
                data_only_mirror,
                fn_intervals,
                xref_cache=cache,
                memory_blocks=data_blocks,
                min_bss_reads=5,
                min_score=0,
            )
            for blk_cfg in (bcf_blocks, bcf_blocks_32):
                _assert_not_pruned(blk_cfg, {g.address for g in data_rep.guards}, "data_only:g.address")
                _assert_not_pruned(
                    blk_cfg,
                    {d["address_int"] for d in data_dict["guards"]},
                    "data_only:to_dict.address_int",
                )
                _assert_not_pruned(
                    blk_cfg,
                    {d["address_int"] for d in data_scan["bss_guards"]},
                    "data_only:scan.address_int",
                )

        # Width-bound preservation check: a proved 4-byte guard (6x LDR W at +0x40, STRB at +0x44)
        # preserves proved_max_width=4 through report.to_dict()["address_int"] and scan_program_ollvm()
        # so 4-byte LDR W prunes while 8-byte LDR X does NOT!
        w4_va = guard_va + 0x40
        w4_insns = [_ldr_uoff(0, 8, 0x40, size=2) for _ in range(6)] + [_str_uoff(1, 8, 0x44, size=0)]
        w4_edges = [(base_pc + i * 4, w4_va, KIND_READ) for i in range(6)] + [
            (base_pc + 6 * 4, w4_va + 4, KIND_WRITE)
        ]
        w4_code = struct.pack(f"<{len(w4_insns)}I", *w4_insns)
        w4_mirror = _make_mirror(
            tmp_path,
            "h7_w4_proved",
            [(base_pc, w4_code, "ram"), (guard_va, b"\x00" * 0x1000, "ram")],
        )
        w4_xrf = tmp_path / "h7_w4.mcp_xrefs.bin"
        write_xref_cache(w4_xrf, w4_edges)
        try:
            with XrefCache(w4_xrf) as w4_cache:
                w4_rep = ollvm_radar.find_zero_write_bss_guards(
                    w4_cache,
                    bss_ranges=[(guard_va, guard_va + 0x1000, ".bss")],
                    mirror=w4_mirror,
                    min_reads=5,
                )
                assert len(w4_rep.proved_guards) == 1
                w4_dict_addr = w4_rep.to_dict()["guards"][0]["address_int"]
                w4_scan_addr = ollvm_radar.scan_program_ollvm(
                    w4_mirror,
                    [(base_pc, base_pc + len(w4_code), "w4_fn")],
                    xref_cache=w4_cache,
                    bss_ranges=[(guard_va, guard_va + 0x1000, ".bss")],
                    min_bss_reads=5,
                    min_score=0,
                )["bss_guards"][0]["address_int"]

                w4_blk_32 = [
                    BasicBlockNode(
                        address=0x3000,
                        end_address=0x3014,
                        successors=(0x3100, 0x3200),
                        instructions=(
                            _ins(0x3000, "ADRP", "x8, #0x200000"),
                            _ins(0x3004, "LDR", "w8, [x8, #0x40]"),
                            _ins(0x3008, "CMP", "w8, #0"),
                            _ins(0x300C, "B.EQ", "0x3100"),
                            _ins(0x3010, "B", "0x3200"),
                        ),
                    ),
                    *bcf_blocks[1:],
                ]
                w4_blk_64 = [
                    BasicBlockNode(
                        address=0x3000,
                        end_address=0x3014,
                        successors=(0x3100, 0x3200),
                        instructions=(
                            _ins(0x3000, "ADRP", "x8, #0x200000"),
                            _ins(0x3004, "LDR", "x8, [x8, #0x40]"),
                            _ins(0x3008, "CMP", "x8, #0"),
                            _ins(0x300C, "B.EQ", "0x3100"),
                            _ins(0x3010, "B", "0x3200"),
                        ),
                    ),
                    *bcf_blocks[1:],
                ]
                for passed_addr in (w4_dict_addr, w4_scan_addr):
                    res32 = strip_ollvm_cfg(w4_blk_32, zero_write_bss_guards={passed_addr})
                    assert any(e.status == "bcf_pruned" for e in res32.recovered_edges)
                    _assert_not_pruned(w4_blk_64, {passed_addr}, "w4_proved_max_width_blocks_64bit_load")
        finally:
            w4_mirror.close()
    finally:
        full_mirror.close()
        data_only_mirror.close()
