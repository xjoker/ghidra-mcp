"""Behavioral reproduction and regression tests for gpt-6.3-astra JVM/locks/cache/volume findings:
- B2: scripts/projects_volume.sh two-phase manifest-tracked restore & phase-aware rollback
  (Phase-1 failure preserves unmoved items B/C; Phase-2 failure removes only newly installed items;
  rollback errors preserve backup/staging/manifests and emit diagnostics).
- H1: program_diff._orchestrates_own_locks acquires canonical sorted [p, q] read locks outside
  GhidraToolExecutor before submitting JVM snapshot extraction (zero single-worker deadlock with
  program_close and zero AB/BA deadlock between program_diff(p, q) and program_diff(q, p)).
- H2:
  * memory_read(resolve_fixups=True) never takes lock-free MVCC bypass onto control thread; blocks
    behind write lock and executes on GhidraToolExecutor, while resolve_fixups=False mirror reads
    remain lock-free.
  * tools/writes.py deferred saves are tracked cleanly, routed through ProgramLocks + GhidraToolExecutor,
    and flushed/cancelled on workspace.close / close_all / delete_program.
  * tools/symexec_plugin_tools.py JVM byte/arch reads route through ProgramLocks + GhidraToolExecutor
    instead of Python's default asyncio.to_thread pool.
- H3: legacy 3ecd8bd .mcp_decomp.sqlite3 files with (None, 0, 0) untrusted meta are purged on first
  open/read/write so stale generation=0 OLD_C is never served; epoch is persisted and verified;
  failed invalidate_decompile_cache marks DB untrusted and quarantines/unlinks on disk.
- H4: runtime.py:delete_program preserves patch_journals/<pid>.json when project deletion fails and
  surfaces explicit partial failure when either project or journal deletion fails; patch_journal.py
  strictly validates versioned & legacy journal JSON, quarantining .corrupt.* and raising
  PatchJournalError (never subclassing WorkspaceError); apply_unpack rejects stale orphan noop hits.
- Mediums: GlobalDecompilerPool per-reaper stop Event & join-before-clear prevents dual reapers;
  operations.py end_address-bounded search resume never skips block-start matches across mirror,
  cached_blocks, and chunked active_blocks paths.
"""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tarfile
import threading
import time
from types import SimpleNamespace
from typing import Any
import zlib

import pytest

from ghidra_mcp import decompile_cache, memory_cache, search_index
from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager
from ghidra_mcp.cache_policy import GlobalDecompilerPool
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.patch_journal import PatchJournal, PatchJournalError
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError
from ghidra_mcp.server import (
    ControlToolExecutor,
    GhidraToolExecutor,
    InternalToolRunner,
    create_mcp_app,
)
from ghidra_mcp.tools import analysis as analysis_mod
from ghidra_mcp.tools import operations as operations_mod
from ghidra_mcp.tools import writes as writes_mod
from ghidra_mcp.tools.analysis import register_analysis_tools
from ghidra_mcp.tools.diff import register_diff_tools
from ghidra_mcp.tools.navigation import register_navigation_tools
from ghidra_mcp.tools.operations import register_operation_tools
from ghidra_mcp.tools.programs import register_program_tools
from ghidra_mcp.tools.symexec_plugin_tools import (
    build_sym_sandbox_api,
    register_symexec_plugin_tools,
)
from ghidra_mcp.tools.writes import register_write_tools

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ABSOLUTE_PATH_FRAGMENT = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\"
)
_TEST_DESC = (
    "审计复现辅助工具。\n\n"
    "输入输出与副作用：仅用于测试锁与执行器闸口。\n\n"
    "何时使用：自动化回归测试。\n"
)


# ---------------------------------------------------------------------------
# Shared lightweight in-memory Ghidra doubles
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


class _FakeListing:
    def clearCodeUnits(self, _start: Any, _end: Any, _clear_ctx: bool) -> None:
        return None

    def getCodeUnitContaining(self, _addr: Any) -> None:
        return None

    def getDefinedDataContaining(self, _addr: Any) -> None:
        return None

    def getInstructionContaining(self, _addr: Any) -> None:
        return None

    def setComment(self, _addr: _FakeAddr, _ctype: Any, _text: str | None) -> None:
        return None


class _FakeProgram:
    def __init__(self, name: str = "sample.bin", *, blocks: list[_FakeBlock] | None = None) -> None:
        self._name = name
        self._memory = _FakeMemory(
            blocks
            if blocks is not None
            else [
                _FakeBlock(".text", 0x1000, b"\x1f\x20\x03\xd5" * 32, execute=True),
                _FakeBlock(".data", 0x2000, b"\xaa\xbb\xcc\xdd" * 16, execute=False),
            ]
        )
        self._listing = _FakeListing()
        self._snapshots: dict[int, list[bytes]] = {}
        self._next_tx = 1
        self._changed = False
        self.functions: dict[int, Any] = {
            0x1000: SimpleNamespace(
                _name="entry_fn",
                getName=lambda: "entry_fn",
                getEntryPoint=lambda: _FakeAddr(0x1000),
                getSignature=lambda: "int entry_fn(void)",
                isExternal=lambda: False,
                isThunk=lambda: False,
                getBody=lambda: SimpleNamespace(
                    getNumAddresses=lambda: 16,
                    getMinAddress=lambda: _FakeAddr(0x1000),
                    getMaxAddress=lambda: _FakeAddr(0x100F),
                ),
            )
        }

    def getName(self) -> str:
        return self._name

    def getImageBase(self) -> _FakeAddr:
        return _FakeAddr(0x1000)

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getListing(self) -> _FakeListing:
        return self._listing

    def getReferenceManager(self) -> Any:
        return SimpleNamespace(getReferencesFrom=lambda _a: [], delete=lambda _r: None)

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

    def getOptions(self, _group: str) -> Any:
        return SimpleNamespace(contains=lambda _k: False, getValueAsString=lambda _k: "")

    def getLanguageID(self) -> str:
        return "AARCH64:LE:64:v8A"

    def getLanguage(self) -> Any:
        return SimpleNamespace(
            getProcessor=lambda: "AARCH64",
            getInstructionAlignment=lambda: 4,
        )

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

    def startTransaction(self, _desc: str) -> int:
        tx_id = self._next_tx
        self._next_tx += 1
        self._snapshots[tx_id] = [bytes(b.buf) for b in self._memory.getBlocks()]
        return tx_id

    def endTransaction(self, tx_id: int, commit: bool) -> None:
        snap = self._snapshots.pop(tx_id, None)
        if commit:
            self._changed = True
        elif snap is not None:
            for blk, raw in zip(self._memory.getBlocks(), snap):
                blk.buf[:] = raw


class _FakeFlatAPI:
    def __init__(
        self,
        program: _FakeProgram,
        *,
        on_access: Any | None = None,
    ) -> None:
        self._program = program
        self._on_access = on_access

    def _touch(self, method: str) -> None:
        if callable(self._on_access):
            self._on_access(method)

    def getCurrentProgram(self) -> _FakeProgram:
        self._touch("getCurrentProgram")
        return self._program

    def toAddr(self, raw: str | int) -> _FakeAddr:
        self._touch("toAddr")
        if isinstance(raw, int):
            return _FakeAddr(raw)
        return _FakeAddr(int(str(raw).strip().lower(), 16))

    def getBytes(self, addr: _FakeAddr, length: int) -> bytes:
        self._touch("getBytes")
        buf = bytearray(length)
        self._program.getMemory().getBytes(addr, buf)
        return bytes(buf)

    def getInstructionAt(self, _addr: _FakeAddr) -> object:
        self._touch("getInstructionAt")
        return object()

    def getFunctionAt(self, addr: _FakeAddr) -> Any | None:
        self._touch("getFunctionAt")
        return self._program.functions.get(addr.getOffset())

    def getFunctionContaining(self, addr: _FakeAddr) -> Any | None:
        self._touch("getFunctionContaining")
        return self._program.functions.get(addr.getOffset())

    def createFunction(self, addr: _FakeAddr, name: str) -> Any:
        self._touch("createFunction")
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
        self._touch("removeFunction")
        self._program.functions.pop(fn.getEntryPoint().getOffset(), None)


def _make_fake_pyghidra(*, on_access: Any | None = None) -> Any:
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
            # Fresh import on disk -> fresh ProgramDB instance!
            programs_by_key.pop(key, None)
        gpr.write_text("gpr", encoding="utf-8")
        rep.mkdir(exist_ok=True)
        (rep / "idata").write_bytes(b"rep")
        prog = programs_by_key.get(key)
        if prog is None:
            prog = _FakeProgram(binary.name)
            programs_by_key[key] = prog
        yield _FakeFlatAPI(prog, on_access=on_access)

    @contextmanager
    def _existing_project_context_factory(*, project_location: Path, project_name: str):
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        key = (str(project_location), project_name)
        prog = programs_by_key.setdefault(key, _FakeProgram(project_name))
        yield _FakeFlatAPI(prog, on_access=on_access)

    return SimpleNamespace(
        start=lambda **_kw: object(),
        task_monitor=lambda *_a, **_kw: SimpleNamespace(cancel=lambda: None, isCancelled=lambda: False),
        analyze=lambda *_a, **_kw: "",
        _program_context_factory=_program_context_factory,
        _existing_project_context_factory=_existing_project_context_factory,
    )


# ---------------------------------------------------------------------------
# 1. B2: scripts/projects_volume.sh two-phase restore & partial rollback
# ---------------------------------------------------------------------------


def _build_volume_harness(tmp_path: Path, *, extra_bin_dir: Path | None = None) -> tuple[Path, Path, dict[str, str]]:
    bin_dir = tmp_path / "fake_docker_bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    vol_dir = tmp_path / "volume_mount"
    vol_dir.mkdir(parents=True, exist_ok=True)
    state_file = tmp_path / "docker_state.json"

    state_file.write_text(
        json.dumps({"running": True, "exit_code": 0, "vol_dir": str(vol_dir)}),
        encoding="utf-8",
    )

    inner_path_prefix = f"{extra_bin_dir}:" if extra_bin_dir is not None else ""
    fake_docker = bin_dir / "docker"
    fake_docker.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, subprocess, sys\n"
        f"state_path = {str(state_file)!r}\n"
        f"inner_prefix = {inner_path_prefix!r}\n"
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
        "if cmd == 'stop':\n"
        "    state['running'] = False\n"
        "    open(state_path, 'w', encoding='utf-8').write(json.dumps(state))\n"
        "    sys.exit(0)\n"
        "if cmd == 'start':\n"
        "    state['running'] = True\n"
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
        "            script = args[i + 1]\n"
        "            sh_args = args[i + 2:]\n"
        "            script = script.replace('/backup/', mounts['/backup'] + '/')\n"
        "            mapped = [mounts.get(a, a) for a in sh_args]\n"
        "            child_env = dict(os.environ)\n"
        "            if inner_prefix:\n"
        "                child_env['PATH'] = inner_prefix + child_env.get('PATH', '')\n"
        "            res = subprocess.run(['/bin/sh', '-c', script, *mapped], env=child_env)\n"
        "            sys.exit(res.returncode)\n"
        "        else:\n"
        "            i += 1\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
    return vol_dir, state_file, env


def _seed_abc_projects(vol_dir: Path) -> None:
    for name in ("A", "B", "C"):
        (vol_dir / f"{name}.gpr").write_text(f"orig-{name}-gpr", encoding="utf-8")
        rep = vol_dir / f"{name}.rep"
        rep.mkdir(exist_ok=True)
        (rep / "idata").write_text(f"orig-{name}-rep", encoding="utf-8")
    (vol_dir / ".keep_hidden").write_text("orig-hidden", encoding="utf-8")


def _build_new_archive(tmp_path: Path, name: str = "restore_new.tar.gz") -> Path:
    src = tmp_path / "archive_src"
    src.mkdir(exist_ok=True)
    for item in ("NEW1.gpr", "NEW2.gpr"):
        (src / item).write_text(f"staged-{item}", encoding="utf-8")
    arc = tmp_path / name
    with tarfile.open(arc, "w:gz") as tf:
        tf.add(str(src / "NEW1.gpr"), arcname="NEW1.gpr")
        tf.add(str(src / "NEW2.gpr"), arcname="NEW2.gpr")
    return arc


def test_b2_phase1_partial_backup_failure_preserves_unmoved_b_and_c_and_restores_a(
    tmp_path: Path,
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    script_text = script_path.read_text(encoding="utf-8")
    assert "swaps atomically" not in script_text

    mv_wrap_dir = tmp_path / "mv_phase1_fail"
    mv_wrap_dir.mkdir()
    real_mv = shutil.which("mv") or "/bin/mv"
    fake_mv = mv_wrap_dir / "mv"
    fake_mv.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"real_mv = {real_mv!r}\n"
        "src, dst = sys.argv[1], sys.argv[2]\n"
        "# Fail mid-Phase-1 when moving B.gpr into .restore_old_* (after A.gpr and A.rep moved!)\n"
        "if os.path.basename(src) == 'B.gpr' and '.restore_old_' in dst:\n"
        "    sys.stderr.write('simulated EIO moving B.gpr\\n')\n"
        "    sys.exit(1)\n"
        "os.execv(real_mv, [real_mv, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_mv.chmod(0o755)

    vol_dir, state_file, env = _build_volume_harness(tmp_path, extra_bin_dir=mv_wrap_dir)
    _seed_abc_projects(vol_dir)
    arc = _build_new_archive(tmp_path)

    res = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "phase 1" in res.stderr

    # ALL THREE original projects (moved A, failed B, unmoved C) + hidden dotfile MUST survive intact!
    for proj in ("A", "B", "C"):
        assert (vol_dir / f"{proj}.gpr").read_text(encoding="utf-8") == f"orig-{proj}-gpr"
        assert (vol_dir / f"{proj}.rep" / "idata").read_text(encoding="utf-8") == f"orig-{proj}-rep"
    assert (vol_dir / ".keep_hidden").read_text(encoding="utf-8") == "orig-hidden"
    assert not (vol_dir / "NEW1.gpr").exists()
    assert not (vol_dir / "NEW2.gpr").exists()
    assert not list(vol_dir.glob(".restore_*"))
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is False


def test_b2_phase2_install_failure_and_rollback_error_diagnostics(tmp_path: Path) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    real_mv = shutil.which("mv") or "/bin/mv"

    # Case 1: Phase 2 fails installing NEW2.gpr after NEW1.gpr was installed -> removes ONLY NEW1.gpr
    # and restores all of A, B, C cleanly.
    mv_p2_dir = tmp_path / "mv_phase2_fail"
    mv_p2_dir.mkdir()
    fake_mv_p2 = mv_p2_dir / "mv"
    fake_mv_p2.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"real_mv = {real_mv!r}\n"
        "src, dst = sys.argv[1], sys.argv[2]\n"
        "if '.restore_staging_' in src and os.path.basename(src) == 'NEW2.gpr':\n"
        "    sys.stderr.write('simulated ENOSPC installing NEW2.gpr\\n')\n"
        "    sys.exit(1)\n"
        "os.execv(real_mv, [real_mv, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_mv_p2.chmod(0o755)

    vol_dir, _state_file, env = _build_volume_harness(tmp_path / "case1", extra_bin_dir=mv_p2_dir)
    _seed_abc_projects(vol_dir)
    arc = _build_new_archive(tmp_path / "case1")

    r_p2 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r_p2.returncode != 0
    assert "phase 2" in r_p2.stderr
    for proj in ("A", "B", "C"):
        assert (vol_dir / f"{proj}.gpr").read_text(encoding="utf-8") == f"orig-{proj}-gpr"
        assert (vol_dir / f"{proj}.rep" / "idata").read_text(encoding="utf-8") == f"orig-{proj}-rep"
    assert not (vol_dir / "NEW1.gpr").exists()
    assert not (vol_dir / "NEW2.gpr").exists()
    assert not list(vol_dir.glob(".restore_*"))

    # Case 2: Rollback ITSELF hits an error moving B.gpr back -> continues restoring C.gpr,
    # emits rollback error diagnostics, and preserves .restore_old_* + manifests on disk!
    mv_rb_dir = tmp_path / "mv_rb_fail"
    mv_rb_dir.mkdir()
    fake_mv_rb = mv_rb_dir / "mv"
    fake_mv_rb.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"real_mv = {real_mv!r}\n"
        "src, dst = sys.argv[1], sys.argv[2]\n"
        "if '.restore_staging_' in src and os.path.basename(src) == 'NEW2.gpr':\n"
        "    sys.exit(1)\n"
        "if '.restore_old_' in src and os.path.basename(src) == 'B.gpr':\n"
        "    sys.stderr.write('simulated rollback error restoring B.gpr\\n')\n"
        "    sys.exit(1)\n"
        "os.execv(real_mv, [real_mv, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_mv_rb.chmod(0o755)

    vol_dir2, _, env2 = _build_volume_harness(tmp_path / "case2", extra_bin_dir=mv_rb_dir)
    _seed_abc_projects(vol_dir2)
    arc2 = _build_new_archive(tmp_path / "case2")

    r_rb = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc2)],
        env=env2,
        capture_output=True,
        text=True,
    )
    assert r_rb.returncode != 0
    assert "rollback error" in r_rb.stderr
    assert "rollback incomplete" in r_rb.stderr
    # A and C MUST still be restored despite B failing mid-rollback under set -eu!
    assert (vol_dir2 / "A.gpr").read_text(encoding="utf-8") == "orig-A-gpr"
    assert (vol_dir2 / "C.gpr").read_text(encoding="utf-8") == "orig-C-gpr"
    # Unrestored B.gpr and manifests MUST be preserved on disk for recovery!
    old_dirs = list(vol_dir2.glob(".restore_old_*"))
    state_dirs = list(vol_dir2.glob(".restore_state_*"))
    assert len(old_dirs) == 1 and (old_dirs[0] / "B.gpr").read_text(encoding="utf-8") == "orig-B-gpr"
    assert len(state_dirs) == 1 and (state_dirs[0] / "phase1_moved.list").is_file()


# ---------------------------------------------------------------------------
# 2. H1: program_diff single-worker & AB/BA deadlock elimination
# ---------------------------------------------------------------------------


def test_h1_program_diff_and_program_close_never_deadlock_on_single_worker_executor(
    tmp_path: Path, transfer: Any
) -> None:
    access_threads: list[tuple[str, bool]] = []
    executor_holder: list[GhidraToolExecutor] = []

    def _record_jvm_access(_method: str) -> None:
        ex = executor_holder[0] if executor_holder else None
        access_threads.append(
            (threading.current_thread().name, bool(ex is not None and ex.in_worker_thread()))
        )

    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra(on_access=_record_jvm_access))
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    b_p = inputs / "prog_p.elf"
    b_q = inputs / "prog_q.elf"
    b_p.write_bytes(b"\x7fELF" + b"P" * 128)
    b_q.write_bytes(b"\x7fELF" + b"Q" * 128)

    # Disable sync lock timeout (None = wait forever) so any lock/worker inversion hangs immediately!
    locks = ProgramLocks(default_sync_timeout=None)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        input_root=inputs,
        program_idle_seconds=0,
        program_locks=locks,
    )
    jobs = AnalysisJobManager(AnalysisJobJournal(tmp_path / "jobs.sqlite3"), workspace, locks)
    reg = ToolRegistry(max_default_tools=None)
    register_program_tools(reg, workspace, jobs, lambda _j: None, transfer)
    register_diff_tools(reg, workspace, program_locks=locks)

    executor = GhidraToolExecutor(max_workers=1, name="h1-single-jvm")
    executor_holder.append(executor)
    controls = ControlToolExecutor(max_workers=4, fast_workers=2)
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        program_guard=jobs.ensure_idle,
        workspace=workspace,
    )

    async def _exercise() -> None:
        pid_p = await asyncio.to_thread(executor.run_sync, lambda: workspace.open(b_p, analyze=False))
        pid_q = await asyncio.to_thread(executor.run_sync, lambda: workspace.open(b_q, analyze=False))
        access_threads.clear()

        # Ordering A: occupy the single JVM worker first, let program_close(p) acquire write_lock(p)
        # while waiting for the worker, AND concurrently start program_diff(p, q).
        worker_occupied = threading.Event()
        release_worker = threading.Event()

        def _occupy() -> str:
            worker_occupied.set()
            release_worker.wait(timeout=3.0)
            return "occupied_done"

        occ_fut = executor.submit(_occupy)
        await asyncio.to_thread(worker_occupied.wait, 2.0)

        close_acquired = asyncio.Event()
        orig_acquire = locks.acquire_async

        async def _notifying_acquire(pid: str) -> None:
            await orig_acquire(pid)
            if pid == pid_p:
                close_acquired.set()

        locks.acquire_async = _notifying_acquire  # type: ignore[method-assign]
        try:
            close_task = asyncio.create_task(runner.run_async("program_close", {"program_id": pid_p}))
            await asyncio.wait_for(close_acquired.wait(), timeout=1.0)
            diff_task = asyncio.create_task(
                runner.run_async("program_diff", {"program_id": pid_p[:8], "compare_program_id": pid_q[:8]})
            )
            await asyncio.sleep(0.03)
            # program_diff MUST NOT consume a JVM worker while waiting on pid_p's lock!
            release_worker.set()
            await asyncio.wait_for(asyncio.wrap_future(occ_fut), timeout=1.0)
            close_res = await asyncio.wait_for(close_task, timeout=1.5)
            assert close_res == {"closed": pid_p}
            with pytest.raises(WorkspaceError):
                await asyncio.wait_for(diff_task, timeout=1.5)
        finally:
            locks.acquire_async = orig_acquire  # type: ignore[method-assign]

        # Re-open pid_p and verify concurrent program_diff(p, q) + program_diff(q, p) + program_close
        pid_p2 = await asyncio.to_thread(executor.run_sync, lambda: workspace.open(b_p, analyze=False))
        assert pid_p2 == pid_p
        access_threads.clear()

        d1, d2 = await asyncio.wait_for(
            asyncio.gather(
                runner.run_async("program_diff", {"program_id": pid_p[:8], "compare_program_id": pid_q[:8]}),
                runner.run_async("program_diff", {"program_id": pid_q, "compare_program_id": pid_p}),
            ),
            timeout=2.0,
        )
        assert d1["old_program_id"] == pid_p and d1["new_program_id"] == pid_q
        assert d2["old_program_id"] == pid_q and d2["new_program_id"] == pid_p
        assert access_threads and all(in_worker is True for _, in_worker in access_threads)

    try:
        asyncio.run(_exercise())
    finally:
        controls.shutdown()
        executor.close(finalizer=workspace.close_all)


# ---------------------------------------------------------------------------
# 3. H2a/b/c: memory_read(resolve_fixups=True), deferred save lifecycle, symexec JVM gate
# ---------------------------------------------------------------------------


def test_h2a_memory_read_resolve_fixups_blocks_behind_write_lock_and_runs_on_jvm_worker(
    tmp_path: Path, transfer: Any
) -> None:
    write_in_progress = threading.Event()
    release_writer = threading.Event()
    executor_holder: list[GhidraToolExecutor] = []
    jvm_calls: list[tuple[str, str, bool, bool]] = []

    def _on_jvm_access(method: str) -> None:
        ex = executor_holder[0]
        in_worker = ex.in_worker_thread()
        writer_active = write_in_progress.is_set()
        jvm_calls.append((method, threading.current_thread().name, in_worker, writer_active))
        if not in_worker:
            raise AssertionError(f"JVM method {method} invoked outside GhidraToolExecutor on {threading.current_thread().name}!")

    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra(on_access=_on_jvm_access))
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    sample = inputs / "fixup.macho"
    sample.write_bytes(b"\xcf\xfa\xed\xfe" + b"M" * 128)

    locks = ProgramLocks(default_sync_timeout=5.0)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        input_root=inputs,
        program_idle_seconds=0,
        program_locks=locks,
    )
    reg = ToolRegistry(max_default_tools=None)
    register_navigation_tools(reg, workspace)

    def _hold_write_tool(program_id: str) -> str:
        del program_id
        write_in_progress.set()
        try:
            release_writer.wait(timeout=3.0)
            return "write_finished"
        finally:
            write_in_progress.clear()

    reg.register(ToolDefinition("hold_write_tool", _TEST_DESC, _hold_write_tool, scope="program"))

    executor = GhidraToolExecutor(max_workers=2, name="h2-jvm-worker")
    executor_holder.append(executor)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        workspace=workspace,
    )
    app = create_mcp_app(
        reg,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
    )
    mcp_mem_read = app._tool_manager._tools["memory_read"]

    async def _exercise() -> None:
        pid = await asyncio.to_thread(executor.run_sync, lambda: workspace.open(sample, analyze=False))
        assert workspace.has_existing_memory_mirror(pid) is True
        jvm_calls.clear()

        writer_task = asyncio.create_task(runner.run_async("hold_write_tool", {"program_id": pid}))
        await asyncio.to_thread(write_in_progress.wait, 2.0)
        assert locks.is_write_held(pid) is True

        # 1. Pure mirror read (resolve_fixups=False) still takes lock-free MVCC bypass immediately
        #    with ZERO JVM calls!
        fast_res = await asyncio.wait_for(
            runner.run_async("memory_read", {"program_id": pid, "address": "0x1000", "length": 4, "resolve_fixups": False}),
            timeout=0.5,
        )
        assert fast_res["hex"] == "1f2003d5"
        assert jvm_calls == []

        # 2. memory_read(resolve_fixups=True) MUST block behind the active write lock (both via
        #    InternalToolRunner.run_async, InternalToolRunner.run_sync, and MCP _async_handler)!
        fixup_async_task = asyncio.create_task(
            runner.run_async("memory_read", {"program_id": pid, "address": "0x1000", "length": 8, "resolve_fixups": True})
        )
        fixup_mcp_task = asyncio.create_task(
            mcp_mem_read.fn(program_id=pid, address="0x1000", length=8, resolve_fixups=True)
        )
        fixup_sync_fut = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sync-caller").submit(
            runner.run_sync,
            "memory_read",
            {"program_id": pid, "address": "0x1000", "length": 8, "resolve_fixups": True},
        )
        await asyncio.sleep(0.06)
        assert not fixup_async_task.done()
        assert not fixup_mcp_task.done()
        assert not fixup_sync_fut.done()
        # ZERO JVM calls occurred while write lock was held!
        assert jvm_calls == []

        release_writer.set()
        w_out, r_async, r_mcp, r_sync = await asyncio.wait_for(
            asyncio.gather(
                writer_task,
                fixup_async_task,
                fixup_mcp_task,
                asyncio.wrap_future(fixup_sync_fut),
            ),
            timeout=3.0,
        )
        assert w_out == "write_finished"
        for res in (r_async, r_mcp, r_sync):
            assert res["hex"] == "1f2003d51f2003d5"
            assert "resolved_fixups" in res
        # Every JVM access for resolve_fixups=True ran strictly on GhidraToolExecutor AFTER writer exited!
        assert len(jvm_calls) >= 3
        assert all(in_w is True and w_act is False for _, _, in_w, w_act in jvm_calls)

    try:
        asyncio.run(_exercise())
    finally:
        release_writer.set()
        controls.shutdown()
        executor.close(finalizer=workspace.close_all)


def test_h2b_deferred_save_routes_through_program_locks_and_jvm_executor_and_cancels_on_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor_holder: list[GhidraToolExecutor] = []
    save_events: list[tuple[str, bool, bool]] = []
    save_happened = threading.Event()

    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    b1 = inputs / "defer1.elf"
    b2 = inputs / "defer2.elf"
    b1.write_bytes(b"\x7fELF" + b"1" * 128)
    b2.write_bytes(b"\x7fELF" + b"2" * 128)

    locks = ProgramLocks(default_sync_timeout=5.0)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        input_root=inputs,
        program_idle_seconds=0,
        program_locks=locks,
    )
    executor = GhidraToolExecutor(max_workers=1, name="h2b-save-jvm")
    executor_holder.append(executor)

    reg = ToolRegistry(max_default_tools=None)
    register_write_tools(reg, workspace)
    runner = InternalToolRunner(reg, executor=executor, program_locks=locks, workspace=workspace)

    real_ws_save = workspace.save

    def _instrumented_save(program_id: str, **kw: Any) -> None:
        ex = executor_holder[0]
        save_events.append(
            (threading.current_thread().name, ex.in_worker_thread(), locks.is_write_held(program_id))
        )
        real_ws_save(program_id, **kw)
        save_happened.set()

    monkeypatch.setattr(workspace, "save", _instrumented_save)
    monkeypatch.setattr(writes_mod, "_DEFERRED_SAVE_DEBOUNCE_SECONDS", 0.04)

    try:
        pid1 = executor.run_sync(lambda: workspace.open(b1, analyze=False))
        pid2 = executor.run_sync(lambda: workspace.open(b2, analyze=False))

        # 1. Schedule deferred save on pid1, then immediately hold read lock on pid1 across the
        #    0.04s debounce deadline -> deferred save MUST wait for read lock release and then
        #    execute strictly on GhidraToolExecutor under write lock!
        out1 = runner.run_sync(
            "function_create",
            {"program_id": pid1, "address": "0x1020", "name": "fn_deferred_1", "defer_save": True},
        )
        assert out1["save_deferred"] is True
        with locks.hold_read(pid1):
            time.sleep(0.09)
            assert save_events == []
        assert save_happened.wait(timeout=2.0)
        assert len(save_events) == 1
        t_name, in_worker, write_held = save_events[0]
        assert t_name.startswith("h2b-save-jvm")
        assert in_worker is True
        assert write_held is True

        # 2. Long debounce timer on pid2 is flushed/cancelled synchronously when workspace.close(pid2)
        #    (or delete_program) runs, leaving ZERO dangling timers!
        save_events.clear()
        monkeypatch.setattr(writes_mod, "_DEFERRED_SAVE_DEBOUNCE_SECONDS", 10.0)
        out2 = runner.run_sync(
            "function_create",
            {"program_id": pid2, "address": "0x1020", "name": "fn_deferred_2", "defer_save": True},
        )
        assert out2["save_deferred"] is True
        assert any(k[1] == pid2 for k in writes_mod._DEFERRED_SAVE_TIMERS)

        executor.run_sync(lambda: workspace.close(pid2))
        assert not any(k[1] == pid2 for k in writes_mod._DEFERRED_SAVE_TIMERS)
        assert len(save_events) == 1
        assert save_events[0][1] is True
    finally:
        executor.close(finalizer=workspace.close_all)


def test_h2c_symexec_without_mirror_routes_jvm_read_through_program_locks_and_executor(
    tmp_path: Path,
) -> None:
    write_held_evt = threading.Event()
    release_write_evt = threading.Event()
    executor_holder: list[GhidraToolExecutor] = []
    jvm_reads: list[tuple[str, str, bool]] = []

    def _on_jvm_access(method: str) -> None:
        ex = executor_holder[0]
        in_worker = ex.in_worker_thread()
        t_name = threading.current_thread().name
        if " poisoned-default-pool" in t_name or t_name.startswith("poisoned-default"):
            raise AssertionError(f"JVM method {method} ran on Python default threadpool ({t_name})!")
        if not in_worker:
            raise AssertionError(f"JVM method {method} ran outside GhidraToolExecutor ({t_name})!")
        jvm_reads.append((method, t_name, in_worker))

    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra(on_access=_on_jvm_access))
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    sample = inputs / "sym.elf"
    sample.write_bytes(b"\x7fELF" + b"S" * 128)

    locks = ProgramLocks(default_sync_timeout=5.0)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects",
        input_root=inputs,
        program_idle_seconds=0,
        program_locks=locks,
    )

    class _FakeSymPlugin:
        enabled = True

        async def run_job(self, action: str, payload: dict[str, Any], *, timeout_seconds: float | None = None) -> dict[str, Any]:
            del timeout_seconds
            # Verify program read lock was ALREADY released before sidecar Z3 job runs!
            assert not locks.is_held(current_pid[0])
            return {"ok": True, "action": action, "received_code_hex": payload.get("code_hex"), "arch": payload.get("arch")}

    fake_plugin = _FakeSymPlugin()
    reg = ToolRegistry(enabled_groups=("symexec",), max_default_tools=None)
    register_symexec_plugin_tools(reg, plugin=fake_plugin, workspace=workspace)  # type: ignore[arg-type]

    def _hold_write(program_id: str) -> str:
        del program_id
        write_held_evt.set()
        release_write_evt.wait(timeout=3.0)
        return "writer_done"

    reg.register(ToolDefinition("hold_write", _TEST_DESC, _hold_write, scope="program"))

    executor = GhidraToolExecutor(max_workers=1, name="h2c-sym-jvm")
    executor_holder.append(executor)
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        workspace=workspace,
    )
    current_pid: list[str] = [""]

    async def _exercise() -> None:
        loop = asyncio.get_running_loop()
        default_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="poisoned-default")
        loop.set_default_executor(default_pool)
        try:
            pid = await executor.run(lambda: workspace.open(sample, analyze=False))
            current_pid[0] = pid
            # Remove mirror so sym_analyze MUST read bytes & arch from JVM!
            await executor.run(lambda: workspace.invalidate_memory_mirror(pid))
            assert workspace.has_existing_memory_mirror(pid) is False
            jvm_reads.clear()

            # Hold write lock on pid while single GhidraToolExecutor worker is occupied by writer
            w_task = asyncio.create_task(runner.run_async("hold_write", {"program_id": pid}))
            await asyncio.to_thread(write_held_evt.wait, 2.0)

            sym_task = asyncio.create_task(
                runner.run_async(
                    "sym_analyze",
                    {"action": "prove_opaque", "program_id": pid[:8], "address": "0x1000", "length": 8},
                )
            )
            await asyncio.sleep(0.05)
            assert not sym_task.done()
            assert jvm_reads == []

            release_write_evt.set()
            _, sym_res = await asyncio.wait_for(asyncio.gather(w_task, sym_task), timeout=3.0)
            assert sym_res["ok"] is True
            assert sym_res["received_code_hex"] == "1f2003d51f2003d5"
            assert sym_res["arch"] == "arm64"
            assert jvm_reads and all(in_w is True for _, _, in_w in jvm_reads)
        finally:
            default_pool.shutdown(wait=True)

    try:
        asyncio.run(_exercise())

        # Also test synchronous sandbox sym.* API (runs on SymExec OwnerEventLoop thread)
        jvm_reads.clear()
        sym_api = build_sym_sandbox_api(fake_plugin, workspace)  # type: ignore[arg-type]
        sb_res = sym_api["prove_opaque"](current_pid[0], "0x1000", length=4)
        assert sb_res["ok"] is True
        assert sb_res["received_code_hex"] == "1f2003d5"
        assert jvm_reads and all(in_w is True for _, _, in_w in jvm_reads)
    finally:
        release_write_evt.set()
        controls.shutdown()
        executor.close(finalizer=workspace.close_all)


# ---------------------------------------------------------------------------
# 4. H3: 3ecd8bd legacy SQLite OLD_C rejection, epoch verification, failed invalidation quarantine
# ---------------------------------------------------------------------------


def _write_3ecd8bd_legacy_decompile_db(db_path: Path, *, entry_point: str = "0x1000", c_text: str = "OLD_C") -> None:
    """Create a .mcp_decomp.sqlite3 using the exact 3ecd8bd table schema (no meta table, no epoch column)."""
    legacy_schema = """
    CREATE TABLE IF NOT EXISTS entries (
        entry_point TEXT NOT NULL,
        max_instructions INT NOT NULL,
        objc_resolved INT NOT NULL,
        generation INT NOT NULL,
        payload BLOB NOT NULL,
        codec TEXT NOT NULL,
        updated_at REAL NOT NULL,
        PRIMARY KEY (entry_point, max_instructions, objc_resolved)
    )
    """
    payload = zlib.compress(c_text.encode("utf-8"), level=6)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(legacy_schema)
        conn.execute(
            "INSERT OR REPLACE INTO entries VALUES (?, ?, ?, ?, ?, ?, ?)",
            (entry_point, -1, 0, 0, sqlite3.Binary(payload), "zlib", time.time()),
        )
        conn.commit()


def test_h3_legacy_3ecd8bd_sqlite_old_c_rejected_on_upgrade_and_failed_invalidation_quarantined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Direct 3ecd8bd legacy SQLite DB at generation=0 MUST miss and purge OLD_C on first read!
    legacy_db = tmp_path / "legacy_3ecd8bd.mcp_decomp.sqlite3"
    _write_3ecd8bd_legacy_decompile_db(legacy_db, entry_point="0x1000", c_text="int fn(void) { return OLD_C; }")
    with sqlite3.connect(str(legacy_db)) as raw_conn:
        assert decompile_cache._read_meta_state(raw_conn) == (None, 0, 0)

    decompile_cache.close_thread_connections()
    assert (
        decompile_cache.get_cached_decompile(
            legacy_db,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )

    # 2. Even if put_cached_decompile is called FIRST on a 3ecd8bd DB for a DIFFERENT function (0x2000)
    #    at generation=0, the legacy 0x1000 OLD_C row MUST be wiped rather than blessed!
    legacy_db2 = tmp_path / "legacy_write_first.mcp_decomp.sqlite3"
    _write_3ecd8bd_legacy_decompile_db(legacy_db2, entry_point="0x1000", c_text="int fn(void) { return OLD_C; }")
    decompile_cache.close_thread_connections()
    decompile_cache.put_cached_decompile(
        legacy_db2,
        entry_point="0x2000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int fn2(void) { return NEW_2000; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            legacy_db2,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )
    assert (
        decompile_cache.get_cached_decompile(
            legacy_db2,
            entry_point="0x2000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        == "int fn2(void) { return NEW_2000; }"
    )

    # 3. Row-level epoch verification: a row from an older epoch (epoch=1 when meta.epoch=2) MUST miss!
    decompile_cache.close_thread_connections()
    with sqlite3.connect(str(legacy_db2)) as raw_conn:
        raw_conn.execute("UPDATE meta SET int_value = 2 WHERE key = 'epoch'")
        raw_conn.commit()
    assert (
        decompile_cache.get_cached_decompile(
            legacy_db2,
            entry_point="0x2000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )

    # 4. End-to-end ProgramWorkspace + decompile_function upgrade from 3ecd8bd AND failed invalidation quarantine!
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects_h3"
    inputs = tmp_path / "inputs_h3"
    inputs.mkdir()
    sample = inputs / "upgrade.elf"
    sample.write_bytes(b"\x7fELF" + b"H" * 128)

    decomp_ver = {"c": "int entry_fn(void) { return FRESH_UPGRADED_C; }"}

    @contextmanager
    def _fake_decompiled(_program: Any, _fn: Any, _timeout: int, **_kw: Any):
        yield SimpleNamespace(getDecompiledFunction=lambda: SimpleNamespace(getC=lambda: decomp_ver["c"]))

    monkeypatch.setattr(analysis_mod, "decompiled", _fake_decompiled)
    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(sample, analyze=False)
        search_index._PROGRAM_GENERATIONS.pop(pid, None)
        decomp_path = workspace.decompile_cache_path(pid)
        assert decomp_path is not None

        # Plant a 3ecd8bd generation=0 OLD_C SQLite database on disk for this program
        _write_3ecd8bd_legacy_decompile_db(decomp_path, entry_point="0x1000", c_text="int entry_fn(void) { return OLD_C; }")
        decompile_cache.close_thread_connections()

        reg = ToolRegistry(max_default_tools=None)
        register_analysis_tools(reg, workspace)
        decompile_fn = reg.get("decompile_function").handler  # type: ignore[union-attr]

        first = decompile_fn(pid, "0x1000", resolve_objc=False)
        assert "OLD_C" not in first["c"]
        assert "FRESH_UPGRADED_C" in first["c"]

        # Now simulate invalidate_decompile_cache failing (returning False) during workspace.invalidate_decompile_cache!
        decomp_ver["c"] = "int entry_fn(void) { return AFTER_FAILED_INVALIDATE_C; }"
        real_invalidate = decompile_cache.invalidate_decompile_cache
        monkeypatch.setattr(decompile_cache, "invalidate_decompile_cache", lambda _p: False)
        workspace.invalidate_decompile_cache(pid)
        monkeypatch.setattr(decompile_cache, "invalidate_decompile_cache", real_invalidate)

        # Failed invalidation MUST have quarantined/unlinked the DB and marked it untrusted!
        assert not decomp_path.exists()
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
        second = decompile_fn(pid, "0x1000", resolve_objc=False)
        assert "AFTER_FAILED_INVALIDATE_C" in second["c"]

        # Also verify internal SQLite failure inside decompile_cache.invalidate_decompile_cache marks
        # path untrusted in-memory even if unlink is NOT called directly!
        def _broken_conn(*_a: Any, **_kw: Any) -> sqlite3.Connection:
            raise sqlite3.OperationalError("simulated locked database during invalidation")

        decompile_cache.close_thread_connections()
        monkeypatch.setattr(decompile_cache, "_get_connection", _broken_conn)
        assert decompile_cache.invalidate_decompile_cache(decomp_path) is False
        monkeypatch.undo()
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
        workspace.close_all()


# ---------------------------------------------------------------------------
# 5. H4: delete_program partial failure + strict versioned PatchJournal validation
# ---------------------------------------------------------------------------


def test_h4_delete_program_partial_failures_preserve_recoverable_state_and_prevent_stale_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_dir = _make_fake_install_dir(tmp_path)
    runtime = GhidraRuntime(install_dir, pyghidra_module=_make_fake_pyghidra())
    projects = tmp_path / "projects_h4"
    inputs = tmp_path / "inputs_h4"
    inputs.mkdir()
    binary = inputs / "target_h4.so"
    binary.write_bytes(b"\x7fELF" + b"J" * 128)

    workspace = ProgramWorkspace(runtime, project_location=projects, input_root=inputs, program_idle_seconds=0)
    try:
        pid = workspace.open(binary, analyze=False)
        proj_name = workspace._programs[pid].project_key[1]
        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]

        applied = apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "deadbeef"}])
        assert applied["ok"] is True
        op_id = applied["op_id"]
        journal_path = projects / "patch_journals" / f"{pid}.json"
        assert journal_path.is_file()

        # Case A: Project .rep deletion fails with OSError -> MUST NOT delete patch_journals/<pid>.json
        # and MUST return deleted=False, ok=False, partial_failure=True (free of host paths)!
        real_rmtree = shutil.rmtree

        def _fail_rep_rmtree(target: Any, *a: Any, **kw: Any) -> None:
            if Path(target).name == f"{proj_name}.rep":
                raise PermissionError("simulated permission error removing .rep")
            real_rmtree(target, *a, **kw)

        monkeypatch.setattr(shutil, "rmtree", _fail_rep_rmtree)
        partial_proj = workspace.delete_program(pid, force=True)
        monkeypatch.setattr(shutil, "rmtree", real_rmtree)

        assert partial_proj["deleted"] is False
        assert partial_proj["ok"] is False
        assert partial_proj["partial_failure"] is True
        assert f"{proj_name}.rep" in partial_proj["failed_paths"]
        assert _ABSOLUTE_PATH_FRAGMENT.search(json.dumps(partial_proj, ensure_ascii=False)) is None
        # Rollback history in patch_journals/<pid>.json AND .mcp_session.json MUST still exist!
        assert journal_path.is_file()
        assert (projects / f"{proj_name}.mcp_session.json").is_file()
        stored_op = PatchJournal(projects / "patch_journals").get_operation(pid, op_id)
        assert stored_op is not None
        assert base64.b64decode(stored_op["memory_patches"][0]["original_b64"]) == b"\xaa\xbb\xcc\xdd"

        # Restore .gpr so we can now test Case B cleanly
        (projects / f"{proj_name}.gpr").write_text("gpr", encoding="utf-8")

        # Case B: Project files delete cleanly, but patch_journals/<pid>.json unlink fails!
        real_unlink = Path.unlink

        def _fail_journal_unlink(self: Path, *a: Any, **kw: Any) -> None:
            if self == journal_path:
                raise PermissionError("simulated permission error removing patch journal")
            real_unlink(self, *a, **kw)

        monkeypatch.setattr(Path, "unlink", _fail_journal_unlink)
        partial_journal = workspace.delete_program(pid, force=False)
        monkeypatch.setattr(Path, "unlink", real_unlink)

        assert partial_journal["deleted"] is False
        assert partial_journal["ok"] is False
        assert partial_journal["partial_failure"] is True
        assert f"patch_journals/{pid}.json" in partial_journal["failed_paths"]
        assert not (projects / f"{proj_name}.gpr").exists()
        assert not (projects / f"{proj_name}.rep").exists()
        assert journal_path.is_file()

        # Re-open the exact same binary (fresh unpatched ProgramDB with same content-derived pid!)
        # apply_unpack MUST NOT falsely return noop_already_applied while ProgramDB still holds 0xaabbccdd!
        pid_reopened = workspace.open(binary, analyze=False)
        assert pid_reopened == pid
        assert workspace.get(pid_reopened).getBytes(_FakeAddr(0x2000), 4) == b"\xaa\xbb\xcc\xdd"
        reapplied = apply_unpack(program_id=pid_reopened, dirty_regions=[{"vaddr": "0x2000", "data_hex": "deadbeef"}])
        assert reapplied["ok"] is True
        assert reapplied.get("status") != "noop_already_applied"
        assert reapplied["patched_bytes"] == 4
        assert workspace.get(pid_reopened).getBytes(_FakeAddr(0x2000), 4) == bytes.fromhex("deadbeef")
    finally:
        workspace.close_all()


@pytest.mark.parametrize(
    "malformed_payload",
    [
        {"version": 1},
        {"version": 1, "program_id": "prog_strict"},
        {"version": 2, "program_id": "prog_strict", "operations": {}},
        {"version": True, "program_id": "prog_strict", "operations": {}},
        {"version": 1, "program_id": "other_program_id", "operations": {}},
        {"version": 1, "program_id": "prog_strict", "operations": "not-a-container"},
        {"version": 1, "program_id": "prog_strict", "operations": None},
        {"version": 1, "program_id": "prog_strict", "operations": [{"op_id": "op1"}]},
        {"version": 1, "program_id": "prog_strict", "operations": {"op1": {"op_id": "mismatch", "action": "a", "plan_hash": "h"}}},
        {"version": 1, "program_id": "prog_strict", "operations": {}, "unexpected": 1},
        {"stray_non_op_key": 123},
        {"op1": {"not_an_op": True}},
    ],
)
def test_h4_malformed_versioned_or_unversioned_journal_raises_patch_journal_error_and_quarantines(
    tmp_path: Path, malformed_payload: dict[str, Any]
) -> None:
    assert not issubclass(PatchJournalError, WorkspaceError)
    jdir = tmp_path / "journals"
    jdir.mkdir()
    pid = "prog_strict"
    jfile = jdir / f"{pid}.json"
    serialized = json.dumps(malformed_payload)
    jfile.write_text(serialized, encoding="utf-8")

    journal = PatchJournal(jdir)
    with pytest.raises(PatchJournalError):
        journal.list_operations(pid)
    with pytest.raises(PatchJournalError):
        journal.record_operation(
            pid,
            action="apply_unpack",
            plan_hash="h1",
            generation_before=0,
            generation_after=1,
        )
    # Corrupt file MUST NOT be overwritten with {} and MUST have a .corrupt.* quarantine backup!
    assert jfile.read_text(encoding="utf-8") == serialized
    corrupt_backups = list(jdir.glob(f"{pid}.json.corrupt.*"))
    assert len(corrupt_backups) == 1
    assert corrupt_backups[0].read_text(encoding="utf-8") == serialized


def test_h4_versioned_journal_accepts_valid_operations_list_and_dict(tmp_path: Path) -> None:
    jdir = tmp_path / "journals_valid"
    jdir.mkdir()
    pid = "prog_list_ok"
    (jdir / f"{pid}.json").write_text(
        json.dumps(
            {
                "version": 1,
                "program_id": pid,
                "operations": [
                    {
                        "op_id": "op_list_1",
                        "action": "apply_unpack",
                        "plan_hash": "hash_abc",
                        "status": "applied",
                        "reverted": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    journal = PatchJournal(jdir)
    hit = journal.find_applied_by_plan_hash(pid, "hash_abc")
    assert hit is not None and hit["op_id"] == "op_list_1"


# ---------------------------------------------------------------------------
# 6. Mediums: GlobalDecompilerPool dual-reaper prevention & end_address resume
# ---------------------------------------------------------------------------


def test_medium_global_decompiler_pool_stop_and_immediate_restart_never_spawns_dual_reapers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = GlobalDecompilerPool(max_total=2, idle_seconds=60.0)
    in_reap = threading.Event()
    release_reap = threading.Event()
    concurrent_reapers = 0
    max_concurrent_reapers = 0
    active_lock = threading.Lock()
    real_reap = pool.reap_expired

    def _blocking_reap(*a: Any, **kw: Any) -> int:
        nonlocal concurrent_reapers, max_concurrent_reapers
        with active_lock:
            concurrent_reapers += 1
            max_concurrent_reapers = max(max_concurrent_reapers, concurrent_reapers)
        in_reap.set()
        release_reap.wait(timeout=2.0)
        try:
            return real_reap(*a, **kw)
        finally:
            with active_lock:
                concurrent_reapers -= 1

    monkeypatch.setattr(pool, "reap_expired", _blocking_reap)
    try:
        pool.start_reaper(interval_seconds=0.01)
        reaper_1 = pool._reaper
        assert reaper_1 is not None
        assert in_reap.wait(timeout=1.0)

        # Call stop_reaper with tiny timeout while reaper_1 is mid-reap_expired(), then IMMEDIATELY
        # call start_reaper()! Previously start_reaper() cleared the shared _stop_event and cleared
        # _reaper before join(), causing reaper_1 to stay alive forever alongside reaper_2!
        t_stop_start = threading.Thread(
            target=lambda: (pool.stop_reaper(timeout=0.01), pool.start_reaper(interval_seconds=0.01))
        )
        t_stop_start.start()
        time.sleep(0.03)
        release_reap.set()
        t_stop_start.join(timeout=2.0)

        reaper_1.join(timeout=1.0)
        assert not reaper_1.is_alive(), "First reaper thread leaked alive after stop_reaper + start_reaper!"
        assert max_concurrent_reapers == 1

        # Rapid stop/start stress
        for _ in range(15):
            pool.stop_reaper(timeout=1.0)
            pool.start_reaper(interval_seconds=0.01)
        time.sleep(0.03)
        assert max_concurrent_reapers == 1
    finally:
        release_reap.set()
        pool.stop_reaper(timeout=2.0)
        assert pool._reaper is None


@pytest.mark.parametrize("mode", ["mirror", "cached_blocks", "chunked_fallback"])
@pytest.mark.parametrize("pattern", ["de ad be ef", "de ?? be ef"])
def test_medium_operations_end_address_bounded_resume_never_skips_block_start_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, pattern: str
) -> None:
    # Block 0 has 5 bytes [0x1000..0x1004]; Block 1 starts at 0x2000 with match DE AD BE EF!
    # With scan_limit=6, page 1 scans 5 bytes of Block 0 and 1 byte of Block 1 (rem=1 < pat_len=4).
    # Page 1 MUST return next_address == 0x2000 (NOT 0x2001!), so Page 2 finds 0x2000!
    blk0_bytes = b"\x00" * 5
    blk1_bytes = b"\xde\xad\xbe\xef" + (b"\x00" * 8)

    prog = _FakeProgram(
        "bounded_resume.bin",
        blocks=[
            _FakeBlock(".b0", 0x1000, blk0_bytes, execute=True),
            _FakeBlock(".b1", 0x2000, blk1_bytes, execute=False),
        ],
    )
    api = _FakeFlatAPI(prog)

    mirror: MemoryMirror | None = None
    if mode == "mirror":
        bin_path = tmp_path / f"bounded_{pattern[:2]}.mcp_mem.bin"
        bin_path.write_bytes(blk0_bytes + blk1_bytes)
        meta_path = memory_cache._meta_path_for(bin_path)
        meta_path.write_text("{}", encoding="utf-8")
        mirror = MemoryMirror(
            bin_path,
            meta_path,
            (
                MappedBlockMeta("0x1000", len(blk0_bytes), 0),
                MappedBlockMeta("0x2000", len(blk1_bytes), len(blk0_bytes)),
            ),
            len(blk0_bytes) + len(blk1_bytes),
        )

    class _SearchWS:
        def get(self, _pid: str) -> _FakeFlatAPI:
            return api

        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror | None:
            return mirror if mode == "mirror" else None

        def has_existing_memory_mirror(self, _pid: str) -> bool:
            return mode == "mirror"

        if mode == "cached_blocks":
            def cached_artifact(self, _pid: str, _key: str, loader: Any) -> Any:
                return loader()

    monkeypatch.setattr(operations_mod, "_MEMORY_SEARCH_SCAN_LIMIT", 6)
    monkeypatch.setattr(operations_mod, "_effective_mirror_scan_limit", lambda: 6)
    if mode == "chunked_fallback":
        monkeypatch.setattr(operations_mod, "_MEMORY_SEARCH_CHUNK_SIZE", 4)

    try:
        reg = ToolRegistry(max_default_tools=None)
        register_operation_tools(reg, _SearchWS(), SimpleNamespace(), lambda _j: None)  # type: ignore[arg-type]
        mem_search = reg.get("memory_search").handler  # type: ignore[union-attr]

        page1 = mem_search("p1", hex_pattern=pattern, start_address="0x1000", end_address="0x200b")
        assert page1["matches"] == []
        assert page1["truncated"] is True
        assert page1["truncated_reason"] == "scan_limit"
        assert int(str(page1["next_address"]), 16) == 0x2000

        # Increase budget for page 2 (or even with scan_limit=6 starting at 0x2000, 6 >= 4!)
        page2 = mem_search(
            "p1",
            hex_pattern=pattern,
            start_address=str(page1["next_address"]),
            end_address="0x200b",
        )
        assert [int(str(m), 16) for m in page2["matches"]] == [0x2000]
    finally:
        if mirror is not None:
            mirror.close()
