"""Round-3 behavioral reproduction and regression tests for gpt-6.3-astra findings:
- B2: scripts/projects_volume.sh refuses restore when any pre-existing .restore_old_* / .restore_old.*
  recovery directory exists, uses mktemp -d random temp dirs instead of $$, handles filenames containing
  literal newlines in both Phase-1 and Phase-2 rollbacks without splitting, and records manifests/markers
  BEFORE mv so ENOSPC never bypasses rollback under set -eu.
- N2: tools/writes.py:apply_unpack computes merged final expected bytes (and final native names) for
  overlapping patch plans so repeat submission returns noop_already_applied, and NEVER marks an existing
  applied operation as reverted when live-byte verification mismatches or throws before a transaction.
- H2:
  * tools/symexec_plugin_tools.py releases ProgramLocks read lock via the underlying Future's
    add_done_callback (never in an outer try/finally that fires immediately on asyncio task cancellation
    while _jvm_fetch is still running on GhidraToolExecutor).
  * tools/writes.py deferred-save Timer queued on ProgramLocks when GhidraToolExecutor enters closing
    NEVER falls back to calling workspace.save on the Timer thread; shutdown's finalizer flushes it on
    the JVM worker thread.
- H3: decompile_cache.py + runtime.py persist <db_path>.untrusted on disk when SQLite invalidation AND
  file unlink/rename both fail, rejecting stale v2 cache rows across server restart (module reload), and
  raise WorkspaceError to block ProgramDB save if even persisting the untrusted marker fails.
- H4:
  * patch_journal.py + revert_patch require versioned program_id, valid status, valid addresses/sizes,
    and decoded original_b64 length == size (quarantining .corrupt.* and raising PatchJournalError;
    never partially reverting 1 byte for a size=4 record).
  * tools/writes.py:apply_deobfuscation verifies live ProgramDB refs/comments before returning
    noop_already_applied.
  * runtime.py:delete_program deletes sidecars and .rep BEFORE .gpr and .mcp_session.json so failed .rep
    deletion leaves .gpr + manifest intact and directly restorable.
- M3: tools/operations.py streams memory_cache.iter_byte_pattern_matches for end_address-bounded and
  aligned nibble scans so 2 MiB of zeros with 100 hits allocates/translates ~1 MiB once instead of ~100 MiB.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
import importlib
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
import tracemalloc
from types import SimpleNamespace
from typing import Any

import pytest

from ghidra_mcp import decompile_cache, memory_cache
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.patch_journal import PatchJournal, PatchJournalError, get_patch_journal
from ghidra_mcp.registry import ToolDefinition, ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace, WorkspaceError
from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor, InternalToolRunner
from ghidra_mcp.tools import writes as writes_mod
from ghidra_mcp.tools.operations import register_operation_tools
from ghidra_mcp.tools.symexec_plugin_tools import (
    _read_program_bytes_and_arch_async,
    register_symexec_plugin_tools,
)
from ghidra_mcp.tools.writes import register_write_tools

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ABSOLUTE_PATH_FRAGMENT = re.compile(
    r"(?<![A-Za-z0-9_.])/(?=[^\s/])|(?<![A-Za-z0-9])[A-Za-z]:[\\/]|\\\\"
)
_TEST_DESC = (
    "Round-3 审计复现辅助工具。\n\n"
    "输入输出与副作用：仅用于测试并发锁与执行器关闭边界。\n\n"
    "何时使用：自动化回归测试。\n"
)


# ---------------------------------------------------------------------------
# Lightweight in-memory Ghidra doubles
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


class _FakeRef:
    def __init__(self, from_addr: _FakeAddr, to_addr: _FakeAddr, ref_type: Any) -> None:
        self._from = from_addr
        self._to = to_addr
        self._type = ref_type

    def getFromAddress(self) -> _FakeAddr:
        return self._from

    def getToAddress(self) -> _FakeAddr:
        return self._to

    def getReferenceType(self) -> Any:
        return self._type


class _FakeRefMgr:
    def __init__(self) -> None:
        self.refs: list[_FakeRef] = []

    def getReferencesFrom(self, addr: _FakeAddr) -> list[_FakeRef]:
        return [r for r in self.refs if r._from == addr]

    def addMemoryReference(
        self, from_addr: _FakeAddr, to_addr: _FakeAddr, ref_type: Any, _source: Any, _op_idx: int
    ) -> _FakeRef:
        ref = _FakeRef(from_addr, to_addr, ref_type)
        self.refs.append(ref)
        return ref

    def delete(self, ref: _FakeRef) -> None:
        self.refs.remove(ref)


class _FakeListing:
    def __init__(self) -> None:
        self.comments: dict[tuple[int, str], str | None] = {}

    def clearCodeUnits(self, _start: Any, _end: Any, _clear_ctx: bool) -> None:
        return None

    def getCodeUnitContaining(self, _addr: Any) -> None:
        return None

    def getDefinedDataContaining(self, _addr: Any) -> None:
        return None

    def getInstructionContaining(self, _addr: Any) -> None:
        return None

    def setComment(self, addr: _FakeAddr, ctype: Any, text: str | None) -> None:
        self.comments[(addr.getOffset(), str(ctype))] = text

    def getComment(self, ctype: Any, addr: _FakeAddr) -> str | None:
        if isinstance(ctype, _FakeAddr):
            ctype, addr = addr, ctype
        return self.comments.get((addr.getOffset(), str(ctype)))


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
        self._ref_mgr = _FakeRefMgr()
        self._snapshots: dict[int, tuple[str, list[bytes]]] = {}
        self._undo_stack: list[tuple[str, list[bytes]]] = []
        self._next_tx = 1
        self._changed = False
        fn_name_box = {"name": "entry_fn"}
        self.functions: dict[int, Any] = {
            0x1000: SimpleNamespace(
                getName=lambda: fn_name_box["name"],
                setName=lambda n, _s=None: fn_name_box.__setitem__("name", n),
                getEntryPoint=lambda: _FakeAddr(0x1000),
                getSignature=lambda: f"int {fn_name_box['name']}(void)",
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

    def getReferenceManager(self) -> _FakeRefMgr:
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

    def getOptions(self, _group: str) -> Any:
        return SimpleNamespace(contains=lambda _k: False, getValueAsString=lambda _k: "")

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
            if entry is not None:
                self._undo_stack.append(entry)
        elif entry is not None:
            for blk, raw in zip(self._memory.getBlocks(), entry[1], strict=True):
                blk.buf[:] = raw

    def canUndo(self) -> bool:
        return bool(self._undo_stack)

    def getUndoName(self) -> str:
        return self._undo_stack[-1][0] if self._undo_stack else ""

    def undo(self) -> None:
        if self._undo_stack:
            _, snap = self._undo_stack.pop()
            for blk, raw in zip(self._memory.getBlocks(), snap, strict=True):
                blk.buf[:] = raw


class _FakeFlatAPI:
    def __init__(self, program: _FakeProgram, *, on_get_bytes: Any | None = None) -> None:
        self._program = program
        self._on_get_bytes = on_get_bytes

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
        if callable(self._on_get_bytes):
            self._on_get_bytes(addr, length)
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


def _make_fake_pyghidra(*, on_get_bytes: Any | None = None) -> tuple[Any, dict[tuple[str, str], _FakeProgram]]:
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
        yield _FakeFlatAPI(prog, on_get_bytes=on_get_bytes)

    @contextmanager
    def _existing_project_context_factory(*, project_location: Path, project_name: str):
        if not (project_location / f"{project_name}.gpr").is_file():
            raise FileNotFoundError(project_name)
        key = (str(project_location), project_name)
        prog = programs_by_key.setdefault(key, _FakeProgram(project_name))
        yield _FakeFlatAPI(prog, on_get_bytes=on_get_bytes)

    mod = SimpleNamespace(
        start=lambda **_kw: object(),
        task_monitor=lambda *_a, **_kw: SimpleNamespace(cancel=lambda: None, isCancelled=lambda: False),
        analyze=lambda *_a, **_kw: "",
        _program_context_factory=_program_context_factory,
        _existing_project_context_factory=_existing_project_context_factory,
    )
    return mod, programs_by_key


# ---------------------------------------------------------------------------
# 1. B2: scripts/projects_volume.sh pre-existing backup refusal, mktemp, newline names & ENOSPC
# ---------------------------------------------------------------------------


def _build_volume_harness(
    tmp_path: Path,
    *,
    extra_bin_dir: Path | None = None,
    inner_preamble: str = "",
) -> tuple[Path, Path, dict[str, str]]:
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
        f"preamble = {inner_preamble!r}\n"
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
        "            script = (preamble + '\\n' if preamble else '') + script.replace('/backup/', mounts['/backup'] + '/')\n"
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


@pytest.mark.parametrize("legacy_backup_name", [".restore_old_1", ".restore_old.prevA1"])
def test_b2_refuses_restore_immediately_when_preexisting_recovery_dir_exists(
    tmp_path: Path, legacy_backup_name: str
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    script_text = script_path.read_text(encoding="utf-8")
    assert "mktemp -d" in script_text
    assert "_$$" not in script_text

    vol_dir, state_file, env = _build_volume_harness(tmp_path)
    preserved = vol_dir / legacy_backup_name
    preserved.mkdir()
    (preserved / "IRREPLACEABLE.gpr").write_text("sole-surviving-backup", encoding="utf-8")
    (vol_dir / "CURRENT.gpr").write_text("partial-live-state", encoding="utf-8")

    # Even if the new archive is completely corrupt, the prior recovery backup MUST NOT be touched!
    bad_arc = tmp_path / "corrupt.tar.gz"
    bad_arc.write_bytes(b"not-a-valid-gzip-archive")

    res = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(bad_arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "restore refused" in res.stderr
    assert (preserved / "IRREPLACEABLE.gpr").read_text(encoding="utf-8") == "sole-surviving-backup"
    assert (vol_dir / "CURRENT.gpr").read_text(encoding="utf-8") == "partial-live-state"
    assert json.loads(state_file.read_text(encoding="utf-8"))["running"] is False


def test_b2_newline_filenames_survive_phase1_and_phase2_rollbacks_without_data_loss(
    tmp_path: Path,
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    real_mv = shutil.which("mv") or "/bin/mv"

    # --- Case 1: Phase 1 moves "A_line1\nA_line2.gpr" into $old, then fails moving Z.gpr ---
    mv_p1_dir = tmp_path / "mv_p1_nl"
    mv_p1_dir.mkdir()
    fake_mv_p1 = mv_p1_dir / "mv"
    fake_mv_p1.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"real_mv = {real_mv!r}\n"
        "src, dst = sys.argv[1], sys.argv[2]\n"
        "if os.path.basename(src) == 'Z.gpr' and '.restore_old_' in dst:\n"
        "    sys.stderr.write('simulated EIO moving Z.gpr\\n')\n"
        "    sys.exit(1)\n"
        "os.execv(real_mv, [real_mv, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_mv_p1.chmod(0o755)

    vol1, _, env1 = _build_volume_harness(tmp_path / "p1_nl", extra_bin_dir=mv_p1_dir)
    nl_orig_name = "A_line1\nA_line2.gpr"
    (vol1 / nl_orig_name).write_text("precious-newline-project", encoding="utf-8")
    (vol1 / "Z.gpr").write_text("precious-Z-project", encoding="utf-8")
    arc1 = _build_archive(tmp_path / "p1_nl", {"NEW1.gpr": b"new1"})

    r1 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc1)],
        env=env1,
        capture_output=True,
        text=True,
    )
    assert r1.returncode != 0
    assert (vol1 / nl_orig_name).read_text(encoding="utf-8") == "precious-newline-project"
    assert (vol1 / "Z.gpr").read_text(encoding="utf-8") == "precious-Z-project"
    assert not (vol1 / "NEW1.gpr").exists()
    assert not list(vol1.glob(".restore_*"))

    # --- Case 2: Phase 2 installs "NEW_line1\nNEW_line2.gpr", then fails installing Z_NEW.gpr ---
    mv_p2_dir = tmp_path / "mv_p2_nl"
    mv_p2_dir.mkdir()
    fake_mv_p2 = mv_p2_dir / "mv"
    fake_mv_p2.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"real_mv = {real_mv!r}\n"
        "src, dst = sys.argv[1], sys.argv[2]\n"
        "if '.restore_staging_' in src and os.path.basename(src) == 'Z_NEW.gpr':\n"
        "    sys.stderr.write('simulated ENOSPC installing Z_NEW.gpr\\n')\n"
        "    sys.exit(1)\n"
        "os.execv(real_mv, [real_mv, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_mv_p2.chmod(0o755)

    vol2, _, env2 = _build_volume_harness(tmp_path / "p2_nl", extra_bin_dir=mv_p2_dir)
    (vol2 / nl_orig_name).write_text("precious-newline-project-2", encoding="utf-8")
    nl_staged_name = "NEW_line1\nNEW_line2.gpr"
    arc2 = _build_archive(
        tmp_path / "p2_nl",
        {nl_staged_name: b"staged-newline", "Z_NEW.gpr": b"staged-z"},
    )

    r2 = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc2)],
        env=env2,
        capture_output=True,
        text=True,
    )
    assert r2.returncode != 0
    assert (vol2 / nl_orig_name).read_text(encoding="utf-8") == "precious-newline-project-2"
    assert not (vol2 / nl_staged_name).exists()
    assert not (vol2 / "Z_NEW.gpr").exists()
    assert not list(vol2.glob(".restore_*"))


@pytest.mark.parametrize("fail_phase", ["phase1", "phase2"])
def test_b2_manifest_enospc_triggers_full_rollback_instead_of_set_e_abort(
    tmp_path: Path, fail_phase: str
) -> None:
    script_path = _REPO_ROOT / "scripts" / "projects_volume.sh"
    # Override `printf` inside the container shell to simulate ENOSPC on the 2nd item in target phase!
    if fail_phase == "phase1":
        preamble = (
            "_p1_cnt=0\n"
            "printf() {\n"
            "  if [ \"${cutover_phase:-}\" = 'phase1' ]; then\n"
            "    _p1_cnt=$((_p1_cnt + 1))\n"
            "    if [ \"$_p1_cnt\" -ge 2 ]; then\n"
            "      echo 'printf: No space left on device' >&2\n"
            "      return 1\n"
            "    fi\n"
            "  fi\n"
            "  command printf \"$@\"\n"
            "}"
        )
    else:
        preamble = (
            "_p2_cnt=0\n"
            "printf() {\n"
            "  if [ \"${cutover_phase:-}\" = 'phase2' ]; then\n"
            "    _p2_cnt=$((_p2_cnt + 1))\n"
            "    if [ \"$_p2_cnt\" -ge 2 ]; then\n"
            "      echo 'printf: No space left on device' >&2\n"
            "      return 1\n"
            "    fi\n"
            "  fi\n"
            "  command printf \"$@\"\n"
            "}"
        )

    vol_dir, _, env = _build_volume_harness(tmp_path, inner_preamble=preamble)
    (vol_dir / "A.gpr").write_text("orig-A", encoding="utf-8")
    (vol_dir / "B.gpr").write_text("orig-B", encoding="utf-8")
    arc = _build_archive(tmp_path, {"NEW1.gpr": b"new-1", "NEW2.gpr": b"new-2"})

    res = subprocess.run(
        ["/bin/sh", str(script_path), "restore", "ghidra-c", str(arc)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "manifest write failed" in res.stderr
    assert (vol_dir / "A.gpr").read_text(encoding="utf-8") == "orig-A"
    assert (vol_dir / "B.gpr").read_text(encoding="utf-8") == "orig-B"
    assert not (vol_dir / "NEW1.gpr").exists()
    assert not (vol_dir / "NEW2.gpr").exists()
    assert not list(vol_dir.glob(".restore_*"))


# ---------------------------------------------------------------------------
# 2. N2: tools/writes.py overlapping patch plans & rollback history preservation
# ---------------------------------------------------------------------------


def test_n2_overlapping_patches_preserve_idempotency_and_full_rollback_history(
    tmp_path: Path,
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_n2",
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "overlap.elf"
    binary.write_bytes(b"\x7fELF" + b"N" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        api = workspace.get(pid)
        # Seed exact Astra counterexample: initial bytes at 0x2000 = aabb
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("aabb"))
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("aabb")

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]

        overlapping_plan = [
            {"vaddr": "0x2000", "data_hex": "dead"},
            {"vaddr": "0x2001", "data_hex": "ef"},
        ]
        overlapping_natives = [
            {"class": "com/demo/A", "method": "firstName", "signature": "()V", "fn_addr": "0x1000"},
            {"class": "com/demo/A", "method": "finalName", "signature": "()V", "fn_addr": "0x1000"},
        ]

        # 1. Initial apply writes deef at 0x2000 and sets function name to com_demo_A_finalName
        first = apply_unpack(
            program_id=pid,
            dirty_regions=overlapping_plan,
            registered_natives=overlapping_natives,
        )
        assert first["ok"] is True
        assert first.get("status") != "noop_already_applied"
        op1_id = first["op_id"]
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("deef")
        assert api.getFunctionAt(_FakeAddr(0x1000)).getName() == "com_demo_A_finalName"

        # 2. Exact repeat submission MUST return noop_already_applied and MUST NOT mark op1 reverted!
        second = apply_unpack(
            program_id=pid,
            dirty_regions=overlapping_plan,
            registered_natives=overlapping_natives,
        )
        assert second["ok"] is True
        assert second["status"] == "noop_already_applied"
        assert second["op_id"] == op1_id

        journal = get_patch_journal(workspace)
        ops = journal.list_operations(pid, include_reverted=True)
        assert len(ops) == 1
        assert ops[0]["op_id"] == op1_id
        assert ops[0]["reverted"] is False
        assert ops[0]["status"] == "applied"

        # 3. Reverting op1 restores the true original bytes aabb and original function name entry_fn!
        rev = revert_patch(program_id=pid, op_id=op1_id)
        assert rev["ok"] is True
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("aabb")
        assert api.getFunctionAt(_FakeAddr(0x1000)).getName() == "entry_fn"
    finally:
        workspace.close_all()


def test_n2_live_read_failure_or_mismatch_never_marks_existing_applied_op_reverted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_n2_hist",
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "hist.elf"
    binary.write_bytes(b"\x7fELF" + b"M" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        api = workspace.get(pid)
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("aabb"))

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]

        plan = [{"vaddr": "0x2000", "data_hex": "dead"}]
        first = apply_unpack(program_id=pid, dirty_regions=plan)
        op1_id = first["op_id"]
        journal = get_patch_journal(workspace)

        # Case A: Transient read exception during pre-check + transaction abort MUST NOT mark op1 reverted!
        monkeypatch.setattr(
            writes_mod,
            "_read_memory_bytes",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("simulated transient JVM read error")),
        )
        with pytest.raises(RuntimeError, match="simulated transient JVM read error"):
            apply_unpack(program_id=pid, dirty_regions=plan)
        monkeypatch.undo()

        op1_after_err = journal.get_operation(pid, op1_id)
        assert op1_after_err is not None
        assert op1_after_err["reverted"] is False
        assert op1_after_err["status"] == "applied"

        # Case B: Manual intermediate edit (dead -> beef), then re-applying dead records op2 WITHOUT
        # marking op1 reverted, so reverting op2 -> beef and reverting op1 -> aabb both succeed!
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("beef"))
        second = apply_unpack(program_id=pid, dirty_regions=plan)
        assert second.get("status") != "noop_already_applied"
        op2_id = second["op_id"]
        assert op2_id != op1_id

        assert journal.get_operation(pid, op1_id)["reverted"] is False  # type: ignore[index]
        assert journal.get_operation(pid, op2_id)["reverted"] is False  # type: ignore[index]

        revert_patch(program_id=pid, op_id=op2_id)
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("beef")
        # Strict live-byte check (r4/TLA+): reverting op1 MUST NOT overwrite manual edit "beef"
        with pytest.raises(PatchJournalError):
            revert_patch(program_id=pid, op_id=op1_id)
        assert api.getBytes(_FakeAddr(0x2000), 2) == bytes.fromhex("beef")
    finally:
        workspace.close_all()


# ---------------------------------------------------------------------------
# 3. H2: symexec cancellation read-lock hold + writes.py closing Timer safety
# ---------------------------------------------------------------------------


def test_h2_symexec_cancel_holds_read_lock_until_underlying_jvm_future_completes(
    tmp_path: Path,
) -> None:
    arm_blocking = False
    in_jvm_read = threading.Event()
    release_jvm_read = threading.Event()
    jvm_read_finished = threading.Event()

    def _blocking_get_bytes(_addr: _FakeAddr, _length: int) -> None:
        if not arm_blocking:
            return
        in_jvm_read.set()
        release_jvm_read.wait(timeout=3.0)
        time.sleep(0.02)
        jvm_read_finished.set()

    fake_pyghidra, _ = _make_fake_pyghidra(on_get_bytes=_blocking_get_bytes)
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    locks = ProgramLocks(default_sync_timeout=None)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_h2_sym",
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    sample = tmp_path / "sym_cancel.elf"
    sample.write_bytes(b"\x7fELF" + b"S" * 64)

    class _FakeSymPlugin:
        enabled = True

        async def analyze(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "action": action, "code_hex": payload.get("code_hex")}

    reg = ToolRegistry(enabled_groups=("symexec",), max_default_tools=None)
    register_symexec_plugin_tools(reg, plugin=_FakeSymPlugin(), workspace=workspace)  # type: ignore[arg-type]

    executor = GhidraToolExecutor(max_workers=2, name="h2-sym-cancel")
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        workspace=workspace,
    )

    async def _exercise() -> None:
        nonlocal arm_blocking
        pid = await executor.run(lambda: workspace.open(sample, analyze=False))
        await executor.run(lambda: workspace.invalidate_memory_mirror(pid))
        assert workspace.has_existing_memory_mirror(pid) is False
        arm_blocking = True

        # 1. Main GhidraToolExecutor path: cancel outer sym_analyze while _jvm_fetch is blocked in getBytes!
        sym_task = asyncio.create_task(
            runner.run_async(
                "sym_analyze",
                {"action": "prove_opaque", "program_id": pid, "address": "0x1000", "length": 8},
            )
        )
        assert await asyncio.to_thread(in_jvm_read.wait, 2.0)

        sym_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await sym_task

        # Even though the outer coroutine is already cancelled, _jvm_fetch is STILL running on the JVM thread!
        assert not jvm_read_finished.is_set()
        writer_entered_early = False

        async def _try_writer() -> bool:
            await locks.acquire_async(pid)
            try:
                return jvm_read_finished.is_set()
            finally:
                locks.release(pid)

        writer_task = asyncio.create_task(_try_writer())
        await asyncio.sleep(0.05)
        if writer_task.done():
            writer_entered_early = True
        assert not writer_entered_early, "Write lock acquired while cancelled symexec JVM read was still running!"

        release_jvm_read.set()
        reader_was_done_when_writer_entered = await asyncio.wait_for(writer_task, timeout=3.0)
        assert reader_was_done_when_writer_entered is True

        # 2. Also verify control-pool fallback (executor=None) holds read lock across outer cancellation!
        in_jvm_read.clear()
        release_jvm_read.clear()
        jvm_read_finished.clear()
        fb_task = asyncio.create_task(
            _read_program_bytes_and_arch_async(
                workspace,
                pid,
                "0x1000",
                4,
                executor=None,
                program_locks=locks,
            )
        )
        assert await asyncio.to_thread(in_jvm_read.wait, 2.0)
        fb_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await fb_task

        fb_writer = asyncio.create_task(_try_writer())
        await asyncio.sleep(0.05)
        assert not fb_writer.done(), "Fallback path released read lock before worker finished!"
        release_jvm_read.set()
        assert await asyncio.wait_for(fb_writer, timeout=3.0) is True

    try:
        asyncio.run(_exercise())
    finally:
        release_jvm_read.set()
        controls.shutdown()
        executor.close(finalizer=workspace.close_all)


def test_h2_deferred_save_timer_queued_on_lock_never_saves_on_timer_thread_during_executor_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    locks = ProgramLocks(default_sync_timeout=None)
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_h2_timer",
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    sample = tmp_path / "timer_close.elf"
    sample.write_bytes(b"\x7fELF" + b"T" * 64)

    executor = GhidraToolExecutor(max_workers=1, name="h2-jvm-worker")
    controls = ControlToolExecutor(max_workers=2, fast_workers=2)
    reg = ToolRegistry(max_default_tools=None)
    worker_holding_lock = threading.Event()
    release_worker_lock = threading.Event()

    def _occupy_worker(program_id: str) -> str:
        del program_id
        worker_holding_lock.set()
        release_worker_lock.wait(timeout=3.0)
        return "done"

    reg.register(ToolDefinition("occupy_worker", _TEST_DESC, _occupy_worker, scope="program"))
    runner = InternalToolRunner(
        reg,
        executor=executor,
        control_executor=controls,
        program_locks=locks,
        workspace=workspace,
    )

    save_calls: list[tuple[str, bool, bool]] = []
    real_ws_save = workspace.save

    def _tracked_save(program_id: str, **kwargs: Any) -> None:
        save_calls.append(
            (
                threading.current_thread().name,
                executor.in_worker_thread(),
                bool(kwargs.get("preserve_search_index", False)),
            )
        )
        real_ws_save(program_id, **kwargs)

    monkeypatch.setattr(workspace, "save", _tracked_save)

    timer_about_to_acquire_lock = threading.Event()
    real_hold = locks.hold

    @contextmanager
    def _instrumented_hold(program_id: str, **kwargs: Any):
        if threading.current_thread().name.startswith("ghidra-mcp-deferred-save"):
            timer_about_to_acquire_lock.set()
        with real_hold(program_id, **kwargs):
            yield

    monkeypatch.setattr(locks, "hold", _instrumented_hold)

    pid = executor.run_sync(lambda: workspace.open(sample, analyze=False))
    # Mark ProgramDB changed and plant a search index file to verify preserve_search_index=False is honored!
    workspace.get(pid).getCurrentProgram()._changed = True
    idx_path = workspace.search_index_path(pid)
    assert idx_path is not None
    idx_path.write_bytes(b"stale-search-index")

    occupier_thread = threading.Thread(target=lambda: runner.run_sync("occupy_worker", {"program_id": pid}))
    occupier_thread.start()
    assert worker_holding_lock.wait(timeout=2.0)

    # Schedule deferred save with preserve_search_index=False; Timer fires and blocks on locks.hold(pid)!
    writes_mod._schedule_deferred_save(workspace, pid, preserve_search_index=False, delay=0.01)
    assert timer_about_to_acquire_lock.wait(timeout=2.0)
    time.sleep(0.03)

    # Begin executor.close(finalizer=workspace.close_all) WHILE Timer is queued on locks.hold(pid)!
    close_done = threading.Event()
    close_errors: list[BaseException] = []

    def _close_executor() -> None:
        try:
            executor.close(finalizer=workspace.close_all)
        except BaseException as exc:  # pragma: no cover
            close_errors.append(exc)
        finally:
            close_done.set()

    closer_thread = threading.Thread(target=_close_executor)
    closer_thread.start()
    for _ in range(100):
        if executor.is_closing:
            break
        time.sleep(0.005)
    assert executor.is_closing is True

    # Release worker lock -> Timer wakes up from locks.hold(pid) while executor.is_closing is True!
    release_worker_lock.set()
    occupier_thread.join(timeout=2.0)
    closer_thread.join(timeout=3.0)
    controls.shutdown()

    assert close_done.is_set()
    assert close_errors == []
    # workspace.save MUST have executed ONLY on the GhidraToolExecutor worker thread, NEVER on the Timer thread!
    assert save_calls, "Deferred save was dropped instead of being flushed by shutdown finalizer!"
    assert all(in_worker is True for _, in_worker, _ in save_calls), f"Off-worker save detected: {save_calls}"
    assert all(not name.startswith("ghidra-mcp-deferred-save") for name, _, _ in save_calls)
    # And preserve_search_index=False MUST have been preserved across handoff, invalidating stale index!
    assert any(preserve_idx is False for _, _, preserve_idx in save_calls)
    assert not idx_path.exists()


# ---------------------------------------------------------------------------
# 4. H3: persistent .untrusted marker across server restart & double-failure save block
# ---------------------------------------------------------------------------


def test_h3_persistent_untrusted_marker_survives_module_reload_and_double_failure_blocks_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "persisted_v2.mcp_decomp.sqlite3"
    marker_path = Path(f"{db_path}.untrusted")

    # 1. Write generation=0 trusted v2 cache entry
    decompile_cache.close_thread_connections()
    decompile_cache.put_cached_decompile(
        db_path,
        entry_point="0x1000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int entry_fn(void) { return STALE_BEFORE_SAVE; }",
    )
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        == "int entry_fn(void) { return STALE_BEFORE_SAVE; }"
    )

    # 2. Simulate BOTH SQLite write failure AND unlink/os.replace failure on db_path*!
    decompile_cache.close_thread_connections()
    real_unlink = Path.unlink
    real_replace = os.replace

    def _deny_db_unlink(self: Path, *a: Any, **kw: Any) -> None:
        if self.name.startswith(db_path.name) and not self.name.endswith(".untrusted"):
            raise PermissionError("simulated EACCES unlinking sqlite db")
        real_unlink(self, *a, **kw)

    def _deny_db_replace(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if Path(src).name.startswith(db_path.name):
            raise PermissionError("simulated EACCES renaming sqlite db")
        real_replace(src, dst, *a, **kw)

    monkeypatch.setattr(
        decompile_cache,
        "_get_connection",
        lambda *_a, **_kw: (_ for _ in ()).throw(sqlite3.OperationalError("readonly database")),
    )
    monkeypatch.setattr(Path, "unlink", _deny_db_unlink)
    monkeypatch.setattr(os, "replace", _deny_db_replace)

    assert decompile_cache.invalidate_decompile_cache(db_path) is False
    assert decompile_cache.quarantine_decompile_cache(db_path) is True
    assert db_path.is_file(), "SQLite file must still sit on disk in this fault-injection scenario"
    assert marker_path.is_file(), "Independent persistent .untrusted marker must be created on disk"

    monkeypatch.undo()

    # 3. Current process rejects read
    assert (
        decompile_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )

    # 4. Reload decompile_cache module to simulate full server process restart (wiping _UNTRUSTED_PATHS)!
    decompile_cache.close_thread_connections()
    reloaded_cache = importlib.reload(decompile_cache)
    assert reloaded_cache._UNTRUSTED_PATHS == set()
    assert reloaded_cache._MIN_TRUSTED_EPOCHS == {}

    # Read after simulated restart MUST STILL return None (NEVER STALE_BEFORE_SAVE)!
    assert (
        reloaded_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )

    # 5. Reload again and test WRITE-FIRST on a DIFFERENT function (0x2000) at generation=0:
    #    must wipe stale 0x1000 row before clearing .untrusted marker!
    reloaded_cache.close_thread_connections()
    reloaded_cache = importlib.reload(reloaded_cache)
    reloaded_cache.put_cached_decompile(
        db_path,
        entry_point="0x2000",
        max_instructions=None,
        objc_resolved=False,
        generation=0,
        c_text="int fn_2000(void) { return FRESH_2000; }",
    )
    assert not marker_path.exists()
    assert (
        reloaded_cache.get_cached_decompile(
            db_path,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        is None
    )
    assert (
        reloaded_cache.get_cached_decompile(
            db_path,
            entry_point="0x2000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
        )
        == "int fn_2000(void) { return FRESH_2000; }"
    )

    # 6. Double failure (SQLite invalidation fails AND quarantine + marker persistence BOTH fail)
    #    MUST raise WorkspaceError (free of host paths!) and block ProgramDB save/commit!
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    runtime_saves: list[int] = []
    monkeypatch.setattr(runtime, "save", lambda _api: runtime_saves.append(1))
    workspace = ProgramWorkspace(
        runtime,
        project_location=tmp_path / "projects_h3_block",
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    sample = tmp_path / "h3_block.elf"
    sample.write_bytes(b"\x7fELF" + b"B" * 64)
    try:
        pid = workspace.open(sample, analyze=False)
        ws_decomp = workspace.decompile_cache_path(pid)
        assert ws_decomp is not None
        reloaded_cache.put_cached_decompile(
            ws_decomp,
            entry_point="0x1000",
            max_instructions=None,
            objc_resolved=False,
            generation=0,
            c_text="int entry_fn(void) { return OLD_C; }",
        )

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_unpack = reg.get("apply_unpack").handler  # type: ignore[union-attr]

        monkeypatch.setattr(reloaded_cache, "invalidate_decompile_cache", lambda _p: False)
        monkeypatch.setattr(reloaded_cache, "quarantine_decompile_cache", lambda _p: False)

        with pytest.raises(WorkspaceError) as exc_info:
            apply_unpack(program_id=pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "deadbeef"}])

        assert _ABSOLUTE_PATH_FRAGMENT.search(str(exc_info.value)) is None
        assert runtime_saves == [], "runtime.save must NOT run when cache invalidation & marker persistence both fail!"
        # In-memory ProgramDB transaction rolled back cleanly to 0xaabbccdd!
        assert workspace.get(pid).getBytes(_FakeAddr(0x2000), 4) == b"\xaa\xbb\xcc\xdd"
    finally:
        monkeypatch.undo()
        workspace.close_all()


# ---------------------------------------------------------------------------
# 5. H4: strict PatchJournal validation, apply_deobfuscation live DB check, .gpr delete last
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_payload",
    [
        # Missing program_id in versioned envelope
        {"version": 1, "operations": {}},
        # Missing version in versioned envelope
        {"program_id": "prog_h4_strict", "operations": {}},
        # Missing status in versioned record
        {
            "version": 1,
            "program_id": "prog_h4_strict",
            "operations": {
                "op1": {"op_id": "op1", "action": "apply_unpack", "plan_hash": "h1", "reverted": False}
            },
        },
        # Status/reverted conflict
        {
            "version": 1,
            "program_id": "prog_h4_strict",
            "operations": {
                "op1": {
                    "op_id": "op1",
                    "action": "apply_unpack",
                    "plan_hash": "h1",
                    "status": "applied",
                    "reverted": True,
                }
            },
        },
        # Exact Astra counterexample: size=4 declared, but original_b64 decodes to only 1 byte!
        {
            "version": 1,
            "program_id": "prog_h4_strict",
            "operations": {
                "op1": {
                    "op_id": "op1",
                    "action": "apply_unpack",
                    "plan_hash": "h1",
                    "status": "applied",
                    "reverted": False,
                    "memory_patches": [
                        {
                            "address": "0x2000",
                            "original_b64": base64.b64encode(b"\xaa").decode("ascii"),
                            "size": 4,
                        }
                    ],
                }
            },
        },
        # Invalid patch address
        {
            "version": 1,
            "program_id": "prog_h4_strict",
            "operations": {
                "op1": {
                    "op_id": "op1",
                    "action": "apply_unpack",
                    "plan_hash": "h1",
                    "status": "applied",
                    "reverted": False,
                    "memory_patches": [
                        {
                            "address": "not-an-addr",
                            "original_b64": base64.b64encode(b"\xaa").decode("ascii"),
                            "size": 1,
                        }
                    ],
                }
            },
        },
        # Invalid ref address
        {
            "version": 1,
            "program_id": "prog_h4_strict",
            "operations": {
                "op1": {
                    "op_id": "op1",
                    "action": "apply_deobfuscation",
                    "plan_hash": "h1",
                    "status": "applied",
                    "reverted": False,
                    "added_refs": [{"from_addr": "0x1000", "to_addr": "garbage"}],
                }
            },
        },
    ],
)
def test_h4_strict_patch_journal_rejects_missing_program_id_and_truncated_patch_bytes(
    tmp_path: Path, bad_payload: dict[str, Any]
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_strict"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "strict.elf"
    binary.write_bytes(b"\x7fELF" + b"Q" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        api = workspace.get(pid)
        api.getCurrentProgram().getMemory().setBytes(_FakeAddr(0x2000), bytes.fromhex("deadbeef"))

        payload = json.loads(json.dumps(bad_payload))
        if payload.get("program_id") == "prog_h4_strict":
            payload["program_id"] = pid
        jdir = projects / "patch_journals"
        jdir.mkdir(parents=True, exist_ok=True)
        jfile = jdir / f"{pid}.json"
        raw_text = json.dumps(payload)
        jfile.write_text(raw_text, encoding="utf-8")

        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        revert_patch = reg.get("revert_patch").handler  # type: ignore[union-attr]

        with pytest.raises(PatchJournalError):
            revert_patch(program_id=pid, op_id="op1")

        # Live memory MUST remain 0xdeadbeef (NEVER partially reverted to 1 byte 0xaaadbeef!)
        assert api.getBytes(_FakeAddr(0x2000), 4) == bytes.fromhex("deadbeef")
        assert len(list(jdir.glob(f"{pid}.json.corrupt.*"))) == 1
        assert jfile.read_text(encoding="utf-8") == raw_text

        # Also verify PatchJournal.record_operation rejects mismatched size/original_b64 up front!
        with pytest.raises(PatchJournalError):
            PatchJournal(None).record_operation(
                pid,
                action="apply_unpack",
                plan_hash="h_mem",
                generation_before=0,
                generation_after=1,
                memory_patches=[
                    {
                        "address": "0x2000",
                        "original_b64": base64.b64encode(b"\xaa").decode("ascii"),
                        "size": 4,
                    }
                ],
            )
    finally:
        workspace.close_all()


def test_h4_apply_deobfuscation_verifies_live_program_db_before_returning_noop(
    tmp_path: Path,
) -> None:
    fake_pyghidra, programs_by_key = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_deobf"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "deobf.elf"
    binary.write_bytes(b"\x7fELF" + b"D" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        proj_key = workspace._programs[pid].project_key
        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, workspace)
        apply_deobf = reg.get("apply_deobfuscation").handler  # type: ignore[union-attr]

        edges = [{"br_addr": "0x1004", "target_addr": "0x1020"}]
        logical_edges = [{"src": "0x1008", "dst": "0x1030", "kind": "logical"}]

        first = apply_deobf(program_id=pid, edges=edges, observed_edges=logical_edges)
        assert first["ok"] is True
        assert first["applied_refs"] == 1
        assert first["logical_notes_written"] == 1

        # While refs & notes ARE present in live ProgramDB, repeat call returns noop_already_applied
        same_live = apply_deobf(program_id=pid, edges=edges, observed_edges=logical_edges)
        assert same_live["status"] == "noop_already_applied"
        assert same_live["op_id"] == first["op_id"]

        # Now replace the underlying ProgramDB with a fresh unpatched ProgramDB (0 refs, 0 comments)
        # while the on-disk PatchJournal still holds first["op_id"] as applied!
        workspace.close(pid)
        programs_by_key[proj_key] = _FakeProgram(binary.name)
        workspace.restore_program(pid)
        fresh_prog = workspace.get(pid).getCurrentProgram()
        assert fresh_prog.getReferenceManager().refs == []
        assert fresh_prog.getListing().comments == {}

        reapplied = apply_deobf(program_id=pid, edges=edges, observed_edges=logical_edges)
        assert reapplied["ok"] is True
        assert reapplied.get("status") != "noop_already_applied"
        assert reapplied["applied_refs"] == 1
        assert reapplied["logical_notes_written"] == 1
        assert len(fresh_prog.getReferenceManager().refs) == 1
    finally:
        workspace.close_all()


def test_h4_delete_program_deletes_rep_before_gpr_so_failed_rep_delete_stays_directly_restorable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_pyghidra, _ = _make_fake_pyghidra()
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=fake_pyghidra)
    projects = tmp_path / "projects_h4_del"
    workspace = ProgramWorkspace(
        runtime,
        project_location=projects,
        input_root=tmp_path,
        program_idle_seconds=0,
    )
    binary = tmp_path / "del_order.elf"
    binary.write_bytes(b"\x7fELF" + b"R" * 64)

    try:
        pid = workspace.open(binary, analyze=False)
        proj_name = workspace._programs[pid].project_key[1]
        (projects / f"{proj_name}.mcp_index.sqlite3").write_bytes(b"sidecar")

        real_rmtree = shutil.rmtree

        def _fail_rep_rmtree(target: Any, *a: Any, **kw: Any) -> None:
            if Path(target).name == f"{proj_name}.rep":
                raise PermissionError("simulated EACCES deleting .rep")
            real_rmtree(target, *a, **kw)

        monkeypatch.setattr(shutil, "rmtree", _fail_rep_rmtree)
        res = workspace.delete_program(pid, force=True)
        monkeypatch.setattr(shutil, "rmtree", real_rmtree)

        assert res["ok"] is False
        assert res["deleted"] is False
        assert res["partial_failure"] is True
        assert f"{proj_name}.rep" in res["failed_paths"]
        # Sidecar was deleted first, THEN .rep failed, so BOTH .gpr AND .mcp_session.json MUST remain intact!
        assert (projects / f"{proj_name}.gpr").is_file()
        assert (projects / f"{proj_name}.mcp_session.json").is_file()

        # Without ANY manual file restoration, pid MUST still be listed as restorable and restore cleanly!
        restorable_ids = [it["program_id"] for it in workspace.list_open(include_restorable=True)]
        assert pid in restorable_ids
        reopened = workspace.restore_program(pid)
        assert reopened.program_id == pid
        assert workspace.get(pid).getCurrentProgram().getName() == binary.name
    finally:
        workspace.close_all()


# ---------------------------------------------------------------------------
# 6. M3: operations.py streaming nibble scan on 2 MiB zeros with end_address / align
# ---------------------------------------------------------------------------


def test_m3_bounded_and_aligned_nibble_search_streams_once_without_100mib_retranslation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    two_mib = 2 * 1024 * 1024
    bin_path = tmp_path / "zeros_2m.mcp_mem.bin"
    bin_path.write_bytes(b"\x00" * two_mib)
    meta_path = memory_cache._meta_path_for(bin_path)
    meta_path.write_text("{}", encoding="utf-8")
    mirror = MemoryMirror(
        bin_path,
        meta_path,
        (MappedBlockMeta("0x100000", two_mib, 0),),
        two_mib,
    )

    class _MirrorOnlyWS:
        def get_existing_memory_mirror(self, _pid: str) -> MemoryMirror:
            return mirror

        def has_existing_memory_mirror(self, _pid: str) -> bool:
            return True

    find_calls = 0
    iter_calls = 0
    real_find = memory_cache.find_byte_pattern
    real_iter = memory_cache.iter_byte_pattern_matches

    def _counted_find(*a: Any, **kw: Any) -> int:
        nonlocal find_calls
        find_calls += 1
        return real_find(*a, **kw)

    def _counted_iter(*a: Any, **kw: Any) -> Any:
        nonlocal iter_calls
        iter_calls += 1
        return real_iter(*a, **kw)

    monkeypatch.setattr(memory_cache, "find_byte_pattern", _counted_find)
    monkeypatch.setattr(memory_cache, "iter_byte_pattern_matches", _counted_iter)

    try:
        reg = ToolRegistry(max_default_tools=None)
        register_operation_tools(reg, _MirrorOnlyWS(), SimpleNamespace(), lambda _j: None)  # type: ignore[arg-type]
        mem_search = reg.get("memory_search").handler  # type: ignore[union-attr]

        # 1. Exact Astra counterexample: 2 MiB all-zero mirror, nibble pattern, max_results=100, bounded end_address!
        tracemalloc.start()
        try:
            snap_before = tracemalloc.take_snapshot()
            bounded_res = mem_search(
                "p1",
                hex_pattern="0? 0? 0? 0?",
                start_address="0x100000",
                end_address="0x2fffff",
                max_results=100,
            )
            snap_after = tracemalloc.take_snapshot()
        finally:
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

        assert len(bounded_res["matches"]) == 100  # type: ignore[arg-type]
        assert int(str(bounded_res["matches"][0]), 16) == 0x100000  # type: ignore[index]
        assert int(str(bounded_res["matches"][99]), 16) == 0x100063  # type: ignore[index]
        assert bounded_res["truncated"] is True
        assert bounded_res["truncated_reason"] == "max_results"
        assert find_calls == 0, "Bounded nibble scan must stream iter_byte_pattern_matches, never call find_byte_pattern per hit!"
        assert iter_calls == 1
        # Previously 100 calls * 1 MiB chunk.translate() allocated ~100 MiB; streaming allocates ~1 MiB (< 6 MiB peak)!
        diff_alloc = sum(s.size_diff for s in snap_after.compare_to(snap_before, "lineno") if s.size_diff > 0)
        assert peak_bytes < 8 * 1024 * 1024, f"Expected < 8 MiB peak memory, got {peak_bytes} bytes"
        assert diff_alloc < 4 * 1024 * 1024

        # 2. Unbounded aligned nibble scan (align=16, max_results=100 -> spans 1,600 raw zero positions)
        #    also streams in a single iter_byte_pattern_matches pass!
        iter_calls = 0
        aligned_res = mem_search(
            "p1",
            hex_pattern="0? 0? 0? 0?",
            max_results=100,
            align=16,
        )
        assert len(aligned_res["matches"]) == 100  # type: ignore[arg-type]
        assert int(str(aligned_res["matches"][0]), 16) == 0x100000  # type: ignore[index]
        assert int(str(aligned_res["matches"][1]), 16) == 0x100010  # type: ignore[index]
        assert find_calls == 0
        assert iter_calls == 1
    finally:
        mirror.close()
