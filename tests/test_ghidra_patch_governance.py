"""Governance and regression contract tests for Ghidra JVM patches and runtime wiring."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from ghidra_mcp import analyzers, hardware, runtime


REPO_ROOT = Path(__file__).resolve().parents[1]
PATCH_DIR = REPO_ROOT / "docker" / "ghidra-patch"
MANIFEST_PATH = PATCH_DIR / "patches.toml"
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_ghidra_patches.py"


def _load_verify_module():
    spec = importlib.util.spec_from_file_location("verify_ghidra_patches", VERIFY_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_verify_ghidra_patches_script_passes_cleanly() -> None:
    proc = subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "PASSED" in proc.stdout

    manifest = tomllib.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    override_classes = {entry["target_class"] for entry in manifest["overrides"]}
    assert override_classes == {
        "generic.concurrent.ConcurrentQ",
        "ghidra.app.util.DecompilerConcurrentQ",
        "db.buffers.BufferMgr",
        "ghidra.app.util.demangler.swift.SwiftNativeDemangler",
        "ghidra.program.database.mem.MemoryMapDB",
        "ghidra.app.plugin.core.analysis.OneShotAnalysisCommand",
        "ghidra.app.plugin.core.disassembler.CallFixupAnalyzer",
    }
    for entry in manifest["overrides"]:
        assert entry["ghidra_version"] == "12.2"
        assert entry["upstream_jar"].endswith(".jar")
        assert isinstance(entry["upstream_pr_candidate"], bool)


def test_verify_ghidra_patches_rejects_unregistered_override_and_missing_hatch(
    tmp_path: Path,
) -> None:
    verify_mod = _load_verify_module()
    patch_copy = tmp_path / "ghidra-patch"
    shutil.copytree(PATCH_DIR, patch_copy)

    # 1. Unregistered override outside ghidra/mcp/ must fail.
    rogue = patch_copy / "ghidra" / "app" / "RogueOverride.java"
    rogue.parent.mkdir(parents=True, exist_ok=True)
    rogue.write_text("package ghidra.app;\npublic class RogueOverride {}\n", encoding="utf-8")
    errors = verify_mod.verify_patches(patch_copy)
    assert any("unregistered Ghidra override" in err and "RogueOverride.java" in err for err in errors)
    rogue.unlink()

    # 2. Removing documented escape hatch from DecompilerConcurrentQ.java must fail.
    decompiler_q = patch_copy / "ghidra" / "app" / "util" / "DecompilerConcurrentQ.java"
    text = decompiler_q.read_text(encoding="utf-8")
    decompiler_q.write_text(
        text.replace("ghidra.mcp.patch.decompiler_q.disable", "removed.prop"),
        encoding="utf-8",
    )
    errors = verify_mod.verify_patches(patch_copy)
    assert any("ghidra.mcp.patch.decompiler_q.disable" in err for err in errors)


def test_buffer_mgr_overrides_default_cache_size_and_reads_checkpoints() -> None:
    source = (PATCH_DIR / "db" / "buffers" / "BufferMgr.java").read_text(encoding="utf-8")

    # Reads ghidra.mcp.db.checkpoints and honors buffer_mgr escape hatch.
    assert "ghidra.mcp.db.checkpoints" in source
    assert "ghidra.mcp.patch.buffer_mgr.disable" in source
    assert "ghidra.mcp.db.cache.mb" in source

    # 4-arg private constructor intercepts DEFAULT_CACHE_SIZE.
    ctor_match = re.search(
        r"private\s+BufferMgr\s*\([^)]*long\s+approxCacheSize[^)]*\)\s*throws\s+[^{]+\{(.*?)\n\t\}",
        source,
        re.DOTALL,
    )
    assert ctor_match is not None, "4-arg BufferMgr master constructor not found"
    ctor_body = ctor_match.group(1)
    assert "approxCacheSize == DEFAULT_CACHE_SIZE" in ctor_body
    assert "resolveDefaultCacheSize()" in ctor_body
    assert "resolveDefaultCheckpointCount()" in ctor_body


def test_decompiler_concurrent_q_isolation_perf_and_escape_hatch() -> None:
    source = (PATCH_DIR / "ghidra" / "app" / "util" / "DecompilerConcurrentQ.java").read_text(
        encoding="utf-8"
    )

    assert "ghidra.mcp.patch.decompiler_q.disable" in source
    assert "PerfRegistry.isEnabled()" in source
    assert "PerfRegistry.recordDecompile(" in source
    assert "catch (Throwable" in source
    assert "VirtualMachineError" in source
    assert "CancelledException" in source
    assert "CIRCUIT_BREAKER_MIN_FAILURES" in source


def test_perf_registry_has_volatile_boolean_enabled_gate() -> None:
    source = (PATCH_DIR / "ghidra" / "mcp" / "PerfRegistry.java").read_text(encoding="utf-8")

    assert re.search(r"private\s+static\s+volatile\s+boolean\s+enabled\b", source) is not None
    assert "if (!enabled)" in source
    assert "public static boolean isEnabled()" in source
    assert "public static void setEnabled(boolean" in source
    assert "public static long[] snapshotCounts()" in source


def test_fast_listing_helper_exists_and_uses_only_public_ghidra_apis() -> None:
    helper_path = PATCH_DIR / "ghidra" / "mcp" / "FastListingHelper.java"
    assert helper_path.is_file()
    source = helper_path.read_text(encoding="utf-8")

    assert "package ghidra.mcp;" in source
    imports = re.findall(r"^\s*import\s+([A-Za-z0-9_.*]+)\s*;", source, re.MULTILINE)
    assert imports, "FastListingHelper.java should import Ghidra public APIs"

    # Must not touch reflection, sun.*, internal/private DB internals, or package-private hacks.
    forbidden_prefixes = (
        "java.lang.reflect.",
        "sun.",
        "jdk.internal.",
        "db.buffers.",
        "ghidra.program.database.",
    )
    for imp in imports:
        assert not imp.startswith(forbidden_prefixes), f"forbidden non-public import: {imp}"
    assert "setAccessible(" not in source
    assert "getDeclaredField(" not in source
    assert "getDeclaredMethod(" not in source


def test_hardware_profile_emits_compact_object_headers_and_db_checkpoints() -> None:
    profile = hardware.build_hardware_profile(
        effective_cpus=8,
        memory_bytes=16 * 1024**3,
        tmpfs_dir=None,
        tmpfs_staging_bytes=0,
    )
    args = profile.jvm_extra_args()
    assert "-XX:+UseCompactObjectHeaders" in args
    assert "-Dghidra.mcp.db.checkpoints=2" in args


def test_analyzers_disables_extra_slow_analyzers_on_giant_fast_binaries() -> None:
    known = (
        "Decompiler Parameter ID",
        "Embedded Media",
        "Apply Data Archives",
        "Condense Filler Bytes",
        "Objective-C 2 Message",
    )
    giant_traits = analyzers.ProgramTraits(
        format_kind="macho",
        code_bytes=60 * 1024 * 1024,
        language_id="AARCH64:LE:64:AppleSilicon",
    )
    giant_plan = analyzers.plan_for_profile(
        "fast",
        None,
        known,
        traits=giant_traits,
    )
    giant_map = dict(giant_plan.analyzers)
    assert giant_map["Embedded Media"] is False
    assert giant_map["Apply Data Archives"] is False
    assert giant_map["Condense Filler Bytes"] is False

    # Non-giant fast binary should NOT disable those three.
    small_traits = analyzers.ProgramTraits(
        format_kind="macho",
        code_bytes=1024 * 1024,
        language_id="AARCH64:LE:64:AppleSilicon",
    )
    small_plan = analyzers.plan_for_profile(
        "fast",
        None,
        known,
        traits=small_traits,
    )
    small_map = dict(small_plan.analyzers)
    assert "Embedded Media" not in small_map
    assert "Apply Data Archives" not in small_map
    assert "Condense Filler Bytes" not in small_map


def test_runtime_save_flushes_decompiler_cache_instead_of_disposing() -> None:
    fake_rt = MagicMock()
    workspace = runtime.ProgramWorkspace(fake_rt)
    fake_api = MagicMock()

    record = SimpleNamespace(
        program_id="prog-1",
        api=fake_api,
        project_key=("", "proj"),
    )
    workspace._programs["prog-1"] = record

    decompiler = MagicMock()
    decompiler.flushCache = MagicMock()
    decompiler.dispose = MagicMock()
    assert workspace.checkin_decompiler("prog-1", None, decompiler) is True

    workspace.save("prog-1")

    decompiler.flushCache.assert_called_once_with()
    decompiler.dispose.assert_not_called()
    fake_rt.save.assert_called_once_with(fake_api)
    # Decompiler stays alive in the pool for subsequent checkouts.
    assert workspace.checkout_decompiler("prog-1", None) is decompiler


def test_runtime_wires_arm64_objc_parallel_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    rt = runtime.GhidraRuntime.__new__(runtime.GhidraRuntime)
    rt.analysis_timeout_seconds = 60

    monitor = MagicMock()
    monitor.isCancelled.return_value = False
    rt.pyghidra = SimpleNamespace(task_monitor=lambda _timeout: monitor)

    program = MagicMock()
    program.startTransaction.return_value = 1

    resolve_mock = MagicMock(return_value={"resolved_calls": 42, "scanned_functions": 10})
    mark_resolved_mock = MagicMock()
    monkeypatch.setattr(analyzers, "run_parallel_objc_resolver", resolve_mock)
    monkeypatch.setattr(analyzers, "mark_objc_messages_resolved", mark_resolved_mock)

    ok = rt._maybe_run_parallel_objc_resolver(program, threads=4)

    assert ok is True
    resolve_mock.assert_called_once_with(program, 4, monitor)
    mark_resolved_mock.assert_called_once_with(program)
    monitor.cancel.assert_called()
