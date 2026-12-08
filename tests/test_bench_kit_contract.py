"""服务器基准套件依赖的包内接口与脚本形态。"""

from pathlib import Path
import subprocess

from ghidra_mcp import analyzers, config, ipa, macho, swift_demangler

KIT = Path("scripts/bench")


def test_bench_kit_uses_existing_package_interfaces() -> None:
    for module, names in (
        (
            analyzers,
            (
                "PROFILES",
                "plan_for_profile",
                "apply_plan",
                "analyzer_names",
                "swift_symbol_names",
                "swift_symbols_preloaded",
            ),
        ),
        (swift_demangler, ("demangler_path", "expand_many")),
        (macho, ("read_fat_slices", "select_slice")),
        (ipa, ("main_executable",)),
        (config, ("jvm_heap_argument",)),
    ):
        for name in names:
            assert hasattr(module, name), f"{module.__name__}.{name}"
    source = (KIT / "analysis_bench.py").read_text(encoding="utf-8")
    assert "analyzers.swift_symbols_preloaded(program)" in source


def test_bench_runner_is_a_valid_executable_shell_script() -> None:
    runner = KIT / "run.sh"
    assert runner.stat().st_mode & 0o111
    subprocess.run(["sh", "-n", str(runner)], check=True)
    assert "bench-results/" in Path(".gitignore").read_text(encoding="utf-8")
