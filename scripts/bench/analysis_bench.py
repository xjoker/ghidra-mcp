"""在 ghidra-mcp 镜像内给一个 iOS 二进制计时，供在真实服务器上量原生数字。

走服务同一套代码：analyzers.plan_for_profile 选档位，swift_symbols_preloaded 批量还原 Swift，
pyghidra.analyze 做自动分析。输出 <out>/<label>.json 与 <label>.task_times.txt。

usage: python -I analysis_bench.py <input> <out_dir> [--profile fast|full] [--arch arm64]
                                    [--member <IPA 内路径>] [--heap 70%] [--label NAME]
<input> 可以是 IPA（默认取主可执行文件）、胖 Mach-O（取 --arch 切片）或单架构 Mach-O。
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile

from ghidra_mcp import analyzers, ipa, macho, swift_demangler
from ghidra_mcp.config import jvm_heap_argument

SPAWN_SAMPLE = 200


def thin_binary(source: Path, work: Path, arch: str, member: str | None) -> tuple[Path, dict]:
    """把输入变成 Ghidra 可直接导入的单架构文件，并记录来源。"""

    facts: dict = {"input": source.name, "input_bytes": source.stat().st_size}
    if zipfile.is_zipfile(source):
        member = member or ipa.main_executable(source)
        if member is None:
            raise SystemExit(f"{source} 不是 IPA，也没有给出 --member")
        target = work / Path(member).name
        with (
            zipfile.ZipFile(source) as archive,
            archive.open(member) as src,
            target.open("wb") as dst,
        ):
            shutil.copyfileobj(src, dst)
        facts["ipa_member"] = member
        source = target
    slices = macho.read_fat_slices(source)
    if slices is not None:
        chosen = macho.select_slice(slices, arch)
        target = work / f"{source.name}.{chosen.arch}"
        with source.open("rb") as src, target.open("wb") as dst:
            src.seek(chosen.offset)
            dst.write(src.read(chosen.size))
        facts["fat_arch"] = chosen.arch
        source = target
    data = source.read_bytes()
    facts |= {"binary_bytes": len(data), "binary_sha256": sha256(data).hexdigest()}
    return source, facts


def per_call_ms(command: list[str], runs: int) -> float:
    started = time.perf_counter()
    for _ in range(runs):
        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return round((time.perf_counter() - started) / runs * 1000, 2)


def swift_costs(names: list[str]) -> dict:
    """逐个启动 swift-demangle 与一次批量还原的代价，说明 Swift 预还原在这台机器上值多少。"""

    path = swift_demangler.demangler_path()
    if path is None or not names:
        return {"swift_names": len(names), "demangler": path}
    sample = names[:SPAWN_SAMPLE]
    started = time.perf_counter()
    swift_demangler.expand_many(names)
    batch = time.perf_counter() - started
    per_call = sum(
        per_call_ms([path, "--compact", "--expand", "--", name], 1) for name in sample
    ) / len(sample)
    return {
        "swift_names": len(names),
        "spawn_true_ms": per_call_ms(["/bin/true"], SPAWN_SAMPLE),
        "swift_demangle_per_call_ms": round(per_call, 2),
        "swift_batch_s": round(batch, 2),
        "swift_per_call_estimate_s": round(per_call * len(names) / 1000, 1),
    }


class HeapSampler(threading.Thread):
    def __init__(self, runtime) -> None:
        super().__init__(daemon=True)
        self.runtime, self.peak, self.stop = runtime, 0, threading.Event()

    def run(self) -> None:
        while not self.stop.wait(1):
            used = self.runtime.totalMemory() - self.runtime.freeMemory()
            self.peak = max(self.peak, int(used))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--profile", default="fast", choices=sorted(analyzers.PROFILES))
    parser.add_argument("--arch", default="arm64")
    parser.add_argument("--member")
    parser.add_argument("--heap", default=os.environ.get("GHIDRA_MCP_JVM_MAX_HEAP", "70%"))
    parser.add_argument("--label")
    args = parser.parse_args()
    if not hasattr(analyzers, "swift_symbols_preloaded"):
        raise SystemExit("镜像里的 ghidra-mcp 太旧：请用包含 Swift 批量还原的版本重新构建镜像")

    work = Path(tempfile.mkdtemp(prefix="bench-"))
    binary, facts = thin_binary(args.input, work, args.arch, args.member)
    label = args.label or f"{binary.name}.{args.profile}"
    result: dict = {"label": label, "profile": args.profile, **facts}
    result["machine"] = platform.machine()

    from pyghidra.launcher import HeadlessPyGhidraLauncher

    launcher = HeadlessPyGhidraLauncher(install_dir=Path(os.environ["GHIDRA_INSTALL_DIR"]))
    launcher.add_vmargs(jvm_heap_argument(args.heap))
    started = time.monotonic()
    launcher.start()
    result["jvm_start_s"] = round(time.monotonic() - started, 1)

    import pyghidra
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.app.util.demangler.swift import SwiftNativeDemangler
    from java.lang import Runtime

    runtime = Runtime.getRuntime()
    result |= {
        "jvm_processors": runtime.availableProcessors(),
        "heap_max_mb": runtime.maxMemory() // 2**20,
        "swift_patch_present": hasattr(SwiftNativeDemangler, "preload"),
    }
    from ghidra_mcp.runtime import GhidraRuntime

    # 与服务端同一条导入路径（open_project + program_loader）；JVM 已由上面的启动器带堆参数启动。
    ghidra = GhidraRuntime(Path(os.environ["GHIDRA_INSTALL_DIR"]))
    started = time.monotonic()
    with ghidra.program_context(
        binary, project_location=work, project_name="bench", analyze=False
    ) as api:
        program = api.getCurrentProgram()
        result["import_s"] = round(time.monotonic() - started, 1)
        plan = analyzers.plan_for_profile(args.profile, None, analyzers.analyzer_names(program))
        analyzers.apply_plan(program, plan)
        result |= swift_costs(analyzers.swift_symbol_names(program))

        sampler = HeapSampler(runtime)
        sampler.start()
        started = time.monotonic()
        with analyzers.swift_symbols_preloaded(program) as notes:
            log = str(pyghidra.analyze(program))
        result["analysis_s"] = round(time.monotonic() - started, 1)
        sampler.stop.set()
        functions = program.getFunctionManager()
        result |= {
            "functions": functions.getFunctionCount(),
            "named_functions": sum(
                1 for f in functions.getFunctions(True) if not str(f.getName()).startswith("FUN_")
            ),
            "heap_peak_mb": sampler.peak // 2**20,
            "swift_preload_note": notes,
            "analysis_log_tail": log[-2000:],
        }
        task_times = str(AutoAnalysisManager.getAnalysisManager(program).getTaskTimesString())
    shutil.rmtree(work, ignore_errors=True)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"{label}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    (args.out / f"{label}.task_times.txt").write_text(task_times)
    print(
        f"{label}: import {result['import_s']} s, analysis {result['analysis_s']} s, "
        f"{result['functions']} functions, heap peak {result['heap_peak_mb']} MB, "
        f"swift {result.get('swift_names', 0)} names "
        f"(per-call {result.get('swift_demangle_per_call_ms')} ms, batch {result.get('swift_batch_s')} s)"
    )


if __name__ == "__main__":
    main()
