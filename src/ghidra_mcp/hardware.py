"""容器/宿主机硬件探测与全栈自适应资源调优器（纯标准库，零外部依赖）。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from functools import lru_cache
import logging
import math
import os
from pathlib import Path
import re
import shutil

_LOGGER = logging.getLogger(__name__)
_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024
_DECOMPILER_PER_PROCESS_BYTES = 1200 * _MIB
_CGROUP_UNLIMITED = 1 << 60
_TMPFS_MIN_FREE_BYTES = 512 * _MIB
_MOUNTINFO_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_SUMMARY_EXCLUDED = frozenset(
    {"tmpfs_dir", "disk_total_bytes", "disk_free_bytes", "disk_index_max_bytes", "disk_min_free_bytes"}
)


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _read_text_quiet(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _cgroup_ancestors(root: Path, relpath: str) -> list[Path]:
    cleaned = relpath.strip().lstrip("/")
    if not cleaned:
        return [root]
    current, root_str, ancestors = root / cleaned, str(root), []
    while True:
        ancestors.append(current)
        if str(current) == root_str or current.parent == current:
            break
        current = current.parent
    return ancestors


def _parse_proc_cgroup(content: str) -> tuple[str | None, dict[str, str]]:
    v2_path: str | None = None
    v1_paths: dict[str, str] = {}
    for raw_line in content.splitlines():
        parts = raw_line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        hierarchy_id, controllers, relpath = parts
        if hierarchy_id == "0" and controllers == "":
            v2_path = relpath
        elif controllers:
            for controller in controllers.split(","):
                if controller := controller.strip():
                    v1_paths[controller] = relpath
    return v2_path, v1_paths


def _detect_affinity_cpus() -> int:
    if hasattr(os, "sched_getaffinity"):
        try:
            count = len(os.sched_getaffinity(0))
            if count > 0:
                return count
        except OSError:
            pass
    return max(1, os.cpu_count() or 1)


def _parse_cpu_ratio(quota_s: str, period_s: str) -> float | None:
    try:
        quota, period = int(quota_s), int(period_s)
    except ValueError:
        return None
    return quota / period if quota > 0 and period > 0 else None


def _detect_cgroup_v2_cpu(cgroup_root: Path, v2_relpath: str) -> float | None:
    limits = []
    for directory in _cgroup_ancestors(cgroup_root, v2_relpath):
        text = _read_text_quiet(directory / "cpu.max")
        tokens = text.strip().split() if text else []
        if len(tokens) >= 2 and tokens[0] != "max":
            if (ratio := _parse_cpu_ratio(tokens[0], tokens[1])) is not None:
                limits.append(ratio)
    return min(limits) if limits else None


def _detect_cgroup_v1_cpu(cgroup_root: Path, v1_relpath: str) -> float | None:
    limits = []
    for subsys in ("cpu", "cpu,cpuacct"):
        subsys_root = cgroup_root / subsys
        if not subsys_root.exists():
            continue
        for directory in _cgroup_ancestors(subsys_root, v1_relpath):
            q = _read_text_quiet(directory / "cpu.cfs_quota_us")
            p = _read_text_quiet(directory / "cpu.cfs_period_us")
            if q and p and (ratio := _parse_cpu_ratio(q.strip(), p.strip())) is not None:
                limits.append(ratio)
    return min(limits) if limits else None


def detect_effective_cpus(
    *,
    proc_cgroup_path: Path = Path("/proc/self/cgroup"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> int:
    """探测容器/宿主机有效 CPU 核数（亲和核数与 cgroup v2/v1 配额取最小值并向下取整）。"""

    candidates: list[float] = [float(_detect_affinity_cpus())]
    if cgroup_text := _read_text_quiet(proc_cgroup_path):
        v2_path, v1_paths = _parse_proc_cgroup(cgroup_text)
        if v2_path is not None and (v2 := _detect_cgroup_v2_cpu(cgroup_root, v2_path)) is not None:
            candidates.append(v2)
        if "cpu" in v1_paths and (v1 := _detect_cgroup_v1_cpu(cgroup_root, v1_paths["cpu"])) is not None:
            candidates.append(v1)
    return max(1, int(math.floor(min(candidates) + 1e-6)))


def _detect_host_memory_bytes(proc_meminfo_path: Path = Path("/proc/meminfo")) -> int:
    if meminfo := _read_text_quiet(proc_meminfo_path):
        for line in meminfo.splitlines():
            if line.startswith("MemTotal:"):
                tokens = line.split()
                if len(tokens) >= 2:
                    try:
                        if (kb := int(tokens[1])) > 0:
                            return kb * 1024
                    except ValueError:
                        pass
                break
    if hasattr(os, "sysconf"):
        try:
            page_size, phys_pages = int(os.sysconf("SC_PAGE_SIZE")), int(os.sysconf("SC_PHYS_PAGES"))
            if page_size > 0 and phys_pages > 0:
                return page_size * phys_pages
        except (OSError, ValueError):
            pass
    return 16 * _GIB


def _parse_cgroup_memory_limit(text: str | None) -> int | None:
    stripped = text.strip() if text else ""
    if not stripped or stripped == "max":
        return None
    try:
        value = int(stripped)
    except ValueError:
        return None
    return value if 0 < value < _CGROUP_UNLIMITED else None


def _detect_cgroup_v2_memory(cgroup_root: Path, v2_relpath: str) -> int | None:
    limits = [
        limit
        for directory in _cgroup_ancestors(cgroup_root, v2_relpath)
        for filename in ("memory.max", "memory.high")
        if (limit := _parse_cgroup_memory_limit(_read_text_quiet(directory / filename))) is not None
    ]
    return min(limits) if limits else None


def _detect_cgroup_v1_memory(cgroup_root: Path, v1_relpath: str) -> int | None:
    mem_root = cgroup_root / "memory"
    if not mem_root.exists():
        return None
    limits: list[int] = []
    for directory in _cgroup_ancestors(mem_root, v1_relpath):
        if (limit := _parse_cgroup_memory_limit(_read_text_quiet(directory / "memory.limit_in_bytes"))) is not None:
            limits.append(limit)
        if stat_text := _read_text_quiet(directory / "memory.stat"):
            for line in stat_text.splitlines():
                if line.startswith("hierarchical_memory_limit "):
                    if (h_limit := _parse_cgroup_memory_limit(line.partition(" ")[2])) is not None:
                        limits.append(h_limit)
                    break
    return min(limits) if limits else None


def detect_effective_memory_bytes(
    *,
    proc_meminfo_path: Path = Path("/proc/meminfo"),
    proc_cgroup_path: Path = Path("/proc/self/cgroup"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> int:
    """探测容器/宿主机有效内存上限（字节）。"""

    candidates: list[int] = [_detect_host_memory_bytes(proc_meminfo_path)]
    if cgroup_text := _read_text_quiet(proc_cgroup_path):
        v2_path, v1_paths = _parse_proc_cgroup(cgroup_text)
        if v2_path is not None and (v2 := _detect_cgroup_v2_memory(cgroup_root, v2_path)) is not None:
            candidates.append(v2)
        if "memory" in v1_paths and (v1 := _detect_cgroup_v1_memory(cgroup_root, v1_paths["memory"])) is not None:
            candidates.append(v1)
    return max(1, min(candidates))


def _parse_mountinfo_fstypes(mountinfo_text: str) -> list[tuple[str, str]]:
    mounts: list[tuple[str, str]] = []
    for raw_line in mountinfo_text.splitlines():
        left, sep, right = raw_line.partition(" - ")
        if not sep:
            continue
        left_parts, right_parts = left.split(), right.split()
        if len(left_parts) >= 5 and right_parts:
            mp = _MOUNTINFO_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), left_parts[4])
            mounts.append((mp, right_parts[0]))
    return mounts


def _fstype_for_path(path_str: str, mounts: list[tuple[str, str]]) -> str | None:
    normalized = os.path.normpath(path_str)
    best_len, best_fstype = -1, None
    for mount_point, fstype in mounts:
        mp = os.path.normpath(mount_point)
        if (normalized == mp or mp == "/" or normalized.startswith(mp + "/")) and len(mp) > best_len:
            best_len, best_fstype = len(mp), fstype
    return best_fstype


def compute_tmpfs_staging_bytes(free_tmpfs_bytes: int, memory_bytes: int) -> int:
    """按双重安全不变量计算 tmpfs 暂存预算（不足 512 MiB 回退为 0）。"""

    if free_tmpfs_bytes < _TMPFS_MIN_FREE_BYTES:
        return 0
    return min(int(0.60 * free_tmpfs_bytes), int(0.14 * memory_bytes))


def detect_tmpfs(
    *,
    memory_bytes: int,
    environ: Mapping[str, str] | None = None,
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
) -> tuple[Path | None, int]:
    """通过 /proc/self/mountinfo 验证真实可写 tmpfs 并计算双重钳制预算。"""

    mountinfo_text = _read_text_quiet(mountinfo_path)
    mounts = _parse_mountinfo_fstypes(mountinfo_text) if mountinfo_text else []
    if not mounts:
        return None, 0

    env = os.environ if environ is None else environ
    configured = (env.get("GHIDRA_MCP_TMPFS_DIR") or "").strip()
    candidates = list(dict.fromkeys(([configured] if configured else []) + ["/dev/shm", "/tmp"]))

    for candidate in candidates:
        cand_path = Path(candidate)
        if not cand_path.is_dir() or not os.access(cand_path, os.W_OK):
            continue
        try:
            resolved = str(cand_path.resolve())
        except OSError:
            resolved = str(cand_path)
        if _fstype_for_path(resolved, mounts) != "tmpfs":
            continue
        try:
            st = os.statvfs(cand_path)
        except OSError:
            continue
        free_bytes = int(st.f_bavail * st.f_frsize)
        budget = compute_tmpfs_staging_bytes(free_bytes, memory_bytes)
        if budget > 0:
            return cand_path, budget
        _LOGGER.info(
            "检测到 tmpfs %s 仅剩 %.0f MiB（< 512 MiB），自动回退至磁盘暂存；建议容器配置 --shm-size=%dg",
            cand_path,
            free_bytes / _MIB,
            max(2, int(round(0.20 * (memory_bytes / _GIB)))),
        )
    return None, 0


def _detect_disk_usage(storage_root: Path | None) -> tuple[int, int]:
    if storage_root is None:
        return 0, 0
    probe = storage_root
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    try:
        usage = shutil.disk_usage(probe)
        return int(usage.total), int(usage.free)
    except OSError:
        return 0, 0


def scale_tool_workers(effective_cpus: int) -> int:
    return _clamp(int(0.75 * max(1, effective_cpus)), 6, 48)


def scale_analysis_workers(effective_cpus: int) -> int:
    return _clamp(max(1, effective_cpus) // 2, 2, 32)


@dataclass(frozen=True, slots=True)
class HardwareProfile:
    """不可变硬件规格与全栈资源预算快照。"""

    effective_cpus: int
    memory_bytes: int
    jvm_xmx_gib: int
    jvm_xms_gib: int
    jvm_gc: str
    jvm_parallel_gc_threads: int
    jvm_conc_gc_threads: int
    ghidra_cpu_override: int
    ghidra_buffer_mgr_mb: int
    ghidra_buffer_mgr_total_mb: int
    tool_workers: int
    analysis_workers: int
    analysis_weight_budget: int
    native_budget_bytes: int
    decompiler_pool_max: int
    decompiler_live_limit: int
    triage_decompile_workers: int
    engine_threads: int
    scan_threads: int
    sqlite_mmap_bytes: int
    sqlite_ro_cache_kb: int
    sqlite_build_cache_mb: int
    sqlite_cache_mb: int
    sqlite_threads: int
    sqlite_domain_builders: int
    artifact_cache_max_mb: int
    prewarm_workers: int
    tmpfs_dir: Path | None
    tmpfs_staging_bytes: int
    disk_total_bytes: int
    disk_free_bytes: int
    disk_index_max_bytes: int
    disk_min_free_bytes: int

    @property
    def memory_gib(self) -> float:
        return self.memory_bytes / _GIB

    @property
    def disk_index_max_gb(self) -> int:
        return max(1, self.disk_index_max_bytes // _GIB)

    @property
    def disk_min_free_gb(self) -> int:
        return max(1, self.disk_min_free_bytes // _GIB)

    def effective_analysis_weight(self, size_mb: float) -> int:
        raw = 1 if size_mb < 20 else (3 if size_mb < 80 else (8 if size_mb < 180 else 20))
        return min(raw, self.analysis_weight_budget)

    def jvm_extra_args(self) -> tuple[str, ...]:
        """生成 JVM 启动调优参数（不含 -Xmx，由 GhidraRuntime 独立拼装）。"""

        gc_args = (
            [
                "-XX:+UseG1GC",
                "-XX:MaxGCPauseMillis=100",
                "-XX:G1HeapRegionSize=16m",
                "-XX:G1PeriodicGCInterval=60000",
                f"-XX:ParallelGCThreads={self.jvm_parallel_gc_threads}",
            ]
            if self.jvm_gc == "g1"
            else [
                "-XX:+UseZGC",
                "-XX:ZUncommitDelay=30",
                f"-XX:ParallelGCThreads={self.jvm_parallel_gc_threads}",
                f"-XX:ConcGCThreads={self.jvm_conc_gc_threads}",
            ]
        )
        args = [
            f"-Xms{self.jvm_xms_gib}g",
            "-XX:+UseCompactObjectHeaders",
            *gc_args,
            f"-XX:ActiveProcessorCount={self.effective_cpus}",
            f"-Dcpu.core.override={self.ghidra_cpu_override}",
            f"-Dghidra.mcp.db.cache.mb={self.ghidra_buffer_mgr_mb}",
            f"-Dghidra.mcp.db.cache.total.mb={self.ghidra_buffer_mgr_total_mb}",
            "-Dghidra.mcp.db.checkpoints=2",
        ]
        if self.tmpfs_dir is not None and self.tmpfs_staging_bytes > 0:
            args.append(f"-Djava.io.tmpdir={self.tmpfs_dir}")
        return tuple(args)

    def summary(self) -> dict[str, object]:
        """输出用于 /health?verbose=1 与启动日志的配额摘要（不暴露自定义宿主机路径）。"""

        data: dict[str, object] = {
            f.name: getattr(self, f.name) for f in fields(self) if f.name not in _SUMMARY_EXCLUDED
        }
        data.update(
            {
                "memory_gib": round(self.memory_gib, 2),
                "native_budget_gib": round(self.native_budget_bytes / _GIB, 2),
                "tmpfs_enabled": self.tmpfs_dir is not None and self.tmpfs_staging_bytes > 0,
                "tmpfs_staging_mb": self.tmpfs_staging_bytes // _MIB,
                "disk_index_max_gb": self.disk_index_max_gb,
                "disk_min_free_gb": self.disk_min_free_gb,
            }
        )
        return data


def build_hardware_profile(
    *,
    effective_cpus: int,
    memory_bytes: int,
    tmpfs_dir: Path | None = None,
    tmpfs_staging_bytes: int = 0,
    disk_total_bytes: int = 0,
    disk_free_bytes: int = 0,
) -> HardwareProfile:
    """根据探测到的硬件配额按 Section 1.2 显式公式构建 HardwareProfile。"""

    cpus = max(1, int(effective_cpus))
    mem_bytes = max(1, int(memory_bytes))
    m_gib, m_mib = mem_bytes / _GIB, mem_bytes / _MIB

    raw_xmx = int(0.55 * m_gib)
    if m_gib < 8.0:
        jvm_xmx_gib = _clamp(raw_xmx, 1, 31)
    elif m_gib < 128.0:
        jvm_xmx_gib = _clamp(raw_xmx, 4, 31)
    elif 32 <= raw_xmx < 46:
        jvm_xmx_gib = 31
    else:
        jvm_xmx_gib = _clamp(raw_xmx, 4, 64)

    effective_tmpfs_dir = tmpfs_dir if tmpfs_staging_bytes > 0 else None
    effective_tmpfs_bytes = max(0, int(tmpfs_staging_bytes)) if effective_tmpfs_dir else 0
    os_and_nonheap_reserve = (
        max(2 * _GIB, int(0.15 * mem_bytes)) if mem_bytes >= 8 * _GIB else int(0.25 * mem_bytes)
    )
    native_budget_bytes = max(
        0, mem_bytes - jvm_xmx_gib * _GIB - effective_tmpfs_bytes - os_and_nonheap_reserve
    )
    decompiler_pool_max = _clamp(min(cpus, int(0.40 * m_gib)), 4, 32)

    if disk_total_bytes > 0:
        disk_index_max_bytes = _clamp(int(disk_total_bytes * 0.35), 4 * _GIB, 200 * _GIB)
        disk_min_free_bytes = _clamp(int(disk_total_bytes * 0.08), 2 * _GIB, 32 * _GIB)
    else:
        disk_index_max_bytes, disk_min_free_bytes = 50 * _GIB, 10 * _GIB

    ghidra_buffer_mgr_mb = _clamp(int(jvm_xmx_gib * 1024 * 0.032), 64, 1536)
    ghidra_buffer_mgr_total_mb = _clamp(
        int(jvm_xmx_gib * 1024 * 0.18), max(256, ghidra_buffer_mgr_mb), 8192
    )

    return HardwareProfile(
        effective_cpus=cpus,
        memory_bytes=mem_bytes,
        jvm_xmx_gib=jvm_xmx_gib,
        jvm_xms_gib=1,
        jvm_gc="zgc",
        jvm_parallel_gc_threads=_clamp(cpus // 4, 2, 16),
        jvm_conc_gc_threads=_clamp(cpus // 10, 2, 8),
        ghidra_cpu_override=_clamp(cpus // 2, 2, 32),
        ghidra_buffer_mgr_mb=ghidra_buffer_mgr_mb,
        ghidra_buffer_mgr_total_mb=ghidra_buffer_mgr_total_mb,
        tool_workers=scale_tool_workers(cpus),
        analysis_workers=scale_analysis_workers(cpus),
        analysis_weight_budget=_clamp(min(int(0.75 * cpus), int(0.55 * m_gib)), 3, 48),
        native_budget_bytes=native_budget_bytes,
        decompiler_pool_max=decompiler_pool_max,
        decompiler_live_limit=max(
            1, min(cpus, int(native_budget_bytes // _DECOMPILER_PER_PROCESS_BYTES), 32)
        ),
        triage_decompile_workers=_clamp(min(decompiler_pool_max, cpus // 2), 2, 24),
        engine_threads=_clamp(cpus // 2, 2, 32),
        scan_threads=max(1, min(cpus, 16)),
        sqlite_mmap_bytes=_clamp(int(0.10 * mem_bytes), 256 * _MIB, 8 * _GIB),
        sqlite_ro_cache_kb=_clamp(int(1024 * m_gib), 16384, 65536),
        sqlite_build_cache_mb=_clamp(int(16 * m_gib), 128, 1536),
        sqlite_cache_mb=_clamp(int(m_mib * 0.02), 32, 512),
        sqlite_threads=max(1, min(cpus, 8)),
        sqlite_domain_builders=_clamp(cpus // 4, 1, 5),
        artifact_cache_max_mb=_clamp(int(0.08 * m_mib), 512, 8192),
        prewarm_workers=_clamp(cpus // 8, 1, 8),
        tmpfs_dir=effective_tmpfs_dir,
        tmpfs_staging_bytes=effective_tmpfs_bytes,
        disk_total_bytes=max(0, int(disk_total_bytes)),
        disk_free_bytes=max(0, int(disk_free_bytes)),
        disk_index_max_bytes=disk_index_max_bytes,
        disk_min_free_bytes=disk_min_free_bytes,
    )


def detect_hardware_profile(
    environ: Mapping[str, str] | None = None,
    storage_root: Path | None = None,
) -> HardwareProfile:
    """探测当前运行环境的真实硬件配额并返回 HardwareProfile。"""

    cpus = detect_effective_cpus()
    mem_bytes = detect_effective_memory_bytes()
    tmpfs_dir, tmpfs_staging_bytes = detect_tmpfs(memory_bytes=mem_bytes, environ=environ)
    disk_total_bytes, disk_free_bytes = _detect_disk_usage(storage_root)
    return build_hardware_profile(
        effective_cpus=cpus,
        memory_bytes=mem_bytes,
        tmpfs_dir=tmpfs_dir,
        tmpfs_staging_bytes=tmpfs_staging_bytes,
        disk_total_bytes=disk_total_bytes,
        disk_free_bytes=disk_free_bytes,
    )


@lru_cache(maxsize=1)
def current_hardware_profile() -> HardwareProfile:
    """返回缓存的默认 HardwareProfile。"""

    return detect_hardware_profile()
