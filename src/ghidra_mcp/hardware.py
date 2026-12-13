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
_MIB, _GIB = 1024 * 1024, 1024 * 1024 * 1024
_DECOMPILER_PER_PROCESS_BYTES, _CGROUP_UNLIMITED, _TMPFS_MIN_FREE_BYTES = 1200 * _MIB, 1 << 60, 512 * _MIB
_MOUNTINFO_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_SUMMARY_EXCLUDED = frozenset({"tmpfs_dir", "disk_total_bytes", "disk_free_bytes", "disk_index_max_bytes", "disk_min_free_bytes"})
def _clamp(value: int, low: int, high: int) -> int: return max(low, min(high, value))
def _read_text_quiet(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
def _cgroup_ancestors(root: Path, relpath: str) -> list[Path]:
    if not (cleaned := relpath.strip().lstrip("/")):
        return [root]
    cur, root_str, out = root / cleaned, str(root), []
    while True:
        out.append(cur)
        if str(cur) == root_str or cur.parent == cur:
            return out
        cur = cur.parent
def _parse_proc_cgroup(content: str) -> tuple[str | None, dict[str, str]]:
    v2_path: str | None = None
    v1_paths: dict[str, str] = {}
    for line in content.splitlines():
        if len(parts := line.strip().split(":", 2)) != 3:
            continue
        hid, ctrls, rel = parts
        if hid == "0" and not ctrls:
            v2_path = rel
        elif ctrls:
            for c in ctrls.split(","):
                if c := c.strip():
                    v1_paths[c] = rel
    return v2_path, v1_paths
def _detect_affinity_cpus() -> int:
    if hasattr(os, "sched_getaffinity"):
        try:
            if (count := len(os.sched_getaffinity(0))) > 0:
                return count
        except OSError:
            pass
    return max(1, os.cpu_count() or 1)
def _parse_cpu_ratio(quota_s: str, period_s: str) -> float | None:
    try:
        q, p = int(quota_s), int(period_s)
    except ValueError:
        return None
    return q / p if q > 0 and p > 0 else None
def _detect_cgroup_v2_cpu(cgroup_root: Path, v2_relpath: str) -> float | None:
    limits = [
        r for d in _cgroup_ancestors(cgroup_root, v2_relpath)
        if (t := _read_text_quiet(d / "cpu.max")) and len(tok := t.strip().split()) >= 2
        and tok[0] != "max" and (r := _parse_cpu_ratio(tok[0], tok[1])) is not None
    ]
    return min(limits) if limits else None
def _detect_cgroup_v1_cpu(cgroup_root: Path, v1_relpath: str) -> float | None:
    limits = [
        r for sub in ("cpu", "cpu,cpuacct") if (sr := cgroup_root / sub).exists()
        for d in _cgroup_ancestors(sr, v1_relpath)
        if (q := _read_text_quiet(d / "cpu.cfs_quota_us")) and (p := _read_text_quiet(d / "cpu.cfs_period_us"))
        and (r := _parse_cpu_ratio(q.strip(), p.strip())) is not None
    ]
    return min(limits) if limits else None
def detect_effective_cpus(*, proc_cgroup_path: Path = Path("/proc/self/cgroup"), cgroup_root: Path = Path("/sys/fs/cgroup")) -> int:
    cands: list[float] = [float(_detect_affinity_cpus())]
    if text := _read_text_quiet(proc_cgroup_path):
        v2_p, v1_p = _parse_proc_cgroup(text)
        if v2_p is not None and (v2 := _detect_cgroup_v2_cpu(cgroup_root, v2_p)) is not None:
            cands.append(v2)
        if "cpu" in v1_p and (v1 := _detect_cgroup_v1_cpu(cgroup_root, v1_p["cpu"])) is not None:
            cands.append(v1)
    return max(1, int(math.floor(min(cands) + 1e-6)))
def _detect_host_memory_bytes(proc_meminfo_path: Path = Path("/proc/meminfo")) -> int:
    if meminfo := _read_text_quiet(proc_meminfo_path):
        for line in meminfo.splitlines():
            if line.startswith("MemTotal:"):
                try:
                    if len(tok := line.split()) >= 2 and (kb := int(tok[1])) > 0:
                        return kb * 1024
                except ValueError:
                    pass
                break
    if hasattr(os, "sysconf"):
        try:
            ps, pp = int(os.sysconf("SC_PAGE_SIZE")), int(os.sysconf("SC_PHYS_PAGES"))
            if ps > 0 and pp > 0:
                return ps * pp
        except (OSError, ValueError):
            pass
    return 16 * _GIB
def _parse_cgroup_memory_limit(text: str | None) -> int | None:
    if not (s := (text.strip() if text else "")) or s == "max":
        return None
    try:
        v = int(s)
    except ValueError:
        return None
    return v if 0 < v < _CGROUP_UNLIMITED else None
def _detect_cgroup_v2_memory(cgroup_root: Path, v2_relpath: str) -> int | None:
    limits = [
        lim for d in _cgroup_ancestors(cgroup_root, v2_relpath) for fn in ("memory.max", "memory.high")
        if (lim := _parse_cgroup_memory_limit(_read_text_quiet(d / fn))) is not None
    ]
    return min(limits) if limits else None
def _detect_cgroup_v1_memory(cgroup_root: Path, v1_relpath: str) -> int | None:
    if not (mem_root := cgroup_root / "memory").exists():
        return None
    limits: list[int] = []
    for d in _cgroup_ancestors(mem_root, v1_relpath):
        if (lim := _parse_cgroup_memory_limit(_read_text_quiet(d / "memory.limit_in_bytes"))) is not None:
            limits.append(lim)
        if stat := _read_text_quiet(d / "memory.stat"):
            for line in stat.splitlines():
                if line.startswith("hierarchical_memory_limit "):
                    if (hl := _parse_cgroup_memory_limit(line.partition(" ")[2])) is not None:
                        limits.append(hl)
                    break
    return min(limits) if limits else None
def detect_effective_memory_bytes(*, proc_meminfo_path: Path = Path("/proc/meminfo"), proc_cgroup_path: Path = Path("/proc/self/cgroup"), cgroup_root: Path = Path("/sys/fs/cgroup")) -> int:
    cands = [_detect_host_memory_bytes(proc_meminfo_path)]
    if text := _read_text_quiet(proc_cgroup_path):
        v2_p, v1_p = _parse_proc_cgroup(text)
        if v2_p is not None and (v2 := _detect_cgroup_v2_memory(cgroup_root, v2_p)) is not None:
            cands.append(v2)
        if "memory" in v1_p and (v1 := _detect_cgroup_v1_memory(cgroup_root, v1_p["memory"])) is not None:
            cands.append(v1)
    return max(1, min(cands))
def _parse_mountinfo_fstypes(mountinfo_text: str) -> list[tuple[str, str]]:
    mounts: list[tuple[str, str]] = []
    for line in mountinfo_text.splitlines():
        left, sep, right = line.partition(" - ")
        if sep and len(lp := left.split()) >= 5 and (rp := right.split()):
            mounts.append((_MOUNTINFO_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), lp[4]), rp[0]))
    return mounts
def _fstype_for_path(path_str: str, mounts: list[tuple[str, str]]) -> str | None:
    norm, best_len, best_fs = os.path.normpath(path_str), -1, None
    for mp_raw, fs in mounts:
        mp = os.path.normpath(mp_raw)
        if (norm == mp or mp == "/" or norm.startswith(mp + "/")) and len(mp) > best_len:
            best_len, best_fs = len(mp), fs
    return best_fs
def compute_tmpfs_staging_bytes(free_tmpfs_bytes: int, memory_bytes: int) -> int:
    return 0 if free_tmpfs_bytes < _TMPFS_MIN_FREE_BYTES else min(int(0.60 * free_tmpfs_bytes), int(0.14 * memory_bytes))
def detect_tmpfs(*, memory_bytes: int, environ: Mapping[str, str] | None = None, mountinfo_path: Path = Path("/proc/self/mountinfo")) -> tuple[Path | None, int]:
    mounts = _parse_mountinfo_fstypes(text) if (text := _read_text_quiet(mountinfo_path)) else []
    if not mounts:
        return None, 0
    configured = ((os.environ if environ is None else environ).get("GHIDRA_MCP_TMPFS_DIR") or "").strip()
    for cand in dict.fromkeys(([configured] if configured else []) + ["/dev/shm", "/tmp"]):
        p = Path(cand)
        if not p.is_dir() or not os.access(p, os.W_OK):
            continue
        try:
            resolved = str(p.resolve())
        except OSError:
            resolved = str(p)
        if _fstype_for_path(resolved, mounts) != "tmpfs":
            continue
        try:
            st = os.statvfs(p)
        except OSError:
            continue
        free_b = int(st.f_bavail * st.f_frsize)
        if (budget := compute_tmpfs_staging_bytes(free_b, memory_bytes)) > 0:
            return p, budget
        _LOGGER.info("检测到 tmpfs %s 仅剩 %.0f MiB（< 512 MiB），自动回退至磁盘暂存；建议容器配置 --shm-size=%dg", p, free_b / _MIB, max(2, int(round(0.20 * (memory_bytes / _GIB)))))
    return None, 0
def _detect_disk_usage(storage_root: Path | None) -> tuple[int, int]:
    if storage_root is None:
        return 0, 0
    probe = storage_root
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    try:
        u = shutil.disk_usage(probe)
        return int(u.total), int(u.free)
    except OSError:
        return 0, 0
def scale_tool_workers(effective_cpus: int) -> int: return _clamp(int(0.75 * max(1, effective_cpus)), 6, 48)
def scale_analysis_workers(effective_cpus: int) -> int: return _clamp(max(1, effective_cpus) // 2, 2, 32)

@dataclass(frozen=True, slots=True)
class HardwareProfile:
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
    def memory_gib(self) -> float: return self.memory_bytes / _GIB
    @property
    def disk_index_max_gb(self) -> int: return max(1, self.disk_index_max_bytes // _GIB)
    @property
    def disk_min_free_gb(self) -> int: return max(1, self.disk_min_free_bytes // _GIB)
    def effective_analysis_weight(self, size_mb: float) -> int:
        return min(1 if size_mb < 20 else (3 if size_mb < 80 else (8 if size_mb < 180 else 20)), self.analysis_weight_budget)
    def jvm_extra_args(self) -> tuple[str, ...]:
        gc = (
            ["-XX:+UseG1GC", "-XX:MaxGCPauseMillis=100", "-XX:G1HeapRegionSize=16m", "-XX:G1PeriodicGCInterval=60000", f"-XX:ParallelGCThreads={self.jvm_parallel_gc_threads}"]
            if self.jvm_gc == "g1"
            else ["-XX:+UseZGC", "-XX:ZUncommitDelay=30", f"-XX:ParallelGCThreads={self.jvm_parallel_gc_threads}", f"-XX:ConcGCThreads={self.jvm_conc_gc_threads}"]
        )
        args = [
            f"-Xms{self.jvm_xms_gib}g", "-XX:+UseCompactObjectHeaders", *gc,
            f"-XX:ActiveProcessorCount={self.effective_cpus}", f"-Dcpu.core.override={self.ghidra_cpu_override}",
            f"-Dghidra.mcp.db.cache.mb={self.ghidra_buffer_mgr_mb}", f"-Dghidra.mcp.db.cache.total.mb={self.ghidra_buffer_mgr_total_mb}",
            "-Dghidra.mcp.db.checkpoints=2",
            *([f"-Djava.io.tmpdir={self.tmpfs_dir}"] if self.tmpfs_dir is not None and self.tmpfs_staging_bytes > 0 else []),
        ]
        return tuple(args)
    def summary(self) -> dict[str, object]:
        return {
            **{f.name: getattr(self, f.name) for f in fields(self) if f.name not in _SUMMARY_EXCLUDED},
            "memory_gib": round(self.memory_gib, 2), "native_budget_gib": round(self.native_budget_bytes / _GIB, 2),
            "tmpfs_enabled": self.tmpfs_dir is not None and self.tmpfs_staging_bytes > 0,
            "tmpfs_staging_mb": self.tmpfs_staging_bytes // _MIB,
            "disk_index_max_gb": self.disk_index_max_gb, "disk_min_free_gb": self.disk_min_free_gb,
        }
def build_hardware_profile(
    *, effective_cpus: int, memory_bytes: int, tmpfs_dir: Path | None = None,
    tmpfs_staging_bytes: int = 0, disk_total_bytes: int = 0, disk_free_bytes: int = 0,
) -> HardwareProfile:
    cpus, mem_b = max(1, int(effective_cpus)), max(1, int(memory_bytes))
    m_gib, m_mib = mem_b / _GIB, mem_b / _MIB
    raw_xmx = int(0.55 * m_gib)
    jvm_xmx = _clamp(raw_xmx, 1, 31) if m_gib < 8.0 else (_clamp(raw_xmx, 4, 31) if m_gib < 128.0 else (31 if 32 <= raw_xmx < 46 else _clamp(raw_xmx, 4, 64)))
    eff_tdir = tmpfs_dir if tmpfs_staging_bytes > 0 else None
    eff_tb = max(0, int(tmpfs_staging_bytes)) if eff_tdir else 0
    reserve = max(2 * _GIB, int(0.15 * mem_b)) if mem_b >= 8 * _GIB else int(0.25 * mem_b)
    nat_b = max(0, mem_b - jvm_xmx * _GIB - eff_tb - reserve)
    dmax = _clamp(min(cpus, int(0.40 * m_gib)), 4, 32)
    d_idx, d_min = (_clamp(int(disk_total_bytes * 0.35), 4 * _GIB, 200 * _GIB), _clamp(int(disk_total_bytes * 0.08), 2 * _GIB, 32 * _GIB)) if disk_total_bytes > 0 else (50 * _GIB, 10 * _GIB)
    buf_mb = _clamp(int(jvm_xmx * 1024 * 0.032), 64, 1536)
    return HardwareProfile(
        cpus, mem_b, jvm_xmx, 1, "zgc", _clamp(cpus // 4, 2, 16), _clamp(cpus // 10, 2, 8), _clamp(cpus // 2, 2, 32),
        buf_mb, _clamp(int(jvm_xmx * 1024 * 0.18), max(256, buf_mb), 8192),
        scale_tool_workers(cpus), scale_analysis_workers(cpus), _clamp(min(int(0.75 * cpus), int(0.55 * m_gib)), 3, 48),
        nat_b, dmax, max(1, min(cpus, int(nat_b // _DECOMPILER_PER_PROCESS_BYTES), 32)), _clamp(min(dmax, cpus // 2), 2, 24),
        _clamp(cpus // 2, 2, 32), max(1, min(cpus, 16)), _clamp(int(0.10 * mem_b), 256 * _MIB, 8 * _GIB),
        _clamp(int(1024 * m_gib), 16384, 65536), _clamp(int(16 * m_gib), 128, 1536), _clamp(int(m_mib * 0.02), 32, 512),
        max(1, min(cpus, 8)), _clamp(cpus // 4, 1, 5), _clamp(int(0.08 * m_mib), 512, 8192), _clamp(cpus // 8, 1, 8),
        eff_tdir, eff_tb, max(0, int(disk_total_bytes)), max(0, int(disk_free_bytes)), d_idx, d_min,
    )
def detect_hardware_profile(environ: Mapping[str, str] | None = None, storage_root: Path | None = None) -> HardwareProfile:
    cpus, mem_b = detect_effective_cpus(), detect_effective_memory_bytes()
    tdir, tb = detect_tmpfs(memory_bytes=mem_b, environ=environ)
    dt, df = _detect_disk_usage(storage_root)
    return build_hardware_profile(effective_cpus=cpus, memory_bytes=mem_b, tmpfs_dir=tdir, tmpfs_staging_bytes=tb, disk_total_bytes=dt, disk_free_bytes=df)
@lru_cache(maxsize=1)
def current_hardware_profile() -> HardwareProfile: return detect_hardware_profile()
