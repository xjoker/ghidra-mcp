from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024


def test_tier_s_4c_16g_profile() -> None:
    from ghidra_mcp.hardware import build_hardware_profile, compute_tmpfs_staging_bytes

    mem = 16 * _GIB
    staging = compute_tmpfs_staging_bytes(2 * _GIB, mem)
    profile = build_hardware_profile(
        effective_cpus=4,
        memory_bytes=mem,
        tmpfs_dir=Path("/dev/shm"),
        tmpfs_staging_bytes=staging,
    )

    assert profile.effective_cpus == 4
    assert profile.jvm_xmx_gib == 8
    assert profile.jvm_xms_gib == 1
    assert profile.jvm_gc == "zgc"
    assert profile.jvm_parallel_gc_threads == 2
    assert profile.ghidra_cpu_override == 2
    assert profile.ghidra_buffer_mgr_mb == 262
    assert profile.tool_workers == 6
    assert profile.analysis_workers == 2
    assert profile.analysis_weight_budget == 3
    assert profile.decompiler_pool_max == 4
    assert profile.triage_decompile_workers == 2
    assert profile.engine_threads == 2
    assert profile.sqlite_mmap_bytes == int(0.10 * mem)
    assert profile.sqlite_ro_cache_kb == 16384
    assert profile.sqlite_build_cache_mb == 256
    assert profile.sqlite_cache_mb == 327
    assert profile.sqlite_threads == 4
    assert profile.scan_threads == 4
    assert profile.artifact_cache_max_mb == 1310
    assert profile.prewarm_workers == 1
    assert profile.tmpfs_staging_bytes == int(0.60 * 2 * _GIB)
    assert profile.effective_analysis_weight(382) == 3

    args = profile.jvm_extra_args()
    assert "-Xms1g" in args
    assert "-XX:+UseZGC" in args
    assert "-XX:ZUncommitDelay=30" in args
    assert "-XX:+UseCompactObjectHeaders" in args
    assert "-XX:ParallelGCThreads=2" in args
    assert "-XX:+AlwaysPreTouch" not in args
    assert "-XX:ActiveProcessorCount=4" in args
    assert "-Dcpu.core.override=2" in args
    assert "-Dghidra.mcp.db.cache.mb=262" in args
    assert "-Djava.io.tmpdir=/dev/shm" in args


def test_tier_m_16c_32g_profile() -> None:
    from ghidra_mcp.hardware import build_hardware_profile, compute_tmpfs_staging_bytes

    mem = 32 * _GIB
    staging = compute_tmpfs_staging_bytes(6 * _GIB, mem)
    profile = build_hardware_profile(
        effective_cpus=16,
        memory_bytes=mem,
        tmpfs_dir=Path("/dev/shm"),
        tmpfs_staging_bytes=staging,
    )

    assert profile.jvm_xmx_gib == 17
    assert profile.jvm_xms_gib == 1
    assert profile.jvm_gc == "zgc"
    assert profile.jvm_parallel_gc_threads == 4
    assert profile.ghidra_cpu_override == 8
    assert profile.ghidra_buffer_mgr_mb == 557
    assert profile.tool_workers == 12
    assert profile.analysis_workers == 8
    assert profile.analysis_weight_budget == 12
    assert profile.decompiler_pool_max == 12
    assert profile.triage_decompile_workers == 8
    assert profile.engine_threads == 8
    assert profile.sqlite_mmap_bytes == int(0.10 * mem)
    assert profile.sqlite_ro_cache_kb == 32768
    assert profile.sqlite_build_cache_mb == 512
    assert profile.sqlite_cache_mb == 512
    assert profile.sqlite_threads == 8
    assert profile.scan_threads == 16
    assert profile.artifact_cache_max_mb == 2621
    assert profile.prewarm_workers == 2
    assert profile.tmpfs_staging_bytes == int(0.60 * 6 * _GIB)

    args = profile.jvm_extra_args()
    assert "-Xms1g" in args
    assert "-XX:+AlwaysPreTouch" not in args
    assert "-XX:+UseZGC" in args
    assert "-XX:ZUncommitDelay=30" in args
    assert "-XX:+UseCompactObjectHeaders" in args
    assert "-XX:ParallelGCThreads=4" in args


def test_32c_64g_clamps_to_31g_avoiding_compressed_oops_dead_zone() -> None:
    from ghidra_mcp.hardware import build_hardware_profile

    profile = build_hardware_profile(effective_cpus=32, memory_bytes=64 * _GIB)

    # int(0.55 * 64) == 35, which falls in [32, 46) -> clamped to 31g with Generational ZGC
    assert profile.jvm_xmx_gib == 31
    assert profile.jvm_xms_gib == 1
    assert profile.jvm_gc == "zgc"
    assert profile.jvm_parallel_gc_threads == 8
    assert profile.tool_workers == 24
    assert profile.analysis_workers == 16
    assert profile.analysis_weight_budget == 24
    assert profile.decompiler_pool_max == 25
    assert profile.triage_decompile_workers == 16
    assert profile.engine_threads == 16
    assert "-XX:+UseZGC" in profile.jvm_extra_args()
    assert "-XX:ZUncommitDelay=30" in profile.jvm_extra_args()
    assert "-XX:+AlwaysPreTouch" not in profile.jvm_extra_args()
    assert "-XX:+UseG1GC" not in profile.jvm_extra_args()


def test_tier_xl_64c_88g_profile_uses_generational_zgc_without_idle_rss_lockin() -> None:
    from ghidra_mcp.hardware import build_hardware_profile, compute_tmpfs_staging_bytes

    mem = 88 * _GIB
    staging = compute_tmpfs_staging_bytes(20 * _GIB, mem)
    profile = build_hardware_profile(
        effective_cpus=64,
        memory_bytes=mem,
        tmpfs_dir=Path("/dev/shm"),
        tmpfs_staging_bytes=staging,
    )

    assert profile.jvm_xmx_gib == 31
    assert profile.jvm_xms_gib == 1
    assert profile.jvm_gc == "zgc"
    assert profile.jvm_parallel_gc_threads == 16
    assert profile.jvm_conc_gc_threads == 6
    assert profile.ghidra_cpu_override == 32
    assert profile.ghidra_buffer_mgr_mb == 1015
    assert profile.tool_workers == 48
    assert profile.analysis_workers == 32
    assert profile.analysis_weight_budget == 48
    assert profile.decompiler_pool_max == 32
    assert profile.triage_decompile_workers == 24
    assert profile.engine_threads == 32
    assert profile.sqlite_mmap_bytes == 8 * _GIB
    assert profile.sqlite_ro_cache_kb == 65536
    assert profile.sqlite_build_cache_mb == 1408
    assert profile.sqlite_cache_mb == 512
    assert profile.sqlite_threads == 8
    assert profile.scan_threads == 16
    assert profile.sqlite_domain_builders == 5
    assert profile.artifact_cache_max_mb == 7208
    assert profile.prewarm_workers == 8
    assert profile.tmpfs_staging_bytes == int(0.60 * 20 * _GIB)

    args = profile.jvm_extra_args()
    assert "-Xms1g" in args
    assert "-XX:+AlwaysPreTouch" not in args
    assert "-XX:+UseZGC" in args
    assert "-XX:ZUncommitDelay=30" in args
    assert "-XX:+UseCompactObjectHeaders" in args
    assert "-XX:+UseG1GC" not in args
    assert "-XX:ParallelGCThreads=16" in args
    assert "-XX:ActiveProcessorCount=64" in args


def test_tier_xxl_64c_128g_profile_uses_zgc() -> None:
    from ghidra_mcp.hardware import build_hardware_profile

    profile = build_hardware_profile(
        effective_cpus=64,
        memory_bytes=128 * _GIB,
        tmpfs_dir=Path("/dev/shm"),
        tmpfs_staging_bytes=12 * _GIB,
    )
    assert profile.jvm_xmx_gib == 64
    assert profile.jvm_gc == "zgc"
    args = profile.jvm_extra_args()
    assert "-XX:+UseZGC" in args
    assert "-XX:+UseG1GC" not in args
    assert "-Dcpu.core.override=32" in args
    assert "-Dghidra.mcp.db.cache.mb=1536" in args
    assert "-Djava.io.tmpdir=/dev/shm" in args


def test_64m_tmpfs_falls_back_to_zero_and_omits_java_tmpdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import hardware

    shm_dir = tmp_path / "shm"
    shm_dir.mkdir()
    resolved_shm = shm_dir.resolve()
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        f"31 20 0:25 / {resolved_shm} rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k\n"
        "32 20 0:26 / /tmp rw - overlay overlay rw\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        hardware.os,
        "statvfs",
        lambda _p: SimpleNamespace(f_bavail=64 * 256, f_frsize=4096),  # 64 MiB
    )

    tmpfs_dir, staging_bytes = hardware.detect_tmpfs(
        memory_bytes=16 * _GIB,
        environ={"GHIDRA_MCP_TMPFS_DIR": str(shm_dir)},
        mountinfo_path=mountinfo,
    )
    assert tmpfs_dir is None
    assert staging_bytes == 0

    profile = hardware.build_hardware_profile(
        effective_cpus=4,
        memory_bytes=16 * _GIB,
        tmpfs_dir=shm_dir,
        tmpfs_staging_bytes=0,
    )
    assert profile.tmpfs_dir is None
    assert profile.tmpfs_staging_bytes == 0
    assert not any(arg.startswith("-Djava.io.tmpdir=") for arg in profile.jvm_extra_args())
    assert profile.summary()["tmpfs_enabled"] is False


def test_tmpfs_double_clamped_by_memory_limit_and_rejects_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import hardware

    overlay_dir = tmp_path / "overlay_tmp"
    overlay_dir.mkdir()
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        f"31 20 0:25 / {overlay_dir.resolve()} rw - overlay overlay rw\n",
        encoding="utf-8",
    )
    tmpfs_dir, staging = hardware.detect_tmpfs(
        memory_bytes=16 * _GIB,
        environ={"GHIDRA_MCP_TMPFS_DIR": str(overlay_dir)},
        mountinfo_path=mountinfo,
    )
    assert tmpfs_dir is None
    assert staging == 0

    # 128 GiB host tmpfs inside a 16 GiB container must be clamped to 0.14 * 16 GiB
    assert hardware.compute_tmpfs_staging_bytes(128 * _GIB, 16 * _GIB) == int(0.14 * 16 * _GIB)


def test_cgroup_v2_ancestor_cpu_and_memory_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import hardware

    cgroup_root = tmp_path / "cgroup"
    parent_dir = cgroup_root / "machine.slice"
    leaf_dir = parent_dir / "container.scope"
    leaf_dir.mkdir(parents=True)

    # Leaf has "max", parent caps CPU to 6.5 cores and memory.high to 20 GiB (< 32 GiB memory.max)
    (leaf_dir / "cpu.max").write_text("max 100000\n", encoding="utf-8")
    (parent_dir / "cpu.max").write_text("650000 100000\n", encoding="utf-8")
    (leaf_dir / "memory.max").write_text("max\n", encoding="utf-8")
    (parent_dir / "memory.max").write_text(f"{32 * _GIB}\n", encoding="utf-8")
    (parent_dir / "memory.high").write_text(f"{20 * _GIB}\n", encoding="utf-8")

    proc_cgroup = tmp_path / "proc_cgroup"
    proc_cgroup.write_text("0::/machine.slice/container.scope\n", encoding="utf-8")
    proc_meminfo = tmp_path / "meminfo"
    proc_meminfo.write_text(f"MemTotal:       {128 * 1024 * 1024} kB\n", encoding="utf-8")

    monkeypatch.setattr(hardware, "_detect_affinity_cpus", lambda: 64)

    cpus = hardware.detect_effective_cpus(proc_cgroup_path=proc_cgroup, cgroup_root=cgroup_root)
    mem = hardware.detect_effective_memory_bytes(
        proc_meminfo_path=proc_meminfo,
        proc_cgroup_path=proc_cgroup,
        cgroup_root=cgroup_root,
    )
    assert cpus == 6
    assert mem == 20 * _GIB


def test_cgroup_v1_cpu_and_memory_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import hardware

    cgroup_root = tmp_path / "cgroup"
    cpu_dir = cgroup_root / "cpu" / "docker" / "abc"
    mem_dir = cgroup_root / "memory" / "docker" / "abc"
    cpu_dir.mkdir(parents=True)
    mem_dir.mkdir(parents=True)

    (cpu_dir / "cpu.cfs_quota_us").write_text("1200000\n", encoding="utf-8")
    (cpu_dir / "cpu.cfs_period_us").write_text("100000\n", encoding="utf-8")
    # limit_in_bytes is sentinel >= 2**60; hierarchical_memory_limit enforces 24 GiB
    (mem_dir / "memory.limit_in_bytes").write_text(f"{1 << 62}\n", encoding="utf-8")
    (mem_dir / "memory.stat").write_text(
        f"cache 1024\nhierarchical_memory_limit {24 * _GIB}\n", encoding="utf-8"
    )

    proc_cgroup = tmp_path / "proc_cgroup"
    proc_cgroup.write_text(
        "4:cpu,cpuacct:/docker/abc\n6:memory:/docker/abc\n", encoding="utf-8"
    )
    proc_meminfo = tmp_path / "meminfo"
    proc_meminfo.write_text(f"MemTotal:       {128 * 1024 * 1024} kB\n", encoding="utf-8")

    monkeypatch.setattr(hardware, "_detect_affinity_cpus", lambda: 64)

    cpus = hardware.detect_effective_cpus(proc_cgroup_path=proc_cgroup, cgroup_root=cgroup_root)
    mem = hardware.detect_effective_memory_bytes(
        proc_meminfo_path=proc_meminfo,
        proc_cgroup_path=proc_cgroup,
        cgroup_root=cgroup_root,
    )
    assert cpus == 12
    assert mem == 24 * _GIB


def test_cache_limits_from_env_uses_hardware_defaults_and_honors_env_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import cache_policy
    from ghidra_mcp.hardware import build_hardware_profile

    profile = build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB)
    monkeypatch.setattr(cache_policy, "detect_hardware_profile", lambda: profile)
    for key in (
        "GHIDRA_MCP_DECOMPILER_POOL_MAX",
        "GHIDRA_MCP_CACHE_MAX_MB",
        "GHIDRA_MCP_INDEX_MAX_GB",
        "GHIDRA_MCP_DISK_MIN_FREE_GB",
    ):
        monkeypatch.delenv(key, raising=False)

    defaults = cache_policy.CacheLimits.from_env()
    assert defaults.decompiler_pool_max == 32
    assert defaults.artifact_cache_max_mb == 7208
    assert defaults.disk_index_max_gb == profile.disk_index_max_gb
    assert defaults.disk_min_free_gb == profile.disk_min_free_gb

    monkeypatch.setenv("GHIDRA_MCP_DECOMPILER_POOL_MAX", "7")
    monkeypatch.setenv("GHIDRA_MCP_CACHE_MAX_MB", "1024")
    overridden = cache_policy.CacheLimits.from_env()
    assert overridden.decompiler_pool_max == 7
    assert overridden.artifact_cache_max_mb == 1024


def test_triage_run_parallel_snippets_uses_hardware_default_workers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import hardware, triage_plugin

    observed_max_workers: list[int] = []
    real_executor = triage_plugin.ThreadPoolExecutor

    class RecordingExecutor(real_executor):
        def __init__(self, *args: object, **kwargs: object) -> None:
            if "max_workers" in kwargs and isinstance(kwargs["max_workers"], int):
                observed_max_workers.append(kwargs["max_workers"])
            super().__init__(*args, **kwargs)  # type: ignore[arg-type]

    profile = hardware.build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB)
    monkeypatch.setattr(hardware, "current_hardware_profile", lambda: profile)
    monkeypatch.setattr(triage_plugin, "ThreadPoolExecutor", RecordingExecutor)

    items = [{"address": f"0x{i:x}"} for i in range(25)]
    out = triage_plugin.run_parallel_snippets(
        lambda **kw: {"c": f"fn({kw['address']})"},
        "prog",
        items,
        max_targets=25,
    )
    assert len(out) == 25
    assert observed_max_workers[-1] == 24

    triage_plugin.run_parallel_snippets(
        lambda **kw: {"c": f"fn({kw['address']})"},
        "prog",
        items,
        max_targets=25,
        max_workers=5,
    )
    assert observed_max_workers[-1] == 5


def test_service_exposes_hardware_summary_and_passes_jvm_extra_args_when_supported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghidra_mcp import service
    from ghidra_mcp.config import Settings
    from ghidra_mcp.hardware import build_hardware_profile

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    storage_root = tmp_path / "projects"

    profile = build_hardware_profile(effective_cpus=16, memory_bytes=32 * _GIB)
    monkeypatch.setattr(service, "detect_hardware_profile", lambda storage_root=None: profile)

    captured_runtime: dict[str, object] = {}
    captured_provider: list[object] = []

    class FakeRuntimeWithExtra:
        def __init__(
            self,
            install_dir: Path,
            *,
            pyghidra_module: object = None,
            analysis_timeout_seconds: int = 3600,
            jvm_max_heap: str = "70%",
            jvm_extra_args: tuple[str, ...] = (),
        ) -> None:
            self.install_dir = install_dir
            captured_runtime["jvm_max_heap"] = jvm_max_heap
            captured_runtime["jvm_extra_args"] = jvm_extra_args

    real_create_mcp_app = service.create_mcp_app

    def fake_create_mcp_app(*args: object, **kwargs: object) -> object:
        captured_provider.append(kwargs.get("cache_stats_provider"))
        return real_create_mcp_app(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(service, "GhidraRuntime", FakeRuntimeWithExtra)
    monkeypatch.setattr(service, "create_mcp_app", fake_create_mcp_app)

    settings = Settings(
        install_dir=install_dir,
        storage_root=storage_root,
        public_url="https://mcp.example",
        auth_token="test-token-0123456789012345678901",
    )
    svc = service.create_service(settings)
    try:
        assert captured_runtime["jvm_max_heap"] == f"{profile.jvm_xmx_gib}g"
        assert captured_runtime["jvm_extra_args"] == profile.jvm_extra_args()
        provider = captured_provider[-1]
        assert callable(provider)
        stats = provider()
        assert isinstance(stats, dict)
        assert stats["hardware"] == profile.summary()
    finally:
        svc.shutdown()


def test_weighted_semaphore_backfills_small_job_past_queued_giant() -> None:
    import threading
    import time

    from ghidra_mcp.concurrency import WeightedAnalysisSemaphore

    sem = WeightedAnalysisSemaphore(30)
    giant1_acquired = threading.Event()
    giant1_release = threading.Event()
    giant2_queued = threading.Event()
    giant2_acquired = threading.Event()
    small_acquired = threading.Event()
    small_finished = threading.Event()

    def run_giant1() -> None:
        with sem.acquire(20):
            giant1_acquired.set()
            giant1_release.wait(2)

    def run_giant2() -> None:
        giant2_queued.set()
        with sem.acquire(20):
            giant2_acquired.set()

    def run_small() -> None:
        with sem.acquire(3):
            small_acquired.set()
            time.sleep(0.02)
        small_finished.set()

    t1 = threading.Thread(target=run_giant1)
    t2 = threading.Thread(target=run_giant2)
    t3 = threading.Thread(target=run_small)
    t1.start()
    assert giant1_acquired.wait(1)
    t2.start()
    assert giant2_queued.wait(1)
    time.sleep(0.05)  # ensure giant2 is waiting at the head of _waiters
    assert not giant2_acquired.is_set()

    # Small job (weight=3) must backfill immediately while giant1 holds 20 and giant2 waits for 20
    t3.start()
    assert small_acquired.wait(1), "small job was head-of-line blocked by queued giant"
    assert small_finished.wait(1)
    assert not giant2_acquired.is_set()

    # Release giant1 -> giant2 now proceeds
    giant1_release.set()
    assert giant2_acquired.wait(1)
    t1.join(1)
    t2.join(1)
    t3.join(1)


def test_hardware_profile_adaptive_fields_scale_from_2c_8g_to_64c_88g() -> None:
    from ghidra_mcp.hardware import build_hardware_profile

    tiny = build_hardware_profile(effective_cpus=1, memory_bytes=2 * _GIB)
    assert tiny.scan_threads == 1
    assert tiny.sqlite_threads == 1
    assert tiny.sqlite_cache_mb == 40
    assert tiny.decompiler_live_limit == 1

    small = build_hardware_profile(effective_cpus=2, memory_bytes=8 * _GIB)
    assert small.jvm_xmx_gib == 4
    assert small.scan_threads == 2
    assert small.sqlite_threads == 2
    assert small.sqlite_cache_mb == 163
    # 2-core / 8 GiB must not be forced to spawn 2 decompiler processes
    assert small.decompiler_live_limit == 1

    mid = build_hardware_profile(effective_cpus=4, memory_bytes=16 * _GIB)
    assert mid.scan_threads == 4
    assert mid.sqlite_threads == 4
    assert mid.sqlite_cache_mb == 327
    assert mid.decompiler_live_limit == 4

    large = build_hardware_profile(effective_cpus=16, memory_bytes=32 * _GIB)
    assert large.scan_threads == 16
    assert large.sqlite_threads == 8
    assert large.sqlite_cache_mb == 512
    assert large.decompiler_live_limit == 8

    xl = build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB)
    assert xl.scan_threads == 16
    assert xl.sqlite_threads == 8
    assert xl.sqlite_cache_mb == 512
    assert xl.decompiler_live_limit == 32
    summary = xl.summary()
    assert summary["scan_threads"] == 16
    assert summary["sqlite_cache_mb"] == 512
    assert summary["decompiler_live_limit"] == 32
    assert summary["native_budget_bytes"] == xl.native_budget_bytes


def test_jvm_max_heap_unification_honors_profile_and_user_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import config
    from ghidra_mcp.hardware import build_hardware_profile

    profile_88g = build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB)
    monkeypatch.setattr(config, "detect_hardware_profile", lambda: profile_88g)

    # Default "auto" resolves to HardwareProfile.jvm_xmx_gib (31g on 88 GiB, not 70%)
    assert config.jvm_heap_argument("auto") == "-Xmx31g"
    assert config.resolve_jvm_max_heap("auto", profile=profile_88g, environ={}) == "31g"

    # JAVA_TOOL_OPTIONS overrides "auto"
    assert (
        config.resolve_jvm_max_heap(
            "auto",
            profile=profile_88g,
            environ={"JAVA_TOOL_OPTIONS": "-XX:+UseG1GC -Xmx40g"},
        )
        == "40g"
    )
    assert (
        config.resolve_jvm_max_heap(
            "auto",
            profile=profile_88g,
            environ={"JAVA_TOOL_OPTIONS": "-XX:MaxRAMPercentage=55"},
        )
        == "55%"
    )

    # Explicit GHIDRA_MCP_JVM_MAX_HEAP takes precedence over both profile and JAVA_TOOL_OPTIONS
    assert (
        config.resolve_jvm_max_heap(
            "24g",
            profile=profile_88g,
            environ={"JAVA_TOOL_OPTIONS": "-Xmx40g"},
        )
        == "24g"
    )
    assert (
        config.resolve_jvm_max_heap(
            "60%",
            profile=profile_88g,
            environ={"JAVA_TOOL_OPTIONS": "-Xmx40g"},
        )
        == "60%"
    )


def test_global_decompiler_pool_enforces_total_live_cap_across_checkout_and_idle() -> None:
    import threading

    from ghidra_mcp.cache_policy import GlobalDecompilerPool

    class _D:
        def __init__(self, tag: str) -> None:
            self.tag = tag
            self.disposed = False

        def dispose(self) -> None:
            self.disposed = True

    pool = GlobalDecompilerPool(max_total=2, idle_seconds=60.0)
    d1, d2 = _D("d1"), _D("d2")

    # Checkout 2 misses -> consumes both live slots
    assert pool.checkout("p1", None) is None
    assert pool.checkout("p2", None) is None
    assert pool.stats()["in_use"] == 2
    assert pool.stats()["live"] == 2

    # 3rd checkout blocks while 2 are live; times out if nobody releases
    with pytest.raises(TimeoutError):
        pool.checkout("p3", None, timeout=0.05)

    # Start a waiter on p3; once p1 checks in d1, p3 evicts idle d1 and gets a slot
    waiter_result: list[object] = []
    waiter_started = threading.Event()

    def _wait_p3() -> None:
        waiter_started.set()
        waiter_result.append(pool.checkout("p3", None, timeout=2.0))

    t = threading.Thread(target=_wait_p3)
    t.start()
    assert waiter_started.wait(1.0)
    pool.checkin("p1", None, d1)
    t.join(2.0)
    assert not t.is_alive()
    assert waiter_result == [None]
    assert d1.disposed is True
    assert pool.stats()["in_use"] == 2
    assert pool.stats()["idle"] == 0

    # release_slot frees a slot for failed/discarded decompilers
    pool.release_slot(d2)
    assert d2.disposed is True
    assert pool.stats()["in_use"] == 1
    pool.release_slot()
    assert pool.stats()["in_use"] == 0


def test_disk_cache_budget_includes_mcp_xrefs_bin_in_stats_and_lru_eviction(
    tmp_path: Path,
) -> None:
    import os

    from ghidra_mcp.cache_policy import DiskCacheBudget

    old_xref = tmp_path / "old.mcp_xrefs.bin"
    active_xref = tmp_path / "active.mcp_xrefs.bin"
    old_xref.write_bytes(b"x" * (45 * 1024 * 1024))
    active_xref.write_bytes(b"a" * (45 * 1024 * 1024))
    os.utime(old_xref, (1000, 1000))
    os.utime(active_xref, (2000, 2000))

    budget = DiskCacheBudget(tmp_path, max_bytes=64 * 1024 * 1024, min_free_bytes=0)
    assert budget.stats()["files"] == 2

    evicted = budget.enforce(protected=(active_xref,))
    assert evicted == 1
    assert not old_xref.exists()
    assert active_xref.exists()


def test_swift_demangler_default_max_workers_uses_cgroup_aware_hardware_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ghidra_mcp import swift_demangler
    from ghidra_mcp.hardware import build_hardware_profile

    monkeypatch.setattr(
        swift_demangler,
        "current_hardware_profile",
        lambda: build_hardware_profile(effective_cpus=2, memory_bytes=8 * _GIB),
    )
    assert swift_demangler._default_max_workers() == 1

    monkeypatch.setattr(
        swift_demangler,
        "current_hardware_profile",
        lambda: build_hardware_profile(effective_cpus=8, memory_bytes=16 * _GIB),
    )
    assert swift_demangler._default_max_workers() == 4

    monkeypatch.setattr(
        swift_demangler,
        "current_hardware_profile",
        lambda: build_hardware_profile(effective_cpus=64, memory_bytes=88 * _GIB),
    )
    assert swift_demangler._default_max_workers() == 16



