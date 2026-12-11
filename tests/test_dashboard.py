"""Contract and security tests for the operational WebUI dashboard module."""

from __future__ import annotations

import json
from pathlib import Path
import re
import time
from types import SimpleNamespace
from typing import Any

from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.dashboard import collect_dashboard_snapshot, render_dashboard_html


class _MockWorkspace:
    def __init__(
        self,
        programs: list[dict[str, Any]],
        *,
        pool_stats: dict[str, int] | None = None,
        project_location: Path | None = None,
    ) -> None:
        self._programs = programs
        self._pool_stats = pool_stats or {
            "in_use": 2,
            "idle": 4,
            "live": 6,
            "max_total": 12,
            "hits": 90,
            "misses": 10,
            "evictions": 1,
            "recycled": 3,
        }
        self.project_location = project_location

    def list_open(self, *, include_restorable: bool = False) -> list[dict[str, Any]]:
        if include_restorable:
            return list(self._programs)
        return [p for p in self._programs if p.get("state", "active") != "restorable"]

    def cache_stats(self) -> dict[str, Any]:
        return {
            "programs": {"open": 1, "max_open": 8, "evictions": 0},
            "decompiler_pool": dict(self._pool_stats),
        }


class _MockJobs:
    def __init__(self, jobs: list[dict[str, Any]]) -> None:
        self._jobs = jobs

    def list_status(self, *, limit: int = 20) -> list[dict[str, Any]]:
        return list(self._jobs[:limit])


class _MockTriagePlugin:
    def __init__(
        self,
        *,
        enabled: bool = True,
        breaker_state: str = "closed",
        model: str = "qwen3-32b",
        api_key: str = "sk-secret-triage-key-9999",
    ) -> None:
        self.enabled = enabled
        self.config = SimpleNamespace(api_key=api_key, model=model)
        self._breaker_state = breaker_state

    def status_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "model": self.config.model if self.enabled else None,
            "rulesets": ["mobile_security", "crypto"],
            "presets": ["ollvm"],
            "cache_hits": 40,
            "cache_misses": 10,
            "circuit_breaker": {
                "state": self._breaker_state,
                "consecutive_failures": 3 if self._breaker_state == "open" else 0,
                "cooldown_remaining_seconds": 18.5 if self._breaker_state == "open" else 0.0,
            },
        }


class _MockUnidbgPlugin:
    def __init__(self, *, enabled: bool = True, breaker_state: str = "closed") -> None:
        self.enabled = enabled
        self._breaker_state = breaker_state

    def status_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "workers": [
                {"id": "worker-1", "state": "busy"},
                {"id": "worker-2", "state": "idle"},
                {"id": "worker-3", "state": "down"},
            ],
            "hits": 25,
            "misses": 5,
            "calls": 30,
            "errors": 1,
            "circuit_breaker": {
                "state": self._breaker_state,
                "consecutive_failures": 5 if self._breaker_state == "open" else 0,
            },
        }


def test_collect_snapshot_with_active_service_and_plugins() -> None:
    locks = ProgramLocks()
    pid_active = "abcdef1234567890"
    pid_restorable = "1122334455667788"

    workspace = _MockWorkspace(
        [
            {"program_id": pid_active, "name": "libtarget.so", "state": "active"},
            {
                "program_id": pid_restorable,
                "name": "libold.so",
                "state": "restorable",
                "fat_arch": "arm64",
            },
        ]
    )
    jobs = _MockJobs(
        [
            {
                "analysis_job_id": "job99887766",
                "program_id": pid_active,
                "status": "running",
                "last_stage": "Decompiler Parameter ID",
                "progress": {
                    "progress": 45,
                    "maximum": 100,
                    "elapsed_seconds": 12.4,
                    "message": "Analyzing functions",
                },
            }
        ]
    )
    service = SimpleNamespace(
        workspace=workspace,
        analysis_jobs=jobs,
        program_locks=locks,
        triage_plugin=_MockTriagePlugin(enabled=True, breaker_state="closed"),
        unidbg_plugin=_MockUnidbgPlugin(enabled=True, breaker_state="closed"),
        settings=SimpleNamespace(auth_token="super-secret-token-xyz"),
    )
    hw = SimpleNamespace(
        effective_cpus=16,
        memory_bytes=32 * 1024**3,
        jvm_xmx_gib=16,
        decompiler_live_limit=12,
    )
    telemetry_snap = {
        "total_calls": 120,
        "total_errors": 3,
        "qps": 4.25,
        "tools": {
            "decompile": {"calls": 80, "errors": 2, "p50_ms": 42.3, "p95_ms": 185.0, "max_ms": 410.5},
            "search": {"calls": 40, "errors": 1, "latencies_ms": [2.0, 4.0, 6.0, 20.0]},
        },
        "recent_errors": [
            {
                "ts": "2026-12-11T05:10:00Z",
                "tool": "decompile",
                "error_code": "TIMEOUT",
                "message": "Decompile timed out after 30s",
            }
        ],
    }

    # Acquire a real write lock on pid_active and verify collector never blocks.
    with locks.hold(pid_active):
        snap = collect_dashboard_snapshot(
            service=service,
            telemetry_snapshot=telemetry_snap,
            hardware_profile=hw,
            started_at=time.time() - 125.0,
            git_commit="abc12345",
            version="2.4.0",
        )

    # JSON serializable
    encoded = json.dumps(snap)
    assert isinstance(encoded, str)

    assert snap["engine"]["status"] == "busy"
    assert snap["engine"]["version"] == "2.4.0"
    assert snap["engine"]["git_commit"] == "abc12345"
    assert snap["engine"]["uptime_seconds"] >= 120.0

    assert snap["kpi"]["active_programs"] == 1
    assert snap["kpi"]["restorable_programs"] == 1
    assert snap["kpi"]["active_jobs"] == 1
    assert snap["kpi"]["qps"] == 4.25
    assert snap["kpi"]["total_calls"] == 120
    assert snap["kpi"]["error_rate"] == 2.5

    assert snap["decompiler_pool"]["active"] == 2
    assert snap["decompiler_pool"]["idle"] == 4
    assert snap["decompiler_pool"]["limit"] == 12
    assert snap["decompiler_pool"]["hit_rate"] == 90.0

    assert len(snap["programs"]) == 2
    first_prog = snap["programs"][0]
    assert first_prog["short_id"] == "abcdef12"
    assert first_prog["state"] == "analyzing"
    assert first_prog["lock_status"] == "write"
    assert first_prog["job"]["percent"] == 45.0

    assert snap["plugins"]["triage"]["status"] == "CONNECTED"
    assert snap["plugins"]["triage"]["hit_rate"] == 80.0
    assert snap["plugins"]["unidbg"]["status"] == "CONNECTED"
    assert snap["plugins"]["unidbg"]["workers_total"] == 3
    assert snap["plugins"]["unidbg"]["workers_busy"] == 1
    assert snap["plugins"]["unidbg"]["workers_healthy"] == 2
    assert len(snap["plugins"]["unidbg"]["worker_slots"]) == 3

    assert len(snap["tools"]) == 2
    assert snap["tools"][0]["tool"] == "decompile"
    assert snap["tools"][1]["tool"] == "search"
    assert snap["tools"][1]["max_ms"] == 20.0

    assert len(snap["recent_errors"]) == 1
    assert snap["recent_errors"][0]["error_code"] == "TIMEOUT"


def test_collect_snapshot_with_disabled_and_missing_components() -> None:
    service = SimpleNamespace(
        triage_plugin=_MockTriagePlugin(enabled=False),
        unidbg_plugin=None,
    )
    snap = collect_dashboard_snapshot(
        service=service,
        telemetry_snapshot=None,
        hardware_profile=None,
        started_at=None,
        git_commit="deadbeef",
        version="0.1.0",
    )

    assert snap["engine"]["status"] == "healthy"
    assert snap["plugins"]["triage"]["status"] == "DISABLED"
    assert snap["plugins"]["unidbg"]["status"] == "DISABLED"
    assert snap["programs"] == []
    assert snap["tools"] == []
    assert snap["recent_errors"] == []
    assert snap["decompiler_pool"]["active"] == 0


def test_collect_snapshot_breaker_open_marks_engine_degraded() -> None:
    service = SimpleNamespace(
        triage_plugin=_MockTriagePlugin(enabled=True, breaker_state="open"),
        unidbg_plugin=_MockUnidbgPlugin(enabled=True, breaker_state="open"),
    )
    snap = collect_dashboard_snapshot(service=service)
    assert snap["engine"]["status"] == "degraded"
    assert snap["plugins"]["triage"]["status"] == "BREAKER OPEN"
    assert snap["plugins"]["unidbg"]["status"] == "BREAKER OPEN"


def test_collect_snapshot_zero_secret_or_host_path_leakage(monkeypatch: Any) -> None:
    env_token = "ghidra_secret_env_token_987654321"
    env_api_key = "sk-live-secret-key-abcdef123456"
    monkeypatch.setenv("GHIDRA_MCP_AUTH_TOKEN", env_token)
    monkeypatch.setenv("GHIDRA_MCP_TRIAGE_API_KEY", env_api_key)

    install_dir = Path("/opt/ghidra_11_secret")
    storage_root = Path("/var/lib/ghidra_mcp_private_storage")
    input_root = Path("/Users/alice/top_secret_samples")

    workspace = _MockWorkspace(
        [
            {
                "program_id": "deadbeef12345678",
                "name": "/Users/alice/top_secret_samples/malware.bin",
                "state": "active",
            }
        ],
        project_location=storage_root,
    )
    jobs = _MockJobs(
        [
            {
                "analysis_job_id": "job11112222",
                "program_id": "deadbeef12345678",
                "status": "failed",
                "last_stage": f"Loading {install_dir}/Ghidra/Features",
                "progress": {
                    "message": f"Failed reading {input_root}/malware.bin with Bearer {env_token}",
                    "elapsed_seconds": 3.2,
                },
                "error": f"OSError: C:\\Users\\bob\\secret.dll api_key={env_api_key}",
            }
        ]
    )
    service = SimpleNamespace(
        workspace=workspace,
        analysis_jobs=jobs,
        triage_plugin=_MockTriagePlugin(enabled=True, api_key=env_api_key),
        settings=SimpleNamespace(
            auth_token=env_token,
            install_dir=install_dir,
            storage_root=storage_root,
            input_root=input_root,
        ),
    )
    telemetry_snap = {
        "total_calls": 5,
        "total_errors": 2,
        "recent_errors": [
            {
                "ts": "2026-12-11T05:12:00Z",
                "tool": "program_open",
                "error_code": "IO_ERROR",
                "message": (
                    f"Cannot open file://{storage_root}/proj.gpr "
                    f"GHIDRA_MCP_AUTH_TOKEN={env_token} token=my_other_secret"
                ),
            },
            {
                "ts": "2026-12-11T05:12:05Z",
                "tool": "triage",
                "error_code": "AUTH_FAIL",
                "message": f"Authorization: Bearer {env_api_key} at /home/ubuntu/work/sample.so",
            },
        ],
    }

    snap = collect_dashboard_snapshot(
        service=service,
        telemetry_snapshot=telemetry_snap,
        hardware_profile=SimpleNamespace(
            effective_cpus=8,
            memory_bytes=16 * 1024**3,
            tmpfs_dir=Path("/dev/shm/ghidra_tmpfs"),
        ),
        started_at=time.time() - 60.0,
        git_commit="1234abcd",
        version="1.0.0",
    )

    serialized = json.dumps(snap)

    # Zero secret leakage
    for forbidden_secret in (env_token, env_api_key, "my_other_secret"):
        assert forbidden_secret not in serialized

    # Zero host path leakage
    for forbidden_path in (
        "/opt/ghidra_11_secret",
        "/var/lib/ghidra_mcp_private_storage",
        "/Users/alice",
        "/home/ubuntu",
        "/dev/shm/ghidra_tmpfs",
        "C:\\\\Users\\\\bob",
        "file://",
    ):
        assert forbidden_path not in serialized

    # Program name should safely reduce to basename
    assert snap["programs"][0]["name"] == "malware.bin"


def test_render_dashboard_html_self_contained_no_external_cdn() -> None:
    html = render_dashboard_html()
    assert html.startswith("<!DOCTYPE html>")
    assert "<html" in html and "</html>" in html
    assert "GHIDRA-MCP // ENGINE MONITOR" in html
    assert "/api/dashboard" in html
    assert "localStorage" in html
    assert "Authorization" in html
    assert "Bearer " in html

    # Must not reference any external HTTP(S) CDN scripts, stylesheets, or imports.
    assert not re.search(r'<script[^>]+src\s*=\s*["\']https?://', html, re.IGNORECASE)
    assert not re.search(r'<link[^>]+href\s*=\s*["\']https?://', html, re.IGNORECASE)
    assert not re.search(r"@import\s+url\s*\(\s*[\"']?https?://", html, re.IGNORECASE)
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
