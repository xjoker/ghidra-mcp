"""可选 SymExec (Z3+Capstone+SymPy) UDS Sidecar 隔离池客户端插件。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

import httpx

from ._uds_pool import (
    BaseUdsWorkerPool,
    CLIENT_READ_TIMEOUT_MARGIN_SECONDS,
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_QUEUE_WAIT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    OwnerEventLoop,
    UdsWorkerSlot,
    WORKER_HARD_TIMEOUT_GRACE_SECONDS,
    build_httpx_timeout,
    first_list_count,
    load_uds_env_common,
    worker_hard_timeout_seconds,
)
from .tools.navigation import ToolInputError

DEFAULT_SOCKET_DIR = "/run/symexec"
WORKER_MAX_TIMEOUT_MS = 30000

_OWNER = OwnerEventLoop(thread_name="symexec-plugin-owner-loop", label="SymExec")
_hop_to_owner_loop = _OWNER.hop
run_coro_on_symexec_loop = _OWNER.run_sync
_SymExecWorkerSlot = UdsWorkerSlot


class SymExecError(RuntimeError):
    """SymExec sidecar 调用错误基类。"""


class SymExecUnavailableError(SymExecError):
    """所有 SymExec worker 均忙碌、熔断、隔离或未发现可用套接字。"""


class SymExecWorkerError(SymExecError):
    """SymExec worker 传输层故障、协议错误或返回 5xx 错误。"""


def _worker_hard_timeout_seconds(timeout_ms: Any) -> float:
    return worker_hard_timeout_seconds(timeout_ms, max_timeout_ms=WORKER_MAX_TIMEOUT_MS, default_ms=10000)


def _build_httpx_timeout(eff_timeout: float, worker_timeout_ms: Any = None) -> httpx.Timeout:
    return build_httpx_timeout(
        eff_timeout, worker_timeout_ms,
        max_worker_timeout_ms=WORKER_MAX_TIMEOUT_MS, default_worker_ms=10000, timeout_ms_cap_seconds=30.0,
    )


@dataclass(frozen=True, slots=True)
class SymExecPluginConfig:
    """SymExec sidecar 插件配置；默认关闭，需显式设置 `GHIDRA_MCP_SYMEXEC_ENABLED=true`。"""

    enabled: bool = False
    socket_dir: Path = Path(DEFAULT_SOCKET_DIR)
    workers: tuple[str, ...] = ()
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    queue_wait_seconds: float = DEFAULT_QUEUE_WAIT_SECONDS

    @property
    def mode(self) -> str:
        return "uds" if self.enabled else "disabled"

    @classmethod
    def from_env(cls) -> SymExecPluginConfig:
        return cls(**load_uds_env_common("GHIDRA_MCP_SYMEXEC", default_socket_dir=DEFAULT_SOCKET_DIR))


def _format_symexec_target(action: str, payload: Mapping[str, Any]) -> str:
    del action
    arch = str(payload.get("arch") or "").strip()
    for key in ("address", "target_address", "branch_address", "jump_address", "base_address", "start_address"):
        raw = payload.get(key)
        if raw is not None and str(raw).strip():
            addr = str(raw).strip()
            return f"{arch}@{addr}" if arch else addr
    for key in ("expression", "expr"):
        if isinstance(raw := payload.get(key), str) and raw.strip():
            return " ".join(raw.split())[:80]
    for key in ("instructions", "trace"):
        if isinstance(raw := payload.get(key), list) and raw:
            return f"{arch} · {len(raw)} insns" if arch else f"{len(raw)} insns"
    if isinstance(constraints := payload.get("constraints"), list) and constraints:
        return f"{len(constraints)} constraints"
    if isinstance(code_hex := (payload.get("code_hex") or payload.get("code")), str) and code_hex.strip():
        nbytes = len(code_hex.strip()) // 2
        return f"{arch} · {nbytes}B" if arch else f"{nbytes}B"
    return arch


def _summarize_symexec_result(action: str, res: Mapping[str, Any]) -> str:
    del action
    parts: list[str] = []
    verdict = res.get("verdict") or res.get("sat_status") or res.get("solver_status")
    sat_flag = res.get("sat") if "sat" in res else res.get("satisfiable")
    if isinstance(verdict, str) and verdict.strip():
        v = verdict.strip()
        parts.append(v.upper() if v.lower() in {"sat", "unsat", "unknown"} else v)
    elif isinstance(sat_flag, bool):
        parts.append("SAT" if sat_flag else "UNSAT")
    elif (raw_status := str(res.get("status") or "").strip().lower()) in {"sat", "unsat", "unknown"}:
        parts.append(raw_status.upper())

    simplified = res.get("simplified") if "simplified" in res else res.get("simplified_expr")
    if isinstance(simplified, str) and simplified.strip():
        clean_s = " ".join(simplified.split())
        parts.append(f"simplified: {clean_s[:48]}" if len(clean_s) <= 48 else "simplified")
    elif simplified is True:
        parts.append("simplified")

    for pairs in (
        (("resolved_targets", "targets"), ("targets", "targets")),
        (("solutions", "solutions"), ("models", "solutions"), ("witnesses", "solutions")),
    ):
        if item := first_list_count(res, pairs):
            parts.append(item)

    opaque_val = res.get("is_opaque") if "is_opaque" in res else res.get("opaque")
    if isinstance(opaque_val, bool):
        parts.append("opaque" if opaque_val else "not_opaque")

    if insns := first_list_count(res, (("sliced_insns", "insns"), ("slice", "insns"))):
        parts.append(insns)
    return " · ".join(parts)


class SymExecPlugin(BaseUdsWorkerPool):
    """SymExec (Z3+Capstone+SymPy) UDS 隔离 worker 池路由器。"""

    plugin_name = "symexec"
    display_name = "SymExec"
    config_cls = SymExecPluginConfig
    unavailable_error_cls = SymExecUnavailableError
    worker_error_cls = SymExecWorkerError
    owner_loop = _OWNER
    max_worker_timeout_ms = WORKER_MAX_TIMEOUT_MS
    default_worker_timeout_ms = 10000
    timeout_ms_cap_seconds = 30.0

    def _raise_disabled_error(self) -> NoReturn:
        raise ToolInputError("SymExec 插件未启用（需设置 GHIDRA_MCP_SYMEXEC_ENABLED=true）")

    def _raise_empty_action_error(self) -> NoReturn:
        raise ToolInputError("SymExec action 不能为空")

    def _format_target(self, action: str, payload: Mapping[str, Any]) -> str:
        return _format_symexec_target(action, payload)

    def _summarize_result(self, action: str, res: Mapping[str, Any]) -> str:
        return _summarize_symexec_result(action, res)


__all__ = [
    "CLIENT_READ_TIMEOUT_MARGIN_SECONDS", "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_QUEUE_WAIT_SECONDS", "DEFAULT_SOCKET_DIR", "DEFAULT_TIMEOUT_SECONDS",
    "MAX_TIMEOUT_SECONDS", "SymExecError", "SymExecPlugin", "SymExecPluginConfig",
    "SymExecUnavailableError", "SymExecWorkerError", "WORKER_HARD_TIMEOUT_GRACE_SECONDS",
    "WORKER_MAX_TIMEOUT_MS", "_SymExecWorkerSlot", "_build_httpx_timeout",
    "_hop_to_owner_loop", "_worker_hard_timeout_seconds", "run_coro_on_symexec_loop",
]
