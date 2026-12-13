"""可选 WASM (WABT + Binaryen + Wasmtime) UDS Sidecar 隔离池客户端插件。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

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
    WORKER_MAX_TIMEOUT_MS,
    first_list_count,
    format_error_prefix,
    load_uds_env_media,
)
from .plugin_activity import compact_basename
from .tools.navigation import ToolInputError

DEFAULT_SOCKET_DIR = "/run/wasm"
DEFAULT_FILES_MOUNT = "/files"
DEFAULT_MAX_INPUT_BYTES = 33_554_432  # 32 MiB
HARD_MAX_INPUT_BYTES = 67_108_864  # 64 MiB

_OWNER = OwnerEventLoop(thread_name="wasm-plugin-owner-loop", label="WASM")
_hop_to_owner_loop = _OWNER.hop
run_coro_on_wasm_loop = _OWNER.run_sync
_WasmWorkerSlot = UdsWorkerSlot


class WasmError(RuntimeError):
    """WASM sidecar 调用错误基类。"""


class WasmUnavailableError(WasmError):
    """所有 WASM worker 均忙碌、熔断、隔离或未发现可用套接字。"""


class WasmWorkerError(WasmError):
    """WASM worker 传输层故障、协议错误或返回 5xx 错误。"""


@dataclass(frozen=True, slots=True)
class WasmPluginConfig:
    """WASM sidecar 插件配置；默认关闭，需显式设置 `GHIDRA_MCP_WASM_ENABLED=true`。"""

    enabled: bool = False
    socket_dir: Path = Path(DEFAULT_SOCKET_DIR)
    workers: tuple[str, ...] = ()
    files_mount: str = DEFAULT_FILES_MOUNT
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    queue_wait_seconds: float = DEFAULT_QUEUE_WAIT_SECONDS
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES

    @property
    def mode(self) -> str:
        return "uds" if self.enabled else "disabled"

    @classmethod
    def from_env(cls) -> WasmPluginConfig:
        return cls(
            **load_uds_env_media(
                "GHIDRA_MCP_WASM",
                default_socket_dir=DEFAULT_SOCKET_DIR,
                default_files_mount=DEFAULT_FILES_MOUNT,
                default_max_input_bytes=DEFAULT_MAX_INPUT_BYTES,
                hard_max_input_bytes=HARD_MAX_INPUT_BYTES,
            )
        )


def _format_wasm_target(action: str, payload: Mapping[str, Any]) -> str:
    del action
    base = compact_basename(payload.get("wasm_path"))
    symbol = str(payload.get("export") or "").strip() or str(payload.get("function") or "").strip()
    return f"{base}@{symbol}" if base and symbol else (base or symbol or "inline")


def _summarize_wasm_result(action: str, res: Mapping[str, Any]) -> str:
    parts: list[str] = []
    if prefix := format_error_prefix(res):
        parts.append(prefix)

    if isinstance(ret_hex := res.get("ret_hex"), str) and ret_hex.strip():
        parts.append(f"ret={ret_hex.strip()}")
    elif "ret" in res and (ret_val := res.get("ret")) is not None:
        parts.append(f"ret={hex(ret_val)}" if isinstance(ret_val, int) and not isinstance(ret_val, bool) else f"ret={ret_val}")

    if isinstance(fuel := res.get("fuel_consumed"), int) and not isinstance(fuel, bool):
        parts.append(f"{fuel} fuel")

    rows = res.get("rows") if isinstance(res.get("rows"), list) else res.get("results")
    if isinstance(rows, list) and action == "batch_oracle":
        parts.append(f"{len(rows)} rows")

    if isinstance(funcs := res.get("functions"), list):
        parts.append(f"{len(funcs)} funcs")
    elif isinstance(fc := res.get("function_count"), int) and not isinstance(fc, bool):
        parts.append(f"{fc} funcs")

    if not parts and (item := first_list_count(res, (
        ("strings", "strings"), ("hits", "hits"), ("matches", "hits"),
        ("exports", "exports"), ("sections", "sections"), ("data_segments", "segments"),
    ))):
        parts.append(item)

    if not parts:
        if isinstance(sz := res.get("size"), int) and not isinstance(sz, bool):
            parts.append(f"{sz} bytes")
        elif isinstance(pg := res.get("pages"), int) and not isinstance(pg, bool):
            parts.append(f"{pg} pages")
        else:
            for key in ("code", "decompiled", "wat", "disasm", "text"):
                if isinstance(val := res.get(key), str) and val:
                    parts.append(f"{len(val)} chars")
                    break
    return " · ".join(parts)


class WasmPlugin(BaseUdsWorkerPool):
    """WASM (WABT+Binaryen+Wasmtime) UDS 隔离 worker 池路由器。"""

    plugin_name = "wasm"
    display_name = "WASM"
    config_cls = WasmPluginConfig
    unavailable_error_cls = WasmUnavailableError
    worker_error_cls = WasmWorkerError
    owner_loop = _OWNER

    def _raise_disabled_error(self) -> NoReturn:
        raise ToolInputError("WASM 插件未启用（需设置 GHIDRA_MCP_WASM_ENABLED=true）")

    def _raise_empty_action_error(self) -> NoReturn:
        raise ToolInputError("WASM action 不能为空")

    def _format_target(self, action: str, payload: Mapping[str, Any]) -> str:
        return _format_wasm_target(action, payload)

    def _summarize_result(self, action: str, res: Mapping[str, Any]) -> str:
        return _summarize_wasm_result(action, res)


__all__ = [
    "CLIENT_READ_TIMEOUT_MARGIN_SECONDS", "DEFAULT_FILES_MOUNT", "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_MAX_INPUT_BYTES", "DEFAULT_QUEUE_WAIT_SECONDS", "DEFAULT_SOCKET_DIR",
    "DEFAULT_TIMEOUT_SECONDS", "HARD_MAX_INPUT_BYTES", "MAX_TIMEOUT_SECONDS",
    "WORKER_HARD_TIMEOUT_GRACE_SECONDS", "WORKER_MAX_TIMEOUT_MS", "WasmError", "WasmPlugin",
    "WasmPluginConfig", "WasmUnavailableError", "WasmWorkerError", "_WasmWorkerSlot",
    "_hop_to_owner_loop", "run_coro_on_wasm_loop",
]
