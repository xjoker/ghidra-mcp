"""可选 JS/JSVMP (Node.js + Babel + webcrack + node:vm) UDS Sidecar 隔离池客户端插件。"""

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

DEFAULT_SOCKET_DIR = "/run/js"
DEFAULT_FILES_MOUNT = "/files"
DEFAULT_MAX_INPUT_BYTES = 16_777_216  # 16 MiB
HARD_MAX_INPUT_BYTES = 33_554_432  # 32 MiB

_OWNER = OwnerEventLoop(thread_name="js-plugin-owner-loop", label="JS")
_hop_to_owner_loop = _OWNER.hop
run_coro_on_js_loop = _OWNER.run_sync
_JsWorkerSlot = UdsWorkerSlot


class JsError(RuntimeError):
    """JS sidecar 调用错误基类。"""


class JsUnavailableError(JsError):
    """所有 JS worker 均忙碌、熔断、隔离或未发现可用套接字。"""


class JsWorkerError(JsError):
    """JS worker 传输层故障、协议错误或返回 5xx 错误。"""


@dataclass(frozen=True, slots=True)
class JsPluginConfig:
    """JS/JSVMP sidecar 插件配置；默认关闭，需显式设置 `GHIDRA_MCP_JS_ENABLED=true`。"""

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
    def from_env(cls) -> JsPluginConfig:
        return cls(
            **load_uds_env_media(
                "GHIDRA_MCP_JS",
                default_socket_dir=DEFAULT_SOCKET_DIR,
                default_files_mount=DEFAULT_FILES_MOUNT,
                default_max_input_bytes=DEFAULT_MAX_INPUT_BYTES,
                hard_max_input_bytes=HARD_MAX_INPUT_BYTES,
            )
        )


def _format_js_target(action: str, payload: Mapping[str, Any]) -> str:
    del action
    base = compact_basename(payload.get("js_path"))
    raw_call = str(payload.get("call_expr") or "").strip()
    if len(raw_call) > 32:
        raw_call = raw_call[:29] + "..."
    return f"{base}@{raw_call}" if base and raw_call else (base or raw_call or "inline")


def _summarize_js_result(action: str, res: Mapping[str, Any]) -> str:
    parts: list[str] = []
    ok = res.get("ok") is not False
    if prefix := format_error_prefix(res):
        parts.append(prefix)
    if isinstance(cands := res.get("candidates"), list):
        parts.append(f"{len(cands)} candidates")
    if isinstance(missing := res.get("missing_env"), list):
        parts.append(f"{len(missing)} missing_env")
    if res.get("fap_recommended") is True:
        parts.append("fap_recommended")

    if action == "trace":
        for key in ("events_count", "total_events"):
            if isinstance(val := res.get(key), int) and not isinstance(val, bool):
                parts.append(f"{val} events")
                break
        else:
            if item := first_list_count(res, (("events", "events"), ("folded_lines", "folded"))):
                parts.append(item)

    rows = res.get("rows") if isinstance(res.get("rows"), list) else res.get("results")
    if isinstance(rows, list) and action == "batch_oracle":
        parts.append(f"{len(rows)} rows")

    if action == "deobfuscate" and ok:
        parts.append("deobfuscated")
        if isinstance(bc := res.get("bundle_modules_count"), int) and not isinstance(bc, bool) and bc > 0:
            parts.append(f"{bc} modules")

    if action == "simplify" and isinstance(tc := res.get("transforms_count"), int) and not isinstance(tc, bool):
        parts.append(f"{tc} transforms")

    if not parts:
        if isinstance(funcs := res.get("functions"), list):
            parts.append(f"{len(funcs)} funcs")
        elif isinstance(fc := res.get("function_count"), int) and not isinstance(fc, bool):
            parts.append(f"{fc} funcs")
        elif item := first_list_count(res, (("sinks", "sinks"), ("strings", "strings"), ("classes", "classes"))):
            parts.append(item)
        elif "ret" in res and res.get("ret") is not None:
            ret_text = str(res["ret"]).strip()
            if len(ret_text) > 40:
                ret_text = ret_text[:37] + "..."
            if ret_text:
                parts.append(f"ret={ret_text}")
        elif isinstance(code_val := res.get("code"), str) and code_val:
            parts.append(f"{len(code_val)} chars")

    return " · ".join(parts)


class JsPlugin(BaseUdsWorkerPool):
    """JS/JSVMP (Node.js + Babel + webcrack + node:vm) UDS 隔离 worker 池路由器。"""

    plugin_name = "js"
    display_name = "JS"
    config_cls = JsPluginConfig
    unavailable_error_cls = JsUnavailableError
    worker_error_cls = JsWorkerError
    owner_loop = _OWNER

    def _raise_disabled_error(self) -> NoReturn:
        raise ToolInputError("JS 插件未启用（需设置 GHIDRA_MCP_JS_ENABLED=true）")

    def _raise_empty_action_error(self) -> NoReturn:
        raise ToolInputError("JS action 不能为空")

    def _format_target(self, action: str, payload: Mapping[str, Any]) -> str:
        return _format_js_target(action, payload)

    def _summarize_result(self, action: str, res: Mapping[str, Any]) -> str:
        return _summarize_js_result(action, res)


__all__ = [
    "CLIENT_READ_TIMEOUT_MARGIN_SECONDS", "DEFAULT_FILES_MOUNT", "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "DEFAULT_MAX_INPUT_BYTES", "DEFAULT_QUEUE_WAIT_SECONDS", "DEFAULT_SOCKET_DIR",
    "DEFAULT_TIMEOUT_SECONDS", "HARD_MAX_INPUT_BYTES", "JsError", "JsPlugin", "JsPluginConfig",
    "JsUnavailableError", "JsWorkerError", "MAX_TIMEOUT_SECONDS",
    "WORKER_HARD_TIMEOUT_GRACE_SECONDS", "WORKER_MAX_TIMEOUT_MS", "_JsWorkerSlot",
    "_hop_to_owner_loop", "run_coro_on_js_loop",
]
