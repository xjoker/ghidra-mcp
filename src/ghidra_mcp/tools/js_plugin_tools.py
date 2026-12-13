"""可选 JS/JSVMP (Node.js + Babel + webcrack + node:vm) 分析与反混淆插件工具注册（group="js"，仅显式启用后挂载）。

支持 action（单工具 `js_analyze` 渐进式披露）：
- `inspect`：解析 JS AST 元数据（SHA-256、行数/字节数、函数/类、eval/Function/with/Proxy/WebAssembly 计数、打包与混淆特征）
- `simplify`：运行保守高保真 Babel AST 静态化简（常量折叠、直链常量传播、只读字符串数组索引展开，`algorithm_certified: false`）
- `deobfuscate`：调用 `webcrack` 反混淆/解包（带超时与 fail-soft 回退至 `simplify`）
- `detect_vmp`：Babel AST JSVMP 结构检测（while/for+switch 分发器、handler 映射表、PC/状态变量、字节码数组、嵌套 VM、WASM 胶水）
- `env_probe`：在隔离 `node:vm` 中通过递归 `Proxy` 浏览器补环境执行，返回 `missing_env`、`sinks`、`console_logs`、`ret` 及 `fap_recommended`
- `trace`：Babel AST 自动插桩并在隔离 `node:vm` 中执行追踪，支持 `fold_trace=True` 折叠 `opcode_histogram` / `hot_sites` / `property_accesses` / `folded_lines`
- `batch_oracle`：对最多 64 组独立输入在全新隔离 `vm.Context` 中批量求值并可选与第 0 行差分
- `status`：并发探测全部 JS UDS worker 健康状态、忙碌态、断路器与 P95 延迟
- `help`：返回全部 action 的完整参数 schema 与示例
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections.abc import Callable, Mapping, Sequence
import json
from pathlib import PurePosixPath
import re
from typing import Any

from mcp.types import ToolAnnotations

from ..files import FileStoreError
from ..js_plugin import (
    DEFAULT_FILES_MOUNT,
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_MAX_INPUT_BYTES,
    MAX_TIMEOUT_SECONDS,
    JsPlugin,
    run_coro_on_js_loop,
)
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError

_JS_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
)

_JS_ACTIONS = frozenset(
    {
        "help",
        "status",
        "inspect",
        "simplify",
        "deobfuscate",
        "detect_vmp",
        "env_probe",
        "trace",
        "batch_oracle",
    }
)

_SOURCE_TYPES = frozenset({"script", "module", "unambiguous"})
_MAX_CODE_CHARS_OUTPUT = 500_000
_MAX_PASSES = 32
_MAX_STRINGS_LIMIT = 5_000
_MAX_FUNCTIONS_LIMIT = 5_000
_MAX_CANDIDATES = 200
_MAX_SWITCH_CASES = 1_000
_MAX_SNIPPET_CHARS = 4_000
_MAX_CALL_EXPR_CHARS = 4_096
_MAX_ENV_STUBS_KEYS = 256
_MAX_ENV_STUBS_BYTES = 262_144
_MAX_VM_TIMEOUT_MS = 15_000
_MAX_WEBCRACK_TIMEOUT_MS = 30_000
_MAX_MISSING_ENV = 2_000
_MAX_CONSOLE_LOGS = 1_000
_MAX_SINKS = 1_000
_MAX_TRACE_EVENTS = 200_000
_MAX_FOLD_LINES = 5_000
_MAX_BATCH_ROWS = 64
_MAX_ROW_ARGS = 64
_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_TIMEOUT_MS = 60_000


JS_SANDBOX_DOCS: dict[str, str] = {
    "js.inspect": (
        "js.inspect(file_id=None, *, code=None, js_base64=None, timeout_seconds=None, **kwargs) -> dict — "
        "Parse JS AST metadata: SHA-256, line/byte counts, functions, classes, eval/Function/with/Proxy/WebAssembly counts, and bundler/obfuscator/JSVMP heuristics."
    ),
    "js.simplify": (
        "js.simplify(file_id=None, *, code=None, js_base64=None, max_chars=None, max_passes=None, "
        "timeout_seconds=None, **kwargs) -> dict — "
        "Run conservative high-fidelity Babel AST static simplification (literal folding, constant propagation, read-only string array indexing)."
    ),
    "js.deobfuscate": (
        "js.deobfuscate(file_id=None, *, code=None, js_base64=None, unpack=None, max_chars=None, "
        "timeout_seconds=None, **kwargs) -> dict — "
        "Run webcrack deobfuscation and bundle unpacking with bounded timeout and fail-soft fallback to simplify."
    ),
    "js.detect_vmp": (
        "js.detect_vmp(file_id=None, *, code=None, js_base64=None, max_candidates=None, "
        "min_switch_cases=None, timeout_seconds=None, **kwargs) -> dict — "
        "Detect JSVMP dispatchers (while/for+switch, mapped handler tables, PC vars, bytecode arrays, nested VMs, WASM glue) and return ranked candidates."
    ),
    "js.env_probe": (
        "js.env_probe(file_id=None, *, code=None, js_base64=None, call_expr=None, env_stubs=None, "
        "deterministic_env=True, vm_timeout_ms=None, timeout_seconds=None, **kwargs) -> dict — "
        "Execute JS in isolated node:vm with a recursive Proxy browser environment, reporting missing_env, sinks, console_logs, ret, and fap_recommended."
    ),
    "js.trace": (
        "js.trace(file_id=None, *, code=None, js_base64=None, call_expr=None, env_stubs=None, "
        "deterministic_env=True, max_events=50000, fold_trace=True, fold_max_lines=200, "
        "vm_timeout_ms=None, timeout_seconds=None, **kwargs) -> dict — "
        "Auto-instrument JS via Babel AST (switch discriminants, calls, binary ops, property reads/writes) and run in isolated node:vm with folded trace summary."
    ),
    "js.batch_oracle": (
        "js.batch_oracle(file_id=None, rows=None, *, code=None, js_base64=None, call_expr=None, "
        "env_stubs=None, deterministic_env=True, diff_from_row0=False, vm_timeout_ms=None, "
        "timeout_seconds=None, **kwargs) -> dict — "
        "Execute up to 64 independent input rows in fresh isolated node:vm contexts with optional row0 diff."
    ),
    "js.status": (
        "js.status(*, timeout_seconds=None) -> dict — "
        "Probe JS/JSVMP UDS sidecar worker pool health, busy state, circuit breakers, and latency stats."
    ),
    "js.help": (
        "js.help() -> dict — "
        "Return full js_analyze action schema, parameters, and usage examples."
    ),
}


def _validate_timeout_seconds(raw: Any) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ToolInputError("timeout_seconds 必须是正数")
    val = float(raw)
    if val <= 0.0:
        raise ToolInputError("timeout_seconds 必须大于 0")
    return min(val, MAX_TIMEOUT_SECONDS)


def _validate_positive_int(
    raw: Any,
    *,
    minimum: int = 1,
    maximum: int,
) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < minimum or raw > maximum:
        raise ToolInputError("整数参数必须是允许范围内的整数")
    return raw


def _validate_non_negative_number(raw: Any) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < 0:
        raise ToolInputError("数值参数必须是非负数")
    return float(raw)


def _validate_bool(raw: Any) -> bool:
    if not isinstance(raw, bool):
        raise ToolInputError("布尔参数必须是 true 或 false")
    return raw


def _validate_source_type(raw: Any) -> str:
    if not isinstance(raw, str) or raw.strip().lower() not in _SOURCE_TYPES:
        raise ToolInputError("source_type 必须是 script、module 或 unambiguous")
    return raw.strip().lower()


def _validate_call_expr(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("call_expr 必须是非空字符串")
    cleaned = raw.strip()
    if len(cleaned) > _MAX_CALL_EXPR_CHARS:
        raise ToolInputError("call_expr 长度超过允许上限")
    return cleaned


def _validate_env_stubs(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ToolInputError("env_stubs 必须是 JSON 对象")
    if len(raw) > _MAX_ENV_STUBS_KEYS:
        raise ToolInputError("env_stubs 顶层键数量超过上限")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise ToolInputError("env_stubs 的键必须是非空字符串")
        out[k.strip()] = v
    try:
        serialized = json.dumps(out, ensure_ascii=False)
    except (TypeError, ValueError):
        raise ToolInputError("env_stubs 必须可序列化为 JSON") from None
    if len(serialized.encode("utf-8")) > _MAX_ENV_STUBS_BYTES:
        raise ToolInputError("env_stubs 大小超过允许上限")
    return out


def _validate_row_args(raw: Any) -> list[Any]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("batch_oracle 行参数 args 必须是数组")
    if len(raw) > _MAX_ROW_ARGS:
        raise ToolInputError("batch_oracle 单行参数数量超过上限（最大 64 个）")
    items = list(raw)
    try:
        json.dumps(items, ensure_ascii=False)
    except (TypeError, ValueError):
        raise ToolInputError("batch_oracle 行参数 args 必须可序列化为 JSON") from None
    return items


def _validate_common_options(merged: Mapping[str, Any], payload: dict[str, Any]) -> None:
    if merged.get("max_output_bytes") is not None:
        payload["max_output_bytes"] = _validate_positive_int(
            merged["max_output_bytes"],
            minimum=1024,
            maximum=_MAX_OUTPUT_BYTES,
        )
    if merged.get("timeout_ms") is not None:
        payload["timeout_ms"] = _validate_positive_int(
            merged["timeout_ms"],
            minimum=50,
            maximum=_MAX_TIMEOUT_MS,
        )


def _resolve_js_input(
    *,
    plugin: Any,
    file_store: Any | None,
    file_id: Any,
    code: Any,
    js_base64: Any,
    js_path: Any,
    member: Any = None,
) -> dict[str, Any]:
    """解析 JS 输入来源（file_id / code / js_base64 / js_path），绝不暴露宿主机路径。"""

    for val in (file_id, code, js_base64, js_path):
        if val is not None and not isinstance(val, str):
            raise ToolInputError("file_id、code、js_base64 和 js_path 必须是字符串")
    if member is not None and not isinstance(member, str):
        raise ToolInputError("member 必须是字符串")

    eff_file_id = file_id.strip() if isinstance(file_id, str) and file_id.strip() else None
    eff_code = code if isinstance(code, str) and code.strip() else None
    eff_b64 = js_base64.strip() if isinstance(js_base64, str) and js_base64.strip() else None
    eff_path = js_path.strip() if isinstance(js_path, str) and js_path.strip() else None
    eff_member = member.strip() if isinstance(member, str) and member.strip() else None

    provided = sum(x is not None for x in (eff_file_id, eff_code, eff_b64, eff_path))
    if provided == 0:
        raise ToolInputError("必须提供 file_id、code、js_base64 或 js_path 之一")
    if provided > 1:
        raise ToolInputError("file_id、code、js_base64 和 js_path 请只提供一项")

    max_bytes = int(
        getattr(getattr(plugin, "config", None), "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    )
    mount = PurePosixPath(
        str(getattr(getattr(plugin, "config", None), "files_mount", DEFAULT_FILES_MOUNT))
    )

    if eff_code is not None:
        encoded = eff_code.encode("utf-8")
        if len(encoded) == 0:
            raise ToolInputError("code 不能为空")
        if len(encoded) > max_bytes:
            raise ToolInputError("code 大小超过允许上限")
        return {"code": eff_code}

    if eff_b64 is not None:
        compact_b64 = re.sub(r"\s+", "", eff_b64)
        if len(compact_b64) > ((max_bytes + 2) // 3) * 4 + 8:
            raise ToolInputError("js_base64 大小超过允许上限")
        try:
            raw = base64.b64decode(compact_b64, validate=True)
        except (binascii.Error, ValueError):
            raise ToolInputError("js_base64 不是合法的 Base64 编码字符串") from None
        if len(raw) == 0:
            raise ToolInputError("js_base64 解码结果为空")
        if len(raw) > max_bytes:
            raise ToolInputError("js_base64 大小超过允许上限")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolInputError("js_base64 解码结果不是有效的 UTF-8 文本") from None
        return {"js_base64": compact_b64}

    if eff_path is not None:
        target = PurePosixPath(eff_path)
        if (
            not target.is_absolute()
            or not target.is_relative_to(mount)
            or target == mount
            or ".." in target.parts
            or "\\" in eff_path
            or not eff_path.isprintable()
        ):
            raise ToolInputError("js_path 必须指向侧车共享挂载目录下的文件")
        return {"js_path": str(target)}

    if file_store is None:
        raise ToolInputError("当前服务未配置文件存储，无法按 file_id 解析 JS 文件")

    try:
        stored = (
            file_store.find_extracted(eff_file_id, eff_member)
            if eff_member is not None
            else file_store.get(eff_file_id)
        )
    except (FileStoreError, OSError) as exc:
        raise ToolInputError("无法读取已存储的 JS 文件") from exc

    if stored is None:
        raise ToolInputError("目标 JS 文件不存在于文件存储中")

    size_bytes = getattr(stored, "size_bytes", 0)
    if isinstance(size_bytes, int) and size_bytes > max_bytes:
        raise ToolInputError("JS 输入文件大小超过允许上限")

    return {"js_path": str(mount / stored.file_id / "data" / stored.name)}


def _build_help_payload(plugin: Any) -> dict[str, Any]:
    stats_fn = getattr(plugin, "stats", None)
    status_snapshot = (
        stats_fn()
        if callable(stats_fn)
        else {"enabled": bool(getattr(plugin, "enabled", False))}
    )
    return {
        "ok": True,
        "tool": "js_analyze",
        "action": "help",
        "status": status_snapshot,
        "actions": {
            "inspect": {
                "summary": "解析 JS AST 元数据（SHA-256、行数/字节数、函数/类、eval/Function/with/Proxy/WebAssembly 计数与打包/混淆/JSVMP 启发式特征）。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": ["args.max_strings", "args.max_functions", "args.include_strings", "args.source_type"],
                "example": {"action": "inspect", "code": "function f(x){ return x ^ 0x5a; }"},
            },
            "simplify": {
                "summary": "运行保守高保真 Babel AST 静态化简（常量折叠、直链常量传播、只读字符串数组展开，保持 algorithm_certified=false）。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": ["args.max_chars", "args.max_passes", "args.preserve_comments", "args.source_type"],
                "example": {"action": "simplify", "code": "const a = 1 + 2 * 3; console.log(a);"},
            },
            "deobfuscate": {
                "summary": "调用 webcrack 进行反混淆与 webpack/browserify 解包（带超时保护，失败时 fail-soft 回退至 simplify）。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": ["args.unpack", "args.deobfuscate", "args.max_chars", "args.fallback_simplify", "args.webcrack_timeout_ms"],
                "example": {"action": "deobfuscate", "file_id": "<32-hex-file-id>", "args": {"unpack": True}},
            },
            "detect_vmp": {
                "summary": "使用 Babel AST 检测 JSVMP 分发器结构（while/for+switch、handler 映射表、PC 变量、字节码数组、嵌套 VM 与 WASM 胶水）。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": ["args.max_candidates", "args.min_switch_cases", "args.min_score", "args.snippet_chars", "args.source_type"],
                "example": {"action": "detect_vmp", "file_id": "<32-hex-file-id>", "args": {"max_candidates": 20}},
            },
            "env_probe": {
                "summary": "在隔离 node:vm 递归 Proxy 浏览器补环境中执行 JS，输出 missing_env、sinks、console_logs、ret 与 fap_recommended。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": [
                    "args.call_expr",
                    "args.env_stubs",
                    "args.deterministic_env(默认 True)",
                    "args.vm_timeout_ms(默认 3000, 上限 15000)",
                    "args.url",
                    "args.user_agent",
                ],
                "example": {
                    "action": "env_probe",
                    "file_id": "<32-hex-file-id>",
                    "args": {"call_expr": "sign('abc')", "deterministic_env": True, "env_stubs": {"navigator.userAgent": "Mozilla/5.0"}},
                },
            },
            "trace": {
                "summary": "Babel AST 自动插桩（switch 分发、函数调用、二元运算与属性读写）并在隔离 node:vm 中追踪，支持 fold_trace 折叠摘要。",
                "required": ["file_id OR code OR js_base64 OR js_path"],
                "optional": [
                    "args.call_expr",
                    "args.env_stubs",
                    "args.deterministic_env(默认 True)",
                    "args.max_events(默认 50000)",
                    "args.fold_trace(默认 True)",
                    "args.fold_max_lines(默认 200)",
                    "args.vm_timeout_ms",
                ],
                "example": {
                    "action": "trace",
                    "file_id": "<32-hex-file-id>",
                    "args": {"call_expr": "runVm(1, 2)", "fold_trace": True, "max_events": 50000},
                },
            },
            "batch_oracle": {
                "summary": "对最多 64 组独立输入在全新隔离 node:vm Context 中批量求值，并可选与 row0 差分。",
                "required": ["file_id OR code OR js_base64 OR js_path", "args.rows(1..64)"],
                "optional": [
                    "args.call_expr",
                    "args.env_stubs",
                    "args.deterministic_env(默认 True)",
                    "args.diff_from_row0(bool)",
                    "args.vm_timeout_ms",
                ],
                "example": {
                    "action": "batch_oracle",
                    "file_id": "<32-hex-file-id>",
                    "args": {
                        "rows": [{"tag": "a", "call_expr": "sign('1')"}, {"tag": "b", "call_expr": "sign('2')"}],
                        "diff_from_row0": True,
                    },
                },
            },
            "status": {
                "summary": "并发探测 JS/JSVMP UDS worker 池健康状态、忙碌态、断路器与 P95 延迟。",
                "required": [],
                "optional": ["timeout_seconds"],
                "example": {"action": "status"},
            },
            "help": {
                "summary": "返回 js_analyze 全部 action 的 schema 说明与示例。",
                "required": [],
                "optional": [],
                "example": {"action": "help"},
            },
        },
        "sandbox_api": (
            "在 ghidra_exec 中可直接调用同步只读接口：js.inspect(...)、js.simplify(...)、"
            "js.deobfuscate(...)、js.detect_vmp(...)、js.env_probe(...)、js.trace(...)、"
            "js.batch_oracle(...)、js.status()、js.help()。"
        ),
    }


async def _dispatch_js_action(
    *,
    plugin: Any,
    file_store: Any | None = None,
    action: str,
    file_id: str | None = None,
    code: str | None = None,
    js_base64: str | None = None,
    timeout_seconds: float | None = None,
    args: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """统一分发 `js_analyze` 与 `js.*` 沙箱动作。"""

    if not isinstance(action, str) or not action.strip():
        raise ToolInputError(
            "action 不能为空；支持 inspect、simplify、deobfuscate、detect_vmp、env_probe、trace、batch_oracle、status、help"
        )
    clean_action = action.strip().lower()
    if clean_action not in _JS_ACTIONS:
        raise ToolInputError("不支持的 js_analyze action；请调用 js_analyze(action='help') 查看支持列表")

    if args is not None and not isinstance(args, Mapping):
        raise ToolInputError("args 必须是 JSON 对象")
    merged: dict[str, Any] = dict(args) if args else {}

    eff_file_id = file_id if file_id is not None else merged.get("file_id")
    eff_code = code if code is not None else merged.get("code")
    eff_b64 = js_base64 if js_base64 is not None else merged.get("js_base64")
    eff_js_path = merged.get("js_path")
    eff_member = merged.get("member")
    eff_timeout = _validate_timeout_seconds(
        timeout_seconds if timeout_seconds is not None else merged.get("timeout_seconds")
    )

    if clean_action == "help":
        return _build_help_payload(plugin)

    if clean_action == "status":
        probe_timeout = eff_timeout if eff_timeout is not None else DEFAULT_HEALTH_TIMEOUT_SECONDS
        health_fn = getattr(plugin, "health_check", None)
        if callable(health_fn):
            health = await health_fn(timeout_seconds=probe_timeout)
            stats_payload = health["stats"]
            workers_payload = health["workers"]
        else:
            stats_fn = getattr(plugin, "stats", None)
            stats_payload = (
                stats_fn()
                if callable(stats_fn)
                else {"enabled": bool(getattr(plugin, "enabled", False))}
            )
            workers_payload = (
                stats_payload.get("worker_slots", [])
                if isinstance(stats_payload, Mapping)
                else []
            )
        return {
            "ok": True,
            "action": "status",
            "stats": stats_payload,
            "workers": workers_payload,
            **(
                {
                    k: v
                    for k, v in stats_payload.items()
                    if k not in {"ok", "action", "stats", "workers"}
                }
                if isinstance(stats_payload, Mapping)
                else {}
            ),
        }

    input_payload = await asyncio.to_thread(
        _resolve_js_input,
        plugin=plugin,
        file_store=file_store,
        file_id=eff_file_id,
        code=eff_code,
        js_base64=eff_b64,
        js_path=eff_js_path,
        member=eff_member,
    )
    payload: dict[str, Any] = dict(input_payload)

    if clean_action == "inspect":
        if merged.get("max_strings") is not None:
            payload["max_strings"] = _validate_positive_int(
                merged["max_strings"], minimum=1, maximum=_MAX_STRINGS_LIMIT
            )
        if merged.get("max_functions") is not None:
            payload["max_functions"] = _validate_positive_int(
                merged["max_functions"], minimum=1, maximum=_MAX_FUNCTIONS_LIMIT
            )
        if merged.get("include_strings") is not None:
            payload["include_strings"] = _validate_bool(merged["include_strings"])
        if merged.get("source_type") is not None:
            payload["source_type"] = _validate_source_type(merged["source_type"])
        _validate_common_options(merged, payload)
        return await plugin.run_job("inspect", payload, timeout_seconds=eff_timeout)

    if clean_action == "simplify":
        if merged.get("max_chars") is not None:
            payload["max_chars"] = _validate_positive_int(
                merged["max_chars"], minimum=1, maximum=_MAX_CODE_CHARS_OUTPUT
            )
        if merged.get("max_passes") is not None:
            payload["max_passes"] = _validate_positive_int(
                merged["max_passes"], minimum=1, maximum=_MAX_PASSES
            )
        if merged.get("preserve_comments") is not None:
            payload["preserve_comments"] = _validate_bool(merged["preserve_comments"])
        if merged.get("source_type") is not None:
            payload["source_type"] = _validate_source_type(merged["source_type"])
        _validate_common_options(merged, payload)
        return await plugin.run_job("simplify", payload, timeout_seconds=eff_timeout)

    if clean_action == "deobfuscate":
        if merged.get("max_chars") is not None:
            payload["max_chars"] = _validate_positive_int(
                merged["max_chars"], minimum=1, maximum=_MAX_CODE_CHARS_OUTPUT
            )
        for bool_key in ("unpack", "deobfuscate", "jsx", "mangle", "fallback_simplify"):
            if merged.get(bool_key) is not None:
                payload[bool_key] = _validate_bool(merged[bool_key])
        if merged.get("webcrack_timeout_ms") is not None:
            payload["webcrack_timeout_ms"] = _validate_positive_int(
                merged["webcrack_timeout_ms"], minimum=100, maximum=_MAX_WEBCRACK_TIMEOUT_MS
            )
        _validate_common_options(merged, payload)
        return await plugin.run_job("deobfuscate", payload, timeout_seconds=eff_timeout)

    if clean_action == "detect_vmp":
        if merged.get("max_candidates") is not None:
            payload["max_candidates"] = _validate_positive_int(
                merged["max_candidates"], minimum=1, maximum=_MAX_CANDIDATES
            )
        if merged.get("min_switch_cases") is not None:
            payload["min_switch_cases"] = _validate_positive_int(
                merged["min_switch_cases"], minimum=1, maximum=_MAX_SWITCH_CASES
            )
        if merged.get("min_score") is not None:
            payload["min_score"] = _validate_non_negative_number(merged["min_score"])
        if merged.get("snippet_chars") is not None:
            payload["snippet_chars"] = _validate_positive_int(
                merged["snippet_chars"], minimum=32, maximum=_MAX_SNIPPET_CHARS
            )
        if merged.get("source_type") is not None:
            payload["source_type"] = _validate_source_type(merged["source_type"])
        _validate_common_options(merged, payload)
        return await plugin.run_job("detect_vmp", payload, timeout_seconds=eff_timeout)

    if clean_action == "env_probe":
        if merged.get("call_expr") is not None:
            payload["call_expr"] = _validate_call_expr(merged["call_expr"])
        if merged.get("env_stubs") is not None:
            payload["env_stubs"] = _validate_env_stubs(merged["env_stubs"])
        if merged.get("deterministic_env") is not None:
            payload["deterministic_env"] = _validate_bool(merged["deterministic_env"])
        if merged.get("vm_timeout_ms") is not None:
            payload["vm_timeout_ms"] = _validate_positive_int(
                merged["vm_timeout_ms"], minimum=50, maximum=_MAX_VM_TIMEOUT_MS
            )
        if merged.get("max_missing_env") is not None:
            payload["max_missing_env"] = _validate_positive_int(
                merged["max_missing_env"], minimum=1, maximum=_MAX_MISSING_ENV
            )
        if merged.get("max_console_logs") is not None:
            payload["max_console_logs"] = _validate_positive_int(
                merged["max_console_logs"], minimum=1, maximum=_MAX_CONSOLE_LOGS
            )
        if merged.get("max_sinks") is not None:
            payload["max_sinks"] = _validate_positive_int(
                merged["max_sinks"], minimum=1, maximum=_MAX_SINKS
            )
        if merged.get("url") is not None:
            if not isinstance(merged["url"], str) or len(merged["url"]) > 2048:
                raise ToolInputError("url 必须是长度不超过 2048 的字符串")
            payload["url"] = merged["url"]
        if merged.get("user_agent") is not None:
            if not isinstance(merged["user_agent"], str) or len(merged["user_agent"]) > 1024:
                raise ToolInputError("user_agent 必须是长度不超过 1024 的字符串")
            payload["user_agent"] = merged["user_agent"]
        _validate_common_options(merged, payload)
        return await plugin.run_job("env_probe", payload, timeout_seconds=eff_timeout)

    if clean_action == "trace":
        if merged.get("call_expr") is not None:
            payload["call_expr"] = _validate_call_expr(merged["call_expr"])
        if merged.get("env_stubs") is not None:
            payload["env_stubs"] = _validate_env_stubs(merged["env_stubs"])
        if merged.get("deterministic_env") is not None:
            payload["deterministic_env"] = _validate_bool(merged["deterministic_env"])
        if merged.get("vm_timeout_ms") is not None:
            payload["vm_timeout_ms"] = _validate_positive_int(
                merged["vm_timeout_ms"], minimum=50, maximum=_MAX_VM_TIMEOUT_MS
            )
        if merged.get("max_events") is not None:
            payload["max_events"] = _validate_positive_int(
                merged["max_events"], minimum=1, maximum=_MAX_TRACE_EVENTS
            )
        if merged.get("fold_trace") is not None:
            payload["fold_trace"] = _validate_bool(merged["fold_trace"])
        if merged.get("fold_max_lines") is not None:
            payload["fold_max_lines"] = _validate_positive_int(
                merged["fold_max_lines"], minimum=1, maximum=_MAX_FOLD_LINES
            )
        for bool_key in (
            "instrument_switches",
            "instrument_calls",
            "instrument_binary",
            "instrument_props",
        ):
            if merged.get(bool_key) is not None:
                payload[bool_key] = _validate_bool(merged[bool_key])
        if merged.get("source_type") is not None:
            payload["source_type"] = _validate_source_type(merged["source_type"])
        _validate_common_options(merged, payload)
        return await plugin.run_job("trace", payload, timeout_seconds=eff_timeout)

    if clean_action == "batch_oracle":
        raw_rows = merged.get("rows")
        if (
            not isinstance(raw_rows, Sequence)
            or isinstance(raw_rows, (str, bytes))
            or len(raw_rows) == 0
        ):
            raise ToolInputError("batch_oracle 必须提供非空列表 args.rows")
        if len(raw_rows) > _MAX_BATCH_ROWS:
            raise ToolInputError("batch_oracle 的 rows 条数超过上限（最大 64 行）")
        norm_rows: list[dict[str, Any]] = []
        for item in raw_rows:
            if not isinstance(item, Mapping):
                raise ToolInputError("batch_oracle.rows 每项必须是对象")
            row: dict[str, Any] = {}
            if item.get("tag") is not None:
                if not isinstance(item["tag"], str):
                    raise ToolInputError("batch_oracle.rows[].tag 必须是字符串")
                row["tag"] = item["tag"]
            if item.get("call_expr") is not None:
                row["call_expr"] = _validate_call_expr(item["call_expr"])
            if item.get("args") is not None:
                row["args"] = _validate_row_args(item["args"])
            if item.get("env_stubs") is not None:
                row["env_stubs"] = _validate_env_stubs(item["env_stubs"])
            norm_rows.append(row)
        payload["rows"] = norm_rows
        if merged.get("call_expr") is not None:
            payload["call_expr"] = _validate_call_expr(merged["call_expr"])
        if merged.get("env_stubs") is not None:
            payload["env_stubs"] = _validate_env_stubs(merged["env_stubs"])
        if merged.get("deterministic_env") is not None:
            payload["deterministic_env"] = _validate_bool(merged["deterministic_env"])
        if merged.get("diff_from_row0") is not None:
            payload["diff_from_row0"] = _validate_bool(merged["diff_from_row0"])
        if merged.get("vm_timeout_ms") is not None:
            payload["vm_timeout_ms"] = _validate_positive_int(
                merged["vm_timeout_ms"], minimum=50, maximum=_MAX_VM_TIMEOUT_MS
            )
        _validate_common_options(merged, payload)
        return await plugin.run_job("batch_oracle", payload, timeout_seconds=eff_timeout)

    raise ToolInputError("不支持的 js_analyze action")


def build_js_sandbox_api(
    js_plugin: Any,
    *,
    file_store: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `js.*` 方法字典（运行于 JS 专属事件循环）。"""

    def _call(
        action: str,
        *,
        file_id: str | None = None,
        code: str | None = None,
        js_base64: str | None = None,
        timeout_seconds: float | None = None,
        args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return run_coro_on_js_loop(
            _dispatch_js_action(
                plugin=js_plugin,
                file_store=file_store,
                action=action,
                file_id=file_id,
                code=code,
                js_base64=js_base64,
                timeout_seconds=timeout_seconds,
                args=args,
            )
        )

    def inspect(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return _call(
            "inspect",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=kwargs or None,
        )

    def simplify(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        max_chars: int | None = None,
        max_passes: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if max_chars is not None:
            call_args["max_chars"] = max_chars
        if max_passes is not None:
            call_args["max_passes"] = max_passes
        return _call(
            "simplify",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def deobfuscate(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        unpack: bool | None = None,
        max_chars: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if unpack is not None:
            call_args["unpack"] = unpack
        if max_chars is not None:
            call_args["max_chars"] = max_chars
        return _call(
            "deobfuscate",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def detect_vmp(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        max_candidates: int | None = None,
        min_switch_cases: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if max_candidates is not None:
            call_args["max_candidates"] = max_candidates
        if min_switch_cases is not None:
            call_args["min_switch_cases"] = min_switch_cases
        return _call(
            "detect_vmp",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def env_probe(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        call_expr: str | None = None,
        env_stubs: Mapping[str, Any] | None = None,
        deterministic_env: bool | None = None,
        vm_timeout_ms: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if call_expr is not None:
            call_args["call_expr"] = call_expr
        if env_stubs is not None:
            call_args["env_stubs"] = dict(env_stubs)
        if deterministic_env is not None:
            call_args["deterministic_env"] = deterministic_env
        if vm_timeout_ms is not None:
            call_args["vm_timeout_ms"] = vm_timeout_ms
        return _call(
            "env_probe",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def trace(
        file_id: str | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        call_expr: str | None = None,
        env_stubs: Mapping[str, Any] | None = None,
        deterministic_env: bool | None = None,
        max_events: int | None = None,
        fold_trace: bool | None = None,
        fold_max_lines: int | None = None,
        vm_timeout_ms: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if call_expr is not None:
            call_args["call_expr"] = call_expr
        if env_stubs is not None:
            call_args["env_stubs"] = dict(env_stubs)
        if deterministic_env is not None:
            call_args["deterministic_env"] = deterministic_env
        if max_events is not None:
            call_args["max_events"] = max_events
        if fold_trace is not None:
            call_args["fold_trace"] = fold_trace
        if fold_max_lines is not None:
            call_args["fold_max_lines"] = fold_max_lines
        if vm_timeout_ms is not None:
            call_args["vm_timeout_ms"] = vm_timeout_ms
        return _call(
            "trace",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def batch_oracle(
        file_id: str | None = None,
        rows: Sequence[Mapping[str, Any]] | None = None,
        *,
        code: str | None = None,
        js_base64: str | None = None,
        call_expr: str | None = None,
        env_stubs: Mapping[str, Any] | None = None,
        deterministic_env: bool | None = None,
        diff_from_row0: bool | None = None,
        vm_timeout_ms: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if rows is not None:
            call_args["rows"] = [dict(r) for r in rows]
        if call_expr is not None:
            call_args["call_expr"] = call_expr
        if env_stubs is not None:
            call_args["env_stubs"] = dict(env_stubs)
        if deterministic_env is not None:
            call_args["deterministic_env"] = deterministic_env
        if diff_from_row0 is not None:
            call_args["diff_from_row0"] = diff_from_row0
        if vm_timeout_ms is not None:
            call_args["vm_timeout_ms"] = vm_timeout_ms
        return _call(
            "batch_oracle",
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def status(*, timeout_seconds: float | None = None) -> dict[str, Any]:
        return _call("status", timeout_seconds=timeout_seconds)

    def help_info() -> dict[str, Any]:
        return _call("help")

    api: dict[str, Callable[..., Any]] = {
        "inspect": inspect,
        "simplify": simplify,
        "deobfuscate": deobfuscate,
        "detect_vmp": detect_vmp,
        "env_probe": env_probe,
        "trace": trace,
        "batch_oracle": batch_oracle,
        "status": status,
        "help": help_info,
    }
    for name, fn in api.items():
        fn.__doc__ = JS_SANDBOX_DOCS.get(f"js.{name}", "")
    return api


def register_js_tools(
    registry: ToolRegistry,
    *,
    js_plugin: JsPlugin | None = None,
    plugin: JsPlugin | None = None,
    file_store: Any | None = None,
) -> None:
    """将可选 `js_analyze` 工具注册到 group='js'（仅显式启用时挂载）。"""

    eff_plugin = js_plugin if js_plugin is not None else plugin
    if eff_plugin is None:
        raise TypeError("register_js_tools requires js_plugin")

    async def js_analyze(
        action: str,
        file_id: str | None = None,
        code: str | None = None,
        js_base64: str | None = None,
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_js_action(
            plugin=eff_plugin,
            file_store=file_store,
            action=action,
            file_id=file_id,
            code=code,
            js_base64=js_base64,
            timeout_seconds=timeout_seconds,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="js_analyze",
            group="js",
            scope="workspace",
            execution_lane="control",
            description=(
                "输入输出与副作用：可选 JS/JSVMP (Node.js+Babel+webcrack+node:vm) 隔离反混淆与动态探针侧车工具（只读、隔离 UDS worker 池，"
                "支持 file_id / code / js_base64 / js_path 输入）；"
                "按 action 分发：inspect（AST 元数据与混淆特征）、simplify（保守 Babel AST 静态化简）、"
                "deobfuscate（webcrack 反混淆/解包，支持 fail-soft 回退）、detect_vmp（JSVMP 分发器与 handler 结构检测）、"
                "env_probe（递归 Proxy 浏览器补环境探测，输出 missing_env/sinks/fap_recommended）、"
                "trace（AST 插桩追踪与 fold_trace 折叠摘要）、batch_oracle（批量隔离 node:vm 预言机求值）、"
                "status、help。\n"
                "何时使用：分析混淆 JavaScript、WebPack 包、JSVMP 虚拟机保护脚本或进行隔离补环境/追踪/批量求值时直接调用；"
                "亦可在 ghidra_exec 中直接调用只读同步接口 js.*。"
            ),
            handler=js_analyze,
            annotations=_JS_ANNOTATIONS,
        )
    )


__all__ = [
    "JS_SANDBOX_DOCS",
    "_dispatch_js_action",
    "build_js_sandbox_api",
    "register_js_tools",
]
