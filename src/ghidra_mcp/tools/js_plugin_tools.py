"""可选 JS/JSVMP (Node.js + Babel + webcrack + node:vm) 分析与反混淆插件工具注册（group="js"，仅显式启用后挂载）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
import json
from typing import Any
from urllib.parse import urlsplit

from ..js_plugin import (
    DEFAULT_FILES_MOUNT,
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_MAX_INPUT_BYTES,
    MAX_TIMEOUT_SECONDS,
    JsPlugin,
    run_coro_on_js_loop,
)
from ..registry import ToolRegistry
from ._plugin_common import (
    COMMON_EXEC_SPECS,
    apply_field_specs,
    build_help_payload,
    build_sandbox_api,
    dispatch_plugin_status,
    extract_exclusive_source,
    register_plugin_tool,
    resolve_mount_file_path,
    validate_action_and_args,
    validate_b64_bytes,
    validate_sequence,
    validate_timeout_seconds,
)
from .navigation import ToolInputError

_SOURCE_TYPES = frozenset({"script", "module", "unambiguous"})
_VALID_TRACE_OPS = frozenset({"switch", "call", "binary", "prop_read", "prop_write"})

JS_SANDBOX_DOCS: dict[str, str] = {
    "js.inspect": "js.inspect(file_id=None, *, code=None, js_base64=None, timeout_seconds=None, **kwargs) -> dict — Parse JS AST metadata: SHA-256, line/byte counts, functions, classes, eval/Function/with/Proxy/WebAssembly counts, and bundler/obfuscator/JSVMP heuristics.",
    "js.simplify": "js.simplify(file_id=None, *, code=None, js_base64=None, max_chars=None, max_passes=None, timeout_seconds=None, **kwargs) -> dict — Run conservative high-fidelity Babel AST static simplification (literal folding, constant propagation, read-only string array indexing).",
    "js.deobfuscate": "js.deobfuscate(file_id=None, *, code=None, js_base64=None, unpack=None, max_chars=None, timeout_seconds=None, **kwargs) -> dict — Run webcrack deobfuscation and bundle unpacking with bounded timeout and fail-soft fallback to simplify.",
    "js.detect_vmp": "js.detect_vmp(file_id=None, *, code=None, js_base64=None, max_candidates=None, min_switch_cases=None, timeout_seconds=None, **kwargs) -> dict — Detect JSVMP dispatchers (while/for+switch, mapped handler tables, PC vars, bytecode arrays, nested VMs, WASM glue) and return ranked candidates.",
    "js.env_probe": "js.env_probe(file_id=None, *, code=None, js_base64=None, call_expr=None, env_stubs=None, deterministic_env=True, vm_timeout_ms=None, timeout_seconds=None, **kwargs) -> dict — Execute JS in isolated node:vm with a recursive Proxy browser environment, reporting missing_env, sinks, console_logs, ret, and fap_recommended.",
    "js.trace": "js.trace(file_id=None, *, code=None, js_base64=None, call_expr=None, env_stubs=None, deterministic_env=True, max_events=50000, fold_trace=True, fold_max_lines=200, vm_timeout_ms=None, timeout_seconds=None, **kwargs) -> dict — Auto-instrument JS via Babel AST (switch discriminants, calls, binary ops, property reads/writes) and run in isolated node:vm with folded trace summary.",
    "js.batch_oracle": "js.batch_oracle(file_id=None, rows=None, *, code=None, js_base64=None, call_expr=None, env_stubs=None, deterministic_env=True, diff_from_row0=False, vm_timeout_ms=None, timeout_seconds=None, **kwargs) -> dict — Execute up to 64 independent input rows in fresh isolated node:vm contexts with optional row0 diff.",
    "js.status": "js.status(*, timeout_seconds=None) -> dict — Probe JS/JSVMP UDS sidecar worker pool health, busy state, circuit breakers, and latency stats.",
    "js.help": "js.help() -> dict — Return full js_analyze action schema, parameters, and usage examples.",
}

_SRC_REQ = ("file_id OR code OR js_base64 OR js_path",)
_JS_HELP_ACTIONS: dict[str, tuple[Any, ...]] = {
    "inspect": ("解析 JS AST 元数据（SHA-256、行数/字节数、函数/类、eval/Function/with/Proxy/WebAssembly 计数与打包/混淆/JSVMP 启发式特征）。", _SRC_REQ, ("args.max_strings", "args.max_functions", "args.include_strings", "args.source_type"), {"action": "inspect", "code": "function f(x){ return x ^ 0x5a; }"}),
    "simplify": ("运行保守高保真 Babel AST 静态化简（常量折叠、直链常量传播、只读字符串数组展开，保持 algorithm_certified=false）。", _SRC_REQ, ("args.max_chars", "args.max_passes", "args.preserve_comments", "args.source_type"), {"action": "simplify", "code": "const a = 1 + 2 * 3; console.log(a);"}),
    "deobfuscate": ("调用 webcrack 进行反混淆与 webpack/browserify 解包（带超时保护，失败时 fail-soft 回退至 simplify）。", _SRC_REQ, ("args.unpack", "args.deobfuscate", "args.max_chars", "args.fallback_simplify", "args.webcrack_timeout_ms"), {"action": "deobfuscate", "file_id": "<32-hex-file-id>", "args": {"unpack": True}}),
    "detect_vmp": ("使用 Babel AST 检测 JSVMP 分发器结构（while/for+switch、handler 映射表、PC 变量、字节码数组、嵌套 VM 与 WASM 胶水）。", _SRC_REQ, ("args.max_candidates", "args.min_switch_cases", "args.min_score", "args.snippet_chars", "args.source_type"), {"action": "detect_vmp", "file_id": "<32-hex-file-id>", "args": {"max_candidates": 20}}),
    "env_probe": ("在隔离 node:vm 递归 Proxy 浏览器补环境中执行 JS，输出 missing_env、sinks、console_logs、ret 与 fap_recommended。", _SRC_REQ, ("args.call_expr", "args.env_stubs", "args.deterministic_env(默认 True)", "args.vm_timeout_ms(默认 3000, 上限 15000)", "args.url", "args.user_agent"), {"action": "env_probe", "file_id": "<32-hex-file-id>", "args": {"call_expr": "sign('abc')", "deterministic_env": True, "env_stubs": {"navigator.userAgent": "Mozilla/5.0"}}}),
    "trace": ("Babel AST 自动插桩（switch 分发、函数调用、二元运算与属性读写）并在隔离 node:vm 中追踪，支持 fold_trace 折叠摘要。", _SRC_REQ, ("args.call_expr", "args.entry_fn", "args.env_stubs", "args.deterministic_env(默认 True)", "args.max_events(默认 50000)", "args.fold_trace(默认 True)", "args.fold_max_lines(默认 200)", "args.trace_ops", "args.vm_timeout_ms", "args.url", "args.user_agent"), {"action": "trace", "file_id": "<32-hex-file-id>", "args": {"call_expr": "runVm(1, 2)", "fold_trace": True, "max_events": 50000}}),
    "batch_oracle": ("对最多 64 组独立输入在全新隔离 node:vm Context 中批量求值，并可选与 row0 差分。", (*_SRC_REQ, "args.rows(1..64)"), ("args.call_expr", "args.entry_fn", "args.env_stubs", "args.deterministic_env(默认 True)", "args.diff_from_row0(bool)", "args.vm_timeout_ms", "args.url", "args.user_agent"), {"action": "batch_oracle", "file_id": "<32-hex-file-id>", "args": {"rows": [{"tag": "a", "call_expr": "sign('1')"}, {"tag": "b", "call_expr": "sign('2')"}], "diff_from_row0": True}}),
    "status": ("并发探测 JS/JSVMP UDS worker 池健康状态、忙碌态、断路器与 P95 延迟。", (), ("timeout_seconds",), {"action": "status"}),
    "help": ("返回 js_analyze 全部 action 的 schema 说明与示例。", (), (), {"action": "help"}),
}
_JS_ACTIONS = frozenset(_JS_HELP_ACTIONS)
_JS_SANDBOX_API_TEXT = (
    "在 ghidra_exec 中可直接调用同步只读接口：js.inspect(...)、js.simplify(...)、"
    "js.deobfuscate(...)、js.detect_vmp(...)、js.env_probe(...)、js.trace(...)、"
    "js.batch_oracle(...)、js.status()、js.help()。"
)


def _validate_env_stubs(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping) or len(raw) > 256:
        raise ToolInputError("env_stubs 必须是键数量不超过 256 的 JSON 对象")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise ToolInputError("env_stubs 的键必须是非空字符串")
        out[k.strip()] = v
    try:
        serialized = json.dumps(out, ensure_ascii=False)
    except (TypeError, ValueError):
        raise ToolInputError("env_stubs 必须可序列化为 JSON") from None
    if len(serialized.encode("utf-8")) > 262_144:
        raise ToolInputError("env_stubs 大小超过允许上限")
    return out


def _validate_row_args(raw: Any) -> list[Any]:
    items = validate_sequence(raw, max_len=64)
    try:
        json.dumps(items, ensure_ascii=False)
    except (TypeError, ValueError):
        raise ToolInputError("batch_oracle 行参数 args 必须可序列化为 JSON") from None
    return items


def _validate_batch_rows(raw_rows: Any) -> list[dict[str, Any]]:
    norm_rows: list[dict[str, Any]] = []
    for item in validate_sequence(raw_rows, min_len=1, max_len=64):
        if not isinstance(item, Mapping):
            raise ToolInputError("batch_oracle.rows 每项必须是对象")
        row: dict[str, Any] = {}
        apply_field_specs(
            item,
            row,
            {"tag": ("str", None), "call_expr": ("non_empty_str", 4_096), "args": _validate_row_args, "env_stubs": _validate_env_stubs},
        )
        norm_rows.append(row)
    return norm_rows


def _validate_trace_ops(raw: Any) -> list[str]:
    items = validate_sequence(raw, min_len=1, max_len=16)
    out: list[str] = []
    for item in items:
        if not isinstance(item, str) or (clean := item.strip().lower()) not in _VALID_TRACE_OPS:
            raise ToolInputError("trace_ops 仅支持 switch、call、binary、prop_read、prop_write")
        if clean not in out:
            out.append(clean)
    return out


def _merge_url_ua_into_env_stubs(payload: dict[str, Any]) -> None:
    raw_url = payload.get("url")
    raw_ua = payload.get("user_agent")
    clean_url = raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else ""
    clean_ua = raw_ua.strip() if isinstance(raw_ua, str) and raw_ua.strip() else ""
    if not clean_url and not clean_ua:
        return
    stubs = dict(payload.get("env_stubs") or {})
    if clean_ua:
        stubs.setdefault("navigator.userAgent", clean_ua)
    if clean_url:
        stubs.setdefault("location.href", clean_url)
        parsed = urlsplit(clean_url)
        if parsed.scheme and parsed.netloc:
            stubs.setdefault("location.protocol", f"{parsed.scheme}:")
            stubs.setdefault("location.host", parsed.netloc)
            stubs.setdefault("location.hostname", parsed.hostname or "")
            stubs.setdefault("location.origin", f"{parsed.scheme}://{parsed.netloc}")
            stubs.setdefault("location.pathname", parsed.path or "/")
            stubs.setdefault("location.search", f"?{parsed.query}" if parsed.query else "")
            stubs.setdefault("location.hash", f"#{parsed.fragment}" if parsed.fragment else "")
            if parsed.port:
                stubs.setdefault("location.port", str(parsed.port))
    payload["env_stubs"] = stubs


_VM_SHARED_SPECS: dict[str, Any] = {
    "call_expr": ("non_empty_str", 4_096), "entry_fn": ("non_empty_str", 512),
    "env_stubs": _validate_env_stubs, "deterministic_env": ("bool",),
    "vm_timeout_ms": ("int", 50, 15_000), "url": ("str", 2_048), "user_agent": ("str", 1_024),
    "aggressive_proxy": ("bool",), "allow_wasm": ("bool",),
}
_ACTION_FIELD_SPECS: dict[str, dict[str, Any]] = {
    "inspect": {"max_strings": ("int", 1, 5_000), "max_functions": ("int", 1, 5_000), "include_strings": ("bool",), "source_type": ("enum", _SOURCE_TYPES)},
    "simplify": {"max_chars": ("int", 1, 500_000), "max_passes": ("int", 1, 32), "preserve_comments": ("bool",), "source_type": ("enum", _SOURCE_TYPES)},
    "deobfuscate": {"max_chars": ("int", 1, 500_000), "webcrack_timeout_ms": ("int", 100, 30_000), **{k: ("bool",) for k in ("unpack", "deobfuscate", "jsx", "mangle", "fallback_simplify")}},
    "detect_vmp": {"max_candidates": ("int", 1, 200), "min_switch_cases": ("int", 1, 1_000), "min_score": ("nonneg",), "snippet_chars": ("int", 32, 4_000), "source_type": ("enum", _SOURCE_TYPES)},
    "env_probe": {**_VM_SHARED_SPECS, "max_missing_env": ("int", 1, 2_000), "max_console_logs": ("int", 1, 1_000), "max_sinks": ("int", 1, 1_000)},
    "trace": {**_VM_SHARED_SPECS, "max_events": ("int", 1, 200_000), "fold_trace": ("bool",), "fold_max_lines": ("int", 1, 5_000), "trace_ops": _validate_trace_ops, "source_type": ("enum", _SOURCE_TYPES), **{k: ("bool",) for k in ("instrument_switches", "instrument_calls", "instrument_binary", "instrument_props")}},
    "batch_oracle": {**_VM_SHARED_SPECS, "diff_from_row0": ("bool",)},
}


def _resolve_js_input(
    *, plugin: Any, file_store: Any | None, file_id: Any, code: Any, js_base64: Any, js_path: Any, member: Any = None
) -> dict[str, Any]:
    if member is not None and not isinstance(member, str):
        raise ToolInputError("member 必须是字符串")
    eff_member = member.strip() if isinstance(member, str) and member.strip() else None
    kind, val = extract_exclusive_source(
        {"file_id": file_id, "code": code, "js_base64": js_base64, "js_path": js_path},
        preserve_raw_keys=frozenset({"code"}),
    )
    max_bytes = int(getattr(getattr(plugin, "config", None), "max_input_bytes", DEFAULT_MAX_INPUT_BYTES))
    if kind == "code":
        if len(val.encode("utf-8")) > max_bytes:
            raise ToolInputError("code 大小超过允许上限")
        return {"code": val}
    if kind == "js_base64":
        return {"js_base64": validate_b64_bytes(val, max_bytes=max_bytes, require_utf8=True)}
    return {
        "js_path": resolve_mount_file_path(
            plugin=plugin, file_store=file_store,
            file_id=val if kind == "file_id" else None,
            mount_path=val if kind == "js_path" else None,
            member=eff_member, default_max_bytes=DEFAULT_MAX_INPUT_BYTES, default_mount=DEFAULT_FILES_MOUNT,
        )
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
    clean_action, merged = validate_action_and_args(action, args, allowed=_JS_ACTIONS)
    eff_timeout = validate_timeout_seconds(
        timeout_seconds if timeout_seconds is not None else merged.get("timeout_seconds"),
        max_timeout=MAX_TIMEOUT_SECONDS,
    )
    if clean_action == "help":
        return build_help_payload(plugin, tool="js_analyze", actions=_JS_HELP_ACTIONS, sandbox_api=_JS_SANDBOX_API_TEXT)
    if clean_action == "status":
        return await dispatch_plugin_status(plugin, timeout_seconds=eff_timeout, default_timeout=DEFAULT_HEALTH_TIMEOUT_SECONDS)

    payload = await asyncio.to_thread(
        _resolve_js_input,
        plugin=plugin, file_store=file_store,
        file_id=file_id if file_id is not None else merged.get("file_id"),
        code=code if code is not None else merged.get("code"),
        js_base64=js_base64 if js_base64 is not None else merged.get("js_base64"),
        js_path=merged.get("js_path"), member=merged.get("member"),
    )
    if clean_action == "batch_oracle":
        payload["rows"] = _validate_batch_rows(merged.get("rows"))
    apply_field_specs(merged, payload, _ACTION_FIELD_SPECS[clean_action])
    apply_field_specs(merged, payload, COMMON_EXEC_SPECS)
    for timeout_alias in ("vm_timeout_ms", "webcrack_timeout_ms"):
        if timeout_alias in payload:
            payload.setdefault("timeout_ms", payload.pop(timeout_alias))
    if clean_action in ("env_probe", "trace", "batch_oracle"):
        _merge_url_ua_into_env_stubs(payload)
    return await plugin.run_job(clean_action, payload, timeout_seconds=eff_timeout)


_JS_SANDBOX_METHODS: dict[str, tuple[str, ...]] = {
    "inspect": ("file_id",), "simplify": ("file_id",), "deobfuscate": ("file_id",),
    "detect_vmp": ("file_id",), "env_probe": ("file_id",), "trace": ("file_id",),
    "batch_oracle": ("file_id", "rows"), "status": (), "help": (),
}


def build_js_sandbox_api(js_plugin: Any, *, file_store: Any | None = None) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `js.*` 方法字典（运行于 JS 专属事件循环）。"""
    return build_sandbox_api(
        run_on_loop=run_coro_on_js_loop,
        dispatcher=_dispatch_js_action,
        fixed_kwargs={"plugin": js_plugin, "file_store": file_store},
        top_level_keys=frozenset({"file_id", "code", "js_base64", "timeout_seconds"}),
        method_specs=_JS_SANDBOX_METHODS,
        docs=JS_SANDBOX_DOCS,
        doc_prefix="js",
    )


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
            plugin=eff_plugin, file_store=file_store,
            action=action, file_id=file_id, code=code, js_base64=js_base64,
            timeout_seconds=timeout_seconds, args=args,
        )

    register_plugin_tool(
        registry,
        name="js_analyze",
        group="js",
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
    )


__all__ = ["JS_SANDBOX_DOCS", "_dispatch_js_action", "build_js_sandbox_api", "register_js_tools"]
