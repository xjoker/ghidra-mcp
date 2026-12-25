"""可选 WASM (WABT + Binaryen + Wasmtime) 分析与仿真插件工具注册（group="wasm"，仅显式启用后挂载）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any

from ..registry import ToolRegistry
from ..wasm_plugin import (
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    WasmPlugin,
    run_coro_on_wasm_loop,
)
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
    validate_hex_string,
    validate_positive_int,
    validate_sequence,
    validate_str,
    validate_timeout_seconds,
)
from .navigation import ToolInputError

_WASM_MAGIC = b"\x00asm"
_DECOMPILE_FORMATS = frozenset({"decompile", "wat"})
_VALID_TYPED_ARG_KINDS = frozenset({"i32", "i64", "f32", "f64", "bytes", "utf8", "out_buf"})
_MAX_MEM_BYTES = 4 * 1024 * 1024

WASM_SANDBOX_DOCS: dict[str, str] = {
    "wasm.inspect": "wasm.inspect(file_id=None, *, program_id=None, wasm_base64=None, timeout_seconds=None, **kwargs) -> dict — Parse WASM binary structure: sections, types, imports, exports, functions, memories, tables, globals, data_segments, and call_graph.",
    "wasm.decompile": "wasm.decompile(file_id=None, *, program_id=None, wasm_base64=None, function=None, format='decompile', optimize=False, max_chars=60000, timeout_seconds=None, **kwargs) -> dict — Decompile WASM via wasm-decompile or wasm2wat (set optimize=True to pre-run wasm-opt -O3).",
    "wasm.disasm": "wasm.disasm(file_id=None, *, program_id=None, wasm_base64=None, function=None, max_lines=None, max_insns=None, timeout_seconds=None, **kwargs) -> dict — Disassemble WASM module or a single function via wasm-objdump -d (with wasm2wat fallback).",
    "wasm.strings": "wasm.strings(file_id=None, *, program_id=None, wasm_base64=None, min_length=4, contains=None, query=None, limit=200, timeout_seconds=None, **kwargs) -> dict — Scan WASM data segments for printable ASCII/UTF-8 strings with linear-memory offsets.",
    "wasm.search": "wasm.search(file_id=None, *, program_id=None, wasm_base64=None, query=None, contains=None, hex_pattern=None, int_value=None, mnemonic=None, pattern=None, limit=200, timeout_seconds=None, **kwargs) -> dict — Search WASM data segments by ASCII/UTF-8 query/contains, hex bytes, or little-endian integer, or search disassembly by mnemonic/pattern.",
    "wasm.call": "wasm.call(file_id=None, export=None, *, program_id=None, wasm_base64=None, args=None, memory_writes=None, read_memory=None, max_fuel=None, init_max_fuel=None, auto_stub=True, import_stubs=None, timeout_seconds=None, **kwargs) -> dict — Execute an exported WASM function in isolated Wasmtime with fuel limits, auto-stubbed imports, and memory I/O.",
    "wasm.batch_oracle": "wasm.batch_oracle(file_id=None, export=None, rows=None, *, program_id=None, wasm_base64=None, diff_from_row0=False, max_fuel=None, init_max_fuel=None, auto_stub=True, import_stubs=None, timeout_seconds=None, **kwargs) -> dict — Execute up to 64 independent input rows against an exported WASM function in fresh isolated Wasmtime stores.",
    "wasm.memory_dump": "wasm.memory_dump(file_id=None, *, program_id=None, wasm_base64=None, offset=None, size=None, init_max_fuel=None, auto_stub=True, import_stubs=None, timeout_seconds=None, **kwargs) -> dict — Instantiate the WASM module and dump linear memory (or active data segments) with hex, SHA-256, and page count.",
    "wasm.status": "wasm.status(*, timeout_seconds=None) -> dict — Probe WASM UDS sidecar worker pool health, busy state, circuit breakers, and latency stats.",
    "wasm.help": "wasm.help() -> dict — Return full wasm_analyze action schema, parameters, and usage examples.",
}

_SRC_REQ = ("file_id OR program_id OR wasm_base64",)
_WASM_HELP_ACTIONS: dict[str, tuple[Any, ...]] = {
    "inspect": ("解析 WASM 二进制结构元数据（sections / types / imports / exports / functions / memories / tables / globals / data_segments / call_graph）。", _SRC_REQ, ("args.include_call_graph", "args.validate", "args.max_output_bytes", "args.timeout_ms"), {"action": "inspect", "file_id": "<32-hex-file-id>"}),
    "decompile": ("反编译 WASM 为类 C 伪代码（wasm-decompile）或文本格式（format='wat'），支持 optimize=True 预跑 wasm-opt -O3。", _SRC_REQ, ("function", "args.format('decompile'|'wat')", "args.optimize(bool)", "args.max_chars(默认 60000)"), {"action": "decompile", "file_id": "<32-hex-file-id>", "function": "check_flag", "args": {"optimize": True, "max_chars": 60000}}),
    "disasm": ("通过 wasm-objdump -d（或 wasm2wat 回退）反汇编 WASM 模块或指定函数。", _SRC_REQ, ("function", "args.max_lines", "args.max_instructions / args.max_insns", "args.max_chars"), {"action": "disasm", "file_id": "<32-hex-file-id>", "function": "transform"}),
    "strings": ("扫描 WASM data_segments 提取可打印 ASCII/UTF-8 字符串及线性内存偏移。", _SRC_REQ, ("args.min_length(默认 4)", "args.contains / query", "args.limit(默认 200)"), {"action": "strings", "file_id": "<32-hex-file-id>", "args": {"min_length": 4, "limit": 100}}),
    "search": ("检索 data_segments 中的十六进制字节模式、ASCII 子串或 32/64 位小端整数，或检索反汇编指令/模式。", (*_SRC_REQ, "query OR args.hex_pattern OR args.int_value OR args.ascii/args.contains/args.query OR args.mnemonic OR args.pattern"), ("function", "args.bitwidth(32|64)", "args.regex(bool)", "args.limit(默认 200)"), {"action": "search", "file_id": "<32-hex-file-id>", "args": {"hex_pattern": "deadbeef"}}),
    "call": ("在隔离 Wasmtime 中按 fuel 预算调用导出函数（支持 auto_stub、import_stubs、线性内存读写与类型化缓冲参数）。", (*_SRC_REQ, "export"), ("args.args / args.call_args", "args.memory_writes([{offset, hex}])", "args.read_memory([{offset, size}])", "args.max_fuel(默认 5000000)", "args.init_max_fuel(默认 15000000)", "args.auto_stub(默认 True)", "args.import_stubs({mod.name: val})"), {"action": "call", "file_id": "<32-hex-file-id>", "export": "add", "args": {"args": [19, 23], "max_fuel": 1000000, "auto_stub": True}}),
    "batch_oracle": ("对最多 64 组独立输入在全新隔离 Wasmtime Store 中批量求值，并可选与 row0 差分。", (*_SRC_REQ, "export", "args.rows(1..64)"), ("args.diff_from_row0(bool)", "args.max_fuel", "args.init_max_fuel", "args.auto_stub", "args.import_stubs"), {"action": "batch_oracle", "file_id": "<32-hex-file-id>", "export": "hash_u32", "args": {"rows": [{"tag": "a", "args": [1]}, {"tag": "b", "args": [2]}], "diff_from_row0": True}}),
    "memory_dump": ("实例化 WASM 模块并转储指定线性内存区间或活跃数据段（含 hex、SHA-256 与内存页数）。", _SRC_REQ, ("args.offset", "args.size", "args.init_max_fuel", "args.auto_stub", "args.import_stubs"), {"action": "memory_dump", "file_id": "<32-hex-file-id>", "args": {"offset": "0x1000", "size": 256}}),
    "status": ("并发探测 WASM UDS worker 池健康状态、忙碌态、断路器与 P95 延迟。", (), ("timeout_seconds",), {"action": "status"}),
    "help": ("返回 wasm_analyze 全部 action 的 schema 说明与示例。", (), (), {"action": "help"}),
}
_WASM_ACTIONS = frozenset(_WASM_HELP_ACTIONS)
_WASM_SANDBOX_API_TEXT = (
    "在 ghidra_exec 中可直接调用同步只读接口：wasm.inspect(...)、wasm.decompile(...)、"
    "wasm.disasm(...)、wasm.strings(...)、wasm.search(...)、wasm.call(...)、"
    "wasm.batch_oracle(...)、wasm.memory_dump(...)、wasm.status()、wasm.help()。"
)


def _validate_offset(raw: Any) -> int | str:
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    if isinstance(raw, str) and raw.strip():
        cleaned = raw.strip()
        try:
            if int(cleaned, 0) >= 0:
                return cleaned
        except ValueError:
            pass
    raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")


def _validate_function_selector(raw: Any) -> str | int:
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    raise ToolInputError("function 必须是非空函数名字符串或非负函数索引")


def _validate_call_args(raw: Any) -> list[Any]:
    out: list[Any] = []
    for item in validate_sequence(raw, max_len=64):
        if isinstance(item, bool):
            raise ToolInputError("WASM 调用参数不支持布尔类型，请使用整数、浮点数或类型化参数对象")
        if isinstance(item, (int, float)):
            out.append(item)
        elif isinstance(item, Mapping):
            kind = item.get("type")
            if not isinstance(kind, str) or kind.strip().lower() not in _VALID_TYPED_ARG_KINDS:
                raise ToolInputError("类型化参数对象的 type 必须是 i32、i64、f32、f64、bytes、utf8 或 out_buf")
            out.append({**item, "type": kind.strip().lower()})
        else:
            raise ToolInputError("WASM 调用参数必须是整数、浮点数或类型化参数对象")
    return out


def _validate_memory_writes(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in validate_sequence(raw, max_len=64):
        if not isinstance(item, Mapping) or item.get("offset") is None:
            raise ToolInputError("memory_writes 每项必须是包含 offset 的对象")
        entry = {**item, "offset": _validate_offset(item["offset"])}
        if item.get("hex") is not None:
            entry["hex"] = validate_hex_string(item["hex"], max_bytes=_MAX_MEM_BYTES)
        elif item.get("utf8") is not None:
            validate_str(item["utf8"])
        elif item.get("bytes_base64") is not None:
            validate_str(item["bytes_base64"], non_empty=True)
        else:
            raise ToolInputError("memory_writes 每项必须提供 hex、utf8 或 bytes_base64 之一")
        out.append(entry)
    return out


def _validate_read_memory(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in validate_sequence(raw, max_len=64):
        if not isinstance(item, Mapping) or item.get("offset") is None:
            raise ToolInputError("read_memory 每项必须是包含 offset 与 size 的对象")
        raw_size = item.get("size") if item.get("size") is not None else item.get("length")
        if raw_size is None:
            raise ToolInputError("read_memory 每项必须提供 size 或 length")
        out.append({**item, "offset": _validate_offset(item["offset"]), "size": validate_positive_int(raw_size, minimum=1, maximum=_MAX_MEM_BYTES)})
    return out


def _validate_import_stubs(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ToolInputError("import_stubs 必须是 {module.name: value} 映射对象")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, (int, float, bool, Mapping)):
            raise ToolInputError("import_stubs 的键值格式无效")
        out[k.strip()] = dict(v) if isinstance(v, Mapping) else v
    return out


def _validate_int_value(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ToolInputError("int_value 必须是整数")
    return raw


def _validate_bitwidth_32_64(raw: Any) -> int:
    if isinstance(raw, bool) or raw not in (32, 64):
        raise ToolInputError("bitwidth 必须是 32 或 64")
    return raw


_WASM_EXEC_SPECS: dict[str, Any] = {
    "max_fuel": ("int", 1, 1_000_000_000),
    "init_max_fuel": ("int", 1, 1_000_000_000),
    "auto_stub": ("bool",),
    "import_stubs": _validate_import_stubs,
    **COMMON_EXEC_SPECS,
}
_ACTION_FIELD_SPECS: dict[str, dict[str, Any]] = {
    "inspect": {"include_call_graph": ("bool",), "validate": ("bool",)},
    "decompile": {"format": ("enum", _DECOMPILE_FORMATS), "optimize": ("bool",), "max_chars": ("int", 1, 500_000)},
    "disasm": {"max_lines": ("int", 1, 20_000), "max_instructions": ("int", 1, 50_000), "max_insns": ("int", 1, 50_000), "max_chars": ("int", 1, 500_000)},
    "strings": {"min_length": ("int", 1, 256), "contains": ("str", None), "query": ("str", None), "limit": ("int", 1, 2_000)},
    "search": {"hex_pattern": ("hex", 4_096), "int_value": _validate_int_value, "bitwidth": _validate_bitwidth_32_64, "ascii": ("non_empty_str", None), "contains": ("non_empty_str", None), "query": ("non_empty_str", None), "mnemonic": ("non_empty_str", None), "pattern": ("non_empty_str", None), "regex": ("bool",), "limit": ("int", 1, 2_000)},
    "call": {"memory_writes": _validate_memory_writes, "read_memory": _validate_read_memory},
    "batch_oracle": {"diff_from_row0": ("bool",)},
    "memory_dump": {"offset": _validate_offset, "size": ("int", 1, _MAX_MEM_BYTES)},
}


def _resolve_wasm_input(
    *, plugin: WasmPlugin, file_store: Any | None, workspace: Any | None,
    file_id: Any, program_id: Any, wasm_base64: Any, wasm_path: Any,
) -> dict[str, Any]:
    kind, val = extract_exclusive_source(
        {"file_id": file_id, "program_id": program_id, "wasm_base64": wasm_base64, "wasm_path": wasm_path}
    )
    if kind == "wasm_base64":
        max_bytes = int(getattr(getattr(plugin, "config", None), "max_input_bytes", 33_554_432))
        return {"wasm_base64": validate_b64_bytes(val, max_bytes=max_bytes, magic=_WASM_MAGIC)}
    return {
        "wasm_path": resolve_mount_file_path(
            plugin=plugin, file_store=file_store, workspace=workspace,
            file_id=val if kind == "file_id" else None,
            program_id=val if kind == "program_id" else None,
            mount_path=val if kind == "wasm_path" else None,
        )
    }


def _validate_batch_rows(raw_rows: Any) -> list[dict[str, Any]]:
    norm_rows: list[dict[str, Any]] = []
    for item in validate_sequence(raw_rows, min_len=1, max_len=64):
        if not isinstance(item, Mapping):
            raise ToolInputError("batch_oracle.rows 每项必须是对象")
        row: dict[str, Any] = {"args": _validate_call_args(item["args"]) if item.get("args") is not None else []}
        if item.get("tag") is not None:
            row["tag"] = validate_str(item["tag"])
        if item.get("memory_writes") is not None:
            row["memory_writes"] = _validate_memory_writes(item["memory_writes"])
        if item.get("read_memory") is not None:
            row["read_memory"] = _validate_read_memory(item["read_memory"])
        norm_rows.append(row)
    return norm_rows


async def _dispatch_wasm_action(
    *,
    plugin: WasmPlugin,
    file_store: Any | None = None,
    workspace: Any | None = None,
    action: str,
    file_id: str | None = None,
    program_id: str | None = None,
    wasm_base64: str | None = None,
    export: str | None = None,
    function: str | int | None = None,
    query: str | None = None,
    timeout_seconds: float | None = None,
    args: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """统一分发 `wasm_analyze` 与 `wasm.*` 沙箱动作。"""
    clean_action, merged = validate_action_and_args(action, args, allowed=_WASM_ACTIONS)
    if clean_action in ("search", "strings"):
        eff_query = query if query is not None else merged.get("query")
        if eff_query is not None:
            merged.setdefault("contains", eff_query)
    eff_timeout = validate_timeout_seconds(
        timeout_seconds if timeout_seconds is not None else merged.get("timeout_seconds"),
        max_timeout=MAX_TIMEOUT_SECONDS,
    )
    if clean_action == "help":
        return build_help_payload(plugin, tool="wasm_analyze", actions=_WASM_HELP_ACTIONS, sandbox_api=_WASM_SANDBOX_API_TEXT)
    if clean_action == "status":
        return await dispatch_plugin_status(plugin, timeout_seconds=eff_timeout, default_timeout=DEFAULT_HEALTH_TIMEOUT_SECONDS)

    payload = await asyncio.to_thread(
        _resolve_wasm_input,
        plugin=plugin, file_store=file_store, workspace=workspace,
        file_id=file_id if file_id is not None else merged.get("file_id"),
        program_id=program_id if program_id is not None else merged.get("program_id"),
        wasm_base64=wasm_base64 if wasm_base64 is not None else merged.get("wasm_base64"),
        wasm_path=merged.get("wasm_path"),
    )
    eff_export = export if export is not None else merged.get("export")
    eff_function = function if function is not None else merged.get("function")
    if clean_action in ("decompile", "disasm", "search") and eff_function is not None:
        payload["function"] = _validate_function_selector(eff_function)

    apply_field_specs(merged, payload, _ACTION_FIELD_SPECS[clean_action])
    if clean_action == "strings" and "query" in payload:
        payload.setdefault("contains", payload.pop("query"))
    if clean_action == "disasm" and "max_insns" in payload:
        payload.setdefault("max_instructions", payload.pop("max_insns"))
    if clean_action == "search":
        if "query" in payload:
            payload.setdefault("contains", payload.pop("query"))
        if "contains" in payload:
            payload.setdefault("ascii", payload.pop("contains"))
        if not any(k in payload for k in ("hex_pattern", "int_value", "ascii", "mnemonic", "pattern")):
            raise ToolInputError("search 必须至少提供 hex_pattern、int_value、ascii、contains、query、mnemonic 或 pattern 之一")
    if clean_action in ("call", "batch_oracle"):
        payload["export"] = validate_str(eff_export, non_empty=True)
    if clean_action == "call":
        raw_call_args = next((merged[k] for k in ("call_args", "args", "params") if merged.get(k) is not None), None)
        if raw_call_args is not None:
            payload["args"] = _validate_call_args(raw_call_args)
    elif clean_action == "batch_oracle":
        payload["rows"] = _validate_batch_rows(merged.get("rows"))

    apply_field_specs(merged, payload, _WASM_EXEC_SPECS)
    return await plugin.run_job(clean_action, payload, timeout_seconds=eff_timeout)


_WASM_SANDBOX_METHODS: dict[str, tuple[str, ...]] = {
    "inspect": ("file_id",), "decompile": ("file_id",), "disasm": ("file_id",),
    "strings": ("file_id",), "search": ("file_id",), "call": ("file_id", "export"),
    "batch_oracle": ("file_id", "export", "rows"), "memory_dump": ("file_id",),
    "status": (), "help": (),
}


def build_wasm_sandbox_api(
    wasm_plugin: WasmPlugin, *, file_store: Any | None = None, workspace: Any | None = None
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `wasm.*` 方法字典（运行于 WASM 专属事件循环）。"""
    return build_sandbox_api(
        run_on_loop=run_coro_on_wasm_loop,
        dispatcher=_dispatch_wasm_action,
        fixed_kwargs={"plugin": wasm_plugin, "file_store": file_store, "workspace": workspace},
        top_level_keys=frozenset({"file_id", "program_id", "wasm_base64", "export", "function", "query", "timeout_seconds"}),
        method_specs=_WASM_SANDBOX_METHODS,
        docs=WASM_SANDBOX_DOCS,
        doc_prefix="wasm",
    )


def register_wasm_tools(
    registry: ToolRegistry,
    *,
    wasm_plugin: WasmPlugin | None = None,
    plugin: WasmPlugin | None = None,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> None:
    """将可选 `wasm_analyze` 工具注册到 group='wasm'（仅显式启用时挂载）。"""
    eff_plugin = wasm_plugin if wasm_plugin is not None else plugin
    if eff_plugin is None:
        raise TypeError("register_wasm_tools requires wasm_plugin")

    async def wasm_analyze(
        action: str,
        file_id: str | None = None,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        export: str | None = None,
        function: str | None = None,
        query: str | None = None,
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_wasm_action(
            plugin=eff_plugin, file_store=file_store, workspace=workspace,
            action=action, file_id=file_id, program_id=program_id, wasm_base64=wasm_base64,
            export=export, function=function, query=query, timeout_seconds=timeout_seconds, args=args,
        )

    register_plugin_tool(
        registry,
        name="wasm_analyze",
        group="wasm",
        description=(
            "输入输出与副作用：可选 WASM (WABT+Binaryen+Wasmtime) 隔离分析与有界仿真侧车工具（只读、隔离 UDS worker 池，"
            "支持 file_id / program_id / wasm_base64 输入）；"
            "按 action 分发：inspect（结构元数据与调用图）、decompile（wasm-decompile/wat，支持 optimize=True）、"
            "disasm（wasm-objdump 反汇编）、strings（数据段字符串提取）、search（字节/整数/指令检索）、"
            "call（Wasmtime 有界执行导出函数，支持 auto_stub/max_fuel/内存读写）、batch_oracle（批量隔离求值）、"
            "memory_dump（线性内存转储）、status、help。\n"
            "何时使用：分析 WebAssembly (.wasm) 模块结构、反编译、反汇编、静态检索或动态预言机求值时直接调用；"
            "亦可在 ghidra_exec 中直接调用只读同步接口 wasm.*。"
        ),
        handler=wasm_analyze,
    )


__all__ = ["WASM_SANDBOX_DOCS", "_dispatch_wasm_action", "build_wasm_sandbox_api", "register_wasm_tools"]
