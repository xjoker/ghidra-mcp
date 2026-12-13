"""可选 WASM (WABT + Binaryen + Wasmtime) 分析与仿真插件工具注册（group="wasm"，仅显式启用后挂载）。

支持 action（单工具 `wasm_analyze` 渐进式披露）：
- `inspect`：解析 WASM 二进制结构元数据（sections / types / imports / exports / functions / memories / tables / globals / data_segments / call_graph）
- `decompile`：调用 `wasm-decompile` 或 `wasm2wat`（支持 `optimize=True` 预跑 `wasm-opt -O3`、按函数过滤与字符上限）
- `disasm`：调用 `wasm-objdump -d`（或 `wasm2wat` 回退）反汇编指定函数或整模块
- `strings`：扫描 `data_segments` 提取可打印 ASCII/UTF-8 字符串
- `search`：在 `data_segments` 检索十六进制字节模式 / 32或64位小端整数，或在反汇编中检索指令/模式
- `call`：基于 `wasmtime` 有界执行导出函数（支持 `max_fuel`、`init_max_fuel`、`auto_stub`、`import_stubs`、标量与线性内存缓冲参数、`memory_writes`、`read_memory`）
- `batch_oracle`：对最多 64 组独立输入在隔离 `wasmtime.Store` 中批量求值并可选与第 0 行差分
- `memory_dump`：实例化模块并按偏移与大小转储线性内存或活跃数据段（含 hex 与 SHA-256）
- `status`：并发探测全部 WASM UDS worker 健康状态、忙碌态、断路器与 P95 延迟
- `help`：返回全部 action 的完整参数 schema 与示例
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
import re
from typing import Any

from mcp.types import ToolAnnotations

from ..files import FileStoreError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import WorkspaceError
from ..wasm_plugin import (
    DEFAULT_HEALTH_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    WasmPlugin,
    run_coro_on_wasm_loop,
)
from .navigation import ToolInputError

_WASM_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
)

_WASM_ACTIONS = frozenset(
    {
        "help",
        "status",
        "inspect",
        "decompile",
        "disasm",
        "strings",
        "search",
        "call",
        "batch_oracle",
        "memory_dump",
    }
)

_WASM_MAGIC = b"\x00asm"
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DECOMPILE_FORMATS = frozenset({"decompile", "wat"})
_VALID_TYPED_ARG_KINDS = frozenset({"i32", "i64", "f32", "f64", "bytes", "utf8", "out_buf"})
_MAX_DECOMPILE_CHARS = 500_000
_MAX_DISASM_LINES = 20_000
_MAX_DISASM_INSNS = 50_000
_MAX_STRINGS_LIMIT = 2_000
_MAX_SEARCH_LIMIT = 2_000
_MAX_SEARCH_HEX_BYTES = 4_096
_MAX_BATCH_ROWS = 64
_MAX_CALL_ARGS = 64
_MAX_MEMORY_OPS = 64
_MAX_MEMORY_DUMP_BYTES = 4 * 1024 * 1024
_MAX_FUEL = 1_000_000_000
_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_TIMEOUT_MS = 60_000


WASM_SANDBOX_DOCS: dict[str, str] = {
    "wasm.inspect": (
        "wasm.inspect(file_id=None, *, program_id=None, wasm_base64=None, timeout_seconds=None, **kwargs) -> dict — "
        "Parse WASM binary structure: sections, types, imports, exports, functions, memories, tables, globals, data_segments, and call_graph."
    ),
    "wasm.decompile": (
        "wasm.decompile(file_id=None, *, program_id=None, wasm_base64=None, function=None, format='decompile', "
        "optimize=False, max_chars=60000, timeout_seconds=None, **kwargs) -> dict — "
        "Decompile WASM via wasm-decompile or wasm2wat (set optimize=True to pre-run wasm-opt -O3)."
    ),
    "wasm.disasm": (
        "wasm.disasm(file_id=None, *, program_id=None, wasm_base64=None, function=None, max_lines=None, "
        "max_insns=None, timeout_seconds=None, **kwargs) -> dict — "
        "Disassemble WASM module or a single function via wasm-objdump -d (with wasm2wat fallback)."
    ),
    "wasm.strings": (
        "wasm.strings(file_id=None, *, program_id=None, wasm_base64=None, min_length=4, contains=None, "
        "limit=200, timeout_seconds=None, **kwargs) -> dict — "
        "Scan WASM data segments for printable ASCII/UTF-8 strings with linear-memory offsets."
    ),
    "wasm.search": (
        "wasm.search(file_id=None, *, program_id=None, wasm_base64=None, hex_pattern=None, int_value=None, "
        "mnemonic=None, pattern=None, limit=200, timeout_seconds=None, **kwargs) -> dict — "
        "Search WASM data segments by hex bytes or little-endian integer, or search disassembly by mnemonic/pattern."
    ),
    "wasm.call": (
        "wasm.call(file_id=None, export=None, *, program_id=None, wasm_base64=None, args=None, "
        "memory_writes=None, read_memory=None, max_fuel=None, init_max_fuel=None, auto_stub=True, "
        "import_stubs=None, timeout_seconds=None, **kwargs) -> dict — "
        "Execute an exported WASM function in isolated Wasmtime with fuel limits, auto-stubbed imports, and memory I/O."
    ),
    "wasm.batch_oracle": (
        "wasm.batch_oracle(file_id=None, export=None, rows=None, *, program_id=None, wasm_base64=None, "
        "diff_from_row0=False, max_fuel=None, init_max_fuel=None, auto_stub=True, import_stubs=None, "
        "timeout_seconds=None, **kwargs) -> dict — "
        "Execute up to 64 independent input rows against an exported WASM function in fresh isolated Wasmtime stores."
    ),
    "wasm.memory_dump": (
        "wasm.memory_dump(file_id=None, *, program_id=None, wasm_base64=None, offset=None, size=None, "
        "init_max_fuel=None, auto_stub=True, import_stubs=None, timeout_seconds=None, **kwargs) -> dict — "
        "Instantiate the WASM module and dump linear memory (or active data segments) with hex, SHA-256, and page count."
    ),
    "wasm.status": (
        "wasm.status(*, timeout_seconds=None) -> dict — "
        "Probe WASM UDS sidecar worker pool health, busy state, circuit breakers, and latency stats."
    ),
    "wasm.help": (
        "wasm.help() -> dict — "
        "Return full wasm_analyze action schema, parameters, and usage examples."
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


def _validate_bool(raw: Any) -> bool:
    if not isinstance(raw, bool):
        raise ToolInputError("布尔参数必须是 true 或 false")
    return raw


def _validate_offset(raw: Any) -> int | str:
    if isinstance(raw, bool):
        raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")
        try:
            parsed = int(cleaned, 0)
        except ValueError:
            raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串") from None
        if parsed < 0:
            raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")
        return cleaned
    raise ToolInputError("偏移量必须是非负整数或十六进制偏移字符串")


def _normalize_hex_string(raw: Any, *, max_bytes: int) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("十六进制字节串格式无效（须为偶数位合法十六进制字符）")
    cleaned = re.sub(r"[\s_]+", "", raw.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0 or not _HEX_RE.fullmatch(cleaned):
        raise ToolInputError("十六进制字节串格式无效（须为偶数位合法十六进制字符）")
    if (len(cleaned) // 2) > max_bytes:
        raise ToolInputError("十六进制字节长度超过上限")
    return cleaned.lower()


def _validate_function_selector(raw: Any) -> str | int:
    if isinstance(raw, bool):
        raise ToolInputError("function 必须是非空函数名字符串或非负函数索引")
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("function 必须是非空函数名字符串或非负函数索引")
        return raw
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    raise ToolInputError("function 必须是非空函数名字符串或非负函数索引")


def _validate_call_args(raw: Any) -> list[Any]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("args 列表必须是包含标量或类型化参数对象的数组")
    if len(raw) > _MAX_CALL_ARGS:
        raise ToolInputError("调用参数数量超过上限（最大 64 个）")
    normalized: list[Any] = []
    for item in raw:
        if isinstance(item, bool):
            raise ToolInputError("WASM 调用参数不支持布尔类型，请使用整数、浮点数或类型化参数对象")
        if isinstance(item, (int, float)):
            normalized.append(item)
            continue
        if isinstance(item, Mapping):
            kind = item.get("type")
            if not isinstance(kind, str) or kind.strip().lower() not in _VALID_TYPED_ARG_KINDS:
                raise ToolInputError(
                    "类型化参数对象的 type 必须是 i32、i64、f32、f64、bytes、utf8 或 out_buf"
                )
            entry = dict(item)
            entry["type"] = kind.strip().lower()
            normalized.append(entry)
            continue
        raise ToolInputError("WASM 调用参数必须是整数、浮点数或类型化参数对象")
    return normalized


def _validate_memory_writes(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("memory_writes 必须是对象列表")
    if len(raw) > _MAX_MEMORY_OPS:
        raise ToolInputError("memory_writes 条目数超过上限（最大 64 条）")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping) or item.get("offset") is None:
            raise ToolInputError("memory_writes 每项必须是包含 offset 的对象")
        entry = dict(item)
        entry["offset"] = _validate_offset(item["offset"])
        if "hex" in item and item["hex"] is not None:
            entry["hex"] = _normalize_hex_string(
                item["hex"],
                max_bytes=_MAX_MEMORY_DUMP_BYTES,
            )
        elif "utf8" in item and item["utf8"] is not None:
            if not isinstance(item["utf8"], str):
                raise ToolInputError("memory_writes.utf8 必须是字符串")
        elif "bytes_base64" in item and item["bytes_base64"] is not None:
            if not isinstance(item["bytes_base64"], str) or not item["bytes_base64"].strip():
                raise ToolInputError("memory_writes.bytes_base64 必须是非空字符串")
        else:
            raise ToolInputError("memory_writes 每项必须提供 hex、utf8 或 bytes_base64 之一")
        out.append(entry)
    return out


def _validate_read_memory(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("read_memory 必须是对象列表")
    if len(raw) > _MAX_MEMORY_OPS:
        raise ToolInputError("read_memory 条目数超过上限（最大 64 条）")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping) or item.get("offset") is None:
            raise ToolInputError("read_memory 每项必须是包含 offset 与 size 的对象")
        entry = dict(item)
        entry["offset"] = _validate_offset(item["offset"])
        raw_size = item.get("size") if item.get("size") is not None else item.get("length")
        if raw_size is None:
            raise ToolInputError("read_memory 每项必须提供 size 或 length")
        entry["size"] = _validate_positive_int(
            raw_size,
            minimum=1,
            maximum=_MAX_MEMORY_DUMP_BYTES,
        )
        out.append(entry)
    return out


def _validate_import_stubs(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ToolInputError("import_stubs 必须是 {module.name: value} 映射对象")
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise ToolInputError("import_stubs 的键必须是非空导入名称字符串")
        if isinstance(v, (int, float, bool)) or isinstance(v, Mapping):
            out[k.strip()] = dict(v) if isinstance(v, Mapping) else v
        else:
            raise ToolInputError("import_stubs 的值必须是数值、布尔值或配置对象")
    return out


def _validate_common_exec_options(merged: Mapping[str, Any], payload: dict[str, Any]) -> None:
    if merged.get("max_fuel") is not None:
        payload["max_fuel"] = _validate_positive_int(
            merged["max_fuel"],
            minimum=1,
            maximum=_MAX_FUEL,
        )
    if merged.get("init_max_fuel") is not None:
        payload["init_max_fuel"] = _validate_positive_int(
            merged["init_max_fuel"],
            minimum=1,
            maximum=_MAX_FUEL,
        )
    if merged.get("auto_stub") is not None:
        payload["auto_stub"] = _validate_bool(merged["auto_stub"])
    if merged.get("import_stubs") is not None:
        payload["import_stubs"] = _validate_import_stubs(merged["import_stubs"])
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


def _resolve_wasm_input(
    *,
    plugin: WasmPlugin,
    file_store: Any | None,
    workspace: Any | None,
    file_id: Any,
    program_id: Any,
    wasm_base64: Any,
    wasm_path: Any,
) -> dict[str, Any]:
    """解析 WASM 输入来源（file_id / program_id / wasm_base64 / wasm_path），绝不暴露宿主机路径。"""

    for val in (file_id, program_id, wasm_base64, wasm_path):
        if val is not None and not isinstance(val, str):
            raise ToolInputError("file_id、program_id、wasm_base64 和 wasm_path 必须是字符串")

    eff_file_id = file_id.strip() if isinstance(file_id, str) and file_id.strip() else None
    eff_program_id = program_id.strip() if isinstance(program_id, str) and program_id.strip() else None
    eff_b64 = wasm_base64.strip() if isinstance(wasm_base64, str) and wasm_base64.strip() else None
    eff_path = wasm_path.strip() if isinstance(wasm_path, str) and wasm_path.strip() else None

    provided = sum(x is not None for x in (eff_file_id, eff_program_id, eff_b64, eff_path))
    if provided == 0:
        raise ToolInputError("必须提供 file_id、program_id 或 wasm_base64 之一")
    if provided > 1:
        raise ToolInputError("file_id、program_id、wasm_base64 和 wasm_path 请只提供一项")

    max_bytes = int(getattr(getattr(plugin, "config", None), "max_input_bytes", 33554432))
    mount = PurePosixPath(str(getattr(getattr(plugin, "config", None), "files_mount", "/files")))

    if eff_b64 is not None:
        compact_b64 = re.sub(r"\s+", "", eff_b64)
        # 快速估算解码前长度以防超大 payload 占用过多内存
        if len(compact_b64) > ((max_bytes + 2) // 3) * 4 + 8:
            raise ToolInputError("wasm_base64 大小超过允许上限")
        try:
            raw = base64.b64decode(compact_b64, validate=True)
        except (binascii.Error, ValueError):
            raise ToolInputError("wasm_base64 不是合法的 Base64 编码字符串") from None
        if len(raw) == 0:
            raise ToolInputError("wasm_base64 解码结果为空")
        if len(raw) > max_bytes:
            raise ToolInputError("wasm_base64 大小超过允许上限")
        if len(raw) < 4 or raw[:4] != _WASM_MAGIC:
            raise ToolInputError("输入内容不是有效的 WASM 二进制（缺少 \\x00asm 魔数）")
        return {"wasm_base64": compact_b64}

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
            raise ToolInputError("wasm_path 必须指向侧车共享挂载目录下的文件")
        return {"wasm_path": str(target)}

    member: str | None = None
    if eff_program_id is not None:
        if workspace is None:
            raise ToolInputError("当前服务未绑定 Ghidra workspace，无法按 program_id 解析 WASM 文件")
        source_of = getattr(workspace, "source_of", None)
        if not callable(source_of):
            raise ToolInputError("当前 workspace 不支持 source_of 查询，请直接使用 file_id 或 wasm_base64")
        try:
            source = source_of(eff_program_id)
        except (WorkspaceError, KeyError) as exc:
            raise ToolInputError("程序会话不存在") from exc
        if not isinstance(source, Mapping) or not source.get("file_id"):
            raise ToolInputError("程序没有关联的存储文件，请上传 .wasm 文件后使用 file_id 或传入 wasm_base64")
        eff_file_id = str(source["file_id"])
        raw_member = source.get("member")
        if isinstance(raw_member, str) and raw_member.strip():
            member = raw_member

    if file_store is None:
        raise ToolInputError("当前服务未配置文件存储，无法按 file_id 解析 WASM 文件")

    try:
        stored = (
            file_store.find_extracted(eff_file_id, member)
            if member is not None
            else file_store.get(eff_file_id)
        )
    except (FileStoreError, OSError) as exc:
        raise ToolInputError("无法读取已存储的 WASM 文件") from exc

    if stored is None:
        raise ToolInputError("目标 WASM 文件不存在于文件存储中")

    size_bytes = getattr(stored, "size_bytes", 0)
    if isinstance(size_bytes, int) and size_bytes > max_bytes:
        raise ToolInputError("WASM 输入文件大小超过允许上限")

    return {"wasm_path": str(mount / stored.file_id / "data" / stored.name)}


def _build_help_payload(plugin: WasmPlugin) -> dict[str, Any]:
    return {
        "ok": True,
        "tool": "wasm_analyze",
        "action": "help",
        "status": plugin.stats(),
        "actions": {
            "inspect": {
                "summary": "解析 WASM 二进制结构元数据（sections / types / imports / exports / functions / memories / tables / globals / data_segments / call_graph）。",
                "required": ["file_id OR program_id OR wasm_base64"],
                "optional": ["args.include_call_graph", "args.validate", "args.max_output_bytes", "args.timeout_ms"],
                "example": {"action": "inspect", "file_id": "<32-hex-file-id>"},
            },
            "decompile": {
                "summary": "反编译 WASM 为类 C 伪代码（wasm-decompile）或文本格式（format='wat'），支持 optimize=True 预跑 wasm-opt -O3。",
                "required": ["file_id OR program_id OR wasm_base64"],
                "optional": ["function", "args.format('decompile'|'wat')", "args.optimize(bool)", "args.max_chars(默认 60000)"],
                "example": {
                    "action": "decompile",
                    "file_id": "<32-hex-file-id>",
                    "function": "check_flag",
                    "args": {"optimize": True, "max_chars": 60000},
                },
            },
            "disasm": {
                "summary": "通过 wasm-objdump -d（或 wasm2wat 回退）反汇编 WASM 模块或指定函数。",
                "required": ["file_id OR program_id OR wasm_base64"],
                "optional": ["function", "args.max_lines", "args.max_insns", "args.max_chars"],
                "example": {"action": "disasm", "file_id": "<32-hex-file-id>", "function": "transform"},
            },
            "strings": {
                "summary": "扫描 WASM data_segments 提取可打印 ASCII/UTF-8 字符串及线性内存偏移。",
                "required": ["file_id OR program_id OR wasm_base64"],
                "optional": ["args.min_length(默认 4)", "args.contains", "args.limit(默认 200)"],
                "example": {"action": "strings", "file_id": "<32-hex-file-id>", "args": {"min_length": 4, "limit": 100}},
            },
            "search": {
                "summary": "检索 data_segments 中的十六进制字节模式或 32/64 位小端整数，或检索反汇编指令/模式。",
                "required": [
                    "file_id OR program_id OR wasm_base64",
                    "args.hex_pattern OR args.int_value OR args.mnemonic OR args.pattern OR args.contains",
                ],
                "optional": ["function", "args.bitwidth(32|64)", "args.limit(默认 200)"],
                "example": {"action": "search", "file_id": "<32-hex-file-id>", "args": {"hex_pattern": "deadbeef"}},
            },
            "call": {
                "summary": "在隔离 Wasmtime 中按 fuel 预算调用导出函数（支持 auto_stub、import_stubs、线性内存读写与类型化缓冲参数）。",
                "required": ["file_id OR program_id OR wasm_base64", "export"],
                "optional": [
                    "args.args / args.call_args(标量或 {type: i32|i64|f32|f64|bytes|utf8|out_buf, ...})",
                    "args.memory_writes([{offset, hex}])",
                    "args.read_memory([{offset, size}])",
                    "args.max_fuel(默认 5000000)",
                    "args.init_max_fuel(默认 15000000)",
                    "args.auto_stub(默认 True)",
                    "args.import_stubs({mod.name: val})",
                ],
                "example": {
                    "action": "call",
                    "file_id": "<32-hex-file-id>",
                    "export": "add",
                    "args": {"args": [19, 23], "max_fuel": 1000000, "auto_stub": True},
                },
            },
            "batch_oracle": {
                "summary": "对最多 64 组独立输入在全新隔离 Wasmtime Store 中批量求值，并可选与 row0 差分。",
                "required": ["file_id OR program_id OR wasm_base64", "export", "args.rows(1..64)"],
                "optional": [
                    "args.diff_from_row0(bool)",
                    "args.max_fuel",
                    "args.init_max_fuel",
                    "args.auto_stub",
                    "args.import_stubs",
                ],
                "example": {
                    "action": "batch_oracle",
                    "file_id": "<32-hex-file-id>",
                    "export": "hash_u32",
                    "args": {
                        "rows": [{"tag": "a", "args": [1]}, {"tag": "b", "args": [2]}],
                        "diff_from_row0": True,
                    },
                },
            },
            "memory_dump": {
                "summary": "实例化 WASM 模块并转储指定线性内存区间或活跃数据段（含 hex、SHA-256 与内存页数）。",
                "required": ["file_id OR program_id OR wasm_base64"],
                "optional": ["args.offset", "args.size", "args.init_max_fuel", "args.auto_stub", "args.import_stubs"],
                "example": {
                    "action": "memory_dump",
                    "file_id": "<32-hex-file-id>",
                    "args": {"offset": "0x1000", "size": 256},
                },
            },
            "status": {
                "summary": "并发探测 WASM UDS worker 池健康状态、忙碌态、断路器与 P95 延迟。",
                "required": [],
                "optional": ["timeout_seconds"],
                "example": {"action": "status"},
            },
            "help": {
                "summary": "返回 wasm_analyze 全部 action 的 schema 说明与示例。",
                "required": [],
                "optional": [],
                "example": {"action": "help"},
            },
        },
        "sandbox_api": (
            "在 ghidra_exec 中可直接调用同步只读接口：wasm.inspect(...)、wasm.decompile(...)、"
            "wasm.disasm(...)、wasm.strings(...)、wasm.search(...)、wasm.call(...)、"
            "wasm.batch_oracle(...)、wasm.memory_dump(...)、wasm.status()、wasm.help()。"
        ),
    }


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
    timeout_seconds: float | None = None,
    args: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """统一分发 `wasm_analyze` 与 `wasm.*` 沙箱动作。"""

    if not isinstance(action, str) or not action.strip():
        raise ToolInputError(
            "action 不能为空；支持 inspect、decompile、disasm、strings、search、call、batch_oracle、memory_dump、status、help"
        )
    clean_action = action.strip().lower()
    if clean_action not in _WASM_ACTIONS:
        raise ToolInputError("不支持的 wasm_analyze action；请调用 wasm_analyze(action='help') 查看支持列表")

    if args is not None and not isinstance(args, Mapping):
        raise ToolInputError("args 必须是 JSON 对象")
    merged: dict[str, Any] = dict(args) if args else {}

    eff_file_id = file_id if file_id is not None else merged.get("file_id")
    eff_program_id = program_id if program_id is not None else merged.get("program_id")
    eff_b64 = wasm_base64 if wasm_base64 is not None else merged.get("wasm_base64")
    eff_wasm_path = merged.get("wasm_path")
    eff_export = export if export is not None else merged.get("export")
    eff_function = function if function is not None else merged.get("function")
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
            stats_payload = stats_fn() if callable(stats_fn) else {"enabled": bool(getattr(plugin, "enabled", False))}
            workers_payload = stats_payload.get("worker_slots", [])
        return {
            "ok": True,
            "action": "status",
            "stats": stats_payload,
            "workers": workers_payload,
            **({k: v for k, v in stats_payload.items() if k not in {"ok", "action", "stats", "workers"}} if isinstance(stats_payload, Mapping) else {}),
        }

    input_payload = await asyncio.to_thread(
        _resolve_wasm_input,
        plugin=plugin,
        file_store=file_store,
        workspace=workspace,
        file_id=eff_file_id,
        program_id=eff_program_id,
        wasm_base64=eff_b64,
        wasm_path=eff_wasm_path,
    )
    payload: dict[str, Any] = dict(input_payload)

    if clean_action == "inspect":
        if merged.get("include_call_graph") is not None:
            payload["include_call_graph"] = _validate_bool(merged["include_call_graph"])
        if merged.get("validate") is not None:
            payload["validate"] = _validate_bool(merged["validate"])
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("inspect", payload, timeout_seconds=eff_timeout)

    if clean_action == "decompile":
        if eff_function is not None:
            payload["function"] = _validate_function_selector(eff_function)
        raw_fmt = merged.get("format")
        if raw_fmt is not None:
            if not isinstance(raw_fmt, str) or raw_fmt.strip().lower() not in _DECOMPILE_FORMATS:
                raise ToolInputError("decompile 的 format 必须是 decompile 或 wat")
            payload["format"] = raw_fmt.strip().lower()
        if merged.get("optimize") is not None:
            payload["optimize"] = _validate_bool(merged["optimize"])
        if merged.get("max_chars") is not None:
            payload["max_chars"] = _validate_positive_int(
                merged["max_chars"],
                minimum=1,
                maximum=_MAX_DECOMPILE_CHARS,
            )
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("decompile", payload, timeout_seconds=eff_timeout)

    if clean_action == "disasm":
        if eff_function is not None:
            payload["function"] = _validate_function_selector(eff_function)
        if merged.get("max_lines") is not None:
            payload["max_lines"] = _validate_positive_int(
                merged["max_lines"],
                minimum=1,
                maximum=_MAX_DISASM_LINES,
            )
        if merged.get("max_insns") is not None:
            payload["max_insns"] = _validate_positive_int(
                merged["max_insns"],
                minimum=1,
                maximum=_MAX_DISASM_INSNS,
            )
        if merged.get("max_chars") is not None:
            payload["max_chars"] = _validate_positive_int(
                merged["max_chars"],
                minimum=1,
                maximum=_MAX_DECOMPILE_CHARS,
            )
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("disasm", payload, timeout_seconds=eff_timeout)

    if clean_action == "strings":
        if merged.get("min_length") is not None:
            payload["min_length"] = _validate_positive_int(
                merged["min_length"],
                minimum=1,
                maximum=256,
            )
        if merged.get("contains") is not None:
            if not isinstance(merged["contains"], str):
                raise ToolInputError("contains 必须是字符串")
            payload["contains"] = merged["contains"]
        if merged.get("limit") is not None:
            payload["limit"] = _validate_positive_int(
                merged["limit"],
                minimum=1,
                maximum=_MAX_STRINGS_LIMIT,
            )
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("strings", payload, timeout_seconds=eff_timeout)

    if clean_action == "search":
        has_criterion = False
        if merged.get("hex_pattern") is not None:
            payload["hex_pattern"] = _normalize_hex_string(
                merged["hex_pattern"],
                max_bytes=_MAX_SEARCH_HEX_BYTES,
            )
            has_criterion = True
        if merged.get("int_value") is not None:
            raw_int = merged["int_value"]
            if isinstance(raw_int, bool) or not isinstance(raw_int, int):
                raise ToolInputError("int_value 必须是整数")
            payload["int_value"] = raw_int
            has_criterion = True
        if merged.get("bitwidth") is not None:
            bw = merged["bitwidth"]
            if isinstance(bw, bool) or bw not in (32, 64):
                raise ToolInputError("bitwidth 必须是 32 或 64")
            payload["bitwidth"] = bw
        for text_key in ("mnemonic", "pattern", "contains"):
            if merged.get(text_key) is not None:
                val = merged[text_key]
                if not isinstance(val, str) or not val.strip():
                    raise ToolInputError("search 的文本匹配参数必须是非空字符串")
                payload[text_key] = val.strip()
                has_criterion = True
        if not has_criterion:
            raise ToolInputError("search 必须至少提供 hex_pattern、int_value、mnemonic、pattern 或 contains 之一")
        if eff_function is not None:
            payload["function"] = _validate_function_selector(eff_function)
        if merged.get("limit") is not None:
            payload["limit"] = _validate_positive_int(
                merged["limit"],
                minimum=1,
                maximum=_MAX_SEARCH_LIMIT,
            )
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("search", payload, timeout_seconds=eff_timeout)

    if clean_action == "call":
        if not isinstance(eff_export, str) or not eff_export.strip():
            raise ToolInputError("call 必须提供非空导出函数名 export")
        payload["export"] = eff_export.strip()
        raw_call_args = merged.get("call_args")
        if raw_call_args is None and "args" in merged:
            raw_call_args = merged.get("args")
        if raw_call_args is None and "params" in merged:
            raw_call_args = merged.get("params")
        if raw_call_args is not None:
            payload["args"] = _validate_call_args(raw_call_args)
        if merged.get("memory_writes") is not None:
            payload["memory_writes"] = _validate_memory_writes(merged["memory_writes"])
        if merged.get("read_memory") is not None:
            payload["read_memory"] = _validate_read_memory(merged["read_memory"])
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("call", payload, timeout_seconds=eff_timeout)

    if clean_action == "batch_oracle":
        if not isinstance(eff_export, str) or not eff_export.strip():
            raise ToolInputError("batch_oracle 必须提供非空导出函数名 export")
        payload["export"] = eff_export.strip()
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
            row_args = item.get("args")
            if row_args is not None:
                row["args"] = _validate_call_args(row_args)
            else:
                row["args"] = []
            if item.get("memory_writes") is not None:
                row["memory_writes"] = _validate_memory_writes(item["memory_writes"])
            if item.get("read_memory") is not None:
                row["read_memory"] = _validate_read_memory(item["read_memory"])
            norm_rows.append(row)
        payload["rows"] = norm_rows
        if merged.get("diff_from_row0") is not None:
            payload["diff_from_row0"] = _validate_bool(merged["diff_from_row0"])
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("batch_oracle", payload, timeout_seconds=eff_timeout)

    if clean_action == "memory_dump":
        if merged.get("offset") is not None:
            payload["offset"] = _validate_offset(merged["offset"])
        if merged.get("size") is not None:
            payload["size"] = _validate_positive_int(
                merged["size"],
                minimum=1,
                maximum=_MAX_MEMORY_DUMP_BYTES,
            )
        _validate_common_exec_options(merged, payload)
        return await plugin.run_job("memory_dump", payload, timeout_seconds=eff_timeout)

    raise ToolInputError("不支持的 wasm_analyze action")


def build_wasm_sandbox_api(
    wasm_plugin: WasmPlugin,
    *,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `wasm.*` 方法字典（运行于 WASM 专属事件循环）。"""

    def _call(
        action: str,
        *,
        file_id: str | None = None,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        export: str | None = None,
        function: str | int | None = None,
        timeout_seconds: float | None = None,
        args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return run_coro_on_wasm_loop(
            _dispatch_wasm_action(
                plugin=wasm_plugin,
                file_store=file_store,
                workspace=workspace,
                action=action,
                file_id=file_id,
                program_id=program_id,
                wasm_base64=wasm_base64,
                export=export,
                function=function,
                timeout_seconds=timeout_seconds,
                args=args,
            )
        )

    def inspect(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return _call(
            "inspect",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            timeout_seconds=timeout_seconds,
            args=kwargs or None,
        )

    def decompile(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        function: str | int | None = None,
        format: str | None = None,
        optimize: bool | None = None,
        max_chars: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if format is not None:
            call_args["format"] = format
        if optimize is not None:
            call_args["optimize"] = optimize
        if max_chars is not None:
            call_args["max_chars"] = max_chars
        return _call(
            "decompile",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            function=function,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def disasm(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        function: str | int | None = None,
        max_lines: int | None = None,
        max_insns: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if max_lines is not None:
            call_args["max_lines"] = max_lines
        if max_insns is not None:
            call_args["max_insns"] = max_insns
        return _call(
            "disasm",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            function=function,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def strings(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        min_length: int | None = None,
        contains: str | None = None,
        limit: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if min_length is not None:
            call_args["min_length"] = min_length
        if contains is not None:
            call_args["contains"] = contains
        if limit is not None:
            call_args["limit"] = limit
        return _call(
            "strings",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def search(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        hex_pattern: str | None = None,
        int_value: int | None = None,
        mnemonic: str | None = None,
        pattern: str | None = None,
        limit: int | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if hex_pattern is not None:
            call_args["hex_pattern"] = hex_pattern
        if int_value is not None:
            call_args["int_value"] = int_value
        if mnemonic is not None:
            call_args["mnemonic"] = mnemonic
        if pattern is not None:
            call_args["pattern"] = pattern
        if limit is not None:
            call_args["limit"] = limit
        return _call(
            "search",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def call(
        file_id: str | None = None,
        export: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        args: Sequence[Any] | None = None,
        memory_writes: Sequence[Mapping[str, Any]] | None = None,
        read_memory: Sequence[Mapping[str, Any]] | None = None,
        max_fuel: int | None = None,
        init_max_fuel: int | None = None,
        auto_stub: bool | None = None,
        import_stubs: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if args is not None:
            call_args["args"] = list(args)
        if memory_writes is not None:
            call_args["memory_writes"] = [dict(m) for m in memory_writes]
        if read_memory is not None:
            call_args["read_memory"] = [dict(r) for r in read_memory]
        if max_fuel is not None:
            call_args["max_fuel"] = max_fuel
        if init_max_fuel is not None:
            call_args["init_max_fuel"] = init_max_fuel
        if auto_stub is not None:
            call_args["auto_stub"] = auto_stub
        if import_stubs is not None:
            call_args["import_stubs"] = dict(import_stubs)
        return _call(
            "call",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            export=export,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def batch_oracle(
        file_id: str | None = None,
        export: str | None = None,
        rows: Sequence[Mapping[str, Any]] | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        diff_from_row0: bool | None = None,
        max_fuel: int | None = None,
        init_max_fuel: int | None = None,
        auto_stub: bool | None = None,
        import_stubs: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if rows is not None:
            call_args["rows"] = [dict(r) for r in rows]
        if diff_from_row0 is not None:
            call_args["diff_from_row0"] = diff_from_row0
        if max_fuel is not None:
            call_args["max_fuel"] = max_fuel
        if init_max_fuel is not None:
            call_args["init_max_fuel"] = init_max_fuel
        if auto_stub is not None:
            call_args["auto_stub"] = auto_stub
        if import_stubs is not None:
            call_args["import_stubs"] = dict(import_stubs)
        return _call(
            "batch_oracle",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            export=export,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def memory_dump(
        file_id: str | None = None,
        *,
        program_id: str | None = None,
        wasm_base64: str | None = None,
        offset: int | str | None = None,
        size: int | None = None,
        init_max_fuel: int | None = None,
        auto_stub: bool | None = None,
        import_stubs: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_args: dict[str, Any] = dict(kwargs)
        if offset is not None:
            call_args["offset"] = offset
        if size is not None:
            call_args["size"] = size
        if init_max_fuel is not None:
            call_args["init_max_fuel"] = init_max_fuel
        if auto_stub is not None:
            call_args["auto_stub"] = auto_stub
        if import_stubs is not None:
            call_args["import_stubs"] = dict(import_stubs)
        return _call(
            "memory_dump",
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            timeout_seconds=timeout_seconds,
            args=call_args or None,
        )

    def status(*, timeout_seconds: float | None = None) -> dict[str, Any]:
        return _call("status", timeout_seconds=timeout_seconds)

    def help_info() -> dict[str, Any]:
        return _call("help")

    api: dict[str, Callable[..., Any]] = {
        "inspect": inspect,
        "decompile": decompile,
        "disasm": disasm,
        "strings": strings,
        "search": search,
        "call": call,
        "batch_oracle": batch_oracle,
        "memory_dump": memory_dump,
        "status": status,
        "help": help_info,
    }
    for name, fn in api.items():
        fn.__doc__ = WASM_SANDBOX_DOCS.get(f"wasm.{name}", "")
    return api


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
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_wasm_action(
            plugin=eff_plugin,
            file_store=file_store,
            workspace=workspace,
            action=action,
            file_id=file_id,
            program_id=program_id,
            wasm_base64=wasm_base64,
            export=export,
            function=function,
            timeout_seconds=timeout_seconds,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="wasm_analyze",
            group="wasm",
            scope="workspace",
            execution_lane="control",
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
            annotations=_WASM_ANNOTATIONS,
        )
    )


__all__ = [
    "WASM_SANDBOX_DOCS",
    "_dispatch_wasm_action",
    "build_wasm_sandbox_api",
    "register_wasm_tools",
]
