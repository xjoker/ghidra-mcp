"""Sidecar 插件工具共享模块：SAF-48 字面量校验器、FileStore/挂载路径解析、状态分发与同步沙箱工厂。"""

from __future__ import annotations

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
from .navigation import ToolInputError

READ_ONLY_ANNOTATIONS = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_TIMEOUT_MS = 60_000
COMMON_EXEC_SPECS: dict[str, tuple[Any, ...]] = {
    "max_output_bytes": ("int", 1024, DEFAULT_MAX_OUTPUT_BYTES),
    "timeout_ms": ("int", 50, DEFAULT_MAX_TIMEOUT_MS),
}


def validate_timeout_seconds(raw: Any, *, max_timeout: float) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ToolInputError("timeout_seconds 必须是正数")
    val = float(raw)
    if val <= 0.0:
        raise ToolInputError("timeout_seconds 必须大于 0")
    return min(val, max_timeout)


def validate_positive_int(raw: Any, *, minimum: int = 1, maximum: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < minimum or raw > maximum:
        raise ToolInputError("整数参数必须是允许范围内的整数")
    return raw


def validate_bool(raw: Any) -> bool:
    if not isinstance(raw, bool):
        raise ToolInputError("布尔参数必须是 true 或 false")
    return raw


def validate_non_negative_number(raw: Any) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < 0:
        raise ToolInputError("数值参数必须是非负数")
    return float(raw)


def validate_str(raw: Any, *, max_len: int | None = None, non_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise ToolInputError("字符串参数类型无效")
    val = raw.strip() if non_empty else raw
    if non_empty and not val:
        raise ToolInputError("字符串参数不能为空")
    if max_len is not None and len(val) > max_len:
        raise ToolInputError("字符串参数长度超过允许上限")
    return val


def validate_enum(raw: Any, allowed: frozenset[str]) -> str:
    if not isinstance(raw, str) or raw.strip().lower() not in allowed:
        raise ToolInputError("枚举参数值不在允许范围内")
    return raw.strip().lower()


def validate_hex_string(raw: Any, *, max_bytes: int) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("十六进制字节串格式无效（须为偶数位合法十六进制字符）")
    cleaned = re.sub(r"[\s_]+", "", raw.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0 or not HEX_RE.fullmatch(cleaned):
        raise ToolInputError("十六进制字节串格式无效（须为偶数位合法十六进制字符）")
    if (len(cleaned) // 2) > max_bytes:
        raise ToolInputError("十六进制字节长度超过上限")
    return cleaned.lower()


def validate_b64_bytes(
    raw: Any, *, max_bytes: int, magic: bytes | None = None, require_utf8: bool = False
) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ToolInputError("Base64 输入必须是非空字符串")
    compact = re.sub(r"\s+", "", raw.strip())
    if len(compact) > ((max_bytes + 2) // 3) * 4 + 8:
        raise ToolInputError("Base64 输入大小超过允许上限")
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise ToolInputError("输入不是合法的 Base64 编码字符串") from None
    if not decoded:
        raise ToolInputError("Base64 解码结果为空")
    if len(decoded) > max_bytes:
        raise ToolInputError("Base64 输入大小超过允许上限")
    if magic is not None and decoded[: len(magic)] != magic:
        raise ToolInputError("输入内容二进制魔数校验失败")
    if require_utf8:
        try:
            decoded.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolInputError("Base64 解码结果不是有效的 UTF-8 文本") from None
    return compact


def validate_sequence(raw: Any, *, min_len: int = 0, max_len: int | None = None) -> list[Any]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise ToolInputError("列表参数必须是 JSON 数组")
    if len(raw) < min_len:
        raise ToolInputError("列表参数不能为空")
    if max_len is not None and len(raw) > max_len:
        raise ToolInputError("列表参数条目数超过允许上限")
    return list(raw)


def validate_action_and_args(
    action: Any, args: Any, *, allowed: frozenset[str]
) -> tuple[str, dict[str, Any]]:
    if not isinstance(action, str) or not action.strip():
        raise ToolInputError("action 不能为空；请调用 action='help' 查看支持列表")
    clean = action.strip().lower()
    if clean not in allowed:
        raise ToolInputError("不支持的 action；请调用 action='help' 查看支持列表")
    if args is not None and not isinstance(args, Mapping):
        raise ToolInputError("args 必须是 JSON 对象")
    return clean, dict(args) if args else {}


def copy_present(merged: Mapping[str, Any], payload: dict[str, Any], keys: Sequence[str]) -> None:
    for key in keys:
        if merged.get(key) is not None:
            payload[key] = merged[key]


_SPEC_HANDLERS: dict[str, Callable[[Any, tuple[Any, ...]], Any]] = {
    "int": lambda v, s: validate_positive_int(v, minimum=s[1], maximum=s[2]),
    "bool": lambda v, _: validate_bool(v),
    "nonneg": lambda v, _: validate_non_negative_number(v),
    "enum": lambda v, s: validate_enum(v, s[1]),
    "str": lambda v, s: validate_str(v, max_len=s[1], non_empty=False),
    "non_empty_str": lambda v, s: validate_str(v, max_len=s[1], non_empty=True),
    "hex": lambda v, s: validate_hex_string(v, max_bytes=s[1]),
}


def apply_field_specs(
    merged: Mapping[str, Any], payload: dict[str, Any], specs: Mapping[str, Any]
) -> None:
    """按声明式规格表校验并写入 payload（仅处理非 None 字段）。"""
    for key, spec in specs.items():
        val = merged.get(key)
        if val is not None:
            payload[key] = spec(val) if callable(spec) else _SPEC_HANDLERS[spec[0]](val, spec)


def extract_exclusive_source(
    values: Mapping[str, Any], *, preserve_raw_keys: frozenset[str] = frozenset()
) -> tuple[str, str]:
    """校验互斥输入源（恰好提供一项非空字符串），返回 (key, value)。"""
    for val in values.values():
        if val is not None and not isinstance(val, str):
            raise ToolInputError("输入来源参数必须是字符串")
    chosen = [(k, v if k in preserve_raw_keys else v.strip()) for k, v in values.items() if isinstance(v, str) and v.strip()]
    if not chosen:
        raise ToolInputError("必须提供至少一项有效的输入来源参数")
    if len(chosen) > 1:
        raise ToolInputError("输入来源参数互斥，请只提供一项")
    return chosen[0]


def resolve_mount_file_path(
    *, plugin: Any, file_store: Any | None, file_id: str | None = None, mount_path: str | None = None,
    member: str | None = None, workspace: Any | None = None, program_id: str | None = None,
    default_max_bytes: int = 33_554_432, default_mount: str = "/files",
) -> str:
    """解析 file_id / program_id / 挂载路径到侧车挂载路径，绝不泄露宿主机路径。"""
    cfg = getattr(plugin, "config", None)
    max_bytes = int(getattr(cfg, "max_input_bytes", default_max_bytes))
    mount = PurePosixPath(str(getattr(cfg, "files_mount", default_mount)))

    if mount_path is not None:
        target = PurePosixPath(mount_path)
        if not target.is_absolute() or not target.is_relative_to(mount) or target == mount or ".." in target.parts or "\\" in mount_path or not mount_path.isprintable():
            raise ToolInputError("路径必须指向侧车共享挂载目录下的文件")
        return str(target)

    eff_file_id, eff_member = file_id, member
    if program_id is not None:
        source_of = getattr(workspace, "source_of", None)
        if workspace is None or not callable(source_of):
            raise ToolInputError("当前服务未绑定支持 source_of 的 workspace，请直接使用 file_id")
        try:
            source = source_of(program_id)
        except (WorkspaceError, KeyError) as exc:
            raise ToolInputError("程序会话不存在") from exc
        if not isinstance(source, Mapping) or not source.get("file_id"):
            raise ToolInputError("程序没有关联的存储文件，请上传文件后使用 file_id")
        eff_file_id = str(source["file_id"])
        if isinstance(source.get("member"), str) and source["member"].strip():
            eff_member = source["member"]

    if file_store is None:
        raise ToolInputError("当前服务未配置文件存储，无法按 file_id 解析文件")
    try:
        stored = file_store.find_extracted(eff_file_id, eff_member) if eff_member is not None else file_store.get(eff_file_id)
    except (FileStoreError, OSError) as exc:
        raise ToolInputError("无法读取已存储的文件") from exc
    if stored is None:
        raise ToolInputError("目标文件不存在于文件存储中")
    size_bytes = getattr(stored, "size_bytes", 0)
    if isinstance(size_bytes, int) and size_bytes > max_bytes:
        raise ToolInputError("输入文件大小超过允许上限")
    return str(mount / stored.file_id / "data" / stored.name)


def plugin_stats_snapshot(plugin: Any) -> dict[str, Any]:
    stats_fn = getattr(plugin, "stats", None)
    return stats_fn() if callable(stats_fn) else {"enabled": bool(getattr(plugin, "enabled", False))}


async def dispatch_plugin_status(
    plugin: Any, *, timeout_seconds: float | None, default_timeout: float, flatten_stats: bool = True
) -> dict[str, Any]:
    health_fn = getattr(plugin, "health_check", None)
    if callable(health_fn):
        health = await health_fn(timeout_seconds=timeout_seconds if timeout_seconds is not None else default_timeout)
        stats_payload, workers_payload = health["stats"], health["workers"]
    else:
        stats_payload = plugin_stats_snapshot(plugin)
        workers_payload = stats_payload.get("worker_slots", []) if isinstance(stats_payload, Mapping) else []
    result: dict[str, Any] = {"ok": True, "action": "status", "stats": stats_payload, "workers": workers_payload}
    if flatten_stats and isinstance(stats_payload, Mapping):
        for k, v in stats_payload.items():
            if k not in result:
                result[k] = v
    return result


def build_help_payload(
    plugin: Any, *, tool: str, actions: Mapping[str, tuple[Any, ...]], sandbox_api: str
) -> dict[str, Any]:
    expanded = {
        name: {
            "summary": spec[0], "required": list(spec[1]), "optional": list(spec[2]), "example": spec[3],
            **(spec[4] if len(spec) > 4 and isinstance(spec[4], Mapping) else {}),
        }
        for name, spec in actions.items()
    }
    return {"ok": True, "tool": tool, "action": "help", "status": plugin_stats_snapshot(plugin), "actions": expanded, "sandbox_api": sandbox_api}


def _copy_sandbox_value(val: Any) -> Any:
    if isinstance(val, Mapping):
        return dict(val)
    if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
        return [dict(item) if isinstance(item, Mapping) else item for item in val]
    return val


def build_sandbox_api(
    *, run_on_loop: Callable[[Any], Any], dispatcher: Callable[..., Any], fixed_kwargs: Mapping[str, Any],
    top_level_keys: frozenset[str], method_specs: Mapping[str, Any],
    docs: Mapping[str, str] | None = None, doc_prefix: str = "",
) -> dict[str, Callable[..., Any]]:
    """根据声明式方法表构造同步只读沙箱 API 字典。"""

    def _make(action: str, spec: Any) -> Callable[..., dict[str, Any]]:
        pos_names, req_names, defaults = spec if (isinstance(spec, tuple) and len(spec) == 3 and isinstance(spec[0], tuple)) else (spec, (), {})

        def _fn(*pos_args: Any, **kwargs: Any) -> dict[str, Any]:
            if len(pos_args) > len(pos_names):
                raise TypeError(f"{action}() takes at most {len(pos_names)} positional arguments")
            merged: dict[str, Any] = dict(defaults)
            for name, val in zip(pos_names, pos_args, strict=False):
                if name in kwargs:
                    raise TypeError(f"{action}() got multiple values for argument '{name}'")
                merged[name] = val
            merged.update(kwargs)
            for req in req_names:
                if req not in merged:
                    raise TypeError(f"{action}() missing required argument: '{req}'")
            top, extra = {}, {}
            for k, v in merged.items():
                if v is not None:
                    (top if k in top_level_keys else extra)[k] = v if k in top_level_keys else _copy_sandbox_value(v)
            return run_on_loop(dispatcher(**fixed_kwargs, action=action, **top, args=extra or None))

        _fn.__name__ = action
        if docs and doc_prefix:
            _fn.__doc__ = docs.get(f"{doc_prefix}.{action}", "")
        return _fn

    return {action: _make(action, spec) for action, spec in method_specs.items()}


def register_plugin_tool(
    registry: ToolRegistry, *, name: str, group: str, description: str, handler: Callable[..., Any]
) -> None:
    registry.register(
        ToolDefinition(
            name=name, group=group, scope="workspace", execution_lane="control",
            description=description, handler=handler, annotations=READ_ONLY_ANNOTATIONS,
        )
    )
