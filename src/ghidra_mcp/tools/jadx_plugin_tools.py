"""可选 Delamain (JADX) 多实例 sidecar 工具注册（group="jadx"，仅显式启用后挂载）。

支持 action（单工具渐进式披露）：
- `load`：按 `file_id`（零拷贝映射 `<files_mount>/<file_id>/data/<name>`）或 `path` 加载 APK/DEX/JAR
- `status`：并发探测全部 Delamain 实例健康状态、已加载 APK 与预热进度
- `native_surface`：获取 `native` 方法清单（含 JNI 符号候选名）及 `System.loadLibrary` 列表
- `search`：检索 Java 源码/类名/方法名/字符串常量（`kind`：`code` | `classes` | `methods` | `strings`）
- `source`：获取指定类或方法的反编译 Java 源码（可选 `smali=True` 查看 Smali）
- `xrefs`：查询类、方法或字段的交叉引用
- `manifest`：获取 `AndroidManifest.xml`
- `attack_surface`：提取导出组件、权限与 DeepLink 攻击面摘要
- `help`：返回工具参数说明与插件池状态
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from mcp.types import ToolAnnotations

from ..files import FileStoreError
from ..jadx_plugin import JadxPlugin
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError

_JADX_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
)

_JADX_ACTIONS = frozenset(
    {
        "load",
        "status",
        "native_surface",
        "search",
        "source",
        "xrefs",
        "manifest",
        "attack_surface",
        "help",
    }
)

_SEARCH_KINDS = frozenset({"code", "classes", "methods", "strings"})
_SEARCH_MATCH_MODES = frozenset({"substring", "exact", "prefix", "regex"})
_LOAD_MODES = frozenset({"replace", "append"})


def _run_coro_sync(coro: Any) -> Any:
    """在同步上下文（如 ghidra_exec 沙箱线程）中安全执行协程。"""

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


@dataclass(frozen=True, slots=True)
class _ResolvedJadxTarget:
    mount_path: str | None = None
    sha256: str | None = None
    file_id: str | None = None
    name: str | None = None


def _resolve_file_target(
    *,
    plugin: JadxPlugin,
    file_store: Any | None,
    file_id: str | None,
    path: str | None,
    sha256: str | None,
) -> _ResolvedJadxTarget:
    """将 `file_id` 零拷贝映射为 `<files_mount>/<file_id>/data/<name>` 并提取 `sha256`。"""

    norm_sha = sha256.strip().lower() if isinstance(sha256, str) and sha256.strip() else None
    if file_id is not None and str(file_id).strip():
        fid = str(file_id).strip()
        if file_store is None:
            raise ToolInputError("当前服务端未配置文件存储，无法按 file_id 解析 JADX 目标")
        try:
            stored = file_store.get(fid)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        mount = (plugin.config.files_mount or "/files").rstrip("/") or "/files"
        mount_path = f"{mount}/{stored.file_id}/data/{stored.name}"
        stored_sha = getattr(stored, "sha256", None)
        eff_sha = norm_sha or (
            str(stored_sha).strip().lower()
            if isinstance(stored_sha, str) and stored_sha.strip()
            else None
        )
        return _ResolvedJadxTarget(
            mount_path=mount_path,
            sha256=eff_sha,
            file_id=stored.file_id,
            name=stored.name,
        )

    if path is not None and str(path).strip():
        cleaned = str(path).strip()
        if ".." in cleaned or "\\" in cleaned:
            raise ToolInputError("path 不能包含 '..' 或反斜杠")
        return _ResolvedJadxTarget(mount_path=cleaned, sha256=norm_sha)

    return _ResolvedJadxTarget(mount_path=None, sha256=norm_sha)


def _build_help_payload(plugin: JadxPlugin) -> dict[str, Any]:
    return {
        "tool": "jadx_analyze",
        "status": plugin.stats(),
        "actions": {
            "load": {
                "required": ["file_id OR path"],
                "optional": ["mode(replace|append)", "sha256", "timeout_seconds"],
                "summary": "将 APK/DEX/JAR 零拷贝加载到 sha256 粘性 Delamain 实例（同一 sha256 命中缓存免重载，并发自动 singleflight 去重）。",
            },
            "status": {
                "required": [],
                "optional": ["timeout_seconds"],
                "summary": "并发探测所有 Delamain 实例的 /health 与 /index-stats，返回已加载 APK 与预热状态。",
            },
            "native_surface": {
                "required": [],
                "optional": ["file_id", "sha256", "timeout_seconds"],
                "summary": "返回 APK 中全部 native 方法清单（含 JNI 符号候选名）及 System.loadLibrary 目标列表，便于对接 Ghidra/unidbg。",
            },
            "search": {
                "required": ["query"],
                "optional": [
                    "kind(code|classes|methods|strings)",
                    "package",
                    "exclude",
                    "match_mode(substring|exact|prefix|regex)",
                    "class_name",
                    "offset",
                    "count",
                    "limit",
                    "min_length",
                    "file_id",
                    "sha256",
                ],
                "summary": "按 kind 检索反编译代码、类名、方法名或字符串常量。",
            },
            "source": {
                "required": ["class_name"],
                "optional": ["method_name", "method_signature", "smali", "chunk", "file_id", "sha256"],
                "summary": "获取指定类或方法的反编译 Java 源码（smali=True 时返回 Smali 字节码）。",
            },
            "xrefs": {
                "required": ["class_name"],
                "optional": [
                    "method_name",
                    "field_name",
                    "include_snippet",
                    "context_lines",
                    "offset",
                    "count",
                    "file_id",
                    "sha256",
                ],
                "summary": "查询类、方法或字段的交叉引用。",
            },
            "manifest": {
                "required": [],
                "optional": ["chunk", "file_id", "sha256"],
                "summary": "获取 AndroidManifest.xml（支持分块 chunk）。",
            },
            "attack_surface": {
                "required": [],
                "optional": ["file_id", "sha256"],
                "summary": "提取导出组件、危险权限与 DeepLink 攻击面摘要。",
            },
            "help": {
                "required": [],
                "optional": [],
                "summary": "返回 jadx_analyze 参数说明与 Delamain 实例池统计。",
            },
        },
    }


def _parse_optional_non_neg_int(raw: Any, label: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ToolInputError(f"{label} 必须是非负整数")
    return raw


def _parse_optional_pos_int(raw: Any, label: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ToolInputError(f"{label} 必须是正整数")
    return raw


async def _dispatch_jadx_action(
    *,
    plugin: JadxPlugin,
    file_store: Any | None = None,
    action: str,
    file_id: str | None = None,
    path: str | None = None,
    sha256: str | None = None,
    query: str | None = None,
    kind: str | None = None,
    class_name: str | None = None,
    method_name: str | None = None,
    method_signature: str | None = None,
    field_name: str | None = None,
    package: str | None = None,
    exclude: str | None = None,
    match_mode: str | None = None,
    smali: bool = False,
    include_snippet: bool = False,
    context_lines: int | None = None,
    chunk: int | None = None,
    offset: int | None = None,
    count: int | None = None,
    limit: int | None = None,
    min_length: int | None = None,
    mode: str | None = None,
    instance_id: str | None = None,
    timeout_seconds: float | None = None,
    args: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """统一分发 `jadx_analyze` 与 `jadx.*` 沙箱动作。"""

    if not isinstance(action, str) or not action.strip():
        raise ToolInputError("action 不能为空")
    act = action.strip().lower()
    if act not in _JADX_ACTIONS:
        raise ToolInputError(
            "不支持的 jadx_analyze action，可选值为：load、status、native_surface、search、source、xrefs、manifest、attack_surface、help"
        )

    extra: Mapping[str, Any] = args if isinstance(args, Mapping) else {}

    def _pick(primary: Any, key: str, default: Any = None) -> Any:
        if primary is not None:
            return primary
        if key in extra and extra[key] is not None:
            return extra[key]
        return default

    if act == "help":
        return _build_help_payload(plugin)

    if not plugin.config.enabled:
        raise ToolInputError(
            "JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）"
        )

    eff_timeout = _pick(timeout_seconds, "timeout_seconds")
    if eff_timeout is not None:
        if isinstance(eff_timeout, bool) or not isinstance(eff_timeout, (int, float)) or eff_timeout <= 0:
            raise ToolInputError("timeout_seconds 必须是正数")
        eff_timeout = float(eff_timeout)

    if act == "status":
        probe_timeout = eff_timeout if eff_timeout is not None else 1.5
        return await plugin.health_check(timeout_seconds=probe_timeout)

    eff_file_id = _pick(file_id, "file_id")
    eff_path = _pick(path, "path")
    eff_sha256 = _pick(sha256, "sha256")
    eff_instance_id = _pick(instance_id, "instance_id")

    resolved = await asyncio.to_thread(
        _resolve_file_target,
        plugin=plugin,
        file_store=file_store,
        file_id=eff_file_id,
        path=eff_path,
        sha256=eff_sha256,
    )

    if act == "load":
        if not resolved.mount_path:
            raise ToolInputError("load 动作必须提供 file_id 或 path")
        eff_mode = str(_pick(mode, "mode", "replace")).strip().lower()
        if eff_mode not in _LOAD_MODES:
            raise ToolInputError("mode 必须是 replace 或 append")
        result = await plugin.load_file(
            resolved.mount_path,
            sha256=resolved.sha256,
            mode=eff_mode,
            timeout_seconds=eff_timeout,
        )
        if resolved.file_id:
            result.setdefault("file_id", resolved.file_id)
        if resolved.name:
            result.setdefault("name", resolved.name)
        return result

    if act == "native_surface":
        return await plugin.request(
            "GET",
            "/native-surface",
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    if act == "manifest":
        eff_chunk = _parse_optional_non_neg_int(_pick(chunk, "chunk"), "chunk")
        params: dict[str, Any] = {}
        if eff_chunk is not None:
            params["chunk"] = eff_chunk
        return await plugin.request(
            "GET",
            "/manifest",
            params=params or None,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    if act == "attack_surface":
        return await plugin.request(
            "GET",
            "/attack-surface",
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    if act == "search":
        eff_query = _pick(query, "query")
        if eff_query is None:
            eff_query = _pick(None, "search_term")
        if eff_query is None:
            eff_query = _pick(None, "pattern")
        if not isinstance(eff_query, str) or not eff_query.strip():
            raise ToolInputError("search 动作必须提供非空 query")
        eff_query = eff_query.strip()

        eff_kind = str(_pick(kind, "kind", _pick(None, "scope", "classes"))).strip().lower()
        if eff_kind not in _SEARCH_KINDS:
            raise ToolInputError("search 的 kind 必须是 code、classes、methods 或 strings")

        if eff_kind == "strings":
            params = {"pattern": eff_query}
            eff_match_mode = _pick(match_mode, "match_mode")
            use_regex = bool(_pick(None, "regex", False)) or (
                isinstance(eff_match_mode, str) and eff_match_mode.strip().lower() == "regex"
            )
            if use_regex:
                params["regex"] = "true"
            eff_min_len = _parse_optional_pos_int(_pick(min_length, "min_length"), "min_length")
            if eff_min_len is not None:
                params["min_length"] = eff_min_len
            eff_limit = _parse_optional_pos_int(_pick(limit, "limit", _pick(count, "count")), "limit")
            if eff_limit is not None:
                params["limit"] = eff_limit
            eff_cls = _pick(class_name, "class_name", _pick(None, "class"))
            if isinstance(eff_cls, str) and eff_cls.strip():
                params["class"] = eff_cls.strip()
            if _pick(None, "force_decompile", False):
                params["force_decompile"] = "true"
            return await plugin.request(
                "GET",
                "/search-string-literals",
                params=params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
            )

        search_in_map = {
            "code": "code",
            "classes": "class",
            "methods": "method",
        }
        params = {
            "search_term": eff_query,
            "search_in": search_in_map[eff_kind],
        }
        eff_pkg = _pick(package, "package")
        if isinstance(eff_pkg, str) and eff_pkg.strip():
            params["package"] = eff_pkg.strip()
        eff_excl = _pick(exclude, "exclude")
        if isinstance(eff_excl, str) and eff_excl.strip():
            params["exclude"] = eff_excl.strip()
        eff_mm = _pick(match_mode, "match_mode")
        if eff_mm is not None:
            mm_norm = str(eff_mm).strip().lower()
            if mm_norm not in _SEARCH_MATCH_MODES:
                raise ToolInputError("match_mode 必须是 substring、exact、prefix 或 regex")
            params["match_mode"] = mm_norm
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        if eff_offset is not None:
            params["offset"] = eff_offset
        eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")
        if eff_count is not None:
            params["count"] = eff_count
        return await plugin.request(
            "GET",
            "/search-classes-by-keyword",
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    if act == "source":
        eff_cls = _pick(class_name, "class_name")
        if not isinstance(eff_cls, str) or not eff_cls.strip():
            raise ToolInputError("source 动作必须提供非空 class_name")
        eff_cls = eff_cls.strip()
        eff_method = _pick(method_name, "method_name")
        eff_sig = _pick(method_signature, "method_signature")
        eff_smali = bool(smali or extra.get("smali", False))
        eff_chunk = _parse_optional_non_neg_int(_pick(chunk, "chunk"), "chunk")

        if isinstance(eff_method, str) and eff_method.strip():
            params = {
                "class_name": eff_cls,
                "method_name": eff_method.strip(),
            }
            if isinstance(eff_sig, str) and eff_sig.strip():
                params["method_signature"] = eff_sig.strip()
            endpoint = "/smali-of-method" if eff_smali else "/method-source"
            return await plugin.request(
                "GET",
                endpoint,
                params=params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
            )

        params = {"class_name": eff_cls}
        if eff_chunk is not None:
            params["chunk"] = eff_chunk
        endpoint = "/smali-of-class" if eff_smali else "/class-source"
        return await plugin.request(
            "GET",
            endpoint,
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    if act == "xrefs":
        eff_cls = _pick(class_name, "class_name")
        if not isinstance(eff_cls, str) or not eff_cls.strip():
            raise ToolInputError("xrefs 动作必须提供非空 class_name")
        eff_cls = eff_cls.strip()
        eff_method = _pick(method_name, "method_name")
        eff_field = _pick(field_name, "field_name")
        eff_snippet = bool(include_snippet or extra.get("include_snippet", False))
        eff_ctx = _parse_optional_non_neg_int(_pick(context_lines, "context_lines"), "context_lines")
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")

        params = {"class_name": eff_cls}
        if eff_offset is not None:
            params["offset"] = eff_offset
        if eff_count is not None:
            params["count"] = eff_count

        if isinstance(eff_method, str) and eff_method.strip():
            params["method_name"] = eff_method.strip()
            if eff_snippet:
                params["include_snippet"] = "true"
            if eff_ctx is not None:
                params["context_lines"] = eff_ctx
            endpoint = "/xrefs-to-method"
        elif isinstance(eff_field, str) and eff_field.strip():
            params["field_name"] = eff_field.strip()
            endpoint = "/xrefs-to-field"
        else:
            if eff_snippet:
                params["include_snippet"] = "true"
            if eff_ctx is not None:
                params["context_lines"] = eff_ctx
            endpoint = "/xrefs-to-class"

        return await plugin.request(
            "GET",
            endpoint,
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
        )

    raise ToolInputError("不支持的 jadx_analyze action")


def build_jadx_sandbox_api(
    plugin: JadxPlugin,
    file_store: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的只读同步 `jadx.*` 方法字典（严格锁外执行）。"""

    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_coro_sync(
            _dispatch_jadx_action(
                plugin=plugin,
                file_store=file_store,
                action=action,
                **kwargs,
            )
        )

    def status(**kwargs: Any) -> dict[str, Any]:
        return _call("status", **kwargs)

    def native_surface(**kwargs: Any) -> dict[str, Any]:
        return _call("native_surface", **kwargs)

    def search(query: str, kind: str = "classes", **kwargs: Any) -> dict[str, Any]:
        return _call("search", query=query, kind=kind, **kwargs)

    def source(class_name: str, method_name: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return _call("source", class_name=class_name, method_name=method_name, **kwargs)

    def xrefs(
        class_name: str,
        method_name: str | None = None,
        field_name: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return _call(
            "xrefs",
            class_name=class_name,
            method_name=method_name,
            field_name=field_name,
            **kwargs,
        )

    def manifest(**kwargs: Any) -> dict[str, Any]:
        return _call("manifest", **kwargs)

    def attack_surface(**kwargs: Any) -> dict[str, Any]:
        return _call("attack_surface", **kwargs)

    def help_info() -> dict[str, Any]:
        return _call("help")

    return {
        "status": status,
        "native_surface": native_surface,
        "search": search,
        "source": source,
        "xrefs": xrefs,
        "manifest": manifest,
        "attack_surface": attack_surface,
        "help": help_info,
    }


def register_jadx_plugin_tools(
    registry: ToolRegistry,
    *,
    plugin: JadxPlugin,
    file_store: Any | None = None,
) -> None:
    """将可选 `jadx_analyze` 工具注册到 group='jadx'（仅显式启用时挂载）。"""

    async def jadx_analyze(
        action: str,
        file_id: str | None = None,
        path: str | None = None,
        sha256: str | None = None,
        query: str | None = None,
        kind: str | None = None,
        class_name: str | None = None,
        method_name: str | None = None,
        method_signature: str | None = None,
        field_name: str | None = None,
        package: str | None = None,
        exclude: str | None = None,
        match_mode: str | None = None,
        smali: bool = False,
        include_snippet: bool = False,
        context_lines: int | None = None,
        chunk: int | None = None,
        offset: int | None = None,
        count: int | None = None,
        limit: int | None = None,
        min_length: int | None = None,
        mode: str | None = None,
        instance_id: str | None = None,
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_jadx_action(
            plugin=plugin,
            file_store=file_store,
            action=action,
            file_id=file_id,
            path=path,
            sha256=sha256,
            query=query,
            kind=kind,
            class_name=class_name,
            method_name=method_name,
            method_signature=method_signature,
            field_name=field_name,
            package=package,
            exclude=exclude,
            match_mode=match_mode,
            smali=smali,
            include_snippet=include_snippet,
            context_lines=context_lines,
            chunk=chunk,
            offset=offset,
            count=count,
            limit=limit,
            min_length=min_length,
            mode=mode,
            instance_id=instance_id,
            timeout_seconds=timeout_seconds,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="jadx_analyze",
            group="jadx",
            scope="workspace",
            execution_lane="control",
            description=(
                "输入输出与副作用：可选 Delamain (JADX) 多实例 Java/APK 静态分析侧车工具（sha256 粘性路由，严格锁外执行）；"
                "按 action 分发：load（按 file_id 零拷贝加载 APK/DEX/JAR）、status（探测全部实例健康与预热状态）、"
                "native_surface（列出 native 方法与 System.loadLibrary 目标）、"
                "search（按 kind=code|classes|methods|strings 检索）、"
                "source（读取类/方法反编译 Java 源码或 Smali）、"
                "xrefs（查询类/方法/字段交叉引用）、manifest（读取 AndroidManifest.xml）、"
                "attack_surface（提取导出组件与权限攻击面）、help（查看说明）。\n"
                "何时使用：分析 Android APK/DEX Java 层、定位 JNI native 方法入口、跨 Java/Native 协同逆向时调用，"
                "亦可在 ghidra_exec 中直接调用只读 jadx.* 沙箱接口。"
            ),
            handler=jadx_analyze,
            annotations=_JADX_ANNOTATIONS,
        )
    )


__all__ = [
    "_dispatch_jadx_action",
    "build_jadx_sandbox_api",
    "register_jadx_plugin_tools",
]
