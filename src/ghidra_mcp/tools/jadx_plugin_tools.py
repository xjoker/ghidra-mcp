"""可选 Delamain (JADX) 多实例 sidecar 工具注册（group="jadx"，仅显式启用后挂载）。

支持 action（单工具渐进式披露）：
- `load`：按 `program_id` / `file_id`（零拷贝映射 `<files_mount>/by-sha/<sha256><ext>` 或 `<files_mount>/<file_id>/data/<name>`）或 `path` 加载 APK/DEX/JAR
- `status`：并发探测全部 Delamain 实例健康状态、已加载 APK 与预热进度
- `info`：查询文件/APK 元信息、包树、类/方法/字段结构、符号视图、反编译诊断与预热状态
- `native_surface`：获取 `native` 方法清单（含 JNI 符号候选名）及 `System.loadLibrary` 列表
- `jni_bridge`：融合 Delamain Java `native_surface` 与 Ghidra `jni_natives` / Unidbg `apply_unpack` 注释，输出桥接表与未解析 native 提示
- `search`：检索 Java 源码（异步 `/submit-code-search` + 服务端轮询）、类名、方法名、字段名、全符号或字符串（合并源码常量与 `strings.xml`）
- `source`：获取指定类或方法的反编译 Java 源码（支持 `mode=SIMPLE|FALLBACK` 与失败自动降级 Smali）
- `xrefs`：查询类、方法或字段的交叉引用
- `call_graph`：查询多跳调用者链、被调用者链、方法直接被调与调用图导出
- `batch`：批量获取类源码、方法源码或交叉引用（一次请求最多 20 项）
- `resources`：查询 Manifest、字符串资源、资源 ID 双向解析、资源列表、解码 XML 与配置字符串
- `manifest`：获取 `AndroidManifest.xml`
- `attack_surface`：提取导出组件、权限与 DeepLink 攻击面摘要
- `route`：只读白名单 GET 逃生舱（覆盖其余只读 Delamain 路由）
- `help`：返回工具参数说明、只读路由白名单与插件池状态
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import inspect
import os
from pathlib import Path
import re
import threading
import time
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
        "info",
        "native_surface",
        "jni_bridge",
        "search",
        "source",
        "xrefs",
        "call_graph",
        "batch",
        "resources",
        "manifest",
        "attack_surface",
        "route",
        "help",
    }
)

_SEARCH_KINDS = frozenset({"code", "classes", "methods", "fields", "symbols", "strings"})
_SEARCH_MATCH_MODES = frozenset({"substring", "exact", "prefix", "regex"})
_LOAD_MODES = frozenset({"replace", "append"})
_SOURCE_DECOMPILE_MODES = frozenset({"SIMPLE", "FALLBACK"})

_INFO_KIND_ENDPOINTS: dict[str, str] = {
    "file": "/file-info",
    "apk": "/apk-info",
    "package_tree": "/package-tree",
    "class": "/class-info",
    "methods": "/methods-of-class",
    "fields": "/fields-of-class",
    "symbol": "/method-symbol-view",
    "diag": "/decompile-diag",
    "warmup": "/warmup-status",
}

_CALL_GRAPH_KIND_ENDPOINTS: dict[str, str] = {
    "callers_chain": "/callers-chain",
    "callees_chain": "/callees-chain",
    "method_callees": "/method-callees",
    "export": "/export-callgraph",
}

_BATCH_KIND_ENDPOINTS: dict[str, str] = {
    "classes": "/batch-class-source",
    "methods": "/batch-method-by-name",
    "xrefs": "/batch-xrefs",
}

_RESOURCES_KIND_ENDPOINTS: dict[str, str] = {
    "manifest": "/manifest",
    "strings": "/strings",
    "resolve_id": "/resolve-resource-id",
    "list": "/list-resources-by-type",
    "xml": "/get-decoded-resource",
    "config_strings": "/config-strings",
}

_ALLOWED_READONLY_ROUTES = frozenset(
    {
        "/health",
        "/index-stats",
        "/file-info",
        "/apk-info",
        "/package-tree",
        "/main-activity",
        "/main-application-classes-names",
        "/class-info",
        "/methods-of-class",
        "/fields-of-class",
        "/method-symbol-view",
        "/method-signature",
        "/code-metadata",
        "/native-surface",
        "/search-native-methods",
        "/attack-surface",
        "/manifest",
        "/strings",
        "/config-strings",
        "/resolve-resource-id",
        "/list-resources-by-type",
        "/list-all-resource-file-names",
        "/get-resource-file",
        "/get-decoded-resource",
        "/decompile-diag",
        "/decompile-with-mode",
        "/warmup-status",
        "/callers-chain",
        "/callees-chain",
        "/method-callees",
        "/export-callgraph",
        "/batch-class-source",
        "/batch-method-by-name",
        "/batch-xrefs",
        "/code-search-status",
        "/xref-status",
        "/smali-of-class",
        "/smali-of-method",
        "/class-source",
        "/method-source",
        "/xrefs-to-class",
        "/xrefs-to-method",
        "/xrefs-to-field",
        "/search-classes-by-keyword",
        "/search-string-literals",
    }
)

_JADX_CONTAINER_EXTS = frozenset({".apk", ".xapk", ".apks", ".dex", ".jar", ".aar", ".zip"})
_JADX_CONTAINER_FORMATS = frozenset({"apk", "dex", "jar", "zip"})
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REGISTER_NATIVES_COMMENT_RE = re.compile(
    r"JNI\s+RegisterNatives:\s*([^\s(]+?)(?:->|\.)([^\s(]+)(\([^)]*\)[^\s,;]*)"
)

_CODE_SEARCH_MAX_WAIT_SECONDS = 20.0
_CODE_SEARCH_TERMINAL_STATES = frozenset(
    {"done", "completed", "finished", "failed", "error", "cancelled", "timed_out"}
)
_NON_FALLBACK_STATUSES = frozenset(
    {"ambiguous_overload", "timeout", "timed_out", "unauthorized", "conflict", "unavailable"}
)
_NON_FALLBACK_HTTP_CODES = frozenset({300, 401, 409, 503, 504})

# ---- 专用后台事件循环线程（保证 sandbox 同步调用与持久 httpx/Lock 同环） --------------------

_JADX_LOOP_LOCK = threading.Lock()
_JADX_LOOP: asyncio.AbstractEventLoop | None = None
_JADX_LOOP_THREAD: threading.Thread | None = None


def _get_jadx_loop() -> asyncio.AbstractEventLoop:
    """返回（或惰性启动）单实例后台 daemon 事件循环线程，避免跨 loop 使用 Lock/AsyncClient。"""

    global _JADX_LOOP, _JADX_LOOP_THREAD
    with _JADX_LOOP_LOCK:
        if _JADX_LOOP is not None and _JADX_LOOP.is_running() and not _JADX_LOOP.is_closed():
            return _JADX_LOOP
        ready = threading.Event()
        holder: list[asyncio.AbstractEventLoop] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            holder.append(loop)
            ready.set()
            loop.run_forever()

        thread = threading.Thread(target=_runner, name="ghidra-mcp-jadx-loop", daemon=True)
        thread.start()
        ready.wait(timeout=5.0)
        if not holder:
            raise RuntimeError("无法启动 JADX 后台事件循环线程")
        _JADX_LOOP = holder[0]
        _JADX_LOOP_THREAD = thread
        return _JADX_LOOP


def _run_coro_sync(coro: Any) -> Any:
    """在同步上下文（如 ghidra_exec 沙箱线程）中通过统一后台事件循环执行协程。"""

    loop = _get_jadx_loop()
    future = asyncio.run_coroutine_threadsafe(coro, loop)
    return future.result()


@dataclass(frozen=True, slots=True)
class _ResolvedJadxTarget:
    mount_path: str | None = None
    sha256: str | None = None
    file_id: str | None = None
    name: str | None = None
    program_id: str | None = None


def _is_jadx_container(stored: Any) -> bool:
    name = str(getattr(stored, "name", "") or "").lower()
    if Path(name).suffix in _JADX_CONTAINER_EXTS:
        return True
    fmt = getattr(stored, "format", None)
    fmt_kind = str(getattr(fmt, "kind", "") or "").lower()
    return fmt_kind in _JADX_CONTAINER_FORMATS


def _walk_to_jadx_container(file_store: Any, stored: Any) -> Any:
    """若目标文件是提取出的 `.so` 等子文件，沿 `parent_file_id` 向上回溯至父 APK/XAPK/DEX/JAR。"""

    if _is_jadx_container(stored):
        return stored
    current = stored
    seen: set[str] = {str(getattr(current, "file_id", ""))}
    for _ in range(8):
        parent_id = getattr(current, "parent_file_id", None)
        if not parent_id:
            break
        parent_str = str(parent_id).strip()
        if not parent_str or parent_str in seen:
            break
        seen.add(parent_str)
        try:
            parent = file_store.get(parent_str)
        except Exception:
            break
        if _is_jadx_container(parent):
            return parent
        current = parent
    return stored


def _try_content_addressed_mount_path(
    file_store: Any,
    stored: Any,
    eff_sha: str | None,
    mount: str,
) -> str:
    """尝试在 `<files_root>/by-sha/<sha256><ext>` 复用或建立相对符号链接，实现内容寻址缓存共享。"""

    fallback = f"{mount}/{stored.file_id}/data/{stored.name}"
    if not eff_sha or _SHA256_RE.fullmatch(eff_sha) is None:
        return fallback
    store_root = getattr(file_store, "root", None)
    if store_root is None:
        return fallback
    try:
        root_path = Path(store_root)
        ext = Path(str(stored.name)).suffix.lower()
        if not _SAFE_EXT_RE.fullmatch(ext):
            ext = ".apk"
        by_sha_dir = root_path / "by-sha"
        by_sha_dir.mkdir(parents=True, exist_ok=True)
        alias_path = by_sha_dir / f"{eff_sha}{ext}"
        rel_target = f"../{stored.file_id}/data/{stored.name}"
        expected_target = (by_sha_dir / rel_target).resolve()

        def _atomic_symlink() -> bool:
            tmp_link = by_sha_dir / f".{eff_sha}{ext}.{os.getpid()}.{threading.get_ident()}.tmp"
            try:
                tmp_link.unlink(missing_ok=True)
                os.symlink(rel_target, tmp_link)
                os.replace(tmp_link, alias_path)
                return True
            except OSError:
                try:
                    tmp_link.unlink(missing_ok=True)
                except OSError:
                    pass
                return False

        if alias_path.is_symlink():
            need_replace = False
            try:
                current_link = os.readlink(alias_path)
                if current_link != rel_target:
                    if (by_sha_dir / current_link).resolve() != expected_target:
                        need_replace = True
                elif not alias_path.exists():
                    need_replace = True
            except OSError:
                need_replace = True
            if need_replace and not _atomic_symlink():
                return fallback
        elif not alias_path.exists():
            if not _atomic_symlink():
                return fallback
        if alias_path.exists():
            return f"{mount}/by-sha/{eff_sha}{ext}"
    except OSError:
        return fallback
    return fallback


def _resolve_file_target(
    *,
    plugin: JadxPlugin,
    file_store: Any | None,
    workspace: Any | None = None,
    program_id: str | None = None,
    file_id: str | None = None,
    path: str | None = None,
    sha256: str | None = None,
) -> _ResolvedJadxTarget:
    """解析 `program_id` / `file_id` / `path` 到 Delamain 挂载路径（支持父 APK 自动回溯与 `by-sha` 内容寻址）。"""

    norm_sha = sha256.strip().lower() if isinstance(sha256, str) and sha256.strip() else None
    resolved_pid: str | None = None
    if program_id is not None and str(program_id).strip():
        raw_pid = str(program_id).strip()
        if workspace is not None:
            resolver = getattr(workspace, "resolve_program_id", None)
            if callable(resolver):
                try:
                    raw_pid = str(resolver(raw_pid))
                except Exception:
                    pass
        resolved_pid = raw_pid

    eff_fid: str | None = str(file_id).strip() if file_id is not None and str(file_id).strip() else None
    if eff_fid is None and resolved_pid is not None and workspace is not None:
        source_of = getattr(workspace, "source_of", None)
        if callable(source_of):
            try:
                source = source_of(resolved_pid)
            except Exception:
                source = None
            if isinstance(source, Mapping) and source.get("file_id"):
                eff_fid = str(source["file_id"]).strip()

    if eff_fid:
        if file_store is None:
            raise ToolInputError("当前服务端未配置文件存储，无法按 file_id 解析 JADX 目标")
        try:
            stored = file_store.get(eff_fid)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        stored = _walk_to_jadx_container(file_store, stored)
        mount = (plugin.config.files_mount or "/files").rstrip("/") or "/files"
        stored_sha_raw = getattr(stored, "sha256", None)
        stored_sha = (
            str(stored_sha_raw).strip().lower()
            if isinstance(stored_sha_raw, str) and stored_sha_raw.strip()
            else None
        )
        if stored_sha is not None:
            if norm_sha is not None and norm_sha != stored_sha:
                raise ToolInputError("传入的 sha256 与已存储文件的 sha256 不一致")
            eff_sha = stored_sha
        else:
            eff_sha = norm_sha
        mount_path = _try_content_addressed_mount_path(file_store, stored, eff_sha, mount)
        return _ResolvedJadxTarget(
            mount_path=mount_path,
            sha256=eff_sha,
            file_id=stored.file_id,
            name=stored.name,
            program_id=resolved_pid,
        )

    if path is not None and str(path).strip():
        cleaned = str(path).strip()
        if ".." in cleaned or "\\" in cleaned:
            raise ToolInputError("path 不能包含 '..' 或反斜杠")
        return _ResolvedJadxTarget(mount_path=cleaned, sha256=norm_sha, program_id=resolved_pid)

    return _ResolvedJadxTarget(mount_path=None, sha256=norm_sha, program_id=resolved_pid)


async def _plugin_request(
    plugin: JadxPlugin,
    method: str,
    endpoint: str,
    *,
    params: Mapping[str, Any] | None = None,
    json_body: Mapping[str, Any] | None = None,
    sha256: str | None = None,
    instance_id: str | None = None,
    timeout_seconds: float | None = None,
    auto_load_path: str | None = None,
) -> dict[str, Any]:
    """调用 `plugin.request(...)`，若插件支持 `auto_load_path` 则透传以启用惰性自动加载。"""

    kwargs: dict[str, Any] = {
        "params": params,
        "json_body": json_body,
        "sha256": sha256,
        "instance_id": instance_id,
        "timeout_seconds": timeout_seconds,
    }
    if auto_load_path is not None:
        try:
            sig = inspect.signature(plugin.request)
            if "auto_load_path" in sig.parameters:
                kwargs["auto_load_path"] = auto_load_path
        except (TypeError, ValueError):
            pass
    return await plugin.request(method, endpoint, **kwargs)


def _build_help_payload(plugin: JadxPlugin) -> dict[str, Any]:
    return {
        "tool": "jadx_analyze",
        "status": plugin.stats(),
        "actions": {
            "load": {
                "required": ["program_id OR file_id OR path"],
                "optional": ["mode(replace|append)", "sha256", "timeout_seconds"],
                "summary": "将 APK/DEX/JAR（支持传入已打开 .so 的 program_id 自动回溯父 APK，并通过 by-sha 内容寻址共享索引）加载到 sha256 粘性 Delamain 实例。",
            },
            "status": {
                "required": [],
                "optional": ["timeout_seconds"],
                "summary": "并发探测所有 Delamain 实例的 /health 与 /index-stats，返回已加载 APK 与预热状态。",
            },
            "info": {
                "required": [],
                "optional": [
                    "kind(file|apk|package_tree|class|methods|fields|symbol|diag|warmup)",
                    "program_id",
                    "file_id",
                    "sha256",
                    "class_name",
                    "method_name",
                    "method_signature",
                    "package",
                    "offset",
                    "count",
                    "limit",
                ],
                "summary": "查询文件/APK 元信息、包树聚类、类/方法/字段结构、方法符号视图、反编译诊断或预热进度。",
            },
            "native_surface": {
                "required": [],
                "optional": ["program_id", "file_id", "sha256", "timeout_seconds"],
                "summary": "返回 APK 中全部 native 方法清单（含 JNI 符号候选名）及 System.loadLibrary 目标列表。",
            },
            "jni_bridge": {
                "required": ["program_id OR file_id"],
                "optional": ["sha256", "limit", "timeout_seconds"],
                "summary": "融合 Delamain /native-surface（含关键调用链）与 Ghidra jni_natives（含 Unidbg apply_unpack 注释），输出已桥接列表与未解析 native 提示。",
            },
            "search": {
                "required": ["query"],
                "optional": [
                    "kind(code|classes|methods|fields|symbols|strings)",
                    "program_id",
                    "file_id",
                    "sha256",
                    "package",
                    "exclude",
                    "match_mode(substring|exact|prefix|regex)",
                    "class_name",
                    "offset",
                    "count",
                    "limit",
                    "min_length",
                ],
                "summary": "按 kind 检索代码（异步提交+服务端有界轮询）、类名、方法名、字段名、全符号或字符串（合并源码常量与 strings.xml）。",
            },
            "source": {
                "required": ["class_name"],
                "optional": [
                    "method_name",
                    "method_signature",
                    "smali",
                    "mode(SIMPLE|FALLBACK)",
                    "chunk",
                    "program_id",
                    "file_id",
                    "sha256",
                ],
                "summary": "获取指定类或方法的反编译 Java 源码（支持 SIMPLE/FALLBACK 模式，反编译失败时自动降级返回 Smali）。",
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
                    "program_id",
                    "file_id",
                    "sha256",
                ],
                "summary": "查询类、方法或字段的交叉引用。",
            },
            "call_graph": {
                "required": ["class_name"],
                "optional": [
                    "kind(callers_chain|callees_chain|method_callees|export)",
                    "method_name",
                    "method_signature",
                    "limit",
                    "count",
                    "offset",
                    "program_id",
                    "file_id",
                    "sha256",
                    "args(depth/max_depth/max_nodes)",
                ],
                "summary": "查询多跳调用者链、被调用者链、方法直接被调或导出调用图。",
            },
            "batch": {
                "required": ["kind(classes|methods|xrefs)", "args(classes|methods|targets)"],
                "optional": ["include_snippet", "context_lines", "offset", "count", "limit", "program_id", "file_id", "sha256"],
                "summary": "批量获取多类源码、多方法源码或多目标交叉引用（Java 侧 10 候选法则）。",
            },
            "resources": {
                "required": [],
                "optional": [
                    "kind(manifest|strings|resolve_id|list|xml|config_strings)",
                    "query",
                    "chunk",
                    "offset",
                    "count",
                    "limit",
                    "program_id",
                    "file_id",
                    "sha256",
                    "args(id|type|name|resource|locale|mode)",
                ],
                "summary": "查询 Manifest、strings.xml、资源 ID 双向解析、按类型列资源、解码 XML 或配置字符串。",
            },
            "manifest": {
                "required": [],
                "optional": ["chunk", "program_id", "file_id", "sha256"],
                "summary": "获取 AndroidManifest.xml（支持分块 chunk）。",
            },
            "attack_surface": {
                "required": [],
                "optional": ["program_id", "file_id", "sha256"],
                "summary": "提取导出组件、危险权限与 DeepLink 攻击面摘要。",
            },
            "route": {
                "required": ["args.route"],
                "optional": ["args.params", "program_id", "file_id", "sha256", "timeout_seconds"],
                "summary": "只读白名单 GET 逃生舱，透传其余只读 Delamain 路由。",
            },
            "help": {
                "required": [],
                "optional": [],
                "summary": "返回 jadx_analyze 参数说明、允许的只读路由白名单与 Delamain 实例池统计。",
            },
        },
        "allowed_routes": sorted(_ALLOWED_READONLY_ROUTES),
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


def _join_list_param(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned or None
    if isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        parts = [str(item).strip() for item in raw if str(item).strip()]
        return ",".join(parts) if parts else None
    return None


def _is_decompile_failure(payload: Any) -> bool:
    if not isinstance(payload, Mapping):
        return False
    status_str = str(payload.get("status") or "").strip().lower()
    if status_str in _NON_FALLBACK_STATUSES:
        return False
    http_status = payload.get("http_status") or payload.get("status_code")
    if isinstance(http_status, int) and http_status in _NON_FALLBACK_HTTP_CODES:
        return False
    if payload.get("available_descriptors") is not None:
        return False
    err_text = str(payload.get("error") or "").strip().lower()
    if "timeout" in err_text or "timed out" in err_text or "ambiguous" in err_text:
        return False
    if payload.get("ok") is False:
        return True
    quality = str(payload.get("decompile_quality") or "").strip().lower()
    if quality == "failed":
        return True
    code = payload.get("code") or payload.get("source") or payload.get("java_code")
    if payload.get("error") and not (isinstance(code, str) and code.strip()):
        return True
    return False


def _extract_ghidra_jni_index(workspace: Any, program_id: str) -> dict[str, Any]:
    """从已打开 Ghidra 程序提取静态 Java_* 符号、动态 RegisterNatives 与 Unidbg 注释。"""

    by_symbol: dict[str, dict[str, Any]] = {}
    by_class_method: dict[tuple[str, str], dict[str, Any]] = {}
    by_class_method_sig: dict[tuple[str, str, str], dict[str, Any]] = {}
    by_method_sig: dict[tuple[str, str], list[dict[str, Any]]] = {}
    api = workspace.get(program_id)
    program = api.getCurrentProgram()

    # 1. 尝试复用 android.py 的 jni_natives 扫描结果
    try:
        from .android import _natives_report, _run_scan_jni

        report = _natives_report(
            program,
            _run_scan_jni(program, workspace=workspace, program_id=program_id),
            1000,
            None,
        )
        static_rows = report.get("static_exports") or report.get("static") or []
        for item in static_rows:
            if not isinstance(item, Mapping):
                continue
            sym_name = str(item.get("symbol") or item.get("name") or "").strip()
            addr = str(item.get("address") or "").strip()
            if sym_name:
                rec = {
                    "native_address": addr,
                    "native_name": str(item.get("function") or sym_name).strip(),
                    "source": "ghidra_static_export",
                }
                by_symbol.setdefault(sym_name, rec)
                cls_name = str(
                    item.get("java_class") or item.get("class") or item.get("class_name") or ""
                ).strip()
                m_name = str(item.get("method") or item.get("method_name") or "").strip()
                if cls_name and m_name:
                    by_class_method.setdefault((cls_name.replace("/", "."), m_name), rec)
        dynamic_tables = report.get("registered_tables") or report.get("dynamic") or []
        for tbl in dynamic_tables:
            if not isinstance(tbl, Mapping):
                continue
            tbl_cls = str(tbl.get("class") or tbl.get("class_name") or "").replace("/", ".").strip()
            for entry in tbl.get("methods", []) or []:
                if not isinstance(entry, Mapping):
                    continue
                cls_name = (
                    str(entry.get("class") or entry.get("class_name") or "").replace("/", ".").strip()
                    or tbl_cls
                )
                m_name = str(entry.get("name") or "").strip()
                sig = str(entry.get("signature") or "").strip()
                addr = str(
                    entry.get("implementation") or entry.get("address") or entry.get("fn_ptr") or ""
                ).strip()
                fn_name = str(entry.get("function") or entry.get("name") or "").strip()
                if m_name and addr:
                    dyn_rec: dict[str, Any] = {
                        "native_address": addr,
                        "native_name": fn_name or m_name,
                        "source": "ghidra_dynamic_table",
                    }
                    if sig:
                        dyn_rec["signature"] = sig
                        by_method_sig.setdefault((m_name, sig), []).append(dyn_rec)
                    if cls_name:
                        by_class_method.setdefault((cls_name, m_name), dyn_rec)
                        if sig:
                            by_class_method_sig.setdefault((cls_name, m_name, sig), dyn_rec)
    except Exception:
        pass

    # 2. 扫描 Ghidra 函数表与 Plate Comment（覆盖 Unidbg apply_unpack 写回的 JNI RegisterNatives: 注释）
    try:
        fn_mgr = program.getFunctionManager()
        listing = program.getListing()
        funcs_iter = fn_mgr.getFunctions(True)
        for fn in funcs_iter:
            fn_name = str(fn.getName() or "")
            entry = fn.getEntryPoint()
            addr_str = str(entry)
            if fn_name.startswith("Java_"):
                by_symbol.setdefault(
                    fn_name,
                    {
                        "native_address": addr_str,
                        "native_name": fn_name,
                        "source": "ghidra_function_symbol",
                    },
                )
            comment = None
            get_comment = getattr(listing, "getComment", None)
            if callable(get_comment):
                try:
                    # Ghidra CodeUnit.PLATE_COMMENT == 3
                    comment = get_comment(3, entry)
                except Exception:
                    comment = None
            if not comment:
                get_fn_comment = getattr(fn, "getComment", None)
                if callable(get_fn_comment):
                    try:
                        comment = get_fn_comment()
                    except Exception:
                        comment = None
            if isinstance(comment, str) and "JNI RegisterNatives:" in comment:
                for match in _REGISTER_NATIVES_COMMENT_RE.finditer(comment):
                    cls_norm = match.group(1).strip().lstrip("L").rstrip(";").replace("/", ".")
                    m_name = match.group(2).strip()
                    sig_norm = match.group(3).strip()
                    rec_comment = {
                        "native_address": addr_str,
                        "native_name": fn_name,
                        "source": "unidbg_apply_unpack_comment",
                        "signature": sig_norm,
                    }
                    by_class_method[(cls_norm, m_name)] = rec_comment
                    if sig_norm:
                        by_class_method_sig[(cls_norm, m_name, sig_norm)] = rec_comment
    except Exception:
        pass

    unique_method_sig = {
        k: recs[0] for k, recs in by_method_sig.items() if len(recs) == 1
    }
    return {
        "by_symbol": by_symbol,
        "by_class_method": by_class_method,
        "by_class_method_sig": by_class_method_sig,
        "by_method_sig": unique_method_sig,
    }


def _extract_native_methods_from_surface(surface: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = (
        surface.get("native_methods")
        or surface.get("methods")
        or surface.get("natives")
        or []
    )
    out: list[dict[str, Any]] = []
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return out
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        cls_name = str(item.get("class_name") or item.get("class") or "").replace("/", ".").strip()
        m_name = str(item.get("method_name") or item.get("method") or item.get("name") or "").strip()
        sig = str(
            item.get("jvm_descriptor")
            or item.get("signature")
            or item.get("method_signature")
            or item.get("descriptor")
            or ""
        ).strip()
        jni_candidates: list[str] = []
        has_long_name = isinstance(item.get("jni_long_name"), str) and bool(item["jni_long_name"].strip())
        for key in ("jni_long_name", "jni_short_name", "jni_symbol", "jni_name", "symbol"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                jni_candidates.append(val.strip())
        for key in ("jni_symbols", "jni_candidates", "symbol_candidates"):
            vals = item.get(key)
            if isinstance(vals, Sequence) and not isinstance(vals, (str, bytes)):
                for v in vals:
                    if isinstance(v, str) and v.strip():
                        jni_candidates.append(v.strip())
        if not jni_candidates and cls_name and m_name:
            mangled_cls = cls_name.replace("_", "_1").replace(".", "_")
            mangled_m = m_name.replace("_", "_1")
            jni_candidates.append(f"Java_{mangled_cls}_{mangled_m}")
        out.append(
            {
                "class_name": cls_name,
                "method_name": m_name,
                "signature": sig or None,
                "jni_candidates": list(dict.fromkeys(jni_candidates)),
                "has_long_name": has_long_name,
            }
        )
    return out


async def _dispatch_jadx_action(
    *,
    plugin: JadxPlugin,
    file_store: Any | None = None,
    workspace: Any | None = None,
    action: str,
    program_id: str | None = None,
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
            "不支持的 jadx_analyze action，可选值为：load、status、info、native_surface、jni_bridge、"
            "search、source、xrefs、call_graph、batch、resources、manifest、attack_surface、route、help"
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
        hc = await plugin.health_check(timeout_seconds=probe_timeout, file_store=file_store)
        eff_load_token = _pick(None, "load_token")
        eff_status_sha = _pick(sha256, "sha256", _pick(None, "apk_sha256"))
        if eff_load_token is not None or eff_status_sha is not None:
            hc = dict(hc)
            hc["load_status"] = plugin.get_load_status(
                load_token=str(eff_load_token) if eff_load_token is not None else None,
                sha256=str(eff_status_sha) if eff_status_sha is not None else None,
            )
        return hc

    eff_program_id = _pick(program_id, "program_id")
    eff_file_id = _pick(file_id, "file_id")
    eff_path = _pick(path, "path")
    eff_sha256 = _pick(sha256, "sha256")
    eff_instance_id = _pick(instance_id, "instance_id")

    resolved = await asyncio.to_thread(
        _resolve_file_target,
        plugin=plugin,
        file_store=file_store,
        workspace=workspace,
        program_id=eff_program_id,
        file_id=eff_file_id,
        path=eff_path,
        sha256=eff_sha256,
    )

    if act == "load":
        if not resolved.mount_path:
            raise ToolInputError("load 动作必须提供 program_id、file_id 或 path")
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
        if resolved.program_id:
            result.setdefault("program_id", resolved.program_id)
        return result

    if act == "native_surface":
        return await _plugin_request(
            plugin,
            "GET",
            "/native-surface",
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "manifest":
        eff_chunk = _parse_optional_non_neg_int(_pick(chunk, "chunk"), "chunk")
        params: dict[str, Any] = {}
        if eff_chunk is not None:
            params["chunk"] = eff_chunk
        return await _plugin_request(
            plugin,
            "GET",
            "/manifest",
            params=params or None,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "attack_surface":
        return await _plugin_request(
            plugin,
            "GET",
            "/attack-surface",
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "info":
        eff_kind = str(_pick(kind, "kind", "apk")).strip().lower()
        endpoint = _INFO_KIND_ENDPOINTS.get(eff_kind)
        if endpoint is None:
            raise ToolInputError(
                "info 的 kind 必须是 file、apk、package_tree、class、methods、fields、symbol、diag 或 warmup"
            )
        params = {}
        eff_cls = _pick(class_name, "class_name")
        eff_method = _pick(method_name, "method_name")
        eff_sig = _pick(method_signature, "method_signature")
        if eff_kind in {"class", "methods", "fields", "symbol"}:
            if not isinstance(eff_cls, str) or not eff_cls.strip():
                raise ToolInputError("当前 info kind 必须提供非空 class_name")
            params["class_name"] = eff_cls.strip()
        elif isinstance(eff_cls, str) and eff_cls.strip():
            params["class_name"] = eff_cls.strip()
        if eff_kind == "symbol":
            if not isinstance(eff_method, str) or not eff_method.strip():
                raise ToolInputError("info(kind='symbol') 必须提供非空 method_name")
            params["method_name"] = eff_method.strip()
            if isinstance(eff_sig, str) and eff_sig.strip():
                params["method_signature"] = eff_sig.strip()
        elif isinstance(eff_method, str) and eff_method.strip():
            params["method_name"] = eff_method.strip()
        eff_pkg = _pick(package, "package")
        if isinstance(eff_pkg, str) and eff_pkg.strip():
            params["package"] = eff_pkg.strip()
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        if eff_offset is not None:
            params["offset"] = eff_offset
        eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")
        if eff_count is not None:
            params["count"] = eff_count
        eff_depth = _parse_optional_pos_int(_pick(None, "depth"), "depth")
        if eff_depth is not None:
            params["depth"] = eff_depth
        return await _plugin_request(
            plugin,
            "GET",
            endpoint,
            params=params or None,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "call_graph":
        eff_kind = str(_pick(kind, "kind", "callers_chain")).strip().lower()
        endpoint = _CALL_GRAPH_KIND_ENDPOINTS.get(eff_kind)
        if endpoint is None:
            raise ToolInputError(
                "call_graph 的 kind 必须是 callers_chain、callees_chain、method_callees 或 export"
            )
        eff_cls = _pick(class_name, "class_name", _pick(None, "class"))
        if not isinstance(eff_cls, str) or not eff_cls.strip():
            raise ToolInputError("call_graph 动作必须提供非空 class_name")
        eff_method = _pick(method_name, "method_name", _pick(None, "method"))
        eff_sig = _pick(method_signature, "method_signature")
        eff_depth = _parse_optional_pos_int(_pick(None, "depth", _pick(None, "max_depth")), "depth")
        if eff_kind == "export":
            params = {"class": eff_cls.strip()}
            if isinstance(eff_method, str) and eff_method.strip():
                params["method"] = eff_method.strip()
            if eff_depth is not None:
                params["depth"] = eff_depth
        else:
            params = {"class_name": eff_cls.strip()}
            if eff_kind == "method_callees":
                if not isinstance(eff_method, str) or not eff_method.strip():
                    raise ToolInputError("call_graph(kind='method_callees') 必须提供非空 method_name")
                params["method_name"] = eff_method.strip()
            elif isinstance(eff_method, str) and eff_method.strip():
                params["method_name"] = eff_method.strip()
            if isinstance(eff_sig, str) and eff_sig.strip():
                params["method_signature"] = eff_sig.strip()
            if eff_depth is not None:
                params["depth"] = eff_depth
        eff_max_nodes = _parse_optional_pos_int(
            _pick(None, "max_nodes", _pick(limit, "limit", _pick(count, "count"))),
            "limit",
        )
        if eff_max_nodes is not None:
            params["max_nodes"] = eff_max_nodes
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        if eff_offset is not None:
            params["offset"] = eff_offset
        return await _plugin_request(
            plugin,
            "GET",
            endpoint,
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "batch":
        eff_kind = str(_pick(kind, "kind", "classes")).strip().lower()
        endpoint = _BATCH_KIND_ENDPOINTS.get(eff_kind)
        if endpoint is None:
            raise ToolInputError("batch 的 kind 必须是 classes、methods 或 xrefs")
        params = {}
        if eff_kind == "classes":
            joined = _join_list_param(_pick(None, "class_names", _pick(None, "classes")))
            if not joined:
                raise ToolInputError("batch(kind='classes') 必须在 args 中提供非空 class_names 或 classes 列表")
            params["class_names"] = joined
        elif eff_kind == "methods":
            joined = _join_list_param(_pick(None, "methods", _pick(None, "targets")))
            if not joined:
                raise ToolInputError("batch(kind='methods') 必须在 args 中提供非空 methods 列表")
            params["methods"] = joined
        else:
            joined = _join_list_param(
                _pick(None, "targets", _pick(None, "classes", _pick(None, "methods")))
            )
            if not joined:
                raise ToolInputError("batch(kind='xrefs') 必须在 args 中提供非空 targets 列表")
            params["targets"] = joined
            eff_snippet = bool(include_snippet or extra.get("include_snippet", False))
            if eff_snippet:
                params["include_snippet"] = "true"
            eff_ctx = _parse_optional_non_neg_int(_pick(context_lines, "context_lines"), "context_lines")
            if eff_ctx is not None:
                params["context_lines"] = eff_ctx
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        if eff_offset is not None:
            params["offset"] = eff_offset
        eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")
        if eff_count is not None:
            params["count"] = eff_count
        eff_max_bytes = _parse_optional_pos_int(_pick(None, "max_bytes"), "max_bytes")
        if eff_max_bytes is not None:
            params["max_bytes"] = eff_max_bytes
        return await _plugin_request(
            plugin,
            "GET",
            endpoint,
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "resources":
        eff_kind = str(_pick(kind, "kind", "strings")).strip().lower()
        endpoint = _RESOURCES_KIND_ENDPOINTS.get(eff_kind)
        if endpoint is None:
            raise ToolInputError(
                "resources 的 kind 必须是 manifest、strings、resolve_id、list、xml 或 config_strings"
            )
        params = {}
        eff_query = _pick(query, "query")
        eff_chunk = _parse_optional_non_neg_int(_pick(chunk, "chunk"), "chunk")
        eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
        eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")

        if eff_kind == "manifest":
            if eff_chunk is not None:
                params["chunk"] = eff_chunk
        elif eff_kind == "strings":
            res_mode = _pick(mode, "mode")
            if isinstance(res_mode, str) and res_mode.strip():
                params["mode"] = res_mode.strip().lower()
            elif isinstance(eff_query, str) and eff_query.strip():
                params["mode"] = "search"
            if isinstance(eff_query, str) and eff_query.strip():
                params["query"] = eff_query.strip()
            str_key = _pick(None, "key", _pick(None, "name"))
            if isinstance(str_key, str) and str_key.strip():
                params["key"] = str_key.strip()
            locale_val = _pick(None, "locale")
            if isinstance(locale_val, str) and locale_val.strip():
                params["locale"] = locale_val.strip()
        elif eff_kind == "resolve_id":
            res_id = _pick(None, "id", _pick(None, "resource_id", eff_query))
            res_name = _pick(None, "name")
            if res_id is not None and str(res_id).strip():
                params["id"] = str(res_id).strip()
            elif isinstance(res_name, str) and res_name.strip():
                params["name"] = res_name.strip()
            else:
                raise ToolInputError("resources(kind='resolve_id') 必须提供 id、query 或 name")
        elif eff_kind == "list":
            res_type = _pick(None, "type", eff_query)
            if isinstance(res_type, str) and res_type.strip():
                params["type"] = res_type.strip()
        elif eff_kind == "xml":
            res_name = _pick(
                None,
                "file_name",
                _pick(None, "resource", _pick(None, "name", _pick(None, "resource_name", eff_query))),
            )
            if not isinstance(res_name, str) or not res_name.strip():
                raise ToolInputError("resources(kind='xml') 必须提供 file_name、resource、name 或 query")
            params["file_name"] = res_name.strip()
            if eff_chunk is not None:
                params["chunk"] = eff_chunk
        elif eff_kind == "config_strings":
            if isinstance(eff_query, str) and eff_query.strip():
                params["query"] = eff_query.strip()

        if eff_offset is not None:
            params["offset"] = eff_offset
        if eff_count is not None:
            params["limit"] = eff_count
        return await _plugin_request(
            plugin,
            "GET",
            endpoint,
            params=params or None,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    if act == "jni_bridge":
        eff_limit = _parse_optional_pos_int(_pick(limit, "limit", _pick(count, "count")), "limit") or 50
        surface = await _plugin_request(
            plugin,
            "GET",
            "/native-surface",
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )
        if isinstance(surface, Mapping) and surface.get("ok") is False:
            out_err = dict(surface)
            out_err.setdefault("program_id", resolved.program_id)
            out_err.setdefault("file_id", resolved.file_id)
            return out_err

        java_natives = _extract_native_methods_from_surface(surface)
        ghidra_index: dict[str, Any] = {
            "by_symbol": {},
            "by_class_method": {},
            "by_class_method_sig": {},
            "by_method_sig": {},
        }
        if resolved.program_id and workspace is not None:
            try:
                contains_fn = getattr(workspace, "contains", None)
                is_open = bool(contains_fn(resolved.program_id)) if callable(contains_fn) else True
                if is_open:
                    ghidra_index = await asyncio.to_thread(
                        _extract_ghidra_jni_index, workspace, resolved.program_id
                    )
            except Exception:
                ghidra_index = {
                    "by_symbol": {},
                    "by_class_method": {},
                    "by_class_method_sig": {},
                    "by_method_sig": {},
                }

        by_symbol = ghidra_index["by_symbol"]
        by_class_method = ghidra_index["by_class_method"]
        by_class_method_sig = ghidra_index.get("by_class_method_sig", {})
        by_method_sig = ghidra_index.get("by_method_sig", {})
        resolved_bridges: list[dict[str, Any]] = []
        unresolved_java_natives: list[dict[str, Any]] = []

        for item in java_natives:
            cls_name = item["class_name"]
            m_name = item["method_name"]
            item_sig = item["signature"]
            matched: dict[str, Any] | None = None
            matched_sym: str | None = None

            # Pass 1: exact symbol match (jni_long_name is ordered before jni_short_name)
            for cand in item["jni_candidates"]:
                if cand in by_symbol:
                    matched = by_symbol[cand]
                    matched_sym = cand
                    break

            # Pass 2: prefix match for overloaded mangled exports only when no explicit jni_long_name was provided
            if matched is None and not item.get("has_long_name"):
                for cand in item["jni_candidates"]:
                    prefix = f"{cand}__"
                    for sym_key, sym_val in by_symbol.items():
                        if sym_key.startswith(prefix):
                            matched = sym_val
                            matched_sym = sym_key
                            break
                    if matched is not None:
                        break

            if matched is None and item_sig and (cls_name, m_name, item_sig) in by_class_method_sig:
                matched = by_class_method_sig[(cls_name, m_name, item_sig)]
                matched_sym = item["jni_candidates"][0] if item["jni_candidates"] else None

            if matched is None and (cls_name, m_name) in by_class_method:
                matched = by_class_method[(cls_name, m_name)]
                matched_sym = item["jni_candidates"][0] if item["jni_candidates"] else None

            if matched is None and item_sig and (m_name, item_sig) in by_method_sig:
                matched = by_method_sig[(m_name, item_sig)]
                matched_sym = item["jni_candidates"][0] if item["jni_candidates"] else None

            if matched is not None:
                resolved_bridges.append(
                    {
                        "class_name": cls_name,
                        "method_name": m_name,
                        "signature": matched.get("signature") or item_sig,
                        "jni_symbol": matched_sym,
                        "native_address": matched.get("native_address"),
                        "native_name": matched.get("native_name"),
                        "source": matched.get("source"),
                    }
                )
            else:
                unresolved_java_natives.append(
                    {
                        "class_name": cls_name,
                        "method_name": m_name,
                        "signature": item_sig,
                        "jni_candidates": item["jni_candidates"],
                    }
                )

        # 为前 5 个已解析桥接类补充 Java 调用链（best-effort）
        top_classes: list[str] = []
        for b in resolved_bridges:
            c = b.get("class_name")
            if isinstance(c, str) and c and c not in top_classes:
                top_classes.append(c)
            if len(top_classes) >= 5:
                break
        if top_classes:
            chain_tasks = [
                _plugin_request(
                    plugin,
                    "GET",
                    "/callers-chain",
                    params={"class_name": c, "depth": 4, "max_nodes": 20},
                    sha256=resolved.sha256,
                    instance_id=eff_instance_id,
                    timeout_seconds=min(eff_timeout or 10.0, 10.0),
                    auto_load_path=resolved.mount_path,
                )
                for c in top_classes
            ]
            chain_results = await asyncio.gather(*chain_tasks, return_exceptions=True)
            callers_by_class: dict[str, Any] = {}
            for c, res in zip(top_classes, chain_results):
                if isinstance(res, Mapping) and res.get("ok") is not False:
                    callers_by_class[c] = (
                        res.get("layers")
                        or res.get("callers")
                        or res.get("chains")
                        or res.get("paths")
                        or res
                    )
            for b in resolved_bridges:
                c = b.get("class_name")
                if isinstance(c, str) and c in callers_by_class:
                    b["java_callers"] = callers_by_class[c]

        libs = surface.get("loaded_libraries") or surface.get("load_libraries") or surface.get("libraries") or []
        out_payload: dict[str, Any] = {
            "ok": True,
            "program_id": resolved.program_id,
            "file_id": resolved.file_id,
            "loaded_libraries": libs,
            "load_libraries": libs,
            "resolved_bridges": resolved_bridges[:eff_limit],
            "unresolved_java_natives": unresolved_java_natives[:eff_limit],
            "summary": {
                "java_natives_total": len(java_natives),
                "resolved_count": len(resolved_bridges),
                "unresolved_count": len(unresolved_java_natives),
            },
        }
        if unresolved_java_natives:
            out_payload["next_hint"] = (
                "存在未在静态符号中解析的 Java native 方法（可能通过 JNI_OnLoad 动态 RegisterNatives 注册）；"
                "建议调用 emulate(action='unpack', program_id=...) 获取动态 registered_natives 后，"
                "再用 edit(action='apply_unpack', ...) 写回 Ghidra。"
            )
        return out_payload

    if act == "route":
        raw_route = _pick(None, "route")
        if not isinstance(raw_route, str) or not raw_route.strip():
            raise ToolInputError("route 动作必须在 args 中提供只读路由路径（例如 args={'route': '/package-tree'}）")
        cleaned_route = raw_route.strip()
        if not cleaned_route.startswith("/"):
            cleaned_route = f"/{cleaned_route}"
        if cleaned_route not in _ALLOWED_READONLY_ROUTES:
            raise ToolInputError(
                "route 不在只读白名单内；请先调用 jadx_analyze(action='help') 查看允许的只读路由"
            )
        raw_params = _pick(None, "params")
        safe_params: dict[str, Any] = {}
        if raw_params is not None:
            if not isinstance(raw_params, Mapping):
                raise ToolInputError("route 的 params 必须是对象（dict）")
            for k, v in raw_params.items():
                if not isinstance(k, str) or not k.strip():
                    continue
                if isinstance(v, (str, int, float, bool)):
                    safe_params[k.strip()] = v
        return await _plugin_request(
            plugin,
            "GET",
            cleaned_route,
            params=safe_params or None,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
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
            raise ToolInputError(
                "search 的 kind 必须是 code、classes、methods、fields、symbols 或 strings"
            )

        if eff_kind == "code":
            submit_params: dict[str, Any] = {
                "search_term": eff_query,
                "search_in": "code",
            }
            eff_pkg = _pick(package, "package")
            if isinstance(eff_pkg, str) and eff_pkg.strip():
                submit_params["package"] = eff_pkg.strip()
            eff_excl = _pick(exclude, "exclude")
            if isinstance(eff_excl, str) and eff_excl.strip():
                submit_params["exclude"] = eff_excl.strip()
            eff_mm = _pick(match_mode, "match_mode")
            if eff_mm is not None:
                mm_norm = str(eff_mm).strip().lower()
                if mm_norm not in _SEARCH_MATCH_MODES:
                    raise ToolInputError("match_mode 必须是 substring、exact、prefix 或 regex")
                submit_params["match_mode"] = mm_norm
            eff_offset = _parse_optional_non_neg_int(_pick(offset, "offset"), "offset")
            eff_count = _parse_optional_pos_int(_pick(count, "count", _pick(limit, "limit")), "count")

            submitted = await _plugin_request(
                plugin,
                "POST",
                "/submit-code-search",
                params=submit_params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )
            ticket = submitted.get("ticket") or submitted.get("job_id")
            if not ticket:
                return submitted
            status_val = str(submitted.get("status") or "").strip().lower()
            if status_val in {"failed", "error", "cancelled", "timed_out"}:
                return submitted

            poll_params: dict[str, Any] = {"ticket": str(ticket)}
            if eff_offset is not None:
                poll_params["offset"] = eff_offset
            if eff_count is not None:
                poll_params["count"] = eff_count

            pinned_instance = submitted.get("instance_id") or eff_instance_id
            wait_budget = min(eff_timeout if eff_timeout is not None else _CODE_SEARCH_MAX_WAIT_SECONDS, _CODE_SEARCH_MAX_WAIT_SECONDS)
            deadline = time.monotonic() + max(0.5, wait_budget)
            poll_interval = 0.15
            latest = dict(submitted)
            immediate_fetch = status_val in {"done", "completed", "finished"}
            while True:
                if not immediate_fetch:
                    if time.monotonic() >= deadline:
                        break
                    await asyncio.sleep(poll_interval)
                    poll_interval = min(0.5, poll_interval * 1.5)
                immediate_fetch = False
                polled = await _plugin_request(
                    plugin,
                    "GET",
                    "/code-search-status",
                    params=poll_params,
                    sha256=resolved.sha256,
                    instance_id=pinned_instance,
                    timeout_seconds=min(10.0, max(1.0, deadline - time.monotonic() + 1.0)),
                )
                latest = dict(polled)
                latest.setdefault("ticket", str(ticket))
                polled_state = str(polled.get("status") or "").strip().lower()
                if (
                    "classes" in polled
                    or polled.get("type") == "class-list"
                    or polled_state in _CODE_SEARCH_TERMINAL_STATES
                    or polled.get("done") is True
                    or polled.get("ok") is False
                ):
                    return latest
                if time.monotonic() >= deadline:
                    break
            latest.setdefault("ticket", str(ticket))
            latest.setdefault("status", "running")
            latest.setdefault(
                "hint",
                "代码检索仍在后台运行；可稍后调用 jadx_analyze(action='route', args={'route': '/code-search-status', 'params': {'ticket': ...}}) 继续查询。",
            )
            return latest

        if eff_kind == "strings":
            lit_params: dict[str, Any] = {"pattern": eff_query}
            eff_match_mode = _pick(match_mode, "match_mode")
            use_regex = bool(_pick(None, "regex", False)) or (
                isinstance(eff_match_mode, str) and eff_match_mode.strip().lower() == "regex"
            )
            if use_regex:
                lit_params["regex"] = "true"
            eff_min_len = _parse_optional_pos_int(_pick(min_length, "min_length"), "min_length")
            if eff_min_len is not None:
                lit_params["min_length"] = eff_min_len
            eff_limit = _parse_optional_pos_int(_pick(limit, "limit", _pick(count, "count")), "limit")
            if eff_limit is not None:
                lit_params["limit"] = eff_limit
            eff_cls = _pick(class_name, "class_name", _pick(None, "class"))
            if isinstance(eff_cls, str) and eff_cls.strip():
                lit_params["class"] = eff_cls.strip()

            res_params: dict[str, Any] = {"mode": "search", "query": eff_query}
            if eff_limit is not None:
                res_params["limit"] = eff_limit

            lit_task = _plugin_request(
                plugin,
                "GET",
                "/search-string-literals",
                params=lit_params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )
            res_task = _plugin_request(
                plugin,
                "GET",
                "/strings",
                params=res_params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )
            lit_res, xml_res = await asyncio.gather(lit_task, res_task, return_exceptions=True)

            if isinstance(lit_res, Exception) and isinstance(xml_res, Exception):
                raise lit_res

            def _side_failed(value: Any) -> bool:
                return isinstance(value, Exception) or (
                    isinstance(value, Mapping) and value.get("ok") is False
                )

            def _describe_side_error(value: Any) -> tuple[dict[str, Any], str]:
                if isinstance(value, Exception):
                    err_type = type(value).__name__
                    return {"error": err_type, "type": err_type}, err_type
                if isinstance(value, Mapping):
                    status_str = str(value.get("status") or "").strip() or None
                    err_val = value.get("error") or value.get("reason") or status_str or "request_failed"
                    info: dict[str, Any] = {"error": str(err_val)}
                    if status_str:
                        info["status"] = status_str
                    if value.get("http_status") is not None:
                        info["http_status"] = value.get("http_status")
                    if value.get("retry_after_seconds") is not None:
                        info["retry_after_seconds"] = value.get("retry_after_seconds")
                    return info, str(err_val)
                return {"error": "unexpected_response"}, "unexpected_response"

            lit_failed = _side_failed(lit_res)
            xml_failed = _side_failed(xml_res)

            errors: dict[str, Any] = {}
            warnings: list[str] = []
            if lit_failed:
                lit_err_info, lit_err_label = _describe_side_error(lit_res)
                errors["string_literals"] = lit_err_info
                warnings.append(f"string_literals search failed ({lit_err_label}); returning partial results")
            if xml_failed:
                xml_err_info, xml_err_label = _describe_side_error(xml_res)
                errors["resource_strings"] = xml_err_info
                warnings.append(f"resource_strings search failed ({xml_err_label}); returning partial results")

            if lit_failed and xml_failed:
                combined = dict(lit_res) if isinstance(lit_res, Mapping) else dict(xml_res)  # type: ignore[arg-type]
                combined["ok"] = False
                combined.setdefault("matches", [])
                combined["resource_strings"] = []
                combined["errors"] = errors
                combined["warnings"] = warnings
                return combined

            if not lit_failed and isinstance(lit_res, Mapping):
                combined = dict(lit_res)
                combined.setdefault("ok", True)
            else:
                combined = {"ok": True, "matches": []}
                if isinstance(xml_res, Mapping) and xml_res.get("instance_id") is not None:
                    combined["instance_id"] = xml_res.get("instance_id")

            if not xml_failed and isinstance(xml_res, Mapping):
                combined["resource_strings"] = (
                    xml_res.get("strings")
                    or xml_res.get("matches")
                    or xml_res.get("results")
                    or xml_res
                )
            else:
                combined["resource_strings"] = []

            if errors:
                combined["partial"] = True
                combined["errors"] = errors
                combined["warnings"] = warnings
            return combined

        search_in_map = {
            "classes": "class",
            "methods": "method",
            "fields": "field",
            "symbols": "class,method,field",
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
        return await _plugin_request(
            plugin,
            "GET",
            "/search-classes-by-keyword",
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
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
        eff_mode_raw = _pick(mode, "mode")
        eff_decompile_mode: str | None = None
        if eff_mode_raw is not None and str(eff_mode_raw).strip():
            norm_mode = str(eff_mode_raw).strip().upper()
            if norm_mode not in _SOURCE_DECOMPILE_MODES:
                raise ToolInputError("source 的 mode 必须是 SIMPLE 或 FALLBACK")
            eff_decompile_mode = norm_mode

        has_method = isinstance(eff_method, str) and bool(eff_method.strip())
        if eff_decompile_mode is not None and not eff_smali:
            params = {"class_name": eff_cls, "mode": eff_decompile_mode}
            if has_method:
                params["method_name"] = eff_method.strip()
            if isinstance(eff_sig, str) and eff_sig.strip():
                params["method_signature"] = eff_sig.strip()
            if eff_chunk is not None:
                params["chunk"] = eff_chunk
            primary = await _plugin_request(
                plugin,
                "GET",
                "/decompile-with-mode",
                params=params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )
        elif has_method:
            params = {
                "class_name": eff_cls,
                "method_name": eff_method.strip(),
            }
            if isinstance(eff_sig, str) and eff_sig.strip():
                params["method_signature"] = eff_sig.strip()
            endpoint = "/smali-of-method" if eff_smali else "/method-source"
            primary = await _plugin_request(
                plugin,
                "GET",
                endpoint,
                params=params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )
        else:
            params = {"class_name": eff_cls}
            if eff_chunk is not None:
                params["chunk"] = eff_chunk
            endpoint = "/smali-of-class" if eff_smali else "/class-source"
            primary = await _plugin_request(
                plugin,
                "GET",
                endpoint,
                params=params,
                sha256=resolved.sha256,
                instance_id=eff_instance_id,
                timeout_seconds=eff_timeout,
                auto_load_path=resolved.mount_path,
            )

        # JADX 反编译失败时自动降级返回 Smali，避免混淆类直接报错中断分析
        if not eff_smali and _is_decompile_failure(primary):
            smali_endpoint = "/smali-of-method" if has_method else "/smali-of-class"
            smali_params: dict[str, Any] = {"class_name": eff_cls}
            if has_method:
                smali_params["method_name"] = eff_method.strip()
                if isinstance(eff_sig, str) and eff_sig.strip():
                    smali_params["method_signature"] = eff_sig.strip()
            elif eff_chunk is not None:
                smali_params["chunk"] = eff_chunk
            try:
                smali_res = await _plugin_request(
                    plugin,
                    "GET",
                    smali_endpoint,
                    params=smali_params,
                    sha256=resolved.sha256,
                    instance_id=eff_instance_id,
                    timeout_seconds=eff_timeout,
                    auto_load_path=resolved.mount_path,
                )
                if isinstance(smali_res, Mapping) and smali_res.get("ok") is not False:
                    return {
                        **dict(smali_res),
                        "fallback_to_smali": True,
                        "decompile_error": primary.get("error") or primary.get("decompile_quality") or "decompile_failed",
                    }
            except Exception:
                pass

        return primary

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

        return await _plugin_request(
            plugin,
            "GET",
            endpoint,
            params=params,
            sha256=resolved.sha256,
            instance_id=eff_instance_id,
            timeout_seconds=eff_timeout,
            auto_load_path=resolved.mount_path,
        )

    raise ToolInputError("不支持的 jadx_analyze action")


def build_jadx_sandbox_api(
    plugin: JadxPlugin,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的同步 `jadx.*` 方法字典（统一后台事件循环，严格锁外执行）。"""

    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_coro_sync(
            _dispatch_jadx_action(
                plugin=plugin,
                file_store=file_store,
                workspace=workspace,
                action=action,
                **kwargs,
            )
        )

    def ensure(
        program_id: str | None = None,
        file_id: str | None = None,
        path: str | None = None,
        sha256: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        async def _do_ensure() -> dict[str, Any]:
            resolved = await asyncio.to_thread(
                _resolve_file_target,
                plugin=plugin,
                file_store=file_store,
                workspace=workspace,
                program_id=program_id,
                file_id=file_id,
                path=path,
                sha256=sha256,
            )
            if not resolved.mount_path:
                raise ToolInputError("jadx.ensure 必须提供 program_id、file_id 或 path")
            ensure_fn = getattr(plugin, "ensure_loaded", None)
            if callable(ensure_fn):
                res = await ensure_fn(
                    resolved.mount_path,
                    sha256=resolved.sha256,
                    timeout_seconds=kwargs.get("timeout_seconds"),
                )
            else:
                res = await plugin.load_file(
                    resolved.mount_path,
                    sha256=resolved.sha256,
                    mode=str(kwargs.get("mode", "replace")),
                    timeout_seconds=kwargs.get("timeout_seconds"),
                )
            if resolved.file_id:
                res.setdefault("file_id", resolved.file_id)
            if resolved.program_id:
                res.setdefault("program_id", resolved.program_id)
            return res

        return _run_coro_sync(_do_ensure())

    def status(**kwargs: Any) -> dict[str, Any]:
        return _call("status", **kwargs)

    def info(kind: str = "apk", **kwargs: Any) -> dict[str, Any]:
        return _call("info", kind=kind, **kwargs)

    def native_surface(**kwargs: Any) -> dict[str, Any]:
        return _call("native_surface", **kwargs)

    def jni_bridge(program_id: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return _call("jni_bridge", program_id=program_id, **kwargs)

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

    def call_graph(
        class_name: str,
        kind: str = "callers_chain",
        method_name: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return _call(
            "call_graph",
            class_name=class_name,
            kind=kind,
            method_name=method_name,
            **kwargs,
        )

    def batch_source(classes: list[str] | str, **kwargs: Any) -> dict[str, Any]:
        extra_args = dict(kwargs.pop("args", None) or {})
        extra_args["class_names"] = classes
        return _call("batch", kind="classes", args=extra_args, **kwargs)

    def batch_methods(methods: list[str] | str, **kwargs: Any) -> dict[str, Any]:
        extra_args = dict(kwargs.pop("args", None) or {})
        extra_args["methods"] = methods
        return _call("batch", kind="methods", args=extra_args, **kwargs)

    def resources(kind: str = "strings", **kwargs: Any) -> dict[str, Any]:
        return _call("resources", kind=kind, **kwargs)

    def manifest(**kwargs: Any) -> dict[str, Any]:
        return _call("manifest", **kwargs)

    def attack_surface(**kwargs: Any) -> dict[str, Any]:
        return _call("attack_surface", **kwargs)

    def route(route_path: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        extra_args = dict(kwargs.pop("args", None) or {})
        extra_args["route"] = route_path
        if params is not None:
            extra_args["params"] = params
        return _call("route", args=extra_args, **kwargs)

    def help_info() -> dict[str, Any]:
        return _call("help")

    return {
        "ensure": ensure,
        "status": status,
        "info": info,
        "native_surface": native_surface,
        "jni_bridge": jni_bridge,
        "search": search,
        "source": source,
        "xrefs": xrefs,
        "call_graph": call_graph,
        "batch_source": batch_source,
        "batch_methods": batch_methods,
        "resources": resources,
        "manifest": manifest,
        "attack_surface": attack_surface,
        "route": route,
        "help": help_info,
    }


def register_jadx_plugin_tools(
    registry: ToolRegistry,
    *,
    plugin: JadxPlugin,
    file_store: Any | None = None,
    workspace: Any | None = None,
) -> None:
    """将可选 `jadx_analyze` 工具注册到 group='jadx'（仅显式启用时挂载）。"""

    async def jadx_analyze(
        action: str,
        program_id: str | None = None,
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
            workspace=workspace,
            action=action,
            program_id=program_id,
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
                "输入输出与副作用：可选 Delamain (JADX) 多实例 Java/APK 静态分析侧车工具（sha256 粘性路由，支持直接传入已打开 .so 的 program_id 自动回溯父 APK 与惰性加载，严格锁外执行）；"
                "按 action 分发：load、status、info（file|apk|package_tree|class|methods|fields|symbol|diag|warmup）、"
                "native_surface、jni_bridge（融合 Java native_surface 与 Ghidra jni_natives/Unidbg 注释）、"
                "search（code 异步轮询|classes|methods|fields|symbols|strings 合并源码与 strings.xml）、"
                "source（支持 SIMPLE/FALLBACK 模式与失败自动降级 Smali）、xrefs、"
                "call_graph（callers_chain|callees_chain|method_callees|export）、"
                "batch（classes|methods|xrefs）、resources（manifest|strings|resolve_id|list|xml|config_strings）、"
                "manifest、attack_surface、route（只读白名单 GET 逃生舱）、help。\n"
                "何时使用：分析 Android APK/DEX Java 层、定位 JNI native 方法入口、跨 Java/Native 协同逆向时直接调用，"
                "切勿调用本地 jadx CLI；亦可在 ghidra_exec 中直接调用 jadx.* 沙箱接口。"
            ),
            handler=jadx_analyze,
            annotations=_JADX_ANNOTATIONS,
        )
    )


__all__ = [
    "_ALLOWED_READONLY_ROUTES",
    "_dispatch_jadx_action",
    "_get_jadx_loop",
    "build_jadx_sandbox_api",
    "register_jadx_plugin_tools",
]
