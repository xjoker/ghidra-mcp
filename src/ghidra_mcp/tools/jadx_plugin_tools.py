"""可选 Delamain (JADX) 多实例 sidecar 工具注册（group="jadx"，仅显式启用后挂载）。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass
import inspect
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from mcp.types import ToolAnnotations

from ..dex_strings import search_apk_dex_strings, search_apk_dex_symbols
from ..files import FileStoreError
from ..jadx_plugin import JadxInstanceError, JadxPlugin
from ..registry import ToolDefinition, ToolRegistry
from ._plugin_common import build_sandbox_api, plugin_stats_snapshot
from .navigation import ToolInputError

_JADX_ANNOTATIONS = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False)
_SEARCH_KINDS = frozenset({"code", "classes", "methods", "fields", "symbols", "strings"})
_SEARCH_SCOPES = frozenset({"source", "resources", "both"})
_SEARCH_MATCH_MODES = frozenset({"substring", "exact", "prefix", "regex"})
_LOAD_MODES = frozenset({"replace", "append"})
_SOURCE_DECOMPILE_MODES = frozenset({"SIMPLE", "FALLBACK"})
_SEARCH_IN_MAP = {"classes": "class", "methods": "method", "fields": "field", "symbols": "class,method,field"}
_INFO_KIND_ENDPOINTS = {"file": "/file-info", "apk": "/apk-info", "package_tree": "/package-tree", "class": "/class-info", "methods": "/methods-of-class", "fields": "/fields-of-class", "symbol": "/method-symbol-view", "diag": "/decompile-diag", "warmup": "/warmup-status"}
_CALL_GRAPH_KIND_ENDPOINTS = {"callers_chain": "/callers-chain", "callees_chain": "/callees-chain", "method_callees": "/method-callees", "export": "/export-callgraph"}
_BATCH_KIND_SPECS = {"classes": ("/batch-class-source", "class_names", ("class_names", "classes")), "methods": ("/batch-method-by-name", "methods", ("methods", "targets")), "xrefs": ("/batch-xrefs", "targets", ("targets", "classes", "methods"))}
_RESOURCES_KIND_ENDPOINTS = {"manifest": "/manifest", "strings": "/strings", "resolve_id": "/resolve-resource-id", "list": "/list-resources-by-type", "xml": "/get-decoded-resource", "config_strings": "/config-strings"}
_ALLOWED_READONLY_ROUTES = frozenset({
    "/health", "/index-stats", "/file-info", "/apk-info", "/package-tree", "/main-activity", "/main-application-classes-names",
    "/class-info", "/methods-of-class", "/fields-of-class", "/method-symbol-view", "/method-signature", "/code-metadata",
    "/native-surface", "/search-native-methods", "/attack-surface", "/manifest", "/strings", "/config-strings",
    "/resolve-resource-id", "/list-resources-by-type", "/list-all-resource-file-names", "/get-resource-file", "/get-decoded-resource",
    "/decompile-diag", "/decompile-with-mode", "/warmup-status", "/callers-chain", "/callees-chain", "/method-callees",
    "/export-callgraph", "/batch-class-source", "/batch-method-by-name", "/batch-xrefs", "/code-search-status", "/xref-status",
    "/smali-of-class", "/smali-of-method", "/class-source", "/method-source", "/xrefs-to-class", "/xrefs-to-method",
    "/xrefs-to-field", "/search-classes-by-keyword", "/search-string-literals",
})
_JADX_CONTAINER_EXTS = frozenset({".apk", ".xapk", ".apks", ".dex", ".jar", ".aar", ".zip"})
_JADX_CONTAINER_FORMATS = frozenset({"apk", "dex", "jar", "zip"})
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REGISTER_NATIVES_COMMENT_RE = re.compile(r"JNI\s+RegisterNatives:\s*([^\s(]+?)(?:->|\.)([^\s(]+)(\([^)]*\)[^\s,;]*)")
_CODE_SEARCH_MAX_WAIT_SECONDS = 20.0
_CODE_SEARCH_TERMINAL_STATES = frozenset({"done", "completed", "finished", "failed", "error", "cancelled", "timed_out"})
_NON_FALLBACK_STATUSES = frozenset({"ambiguous_overload", "timeout", "timed_out", "unauthorized", "conflict", "unavailable"})
_NON_FALLBACK_HTTP_CODES = frozenset({300, 401, 409, 503, 504})

_JADX_HELP_ACTIONS: dict[str, tuple[tuple[str, ...], tuple[str, ...], str]] = {
    "load": (("program_id OR file_id OR path",), ("mode(replace|append)", "sha256", "timeout_seconds"), "将 APK/DEX/JAR（支持传入已打开 .so 的 program_id 自动回溯父 APK，并通过 by-sha 内容寻址共享索引）加载到 sha256 粘性 Delamain 实例。"),
    "status": ((), ("timeout_seconds",), "并发探测所有 Delamain 实例的 /health 与 /index-stats，返回已加载 APK 与预热状态。"),
    "info": ((), ("kind(file|apk|package_tree|class|methods|fields|symbol|diag|warmup)", "program_id", "file_id", "sha256", "class_name", "method_name", "method_signature", "package", "offset", "count", "limit"), "查询文件/APK 元信息、包树聚类、类/方法/字段结构、方法符号视图、反编译诊断或预热进度。"),
    "native_surface": ((), ("program_id", "file_id", "sha256", "package", "timeout_seconds"), "返回 APK 中全部 native 方法清单（含 JNI 符号候选名）及 System.loadLibrary 目标列表。"),
    "jni_bridge": (("program_id OR file_id",), ("sha256", "package", "limit", "timeout_seconds"), "融合 Delamain /native-surface（含关键调用链）与 Ghidra jni_natives（含 Unidbg apply_unpack 注释），输出已桥接列表与未解析 native 提示；支持 package 前缀过滤。"),
    "search": (("query",), ("kind(code|classes|methods|fields|symbols|strings)", "scope(source|resources|both)", "program_id", "file_id", "sha256", "package", "exclude", "match_mode(substring|exact|prefix|regex)", "class_name", "offset", "count", "limit", "min_length"), "按 kind 检索代码（异步提交+服务端有界轮询）、类名、方法名、字段名、全符号或字符串（合并源码常量与 strings.xml，支持 scope 跳过资源扫描及 DEX 快路径兜底）。"),
    "source": (("class_name",), ("method_name", "method_signature", "smali", "mode(SIMPLE|FALLBACK)", "chunk", "program_id", "file_id", "sha256"), "获取指定类或方法的反编译 Java 源码（支持 SIMPLE/FALLBACK 模式，反编译失败时自动降级返回 Smali）。"),
    "xrefs": (("class_name",), ("method_name", "field_name", "include_snippet", "context_lines", "offset", "count", "program_id", "file_id", "sha256"), "查询类、方法或字段的交叉引用。"),
    "call_graph": (("class_name",), ("kind(callers_chain|callees_chain|method_callees|export)", "method_name", "method_signature", "limit", "count", "offset", "program_id", "file_id", "sha256", "args(depth/max_depth/max_nodes)"), "查询多跳调用者链、被调用者链、方法直接被调或导出调用图。"),
    "batch": (("kind(classes|methods|xrefs)", "args(classes|methods|targets)"), ("include_snippet", "context_lines", "offset", "count", "limit", "program_id", "file_id", "sha256"), "批量获取多类源码、多方法源码或多目标交叉引用（Java 侧 10 候选法则）。"),
    "resources": ((), ("kind(manifest|strings|resolve_id|list|xml|config_strings)", "query", "chunk", "offset", "count", "limit", "program_id", "file_id", "sha256", "args(id|type|name|resource|locale|mode)"), "查询 Manifest、strings.xml、资源 ID 双向解析、按类型列资源、解码 XML 或配置字符串。"),
    "manifest": ((), ("chunk", "program_id", "file_id", "sha256"), "获取 AndroidManifest.xml（支持分块 chunk）。"),
    "attack_surface": ((), ("program_id", "file_id", "sha256"), "提取导出组件、危险权限与 DeepLink 攻击面摘要。"),
    "route": (("args.route",), ("args.params", "program_id", "file_id", "sha256", "timeout_seconds"), "只读白名单 GET 逃生舱，透传其余只读 Delamain 路由。"),
    "help": ((), (), "返回 analyze(engine='jadx', ...) 参数说明、允许的只读路由白名单与 Delamain 实例池统计。"),
}
_JADX_ACTIONS = frozenset(_JADX_HELP_ACTIONS)
_DISPATCH_PARAM_NAMES = frozenset({
    "action", "program_id", "file_id", "path", "sha256", "query", "kind", "scope", "class_name", "method_name",
    "method_signature", "field_name", "package", "exclude", "match_mode", "smali", "include_snippet",
    "context_lines", "chunk", "offset", "count", "limit", "min_length", "mode", "instance_id", "timeout_seconds", "args",
})
_MERGE_PARAM_NAMES = _DISPATCH_PARAM_NAMES - {"action", "args", "smali", "include_snippet"}
_SANDBOX_TOP_KEYS = _DISPATCH_PARAM_NAMES - {"action", "args"}

_JADX_LOOP_LOCK = threading.Lock()
_JADX_LOOP: asyncio.AbstractEventLoop | None = None
_JADX_LOOP_THREAD: threading.Thread | None = None


def _get_jadx_loop() -> asyncio.AbstractEventLoop:
    global _JADX_LOOP, _JADX_LOOP_THREAD
    with _JADX_LOOP_LOCK:
        if _JADX_LOOP is not None and _JADX_LOOP.is_running() and not _JADX_LOOP.is_closed():
            return _JADX_LOOP
        ready, holder = threading.Event(), []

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
        _JADX_LOOP, _JADX_LOOP_THREAD = holder[0], thread
        return _JADX_LOOP


@dataclass(frozen=True, slots=True)
class _ResolvedJadxTarget:
    mount_path: str | None = None
    sha256: str | None = None
    file_id: str | None = None
    name: str | None = None
    program_id: str | None = None
    local_path: Path | None = None
    source_error: str | None = None


def _is_jadx_container(obj: Any) -> bool:
    base = str(getattr(obj, "name", "") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    dot = base.rfind(".")
    suffix = base[dot:] if dot > 0 else ""
    return (
        suffix in _JADX_CONTAINER_EXTS
        or str(getattr(getattr(obj, "format", None), "kind", "") or "").lower() in _JADX_CONTAINER_FORMATS
    )


def _format_available_jadx_containers_hint(plugin: JadxPlugin | None, file_store: Any | None) -> str:
    cands: list[str] = []
    seen_fids: set[str] = set()
    list_fn = getattr(file_store, "list", None) or getattr(file_store, "list_files", None) if file_store is not None else None
    if callable(list_fn):
        with suppress(Exception):
            for item in list_fn():
                if not _is_jadx_container(item):
                    continue
                fid = str(getattr(item, "file_id", "") or "").strip()
                name = str(getattr(item, "name", "") or "").strip()
                if fid and fid not in seen_fids:
                    seen_fids.add(fid)
                    cands.append(f"{fid} ({name})" if name else fid)
                    if len(cands) >= 6:
                        break
    if plugin is not None:
        files_mount = (getattr(getattr(plugin, "config", None), "files_mount", "/files") or "/files").rstrip("/") or "/files"
        for slot in getattr(plugin, "instances", ()) or ():
            lp = str(getattr(slot, "loaded_path", "") or "").strip()
            lsha = str(getattr(slot, "loaded_sha256", "") or "").strip()
            if not lp and not lsha:
                continue
            if lp.startswith(f"{files_mount}/"):
                parts = lp[len(files_mount) + 1 :].split("/")
                if len(parts) >= 3 and parts[0] != "by-sha" and parts[1] == "data":
                    fid, fname = parts[0], parts[2]
                    if fid and fid not in seen_fids:
                        seen_fids.add(fid)
                        cands.append(f"{fid} ({fname}, loaded)")
                    continue
            label = lp.replace("\\", "/").rsplit("/", 1)[-1] if lp else ""
            if lsha and len(cands) < 6:
                tag = f"sha256={lsha[:16]}... ({label}, loaded)" if label else f"sha256={lsha[:16]}... (loaded)"
                if tag not in cands:
                    cands.append(tag)
    if not cands:
        return ""
    return f"；当前已存储/已加载的可直接使用的 APK/DEX 容器：{', '.join(cands)}（请直接传入 file_id='<上述file_id>'）"


def _walk_to_jadx_container(file_store: Any, stored: Any, *, plugin: JadxPlugin | None = None) -> Any:
    if _is_jadx_container(stored):
        return stored
    current, seen = stored, {str(getattr(stored, "file_id", ""))}
    for _ in range(8):
        parent_str = str(getattr(current, "parent_file_id", None) or "").strip()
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
    available = _format_available_jadx_containers_hint(plugin, file_store)
    raise ToolInputError(
        "目标文件不是 JADX 支持的容器格式（仅支持 .apk、.xapk、.apks、.dex、.jar、.aar、.zip），"
        "且未关联父级 APK 容器；若目标是独立上传的原生库（如 .so），请直接传入父 APK 的 file_id，"
        f"或通过 workspace(action='open', file_id=..., member=...) 打开 APK 成员，或改用 Ghidra 的 search(kind='jni_natives'){available}。"
    )


def _try_content_addressed_mount_path(file_store: Any, stored: Any, eff_sha: str | None, mount: str) -> str:
    fallback, store_root = f"{mount}/{stored.file_id}/data/{stored.name}", getattr(file_store, "root", None)
    if not eff_sha or _SHA256_RE.fullmatch(eff_sha) is None or store_root is None:
        return fallback
    try:
        raw_ext = Path(str(stored.name)).suffix.lower()
        ext = raw_ext if _SAFE_EXT_RE.fullmatch(raw_ext) else ".apk"
        by_sha_dir = Path(store_root) / "by-sha"
        by_sha_dir.mkdir(parents=True, exist_ok=True)
        alias_path, rel_target = by_sha_dir / f"{eff_sha}{ext}", f"../{stored.file_id}/data/{stored.name}"
        expected = (by_sha_dir / rel_target).resolve()

        def _atomic_symlink() -> bool:
            tmp = by_sha_dir / f".{eff_sha}{ext}.{os.getpid()}.{threading.get_ident()}.tmp"
            try:
                tmp.unlink(missing_ok=True)
                os.symlink(rel_target, tmp)
                os.replace(tmp, alias_path)
                return True
            except OSError:
                with suppress(OSError):
                    tmp.unlink(missing_ok=True)
                return False

        if alias_path.is_symlink():
            try:
                cur = os.readlink(alias_path)
                need_replace = ((by_sha_dir / cur).resolve() != expected) if cur != rel_target else not alias_path.exists()
            except OSError:
                need_replace = True
            if need_replace and not _atomic_symlink():
                return fallback
        elif not alias_path.exists() and not _atomic_symlink():
            return fallback
        return f"{mount}/by-sha/{eff_sha}{ext}" if alias_path.exists() else fallback
    except OSError:
        return fallback


def _map_mount_to_local_path(mount_path: str | None, *, files_mount: str, file_store: Any | None) -> Path | None:
    if not mount_path:
        return None
    cleaned = mount_path.strip()
    if not cleaned:
        return None
    prefix = (files_mount or "/files").rstrip("/") or "/files"
    store_root = getattr(file_store, "root", None) if file_store is not None else None
    if store_root is not None and cleaned.startswith(f"{prefix}/"):
        rel = cleaned[len(prefix) + 1 :]
        cand = Path(store_root) / rel
        if cand.is_file():
            return cand
    direct = Path(cleaned)
    return direct if direct.is_file() else None


def _resolve_local_apk_path(plugin: JadxPlugin, file_store: Any | None, resolved: _ResolvedJadxTarget) -> Path | None:
    if resolved.local_path is not None and resolved.local_path.is_file():
        return resolved.local_path
    files_mount = getattr(getattr(plugin, "config", None), "files_mount", "/files") or "/files"
    if (mapped := _map_mount_to_local_path(resolved.mount_path, files_mount=files_mount, file_store=file_store)) is not None:
        return mapped
    instances = getattr(plugin, "instances", ())
    if not instances:
        return None
    cands = [s for s in instances if getattr(s, "loaded_path", None)]
    if resolved.sha256:
        matched = [s for s in cands if getattr(s, "loaded_sha256", None) == resolved.sha256]
        if matched:
            cands = matched
    elif len({getattr(s, "loaded_sha256", None) or getattr(s, "loaded_path", None) for s in cands}) != 1:
        return None
    for slot in cands:
        if (mapped := _map_mount_to_local_path(getattr(slot, "loaded_path", None), files_mount=files_mount, file_store=file_store)) is not None:
            return mapped
    return None


def _resolve_file_target(
    *, plugin: JadxPlugin, file_store: Any | None, workspace: Any | None = None,
    program_id: str | None = None, file_id: str | None = None, path: str | None = None, sha256: str | None = None,
) -> _ResolvedJadxTarget:
    """解析 `program_id` / `file_id` / `path` 到 Delamain 挂载路径（支持父 APK 自动回溯与 `by-sha` 内容寻址）。"""
    norm_sha = s.lower() if (s := _str_opt(sha256)) else None
    resolved_pid: str | None = None
    source_error: str | None = None
    if program_id is not None and (raw_pid := str(program_id).strip()):
        if callable(resolver := getattr(workspace, "resolve_program_id", None) if workspace is not None else None):
            try:
                raw_pid = str(resolver(raw_pid))
            except Exception as exc:
                source_error = f"resolve_program_id({raw_pid!r}) failed: {type(exc).__name__}: {exc}"
        resolved_pid = raw_pid

    eff_fid = str(file_id).strip() if file_id is not None and str(file_id).strip() else None
    cleaned_path = str(path).strip() if path is not None and str(path).strip() else None
    if eff_fid is None and resolved_pid is not None and callable(source_of := getattr(workspace, "source_of", None)):
        try:
            source = source_of(resolved_pid)
        except Exception as exc:
            available = _format_available_jadx_containers_hint(plugin, file_store)
            err_msg = f"workspace.source_of({resolved_pid!r}) failed: {type(exc).__name__}: {exc}{available}"
            if not cleaned_path and not norm_sha:
                raise ToolInputError(f"无法将 program_id 映射到源 APK（workspace.source_of 解析失败，请确认程序来源于 APK 或改传 file_id{available}）") from exc
            source_error = err_msg
        else:
            if isinstance(source, Mapping) and source.get("file_id"):
                eff_fid = str(source["file_id"]).strip()
            elif not cleaned_path and not norm_sha and source_error is None:
                avail_hint = _format_available_jadx_containers_hint(plugin, file_store)
                source_error = f"program_id '{resolved_pid}' 未关联到源 APK/文件（workspace.source_of 未返回 file_id{avail_hint}）"

    if eff_fid:
        if file_store is None:
            raise ToolInputError("当前服务端未配置文件存储，无法按 file_id 解析 JADX 目标")
        try:
            stored = file_store.get(eff_fid)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        stored = _walk_to_jadx_container(file_store, stored, plugin=plugin)
        mount = (plugin.config.files_mount or "/files").rstrip("/") or "/files"
        stored_sha = raw_sha.lower() if (raw_sha := _str_opt(getattr(stored, "sha256", None))) else None
        if stored_sha is not None and norm_sha is not None and norm_sha != stored_sha:
            raise ToolInputError("传入的 sha256 与已存储文件的 sha256 不一致")
        eff_sha = stored_sha if stored_sha is not None else norm_sha
        local_path: Path | None = None
        if callable(blob_path_fn := getattr(file_store, "blob_path", None)):
            with suppress(Exception):
                cand = Path(blob_path_fn(stored.file_id))
                if cand.is_file():
                    local_path = cand
        if local_path is None and (store_root := getattr(file_store, "root", None)) is not None:
            cand = Path(store_root) / str(stored.file_id) / "data" / str(stored.name)
            if cand.is_file():
                local_path = cand
        return _ResolvedJadxTarget(
            _try_content_addressed_mount_path(file_store, stored, eff_sha, mount),
            eff_sha, stored.file_id, stored.name, resolved_pid, local_path=local_path,
        )

    if cleaned_path:
        if ".." in cleaned_path or "\\" in cleaned_path:
            raise ToolInputError("path 不能包含 '..' 或反斜杠")
        path_ext = Path(cleaned_path).suffix.lower()
        if path_ext and path_ext not in _JADX_CONTAINER_EXTS:
            raise ToolInputError(
                "path 指向的文件不是 JADX 支持的容器格式（仅支持 .apk、.xapk、.apks、.dex、.jar、.aar、.zip）；"
                "独立原生库（如 .so）请改传父 APK 的 file_id 或改用 Ghidra 分析。"
            )
        mount = (plugin.config.files_mount or "/files").rstrip("/") or "/files"
        local_path = _map_mount_to_local_path(cleaned_path, files_mount=mount, file_store=file_store)
        return _ResolvedJadxTarget(mount_path=cleaned_path, sha256=norm_sha, program_id=resolved_pid, local_path=local_path)
    return _ResolvedJadxTarget(mount_path=None, sha256=norm_sha, program_id=resolved_pid, source_error=source_error)


async def _plugin_request(
    plugin: JadxPlugin, method: str, endpoint: str, *,
    params: Mapping[str, Any] | None = None, json_body: Mapping[str, Any] | None = None,
    sha256: str | None = None, instance_id: str | None = None,
    timeout_seconds: float | None = None, auto_load_path: str | None = None,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"params": params, "json_body": json_body, "sha256": sha256, "instance_id": instance_id, "timeout_seconds": timeout_seconds}
    if auto_load_path is not None:
        with suppress(TypeError, ValueError):
            if "auto_load_path" in inspect.signature(plugin.request).parameters:
                kwargs["auto_load_path"] = auto_load_path
    return await plugin.request(method, endpoint, **kwargs)


def _first(m: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if (val := m.get(k)) is not None:
            return val
    return default


def _str_opt(raw: Any) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _opt_int(raw: Any, label: str, *, positive: bool = False) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or (raw <= 0 if positive else raw < 0):
        if positive:
            raise ToolInputError(f"{label} 必须是正整数")
        raise ToolInputError(f"{label} 必须是非负整数")
    return raw


def _fill_params(params: dict[str, Any], m: Mapping[str, Any], specs: Sequence[tuple[Any, ...]]) -> None:
    for spec in specs:
        dest, kind = spec[0], spec[1]
        raw = _first(m, *(spec[2] if len(spec) > 2 else (dest,)))
        if kind == "str" and (val := _str_opt(raw)):
            params[dest] = val
        elif kind == "lower" and (val := _str_opt(raw)):
            params[dest] = val.lower()
        elif kind == "nonneg" and (val := _opt_int(raw, dest)) is not None:
            params[dest] = val
        elif kind == "pos" and (val := _opt_int(raw, dest, positive=True)) is not None:
            params[dest] = val
        elif kind == "bool_str" and raw:
            params[dest] = "true"


def _join_list_param(raw: Any) -> str | None:
    if isinstance(raw, str):
        return raw.strip() or None
    if isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        return ",".join(s for item in raw if (s := str(item).strip())) or None
    return None


def _is_decompile_failure(payload: Any) -> bool:
    if not isinstance(payload, Mapping) or str(payload.get("status") or "").strip().lower() in _NON_FALLBACK_STATUSES:
        return False
    http_status = payload.get("http_status") or payload.get("status_code")
    if (isinstance(http_status, int) and http_status in _NON_FALLBACK_HTTP_CODES) or payload.get("available_descriptors") is not None:
        return False
    if any(tok in str(payload.get("error") or "").strip().lower() for tok in ("timeout", "timed out", "ambiguous")):
        return False
    if payload.get("ok") is False or str(payload.get("decompile_quality") or "").strip().lower() == "failed":
        return True
    code = payload.get("code") or payload.get("source") or payload.get("java_code")
    return bool(payload.get("error") and not (isinstance(code, str) and code.strip()))


def _extract_ghidra_jni_index(workspace: Any, program_id: str) -> dict[str, Any]:
    by_symbol: dict[str, dict[str, Any]] = {}
    by_class_method: dict[tuple[str, str], dict[str, Any]] = {}
    by_class_method_sig: dict[tuple[str, str, str], dict[str, Any]] = {}
    by_method_sig: dict[tuple[str, str], list[dict[str, Any]]] = {}
    errors: list[str] = []
    program = workspace.get(program_id).getCurrentProgram()

    try:
        from .android import _natives_report, _run_scan_jni

        report = _natives_report(program, _run_scan_jni(program, workspace=workspace, program_id=program_id), 1000, None)
        for item in report.get("static_exports") or report.get("static") or []:
            if isinstance(item, Mapping) and (sym_name := str(item.get("symbol") or item.get("name") or "").strip()):
                rec = {"native_address": str(item.get("address") or "").strip(), "native_name": str(item.get("function") or sym_name).strip(), "source": "ghidra_static_export"}
                by_symbol.setdefault(sym_name, rec)
                cls_name, m_name = str(item.get("java_class") or item.get("class") or item.get("class_name") or "").strip(), str(item.get("method") or item.get("method_name") or "").strip()
                if cls_name and m_name:
                    by_class_method.setdefault((cls_name.replace("/", "."), m_name), rec)
        for tbl in report.get("registered_tables") or report.get("dynamic") or []:
            if not isinstance(tbl, Mapping):
                continue
            tbl_cls = str(tbl.get("class") or tbl.get("class_name") or "").replace("/", ".").strip()
            for entry in tbl.get("methods", []) or []:
                if not isinstance(entry, Mapping):
                    continue
                m_name, addr = str(entry.get("name") or "").strip(), str(entry.get("implementation") or entry.get("address") or entry.get("fn_ptr") or "").strip()
                if not (m_name and addr):
                    continue
                cls_name = str(entry.get("class") or entry.get("class_name") or "").replace("/", ".").strip() or tbl_cls
                sig = str(entry.get("signature") or "").strip()
                dyn_rec: dict[str, Any] = {"native_address": addr, "native_name": str(entry.get("function") or entry.get("name") or "").strip() or m_name, "source": "ghidra_dynamic_table", **({"signature": sig} if sig else {})}
                if sig:
                    by_method_sig.setdefault((m_name, sig), []).append(dyn_rec)
                if cls_name:
                    by_class_method.setdefault((cls_name, m_name), dyn_rec)
                    if sig:
                        by_class_method_sig.setdefault((cls_name, m_name, sig), dyn_rec)
    except Exception as exc:
        errors.append(f"scan_jni: {type(exc).__name__}: {exc}")

    try:
        get_comment = getattr(program.getListing(), "getComment", None)
        for fn in program.getFunctionManager().getFunctions(True):
            fn_name, entry = str(fn.getName() or ""), fn.getEntryPoint()
            addr_str = str(entry)
            if fn_name.startswith("Java_"):
                by_symbol.setdefault(fn_name, {"native_address": addr_str, "native_name": fn_name, "source": "ghidra_function_symbol"})
            comment = None
            for getter, g_args in ((get_comment, (3, entry)), (getattr(fn, "getComment", None), ())):
                if not comment and callable(getter):
                    with suppress(Exception):
                        comment = getter(*g_args)
            if isinstance(comment, str) and "JNI RegisterNatives:" in comment:
                for match in _REGISTER_NATIVES_COMMENT_RE.finditer(comment):
                    cls_norm, m_name, sig_norm = match.group(1).strip().lstrip("L").rstrip(";").replace("/", "."), match.group(2).strip(), match.group(3).strip()
                    rec_c = {"native_address": addr_str, "native_name": fn_name, "source": "unidbg_apply_unpack_comment", "signature": sig_norm}
                    by_class_method[(cls_norm, m_name)] = rec_c
                    if sig_norm:
                        by_class_method_sig[(cls_norm, m_name, sig_norm)] = rec_c
    except Exception as exc:
        errors.append(f"function_scan: {type(exc).__name__}: {exc}")

    return {"by_symbol": by_symbol, "by_class_method": by_class_method, "by_class_method_sig": by_class_method_sig, "by_method_sig": {k: recs[0] for k, recs in by_method_sig.items() if len(recs) == 1}, "errors": errors}


def _extract_native_methods_from_surface(surface: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = surface.get("native_methods") or surface.get("methods") or surface.get("natives") or []
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        cls_name = str(item.get("class_name") or item.get("class") or "").replace("/", ".").strip()
        m_name = str(item.get("method_name") or item.get("method") or item.get("name") or "").strip()
        sig = str(item.get("jvm_descriptor") or item.get("signature") or item.get("method_signature") or item.get("descriptor") or "").strip()
        cands = [s for k in ("jni_long_name", "jni_short_name", "jni_symbol", "jni_name", "symbol") if (s := _str_opt(item.get(k)))]
        for k in ("jni_symbols", "jni_candidates", "symbol_candidates"):
            if isinstance(vals := item.get(k), Sequence) and not isinstance(vals, (str, bytes)):
                cands.extend(s for v in vals if (s := _str_opt(v)))
        if not cands and cls_name and m_name:
            cands.append(f"Java_{cls_name.replace('_', '_1').replace('.', '_')}_{m_name.replace('_', '_1')}")
        out.append({"class_name": cls_name, "method_name": m_name, "signature": sig or None, "jni_candidates": list(dict.fromkeys(cands)), "has_long_name": bool(_str_opt(item.get("jni_long_name")))})
    return out


async def _dispatch_jni_bridge(req: Callable[..., Any], m: Mapping[str, Any], resolved: _ResolvedJadxTarget, workspace: Any | None, eff_timeout: float | None) -> dict[str, Any]:
    eff_limit = _opt_int(_first(m, "limit", "count"), "limit", positive=True) or 50
    eff_pkg = _str_opt(_first(m, "package"))
    surface = await req("GET", "/native-surface", {"package": eff_pkg} if eff_pkg else None)
    if isinstance(surface, Mapping) and surface.get("ok") is False:
        return {"program_id": resolved.program_id, "file_id": resolved.file_id, **dict(surface)}

    java_natives = _extract_native_methods_from_surface(surface)
    if eff_pkg:
        pkg_prefix = eff_pkg.rstrip(".")
        java_natives = [
            item for item in java_natives
            if item["class_name"] == pkg_prefix or item["class_name"].startswith(pkg_prefix + ".")
        ]
    idx: dict[str, Any] = {"by_symbol": {}, "by_class_method": {}, "by_class_method_sig": {}, "by_method_sig": {}, "errors": []}
    ghidra_index_errors: list[str] = []
    if resolved.program_id and workspace is not None:
        from ..server import current_ghidra_executor, current_program_locks

        pid = resolved.program_id
        eff_locks = (
            getattr(workspace, "_program_locks", None)
            or getattr(workspace, "_eviction_program_locks", None)
            or current_program_locks()
        )
        eff_exec = getattr(workspace, "_tool_executor", None) or current_ghidra_executor()

        def _extract_guarded() -> dict[str, Any]:
            delegated = (
                eff_locks.delegated_turn(pid, is_read=True)
                if (eff_locks is not None and hasattr(eff_locks, "delegated_turn"))
                else nullcontext()
            )
            with delegated:
                contains_fn = getattr(workspace, "contains", None)
                if callable(contains_fn) and not bool(contains_fn(pid)):
                    return {"by_symbol": {}, "by_class_method": {}, "by_class_method_sig": {}, "by_method_sig": {}, "errors": []}
                return _extract_ghidra_jni_index(workspace, pid)

        try:
            if eff_locks is not None and callable(acq := getattr(eff_locks, "acquire_read_async", None)) and callable(rel := getattr(eff_locks, "release_read", None)):
                await acq(pid)
                if eff_exec is not None and callable(sub := getattr(eff_exec, "submit", None)):
                    try:
                        future = sub(_extract_guarded)
                    except BaseException:
                        rel(pid)
                        raise
                    future.add_done_callback(lambda _f: rel(pid))
                    idx = await asyncio.wrap_future(future)
                elif eff_exec is not None and callable(run_async_exec := getattr(eff_exec, "run", None)):
                    try:
                        exec_task = asyncio.ensure_future(run_async_exec(_extract_guarded))
                    except BaseException:
                        rel(pid)
                        raise
                    exec_task.add_done_callback(lambda _t: rel(pid))
                    idx = await asyncio.shield(exec_task)
                else:
                    try:
                        idx = await asyncio.to_thread(_extract_guarded)
                    finally:
                        rel(pid)
            else:
                contains_fn = getattr(workspace, "contains", None)
                if not callable(contains_fn) or bool(contains_fn(pid)):
                    if eff_exec is not None and callable(sub := getattr(eff_exec, "submit", None)):
                        idx = await asyncio.wrap_future(sub(_extract_guarded))
                    else:
                        idx = await asyncio.to_thread(_extract_guarded)
            if isinstance(idx_errs := idx.get("errors"), list):
                ghidra_index_errors.extend(str(e) for e in idx_errs if e)
        except Exception as exc:
            ghidra_index_errors.append(f"{type(exc).__name__}: {exc}")

    def _match(item: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        cls_name, m_name, item_sig, cands = item["class_name"], item["method_name"], item["signature"], item["jni_candidates"]
        by_sym = idx["by_symbol"]
        for cand in cands:
            if cand in by_sym:
                return by_sym[cand], cand
        if not item.get("has_long_name"):
            for cand in cands:
                for sym_key, sym_val in by_sym.items():
                    if sym_key.startswith(f"{cand}__"):
                        return sym_val, sym_key
        default_sym = cands[0] if cands else None
        for lookup, key in ((idx.get("by_class_method_sig", {}), (cls_name, m_name, item_sig) if item_sig else None), (idx["by_class_method"], (cls_name, m_name)), (idx.get("by_method_sig", {}), (m_name, item_sig) if item_sig else None)):
            if key is not None and key in lookup:
                return lookup[key], default_sym
        return None, None

    resolved_bridges, unresolved = [], []
    for item in java_natives:
        matched, matched_sym = _match(item)
        if matched is not None:
            resolved_bridges.append({"class_name": item["class_name"], "method_name": item["method_name"], "signature": matched.get("signature") or item["signature"], "jni_symbol": matched_sym, "native_address": matched.get("native_address"), "native_name": matched.get("native_name"), "source": matched.get("source")})
        else:
            unresolved.append({"class_name": item["class_name"], "method_name": item["method_name"], "signature": item["signature"], "jni_candidates": item["jni_candidates"]})

    if top_classes := list(dict.fromkeys(c for b in resolved_bridges if isinstance(c := b.get("class_name"), str) and c))[:5]:
        chain_timeout = min(eff_timeout or 10.0, 10.0)
        chain_results = await asyncio.gather(*(req("GET", "/callers-chain", {"class_name": c, "depth": 4, "max_nodes": 20}, timeout=chain_timeout) for c in top_classes), return_exceptions=True)
        callers_by_cls = {c: res.get("layers") or res.get("callers") or res.get("chains") or res.get("paths") or res for c, res in zip(top_classes, chain_results) if isinstance(res, Mapping) and res.get("ok") is not False}
        for b in resolved_bridges:
            if (c := b.get("class_name")) in callers_by_cls:
                b["java_callers"] = callers_by_cls[c]

    libs = surface.get("loaded_libraries") or surface.get("load_libraries") or surface.get("libraries") or []
    out: dict[str, Any] = {
        "ok": True, "program_id": resolved.program_id, "file_id": resolved.file_id,
        **({"package": eff_pkg} if eff_pkg else {}),
        "loaded_libraries": libs, "load_libraries": libs,
        "resolved_bridges": resolved_bridges[:eff_limit], "unresolved_java_natives": unresolved[:eff_limit],
        "summary": {"java_natives_total": len(java_natives), "resolved_count": len(resolved_bridges), "unresolved_count": len(unresolved)},
        **({"ghidra_index_errors": ghidra_index_errors} if ghidra_index_errors else {}),
    }
    if unresolved:
        out["next_hint"] = "存在未在静态符号中解析的 Java native 方法（可能通过 JNI_OnLoad 动态 RegisterNatives 注册）；建议调用 emulate(action='unpack', program_id=...) 获取动态 registered_natives 后，再用 edit(action='apply_unpack', ...) 写回 Ghidra。"
    return out


def _is_warming_or_not_ready(payload: Any) -> bool:
    if not isinstance(payload, Mapping):
        return False
    status_l = str(payload.get("status") or "").strip().lower()
    err_l = str(payload.get("error") or "").strip().lower()
    return status_l in {"warming", "apk_not_ready"} or err_l in {"warming", "apk_not_ready"}


def _is_int_num(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _extract_scanned_ratio(payload: Mapping[str, Any]) -> tuple[int, int] | None:
    containers = (payload, payload.get("search_info"), payload.get("metadata"))
    for c in containers:
        if not isinstance(c, Mapping):
            continue
        sc, tot = c.get("scanned_classes"), c.get("total_classes")
        if _is_int_num(sc) and _is_int_num(tot) and tot > 0 and 0 <= sc <= tot:
            return sc, tot
        ss, cc = c.get("sampled_scanned"), c.get("candidate_count")
        if _is_int_num(ss) and _is_int_num(cc) and cc > 0 and 0 <= ss <= cc:
            return ss, cc
    return None


def _has_incomplete_warmup_marker(payload: Mapping[str, Any]) -> bool:
    containers = (payload, payload.get("search_info"), payload.get("metadata"))
    for c in containers:
        if not isinstance(c, Mapping):
            continue
        if (
            c.get("partial_results") is True
            or c.get("scan_limited") is True
            or c.get("content_scan_skipped") is True
            or c.get("content_scan_sampled") is True
            or c.get("broad_term") is True
        ):
            return True
        note = c.get("coverage_note")
        if isinstance(note, str) and "partial scan" in note.lower():
            return True
        wp = str(c.get("warmup_phase") or "").strip().upper()
        if wp in {"CANCELLED", "PARTIAL", "ERROR"}:
            return True
        unreadable = c.get("content_unreadable_classes")
        if _is_int_num(unreadable) and unreadable > 0:
            return True
        sc, tot = c.get("scanned_classes"), c.get("total_classes")
        if _is_int_num(sc) and _is_int_num(tot) and tot > 0 and sc < tot:
            return True
    return False


def _compute_honest_coverage_pct(payload: Mapping[str, Any], *, default_when_partial: float = 0.0) -> float:
    si = payload.get("search_info") if isinstance(payload.get("search_info"), Mapping) else {}
    if payload.get("content_scan_skipped") is True or si.get("content_scan_skipped") is True:
        return 0.0
    if (ratio := _extract_scanned_ratio(payload)) is not None:
        sc, tot = ratio
        if sc < tot:
            return round(min(99.9, 100.0 * sc / tot), 2)
    cov = payload.get("coverage_pct")
    if _is_num(cov) and 0.0 <= float(cov) < 100.0:
        return round(float(cov), 2)
    return round(min(99.9, max(0.0, float(default_when_partial))), 2)


def _normalize_search_completeness(payload: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    si = out.get("search_info") if isinstance(out.get("search_info"), Mapping) else {}
    skipped = out.get("content_scan_skipped") is True or si.get("content_scan_skipped") is True
    if skipped:
        out["content_scan_skipped"] = True
    is_running = str(out.get("status") or "").strip().lower() == "running"
    is_incomplete = (
        skipped
        or is_running
        or out.get("partial") is True
        or out.get("incomplete") is True
        or out.get("truncated") is True
        or out.get("complete") is False
        or out.get("timed_out") is True
        or si.get("timed_out") is True
        or _has_incomplete_warmup_marker(out)
        or _is_warming_or_not_ready(out)
    )
    if is_incomplete:
        out["complete"] = False
        out["partial"] = True
        out["analysis_status"] = "partial"
        out["coverage_pct"] = _compute_honest_coverage_pct(out, default_when_partial=0.0)
    return out


def _needs_dex_fallback(lit_res: Any) -> tuple[bool, bool]:
    if not isinstance(lit_res, Mapping):
        return False, False
    cov = lit_res.get("coverage_pct")
    low_cov = _is_num(cov) and float(cov) < 100.0
    if not low_cov and (ratio := _extract_scanned_ratio(lit_res)) is not None and ratio[0] < ratio[1]:
        low_cov = True
    is_partial = lit_res.get("partial") is True or _has_incomplete_warmup_marker(lit_res)
    status_l = str(lit_res.get("status") or "").strip().lower()
    is_timed_out = lit_res.get("timed_out") is True or status_l in {"timeout", "timed_out"}
    is_warming = _is_warming_or_not_ready(lit_res)
    return (low_cov or is_partial or is_timed_out or is_warming), low_cov


def _compile_string_predicate(query: str, match_mode: str) -> Callable[[str], bool]:
    mode = (match_mode or "substring").strip().lower()
    if mode == "regex":
        try:
            compiled = re.compile(query, re.IGNORECASE)
        except re.error as exc:
            raise ToolInputError("无效的正则表达式 query") from exc
        return lambda s: compiled.search(s) is not None
    needle = query.lower()
    if mode == "exact":
        return lambda s: s.lower() == needle
    if mode == "prefix":
        return lambda s: s.lower().startswith(needle)
    return lambda s: needle in s.lower()


def _item_matches_string_predicate(item: Any, predicate: Callable[[str], bool], *, allow_key: bool = False) -> bool:
    if isinstance(item, str):
        return predicate(item)
    if not isinstance(item, Mapping):
        return False
    val = item.get("value")
    if isinstance(val, str) and predicate(val):
        return True
    if allow_key:
        for k in ("name", "key"):
            kv = item.get(k)
            if isinstance(kv, str) and predicate(kv):
                return True
    return False


def _extract_resource_strings(
    xml_res: Any, *, predicate: Callable[[str], bool] | None = None,
) -> list[Any]:
    if not isinstance(xml_res, Mapping):
        return []
    raw_items: list[Any] = []
    for key in ("strings", "matches", "results"):
        val = xml_res.get(key)
        if isinstance(val, list):
            raw_items = list(val)
            break
    if predicate is None:
        return raw_items
    return [item for item in raw_items if _item_matches_string_predicate(item, predicate, allow_key=True)]


def _merge_dex_matches(
    primary: Any,
    fallback: Sequence[Mapping[str, Any]],
    *,
    primary_results: Any = None,
    limit: int | None,
    predicate: Callable[[str], bool] | None = None,
) -> tuple[list[dict[str, Any]], int, bool]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None, str]] = set()
    prim_seq = primary if isinstance(primary, Sequence) and not isinstance(primary, (str, bytes)) else ()
    res_seq = primary_results if isinstance(primary_results, Sequence) and not isinstance(primary_results, (str, bytes)) else ()
    total_matched = 0
    truncated = False
    for seq in (prim_seq, res_seq, fallback):
        for item in seq:
            if not isinstance(item, Mapping):
                continue
            val = str(item.get("value") or "")
            if predicate is not None and not predicate(val):
                continue
            cls_n = _str_opt(item.get("class_name") or item.get("class"))
            m_n = _str_opt(item.get("method_name") or item.get("method"))
            key = (cls_n, m_n, val)
            if key in seen:
                continue
            seen.add(key)
            total_matched += 1
            if limit is None or len(merged) < limit:
                merged.append(dict(item))
            else:
                truncated = True
    return merged, total_matched, truncated


async def _dispatch_search(
    req: Callable[..., Any], m: Mapping[str, Any], eff_instance_id: str | None, eff_timeout: float | None,
    *, plugin: JadxPlugin | None = None, file_store: Any | None = None, resolved: _ResolvedJadxTarget | None = None,
) -> dict[str, Any]:
    if not (eff_query := _str_opt(_first(m, "query", "search_term", "pattern"))):
        raise ToolInputError("search 动作必须提供非空 query")
    raw_kind, raw_scope = _first(m, "kind"), _first(m, "scope")
    if raw_kind is None and isinstance(raw_scope, str) and raw_scope.strip().lower() in _SEARCH_KINDS:
        eff_kind, eff_scope = raw_scope.strip().lower(), "both"
    else:
        eff_kind = str(raw_kind or "classes").strip().lower()
        eff_scope = str(raw_scope or "both").strip().lower()
        if eff_scope not in _SEARCH_SCOPES:
            raise ToolInputError("search 的 scope 必须是 source、resources 或 both")
    if eff_kind not in _SEARCH_KINDS:
        raise ToolInputError("search 的 kind 必须是 code、classes、methods、fields、symbols 或 strings")

    def _add_filters(p: dict[str, Any]) -> None:
        _fill_params(p, m, (("package", "str"), ("exclude", "str")))
        if (eff_mm := _first(m, "match_mode")) is not None:
            if (mm_norm := str(eff_mm).strip().lower()) not in _SEARCH_MATCH_MODES:
                raise ToolInputError("match_mode 必须是 substring、exact、prefix 或 regex")
            p["match_mode"] = mm_norm

    if eff_kind == "code":
        submit_params: dict[str, Any] = {"search_term": eff_query, "search_in": "code"}
        _add_filters(submit_params)

        async def _finalize_code_search(raw_payload: Mapping[str, Any]) -> dict[str, Any]:
            norm = _normalize_search_completeness(raw_payload)
            if norm.get("content_scan_skipped") is True:
                norm.setdefault(
                    "hint",
                    "JADX 预热部分完成，已跳过全量反编译正文扫描（content_scan_skipped=True）；"
                    "建议传入 package='<包名前缀>' 限定包范围重试 search(kind='code')，"
                    "或改用 search(kind='strings'|'methods'|'classes', query=...) 直接扫描 DEX 字符串/符号表（100% 覆盖且无需等待全量反编译）。",
                )
                local_apk = (
                    _resolve_local_apk_path(plugin, file_store, resolved)
                    if plugin is not None and resolved is not None
                    else None
                )
                if local_apk is not None:
                    with suppress(Exception):
                        mm_code = str(submit_params.get("match_mode") or "substring")
                        dex_fb = await asyncio.to_thread(
                            search_apk_dex_strings,
                            local_apk,
                            eff_query,
                            regex=(mm_code == "regex"),
                            match_mode=mm_code,
                            limit=20,
                            package_filter=submit_params.get("package"),
                        )
                        if dex_fb.get("ok") is True and int(dex_fb.get("dex_files_scanned") or 0) > 0:
                            norm["dex_strings_fallback"] = {
                                "matches": dex_fb.get("matches", []),
                                "total": dex_fb.get("total", 0),
                                "truncated": bool(dex_fb.get("truncated", False)),
                                "dex_files_scanned": dex_fb.get("dex_files_scanned", 0),
                            }
            return norm

        poll_extra: dict[str, Any] = {}
        _fill_params(poll_extra, m, (("offset", "nonneg"), ("count", "pos", ("count", "limit"))))
        submitted = await req("POST", "/submit-code-search", submit_params)
        ticket, status_val = submitted.get("ticket") or submitted.get("job_id"), str(submitted.get("status") or "").strip().lower()
        if not ticket or status_val in {"failed", "error", "cancelled", "timed_out"}:
            return await _finalize_code_search(submitted)
        poll_params, pinned = {"ticket": str(ticket), **poll_extra}, submitted.get("instance_id") or eff_instance_id
        deadline = time.monotonic() + max(0.5, min(eff_timeout or _CODE_SEARCH_MAX_WAIT_SECONDS, _CODE_SEARCH_MAX_WAIT_SECONDS))
        poll_interval, latest, immediate = 0.15, dict(submitted), status_val in {"done", "completed", "finished"}
        while immediate or time.monotonic() < deadline:
            if not immediate:
                await asyncio.sleep(poll_interval)
                poll_interval = min(0.5, poll_interval * 1.5)
            immediate = False
            polled = await req("GET", "/code-search-status", poll_params, instance_id=pinned, timeout=min(10.0, max(1.0, deadline - time.monotonic() + 1.0)), auto_load=False)
            latest = {**dict(polled), "ticket": polled.get("ticket") or str(ticket)}
            if "classes" in polled or polled.get("type") == "class-list" or str(polled.get("status") or "").strip().lower() in _CODE_SEARCH_TERMINAL_STATES or polled.get("done") is True or polled.get("ok") is False:
                return await _finalize_code_search(latest)
        return await _finalize_code_search({
            **latest,
            "ticket": latest.get("ticket") or str(ticket),
            "status": latest.get("status") or "running",
            "hint": latest.get("hint") or "代码检索仍在后台运行；可稍后调用 analyze(engine='jadx', action='route', args={'route': '/code-search-status', 'params': {'ticket': ...}}) 继续查询。",
        })

    async def _maybe_trigger_bg_load() -> None:
        if plugin is None or resolved is None or not resolved.mount_path:
            return
        with suppress(Exception):
            if callable(bg_fn := getattr(plugin, "start_background_load", None)):
                await bg_fn(resolved.mount_path, sha256=resolved.sha256)
            elif callable(load_fn := getattr(plugin, "load_file", None)):
                await load_fn(resolved.mount_path, sha256=resolved.sha256, wait_ready=False)

    def _resolve_pre_dex_apk() -> Path | None:
        if plugin is None or resolved is None:
            return None
        if resolved.sha256:
            if callable(status_fn := getattr(plugin, "get_load_status", None)):
                st = status_fn(sha256=resolved.sha256)
                state = str(st.get("state") or "").strip().lower() if isinstance(st, Mapping) else ""
                if state == "loaded":
                    return None
                if state in {"warming", "loading", "not_found"}:
                    return _resolve_local_apk_path(plugin, file_store, resolved)
            return None
        instances = getattr(plugin, "instances", ())
        any_loaded = any(
            (getattr(s, "loaded_sha256", None) or getattr(s, "loaded_path", None)) and not getattr(s, "reloading", False)
            for s in instances
        )
        if any_loaded:
            return None
        any_pending = any(getattr(s, "pending_sha256", None) for s in instances)
        if any_pending or resolved.local_path is not None:
            return _resolve_local_apk_path(plugin, file_store, resolved)
        return None

    if eff_kind == "strings":
        raw_mm = _first(m, "match_mode")
        if raw_mm is not None:
            eff_mm = str(raw_mm).strip().lower()
            if eff_mm not in _SEARCH_MATCH_MODES:
                raise ToolInputError("match_mode 必须是 substring、exact、prefix 或 regex")
        else:
            eff_mm = "regex" if bool(m.get("regex", False)) else "substring"
        is_regex = eff_mm == "regex" or bool(m.get("regex", False))
        if is_regex:
            eff_mm = "regex"
        string_predicate = _compile_string_predicate(eff_query, eff_mm)

        lit_params: dict[str, Any] = {"pattern": eff_query}
        if is_regex:
            lit_params["regex"] = "true"
        elif eff_mm in {"prefix", "exact"}:
            lit_params["match_mode"] = eff_mm
        _fill_params(lit_params, m, (("min_length", "pos"), ("limit", "pos", ("limit", "count")), ("class", "str", ("class_name", "class"))))
        res_params: dict[str, Any] = {"mode": "search", "query": eff_query, **({"limit": lit_params["limit"]} if "limit" in lit_params else {})}
        run_lit, run_xml = eff_scope in {"source", "both"}, eff_scope in {"resources", "both"}

        if run_lit and (pre_apk := _resolve_pre_dex_apk()) is not None:
            await _maybe_trigger_bg_load()
            dex_pre = await asyncio.to_thread(
                search_apk_dex_strings,
                pre_apk,
                eff_query,
                regex=is_regex,
                match_mode=eff_mm,
                min_length=int(lit_params.get("min_length") or 0),
                limit=int(lit_params.get("limit") or 200),
                class_filter=lit_params.get("class"),
                package_filter=_str_opt(_first(m, "package")),
            )
            if dex_pre.get("ok") is True and int(dex_pre.get("dex_files_scanned") or 0) > 0:
                dex_cov = float(dex_pre.get("coverage_pct") or 0.0)
                dex_trunc = bool(dex_pre.get("truncated", False))
                resources_skipped = eff_scope == "both"
                is_fast_partial = resources_skipped or dex_trunc
                honest_cov = (
                    round(min(99.9, dex_cov * 0.5), 2)
                    if resources_skipped
                    else (round(min(99.9, dex_cov), 2) if dex_trunc else dex_cov)
                )
                out_fast: dict[str, Any] = {
                    **dex_pre,
                    "ok": True,
                    "match_mode": eff_mm,
                    "source_channel": "dex_fast_path",
                    "jadx_status": "warming",
                    "complete": not is_fast_partial,
                    **({"partial": True} if is_fast_partial else {}),
                    "analysis_status": "partial" if is_fast_partial else "complete",
                    "coverage_pct": honest_cov,
                    "truncated": dex_trunc,
                    "resource_strings": [],
                    "coverage_channels": {
                        "dex_strings": {
                            "complete": not dex_trunc,
                            "coverage_pct": dex_cov,
                            "dex_files_scanned": dex_pre.get("dex_files_scanned", 0),
                        },
                        "decompiled_source": {"complete": False, "status": "warming", "coverage_pct": 0.0},
                        **({"resource_strings": {"complete": False, "status": "skipped_warming", "coverage_pct": 0.0}} if resources_skipped else {}),
                    },
                }
                if eff_scope != "both":
                    out_fast["scope"] = eff_scope
                return out_fast

        lit_res: Any = None
        xml_res: Any = None
        if run_lit and run_xml:
            lit_res, xml_res = await asyncio.gather(req("GET", "/search-string-literals", lit_params), req("GET", "/strings", res_params), return_exceptions=True)
            if isinstance(lit_res, Exception) and isinstance(xml_res, Exception):
                raise lit_res
        elif run_lit:
            lit_res = await req("GET", "/search-string-literals", lit_params)
        else:
            xml_res = await req("GET", "/strings", res_params)

        dex_used = False
        needs_fb, low_cov = _needs_dex_fallback(lit_res) if run_lit else (False, False)
        orig_lit_incomplete = isinstance(lit_res, Mapping) and (
            _has_incomplete_warmup_marker(lit_res) or _is_warming_or_not_ready(lit_res)
        )
        orig_lit_cov = (
            _compute_honest_coverage_pct(lit_res, default_when_partial=0.0)
            if isinstance(lit_res, Mapping) else 0.0
        )
        if needs_fb:
            local_apk = (
                _resolve_local_apk_path(plugin, file_store, resolved)
                if plugin is not None and resolved is not None else None
            )
            if local_apk is not None:
                eff_lim = lit_params.get("limit")
                dex_res = await asyncio.to_thread(
                    search_apk_dex_strings,
                    local_apk,
                    eff_query,
                    regex=is_regex,
                    match_mode=eff_mm,
                    min_length=int(lit_params.get("min_length") or 0),
                    limit=int(eff_lim or 200),
                    class_filter=lit_params.get("class"),
                    package_filter=_str_opt(_first(m, "package")),
                )
                if dex_res.get("ok") is True and int(dex_res.get("dex_files_scanned") or 0) > 0:
                    dex_used = True
                    was_warming = _is_warming_or_not_ready(lit_res)
                    base_lit = dict(lit_res) if isinstance(lit_res, Mapping) else {}
                    merged, merged_total, merged_trunc = _merge_dex_matches(
                        base_lit.get("matches"),
                        dex_res.get("matches") or (),
                        primary_results=base_lit.get("results"),
                        limit=eff_lim,
                        predicate=string_predicate,
                    )
                    for drop_k in (
                        "partial", "partial_results", "scan_limited", "coverage_note",
                        "timed_out", "error", "reason", "results", "scanned_classes", "total_classes",
                    ):
                        base_lit.pop(drop_k, None)
                    if str(base_lit.get("status") or "").strip().lower() in {"timeout", "timed_out", "warming", "apk_not_ready", "busy"}:
                        base_lit.pop("status", None)
                    eff_total = max(len(merged), merged_total, int(dex_res.get("total") or 0))
                    is_trunc = bool(dex_res.get("truncated", False)) or merged_trunc or eff_total > len(merged)
                    dex_cov = float(dex_res.get("coverage_pct") or 0.0)
                    # If upstream warmup was incomplete/cancelled/warming or results are truncated,
                    # NEVER claim complete=True / coverage_pct=100.0.
                    is_partial_fallback = is_trunc or was_warming or orig_lit_incomplete
                    if is_partial_fallback:
                        if is_trunc and eff_total > 0:
                            honest_cov = round(min(99.9, 100.0 * len(merged) / eff_total), 2)
                        elif orig_lit_incomplete and orig_lit_cov < 100.0:
                            honest_cov = orig_lit_cov
                        else:
                            honest_cov = round(min(99.0, dex_cov), 2)
                    else:
                        honest_cov = 100.0
                    lit_res = {
                        **base_lit,
                        "ok": True,
                        "match_mode": eff_mm,
                        "matches": merged,
                        "total": eff_total,
                        "source_channel": "dex_fast_path",
                        **({"jadx_status": "warming"} if was_warming else {}),
                        "complete": not is_partial_fallback,
                        "coverage_pct": honest_cov,
                        "dex_files_scanned": dex_res.get("dex_files_scanned", 0),
                        "truncated": is_trunc,
                        "analysis_status": "partial" if is_partial_fallback else "complete",
                        **({"partial": True} if is_partial_fallback else {}),
                        "coverage_channels": {
                            "dex_strings": {
                                "complete": not bool(dex_res.get("truncated", False)),
                                "coverage_pct": dex_cov,
                                "dex_files_scanned": dex_res.get("dex_files_scanned", 0),
                            },
                            "decompiled_source": {
                                "complete": False,
                                "coverage_pct": orig_lit_cov,
                            },
                        },
                    }

        lit_failed = run_lit and (isinstance(lit_res, Exception) or (isinstance(lit_res, Mapping) and lit_res.get("ok") is False))
        xml_failed = run_xml and (isinstance(xml_res, Exception) or (isinstance(xml_res, Mapping) and xml_res.get("ok") is False))
        errors, warnings = {}, []
        for active, failed, val, label in ((run_lit, lit_failed, lit_res, "string_literals"), (run_xml, xml_failed, xml_res, "resource_strings")):
            if not active or not failed:
                continue
            if isinstance(val, Exception):
                err_label = type(val).__name__
                info: dict[str, Any] = {"error": err_label, "type": err_label}
            elif isinstance(val, Mapping):
                st = str(val.get("status") or "").strip() or None
                err_label = str(val.get("error") or val.get("reason") or st or "request_failed")
                info = {"error": err_label, **({"status": st} if st else {}), **{k: val[k] for k in ("http_status", "retry_after_seconds") if val.get(k) is not None}}
            else:
                info, err_label = {"error": "unexpected_response"}, "unexpected_response"
            errors[label] = info
            warnings.append(f"{label} search failed ({err_label}); returning partial results")

        if (run_lit and run_xml and lit_failed and xml_failed) or (run_lit and not run_xml and lit_failed) or (run_xml and not run_lit and xml_failed):
            base = dict(lit_res) if isinstance(lit_res, Mapping) else (dict(xml_res) if isinstance(xml_res, Mapping) else {})
            out_fail: dict[str, Any] = {**base, "ok": False, "matches": base.get("matches", []), "resource_strings": [], "errors": errors, "warnings": warnings}
            if eff_scope != "both":
                out_fail["scope"] = eff_scope
            if needs_fb and not dex_used:
                out_fail["complete"], out_fail["truncated"] = False, True
            return out_fail

        combined: dict[str, Any] = (
            {"ok": True, **dict(lit_res)} if (run_lit and not lit_failed and isinstance(lit_res, Mapping))
            else {"ok": True, "matches": [], **({"instance_id": xml_res.get("instance_id")} if isinstance(xml_res, Mapping) and xml_res.get("instance_id") is not None else {})}
        )
        if run_lit and not lit_failed and not dex_used:
            # Normalize Delamain's `results` -> `matches` and enforce requested match_mode strictly.
            raw_lit_items = combined.get("matches")
            if not isinstance(raw_lit_items, list):
                raw_lit_items = combined.pop("results", []) if isinstance(combined.get("results"), list) else []
            else:
                combined.pop("results", None)
            if eff_mm != "substring":
                filtered_lit = [item for item in raw_lit_items if _item_matches_string_predicate(item, string_predicate)]
                combined["matches"] = filtered_lit
                combined["total"] = len(filtered_lit)
                combined["match_mode"] = eff_mm
            else:
                combined["matches"] = list(raw_lit_items)

        res_pred = string_predicate if eff_mm != "substring" else None
        combined["resource_strings"] = (
            _extract_resource_strings(xml_res, predicate=res_pred)
            if (run_xml and not xml_failed and isinstance(xml_res, Mapping)) else []
        )
        if eff_scope != "both":
            combined["scope"] = eff_scope
        if needs_fb and not dex_used:
            combined["complete"] = False
            combined["truncated"] = True
            combined["analysis_status"] = "partial"
            combined["coverage_pct"] = _compute_honest_coverage_pct(combined, default_when_partial=0.0)
            if low_cov or orig_lit_incomplete:
                combined.setdefault("partial", True)
        if errors:
            combined["partial"] = True
            combined["complete"] = False
            combined["analysis_status"] = "partial"
            if combined.get("coverage_pct") == 100.0:
                combined["coverage_pct"] = 50.0
            return {**combined, "errors": errors, "warnings": warnings}
        return combined

    params: dict[str, Any] = {"search_term": eff_query, "search_in": _SEARCH_IN_MAP[eff_kind]}
    _add_filters(params)
    _fill_params(params, m, (("offset", "nonneg"), ("count", "pos", ("count", "limit"))))

    async def _run_dex_symbols(apk_path: Path) -> dict[str, Any] | None:
        dex_sym = await asyncio.to_thread(
            search_apk_dex_symbols,
            apk_path,
            eff_query,
            kind=eff_kind,
            limit=int(params.get("count") or 100),
            offset=int(params.get("offset") or 0),
            match_mode=str(params.get("match_mode") or "substring"),
            package_filter=params.get("package"),
            exclude=params.get("exclude"),
        )
        if dex_sym.get("ok") is True and int(dex_sym.get("dex_files_scanned") or 0) > 0:
            sym_cov = float(dex_sym.get("coverage_pct") or 0.0)
            return {
                **dex_sym,
                "ok": True,
                "source_channel": "dex_fast_path",
                "jadx_status": "warming",
                "complete": False,
                "partial": True,
                "analysis_status": "partial",
                "coverage_pct": round(min(99.0, sym_cov), 2),
            }
        return None

    if eff_kind in {"classes", "methods", "symbols"} and (pre_apk := _resolve_pre_dex_apk()) is not None:
        await _maybe_trigger_bg_load()
        if (fast_sym := await _run_dex_symbols(pre_apk)) is not None:
            return fast_sym

    res = await req("GET", "/search-classes-by-keyword", params)
    if eff_kind in {"classes", "methods", "symbols"} and _is_warming_or_not_ready(res):
        local_apk = (
            _resolve_local_apk_path(plugin, file_store, resolved)
            if plugin is not None and resolved is not None else None
        )
        if local_apk is not None and (fb_sym := await _run_dex_symbols(local_apk)) is not None:
            return fb_sym
    return _normalize_search_completeness(res) if isinstance(res, Mapping) else res


async def _dispatch_source(req: Callable[..., Any], m: Mapping[str, Any]) -> dict[str, Any]:
    if not (eff_cls := _str_opt(_first(m, "class_name"))):
        raise ToolInputError("source 动作必须提供非空 class_name")
    eff_method, eff_sig, eff_smali, eff_chunk = _str_opt(_first(m, "method_name")), _str_opt(_first(m, "method_signature")), bool(m.get("smali", False)), _opt_int(_first(m, "chunk"), "chunk")
    eff_mode: str | None = None
    if (raw_mode := _first(m, "mode")) is not None and str(raw_mode).strip():
        if (eff_mode := str(raw_mode).strip().upper()) not in _SOURCE_DECOMPILE_MODES:
            raise ToolInputError("source 的 mode 必须是 SIMPLE 或 FALLBACK")

    def _src_params(include_mode: str | None = None) -> dict[str, Any]:
        return {
            "class_name": eff_cls, **({"mode": include_mode} if include_mode else {}),
            **({"method_name": eff_method} if eff_method else {}),
            **({"method_signature": eff_sig} if eff_sig and (include_mode or eff_method) else {}),
            **({"chunk": eff_chunk} if eff_chunk is not None and (include_mode or not eff_method) else {}),
        }

    endpoint = "/decompile-with-mode" if (eff_mode and not eff_smali) else (("/smali-of-method" if eff_smali else "/method-source") if eff_method else ("/smali-of-class" if eff_smali else "/class-source"))
    primary = await req("GET", endpoint, _src_params(eff_mode if (eff_mode and not eff_smali) else None))
    if not eff_smali and _is_decompile_failure(primary):
        with suppress(Exception):
            smali_res = await req("GET", "/smali-of-method" if eff_method else "/smali-of-class", _src_params())
            if isinstance(smali_res, Mapping) and smali_res.get("ok") is not False:
                return {**dict(smali_res), "fallback_to_smali": True, "decompile_error": primary.get("error") or primary.get("decompile_quality") or "decompile_failed"}
    return primary


def _build_simple_get(act: str, m: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None:
    if act == "native_surface":
        p_ns: dict[str, Any] = {}
        _fill_params(p_ns, m, (("package", "str"),))
        return "/native-surface", p_ns
    if act == "attack_surface":
        return "/attack-surface", {}
    if act == "manifest":
        return "/manifest", {"chunk": c} if (c := _opt_int(_first(m, "chunk"), "chunk")) is not None else {}
    if act == "info":
        eff_kind = str(_first(m, "kind", default="apk")).strip().lower()
        if (ep := _INFO_KIND_ENDPOINTS.get(eff_kind)) is None:
            raise ToolInputError("info 的 kind 必须是 file、apk、package_tree、class、methods、fields、symbol、diag 或 warmup")
        p: dict[str, Any] = {}
        _fill_params(p, m, (("class_name", "str"), ("method_name", "str"), ("package", "str"), ("offset", "nonneg"), ("count", "pos", ("count", "limit")), ("depth", "pos")))
        if eff_kind in {"class", "methods", "fields", "symbol"} and "class_name" not in p:
            raise ToolInputError("当前 info kind 必须提供非空 class_name")
        if eff_kind == "symbol":
            if "method_name" not in p:
                raise ToolInputError("info(kind='symbol') 必须提供非空 method_name")
            _fill_params(p, m, (("method_signature", "str"),))
        return ep, p
    if act == "call_graph":
        eff_kind = str(_first(m, "kind", default="callers_chain")).strip().lower()
        if (ep := _CALL_GRAPH_KIND_ENDPOINTS.get(eff_kind)) is None:
            raise ToolInputError("call_graph 的 kind 必须是 callers_chain、callees_chain、method_callees 或 export")
        if not (eff_cls := _str_opt(_first(m, "class_name", "class"))):
            raise ToolInputError("call_graph 动作必须提供非空 class_name")
        p = {"class": eff_cls} if eff_kind == "export" else {"class_name": eff_cls}
        extra_s: tuple[tuple[Any, ...], ...] = (("method", "str", ("method_name", "method")),) if eff_kind == "export" else (("method_name", "str", ("method_name", "method")), ("method_signature", "str"))
        _fill_params(p, m, (*extra_s, ("depth", "pos", ("depth", "max_depth")), ("max_nodes", "pos", ("max_nodes", "limit", "count")), ("offset", "nonneg")))
        if eff_kind == "method_callees" and "method_name" not in p:
            raise ToolInputError("call_graph(kind='method_callees') 必须提供非空 method_name")
        return ep, p
    if act == "batch":
        eff_kind = str(_first(m, "kind", default="classes")).strip().lower()
        if (spec := _BATCH_KIND_SPECS.get(eff_kind)) is None:
            raise ToolInputError("batch 的 kind 必须是 classes、methods 或 xrefs")
        ep, pkey, skeys = spec
        if not (joined := _join_list_param(_first(m, *skeys))):
            raise ToolInputError("batch 必须在 args 中提供非空 class_names/methods/targets 列表")
        p = {pkey: joined}
        if eff_kind == "xrefs":
            _fill_params(p, m, (("include_snippet", "bool_str"), ("context_lines", "nonneg")))
        _fill_params(p, m, (("offset", "nonneg"), ("count", "pos", ("count", "limit")), ("max_bytes", "pos")))
        return ep, p
    if act == "resources":
        eff_kind = str(_first(m, "kind", default="strings")).strip().lower()
        if (ep := _RESOURCES_KIND_ENDPOINTS.get(eff_kind)) is None:
            raise ToolInputError("resources 的 kind 必须是 manifest、strings、resolve_id、list、xml 或 config_strings")
        p, eff_chunk = {}, _opt_int(_first(m, "chunk"), "chunk")
        _fill_params(p, m, (("offset", "nonneg"), ("limit", "pos", ("count", "limit"))))
        if eff_kind == "manifest" and eff_chunk is not None:
            p["chunk"] = eff_chunk
        elif eff_kind == "strings":
            _fill_params(p, m, (("mode", "lower"), ("query", "str"), ("key", "str", ("key", "name")), ("locale", "str")))
            if "mode" not in p and "query" in p:
                p["mode"] = "search"
        elif eff_kind == "resolve_id":
            if (res_id := _first(m, "id", "resource_id", "query")) is not None and str(res_id).strip():
                p["id"] = str(res_id).strip()
            elif res_name := _str_opt(_first(m, "name")):
                p["name"] = res_name
            else:
                raise ToolInputError("resources(kind='resolve_id') 必须提供 id、query 或 name")
        elif eff_kind == "list":
            _fill_params(p, m, (("type", "str", ("type", "query")),))
        elif eff_kind == "xml":
            if not (res_name := _str_opt(_first(m, "file_name", "resource", "name", "resource_name", "query"))):
                raise ToolInputError("resources(kind='xml') 必须提供 file_name、resource、name 或 query")
            p["file_name"] = res_name
            if eff_chunk is not None:
                p["chunk"] = eff_chunk
        elif eff_kind == "config_strings":
            _fill_params(p, m, (("query", "str"),))
        return ep, p
    if act == "xrefs":
        if not (eff_cls := _str_opt(_first(m, "class_name"))):
            raise ToolInputError("xrefs 动作必须提供非空 class_name")
        p = {"class_name": eff_cls}
        _fill_params(p, m, (("offset", "nonneg"), ("count", "pos", ("count", "limit"))))
        eff_ctx = _opt_int(_first(m, "context_lines"), "context_lines")
        if eff_method := _str_opt(_first(m, "method_name")):
            p["method_name"], ep = eff_method, "/xrefs-to-method"
        elif eff_field := _str_opt(_first(m, "field_name")):
            p["field_name"] = eff_field
            return "/xrefs-to-field", p
        else:
            ep = "/xrefs-to-class"
        if m.get("include_snippet"):
            p["include_snippet"] = "true"
        if eff_ctx is not None:
            p["context_lines"] = eff_ctx
        return ep, p
    if act == "route":
        if not (raw_route := _str_opt(_first(m, "route"))):
            raise ToolInputError("route 动作必须在 args 中提供只读路由路径（例如 args={'route': '/package-tree'}）")
        cleaned = raw_route if raw_route.startswith("/") else f"/{raw_route}"
        if cleaned not in _ALLOWED_READONLY_ROUTES:
            raise ToolInputError("route 不在只读白名单内；请先调用 analyze(engine='jadx', action='help') 查看允许的只读路由")
        if (raw_params := _first(m, "params")) is not None and not isinstance(raw_params, Mapping):
            raise ToolInputError("route 的 params 必须是对象（dict）")
        return cleaned, {k.strip(): v for k, v in (raw_params or {}).items() if isinstance(k, str) and k.strip() and isinstance(v, (str, int, float, bool))}
    return None


async def _dispatch_jadx_action(
    *, plugin: JadxPlugin, file_store: Any | None = None, workspace: Any | None = None, action: str,
    program_id: str | None = None, file_id: str | None = None, path: str | None = None, sha256: str | None = None,
    query: str | None = None, kind: str | None = None, scope: str | None = None, class_name: str | None = None, method_name: str | None = None,
    method_signature: str | None = None, field_name: str | None = None, package: str | None = None, exclude: str | None = None,
    match_mode: str | None = None, smali: bool = False, include_snippet: bool = False, context_lines: int | None = None,
    chunk: int | None = None, offset: int | None = None, count: int | None = None, limit: int | None = None,
    min_length: int | None = None, mode: str | None = None, instance_id: str | None = None,
    timeout_seconds: float | None = None, args: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """统一分发 `jadx_analyze` 与 `jadx.*` 沙箱动作。"""
    if not isinstance(action, str) or not action.strip():
        raise ToolInputError("action 不能为空")
    if (act := action.strip().lower()) not in _JADX_ACTIONS:
        raise ToolInputError("不支持的 analyze(engine='jadx') action，可选值为：load、status、info、native_surface、jni_bridge、search、source、xrefs、call_graph、batch、resources、manifest、attack_surface、route、help")
    if act == "help":
        return {"tool": "jadx_analyze", "status": plugin_stats_snapshot(plugin), "actions": {n: {"required": list(r), "optional": list(o), "summary": s} for n, (r, o, s) in _JADX_HELP_ACTIONS.items()}, "allowed_routes": sorted(_ALLOWED_READONLY_ROUTES)}
    if not plugin.config.enabled:
        raise ToolInputError("JADX/Delamain 插件未启用（需设置 GHIDRA_MCP_JADX_ENABLED=true 并配置 GHIDRA_MCP_JADX_URLS）")

    _loc, extra = locals(), (dict(args) if isinstance(args, Mapping) else {})
    m: dict[str, Any] = {**extra, **{k: _loc[k] for k in _MERGE_PARAM_NAMES if _loc[k] is not None}, "smali": bool(smali or extra.get("smali", False)), "include_snippet": bool(include_snippet or extra.get("include_snippet", False))}

    if (eff_timeout := _first(m, "timeout_seconds")) is not None:
        if isinstance(eff_timeout, bool) or not isinstance(eff_timeout, (int, float)) or eff_timeout <= 0:
            raise ToolInputError("timeout_seconds 必须是正数")
        eff_timeout = float(eff_timeout)

    if act == "status":
        hc = await plugin.health_check(timeout_seconds=eff_timeout if eff_timeout is not None else 1.5, file_store=file_store)
        tok, st_sha = _first(m, "load_token"), _first(m, "sha256", "apk_sha256")
        return {**hc, "load_status": plugin.get_load_status(load_token=str(tok) if tok is not None else None, sha256=str(st_sha) if st_sha is not None else None)} if (tok is not None or st_sha is not None) else hc

    eff_instance_id = _first(m, "instance_id")
    resolved = await asyncio.to_thread(_resolve_file_target, plugin=plugin, file_store=file_store, workspace=workspace, program_id=_first(m, "program_id"), file_id=_first(m, "file_id"), path=_first(m, "path"), sha256=_first(m, "sha256"))

    if act == "load":
        if not resolved.mount_path:
            if resolved.source_error:
                available = _format_available_jadx_containers_hint(plugin, file_store)
                raise ToolInputError(f"无法将 program_id 映射到源 APK（请确认程序来源于 APK 或改传 file_id / path{available}）")
            raise ToolInputError("load 动作必须提供 program_id、file_id 或 path")
        if (eff_mode := str(_first(m, "mode", default="replace")).strip().lower()) not in _LOAD_MODES:
            raise ToolInputError("mode 必须是 replace 或 append")
        result = await plugin.load_file(resolved.mount_path, sha256=resolved.sha256, mode=eff_mode, timeout_seconds=eff_timeout)
        for k, v in (("file_id", resolved.file_id), ("name", resolved.name), ("program_id", resolved.program_id)):
            if v:
                result.setdefault(k, v)
        return result

    async def _req(method: str, endpoint: str, params: Mapping[str, Any] | None = None, *, instance_id: str | None = eff_instance_id, timeout: float | None = eff_timeout, auto_load: bool = True) -> dict[str, Any]:
        try:
            return await _plugin_request(plugin, method, endpoint, params=params or None, sha256=resolved.sha256, instance_id=instance_id, timeout_seconds=timeout, auto_load_path=resolved.mount_path if auto_load else None)
        except JadxInstanceError as exc:
            if resolved.source_error:
                raise JadxInstanceError(f"{exc}（{resolved.source_error}）", http_status=getattr(exc, "http_status", None)) from exc
            raise

    if (built := _build_simple_get(act, m)) is not None:
        return await _req("GET", built[0], built[1])
    if act == "jni_bridge":
        return await _dispatch_jni_bridge(_req, m, resolved, workspace, eff_timeout)
    if act == "search":
        return await _dispatch_search(_req, m, eff_instance_id, eff_timeout, plugin=plugin, file_store=file_store, resolved=resolved)
    if act == "source":
        return await _dispatch_source(_req, m)
    raise ToolInputError("不支持的 analyze(engine='jadx') action")


_SANDBOX_SPECS: dict[str, tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]]] = {
    "status": ((), (), {}), "info": (("kind",), (), {"kind": "apk"}), "native_surface": ((), (), {}),
    "jni_bridge": (("program_id",), (), {}), "search": (("query", "kind"), ("query",), {"kind": "classes"}),
    "source": (("class_name", "method_name"), ("class_name",), {}),
    "xrefs": (("class_name", "method_name", "field_name"), ("class_name",), {}),
    "call_graph": (("class_name", "kind", "method_name"), ("class_name",), {"kind": "callers_chain"}),
    "resources": (("kind",), (), {"kind": "strings"}), "manifest": ((), (), {}), "attack_surface": ((), (), {}), "help": ((), (), {}),
}


def build_jadx_sandbox_api(plugin: JadxPlugin, file_store: Any | None = None, workspace: Any | None = None) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的同步 `jadx.*` 方法字典（统一后台事件循环，严格锁外执行）。"""
    def _run_sync(coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, _get_jadx_loop()).result()

    async def _sb_dispatch(*, args: Mapping[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        merged = dict(args["args"]) if isinstance(args, Mapping) and isinstance(args.get("args"), Mapping) else {}
        if isinstance(args, Mapping):
            merged.update({k: v for k, v in args.items() if k != "args"})
        return await _dispatch_jadx_action(plugin=plugin, file_store=file_store, workspace=workspace, args=merged or None, **kw)

    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_sync(_dispatch_jadx_action(plugin=plugin, file_store=file_store, workspace=workspace, action=action, **kwargs))

    def ensure(program_id: str | None = None, file_id: str | None = None, path: str | None = None, sha256: str | None = None, **kwargs: Any) -> dict[str, Any]:
        async def _do() -> dict[str, Any]:
            resolved = await asyncio.to_thread(_resolve_file_target, plugin=plugin, file_store=file_store, workspace=workspace, program_id=program_id, file_id=file_id, path=path, sha256=sha256)
            if not resolved.mount_path:
                if resolved.source_error:
                    available = _format_available_jadx_containers_hint(plugin, file_store)
                    raise ToolInputError(f"jadx.ensure 无法将 program_id 映射到源 APK（请确认程序来源于 APK 或改传 file_id / path{available}）")
                raise ToolInputError("jadx.ensure 必须提供 program_id、file_id 或 path")
            ensure_fn = getattr(plugin, "ensure_loaded", None)
            res = await ensure_fn(resolved.mount_path, sha256=resolved.sha256, timeout_seconds=kwargs.get("timeout_seconds")) if callable(ensure_fn) else await plugin.load_file(resolved.mount_path, sha256=resolved.sha256, mode=str(kwargs.get("mode", "replace")), timeout_seconds=kwargs.get("timeout_seconds"))
            for k, v in (("file_id", resolved.file_id), ("program_id", resolved.program_id)):
                if v:
                    res.setdefault(k, v)
            return res

        return _run_sync(_do())

    api = build_sandbox_api(run_on_loop=_run_sync, dispatcher=_sb_dispatch, fixed_kwargs={}, top_level_keys=_SANDBOX_TOP_KEYS, method_specs=_SANDBOX_SPECS)
    api.update({
        "ensure": ensure,
        "batch_source": lambda classes, **kw: _call("batch", kind="classes", args={**dict(kw.pop("args", None) or {}), "class_names": classes}, **kw),
        "batch_methods": lambda methods, **kw: _call("batch", kind="methods", args={**dict(kw.pop("args", None) or {}), "methods": methods}, **kw),
        "route": lambda route_path, params=None, **kw: _call("route", args={**dict(kw.pop("args", None) or {}), "route": route_path, **({"params": params} if params is not None else {})}, **kw),
    })
    return api


def register_jadx_plugin_tools(registry: ToolRegistry, *, plugin: JadxPlugin, file_store: Any | None = None, workspace: Any | None = None) -> None:
    """将可选 `jadx_analyze` 工具注册到 group='jadx'（仅显式启用时挂载）。"""
    async def jadx_analyze(
        action: str, program_id: str | None = None, file_id: str | None = None, path: str | None = None,
        sha256: str | None = None, query: str | None = None, kind: str | None = None, scope: str | None = None,
        class_name: str | None = None, method_name: str | None = None, method_signature: str | None = None,
        field_name: str | None = None, package: str | None = None, exclude: str | None = None,
        match_mode: str | None = None, smali: bool = False, include_snippet: bool = False,
        context_lines: int | None = None, chunk: int | None = None, offset: int | None = None,
        count: int | None = None, limit: int | None = None, min_length: int | None = None,
        mode: str | None = None, instance_id: str | None = None, timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_jadx_action(plugin=plugin, file_store=file_store, workspace=workspace, **{k: v for k, v in locals().items() if k in _DISPATCH_PARAM_NAMES})

    registry.register(
        ToolDefinition(
            name="jadx_analyze", group="jadx", scope="workspace", execution_lane="control",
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
            handler=jadx_analyze, annotations=_JADX_ANNOTATIONS,
        )
    )


__all__ = ["_ALLOWED_READONLY_ROUTES", "_dispatch_jadx_action", "_get_jadx_loop", "build_jadx_sandbox_api", "register_jadx_plugin_tools"]
