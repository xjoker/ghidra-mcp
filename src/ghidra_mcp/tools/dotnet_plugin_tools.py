"""DotNetMCP facade and sandbox actions."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from functools import partial, wraps
from pathlib import PurePosixPath
import re
from typing import Any

from ..analysis_jobs import ProgramBusyError
from ..dotnet_plugin import DotNetBusyError, DotNetError, DotNetNotFoundError, DotNetPlugin
from ..files import FileStore, FileStoreError, parse_sha256
from ..registry import ToolRegistry
from ..runtime import ProgramWorkspace, WorkspaceError
from ..server import InternalToolRunner
from ._plugin_common import register_plugin_tool, resolve_mount_file_path
from .navigation import ToolInputError

_MEMBER = {"type_name": None, "method_name": None, "member_id": None}
_PAGING = {"limit": 100, "offset": 0}
_ACTION_FIELDS: dict[str, dict[str, Any]] = {
    "status": {}, "help": {}, "load": {}, "triage": {},
    "outline": {"namespace_prefix": None, **_PAGING},
    "decompile": {**_MEMBER, "language": "csharp", "max_chars": 24_000},
    "search": {"kind": "all", "query": None, **_PAGING},
    "xrefs": {**_MEMBER, "direction": "both", "limit": 100},
    "call_graph": {**_MEMBER, "direction": "both", "max_depth": 3, "max_nodes": 100},
    "obfuscation": {}, "pinvoke": {}, "pinvoke_bridge": {},
}
_CHOICES = {"kind": {"types", "methods", "strings", "il", "all"}, "language": {"csharp", "il"}, "direction": {"callers", "callees", "both"}}
_NATIVE_SUFFIX = re.compile(r"\.dll$|\.so(?:\.[0-9]+)*$", re.IGNORECASE)
_STDCALL = re.compile(r"@\d+$")


def _payload(action: str, supplied: dict[str, Any]) -> dict[str, Any]:
    fields = _ACTION_FIELDS[action]
    if supplied.keys() - fields.keys():
        raise ToolInputError("参数不适用于当前 dotnet_analyze action，请查看 help")
    payload = {k: supplied.get(k, default) for k, default in fields.items()}
    for key, value in payload.items():
        if isinstance(fields[key], int):
            if type(value) is not int or value < (0 if key == "offset" else 1):
                raise ToolInputError("分析计数参数必须为正整数，offset 可以为 0")
        elif value is not None and not isinstance(value, str):
            raise ToolInputError("分析文本参数必须为字符串")
        if key in _CHOICES and value not in _CHOICES[key]:
            raise ToolInputError("kind、language 或 direction 超出支持范围，请查看 help")
    if action == "search" and not (payload["query"] or "").strip():
        raise ToolInputError("search 必须提供非空 query")
    if "member_id" in fields and not any((payload[k] or "").strip() for k in _MEMBER):
        raise ToolInputError("请提供 member_id、type_name 或 method_name")
    return {k: v for k, v in payload.items() if v is not None}


def _resolve_target(
    plugin: DotNetPlugin, file_store: FileStore | None, workspace: ProgramWorkspace,
    program_id: str | None, file_id: str | None, path: str | None, sha256: str | None, assembly_id: str | None,
) -> tuple[str | None, str | None]:
    if any(v is not None and not isinstance(v, str) for v in (program_id, file_id, path, sha256, assembly_id)):
        raise ToolInputError("程序集目标参数必须为字符串")
    if sum(v is not None for v in (program_id, file_id, path)) > 1:
        raise ToolInputError("program_id、file_id 和 path 请只提供一项")
    try:
        expected = parse_sha256(sha256) if sha256 is not None else None
        assembly_sha = parse_sha256(assembly_id) if assembly_id is not None else None
    except FileStoreError as error:
        raise ToolInputError("sha256 和 assembly_id 必须是 64 位十六进制摘要") from error
    if expected and assembly_sha and expected != assembly_sha:
        raise ToolInputError("sha256 与 assembly_id 不一致")
    expected = expected or assembly_sha
    if path is not None:
        return resolve_mount_file_path(plugin=plugin, file_store=file_store, mount_path=path), expected
    if program_id is None and file_id is None:
        return None, expected
    if file_store is None:
        raise ToolInputError("当前服务没有配置文件存储")
    member = None
    if program_id is not None:
        try:
            source = workspace.source_of(program_id)
        except WorkspaceError as error:
            raise ToolInputError("程序会话不存在") from error
        if not source or not source.get("file_id"):
            raise ToolInputError("程序没有关联的存储文件，请上传程序集后使用 file_id")
        file_id, member = str(source["file_id"]), source.get("member")
    try:
        stored = file_store.find_extracted(file_id, member) if isinstance(member, str) else file_store.get(file_id)
    except (FileStoreError, OSError) as error:
        raise ToolInputError("无法读取已存储的程序集文件") from error
    if stored is None:
        raise ToolInputError("程序关联的已提取文件不存在")
    if expected is not None and expected != stored.sha256:
        raise ToolInputError("指定的程序集摘要与已存储文件不一致")
    return str(PurePosixPath(plugin.config.files_mount) / stored.file_id / "data" / stored.name), stored.sha256


def _basename(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _library_match(requested: str, filename: str) -> str | None:
    requested, windows = _basename(requested), filename.lower().endswith(".dll")
    if windows:
        requested, filename = requested.casefold(), filename.casefold()
    if requested == filename:
        return "exact"
    if _NATIVE_SUFFIX.search(requested) and windows != requested.lower().endswith(".dll"):
        return None
    req_base, file_base = _NATIVE_SUFFIX.sub("", requested), _NATIVE_SUFFIX.sub("", filename)
    if not windows:
        req_base, file_base = req_base.removeprefix("lib"), file_base.removeprefix("lib")
    return "fuzzy" if req_base and req_base == file_base else None


def _entry_match(requested: str, exported: str, *, windows: bool) -> str | None:
    if requested == exported:
        return "exact"
    if windows:
        undec = _STDCALL.sub("", exported).removeprefix("_").removeprefix("@")
        if requested in {undec, undec.removesuffix("A"), undec.removesuffix("W")} or (requested.startswith("#") and exported.casefold() == f"ordinal_{requested[1:]}"):
            return "fuzzy"
    elif requested == exported.split("@", 1)[0]:
        return "fuzzy"
    return None


def _bridge(imports: list[dict[str, Any]], workspace: ProgramWorkspace, runner: InternalToolRunner) -> dict[str, Any]:
    native_programs = []
    for row in workspace.list_open():
        name = _basename(row["name"])
        if _NATIVE_SUFFIX.search(name) is None:
            continue
        program_id, exports = row["program_id"], []
        try:
            while True:
                page = runner.run_sync("imports_exports_list", {"program_id": program_id, "kind": "exports", "offset": len(exports), "limit": 1000})
                exports.extend(page)
                if len(page) < 1000:
                    break
        except (ProgramBusyError, WorkspaceError):
            continue
        native_programs.append((program_id, name, exports))

    matched, unmatched = [], []
    for item in imports:
        exact, fuzzy = [], []
        library, entry = item.get("dll"), item.get("entry_point")
        if isinstance(library, str) and isinstance(entry, str) and entry:
            for program_id, name, exports in native_programs:
                if (lib_m := _library_match(library, name)) is None:
                    continue
                is_win = name.lower().endswith(".dll")
                for export in exports:
                    if (symbol := export["name"]) is None or (m := _entry_match(entry, symbol, windows=is_win)) is None:
                        continue
                    is_exact = lib_m == m == "exact"
                    (exact if is_exact else fuzzy).append({"program_id": program_id, "program_name": name, "address": export["address"], "name": symbol, "match": "exact" if is_exact else "fuzzy"})
        (matched if (exact or fuzzy) else unmatched).append({**item, "matches": exact or fuzzy} if (exact or fuzzy) else item)
    return {"matched": matched, "unmatched": unmatched, "native_programs_checked": len(native_programs)}


class DotNetActions:
    def __init__(self, plugin: DotNetPlugin, file_store: FileStore | None, workspace: ProgramWorkspace, runner: InternalToolRunner) -> None:
        self.plugin, self.file_store, self.workspace, self.runner = plugin, file_store, workspace, runner

    def dispatch(
        self, action: str, program_id: str | None = None, file_id: str | None = None, path: str | None = None,
        sha256: str | None = None, assembly_id: str | None = None, namespace_prefix: str | None = None,
        type_name: str | None = None, method_name: str | None = None, member_id: str | None = None,
        language: str | None = None, max_chars: int | None = None, kind: str | None = None,
        query: str | None = None, direction: str | None = None, limit: int | None = None,
        offset: int | None = None, max_depth: int | None = None, max_nodes: int | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(action, str) or (args is not None and not isinstance(args, dict)):
            raise ToolInputError("action 必须为字符串，args 必须为对象")
        action = action.strip().lower()
        if action not in _ACTION_FIELDS:
            raise ToolInputError("不支持的 dotnet_analyze action，请查看 help")
        if action == "help":
            return {"tool": "dotnet_analyze", "target": "file_id、program_id、path 或已加载的 sha256（assembly_id）", "actions": {n: dict(f) for n, f in _ACTION_FIELDS.items()}, "choices": {k: sorted(v) for k, v in _CHOICES.items()}}
        try:
            if action == "status":
                return {"ok": True, **self.plugin.health_check()}
            supplied = {k: v for k, v in (("namespace_prefix", namespace_prefix), ("type_name", type_name), ("method_name", method_name), ("member_id", member_id), ("language", language), ("max_chars", max_chars), ("kind", kind), ("query", query), ("direction", direction), ("limit", limit), ("offset", offset), ("max_depth", max_depth), ("max_nodes", max_nodes)) if v is not None}
            payload = _payload(action, {**(args or {}), **supplied})
            mount_path, identity = _resolve_target(self.plugin, self.file_store, self.workspace, program_id, file_id, path, sha256, assembly_id)
            if action == "load" or identity is None:
                if mount_path is None:
                    raise ToolInputError("请提供 program_id、file_id 或共享挂载路径")
                loaded = self.plugin.load(mount_path, identity)
                if action == "load":
                    return loaded
                identity = loaded["id"]
            result = self.plugin.analyze("pinvoke" if action == "pinvoke_bridge" else action, identity, payload, path=mount_path)
        except DotNetBusyError as error:
            raise ToolInputError("DotNetMCP 侧车繁忙，请稍后重试") from error
        except DotNetNotFoundError as error:
            raise ToolInputError("DotNetMCP 找不到程序集或目标成员") from error
        except DotNetError as error:
            raise ToolInputError("DotNetMCP 请求未完成，请检查侧车状态、鉴权配置或分析参数") from error
        if action == "pinvoke_bridge":
            imports = result.get("imports")
            if not isinstance(imports, list) or not all(isinstance(row, dict) for row in imports):
                raise ToolInputError("DotNetMCP 返回了无效的 P/Invoke 导入列表")
            return _bridge(imports, self.workspace, self.runner)
        return result

    def sandbox_api(self) -> dict[str, Callable[..., Any]]:
        return {action: partial(self.dispatch, action) for action in _ACTION_FIELDS}


def register_dotnet_plugin_tools(registry: ToolRegistry, actions: DotNetActions) -> None:
    @wraps(actions.dispatch)
    async def dotnet_analyze(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return await asyncio.to_thread(actions.dispatch, *args, **kwargs)

    register_plugin_tool(
        registry, name="dotnet_analyze", group="dotnet", handler=dotnet_analyze,
        description=(
            "输入输出与副作用：以 file_id、program_id、共享挂载路径或 SHA-256 指定程序集。"
            "支持 status、help、load、triage、outline、decompile、search、xrefs、call_graph、"
            "obfuscation、pinvoke 和 pinvoke_bridge。返回分析结果，侧车可加载并缓存程序集。\n"
            "何时使用：分析 CLR 程序集或将 P/Invoke 声明关联到工作区的原生库导出。"
        ),
    )
