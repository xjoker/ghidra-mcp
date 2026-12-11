"""可选 `unidbg-sidecar` 隔离仿真插件工具注册（group="unidbg"，仅显式启用后挂载）。

支持 action：
- `unpack`：在隔离容器中执行 `.init_array` / `JNI_OnLoad` 脱壳与字符串/内存增量提取（支持 `open=True` 自动入库并打开）
- `call`：单次调用指定 native 导出函数 / JNI 方法 / 偏移地址
- `batch_oracle`：对同一目标函数批量喂入 `batch_args` 作为差分/明文预言机
- `dump`：执行并转储指定内存区间到共享 outbox（支持 `open=True` 自动入库为 `file_id` 并打开）
- `trace`：指令级 / 函数级轻量追踪（强制 Unicorn2 后端与 `max_insns` 上限）
- `rules`：按 `sha256` 或 `package_name` 读写声明式 JSON JNI/syscall stub 规则（零 Java 代码生成）
- `status`：探测全部已发现 worker 的健康状态、断路器与毒样本隔离统计
- `help`：返回工具参数说明与插件状态
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
import inspect
from pathlib import Path
from typing import Any

from mcp.types import ToolAnnotations

from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..unidbg_plugin import UnidbgPlugin

_EMULATE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
)

_UNIDBG_ACTIONS = frozenset(
    {"unpack", "call", "batch_oracle", "dump", "trace", "rules", "status", "help"}
)
_SUPPORTED_ARCHES = frozenset({"arm64", "arm32"})
_SUPPORTED_PLATFORMS = frozenset({"android", "ios"})
_RULES_OPS = frozenset({"get", "load", "save", "set", "delete", "list"})


def _run_coro_sync(coro: Any) -> Any:
    """在同步上下文（如 ghidra_exec 沙箱线程）中安全执行协程。"""

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _build_help_payload(plugin: UnidbgPlugin) -> dict[str, Any]:
    return {
        "tool": "unidbg_emulate",
        "status": plugin.stats(),
        "actions": {
            "unpack": {
                "required": ["target OR file_id OR program_id"],
                "optional": [
                    "arch(arm64|arm32)",
                    "platform(android|ios)",
                    "profile",
                    "apk_path",
                    "rules",
                    "auto_stub",
                    "limits",
                    "open",
                    "sha256",
                    "package_name",
                ],
                "summary": "在隔离 unidbg 容器中加载并脱壳，提取 .init_array/JNI_OnLoad 脏内存与解密字符串；open=True 时自动入库 outbox 产物。",
            },
            "call": {
                "required": ["(target OR file_id OR program_id)", "entry"],
                "optional": ["call_args", "arch", "platform", "profile", "apk_path", "rules", "auto_stub", "limits"],
                "summary": "调用指定 native 导出函数、JNI 方法或偏移地址并返回返回值与缺失 JNI 列表。",
            },
            "batch_oracle": {
                "required": ["(target OR file_id OR program_id)", "entry", "batch_args"],
                "optional": ["arch", "platform", "profile", "apk_path", "rules", "auto_stub", "limits"],
                "summary": "批量输入多组参数调用同一目标函数（适用于签名/加密预言机差分测试）。",
            },
            "dump": {
                "required": ["target OR file_id OR program_id"],
                "optional": ["entry", "call_args", "address", "size", "open", "arch", "platform", "profile", "rules", "limits"],
                "summary": "执行后将内存转储写入共享 outbox；自动通过 file_store.add_export 入库并返回 file_id（open=True 时可直接打开）。",
            },
            "trace": {
                "required": ["(target OR file_id OR program_id)", "entry"],
                "optional": ["call_args", "arch", "platform", "profile", "rules", "auto_stub", "limits(max_insns,timeout_ms)"],
                "summary": "启用 Unicorn2 后端执行带指令上限的轻量追踪。",
            },
            "rules": {
                "required": [],
                "optional": ["op(get|save|delete|list)", "key(sha256|package_name)", "rules", "merge"],
                "summary": "读写声明式 JSON JNI/syscall stub 规则库（零 Java 代码生成）。",
            },
            "status": {
                "required": [],
                "optional": [],
                "summary": "探测全部已发现 worker 的 /health 状态、断路器与毒样本隔离信息。",
            },
            "help": {
                "required": [],
                "optional": [],
                "summary": "返回 unidbg_emulate 参数说明与插件统计。",
            },
        },
    }


def _extract_dump_entries(result: Mapping[str, Any]) -> list[tuple[str, str]]:
    """从 sidecar 响应中提取待入库的 outbox 文件名列表，返回 [(relative_name, display_name)]。"""

    entries: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(raw_name: Any, preferred_name: Any = None) -> None:
        if not isinstance(raw_name, str) or not raw_name.strip():
            return
        rel = raw_name.strip()
        if rel in seen:
            return
        seen.add(rel)
        disp = (
            str(preferred_name).strip()
            if isinstance(preferred_name, str) and preferred_name.strip()
            else Path(rel).name
        )
        entries.append((rel, disp or "unidbg_dump.bin"))

    for key in ("dump_path", "dump_file", "outbox_file", "unpacked_file"):
        _add(result.get(key))

    for list_key in ("dump_paths", "dump_files", "dumps", "outbox_files", "unpacked_files"):
        raw_list = result.get(list_key)
        if not isinstance(raw_list, Sequence) or isinstance(raw_list, (str, bytes)):
            continue
        for item in raw_list:
            if isinstance(item, str):
                _add(item)
            elif isinstance(item, Mapping):
                _add(
                    item.get("dump_path")
                    or item.get("outbox_file")
                    or item.get("filename")
                    or item.get("file")
                    or item.get("path"),
                    preferred_name=item.get("name") or item.get("filename"),
                )
    return entries


def _ingest_outbox_files(
    plugin: UnidbgPlugin,
    file_store: Any | None,
    result: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """将 sidecar 写入共享 outbox 的脱壳/转储字节安全导入 FileStore，返回元数据列表。"""

    outbox_dir = plugin.config.outbox_dir
    if outbox_dir is None or file_store is None:
        return []
    entries = _extract_dump_entries(result)
    if not entries:
        return []

    outbox_root = outbox_dir.resolve()
    ingested: list[dict[str, Any]] = []
    for rel_name, display_name in entries:
        # 仅接受相对路径或单段文件名，防止路径穿越
        candidate = (outbox_root / Path(rel_name).name) if Path(rel_name).is_absolute() else (outbox_root / rel_name)
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(outbox_root) or not resolved.is_file():
            continue
        data = resolved.read_bytes()

        def _writer(stream: Any, payload: bytes = data) -> None:
            stream.write(payload)

        stored = file_store.add_export(display_name, _writer, kind="export")
        ingested.append(
            {
                "file_id": stored.file_id,
                "name": stored.name,
                "size_bytes": stored.size_bytes,
                "sha256": stored.sha256,
            }
        )
    return ingested


def _resolve_target_and_sha(
    *,
    plugin: UnidbgPlugin,
    workspace: Any,
    file_store: Any | None,
    target: str | None,
    file_id: str | None,
    program_id: str | None,
    sha256: str | None,
) -> tuple[str, str | None]:
    """解析 sidecar 侧的 target 路径与样本 sha256（无锁只读查询）。"""

    resolved_target = str(target or "").strip()
    resolved_sha = str(sha256 or "").strip().lower() or None

    if file_id and file_store is not None:
        stored = file_store.get(str(file_id).strip())
        if not resolved_sha:
            resolved_sha = stored.sha256
        if not resolved_target:
            mount = plugin.config.files_mount.rstrip("/")
            resolved_target = f"{mount}/{stored.file_id}/data/{stored.name}"

    if program_id and workspace is not None and (not resolved_target or not resolved_sha):
        resolved_pid = str(program_id).strip()
        resolver = getattr(workspace, "resolve_program_id", None)
        if callable(resolver):
            resolved_pid = str(resolver(resolved_pid))
        info_fn = getattr(workspace, "get_program_metadata", None) or getattr(
            workspace, "program_metadata", None
        )
        meta: Any = None
        if callable(info_fn):
            try:
                meta = info_fn(resolved_pid)
            except Exception:
                meta = None
        if isinstance(meta, Mapping):
            if not resolved_sha and isinstance(meta.get("sha256"), str):
                resolved_sha = meta["sha256"].strip().lower()
            if not resolved_target and isinstance(meta.get("file_id"), str) and file_store is not None:
                try:
                    stored = file_store.get(meta["file_id"])
                    mount = plugin.config.files_mount.rstrip("/")
                    resolved_target = f"{mount}/{stored.file_id}/data/{stored.name}"
                except Exception:
                    pass
            if not resolved_target and isinstance(meta.get("name"), str) and meta["name"].strip():
                mount = plugin.config.files_mount.rstrip("/")
                resolved_target = f"{mount}/{meta['name'].strip()}"

    if not resolved_target:
        raise ToolInputError("必须提供 target、file_id 或有效的 program_id")
    return resolved_target, resolved_sha


def _validate_arch_platform(arch: str, platform: str) -> tuple[str, str]:
    norm_arch = str(arch or "arm64").strip().lower()
    if norm_arch not in _SUPPORTED_ARCHES:
        value = norm_arch
        available = ", ".join(sorted(_SUPPORTED_ARCHES))
        raise ToolInputError(f"不支持的 arch '{value}'，可选：{available}")
    norm_platform = str(platform or "android").strip().lower()
    if norm_platform not in _SUPPORTED_PLATFORMS:
        value = norm_platform
        available = ", ".join(sorted(_SUPPORTED_PLATFORMS))
        raise ToolInputError(f"不支持的 platform '{value}'，可选：{available}")
    return norm_arch, norm_platform


def _build_job_spec(
    *,
    action: str,
    target: str,
    arch: str,
    platform: str,
    profile: str | None,
    apk_path: str | None,
    entry: str | None,
    call_args: Sequence[Any] | None,
    batch_args: Sequence[Any] | None,
    rules: Mapping[str, Any] | None,
    auto_stub: bool,
    limits: Mapping[str, Any] | None,
    extra: Mapping[str, Any],
    outbox_dir: Path | None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "action": action,
        "target": target,
        "arch": arch,
        "platform": platform,
        "profile": str(profile or ("generic_a10" if platform == "android" else "ios_default")).strip(),
        "auto_stub": bool(auto_stub),
    }
    if apk_path:
        spec["apk_path"] = str(apk_path).strip()
    if entry:
        spec["entry"] = str(entry).strip()
    if call_args is not None:
        spec["args"] = list(call_args)
    if batch_args is not None:
        spec["batch_args"] = list(batch_args)
    if isinstance(rules, Mapping) and rules:
        spec["rules"] = dict(rules)
    if isinstance(limits, Mapping) and limits:
        spec["limits"] = dict(limits)
    if outbox_dir is not None:
        spec["outbox_dir"] = "/outbox"
    for passthrough in ("address", "size", "module", "jni_class", "jni_method"):
        if passthrough in extra and extra[passthrough] is not None:
            spec[passthrough] = extra[passthrough]
    return spec


async def _maybe_open_ingested(
    *,
    open_flag: bool,
    ingested: list[dict[str, Any]],
    program_open: Callable[..., Any] | None,
) -> Any:
    if not open_flag or not ingested or program_open is None:
        return None
    first_file_id = ingested[0]["file_id"]
    if inspect.iscoroutinefunction(program_open):
        return await program_open(file_id=first_file_id)
    res = await asyncio.to_thread(program_open, file_id=first_file_id)
    if inspect.isawaitable(res):
        return await res
    return res


def _handle_rules_action(
    plugin: UnidbgPlugin,
    *,
    op: str | None,
    key: str | None,
    rules: Mapping[str, Any] | None,
    merge: bool = True,
) -> dict[str, Any]:
    eff_op = str(op or "").strip().lower()
    if not eff_op:
        if rules is not None:
            eff_op = "save"
        elif key:
            eff_op = "get"
        else:
            eff_op = "list"

    if eff_op not in _RULES_OPS:
        value = eff_op
        available = ", ".join(sorted(_RULES_OPS))
        raise ToolInputError(f"未知 rules 操作 '{value}'，可选：{available}")

    if eff_op == "list":
        keys = plugin.list_rules()
        return {"ok": True, "action": "rules", "op": "list", "keys": keys, "count": len(keys)}

    if not key or not str(key).strip():
        raise ToolInputError("rules 操作需要提供 key（sha256 或 package_name）")

    if eff_op in {"get", "load"}:
        loaded = plugin.load_rules(str(key))
        return {"ok": True, "action": "rules", "op": "get", "key": str(key).strip(), "rules": loaded}

    if eff_op in {"save", "set"}:
        if not isinstance(rules, Mapping):
            raise ToolInputError("rules save 操作必须提供 JSON 对象格式的 rules")
        saved = plugin.save_rule(str(key), rules, merge=merge)
        return {"ok": True, "action": "rules", "op": "save", "key": str(key).strip(), "rules": saved}

    deleted = plugin.delete_rule(str(key))
    return {"ok": True, "action": "rules", "op": "delete", "key": str(key).strip(), "deleted": deleted}


async def _dispatch_unidbg_action(
    *,
    plugin: UnidbgPlugin,
    workspace: Any,
    file_store: Any | None,
    program_open: Callable[..., Any] | None,
    action: str,
    target: str | None = None,
    file_id: str | None = None,
    program_id: str | None = None,
    entry: str | None = None,
    arch: str = "arm64",
    platform: str = "android",
    profile: str | None = None,
    apk_path: str | None = None,
    call_args: list[Any] | None = None,
    batch_args: list[Any] | None = None,
    rules: dict[str, Any] | None = None,
    auto_stub: bool = True,
    limits: dict[str, Any] | None = None,
    open: bool = False,
    sha256: str | None = None,
    package_name: str | None = None,
    timeout_seconds: float | None = None,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    act = str(action or "").strip().lower()
    if act not in _UNIDBG_ACTIONS:
        value = action
        available = ", ".join(sorted(_UNIDBG_ACTIONS))
        raise ToolInputError(f"未知 unidbg_emulate action '{value}'，可选：{available}")

    extra: dict[str, Any] = dict(args) if isinstance(args, Mapping) else {}

    if act == "help":
        return _build_help_payload(plugin)

    if act == "status":
        return await plugin.health_check()

    if act == "rules":
        key = extra.get("key") or sha256 or package_name
        rule_body = rules if rules is not None else extra.get("rules") or extra.get("rule")
        merge_flag = bool(extra.get("merge", True))
        return _handle_rules_action(
            plugin,
            op=extra.get("op"),
            key=str(key) if key is not None else None,
            rules=rule_body if isinstance(rule_body, Mapping) else None,
            merge=merge_flag,
        )

    eff_entry = entry or (str(extra["entry"]) if extra.get("entry") else None)
    eff_call_args = call_args if call_args is not None else extra.get("call_args")
    eff_batch_args = batch_args if batch_args is not None else extra.get("batch_args")
    eff_open = bool(open or extra.get("open", False))

    if act in {"call", "batch_oracle", "trace"} and not (eff_entry and str(eff_entry).strip()):
        raise ToolInputError("call / batch_oracle / trace 操作必须提供非空 entry（符号名、JNI 方法或偏移）")

    if act == "batch_oracle":
        if not isinstance(eff_batch_args, Sequence) or isinstance(eff_batch_args, (str, bytes)) or not eff_batch_args:
            raise ToolInputError("batch_oracle 操作必须提供非空 batch_args 参数列表")

    norm_arch, norm_platform = _validate_arch_platform(arch, platform)
    resolved_target, resolved_sha = _resolve_target_and_sha(
        plugin=plugin,
        workspace=workspace,
        file_store=file_store,
        target=target or (str(extra["target"]) if extra.get("target") else None),
        file_id=file_id or (str(extra["file_id"]) if extra.get("file_id") else None),
        program_id=program_id,
        sha256=sha256 or (str(extra["sha256"]) if extra.get("sha256") else None),
    )

    spec = _build_job_spec(
        action=act,
        target=resolved_target,
        arch=norm_arch,
        platform=norm_platform,
        profile=profile or (str(extra["profile"]) if extra.get("profile") else None),
        apk_path=apk_path or (str(extra["apk_path"]) if extra.get("apk_path") else None),
        entry=eff_entry,
        call_args=eff_call_args if isinstance(eff_call_args, Sequence) and not isinstance(eff_call_args, (str, bytes)) else None,
        batch_args=eff_batch_args if isinstance(eff_batch_args, Sequence) and not isinstance(eff_batch_args, (str, bytes)) else None,
        rules=rules if isinstance(rules, Mapping) else (extra.get("rules") if isinstance(extra.get("rules"), Mapping) else None),
        auto_stub=auto_stub,
        limits=limits if isinstance(limits, Mapping) else (extra.get("limits") if isinstance(extra.get("limits"), Mapping) else None),
        extra=extra,
        outbox_dir=plugin.config.outbox_dir,
    )

    # 严格锁外：此处绝不持有任何 ProgramLocks！
    result = await plugin.execute_job(
        spec,
        sha256=resolved_sha,
        package_name=package_name or (str(extra["package_name"]) if extra.get("package_name") else None),
        timeout_seconds=timeout_seconds,
    )

    if act in {"dump", "unpack"} and not result.get("quarantined"):
        ingested = await asyncio.to_thread(_ingest_outbox_files, plugin, file_store, result)
        if ingested:
            result["ingested_files"] = ingested
            result["file_id"] = ingested[0]["file_id"]
            opened = await _maybe_open_ingested(
                open_flag=eff_open,
                ingested=ingested,
                program_open=program_open,
            )
            if opened is not None:
                result["opened_program"] = opened
                if isinstance(opened, Mapping) and "program_id" in opened:
                    result["program_id"] = opened["program_id"]

    return result


def build_emu_sandbox_api(
    plugin: UnidbgPlugin,
    workspace: Any,
    *,
    file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None,
) -> dict[str, Callable[..., Any]]:
    """构造供 `ghidra_exec` 沙箱直接暴露的同步 `emu.*` 方法字典（严格锁外执行）。"""

    def _call(action: str, **kwargs: Any) -> dict[str, Any]:
        return _run_coro_sync(
            _dispatch_unidbg_action(
                plugin=plugin,
                workspace=workspace,
                file_store=file_store,
                program_open=program_open,
                action=action,
                **kwargs,
            )
        )

    def unpack(**kwargs: Any) -> dict[str, Any]:
        return _call("unpack", **kwargs)

    def call(**kwargs: Any) -> dict[str, Any]:
        return _call("call", **kwargs)

    def batch_oracle(**kwargs: Any) -> dict[str, Any]:
        return _call("batch_oracle", **kwargs)

    def dump(**kwargs: Any) -> dict[str, Any]:
        return _call("dump", **kwargs)

    def trace(**kwargs: Any) -> dict[str, Any]:
        return _call("trace", **kwargs)

    def rules(**kwargs: Any) -> dict[str, Any]:
        return _call("rules", **kwargs)

    def status() -> dict[str, Any]:
        return _call("status")

    def help_info() -> dict[str, Any]:
        return _call("help")

    return {
        "unpack": unpack,
        "call": call,
        "batch_oracle": batch_oracle,
        "dump": dump,
        "trace": trace,
        "rules": rules,
        "status": status,
        "help": help_info,
    }


def register_unidbg_plugin_tools(
    registry: ToolRegistry,
    workspace: Any,
    unidbg_plugin: UnidbgPlugin,
    *,
    file_store: Any | None = None,
    program_open: Callable[..., Any] | None = None,
    program_locks: Any | None = None,
    internal_registry: ToolRegistry | None = None,
    runner: Any | None = None,
) -> None:
    """将可选 `unidbg_emulate` 工具注册到 group='unidbg'（仅显式启用时挂载）。"""

    # program_locks / internal_registry / runner 保留参数位以与 triage 插件注册签名对齐；
    # unidbg_emulate 严格锁外执行，不持有 ProgramLocks。
    _ = (program_locks, internal_registry, runner)

    async def unidbg_emulate(
        action: str,
        target: str | None = None,
        file_id: str | None = None,
        program_id: str | None = None,
        entry: str | None = None,
        arch: str = "arm64",
        platform: str = "android",
        profile: str | None = None,
        apk_path: str | None = None,
        call_args: list[Any] | None = None,
        batch_args: list[Any] | None = None,
        rules: dict[str, Any] | None = None,
        auto_stub: bool = True,
        limits: dict[str, Any] | None = None,
        open: bool = False,
        sha256: str | None = None,
        package_name: str | None = None,
        timeout_seconds: float | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await _dispatch_unidbg_action(
            plugin=unidbg_plugin,
            workspace=workspace,
            file_store=file_store,
            program_open=program_open,
            action=action,
            target=target,
            file_id=file_id,
            program_id=program_id,
            entry=entry,
            arch=arch,
            platform=platform,
            profile=profile,
            apk_path=apk_path,
            call_args=call_args,
            batch_args=batch_args,
            rules=rules,
            auto_stub=auto_stub,
            limits=limits,
            open=open,
            sha256=sha256,
            package_name=package_name,
            timeout_seconds=timeout_seconds,
            args=args,
        )

    registry.register(
        ToolDefinition(
            name="unidbg_emulate",
            group="unidbg",
            scope="workspace",
            execution_lane="control",
            description=(
                "输入输出与副作用：可选隔离 unidbg 仿真侧车工具（通过 UDS/HTTP 调用无网容器池，严格锁外执行）；"
                "按 action 分发：unpack（执行 .init_array/JNI_OnLoad 脱壳并提取解密内存与字符串）、"
                "call（调用指定导出函数/JNI 方法/偏移）、batch_oracle（批量参数预言机）、"
                "dump（转储内存到共享 outbox 并自动入库返回 file_id，open=True 时自动打开）、"
                "trace（Unicorn2 指令上限追踪）、rules（按 sha256/package_name 持久化声明式 JSON JNI stub 规则）、"
                "status（探测 worker 池与断路器/隔离状态）、help（查看说明）。\n"
                "何时使用：静态反编译遇到加壳/加密字符串/复杂原生签名算法或需要动态验证函数输入输出时调用，"
                "亦可在 ghidra_exec 中直接调用 emu.* 沙箱接口。"
            ),
            handler=unidbg_emulate,
            annotations=_EMULATE_ANNOTATIONS,
        )
    )
