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
from dataclasses import dataclass
import inspect
from pathlib import Path
import struct
from typing import Any

from mcp.types import ToolAnnotations

from .. import archives
from ..archives import ArchiveError
from ..files import FileStoreError
from .navigation import ToolInputError
from ..registry import ToolDefinition, ToolRegistry
from ..unidbg_plugin import UnidbgPlugin

_EMULATE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
)

_UNIDBG_ACTIONS = frozenset(
    {"unpack", "call", "batch_oracle", "dump", "trace", "rules", "unquarantine", "status", "help"}
)
_SUPPORTED_ARCHES = frozenset({"arm64", "arm32"})
_SUPPORTED_PLATFORMS = frozenset({"android", "ios"})
_SUPPORTED_BACKENDS = frozenset({"dynarmic", "unicorn2"})
_RULES_OPS = frozenset({"get", "load", "save", "set", "delete", "list"})
_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES = 512 * 1024 * 1024
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2
_EM_ARM = 40
_EM_AARCH64 = 183
_CPU_TYPE_ARM64 = 0x0100000C
_MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"  # little-endian 64-bit Mach-O
_MH_CIGAM_64 = b"\xfe\xed\xfa\xcf"  # big-endian 64-bit Mach-O
_FAT_MAGIC = b"\xca\xfe\xba\xbe"  # big-endian 32-bit Fat Mach-O (shared magic with Java .class)
_FAT_CIGAM = b"\xbe\xba\xfe\xca"  # little-endian 32-bit Fat Mach-O
_FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"  # big-endian 64-bit Fat Mach-O
_FAT_CIGAM_64 = b"\xbf\xba\xfe\xca"  # little-endian 64-bit Fat Mach-O
_MAX_FAT_ARCH_SLICES = 20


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
                    "arch(auto|arm64|arm32)",
                    "platform(auto|android|ios)",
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
            "unquarantine": {
                "required": [],
                "optional": ["sha256", "args.all(bool)"],
                "summary": "手动解除指定 sha256 或全部样本的毒样本隔离状态。",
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
        try:
            data = resolved.read_bytes()
        except OSError:
            continue

        def _writer(stream: Any, payload: bytes = data) -> None:
            stream.write(payload)

        stored = file_store.add_export(display_name, _writer, kind="export")
        try:
            resolved.unlink(missing_ok=True)
        except OSError:
            pass
        ingested.append(
            {
                "file_id": stored.file_id,
                "name": stored.name,
                "size_bytes": stored.size_bytes,
                "sha256": stored.sha256,
            }
        )
    return ingested


@dataclass(frozen=True, slots=True)
class _ResolvedTarget:
    target: str
    sha256: str | None = None
    local_path: Path | None = None
    apk_path: str | None = None


def _sniff_binary_target(path: Path) -> tuple[str | None, str | None]:
    """轻量嗅探目标二进制头部（<4 KB），返回 `(arch, platform)`；无法识别时返回 `(None, None)`。"""

    try:
        with path.open("rb") as stream:
            head = stream.read(4096)
    except OSError:
        return None, None
    if len(head) < 4:
        return None, None

    magic = head[:4]
    if magic == _ELF_MAGIC:
        if len(head) < 20:
            return None, None
        ei_class = head[4]
        ei_data = head[5]
        if ei_data == _ELFDATA2LSB:
            endian = "<"
        elif ei_data == _ELFDATA2MSB:
            endian = ">"
        else:
            return None, None
        e_machine = struct.unpack(f"{endian}H", head[18:20])[0]
        if ei_class == _ELFCLASS32 and e_machine == _EM_ARM:
            return "arm32", "android"
        if ei_class == _ELFCLASS64 and e_machine == _EM_AARCH64:
            return "arm64", "android"
        return None, None

    if magic in (_MH_MAGIC_64, _MH_CIGAM_64):
        if len(head) < 8:
            return None, None
        endian = "<" if magic == _MH_MAGIC_64 else ">"
        cputype = struct.unpack(f"{endian}I", head[4:8])[0]
        if cputype == _CPU_TYPE_ARM64:
            return "arm64", "ios"
        return None, None

    if magic in (_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64):
        if len(head) < 8:
            return None, None
        endian = ">" if magic in (_FAT_MAGIC, _FAT_MAGIC_64) else "<"
        nfat_arch = struct.unpack(f"{endian}I", head[4:8])[0]
        # Java .class 同样以 0xCAFEBABE 开头，但 bytes[4:8] 为 class 版本号（如 0x00000034 = 52 > 20）
        if not (1 <= nfat_arch <= _MAX_FAT_ARCH_SLICES):
            return None, None
        entry_size = 32 if magic in (_FAT_MAGIC_64, _FAT_CIGAM_64) else 20
        for idx in range(nfat_arch):
            offset = 8 + idx * entry_size
            if offset + 4 > len(head):
                break
            slice_cputype = struct.unpack(f"{endian}I", head[offset : offset + 4])[0]
            if slice_cputype == _CPU_TYPE_ARM64:
                return "arm64", "ios"
        return None, None

    return None, None


def _lookup_program_source(
    workspace: Any,
    program_id: str,
) -> tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]:
    """按 program_id（含前缀）依次查询已打开会话、可恢复会话清单与元数据钩子。"""

    raw_pid = program_id.strip()
    if not raw_pid:
        return None, None

    resolved_pid = raw_pid
    resolver = getattr(workspace, "resolve_program_id", None)
    if callable(resolver):
        try:
            resolved_pid = str(resolver(raw_pid, include_restorable=True))
        except TypeError:
            try:
                resolved_pid = str(resolver(raw_pid))
            except Exception:
                resolved_pid = raw_pid
        except Exception:
            resolved_pid = raw_pid

    # 1. 优先查询已打开会话
    source_of = getattr(workspace, "source_of", None)
    if callable(source_of):
        try:
            src = source_of(resolved_pid)
        except Exception:
            src = None
        if isinstance(src, Mapping):
            return src, None

    # 2. 查询全部会话（含磁盘上尚未打开的 restorable 清单）
    for list_attr in ("list_open", "list_programs"):
        list_fn = getattr(workspace, list_attr, None)
        if not callable(list_fn):
            continue
        try:
            entries = list_fn(include_restorable=True)
        except TypeError:
            try:
                entries = list_fn()
            except Exception:
                continue
        except Exception:
            continue
        if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
            continue

        exact_match: Mapping[str, Any] | None = None
        prefix_matches: list[Mapping[str, Any]] = []
        for item in entries:
            if not isinstance(item, Mapping):
                continue
            item_pid = str(item.get("program_id") or "").strip()
            if not item_pid:
                continue
            if item_pid == resolved_pid or item_pid == raw_pid:
                exact_match = item
                break
            if item_pid.startswith(raw_pid):
                prefix_matches.append(item)

        matched = exact_match or (prefix_matches[0] if len(prefix_matches) == 1 else None)
        if matched is not None:
            src = matched.get("source") if isinstance(matched.get("source"), Mapping) else None
            return src, matched

    # 3. 兼容自定义 / mock workspace 的元数据查询接口
    info_fn = getattr(workspace, "get_program_metadata", None) or getattr(
        workspace, "program_metadata", None
    )
    if callable(info_fn):
        try:
            meta = info_fn(resolved_pid)
        except Exception:
            meta = None
        if isinstance(meta, Mapping):
            src = meta.get("source") if isinstance(meta.get("source"), Mapping) else None
            return src, meta

    return None, None


def _extract_archive_member(file_store: Any, parent: Any, member: str) -> Any:
    """将归档（APK/ZIP/IPA 等）内的成员安全提取并缓存在 FileStore 中，供 sidecar /files 挂载读取。"""

    find_extracted = getattr(file_store, "find_extracted", None)
    if callable(find_extracted):
        existing = find_extracted(parent.file_id, member)
        if existing is not None:
            return existing
    try:
        extracted = archives.extract(
            file_store,
            parent,
            [member],
            max_bytes=_MAX_ARCHIVE_MEMBER_EXTRACT_BYTES,
        )
    except ArchiveError as exc:
        raise ToolInputError(f"无法提取归档成员 '{member}'") from exc
    if not extracted:
        raise ToolInputError(f"无法提取归档成员 '{member}'")
    return extracted[0].stored


def _resolve_local_target_path(
    *,
    resolved_target: str,
    mount: str,
    file_store: Any | None,
) -> Path | None:
    """尝试将 sidecar 目标路径映射回宿主机可读路径以执行头部嗅探。"""

    if not resolved_target:
        return None
    prefix = f"{mount}/"
    if resolved_target.startswith(prefix) and file_store is not None and hasattr(file_store, "root"):
        rel = resolved_target[len(prefix) :]
        if rel:
            try:
                store_root = Path(file_store.root).resolve()
                candidate = (store_root / rel).resolve()
                if candidate.is_relative_to(store_root) and candidate.is_file():
                    return candidate
            except OSError:
                pass
    try:
        direct = Path(resolved_target)
        if direct.is_file():
            return direct
    except OSError:
        pass
    return None


def _resolve_target_and_sha(
    *,
    plugin: UnidbgPlugin,
    workspace: Any,
    file_store: Any | None,
    target: str | None,
    file_id: str | None,
    program_id: str | None,
    sha256: str | None,
    apk_path: str | None = None,
    member: str | None = None,
) -> _ResolvedTarget:
    """解析 sidecar 侧的 target 路径、样本 sha256、宿主机路径与自动推导的 apk_path（无锁只读/幂等提取）。"""

    mount = plugin.config.files_mount.rstrip("/")
    resolved_target = str(target or "").strip()
    resolved_sha = str(sha256 or "").strip().lower() or None
    resolved_apk_path = str(apk_path or "").strip() or None
    local_path: Path | None = None

    def _mount_path(stored: Any) -> str:
        return f"{mount}/{stored.file_id}/data/{stored.name}"

    def _blob_path(stored_file_id: str) -> Path | None:
        if file_store is None:
            return None
        blob_fn = getattr(file_store, "blob_path", None)
        if not callable(blob_fn):
            return None
        try:
            candidate = Path(blob_fn(stored_file_id))
            return candidate if candidate.is_file() else None
        except Exception:
            return None

    def _resolve_from_file_id(
        fid: str,
        mem: str | None,
    ) -> tuple[str, str | None, Path | None, str | None]:
        stored = file_store.get(fid.strip())
        if mem:
            inferred_apk = _mount_path(stored)
            extracted = _extract_archive_member(file_store, stored, mem)
            return (
                _mount_path(extracted),
                extracted.sha256,
                _blob_path(extracted.file_id),
                inferred_apk,
            )
        inferred_apk: str | None = None
        parent_id = getattr(stored, "parent_file_id", None)
        if isinstance(parent_id, str) and parent_id.strip():
            try:
                parent = file_store.get(parent_id)
                if getattr(getattr(parent, "format", None), "archive", False):
                    inferred_apk = _mount_path(parent)
            except Exception:
                pass
        return (
            _mount_path(stored),
            stored.sha256,
            _blob_path(stored.file_id),
            inferred_apk,
        )

    norm_member = str(member).strip() if isinstance(member, str) and member.strip() else None

    if file_id and file_store is not None:
        fid_target, fid_sha, fid_local, fid_apk = _resolve_from_file_id(str(file_id), norm_member)
        if resolved_target:
            same_target = resolved_target == fid_target
            if not same_target and fid_local is not None:
                explicit_local = _resolve_local_target_path(
                    resolved_target=resolved_target,
                    mount=mount,
                    file_store=file_store,
                )
                if explicit_local is not None:
                    try:
                        same_target = explicit_local.resolve() == fid_local.resolve()
                    except OSError:
                        same_target = False
            if not same_target:
                raise ToolInputError(
                    "同时传入的 target 与 file_id 指向不同文件，请仅传入其中之一或确保两者一致"
                )
        if not resolved_sha and fid_sha:
            resolved_sha = fid_sha
        if not resolved_target:
            resolved_target = fid_target
        if local_path is None and fid_local is not None:
            local_path = fid_local
        if not resolved_apk_path and fid_apk:
            resolved_apk_path = fid_apk

    if program_id and workspace is not None and (not resolved_target or not resolved_sha or local_path is None):
        source, meta = _lookup_program_source(workspace, str(program_id))
        if isinstance(meta, Mapping) and not resolved_sha and isinstance(meta.get("sha256"), str):
            resolved_sha = meta["sha256"].strip().lower() or None

        src_file_id = (
            source.get("file_id")
            if isinstance(source, Mapping) and isinstance(source.get("file_id"), str)
            else (meta.get("file_id") if isinstance(meta, Mapping) and isinstance(meta.get("file_id"), str) else None)
        )
        src_member_raw = (
            source.get("member")
            if isinstance(source, Mapping) and isinstance(source.get("member"), str)
            else (meta.get("member") if isinstance(meta, Mapping) and isinstance(meta.get("member"), str) else None)
        )
        src_member = src_member_raw.strip() if isinstance(src_member_raw, str) and src_member_raw.strip() else None

        if src_file_id and file_store is not None:
            try:
                fid_target, fid_sha, fid_local, fid_apk = _resolve_from_file_id(src_file_id, src_member)
            except FileStoreError as exc:
                raise ToolInputError(
                    f"无法从文件存储解析 program_id='{program_id}' 对应的源文件"
                ) from exc
            if not resolved_sha and fid_sha:
                resolved_sha = fid_sha
            if not resolved_target:
                resolved_target = fid_target
            if local_path is None and fid_local is not None:
                local_path = fid_local
            if not resolved_apk_path and fid_apk:
                resolved_apk_path = fid_apk
        elif isinstance(source, Mapping) and isinstance(source.get("binary_path"), str) and source["binary_path"].strip():
            binary_path = source["binary_path"].strip()
            if not resolved_target:
                resolved_target = binary_path
            if local_path is None:
                candidate = Path(binary_path)
                if candidate.is_file():
                    local_path = candidate
        elif not resolved_target and isinstance(meta, Mapping) and isinstance(meta.get("name"), str) and meta["name"].strip():
            resolved_target = f"{mount}/{meta['name'].strip()}"

    if not resolved_target:
        raise ToolInputError("必须提供 target、file_id 或有效的 program_id")

    if local_path is None:
        local_path = _resolve_local_target_path(
            resolved_target=resolved_target,
            mount=mount,
            file_store=file_store,
        )

    return _ResolvedTarget(
        target=resolved_target,
        sha256=resolved_sha,
        local_path=local_path,
        apk_path=resolved_apk_path,
    )


def _parse_requested_arch_platform(
    arch: str | None,
    platform: str | None,
) -> tuple[str | None, str | None]:
    """校验并规范化调用方请求的 arch / platform；省略、None 或 'auto' 返回 None 表示自动嗅探。"""

    raw_arch = str(arch or "").strip().lower()
    if not raw_arch or raw_arch == "auto":
        requested_arch: str | None = None
    elif raw_arch in _SUPPORTED_ARCHES:
        requested_arch = raw_arch
    else:
        available = ", ".join(sorted(_SUPPORTED_ARCHES | {"auto"}))
        raise ToolInputError(f"不支持的 arch，可选：{available}")

    raw_platform = str(platform or "").strip().lower()
    if not raw_platform or raw_platform == "auto":
        requested_platform: str | None = None
    elif raw_platform in _SUPPORTED_PLATFORMS:
        requested_platform = raw_platform
    else:
        available = ", ".join(sorted(_SUPPORTED_PLATFORMS | {"auto"}))
        raise ToolInputError(f"不支持的 platform，可选：{available}")

    return requested_arch, requested_platform


def _resolve_arch_platform(
    *,
    requested_arch: str | None,
    requested_platform: str | None,
    local_path: Path | None,
) -> tuple[str, str, dict[str, str] | None, dict[str, str] | None]:
    """结合二进制头嗅探解析最终 (arch, platform) 及可能发生的自动纠偏记录。"""

    detected_arch, detected_platform = (
        _sniff_binary_target(local_path) if local_path is not None else (None, None)
    )

    arch_auto_corrected: dict[str, str] | None = None
    if requested_arch is None:
        eff_arch = detected_arch or "arm64"
    elif detected_arch is not None and detected_arch != requested_arch:
        eff_arch = detected_arch
        arch_auto_corrected = {"requested": requested_arch, "detected": detected_arch}
    else:
        eff_arch = requested_arch

    platform_auto_corrected: dict[str, str] | None = None
    if requested_platform is None:
        eff_platform = detected_platform or "android"
    elif detected_platform is not None and detected_platform != requested_platform:
        eff_platform = detected_platform
        platform_auto_corrected = {"requested": requested_platform, "detected": detected_platform}
    else:
        eff_platform = requested_platform

    return eff_arch, eff_platform, arch_auto_corrected, platform_auto_corrected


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
    raw_backend = extra.get("backend")
    if raw_backend is not None and str(raw_backend).strip():
        norm_backend = str(raw_backend).strip().lower()
        if norm_backend not in _SUPPORTED_BACKENDS:
            available = ", ".join(sorted(_SUPPORTED_BACKENDS))
            raise ToolInputError(f"不支持的 backend，可选：{available}")
        spec["backend"] = norm_backend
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
    arch: str | None = "auto",
    platform: str | None = "auto",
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

    if act == "unquarantine":
        clear_all = bool(extra.get("all", False))
        eff_sha = sha256 or (str(extra["sha256"]) if extra.get("sha256") else None)
        if eff_sha and str(eff_sha).strip():
            return plugin.unquarantine(str(eff_sha))
        if clear_all:
            return plugin.unquarantine(None)
        raise ToolInputError("unquarantine 操作需要提供 sha256 或 args={'all': True}")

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

    raw_arch_input = arch
    if (not raw_arch_input or str(raw_arch_input).strip().lower() == "auto") and extra.get("arch"):
        raw_arch_input = str(extra["arch"])
    raw_platform_input = platform
    if (not raw_platform_input or str(raw_platform_input).strip().lower() == "auto") and extra.get("platform"):
        raw_platform_input = str(extra["platform"])

    requested_arch, requested_platform = _parse_requested_arch_platform(
        raw_arch_input,
        raw_platform_input,
    )
    resolved = await asyncio.to_thread(
        _resolve_target_and_sha,
        plugin=plugin,
        workspace=workspace,
        file_store=file_store,
        target=target or (str(extra["target"]) if extra.get("target") else None),
        file_id=file_id or (str(extra["file_id"]) if extra.get("file_id") else None),
        program_id=program_id,
        sha256=sha256 or (str(extra["sha256"]) if extra.get("sha256") else None),
        apk_path=apk_path or (str(extra["apk_path"]) if extra.get("apk_path") else None),
        member=str(extra["member"]) if extra.get("member") else None,
    )
    norm_arch, norm_platform, arch_auto_corrected, platform_auto_corrected = _resolve_arch_platform(
        requested_arch=requested_arch,
        requested_platform=requested_platform,
        local_path=resolved.local_path,
    )

    spec = _build_job_spec(
        action=act,
        target=resolved.target,
        arch=norm_arch,
        platform=norm_platform,
        profile=profile or (str(extra["profile"]) if extra.get("profile") else None),
        apk_path=resolved.apk_path,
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
        sha256=resolved.sha256,
        package_name=package_name or (str(extra["package_name"]) if extra.get("package_name") else None),
        timeout_seconds=timeout_seconds,
    )
    if arch_auto_corrected is not None:
        result["arch_auto_corrected"] = arch_auto_corrected
    if platform_auto_corrected is not None:
        result["platform_auto_corrected"] = platform_auto_corrected

    ingest_on_error = bool(extra.get("ingest_on_error", False))
    status_lower = str(result.get("status") or "").strip().lower()
    job_succeeded = bool(result.get("ok")) and status_lower not in {
        "timeout",
        "quarantined",
        "crash",
        "segfault",
        "sigsegv",
        "worker_crash",
        "oom",
        "client_error",
    }
    if act in {"dump", "unpack"} and not result.get("quarantined") and (job_succeeded or ingest_on_error):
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
        arch: str | None = "auto",
        platform: str | None = "auto",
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
                "unquarantine（解除指定 sha256 或全部毒样本隔离）、"
                "status（探测 worker 池与断路器/隔离状态）、help（查看说明）。\n"
                "何时使用：静态反编译遇到加壳/加密字符串/复杂原生签名算法或需要动态验证函数输入输出时调用，"
                "亦可在 ghidra_exec 中直接调用 emu.* 沙箱接口。"
            ),
            handler=unidbg_emulate,
            annotations=_EMULATE_ANNOTATIONS,
        )
    )
