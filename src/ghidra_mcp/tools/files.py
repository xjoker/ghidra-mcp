"""文件传输票据工具：字节只走普通 HTTP，MCP 只签发票据。"""
from datetime import datetime, timezone
from pathlib import Path
import shlex
from typing import Any, get_args

from mcp.types import ToolAnnotations

from .. import apk, archives, dyld, ext_archives, formats, ipa, macho, macos_app
from ..files import FileKind, FileStoreError, FileTransfer, StoredFile, Ticket, parse_file_id, parse_sha256, sanitize_name
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError

_KINDS = frozenset(get_args(FileKind))
_MAX_BUNDLE_MEMBERS = 10_000
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_WRITE_ONCE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
_WRITE_IDEMP = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
_FORMAT_HINTS = {
    "ipa": "IPA 不能整体打开：program(action='open', args={'member': <members 中的路径>})，主可执行文件见 ipa.main_executable",
    "apk": "apk_inspect 看清单、组件与签名；program_open(file_id) 经 Ghidra 的 ApkLoader 打开 DEX 代码；原生库用 member=<native_libraries 中的路径>，再用 elf_info 与 jni_natives",
    "aab": "AAB 的清单是 protobuf，apk_inspect 读不了；原生库直接 program_open(file_id, member=<native_libraries 中的路径>)，jni_natives 会读同一 AAB 里各模块的 dex/classes*.dex",
    "apk_set": "APK 合集：先 archive_extract(file_id, [<apks 中的 base.apk 与目标 ABI 的拆分>])，再对取出的 APK 用 apk_inspect，或 program_open(<拆分的 file_id>, member=lib/<abi>/<库>.so)；jni_natives 会读合集里所有 APK 的 DEX",
    "dyld_cache": "先 dyld_cache_images 传齐子缓存，再 program_open(file_id, dyld_image=<安装路径>)",
    "gzf": "Ghidra 打包文件（program_export format=gzf 所得）：program_open(file_id) 恢复项目与分析结果；文件名须以 .gzf 结尾",
}

def _page_bounds(offset: int, limit: int, maximum: int) -> None:
    if offset < 0:
        raise ToolInputError("offset 不得小于 0")
    if not 1 <= limit <= maximum:
        raise ToolInputError(f"limit 必须在 1 到 {maximum} 之间")

def _page(items: list[Any], offset: int, limit: int, key: str) -> dict[str, Any]:
    end = offset + limit
    return {"total": len(items), "offset": offset, "next_offset": end if end < len(items) else None, key: items[offset:end]}

def _hint(stored: StoredFile) -> str:
    d = stored.format
    if d.format in _FORMAT_HINTS:
        return _FORMAT_HINTS[d.format]
    if d.archive:
        return "program_open(file_id, member=<members 中的路径>)，或 archive_extract 取出成员"
    if d.format == "macho_fat":
        return f"program_open(file_id, fat_arch=<{'|'.join(d.archs)}>)"
    if d.loadable:
        return "program_open(file_id)；要换加载器或语言先看 program_loaders"
    return "未识别的格式：用 program_loaders 查看 Ghidra 的候选，原始镜像用 loader=BinaryLoader、language_id 与 base_address 打开"

def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def _inspect_asar(blob: Path, stored: StoredFile) -> dict[str, Any] | None:
    try:
        inspection, _ = ext_archives._inspect_asar_path(blob, max_bytes=ext_archives.DEFAULT_MAX_BYTES)
    except archives.ArchiveError:
        return None
    entries = sorted(inspection.entries, key=lambda e: e.path)
    shown = entries[:_MAX_BUNDLE_MEMBERS]
    return {
        "bundle_type": "asar", "file_id": stored.file_id, "name": stored.name,
        "total_members": len(shown), "truncated": len(entries) > _MAX_BUNDLE_MEMBERS,
        "members": [{"path": e.path, "size": e.size_bytes, "unpacked": False} for e in shown],
    }

def _inspect_pyinstaller(blob: Path, stored: StoredFile) -> dict[str, Any] | None:
    try:
        with blob.open("rb") as s:
            _, _, _, pyver = ext_archives._locate_pyinstaller_cookie(s, blob.stat().st_size)
        inspection, _ = ext_archives._inspect_pyinstaller_path(blob, max_bytes=ext_archives.DEFAULT_MAX_BYTES)
    except (archives.ArchiveError, OSError):
        return None
    shown = inspection.entries[:_MAX_BUNDLE_MEMBERS]
    return {
        "bundle_type": "pyinstaller", "file_id": stored.file_id, "name": stored.name, "pyver": pyver,
        "total_members": len(shown), "truncated": len(inspection.entries) > _MAX_BUNDLE_MEMBERS,
        "members": [{"path": e.path, "size": e.size_bytes, "type": e.kind} for e in shown],
    }

def register_file_tools(registry: ToolRegistry, workspace: Any, transfer: FileTransfer) -> None:
    store, tickets = transfer.store, transfer.tickets

    def _ticket_view(token: str, ticket: Ticket, *, method: str) -> dict[str, Any]:
        return {
            "method": method, "url": f"{transfer.public_url.rstrip('/')}/files/{ticket.file_id}",
            "headers": {"Authorization": f"Bearer {token}"}, "expires_at": _iso(ticket.expires_at),
            "example_header": f"Authorization: Bearer {token}",
        }

    def _stored(file_id: str) -> StoredFile:
        try:
            return store.get(parse_file_id(file_id))
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error

    def file_upload_create(filename: str, size_bytes: int | None = None, sha256: str | None = None) -> dict[str, Any]:
        if size_bytes is not None and not 1 <= size_bytes <= transfer.max_upload_bytes:
            raise ToolInputError(f"size_bytes 必须在 1 到 {transfer.max_upload_bytes} 之间")
        try:
            digest = parse_sha256(sha256) if sha256 is not None else None
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        max_bytes = size_bytes if size_bytes is not None else transfer.max_upload_bytes
        file_id = store.reserve_upload(sanitize_name(filename))
        token, ticket = tickets.issue("upload", file_id, max_bytes=max_bytes, expected_sha256=digest, expected_size=size_bytes)
        view = _ticket_view(token, ticket, method="PUT")
        example = f"curl -fsS -T <local file> -H {shlex.quote(view.pop('example_header'))} {shlex.quote(view['url'])}"
        return {"file_id": file_id, **view, "max_bytes": max_bytes, "example": example}

    def file_download_create(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        token, ticket = tickets.issue("download", stored.file_id)
        view = _ticket_view(token, ticket, method="GET")
        example = f"curl -fsS -OJ -H {shlex.quote(view.pop('example_header'))} {shlex.quote(view['url'])}"
        return {"file_id": stored.file_id, "name": stored.name, "kind": stored.kind, "size_bytes": stored.size_bytes, "sha256": stored.sha256, **view, "example": example}

    def file_list(
        kind: str | None = None, format: str | None = None, parent_file_id: str | None = None,
        contains: str | None = None, offset: int = 0, limit: int = 100,
    ) -> dict[str, Any]:
        _page_bounds(offset, limit, 1000)
        if kind is not None and kind not in _KINDS:
            raise ToolInputError(f"kind 必须是 {', '.join(sorted(_KINDS))} 之一")
        if format is not None and format not in formats.FORMAT_NAMES:
            raise ToolInputError(f"format 必须是 {', '.join(sorted(formats.FORMAT_NAMES))} 之一")
        parent = None
        if parent_file_id is not None:
            try:
                parent = parse_file_id(parent_file_id)
            except FileStoreError as error:
                raise ToolInputError(str(error)) from error
        needle = None if contains is None else contains.lower()
        matched = [
            x.to_json() for x in store.list()
            if (kind is None or x.kind == kind) and (format is None or x.format.format == format)
            and (parent is None or x.parent_file_id == parent) and (needle is None or needle in x.name.lower())
        ]
        return _page(matched, offset, limit, "files")

    def file_delete(file_id: str, include_children: bool = False) -> dict[str, Any]:
        with store.extract_lock:
            target = _stored(file_id)
            children = [x for x in store.list() if x.parent_file_id == target.file_id]
            doomed = [target, *(children if include_children else [])]
            opened = workspace.open_paths()
            if busy := [x.file_id for x in doomed if str(store.blob_path(x.file_id).resolve()) in opened]:
                raise ToolInputError(f"这些文件仍有打开的程序会话：{', '.join(busy)}；请先 program_close，未删除任何文件")
            try:
                for x in doomed:
                    store.delete(x.file_id)
            except FileStoreError as error:
                raise ToolInputError(str(error)) from error
            return {"deleted": [x.file_id for x in doomed], "children_kept": [] if include_children else [x.file_id for x in children]}

    def file_inspect(file_id: str, contains: str | None = None, offset: int = 0, limit: int = 200) -> dict[str, Any]:
        _page_bounds(offset, limit, 1000)
        stored = _stored(file_id)
        blob = store.blob_path(stored.file_id)
        res: dict[str, Any] = {**stored.to_json(), "source": stored.source, "hint": _hint(stored)}
        if stored.format.format == "macho_fat":
            slices = stored.format.slices
            if not slices:
                try:
                    slices = macho.read_fat_slices(blob) or ()
                except macho.MachoError:
                    slices = ()
            res["fat_slices"] = [{"arch": x.arch, "offset": x.offset, "size": x.size} for x in slices]
        if not stored.format.archive:
            return res
        try:
            members = archives.loadable_members(blob, contains)
            fmt = stored.format.format
            if fmt == "ipa":
                res["ipa"] = {"main_executable": ipa.main_executable(blob)}
            elif fmt in {"apk", "aar"}:
                res["native_libraries"] = archives.native_libraries(blob)
            elif fmt == "aab":
                res["native_libraries"] = archives.native_libraries(blob, bundle=True)
            elif fmt == "apk_set":
                res["apk_set"] = archives.nested_apks(blob)
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error
        res["members"] = _page([x.to_json() for x in members], offset, limit, "items")
        return res

    def archive_extract(file_id: str, paths: list[str]) -> list[dict[str, Any]]:
        try:
            return [x.to_json() for x in archives.extract(store, _stored(file_id), paths, max_bytes=transfer.max_upload_bytes)]
        except (archives.ArchiveError, FileStoreError) as error:
            raise ToolInputError(str(error)) from error

    def ipa_inspect(file_id: str) -> dict[str, Any]:
        try:
            return ipa.inspect_ipa(store.blob_path(_stored(file_id).file_id))
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error

    def apk_inspect(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        if stored.format.format == "aab":
            raise ToolInputError("这是 aab，不是单个 APK：AAB 的清单是 protobuf，apk_inspect 读不了；file_inspect 的 hint 给出下一步")
        if stored.format.format == "apk_set":
            raise ToolInputError("这是 apk_set，不是单个 APK：先用 archive_extract 取出 base.apk 再 apk_inspect；file_inspect 的 hint 给出下一步")
        try:
            return apk.inspect_apk(store.blob_path(stored.file_id))
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error

    def bundle_inspect(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        blob, fmt = store.blob_path(stored.file_id), stored.format.format
        if fmt == "ipa":
            return {"bundle_type": "ipa", **ipa_inspect(stored.file_id)}
        if fmt == "apk":
            return {"bundle_type": "apk", **apk_inspect(stored.file_id)}
        if fmt in {"aab", "apk_set"}:
            try:
                members = archives.loadable_members(blob, None)
                extra = {"native_libraries": archives.native_libraries(blob, bundle=True)} if fmt == "aab" else {"apk_set": archives.nested_apks(blob)}
            except archives.ArchiveError as error:
                raise ToolInputError(str(error)) from error
            return {
                "bundle_type": fmt, "file_id": stored.file_id, "name": stored.name, **extra,
                "total_members": len(members), "truncated": len(members) > _MAX_BUNDLE_MEMBERS,
                "members": [x.to_json() for x in members[:_MAX_BUNDLE_MEMBERS]], "hint": _hint(stored),
            }
        if (fmt == "zip" or stored.format.archive) and macos_app.is_macos_app_zip(blob):
            try:
                return macos_app.inspect_macos_app(blob)
            except archives.ArchiveError as error:
                raise ToolInputError(str(error)) from error
            except macos_app.MacosAppError as error:
                raise ToolInputError("无效的 macOS .app 归档：Info.plist 或结构解析失败") from error
        if fmt == "asar" or stored.name.lower().endswith(".asar"):
            if (asar := _inspect_asar(blob, stored)) is not None:
                return asar
            raise ToolInputError("无效的 ASAR 归档：头部结构或 JSON 清单解析失败")
        if (info := _inspect_asar(blob, stored) or _inspect_pyinstaller(blob, stored)) is not None:
            return info
        raise ToolInputError("不支持的打包格式：bundle_inspect 仅支持 IPA、APK、macOS .app zip、ASAR 与 PyInstaller 归档；普通文件或压缩包请改用 file_inspect")

    def dyld_cache_images(
        file_id: str, subcache_file_ids: list[str] | None = None, contains: str | None = None, offset: int = 0, limit: int = 200
    ) -> dict[str, Any]:
        _page_bounds(offset, limit, 1000)
        sub_ids = subcache_file_ids or []
        if len(sub_ids) > 4096:
            raise ToolInputError("subcache_file_ids 最多 4096 个")
        try:
            base = parse_file_id(file_id)
            store.get(base)
            blob = store.blob_path(base)
            info = dyld.parse_cache(blob)
            linked = []
            for sid in dict.fromkeys(sub_ids):
                sub = parse_file_id(sid)
                sub_blob = store.blob_path(sub)
                store.get(sub)
                suffix = dyld.subcache_suffix(blob.name, info, sub_blob.name, sub_blob)
                linked.append({"suffix": suffix, "file_id": sub, "file_name": store.link_beside(base, sub)})
            everything = dyld.images(blob, info)
        except (FileStoreError, dyld.DyldError) as error:
            raise ToolInputError(str(error)) from error
        needle = None if contains is None else contains.lower()
        matched = [x for x in everything if needle is None or needle in x[0].lower()]
        missing = dyld.missing_subcaches(blob.parent, blob.name, info)
        return {
            "file_id": base, "name": blob.name, "cache": info.to_json(base_name=blob.name, missing=missing),
            "linked": linked, "ready": not missing, "total": len(matched), "offset": offset,
            "images": [{"path": p, "address": f"0x{a:x}"} for p, a in matched[offset : offset + limit]],
        }

    for name, summary, io, when, fn, ann, kw in (
        ("file_upload_create", "签发一次文件上传票据；文件字节不经过 MCP。", "输入 filename 及可选 size_bytes/sha256；返回 file_id、PUT 地址、Authorization 头、过期时间与 curl 示例。", "上传本地文件交给服务分析前调用。", file_upload_create, _WRITE_ONCE, {}),
        ("file_download_create", "为已存储文件签发一次下载票据；文件字节不经过 MCP。", "输入 file_id；返回文件信息、GET 地址、Authorization 头与 curl 示例。", "取回已上传、提取或导出的文件时调用。", file_download_create, _WRITE_ONCE, {}),
        ("file_list", "按条件列出已完成存储的文件。", "可选 kind、format、parent_file_id、contains 与 offset/limit；按创建时间倒序返回；只读。", "查找 file_id、核对上传或清理盘点时调用。", file_list, _READ_ONLY, {}),
        ("file_inspect", "识别一个存储文件的格式，压缩包则列出其中可加载的成员。", "输入 file_id、可选 contains 与 offset/limit；返回格式、hint、fat_slices 或压缩包成员列表；只读。", "上传文件后第一步，决定打开方式或成员路径。", file_inspect, _READ_ONLY, {}),
        ("file_delete", "删除已存储文件，可连同从它提取的文件一起删除。", "输入 file_id 与 include_children；若任一目标被程序会话打开则拒绝；永久删除文件字节。", "清理存储文件回收磁盘空间时调用。", file_delete, _DESTRUCTIVE, {}),
        ("archive_extract", "把 zip 家族压缩包内的成员提取为独立的存储文件。", "输入压缩包 file_id 与 1..32 个成员路径；幂等提取为 extracted 文件。", "下载、单独检查或多次打开压缩包成员时调用。", archive_extract, _WRITE_IDEMP, {}),
        ("ipa_inspect", "检查已上传的解密 IPA：应用配置、安全相关设置与全部 Mach-O 组件。", "输入 IPA 的 file_id；返回 app、bundles、sdks、security、components 与加密警告；只读。", "分析 IPA 配置、签名与组件路径时调用。", ipa_inspect, _READ_ONLY, {"contract_version": 2}),
        ("apk_inspect", "检查已上传的 APK：清单配置、导出组件、原生库、DEX 与签名块。", "输入 APK 的 file_id；返回 manifest、native_libraries、dex_files、signing 与 split_hints；只读。", "分析 APK 清单、权限、组件与 .so 路径时调用。", apk_inspect, _READ_ONLY, {}),
        ("dyld_cache_images", "登记 dyld_shared_cache 的子缓存并列出其中的镜像。", "输入基础缓存 file_id、可选 subcache_file_ids、contains 与分页参数；链接子缓存并列出镜像。", "分析 iOS/macOS 系统框架前准备 dyld_shared_cache 时调用。", dyld_cache_images, _WRITE_IDEMP, {}),
        ("bundle_inspect", "按格式自动分派检查应用打包文件（IPA、APK、macOS .app zip、ASAR、PyInstaller）。", "输入 file_id；自动分发对应打包格式检查器；只读。", "统一检查移动端或桌面端应用打包结构时调用。", bundle_inspect, _READ_ONLY, {"group": "internal"}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, annotations=ann, execution_lane="control", **kw))
