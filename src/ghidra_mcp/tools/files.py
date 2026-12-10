"""文件传输票据工具：字节只走普通 HTTP，MCP 只签发票据。"""

from datetime import datetime, timezone
import json
from pathlib import Path
import shlex
import struct
from typing import Any, get_args

from mcp.types import ToolAnnotations

from .. import apk, archives, dyld, formats, ipa, macho, macos_app
from ..files import (
    FileKind,
    FileStoreError,
    FileTransfer,
    StoredFile,
    Ticket,
    parse_file_id,
    parse_sha256,
    sanitize_name,
)
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError


_KINDS = frozenset(get_args(FileKind))


def _page_bounds(offset: int, limit: int, maximum: int) -> None:
    if offset < 0:
        raise ToolInputError("offset 不得小于 0")
    if not 1 <= limit <= maximum:
        raise ToolInputError(f"limit 必须在 1 到 {maximum} 之间")


def _page(items: list[Any], offset: int, limit: int, key: str) -> dict[str, Any]:
    end = offset + limit
    return {
        "total": len(items),
        "offset": offset,
        "next_offset": end if end < len(items) else None,
        key: items[offset:end],
    }


_AAB_HINT = (
    "AAB 的清单是 protobuf，apk_inspect 读不了；原生库直接 program_open(file_id, member=<native_libraries 中的路径>)，"
    "jni_natives 会读同一 AAB 里各模块的 dex/classes*.dex"
)
_APK_SET_HINT = (
    "APK 合集：先 archive_extract(file_id, [<apks 中的 base.apk 与目标 ABI 的拆分>])，"
    "再对取出的 APK 用 apk_inspect，或 program_open(<拆分的 file_id>, member=lib/<abi>/<库>.so)；"
    "jni_natives 会读合集里所有 APK 的 DEX"
)


def _hint(stored: StoredFile) -> str:
    detected = stored.format
    if detected.format == "ipa":
        return "IPA 不能整体打开：program_open(file_id, member=<members 中的路径>)，主可执行文件见 ipa.main_executable"
    if detected.format == "apk":
        return (
            "apk_inspect 看清单、组件与签名；program_open(file_id) 经 Ghidra 的 ApkLoader 打开 DEX 代码；"
            "原生库用 member=<native_libraries 中的路径>，再用 elf_info 与 jni_natives"
        )
    if detected.format == "aab":
        return _AAB_HINT
    if detected.format == "apk_set":
        return _APK_SET_HINT
    if detected.archive:
        return "program_open(file_id, member=<members 中的路径>)，或 archive_extract 取出成员"
    if detected.format == "macho_fat":
        return f"program_open(file_id, fat_arch=<{'|'.join(detected.archs)}>)"
    if detected.format == "dyld_cache":
        return "先 dyld_cache_images 传齐子缓存，再 program_open(file_id, dyld_image=<安装路径>)"
    if detected.format == "gzf":
        return "Ghidra 打包文件（program_export format=gzf 所得）：program_open(file_id) 恢复项目与分析结果；文件名须以 .gzf 结尾"
    if detected.loadable:
        return "program_open(file_id)；要换加载器或语言先看 program_loaders"
    return "未识别的格式：用 program_loaders 查看 Ghidra 的候选，原始镜像用 loader=BinaryLoader、language_id 与 base_address 打开"


def _iso(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


_MAX_ASAR_HEADER_BYTES = 8 * 1024 * 1024
_MAX_BUNDLE_MEMBERS = 10_000
_PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _inspect_asar(blob: Path, stored: StoredFile) -> dict[str, Any] | None:
    """解析 Electron ASAR 头部并返回成员摘要；非 ASAR 返回 None。"""

    try:
        size = blob.stat().st_size
        if size < 16:
            return None
        with blob.open("rb") as stream:
            head = stream.read(16)
            if len(head) < 16:
                return None
            p0, hdr_size, _p2, json_len = struct.unpack("<IIII", head)
            if p0 != 4 or json_len == 0 or json_len > _MAX_ASAR_HEADER_BYTES:
                return None
            if hdr_size + 8 > size or json_len + 16 > size:
                return None
            raw_json = stream.read(json_len)
        payload = json.loads(raw_json.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        return None

    members: list[dict[str, Any]] = []
    truncated = False

    def _walk(node: dict[str, Any], prefix: str) -> None:
        nonlocal truncated
        for name, entry in sorted(node.items()):
            if not isinstance(entry, dict):
                continue
            path = f"{prefix}/{name}" if prefix else str(name)
            sub = entry.get("files")
            if isinstance(sub, dict):
                _walk(sub, path)
            else:
                if len(members) >= _MAX_BUNDLE_MEMBERS:
                    truncated = True
                    return
                members.append(
                    {
                        "path": path,
                        "size": int(entry.get("size", 0)) if isinstance(entry.get("size"), int) else 0,
                        "unpacked": bool(entry.get("unpacked", False)),
                    }
                )

    _walk(payload["files"], "")
    return {
        "bundle_type": "asar",
        "file_id": stored.file_id,
        "name": stored.name,
        "total_members": len(members),
        "truncated": truncated,
        "members": members,
    }


def _inspect_pyinstaller(blob: Path, stored: StoredFile) -> dict[str, Any] | None:
    """解析 PyInstaller CArchive Cookie 与 TOC 成员摘要；非 PyInstaller 返回 None。"""

    try:
        size = blob.stat().st_size
        if size < 24:
            return None
        tail_len = min(size, 65_536)
        with blob.open("rb") as stream:
            stream.seek(size - tail_len)
            tail = stream.read(tail_len)
            idx = tail.rfind(_PYINSTALLER_MAGIC)
            if idx < 0:
                return None
            cookie_pos = size - tail_len + idx
            rem = size - cookie_pos
            if rem < 24:
                return None
            pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">iiii", tail, idx + 8)
            cookie_size = 88 if rem >= 88 else 24
            if cookie_size == 88 and (cookie_pos + 88) - pkg_len < 0:
                cookie_size = 24
            archive_start = (cookie_pos + cookie_size) - pkg_len
            if (
                pkg_len <= 0
                or archive_start < 0
                or toc_off < 0
                or toc_len < 0
                or toc_len > _MAX_ASAR_HEADER_BYTES
                or archive_start + toc_off + toc_len > size
            ):
                return {
                    "bundle_type": "pyinstaller",
                    "file_id": stored.file_id,
                    "name": stored.name,
                    "pyver": pyver,
                    "total_members": 0,
                    "truncated": False,
                    "members": [],
                }
            stream.seek(archive_start + toc_off)
            toc_bytes = stream.read(toc_len)
    except Exception:
        return None

    members: list[dict[str, Any]] = []
    truncated = False
    pos = 0
    while pos + 18 <= len(toc_bytes):
        entry_len, _dpos, dlen, ulen, cflag, typecode = struct.unpack_from(">iiiiBB", toc_bytes, pos)
        if entry_len < 18 or pos + entry_len > len(toc_bytes):
            break
        raw_name = toc_bytes[pos + 18 : pos + entry_len].split(b"\x00", 1)[0]
        name = raw_name.decode("utf-8", errors="replace")
        if len(members) >= _MAX_BUNDLE_MEMBERS:
            truncated = True
            break
        members.append(
            {
                "path": name,
                "size": ulen,
                "compressed_size": dlen,
                "compressed": bool(cflag),
                "type": chr(typecode) if 32 <= typecode < 127 else f"0x{typecode:02x}",
            }
        )
        pos += entry_len

    return {
        "bundle_type": "pyinstaller",
        "file_id": stored.file_id,
        "name": stored.name,
        "pyver": pyver,
        "total_members": len(members),
        "truncated": truncated,
        "members": members,
    }


def register_file_tools(registry: ToolRegistry, workspace: Any, transfer: FileTransfer) -> None:
    store, tickets = transfer.store, transfer.tickets

    def _url(file_id: str) -> str:
        return f"{transfer.public_url.rstrip('/')}/files/{file_id}"

    def _ticket_view(token: str, ticket: Ticket, *, method: str) -> dict[str, Any]:
        url = _url(ticket.file_id)
        header = f"Authorization: Bearer {token}"
        return {
            "method": method,
            "url": url,
            "headers": {"Authorization": f"Bearer {token}"},
            "expires_at": _iso(ticket.expires_at),
            "example_header": header,
        }

    def file_upload_create(
        filename: str, size_bytes: int | None = None, sha256: str | None = None
    ) -> dict[str, Any]:
        if size_bytes is not None and not 1 <= size_bytes <= transfer.max_upload_bytes:
            raise ToolInputError(f"size_bytes 必须在 1 到 {transfer.max_upload_bytes} 之间")
        try:
            digest = parse_sha256(sha256) if sha256 is not None else None
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        max_bytes = size_bytes if size_bytes is not None else transfer.max_upload_bytes
        file_id = store.reserve_upload(sanitize_name(filename))
        token, ticket = tickets.issue(
            "upload",
            file_id,
            max_bytes=max_bytes,
            expected_sha256=digest,
            expected_size=size_bytes,
        )
        view = _ticket_view(token, ticket, method="PUT")
        example = (
            f"curl -fsS -T <local file> -H {shlex.quote(view.pop('example_header'))} "
            f"{shlex.quote(view['url'])}"
        )
        return {"file_id": file_id, **view, "max_bytes": max_bytes, "example": example}

    def _stored(file_id: str) -> StoredFile:
        try:
            return store.get(parse_file_id(file_id))
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error

    def file_download_create(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        token, ticket = tickets.issue("download", stored.file_id)
        view = _ticket_view(token, ticket, method="GET")
        example = (
            f"curl -fsS -OJ -H {shlex.quote(view.pop('example_header'))} {shlex.quote(view['url'])}"
        )
        return {
            "file_id": stored.file_id,
            "name": stored.name,
            "kind": stored.kind,
            "size_bytes": stored.size_bytes,
            "sha256": stored.sha256,
            **view,
            "example": example,
        }

    def file_list(
        kind: str | None = None,
        format: str | None = None,
        parent_file_id: str | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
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
            item.to_json()
            for item in store.list()
            if (kind is None or item.kind == kind)
            and (format is None or item.format.format == format)
            and (parent is None or item.parent_file_id == parent)
            and (needle is None or needle in item.name.lower())
        ]
        return _page(matched, offset, limit, "files")

    def file_delete(file_id: str, include_children: bool = False) -> dict[str, Any]:
        # 与 archive_extract 互斥：否则提取可能在列出子文件之后、删掉压缩包之前写入新的子文件。
        with store.extract_lock:
            return _delete(file_id, include_children)

    def _delete(file_id: str, include_children: bool) -> dict[str, Any]:
        target = _stored(file_id)
        children = [item for item in store.list() if item.parent_file_id == target.file_id]
        doomed = [target, *(children if include_children else [])]
        opened = workspace.open_paths()
        busy = [
            item.file_id
            for item in doomed
            if str(store.blob_path(item.file_id).resolve()) in opened
        ]
        if busy:
            raise ToolInputError(
                f"这些文件仍有打开的程序会话：{', '.join(busy)}；请先 program_close，未删除任何文件"
            )
        try:
            for item in doomed:
                store.delete(item.file_id)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        return {
            "deleted": [item.file_id for item in doomed],
            "children_kept": [] if include_children else [item.file_id for item in children],
        }

    def file_inspect(
        file_id: str, contains: str | None = None, offset: int = 0, limit: int = 200
    ) -> dict[str, Any]:
        _page_bounds(offset, limit, 1000)
        stored = _stored(file_id)
        blob = store.blob_path(stored.file_id)
        result: dict[str, Any] = {
            **stored.to_json(),
            "source": stored.source,
            "hint": _hint(stored),
        }
        if stored.format.format == "macho_fat":
            fat_slices = [
                {"arch": item.arch, "offset": item.offset, "size": item.size}
                for item in stored.format.slices
            ]
            if not fat_slices:
                try:
                    parsed_slices = macho.read_fat_slices(blob) or []
                except macho.MachoError:
                    parsed_slices = []
                fat_slices = [
                    {"arch": item.arch, "offset": item.offset, "size": item.size}
                    for item in parsed_slices
                ]
            result["fat_slices"] = fat_slices
        if not stored.format.archive:
            return result
        try:
            members = archives.loadable_members(blob, contains)
            if stored.format.format == "ipa":
                result["ipa"] = {"main_executable": ipa.main_executable(blob)}
            if stored.format.format in {"apk", "aar"}:
                result["native_libraries"] = archives.native_libraries(blob)
            if stored.format.format == "aab":
                result["native_libraries"] = archives.native_libraries(blob, bundle=True)
            if stored.format.format == "apk_set":
                result["apk_set"] = archives.nested_apks(blob)
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error
        result["members"] = _page([item.to_json() for item in members], offset, limit, "items")
        return result

    def archive_extract(file_id: str, paths: list[str]) -> list[dict[str, Any]]:
        parent = _stored(file_id)
        try:
            extracted = archives.extract(store, parent, paths, max_bytes=transfer.max_upload_bytes)
        except (archives.ArchiveError, FileStoreError) as error:
            raise ToolInputError(str(error)) from error
        return [item.to_json() for item in extracted]

    def ipa_inspect(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        try:
            return ipa.inspect_ipa(store.blob_path(stored.file_id))
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error

    def apk_inspect(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        if stored.format.format == "aab":
            raise ToolInputError(
                "这是 aab，不是单个 APK：AAB 的清单是 protobuf，apk_inspect 读不了；file_inspect 的 hint 给出下一步"
            )
        if stored.format.format == "apk_set":
            raise ToolInputError(
                "这是 apk_set，不是单个 APK：先用 archive_extract 取出 base.apk 再 apk_inspect；file_inspect 的 hint 给出下一步"
            )
        try:
            return apk.inspect_apk(store.blob_path(stored.file_id))
        except archives.ArchiveError as error:
            raise ToolInputError(str(error)) from error

    def bundle_inspect(file_id: str) -> dict[str, Any]:
        stored = _stored(file_id)
        blob = store.blob_path(stored.file_id)
        fmt = stored.format.format
        if fmt == "ipa":
            return {"bundle_type": "ipa", **ipa_inspect(stored.file_id)}
        if fmt == "apk":
            return {"bundle_type": "apk", **apk_inspect(stored.file_id)}
        if fmt == "aab":
            try:
                members = archives.loadable_members(blob)
                native_libs = archives.native_libraries(blob, bundle=True)
            except archives.ArchiveError as error:
                raise ToolInputError(str(error)) from error
            return {
                "bundle_type": "aab",
                "file_id": stored.file_id,
                "name": stored.name,
                "native_libraries": native_libs,
                "total_members": len(members),
                "truncated": len(members) > _MAX_BUNDLE_MEMBERS,
                "members": [item.to_json() for item in members[:_MAX_BUNDLE_MEMBERS]],
                "hint": _hint(stored),
            }
        if fmt == "apk_set":
            try:
                nested = archives.nested_apks(blob)
                members = archives.loadable_members(blob)
            except archives.ArchiveError as error:
                raise ToolInputError(str(error)) from error
            return {
                "bundle_type": "apk_set",
                "file_id": stored.file_id,
                "name": stored.name,
                "apk_set": nested,
                "total_members": len(members),
                "truncated": len(members) > _MAX_BUNDLE_MEMBERS,
                "members": [item.to_json() for item in members[:_MAX_BUNDLE_MEMBERS]],
                "hint": _hint(stored),
            }
        if (fmt == "zip" or stored.format.archive) and macos_app.is_macos_app_zip(blob):
            try:
                return macos_app.inspect_macos_app(blob)
            except archives.ArchiveError as error:
                raise ToolInputError(str(error)) from error
            except macos_app.MacosAppError as error:
                raise ToolInputError("无效的 macOS .app 归档：Info.plist 或结构解析失败") from error
        if fmt == "asar" or stored.name.lower().endswith(".asar"):
            asar_info = _inspect_asar(blob, stored)
            if asar_info is not None:
                return asar_info
            raise ToolInputError("无效的 ASAR 归档：头部结构或 JSON 清单解析失败")
        asar_info = _inspect_asar(blob, stored)
        if asar_info is not None:
            return asar_info
        pyi_info = _inspect_pyinstaller(blob, stored)
        if pyi_info is not None:
            return pyi_info
        raise ToolInputError(
            "不支持的打包格式：bundle_inspect 仅支持 IPA、APK、"
            "macOS .app zip、ASAR 与 PyInstaller 归档；普通文件或压缩包请改用 file_inspect"
        )

    def dyld_cache_images(
        file_id: str,
        subcache_file_ids: list[str] | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 200,
    ) -> dict[str, Any]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        subcache_ids = subcache_file_ids or []
        if len(subcache_ids) > 4096:
            raise ToolInputError("subcache_file_ids 最多 4096 个")
        try:
            base = parse_file_id(file_id)
            store.get(base)
            blob = store.blob_path(base)
            info = dyld.parse_cache(blob)
            linked = []
            for sub_id in dict.fromkeys(subcache_ids):
                sub = parse_file_id(sub_id)
                sub_blob = store.blob_path(sub)
                store.get(sub)
                suffix = dyld.subcache_suffix(blob.name, info, sub_blob.name, sub_blob)
                linked.append(
                    {"suffix": suffix, "file_id": sub, "file_name": store.link_beside(base, sub)}
                )
            everything = dyld.images(blob, info)
        except (FileStoreError, dyld.DyldError) as error:
            raise ToolInputError(str(error)) from error
        needle = None if contains is None else contains.lower()
        matched = [item for item in everything if needle is None or needle in item[0].lower()]
        missing = dyld.missing_subcaches(blob.parent, blob.name, info)
        return {
            "file_id": base,
            "name": blob.name,
            "cache": info.to_json(base_name=blob.name, missing=missing),
            "linked": linked,
            "ready": not missing,
            "total": len(matched),
            "offset": offset,
            "images": [
                {"path": path, "address": f"0x{address:x}"}
                for path, address in matched[offset : offset + limit]
            ],
        }

    definitions = (
        ToolDefinition(
            "file_upload_create",
            """签发一次文件上传票据；文件字节不经过 MCP。

输入输出与副作用：输入文件名，可选声明大小与 sha256；创建待填充的上传槽位并返回 file_id、HTTP PUT 地址、Authorization 头、过期时间、大小上限与 curl 示例；票据短期有效，槽位只能成功上传一次。

何时使用：需要把本地文件（IPA、APK、.so、Mach-O、ELF、PE、DEX、原始镜像或任意 zip）交给服务分析前调用，随后用返回的 curl 命令上传，再把 file_id 交给 file_inspect 与 program_open；已有 file_id 时无需重复调用。
""",
            file_upload_create,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=False,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "file_download_create",
            """为已存储文件签发一次下载票据；文件字节不经过 MCP。

输入输出与副作用：输入 file_id（上传、archive_extract 提取或 program_export 导出所得均可）；返回文件名、类别、大小、sha256、HTTP GET 地址、Authorization 头、过期时间与 curl 示例；只创建内存票据，不修改文件。

何时使用：需要取回已上传、从压缩包提取或服务生成的文件时调用，下载后可用 sha256 校验；文件尚未上传完成或已删除时会报错。
""",
            file_download_create,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=False,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "file_list",
            """按条件列出已完成存储的文件。

输入输出与副作用：可选 kind（upload、extracted、export）、format（识别出的格式，如 elf、macho、macho_fat、pe、dex、apk、ipa、aar、jar、zip、dyld_cache、unknown）、parent_file_id（只列从该压缩包提取的文件）、contains（文件名子串，不区分大小写），以及偏移与数量上限（1 到 1000）；返回 total、offset、next_offset 与 files，每行含 file_id、文件名、类别、大小、sha256、创建时间、format 摘要（格式、架构、位数等）、parent_file_id 与 member；按创建时间从新到旧；只读，不含尚未上传完成的槽位。

何时使用：忘记 file_id、核对上传是否完成、找某个压缩包已提取的成员或清理前盘点时调用；已知 file_id 时直接用 file_inspect、file_download_create 或 program_open。
""",
            file_list,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "file_inspect",
            """识别一个存储文件的格式，压缩包则列出其中可加载的成员。

输入输出与副作用：输入 file_id，可选 contains（成员路径子串，不区分大小写）、偏移与数量（1 到 1000，默认 200）；按字节识别格式并返回文件信息、format（macho 的架构与类型、macho_fat 的各切片、elf 的位数/字节序/机器/e_type/OS ABI、pe 的机器与 PE32/PE32+、dex 的版本、dyld_cache 的架构，以及 apk、ipa、aar、jar、zip、unknown）、来源 source 与下一步提示 hint；zip 家族压缩包另返回 members（按每个成员开头的魔数判定的 Mach-O、ELF、PE、DEX、dyld 缓存与嵌套 zip，含路径、大小与格式，带 total 与 next_offset 分页），IPA 另返回主可执行文件路径，APK/AAR 另返回按 ABI 分组的 lib/<abi>/*.so，AAB 返回各模块按 ABI 分组的 <模块>/lib/<abi>/*.so，APK 合集（.xapk、.apks、.apkm，format 为 apk_set）返回 apk_set：内层 .apk 的路径、大小与文件名里的 ABI〔base 与语言、密度拆分为 null〕、总数与是否截断；只读，不启动 Ghidra，每个成员只读开头 4 KiB。

何时使用：上传任何文件后的第一步，确认它是什么、该怎样打开；压缩包据此选成员交给 program_open 的 member 或 archive_extract；IPA 的应用配置与签名改用 ipa_inspect。
""",
            file_inspect,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "file_delete",
            """删除已存储文件，可连同从它提取的文件一起删除。

输入输出与副作用：输入 file_id 与 include_children（默认 false）；永久删除文件字节与元数据，返回 deleted（已删除的 file_id）与 children_kept（未一并删除、仍可独立使用的提取文件）；include_children=true 时也删除 parent_file_id 指向它的提取文件；要删除的任一文件仍有程序会话打开时整体拒绝，不删除任何文件；不删除已生成的 Ghidra 项目。

何时使用：确认不再需要该文件、需要回收磁盘空间时调用；删掉压缩包同时不再需要其成员时传 include_children=true；仍在分析时先 program_close。
""",
            file_delete,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=True,
                idempotentHint=False,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "archive_extract",
            """把 zip 家族压缩包（IPA、APK、AAR、JAR、zip）内的成员提取为独立的存储文件。

输入输出与副作用：输入压缩包的 file_id 与 1 到 32 个成员路径（须与 file_inspect 或 ipa_inspect 返回的 path 完全一致，本次新提取的总解压大小不得超过上传上限）；为每个成员建立类别为 extracted、记录 parent_file_id 与 member 的存储文件，返回 path、file_id、名称、大小、sha256、format 与 reused；幂等：同一压缩包的同一成员已提取过时返回原来的文件（reused=true）而不重复写盘；成员不存在时报错并给出相近的成员名；任一成员失败则回收本次新写入的文件。

何时使用：要下载、单独检查或多次打开压缩包成员时调用；只想打开一个成员时直接用 program_open 的 member，它会做同样的提取；返回的 file_id 可交给 program_open（胖二进制需 fat_arch）、file_download_create 或 file_delete。
""",
            archive_extract,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "ipa_inspect",
            """检查已上传的解密 IPA：应用配置、安全相关设置与全部 Mach-O 组件。

输入输出与副作用：输入 file_id（IPA 上传所得）；返回 app（bundle_id、名称、版本、构建号、主可执行文件、最低系统、设备族、app_path）、bundles（IPA 里每个带 Info.plist 的 bundle：主应用 app、framework、app_extension、watch_app、watch_extension、app_clip、xpc_service，含 bundle_id、版本、构建号、最低系统、可执行文件及其 zip 内路径 executable_path，该路径可直接作为 program_open 的 member，二进制的格式（macho 或 macho_fat）、各架构与各架构 cryptid、是否加密，扩展的 extension_point，以及主应用与扩展签名里的 entitlements 摘要）、sdks（按 bundle id 与框架名查数据表识别出的第三方 SDK：名称、类别、版本与证据路径，如 Firebase、Alamofire、Flutter）、security（URL scheme、LSApplicationQueriesSchemes、ATS：全局开关、逐域名例外与风险提示，后台模式、各 UsageDescription、主可执行文件签名里的 entitlements 及其摘要（keychain-access-groups、应用组、associated domains、get-task-allow、aps-environment）、embedded.mobileprovision 的 team id/过期时间/get-task-allow/entitlements，不校验签名）、components（按魔数识别的每个 Mach-O：zip 内路径、main/framework/dylib/app_extension/watch_app/other、所属 bundle_id、大小、格式、架构、cryptid、各架构是否 FairPlay 加密）、顶层 encrypted 与警告；只读，不启动 Ghidra，不写盘；不是 zip、没有 Payload/*.app/ 或成员超限时报错。

何时使用：拿到 IPA 后，先确认是否已解密、有哪些框架与扩展、暴露了哪些 scheme 与权限；随后用 program_open(file_id, member=<bundles 里的 executable_path>) 打开主程序与想看的框架（同一个 IPA 打开的会话互为兄弟，可用 program_list 的 parent_file_id 列出，并用 imports_resolve 从应用跳进框架），或用 archive_extract 取出组件。
""",
            ipa_inspect,
            contract_version=2,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "apk_inspect",
            """检查已上传的 APK：清单配置、导出组件、原生库、DEX 与签名块。

输入输出与副作用：输入 file_id（APK 上传所得）；返回 manifest（包名、versionCode 与 versionName、最低与目标 SDK、debuggable、allowBackup、usesCleartextTraffic 按目标 SDK 的缺省规则解析后的值、networkSecurityConfig、权限与自定义权限、应用类、appComponentFactory、application 下的 meta-data，以及 activity、service、receiver、provider 各组件的名称、exported 及其来源〔显式、intent-filter 推断或 provider 旧版默认〕、权限、进程、完整的 intent-filter、provider 的 authorities 与 URI 授权、启动 Activity 标记，每类带总数与导出数）、manifest_error（二进制清单损坏或被刻意破坏时只在此给出原因，其余字段照常返回）、native_libraries（按 ABI 分组的路径、大小、是否未压缩存储与 sha256 前 16 位）、dex_files（classes*.dex 的大小、版本与字符串/方法/类数量）、signing（v1 的 META-INF 签名文件，v2、v3 签名块是否存在；只看有无，不校验证书与摘要）、split_hints（拆分 APK 与仅原生代码的线索）；只读，不启动 Ghidra，不写盘；清单解码对每个块做边界校验并限制资源，不是 zip 或没有 AndroidManifest.xml 时报错。

何时使用：拿到 APK 后的第一步，先看包名、可被其他应用调用的入口、是否可调试、各 ABI 有哪些 .so；随后用 program_open 的 member（如 lib/arm64-v8a/libfoo.so）打开原生库，再用 elf_info 与 jni_natives 分析；列出全部可加载成员改用 file_inspect。
""",
            apk_inspect,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "dyld_cache_images",
            """登记 dyld_shared_cache 的子缓存并列出其中的镜像。

输入输出与副作用：输入已上传基础缓存的 file_id（如 dyld_shared_cache_arm64e）、其子缓存文件的 file_id 列表（文件名须为基础文件名加头部登记的后缀，且头部 UUID 一致，否则拒绝）、可选 contains（按安装路径子串过滤，不区分大小写）、偏移与数量（1 到 1000）；把每个子缓存以原文件名链接到基础文件旁（幂等，子缓存被 file_delete 后视为缺失），返回缓存信息（魔数与架构、平台与系统版本、uuid、头部要求的全部子缓存后缀与缺失文件名）、本次登记结果、ready、匹配镜像总数，以及分页的镜像（安装路径与地址）；不启动 Ghidra，不是 dyld_shared_cache 时报错。

何时使用：分析 iOS/macOS 系统框架（UIKit、Security、libobjc 等）时的第一步，用 file_upload_create 上传基础缓存与全部子缓存后调用；missing_subcaches 为空即 ready，再把确切安装路径交给 program_open 的 dyld_image；只给基础文件时先调用一次即可读到缺失清单。
""",
            dyld_cache_images,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "bundle_inspect",
            """按格式自动分派检查应用打包文件（IPA、APK、macOS .app zip、ASAR、PyInstaller）。

输入输出与副作用：输入 file_id；IPA 自动转交 ipa_inspect，APK/AAB/APK 合集自动转交 apk_inspect，含 *.app/Contents/Info.plist 的 zip 转交 macOS .app 检查器（返回 Info.plist、主可执行文件签名/Entitlements/胖切片及 XPCServices/LoginItems/LaunchDaemons/PlugIns/Frameworks），ASAR 与 PyInstaller 返回成员摘要；不支持的格式返回明确错误并提示改用 file_inspect；只读，不启动 Ghidra。

何时使用：需要统一检查移动端或桌面端打包应用的清单、签名、权限与组件结构时调用。
""",
            bundle_inspect,
            group="internal",
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
    )
    for definition in definitions:
        registry.register(definition)
