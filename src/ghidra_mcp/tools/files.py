"""文件传输票据工具：字节只走普通 HTTP，MCP 只签发票据。"""

from datetime import datetime, timezone
import shlex
from typing import Any

from mcp.types import ToolAnnotations

from .. import dyld, ipa
from ..files import FileStoreError, FileTransfer, Ticket, parse_file_id, parse_sha256, sanitize_name
from ..registry import ToolDefinition, ToolRegistry
from .navigation import ToolInputError


def _iso(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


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

    def file_download_create(file_id: str) -> dict[str, Any]:
        try:
            stored = store.get(parse_file_id(file_id))
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        token, ticket = tickets.issue("download", stored.file_id)
        view = _ticket_view(token, ticket, method="GET")
        example = (
            f"curl -fsS -OJ -H {shlex.quote(view.pop('example_header'))} {shlex.quote(view['url'])}"
        )
        return {
            "file_id": stored.file_id,
            "name": stored.name,
            "size_bytes": stored.size_bytes,
            "sha256": stored.sha256,
            **view,
            "example": example,
        }

    def file_list(offset: int = 0, limit: int = 100) -> list[dict[str, object]]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        return [item.to_json() for item in store.list()[offset : offset + limit]]

    def file_delete(file_id: str) -> dict[str, str]:
        try:
            parsed = parse_file_id(file_id)
            blob = store.blob_path(parsed).resolve()
            if any(item["path"] == str(blob) for item in workspace.list_open()):
                raise ToolInputError("该文件仍有打开的程序会话；请先 program_close")
            store.delete(parsed)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error
        return {"deleted": parsed}

    def _ipa_blob(file_id: str) -> Any:
        try:
            parsed = parse_file_id(file_id)
            store.get(parsed)
            return store.blob_path(parsed)
        except FileStoreError as error:
            raise ToolInputError(str(error)) from error

    def ipa_inspect(file_id: str) -> dict[str, Any]:
        try:
            return ipa.inspect_ipa(_ipa_blob(file_id))
        except ipa.IpaError as error:
            raise ToolInputError(str(error)) from error

    def ipa_extract(file_id: str, paths: list[str]) -> list[dict[str, Any]]:
        try:
            return ipa.extract_members(
                _ipa_blob(file_id), paths, store, max_bytes=transfer.max_upload_bytes
            )
        except ipa.IpaError as error:
            raise ToolInputError(str(error)) from error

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

何时使用：需要把本地二进制交给服务分析前调用，随后用返回的 curl 命令上传，再把 file_id 交给 program_open；已有 file_id 时无需重复调用。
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

输入输出与副作用：输入 file_id；返回文件名、大小、sha256、HTTP GET 地址、Authorization 头、过期时间与 curl 示例；只创建内存票据，不修改文件。

何时使用：需要取回已上传或服务生成的文件时调用；文件尚未上传完成或已删除时会报错。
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
            """列出已完成存储的文件。

输入输出与副作用：输入偏移与数量上限（1 到 1000）；返回 file_id、文件名、来源、大小、sha256 与创建时间，按创建时间从新到旧；只读，不含尚未上传完成的槽位。

何时使用：忘记 file_id、核对上传是否完成或清理前盘点时调用；已知 file_id 时直接用 file_download_create 或 program_open。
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
            "file_delete",
            """删除已存储文件及其上传槽位。

输入输出与副作用：输入 file_id；永久删除文件字节与元数据并返回已删除标识；不删除已生成的 Ghidra 项目；仍有程序会话打开该文件时拒绝。

何时使用：确认不再需要该文件、需要回收磁盘空间时调用；仍在分析时先 program_close。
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
            "ipa_inspect",
            """检查已上传的解密 IPA：应用配置、安全相关设置与全部 Mach-O 组件。

输入输出与副作用：输入 file_id（IPA 上传所得）；返回 app（bundle_id、名称、版本、构建号、主可执行文件、最低系统、设备族、app_path）、security（URL scheme、LSApplicationQueriesSchemes、ATS 及 allows_arbitrary_loads、后台模式、各 UsageDescription、主可执行文件签名里的 entitlements、associated domains、embedded.mobileprovision 的 team id/过期时间/get-task-allow/entitlements，不校验签名）、components（按魔数识别的每个 Mach-O：zip 内路径、main/framework/dylib/app_extension/watch_app/other、所属 bundle_id、大小、架构、各架构是否 FairPlay 加密）、顶层 encrypted 与警告；只读，不启动 Ghidra，不写盘；不是 zip、没有 Payload/*.app/ 或成员超限时报错。

何时使用：拿到 IPA 后的第一步，先确认是否已解密、有哪些框架与扩展、暴露了哪些 scheme 与权限；随后用 ipa_extract 取出要分析的组件。
""",
            ipa_inspect,
            annotations=ToolAnnotations(
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
            execution_lane="control",
        ),
        ToolDefinition(
            "ipa_extract",
            """把 IPA 内的组件提取为独立的存储文件，以便 program_open。

输入输出与副作用：输入 IPA 的 file_id 与 1 到 32 个 zip 成员路径（须与 ipa_inspect 返回的 path 完全一致，总解压大小不得超过上传上限）；为每个成员新建一个类别为 extracted 的存储文件并返回 path、file_id、名称、大小与 sha256；写入盘上存储，任一成员失败则回收本次已写入的文件；成员内容超过声明大小时中止。

何时使用：ipa_inspect 之后，对要反汇编的主可执行文件、框架或扩展调用；返回的 file_id 可交给 program_open（胖二进制需 fat_arch）、file_download_create 或 file_delete。
""",
            ipa_extract,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=False,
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
    )
    for definition in definitions:
        registry.register(definition)
