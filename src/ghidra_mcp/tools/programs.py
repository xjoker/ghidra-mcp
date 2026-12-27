"""程序会话生命周期工具。"""
from contextlib import nullcontext
from pathlib import Path, PurePosixPath
import re
from typing import Any, Callable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers, archives, dyld, ipa
from ..analysis_jobs import AnalysisJobBusyError, ProgramBusyError
from ..files import FileStoreError, FileTransfer, StoredFile, parse_file_id
from ..macho import MachoError, read_fat_slices, select_slice
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import RAW_BINARY_LOADER, ImportOptions, ProgramWorkspace, WorkspaceError
from .navigation import ToolInputError

_HEX_ADDRESS = re.compile(r"(?:0x)?([0-9a-f]{1,16})")
_TEXT_SNIFF_BYTES = 4096
_KNOWN_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
    b"MZ", b"dex\n", b"dey\n", b"vdex", b"\x00asm", b"!<arch>\n", b"dyld_v1",
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\xac\xed\x00\x05", b"bplist",
    b"\x1f\x8b", b"\xfd7zXZ\x00", b"BZh", b"\x28\xb5\x2f\xfd", b"7z\xbc\xaf\x27\x1c",
    b"\xed\xab\xee\xdb", b"xar!", b"MSCF", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"SQLite format 3\x00", b"BC\xc0\xde", b"\xde\xc0\x17\x0b",
)
_PLAIN_TEXT_EXTENSIONS = frozenset(
    ".json .js .mjs .cjs .ts .tsx .jsx .txt .md .markdown .xml .html .htm .css .scss .yaml .yml "
    ".toml .ini .cfg .conf .csv .tsv .log .plist .strings .py .rb .sh .bash .zsh .c .h .cpp .hpp "
    ".m .mm .swift .java .kt .go .rs .sql .svg .map .env .properties .gradle .xcconfig .pbxproj "
    ".entitlements .pem .crt .pub .asc".split()
)
_MARKUP_PREFIXES = ("<?xml", "<!doctype", "<html", "<plist", "<svg", "<manifest", "<script", "<head", "<body", "<div")
_CODE_MARKERS = ("=>", "function ", "const ", "let ", "var ", "export ", "import ", "module.exports", '":')
_LOADERS_ANN = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_DESTRUCTIVE_ANN = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

def _has_known_binary_magic(head: bytes) -> bool:
    return any(head.startswith(m) for m in _KNOWN_BINARY_MAGICS) or (len(head) >= 265 and head[257:263] in (b"ustar\x00", b"ustar "))

def _decode_utf8_prefix(sample: bytes, *, truncated: bool) -> str | None:
    for trim in (0, 1, 2, 3) if truncated else (0,):
        if trim and len(sample) <= trim:
            break
        try:
            return (sample[:-trim] if trim else sample).decode("utf-8")
        except UnicodeDecodeError:
            continue
    return None

def _read_sniff_head(target: Path) -> bytes:
    try:
        if not target.is_file():
            return b""
        with target.open("rb") as h:
            return h.read(_TEXT_SNIFF_BYTES)
    except OSError:
        return b""

def _sniff_plain_text_reason(head: bytes, display_name: str) -> str | None:
    if not head or b"\x00" in head or _has_known_binary_magic(head):
        return None
    has_bom = head.startswith(b"\xef\xbb\xbf")
    sample = head[3:] if has_bom else head
    if not sample or not (text := _decode_utf8_prefix(sample, truncated=len(head) == _TEXT_SNIFF_BYTES)):
        return None
    if sum(1 for c in text if c in "\t\n\r\f\v" or c.isprintable()) / len(text) < 0.95:
        return None
    if (ext := PurePosixPath(display_name).suffix.lower()) in _PLAIN_TEXT_EXTENSIONS:
        return f"检测到 {ext} UTF-8 纯文本内容"
    stripped = text.lstrip()
    if has_bom:
        return "检测到 UTF-8 BOM 纯文本内容"
    if stripped.startswith(("{", "[")) and any(t in stripped for t in ('"', ":", ",")):
        return "检测到 UTF-8 JSON 纯文本内容"
    if any(stripped.lower().startswith(p) for p in _MARKUP_PREFIXES):
        return "检测到 UTF-8 XML/HTML 纯文本内容"
    if stripped.startswith("#!"):
        return "检测到脚本纯文本内容"
    if ("\n" in text or "\r" in text) and (len(stripped) >= 16 or sum(1 for line in text.splitlines() if line.strip()) >= 2):
        return "检测到多行 UTF-8 纯文本内容"
    if len(stripped) >= 12 and any(m in stripped for m in _CODE_MARKERS):
        return "检测到脚本/代码纯文本内容"
    return "检测到 UTF-8 纯文本内容" if len(stripped) >= 24 and any(c in text for c in (" ", "\t")) else None

def _reject_plain_text_if_auto_loader(target: Path, *, display_name: str, requested: ImportOptions) -> None:
    if requested.loader == RAW_BINARY_LOADER:
        return
    head = _read_sniff_head(target)
    name = PurePosixPath(display_name).name or "input"
    if (reason := _sniff_plain_text_reason(head, name)) is not None:
        raise ToolInputError(
            f"拒绝自动导入纯文本文件 {name}（{reason}）：program_open 默认仅用于可执行文件或二进制镜像，"
            '不自动将纯文本文件按原始字节导入；若确需按原始二进制导入，请显式指定 loader="BinaryLoader" 与 language_id（可选 base_address）'
        )

def _parse_base_address(value: str) -> str:
    if (m := _HEX_ADDRESS.fullmatch(value.strip().lower())) is None:
        raise ToolInputError("base_address 必须是最多 64 位的十六进制地址，如 0x100000000")
    return f"0x{int(m.group(1), 16):x}"

def register_program_tools(
    registry: ToolRegistry, workspace: ProgramWorkspace, analysis_jobs: Any,
    submit_analysis: Callable[[str], object], transfer: FileTransfer, *, triage_plugin: Any | None = None,
) -> None:
    if callable(sfs := getattr(workspace, "set_file_store", None)):
        sfs(transfer.store)

    def _resolve(file_id: str, member: str | None) -> StoredFile:
        try:
            stored = transfer.store.get(parse_file_id(file_id))
            if member is None:
                return stored
            (extracted,) = archives.extract(transfer.store, stored, [member], max_bytes=transfer.max_upload_bytes)
        except (FileStoreError, archives.ArchiveError) as error:
            raise ToolInputError(str(error)) from error
        return extracted.stored

    def _refuse_whole_archive(stored: StoredFile) -> None:
        detected = stored.format
        if not detected.archive or detected.format == "apk":
            return
        kind = detected.format
        if kind == "ipa":
            executable = ipa.main_executable(transfer.store.blob_path(stored.file_id))
            raise ToolInputError(f"该文件是 {kind} 压缩包，不能整体打开；先用 files(action='inspect') 列出可加载成员，再调用 program(action='open', args={{'member': ...}})；主可执行文件：{executable}")
        raise ToolInputError(f"该文件是 {kind} 压缩包，不能整体打开；先用 files(action='inspect') 列出可加载成员，再调用 program(action='open', args={{'member': ...}})")

    def program_open(
        binary_path: str | None = None, file_id: str | None = None, program_id: str | None = None,
        analyze: bool = True, language_id: str | None = None, compiler_spec_id: str | None = None,
        loader: str | None = None, fat_arch: str | None = None, dyld_image: str | None = None,
        analysis_profile: Literal["turbo", "fast", "full"] = "fast", member: str | None = None, base_address: str | None = None,
    ) -> dict[str, object]:
        if sum(x is not None for x in (binary_path, file_id, program_id)) != 1:
            raise ToolInputError("必须且只能提供 binary_path、file_id 或 program_id 之一")
        for label, value in (("program_id", program_id), ("language_id", language_id), ("compiler_spec_id", compiler_spec_id), ("loader", loader), ("fat_arch", fat_arch), ("dyld_image", dyld_image), ("member", member)):
            if value is not None and not value.strip():
                raise ToolInputError(f"{label} 不能为空字符串")
        if program_id is not None and any(o is not None for o in (language_id, compiler_spec_id, loader, fat_arch, dyld_image, member, base_address)):
            raise ToolInputError("恢复已有会话 program_id 时不能同时指定导入选项")
        if dyld_image is not None and fat_arch is not None:
            raise ToolInputError("dyld_image 与 fat_arch 互斥：缓存镜像不是胖二进制切片")
        if member is not None and file_id is None:
            raise ToolInputError("member 只能与 file_id（压缩包上传所得）一起使用")
        base = None
        if base_address is not None:
            base = _parse_base_address(base_address)
            if dyld_image is not None:
                raise ToolInputError("base_address 不能与 dyld_image 同用")
            if (loader or RAW_BINARY_LOADER) != RAW_BINARY_LOADER:
                raise ToolInputError("base_address 只适用于原始镜像加载器 loader=BinaryLoader")
            if language_id is None:
                raise ToolInputError("原始镜像没有可识别的头部，必须给 language_id（如 AARCH64:LE:64:v8A）；用 program_loaders 查看可选语言")
            loader = RAW_BINARY_LOADER
        requested = ImportOptions(language_id=language_id, compiler_spec_id=compiler_spec_id, loader=loader, fat_arch=fat_arch, dyld_image=dyld_image, base_address=base)
        try:
            return _open(binary_path, file_id, program_id, member, analyze, requested, analysis_profile)
        except (MachoError, dyld.DyldError) as error:
            raise ToolInputError(str(error)) from error

    def _open(
        binary_path: str | None, file_id: str | None, restore_id: str | None,
        member: str | None, analyze: bool, requested: ImportOptions, analysis_profile: str,
    ) -> dict[str, object]:
        if restore_id is not None:
            opened = workspace.restore_program(restore_id.strip())
            result: dict[str, object] = {"program_id": opened.program_id, "source": workspace.source_of(opened.program_id)}
        elif file_id is not None:
            stored = _resolve(file_id, member)
            if member is None:
                _refuse_whole_archive(stored)
            blob = transfer.store.blob_path(stored.file_id)
            if stored.format.format == "gzf" and blob.suffix.lower() != ".gzf":
                raise ToolInputError("Ghidra 的 GzfLoader 只认 .gzf 结尾的文件名：重新上传时把 filename 设为 *.gzf")
            _reject_plain_text_if_auto_loader(blob, display_name=(PurePosixPath(member).name if member is not None else stored.name) or blob.name, requested=requested)
            opened = workspace.open_program(blob, analyze=False, extra_root=transfer.store.root, import_options=requested, content_sha256=stored.sha256, client_name=f"file_id {stored.file_id}", source=stored.source)
            result = {"program_id": opened.program_id, "file_id": stored.file_id, "source": stored.source}
        else:
            assert binary_path is not None
            if workspace.input_root is None:
                raise ToolInputError("binary_path 需要配置 GHIDRA_MCP_INPUT_ROOT；请改用 file_id")
            cand = Path(binary_path)
            try:
                rc = cand.resolve()
                inside = rc.is_relative_to(workspace.input_root)
            except OSError:
                rc, inside = None, False
            if rc is not None and inside:
                _reject_plain_text_if_auto_loader(rc, display_name=cand.name, requested=requested)
            opened = workspace.open_program(cand, analyze=False, import_options=requested)
            result = {"program_id": opened.program_id, "source": {"binary_path": binary_path}}

        program_id = opened.program_id
        result["reused"] = opened.reused
        if (sel := next((x.get("fat_arch") for x in workspace.list_open() if x["program_id"] == program_id), None)) is not None:
            result["fat_arch"] = sel
        if callable(ls := getattr(workspace, "load_seed_catalog", None)):
            try:
                cat = ls(program_id)
            except Exception:
                cat = None
            if cat is not None and (sf := getattr(cat, "functions", None)) is not None:
                result["seed_functions_count"] = len(sf)
        if not analyze:
            return result
        if (active := analysis_jobs.active_job_for(program_id)) is not None:
            active_profile = active.get("profile")
            if active_profile is not None and not analyzers.covers(str(active_profile), analysis_profile):
                raise ToolInputError(
                    f"程序 {program_id} 已有正在进行的分析任务（analysis_job_id={active['analysis_job_id']}，状态 {active['status']}，"
                    f"profile={active_profile}），无法满足请求的 analysis_profile={analysis_profile}；请先用 analysis_status 等待完成，或用 analysis_cancel 取消后再发起新分析"
                )
            return {**result, "analysis_job_id": active["analysis_job_id"], "status": active["status"], "analysis_profile": active_profile}
        from ..server import current_program_locks

        locks = (
            getattr(workspace, "_program_locks", None)
            or getattr(workspace, "_eviction_program_locks", None)
            or current_program_locks()
        )
        reuse_read = locks is not None and (
            (callable(has_turn := getattr(locks, "has_current_thread_turn", None)) and bool(has_turn(program_id, is_read=True)))
            or (callable(can_reuse := getattr(locks, "can_reuse_delegated_turn", None)) and bool(can_reuse(program_id, is_read=True)))
        )
        read_ctx = (
            nullcontext()
            if (locks is None or reuse_read or not callable(hold_read := getattr(locks, "hold_read", None)))
            else hold_read(program_id)
        )
        with read_ctx:
            if callable(cfn := getattr(workspace, "contains", None)) and not cfn(program_id):
                raise WorkspaceError(f"程序会话不存在：{program_id}")
            recorded = workspace.analysis_state(program_id)["analysis_profile"]
            if analyzers.covers(recorded, analysis_profile):
                return {**result, "analysis_job_id": None, "status": "already_analyzed", "analysis_profile": recorded}
            api = gfn(program_id) if callable(gfn := getattr(workspace, "get", None)) else None
            cp = gp() if api is not None and callable(gp := getattr(api, "getCurrentProgram", None)) else None
            traits = analyzers.detect_program_traits(cp) if cp is not None else None
            known: list[str] | None = None
            if callable(nf := getattr(workspace, "analyzer_names", None)):
                try:
                    known = list(nf(program_id)) or None
                except Exception:
                    known = None
        plan = analyzers.plan_for_profile(analysis_profile, None, known, traits=traits)
        try:
            job = analysis_jobs.create_and_submit(program_id, submit_analysis, plan)
        except AnalysisJobBusyError:
            if (active := analysis_jobs.active_job_for(program_id)) is not None:
                active_profile = active.get("profile")
                if active_profile is not None and not analyzers.covers(str(active_profile), analysis_profile):
                    raise ToolInputError(
                        f"程序 {program_id} 已有正在进行的分析任务（analysis_job_id={active['analysis_job_id']}，状态 {active['status']}，"
                        f"profile={active_profile}），无法满足请求的 analysis_profile={analysis_profile}；请先用 analysis_status 等待完成，或用 analysis_cancel 取消后再发起新分析"
                    ) from None
                return {**result, "analysis_job_id": active["analysis_job_id"], "status": active["status"], "analysis_profile": active_profile}
            raise
        except BaseException:
            if not opened.reused:
                reserve_ctx = analysis_jobs.reserve_close(program_id) if callable(getattr(analysis_jobs, "reserve_close", None)) else nullcontext()
                close_lock_ctx = locks.hold(program_id, timeout=0) if (locks is not None and callable(getattr(locks, "hold", None))) else nullcontext()
                try:
                    with reserve_ctx, close_lock_ctx:
                        workspace.close(program_id)
                except (ProgramBusyError, WorkspaceError, TimeoutError):
                    pass
            raise
        return {**result, "analysis_job_id": str(job["analysis_job_id"]), "status": str(job["status"]), "analysis_profile": plan.label}

    def program_loaders(
        file_id: str, member: str | None = None, fat_arch: str | None = None,
        contains: str | None = None, offset: int = 0, limit: int = 100,
    ) -> dict[str, object]:
        if offset < 0:
            raise ToolInputError("offset 不得小于 0")
        if not 1 <= limit <= 1000:
            raise ToolInputError("limit 必须在 1 到 1000 之间")
        stored = _resolve(file_id, member)
        blob = transfer.store.blob_path(stored.file_id)
        try:
            slices = read_fat_slices(blob)
            if slices is None:
                if fat_arch is not None:
                    raise MachoError("输入不是胖二进制，不能指定 fat_arch")
                chosen = None
            elif fat_arch is None:
                available = ", ".join(x.arch for x in slices)
                raise MachoError(f"输入是胖二进制；请用 fat_arch 选择切片，可用切片：{available}")
            else:
                chosen = select_slice(slices, fat_arch)
        except MachoError as error:
            raise ToolInputError(str(error)) from error
        needle = None if contains is None else contains.lower()
        matched = [
            r for r in workspace.runtime.load_specs(blob, chosen)
            if needle is None or any(needle in str(r[k] or "").lower() for k in ("loader", "loader_name", "language_id", "compiler_spec_id"))
        ]
        end = offset + limit
        return {
            "file_id": stored.file_id, "source": stored.source, "format": stored.format.to_json(),
            "fat_arch": None if chosen is None else chosen.arch, "total": len(matched),
            "offset": offset, "next_offset": end if end < len(matched) else None, "specs": matched[offset:end],
        }

    def program_list(parent_file_id: str | None = None, include_restorable: bool = False) -> list[dict[str, Any]]:
        if parent_file_id is not None:
            try:
                parent_file_id = parse_file_id(parent_file_id)
            except FileStoreError as error:
                raise ToolInputError(str(error)) from error
        return workspace.list_open(parent_file_id, include_restorable=True) if include_restorable else workspace.list_open(parent_file_id)

    def program_info(program_id: str) -> dict[str, object]:
        info = dict(workspace.describe(program_id))
        if triage_plugin is not None and triage_plugin.enabled and (ext := triage_plugin.program_info_extension(program_id)) is not None:
            info["triage_plugin"] = ext
        return info

    def program_close(program_id: str) -> dict[str, str]:
        resolved_id = program_id
        if isinstance(program_id, str) and program_id.strip() and callable(resolver := getattr(workspace, "resolve_program_id", None)):
            try:
                resolved_id = str(resolver(program_id.strip(), include_restorable=False))
            except TypeError:
                resolved_id = str(resolver(program_id.strip()))
        with analysis_jobs.reserve_close(resolved_id):
            workspace.close(resolved_id)
        return {"closed": resolved_id}

    def program_delete(program_id: str, force: bool = False) -> dict[str, Any]:
        if not isinstance(program_id, str) or not program_id.strip():
            raise ToolInputError("program_id 不能为空字符串")
        try:
            resolved_id = workspace.resolve_program_id(program_id.strip(), include_restorable=True)
        except ToolInputError:
            raise
        except KeyError as error:
            raise ToolInputError(f"程序会话不存在：{program_id}") from error
        if callable(ha := getattr(analysis_jobs, "has_active_for", None)) and ha(resolved_id):
            raise ToolInputError(f"程序 {program_id} 正在进行自动分析，无法删除；请先调用 analysis_cancel 取消分析并等待终态后再删除")
        if force and workspace.contains(resolved_id) and callable(rc := getattr(analysis_jobs, "reserve_close", None)):
            with rc(resolved_id):
                return workspace.delete_program(resolved_id, force=True)
        return workspace.delete_program(resolved_id, force=force)

    for name, summary, io, when, fn, kw in (
        ("program_open", "打开二进制并建立独立程序会话。", "输入 file_id、binary_path 或 program_id 之一及可选 member/fat_arch/dyld_image/loader/language_id/base_address/analyze/analysis_profile；同步建项并按需异步分析。", "分析任何二进制前首先调用；analyze=true 后用 analysis_status 轮询。", program_open, {"scope": "workspace", "contract_version": 6}),
        ("program_loaders", "列出 Ghidra 能用哪些加载器、语言与编译器规格加载一个存储文件。", "输入 file_id 及可选 member/fat_arch/contains/offset/limit；返回可用 LoadSpec 列表；不建立项目。", "自动识别错误或原始镜像在 program_open 前选择加载器与语言。", program_loaders, {"annotations": _LOADERS_ANN}),
        ("program_list", "列出当前进程拥有的程序会话；传 include_restorable=true 时同时列出磁盘可恢复的历史项目。", "输入可选 parent_file_id 与 include_restorable；返回程序会话列表，不含服务端路径；只读。", "恢复上下文或查看已打开会话时调用。", program_list, {"contract_version": 2}),
        ("program_info", "读取一个程序的格式、语言、地址范围与项目来源信息。", "输入程序会话标识；返回来源、格式、语言、分析档位、ObjC 消息状态与 JVM 堆上限；只读。", "建立程序级上下文或确认是否需要重分析时调用。", program_info, {"contract_version": 4}),
        ("program_close", "关闭程序会话并释放对应 Ghidra 上下文。", "输入程序会话标识；保存并关闭释放资源，有活跃分析时拒绝。", "完成程序操作后调用。", program_close, {"annotations": _DESTRUCTIVE_ANN}),
        ("program_delete", "永久删除程序的 Ghidra 项目文件与全部磁盘 sidecar 缓存（保留 FileStore 原始文件）。", "输入程序会话标识 program_id 与 force（默认 false）；示例：`program_delete(program_id=\"<id>\", force=True)` 可强制关闭并删除磁盘项目及缓存；有活跃分析时拒绝。", "清理陈旧项目或回收磁盘空间时调用；仅释放会话改用 program_close。", program_delete, {"annotations": _DESTRUCTIVE_ANN}),
    ):
        registry.register(ToolDefinition(name, f"{summary}\n\n输入输出与副作用：{io}\n\n何时使用：{when}\n", fn, **kw))
