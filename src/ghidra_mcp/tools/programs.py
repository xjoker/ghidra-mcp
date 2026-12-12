"""程序会话生命周期工具。"""

from pathlib import Path, PurePosixPath
import re
from typing import Any, Callable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers, archives, dyld, ipa
from ..files import FileStoreError, FileTransfer, StoredFile, parse_file_id
from ..macho import MachoError, read_fat_slices, select_slice
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import RAW_BINARY_LOADER, ImportOptions, ProgramWorkspace
from .navigation import ToolInputError

_HEX_ADDRESS = re.compile(r"(?:0x)?([0-9a-f]{1,16})")
_TEXT_SNIFF_BYTES = 4096
_KNOWN_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF
    b"\xfe\xed\xfa\xce",  # Mach-O 32 BE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"\xca\xfe\xba\xbe",  # Mach-O Fat / Java class
    b"\xbe\xba\xfe\xca",  # Mach-O Fat swapped
    b"\xca\xfe\xba\xbf",  # Mach-O Fat 64
    b"\xbf\xba\xfe\xca",  # Mach-O Fat 64 swapped
    b"MZ",  # PE / DOS
    b"dex\n",  # Android DEX
    b"dey\n",  # Android ODEX
    b"vdex",  # Android VDEX
    b"\x00asm",  # WebAssembly
    b"!<arch>\n",  # Unix ar / static library
    b"dyld_v1",  # Apple dyld_shared_cache
    b"PK\x03\x04",  # ZIP / APK / IPA / JAR
    b"PK\x05\x06",  # Empty ZIP
    b"PK\x07\x08",  # Spanned ZIP
    b"\xac\xed\x00\x05",  # Ghidra GZF / Java serialized stream
    b"bplist",  # Apple binary plist
    b"\x1f\x8b",  # gzip
    b"\xfd7zXZ\x00",  # xz
    b"BZh",  # bzip2
    b"\x28\xb5\x2f\xfd",  # zstd
    b"7z\xbc\xaf\x27\x1c",  # 7-Zip
    b"\xed\xab\xee\xdb",  # RPM
    b"xar!",  # XAR / PKG
    b"MSCF",  # CAB
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # MSI / OLE
    b"SQLite format 3\x00",  # SQLite
    b"BC\xc0\xde",  # LLVM bitcode
    b"\xde\xc0\x17\x0b",  # LLVM bitcode wrapper
)
_PLAIN_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".json",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".txt",
        ".md",
        ".markdown",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".csv",
        ".tsv",
        ".log",
        ".plist",
        ".strings",
        ".py",
        ".rb",
        ".sh",
        ".bash",
        ".zsh",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".m",
        ".mm",
        ".swift",
        ".java",
        ".kt",
        ".go",
        ".rs",
        ".sql",
        ".svg",
        ".map",
        ".env",
        ".properties",
        ".gradle",
        ".xcconfig",
        ".pbxproj",
        ".entitlements",
        ".pem",
        ".crt",
        ".pub",
        ".asc",
    }
)
_MARKUP_PREFIXES: tuple[str, ...] = (
    "<?xml",
    "<!doctype",
    "<html",
    "<plist",
    "<svg",
    "<manifest",
    "<script",
    "<head",
    "<body",
    "<div",
)
_CODE_MARKERS: tuple[str, ...] = (
    "=>",
    "function ",
    "const ",
    "let ",
    "var ",
    "export ",
    "import ",
    "module.exports",
    '":',
)


def _has_known_binary_magic(head: bytes) -> bool:
    if any(head.startswith(magic) for magic in _KNOWN_BINARY_MAGICS):
        return True
    if len(head) >= 265 and head[257:263] in (b"ustar\x00", b"ustar "):
        return True
    return False


def _decode_utf8_prefix(sample: bytes, *, truncated: bool) -> str | None:
    try:
        return sample.decode("utf-8")
    except UnicodeDecodeError:
        if not truncated:
            return None
        # 4096 字节截断可能正好落在多字节 UTF-8 字符中间；回退最多 3 字节重试。
        for trim in (1, 2, 3):
            if len(sample) <= trim:
                break
            try:
                return sample[:-trim].decode("utf-8")
            except UnicodeDecodeError:
                continue
        return None


def _read_sniff_head(target: Path) -> bytes:
    """读取文件前 4096 字节供纯文本嗅探；不可读或非普通文件时返回空字节。"""

    try:
        if not target.is_file():
            return b""
        with target.open("rb") as handle:
            return handle.read(_TEXT_SNIFF_BYTES)
    except OSError:
        return b""


def _sniff_plain_text_reason(head: bytes, display_name: str) -> str | None:
    """分析文件头部字节，判断其是否为非可执行纯文本文件；若是则返回简短原因。"""

    if not head or b"\x00" in head or _has_known_binary_magic(head):
        return None
    has_bom = head.startswith(b"\xef\xbb\xbf")
    sample = head[3:] if has_bom else head
    if not sample:
        return None
    text = _decode_utf8_prefix(sample, truncated=len(head) == _TEXT_SNIFF_BYTES)
    if text is None or not text:
        return None
    printable_count = sum(1 for ch in text if ch in "\t\n\r\f\v" or ch.isprintable())
    if printable_count / len(text) < 0.95:
        return None
    ext = PurePosixPath(display_name).suffix.lower()
    if ext in _PLAIN_TEXT_EXTENSIONS:
        return f"检测到 {ext} UTF-8 纯文本内容"
    stripped = text.lstrip()
    lowered = stripped.lower()
    if has_bom:
        return "检测到 UTF-8 BOM 纯文本内容"
    if stripped.startswith(("{", "[")) and any(tok in stripped for tok in ('"', ":", ",")):
        return "检测到 UTF-8 JSON 纯文本内容"
    if any(lowered.startswith(prefix) for prefix in _MARKUP_PREFIXES):
        return "检测到 UTF-8 XML/HTML 纯文本内容"
    if stripped.startswith("#!"):
        return "检测到脚本纯文本内容"
    if ("\n" in text or "\r" in text) and (
        len(stripped) >= 16 or sum(1 for line in text.splitlines() if line.strip()) >= 2
    ):
        return "检测到多行 UTF-8 纯文本内容"
    if len(stripped) >= 12 and any(marker in stripped for marker in _CODE_MARKERS):
        return "检测到脚本/代码纯文本内容"
    if len(stripped) >= 24 and any(ch in text for ch in (" ", "\t")):
        return "检测到 UTF-8 纯文本内容"
    return None


def _reject_plain_text_if_auto_loader(
    target: Path,
    *,
    display_name: str,
    requested: ImportOptions,
) -> None:
    """自动识别模式下拒绝将纯文本文件当作原始二进制导入 Ghidra。"""

    if requested.loader == RAW_BINARY_LOADER:
        return
    head = _read_sniff_head(target)
    name = PurePosixPath(display_name).name or "input"
    reason = _sniff_plain_text_reason(head, name)
    if reason is None:
        return
    raise ToolInputError(
        f"拒绝自动导入纯文本文件 {name}（{reason}）：program_open 默认仅用于可执行文件或二进制镜像，"
        "不自动将纯文本文件按原始字节导入；若确需按原始二进制导入，"
        '请显式指定 loader="BinaryLoader" 与 language_id（可选 base_address）'
    )


def _parse_base_address(value: str) -> str:
    """原始镜像基址：十六进制（可带 0x），最多 64 位；归一为小写 `0x...`。"""

    match = _HEX_ADDRESS.fullmatch(value.strip().lower())
    if match is None:
        raise ToolInputError("base_address 必须是最多 64 位的十六进制地址，如 0x100000000")
    return f"0x{int(match.group(1), 16):x}"


def register_program_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
    transfer: FileTransfer,
    *,
    triage_plugin: Any | None = None,
) -> None:
    set_file_store = getattr(workspace, "set_file_store", None)
    if callable(set_file_store):
        set_file_store(transfer.store)

    def _resolve(file_id: str, member: str | None) -> StoredFile:
        """file_id 指向的存储文件；给了 member 时先把该成员提取为存储文件（幂等）。"""

        try:
            stored = transfer.store.get(parse_file_id(file_id))
            if member is None:
                return stored
            (extracted,) = archives.extract(
                transfer.store, stored, [member], max_bytes=transfer.max_upload_bytes
            )
        except (FileStoreError, archives.ArchiveError) as error:
            raise ToolInputError(str(error)) from error
        return extracted.stored

    def _refuse_whole_archive(stored: StoredFile) -> None:
        detected = stored.format
        # APK 交给 Ghidra 的 ApkLoader（合并全部 classes*.dex）；其余压缩包没有对应的加载器。
        if not detected.archive or detected.format == "apk":
            return
        kind = detected.format
        if kind == "ipa":
            executable = ipa.main_executable(transfer.store.blob_path(stored.file_id))
            raise ToolInputError(
                f"该文件是 {kind} 压缩包，不能整体打开；先用 files(action='inspect') 列出可加载成员，"
                f"再调用 program(action='open', args={{'member': ...}})；主可执行文件：{executable}"
            )
        raise ToolInputError(
            f"该文件是 {kind} 压缩包，不能整体打开；先用 files(action='inspect') 列出可加载成员，"
            "再调用 program(action='open', args={'member': ...})"
        )

    def program_open(
        binary_path: str | None = None,
        file_id: str | None = None,
        program_id: str | None = None,
        analyze: bool = True,
        language_id: str | None = None,
        compiler_spec_id: str | None = None,
        loader: str | None = None,
        fat_arch: str | None = None,
        dyld_image: str | None = None,
        analysis_profile: Literal["turbo", "fast", "full"] = "fast",
        member: str | None = None,
        base_address: str | None = None,
    ) -> dict[str, object]:
        provided = sum(item is not None for item in (binary_path, file_id, program_id))
        if provided != 1:
            raise ToolInputError("必须且只能提供 binary_path、file_id 或 program_id 之一")
        for label, value in (
            ("program_id", program_id),
            ("language_id", language_id),
            ("compiler_spec_id", compiler_spec_id),
            ("loader", loader),
            ("fat_arch", fat_arch),
            ("dyld_image", dyld_image),
            ("member", member),
        ):
            if value is not None and not value.strip():
                raise ToolInputError(f"{label} 不能为空字符串")
        if program_id is not None and any(
            opt is not None
            for opt in (
                language_id,
                compiler_spec_id,
                loader,
                fat_arch,
                dyld_image,
                member,
                base_address,
            )
        ):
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
                raise ToolInputError(
                    "原始镜像没有可识别的头部，必须给 language_id（如 AARCH64:LE:64:v8A）；"
                    "用 program_loaders 查看可选语言"
                )
            loader = RAW_BINARY_LOADER
        requested = ImportOptions(
            language_id=language_id,
            compiler_spec_id=compiler_spec_id,
            loader=loader,
            fat_arch=fat_arch,
            dyld_image=dyld_image,
            base_address=base,
        )
        try:
            return _open(
                binary_path,
                file_id,
                program_id,
                member,
                analyze,
                requested,
                analysis_profile,
            )
        except (MachoError, dyld.DyldError) as error:
            raise ToolInputError(str(error)) from error

    def _open(
        binary_path: str | None,
        file_id: str | None,
        restore_id: str | None,
        member: str | None,
        analyze: bool,
        requested: ImportOptions,
        analysis_profile: str,
    ) -> dict[str, object]:
        if restore_id is not None:
            opened = workspace.restore_program(restore_id.strip())
            result: dict[str, object] = {
                "program_id": opened.program_id,
                "source": workspace.source_of(opened.program_id),
            }
        elif file_id is not None:
            stored = _resolve(file_id, member)
            if member is None:
                _refuse_whole_archive(stored)
            blob = transfer.store.blob_path(stored.file_id)
            if stored.format.format == "gzf" and blob.suffix.lower() != ".gzf":
                raise ToolInputError(
                    "Ghidra 的 GzfLoader 只认 .gzf 结尾的文件名：重新上传时把 filename 设为 *.gzf"
                )
            display_name = (
                PurePosixPath(member).name if member is not None else stored.name
            ) or blob.name
            _reject_plain_text_if_auto_loader(
                blob,
                display_name=display_name,
                requested=requested,
            )
            opened = workspace.open_program(
                blob,
                analyze=False,
                extra_root=transfer.store.root,
                import_options=requested,
                content_sha256=stored.sha256,
                client_name=f"file_id {stored.file_id}",
                source=stored.source,
            )
            result = {
                "program_id": opened.program_id,
                "file_id": stored.file_id,
                "source": stored.source,
            }
        else:
            assert binary_path is not None
            if workspace.input_root is None:
                raise ToolInputError("binary_path 需要配置 GHIDRA_MCP_INPUT_ROOT；请改用 file_id")
            candidate = Path(binary_path)
            try:
                resolved_candidate = candidate.resolve()
                inside_root = resolved_candidate.is_relative_to(workspace.input_root)
            except OSError:
                resolved_candidate = None
                inside_root = False
            if resolved_candidate is not None and inside_root:
                _reject_plain_text_if_auto_loader(
                    resolved_candidate,
                    display_name=candidate.name,
                    requested=requested,
                )
            opened = workspace.open_program(
                candidate, analyze=False, import_options=requested
            )
            result = {
                "program_id": opened.program_id,
                "source": {"binary_path": binary_path},
            }
        program_id = opened.program_id
        result["reused"] = opened.reused
        selected = next(
            (
                item.get("fat_arch")
                for item in workspace.list_open()
                if item["program_id"] == program_id
            ),
            None,
        )
        if selected is not None:
            result["fat_arch"] = selected
        load_seeds = getattr(workspace, "load_seed_catalog", None)
        if callable(load_seeds):
            try:
                catalog = load_seeds(program_id)
            except Exception:
                catalog = None
            if catalog is not None:
                seed_functions = getattr(catalog, "functions", None)
                if seed_functions is not None:
                    result["seed_functions_count"] = len(seed_functions)
        if not analyze:
            return result
        active = analysis_jobs.active_job_for(program_id)
        if active is not None:
            active_profile = active.get("profile")
            if active_profile is not None and not analyzers.covers(
                str(active_profile), analysis_profile
            ):
                raise ToolInputError(
                    f"程序 {program_id} 已有正在进行的分析任务（analysis_job_id="
                    f"{active['analysis_job_id']}，状态 {active['status']}，"
                    f"profile={active_profile}），无法满足请求的 analysis_profile={analysis_profile}；"
                    "请先用 analysis_status 等待完成，或用 analysis_cancel 取消后再发起新分析"
                )
            return {
                **result,
                "analysis_job_id": active["analysis_job_id"],
                "status": active["status"],
                "analysis_profile": active_profile,
            }
        recorded = workspace.analysis_state(program_id)["analysis_profile"]
        if analyzers.covers(recorded, analysis_profile):
            # 同样的字节已按该档位分析过：沿用持久化的结果，不重复分析。
            return {
                **result,
                "analysis_job_id": None,
                "status": "already_analyzed",
                "analysis_profile": recorded,
            }
        get_fn = getattr(workspace, "get", None)
        api = get_fn(program_id) if callable(get_fn) else None
        get_program = getattr(api, "getCurrentProgram", None) if api is not None else None
        current_program = get_program() if callable(get_program) else None
        traits = analyzers.detect_program_traits(current_program) if current_program is not None else None
        known_analyzers: list[str] | None = None
        names_fn = getattr(workspace, "analyzer_names", None)
        if callable(names_fn):
            try:
                detected_names = list(names_fn(program_id))
                if detected_names:
                    known_analyzers = detected_names
            except Exception:
                known_analyzers = None
        plan = analyzers.plan_for_profile(analysis_profile, None, known_analyzers, traits=traits)
        try:
            job = analysis_jobs.create_and_submit(program_id, submit_analysis, plan)
        except BaseException:
            if not opened.reused:
                workspace.close(program_id)
            raise
        return {
            **result,
            "analysis_job_id": str(job["analysis_job_id"]),
            "status": str(job["status"]),
            "analysis_profile": plan.label,
        }

    def program_loaders(
        file_id: str,
        member: str | None = None,
        fat_arch: str | None = None,
        contains: str | None = None,
        offset: int = 0,
        limit: int = 100,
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
                available = ", ".join(item.arch for item in slices)
                raise MachoError(f"输入是胖二进制；请用 fat_arch 选择切片，可用切片：{available}")
            else:
                chosen = select_slice(slices, fat_arch)
        except MachoError as error:
            raise ToolInputError(str(error)) from error
        rows = workspace.runtime.load_specs(blob, chosen)
        needle = None if contains is None else contains.lower()
        matched = [
            row
            for row in rows
            if needle is None
            or any(
                needle in str(row[key] or "").lower()
                for key in ("loader", "loader_name", "language_id", "compiler_spec_id")
            )
        ]
        end = offset + limit
        return {
            "file_id": stored.file_id,
            "source": stored.source,
            "format": stored.format.to_json(),
            "fat_arch": None if chosen is None else chosen.arch,
            "total": len(matched),
            "offset": offset,
            "next_offset": end if end < len(matched) else None,
            "specs": matched[offset:end],
        }

    def program_list(
        parent_file_id: str | None = None,
        include_restorable: bool = False,
    ) -> list[dict[str, Any]]:
        if parent_file_id is not None:
            try:
                parent_file_id = parse_file_id(parent_file_id)
            except FileStoreError as error:
                raise ToolInputError(str(error)) from error
        if include_restorable:
            return workspace.list_open(parent_file_id, include_restorable=True)
        return workspace.list_open(parent_file_id)

    def program_info(program_id: str) -> dict[str, object]:
        info = dict(workspace.describe(program_id))
        if triage_plugin is not None and triage_plugin.enabled:
            ext = triage_plugin.program_info_extension(program_id)
            if ext is not None:
                info["triage_plugin"] = ext
        return info

    def program_close(program_id: str) -> dict[str, str]:
        with analysis_jobs.reserve_close(program_id):
            workspace.close(program_id)
        return {"closed": program_id}

    def program_delete(program_id: str, force: bool = False) -> dict[str, Any]:
        if not isinstance(program_id, str) or not program_id.strip():
            raise ToolInputError("program_id 不能为空字符串")
        normalized_id = program_id.strip()
        try:
            resolved_id = workspace.resolve_program_id(normalized_id, include_restorable=True)
        except ToolInputError:
            raise
        except KeyError as error:
            raise ToolInputError(f"程序会话不存在：{program_id}") from error
        has_active = getattr(analysis_jobs, "has_active_for", None)
        if callable(has_active) and has_active(resolved_id):
            raise ToolInputError(
                f"程序 {program_id} 正在进行自动分析，无法删除；"
                "请先调用 analysis_cancel 取消分析并等待终态后再删除"
            )
        if force and workspace.contains(resolved_id):
            reserve_close = getattr(analysis_jobs, "reserve_close", None)
            if callable(reserve_close):
                with reserve_close(resolved_id):
                    return workspace.delete_program(resolved_id, force=True)
        return workspace.delete_program(resolved_id, force=force)

    definitions = (
        ToolDefinition(
            "program_open",
            """打开二进制并建立独立程序会话。

输入输出与副作用：输入 file_id（上传所得）或输入根目录内的 binary_path，二者必须且只能给一个，以及是否分析；file_id 是 zip 家族压缩包（IPA、APK、AAR、JAR、zip）时可用 member 给出成员路径（取自 file_inspect），先把该成员提取为类别 extracted 的存储文件（同一成员重复调用返回同一个文件），再像普通上传一样打开，fat_arch 等选项照常作用于该成员，成员不存在时报错并给出相近的成员名；IPA、AAR、JAR、zip 不带 member 时报错并提示改用 member，APK 不带 member 时交给 Ghidra 的 ApkLoader 打开其 DEX 代码；可选 language_id、compiler_spec_id、loader（加载器类名，取自 program_loaders 的 loader 字段，如 ElfLoader、PeLoader、BinaryLoader）覆盖 Ghidra 的自动识别（不同组合各自建立独立项目）；没有可识别头部的原始镜像用 base_address（十六进制，如 0x100000000）作为 Raw Binary 加载器的基址，此时 loader 默认为 BinaryLoader 且必须给 language_id，基址计入项目身份；输入是 dyld_shared_cache（先用 dyld_cache_images 传齐子缓存并列出镜像）时必须用 dyld_image 给出镜像安装路径（如 /System/Library/Frameworks/Security.framework/Security），经 12.2 的 DyldCacheExtractLoader 导入该镜像并自动带入 libobjc、常量数据与文本桩以改善分析，项目名为“缓存名@镜像名”，子缓存缺失、镜像不存在或与 fat_arch 同用时报错；输入是通用（胖）Mach-O 时必须用 fat_arch（如 arm64、arm64e、x86_64，按 CPU 子类型区分）选择切片，未指定时报错并列出可用切片，不会静默选第一个；同步建立并持久化基础项目；项目身份由文件字节的 sha256 加导入选项决定而与路径无关，同样的字节再次上传或从压缩包再次提取会复用已有项目与既有分析，并且本服务已打开该项目时直接返回既有会话（reused=true）而不是重复打开；结果含实际打开的 file_id 与来源 source（{file_id, member}，member 仅对提取所得的文件非空；binary_path 打开时为 {binary_path}），不返回服务端存储路径；analyze=true 时按 analysis_profile 异步分析（fast 为默认，关闭 Objective-C Message Analyzer、Decompiler Switch Analysis、Call-Fixup Installer、Basic Constant Reference Analyzer、Create Address Tables 与 Stack，其中 Objective-C 消息在 decompile_function 时按需解析；full 为 Ghidra 全部默认分析器），返回异步任务标识与 queued 状态，已按该档位分析过的项目返回 already_analyzed 且不重复分析，该程序已有分析任务时返回那个任务；分析期间其他程序的工具照常运行，仅该程序的工具会快速失败并指向 analysis_status。

何时使用：分析任何二进制前首先调用；上传的文件用 file_upload_create 取得 file_id，先 file_inspect 看清格式，预置在输入根目录的文件用 binary_path；IPA 的组件、APK 里的 lib/<abi>/*.so 用 member 直接打开；自动识别不对或是原始镜像时先 program_loaders 选加载器与语言；系统框架只存在于 dyld_shared_cache，先 dyld_cache_images 再带 dyld_image 调用；iOS 通用二进制先不带 fat_arch 调用一次即可读到切片列表；analyze=true 后用 analysis_status 轮询（分析期间可以继续操作其他程序），已有会话时改用 program_list；追求最完整的 Objective-C 消息解析且愿意等待时传 analysis_profile=full。
""",
            program_open,
            scope="workspace",
            contract_version=6,
        ),
        ToolDefinition(
            "program_loaders",
            """列出 Ghidra 能用哪些加载器、语言与编译器规格加载一个存储文件。

输入输出与副作用：输入 file_id，可选 member（压缩包成员路径，先幂等提取为存储文件）、fat_arch（胖二进制必须指定切片）、contains（按加载器类名、显示名、语言或编译器规格子串过滤，不区分大小写）、偏移与数量（1 到 1000，默认 100）；在这些字节上调用 Ghidra 12.2 的 LoaderService.getAllSupportedLoadSpecs，返回文件信息、来源、格式、所选切片、total 与 next_offset，以及 specs：loader（加载器类名，原样交给 program_open 的 loader）、loader_name（显示名，如 Executable and Linking Format (ELF)、Raw Binary）、language_id、compiler_spec_id、preferred（加载器首选，排在前面）与 image_base；不建立项目，不修改文件（给 member 时会提取成员）；Raw Binary 对任何输入都会列出全部语言，可用 contains 缩小。

何时使用：自动识别选错了处理器或加载器、要比较候选，或者文件是没有头部的原始镜像时，在 program_open 之前调用；把选中的 loader、language_id、compiler_spec_id（原始镜像再加 base_address）交给 program_open。
""",
            program_loaders,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        ToolDefinition(
            "program_list",
            """列出当前进程拥有的程序会话；传 include_restorable=true 时同时列出磁盘上可经 program_open 秒级复用的历史项目。

输入输出与副作用：输入可选 parent_file_id（压缩包的 file_id）与 include_restorable（默认 false）；返回程序会话标识 program_id、程序名称 name、来源 source（{file_id, member} 或 {binary_path}）与胖二进制切片（include_restorable=true 时附带 state="active"/"restorable"），不含任何服务端存储路径；只读。

何时使用：恢复上下文、重启后发现磁盘可恢复项目或选择目标程序时调用；想看某个 IPA 或 APK 已打开了哪些组件时带 parent_file_id；需要程序架构详情时改用 program_info。
""",
            program_list,
            contract_version=2,
        ),
        ToolDefinition(
            "program_info",
            """读取一个程序的格式、语言、地址范围与项目来源信息。

输入输出与副作用：输入程序会话标识；返回来源 source（{file_id, member} 或 {binary_path}）、名称、语言、编译器、格式、地址边界、源语言列表（如 Swift、Objective-C）、服务是否内置可用的 Swift demangler（swift_demangler_available，为 false 时 Swift 符号会保持重整状态）、可执行文件格式与 MD5/SHA256、创建该项目的 Ghidra 版本与创建时间，项目由 12.2 之前版本创建时的 reanalysis_recommended 提示，该程序上次按哪个档位分析（analysis_profile）、Objective-C 消息是待按需解析（pending）还是已全部解析（resolved），以及 JVM 实际最大堆 MiB（jvm_max_heap_mb）；只读。

何时使用：开始分析时建立程序级上下文，或确认复用的旧项目是否需要 analysis_start 重新分析；只需寻找现有会话时改用 program_list。
""",
            program_info,
            contract_version=4,
        ),
        ToolDefinition(
            "program_close",
            """关闭程序会话并释放对应 Ghidra 上下文。

输入输出与副作用：输入程序会话标识；返回已关闭标识；保存成功后关闭并释放资源；该程序有活跃分析时快速拒绝，其他程序不受影响。

何时使用：完成该程序的全部操作后调用；有活跃分析时先 analysis_cancel 并等待终态。
""",
            program_close,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=True,
                idempotentHint=False,
                openWorldHint=False,
            ),
        ),
        ToolDefinition(
            "program_delete",
            """永久删除程序的 Ghidra 项目文件与全部磁盘 sidecar 缓存（保留 FileStore 中的原始二进制）。

输入输出与副作用：输入程序会话标识 program_id（支持已打开或磁盘可恢复历史会话的完整 ID 或无歧义十六进制前缀）与 force（默认 false）；若程序有活跃分析任务则拒绝并提示先取消分析；若程序当前处于打开状态且 force=false 则拒绝并提示先关闭或传 force=true；force=true 时先安全关闭会话，再在项目锁下删除 .gpr、.rep/、.lock/.lock~、会话清单及全部 .mcp_* 缓存，返回 program_id、deleted=true、removed_paths 与 freed_bytes；不会删除 FileStore 中的源二进制文件。示例：`program_delete(program_id="<id>", force=True)` 可在单次调用中强制关闭已打开会话并清理磁盘项目。

何时使用：需要清理陈旧 Ghidra 项目、回收磁盘空间或丢弃损坏的缓存以重建项目时调用；仅需释放内存会话而保留磁盘项目时改用 program_close。
""",
            program_delete,
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=True,
                idempotentHint=False,
                openWorldHint=False,
            ),
        ),
    )
    for definition in definitions:
        registry.register(definition)
