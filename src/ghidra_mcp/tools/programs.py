"""程序会话生命周期工具。"""

from pathlib import Path
from typing import Any, Callable, Literal

from mcp.types import ToolAnnotations

from .. import analyzers, dyld, ipa
from ..files import FileStoreError, FileTransfer, parse_file_id
from ..macho import MachoError
from ..registry import ToolDefinition, ToolRegistry
from ..runtime import ImportOptions, ProgramWorkspace
from .navigation import ToolInputError


def register_program_tools(
    registry: ToolRegistry,
    workspace: ProgramWorkspace,
    analysis_jobs: Any,
    submit_analysis: Callable[[str], object],
    transfer: FileTransfer,
) -> None:
    def program_open(
        binary_path: str | None = None,
        file_id: str | None = None,
        analyze: bool = True,
        language_id: str | None = None,
        compiler_spec_id: str | None = None,
        loader: str | None = None,
        fat_arch: str | None = None,
        dyld_image: str | None = None,
        analysis_profile: Literal["fast", "full"] = "fast",
    ) -> dict[str, object]:
        if (binary_path is None) == (file_id is None):
            raise ToolInputError("必须且只能提供 binary_path 或 file_id 之一")
        for label, value in (
            ("language_id", language_id),
            ("compiler_spec_id", compiler_spec_id),
            ("loader", loader),
            ("fat_arch", fat_arch),
            ("dyld_image", dyld_image),
        ):
            if value is not None and not value.strip():
                raise ToolInputError(f"{label} 不能为空字符串")
        if dyld_image is not None and fat_arch is not None:
            raise ToolInputError("dyld_image 与 fat_arch 互斥：缓存镜像不是胖二进制切片")
        requested = ImportOptions(
            language_id=language_id,
            compiler_spec_id=compiler_spec_id,
            loader=loader,
            fat_arch=fat_arch,
            dyld_image=dyld_image,
        )
        try:
            return _open(binary_path, file_id, analyze, requested, analysis_profile)
        except (MachoError, dyld.DyldError) as error:
            raise ToolInputError(str(error)) from error

    def _open(
        binary_path: str | None,
        file_id: str | None,
        analyze: bool,
        requested: ImportOptions,
        analysis_profile: str,
    ) -> dict[str, object]:
        if file_id is not None:
            try:
                stored = transfer.store.get(parse_file_id(file_id))
            except FileStoreError as error:
                raise ToolInputError(str(error)) from error
            blob = transfer.store.blob_path(stored.file_id)
            executable = ipa.main_executable(blob)
            if executable is not None:
                raise ToolInputError(
                    "该文件是 IPA 压缩包，program_open 不能直接打开；"
                    "先调用 ipa_inspect 查看全部 Mach-O 组件，再用 ipa_extract 提取要分析的组件，"
                    f"对返回的 file_id 调用 program_open。主可执行文件：{executable}"
                )
            opened = workspace.open_program(
                blob,
                analyze=False,
                extra_root=transfer.store.root,
                import_options=requested,
                content_sha256=stored.sha256,
                client_name=f"file_id {stored.file_id}",
            )
            result: dict[str, object] = {
                "program_id": opened.program_id,
                "path": str(blob.resolve()),
                "file_id": stored.file_id,
            }
        else:
            assert binary_path is not None
            if workspace.input_root is None:
                raise ToolInputError("binary_path 需要配置 GHIDRA_MCP_INPUT_ROOT；请改用 file_id")
            opened = workspace.open_program(
                Path(binary_path), analyze=False, import_options=requested
            )
            result = {"program_id": opened.program_id, "path": str(Path(binary_path).resolve())}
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
        if not analyze:
            return result
        active = analysis_jobs.active_job_for(program_id)
        if active is not None:
            return {
                **result,
                "analysis_job_id": active["analysis_job_id"],
                "status": active["status"],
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
        plan = analyzers.plan_for_profile(analysis_profile, None, ())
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

    def program_list() -> list[dict[str, str]]:
        return workspace.list_open()

    def program_info(program_id: str) -> dict[str, object]:
        return workspace.describe(program_id)

    def program_close(program_id: str) -> dict[str, str]:
        with analysis_jobs.reserve_close(program_id):
            workspace.close(program_id)
        return {"closed": program_id}

    definitions = (
        ToolDefinition(
            "program_open",
            """打开二进制并建立独立程序会话。

输入输出与副作用：输入 file_id（上传所得）或输入根目录内的 binary_path，二者必须且只能给一个，以及是否分析；可选 language_id、compiler_spec_id、loader 覆盖 Ghidra 的自动识别（不同组合各自建立独立项目）；输入是 dyld_shared_cache（先用 dyld_cache_images 传齐子缓存并列出镜像）时必须用 dyld_image 给出镜像安装路径（如 /System/Library/Frameworks/Security.framework/Security），经 12.2 的 DyldCacheExtractLoader 导入该镜像并自动带入 libobjc、常量数据与文本桩以改善分析，项目名为“缓存名@镜像名”，子缓存缺失、镜像不存在或与 fat_arch 同用时报错；输入是通用（胖）Mach-O 时必须用 fat_arch（如 arm64、arm64e、x86_64，按 CPU 子类型区分）选择切片，未指定时报错并列出可用切片，不会静默选第一个；同步建立并持久化基础项目；项目身份由文件字节的 sha256 加导入选项决定而与路径无关，同样的字节再次上传或从 IPA 再次提取会复用已有项目与既有分析，并且本服务已打开该项目时直接返回既有会话（reused=true）而不是重复打开；analyze=true 时按 analysis_profile 异步分析（fast 为默认，关闭实测占 71% 耗时的 Objective-C 消息分析器，其消息在 decompile_function 时按需解析；full 为 Ghidra 全部默认分析器），返回异步任务标识与 queued 状态，已按该档位分析过的项目返回 already_analyzed 且不重复分析，该程序已有分析任务时返回那个任务；分析期间其他程序的工具照常运行，仅该程序的工具会快速失败并指向 analysis_status。

何时使用：分析任何二进制前首先调用；上传的文件用 file_upload_create 取得 file_id，预置在输入根目录的文件用 binary_path；IPA 不能直接打开，先 ipa_inspect 再 ipa_extract 取得组件的 file_id；系统框架只存在于 dyld_shared_cache，先 dyld_cache_images 再带 dyld_image 调用；iOS 通用二进制先不带 fat_arch 调用一次即可读到切片列表；analyze=true 后用 analysis_status 轮询（分析期间可以继续操作其他程序），已有会话时改用 program_list；追求最完整的 Objective-C 消息解析且愿意等待时传 analysis_profile=full。
""",
            program_open,
            contract_version=5,
        ),
        ToolDefinition(
            "program_list",
            """列出当前进程拥有的程序会话。

输入输出与副作用：无输入；返回程序会话标识与二进制路径列表；只读。

何时使用：恢复上下文或选择目标程序时调用；需要程序架构详情时改用 program_info。
""",
            program_list,
        ),
        ToolDefinition(
            "program_info",
            """读取一个程序的格式、语言、地址范围与项目来源信息。

输入输出与副作用：输入程序会话标识；返回名称、语言、编译器、格式、地址边界、源语言列表（如 Swift、Objective-C）、服务是否内置可用的 Swift demangler（swift_demangler_available，为 false 时 Swift 符号会保持重整状态）、可执行文件格式与 MD5/SHA256、创建该项目的 Ghidra 版本与创建时间，项目由 12.2 之前版本创建时的 reanalysis_recommended 提示，该程序上次按哪个档位分析（analysis_profile）、Objective-C 消息是待按需解析（pending）还是已全部解析（resolved），以及 JVM 实际最大堆 MiB（jvm_max_heap_mb）；只读。

何时使用：开始分析时建立程序级上下文，或确认复用的旧项目是否需要 analysis_start 重新分析；只需寻找现有会话时改用 program_list。
""",
            program_info,
            contract_version=3,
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
    )
    for definition in definitions:
        registry.register(definition)
